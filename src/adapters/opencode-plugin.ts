import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { isAbsolute } from "node:path";
import { fileURLToPath } from "node:url";
import { loadConfig, loadUserAllowlist, type SecretgateConfig } from "../config.js";
import type { UserAllowlist } from "../engine/allowlist.js";
import { disableState, recordSession } from "../disable.js";
import { AUTO_PASS_FLAG, historyScrubDisabled, scrubHistoryAsync } from "../history/agents.js";
import { preToolPolicy } from "../hooks/policy.js";
import { eventRedactor, isBinaryField, SCAN_DEADLINE_MS } from "../hooks/scan-budget.js";
import { extractToolCall } from "../hooks/tool-call.js";
import { applyPromptDirective, promptDirective } from "../prompt-directive.js";
import { sensitivePathMatch } from "../paths.js";
import { redactReason, restorePlaceholders } from "../redact.js";
import { accessViolation, filterSearchOutput, promptScopeViolation } from "../scope.js";
import { defaultVaultHome, Vault } from "../vault/vault.js";

// OpenCode 2 plugin — bundled standalone as scripts/secretgate-opencode.mjs and
// installed into <config>/plugins/secretgate.js (<config> = $OPENCODE_CONFIG_DIR,
// else ~/.config/opencode). OpenCode's hooks honor IN-PLACE mutations of the
// objects they pass: mutate `event.prompt`, `event.input.<prop>`, the context
// messages' parts and `event.result` — never reassign whole objects. Unlike
// Claude Code, OpenCode lets us REWRITE the prompt, so secrets in prompts are
// redacted (not blocked) here.
//
// IMPORTANT: this module must export ONLY the default plugin definition
// (`{ id, setup }`, run by OpenCode 2 with the plugin context). No other
// exports — the plugin loader treats extra exports as plugins.

const ALLOW_TAG = "[allow-secret]";

// Mutate every string property of a container (object/array) in place.
function mutateStringsInPlace(container: any, fn: (s: string) => string): boolean {
  if (container === null || typeof container !== "object") return false;
  const pending: Array<() => void> = [];
  const stack = [container];
  const seen = new Set<object>();
  while (stack.length) {
    const current = stack.pop();
    if (seen.has(current)) continue;
    seen.add(current);
    for (const key of Object.keys(current)) {
      const value = current[key];
      // Preserve binary attachments; they are outside text scanning.
      if (isBinaryField(key, value, current)) continue;
      const mappedKey = fn(key);
      const mapped = typeof value === "string" ? fn(value) : value;
      if (mapped !== value || mappedKey !== key)
        pending.push(() => {
          if (mappedKey !== key) delete current[key];
          Object.defineProperty(current, mappedKey, { value: mapped, enumerable: true, configurable: true, writable: true });
        });
      if (value !== null && typeof value === "object") stack.push(value);
    }
  }
  for (const apply of pending) apply();
  return pending.length > 0;
}

const RESTORE_TOOLS = new Set(["write", "edit", "patch", "apply_patch", "multiedit"]);

// The prompt draft as the prompt hook screens it: the typed text first, then
// one part per attachment.
interface PromptPart {
  type?: string;
  text?: unknown;
  url?: unknown;
  filename?: unknown;
  mime?: unknown;
}

// The file an attachment part inlines (an @mention), when it is a local file.
function attachedPath(part: PromptPart): string | undefined {
  if (typeof part.url !== "string" || !part.url.startsWith("file:")) return undefined;
  try {
    return fileURLToPath(part.url);
  } catch {
    return undefined;
  }
}

// The plugin runs INSIDE the OpenCode process, so `SECRETGATE_DISABLE=1 opencode`
// reaches it the same way it reaches a spawned hook, and process.cwd() is the
// directory OpenCode was started in — the one `secretgate disable --project`
// records. The plugin context names the project directory when it knows it.
function projectState(ctx: PluginContext) {
  const directory = ctx?.location?.directory;
  const cwd = typeof directory === "string" ? directory : process.cwd();
  const isOff = (sessionId?: unknown): boolean => disableState({ cwd, sessionId: typeof sessionId === "string" ? sessionId : undefined }).disabled;
  // One read of the pause and of the project config per event; `disable
  // --scope` lifts the scope too.
  const stateFor = (sessionId?: unknown): { off: boolean; cfg: SecretgateConfig } => {
    const state = disableState({ cwd, sessionId: typeof sessionId === "string" ? sessionId : undefined });
    const cfg = loadConfig(cwd);
    return { off: state.disabled, cfg: state.includesScope ? { ...cfg, scopes: [], error: undefined } : cfg };
  };
  return { cwd, isOff, stateFor };
}

/** Text the user typed: not an attachment. */
const typedText = (p: PromptPart | undefined): boolean => typeof p?.text === "string" && (p.type === undefined || p.type === "text");

const TEXT_MIME = /^(?:text\/|application\/(?:json|xml|javascript|x-yaml|yaml|toml|x-sh|x-www-form-urlencoded)\b|$)/;

// A text data URL (an @-attached file, inlined by OpenCode 2) is decoded,
// redacted and encoded back the same way; anything else is redacted as is.
function redactUri(uri: string, redact: (s: string) => string): string {
  const m = /^data:([^,;]*)((?:;[^,;]*)*),([\s\S]*)$/.exec(uri);
  if (!m) return redact(uri);
  const [, mime, params, payload] = m;
  if (!TEXT_MIME.test(mime!.toLowerCase())) return uri;
  const base64 = /;base64$/i.test(params!);
  let text: string;
  try {
    text = base64 ? Buffer.from(payload!, "base64").toString("utf8") : decodeURIComponent(payload!);
  } catch {
    return redact(uri);
  }
  const redacted = redact(text);
  if (redacted === text) return uri;
  return `data:${mime}${params},${base64 ? Buffer.from(redacted, "utf8").toString("base64") : encodeURIComponent(redacted)}`;
}

// Every context call hands back the whole history, so each string would be
// scanned again on every turn — quadratic in the session, and past the scan
// budget for a long one. Results are remembered by content (bounded), and
// forgotten when the allowlist changes.
const REMEMBER_CHARS = 32 * 1024 * 1024;
function redactionMemo() {
  let key = "";
  let size = 0;
  const seen = new Map<string, string>();
  return (allowlist: UserAllowlist, redact: (s: string) => string): ((s: string) => string) => {
    const k = JSON.stringify(allowlist);
    if (k !== key) {
      key = k;
      seen.clear();
      size = 0;
    }
    return (s) => {
      const known = seen.get(s);
      if (known !== undefined) return known;
      const out = s.startsWith("data:") ? redactUri(s, redact) : redact(s);
      if (size + s.length > REMEMBER_CHARS) {
        seen.clear();
        size = 0;
      }
      seen.set(s, out);
      size += s.length;
      return out;
    };
  };
}

const WITHHELD = "[secretgate withheld this tool output: scan failed or output exceeded the scan budget]";

// Long enough for the TUI's own append to land, short enough to beat the reply.
const SCRUB_DELAY_MS = 100;
// When no scrubber can be started, the pass runs in OpenCode's own process,
// in slices of a few milliseconds that give its event loop the turn in
// between (reads, hashing, detection and masking alike), so the UI never
// waits for it. Its wall time is bounded: what it has not done by then (a
// huge history, a full rescan) is left for the next prompt or idle, which
// goes on from where it stopped.
const IN_PROCESS_DETECT_MS = 2_000;
const IN_PROCESS_WALL_MS = 5_000;

// The installer bakes the pinned secretgate invocation into the copy it
// installs (`secretgate init --opencode`), replacing this placeholder string
// with its JSON. The plugin then starts the same detached background scrubber
// the Claude Code and Codex hooks start, and OpenCode never waits for it. An
// object property, so the bundler cannot fold the comparison away.
const BAKED = { invocation: "@@SECRETGATE_INVOCATION@@" };

function bakedInvocation(): { file: string; args: string[] } | undefined {
  if (BAKED.invocation.startsWith("@@SECRETGATE_")) return undefined;
  try {
    const inv = JSON.parse(BAKED.invocation) as { file?: unknown; args?: unknown };
    if (typeof inv.file === "string" && Array.isArray(inv.args) && inv.args.every((a) => typeof a === "string")) return { file: inv.file, args: inv.args };
  } catch {
    // A damaged copy: the in-process pass remains.
  }
  return undefined;
}

// Shapes of the OpenCode 2 plugin context this adapter relies on. Kept
// structural (no @opencode/plugin dependency): the bundle is standalone.
interface PluginContext {
  location?: { directory?: unknown };
  session: {
    hook(name: "context" | "prompt" | "experimental.idle", callback: (event: any) => unknown): Promise<unknown>;
    get(input: { sessionID: string }): Promise<unknown>;
  };
  tool: {
    hook(name: "execute.before" | "execute.after", callback: (event: any) => unknown): Promise<unknown>;
  };
}

// Search metadata (grep `{matches}`, glob `{count}`) still giving the
// pre-filter total would reveal that out-of-scope matches exist.
function restateMetadataCounts(metadata: unknown, matches: number, files: number): void {
  if (!metadata || typeof metadata !== "object") return;
  const m = metadata as Record<string, unknown>;
  if (typeof m.matches === "number") m.matches = matches;
  if (typeof m.count === "number") m.count = files;
}

// A search/list result: the model reads the text parts of
// `content`; `output` is the structured entry list (grep `{entry: {path}}`,
// one per match; glob `{path}`; relative to the project).
function filterListingResult(scopes: SecretgateConfig["scopes"], result: Record<string, any>, cwd: string, search: boolean): void {
  for (const part of Array.isArray(result.content) ? result.content : []) {
    if (part?.type === "text" && typeof part.text === "string") part.text = filterSearchOutput(scopes, part.text, cwd).value as string;
  }
  if (!Array.isArray(result.output)) return;
  const before = result.output.length;
  result.output = result.output.filter((item: any) => {
    const entry = item?.entry ?? item;
    if (typeof entry?.path !== "string") return true;
    const kind = entry.type === "directory" ? "list" : "read";
    return !scopes.some((s) => accessViolation(s, entry.path, cwd, kind));
  });
  if (search && result.output.length < before) restateMetadataCounts(result.metadata, result.output.length, result.output.length);
}

// Each plugin instance's drain: cancels its pending history work and waits
// for what has started. Shared through a global, not an export (the loader
// takes every export for a plugin): `secretgate __verify-opencode` loads the
// plugin in its own process, and calls them before it restores its
// environment and removes its scratch directories.
const DRAIN = Symbol.for("secretgate.opencode.drain");
function drainRegistry(): Set<() => Promise<void>> {
  const g = globalThis as { [DRAIN]?: Set<() => Promise<void>> };
  g[DRAIN] ??= new Set();
  return g[DRAIN];
}

const SecretgatePlugin = {
  id: "secretgate",
  // Register hooks on the domains that own the operation.
  async setup(ctx: PluginContext) {
    const { cwd, isOff, stateFor } = projectState(ctx);
    const remembered = redactionMemo();
    // Typed text a prompt sent with [allow-secret]: the history must not redact
    // it afterwards (the context hook replays user text).
    const bypassed = new Set<string>();
    // Whether a session is a subagent's: "unknown" when there is no session API
    // or the lookup fails. The off switch treats "unknown" as a subsession (it
    // fails SAFE: the user falls back to `secretgate disable` in a terminal).
    // (Without a session id nothing can be paused anyway.)
    const sessionKind = async (sessionId: unknown): Promise<"root" | "sub" | "unknown"> => {
      if (typeof sessionId !== "string") return "root";
      if (typeof ctx?.session?.get !== "function") return "unknown";
      try {
        const session = (await ctx.session.get({ sessionID: sessionId })) as { parentID?: unknown } | undefined;
        return typeof session?.parentID === "string" && session.parentID.length > 0 ? "sub" : "root";
      } catch {
        return "unknown";
      }
    };

    // OpenCode keeps rewritten args in tool history, including failed calls.
    // Redact that history immediately before it is sent to the model. The
    // context messages are AI-SDK shaped: tool history lives in `tool-call` /
    // `tool-result` content parts, mutated in place. A user message carries the
    // files @-attached to it (as text, or as a text data URL): those never went
    // through the prompt hook, which only saw their names.
    await ctx.session.hook("context", async (event) => {
      const messages: Array<{ role?: unknown; content?: unknown }> = Array.isArray(event?.messages) ? event.messages : [];
      if (isOff(event?.sessionID)) return;
      // One config, vault and budget per call.
      let redact: ((s: string) => string) | undefined;
      for (const message of messages) {
        try {
          for (const part of Array.isArray(message?.content) ? message.content : []) {
            const tool = part?.type === "tool-call" || part?.type === "tool-result";
            const user = message?.role === "user" && (part?.type === "text" || part?.type === "file");
            if (!tool && !user) continue;
            // Text sent with [allow-secret] stays as the user typed it.
            if (user && bypassed.has(String(part?.text))) continue;
            if (!redact) {
              const { allowlist } = loadConfig(cwd);
              redact = remembered(allowlist, eventRedactor(new Vault(), "opencode:history", allowlist));
            }
            mutateStringsInPlace(part, redact);
          }
        } catch {
          throw new Error("secretgate: tool history could not be scanned safely; start a fresh session.");
        }
      }
    });

    // Screen the draft: off switch, scope, sensitive attachments, redaction.
    const screenPrompt = async (sessionID: unknown, parts: PromptPart[]): Promise<void> => {
      // A subagent's prompt is written by the model (the task tool feeds it
      // through the prompt hook): it is neither the session `secretgate
      // disable` should find, nor one allowed to switch secretgate off.
      const kind = await sessionKind(sessionID);
      if (kind !== "sub") recordSession(typeof sessionID === "string" ? sessionID : undefined, cwd);
      // `/secretgate off` typed by the user pauses this session. OpenCode
      // has no user-facing hook message, so the confirmation rides along in
      // the prompt for the model to relay.
      const said = parts.find((p) => typedText(p) && promptDirective(String(p.text)));
      if (said && kind !== "root") {
        said.text = `${said.text}\n\n[secretgate: ignored an off-switch — this session could not be confirmed as your main session (a subagent prompt is written by the model). Run \`secretgate disable --session\` in a terminal instead]`;
      } else if (said) {
        const notice = applyPromptDirective(promptDirective(String(said.text))!, typeof sessionID === "string" ? sessionID : undefined, cwd);
        said.text = `${said.text}\n\n[${notice}]`;
      }
      const { off, cfg } = stateFor(sessionID);
      const promptText = parts.map((part) => (typeof part?.text === "string" ? part.text : "")).join("\n");
      const safeReason = (reason: string) => redactReason(promptText, reason, new Vault(), SCAN_DEADLINE_MS);
      // Scope first — it holds while secretgate is disabled. Out-of-scope
      // attachments are replaced by a note (OpenCode can rewrite the prompt).
      if (cfg.scopes.length > 0) {
        for (const part of parts) {
          if (!part || typeof part !== "object") continue;
          const path = attachedPath(part);
          const why = path ? cfg.scopes.map((s) => accessViolation(s, path, cwd, "read")).find(Boolean) : undefined;
          if (why) {
            for (const key of ["url", "filename", "mime"] as const) delete part[key];
            part.type = "text";
            part.text = safeReason(`[secretgate: an attachment was removed — ${why}]`);
            continue;
          }
          if (typeof part.text === "string") {
            const mention = promptScopeViolation(cfg.scopes, part.text, cwd);
            if (mention) throw new Error(safeReason(mention));
          }
        }
      }
      if (off) return;
      // An attached sensitive file (an @mention) is replaced by a note; test
      // fixtures are exempt, as for the read tool.
      for (const part of parts) {
        const path = part && typeof part === "object" && part.type === "file" ? attachedPath(part) : undefined;
        if (path && sensitivePathMatch(path, cfg.allowlist, cwd)) {
          for (const key of ["url", "filename", "mime"] as const) delete part[key];
          part.type = "text";
          part.text = safeReason(`[secretgate: an attachment was removed — '${path}' looks sensitive; reference its values as env vars instead]`);
        }
      }
      // [allow-secret] exempts only what the user typed — never attached file
      // content, which could otherwise carry the tag itself.
      const bypass = parts.some((p) => typedText(p) && String(p.text).includes(ALLOW_TAG));
      if (bypass) {
        for (const p of parts) if (typedText(p)) bypassed.add(String(p.text));
        if (bypassed.size > 64) bypassed.delete(bypassed.values().next().value!);
      }
      try {
        const vault = new Vault();
        const redact = eventRedactor(vault, "opencode:prompt", cfg.allowlist);
        const mapped = parts.map((part) => (typeof part?.text === "string" && !(bypass && typedText(part)) ? redact(part.text) : undefined));
        parts.forEach((part, i) => {
          if (mapped[i] !== undefined) part.text = mapped[i];
        });
      } catch {
        throw new Error("secretgate: prompt could not be scanned safely; shorten it and retry.");
      }
    };

    // The TUI appends the prompt, as typed, to prompt-history.jsonl before this
    // hook redacts it, and `opencode run "<prompt>"` logs its command line in
    // the newest log file (measured on OpenCode 2.5.1): mask both once the
    // TUI has written, and again whenever a session goes idle. A pause covers
    // the history too.
    // Without a scrubber that can run (none baked in, or the program or its
    // bundle moved, or it fails to start or exits in error), the pass runs
    // here, in OpenCode's process, sliced (see IN_PROCESS_WALL_MS). One at a
    // time: a request while it runs makes it go once more when it is done.
    // Everything a pass depends on (the environment, secretgate's home, the
    // allowlist, whether it is paused) is resolved when the work is ASKED
    // for, never when it runs: a pass that fires later works on the profile
    // that was active when it was requested.
    const scrubber = bakedInvocation();
    interface Job {
      env: NodeJS.ProcessEnv;
      home: string;
      allowlist: UserAllowlist;
    }
    // Work in flight, so a host (the verifier) can wait for it: timers not fired
    // yet, the in-process pass, detached scrubbers not exited yet.
    let disposed = false;
    const timers = new Set<ReturnType<typeof setTimeout>>();
    const children = new Set<Promise<void>>();
    let running: Promise<void> | undefined;
    let next: Job | undefined;
    // Never throws: housekeeping must not change a prompt's answer.
    const jobFor = (sessionID: unknown): Job | undefined => {
      try {
        if (disposed || isOff(sessionID) || historyScrubDisabled()) return undefined;
        const home = defaultVaultHome();
        // The user's own allowlist only: the history is no project's (see HistoryScrubOptions.allowlist).
        return { env: { ...process.env }, home, allowlist: loadUserAllowlist(home) };
      } catch {
        return undefined;
      }
    };
    const inProcess = (job: Job): void => {
      next = job;
      if (running) return;
      running = (async () => {
        while (next) {
          const j = next;
          next = undefined;
          try {
            await scrubHistoryAsync(
              ["opencode"],
              { budgetMs: IN_PROCESS_DETECT_MS, maskBudgetMs: IN_PROCESS_WALL_MS, holdMs: IN_PROCESS_WALL_MS, home: j.home, allowlist: j.allowlist },
              j.env,
            );
          } catch {
            // Housekeeping: the next prompt or idle retries.
          }
        }
        running = undefined;
      })();
    };
    const scrub = (job: Job | undefined): void => {
      if (!job || disposed) return;
      if (!scrubber || ![scrubber.file, ...scrubber.args].every((p) => !isAbsolute(p) || existsSync(p))) {
        inProcess(job);
        return;
      }
      let fellBack = false;
      const fallBack = () => {
        if (fellBack) return;
        fellBack = true;
        inProcess(job);
      };
      try {
        const child = spawn(scrubber.file, [...scrubber.args, "scrub-history", AUTO_PASS_FLAG], {
          cwd,
          env: job.env,
          detached: true,
          stdio: "ignore",
          windowsHide: true,
        });
        const exited = new Promise<void>((resolve) => {
          child.on("error", () => {
            fallBack();
            resolve();
          });
          // The background pass always exits 0: any other code means it never ran.
          child.on("exit", (code) => {
            if (code !== 0 && code !== null) fallBack();
            resolve();
          });
        });
        children.add(exited);
        void exited.then(() => children.delete(exited));
        child.unref();
      } catch {
        fallBack();
      }
    };
    const later = (job: Job | undefined): void => {
      if (!job) return;
      const timer = setTimeout(() => {
        timers.delete(timer);
        scrub(job);
      }, SCRUB_DELAY_MS);
      timers.add(timer);
      timer.unref?.();
    };
    // Cancel what has not started, wait for what has (10 s at most).
    drainRegistry().add(async () => {
      disposed = true;
      for (const t of timers) clearTimeout(t);
      timers.clear();
      const until = Date.now() + 10_000;
      while ((children.size > 0 || running) && Date.now() < until) {
        await Promise.race([Promise.all([...children, running]), new Promise((r) => setTimeout(r, 50))]);
      }
    });
    try {
      await ctx.session.hook("experimental.idle", (event) => scrub(jobFor(event?.sessionID)));
    } catch {
      // An OpenCode without the idle hook: the prompt hook's pass remains.
    }

    await ctx.session.hook("prompt", async (event) => {
      try {
        await redactPrompt(event);
      } finally {
        // Asked for once the prompt's own directive (`/secretgate off`) applies.
        later(jobFor(event?.sessionID));
      }
    });

    const redactPrompt = async (event: any): Promise<void> => {
      const prompt = event && typeof event === "object" ? (event.prompt ?? {}) : {};
      const files: Array<Record<string, unknown>> = Array.isArray(prompt.files) ? prompt.files : [];
      const original = typeof prompt.text === "string" ? prompt.text : "";
      const parts: PromptPart[] = [{ type: "text", text: original }];
      for (const file of files) {
        parts.push({ type: "file", url: file?.uri, filename: file?.filename, mime: file?.mime });
      }
      await screenPrompt(event?.sessionID, parts);
      // Attachments replaced with a note leave the draft; their note rides the
      // prompt text so the model sees what happened.
      const kept: Array<Record<string, unknown>> = [];
      const notes: string[] = [];
      for (let i = 0; i < files.length; i++) {
        const draft = files[i];
        if (!draft) continue;
        const part = parts[1 + i];
        if (part?.type === "file") kept.push(draft);
        else if (typeof part?.text === "string") notes.push(part.text);
      }
      let text = typeof parts[0]?.text === "string" ? (parts[0].text as string) : original;
      if (notes.length > 0) text = `${text}\n\n${notes.join("\n\n")}`;
      if (typeof prompt.text === "string") prompt.text = text;
      if (files.length > 0) prompt.files = kept;
      // Rewriting the text can shift @mention offsets — drop them rather than
      // leave an offset pointing at the wrong range.
      if (text !== original) {
        for (const file of kept) delete file.mention;
      }
    };

    await ctx.tool.hook("execute.before", async (event) => {
      const tool = String(event?.tool ?? "").toLowerCase();
      const args: Record<string, any> = event?.input ?? {};
      const { off, cfg } = stateFor(event?.sessionID);
      // Disabled: skip the secret checks, but keep the scope and keep restoring
      // placeholders so a disabled run never writes a dead SECRETGATE_ token.
      const decision = preToolPolicy(extractToolCall(tool, args), cfg, cwd, { disabled: off });
      if (decision) {
        throw new Error(
          decision.action === "ask"
            ? `${decision.reason} OpenCode plugins cannot ask for approval, so this was refused: run it yourself if you meant it.`
            : decision.reason,
        );
      }
      // OpenCode 2 names its shell tool `shell`; `restoreBash` applies to it.
      const restoreThis = RESTORE_TOOLS.has(tool) || ((tool === "shell" || tool === "bash") && cfg.restoreBash);
      if (restoreThis) {
        const vault = new Vault();
        mutateStringsInPlace(args, (s) => restorePlaceholders(s, vault).text);
      }
    });

    // `content` text parts are what the model reads, `output` is structured:
    // scope filters both; redaction reaches every nested string.
    await ctx.tool.hook("execute.after", async (event) => {
      // Failed executions carry no result to redact; the error path is untouched.
      if (event?.status !== "completed") return;
      const result = event.result;
      if (!result || typeof result !== "object") throw new Error(WITHHELD);
      const tool = String(event?.tool ?? "").toLowerCase();
      try {
        const { off, cfg } = stateFor(event?.sessionID);
        const kind = extractToolCall(tool, event?.input).kind;
        if (cfg.scopes.length > 0 && (kind === "search" || kind === "list")) filterListingResult(cfg.scopes, result, cwd, kind === "search");
        if (off) return;
        mutateStringsInPlace(result, eventRedactor(new Vault(), `opencode:${tool}`, cfg.allowlist));
      } catch {
        // Keep `output`'s type for consumers of the structured result.
        const output = result.output;
        for (const key of Object.keys(result)) delete result[key];
        result.content = [{ type: "text", text: WITHHELD }];
        result.output = Array.isArray(output) ? [] : output && typeof output === "object" ? {} : WITHHELD;
        result.metadata = {};
      }
    });
  },
};

export default SecretgatePlugin;
