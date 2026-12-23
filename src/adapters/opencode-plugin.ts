import { spawn } from "node:child_process";
import { existsSync, readFileSync, statSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { loadConfig, loadUserAllowlist, type SecretgateConfig } from "../config.js";
import type { UserAllowlist } from "../engine/allowlist.js";
import { disableState, recordSession } from "../disable.js";
import { AUTO_PASS_FLAG, historyScrubDisabled, OPENCODE_LOG_SETTLE_FLAG, scrubHistoryAsync } from "../history/agents.js";
import { isPatchTool, patchLines } from "../hooks/patch.js";
import { type PreDecision, preToolPolicy } from "../hooks/policy.js";
import { eventRedactor, isBinaryField, SCAN_CAP, SCAN_DEADLINE_MS, UNSCANNED_PROMPT_NOTICE } from "../hooks/scan-budget.js";
import { extractToolCall, shellPatchPaths } from "../hooks/tool-call.js";
import { isSensitiveCopy, trackSensitiveCopies } from "../hooks/tool-decisions.js";
import { MarkerFallbackVault } from "../mask-stream.js";
import { applyPromptDirective, promptDirective } from "../prompt-directive.js";
import { canonical, hostLoadedFile, sensitivePathMatch } from "../paths.js";
import { analyzeShell } from "../shell-paths.js";
import {
  type KnownValue,
  knownSensitiveValues,
  loadedValues,
  maskKnownValues,
  maskSensitiveText,
  maskSensitiveValues,
  mergeKnown,
  redactReason,
  restoredNumbers,
  restorePlaceholders,
} from "../redact.js";
import { accessViolation, filterSearchOutput, promptScopeViolations } from "../scope.js";
import { defaultVaultHome, Vault } from "../vault/vault.js";

// OpenCode 2 plugin — bundled standalone as scripts/secretgate-opencode.mjs and
// installed into <config>/plugins/secretgate.js (<config> = $OPENCODE_CONFIG_DIR,
// else ~/.config/opencode). OpenCode's hooks honor IN-PLACE mutations of the
// objects they pass: mutate `event.prompt`, `event.input.<prop>`, the context
// messages' parts and `event.result` — never reassign whole objects (only
// execute.after takes `event.result` back, for a result that cannot be
// rewritten in place). Unlike Claude Code, OpenCode lets us REWRITE the
// prompt, so secrets in prompts are redacted (not blocked) here. No hook
// throws: a throw would refuse the prompt or the call. A tool call always
// runs, and what the policy decided about it is applied to its result
// (masked, or withheld); a warning (tamper, a write outside the scope) rides
// the result as a note, the only channel a plugin has.
//
// IMPORTANT: this module must export ONLY the default plugin definition
// (`{ id, setup }`, run by OpenCode 2 with the plugin context). No other
// exports — the plugin loader treats extra exports as plugins.

const ALLOW_TAG = "[allow-secret]";

// Every vault that records secrets here is one that still masks when it
// fails (a missing or unreadable key, a held lock, an uninstall under way):
// each value becomes a fixed marker, not restorable, never sent — the prompt
// or the output is masked, not withheld whole.
const maskingVault = (): Vault => new MarkerFallbackVault();

// Mutate every string property of a container (object/array) in place.
// `fnValue`, when given, maps the values instead of `fn`, knowing their key.
function mutateStringsInPlace(container: any, fn: (s: string) => string, fnValue?: (key: string, value: string) => string): boolean {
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
      const mapped = typeof value === "string" ? (fnValue ? fnValue(key, value) : fn(value)) : value;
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

// Does this call write a file the host loads into the model's context by itself (see hostLoadedFile)?
function writesHostLoaded(tool: string, args: Record<string, any>, project: string): boolean {
  try {
    const call = extractToolCall(tool, args);
    const cwd = typeof args.workdir === "string" ? resolve(project, args.workdir) : project;
    const paths =
      call.kind === "shell" && call.command !== undefined
        ? analyzeShell(call.command, { cwd })
            .refs.filter((r) => r.kind === "write")
            .map((r) => r.path)
            .concat(shellPatchPaths(call.command))
        : call.paths;
    return paths.some((p) => hostLoadedFile(p, cwd));
  } catch {
    return false;
  }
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

// The sensitive files one prompt attaches are masked under ONE deadline, and
// SCAN_CAP of them at most, together: this runs in OpenCode's own process.
interface AttachmentBudget {
  deadline: number;
  left: number;
}

// A sensitive attached file's content, every value in it masked (what the
// deadline left is withheld); undefined when it is not a readable text file
// that fits in what the budget has left.
function maskedAttachment(path: string, allowlist: UserAllowlist, budget: AttachmentBudget): string | undefined {
  try {
    const st = statSync(path);
    if (!st.isFile() || st.size > budget.left || performance.now() >= budget.deadline) return undefined;
    budget.left -= st.size;
    return maskSensitiveText(readFileSync(path, "utf8"), maskingVault(), "opencode:attachment", { allowlist }, budget.deadline);
  } catch {
    return undefined;
  }
}

// The text with an @mention of `raw` replaced by `replacement`.
function withholdMention(text: string, raw: string, replacement: string): string {
  const esc = raw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`(^|[\\s(])@(?:"${esc}"|${esc}(?=[.:]*(?:[\\s,;)'"\`]|$)))`, "g");
  return text.replace(re, (_m, lead: string) => lead + replacement);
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

// Calls whose arguments are remembered as the model wrote them, and how much text of them.
const WRITTEN_CALLS_MAX = 4096;
const WRITTEN_CHARS_MAX = 16 * 1024 * 1024;
// A tool call's own keys in the history: never a value.
const CALL_ID_KEYS = new Set(["type", "id", "name", "toolCallId", "toolName"]);

const WITHHELD = "[secretgate withheld this tool output: scan failed or output exceeded the scan budget]";
const HISTORY_WITHHELD = "[secretgate withheld this part of the conversation: it could not be scanned safely]";
const UNSCREENED_ATTACHMENTS = "[secretgate removed this prompt's attachments: they could not be checked]";
const UNCHECKED_CALL = "secretgate: this call could not be checked, so every value in its output is masked.";
const SENSITIVE_UNMASKABLE = "[secretgate withheld this part of the tool output: it comes from a sensitive file and is not text that can be masked]";

// Keys that hold a part's or a result's structure, not text: a withheld one keeps them.
const STRUCTURAL_KEYS = new Set(["type", "toolCallId", "toolName", "mime", "mimeType", "mediaType", "encoding", "status", "role", "path", "filePath"]);

// Replace every string of a container in place, its structure kept.
function withholdInPlace(container: any, notice: string): void {
  mutateStringsInPlace(
    container,
    (s) => s,
    (key, value) => (STRUCTURAL_KEYS.has(key) ? value : notice),
  );
}

// A part of the history that could not be scanned: a tool part keeps its
// shape with its text withheld; a user part becomes a note.
function withholdPart(part: any): void {
  if (!part || typeof part !== "object") return;
  if (part.type === "tool-call" || part.type === "tool-result") {
    withholdInPlace(part, HISTORY_WITHHELD);
    return;
  }
  for (const key of Object.keys(part)) if (key !== "type") delete part[key];
  part.type = "text";
  part.text = HISTORY_WITHHELD;
}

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
    hook(name: "context" | "compaction" | "generate" | "title" | "prompt" | "experimental.idle", callback: (event: any) => unknown): Promise<unknown>;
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

    // The arguments of a call as the model wrote them, by the call's id: each
    // string a restore changed, or left, and what it was. Bounded by calls and by text.
    const written = new Map<string, { strings: Map<string, string>; size: number }>();
    let writtenSize = 0;
    const rememberWritten = (id: unknown, strings: Map<string, string>): void => {
      if (typeof id !== "string" || !id || ![...strings].some(([now, before]) => now !== before)) return;
      let size = 0;
      for (const [now, before] of strings) size += now.length + before.length;
      writtenSize += size - (written.get(id)?.size ?? 0);
      written.delete(id);
      written.set(id, { strings, size });
      for (const [oldest, { size: freed }] of written) {
        if (written.size <= WRITTEN_CALLS_MAX && writtenSize <= WRITTEN_CHARS_MAX) break;
        written.delete(oldest);
        writtenSize -= freed;
      }
    };

    // Earlier versions of OpenCode 2 keep rewritten args in tool history,
    // including failed calls: a call this process restored gets back the very
    // strings the model wrote, whatever their values look like, and while
    // paused too (as a failed call's error does, see redactError). For any
    // other call (OpenCode was started again), the vault tells.
    // Redact that history immediately before it is sent to the model: for a
    // turn (`context`), and for the requests OpenCode makes of the same
    // history by itself (a compaction's summary, a title). The
    // messages are AI-SDK shaped: tool history lives in `tool-call` /
    // `tool-result` content parts, mutated in place. A user message carries the
    // files @-attached to it (as text, or as a text data URL): those never went
    // through the prompt hook, which only saw their names.
    // Never throws: what cannot be scanned is withheld part by part.
    const redactHistory = async (event: any): Promise<void> => {
      const messages: Array<{ role?: unknown; content?: unknown }> = Array.isArray(event?.messages) ? event.messages : [];
      for (const message of messages) {
        for (const part of Array.isArray(message?.content) ? (message.content as any[]) : []) {
          const strings = part?.type === "tool-call" ? written.get(String(part.id ?? part.toolCallId))?.strings : undefined;
          if (!strings) continue;
          try {
            mutateStringsInPlace(part, (s) => strings.get(s) ?? s);
          } catch {
            // Not writable in place: withheld below.
          }
        }
      }
      let off = false;
      try {
        off = isOff(event?.sessionID);
      } catch {
        // The pause cannot be read: the history is redacted.
      }
      if (off) return;
      // One config, vault and budget per call.
      let redact: ((s: string) => string) | undefined;
      let numbers: KnownValue[] = [];
      for (const message of messages) {
        for (const part of Array.isArray(message?.content) ? (message.content as any[]) : []) {
          const tool = part?.type === "tool-call" || part?.type === "tool-result";
          const user = message?.role === "user" && (part?.type === "text" || part?.type === "file");
          if (!tool && !user) continue;
          // Text sent with [allow-secret] stays as the user typed it.
          if (user && bypassed.has(String(part?.text))) continue;
          try {
            if (!redact) {
              const { allowlist } = loadConfig(cwd);
              const vault = maskingVault();
              // Values masked before (a file a write restored them into, inlined by an @mention): their placeholders first.
              const known = knownSensitiveValues(vault, allowlist);
              const until = performance.now() + SCAN_DEADLINE_MS / 4;
              numbers = restoredNumbers(vault);
              const rules = eventRedactor(vault, "opencode:history", allowlist);
              redact = remembered(allowlist, known.length > 0 ? (s: string) => rules(maskKnownValues(s, known, until)) : rules);
            }
            if (part.type === "tool-call" && numbers.length > 0)
              mutateStringsInPlace(
                part,
                (s) => s,
                (key, value) => (CALL_ID_KEYS.has(key) ? value : maskKnownValues(value, numbers)),
              );
            mutateStringsInPlace(part, redact);
          } catch {
            // The conversation goes on without what could not be scanned.
            try {
              withholdPart(part);
            } catch {
              // A part that cannot be rewritten either: OpenCode keeps it.
            }
          }
        }
      }
    };
    await ctx.session.hook("context", redactHistory);
    for (const name of ["compaction", "generate", "title"] as const) {
      try {
        await ctx.session.hook(name, redactHistory);
      } catch {
        // An OpenCode without that hook: the turn's own remains.
      }
    }

    // Screen the draft: off switch, scope, sensitive attachments, redaction.
    const screenPrompt = async (sessionID: unknown, parts: PromptPart[]): Promise<void> => {
      // A subagent's prompt is written by the model (the task tool feeds it
      // through the prompt hook): it is neither the session `secretgate
      // disable` should find, nor one allowed to switch secretgate off.
      const kind = await sessionKind(sessionID);
      try {
        if (kind !== "sub") recordSession(typeof sessionID === "string" ? sessionID : undefined, cwd);
      } catch {
        // Bookkeeping for `secretgate disable`: the prompt goes on without it.
      }
      // `/secretgate off` typed by the user pauses this session. OpenCode
      // has no user-facing hook message, so the confirmation rides along in
      // the prompt for the model to relay.
      const said = parts.find((p) => typedText(p) && promptDirective(String(p.text)));
      if (said && kind !== "root") {
        said.text = `${said.text}\n\n[secretgate: ignored an off-switch — this session could not be confirmed as your main session (a subagent prompt is written by the model). Run \`secretgate disable --session\` in a terminal instead]`;
      } else if (said) {
        let notice: string;
        try {
          notice = applyPromptDirective(promptDirective(String(said.text))!, typeof sessionID === "string" ? sessionID : undefined, cwd);
        } catch {
          notice = "secretgate: the off-switch could not be applied; run `secretgate disable --session` in a terminal instead";
        }
        said.text = `${said.text}\n\n[${notice}]`;
      }
      const { off, cfg } = stateFor(sessionID);
      const promptText = parts.map((part) => (typeof part?.text === "string" ? part.text : "")).join("\n");
      // A note that cannot be checked for the prompt's credentials loses its details.
      const safeReason = (reason: string, bare: string) => {
        try {
          return redactReason(promptText, reason, maskingVault(), SCAN_DEADLINE_MS);
        } catch {
          return bare;
        }
      };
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
            part.text = safeReason(`[secretgate: an attachment was removed — ${why}]`, "[secretgate: an attachment outside the project scope was removed]");
            continue;
          }
          if (typeof part.text === "string") {
            // A mention outside the scope is taken out of the text, with the reason.
            let text = part.text;
            for (const v of promptScopeViolations(cfg.scopes, part.text, cwd))
              text = withholdMention(
                text,
                v.raw,
                safeReason(`[secretgate withheld @${v.raw}: ${v.reason}]`, "[secretgate withheld a mention outside the project scope]"),
              );
            part.text = text;
          }
        }
      }
      if (off) return;
      // An attached sensitive file (an @mention), or a file one was copied
      // to, is replaced by its content, every value in it masked (sensitive
      // mode), or by a note when it cannot be masked; test fixtures are
      // exempt, as for the read tool.
      const budget: AttachmentBudget = { deadline: performance.now() + SCAN_DEADLINE_MS, left: SCAN_CAP };
      for (const part of parts) {
        const path = part && typeof part === "object" && part.type === "file" ? attachedPath(part) : undefined;
        if (path && (sensitivePathMatch(path, cfg.allowlist, cwd) || isSensitiveCopy(canonical(path)))) {
          for (const key of ["url", "filename", "mime"] as const) delete part[key];
          part.type = "text";
          const masked = maskedAttachment(path, cfg.allowlist, budget);
          part.text =
            masked === undefined
              ? safeReason(
                  `[secretgate: an attachment was removed — '${path}' looks sensitive and could not be masked; reference its values as env vars instead]`,
                  "[secretgate: a sensitive attachment was removed]",
                )
              : `${safeReason(`[secretgate: '${path}' looks sensitive; its content follows, every value masked]`, "[secretgate: a sensitive attachment follows, every value masked]")}\n${masked}`;
        }
      }
      // [allow-secret] exempts only what the user typed — never attached file
      // content, which could otherwise carry the tag itself.
      const bypass = parts.some((p) => typedText(p) && String(p.text).includes(ALLOW_TAG));
      if (bypass) {
        for (const p of parts) if (typedText(p)) bypassed.add(String(p.text));
        if (bypassed.size > 64) bypassed.delete(bypassed.values().next().value!);
      }
      let mapped: Array<string | undefined>;
      try {
        const vault = maskingVault();
        const rules = eventRedactor(vault, "opencode:prompt", cfg.allowlist, undefined, UNSCANNED_PROMPT_NOTICE);
        // A value masked before, typed again or in an attached file: its placeholder, whatever the rules make of it.
        const known = knownSensitiveValues(vault, cfg.allowlist);
        const until = performance.now() + SCAN_DEADLINE_MS / 4;
        const redact = (text: string): string => rules(maskKnownValues(text, known, until));
        mapped = parts.map((part) => (typeof part?.text === "string" && !(bypass && typedText(part)) ? redact(part.text) : undefined));
      } catch {
        // Nothing could be masked (a storage error): what would have been
        // scanned is withheld, and the prompt still goes.
        mapped = parts.map((part) => (typeof part?.text === "string" && !(bypass && typedText(part)) ? UNSCANNED_PROMPT_NOTICE : undefined));
      }
      parts.forEach((part, i) => {
        if (mapped[i] !== undefined) part.text = mapped[i];
      });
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
    const canSpawn = (): boolean => !!scrubber && [scrubber.file, ...scrubber.args].every((p) => !isAbsolute(p) || existsSync(p));
    const scrub = (job: Job | undefined): void => {
      if (!job || disposed) return;
      if (!scrubber || !canSpawn()) {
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
        // The detached pass goes over OpenCode's log again a little later:
        // OpenCode writes its log out only about once a second (see
        // settleOpencodeLog).
        const child = spawn(scrubber.file, [...scrubber.args, "scrub-history", AUTO_PASS_FLAG, OPENCODE_LOG_SETTLE_FLAG], {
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
    // OpenCode's session loop waits for its idle hooks, and `opencode run`
    // stops this process a few milliseconds after its idle hook (measured on
    // 2.5.1: before any timer of SCRUB_DELAY_MS fires). So the detached
    // scrubber is started here at once, a spawn and nothing more; the hook
    // never waits for it. Without one, the in-process pass is only scheduled,
    // and the hook returns at once.
    try {
      await ctx.session.hook("experimental.idle", (event) => {
        const job = jobFor(event?.sessionID);
        if (canSpawn()) scrub(job);
        else later(job);
      });
    } catch {
      // An OpenCode without the idle hook: the prompt hook's pass remains.
    }

    // Never throws: a prompt that cannot be screened goes with what could not
    // be checked withheld.
    await ctx.session.hook("prompt", async (event) => {
      try {
        await redactPrompt(event);
      } catch {
        withholdPrompt(event);
      } finally {
        // Asked for once the prompt's own directive (`/secretgate off`) applies.
        later(jobFor(event?.sessionID));
      }
    });

    // The prompt as it stands when screening failed: its text redacted with
    // the user's rules only (or withheld), its attachments, unchecked, removed.
    const withholdPrompt = (event: any): void => {
      try {
        const prompt = event?.prompt;
        if (!prompt || typeof prompt !== "object") return;
        if (typeof prompt.text === "string") {
          let text: string;
          try {
            text = eventRedactor(maskingVault(), "opencode:prompt", {}, undefined, UNSCANNED_PROMPT_NOTICE)(prompt.text);
          } catch {
            text = UNSCANNED_PROMPT_NOTICE;
          }
          if (Array.isArray(prompt.files) && prompt.files.length > 0) text = `${text}\n\n${UNSCREENED_ATTACHMENTS}`;
          prompt.text = text;
        }
        if (Array.isArray(prompt.files)) prompt.files = [];
      } catch {
        // A draft that cannot be rewritten: OpenCode sends it as it is.
      }
    };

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

    // What execute.before decided about a call, for its execute.after: the
    // call runs, and its result is masked or withheld. By the call's id when
    // the event has one, else the latest call of that tool in the session.
    const decisions = new Map<string, PreDecision>();
    const callKey = (event: any): string => {
      const id = event?.callID ?? event?.callId ?? event?.id;
      return typeof id === "string" && id ? `id\0${id}` : `tool\0${String(event?.sessionID ?? "")}\0${String(event?.tool ?? "").toLowerCase()}`;
    };

    const remember = (event: any, decision: PreDecision | undefined): void => {
      if (!decision) return;
      decisions.set(callKey(event), decision);
      // Bounded: a call whose result never comes is forgotten.
      if (decisions.size > 256) decisions.delete(decisions.keys().next().value!);
    };

    // The values each call got back in place of its placeholders, for a call
    // that fails: its error may quote them (a patch's lines the file does not
    // hold), and most are found by no rule.
    const restoredValues = new Map<string, KnownValue[]>();
    const rememberRestored = (event: any, lookup: (placeholder: string) => string | undefined, used: ReadonlySet<string>): void => {
      if (used.size === 0) return;
      const values = [...used].flatMap((placeholder) => {
        const secret = lookup(placeholder);
        return secret === undefined ? [] : [{ secret, placeholder }];
      });
      restoredValues.set(callKey(event), values);
      if (restoredValues.size > 256) restoredValues.delete(restoredValues.keys().next().value!);
    };

    // Never throws: a throw here would refuse the call. The call always runs;
    // what the policy decided is applied to its result.
    await ctx.tool.hook("execute.before", async (event) => {
      const tool = String(event?.tool ?? "").toLowerCase();
      const args: Record<string, any> = event?.input && typeof event.input === "object" ? event.input : {};
      let restoreBash = false;
      try {
        const { off, cfg } = stateFor(event?.sessionID);
        restoreBash = cfg.restoreBash === true;
        // Disabled: skip the secret checks, but keep the scope and keep restoring
        // placeholders so a disabled run never writes a dead SECRETGATE_ token.
        const call = extractToolCall(tool, args);
        const decision = preToolPolicy(call, cfg, cwd, { disabled: off });
        remember(event, decision);
        // What it copies a sensitive file to, and a write that restores
        // sensitive-mode placeholders (read before they are restored below).
        trackSensitiveCopies(decision, call, args, cwd, RESTORE_TOOLS.has(tool), tool);
      } catch {
        // What the call touches could not be checked: its output is masked as sensitive.
        remember(event, { action: "mask-output", reason: UNCHECKED_CALL });
      }
      // OpenCode 2 names its shell tool `shell`; `restoreBash` applies to it.
      // A file OpenCode loads into the model's context by itself (AGENTS.md)
      // keeps its placeholders: no hook would see that text again.
      if ((RESTORE_TOOLS.has(tool) || ((tool === "shell" || tool === "bash") && restoreBash)) && !writesHostLoaded(tool, args, cwd)) {
        try {
          const vault = new Vault();
          const used = new Set<string>();
          const place = isPatchTool(tool) ? patchLines : undefined;
          const lookup = vault.lookup();
          const strings = new Map<string, string>();
          mutateStringsInPlace(args, (s) => {
            const { text } = restorePlaceholders(s, vault, used, place);
            // Two strings that became one: the one with placeholders.
            if (text !== s || !strings.has(text)) strings.set(text, s);
            return text;
          });
          rememberRestored(event, lookup, used);
          if (used.size > 0) rememberWritten(event?.id ?? event?.callID ?? event?.callId, strings);
          // The values are on disk now: later results are looked through for them.
          vault.markRestored(used);
        } catch {
          // The vault cannot be read: the call runs with its placeholders.
        }
      }
    });

    // Never throws. OpenCode takes `event.result` and `event.error` back once
    // the hook returns, so whatever cannot be rewritten in place is replaced.
    await ctx.tool.hook("execute.after", async (event) => {
      if (!event || typeof event !== "object") return;
      const key = callKey(event);
      const decision = decisions.get(key);
      decisions.delete(key);
      const restored = restoredValues.get(key) ?? [];
      restoredValues.delete(key);
      const tool = String(event.tool ?? "").toLowerCase();
      if (event.status === "error") {
        redactError(event, tool, restored);
        return;
      }
      if (event.status !== "completed") return;
      const result = event.result;
      if (result === null || result === undefined) return;
      if (typeof result === "object") {
        screenResult(result, event, tool, decision, restored);
        return;
      }
      // Not a shape OpenCode 2 hands over: text is screened as one text part.
      if (typeof result !== "string") return;
      const holder: Record<string, any> = { content: [{ type: "text", text: result }] };
      screenResult(holder, event, tool, decision, restored);
      const content: unknown[] = Array.isArray(holder.content) ? holder.content : [];
      event.result = content.map((part: any) => (typeof part?.text === "string" ? part.text : "")).join("\n");
    });

    // `content` text parts are what the model reads, `output` is structured:
    // scope filters both; redaction reaches every nested string. A decision
    // the result shows no trace of (a warning, a masked read) rides along as
    // a note: a plugin has no other channel to the user or the model.
    const screenResult = (result: Record<string, any>, event: any, tool: string, decision: PreDecision | undefined, restored: readonly KnownValue[]): void => {
      try {
        const { off, cfg } = stateFor(event?.sessionID);
        const vault = maskingVault();
        const redact = off ? (s: string) => s : eventRedactor(vault, `opencode:${tool}`, cfg.allowlist);
        if (decision?.action === "withhold-output") {
          withholdInPlace(result, redact(`[secretgate withheld this tool output: ${decision.reason}]`));
          return;
        }
        const kind = extractToolCall(tool, event?.input).kind;
        if (cfg.scopes.length > 0 && (kind === "search" || kind === "list")) filterListingResult(cfg.scopes, result, cwd, kind === "search");
        // Values masked before and now on disk, back verbatim (a Read of a file a write restored them into, a copy's `git diff`): their placeholders first.
        // A command that only loaded a sensitive file into its environment: that file's values too.
        // The values restored into this very call: the model wrote placeholders, it gets placeholders back, while paused too.
        const mine = loadedValues(vault, [...restored.map((r) => r.placeholder), ...((!off && decision?.values) || [])]);
        const known = mergeKnown(off ? [] : knownSensitiveValues(vault, cfg.allowlist), mine);
        if (known.length > 0) {
          const until = performance.now() + SCAN_DEADLINE_MS / 4;
          mutateStringsInPlace(
            result,
            (s) => s,
            (k, v) => (STRUCTURAL_KEYS.has(k) ? v : maskKnownValues(v, known, until)),
          );
        }
        mutateStringsInPlace(result, redact);
        // A sensitive read: every value left in the result is masked too,
        // under its own deadline (this runs in OpenCode's process).
        if (decision?.action === "mask-output" && decision.values === undefined) {
          const deadline = performance.now() + SCAN_DEADLINE_MS;
          mutateStringsInPlace(
            result,
            (s) => s,
            (k, v) => (STRUCTURAL_KEYS.has(k) ? v : (maskSensitiveValues(v, vault, `opencode:${tool}`, deadline) ?? SENSITIVE_UNMASKABLE)),
          );
        }
        if (decision) addNote(result, redact(`[${decision.reason}]`));
      } catch {
        withholdResult(event, result);
      }
    };

    // A failed call's error reaches the model too: it is redacted in place.
    // The values restored into that very call go first, wherever they stand
    // and even while secretgate is off: the model wrote placeholders, it gets
    // placeholders back.
    const redactError = (event: any, tool: string, restored: readonly KnownValue[]): void => {
      try {
        const error = event.error;
        if (!error || typeof error !== "object") return;
        const { off, cfg } = stateFor(event.sessionID);
        const rules = off ? undefined : eventRedactor(maskingVault(), `opencode:${tool}`, cfg.allowlist);
        const redact = (s: string): string => {
          const text = maskRestored(s, restored);
          return rules ? rules(text) : text;
        };
        if (typeof error.message === "string") {
          const message = redact(error.message);
          if (message !== error.message) error.message = message;
        }
        if (error.metadata && typeof error.metadata === "object") mutateStringsInPlace(error.metadata, redact);
      } catch {
        // The error stays as OpenCode made it; the context hook redacts it
        // before it is sent to the model.
      }
    };
  },
};

// `text` with each of these values back to its placeholder, a word's part or
// not; a value over several lines, each of its lines too: an error quotes the
// one it stopped at.
function maskRestored(text: string, values: readonly KnownValue[]): string {
  const pieces = values.flatMap(({ secret, placeholder }) => [
    { secret, placeholder },
    ...(secret.includes("\n") ? secret.split(/\r?\n/).flatMap((line) => (line.trim().length >= 8 ? [{ secret: line.trim(), placeholder }] : [])) : []),
  ]);
  pieces.sort((a, b) => b.secret.length - a.secret.length);
  let out = text;
  for (const { secret, placeholder } of pieces) if (secret.length >= 3) out = out.replaceAll(secret, () => placeholder);
  return out;
}

// A tool result's note, after what the model reads.
function addNote(result: Record<string, any>, note: string): void {
  if (Array.isArray(result.content)) result.content.push({ type: "text", text: note });
  else if (typeof result.output === "string") result.output = `${result.output}\n${note}`;
}

// A result that could not be screened: only a notice is left, `output`'s
// type kept for consumers of the structured result.
function withholdResult(event: any, result: Record<string, any>): void {
  try {
    const output = result.output;
    for (const key of Object.keys(result)) delete result[key];
    result.content = [{ type: "text", text: WITHHELD }];
    result.output = Array.isArray(output) ? [] : output && typeof output === "object" ? {} : WITHHELD;
    result.metadata = {};
  } catch {
    // A result that cannot be rewritten in place is replaced whole.
    if (event?.result === result) event.result = { content: [{ type: "text", text: WITHHELD }] };
  }
}

export default SecretgatePlugin;
