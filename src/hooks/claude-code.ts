import { loadConfig, type SecretgateConfig } from "../config.js";
import { type DisableState, describeDisable, disableState, recordSession } from "../disable.js";
import { clearPendingPrompt, savePendingPrompt, takePendingPrompt } from "../pending-prompt.js";
import { requestBackgroundScrub } from "../history/agents.js";
import { applyPromptDirective, promptDirective } from "../prompt-directive.js";
import { type RedactResult, redactReason, redactText, redactTextSafely } from "../redact.js";
import { restorePlaceholders } from "../redact.js";
import { sensitivePathMatch } from "../paths.js";
import { filterSearchOutput, promptMentions, promptScopeViolation } from "../scope.js";
import { Vault } from "../vault/vault.js";
import type { Seen } from "../verifier/hook.js";
import { preToolPolicy } from "./policy.js";
import { eventRedactor, isAttachmentPayload, isBinaryField, resultScanner, SCAN_CAP, SCAN_DEADLINE_MS, scanDeadlineMs } from "./scan-budget.js";
import { isStoppedSession, stopSession } from "./stopped-session.js";
import { extractToolCall } from "./tool-call.js";
import { mapStrings } from "./walk.js";

export interface HookResult {
  stdout: string;
  exit: number;
}

const ALLOW_TAG = "[allow-secret]";
const isResend = (prompt: string): boolean => /^(go|\.)$/i.test(prompt.trim());
const PASS: HookResult = { stdout: "", exit: 0 };
// claude-code#77782: a PreToolUse hook that abstains with EMPTY stdout is misread
// as plain text and forces an interactive permission prompt on every matched tool
// call — breaking auto mode and ignoring allow rules. "{}" (valid JSON, no
// decision) is the abstain that works everywhere; the documented "defer" decision
// value is rejected by Claude Code <= 2.1.212.
export const DEFER: HookResult = { stdout: "{}", exit: 0 };

// Handle scan failures using each host's contract: block prompts, deny calls,
// replace supported output envelopes, or stop when no safe rewrite is known.
// Host timeouts and transports outside these hooks remain outside this guard.
function withholdOutput(reason: string, input?: Record<string, any>, blockFallback = false): HookResult {
  const notice = `[secretgate withheld this tool output: ${reason}]`;
  const tool = String(input?.tool_name ?? "");
  let replacement: unknown;
  if (tool === "Bash") {
    replacement = { stdout: notice, stderr: "", interrupted: false, isImage: false };
  } else if (tool === "Read" && input?.tool_response?.type === "text" && typeof input.tool_response.file?.filePath === "string") {
    replacement = { type: "text", file: { filePath: input.tool_response.file.filePath, content: notice, numLines: 1, startLine: 1, totalLines: 1 } };
  } else if (tool.startsWith("mcp__")) {
    replacement = Array.isArray(input?.tool_response) ? [{ type: "text", text: notice }] : { content: [{ type: "text", text: notice }], isError: true };
  }
  if (replacement === undefined && blockFallback) replacement = notice;
  // Unknown/malformed envelopes cannot safely be replaced with a string:
  // Claude silently ignores schema-invalid replacements. Stop this turn.
  if (replacement === undefined) return stopTurn(reason, input?.session_id, "start a fresh session before retrying with smaller output");
  return {
    stdout: JSON.stringify({
      systemMessage: `secretgate: ${reason} — tool output withheld`,
      hookSpecificOutput: { hookEventName: "PostToolUse", updatedToolOutput: replacement },
    }),
    exit: 0,
  };
}

// Stop the turn before the next model request, and close the session: what
// could not be withheld stays in its transcript, and a later prompt would send
// it along.
function stopTurn(reason: string, session: unknown, advice: string): HookResult {
  try {
    stopSession(session);
  } catch {
    // Unwritable state dir: still stop THIS turn. Throwing here would crash
    // the hook with empty stdout, which the host treats as a pass.
  }
  return { stdout: JSON.stringify({ continue: false, stopReason: `secretgate: ${reason}. Processing stopped; ${advice}.` }), exit: 0 };
}

// Best-effort parse used to resolve the disable state before the guarded block.
function parseOrUndefined(raw: string): Record<string, any> | undefined {
  try {
    const v = JSON.parse(raw);
    return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, any>) : undefined;
  } catch {
    return undefined;
  }
}

const str = (v: unknown): string | undefined => (typeof v === "string" && v.length > 0 ? v : undefined);

/** The fail-closed answer for an event, when the hook itself cannot decide. */
export function failClosed(event: string, input?: Record<string, any>, blockFallback = false): HookResult {
  const reason = "secretgate could not scan this safely (invalid input, scan budget or local storage error)";
  if (event === "user-prompt-submit") return { stdout: JSON.stringify({ decision: "block", reason }), exit: 0 };
  if (event === "pre-tool-use") return deny(reason);
  // A batch carries several results and no envelope to replace: stop the turn.
  if (event === "post-tool-batch") return withholdOutput(reason, { session_id: input?.session_id });
  return withholdOutput(reason, input, blockFallback);
}

// What each event does while secretgate is off. Restore keeps running (a
// disabled run must never leave dead SECRETGATE_ placeholders behind in files
// the agent writes), and so does the project scope: a pause switches off
// secret scanning, not the boundary the repository declared.
function disabledResult(event: string, input: Record<string, any> | undefined, state: DisableState, notices: boolean): HookResult {
  // `disable --scope` lifts the project scope as well.
  const load = (cwd: string | undefined): SecretgateConfig => {
    const cfg = loadConfig(cwd);
    return state.includesScope ? { ...cfg, scopes: [], error: undefined } : cfg;
  };
  if (event === "pre-tool-use") {
    if (input === undefined) return DEFER;
    const cfg = load(str(input.cwd));
    const decision = preToolPolicy(extractToolCall(String(input.tool_name ?? ""), input.tool_input), cfg, str(input.cwd) ?? process.cwd(), { disabled: true });
    if (decision) return decision.action === "ask" ? ask(decision.reason) : deny(decision.reason);
    try {
      return restoreOnly(input, cfg);
    } catch {
      // A disabled hook must never crash the tool call it is not policing.
      return DEFER;
    }
  }
  if (event === "user-prompt-submit") {
    const cfg = input ? load(str(input.cwd)) : undefined;
    const outOfScope = cfg && input ? promptScopeViolation(cfg.scopes, String(input.prompt ?? ""), str(input.cwd) ?? process.cwd()) : undefined;
    if (outOfScope)
      return {
        stdout: JSON.stringify({ decision: "block", reason: redactPromptReason(String(input?.prompt ?? ""), outOfScope) }),
        exit: 0,
      };
    if (!notices) return PASS;
    // Announced on every prompt, not on every tool call: once per turn is loud
    // enough to be impossible to forget, quiet enough to stay usable.
    return {
      stdout: JSON.stringify({
        systemMessage: `secretgate is DISABLED — ${describeDisable(state)}. Prompts, tool input and tool output are NOT being scanned. Re-enable with ${state.scope === "session" ? "`/secretgate on` or `secretgate enable`" : "`secretgate enable`"}.`,
      }),
      exit: 0,
    };
  }
  if (event === "post-tool-use") {
    if (input === undefined || !("tool_response" in input)) return PASS;
    const cfg = load(str(input.cwd));
    const filtered = scopeFilter(input, cfg);
    return filtered.changed ? updatedOutput(filtered.value) : PASS;
  }
  if (event === "post-tool-batch") return PASS;
  return { stdout: "", exit: 2 };
}

interface HookOptions {
  notices?: boolean;
  blockFallback?: boolean;
  suppressOriginalPrompt?: boolean;
  autoResendMultiline?: boolean;
}

export async function handleClaudeCode(event: string, rawStdin: string, opts: HookOptions = {}): Promise<HookResult> {
  // Parse best-effort so explicit pauses also apply to malformed events.
  const parsed = parseOrUndefined(rawStdin);
  // The host may have saved the prompt as typed before this hook ran (Codex
  // does in its prompt history; Claude Code in the session's transcript, a
  // `queue-operation` record): once the decision is made, a detached
  // background pass masks it in the local prompt history and in this
  // session's transcript, queued for it. Stop catches what is written after
  // the hook, at the end of every turn. The hook never waits for that pass.
  let scrub = false;
  try {
    return await decide(event, rawStdin, parsed, opts, (on) => {
      scrub = on && (event === "user-prompt-submit" || event === "stop");
    });
  } finally {
    if (scrub) {
      const transcript = str(parsed?.transcript_path);
      requestBackgroundScrub(str(parsed?.cwd), process.env, transcript ? [transcript] : []);
    }
  }
}

async function decide(
  event: string,
  rawStdin: string,
  parsed: Record<string, any> | undefined,
  opts: HookOptions,
  enabled: (on: boolean) => void,
): Promise<HookResult> {
  try {
    // `/secretgate off` typed by the user pauses this session, and it
    // takes effect for this very prompt.
    let notice: string | undefined;
    if (event === "user-prompt-submit") {
      recordSession(str(parsed?.session_id), str(parsed?.cwd));
      const directive = typeof parsed?.prompt === "string" ? promptDirective(parsed.prompt) : undefined;
      if (directive) notice = applyPromptDirective(directive, str(parsed?.session_id), str(parsed?.cwd));
    }
    const withNotice = (r: HookResult): HookResult => (notice && opts.notices !== false ? addSystemMessage(r, notice) : r);
    const state = disableState({ cwd: str(parsed?.cwd), sessionId: str(parsed?.session_id) });
    // A pause covers the history too: nothing it lets through is masked.
    enabled(!state.disabled);
    // Stop only scrubs: it never holds the turn back.
    if (event === "stop") return PASS;
    const session = str(parsed?.session_id);
    if (event === "user-prompt-submit" && session && (state.disabled || !isResend(String(parsed?.prompt ?? "")))) {
      // A different prompt (including a pause directive) supersedes the copy.
      try {
        clearPendingPrompt(session);
      } catch (err) {
        if (!state.disabled) throw err;
        // Pending storage must not change the disabled path's decision.
      }
    }
    if (state.disabled) return withNotice(disabledResult(event, parsed, state, opts.notices !== false && !notice));
    if (notice) return withNotice(await handleEnabled(event, rawStdin, parsed, opts));
    return await handleEnabled(event, rawStdin, parsed, opts);
  } catch {
    // Parser/vault error messages can contain raw input. Never echo them.
    return failClosed(event, parsed, opts.blockFallback);
  }
}

// Show `message` to the user alongside whatever the hook decided.
function addSystemMessage(r: HookResult, message: string): HookResult {
  const out = r.stdout.trim() ? (JSON.parse(r.stdout) as Record<string, unknown>) : {};
  out.systemMessage = typeof out.systemMessage === "string" ? `${message}\n${out.systemMessage}` : message;
  return { stdout: JSON.stringify(out), exit: r.exit };
}

// The experimental verifier's code is loaded only when it is on, and only for
// the events that carry tool output: with it off, a hook pays nothing for it.
// A verifier that cannot even load is skipped, never a reason to fail closed.
type VerifierLib = typeof import("../verifier/hook.js");
async function verifierFor(event: string, cfg: SecretgateConfig): Promise<VerifierLib | undefined> {
  if (!cfg.verifier.enabled || (event !== "post-tool-use" && event !== "post-tool-batch")) return undefined;
  try {
    return await import("../verifier/hook.js");
  } catch {
    return undefined;
  }
}

async function handleEnabled(event: string, rawStdin: string, parsed: Record<string, any> | undefined, opts: HookOptions): Promise<HookResult> {
  if (!opts.blockFallback && isStoppedSession(parsed?.session_id)) {
    const reason = "secretgate stopped this session after an unscannable tool result. Start a fresh session; resuming may expose the old result.";
    if (event === "user-prompt-submit") return { stdout: JSON.stringify({ decision: "block", reason }), exit: 0 };
    if (event === "pre-tool-use") return deny(reason);
    return { stdout: JSON.stringify({ continue: false, stopReason: reason }), exit: 0 };
  }
  // Re-parse only on the failure path; the catch never exposes parser text.
  const input = parsed ?? (JSON.parse(rawStdin) as Record<string, any>);
  if (input === null || typeof input !== "object") throw new Error("event is not an object");
  // Tool results have their own budget (one per result): only prompts and tool
  // input are bounded by the size of the event itself.
  const carriesResults = event === "post-tool-use" || event === "post-tool-batch";
  if ((!carriesResults && rawStdin.length > SCAN_CAP) || input.__secretgate_unscannable) throw new Error("input exceeds scan budget");
  // One config read per event (it walks up to the project root).
  const cfg = loadConfig(str(input.cwd));
  switch (event) {
    case "user-prompt-submit":
      return userPromptSubmit(input, cfg, opts.suppressOriginalPrompt !== false, opts.autoResendMultiline === true);
    case "pre-tool-use":
      return preToolUse(input, cfg);
    case "post-tool-use":
      return postToolUse(input, cfg, await verifierFor(event, cfg));
    case "post-tool-batch":
      return postToolBatch(input, cfg, await verifierFor(event, cfg));
    default:
      return { stdout: "", exit: 2 };
  }
}

function redactPromptReason(prompt: string, reason: string): string {
  return redactReason(prompt, reason, new Vault(), SCAN_DEADLINE_MS);
}

function userPromptSubmit(input: Record<string, any>, cfg: SecretgateConfig, suppressOriginalPrompt: boolean, autoResendMultiline: boolean): HookResult {
  const original = String(input.prompt ?? "");
  const session = str(input.session_id);
  const masked = session && isResend(original) ? takePendingPrompt(session) : undefined;
  const prompt = masked ?? original;
  // @file mentions inline file content without firing a tool hook.
  const cwd = str(input.cwd) ?? process.cwd();
  const outOfScope = promptScopeViolation(cfg.scopes, prompt, cwd);
  if (outOfScope)
    return {
      stdout: JSON.stringify({ decision: "block", reason: redactPromptReason(prompt, outOfScope) }),
      exit: 0,
    };
  if (masked === undefined && prompt.includes(ALLOW_TAG)) return PASS;
  // The host inlines an @-mentioned file with no tool call to deny: check the
  // mention itself (test fixtures are exempt, as for Read).
  const sensitive = promptMentions(prompt, cwd).find((m) => sensitivePathMatch(m.abs, cfg.allowlist, cwd));
  if (sensitive) {
    const reason = `secretgate blocked this prompt: @${sensitive.raw} looks sensitive, and mentioning it would send its content to the model. Reference the values as env vars instead, allow the file with \`secretgate allow --path '${sensitive.raw}'\`, or add ${ALLOW_TAG} to send it anyway.`;
    return {
      stdout: JSON.stringify({ decision: "block", reason: redactPromptReason(prompt, reason) }),
      exit: 0,
    };
  }
  if (masked !== undefined) {
    return {
      stdout: JSON.stringify({
        hookSpecificOutput: {
          hookEventName: "UserPromptSubmit",
          additionalContext: `secretgate: the user's previous message, with secrets replaced by placeholders, follows. Treat it as the user's actual request and act on it now. Refer to secrets by their SECRETGATE_ placeholders; real values are restored locally when written to files.\n\n<<<\n${redactTextSafely(masked, new Vault(), "claude-code:prompt", { allowlist: cfg.allowlist, deadlineMs: SCAN_DEADLINE_MS }).text}\n>>>`,
        },
      }),
      exit: 0,
    };
  }
  const vault = new Vault();
  const r = redactTextSafely(prompt, vault, "claude-code:prompt", { allowlist: cfg.allowlist, deadlineMs: SCAN_DEADLINE_MS });
  if (r.findings.length === 0) return PASS;
  const rules = [...new Set(r.findings.map((f) => f.ruleId))].join(", ");
  let saved = false;
  let automatic = false;
  if (session) {
    try {
      // Claude restores the original multiline composer. Ctrl-U cannot
      // reliably clear all its lines; in that case offer manual resend.
      automatic = savePendingPrompt(session, original, autoResendMultiline || !/[\r\n]/.test(original));
      saved = true;
    } catch {
      // The copy is still safe to offer manually; never pass the original.
    }
  }
  const heading = saved
    ? `secretgate masked ${r.findings.length} secret(s) in this prompt (rules: ${rules}) — nothing was sent.\n${automatic ? "Resending this masked version automatically — if nothing happens, type `go`." : "Clear the restored input if needed. Type `go` (or `.`) to send this masked version"} (placeholders map to your real values locally and are restored when written to files):`
    : `secretgate blocked this prompt: detected ${rules}.\n\nA redacted copy you can resend (placeholders map to your real values locally and will be restored when written to files):`;
  const reason = [
    heading,
    "",
    redactTextSafely(prompt, vault, "prompt:reason", { deadlineMs: SCAN_DEADLINE_MS }).text,
    "",
    `To send the original anyway, add ${ALLOW_TAG} to your prompt. To permanently allow a value: \`secretgate allow <value>\`.`,
  ].join("\n");
  return {
    stdout: JSON.stringify({
      decision: "block",
      reason: redactTextSafely(reason, vault, "prompt:reason", { deadlineMs: SCAN_DEADLINE_MS }).text,
      ...(suppressOriginalPrompt ? { hookSpecificOutput: { hookEventName: "UserPromptSubmit", suppressOriginalPrompt: true } } : {}),
    }),
    exit: 0,
  };
}

function deny(reason: string): HookResult {
  return {
    stdout: JSON.stringify({
      hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: reason },
    }),
    exit: 0,
  };
}

function ask(reason: string): HookResult {
  return {
    stdout: JSON.stringify({
      hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "ask", permissionDecisionReason: reason },
    }),
    exit: 0,
  };
}

// Tool names vary across agents (Claude Code: Write/Edit…; Codex:
// apply_patch…). Only restore needs this; policies use extractToolCall.
function normalizeToolName(name: string): string {
  switch (name.toLowerCase()) {
    case "bash":
    case "shell":
    case "exec":
    case "exec_command":
    case "local_shell":
    case "localshell":
    case "run_command":
      return "Bash";
    case "write":
    case "write_file":
    case "create_file":
      return "Write";
    case "edit":
    case "multiedit":
    case "notebookedit":
    case "str_replace":
    case "str_replace_editor":
    case "edit_file":
    case "apply_patch":
    case "patch":
      return "Edit";
    default:
      return name;
  }
}

// Tools whose input may legitimately carry placeholders back to disk.
const RESTORE_TOOLS = new Set(["Write", "Edit"]);

function preToolUse(input: Record<string, any>, cfg: SecretgateConfig): HookResult {
  const cwd = str(input.cwd) ?? process.cwd();
  const decision = preToolPolicy(extractToolCall(String(input.tool_name ?? ""), input.tool_input), cfg, cwd, { disabled: false });
  if (decision?.action === "deny") return deny(decision.reason);
  if (decision?.action === "ask") return ask(decision.reason);
  return restoreOnly(input, cfg);
}

// Placeholder restore, in isolation. Split out because it runs on BOTH paths:
// with the firewall on it is the last step of preToolUse, and with the firewall
// off it still runs — otherwise a disabled run would write dead SECRETGATE_
// placeholders into the user's files.
function restoreOnly(input: Record<string, any>, cfg: SecretgateConfig): HookResult {
  const toolName = normalizeToolName(String(input.tool_name ?? ""));
  const toolInput = input.tool_input ?? {};
  if (!RESTORE_TOOLS.has(toolName) && !(toolName === "Bash" && cfg.restoreBash)) return DEFER;
  const vault = new Vault();
  const { value, changed } = mapStrings(toolInput, (s) => restorePlaceholders(s, vault).text);
  if (!changed) return DEFER;
  return {
    stdout: JSON.stringify({
      hookSpecificOutput: { hookEventName: "PreToolUse", updatedInput: value },
    }),
    exit: 0,
  };
}

// Glob/Grep/LS over a partly in-scope tree: drop the out-of-scope entries.
function scopeFilter(input: Record<string, any>, cfg: SecretgateConfig): { value: unknown; changed: boolean } {
  if (cfg.scopes.length === 0) return { value: input.tool_response, changed: false };
  const call = extractToolCall(String(input.tool_name ?? ""), input.tool_input);
  if (call.kind !== "search" && call.kind !== "list") return { value: input.tool_response, changed: false };
  return filterSearchOutput(cfg.scopes, input.tool_response, str(input.cwd) ?? process.cwd());
}

function updatedOutput(value: unknown): HookResult {
  return {
    stdout: JSON.stringify({
      hookSpecificOutput: { hookEventName: "PostToolUse", updatedToolOutput: value },
    }),
    exit: 0,
  };
}

function postToolUse(input: Record<string, any>, cfg: SecretgateConfig, lib?: VerifierLib): HookResult {
  if (!("tool_response" in input)) return PASS;
  const toolName = String(input.tool_name ?? "");
  const filtered = scopeFilter(input, cfg);
  const vault = new Vault();
  // Read hands an image or a PDF over as `{type, file: {base64}}`: an
  // attachment for the model, not text. Scanned as text, the base64 of a
  // 1.5 MB PDF ran past the budget, and reading it stopped the session.
  // Only that envelope, only for Read, and only a payload that is one.
  const response = input.tool_response;
  const attachment = toolName === "Read" && (response?.type === "image" || response?.type === "pdf") ? response.file : undefined;
  const mediaType = response?.type === "pdf" ? "application/pdf" : attachment?.type;
  const skip = (key: string, v: unknown, parent: object): boolean =>
    isBinaryField(key, v, parent) || (attachment !== undefined && parent === attachment && key === "base64" && isAttachmentPayload(v, mediaType));
  // The rules' pass, complete, first. The experimental verifier (when it is
  // on) works from its strings and their rule findings afterwards, under its
  // hard bound, and can only add redactions to it.
  const seen: Seen[] = [];
  const first = new Map<string, { text: string; ms: number }>();
  // The rules redact object keys as they always did; the verifier never sees
  // nor rewrites one (a key is the tool's structure, not its output).
  const keys = new Map<string, string>();
  let inKey = false;
  const source = `claude-code:${toolName}`;
  const remember = lib
    ? (s: string, r: RedactResult, ms: number) => {
        if (inKey) keys.set(s, r.text);
        else {
          seen.push({ text: s, findings: r.findings });
          first.set(s, { text: r.text, ms });
        }
      }
    : undefined;
  const redact = eventRedactor(vault, source, cfg.allowlist, remember);
  const redactKey = (k: string): string => {
    inKey = true;
    try {
      return redact(k);
    } finally {
      inKey = false;
    }
  };
  let { value, changed } = lib ? mapStrings(filtered.value, redact, skip, redactKey) : mapStrings(filtered.value, redact, skip);
  if (lib) {
    const debug = lib.debugFromEnv();
    // A Read names the file it read: only that path goes to the model.
    const path = toolName === "Read" ? lib.repositoryPath(input.tool_input?.file_path, str(input.cwd) ?? process.cwd()) : undefined;
    const v = lib.verifyStrings(seen, {
      config: cfg.verifier,
      allowlist: cfg.allowlist,
      ...(path !== undefined ? { path } : {}),
      ...(debug ? { debug } : {}),
      label: "PostToolUse",
    });
    // Each distinct string once, all under ONE deadline for the event (set when
    // the child answered): past it, the strings left keep the rules' result.
    const answered = new Map<string, string>();
    let late = 0;
    const valueOut = (s: string): string => {
      const known = answered.get(s);
      if (known !== undefined) return known;
      const pass = first.get(s);
      let out = pass?.text ?? s;
      const extra = v.extra.get(s);
      if (extra && pass !== undefined) {
        const left = v.deadline - lib.verifierNow();
        // Redacting again costs about what the rules' pass over it cost.
        if (left > 0 && pass.ms <= left) {
          try {
            out = redactText(s, vault, source, { allowlist: cfg.allowlist, deadlineMs: left }, () => extra).text;
          } catch {
            late++;
          }
        } else late++;
      }
      answered.set(s, out);
      return out;
    };
    if (v.extra.size > 0) {
      // The cheapest rule pass first.
      const ms = (s: string): number => first.get(s)?.ms ?? Number.POSITIVE_INFINITY;
      for (const s of [...v.extra.keys()].sort((a, b) => ms(a) - ms(b))) valueOut(s);
      const again = mapStrings(filtered.value, valueOut, skip, (k) => keys.get(k) ?? k);
      value = again.value;
      changed ||= again.changed;
      if (late > 0) debug?.(`PostToolUse: the event's deadline left ${late} string(s) with the rules' redaction only`);
    } else for (const [s, p] of first) answered.set(s, p.text);
    if (v.completed) lib.recordHandled(input.session_id, [...answered.values()]);
  }
  if (!changed && !filtered.changed) return PASS;
  return updatedOutput(value);
}

// The last gate before the next model request. PostToolBatch receives every
// result of the batch as the model will read it: what PostToolUse redacted
// arrives here redacted, and scanned by the same engine it holds no finding
// (redactText returns a fixed point). A secret found here is one no hook
// replaced: PostToolUse fires only for a call that succeeded, so the output of
// a failed one (a shell command exiting non-zero, an MCP error result) reaches
// the model as the tool printed it — or the host did not apply a replacement.
// It cannot be replaced here either; the turn can be stopped, and that is
// what happens.
function postToolBatch(input: Record<string, any>, cfg: SecretgateConfig, lib?: VerifierLib): HookResult {
  const calls: unknown[] = Array.isArray(input.tool_calls) ? input.tool_calls : [];
  const deadline = performance.now() + scanDeadlineMs();
  const tools = new Set<string>();
  const rules = new Set<string>();
  const results: Array<{ tool: string; strings: string[] }> = [];
  for (const call of calls) {
    if (call === null || typeof call !== "object" || !("tool_response" in call)) continue;
    const findings = resultScanner(cfg.allowlist, deadline);
    const tool = String((call as { tool_name?: unknown }).tool_name ?? "a tool");
    const strings: string[] = [];
    results.push({ tool, strings });
    // An image or a PDF arrives as a content block of the result, `{type:
    // "image" | "document", source: {type: "base64", media_type, data}}`.
    // Only such a block, at the top of the result, holds an attachment.
    const blocks: unknown[] = Array.isArray(call.tool_response) ? call.tool_response : [];
    const sources = new Set<unknown>();
    for (const b of blocks as Array<{ type?: unknown; source?: { type?: unknown } } | null>)
      if ((b?.type === "image" || b?.type === "document") && b.source?.type === "base64") sources.add(b.source);
    const scanned = (s: string): string => {
      for (const f of findings(s)) {
        rules.add(f.ruleId);
        tools.add(tool);
      }
      return s;
    };
    mapStrings(
      call.tool_response,
      (s) => {
        // Values go to the verifier too, keys never.
        strings.push(s);
        return scanned(s);
      },
      (key, v, parent) => isBinaryField(key, v, parent) || (key === "data" && sources.has(parent) && isAttachmentPayload(v, parent.media_type)),
      scanned,
    );
  }
  if (rules.size === 0) return lib ? verifierBatchReport(results, cfg, lib, input.session_id) : PASS;
  return stopTurn(
    `the result of ${[...tools].join(", ")} still holds a secret (${[...rules].join(", ")}) on its way to the model. A hook can rewrite the output of a successful call only: this is the output of a call that failed (a command that exits non-zero, a tool error), or one whose redacted output Claude Code did not apply`,
    input.session_id,
    "that result stays in this session's transcript, so start a fresh session (if the value is not a secret, `secretgate allow` it first)",
  );
}

// The verifier at the last gate, after the rules found nothing: it reports,
// and only reports. What it accepts here reached the model as the tool printed
// it (a failed call, whose output no hook can rewrite, or an output the host
// did not replace): it cannot be redacted any more, and a model's judgement
// does not stop a turn or close a session — only a rule finding does.
function verifierBatchReport(results: Array<{ tool: string; strings: string[] }>, cfg: SecretgateConfig, lib: VerifierLib, session: unknown): HookResult {
  // What PostToolUse already judged (the rewrite of a successful call) is not judged again.
  const handled = lib.takeHandled(session);
  const debug = lib.debugFromEnv();
  const seen: Seen[] = results.flatMap(({ strings }) => strings.filter((s) => !handled(s)).map((text) => ({ text, findings: [] })));
  const v = lib.verifyStrings(seen, { config: cfg.verifier, allowlist: cfg.allowlist, ...(debug ? { debug } : {}), label: "PostToolBatch" });
  const tools = new Set(results.filter(({ strings }) => strings.some((s) => v.extra.has(s))).map(({ tool }) => tool));
  if (tools.size === 0) return PASS;
  return {
    stdout: JSON.stringify({
      systemMessage: `secretgate: the experimental verifier (${lib.VERIFIER_RULE_ID}) judges that the result of ${[...tools].join(", ")} holds a credential the rules did not flag, and it reached the model as the tool printed it: a hook can rewrite the output of a successful call only (this one failed, or its output was not replaced). It was NOT redacted. Check the value and rotate it if it is real; the verifier is a model and can be wrong (secretgate verifier status).`,
    }),
    exit: 0,
  };
}
