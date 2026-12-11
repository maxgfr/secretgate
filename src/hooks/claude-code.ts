import { existsSync, readFileSync, rmSync, statSync } from "node:fs";
import { join } from "node:path";
import { loadConfig, type SecretgateConfig } from "../config.js";
import { type DisableState, describeDisable, disableState, recordSession } from "../disable.js";
import { ScanBudgetError } from "../engine/scanner.js";
import { clearPendingPrompt, savePendingPrompt, takePendingCopy, takePendingPrompt } from "../pending-prompt.js";
import { requestBackgroundScrub } from "../history/agents.js";
import { applyPromptDirective, promptDirective } from "../prompt-directive.js";
import {
  detectWindows,
  expandCopies,
  maskSensitiveText,
  maskSensitiveValues,
  type RedactResult,
  RedactionUnsettledError,
  redactText,
  redactTextSafely,
  redactTextWindowed,
  restorePlaceholders,
  WINDOW_CHARS,
} from "../redact.js";
import { sensitivePathMatch } from "../paths.js";
import { filterSearchOutput, promptMentions, promptScopeViolations } from "../scope.js";
import { defaultVaultHome, Vault } from "../vault/vault.js";
import type { Seen } from "../verifier/hook.js";
import { type PreDecision, preToolPolicy } from "./policy.js";
import {
  eventRedactor,
  isAttachmentPayload,
  isBinaryField,
  resultScanner,
  SCAN_CAP,
  SCAN_DEADLINE_MS,
  scanDeadlineMs,
  UNSCANNED_PROMPT_NOTICE,
} from "./scan-budget.js";
import { isWrapped, maskerCommand, maskerInvocation, wrapBashCommand, wrapShellInput } from "./bash-mask.js";
import { saveTaskDecision, saveToolDecision, takeToolDecision, taskDecision } from "./tool-decisions.js";
import { extractToolCall } from "./tool-call.js";
import { mapStrings } from "./walk.js";

export interface HookResult {
  stdout: string;
  exit: number;
}

// secretgate never stops the agent. It masks (vault placeholders) or
// withholds by REPLACING output, and the agent always goes on: no hook here
// ends a turn or a session, nor refuses a tool call. The one refusal left is a
// prompt that cannot go as typed — the host can rewrite neither a prompt nor
// the files it inlines for an @mention: one the user typed with a secret in
// it, one that mentions a sensitive file with values or a file outside the
// project scope, one that could not be read or scanned whole. It is held back
// and a masked copy is sent in its place (the pending-prompt resend, automatic
// under `secretgate run`). A prompt the host wrote is never held back.

const ALLOW_TAG = "[allow-secret]";
const isResend = (prompt: string): boolean => /^(go|\.)$/i.test(prompt.trim());
const PASS: HookResult = { stdout: "", exit: 0 };
// claude-code#77782: a PreToolUse hook that abstains with EMPTY stdout is misread
// as plain text and forces an interactive permission prompt on every matched tool
// call — breaking auto mode and ignoring allow rules. "{}" (valid JSON, no
// decision) is the abstain that works everywhere; the documented "defer" decision
// value is rejected by Claude Code <= 2.1.212.
export const DEFER: HookResult = { stdout: "{}", exit: 0 };

const FAIL_REASON = "secretgate could not scan this safely (invalid input, scan budget or local storage error)";

// Prompts the host writes itself, not the user: a background task's
// completion. Nobody can retype or resend one, so it is never blocked. Only
// one as Claude Code writes it (2.1.345) counts: ONE `<task-notification>`
// element (after an optional `[…]` stamp), `<task-id>` first, then known
// children one per line, and nothing typed around it. Text that merely starts
// with the tag (a notification pasted from a log, with a token after it) is a
// prompt like any other. The hook is not told who wrote a prompt: a user who
// types a well-formed notification by hand is taken at their word.
const HOST_NOTIFICATION_CHILDREN = new Set(["task-id", "tool-use-id", "task-type", "output-file", "status", "summary", "result", "usage", "event", "worktree"]);
const CLOSE_NOTIFICATION = "</task-notification>";

/** Is this prompt one the host generated (not typed by the user)? */
export function isHostGeneratedPrompt(prompt: string): boolean {
  const head = /^\s*(?:\[[^\]\n]{1,80}\][ \t]*)?<task-notification>\n/.exec(prompt);
  if (!head) return false;
  const whole = prompt.trimEnd();
  if (!whole.endsWith(CLOSE_NOTIFICATION)) return false;
  const body = whole.slice(head[0].length, whole.length - CLOSE_NOTIFICATION.length);
  if (body.includes("<task-notification>") || body.includes(CLOSE_NOTIFICATION)) return false;
  let at = 0;
  let children = 0;
  while (at < body.length) {
    const open = /^<([a-z][a-z-]*)>/.exec(body.slice(at, at + 64));
    if (!open || !HOST_NOTIFICATION_CHILDREN.has(open[1]!) || (children === 0 && open[1] !== "task-id")) return false;
    const close = `</${open[1]}>`;
    // A result is free text, `</result>` included: it ends at the last one.
    const end = open[1] === "result" ? body.lastIndexOf(close) : body.indexOf(close, at + open[0].length);
    if (end < at + open[0].length) return false;
    at = end + close.length;
    children++;
    if (body[at] === "\n") at++;
    else if (at < body.length) return false;
  }
  return children > 0;
}

// secretgate <= 1.12.1 closed a session for good after an output it could not
// replace, and kept that in `stopped-sessions/`: every later prompt of the
// session was refused. Nothing reads it any more; removing it is cheap, and
// leaves nothing behind that an older pinned hook could still act on.
function purgeStoppedSessions(): void {
  try {
    const dir = join(defaultVaultHome(), "stopped-sessions");
    if (existsSync(dir)) rmSync(dir, { recursive: true, force: true });
  } catch {
    // Housekeeping: the next hook retries.
  }
}

const sg = (reason: string): string => (reason.startsWith("secretgate") ? reason : `secretgate: ${reason}`);

// Keys that hold an envelope's structure, not output (a content block's
// `type`, a Read's `filePath`, an Agent result's `status`): a replaced output
// keeps them, or the host rejects the envelope — and then ignores it, letting
// the original through.
// Enum-typed fields too (Grep's `mode`, a notebook cell's `cellType`): the
// note is not one of their values.
const STRUCTURAL_KEYS = new Set([
  "type",
  "mimeType",
  "mime",
  "media_type",
  "mediaType",
  "encoding",
  "role",
  "status",
  "filePath",
  "file_path",
  "mode",
  "cellType",
  "cell_type",
  "output_type",
  "language",
  "kind",
  "subtype",
  "id",
  "cell_id",
  "tool_use_id",
  "agentId",
  "taskId",
  "backgroundTaskId",
]);
const isStructural = (key: string, v: unknown): boolean => STRUCTURAL_KEYS.has(key) && typeof v === "string" && v.length <= 256;

// The tool's own envelope, every string in it replaced by `notice`: valid for
// any tool (Agent, WebFetch, MCP, an unknown one) because only values change.
// Built-in tools whose output shape the notice alone would break (Claude Code
// then ignores the replacement, and the original goes through) get their own
// shape: Grep in content mode with the note as its content, Glob with the
// note as its one name, a Read of an image or a PDF as a text read, a
// notebook's cell outputs dropped.
function withheldEnvelope(toolName: string, response: unknown, notice: string, toolInput?: Record<string, any>): unknown {
  // (Absent: the event was too large to be read whole, cli.ts.)
  if (typeof response === "string") return notice;
  if (response !== null && typeof response === "object" && !Array.isArray(response)) {
    const r = response as Record<string, any>;
    if (toolName === "Read" && r.type !== "text" && r.type !== "notebook")
      return {
        type: "text",
        file: { filePath: String(r.file?.filePath ?? toolInput?.file_path ?? ""), content: notice, numLines: 1, startLine: 1, totalLines: 1 },
      };
  }
  if (response !== null && typeof response === "object") {
    const mapped = mapStrings(
      response,
      () => notice,
      (key, v, parent) => isBinaryField(key, v, parent) || isStructural(key, v),
      (k) => k,
    ).value as Record<string, any>;
    if (Array.isArray(mapped)) return mapped;
    if (toolName === "Grep") return { ...mapped, mode: "content", content: notice, filenames: [], numFiles: 0, numLines: 1 };
    if (toolName === "Glob") return { ...mapped, filenames: [notice], numFiles: 1, truncated: false };
    if (toolName === "Read" && mapped.type === "notebook" && Array.isArray(mapped.file?.cells))
      return { ...mapped, file: { ...mapped.file, cells: mapped.file.cells.map((c: unknown) => (c && typeof c === "object" ? { ...c, outputs: [] } : c)) } };
    return mapped;
  }
  // No response at hand (too large to read whole): the envelopes known by shape.
  if (toolName === "Bash") return { stdout: notice, stderr: "", interrupted: false, isImage: false };
  if (toolName.startsWith("mcp__")) return { content: [{ type: "text", text: notice }], isError: true };
  // A subagent's result is its text content blocks.
  if (toolName === "Agent" || toolName === "Task") return { status: "completed", content: [{ type: "text", text: notice }] };
  // Any other tool: the note itself, the text the model reads.
  return notice;
}

function withholdOutput(reason: string, input?: Record<string, any>): HookResult {
  const notice = `[secretgate withheld this tool output: ${reason}]`;
  return updatedOutput(
    withheldEnvelope(String(input?.tool_name ?? ""), input?.tool_response, notice, input?.tool_input),
    `${sg(reason)} — tool output withheld`,
  );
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

/** The answer for an event when the hook itself cannot decide. It never stops the agent. */
export function failClosed(event: string, input?: Record<string, any>, blockFallback = false, opts: HookOptions = {}): HookResult {
  switch (event) {
    case "user-prompt-submit":
      return promptFailure(input, opts);
    case "pre-tool-use":
      // The call runs; its output is masked as sensitive — not a write's:
      // its output is what the agent wrote.
      if (input && !writesFiles(input))
        try {
          saveToolDecision(input, { action: "mask-output", reason: "secretgate: this call could not be checked before it ran" });
        } catch {
          // Its output is still redacted as any other.
        }
      return blockFallback ? PASS : DEFER;
    case "post-tool-use":
      return withholdOutput(FAIL_REASON, input);
    case "post-tool-batch":
      return { stdout: JSON.stringify({ systemMessage: `${FAIL_REASON} — the results of this batch were not checked` }), exit: 0 };
    default:
      return PASS;
  }
}

// A prompt the hook could not handle (a storage error, an unreadable event).
// Typed text with a secret in it is still held back — without a copy to
// resend, since the copy could not be made. One whose scanned part holds no
// secret but whose rest could not be scanned in time goes the way of any held
// copy: the scanned part, the rest withheld, resent by itself. Anything else
// goes as it is.
function promptFailure(input: Record<string, any> | undefined, opts: HookOptions): HookResult {
  const prompt = typeof input?.prompt === "string" ? input.prompt : undefined;
  if (prompt === undefined) {
    // Nothing of it could be read (cli.ts): there is no text to mask, nor to
    // hold back for. It goes, with a warning.
    if (input?.__secretgate_host_prompt)
      return {
        stdout: JSON.stringify({ systemMessage: "secretgate: a message from the agent host (a background task's notification) was too large to be scanned." }),
        exit: 0,
      };
    if (input?.__secretgate_unscannable)
      return { stdout: JSON.stringify({ systemMessage: "secretgate: this prompt was too large to be read, and was sent unscanned." }), exit: 0 };
    return PASS;
  }
  if (isHostGeneratedPrompt(prompt) || input?.__secretgate_host_prompt || prompt.includes(ALLOW_TAG)) return PASS;
  let allowlist: SecretgateConfig["allowlist"] = {};
  try {
    allowlist = loadConfig(str(input?.cwd)).allowlist;
  } catch {
    // The user's allowlist is not at hand: every finding counts.
  }
  let safeEnd = 0;
  let rules: string[] = [];
  try {
    const d = detectWindows(prompt, { allowlist }, performance.now() + scanDeadlineMs());
    safeEnd = d.safeEnd;
    rules = [...new Set(d.findings.map((f) => f.ruleId))];
  } catch {
    safeEnd = 0;
  }
  if (input?.__secretgate_prompt_truncated !== true && rules.length === 0 && safeEnd >= prompt.length) return PASS;
  if (rules.length > 0) {
    const reason = `secretgate blocked this prompt: detected ${rules.join(", ")}, and no masked copy could be saved (${FAIL_REASON}). Remove the secret and send it again, or add ${ALLOW_TAG} to send it anyway.`;
    return { stdout: JSON.stringify({ decision: "block", reason }), exit: 0 };
  }
  const scanned = prompt.slice(0, safeEnd);
  return maskedCopyFlow(
    prompt,
    { text: `${scanned}${scanned ? "\n" : ""}${UNSCANNED_PROMPT_NOTICE}`, findings: [], withheld: true },
    { text: prompt, withheld: [], masked: [], context: [] },
    str(input?.session_id),
    opts,
  );
}

// What each event does while secretgate is off. Restore keeps running (a
// disabled run must never leave dead SECRETGATE_ placeholders behind in files
// the agent writes), and so does the project scope: a pause switches off
// secret scanning, not the boundary the repository declared.
function disabledResult(event: string, input: Record<string, any> | undefined, state: DisableState, opts: HookOptions, notices: boolean): HookResult {
  // `disable --scope` lifts the project scope as well.
  const load = (cwd: string | undefined): SecretgateConfig => {
    const cfg = loadConfig(cwd);
    return state.includesScope ? { ...cfg, scopes: [], error: undefined } : cfg;
  };
  if (event === "pre-tool-use") {
    if (input === undefined) return DEFER;
    try {
      return preToolUse(input, load(str(input.cwd)), true);
    } catch {
      // A disabled hook must never crash the tool call it is not policing.
      return DEFER;
    }
  }
  if (event === "user-prompt-submit") {
    const prompt = typeof input?.prompt === "string" ? input.prompt : undefined;
    const session = str(input?.session_id);
    if (input && prompt !== undefined) {
      const cwd = str(input.cwd) ?? process.cwd();
      // A copy made while paused (for an out-of-scope mention) is resent; one
      // masked for secrets before the pause is dropped, never replayed.
      const pending = session && isResend(prompt) ? takePendingCopy(session) : undefined;
      if (pending?.scopeOnly) return resendCopy(pending.masked, load(cwd), cwd, false);
      if (!isHostGeneratedPrompt(prompt)) {
        const copy = mentionCopy(prompt, load(cwd), cwd, undefined);
        if (copy.withheld.length > 0) return maskedCopyFlow(prompt, { text: copy.text, findings: [], withheld: false }, copy, session, opts, undefined, true);
      }
    }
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
    const decision = takeToolDecision(input) ?? taskDecision(input);
    // The scope holds while paused: what PreToolUse decided still applies.
    if (decision) return postToolUse(input, cfg, undefined, decision);
    const filtered = scopeFilter(input, cfg);
    return filtered.changed ? updatedOutput(filtered.value) : PASS;
  }
  return PASS;
}

interface HookOptions {
  notices?: boolean;
  blockFallback?: boolean;
  suppressOriginalPrompt?: boolean;
  autoResendMultiline?: boolean;
}

export async function handleClaudeCode(event: string, rawStdin: string, opts: HookOptions = {}): Promise<HookResult> {
  purgeStoppedSessions();
  // Parse best-effort so explicit pauses also apply to malformed events.
  const parsed = parseOrUndefined(rawStdin);
  // The host may have saved the prompt as typed before this hook ran (Codex
  // does in its prompt history; Claude Code in the session's transcript, a
  // `queue-operation` record): once the decision is made, a detached
  // background pass masks it in the local prompt history and in this
  // session's transcript, queued for it. Stop catches what is written after
  // the hook, at the end of every turn; PostToolBatch asks for it when a
  // secret reached the model through a failed call's output. The hook never
  // waits for that pass.
  let scrub = false;
  let wanted = false;
  try {
    return await decide(
      event,
      rawStdin,
      parsed,
      opts,
      (on) => {
        scrub = on && (event === "user-prompt-submit" || event === "stop");
      },
      () => {
        wanted = true;
      },
    );
  } finally {
    if (scrub || wanted) {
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
  queueScrub: () => void,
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
    if (event === "user-prompt-submit" && session && !isResend(String(parsed?.prompt ?? ""))) {
      // A different prompt (including a pause directive) supersedes the copy.
      try {
        clearPendingPrompt(session);
      } catch (err) {
        if (!state.disabled) throw err;
        // Pending storage must not change the disabled path's decision.
      }
    }
    if (state.disabled) return withNotice(disabledResult(event, parsed, state, opts, opts.notices !== false && !notice));
    if (notice) return withNotice(await handleEnabled(event, rawStdin, parsed, opts, queueScrub));
    return await handleEnabled(event, rawStdin, parsed, opts, queueScrub);
  } catch {
    // Parser/vault error messages can contain raw input. Never echo them.
    return failClosed(event, parsed, opts.blockFallback, opts);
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

async function handleEnabled(
  event: string,
  rawStdin: string,
  parsed: Record<string, any> | undefined,
  opts: HookOptions,
  queueScrub: () => void,
): Promise<HookResult> {
  // Re-parse only on the failure path; the catch never exposes parser text.
  const input = parsed ?? (JSON.parse(rawStdin) as Record<string, any>);
  if (input === null || typeof input !== "object") throw new Error("event is not an object");
  // Prompts and tool results are scanned in windows under the event's
  // deadline, whatever their size. Tool input is not scanned, only analysed.
  if (input.__secretgate_unscannable) throw new Error("input exceeds scan budget");
  // One config read per event (it walks up to the project root).
  const cfg = loadConfig(str(input.cwd));
  // Past the cap, a call is not analysed (scope, sensitive paths, tamper):
  // its placeholders are still restored, and its output masked.
  if (event === "pre-tool-use" && rawStdin.length > SCAN_CAP) return oversizedPreToolUse(input, cfg);
  switch (event) {
    case "user-prompt-submit":
      return userPromptSubmit(input, cfg, opts);
    case "pre-tool-use":
      return preToolUse(input, cfg, false);
    case "post-tool-use":
      return postToolUse(input, cfg, await verifierFor(event, cfg), takeToolDecision(input) ?? taskDecision(input));
    case "post-tool-batch":
      return postToolBatch(input, cfg, await verifierFor(event, cfg), queueScrub);
    default:
      // An event secretgate does not handle: an exit code 2 would block it.
      return PASS;
  }
}

// ── UserPromptSubmit ─────────────────────────────────────────────────────────

/** A prompt's text with its secrets masked; past the deadline, the unscanned rest withheld. */
interface MaskedPrompt {
  text: string;
  findings: RedactResult["findings"];
  withheld: boolean;
  /** every value masked in the copy: what the reason shown with it must not hold either */
  seeds?: RedactResult["findings"];
}

// The budget of the windowed pass that takes over a short prompt whose
// whole-text redaction ran out of time or did not settle.
const FALLBACK_MS = SCAN_DEADLINE_MS / 2;

function maskPrompt(text: string, vault: Vault, cfg: SecretgateConfig): MaskedPrompt {
  if (text.length <= WINDOW_CHARS) {
    try {
      return { ...redactTextSafely(text, vault, "claude-code:prompt", { allowlist: cfg.allowlist, deadlineMs: scanDeadlineMs() }), withheld: false };
    } catch (err) {
      if (!(err instanceof ScanBudgetError) && !(err instanceof RedactionUnsettledError)) throw err;
    }
    // What the windows scan is kept; only what they could not is withheld.
    return maskWindowed(text, vault, cfg, performance.now() + FALLBACK_MS);
  }
  return maskWindowed(text, vault, cfg, performance.now() + scanDeadlineMs());
}

function maskWindowed(text: string, vault: Vault, cfg: SecretgateConfig, deadline: number): MaskedPrompt {
  let r: ReturnType<typeof redactTextWindowed>;
  try {
    r = redactTextWindowed(text, vault, "claude-code:prompt", { allowlist: cfg.allowlist }, deadline);
  } catch (err) {
    if (!(err instanceof RedactionUnsettledError)) throw err;
    return { text: UNSCANNED_PROMPT_NOTICE, findings: [], withheld: true };
  }
  return { text: r.withheld ? `${r.text}${r.text ? "\n" : ""}${UNSCANNED_PROMPT_NOTICE}` : r.text, findings: r.findings, withheld: r.withheld };
}

// What the @mentions of a prompt make of its copy. The host inlines a
// mentioned file into the prompt itself, with no tool call to rewrite: a
// mention outside the project scope is withheld from the copy; a sensitive
// one whose content holds values is replaced by that content, masked
// (sensitive mode); a sensitive one with nothing to mask passes, the model
// told to treat its content as secret.
interface MentionCopy {
  text: string;
  /** mentions taken out of the copy */
  withheld: string[];
  /** sensitive mentions whose masked content the copy carries */
  masked: string[];
  /** for the model, when the prompt passes */
  context: string[];
}

const escapeRe = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

function replaceMention(text: string, raw: string, replacement: string): string {
  const re = new RegExp(`(^|[\\s(])@(?:"${escapeRe(raw)}"|${escapeRe(raw)}(?=[.:]*(?:[\\s,;)'"\`]|$)))`, "g");
  return text.replace(re, (_m, lead: string) => lead + replacement);
}

// The content the host would inline: a regular file, read whole when small
// enough to scan. Undefined: nothing to inline (a directory, unreadable);
// null: too large to scan.
function mentionedContent(abs: string): string | null | undefined {
  try {
    const st = statSync(abs.replace(/#L?\d+(?:-\d+)?$/, ""));
    if (!st.isFile()) return undefined;
    if (st.size > SCAN_CAP) return null;
    return readFileSync(abs.replace(/#L?\d+(?:-\d+)?$/, ""), "utf8");
  } catch {
    return undefined;
  }
}

// The sensitive files a prompt mentions are masked under ONE deadline, and
// this much of them at most, together: past either, a mention is withheld.
const MENTIONS_CAP = SCAN_CAP;

function mentionCopy(prompt: string, cfg: SecretgateConfig, cwd: string, vault: Vault | undefined): MentionCopy {
  const out: MentionCopy = { text: prompt, withheld: [], masked: [], context: [] };
  const deadline = performance.now() + SCAN_DEADLINE_MS;
  let total = 0;
  const outside = promptScopeViolations(cfg.scopes, prompt, cwd);
  for (const v of outside) {
    out.text = replaceMention(out.text, v.raw, `[secretgate withheld @${v.raw}: ${v.reason}]`);
    out.withheld.push(v.raw);
  }
  // Without a vault (secretgate paused), only the scope applies.
  if (!vault) return out;
  for (const m of promptMentions(prompt, cwd)) {
    if (outside.some((o) => o.raw === m.raw) || out.masked.includes(m.raw) || out.withheld.includes(m.raw)) continue;
    const hit = sensitivePathMatch(m.abs, cfg.allowlist, cwd);
    if (!hit) continue;
    const content = mentionedContent(m.abs);
    let masked: string | undefined;
    if (typeof content === "string" && total + content.length <= MENTIONS_CAP && performance.now() < deadline) {
      total += content.length;
      try {
        masked = maskSensitiveText(content, vault, "claude-code:mention", { allowlist: cfg.allowlist }, deadline);
      } catch (err) {
        if (!(err instanceof ScanBudgetError) && !(err instanceof RedactionUnsettledError)) throw err;
      }
    }
    // Unchanged: blank, comments and structure only (sensitive mode masks
    // every line it does not understand) — nothing of value is inlined.
    if (content === undefined || masked === content) {
      out.context.push(
        `secretgate: @${m.raw} looks sensitive (${hit}). Treat its content, included with this prompt, as secret: do not repeat, copy or send its values anywhere; refer to them by name.`,
      );
      continue;
    }
    if (masked === undefined) {
      // Too large (alone or with the others), not text, or not maskable in time.
      out.text = replaceMention(out.text, m.raw, `[secretgate withheld @${m.raw}: it looks sensitive (${hit}) and could not be masked]`);
      out.withheld.push(m.raw);
      continue;
    }
    out.text = `${replaceMention(out.text, m.raw, `'${m.raw}' (a sensitive file: its content follows, masked by secretgate)`)}\n\n--- ${m.raw} (masked by secretgate) ---\n${masked}\n--- end of ${m.raw} ---`;
    out.masked.push(m.raw);
  }
  return out;
}

function userPromptSubmit(input: Record<string, any>, cfg: SecretgateConfig, opts: HookOptions): HookResult {
  const r = promptDecision(input, cfg, opts);
  // An unusable project policy is announced on every prompt (tool output is
  // masked as sensitive meanwhile, see policy.ts); the prompt goes on.
  if (!cfg.error) return r;
  return addSystemMessage(
    r,
    `secretgate: ${cfg.error.file} is invalid (${cfg.error.message}). It may declare a scope, so tool output is masked as sensitive until it is fixed.`,
  );
}

function promptDecision(input: Record<string, any>, cfg: SecretgateConfig, opts: HookOptions): HookResult {
  const original = String(input.prompt ?? "");
  const session = str(input.session_id);
  const cwd = str(input.cwd) ?? process.cwd();
  const pending = session && isResend(original) ? takePendingPrompt(session) : undefined;
  if (pending !== undefined) return resendCopy(pending, cfg, cwd, true);
  // Too large to be read whole (cli.ts): what was read is the prompt, the rest withheld.
  const truncated = input.__secretgate_prompt_truncated === true;
  if (isHostGeneratedPrompt(original) || input.__secretgate_host_prompt === true) return hostPrompt(original, cfg, truncated);
  const vault = new Vault();
  // [allow-secret] sends what the user typed, and the files it mentions, as
  // they are — never one outside the project scope.
  const allow = original.includes(ALLOW_TAG);
  const copy = mentionCopy(original, cfg, cwd, allow ? undefined : vault);
  if (allow && copy.withheld.length === 0) return PASS;
  const r: MaskedPrompt = allow ? { text: copy.text, findings: [], withheld: false } : maskPrompt(copy.text, vault, cfg);
  if (truncated) {
    r.text = `${r.text}${r.text ? "\n" : ""}${UNREAD_PROMPT_NOTICE}`;
    r.withheld = true;
  }
  if (r.findings.length === 0 && !r.withheld && copy.withheld.length === 0 && copy.masked.length === 0) {
    if (copy.context.length === 0) return PASS;
    return { stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: "UserPromptSubmit", additionalContext: copy.context.join("\n") } }), exit: 0 };
  }
  // The copy itself ignores the allowlist: an allowed value is the user's to
  // send in a prompt, not one to keep in a file or to resend.
  const strict = allow || !hasAllowlist(cfg.allowlist) ? r : maskPrompt(copy.text, vault, { ...cfg, allowlist: {} });
  if (truncated && strict !== r) strict.text = `${strict.text}${strict.text ? "\n" : ""}${UNREAD_PROMPT_NOTICE}`;
  return maskedCopyFlow(
    original,
    { ...r, text: strict.text, withheld: r.withheld || strict.withheld, seeds: [...r.findings, ...strict.findings] },
    copy,
    session,
    opts,
    vault,
  );
}

const hasAllowlist = (a: SecretgateConfig["allowlist"]): boolean => Boolean(a?.sha256?.length || a?.rules?.length || a?.paths?.length);

// What stands for the part of a prompt too large to be read whole.
const UNREAD_PROMPT_NOTICE = "[secretgate withheld the rest of this prompt: it is too large to be read whole]";

// The shown copy is cut past this: the whole copy is what is resent.
const PREVIEW_CHARS = 64 * 1024;

// The prompt is held back, and its masked copy saved to be resent in its
// place (by itself, or when the user types `go`).
function maskedCopyFlow(
  original: string,
  r: MaskedPrompt,
  copy: MentionCopy,
  session: string | undefined,
  opts: HookOptions,
  vault = new Vault(),
  scopeOnly = false,
): HookResult {
  const rules = [...new Set(r.findings.map((f) => f.ruleId))].join(", ");
  let saved = false;
  let automatic = false;
  if (session) {
    try {
      // Claude restores the original composer, every line of it: the wrapper
      // erases as many characters as the prompt holds (resendKeys) before `go`.
      automatic = savePendingPrompt(session, original, opts.autoResendMultiline !== false || !/[\r\n]/.test(original), r.text, scopeOnly);
      saved = true;
    } catch {
      // The copy is still safe to offer manually; never pass the original.
    }
  }
  // A mention's name is the user's text: it can hold a value masked elsewhere
  // in the prompt (`api_key=… @./.env.…`). The reason is redacted with every
  // value the copy masked; if one still shows, the names are left out.
  const render = (names: boolean): string => {
    const what: string[] = [];
    if (r.findings.length > 0) what.push(`masked ${r.findings.length} secret(s) in this prompt (rules: ${rules})`);
    for (const raw of copy.masked)
      what.push(names ? `masked the values of @${raw}, which looks sensitive` : "masked the values of a sensitive file it mentions");
    for (const raw of copy.withheld) what.push(names ? `withheld @${raw}` : "withheld a file it mentions");
    if (r.withheld) what.push("withheld the part of it that could not be scanned in time");
    const heading = saved
      ? `secretgate ${what.join("; ")} — nothing was sent.\n${automatic ? "Resending this masked version automatically — if nothing happens, type `go`." : "Clear the restored input if needed. Type `go` (or `.`) to send this masked version"} (placeholders map to your real values locally and are restored when written to files):`
      : `secretgate blocked this prompt: ${r.findings.length > 0 ? `detected ${rules}` : what.join("; ")}.\n\nA redacted copy you can resend (placeholders map to your real values locally and will be restored when written to files):`;
    const preview =
      r.text.length > PREVIEW_CHARS ? `${r.text.slice(0, PREVIEW_CHARS)}\n… (${r.text.length - PREVIEW_CHARS} more characters in the copy)` : r.text;
    const lines = [heading, "", preview];
    if (r.findings.length > 0 || copy.masked.length > 0)
      lines.push("", `To send the original anyway, add ${ALLOW_TAG} to your prompt. To permanently allow a value: \`secretgate allow <value>\`.`);
    const text = lines.join("\n");
    try {
      return redactText(text, vault, "prompt:reason", { deadlineMs: SCAN_DEADLINE_MS }, (t, found) => expandCopies(t, found, seeds)).text;
    } catch {
      // Built from masked parts: a second pass is a check, not a need.
      return text;
    }
  };
  const seeds = r.seeds ?? r.findings;
  let reason = render(true);
  if (seeds.some((f) => reason.includes(f.secret))) reason = render(false);
  return {
    stdout: JSON.stringify({
      decision: "block",
      reason,
      ...(opts.suppressOriginalPrompt !== false ? { hookSpecificOutput: { hookEventName: "UserPromptSubmit", suppressOriginalPrompt: true } } : {}),
    }),
    exit: 0,
  };
}

// `go` after a held-back prompt: its masked copy goes to the model instead,
// checked again (the scope may have changed since; while paused, only the scope).
function resendCopy(masked: string, cfg: SecretgateConfig, cwd: string, scan: boolean): HookResult {
  const scoped = mentionCopy(masked, cfg, cwd, undefined).text;
  const text = scan ? maskPrompt(scoped, new Vault(), cfg).text : scoped;
  return {
    stdout: JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "UserPromptSubmit",
        additionalContext: `secretgate: the user's previous message, with secrets replaced by placeholders, follows. Treat it as the user's actual request and act on it now. Refer to secrets by their SECRETGATE_ placeholders; real values are restored locally when written to files.\n\n<<<\n${text}\n>>>`,
      },
    }),
    exit: 0,
  };
}

// A prompt the host wrote (a background task's notification) cannot be
// retyped: it is never blocked. A secret in it is reported to the user (never
// its value); the session's transcript is masked in the background, queued
// as for every prompt.
function hostPrompt(prompt: string, cfg: SecretgateConfig, truncated = false): HookResult {
  let unscanned = truncated;
  const rules = new Set(resultScanner(cfg.allowlist, performance.now() + SCAN_DEADLINE_MS, () => (unscanned = true))(prompt).map((f) => f.ruleId));
  const messages: string[] = [];
  if (rules.size > 0)
    messages.push(
      `secretgate: a message from the agent host (a background task's notification) holds a secret (${[...rules].join(", ")}) and reached the model as it is: it is not a prompt you typed, so it was not held back. secretgate masks it in this session's transcript; rotate the value if it is real.`,
    );
  if (unscanned) messages.push("secretgate: part of a message from the agent host (a background task's notification) could not be scanned in time.");
  return messages.length > 0 ? { stdout: JSON.stringify({ systemMessage: messages.join("\n") }), exit: 0 } : PASS;
}

// ── PreToolUse ───────────────────────────────────────────────────────────────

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

// No call is refused: a decision is about the call's OUTPUT, kept for its
// PostToolUse (masked or withheld there), and the user is told. Restore runs
// as for any call; a Bash call's output is then masked in its own shell.
function preToolUse(input: Record<string, any>, cfg: SecretgateConfig, disabled: boolean): HookResult {
  const cwd = str(input.cwd) ?? process.cwd();
  const decision = preToolPolicy(extractToolCall(String(input.tool_name ?? ""), input.tool_input), cfg, cwd, { disabled });
  if (decision && decision.action !== "warn") {
    try {
      saveToolDecision(input, decision);
    } catch {
      // Unwritable state: the output is still redacted as any other.
    }
  }
  const restored = restoredInput(input, cfg);
  // While paused, only the scope holds: a call whose output it withholds is still wrapped.
  const masked = disabled && decision?.action !== "withhold-output" ? undefined : maskBashCall(input, restored ?? input.tool_input, cfg, decision);
  const updated = masked ?? restored;
  const result: HookResult =
    updated === undefined ? DEFER : { stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", updatedInput: updated } }), exit: 0 };
  return decision ? addSystemMessage(result, decisionMessage(decision)) : result;
}

function decisionMessage(d: PreDecision): string {
  return d.action === "withhold-output" ? `${d.reason} The call runs; its output is withheld from the model.` : d.reason;
}

// Placeholder restore: the tool input with its placeholders restored,
// undefined when nothing changed. It runs on BOTH paths: with the firewall off
// it still runs — otherwise a disabled run would write dead SECRETGATE_
// placeholders into the user's files.
function restoredInput(input: Record<string, any>, cfg: SecretgateConfig): unknown {
  const toolName = normalizeToolName(String(input.tool_name ?? ""));
  const toolInput = input.tool_input ?? {};
  if (!RESTORE_TOOLS.has(toolName) && !(toolName === "Bash" && cfg.restoreBash)) return undefined;
  const vault = new Vault();
  const { value, changed } = mapStrings(toolInput, (s) => restorePlaceholders(s, vault).text);
  return changed ? value : undefined;
}

const writesFiles = (input: Record<string, any>): boolean => RESTORE_TOOLS.has(normalizeToolName(String(input.tool_name ?? "")));

// A call too large to analyse (over SCAN_CAP): it runs, its placeholders
// restored (a linear pass that needs no scan budget: a Write must never put a
// dead SECRETGATE_ token on disk), its output masked as sensitive unless it
// is a write's own report, and the user told it was not checked.
function oversizedPreToolUse(input: Record<string, any>, cfg: SecretgateConfig): HookResult {
  const write = writesFiles(input);
  if (!write)
    try {
      saveToolDecision(input, { action: "mask-output", reason: "secretgate: this call could not be checked before it ran" });
    } catch {
      // Its output is still redacted as any other.
    }
  let restored: unknown;
  try {
    restored = restoredInput(input, cfg);
  } catch {
    // The vault cannot be read: the call runs with its placeholders.
  }
  const result: HookResult =
    restored === undefined ? DEFER : { stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", updatedInput: restored } }), exit: 0 };
  return addSystemMessage(
    result,
    `secretgate: this ${String(input.tool_name ?? "tool")} call is too large to be checked before it runs (project scope, sensitive paths, secretgate's own settings)${write ? "" : "; every value in its output is masked"}.`,
  );
}

// A Bash call's stdout and stderr, piped through `secretgate mask-stream` in
// the call's own shell (src/hooks/bash-mask.ts): a call that fails has no
// PostToolUse its output could be masked in. Wraps the command as restore
// left it. Claude Code checks its permission rules against the rewritten
// command (2.1.345: no allow rule matches it, and it refuses to check the
// wrapper's `exec`), so every call would ask: an ordinary call is wrapped
// only in bypassPermissions mode, where no call asks. A call whose output
// must be masked or withheld (it reads a sensitive file, or out of the
// scope) is wrapped in every mode: it is rare, and a permission prompt is not
// a refusal — while without it, the output of such a call that FAILS reaches
// the model as printed. Codex gets the same rewrite, with the allow it
// requires. Undefined: left as it is.
function maskBashCall(input: Record<string, any>, toolInput: unknown, cfg: SecretgateConfig, decision: PreDecision | undefined): unknown {
  const guarded = decision?.action === "mask-output" || decision?.action === "withhold-output";
  if (!cfg.maskBashOutput || (input.permission_mode !== "bypassPermissions" && !guarded)) return undefined;
  if (normalizeToolName(String(input.tool_name ?? "")) !== "Bash") return undefined;
  try {
    const mode = decision?.action === "mask-output" ? "sensitive" : decision?.action === "withhold-output" ? "withhold" : "rules";
    const masker = maskerCommand(maskerInvocation(), mode);
    if (masker === undefined) return undefined;
    return wrapShellInput(toolInput, (command) => wrapBashCommand(command, masker));
  } catch {
    // No invocation to trust: the call runs as it is, its output masked by PostToolUse.
    return undefined;
  }
}

// Glob/Grep/LS over a partly in-scope tree: drop the out-of-scope entries.
function scopeFilter(input: Record<string, any>, cfg: SecretgateConfig): { value: unknown; changed: boolean } {
  if (cfg.scopes.length === 0) return { value: input.tool_response, changed: false };
  const call = extractToolCall(String(input.tool_name ?? ""), input.tool_input);
  if (call.kind !== "search" && call.kind !== "list") return { value: input.tool_response, changed: false };
  return filterSearchOutput(cfg.scopes, input.tool_response, str(input.cwd) ?? process.cwd());
}

function updatedOutput(value: unknown, systemMessage?: string): HookResult {
  return {
    stdout: JSON.stringify({
      ...(systemMessage ? { systemMessage } : {}),
      hookSpecificOutput: { hookEventName: "PostToolUse", updatedToolOutput: value },
    }),
    exit: 0,
  };
}

const SENSITIVE_UNMASKABLE = "[secretgate withheld this part of the tool output: it comes from a sensitive file and is not text that can be masked]";

// `decision`: what PreToolUse decided about this call. Withheld: every string
// of the output replaced by the reason. Masked (sensitive mode): every value
// in it replaced by a placeholder, after the rules' redaction.
function postToolUse(input: Record<string, any>, cfg: SecretgateConfig, lib?: VerifierLib, decision?: PreDecision): HookResult {
  if (!("tool_response" in input)) return PASS;
  if (decision && decision.action !== "warn") keepForBackgroundTask(input, decision);
  if (decision?.action === "withhold-output") return withholdOutput(decision.reason, input);
  const sensitive = decision?.action === "mask-output";
  // Every value is masked anyway: the verifier has nothing to add.
  if (sensitive) lib = undefined;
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
  // What the rules' pass returned for every value, including those it withheld
  // (never handed to `remember`): a later pass starts from there, never from
  // the original.
  const firstOut = new Map<string, string>();
  const ruleRedact = eventRedactor(vault, source, cfg.allowlist, remember);
  const redact = (s: string): string => {
    const out = ruleRedact(s);
    if (lib && !inKey) firstOut.set(s, out);
    return out;
  };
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
      let out = pass?.text ?? firstOut.get(s) ?? s;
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
  if (sensitive) {
    // Under its own deadline, after the rules' pass: past it, the rest of a string is withheld.
    const deadline = performance.now() + scanDeadlineMs();
    const masked = mapStrings(
      value,
      (s) => maskSensitiveValues(s, vault, source, deadline) ?? SENSITIVE_UNMASKABLE,
      (k, v, parent) => skip(k, v, parent) || isStructural(k, v),
      (k) => k,
    );
    value = masked.value;
    changed ||= masked.changed;
  }
  if (!changed && !filtered.changed) return PASS;
  return updatedOutput(value);
}

// A Bash call run in the background: its launch's output is only the task's
// id, and its real output comes later (Claude Code 2.1.345: a Read of the
// task's `<id>.output` file; earlier: TaskOutput/BashOutput). The decision
// goes on to those, under the task's id (see taskDecision).
function keepForBackgroundTask(input: Record<string, any>, decision: PreDecision): void {
  if (normalizeToolName(String(input.tool_name ?? "")) !== "Bash") return;
  const response = input.tool_response;
  const id = [response?.backgroundTaskId, response?.shellId, response?.taskId, response?.bash_id].find((v) => typeof v === "string" && v);
  if (!id && input.tool_input?.run_in_background !== true) return;
  try {
    if (id) saveTaskDecision(str(input.session_id) ?? "", id, decision);
  } catch {
    // Its later output is still redacted as any other.
  }
}

// The last gate before the next model request. PostToolBatch receives every
// result of the batch as the model will read it: what PostToolUse redacted
// arrives here redacted, and scanned by the same engine it holds no finding
// (redactText returns a fixed point). A secret found here is one no hook
// replaced: PostToolUse fires only for a call that succeeded, so the output of
// a failed one (a shell command exiting non-zero, an MCP error result) reaches
// the model as the tool printed it — or the host did not apply a replacement.
// It cannot be replaced here either. The agent goes on: the user is told
// which tool and which rule (never the value), and the session's transcript
// is masked in the background.
function postToolBatch(input: Record<string, any>, cfg: SecretgateConfig, lib: VerifierLib | undefined, queueScrub: () => void): HookResult {
  const calls: unknown[] = Array.isArray(input.tool_calls) ? input.tool_calls : [];
  const deadline = performance.now() + scanDeadlineMs();
  const tools = new Set<string>();
  const rules = new Set<string>();
  const unscanned = new Set<string>();
  const results: Array<{ tool: string; strings: string[] }> = [];
  // A decision PreToolUse recorded that no PostToolUse took: the call failed,
  // and its output reached the model as printed — masked at the source only
  // when its command was wrapped.
  const unapplied = new Map<string, Set<string>>();
  for (const call of calls) {
    if (call === null || typeof call !== "object") continue;
    const c = call as Record<string, any>;
    let decision: PreDecision | undefined;
    try {
      decision = takeToolDecision({ session_id: input.session_id, tool_use_id: c.tool_use_id, tool_name: c.tool_name, tool_input: c.tool_input });
    } catch {
      decision = undefined;
    }
    if (!decision || decision.action === "warn") continue;
    const command = c.tool_input?.command;
    if (typeof command === "string" && isWrapped(command)) continue;
    const what = decision.action === "withhold-output" ? "out of the project scope" : "from a sensitive file";
    const tools = unapplied.get(what) ?? new Set<string>();
    tools.add(String(c.tool_name ?? "a tool"));
    unapplied.set(what, tools);
  }
  for (const call of calls) {
    if (call === null || typeof call !== "object" || !("tool_response" in call)) continue;
    const tool = String((call as { tool_name?: unknown }).tool_name ?? "a tool");
    const findings = resultScanner(cfg.allowlist, deadline, () => unscanned.add(tool));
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
  if (rules.size === 0 && unscanned.size === 0 && unapplied.size === 0) return lib ? verifierBatchReport(results, cfg, lib, input.session_id) : PASS;
  const messages: string[] = [];
  if (unapplied.size > 0) {
    queueScrub();
    for (const [what, tools] of unapplied)
      messages.push(
        `secretgate: the output of ${[...tools].join(", ")} (${what}) could not be masked: the call failed, and a hook can rewrite the output of a successful call only. It reached the model as printed. secretgate masks this session's transcript; rotate any value it showed if it is real.`,
      );
  }
  if (rules.size > 0) {
    queueScrub();
    messages.push(
      `secretgate: the result of ${[...tools].join(", ")} holds a secret (${[...rules].join(", ")}) that reached the model as the tool printed it. A hook can rewrite the output of a successful call only: this is the output of a call that failed (a command that exits non-zero, a tool error), or one whose redacted output Claude Code did not apply. The session goes on; secretgate masks the value in this session's transcript. Rotate it if it is real (if it is not a secret, \`secretgate allow\` it).`,
    );
  }
  if (unscanned.size > 0) messages.push(`secretgate: part of the result of ${[...unscanned].join(", ")} could not be scanned in time on its way to the model.`);
  return { stdout: JSON.stringify({ systemMessage: messages.join("\n") }), exit: 0 };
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
