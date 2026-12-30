import { closeSync, existsSync, openSync, readFileSync, readSync, rmSync, statSync } from "node:fs";
import { join } from "node:path";
import { loadConfig, type SecretgateConfig } from "../config.js";
import { type DisableState, describeDisable, disableState, recordSession } from "../disable.js";
import { ScanBudgetError } from "../engine/scanner.js";
import { clearPendingPrompt, savePendingPrompt, takePendingCopy, takePendingPrompt } from "../pending-prompt.js";
import { historyScrubDisabled, requestBackgroundScrub } from "../history/agents.js";
import { applyPromptDirective, promptDirective } from "../prompt-directive.js";
import {
  detectWindows,
  expandCopies,
  isBinaryText,
  type KnownValue,
  knownSensitiveValues,
  loadedValues,
  maskKnownValues,
  maskSensitiveText,
  mergeKnown,
  maskSensitiveValues,
  type RedactResult,
  RedactionUnsettledError,
  redactText,
  redactTextSafely,
  redactTextWindowed,
  restorePlaceholders,
  WINDOW_CHARS,
} from "../redact.js";
import { canonical, sensitivePathMatch } from "../paths.js";
import { filterSearchOutput, promptMentions, promptScopeViolations, replaceMentions } from "../scope.js";
import { analyzeShell } from "../shell-paths.js";
import { defaultVaultHome, Vault } from "../vault/vault.js";
import { UNRESTORABLE_MARKER } from "../mask-stream.js";
import type { Seen } from "../verifier/hook.js";
import { isPatchTool, patchRefused } from "./patch.js";
import { type PreDecision, preToolPolicy, strongest } from "./policy.js";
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
import { isWrapped, maskerCommand, maskerInvocation, WRAPPER_COMMANDS, wrapBashCommand, wrapShellInput } from "./bash-mask.js";
import { wrapperMayBeRefused } from "./permission-rules.js";
import { firstInSession, isSensitiveCopy, saveTaskDecision, saveToolDecision, takeToolDecision, taskDecision, trackSensitiveCopies } from "./tool-decisions.js";
import { keepsRunning } from "./long-running.js";
import { hostLoadedTargets, keptIn, MixedDestinationsError, placeIn, type WritingCall } from "./host-loaded.js";
import { type NormalizedToolCall, extractToolCall } from "./tool-call.js";
import { COMMAND_MAX, printsGuarded } from "../skill-shell.js";
import { mapStrings } from "./walk.js";

export interface HookResult {
  stdout: string;
  exit: number;
  /** Something the user should know in a host that shows no other message of secretgate's (Codex). */
  notice?: string;
}

// secretgate never stops the agent. It masks (vault placeholders) or
// withholds by REPLACING output, and the agent always goes on: no hook here
// ends a turn or a session, nor refuses a tool call, but for one whose
// placeholders cannot be sorted (see refusedCall). The other refusal is a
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
const DEFER: HookResult = { stdout: "{}", exit: 0 };

const FAIL_REASON = "secretgate could not scan this safely (invalid input, scan budget or local storage error)";

// Prompts the host writes itself, not the user: a background task's or a
// subagent's completion, a message from another session or agent. Nobody can
// retype or resend one, so it is never held back. The hook is not told who
// wrote a prompt, so only the exact structure Claude Code (2.1.322 to
// 2.1.345) writes counts, the whole prompt and nothing typed around it
// (after an optional `[…]` stamp):
//   - ONE `<task-notification>` element: `<task-id>` (or `<tool-use-id>`)
//     first, a `<summary>`, then one `<child>…</child>` per line. Their text
//     is escaped (`&lt;`): no `<` in it, except elements nested whole
//     (`<usage>`, `<worktree>`). Any lowercase child counts (2.1.345 added
//     `note`, workflows `diagnostics`): a new field must not bring the
//     hold-back back.
//   - ONE `<cross-session-message from="…">` or `<agent-message from="…">`
//     element, its text on lines of its own.
//   - ONE `<wake reason="…">` element (a peer session's or a channel's event,
//     `<channel …><message …>…</message></channel>`), or ONE
//     `<relay from="…">` element (a coordinator's message), the same way.
// A notification pasted from a log, with raw code or a token after it, is a
// prompt like any other. A user who types one of these by hand, exactly, is
// taken at their word: it goes as `[allow-secret]` would send it, reported.
const STAMP = String.raw`(?:\[[^\]\n]{1,80}\][ \t]*)?`;
const NOTIFICATION_HEAD = new RegExp(`^${STAMP}<task-notification>\n`);
const CLOSE_NOTIFICATION = "\n</task-notification>";
const MESSAGE_HEADS: Array<[RegExp, string]> = [
  [
    new RegExp(
      `^${STAMP}<cross-session-message from="[A-Za-z0-9%:_/.\\\\-]+"(?: from-session="[A-Za-z0-9_-]{1,80}")?(?: hop-chain="[0-9a-f]{24}(?:,[0-9a-f]{24}){0,31}")?(?: from-name="[^"<>\\n\\r]+")?(?: from-mode="(?:bypass|prompting)")?(?: from-plugin="[^"<>\\n\\r]+")?>\n`,
    ),
    "\n</cross-session-message>",
  ],
  [new RegExp(`^${STAMP}<agent-message from="[A-Za-z0-9%:_/.\\\\-]+"(?: [a-z][a-z-]*="[^"<>\\n\\r]*")*>\n`), "\n</agent-message>"],
  [new RegExp(`^${STAMP}<wake reason="[a-z][a-z_-]{0,63}"(?: [a-z][a-z-]*="[^"<>\\n\\r]*")*>\n`), "\n</wake>"],
  [new RegExp(`^${STAMP}<relay from="[A-Za-z0-9%:_/.\\\\-]+"(?: [a-z][a-z-]*="[^"<>\\n\\r]*")*>\n`), "\n</relay>"],
];
const NOTIFICATION_ID = /^[A-Za-z0-9_.:-]{1,128}$/;
const NESTED_ONLY = /^(?:<([A-Za-z_][\w-]{0,63})>[^<]*<\/\1>)+$/;
const NESTED_CUT = /^(?:<([A-Za-z_][\w-]{0,63})>[^<]*<\/\1>)*(?:<[A-Za-z_][\w-]{0,63}>[^<]*)?$/;

// A child's value as the host writes it: escaped text, or nested elements only.
function hostChildValue(name: string, value: string): boolean {
  if (name === "task-id" || name === "tool-use-id") return NOTIFICATION_ID.test(value);
  if (name === "status") return /^[a-z_]{1,32}$/.test(value);
  if (name === "output-file") return value.length <= 4096 && !/[<\n]/.test(value);
  return !value.includes("<") || (value.length <= 4096 && NESTED_ONLY.test(value));
}

// `cut`: only the start of the prompt could be read (cli.ts), so it may end
// anywhere, inside a child or between two; what was read must still fit.
function isTaskNotification(text: string, cut = false): boolean {
  const head = NOTIFICATION_HEAD.exec(text);
  if (!head) return false;
  if (!cut && (!text.endsWith(CLOSE_NOTIFICATION) || head[0].length > text.length - CLOSE_NOTIFICATION.length)) return false;
  const body = cut ? text.slice(head[0].length) : text.slice(head[0].length, text.length - CLOSE_NOTIFICATION.length);
  let at = 0;
  let children = 0;
  let summary = false;
  for (;;) {
    const open = /^<([a-z][a-z0-9_-]{0,63})>/.exec(body.slice(at, at + 80));
    // Cut inside a tag: what is left must be the start of one.
    if (!open) return cut && children > 0 && /^<?[a-z]?[a-z0-9_-]{0,63}$/.test(body.slice(at));
    const name = open[1]!;
    if (children === 0 && name !== "task-id" && name !== "tool-use-id") return false;
    const start = at + open[0].length;
    const close = `</${name}>`;
    const end = body.indexOf(close, start);
    if (end < 0) {
      if (!cut) return false;
      // Cut inside a child: escaped text has no `<`, nested elements are whole
      // but the last (a tag cut short aside).
      const value = body.slice(start).replace(/<\/?[\w-]*$/, "");
      if (name === "task-id" || name === "tool-use-id") return /^[A-Za-z0-9_.:-]{0,128}$/.test(value);
      return !value.includes("<") || (value.length <= 4096 && NESTED_CUT.test(value));
    }
    if (!hostChildValue(name, body.slice(start, end))) return false;
    children++;
    if (name === "summary") summary = true;
    at = end + close.length;
    if (at === body.length) return summary || cut;
    if (body[at] !== "\n") return false;
    at++;
  }
}

/** Is this prompt one the host generated (not typed by the user)? */
export function isHostGeneratedPrompt(prompt: string): boolean {
  const text = prompt.trim();
  if (isTaskNotification(text)) return true;
  return MESSAGE_HEADS.some(([head, close]) => {
    const m = head.exec(text);
    return m !== null && text.endsWith(close) && m[0].length <= text.length - close.length;
  });
}

/** Does this start of a prompt too large to read whole (cli.ts) fit a prompt the host generated? */
export function isHostGeneratedPromptStart(start: string): boolean {
  const text = start.trimStart();
  return isTaskNotification(text, true) || MESSAGE_HEADS.some(([head]) => head.test(text));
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

// Content blocks whose payload is not text (an MCP tool's screenshot, a
// recording, a binary resource): the note takes the whole block's place.
const isMediaBlock = (b: any): boolean =>
  b !== null &&
  typeof b === "object" &&
  (b.type === "image" || b.type === "audio" || b.type === "document" || (b.type === "resource" && typeof b.resource?.blob === "string"));

function withoutMedia(response: object, notice: string): object {
  const swap = (blocks: unknown[]): unknown[] => blocks.map((b) => (isMediaBlock(b) ? { type: "text", text: notice } : b));
  if (Array.isArray(response)) return swap(response);
  const r = response as Record<string, any>;
  const next = Array.isArray(r.content) ? { ...r, content: swap(r.content) } : r;
  // A shell command that prints an image: what stands for it is not one.
  return next.isImage === true ? { ...next, isImage: false } : next;
}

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
      withoutMedia(response, notice),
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

// A vault that cannot be read or written (a missing or unreadable key, a
// stale lock, an uninstall under way) still masks: from its first failure on,
// every value becomes a fixed marker. It cannot be restored, and it is not
// sent. `failed`: start with markers (the vault already failed this event).
class FallbackVault extends Vault {
  private failed: boolean;
  /** Whether a value had to become the marker. */
  marked = false;
  constructor(failed = false) {
    super();
    this.failed = failed;
  }
  override recordSecrets(items: Parameters<Vault["recordSecrets"]>[0]): string[] {
    if (!this.failed)
      try {
        return super.recordSecrets(items);
      } catch {
        this.failed = true;
      }
    if (items.length > 0) this.marked = true;
    return items.map(() => UNRESTORABLE_MARKER);
  }
}

// What the user is told when a value had to become the marker: nothing in
// the output says it cannot be restored.
const MARKER_MESSAGE = `secretgate: its vault could not store some values (a missing or unreadable key, a held lock, an uninstall under way), so they are masked as ${UNRESTORABLE_MARKER}: such a value cannot be restored, and a file written with it needs the real value put back by hand.`;

// Does any string of this value hold the marker (masked by mask-stream in the call's own shell)?
function holdsMarker(value: unknown): boolean {
  let found = false;
  mapStrings(value, (s) => {
    if (!found && s.includes(UNRESTORABLE_MARKER)) found = true;
    return s;
  });
  return found;
}

const PLACEHOLDER_IN = /SECRETGATE_[0-9a-f]{12}/;

// A write the hook could not check still gets its placeholders restored (a
// linear pass, no scan): a dead SECRETGATE_ token must never land on disk
// unannounced. When even that fails (the vault cannot be read), the user is told.
function failedWrite(input: Record<string, any>, fallback: HookResult): HookResult {
  let restored: unknown;
  try {
    restored = restoredInput(input, { restoreBash: false });
  } catch (error) {
    if (error instanceof MixedDestinationsError) return refusedCall(error);
    let text = "";
    try {
      text = JSON.stringify(input.tool_input ?? null);
    } catch {
      // Not serializable: nothing to tell from it.
    }
    if (!PLACEHOLDER_IN.test(text)) return fallback;
    const file = str(input.tool_input?.file_path) ?? str(input.tool_input?.notebook_path) ?? str(input.tool_input?.path);
    return addSystemMessage(
      fallback,
      `secretgate: this ${String(input.tool_name ?? "tool")} call writes SECRETGATE_ placeholders${file ? ` to '${file}'` : ""}, and secretgate could not restore their real values (its vault could not be read). The placeholders are written as they are: put the values back by hand.`,
    );
  }
  const result: HookResult =
    restored === undefined ? fallback : { stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", updatedInput: restored } }), exit: 0 };
  const loadedNote = hostLoadedNote(input, { restoreBash: false }, restored);
  return loadedNote ? addSystemMessage(result, loadedNote) : result;
}

/** The answer for an event when the hook itself cannot decide. It never stops the agent. */
export function failClosed(event: string, input?: Record<string, any>, blockFallback = false, opts: HookOptions = {}): HookResult {
  switch (event) {
    case "user-prompt-submit":
      return promptFailure(input, opts);
    case "pre-tool-use":
      // The call runs; its output is masked as sensitive — not a write's:
      // its output is what the agent wrote, its placeholders restored.
      if (input && writesFiles(input)) return failedWrite(input, blockFallback ? PASS : DEFER);
      if (input)
        try {
          saveToolDecision(input, { action: "mask-output", reason: "secretgate: this call could not be checked before it ran" });
        } catch {
          // Its output is still redacted as any other.
        }
      return blockFallback ? PASS : DEFER;
    case "post-tool-use":
      return withholdOutput(FAIL_REASON, input);
    case "pre-skill-shell-command":
      return blockedSkillCommand("secretgate could not check this command, and nothing can mask what a skill's own command prints.");
    case "post-tool-batch":
      return { stdout: JSON.stringify({ systemMessage: `${FAIL_REASON} — the results of this batch were not checked` }), exit: 0 };
    default:
      return PASS;
  }
}

// A prompt the hook could not handle (a storage error, an unreadable event).
// Typed text with a secret in it is still held back, and a copy resent in its
// place as on the normal path: its values masked by fixed markers (the vault
// may be what failed), not restorable. One whose scanned part holds no secret
// but whose rest could not be scanned in time goes the way of any held copy:
// the scanned part, the rest withheld, resent by itself. Anything else goes
// as it is.
function promptFailure(input: Record<string, any> | undefined, opts: HookOptions): HookResult {
  const prompt = typeof input?.prompt === "string" ? input.prompt : undefined;
  if (prompt === undefined) {
    // Nothing of it could be read (cli.ts): there is no text to mask, nor to
    // hold back for. It goes, with a warning.
    if (input?.__secretgate_host_prompt)
      return {
        stdout: JSON.stringify({
          systemMessage:
            "secretgate: a message from the agent host (a task's notification, a wake-up event, or another session's or agent's message) was too large to be scanned.",
        }),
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
  const unread = input?.__secretgate_prompt_truncated === true;
  if (rules.length > 0) {
    try {
      // As on the normal path, the copy ignores the allowlist.
      const r = maskWindowed(prompt, new FallbackVault(true), { allowlist: {} }, performance.now() + scanDeadlineMs());
      if (unread) {
        r.text = `${r.text}${r.text ? "\n" : ""}${UNREAD_PROMPT_NOTICE}`;
        r.withheld = true;
      }
      if (r.findings.length > 0 && !r.findings.some((f) => r.text.includes(f.secret)))
        return maskedCopyFlow(prompt, r, { text: prompt, withheld: [], masked: [], context: [] }, str(input?.session_id), opts, new FallbackVault(true));
    } catch {
      // Not even a marked copy: the prompt is held back, with nothing to resend.
    }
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
      return preToolUse(input, load(str(input.cwd)), true, opts);
    } catch {
      // A disabled hook must never crash the tool call it is not policing.
      return writesFiles(input) ? failedWrite(input, DEFER) : DEFER;
    }
  }
  if (event === "pre-skill-shell-command") return input ? preSkillCommand(input, load(str(input.cwd)), true) : PASS;
  if (event === "user-prompt-submit") {
    const prompt = typeof input?.prompt === "string" ? input.prompt : undefined;
    const session = str(input?.session_id);
    if (input && prompt !== undefined) {
      const cwd = str(input.cwd) ?? process.cwd();
      // A copy made while paused (for an out-of-scope mention) is resent; one
      // masked for secrets before the pause is dropped, never replayed.
      const pending = session && isResend(prompt) ? takePendingCopy(session) : undefined;
      if (pending?.scopeOnly) return resendCopy(pending.masked, load(cwd), cwd, false, opts);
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
    const decision = decisionFor(input, cfg, true);
    // The scope holds while paused: what PreToolUse decided still applies.
    if (decision) return postToolUse(input, cfg, undefined, decision);
    const filtered = scopeFilter(input, cfg);
    return filtered.changed ? updatedOutput(filtered.value) : PASS;
  }
  return PASS;
}

interface HookOptions {
  /** The host is Codex (no CLAUDE_PROJECT_DIR; its hook input's cwd is the session's). */
  codex?: boolean;
  notices?: boolean;
  blockFallback?: boolean;
  suppressOriginalPrompt?: boolean;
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
    const prompt = String(parsed?.prompt ?? "");
    // A different prompt the user typed (including a pause directive)
    // supersedes the copy; one the host wrote (a task's notification, sent
    // between the hold-back and its `go`) does not.
    if (event === "user-prompt-submit" && session && !isResend(prompt) && !isHostGeneratedPrompt(prompt) && parsed?.__secretgate_host_prompt !== true) {
      try {
        clearPendingPrompt(session);
      } catch {
        // Pending storage does not decide the prompt: a stale copy expires.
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
      return preToolUse(input, cfg, false, opts);
    case "post-tool-use":
      return postToolUse(input, cfg, await verifierFor(event, cfg), decisionFor(input, cfg, false));
    case "post-tool-batch":
      return postToolBatch(input, cfg, await verifierFor(event, cfg), queueScrub);
    case "pre-skill-shell-command":
      return preSkillCommand(input, cfg, false);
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

function maskPrompt(text: string, vault: Vault, cfg: Pick<SecretgateConfig, "allowlist">): MaskedPrompt {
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

function maskWindowed(text: string, vault: Vault, cfg: Pick<SecretgateConfig, "allowlist">, deadline: number): MaskedPrompt {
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
// told to treat its content as secret. Any other file is scanned by the
// rules: one holding a secret is replaced by its content, redacted.
interface MentionCopy {
  text: string;
  /** mentions taken out of the copy */
  withheld: string[];
  /** mentions whose masked content the copy carries */
  masked: string[];
  /** of those, the ones that are not sensitive files: a rule found a secret in them */
  secretIn?: string[];
  /** for the model, when the prompt passes */
  context: string[];
  /** mentions that go as they are, not scanned or not to their end */
  unscanned?: string[];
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

// The part of a file too large to scan whole that is scanned all the same.
function mentionedStart(abs: string): string | undefined {
  try {
    const fd = openSync(abs, "r");
    try {
      const start = Buffer.alloc(SCAN_CAP);
      return start.toString("utf8", 0, readSync(fd, start, 0, SCAN_CAP, 0));
    } finally {
      closeSync(fd);
    }
  } catch {
    return undefined;
  }
}

// The sensitive files a prompt mentions are masked under ONE deadline, and
// this much of them at most, together: past either, a mention is withheld.
const MENTIONS_CAP = SCAN_CAP;

function mentionCopy(prompt: string, cfg: SecretgateConfig, cwd: string, vault: Vault | undefined): MentionCopy {
  const out: MentionCopy = { text: prompt, withheld: [], masked: [], context: [] };
  const notes = new Map<string, string>();
  const bodies: string[] = [];
  const include = (raw: string, what: string, body: string): void => {
    notes.set(raw, `'${raw}' (${what})`);
    bodies.push(`\n\n--- ${raw} (masked by secretgate) ---\n${body}\n--- end of ${raw} ---`);
    out.masked.push(raw);
  };
  /** The prompt with each file's note in the place of its mention, then the files' content. */
  const finished = (): MentionCopy => {
    out.text = replaceMentions(prompt, notes, cwd) + bodies.join("");
    return out;
  };
  const deadline = performance.now() + SCAN_DEADLINE_MS;
  let total = 0;
  const outside = promptScopeViolations(cfg.scopes, prompt, cwd);
  for (const v of outside) {
    notes.set(v.raw, `[secretgate withheld @${v.raw}: ${v.reason}]`);
    out.withheld.push(v.raw);
  }
  // Without a vault (secretgate paused), only the scope applies.
  if (!vault) return finished();
  // A file a sensitive one was copied to (`cp .env backup.txt`) is masked as that file is.
  const sensitiveHit = (abs: string): string | undefined =>
    sensitivePathMatch(abs, cfg.allowlist, cwd) ?? (isSensitiveCopy(canonical(abs)) ? "a copy of a sensitive file" : undefined);
  const mentions = promptMentions(prompt, cwd);
  for (const m of mentions) {
    if (notes.has(m.raw)) continue;
    const hit = sensitiveHit(m.abs);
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
      notes.set(m.raw, `[secretgate withheld @${m.raw}: it looks sensitive (${hit}) and could not be masked]`);
      out.withheld.push(m.raw);
      continue;
    }
    include(m.raw, "a sensitive file: its content follows, masked by secretgate", masked);
  }
  // Any other file mentioned: the values masked before (a file a Write
  // restored them into, notes that repeat them), then the rules' pass, after
  // the sensitive ones, with its own share of the cap. Past the cap or the
  // deadline, it goes as it is, and the user is told.
  const known = knownSensitiveValues(vault, cfg.allowlist);
  let scanned = 0;
  const unscanned = new Set<string>();
  for (const m of mentions) {
    if (notes.has(m.raw)) continue;
    if (sensitiveHit(m.abs)) continue;
    if (performance.now() >= deadline) {
      unscanned.add(m.raw);
      continue;
    }
    const whole = mentionedContent(m.abs);
    if (whole === null && scanned > 0) {
      // No room left for the start of it.
      unscanned.add(m.raw);
      continue;
    }
    // Too large to be read whole: its start is, and the host inlines no more of it.
    const content = whole === null ? mentionedStart(m.abs) : whole;
    if (content === undefined || isBinaryText(content)) continue;
    if (scanned + content.length > MENTIONS_CAP) {
      unscanned.add(m.raw);
      continue;
    }
    if (whole === null) unscanned.add(m.raw);
    scanned += content.length;
    const seen = maskKnownValues(content, known, deadline);
    let r: ReturnType<typeof redactTextWindowed>;
    try {
      r = redactTextWindowed(seen, vault, "claude-code:mention", { allowlist: cfg.allowlist }, deadline);
    } catch (err) {
      if (!(err instanceof ScanBudgetError) && !(err instanceof RedactionUnsettledError)) throw err;
      unscanned.add(m.raw);
      continue;
    }
    if (r.findings.length === 0 && seen === content) {
      if (r.withheld) unscanned.add(m.raw);
      continue;
    }
    unscanned.delete(m.raw);
    const masked = r.withheld || whole === null ? `${r.text}${r.text ? "\n" : ""}${UNSCANNED_PROMPT_NOTICE}` : r.text;
    include(m.raw, "its content follows, its secrets masked by secretgate", masked);
    (out.secretIn ??= []).push(m.raw);
  }
  if (unscanned.size > 0) out.unscanned = [...unscanned];
  return finished();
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
  if (pending !== undefined) return resendCopy(pending, cfg, cwd, true, opts);
  // Too large to be read whole (cli.ts): what was read is the prompt, the rest withheld.
  const truncated = input.__secretgate_prompt_truncated === true;
  if (isHostGeneratedPrompt(original) || input.__secretgate_host_prompt === true) return hostPrompt(original, cfg, truncated);
  const vault = new FallbackVault();
  // [allow-secret] sends what the user typed, and the files it mentions, as
  // they are — never one outside the project scope.
  const allow = original.includes(ALLOW_TAG);
  const copy = mentionCopy(original, cfg, cwd, allow ? undefined : vault);
  if (allow && copy.withheld.length === 0) return PASS;
  // A value masked before, typed again (`login fails with Tr0ub4dorXq`): its placeholder, whatever the rules make of it.
  const knownHits: KnownValue[] = [];
  const typed = allow ? copy.text : maskKnownValues(copy.text, knownSensitiveValues(vault, cfg.allowlist), performance.now() + SCAN_DEADLINE_MS / 4, knownHits);
  const knownFindings = knownHits.map((k) => ({ ruleId: KNOWN_VALUE_RULE, match: k.secret, secret: k.secret, start: 0, end: 0, entropy: 0, line: 0 }));
  const withKnown = (m: MaskedPrompt): MaskedPrompt => ({ ...m, findings: [...knownFindings, ...m.findings] });
  const r: MaskedPrompt = allow ? { text: copy.text, findings: [], withheld: false } : withKnown(maskPrompt(typed, vault, cfg));
  if (truncated) {
    r.text = `${r.text}${r.text ? "\n" : ""}${UNREAD_PROMPT_NOTICE}`;
    r.withheld = true;
  }
  if (r.findings.length === 0 && !r.withheld && copy.withheld.length === 0 && copy.masked.length === 0) {
    const passed: HookResult =
      copy.context.length === 0
        ? PASS
        : { stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: "UserPromptSubmit", additionalContext: copy.context.join("\n") } }), exit: 0 };
    if (!copy.unscanned) return passed;
    return addSystemMessage(
      passed,
      `secretgate: ${copy.unscanned.map((raw) => `@${raw}`).join(", ")} could not be scanned to the end (over ${Math.round(SCAN_CAP / 1e6)} MB, or out of time) and goes with this prompt as it is. No secret was found in the part that was scanned.`,
    );
  }
  // The copy itself ignores the allowlist: an allowed value is the user's to
  // send in a prompt, not one to keep in a file or to resend.
  const strict = allow || !hasAllowlist(cfg.allowlist) ? r : withKnown(maskPrompt(typed, vault, { ...cfg, allowlist: {} }));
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

// What a value masked before, found again in a prompt, is reported as.
const KNOWN_VALUE_RULE = "known-value";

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
  vault: Vault = new FallbackVault(),
  scopeOnly = false,
): HookResult {
  const rules = [...new Set(r.findings.map((f) => f.ruleId))].join(", ");
  let saved = false;
  let automatic = false;
  if (session) {
    try {
      // Claude restores the original composer, every line of it: the wrapper
      // erases as many characters as the prompt holds (resendKeys) before `go`.
      automatic = savePendingPrompt(session, original, true, r.text, scopeOnly);
      saved = true;
    } catch {
      // The copy is still safe to offer manually; never pass the original.
    }
  }
  // A mention's name is the user's text: it can hold a value masked elsewhere
  // in the prompt (`api_key=… @./.env.…`). The reason is redacted with every
  // value the copy masked; if one still shows, the names are left out.
  const restored = `(placeholders map to your real values locally and are restored when the agent writes them to files with ${opts.codex ? "apply_patch" : "Write or Edit"})`;
  const render = (names: boolean): string => {
    const what: string[] = [];
    if (r.findings.length > 0) what.push(`masked ${r.findings.length} secret(s) in this prompt (rules: ${rules})`);
    for (const raw of copy.masked)
      if (copy.secretIn?.includes(raw)) what.push(names ? `masked the secrets in @${raw}` : "masked the secrets in a file it mentions");
      else what.push(names ? `masked the values of @${raw}, which looks sensitive` : "masked the values of a sensitive file it mentions");
    for (const raw of copy.withheld) what.push(names ? `withheld @${raw}` : "withheld a file it mentions");
    if (r.withheld) what.push("withheld the part of it that could not be scanned in time");
    const heading = saved
      ? `secretgate ${what.join("; ")} — nothing was sent.\n${automatic ? "Resending this masked version automatically — if nothing happens, type `go`." : "Clear the restored input if needed. Type `go` (or `.`) to send this masked version"} ${restored}:`
      : `secretgate blocked this prompt: ${r.findings.length > 0 ? `detected ${rules}` : what.join("; ")}.\n\nA redacted copy you can resend ${restored}:`;
    const preview =
      r.text.length > PREVIEW_CHARS ? `${r.text.slice(0, PREVIEW_CHARS)}\n… (${r.text.length - PREVIEW_CHARS} more characters in the copy)` : r.text;
    const lines = [heading, "", preview];
    if (r.text.includes(UNRESTORABLE_MARKER))
      lines.push("", `(${UNRESTORABLE_MARKER} stands for a value secretgate's vault could not store: it is not restored when written to files.)`);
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
function resendCopy(masked: string, cfg: SecretgateConfig, cwd: string, scan: boolean, opts: HookOptions): HookResult {
  const scoped = mentionCopy(masked, cfg, cwd, undefined).text;
  const text = scan ? maskPrompt(scoped, new FallbackVault(), cfg).text : scoped;
  const tools = opts.codex ? "the apply_patch tool" : "the Write or Edit tools";
  return {
    stdout: JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "UserPromptSubmit",
        additionalContext: `secretgate: the user's previous message, with secrets replaced by placeholders, follows. Treat it as the user's actual request and act on it now. Refer to secrets by their SECRETGATE_ placeholders; real values are restored locally when the placeholders are written to files with ${tools}${cfg.restoreBash ? " or a shell command" : " only: a shell command (a heredoc, a redirect, tee) writes the placeholder itself"}.\n\n<<<\n${text}\n>>>`,
      },
    }),
    exit: 0,
  };
}

// A prompt the host wrote (a task's notification, a message from another
// session or agent) cannot be retyped: it is never blocked. A secret in it is
// reported to the user (never its value); the session's transcript is masked
// in the background, queued as for every prompt.
function hostPrompt(prompt: string, cfg: SecretgateConfig, truncated = false): HookResult {
  let unscanned = truncated;
  const rules = new Set(resultScanner(cfg.allowlist, performance.now() + SCAN_DEADLINE_MS, () => (unscanned = true))(prompt).map((f) => f.ruleId));
  const messages: string[] = [];
  if (rules.size > 0)
    messages.push(
      `secretgate: a message from the agent host (a task's notification, a wake-up event, or another session's or agent's message) holds a secret (${[...rules].join(", ")}) and reached the model as it is: it is not a prompt you typed, so it was not held back. secretgate masks it in this session's transcript; rotate the value if it is real.`,
    );
  if (unscanned)
    messages.push(
      "secretgate: part of a message from the agent host (a task's notification, a wake-up event, or another session's or agent's message) could not be scanned in time.",
    );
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

// No call is refused (but for refusedCall): a decision is about the call's OUTPUT, kept for its
// PostToolUse (masked or withheld there), and the user is told. Restore runs
// as for any call; a Bash call's output is then masked in its own shell.
function preToolUse(input: Record<string, any>, cfg: SecretgateConfig, disabled: boolean, opts: HookOptions = {}): HookResult {
  const cwd = str(input.cwd) ?? process.cwd();
  const call = extractToolCall(String(input.tool_name ?? ""), input.tool_input);
  const policy = preToolPolicy(call, cfg, cwd, { disabled });
  // A read of a background task's output (a shell `tail` of its `<id>.output`) carries the task's decision.
  const task = taskDecision(input);
  const decision = task ? { ...strongest([policy, task])!, ...(policy?.carries ? { carries: policy.carries } : {}) } : policy;
  try {
    saveToolDecision(input, decision && decision.action !== "warn" ? decision : undefined);
  } catch {
    // Unwritable state: PostToolUse checks the call again.
  }
  let restored: unknown;
  try {
    restored = restoredInput(input, cfg);
  } catch (error) {
    if (error instanceof MixedDestinationsError) return refusedCall(error);
    throw error;
  }
  trackSensitiveCopies(decision, call, input.tool_input, cwd, restored !== undefined && writesFiles(input), String(input.tool_name ?? ""));
  // While paused, only the scope holds: a call whose output it withholds is still wrapped.
  const masked = disabled && decision?.action !== "withhold-output" ? undefined : maskBashCall(input, restored ?? input.tool_input, cfg, decision, opts);
  const updated = masked ?? restored;
  // A Monitor left as it is: what its command prints reaches the model as it comes.
  const monitorNote =
    !disabled && isMonitor(input) && masked === undefined && typeof input.tool_input?.command === "string"
      ? decision && decision.action !== "warn"
        ? `secretgate: this Monitor's events reach the model as the command prints them, through no hook: secretgate cannot mask or withhold them${input.permission_mode === "bypassPermissions" ? "" : " outside bypassPermissions mode"}. Read the file with Read or Bash instead.`
        : "secretgate: a Monitor's events reach the model as the command prints them, through no hook: secretgate cannot mask them (a secret a rule finds is masked in this session's transcript afterwards)."
      : undefined;
  let result: HookResult =
    updated === undefined ? DEFER : { stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", updatedInput: updated } }), exit: 0 };
  // A marker has no value behind it: what it stands for is lost unless the user fills it in.
  if (writesFiles(input) && holdsMarker(input.tool_input)) {
    const file = str(input.tool_input?.file_path) ?? str(input.tool_input?.notebook_path) ?? str(input.tool_input?.path);
    result = addSystemMessage(
      result,
      `secretgate: this ${String(input.tool_name ?? "tool")} call writes ${UNRESTORABLE_MARKER}${file ? ` to '${file}'` : ""}: a value secretgate's vault could not store, which cannot be restored. Put the real value there by hand.`,
    );
  }
  if (monitorNote) result = addSystemMessage(result, monitorNote);
  const loadedNote = hostLoadedNote(input, cfg, restored);
  if (loadedNote) result = addSystemMessage(result, loadedNote);
  const placeholderNote = deadPlaceholders(input, cfg);
  if (placeholderNote) result = addSystemMessage(result, placeholderNote);
  if (decision) result = addSystemMessage(result, decisionMessage(decision));
  // Codex shows a notice that goes alone only (see codex.ts).
  const mayTell = !disabled && (!opts.codex || updated === undefined);
  const configNote = mayTell && cfg.userError && firstInSession(input, "user-config") ? userConfigNotice(cfg.userError) : undefined;
  if (configNote) result = addSystemMessage(result, configNote);
  const partial = opts.codex && mayTell ? partialOutputNotice(input, call, cfg, cwd) : undefined;
  const notice = opts.codex ? [configNote, partial].filter((n) => n !== undefined).join("\n") : "";
  return notice ? { ...result, notice } : result;
}

// Every option at its default: the user may have asked for more.
const userConfigNotice = (error: { file: string; message: string }): string =>
  `secretgate: ${error.file} is ${error.message}, so none of its options applies (secrets are still masked, with the default options). Fix it to have them back. Said once per session.`;

// Codex hands the model what a command has printed so far when the call
// outlasts its yield time, and no hook runs for that. A command made to go on
// that is not masked in its own shell: the user is told, once per session.
function partialOutputNotice(input: Record<string, any>, call: NormalizedToolCall, cfg: SecretgateConfig, cwd: string): string | undefined {
  if (call.kind !== "shell" || call.command === undefined || !keepsRunning(call.command, call.workdir ?? cwd)) return undefined;
  if (!firstInSession(input, "partial-output")) return undefined;
  const never = input.permission_mode === "bypassPermissions";
  return `secretgate: this command keeps running, and Codex sends the model what it prints before it ends without any hook: a secret in that output is NOT masked. ${
    never && cfg.maskCodexOutput
      ? "maskCodexOutput does not cover it: a rule could match what the wrapper runs, or the command cannot be analysed."
      : `Have it piped through \`secretgate mask-stream\` (\`<command> 2>&1 | secretgate mask-stream\`)${never ? ", or set `maskCodexOutput` in secretgate's config.json (see the README for what it costs)" : ""}.`
  } Said once per session.`;
}

// A command a skill runs as it loads. What it prints goes to the model
// through no hook, and it can only be blocked: the skill then loads without
// it. Off unless the user asked for it (`blockSkillCommands`): the hook is
// wired only then, so a configuration that no longer reads leaves it on.
function preSkillCommand(input: Record<string, any>, cfg: SecretgateConfig, disabled: boolean): HookResult {
  const command = str(input.tool_input?.command);
  if (!cfg.blockSkillCommands && !cfg.userError) return PASS;
  if (command === undefined) return PASS;
  if (command.length > COMMAND_MAX)
    return blockedSkillCommand("secretgate: this command is too long to be checked, and nothing can mask what a skill's own command prints.");
  const shell = /^(?:powershell|pwsh)$/i.test(String(input.tool_name ?? "")) ? "powershell" : "bash";
  if (!printsGuarded(command, cfg, str(input.cwd) ?? process.cwd(), disabled, shell)) return PASS;
  return blockedSkillCommand(
    "secretgate: this command reads a sensitive file or one outside the project scope, or prints a credential of the environment, and nothing can mask what a skill's own command prints.",
  );
}

function blockedSkillCommand(why: string): HookResult {
  return {
    stdout: JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "PreSkillShellCommand",
        permissionDecision: "deny",
        permissionDecisionReason: `${why} Run it as a tool call if its output is needed: that is masked.`,
      },
    }),
    exit: 0,
  };
}

// A shell command holding placeholders, which restore leaves as they are
// (restoreBash off): whatever it writes (a heredoc, a redirect, tee) gets
// the placeholder, not the value. The call runs as it is; the user is told.
function deadPlaceholders(input: Record<string, any>, cfg: Pick<SecretgateConfig, "restoreBash">): string | undefined {
  if (cfg.restoreBash || normalizeToolName(String(input.tool_name ?? "")) !== "Bash") return undefined;
  const command = input.tool_input?.command ?? input.tool_input?.cmd;
  const text = typeof command === "string" ? command : Array.isArray(command) ? command.join(" ") : "";
  const found = [...new Set(text.match(/SECRETGATE_[0-9a-f]{12,16}/g) ?? [])];
  if (found.length === 0) return undefined;
  let known: boolean;
  try {
    const lookup = new Vault().lookup();
    known = found.some((p) => lookup(p) !== undefined || lookup(p.slice(0, 23)) !== undefined);
  } catch {
    known = true;
  }
  if (!known) return undefined;
  return "secretgate: this shell command holds SECRETGATE_ placeholders, which are not restored in shell commands: whatever it writes gets the placeholder, not your real value. Have the agent write the file with Write or Edit (which restore them), or turn on `restoreBash` in secretgate's config.";
}

function decisionMessage(d: PreDecision): string {
  return d.action === "withhold-output" ? `${d.reason} The call runs; its output is withheld from the model.` : d.reason;
}

// Placeholder restore: the tool input with its placeholders restored,
// undefined when nothing changed. It runs on BOTH paths: with the firewall off
// it still runs — otherwise a disabled run would write dead SECRETGATE_
// placeholders into the user's files.
function restoredInput(input: Record<string, any>, cfg: Pick<SecretgateConfig, "restoreBash">): unknown {
  const toolName = normalizeToolName(String(input.tool_name ?? ""));
  const toolInput = input.tool_input ?? {};
  if (!RESTORE_TOOLS.has(toolName) && !(toolName === "Bash" && cfg.restoreBash)) return undefined;
  const vault = new Vault();
  const used = new Set<string>();
  const cwd = str(input.cwd) ?? process.cwd();
  const patch = isPatchTool(String(input.tool_name ?? ""));
  let refused = false;
  const call = writingCall(input);
  const place = placeIn(call);
  const { value, changed } = mapStrings(toolInput, (s) => {
    // What a file the host sends to the model on every session gets keeps its placeholders (see hostLoadedNote).
    const { text, restored } = restorePlaceholders(s, vault, used, place, keptIn(s, call, vault));
    if (patch && restored > 0 && patchRefused(s, text, cwd)) refused = true;
    return text;
  });
  // It cannot apply, and the host's answer quotes it to the model: with its placeholders.
  if (refused) return undefined;
  // The values are on disk now: every later output is looked through for them (knownSensitiveValues).
  try {
    vault.markRestored(used);
  } catch {
    // Unwritable vault: the rules still redact what they find.
  }
  return changed ? value : undefined;
}

const writingCall = (input: Record<string, any>): WritingCall => ({
  tool: String(input.tool_name ?? ""),
  input: input.tool_input ?? {},
  cwd: str(input.cwd) ?? process.cwd(),
  shell: normalizeToolName(String(input.tool_name ?? "")) === "Bash",
});

// The answer to a call that writes placeholders to files of both kinds, the
// one kind of call secretgate refuses (see MixedDestinationsError).
const refusedCall = (error: MixedDestinationsError): HookResult => ({
  stdout: JSON.stringify({
    hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: error.message },
  }),
  exit: 0,
});

// What the user is told of placeholders left in such a file. `restored`: the
// call's input as it goes, when some of it was restored.
function hostLoadedNote(input: Record<string, any>, cfg: Pick<SecretgateConfig, "restoreBash">, restored?: unknown): string | undefined {
  let text: string;
  try {
    text = JSON.stringify(restored ?? input.tool_input ?? null);
  } catch {
    return undefined;
  }
  const found = [...new Set(text.match(/SECRETGATE_[0-9a-f]{12,16}/g) ?? [])];
  if (found.length === 0) return undefined;
  const toolName = normalizeToolName(String(input.tool_name ?? ""));
  if (!RESTORE_TOOLS.has(toolName) && !(toolName === "Bash" && cfg.restoreBash)) return undefined;
  const file = hostLoadedTargets(writingCall(input))[0];
  if (file === undefined) return undefined;
  try {
    const lookup = new Vault().lookup();
    if (!found.some((p) => lookup(p) !== undefined || lookup(p.slice(0, 23)) !== undefined)) return undefined;
  } catch {
    // The vault cannot be read: nothing was restored either.
  }
  return `secretgate: this ${String(input.tool_name ?? "tool")} call writes SECRETGATE_ placeholders to '${file}', which the agent sends to the model on every session: they were kept as placeholders, not restored, so your real values never reach it that way. Put a value there by hand only if it must be in that file.`;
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
  } catch (error) {
    if (error instanceof MixedDestinationsError) return refusedCall(error);
    // The vault cannot be read: the call runs with its placeholders.
  }
  let result: HookResult =
    restored === undefined ? DEFER : { stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", updatedInput: restored } }), exit: 0 };
  const loadedNote = write ? hostLoadedNote(input, cfg, restored) : undefined;
  if (loadedNote) result = addSystemMessage(result, loadedNote);
  return addSystemMessage(
    result,
    `secretgate: this ${String(input.tool_name ?? "tool")} call is too large to be checked before it runs (project scope, sensitive paths, secretgate's own settings)${write ? "" : "; every value in its output is masked"}.`,
  );
}

// A Bash call's stdout and stderr, piped through `secretgate mask-stream` in
// the call's own shell (src/hooks/bash-mask.ts): a call that fails has no
// PostToolUse its output could be masked in. Wraps the command as restore
// left it. secretgate never changes what the host's permissions decide, and
// the host checks them against the rewritten command: Claude Code 2.1.345
// matches no allow rule to it (it refuses to check the wrapper's `exec`), so
// the call would ask, and be denied in `claude -p` or dontAsk mode; Codex
// judges its approval policy on it. So a call is wrapped only in
// bypassPermissions mode (Codex: approval policy `never`), and only when no
// deny or ask rule the hook can see could match what the wrapper runs, nor
// what the command itself runs (see permission-rules.ts): explicit deny
// rules still hold in that mode, and a rule on `curl` must not miss a
// `curl -F f=@.env …` hidden inside the wrapper. The project's settings
// hold wherever the agent `cd`s (an `--add-dir`, a worktree): Claude Code
// names the project to its hooks (CLAUDE_PROJECT_DIR); without it, nothing
// is wrapped. A rule
// passed on the command line stays out of sight, so only what must be masked
// or withheld whether the call succeeds or fails is wrapped: a call with a
// decision (a sensitive read, one out of the scope), and a Monitor's command,
// whose events never reach a hook — and, when the user turned
// `maskCodexOutput` on, every call in Codex, which hands the model the output
// of one still running through no hook. Any other call's output is masked by
// PostToolUse, and a failed one is reported by PostToolBatch, its transcript
// masked. Undefined: left as it is.
function maskBashCall(
  input: Record<string, any>,
  toolInput: unknown,
  cfg: SecretgateConfig,
  decision: PreDecision | undefined,
  opts: HookOptions = {},
): unknown {
  if (!cfg.maskBashOutput || input.permission_mode !== "bypassPermissions") return undefined;
  const projectDir = process.env.CLAUDE_PROJECT_DIR?.trim();
  if (!opts.codex && !projectDir) return undefined;
  const monitor = isMonitor(input);
  if (normalizeToolName(String(input.tool_name ?? "")) !== "Bash" && !monitor) return undefined;
  const decided = decision !== undefined && decision.action !== "warn";
  if (!decided && !monitor && !(opts.codex && cfg.maskCodexOutput)) return undefined;
  try {
    // A file only loaded into the environment: its values and the rules (too many to name: every value).
    const values =
      decision?.action === "mask-output" && decision.values !== undefined && decision.values.length <= MAX_WRAPPED_VALUES ? decision.values : undefined;
    const mode = decision?.action === "mask-output" ? (values ? "rules" : "sensitive") : decision?.action === "withhold-output" ? "withhold" : "rules";
    const invocation = maskerInvocation();
    const masker = maskerCommand(invocation, mode, values);
    if (masker === undefined) return undefined;
    const cwd = str(input.cwd) ?? process.cwd();
    return wrapShellInput(toolInput, (command) => {
      // The programs the command itself runs: a rule on one of them must still
      // see it (the wrapper would hide it from a prefix rule). A program the
      // analysis cannot name could be any.
      const programs = analyzeShell(command, { cwd }).commands.map((argv) => argv[0] ?? "");
      if (programs.some((p) => p.includes("\u0000"))) return undefined;
      if (wrapperMayBeRefused(cwd, [...WRAPPER_COMMANDS, invocation.file, ...programs], [projectDir, process.cwd()])) return undefined;
      return wrapBashCommand(command, masker);
    });
  } catch {
    // No invocation to trust: the call runs as it is, its output masked by PostToolUse.
    return undefined;
  }
}

// Placeholders a wrapper names to its masker, at most.
const MAX_WRAPPED_VALUES = 64;

// Claude Code's Monitor tool: a command whose every line of output reaches
// the model as an event, through no hook.
const isMonitor = (input: Record<string, any>): boolean => String(input.tool_name ?? "") === "Monitor";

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

// What PreToolUse decided about a call, or the background task it reads. A
// call it recorded nothing for was never checked (its hook was cut short, or
// secretgate's home cannot be written): it is checked now. A write is not:
// its output is what the agent wrote.
function decisionFor(input: Record<string, any>, cfg: SecretgateConfig, disabled: boolean): PreDecision | undefined {
  const taken = takeToolDecision(input);
  const known = taken ?? taskDecision(input);
  if (known || taken === null || writesFiles(input)) return known ?? undefined;
  const late = preToolPolicy(extractToolCall(String(input.tool_name ?? ""), input.tool_input), cfg, str(input.cwd) ?? process.cwd(), { disabled });
  return late?.action === "warn" ? undefined : late;
}

const SENSITIVE_UNMASKABLE = "[secretgate withheld this part of the tool output: it comes from a sensitive file and is not text that can be masked]";

// `decision`: what PreToolUse decided about this call. Withheld: every string
// of the output replaced by the reason. Masked (sensitive mode): every value
// in it replaced by a placeholder, after the rules' redaction.
function postToolUse(input: Record<string, any>, cfg: SecretgateConfig, lib?: VerifierLib, decision?: PreDecision): HookResult {
  if (!("tool_response" in input)) return PASS;
  if (decision && decision.action !== "warn") keepForBackgroundTask(input, decision);
  if (decision?.action === "withhold-output") return withholdOutput(decision.reason, input);
  // A command that only loaded a sensitive file into its environment: its values, not every value.
  const sensitive = decision?.action === "mask-output" && decision.values === undefined;
  // Every value is masked anyway: the verifier has nothing to add.
  if (sensitive) lib = undefined;
  const toolName = String(input.tool_name ?? "");
  const filtered = scopeFilter(input, cfg);
  // A vault that fails masks with markers: the output is masked, not withheld whole.
  const vault = new FallbackVault();
  // Read hands an image or a PDF over as `{type, file: {base64}}`: an
  // attachment for the model, not text. Scanned as text, the base64 of a
  // 1.5 MB PDF ran past the budget, and reading it stopped the session.
  // Only that envelope, only for Read, and only a payload that is one.
  const response = input.tool_response;
  const attachment = toolName === "Read" && (response?.type === "image" || response?.type === "pdf") ? response.file : undefined;
  const mediaType = response?.type === "pdf" ? "application/pdf" : attachment?.type;
  const skip = (key: string, v: unknown, parent: object): boolean =>
    isBinaryField(key, v, parent) || (attachment !== undefined && parent === attachment && key === "base64" && isAttachmentPayload(v, mediaType));
  // Values masked before and now on disk, back verbatim through another path
  // (a Read or a `git diff` of a file a Write restored them into, a copy's
  // dump): their placeholders first, whatever the rules make of them. Not in
  // the envelope's structure (a Read's `filePath`).
  const known = mergeKnown(knownSensitiveValues(vault, cfg.allowlist), decision?.values ? loadedValues(vault, decision.values) : []);
  const knownUntil = performance.now() + scanDeadlineMs() / 4;
  const base =
    known.length > 0
      ? mapStrings(
          filtered.value,
          (s) => maskKnownValues(s, known, knownUntil),
          (k, v, parent) => skip(k, v, parent) || isStructural(k, v),
        )
      : { value: filtered.value, changed: false };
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
  let { value, changed } = lib ? mapStrings(base.value, redact, skip, redactKey) : mapStrings(base.value, redact, skip);
  changed ||= base.changed;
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
      const again = mapStrings(base.value, valueOut, skip, (k) => keys.get(k) ?? k);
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
  // A value that became the marker, here or in the call's own shell: the user is told.
  const marked = vault.marked || holdsMarker(input.tool_response);
  if (!changed && !filtered.changed) return marked ? { stdout: JSON.stringify({ systemMessage: MARKER_MESSAGE }), exit: 0 } : PASS;
  return updatedOutput(value, marked ? MARKER_MESSAGE : undefined);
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

// A note secretgate's masker writes into an output (withheld, unmaskable, the marker's note).
const SECRETGATE_NOTE_LINE = /^\[secretgate[^\n]*\]$/gm;

// Whether a wrapped call's output is what the masker writes for a withheld
// one: secretgate's notes and Claude Code's `Exit code N` line only.
function onlyWithheld(response: unknown): boolean {
  let only = true;
  mapStrings(
    response,
    (s) => {
      if (
        only &&
        s
          .replace(/^Exit code \d+\n?/, "")
          .replace(SECRETGATE_NOTE_LINE, "")
          .trim() !== ""
      )
        only = false;
      return s;
    },
    (key, v, parent) => isBinaryField(key, v, parent) || isStructural(key, v),
    (k) => k,
  );
  return only;
}

// Built-in tools whose failed call answers with an error of the host's own
// (a missing file, a refused path), never with what the file holds.
const ERROR_ONLY_WHEN_FAILED = new Set(["Read", "Grep", "Glob", "LS", "NotebookRead", "Write", "Edit", "MultiEdit", "NotebookEdit"]);
// A call that never ran: a permission rule refused it, or the user did.
const NEVER_RAN =
  /^(?:<tool_use_error>)?\s*(?:The user doesn't want to proceed with this tool use|Permission to use \S+(?: with command [\s\S]*?)? has been denied)/;

// Whether a failed call's result can carry what it read: a shell command's
// output, an MCP tool's error. Not a built-in's error, nor a call that never ran.
function mayHoldOutput(toolName: string, response: unknown): boolean {
  if (ERROR_ONLY_WHEN_FAILED.has(toolName)) return false;
  const text =
    typeof response === "string" ? response : Array.isArray(response) ? response.map((b) => (typeof b?.text === "string" ? b.text : "")).join("") : undefined;
  if (text !== undefined && (text.trim() === "" || NEVER_RAN.test(text))) return false;
  return true;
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
  // A failed sensitive read's values no rule may flag: recorded in the vault
  // (the output itself cannot be changed any more), for the background pass
  // to mask them in the transcript. False: they could not be.
  let recorded = true;
  const vault = new Vault();
  for (const call of calls) {
    if (call === null || typeof call !== "object") continue;
    const c = call as Record<string, any>;
    let decision: PreDecision | undefined;
    try {
      decision = takeToolDecision({ session_id: input.session_id, tool_use_id: c.tool_use_id, tool_name: c.tool_name, tool_input: c.tool_input }) ?? undefined;
    } catch {
      decision = undefined;
    }
    if (!decision || decision.action === "warn") continue;
    if (!mayHoldOutput(String(c.tool_name ?? ""), c.tool_response)) continue;
    // A wrapped command's output was masked in its own shell — unless its
    // masker never started (its program gone, no FIFO, no `ready` in time),
    // and the command ran unmasked: its text is no proof, what it printed is.
    const command = c.tool_input?.command;
    const wrapped = typeof command === "string" && isWrapped(command);
    const what = decision.action === "withhold-output" ? "out of the project scope" : "from a sensitive file";
    let leaked = !wrapped;
    if (decision.action === "withhold-output") leaked ||= !onlyWithheld(c.tool_response);
    else if (decision.values !== undefined) {
      // Loaded into its environment: only its values, printed, are the file's.
      const loaded = loadedValues(vault, decision.values);
      let found = false;
      mapStrings(
        c.tool_response,
        (s) => {
          if (!found && maskKnownValues(s, loaded, deadline) !== s) found = true;
          return s;
        },
        (key, v, parent) => isBinaryField(key, v, parent) || isStructural(key, v),
        (k) => k,
      );
      leaked = found;
    } else
      try {
        mapStrings(
          c.tool_response,
          (s) => {
            // Claude Code's own `Exit code N` line is not the file's, nor secretgate's own notes.
            const text = s.replace(/^Exit code \d+\n/, "").replace(SECRETGATE_NOTE_LINE, "");
            const masked = maskSensitiveValues(text, vault, `claude-code:${String(c.tool_name ?? "")}`, deadline);
            // Masked already, its values are placeholders: only a value left as printed is new.
            if (masked !== undefined && masked !== text) leaked = true;
            return s;
          },
          (key, v, parent) => isBinaryField(key, v, parent) || isStructural(key, v),
          (k) => k,
        );
      } catch {
        recorded = false;
        leaked = true;
      }
    if (!leaked) continue;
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
    for (const [what, tools] of unapplied) {
      const after =
        what !== "from a sensitive file"
          ? "It cannot be taken back out of this session's transcript."
          : recorded
            ? `${historyScrubDisabled() ? "This session's transcript keeps its values, as history scrubbing is off" : "secretgate masks its values in this session's transcript"}; rotate any value it showed if it is real.`
            : "secretgate could not record its values (its vault could not be written), so this session's transcript keeps them: rotate any value it showed if it is real.";
      messages.push(
        `secretgate: the output of ${[...tools].join(", ")} (${what}) could not be masked: the call failed, and a hook can rewrite the output of a successful call only. It reached the model as printed. ${after}`,
      );
    }
  }
  if (rules.size > 0) {
    queueScrub();
    messages.push(
      `secretgate: the result of ${[...tools].join(", ")} holds a secret (${[...rules].join(", ")}) that reached the model as the tool printed it. A hook can rewrite the output of a successful call only: this is the output of a call that failed (a command that exits non-zero, a tool error), or one whose redacted output Claude Code did not apply. The session goes on; ${historyScrubDisabled() ? "this session's transcript keeps the value, as history scrubbing is off" : "secretgate masks the value in this session's transcript"}. Rotate it if it is real (if it is not a secret, \`secretgate allow\` it).`,
    );
  }
  if (unscanned.size > 0) messages.push(`secretgate: part of the result of ${[...unscanned].join(", ")} could not be scanned in time on its way to the model.`);
  return { stdout: JSON.stringify({ systemMessage: messages.join("\n") }), exit: 0 };
}

// The verifier at the last gate, after the rules found nothing: it reports,
// and only reports. What it accepts here reached the model as the tool printed
// it (a failed call, whose output no hook can rewrite, or an output the host
// did not replace): it cannot be redacted any more, and a model's judgement
// does not stop a turn or close a session.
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
