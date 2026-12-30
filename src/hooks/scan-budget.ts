import type { UserAllowlist } from "../engine/allowlist.js";
import { type Finding, ScanBudgetError } from "../engine/scanner.js";
import { detectWindows, type RedactResult, RedactionUnsettledError, redactText, redactTextWindowed, WINDOW_CHARS } from "../redact.js";
import type { Vault } from "../vault/vault.js";

export const SCAN_CAP = 2 * 1024 * 1024;
// Wall-clock budget per hook scan. Well under a typical agent hook timeout so a
// crafted payload can't stall the hook into a fail-open timeout; past it, what
// is left unscanned is withheld (see eventRedactor).
export const SCAN_DEADLINE_MS = 5000;

// For tests only: the budget a scan of tool output is held to. An input that
// takes the rules about as long as the budget gets either answer (the rules'
// result, or the withheld one past the budget) depending on the machine's
// speed; a test that compares two runs fixes the budget so that both give the
// same one. Never set outside tests.
let deadlineOverride: number | undefined;
/** For tests: replace the budget of a tool-output scan (undefined restores SCAN_DEADLINE_MS). */
export function setScanDeadlineMs(ms: number | undefined): void {
  deadlineOverride = ms;
}
/** The budget of a tool-output scan: SCAN_DEADLINE_MS unless a test replaced it. */
export function scanDeadlineMs(): number {
  return deadlineOverride ?? SCAN_DEADLINE_MS;
}

// A field that holds an image or a sound is not text and is left out of the
// scan — for what it HOLDS, not for what it is called. On any tool, `{type:
// "image", data: "…"}` used to be skipped unread, and `AWS <key id> <secret
// key>` passed for base64 because the pattern allowed spaces.
export function isBinaryField(key: string, value: unknown, parent: { type?: string; encoding?: unknown; mime?: unknown; mimeType?: unknown }): boolean {
  const media = ["image", "audio"].includes(parent.type ?? "");
  if ((key === "data" || key === "base64") && media) return isAttachmentPayload(value, parent.mimeType ?? parent.mime);
  if ((key === "url" || key === "uri") && typeof value === "string") {
    const m = /^data:((?:image|audio)\/[^;,]*)(?:;[^;,]*)*;base64,/.exec(value);
    return m !== null && isAttachmentPayload(value.slice(m[0].length), m[1]);
  }
  // OpenCode 2 `read` of an image: `{ content, encoding: "base64", mime: "image/png" }`.
  if (key === "content" && parent.encoding === "base64" && typeof parent.mime === "string" && /^(image|audio)\//.test(parent.mime))
    return isAttachmentPayload(value, parent.mime);
  return false;
}

const ascii = (text: string): number[] => [...text].map((c) => c.charCodeAt(0));
// The first bytes of the formats an attachment comes in: [offset, bytes].
const SIGNATURES: Array<Array<[number, number[]]>> = [
  [[0, [0x89, ...ascii("PNG\r\n"), 0x1a, 0x0a]]],
  [[0, [0xff, 0xd8, 0xff]]], // JPEG
  [[0, ascii("GIF87a")]],
  [[0, ascii("GIF89a")]],
  [
    [0, ascii("RIFF")],
    [8, ascii("WEBP")],
  ],
  [
    [0, ascii("RIFF")],
    [8, ascii("WAVE")],
  ],
  [
    [0, ascii("FORM")],
    [8, ascii("AIF")],
  ],
  [[0, [0x49, 0x49, 0x2a, 0x00]]], // TIFF
  [[0, [0x4d, 0x4d, 0x00, 0x2a]]],
  [[4, ascii("ftyp")]], // HEIC, AVIF, MP4, M4A
  [[0, [0x00, 0x00, 0x01, 0x00]]], // ICO
  [[0, ascii("8BPS")]],
  [[0, ascii("OggS")]],
  [[0, ascii("fLaC")]],
  [[0, ascii("ID3")]],
  [[0, ascii("MThd")]],
  [[0, [0x1a, 0x45, 0xdf, 0xa3]]], // WebM, Matroska
];
// Too short to prove anything alone: only with a declared type that agrees.
const SIGNATURES_BY_TYPE: Array<[RegExp, number[], number?]> = [
  [/^image\/(?:x-)?(?:ms-)?bmp$/, ascii("BM")],
  [/^image\/jxl$/, [0xff, 0x0a]],
  [/^audio\/(?:mpeg|mp3|aac|aacp)$/, [0xff, 0xe0], 0xe0], // frame sync: 11 set bits
];

function hasSignature(head: Buffer, declared: string): boolean {
  const at = (offset: number, bytes: number[]): boolean => bytes.every((b, i) => head[offset + i] === b);
  if (SIGNATURES.some((parts) => parts.every(([offset, bytes]) => at(offset, bytes)))) return true;
  for (const [type, bytes, mask] of SIGNATURES_BY_TYPE) {
    if (!type.test(declared)) continue;
    if (mask === undefined ? at(0, bytes) : head[0] === bytes[0] && ((head[1] ?? 0) & mask) === bytes[1]) return true;
  }
  // A PDF: `%PDF-` at the start, after at most the byte-order mark and the
  // blank bytes a reader skips, within the first 1024 bytes.
  let i = at(0, [0xef, 0xbb, 0xbf]) ? 3 : 0;
  while (i < 1024 && [0x00, 0x09, 0x0a, 0x0c, 0x0d, 0x20].includes(head[i] ?? -1)) i++;
  return at(i, ascii("%PDF-"));
}

/**
 * The payload of an image, a sound or a PDF handed over as an attachment:
 * unbroken base64 whose first bytes are those of such a file. The base64
 * alphabet alone proves nothing — a key is letters and digits too. The
 * declared type is not trusted to say what the bytes are (a JPEG filed as a
 * PNG is still an image); it only settles the two-byte signatures. Callers
 * decide WHERE an attachment may stand; this says whether the value is one.
 */
export function isAttachmentPayload(value: unknown, declared?: unknown): value is string {
  if (typeof value !== "string" || value.length < 8 || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) return false;
  return hasSignature(Buffer.from(value.slice(0, 1400), "base64"), typeof declared === "string" ? declared.toLowerCase() : "");
}

/** What replaces the part of a tool output that could not be scanned before the event's deadline. */
export const UNSCANNED_OUTPUT_NOTICE = "[secretgate withheld this part of the tool output: it could not be scanned in time]";
/** The same, for a prompt. */
export const UNSCANNED_PROMPT_NOTICE = "[secretgate withheld this part of the prompt: it could not be scanned in time]";

// A string this short is still scanned after the deadline, out of a small
// grace pool: it is what holds an envelope's structure (`type`, `status`…),
// and replacing that with a notice would make the envelope one the host
// rejects — and then ignores, letting the original through.
const SHORT_CHARS = 1024;
const GRACE_MS = 500;
const SHORT_MS = 50;
// Such strings that came back unchanged, remembered for one event.
const CLEAN_MAX = 512;

// One budget for the entire event, including nested MCP strings.
// No source path is handed to the engine, although a Read names its file: a
// path only ever switches scanning OFF (upstream exempts node_modules,
// lockfiles and vendor trees whole; path-scoped rules stop running elsewhere),
// and a path is what a repository or an agent arranges most easily. Those
// allowlists are for `scan`, where the repository describes its own files.
//
// The budget never fails the event: a long string is scanned in windows (see
// redactTextWindowed), what was scanned is redacted, and only what the deadline
// left unscanned is replaced by `notice`. A string whose redaction cannot be
// trusted (the scan of a short one ran out, it did not settle) is replaced by
// the notice whole. A storage error (the vault) still throws: the caller fails
// closed for the event.
//
// `seen`, when given, receives each string the rules covered whole, with what
// they made of it: the experimental verifier works from there after the
// event's rule pass (src/verifier/hook.ts), never inside it. A string withheld
// in whole or in part is not handed over: what the rules did not read, the
// verifier does not judge either.
export function eventRedactor(
  vault: Vault,
  source: string,
  allowlist: UserAllowlist,
  seen?: (text: string, result: RedactResult, ms: number) => void,
  notice = UNSCANNED_OUTPUT_NOTICE,
): (text: string) => string {
  const deadline = performance.now() + scanDeadlineMs();
  let grace = GRACE_MS;
  // The short strings a structured result repeats (a status, a type, a key):
  // one that came back unchanged is not scanned again.
  const clean = new Set<string>();
  return (text) => {
    if (clean.has(text)) return text;
    const t0 = performance.now();
    let left = deadline - t0;
    // Scanned out of the grace pool, past the event's budget: kept from the
    // verifier, which has no budget left to judge it in either.
    const late = left <= 0;
    if (late && text.length <= SHORT_CHARS && grace > 0) left = Math.min(grace, SHORT_MS);
    try {
      if (text.length > WINDOW_CHARS) {
        const r = redactTextWindowed(text, vault, source, { allowlist }, t0 + Math.max(0, left));
        if (r.withheld) return `${r.text}${r.text ? "\n" : ""}${notice}`;
        seen?.(text, r, performance.now() - t0);
        return r.text;
      }
      if (left <= 0) return notice;
      const r = redactText(text, vault, source, { allowlist, deadlineMs: left });
      if (!late) seen?.(text, r, performance.now() - t0);
      if (!seen && r.text === text && text.length <= SHORT_CHARS && clean.size < CLEAN_MAX) clean.add(text);
      return r.text;
    } catch (err) {
      if (err instanceof ScanBudgetError) return notice;
      if (err instanceof RedactionUnsettledError) return notice.replace(/ in time\]$/, " safely]");
      throw err;
    } finally {
      if (deadline - t0 <= 0) grace -= performance.now() - t0;
    }
  };
}

// The same budget for text that can only be reported, never rewritten: the
// findings of one result's strings, with nothing recorded in the vault. The
// deadline is the caller's, so several results can share one. What the
// deadline left unscanned is reported through `unscanned`.
export function resultScanner(allowlist: UserAllowlist, deadline: number, unscanned: () => void = () => {}): (text: string) => Finding[] {
  return (text) => {
    const d = detectWindows(text, { allowlist }, deadline);
    if (d.safeEnd < text.length) unscanned();
    return d.findings;
  };
}
