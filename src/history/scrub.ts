import * as nodeBuffer from "node:buffer";
import { createHash } from "node:crypto";
import { closeSync, fstatSync, ftruncateSync, mkdirSync, openSync, readFileSync, readSync, realpathSync, statSync, writeSync } from "node:fs";
import { dirname, join } from "node:path";
import type { UserAllowlist } from "../engine/allowlist.js";
import { ScanBudgetError } from "../engine/scanner.js";
import { writeFileAtomic } from "../fs-atomic.js";
import { aloneScope, RedactionUnsettledError, redactText, searchedEverywhere } from "../redact.js";
import { PLACEHOLDER_LENGTHS, PLACEHOLDER_PREFIX, placeholderFor } from "../vault/placeholder.js";
import { defaultVaultHome, type SecretRecord, type Vault } from "../vault/vault.js";

// The hosts keep their own local prompt history (Codex history.jsonl, OpenCode
// prompt-history.jsonl, Claude Code history.jsonl), and Codex and OpenCode
// append the prompt as TYPED before any hook sees it; Claude Code's session
// transcripts and OpenCode's logs get a raw copy too (see history/agents.ts).
// The firewall stops the raw value on its way to the model; this masks it out
// of those files afterwards.
//
// The file is masked IN PLACE, never rewritten: each occurrence of a secret is
// overwritten with as many `*` as it has bytes, through positional writes on
// the file itself. Nothing in the history restores to anything: a mask is not
// a placeholder, and no value can be read back from it. Every other byte, the
// inode, the mode, the owner, a symlink leading to the file and any descriptor
// the host holds stay as they were: a host appending through O_APPEND keeps
// appending to the same file, at its end.
//
// A JSON record (one per line: an object or an array, after any leading
// whitespace) is matched on its DECODED string literals: each literal is
// decoded (every escape spelling: `é` or `é`, `\/`, surrogate pairs,
// anything JSON allows), the values are searched in the decoded text, and a
// match maps back to the raw bytes, widened to whole escape sequences. So a
// mask lies inside one string literal and never cuts an escape: the record
// stays valid JSON, and a number that happens to equal a secret
// (`{"id":12345678}`) stays a number. A record still being written (the last
// line, no newline yet) is masked only inside the literals it has already
// closed. A line that is not JSON is masked as text, by plain byte search.
//
// Detection only decides WHICH values are secret: each record is scanned with
// the regular detector, which records what it finds in the vault. Masking then
// searches the file for every vault value, so a copy of a value anywhere — the
// next record, an older pass, inside a longer word — goes too. Over-masking a
// local history is fine; a raw copy left is not. Several files are scrubbed
// together: detection over all of them first, then masking, so a value one
// file gives context to is masked in all of them, and a dry run counts exactly
// what the real pass will mask.
//
// A pass is incremental. The state remembers, per file, two cursors: the
// prefix already masked (with how many vault entries were known then), and
// how far detection got. Each cursor carries a hash of the bytes it covers,
// and the inode it was taken on; a pass trusts the state only when the file
// still has that inode, is at least as long as each cursor, and every hash
// still matches. Anything else (OpenCode rewrites the whole file from memory,
// which can bring a raw entry back, even at the same length; a rotation; an
// edit) and the file starts over from 0: masked in full with every value,
// detected again from its first byte. Otherwise the appended tail is masked
// with every value, the verified prefix only with the values recorded since,
// and detection goes on from its cursor. A pass cut short by its budget
// records how far it got, and the next one goes on from there. Neither cursor
// ever goes past the start of a line still being written (no newline yet):
// that line is masked and detected again, whole, once it is complete. The
// state also remembers which allowlist detection ran under: a pass under
// another one starts every file over, so a value one allowlist let through is
// detected again under the next.
//
// Known values are searched across the whole file only from MIN_VALUE_BYTES
// up: a shorter one, out of context, matches too much. A value detection
// finds in a record (with the context that makes it a secret: a short
// database password in its URL) is masked in THAT record, whatever its
// length: its copies in the record's string values, never in a key.
//
// Not every vault value is a secret: sensitive mode records all of a file's
// (NODE_ENV=production, a path, a model name), and those are also what a
// transcript is made of (`"type":"assistant"`, `"sessionId"`, `"cwd"`). Such a
// value (see searchedEverywhere) is masked only where a longer text assigns it
// (`NODE_ENV=production`, a raw copy of the file), and in the record where
// detection finds it: never as a key nor as a whole string value. One that
// stood alone on a line of the file (a file that is just a password) is
// masked in a record's texts too (see aloneScope and standsAlone), and one
// that was a JSON string without a key where a text lists it so (see listedIn).
//
// The work is a sequence of small steps. The background process runs them
// back to back; OpenCode's in-process fallback runs them in slices of a few
// milliseconds and yields to OpenCode's event loop in between, so its UI never
// waits for a pass (reads, hashing, detection and masking alike). No step
// works on more than a bounded amount of bytes: a record of many megabytes is
// tokenized, decoded and searched a window at a time.
//
// Invalid UTF-8 inside the history decodes, for detection, to U+FFFD, and that
// is how a value holding one is recorded. The decoded text masking searches
// maps each such character back to the raw byte(s) it came from, so the mask
// covers them.
//
// Each write is a compare-and-swap: right before it, the bytes at that offset
// are read again and must still be the raw span, and the path must still lead
// to the same inode, at least that long. A span that fails is skipped; the
// next pass finds it again. This is NOT atomic, and a window remains: the few
// microseconds between that read and the positional write. A host that
// truncates and rewrites the file IN PLACE exactly then (OpenCode rewrites its
// prompt history whole, from memory) gets that one span written over its new
// content at the same offset: n `*` in the middle of a record. If the new
// content is shorter than the offset, the write lands past the host's end of
// file and leaves a hole of NUL bytes up to the span: that one is detected
// right after the write (the file ends exactly at the span, NULs we did not
// see before lead up to it) and cut off again, back to where the hole starts.
// A host that appends (O_APPEND), or rewrites by renaming a new file over the
// old one, is safe: the append lands after the span, the rename leaves the
// write in the old inode.

export interface ScrubOptions {
  allowlist?: UserAllowlist;
  /** Wall-clock budget of this call's detection in ms; none for the manual command. */
  budgetMs?: number;
  /** Absolute deadline of detection (performance.now()), shared by several files. */
  deadline?: number;
  /** Absolute deadline of masking (performance.now()); none: masking always finishes. */
  maskDeadline?: number;
  /** Small steps for a caller that yields between slices: each detection call gets a slice's budget first (see SLICED_UNIT_MAX_MS). */
  sliced?: boolean;
  /** Ignore the incremental state: mask and detect the whole file. */
  full?: boolean;
  /** Count only: no write, nothing recorded in the vault or the state (which is read, so the count is the next pass's). */
  dryRun?: boolean;
  statePath?: string;
  /** Vault source label for what detection records. */
  source?: string;
  /** For tests: runs between the compare-and-swap read and the write. */
  beforeWrite?: (span: { offset: number; length: number }) => void;
  /** For tests: called as the pass enters each phase. */
  onPhase?: (phase: ScrubPhase) => void;
}

export type ScrubPhase = "read" | "verify" | "detect" | "mask" | "state";

export interface ScrubResult {
  path: string;
  /** missing: no such file; error: unreadable or unwritable. */
  status: "missing" | "scanned" | "error";
  /** records (or slices of a huge one) detection read in this pass */
  lines: number;
  /** occurrences masked (or that would be, in a dry run) */
  secrets: number;
  /** occurrences that changed under the pass: left for the next one */
  skipped: number;
  /** detection or masking did not reach the end of the file: the next pass goes on */
  partial: boolean;
  /** vault entries this pass masked with */
  known: number;
  /** bytes of the file detection has gone over from its start, this pass and the ones before */
  detected?: number;
  /** vault: secretgate's vault could not be read (its key missing or wrong), so nothing was masked */
  error?: "vault";
}

interface FileState {
  dev: number;
  ino: number;
  /** bytes masked from the start, with the first `vaultCount` vault values */
  size: number;
  /** hash of those bytes, as this pass left them */
  hash: string;
  /** bytes detection has read from the start: a line boundary, or inside a huge line */
  detected: number;
  /** hash of those bytes, as this pass left them */
  detectedHash: string;
  vaultCount: number;
  /** hash of the first `vaultCount` placeholders: a vault cleared or replaced does not match */
  vaultHash: string;
}

export interface ScrubState {
  version: 3;
  files: Record<string, FileState>;
  /** hash of the allowlist the cursors were taken under: another one sends every file back to 0 */
  allowlist?: string;
  /** the last pass that masked or read anything */
  last?: { at: string; secrets: number };
  /** occurrences masked by every pass so far */
  total?: number;
  /** the last sweep over every Claude Code transcript that went to its end (see history/sweep.ts) */
  sweep?: SweepRecord;
}

export interface SweepRecord {
  at: string;
  /** the transcripts' bytes, and how many there were */
  bytes: number;
  files: number;
  /** occurrences it masked */
  secrets: number;
}

/** Values shorter than this are not searched for: too many false hits. */
export const MIN_VALUE_BYTES = 8;
/** A line longer than this is detected in slices, so a huge record still progresses under a budget. */
const SLICE_BYTES = 64 * 1024;
/** Overlap between slices: a token cut at a slice edge is whole in the next one. */
const SLICE_OVERLAP = 4 * 1024;
/** The same, for the sliced runner: smaller units, each well within a slice. */
const SLICED_SLICE_BYTES = 8 * 1024;
const SLICED_OVERLAP = 2 * 1024;
/** The sliced runner's time between two yields to the event loop, and one detection call's first budget. */
const SLICE_MS = 10;
const SLICED_UNIT_MS = 10;
/**
 * A detection call that overruns its budget (a machine under load, a slow
 * one, rules run for the first time) is made again with twice as much, up to
 * this: one slow unit must not end the pass, or stop every later one there.
 */
const SLICED_UNIT_MAX_MS = 160;
/** Bytes read, hashed, scanned for a newline or searched in one step. */
const READ_CHUNK = 1024 * 1024;
const HASH_CHUNK = 1024 * 1024;
const SCAN_CHUNK = 1024 * 1024;
const SEARCH_WINDOW = 256 * 1024;
/** A complete line up to this long is checked with JSON.parse; a longer one by its tokens, a chunk per step. */
const PARSE_MAX = 256 * 1024;
const TOKENIZE_STEP = 64 * 1024;
/** What a masked byte becomes. */
const MASK = 0x2a; // "*"

// ── Steps ────────────────────────────────────────────────────────────────────
// A pass is a generator: each `yield` is a point where it may pause. Between
// two yields there is at most one bounded unit of work.

export type Steps<T> = Generator<void, T, void>;

/** Run every step at once (the background process, the manual command). */
export function runSteps<T>(steps: Steps<T>): T {
  for (;;) {
    const r = steps.next();
    if (r.done) return r.value;
  }
}

/** Run the steps in slices of `sliceMs`, giving the event loop its turn between slices. */
export async function runStepsSliced<T>(steps: Steps<T>, sliceMs = SLICE_MS): Promise<T> {
  let start = performance.now();
  for (;;) {
    const r = steps.next();
    if (r.done) return r.value;
    if (performance.now() - start >= sliceMs) {
      await new Promise<void>((resolve) => setImmediate(resolve));
      start = performance.now();
    }
  }
}

const spent = (deadline: number | undefined): boolean => deadline !== undefined && performance.now() >= deadline;

// ── State ────────────────────────────────────────────────────────────────────

function scrubStatePath(): string {
  return join(defaultVaultHome(), "scrub-state.json");
}

export function readScrubState(path = scrubStatePath()): ScrubState {
  try {
    const parsed = JSON.parse(readFileSync(path, "utf8")) as ScrubState;
    if (parsed?.version === 3 && parsed.files && typeof parsed.files === "object" && !Array.isArray(parsed.files)) return parsed;
    // An older state: its cursors carry no hash of what they cover. Keep the counters, mask everything again.
    if (parsed && typeof parsed === "object")
      return { version: 3, files: {}, ...(parsed.last ? { last: parsed.last } : {}), ...(parsed.total !== undefined ? { total: parsed.total } : {}) };
  } catch {
    // Missing or unreadable: everything is masked again, which is only slower.
  }
  return { version: 3, files: {} };
}

function writeScrubState(path: string, update: (state: ScrubState) => void): void {
  const state = readScrubState(path);
  update(state);
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  writeFileAtomic(path, JSON.stringify(state), 0o600);
}

/** Note a pass, for `status`. */
export function recordScrubPass(secrets: number, path = scrubStatePath()): void {
  writeScrubState(path, (state) => {
    state.last = { at: new Date().toISOString(), secrets };
    state.total = (state.total ?? 0) + secrets;
  });
}

/** Note a sweep that went to its end, for `status`. */
export function recordSweep(sweep: Omit<SweepRecord, "at">, path = scrubStatePath()): void {
  writeScrubState(path, (state) => {
    state.sweep = { at: new Date().toISOString(), ...sweep };
  });
}

function readRange(fd: number, start: number, end: number): Buffer {
  const out = Buffer.alloc(Math.max(0, end - start));
  for (let at = 0; at < out.length; ) {
    const n = readSync(fd, out, at, out.length - at, start + at);
    if (n === 0) return out.subarray(0, at);
    at += n;
  }
  return out;
}

// The whole file, a chunk per step.
function* readAll(fd: number, size: number): Steps<Buffer> {
  const out = Buffer.allocUnsafe(size);
  let at = 0;
  while (at < size) {
    const n = readSync(fd, out, at, Math.min(READ_CHUNK, size - at), at);
    if (n === 0) break;
    at += n;
    yield;
  }
  return out.subarray(0, at);
}

const digest = (h: ReturnType<typeof createHash>): string => h.digest("hex").slice(0, 32);
const hashOf = (bytes: Buffer | string): string => digest(createHash("sha256").update(bytes));

// The hashes of buf[0, a) and buf[0, b), in one pass over the longer prefix, a chunk per step.
function* prefixHashes(buf: Buffer, a: number, b: number): Steps<[string, string]> {
  const lo = Math.min(a, b);
  const hi = Math.max(a, b);
  const h = createHash("sha256");
  for (let at = 0; at < lo; at += HASH_CHUNK) {
    h.update(buf.subarray(at, Math.min(lo, at + HASH_CHUNK)));
    yield;
  }
  const first = digest(h.copy());
  for (let at = lo; at < hi; at += HASH_CHUNK) {
    h.update(buf.subarray(at, Math.min(hi, at + HASH_CHUNK)));
    yield;
  }
  const second = digest(h);
  return a <= b ? [first, second] : [second, first];
}

const vaultHashOf = (entries: ReadonlyArray<Pick<KnownValue, "placeholder" | "assignedOnly" | "alone" | "listed">>, count: number): string =>
  hashOf(
    entries
      .slice(0, count)
      .map((e) => (e.assignedOnly ? `${e.placeholder} assigned${e.alone ? ` ${e.alone}` : ""}${e.listed ? " listed" : ""}` : e.placeholder))
      .join("\n"),
  );

// The allowlist detection runs under, as a hash: its order and duplicates do not count.
function allowlistHash(allowlist: UserAllowlist | undefined): string {
  const list = (v: string[] | undefined) => [...new Set(v ?? [])].sort();
  return hashOf(JSON.stringify([list(allowlist?.sha256), list(allowlist?.rules), list(allowlist?.paths)]));
}

/** What a pass masks with: the vault's values, oldest first. */
export interface KnownValue {
  placeholder: string;
  secret: string;
  /** ordinary text of a sensitive file: masked only as an assignment's value (see assigned) */
  assignedOnly?: boolean;
  /** with assignedOnly: it stood alone on a line of the file, and is masked in texts too (see standsAlone) */
  alone?: "text" | "line";
  /** with assignedOnly: a JSON string without a key in the file, and is masked where a text holds it so (see listedIn) */
  listed?: boolean;
}

// `production`, `true`, `username`: a word any list may hold.
const isWord = (secret: string): boolean => /^[A-Za-z]+$/.test(secret);

const knownValues = (vault: Vault): KnownValue[] =>
  vault.entries().map((e) => ({
    placeholder: e.placeholder,
    secret: e.secret,
    ...(searchedEverywhere(e)
      ? {}
      : {
          assignedOnly: true,
          ...(e.alone ? { alone: aloneScope(e.secret) } : {}),
          ...(e.listed && !(isWord(e.secret) && aloneScope(e.secret) === "line") ? { listed: true } : {}),
        }),
  }));

// A dry run records nothing: what detection finds is kept in memory.
class DryVault {
  readonly found = new Map<string, string>();
  constructor(private readonly real: Vault) {}
  recordSecrets(items: SecretRecord[]): string[] {
    return items.map(({ secret }) => {
      let p = this.found.get(secret);
      if (!p) this.found.set(secret, (p = placeholderFor(secret, "dry-run")));
      return p;
    });
  }
  known(): KnownValue[] {
    const known = knownValues(this.real);
    const seen = new Set(known.map((k) => k.secret));
    for (const [secret, placeholder] of this.found) if (!seen.has(secret)) known.push({ placeholder, secret });
    return known;
  }
}

// ── Detection ────────────────────────────────────────────────────────────────

class BudgetSpent extends Error {}

type Detect = (text: string) => Steps<void>;

// A JSON record's string values, with the key each one sits under.
function stringsOf(value: unknown): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  const stack: Array<[string, unknown]> = [["", value]];
  while (stack.length > 0) {
    const [key, v] = stack.pop()!;
    if (typeof v === "string") out.push([key, v]);
    else if (v !== null && typeof v === "object") for (const [k, child] of Object.entries(v)) stack.push([Array.isArray(v) ? key : k, child]);
  }
  return out.reverse();
}

/** A value longer than this goes into the joined text by its start only: it was scanned whole on its own. */
const JOIN_VALUE_MAX = 4096;

// A long value's start, for the joined text: cut at a line break or a space,
// never inside a token (a cut token could be recorded as a value of its own).
function joinedValue(v: string): string {
  if (v.length <= JOIN_VALUE_MAX) return v;
  let cut = v.lastIndexOf("\n", JOIN_VALUE_MAX);
  if (cut < JOIN_VALUE_MAX / 2) cut = Math.max(cut, v.lastIndexOf(" ", JOIN_VALUE_MAX));
  return cut > 0 ? v.slice(0, cut) : "";
}

// One complete line: each distinct string value of a JSON record, then the
// record's values joined (key: value per line), so context elsewhere in the
// record (`api_key` in one field, the value in another) counts. A value the
// record repeats (Claude Code keeps a tool's output twice) is scanned once,
// and a long one joins by its start. Not JSON: as text.
function* detectLine(line: string, detect: Detect): Steps<void> {
  if (!line.trim()) return;
  let parsed: unknown;
  try {
    parsed = JSON.parse(line);
  } catch {
    yield* detect(line);
    return;
  }
  const strings = stringsOf(parsed).filter(([, v]) => v.trim() !== "");
  const scanned = new Set<string>();
  for (const [, v] of strings) {
    if (v.length < MIN_VALUE_BYTES || scanned.has(v)) continue;
    scanned.add(v);
    yield* detect(v);
    yield;
  }
  const pairs = new Set(strings.map(([k, v]) => (k ? `${k}: ${joinedValue(v)}` : joinedValue(v))));
  const joined = [...pairs].join("\n");
  if (joined !== strings[0]?.[1]) yield* detect(joined);
}

const JSON_ESCAPE = /\\(?:u([0-9a-fA-F]{4})|(["\\/bfnrt]))/g;
const SIMPLE: Record<string, string> = { '"': '"', "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };
const unescapeJson = (s: string): string =>
  s.replace(JSON_ESCAPE, (_, hex: string | undefined, c: string | undefined) => (hex ? String.fromCharCode(parseInt(hex, 16)) : SIMPLE[c!]!));

// A slice of a line too long to scan whole: the raw text, and the same text
// with JSON escapes decoded, which is how the value was typed.
function* detectSlice(text: string, detect: Detect): Steps<void> {
  yield* detect(text);
  const decoded = unescapeJson(text);
  if (decoded === text) return;
  yield;
  yield* detect(decoded);
}

interface Detection {
  /** where detection stopped */
  cursor: number;
  units: number;
  partial: boolean;
}

// Detect from `from` over the complete lines of `buf` (a line still being
// written waits for its newline). A huge line goes by slices, and `cursor`
// can stop inside it: the next pass resumes there.
function* detectFrom(
  buf: Buffer,
  from: number,
  detect: Detect,
  deadline: number | undefined,
  sliced: boolean,
  enter: (start: number, end: number) => void,
): Steps<Detection> {
  const sliceBytes = sliced ? SLICED_SLICE_BYTES : SLICE_BYTES;
  const overlap = sliced ? SLICED_OVERLAP : SLICE_OVERLAP;
  let at = from;
  let units = 0;
  try {
    while (at < buf.length) {
      const nl = buf.indexOf(0x0a, at);
      if (nl === -1) break;
      const insideLine = at > 0 && buf[at - 1] !== 0x0a;
      if (!insideLine && nl + 1 - at <= sliceBytes) {
        yield;
        if (spent(deadline)) throw new BudgetSpent();
        let end = nl;
        if (end > at && buf[end - 1] === 0x0d) end--;
        enter(at, end);
        yield* detectLine(buf.toString("utf8", at, end), detect);
        units++;
        at = nl + 1;
        continue;
      }
      // A huge line, from `at` (its start, or where the last pass stopped).
      while (at < nl) {
        yield;
        if (spent(deadline)) throw new BudgetSpent();
        const end = Math.min(at + sliceBytes, nl);
        enter(Math.max(0, at - overlap), end);
        yield* detectSlice(buf.toString("utf8", Math.max(0, at - overlap), end), detect);
        units++;
        at = end;
      }
      at = nl + 1;
    }
  } catch (err) {
    if (err instanceof BudgetSpent) return { cursor: at, units, partial: true };
    throw err;
  }
  return { cursor: at, units, partial: false };
}

// ── Where a mask may go ─────────────────────────────────────────────────────

interface Occurrence {
  start: number;
  end: number;
}

// One line of the file. A JSON record: masks go inside its COMPLETE string
// literals only. Anything else: anywhere (text).
interface LineShape {
  start: number;
  /** the newline, or the end of the file */
  end: number;
  /** undefined: not JSON, masked as text. Else [after the opening quote, the closing quote), complete literals only. */
  strings?: Array<[number, number]>;
  /** offsets of the backslashes that start escape sequences in those literals, ascending */
  escapes?: number[];
  /** literals (by their start) never masked: a Claude Code transcript's thinking blocks (see thinkingLiterals) */
  locked?: Set<number>;
}

const isSpace = (b: number | undefined): boolean => b === 0x20 || b === 0x09 || b === 0x0d || b === 0x0a;

// The bytes a JSON text holds outside its string literals: whitespace,
// punctuation, numbers, true, false and null.
const STRUCTURAL = new Uint8Array(256);
for (const c of " \t\r\n{}[],:0123456789+-.eEtrufalsn") STRUCTURAL[c.charCodeAt(0)] = 1;

// The complete string literals of a JSON line, in bytes, and the escape
// sequences inside them, a chunk per step. A literal the line has not closed
// yet (a record still being written) ends the scan: it is not one. With
// `structural`, a byte outside the literals that JSON does not allow there
// makes the line text (undefined): the check, for a line too long for
// JSON.parse in one step, that decides where masks may go.
function* tokenize(buf: Buffer, start: number, end: number, structural: boolean): Steps<Required<Pick<LineShape, "strings" | "escapes">> | undefined> {
  const strings: Array<[number, number]> = [];
  const escapes: number[] = [];
  let mark = start;
  // The next quote and the next backslash, each searched once and reused.
  let quote = -1;
  let slash = -1;
  const nextQuote = (from: number) => {
    if (quote !== -1 && quote >= from) return quote;
    quote = buf.indexOf(0x22, from);
    return quote;
  };
  const nextSlash = (from: number) => {
    if (slash === Number.POSITIVE_INFINITY) return slash;
    if (slash !== -1 && slash >= from) return slash;
    // Within these bytes only: a file with no escape at all would be read to its end for each line.
    slash = buf.subarray(from, end).indexOf(0x5c);
    slash = slash === -1 ? Number.POSITIVE_INFINITY : slash + from;
    return slash;
  };
  // Bytes outside the literals, [a, b): JSON's own only.
  function* gap(a: number, b: number): Steps<boolean> {
    for (let k = a; k < b; k++) {
      if (!STRUCTURAL[buf[k]!]) return false;
      if (k - mark >= TOKENIZE_STEP) {
        mark = k;
        yield;
      }
    }
    return true;
  }
  let i = start;
  for (;;) {
    const open = nextQuote(i);
    if (open === -1 || open >= end) {
      if (structural && !(yield* gap(i, end))) return undefined;
      break;
    }
    if (structural && !(yield* gap(i, open))) return undefined;
    // This literal's escapes go straight in, and back out if it never closes.
    const before = escapes.length;
    let j = open + 1;
    let close = -1;
    for (;;) {
      if (j - mark >= TOKENIZE_STEP) {
        mark = j;
        yield;
      }
      const q = nextQuote(j);
      const s = nextSlash(j);
      if (s < end && (q === -1 || s < q)) {
        escapes.push(s);
        j = s + (buf[s + 1] === 0x75 ? 6 : 2);
        continue;
      }
      if (q !== -1 && q < end) close = q;
      break;
    }
    if (close === -1) {
      // An unclosed literal in a complete line: not JSON.
      if (structural) return undefined;
      escapes.length = before;
      break;
    }
    strings.push([open + 1, close]);
    i = close + 1;
  }
  return { strings, escapes };
}

// Claude Code transcripts only: the content blocks the API verifies. A
// `thinking` block carries a `signature` over its text, and a
// `redacted_thinking` block's `data` is opaque, encrypted by the API. A resumed
// session (`--resume`, `--continue`) sends them back as they are, and a block
// with a single byte masked fails that check, so the session could not go on.
// Their `thinking`, `signature` and `data` string values are left byte for
// byte; detection still reads them, so a value they hold is masked everywhere
// else in the file.
const THINKING_TYPES: ReadonlySet<string> = new Set(["thinking", "redacted_thinking"]);
const THINKING_FIELDS: ReadonlySet<string> = new Set(["thinking", "signature", "data"]);
/** A key or a `type` longer than this, in raw bytes, is none of those names. */
const NAME_MAX = 64;

// The literals of a JSON line (complete ones, from tokenize) that are the
// `thinking`, `signature` or `data` string of a content block (an object in an
// array) whose `type` is "thinking" or "redacted_thinking", wherever its keys
// sit. In a record still being written, an object not closed yet whose type
// has not come yet keeps those strings too: the next pass reads it whole.
function* thinkingLiterals(buf: Buffer, start: number, end: number, strings: ReadonlyArray<[number, number]>): Steps<Set<number>> {
  interface Frame {
    object: boolean;
    /** an element of an array: a content block */
    element: boolean;
    expectKey: boolean;
    key?: string;
    type?: string;
    fields: number[];
  }
  const locked = new Set<number>();
  const stack: Frame[] = [];
  const name = (open: number, close: number): string => {
    if (close - open > NAME_MAX) return "";
    try {
      const v: unknown = JSON.parse(buf.toString("utf8", open - 1, close + 1));
      return typeof v === "string" ? v : "";
    } catch {
      return "";
    }
  };
  const done = (frame: Frame, complete: boolean) => {
    if (!frame.object || !frame.element) return;
    if (frame.type === undefined ? !complete : THINKING_TYPES.has(frame.type)) for (const f of frame.fields) locked.add(f);
  };
  let mark = start;
  // The bytes between two literals: JSON's punctuation, numbers and keywords.
  function* structure(a: number, b: number): Steps<void> {
    for (let k = a; k < b; k++) {
      const c = buf[k];
      const top = stack.at(-1);
      if (c === 0x7b || c === 0x5b) stack.push({ object: c === 0x7b, element: top !== undefined && !top.object, expectKey: c === 0x7b, fields: [] });
      else if (c === 0x7d || c === 0x5d) {
        const frame = stack.pop();
        if (frame) done(frame, true);
      } else if (c === 0x2c && top?.object) {
        top.expectKey = true;
        top.key = undefined;
      }
      if (k - mark >= TOKENIZE_STEP) {
        mark = k;
        yield;
      }
    }
  }
  let at = start;
  for (const [open, close] of strings) {
    yield* structure(at, open - 1);
    const top = stack.at(-1);
    if (top?.object) {
      if (top.expectKey) {
        top.key = name(open, close);
        top.expectKey = false;
      } else if (top.key === "type") top.type = name(open, close);
      else if (top.key !== undefined && THINKING_FIELDS.has(top.key)) top.fields.push(open);
    }
    at = close + 1;
  }
  // Past the last complete literal: up to one the line has not closed yet, if any.
  const unclosed = buf.indexOf(0x22, at);
  yield* structure(at, unclosed !== -1 && unclosed < end ? unclosed : end);
  for (const frame of stack) done(frame, false);
  return locked;
}

class Lines {
  private readonly shapes = new Map<number, LineShape>();
  // The line looked up last: most lookups fall in it again.
  private last: LineShape | undefined;
  constructor(
    private readonly buf: Buffer,
    /** a Claude Code transcript: its thinking blocks are never masked */
    private readonly keepThinking = false,
  ) {}

  private cached(pos: number): LineShape | undefined {
    const l = this.last;
    return l && l.start <= pos && pos <= l.end ? l : undefined;
  }

  /** The start of the line holding `pos`, searched backwards a chunk per step. */
  *startOf(pos: number): Steps<number> {
    const hit = this.cached(pos);
    if (hit) return hit.start;
    for (let to = pos; to > 0; ) {
      const from = Math.max(0, to - SCAN_CHUNK);
      const at = this.buf.subarray(from, to).lastIndexOf(0x0a);
      if (at !== -1) return from + at + 1;
      to = from;
      if (to > 0) yield;
    }
    return 0;
  }

  /** The line holding `pos`: a newline belongs to the line it ends. */
  *at(pos: number): Steps<LineShape> {
    const hit = this.cached(pos);
    if (hit) return hit;
    return yield* this.shape(yield* this.startOf(pos));
  }

  // The shape of the line starting at `start`, worked out in steps.
  private *shape(start: number): Steps<LineShape> {
    let shape = this.shapes.get(start);
    if (!shape) {
      const buf = this.buf;
      let nl = -1;
      for (let from = start; from < buf.length; from += SCAN_CHUNK) {
        const at = buf.subarray(from, Math.min(buf.length, from + SCAN_CHUNK)).indexOf(0x0a);
        if (at !== -1) {
          nl = from + at;
          break;
        }
        yield;
      }
      const complete = nl !== -1;
      let end = complete ? nl : buf.length;
      if (end > start && buf[end - 1] === 0x0d) end--;
      shape = { start, end: complete ? nl : buf.length };
      // An object or an array, whatever whitespace leads to it.
      let first = start;
      while (first < end && isSpace(buf[first])) first++;
      if (first < end && (buf[first] === 0x7b || buf[first] === 0x5b)) {
        let json = true;
        // A record still being written (no newline yet) is JSON as far as it goes.
        if (complete && end - start <= PARSE_MAX) {
          try {
            JSON.parse(buf.toString("utf8", start, end));
          } catch {
            json = false;
          }
        }
        const tokens = json ? yield* tokenize(buf, start, end, complete && end - start > PARSE_MAX) : undefined;
        if (tokens) {
          Object.assign(shape, tokens);
          if (this.keepThinking) {
            const locked = yield* thinkingLiterals(buf, start, end, tokens.strings);
            if (locked.size > 0) shape.locked = locked;
          }
        }
      }
      this.shapes.set(start, shape);
    }
    this.last = shape;
    return shape;
  }
}

// The complete string literal of a JSON line that holds [start, end), if any.
function literalAt(line: LineShape, start: number, end: number): [number, number] | undefined {
  const s = line.strings ?? [];
  // The last one opening at or before `start`.
  let lo = 0;
  let hi = s.length - 1;
  let found = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (s[mid]![0] <= start) {
      found = mid;
      lo = mid + 1;
    } else hi = mid - 1;
  }
  return found !== -1 && end <= s[found]![1] ? s[found] : undefined;
}

/** May [start, end) be masked? */
function* allows(lines: Lines, start: number, end: number): Steps<boolean> {
  const line = yield* lines.at(start);
  if (!line.strings) {
    // Text, as long as every line it runs into is text too.
    for (let next = line.end + 1; next < end; ) {
      const l = yield* lines.at(next);
      if (l.strings) return false;
      next = l.end + 1;
    }
    return true;
  }
  const literal = literalAt(line, start, end);
  return literal !== undefined && !line.locked?.has(literal[0]);
}

// ── Decoded text ─────────────────────────────────────────────────────────────
// A region of the file as its values were typed: each JSON line's complete
// string literals decoded, every invalid UTF-8 sequence as U+FFFD (as
// detection read it), everything else byte for byte. Escape sequences and
// invalid sequences are the only places where the two differ; each one is
// recorded, so an offset in the decoded text maps back to the raw bytes.

const SIMPLE_BYTES: Record<number, number> = { 34: 0x22, 92: 0x5c, 47: 0x2f, 98: 0x08, 102: 0x0c, 110: 0x0a, 114: 0x0d, 116: 0x09 };
const REPLACEMENT = Buffer.from("\uFFFD", "utf8");
const isUtf8: (b: Buffer) => boolean = typeof nodeBuffer.isUtf8 === "function" ? nodeBuffer.isUtf8 : () => false;

const hex4 = (buf: Buffer, at: number): number => {
  const s = buf.toString("latin1", at, at + 4);
  return /^[0-9a-fA-F]{4}$/.test(s) ? parseInt(s, 16) : -1;
};

// The escape sequence at `at`: what it stands for, and its raw length (a
// surrogate pair written as two `\u` escapes is one character: 12 bytes).
function decodeEscape(buf: Buffer, at: number): { bytes: Buffer; length: number } | undefined {
  const c = buf[at + 1]!;
  if (c !== 0x75) {
    const b = SIMPLE_BYTES[c];
    return b === undefined ? undefined : { bytes: Buffer.of(b), length: 2 };
  }
  const unit = hex4(buf, at + 2);
  if (unit === -1) return undefined;
  if (unit >= 0xd800 && unit <= 0xdbff && buf[at + 6] === 0x5c && buf[at + 7] === 0x75) {
    const low = hex4(buf, at + 8);
    if (low >= 0xdc00 && low <= 0xdfff) return { bytes: Buffer.from(String.fromCharCode(unit, low), "utf8"), length: 12 };
  }
  return { bytes: Buffer.from(String.fromCharCode(unit), "utf8"), length: 6 };
}

const isContinuation = (b: number | undefined): boolean => b !== undefined && (b & 0xc0) === 0x80;

// The UTF-8 sequence at buf[i] (i < limit): its length when valid, else the
// negated length of its maximal invalid subpart, which a decoder replaces
// with one U+FFFD (the WHATWG decoder, as Buffer#toString and TextDecoder do).
function utf8At(buf: Buffer, i: number, limit: number): number {
  const b = buf[i]!;
  if (b < 0x80) return 1;
  let need: number;
  let lo = 0x80;
  let hi = 0xbf;
  if (b >= 0xc2 && b <= 0xdf) need = 1;
  else if (b >= 0xe0 && b <= 0xef) {
    need = 2;
    if (b === 0xe0) lo = 0xa0;
    else if (b === 0xed) hi = 0x9f;
  } else if (b >= 0xf0 && b <= 0xf4) {
    need = 3;
    if (b === 0xf0) lo = 0x90;
    else if (b === 0xf4) hi = 0x8f;
  } else return -1;
  let n = 1;
  for (; n <= need; n++) {
    const c = i + n < limit ? buf[i + n]! : -1;
    if (c < lo || c > hi) return -n;
    lo = 0x80;
    hi = 0xbf;
  }
  return n;
}

class Decoded {
  constructor(
    readonly bytes: Buffer,
    /** the raw offset decoded offset 0 stands for */
    private readonly base: number,
    // Per substitution, ascending: where it sits in the decoded text and in the raw bytes.
    private readonly dStart: number[],
    private readonly dEnd: number[],
    private readonly rStart: number[],
    private readonly rEnd: number[],
  ) {}

  // The last substitution whose decoded start is < pos (or <= pos).
  private before(pos: number, inclusive: boolean): number {
    let lo = 0;
    let hi = this.dStart.length - 1;
    let found = -1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      const at = this.dStart[mid]!;
      if (at < pos || (inclusive && at === pos)) {
        found = mid;
        lo = mid + 1;
      } else hi = mid - 1;
    }
    return found;
  }

  /** The decoded offset of a raw one that is no substitution's inside. */
  decodedAt(raw: number): number {
    let lo = 0;
    let hi = this.rEnd.length - 1;
    let found = -1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (this.rEnd[mid]! <= raw) {
        found = mid;
        lo = mid + 1;
      } else hi = mid - 1;
    }
    return found === -1 ? raw - this.base : this.dEnd[found]! + (raw - this.rEnd[found]!);
  }

  /** The raw offset of a match starting at decoded `pos`: the start of a substitution it begins inside. */
  mapStart(pos: number): number {
    const k = this.before(pos, true);
    if (k === -1) return this.base + pos;
    return pos < this.dEnd[k]! ? this.rStart[k]! : this.rEnd[k]! + (pos - this.dEnd[k]!);
  }

  /** The raw offset of a match ending at decoded `pos`: the end of a substitution it ends inside. */
  mapEnd(pos: number): number {
    const k = this.before(pos, false);
    if (k === -1) return this.base + pos;
    return pos <= this.dEnd[k]! ? this.rEnd[k]! : this.rEnd[k]! + (pos - this.dEnd[k]!);
  }
}

// The first index of `sorted` whose value is >= x.
function lowerBound(sorted: readonly number[], x: number): number {
  let lo = 0;
  let hi = sorted.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (sorted[mid]! < x) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

// The escape sequence of `line` that `pos` lies strictly inside, if any: its start and end.
function escapeAround(buf: Buffer, line: LineShape, pos: number): [number, number] | undefined {
  const escapes = line.escapes;
  if (!escapes || escapes.length === 0) return undefined;
  // A surrogate pair is one sequence starting at its high half: look one escape further back.
  const k = lowerBound(escapes, pos) - 1;
  for (const e of [escapes[k - 1], escapes[k]]) {
    if (e === undefined) continue;
    const d = decodeEscape(buf, e);
    if (d && e < pos && pos < e + d.length) return [e, e + d.length];
  }
  return undefined;
}

// A raw offset where decoding may start or stop: at or before `pos`, never
// inside an escape sequence nor inside a UTF-8 sequence.
function* boundaryBefore(buf: Buffer, lines: Lines, pos: number): Steps<number> {
  if (pos <= 0) return 0;
  if (pos >= buf.length) return buf.length;
  for (let back = 0; back < 3 && pos > 0 && isContinuation(buf[pos]); back++) pos--;
  for (;;) {
    const around = escapeAround(buf, yield* lines.at(pos), pos);
    if (!around) return pos;
    pos = around[0];
  }
}

// The same, at or after `pos`.
function* boundaryAfter(buf: Buffer, lines: Lines, pos: number): Steps<number> {
  if (pos >= buf.length) return buf.length;
  for (let ahead = 0; ahead < 3 && pos < buf.length && isContinuation(buf[pos]); ahead++) pos++;
  for (;;) {
    if (pos >= buf.length) return buf.length;
    const around = escapeAround(buf, yield* lines.at(pos), pos);
    if (!around) return pos;
    pos = around[1];
  }
}

// Decode buf[from, to) (both boundaries). Only lines holding a backslash can
// hold escapes, and only a region that is not valid UTF-8 can hold an invalid
// sequence; everything else is copied whole.
function* decodeRegion(buf: Buffer, lines: Lines, from: number, to: number): Steps<Decoded> {
  const invalid = !isUtf8(buf.subarray(from, to));
  // A decoded escape is never longer than its raw bytes; U+FFFD (3 bytes) can stand for a single one.
  const out = Buffer.allocUnsafe((to - from) * (invalid ? 3 : 1) + 16);
  const dStart: number[] = [];
  const dEnd: number[] = [];
  const rStart: number[] = [];
  const rEnd: number[] = [];
  let d = 0;
  const substitute = (a: number, b: number, bytes: Buffer) => {
    dStart.push(d);
    d += bytes.copy(out, d);
    dEnd.push(d);
    rStart.push(a);
    rEnd.push(b);
  };
  // Raw bytes [a, b), each invalid UTF-8 sequence as U+FFFD.
  const copy = (a: number, b: number) => {
    if (b <= a) return;
    if (!invalid) {
      d += buf.copy(out, d, a, b);
      return;
    }
    let run = a;
    for (let i = a; i < b; ) {
      const n = utf8At(buf, i, b);
      if (n > 0) {
        i += n;
        continue;
      }
      d += buf.copy(out, d, run, i);
      substitute(i, i - n, REPLACEMENT);
      i -= n;
      run = i;
    }
    d += buf.copy(out, d, run, b);
  };
  let pos = from;
  let decodedEscapes = 0;
  while (pos < to) {
    const slash = pos + buf.subarray(pos, to).indexOf(0x5c);
    if (slash < pos) {
      copy(pos, to);
      break;
    }
    const line = yield* lines.at(slash);
    const lineEnd = Math.min(to, line.end + 1);
    const escapes = line.escapes ?? [];
    let r = pos;
    for (let k = lowerBound(escapes, pos); k < escapes.length && escapes[k]! < lineEnd; k++) {
      const e = escapes[k]!;
      if (e < r) continue; // the low half of a pair already decoded
      const decoded = decodeEscape(buf, e);
      if (!decoded) continue;
      copy(r, e);
      substitute(e, e + decoded.length, decoded.bytes);
      r = e + decoded.length;
      if (++decodedEscapes % 4096 === 0) yield;
    }
    copy(r, lineEnd);
    pos = Math.max(lineEnd, r);
    yield;
  }
  return new Decoded(out.subarray(0, d), from, dStart, dEnd, rStart, rEnd);
}

const PREFIX = Buffer.from(PLACEHOLDER_PREFIX);
const isHex = (b: number | undefined) => b !== undefined && ((b >= 0x30 && b <= 0x39) || (b >= 0x61 && b <= 0x66));

// A short hex value can turn up inside another value's placeholder by chance:
// that is not a copy of it, and masking it would break the placeholder. Only a
// COMPLETE placeholder counts, as the vault generates them: the prefix, then
// exactly one of the placeholder lengths in hex, then no more hex. A value in
// `SECRETGATE_deadbeef` (8 hex) or in a 13-hex run is a copy like any other.
function insidePlaceholder(buf: Buffer, start: number, end: number): boolean {
  // The nearest prefix starting at or before `start`, close enough to hold it.
  const lo = Math.max(0, start - PREFIX.length - PLACEHOLDER_LENGTHS[0]);
  const found = buf.subarray(lo, start + PREFIX.length).lastIndexOf(PREFIX);
  if (found === -1) return false;
  const p = lo + found;
  let hexEnd = p + PREFIX.length;
  while (isHex(buf[hexEnd])) hexEnd++;
  const run = hexEnd - (p + PREFIX.length);
  return (PLACEHOLDER_LENGTHS as readonly number[]).includes(run) && end <= hexEnd;
}

interface Span {
  start: number;
  /** the bytes found there */
  raw: Buffer;
  count: number;
}

// Overlapping occurrences become one span, masked whole.
function spansOf(buf: Buffer, occurrences: Occurrence[]): Span[] {
  occurrences.sort((a, b) => a.start - b.start || b.end - a.end);
  const spans: Span[] = [];
  let start = 0;
  let end = -1;
  let count = 0;
  const flush = () => {
    if (count > 0) spans.push({ start, raw: Buffer.from(buf.subarray(start, end)), count });
  };
  for (const o of occurrences) {
    if (o.start >= end) {
      flush();
      start = o.start;
      count = 0;
    }
    end = Math.max(end, o.end);
    count++;
  }
  flush();
  return spans;
}

/** A file for `scrubFiles`, with the vault source its detection records under. */
export interface ScrubTarget {
  path: string;
  source?: string;
  /** A Claude Code transcript: its thinking blocks are left as they are (see thinkingLiterals). */
  keepThinking?: boolean;
}

// A file opened and detected, waiting for the masking phase.
interface Opened {
  path: string;
  target: string;
  fd: number;
  st: { dev: number; ino: number };
  buf: Buffer;
  prev: FileState | undefined;
  verified: boolean;
  cursor: number;
  result: ScrubResult;
  /** the path leads to another file now: stop writing to this one */
  moved: boolean;
  /** the values detection found, with the raw range of the record (or slice) it found them in */
  found: Finding[];
  /** a Claude Code transcript: its thinking blocks are never masked */
  keepThinking: boolean;
}

interface Finding {
  start: number;
  end: number;
  secrets: Set<string>;
}

/**
 * Mask the secrets of a local history file, in place. Incremental, and safe
 * against a host appending at the same time. Never throws, never returns or
 * prints a value.
 */
export function scrubFile(path: string, vault: Vault, opts: ScrubOptions = {}): ScrubResult {
  return scrubFiles([{ path, ...(opts.source ? { source: opts.source } : {}) }], vault, opts)[0]!;
}

/**
 * Mask several history files together: detection over every one of them
 * first, then masking, so what one file tells about a value applies to all,
 * and a dry run predicts exactly what the real pass does. Never throws.
 */
export function scrubFiles(targets: readonly ScrubTarget[], realVault: Vault, opts: ScrubOptions = {}): ScrubResult[] {
  return runSteps(scrubFilesSteps(targets, realVault, opts));
}

/**
 * `scrubFiles`, as steps. Stopped early (`return()` or `throw()` on the
 * generator, at any step), it closes every file it opened.
 */
export function* scrubFilesSteps(targets: readonly ScrubTarget[], realVault: Vault, opts: ScrubOptions = {}): Steps<ScrubResult[]> {
  const deadline = opts.deadline ?? (opts.budgetMs !== undefined ? performance.now() + opts.budgetMs : undefined);
  const vault = opts.dryRun ? new DryVault(realVault) : realVault;
  const statePath = opts.statePath ?? scrubStatePath();
  const policy = allowlistHash(opts.allowlist);
  const state = opts.full ? undefined : readScrubState(statePath);
  // Cursors taken under another allowlist vouch for nothing under this one.
  if (state && state.allowlist !== policy) state.files = {};
  const results: ScrubResult[] = [];
  const opened: Opened[] = [];
  // Every descriptor this pass opened, closed whatever ends it.
  const fds: number[] = [];
  // A vault that cannot be read (its key missing or wrong) leaves nothing to
  // mask with, and detection could record nothing: no file is opened.
  const unreadable = (): ScrubResult[] => {
    for (const r of results) if (r.status === "scanned") Object.assign(r, { status: "error", error: "vault" });
    for (const { path } of targets.slice(results.length))
      results.push({ path, status: "error", lines: 0, secrets: 0, skipped: 0, partial: false, known: 0, error: "vault" });
    return results;
  };
  const read = (): KnownValue[] => (vault instanceof DryVault ? vault.known() : knownValues(vault));
  try {
    read();
  } catch {
    return unreadable();
  }
  try {
    // 1. Detection, over every file: record in the vault what is secret.
    for (const { path, source, keepThinking } of targets) {
      const result: ScrubResult = { path, status: "scanned", lines: 0, secrets: 0, skipped: 0, partial: false, known: 0 };
      results.push(result);
      const file = openTarget(path, !!opts.dryRun, result);
      if (!file) continue;
      fds.push(file.fd);
      try {
        opened.push(yield* detectOpen({ ...file, keepThinking: !!keepThinking }, state, vault, { ...opts, ...(source ? { source } : {}) }, deadline, result));
      } catch {
        result.status = "error";
      }
    }
    // 2. Masking, with everything detection found in any of them.
    opts.onPhase?.("mask");
    let all: KnownValue[];
    try {
      all = read();
    } catch {
      return unreadable();
    }
    yield;
    const updates = new Map<string, FileState | null>();
    for (const file of opened) {
      try {
        const update = yield* maskOpen(file, all, opts);
        if (update !== undefined) updates.set(file.target, update);
      } catch {
        file.result.status = "error";
      }
    }
    if (!opts.dryRun && updates.size > 0) {
      opts.onPhase?.("state");
      try {
        writeScrubState(statePath, (s) => {
          if (s.allowlist !== policy) {
            s.files = {};
            s.allowlist = policy;
          }
          for (const [target, update] of updates) {
            if (update) s.files[target] = update;
            else delete s.files[target];
          }
        });
      } catch {
        // Without the state the next pass only works harder.
      }
    }
  } finally {
    for (const fd of fds) {
      try {
        closeSync(fd);
      } catch {
        // closed already
      }
    }
  }
  return results;
}

function openTarget(path: string, dryRun: boolean, result: ScrubResult): { path: string; target: string; fd: number } | undefined {
  let target: string;
  try {
    target = realpathSync(path);
  } catch {
    result.status = "missing";
    return undefined;
  }
  try {
    // Read/write, never O_APPEND (positional writes) nor O_TRUNC.
    return { path, target, fd: openSync(target, dryRun ? "r" : "r+") };
  } catch {
    result.status = "error";
    return undefined;
  }
}

const validCursor = (n: unknown, size: number): n is number => Number.isSafeInteger(n) && (n as number) >= 0 && (n as number) <= size;

function* detectOpen(
  file: Pick<Opened, "path" | "target" | "fd" | "keepThinking">,
  state: ScrubState | undefined,
  vault: Vault | DryVault,
  opts: ScrubOptions,
  deadline: number | undefined,
  out: ScrubResult,
): Steps<Opened> {
  const st = fstatSync(file.fd);
  if (!st.isFile()) throw new Error("not a regular file");
  opts.onPhase?.("read");
  const buf = yield* readAll(file.fd, st.size);
  const size = buf.length;
  // Every cursor is trusted only on the same inode, within the file, and over
  // the very bytes it was taken on: one that fails sends the file back to 0.
  opts.onPhase?.("verify");
  const prev = state?.files[file.target];
  let verified =
    prev !== undefined &&
    prev.dev === st.dev &&
    prev.ino === st.ino &&
    validCursor(prev.size, size) &&
    validCursor(prev.detected, size) &&
    typeof prev.hash === "string" &&
    typeof prev.detectedHash === "string";
  if (verified) {
    const [masked, detected] = yield* prefixHashes(buf, prev!.size, prev!.detected);
    verified = masked === prev!.hash && detected === prev!.detectedHash;
  }

  opts.onPhase?.("detect");
  const source = opts.source ?? "history";
  // What detection records, unit by unit: a value not searched for everywhere is masked where it was found.
  const found: Finding[] = [];
  let unit: Finding | undefined;
  const recorder = {
    recordSecrets(items: SecretRecord[]): string[] {
      for (const { secret } of items) {
        if (!unit || secret === "") continue;
        if (found.at(-1) !== unit) found.push(unit);
        unit.secrets.add(secret);
      }
      return vault.recordSecrets(items);
    },
  };
  const detect: Detect = function* (text) {
    for (let unitMs = SLICED_UNIT_MS; ; unitMs *= 2) {
      const left = deadline === undefined ? undefined : deadline - performance.now();
      if (left !== undefined && left <= 0) throw new BudgetSpent();
      const cut = !!opts.sliced && (left === undefined || unitMs < left);
      const budget = cut ? unitMs : left;
      try {
        redactText(text, recorder as unknown as Vault, source, {
          ...(opts.allowlist ? { allowlist: opts.allowlist } : {}),
          ...(budget !== undefined ? { deadlineMs: budget } : {}),
        });
        return;
      } catch (err) {
        // A value that will not settle was still recorded; anything else (the vault) ends this pass.
        if (err instanceof RedactionUnsettledError) return;
        if (!(err instanceof ScanBudgetError)) throw err;
        if (!cut || unitMs >= SLICED_UNIT_MAX_MS) throw new BudgetSpent();
      }
      yield;
    }
  };
  const from = verified ? prev!.detected : 0;
  const detection = yield* detectFrom(buf, from, detect, deadline, !!opts.sliced, (start, end) => {
    unit = { start, end, secrets: new Set() };
  });
  out.lines = detection.units;
  out.partial = detection.partial;
  out.detected = detection.cursor;
  return { ...file, st: { dev: st.dev, ino: st.ino }, buf, prev, verified, cursor: detection.cursor, result: out, moved: false, found };
}

// The masked prefix a pass can vouch for: [0, size) holds no raw copy of the
// first `vaultCount` vault values.
interface Covered {
  size: number;
  vaultCount: number;
}

// Mask one opened file. Returns its new state (null: forget it, undefined: a dry run).
function* maskOpen(file: Opened, all: KnownValue[], opts: ScrubOptions): Steps<FileState | null | undefined> {
  const { buf, prev, verified, st, result: out } = file;
  const size = buf.length;
  // A value made only of the mask would be "masked" with itself on every pass.
  const known = all.filter((k) => !/^\**$/.test(k.secret));
  out.known = all.length;
  const sameVault = verified && prev!.vaultCount <= all.length && vaultHashOf(all, prev!.vaultCount) === prev!.vaultHash;
  const lines = new Lines(buf, file.keepThinking);
  const deadline = opts.dryRun ? undefined : opts.maskDeadline;

  let covered: Covered;
  let complete = true;
  if (sameVault) {
    // The tail, with the values the prefix was masked with, from far enough
    // back to catch a value cut by the last pass's end (x6: room for its
    // longest, \u-escaped, spelling). Then the values recorded since, over the
    // whole file.
    covered = { size: prev!.size, vaultCount: prev!.vaultCount };
    const fresh = new Set(all.slice(prev!.vaultCount).map((e) => e.secret));
    const reach = known.reduce((n, k) => Math.max(n, Buffer.byteLength(k.secret) * 6), 0);
    const tail = yield* maskRegion(
      file,
      lines,
      Math.max(0, prev!.size - reach),
      known.filter((k) => !fresh.has(k.secret)),
      opts,
      deadline,
    );
    covered = { size: Math.max(prev!.size, tail), vaultCount: prev!.vaultCount };
    if (tail < size) complete = false;
    else {
      const whole = yield* maskRegion(
        file,
        lines,
        0,
        known.filter((k) => fresh.has(k.secret)),
        opts,
        deadline,
      );
      if (whole === size) covered = { size, vaultCount: all.length };
      else {
        complete = false;
        // Past the old values' tail, the prefix holds every value up to `whole`.
        if (whole > 0) covered = { size: whole, vaultCount: all.length };
      }
    }
  } else {
    const whole = yield* maskRegion(file, lines, 0, known, opts, deadline);
    covered = { size: whole, vaultCount: all.length };
    if (whole < size) complete = false;
  }
  if (!complete) out.partial = true;
  // The values not searched for everywhere (short, or ordinary text), where
  // detection found them (bounded: a record, or a slice of a huge one).
  const local = new Set(known.filter((k) => k.assignedOnly || Buffer.byteLength(k.secret) < MIN_VALUE_BYTES).map((k) => k.secret));
  for (const f of file.found) {
    if (file.moved) break;
    const secrets = new Set([...f.secrets].filter((s) => local.has(s)));
    if (secrets.size > 0) yield* maskWithin(file, lines, { ...f, secrets }, opts);
  }
  if (opts.dryRun) return undefined;
  // A line still being written was masked only in the literals it has
  // closed, and not detected at all: neither cursor goes past its start, so
  // the next pass masks and detects it again, whole, once it is complete.
  const open = yield* lines.startOf(size);
  covered = { ...covered, size: Math.min(covered.size, open) };
  file.cursor = Math.min(file.cursor, open);
  // The file changed under this pass: the next one starts over.
  if (file.moved || out.skipped > 0) return null;
  const [hash, detectedHash] = yield* prefixHashes(buf, covered.size, file.cursor);
  return {
    dev: st.dev,
    ino: st.ino,
    size: covered.size,
    hash,
    detected: file.cursor,
    detectedHash,
    vaultCount: covered.vaultCount,
    vaultHash: vaultHashOf(all, covered.vaultCount),
  };
}

// A vault of a thousand values is searched for a thousand times in each
// window, nearly always for nothing: that took longer than detection. One pass
// over the window first marks which sequences of four bytes it holds (hashed
// into a table, as the engine's keyword gate does); a value with a sequence the
// window lacks is not in it. What passes is still searched for.
const GATE_MIN_NEEDLES = 16;
const GATE_BITS = 18;
class NeedleGate {
  private readonly seen = new Uint8Array(1 << GATE_BITS);
  private static slot(word: number): number {
    return Math.imul(word, 0x9e3779b1) >>> (32 - GATE_BITS);
  }

  read(text: Buffer): void {
    this.seen.fill(0);
    let word = 0;
    for (let i = 0; i < text.length; i++) {
      word = (word << 8) | text[i]!;
      if (i >= 3) this.seen[NeedleGate.slot(word)] = 1;
    }
  }

  mayHold(needle: Buffer): boolean {
    let word = 0;
    for (let i = 0; i < needle.length; i++) {
      word = (word << 8) | needle[i]!;
      if (i >= 3 && this.seen[NeedleGate.slot(word)] === 0) return false;
    }
    return true;
  }
}

// Mask every value over buf[from, end), window by window (about
// SEARCH_WINDOW bytes each, cut where no escape or UTF-8 sequence is, a huge
// record included, decoded one at a time), and write each window's spans
// before the next. Returns how far the masking got: every occurrence starting
// before that raw offset is masked (or counted).
function* maskRegion(file: Opened, lines: Lines, from: number, values: readonly KnownValue[], opts: ScrubOptions, deadline: number | undefined): Steps<number> {
  const { buf } = file;
  const size = buf.length;
  const needles = [...new Map(values.map((v) => [v.secret, v]))]
    .map(([s, { assignedOnly, alone, listed }]) => ({ bytes: Buffer.from(s, "utf8"), assignedOnly, alone, listed }))
    .filter((n) => n.bytes.length >= MIN_VALUE_BYTES);
  if (needles.length === 0 || file.moved) return size;
  const gate = needles.length >= GATE_MIN_NEEDLES ? new NeedleGate() : undefined;
  // How far past its start a match can run, in raw bytes (every byte \u-escaped).
  const reach = needles.reduce((n, k) => Math.max(n, k.bytes.length * 6), 0);
  let start = yield* boundaryBefore(buf, lines, from);
  while (start < size) {
    if (spent(deadline)) return start;
    const end = start + SEARCH_WINDOW >= size ? size : yield* boundaryBefore(buf, lines, start + SEARCH_WINDOW);
    // The window, and as far as a match starting in it can run.
    const decoded = yield* decodeRegion(buf, lines, start, end >= size ? size : yield* boundaryAfter(buf, lines, Math.min(size, end + reach)));
    const text = decoded.bytes;
    const limit = decoded.decodedAt(end);
    const occurrences: Occurrence[] = [];
    gate?.read(text);
    for (const { bytes: needle, assignedOnly, alone, listed } of needles) {
      if (gate && !gate.mayHold(needle)) continue;
      if (spent(deadline)) return start;
      for (let at = text.indexOf(needle); at !== -1 && at < limit; at = text.indexOf(needle, at + 1)) {
        const s = decoded.mapStart(at);
        const e = decoded.mapEnd(at + needle.length);
        if (insidePlaceholder(buf, s, e) || !(yield* allows(lines, s, e))) continue;
        if (assignedOnly) {
          const line = yield* lines.at(s);
          if (!assigned(buf, line, s, e) && !(alone && standsAlone(buf, line, s, e, alone)) && !(listed && listedIn(buf, line, s, e))) continue;
        }
        occurrences.push({ start: s, end: e });
      }
      yield;
    }
    yield* writeSpans(file, lines, spansOf(buf, occurrences), opts);
    if (file.moved) return start;
    start = end;
  }
  return size;
}

// Is [start, end) the value of an assignment (`KEY=value`, `key: "value"`,
// a .netrc's `password value`) inside a longer text? A JSON record's own
// punctuation is outside its literals, so `"type":"assistant"` is not one.
function assigned(buf: Buffer, line: LineShape, start: number, end: number): boolean {
  const [from, to] = literalAt(line, start, end) ?? [line.start, line.end];
  const lead = buf.toString("latin1", Math.max(from, start - ASSIGN_REACH), start);
  return (
    /(?:[=:](?:[ \t]|\\t)*|(?:^|\s|\\[nt]|\d[:-]|(?:^|\\n)[+-])(?:login|password|passwd|account)(?:[ \t]|\\t)+)(?:\\*["'`])?$/.test(lead) &&
    (end >= to || /^[\\\s"'`,;&#)}\]<]/.test(buf.toString("latin1", end, end + 1)))
  );
}
const ASSIGN_REACH = 16;

// Keys whose string is what a tool printed or a person wrote, never a word of
// the record's own (`type`, `role`, `cwd`, `model`).
const TEXT_KEYS = new Set("content text stdout stderr output aggregated_output formatted_output result prompt display input message lastPrompt".split(" "));
// Keys under which the host notes where a session or a prompt belongs: it looks
// for them by that, and a word of a directory's name is no copy of a value.
const PLACE_KEYS = new Set(["cwd", "project", "gitBranch"]);
// What a tool puts before a line of a file: `     1\t`, `1→`, `00001| `, `path:12:`.
const LINE_PREFIX = /^(?:[^\s:"]{1,200}:)?[ ]*(?:\d{1,7}(?:\t|\\t|\u2192|:|\|[ ]?|[ ]{1,2}))?[ ]*$/;
const PREFIX_REACH = 256;

// Does [start, end), ordinary text that was a sensitive file's whole line,
// stand in a text of the record: as a word of it (`text`), or alone on a line
// (`line`, after a line number or not)? A string it fills counts only under a
// key that holds text (TEXT_KEYS).
function standsAlone(buf: Buffer, line: LineShape, start: number, end: number, scope: "text" | "line"): boolean {
  const literal = literalAt(line, start, end);
  const [from, to] = literal ?? [line.start, line.end];
  if (literal) {
    if (isKey(buf, to, line.end)) return false;
    const key = /"([A-Za-z_]+)"\s*:\s*"$/.exec(buf.toString("latin1", Math.max(line.start, from - 64), from))?.[1];
    if (start === from && end === to) return key !== undefined && TEXT_KEYS.has(key);
    if (key !== undefined && PLACE_KEYS.has(key)) return false;
  }
  const lead = Math.max(from, start - PREFIX_REACH);
  const before = buf.toString("utf8", lead, start);
  const after = buf.toString("utf8", end, Math.min(to, end + 8));
  if (scope === "text") return /(?:^|[^A-Za-z0-9_]|\\[nrtbf])$/.test(before) && !/^[A-Za-z0-9_]/.test(after);
  const nl = literal ? before.lastIndexOf("\\n") : -1;
  if (nl === -1 && lead > from) return false;
  const prefix = nl === -1 ? before : before.slice(nl + 2);
  return (LINE_PREFIX.test(prefix) || afterContext(prefix, false) === "") && /^[ \t\r]*(?:\\r)?(?:$|\\n)/.test(after);
}

// What stands on a line after what grep puts before one around a match
// (`-C`: `path-12-`, `12-`, or `path-` without `-n`). A bare word there
// (`web-2-production`) is a name of its own unless a file is named. Before a
// quote, a diff's `+` or `-` is left out too, not a list's `- `.
function afterContext(prefix: string, quoted: boolean): string {
  const numbered = /^(?:([^\s:"]{1,200})-)?\d{1,7}-/.exec(prefix);
  if (numbered && (quoted || numbered[1] === undefined || FILE_LIKE.test(numbered[1]))) return prefix.slice(numbered[0].length);
  if (!quoted) return prefix;
  const named = /^([^\s:"]{1,200})-/.exec(prefix);
  if (named && FILE_LIKE.test(named[1]!)) return prefix.slice(named[0].length);
  return prefix.replace(/^[+-](?! \\*"$)/, "");
}
const FILE_LIKE = /\/|\.[A-Za-z]\w{0,15}$/;

// Is [start, end) a JSON string of its own in a text: an array's element
// (`["blueberry","dragonfly"]`, one a line or not, after a line number or
// not), or all there is on a line? In a record's own arrays (`"tools":["Read"]`)
// it is the host's word, but for a line that is an array itself.
function listedIn(buf: Buffer, line: LineShape, start: number, end: number): boolean {
  const literal = literalAt(line, start, end);
  const [from, to] = literal ?? [line.start, line.end];
  if (literal) {
    if (isKey(buf, to, line.end)) return false;
    if (start === from && end === to) return /^\s*\[/.test(buf.toString("latin1", line.start, Math.min(line.end, line.start + 64)));
  }
  const lead = Math.max(from, start - PREFIX_REACH);
  const before = `${lead > from ? "\0" : ""}${buf.toString("utf8", lead, start)}`;
  const tail = Math.min(to, end + PREFIX_REACH);
  const after = `${buf.toString("utf8", end, tail)}${tail < to ? "\0" : ""}`;
  if (!LISTED_AFTER.test(after)) return false;
  if (LISTED_BEFORE.test(before)) return true;
  const last = before.split(/\n|\\n/).at(-1)!;
  return !last.startsWith("\0") && LISTED_BEFORE.test(afterContext(last, true));
}
const LISTED_BEFORE = /(?:^|[[,\n]|\\n)(?:[ \t\r]|\\[rt])*(?:\d{1,7}(?:\t|\\t|\u2192|:|\|))?(?:[ \t]|\\t)*\\*"$/;
const LISTED_AFTER = /^\\*"(?:[ \t\r]|\\[rt])*(?:$|\n|\\n|\]|,(?:[ \t\r]|\\[rt])*(?:\n|\\n)|,(?:\s|\\[nrt])*(?:$|\0|\\*"|[\d[{-]|true|false|null))/;

// Is the complete string literal closing at `close` a key (a `:` follows)?
function isKey(buf: Buffer, close: number, lineEnd: number): boolean {
  let k = close + 1;
  while (k < lineEnd && isSpace(buf[k])) k++;
  return buf[k] === 0x3a;
}

// Mask the values detection found in one record (or slice): their copies
// there, whatever their length, on the decoded text, in string values only.
function* maskWithin(file: Opened, lines: Lines, found: Finding, opts: ScrubOptions): Steps<void> {
  const { buf } = file;
  const from = yield* boundaryBefore(buf, lines, found.start);
  const to = yield* boundaryAfter(buf, lines, found.end);
  if (to <= from) return;
  const decoded = yield* decodeRegion(buf, lines, from, to);
  const text = decoded.bytes;
  const occurrences: Occurrence[] = [];
  for (const secret of found.secrets) {
    if (/^\**$/.test(secret)) continue;
    const needle = Buffer.from(secret, "utf8");
    for (let at = text.indexOf(needle); at !== -1; at = text.indexOf(needle, at + 1)) {
      const s = decoded.mapStart(at);
      const e = decoded.mapEnd(at + needle.length);
      if (s < found.start || e > found.end || insidePlaceholder(buf, s, e) || !(yield* allows(lines, s, e))) continue;
      const line = yield* lines.at(s);
      const literal = line.strings ? literalAt(line, s, e) : undefined;
      if (literal && isKey(buf, literal[1], line.end)) continue;
      occurrences.push({ start: s, end: e });
    }
    yield;
  }
  yield* writeSpans(file, lines, spansOf(buf, occurrences), opts);
}

// The names a record's keys have by now. Two values of one length masked as
// names would be one name, and whoever reads the record would lose what one
// of them held: the second is given a number in its last bytes.
interface KeyNames {
  line: LineShape;
  taken: Set<string>;
  next: number;
}

function keyNames(buf: Buffer, line: LineShape): KeyNames {
  const keys = (line.strings ?? []).filter(([, to]) => isKey(buf, to, line.end));
  return { line, taken: new Set(keys.map(([from, to]) => buf.toString("latin1", from, to))), next: 2 };
}

// Make `mask`, for the span at `start` in the key [from, to), one no other key has.
function numberMask(buf: Buffer, names: KeyNames, [from, to]: [number, number], start: number, mask: Buffer): void {
  const name = Buffer.from(buf.subarray(from, to));
  mask.copy(name, start - from);
  while (names.taken.has(name.toString("latin1"))) {
    const digits = String(names.next++);
    if (digits.length >= mask.length) break;
    mask.fill(MASK).write(digits, mask.length - digits.length, "latin1");
    mask.copy(name, start - from);
  }
  names.taken.add(name.toString("latin1"));
}

// Where the escape sequences of a span have their second byte.
function escapedBytes(raw: Buffer): number[] {
  const at: number[] = [];
  for (let i = raw.indexOf(0x5c); i !== -1 && i + 1 < raw.length; i = raw.indexOf(0x5c, i + 2)) at.push(i + 1);
  return at;
}
const ESCAPED_N = Buffer.from("n");

// Compare-and-swap, span by span.
function* writeSpans(file: Opened, lines: Lines, spans: Span[], opts: ScrubOptions): Steps<void> {
  const { buf, fd, st, result: out } = file;
  if (opts.dryRun) {
    out.secrets += spans.reduce((n, s) => n + s.count, 0);
    return;
  }
  let names: KeyNames | undefined;
  for (let i = 0; i < spans.length; i++) {
    const span = spans[i]!;
    if (i % 64 === 63) yield;
    const n = span.raw.length;
    const mask = Buffer.alloc(n, MASK);
    if (span.raw.equals(mask)) continue;
    const now = statSync(file.path);
    if (now.dev !== st.dev || now.ino !== st.ino) {
      // Rotated or replaced: the path leads elsewhere now. The next pass masks the new file.
      file.moved = true;
      out.skipped += spans.slice(i).reduce((c, s) => c + s.count, 0);
      return;
    }
    if (fstatSync(fd).size < span.start + n || !readRange(fd, span.start, span.start + n).equals(span.raw)) {
      out.skipped += span.count;
      continue;
    }
    const line = yield* lines.at(span.start);
    const literal = line.strings ? literalAt(line, span.start, span.start + n) : undefined;
    if (literal && isKey(buf, literal[1], line.end)) {
      if (names?.line.start !== line.start) names = keyNames(buf, line);
      numberMask(buf, names, literal, span.start, mask);
    }
    opts.beforeWrite?.({ offset: span.start, length: n });
    // A write cut short (a full disk) must not leave half an escape sequence,
    // and a record nobody can read: each is made a `\n` first, one byte at a
    // time, and any part of that is ordinary text once its backslash is masked.
    for (const at of escapedBytes(span.raw)) writeSync(fd, ESCAPED_N, 0, 1, span.start + at);
    for (let at = 0; at < n; ) at += writeSync(fd, mask, at, n - at, span.start + at);
    if (undoHole(fd, buf, span.start, n)) {
      out.skipped += span.count;
      continue;
    }
    mask.copy(buf, span.start);
    out.secrets += span.count;
  }
}

const HOLE_CHUNK = 64 * 1024;

// Right after a positional write of n bytes at `offset`: did it land past the
// host's end of file? The host truncated and rewrote the file, shorter than
// `offset`, between the compare-and-swap and the write: the file now ends
// exactly at offset + n, and a run of NUL bytes this pass did not see there
// leads up to the span. Cut the file back to where that run starts (the
// host's end of file). Returns whether it did.
function undoHole(fd: number, seen: Buffer, offset: number, n: number): boolean {
  if (offset === 0 || fstatSync(fd).size !== offset + n) return false;
  // A NUL byte that was there before this pass is the host's, not a hole.
  if (seen[offset - 1] === 0 || readRange(fd, offset - 1, offset)[0] !== 0) return false;
  let start = offset;
  while (start > 0) {
    const from = Math.max(0, start - HOLE_CHUNK);
    const chunk = readRange(fd, from, start);
    let k = chunk.length;
    while (k > 0 && chunk[k - 1] === 0) k--;
    start = from + k;
    if (k > 0) break;
  }
  ftruncateSync(fd, start);
  return true;
}
