import { shannonEntropy } from "./engine/entropy.js";
import { type Finding, type ScanConfig, scan, ScanBudgetError } from "./engine/scanner.js";
import { PLACEHOLDER_LENGTHS, PLACEHOLDER_PREFIX, PLACEHOLDER_RE } from "./vault/placeholder.js";
import type { Vault } from "./vault/vault.js";

export interface RedactResult {
  text: string;
  findings: Finding[];
  /** placeholder + rule for each replacement actually made */
  replaced: Array<{ placeholder: string; ruleId: string }>;
}

// Replace every finding's secret span with its vault placeholder. Spans are
// replaced right-to-left so earlier offsets stay valid. Redaction guards text
// bound for a model, so inline allow pragmas are ignored unless asked for:
// the text being redacted is exactly what could carry a forged one.
//
// The result is a fixed point: scanned again, it holds no finding. The text is
// scanned again further on (by the hook that runs before the next model
// request, by the history scan), and what is let through here must not be a
// secret there. The engine is built to settle in one pass; the extra rounds
// are the guarantee, not the mechanism — and if they ever run out with
// something left, the text is NOT clean: redactText throws, and the caller
// fails closed as it does for any text it could not scan.
const MAX_ROUNDS = 3;

export class RedactionUnsettledError extends Error {
  constructor() {
    super(`redaction did not settle in ${MAX_ROUNDS} rounds`);
    this.name = "RedactionUnsettledError";
  }
}

/**
 * More findings for the first round, from something other than the rules (the
 * experimental verifier): given the text and the rules' findings in it, spans
 * that none of those overlaps. Its time is not counted against the rules'
 * deadline, and a span that does overlap a rule finding is dropped here too:
 * the rules stay the authority.
 */
export type ExtraFindings = (text: string, findings: readonly Finding[]) => Finding[];

/** Extend authoritative findings to token-delimited copies, excluding existing placeholders. */
export function expandCopies(text: string, detected: readonly Finding[], seeds = detected, budget = () => {}): Finding[] {
  const unique = new Map<string, Finding>();
  for (const f of seeds) {
    for (const secret of [f.secret, f.secret.replace(/[.,;:!?]+$/, "")]) {
      if (secret.length >= 6 && !unique.has(secret)) unique.set(secret, { ...f, secret });
    }
  }
  if (!unique.size) return [...detected];
  const ordered = [...detected].sort((a, b) => a.start - b.start);
  const excluded = [...ordered, ...Array.from(text.matchAll(PLACEHOLDER_RE), (m) => ({ start: m.index, end: m.index + m[0].length }))].sort(
    (a, b) => a.start - b.start,
  );
  // A large alternation can take seconds to compile on Node 20, even
  // when every occurrence is already covered by an authoritative finding.
  // Search only the uncovered spans, using a prefix index instead. The index
  // holds the distinct lengths under each prefix, longest first, not the
  // values: thousands of values can share a prefix, and walking them all at
  // every position is quadratic. One hash lookup per length decides instead.
  const prefixes = new Map<string, number[]>();
  for (const secret of unique.keys()) {
    budget();
    const prefix = secret.slice(0, 6);
    const lengths = prefixes.get(prefix);
    if (!lengths) prefixes.set(prefix, [secret.length]);
    else if (!lengths.includes(secret.length)) lengths.push(secret.length);
  }
  for (const lengths of prefixes.values()) lengths.sort((a, b) => b - a);
  const word = (pos: number) => /[A-Za-z0-9_]/.test(text[pos] ?? "");
  const added: Finding[] = [];
  let at = 0;
  let line = 0;
  let newline = text.indexOf("\n");
  for (const span of [...excluded, { start: text.length, end: text.length }]) {
    for (; at + 6 <= span.start; at++) {
      if (word(at - 1)) continue;
      budget();
      const lengths = prefixes.get(text.slice(at, at + 6));
      if (!lengths) continue;
      for (const length of lengths) {
        budget();
        const end = at + length;
        if (end > span.start || word(end)) continue;
        const f = unique.get(text.slice(at, end));
        if (!f) continue;
        while (newline >= 0 && newline < at) {
          line++;
          newline = text.indexOf("\n", newline + 1);
        }
        added.push({ ...f, start: at, end, line, match: f.secret });
        at = end - 1;
        break;
      }
    }
    at = Math.max(at, span.end);
  }
  budget();
  return [...ordered, ...added].sort((a, b) => a.start - b.start);
}

/** Prompt/paste redaction also masks non-token-delimited copies of detected values. */
export function redactTextSafely(text: string, vault: Vault, source: string, cfg: ScanConfig = {}): RedactResult {
  return redactText(text, vault, source, cfg, undefined, true);
}

export function redactText(text: string, vault: Vault, source: string, cfg: ScanConfig = {}, extra?: ExtraFindings, protectCopies = false): RedactResult {
  let deadline = cfg.deadlineMs !== undefined ? performance.now() + cfg.deadlineMs : undefined;
  const scanNow = (t: string): Finding[] =>
    scan(t, { ...cfg, pragmas: cfg.pragmas ?? false, ...(deadline !== undefined ? { deadlineMs: deadline - performance.now() } : {}) });
  const ruleFindings = scanNow(text);
  let findings = ruleFindings;
  if (extra) {
    const t0 = performance.now();
    let proposed: Finding[] = [];
    try {
      proposed = extra(text, ruleFindings);
    } catch {
      // What only adds to the rules is never a reason to fail: the text goes
      // on as the rules leave it.
    }
    const added = proposed.filter((x) => x.end > x.start && !ruleFindings.some((f) => f.start < x.end && x.start < f.end));
    if (deadline !== undefined) deadline += performance.now() - t0;
    // Disjoint among themselves too: the first of two that overlap is kept.
    const disjoint: Finding[] = [];
    for (const x of [...added].sort((a, b) => a.start - b.start)) if (disjoint.every((d) => x.start >= d.end || x.end <= d.start)) disjoint.push(x);
    if (disjoint.length > 0) findings = [...ruleFindings, ...disjoint].sort((a, b) => a.start - b.start);
  }
  const expand = (t: string, detected: Finding[]) =>
    expandCopies(t, detected, detected, () => {
      if (deadline !== undefined && performance.now() > deadline) throw new ScanBudgetError(cfg.deadlineMs ?? 0);
    });
  findings = expand(text, findings);
  if (findings.length === 0) return { text, findings, replaced: [] };
  const replaced: RedactResult["replaced"] = [];
  const known = new Map<string, string>();
  let current = text;
  let found = findings;
  for (let round = 0; found.length > 0 && round < MAX_ROUNDS; round++) {
    // One vault cycle for the whole text, then one pass to rebuild it: findings
    // come back sorted by position and never overlap.
    const ordered = [...found].sort((a, b) => a.start - b.start);
    const placeholders = vault.recordSecrets(ordered.map((f) => ({ secret: f.secret, ruleId: f.ruleId, source })));
    const pieces: string[] = [];
    let at = 0;
    ordered.forEach((f, i) => {
      pieces.push(current.slice(at, f.start), placeholders[i]!);
      at = f.end;
      replaced.push({ placeholder: placeholders[i]!, ruleId: f.ruleId });
      if (protectCopies && f.secret.length >= 6) known.set(f.secret, placeholders[i]!);
    });
    pieces.push(current.slice(at));
    current = pieces.join("");
    found = expand(current, scanNow(current));
  }
  if (found.length > 0) throw new RedactionUnsettledError();
  if (protectCopies) {
    const checkBudget = () => {
      if (deadline !== undefined && performance.now() > deadline) throw new ScanBudgetError(cfg.deadlineMs ?? 0);
    };
    // Plain string replacement, preserving existing placeholders. Verify the
    // final result as a whole in case values overlap a placeholder boundary.
    for (const [secret, placeholder] of [...known].sort(([a], [b]) => b.length - a.length)) {
      checkBudget();
      if (!current.includes(secret)) continue;
      const parts: string[] = [];
      let at = 0;
      for (const m of current.matchAll(PLACEHOLDER_RE)) {
        parts.push(
          current.slice(at, m.index).replaceAll(secret, () => placeholder),
          m[0],
        );
        at = m.index + m[0].length;
      }
      parts.push(current.slice(at).replaceAll(secret, () => placeholder));
      current = parts.join("");
    }
    const protectedSpans = [...current.matchAll(PLACEHOLDER_RE)];
    for (const secret of known.keys()) {
      checkBudget();
      let at = current.indexOf(secret);
      let i = 0;
      while (at !== -1) {
        checkBudget();
        while (protectedSpans[i] && protectedSpans[i]!.index + protectedSpans[i]![0].length <= at) i++;
        const span = protectedSpans[i];
        if (!span || span.index > at || span.index + span[0].length < at + secret.length) throw new RedactionUnsettledError();
        at = current.indexOf(secret, at + 1);
      }
    }
    if (scanNow(current).length) throw new RedactionUnsettledError();
  }
  return { text: current, findings, replaced };
}

/** Render a block reason using secrets learned from the complete prompt, not just its path fragment. */
export function redactReason(prompt: string, reason: string, vault: Vault, deadlineMs: number): string {
  const whole = redactTextSafely(prompt, vault, "prompt:reason", { deadlineMs });
  const rendered = redactText(reason, vault, "prompt:reason", { deadlineMs }, (text, found) => expandCopies(text, found, whole.findings)).text;
  // A pathname may join a known secret to another identifier.
  // Do not replace a substring of another token; withhold the details instead.
  if (whole.findings.some((f) => rendered.includes(f.secret)))
    return "secretgate: scope or sensitive-path block; prompt blocked or attachment was removed (credential-bearing details withheld)";
  return rendered;
}

export interface RestoreResult {
  text: string;
  restored: number;
}

// Substitute known placeholders back to their real values. Unknown
// SECRETGATE_ tokens are left as-is (never invent a value). A placeholder is
// 12 hex digits, or 16 after a collision, and the text after it can be hex
// too (`SECRETGATE_…cafe`): the greedy match is tried as the long form, then
// the short one, and whatever it did not consume stays in the text.
//
// A recorded value can itself hold a placeholder: text that was already
// redacted, with more secret material added around it, is redacted again as
// one value. Restoring goes on until nothing known is left (the depth is
// bounded, so a vault that loops on itself cannot hang a hook).
const MAX_NESTING = 4;

export function restorePlaceholders(text: string, vault: Vault): RestoreResult {
  if (!text.includes(PLACEHOLDER_PREFIX)) return { text, restored: 0 };
  const lookup = vault.lookup();
  let restored = 0;
  let out = text;
  for (let depth = 0; depth < MAX_NESTING; depth++) {
    const before = restored;
    out = out.replace(PLACEHOLDER_RE, (match) => {
      const hex = match.slice(PLACEHOLDER_PREFIX.length);
      for (const len of PLACEHOLDER_LENGTHS) {
        if (hex.length < len) continue;
        const secret = lookup(PLACEHOLDER_PREFIX + hex.slice(0, len));
        if (secret === undefined) continue;
        restored++;
        return secret + hex.slice(len);
      }
      return match;
    });
    if (restored === before || !out.includes(PLACEHOLDER_PREFIX)) break;
  }
  return { text: out, restored };
}

// ── Long text, in windows ────────────────────────────────────────────────────
// One scan of a long string can outrun the event's budget, and a scan that
// stops half-way says nothing about any of it. In windows (as the history
// scrubber detects a huge record), whatever was scanned before the deadline
// is known, and only the rest is withheld. Consecutive windows overlap, so a
// secret cut at one window's edge is whole in the next one.

/** Characters scanned at once. */
export const WINDOW_CHARS = 64 * 1024;
/** Overlap between consecutive windows: a secret (a PEM key included) shorter than this is whole in one of them. */
export const WINDOW_OVERLAP = 4 * 1024;

export interface WindowedDetection {
  /** findings, spans in the text's own coordinates (overlapping windows can report a span twice) */
  findings: Finding[];
  /** the text before this offset was scanned completely; text.length when all of it was */
  safeEnd: number;
}

// A window ends on a line break near its nominal end when there is one (an
// encoded run then starts at a line start in the next window, where it decodes
// as written), and never between the two halves of a surrogate pair.
function windowEnd(text: string, nominal: number): number {
  if (nominal >= text.length) return text.length;
  const nl = text.lastIndexOf("\n", nominal - 1);
  let end = nl >= nominal - WINDOW_OVERLAP / 2 && nl > 0 ? nl + 1 : nominal;
  const c = text.charCodeAt(end - 1);
  if (c >= 0xd800 && c <= 0xdbff) end--;
  return end;
}

// The next window starts WINDOW_OVERLAP before the previous end, moved back to
// a line start when one is close: moving back only widens the overlap.
function windowStart(text: string, previousEnd: number, previousStart: number): number {
  const nominal = Math.max(previousStart + 1, previousEnd - WINDOW_OVERLAP);
  const nl = text.lastIndexOf("\n", nominal - 1);
  return nl >= nominal - WINDOW_OVERLAP && nl + 1 > previousStart ? nl + 1 : nominal;
}

/**
 * Where a PEM block opened in text[from, to) and not closed there starts (its
 * line start), or undefined. A key can be longer than WINDOW_OVERLAP (an
 * RSA-8192 key is about 6.4 KiB): the next window starts there, so the block
 * is whole in one of them.
 */
export function openPemStart(text: string, from: number, to: number): number | undefined {
  const begin = text.lastIndexOf("-----BEGIN ", to - 11);
  if (begin < from) return undefined;
  const end = text.indexOf("-----END ", begin);
  if (end !== -1 && end + 9 <= to) return undefined;
  const nl = text.lastIndexOf("\n", begin - 1);
  return Math.max(from, nl + 1);
}

/**
 * The rules' findings in `text`, a window at a time, until `deadline` (a
 * performance.now() time). Never throws for the budget: what the deadline left
 * unscanned is reported by `safeEnd`. The tail of the last window scanned is
 * not counted as safe (it may hold the start of a secret the next window would
 * have seen whole), nor is anything from the start of a finding that runs past
 * it, nor a PEM block it opened and did not close.
 */
export function detectWindows(text: string, cfg: ScanConfig, deadline: number): WindowedDetection {
  const findings: Finding[] = [];
  let scannedTo = 0;
  let from = 0;
  let open: number | undefined;
  while (scannedTo < text.length) {
    const left = deadline - performance.now();
    if (left <= 0) break;
    const to = windowEnd(text, from + WINDOW_CHARS);
    let found: Finding[];
    try {
      found = scan(text.slice(from, to), { ...cfg, pragmas: cfg.pragmas ?? false, deadlineMs: left });
    } catch (err) {
      if (err instanceof ScanBudgetError) break;
      throw err;
    }
    for (const f of found) findings.push({ ...f, start: f.start + from, end: f.end + from });
    scannedTo = to;
    if (to >= text.length) break;
    const next = windowStart(text, to, from);
    open = openPemStart(text, from, to);
    // A block opened before the next start begins the next window instead.
    from = open !== undefined && open > from && open < next ? open : next;
  }
  let safeEnd = scannedTo >= text.length ? text.length : Math.max(0, Math.min(scannedTo - WINDOW_OVERLAP, open ?? scannedTo));
  // A finding that runs past the safe end moves it back to where it starts.
  for (const f of [...findings].sort((a, b) => b.start - a.start)) if (f.start < safeEnd && f.end > safeEnd) safeEnd = f.start;
  return { findings: findings.filter((f) => f.end <= safeEnd), safeEnd };
}

// Spans found twice, or partly (a token cut at a window's edge), become one.
function mergeSpans(text: string, findings: readonly Finding[]): Finding[] {
  const out: Finding[] = [];
  for (const f of [...findings].sort((a, b) => a.start - b.start || b.end - a.end)) {
    const last = out[out.length - 1];
    if (last && f.start < last.end) {
      if (f.end > last.end) out[out.length - 1] = { ...last, end: f.end, secret: text.slice(last.start, f.end), match: text.slice(last.start, f.end) };
      continue;
    }
    out.push(f);
  }
  return out;
}

export interface WindowedRedactResult extends RedactResult {
  /** part of the text could not be scanned before the deadline: `text` holds the scanned part only */
  withheld: boolean;
}

/**
 * redactText for text of any length, under an absolute `deadline`: scanned in
 * windows, the scanned part redacted, the rest dropped (`withheld`). The
 * fixed point is checked while time remains: the engine settles in one pass,
 * and the check is the guarantee for what it has the time to cover.
 */
export function redactTextWindowed(text: string, vault: Vault, source: string, cfg: ScanConfig, deadline: number): WindowedRedactResult {
  const first = detectWindows(text, cfg, deadline);
  const withheld = first.safeEnd < text.length;
  let current = text.slice(0, first.safeEnd);
  // Copies of a value found once are masked too; linear, and not bounded by
  // the deadline (which the detection may have used up), only by what it covered.
  let found = expandCopies(current, mergeSpans(current, first.findings));
  const findings = found;
  const replaced: RedactResult["replaced"] = [];
  for (let round = 0; found.length > 0; round++) {
    if (round === MAX_ROUNDS) throw new RedactionUnsettledError();
    const placeholders = vault.recordSecrets(found.map((f) => ({ secret: f.secret, ruleId: f.ruleId, source })));
    const pieces: string[] = [];
    let at = 0;
    found.forEach((f, i) => {
      pieces.push(current.slice(at, f.start), placeholders[i]!);
      at = f.end;
      replaced.push({ placeholder: placeholders[i]!, ruleId: f.ruleId });
    });
    pieces.push(current.slice(at));
    current = pieces.join("");
    if (performance.now() >= deadline) break;
    const again = detectWindows(current, cfg, deadline);
    if (again.safeEnd < current.length && again.findings.length === 0) break;
    found = expandCopies(current, mergeSpans(current, again.findings));
  }
  return { text: current, findings, replaced, withheld };
}

// ── Sensitive mode ───────────────────────────────────────────────────────────
// The output of a call that read a sensitive file (.env, a key, a credentials
// file): whatever a rule makes of it, every value in it is a secret. It is
// masked line by line, in one linear pass:
//   - every PEM block, whole;
//   - in a line it understands, every value: an assignment (`KEY=value`,
//     `export|declare -x KEY=…`, `key: value`, `- key: value`), a JSON string
//     or scalar that is not a key, a .netrc `login|password|account <value>`,
//     the password of a .pgpass `host:port:db:user:password` line;
//   - the lines a value runs on: an open quote's continuation lines, a YAML
//     block scalar's body;
//   - any other line, whole (fail safe): a format it does not understand is
//     never passed through. Blank lines, structure (`{`, `],`, `[section]`,
//     `key:` opening a block) and comments stay, a commented-out assignment's
//     value masked.
// A line may carry what grep, `cat -n` or `nl` put before it (`path:`,
// `path:12:`, `12:`, `     1\t`, `     1→`): it is read after that prefix.
// Restore still works: the placeholders are the vault's.

const SENSITIVE_RULE = "sensitive-file";
/** What replaces the rest of a sensitive output that could not be masked in time (or held too many values). */
export const SENSITIVE_LATE_NOTICE = "[secretgate withheld the rest of this output: it comes from a sensitive file and could not be masked in time]";
/** Values masked in one text at most: past it, the rest is withheld (a sensitive file holds far fewer). */
const MAX_SENSITIVE_VALUES = 20_000;
/** Lines between two looks at the deadline. */
const DEADLINE_EVERY = 256;

interface Span {
  start: number;
  end: number;
}

const ASSIGNMENT =
  /^[ \t]*(?:-[ \t]+)?(?:(?:export|readonly|local|set|declare[ \t]+-[A-Za-z]+|typeset[ \t]+-[A-Za-z]+)[ \t]+)?["']?[A-Za-z_][\w.-]*["']?[ \t]*(?:=|:(?=[ \t]|$))[ \t]*(.*?)[ \t]*$/d;
const JSON_STRING = /"(?:[^"\\\n]|\\.)*"/g;
const NETRC = /(?:^|[ \t])(?:login|password|passwd|account)[ \t]+(\S+)/dg;
const PGPASS = /^(?:(?:[^:\\\s]|\\.)*:){4}((?:[^\\\n]|\\.)+)$/d;
const TOKEN = /[A-Za-z0-9+=_-]{20,}/g;
const COMMENT = /^[ \t]*(?:#|\/\/|;|<!--)[ \t]*/;
// Structure only, once placeholders are taken out: brackets, separators, a
// `[section]` header, a YAML document marker.
const STRUCTURE = /^[\s{}[\](),;:]*$|^[ \t]*\[[^\]\n]*\][ \t]*$|^[ \t]*(?:---|\.\.\.)[ \t]*$/;
const BLOCK_OPENER = /^[|>][-+0-9]*$/;
// What grep, `cat -n` or `nl` put before a line, longest first: `path:12:`, `12:` / `     1\t`, `path:`.
const PREFIXES = [/^[^:\n]*?:[ \t]*\d+[:\t→-]/, /^[ \t]*\d+(?:[:\t→-]|[ \t]+(?=\S))/, /^[^:\n]*:/];
// A prefix that stays visible on a line masked whole: a line number, or a path (it holds a `/`, or starts with a dot).
const VISIBLE_PREFIX = /^[ \t]*(?:(?:[^:\n]*\/[^:\n]*|\.[^:\n]*):)?(?:[ \t]*\d+(?:[:\t→-]|[ \t]+(?=\S)))?/;

/** Text that is not text (NUL bytes, mostly control characters): it cannot be masked value by value. */
export function isBinaryText(text: string): boolean {
  if (text.includes("\u0000")) return true;
  let odd = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if ((c < 32 && c !== 9 && c !== 10 && c !== 13) || c === 0xfffd) odd++;
  }
  return odd > 0 && odd * 10 > text.length;
}

// Nothing to mask in this piece: empty, or placeholders and separators only.
const nothingLeft = (s: string): boolean => !/[^\s"'`,;]/.test(s.replace(PLACEHOLDER_RE, ""));

// The value an assignment holds, without its quotes or a trailing separator;
// `open`: the quote it opens and does not close on its line.
function assignmentValue(value: string, start: number): { span?: Span; open?: string; block?: boolean } {
  let s = start;
  let e = start + value.length;
  let v = value;
  if (/[,;]$/.test(v)) {
    v = v.slice(0, -1);
    e--;
  }
  const q = v[0];
  if ((q === '"' || q === "'" || q === "`") && v.length >= 2 && v[v.length - 1] === q && v[v.length - 2] !== "\\") {
    s++;
    e--;
    v = v.slice(1, -1);
  } else if (q === '"' || q === "'" || q === "`") {
    // A value that goes on past this line: masked here from after its quote.
    return v.length > 1 ? { span: { start: s + 1, end: start + value.length }, open: q } : { open: q };
  }
  if (BLOCK_OPENER.test(v)) return { block: true };
  // Not a value: an opening object or list, or nothing. An inline one is masked whole.
  if (!v || /^[[{]$/.test(v)) return {};
  return { span: { start: s, end: e } };
}

// JSON strings and scalars of a line that are not keys. `keys`: did it hold any?
function jsonValues(line: string): { spans: Span[]; keys: boolean; values: boolean } {
  const spans: Span[] = [];
  let keys = false;
  let values = false;
  for (const m of line.matchAll(JSON_STRING)) {
    const end = m.index + m[0].length;
    const after = /^[ \t]*:[ \t]*/.exec(line.slice(end));
    if (!after) {
      values = true;
      if (m[0].length > 2) spans.push({ start: m.index + 1, end: end - 1 });
      continue;
    }
    keys = true;
    // A bare scalar after the key: a number, true, a word.
    const at = end + after[0].length;
    const scalar = /^[^\s"{}[\],]+/.exec(line.slice(at));
    if (scalar) {
      values = true;
      spans.push({ start: at, end: at + scalar[0].length });
    }
  }
  return { spans, keys, values };
}

interface LineState {
  /** the quote a value opened and has not closed yet */
  quote?: string;
  /** a YAML block scalar's body: lines indented deeper than this */
  blockIndent?: number;
}

const indentOf = (line: string): number => /^[ \t]*/.exec(line)![0].length;

// The values of one line it understands, or undefined when it does not.
function understood(line: string, state: LineState): Span[] | undefined {
  if (!line.trim() || STRUCTURE.test(line.replace(PLACEHOLDER_RE, ""))) return [];
  const comment = COMMENT.exec(line);
  if (comment) {
    // A comment stays, the value of a commented-out assignment masked.
    const rest = line.slice(comment[0].length);
    const a = ASSIGNMENT.exec(rest);
    const v = a?.[1] ? assignmentValue(a[1], comment[0].length + a.indices![1]![0]) : undefined;
    return v?.span ? [v.span] : [];
  }
  const spans: Span[] = [];
  let known = false;
  const a = ASSIGNMENT.exec(line);
  if (a) {
    known = true;
    const v = a[1] ? assignmentValue(a[1], a.indices![1]![0]) : {};
    if (v.span) spans.push(v.span);
    if (v.open) state.quote = v.open;
    if (v.block) state.blockIndent = indentOf(line);
  }
  if (line.includes('"')) {
    const j = jsonValues(line);
    if (j.keys || j.values) known = true;
    spans.push(...j.spans);
  }
  for (const m of line.matchAll(NETRC)) {
    known = true;
    const [s, e] = m.indices![1]!;
    spans.push({ start: s, end: e });
  }
  if (!a) {
    const p = PGPASS.exec(line);
    if (p) {
      known = true;
      const [s, e] = p.indices![1]!;
      spans.push({ start: s, end: e });
    }
  }
  if (!known) return undefined;
  // A high-entropy token left where no value was found (a key, a word).
  const values = spans.length;
  for (const m of line.matchAll(TOKEN)) {
    const t = m[0];
    const start = m.index;
    const end = start + t.length;
    if (t.includes(PLACEHOLDER_PREFIX) || spans.slice(0, values).some((s) => s.start < end && start < s.end)) continue;
    if (/\d/.test(t) && /[A-Za-z]/.test(t) && shannonEntropy(t) >= 3.2) spans.push({ start, end });
  }
  return spans;
}

// The spans to mask in one line (offsets within it).
function lineSpans(line: string, state: LineState): Span[] {
  const body = (from: number): Span[] => {
    const end = line.replace(/[ \t]+$/, "").length;
    return end > from && !nothingLeft(line.slice(from, end)) ? [{ start: from, end }] : [];
  };
  // Inside a value that runs on: up to its closing quote, or the whole line.
  if (state.quote !== undefined) {
    const q = state.quote;
    let close = -1;
    for (let i = 0; i < line.length; i++) {
      if (line[i] === "\\") i++;
      else if (line[i] === q) {
        close = i;
        break;
      }
    }
    if (close === -1) return body(indentOf(line));
    state.quote = undefined;
    return close > indentOf(line) && !nothingLeft(line.slice(indentOf(line), close)) ? [{ start: indentOf(line), end: close }] : [];
  }
  if (state.blockIndent !== undefined) {
    if (!line.trim()) return [];
    if (indentOf(line) > state.blockIndent) return body(indentOf(line));
    state.blockIndent = undefined;
  }
  const direct = understood(line, state);
  if (direct) return direct;
  for (const prefix of PREFIXES) {
    const m = prefix.exec(line);
    if (!m || m[0].length >= line.length) continue;
    const rest = understood(line.slice(m[0].length), state);
    if (rest) return rest.map((s) => ({ start: s.start + m[0].length, end: s.end + m[0].length }));
  }
  // Not understood: masked whole, after what grep or cat -n put before it.
  return body(VISIBLE_PREFIX.exec(line)![0].length);
}

// PEM blocks, by index (a regex over a text full of BEGIN lines and no END would be quadratic).
function pemBlocks(text: string): Span[] {
  const blocks: Span[] = [];
  for (let at = text.indexOf("-----BEGIN "); at !== -1; ) {
    const endMarker = text.indexOf("-----END ", at);
    const close = endMarker === -1 ? -1 : text.indexOf("-----", endMarker + 9);
    const end = close === -1 ? text.length : close + 5;
    blocks.push({ start: at, end });
    at = text.indexOf("-----BEGIN ", end);
  }
  return blocks;
}

/**
 * The spans sensitive mode masks in `text`, in order and disjoint, up to
 * `deadline` (a performance.now() time) and MAX_SENSITIVE_VALUES values:
 * `stop` is where it stopped (text.length when it went through).
 */
export function sensitiveSpans(text: string, deadline = Number.POSITIVE_INFINITY): { spans: Span[]; stop: number } {
  const pem = pemBlocks(text);
  const out: Span[] = [];
  const state: LineState = {};
  let p = 0;
  let n = 0;
  for (let at = 0; at < text.length; n++) {
    if (n % DEADLINE_EVERY === 0 && (performance.now() > deadline || out.length > MAX_SENSITIVE_VALUES)) return { spans: out, stop: at };
    const nl = text.indexOf("\n", at);
    const lineEnd = nl === -1 ? text.length : nl;
    const next = nl === -1 ? text.length : nl + 1;
    // A PEM block is one span; the rest of the lines it is on stays.
    while (p < pem.length && pem[p]!.end <= at) p++;
    if (p < pem.length && pem[p]!.start < lineEnd) {
      const block = pem[p]!;
      out.push(block);
      const after = text.indexOf("\n", block.end);
      at = after === -1 ? text.length : after + 1;
      p++;
      continue;
    }
    const line = text.slice(at, text[lineEnd - 1] === "\r" ? lineEnd - 1 : lineEnd);
    const spans = lineSpans(line, state).sort((x, y) => x.start - y.start || y.end - x.end);
    // Disjoint: of two that overlap, the first (the longest at one start) stays.
    let last = -1;
    for (const s of spans) {
      if (s.end <= s.start || s.start < last) continue;
      if (nothingLeft(line.slice(s.start, s.end))) continue;
      out.push({ start: at + s.start, end: at + s.end });
      last = s.end;
    }
    at = next;
  }
  return { spans: out, stop: text.length };
}

/**
 * Sensitive-mode masking of text the rules have already redacted: every
 * value left in it goes to the vault. A value that already is a placeholder
 * stays as it is. Past `deadline` (a performance.now() time), the rest is
 * withheld (SENSITIVE_LATE_NOTICE). Undefined for text that is not text (see
 * isBinaryText): the caller withholds it instead.
 */
export function maskSensitiveValues(text: string, vault: Vault, source: string, deadline = Number.POSITIVE_INFINITY): string | undefined {
  if (isBinaryText(text)) return undefined;
  const { spans, stop } = sensitiveSpans(text, deadline);
  const tail = stop < text.length ? `${stop > 0 && text[stop - 1] !== "\n" ? "\n" : ""}${SENSITIVE_LATE_NOTICE}` : "";
  if (spans.length === 0) return text.slice(0, stop) + tail;
  const placeholders = vault.recordSecrets(spans.map((s) => ({ secret: text.slice(s.start, s.end), ruleId: SENSITIVE_RULE, source })));
  const pieces: string[] = [];
  let at = 0;
  spans.forEach((s, i) => {
    pieces.push(text.slice(at, s.start), placeholders[i]!);
    at = s.end;
  });
  pieces.push(text.slice(at, stop), tail);
  return pieces.join("");
}

/**
 * The rules' redaction (in windows), then sensitive-mode masking (see
 * maskSensitiveValues), both before `deadline` (a performance.now() time):
 * the rules get most of the time, what they leave unscanned is withheld.
 */
export function maskSensitiveText(text: string, vault: Vault, source: string, cfg: ScanConfig, deadline: number): string | undefined {
  if (isBinaryText(text)) return undefined;
  const now = performance.now();
  const r = redactTextWindowed(text, vault, source, { allowlist: cfg.allowlist }, now + Math.max(0, deadline - now) * 0.6);
  const masked = maskSensitiveValues(r.text, vault, source, deadline) ?? "";
  if (!r.withheld || masked.endsWith(SENSITIVE_LATE_NOTICE)) return masked;
  return `${masked}${masked && !masked.endsWith("\n") ? "\n" : ""}${SENSITIVE_LATE_NOTICE}`;
}
