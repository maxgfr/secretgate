import { isAllowedValue, type UserAllowlist } from "./engine/allowlist.js";
import { shannonEntropy } from "./engine/entropy.js";
import { type Finding, type ScanConfig, scan, ScanBudgetError } from "./engine/scanner.js";
import { PLACEHOLDER_LENGTHS, PLACEHOLDER_PREFIX, PLACEHOLDER_RE } from "./vault/placeholder.js";
import { SENSITIVE_RULE, type SecretRecord, type Vault } from "./vault/vault.js";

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
export const MAX_ROUNDS = 3;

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
  const word = (pos: number) => isWordChar(text[pos]);
  // With few prefixes, the search goes from one place that has one to the next.
  const places = prefixes.size <= 8 ? Array.from(prefixes.keys(), (prefix) => ({ prefix, at: -1 })) : undefined;
  const nextPlace = (from: number): number => {
    if (!places) return from;
    let nearest = text.length;
    for (const p of places) {
      if (p.at < from) {
        const found = text.indexOf(p.prefix, from);
        p.at = found < 0 ? text.length : found;
      }
      nearest = Math.min(nearest, p.at);
    }
    return nearest;
  };
  const added: Finding[] = [];
  let at = 0;
  let line = 0;
  let newline = text.indexOf("\n");
  for (const span of [...excluded, { start: text.length, end: text.length }]) {
    for (at = nextPlace(at); at + 6 <= span.start; at = nextPlace(at + 1)) {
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

/** A placeholder's value in a restored text. */
export interface RestoredSpan {
  start: number;
  end: number;
  placeholder: string;
}

/** A part of a text: where it starts, where it ends. */
export type TextRange = readonly [start: number, end: number];

/**
 * `used`: collects every placeholder that was replaced. `place`: what a value
 * becomes where it goes (`text` is the text it goes into, `at` its offset).
 * `kept`: whole lines, in order, whose placeholders stay. `spans`: given, what
 * was replaced and where the values are in the text returned, in order.
 */
export function restorePlaceholders(
  text: string,
  vault: Vault,
  used?: Set<string>,
  place: (text: string, at: number, value: string) => string = (_text, _at, value) => value,
  kept: readonly TextRange[] = [],
  spans?: RestoredSpan[],
): RestoreResult {
  if (!text.includes(PLACEHOLDER_PREFIX)) return { text, restored: 0 };
  if (kept.length > 0) {
    let restored = 0;
    let done = 0;
    let length = 0;
    const parts: string[] = [];
    const add = (part: string): void => {
      parts.push(part);
      length += part.length;
    };
    const restore = (to: number): void => {
      const found: RestoredSpan[] | undefined = spans && [];
      const part = restorePlaceholders(text.slice(done, to), vault, used, place, [], found);
      restored += part.restored;
      for (const s of found ?? []) spans!.push({ ...s, start: s.start + length, end: s.end + length });
      add(part.text);
    };
    for (const [start, end] of kept) {
      restore(start);
      add(text.slice(start, end));
      done = end;
    }
    restore(text.length);
    return { text: parts.join(""), restored };
  }
  const lookup = vault.lookup();
  let restored = 0;
  let out = text;
  for (let depth = 0; depth < MAX_NESTING; depth++) {
    const before = restored;
    const from = out;
    const edits: Edit[] = [];
    out = out.replace(PLACEHOLDER_RE, (match, at: number) => {
      const hex = match.slice(PLACEHOLDER_PREFIX.length);
      for (const len of PLACEHOLDER_LENGTHS) {
        if (hex.length < len) continue;
        const placeholder = PLACEHOLDER_PREFIX + hex.slice(0, len);
        const secret = lookup(placeholder);
        if (secret === undefined) continue;
        restored++;
        used?.add(placeholder);
        const value = place(from, at, secret);
        if (spans) edits.push({ start: at, end: at + placeholder.length, placeholder, size: value.length });
        return value + hex.slice(len);
      }
      return match;
    });
    if (spans) follow(spans, edits);
    if (restored === before || !out.includes(PLACEHOLDER_PREFIX)) break;
  }
  return { text: out, restored };
}

interface Edit extends RestoredSpan {
  /** the length of what took its place */
  size: number;
}

// Where these spans are once a text's edits (in order, as the spans are) are
// made, and the edits' own: one inside a span is a part of its value.
function follow(spans: RestoredSpan[], edits: readonly Edit[]): void {
  let shift = 0;
  let n = 0;
  const out: RestoredSpan[] = [];
  const pass = (to: number): void => {
    for (; n < edits.length && edits[n]!.start < to; n++) {
      const { start, end, placeholder, size } = edits[n]!;
      out.push({ start: start + shift, end: start + shift + size, placeholder });
      shift += size - (end - start);
    }
  };
  for (const s of spans) {
    pass(s.start);
    const start = s.start + shift;
    for (; n < edits.length && edits[n]!.start < s.end; n++) shift += edits[n]!.size - (edits[n]!.end - edits[n]!.start);
    out.push({ ...s, start, end: s.end + shift });
  }
  pass(Number.POSITIVE_INFINITY);
  spans.length = 0;
  for (const s of out) spans.push(s);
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

// `at`, or the start of the placeholder it cuts in two: half of one is not
// known for a placeholder, and after a `"password":"` it would be flagged, and
// redacted, again and again.
function besidePlaceholder(text: string, at: number): number {
  const reach = PLACEHOLDER_PREFIX.length + PLACEHOLDER_LENGTHS[0];
  const from = Math.max(0, at - reach);
  for (const m of text.slice(from, at + reach).matchAll(PLACEHOLDER_RE)) {
    const start = from + m.index;
    if (start < at && at < start + m[0].length) return start;
  }
  return at;
}

/** The last line break before `at`, at most `within` characters back; -1 when there is none. */
function lineBreakBefore(text: string, at: number, within: number): number {
  const from = Math.max(0, at - within);
  const nl = text.slice(from, at).lastIndexOf("\n");
  return nl === -1 ? -1 : from + nl;
}

// A window ends on a line break near its nominal end when there is one (an
// encoded run then starts at a line start in the next window, where it decodes
// as written), and never between the two halves of a surrogate pair nor inside
// a placeholder.
function windowEnd(text: string, nominal: number): number {
  if (nominal >= text.length) return text.length;
  const nl = lineBreakBefore(text, nominal, WINDOW_OVERLAP / 2);
  let end = nl > 0 ? nl + 1 : nominal;
  const c = text.charCodeAt(end - 1);
  if (c >= 0xd800 && c <= 0xdbff) end--;
  return besidePlaceholder(text, end);
}

// The next window starts WINDOW_OVERLAP before the previous end, moved back to
// a line start when one is close: moving back only widens the overlap.
function windowStart(text: string, previousEnd: number, previousStart: number): number {
  const nominal = Math.max(previousStart + 1, previousEnd - WINDOW_OVERLAP);
  const nl = lineBreakBefore(text, nominal, WINDOW_OVERLAP);
  return nl + 1 > previousStart ? nl + 1 : Math.max(previousStart + 1, besidePlaceholder(text, nominal));
}

/**
 * Where a PEM block opened in text[from, to) and not closed there starts (its
 * line start), or undefined. A key can be longer than WINDOW_OVERLAP (an
 * RSA-8192 key is about 6.4 KiB): the next window starts there, so the block
 * is whole in one of them.
 */
export function openPemStart(text: string, from: number, to: number): number | undefined {
  // Only the window is looked at: searching the text from either side would cost its whole length, for each window.
  const part = text.slice(from, to);
  const begin = part.lastIndexOf("-----BEGIN ");
  if (begin < 0) return undefined;
  const end = part.indexOf("-----END ", begin);
  // Closed once its last line is whole: half of that line ends no block a rule knows.
  if (end !== -1 && (part.includes("-----", end + 9) || part.includes("\n", end))) return undefined;
  return from + part.lastIndexOf("\n", begin) + 1;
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
export function mergeSpans(text: string, findings: readonly Finding[]): Finding[] {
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
// masked line by line, in one linear pass, and when in doubt a value is masked:
//   - every PEM block, whole, and what is around it on its first and last
//     lines read as one line;
//   - in a line it understands, every value: an assignment (`KEY=value`,
//     `export|declare -x KEY=…`, `key: value`, `- key: value`), an .npmrc
//     `//registry/:key=value`, a JSON string or scalar that is not a key, a
//     .netrc `login|password|account <value>`, the password of a .pgpass
//     `host:port:db:user:password` line;
//   - the lines a value runs on: an open quote's continuation lines, a YAML
//     block scalar's body;
//   - a comment's text, unless it is plain words that name no credential
//     (`# the password is …`, `# old password Summer`); a commented-out
//     assignment: its value;
//   - any other line, whole (fail safe): a format it does not understand (a
//     URL, a bare value, a one-line list) is never passed through. Blank
//     lines, structure (`{`, `],`, `[section]`, `key:` opening a block) stay.
// A line may carry what grep, `cat -n`, `nl` or a Read tool put before it
// (`path:`, `path:12:`, `12:`, `     1\t`, `     1→`, `00001| `): it is read
// after that prefix. Restore still works: the placeholders are the vault's.

/** What a value becomes when no placeholder can stand for it (the vault cannot record it, or part of it is out already): masked, not restorable. */
export const UNRESTORABLE_MARKER = "[secretgate:masked]";
/** What replaces the rest of a sensitive output that could not be masked in time (or held too many values). */
export const SENSITIVE_LATE_NOTICE = "[secretgate withheld the rest of this output: it comes from a sensitive file and could not be masked in time]";
/** Values masked in one text at most: past it, the rest is withheld (a sensitive file holds far fewer). */
const MAX_SENSITIVE_VALUES = 20_000;
/** Lines, or characters, between two looks at the deadline. */
const DEADLINE_EVERY = 256;
const DEADLINE_CHARS = 64 * 1024;

interface Span {
  start: number;
  end: number;
  /** all there is on its line: no key, no comment (a file that is just a password) */
  alone?: boolean;
  /** a JSON string with no key: an array's element, or all there is */
  listed?: boolean;
}

// Every pattern below reads a line of any length in linear time: a sensitive
// file's line can be long (a certificate, one that a repository made to be
// slow), and a hook that outlives its host's timeout masks nothing. So none
// has two runs of the same characters side by side, and the spaces that end a
// line are cut off before it is read (see withoutEnd), not by the patterns.

// An assignment, without the spaces that end it: its key (group 1) and its value (group 2).
const ASSIGNMENT =
  /^[ \t]*(?:-[ \t]+)?(?:(?:export|readonly|local|set|declare[ \t]+-[A-Za-z]+|typeset[ \t]+-[A-Za-z]+)[ \t]+)?["']?([A-Za-z_][\w.-]*)["']?[ \t]*(?:=|:(?=[ \t]|$))[ \t]*(.*)$/d;
// An .npmrc per-registry setting: `//host[:port]/path/:_authToken=value`.
const NPMRC = /^[ \t]*\/\/[^\s=]*:[\w.-]+[ \t]*=[ \t]*(.*)$/d;
const JSON_STRING = /"(?:[^"\\\n]|\\.)*"/y;
const NETRC = /(?:^|[ \t])(?:login|password|passwd|account)[ \t]+(\S+)/dg;
// A .pgpass line, which never holds a URL (`path:12:https://user:token@host` is no .pgpass).
const PGPASS = /^(?!.*:\/\/)(?:(?:[^:\\\s]|\\.)*:){4}((?:[^\\\n]|\\.)+)$/d;
const TOKEN = /[A-Za-z0-9+=_-]{20,}/g;
// `//` is a comment only before a space or the line end: `//host/…` is an .npmrc key or a URL.
const COMMENT = /^[ \t]*(?:#|\/\/(?=[ \t]|$)|;|<!--)[ \t]*/;
// Structure only, once placeholders are taken out: brackets, separators, a YAML document marker.
const STRUCTURE = /^[\s{}[\](),;:]*$|^[ \t]*(?:---|\.\.\.)[ \t]*$/;
// An INI or TOML section header: `[default]`, `[profile prod]`, `[remote "origin"]`, `[[servers]]`.
const SECTION = /^[ \t]*\[\[?[A-Za-z_][\w .:/@-]*(?:(?:(?<= )|\t[ \t]*)"[^"\n]*")?\]\]?[ \t]*$/;
// A word that could be a value rather than a name: digits with letters of both cases, or long and with digits.
const TOKEN_LIKE = /(?<![\w-])(?:(?=[\w-]*\d)(?=[\w-]*[a-z])(?=[\w-]*[A-Z])[\w-]{6,}|(?=[\w-]*\d)[\w-]{16,})/;
const BLOCK_OPENER = /^[|>](?:[1-9]?[-+]?|[-+][1-9])$/;
// A comment word that is a plain word: lower case, Capitalized or ALL CAPS letters, or a rule of dashes.
const PLAIN_WORD = /^[(["'`]*(?:(?:[a-z]+|[A-Z][a-z]+|[A-Z]+)(?:['’-](?:[a-z]+|[A-Z][a-z]+|[A-Z]+))*|[-=*#~_+]+)[)\]"'`.,:;!?]*$/;
// A comment that names a credential (`# the password is hunter`, `# old
// password Summer`, a commented-out .netrc entry): its text is masked whole.
const CREDENTIAL_WORD =
  /(?:^|[^a-z])(?:pass\w*|pw|pwd|secrets?|tokens?|keys?|auth\w*|cred\w*|cookies?|bearer|salt|login|user(?:name)?s?|pins?|otp|account|machine)(?![a-z])/i;
// What grep, `cat -n`, `nl` or a Read tool put before a line, longest first:
// `path:12:`, `12:` / `     1\t` / `00001| `, `path:`. A path starts with
// `/`, `.` or `~`, or has a `/` and a dot in its last part; a URL scheme is no path.
// No `=` in it: what runs up to a colon through a `KEY=value` is no path.
const PATH = String.raw`(?:(?:[.~]|\/(?!\/))[^:=\n]*|(?:[^:=\n/]*\/)+[^:=\n/.]*\.[^:=\n/]*)`;
// The same, up to the first `-N-` after it: grep's context line (`path-12-`).
const LAZY_PATH = String.raw`(?:(?:[.~]|\/(?!\/))[^:=\n]*?|(?:[^:=\n/]*\/)+?[^:=\n/.]*\.[^:=\n/]*?)`;
// grep's `path:12:` (a match) and `path-12-` (a context line, `-C`).
const GREP_PREFIX = new RegExp(String.raw`^(?:${PATH}:[ \t]*\d+[:\t→-]|${LAZY_PATH}-\d+-)`);
const PREFIXES = [GREP_PREFIX, /^[ \t]*\d+(?:[:\t→|-]|[ \t]+(?=\S))/, new RegExp(String.raw`^${PATH}:(?!\/\/)`)];
// A prefix that stays visible on a line masked whole: a path, and a line number in a form no value takes (`     1\t`, `1→`, `00001| `, after a path).
const VISIBLE_PREFIX = new RegExp(String.raw`^(?:${LAZY_PATH}-\d+-|${PATH}:(?!\/\/)(?:[ \t]*\d+[:\t→-])?|[ \t]*\d+(?:\t|→|\|[ \t]?))?`);
// The PEM block in a line read around it: a placeholder, which nothing masks again.
const PEM_STANDIN = `${PLACEHOLDER_PREFIX}000000000000`;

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

/** Where `s` ends without its last spaces and tabs. */
function endOf(s: string): number {
  let end = s.length;
  while (end > 0 && (s[end - 1] === " " || s[end - 1] === "\t")) end--;
  return end;
}
const withoutEnd = (s: string): string => s.slice(0, endOf(s));

/** Nothing to mask in this piece: empty, or placeholders, markers and separators only. */
export const nothingLeft = (s: string): boolean => !/[^\s"'`,;]/.test(s.replace(PLACEHOLDER_RE, "").replaceAll(UNRESTORABLE_MARKER, ""));

// Where the quote opened at value[0] closes: a backslash escapes in double
// quotes and backticks, a doubled single quote is one (YAML). -1 when it does not.
function closingQuote(value: string): number {
  const q = value[0];
  for (let i = 1; i < value.length; i++) {
    const c = value[i];
    if (c === "\\" && q !== "'") i++;
    else if (c === q) {
      if (q === "'" && value[i + 1] === "'") i++;
      else return i;
    }
  }
  return -1;
}

// The spans of a comment's text (`body`, at `offset` in its line): a
// commented-out assignment's value, nothing for plain words, else all of it.
function commentSpans(body: string, offset: number): Span[] {
  const trimmed = withoutEnd(body);
  const text = trimmed.endsWith("-->") ? withoutEnd(trimmed.slice(0, -3)) : trimmed;
  if (!text) return [];
  const a = ASSIGNMENT.exec(text);
  if (a) return [...keySpans(a, offset), ...(a[2] ? assignmentValue(a[2], offset + a.indices![2]![0]).spans : [])];
  const words = text.split(/[ \t]+/).filter(Boolean);
  if (words.every((w) => PLAIN_WORD.test(w)) && !CREDENTIAL_WORD.test(text)) return [];
  return [{ start: offset, end: offset + text.length }];
}

// A key that looks like a value (a base64 secret ending in `=` reads as
// `KEY=`): upper and lower case mixed as no name mixes them, long or with
// digits. Masked too.
function keySpans(a: RegExpExecArray, offset = 0): Span[] {
  const key = a[1]!;
  const upper = key.replace(/[^A-Z]/g, "").length;
  const lower = key.replace(/[^a-z]/g, "").length;
  if (upper < key.length / 4 || lower < key.length / 4 || !(key.length >= 12 || (key.length >= 6 && /\d/.test(key)))) return [];
  const [s, e] = a.indices![1]!;
  return [{ start: offset + s, end: offset + e }];
}

// The value an assignment holds, without its quotes or a trailing separator
// (`json`: a quoted key, whose unquoted value may end on a comma); `open`:
// the quote it opens and does not close on its line.
function assignmentValue(value: string, start: number, json = false): { spans: Span[]; open?: string; block?: boolean } {
  const q = value[0];
  if (q === '"' || q === "'" || q === "`") {
    const close = closingQuote(value);
    // A value that goes on past this line: masked here from after its quote.
    if (close === -1) return value.length > 1 ? { spans: [{ start: start + 1, end: start + value.length }], open: q } : { spans: [], open: q };
    const inner = { start: start + 1, end: start + close };
    const rest = value.slice(close + 1);
    if (/^[ \t]*[,;]?$/.test(rest)) return { spans: [inner] };
    // A comment after the closing quote.
    const c = /^[ \t]+(?:#|\/\/|;)[ \t]*/.exec(rest);
    if (c) return { spans: [inner, ...commentSpans(rest.slice(c[0].length), start + close + 1 + c[0].length)] };
    // Anything else after it: the value is all of the rest.
    return { spans: [{ start: start + 1, end: start + value.length }] };
  }
  const v = json && value.endsWith(",") ? value.slice(0, -1) : value;
  if (BLOCK_OPENER.test(v)) return { spans: [], block: true };
  // Not a value: an opening object or list, or nothing. An inline one is masked whole.
  if (!v || /^[[{]$/.test(v)) return { spans: [] };
  return { spans: [{ start, end: start + v.length }] };
}

function followsColon(line: string, at: number): boolean {
  let k = at - 1;
  while (line[k] === " " || line[k] === "\t") k--;
  return line[k] === ":";
}

// JSON strings and scalars of a line that are not keys. `only`: the line is
// JSON and nothing else (strings, scalars after a key, brackets, separators).
function jsonValues(line: string): { spans: Span[]; only: boolean } {
  const spans: Span[] = [];
  let found = false;
  let residual = "";
  let at = 0;
  for (let quote = line.indexOf('"'); quote !== -1; quote = line.indexOf('"', JSON_STRING.lastIndex)) {
    JSON_STRING.lastIndex = quote;
    const m = JSON_STRING.exec(line);
    // One that does not close: every quote after it is escaped, and none of them closes either.
    if (!m) break;
    const end = m.index + m[0].length;
    residual += line.slice(at, m.index);
    at = end;
    found = true;
    const after = /^[ \t]*:[ \t]*/.exec(line.slice(end));
    if (!after) {
      // Right after a key's colon, it is that key's value.
      if (m[0].length > 2) spans.push({ start: m.index + 1, end: end - 1, ...(followsColon(line, m.index) ? {} : { listed: true }) });
      continue;
    }
    // A bare scalar after the key: a number, true, a word.
    const from = end + after[0].length;
    const scalar = /^[^\s"{}[\],]+/.exec(line.slice(from));
    residual += after[0];
    if (scalar) {
      spans.push({ start: from, end: from + scalar[0].length });
      at = from + scalar[0].length;
    } else at = from;
  }
  residual += line.slice(at);
  return { spans, only: found && /^[\s{}[\](),:]*$/.test(residual.replace(PLACEHOLDER_RE, "")) };
}

/** What a line is read with, from the lines before it. */
export interface LineState {
  /** the quote a value opened and has not closed yet */
  quote?: string;
  /** a YAML block scalar's body: lines indented deeper than this */
  blockIndent?: number;
}

const indentOf = (line: string): number => /^[ \t]*/.exec(line)![0].length;

// The values of one line it understands, or undefined when it does not.
function understood(line: string, state: LineState): Span[] | undefined {
  const bare = line.replace(PLACEHOLDER_RE, "");
  if (!line.trim() || STRUCTURE.test(bare)) return [];
  if (SECTION.test(bare) && !TOKEN_LIKE.test(bare)) return [];
  const trimmed = withoutEnd(line);
  const npm = NPMRC.exec(trimmed);
  if (npm) return npm[1] ? assignmentValue(npm[1], npm.indices![1]![0]).spans : [];
  const comment = COMMENT.exec(line);
  if (comment) return commentSpans(line.slice(comment[0].length), comment[0].length);
  const spans: Span[] = [];
  let known = false;
  const a = ASSIGNMENT.exec(trimmed);
  if (a) {
    known = true;
    const v = a[2] ? assignmentValue(a[2], a.indices![2]![0], /^[ \t]*(?:-[ \t]+)?"/.test(line)) : { spans: [] };
    spans.push(...keySpans(a), ...v.spans);
    if (v.open) state.quote = v.open;
    if (v.block) state.blockIndent = indentOf(line);
  }
  for (const m of line.matchAll(NETRC)) {
    known = true;
    const [s, e] = m.indices![1]!;
    spans.push({ start: s, end: e });
  }
  // Not when its first field is a path (grep's `path:12:…`, read after its prefix), nor JSON (`{"a":1,"b":2,…}`).
  if (!a && !/^[ \t]*(?:[.~]|[[{]*")|^[^:\n]*\//.test(line)) {
    const p = PGPASS.exec(line);
    if (p) {
      known = true;
      const [s, e] = p.indices![1]!;
      spans.push({ start: s, end: e });
    }
  }
  if (line.includes('"')) {
    const j = jsonValues(line);
    // JSON strings alone make a line understood only when nothing else is on it.
    if (known || j.only) {
      known = true;
      for (const s of j.spans) spans.push(s);
    }
  }
  if (!known) return undefined;
  // A high-entropy token left where no value was found (a key, a word).
  // Tokens come in order: the values that begin before the end of one, and how far the longest of them goes.
  const values = [...spans].sort((x, y) => x.start - y.start);
  let begun = 0;
  let reach = 0;
  for (const m of line.matchAll(TOKEN)) {
    const t = m[0];
    const start = m.index;
    const end = start + t.length;
    for (; begun < values.length && values[begun]!.start < end; begun++) reach = Math.max(reach, values[begun]!.end);
    if (start < reach || t.includes(PLACEHOLDER_PREFIX)) continue;
    if (/\d/.test(t) && /[A-Za-z]/.test(t) && shannonEntropy(t) >= 3.2) spans.push({ start, end });
  }
  return spans;
}

// The spans to mask in one line (offsets within it).
function lineSpans(line: string, state: LineState): Span[] {
  const body = (from: number): Span[] => {
    const end = endOf(line);
    return end > from && !nothingLeft(line.slice(from, end)) ? [{ start: from, end }] : [];
  };
  // Inside a value that runs on: up to its closing quote, or the whole line;
  // what follows the closing quote is read as a line of its own.
  if (state.quote !== undefined) {
    const q = state.quote;
    let close = -1;
    for (let i = 0; i < line.length; i++) {
      if (line[i] === "\\" && q !== "'") i++;
      else if (line[i] === q) {
        close = i;
        break;
      }
    }
    if (close === -1) return body(indentOf(line));
    state.quote = undefined;
    const from = indentOf(line);
    const spans = close > from && !nothingLeft(line.slice(from, close)) ? [{ start: from, end: close }] : [];
    const rest = line.slice(close + 1);
    if (rest.trim()) for (const s of lineSpans(rest, state)) spans.push({ start: s.start + close + 1, end: s.end + close + 1 });
    return spans;
  }
  if (state.blockIndent !== undefined) {
    if (!line.trim()) return [];
    if (indentOf(line) > state.blockIndent) return body(indentOf(line));
    state.blockIndent = undefined;
  }
  // A grep line (`path:12:`, `path-12-`) is read after its prefix only: read
  // whole, `path:12:KEY=a:b:c` would pass for a .pgpass line.
  const grep = GREP_PREFIX.exec(line);
  if (grep && grep[0].length < line.length) {
    const rest = understood(line.slice(grep[0].length), state);
    return rest
      ? rest.map((s) => ({ ...s, start: s.start + grep[0].length, end: s.end + grep[0].length }))
      : body(grep[0].length).map((s) => ({ ...s, alone: true }));
  }
  const direct = understood(line, state);
  if (direct) return direct;
  for (const prefix of PREFIXES) {
    const m = prefix.exec(line);
    if (!m || m[0].length >= line.length) continue;
    const rest = understood(line.slice(m[0].length), state);
    if (rest) return rest.map((s) => ({ ...s, start: s.start + m[0].length, end: s.end + m[0].length }));
  }
  // Not understood: masked whole, after what grep or cat -n put before it.
  return body(VISIBLE_PREFIX.exec(line)![0].length).map((s) => ({ ...s, alone: true }));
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

// A line's spans in order and disjoint: of two that overlap, the first (the
// longest at one start) stays; a piece with nothing to mask is dropped.
function disjointSpans(line: string, spans: Span[]): Span[] {
  const out: Span[] = [];
  let last = -1;
  for (const s of [...spans].sort((x, y) => x.start - y.start || y.end - x.end)) {
    if (s.end <= s.start || s.start < last) continue;
    if (nothingLeft(line.slice(s.start, s.end))) continue;
    out.push(s);
    last = s.end;
  }
  return out;
}

/**
 * The spans sensitive mode masks in `text`, in order and disjoint, up to
 * `deadline` (a performance.now() time) and MAX_SENSITIVE_VALUES values:
 * `stop` is where it stopped (text.length when it went through). `from`: what
 * the lines before this text left. `open`: where its last line starts, when
 * no line break ends it (text.length when one does), and what it is read with.
 */
export function sensitiveSpans(
  text: string,
  deadline = Number.POSITIVE_INFINITY,
  from: LineState = {},
): { spans: Span[]; stop: number; open: { at: number; state: LineState } } {
  const pem = pemBlocks(text);
  const out: Span[] = [];
  const state: LineState = { ...from };
  let open = { at: 0, state: { ...from } };
  let p = 0;
  let n = 0;
  let looked = 0;
  const lineAt = (from: number, to: number): string => text.slice(from, text[to - 1] === "\r" ? to - 1 : to);
  for (let at = 0; at < text.length; n++) {
    if (n % DEADLINE_EVERY === 0 || at - looked > DEADLINE_CHARS) {
      looked = at;
      if (performance.now() > deadline || out.length > MAX_SENSITIVE_VALUES) return { spans: out, stop: at, open };
    }
    open = { at, state: { ...state } };
    const nl = text.indexOf("\n", at);
    let lineEnd = nl === -1 ? text.length : nl;
    while (p < pem.length && pem[p]!.end <= at) p++;
    if (p < pem.length && pem[p]!.start < lineEnd) {
      // A PEM block is one span. What is around it, from its first line's
      // start to its last line's end, is read as one line with a placeholder
      // in its place (more blocks on that last line are taken in too).
      const pieces: Array<{ from: number; to: number }> = [];
      const blocks: Span[] = [];
      let from = at;
      while (p < pem.length && pem[p]!.start < lineEnd) {
        const block = pem[p++]!;
        pieces.push({ from, to: block.start });
        blocks.push(block);
        from = block.end;
        const after = text.indexOf("\n", block.end);
        lineEnd = after === -1 ? text.length : after;
      }
      const lastLine = lineAt(from, lineEnd);
      pieces.push({ from, to: from + lastLine.length });
      // Offsets in the joined line, back to the text: spans over a placeholder are cut around it.
      const joined: string[] = [];
      const starts: number[] = [];
      let length = 0;
      pieces.forEach((piece, i) => {
        if (i > 0) {
          joined.push(PEM_STANDIN);
          length += PEM_STANDIN.length;
        }
        starts.push(length);
        joined.push(text.slice(piece.from, piece.to));
        length += piece.to - piece.from;
      });
      const line = joined.join("");
      const found: Span[] = [...blocks];
      for (const s of disjointSpans(line, lineSpans(line, state))) {
        pieces.forEach((piece, i) => {
          const s0 = Math.max(s.start, starts[i]!);
          const s1 = Math.min(s.end, starts[i]! + piece.to - piece.from);
          if (s1 <= s0) return;
          const part = line.slice(s0, s1);
          // A JSON string's escaped line break after the block is not a value.
          if (nothingLeft(part) || /^(?:\\[nrt])+$/.test(part)) return;
          found.push({ start: piece.from + s0 - starts[i]!, end: piece.from + s1 - starts[i]! });
        });
      }
      out.push(...found.sort((x, y) => x.start - y.start));
      at = lineEnd < text.length ? lineEnd + 1 : text.length;
      continue;
    }
    const line = lineAt(at, lineEnd);
    for (const s of disjointSpans(line, lineSpans(line, state))) out.push({ ...s, start: at + s.start, end: at + s.end });
    at = nl === -1 ? text.length : nl + 1;
  }
  if (text.endsWith("\n")) open = { at: text.length, state };
  return { spans: out, stop: text.length, open };
}

// What the vault keeps of where a value stood.
const placeOf = (s: Span): Pick<SecretRecord, "alone" | "listed"> => ({ ...(s.alone ? { alone: true } : {}), ...(s.listed ? { listed: true } : {}) });

// The values already masked in a sensitive file's text, by a rule or as known
// ones: the vault notes whose they are, or one a rule found by its key
// (`API_KEY=…`) would only be masked again next to such a key. Both what stands
// behind each placeholder and the file's whole values around it, which a rule
// may have cut otherwise (with its quotes, a URL's password only).
function noteOrigin(text: string, vault: Vault, source: string, deadline: number, from?: LineState): void {
  if (!text.includes(PLACEHOLDER_PREFIX)) return;
  try {
    const lookup = vault.lookup();
    const secrets = new Set<string>();
    let room = text.length + RAW_GROWTH_MAX;
    const raw = text.replace(PLACEHOLDER_RE, (match) => {
      for (const hexLen of PLACEHOLDER_LENGTHS) {
        // Hex digits right after a short placeholder are the text's own.
        const placeholder = match.slice(0, PLACEHOLDER_PREFIX.length + hexLen);
        const secret = lookup(placeholder);
        if (secret === undefined) continue;
        if (!QUOTED.test(secret)) secrets.add(secret);
        room -= secret.length;
        return room > 0 ? secret + match.slice(placeholder.length) : match;
      }
      return match;
    });
    const items: SecretRecord[] = [...secrets].map((secret) => ({ secret, ruleId: SENSITIVE_RULE, source }));
    for (const s of sensitiveSpans(raw, deadline, from).spans) items.push({ secret: raw.slice(s.start, s.end), ruleId: SENSITIVE_RULE, source, ...placeOf(s) });
    vault.noteSensitive(items.filter(({ secret }) => !secret.includes(PLACEHOLDER_PREFIX)));
  } catch {
    // It is masked here all the same.
  }
}
const QUOTED = /^(["'`])[\s\S]*\1$/;
/** How much longer than the text its values may make it: a placeholder repeated over and over may stand for a long one. */
const RAW_GROWTH_MAX = 4 * 1024 * 1024;

/** Where a sensitive output masked piece by piece stands (see maskSensitiveValues). */
export interface SensitiveCursor {
  /** what came of a line that has not ended, before its values were masked */
  line: string;
  /** what that line is read with */
  state: LineState;
  /** what came of that line is not known any more: the rest of it is masked whole */
  lost: boolean;
}
export const sensitiveStart = (): SensitiveCursor => ({ line: "", state: {}, lost: false });
/** An unfinished line is read again from its start each time more of it comes, up to this many characters. */
const OPEN_LINE_MAX = 1024 * 1024;

/**
 * Sensitive-mode masking of text the rules have already redacted: every
 * value left in it goes to the vault. A value that already is a placeholder
 * stays as it is. Past `deadline` (a performance.now() time), the rest is
 * withheld (SENSITIVE_LATE_NOTICE). Undefined for text that is not text (see
 * isBinaryText): the caller withholds it instead. `cursor`: the text goes on
 * where the last one ended, inside a line or a value over several; the end of
 * a value whose start is out becomes UNRESTORABLE_MARKER.
 */
export function maskSensitiveValues(
  text: string,
  vault: Vault,
  source: string,
  deadline = Number.POSITIVE_INFINITY,
  cursor: SensitiveCursor = sensitiveStart(),
): string | undefined {
  if (isBinaryText(text)) {
    Object.assign(cursor, sensitiveStart(), { lost: true });
    return undefined;
  }
  if (cursor.lost) {
    const nl = text.indexOf("\n");
    const rest = nl === -1 ? text : text.slice(0, nl);
    const masked = nothingLeft(rest) ? rest : UNRESTORABLE_MARKER;
    if (nl === -1) return masked;
    cursor.lost = false;
    const next = maskSensitiveValues(text.slice(nl), vault, source, deadline, cursor);
    return next === undefined ? undefined : masked + next;
  }
  // What is out already is read again, and not written again.
  const out = cursor.line.length;
  const whole = cursor.line + text;
  const before = cursor.state;
  const { spans: all, stop: end, open } = sensitiveSpans(whole, deadline, before);
  const stop = Math.max(end, out);
  noteOrigin(whole.slice(0, end), vault, source, deadline, before);
  const late = end < whole.length;
  if (late || whole.length - open.at > OPEN_LINE_MAX) Object.assign(cursor, sensitiveStart(), { lost: !whole.endsWith("\n") });
  else Object.assign(cursor, { line: whole.slice(open.at), state: open.state });
  const tail = late ? `${stop > out && whole[stop - 1] !== "\n" ? "\n" : ""}${SENSITIVE_LATE_NOTICE}` : "";
  const spans = all.filter((s) => s.end > out && !(s.start < out && nothingLeft(whole.slice(out, s.end))));
  if (spans.length === 0) return whole.slice(out, stop) + tail;
  const values = spans.map((s) => whole.slice(s.start, s.end));
  // A value whose end is a marker already is not known whole.
  const known = spans.map((s, i) => s.start >= out || !values[i]!.includes(UNRESTORABLE_MARKER));
  const placeholders = vault.recordSecrets(spans.flatMap((s, i) => (known[i] ? [{ secret: values[i]!, ruleId: SENSITIVE_RULE, source, ...placeOf(s) }] : [])));
  const pieces: string[] = [];
  let at = out;
  let n = 0;
  spans.forEach((s, i) => {
    const placeholder = known[i] ? placeholders[n++]! : UNRESTORABLE_MARKER;
    pieces.push(whole.slice(at, Math.max(at, s.start)), s.start < out ? UNRESTORABLE_MARKER : placeholder);
    at = s.end;
  });
  pieces.push(whole.slice(at, stop), tail);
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

// ── Known values ─────────────────────────────────────────────────────────────
// A value that was masked and is then on disk verbatim can come back through
// any output, where no rule may flag it (`const pw = "Tr0ub4dor-x9Q";`):
// every output is looked through for such values, each replaced by the
// placeholder it already has, before the rules run. Two kinds:
//   - a value whose placeholder was restored into a tool's input (a Write, an
//     Edit), whatever masked it: the file now holds it (`Wintergreen`);
//   - a value of a sensitive file, whether sensitive mode or a rule masked it
//     there (a copy of the file, a `cp`, a program that logs it), when it
//     looks like a secret: a letter and a digit or a symbol (`hunter2prod`,
//     `p@ss!word`), not a dashed name (`gpt-4o-mini`).
// Never ordinary text, which would be masked everywhere: a short value, a
// number, a version (`v20.11.0`, `1.4.0-rc1`), a cloud region (`eu-west-1`),
// a path or a URL, a lowercase word (`postgres`), a line sensitive mode
// masked whole (it may be code).

export interface KnownValue {
  secret: string;
  placeholder: string;
}

/** Distinct values looked for at most, longest first. */
const KNOWN_VALUES_MAX = 4000;
const VERSION = /^v?\d+(?:\.\d+)+(?:-[\w.-]+)?(?:\+[\w.-]+)?$/i;
const REGION = /^(?:us|eu|ap|sa|ca|me|af|il|mx|cn|us-gov|asia|europe|northamerica|southamerica|australia)(?:-[a-z]+)+-?\d{1,2}[a-z]?$/;
// A piece of a name, not of a key: words of letters that change case where a
// word begins (`MyApp`, `HTTPServer`; not `qWeRtYuI`), none too many for the
// length and none without vowels, a number after them or not (`python3`). Or
// four characters at most (`x86`, `S3`).
const PIECE = /^([A-Za-z]{1,24})\d{0,4}$/;
function wordy(piece: string): boolean {
  if (/^(?:[a-z0-9]{0,4}|[A-Z0-9]{1,4}|\d{1,8})$/.test(piece)) return true;
  const letters = PIECE.exec(piece)?.[1];
  if (letters === undefined) return false;
  const words = letters.match(/[A-Z]+(?![a-z])|[A-Z]?[a-z]+/g) ?? [];
  return words.length * 5 <= letters.length + 8 && words.every((w) => w.length <= 15 && !/[bcdfghjklmnpqrstvwxz]{5}/.test(w));
}
// Lowercase words joined by dashes or dots, half of them plain words (`gpt-4o-mini`, `claude-3-5-sonnet`; not a UUID).
// One that ends on a date is a name for a dated model of a known family only
// (MODEL: `claude-opus-4-5-20251101`, `gpt-4o-2024-08-06`), the date left out
// of that count: other words and a date (`tiger-maple-2020-11-01`,
// `rain-storm-20250606`), like words and numbers (`blue-12-34-56`), are a
// password more likely than a name.
const RELEASED = /-20\d\d(-?)(?:0[1-9]|1[0-2])\1(?:0[1-9]|[12]\d|3[01])$/;
// A family that dates its models, then its variants and versions, nothing else.
const MODEL =
  /^(?:claude|(?:chat)?gpt|o[1-9]|qwen\d?|deepseek|gemini|mistral|grok)(?:-(?:opus|sonnet|haiku|fable|instant|mini|nano|turbo|pro|plus|max|flash|lite|large|medium|small|preview|latest|chat|instruct|thinking|deep|research|search|api|codex|coder|audio|realtime|transcribe|diarize|tts|vision|image|vl|omni|[rv]?\d{1,3}(?:\.\d{1,2})?[a-z]?))*$/;
const nameLike = (name: string): boolean => {
  if (!/^[a-z0-9]+(?:[-.][a-z0-9]+)+$/.test(name)) return false;
  const parts = name.split(/[-.]/);
  return parts.every(wordy) && parts.filter((p) => /^[a-z]+$/.test(p)).length * 2 >= parts.length;
};
function dashedName(v: string): boolean {
  const undated = v.length <= 64 ? v.replace(RELEASED, "") : v;
  return nameLike(undated) && (undated === v || MODEL.test(undated));
}
// A file of a project (`src/v2/main.ts`), as a stack trace names it.
const SOURCE_FILE =
  /^(?:[\w@.-]{1,64}\/){1,16}[\w.-]{1,64}\.(?:[cm]?[jt]sx?|vue|svelte|py|rb|go|rs|java|kt|swift|php|cs|[ch](?:pp)?|sh|sql|html|s?css|md|json|ya?ml|toml|xml|lock|log|txt)$/;
const sourceFile = (v: string): boolean => {
  if (!SOURCE_FILE.test(v)) return false;
  const pieces = v.split(/[/_.@-]/).filter((p) => p !== "");
  return pieces.every(wordy) && pieces.filter((p) => /^[A-Za-z]{2,}$/.test(p)).length * 2 >= pieces.length;
};
const ordinary = (v: string): boolean =>
  v.length < 6 ||
  v.length > 512 ||
  /\s/.test(v) ||
  !/[A-Za-z]/.test(v) ||
  VERSION.test(v) ||
  REGION.test(v) ||
  sourceFile(v) ||
  /^(?:[.~]?\/|[a-z][\w+.-]*:\/\/[^@]*$)/i.test(v) ||
  v.includes(PLACEHOLDER_PREFIX);
// Letters only: not an all-lowercase word.
const restoredWorthy = (v: string): boolean => !ordinary(v) && (/[^A-Za-z]/.test(v) || /[A-Z]/.test(v));
const sensitiveWorthy = (v: string): boolean => !ordinary(v) && (/\d/.test(v) || /[^A-Za-z0-9._:/\\-]/.test(v)) && !dashedName(v);
// What a sensitive file holds beside its secrets: a word or a name
// (`production`, `sessionId`, `tool_result`, `text/plain`), a date, a path.
// Each is cut at its separators and every piece must be wordy: a key
// can start with a `/` too (one base64 value in 64), or stand in a URL.
const DATE = /^\d{4}-\d{2}-\d{2}(?:[T ][\d:.]+Z?)?$/;
const PATH_START = /^(?:~|\.{1,2})?\//;
const URL_HOST = /^[a-z][a-z0-9+.-]{0,31}:\/\/(?=[^/])/i;
const PLAIN_MAX = 1024;
function plain(v: string): boolean {
  if (v.length > PLAIN_MAX) return false;
  if (VERSION.test(v) || REGION.test(v) || DATE.test(v) || dashedName(v)) return true;
  const place = PATH_START.exec(v)?.[0] ?? URL_HOST.exec(v)?.[0];
  // `é` counts as the letter it is.
  const text = v.normalize("NFD").replace(/\p{M}/gu, "");
  const pieces = text.slice(place?.length ?? 0).split(place === undefined ? /[_./-]/ : /[/_.:@ -]/);
  if (URL_HOST.test(v) && v.includes("@")) return false;
  return pieces.every(wordy) && (place !== undefined || pieces.every((p) => /^[A-Za-z]+$/.test(p)));
}

/**
 * Whether the history scrubber may mask this vault entry wherever its bytes
 * turn up. Not a value only sensitive mode recorded that is ordinary text:
 * that mode masks every value of a file, and `assistant`, `sessionId`, the
 * project's path or a model name are also what a transcript is made of.
 */
export function searchedEverywhere(e: { secret: string; ruleId: string; restored: boolean }): boolean {
  if (e.ruleId !== SENSITIVE_RULE || !plain(e.secret)) return true;
  // A capitalised word written back to a file was a password more likely than a word.
  return e.restored && /^[A-Z][a-z]+$/.test(e.secret);
}

/**
 * Where the scrubber masks ordinary text (see searchedEverywhere) that stood
 * alone on a line of a sensitive file, without a key: a file that is just a
 * password is that line. "text": as a word of any text
 * (`correct-horse-battery`, `dragonfly`). "line": only alone on a line again,
 * for what a transcript is made of too: a path, an address, a date, a
 * version, the name of an environment or a role.
 */
export function aloneScope(secret: string): "text" | "line" {
  const words = /^[A-Za-z]+(?:[-_.][A-Za-z]+)*$/.test(secret);
  return words && !LOADED_PLAIN.has(secret.toLowerCase()) && !/^(?:assistant|username|password)$/i.test(secret) ? "text" : "line";
}
export const isWordChar = (c: string | undefined): boolean => c !== undefined && /[A-Za-z0-9_]/.test(c);

/**
 * The values worth looking for in any output (see above); none when the vault
 * cannot be read. One a rule named is left out once the user allowed it
 * (`secretgate allow`), as that rule leaves it.
 */
export function knownSensitiveValues(vault: Vault, allowlist?: UserAllowlist): KnownValue[] {
  let entries: ReturnType<Vault["entries"]>;
  try {
    entries = vault.entries();
  } catch {
    return [];
  }
  return entries
    .filter(
      (e) =>
        (e.restored && restoredWorthy(e.secret)) ||
        (e.sensitive && sensitiveWorthy(e.secret) && (e.ruleId === SENSITIVE_RULE || !isAllowedValue(e.secret, allowlist))),
    )
    .map(({ secret, placeholder }) => ({ secret, placeholder }))
    .sort((a, b) => b.secret.length - a.secret.length)
    .slice(0, KNOWN_VALUES_MAX);
}

// The values of a file a command loaded into its environment, looked for in
// that command's output only: every one of them, letters-only words
// included, but a word that is no secret anywhere (a boolean, a log level, a
// short number).
const LOADED_PLAIN = new Set([
  "true",
  "false",
  "yes",
  "no",
  "on",
  "off",
  "null",
  "none",
  "nil",
  "test",
  "debug",
  "info",
  "warn",
  "error",
  "local",
  "localhost",
  "development",
  "production",
  "staging",
]);

/** The values behind these placeholders (see LOADED_PLAIN), longest first; none when the vault cannot be read. */
export function loadedValues(vault: Vault, placeholders: readonly string[]): KnownValue[] {
  let lookup: (p: string) => string | undefined;
  try {
    lookup = vault.lookup();
  } catch {
    return [];
  }
  const out: KnownValue[] = [];
  for (const placeholder of new Set(placeholders)) {
    const secret = lookup(placeholder);
    if (typeof secret !== "string" || secret.length < 4 || secret.length > 4096 || LOADED_PLAIN.has(secret.toLowerCase()) || /^\d{1,5}$/.test(secret)) continue;
    out.push({ secret, placeholder });
  }
  return out.sort((a, b) => b.secret.length - a.secret.length);
}

/** Two lists of known values as one, longest first. */
export function mergeKnown(a: readonly KnownValue[], b: readonly KnownValue[]): KnownValue[] {
  if (b.length === 0) return [...a];
  return [...a, ...b].sort((x, y) => y.secret.length - x.secret.length);
}

/**
 * `text` with every verbatim occurrence of a known value (see
 * knownSensitiveValues) replaced by its placeholder: a whole token only (not
 * inside a longer word), linear in the text for each value, up to `deadline`
 * (a performance.now() time). `found`: given, each value masked is added to it.
 */
export function maskKnownValues(text: string, known: readonly KnownValue[], deadline = Number.POSITIVE_INFINITY, found?: KnownValue[]): string {
  if (known.length === 0 || text.length < 6) return text;
  let out = text;
  for (const { secret, placeholder } of known) {
    if (performance.now() > deadline) break;
    let at = out.indexOf(secret);
    if (at === -1) continue;
    // A boundary is needed only where the value itself ends on a word character.
    const head = isWordChar(secret[0]);
    const tail = isWordChar(secret[secret.length - 1]);
    const pieces: string[] = [];
    let from = 0;
    while (at !== -1) {
      const end = at + secret.length;
      if ((head && isWordChar(out[at - 1])) || (tail && isWordChar(out[end]))) {
        at = out.indexOf(secret, at + 1);
        continue;
      }
      pieces.push(out.slice(from, at), placeholder);
      from = end;
      at = out.indexOf(secret, end);
    }
    if (pieces.length > 0) {
      pieces.push(out.slice(from));
      out = pieces.join("");
      found?.push({ secret, placeholder });
    }
  }
  return out;
}
