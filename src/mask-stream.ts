import { closeSync, constants, lstatSync, openSync, readSync, rmdirSync, unlinkSync, writeSync } from "node:fs";
import { basename, join } from "node:path";
import { StringDecoder } from "node:string_decoder";
import { byteDecoder, encodeBytes } from "./bytes.js";
import { loadConfig } from "./config.js";
import { namesCredential } from "./credential-names.js";
import type { UserAllowlist } from "./engine/allowlist.js";
import { type Finding, scan } from "./engine/scanner.js";
import { UNSCANNED_OUTPUT_NOTICE } from "./hooks/scan-budget.js";
import {
  detectWindows,
  expandCopies,
  isWordChar,
  type KnownValue,
  knownSensitiveValues,
  loadedValues,
  MAX_ROUNDS,
  maskSensitiveValues,
  mergeKnown,
  mergeSpans,
  nothingLeft,
  openPemStart,
  RedactionUnsettledError,
  sensitiveStart,
  UNRESTORABLE_MARKER,
  WINDOW_CHARS,
  WINDOW_OVERLAP,
} from "./redact.js";
import { PLACEHOLDER_PREFIX } from "./vault/placeholder.js";
import { SENSITIVE_RULE, type SecretRecord, Vault } from "./vault/vault.js";

// `secretgate mask-stream`: a command's output, masked as it is printed. The
// Bash PreToolUse hook routes a call's stdout and stderr through it, in the
// call's own shell (src/hooks/bash-mask.ts), so what a failed call prints —
// which no PostToolUse can rewrite — is masked before it leaves the shell.
//
// Text is held back until a line ends and the output goes quiet, or until a
// window is full: a secret cut between two writes is whole when it is masked.
// An unfinished line goes out after a longer pause (a prompt waits for an
// answer), but for a last word that may be the start of a secret, held back a
// little longer (all of the line, when it comes from a sensitive file). Past
// that it goes out too, nothing is held forever, and what is left of such a
// value is masked when it comes: every piece is read with the text before it,
// so that a pause hides nothing less than the same output in one go. What
// cannot be taken back is a value printed before the text that says it is one.
// Nothing raw ever goes out on an internal error: the rest is withheld.

/** Characters processed at once; a full window is masked without waiting for the output to go quiet. */
const CHUNK = WINDOW_CHARS;
/** Raw text kept back from a full window, so a secret cut at its edge is whole in the next round. */
const LOOKBACK = WINDOW_OVERLAP;
/** Text before a value a rule may need with it (its keyword): never cut from the value. */
const KEYWORD_CONTEXT = 256;
/** Quiet time after which complete lines are masked and written. */
const IDLE_MS = 100;
/** Quiet time after which an unfinished line (a prompt, a progress bar) is written too. */
export const LINE_IDLE_MS = 1000;
/** How long, once that time is up, a last word that may be the start of a secret is still held back. */
export const HOLD_MS = 10_000;
/** Time budget for one round of masking. */
const ROUND_DEADLINE_MS = 2000;
/** Distinct values remembered, so a copy of one found earlier is masked without its context: inside a longer word too, and as a word. */
const KNOWN_MAX = 512;
const LEARNED_MAX = 10_000;

export const MASK_FAILED_NOTICE = "\n[secretgate withheld the rest of this output: it could not be masked]\n";
export const WITHHELD_STREAM_NOTICE = "[secretgate withheld this output from the model]\n";
const UNMASKABLE_NOTICE = "[secretgate withheld this part of the output: it comes from a sensitive file and is not text that can be masked]\n";
export { UNRESTORABLE_MARKER };

// Where the last word of an unfinished line starts, when it may be the first
// part of a secret: a vendor's prefix, a value after a name that says so,
// letters and digits together, or the start of a value masked before. A
// prompt's end (`Password: `, `[y/N] `, `$ `) and a progress bar's (`45%`,
// `12.3MB/s`) are none of these: they go out.
const VENDOR_START =
  /^(?:gh[pousr]_|github_pat_|gl[a-z]{2,10}-|[spr]k[-_]|xox[a-z]|xapp-|A(?:KIA|SIA|Iza)|ya29\.|eyJ|npm_|pypi-|do[opr]_v1_|hf_|SG\.|shp[a-z]{2}_|[a-z][a-z0-9+.-]*:\/\/[^/\s]*:)/;
const NAMED_VALUE = /(?:pass(?:word|wd|phrase|code)?|secret|token|key|credentials?|auth|bearer)["']?\s*(?:[:=]|\bbearer\b|(?<=bearer)\s)\s*["']?(\S+)$/i;
// The same, with an open quote: a value may hold spaces.
const QUOTED_VALUE = /(?:pass(?:word|wd|phrase|code)?|secret|token|key|credentials?|auth)["']?\s*[:=]\s*(?:"((?:[^"\\]|\\.)+)|'([^']+))$/i;
// Any name, for the ones that say it another way (`MYSQL_PWD=`).
const ASSIGNED = /([A-Za-z_]\w{0,63})["']?\s*[:=]\s*["']?(\S+)$/;
const MEASURE = /^[~(+-]?\d[\d.,:]*(?:[A-Za-z%]{1,5}(?:\/[A-Za-z]{1,3})?)?$/;

function openValue(line: string, known: Iterable<string>): number | undefined {
  const named = NAMED_VALUE.exec(line);
  if (named) return line.length - named[1]!.length;
  const quoted = QUOTED_VALUE.exec(line);
  if (quoted) return line.length - (quoted[1] ?? quoted[2])!.length;
  const assigned = ASSIGNED.exec(line);
  if (assigned && namesCredential(assigned[1]!)) return line.length - assigned[2]!.length;
  const word = /[^\s"'`,;(){}<>[\]|]+$/.exec(line)?.[0];
  if (word === undefined) return undefined;
  const at = line.length - word.length;
  if (VENDOR_START.test(word)) return at;
  const value = word.slice(word.lastIndexOf("=", word.length - 2) + 1);
  if (value.length >= 8 && /[A-Za-z]/.test(value) && /\d/.test(value) && /^[\w+/=.~%@!#$^&*:?-]+$/.test(value) && !MEASURE.test(value)) return at;
  if (word.length >= 4) for (const secret of known) if (secret.startsWith(word) || (value.length >= 4 && secret.startsWith(value))) return at;
  return undefined;
}

// What would end the value an unfinished line stops in, when a rule may need
// it to tell the value: its closing quote, the host after a URL's password (a
// port is none).
const OPEN_QUOTE = /[:=]\s*(["'])(?:(?!\1)[^\\]|\\.)+$/;
const OPEN_USERINFO = /[a-z][a-z0-9+.-]*:\/\/[^/\s:@]*:(?!\d{1,5}$)[^/\s@]+(@?)$/;
function ending(line: string): string {
  const quote = OPEN_QUOTE.exec(line)?.[1];
  if (quote) return quote;
  const at = OPEN_USERINFO.exec(line)?.[1];
  return at === undefined ? "" : at ? "db.internal/" : "@db.internal/";
}

export type MaskMode = "rules" | "sensitive" | "withhold";

export interface StreamMaskerOptions {
  vault: Vault;
  /** values sensitive mode recorded before, masked wherever they show up (see knownSensitiveValues) */
  known?: readonly KnownValue[];
  allowlist?: UserAllowlist;
  source: string;
  mode?: MaskMode;
  write: (text: string) => void;
}

// A vault that cannot be written (Codex's or Claude Code's sandbox) still
// masks: the value becomes a fixed marker. It cannot be restored, but it is
// not sent.
export class MarkerFallbackVault extends Vault {
  /** Whether a value had to become the marker. */
  marked = false;
  override recordSecrets(items: Parameters<Vault["recordSecrets"]>[0]): string[] {
    try {
      return super.recordSecrets(items);
    } catch {
      this.marked = true;
      return items.map(() => UNRESTORABLE_MARKER);
    }
  }
}

// The vault as the masking of one output sees it. Every call to a vault locks
// it and opens it again, and what is out already is read again with each piece
// that comes: what this output recorded once is not sent there again.
class RecordedOnce extends Vault {
  private readonly vault: Vault;
  private readonly placeholders = new Map<string, string>();
  private readonly values = new Map<string, string>();
  /** What the vault was told of a value besides its first rule (see marksOf). */
  private readonly marks = new Map<string, number>();

  constructor(vault: Vault) {
    super();
    this.vault = vault;
  }

  override recordSecrets(items: SecretRecord[]): string[] {
    if (this.placeholders.size + items.length > LEARNED_MAX) this.forget();
    const news = items.filter((item) => !this.placeholders.has(item.secret) || this.isNews(item));
    const given = new Map<string, string>();
    if (news.length > 0) {
      for (const [i, placeholder] of this.vault.recordSecrets(news).entries()) {
        const item = news[i]!;
        given.set(item.secret, placeholder);
        // Not in the vault: the next copy may be.
        if (placeholder === UNRESTORABLE_MARKER) continue;
        this.placeholders.set(item.secret, placeholder);
        this.values.set(placeholder, item.secret);
        this.mark(item);
      }
    }
    return items.map(({ secret }) => given.get(secret) ?? this.placeholders.get(secret)!);
  }

  override noteSensitive(items: SecretRecord[]): void {
    if (this.marks.size + items.length > LEARNED_MAX) this.forget();
    const news = items.filter((item) => this.isNews(item));
    if (news.length === 0) return;
    this.vault.noteSensitive(news);
    for (const item of news) this.mark(item);
  }

  override lookup(): (placeholder: string) => string | undefined {
    let inVault: ReturnType<Vault["lookup"]> | undefined;
    return (placeholder) => this.values.get(placeholder) ?? (inVault ??= this.vault.lookup())(placeholder);
  }

  private isNews(item: SecretRecord): boolean {
    return (marksOf(item) & ~(this.marks.get(item.secret) ?? 0)) !== 0;
  }

  private mark(item: SecretRecord): void {
    this.marks.set(item.secret, (this.marks.get(item.secret) ?? 0) | marksOf(item));
  }

  private forget(): void {
    this.placeholders.clear();
    this.values.clear();
    this.marks.clear();
  }
}
const marksOf = ({ ruleId, alone, listed }: SecretRecord): number => (ruleId === SENSITIVE_RULE ? 1 : 0) | (alone ? 2 : 0) | (listed ? 4 : 0);

/** What follows an output in which a value had to become the marker: nobody would know otherwise. */
export const MARKER_NOTICE = `[secretgate: its vault could not store some values, so they are masked as ${UNRESTORABLE_MARKER}: such a value cannot be restored, and a file written with it needs the real value put back by hand]`;

interface KnownSpan {
  start: number;
  end: number;
  placeholder: string;
}

export class StreamMasker {
  private pending = "";
  private failed = false;
  private noticed = false;
  /** The end of what is out already, as it was printed but for the values known before: what comes next is read with it. */
  private context = "";
  /** Whether that begins inside a line. */
  private contextCut = false;
  /** The same end as it was printed, whatever was known, and whether that begins inside a line. */
  private printed = "";
  private printedCut = false;
  /** The same end, as the rules left it. */
  private masked = "";
  private readonly cursor = sensitiveStart();
  /** Since when a last word is held back. */
  private heldAt: number | undefined;
  private readonly known = new Map<string, string>();
  private readonly learned = new Map<string, Finding>();
  /** Values told by what came after them, once they were out: each is recorded once. */
  private readonly late = new Set<string>();
  private readonly vault: Vault;
  private readonly opts: StreamMaskerOptions;

  constructor(opts: StreamMaskerOptions) {
    this.opts = opts;
    this.vault = new RecordedOnce(opts.vault);
  }

  /** Raw output in. Writes what is safe to write now. */
  push(text: string): void {
    if (this.failed || text.length === 0) return;
    this.pending += text;
    while (this.pending.length >= CHUNK + LOOKBACK && !this.failed) {
      const cut = this.windowCut();
      this.emit(this.pending.slice(0, cut));
      this.pending = this.pending.slice(cut);
    }
  }

  private markerNoted = false;

  /** Everything held back goes out (the command is over, or the output ended), then the marker's note, once, if a value became one. */
  end(): void {
    this.flush(false, true);
    const { vault, write } = this.opts;
    if (this.failed || this.markerNoted || !(vault instanceof MarkerFallbackVault) || !vault.marked) return;
    this.markerNoted = true;
    write(`\n${MARKER_NOTICE}\n`);
  }

  /**
   * The output went quiet (`lines`: complete lines only), or ended (`final`:
   * everything). A PEM block printed slowly is held back while it is open:
   * half of one is not a secret any rule can tell. So is, for HOLD_MS, a last
   * word that may be the start of a secret (see `holding`).
   */
  flush(lines = false, final = false): void {
    if (this.failed || this.pending.length === 0) return;
    let cut = lines ? this.pending.lastIndexOf("\n") + 1 : this.pending.length;
    // Before a key not closed yet in what would go out (its last line is held back too), opened there or in what is out already.
    const out = this.context.length;
    const beforeKey = (at: number): number => Math.min(at, Math.max(0, (openPemStart(this.context + this.pending, 0, out + at) ?? out + at) - out));
    if (!final) cut = beforeKey(cut);
    if (!lines && !final && cut === this.pending.length) cut = beforeKey(this.holdFrom());
    if (cut > 0) this.heldAt = !lines && !final && cut < this.pending.length ? performance.now() : undefined;
    if (cut === 0) return;
    const text = this.pending.slice(0, cut);
    this.pending = this.pending.slice(cut);
    // Out before its end is known: it is read as if it ended here.
    const line = lines || final ? "" : (this.context + text).slice(-LOOKBACK);
    this.emit(text, ending(line.slice(line.lastIndexOf("\n") + 1)));
  }

  /** Is a last word held back past the pause a prompt goes out after? */
  get holding(): boolean {
    return this.heldAt !== undefined;
  }

  // How much of an unfinished line goes out now.
  private holdFrom(): number {
    const lineAt = this.pending.lastIndexOf("\n") + 1;
    if (lineAt === this.pending.length) return lineAt;
    let cut = lineAt;
    // In a sensitive file's output, what a line holds is told once it has ended.
    if (this.opts.mode !== "sensitive") {
      const text = (this.context + this.pending).slice(-LOOKBACK);
      const line = text.lastIndexOf("\n") + 1;
      // A name can stand on the line before its value.
      const above = text.slice(0, line).trimEnd();
      const from = /[:=]$/.test(above) ? above.lastIndexOf("\n") + 1 : line;
      const open = openValue(text.slice(from), this.values());
      if (open === undefined) return this.pending.length;
      cut = Math.max(0, this.pending.length - text.length + from + open);
    }
    if (this.heldAt !== undefined && performance.now() - this.heldAt >= HOLD_MS) return this.pending.length;
    // Nothing to write before it: the wait goes on from where it began.
    if (cut === 0) this.heldAt ??= performance.now();
    return cut;
  }

  private *values(): Generator<string> {
    for (const { secret } of this.opts.known ?? []) yield secret;
    yield* this.known.keys();
  }

  // Where a full window is cut: LOOKBACK before its end, moved back to a line
  // start when one is close, and never inside a value found around it nor
  // between it and the KEYWORD_CONTEXT before it (a keyword in one window and
  // its value in the next would match no rule in either): the cut moves back
  // to the value's line start when it is that close, else to that much before it.
  private windowCut(): number {
    let cut = this.pending.length - LOOKBACK;
    const nl = this.pending.lastIndexOf("\n", cut - 1);
    if (nl >= cut - LOOKBACK && nl > 0) cut = nl + 1;
    const from = Math.max(0, cut - LOOKBACK);
    try {
      const around = scan(this.pending.slice(from, cut + LOOKBACK), { allowlist: this.opts.allowlist, pragmas: false, deadlineMs: ROUND_DEADLINE_MS });
      for (const f of [...around].sort((a, b) => b.start - a.start)) {
        const start = f.start + from;
        if (cut <= start - KEYWORD_CONTEXT || cut >= f.end + from) continue;
        const lineStart = this.pending.lastIndexOf("\n", start - 1) + 1;
        cut = Math.min(cut, Math.max(lineStart, start - KEYWORD_CONTEXT));
      }
    } catch {
      // Not decided in time: the cut stays where it is; the round masks what it can.
    }
    // A PEM block longer than LOOKBACK, open at the cut, goes whole to the next round.
    const open = openPemStart(this.pending, 0, cut);
    if (open !== undefined && open > 0) cut = open;
    cut = Math.max(1, cut);
    // Each piece is encoded on its own: half of a pair would come out as U+FFFD.
    if (/^[\ud800-\udbff][\udc00-\udfff]$/.test(this.pending.slice(cut - 1, cut + 1))) return cut === 1 ? 2 : cut - 1;
    return cut;
  }

  private emit(raw: string, end = ""): void {
    const { mode = "rules", write } = this.opts;
    if (mode === "withhold") {
      if (!this.noticed) write(WITHHELD_STREAM_NOTICE);
      this.noticed = true;
      return;
    }
    let out: string;
    try {
      out = this.mask(raw, end);
    } catch {
      this.failed = true;
      this.pending = "";
      write(MASK_FAILED_NOTICE);
      return;
    }
    write(out);
  }

  // What to write for `raw`. It is read after the text before it (`context`),
  // as if both had come together: a value whose name, or whose own start, is
  // out already is found. The end of one whose start is out is masked by the
  // fixed marker: no placeholder stands for a part of a value. `end`: what a
  // value cut at the end of `raw` may go on with (see `ending`), not written.
  private mask(raw: string, end: string): string {
    const { vault } = this;
    const { allowlist, source, mode } = this.opts;
    const deadline = performance.now() + ROUND_DEADLINE_MS;
    const at = this.context.length;
    const text = this.context + this.maskKnown(raw, end);
    const first = detectWindows(text + end, { allowlist }, deadline);
    const withheld = first.safeEnd < text.length;
    const scanned = text.slice(0, Math.max(at, first.safeEnd));
    const found = first.findings.filter((f) => f.end <= text.length);
    let out = this.replace(scanned, at, found);
    // Read again as the next reader will: nothing is left in it (see redactTextWindowed).
    const changed = out !== scanned.slice(at);
    for (let round = 1; changed && performance.now() < deadline; round++) {
      const left = this.masked + out;
      const next = this.replace(left, this.masked.length, detectWindows(left, { allowlist }, deadline).findings, true);
      if (next === out) break;
      if (round === MAX_ROUNDS) throw new RedactionUnsettledError();
      out = next;
    }
    [this.context, this.contextCut] = lookback(text);
    [this.printed, this.printedCut] = lookback(this.printed + raw);
    [this.masked] = lookback(this.masked + out);
    if (withheld) out += `\n${UNSCANNED_OUTPUT_NOTICE}\n`;
    if (mode !== "sensitive") return out;
    return maskSensitiveValues(out, vault, source, performance.now() + ROUND_DEADLINE_MS, this.cursor) ?? UNMASKABLE_NOTICE;
  }

  // The values known before, in text about to go out: what sensitive mode
  // masked earlier, and what was found earlier in this output.
  private maskKnown(raw: string, end: string): string {
    let from = this.restOfKnown(raw);
    let spans = this.knownSpans(raw, from);
    if ((from > 0 || spans.length > 0 || this.printed !== this.context) && this.learnLonger(raw, end)) {
      from = this.restOfKnown(raw);
      spans = this.knownSpans(raw, from);
    }
    const pieces: string[] = from > 0 ? [UNRESTORABLE_MARKER] : [];
    let done = from;
    for (const s of spans) {
      if (s.end <= done) continue;
      // One that begins inside another and goes on after it: the rest of it.
      pieces.push(raw.slice(done, Math.max(done, s.start)), s.start < done ? UNRESTORABLE_MARKER : s.placeholder);
      done = s.end;
    }
    pieces.push(raw.slice(done));
    return pieces.join("");
  }

  // Where the end of a known value whose start is out stops in `raw`.
  private restOfKnown(raw: string): number {
    const at = this.printed.length;
    let cut = 0;
    for (const secret of this.values()) {
      const from = Math.max(0, at - secret.length + 1);
      const around = this.printed.slice(from) + raw.slice(0, secret.length - 1);
      for (let i = around.indexOf(secret); i !== -1 && from + i < at; i = around.indexOf(secret, i + 1)) cut = Math.max(cut, from + i + secret.length - at);
    }
    return cut;
  }

  // Where known values stand in `raw` after `from`, in order, the longest
  // first where several begin (one may be the start of another): what sensitive
  // mode masked earlier as a word, what was found in this output anywhere.
  private knownSpans(raw: string, from: number): KnownSpan[] {
    const spans: KnownSpan[] = [];
    const before = (at: number): string | undefined => (at > from ? raw[at - 1] : from > 0 ? undefined : this.printed.at(-1));
    const look = (secret: string, placeholder: string, word: boolean): void => {
      const head = word && isWordChar(secret[0]);
      const tail = word && isWordChar(secret.at(-1));
      for (let at = raw.indexOf(secret, from); at !== -1; ) {
        const end = at + secret.length;
        const apart = !(head && isWordChar(before(at))) && !(tail && isWordChar(raw[end]));
        if (apart) spans.push({ start: at, end, placeholder });
        at = raw.indexOf(secret, apart ? end : at + 1);
      }
    };
    const deadline = performance.now() + ROUND_DEADLINE_MS / 4;
    for (const { secret, placeholder } of this.opts.known ?? []) {
      if (performance.now() > deadline) break;
      look(secret, placeholder, true);
    }
    for (const [secret, placeholder] of this.known) look(secret, placeholder, false);
    return spans.sort((a, b) => a.start - b.start || b.end - a.end);
  }

  // A value that goes on past a known one (its start went out before the rest
  // came; another password begins with it) is only told while that one is not
  // replaced. Learned first, it is what its copies are. Was there one?
  private learnLonger(raw: string, end: string): boolean {
    const at = this.printed.length;
    const text = this.printed + raw;
    const { findings } = detectWindows(text + end, { allowlist: this.opts.allowlist }, performance.now() + ROUND_DEADLINE_MS / 2);
    const seen = [...this.values()].filter((secret) => text.includes(secret));
    let learned = false;
    for (const f of mergeSpans(
      text,
      findings.filter((f) => f.end <= text.length),
    )) {
      if (f.end <= at || this.isPartial(f, this.printedCut) || this.known.has(f.secret)) continue;
      if (!seen.some((secret) => secret.length < f.secret.length && f.secret.includes(secret))) continue;
      // It takes the place of what was known of it when no more can be.
      if (this.known.size >= KNOWN_MAX) for (const secret of this.known.keys()) if (f.secret.includes(secret)) this.known.delete(secret);
      this.learn(f, this.record(f));
      learned = true;
    }
    return learned;
  }

  // Not a value whole: cut by the start of what is kept, or masked in part.
  private isPartial(f: Finding, cut = this.contextCut): boolean {
    return (f.start === 0 && cut) || f.secret.includes(UNRESTORABLE_MARKER) || f.secret.includes(PLACEHOLDER_PREFIX);
  }

  private record(f: Finding): string {
    const { source, mode } = this.opts;
    const records = [{ secret: f.secret, ruleId: f.ruleId, source }];
    if (mode === "sensitive") records.push({ secret: f.secret, ruleId: SENSITIVE_RULE, source });
    return this.vault.recordSecrets(records)[0]!;
  }

  // text[at…] with these findings, and the copies of every value found so far,
  // replaced. `again`: what is before `at` is masked already.
  private replace(text: string, at: number, findings: readonly Finding[], again = false): string {
    const { vault } = this;
    const { source } = this.opts;
    const merged = mergeSpans(text, findings);
    const kept: Finding[] = [];
    for (const f of expandCopies(text, merged, [...merged, ...this.learned.values()])) {
      if (f.end > at && (f.start >= at || !nothingLeft(text.slice(at, f.end)))) kept.push(f);
      // Out already, whole or in part, and told by what came after: its copies to come are masked.
      if (f.start >= at || again || this.isPartial(f) || this.learned.has(f.secret) || this.late.has(f.secret)) continue;
      if (this.late.size >= LEARNED_MAX) this.late.clear();
      this.late.add(f.secret);
      this.learn(f, this.record(f));
    }
    const whole = kept.filter((f) => f.start >= at);
    const placeholders = whole.length > 0 ? vault.recordSecrets(whole.map((f) => ({ secret: f.secret, ruleId: f.ruleId, source }))) : [];
    for (const [i, f] of whole.entries()) this.learn(f, placeholders[i]!);
    const pieces: string[] = [];
    let done = at;
    let n = 0;
    for (const f of kept) {
      pieces.push(text.slice(done, Math.max(done, f.start)), f.start < at ? UNRESTORABLE_MARKER : placeholders[n++]!);
      done = f.end;
    }
    pieces.push(text.slice(done));
    return pieces.join("");
  }

  private learn(f: Finding, placeholder: string): void {
    const { secret } = f;
    if (secret.length < 6 || secret.includes(PLACEHOLDER_PREFIX) || secret.includes(UNRESTORABLE_MARKER)) return;
    if (this.learned.size < LEARNED_MAX) this.learned.set(secret, f);
    if (secret.length >= 8 && this.known.size < KNOWN_MAX) this.known.set(secret, placeholder);
  }
}

// The end of a text, LOOKBACK characters at most, from a line's start when one is close; and whether it begins inside a line.
function lookback(text: string): [string, boolean] {
  if (text.length <= LOOKBACK) return [text, false];
  const end = text.slice(-LOOKBACK);
  const nl = end.indexOf("\n");
  return nl !== -1 && nl < LOOKBACK / 2 ? [end.slice(nl + 1), false] : [end, true];
}

// ── The command ──────────────────────────────────────────────────────────────

const sleepMs = (ms: number): void => {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
};

// Synchronous, whole writes: the shell is told the output is out only once it
// is. A non-blocking descriptor that is full is waited on; one whose reader is
// gone (EPIPE) drops the rest instead of crashing. Any other failure (a disk
// full) drops it too, and `onError` hears of it: output is missing.
function fdWriter(fd: number, onError: (code: string) => void): (text: string) => void {
  let broken = false;
  return (text) => {
    if (broken || text.length === 0) return;
    const encoded = encodeBytes(text);
    const buf = typeof encoded === "string" ? Buffer.from(encoded, "utf8") : encoded;
    let at = 0;
    while (at < buf.length) {
      try {
        at += writeSync(fd, buf, at, buf.length - at);
      } catch (err) {
        const { code = "unknown error" } = err as NodeJS.ErrnoException;
        if (code === "EAGAIN") {
          sleepMs(2);
          continue;
        }
        broken = true;
        if (code !== "EPIPE") onError(code);
        return;
      }
    }
  };
}

interface Decoder {
  write: (chunk: Buffer) => string;
  end: () => string;
}
// A byte that is not UTF-8 comes out as it went in. Sensitive mode reads it as
// U+FFFD instead: a part that is mostly such bytes is withheld (isBinaryText).
const decoderFor = (mode: MaskMode): Decoder => (mode === "sensitive" ? new StringDecoder("utf8") : byteDecoder());

interface Pump {
  masker: StreamMasker;
  ended: boolean;
  data: (chunk: string) => void;
  end: () => void;
}

// Feed output through a masker, flushing on quiet: complete lines after
// IDLE_MS, the rest after LINE_IDLE_MS, what is held back then HOLD_MS later.
function feeder(masker: StreamMasker, onEnd: () => void): Pump {
  let idle: NodeJS.Timeout | undefined;
  let lineIdle: NodeJS.Timeout | undefined;
  const state: Pump = {
    masker,
    ended: false,
    data: (chunk) => {
      if (state.ended) return;
      masker.push(chunk);
      clearTimeout(idle);
      clearTimeout(lineIdle);
      idle = setTimeout(() => masker.flush(true), IDLE_MS);
      lineIdle = setTimeout(() => {
        masker.flush();
        if (masker.holding) lineIdle = setTimeout(() => masker.flush(), HOLD_MS + 50);
      }, LINE_IDLE_MS);
    },
    end: () => {
      if (state.ended) return;
      state.ended = true;
      clearTimeout(idle);
      clearTimeout(lineIdle);
      masker.end();
      onEnd();
    },
  };
  return state;
}

function pump(stream: NodeJS.ReadableStream, masker: StreamMasker, decoder: Decoder, onEnd: () => void): void {
  const state = feeder(masker, onEnd);
  const end = (): void => {
    if (!state.ended) state.data(decoder.end());
    state.end();
  };
  stream.on("data", (chunk: Buffer) => state.data(decoder.write(chunk)));
  stream.on("end", end);
  stream.on("close", end);
  stream.on("error", end);
}

function maskerFor(mode: MaskMode, fd: number, source: string, values: readonly string[], onError: (code: string) => void): StreamMasker {
  let allowlist: UserAllowlist | undefined;
  try {
    allowlist = loadConfig(process.cwd()).allowlist;
  } catch {
    // The user's allowlist only suppresses findings: without it, more is masked.
  }
  const vault = new MarkerFallbackVault();
  return new StreamMasker({
    vault,
    known: mergeKnown(knownSensitiveValues(vault, allowlist), loadedValues(vault, values)),
    allowlist,
    source,
    mode,
    write: fdWriter(fd, onError),
  });
}

function parseArgs(args: string[]): { mode: MaskMode; wrap?: string; values: string[] } | undefined {
  let mode: MaskMode = "rules";
  let wrap: string | undefined;
  const values: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--sensitive") mode = "sensitive";
    else if (a === "--withhold") mode = "withhold";
    else if (a === "--wrap" && args[i + 1]) wrap = args[++i];
    else if (a === "--values" && args[i + 1] !== undefined) values.push(...args[++i]!.split(",").filter(Boolean));
    else return undefined;
  }
  return { mode, wrap, values };
}

/**
 * `secretgate mask-stream [--sensitive | --withhold]`: stdin to stdout, masked.
 * `--wrap DIR`: the Bash wrapper's side (src/hooks/bash-mask.ts). DIR holds
 * the FIFOs `o` and `e` (the call's stdout and stderr, written to this
 * process's fds 1 and 2), `c` (the shell says `done` when the command is
 * over) and `a` (this process answers `ready <pid>`, then `done` once all the
 * command printed is out).
 */
export async function cmdMaskStream(args: string[], io: { stderr: (s: string) => void }): Promise<number> {
  const parsed = parseArgs(args);
  if (!parsed) {
    io.stderr("usage: secretgate mask-stream [--sensitive | --withhold] [--values PLACEHOLDERS] [--wrap DIR]\n");
    return 2;
  }
  let lost = false;
  const onError =
    (fd: number) =>
    (code: string): void => {
      lost = true;
      // Not on the descriptor that just failed.
      if (fd !== 2) io.stderr(`secretgate mask-stream: the output could not be written (${code}): the rest of it is lost\n`);
    };
  if (parsed.wrap === undefined) {
    const masker = maskerFor(parsed.mode, 1, "mask-stream", parsed.values, onError(1));
    await new Promise<void>((resolve) => pump(process.stdin, masker, decoderFor(parsed.mode), resolve));
    return lost ? 1 : 0;
  }
  const code = await wrapSide(parsed.wrap, parsed.mode, parsed.values, onError);
  return lost ? 1 : code;
}

// The wrapper's own directory only (`secretgate-mask.XXXXXX`, macOS's `mktemp
// -t` adds `.<random>`; its four FIFOs): never anything else.
function removeWrapDir(dir: string): void {
  if (!/^secretgate-mask\.[A-Za-z0-9.]+$/.test(basename(dir))) return;
  try {
    for (const name of ["o", "e", "c", "a"]) {
      const path = join(dir, name);
      if (lstatSync(path, { throwIfNoEntry: false })?.isFIFO()) unlinkSync(path);
    }
    rmdirSync(dir);
  } catch {
    // Not empty, or gone already.
  }
}

async function wrapSide(dir: string, mode: MaskMode, values: readonly string[], onError: (fd: number) => (code: string) => void): Promise<number> {
  let ack: number | undefined;
  const say = (word: string): void => {
    if (ack === undefined) return;
    try {
      writeSync(ack, `${word}\n`);
    } catch {
      // The shell no longer listens; it does not wait past its own timeout.
    }
  };
  let streams: Pump[] = [];
  let finished: () => void = () => {};
  const done = new Promise<void>((resolve) => {
    finished = resolve;
  });
  // Every FIFO is polled with non-blocking reads. On macOS a FIFO read
  // through the event loop never reports its end, and a blocking read (the
  // thread pool) now and then misses it: the last writer closes, and the
  // read sleeps on with no writer left — this process, which holds the
  // call's stdout, then never exits. Bun (the compiled binary) never reports
  // data on a FIFO handed to a socket either. Opened before `ready`, so
  // nothing the command writes lands in a FIFO with no reader yet; the shell
  // holds them all open read-write before starting this process, and
  // O_NONBLOCK keeps an open from waiting even when it has given up.
  const fifos: PolledFifo[] = [];
  const polled = (name: string, masker: StreamMasker, onEnd: () => void): Pump => {
    const state = feeder(masker, onEnd);
    fifos.push(pollFifo(openSync(join(dir, name), constants.O_RDONLY | constants.O_NONBLOCK), decoderFor(mode), state.data, state.end));
    return state;
  };
  let control: number;
  try {
    ack = openSync(join(dir, "a"), constants.O_WRONLY | constants.O_NONBLOCK);
    const onEnd = (): void => {
      if (streams.length === 2 && streams.every((s) => s.ended)) finished();
    };
    const masked = (name: string, fd: number): Pump => polled(name, maskerFor(mode, fd, "claude-code:bash", values, onError(fd)), onEnd);
    streams = [masked("o", 1), masked("e", 2)];
    control = openSync(join(dir, "c"), constants.O_RDONLY | constants.O_NONBLOCK);
  } catch {
    say("fail");
    return 1;
  }
  // Everything is open on both sides: the names are of no more use.
  removeWrapDir(dir);
  // Its pid too: past its own timeout, the shell stops this process.
  say(`ready ${process.pid}`);
  // `done` from the shell: the command is over, and all it printed is in
  // the FIFOs, read here at once. Both at their end: everything goes out,
  // then `done`. A writer left (a job the command started in the
  // background): everything so far goes out, then `bg` at once, and this
  // process keeps masking the job's output as it comes, until its end — the
  // job is never left writing to a FIFO with no reader.
  let answered = false;
  const answer = (word: "done" | "bg"): void => {
    if (answered) return;
    answered = true;
    for (const s of streams) s.masker.end();
    say(word);
  };
  let heard = "";
  let heardAt: number | undefined;
  const onControl = (chunk: string): void => {
    heard += chunk;
    if (!heard.includes("done") || heardAt !== undefined) return;
    heardAt = performance.now();
    const settle = (): void => {
      const states = fifos.map((f) => f.drain());
      // Both ended: `done` once their ends are through the maskers (below).
      if (states.every((st) => st === "eof")) return;
      // A job printing without a pause is waited on only briefly.
      if (states.includes("busy") && performance.now() - (heardAt ?? 0) < BG_SETTLE_MS) setImmediate(settle);
      else answer("bg");
    };
    settle();
  };
  const buf = Buffer.alloc(256);
  const poll = setInterval(() => {
    let n: number;
    try {
      n = readSync(control, buf, 0, buf.length, null);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "EAGAIN") return;
      n = 0;
    }
    if (n > 0) onControl(buf.toString("utf8", 0, n));
    // The shell is gone without a word (end of file), or it has spoken.
    if (n === 0 || heardAt !== undefined) clearInterval(poll);
  }, CONTROL_POLL_MS);
  poll.unref();
  await done;
  clearInterval(poll);
  answer("done");
  if (ack !== undefined) closeSync(ack);
  try {
    closeSync(control);
  } catch {
    // Closed already.
  }
  return 0;
}

const CONTROL_POLL_MS = 10;
/** How long, after the shell's `done`, output still pouring in is read before `bg` is answered anyway. */
const BG_SETTLE_MS = 200;
/** Longest pause between two polls of a quiet output FIFO; a busy one is read again at once. */
const OUTPUT_POLL_MAX_MS = 10;
/** Reads in one round before other work gets a turn. */
const OUTPUT_READS_PER_ROUND = 16;

interface PolledFifo {
  /** Reads what is there now: at its end, emptied with a writer left, or still more to read. */
  drain: () => "eof" | "empty" | "busy";
}

// A FIFO opened non-blocking, read until it would block, then polled again
// (sooner while data flows); what it reads goes to `onData` at once, as text.
function pollFifo(fd: number, decoder: Decoder, onData: (text: string) => void, onEnd: () => void): PolledFifo {
  const buf = Buffer.alloc(64 * 1024);
  let ended = false;
  let got = false;
  let delay = 1;
  const drain = (): "eof" | "empty" | "busy" => {
    if (ended) return "eof";
    for (let i = 0; i < OUTPUT_READS_PER_ROUND; i++) {
      let n: number;
      try {
        n = readSync(fd, buf, 0, buf.length, null);
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (code === "EAGAIN" || code === "EWOULDBLOCK" || code === "EINTR") return "empty";
        n = 0;
      }
      if (n === 0) {
        ended = true;
        try {
          closeSync(fd);
        } catch {
          // Closed already.
        }
        onData(decoder.end());
        onEnd();
        return "eof";
      }
      got = true;
      onData(decoder.write(buf.subarray(0, n)));
    }
    return "busy";
  };
  const round = (): void => {
    got = false;
    const state = drain();
    if (state === "eof") return;
    delay = got ? 0 : Math.min(Math.max(delay, 1) * 2, OUTPUT_POLL_MAX_MS);
    if (delay === 0) setImmediate(round);
    else setTimeout(round, delay);
  };
  setImmediate(round);
  return { drain };
}
