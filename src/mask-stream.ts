import { closeSync, constants, lstatSync, openSync, readSync, rmdirSync, unlinkSync, writeSync } from "node:fs";
import { basename, join } from "node:path";
import { StringDecoder } from "node:string_decoder";
import { loadConfig } from "./config.js";
import type { UserAllowlist } from "./engine/allowlist.js";
import { scan } from "./engine/scanner.js";
import { UNSCANNED_OUTPUT_NOTICE } from "./hooks/scan-budget.js";
import {
  type KnownValue,
  knownSensitiveValues,
  loadedValues,
  maskKnownValues,
  maskSensitiveValues,
  mergeKnown,
  openPemStart,
  redactTextWindowed,
  WINDOW_CHARS,
  WINDOW_OVERLAP,
} from "./redact.js";
import { SENSITIVE_RULE, Vault } from "./vault/vault.js";

// `secretgate mask-stream`: a command's output, masked as it is printed. The
// Bash PreToolUse hook routes a call's stdout and stderr through it, in the
// call's own shell (src/hooks/bash-mask.ts), so what a failed call prints —
// which no PostToolUse can rewrite — is masked before it leaves the shell.
//
// Text is held back until a line ends and the output goes quiet, or until a
// window is full: a secret cut between two writes is whole when it is masked.
// An unfinished line goes out after a longer pause (a prompt waits for an
// answer), but for a last word that may be the start of a secret, held back a
// little longer. Past that it goes out too, nothing is held forever, and what
// is left of such a value is masked when it comes.
// Nothing raw ever goes out on an internal error: the rest is withheld.

/** Characters processed at once; a full window is masked without waiting for the output to go quiet. */
const CHUNK = WINDOW_CHARS;
/** Raw text kept back from a full window, so a secret cut at its edge is whole in the next round. */
const LOOKBACK = WINDOW_OVERLAP;
/** Text before a value a rule may need with it (its keyword): never cut from the value. */
const KEYWORD_CONTEXT = 256;
/** Quiet time after which complete lines are masked and written. */
export const IDLE_MS = 100;
/** Quiet time after which an unfinished line (a prompt, a progress bar) is written too. */
export const LINE_IDLE_MS = 1000;
/** How long, once that time is up, a last word that may be the start of a secret is still held back. */
export const HOLD_MS = 10_000;
/** Time budget for one round of masking. */
const ROUND_DEADLINE_MS = 2000;
/** Distinct values remembered, so a copy of one found earlier is masked without its context. */
const KNOWN_MAX = 512;

export const MASK_FAILED_NOTICE = "\n[secretgate withheld the rest of this output: it could not be masked]\n";
export const WITHHELD_STREAM_NOTICE = "[secretgate withheld this output from the model]\n";
const UNMASKABLE_NOTICE = "[secretgate withheld this part of the output: it comes from a sensitive file and is not text that can be masked]\n";
/** What a value becomes when the vault cannot record it (a read-only sandbox): masked, not restorable. */
export const UNRESTORABLE_MARKER = "[secretgate:masked]";

// Where the last word of an unfinished line starts, when it may be the first
// part of a secret: a vendor's prefix, a value after a name that says so,
// letters and digits together, or the start of a value masked before. A
// prompt's end (`Password: `, `[y/N] `, `$ `) and a progress bar's (`45%`,
// `12.3MB/s`) are none of these: they go out.
const VENDOR_START =
  /^(?:gh[pousr]_|github_pat_|gl[a-z]{2,10}-|[spr]k[-_]|xox[a-z]|xapp-|A(?:KIA|SIA|Iza)|ya29\.|eyJ|npm_|pypi-|do[opr]_v1_|hf_|SG\.|shp[a-z]{2}_|https?:\/\/[^/\s]*:)/;
const NAMED_VALUE = /(?:pass(?:word|wd|phrase|code)?|secret|token|key|credentials?|auth|bearer)["']?\s*(?:[:=]|\bbearer\b|(?<=bearer)\s)\s*["']?(\S+)$/i;
const MEASURE = /^[~(+-]?\d[\d.,:]*(?:[A-Za-z%]{1,5}(?:\/[A-Za-z]{1,3})?)?$/;

function openValue(line: string, known: Iterable<string>): number | undefined {
  const named = NAMED_VALUE.exec(line);
  if (named) return line.length - named[1]!.length;
  const word = /[^\s"'`,;(){}<>[\]|]+$/.exec(line)?.[0];
  if (word === undefined) return undefined;
  const at = line.length - word.length;
  if (VENDOR_START.test(word)) return at;
  const value = word.slice(word.lastIndexOf("=", word.length - 2) + 1);
  if (value.length >= 8 && /[A-Za-z]/.test(value) && /\d/.test(value) && /^[\w+/=.~%@!#$^&*:?-]+$/.test(value) && !MEASURE.test(value)) return at;
  if (word.length >= 4) for (const secret of known) if (secret.startsWith(word) || (value.length >= 4 && secret.startsWith(value))) return at;
  return undefined;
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

/** What follows an output in which a value had to become the marker: nobody would know otherwise. */
export const MARKER_NOTICE = `[secretgate: its vault could not store some values, so they are masked as ${UNRESTORABLE_MARKER}: such a value cannot be restored, and a file written with it needs the real value put back by hand]`;

export class StreamMasker {
  private pending = "";
  private failed = false;
  private noticed = false;
  /** What is out already of a line that has not ended, as it was printed (its last LOOKBACK characters). */
  private tail = "";
  /** Since when a last word is held back. */
  private heldAt: number | undefined;
  private readonly known = new Map<string, string>();
  private readonly opts: StreamMaskerOptions;

  constructor(opts: StreamMaskerOptions) {
    this.opts = opts;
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
    if (!final) cut = Math.min(cut, openPemStart(this.pending, 0, this.pending.length) ?? cut);
    if (!lines && !final && cut === this.pending.length) cut = this.holdFrom();
    if (cut > 0) this.heldAt = !lines && !final && cut < this.pending.length ? performance.now() : undefined;
    if (cut === 0) return;
    const text = this.pending.slice(0, cut);
    this.pending = this.pending.slice(cut);
    this.emit(text);
  }

  /** Is a last word held back past the pause a prompt goes out after? */
  get holding(): boolean {
    return this.heldAt !== undefined;
  }

  // How much of an unfinished line goes out now.
  private holdFrom(): number {
    const lineAt = this.pending.lastIndexOf("\n") + 1;
    const before = lineAt === 0 ? this.tail : "";
    const at = openValue(before + this.pending.slice(lineAt), this.values());
    if (at === undefined) return this.pending.length;
    if (this.heldAt !== undefined && performance.now() - this.heldAt >= HOLD_MS) return this.pending.length;
    const cut = lineAt + Math.max(0, at - before.length);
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
    return Math.max(1, cut);
  }

  private emit(raw: string): void {
    const { mode = "rules", write } = this.opts;
    if (mode === "withhold") {
      if (!this.noticed) write(WITHHELD_STREAM_NOTICE);
      this.noticed = true;
      return;
    }
    let out: string;
    try {
      const { masked, rest } = this.afterTail(raw);
      out = masked + (rest === "" ? "" : this.mask(rest));
    } catch {
      this.failed = true;
      this.pending = "";
      write(MASK_FAILED_NOTICE);
      return;
    }
    write(out);
    const nl = raw.lastIndexOf("\n");
    this.tail = (nl === -1 ? this.tail + raw : raw.slice(nl + 1)).slice(-LOOKBACK);
  }

  // Text that goes on a line already written in part. The end of a value whose
  // start is out is masked, by the fixed marker: no placeholder stands for a
  // part of a value. A value a rule only finds with what came before it (its
  // name, a pause, then the value) gets its placeholder.
  private afterTail(raw: string): { masked: string; rest: string } {
    const { vault, allowlist, source } = this.opts;
    const at = this.tail.length;
    if (at === 0) return { masked: "", rest: raw };
    const text = this.tail + raw.slice(0, LOOKBACK);
    const whole = text.length === at + raw.length;
    let cut = 0;
    const spans: Array<{ start: number; end: number; ruleId: string }> = [];
    for (const f of scan(text, { allowlist, pragmas: false, deadlineMs: ROUND_DEADLINE_MS }).sort((a, b) => a.start - b.start)) {
      if (f.end <= at) continue;
      if (f.start < at) {
        cut = Math.max(cut, f.end - at);
        const [placeholder] = vault.recordSecrets([{ secret: f.secret, ruleId: f.ruleId, source }]);
        if (placeholder && f.secret.length >= 8 && this.known.size < KNOWN_MAX) this.known.set(f.secret, placeholder);
        if (this.opts.mode === "sensitive") vault.recordSecrets([{ secret: f.secret, ruleId: SENSITIVE_RULE, source }]);
        continue;
      }
      const last = spans.at(-1);
      if (last && f.start < last.end) last.end = Math.max(last.end, f.end);
      // One cut by the end of what is looked at here is found whole with the rest.
      else if (whole || f.end < text.length) spans.push({ start: f.start, end: f.end, ruleId: f.ruleId });
    }
    for (const secret of this.values()) {
      const from = Math.max(0, at - secret.length + 1);
      for (let i = text.indexOf(secret, from); i !== -1 && i < at; i = text.indexOf(secret, i + 1)) cut = Math.max(cut, i + secret.length - at);
    }
    // It ran to the end of what is looked at here: to the end of its word.
    if (cut > 0 && !whole && cut === text.length - at) cut += /^\S*/.exec(raw.slice(cut))![0].length;
    const kept = spans.filter((s) => s.start - at >= cut);
    const placeholders = vault.recordSecrets(kept.map((s) => ({ secret: text.slice(s.start, s.end), ruleId: s.ruleId, source })));
    let rest = "";
    let done = cut;
    kept.forEach((s, i) => {
      rest += raw.slice(done, s.start - at) + placeholders[i]!;
      done = s.end - at;
    });
    return { masked: cut > 0 ? UNRESTORABLE_MARKER : "", rest: rest + raw.slice(done) };
  }

  private mask(raw: string): string {
    const { vault, allowlist, source, mode, known = [] } = this.opts;
    // Values sensitive mode masked before (a copy's `git diff`), by the placeholders they have.
    let text = maskKnownValues(raw, known, performance.now() + ROUND_DEADLINE_MS / 4);
    // Copies of a value masked earlier in the stream, which may come without
    // the context that made a rule find it.
    for (const [secret, placeholder] of this.known) if (text.includes(secret)) text = text.split(secret).join(placeholder);
    const r = redactTextWindowed(text, vault, source, { allowlist }, performance.now() + ROUND_DEADLINE_MS);
    r.findings.forEach((f, i) => {
      const placeholder = r.replaced[i]?.placeholder;
      if (placeholder && f.secret.length >= 8 && this.known.size < KNOWN_MAX) this.known.set(f.secret, placeholder);
    });
    let out = r.text;
    if (mode === "sensitive") out = maskSensitiveValues(out, vault, source, performance.now() + ROUND_DEADLINE_MS) ?? UNMASKABLE_NOTICE;
    if (r.withheld) out += `\n${UNSCANNED_OUTPUT_NOTICE}\n`;
    return out;
  }
}

// ── The command ──────────────────────────────────────────────────────────────

const sleepMs = (ms: number): void => {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
};

// Synchronous, whole writes: the shell is told the output is out only once it
// is. A non-blocking descriptor that is full is waited on; one whose reader is
// gone (EPIPE) drops the rest instead of crashing.
function fdWriter(fd: number): (text: string) => void {
  let broken = false;
  return (text) => {
    if (broken || text.length === 0) return;
    const buf = Buffer.from(text, "utf8");
    let at = 0;
    while (at < buf.length) {
      try {
        at += writeSync(fd, buf, at, buf.length - at);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "EAGAIN") {
          sleepMs(2);
          continue;
        }
        broken = true;
        return;
      }
    }
  };
}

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

function pump(stream: NodeJS.ReadableStream, masker: StreamMasker, onEnd: () => void): Pump {
  const state = feeder(masker, onEnd);
  stream.setEncoding("utf8");
  stream.on("data", state.data);
  stream.on("end", state.end);
  stream.on("close", state.end);
  stream.on("error", state.end);
  return state;
}

function maskerFor(mode: MaskMode, fd: number, source: string, values: readonly string[] = []): StreamMasker {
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
    write: fdWriter(fd),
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
  if (parsed.wrap === undefined) {
    const masker = maskerFor(parsed.mode, 1, "mask-stream", parsed.values);
    await new Promise<void>((resolve) => pump(process.stdin, masker, resolve));
    return 0;
  }
  return wrapSide(parsed.wrap, parsed.mode, parsed.values);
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

async function wrapSide(dir: string, mode: MaskMode, values: readonly string[]): Promise<number> {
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
    fifos.push(pollFifo(openSync(join(dir, name), constants.O_RDONLY | constants.O_NONBLOCK), state.data, state.end));
    return state;
  };
  let control: number;
  try {
    ack = openSync(join(dir, "a"), constants.O_WRONLY | constants.O_NONBLOCK);
    const onEnd = (): void => {
      if (streams.length === 2 && streams.every((s) => s.ended)) finished();
    };
    streams = [polled("o", maskerFor(mode, 1, "claude-code:bash", values), onEnd), polled("e", maskerFor(mode, 2, "claude-code:bash", values), onEnd)];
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
function pollFifo(fd: number, onData: (text: string) => void, onEnd: () => void): PolledFifo {
  const decoder = new StringDecoder("utf8");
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
