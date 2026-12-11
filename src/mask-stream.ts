import { closeSync, constants, createReadStream, lstatSync, openSync, rmdirSync, unlinkSync, writeSync } from "node:fs";
import { Socket } from "node:net";
import { basename, join } from "node:path";
import { loadConfig } from "./config.js";
import type { UserAllowlist } from "./engine/allowlist.js";
import { scan } from "./engine/scanner.js";
import { UNSCANNED_OUTPUT_NOTICE } from "./hooks/scan-budget.js";
import { maskSensitiveValues, openPemStart, redactTextWindowed, WINDOW_CHARS, WINDOW_OVERLAP } from "./redact.js";
import { Vault } from "./vault/vault.js";

// `secretgate mask-stream`: a command's output, masked as it is printed. The
// Bash PreToolUse hook routes a call's stdout and stderr through it, in the
// call's own shell (src/hooks/bash-mask.ts), so what a failed call prints —
// which no PostToolUse can rewrite — is masked before it leaves the shell.
//
// Text is held back until a line ends and the output goes quiet, or until a
// window is full: a secret cut between two writes is whole when it is masked.
// Nothing raw ever goes out on an internal error: the rest is withheld.

/** Characters processed at once; a full window is masked without waiting for the output to go quiet. */
const CHUNK = WINDOW_CHARS;
/** Raw text kept back from a full window, so a secret cut at its edge is whole in the next round. */
const LOOKBACK = WINDOW_OVERLAP;
/** Quiet time after which complete lines are masked and written. */
export const IDLE_MS = 100;
/** Quiet time after which an unfinished line (a prompt, a progress bar) is written too. */
export const LINE_IDLE_MS = 1000;
/** Time budget for one round of masking. */
const ROUND_DEADLINE_MS = 2000;
/** Distinct values remembered, so a copy of one found earlier is masked without its context. */
const KNOWN_MAX = 512;

export const MASK_FAILED_NOTICE = "\n[secretgate withheld the rest of this output: it could not be masked]\n";
export const WITHHELD_STREAM_NOTICE = "[secretgate withheld this output from the model]\n";
const UNMASKABLE_NOTICE = "[secretgate withheld this part of the output: it comes from a sensitive file and is not text that can be masked]\n";
/** What a value becomes when the vault cannot record it (a read-only sandbox): masked, not restorable. */
export const UNRESTORABLE_MARKER = "[secretgate:masked]";

export type MaskMode = "rules" | "sensitive" | "withhold";

export interface StreamMaskerOptions {
  vault: Vault;
  allowlist?: UserAllowlist;
  source: string;
  mode?: MaskMode;
  write: (text: string) => void;
}

// A vault that cannot be written (Codex's or Claude Code's sandbox) still
// masks: the value becomes a fixed marker. It cannot be restored, but it is
// not sent.
export class MarkerFallbackVault extends Vault {
  override recordSecrets(items: Parameters<Vault["recordSecrets"]>[0]): string[] {
    try {
      return super.recordSecrets(items);
    } catch {
      return items.map(() => UNRESTORABLE_MARKER);
    }
  }
}

export class StreamMasker {
  private pending = "";
  private failed = false;
  private noticed = false;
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

  /**
   * The output went quiet (`lines`: complete lines only), or ended (`final`:
   * everything). A PEM block printed slowly is held back while it is open:
   * half of one is not a secret any rule can tell.
   */
  flush(lines = false, final = false): void {
    if (this.failed || this.pending.length === 0) return;
    let cut = lines ? this.pending.lastIndexOf("\n") + 1 : this.pending.length;
    if (!final) cut = Math.min(cut, openPemStart(this.pending, 0, this.pending.length) ?? cut);
    if (cut === 0) return;
    const text = this.pending.slice(0, cut);
    this.pending = this.pending.slice(cut);
    this.emit(text);
  }

  // Where a full window is cut: LOOKBACK before its end, moved back to a line
  // start when one is close, and never inside a value found around it.
  private windowCut(): number {
    let cut = this.pending.length - LOOKBACK;
    const nl = this.pending.lastIndexOf("\n", cut - 1);
    if (nl >= cut - LOOKBACK && nl > 0) cut = nl + 1;
    const from = Math.max(0, cut - LOOKBACK);
    try {
      const around = scan(this.pending.slice(from, cut + LOOKBACK), { allowlist: this.opts.allowlist, pragmas: false, deadlineMs: ROUND_DEADLINE_MS });
      for (const f of around) if (f.start + from < cut && f.end + from > cut) cut = Math.min(cut, f.start + from);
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
      out = this.mask(raw);
    } catch {
      this.failed = true;
      this.pending = "";
      write(MASK_FAILED_NOTICE);
      return;
    }
    write(out);
  }

  private mask(raw: string): string {
    const { vault, allowlist, source, mode } = this.opts;
    let text = raw;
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
  lastData: number;
}

// Feed a stream through a masker, flushing on quiet: complete lines after
// IDLE_MS, the rest after LINE_IDLE_MS.
function pump(stream: NodeJS.ReadableStream, masker: StreamMasker, onEnd: () => void): Pump {
  const state: Pump = { masker, ended: false, lastData: performance.now() };
  let idle: NodeJS.Timeout | undefined;
  let lineIdle: NodeJS.Timeout | undefined;
  stream.setEncoding("utf8");
  stream.on("data", (chunk: string) => {
    state.lastData = performance.now();
    masker.push(chunk);
    clearTimeout(idle);
    clearTimeout(lineIdle);
    idle = setTimeout(() => masker.flush(true), IDLE_MS);
    lineIdle = setTimeout(() => masker.flush(), LINE_IDLE_MS);
  });
  const end = (): void => {
    if (state.ended) return;
    state.ended = true;
    clearTimeout(idle);
    clearTimeout(lineIdle);
    masker.flush(false, true);
    onEnd();
  };
  stream.on("end", end);
  stream.on("close", end);
  stream.on("error", end);
  return state;
}

function maskerFor(mode: MaskMode, fd: number, source: string): StreamMasker {
  let allowlist: UserAllowlist | undefined;
  try {
    allowlist = loadConfig(process.cwd()).allowlist;
  } catch {
    // The user's allowlist only suppresses findings: without it, more is masked.
  }
  return new StreamMasker({ vault: new MarkerFallbackVault(), allowlist, source, mode, write: fdWriter(fd) });
}

function parseArgs(args: string[]): { mode: MaskMode; wrap?: string } | undefined {
  let mode: MaskMode = "rules";
  let wrap: string | undefined;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--sensitive") mode = "sensitive";
    else if (a === "--withhold") mode = "withhold";
    else if (a === "--wrap" && args[i + 1]) wrap = args[++i];
    else return undefined;
  }
  return { mode, wrap };
}

/**
 * `secretgate mask-stream [--sensitive | --withhold]`: stdin to stdout, masked.
 * `--wrap DIR`: the Bash wrapper's side (src/hooks/bash-mask.ts). DIR holds
 * the FIFOs `o` and `e` (the call's stdout and stderr, written to this
 * process's fds 1 and 2), `c` (the shell says `done` when the command is
 * over) and `a` (this process answers `ready`, then `done` once all the
 * command printed is out).
 */
export async function cmdMaskStream(args: string[], io: { stderr: (s: string) => void }): Promise<number> {
  const parsed = parseArgs(args);
  if (!parsed) {
    io.stderr("usage: secretgate mask-stream [--sensitive | --withhold] [--wrap DIR]\n");
    return 2;
  }
  if (parsed.wrap === undefined) {
    const masker = maskerFor(parsed.mode, 1, "mask-stream");
    await new Promise<void>((resolve) => pump(process.stdin, masker, resolve));
    return 0;
  }
  return wrapSide(parsed.wrap, parsed.mode);
}

// The wrapper's own directory only (`secretgate-mask.XXXXXX`, its four FIFOs): never anything else.
function removeWrapDir(dir: string): void {
  if (!/^secretgate-mask\.[A-Za-z0-9]+$/.test(basename(dir))) return;
  try {
    for (const name of ["o", "e", "c", "a"]) {
      const path = join(dir, name);
      if (lstatSync(path, { throwIfNoEntry: false })?.isFIFO()) unlinkSync(path);
    }
    rmdirSync(dir);
  } catch {
    // Not empty, or gone already: the shell's teardown removes it.
  }
}

async function wrapSide(dir: string, mode: MaskMode): Promise<number> {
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
  // The output through blocking reads (libuv's thread pool): on macOS a FIFO
  // read through the event loop never reports its end. Opened before
  // `ready`, so nothing the command writes lands in a FIFO with no reader
  // yet; the shell holds them all open read-write before starting this
  // process, so no open waits. The control FIFO, whose end is not needed,
  // through the event loop: a read pending there must not hold the exit.
  const reader = (name: string): NodeJS.ReadableStream => createReadStream("", { fd: openSync(join(dir, name), constants.O_RDONLY) });
  let control: Socket;
  try {
    ack = openSync(join(dir, "a"), constants.O_WRONLY | constants.O_NONBLOCK);
    const onEnd = (): void => {
      if (streams.length === 2 && streams.every((s) => s.ended)) finished();
    };
    streams = [pump(reader("o"), maskerFor(mode, 1, "claude-code:bash"), onEnd), pump(reader("e"), maskerFor(mode, 2, "claude-code:bash"), onEnd)];
    control = new Socket({ fd: openSync(join(dir, "c"), constants.O_RDONLY | constants.O_NONBLOCK), readable: true, writable: false });
  } catch {
    say("fail");
    return 1;
  }
  say("ready");
  // `done` from the shell: the command is over, but a job it left in the
  // background may still hold the output open. Once the output is quiet,
  // everything held back goes out and the shell is told; the background
  // job's later output is masked as it comes.
  let answered = false;
  const answer = (): void => {
    if (answered) return;
    answered = true;
    for (const s of streams) s.masker.flush(false, true);
    say("done");
  };
  control.setEncoding("utf8");
  let heard = "";
  let heardAt: number | undefined;
  control.on("data", (chunk: string) => {
    heard += chunk;
    if (!heard.includes("done") || heardAt !== undefined) return;
    // Quiet is counted from `done` too: what the shell wrote just before it
    // may still be on its way out of the FIFOs' blocking reads, and flushing
    // without it would cut a line (and a secret in it) in two.
    heardAt = performance.now();
    const settle = (): void => {
      const quiet = performance.now() - Math.max(heardAt ?? 0, ...streams.map((s) => s.lastData));
      if (streams.every((s) => s.ended) || quiet >= 50) answer();
      else setTimeout(settle, 20);
    };
    settle();
  });
  control.on("error", () => {});
  await done;
  answer();
  if (ack !== undefined) closeSync(ack);
  control.destroy();
  // Both streams ended: the FIFOs are of no more use. The shell removes the
  // directory too; this covers a shell that ended without its teardown (a
  // command that replaced it with `exec`, or set its own EXIT trap).
  removeWrapDir(dir);
  return 0;
}
