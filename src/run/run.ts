import { randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { constants } from "node:os";
import { byteDecoder, encodeBytes } from "../bytes.js";
import type { Io } from "../cli.js";
import { loadConfig } from "../config.js";
import { disableState } from "../disable.js";
import { agentsOfCommand, requestBackgroundScrub } from "../history/agents.js";
import { SCAN_DEADLINE_MS } from "../hooks/scan-budget.js";
import type { UserAllowlist } from "../engine/allowlist.js";
import { MarkerFallbackVault } from "../mask-stream.js";
import { redactText, redactTextSafely, redactTextWindowed } from "../redact.js";
import { privateCodexArgv } from "./codex.js";
import { createPasteFilter, PASTE_IDLE_MS } from "./paste-filter.js";
import { currentContext, findBun, selfForm } from "../self.js";
import { watchPendingPrompt } from "./signal.js";
import { createWindowMasker } from "./windows.js";

const SHUTDOWN_MS = 2000;
// Ctrl-Z, as a terminal sends it: plain, or in the two extended key formats.
// biome-ignore lint/suspicious/noControlCharactersInRegex: keys are made of control characters.
const CTRL_Z = /\x1a|\x1b\[122;5u|\x1b\[27;5;122~/;
const CTRL_Z_LENGTH = 11;
// biome-ignore lint/suspicious/noControlCharactersInRegex: so are the marks around a paste.
const PASTED = /\x1b\[200~[\s\S]*?(?:\x1b\[201~|$)/g;
// An agent may take a while to stop after the key; waking one that runs does nothing.
const WAKE_MS = [300, 1000, 2500, 5000];
// Time a window the rules could not cover in one pass gets, scanned in smaller windows.
const WINDOWED_DEADLINE_MS = 20_000;

interface Terminal {
  write(data: string): number;
  resize(cols: number, rows: number): void;
  close(): void;
}

interface PtyProcess {
  terminal: Terminal;
  exited: Promise<number>;
  signalCode: NodeJS.Signals | null;
  kill(signal: NodeJS.Signals): void;
}

declare const Bun:
  | undefined
  | {
      spawn(
        argv: string[],
        options: {
          cwd: string;
          env: NodeJS.ProcessEnv;
          terminal: { cols: number; rows: number; data(terminal: Terminal, bytes: Uint8Array): void };
        },
      ): PtyProcess;
    };

function exitStatus(code: number | null, signal: NodeJS.Signals | null): number {
  return signal ? 128 + (constants.signals[signal] ?? 0) : (code ?? 1);
}

function spawnFailure(err: unknown, io: Io): number {
  // Spawn errors can include argv; never echo the error object.
  const code = (err as NodeJS.ErrnoException)?.code;
  io.stderr(code === "ENOENT" ? "secretgate run: command not found\n" : "secretgate run: could not run command\n");
  return code === "ENOENT" ? 127 : 1;
}

/** Stdin that goes on after the command started: masked chunks as they come, and how to stop reading. */
interface LateInput {
  chunks: AsyncIterable<string>;
  stop(): void;
}

function plain(cmd: string, args: string[], io: Io, env: NodeJS.ProcessEnv, input?: string | LateInput): Promise<number> {
  return new Promise((resolve) => {
    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(cmd, args, { env, stdio: [input === undefined ? "inherit" : "pipe", "inherit", "inherit"] });
    } catch (err) {
      resolve(spawnFailure(err, io));
      return;
    }
    const signals: NodeJS.Signals[] = ["SIGTERM", "SIGHUP", ...(!process.stdin.isTTY ? ["SIGINT" as const] : [])];
    let shutdown: ReturnType<typeof setTimeout> | undefined;
    const handlers = signals.map((signal) => () => {
      child.kill(signal);
      if (!shutdown) shutdown = setTimeout(() => child.kill("SIGKILL"), SHUTDOWN_MS);
    });
    signals.forEach((signal, i) => {
      process.on(signal, handlers[i]!);
    });
    const cleanup = () => {
      clearTimeout(shutdown);
      signals.forEach((signal, i) => {
        process.off(signal, handlers[i]!);
      });
      // The command is over: an open, silent stdin must not keep this process.
      if (typeof input === "object") input.stop();
    };
    child.on("error", (err) => {
      cleanup();
      resolve(spawnFailure(err, io));
    });
    child.on("close", (code, signal) => {
      cleanup();
      resolve(exitStatus(code, signal));
    });
    if (typeof input === "string") {
      child.stdin?.on("error", () => {});
      child.stdin?.end(encodeBytes(input));
    } else if (input !== undefined) {
      const stdin = child.stdin;
      stdin?.on("error", () => {});
      void (async () => {
        try {
          for await (const chunk of input.chunks) {
            if (!stdin || stdin.destroyed) break;
            if (!stdin.write(encodeBytes(chunk))) await new Promise((r) => stdin.once("drain", r).once("close", r));
          }
        } catch {
          // A read error ends it: what came is forwarded.
        }
        stdin?.end();
      })();
    }
  });
}

// Union of the Claude Code, Codex and OpenCode value-taking options, including for aliases.
const VALUE_OPTIONS = new Set([
  "-c",
  "--config",
  "-m",
  "--model",
  "-C",
  "--cd",
  "--add-dir",
  "-p",
  "--profile",
  "-s",
  "--sandbox",
  "-a",
  "--ask-for-approval",
  "-i",
  "--image",
  "--enable",
  "--disable",
  "--remote",
  "--local-provider",
  "--port",
  "--hostname",
  "--agent",
  "--log-level",
  "--agents",
  "--allowedTools",
  "--allowed-tools",
  "--append-system-prompt",
  "--append-system-prompt-file",
  "--betas",
  "--debug-file",
  "--disallowedTools",
  "--disallowed-tools",
  "--effort",
  "--fallback-model",
  "--file",
  "--input-format",
  "--json-schema",
  "--max-budget-usd",
  "--max-turns",
  "--mcp-config",
  "-n",
  "--name",
  "--output-format",
  "--permission-mode",
  "--plugin-dir",
  "--session-id",
  "--setting-sources",
  "--settings",
  "--system-prompt",
  "--system-prompt-file",
  "--tools",
]);

export function machineProtocol(_cmd: string, args: string[]): boolean {
  // Claude (including aliases) selects its stream protocol with a flag.
  if (args.some((arg, i) => arg === "--input-format=stream-json" || (arg === "--input-format" && args[i + 1] === "stream-json"))) return true;

  // Only the first positional argument can be a protocol subcommand.
  // Exact option matches consume a separate value; --option=value does not.
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === "--") return ["app-server", "mcp", "mcp-server", "acp"].includes(args[i + 1] ?? "");
    if (VALUE_OPTIONS.has(arg)) i++;
    else if (!arg.startsWith("-") || arg === "-") return ["app-server", "mcp", "mcp-server", "acp"].includes(arg);
  }
  return false;
}

// How long piped stdin may stay silent before the command starts without
// waiting for its end (Claude Code itself gives up on stdin after 3 s).
const STDIN_WAIT_MS = 3000;

// Piped stdin, read to EOF and masked a window at a time as it comes. A read
// error ends it: what was read is still masked and forwarded. A pipe that
// stays open and silent (an inherited channel nobody writes to) never holds
// the command back: past STDIN_WAIT_MS with no byte, the command starts, and
// what comes later is masked and forwarded to it (`late`), a window at a
// time, the rest at the end.
async function maskStdin(io: Io, mask: (text: string) => string): Promise<{ text: string; complete: boolean; late?: LateInput }> {
  const masker = createWindowMasker(mask);
  const out: string[] = [];
  let complete = true;
  try {
    if (io.stdin) out.push(masker.push(await io.stdin()));
    else {
      const decoder = byteDecoder();
      const reader = process.stdin[Symbol.asyncIterator]();
      let timer: ReturnType<typeof setTimeout> | undefined;
      const first = reader.next();
      const quiet = await Promise.race([first.then(() => false), new Promise<boolean>((r) => (timer = setTimeout(() => r(true), STDIN_WAIT_MS)))]);
      clearTimeout(timer);
      if (quiet) return { text: "", complete: true, late: lateInput(first, reader, masker, decoder) };
      for (let r = await first; !r.done; r = await reader.next()) out.push(masker.push(decoder.write(Buffer.from(r.value))));
      out.push(masker.push(decoder.end()));
    }
  } catch {
    complete = false;
  }
  out.push(masker.end());
  return { text: out.join(""), complete };
}

function lateInput(
  first: Promise<IteratorResult<unknown>>,
  reader: AsyncIterator<unknown>,
  masker: ReturnType<typeof createWindowMasker>,
  decoder: ReturnType<typeof byteDecoder>,
): LateInput {
  async function* chunks(): AsyncGenerator<string> {
    try {
      for (let r = await first; !r.done; r = await reader.next()) {
        const masked = masker.push(decoder.write(Buffer.from(r.value as Uint8Array)));
        if (masked) yield masked;
      }
      const tail = masker.push(decoder.end());
      if (tail) yield tail;
    } catch {
      // A read error ends it: what was read is still masked and forwarded.
    }
    const rest = masker.end();
    if (rest) yield rest;
  }
  return { chunks: chunks(), stop: () => process.stdin.destroy() };
}

async function runPty(argv: string[], cwd: string, env: NodeJS.ProcessEnv, redact: (text: string) => string): Promise<number> {
  const { stdin, stdout } = process;
  const filter = createPasteFilter({ redact });
  const id = randomBytes(16).toString("hex");
  // Claude Code puts a held-back prompt back in its input box, every line of
  // it; Codex clears its own. An unknown command may be either.
  const erase = agentsOfCommand(argv[0]!).includes("claude-code");
  const wasRaw = stdin.isRaw;
  let fail: (err: unknown) => void;
  const failed = new Promise<never>((_resolve, reject) => {
    fail = reject;
  });
  // An I/O error from an event callback must unwind the same cleanup as a
  // rejected child exit, not crash while the user's terminal is still raw.
  const guard = (fn: () => void) => {
    try {
      fn();
    } catch (err) {
      fail(err);
    }
  };
  let terminal: Terminal;
  // The automatic resend never decides whether the agent starts: when no
  // directory can take its signal, the agent runs without it (a held-back
  // prompt then waits for `go`, typed by the user).
  let watcher: Pick<ReturnType<typeof watchPendingPrompt>, "userInput" | "stop">;
  let automatic = true;
  try {
    watcher = watchPendingPrompt(id, (data) => guard(() => terminal.write(data)), undefined, undefined, undefined, { erase });
  } catch {
    automatic = false;
    watcher = { userInput() {}, stop() {} };
    process.stderr.write(
      "secretgate run: a held-back prompt will not be resent automatically (secretgate's home cannot be written): type `go` to send its masked copy\n",
    );
  }
  let proc: PtyProcess;
  try {
    proc = Bun!.spawn(privateCodexArgv(argv, undefined, env), {
      cwd,
      env: { ...env, SECRETGATE_RUN: "1", ...(automatic ? { SECRETGATE_RUN_ID: id } : {}) },
      terminal: {
        cols: stdout.columns || 80,
        rows: stdout.rows || 24,
        data(_terminal, bytes) {
          stdout.write(bytes);
        },
      },
    });
    terminal = proc.terminal;
  } catch (err) {
    watcher.stop();
    throw err;
  }
  let releaseTimer: ReturnType<typeof setTimeout> | undefined;
  let pasteTimer: ReturnType<typeof setTimeout> | undefined;
  let wakeTimers: Array<ReturnType<typeof setTimeout>> = [];
  let lastKeys = "";
  const schedulePasteTimeout = () => {
    if (filter.inPaste) {
      pasteTimer = setTimeout(
        () =>
          guard(() => {
            const out = filter.expire();
            if (out) terminal.write(out);
          }),
        PASTE_IDLE_MS,
      );
    }
  };
  const send = (chunk: string) =>
    guard(() => {
      clearTimeout(releaseTimer);
      clearTimeout(pasteTimer);
      const out = filter.push(chunk);
      // Focus, mouse and reply bytes the terminal sends are not typing: they
      // neither leave a draft nor cancel a resend on its way.
      if (filter.userInput) watcher.userInput(filter.userEnter);
      schedulePasteTimeout();
      if (out) terminal.write(out);
      // An agent that suspends itself on Ctrl-Z hands the terminal back and
      // waits for `fg`, and no shell stands above it here to run one: it is
      // woken up at once, rather than left frozen.
      // (The key may come with others, or cut in two.)
      const keys = lastKeys + out.replace(PASTED, "");
      const suspends = CTRL_Z.test(keys);
      lastKeys = suspends ? "" : keys.slice(1 - CTRL_Z_LENGTH);
      if (suspends) {
        for (const t of wakeTimers) clearTimeout(t);
        wakeTimers = WAKE_MS.map((ms) => setTimeout(() => guard(() => proc.kill("SIGCONT")), ms));
      }
      if (filter.releaseDelay !== undefined) {
        releaseTimer = setTimeout(
          () =>
            guard(() => {
              const held = filter.release();
              if (held) terminal.write(held);
            }),
          filter.releaseDelay,
        );
      }
    });
  const resize = () => guard(() => terminal.resize(stdout.columns || 80, stdout.rows || 24));
  let shutdown: ReturnType<typeof setTimeout> | undefined;
  let disconnected: () => void;
  const closed = new Promise<number>((resolve) => {
    disconnected = () => resolve(137);
  });
  const stop = (signal: NodeJS.Signals) => {
    if (shutdown) return;
    // A Node bundle may be supervising this Bun wrapper with its own
    // two-second deadline. Kill the agent before that outer deadline.
    shutdown = setTimeout(() => {
      guard(() => {
        try {
          proc.kill("SIGKILL");
        } finally {
          disconnected();
        }
      });
    }, SHUTDOWN_MS - 100);
    proc.kill(signal);
  };
  const terminate = () => guard(() => stop("SIGTERM"));
  const hangup = () => guard(() => stop("SIGHUP"));
  const flush = () => {
    const out = filter.flush();
    if (out) terminal.write(out);
  };
  const end = hangup;
  try {
    stdin.setRawMode(true);
    stdin.setEncoding("utf8");
    stdin.on("error", fail!);
    stdin.on("data", send);
    stdin.on("end", end);
    stdin.on("close", end);
    stdout.on("resize", resize);
    process.on("SIGTERM", terminate);
    process.on("SIGHUP", hangup);
    return exitStatus(await Promise.race([proc.exited, failed, closed]), proc.signalCode);
  } catch (err) {
    stop("SIGTERM");
    await Promise.race([proc.exited, closed]);
    throw err;
  } finally {
    clearTimeout(shutdown);
    clearTimeout(releaseTimer);
    clearTimeout(pasteTimer);
    for (const t of wakeTimers) clearTimeout(t);
    try {
      watcher.stop();
    } catch {
      // Cleanup must not prevent restoring the terminal.
    }
    stdin.off("error", fail!);
    stdin.off("data", send);
    stdin.off("end", end);
    stdin.off("close", end);
    stdout.off("resize", resize);
    process.off("SIGTERM", terminate);
    process.off("SIGHUP", hangup);
    stdin.pause();
    try {
      stdin.setRawMode(wasRaw);
    } finally {
      try {
        if (!shutdown) flush();
      } catch {
        // The child may already have closed its end of the terminal.
      } finally {
        terminal.close();
      }
    }
  }
}

// The agent has exited, and with it anything it would still append: one last
// pass over its prompt history, unless secretgate is paused here. It runs in
// the background, detached: the user's shell comes back at once, and a pass
// that waits on other sessions' queued transcripts waits on its own. The files
// are the CHILD's (`--env CODEX_HOME=…` moves them): the pass gets its env.
function scrubAfterExit(cwd: string, env: NodeJS.ProcessEnv): void {
  try {
    if (!disableState({ cwd }).disabled) requestBackgroundScrub(cwd, env);
  } catch {
    // Housekeeping: the next hook or `secretgate scrub-history` retries.
  }
}

// One argument, masked alone: a fixed marker stands in for a value the vault
// cannot record, a note for what cannot be scanned in time.
function maskArgument(arg: string, cwd: string): string {
  let allowlist: UserAllowlist | undefined;
  try {
    if (disableState({ cwd }).disabled) return arg;
    allowlist = loadConfig(cwd).allowlist;
  } catch {
    // Masked with no allowlist: more is masked, nothing is let through.
  }
  try {
    const vault = new MarkerFallbackVault();
    try {
      return redactText(arg, vault, "run:argv", { allowlist, deadlineMs: SCAN_DEADLINE_MS }).text;
    } catch {
      // Too long, or too slow, for one pass.
    }
    const r = redactTextWindowed(arg, vault, "run:argv", { allowlist }, performance.now() + WINDOWED_DEADLINE_MS);
    return r.withheld ? r.text + "[secretgate: the rest of this argument could not be scanned in time and was left out]" : r.text;
  } catch {
    return `[secretgate: ${arg.length} characters that could not be masked were left out]`;
  }
}

export async function runWrapped(argv: string[], io: Io): Promise<number> {
  const env = { ...process.env };
  // A run inside a wrapped session (the agent's shell tool runs `claude -p`
  // through the shell alias) is not that session: its hooks must not signal
  // the outer wrapper, which would type `go` into the user's input box. Only
  // a terminal run sets its own id, for the watcher it starts.
  delete env.SECRETGATE_RUN_ID;
  let i = 0;
  while (argv[i] === "--env") {
    const assignment = argv[i + 1];
    if (!assignment || !/^[A-Za-z_][A-Za-z0-9_]*=/.test(assignment)) {
      io.stderr("secretgate run: --env requires NAME=value\n");
      return 2;
    }
    const eq = assignment.indexOf("=");
    const name = assignment.slice(0, eq);
    if (name.startsWith("SECRETGATE_")) {
      io.stderr("secretgate run: --env cannot set reserved SECRETGATE_* names\n");
      return 2;
    }
    env[name] = assignment.slice(eq + 1);
    i += 2;
  }
  if (argv[i] === "--") i++;
  const [cmd, ...args] = argv.slice(i);
  if (!cmd) {
    io.stderr("Usage: secretgate run [--env NAME=value]… [--] <command> [args…]\n");
    return 2;
  }
  const cwd = process.cwd();
  const exited = (code: number): number => {
    scrubAfterExit(cwd, env);
    return code;
  };
  const tty = !io.stdin && process.stdin.isTTY && process.stdout.isTTY;
  if (tty && typeof Bun === "undefined") {
    const bun = findBun();
    const context = currentContext();
    // The Bun process this hands over to does the final pass itself.
    if (bun && selfForm(context.modulePath) === "bundle") return plain(bun, [context.modulePath, "run", ...argv], io, process.env);
  }

  // A vault that fails (a missing or unreadable key, a held lock) masks with
  // markers: a paste or piped input with a secret in it is masked, never dropped whole.
  const vault = new MarkerFallbackVault();
  const redact = (text: string, source: string) =>
    disableState({ cwd }).disabled
      ? { text, replaced: [], findings: [] }
      : (source === "run:paste" ? redactTextSafely : redactText)(text, vault, source, { allowlist: loadConfig(cwd).allowlist, deadlineMs: SCAN_DEADLINE_MS });
  // A paste or piped input is never dropped. What one pass of the rules does
  // not cover in time is scanned in smaller windows; what even those leave
  // unscanned is left out, a note in its place: never forwarded as it came.
  let leftOut = false;
  const mask = (text: string, source: string): string => {
    try {
      return redact(text, source).text;
    } catch {
      // Too long, or too slow, for one pass.
    }
    try {
      const r = redactTextWindowed(text, vault, source, { allowlist: loadConfig(cwd).allowlist }, performance.now() + WINDOWED_DEADLINE_MS);
      if (!r.withheld) return r.text;
      leftOut = true;
      return r.text + "\n[secretgate: the rest of this input could not be scanned in time and was left out]\n";
    } catch {
      leftOut = true;
      return `[secretgate: ${text.length} characters that could not be masked were left out]`;
    }
  };
  // Each argument is masked where a finding covers it, its boundaries kept
  // (newlines inside one included). A secret split over several arguments
  // (`claude $(cat key)`) becomes one placeholder, in the argument it starts
  // in; what it covers of the next ones is dropped. Then the joined result is
  // checked again, in case a replacement needed another round.
  let masked = args;
  let count = 0;
  let split = false;
  try {
    for (let round = 0; ; round++) {
      const result = redact(masked.join("\n"), "run:argv");
      if (!result.findings.length) break;
      if (round >= 3) throw new Error("argv redaction did not settle");
      const applied = new Set<number>();
      let offset = 0;
      let index = 0;
      masked = masked.map((arg) => {
        let at = 0;
        const parts: string[] = [];
        while (index < result.findings.length && result.findings[index]!.end <= offset) index++;
        for (let j = index; j < result.findings.length; j++) {
          const f = result.findings[j]!;
          if (f.start >= offset + arg.length) break;
          const start = Math.max(0, f.start - offset);
          const end = Math.min(arg.length, f.end - offset);
          if (start >= end) continue;
          if (applied.has(j)) split = true;
          parts.push(arg.slice(at, start), applied.has(j) ? "" : result.replaced[j]!.placeholder);
          applied.add(j);
          at = end;
        }
        parts.push(arg.slice(at));
        offset += arg.length + 1;
        return parts.join("");
      });
      count += applied.size;
      if (masked.join("\n") === result.text) break;
    }
  } catch {
    // The scan as a whole failed (the vault, the deadline): each argument is
    // masked on its own, never refused, and never passed on as it came.
    masked = args.map((arg) => maskArgument(arg, cwd));
    count = 0;
    split = false;
    io.stderr("secretgate run: the arguments could not be scanned together; each was masked on its own\n");
  }
  if (split) io.stderr("secretgate run: a secret spanned several arguments; it was masked as one placeholder, in the first\n");
  if (count) io.stderr(`secretgate run: masked ${count} secret(s) in arguments\n`);

  if (!tty) {
    let input: string | LateInput | undefined;
    if ((io.stdin || !process.stdin.isTTY) && !machineProtocol(cmd, args)) {
      const read = await maskStdin(io, (text) => mask(text, "run:stdin"));
      input = read.late ?? read.text;
      if (!read.complete) io.stderr("secretgate run: stdin could not be read to its end; forwarding what was read\n");
      if (leftOut) io.stderr("secretgate run: part of stdin could not be scanned and was left out\n");
    }
    const status = await plain(cmd, masked, io, env, input);
    if (typeof input === "object" && leftOut) io.stderr("secretgate run: part of stdin could not be scanned and was left out\n");
    return exited(status);
  }
  if (typeof Bun !== "undefined" && typeof Bun.spawn === "function") {
    try {
      return exited(await runPty([cmd, ...masked], cwd, env, (text) => mask(text, "run:paste")));
    } catch (err) {
      return spawnFailure(err, io);
    }
  }
  if (process.env.SECRETGATE_RUN_UNPROTECTED !== "1") {
    io.stderr("secretgate run: paste masking needs the secretgate binary or bun; install it or run the agent directly\n");
    return 1;
  }
  return exited(await plain(cmd, masked, io, env));
}
