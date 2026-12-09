import { randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { constants } from "node:os";
import type { Io } from "../cli.js";
import { loadConfig } from "../config.js";
import { disableState } from "../disable.js";
import { SCAN_DEADLINE_MS } from "../hooks/scan-budget.js";
import { redactText } from "../redact.js";
import { Vault } from "../vault/vault.js";
import { privateCodexArgv } from "./codex.js";
import { createPasteFilter, MAX_PASTE } from "./paste-filter.js";
import { watchPendingPrompt } from "./signal.js";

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

function plain(cmd: string, args: string[], io: Io, input?: string): Promise<number> {
  return new Promise((resolve) => {
    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(cmd, args, { stdio: [input === undefined ? "inherit" : "pipe", "inherit", "inherit"] });
    } catch (err) {
      resolve(spawnFailure(err, io));
      return;
    }
    child.on("error", (err) => resolve(spawnFailure(err, io)));
    child.on("close", (code, signal) => resolve(exitStatus(code, signal)));
    if (input !== undefined) {
      // A child may exit without reading stdin (including on spawn failure).
      child.stdin?.on("error", () => {});
      child.stdin?.end(input);
    }
  });
}

async function readStdin(io: Io): Promise<string> {
  if (io.stdin) {
    const text = await io.stdin();
    if (Buffer.byteLength(text) > MAX_PASTE) throw new Error("stdin too large");
    return text;
  }
  process.stdin.setEncoding("utf8");
  let size = 0;
  const parts: string[] = [];
  for await (const chunk of process.stdin) {
    size += Buffer.byteLength(chunk);
    if (size > MAX_PASTE) throw new Error("stdin too large");
    parts.push(chunk);
  }
  return parts.join("");
}

async function runPty(argv: string[], cwd: string, redact: (text: string) => string): Promise<number> {
  const { stdin, stdout } = process;
  const filter = createPasteFilter({ redact });
  const id = randomBytes(16).toString("hex");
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
  const stopWatching = watchPendingPrompt(id, (data) => guard(() => terminal.write(data)));
  let proc: PtyProcess;
  try {
    proc = Bun!.spawn(privateCodexArgv(argv), {
      cwd,
      env: { ...process.env, SECRETGATE_RUN: "1", SECRETGATE_RUN_ID: id },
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
    stopWatching();
    throw err;
  }
  let releaseTimer: ReturnType<typeof setTimeout> | undefined;
  const send = (chunk: string) =>
    guard(() => {
      clearTimeout(releaseTimer);
      const out = filter.push(chunk);
      if (out) terminal.write(out);
      if (filter.hasHeldBytes) {
        releaseTimer = setTimeout(
          () =>
            guard(() => {
              const held = filter.release();
              if (held) terminal.write(held);
            }),
          15,
        );
      }
    });
  const resize = () => guard(() => terminal.resize(stdout.columns || 80, stdout.rows || 24));
  const terminate = () => proc.kill("SIGTERM");
  const hangup = () => proc.kill("SIGHUP");
  const flush = () => {
    const out = filter.flush();
    if (out) terminal.write(out);
  };
  const end = () => guard(flush);
  try {
    stdin.setRawMode(true);
    stdin.setEncoding("utf8");
    stdin.on("error", fail!);
    stdin.on("data", send);
    stdin.on("end", end);
    stdout.on("resize", resize);
    process.on("SIGTERM", terminate);
    process.on("SIGHUP", hangup);
    return exitStatus(await Promise.race([proc.exited, failed]), proc.signalCode);
  } catch (err) {
    proc.kill("SIGTERM");
    throw err;
  } finally {
    clearTimeout(releaseTimer);
    try {
      stopWatching();
    } catch {
      // Cleanup must not prevent restoring the terminal.
    }
    stdin.off("error", fail!);
    stdin.off("data", send);
    stdin.off("end", end);
    stdout.off("resize", resize);
    process.off("SIGTERM", terminate);
    process.off("SIGHUP", hangup);
    stdin.pause();
    try {
      stdin.setRawMode(wasRaw);
    } finally {
      try {
        flush();
      } catch {
        // The child may already have closed its end of the terminal.
      } finally {
        terminal.close();
      }
    }
  }
}

export async function runWrapped(argv: string[], io: Io): Promise<number> {
  const [cmd, ...args] = argv[0] === "--" ? argv.slice(1) : argv;
  if (!cmd) {
    io.stderr("Usage: secretgate run [--] <command> [args…]\n");
    return 2;
  }
  const cwd = process.cwd();
  if (disableState({ cwd }).disabled) return plain(cmd, args, io);

  const vault = new Vault();
  const redact = (text: string, source: string) => redactText(text, vault, source, { allowlist: loadConfig(cwd).allowlist, deadlineMs: SCAN_DEADLINE_MS });
  let masked: string[];
  let input: string | undefined;
  try {
    let count = 0;
    masked = args.map((arg) => {
      const result = redact(arg, "run:argv");
      count += result.replaced.length;
      return result.text;
    });
    if (count) io.stderr(`secretgate run: masked ${count} secret(s) in arguments\n`);
    if (io.stdin || !process.stdin.isTTY) input = redact(await readStdin(io), "run:stdin").text;
  } catch {
    io.stderr("secretgate run: could not scan arguments or stdin — command not started\n");
    return 1;
  }

  if (input !== undefined) return plain(cmd, masked, io, input);
  if (typeof Bun !== "undefined" && typeof Bun.spawn === "function") {
    try {
      return await runPty([cmd, ...masked], cwd, (text) => redact(text, "run:paste").text);
    } catch (err) {
      return spawnFailure(err, io);
    }
  }
  io.stderr(`secretgate run: paste masking needs the secretgate binary (Bun); running ${cmd} unprotected at paste time — the prompt hooks still apply\n`);
  return plain(cmd, masked, io);
}
