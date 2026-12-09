import { randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { basename } from "node:path";
import { constants } from "node:os";
import type { Io } from "../cli.js";
import { loadConfig } from "../config.js";
import { disableState } from "../disable.js";
import { SCAN_DEADLINE_MS } from "../hooks/scan-budget.js";
import { redactText } from "../redact.js";
import { Vault } from "../vault/vault.js";
import { privateCodexArgv } from "./codex.js";
import { createPasteFilter, DISCARD_IDLE_MS, PASTE_IDLE_MS } from "./paste-filter.js";
import { currentContext, findBun, selfForm } from "../self.js";
const SCAN_CAP = 4 * 1024 * 1024;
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

function plain(cmd: string, args: string[], io: Io, env: NodeJS.ProcessEnv, input?: string): Promise<number> {
  return new Promise((resolve) => {
    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(cmd, args, { env, stdio: [input === undefined ? "inherit" : "pipe", "inherit", "inherit"] });
    } catch (err) {
      resolve(spawnFailure(err, io));
      return;
    }
    const signals: NodeJS.Signals[] = ["SIGTERM", "SIGHUP", ...(!process.stdin.isTTY ? ["SIGINT" as const] : [])];
    const handlers = signals.map((signal) => () => child.kill(signal));
    signals.forEach((signal, i) => {
      process.on(signal, handlers[i]!);
    });
    const cleanup = () =>
      signals.forEach((signal, i) => {
        process.off(signal, handlers[i]!);
      });
    child.on("error", (err) => {
      cleanup();
      resolve(spawnFailure(err, io));
    });
    child.on("close", (code, signal) => {
      cleanup();
      resolve(exitStatus(code, signal));
    });
    if (input !== undefined) {
      child.stdin?.on("error", () => {});
      child.stdin?.end(input);
    }
  });
}

export function machineProtocol(cmd: string, args: string[]): boolean {
  const name = basename(cmd).replace(/\.exe$/, "");
  const separator = args.indexOf("--");
  const options = separator === -1 ? args : args.slice(0, separator);
  if (name === "claude")
    return options.some((arg, i) => arg === "--input-format=stream-json" || (arg === "--input-format" && options[i + 1] === "stream-json"));
  if (!/^(codex|opencode)$/.test(name)) return false;
  // Global options can precede the subcommand; do not mistake a prompt
  // passed to an ordinary subcommand for a machine-protocol mode.
  const valued = new Set([
    "-c",
    "--config",
    "-m",
    "--model",
    "-p",
    "--profile",
    "-C",
    "--cd",
    "--sandbox",
    "-s",
    "-a",
    "--ask-for-approval",
    "--remote",
    "--log-level",
    "--port",
    "--hostname",
  ]);
  let i = 0;
  while (args[i]?.startsWith("-")) {
    if (args[i] === "--") return false;
    i += valued.has(args[i]!) ? 2 : 1;
  }
  return /^(app-server|mcp|mcp-server|acp)$/.test(args[i] ?? "");
}

async function readInput(io: Io): Promise<string> {
  if (io.stdin) {
    const text = await io.stdin();
    if (Buffer.byteLength(text) > SCAN_CAP) throw new Error("stdin too large");
    return text;
  }
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    const bytes = Buffer.from(chunk);
    size += bytes.length;
    if (size > SCAN_CAP) throw new Error("stdin too large");
    chunks.push(bytes);
  }
  return Buffer.concat(chunks).toString("utf8");
}

async function runPty(argv: string[], cwd: string, env: NodeJS.ProcessEnv, redact: (text: string) => string): Promise<number> {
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
  const watcher = watchPendingPrompt(id, (data) => guard(() => terminal.write(data)));
  let proc: PtyProcess;
  try {
    proc = Bun!.spawn(privateCodexArgv(argv, undefined, env), {
      cwd,
      env: { ...env, SECRETGATE_RUN: "1", SECRETGATE_RUN_ID: id },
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
  const schedulePasteTimeout = () => {
    if (filter.inPaste || filter.discarding) {
      pasteTimer = setTimeout(
        () =>
          guard(() => {
            const out = filter.expire();
            if (out) terminal.write(out);
            schedulePasteTimeout();
          }),
        filter.inPaste ? PASTE_IDLE_MS : DISCARD_IDLE_MS,
      );
    }
  };
  const send = (chunk: string) =>
    guard(() => {
      clearTimeout(releaseTimer);
      clearTimeout(pasteTimer);
      const out = filter.push(chunk);
      watcher.userInput(filter.userEnter);
      schedulePasteTimeout();
      if (out) terminal.write(out);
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
  const terminate = () => proc.kill("SIGTERM");
  let disconnected: () => void;
  const closed = new Promise<number>((resolve) => {
    disconnected = () => resolve(129);
  });
  let hungUp = false;
  const hangup = () => {
    if (hungUp) return;
    hungUp = true;
    try {
      proc.kill("SIGHUP");
    } finally {
      terminal.close();
      disconnected();
    }
  };
  const flush = () => {
    const out = filter.flush();
    if (out) terminal.write(out);
  };
  const end = () => guard(hangup);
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
    proc.kill("SIGTERM");
    throw err;
  } finally {
    clearTimeout(releaseTimer);
    clearTimeout(pasteTimer);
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
        if (!hungUp) flush();
      } catch {
        // The child may already have closed its end of the terminal.
      } finally {
        if (!hungUp) terminal.close();
      }
    }
  }
}

export async function runWrapped(argv: string[], io: Io): Promise<number> {
  const env = { ...process.env };
  let i = 0;
  while (argv[i] === "--env") {
    const assignment = argv[i + 1];
    if (!assignment || !/^[A-Za-z_][A-Za-z0-9_]*=/.test(assignment)) {
      io.stderr("secretgate run: --env requires NAME=value\n");
      return 2;
    }
    const eq = assignment.indexOf("=");
    env[assignment.slice(0, eq)] = assignment.slice(eq + 1);
    i += 2;
  }
  if (argv[i] === "--") i++;
  const [cmd, ...args] = argv.slice(i);
  if (!cmd) {
    io.stderr("Usage: secretgate run [--env NAME=value]… [--] <command> [args…]\n");
    return 2;
  }
  const cwd = process.cwd();
  const protocol = machineProtocol(cmd, args);
  const tty = !protocol && !io.stdin && process.stdin.isTTY && process.stdout.isTTY;
  if (tty && typeof Bun === "undefined") {
    const bun = findBun();
    const context = currentContext();
    if (bun && selfForm(context.modulePath) === "bundle") return plain(bun, [context.modulePath, "run", ...argv], io, process.env);
  }

  const vault = new Vault();
  const redact = (text: string, source: string) =>
    disableState({ cwd }).disabled
      ? { text, replaced: [], findings: [] }
      : redactText(text, vault, source, { allowlist: loadConfig(cwd).allowlist, deadlineMs: SCAN_DEADLINE_MS });
  let masked: string[];
  try {
    masked = args;
    let count = 0;
    // Preserve the argv boundaries, including embedded newlines in an arg.
    // Apply each round's spans to the original arguments, then verify the
    // joined result if a replacement crossed a boundary or needed a new round.
    for (let round = 0; ; round++) {
      const result = redact(masked.join("\n"), "run:argv");
      if (!result.findings.length) break;
      if (round >= 3) throw new Error("argv redaction did not settle");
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
          parts.push(arg.slice(at, start), result.replaced[j]!.placeholder);
          at = end;
          count++;
        }
        parts.push(arg.slice(at));
        offset += arg.length + 1;
        return parts.join("");
      });
      if (masked.join("\n") === result.text) break;
    }
    if (count) io.stderr(`secretgate run: masked ${count} secret(s) in arguments\n`);
  } catch {
    io.stderr("secretgate run: could not scan arguments — command not started\n");
    return 1;
  }

  if (!tty) {
    let input: string | undefined;
    if (!protocol && (io.stdin || !process.stdin.isTTY)) {
      try {
        input = redact(await readInput(io), "run:stdin").text;
      } catch {
        io.stderr("secretgate run: dropped unscannable stdin\n");
        input = "";
      }
    }
    return plain(cmd, masked, io, env, input);
  }
  if (typeof Bun !== "undefined" && typeof Bun.spawn === "function") {
    try {
      return await runPty([cmd, ...masked], cwd, env, (text) => redact(text, "run:paste").text);
    } catch (err) {
      return spawnFailure(err, io);
    }
  }
  if (process.env.SECRETGATE_RUN_UNPROTECTED !== "1") {
    io.stderr("secretgate run: paste masking needs the secretgate binary or bun; install it or run the agent directly\n");
    return 1;
  }
  return plain(cmd, masked, io, env);
}
