import { randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { constants } from "node:os";
import { StringDecoder } from "node:string_decoder";
import type { Io } from "../cli.js";
import { loadConfig } from "../config.js";
import { disableState } from "../disable.js";
import { agentsOfCommand, historyScrubDisabled, scrubHistory } from "../history/agents.js";
import { SCAN_DEADLINE_MS } from "../hooks/scan-budget.js";
import { redactText, redactTextSafely, redactTextWindowed } from "../redact.js";
import { Vault } from "../vault/vault.js";
import { privateCodexArgv } from "./codex.js";
import { createPasteFilter, PASTE_IDLE_MS } from "./paste-filter.js";
import { currentContext, findBun, selfForm } from "../self.js";
import { watchPendingPrompt } from "./signal.js";
import { createWindowMasker } from "./windows.js";

const SHUTDOWN_MS = 2000;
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
    };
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

// Union of the Codex and OpenCode value-taking options, including for aliases.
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

// Piped stdin, read to EOF and masked a window at a time as it comes. A read
// error ends it: what was read is still masked and forwarded.
async function maskStdin(io: Io, mask: (text: string) => string): Promise<{ text: string; complete: boolean }> {
  const masker = createWindowMasker(mask);
  const out: string[] = [];
  let complete = true;
  try {
    if (io.stdin) out.push(masker.push(await io.stdin()));
    else {
      const decoder = new StringDecoder("utf8");
      for await (const chunk of process.stdin) out.push(masker.push(decoder.write(Buffer.from(chunk))));
      out.push(masker.push(decoder.end()));
    }
  } catch {
    complete = false;
  }
  out.push(masker.end());
  return { text: out.join(""), complete };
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
  const watcher = watchPendingPrompt(id, (data) => guard(() => terminal.write(data)), undefined, undefined, undefined, { erase });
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

// Time the final history pass may add to the agent's exit.
const EXIT_SCRUB_BUDGET_MS = 2000;

// The agent has exited, and with it anything it would still append: one last
// pass over its prompt history, unless secretgate is paused here. The files
// are the CHILD's (`--env CODEX_HOME=…` moves them); a scrubber already at
// work takes them over through the lock's queue.
function scrubAfterExit(cmd: string, cwd: string, env: NodeJS.ProcessEnv): void {
  try {
    if (!disableState({ cwd }).disabled && !historyScrubDisabled(env)) scrubHistory(agentsOfCommand(cmd), { budgetMs: EXIT_SCRUB_BUDGET_MS }, env);
  } catch {
    // Housekeeping: the next hook or `secretgate scrub-history` retries.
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
    scrubAfterExit(cmd, cwd, env);
    return code;
  };
  const tty = !io.stdin && process.stdin.isTTY && process.stdout.isTTY;
  if (tty && typeof Bun === "undefined") {
    const bun = findBun();
    const context = currentContext();
    // The Bun process this hands over to does the final pass itself.
    if (bun && selfForm(context.modulePath) === "bundle") return plain(bun, [context.modulePath, "run", ...argv], io, process.env);
  }

  const vault = new Vault();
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
  let masked: string[];
  try {
    masked = args;
    let count = 0;
    // Preserve the argv boundaries, including embedded newlines in an arg.
    // Apply each round's spans to the original arguments, then verify the
    // joined result if a replacement needed a new round. Cross-argument
    // findings cannot be mapped back without changing the argument structure.
    for (let round = 0; ; round++) {
      const result = redact(masked.join("\n"), "run:argv");
      if (!result.findings.length) break;
      if (round >= 3) throw new Error("argv redaction did not settle");
      let boundary = 0;
      let finding = 0;
      for (const arg of masked.slice(0, -1)) {
        boundary += arg.length;
        while (result.findings[finding] && result.findings[finding]!.end <= boundary) finding++;
        const f = result.findings[finding];
        if (f && f.start <= boundary) {
          io.stderr("secretgate run: a secret spans several arguments; pass it as one argument or via a file\n");
          return 1;
        }
        boundary++;
      }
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
    if ((io.stdin || !process.stdin.isTTY) && !machineProtocol(cmd, args)) {
      const read = await maskStdin(io, (text) => mask(text, "run:stdin"));
      input = read.text;
      if (!read.complete) io.stderr("secretgate run: stdin could not be read to its end; forwarding what was read\n");
      if (leftOut) io.stderr("secretgate run: part of stdin could not be scanned and was left out\n");
    }
    return exited(await plain(cmd, masked, io, env, input));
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
