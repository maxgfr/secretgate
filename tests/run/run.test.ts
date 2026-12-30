import { execFile, spawn, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { constants, tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setTrust } from "../../src/config.js";
import { addPause } from "../../src/disable.js";
import { BACKGROUND_SCRUB_BUDGET_MS, HISTORY_AGENTS, requestBackgroundScrub, scrubHistory, scrubLockDir, setScrubSpawner } from "../../src/history/agents.js";
import { UNRESTORABLE_MARKER } from "../../src/mask-stream.js";
import { privateCodexArgv } from "../../src/run/codex.js";
import { homeFallbackDir } from "../../src/fallback-dir.js";
import { machineProtocol, runWrapped } from "../../src/run/run.js";
import { Vault } from "../../src/vault/vault.js";
import { FAKE } from "../fixtures/fake-tokens.js";
import { setNestedCheck } from "../../src/run/signal.js";

// The runner's own process tree is no agent's: under a launcher that starts a
// new process group (`timeout`), the hook would look like a nested headless
// agent's and never signal the resend.
setNestedCheck(() => false);

let home: string;
let output: string;
const echo = (file: string, read: boolean) => [
  process.execPath,
  "-e",
  `const fs = require("node:fs"); fs.writeFileSync(process.argv[1], JSON.stringify({args: process.argv.slice(2), input: ${read ? 'fs.readFileSync(0, "utf8")' : '""'}}))`,
  file,
];
const capture = (stdin = "") => ({ stdout: vi.fn(), stderr: vi.fn(), stdin: async () => stdin });

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "secretgate-run-"));
  output = join(home, "child.json");
  vi.stubEnv("SECRETGATE_HOME", home);
  vi.stubEnv("SECRETGATE_DISABLE", "0");
});
afterEach(() => {
  vi.unstubAllEnvs();
  rmSync(home, { recursive: true, force: true });
});

describe("run", () => {
  it("uses a private Codex app server when the installed CLI supports it", () => {
    const supported = vi.fn(() => true);
    expect(privateCodexArgv(["/opt/bin/codex", "--model", "test"], supported)).toEqual(["/opt/bin/codex", "--no-daemon", "--model", "test"]);
    expect(privateCodexArgv(["codex", "--no-daemon"], supported)).toEqual(["codex", "--no-daemon"]);
    expect(privateCodexArgv(["codex", "--remote", "unix://socket"], supported)).toEqual(["codex", "--remote", "unix://socket"]);
    expect(privateCodexArgv(["claude"], supported)).toEqual(["claude"]);
    expect(supported).toHaveBeenCalledOnce();
    expect(privateCodexArgv(["codex"], () => false)).toEqual(["codex"]);
  });

  it("masks arguments and stdin before spawning a real child", async () => {
    const io = capture(`token=${FAKE.githubPat}\n`);
    expect(await runWrapped(["--", ...echo(output, true), FAKE.githubPat, "plain"], io)).toBe(0);
    const child = JSON.parse(readFileSync(output, "utf8"));
    expect(child.args[0]).toMatch(/^SECRETGATE_[0-9a-f]{12,16}$/);
    expect(child.args[1]).toBe("plain");
    expect(child.input).toBe(`token=${child.args[0]}\n`);
    expect(new Vault().secretFor(child.args[0])).toBe(FAKE.githubPat);
    expect(new Vault().list()[0]?.sources).toEqual(["run:argv", "run:stdin"]);
    expect(io.stderr).toHaveBeenCalledExactlyOnceWith("secretgate run: masked 1 secret(s) in arguments\n");
  });

  it.each(["env", "path"])("leaves arguments untouched when disabled by %s", async (scope) => {
    if (scope === "env") vi.stubEnv("SECRETGATE_DISABLE", "1");
    else addPause({ scope: "path", target: process.cwd(), minutes: null });
    const io = capture();
    expect(await runWrapped([...echo(output, false), FAKE.githubPat], io)).toBe(0);
    expect(JSON.parse(readFileSync(output, "utf8")).args).toEqual([FAKE.githubPat]);
    expect(new Vault().list()).toEqual([]);
    expect(io.stderr).not.toHaveBeenCalled();
  });

  it("ignores a session-specific pause because it precedes the agent session", async () => {
    addPause({ scope: "session", target: "s1", minutes: null, cwd: process.cwd() });
    const io = capture();
    expect(await runWrapped([...echo(output, true), FAKE.githubPat], io)).toBe(0);
    expect(JSON.parse(readFileSync(output, "utf8")).args[0]).toMatch(/^SECRETGATE_/);
  });

  it("masks stdin past one window, a window at a time, and drops none of it", async () => {
    const filler = "a line of notes\n".repeat(300_000);
    const input = `token=${FAKE.githubPat}\n${filler}token=${FAKE.githubPat}\n${filler}`;
    expect(input.length).toBeGreaterThan(8 * 1024 * 1024);
    const io = capture(input);
    expect(await runWrapped(echo(output, true), io)).toBe(0);
    const forwarded: string = JSON.parse(readFileSync(output, "utf8")).input;
    expect(forwarded).not.toContain(FAKE.githubPat);
    expect(forwarded.match(/SECRETGATE_[0-9a-f]{12,16}/g)).toHaveLength(2);
    expect(forwarded.replace(/SECRETGATE_[0-9a-f]{12,16}/g, "")).toBe(input.replaceAll(FAKE.githubPat, ""));
    expect(io.stderr).not.toHaveBeenCalled();
  }, 60_000);

  it("reports a missing command and missing usage", async () => {
    const io = capture();
    expect(await runWrapped(["secretgate-missing-command-test"], io)).toBe(127);
    expect(io.stderr).toHaveBeenCalledWith(expect.stringContaining("command not found"));
    expect(await runWrapped(["--"], io)).toBe(2);
  });
});

const bundle = join(__dirname, "../../scripts/secretgate.mjs");
function realChild(script: string) {
  const child = spawn(process.execPath, [bundle, "run", "--", process.execPath, "-e", script], {
    stdio: "pipe",
    env: process.env,
    timeout: 30_000,
    killSignal: "SIGKILL",
  });
  let stdout = "";
  child.stdout.setEncoding("utf8").on("data", (chunk) => {
    stdout += chunk;
  });
  const exited = new Promise<number | null>((resolve) => child.on("close", resolve));
  return { child, exited, stdout: () => stdout };
}

it("buffers stdin until EOF", async () => {
  const { child, exited, stdout } = realChild('process.stdin.once("data", chunk => { console.log(chunk.toString()); process.exit(0); });');
  try {
    child.stdin.write("token=" + FAKE.githubPat + "\n");
    await new Promise((r) => setTimeout(r, 100));
    expect(stdout()).toBe("");
    child.stdin.end();
    await vi.waitFor(() => expect(stdout()).toMatch(/token=SECRETGATE_[a-f0-9]+/), { timeout: 3000 });
    expect(stdout()).not.toContain(FAKE.githubPat);
    expect(await exited).toBe(0);
  } finally {
    child.stdin.destroy();
    child.kill("SIGKILL");
  }
});

it("starts the command when piped stdin stays open and silent, and forwards what comes later, masked", async () => {
  const { child, exited, stdout } = realChild(
    'console.log("started"); let d = ""; process.stdin.on("data", c => { d += c; }).on("end", () => { console.log(d); process.exit(0); });',
  );
  try {
    // Nothing written, the pipe left open: the command starts all the same.
    await vi.waitFor(() => expect(stdout()).toBe("started\n"), { timeout: 6000, interval: 50 });
    child.stdin.write(`token=${FAKE.githubPat}\n`);
    child.stdin.end();
    await vi.waitFor(() => expect(stdout()).toMatch(/token=SECRETGATE_[a-f0-9]+/), { timeout: 3000 });
    expect(stdout()).not.toContain(FAKE.githubPat);
    expect(await exited).toBe(0);
  } finally {
    child.stdin.destroy();
    child.kill("SIGKILL");
  }
}, 15_000);

it("exits with the command even when its piped stdin never closes", async () => {
  const { child, exited, stdout } = realChild('console.log("done"); process.exit(3);');
  try {
    await vi.waitFor(() => expect(stdout()).toBe("done\n"), { timeout: 6000, interval: 50 });
    expect(await exited).toBe(3);
  } finally {
    child.stdin.destroy();
    child.kill("SIGKILL");
  }
}, 15_000);

it.each([
  ["claude", ["--input-format", "stream-json"]],
  ["claude", ["--input-format=stream-json"]],
  ["codex", ["--config", "test=true", "app-server"]],
  ["opencode", ["--log-level", "DEBUG", "acp"]],
  ...["codex", "opencode"].flatMap((agent) => ["app-server", "mcp", "mcp-server", "acp"].map((mode) => [agent, [mode]] as const)),
] as const)("passes protocol stdin unchanged for %s %j", (agent, args) => {
  expect(machineProtocol(agent, [...args])).toBe(true);
});

it.each([
  ["PGP", FAKE.privateKey.replaceAll("RSA PRIVATE KEY", "PGP PRIVATE KEY BLOCK")],
  ["Kubernetes", "apiVersion: v1\nkind: Secret\nmetadata:\n  name: demo\ndata:\n  secret: " + Buffer.from(FAKE.genericSecret).toString("base64")],
])("masks a whole %s document", async (_, input) => {
  expect(await runWrapped(echo(output, true), capture(input))).toBe(0);
  expect(JSON.parse(readFileSync(output, "utf8")).input).toContain("SECRETGATE_");
  expect(JSON.parse(readFileSync(output, "utf8")).input).not.toContain(
    input.includes("kind: Secret") ? Buffer.from(FAKE.genericSecret).toString("base64") : input.split("\n")[1],
  );
});

it("masks contextual copies across argument boundaries", async () => {
  expect(await runWrapped([...echo(output, false), "api_key=" + FAKE.genericSecret, "deploy with " + FAKE.genericSecret], capture())).toBe(0);
  const { args } = JSON.parse(readFileSync(output, "utf8"));
  expect(args[0]).toMatch(/^api_key=SECRETGATE_/);
  expect(args[1]).toBe("deploy with " + args[0].split("=")[1]);
});

it("passes literal alias environment assignments to the child", async () => {
  expect(
    await runWrapped(
      [
        "--env",
        "MODE={dev}",
        "--env",
        "OTHER=" + FAKE.githubPat,
        "--",
        process.execPath,
        "-e",
        `require("fs").writeFileSync(${JSON.stringify(output)}, JSON.stringify([process.env.MODE, process.env.OTHER]))`,
      ],
      capture(),
    ),
  ).toBe(0);
  expect(JSON.parse(readFileSync(output, "utf8"))).toEqual(["{dev}", FAKE.githubPat]);
});
it.each(["SIGTERM", "SIGHUP", "SIGINT"] as const)("forwards %s and waits for the plain child", async (signal) => {
  const { child, exited, stdout } = realChild(
    `process.on("${signal}", () => setTimeout(() => { console.log("child stopped"); process.exit(42); }, 100)); console.log("ready"); setInterval(() => {}, 1000);`,
  );
  try {
    child.stdin.end();
    await vi.waitFor(() => expect(stdout()).toContain("ready"), { timeout: 3000 });
    child.kill(signal);
    expect(await exited).toBe(42);
    expect(stdout()).toContain("child stopped");
  } finally {
    child.stdin.destroy();
    child.kill("SIGKILL");
  }
});

it.each([
  ["codex", ["--add-dir", ".", "app-server"]],
  ["codex-local", ["--add-dir", ".", "app-server"]],
  ["codex", ["-c", "k=v", "mcp-server"]],
  ["opencode", ["acp"]],
  ["claudfeine", ["-p", "--input-format", "stream-json"]],
  ["claude", ["--input-format=stream-json"]],
] as const)("does not wait for EOF or mask machine-protocol stdin for %s %j", async (name, args) => {
  const command = join(home, name);
  writeFileSync(command, `#!/bin/sh\nexec "${process.execPath}" -e 'process.stdin.once("data", b => { process.stdout.write(b); process.exit(0); })'\n`, {
    mode: 0o755,
  });
  const child = spawn(process.execPath, [bundle, "run", "--", command, ...args], { stdio: "pipe", env: process.env, timeout: 30_000, killSignal: "SIGKILL" });
  let output = "";
  child.stdout.on("data", (b) => {
    output += b.toString();
  });
  const exited = new Promise<number | null>((resolve) => child.on("close", resolve));
  try {
    const raw = JSON.stringify({ token: FAKE.githubPat }) + "\n";
    child.stdin.write(raw);
    await vi.waitFor(() => expect(output).toBe(raw), { timeout: 3000 });
    expect(await exited).toBe(0);
  } finally {
    child.stdin.destroy();
    child.kill("SIGKILL");
  }
});

it("buffers and scans piped stdin when mcp is a Codex exec prompt", async () => {
  const command = join(home, "codex");
  writeFileSync(command, `#!/bin/sh\nexec "${process.execPath}" -e 'process.stdin.once("data", b => { process.stdout.write(b); process.exit(0); })'\n`, {
    mode: 0o755,
  });
  const child = spawn(process.execPath, [bundle, "run", "--", command, "exec", "mcp"], {
    stdio: "pipe",
    env: process.env,
    timeout: 30_000,
    killSignal: "SIGKILL",
  });
  let stdout = "";
  child.stdout.setEncoding("utf8").on("data", (chunk) => {
    stdout += chunk;
  });
  const exited = new Promise<number | null>((resolve) => child.on("close", resolve));
  try {
    child.stdin.write("token=" + FAKE.githubPat + "\n");
    await new Promise((r) => setTimeout(r, 150));
    expect(stdout).toBe("");
    child.stdin.end();
    await vi.waitFor(() => expect(stdout).toMatch(/^token=SECRETGATE_[a-f0-9]+\n$/), { timeout: 3000 });
    expect(stdout).not.toContain(FAKE.githubPat);
    expect(await exited).toBe(0);
  } finally {
    child.stdin.destroy();
    child.kill("SIGKILL");
  }
});

it.each([
  [
    "codex",
    [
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
    ],
  ],
  ["opencode", ["--port", "--hostname", "--model", "-m", "--agent", "--log-level"]],
  ["claude", ["--settings", "--mcp-config", "--permission-mode", "--append-system-prompt", "--plugin-dir", "--output-format", "--tools", "-n"]],
] as const)("skips each known value-taking option of %s", (agent, options) => {
  for (const name of [agent, "codex-local"]) {
    for (const option of options) {
      expect(machineProtocol(name, [option, "value", "mcp"])).toBe(true);
      expect(machineProtocol(name, [option, "mcp", "exec"])).toBe(false);
      expect(machineProtocol(name, [option, "mcp"])).toBe(false);
      expect(machineProtocol(name, [option + "=value", "mcp"])).toBe(true);
    }
  }
});

it("recognizes protocol subcommands only at the first positional argument", () => {
  expect(machineProtocol("codex", ["exec", "mcp"])).toBe(false);
  expect(machineProtocol("codex", ["--", "mcp"])).toBe(true);
  expect(machineProtocol("codex", ["--oss", "mcp"])).toBe(true);
  expect(machineProtocol("codex", ["--oss", "exec", "mcp"])).toBe(false);
  expect(machineProtocol("opencode", ["--print-logs", "acp"])).toBe(true);
  expect(machineProtocol("opencode", ["--print-logs", "run", "acp"])).toBe(false);
});

it("rejects reserved environment names without spawning", async () => {
  const io = capture();
  expect(await runWrapped(["--env", "SECRETGATE_TEST=1", "--", ...echo(output, false)], io)).toBe(2);
  expect(io.stderr).toHaveBeenCalledWith(expect.stringContaining("SECRETGATE_"));
  expect(existsSync(output)).toBe(false);
});

it("masks a PEM split over three arguments as one placeholder, and starts the command", async () => {
  const io = capture();
  expect(await runWrapped([...echo(output, false), "before", ...FAKE.privateKey.split("\n"), "after"], io)).toBe(0);
  const child = JSON.parse(readFileSync(output, "utf8"));
  expect(child.args).toHaveLength(5);
  expect(child.args[0]).toBe("before");
  expect(child.args[1]).toMatch(/^SECRETGATE_[0-9a-f]{12,16}$/);
  expect(child.args.slice(2)).toEqual(["", "", "after"]);
  expect(new Vault().secretFor(child.args[1])).toBe(FAKE.privateKey);
  expect(io.stderr).toHaveBeenCalledWith(expect.stringContaining("a secret spanned several arguments"));
  expect(io.stderr).toHaveBeenCalledWith("secretgate run: masked 1 secret(s) in arguments\n");
});

it("masks the arguments with markers when the vault cannot be read or written, and starts the command", async () => {
  // A vault that cannot be read or written: every value becomes a marker.
  mkdirSync(join(home, "vault.json"));
  const io = capture();
  expect(await runWrapped([...echo(output, false), FAKE.githubPat, "plain"], io)).toBe(0);
  const child = JSON.parse(readFileSync(output, "utf8"));
  expect(child.args).toEqual([UNRESTORABLE_MARKER, "plain"]);
  expect(JSON.stringify(io.stderr.mock.calls)).not.toContain(FAKE.githubPat);
  expect(io.stderr).toHaveBeenCalledWith("secretgate run: masked 1 secret(s) in arguments\n");
});

it("keeps an outer wrapper's run id from a run inside its session", async () => {
  vi.stubEnv("SECRETGATE_RUN_ID", "a".repeat(32));
  const command = [
    process.execPath,
    "-e",
    `require("node:fs").writeFileSync(process.argv[1], JSON.stringify({ id: process.env.SECRETGATE_RUN_ID ?? null }))`,
    output,
  ];
  expect(await runWrapped(command, capture())).toBe(0);
  expect(JSON.parse(readFileSync(output, "utf8")).id).toBeNull();
});

it.each(["SIGHUP", "SIGINT"] as const)(
  "bounds shutdown when the plain child ignores %s",
  async (signal) => {
    const { child, exited, stdout } = realChild(`process.on("${signal}", () => {}); console.log("ready " + process.pid); setInterval(() => {}, 1000);`);
    let pid: number | undefined;
    try {
      child.stdin.end();
      await vi.waitFor(() => expect(stdout()).toMatch(/ready \d+/), { timeout: 10_000 });
      pid = Number(stdout().match(/ready (\d+)/)![1]);
      const start = Date.now();
      child.kill(signal);
      // Killed after the wrapper's 2 s, not left to hang: the margin over them
      // is for a loaded runner's timers and process exits, not the wrapper's.
      expect(await Promise.race([exited, new Promise((r) => setTimeout(() => r("timeout"), 5000))])).toBe(128 + constants.signals.SIGKILL);
      expect(Date.now() - start).toBeGreaterThanOrEqual(1900);
      expect(() => process.kill(pid!, 0)).toThrow();
    } finally {
      if (pid)
        try {
          process.kill(pid, "SIGKILL");
        } catch {}
      child.kill("SIGKILL");
    }
  },
  20_000,
);

describe("the final history pass", () => {
  // A stand-in agent that saves the prompt as typed, the way Codex does, then exits.
  const agent = (name: string) => {
    const command = join(home, name);
    const line = JSON.stringify({ session_id: "s1", ts: 1, text: `deploy with ${FAKE.githubPat}` });
    writeFileSync(command, `#!/bin/sh\nmkdir -p "$CODEX_HOME"\nprintf '%s\\n' '${line}' >> "$CODEX_HOME/history.jsonl"\n`, { mode: 0o755 });
    return command;
  };

  // The detached `scrub-history --background` pass, run here in-process with the env it is given.
  const spawned: NodeJS.ProcessEnv[] = [];
  beforeEach(() => {
    vi.stubEnv("SECRETGATE_NO_HISTORY_SCRUB", "");
    spawned.length = 0;
    setScrubSpawner((_cwd, env) => {
      spawned.push(env);
      scrubHistory(HISTORY_AGENTS, { budgetMs: BACKGROUND_SCRUB_BUDGET_MS }, env);
    });
  });
  afterEach(() => setScrubSpawner(undefined));

  it("scrubs the wrapped agent's history once it exits", async () => {
    vi.stubEnv("CODEX_HOME", join(home, "codex-home"));
    expect(await runWrapped([agent("codex")], capture())).toBe(0);
    const history = readFileSync(join(home, "codex-home", "history.jsonl"), "utf8");
    expect(history).not.toContain(FAKE.githubPat);
    expect(history).toMatch(/deploy with \*{40}/);
  });

  it("leaves it alone while secretgate is paused here", async () => {
    vi.stubEnv("CODEX_HOME", join(home, "codex-home"));
    addPause({ scope: "path", target: process.cwd(), minutes: 60 });
    expect(await runWrapped([agent("codex")], capture())).toBe(0);
    expect(readFileSync(join(home, "codex-home", "history.jsonl"), "utf8")).toContain(FAKE.githubPat);
  });

  it("leaves it alone under SECRETGATE_NO_HISTORY_SCRUB=1", async () => {
    vi.stubEnv("CODEX_HOME", join(home, "codex-home"));
    vi.stubEnv("SECRETGATE_NO_HISTORY_SCRUB", "1");
    expect(await runWrapped([agent("codex")], capture())).toBe(0);
    expect(readFileSync(join(home, "codex-home", "history.jsonl"), "utf8")).toContain(FAKE.githubPat);
  });

  it("scrubs the CHILD's profile, as `--env` set it, not the parent's", async () => {
    const parent = join(home, "parent-codex");
    const child = join(home, "child-codex");
    vi.stubEnv("CODEX_HOME", parent);
    // The parent's history holds a raw value of its own, which this run must not touch.
    mkdirSync(parent, { recursive: true });
    const before = `${JSON.stringify({ text: `old ${FAKE.slackBotToken}` })}\n`;
    writeFileSync(join(parent, "history.jsonl"), before);
    expect(await runWrapped(["--env", `CODEX_HOME=${child}`, agent("codex")], capture())).toBe(0);
    const history = readFileSync(join(child, "history.jsonl"), "utf8");
    expect(history).not.toContain(FAKE.githubPat);
    expect(history).toMatch(/deploy with \*{40}/);
    expect(readFileSync(join(parent, "history.jsonl"), "utf8")).toBe(before);
  });

  it("ignores the allowlist of the project it runs in: the history is no project's", async () => {
    vi.stubEnv("CODEX_HOME", join(home, "codex-home"));
    const project = join(home, "project");
    mkdirSync(project);
    const policy = join(project, ".secretgate.json");
    writeFileSync(policy, JSON.stringify({ allowlist: { rules: ["github-pat"] } }));
    setTrust([policy]);
    const back = process.cwd();
    process.chdir(project);
    try {
      expect(await runWrapped([agent("codex")], capture())).toBe(0);
    } finally {
      process.chdir(back);
    }
    expect(readFileSync(join(home, "codex-home", "history.jsonl"), "utf8")).toMatch(/deploy with \*{40}/);
  });

  it("hands the pass to the background and exits at once, whatever other sessions queued", async () => {
    vi.stubEnv("CODEX_HOME", join(home, "codex-home"));
    const config = join(home, "claude-config");
    vi.stubEnv("CLAUDE_CONFIG_DIR", config);
    mkdirSync(join(config, "projects", "p"), { recursive: true });
    // Another session's transcript, queued by its hook before Claude Code wrote it:
    // a pass run inline would wait for it, 10 s.
    setScrubSpawner(() => {});
    requestBackgroundScrub(undefined, process.env, [join(config, "projects", "p", "new-session.jsonl")]);
    expect(readdirSync(join(scrubLockDir(home), "queue"))).toHaveLength(1);
    setScrubSpawner((_cwd, env) => spawned.push(env));
    const start = performance.now();
    expect(await runWrapped(["--env", "MARK=child", agent("codex")], capture())).toBe(0);
    expect(performance.now() - start).toBeLessThan(5000);
    expect(spawned).toHaveLength(1);
    expect(spawned[0]!.MARK).toBe("child");
    expect(spawned[0]!.CODEX_HOME).toBe(join(home, "codex-home"));
  });
});

it("masks a piped input with markers when the vault cannot be read, rather than dropping it whole", async () => {
  // A vault from another machine (or a restored home): its key is not here.
  writeFileSync(join(home, "vault.json"), JSON.stringify({ version: 2, ciphertext: Buffer.from("x".repeat(64)).toString("base64") }));
  const text = `here is my config: aws_key=${FAKE.awsKeyId} and the rest of a long explanation of what to do with it\n`;
  const io = capture(text);
  expect(await runWrapped(["--", ...echo(output, true)], io)).toBe(0);
  const child = JSON.parse(readFileSync(output, "utf8"));
  expect(child.input).not.toContain(FAKE.awsKeyId);
  expect(child.input).toContain(UNRESTORABLE_MARKER);
  expect(child.input).toContain("here is my config: aws_key=");
  expect(child.input).toContain("and the rest of a long explanation of what to do with it");
});

// The terminal path (Bun, a pty) as `init`'s shell function runs it.
const which = (cmd: string): string | undefined => {
  const out = spawnSync("sh", ["-c", `command -v ${cmd}`], { encoding: "utf8", timeout: 10_000 }).stdout.trim();
  return out && existsSync(out) ? out : undefined;
};
const BUN = which("bun");
const PYTHON = which("python3");

it.skipIf(!BUN || !PYTHON || process.platform === "win32" || process.getuid?.() === 0)(
  "starts the agent in a terminal when secretgate's home cannot be written (no automatic resend then)",
  () => {
    chmodSync(home, 0o500);
    try {
      const r = spawnSync(
        PYTHON!,
        ["-c", "import pty, sys; sys.exit(pty.spawn(sys.argv[1:]) >> 8)", BUN!, "src/main.ts", "run", "--", "echo", "AGENT-STARTED"],
        {
          env: { ...process.env, SECRETGATE_HOME: home, SECRETGATE_DISABLE: "0" },
          encoding: "utf8",
          input: "",
          timeout: 30_000,
        },
      );
      expect(r.stdout).toContain("AGENT-STARTED");
      expect(r.stdout + r.stderr).not.toContain("could not run command");
      expect(r.status).toBe(0);
    } finally {
      chmodSync(home, 0o700);
      rmSync(homeFallbackDir(home), { recursive: true, force: true });
    }
  },
  40_000,
);

// As Claude Code and OpenCode do on Ctrl-Z: they put the terminal back, stop, and draw again once continued.
const SUSPENDS = `process.stdin.setRawMode(true); process.stdin.on("data", (b) => { if (String(b) === "\\x1a") process.stdout.write("SUSPENDED "); });
process.on("SIGCONT", () => { process.stdout.write("AWAKE"); process.exit(0); }); process.stdout.write("READY "); setTimeout(() => process.exit(3), 15000);`;
const PRESS_CTRL_Z = `import os, pty, sys
pid, fd = pty.fork()
if pid == 0: os.execvp(sys.argv[1], sys.argv[1:])
out = b""
while True:
    try: chunk = os.read(fd, 4096)
    except OSError: break
    if not chunk: break
    if b"READY" in out + chunk and b"READY" not in out: os.write(fd, b"\\x1a")
    out += chunk
sys.stdout.buffer.write(out); sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))`;

it.skipIf(!BUN || !PYTHON || process.platform === "win32")(
  "wakes up an agent that suspended itself on Ctrl-Z",
  () => {
    const argv = ["-c", PRESS_CTRL_Z, BUN!, "src/main.ts", "run", "--", process.execPath, "-e", SUSPENDS];
    const r = spawnSync(PYTHON!, argv, { env: { ...process.env, SECRETGATE_HOME: home, SECRETGATE_DISABLE: "0" }, encoding: "utf8", timeout: 30_000 });
    expect(r.stdout + r.stderr).toMatch(/READY.*SUSPENDED.*AWAKE/s);
    expect(r.status).toBe(0);
  },
  40_000,
);

// Stops itself for real, some time after the key, which may come with others or in two parts.
const STOPS = `let keys = "", stopped = false; process.stdin.setRawMode(true);
process.stdin.on("data", (b) => { keys += b; if (!/\\x1a|\\x1b\\[122;5u/.test(keys)) return; keys = "";
  setTimeout(() => { stopped = true; process.stdout.write("STOPPED "); process.kill(process.pid, "SIGSTOP"); }, Number(process.argv[1])); });
process.on("SIGCONT", () => { if (stopped) { process.stdout.write("AWAKE"); process.exit(0); } }); process.stdout.write("READY "); setTimeout(() => process.exit(3), 15000);`;
const PRESS_KEYS = PRESS_CTRL_Z.replace("import os, pty, sys", "import os, pty, sys, time\nkeys = sys.argv.pop(1).split(',')").replace(
  'os.write(fd, b"\\x1a")',
  "[(os.write(fd, bytes.fromhex(k)), time.sleep(0.04)) for k in keys]",
);

it.skipIf(!BUN || !PYTHON || process.platform === "win32")(
  "wakes it up whatever comes with the key, and however long it takes to stop",
  async () => {
    const hex = (s: string) => Buffer.from(s).toString("hex");
    const cases: Array<[keys: string[], delay: number]> = [
      [["x\x1a"], 0],
      [["\x1b[12", "2;5u"], 0],
      [["\x1a"], 450],
    ];
    const results = await Promise.all(
      cases.map(
        ([keys, delay], i) =>
          new Promise<string>((resolve) => {
            const argv = ["-c", PRESS_KEYS, keys.map(hex).join(","), BUN!, "src/main.ts", "run", "--", process.execPath, "-e", STOPS, String(delay)];
            const env = { ...process.env, SECRETGATE_HOME: join(home, `keys-${i}`), SECRETGATE_DISABLE: "0" };
            execFile(PYTHON!, argv, { env, timeout: 30_000 }, (_err, stdout, stderr) => resolve(stdout + stderr));
          }),
      ),
    );
    for (const [i, out] of results.entries()) expect(out, JSON.stringify(cases[i])).toMatch(/READY.*STOPPED.*AWAKE/s);
  },
  60_000,
);
