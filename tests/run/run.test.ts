import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { constants, tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setTrust } from "../../src/config.js";
import { addPause } from "../../src/disable.js";
import { privateCodexArgv } from "../../src/run/codex.js";
import { machineProtocol, runWrapped } from "../../src/run/run.js";
import { Vault } from "../../src/vault/vault.js";
import { FAKE } from "../fixtures/fake-tokens.js";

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
  const child = spawn(process.execPath, [bundle, "run", "--", process.execPath, "-e", script], { stdio: "pipe", env: process.env });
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
  const child = spawn(process.execPath, [bundle, "run", "--", command, ...args], { stdio: "pipe", env: process.env });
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
  const child = spawn(process.execPath, [bundle, "run", "--", command, "exec", "mcp"], { stdio: "pipe", env: process.env });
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

it("refuses a PEM split over three arguments", async () => {
  const io = capture();
  expect(await runWrapped([...echo(output, false), ...FAKE.privateKey.split("\n")], io)).toBe(1);
  expect(io.stderr).toHaveBeenCalledWith(expect.stringContaining("a secret spans several arguments; pass it as one argument or via a file"));
  expect(existsSync(output)).toBe(false);
});

it.each(["SIGHUP", "SIGINT"] as const)("bounds shutdown when the plain child ignores %s", async (signal) => {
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
}, 20_000);

describe("the final history pass", () => {
  // A stand-in agent that saves the prompt as typed, the way Codex does, then exits.
  const agent = (name: string) => {
    const command = join(home, name);
    const line = JSON.stringify({ session_id: "s1", ts: 1, text: `deploy with ${FAKE.githubPat}` });
    writeFileSync(command, `#!/bin/sh\nmkdir -p "$CODEX_HOME"\nprintf '%s\\n' '${line}' >> "$CODEX_HOME/history.jsonl"\n`, { mode: 0o755 });
    return command;
  };

  beforeEach(() => vi.stubEnv("SECRETGATE_NO_HISTORY_SCRUB", ""));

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
});
