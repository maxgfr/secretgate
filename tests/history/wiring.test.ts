import { randomBytes } from "node:crypto";
import {
  chmodSync,
  closeSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { run } from "../../src/cli.js";
import { loadConfig, setTrust } from "../../src/config.js";
import { addPause } from "../../src/disable.js";
import { agentsOfCommand, backgroundScrub, historyFiles, setScrubSpawner } from "../../src/history/agents.js";
import { runStepsSliced } from "../../src/history/scrub.js";
import { handleClaudeCode } from "../../src/hooks/claude-code.js";
import { handleCodex } from "../../src/hooks/codex.js";
import { bakedInvocation, bakeInvocation } from "../../src/install/opencode.js";
import { restorePlaceholders } from "../../src/redact.js";
import { isPolicyFile } from "../../src/scope.js";
import { Vault } from "../../src/vault/vault.js";
import { FAKE } from "../fixtures/fake-tokens.js";
import { openCodeHooks } from "../fixtures/opencode-context.js";
import { scrubReferenceMs } from "./scrub-reference.js";

const SECRET = FAKE.githubPat;
const keys = [
  "SECRETGATE_HOME",
  "CLAUDE_CONFIG_DIR",
  "CODEX_HOME",
  "XDG_STATE_HOME",
  "XDG_DATA_HOME",
  "SECRETGATE_DISABLE",
  "SECRETGATE_NO_HISTORY_SCRUB",
] as const;
let saved: Record<string, string | undefined>;
let dir: string;
// What the hooks asked for: the background pass, run here in-process.
let spawned: Array<{ cwd: string | undefined }>;

beforeEach(() => {
  saved = Object.fromEntries(keys.map((k) => [k, process.env[k]]));
  dir = mkdtempSync(join(tmpdir(), "secretgate-history-"));
  process.env.SECRETGATE_HOME = join(dir, "state");
  // As `init` leaves it: a background pass never makes secretgate's home.
  mkdirSync(join(dir, "state"), { mode: 0o700 });
  process.env.CLAUDE_CONFIG_DIR = join(dir, "claude");
  process.env.CODEX_HOME = join(dir, "codex");
  process.env.XDG_STATE_HOME = join(dir, "xdg-state");
  process.env.XDG_DATA_HOME = join(dir, "xdg-data");
  delete process.env.SECRETGATE_DISABLE;
  delete process.env.SECRETGATE_NO_HISTORY_SCRUB;
  spawned = [];
  // As the detached `scrub-history --background` runs: from the hook's directory.
  setScrubSpawner((cwd) => {
    spawned.push({ cwd });
    const back = process.cwd();
    if (cwd && existsSync(cwd)) process.chdir(cwd);
    try {
      backgroundScrub();
    } finally {
      process.chdir(back);
    }
  });
});

afterEach(() => {
  setScrubSpawner(undefined);
  vi.useRealTimers();
  for (const k of keys) {
    if (saved[k] === undefined) delete process.env[k];
    else process.env[k] = saved[k];
  }
  rmSync(dir, { recursive: true, force: true });
});

// A history file as the host leaves it: the prompt as the user typed it.
function seed(agent: "claude-code" | "codex" | "opencode", text = `deploy with ${SECRET} please`): string {
  const path = historyFiles(agent)[0]!;
  mkdirSync(join(path, ".."), { recursive: true });
  const entry =
    agent === "claude-code"
      ? { display: text, pastedContents: {}, timestamp: 1, project: "/tmp", sessionId: "s1" }
      : agent === "codex"
        ? { session_id: "s1", ts: 1, text }
        : { text, files: [], agents: [], pasted: [] };
  writeFileSync(path, `${JSON.stringify(entry)}\n`, { mode: 0o600 });
  return path;
}

const event = (name: string, extra: Record<string, unknown> = {}) =>
  JSON.stringify({ session_id: "s1", hook_event_name: name, cwd: "/tmp", transcript_path: join(dir, "t.jsonl"), ...extra });

describe("history files", () => {
  it("follows each host's own location variables, from the environment it is given", () => {
    expect(historyFiles("claude-code")).toEqual([join(dir, "claude", "history.jsonl")]);
    expect(historyFiles("codex")).toEqual([join(dir, "codex", "history.jsonl")]);
    expect(historyFiles("opencode")).toEqual([
      join(dir, "xdg-state", "opencode", "prompt-history.jsonl"),
      join(dir, "xdg-state", "opencode", "prompt-stash.jsonl"),
    ]);
    expect(historyFiles("codex", { HOME: "/h", CODEX_HOME: "/child" })).toEqual(["/child/history.jsonl"]);
    expect(historyFiles("claude-code", { HOME: "/h" })).toEqual(["/h/.claude/history.jsonl"]);
  });

  it("keeps its state with secretgate's own, which the agent cannot edit", () => {
    for (const name of ["scrub-state.json", "scrub/lock", "scrub/queue"]) expect(isPolicyFile(join(dir, "state", name))).toBe(true);
  });

  it("knows the agent a wrapped command runs, or scrubs them all for an alias", () => {
    expect(agentsOfCommand("/opt/homebrew/bin/claude")).toEqual(["claude-code"]);
    expect(agentsOfCommand("codex")).toEqual(["codex"]);
    expect(agentsOfCommand("opencode")).toEqual(["opencode"]);
    expect(agentsOfCommand("my-agent")).toEqual(["claude-code", "codex", "opencode"]);
  });
});

describe("Claude Code hooks", () => {
  it("UserPromptSubmit starts one background pass once its decision is made", async () => {
    const path = seed("claude-code");
    const r = await handleClaudeCode("user-prompt-submit", event("UserPromptSubmit", { prompt: `deploy with ${SECRET} please` }));
    expect(JSON.parse(r.stdout).decision).toBe("block");
    expect(spawned).toEqual([{ cwd: "/tmp" }]);
    const out = readFileSync(path, "utf8");
    expect(out).not.toContain(SECRET);
    // Masked with `*`: nothing in the history restores to the value.
    expect(JSON.parse(out).display).toBe(`deploy with ${"*".repeat(SECRET.length)} please`);
    expect(restorePlaceholders(out, new Vault()).restored).toBe(0);
  });

  it("Stop starts a pass and says nothing", async () => {
    const path = seed("claude-code");
    expect(await handleClaudeCode("stop", event("Stop", { stop_hook_active: false }))).toEqual({ stdout: "", exit: 0 });
    expect(spawned).toHaveLength(1);
    expect(readFileSync(path, "utf8")).not.toContain(SECRET);
  });

  it("a session an older secretgate closed is open again: its leftover state is removed", async () => {
    // secretgate <= 1.12.1 recorded sessions it had stopped there, and refused their prompts.
    const stopped = join(dir, "state", "stopped-sessions");
    mkdirSync(stopped, { recursive: true });
    writeFileSync(join(stopped, "0".repeat(64)), "unscannable tool result\n");
    expect(await handleClaudeCode("stop", event("Stop"))).toEqual({ stdout: "", exit: 0 });
    expect(existsSync(stopped)).toBe(false);
    expect((await handleClaudeCode("user-prompt-submit", event("UserPromptSubmit", { prompt: "hi" }))).stdout).toBe("");
  });

  it("no other event starts a pass", async () => {
    await handleClaudeCode("pre-tool-use", event("PreToolUse", { tool_name: "Bash", tool_input: { command: "ls" } }));
    await handleClaudeCode("post-tool-use", event("PostToolUse", { tool_name: "Bash", tool_input: { command: "ls" }, tool_response: "ok" }));
    expect(spawned).toEqual([]);
  });

  it.each([
    ["SECRETGATE_DISABLE=1", () => (process.env.SECRETGATE_DISABLE = "1")],
    ["SECRETGATE_NO_HISTORY_SCRUB=1", () => (process.env.SECRETGATE_NO_HISTORY_SCRUB = "1")],
    ["a session pause", () => addPause({ scope: "session", target: "s1", minutes: 60 })],
    ["a directory pause", () => addPause({ scope: "path", target: "/tmp", minutes: 60 })],
  ])("starts nothing under %s", async (_label, pause) => {
    const path = seed("claude-code");
    pause();
    await handleClaudeCode("user-prompt-submit", event("UserPromptSubmit", { prompt: "hello" }));
    expect(await handleClaudeCode("stop", event("Stop"))).toEqual({ stdout: "", exit: 0 });
    expect(spawned).toEqual([]);
    expect(readFileSync(path, "utf8")).toContain(SECRET);
  });

  it("never fails or changes its answer because the pass cannot start", async () => {
    setScrubSpawner(() => {
      throw new Error("spawn failed");
    });
    const r = await handleClaudeCode("user-prompt-submit", event("UserPromptSubmit", { prompt: "hello" }));
    expect(r).toEqual({ stdout: "", exit: 0 });
    expect(await handleClaudeCode("stop", event("Stop"))).toEqual({ stdout: "", exit: 0 });
  });

  it("starts a real detached scrubber and returns without waiting for it", async () => {
    setScrubSpawner(undefined);
    const path = seed("claude-code");
    const t0 = performance.now();
    expect(await handleClaudeCode("stop", event("Stop", { cwd: dir }))).toEqual({ stdout: "", exit: 0 });
    const hookMs = performance.now() - t0;
    expect(readFileSync(path, "utf8")).toContain(SECRET);
    const until = Date.now() + 30_000;
    while (readFileSync(path, "utf8").includes(SECRET) && Date.now() < until) await new Promise((r) => setTimeout(r, 50));
    expect(readFileSync(path, "utf8")).not.toContain(SECRET);
    // Far less than the child's own start-up and pass, on this runner
    // (measured: 1 to 8 ms against 100 ms); a hook that waited for the child
    // would take all of it.
    const childMs = performance.now() - t0;
    expect(hookMs, `the child masked the file after ${Math.round(childMs)} ms`).toBeLessThan(childMs / 3);
    // The child outlives the masking: it lets go of the lock, then records
    // the pass (its last write). Wait for both, or it may still be writing
    // into `dir` while afterEach removes it.
    while (existsSync(join(dir, "state", "scrub", "lock")) && Date.now() < until) await new Promise((r) => setTimeout(r, 50));
    expect(existsSync(join(dir, "state", "scrub", "lock"))).toBe(false);
    const recorded = () => {
      try {
        return JSON.parse(readFileSync(join(dir, "state", "scrub-state.json"), "utf8")).last !== undefined;
      } catch {
        return false;
      }
    };
    while (!recorded() && Date.now() < until) await new Promise((r) => setTimeout(r, 50));
    expect(recorded()).toBe(true);
  }, 40_000);
});

describe("Codex hooks", () => {
  it("UserPromptSubmit masks the prompt Codex saved before the hook ran, and the other agents' files with it", async () => {
    const codex = seed("codex");
    const claude = seed("claude-code", `older ${SECRET}`);
    const r = await handleCodex("user-prompt-submit", event("UserPromptSubmit", { prompt: `deploy with ${SECRET} please`, turn_id: "t1" }));
    expect(JSON.parse(r.stdout).decision).toBe("block");
    expect(spawned).toHaveLength(1);
    expect(readFileSync(codex, "utf8")).not.toContain(SECRET);
    // One background pass covers every agent's history.
    expect(readFileSync(claude, "utf8")).not.toContain(SECRET);
  });

  it("Stop answers with empty stdout (Codex validates hook output strictly)", async () => {
    const path = seed("codex");
    expect(await handleCodex("stop", event("Stop", { stop_hook_active: false, last_assistant_message: "done" }))).toEqual({ stdout: "", exit: 0 });
    expect(await handleCodex("stop", "{broken")).toEqual({ stdout: "", exit: 0 });
    expect(readFileSync(path, "utf8")).not.toContain(SECRET);
  });
});

// The in-process pass runs in slices, after the hook returned: wait for it.
// A wait for completion, not a speed check: the deadline is generous so a slow
// runner (macOS, coverage) does not fail it. Tests that call it run under SETTLE_TIMEOUT.
const SETTLED_DEADLINE = 25_000;
const SETTLE_TIMEOUT = 30_000;
async function settled(path: string, gone: string, ms = SETTLED_DEADLINE): Promise<string> {
  const until = Date.now() + ms;
  while (readFileSync(path, "utf8").includes(gone) && Date.now() < until) await new Promise((r) => setTimeout(r, 10));
  // And for the pass to let go of the lock.
  while (existsSync(join(dir, "state", "scrub", "lock")) && Date.now() < until) await new Promise((r) => setTimeout(r, 10));
  return readFileSync(path, "utf8");
}

describe("OpenCode plugin", () => {
  it(
    "masks prompt-history.jsonl shortly after the prompt hook, once the TUI has written",
    async () => {
      const hooks = await openCodeHooks(dir);
      vi.useFakeTimers();
      const prompt = { text: `deploy with ${SECRET} please`, files: [] };
      await hooks.prompt!({ sessionID: "oc1", prompt });
      // The TUI appends its copy around the time the hook runs.
      const path = seed("opencode");
      expect(readFileSync(path, "utf8")).toContain(SECRET);
      vi.runAllTimers();
      vi.useRealTimers();
      const out = await settled(path, SECRET);
      expect(out).not.toContain(SECRET);
      expect(JSON.parse(out).text).toBe(`deploy with ${"*".repeat(SECRET.length)} please`);
    },
    SETTLE_TIMEOUT,
  );

  it(
    "masks on idle too, and not at all while paused or turned off",
    async () => {
      const hooks = await openCodeHooks(dir);
      const path = seed("opencode");
      addPause({ scope: "session", target: "oc-paused", minutes: 60 });
      await hooks["experimental.idle"]!({ sessionID: "oc-paused", background: [] });
      expect(readFileSync(path, "utf8")).toContain(SECRET);
      process.env.SECRETGATE_NO_HISTORY_SCRUB = "1";
      await hooks["experimental.idle"]!({ sessionID: "oc1", background: [] });
      expect(readFileSync(path, "utf8")).toContain(SECRET);
      delete process.env.SECRETGATE_NO_HISTORY_SCRUB;
      await hooks["experimental.idle"]!({ sessionID: "oc1", background: [] });
      expect(await settled(path, SECRET)).not.toContain(SECRET);
    },
    SETTLE_TIMEOUT,
  );

  it(
    "masks the prompt stash as well",
    async () => {
      const hooks = await openCodeHooks(dir);
      const stash = historyFiles("opencode")[1]!;
      mkdirSync(join(stash, ".."), { recursive: true });
      writeFileSync(stash, `${JSON.stringify({ text: `draft ${SECRET}`, files: [] })}\n`);
      await hooks["experimental.idle"]!({ sessionID: "oc1", background: [] });
      expect(await settled(stash, SECRET)).not.toContain(SECRET);
    },
    SETTLE_TIMEOUT,
  );

  // The installed copy, with a scrubber baked in that cannot run: the program
  // or its bundle moved away, or a file that is not executable.
  const BUNDLE = join(__dirname, "..", "..", "scripts", "secretgate-opencode.mjs");
  it.skipIf(!existsSync(BUNDLE)).each([
    ["a missing program", () => ({ file: join(dir, "gone", "secretgate"), args: [] })],
    ["a missing bundle", () => ({ file: process.execPath, args: [join(dir, "gone", "secretgate.mjs")] })],
    [
      "a program that fails to spawn",
      () => {
        const file = join(dir, "not-executable");
        writeFileSync(file, "not a program\n", { mode: 0o644 });
        return { file, args: [] };
      },
    ],
  ])(
    "falls back to the in-process pass when the baked scrubber cannot start: %s",
    async (_label, invocation) => {
      const plugin = join(dir, `plugin-${Math.random().toString(36).slice(2)}.mjs`);
      writeFileSync(plugin, bakeInvocation(readFileSync(BUNDLE, "utf8"), invocation()));
      const registered: Record<string, (event: any) => unknown> = {};
      const hook = async (name: string, callback: (event: any) => unknown) => {
        registered[name] = callback;
      };
      const { default: installed } = await import(plugin);
      await installed.setup({ location: { directory: dir }, session: { hook, get: async () => ({}) }, tool: { hook } });
      const path = seed("opencode");
      await registered["experimental.idle"]!({ sessionID: "oc1", background: [] });
      // Masked, and the in-process pass done with its lock: nothing of it runs on into the next test.
      expect(await settled(path, SECRET)).not.toContain(SECRET);
    },
    SETTLE_TIMEOUT,
  );

  it.skipIf(!existsSync(BUNDLE))(
    "the in-process fallback never holds OpenCode's event loop: 32 MiB of history, 512 vault values",
    async () => {
      const values = Array.from({ length: 512 }, () => randomBytes(18).toString("base64url"));
      new Vault().recordSecrets(values.map((secret) => ({ secret, ruleId: "test", source: "test" })));
      // Ordinary prompts, a quarter of them multi-line (escaped), then one that holds a vault value.
      const path = historyFiles("opencode")[0]!;
      mkdirSync(join(path, ".."), { recursive: true });
      // Written a chunk at a time: the test itself holds no copy of it.
      const fd = openSync(path, "w", 0o600);
      let size = 0;
      for (let i = 0; size < 32 * 1024 * 1024; ) {
        let chunk = "";
        for (const end = i + 4096; i < end; i++)
          chunk += `${JSON.stringify({ input: `ordinary prompt ${i}: refactor the parser${i % 4 === 0 ? "\nand add tests" : ""} please`, parts: [], mode: "normal" })}\n`;
        writeSync(fd, chunk);
        size += chunk.length;
      }
      const final = `${JSON.stringify({ input: `deploy with ${values[200]} now`, parts: [] })}\n`;
      writeSync(fd, final);
      closeSync(fd);
      const plugin = join(dir, "plugin-slow.mjs");
      const notExecutable = join(dir, "not-executable");
      writeFileSync(notExecutable, "not a program\n", { mode: 0o644 });
      writeFileSync(plugin, bakeInvocation(readFileSync(BUNDLE, "utf8"), { file: notExecutable, args: [] }));
      const registered: Record<string, (event: any) => unknown> = {};
      const hook = async (name: string, callback: (event: any) => unknown) => {
        registered[name] = callback;
      };
      const { default: installed } = await import(plugin);
      await installed.setup({ location: { directory: dir }, session: { hook, get: async () => ({}) }, tool: { hook } });

      // A 5 ms timer stands for OpenCode's UI: the longest gap between two ticks.
      const watch = () => {
        let last = performance.now();
        let worst = 0;
        const timer = setInterval(() => {
          const now = performance.now();
          worst = Math.max(worst, now - last);
          last = now;
        }, 5);
        return () => {
          clearInterval(timer);
          return worst;
        };
      };
      // The baseline, measured the same way just before: the same sliced
      // runner over steps of busy work as long as a pass's, for as long as a
      // pass takes. What the machine's load does to the timer shows in both.
      const baselineDone = watch();
      await runStepsSliced(
        (function* () {
          const until = performance.now() + 4_000;
          while (performance.now() < until) {
            const step = performance.now() + 1.5;
            while (performance.now() < step);
            yield;
          }
        })(),
      );
      const baseline = baselineDone();
      // The busy work above runs as long on any machine; a pass's steps take
      // longer on a slower one, or under coverage. What a slice may add to the
      // baseline: 200 ms of noise, plus three references of this runner's speed
      // (a step is well under one; a pass in line is about a hundred).
      const allowance = 200 + 3 * scrubReferenceMs();
      const done = watch();
      let worst = 0;
      try {
        const t0 = performance.now();
        await registered["experimental.idle"]!({ sessionID: "oc1", background: [] });
        // It returns at once, the pass left to run in slices: a pass run in
        // line would take seconds. Measured against the same baseline as the
        // timer below (the spawn attempt alone took 115 ms with a second full
        // suite competing for the CPU, against well under 50 ms idle).
        expect(performance.now() - t0, `baseline ${Math.round(baseline)} ms`).toBeLessThan(baseline + allowance);
        const lock = join(dir, "state", "scrub", "lock");
        // Started (the spawn fails, then the fallback takes the lock), then done.
        const until = Date.now() + 30_000;
        while (!existsSync(lock) && Date.now() < until) await new Promise((r) => setTimeout(r, 5));
        while (existsSync(lock) && Date.now() < until) await new Promise((r) => setTimeout(r, 5));
        expect(existsSync(lock)).toBe(false);
      } finally {
        worst = done();
      }
      // A pass that held the thread showed gaps of 1.5 s; one in slices adds a
      // slice to what the machine already does (measured: 12 ms against a
      // 21 ms baseline idle; 117 ms against 62 ms inside the whole suite with
      // ten CPU hogs). The allowance covers that load, far below a blocking pass.
      expect(worst, `baseline ${Math.round(baseline)} ms, allowance ${Math.round(allowance)} ms`).toBeLessThanOrEqual(baseline + allowance);
      // What it did not finish is left for the next trigger, which goes on from there.
      for (let i = 0; i < 10 && readFileSync(path, "utf8").includes(values[200]!); i++) {
        await registered["experimental.idle"]!({ sessionID: "oc1", background: [] });
        const until = Date.now() + 30_000;
        await new Promise((r) => setTimeout(r, 50));
        while (existsSync(join(dir, "state", "scrub", "lock")) && Date.now() < until) await new Promise((r) => setTimeout(r, 20));
      }
      expect(readFileSync(path, "utf8")).not.toContain(values[200]);
      expect(statSync(path).size).toBe(size + final.length);
    },
    180_000,
  );

  it.skipIf(!existsSync(BUNDLE))("never runs a pass that waits for the lock: only `init` and `scrub-history` ask to wait, and the plugin has neither", () => {
    const plugin = readFileSync(BUNDLE, "utf8");
    expect(plugin).not.toContain("wait: true");
    expect(plugin).not.toMatch(/function cmd(?:Init|ScrubHistory)\b/);
    // The CLI does have them.
    expect(readFileSync(join(__dirname, "..", "..", "scripts", "secretgate.mjs"), "utf8")).toContain("wait: true");
  });

  it("the installer bakes the pinned program into the copy it installs", () => {
    const source = readFileSync(join(__dirname, "..", "..", "src", "adapters", "opencode-plugin.ts"), "utf8");
    expect(bakedInvocation(source)).toBeUndefined();
    const inv = { file: '/opt/x "y"/node', args: ["/h/.secretgate/bin/secretgate.mjs"] };
    const baked = bakeInvocation(source, inv);
    expect(baked).not.toBe(source);
    expect(bakedInvocation(baked)).toEqual(inv);
    expect(bakeInvocation(source, undefined)).toBe(source);
  });
});

function capture() {
  const out: string[] = [];
  const err: string[] = [];
  return { io: { stdout: (s: string) => out.push(s), stderr: (s: string) => err.push(s) }, text: () => out.join(""), errText: () => err.join("") };
}

describe("secretgate scrub-history", () => {
  it("masks every known history file in full and prints counts, never values", async () => {
    const claude = seed("claude-code");
    const codex = seed("codex");
    writeFileSync(codex, `${readFileSync(codex, "utf8")}${JSON.stringify({ session_id: "s1", ts: 2, text: "go" })}\n`);
    const dry = capture();
    expect(await run(["scrub-history", "--dry-run"], dry.io)).toBe(0);
    expect(dry.text()).toMatch(/codex\s+.*history\.jsonl: 2 record\(s\) scanned, 1 secret occurrence\(s\) would be masked/);
    expect(dry.text()).toMatch(/opencode\s+.*prompt-history\.jsonl: not found/);
    expect(dry.text()).toContain("dry run: 2 secret occurrence(s) would be masked; nothing was changed.");
    expect(readFileSync(codex, "utf8")).toContain(SECRET);

    const real = capture();
    expect(await run(["scrub-history"], real.io)).toBe(0);
    expect(real.text()).toMatch(/claude-code\s+.*history\.jsonl: 1 record\(s\) scanned, 1 secret occurrence\(s\) masked/);
    expect(real.text()).toContain("2 secret occurrence(s) masked.");
    for (const path of [claude, codex]) expect(readFileSync(path, "utf8")).not.toContain(SECRET);
    expect(real.text() + real.errText() + dry.text() + dry.errText()).not.toContain(SECRET);

    const again = capture();
    await run(["scrub-history", "--codex"], again.io);
    expect(again.text()).toMatch(/codex\s+.*: 2 record\(s\) scanned, nothing to mask/);
    expect(again.text()).not.toContain("claude-code");
    const status = capture();
    await run(["status"], status.io);
    expect(status.text()).toMatch(/history {3}last scrub \d{4}-\d\d-\d\dT[^:]+:\d\d:\d\d\.\d+Z: 0 secret occurrence\(s\) masked \(2 in total\)/);
  });

  it("runs when asked even while secretgate is paused, and says so", async () => {
    const codex = seed("codex");
    process.env.SECRETGATE_DISABLE = "1";
    const r = capture();
    expect(await run(["scrub-history", "--codex"], r.io)).toBe(0);
    expect(r.text()).toContain("note: secretgate is paused here; scrubbing anyway, as asked.");
    expect(readFileSync(codex, "utf8")).not.toContain(SECRET);
  });

  it("--background (the hooks' pass) is silent, covers every agent, and honors SECRETGATE_NO_HISTORY_SCRUB", async () => {
    const codex = seed("codex");
    process.env.SECRETGATE_NO_HISTORY_SCRUB = "1";
    const off = capture();
    expect(await run(["scrub-history", "--background"], off.io)).toBe(0);
    expect(readFileSync(codex, "utf8")).toContain(SECRET);
    delete process.env.SECRETGATE_NO_HISTORY_SCRUB;
    const on = capture();
    expect(await run(["scrub-history", "--background"], on.io)).toBe(0);
    expect(on.text() + on.errText()).toBe("");
    expect(readFileSync(codex, "utf8")).not.toContain(SECRET);
  });

  it("status says when nothing was scrubbed yet", async () => {
    const status = capture();
    await run(["status"], status.io);
    expect(status.text()).toContain("history   not scrubbed yet");
  });

  it("refuses an unknown option", async () => {
    const r = capture();
    expect(await run(["scrub-history", "--everything"], r.io)).toBe(2);
    expect(r.errText()).toContain("Usage: secretgate scrub-history");
  });

  // chmod 0400 does not stop root (a container): the case cannot be made there.
  it.skipIf(process.getuid?.() === 0)("an unwritable file is reported, and fails the command", async () => {
    const codex = seed("codex");
    chmodSync(codex, 0o400);
    const r = capture();
    expect(await run(["scrub-history", "--codex"], r.io)).toBe(1);
    expect(r.text()).toMatch(/codex\s+.*: could not be read or written/);
  });
});

// The history files are the user's, shared by every project: only the user's
// own allowlist applies to them, whichever project a pass starts from.
describe("a project's allowlist never reaches the history", () => {
  let project: string;
  let back: string;
  beforeEach(() => {
    back = process.cwd();
    project = join(dir, "project-a");
    mkdirSync(project);
    const policy = join(project, ".secretgate.json");
    writeFileSync(policy, JSON.stringify({ allowlist: { rules: ["github-pat"] } }));
    setTrust([policy]);
    // The project's allowlist is in effect there, for everything else.
    expect(loadConfig(project).allowlist.rules).toContain("github-pat");
  });
  afterEach(() => process.chdir(back));

  it("hooks: a Codex or Claude Code hook in that project starts a pass that masks the token", async () => {
    const codex = seed("codex");
    expect(await handleCodex("stop", event("Stop", { cwd: project }))).toEqual({ stdout: "", exit: 0 });
    expect(readFileSync(codex, "utf8")).not.toContain(SECRET);
    const claude = seed("claude-code");
    expect(await handleClaudeCode("stop", event("Stop", { cwd: project }))).toEqual({ stdout: "", exit: 0 });
    expect(readFileSync(claude, "utf8")).not.toContain(SECRET);
  });

  it("CLI: scrub-history and its --background pass, run from that project", async () => {
    process.chdir(project);
    const codex = seed("codex");
    expect(await run(["scrub-history", "--background"], capture().io)).toBe(0);
    expect(readFileSync(codex, "utf8")).not.toContain(SECRET);
    const stash = historyFiles("opencode")[1]!;
    mkdirSync(join(stash, ".."), { recursive: true });
    writeFileSync(stash, `${JSON.stringify({ input: `deploy with ${SECRET}`, parts: [] })}\n`);
    expect(await run(["scrub-history", "--opencode"], capture().io)).toBe(0);
    expect(readFileSync(stash, "utf8")).not.toContain(SECRET);
  });

  it(
    "plugin: OpenCode opened on that project",
    async () => {
      const hooks = await openCodeHooks(project);
      const stash = historyFiles("opencode")[1]!;
      mkdirSync(join(stash, ".."), { recursive: true });
      writeFileSync(stash, `${JSON.stringify({ input: `deploy with ${SECRET}`, parts: [] })}\n`);
      await hooks["experimental.idle"]!({ sessionID: "oc1", background: [] });
      expect(await settled(stash, SECRET)).not.toContain(SECRET);
    },
    SETTLE_TIMEOUT,
  );

  it("the review's sequence: a pass from the project, then passes from another one, leave nothing raw", () => {
    const other = join(dir, "project-b");
    mkdirSync(other);
    const stash = historyFiles("opencode")[1]!;
    mkdirSync(join(stash, ".."), { recursive: true });
    writeFileSync(stash, `${JSON.stringify({ input: `deploy with ${SECRET}`, parts: [] })}\n`);
    for (const cwd of [project, other, other]) {
      process.chdir(cwd);
      backgroundScrub();
    }
    expect(readFileSync(stash, "utf8")).not.toContain(SECRET);
  });

  it("the user's own allowlist still applies, and a change to it starts the files over", () => {
    const codex = seed("codex");
    writeFileSync(join(dir, "state", "allowlist.json"), JSON.stringify({ rules: ["github-pat"] }));
    backgroundScrub();
    expect(readFileSync(codex, "utf8")).toContain(SECRET);
    writeFileSync(join(dir, "state", "allowlist.json"), JSON.stringify({ rules: [] }));
    backgroundScrub();
    expect(readFileSync(codex, "utf8")).not.toContain(SECRET);
  });
});

describe("test harnesses never scrub a real agent home against a throwaway vault", () => {
  it("every e2e shell script that sets a throwaway SECRETGATE_HOME exports SECRETGATE_NO_HISTORY_SCRUB=1", () => {
    const e2e = join(__dirname, "..", "e2e");
    const scripts = readdirSync(e2e).filter((f) => f.endsWith(".sh"));
    expect(scripts.length).toBeGreaterThan(0);
    for (const name of scripts) {
      const text = readFileSync(join(e2e, name), "utf8");
      if (!/SECRETGATE_HOME=/.test(text)) continue;
      // Its agents run against the user's real config dir (no HOME of their own).
      const ownHomes = /^\s*export\s+(HOME|CLAUDE_CONFIG_DIR)=/m.test(text);
      if (!ownHomes) expect(text, name).toMatch(/^\s*export\s+SECRETGATE_NO_HISTORY_SCRUB=1\s*$/m);
    }
  });

  it("every e2e script that keeps the real HOME points each agent's directory into its scratch one", () => {
    const e2e = join(__dirname, "..", "e2e");
    for (const name of readdirSync(e2e).filter((f) => f.endsWith(".mjs"))) {
      const text = readFileSync(join(e2e, name), "utf8");
      if (!/SECRETGATE_HOME:/.test(text) || !/\.\.\.process\.env\b/.test(text)) continue;
      if (/(?<![A-Z_])HOME:/.test(text) || /SECRETGATE_NO_HISTORY_SCRUB: "1"/.test(text)) continue;
      for (const key of ["CLAUDE_CONFIG_DIR:", "CODEX_HOME:", "XDG_STATE_HOME:", "XDG_DATA_HOME:"]) expect(text, `${name} sets ${key}`).toContain(key);
    }
  });
});
