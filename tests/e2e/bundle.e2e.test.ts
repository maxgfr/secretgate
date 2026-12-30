import { Vault } from "../../src/vault/vault.js";
import { execFile } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { bakedInvocation } from "../../src/install/opencode.js";
import { findBun } from "../../src/self.js";
import { FAKE } from "../fixtures/fake-tokens.js";

const bun = findBun();
const bunSkipReason = bun ? "" : " (requires Bun on PATH)";
const BUNDLE = join(__dirname, "..", "..", "scripts", "secretgate.mjs");

// End-to-end over the COMMITTED bundle (what agents actually invoke). CI runs
// check:build before tests, so the bundle is guaranteed fresh there.
let home: string;
let env: NodeJS.ProcessEnv;

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "secretgate-e2e-"));
  env = { ...process.env, HOME: home, CLAUDE_CONFIG_DIR: join(home, ".claude"), SECRETGATE_HOME: join(home, ".secretgate") };
  // `init` wires the shell wrapper by default: into this HOME's rc, never a real ZDOTDIR's.
  delete env.ZDOTDIR;
});

afterEach(() => {
  rmSync(home, { recursive: true, force: true });
});

function runBundle(args: string[], stdin?: string, cwd?: string): Promise<{ stdout: string; stderr: string; code: number; ms: number }> {
  return new Promise((resolvePromise) => {
    const t0 = performance.now();
    // A hook's answer can carry a large redacted output whole.
    const child = execFile(
      process.execPath,
      [BUNDLE, ...args],
      { env, maxBuffer: 256 * 1024 * 1024, timeout: 90_000, killSignal: "SIGKILL", ...(cwd ? { cwd } : {}) },
      (err, stdout, stderr) => {
        resolvePromise({ stdout, stderr, code: child.exitCode ?? (err ? 1 : 0), ms: performance.now() - t0 });
      },
    );
    if (stdin !== undefined) child.stdin!.end(stdin);
    else child.stdin!.end();
  });
}

describe.skipIf(!existsSync(BUNDLE))("bundle e2e", () => {
  it("concurrent hook processes never drop each other's vault entries", async () => {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const token = (n: number): string => `ghp_${Array.from({ length: 36 }, (_, k) => alphabet[(n * 7 + k * 13 + ((n * k) % 11)) % alphabet.length]).join("")}`;
    const tokens = Array.from({ length: 12 }, (_, n) => token(n + 1));
    const runs = await Promise.all(tokens.map((t) => runBundle(["pipe"], `TOKEN=${t}\n`)));
    for (const r of runs) expect(r.code).toBe(0);
    const vault = new Vault(join(home, ".secretgate"));
    const stored = vault.list().map((e) => vault.secretFor(e.placeholder));
    for (const t of tokens) expect(stored).toContain(t);
  });

  it("blocks a secret-bearing prompt through the real hook entrypoint, fast", async () => {
    const event = JSON.stringify({ hook_event_name: "UserPromptSubmit", cwd: home, prompt: `deploy with ${FAKE.githubPat}` });
    const r = await runBundle(["hook", "claude-code", "user-prompt-submit"], event);
    expect(r.code).toBe(0);
    const out = JSON.parse(r.stdout);
    expect(out.decision).toBe("block");
    expect(out.reason).not.toContain(FAKE.githubPat);
    // whole-process budget (spawn + node boot + rules compile + scan)
    expect(r.ms).toBeLessThan(1500);
  });

  it("redacts tool output and restores it on write — full round trip", async () => {
    const post = JSON.stringify({
      hook_event_name: "PostToolUse",
      cwd: home,
      tool_name: "Read",
      tool_input: { file_path: "/x/.env.ci" },
      tool_response: { file: { content: `TOKEN=${FAKE.githubPat}\n` } },
    });
    const r1 = await runBundle(["hook", "claude-code", "post-tool-use"], post);
    const placeholder = JSON.parse(r1.stdout).hookSpecificOutput.updatedToolOutput.file.content.match(/SECRETGATE_[0-9a-f]{12,16}/)![0];

    const pre = JSON.stringify({
      hook_event_name: "PreToolUse",
      cwd: home,
      tool_name: "Write",
      tool_input: { file_path: "/x/copy.env", content: `TOKEN=${placeholder}\n` },
    });
    const r2 = await runBundle(["hook", "claude-code", "pre-tool-use"], pre);
    expect(JSON.parse(r2.stdout).hookSpecificOutput.updatedInput.content).toBe(`TOKEN=${FAKE.githubPat}\n`);
  });

  it("protects Codex tool output through block-and-replace without echoing the raw secret", async () => {
    const post = JSON.stringify({
      hook_event_name: "PostToolUse",
      cwd: home,
      tool_name: "Bash",
      tool_input: { command: "env" },
      tool_response: `PATH=/bin\nTOKEN=${FAKE.githubPat}\n`,
    });
    const r = await runBundle(["hook", "codex", "post-tool-use"], post);
    const out = JSON.parse(r.stdout);

    expect(r.code).toBe(0);
    expect(out.decision).toBe("block");
    expect(out.reason).toContain("PATH=/bin");
    expect(out.reason).toMatch(/SECRETGATE_[0-9a-f]{12,16}/);
    expect(r.stdout).not.toContain(FAKE.githubPat);
  });

  it("install --claude-code wires ~/.claude/settings.json idempotently; uninstall unwires", async () => {
    const r1 = await runBundle(["install", "--claude-code"]);
    expect(r1.code).toBe(0);
    const settingsPath = join(home, ".claude", "settings.json");
    const s = JSON.parse(readFileSync(settingsPath, "utf8"));
    expect(s.hooks.UserPromptSubmit[0].hooks[0].command).toContain("hook claude-code user-prompt-submit");
    expect(s.hooks.UserPromptSubmit[0].hooks[0].command).toContain(".secretgate/bin/secretgate.mjs");
    // No deny rules: a sensitive read runs and its output is masked.
    expect(s.permissions?.deny ?? []).not.toContain("Read(**/.env)");
    // the pinned bundle copy exists and is runnable
    const pinned = join(home, ".secretgate", "bin", "secretgate.mjs");
    expect(existsSync(pinned)).toBe(true);

    const r2 = await runBundle(["install", "--claude-code"]);
    expect(r2.stdout).toContain("already up to date");

    const r3 = await runBundle(["uninstall", "--claude-code"]);
    expect(r3.code).toBe(0);
    const s2 = JSON.parse(readFileSync(settingsPath, "utf8"));
    expect(s2.hooks?.UserPromptSubmit).toBeUndefined();
    expect(s2.permissions?.deny ?? []).not.toContain("Read(**/.env)");
  });

  it("the OpenCode plugin bundle exports ONLY the plugin definition (loaders treat extra exports as plugins)", async () => {
    // Regression: exporting a version string alongside the plugin made OpenCode
    // fail to load it entirely ("Plugin export is not a function"). OpenCode 2
    // loads default.setup.
    const pluginBundle = join(__dirname, "..", "..", "scripts", "secretgate-opencode.mjs");
    const mod = await import(pluginBundle);
    const extra = Object.entries(mod).filter(([k]) => k !== "default");
    expect(extra).toEqual([]);
    const plugin = (mod as any).default;
    expect(plugin.id).toBe("secretgate");
    expect(typeof plugin.setup).toBe("function");
    expect(Object.keys(plugin).sort()).toEqual(["id", "setup"]);
  });

  it("runs when invoked through a SYMLINKED path (macOS /tmp, symlinked homes)", async () => {
    // Regression: the entrypoint guard compared as-typed vs real paths, so a
    // symlinked invocation exited 0 with no output (silent fail-open).
    const linkDir = join(home, "linked");
    symlinkSync(join(__dirname, "..", ".."), linkDir);
    const linkedBundle = join(linkDir, "scripts", "secretgate.mjs");
    const r = await new Promise<{ stdout: string; code: number }>((res) => {
      const child = execFile(
        process.execPath,
        [linkedBundle, "hook", "claude-code", "user-prompt-submit"],
        { env, timeout: 30_000, killSignal: "SIGKILL" },
        (_e, stdout) => {
          res({ stdout, code: child.exitCode ?? 0 });
        },
      );
      child.stdin!.end(JSON.stringify({ hook_event_name: "UserPromptSubmit", cwd: home, prompt: `token ${FAKE.githubPat}` }));
    });
    expect(JSON.parse(r.stdout).decision).toBe("block");
  });

  it("init auto-detects Claude Code, installs, and self-verifies the firewall fires", async () => {
    // simulate Claude Code being present
    const { mkdirSync } = await import("node:fs");
    mkdirSync(join(home, ".claude"), { recursive: true });
    // A prompt Claude Code saved before secretgate was there.
    env.CLAUDE_CONFIG_DIR = join(home, ".claude");
    delete env.SECRETGATE_NO_HISTORY_SCRUB;
    const history = join(home, ".claude", "history.jsonl");
    writeFileSync(history, `${JSON.stringify({ display: `deploy with ${FAKE.githubPat}`, pastedContents: {} })}\n`);
    const r = await runBundle(["init"]);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain("history: 1 secret occurrence(s) masked in 1 local prompt history file(s)");
    expect(readFileSync(history, "utf8")).not.toContain(FAKE.githubPat);
    expect(r.stdout).toContain("detected Claude Code");
    // The shell wrapper comes by default; where it cannot be wired, one note, not a failure.
    expect(r.stdout).toMatch(/^shell: (?:wired|not wired) \(/m);
    expect(r.stdout).toContain("a secret pasted in a prompt is held back and its masked copy saved");
    expect(r.stdout).toContain("a secret in tool output is redacted");
    expect(r.stdout).toContain("secretgate installed; local checks passed");
    // and it never printed the raw fake token
    expect(r.stdout).not.toMatch(/ghp_[A-Za-z0-9]{36}/);
  });

  it("init's self-test sees the user's own deny rules, and the command's programs: NOT wrapped, named, not FAILED", async () => {
    const { mkdirSync } = await import("node:fs");
    mkdirSync(join(home, ".claude"), { recursive: true });
    env.CLAUDE_CONFIG_DIR = join(home, ".claude");
    const settings = join(home, ".claude", "settings.json");
    writeFileSync(settings, JSON.stringify({ permissions: { deny: ["Bash(cat:*)"] } }));
    const r = await runBundle(["init", "--claude-code", "--no-shell"], undefined, home);
    expect(r.stdout).toContain(`a Bash call is NOT wrapped: a deny/ask permission rule in ${realpathSync(settings)} could match`);
    expect(r.stdout).not.toContain("Bash output masking FAILED");
    expect(r.code).toBe(0);
  });

  it("init past the transcript threshold returns at once; a detached low-priority sweeper masks them, then says so in status", async () => {
    const { mkdirSync } = await import("node:fs");
    const projects = join(home, ".claude", "projects", "-tmp-project");
    mkdirSync(projects, { recursive: true });
    env.CLAUDE_CONFIG_DIR = join(home, ".claude");
    delete env.SECRETGATE_NO_HISTORY_SCRUB;
    env.SECRETGATE_SWEEP_SYNC_BYTES = "1000";
    const record = (text: string) => `${JSON.stringify({ type: "queue-operation", operation: "enqueue", sessionId: "s", content: text })}\n`;
    const transcripts = [1, 2, 3].map((n) => {
      const path = join(projects, `s${n}.jsonl`);
      writeFileSync(path, record(`Token ${FAKE.githubPat} deploy`) + record("x".repeat(2000)));
      return path;
    });
    const r = await runBundle(["init", "--claude-code"]);
    expect(r.code).toBe(0);
    expect(r.stdout).toMatch(/history: \d+ KB of Claude Code transcripts are being scrubbed in the background; `secretgate status` shows progress\./);
    const marker = join(home, ".secretgate", "scrub", "sweep.json");
    const until = Date.now() + 30_000;
    while ((existsSync(marker) || transcripts.some((p) => readFileSync(p, "utf8").includes(FAKE.githubPat))) && Date.now() < until)
      await new Promise((res) => setTimeout(res, 100));
    for (const p of transcripts) expect(readFileSync(p, "utf8")).not.toContain(FAKE.githubPat);
    expect(existsSync(marker)).toBe(false);
    const status = await runBundle(["status"]);
    expect(status.stdout).toMatch(/history {3}last full transcript sweep completed \S+: 3 transcript\(s\), \d+ KB, 3 secret occurrence\(s\) masked/);
    // The sweeper let go of its lock as it left.
    expect(existsSync(join(home, ".secretgate", "scrub", "sweeper"))).toBe(false);
  }, 60_000);

  it.each([
    ["SECRETGATE_DISABLE=1", { SECRETGATE_DISABLE: "1" }, "secretgate is paused"],
    ["SECRETGATE_NO_HISTORY_SCRUB=1", { SECRETGATE_NO_HISTORY_SCRUB: "1" }, "SECRETGATE_NO_HISTORY_SCRUB is set"],
  ])("init leaves the history alone under %s, and says so", async (_label, extra, why) => {
    const { mkdirSync } = await import("node:fs");
    mkdirSync(join(home, ".codex"), { recursive: true });
    env.CODEX_HOME = join(home, ".codex");
    delete env.SECRETGATE_NO_HISTORY_SCRUB;
    Object.assign(env, extra);
    const history = join(home, ".codex", "history.jsonl");
    const before = `${JSON.stringify({ session_id: "s", ts: 1, text: `deploy with ${FAKE.githubPat}` })}\n`;
    writeFileSync(history, before);
    const r = await runBundle(["init", "--codex"]);
    expect(r.stdout).toContain(`history: local prompt history not scrubbed (${why})`);
    expect(readFileSync(history, "utf8")).toBe(before);
  });

  // The review's tools/brokenvault.sh: vault.key gone, a vault that cannot be
  // decrypted. Both commands crashed with a stack trace.
  it("an unreadable vault: init finishes and says history was skipped; scrub-history fails in one line", async () => {
    const { mkdirSync, unlinkSync } = await import("node:fs");
    mkdirSync(join(home, ".codex"), { recursive: true });
    env.CODEX_HOME = join(home, ".codex");
    delete env.SECRETGATE_NO_HISTORY_SCRUB;
    const history = join(home, ".codex", "history.jsonl");
    writeFileSync(history, `${JSON.stringify({ session_id: "a", ts: 1, text: "hello world" })}\n`);
    expect((await runBundle(["pipe"], `TOKEN=${FAKE.githubPat}\n`)).code).toBe(0);
    unlinkSync(join(home, ".secretgate", "vault.key"));
    const init = await runBundle(["init", "--codex"]);
    expect(init.stdout).toContain("== verify installed adapters");
    expect(init.stdout).toContain("history: scrubbing skipped: the secretgate vault cannot be read (vault.key missing or not the one it was written with).");
    expect(init.stdout).toContain("secretgate installed; local checks passed");
    expect(init.code).toBe(0);
    const scrub = await runBundle(["scrub-history"]);
    expect(scrub.code).toBe(1);
    expect(scrub.stderr).toBe(
      "secretgate: history not scrubbed: the secretgate vault cannot be read (vault.key missing or not the one it was written with).\n",
    );
    const background = await runBundle(["scrub-history", "--background"]);
    expect([background.code, background.stdout, background.stderr]).toEqual([0, "", ""]);
    for (const out of [init.stdout, init.stderr, scrub.stdout, scrub.stderr]) expect(out).not.toMatch(/^\s+at /m);
  });

  // `init` runs in no agent session: the pauses that apply to it are the
  // environment's and a directory pause covering where it runs.
  it.each([
    ["the project", (project: string) => project],
    ["a parent directory (the home directory)", () => home],
  ])(
    "init leaves the history alone while %s is paused, and says so",
    async (_label, paused) => {
      const { mkdirSync } = await import("node:fs");
      const project = join(home, "work", "project");
      mkdirSync(project, { recursive: true });
      mkdirSync(join(home, ".codex"), { recursive: true });
      env.CODEX_HOME = join(home, ".codex");
      delete env.SECRETGATE_NO_HISTORY_SCRUB;
      delete env.SECRETGATE_DISABLE;
      const history = join(home, ".codex", "history.jsonl");
      const before = `${JSON.stringify({ session_id: "s", ts: 1, text: `deploy with ${FAKE.githubPat}` })}\n`;
      writeFileSync(history, before);
      expect((await runBundle(["disable", "--project"], undefined, paused(project))).code).toBe(0);
      const r = await runBundle(["init", "--codex"], undefined, project);
      expect(r.stdout).toContain("history: local prompt history not scrubbed (secretgate is paused)");
      expect(readFileSync(history, "utf8")).toBe(before);
      // Elsewhere, the same init scrubs it.
      if (paused(project) === project) {
        const other = join(home, "work", "other");
        mkdirSync(other, { recursive: true });
        const again = await runBundle(["init", "--codex"], undefined, other);
        expect(again.stdout).toContain("history: 1 secret occurrence(s) masked");
        expect(readFileSync(history, "utf8")).not.toContain(FAKE.githubPat);
      }
    },
    60_000,
  );

  // Run by an agent, `init` belongs to that agent's session: a pause of it applies.
  it.each([
    ["Claude Code", { CLAUDE_CODE_SESSION_ID: "review-session" }, ["disable", "--session"]],
    ["Codex", { CODEX_THREAD_ID: "thread-1" }, ["disable", "--session", "thread-1"]],
  ] as const)(
    "init run inside a paused %s session leaves the history alone; from a plain shell it scrubs",
    async (_label, session, disable) => {
      const { mkdirSync } = await import("node:fs");
      const project = join(home, "work", "project");
      mkdirSync(project, { recursive: true });
      mkdirSync(join(home, ".codex"), { recursive: true });
      env.CODEX_HOME = join(home, ".codex");
      delete env.SECRETGATE_NO_HISTORY_SCRUB;
      delete env.SECRETGATE_DISABLE;
      delete env.CLAUDE_CODE_SESSION_ID;
      delete env.CODEX_THREAD_ID;
      const history = join(home, ".codex", "history.jsonl");
      const before = `${JSON.stringify({ session_id: "s", ts: 1, text: `deploy with ${FAKE.githubPat}` })}\n`;
      writeFileSync(history, before);
      Object.assign(env, session);
      expect((await runBundle([...disable], undefined, project)).code).toBe(0);
      if ("CLAUDE_CODE_SESSION_ID" in session) expect((await runBundle(["status"], undefined, project)).stdout).toContain("DISABLED here");
      const r = await runBundle(["init", "--codex"], undefined, project);
      expect(r.stdout).toContain("history: local prompt history not scrubbed (secretgate is paused)");
      expect(readFileSync(history, "utf8")).toBe(before);
      // The same pause does not reach a command typed outside that session.
      for (const k of Object.keys(session)) delete env[k];
      const again = await runBundle(["init", "--codex"], undefined, project);
      expect(again.stdout).toContain("history: 1 secret occurrence(s) masked");
      expect(readFileSync(history, "utf8")).not.toContain(FAKE.githubPat);
    },
    60_000,
  );

  // Only the session the environment names: a pause of another session last
  // seen in this directory (Codex session B) does not reach session A.
  it("init run in Codex session A scrubs, while another session recorded in the same directory is paused", async () => {
    const { mkdirSync } = await import("node:fs");
    const project = join(home, "work", "project");
    mkdirSync(project, { recursive: true });
    mkdirSync(join(home, ".codex"), { recursive: true });
    env.CODEX_HOME = join(home, ".codex");
    delete env.SECRETGATE_DISABLE;
    delete env.CLAUDE_CODE_SESSION_ID;
    // Session B runs here, and is paused. Its prompt hook would start a
    // detached scrubber that can mask the record below before (or while)
    // session A's init runs: none in the setup, so only init scrubs.
    env.SECRETGATE_NO_HISTORY_SCRUB = "1";
    env.CODEX_THREAD_ID = "thread-b";
    expect(
      (
        await runBundle(
          ["hook", "codex", "user-prompt-submit"],
          JSON.stringify({ session_id: "thread-b", cwd: project, hook_event_name: "UserPromptSubmit", prompt: "hi", turn_id: "t" }),
          project,
        )
      ).code,
    ).toBe(0);
    expect((await runBundle(["disable", "--session", "thread-b"], undefined, project)).code).toBe(0);
    const history = join(home, ".codex", "history.jsonl");
    writeFileSync(history, `${JSON.stringify({ session_id: "s", ts: 1, text: `deploy with ${FAKE.githubPat}` })}\n`);
    // Session A runs init.
    delete env.SECRETGATE_NO_HISTORY_SCRUB;
    env.CODEX_THREAD_ID = "thread-a";
    const r = await runBundle(["init", "--codex"], undefined, project);
    delete env.CODEX_THREAD_ID;
    // The outcome, whoever masked the record: init did not skip the history
    // for B's pause (that prints "not scrubbed (secretgate is paused)"), it
    // went over the file, and the record is masked.
    const line = r.stdout.split("\n").find((l) => l.startsWith("history:"));
    expect(line).toBeDefined();
    expect(line).not.toContain("not scrubbed");
    expect(line).toMatch(
      /^history: (1 secret occurrence\(s\) masked in 1 local prompt history file\(s\)|1 local prompt history file\(s\) checked, nothing to mask)$/,
    );
    expect(readFileSync(history, "utf8")).not.toContain(FAKE.githubPat);
  }, 60_000);

  it("init --opencode bakes the pinned program into the plugin, and the installed copy scrubs the history", async () => {
    env.XDG_CONFIG_HOME = join(home, ".config");
    env.XDG_STATE_HOME = join(home, ".local", "state");
    delete env.OPENCODE_CONFIG_DIR;
    delete env.SECRETGATE_NO_HISTORY_SCRUB;
    const r = await runBundle(["init", "--opencode"]);
    expect(r.stdout).toContain("installed plugin passes prompt, MCP, .env masking, patch-restore and history-scrub checks");
    const plugin = readFileSync(join(home, ".config", "opencode", "plugins", "secretgate.js"), "utf8");
    expect(bakedInvocation(plugin)?.args).toEqual([join(home, ".secretgate", "bin", "secretgate.mjs")]);
  }, 60_000);

  it("PostToolUse never leaks from an oversized tool output (masks what it scans in time, withholds the rest)", async () => {
    // A >20MB tool_response holding a token: scanned in windows under the
    // hook's deadline; what the deadline leaves unscanned is withheld.
    const big = "x".repeat(21 * 1024 * 1024);
    const payload = JSON.stringify({
      hook_event_name: "PostToolUse",
      cwd: home,
      tool_name: "Bash",
      tool_input: { command: "cat big.log" },
      tool_response: `${big}\nTOKEN=${FAKE.githubPat}\n`,
    });
    const r = await runBundle(["hook", "claude-code", "post-tool-use"], payload);
    const out = JSON.parse(r.stdout);
    expect(r.stdout).not.toContain('"continue":false');
    expect(JSON.stringify(out.hookSpecificOutput.updatedToolOutput)).toMatch(/secretgate withheld|SECRETGATE_/);
    expect(r.stdout).not.toContain(FAKE.githubPat);
  }, 30_000);

  it("status reports wiring per agent and vault health", async () => {
    await runBundle(["install", "--claude-code"]);
    const r = await runBundle(["status"]);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain("claude-code global   wired");
    expect(r.stdout).toContain("codex     not wired");
    expect(r.stdout).toContain("opencode  not wired");
    expect(r.stdout).toContain("vault");
  });

  // The env scope is the one an agent inherits from the shell that launched it,
  // so it has to work in a real spawned process — not just in-process.
  it("SECRETGATE_DISABLE=1 stops the block in a real spawned hook, and restore still runs", async () => {
    const prompt = JSON.stringify({ hook_event_name: "UserPromptSubmit", cwd: home, session_id: "e2e", prompt: `deploy with ${FAKE.githubPat}` });
    expect(JSON.parse((await runBundle(["hook", "claude-code", "user-prompt-submit"], prompt)).stdout).decision).toBe("block");

    // stash a placeholder while still enabled, then turn the firewall off
    const piped = await runBundle(["pipe"], `TOKEN=${FAKE.githubPat}\n`);
    const placeholder = piped.stdout.match(/SECRETGATE_[0-9a-f]{12,16}/)![0];

    env.SECRETGATE_DISABLE = "1";
    const off = await runBundle(["hook", "claude-code", "user-prompt-submit"], prompt);
    const out = JSON.parse(off.stdout);
    expect(out.decision).toBeUndefined();
    expect(out.systemMessage).toMatch(/secretgate is DISABLED/);

    const write = JSON.stringify({
      hook_event_name: "PreToolUse",
      cwd: home,
      tool_name: "Write",
      tool_input: { file_path: "/x/copy.env", content: `TOKEN=${placeholder}\n` },
    });
    const restored = await runBundle(["hook", "claude-code", "pre-tool-use"], write);
    expect(JSON.parse(restored.stdout).hookSpecificOutput.updatedInput.content).toBe(`TOKEN=${FAKE.githubPat}\n`);
  });

  it("`disable` then `enable` round-trips through the real hook, and status shouts in between", async () => {
    const prompt = JSON.stringify({ hook_event_name: "UserPromptSubmit", cwd: home, session_id: "e2e", prompt: `deploy with ${FAKE.githubPat}` });
    const d = await runBundle(["disable", "--project", "--minutes", "10"]);
    expect(d.code).toBe(0);
    expect(d.stdout).toContain("DISABLED for directory");

    // the pause is recorded for the process cwd (the repo), not for `home`,
    // so a hook reporting a different cwd stays protected — assert both ways
    expect(JSON.parse((await runBundle(["hook", "claude-code", "user-prompt-submit"], prompt)).stdout).decision).toBe("block");

    const here = JSON.stringify({ hook_event_name: "UserPromptSubmit", cwd: process.cwd(), session_id: "e2e", prompt: `deploy with ${FAKE.githubPat}` });
    expect(JSON.parse((await runBundle(["hook", "claude-code", "user-prompt-submit"], here)).stdout).decision).toBeUndefined();

    expect((await runBundle(["status"])).stdout).toContain("DISABLED");

    expect((await runBundle(["enable", "--project"])).stdout).toContain("re-enabled for directory");
    expect(JSON.parse((await runBundle(["hook", "claude-code", "user-prompt-submit"], here)).stdout).decision).toBe("block");
  });

  it.skipIf(!bun)("init --shell also installs the auto-detected agent" + bunSkipReason, async () => {
    const { mkdirSync } = await import("node:fs");
    mkdirSync(join(home, ".claude"), { recursive: true });
    env.SHELL = "bash";
    env.CODEX_HOME = join(home, ".codex");
    env.XDG_CONFIG_HOME = join(home, "config");
    delete env.OPENCODE_CONFIG_DIR;
    mkdirSync(env.CODEX_HOME);
    const r = await runBundle(["init", "--shell", "--rc", join(home, "rc")]);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain("detected Claude Code, Codex");
    expect(existsSync(join(env.CODEX_HOME, "hooks.json"))).toBe(true);
    expect(r.stdout).toContain("shell: wired");
    expect(r.stdout).toContain("a secret pasted in a prompt is held back and its masked copy saved");
  });

  it.skipIf(!bun)("init --shell respects explicit agent choices" + bunSkipReason, async () => {
    const { mkdirSync } = await import("node:fs");
    mkdirSync(join(home, ".claude"), { recursive: true });
    env.SHELL = "bash";
    env.CODEX_HOME = join(home, ".codex");
    mkdirSync(env.CODEX_HOME);
    const r = await runBundle(["init", "--claude-code", "--shell", "--rc", join(home, "rc")]);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain("shell: wired");
    expect(r.stdout).toContain("a secret pasted in a prompt is held back and its masked copy saved");
    expect(existsSync(join(env.CODEX_HOME, "hooks.json"))).toBe(false);
  });

  it("init self-verifies green even when the shell that runs it has secretgate disabled", async () => {
    const { mkdirSync } = await import("node:fs");
    mkdirSync(join(home, ".claude"), { recursive: true });
    env.SECRETGATE_DISABLE = "1";
    const r = await runBundle(["init"]);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain("a secret pasted in a prompt is held back and its masked copy saved");
    expect(r.stdout).toContain("secretgate installed; local checks passed");
  });
});
