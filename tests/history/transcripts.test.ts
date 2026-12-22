import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { run } from "../../src/cli.js";
import {
  backgroundScrub,
  claudeTranscripts,
  historyFiles,
  OPENCODE_LOG_SETTLE_MS,
  opencodeLogs,
  queuedTarget,
  scrubHistoryAsync,
  scrubTargets,
  setScrubSpawner,
  settleOpencodeLog,
} from "../../src/history/agents.js";
import { scrubFiles } from "../../src/history/scrub.js";
import { handleClaudeCode } from "../../src/hooks/claude-code.js";
import { bakeInvocation } from "../../src/install/opencode.js";
import { childInvocation } from "../../src/self.js";
import { Vault } from "../../src/vault/vault.js";
import { FAKE } from "../fixtures/fake-tokens.js";
import { openCodeHooks } from "../fixtures/opencode-context.js";

// The raw-prompt stores beyond the prompt histories, as the review found them
// (tools/argv-unwrapped.mjs, tools/brokenvault.sh):
// - Claude Code 2.1.345 copies every prompt into the session's transcript, in a
//   `queue-operation` record written before the UserPromptSubmit hook runs
//   (`claude -p "Token <fake> deploy"`, blocked by the hook all the same);
// - OpenCode 2.5.1 logs its command line (`opencode run "<prompt>"`) in
//   <data>/opencode/log/*.log;
// - a vault that cannot be decrypted crashed `init` and `scrub-history`.

const SECRET = FAKE.githubPat;
const MASK = "*".repeat(SECRET.length);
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
let spawned: number;

beforeEach(() => {
  saved = Object.fromEntries(keys.map((k) => [k, process.env[k]]));
  dir = mkdtempSync(join(tmpdir(), "secretgate-transcripts-"));
  process.env.SECRETGATE_HOME = join(dir, "state");
  // As `init` leaves it: a background pass never makes secretgate's home.
  mkdirSync(join(dir, "state"), { mode: 0o700 });
  process.env.CLAUDE_CONFIG_DIR = join(dir, "claude");
  process.env.CODEX_HOME = join(dir, "codex");
  process.env.XDG_STATE_HOME = join(dir, "xdg-state");
  process.env.XDG_DATA_HOME = join(dir, "xdg-data");
  delete process.env.SECRETGATE_DISABLE;
  delete process.env.SECRETGATE_NO_HISTORY_SCRUB;
  spawned = 0;
  // The detached `scrub-history --background`, run here in-process.
  setScrubSpawner(() => {
    spawned++;
    backgroundScrub();
  });
});

afterEach(() => {
  setScrubSpawner(undefined);
  for (const k of keys) {
    if (saved[k] === undefined) delete process.env[k];
    else process.env[k] = saved[k];
  }
  rmSync(dir, { recursive: true, force: true });
});

const projects = () => join(dir, "claude", "projects");
const event = (name: string, extra: Record<string, unknown> = {}) => JSON.stringify({ session_id: "s1", hook_event_name: name, cwd: dir, ...extra });

function capture() {
  const out: string[] = [];
  const err: string[] = [];
  return { io: { stdout: (s: string) => out.push(s), stderr: (s: string) => err.push(s) }, text: () => out.join(""), errText: () => err.join("") };
}

// The transcript `claude -p "Token <fake> deploy"` leaves when the hook blocks it.
function transcript(path = join(projects(), "-tmp-project", "s1.jsonl")): string {
  mkdirSync(dirname(path), { recursive: true });
  const records = [
    { type: "queue-operation", operation: "enqueue", timestamp: "2026-12-11T10:01:53.388Z", sessionId: "s1", content: `Token ${SECRET} deploy` },
    { type: "queue-operation", operation: "dequeue", timestamp: "2026-12-11T10:01:53.389Z", sessionId: "s1" },
    { parentUuid: null, isSidechain: false, type: "system", subtype: "informational", content: "UserPromptSubmit operation blocked by hook", uuid: "u1" },
    { type: "last-prompt", leafUuid: "u1", sessionId: "s1" },
  ];
  writeFileSync(path, records.map((r) => `${JSON.stringify(r)}\n`).join(""), { mode: 0o600 });
  return path;
}

// Nothing but the value changed, and every record is still JSON.
function expectMasked(path: string, before: string): void {
  const after = readFileSync(path, "utf8");
  expect(after).not.toContain(SECRET);
  expect(after).toBe(before.replaceAll(SECRET, MASK));
  const lines = after.split("\n").filter(Boolean);
  for (const l of lines) expect(() => JSON.parse(l)).not.toThrow();
  expect(JSON.parse(lines[0]!).content).toBe(`Token ${MASK} deploy`);
}

const queueEntries = () => {
  try {
    return readdirSync(join(dir, "state", "scrub", "queue")).filter((n) => /^[0-9a-f]{64}$/.test(n));
  } catch {
    return [];
  }
};

describe("Claude Code transcripts", () => {
  it.each([
    ["UserPromptSubmit", "user-prompt-submit", { prompt: `Token ${SECRET} deploy` }],
    ["Stop", "stop", { stop_hook_active: false }],
  ] as const)("%s queues the session's transcript: the raw prompt saved before the hook is masked", async (name, hookEvent, extra) => {
    const path = transcript();
    const before = readFileSync(path, "utf8");
    await handleClaudeCode(hookEvent, event(name, { ...extra, transcript_path: path }));
    expect(spawned).toBe(1);
    expectMasked(path, before);
    // Taken, then gone from the queue.
    expect(queueEntries()).toEqual([]);
  });

  // `claude -p` runs the prompt hook before it creates the session's file.
  it("a transcript named before Claude Code wrote it is waited for, then masked; one that never comes goes", async () => {
    setScrubSpawner(() => {
      spawned++;
    });
    const late = join(projects(), "-tmp-new-project", "late.jsonl");
    await handleClaudeCode("user-prompt-submit", event("UserPromptSubmit", { prompt: "hello", transcript_path: late }));
    expect(queueEntries()).toHaveLength(1);
    let passes = 0;
    const t0 = performance.now();
    // The holder's second look finds the file written meanwhile.
    const out = scrubTargets([], { beforePass: () => void (++passes === 2 && transcript(late)) });
    expect(passes).toBe(2);
    expect(performance.now() - t0).toBeLessThan(2_000);
    expect(out.results.find((r) => r.path === late)?.secrets).toBe(1);
    expect(readFileSync(late, "utf8")).not.toContain(SECRET);
    expect(queueEntries()).toEqual([]);

    const never = join(projects(), "-tmp-new-project", "never.jsonl");
    await handleClaudeCode("stop", event("Stop", { transcript_path: never }));
    const [entry] = queueEntries();
    const old = new Date(Date.now() - 60_000);
    utimesSync(join(dir, "state", "scrub", "queue", entry!), old, old);
    const t1 = performance.now();
    scrubTargets([]);
    expect(performance.now() - t1).toBeLessThan(1_000);
    expect(queueEntries()).toEqual([]);
  });

  it("a sliced pass (OpenCode's in-process one) leaves a transcript not written yet in the queue, and returns", async () => {
    setScrubSpawner(() => {
      spawned++;
    });
    await handleClaudeCode("stop", event("Stop", { transcript_path: join(projects(), "-tmp-new-project", "late.jsonl") }));
    expect(queueEntries()).toHaveLength(1);
    const t0 = performance.now();
    expect((await scrubHistoryAsync(["opencode"])).status).toBe("done");
    expect(performance.now() - t0).toBeLessThan(2_000);
    expect(queueEntries()).toHaveLength(1);
    expect(existsSync(join(dir, "state", "scrub", "lock"))).toBe(false);
  });

  it("a subagent's transcript, under the session's directory, is accepted too", async () => {
    const path = transcript(join(projects(), "-tmp-project", "s1", "subagents", "agent-a1.jsonl"));
    const before = readFileSync(path, "utf8");
    await handleClaudeCode("stop", event("Stop", { transcript_path: path }));
    expectMasked(path, before);
  });

  it("queues no path outside <config>/projects, nor anything but a .jsonl, nor a link leading out", async () => {
    const outside = transcript(join(dir, "elsewhere", "s1.jsonl"));
    const notJsonl = transcript(join(projects(), "-tmp-project", "s1.json"));
    const escaped = transcript(join(dir, "claude", "escape.jsonl"));
    const link = join(projects(), "-tmp-project", "link.jsonl");
    symlinkSync(outside, link);
    const cases: Array<[string, string | undefined]> = [
      [outside, outside],
      [notJsonl, notJsonl],
      [link, outside],
      [join(projects(), "..", "escape.jsonl"), escaped],
      ["relative/s1.jsonl", undefined],
      [`${projects()}/x\n.jsonl`, undefined],
    ];
    for (const [given, target] of cases) {
      const before = target ? readFileSync(target, "utf8") : undefined;
      await handleClaudeCode("stop", event("Stop", { transcript_path: given }));
      if (target) expect(readFileSync(target, "utf8"), given).toBe(before);
      expect(queueEntries()).toEqual([]);
    }
    expect(spawned).toBe(cases.length);
  });

  // A hook's `transcript_path` is a transcript or nothing: never a prompt
  // history, which is taken by its name wherever it is.
  it.each([
    ["a link named like a prompt history, leading to a project file", true],
    ["a project file named like a prompt history", false],
  ])("a transcript_path that is %s is not queued, and the file is left alone", async (_, linked) => {
    new Vault().recordSecret(SECRET, "github-pat", "test");
    const proj = join(dir, "proj");
    mkdirSync(join(proj, "sub"), { recursive: true });
    const notes = join(proj, "notes.sh");
    writeFileSync(notes, `export TOKEN=${SECRET}\n`);
    let given = join(proj, "history.jsonl");
    if (linked) {
      given = join(proj, "sub", "history.jsonl");
      symlinkSync(notes, given);
    } else writeFileSync(given, `${JSON.stringify({ display: `deploy ${SECRET}` })}\n`);
    const before = [notes, given].map((p) => readFileSync(p, "utf8"));
    for (const [hookEvent, name] of [
      ["user-prompt-submit", "UserPromptSubmit"],
      ["stop", "Stop"],
    ] as const) {
      await handleClaudeCode(hookEvent, event(name, { prompt: "hello", transcript_path: given }));
      expect(queueEntries()).toEqual([]);
    }
    expect(spawned).toBe(2);
    expect([notes, given].map((p) => readFileSync(p, "utf8"))).toEqual(before);
  });

  it("queuedTarget: a prompt history must be a regular file, never reached through a link to another name", () => {
    const real = join(dir, "anywhere", "history.jsonl");
    mkdirSync(dirname(real), { recursive: true });
    writeFileSync(real, "{}\n");
    const other = join(dir, "anywhere", "notes.sh");
    writeFileSync(other, "x\n");
    const same = join(dir, "same", "history.jsonl");
    const renamed = join(dir, "renamed", "history.jsonl");
    const hop = join(dir, "hop", "history.jsonl");
    const dirNamed = join(dir, "dir", "history.jsonl");
    const dangling = join(dir, "dangling", "history.jsonl");
    for (const p of [same, renamed, hop, dangling]) mkdirSync(dirname(p), { recursive: true });
    mkdirSync(dirNamed, { recursive: true });
    symlinkSync(real, same);
    symlinkSync(other, renamed);
    // history.jsonl -> notes-link -> history.jsonl: one hop under another name.
    symlinkSync(real, join(dir, "hop", "notes-link"));
    symlinkSync(join(dir, "hop", "notes-link"), hop);
    symlinkSync(join(dir, "nowhere", "history.jsonl"), dangling);
    expect(queuedTarget(same)).toEqual({ agent: "codex", path: same });
    for (const bad of [renamed, hop, dirNamed, dangling, join(dir, "missing", "history.jsonl")]) expect(queuedTarget(bad), bad).toBeUndefined();
  });

  it("queuedTarget: a history's agent is told by the directory it is in, not by what stands before it", () => {
    const at = (...parts: string[]): string => {
      const path = join(dir, ...parts, "history.jsonl");
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, "{}\n");
      return path;
    };
    const agentOf = (path: string, env: NodeJS.ProcessEnv = {}) => queuedTarget(path, { HOME: join(dir, "nobody"), ...env })?.agent;
    expect(agentOf(at("claude-projects", "home", ".codex"))).toBe("codex");
    expect(agentOf(at("claude-projects", "home", ".claude"))).toBe("claude-code");
    expect(agentOf(at("home", ".claude-work"))).toBe("claude-code");
    // As configured, whatever the directory's name.
    const own = at("agents", "one");
    expect(agentOf(own)).toBe("codex");
    expect(agentOf(own, { CLAUDE_CONFIG_DIR: dirname(own) })).toBe("claude-code");
    const codex = at("agents", "claude-and-codex");
    expect(agentOf(codex, { CODEX_HOME: dirname(codex) })).toBe("codex");
  });

  it("queuedTarget: histories by name anywhere; transcripts only under projects/; logs only directly in OpenCode's log directory", () => {
    const logDir = join(dir, "xdg-data", "opencode", "log");
    mkdirSync(join(logDir, "nested"), { recursive: true });
    for (const f of [join(logDir, "opencode.log"), join(logDir, "nested", "old.log"), join(logDir, "x.txt"), join(logDir, "x.jsonl")]) writeFileSync(f, "x\n");
    const t = transcript();
    const sub = transcript(join(projects(), "p", "s1", "subagents", "agent-a.jsonl"));
    mkdirSync(join(dir, "anywhere"), { recursive: true });
    writeFileSync(join(dir, "anywhere", "history.jsonl"), "{}\n");
    expect(queuedTarget(join(dir, "anywhere", "history.jsonl"))).toEqual({ agent: "codex", path: join(dir, "anywhere", "history.jsonl") });
    expect(queuedTarget(t)).toEqual({ agent: "claude-code", path: t, kind: "transcript" });
    expect(queuedTarget(sub)).toEqual({ agent: "claude-code", path: sub, kind: "transcript" });
    expect(queuedTarget(join(logDir, "opencode.log"))).toEqual({ agent: "opencode", path: join(logDir, "opencode.log"), kind: "log" });
    // A transcript Claude Code has not written yet: its prompt hook runs first.
    for (const ahead of [join(projects(), "missing.jsonl"), join(projects(), "new-project", "s9.jsonl")])
      expect(queuedTarget(ahead)).toEqual({ agent: "claude-code", path: ahead, kind: "transcript" });
    for (const bad of [
      join(logDir, "nested", "old.log"),
      join(logDir, "x.txt"),
      join(logDir, "x.jsonl"),
      join(logDir, "missing.log"),
      join(projects(), "new-project", "..", "..", "x.jsonl"),
      join(dir, "claude", "projects-not", "x.jsonl"),
      join(projects(), "p", "s1", "subagents", "agent-a.log"),
      projects(),
    ])
      expect(queuedTarget(bad), bad).toBeUndefined();
    // Checked against the environment of the scrubber that takes it.
    expect(queuedTarget(t, { HOME: join(dir, "other") })).toBeUndefined();
    expect(queuedTarget(t, { CLAUDE_CONFIG_DIR: join(dir, "claude") })).toBeDefined();
  });

  it("scrub-history walks every transcript, subagents' included, never through a link, and says so in one line", async () => {
    const a = transcript();
    const b = transcript(join(projects(), "-tmp-other", "s2.jsonl"));
    const c = transcript(join(projects(), "-tmp-other", "s2", "subagents", "agent-x.jsonl"));
    const linked = transcript(join(dir, "elsewhere", "kept.jsonl"));
    symlinkSync(linked, join(projects(), "-tmp-other", "linked.jsonl"));
    const before = [a, b, c, linked].map((p) => readFileSync(p, "utf8"));
    expect(claudeTranscripts()).toEqual([a, b, c].sort());
    const r = capture();
    expect(await run(["scrub-history", "--claude-code"], r.io)).toBe(0);
    expect(r.text()).toMatch(/claude-code\s+.*projects: 3 transcript\(s\), 12 record\(s\) scanned, 3 secret occurrence\(s\) masked/);
    expect(r.text() + r.errText()).not.toContain(SECRET);
    for (const [i, p] of [a, b, c].entries()) expectMasked(p, before[i]!);
    expect(readFileSync(linked, "utf8")).toBe(before[3]);
  });

  // The API checks a thinking block's signature when a resumed session sends it back.
  it("leaves thinking and redacted_thinking blocks byte for byte, and masks the same value elsewhere in the record", () => {
    new Vault().recordSecret(SECRET, "github-pat", "test");
    const thinking = { type: "thinking", thinking: `The user gave ${SECRET} to deploy.`, signature: `Eq${SECRET}Sg==` };
    // Keys in another order, and a block long enough to be tokenized rather than parsed.
    const late = { thinking: `${"step\\n".repeat(60_000)}${SECRET}`, signature: "EqLate==", type: "thinking" };
    const redacted = { type: "redacted_thinking", data: `Er${SECRET}Dt==` };
    const records = [
      { type: "assistant", message: { role: "assistant", content: [thinking, redacted, { type: "text", text: `Using ${SECRET} now` }] }, note: SECRET },
      { type: "assistant", message: { role: "assistant", content: [late, { type: "tool_use", input: { command: `echo ${SECRET}` } }] } },
    ];
    const text = records.map((r) => `${JSON.stringify(r)}\n`).join("");
    const kept = [thinking, late, redacted].map((b) => JSON.stringify(b));
    for (const b of kept) expect(text).toContain(b);
    const path = join(projects(), "p", "s1.jsonl");
    const copy = join(dir, "codex", "history.jsonl");
    for (const p of [path, copy]) {
      mkdirSync(dirname(p), { recursive: true });
      writeFileSync(p, text);
    }
    const out = scrubTargets([
      { agent: "claude-code", path, kind: "transcript" },
      { agent: "codex", path: copy },
    ]);
    expect(out.status).toBe("done");
    const after = readFileSync(path, "utf8");
    expect(after).toHaveLength(text.length);
    for (const b of kept) expect(after).toContain(b);
    // Everything else in the record: masked.
    let rest = after;
    for (const b of kept) rest = rest.replace(b, "");
    expect(rest).not.toContain(SECRET);
    expect(rest).toContain(`Using ${MASK} now`);
    expect(rest).toContain(`echo ${MASK}`);
    expect(JSON.parse(after.split("\n")[0]!).note).toBe(MASK);
    for (const l of after.split("\n").filter(Boolean)) expect(() => JSON.parse(l)).not.toThrow();
    // A prompt history keeps nothing raw: only a transcript is resumed against the API.
    expect(readFileSync(copy, "utf8")).toBe(text.replaceAll(SECRET, MASK));
  });

  it("a full pass over more transcripts than one group holds masks, in the earlier groups, a value a later group gives context to", async () => {
    const contextual = "Zq8vN3xLp2" + "Rt7Kw9Mb4Yc6Hd";
    const first = join(projects(), "p", "a000.jsonl");
    mkdirSync(dirname(first), { recursive: true });
    writeFileSync(first, `${JSON.stringify({ type: "user", message: { content: `see ${contextual} here` } })}\n`);
    for (let i = 1; i < 70; i++) writeFileSync(join(projects(), "p", `a${String(i).padStart(3, "0")}.jsonl`), `${JSON.stringify({ type: "user", n: i })}\n`);
    const last = join(projects(), "p", "z.jsonl");
    writeFileSync(last, `${JSON.stringify({ type: "user", message: { content: `api_key = "${contextual}"` } })}\n`);
    const r = capture();
    expect(await run(["scrub-history", "--claude-code"], r.io)).toBe(0);
    expect(r.text()).toMatch(/71 transcript\(s\), 71 record\(s\) scanned, 2 secret occurrence\(s\) masked/);
    for (const p of [first, last]) expect(readFileSync(p, "utf8")).not.toContain(contextual);
  });
});

// The line OpenCode 2.5.1 writes at start-up, with the lines around it.
function log(name = "opencode.log", mtime?: Date): string {
  const path = join(dir, "xdg-data", "opencode", "log", name);
  mkdirSync(dirname(path), { recursive: true });
  const args = JSON.stringify(["run", "--format", "json", `Token ${SECRET} deploy`]);
  writeFileSync(
    path,
    [
      'timestamp=2026-12-11T10:02:10.100Z level=INFO run=09c823af message="loading config"',
      `timestamp=2026-12-11T10:02:10.225Z level=INFO run=09c823af message="cli starting" version=2.5.1 args=${JSON.stringify(args)} role=cli`,
      "timestamp=2026-12-11T10:02:11.000Z level=INFO run=09c823af message=done",
      "",
    ].join("\n"),
  );
  if (mtime) utimesSync(path, mtime, mtime);
  return path;
}

describe("OpenCode logs", () => {
  it("scrub-history --opencode masks the command line in every log, as text, nothing else", async () => {
    const newest = log();
    const older = log("2026-12-10.log", new Date(Date.now() - 86_400_000));
    const before = readFileSync(newest, "utf8");
    expect(opencodeLogs()).toEqual([newest, older]);
    const r = capture();
    expect(await run(["scrub-history", "--opencode"], r.io)).toBe(0);
    expect(r.text()).toMatch(/opencode\s+.*opencode\.log: 3 record\(s\) scanned, 1 secret occurrence\(s\) masked/);
    for (const p of [newest, older]) expect(readFileSync(p, "utf8")).toBe(before.replaceAll(SECRET, MASK));
  });

  it("the plugin's pass masks the newest log (opencode run), on idle", async () => {
    const path = log();
    const hooks = await openCodeHooks(dir);
    await hooks["experimental.idle"]!({ sessionID: "oc1", background: [] });
    const until = Date.now() + 5_000;
    while (readFileSync(path, "utf8").includes(SECRET) && Date.now() < until) await new Promise((r) => setTimeout(r, 10));
    while (existsSync(join(dir, "state", "scrub", "lock")) && Date.now() < until) await new Promise((r) => setTimeout(r, 10));
    expect(readFileSync(path, "utf8")).not.toContain(SECRET);
  });

  it("every hook's background pass masks the newest log too", async () => {
    const path = log();
    await handleClaudeCode("stop", event("Stop"));
    expect(spawned).toBe(1);
    expect(readFileSync(path, "utf8")).not.toContain(SECRET);
  });

  // OpenCode 2.5.1 writes its log out about once a second and when it exits:
  // `opencode run`'s command line lands after the plugin's first look, and
  // OpenCode stops the plugin's process a few milliseconds after its idle
  // hook, before any timer fires. The installed plugin (a scrubber baked in)
  // starts its detached scrubber at idle at once, and that scrubber looks at
  // the log again once OpenCode has written it out.
  it("the installed plugin's idle pass outlives OpenCode stopping, and masks the command line written out after it", async () => {
    const path = join(dir, "xdg-data", "opencode", "log", "opencode.log");
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, 'timestamp=2026-12-11T10:02:10.100Z level=INFO run=09c823af message="loading config"\n');
    const bundle = readFileSync(join(__dirname, "..", "..", "scripts", "secretgate-opencode.mjs"), "utf8");
    const plugin = join(dir, "secretgate.mjs");
    writeFileSync(plugin, bakeInvocation(bundle, childInvocation()));
    // The plugin's drain (see opencode-plugin.ts): it cancels what is only scheduled, as OpenCode stopping does.
    const g = globalThis as { [k: symbol]: Set<() => Promise<void>> | undefined };
    const drains = (g[Symbol.for("secretgate.opencode.drain")] ??= new Set());
    const before = new Set(drains);
    const registered: Record<string, (event: unknown) => unknown> = {};
    const hook = async (name: string, callback: (event: unknown) => unknown) => {
      registered[name] = callback;
    };
    const definition = (await import(pathToFileURL(plugin).href)).default;
    await definition.setup({ location: { directory: dir }, session: { hook, get: async () => ({}) }, tool: { hook } });
    await registered["experimental.idle"]!({ sessionID: "oc-run" });
    // OpenCode stops: what the plugin only scheduled never runs.
    const mine = [...drains].filter((d) => !before.has(d));
    expect(mine).toHaveLength(1);
    drains.delete(mine[0]!);
    const stopped = mine[0]!();
    // Then its log is written out, after the scrubber's first look.
    await new Promise((r) => setTimeout(r, 700));
    const args = JSON.stringify(["run", "--format", "json", `Token ${SECRET} deploy`]);
    appendFileSync(
      path,
      `timestamp=2026-12-11T10:02:10.225Z level=INFO run=09c823af message="cli starting" version=2.5.1 args=${JSON.stringify(args)} role=cli\n`,
    );
    await stopped;
    const until = Date.now() + 10_000;
    while ((readFileSync(path, "utf8").includes(SECRET) || existsSync(join(dir, "state", "scrub", "lock"))) && Date.now() < until)
      await new Promise((r) => setTimeout(r, 50));
    expect(readFileSync(path, "utf8")).not.toContain(SECRET);
    expect(readFileSync(path, "utf8")).toContain(`Token ${MASK} deploy`);
  }, 30_000);

  it("the plugin's second look waits for nothing where OpenCode has no log", () => {
    const t0 = performance.now();
    expect(settleOpencodeLog()).toEqual({ status: "done", results: [] });
    expect(performance.now() - t0).toBeLessThan(OPENCODE_LOG_SETTLE_MS / 2);
  });
});

// tools/brokenvault.sh: a vault that cannot be decrypted (vault.key gone).
describe("an unreadable vault", () => {
  function seedCodex(): string {
    const path = historyFiles("codex")[0]!;
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, `${JSON.stringify({ session_id: "s1", ts: 1, text: `deploy with ${SECRET} please` })}\n`);
    return path;
  }
  function breakVault(): void {
    new Vault().recordSecret(SECRET, "github-pat", "test");
    unlinkSync(join(dir, "state", "vault.key"));
  }

  it("scrubFiles never throws: every file reports the vault, none is touched", () => {
    const codex = seedCodex();
    breakVault();
    const results = scrubFiles([{ path: codex }, { path: join(dir, "missing.jsonl") }], new Vault(), { statePath: join(dir, "state", "scrub-state.json") });
    expect(results.map((r) => [r.status, r.error])).toEqual([
      ["error", "vault"],
      ["error", "vault"],
    ]);
    expect(readFileSync(codex, "utf8")).toContain(SECRET);
  });

  it("scrub-history prints one clear line and fails; --background exits 0 in silence; the hooks still answer", async () => {
    const codex = seedCodex();
    breakVault();
    const r = capture();
    expect(await run(["scrub-history"], r.io)).toBe(1);
    expect(r.errText()).toBe("secretgate: history not scrubbed: the secretgate vault cannot be read (vault.key missing or not the one it was written with).\n");
    expect(r.text()).toBe("");
    const bg = capture();
    expect(await run(["scrub-history", "--background"], bg.io)).toBe(0);
    expect(bg.text() + bg.errText()).toBe("");
    expect(await handleClaudeCode("stop", event("Stop"))).toEqual({ stdout: "", exit: 0 });
    expect(readFileSync(codex, "utf8")).toContain(SECRET);
    expect(existsSync(join(dir, "state", "scrub", "lock"))).toBe(false);
  });

  it("a queued transcript waits in the queue for a pass that can read the vault", async () => {
    const path = transcript();
    breakVault();
    await handleClaudeCode("stop", event("Stop", { transcript_path: path }));
    expect(readFileSync(path, "utf8")).toContain(SECRET);
    expect(queueEntries()).toHaveLength(1);
  });
});
