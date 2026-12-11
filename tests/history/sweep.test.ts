import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { getPriority, hostname, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { run } from "../../src/cli.js";
import { AUTO_PASS_FLAG, backgroundScrub, claudeTranscripts, historyFiles, setScrubSpawner, tryLock, unlock } from "../../src/history/agents.js";
import { readScrubState } from "../../src/history/scrub.js";
import {
  initialScrub,
  readSweepMarker,
  requestSweep,
  resumeSweep,
  runSweeper,
  setSweepSpawner,
  sweeperLockPath,
  sweeperRunning,
  sweepMarkerPath,
} from "../../src/history/sweep.js";
import { childInvocation } from "../../src/self.js";
import { FAKE } from "../fixtures/fake-tokens.js";
import { scrubReferenceMs } from "./scrub-reference.js";

// The background sweep over Claude Code transcripts (history/sweep.ts): `init`
// leaves transcripts past a size to a low-priority detached sweeper, which
// works in short units, lets the hooks' scrubbers in between, and resumes.

const SECRET = FAKE.githubPat;
const keys = [
  "SECRETGATE_HOME",
  "CLAUDE_CONFIG_DIR",
  "CODEX_HOME",
  "XDG_STATE_HOME",
  "XDG_DATA_HOME",
  "SECRETGATE_DISABLE",
  "SECRETGATE_NO_HISTORY_SCRUB",
  "SECRETGATE_SWEEP_SYNC_BYTES",
] as const;
let saved: Record<string, string | undefined>;
let dir: string;
let sweepers: number;

beforeEach(() => {
  saved = Object.fromEntries(keys.map((k) => [k, process.env[k]]));
  dir = mkdtempSync(join(tmpdir(), "secretgate-sweep-"));
  process.env.SECRETGATE_HOME = join(dir, "state");
  // As `init` leaves it: a background pass never makes secretgate's home.
  mkdirSync(join(dir, "state"), { mode: 0o700 });
  process.env.CLAUDE_CONFIG_DIR = join(dir, "claude");
  process.env.CODEX_HOME = join(dir, "codex");
  process.env.XDG_STATE_HOME = join(dir, "xdg-state");
  process.env.XDG_DATA_HOME = join(dir, "xdg-data");
  delete process.env.SECRETGATE_DISABLE;
  delete process.env.SECRETGATE_NO_HISTORY_SCRUB;
  delete process.env.SECRETGATE_SWEEP_SYNC_BYTES;
  sweepers = 0;
  // Recorded only: each test runs the sweeper itself, when it wants.
  setSweepSpawner(() => {
    sweepers++;
  });
  setScrubSpawner(() => {
    backgroundScrub();
  });
});

afterEach(() => {
  setSweepSpawner(undefined);
  setScrubSpawner(undefined);
  for (const k of keys) {
    if (saved[k] === undefined) delete process.env[k];
    else process.env[k] = saved[k];
  }
  rmSync(dir, { recursive: true, force: true });
});

const projects = () => join(dir, "claude", "projects");
const home = () => join(dir, "state");
const opts = { lowPriority: false, gapMs: 0 } as const;

function capture() {
  const out: string[] = [];
  const err: string[] = [];
  return { io: { stdout: (s: string) => out.push(s), stderr: (s: string) => err.push(s) }, text: () => out.join(""), errText: () => err.join("") };
}

// A record shaped like Claude Code's, its text taken from this repository's sources.
const FILLER = readFileSync(join(__dirname, "..", "..", "src", "history", "scrub.ts"), "utf8");
function record(i: number, text?: string): string {
  const at = (i * 997) % (FILLER.length - 3000);
  const content = text ?? FILLER.slice(at, at + 1500);
  return `${JSON.stringify({ type: "user", uuid: `u-${i}`, sessionId: "s", message: { role: "user", content: [{ type: "tool_result", tool_use_id: `t${i}`, content }] } })}\n`;
}

// A transcript of about `bytes`, with `secret` in its first record (if any).
function transcript(name: string, bytes: number, secret?: string, project = "-tmp-project"): string {
  const path = join(projects(), project, `${name}.jsonl`);
  mkdirSync(dirname(path), { recursive: true });
  const lines: string[] = [];
  if (secret) lines.push(record(0, `Token ${secret} deploy`));
  let size = lines.reduce((n, l) => n + l.length, 0);
  for (let i = 1; size < bytes; i++) {
    const l = record(i);
    lines.push(l);
    size += l.length;
  }
  writeFileSync(path, lines.join(""), { mode: 0o600 });
  return path;
}

function seedCodex(text = `deploy with ${SECRET} please`): string {
  const path = historyFiles("codex")[0]!;
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, `${JSON.stringify({ session_id: "s1", ts: 1, text })}\n`, { mode: 0o600 });
  return path;
}

const has = (path: string, value = SECRET) => readFileSync(path, "utf8").includes(value);

describe("init and the sweep", () => {
  it("init goes over the transcripts itself up to the threshold: no sweep", () => {
    const t = transcript("a", 20_000, SECRET);
    const codex = seedCodex();
    const r = initialScrub(["claude-code", "codex"]);
    expect(r.background).toBeUndefined();
    expect(r.outcome.status).toBe("done");
    expect(has(t)).toBe(false);
    expect(has(codex)).toBe(false);
    expect(readSweepMarker()).toBeUndefined();
    expect(sweepers).toBe(0);
  });

  it("past the threshold, init masks the prompt histories, leaves the transcripts to one sweeper, and returns at once", () => {
    process.env.SECRETGATE_SWEEP_SYNC_BYTES = "100000";
    const paths = ["a", "b", "c"].map((n) => transcript(n, 60_000, SECRET));
    const codex = seedCodex();
    const t0 = performance.now();
    const r = initialScrub(["claude-code", "codex"]);
    expect(performance.now() - t0).toBeLessThan(2_000);
    expect(r.background).toBe(paths.reduce((n, p) => n + readFileSync(p).length, 0));
    expect(has(codex)).toBe(false);
    for (const p of paths) expect(has(p)).toBe(true);
    expect(sweepers).toBe(1);
    const m = readSweepMarker()!;
    expect(m).toMatchObject({ full: true, transcripts: true, phase: "sweep", done: 0, total: r.background, claudeConfigDir: join(dir, "claude") });
    // A second init while it is pending keeps its progress, and starts no second sweep record.
    initialScrub(["claude-code"]);
    expect(readSweepMarker()!.requestedAt).toBe(m.requestedAt);
  });

  it("the sweep masks every transcript, notes itself for status, and removes the marker", async () => {
    process.env.SECRETGATE_SWEEP_SYNC_BYTES = "1";
    const paths = Array.from({ length: 5 }, (_, i) => transcript(`s${i}`, 400_000, SECRET));
    initialScrub(["claude-code"]);
    expect(runSweeper(opts)).toBe("done");
    for (const p of paths) expect(has(p)).toBe(false);
    expect(readSweepMarker()).toBeUndefined();
    const state = readScrubState(join(home(), "scrub-state.json"));
    expect(state.sweep).toMatchObject({ files: 5, secrets: 5 });
    const status = capture();
    await run(["status"], status.io);
    expect(status.text()).toMatch(/history {3}last full transcript sweep completed \S+: 5 transcript\(s\), 2 MB, 5 secret occurrence\(s\) masked/);
    expect(status.text()).not.toContain("transcript sweep pending");
    // Nothing pending: a sweeper started anyway has nothing to do.
    expect(runSweeper(opts)).toBe("idle");
  });

  it("a sweep stopped midway resumes where it was, and status shows how far it got", async () => {
    process.env.SECRETGATE_SWEEP_SYNC_BYTES = "1";
    const paths = Array.from({ length: 8 }, (_, i) => transcript(`s${i}`, 500_000, SECRET));
    requestSweep();
    const first: string[] = [];
    expect(runSweeper({ ...opts, unitBytes: 1_000_000, maxUnits: 2, onUnit: (p) => first.push(...p) })).toBe("stopped");
    const m = readSweepMarker()!;
    expect(m.cursor).toBe(first.at(-1));
    expect(m.done).toBeGreaterThan(0);
    expect(m.done).toBeLessThan(m.total);
    for (const p of paths) expect(has(p)).toBe(!first.includes(p));
    const status = capture();
    await run(["status"], status.io);
    expect(status.text()).toMatch(/history {3}transcript sweep pending .*: \d+ [KM]B of 4 MB \(\d+%\), \d+ secret occurrence\(s\) masked so far/);

    // As a crash leaves it: the sweeper's lock, of a process that is gone, a minute old.
    writeFileSync(sweeperLockPath(home()), `999999 ${hostname()} ${new Date().toISOString()}\n`, { mode: 0o600 });
    const old = new Date(Date.now() - 120_000);
    utimesSync(sweeperLockPath(home()), old, old);
    expect(sweeperRunning()).toBe(false);
    const second: string[] = [];
    expect(runSweeper({ ...opts, onUnit: (p) => second.push(...p) })).toBe("done");
    expect(second.filter((p) => first.includes(p))).toEqual([]);
    for (const p of paths) expect(has(p)).toBe(false);
    expect(readSweepMarker()).toBeUndefined();
  });

  it("a transcript too large for one unit goes over several, each going on from the last", () => {
    process.env.SECRETGATE_SWEEP_SYNC_BYTES = "1";
    const big = transcript("big", 3_000_000);
    // The secret at its end: detection has to get there.
    writeFileSync(big, readFileSync(big, "utf8") + record(9999, `Token ${SECRET} deploy`));
    // A unit's time, in references of this runner's speed: it goes over as
    // many bytes on any runner. Each unit must get past re-reading and
    // verifying what the last one did (30 ms got 114 KB, then nothing, under
    // coverage and load), and two must not reach the end, or the second
    // sweeper finishes (120 ms did it idle, 250 ms under coverage). About 2.5
    // references went 0.25 to 0.8 MB a unit, idle or under load, with or
    // without coverage: two of them, 1.6 MB at most of the 3 MB.
    const unitMs = Math.round(2.5 * scrubReferenceMs() + 10);
    requestSweep();
    const units: string[][] = [];
    expect(runSweeper({ ...opts, unitMs, maxUnits: 1, onUnit: (p) => units.push(p) })).toBe("stopped");
    const m = readSweepMarker()!;
    expect(m.started).toEqual([{ path: big, detected: expect.any(Number) }]);
    const at = m.started![0]!.detected;
    expect(at).toBeGreaterThan(0);
    expect(has(big)).toBe(true);
    expect(runSweeper({ ...opts, unitMs, maxUnits: 1 })).toBe("stopped");
    expect(readSweepMarker()!.started![0]!.detected, `unit of ${unitMs} ms`).toBeGreaterThan(at);
    expect(runSweeper({ ...opts, unitMs })).toBe("done");
    expect(has(big)).toBe(false);
  });

  it("a value a later transcript shows to be secret is masked in those finished before, in a last round", () => {
    process.env.SECRETGATE_SWEEP_SYNC_BYTES = "1";
    const value = "kQ9zX2mP7v" + "B4wL8nR3tY";
    // Sorted first, and alone in its unit: the value is bare there, nothing says it is a secret.
    const early = transcript("a-early", 1_200_000);
    writeFileSync(early, readFileSync(early, "utf8") + record(1, `the build printed ${value} at the end`));
    const late = join(projects(), "-tmp-project", "b-late.jsonl");
    writeFileSync(late, record(2, `export API_KEY=${value}`));
    requestSweep();
    const units: string[][] = [];
    expect(runSweeper({ ...opts, onUnit: (p) => units.push(p) })).toBe("done");
    expect(units[0]).toEqual([early]);
    expect(has(late, value)).toBe(false);
    expect(has(early, value)).toBe(false);
    // The last round went over the early one again.
    expect(units.at(-1)).toEqual([early]);
  });
});

describe("one sweeper at a time, and the hooks start it again", () => {
  it("a sweeper finds the lock taken and leaves; nothing starts a second one", () => {
    process.env.SECRETGATE_SWEEP_SYNC_BYTES = "1";
    const t = transcript("a", 50_000, SECRET);
    const held = tryLock(home(), sweeperLockPath(home()))!;
    try {
      expect(requestSweep().started).toBe(false);
      expect(sweepers).toBe(0);
      expect(sweeperRunning()).toBe(true);
      expect(runSweeper(opts)).toBe("busy");
      expect(resumeSweep()).toBe(false);
      expect(has(t)).toBe(true);
    } finally {
      unlock(held, home(), sweeperLockPath(home()));
    }
    expect(resumeSweep()).toBe(true);
    expect(sweepers).toBe(1);
  });

  it("the hooks' pass (scrub-history --background) starts the sweeper again when a sweep is pending, unless history scrubbing is off", async () => {
    expect(await run(["scrub-history", "--background"], capture().io)).toBe(0);
    expect(sweepers).toBe(0);
    transcript("a", 50_000, SECRET);
    requestSweep();
    expect(sweepers).toBe(1);
    process.env.SECRETGATE_NO_HISTORY_SCRUB = "1";
    expect(await run(["scrub-history", "--background"], capture().io)).toBe(0);
    expect(sweepers).toBe(1);
    delete process.env.SECRETGATE_NO_HISTORY_SCRUB;
    const out = capture();
    expect(await run(["scrub-history", "--background"], out.io)).toBe(0);
    expect(out.text() + out.errText()).toBe("");
    expect(sweepers).toBe(2);
    // `--auto` is another name for the same pass.
    expect(await run(["scrub-history", "--auto"], capture().io)).toBe(0);
    expect(sweepers).toBe(3);
    expect(await run(["scrub-history", "--sweeper"], capture().io)).toBe(0);
    expect(readSweepMarker()).toBeUndefined();
  });

  it("a scrub a hook starts while the sweeper holds the lock is queued, and taken before the sweeper's next unit", () => {
    process.env.SECRETGATE_SWEEP_SYNC_BYTES = "1";
    Array.from({ length: 4 }, (_, i) => transcript(`s${i}`, 600_000));
    requestSweep();
    let codex = "";
    let checked = false;
    const lock = join(home(), "scrub", "lock");
    expect(
      runSweeper({
        ...opts,
        onUnit: () => {
          if (codex) {
            if (!checked) expect(has(codex)).toBe(false);
            checked = true;
            return;
          }
          // The hook's pass, while the lock is taken: its files go to the queue.
          codex = seedCodex();
          const fd = tryLock(home())!;
          try {
            expect(backgroundScrub().status).toBe("queued");
          } finally {
            unlock(fd, home(), lock);
          }
          expect(has(codex)).toBe(true);
        },
      }),
    ).toBe("done");
    expect(checked).toBe(true);
  });
});

describe("scrub-history", () => {
  // Hooks and OpenCode plugins installed by v1.12.0 start exactly this
  // command line: it must stay the hooks' incremental pass, never a sweep.
  it("--background, as v1.12.0's hooks and plugin run it, is the incremental pass and starts no transcript sweep when none is pending", async () => {
    expect(AUTO_PASS_FLAG).toBe("--background");
    const t = transcript("a", 50_000, SECRET);
    const codex = seedCodex();
    const out = capture();
    expect(await run(["scrub-history", "--background"], out.io)).toBe(0);
    expect(out.text() + out.errText()).toBe("");
    // The incremental pass: the prompt history is masked, and the pass recorded.
    expect(has(codex)).toBe(false);
    expect(readScrubState(join(home(), "scrub-state.json")).last).toBeDefined();
    // No sweep asked for, none started; the transcripts are left to their own sessions' hooks.
    expect(readSweepMarker()).toBeUndefined();
    expect(sweepers).toBe(0);
    expect(sweeperRunning()).toBe(false);
    expect(has(t)).toBe(true);
  });

  it("--sweep hands the full pass to the sweeper: prompt histories first, then the transcripts", async () => {
    const t = transcript("a", 50_000, SECRET);
    const codex = seedCodex();
    const out = capture();
    expect(await run(["scrub-history", "--sweep"], out.io)).toBe(0);
    expect(out.text()).toMatch(
      /^history: a low-priority background pass goes over the prompt history, the logs and \d+ KB of Claude Code transcripts; `secretgate status` shows progress\.\n$/,
    );
    expect(sweepers).toBe(1);
    expect(has(codex)).toBe(true);
    const status = capture();
    await run(["status"], status.io);
    expect(status.text()).toContain("background pass pending");
    const units: string[][] = [];
    expect(runSweeper({ ...opts, onUnit: (p) => units.push(p) })).toBe("done");
    expect(units[0]).toContain(codex);
    expect(has(codex)).toBe(false);
    expect(has(t)).toBe(false);
    // Asked again while one is pending: the same sweep, now with the other agents.
    expect(await run(["scrub-history", "--sweep", "--codex"], capture().io)).toBe(0);
    const again = capture();
    expect(await run(["scrub-history", "--sweep"], again.io)).toBe(0);
    expect(again.text()).toContain("a background pass is already under way");
    expect(await run(["scrub-history", "--sweep", "--dry-run"], capture().io)).toBe(2);
  });

  it("over many transcripts the foreground pass says so on stderr, and a pending sweep is then done", async () => {
    process.env.SECRETGATE_SWEEP_SYNC_BYTES = "1000";
    const t = transcript("a", 50_000, SECRET);
    requestSweep();
    expect(readSweepMarker()).toBeDefined();
    const out = capture();
    expect(await run(["scrub-history", "--claude-code"], out.io)).toBe(0);
    expect(out.errText()).toMatch(/^scrub-history: going over \d+ KB of Claude Code transcripts; this takes a while\.\n/);
    expect(has(t)).toBe(false);
    expect(readSweepMarker()).toBeUndefined();
    expect(readScrubState(join(home(), "scrub-state.json")).sweep).toMatchObject({ files: 1, secrets: 1 });
    // A sweeper still waiting finds nothing to do.
    expect(runSweeper(opts)).toBe("idle");
  });

  it("the marker is never read through a link, nor taken when malformed", () => {
    mkdirSync(join(home(), "scrub"), { recursive: true, mode: 0o700 });
    writeFileSync(sweepMarkerPath(home()), "{not json");
    expect(readSweepMarker()).toBeUndefined();
    writeFileSync(sweepMarkerPath(home()), JSON.stringify({ version: 2 }));
    expect(readSweepMarker()).toBeUndefined();
    // A real marker, reached through a link: refused.
    requestSweep({ transcripts: false });
    const real = join(dir, "marker.json");
    renameSync(sweepMarkerPath(home()), real);
    symlinkSync(real, sweepMarkerPath(home()));
    expect(readSweepMarker()).toBeUndefined();
    expect(runSweeper(opts)).toBe("idle");
    expect(claudeTranscripts()).toEqual([]);
  });
});

describe("a real sweeper process", () => {
  const alive = (pid: number) => {
    try {
      process.kill(pid, 0);
      return true;
    } catch {
      return false;
    }
  };
  const waitFor = async (check: () => boolean, ms: number) => {
    const until = Date.now() + ms;
    while (!check() && Date.now() < until) await new Promise((r) => setTimeout(r, 25));
    return check();
  };

  it("sweeps at the lowest priority, alone, while a hook's scrub of Codex history completes within seconds", async () => {
    process.env.SECRETGATE_SWEEP_SYNC_BYTES = "1";
    for (let i = 0; i < 12; i++) transcript(`s${i}`, 7_000_000);
    // The real detached program (the committed bundle), as init starts it.
    setSweepSpawner(undefined);
    requestSweep({ env: { ...process.env } });
    expect(await waitFor(() => sweeperRunning(), 15_000)).toBe(true);
    const pid = Number(readFileSync(sweeperLockPath(home()), "utf8").split(/\s+/)[0]);
    try {
      if (process.platform !== "win32") expect(getPriority(pid)).toBe(19);
      // A second one finds the first at work and leaves at once.
      const self = childInvocation();
      const second = spawn(self.file, [...self.args, "scrub-history", "--sweeper"], { env: process.env, stdio: "ignore" });
      expect(await new Promise<number | null>((resolve) => second.on("exit", resolve))).toBe(0);
      expect(resumeSweep()).toBe(false);
      // Once it has a unit behind it, the hook's pass.
      expect(await waitFor(() => readSweepMarker()?.known !== undefined, 20_000)).toBe(true);
      const codex = seedCodex();
      const t0 = performance.now();
      backgroundScrub();
      let pending = false;
      const masked = await waitFor(() => {
        if (has(codex)) return false;
        pending = readSweepMarker() !== undefined;
        return true;
      }, 10_000);
      expect(masked).toBe(true);
      expect(performance.now() - t0).toBeLessThan(5_000);
      // Masked while the sweep was still under way.
      expect(pending).toBe(true);
    } finally {
      if (alive(pid)) process.kill(pid, "SIGKILL");
      await waitFor(() => !alive(pid), 5_000);
    }
  }, 60_000);
});
