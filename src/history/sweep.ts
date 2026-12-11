import { spawn } from "node:child_process";
import { closeSync, existsSync, constants as fsConstants, fstatSync, lstatSync, openSync, readSync, unlinkSync } from "node:fs";
import { homedir, constants as osConstants, setPriority } from "node:os";
import { join } from "node:path";
import { loadUserAllowlist } from "../config.js";
import type { UserAllowlist } from "../engine/allowlist.js";
import { writeFileAtomic } from "../fs-atomic.js";
import { childInvocation } from "../self.js";
import { defaultVaultHome } from "../vault/vault.js";
import {
  type AgentScrubResult,
  BACKGROUND_SCRUB_BUDGET_MS,
  claudeTranscripts,
  type HistoryAgent,
  type HistoryScrubOutcome,
  type HistoryTarget,
  historyScrubDisabled,
  lockHeld,
  makeHome,
  openScrubDir,
  passOver,
  queueHasWork,
  scrubLockDir,
  scrubMayWrite,
  scrubTargets,
  sizeOf,
  targetsOf,
  touchLock,
  tryLock,
  unlock,
} from "./agents.js";
import { recordScrubPass, recordSweep, runSteps } from "./scrub.js";

// The sweep: every Claude Code transcript, gone over in the background.
//
// Transcripts can weigh gigabytes, and detection reads a few megabytes a
// second: a pass over all of them takes an hour or more. `init` does the small
// part itself (the prompt histories, OpenCode's logs, and the transcripts when
// they weigh SWEEP_SYNC_BYTES at most); past that it leaves a marker,
// `scrub/sweep.json`, and starts ONE detached sweeper (`scrub-history
// --sweeper`), and returns.
//
// The sweeper runs at the lowest priority the system offers, and in units of
// about a second of work: it takes the scrub lock for a unit, then lets go of
// it, so a scrubber a hook starts gets in between, and a prompt the user typed
// in Codex is masked within seconds whatever the sweep is doing. Before each
// unit it goes over what the hooks queued while it held the lock. Each unit
// is an incremental pass (see history/scrub.ts): its progress, per file, is in
// the scrub state, and the sweep's own (the last transcript done, the ones
// started) in the marker, so a sweeper killed by sleep, a logout or a crash is
// resumed where it stopped. A file's first visit ignores the state, as
// `scrub-history` does; the next ones go on from it.
//
// Units are passes of their own: a value one of them records is not masked in
// the files earlier units finished. The marker remembers up to which file
// that is, and once every transcript was visited a last, incremental, round
// goes over those again: a search for the newer values only.
//
// One sweeper at a time: it holds `scrub/sweeper`, a lock with the scrub
// lock's rules (it names its holder, is refreshed as the sweeper works, and is
// taken over once stale). Whatever starts a background scrub (a hook, the
// OpenCode plugin, `init`) starts the sweeper again when the marker is there
// and no sweeper holds that lock. The sweeper removes the marker when it is
// done, and notes the sweep in the scrub state, for `status`.
//
// `uninstall --purge` stops it (see agents.ts): a sweeper that finds the
// uninstall's tombstone, or secretgate's home gone, before a unit or once it
// holds the scrub lock, lets go and exits; it never makes the home again.

/** Up to this many bytes of transcripts, `init` goes over them itself; past it, the sweep does. */
export const SWEEP_SYNC_BYTES = 64 * 1024 * 1024;

/** The internal option of `scrub-history` that runs the sweeper. */
export const SWEEP_FLAG = "--sweeper";

/** The threshold, which `SECRETGATE_SWEEP_SYNC_BYTES` overrides (tests). */
export function sweepSyncBytes(env: NodeJS.ProcessEnv = process.env): number {
  const raw = (env.SECRETGATE_SWEEP_SYNC_BYTES ?? "").trim();
  return /^\d+$/.test(raw) ? Number(raw) : SWEEP_SYNC_BYTES;
}

/** A unit's detection, in ms; its masking ends half as much later. */
const UNIT_MS = 1_000;
/** A unit's first size, and its bounds: the next one is sized on how fast the last went. */
const UNIT_START_BYTES = 1024 * 1024;
const UNIT_MIN_BYTES = 64 * 1024;
const UNIT_MAX_BYTES = 64 * 1024 * 1024;
const UNIT_FILES = 64;
const MAX_STALL = 16;
/** Between two units, the scrub lock is free this long: for `init` or `scrub-history`, waiting for it. */
const UNIT_GAP_MS = 100;
/** How often a sweeper waiting for the scrub lock looks again. */
const LOCK_POLL_MS = 100;
const MARKER_MAX_BYTES = 1024 * 1024;
const NOFOLLOW = fsConstants.O_NOFOLLOW ?? 0;
const sleeper = new Int32Array(new SharedArrayBuffer(4));
const sleep = (ms: number) => Atomics.wait(sleeper, 0, 0, ms);

export interface SweepMarker {
  version: 1;
  /** when it was asked for: a sweeper only writes over the marker it started with */
  requestedAt: string;
  /** Claude Code's configuration directory, as the request saw it: the transcripts are under its projects/ */
  claudeConfigDir: string;
  /** the first visit of each file ignores the incremental state */
  full: boolean;
  /** `scrub-history --sweep`: these agents' prompt histories and logs go first, in full */
  agents?: HistoryAgent[];
  historiesDone?: boolean;
  /** whether the Claude Code transcripts are swept */
  transcripts: boolean;
  /** sweep: every transcript; catch-up: those finished before the vault last grew, again */
  phase: "sweep" | "catch-up";
  /** the transcripts up to this one (in sorted order) were all visited */
  cursor?: string;
  /** visited, not finished: continued from the incremental state, with how far detection got */
  started?: Array<{ path: string; detected: number }>;
  /** the transcripts up to this one were finished before the vault last grew */
  behind?: string;
  /** vault entries the last unit masked with */
  known?: number;
  /** bytes of the transcripts finished in this phase, and of all of them (as last counted) */
  done: number;
  total: number;
  /** transcripts finished, occurrences masked: the whole sweep */
  files: number;
  secrets: number;
  updatedAt?: string;
}

export const sweepMarkerPath = (home = defaultVaultHome()) => join(scrubLockDir(home), "sweep.json");
export const sweeperLockPath = (home = defaultVaultHome()) => join(scrubLockDir(home), "sweeper");

const isAgent = (a: unknown): a is HistoryAgent => a === "claude-code" || a === "codex" || a === "opencode";
const num = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : 0);

/** The marker, if a sweep is pending; never through a link, never throws. */
export function readSweepMarker(home = defaultVaultHome()): SweepMarker | undefined {
  const path = sweepMarkerPath(home);
  let fd: number;
  try {
    // The scrub directory is the user's alone (checked when it was made); a missing one holds no marker.
    if (lstatSync(scrubLockDir(home)).isSymbolicLink()) return undefined;
    fd = openSync(path, fsConstants.O_RDONLY | NOFOLLOW);
  } catch {
    return undefined;
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > MARKER_MAX_BYTES) return undefined;
    const buf = Buffer.alloc(st.size);
    let at = 0;
    while (at < buf.length) {
      const n = readSync(fd, buf, at, buf.length - at, at);
      if (n === 0) break;
      at += n;
    }
    const m = JSON.parse(buf.toString("utf8", 0, at)) as Partial<SweepMarker>;
    if (m?.version !== 1 || typeof m.requestedAt !== "string" || typeof m.claudeConfigDir !== "string") return undefined;
    const str = (v: unknown) => (typeof v === "string" ? v : undefined);
    const started = Array.isArray(m.started)
      ? m.started.filter((s) => s && typeof s.path === "string").map((s) => ({ path: s.path, detected: num(s.detected) }))
      : [];
    const cursor = str(m.cursor);
    const behind = str(m.behind);
    return {
      version: 1,
      requestedAt: m.requestedAt,
      claudeConfigDir: m.claudeConfigDir,
      full: m.full !== false,
      ...(Array.isArray(m.agents) ? { agents: m.agents.filter(isAgent) } : {}),
      ...(m.historiesDone ? { historiesDone: true } : {}),
      transcripts: m.transcripts !== false,
      phase: m.phase === "catch-up" ? "catch-up" : "sweep",
      ...(cursor !== undefined ? { cursor } : {}),
      ...(started.length > 0 ? { started } : {}),
      ...(behind !== undefined ? { behind } : {}),
      ...(typeof m.known === "number" ? { known: num(m.known) } : {}),
      done: num(m.done),
      total: num(m.total),
      files: num(m.files),
      secrets: num(m.secrets),
      ...(typeof m.updatedAt === "string" ? { updatedAt: m.updatedAt } : {}),
    };
  } catch {
    return undefined;
  } finally {
    closeSync(fd);
  }
}

function writeSweepMarker(home: string, marker: SweepMarker): void {
  openScrubDir(home);
  writeFileAtomic(sweepMarkerPath(home), JSON.stringify({ ...marker, updatedAt: new Date().toISOString() }), 0o600);
}

// Change the marker this sweep started with; a marker removed, or asked for again since, is left alone.
function updateSweepMarker(home: string, requestedAt: string, update: (m: SweepMarker) => void): boolean {
  const m = readSweepMarker(home);
  if (!m || m.requestedAt !== requestedAt) return false;
  update(m);
  writeSweepMarker(home, m);
  return true;
}

/** Remove the marker: nothing left to sweep. Never throws. */
export function clearSweepMarker(home = defaultVaultHome()): void {
  try {
    unlinkSync(sweepMarkerPath(home));
  } catch {
    // gone already
  }
}

/** Is a sweeper at work (its lock taken, not stale)? */
export const sweeperRunning = (home = defaultVaultHome()): boolean => lockHeld(sweeperLockPath(home));

/** How the sweeper is started (tests: in-process, or recorded). */
export type SweepSpawner = (env: NodeJS.ProcessEnv) => void;

// The running program again (as the hooks start the background pass),
// detached, from the home directory: it holds no project's directory busy.
const spawnSweeperProcess: SweepSpawner = (env) => {
  const self = childInvocation();
  const cwd = env.HOME || homedir();
  const child = spawn(self.file, [...self.args, "scrub-history", SWEEP_FLAG], {
    ...(existsSync(cwd) ? { cwd } : {}),
    env,
    detached: true,
    stdio: "ignore",
    windowsHide: true,
  });
  child.on("error", () => {});
  child.unref();
};

let sweepSpawner: SweepSpawner = spawnSweeperProcess;

export function setSweepSpawner(s: SweepSpawner | undefined): void {
  sweepSpawner = s ?? spawnSweeperProcess;
}

/**
 * Start the sweeper if a sweep is pending and none is at work. Run by
 * whatever starts a background scrub; `SECRETGATE_NO_HISTORY_SCRUB` turns it
 * off, as it does them. Returns whether it started one; never throws.
 */
export function resumeSweep(env: NodeJS.ProcessEnv = process.env, home = defaultVaultHome()): boolean {
  try {
    if (historyScrubDisabled(env) || !scrubMayWrite(home) || !readSweepMarker(home) || sweeperRunning(home)) return false;
    sweepSpawner(env);
    return true;
  } catch {
    return false;
  }
}

/** Every transcript's bytes. */
export const transcriptBytes = (env: NodeJS.ProcessEnv = process.env): number => claudeTranscripts(env).reduce((n, p) => n + sizeOf(p), 0);

export interface SweepRequest {
  env?: NodeJS.ProcessEnv;
  home?: string;
  /** `scrub-history --sweep`: these agents' prompt histories and logs too, first */
  agents?: readonly HistoryAgent[];
  /** sweep the transcripts (default true) */
  transcripts?: boolean;
}

/**
 * Ask for a sweep and start the sweeper. A sweep pending already goes on from
 * where it is, with these agents added. Returns the transcripts' bytes, and
 * whether a sweep was pending already.
 */
export function requestSweep(req: SweepRequest = {}): { bytes: number; pending: boolean; started: boolean } {
  const env = req.env ?? process.env;
  const home = req.home ?? defaultVaultHome();
  // `init` and `scrub-history --sweep`: the user's own request, which may make the home.
  makeHome(home);
  const transcripts = req.transcripts !== false;
  const claudeConfigDir = env.CLAUDE_CONFIG_DIR || join(env.HOME || homedir(), ".claude");
  const bytes = transcripts ? transcriptBytes(env) : 0;
  const pending = readSweepMarker(home);
  if (pending) {
    const agents = [...new Set([...(pending.agents ?? []), ...(req.agents ?? [])])];
    const added = agents.length > (pending.agents?.length ?? 0);
    if (added || (transcripts && !pending.transcripts))
      updateSweepMarker(home, pending.requestedAt, (m) => {
        if (agents.length > 0) m.agents = agents;
        if (added) delete m.historiesDone;
        if (transcripts) m.transcripts = true;
      });
  } else
    writeSweepMarker(home, {
      version: 1,
      requestedAt: new Date().toISOString(),
      claudeConfigDir,
      full: true,
      ...(req.agents && req.agents.length > 0 ? { agents: [...req.agents] } : {}),
      transcripts,
      phase: "sweep",
      done: 0,
      total: bytes,
      files: 0,
      secrets: 0,
    });
  // A pass the user asked for: started whatever SECRETGATE_NO_HISTORY_SCRUB says.
  let started = false;
  if (!sweeperRunning(home))
    try {
      sweepSpawner(env);
      started = true;
    } catch {
      // The next hook starts it.
    }
  return { bytes, pending: pending !== undefined, started };
}

export interface InitialScrub {
  outcome: HistoryScrubOutcome;
  /** the transcripts were left to the sweep: their bytes */
  background?: number;
}

/**
 * `init`'s pass: the prompt histories and OpenCode's logs, in full, and the
 * Claude Code transcripts too when they weigh sweepSyncBytes at most. Past
 * that, the transcripts go to the sweep, and this returns at once. `onSync`
 * hears the transcripts' bytes before a pass that goes over them.
 */
export function initialScrub(
  agents: readonly HistoryAgent[],
  env: NodeJS.ProcessEnv = process.env,
  onSync?: (bytes: number) => void,
  home = defaultVaultHome(),
): InitialScrub {
  const claude = agents.includes("claude-code");
  const bytes = claude ? transcriptBytes(env) : 0;
  const sync = bytes <= sweepSyncBytes(env);
  if (claude && sync) onSync?.(bytes);
  const targets = targetsOf(agents, env, "all").filter((t) => sync || t.kind !== "transcript");
  const outcome = scrubTargets(targets, { env, full: true, wait: true });
  if (outcome.status === "unreadable-vault") return { outcome };
  if (!claude) {
    resumeSweep(env, home);
    return { outcome };
  }
  if (sync) {
    // Every transcript was just gone over: a sweep pending for them alone is done.
    const pending = readSweepMarker(home);
    if (outcome.status === "done" && pending && (pending.agents ?? []).every((a) => agents.includes(a))) clearSweepMarker(home);
    else resumeSweep(env, home);
    return { outcome };
  }
  requestSweep({ env, home });
  return { outcome, background: bytes };
}

export interface SweepOptions {
  home?: string;
  env?: NodeJS.ProcessEnv;
  /** A unit's detection time, in ms (default UNIT_MS). */
  unitMs?: number;
  /** A unit's bytes, fixed (default: sized on how fast the last unit went). */
  unitBytes?: number;
  /** The free time between two units, in ms (default UNIT_GAP_MS). */
  gapMs?: number;
  /** For tests: stop (the marker left as it is) after this many units. */
  maxUnits?: number;
  /** For tests: the files of each unit, once it is done. */
  onUnit?: (paths: string[]) => void;
  /** Lower this process's priority (default true). */
  lowPriority?: boolean;
}

/**
 * busy: another sweeper is at work; idle: no sweep pending; cleared: the sweep
 * was finished or called off meanwhile; uninstalling: secretgate is being
 * uninstalled, or its home is gone.
 */
export type SweepOutcome = "done" | "busy" | "idle" | "cleared" | "stopped" | "uninstalling" | "unreadable-vault";

// The lowest priority there is: nice 19 on POSIX, IDLE_PRIORITY_CLASS on Windows (what PRIORITY_LOW maps to there).
function lowerPriority(): void {
  try {
    setPriority(osConstants.priority.PRIORITY_LOW);
  } catch {
    // Best effort.
  }
}

interface Unit {
  targets: HistoryTarget[];
  full: boolean;
  /** histories: the prompt histories and logs, no deadline */
  kind: "histories" | "transcripts";
  /** transcripts started by an earlier unit, gone on with */
  resumed?: boolean;
}

/**
 * The sweeper (`scrub-history --sweeper`): goes over what the marker asks for,
 * unit by unit, until it is done, and removes the marker. Never prints.
 */
export function runSweeper(opts: SweepOptions = {}): SweepOutcome {
  const home = opts.home ?? defaultVaultHome();
  const lockPath = sweeperLockPath(home);
  if (opts.lowPriority !== false) lowerPriority();
  if (!readSweepMarker(home)) return "idle";
  if (!scrubMayWrite(home)) return "uninstalling";
  const held = tryLock(home, lockPath);
  if (held === undefined) return "busy";
  try {
    if (!scrubMayWrite(home)) return "uninstalling";
    return sweep(home, lockPath, opts);
  } finally {
    unlock(held, home, lockPath);
  }
}

function sweep(home: string, lockPath: string, opts: SweepOptions): SweepOutcome {
  const first = readSweepMarker(home);
  if (!first) return "idle";
  const { requestedAt } = first;
  const env: NodeJS.ProcessEnv = { ...(opts.env ?? process.env), CLAUDE_CONFIG_DIR: first.claudeConfigDir };
  const allowlist: UserAllowlist = loadUserAllowlist(home);
  const files = first.transcripts ? claudeTranscripts(env) : [];
  const sizes = new Map(files.map((f) => [f, sizeOf(f)]));
  const all = files.reduce((n, f) => n + sizes.get(f)!, 0);
  updateSweepMarker(home, requestedAt, (m) => {
    if (m.phase === "sweep") m.total = all;
  });
  const unitMs = opts.unitMs ?? UNIT_MS;
  let budget = opts.unitBytes ?? UNIT_START_BYTES;
  let units = 0;
  // A unit that left its files where they were (reading and verifying a huge
  // one took its time): the next one gets twice as long, up to MAX_STALL.
  let stall = 1;
  for (;;) {
    if (!scrubMayWrite(home)) return "uninstalling";
    touchLock(home, lockPath);
    if (!readSweepMarker(home)) return "cleared";
    // What the hooks queued while this sweeper held the lock goes first.
    drainQueue(home, env, allowlist);
    const marker = readSweepMarker(home);
    if (!marker || marker.requestedAt !== requestedAt) return "cleared";
    const unit = nextUnit(marker, files, sizes, budget, env, home);
    if (!unit) return finish(home, lockPath, requestedAt, first.transcripts ? { bytes: all, files: files.length } : undefined) ? "done" : "cleared";
    if (opts.maxUnits !== undefined && units >= opts.maxUnits) return "stopped";
    const fd = waitForScrubLock(home, lockPath, requestedAt);
    if (fd === undefined) return scrubMayWrite(home) ? "cleared" : "uninstalling";
    const t0 = performance.now();
    let results: AgentScrubResult[];
    try {
      if (!scrubMayWrite(home)) return "uninstalling";
      // Called off while this sweeper waited for the lock (a full `scrub-history` went over everything).
      if (readSweepMarker(home)?.requestedAt !== requestedAt) return "cleared";
      const ms = unitMs * stall;
      const deadlines = unit.kind === "histories" ? { detect: undefined, mask: undefined } : { detect: t0 + ms, mask: t0 + Math.round(ms * 1.5) };
      results = runSteps(passOver(unit.targets, { allowlist, ...(unit.full ? { full: true } : {}) }, deadlines, false, home));
      if (results.some((r) => r.error === "vault")) return "unreadable-vault";
      const progressed =
        results.some((r) => r.status !== "scanned" || !r.partial) ||
        results.reduce((n, r) => n + (r.detected ?? 0), 0) > (marker.started ?? []).reduce((n, s) => n + s.detected, 0);
      stall = progressed ? 1 : Math.min(MAX_STALL, stall * 2);
      updateSweepMarker(home, requestedAt, (m) => advance(m, unit, results, sizes));
    } finally {
      unlock(fd, home);
    }
    units++;
    opts.onUnit?.(unit.targets.map((t) => t.path));
    // The next unit's size, on how fast this one went: a unit that finished
    // its files says how fast they go; new files left unfinished, that it
    // was too large. (Files already started are taken whatever the size.)
    const elapsed = Math.max(1, performance.now() - t0);
    if (unit.kind === "transcripts" && opts.unitBytes === undefined) {
      if (results.every((r) => r.status !== "scanned" || !r.partial)) {
        const bytes = unit.targets.reduce((n, t) => n + (sizes.get(t.path) ?? 0), 0);
        if (!unit.resumed) budget = Math.min(UNIT_MAX_BYTES, Math.max(UNIT_MIN_BYTES, Math.round((bytes / elapsed) * unitMs * 0.8)));
      } else if (!unit.resumed) budget = Math.max(UNIT_MIN_BYTES, Math.round(budget / 2));
    }
    sleep(opts.gapMs ?? UNIT_GAP_MS);
  }
}

// Go over the queue, if anything is in it: the pass the hooks would have made.
function drainQueue(home: string, env: NodeJS.ProcessEnv, allowlist: UserAllowlist): void {
  try {
    if (queueHasWork(home, new Set(), env)) scrubTargets([], { home, env, allowlist, budgetMs: BACKGROUND_SCRUB_BUDGET_MS });
  } catch {
    // The next unit tries again.
  }
}

// The scrub lock, waited for as long as the sweep is still asked for (and secretgate not uninstalled).
function waitForScrubLock(home: string, lockPath: string, requestedAt: string): number | undefined {
  for (;;) {
    if (!scrubMayWrite(home)) return undefined;
    const fd = tryLock(home);
    if (fd !== undefined) return fd;
    if (readSweepMarker(home)?.requestedAt !== requestedAt) return undefined;
    touchLock(home, lockPath);
    sleep(LOCK_POLL_MS);
  }
}

function nextUnit(
  m: SweepMarker,
  files: readonly string[],
  sizes: Map<string, number>,
  budget: number,
  env: NodeJS.ProcessEnv,
  home: string,
): Unit | undefined {
  if (m.agents && m.agents.length > 0 && !m.historiesDone) {
    const targets = targetsOf(m.agents, env, "all").filter((t) => t.kind !== "transcript");
    return { targets, full: true, kind: "histories" };
  }
  const transcript = (path: string): HistoryTarget => ({ agent: "claude-code", path, kind: "transcript" });
  // The ones started first, from where they are.
  const started = (m.started ?? []).filter((s) => sizes.has(s.path)).map((s) => transcript(s.path));
  if (started.length > 0) return { targets: started, full: false, kind: "transcripts", resumed: true };
  if (m.phase === "sweep") {
    const next = take(files, sizes, m.cursor, undefined, budget);
    if (next.length > 0) return { targets: next.map(transcript), full: m.full, kind: "transcripts" };
    if (m.behind === undefined) return undefined;
    // Every transcript visited: those finished before the vault last grew, again.
    const behind = m.behind;
    const total = files.filter((f) => f <= behind).reduce((n, f) => n + sizes.get(f)!, 0);
    updateSweepMarker(home, m.requestedAt, (u) => {
      u.phase = "catch-up";
      delete u.cursor;
      delete u.started;
      u.done = 0;
      u.total = total;
    });
    m.phase = "catch-up";
    delete m.cursor;
  }
  const next = take(files, sizes, m.cursor, m.behind, budget);
  return next.length > 0 ? { targets: next.map(transcript), full: false, kind: "transcripts" } : undefined;
}

// The files after `cursor` (and up to `last`), as many as `budget` bytes hold (one at least).
function take(files: readonly string[], sizes: Map<string, number>, cursor: string | undefined, last: string | undefined, budget: number): string[] {
  const out: string[] = [];
  let bytes = 0;
  for (const f of files) {
    if (cursor !== undefined && f <= cursor) continue;
    if (last !== undefined && f > last) break;
    const size = sizes.get(f) ?? 0;
    if (out.length > 0 && (bytes + size > budget || out.length >= UNIT_FILES)) break;
    out.push(f);
    bytes += size;
  }
  return out;
}

// The marker, once a unit is done.
function advance(m: SweepMarker, unit: Unit, results: readonly AgentScrubResult[], sizes: Map<string, number>): void {
  m.secrets += results.reduce((n, r) => n + r.secrets, 0);
  if (unit.kind === "histories") {
    m.historiesDone = true;
    return;
  }
  const finished = results.filter((r) => r.status !== "scanned" || !r.partial);
  const unfinished = results.filter((r) => r.status === "scanned" && r.partial);
  const before = m.cursor;
  const last = unit.targets.at(-1)!.path;
  if (m.cursor === undefined || last > m.cursor) m.cursor = last;
  m.done += finished.reduce((n, r) => n + (sizes.get(r.path) ?? 0), 0);
  if (unfinished.length > 0) m.started = unfinished.map((r) => ({ path: r.path, detected: r.detected ?? 0 }));
  else delete m.started;
  if (m.phase !== "sweep") return;
  m.files += finished.length;
  // The vault grew: the files finished before this unit were masked with fewer values.
  const known = results.reduce((n, r) => (r.status === "scanned" ? Math.max(n, r.known) : n), -1);
  if (known < 0) return;
  if (m.known !== undefined && known > m.known && before !== undefined && (m.behind === undefined || before > m.behind)) m.behind = before;
  m.known = Math.max(m.known ?? 0, known);
}

// The sweep went to its end: noted for `status` (a sweep of the transcripts), and the marker goes.
function finish(home: string, lockPath: string, requestedAt: string, transcripts: { bytes: number; files: number } | undefined): boolean {
  const fd = waitForScrubLock(home, lockPath, requestedAt);
  if (fd === undefined) return false;
  try {
    const m = readSweepMarker(home);
    if (!m || m.requestedAt !== requestedAt || !scrubMayWrite(home)) return false;
    try {
      const statePath = join(home, "scrub-state.json");
      if (transcripts) recordSweep({ ...transcripts, secrets: m.secrets }, statePath);
      if (m.secrets > 0) recordScrubPass(m.secrets, statePath);
    } catch {
      // Bookkeeping for `status` only.
    }
    clearSweepMarker(home);
    return true;
  } finally {
    unlock(fd, home);
  }
}

/** `scrub-history` went over every transcript in the foreground: noted as a sweep, for `status`. Never throws. */
export function recordForegroundSweep(results: readonly AgentScrubResult[], home = defaultVaultHome()): void {
  const transcripts = results.filter((r) => r.kind === "transcript" && r.status === "scanned");
  try {
    recordSweep(
      {
        bytes: transcripts.reduce((n, r) => n + sizeOf(r.path), 0),
        files: transcripts.length,
        secrets: transcripts.reduce((n, r) => n + r.secrets, 0),
      },
      join(home, "scrub-state.json"),
    );
  } catch {
    // Bookkeeping for `status` only.
  }
}

/** What `status` shows of the sweep. */
export interface SweepStatus {
  marker?: SweepMarker;
  running: boolean;
}

export function sweepStatus(home = defaultVaultHome()): SweepStatus {
  const marker = readSweepMarker(home);
  return { ...(marker ? { marker } : {}), running: marker !== undefined && sweeperRunning(home) };
}

/** Bytes, as `status` and `init` print them. */
export function formatBytes(n: number): string {
  if (n >= 1024 ** 3) return `${(n / 1024 ** 3).toFixed(1)} GB`;
  if (n >= 1024 ** 2) return `${Math.round(n / 1024 ** 2)} MB`;
  if (n >= 1024) return `${Math.round(n / 1024)} KB`;
  return `${n} B`;
}
