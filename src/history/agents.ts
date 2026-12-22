import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  type Dirent,
  existsSync,
  constants as fsConstants,
  fstatSync,
  lstatSync,
  lutimesSync,
  mkdirSync,
  openSync,
  readdirSync,
  readlinkSync,
  readSync,
  realpathSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { homedir, hostname } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { loadUserAllowlist } from "../config.js";
import type { UserAllowlist } from "../engine/allowlist.js";
import { childInvocation } from "../self.js";
import { defaultVaultHome, Vault } from "../vault/vault.js";
import { recordScrubPass, runSteps, runStepsSliced, type ScrubResult, type Steps, scrubFilesSteps } from "./scrub.js";

export type HistoryAgent = "claude-code" | "codex" | "opencode";
export const HISTORY_AGENTS: readonly HistoryAgent[] = ["claude-code", "codex", "opencode"];

/** The background pass's budget for detection; masking known values is not bounded. */
export const BACKGROUND_SCRUB_BUDGET_MS = 10_000;

// The files where each host keeps prompts as the user typed them. Measured on
// Claude Code 2.1.345, Codex 0.177 and OpenCode 2.5.1:
// - Codex and OpenCode append the raw prompt to their prompt history before
//   any hook runs; Claude Code records one there only once its hook let it
//   through, and is covered all the same.
// - Claude Code's session transcript (<config>/projects/<project>/<session>.jsonl,
//   a subagent's under <session>/subagents/) gets a raw copy of the prompt
//   too, in a `queue-operation` record written BEFORE the UserPromptSubmit
//   hook runs, even for a prompt the hook then blocks (`claude -p "<prompt>"`
//   included). Its other records are written after the hook.
// - OpenCode logs its own command line (`cli starting … args=[…]`) in
//   <data>/opencode/log/*.log: `opencode run "<prompt>"` leaves the raw
//   prompt there.
// - Codex rollouts receive the prompt after the hook, already masked; neither
//   Codex nor Claude Code logs its command line by default.
// Paths follow the environment the HOST runs with (`run --env CODEX_HOME=…`
// included), so callers pass it.
export function historyFiles(agent: HistoryAgent, env: NodeJS.ProcessEnv = process.env): string[] {
  const home = env.HOME || homedir();
  if (agent === "claude-code") return [join(claudeConfigDir(env), "history.jsonl")];
  if (agent === "codex") return [join(env.CODEX_HOME || join(home, ".codex"), "history.jsonl")];
  const state = join(env.XDG_STATE_HOME || join(home, ".local", "state"), "opencode");
  // The stash holds drafts set aside unsent: never screened by any hook.
  return [join(state, "prompt-history.jsonl"), join(state, "prompt-stash.jsonl")];
}

const claudeConfigDir = (env: NodeJS.ProcessEnv): string => env.CLAUDE_CONFIG_DIR || join(env.HOME || homedir(), ".claude");

/** Where Claude Code keeps its session transcripts. */
export const claudeProjectsDir = (env: NodeJS.ProcessEnv = process.env): string => join(claudeConfigDir(env), "projects");

/** Where OpenCode keeps its log files. */
export const opencodeLogDir = (env: NodeJS.ProcessEnv = process.env): string =>
  join(env.XDG_DATA_HOME || join(env.HOME || homedir(), ".local", "share"), "opencode", "log");

// projects/<project>/<session>.jsonl is depth 2; a subagent's,
// projects/<project>/<session>/subagents/agent-<id>.jsonl, depth 4.
const TRANSCRIPT_DEPTH = 4;

/** Every Claude Code session transcript, subagents' included, sorted (no link followed). */
export function claudeTranscripts(env: NodeJS.ProcessEnv = process.env): string[] {
  const out: string[] = [];
  const walk = (dir: string, depth: number) => {
    let entries: Dirent[];
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const path = join(dir, e.name);
      if (e.isDirectory()) {
        if (depth < TRANSCRIPT_DEPTH) walk(path, depth + 1);
      } else if (e.isFile() && e.name.endsWith(".jsonl")) out.push(path);
    }
  };
  walk(claudeProjectsDir(env), 1);
  return out.sort();
}

/** OpenCode's log files, newest first (no link followed). */
export function opencodeLogs(env: NodeJS.ProcessEnv = process.env): string[] {
  const dir = opencodeLogDir(env);
  let names: string[];
  try {
    names = readdirSync(dir);
  } catch {
    return [];
  }
  const logs: Array<{ path: string; mtime: number }> = [];
  for (const name of names) {
    if (!name.endsWith(".log")) continue;
    const path = join(dir, name);
    try {
      const st = lstatSync(path);
      if (st.isFile()) logs.push({ path, mtime: st.mtimeMs });
    } catch {
      // gone
    }
  }
  return logs.sort((a, b) => b.mtime - a.mtime || (a.path < b.path ? -1 : 1)).map((l) => l.path);
}

/** `SECRETGATE_NO_HISTORY_SCRUB=1`: no automatic or init-time pass at all (test harnesses run real agents against a throwaway vault). */
export function historyScrubDisabled(env: NodeJS.ProcessEnv = process.env): boolean {
  const raw = (env.SECRETGATE_NO_HISTORY_SCRUB ?? "").trim().toLowerCase();
  return raw === "1" || raw === "true" || raw === "yes" || raw === "on";
}

/** history: a prompt history; transcript: a Claude Code session transcript; log: an OpenCode log (text lines). */
export type TargetKind = "history" | "transcript" | "log";

export interface HistoryTarget {
  agent: HistoryAgent;
  path: string;
  /** default: history */
  kind?: TargetKind;
}

/**
 * Which files a pass goes over.
 * - background (the hooks', the plugin's and the wrapper's passes): every
 *   prompt history, and OpenCode's newest log. A Claude Code session's
 *   transcript is queued by that session's own hooks (`requestBackgroundScrub`).
 * - all (`init`, `scrub-history`): every prompt history, every Claude Code
 *   transcript, every OpenCode log.
 */
export type ScrubScope = "background" | "all";

export function targetsOf(agents: readonly HistoryAgent[], env: NodeJS.ProcessEnv = process.env, scope: ScrubScope = "background"): HistoryTarget[] {
  return agents.flatMap((agent): HistoryTarget[] => {
    const history: HistoryTarget[] = historyFiles(agent, env).map((path) => ({ agent, path }));
    if (agent === "claude-code" && scope === "all")
      return [...history, ...claudeTranscripts(env).map((path) => ({ agent, path, kind: "transcript" as const }))];
    if (agent === "opencode") {
      const logs = opencodeLogs(env);
      return [...history, ...(scope === "all" ? logs : logs.slice(0, 1)).map((path) => ({ agent, path, kind: "log" as const }))];
    }
    return history;
  });
}

export interface AgentScrubResult extends ScrubResult {
  agent: HistoryAgent;
  kind: TargetKind;
}

export interface HistoryScrubOptions {
  /** Detection's budget, in ms. */
  budgetMs?: number;
  /** Masking's budget, in ms (the sliced in-process pass); none: masking always finishes. */
  maskBudgetMs?: number;
  /** How long one holder keeps taking queued files, in ms (default HOLD_MS). */
  holdMs?: number;
  full?: boolean;
  dryRun?: boolean;
  /**
   * Lock taken: wait for it (the manual command) rather than hand the files to
   * its holder. Only the synchronous runner honors it, and never while this
   * process holds the lock itself: it then hands the files over at once.
   * Used by `init` and `scrub-history` only, which the OpenCode plugin never runs.
   */
  wait?: boolean;
  /** secretgate's home (lock, queue, state, vault), resolved by the caller; default: the current one. */
  home?: string;
  /**
   * The user's own allowlist (loadUserAllowlist), resolved by the caller;
   * default: the one in `home`. Never a project's: the history files are the
   * user's, shared by every project, and what one project allows must not
   * leave a raw value in them for all the others.
   */
  allowlist?: UserAllowlist;
  /** For tests: runs before each pass the lock holder makes. */
  beforePass?: () => void;
  /** Called as each group of files is gone over: bytes done so far, bytes in all (the files' sizes when the pass began). */
  onProgress?: (done: number, total: number) => void;
  /**
   * The environment the agents' directories are read from, to check a queued
   * transcript or log (see queuedTarget); default: this process's.
   */
  env?: NodeJS.ProcessEnv;
}

export interface HistoryScrubOutcome {
  /**
   * queued: another scrubber held the lock and will take these files too.
   * dropped: another scrubber held the lock, and some of these files could
   * not be handed to it (the queue is full, or an entry could not be written).
   * unreadable-vault: secretgate's vault could not be read (its key missing
   * or wrong): nothing was masked.
   */
  status: "done" | "queued" | "dropped" | "unreadable-vault";
  results: AgentScrubResult[];
}

/** The prompt histories' file names: a queued path ends in one, or is a transcript or a log (see queuedTarget). */
export const HISTORY_BASENAMES: ReadonlySet<string> = new Set(HISTORY_AGENTS.flatMap((agent) => historyFiles(agent, { HOME: "/" }).map((p) => basename(p))));

// One scrubber at a time, across processes. A scrubber that finds the lock
// taken leaves its files in the queue, tries the lock once more (its holder
// may have let go in between) and exits. The lock names its holder (pid and
// host); the holder refreshes it as it works. A lock is stale, and taken
// over, once it has not been refreshed for LOCK_STALE_MS and its holder is not
// a live process on this host, or after LOCK_MAX_MS whatever it says (a
// crash-safety net). A process also keeps the locks it holds in memory: a
// second scrubber in the same process (OpenCode's in-process pass, `wait`)
// never waits for a lock its own process holds, it hands its files over.
//
// The queue is a directory: one file per history file, named after the
// SHA-256 of its path and holding the path, written whole under a temporary
// name and renamed into place. The same path queued twice is the same entry.
// The holder lists the directory, checks each entry (an absolute path, the
// name of a history file, the name its hash gives, else the entry goes),
// scrubs those files, then removes each entry, unless it was submitted again
// meanwhile (a new file under that name): that one waits for the next round.
// An entry it cannot remove is left alone for the rest of its run, never
// taken again. Scrubbing is idempotent, so a crash at worst does an entry
// twice; nothing is claimed or renamed by the holder, so nothing can be
// stranded. The holder goes on while entries come in, for HOLD_MS at most, or
// until its budget is spent; what is left stays in the queue for the next
// scrubber. A queued transcript that does not exist yet (Claude Code runs its
// prompt hook before it writes the session's file, under `-p` at least) stays
// queued, and the synchronous holder looks for it again every AWAIT_POLL_MS,
// for AWAIT_MS after it was queued; then it goes. Once it lets go of the
// lock, it looks at the queue again, and takes the lock again for an entry
// that came in at that moment.
//
// The queue holds QUEUE_CAP entries at most: a submitter that finds it full,
// or that sees more than QUEUE_CAP entries once its own is in (another one
// raced it), takes its entry back and reports `dropped`. An install has a few
// profiles (fewer than ten in practice), each one entry, so the cap only
// bounds a runaway.
//
// Trust: the lock and the queue live in secretgate's own directory, which
// must belong to the current user and be writable by nobody else (checked on
// POSIX; made 0700). A directory that fails that, or a link anywhere there, is
// refused, never written through. Inside it, only the user can write: so a
// regular entry naming any file called history.jsonl (or an OpenCode history
// file), wherever it is, is the user's own request and is scrubbed, as long as
// it is a regular file under that very name (a link is followed only to
// another file of the same name). A transcript or a log is held to its place
// as well, checked against the environment of the scrubber that takes it
// (resolved, links included): a `.jsonl` file somewhere under
// <CLAUDE_CONFIG_DIR or ~/.claude>/projects/, a `.log` file directly inside
// OpenCode's log directory. Anything else goes. A path a hook was given (Claude
// Code's `transcript_path`) is not the user's request: it is queued only as a
// transcript, never as a prompt history (see requestBackgroundScrub).
//
// Uninstall: `uninstall --purge` writes a tombstone next to secretgate's home
// (`<home>.uninstalling`) before it removes anything, then stops the lock
// holders. A scrubber that sees it, before it takes the lock, after it took
// it and before each pass, lets go and exits without a word. A scrubber that
// was not asked for by the user (a hook's, the plugin's, the sweeper) never
// makes secretgate's home either: one that finds it gone exits, so a pass
// started just before the purge cannot bring ~/.secretgate back after it.
const LOCK_STALE_MS = 60_000;
const LOCK_MAX_MS = 10 * 60_000;
const LOCK_WAIT_MS = 60_000;
/** How often a holder refreshes its lock while it works. */
const LOCK_REFRESH_MS = 1_000;
/** How long one holder keeps taking queued files. */
const HOLD_MS = 30_000;
/** How long a queued transcript that does not exist yet is waited for, and how often it is looked for. */
const AWAIT_MS = 10_000;
const AWAIT_POLL_MS = 100;
/** Queue entries at most. */
export const QUEUE_CAP = 256;
const ENTRY = /^[0-9a-f]{64}$/;
const ENTRY_MAX_BYTES = 4096;
const NOFOLLOW = fsConstants.O_NOFOLLOW ?? 0;
const sleeper = new Int32Array(new SharedArrayBuffer(4));

export const scrubLockDir = (home = defaultVaultHome()) => join(home, "scrub");
const lockPath = (home: string) => join(scrubLockDir(home), "lock");
const queueDir = (home: string) => join(scrubLockDir(home), "queue");
const entryName = (path: string): string => createHash("sha256").update(path).digest("hex");

// The scrub locks this process holds, by path.
const heldLocks = new Set<string>();

class SymlinkRefused extends Error {
  constructor(what: string) {
    super(`refusing a symlinked scrub ${what}`);
  }
}

class UntrustedRefused extends Error {
  constructor(what: string) {
    super(`refusing a scrub ${what} that is not yours alone (owned by another user, or writable by others)`);
  }
}

const isLink = (path: string): boolean => {
  try {
    return lstatSync(path).isSymbolicLink();
  } catch {
    return false;
  }
};

// Owned by the current user, writable by nobody else (POSIX; Windows has no such modes).
function checkOwned(st: { uid: number; mode: number }, what: string): void {
  if (typeof process.getuid !== "function") return;
  if (st.uid !== process.getuid() || (st.mode & 0o022) !== 0) throw new UntrustedRefused(what);
}

// A directory of secretgate's, made 0700 if missing; never a link, nor anything but a directory, nor anyone else's.
function trustedDir(dir: string, what: string): void {
  try {
    mkdirSync(dir, { mode: 0o700 });
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
  }
  const st = lstatSync(dir);
  if (st.isSymbolicLink()) throw new SymlinkRefused(what);
  if (!st.isDirectory()) throw new Error(`the scrub ${what} is not a directory`);
  checkOwned(st, what);
}

/**
 * secretgate's scrub directory, made (0700) if missing, and checked: the
 * current user's alone, never a link. secretgate's home itself is never made
 * here: it must be there (see makeHome).
 */
export function openScrubDir(home: string): string {
  if (!homeExists(home)) throw new HomeGone(home);
  const dir = scrubLockDir(home);
  trustedDir(dir, "directory");
  return dir;
}

// Open without ever following a link (O_NOFOLLOW where the platform has it,
// and a check of what was opened where it does not).
function openNoFollow(path: string, flags: number, what: string, mode?: number): number {
  let fd: number;
  try {
    fd = openSync(path, flags | NOFOLLOW, mode);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ELOOP" || code === "EMLINK" || (code === "EEXIST" && isLink(path))) throw new SymlinkRefused(what);
    throw err;
  }
  if (NOFOLLOW === 0 && isLink(path)) {
    closeSync(fd);
    throw new SymlinkRefused(what);
  }
  return fd;
}

export const pidAlive = (pid: number): boolean => {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EPERM";
  }
};

/** secretgate's home is gone: a scrub that was not asked for by the user never makes it again. */
export class HomeGone extends Error {
  constructor(home: string) {
    super(`secretgate's home (${home}) is gone`);
    this.name = "HomeGone";
  }
}

const homeExists = (home: string): boolean => {
  try {
    return statSync(home).isDirectory();
  } catch {
    return false;
  }
};

/** Make secretgate's home (0700) if missing: for what the user runs (`init`, `scrub-history`), never a background pass. */
export function makeHome(home: string): void {
  mkdirSync(home, { recursive: true, mode: 0o700 });
}

/** How long a tombstone holds whatever it says: an uninstall that died leaves one behind. */
const TOMBSTONE_MAX_MS = 60 * 60_000;

/** The tombstone `uninstall --purge` writes next to secretgate's home while it removes it. */
export const uninstallTombstone = (home = defaultVaultHome()): string => `${home.replace(/[\\/]+$/, "")}.uninstalling`;

/**
 * Is secretgate being uninstalled (`uninstall --purge` at work on this home)?
 * The tombstone holds for TOMBSTONE_MAX_MS at most, and not once the process
 * that wrote it is gone (it names it: `<pid> <host> <time>`). Never throws.
 */
export function uninstalling(home = defaultVaultHome()): boolean {
  const path = uninstallTombstone(home);
  let st: ReturnType<typeof lstatSync>;
  try {
    st = lstatSync(path);
  } catch {
    return false;
  }
  if (Date.now() - st.mtimeMs > TOMBSTONE_MAX_MS) return false;
  if (!st.isFile()) return true;
  const holder = lockHolder(path);
  return !(holder && holder.host === hostname() && !pidAlive(holder.pid));
}

/** May a scrub write in this home: secretgate is not being uninstalled, and its home is there? Never throws. */
export function scrubMayWrite(home = defaultVaultHome()): boolean {
  return homeExists(home) && !uninstalling(home);
}

/** Is the lock at `path` still refreshed by its holder (touched within LOCK_STALE_MS)? A stale one names a pid that may be anyone's now. Never throws. */
export function scrubLockFresh(path: string): boolean {
  try {
    const st = lstatSync(path);
    return st.isFile() && Date.now() - st.mtimeMs <= LOCK_STALE_MS;
  } catch {
    return false;
  }
}

/** The holder a scrub lock (or the sweeper's) names; undefined when there is none or it names none. Never throws. */
export function scrubLockHolder(path: string): { pid: number; host: string | undefined } | undefined {
  try {
    return lockHolder(path);
  } catch {
    return undefined;
  }
}

// Its holder, as the lock names it: `<pid> <host> <time>`. An older lock says `<pid> <time>`: no host.
function lockHolder(path: string): { pid: number; host: string | undefined } | undefined {
  let fd: number;
  try {
    fd = openNoFollow(path, fsConstants.O_RDONLY, "lock");
  } catch (err) {
    if (err instanceof SymlinkRefused) throw err;
    return undefined;
  }
  try {
    const buf = Buffer.alloc(512);
    const text = buf.toString("utf8", 0, readSync(fd, buf, 0, buf.length, 0));
    const [pid, host, time] = text.trim().split(/\s+/);
    if (!pid || !/^\d+$/.test(pid)) return undefined;
    return { pid: Number(pid), host: time !== undefined ? host : undefined };
  } catch {
    return undefined;
  } finally {
    closeSync(fd);
  }
}

// Is the lock at `path` (last refreshed at mtimeMs) left by a holder that is gone?
function isStale(path: string, mtimeMs: number): boolean {
  const age = Date.now() - mtimeMs;
  if (age > LOCK_MAX_MS) return true;
  if (age <= LOCK_STALE_MS) return false;
  const holder = lockHolder(path);
  if (holder && holder.host === hostname()) {
    // This very process: held only if it says so.
    if (holder.pid === process.pid) return !heldLocks.has(path);
    return !pidAlive(holder.pid);
  }
  // Another host, or a holder it does not name: its age alone.
  return true;
}

/** The scrub lock, or another lock file of the scrub directory (`path`): its descriptor, or undefined when held. */
export function tryLock(home: string, path = lockPath(home)): number | undefined {
  openScrubDir(home);
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const fd = openNoFollow(path, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL, "lock", 0o600);
      writeSync(fd, `${process.pid} ${hostname()} ${new Date().toISOString()}\n`);
      heldLocks.add(path);
      return fd;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
      let st: ReturnType<typeof lstatSync>;
      try {
        st = lstatSync(path);
      } catch {
        continue; // released in between: try again
      }
      if (st.isSymbolicLink()) throw new SymlinkRefused("lock");
      checkOwned(st, "lock");
      if (!isStale(path, st.mtimeMs)) return undefined;
      try {
        unlinkSync(path);
      } catch {
        // released in between: try again
      }
    }
  }
  return undefined;
}

export function unlock(fd: number, home: string, path = lockPath(home)): void {
  heldLocks.delete(path);
  // Only this lock: one taken over as stale since is another scrubber's now.
  const ours = stillAt(path, fd);
  closeSync(fd);
  try {
    if (ours) unlinkSync(path);
  } catch {
    // gone already
  }
}

export function touchLock(home: string, path = lockPath(home)): void {
  try {
    const now = new Date();
    // Never through a link: lutimes leaves a link's target alone.
    lutimesSync(path, now, now);
  } catch {
    // gone: nothing to keep fresh
  }
}

/** Is the lock at `path` held by a scrubber still at work (taken, and not stale)? Never throws. */
export function lockHeld(path: string): boolean {
  try {
    const st = lstatSync(path);
    if (st.isSymbolicLink()) return false;
    return !isStale(path, st.mtimeMs);
  } catch {
    return false;
  }
}

// Does the path still lead to this open file?
function stillAt(path: string, fd: number): boolean {
  try {
    const now = lstatSync(path);
    const open = fstatSync(fd);
    return now.ino === open.ino && now.dev === open.dev;
  } catch {
    return false;
  }
}

// The queue directory, made if missing, checked like its parent.
function openQueueDir(home: string): string {
  openScrubDir(home);
  const dir = queueDir(home);
  trustedDir(dir, "queue");
  return dir;
}

const resolved = (path: string): string | undefined => {
  try {
    return realpathSync(path);
  } catch {
    return undefined;
  }
};

// The same for a path that may not exist yet: its nearest existing ancestor
// resolved, then the rest as it is, plain names only (no `.` nor `..`).
function resolvedAhead(path: string): string | undefined {
  const rest: string[] = [];
  for (let at = path; ; ) {
    const real = resolved(at);
    if (real !== undefined) return join(real, ...rest.reverse());
    const name = basename(at);
    const up = dirname(at);
    if (up === at || name === "." || name === "..") return undefined;
    rest.push(name);
    at = up;
  }
}

// Is `path` (resolved) strictly inside `dir` (resolved)?
const inside = (path: string, dir: string): boolean => {
  const rel = relative(dir, path);
  return rel !== "" && rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
};

// A path an entry may hold at all.
const entryPath = (path: string): boolean => isAbsolute(path) && !path.includes("\n") && Buffer.byteLength(path) <= ENTRY_MAX_BYTES;

// Links followed one hop at a time, at most this many (as the OS does).
const MAX_HOPS = 40;

// Does `path` lead, through links named `name` only, to a regular file named
// `name`? A link to another name (history.jsonl -> notes.sh) is not a history.
function historyAt(path: string, name: string): boolean {
  let at = path;
  for (let hop = 0; ; hop++) {
    let st: ReturnType<typeof lstatSync>;
    try {
      st = lstatSync(at);
    } catch {
      return false;
    }
    if (!st.isSymbolicLink()) break;
    if (hop >= MAX_HOPS) return false;
    try {
      at = resolve(dirname(at), readlinkSync(at));
    } catch {
      return false;
    }
    if (basename(at) !== name) return false;
  }
  const real = resolved(path);
  if (real === undefined || basename(real) !== name) return false;
  try {
    return statSync(real).isFile();
  } catch {
    return false;
  }
}

/**
 * A Claude Code transcript: a `.jsonl` file that resolves inside
 * <CLAUDE_CONFIG_DIR or ~/.claude>/projects/ (or will: Claude Code may create
 * it only after its prompt hook ran). A link that leads nowhere is none.
 */
export function transcriptTarget(path: string, env: NodeJS.ProcessEnv = process.env): HistoryTarget | undefined {
  if (!entryPath(path) || !basename(path).endsWith(".jsonl")) return undefined;
  if (isLink(path) && resolved(path) === undefined) return undefined;
  const file = resolvedAhead(path);
  const root = resolvedAhead(claudeProjectsDir(env));
  return file && root && inside(file, root) ? { agent: "claude-code", path, kind: "transcript" } : undefined;
}

/**
 * What a queued path may be, or undefined (the entry goes). A Claude Code
 * transcript (see transcriptTarget); a prompt history, by its name, wherever
 * it is, as long as it is a regular file under that name (see historyAt); an
 * OpenCode log, an existing `.log` file that resolves directly inside its log
 * directory. The agent is only the label detection records under.
 */
export function queuedTarget(path: string, env: NodeJS.ProcessEnv = process.env): HistoryTarget | undefined {
  if (!entryPath(path)) return undefined;
  const name = basename(path);
  const transcript = transcriptTarget(path, env);
  if (transcript) return transcript;
  if (HISTORY_BASENAMES.has(name)) {
    if (!historyAt(path, name)) return undefined;
    return { agent: name.startsWith("prompt-") ? "opencode" : claudeHistory(path, env) ? "claude-code" : "codex", path };
  }
  if (name.endsWith(".log")) {
    const file = resolved(path);
    const root = resolved(opencodeLogDir(env));
    return file && root && dirname(file) === root ? { agent: "opencode", path, kind: "log" } : undefined;
  }
  return undefined;
}

// Both agents name their history the same. Whose it is: the directory it is
// in, by the environment, then by its own name (`.claude`, `.claude-work`).
// Never by the rest of the path, where `claude` may stand for anything.
function claudeHistory(path: string, env: NodeJS.ProcessEnv): boolean {
  const dir = resolve(dirname(path));
  if (dir === resolve(claudeConfigDir(env))) return true;
  if (historyFiles("codex", env).some((file) => resolve(file) === resolve(path))) return false;
  return /claude/i.test(basename(dir));
}

const countEntries = (dir: string): number => readdirSync(dir).filter((n) => ENTRY.test(n)).length;

// Hand files to the lock holder: one entry each, written whole and renamed
// into place (a holder never reads half of one). Returns the targets it
// could not store: past QUEUE_CAP entries, or when its entry could not be
// written.
function queue(targets: readonly HistoryTarget[], home: string, env: NodeJS.ProcessEnv): HistoryTarget[] {
  const dir = openQueueDir(home);
  const names = new Set(readdirSync(dir).filter((n) => ENTRY.test(n)));
  const dropped: HistoryTarget[] = [];
  const seen = new Set<string>();
  for (const target of targets) {
    const { path } = target;
    if (seen.has(path)) continue;
    seen.add(path);
    if (!queuedTarget(path, env)) {
      // A prompt history that is not there holds nothing to mask: no entry, nothing dropped.
      if ((target.kind ?? "history") === "history" && !existsSync(path)) continue;
      dropped.push(target);
      continue;
    }
    const name = entryName(path);
    const existed = names.has(name);
    if (!existed && names.size >= QUEUE_CAP) {
      dropped.push(target);
      continue;
    }
    const entry = join(dir, name);
    const tmp = join(dir, `.${name}.${process.pid}.${randomBytes(4).toString("hex")}`);
    let ino: number;
    try {
      const fd = openNoFollow(tmp, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL, "queue entry", 0o600);
      try {
        writeSync(fd, path);
        ino = fstatSync(fd).ino;
      } finally {
        closeSync(fd);
      }
      renameSync(tmp, entry);
    } catch (err) {
      drop(tmp);
      if (err instanceof SymlinkRefused) throw err;
      dropped.push(target);
      continue;
    }
    // Other submitters may have filled the queue meanwhile: past the cap, this entry goes back out.
    if (!existed && countEntries(dir) > QUEUE_CAP) {
      try {
        const now = lstatSync(entry);
        if (!now.isSymbolicLink() && now.ino === ino) {
          unlinkSync(entry);
          dropped.push(target);
          continue;
        }
      } catch {
        // taken already by the holder
      }
    }
    names.add(name);
  }
  return dropped;
}

interface QueueEntry {
  name: string;
  file: string;
  dev: number;
  ino: number;
  /** when it was written */
  queuedAt: number;
  path: string;
  target: HistoryTarget;
}

function drop(file: string): boolean {
  try {
    unlinkSync(file);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "ENOENT";
  }
}

function readEntry(file: string): { text: string; dev: number; ino: number; mtimeMs: number } | "drop" | undefined {
  let fd: number;
  try {
    fd = openNoFollow(file, fsConstants.O_RDONLY, "queue entry");
  } catch (err) {
    // A link is no entry: it goes (unlinking a link leaves its target alone).
    return err instanceof SymlinkRefused ? "drop" : undefined;
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > ENTRY_MAX_BYTES) return "drop";
    const buf = Buffer.alloc(st.size);
    let at = 0;
    while (at < buf.length) {
      const n = readSync(fd, buf, at, buf.length - at, at);
      if (n === 0) break;
      at += n;
    }
    return { text: buf.toString("utf8", 0, at), dev: st.dev, ino: st.ino, mtimeMs: st.mtimeMs };
  } catch {
    return undefined;
  } finally {
    closeSync(fd);
  }
}

// The queued files, each entry checked; one that fails a check goes. An
// entry in `stuck` (one this holder could not remove) is passed over.
function readQueue(home: string, stuck: Set<string>, env: NodeJS.ProcessEnv): QueueEntry[] {
  const dir = openQueueDir(home);
  const out: QueueEntry[] = [];
  for (const name of readdirSync(dir)) {
    if (stuck.has(name)) continue;
    const file = join(dir, name);
    if (!ENTRY.test(name)) {
      // A submitter's temporary file, left by a crash.
      try {
        if (name.startsWith(".") && Date.now() - lstatSync(file).mtimeMs > LOCK_STALE_MS && !drop(file)) stuck.add(name);
      } catch {
        // gone already
      }
      continue;
    }
    const entry = readEntry(file);
    if (entry === undefined) continue;
    const target = entry === "drop" ? undefined : queuedTarget(entry.text, env);
    if (entry === "drop" || !target || entryName(entry.text) !== name) {
      if (!drop(file)) stuck.add(name);
      continue;
    }
    out.push({ name, file, dev: entry.dev, ino: entry.ino, queuedAt: entry.mtimeMs, path: entry.text, target });
  }
  return out;
}

// Done with an entry: it goes, unless it was submitted again since it was
// read. One that cannot be removed is never taken again in this run.
function release(entry: QueueEntry, stuck: Set<string>): void {
  try {
    const now = lstatSync(entry.file);
    if (now.isSymbolicLink() || now.ino !== entry.ino || now.dev !== entry.dev) return;
    const again = readEntry(entry.file);
    if (again === "drop" || again?.text !== entry.path) return;
  } catch {
    return; // gone already
  }
  if (!drop(entry.file)) stuck.add(entry.name);
}

// Any valid entry left? (An invalid one goes on the way.)
export function queueHasWork(home: string, stuck: Set<string>, env: NodeJS.ProcessEnv): boolean {
  try {
    return readQueue(home, stuck, env).length > 0;
  } catch {
    return false;
  }
}

const union = (a: readonly HistoryTarget[], b: readonly HistoryTarget[]): HistoryTarget[] => {
  const seen = new Map(a.map((t) => [t.path, t]));
  for (const t of b) if (!seen.has(t.path)) seen.set(t.path, t);
  return [...seen.values()];
};

const spent = (deadline: number | undefined): boolean => deadline !== undefined && performance.now() >= deadline;

export interface Deadlines {
  detect: number | undefined;
  mask: number | undefined;
}

// Run `steps`, calling `tick` between two of them. Stopped early, it stops
// `steps` too (whose own cleanup then runs).
function* ticking<T>(steps: Steps<T>, tick: () => void): Steps<T> {
  let done = false;
  try {
    for (;;) {
      const r = steps.next();
      if (r.done) {
        done = true;
        return r.value;
      }
      tick();
      yield;
    }
  } finally {
    if (!done) steps.return(undefined as T);
  }
}

// A pass holds every file of a group in memory at once (detection over all
// of them, then masking): many transcripts go in several groups.
const GROUP_BYTES = 64 * 1024 * 1024;
const GROUP_FILES = 64;

/** A file's size, 0 when it cannot be read. */
export const sizeOf = (path: string): number => {
  try {
    return statSync(path).size;
  } catch {
    return 0; // missing: the pass says so
  }
};

function groupsOf(targets: readonly HistoryTarget[]): Array<{ files: HistoryTarget[]; bytes: number }> {
  const groups: Array<{ files: HistoryTarget[]; bytes: number }> = [];
  let group: HistoryTarget[] = [];
  let bytes = 0;
  for (const t of targets) {
    const size = sizeOf(t.path);
    if (group.length > 0 && (group.length >= GROUP_FILES || bytes + size > GROUP_BYTES)) {
      groups.push({ files: group, bytes });
      group = [];
      bytes = 0;
    }
    group.push(t);
    bytes += size;
  }
  if (group.length > 0) groups.push({ files: group, bytes });
  return groups;
}

// One pass over these files, under one deadline: detection over all of them,
// then masking, so a value one file's detection adds is masked in every file,
// and a dry run counts exactly what the real pass does. Files too many or too
// large to hold at once go by groups, and a group masked before a later one
// recorded new values is masked again, with those values only (the
// incremental state makes that a search, no detection); a dry run counts each
// group on its own. The holder refreshes its lock as it goes.
export function* passOver(
  targets: readonly HistoryTarget[],
  opts: HistoryScrubOptions,
  deadlines: Deadlines,
  sliced: boolean,
  home: string,
): Steps<AgentScrubResult[]> {
  const allowlist = opts.allowlist ?? loadUserAllowlist(home);
  const vault = new Vault(home);
  let refreshed = performance.now();
  const run = (group: readonly HistoryTarget[], full: boolean | undefined): Steps<ScrubResult[]> =>
    ticking(
      scrubFilesSteps(
        group.map(({ agent, path, kind }) => ({ path, source: `${agent}:${kind ?? "history"}`, ...(kind === "transcript" ? { keepThinking: true } : {}) })),
        vault,
        {
          allowlist,
          statePath: join(home, "scrub-state.json"),
          ...(deadlines.detect !== undefined ? { deadline: deadlines.detect } : {}),
          ...(deadlines.mask !== undefined ? { maskDeadline: deadlines.mask } : {}),
          ...(sliced ? { sliced: true } : {}),
          ...(full ? { full: true } : {}),
          ...(opts.dryRun ? { dryRun: true } : {}),
        },
      ),
      () => {
        if (opts.dryRun || performance.now() - refreshed < LOCK_REFRESH_MS) return;
        refreshed = performance.now();
        touchLock(home);
      },
    );
  const groups = groupsOf(targets);
  const byGroup: ScrubResult[][] = [];
  const total = groups.reduce((n, g) => n + g.bytes, 0);
  let done = 0;
  for (const group of groups) {
    const results = yield* run(group.files, opts.full);
    byGroup.push(results);
    if (results.some((r) => r.error === "vault")) break;
    done += group.bytes;
    opts.onProgress?.(done, total);
  }
  // The vault entries the last group masked with; an earlier group that
  // masked with fewer is masked again, incrementally.
  const knownAt = (results: ScrubResult[]) => results.reduce((n, r) => (r.status === "scanned" ? Math.max(n, r.known) : n), -1);
  const last = byGroup.length > 0 ? knownAt(byGroup.at(-1)!) : -1;
  if (!opts.dryRun && byGroup.length === groups.length && last >= 0) {
    for (let g = 0; g < byGroup.length - 1; g++) {
      const known = knownAt(byGroup[g]!);
      if (known < 0 || known >= last) continue;
      const again = yield* run(groups[g]!.files, false);
      byGroup[g] = byGroup[g]!.map((r, i) => {
        const a = again[i]!;
        if (r.status !== "scanned") return r;
        return { ...r, status: a.status, secrets: r.secrets + a.secrets, skipped: r.skipped + a.skipped, partial: r.partial || a.partial, known: a.known };
      });
    }
  }
  if (!opts.dryRun) touchLock(home);
  const results = byGroup.flat();
  return results.map((r, i) => ({ agent: targets[i]!.agent, kind: targets[i]!.kind ?? "history", ...r }));
}

/** A pass over the agents' files (see ScrubScope), serialized with every other scrubber. */
export function scrubHistory(
  agents: readonly HistoryAgent[],
  opts: HistoryScrubOptions & { scope?: ScrubScope } = {},
  env: NodeJS.ProcessEnv = process.env,
): HistoryScrubOutcome {
  return scrubTargets(targetsOf(agents, env, opts.scope), { env, ...opts });
}

export function scrubTargets(targets: readonly HistoryTarget[], opts: HistoryScrubOptions = {}): HistoryScrubOutcome {
  return runSteps(scrubTargetsSteps(targets, opts, false));
}

/**
 * The same pass, run in small slices that yield to the event loop between
 * them (OpenCode's in-process fallback): it never holds the thread for more
 * than a few milliseconds. `opts.wait` does not apply. Paths come from `env`
 * and secretgate's home from `opts.home` (else the current one), both read
 * now, at the call.
 */
export function scrubHistoryAsync(
  agents: readonly HistoryAgent[],
  opts: HistoryScrubOptions = {},
  env: NodeJS.ProcessEnv = process.env,
): Promise<HistoryScrubOutcome> {
  return runStepsSliced(scrubTargetsSteps(targetsOf(agents, env), { env, ...opts, home: opts.home ?? defaultVaultHome(), wait: false }, true));
}

/** As steps; stopped early, it lets go of its lock and closes its files. */
export function* scrubTargetsSteps(targets: readonly HistoryTarget[], opts: HistoryScrubOptions, sliced: boolean): Steps<HistoryScrubOutcome> {
  const home = opts.home ?? defaultVaultHome();
  const env = opts.env ?? process.env;
  const now = performance.now();
  const deadlines: Deadlines = {
    detect: opts.budgetMs === undefined ? undefined : now + opts.budgetMs,
    mask: opts.maskBudgetMs === undefined ? undefined : now + opts.maskBudgetMs,
  };
  const vaultError = (results: readonly AgentScrubResult[]) => results.some((r) => r.error === "vault");
  // A dry run writes nothing: it needs no lock.
  if (opts.dryRun) {
    const results = yield* passOver(targets, opts, deadlines, sliced, home);
    return { status: vaultError(results) ? "unreadable-vault" : "done", results };
  }
  // Being uninstalled, or uninstalled: nothing to do, and no home to make
  // again. Only what the user runs (`wait`) makes a home that is not there yet.
  const nothing: HistoryScrubOutcome = { status: "done", results: [] };
  if (uninstalling(home)) return nothing;
  if (opts.wait) makeHome(home);
  else if (!homeExists(home)) return nothing;
  let fd = tryLock(home);
  // Waiting is for the synchronous runner, and never for a lock this process holds itself.
  if (fd === undefined && opts.wait && !sliced && !heldLocks.has(lockPath(home))) {
    const until = Date.now() + LOCK_WAIT_MS;
    while (fd === undefined && Date.now() < until) {
      Atomics.wait(sleeper, 0, 0, 50);
      fd = tryLock(home);
    }
  }
  let own: HistoryTarget[] = [...targets];
  if (fd === undefined) {
    const dropped = queue(targets, home, env);
    // The holder may have let go, after its last look at the queue, between
    // the first try and the queueing: then nobody else would take these.
    fd = tryLock(home);
    if (fd === undefined) return { status: dropped.length > 0 ? "dropped" : "queued", results: [] };
    own = dropped;
  }
  const until = now + (opts.holdMs ?? HOLD_MS);
  // Out of time, or of budget: what is still queued waits for the next scrubber.
  let stop = false;
  const over = () => stop || performance.now() >= until || spent(deadlines.mask);
  const results = new Map<string, AgentScrubResult>();
  // Entries this run could not remove: never taken again by it.
  const stuck = new Set<string>();
  let first = true;
  let unreadable = false;
  for (;;) {
    try {
      for (;;) {
        // Files other scrubbers handed over, taken with these.
        const entries = readQueue(home, stuck, env);
        const batch = union(
          own,
          entries.map((e) => e.target),
        );
        own = [];
        if (batch.length === 0) break;
        // Checked with the lock held: a purge that wrote its tombstone stops
        // the holder it finds, and a scrubber that took the lock after that sees it here.
        if (!scrubMayWrite(home)) {
          stop = true;
          break;
        }
        opts.beforePass?.();
        const pass = yield* passOver(batch, first ? opts : { ...opts, full: false }, deadlines, sliced, home);
        first = false;
        for (const r of pass) {
          const before = results.get(r.path);
          results.set(r.path, before ? { ...r, lines: before.lines + r.lines, secrets: before.secrets + r.secrets, skipped: before.skipped + r.skipped } : r);
        }
        // Without the vault nothing can be masked: the queue waits for a pass that can read it.
        if (vaultError(pass)) {
          unreadable = stop = true;
          break;
        }
        // An entry is done once its file was gone over to the end; one cut
        // short by the budget stays queued, for the next scrubber.
        const unfinished = new Set(pass.filter((r) => r.partial).map((r) => r.path));
        // A transcript queued by a prompt hook before Claude Code wrote it
        // (`claude -p` writes it once the hook returned): it waits, a little.
        const missing = new Set(pass.filter((r) => r.status === "missing").map((r) => r.path));
        const awaited = entries.filter((e) => e.target.kind === "transcript" && missing.has(e.path) && Date.now() - e.queuedAt < AWAIT_MS);
        for (const e of entries) if (!unfinished.has(e.path) && !awaited.includes(e)) release(e, stuck);
        // Detection's budget spent on an entry: another pass would only find it unfinished again.
        if (entries.some((e) => unfinished.has(e.path)) && spent(deadlines.detect)) stop = true;
        if (over()) break;
        if (awaited.length > 0) {
          // Only the synchronous runner waits; a sliced pass leaves it queued for the next one.
          if (sliced) {
            stop = true;
            break;
          }
          Atomics.wait(sleeper, 0, 0, AWAIT_POLL_MS);
        }
      }
    } finally {
      unlock(fd, home);
    }
    // An entry handed over between the last look and the release: take the lock again.
    if (over() || !queueHasWork(home, stuck, env)) break;
    fd = tryLock(home);
    if (fd === undefined) break;
  }
  const all = [...results.values()];
  if (unreadable) return { status: "unreadable-vault", results: all };
  if (all.some((r) => r.status === "scanned") && scrubMayWrite(home)) {
    try {
      recordScrubPass(
        all.reduce((n, r) => n + r.secrets, 0),
        join(home, "scrub-state.json"),
      );
    } catch {
      // Bookkeeping for `status` only.
    }
  }
  return { status: "done", results: all };
}

/** How a hook starts the background pass (tests: in-process, or recorded). */
export type ScrubSpawner = (cwd: string | undefined, env: NodeJS.ProcessEnv) => void;

/**
 * The internal option of `scrub-history` that runs the pass the hooks and the
 * plugin start. Hooks and OpenCode plugins installed by earlier releases run
 * `scrub-history --background`: the name keeps meaning that pass.
 */
export const AUTO_PASS_FLAG = "--background";
/** Another name for the same pass. */
export const AUTO_PASS_ALIAS = "--auto";

// The running program again (the pinned copy a hook runs, the binary, or the
// bundle under its own node; never a program found in the project), detached
// from the hook so the hook answers at once and the agent never waits for it.
const spawnDetached: ScrubSpawner = (cwd, env) => {
  const self = childInvocation();
  const child = spawn(self.file, [...self.args, "scrub-history", AUTO_PASS_FLAG], {
    ...(cwd && existsSync(cwd) ? { cwd } : {}),
    env,
    detached: true,
    stdio: "ignore",
    windowsHide: true,
  });
  child.on("error", () => {});
  child.unref();
};

let spawner: ScrubSpawner = spawnDetached;

export function setScrubSpawner(s: ScrubSpawner | undefined): void {
  spawner = s ?? spawnDetached;
}

/**
 * Start a background pass over every agent's history, unless disabled (or
 * secretgate is being uninstalled, or its home is gone), and queue `extra`
 * for it first: Claude Code session transcripts, each one held
 * to transcriptTarget. They come from a hook's input, not from the user: a
 * path named like a prompt history (which queuedTarget takes wherever it is)
 * is not queued, nor anything outside <config>/projects/. Queueing is a few
 * small writes in secretgate's own directory. Never throws, never waits.
 */
export function requestBackgroundScrub(cwd?: string, env: NodeJS.ProcessEnv = process.env, extra: readonly string[] = []): void {
  if (historyScrubDisabled(env)) return;
  // Being uninstalled, or uninstalled: the pass would find nothing to do.
  if (!scrubMayWrite(defaultVaultHome())) return;
  try {
    const targets = extra.map((path) => transcriptTarget(path, env)).filter((t): t is HistoryTarget => t !== undefined);
    if (targets.length > 0) queue(targets, defaultVaultHome(), env);
  } catch {
    // The session's own transcript waits for the next hook, or `scrub-history`.
  }
  try {
    spawner(cwd, env);
  } catch {
    // Housekeeping: the next hook retries.
  }
}

/**
 * The background pass itself (`scrub-history --background`): every agent, one
 * generous budget, coalesced through the lock. Wherever it was started from,
 * only the user's own allowlist applies (see HistoryScrubOptions.allowlist).
 */
export function backgroundScrub(): HistoryScrubOutcome {
  if (historyScrubDisabled() || !scrubMayWrite(defaultVaultHome())) return { status: "done", results: [] };
  return scrubHistory(HISTORY_AGENTS, { budgetMs: BACKGROUND_SCRUB_BUDGET_MS });
}

/**
 * The option of `scrub-history --background` the OpenCode plugin adds: once
 * the pass is done, OpenCode's newest log is gone over again after
 * OPENCODE_LOG_SETTLE_MS (see settleOpencodeLog).
 */
export const OPENCODE_LOG_SETTLE_FLAG = "--settle-opencode-log";

// OpenCode 2.5.1 buffers its log and writes it out about once a second, and
// when it exits (measured): the `cli starting … args=[…]` record of
// `opencode run "<prompt>"`, logged at start-up, reaches the disk up to a
// second later, or only as the run ends, right after its idle hook. A pass the
// plugin starts can look before it lands: the log is looked at once more,
// after more than that interval.
export const OPENCODE_LOG_SETTLE_MS = 2_000;

/**
 * The second look of the OpenCode plugin's background pass: wait
 * OPENCODE_LOG_SETTLE_MS, then scrub OpenCode's files (the newest log
 * included) again, incrementally. Runs in the detached scrubber, never in a
 * hook. Nothing to wait for when OpenCode has no log here (`__verify-opencode`
 * in its scratch profile), nor when scrubbing is off or secretgate is being
 * uninstalled, before or after the wait.
 */
export function settleOpencodeLog(env: NodeJS.ProcessEnv = process.env): HistoryScrubOutcome {
  const off = () => historyScrubDisabled(env) || !scrubMayWrite(defaultVaultHome());
  if (off() || opencodeLogs(env).length === 0) return { status: "done", results: [] };
  Atomics.wait(sleeper, 0, 0, OPENCODE_LOG_SETTLE_MS);
  if (off()) return { status: "done", results: [] };
  return scrubHistory(["opencode"], { budgetMs: BACKGROUND_SCRUB_BUDGET_MS }, env);
}

/** Which agent a wrapped command runs, by its name; all of them when unknown (an alias). */
export function agentsOfCommand(command: string): HistoryAgent[] {
  const name = command.split(/[\\/]/).pop()?.toLowerCase() ?? "";
  if (name.includes("opencode")) return ["opencode"];
  if (name.includes("codex")) return ["codex"];
  if (name.includes("claude")) return ["claude-code"];
  return [...HISTORY_AGENTS];
}
