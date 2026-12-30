import { createHash, randomUUID } from "node:crypto";
import { existsSync, linkSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { basename, isAbsolute, join, resolve } from "node:path";
import { writeFileAtomic } from "../fs-atomic.js";
import { canonical, expandHome } from "../paths.js";
import { analyzeShell } from "../shell-paths.js";
import { mapStrings } from "./walk.js";
import { defaultVaultHome, homeBeingRemoved, Vault } from "../vault/vault.js";
import type { PreDecision } from "./policy.js";
import type { NormalizedToolCall } from "./tool-call.js";

// What PreToolUse decided about a call, for its PostToolUse: the call runs
// either way, and it is its OUTPUT that is masked or withheld. Keyed by the
// call's id (`tool_use_id`) within its session; a host that sends no id is
// matched on the tool and its input instead. Consumed by PostToolUse, or by
// PostToolBatch for a call that failed (no PostToolUse fires for one); an
// entry neither took is pruned after a day. A call with nothing to mask or
// withhold is recorded too (`none`): one with no entry at all was never
// checked (the hook was cut short, its state could not be written).
//
// A shell call run in the background hands its decision on to its task, by
// the task's id: the reads of that task's output (a Read of `<id>.output`,
// TaskOutput, BashOutput) apply it, each of them (it is not consumed).

const MAX_AGE_MS = 24 * 60 * 60_000;
const ACTIONS = new Set<PreDecision["action"]>(["mask-output", "withhold-output", "warn"]);

export const decisionsDir = (home = defaultVaultHome()): string => join(home, "decisions");

function decisionPath(input: Record<string, any>): string | undefined {
  const session = typeof input.session_id === "string" ? input.session_id : "";
  const id = typeof input.tool_use_id === "string" && input.tool_use_id ? input.tool_use_id : undefined;
  let call: string;
  if (id) call = `id:${id}`;
  else {
    let args: string;
    try {
      args = JSON.stringify(input.tool_input ?? null);
    } catch {
      return undefined;
    }
    call = `input:${String(input.tool_name ?? "")}\0${args}`;
  }
  return join(decisionsDir(), `${createHash("sha256").update(`${session}\0${call}`).digest("hex")}.json`);
}

const taskPath = (session: string, id: string): string => join(decisionsDir(), `${createHash("sha256").update(`${session}\0task:${id}`).digest("hex")}.json`);

// What a session was already told (firstInSession), kept as long as a session may last.
const TOLD = "told-";
const TOLD_MAX_AGE_MS = 30 * MAX_AGE_MS;

function prune(dir: string): void {
  const now = Date.now();
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    try {
      const old = (p: string): boolean => now - statSync(p).mtimeMs > (name.startsWith(TOLD) ? TOLD_MAX_AGE_MS : MAX_AGE_MS);
      if (!old(path)) continue;
      // Looked at again once it is out of the way: the same call may have been recorded anew in between.
      const claimed = `${path}.${randomUUID()}.tmp`;
      renameSync(path, claimed);
      try {
        if (!old(claimed)) linkSync(claimed, path);
      } finally {
        rmSync(claimed, { force: true });
      }
    } catch {
      // Taken by its PostToolUse meanwhile.
    }
  }
}

/** Is this the first time `what` is said in the call's session? False when that cannot be kept: nothing is said twice. */
export function firstInSession(input: Record<string, any>, what: string): boolean {
  if (typeof input.session_id !== "string" || !input.session_id || !mayWriteHome()) return false;
  const dir = decisionsDir();
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    writeFileSync(join(dir, `${TOLD}${createHash("sha256").update(`${input.session_id}\0${what}`).digest("hex")}`), "", { flag: "wx", mode: 0o600 });
    return true;
  } catch {
    return false;
  }
}

/** Remember a PreToolUse decision for the call's PostToolUse; undefined: checked, nothing to apply. */
export function saveToolDecision(input: Record<string, any>, decision: PreDecision | undefined): void {
  const path = decisionPath(input);
  if (path) save(path, decision);
}

/** Hand a background shell call's decision on to its task (by the task's id). */
export function saveTaskDecision(session: string, id: string, decision: PreDecision): void {
  save(taskPath(session, id), decision);
}

// The ids of the background task whose output a call reads: a tool's id
// argument, a Read or a Grep of `<id>.output`, or a shell command naming that
// file anywhere (`tail -n 50 …/tasks/<id>.output`). A name that is no task's
// finds no decision.
function taskIds(input: Record<string, any>): string[] {
  const args = input.tool_input ?? {};
  const ids = [args.task_id, args.bash_id, args.shell_id, args.taskId].filter((v): v is string => typeof v === "string" && v.length > 0);
  for (const path of [args.file_path, args.path]) {
    const m = typeof path === "string" ? /([^/\\]+)\.output$/.exec(path) : null;
    if (m) ids.push(m[1]!);
  }
  if (typeof args.command === "string" && args.command.length <= 64 * 1024)
    for (const m of args.command.matchAll(/([A-Za-z0-9_:-][A-Za-z0-9_.:-]{0,127})\.output(?![\w.-])/g)) ids.push(m[1]!);
  return [...new Set(ids)];
}

/** The decision a background task's output carries, for a call that reads it; kept. */
export function taskDecision(input: Record<string, any>): PreDecision | undefined {
  const session = typeof input.session_id === "string" ? input.session_id : "";
  for (const id of taskIds(input)) {
    try {
      const entry = JSON.parse(readFileSync(taskPath(session, id), "utf8"));
      const decision = entryDecision(entry);
      if (!decision) return UNREADABLE;
      if (Date.now() - entry.createdAt > MAX_AGE_MS) continue;
      return decision;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") continue;
      return UNREADABLE;
    }
  }
  return undefined;
}

// While `uninstall --purge` removes the home, no state brings it back.
const mayWriteHome = (): boolean => !homeBeingRemoved();

// The old entries are looked for once an hour: this file's time says when they last were.
const PRUNED = "pruned";
const PRUNE_EVERY_MS = 60 * 60_000;

function pruneNowAndThen(dir: string): void {
  const marker = join(dir, PRUNED);
  try {
    const last = statSync(marker, { throwIfNoEntry: false })?.mtimeMs ?? 0;
    // (A time to come is a clock set back since.)
    if (Math.abs(Date.now() - last) < PRUNE_EVERY_MS) return;
    writeFileSync(marker, "", { mode: 0o600 });
    prune(dir);
  } catch {
    // Housekeeping only.
  }
}

function save(path: string, decision: PreDecision | undefined): void {
  if (!mayWriteHome()) return;
  const dir = decisionsDir();
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  pruneNowAndThen(dir);
  if (!decision) {
    writeFileAtomic(path, JSON.stringify({ action: NONE, createdAt: Date.now() }), 0o600);
    return;
  }
  writeFileAtomic(
    path,
    JSON.stringify({ action: decision.action, reason: decision.reason, ...(decision.values ? { values: decision.values } : {}), createdAt: Date.now() }),
    0o600,
  );
}

// A saved entry back as a decision; undefined when it is not one.
function entryDecision(entry: any): PreDecision | undefined {
  if (!ACTIONS.has(entry?.action) || typeof entry.reason !== "string" || !Number.isFinite(entry.createdAt)) return undefined;
  if (entry.values !== undefined && !(Array.isArray(entry.values) && entry.values.every((v: unknown) => typeof v === "string"))) return undefined;
  return { action: entry.action, reason: entry.reason, ...(entry.values ? { values: entry.values } : {}) };
}

const NONE = "none";

// A decision was recorded and cannot be read back: the most cautious that
// still lets the output through.
const UNREADABLE: PreDecision = { action: "mask-output", reason: "secretgate: the check made before this call ran could not be read back" };

/** The decision PreToolUse recorded for this call, taken (removed); null when it found nothing to apply, undefined when it recorded nothing. */
export function takeToolDecision(input: Record<string, any>): PreDecision | null | undefined {
  const path = decisionPath(input);
  if (!path) return undefined;
  const claimed = `${path}.${randomUUID()}.tmp`;
  try {
    // Claim before reading, as for pending prompts: a call is answered once.
    renameSync(path, claimed);
  } catch {
    return undefined;
  }
  try {
    const entry = JSON.parse(readFileSync(claimed, "utf8"));
    if (entry?.action === NONE) return null;
    const decision = entryDecision(entry);
    if (!decision) return UNREADABLE;
    if (Date.now() - entry.createdAt > MAX_AGE_MS) return undefined;
    return decision;
  } catch {
    return UNREADABLE;
  } finally {
    try {
      unlinkSync(claimed);
    } catch {
      // Already gone.
    }
  }
}

// Files a sensitive (or out-of-scope) file was copied to — `cp .env notes.txt`,
// `cat .env > x`, `tee`, `mv`, `tar czf b.tgz .env`, `rsync`, a Write that
// restores values sensitive mode masked: a later read of one is masked as the
// file it came from was. One entry per path (canonical), named by its hash,
// kept 30 days.
//
// An entry is recorded before its call runs, and holds only while the call
// can have written the file: the file is there, and changed (ctime) no
// earlier than the entry — a call that failed, or never wrote it, leaves an
// entry that counts for nothing and is dropped. The first look that finds it
// written pins the file (inode, size, mtime): rewritten since, it is no longer
// taken for the copy (a value it still holds is masked by the known-value
// pass, see maskKnownValues) — unless the rewrite was an edit in place, which
// records it again before it runs (see editedCopies).
const COPY_MAX_AGE_MS = 30 * 24 * 60 * 60_000;
// Entries a recursive read looks through, at most.
const COPY_SCAN_LIMIT = 2000;
// File times are coarse on some file systems (1 s on HFS+).
const CTIME_SLACK_MS = 2000;

const copiesDir = (home = defaultVaultHome()): string => join(home, "sensitive-copies");
const copyPath = (path: string): string => join(copiesDir(), `${createHash("sha256").update(path).digest("hex")}.json`);

interface CopyEntry {
  path: string;
  createdAt: number;
  pin?: { ino: number; size: number; mtimeMs: number };
  /** Not a copy: a file a write restored some of a sensitive file's values
   *  into (their placeholders), masked in a later read of it (see sensitiveWriteTargets). */
  values?: string[];
}

function pruneCopies(dir: string): void {
  const now = Date.now();
  try {
    for (const name of readdirSync(dir)) {
      const path = join(dir, name);
      if (now - statSync(path).mtimeMs > COPY_MAX_AGE_MS) rmSync(path, { force: true });
    }
  } catch {
    // Housekeeping only.
  }
}

/** Remember that these files (canonical paths) now hold a sensitive file's content. */
export function recordSensitiveCopies(paths: readonly string[]): void {
  if (paths.length === 0 || !mayWriteHome()) return;
  const dir = copiesDir();
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  pruneCopies(dir);
  const now = Date.now();
  for (const path of new Set(paths)) writeFileAtomic(copyPath(path), JSON.stringify({ path, createdAt: now }), 0o600);
}

// Remember that a file (canonical path) now holds these values of a sensitive
// file (placeholders), with those it held already.
function recordRestoredValues(path: string, values: readonly string[]): void {
  if (values.length === 0 || !mayWriteHome()) return;
  const dir = copiesDir();
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  pruneCopies(dir);
  const held = liveEntry(copyPath(path));
  const all = [...new Set([...(held?.path === path ? (held.values ?? []) : []), ...values])];
  writeFileAtomic(copyPath(path), JSON.stringify({ path, createdAt: Date.now(), values: all }), 0o600);
}

// Set while a question is answered that decides nothing: no entry is dropped or pinned.
let asking = false;

/** What `fn` returns, having asked what is recorded and changed none of it. */
export function withoutRecording<T>(fn: () => T): T {
  const before = asking;
  asking = true;
  try {
    return fn();
  } finally {
    asking = before;
  }
}

// The entry an entry file holds, when it still holds: see above.
function liveEntry(file: string): CopyEntry | undefined {
  let entry: CopyEntry;
  try {
    entry = JSON.parse(readFileSync(file, "utf8"));
  } catch {
    return undefined;
  }
  if (typeof entry?.path !== "string" || !Number.isFinite(entry.createdAt)) return undefined;
  if (entry.values !== undefined && !(Array.isArray(entry.values) && entry.values.every((v) => typeof v === "string"))) return undefined;
  const drop = (): undefined => {
    try {
      if (!asking) rmSync(file, { force: true });
    } catch {
      // Read-only state: it counts for nothing all the same.
    }
    return undefined;
  };
  if (Date.now() - entry.createdAt > COPY_MAX_AGE_MS) return drop();
  let st: ReturnType<typeof statSync>;
  try {
    st = statSync(entry.path);
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "ENOENT" || (err as NodeJS.ErrnoException).code === "ENOTDIR" ? drop() : entry;
  }
  if (entry.pin) {
    const same = entry.pin.ino === st.ino && entry.pin.size === st.size && entry.pin.mtimeMs === st.mtimeMs;
    return same ? entry : drop();
  }
  if (st.ctimeMs < entry.createdAt - CTIME_SLACK_MS) return drop();
  if (asking) return entry;
  try {
    writeFileAtomic(file, JSON.stringify({ ...entry, pin: { ino: st.ino, size: st.size, mtimeMs: st.mtimeMs } }), 0o600);
  } catch {
    // Unpinned, it still holds.
  }
  return entry;
}

// The copy an entry file names, when it still holds and is one.
function liveCopy(file: string): string | undefined {
  const entry = liveEntry(file);
  return entry && entry.values === undefined ? entry.path : undefined;
}

/** Whether this file (canonical path) holds a copy of a sensitive file. */
export function isSensitiveCopy(path: string): boolean {
  return liveCopy(copyPath(path)) === path;
}

/** The sensitive file's values (placeholders) a write restored into this file (canonical path), if any. */
export function restoredValuesIn(path: string): string[] | undefined {
  const entry = liveEntry(copyPath(path));
  return entry?.path === path ? entry.values : undefined;
}

/** A recorded copy below this directory (canonical path) that `reaches` says a recursive read of it gets to, if any. */
export function sensitiveCopyBelow(dir: string, reaches: (copy: string) => boolean = () => true): string | undefined {
  const prefix = dir.endsWith("/") ? dir : `${dir}/`;
  let names: string[];
  try {
    names = readdirSync(copiesDir());
  } catch {
    return undefined;
  }
  for (const name of names.slice(0, COPY_SCAN_LIMIT)) {
    let path: string | undefined;
    try {
      path = (JSON.parse(readFileSync(join(copiesDir(), name), "utf8")) as Partial<CopyEntry>)?.path;
    } catch {
      continue;
    }
    if (typeof path !== "string" || !path.startsWith(prefix) || !reaches(path)) continue;
    if (liveCopy(join(copiesDir(), name)) === path) return path;
  }
  return undefined;
}

// A write that restores a sensitive file's values, whatever rule named them (a Read of `.env`, then
// a Write of its placeholders) puts that file's content under a new name when
// it reproduces it: most of the lines of what it writes hold such a
// placeholder (`KEY=SECRETGATE_…`). Those files (canonical) are copies; a
// file that only takes some of the values (a source file, one connection
// string in it) is not, its other lines its own: it keeps those values
// (`values`), masked when it is read. Read from the input BEFORE the restore.
function sensitiveWriteTargets(toolInput: unknown, paths: readonly string[], cwd: string): { copies: string[]; values: string[] } {
  const none = { copies: [], values: [] };
  try {
    if (paths.length === 0 || !/SECRETGATE_[0-9a-f]{12}/.test(JSON.stringify(toolInput ?? null))) return none;
    const sensitive = new Vault().sensitivePlaceholders();
    const ofFile = (text: string): string[] => (text.match(/SECRETGATE_[0-9a-f]{12,16}/g) ?? []).filter((p) => sensitive.some((s) => p.startsWith(s)));
    const values = new Set<string>();
    let reproduces = false;
    mapStrings(toolInput, (text) => {
      const found = ofFile(text);
      if (found.length === 0) return text;
      for (const p of found) values.add(p);
      const lines = text.split(/\r?\n/).filter((l) => l.trim() !== "");
      if (lines.filter((l) => ofFile(l).length > 0).length * 2 >= lines.length) reproduces = true;
      return text;
    });
    if (values.size === 0) return none;
    const targets = paths.map((p) => canonical(resolve(cwd, expandHome(p))));
    return reproduces ? { copies: targets, values: [] } : { copies: [], values: [...values] };
  } catch {
    return none;
  }
}

// Tools that change part of a file (the rest stays), by name in any host.
const EDIT_TOOLS = /^(?:edit|multiedit|notebookedit|str_replace|str_replace_editor|edit_file|apply_patch|patch)$/i;
// Commands that put a whole new file in place of what a write names.
const REPLACERS = new Set(["cp", "mv", "ln", "install", "rsync", "scp", "ditto", "dd", "curl", "wget"]);

// The recorded copies a call changes in place — an Edit, `sed -i`, `perl
// -pi`, `>>` — rather than replacing whole (a Write, a `>` redirect, `cp`
// onto it): what it does not change is still the sensitive file's.
function editedCopies(toolName: string, call: NormalizedToolCall, cwd: string): string[] {
  let paths: string[] = [];
  if (call.kind === "patch" || EDIT_TOOLS.test(toolName)) paths = call.paths.map((p) => resolve(cwd, expandHome(p)));
  else if (call.kind === "shell" && call.command !== undefined) {
    const base = call.workdir ? resolve(cwd, expandHome(call.workdir)) : cwd;
    const analysis = analyzeShell(call.command, { cwd: base });
    paths = analysis.refs
      .filter((r) => r.kind === "write" && isAbsolute(r.path) && !r.truncate && !REPLACERS.has(r.command))
      .filter((r) => r.command !== "tee" || analysis.commands.some((a) => basename(a[0] ?? "") === "tee" && a.some((w) => w === "-a" || w === "--append")))
      .map((r) => r.path);
  }
  return [...new Set(paths.map((p) => canonical(p)))];
}

/**
 * Every host, before a call runs: the files it copies a sensitive (or
 * out-of-scope) file to (`decision.carries`), for a write (`writes`) the
 * files it restores sensitive-mode placeholders into, and the copies it
 * edits in place (recorded again, so the edit does not end them), recorded
 * as copies. Never throws: unwritable state leaves a later read of a copy to
 * the rules and the known-value pass.
 */
export function trackSensitiveCopies(
  decision: PreDecision | undefined,
  call: NormalizedToolCall,
  toolInput: unknown,
  cwd: string,
  writes: boolean,
  toolName = "",
): void {
  try {
    const written = writes ? sensitiveWriteTargets(toolInput, call.paths, cwd) : { copies: [], values: [] };
    const edited = existsSync(copiesDir()) ? editedCopies(toolName, call, cwd) : [];
    // What a call masked for some values only carries those values.
    const carried = decision?.values === undefined ? (decision?.carries ?? []) : [];
    const copies = [...carried, ...written.copies, ...edited.filter((p) => isSensitiveCopy(p))];
    recordSensitiveCopies(copies);
    if (decision?.values?.length) for (const path of new Set(decision.carries ?? [])) if (!copies.includes(path)) recordRestoredValues(path, decision.values);
    for (const path of new Set([...(written.values.length > 0 ? call.paths.map((p) => canonical(resolve(cwd, expandHome(p)))) : []), ...edited])) {
      if (copies.includes(path)) continue;
      const held = restoredValuesIn(path) ?? [];
      const added = written.values.length > 0 && call.paths.some((p) => canonical(resolve(cwd, expandHome(p))) === path) ? written.values : [];
      if (held.length > 0 || added.length > 0) recordRestoredValues(path, [...held, ...added]);
    }
  } catch {
    // See above.
  }
}
