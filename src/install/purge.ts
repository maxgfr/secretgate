import { execFileSync } from "node:child_process";
import {
  closeSync,
  existsSync,
  constants as fsConstants,
  lstatSync,
  openSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  rmSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { homedir, hostname, tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, parse as parsePath, relative, resolve, sep } from "node:path";
import { createInterface } from "node:readline/promises";
import { rewriteFileAtomic } from "../fs-atomic.js";
import { HISTORY_AGENTS, pidAlive, queueHasWork, scrubHistory, scrubLockDir, scrubLockFresh, scrubLockHolder, uninstallTombstone } from "../history/agents.js";
import { clearSweepMarker, readSweepMarker, sweeperLockPath } from "../history/sweep.js";
import { canonical, covers } from "../paths.js";
import { pendingFallbackDir } from "../pending-prompt.js";
import { currentContext, findTrustedExecutable, selfForm } from "../self.js";
import { defaultVaultHome } from "../vault/vault.js";
import { uninstallClaudeCode } from "./claude-code.js";
import { codexHome, uninstallCodex } from "./codex.js";
import { assertWithin } from "./json-merge.js";
import { opencodeConfigDir, opencodePluginFile, uninstallOpencode } from "./opencode.js";
import { installedRcPaths, rcPath, shellWired, uninstallShell } from "./shell.js";
import { assertSafeTomlEdit, removeProjectTables, unmarkHooksFeature } from "./toml-touch.js";

// `secretgate uninstall --purge`: every trace of secretgate, in this order.
//
//   0. A history scrub not finished (one at work, a sweep pending, files
//      queued) is said, and finished first once the user confirms it: with
//      the vault gone, nothing can mask what it had not reached.
//   1. A tombstone next to secretgate's home (`<home>.uninstalling`), before
//      anything else: background scrubbers that see it exit, and none makes
//      the home again (see history/agents.ts).
//   2. The scrubbers at work stopped: the holders their locks name, on this
//      host, alive, and secretgate processes (SIGTERM, then SIGKILL).
//   3. The regular uninstall: Claude Code (global and this project's
//      settings), Codex, OpenCode, the shell wrappers.
//   4. Codex's trust for directories that were secretgate's and are gone:
//      `[projects."<path>"]` tables whose path names secretgate and no longer
//      exists. No other entry. And secretgate's marks on a hooks feature gate
//      that stays (plugins or other hooks use it): the gate itself is kept.
//   5. The skill `npx skills add` installed (directories named `secretgate`
//      holding a SKILL.md that says `name: secretgate`, and links to one), its
//      entry in the skills lock, and every `*.secretgate-backup-*` next to the
//      files secretgate edits.
//   6. secretgate's home, vault included, once the user confirmed it: the
//      vault maps placeholders to real values, and without it a placeholder
//      already written can never be restored. With it, the masked prompt
//      copies kept under the system temp directory when the home could not
//      take them.
//   7. The tombstone; then a last look for anything that still names
//      secretgate.
//
// A dry run goes through the same steps and the same checks, and changes
// nothing: what it says would go, stay or fail is what the real run does.
//
// Nothing is removed outside those places, and no link is followed: an entry
// is removed (a link as a link) only when no directory between the place's
// root and it is a link — a skills directory linked to a checkout is reported
// and left alone, never emptied through the link.
//
// A home that holds anything secretgate does not know (OS litter such as
// .DS_Store aside) is left whole, as is a home a process still holds a lock
// in that could not be stopped (OpenCode's in-process scrub: OpenCode must be
// restarted first). A plugin or hook already loaded in a running agent
// outlives the purge: the user is told to restart them.

export interface PurgeOptions {
  /** secretgate's home; default: defaultVaultHome(). */
  home?: string;
  /** The project whose `.claude/settings.json` and skill directories go too; default: the current directory. */
  cwd?: string;
  /** An rc file wired with `install --shell --rc`, besides the usual ones and those recorded. */
  rc?: string;
  /** Say what would go, change nothing. */
  dryRun?: boolean;
  /** Asked before the vault goes; none: nobody to ask (no terminal, no --yes), and the home stays. */
  confirm?: (prompt: string) => Promise<boolean>;
  out: (line: string) => void;
  /** How long a scrubber is given to exit after SIGTERM, in ms (default 2000). */
  graceMs?: number;
}

export interface PurgeReport {
  /** What was removed or changed (a dry run: what would be). */
  removed: string[];
  /** The scrubbers stopped (a dry run: that would be), by pid. */
  stopped: number[];
  /** What still names secretgate afterwards. */
  remaining: string[];
  errors: string[];
  /** The home was kept (a dry run: would be). */
  homeKept: boolean;
  /** Why: nobody confirmed the vault's removal, it holds files that are not secretgate's (or nothing that shows it is secretgate's), a process still works in it, or it is no place to delete (a relative path, the current directory, a parent of the user's home). */
  homeKeptReason?: "unconfirmed" | "foreign" | "held" | "refused";
  /** The running program, or the one on PATH, is Homebrew's. */
  brew: boolean;
  /** The history scrub was not finished, and was not finished here: why (a scrub at work, a sweep pending, files queued). */
  unscrubbed?: string;
  /** A shell wrapper was removed from an rc file: shells already open still define it. */
  shellWrapperRemoved?: boolean;
}

/** A path, and the directory it must stay inside once its parent is resolved. */
interface Place {
  path: string;
  root: string;
}

interface Places {
  home: string;
  claudeSettings: Place[];
  codexDir: string;
  opencodeDir: string;
  rcs: string[];
  skills: Place[];
  skillLocks: Place[];
  /** Files secretgate edits: their `<name>.secretgate-backup-<time>` siblings go. */
  edited: Place[];
}

// The directories `npx skills add` installs a skill into, globally (under the
// home directory) and for a project (under it): one per agent it knows
// (skills 1.10). `.agents/skills` is the canonical copy the others may link to.
const SKILL_DIRS = [
  ".agents/skills",
  ".claude/skills",
  ".codex/skills",
  ".config/agents/skills",
  ".config/opencode/skills",
  ".config/opencode/skill",
  ".opencode/skills",
  ".opencode/skill",
  ".config/goose/skills",
  ".config/devin/skills",
  ".config/crush/skills",
  ".config/kimchi/harness/skills",
  ".adal/skills",
  ".aider-desk/skills",
  ".astrbot/data/skills",
  ".augment/skills",
  ".autohand/skills",
  ".bob/skills",
  ".clawdbot/skills",
  ".codeartsdoer/skills",
  ".codebuddy/skills",
  ".codeium/windsurf/skills",
  ".codemaker/skills",
  ".codestudio/skills",
  ".commandcode/skills",
  ".continue/skills",
  ".copilot/skills",
  ".cortex/skills",
  ".crush/skills",
  ".cursor/skills",
  ".deepagents/agent/skills",
  ".devin/skills",
  ".factory/skills",
  ".firebender/skills",
  ".forge/skills",
  ".gemini/config/skills",
  ".gemini/skills",
  ".goose/skills",
  ".grok/skills",
  ".hermes/skills",
  ".iflow/skills",
  ".inferencesh/skills",
  ".jazz/skills",
  ".junie/skills",
  ".kilo/skills",
  ".kimchi/skills",
  ".kiro/skills",
  ".kode/skills",
  ".lingma/skills",
  ".mcpjam/skills",
  ".minimax/skills",
  ".moltbot/skills",
  ".moxby/skills",
  ".mux/skills",
  ".neovate/skills",
  ".ona/skills",
  ".openclaw/skills",
  ".openhands/skills",
  ".pochi/skills",
  ".posit/assistant/skills",
  ".qoder-cn/skills",
  ".qoder/skills",
  ".qwen/skills",
  ".reasonix/skills",
  ".roo/skills",
  ".rovodev/skills",
  ".snowflake/cortex/skills",
  ".tabnine/agent/skills",
  ".terramind/skills",
  ".tinycloud/skills",
  ".trae-cn/skills",
  ".trae/skills",
  ".vibe/skills",
  ".windsurf/skills",
  ".zcode/skills",
  ".zencoder/skills",
];

// Agents whose global directory an environment variable moves, and the skills directory under it.
const SKILL_ENV_DIRS: Array<[string, string]> = [
  ["CLAUDE_CONFIG_DIR", "skills"],
  ["CODEX_HOME", "skills"],
  ["VIBE_HOME", "skills"],
  ["GROK_HOME", "skills"],
  ["HERMES_HOME", "skills"],
  ["AUTOHAND_HOME", "skills"],
  ["REASONIX_HOME", "skills"],
  ["XDG_CONFIG_HOME", "agents/skills"],
  ["XDG_CONFIG_HOME", "opencode/skills"],
  ["XDG_CONFIG_HOME", "opencode/skill"],
  ["XDG_CONFIG_HOME", "goose/skills"],
  ["XDG_CONFIG_HOME", "devin/skills"],
  ["OPENCODE_CONFIG_DIR", "skills"],
  ["OPENCODE_CONFIG_DIR", "skill"],
];

// What secretgate keeps in its home, by top-level name (and `<name>.<…>`: a
// lock, an atomic write's temporary file). A home holding anything else is
// emptied of these only, and kept, with the rest.
const HOME_ENTRIES = new Set([
  "allowlist.json",
  "bin",
  "config.json",
  "decisions",
  "disabled.json",
  "opencode-calls.jsonl",
  "pending",
  "run",
  "salt",
  "scrub",
  "scrub-state.json",
  "sensitive-copies",
  "sessions.json",
  "shell-rc.json",
  "stopped-sessions",
  "trusted.json",
  "vault.json",
  "vault.key",
  "verifier",
  "verifier-batch",
]);
// What follows a known name in one of its siblings: a lock (`vault.json.lock`,
// its guard, `vault.json.lock.stale`, and the one 1.14 took over a stale lock
// with, `vault.json.lock.<uuid>`), an atomic write's temporary file (`<name>.<pid>.<hex>.tmp`, fs-atomic.ts), a
// corrupt vault set aside (`vault.json.corrupt-<time>-<hex>`). Nothing else:
// `run.sh` or `config.json.bak` is not secretgate's.
const OUR_SUFFIX = /^\.(?:lock(?:\.(?:stale|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}))?|\d+\.[0-9a-f]{8}\.tmp|corrupt-[\w-]+)$/;
const ourHomeEntry = (name: string): boolean =>
  HOME_ENTRIES.has(name) || [...HOME_ENTRIES].some((known) => name.startsWith(`${known}.`) && OUR_SUFFIX.test(name.slice(known.length)));
// What only secretgate's home holds: the vault, its key and salt, the pinned
// program. A directory with none of them, under any other name than
// `~/.secretgate`, is not taken for it, whatever names its entries share.
const HOME_MARKERS = ["vault.json", "vault.key", "salt", join("bin", "secretgate"), join("bin", "secretgate.mjs")];
const markedHome = (home: string): boolean =>
  resolve(home) === resolve(homedir(), ".secretgate") || HOME_MARKERS.some((m) => lstatSync(join(home, m), { throwIfNoEntry: false })?.isFile());
// What the system leaves in any directory (Finder, Explorer): not the user's, and it goes with the home.
const OS_LITTER = new Set([".DS_Store", "Thumbs.db", "desktop.ini", "._.DS_Store"]);

// `<name>.secretgate-backup-<ISO time, ':' and '.' as '-'>`, as json-merge.ts and codex.ts write them.
const BACKUP = /\.secretgate-backup-\d{4}-\d{2}-\d{2}T[\d-]+Z$/;

const env = (name: string): string | undefined => {
  const value = process.env[name]?.trim();
  return value && isAbsolute(value) ? value : undefined;
};

const lexists = (path: string): boolean => lstatSync(path, { throwIfNoEntry: false }) !== undefined;

/** Is `path` below `root`, with no link among the directories between them (`root` itself may be one)? */
function inside(place: Place): boolean {
  return outsideReason(place) === undefined;
}

// Why a place is not plainly under its root: a path outside it, or a link
// on the way to it. Undefined: it is.
function outsideReason(place: Place): string | undefined {
  const root = resolve(place.root);
  const path = resolve(place.path);
  const rel = relative(root, path);
  if (!rel || rel.startsWith("..") || isAbsolute(rel)) return `it is outside ${place.root}`;
  for (let dir = dirname(path); dir !== root && dir.startsWith(root + sep); dir = dirname(dir)) {
    if (lstatSync(dir, { throwIfNoEntry: false })?.isSymbolicLink()) return `it is reached through a link (${dir})`;
  }
  return undefined;
}

// A backup secretgate wrote next to a file it edited through a link (a
// dotfiles manager's `~/.claude` → `~/dotfiles/claude`): the same rule as
// for that edit (assertWithin) — where the link leads must stay inside the
// root or the user's home. The file to remove, resolved; undefined: not that.
function reachableBackup(place: Place): string | undefined {
  if (inside(place)) return place.path;
  let dir: string;
  try {
    dir = realpathSync(dirname(place.path));
  } catch {
    return undefined;
  }
  if (!covers(canonical(place.root), dir) && !covers(canonical(homedir()), dir)) return undefined;
  const real = join(dir, basename(place.path));
  return lstatSync(real, { throwIfNoEntry: false })?.isFile() ? real : undefined;
}

// A skill reached through a link above its skills directory (a dotfiles
// manager's `~/.claude` → `~/dotfiles/claude`): the same rule as for a
// backup, where the link leads must stay inside the root or the user's home.
// A skills directory that is itself a link (a checkout's `skills/`) is never
// emptied through it. The path to remove, resolved; undefined: not that.
function reachableSkill(place: Place): string | undefined {
  if (inside(place)) return place.path;
  const skills = dirname(place.path);
  if (lstatSync(skills, { throwIfNoEntry: false })?.isSymbolicLink()) return undefined;
  let dir: string;
  try {
    dir = realpathSync(skills);
  } catch {
    return undefined;
  }
  if (!covers(canonical(place.root), dir) && !covers(canonical(homedir()), dir)) return undefined;
  return join(dir, basename(place.path));
}

function places(opts: PurgeOptions, home: string, cwd: string): Places {
  const user = homedir();
  const project = canonical(cwd) !== canonical(user);
  const claudeSettings: Place[] = [{ path: join(user, ".claude", "settings.json"), root: user }];
  const claudeDir = env("CLAUDE_CONFIG_DIR");
  if (claudeDir) claudeSettings.push({ path: join(claudeDir, "settings.json"), root: dirname(claudeDir) });
  if (project) claudeSettings.push({ path: join(cwd, ".claude", "settings.json"), root: cwd });

  const skills: Place[] = SKILL_DIRS.map((dir) => ({ path: join(user, dir, "secretgate"), root: user }));
  for (const [name, sub] of SKILL_ENV_DIRS) {
    const base = env(name);
    if (base) skills.push({ path: join(base, sub, "secretgate"), root: base });
  }
  if (project) for (const dir of SKILL_DIRS) skills.push({ path: join(cwd, dir, "secretgate"), root: cwd });

  const skillLocks: Place[] = [{ path: join(user, ".agents", ".skill-lock.json"), root: user }];
  const state = env("XDG_STATE_HOME");
  if (state) skillLocks.push({ path: join(state, "skills", ".skill-lock.json"), root: state });

  const codexDir = codexHome();
  const opencodeDir = opencodeConfigDir();
  const rcs = [opts.rc, rcPath("zsh"), rcPath("bash"), ...installedRcPaths()].filter((p): p is string => typeof p === "string" && p !== "");
  const edited: Place[] = [
    ...claudeSettings,
    { path: join(codexDir, "hooks.json"), root: codexDir },
    { path: join(codexDir, "config.toml"), root: codexDir },
    { path: join(opencodeDir, "opencode.json"), root: opencodeDir },
    { path: join(opencodeDir, "opencode.jsonc"), root: opencodeDir },
    ...rcs.map((rc) => ({ path: rc, root: dirname(rc) })),
  ];
  return {
    home,
    claudeSettings: uniquePlaces(claudeSettings),
    codexDir,
    opencodeDir,
    rcs: unique(rcs.map((rc) => resolve(rc))),
    skills: uniquePlaces(skills),
    skillLocks,
    edited: uniquePlaces(edited),
  };
}

const unique = (paths: string[]): string[] => [...new Set(paths)];

function uniquePlaces(list: Place[]): Place[] {
  const seen = new Set<string>();
  return list.filter((p) => {
    const key = resolve(p.path);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

// ---------------------------------------------------------------------------
// What is there
// ---------------------------------------------------------------------------

/** A skill directory of secretgate's: a SKILL.md (a regular file) whose frontmatter says `name: secretgate`. */
function isSecretgateSkill(dir: string): boolean {
  try {
    const skill = join(dir, "SKILL.md");
    const st = lstatSync(skill);
    if (!st.isFile() || st.size > 1024 * 1024) return false;
    const front = /^---\r?\n([\s\S]*?)\r?\n---/.exec(readFileSync(skill, "utf8"));
    return front !== null && /^name:[ \t]*(["']?)secretgate\1[ \t]*$/m.test(front[1]!);
  } catch {
    return false;
  }
}

/** How the skill at `path` goes: a directory of secretgate's removed whole, a link to one removed as a link. */
function skillAt(path: string): "directory" | "link" | undefined {
  const st = lstatSync(path, { throwIfNoEntry: false });
  if (!st) return undefined;
  if (st.isSymbolicLink()) {
    try {
      return isSecretgateSkill(realpathSync(path)) ? "link" : undefined;
    } catch {
      // Dangling: a link to a skill directory named secretgate that is gone already.
      const target = readlinkSync(path);
      return basename(target) === "secretgate" && basename(dirname(target)) === "skills" ? "link" : undefined;
    }
  }
  return st.isDirectory() && isSecretgateSkill(path) ? "directory" : undefined;
}

/** The backups next to a file secretgate edits: regular files only. */
function backupsOf(place: Place): Place[] {
  const dir = dirname(place.path);
  const name = basename(place.path);
  let names: string[];
  try {
    names = readdirSync(dir);
  } catch {
    return [];
  }
  return names
    .filter((n) => n.startsWith(`${name}.`) && BACKUP.test(n))
    .map((n) => ({ path: join(dir, n), root: place.root }))
    .filter((p) => lstatSync(p.path, { throwIfNoEntry: false })?.isFile());
}

function readJson(path: string): unknown {
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch {
    return undefined;
  }
}

// Settings that cannot be read as JSON and do not name secretgate.
function unparseableForeign(path: string): boolean {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    return false;
  }
  if (/secretgate/i.test(text) || text.trim() === "") return false;
  try {
    JSON.parse(text);
    return false;
  } catch {
    return true;
  }
}

function unreadableNaming(path: string): string | undefined {
  try {
    const text = readFileSync(path, "utf8");
    if (!/secretgate/i.test(text)) return undefined;
    JSON.parse(text);
    return undefined;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "ENOENT" ? undefined : `${path}: unreadable, names secretgate`;
  }
}

/** Hook commands in an agent's settings (Claude Code's settings.json, Codex's hooks.json) that name secretgate. */
function secretgateHooks(path: string): string[] {
  const hooks = (readJson(path) as { hooks?: unknown } | undefined)?.hooks;
  if (!hooks || typeof hooks !== "object") return [];
  const found: string[] = [];
  for (const groups of Object.values(hooks as Record<string, unknown>)) {
    if (!Array.isArray(groups)) continue;
    for (const group of groups) {
      const handlers = (group as { hooks?: unknown } | null)?.hooks;
      if (!Array.isArray(handlers)) continue;
      for (const h of handlers) {
        const command = (h as { command?: unknown } | null)?.command;
        if (typeof command === "string" && /secretgate/i.test(command)) found.push(command);
      }
    }
  }
  return found;
}

// The temporary directories secretgate makes (init's checks: `secretgate-verify-…`).
const SCRATCH = /^secretgate-verify-[\w-]*$/;
const tempRoots = (): string[] => {
  const roots = [tmpdir(), "/tmp", "/private/tmp", "/var/folders", "/private/var/folders"];
  try {
    roots.push(realpathSync(tmpdir()));
  } catch {
    // as given
  }
  return roots.map((r) => resolve(r));
};

// Is anything there? Only a path that is certainly gone counts as gone: an
// unreadable directory, an unmounted drive's mount point and the like are there.
function certainlyGone(path: string): boolean {
  try {
    lstatSync(path);
    return false;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "ENOENT";
  }
}

// A `[projects."<path>"]` table Codex keeps for one of secretgate's own
// temporary directories that is gone — never a checkout of the user's that
// merely names secretgate (on a drive that is not mounted, say).
function goneProject(path: string): boolean {
  if (!isAbsolute(path)) return false;
  const abs = resolve(path);
  const root = tempRoots().find((r) => abs.startsWith(r + sep));
  if (!root) return false;
  if (
    !abs
      .slice(root.length + 1)
      .split(sep)
      .some((part) => SCRATCH.test(part))
  )
    return false;
  return certainlyGone(abs);
}

/** What names secretgate in a Claude Code settings file and next to it. */
function claudeTraces(path: string): string[] {
  const found: string[] = [];
  const hooks = secretgateHooks(path);
  if (hooks.length > 0) found.push(`${path}: ${hooks.length} hook(s) naming secretgate`);
  const unreadable = unreadableNaming(path);
  if (unreadable) found.push(unreadable);
  if (lexists(`${path}.secretgate-ownership.json`)) found.push(`${path}.secretgate-ownership.json`);
  return found;
}

/** What names secretgate in OpenCode's directory. */
function opencodeTraces(dir: string): string[] {
  const found: string[] = [];
  for (const plugin of [opencodePluginFile(dir), join(dir, "plugin", "secretgate.js")]) if (lexists(plugin)) found.push(plugin);
  for (const name of ["opencode.json", "opencode.jsonc"]) {
    const path = join(dir, name);
    try {
      if (/"secretgate@/.test(readFileSync(path, "utf8"))) found.push(`${path}: plugin "secretgate@…"`);
    } catch {
      // not there
    }
  }
  return found;
}

/** Everything that still names secretgate, as lines to print. */
function survey(p: Places, opts: { tombstone?: string } = {}): string[] {
  const found: string[] = [];
  for (const { path } of p.claudeSettings) found.push(...claudeTraces(path));
  const hooksJson = join(p.codexDir, "hooks.json");
  const codexHooks = secretgateHooks(hooksJson);
  if (codexHooks.length > 0) found.push(`${hooksJson}: ${codexHooks.length} hook(s) naming secretgate`);
  const unreadable = unreadableNaming(hooksJson);
  if (unreadable) found.push(unreadable);
  const config = join(p.codexDir, "config.toml");
  if (existsSync(config)) {
    try {
      const text = readFileSync(config, "utf8");
      text.split("\n").forEach((line, n) => {
        if (/#\s*secretgate\b|secretgate managed/.test(line)) found.push(`${config}:${n + 1}: ${line.trim()}`);
      });
      for (const path of removeProjectTables(text, goneProject).removed) found.push(`${config}: [projects.${JSON.stringify(path)}] (gone)`);
    } catch {
      // Unreadable: the uninstall reported it.
    }
  }
  found.push(...opencodeTraces(p.opencodeDir));
  for (const rc of p.rcs) {
    try {
      if (existsSync(rc) && shellWired(rc)) found.push(`${rc}: shell wrapper`);
    } catch {
      found.push(`${rc}: secretgate shell markers it cannot read`);
    }
  }
  for (const skill of p.skills) if (skillAt(skill.path)) found.push(skill.path);
  for (const lock of p.skillLocks) if (skillLockEntry(lock.path) !== undefined) found.push(`${lock.path}: skills.secretgate`);
  for (const file of p.edited) for (const backup of backupsOf(file)) found.push(backup.path);
  if (lexists(p.home)) found.push(p.home);
  if (lexists(pendingFallbackDir(p.home))) found.push(pendingFallbackDir(p.home));
  if (opts.tombstone && lexists(opts.tombstone)) found.push(opts.tombstone);
  return found;
}

// ---------------------------------------------------------------------------
// Scrubbers
// ---------------------------------------------------------------------------

/** A process's state and command line, from ps; undefined when it cannot be told (gone, no ps). */
function processInfo(pid: number): { state: string; command: string } | undefined {
  if (process.platform === "win32") return undefined;
  try {
    const out = execFileSync("ps", ["-p", String(pid), "-o", "stat=", "-o", "command="], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 5000,
    });
    const m = /^\s*(\S+)\s+([\s\S]*)$/.exec(out.trim());
    return m ? { state: m[1]!, command: m[2]!.trim() } : undefined;
  } catch {
    return undefined;
  }
}

// Alive, and not a zombie waiting for its parent to reap it.
const running = (pid: number): boolean => pidAlive(pid) && !processInfo(pid)?.state.startsWith("Z");

const sleep = (ms: number) => new Promise<void>((done) => setTimeout(done, ms));

async function waitGone(pid: number, ms: number): Promise<boolean> {
  const until = Date.now() + ms;
  while (Date.now() < until) {
    if (!running(pid)) return true;
    await sleep(50);
  }
  return !running(pid);
}

// A scrubber's own command line: `… scrub-history --background` (a hook's
// pass), `--sweeper` (the sweeper), `--sweep` (the user's). Not any command
// that merely names secretgate (the wrapper, an editor on the checkout).
const SCRUBBER = /(?:^|\s)scrub-history(?:\s+\S+)*?\s+--(?:background|sweeper|sweep|auto)(?:\s|$)/;

/**
 * Stop the scrubbers secretgate's locks name: a lock its holder still
 * refreshes (a stale one names a pid that may be anyone's now), alive here,
 * and a scrubber by its command line. Returns the pids stopped, and those
 * left running: a live holder that cannot be told for a scrubber (an OpenCode
 * doing its scrub in its own process), and one that cannot be found here (a
 * lock naming another host, or none: another machine on a shared home, or
 * this one under the name it had before), are left alone, and said so.
 */
async function stopScrubbers(
  home: string,
  dryRun: boolean,
  graceMs: number,
  say: (line: string) => void,
  errors: string[],
): Promise<{ stopped: number[]; left: number[] }> {
  const stopped: number[] = [];
  const left: number[] = [];
  for (const lock of [join(scrubLockDir(home), "lock"), sweeperLockPath(home)]) {
    if (!scrubLockFresh(lock)) continue;
    const holder = scrubLockHolder(lock);
    if (!holder || holder.pid === process.pid || holder.pid <= 1) continue;
    const here = holder.host === hostname();
    const elsewhere = `the lock names ${holder.host ? `host ${holder.host}` : "no host"}, this is ${hostname()}`;
    if (!running(holder.pid)) {
      // Gone here: a holder that just exited, or one on another host.
      if (here) continue;
      errors.push(`pid ${holder.pid} holds ${lock} and is not running here (${elsewhere}): left running (once it is done, run this again)`);
      left.push(holder.pid);
      continue;
    }
    const info = processInfo(holder.pid);
    if (!info || !SCRUBBER.test(info.command)) {
      errors.push(
        `pid ${holder.pid} holds ${lock} but cannot be told for a secretgate scrubber${here ? "" : ` (${elsewhere})`}: left running (if it is OpenCode, quit it and run this again)`,
      );
      left.push(holder.pid);
      continue;
    }
    if (dryRun) {
      say(`would stop the background scrubber (pid ${holder.pid})`);
      stopped.push(holder.pid);
      continue;
    }
    try {
      process.kill(holder.pid, "SIGTERM");
      if (!(await waitGone(holder.pid, graceMs))) {
        process.kill(holder.pid, "SIGKILL");
        await waitGone(holder.pid, 1000);
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ESRCH") {
        errors.push(`could not stop pid ${holder.pid}: ${err instanceof Error ? err.message : String(err)}`);
        continue;
      }
    }
    if (running(holder.pid)) {
      errors.push(`pid ${holder.pid} (a background scrubber) did not exit`);
      left.push(holder.pid);
      continue;
    }
    // Its lock, left behind: a regular file only, and only while it still names that holder.
    if (lstatSync(lock, { throwIfNoEntry: false })?.isFile() && scrubLockHolder(lock)?.pid === holder.pid) rmSync(lock, { force: true });
    say(`stopped the background scrubber (pid ${holder.pid})`);
    stopped.push(holder.pid);
  }
  return { stopped, left };
}

// What a history scrub left to do: a scrubber at work here, a sweep of the
// transcripts pending, files queued for one. Undefined: nothing.
function unfinishedScrub(home: string): string | undefined {
  const why: string[] = [];
  for (const lock of [join(scrubLockDir(home), "lock"), sweeperLockPath(home)]) {
    if (!scrubLockFresh(lock)) continue;
    const holder = scrubLockHolder(lock);
    if (!holder || holder.pid === process.pid || holder.host !== hostname() || !running(holder.pid)) continue;
    if (SCRUBBER.test(processInfo(holder.pid)?.command ?? "")) {
      why.push("a background scrub is at work");
      break;
    }
  }
  if (readSweepMarker(home)) why.push("a sweep of the transcripts is pending");
  try {
    // Looked into only when there (a look makes it).
    if (existsSync(join(scrubLockDir(home), "queue")) && queueHasWork(home, new Set(), process.env)) why.push("files are queued for it");
  } catch {
    // No queue to read.
  }
  return why.length > 0 ? why.join(", ") : undefined;
}

// The home's entries that show it is secretgate's (HOME_MARKERS): removed
// last, so a removal that fails partway leaves a home the next run still
// knows for secretgate's.
const MARKER_ENTRIES = ["vault.key", "salt", "vault.json", "bin"];

function removeHome(home: string): void {
  const names = readdirSync(home);
  for (const name of names.filter((n) => !MARKER_ENTRIES.includes(n))) rmSync(join(home, name), { recursive: true, force: true });
  for (const name of MARKER_ENTRIES.filter((n) => names.includes(n))) rmSync(join(home, name), { recursive: true, force: true });
  rmSync(home, { recursive: true });
}

// ---------------------------------------------------------------------------
// The tombstone
// ---------------------------------------------------------------------------

// Written whole, never through a link: one left by an earlier purge is replaced.
function writeTombstone(path: string): void {
  const st = lstatSync(path, { throwIfNoEntry: false });
  if (st?.isDirectory()) throw new Error(`${path} is a directory`);
  if (st) unlinkSync(path);
  const fd = openSync(path, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | (fsConstants.O_NOFOLLOW ?? 0), 0o600);
  try {
    writeSync(fd, `${process.pid} ${hostname()} ${new Date().toISOString()}\n`);
  } finally {
    closeSync(fd);
  }
}

function removeTombstone(path: string): void {
  const st = lstatSync(path, { throwIfNoEntry: false });
  if (st && !st.isDirectory()) unlinkSync(path);
}

// ---------------------------------------------------------------------------
// The skills lock
// ---------------------------------------------------------------------------

// The `skills.secretgate` entry of the skills lock, when it is secretgate's (its source names it).
function skillLockEntry(path: string): Record<string, unknown> | undefined {
  if (!lstatSync(path, { throwIfNoEntry: false })?.isFile()) return undefined;
  const lock = readJson(path) as { skills?: Record<string, unknown> } | undefined;
  const entry = lock?.skills?.secretgate as Record<string, unknown> | undefined;
  if (!entry || typeof entry !== "object") return undefined;
  return /secretgate/i.test(String(entry.source ?? "")) || /secretgate/i.test(String(entry.sourceUrl ?? "")) ? entry : undefined;
}

function removeSkillLockEntry(path: string): void {
  const text = readFileSync(path, "utf8");
  const lock = JSON.parse(text) as { skills: Record<string, unknown> };
  delete lock.skills.secretgate;
  rewriteFileAtomic(path, `${JSON.stringify(lock, null, 2)}${text.endsWith("\n") ? "\n" : ""}`);
}

// ---------------------------------------------------------------------------
// Homebrew
// ---------------------------------------------------------------------------

const BREW_PREFIXES = ["/opt/homebrew", "/usr/local/Cellar", "/home/linuxbrew/.linuxbrew"];

function underHomebrew(file: string | undefined): boolean {
  if (!file) return false;
  let real = file;
  try {
    real = realpathSync(file);
  } catch {
    // as given
  }
  if (/[\\/]Cellar[\\/]secretgate[\\/]/.test(real)) return true;
  const prefixes = [process.env.HOMEBREW_PREFIX, process.env.HOMEBREW_CELLAR, ...BREW_PREFIXES].filter((p): p is string => !!p && isAbsolute(p));
  return prefixes.some((prefix) => covers(prefix, real));
}

/** Is secretgate a Homebrew install: the running program, or the one on PATH? Purge never removes it. */
function homebrewInstall(): boolean {
  const ctx = currentContext();
  const running = selfForm(ctx.modulePath) === "binary" ? ctx.execPath : ctx.modulePath;
  return underHomebrew(running) || underHomebrew(findTrustedExecutable("secretgate"));
}

// ---------------------------------------------------------------------------
// The purge
// ---------------------------------------------------------------------------

/**
 * Ask on the terminal; only the word (`purge`) confirms. Ctrl-C, Ctrl-D or the
 * input closing is a no.
 */
export async function confirmOnTerminal(
  prompt: string,
  io: { input?: NodeJS.ReadableStream; output?: NodeJS.WritableStream; terminal?: boolean; word?: string } = {},
): Promise<boolean> {
  const rl = createInterface({
    input: io.input ?? process.stdin,
    output: io.output ?? process.stderr,
    ...(io.terminal === undefined ? {} : { terminal: io.terminal }),
  });
  // A question pending when the input ends is never answered: the close is the answer.
  const closed = new Promise<string>((done) => rl.once("close", () => done("")));
  try {
    return (await Promise.race([rl.question(prompt), closed])).trim() === (io.word ?? "purge");
  } catch {
    return false;
  } finally {
    rl.close();
  }
}

// The home is never a relative path (SECRETGATE_HOME set to one: it would
// name a different directory from every working directory), the user's own
// directory or one above it, the current directory or one above it, or a
// filesystem root.
function homeRefusal(home: string, cwd: string): string | undefined {
  if (!isAbsolute(home)) return "it is not an absolute path";
  if (parsePath(resolve(home)).root === resolve(home)) return "it is a filesystem root";
  if (covers(home, homedir())) return "it holds your home directory";
  if (covers(home, cwd)) return "it is the current directory or holds it";
  return undefined;
}

export async function purge(opts: PurgeOptions): Promise<PurgeReport> {
  const given = opts.home ?? defaultVaultHome();
  const home = resolve(given);
  const cwd = resolve(opts.cwd ?? process.cwd());
  const refusal = homeRefusal(given, cwd);
  const dryRun = opts.dryRun === true;
  const graceMs = opts.graceMs ?? 2000;
  const say = opts.out;
  const report: PurgeReport = { removed: [], stopped: [], remaining: [], errors: [], homeKept: false, brew: homebrewInstall() };
  const did = (what: string) => {
    report.removed.push(what);
    say(`${dryRun ? "would remove" : "removed"}: ${what}`);
  };
  const kept = (what: string) => say(`${dryRun ? "would keep" : "kept"}: ${what}`);
  const keepHome = (reason: NonNullable<PurgeReport["homeKeptReason"]>) => {
    report.homeKept = true;
    report.homeKeptReason = reason;
  };
  const attempt = (what: string, fn: () => void) => {
    try {
      fn();
    } catch (err) {
      report.errors.push(`${what}: ${err instanceof Error ? err.message : String(err)}`);
    }
  };
  const p = places(opts, home, cwd);
  const tombstone = uninstallTombstone(home);
  const left = new Set<number>();
  const held = () => kept(`${home} (pid ${[...left].join(", ")} still works in it: stop it, then run this again)`);

  try {
    // 0. A history scrub not finished: said, and finished first once confirmed.
    const unfinished = !refusal && lstatSync(home, { throwIfNoEntry: false })?.isDirectory() ? unfinishedScrub(home) : undefined;
    if (unfinished) {
      let finish = false;
      if (dryRun) say(`would ask to finish the history scrub first (${unfinished})`);
      else if (opts.confirm)
        finish = await opts
          .confirm(
            `The history scrub was not finished (${unfinished}): the agents' transcripts and prompt history may still hold raw secrets, and once the vault is gone nothing can mask them.\nType "purge" to finish it now, before the vault goes (it can take a while); anything else goes on without it: `,
          )
          .catch(() => false);
      if (finish) {
        // The scrub's own lock: the pass at work hands over to this one.
        const stopped = await stopScrubbers(home, false, graceMs, say, []);
        report.stopped.push(...stopped.stopped);
        say("finishing the history scrub…");
        let done = false;
        try {
          done = scrubHistory(HISTORY_AGENTS, { full: true, wait: true, scope: "all", home }).status === "done";
          if (done) clearSweepMarker(home);
        } catch {
          done = false;
        }
        if (done) say("finished the history scrub");
        else report.unscrubbed = unfinished;
      } else if (!dryRun) report.unscrubbed = unfinished;
    }

    // 1. Before anything else: no background scrub starts or goes on from here.
    // (Not for a home it leaves alone: the tombstone would land next to a directory that is not secretgate's.)
    if (!dryRun && !refusal && existsSync(dirname(home))) attempt(`tombstone ${tombstone}`, () => writeTombstone(tombstone));
    // 2.
    const first = await stopScrubbers(home, dryRun, graceMs, say, report.errors);
    report.stopped.push(...first.stopped);
    for (const pid of first.left) left.add(pid);

    // 3. The regular uninstall, every agent and the shell.
    for (const { path, root } of p.claudeSettings) {
      if (!lexists(path) && !lexists(`${path}.secretgate-ownership.json`)) continue;
      // A file that cannot be parsed and has nothing of secretgate in it is not the purge's to fail on.
      if (!lexists(`${path}.secretgate-ownership.json`) && unparseableForeign(path)) continue;
      attempt(`claude-code ${path}`, () => {
        // A dry run makes the same checks (parse, links), and fails where the real run would.
        if (uninstallClaudeCode({ settingsPath: path, root, dryRun }).changed) did(`claude-code hooks and deny rules (${path})`);
      });
    }
    // config.toml as the Codex uninstall leaves it (a dry run: would leave it).
    let codexConfig: string | undefined;
    // Whether the Codex uninstall went through: only then may the marks on
    // its feature gate go (step 4). After a failed one, the gate still serves
    // secretgate's hooks, and its marks are what lets a later run remove it.
    let codexDone = !lexists(p.codexDir);
    if (lexists(p.codexDir)) {
      attempt(`codex ${p.codexDir}`, () => {
        const r = uninstallCodex({ codexDir: p.codexDir, dryRun });
        codexConfig = r.config;
        codexDone = true;
        if (r.hooks.changed || r.configChanged) did(`codex hooks and their trust (${p.codexDir})`);
        // hooks.json left with nothing in it (the install made it).
        const hooksJson = r.hooks.path;
        const rest = dryRun ? r.hooksRoot : readJson(hooksJson);
        if (lstatSync(hooksJson, { throwIfNoEntry: false })?.isFile() && rest && typeof rest === "object" && Object.keys(rest).length === 0) {
          if (!dryRun) unlinkSync(hooksJson);
          did(hooksJson);
        }
      });
    }
    if (lexists(p.opencodeDir)) {
      attempt(`opencode ${p.opencodeDir}`, () => {
        const r = uninstallOpencode({ configDir: p.opencodeDir, dryRun });
        if (r.changed) did(`opencode plugin (${opencodePluginFile(p.opencodeDir)})`);
        if (r.failed) throw r.failed;
      });
    }
    for (const rc of p.rcs) {
      if (!existsSync(rc)) continue;
      attempt(`shell ${rc}`, () => {
        if (dryRun ? shellWired(rc) : uninstallShell(rc)) {
          did(`shell wrapper (${rc})`);
          report.shellWrapperRemoved = true;
        }
      });
    }

    // 4. Codex's trust for secretgate directories that are gone, and
    // secretgate's marks on a feature gate that stays.
    const config = join(p.codexDir, "config.toml");
    if (lstatSync(config, { throwIfNoEntry: false })) {
      attempt(`codex ${config}`, () => {
        assertWithin(config, [homedir(), dirname(resolve(p.codexDir))]);
        const current = dryRun && codexConfig !== undefined ? codexConfig : readFileSync(config, "utf8");
        const edit = removeProjectTables(current, goneProject);
        const unmarked = codexDone ? unmarkHooksFeature(edit.content) : { content: edit.content, changed: false, enabled: false };
        if (!edit.changed && !unmarked.changed) return;
        assertSafeTomlEdit(edit.content, unmarked.content, []);
        if (!dryRun) rewriteFileAtomic(config, unmarked.content);
        for (const path of edit.removed) did(`${config}: [projects.${JSON.stringify(path)}]`);
        if (unmarked.changed) {
          did(`${config}: secretgate's marks on the hooks feature`);
          // Plugins, foreign or inline hooks use the gate: it is theirs now.
          if (unmarked.enabled) kept(`hooks = true in ${config} (Codex plugins or other hooks may need it: remove it yourself if nothing does)`);
        }
      });
    }

    // 5. The skill, its lock entry, the backups.
    const skills = p.skills.map((place) => ({ place, kind: skillAt(place.path) })).filter((s) => s.kind !== undefined);
    // Links first, while what they lead to is still there to be recognized.
    skills.sort((a, b) => (a.kind === b.kind ? 0 : a.kind === "link" ? -1 : 1));
    for (const { place, kind } of skills) {
      attempt(`skill ${place.path}`, () => {
        const real = reachableSkill(place);
        if (!real) {
          const why = outsideReason(place) ?? "it is out of reach";
          const target = (() => {
            try {
              return realpathSync(place.path);
            } catch {
              return undefined;
            }
          })();
          throw new Error(`${why}: left alone${target && target !== place.path ? ` (it is ${target}: remove it yourself if it is secretgate's)` : ""}`);
        }
        if (dryRun) {
          // as is
        } else if (kind === "link") unlinkSync(real);
        else rmSync(real, { recursive: true });
        did(place.path);
      });
    }
    for (const lock of p.skillLocks) {
      if (skillLockEntry(lock.path) === undefined) continue;
      attempt(`skills lock ${lock.path}`, () => {
        const why = outsideReason(lock);
        if (why) throw new Error(`${why}: left alone`);
        if (!dryRun) removeSkillLockEntry(lock.path);
        did(`${lock.path}: skills.secretgate`);
      });
    }
    for (const file of p.edited) {
      for (const backup of backupsOf(file)) {
        attempt(`backup ${backup.path}`, () => {
          const real = reachableBackup(backup);
          if (!real) throw new Error(`${outsideReason(backup)}, which leads outside ${backup.root} and your home: left alone`);
          if (!dryRun) unlinkSync(real);
          did(backup.path);
        });
      }
    }

    // 6. The home, vault included, once confirmed.
    const st = lstatSync(home, { throwIfNoEntry: false });
    if (st) {
      if (refusal) {
        keepHome("refused");
        report.errors.push(`${home} was left alone: ${refusal}`);
      } else if (st.isSymbolicLink()) report.errors.push(`${home} is a link: it was left alone (remove it, and what it leads to, yourself)`);
      else if (!st.isDirectory()) report.errors.push(`${home} is not a directory: it was left alone`);
      else if (left.size > 0) {
        // Whatever still holds a lock in it would make it again.
        keepHome("held");
        held();
      } else {
        const entries = readdirSync(home).filter((name) => !OS_LITTER.has(name));
        const foreign = entries.filter((name) => !ourHomeEntry(name));
        let confirmed = !entries.includes("vault.json");
        if (!confirmed && foreign.length === 0 && opts.confirm) {
          if (dryRun) {
            say(`would ask before deleting the vault (${join(home, "vault.json")})`);
            confirmed = true;
          } else {
            const confirm = opts.confirm;
            confirmed = await confirm(
              `The vault (${join(home, "vault.json")}) maps placeholders to the real values: once it is deleted, placeholders already written can never be restored.\nType "purge" to delete the vault and ${home}: `,
            ).catch(() => false);
          }
        }
        if (foreign.length > 0) {
          // Not secretgate's alone (SECRETGATE_HOME pointed at a shared
          // directory, say): nothing in it is removed by name.
          keepHome("foreign");
          report.errors.push(`${home} was left whole: it holds files that are not secretgate's (${foreign.join(", ")}); remove what is secretgate's yourself`);
        } else if (entries.length > 0 && !markedHome(home)) {
          // Names secretgate uses, and nothing only secretgate's home holds.
          keepHome("foreign");
          report.errors.push(
            `${home} was left whole: nothing in it shows it is secretgate's home (no vault, no salt, no pinned program); remove it yourself if it is`,
          );
        } else if (!confirmed) {
          keepHome("unconfirmed");
          kept(`${home} (the vault was not deleted: run again with --yes, or answer "purge", to delete it)`);
        } else if (dryRun) did(home);
        else {
          // 7, first half: nothing may still be writing into it.
          const again = await stopScrubbers(home, false, graceMs, say, report.errors);
          report.stopped.push(...again.stopped);
          for (const pid of again.left) left.add(pid);
          if (left.size > 0) {
            keepHome("held");
            held();
          } else
            attempt(`home ${home}`, () => {
              removeHome(home);
              did(home);
            });
        }
      }
    }
    // The masked prompt copies kept under the system temp directory while the
    // home could not take them (pending-prompt.ts): they go with the home.
    const fallback = pendingFallbackDir(home);
    const fst = lstatSync(fallback, { throwIfNoEntry: false });
    if (fst && !report.homeKept)
      attempt(`pending copies ${fallback}`, () => {
        if (!fst.isDirectory() || fst.isSymbolicLink() || (process.getuid !== undefined && fst.uid !== process.getuid()))
          throw new Error("not a directory of yours: left alone");
        if (!dryRun) rmSync(fallback, { recursive: true });
        did(fallback);
      });
  } catch (err) {
    report.errors.push(`purge stopped early: ${err instanceof Error ? err.message : String(err)}`);
  }

  if (dryRun) {
    say("dry run: nothing was changed.");
    return report;
  }

  // 7. The tombstone goes last, whatever happened above: it names this
  // process, and holds nothing up once it exits. A holder left running keeps
  // the home instead.
  if (lexists(home) && left.size === 0) {
    const last = await stopScrubbers(home, false, graceMs, say, report.errors).catch(() => ({ stopped: [], left: [] }));
    report.stopped.push(...last.stopped);
  }
  attempt(`tombstone ${tombstone}`, () => removeTombstone(tombstone));

  report.remaining = survey(p, { tombstone }).filter((line) => !(report.homeKept && (line === home || line === pendingFallbackDir(home))));
  say("Restart any running OpenCode, Claude Code or Codex session: a plugin or hook it already loaded outlives the uninstall.");
  // A shell already open keeps the wrapper function it read from the rc file.
  if (report.shellWrapperRemoved)
    say("Open a new shell, or run `unset -f claude codex opencode` in each one already open: they still define secretgate's wrapper.");
  return report;
}
