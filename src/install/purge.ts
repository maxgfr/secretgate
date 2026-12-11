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
import { pidAlive, scrubLockDir, scrubLockFresh, scrubLockHolder, uninstallTombstone } from "../history/agents.js";
import { sweeperLockPath } from "../history/sweep.js";
import { canonical, covers } from "../paths.js";
import { currentContext, findTrustedExecutable, selfForm } from "../self.js";
import { defaultVaultHome } from "../vault/vault.js";
import { uninstallClaudeCode } from "./claude-code.js";
import { codexHome, uninstallCodex } from "./codex.js";
import { assertWithin } from "./json-merge.js";
import { opencodeConfigDir, opencodePluginFile, uninstallOpencode } from "./opencode.js";
import { installedRcPaths, rcPath, shellWired, uninstallShell } from "./shell.js";
import { removeProjectTables } from "./toml-touch.js";

// `secretgate uninstall --purge`: every trace of secretgate, in this order.
//
//   1. A tombstone next to secretgate's home (`<home>.uninstalling`), before
//      anything else: background scrubbers that see it exit, and none makes
//      the home again (see history/agents.ts).
//   2. The scrubbers at work stopped: the holders their locks name, on this
//      host, alive, and secretgate processes (SIGTERM, then SIGKILL).
//   3. The regular uninstall: Claude Code (global and this project's
//      settings), Codex, OpenCode, the shell wrappers.
//   4. Codex's trust for directories that were secretgate's and are gone:
//      `[projects."<path>"]` tables whose path names secretgate and no longer
//      exists. No other entry.
//   5. The skill `npx skills add` installed (directories named `secretgate`
//      holding a SKILL.md that says `name: secretgate`, and links to one), its
//      entry in the skills lock, and every `*.secretgate-backup-*` next to the
//      files secretgate edits.
//   6. secretgate's home, vault included, once the user confirmed it: the
//      vault maps placeholders to real values, and without it a placeholder
//      already written can never be restored.
//   7. The tombstone, once no scrubber is left; then a last look for anything
//      that still names secretgate.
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
  /** The home was kept: the user did not confirm the vault's removal. */
  homeKept: boolean;
  /** The running program, or the one on PATH, is Homebrew's. */
  brew: boolean;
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
  "pending",
  "run",
  "salt",
  "scrub",
  "scrub-state.json",
  "sessions.json",
  "shell-rc.json",
  "stopped-sessions",
  "trusted.json",
  "vault.json",
  "vault.key",
  "verifier",
  "verifier-batch",
]);
const ourHomeEntry = (name: string): boolean => HOME_ENTRIES.has(name) || [...HOME_ENTRIES].some((known) => name.startsWith(`${known}.`));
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
  const root = resolve(place.root);
  const path = resolve(place.path);
  const rel = relative(root, path);
  if (!rel || rel.startsWith("..") || isAbsolute(rel)) return false;
  for (let dir = dirname(path); dir !== root && dir.startsWith(root + sep); dir = dirname(dir)) {
    if (lstatSync(dir, { throwIfNoEntry: false })?.isSymbolicLink()) return false;
  }
  return true;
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

/** Everything that still names secretgate, as lines to print. */
function survey(p: Places, opts: { tombstone?: string } = {}): string[] {
  const found: string[] = [];
  for (const { path } of p.claudeSettings) {
    const hooks = secretgateHooks(path);
    if (hooks.length > 0) found.push(`${path}: ${hooks.length} hook(s) naming secretgate`);
    if (lexists(`${path}.secretgate-ownership.json`)) found.push(`${path}.secretgate-ownership.json`);
  }
  const hooksJson = join(p.codexDir, "hooks.json");
  const codexHooks = secretgateHooks(hooksJson);
  if (codexHooks.length > 0) found.push(`${hooksJson}: ${codexHooks.length} hook(s) naming secretgate`);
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
  for (const plugin of [opencodePluginFile(p.opencodeDir), join(p.opencodeDir, "plugin", "secretgate.js")]) if (lexists(plugin)) found.push(plugin);
  for (const name of ["opencode.json", "opencode.jsonc"]) {
    const path = join(p.opencodeDir, name);
    try {
      if (/"secretgate@/.test(readFileSync(path, "utf8"))) found.push(`${path}: plugin "secretgate@…"`);
    } catch {
      // not there
    }
  }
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
 * refreshes (a stale one names a pid that may be anyone's now), on this host,
 * alive, and a scrubber by its command line. Returns the pids stopped, and
 * those left running: a live holder that cannot be told for a scrubber (an
 * OpenCode doing its scrub in its own process) is left alone, and said so.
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
    if (!holder || holder.host !== hostname() || holder.pid === process.pid || holder.pid <= 1 || !running(holder.pid)) continue;
    const info = processInfo(holder.pid);
    if (!info || !SCRUBBER.test(info.command)) {
      errors.push(`pid ${holder.pid} holds ${lock} but cannot be told for a secretgate scrubber: left running (if it is OpenCode, quit it and run this again)`);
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
export function homebrewInstall(): boolean {
  const ctx = currentContext();
  const running = selfForm(ctx.modulePath) === "binary" ? ctx.execPath : ctx.modulePath;
  return underHomebrew(running) || underHomebrew(findTrustedExecutable("secretgate"));
}

// ---------------------------------------------------------------------------
// The purge
// ---------------------------------------------------------------------------

/** Ask on the terminal; only the word `purge` confirms. */
export async function confirmOnTerminal(prompt: string): Promise<boolean> {
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  try {
    return (await rl.question(prompt)).trim() === "purge";
  } finally {
    rl.close();
  }
}

// The home is never the user's own directory, one above it, or a filesystem root.
function homeRefusal(home: string): string | undefined {
  if (!isAbsolute(home)) return "it is not an absolute path";
  if (parsePath(resolve(home)).root === resolve(home)) return "it is a filesystem root";
  if (covers(home, homedir())) return "it holds your home directory";
  return undefined;
}

export async function purge(opts: PurgeOptions): Promise<PurgeReport> {
  const home = resolve(opts.home ?? defaultVaultHome());
  const cwd = resolve(opts.cwd ?? process.cwd());
  const dryRun = opts.dryRun === true;
  const say = opts.out;
  const report: PurgeReport = { removed: [], stopped: [], remaining: [], errors: [], homeKept: false, brew: homebrewInstall() };
  const did = (what: string) => {
    report.removed.push(what);
    say(`${dryRun ? "would remove" : "removed"}: ${what}`);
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

  if (dryRun) {
    report.stopped = (await stopScrubbers(home, true, 0, say, report.errors)).stopped;
    for (const line of survey(p)) did(line);
    say("dry run: nothing was changed.");
    return report;
  }

  // 1. Before anything else: no background scrub starts or goes on from here.
  if (existsSync(dirname(home))) attempt(`tombstone ${tombstone}`, () => writeTombstone(tombstone));
  // 2.
  const first = await stopScrubbers(home, false, opts.graceMs ?? 2000, say, report.errors);
  report.stopped = first.stopped;
  const left = new Set(first.left);

  // 3. The regular uninstall, every agent and the shell.
  for (const { path, root } of p.claudeSettings) {
    if (!lexists(path) && !lexists(`${path}.secretgate-ownership.json`)) continue;
    attempt(`claude-code ${path}`, () => {
      if (uninstallClaudeCode({ settingsPath: path, root }).changed) did(`claude-code hooks and deny rules (${path})`);
    });
  }
  if (lexists(p.codexDir)) {
    attempt(`codex ${p.codexDir}`, () => {
      const r = uninstallCodex({ codexDir: p.codexDir });
      if (r.hooks.changed || r.configChanged) did(`codex hooks and their trust (${p.codexDir})`);
      // hooks.json left with nothing in it (the install made it).
      const hooksJson = r.hooks.path;
      const left = readJson(hooksJson);
      if (lstatSync(hooksJson, { throwIfNoEntry: false })?.isFile() && left && typeof left === "object" && Object.keys(left).length === 0) {
        unlinkSync(hooksJson);
        did(hooksJson);
      }
    });
  }
  if (lexists(p.opencodeDir)) {
    attempt(`opencode ${p.opencodeDir}`, () => {
      if (uninstallOpencode({ configDir: p.opencodeDir }).changed) did(`opencode plugin (${opencodePluginFile(p.opencodeDir)})`);
    });
  }
  for (const rc of p.rcs) {
    if (!existsSync(rc)) continue;
    attempt(`shell ${rc}`, () => {
      if (uninstallShell(rc)) did(`shell wrapper (${rc})`);
    });
  }

  // 4. Codex's trust for secretgate directories that are gone.
  const config = join(p.codexDir, "config.toml");
  if (lstatSync(config, { throwIfNoEntry: false })) {
    attempt(`codex ${config}`, () => {
      assertWithin(config, [homedir(), dirname(resolve(p.codexDir))]);
      const edit = removeProjectTables(readFileSync(config, "utf8"), goneProject);
      if (!edit.changed) return;
      rewriteFileAtomic(config, edit.content);
      for (const path of edit.removed) did(`${config}: [projects.${JSON.stringify(path)}]`);
    });
  }

  // 5. The skill, its lock entry, the backups.
  const skills = p.skills.map((place) => ({ place, kind: skillAt(place.path) })).filter((s) => s.kind !== undefined);
  // Links first, while what they lead to is still there to be recognized.
  skills.sort((a, b) => (a.kind === b.kind ? 0 : a.kind === "link" ? -1 : 1));
  for (const { place, kind } of skills) {
    attempt(`skill ${place.path}`, () => {
      if (!inside(place)) throw new Error(`its directory resolves outside ${place.root}: left alone`);
      if (kind === "link") unlinkSync(place.path);
      else rmSync(place.path, { recursive: true });
      did(place.path);
    });
  }
  for (const lock of p.skillLocks) {
    if (skillLockEntry(lock.path) === undefined) continue;
    attempt(`skills lock ${lock.path}`, () => {
      if (!inside(lock)) throw new Error(`it resolves outside ${lock.root}: left alone`);
      removeSkillLockEntry(lock.path);
      did(`${lock.path}: skills.secretgate`);
    });
  }
  for (const file of p.edited) {
    for (const backup of backupsOf(file)) {
      attempt(`backup ${backup.path}`, () => {
        if (!inside(backup)) throw new Error(`its directory resolves outside ${backup.root}: left alone`);
        unlinkSync(backup.path);
        did(backup.path);
      });
    }
  }

  // 6. The home, vault included, once confirmed.
  const st = lstatSync(home, { throwIfNoEntry: false });
  if (st) {
    const refusal = homeRefusal(home);
    if (refusal) report.errors.push(`${home} was left alone: ${refusal}`);
    else if (st.isSymbolicLink()) report.errors.push(`${home} is a link: it was left alone (remove it, and what it leads to, yourself)`);
    else if (!st.isDirectory()) report.errors.push(`${home} is not a directory: it was left alone`);
    else if (left.size > 0) {
      // Whatever still holds a lock in it would make it again.
      report.homeKept = true;
      say(`kept: ${home} (pid ${[...left].join(", ")} still works in it: stop it, then run this again)`);
    } else {
      const entries = readdirSync(home).filter((name) => !OS_LITTER.has(name));
      const foreign = entries.filter((name) => !ourHomeEntry(name));
      let confirmed = !entries.includes("vault.json");
      if (!confirmed && foreign.length === 0 && opts.confirm) {
        confirmed = await opts.confirm(
          `The vault (${join(home, "vault.json")}) maps placeholders to the real values: once it is deleted, placeholders already written can never be restored.\nType "purge" to delete the vault and ${home}: `,
        );
      }
      if (foreign.length > 0) {
        // Not secretgate's alone (SECRETGATE_HOME pointed at a shared
        // directory, say): nothing in it is removed by name.
        report.homeKept = true;
        report.errors.push(`${home} was left whole: it holds files that are not secretgate's (${foreign.join(", ")}); remove what is secretgate's yourself`);
      } else if (!confirmed) {
        report.homeKept = true;
        say(`kept: ${home} (the vault was not deleted: run again with --yes, or answer "purge", to delete it)`);
      } else {
        // 7, first half: nothing may still be writing into it.
        const again = await stopScrubbers(home, false, opts.graceMs ?? 2000, say, report.errors);
        report.stopped.push(...again.stopped);
        for (const pid of again.left) left.add(pid);
        if (left.size > 0) {
          report.homeKept = true;
          say(`kept: ${home} (pid ${[...left].join(", ")} still works in it: stop it, then run this again)`);
        } else
          attempt(`home ${home}`, () => {
            rmSync(home, { recursive: true });
            did(home);
          });
      }
    }
  }

  // 7. The tombstone goes last, once no scrubber is left. One that could not
  // be stopped keeps it (and the home): nothing makes the home again meanwhile.
  if (lexists(home) && left.size === 0) {
    const last = await stopScrubbers(home, false, opts.graceMs ?? 2000, say, report.errors);
    report.stopped.push(...last.stopped);
    for (const pid of last.left) left.add(pid);
  }
  if (left.size === 0) attempt(`tombstone ${tombstone}`, () => removeTombstone(tombstone));
  else say(`kept: ${tombstone} (until pid ${[...left].join(", ")} is stopped)`);

  report.remaining = survey(p, { tombstone }).filter((line) => !(report.homeKept && line === home) && !(left.size > 0 && line === tombstone));
  say("Restart any running OpenCode, Claude Code or Codex session: a plugin or hook it already loaded outlives the uninstall.");
  return report;
}
