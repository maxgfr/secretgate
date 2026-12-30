import { type Dirent, lstatSync, readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { isAllowedPath, globMatcher, pathMatchesGlob, type UserAllowlist } from "./engine/allowlist.js";
import { aliasOf, isGitContentCommand, type ShellAnalysis, type WalkSpec } from "./shell-paths.js";
import { defaultVaultHome } from "./vault/vault.js";

export function expandHome(p: string): string {
  if (p === "~") return homedir();
  if (p.startsWith("~/")) return join(homedir(), p.slice(2));
  return p;
}

/** Does anything (a file, a directory, a dangling symlink) exist at `p`? */
export function exists(p: string): boolean {
  try {
    lstatSync(p);
    return true;
  } catch {
    return false;
  }
}

export function isDirectory(p: string): boolean {
  try {
    return statSync(p).isDirectory();
  } catch {
    return false;
  }
}

/** The directory a glob's static (wildcard-free) prefix names: `src/*.ts` → `src`. */
export function globStaticDir(glob: string): string {
  const idx = glob.search(/[*?[{]/);
  return idx === -1 ? glob : dirname(`${glob.slice(0, idx)}x`);
}

// Files whose CONTENT is assumed sensitive: a call that reads one runs, and
// every value in its output is masked (sensitive mode), whether a rule knows it
// or not. Users widen/narrow via `secretgate allow --path` and their agent's
// own permission config.
const SENSITIVE_GLOBS = [
  "**/.env",
  "**/.env.*",
  "**/*.pem",
  "**/*.key",
  "**/id_rsa*",
  "**/id_ed25519*",
  "**/id_ecdsa*",
  "**/.aws/**",
  "**/.ssh/**",
  "**/.kube/config",
  "**/.npmrc",
  "**/.netrc",
  "**/.docker/config.json",
  "**/credentials.json",
  "**/.envrc",
  "**/.dev.vars",
  "**/.git-credentials",
  "**/.pgpass",
  "**/.pypirc",
  "**/*.p12",
  "**/*.pfx",
  "**/*.tfstate",
  "**/*.tfstate.backup",
];

// Directories that hold fake credentials by design (see sensitivePathMatch).
const FIXTURE_DIRS = new Set([
  "test",
  "tests",
  "__tests__",
  "spec",
  "specs",
  "fixture",
  "fixtures",
  "__fixtures__",
  "testdata",
  "test-data",
  "test_data",
  "mocks",
  "__mocks__",
  "examples",
  "samples",
]);

// Template/sample files exist to be read — never sensitive.
const EXEMPT_GLOBS = [
  "**/.env.{example,sample,template,dist,defaults}",
  "**/.env.*.{example,sample,template,dist,defaults}",
  "**/*.pub",
  // About a key, not a key: documentation and source code named after one.
  "**/id_{rsa,ed25519,ecdsa}*.{md,mdx,rst,adoc,html,ts,tsx,mts,cts,js,jsx,mjs,cjs,py,rb,go,rs,java,kt,swift,php,cs,c,h,cpp}",
];

/** macOS and Windows filesystems are case-insensitive by default. */
export const CASE_INSENSITIVE_FS = process.platform === "darwin" || process.platform === "win32";

// macOS symlinks /tmp and /var under /private, and homes are symlinked on plenty
// of setups, so resolve() alone makes ONE path look like two — and a symlink
// named `notes.txt` can point at `.env`. Canonicalize the deepest ancestor that
// exists and re-append the rest, so paths that do not exist yet (a file about
// to be written, a directory created later) still compare correctly.
export function canonical(p: string): string {
  const abs = resolve(expandHome(p));
  const memo = pathMemo?.get(abs);
  if (memo !== undefined) return memo;
  inTime();
  let head = abs;
  const tail: string[] = [];
  let out: string;
  for (;;) {
    try {
      out = join(realpathSync(head), ...[...tail].reverse());
      break;
    } catch {
      const parent = dirname(head);
      if (parent === head) {
        out = abs;
        break;
      }
      tail.push(basename(head));
      head = parent;
    }
  }
  pathMemo?.set(abs, out);
  return out;
}

// One hook invocation asks for the same few canonical paths over and over (the
// scope root, the policy roots, every ref of a command). They cannot change
// meaningfully within one decision, so they are remembered for its duration —
// and only for it: the OpenCode plugin is a long-lived process.
let pathMemo: Map<string, string> | undefined;
let matchMemo: Map<string, string | undefined> | undefined;
let listMemo: Map<string, Dirent[]> | undefined;
/** When one more look is too late (a performance.now() time). */
let pathDeadline = Number.POSITIVE_INFINITY;

/** Thrown by `inTime` once the deadline given to withPathCache is over. */
export class CheckLateError extends Error {}

/** Asked before each path is looked at, and by whatever else that caller repeats as often as a command wants. */
export function inTime(): void {
  if (pathDeadline !== Number.POSITIVE_INFINITY && performance.now() > pathDeadline) throw new CheckLateError("not checked in time");
}

/** `deadline`: for a caller that must answer in time, however many paths there are (see CheckLateError). */
export function withPathCache<T>(fn: () => T, deadline = Number.POSITIVE_INFINITY): T {
  if (pathMemo) return fn();
  pathMemo = new Map();
  matchMemo = new Map();
  listMemo = new Map();
  pathDeadline = deadline;
  try {
    return fn();
  } finally {
    pathMemo = undefined;
    matchMemo = undefined;
    listMemo = undefined;
    pathDeadline = Number.POSITIVE_INFINITY;
  }
}

/** What a directory holds; nothing when it cannot be read. */
export function listing(dir: string): Dirent[] {
  const memo = listMemo?.get(dir);
  if (memo) return memo;
  inTime();
  let entries: Dirent[] = [];
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    // Not a directory, or not ours to read.
  }
  listMemo?.set(dir, entries);
  return entries;
}

export function fold(p: string): string {
  return CASE_INSENSITIVE_FS ? p.toLowerCase() : p;
}

/** `dir` covers `p` when it IS p or an ancestor of it. The `sep` guard keeps a
 *  sibling like `/proj-old` from matching `/proj`. Case-insensitive where the
 *  filesystem is. */
export function covers(dir: string, p: string): boolean {
  const a = fold(canonical(dir));
  const b = fold(canonical(p));
  return a === b || b.startsWith(a.endsWith(sep) ? a : a + sep);
}

// Files the agent host loads into the model's context by itself, on every
// session, through no tool call and no hook: instructions (CLAUDE.md,
// AGENTS.md, at any level) and the Markdown in the hosts' own directories
// (memory, rules, commands, agents, skills). A Claude Code worktree
// (`.claude/worktrees/<name>`) is a checkout, not such a directory.
const HOST_LOADED_NAMES = new Set(["claude.md", "claude.local.md", "agents.md", "agents.override.md"]);
const HOST_DIRS = new Set([".claude", ".codex", ".opencode"]);
const HOST_LOADED_EXT = /\.(?:md|mdc|markdown|txt)$/i;

/** Does the host load this file into the model's context by itself (see above)? */
export function hostLoadedFile(path: string, cwd = process.cwd()): boolean {
  const abs = resolve(cwd, expandHome(path));
  if (HOST_LOADED_NAMES.has(basename(abs).toLowerCase())) return true;
  if (!HOST_LOADED_EXT.test(abs)) return false;
  const segs = abs.split(/[\\/]/).map((s) => s.toLowerCase());
  if (segs.some((s, i) => HOST_DIRS.has(s) && segs[i + 1] !== "worktrees")) return true;
  const roots = [
    process.env.CLAUDE_CONFIG_DIR?.trim(),
    process.env.CODEX_HOME?.trim(),
    join(process.env.XDG_CONFIG_HOME?.trim() || join(homedir(), ".config"), "opencode"),
  ];
  return roots.some((r) => r && covers(resolve(r), abs));
}

// Globs above are rooted with `**/` so they match absolute and relative paths
// alike. Every spelling of the path is checked: as written, lexically resolved
// (`x/../.env`) and canonical (a symlink whose target is `.env`).
// `asIfPresent` asks about a name nothing exists under yet: would the file
// be sensitive once it is there?
export function sensitivePathMatch(path: string, allowlist?: UserAllowlist, cwd = process.cwd(), opts: { asIfPresent?: boolean } = {}): string | undefined {
  if (!matchMemo) return matchSensitivePath(path, allowlist, cwd, opts);
  const key = JSON.stringify([path, cwd, opts.asIfPresent === true, allowlist?.paths]);
  if (matchMemo.has(key)) return matchMemo.get(key);
  inTime();
  const hit = matchSensitivePath(path, allowlist, cwd, opts);
  matchMemo.set(key, hit);
  return hit;
}

function matchSensitivePath(path: string, allowlist: UserAllowlist | undefined, cwd: string, opts: { asIfPresent?: boolean }): string | undefined {
  const normalized = expandHome(path.replaceAll("\\", "/"));
  const absolute = resolve(cwd, normalized).replaceAll("\\", "/");
  const real = canonical(absolute).replaceAll("\\", "/");
  const spellings = [...new Set([normalized, absolute, real])];
  // The allowlist sees resolved spellings only: `tests/../.env` must not pass
  // as `tests/**`.
  const resolvedForms = [absolute, real, relative(cwd, absolute).replaceAll("\\", "/"), relative(canonical(cwd), real).replaceAll("\\", "/")];
  if (resolvedForms.some((p) => !p.split("/").includes("..") && isAllowedPath(p, allowlist))) return undefined;
  // The vault maps every placeholder back to its secret; protect both the vault and key.
  const vaultHome = defaultVaultHome();
  if (covers(join(vaultHome, "vault.json"), real) || covers(join(vaultHome, "salt"), real) || covers(join(vaultHome, "vault.key"), real)) return VAULT_HIT;
  // Test fixtures (`tests/fixtures/server.key`, `testdata/.env`) are fake by
  // design and are exactly what a security fix has to read. They are not
  // masked whole; their content still goes through output redaction, so a real
  // secret committed there is masked all the same. Judged on the path INSIDE
  // the project only — a home directory named `tests` exempts nothing — and
  // only for a file that is there: a name the shell may still resolve
  // elsewhere is no fixture.
  const inside = relative(canonical(cwd), real).replaceAll("\\", "/");
  if (
    (opts.asIfPresent || exists(real)) &&
    !inside.startsWith("../") &&
    inside !== ".." &&
    !isAbsolute(inside) &&
    inside
      .split("/")
      .slice(0, -1)
      .some((seg) => FIXTURE_DIRS.has(seg.toLowerCase()))
  )
    return undefined;
  for (const p of spellings) {
    // case-insensitive: on macOS/Windows `.ENV` and `.env` are the SAME file, so
    // matching case-sensitively would let `Read(".ENV")` / `cat .ENV` slip past.
    if (EXEMPT_GLOBS.some((g) => pathMatchesGlob(p, g, true))) continue;
    const hit = SENSITIVE_GLOBS.find((g) => pathMatchesGlob(p, g, true));
    if (hit) return hit;
  }
  return undefined;
}

// Commands that print, copy, archive, upload or source a file's CONTENT. A
// command that only uses the file (`node --env-file=.env`, `docker compose
// --env-file .env`, `mv .env .env.bak`, `ssh-keygen -f key`) does not put it
// in front of the model and is not masked for it.
const CONTENT_COMMANDS = new Set([
  "cat",
  "head",
  "tail",
  "less",
  "more",
  "bat",
  "batcat",
  "xxd",
  "od",
  "strings",
  "hexdump",
  "nl",
  "tac",
  "base64",
  "base32",
  "basenc",
  "zcat",
  "gzcat",
  "bzcat",
  "xzcat",
  "zstdcat",
  "zless",
  "zmore",
  "zgrep",
  "zegrep",
  "zfgrep",
  "bzgrep",
  "xzgrep",
  "zstdgrep",
  "hexyl",
  "ccat",
  "glow",
  "highlight",
  "pygmentize",
  "sed",
  "awk",
  "gawk",
  "mawk",
  "nawk",
  "grep",
  "egrep",
  "fgrep",
  "rg",
  "ag",
  "ack",
  "printf",
  "print",
  "sort",
  "uniq",
  "cut",
  "tr",
  "jq",
  "yq",
  "diff",
  "sdiff",
  "colordiff",
  "delta",
  "cmp",
  "comm",
  "join",
  "shuf",
  "pr",
  "ptx",
  "tsort",
  "csplit",
  "paste",
  "fold",
  "fmt",
  "column",
  "rev",
  "expand",
  "unexpand",
  "iconv",
  "split",
  "look",
  "cp",
  "ditto",
  "install",
  "dd",
  "rsync",
  "scp",
  "tar",
  "zip",
  "gzip",
  "bzip2",
  "xz",
  "zstd",
  "source",
  ".",
  "curl",
  "wget",
  "http",
  "https",
  "xh",
  "nc",
  "ncat",
  "openssl",
  "gpg",
  "vim",
  "nvim",
  "vi",
  "view",
  "nano",
  "emacs",
  // Interpreters run their program and hand it the other files to read
  // (`perl -pe1 .env`, `python3 tool.py .env`); `xargs -a FILE` reads FILE.
  "perl",
  "ruby",
  "node",
  "nodejs",
  "deno",
  "bun",
  "php",
  "lua",
  "xargs",
]);
const PYTHON = /^python[0-9.]*$/;
const INTERPRETER_CONTENT = /^(?:perl|ruby|node|nodejs|deno|bun|php|lua|python[0-9.]*)$/;
// Commands that make a second name for a file. Under a name that is not
// itself sensitive, the content becomes readable by any later command.
const ALIASING = new Set(["ln", "mv"]);

/** Does this command print, copy or upload the files it is given? */
export function isContentCommand(command: string): boolean {
  return CONTENT_COMMANDS.has(command) || PYTHON.test(command) || isGitContentCommand(command);
}

export interface SensitiveShellRead {
  /** the word as written */
  raw: string;
  /** a recursive read whose tree is too large to check */
  tooMany?: boolean;
  /** the sensitive file found below a recursive read's directory */
  below?: string;
  /** it is secretgate's own vault, or its key */
  vault?: boolean;
}

// Would a file still be masked under this name, once it is there?
const staysSensitive = (name: string, allowlist: UserAllowlist | undefined, cwd: string): boolean =>
  sensitivePathMatch(name, allowlist, cwd, { asIfPresent: true }) !== undefined;

/** What sensitivePathMatch answers for secretgate's own vault, its key and its salt. */
export const VAULT_HIT = "secretgate vault";

/**
 * The first sensitive read in an analysed command, or undefined; one of
 * secretgate's own vault comes before any other (it is withheld, not masked). A path counts
 * when a content command reads it, when it is an input redirection of ANY
 * command (`tr a a < .env`), when it is renamed or linked to a name that is not
 * itself sensitive, or when a recursive reader (`grep -r`, `rg`, `tar c`,
 * `find -exec cat`) would reach it — that last one by walking the tree, bounded.
 */
export function sensitiveShellRead(analysis: ShellAnalysis, allowlist: UserAllowlist | undefined, cwd: string): SensitiveShellRead | undefined {
  let first: SensitiveShellRead | undefined;
  for (const ref of analysis.refs) {
    if (ref.kind === "write" || ref.kind === "list" || ref.kind === "exec") continue;
    // Names or counts, unless something may go on to read what they name (`grep -l KEY .env | xargs cat`).
    if (ref.namesOnly && analysis.dynamic.length === 0) continue;
    // `node --env-file=.env app.js` loads the file, it does not print it.
    if (ref.fromOption && INTERPRETER_CONTENT.test(ref.command)) continue;
    if (ALIASING.has(ref.command)) {
      // The new name must still be masked once the file is under it: a name
      // inside a fixture directory (`mv .env tests/.env`) would not be.
      if (ref.aliasTo !== undefined && sensitivePathMatch(ref.aliasTo, allowlist, cwd, { asIfPresent: true })) continue;
    } else if (!ref.redirect && !ref.walk && !isContentCommand(ref.command)) continue;
    // A walk that moves or links what it finds (`find … -exec mv {} DEST`) is
    // judged like the plain `mv`: only a file whose new name would be readable counts.
    const moved = ref.walk?.aliasTo;
    const hit = sensitivePathMatch(ref.path, allowlist, cwd);
    if (hit === VAULT_HIT) return { raw: ref.raw, vault: true };
    if (first) continue;
    if (hit && !(moved && !isDirectory(ref.path) && staysSensitive(aliasOf(moved, ref.path), allowlist, cwd))) first = { raw: ref.raw };
    else if (ref.walk && isDirectory(ref.path)) {
      const below = sensitiveFileBelow(ref.path, ref.walk, allowlist, cwd);
      if (below === "overflow") first = { raw: ref.raw, tooMany: true };
      else if (below) first = { raw: ref.raw, below };
    }
  }
  return first;
}

// ---------------------------------------------------------------- bounded walks

/** Entries a recursive check visits before giving up on the precise answer. */
export const TREE_LIMIT = 20_000;

/**
 * Depth-first walk below `root` (symlinks are reported, never followed).
 * `visit` returns "skip" to stay out of a directory, "stop" to end the walk.
 */
export function walkTree(
  root: string,
  visit: (abs: string, entry: Dirent) => "skip" | "stop" | undefined,
  limit = TREE_LIMIT,
): "complete" | "stopped" | "overflow" {
  let seen = 0;
  const stack = [root];
  while (stack.length > 0) {
    const current = stack.pop()!;
    let entries: Dirent[];
    try {
      entries = readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }
    inTime();
    for (const e of entries) {
      if (++seen > limit) return "overflow";
      const abs = join(current, e.name);
      const v = visit(abs, e);
      if (v === "stop") return "stopped";
      if (v !== "skip" && e.isDirectory()) stack.push(abs);
    }
  }
  return "complete";
}

interface IgnoreRule {
  base: string;
  matches: (path: string) => boolean;
  negate: boolean;
  dirOnly: boolean;
}

// One line of .gitignore, or undefined for a blank one or a comment.
function ignoreRule(raw: string, base: string, nocase = false): IgnoreRule | undefined {
  let line = raw.replace(/(?<!\\)\s+$/, "");
  if (line === "" || line.startsWith("#")) return undefined;
  const negate = line.startsWith("!");
  if (negate) line = line.slice(1);
  const dirOnly = line.endsWith("/");
  if (dirOnly) line = line.slice(0, -1);
  const anchored = line.includes("/");
  // `dir/**` is everything below `dir`, not `dir` itself.
  line = line.replace(/^\//, "").replace(/\/\*\*$/, "/**/*");
  return line === "" ? undefined : { base, matches: globMatcher(anchored ? line : `**/${line}`, nocase), negate, dirOnly };
}

// The subset of .gitignore that decides what `rg`/`ag` skip by default:
// comments, negation, directory-only and anchored patterns. Good enough to
// keep `node_modules/` or `dist/` out of the walk; a pattern it gets wrong
// only makes the check stricter or looser by that one entry.
function ignoreRules(dir: string): IgnoreRule[] {
  let text: string;
  try {
    text = readFileSync(join(dir, ".gitignore"), "utf8");
  } catch {
    return [];
  }
  return text.split(/\r?\n/).flatMap((line) => ignoreRule(line, dir) ?? []);
}

/** The last rule that matches: the one that counts. */
function lastMatch(rules: readonly IgnoreRule[], abs: string, isDir: boolean): IgnoreRule | undefined {
  let base: string | undefined;
  let rel = "";
  for (let i = rules.length - 1; i >= 0; i--) {
    if (i % 256 === 0) inTime();
    const r = rules[i]!;
    if (r.base !== base) {
      base = r.base;
      rel = relative(base, abs).replaceAll("\\", "/");
    }
    if ((isDir || !r.dirOnly) && r.matches(rel)) return r;
  }
  return undefined;
}

const ignoredBy = (rules: readonly IgnoreRule[], abs: string, isDir: boolean): boolean => lastMatch(rules, abs, isDir)?.negate === false;

// What the `rg -g` filters make of an entry: taken, left out, or undefined
// for a directory (or a file, when they only leave out) that none names.
function filterOf(spec: Pick<WalkSpec, "globs">): (abs: string, isDir: boolean) => "in" | "out" | undefined {
  const rules = (spec.globs ?? []).flatMap(({ glob, base, nocase }) => {
    return ignoreRule(glob, canonical(base), nocase) ?? [];
  });
  const takes = rules.some((r) => !r.negate);
  return (abs, isDir) => {
    if (rules.length === 0) return undefined;
    const rule = lastMatch(rules, abs, isDir);
    if (rule) return rule.negate ? "out" : "in";
    return takes && !isDir ? "out" : undefined;
  };
}

/** The repository root above `dir` (a `.git` entry), or undefined. */
export function repositoryRoot(dir: string): string | undefined {
  for (let d = resolve(dir); ; d = dirname(d)) {
    if (exists(join(d, ".git"))) return d;
    if (dirname(d) === d) return undefined;
  }
}

// Does a file filter (`grep --include`) take this file: by its name, or by its path when the filter has a directory in it.
const includes = (glob: string, name: string, rel: string): boolean =>
  glob.includes("/")
    ? pathMatchesGlob(rel.replaceAll("\\", "/"), glob.replace(/^\//, "")) || pathMatchesGlob(rel.replaceAll("\\", "/"), `**/${glob}`)
    : pathMatchesGlob(name, glob);

/**
 * Would a recursive reader of `dir` reach `file` (both canonical): below it,
 * through no dot entry when it skips them, and through nothing a .gitignore
 * of the repository leaves out when it honours them (rg and ag, inside a git
 * repository only).
 */
export function walkReaches(dir: string, file: string, spec: Omit<WalkSpec, "aliasTo">): boolean {
  const rel = relative(dir, file);
  if (!rel || rel.startsWith("..") || isAbsolute(rel)) return false;
  const parts = rel.split(sep);
  if (parts.includes(".git")) return false;
  const name = parts[parts.length - 1]!;
  const filter = filterOf(spec);
  const verdicts = parts.map((_, i) => filter(join(dir, ...parts.slice(0, i + 1)), i < parts.length - 1));
  if (verdicts.includes("out")) return false;
  if (!spec.hidden && parts.some((p, i) => p.startsWith(".") && verdicts[i] !== "in")) return false;
  if (parts.slice(0, -1).some((p) => spec.excludeDir.some((g) => pathMatchesGlob(p, g)))) return false;
  if (spec.include.length > 0 && !spec.include.some((g) => includes(g, name, rel))) return false;
  if (spec.exclude.some((g) => pathMatchesGlob(name, g))) return false;
  const top = spec.ignore ? repositoryRoot(dir) : undefined;
  if (top === undefined) return true;
  let rules: IgnoreRule[] = [];
  for (let d = resolve(dir); ; d = dirname(d)) {
    rules.unshift(...ignoreRules(d));
    if (d === top || dirname(d) === d) break;
  }
  let at = dir;
  for (let i = 0; i < parts.length; i++) {
    at = join(at, parts[i]!);
    const isDir = i < parts.length - 1;
    if (verdicts[i] !== "in" && ignoredBy(rules, at, isDir)) return false;
    if (isDir) rules = [...rules, ...ignoreRules(at)];
  }
  return true;
}

/** A sensitive file a recursive reader of `dir` would reach, "overflow" past
 *  TREE_LIMIT entries, or undefined. */
export function sensitiveFileBelow(dir: string, spec: WalkSpec, allowlist: UserAllowlist | undefined, cwd: string): string | "overflow" | undefined {
  const rules = new Map<string, IgnoreRule[]>();
  // rg and ag honour .gitignore inside a git repository only.
  const top = spec.ignore ? repositoryRoot(dir) : undefined;
  spec = { ...spec, ignore: top !== undefined };
  if (top !== undefined) {
    const chain: IgnoreRule[] = [];
    for (let d = resolve(dir); ; d = dirname(d)) {
      chain.unshift(...ignoreRules(d));
      if (d === top || dirname(d) === d) break;
    }
    rules.set(canonical(dir), chain);
  }
  let hit: string | undefined;
  const root = canonical(dir);
  const filter = filterOf(spec);
  const result = walkTree(root, (abs, e) => {
    if (e.name === ".git") return "skip";
    const verdict = filter(abs, e.isDirectory());
    if (verdict === "out") return "skip";
    const named = verdict === "in";
    if (!spec.hidden && !named && e.name.startsWith(".")) return "skip";
    const parentRules = rules.get(dirname(abs));
    if (spec.ignore && !named && parentRules && ignoredBy(parentRules, abs, e.isDirectory())) return "skip";
    if (e.isDirectory()) {
      if (spec.excludeDir.some((g) => pathMatchesGlob(e.name, g))) return "skip";
      if (spec.ignore) rules.set(abs, [...(parentRules ?? []), ...ignoreRules(abs)]);
      return undefined;
    }
    if (spec.include.length > 0 && !spec.include.some((g) => includes(g, e.name, relative(root, abs)))) return undefined;
    if (spec.exclude.some((g) => pathMatchesGlob(e.name, g))) return undefined;
    // The full check (realpath, allowlist, fixtures) only for a name that
    // could be sensitive, or a link that could lead to one.
    if (!e.isSymbolicLink() && !SENSITIVE_GLOBS.some((g) => pathMatchesGlob(abs, g, true))) return undefined;
    if (sensitivePathMatch(abs, allowlist, cwd)) {
      // Moved or linked, not read: it counts only if its new name frees it.
      if (spec.aliasTo && staysSensitive(aliasOf(spec.aliasTo, abs), allowlist, cwd)) return undefined;
      hit = abs;
      return "stop";
    }
    return undefined;
  });
  // A tree too large to check, moved somewhere that frees nothing a `.env`
  // would be: not masked (a plain `mv` of an ordinary tree is not either).
  if (result === "overflow" && spec.aliasTo && staysSensitive(aliasOf(spec.aliasTo, join(canonical(dir), ".env")), allowlist, cwd)) return undefined;
  return result === "overflow" ? "overflow" : hit;
}
