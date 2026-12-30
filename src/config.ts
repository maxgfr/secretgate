import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { type ParseError, parse as parseJsonc, printParseErrorCode } from "jsonc-parser";
import type { UserAllowlist } from "./engine/allowlist.js";
import { writeFileAtomic } from "./fs-atomic.js";
import { readRegularFile } from "./fs-read.js";
import { canonical } from "./paths.js";
import { defaultVaultHome } from "./vault/vault.js";
import { readVerifierConfig, type VerifierConfig } from "./verifier/config.js";

// Global config lives next to the vault (~/.secretgate/, overridable via
// SECRETGATE_HOME): config.json for behavior toggles, allowlist.json for the
// user allowlist. A project `.secretgate.json` is looked up from the working
// directory upwards (stopping at the repository root or the home directory),
// so running from a subdirectory sees the same project policy.
//
// A project file can only ever make things stricter or quieter for itself:
// its allowlist is merged additively (suppress more, never less) and its
// `scope` narrows what the agent may touch. It can never turn the firewall off.

export type BashScopeMode = "paths" | "strict";

export interface ScopeConfig {
  /** Directory holding the `.secretgate.json` that declared this scope (canonical). */
  root: string;
  /** Globs relative to `root` (or absolute / `~/`). Absent → everything allowed. */
  allow?: string[];
  /** Globs that are out of scope even when `allow` matches. */
  deny?: string[];
  bash: BashScopeMode;
  /** OS temp dirs count as scratch space outside the fence (default true). */
  temp: boolean;
  /** The config file itself, for messages. */
  file: string;
}

export interface SecretgateConfig {
  /** restore placeholders inside Bash commands (exfiltration risk) — default false */
  restoreBash: boolean;
  /** pipe a Bash call's stdout/stderr through `secretgate mask-stream` in its own shell — default true */
  maskBashOutput: boolean;
  /** Codex, approval policy `never`: every shell call through `secretgate mask-stream`, so what a call still running shows is masked — default false */
  maskCodexOutput: boolean;
  /** Claude Code: block a command a skill runs as it loads when it reads a sensitive file or one out of the scope — default false */
  blockSkillCommands: boolean;
  /** run the gitleaks binary as a second engine in `scan` when installed */
  hybrid: "auto" | "off";
  /** What the hooks honor: the user's allowlist + TRUSTED project allowlists. */
  allowlist: UserAllowlist;
  /** What `scan` honors: the user's allowlist + every project allowlist (a repo
   *  describing its own test fixtures to its own pre-commit scan). */
  scanAllowlist: UserAllowlist;
  /** Project files whose allowlist is ignored by the hooks until `secretgate trust`. */
  untrusted: string[];
  /** Every scope declared from cwd up to the project root — all of them apply. */
  scopes: ScopeConfig[];
  /** A project `.secretgate.json` that could not be used — tool output is masked as sensitive until it is fixed. */
  error?: { file: string; message: string };
  /** The user's own config.json when it cannot be read or is not valid JSON: every option in it is off, or at its default. */
  userError?: { file: string; message: string };
  /** The experimental verifier (global config only: off by default, see docs/verifier.md). */
  verifier: VerifierConfig;
}

// JSON with comments and trailing commas (JSONC), as editors write it — the
// README examples are commented. Parsed by VS Code's own jsonc-parser. The
// hash is taken over the very bytes that were parsed: reading the file a
// second time to hash it would let it change in between.
// `missing`: nothing has that name. A file that is there and cannot be read (its
// permissions, a link that leads nowhere) is not missing: what it asks for is unknown.
const CONFIG_MAX = 16 * 1024 * 1024;
export function readJsonFile(path: string): { ok: true; value: unknown; hash: string } | { ok: false; missing: boolean; message: string } {
  let bytes: Buffer | undefined;
  try {
    bytes = readRegularFile(path, CONFIG_MAX);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if ((code === "ENOENT" || code === "ENOTDIR") && !isThere(path)) return { ok: false, missing: true, message: "missing" };
    return { ok: false, missing: false, message: `unreadable (${code ?? "unknown error"})` };
  }
  if (bytes === undefined) return { ok: false, missing: false, message: "unreadable (not a regular file, or too large)" };
  const raw = bytes.toString("utf8");
  const errors: ParseError[] = [];
  const value = parseJsonc(raw, errors, { allowTrailingComma: true, disallowComments: false });
  if (errors.length > 0) {
    const e = errors[0]!;
    const line = raw.slice(0, e.offset).split("\n").length;
    return { ok: false, missing: false, message: `not valid JSON: ${printParseErrorCode(e.error)} at line ${line}` };
  }
  return { ok: true, value, hash: sha256Bytes(bytes) };
}

function isThere(path: string): boolean {
  try {
    lstatSync(path);
    return true;
  } catch {
    return false;
  }
}

const sha256Bytes = (bytes: Buffer): string => createHash("sha256").update(bytes).digest("hex");

// A `.secretgate.json` on the way up that another account owns (one dropped
// in /tmp, a shared parent directory) is not this user's policy: it could
// otherwise block every tool call with a broken file, or impose a scope.
// Windows reports no meaningful uid, so the check is POSIX-only.
function ownedByCurrentUser(file: string): boolean {
  if (typeof process.getuid !== "function") return true;
  try {
    return statSync(file).uid === process.getuid();
  } catch {
    return false;
  }
}

const isStringArray = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === "string" && x.trim().length > 0);

// Global files are the user's own: keep the valid parts and drop the rest, so
// a typo there never switches protection off (a dropped allowlist entry only
// means MORE gets redacted).
function strings(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string" && x.length > 0) : [];
}

function validateAllowlist(v: unknown, where: string): UserAllowlist {
  if (v === undefined) return {};
  if (v === null || typeof v !== "object" || Array.isArray(v)) throw new Error(`${where} must be an object`);
  const a = v as Record<string, unknown>;
  for (const key of ["sha256", "rules", "paths"] as const) {
    if (a[key] !== undefined && !isStringArray(a[key])) throw new Error(`${where}.${key} must be an array of non-empty strings`);
  }
  return { sha256: a.sha256 as string[] | undefined, rules: a.rules as string[] | undefined, paths: a.paths as string[] | undefined };
}

function validateScope(v: unknown, root: string, file: string): ScopeConfig | undefined {
  if (v === undefined) return undefined;
  if (v === null || typeof v !== "object" || Array.isArray(v)) throw new Error("scope must be an object");
  const s = v as Record<string, unknown>;
  for (const key of Object.keys(s))
    if (!["allow", "deny", "bash", "temp"].includes(key)) throw new Error(`scope.${key} is not a known key (allow, deny, bash, temp)`);
  if (s.temp !== undefined && typeof s.temp !== "boolean") throw new Error("scope.temp must be true or false");
  if (s.allow !== undefined && !isStringArray(s.allow)) throw new Error("scope.allow must be an array of non-empty glob strings");
  if (s.deny !== undefined && !isStringArray(s.deny)) throw new Error("scope.deny must be an array of non-empty glob strings");
  if (s.bash !== undefined && s.bash !== "paths" && s.bash !== "strict") throw new Error('scope.bash must be "paths" or "strict"');
  if (s.allow === undefined && s.deny === undefined) throw new Error("scope needs an allow or a deny list");
  return {
    root,
    allow: s.allow as string[] | undefined,
    deny: s.deny as string[] | undefined,
    bash: (s.bash as BashScopeMode | undefined) ?? "paths",
    temp: s.temp !== false,
    file,
  };
}

/** Project config files from `cwd` upwards, nearest first. Stops after the
 *  repository root (a `.git` entry) and never reads the home directory's own. */
export function projectConfigFiles(cwd: string): string[] {
  const files: string[] = [];
  const home = resolve(homedir());
  let dir = resolve(cwd);
  for (;;) {
    if (dir === home) break;
    const file = join(dir, ".secretgate.json");
    if (existsSync(file) && ownedByCurrentUser(file)) files.push(file);
    if (existsSync(join(dir, ".git"))) break;
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return files;
}

/**
 * The user's own allowlist (allowlist.json in secretgate's home), without any
 * project's: what applies to files that belong to no project, such as the
 * agents' local prompt history.
 */
export function loadUserAllowlist(home = defaultVaultHome()): Required<UserAllowlist> {
  const allowRead = readJsonFile(join(home, "allowlist.json"));
  const allow = (allowRead.ok && allowRead.value && typeof allowRead.value === "object" ? allowRead.value : {}) as Record<string, unknown>;
  return { sha256: strings(allow.sha256), rules: strings(allow.rules), paths: strings(allow.paths) };
}

export function loadConfig(cwd?: string): SecretgateConfig {
  const home = defaultVaultHome();
  const configFile = join(home, "config.json");
  const baseRead = readJsonFile(configFile);
  const userError = baseRead.ok || baseRead.missing ? undefined : { file: configFile, message: baseRead.message };
  const base = (baseRead.ok && baseRead.value && typeof baseRead.value === "object" ? baseRead.value : {}) as Record<string, unknown>;

  const merged = loadUserAllowlist(home);
  const forScan: Required<UserAllowlist> = { sha256: [...merged.sha256], rules: [...merged.rules], paths: [...merged.paths] };
  const scopes: ScopeConfig[] = [];
  const untrusted: string[] = [];
  let error: SecretgateConfig["error"];
  const trust = cwd ? readTrust() : {};

  // The agent may `cd` into a nested repository (a submodule, a worktree): the
  // project it was STARTED in still applies. Claude Code exports that
  // directory to its hooks as CLAUDE_PROJECT_DIR.
  const starts = [cwd, process.env.CLAUDE_PROJECT_DIR].filter((d): d is string => typeof d === "string" && d.length > 0);
  const files = [...new Set(starts.flatMap((d) => projectConfigFiles(d)))];
  for (const file of cwd ? files : []) {
    const read = readJsonFile(file);
    try {
      if (!read.ok) throw new Error(read.message);
      if (read.value === null || typeof read.value !== "object" || Array.isArray(read.value)) throw new Error("must be a JSON object");
      const project = read.value as Record<string, unknown>;
      const list = validateAllowlist(project.allowlist, "allowlist");
      const scope = validateScope(project.scope, canonical(dirname(file)), file);
      const entries = (list.sha256?.length ?? 0) + (list.rules?.length ?? 0) + (list.paths?.length ?? 0);
      // A cloned repository must not be able to switch detection off for
      // itself: its allowlist reaches the hooks only once the user trusted
      // this exact content. Scopes need no trust — they only restrict.
      const targets = trust[canonical(file)] === read.hash ? [merged, forScan] : [forScan];
      if (entries > 0 && targets.length === 1) untrusted.push(file);
      for (const t of targets) {
        t.sha256.push(...(list.sha256 ?? []));
        t.rules.push(...(list.rules ?? []));
        t.paths.push(...(list.paths ?? []));
      }
      if (scope) scopes.push(scope);
    } catch (err) {
      error ??= { file, message: err instanceof Error ? err.message : String(err) };
    }
  }

  return {
    restoreBash: base.restoreBash === true,
    maskBashOutput: base.maskBashOutput !== false,
    maskCodexOutput: base.maskCodexOutput === true,
    blockSkillCommands: base.blockSkillCommands === true,
    hybrid: base.hybrid === "off" ? "off" : "auto",
    // Only the user's own config.json: a repository cannot switch it on or off.
    verifier: readVerifierConfig(base.verifier),
    allowlist: merged,
    scanAllowlist: forScan,
    untrusted,
    scopes,
    ...(error ? { error } : {}),
    ...(userError ? { userError } : {}),
  };
}

// ---------------------------------------------------------------- trust

function trustPath(): string {
  return join(defaultVaultHome(), "trusted.json");
}

function fileHash(file: string): string | undefined {
  try {
    return sha256Bytes(readFileSync(file));
  } catch {
    return undefined;
  }
}

function readTrust(): Record<string, string> {
  const read = readJsonFile(trustPath());
  if (!read.ok || !read.value || typeof read.value !== "object") return {};
  const files = (read.value as { files?: unknown }).files;
  return files && typeof files === "object" && !Array.isArray(files) ? (files as Record<string, string>) : {};
}

/** Trust (or, with `revoke`, forget) the current content of project files. */
export function setTrust(files: string[], revoke = false): void {
  const trust = readTrust();
  for (const file of files) {
    const key = canonical(file);
    const hash = fileHash(file);
    if (revoke || !hash) delete trust[key];
    else trust[key] = hash;
  }
  mkdirSync(defaultVaultHome(), { recursive: true, mode: 0o700 });
  writeFileAtomic(trustPath(), JSON.stringify({ version: 1, files: trust }, null, 2), 0o600);
}

export function allowlistPath(): string {
  return join(defaultVaultHome(), "allowlist.json");
}
