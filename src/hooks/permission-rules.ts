import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { homedir, userInfo } from "node:os";
import { basename, dirname, join, resolve } from "node:path";

// Whether a permission rule the user set could refuse, or ask about, the Bash
// wrapper (bash-mask.ts), or the command it wraps: the rule must keep the
// outcome it had on the call as written. Claude
// Code 2.1.345 checks its deny and ask rules against the REWRITTEN command,
// in bypassPermissions mode too ("auto-approves every tool call, except
// explicit deny rules"): a deny rule on a word the wrapper runs makes every
// wrapped call fail. Codex judges its execpolicy rules (`prefix_rule`) on
// the rewritten argv under approval policy `never` as well.
//
// What the hook can see is read: Claude Code's user, project (the call's
// directory, the session's project directory and every one above them),
// managed (file, drop-ins, macOS managed preferences, Windows policies) and
// server-managed (remote-settings.json) settings, and Codex's rules files
// (the user's, and a project's `.codex/rules`, the same directories and up)
// and requirements (requirements.toml, managed_config.toml, managed
// preferences). A rule passed on the command line (`--disallowedTools`,
// `--settings`) is not in any of them: that is why only a call whose output
// must be masked or withheld is wrapped at all. A source that cannot be read
// or parsed counts as one that may hold such a rule.

const SHELLS = new Set(["bash", "sh", "zsh", "dash", "ksh"]);

// Claude Code's managed settings, where they live on each system.
const MANAGED_DIRS: Record<string, string> = {
  darwin: "/Library/Application Support/ClaudeCode",
  linux: "/etc/claude-code",
  win32: "C:\\Program Files\\ClaudeCode",
};

type Read = { text: string } | "absent" | "unreadable";

function read(path: string): Read {
  try {
    return { text: readFileSync(path, "utf8") };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    return code === "ENOENT" || code === "ENOTDIR" ? "absent" : "unreadable";
  }
}

// Each directory, and every one above it, once.
function ancestors(starts: readonly string[]): string[] {
  const out = new Set<string>();
  for (const start of starts)
    for (let d = resolve(start); ; d = dirname(d)) {
      out.add(d);
      if (dirname(d) === d) break;
    }
  return [...out];
}

function claudeSettingsFiles(starts: readonly string[]): string[] {
  const user = process.env.CLAUDE_CONFIG_DIR?.trim() || join(homedir(), ".claude");
  // remote-settings.json: the organisation's server-managed settings, as cached.
  const files = [join(user, "settings.json"), join(user, "settings.local.json"), join(user, "remote-settings.json")];
  for (const d of ancestors(starts)) files.push(join(d, ".claude", "settings.json"), join(d, ".claude", "settings.local.json"));
  const managed = MANAGED_DIRS[process.platform];
  if (managed) {
    files.push(join(managed, "managed-settings.json"));
    try {
      for (const name of readdirSync(join(managed, "managed-settings.d")).sort())
        if (name.endsWith(".json")) files.push(join(managed, "managed-settings.d", name));
    } catch {
      // No drop-in directory.
    }
  }
  return files;
}

// Could this rule (`Bash`, `Bash(rm -rf:*)`, `Bash(rm *)`) match a command whose first word is one of `words`?
function claudeRuleMayMatch(rule: unknown, words: ReadonlySet<string>): boolean {
  if (typeof rule !== "string") return false;
  const m = /^\s*(Bash|Monitor)\s*(?:\(([\s\S]*)\))?\s*$/.exec(rule);
  if (!m) return false;
  const pattern = (m[2] ?? "").trim().replace(/:\*$/, "");
  // The whole tool, or a pattern that starts with a wildcard.
  const first = pattern.split(/\s+/)[0] ?? "";
  if (!first || /[*?[]/.test(first)) return true;
  return words.has(first) || words.has(basename(first));
}

// Could these settings (parsed JSON) deny or ask about one of `words`? Unusable: they could.
function settingsMayRefuse(settings: unknown, words: ReadonlySet<string>): boolean {
  if (settings === null || typeof settings !== "object" || Array.isArray(settings)) return true;
  const permissions = (settings as { permissions?: { deny?: unknown; ask?: unknown } }).permissions;
  if (permissions === undefined) return false;
  if (!permissions || typeof permissions !== "object") return true;
  for (const list of [permissions.deny, permissions.ask]) {
    if (list === undefined) continue;
    if (!Array.isArray(list)) return true;
    if (list.some((rule) => claudeRuleMayMatch(rule, words))) return true;
  }
  return false;
}

// macOS managed preferences (MDM), the device's and the user's, as JSON
// (`plutil`), each one there; unreadable: it could hold anything.
function managedPreferences(domain: string): Array<unknown | "unreadable"> {
  if (process.platform !== "darwin") return [];
  let user = "";
  try {
    user = userInfo().username;
  } catch {
    // No user name: the device's only.
  }
  const out: Array<unknown | "unreadable"> = [];
  for (const dir of ["/Library/Managed Preferences", ...(user ? [join("/Library/Managed Preferences", user)] : [])]) {
    const plist = join(dir, `${domain}.plist`);
    if (!existsSync(plist)) continue;
    try {
      out.push(
        JSON.parse(
          execFileSync("/usr/bin/plutil", ["-convert", "json", "-o", "-", plist], { encoding: "utf8", timeout: 2000, stdio: ["ignore", "pipe", "ignore"] }),
        ),
      );
    } catch {
      out.push("unreadable");
    }
  }
  return out;
}

// Windows policies (the registry): any there may hold a rule, as they cannot be read here.
function windowsPolicies(key: string): boolean {
  if (process.platform !== "win32") return false;
  for (const hive of ["HKLM", "HKCU"]) {
    try {
      execFileSync("reg", ["query", `${hive}\\SOFTWARE\\Policies\\${key}`], { timeout: 2000, stdio: "ignore", windowsHide: true });
      return true;
    } catch (err) {
      // Exit 1: no such key. Anything else (no `reg`, a timeout): unknown.
      if ((err as { status?: number }).status !== 1) return true;
    }
  }
  return false;
}

// The source of a Claude Code rule that could refuse or ask (a file, managed preferences, Windows policies), if any.
function claudeRulesMayRefuse(starts: readonly string[], words: ReadonlySet<string>): string | undefined {
  for (const file of claudeSettingsFiles(starts)) {
    const r = read(file);
    if (r === "absent") continue;
    if (r === "unreadable") return file;
    let settings: unknown;
    try {
      settings = JSON.parse(r.text);
    } catch {
      return file;
    }
    if (settingsMayRefuse(settings, words)) return file;
  }
  for (const prefs of managedPreferences("com.anthropic.claudecode"))
    if (prefs === "unreadable" || settingsMayRefuse(prefs, words)) return "Claude Code's managed preferences (com.anthropic.claudecode)";
  return windowsPolicies("ClaudeCode") ? "Claude Code's Windows policies" : undefined;
}

// The text of each `prefix_rule(…)` call, up to its closing parenthesis (strings skipped).
function prefixRules(text: string): string[] | undefined {
  const out: string[] = [];
  for (let at = text.indexOf("prefix_rule"); at !== -1; at = text.indexOf("prefix_rule", at + 1)) {
    const open = text.indexOf("(", at);
    if (open === -1) return undefined;
    let depth = 0;
    let quote: string | undefined;
    let end = -1;
    for (let i = open; i < text.length; i++) {
      const c = text[i]!;
      if (quote) {
        if (c === "\\") i++;
        else if (c === quote) quote = undefined;
      } else if (c === '"' || c === "'") quote = c;
      else if (c === "(") depth++;
      else if (c === ")" && --depth === 0) {
        end = i;
        break;
      }
    }
    if (end === -1) return undefined;
    out.push(text.slice(open + 1, end));
    at = end;
  }
  return out;
}

const codexHome = (): string => resolve(process.env.CODEX_HOME?.trim() || join(homedir(), ".codex"));

// Codex's rules directories: the user's, and a project's own (`.codex/rules`
// in these directories and every one above them), which Codex loads for a trusted project.
function codexRulesDirs(starts: readonly string[]): string[] {
  return [...new Set([join(codexHome(), "rules"), ...ancestors(starts).map((d) => join(d, ".codex", "rules"))])];
}

// Codex's requirements and managed configuration, which can carry
// `[rules] prefix_rules` an administrator set.
function codexRequirementFiles(): string[] {
  const system = process.platform === "win32" ? join(process.env.ProgramData ?? "C:\\ProgramData", "OpenAI", "Codex") : "/etc/codex";
  return [
    join(system, "requirements.toml"),
    join(system, "managed_config.toml"),
    join(codexHome(), "requirements.toml"),
    join(codexHome(), "managed_config.toml"),
  ];
}

// Could a TOML requirements text refuse or ask about one of `words`? Each
// rule table with a `decision` other than allow is judged on the words of its
// `pattern`; one this cannot take apart could refuse.
function requirementsMayRefuse(text: string, words: ReadonlySet<string>): boolean {
  if (!/\bprefix_rules\b/.test(text) && !/^\s*\[\[?\s*rules\b/m.test(text)) return false;
  for (const m of text.matchAll(/\bdecision\s*=\s*["']?([\w-]*)/g)) {
    if (m[1] === "allow") continue;
    // The rule this decision belongs to: the nearest `pattern` before it, or after it in the same table.
    const before = text.lastIndexOf("pattern", m.index);
    const after = text.indexOf("pattern", m.index);
    const near = [before, after].filter((i) => i !== -1);
    if (near.length === 0) return true;
    for (const at of near) {
      const pattern = /^pattern\s*=\s*\[([^\]]*(?:\][^\]]*)?)\]/.exec(text.slice(at));
      if (!pattern) return true;
      const tokens = [...pattern[1]!.matchAll(/["']([^"']*)["']/g)].map((t) => t[1]!).filter((t) => t !== "token");
      if (tokens.length === 0 || tokens.some((w) => words.has(w) || words.has(basename(w)) || SHELLS.has(basename(w)))) return true;
    }
  }
  return false;
}

// The source of a Codex rule that could refuse (forbidden) or ask (prompt) about a command whose first word is one of `words`, if any.
function codexRulesMayRefuse(starts: readonly string[], words: ReadonlySet<string>): string | undefined {
  for (const dir of codexRulesDirs(starts)) if (rulesDirMayRefuse(dir, words)) return dir;
  for (const file of codexRequirementFiles()) {
    const r = read(file);
    if (r === "absent") continue;
    if (r === "unreadable" || requirementsMayRefuse(r.text, words)) return file;
  }
  // Managed preferences carry requirements as base64 TOML: present, they could refuse.
  if (managedPreferences("com.openai.codex").length > 0) return "Codex's managed preferences (com.openai.codex)";
  return windowsPolicies("OpenAI\\Codex") ? "Codex's Windows policies" : undefined;
}

function rulesDirMayRefuse(dir: string, words: ReadonlySet<string>): boolean {
  let names: string[];
  try {
    names = readdirSync(dir).filter((n) => n.endsWith(".rules"));
  } catch (err) {
    return (err as NodeJS.ErrnoException).code !== "ENOENT" && (err as NodeJS.ErrnoException).code !== "ENOTDIR";
  }
  for (const name of names) {
    const r = read(join(dir, name));
    if (r === "absent") continue;
    if (r === "unreadable") return true;
    const rules = prefixRules(r.text);
    if (!rules) return true;
    for (const rule of rules) {
      const decision = /\bdecision\s*=\s*["'](\w+)["']/.exec(rule)?.[1];
      // The default decision lets the command run.
      if (decision === undefined || decision === "allow") continue;
      const pattern = /\bpattern\s*=\s*\[\s*(\[[^\]]*\]|"[^"]*"|'[^']*')/.exec(rule);
      if (!pattern) return true;
      const firsts = [...pattern[1]!.matchAll(/["']([^"']*)["']/g)].map((m) => m[1]!);
      if (firsts.some((w) => words.has(w) || words.has(basename(w)) || SHELLS.has(basename(w)))) return true;
    }
  }
  return false;
}

/**
 * Whether a rule the user set may refuse, or ask about, a wrapped call
 * (`commands`: what the wrapper runs, its masker's program included, and
 * every program the wrapped command runs): such a call is left as written.
 * `projectDirs`: the session's project directory and where it was started,
 * whose settings hold even after the agent `cd`s out of them (an `--add-dir`).
 */
export function wrapperMayBeRefused(cwd: string, commands: readonly string[], projectDirs: ReadonlyArray<string | undefined> = []): boolean {
  return refusingRuleSource(cwd, commands, projectDirs) !== undefined;
}

/** Where a rule that may refuse, or ask about, a wrapped call is (see wrapperMayBeRefused); undefined: none in sight. */
export function refusingRuleSource(cwd: string, commands: readonly string[], projectDirs: ReadonlyArray<string | undefined> = []): string | undefined {
  const words = new Set(commands.flatMap((c) => [c, basename(c)]));
  const starts = [cwd, ...projectDirs.filter((d): d is string => typeof d === "string" && d.trim().length > 0)];
  return claudeRulesMayRefuse(starts, words) ?? codexRulesMayRefuse(starts, words);
}
