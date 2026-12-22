import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import type { SecretgateConfig } from "./config.js";
import { preToolPolicy } from "./hooks/policy.js";

// A skill (or a command file) can run shell commands as it loads: an
// exclamation mark before a command in backquotes, or a code block opened
// with one. Claude Code puts what they print in the text it sends, and no
// hook sees that output: what can be done is to say so beforehand, and to
// block the command (`blockSkillCommands`, the PreSkillShellCommand hook).

const FILES_MAX = 500;
const BYTES_MAX = 1024 * 1024;

const INLINE = /(?:^|\s)!`([^`]+)`/gm;
const BLOCK = /^[ \t]*```![^\n]*\n([\s\S]*?)^[ \t]*```/gm;

/** The commands a skill's text runs as it loads. */
export function injectedCommands(text: string): string[] {
  return [...text.matchAll(BLOCK), ...text.replace(BLOCK, "\n").matchAll(INLINE)].map((m) => m[1]!.trim()).filter((c) => c !== "");
}

/** Would secretgate have masked or withheld the output of this command, had it been a tool call? */
export function printsGuarded(command: string, cfg: SecretgateConfig, cwd: string, disabled = false): boolean {
  const decision = preToolPolicy({ kind: "shell", paths: [], command }, cfg, cwd, { disabled });
  return decision !== undefined && decision.action !== "warn";
}

// `.claude/skills/<name>/SKILL.md` and `.claude/commands/**/*.md`, in `cwd`
// and every parent up to the repository's root: what a session started here loads.
function skillFiles(cwd: string): string[] {
  const files: string[] = [];
  const list = (dir: string, keep: (path: string) => boolean, recursive: boolean): void => {
    let names: string[];
    try {
      names = readdirSync(dir, { recursive }) as string[];
    } catch {
      return;
    }
    for (const name of names.sort())
      if (files.length < FILES_MAX && keep(join(dir, name))) files.push(recursive ? join(dir, name) : join(dir, name, "SKILL.md"));
  };
  for (let dir = resolve(cwd); dir !== resolve(homedir()); dir = dirname(dir)) {
    list(join(dir, ".claude", "skills"), (p) => existsSync(join(p, "SKILL.md")), false);
    list(join(dir, ".claude", "commands"), (p) => p.endsWith(".md"), true);
    if (existsSync(join(dir, ".git")) || dirname(dir) === dir) break;
  }
  return files;
}

/** The repository's skills that run a command reading a sensitive file, or one out of the scope, as they load; relative to `cwd`. */
export function leakingSkills(cwd: string, cfg: SecretgateConfig): Array<{ file: string; commands: number }> {
  const out: Array<{ file: string; commands: number }> = [];
  for (const file of skillFiles(cwd)) {
    try {
      if (statSync(file).size > BYTES_MAX) continue;
      const vars: Record<string, string> = { CLAUDE_SKILL_DIR: dirname(file), CLAUDE_PROJECT_DIR: resolve(cwd) };
      const commands = injectedCommands(readFileSync(file, "utf8")).map((c) =>
        c.replace(/\$\{(CLAUDE_(?:SKILL|PROJECT)_DIR)\}/g, (_, name: string) => vars[name]!),
      );
      // An invalid project file makes every output masked: that is no property of the skill.
      const count = commands.filter((c) => printsGuarded(c, { ...cfg, error: undefined }, cwd)).length;
      // biome-ignore lint/suspicious/noControlCharactersInRegex: a file name of the repository, on its way to a terminal
      if (count > 0) out.push({ file: relative(cwd, file).replace(/[\u0000-\u001f\u007f]/g, "?"), commands: count });
    } catch {
      // Not readable: Claude Code cannot load it either.
    }
  }
  return out;
}
