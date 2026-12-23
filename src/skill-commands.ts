import { type Dirent, existsSync, opendirSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import type { SecretgateConfig } from "./config.js";
import { readRegularFile } from "./fs-read.js";
import { covers, isDirectory } from "./paths.js";
import { printsGuarded } from "./skill-shell.js";

// A skill (or a command file) can run shell commands as it loads: an
// exclamation mark before a command in backquotes, or a code block opened
// with one. Claude Code puts what they print in the text it sends, and no
// hook sees that output: what can be done is to say so beforehand, and to
// block the command (`blockSkillCommands`, the PreSkillShellCommand hook).

const FILES_MAX = 500;
const BYTES_MAX = 1024 * 1024;
// Names looked at below one `.claude`, and folders deep.
const ENTRIES_MAX = 10_000;
const DEPTH_MAX = 16;

const INLINE = /(?:^|\s)!`([^`]+)`/gm;
const BLOCK = /^[ \t]*```![^\n]*\n([\s\S]*?)^[ \t]*```/gm;

/** The commands a skill's text runs as it loads. */
export function injectedCommands(text: string): string[] {
  return [...text.matchAll(BLOCK), ...text.replace(BLOCK, "\n").matchAll(INLINE)].map((m) => m[1]!.trim()).filter((c) => c !== "");
}

// `.claude/skills/<name>/SKILL.md` and `.claude/commands/**/*.md`, in `cwd`
// and every parent up to the repository's root: what a session started here
// loads. A repository may hold a link to anything: one is followed inside of
// it only, and what is there is read as a regular file or not at all.
function skillFiles(cwd: string): Array<{ file: string; real: string }> {
  const files: Array<{ file: string; real: string }> = [];
  const dirs: string[] = [];
  let repository: string | undefined;
  for (let dir = resolve(cwd); dir !== resolve(homedir()); dir = dirname(dir)) {
    dirs.push(dir);
    if (existsSync(join(dir, ".git"))) repository = dir;
    if (repository !== undefined || dirname(dir) === dir) break;
  }
  for (const dir of dirs) {
    let left = ENTRIES_MAX;
    // Where a path really leads, when that is inside the repository.
    const inside = (path: string): string | undefined => {
      try {
        const real = realpathSync(path);
        return covers(repository ?? dir, real) ? real : undefined;
      } catch {
        return undefined;
      }
    };
    const add = (file: string): void => {
      const real = files.length < FILES_MAX ? inside(file) : undefined;
      if (real !== undefined) files.push({ file, real });
    };
    const namesIn = (path: string): string[] => {
      const names: string[] = [];
      if (inside(path) === undefined) return names;
      try {
        const listed = opendirSync(path);
        try {
          for (let entry: Dirent | null; left > 0 && (entry = listed.readSync()) !== null; left--) names.push(entry.name);
        } finally {
          listed.closeSync();
        }
      } catch {
        // Not a folder, or not readable: Claude Code finds nothing there either.
      }
      return names.sort();
    };
    const seen = new Set<string>();
    const commands = (path: string, depth: number): void => {
      const real = inside(path);
      if (real === undefined || seen.has(real) || depth > DEPTH_MAX) return;
      seen.add(real);
      for (const name of namesIn(path)) {
        const below = join(path, name);
        if (isDirectory(below)) commands(below, depth + 1);
        else if (name.endsWith(".md")) add(below);
      }
    };
    const skills = join(dir, ".claude", "skills");
    for (const name of namesIn(skills)) add(join(skills, name, "SKILL.md"));
    commands(join(dir, ".claude", "commands"), 0);
  }
  return files;
}

/** The repository's skills that run a command reading a sensitive file, or one out of the scope, as they load; relative to `cwd`. */
export function leakingSkills(cwd: string, cfg: SecretgateConfig): Array<{ file: string; commands: number }> {
  const out: Array<{ file: string; commands: number }> = [];
  for (const { file, real } of skillFiles(cwd)) {
    try {
      const text = readRegularFile(real, BYTES_MAX)?.toString("utf8");
      if (text === undefined) continue;
      const vars: Record<string, string> = { CLAUDE_SKILL_DIR: dirname(file), CLAUDE_PROJECT_DIR: resolve(cwd) };
      const shell = /^---\n(?:.*\n)*?shell:\s*["']?powershell/i.test(text) ? "powershell" : "bash";
      const commands = injectedCommands(text).map((c) => c.replace(/\$\{(CLAUDE_(?:SKILL|PROJECT)_DIR)\}/g, (_, name: string) => vars[name]!));
      // An invalid project file makes every output masked: that is no property of the skill.
      const count = commands.filter((c) => printsGuarded(c, { ...cfg, error: undefined }, cwd, false, shell)).length;
      // biome-ignore lint/suspicious/noControlCharactersInRegex: a file name of the repository, on its way to a terminal
      if (count > 0) out.push({ file: relative(cwd, file).replace(/[\u0000-\u001f\u007f]/g, "?"), commands: count });
    } catch {
      // Not readable: Claude Code cannot load it either.
    }
  }
  return out;
}
