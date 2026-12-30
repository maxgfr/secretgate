import { constants, copyFileSync, existsSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { rewriteFileAtomic } from "../fs-atomic.js";
import { canonical, covers } from "../paths.js";
import { restoredText } from "./restore-point.js";
import { editJsonText, sameJson } from "./source-edit.js";

export class SettingsParseError extends Error {
  constructor(
    public readonly path: string,
    cause: string,
  ) {
    super(`refusing to edit ${path}: it is not valid JSON (${cause}). Fix it manually, then re-run.`);
    this.name = "SettingsParseError";
  }
}

/** Through a symlink, the file would be written outside the tree it belongs
 *  to, or into a file that is not a settings file. */
export class SettingsLinkError extends Error {
  constructor(
    public readonly path: string,
    target: string,
    why: string,
  ) {
    super(
      `refusing to edit ${path}: through a symbolic link it resolves to ${target}, ${why}. Replace the link with a regular file (or point it at a settings file inside that directory), then re-run.`,
    );
    this.name = "SettingsLinkError";
  }
}

// Directories an agent keeps its own settings in: a file inside one is a
// settings file whatever its name.
const SETTINGS_DIRS = new Set([".claude", ".codex", "opencode"]);

/**
 * A settings file may be a symlink, or sit under one: a dotfiles checkout in
 * the user's home, a shared file elsewhere in the project. Writing through it
 * is right when what it resolves to
 *   - stays inside the tree the settings belong to (`roots`: the project for
 *     project settings, the user's home for global ones), and
 *   - can be a settings file of that kind: it has the same name, or sits in a
 *     directory named like an agent's own (`.claude`, `.codex`, `opencode`).
 * Otherwise the link is not followed, and nothing is read or written: a
 * repository can commit `.claude/settings.json` as a link to any file of the
 * user — or to its own `package.json`, into which the hooks would go.
 */
export function assertWithin(path: string, roots: string[]): void {
  const real = canonical(path);
  if (!roots.some((root) => covers(root, real)))
    throw new SettingsLinkError(path, real, `outside ${roots[0] ?? dirname(path)} (secretgate only writes through a link that stays inside that directory)`);
  if (
    basename(real).toLowerCase() !== basename(path).toLowerCase() &&
    !dirname(real)
      .split(/[\\/]/)
      .some((segment) => SETTINGS_DIRS.has(segment))
  )
    throw new SettingsLinkError(path, real, `which is not a settings file (another name than ${basename(path)}, and not in a directory of the agent's own)`);
}

export interface EditReport {
  path: string;
  changed: boolean;
  backupPath?: string;
  /** The file's text before and after (before: undefined when there was no file). */
  before?: string;
  after?: string;
}

/** A copy of the file next to it, under a name of its own; returns its path. */
export function backUp(path: string): string {
  for (let at = Date.now(); ; at++) {
    const backup = `${path}.secretgate-backup-${new Date(at).toISOString().replaceAll(/[:.]/g, "-")}`;
    try {
      copyFileSync(path, backup, constants.COPYFILE_EXCL);
      return backup;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
    }
  }
}

/** The object a settings file's text holds: none (no file, or an empty one) is `{}`. */
export function parseSettings(path: string, text: string | undefined): Record<string, any> {
  if (text === undefined || text.trim() === "") return {};
  let obj: unknown;
  try {
    obj = JSON.parse(text);
  } catch (err) {
    throw new SettingsParseError(path, err instanceof Error ? err.message : "parse error");
  }
  if (obj === null || typeof obj !== "object" || Array.isArray(obj)) throw new SettingsParseError(path, "top level is not an object");
  return obj as Record<string, any>;
}

/** The text with `mutate`'s changes in it, and nothing else changed; as it was when there is none. */
export function mutateSettings(path: string, text: string | undefined, mutate: (obj: Record<string, any>) => void): string | undefined {
  const obj = parseSettings(path, text);
  const target = structuredClone(obj);
  mutate(target);
  if (sameJson(obj, target)) return text;
  return text === undefined || text.trim() === "" ? `${JSON.stringify(target, null, 2)}\n` : editJsonText(text, target);
}

// Idempotent, corruption-safe settings editing shared by all installers:
// parse (abort loudly on corrupt JSON — never overwrite what we can't read),
// mutate a clone, no-op when nothing changed, timestamped backup of the
// original, then an atomic tmp+rename write that keeps the file's permission
// bits and writes through a symlink — one that stays inside `within` (the
// file's own directory when none is given; see assertWithin). `latestBackupOnly`
// keeps just the newest backup — for files secretgate alone writes, rewritten
// on every install. `restore`: the restore point an install recorded, whose
// text goes back in place of the edited one when nobody changed the file since.
export function editJsonFile(
  path: string,
  mutate: (obj: Record<string, any>) => void,
  opts: { latestBackupOnly?: boolean; within?: string[]; dryRun?: boolean; restore?: unknown } = {},
): EditReport {
  assertWithin(path, opts.within ?? [dirname(path)]);
  const before = existsSync(path) ? readFileSync(path, "utf8") : undefined;
  const edited = mutateSettings(path, before, mutate);
  const after = (before === undefined ? undefined : restoredText(path, before, opts.restore)) ?? edited;
  if (after === undefined || after === before) return { path, changed: false, before, after };
  // Every check made, nothing written.
  if (opts.dryRun) return { path, changed: true, before, after };

  let backupPath: string | undefined;
  if (before !== undefined) {
    if (opts.latestBackupOnly) {
      const prefix = `${basename(path)}.secretgate-backup-`;
      for (const f of readdirSync(dirname(path))) if (f.startsWith(prefix)) rmSync(join(dirname(path), f), { force: true });
    }
    backupPath = backUp(path);
  }
  rewriteFileAtomic(path, after);
  return { path, changed: true, backupPath, before, after };
}
