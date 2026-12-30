import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";

// What lets an uninstall give a file back byte for byte: which backup holds
// the text secretgate found, and the hash of the text it wrote instead. While
// the file still is that text, nobody else changed it, and the backup goes
// back. Otherwise the uninstall takes its own entries out of it, and nothing
// is lost but what no longer shows (an empty `"Stop": []` it had filled).
// Hashes only: a settings file can hold API keys, and its backup keeps its bits.
export interface RestorePoint {
  backup: string;
  original: string;
  written: string;
}

export const sha256 = (text: string): string => createHash("sha256").update(text).digest("hex");

const isPoint = (v: unknown): v is RestorePoint => {
  const p = v as RestorePoint | null | undefined;
  return typeof p?.backup === "string" && typeof p.original === "string" && typeof p.written === "string";
};

/**
 * The point to record after an edit of `before` into `after`. `clean`: nothing
 * of secretgate's was in `before`; an install over an earlier one keeps that
 * one's point as long as nobody edited the file in between.
 */
export function nextRestorePoint(edit: {
  previous: unknown;
  before: string | undefined;
  after: string;
  backupPath: string | undefined;
  clean: boolean;
}): RestorePoint | undefined {
  const { previous, before, after, backupPath, clean } = edit;
  if (before === undefined) return undefined;
  if (isPoint(previous) && previous.written === sha256(before)) return { ...previous, written: sha256(after) };
  if (before === after) return isPoint(previous) ? previous : undefined;
  return clean && backupPath ? { backup: basename(backupPath), original: sha256(before), written: sha256(after) } : undefined;
}

/** The text to give back to the file at `path`, which now holds `current`. */
export function restoredText(path: string, current: string, point: unknown): string | undefined {
  if (!isPoint(point) || point.written !== sha256(current)) return undefined;
  if (point.backup !== basename(point.backup) || !point.backup.startsWith(`${basename(path)}.secretgate-backup-`)) return undefined;
  try {
    const text = readFileSync(join(dirname(path), point.backup), "utf8");
    return sha256(text) === point.original ? text : undefined;
  } catch {
    return undefined; // the user removed the backup
  }
}
