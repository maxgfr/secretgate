import { accessSync, closeSync, constants, fstatSync, openSync, readSync, statSync } from "node:fs";
import { basename, dirname, resolve } from "node:path";
import { PLACEHOLDER_PREFIX } from "../vault/placeholder.js";
import { linesOf, parsePatch, takesChunks } from "./codex-patch.js";

// A patch in Codex's format (`*** Begin Patch` … `*** End Patch`), which
// OpenCode takes too. Every line of a file in it carries its own marker (`+`,
// `-` or a space), and what a call that fails answers with quotes the patch:
// the line that is no hunk header, the lines the file does not hold. No hook
// sees that answer, so a value restored into a patch that cannot apply would
// reach the model.

/** Tools whose input is a patch. */
export const isPatchTool = (name: string): boolean => /^(?:apply_)?patch$/i.test(name);

/** `value`, about to replace a placeholder at `at` in the patch `text`: each of its lines after the first gets that line's marker. */
export function patchLines(text: string, at: number, value: string): string {
  const marker = text[text.lastIndexOf("\n", at - 1) + 1];
  return marker === "+" || marker === "-" || marker === " " ? value.replaceAll("\n", `\n${marker}`) : value;
}

// A larger file is not looked through: reading it would cost the hook more time and memory than the check is worth.
const FILE_MAX = 8 * 1024 * 1024;

const holds = (text: string | undefined): boolean => text?.includes(PLACEHOLDER_PREFIX) === true;

/**
 * Will Codex refuse this patch, and answer with a value that is in it?
 * `original` holds the placeholders, `restored` the values. It quotes the line
 * that is no part of a patch, the lines a file does not hold, and the name of
 * a file it cannot read or write. Codex checks every file before it writes
 * any, so one refusal is a refusal of the whole patch.
 *
 * What cannot be known here (a device, a pipe, a file too large to look
 * through) counts as a refusal when a placeholder is where Codex would quote
 * it: the patch then goes with its placeholders, and fails without a value.
 */
export function patchRefused(original: string, restored: string, cwd: string): boolean {
  const patch = parsePatch(restored);
  // The same patch, to know where the placeholders are.
  const masked = parsePatch(original);
  if (!patch || !masked || patch.files.length === 0 || patch.files.length !== masked.files.length) return true;
  if (holds(masked.environment)) return true;
  const seen = new Set<string>();
  for (const [i, file] of patch.files.entries()) {
    const from = masked.files[i]!;
    const named = holds(from.path);
    const path = resolve(cwd, file.path);
    if (holds(from.moveTo) && !writable(resolve(cwd, file.moveTo!))) return true;
    if (file.kind === "Add") {
      if (named && (seen.has(path) || !writable(path))) return true;
    } else {
      const quoted = from.chunks.some((c) => holds(c.context) || c.old.some(holds));
      // The same file twice: this version of Codex refuses, naming it; another takes the second on what the first one left.
      const content = seen.has(path) ? undefined : contentOf(path);
      if (named && (typeof content !== "string" || !writable(path))) return true;
      if (content === undefined && quoted) return true;
      if (typeof content === "string" && file.kind === "Update") {
        const fits = takesChunks(linesOf(content), file.chunks);
        if (fits === false || (fits === undefined && quoted)) return true;
        // Earlier versions take a lone carriage return for a part of its line.
        if (quoted && /\r(?!\n)/.test(content) && takesChunks(content.replace(/\r?\n$/, "").split(/\r?\n/), file.chunks) !== true) return true;
      }
    }
    seen.add(path);
  }
  return false;
}

// Can a file be written there? When it cannot, Codex says so with the name.
function writable(path: string): boolean {
  if (path.includes("\0") || Buffer.byteLength(basename(path)) > 255) return false;
  try {
    if (!statSync(path).isFile()) return false;
    accessSync(path, constants.W_OK);
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") return false;
  }
  // Codex makes the folders that are missing: the first one that is there decides.
  for (let dir = dirname(path); ; dir = dirname(dir)) {
    try {
      if (!statSync(dir).isDirectory()) return false;
      accessSync(dir, constants.W_OK | constants.X_OK);
      return true;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT" || Buffer.byteLength(basename(dir)) > 255 || dirname(dir) === dir) return false;
    }
  }
}

// A file's text; null when Codex cannot read it either (it then names the
// file and nothing else); undefined when nothing can be said of it. A device
// or a pipe is never opened: reading one could wait forever, or never end.
function contentOf(path: string): string | null | undefined {
  let fd: number | undefined;
  try {
    const found = statSync(path);
    if (found.isDirectory()) return null;
    if (!found.isFile() || found.size > FILE_MAX) return undefined;
    // It may have been replaced since: not waiting for a pipe's other end, and looked at again.
    fd = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
    const opened = fstatSync(fd);
    if (!opened.isFile() || opened.size > FILE_MAX) return undefined;
    const chunks: Buffer[] = [];
    let total = 0;
    for (;;) {
      const chunk = Buffer.allocUnsafe(Math.max(64 * 1024, opened.size - total + 1));
      const read = readSync(fd, chunk, 0, chunk.length, null);
      if (read === 0) break;
      total += read;
      if (total > FILE_MAX) return undefined;
      chunks.push(chunk.subarray(0, read));
    }
    // Codex reads valid UTF-8 only, and keeps the byte order mark.
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(Buffer.concat(chunks));
  } catch {
    return null;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}
