import { readFileSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { PLACEHOLDER_PREFIX } from "../vault/placeholder.js";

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

// A line as the host compares it at its loosest (codex-rs/apply-patch,
// seek_sequence.rs): without the spaces around it, whatever kind of space,
// dash or quote it holds. Not stricter, or a patch the host applies would keep
// its placeholders; not looser either: `KEY=value` for `KEY = value` is a line
// the host does not find, and quotes.
const loose = (line: string): string =>
  line
    .replace(/[\p{Zs}\u0085]/gu, " ")
    .replace(/[\p{Pd}\u2212]/gu, "-")
    .replace(/[\u2018-\u201b]/g, "'")
    .replace(/[\u201c-\u201f]/g, '"')
    .trim();

// Where `wanted` ends in `file`, first found at or after line `from`; undefined when it is not there.
function endOf(file: readonly string[], wanted: readonly string[], from: number): number | undefined {
  for (let i = Math.max(0, from); i + wanted.length <= file.length; i++) if (wanted.every((w, k) => file[i + k] === w)) return i + wanted.length;
  return undefined;
}

/**
 * Will the host refuse this patch and quote it? `original` holds the
 * placeholders, `restored` the values. True when a placeholder sits on a line
 * no patch takes where it stands, or when a hunk's lines are not in its file
 * where the host looks for them: each hunk after the one before it, a hunk
 * that ends on `*** End of File` at the end only (codex-rs/apply-patch,
 * file_update.rs). Every match here is at or before the host's own.
 */
export function patchRefused(original: string, restored: string, cwd: string): boolean {
  return misplaced(body(original)) || !applies(body(restored), cwd);
}

const HEADER = /^\*\*\* (Add|Delete|Update) File: (.+?)\s*$/;
const MOVE = /^\*\*\* Move to: /;
// A file's header, spaces before it or not; in an update, such a line is one of the file's.
const headerOf = (line: string, updating: boolean): RegExpExecArray | null => HEADER.exec(updating ? line : line.trim());
const END_OF_FILE = /^\*\*\* End of File\s*$/;

// Is a placeholder on a line the host would quote as no part of a patch? What
// a line may start with depends on what came before it.
function misplaced(lines: readonly string[]): boolean {
  let takes = "";
  let named = false; // just after an `Update File` header
  for (const line of lines) {
    const kind = headerOf(line, takes !== "" && takes !== "+")?.[1];
    // A value in a file's name goes where the name does.
    if (kind || (named && MOVE.test(line))) {
      if (kind) takes = kind === "Add" ? "+" : kind === "Update" ? "+- @" : "";
      named = kind === "Update";
      continue;
    }
    named = false;
    if (line.includes(PLACEHOLDER_PREFIX) && !(takes.includes(line[0]!) && (line[0] !== "@" || line.startsWith("@@ ")))) return true;
    if (takes === "+" || takes === "") continue;
    else if (END_OF_FILE.test(line)) takes = "@";
    else if (line.startsWith("@@")) takes = "+- ";
    else if (takes === "+- ") takes = "+- @";
  }
  return false;
}

function applies(lines: readonly string[], cwd: string): boolean {
  let file: string[] | undefined;
  let updating = false;
  let at = 0;
  let hunk: string[] = [];
  const close = (atEnd = false): boolean => {
    // The host retries without the blank line a hunk ends on.
    const from = file && atEnd ? Math.max(at, file.length - hunk.length) : at;
    while (hunk.at(-1) === "") hunk.pop();
    const end = file && hunk.length > 0 ? endOf(file, hunk, from) : at;
    hunk = [];
    if (end === undefined) return false;
    at = end;
    return true;
  };
  for (const line of lines) {
    const header = headerOf(line, updating);
    if (header) {
      if (!close()) return false;
      updating = header[1] === "Update";
      file = updating ? linesOf(isAbsolute(header[2]!) ? header[2]! : join(cwd, header[2]!)) : undefined;
      at = 0;
    } else if (END_OF_FILE.test(line)) {
      if (!close(true)) return false;
    } else if (line.startsWith("@@")) {
      if (!close()) return false;
      if (file && line.startsWith("@@ ") && line.trim() !== "@@") {
        const end = endOf(file, [loose(line.slice(3))], at);
        if (end === undefined) return false;
        at = end;
      }
    } else if (line === "" || line[0] === " " || line[0] === "-") hunk.push(loose(line.slice(1)));
  }
  return close();
}

function body(patch: string): string[] {
  const lines = patch.split(/\r?\n/);
  const begin = lines.findIndex((l) => l.trim() === "*** Begin Patch");
  const end = lines.findIndex((l) => l.trim() === "*** End Patch");
  return lines.slice(begin + 1, end === -1 ? undefined : end);
}

// Undefined: not readable here, so nothing is known of it.
function linesOf(path: string): string[] | undefined {
  try {
    const text = readFileSync(path, "utf8");
    // A lone carriage return ends a line for some versions of the host only.
    if (/\r(?!\n)/.test(text)) return undefined;
    // What follows the last line's end is no line.
    return text
      .replace(/\r?\n$/, "")
      .split("\n")
      .map(loose);
  } catch {
    return undefined;
  }
}
