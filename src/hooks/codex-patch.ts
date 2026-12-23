/*!
 * The parser and the line search of Codex's `apply_patch`, translated from Rust
 * to TypeScript and reduced to one question: does this patch apply?
 *
 * Derived from OpenAI Codex, rust-v0.179.0, codex-rs/apply-patch
 * (parser.rs, streaming_parser.rs, file_update.rs, seek_sequence.rs, text_file.rs).
 * Copyright 2025 OpenAI. Licensed under the Apache License, Version 2.0:
 * https://www.apache.org/licenses/LICENSE-2.0, copied in THIRD-PARTY-LICENSES.txt.
 * Modified by secretgate: nothing is written, no error text is built, and the
 * search stops after a bounded amount of work.
 */

export interface PatchChunk {
  /** The line a `@@ ` header names. */
  context?: string;
  /** The lines the file must hold: the removed ones and the kept ones. */
  old: string[];
  /** How many lines it puts there instead. */
  added: number;
  atEnd: boolean;
}

export interface PatchFile {
  kind: "Add" | "Delete" | "Update";
  path: string;
  moveTo?: string;
  /** Its header's line in the text, from 0. */
  line: number;
  chunks: PatchChunk[];
}

export interface ParsedPatch {
  files: PatchFile[];
  environment?: string;
}

// What Rust's `trim` takes off, Unicode's White_Space. JavaScript's own takes
// U+FEFF too, a file's byte order mark, and leaves U+0085.
const white = (c: number): boolean =>
  (c >= 9 && c <= 13) ||
  c === 0x20 ||
  c === 0x85 ||
  c === 0xa0 ||
  c === 0x1680 ||
  (c >= 0x2000 && c <= 0x200a) ||
  c === 0x2028 ||
  c === 0x2029 ||
  c === 0x202f ||
  c === 0x205f ||
  c === 0x3000;

export function trimEnd(s: string): string {
  let end = s.length;
  while (end > 0 && white(s.charCodeAt(end - 1))) end--;
  return s.slice(0, end);
}

export function trim(s: string): string {
  let start = 0;
  while (start < s.length && white(s.charCodeAt(start))) start++;
  return trimEnd(s.slice(start));
}

const BEGIN = "*** Begin Patch";
const END = "*** End Patch";
const ENVIRONMENT = "*** Environment ID:";
const MOVE = "*** Move to: ";
const END_OF_FILE = "*** End of File";

const withoutReturn = (line: string): string => (line.endsWith("\r") ? line.slice(0, -1) : line);
const bounded = (lines: readonly string[]): boolean => lines.length > 0 && trim(lines[0]!) === BEGIN && trim(lines.at(-1)!) === END;

/** The files a patch names and what each hunk looks for; undefined when Codex refuses the text itself, quoting the line it stopped at. */
export function parsePatch(patch: string): ParsedPatch | undefined {
  let lines = trim(patch).split("\n").map(withoutReturn);
  // The first of `lines`, in the text as it was given.
  let first = patch.slice(0, patch.indexOf(trim(patch))).split("\n").length - 1;
  if (!bounded(lines)) {
    // A here-document passed as it is written.
    if (!/^<<(?:EOF|'EOF'|"EOF")$/.test(lines[0]!) || !lines.at(-1)!.endsWith("EOF") || lines.length < 4) return undefined;
    lines = lines.slice(1, -1);
    first++;
    if (!bounded(lines)) return undefined;
  }

  const files: PatchFile[] = [];
  let environment: string | undefined;
  let mode = "start" as "start" | PatchFile["kind"] | "ended";
  // An update without a hunk, or whose last hunk holds no line.
  const unfinished = (): boolean => {
    const file = files.at(-1);
    return file?.kind === "Update" && (file.chunks.length === 0 || emptyChunk(file.chunks.at(-1)));
  };
  // A line that ends the file before it: true once taken, undefined when it cannot stand there.
  const header = (line: string, at: number): boolean | undefined => {
    if (mode === "start" && line.startsWith(ENVIRONMENT)) {
      const id = trim(line.slice(ENVIRONMENT.length));
      if (environment !== undefined || id === "") return undefined;
      environment = id;
      return true;
    }
    const kind = line === END ? "End" : /^\*\*\* (Add|Delete|Update) File: /.exec(line)?.[1];
    if (kind === undefined) return false;
    if (unfinished()) return undefined;
    if (kind === "End") mode = "ended";
    else {
      mode = kind as PatchFile["kind"];
      files.push({ kind: mode, path: line.slice(`*** ${kind} File: `.length), line: first + at, chunks: [] });
    }
    return true;
  };

  for (const [i, l] of lines.slice(1, -1).entries()) {
    // Codex takes a carriage return off each line twice.
    const line = withoutReturn(l);
    if (mode === "ended") {
      if (trim(line) !== "") return undefined;
      continue;
    }
    if (mode !== "Update") {
      const taken = header(trim(line), i + 1);
      if (taken === undefined || (!taken && !(mode === "Add" && line.startsWith("+")))) return undefined;
      continue;
    }
    // Inside an update, a line may start with spaces of its own: only its end is trimmed.
    const text = trimEnd(line);
    const taken = header(text, i + 1);
    if (taken === undefined) return undefined;
    if (taken) continue;
    if (!updateLine(files.at(-1)!, line, text)) return undefined;
  }
  // The last line is the patch's end, whatever came before it.
  return unfinished() ? undefined : { files, environment };
}

const emptyChunk = (chunk: PatchChunk | undefined): boolean => chunk !== undefined && chunk.old.length === 0 && chunk.added === 0;

// One line of an update's hunks; `text` is `line` without the spaces it ends on. False: Codex stops there.
function updateLine(file: PatchFile, line: string, text: string): boolean {
  const { chunks } = file;
  const last = chunks.at(-1);
  const opens = text === "@@" || text.startsWith("@@ ");
  if (last?.atEnd) {
    if (text === "") return true;
    if (!opens) return false;
  }
  if (!last && file.moveTo === undefined && text.startsWith(MOVE)) {
    file.moveTo = text.slice(MOVE.length);
    return true;
  }
  if (opens) {
    if (emptyChunk(last)) return false;
    chunks.push({ context: text === "@@" ? undefined : text.slice(3), old: [], added: 0, atEnd: false });
    return true;
  }
  if (text === END_OF_FILE) {
    if (emptyChunk(last)) return false;
    if (last) last.atEnd = true;
    return true;
  }
  const marker = line[0];
  if (marker !== undefined && marker !== " " && marker !== "+" && marker !== "-") return false;
  if (!last) chunks.push({ old: [], added: 0, atEnd: false });
  const chunk = chunks.at(-1)!;
  if (marker !== "+") chunk.old.push(line.slice(1));
  if (marker !== "-") chunk.added++;
  return true;
}

/** A file's lines, whichever of `\n`, `\r\n` and a lone `\r` ends each. Its byte order mark stays on the first. */
export function linesOf(contents: string): string[] {
  const lines = contents.split(/\r\n|\r|\n/);
  if (lines.at(-1) === "") lines.pop();
  return lines;
}

const normalise = (s: string): string =>
  trim(s)
    .replace(/[\u2010-\u2015\u2212]/g, "-")
    .replace(/[\u2018-\u201b]/g, "'")
    .replace(/[\u201c-\u201f]/g, '"')
    .replace(/[\u00a0\u2002-\u200a\u202f\u205f\u3000]/g, " ");

// Each comparison is tried on the whole file before the next, looser one.
const PASSES: ReadonlyArray<(line: string) => string> = [(line) => line, trimEnd, trim, normalise];

// Work the search may do, in line comparisons: far more than any real patch
// takes, and under a second.
const WORK_MAX = 20_000_000;

class OutOfWork extends Error {}

/** Does the file made of these lines take every hunk, in order? Undefined: too much work to tell. */
export function takesChunks(file: readonly string[], chunks: readonly PatchChunk[]): boolean | undefined {
  const views: Array<readonly string[] | undefined> = [file];
  let work = WORK_MAX;
  const seek = (wanted: readonly string[], start: number, atEnd: boolean): number | undefined => {
    if (wanted.length === 0) return start;
    if (wanted.length > file.length) return undefined;
    const last = file.length - wanted.length;
    const from = atEnd ? Math.max(last, start) : start;
    for (const [n, pass] of PASSES.entries()) {
      if (from > last) return undefined;
      views[n] ??= file.map(pass);
      const lines = views[n]!;
      const pattern = n === 0 ? wanted : wanted.map(pass);
      for (let i = from; i <= last; i++) {
        let k = 0;
        for (; k < pattern.length; k++) {
          const line = pattern[k]!;
          work -= 1 + (line.length >> 6);
          if (lines[i + k] !== line) break;
        }
        if (k === pattern.length) return i;
        if (work < 0) throw new OutOfWork();
      }
    }
    return undefined;
  };
  try {
    let at = 0;
    for (const { context, old, atEnd } of chunks) {
      if (context !== undefined) {
        const found = seek([context], at, false);
        if (found === undefined) return false;
        at = found + 1;
      }
      // Lines to add only: they go at the file's end.
      if (old.length === 0) continue;
      let wanted = old;
      let found = seek(wanted, at, atEnd);
      if (found === undefined && old.at(-1) === "") {
        // The blank line a hunk ends on may stand for the file's last line end.
        wanted = old.slice(0, -1);
        found = seek(wanted, at, atEnd);
      }
      if (found === undefined) return false;
      at = found + wanted.length;
    }
    return true;
  } catch (error) {
    if (error instanceof OutOfWork) return undefined;
    throw error;
  }
}
