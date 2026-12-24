import { resolve } from "node:path";
import { hostLoadedFile } from "../paths.js";
import { restorePlaceholders, type TextRange } from "../redact.js";
import { analyzeShell } from "../shell-paths.js";
import { PLACEHOLDER_PREFIX } from "../vault/placeholder.js";
import type { Vault } from "../vault/vault.js";
import { parsePatch, trim } from "./codex-patch.js";
import { isPatchTool, patchLines } from "./patch.js";
import { extractToolCall } from "./tool-call.js";

// A file the host loads into the model's context by itself, every session
// (CLAUDE.md, AGENTS.md, memory, rules: see hostLoadedFile), keeps its
// placeholders: no hook sees that text again, so a value restored there would
// reach the provider each time. One call can write such a file and others: a
// patch over several files, a shell command. What goes to the others is
// restored all the same, or their placeholders would be written as they are.

/** A call whose placeholders go to files of both kinds, and which goes to which cannot be told: it is refused, nothing else is right. */
export class MixedDestinationsError extends Error {
  constructor(file: string) {
    super(
      `secretgate refused this call: it writes SECRETGATE_ placeholders both to '${file}', which is sent to the model on every session and must keep them, and to other files, which need the real values, and secretgate cannot tell which goes where. Nothing was written. Write '${file}' in a call of its own.`,
    );
  }
}

interface Destinations {
  /** files the host loads by itself */
  loaded: string[];
  others: string[];
}

const sorted = (paths: Iterable<string>, cwd: string): Destinations => {
  const all = [...new Set(paths)];
  const loaded = all.filter((p) => hostLoadedFile(p, cwd));
  return { loaded, others: all.filter((p) => !loaded.includes(p)) };
};

/** What a call writes, and how to tell which part of its text goes where. */
export interface WritingCall {
  tool: string;
  /** its arguments; a custom tool's may be one text */
  input: Record<string, any> | string;
  cwd: string;
  /** a shell's call: its command is analysed */
  shell: boolean;
}

const commandOf = ({ input }: WritingCall): string | string[] | undefined => {
  const command = typeof input === "string" ? input : (input.command ?? input.cmd);
  return typeof command === "string" ? command : Array.isArray(command) ? command.map(String) : undefined;
};

const withWorkdir = ({ input, cwd }: WritingCall): string =>
  typeof input !== "string" && typeof input.workdir === "string" ? resolve(cwd, input.workdir) : cwd;

/** Where the text of a shell command writes, but for the patches in it. */
function shellWrites(call: WritingCall): Destinations {
  const command = commandOf(call);
  if (command === undefined) return { loaded: [], others: [] };
  const cwd = withWorkdir(call);
  const { refs } = analyzeShell(command, { cwd });
  return sorted(
    refs.filter((r) => r.kind === "write" && !r.path.startsWith("/dev/")).map((r) => r.path),
    cwd,
  );
}

const PATCHES = /\bapply_?patch\b/;
const isPatch = (call: WritingCall): boolean => !call.shell && extractToolCall(call.tool, call.input).kind === "patch";

/** The files of this call the host loads into the model's context by itself. */
export function hostLoadedTargets(call: WritingCall): string[] {
  const cwd = withWorkdir(call);
  const texts: string[] = [];
  const collect = (value: unknown): void => {
    if (typeof value === "string") texts.push(value);
    else if (value !== null && typeof value === "object") for (const item of Object.values(value)) collect(item);
  };
  if (call.shell) collect(commandOf(call));
  else if (isPatch(call)) collect(call.input);
  else return sorted(extractToolCall(call.tool, call.input).paths, cwd).loaded;
  const patched =
    call.shell && !texts.some((t) => PATCHES.test(t)) ? [] : texts.flatMap((t) => patchBlocks(t, !call.shell).flatMap((b) => blockWrites(b.text, cwd)));
  return [...new Set([...(call.shell ? shellWrites(call).loaded : []), ...sorted(patched, cwd).loaded])];
}

/**
 * The parts of `text`, a string of this call's input, whose placeholders stay:
 * what goes to a file the host loads by itself. Throws MixedDestinationsError
 * when a placeholder of this vault in it may go to either kind.
 */
export function keptIn(text: string, call: WritingCall, vault: Vault): TextRange[] {
  try {
    return keptRanges(text, call);
  } catch (error) {
    if (!(error instanceof MixedDestinationsError) || restorePlaceholders(text, vault).restored > 0) throw error;
    return [];
  }
}

function keptRanges(text: string, call: WritingCall): TextRange[] {
  if (!text.includes(PLACEHOLDER_PREFIX)) return [];
  const cwd = withWorkdir(call);
  const kept: TextRange[] = [];
  // All of a part, none of it, or no telling.
  const whole = ({ loaded, others }: Destinations, from: number, to: number): void => {
    if (loaded.length === 0 || !text.slice(from, to).includes(PLACEHOLDER_PREFIX)) return;
    if (others.length > 0) throw new MixedDestinationsError(loaded[0]!);
    kept.push([from, to]);
  };
  if (!call.shell && !isPatch(call)) {
    whole(sorted(extractToolCall(call.tool, call.input).paths, cwd), 0, text.length);
    return kept;
  }
  const blocks = call.shell && !appliesPatch(call) ? [] : patchBlocks(text, !call.shell);
  const outside = call.shell ? shellWrites(call) : { loaded: [], others: [] };
  let done = 0;
  for (const block of blocks) {
    whole(outside, done, block.at);
    const ranges = splitPatch(block.text, cwd);
    if (ranges) for (const [from, to] of ranges) kept.push([block.at + from, block.at + to]);
    else whole(sorted(blockWrites(block.text, cwd), cwd), block.at, block.at + block.text.length);
    done = block.at + block.text.length;
  }
  whole(outside, done, text.length);
  return kept;
}

const appliesPatch = (call: WritingCall): boolean => [commandOf(call) ?? ""].flat().some((c) => PATCHES.test(c));

/** How a value goes in place of a placeholder of this call: in a patch, its own or one its shell applies, each line needs the marker of the first (see patchLines). */
export function placeIn(call: WritingCall): ((text: string, at: number, value: string) => string) | undefined {
  if (isPatchTool(call.tool)) return patchLines;
  if (!call.shell || !appliesPatch(call)) return undefined;
  return (text, at, value) =>
    value.includes("\n") && patchBlocks(text, false).some((b) => b.at <= at && at < b.at + b.text.length) ? patchLines(text, at, value) : value;
}

interface Block {
  text: string;
  at: number;
}

// The first and last line of a patch in a command: alone on their line in a
// heredoc, against a quote in `apply_patch '*** Begin Patch…*** End Patch'`.
const BEGINS = /(?:^|["'])\s*\*\*\* Begin Patch$/;
const ENDS = /^\*\*\* End Patch(?=\s*$|["'])/;

// The patches in a text, envelope included. `all`: the text is a patch, well formed or not.
function patchBlocks(text: string, all: boolean): Block[] {
  if (all) return text.includes("*** ") ? [{ text, at: 0 }] : [];
  const blocks: Block[] = [];
  let open: number | undefined;
  let at = 0;
  for (const line of text.split("\n")) {
    if (open === undefined && BEGINS.test(trim(line))) open = at + line.lastIndexOf("*** Begin Patch");
    const end = open === undefined ? null : ENDS.exec(line);
    if (open !== undefined && end) {
      blocks.push({ text: text.slice(open, at + end[0].length), at: open });
      open = undefined;
    }
    at += line.length + 1;
  }
  if (open !== undefined) blocks.push({ text: text.slice(open), at: open });
  return blocks;
}

// OpenCode takes off the spaces around a path, Codex does not: the file is the one the host loads if either is.
function named(path: string, cwd: string): string {
  const bare = trim(path.trim());
  return !hostLoadedFile(bare, cwd) && hostLoadedFile(path, cwd) ? path : bare;
}

// Where a patch writes: not what it deletes. A text the parser refuses is
// read loosely: every line that may be a header is one (see patchPaths).
function blockWrites(text: string, cwd: string): string[] {
  const files = parsePatch(text)?.files;
  if (files) return files.filter((f) => f.kind !== "Delete").map((f) => named(f.moveTo ?? f.path, cwd));
  return text
    .split(/[\n\r\u2028\u2029]/)
    .flatMap((line) => /^\*\*\* (?:(?:Add|Update) File|Move to):(.*)$/.exec(trim(line.trim()))?.[1] ?? [])
    .map((path) => named(path, cwd))
    .filter((path) => path !== "");
}

// The lines of a patch that keep their placeholders: what a file the host loads
// gets, and what the patch looks for in it, where they were kept before.
// Undefined for a text the parser refuses: its files cannot be told apart.
function splitPatch(text: string, cwd: string): TextRange[] | undefined {
  const files = parsePatch(text)?.files;
  if (!files) return undefined;
  // A look at the disk: once for each file, not for each of its lines.
  const known = new Map<string, boolean>();
  const loaded = (path: string): boolean => {
    const is = known.get(path) ?? hostLoadedFile(named(path, cwd), cwd);
    known.set(path, is);
    return is;
  };
  const kept: TextRange[] = [];
  let at = 0;
  let n = -1;
  for (const [i, line] of text.split("\n").entries()) {
    while (n + 1 < files.length && files[n + 1]!.line <= i) n++;
    const file = files[n];
    const goes = line.startsWith("+") || /^\*\*\* Move to: /.test(line);
    if (file && line.includes(PLACEHOLDER_PREFIX) && loaded(goes ? (file.moveTo ?? file.path) : file.path)) kept.push([at, at + line.length]);
    at += line.length + 1;
  }
  return kept;
}
