import { appendFileSync, mkdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { writeFileAtomic } from "../fs-atomic.js";
import { readRegularFile } from "../fs-read.js";
import { isBinaryField } from "../hooks/scan-budget.js";
import { type RestoredSpan, restorePlaceholders, type TextRange } from "../redact.js";
import { PLACEHOLDER_PREFIX } from "../vault/placeholder.js";
import { defaultVaultHome, homeBeingRemoved, type Vault } from "../vault/vault.js";

// Where the arguments of a call held placeholders, so that they can be given
// back to its place in the history: an OpenCode that keeps the arguments a
// hook rewrote hands the values back with every turn. Told by where each stood,
// never by looking for the values: most are found by no rule, and one may be
// what the model wrote itself elsewhere (a tool's name, a timeout).
//
// A conversation outlives the process it began in, so this is kept beside the
// vault: a line a call, with its id, where its placeholders stood and their
// names, never a value nor any other text of the arguments. OpenCode's own
// record of a call cannot tell: what it kept is what the hook rewrote.

/** One string of the arguments: its path in them, its length once restored, what was put where in it. */
type Written = [path: Array<string | number>, size: number, spans: Array<[start: number, end: number, placeholder: string]>];

/** Calls remembered at most, the last ones. */
const CALLS_MAX = 20_000;
/** Size of the file from which only its newer half stays. */
const FILE_MAX = 4 * 1024 * 1024;
export const WRITTEN_CALLS_FILE = "opencode-calls.jsonl";

const isObject = (value: unknown): value is Record<string | number, any> => value !== null && typeof value === "object";

/**
 * The arguments with their placeholders restored, in place, and where they
 * were. Nothing is changed when `kept` throws. `used` collects the placeholders.
 */
export function restoreArguments(
  args: Record<string, any>,
  vault: Vault,
  used: Set<string>,
  kept: (text: string) => TextRange[],
  place?: (text: string, at: number, value: string) => string,
): Written[] {
  const written: Written[] = [];
  const changes: Array<() => void> = [];
  const seen = new Set<object>();
  const stack: Array<{ holder: Record<string | number, any>; path: Array<string | number> }> = [{ holder: args, path: [] }];
  while (stack.length > 0) {
    const { holder, path } = stack.pop()!;
    if (seen.has(holder)) continue;
    seen.add(holder);
    for (const name of Object.keys(holder)) {
      const value = holder[name];
      if (isBinaryField(name, value, holder)) continue;
      const key = Array.isArray(holder) ? Number(name) : name;
      if (isObject(value)) stack.push({ holder: value, path: [...path, key] });
      if (typeof value !== "string") continue;
      const spans: RestoredSpan[] = [];
      const { text } = restorePlaceholders(value, vault, used, place, kept(value), spans);
      if (spans.length === 0) continue;
      changes.push(() => assign(holder, name, text));
      written.push([[...path, key], text.length, spans.map((s) => [s.start, s.end, s.placeholder])]);
    }
  }
  for (const change of changes) change();
  return written;
}

function assign(holder: Record<string | number, any>, key: string | number, value: string): void {
  Object.defineProperty(holder, key, { value, enumerable: true, configurable: true, writable: true });
}

// Is this the value as it was written: in a patch, each of its lines after the first has that line's marker (see patchLines).
const isWritten = (text: string, value: string): boolean => ["", "+", "-", " "].some((marker) => value.replaceAll("\n", `\n${marker}`) === text);

/** Puts the placeholders back where they stood in these arguments, when they are those of that call. `lookup`: the value of a placeholder, if it is known. */
function giveBack(args: unknown, written: readonly Written[], lookup: (placeholder: string) => string | undefined): void {
  for (const [path, size, spans] of written) {
    let holder: unknown = args;
    for (const key of path.slice(0, -1)) holder = isObject(holder) && Object.hasOwn(holder, key) ? holder[key] : undefined;
    const key = path.at(-1);
    if (key === undefined || !isObject(holder) || !Object.hasOwn(holder, key)) continue;
    const text: unknown = holder[key];
    if (typeof text !== "string" || text.length !== size) continue;
    // An OpenCode that keeps them as they were written, or another call under the same id.
    const theirs = spans.every(([start, end, placeholder]) => {
      const now = text.slice(start, end);
      const value = lookup(placeholder);
      if (now.startsWith(PLACEHOLDER_PREFIX)) return false;
      return value === undefined || value.includes(PLACEHOLDER_PREFIX) || isWritten(now, value);
    });
    if (!theirs) continue;
    const pieces: string[] = [];
    let done = 0;
    for (const [start, end, placeholder] of spans) {
      pieces.push(text.slice(done, start), placeholder);
      done = end;
    }
    assign(holder, key, pieces.join("") + text.slice(done));
  }
}

// A line of the file, read back; undefined for anything else.
function parsed(line: string): { id: string; written: Written[] } | undefined {
  try {
    const { id, at } = JSON.parse(line) as { id?: unknown; at?: unknown };
    if (typeof id !== "string" || !Array.isArray(at)) return undefined;
    const spanned = (s: unknown): boolean =>
      Array.isArray(s) && Number.isSafeInteger(s[0]) && Number.isSafeInteger(s[1]) && typeof s[2] === "string" && PLACEHOLDER.test(s[2]);
    const right = at.every(
      (w) =>
        Array.isArray(w) &&
        Array.isArray(w[0]) &&
        w[0].every((k) => typeof k === "string" || typeof k === "number") &&
        typeof w[1] === "number" &&
        Array.isArray(w[2]) &&
        w[2].every(spanned),
    );
    return right ? { id, written: at as Written[] } : undefined;
  } catch {
    return undefined;
  }
}
const PLACEHOLDER = new RegExp(`^${PLACEHOLDER_PREFIX}[0-9a-f]{12,16}$`);

/** The calls whose arguments were restored, by id: some models' ids come again in another session. */
export class WrittenCalls {
  private calls = new Map<string, Written[][]>();
  private count = 0;
  /** The file as it was last read, or written. */
  private file: { path: string; size: number; mtimeMs: number } | undefined;

  remember(id: unknown, written: Written[]): void {
    if (typeof id !== "string" || id === "" || written.length === 0) return;
    this.add(id, written);
    try {
      this.append(`${JSON.stringify({ id, at: written })}\n`);
    } catch {
      // Not written (a read-only home): this process knows it all the same.
    }
  }

  private add(id: string, written: Written[]): void {
    const known = this.calls.get(id) ?? [];
    known.push(written);
    // The last ones used stay.
    this.calls.delete(id);
    this.calls.set(id, known);
    this.count++;
    for (const [oldest, theirs] of this.calls) {
      if (this.count <= CALLS_MAX) break;
      theirs.shift();
      this.count--;
      if (theirs.length === 0) this.calls.delete(oldest);
    }
  }

  /** The placeholders of the call with this id, back in its arguments as the history holds them. */
  giveBack(id: unknown, args: unknown, lookup: (placeholder: string) => string | undefined): void {
    if (typeof id !== "string" || !isObject(args)) return;
    this.load();
    for (const written of this.calls.get(id) ?? []) giveBack(args, written, lookup);
  }

  private append(line: string): void {
    const home = defaultVaultHome();
    if (line.length > FILE_MAX || homeBeingRemoved(home)) return;
    mkdirSync(home, { recursive: true, mode: 0o700 });
    const path = join(home, WRITTEN_CALLS_FILE);
    const before = statSync(path, { throwIfNoEntry: false });
    if (before && before.size + line.length > FILE_MAX) {
      const lines = (readRegularFile(path, 2 * FILE_MAX)?.toString("utf8") ?? "").split("\n");
      let size = 0;
      let from = lines.length;
      while (from > 0 && size + lines[from - 1]!.length < FILE_MAX / 2) size += lines[--from]!.length + 1;
      writeFileAtomic(path, `${lines.slice(from).join("\n")}${line}`, 0o600);
      return;
    }
    // Many sessions may write at once: a line goes at the end whole.
    appendFileSync(path, line, { mode: 0o600 });
    // Nobody else wrote since: what it holds is known.
    const { size, mtimeMs } = statSync(path);
    if (this.file?.path === path && this.file.size === before?.size && this.file.mtimeMs === before.mtimeMs && size === before.size + Buffer.byteLength(line))
      this.file = { path, size, mtimeMs };
  }

  // What the file says, when it changed since: calls of an earlier process, or of another one.
  private load(): void {
    try {
      const path = join(defaultVaultHome(), WRITTEN_CALLS_FILE);
      const { size, mtimeMs } = statSync(path);
      if (this.file?.path === path && this.file.size === size && this.file.mtimeMs === mtimeMs) return;
      const lines =
        readRegularFile(path, 2 * FILE_MAX)
          ?.toString("utf8")
          .split("\n") ?? [];
      const mine = this.calls;
      this.calls = new Map();
      this.count = 0;
      for (const line of lines) {
        const call = parsed(line);
        if (call) this.add(call.id, call.written);
      }
      // One of this process's that is not in the file.
      for (const [id, theirs] of mine) if (!this.calls.has(id)) for (const written of theirs) this.add(id, written);
      this.file = { path, size, mtimeMs };
    } catch {
      // No file, or none that can be read.
    }
  }
}
