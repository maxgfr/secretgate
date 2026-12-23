import { isBinaryField } from "../hooks/scan-budget.js";
import { type RestoredSpan, restorePlaceholders, type TextRange } from "../redact.js";
import { PLACEHOLDER_PREFIX } from "../vault/placeholder.js";
import type { Vault } from "../vault/vault.js";

// Where the arguments of a call held placeholders, so that they can be given
// back to its place in the history: an OpenCode that keeps the arguments a
// hook rewrote hands the values back with every turn. Told by where each stood,
// never by looking for the values: most are found by no rule, and one may be
// what the model wrote itself elsewhere (a tool's name, a timeout).

/** One string of the arguments: its path in them, its length once restored, what was put where in it. */
type Written = [path: Array<string | number>, size: number, spans: Array<[start: number, end: number, placeholder: string]>];

/** Calls remembered at most, the last ones. */
const CALLS_MAX = 4096;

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

/** The calls whose arguments were restored, by id: some models' ids come again in another session. */
export class WrittenCalls {
  private readonly calls = new Map<string, Written[][]>();
  private count = 0;

  remember(id: unknown, written: Written[]): void {
    if (typeof id !== "string" || id === "" || written.length === 0) return;
    this.add(id, written);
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
    for (const written of this.calls.get(id) ?? []) giveBack(args, written, lookup);
  }
}
