import { createScanner, type Node, parseTree, SyntaxKind } from "jsonc-parser";

// Edits to a settings file made in its text. Parsing it and printing it again
// would rewrite what is not secretgate's: the indentation and line endings, a
// `\u0041` turned into `A`, an integer above 2^53 rounded, and in a JSONC file
// the comments. Here only the bytes of an entry that changes are touched.

export interface Splice {
  start: number;
  end: number;
  text: string;
}

export function applySplices(text: string, splices: Splice[]): string {
  let out = "";
  let at = 0;
  // Two removals can claim the same blanks: they go once.
  for (const { start, end, text: put } of [...splices].sort((a, b) => a.start - b.start)) {
    out += text.slice(at, Math.max(at, start)) + put;
    at = Math.max(at, end);
  }
  return out + text.slice(at);
}

const blank = (ch: string | undefined): boolean => ch === " " || ch === "\t";
const endOf = (node: Node): number => node.offset + node.length;

/** Where the comma after `at` is, past blanks and comments; undefined: there is none. */
function commaAfter(text: string, at: number): number | undefined {
  const scanner = createScanner(text, true);
  scanner.setPosition(at);
  return scanner.scan() === SyntaxKind.CommaToken ? scanner.getTokenOffset() : undefined;
}

// An entry's range with the blanks that only set it off, its whole line when it is alone there.
function withBlanks(text: string, from: number, to: number): Splice {
  let start = from;
  let end = to;
  while (blank(text[start - 1])) start--;
  while (blank(text[end])) end++;
  const lineEnd = end === text.length || /^\r?\n/.test(text.slice(end, end + 2));
  if (lineEnd && (start === 0 || text[start - 1] === "\n")) return { start, end: Math.min(text.length, text.indexOf("\n", end) + 1 || text.length), text: "" };
  if (lineEnd) return { start, end, text: "" };
  if (/[\]}]/.test(text[end]!)) return { start, end: to, text: "" };
  return { start: from, end, text: "" };
}

/** Take children (an array's elements, an object's properties) out of `parent`, each with its comma. */
export function removeChildren(text: string, parent: Node, gone: (child: Node, index: number) => boolean): Splice[] {
  const children = parent.children ?? [];
  const removed = children.map(gone);
  const splices: Splice[] = [];
  children.forEach((child, i) => {
    if (!removed[i]) return;
    const comma = commaAfter(text, endOf(child));
    const joined = comma !== undefined && /^\s*$/.test(text.slice(endOf(child), comma));
    splices.push(withBlanks(text, child.offset, joined ? comma + 1 : endOf(child)));
    if (comma !== undefined && !joined) splices.push({ start: comma, end: comma + 1, text: "" });
  });
  // The last one had no comma after it: the one before what is left at the end goes instead.
  const lastKept = removed.lastIndexOf(false);
  if (lastKept >= 0 && lastKept < children.length - 1 && commaAfter(text, endOf(children.at(-1)!)) === undefined) {
    const comma = commaAfter(text, endOf(children[lastKept]!))!;
    splices.push({ start: comma, end: comma + 1, text: "" });
  }
  // Nothing left, not even a comment: no blanks either.
  if (lastKept < 0 && children.length > 0) {
    const inner = { start: parent.offset + 1, end: endOf(parent) - 1 };
    const rest = applySplices(text.slice(0, inner.end), splices).slice(inner.start);
    if (rest.trim() === "") return [{ ...inner, text: "" }];
  }
  return splices;
}

/** A copy with every object's keys sorted by code unit: the order Codex
 *  hashes hook identities in, and a key-order-insensitive form to compare. */
export function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>)
        .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
        .map(([key, child]) => [key, canonicalize(child)]),
    );
  }
  return value;
}

/** Key-order-insensitive comparison: entries rebuilt with their properties in
 *  another order are still the same. */
export const sameJson = (a: unknown, b: unknown): boolean => JSON.stringify(canonicalize(a)) === JSON.stringify(canonicalize(b));

type Json = Record<string, unknown>;
const isObject = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);

// How the file is laid out: its line ending, one level of indentation, and the indentation of the line `offset` is on.
const layout = (text: string, offset: number) => ({
  eol: text.includes("\r\n") ? "\r\n" : "\n",
  unit: /\n([ \t]+)\S/.exec(text)?.[1] ?? "  ",
  outer: /^[ \t]*/.exec(text.slice(text.lastIndexOf("\n", offset - 1) + 1))![0],
});

// Put one new child before child `at` (or after the last), laid out as its neighbours are.
function insertChild(text: string, parent: Node, at: number, key: string | undefined, value: unknown): Splice {
  const children = parent.children ?? [];
  const { eol, unit, outer } = layout(text, parent.offset);
  const last = children.at(-1);
  // The blanks before the last child: what sets one off here.
  const lastStart = children.length > 1 ? commaAfter(text, endOf(children.at(-2)!))! + 1 : parent.offset + 1;
  let gap = last ? text.slice(lastStart, last.offset) : "";
  if (!last && (text.trim().includes("\n") || /^\{\s*\}$/.test(text.trim()))) gap = eol + outer + unit;
  const lines = gap.includes("\n");
  if (lines) gap = eol + gap.slice(gap.lastIndexOf("\n") + 1);
  const print = (v: unknown): string => (lines ? JSON.stringify(v, null, unit).replaceAll("\n", gap) : JSON.stringify(v));
  const item = (key === undefined ? "" : `${JSON.stringify(key)}:${lines ? " " : ""}`) + print(value);
  if (!last) return { start: parent.offset + 1, end: endOf(parent) - 1, text: gap + item + (lines ? eol + outer : "") };
  const next = children[at];
  return next ? { start: next.offset, end: next.offset, text: `${item},${gap}` } : { start: endOf(last), end: endOf(last), text: `,${gap}${item}` };
}

// The next step from `now` (what `node` holds) to `target`: one entry taken out, added or replaced.
function nextEdit(text: string, node: Node, now: unknown, target: unknown): Splice[] {
  const children = node.children ?? [];
  if (isObject(now) && isObject(target)) {
    const keyOf = (property: Node): string => property.children![0]!.value as string;
    if (Object.keys(now).some((k) => !Object.hasOwn(target, k))) return removeChildren(text, node, (p) => !Object.hasOwn(target, keyOf(p)));
    for (const [key, value] of Object.entries(target)) {
      if (!Object.hasOwn(now, key)) return [insertChild(text, node, children.length, key, value)];
      // (Named twice, the last one is the one that counts.)
      if (!sameJson(now[key], value)) return nextEdit(text, children.filter((p) => keyOf(p) === key).at(-1)!.children![1]!, now[key], value);
    }
  } else if (Array.isArray(now) && Array.isArray(target)) {
    let i = 0;
    while (i < now.length && i < target.length && sameJson(now[i], target[i])) i++;
    const removeIt = () => removeChildren(text, node, (_, index) => index === i);
    if (i === target.length || now.slice(i).some((v) => sameJson(v, target[i]))) return removeIt();
    if (i === now.length || target.slice(i).some((v) => sameJson(v, now[i]))) return [insertChild(text, node, i, undefined, target[i])];
    if (now.length > target.length) return removeIt();
    return nextEdit(text, children[i]!, now[i], target[i]);
  }
  const { eol, unit, outer } = layout(text, node.offset);
  const printed = text.trim().includes("\n") ? JSON.stringify(target, null, unit).replaceAll("\n", eol + outer) : JSON.stringify(target);
  return [{ start: node.offset, end: endOf(node), text: printed }];
}

const MAX_EDITS = 1000;

/** `text` (valid JSON, an object) edited so that it holds `target`. */
export function editJsonText(text: string, target: Json): string {
  let out = text;
  for (let n = 0; n < MAX_EDITS; n++) {
    const now = JSON.parse(out) as unknown;
    if (sameJson(now, target)) return out;
    const root = parseTree(out);
    if (!root) break;
    out = applySplices(out, nextEdit(out, root, now, target));
  }
  // Never reached by the edits installers make; the right content, printed anew.
  return `${JSON.stringify(target, null, 2)}\n`;
}
