// Targeted edits to Codex's ~/.codex/config.toml. The file is the user's: a
// full parse and reprint would reorder and reformat it, so every edit here is
// a splice of the exact bytes it concerns, and everything else is kept byte
// for byte (comments, blank lines, multiline strings, CRLF).
//
// To find those bytes, a small scanner below reads the file's structure the
// way TOML does: table headers and key/value statements, with bare, "basic"
// and 'literal' keys, dotted keys, whitespace around the dots, trailing
// comments, multiline strings (`"""` / `'''`, whose lines are never read as
// headers or keys), arrays and inline tables. Whatever it cannot read, or a
// construct an edit cannot change safely, stops the edit with a clear error,
// and the file is left as it was.
//
// After the edits, assertSafeTomlEdit() parses the result with a real TOML
// parser (smol-toml, bundled like the JSONC parser), checks there is no
// duplicate header or key where secretgate wrote, and checks that nothing
// changed outside the keys secretgate meant to change. A result that fails
// any of that is never written.
//
// The feature gate can be spelled several ways, and each is edited where it
// lives:
//   - no features at all          -> append a clearly delimited managed block
//   - a `[features]` table        -> insert `hooks = true # secretgate` inside it
//   - root `features.x = …` keys  -> add `features.hooks = true # secretgate`
//   - root `features = { … }`     -> append `hooks = true` inside, marked
// A second `[features]` table is never written: TOML rejects a table defined
// twice, and Codex would refuse the whole file.
//
// Hook trust lives in `[hooks.state."<hooks.json>:<event>:<group>:<handler>"]`
// tables (the form Codex and secretgate write), and is read, moved and removed
// in any form TOML allows: such a table, dotted keys, or an inline table.

import { parse as parseToml } from "smol-toml";

const BLOCK_START = "# >>> secretgate managed >>>";
const BLOCK_END = "# <<< secretgate managed <<<";
const OUR_LINE = "hooks = true # secretgate";
const OUR_DOTTED = "features.hooks = true # secretgate";
const OUR_COMMENT = "# secretgate";
const INLINE_MARK = "# secretgate: hooks";

export interface TomlEdit {
  content: string;
  changed: boolean;
}

export interface HookTrustEntry {
  key: string;
  trustedHash: string;
}

/** config.toml cannot be read or changed safely: nothing was written. */
export class TomlEditError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TomlEditError";
  }
}

const MANUAL_SNIPPET = `[features]\nhooks = true`;

// ---------------------------------------------------------------------------
// Scanner
// ---------------------------------------------------------------------------

interface Span {
  start: number;
  end: number;
}

interface TomlKey {
  parts: string[];
  /** Source span of each part (quotes included). */
  spans: Span[];
}

interface TomlValue {
  span: Span;
  kind: "string" | "multiline-string" | "array" | "inline" | "other";
  /** The decoded value of a one-line string. */
  str?: string;
  /** Inline table: its entries, and the offset of its closing brace. */
  entries?: Stmt[];
  open?: number;
  close?: number;
}

interface Stmt {
  kind: "header" | "keyval";
  /** Absolute path: a header's own key; a key/value's table + its key. */
  path: string[];
  /** The path the statement's key is relative to ([] for a header). */
  base: string[];
  key: TomlKey;
  array: boolean;
  /** Header: `[` to `]`. Key/value: key start to value end. */
  span: Span;
  value?: TomlValue;
  /** The comment after the statement, on its last line. */
  comment?: Span;
  startLine: number;
  endLine: number;
  /** For an entry of an inline table: the top-level statement holding it. */
  owner?: Stmt;
}

interface TomlDoc {
  text: string;
  eol: string;
  lineStarts: number[];
  /** Top-level statements, in order. */
  top: Stmt[];
  /** Every key/value, inline-table entries included, and every header. */
  all: Stmt[];
  /** Comment-only lines. */
  comments: Array<{ span: Span; line: number }>;
  /** Lines a statement spans (a multiline value's lines included). */
  covered: boolean[];
}

const BARE_KEY = /[A-Za-z0-9_-]+/y;
const TOKEN = /[A-Za-z0-9_+\-.:]+/y;
const DATE_ONLY = /^\d{4}-\d{2}-\d{2}$/;
const TIME_AFTER_SPACE = / \d{2}:[0-9:.+\-Zz]*/y;
const HEX = /^[0-9A-Fa-f]+$/;

class Scanner {
  i = 0;
  readonly lineStarts: number[] = [0];
  readonly top: Stmt[] = [];
  readonly all: Stmt[] = [];
  readonly comments: Array<{ span: Span; line: number }> = [];

  constructor(readonly s: string) {
    for (let k = 0; k < s.length; k++) if (s.charCodeAt(k) === 10) this.lineStarts.push(k + 1);
  }

  lineOf(offset: number): number {
    let lo = 0;
    let hi = this.lineStarts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (this.lineStarts[mid]! <= offset) lo = mid;
      else hi = mid - 1;
    }
    return lo;
  }

  fail(what: string, at = this.i): never {
    // Only a position: the line may hold a credential, and is never echoed.
    throw new TomlEditError(`config.toml line ${this.lineOf(at) + 1}: ${what}`);
  }

  ws(): void {
    while (this.s[this.i] === " " || this.s[this.i] === "\t") this.i++;
  }

  eol(): boolean {
    if (this.s[this.i] === "\n") {
      this.i++;
      return true;
    }
    if (this.s[this.i] === "\r" && this.s[this.i + 1] === "\n") {
      this.i += 2;
      return true;
    }
    return false;
  }

  comment(): Span | undefined {
    if (this.s[this.i] !== "#") return undefined;
    const start = this.i;
    while (this.i < this.s.length && this.s[this.i] !== "\n" && !(this.s[this.i] === "\r" && this.s[this.i + 1] === "\n")) this.i++;
    return { start, end: this.i };
  }

  /** Whitespace, newlines and comments: inside an array or an inline table. */
  gap(): void {
    for (;;) {
      this.ws();
      if (this.comment()) continue;
      if (this.eol()) continue;
      return;
    }
  }

  basicString(): string {
    const start = this.i;
    this.i++;
    let out = "";
    for (;;) {
      const c = this.s[this.i];
      if (c === undefined || c === "\n" || c === "\r") this.fail("unterminated string", start);
      if (c === '"') {
        this.i++;
        return out;
      }
      if (c === "\\") {
        out += this.escape();
        continue;
      }
      out += c;
      this.i++;
    }
  }

  escape(): string {
    const at = this.i;
    const c = this.s[this.i + 1];
    this.i += 2;
    const simple: Record<string, string> = { b: "\b", t: "\t", n: "\n", f: "\f", r: "\r", e: "\x1b", '"': '"', "\\": "\\" };
    if (c !== undefined && simple[c] !== undefined) return simple[c]!;
    const width = c === "x" ? 2 : c === "u" ? 4 : c === "U" ? 8 : 0;
    const hex = this.s.slice(this.i, this.i + width);
    if (width === 0 || hex.length !== width || !HEX.test(hex)) this.fail("invalid escape in a string", at);
    this.i += width;
    const code = Number.parseInt(hex, 16);
    if (code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) this.fail("invalid escape in a string", at);
    return String.fromCodePoint(code);
  }

  literalString(): string {
    const start = this.i;
    const end = this.s.indexOf("'", this.i + 1);
    const nl = this.s.slice(this.i + 1, end === -1 ? undefined : end).search(/[\r\n]/);
    if (end === -1 || nl !== -1) this.fail("unterminated string", start);
    this.i = end + 1;
    return this.s.slice(start + 1, end);
  }

  multiline(quote: '"""' | "'''"): void {
    const start = this.i;
    this.i += 3;
    for (;;) {
      if (this.i >= this.s.length) this.fail("unterminated multiline string", start);
      if (quote === '"""' && this.s[this.i] === "\\") {
        this.i += 2;
        continue;
      }
      if (this.s.startsWith(quote, this.i)) {
        this.i += 3;
        // Up to two more quotes belong to the string itself.
        for (let extra = 0; extra < 2 && this.s[this.i] === quote[0]; extra++) this.i++;
        return;
      }
      this.i++;
    }
  }

  key(): TomlKey {
    const parts: string[] = [];
    const spans: Span[] = [];
    for (;;) {
      this.ws();
      const start = this.i;
      const c = this.s[this.i];
      if (c === '"') {
        if (this.s.startsWith('"""', this.i)) this.fail("a multiline string cannot be a key");
        parts.push(this.basicString());
      } else if (c === "'") {
        if (this.s.startsWith("'''", this.i)) this.fail("a multiline string cannot be a key");
        parts.push(this.literalString());
      } else {
        BARE_KEY.lastIndex = this.i;
        const m = BARE_KEY.exec(this.s);
        if (!m) this.fail("expected a key");
        parts.push(m[0]);
        this.i += m[0].length;
      }
      spans.push({ start, end: this.i });
      this.ws();
      if (this.s[this.i] !== ".") return { parts, spans };
      this.i++;
    }
  }

  value(path: string[], owner: Stmt | undefined): TomlValue {
    const start = this.i;
    const s = this.s;
    if (s.startsWith('"""', this.i) || s.startsWith("'''", this.i)) {
      this.multiline(s.slice(this.i, this.i + 3) as '"""' | "'''");
      return { span: { start, end: this.i }, kind: "multiline-string" };
    }
    if (s[this.i] === '"') {
      const str = this.basicString();
      return { span: { start, end: this.i }, kind: "string", str };
    }
    if (s[this.i] === "'") {
      const str = this.literalString();
      return { span: { start, end: this.i }, kind: "string", str };
    }
    if (s[this.i] === "[") {
      this.i++;
      for (let n = 0; ; n++) {
        this.gap();
        if (s[this.i] === "]") break;
        this.value([...path, `\0${n}`], owner);
        this.gap();
        if (s[this.i] === ",") {
          this.i++;
          continue;
        }
        if (s[this.i] !== "]") this.fail("expected , or ] in an array");
      }
      this.i++;
      return { span: { start, end: this.i }, kind: "array" };
    }
    if (s[this.i] === "{") {
      const open = this.i;
      this.i++;
      const entries: Stmt[] = [];
      for (;;) {
        this.gap();
        if (s[this.i] === "}") break;
        const entry = this.keyval(path, owner);
        entries.push(entry);
        this.gap();
        if (s[this.i] === ",") {
          this.i++;
          continue;
        }
        if (s[this.i] !== "}") this.fail("expected , or } in an inline table");
      }
      const close = this.i;
      this.i++;
      return { span: { start, end: this.i }, kind: "inline", entries, open, close };
    }
    TOKEN.lastIndex = this.i;
    const m = TOKEN.exec(s);
    if (!m) this.fail("expected a value");
    this.i += m[0].length;
    if (DATE_ONLY.test(m[0])) {
      TIME_AFTER_SPACE.lastIndex = this.i;
      const t = TIME_AFTER_SPACE.exec(s);
      if (t) this.i += t[0].length;
    }
    return { span: { start, end: this.i }, kind: "other" };
  }

  /** `key = value`, at the top level (owner undefined) or inside an inline table. */
  keyval(base: string[], owner: Stmt | undefined): Stmt {
    const start = this.i;
    const key = this.key();
    if (this.s[this.i] !== "=") this.fail("expected = after a key");
    this.i++;
    this.ws();
    const stmt: Stmt = {
      kind: "keyval",
      path: [...base, ...key.parts],
      base,
      key,
      array: false,
      span: { start, end: start },
      startLine: this.lineOf(start),
      endLine: 0,
      ...(owner ? { owner } : {}),
    };
    this.all.push(stmt);
    stmt.value = this.value(stmt.path, owner ?? stmt);
    stmt.span.end = this.i;
    stmt.endLine = this.lineOf(this.i);
    return stmt;
  }

  scan(): void {
    const s = this.s;
    if (s.charCodeAt(0) === 0xfeff) this.i = 1;
    let table: string[] = [];
    const arrays = new Map<string, number>();
    while (this.i < s.length) {
      this.ws();
      const c = this.comment();
      if (c) {
        this.comments.push({ span: c, line: this.lineOf(c.start) });
        if (this.i < s.length && !this.eol()) this.fail("expected the end of the line");
        continue;
      }
      if (this.i >= s.length) break;
      if (this.eol()) continue;
      let stmt: Stmt;
      if (s[this.i] === "[") {
        const start = this.i;
        const array = s[this.i + 1] === "[";
        this.i += array ? 2 : 1;
        const key = this.key();
        if (s[this.i] !== "]" || (array && s[this.i + 1] !== "]")) this.fail("expected ] to close a table header");
        this.i += array ? 2 : 1;
        stmt = {
          kind: "header",
          path: key.parts,
          base: [],
          key,
          array,
          span: { start, end: this.i },
          startLine: this.lineOf(start),
          endLine: this.lineOf(start),
        };
        this.all.push(stmt);
        if (array) {
          const id = JSON.stringify(key.parts);
          const n = (arrays.get(id) ?? -1) + 1;
          arrays.set(id, n);
          table = [...key.parts, `\0${n}`];
        } else {
          table = key.parts;
        }
      } else {
        stmt = this.keyval(table, undefined);
      }
      this.top.push(stmt);
      this.ws();
      const trailing = this.comment();
      if (trailing) {
        stmt.comment = trailing;
        stmt.endLine = this.lineOf(trailing.start);
      }
      if (this.i < s.length && !this.eol()) this.fail("expected the end of the line after a statement");
    }
  }
}

function scan(text: string): TomlDoc {
  const sc = new Scanner(text);
  sc.scan();
  const covered = new Array<boolean>(sc.lineStarts.length).fill(false);
  for (const st of sc.top) for (let l = st.startLine; l <= st.endLine; l++) covered[l] = true;
  return {
    text,
    eol: text.includes("\r\n") ? "\r\n" : "\n",
    lineStarts: sc.lineStarts,
    top: sc.top,
    all: sc.all,
    comments: sc.comments,
    covered,
  };
}

// ---------------------------------------------------------------------------
// Splicing
// ---------------------------------------------------------------------------

interface Splice {
  start: number;
  end: number;
  text: string;
}

// Splices are applied from the end of the text; two removals that overlap
// (a last line's newline taken twice) remove their union, once.
function apply(text: string, splices: Splice[]): string {
  let out = text;
  let limit = text.length;
  for (const sp of [...splices].sort((a, b) => b.start - a.start)) {
    const end = Math.min(sp.end, limit);
    out = out.slice(0, sp.start) + sp.text + out.slice(end);
    limit = sp.start;
  }
  return out;
}

const lineStart = (doc: TomlDoc, line: number): number => (line < doc.lineStarts.length ? doc.lineStarts[line]! : doc.text.length);

/** A line outside any statement with nothing but spaces on it (never a line of a multiline string). */
function blankLine(doc: TomlDoc, line: number): boolean {
  if (line < 0 || line >= doc.lineStarts.length || doc.covered[line]) return false;
  const start = doc.lineStarts[line]!;
  if (start === doc.text.length) return false;
  return /^[ \t]*\r?\n?$/.test(doc.text.slice(start, lineStart(doc, line + 1)));
}

/** Nothing (not even an empty line) after the end of this line. */
const atEnd = (doc: TomlDoc, line: number): boolean => line >= doc.lineStarts.length || doc.lineStarts[line] === doc.text.length;

/**
 * Remove whole lines `first`..`last`. With `tidy`, one blank line right before
 * them goes too when they were set off by blank lines on both sides (or were
 * the end of the file): the blank line secretgate wrote before what it
 * appended. Nothing further away is ever touched.
 */
function removeLines(doc: TomlDoc, first: number, last: number, tidy: boolean): Splice {
  let start = lineStart(doc, first);
  const end = lineStart(doc, last + 1);
  if (tidy && blankLine(doc, first - 1) && (atEnd(doc, last + 1) || blankLine(doc, last + 1))) start = lineStart(doc, first - 1);
  // The last line had no newline: take the one before it, so the file ends as it did.
  if (end === doc.text.length && !doc.text.endsWith("\n") && start > 0) start -= doc.text[start - 2] === "\r" ? 2 : 1;
  return { start, end, text: "" };
}

/** Insert `line` as a line of its own after line `after`. */
function insertLineAfter(doc: TomlDoc, after: number, line: string): Splice {
  const at = lineStart(doc, after + 1);
  if (at === doc.text.length && doc.text !== "" && !doc.text.endsWith("\n")) return { start: at, end: at, text: `${doc.eol}${line}` };
  return { start: at, end: at, text: `${line}${doc.eol}` };
}

/** Append a block (lines without their final newline), set off by one blank line. */
function appendBlock(content: string, eol: string, lines: string[]): string {
  const base = content === "" || content.endsWith("\n") ? content : `${content}${eol}`;
  return `${base}${base === "" ? "" : eol}${lines.join(eol)}${eol}`;
}

/** A TOML basic string: JSON's escapes, plus DEL, which TOML wants escaped too. */
export function tomlString(s: string): string {
  return JSON.stringify(s).replaceAll("\x7f", "\\u007f");
}

const samePath = (a: readonly string[], b: readonly string[]): boolean => a.length === b.length && a.every((p, i) => p === b[i]);
const startsWith = (path: readonly string[], prefix: readonly string[]): boolean => path.length >= prefix.length && prefix.every((p, i) => p === path[i]);
const valueText = (doc: TomlDoc, st: Stmt): string => (st.value ? doc.text.slice(st.value.span.start, st.value.span.end) : "");
const commentText = (doc: TomlDoc, st: Stmt): string | undefined => (st.comment ? doc.text.slice(st.comment.start, st.comment.end).trim() : undefined);

/** The key/value statements of a table, from its header to the next one. */
function tableBody(doc: TomlDoc, header: Stmt): Stmt[] {
  const at = doc.top.indexOf(header);
  const body: Stmt[] = [];
  for (let k = at + 1; k < doc.top.length && doc.top[k]!.kind === "keyval"; k++) body.push(doc.top[k]!);
  return body;
}

// ---------------------------------------------------------------------------
// The hooks feature gate
// ---------------------------------------------------------------------------

function refuseValue(value: string, snippet: string): never {
  if (/^false\b/.test(value)) throw new TomlEditError(`config.toml sets 'hooks = false' explicitly — not overriding it. Enable hooks manually:\n${snippet}`);
  throw new TomlEditError(`config.toml has an unrecognized 'hooks =' feature setting — edit it manually:\n${snippet}`);
}

const FEATURES = ["features"];
const FEATURE_HOOKS = ["features", "hooks"];

export function enableHooksFeature(content: string): TomlEdit {
  const doc = scan(content);
  const hooks = doc.all.find((st) => st.kind === "keyval" && samePath(st.path, FEATURE_HOOKS));
  if (hooks) {
    if (valueText(doc, hooks) === "true") return { content, changed: false };
    refuseValue(valueText(doc, hooks), MANUAL_SNIPPET);
  }
  if (doc.all.some((st) => startsWith(st.path, FEATURE_HOOKS)) || doc.top.some((st) => st.kind === "header" && st.array && st.path[0] === "features")) {
    refuseValue("?", MANUAL_SNIPPET);
  }
  const header = doc.top.find((st) => st.kind === "header" && samePath(st.path, FEATURES));
  if (header) return { content: apply(content, [insertLineAfter(doc, header.endLine, OUR_LINE)]), changed: true };

  const rootFeatures = doc.top.filter((st) => st.kind === "keyval" && st.base.length === 0 && st.path[0] === "features");
  // `features = { web_search = true }` at the root: extend it in place.
  const inline = rootFeatures.find((st) => st.path.length === 1);
  if (inline) {
    const v = inline.value!;
    if (v.kind !== "inline") refuseValue("?", MANUAL_SNIPPET);
    if (inline.comment !== undefined || inline.startLine !== inline.endLine) {
      throw new TomlEditError(
        `config.toml declares features as a ${inline.comment ? "commented" : "multiline"} inline table — add hooks to it manually:\nfeatures = { …, hooks = true }`,
      );
    }
    // After the last entry (or right after `{`), so that uninstall takes out
    // exactly these bytes again.
    const last = v.entries!.at(-1);
    const splices: Splice[] = [
      last ? { start: last.span.end, end: last.span.end, text: ", hooks = true" } : { start: v.open! + 1, end: v.open! + 1, text: "hooks = true" },
      { start: v.span.end, end: v.span.end, text: ` ${INLINE_MARK}` },
    ];
    return { content: apply(content, splices), changed: true };
  }
  // `features.web_search = true` at the root: the table already exists, as dotted keys.
  const lastDotted = rootFeatures.at(-1);
  if (lastDotted) return { content: apply(content, [insertLineAfter(doc, lastDotted.endLine, OUR_DOTTED)]), changed: true };
  // `features = …` set anywhere else (an inline `hooks`-less root table was handled above).
  return { content: appendBlock(content, doc.eol, [BLOCK_START, "[features]", "hooks = true", BLOCK_END]), changed: true };
}

/** Is the hooks feature on, whichever way config.toml spells it? */
export function hooksFeatureEnabled(content: string): boolean {
  try {
    const doc = scan(content);
    return doc.all.some((st) => st.kind === "keyval" && samePath(st.path, FEATURE_HOOKS) && valueText(doc, st) === "true");
  } catch {
    return false;
  }
}

// One change of disableHooksFeature, on a fresh scan; undefined when there is none left.
// `markedOnly`: only what secretgate wrote whole and marked as its own (see disableHooksFeature).
function nextFeatureRemoval(doc: TomlDoc, markedOnly: boolean): Splice[] | undefined {
  const isOurs = (st: Stmt): boolean => st.kind === "keyval" && samePath(st.path, FEATURE_HOOKS) && valueText(doc, st) === "true";

  // Our managed block.
  for (const [n, startComment] of doc.comments.entries()) {
    if (doc.text.slice(startComment.span.start, startComment.span.end).trim() !== BLOCK_START) continue;
    const endComment = doc.comments.slice(n + 1).find((c) => doc.text.slice(c.span.start, c.span.end).trim() === BLOCK_END);
    if (!endComment) continue;
    const inside = doc.top.filter((st) => st.startLine > startComment.line && st.endLine < endComment.line);
    const header = inside[0];
    if (inside.length === 2 && header?.kind === "header" && !header.array && samePath(header.path, FEATURES) && isOurs(inside[1]!)) {
      return [removeLines(doc, startComment.line, endComment.line, true)];
    }
    if (markedOnly) continue;
    // A block Codex wrote more settings into: only its markers, our line,
    // and the [features] header when nothing else is left under it.
    const splices = [removeLines(doc, endComment.line, endComment.line, false)];
    const featuresHeader = inside.find((st) => st.kind === "header" && !st.array && samePath(st.path, FEATURES));
    const hooks = featuresHeader ? tableBody(doc, featuresHeader).find(isOurs) : undefined;
    if (hooks && featuresHeader) {
      splices.push(removeLines(doc, hooks.startLine, hooks.endLine, false));
      if (tableBody(doc, featuresHeader).length === 1) splices.push(removeLines(doc, featuresHeader.startLine, featuresHeader.endLine, false));
    }
    splices.push(removeLines(doc, startComment.line, startComment.line, false));
    return splices;
  }

  // Our line in a shared [features] table, or among root dotted keys.
  for (const st of doc.top) {
    if (!isOurs(st) || commentText(doc, st) !== OUR_COMMENT || st.startLine !== st.endLine) continue;
    const line = doc.text.slice(lineStart(doc, st.startLine), lineStart(doc, st.startLine + 1)).trim();
    if (line === OUR_LINE || line === OUR_DOTTED) return [removeLines(doc, st.startLine, st.endLine, true)];
  }

  // Our addition to a root inline table.
  for (const st of doc.top) {
    if (!(st.kind === "keyval" && samePath(st.path, FEATURES) && st.value?.kind === "inline" && commentText(doc, st) === INLINE_MARK)) continue;
    if (st.startLine !== st.endLine)
      throw new TomlEditError(`config.toml line ${st.startLine + 1}: the features inline table spans several lines — take 'hooks = true' out of it by hand`);
    const splices: Splice[] = [{ start: st.value.span.end, end: st.comment!.end, text: "" }];
    const entries = st.value.entries!;
    const at = entries.findIndex((e) => samePath(e.path, FEATURE_HOOKS) && valueText(doc, e) === "true");
    if (at > 0) splices.push({ start: entries[at - 1]!.span.end, end: entries[at]!.span.end, text: "" });
    else if (at === 0 && entries.length > 1) splices.push({ start: entries[0]!.span.start, end: entries[1]!.span.start, text: "" });
    else if (at === 0) splices.push({ start: entries[0]!.span.start, end: entries[0]!.span.end, text: "" });
    return splices;
  }
  return undefined;
}

/**
 * Take out the hooks feature gate secretgate added. With `markedOnly`, only
 * what is unmistakably its own: its managed block when nothing else was
 * written into it, a `hooks = true # secretgate` line, its marked addition to
 * an inline table. A managed block Codex wrote more settings into is left whole.
 */
export function disableHooksFeature(content: string, { markedOnly = false }: { markedOnly?: boolean } = {}): TomlEdit {
  let out = content;
  for (let guard = 0; guard < 64; guard++) {
    const splices = nextFeatureRemoval(scan(out), markedOnly);
    if (!splices) return { content: out, changed: out !== content };
    out = apply(out, splices);
  }
  throw new TomlEditError("config.toml: too many secretgate feature entries to take out — remove them by hand");
}

/**
 * Take secretgate's marks off a hooks feature gate that has to stay (plugins,
 * foreign or inline hooks use it): its managed block's markers, the
 * `# secretgate` comment on its line, its inline table mark. Every value
 * stays as it is; `enabled`: the gate is still on afterwards.
 */
export function unmarkHooksFeature(content: string): TomlEdit & { enabled: boolean } {
  const doc = scan(content);
  const splices: Splice[] = [];
  for (const c of doc.comments) {
    const text = doc.text.slice(c.span.start, c.span.end).trim();
    if (text === BLOCK_START || text === BLOCK_END) splices.push(removeLines(doc, c.line, c.line, false));
  }
  for (const st of doc.top) {
    if (st.kind !== "keyval" || !st.comment) continue;
    const mark = commentText(doc, st);
    const ours =
      (mark === OUR_COMMENT && samePath(st.path, FEATURE_HOOKS)) || (mark === INLINE_MARK && samePath(st.path, FEATURES) && st.value?.kind === "inline");
    if (ours) splices.push({ start: st.span.end, end: st.comment.end, text: "" });
  }
  const out = splices.length > 0 ? apply(content, splices) : content;
  return { content: out, changed: out !== content, enabled: hooksFeatureEnabled(out) };
}

// ---------------------------------------------------------------------------
// Hook trust: hooks.state."<key>"
// ---------------------------------------------------------------------------

interface TrustView {
  /** `[hooks.state."<key>"]`. */
  table?: Stmt;
  /** Every key/value under hooks.state."<key>", inline entries included. */
  fields: Stmt[];
  /** `"<key>" = …` (or `state."<key>" = …`, `hooks.state."<key>" = …`). */
  exact: Stmt[];
  hash?: Stmt;
  enabled?: Stmt;
  /** Held inside a larger inline table (`state = { … }`, `hooks = { … }`). */
  deep: boolean;
  /** A shape no edit should touch: sub-tables, arrays of tables, a non-table value. */
  complex: boolean;
  present: boolean;
}

const statePath = (key: string): string[] => ["hooks", "state", key];

function trustView(doc: TomlDoc, key: string): TrustView {
  const prefix = statePath(key);
  const headers = doc.top.filter((st) => st.kind === "header" && startsWith(st.path, prefix));
  const table = headers.find((st) => !st.array && st.path.length === 3);
  const fields = doc.all.filter((st) => st.kind === "keyval" && startsWith(st.path, prefix) && st.path.length > 3);
  const exact = doc.all.filter((st) => st.kind === "keyval" && samePath(st.path, prefix));
  const holders = [...fields, ...exact].map((st) => st.owner ?? st);
  const deep = holders.some((st) => st.path.length < 3);
  const complex =
    headers.some((st) => st.array || st.path.length > 3) ||
    exact.some((st) => st.value?.kind !== "inline") ||
    fields.some((st) => st.path.length > 4) ||
    doc.top.some((st) => st.kind === "header" && st.array && startsWith(prefix, st.path));
  const field = (name: string): Stmt | undefined => fields.find((st) => st.path.length === 4 && st.path[3] === name);
  return {
    ...(table ? { table } : {}),
    fields,
    exact,
    ...(field("trusted_hash") ? { hash: field("trusted_hash")! } : {}),
    ...(field("enabled") ? { enabled: field("enabled")! } : {}),
    deep,
    complex,
    present: headers.length > 0 || fields.length > 0 || exact.length > 0,
  };
}

function cannotEdit(key: string, what: string, snippet?: string): never {
  throw new TomlEditError(
    `config.toml keeps the trust of hook ${tomlString(key)} in a form secretgate cannot ${what} safely (inside a larger inline table, a sub-table or an array): nothing was changed.${snippet ? ` Edit it by hand to:\n${snippet}` : " Edit it by hand."}`,
  );
}

/** Every hook trust entry in the file: its key, trusted hash and enabled flag (as written). */
export function readHookTrust(content: string): Map<string, { trustedHash?: string; enabled?: string }> {
  const doc = scan(content);
  const out = new Map<string, { trustedHash?: string; enabled?: string }>();
  for (const st of doc.all) {
    if (st.kind !== "keyval" || st.path.length !== 4 || st.path[0] !== "hooks" || st.path[1] !== "state") continue;
    const entry = out.get(st.path[2]!) ?? {};
    if (st.path[3] === "trusted_hash" && st.value?.kind === "string") entry.trustedHash = st.value.str!;
    if (st.path[3] === "enabled") entry.enabled = valueText(doc, st);
    out.set(st.path[2]!, entry);
  }
  return out;
}

// A new `[hooks.state."<key>"]` table can only be added when hooks and
// hooks.state are tables that headers may extend.
function assertCanAddTable(doc: TomlDoc, key: string, snippet: string): void {
  const closed = doc.all.some((st) => st.kind === "keyval" && (samePath(st.path, ["hooks"]) || samePath(st.path, ["hooks", "state"])));
  const arrays = doc.top.some((st) => st.kind === "header" && st.array && (samePath(st.path, ["hooks"]) || samePath(st.path, ["hooks", "state"])));
  if (closed || arrays) cannotEdit(key, "add to", snippet);
}

export function upsertHookTrust(content: string, entries: HookTrustEntry[]): TomlEdit {
  let out = content;
  for (const entry of entries) {
    const doc = scan(out);
    const header = `[hooks.state.${tomlString(entry.key)}]`;
    const trustedLine = `trusted_hash = ${tomlString(entry.trustedHash)}`;
    const snippet = `${header}\n${trustedLine}`;
    const v = trustView(doc, entry.key);
    if (v.complex) cannotEdit(entry.key, "update", snippet);
    if (v.hash) {
      if (v.hash.value?.kind !== "string") cannotEdit(entry.key, "update", snippet);
      if (v.hash.value.str === entry.trustedHash) continue;
      out = apply(out, [{ start: v.hash.value.span.start, end: v.hash.value.span.end, text: tomlString(entry.trustedHash) }]);
      continue;
    }
    if (v.table) {
      out = apply(out, [insertLineAfter(doc, v.table.endLine, trustedLine)]);
      continue;
    }
    if (v.present) cannotEdit(entry.key, "update", snippet);
    assertCanAddTable(doc, entry.key, snippet);
    out = appendBlock(out, doc.eol, [header, trustedLine]);
  }
  return { content: out, changed: out !== content };
}

// The trusted hash of one entry taken out (its table too, when nothing else is
// left in it); undefined when it has none.
function hashRemoval(doc: TomlDoc, key: string): Splice | undefined {
  const v = trustView(doc, key);
  if (!v.hash) return undefined;
  if (v.deep || v.complex) cannotEdit(key, "remove");
  if (v.table) {
    const body = tableBody(doc, v.table);
    if (body.length === 1 && body[0] === v.hash) return removeLines(doc, v.table.startLine, v.hash.endLine, true);
    return removeLines(doc, v.hash.startLine, v.hash.endLine, true);
  }
  const holder = v.hash.owner ?? v.hash;
  if (holder !== v.hash) {
    // `"<key>" = { trusted_hash = "…" }`: the whole statement, if that is all it holds.
    if (holder.value?.entries?.length !== 1) cannotEdit(key, "remove");
    return removeLines(doc, holder.startLine, holder.endLine, true);
  }
  return removeLines(doc, v.hash.startLine, v.hash.endLine, true);
}

export function removeHookTrust(content: string, keys: string[]): TomlEdit {
  let out = content;
  for (const key of keys) {
    const splice = hashRemoval(scan(out), key);
    if (splice) out = apply(out, [splice]);
  }
  return { content: out, changed: out !== content };
}

// Every statement of one entry taken out, one at a time; undefined when none is left.
function entryRemoval(doc: TomlDoc, key: string): Splice | undefined {
  const v = trustView(doc, key);
  if (!v.present) return undefined;
  if (v.deep || v.complex) cannotEdit(key, "remove");
  if (v.table) {
    const body = tableBody(doc, v.table);
    return removeLines(doc, v.table.startLine, (body.at(-1) ?? v.table).endLine, true);
  }
  const st = [...v.exact, ...v.fields].map((s) => s.owner ?? s)[0]!;
  return removeLines(doc, st.startLine, st.endLine, true);
}

/**
 * Carry hook state entries along with the hooks they belong to: Codex keys
 * them by position, so a hook that moved (another entry before it was taken
 * out) keeps its trust only under its new key. Each entry in `moves` (old key
 * -> new key) is renamed in place, in whatever form it is written, its content
 * kept byte for byte. An entry already at a new key that is not moving itself
 * belonged to a hook that is gone from there: it is dropped, or the file would
 * define the table twice (which Codex refuses whole). Nothing else is touched.
 */
export function moveHookTrust(content: string, moves: ReadonlyMap<string, string>): TomlEdit {
  if (moves.size === 0) return { content, changed: false };
  let out = content;
  for (const target of new Set(moves.values())) {
    if (moves.has(target)) continue;
    for (let guard = 0; guard < 64; guard++) {
      const splice = entryRemoval(scan(out), target);
      if (!splice) break;
      out = apply(out, [splice]);
    }
  }
  const doc = scan(out);
  const splices: Splice[] = [];
  for (const [from, to] of moves) {
    if (from === to) continue;
    const v = trustView(doc, from);
    if (!v.present) continue;
    if (v.complex) cannotEdit(from, "move");
    for (const st of doc.all) {
      if (!startsWith(st.path, statePath(from))) continue;
      // Where in this statement's own key the <key> part is, if it is there.
      const at = 2 - st.base.length;
      if (at >= 0 && at < st.key.parts.length) splices.push({ ...st.key.spans[at]!, text: tomlString(to) });
    }
  }
  out = apply(out, splices);
  return { content: out, changed: out !== content };
}

/**
 * Trust entries for `hooksPath` that carry one of `hashes` (secretgate's own
 * hooks) under a key other than those in `keep`: left behind when another
 * tool reordered hooks.json, or by an older install. Codex would keep them
 * forever, and our hooks at their new position would be untrusted.
 */
export function staleHookTrustKeys(content: string, hooksPath: string, hashes: Set<string>, keep: Set<string>): string[] {
  const stale: string[] = [];
  for (const [key, entry] of readHookTrust(content)) {
    if (key.startsWith(`${hooksPath}:`) && !keep.has(key) && entry.trustedHash !== undefined && hashes.has(entry.trustedHash)) stale.push(key);
  }
  return stale;
}

/** Does config.toml configure hooks (other than trust state) or plugins, which the shared feature gate also enables? */
export function configUsesHooksFeature(content: string): boolean {
  return configDefinesHooks(content) || configHasPlugins(content);
}

/** Does config.toml define hooks of its own (inline `[hooks.<event>]`, not trust state)? Unreadable: assume so. */
export function configDefinesHooks(content: string): boolean {
  let doc: TomlDoc;
  try {
    doc = scan(content);
  } catch {
    return true;
  }
  return doc.all.some((st) => st.path[0] === "hooks" && st.path.length >= 2 && st.path[1] !== "state");
}

/** Does config.toml configure plugins (which may carry hooks of their own)? Unreadable: assume so. */
export function configHasPlugins(content: string): boolean {
  let doc: TomlDoc;
  try {
    doc = scan(content);
  } catch {
    return true;
  }
  return doc.all.some((st) => st.path[0] === "plugins");
}

// ---------------------------------------------------------------------------
// Project trust: projects."<path>"
// ---------------------------------------------------------------------------

/**
 * Take out the `[projects."<path>"]` tables (Codex's per-directory trust,
 * `trust_level = "trusted"`) whose path `drop` picks. Only a plain table is
 * taken: one with nothing else under that path anywhere in the file (no
 * sub-table, dotted key or inline table), its lines removed whole. The result
 * is parsed again and must equal the original but for those entries; anything
 * else throws, and nothing should be written.
 */
export function removeProjectTables(content: string, drop: (path: string) => boolean): TomlEdit & { removed: string[] } {
  const doc = scan(content);
  const splices: Splice[] = [];
  const removed: string[] = [];
  for (const header of doc.top) {
    if (header.kind !== "header" || header.array || header.path.length !== 2 || header.path[0] !== "projects") continue;
    const path = header.path[1]!;
    if (removed.includes(path) || !drop(path)) continue;
    const prefix = ["projects", path];
    const body = tableBody(doc, header);
    const elsewhere = doc.top.some(
      (st) => st !== header && !body.includes(st) && (startsWith(st.path, prefix) || (st.kind === "keyval" && startsWith(prefix, st.path))),
    );
    if (elsewhere) continue;
    splices.push(removeLines(doc, header.startLine, (body.at(-1) ?? header).endLine, true));
    removed.push(path);
  }
  if (removed.length === 0) return { content, changed: false, removed };
  const next = apply(content, splices);
  const before = parseOrThrow(content, (where) => `config.toml is not valid TOML${where}: secretgate left it untouched.`);
  const after = parseOrThrow(next, (where) => `secretgate's edit of config.toml would not be valid TOML${where}: nothing was written.`);
  const expected = structuredClone(before);
  const projects = expected.projects as Parsed;
  for (const path of removed) delete projects[path];
  if (Object.keys(projects).length === 0) delete expected.projects;
  const none = () => false;
  if (render(expected, [], none) !== render(after, [], none))
    throw new TomlEditError("secretgate's edit of config.toml would change settings it does not own: nothing was written.");
  return { content: next, changed: true, removed };
}

// ---------------------------------------------------------------------------
// The check before anything is written
// ---------------------------------------------------------------------------

type Parsed = Record<string, unknown>;

function parseOrThrow(content: string, what: (where: string) => string): Parsed {
  try {
    return parseToml(content) as Parsed;
  } catch (err) {
    const e = err as { line?: number; column?: number };
    throw new TomlEditError(what(e.line === undefined ? "" : ` (line ${e.line}, column ${e.column})`));
  }
}

// A stable rendering of a parsed value, leaving out what secretgate may change:
// the touched trust entries, features.hooks, and the tables only they made.
function render(value: unknown, path: string[], skip: (path: string[], key: string) => boolean): string {
  if (value instanceof Date) return `D${JSON.stringify(value.toISOString())}`;
  if (Array.isArray(value)) return `[${value.map((v, n) => render(v, [...path, String(n)], skip)).join(",")}]`;
  if (value !== null && typeof value === "object") {
    const parts: string[] = [];
    for (const key of Object.keys(value).sort()) {
      if (skip(path, key)) continue;
      const inner = render((value as Parsed)[key], [...path, key], skip);
      const prunable = (path.length === 0 && (key === "hooks" || key === "features")) || (samePath(path, ["hooks"]) && key === "state");
      if (prunable && inner === "{}") continue;
      parts.push(`${JSON.stringify(key)}:${inner}`);
    }
    return `{${parts.join(",")}}`;
  }
  return typeof value === "number" && Number.isNaN(value) ? "NaN" : `${typeof value}:${String(value)}`;
}

/**
 * The last gate before config.toml is written: `after` must be valid TOML, with
 * no duplicate header or key where secretgate writes (hooks, features), and
 * equal to `before` everywhere but the trust entries in `trustKeys` and the
 * hooks feature gate. Anything else: throw, and nothing is written.
 */
export function assertSafeTomlEdit(before: string, after: string, trustKeys: Iterable<string>): void {
  if (before === after) return;
  const old = parseOrThrow(
    before,
    (where) => `config.toml is not valid TOML${where}: secretgate left it untouched. Fix it (Codex refuses it too), then run the install again.`,
  );
  function refuse(why: string): never {
    throw new TomlEditError(
      `secretgate's edit of config.toml ${why}: nothing was written. Please report it, with the shape (not the values) of your config.toml.`,
    );
  }
  const next = parseOrThrow(
    after,
    (where) =>
      `secretgate's edit of config.toml would not be valid TOML${where}: nothing was written. Please report it, with the shape (not the values) of your config.toml.`,
  );
  let doc: TomlDoc | undefined;
  try {
    doc = scan(after);
  } catch {
    refuse("could not be read back");
  }
  const seen = new Set<string>();
  for (const st of doc.all) {
    if (st.path[0] !== "hooks" && st.path[0] !== "features") continue;
    if (st.kind === "header" && st.array) continue;
    const id = `${st.kind === "header" ? "table" : "key"}:${JSON.stringify(st.path)}`;
    if (seen.has(id)) refuse("would define the same table or key twice");
    seen.add(id);
  }
  const touched = new Set(trustKeys);
  const skip = (path: string[], key: string): boolean =>
    (samePath(path, ["hooks", "state"]) && touched.has(key)) || (samePath(path, FEATURES) && key === "hooks");
  if (render(old, [], skip) !== render(next, [], skip)) refuse("would change settings it does not own");
}
