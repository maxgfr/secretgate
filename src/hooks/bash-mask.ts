import { childInvocation, type Invocation } from "../self.js";

// A Bash call's output, masked before it leaves the shell. A call that fails
// (non-zero exit) gets no PostToolUse its output can be rewritten in, so the
// command itself is rewritten: its stdout and stderr go through
// `secretgate mask-stream` (src/mask-stream.ts), redirected IN THE CALL'S OWN
// SHELL, so `cd` and `export` still carry over to the next call and the exit
// status is the command's own. Plain POSIX shell plus `read -t -u`, which
// bash (3.2 included) and zsh both have:
//
//   - FIFOs in a fresh temp directory: o (stdout), e (stderr), c (shell →
//     masker) and a (masker → shell). The shell opens them read-write first,
//     so no open ever waits and the masker sees no early end of file.
//   - The masker starts detached, in a subshell: it is not one of the shell's
//     jobs, so a bare `wait` in the command does not wait for it. The
//     subshell's own stderr is /dev/null: a masker stopped (below) is not
//     reported there.
//   - The command runs only once the masker says `ready <pid>`. One that
//     does not start (`fail`, or nothing in 10 s) leaves the command
//     unmasked (PostToolUse still sees a successful call), never stuck on a
//     full pipe; a line on stderr says so.
//   - After the command: fds restored, `done` sent, and the shell waits for
//     the masker's answer: `done` (all the command printed is out) or `bg`
//     (it is out, and a job the command left in the background still holds
//     the output: the masker keeps masking the job's output as it comes,
//     until its end). A masker that answers neither within 5 s is stuck: it
//     is stopped, with a notice on stderr — what it still held is lost,
//     never printed raw.
//   - The masker unlinks the FIFOs and removes their directory as soon as
//     it holds them all open (so does the shell, when the masker does not
//     start): nothing is left behind, whatever happens next.
//   - A command that ends the shell itself (`exit 3`, `… || exit 1`) runs
//     the same teardown from an EXIT trap: all it printed is out before the
//     shell is gone. The trap does nothing once the teardown ran. A command
//     that sets its own EXIT trap replaces it.
//   - The command runs in a `{ …; }` group (the current shell: `cd` and
//     `export` still carry over) with the saved stdout and stderr (fds 8 and
//     9) closed, so nothing it starts can write around the masker.
//
// The wrapper itself has no backslash (Claude Code refuses a rewrite that
// doubles them) and keeps the command's text as it is. A command whose end
// cannot be told for sure — an unclosed quote, substitution or heredoc, a
// trailing `&&` or `|` — is left alone, as is one that uses fds 6 and up (by a
// redirection, or by name: `/dev/fd/8`, `/proc/self/fd/9`), duplicates onto
// an fd it does not name plainly (`>&$fd`), and one that replaces the shell
// with `exec <program>` (its output would come after the shell is gone). A
// command that sets `-u` or `-x` keeps working: the wrapper never unsets the
// variables it reads, and traces none of its lines.

let override: Invocation | undefined;

/** Tests: the program the wrapper runs as its masker. */
export function setMaskerInvocation(inv: Invocation | undefined): void {
  override = inv;
}

/** This program, by absolute paths (the pinned copy the hooks run): PATH cannot swap it. */
export function maskerInvocation(): Invocation {
  return override ?? childInvocation();
}

/** Shell-quote an invocation: single quotes only, undefined for a word that holds one. */
export function maskerCommand(inv: Invocation, mode: "rules" | "sensitive" | "withhold" = "rules", values?: readonly string[]): string | undefined {
  // `values`: placeholders of a loaded file's values, masked too (see mask-stream).
  if (values?.some((v) => !/^SECRETGATE_[0-9a-f]{12,16}$/.test(v))) return undefined;
  const words = [inv.file, ...inv.args, "mask-stream", ...(mode === "rules" ? [] : [`--${mode}`]), ...(values?.length ? ["--values", values.join(",")] : [])];
  if (words.some((w) => w.includes("'") || w.includes("\n") || w.includes("\u0000"))) return undefined;
  return words.map((w) => (/^[A-Za-z0-9_./:=+,-]+$/.test(w) ? w : `'${w}'`)).join(" ");
}

// What the wrapper runs, as commands: a permission rule that names one of
// them (Claude Code checks its deny and ask rules against the rewritten
// command, even in bypassPermissions mode) is what makes a call unwrappable
// (see claude-code.ts). Kept small on purpose: no `rm` (the masker removes
// its own directory), no brace or quote the host's checks could read as an
// obfuscated expansion (`"${…}"`, `'{`).
export const WRAPPER_COMMANDS = [
  "mktemp",
  "mkfifo",
  "unlink",
  "rmdir",
  "exec",
  "read",
  "echo",
  "trap",
  "set",
  "unset",
  "true",
  "exit",
  "kill",
  "case",
  "if",
  "for",
  "[",
];

// The wrapper's directory and FIFOs, when the masker did not take them over:
// unlinked one by one (the masker unlinks them itself as soon as it has them open).
const CLEAN = `if [ -n "$__sg_d" ]; then for __sg_f in o e c a; do unlink "$__sg_d/$__sg_f" || true; done; rmdir "$__sg_d" || true; fi 2>/dev/null`;

// Seconds the shell waits for the masker's `done` or `bg`; past them, the
// masker is stopped (no answer at all: one that said `fail` is gone already).
const DONE_WAIT_S = 5;
const STOP_MASKER = `if [ -z "$__sg_x" ] && [ -n "$__sg_p" ]; then kill $__sg_p || true; fi 2>/dev/null`;
const STOPPED_NOTICE = `[secretgate: the output masker did not finish within ${DONE_WAIT_S} s and was stopped, so the end of this output may be missing]`;

// The teardown when the command ends the shell: fds 8 and 9 may be closed
// there (the group closes them), so stdout and stderr go nowhere instead.
// The wrapper's own lines are not traced (`set -x`); its variables are never
// unset, only emptied, so a command that set `-u` reads them all the same.
// (The leading space keeps a quote off the brace.)
const EXIT_TRAP = ` { set +x; } 2>/dev/null; if [ -n "$__sg_d" ]; then exec 1>/dev/null 2>/dev/null; echo done >&6; __sg_x=; read -t ${DONE_WAIT_S} -u 7 __sg_x || true; ${STOP_MASKER}; __sg_d=; fi`;

const UNMASKED_NOTICE =
  "[secretgate: the output masker could not start, so this output was not masked as it was printed: if the command fails, a secret in it is sent as it is]";

const SETUP = (masker: string): string =>
  [
    `if __sg_d=$(mktemp -d -t secretgate-mask.XXXXXX 2>/dev/null) && mkfifo "$__sg_d/o" "$__sg_d/e" "$__sg_d/c" "$__sg_d/a" 2>/dev/null && exec 6<>"$__sg_d/c" 7<>"$__sg_d/a"; then :; else ${CLEAN}; __sg_d=; echo "${UNMASKED_NOTICE}" >&2; fi`,
    `if [ -n "$__sg_d" ]; then exec 8>&1 9>&2 1<>"$__sg_d/o" 2<>"$__sg_d/e"; ( ( ${masker} --wrap "$__sg_d" >&8 2>&9; echo fail >&7 ) </dev/null >/dev/null 2>&1 & ); __sg_x=; __sg_p=; read -t 10 -u 7 __sg_x __sg_p || true; case $__sg_x in ready*) trap '${EXIT_TRAP}' EXIT;; *) exec 1>&8 2>&9 8>&- 9>&- 6>&- 7<&-; ${CLEAN}; __sg_d=; echo "${UNMASKED_NOTICE}" >&2;; esac; fi`,
  ].join("\n");

// After the command: its status kept, tracing (`set -x`) off for the
// wrapper's own lines and back on after them, untraced.
const TEARDOWN = [
  "{ __sg_rc=$?; __sg_xt=; case $- in *x*) __sg_xt=1; set +x;; esac; } 2>/dev/null",
  `if [ -n "$__sg_d" ]; then exec 1>&8 2>&9 8>&- 9>&-; echo done >&6; __sg_x=; read -t ${DONE_WAIT_S} -u 7 __sg_x || true; case $__sg_x in done|bg) ;; *) ${STOP_MASKER}; echo "${STOPPED_NOTICE}" >&2;; esac; exec 6>&- 7<&-; fi`,
  "__sg_d=; unset __sg_x __sg_p __sg_f",
  `if [ -n "$__sg_xt" ]; then unset __sg_xt; { set -x; (exit $__sg_rc); } 2>/dev/null; else unset __sg_xt; (exit $__sg_rc); fi`,
].join("\n");

/**
 * The command with its output routed through `masker` (see maskerCommand), or
 * undefined when it cannot be wrapped safely. The blank line after the
 * command ends a trailing line continuation or comment.
 */
export function wrapBashCommand(command: string, masker: string): string | undefined {
  if (!command.trim() || !wrappable(command)) return undefined;
  return `${SETUP(masker)}\n{\n${command}\n\n} 8>&- 9>&-\n${TEARDOWN}`;
}

/** Already wrapped (a second hook, a resent call): never wrapped twice. */
export function isWrapped(command: string): boolean {
  // (And the form secretgate <= 1.12 wrote.)
  return command.startsWith("if __sg_d=$(mktemp -d ") || command.startsWith("__sg_d=$(mktemp -d ");
}

// ── What can be wrapped ──────────────────────────────────────────────────────

// fds the wrapper uses; a command that redirects them itself, or names them
// (or the copies a shell saves them to, from fd 10 on: bash keeps the closed
// fds 8 and 9 at 10 and 11 while the group runs), is left alone. So is a
// duplication onto any fd but 0 to 5 or `-` (`>&10`, `>&$fd`, `>& file`):
// what it names cannot be told.
const OWN_FDS =
  /(?:^|[^\w$])(?:[6-9]|\d{2,})(?:<>|>>|>&|<&|>|<)|[<>]&(?![0-5](?=$|[\s;&|<>()])|-(?=$|[\s;&|<>()]))|\/dev\/fd\/(?:[6-9]|\d{2,})(?!\d)|\/proc\/[^/\s]*\/fd(?:\/|\b)/;
// `exec <program>`: the shell is replaced, and its output comes after it is gone.
const EXEC_PROGRAM = /(?:^|[;&|(){}\n]|\b(?:then|else|do))[ \t]*exec[ \t]+(?!-*[ \t]*(?:\d*[<>]|$|[;&|\n]))/;

/**
 * Whether the command's end is certain: every quote, `$(…)`, `${…}`,
 * backtick and heredoc it opens is closed, and it does not end on an
 * operator that continues on the next line. A conservative lexer — what it
 * does not follow (`case` inside `$(…)`, `<<` in arithmetic) makes it refuse.
 */
export function wrappable(command: string): boolean {
  if (command.includes("\u0000") || OWN_FDS.test(command) || EXEC_PROGRAM.test(command) || isWrapped(command)) return false;
  type Frame = "'" | '"' | "$'" | "`" | "$(" | "${";
  const stack: Frame[] = [];
  const heredocs: Array<{ delim: string; strip: boolean }> = [];
  const top = (): Frame | undefined => stack[stack.length - 1];
  const n = command.length;
  let i = 0;
  let wordStart = true;
  let lastOp = "";
  const inCode = (): boolean => {
    const t = top();
    return t === undefined || t === "$(" || t === "`";
  };
  while (i < n) {
    const c = command[i]!;
    const t = top();
    if (t === "'") {
      if (c === "'") stack.pop();
      i++;
      continue;
    }
    if (c === "\\") {
      i += 2;
      wordStart = false;
      lastOp = "";
      continue;
    }
    if (t === "$'") {
      if (c === "'") stack.pop();
      i++;
      continue;
    }
    if (c === "\n" && heredocs.length > 0 && inCode()) {
      // Heredoc bodies start on the next line; each ends on its delimiter line.
      i++;
      for (const h of heredocs.splice(0)) {
        for (;;) {
          if (i >= n) return false;
          const end = command.indexOf("\n", i);
          const line = command.slice(i, end === -1 ? n : end);
          i = end === -1 ? n : end + 1;
          if ((h.strip ? line.replace(/^\t+/, "") : line) === h.delim) break;
          if (end === -1) return false;
        }
      }
      wordStart = true;
      lastOp = "";
      continue;
    }
    if (t === '"') {
      if (c === '"') stack.pop();
      else if (c === "`") stack.push("`");
      else if (c === "$" && command[i + 1] === "(") {
        stack.push("$(");
        i++;
      } else if (c === "$" && command[i + 1] === "{") {
        stack.push("${");
        i++;
      }
      i++;
      continue;
    }
    if (t === "${") {
      if (c === "}") stack.pop();
      else if (c === "'") stack.push("'");
      else if (c === '"') stack.push('"');
      else if (c === "`") stack.push("`");
      else if (c === "$" && (command[i + 1] === "(" || command[i + 1] === "{")) {
        stack.push(command[i + 1] === "(" ? "$(" : "${");
        i++;
      }
      i++;
      continue;
    }
    // Code: top level, `$(…)` or backticks.
    if (c === "#" && wordStart) {
      while (i < n && command[i] !== "\n") i++;
      continue;
    }
    if (c === "`") {
      if (t === "`") stack.pop();
      else stack.push("`");
      i++;
      wordStart = false;
      lastOp = "";
      continue;
    }
    if (c === "'") {
      stack.push("'");
      i++;
      wordStart = false;
      lastOp = "";
      continue;
    }
    if (c === '"') {
      stack.push('"');
      i++;
      wordStart = false;
      lastOp = "";
      continue;
    }
    if (c === "$" && command[i + 1] === "'") {
      stack.push("$'");
      i += 2;
      wordStart = false;
      lastOp = "";
      continue;
    }
    if (c === "$" && (command[i + 1] === "(" || command[i + 1] === "{")) {
      stack.push(command[i + 1] === "(" ? "$(" : "${");
      i += 2;
      wordStart = true;
      lastOp = "";
      continue;
    }
    if (t === "$(" && /^case\b/.test(command.slice(i)) && wordStart) return false;
    if (c === "(" && t === "$(") {
      // Nested parentheses inside `$(…)`: counted as their own frame.
      stack.push("$(");
      i++;
      wordStart = true;
      continue;
    }
    if (c === ")" && t === "$(") {
      stack.pop();
      i++;
      wordStart = false;
      lastOp = "";
      continue;
    }
    if (c === "<" && command.startsWith("<<<", i)) {
      // A here-string: one word, no body.
      i += 3;
      wordStart = true;
      lastOp = "";
      continue;
    }
    if (c === "<" && command[i + 1] === "<") {
      const m = /^<<(-?)[ \t]*((?:[^\s;&|<>()'"\\]|'[^']*'|"[^"]*"|\\.)+)/.exec(command.slice(i));
      if (!m) return false;
      const delim = m[2]!.replace(/'([^']*)'|"([^"]*)"|\\(.)/g, (_all, a, b, d) => a ?? b ?? d ?? "");
      if (!delim) return false;
      heredocs.push({ delim, strip: m[1] === "-" });
      i += m[0].length;
      wordStart = false;
      lastOp = "";
      continue;
    }
    if (c === "&" || c === "|" || c === ";") {
      const op = /^(?:&&|\|\||\|&|;;|[&|;])/.exec(command.slice(i))![0];
      lastOp = op;
      i += op.length;
      wordStart = true;
      continue;
    }
    if (c === " " || c === "\t" || c === "\n" || c === "(" || c === ")" || c === "<" || c === ">") {
      // A line break ends a pipeline only when no operator asks for more.
      if (c === "\n" && lastOp !== "&&" && lastOp !== "||" && lastOp !== "|" && lastOp !== "|&") lastOp = "";
      i++;
      wordStart = true;
      continue;
    }
    i++;
    wordStart = false;
    lastOp = "";
  }
  return stack.length === 0 && heredocs.length === 0 && lastOp !== "&&" && lastOp !== "||" && lastOp !== "|" && lastOp !== "|&";
}

// ── Tool input ───────────────────────────────────────────────────────────────

const SHELLS = /^(?:\/(?:usr\/)?(?:local\/)?bin\/)?(?:ba|z)?sh$/;

/**
 * A shell tool's input with its command wrapped: Claude Code's and Codex's
 * `command` string, Codex's `cmd`, and the argv `[bash|zsh|sh, -c|-lc, script]`.
 * Undefined when there is nothing to wrap, or no safe way to.
 */
export function wrapShellInput(toolInput: unknown, wrap: (command: string) => string | undefined): Record<string, unknown> | undefined {
  if (!toolInput || typeof toolInput !== "object" || Array.isArray(toolInput)) return undefined;
  const input = toolInput as Record<string, unknown>;
  for (const key of ["command", "cmd"]) {
    const v = input[key];
    if (typeof v === "string") {
      const wrapped = wrap(v);
      return wrapped === undefined ? undefined : { ...input, [key]: wrapped };
    }
    if (Array.isArray(v)) {
      const [bin, flag, script, ...rest] = v;
      if (rest.length > 0 || typeof bin !== "string" || !SHELLS.test(bin) || !/^-l?c$/.test(String(flag)) || typeof script !== "string") return undefined;
      const wrapped = wrap(script);
      return wrapped === undefined ? undefined : { ...input, [key]: [bin, flag, wrapped] };
    }
  }
  return undefined;
}
