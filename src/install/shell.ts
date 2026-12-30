import { spawnSync } from "node:child_process";
import { closeSync, existsSync, fstatSync, lstatSync, mkdirSync, openSync, readFileSync, rmSync } from "node:fs";
import { homedir } from "node:os";
import { basename, isAbsolute, join, resolve } from "node:path";
import { rewriteFileAtomic, writeFileAtomic } from "../fs-atomic.js";
import {
  currentContext,
  findBun,
  type Invocation,
  pinSelf,
  pinnedBinaryPath,
  pinnedBundlePath,
  runningInvocation,
  selfForm,
  selfInvocation,
  trustedExecutable,
  trustedRuntime,
} from "../self.js";
import { defaultVaultHome } from "../vault/vault.js";

export type Shell = "zsh" | "bash";

export function loginShell(): Shell | undefined {
  const name = basename(process.env.SHELL || "bash");
  return name === "bash" || name === "zsh" ? name : undefined;
}

export function rcPath(shell: Shell): string {
  return join(shell === "zsh" ? process.env.ZDOTDIR || homedir() : homedir(), shell === "zsh" ? ".zshrc" : ".bashrc");
}

function quote(word: string): string {
  return "'" + word.replaceAll("'", "'\\''") + "'";
}

function prefix(inv: Invocation): string {
  return [inv.file, ...inv.args].map(quote).join(" ");
}

function invocations(fallback: Invocation): Invocation[] {
  const binary = pinnedBinaryPath(defaultVaultHome());
  const bundle = pinnedBundlePath(defaultVaultHome());
  const bun = findBun();
  return [...(existsSync(binary) ? [{ file: binary, args: [] }] : []), ...(bun && existsSync(bundle) ? [{ file: bun, args: [bundle] }] : []), fallback];
}

export function shellInvocation(fallback: Invocation): Invocation {
  return invocations(fallback)[0]!;
}

// Parse only literal words. This is not a shell evaluator: substitutions,
// operators, globbing and other shell syntax are deliberately unsupported.
function words(text: string): string[] | undefined {
  const result: string[] = [];
  let word = "";
  let active = false;
  let quoted = "";
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;

    if (ch === "\\" && quoted !== "'") {
      const next = text[++i];
      if (!next) return undefined;
      word += quoted === '"' && !/["\\$`]/.test(next) ? "\\" + next : next;
      active = true;
    } else if (quoted) {
      if (ch === quoted) quoted = "";
      else if (quoted === '"' && /[$`]/.test(ch)) return undefined;
      else word += ch;
    } else if (ch === "'" || ch === '"') {
      quoted = ch;
      active = true;
    } else if (/[;|&<>$`()*?[\]{}~!#\r\n]/.test(ch)) return undefined;
    else if (/\s/.test(ch)) {
      if (active) result.push(word);
      word = "";
      active = false;
    } else {
      word += ch;
      active = true;
    }
  }
  if (quoted) return undefined;
  if (active) result.push(word);
  return result;
}

// Words that are the shell's own, not a program `secretgate run` could start.
const SHELL_WORDS = new Set(["noglob", "nocorrect", "command", "builtin", "exec", "eval", "time", "-"]);

export function aliasWords(shell: Shell, alias: string): string | undefined {
  // Bash 3.2 prints alias name='value' (with shell-escaped single quotes).
  const raw = shell === "bash" ? words(alias.replace(/^alias [A-Za-z]+=/, "")) : [alias];
  if (raw?.length !== 1) return undefined;
  const argv = words(raw[0]!);
  if (!argv?.length) return undefined;
  const assignments = argv.findIndex((word) => !/^[A-Za-z_][A-Za-z0-9_]*=/.test(word));
  if (assignments < 0 || SHELL_WORDS.has(argv[assignments]!)) return undefined;
  // `SECRETGATE_DISABLE=1 claude` asks for the command without secretgate, and `run` takes no such name.
  if (argv.slice(0, assignments).some((word) => word.startsWith("SECRETGATE_"))) return undefined;
  return [...argv.slice(0, assignments).flatMap((assignment) => ["--env", assignment]), "--", ...argv.slice(assignments)].map(quote).join(" ");
}

export function shellInit(shell: Shell): string {
  // Generate from the program that actually answered shell-init. In
  // particular, do not let an older pinned binary override a fresh bundle.
  const form = selfForm(currentContext().modulePath);
  const invocation = form === "dev" ? shellInvocation(selfInvocation()) : runningInvocation();
  if (form === "bundle") {
    const runtime = trustedRuntime(invocation.file);
    if (!runtime) throw new Error("untrusted shell runtime");
    invocation.file = runtime;
  }
  const inv = prefix(invocation);
  const run = inv + " run";
  // Once the program is gone (`uninstall --purge`, a Homebrew upgrade), a
  // shell already open still has the wrappers: they run the command itself.
  const files = [invocation.file, ...invocation.args].filter((f) => isAbsolute(f));
  const present = files.length > 0 ? files.map((f) => `[ -e ${quote(f)} ]`).join(" && ") : "true";
  const capture = shell === "zsh" ? `  _sg_target=\${aliases[$1]-}\n` : '  _sg_target=$(alias "$1" 2>/dev/null) || _sg_target=""\n';
  const functionCheck = shell === "zsh" ? "(( $+functions[$1] ))" : 'declare -F "$1" >/dev/null';
  return (
    // The command as the wrapper would have run it (`--env A=b -- cmd args`), without secretgate.
    "_secretgate_direct() {\n" +
    "  printf 'secretgate is no longer installed: running the command without it (open a new shell to drop its wrapper)\\n' >&2\n" +
    '  ( while [ "$1" = "--env" ]; do export "$2"; shift 2; done; [ "$1" = "--" ] && shift; command "$@" )\n' +
    "}\n" +
    // Whether what an alias runs (`<name> --env A=b -- cmd args`) is a program:
    // another alias or a function only the shell itself can run.
    "_secretgate_program() {\n" +
    '  local _sg_name="$1"; shift\n' +
    '  while [ "$1" = "--env" ]; do shift 2; done; shift\n' +
    '  if [ "$1" != "$_sg_name" ] && alias "$1" >/dev/null 2>&1; then return 1; fi\n' +
    `  if ${functionCheck}; then return 1; fi\n` +
    `  [ -n "$(${shell === "zsh" ? "whence -p" : "type -P"} "$1")" ]\n` +
    "}\n" +
    "_secretgate_wrap() {\n" +
    '  local _sg_target="" _sg_words=""\n' +
    '  command -v "$1" >/dev/null 2>&1 || return 0\n' +
    capture +
    '  if [ -z "$_sg_target" ]; then\n' +
    `    ${functionCheck} && return 0\n` +
    "    _sg_words='-- '$1\n" +
    "  else\n" +
    `    if ! _sg_words=$(${inv} shell-alias ${shell} "$_sg_target") || ! eval "_secretgate_program $1 $_sg_words"; then\n` +
    '      printf "secretgate: complex alias for %s left unchanged; paste firewall not wired for it\\n" "$1" >&2\n' +
    "      return 0\n" +
    "    fi\n" +
    '    unalias "$1"\n' +
    "  fi\n" +
    // Only the fixed function name and individually quoted, parsed words
    // reach eval; the original alias text never does.
    '  eval "$1() { "' +
    quote(`if ${present}; then ${run}`) +
    ' " $_sg_words \\"\\$@\\"; else _secretgate_direct $_sg_words \\"\\$@\\"; fi; }"\n' +
    "}\n" +
    "_secretgate_wrap claude\n_secretgate_wrap codex\n_secretgate_wrap opencode\nunset -f _secretgate_wrap _secretgate_program\n"
  );
}

const START = "# >>> secretgate shell >>>";
const END = "# <<< secretgate shell <<<";
// Only claim a separator that we added to an rc without a final newline.
const SEPARATOR_NOTE = "# secretgate: preceding newline added by installer";
const BLOCK = /(^|\n)# >>> secretgate shell >>>\r?\n([\s\S]*?)^# <<< secretgate shell <<<\r?(?:\n|$)/gm;

function withoutBlock(text: string): string {
  const starts = text.split(START).length - 1;
  const ends = text.split(END).length - 1;
  if (starts !== ends || starts > 1 || (starts && !new RegExp(BLOCK.source, "m").test(text))) {
    throw new Error("unmatched or multiple secretgate shell markers; repair the rc file manually");
  }
  return text.replace(BLOCK, (match: string, separator: string, body: string, offset: number) =>
    body.startsWith(SEPARATOR_NOTE + "\n") && offset + match.length === text.length ? "" : separator,
  );
}

interface RcSnapshot {
  text: string;
  mtime?: number;
  size?: number;
  ino?: number;
  dev?: number;
}

function snapshotRc(path: string): RcSnapshot {
  try {
    const fd = openSync(path, "r");
    try {
      const { mtimeMs: mtime, size, ino, dev } = fstatSync(fd);
      return { text: readFileSync(fd).toString("latin1"), mtime, size, ino, dev };
    } finally {
      closeSync(fd);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      if (lstatSync(path, { throwIfNoEntry: false })?.isSymbolicLink()) throw new Error("dangling rc symlink; repair the target before installing");
      return { text: "" };
    }
    throw err;
  }
}

function readRc(path: string): string {
  return snapshotRc(path).text;
}

function sameRc(a: RcSnapshot, b: RcSnapshot): boolean {
  return a.text === b.text && a.mtime === b.mtime && a.size === b.size && a.ino === b.ino && a.dev === b.dev;
}

function rewriteRc(path: string, original: RcSnapshot, next: string): void {
  rewriteFileAtomic(path, Buffer.from(next, "latin1"), 0o644, () => {
    // Check after staging the temporary file, immediately before rename.
    // Without locks, an edit between this snapshot and rename can still race.
    if (!sameRc(original, snapshotRc(path))) throw new Error("rc file changed concurrently; no changes written, retry");
  });
}

export function shellWired(path: string): boolean {
  const text = readRc(path);
  return withoutBlock(text) !== text;
}

export function installShell(shell: Shell, path: string): boolean {
  let original = snapshotRc(path);
  withoutBlock(original.text);
  const pinned = pinSelf();
  const form = selfForm(currentContext().modulePath);
  const bun = process.versions.bun ? trustedRuntime(process.execPath) : findBun();
  const candidates =
    form === "dev" ? invocations(pinned).filter((inv) => inv !== pinned) : form === "bundle" ? (bun ? [{ file: bun, args: pinned.args }] : []) : [pinned];
  const inv = candidates.find((candidate) => {
    const runtime = trustedExecutable(candidate.file);
    if (!runtime) return false;
    const result = spawnSync(runtime, [...candidate.args, "shell-init", "zsh"], { encoding: "utf8", timeout: 5000 });
    return (
      result.status === 0 &&
      result.stdout.includes("_secretgate_wrap() {") &&
      result.stdout.includes("_secretgate_wrap claude") &&
      result.stdout.includes("run")
    );
  });
  if (!inv) throw new Error("no Bun-capable secretgate program supports shell-init");
  for (let attempt = 0; attempt < 2; attempt++) {
    const rest = withoutBlock(original.text);
    const separator = rest && !rest.endsWith("\n");
    const next =
      rest +
      (separator ? "\n" : "") +
      START +
      "\n" +
      (separator ? SEPARATOR_NOTE + "\n" : "") +
      'eval "$(' +
      Buffer.from(prefix(inv), "utf8").toString("latin1") +
      " shell-init " +
      shell +
      ')"\n' +
      END +
      "\n";
    const latest = snapshotRc(path);
    if (!sameRc(original, latest)) {
      original = latest;
      continue;
    }
    // On record before the block is in the file: a run killed in between
    // leaves a name too many, never a block uninstall does not know of.
    const known = installedRcPaths().includes(resolve(path));
    if (!known) recordRc(path, true);
    if (next === original.text) return false;
    try {
      rewriteRc(path, original, next);
    } catch (err) {
      if (!known) recordRc(path, false);
      throw err;
    }
    return true;
  }
  throw new Error("rc file changed concurrently; no changes written, retry installation");
}

export function uninstallShell(path: string): boolean {
  const original = snapshotRc(path);
  const next = withoutBlock(original.text);
  if (next === original.text) {
    if (installedRcPaths().includes(resolve(path))) recordRc(path, false);
    return false;
  }
  rewriteRc(path, original, next);
  recordRc(path, false);
  return true;
}

const rcState = () => join(defaultVaultHome(), "shell-rc.json");
export function installedRcPaths(): string[] {
  try {
    const data: unknown = JSON.parse(readFileSync(rcState(), "utf8"));
    return Array.isArray(data) ? data.filter((p): p is string => typeof p === "string") : [];
  } catch {
    return [];
  }
}
function recordRc(path: string, installed: boolean): void {
  // No home, nothing to forget: never make one again to say so (an
  // `uninstall --purge` may be removing it, or have removed it already).
  const home = defaultVaultHome();
  if (!existsSync(home) && (!installed || existsSync(`${home.replace(/[\\/]+$/, "")}.uninstalling`))) return;
  const paths = new Set(installedRcPaths());
  if (installed) paths.add(resolve(path));
  else paths.delete(resolve(path));
  mkdirSync(home, { recursive: true, mode: 0o700 });
  if (paths.size === 0) rmSync(rcState(), { force: true });
  else writeFileAtomic(rcState(), JSON.stringify([...paths]), 0o600);
}
