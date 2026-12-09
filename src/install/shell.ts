import { accessSync, constants, existsSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { basename, delimiter, join } from "node:path";
import { rewriteFileAtomic } from "../fs-atomic.js";
import { type Invocation, pinSelf, pinnedBinaryPath, pinnedBundlePath, selfInvocation } from "../self.js";
import { defaultVaultHome } from "../vault/vault.js";

export type Shell = "zsh" | "bash";

export function loginShell(): Shell | undefined {
  const name = basename(process.env.SHELL || "bash");
  return name === "bash" || name === "zsh" ? name : undefined;
}

export function rcPath(shell: Shell): string {
  return join(homedir(), shell === "zsh" ? ".zshrc" : ".bashrc");
}

function quote(word: string): string {
  return "'" + word.replaceAll("'", "'\\''") + "'";
}

function prefix(inv: Invocation): string {
  return [inv.file, ...inv.args].map(quote).join(" ");
}

export function shellInvocation(fallback: Invocation): Invocation {
  const binary = pinnedBinaryPath(defaultVaultHome());
  if (existsSync(binary)) return { file: binary, args: [] };
  const bundle = pinnedBundlePath(defaultVaultHome());
  if (existsSync(bundle)) {
    for (const dir of (process.env.PATH ?? "").split(delimiter)) {
      try {
        const candidate = join(dir, "bun");
        accessSync(candidate, constants.X_OK);
        if (statSync(candidate).isFile()) return { file: "bun", args: [bundle] };
      } catch {
        // Not an executable on PATH.
      }
    }
  }
  return fallback;
}

export function shellInit(shell: Shell): string {
  const run = prefix(shellInvocation(selfInvocation())) + " run --";
  // The alias is shell syntax owned by the user. Put its words in an array so
  // arguments stay separate, and a wrapper cannot turn into a pipeline.
  // Bash 3.2 (macOS) has no BASH_ALIASES; alias prints a quoted assignment.
  const capture =
    shell === "zsh" ? `  _sg_target=\${aliases[$1]-}\n` : `  if _sg_alias=$(alias "$1" 2>/dev/null); then\n    eval "_sg_target=\${_sg_alias#*=}"\n  fi\n`;
  const functionCheck = shell === "zsh" ? "(( $+functions[$1] ))" : 'declare -F "$1" >/dev/null';
  return (
    "_secretgate_wrap() {\n" +
    '  local _sg_target="" _sg_alias=""\n' +
    '  command -v "$1" >/dev/null 2>&1 || return 0\n' +
    capture +
    '  if [ -z "$_sg_target" ]; then\n' +
    `    ${functionCheck} && return 0\n` +
    "    _sg_target=$1\n" +
    "  else\n" +
    '    unalias "$1"\n' +
    "  fi\n" +
    '  if ! eval "$1() { local -a _sg_words; _sg_words=( $_sg_target ); "' +
    quote(run + ` "\${_sg_words[@]}" "$@"; }`) +
    "; then\n" +
    '    alias "$1=$_sg_target"\n' +
    "  fi\n" +
    "}\n" +
    "_secretgate_wrap claude\n_secretgate_wrap codex\n_secretgate_wrap opencode\nunset -f _secretgate_wrap\n"
  );
}

const START = "# >>> secretgate shell >>>";
const END = "# <<< secretgate shell <<<";
// Only claim a separator that we added to an rc without a final newline.
const SEPARATOR_NOTE = "# secretgate: preceding newline added by installer";
const BLOCK = /(^|\n)# >>> secretgate shell >>>\r?\n([\s\S]*?)^# <<< secretgate shell <<<\r?(?:\n|$)/gm;

function withoutBlock(text: string): string {
  return text.replace(BLOCK, (match: string, separator: string, body: string, offset: number) =>
    body.startsWith(SEPARATOR_NOTE + "\n") && offset + match.length === text.length ? "" : separator,
  );
}

function readRc(path: string): string {
  try {
    return readFileSync(path, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return "";
    throw err;
  }
}

export function shellWired(path: string): boolean {
  const text = readRc(path);
  return withoutBlock(text) !== text;
}

export function installShell(shell: Shell, path: string): boolean {
  const original = readRc(path);
  const rest = withoutBlock(original);
  const inv = shellInvocation(pinSelf());
  const separator = rest && !rest.endsWith("\n");
  const next =
    rest +
    (separator ? "\n" : "") +
    START +
    "\n" +
    (separator ? SEPARATOR_NOTE + "\n" : "") +
    'eval "$(' +
    prefix(inv) +
    " shell-init " +
    shell +
    ')"\n' +
    END +
    "\n";
  if (next === original) return false;
  rewriteFileAtomic(path, next);
  return true;
}

export function uninstallShell(path: string): boolean {
  const original = readRc(path);
  const next = withoutBlock(original);
  if (next === original) return false;
  rewriteFileAtomic(path, next);
  return true;
}
