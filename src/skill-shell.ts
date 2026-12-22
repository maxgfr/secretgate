import { basename, resolve } from "node:path";
import type { SecretgateConfig } from "./config.js";
import { preToolPolicy } from "./hooks/policy.js";
import { exists, sensitivePathMatch } from "./paths.js";
import { analyzeShell } from "./shell-paths.js";

// Does a command a skill runs as it loads print what secretgate guards? A
// tool call that hides what it reads (`f=.env; cat $f`) is caught again on its
// output; here there is no second look, so what a command writes in plain
// sight is followed a little further: a file's name held by a variable or
// printed by `echo`, one opened by an inline script, the environment and its
// credentials by name. A name put together at run time, or a script's own
// file, stays out of reach (see the README).

/** Longer than a shell takes as one argument on Linux: no skill holds such a command, and it is not looked through. */
export const COMMAND_MAX = 256 * 1024;
// Time the whole check may take, well under the hook's own limit.
const CHECK_MS = 10_000;
/** Ways to read one command, by the values its variables may hold. */
const READINGS_MAX = 32;

export type SkillShell = "bash" | "powershell";

/** Would secretgate have masked or withheld the output of this command, had it been a tool call; or does it print a credential no rule may know? */
export function printsGuarded(command: string, cfg: SecretgateConfig, cwd: string, disabled = false, shell: SkillShell = "bash"): boolean {
  if (command.length > COMMAND_MAX) return true;
  if (shell === "powershell") return powershellPrints(command, cfg, cwd, disabled);
  const until = performance.now() + CHECK_MS;
  for (const reading of readings(command)) {
    if (performance.now() > until) return true;
    const decision = preToolPolicy({ kind: "shell", paths: [], command: reading }, cfg, cwd, { disabled });
    if (decision !== undefined && decision.action !== "warn") return true;
    if (!disabled && (scriptReads(reading, cfg, cwd, until) || printsEnvironment(reading, cwd))) return true;
  }
  return false;
}

// ---- What the variables of a command hold, when it says so itself

const LITERAL = String.raw`'[^']*'|"[^"$\x60\\]*"|[^\s;&|<>()$\x60'"\\]+`;
const ASSIGNED = new RegExp(String.raw`(?:^|[\s;&|({])([A-Za-z_]\w*)=(${LITERAL})(?=[\s;&|)}]|$)`, "g");
const READ_IN = new RegExp(String.raw`\bread\s+(?:-r\s+)?([A-Za-z_]\w*)\s*<<<\s*(${LITERAL})`, "g");
const LOOP = new RegExp(String.raw`\bfor\s+([A-Za-z_]\w*)\s+in((?:[ \t]+(?:${LITERAL}))+)[ \t]*(?:;|\n)`, "g");
const ARRAY = new RegExp(String.raw`([A-Za-z_]\w*)=\(\s*((?:${LITERAL})(?:\s+(?:${LITERAL}))*)\s*\)`, "g");
const PRINTED = String.raw`(?:echo(?:\s+-n)?|printf(?:\s+(?:'%s(?:\\n)?'|"%s(?:\\n)?"|%s))?)\s+(${LITERAL})\s*`;
const SUBSTITUTED = [new RegExp(String.raw`\$\(\s*${PRINTED}\)`, "g"), new RegExp(String.raw`\x60\s*${PRINTED}\x60`, "g")];
const DEFAULTED = /\$\{[A-Za-z_]\w*:?[-=]([^}$`'"\s]+)\}/g;

const unquoted = (word: string): string => (/^(['"])[\s\S]*\1$/.test(word) ? word.slice(1, -1) : word);

/** The command as it is written, then with what it prints or assigns in plain sight in its place. */
function readings(command: string): string[] {
  const all = new Set([command]);
  if (!/[$`]/.test(command)) return [command];
  let now = [command];
  // One name held by another, a value printed by a value: a few times over.
  for (let round = 0; round < 4 && now.length > 0; round++) {
    now = [...new Set(now.flatMap(resolved))].filter((text) => !all.has(text)).slice(0, READINGS_MAX);
    for (const text of now) all.add(text);
  }
  return [...all].slice(0, READINGS_MAX * 2);
}

function resolved(command: string): string[] {
  let text = command;
  for (const re of SUBSTITUTED) text = text.replace(re, (_, word: string) => unquoted(word));
  const values = new Map<string, Set<string>>();
  const add = (name: string, word: string): void => {
    const known = values.get(name) ?? new Set<string>();
    if (known.size < READINGS_MAX) known.add(unquoted(word));
    values.set(name, known);
  };
  for (const re of [ASSIGNED, READ_IN]) for (const [, name, word] of text.matchAll(re)) add(name!, word!);
  for (const re of [LOOP, ARRAY])
    for (const [, name, words] of text.matchAll(re)) for (const [word] of words!.matchAll(new RegExp(LITERAL, "g"))) add(name!, word);
  let out = [text];
  for (const [name, known] of values) {
    const used = new RegExp(String.raw`\$(?:${name}(?!\w)|\{${name}(?:[:%#/,^[][^}]*)?\})`, "g");
    out = out.flatMap((t) => (t.search(used) === -1 ? [t] : [...known].map((value) => t.replace(used, () => value))));
    if (out.length > READINGS_MAX) out.length = READINGS_MAX;
  }
  if (DEFAULTED.test(text)) out.push(...out.map((t) => t.replace(DEFAULTED, "$1")));
  DEFAULTED.lastIndex = 0;
  return out;
}

// ---- A script written in the command itself

const INTERPRETER = /^(?:python[0-9.]*|node|nodejs|deno|bun|ruby|perl|php)$/;
const RUNS_TEXT = /\s(?:-[A-Za-z]*[cerpE]|--eval|--print|eval)(?=[\s'"=]|$)|<</;
// What asks about a file without reading it.
const ASKS_ONLY = /\b(?:exists(?:Sync)?|isfile|is_?file|file_exists|access(?:Sync)?|stat(?:Sync)?|File\.exist)\??\s*\(\s*$/;
const ENV_DUMP =
  /(?<!\bin\s)(?:\bprocess\.env\b(?!\s*(?:\.|\[|\?\.))|\bos\.environ\b(?!\s*(?:\.\s*get\b|\[)))|%ENV\b|\bENV\.(?:to_|inspect|each|map|sort)|\bgetenv\(\s*\)/;
const ENV_READ = /(?:\bprocess\.env(?:\?\.|\.|\[\s*\\?['"])|\bos\.environ(?:\.get\(|\[)\s*\\?['"]|\bgetenv\(\s*\\?['"]|\$?ENV[[{]\s*\\?['"]?)(\w+)/g;

function scriptReads(command: string, cfg: SecretgateConfig, cwd: string, until: number): boolean {
  if (!RUNS_TEXT.test(command)) return false;
  if (!analyzeShell(command, { cwd }).commands.some((argv) => argv.some((word) => INTERPRETER.test(basename(word))))) return false;
  if (ENV_DUMP.test(command) || [...command.matchAll(ENV_READ)].some((m) => namesCredential(m[1]!))) return true;
  // Its strings, whichever quotes the shell needed around them.
  const strings = new Set<string>();
  let before = "";
  for (const piece of command.split(/\\?['"`]/)) {
    if (piece.length > 0 && piece.length < 1024 && !/[\n(){};]/.test(piece) && !ASKS_ONLY.test(before)) strings.add(piece.trim());
    before = piece;
  }
  for (const text of strings) if (performance.now() > until || sensitivePathMatch(text, cfg.allowlist, cwd)) return true;
  return false;
}

// ---- The environment

const CREDENTIAL = new Set(
  "PASSWORD PASSWORDS PASSWD PASS PASSPHRASE PWD SECRET SECRETS TOKEN TOKENS KEY KEYS APIKEY APIKEYS CREDENTIAL CREDENTIALS CREDS AUTH PAT DSN".split(" "),
);
// A file's place, a size, a name: said of a credential, not the credential.
const ABOUT = new Set(
  "SOCK SOCKET FILE FILES PATH DIR NAME HOST PORT TTL TYPE METHOD EXPIRY EXPIRES EXPIRATION LENGTH SIZE COUNT MAX MIN LIMIT PUBLIC".split(" "),
);
const STORE_URL = /^(?:\w+_)?(?:DATABASE|DB|REDIS|MONGO|MONGODB|POSTGRES|POSTGRESQL|PG|MYSQL|AMQP|RABBITMQ|SENTRY)_UR[IL]$/;

/** Is a variable of this name one that holds a credential? */
export function namesCredential(name: string): boolean {
  if (/^(?:OLD)?PWD$/.test(name)) return false;
  const words = name
    .replace(/([a-z\d])([A-Z])/g, "$1_$2")
    .toUpperCase()
    .split("_");
  if (STORE_URL.test(words.join("_"))) return true;
  return words.some((w) => CREDENTIAL.has(w)) && !words.some((w) => ABOUT.has(w));
}

// A dump cut down to its names, to a count, or to the lines that hold a plain word.
function narrowed(argv: readonly string[]): boolean {
  const [cmd = "", ...args] = argv;
  if (/^(?:wc|true)$/.test(cmd)) return true;
  if (cmd === "cut") return /^(?:-d=-f1|-f1-d=)$/.test(args.join("").replace(/["']/g, ""));
  if (!/^(?:e|f|z)?grep$|^rg$/.test(cmd)) return false;
  const flags = args.filter((a) => a.startsWith("-"));
  if (flags.some((f) => /^-[a-zA-Z]*[cq]/.test(f) || /^--(?:count|quiet|silent)$/.test(f))) return true;
  if (flags.some((f) => /^-[a-zA-Z]*[vf]/.test(f) || f.startsWith("--invert") || f.startsWith("--file"))) return false;
  const patterns = args.filter((a) => !a.startsWith("-"));
  return patterns.length === 1 && patterns[0]!.split("|").every(plainPattern);
}

// A pattern that keeps variables by a word of their name, and none here that holds a credential.
function plainPattern(pattern: string): boolean {
  const word = /^\\?[\^(]*(\w*[A-Za-z]{3}\w*)[=)]*(?:\.\*)?\$?\\?$/.exec(pattern)?.[1];
  if (word === undefined || namesCredential(word)) return false;
  if (/pass|secret|token|key|cred|auth/i.test(word)) return false;
  return !Object.keys(process.env).some((name) => namesCredential(name) && name.toLowerCase().includes(word.toLowerCase()));
}

const DUMPS: Record<string, (args: string[]) => boolean> = {
  printenv: (args) => args.every((a) => a.startsWith("-")),
  // `env NAME=value command` runs a command; without one it prints the environment.
  env: (args) => args.every((a) => /^(?:-0|-v|--null)$|^[A-Za-z_]\w*=/.test(a)),
  export: (args) => args.every((a) => a === "-p"),
  declare: (args) => args.every((a) => /^-[px]+$/.test(a)),
  typeset: (args) => args.every((a) => /^-[px]+$/.test(a)),
  set: (args) => args.length === 0,
};

const PRINTS_ON = /^(?:cat|tee|base64|base32|rev|xxd|od|hexdump|fold|head|tail|tr|sed|awk|cut|sort|less|more|nl|fmt|column|jq|grep|echo|xargs)$/;
const SHOWN =
  /(?:^|[;&|\n({`]|\b(?:then|do|else)\s|\s-[a-z]*c\s+['"])\s*(?:(?:echo|printf|print)\s|cat\s*<<<)((?:"(?:[^"\\]|\\[\s\S])*"|'[^']*'|[^;&|\n)`"'])*)(\|\s*[\w./-]+)?/g;
const NAMED = /\$\{?([A-Za-z_]\w*)(:?\+)?/g;

function printsEnvironment(command: string, cwd: string): boolean {
  const { commands, commandGroups } = analyzeShell(command, { cwd });
  for (const [i, argv] of commands.entries()) {
    const k = argv.findIndex((w) => !/^[A-Za-z_]\w*=/.test(w) && !/^(?:command|builtin|sudo|exec|time)$/.test(w));
    if (k === -1) continue;
    const name = basename(argv[k]!);
    const args = argv.slice(k + 1);
    if (Object.hasOwn(DUMPS, name) && DUMPS[name]!(args)) {
      // What the same pipeline makes of it.
      let j = i + 1;
      while (j < commands.length && commandGroups[j] === commandGroups[i] && !narrowed(commands[j]!)) j++;
      if (j === commands.length || commandGroups[j] !== commandGroups[i]) return true;
    }
    if (name === "printenv" && args.some((a) => namesCredential(a))) return true;
  }
  // `echo "$NAME"`: by the command's text, since only that names the variable.
  const shown = /\s-[a-z]*c\s/.test(command) ? command : command.replace(/"(?:[^"\\]|\\[\s\S])*"|'[^']*'/g, (s) => (s[0] === "'" ? "''" : s));
  const credentials = (text: string): boolean => [...text.matchAll(NAMED)].some(([, name, instead]) => !instead && holds(name!));
  // A name the command gives a value itself says nothing, unless the value is another credential.
  const given = new Map<string, boolean>();
  const holds = (name: string): boolean => given.get(name) ?? namesCredential(name);
  for (const [, name, value] of shown.matchAll(/(?:^|[\s;&|(])([A-Za-z_]\w*)=("(?:[^"\\]|\\[\s\S])*"|[^\s;&|]*)/g)) given.set(name!, credentials(value!));
  for (const [, args, next] of shown.matchAll(SHOWN)) {
    // To a file, or to a program that takes it (`echo "$TOKEN" | docker login --password-stdin`).
    if (/(?:^|[^<>&\d])>(?!\s*(?:&|\/dev\/(?:stdout|stderr|tty|fd)))/.test(args!)) continue;
    if (next && !PRINTS_ON.test(basename(next.replace(/^\|\s*/, "")))) continue;
    if (credentials(args!)) return true;
  }
  return false;
}

// ---- PowerShell, statement by statement: its grammar is not followed, only what each one names

const PS_READS = /\b(?:Get-Content|gc|cat|type|Select-String|sls|Import-\w+|ConvertFrom-\w+|StreamReader|ReadAll\w*|ReadLines|OpenRead|OpenText|Format-Hex)\b/i;
const PS_LISTS =
  /^\s*(?:if\s*\(\s*|\(\s*|\$\w+\s*=\s*)*(?:Test-Path|Get-ChildItem|gci|dir|ls|Get-Item|gi|Split-Path|Join-Path|Resolve-Path|Remove-Item|rm|del|New-Item|ni|Set-Location|cd|Write-\w+|echo)\b/i;
const PS_DUMP =
  /\b(?:Get-ChildItem|gci|dir|ls|Get-Item|gi|Get-Variable)\s+(?:-(?:Path|LiteralPath)\s+)?["']?env:(?:[\\/]?\*?)["']?(?=\s|$|[|)}])|GetEnvironmentVariables\s*\(/i;
const PS_NAMED = /(?:\$\{?env:|\benv:[\\/]?|GetEnvironmentVariable\s*\(\s*["'])(\w+)/gi;

function powershellPrints(command: string, cfg: SecretgateConfig, cwd: string, disabled: boolean): boolean {
  const guarded = (path: string): boolean => {
    const decision = preToolPolicy({ kind: "read", paths: [path] }, cfg, cwd, { disabled });
    return decision !== undefined && decision.action !== "warn";
  };
  // A project file that cannot be read may have held a scope.
  const whole = preToolPolicy({ kind: "other", paths: [] }, cfg, cwd, { disabled });
  if (whole !== undefined && whole.action !== "warn") return true;
  if (!disabled && (PS_DUMP.test(command) || [...command.matchAll(PS_NAMED)].some((m) => namesCredential(m[1]!)))) return true;
  for (const statement of command.split(/;|\n|&&|\|\|/)) {
    if (PS_LISTS.test(statement) && !PS_READS.test(statement)) continue;
    for (const word of statement.split(/[\s"'(),;{}[\]=|<>`]+/)) {
      const path = word.replaceAll("\\", "/").replace(/^(?:\$\{?\w+\}?\/?|FileSystem::)/i, "");
      if (path === "" || path.startsWith("-") || path.includes("://") || path.length > 1024) continue;
      if (!disabled && sensitivePathMatch(path, cfg.allowlist, cwd)) return true;
      if (/^(?:[A-Za-z]:|~|\.{1,2})?\/|^\.\.?$/.test(path) || exists(resolve(cwd, path))) if (guarded(path)) return true;
    }
  }
  return false;
}
