import { readFileSync, statSync } from "node:fs";
import { basename, isAbsolute, join, relative, resolve } from "node:path";
import type { SecretgateConfig } from "../config.js";
import {
  CheckLateError,
  canonical,
  expandHome,
  isDirectory,
  sensitiveFileBelow,
  sensitivePathMatch,
  sensitiveShellRead,
  TREE_LIMIT,
  VAULT_HIT,
  walkReaches,
  withPathCache,
} from "../paths.js";
import { maskSensitiveText, SENSITIVE_LATE_NOTICE } from "../redact.js";
import { isPolicyFile, mayModify, toolCallScopeViolation } from "../scope.js";
import { Vault } from "../vault/vault.js";
import { analyzeShell, type PathRef, type ShellAnalysis, secretgateInvocation } from "../shell-paths.js";
import type { NormalizedToolCall } from "./tool-call.js";
import { isSensitiveCopy, restoredValuesIn, sensitiveCopyBelow, withoutRecording } from "./tool-decisions.js";

// What happens to a tool call's OUTPUT, decided before the call runs, for
// every host. secretgate never stops the agent: the call always runs, and the
// decision is applied to what it returns (see tool-decisions.ts).
//   1. an unusable .secretgate.json: the output is masked as sensitive (it
//      may have held a scope);
//   2. the project scope (stays on while secretgate is disabled — a pause
//      switches off secret scanning, not the boundary the repository
//      declared): a read, search or command's output is withheld; a write
//      cannot be undone by withholding its output, so the user is warned;
//   3. tamper guard: switching secretgate off or rewriting its wiring is the
//      user's call, so the user is warned — while paused too, or the agent
//      could finish the job a pause started;
//   4. a sensitive path (.env, keys…), or a file one was copied to: the
//      output is masked as sensitive (every value in it) — withheld for
//      secretgate's own vault —, skipped while paused.
// A shell command whose output is masked or withheld for what it reads
// carries that to what it writes (`cp .env notes.txt`, `cat .env > x`): the
// destinations are recorded (`carries`), and a later read of one is masked.
// When several apply, the most protective wins. A shell command is analysed
// once, for all of them. Placeholder restore runs after this, in the host adapter.

export interface PreDecision {
  action: "mask-output" | "withhold-output" | "warn";
  reason: string;
  /** files the call writes what it read to (canonical): recorded as sensitive copies (with `values`: as holding those values), never saved with the decision */
  carries?: string[];
  /** mask-output only: the call loads a sensitive file into its environment
   *  (`source .env`), and prints none of it as such: its output is masked
   *  for these values (their placeholders, recorded in the vault) and by the
   *  rules, not every value in it. */
  values?: string[];
}

const RANK: Record<PreDecision["action"], number> = { warn: 0, "mask-output": 1, "withhold-output": 2 };

/** The most protective of several decisions (withhold > mask > warn), with every reason: a warning is not lost to a stronger action. */
export function strongest(decisions: ReadonlyArray<PreDecision | undefined>): PreDecision | undefined {
  const all = decisions.filter((d): d is PreDecision => d !== undefined).sort((a, b) => RANK[b.action] - RANK[a.action]);
  if (all.length === 0) return undefined;
  const top = all.filter((d) => d.action === all[0]!.action);
  // Masked for some values only when every mask asks for no more.
  const values = top.every((d) => d.values !== undefined) ? [...new Set(top.flatMap((d) => d.values ?? []))] : undefined;
  return { action: all[0]!.action, reason: all.map((d) => d.reason).join(" "), ...(values && all[0]!.action === "mask-output" ? { values } : {}) };
}

function touchesOnly(call: NormalizedToolCall, file: string, cwd: string): boolean {
  if (call.kind !== "read" && call.kind !== "write" && call.kind !== "patch") return false;
  return call.paths.length > 0 && call.paths.every((p) => canonical(resolve(cwd, expandHome(p))) === canonical(file));
}

// Subcommands that change what secretgate protects. `verifier status` (and a
// bare `verifier`) only reads; switching the verifier on or off, or
// downloading its files, is the user's decision.
const GUARDED = new Set(["disable", "allow", "uninstall", "trust", "vault clear", "verifier on", "verifier off", "verifier fetch"]);

function tamperReason(call: NormalizedToolCall, cwd: string, analysis: ShellAnalysis | undefined): string | undefined {
  if (analysis) {
    // Judged on argv after quote removal: `secretgate 'disable'` is caught,
    // `git commit -m "document secretgate disable"` is not a disable.
    for (const argv of analysis.commands) {
      const verb = secretgateInvocation(argv);
      if (verb && GUARDED.has(verb.replace(/^\?/, ""))) {
        return verb.startsWith("?")
          ? `this runs a program named by a variable with \`${verb.slice(1)}\` — it may be secretgate, and changing what secretgate protects is your call, not the agent's`
          : `this runs \`secretgate ${verb}\`, which changes what secretgate protects — that is your call, not the agent's`;
      }
    }
    for (const ref of analysis.refs) {
      if (ref.kind !== "list" && mayModify(ref) && isPolicyFile(canonical(ref.path), cwd))
        return `this command may change '${ref.raw}', which configures secretgate or its hooks`;
    }
    return undefined;
  }
  if (call.kind === "write" || call.kind === "patch") {
    for (const p of call.paths)
      if (isPolicyFile(canonical(resolve(cwd, expandHome(p))), cwd)) return `this edits '${p}', which configures secretgate or its hooks`;
  }
  return undefined;
}

// A search pattern that names sensitive files (`Grep {glob: ".env*"}`).
// Probed inside the searched directory, so a fixtures tree stays searchable.
function patternLooksSensitive(pattern: string, root: string, allowlist: SecretgateConfig["allowlist"], cwd: string): string | undefined {
  const name = basename(pattern);
  for (const probe of [name.replace(/[*?]/g, ""), name.replace(/[*?]/g, "x")]) {
    if (probe && sensitivePathMatch(resolve(cwd, expandHome(root), probe), allowlist, cwd)) return pattern;
  }
  return undefined;
}

// What Claude Code's Grep (ripgrep) walks: hidden files too (it may pass
// --hidden), not what a .gitignore leaves out.
const GREP_WALK = { hidden: true, ignore: true, include: [], exclude: [], excludeDir: [] };

function sensitiveDecision(call: NormalizedToolCall, cfg: SecretgateConfig, cwd: string, analysis: ShellAnalysis | undefined): PreDecision | undefined {
  const copied = (target: string): PreDecision => ({
    action: "mask-output",
    reason: `secretgate: '${target}' holds a copy of a sensitive file; every value in its output is masked before it reaches the model.`,
  });
  const copyOf = (p: string): boolean => isSensitiveCopy(canonical(resolve(cwd, expandHome(p))));
  const deny = (target: string, hit: string): PreDecision =>
    hit === VAULT_HIT
      ? { action: "withhold-output", reason: `secretgate: '${target}' is secretgate's vault; its content is withheld from the model.` }
      : {
          action: "mask-output",
          reason: `secretgate: '${target}' looks sensitive (${hit}); every value in its output is masked before it reaches the model. If the agent needs a value from it, reference it as an env var instead — or allow the file with \`secretgate allow --path '${target}'\`.`,
        };
  const masked = (reason: string): PreDecision => ({ action: "mask-output", reason });
  switch (call.kind) {
    case "read":
    case "other": {
      // secretgate's own vault (and its key) maps every placeholder back to its
      // value: nothing of it is the model's to read, masked or not, whatever
      // else the call reads.
      const hits = call.paths.map((p) => ({ p, hit: sensitivePathMatch(p, cfg.allowlist, cwd) }));
      const found = hits.find((h) => h.hit === VAULT_HIT) ?? hits.find((h) => h.hit);
      if (found?.hit) return deny(found.p, found.hit);
      for (const p of call.paths) if (copyOf(p)) return copied(p);
      for (const p of call.paths) {
        const values = restoredValuesIn(canonical(resolve(cwd, expandHome(p))));
        if (values) return restoredInto(p, values);
      }
      return undefined;
    }
    case "search": {
      // Glob lists names; only a content search (Grep) can print a file.
      if (!call.content) return undefined;
      for (const p of call.paths) {
        // A sensitive directory itself counts: `**/.ssh/**` matches `~/.ssh`.
        const hit = sensitivePathMatch(p, cfg.allowlist, cwd);
        if (hit) return deny(p, hit);
      }
      const pattern = call.pattern ? patternLooksSensitive(call.pattern, call.searchRoot ?? ".", cfg.allowlist, cwd) : undefined;
      if (pattern) return deny(pattern, "search pattern naming sensitive files");
      // Its file filter (`glob`), by name only: one with a directory in it filters nothing here.
      const name = call.pattern && !/[/\\]/.test(call.pattern) ? call.pattern : undefined;
      const walk = name ? { ...GREP_WALK, include: [name] } : GREP_WALK;
      for (const p of call.paths.length > 0 ? call.paths : [call.searchRoot ?? "."]) {
        const abs = canonical(resolve(cwd, expandHome(p)));
        if (isSensitiveCopy(abs)) return copied(p);
        if (!isDirectory(abs)) continue;
        // A sensitive file the search reaches (Grep: hidden files too, not what a .gitignore leaves out).
        const original = sensitiveFileBelow(abs, walk, cfg.allowlist, cwd);
        if (original === "overflow")
          return masked(
            `secretgate: this search reads every file under '${p}', too many to check for sensitive ones (over ${TREE_LIMIT}), so every value in its output is masked. Narrow it to a subdirectory or a file pattern.`,
          );
        if (original)
          return sensitivePathMatch(original, cfg.allowlist, cwd) === VAULT_HIT
            ? deny(relative(cwd, original) || original, VAULT_HIT)
            : masked(
                `secretgate: this search reads everything under '${p}', including '${relative(cwd, original) || original}', which looks sensitive, so every value in its output is masked — narrow the search, or exclude that file.`,
              );
        // A copy the search reaches.
        const below = sensitiveCopyBelow(abs, (copy) => walkReaches(abs, copy, walk));
        if (below) return copied(relative(cwd, below) || below);
      }
      return undefined;
    }
    case "shell": {
      if (!analysis) return undefined;
      const base = shellCwd(call, cwd);
      const hit = sensitiveShellRead(analysis, cfg.allowlist, base);
      if (!hit) return copiedShellRead(analysis, base);
      if (hit.vault) return deny(hit.raw, VAULT_HIT);
      if (hit.tooMany)
        return masked(
          `secretgate: this command reads every file under '${hit.raw}', too many to check for sensitive ones (over ${TREE_LIMIT}), so every value in its output is masked. Narrow it to a subdirectory, or exclude what it does not need.`,
        );
      if (hit.below)
        return sensitivePathMatch(hit.below, cfg.allowlist, base) === VAULT_HIT
          ? deny(hit.raw, VAULT_HIT)
          : masked(
              `secretgate: this command reads everything under '${hit.raw}', including '${relative(base, hit.below) || hit.below}', which looks sensitive, so every value in its output is masked — narrow the command, or exclude that file.`,
            );
      const sender = analysis.commands.map((argv) => basename(argv[0] ?? "")).find((c) => NETWORK_SENDERS.has(c));
      return masked(
        `secretgate: this command reads '${hit.raw}', which looks sensitive, so every value in its output is masked.${sender ? ` It may also send that file off this machine (${sender}): secretgate masks what comes back, and cannot stop what goes.` : ""}`,
      );
    }
    default:
      return undefined;
  }
}

// Programs that can send a file they read to another machine.
const NETWORK_SENDERS = new Set([
  "curl",
  "wget",
  "scp",
  "sftp",
  "rsync",
  "ftp",
  "nc",
  "ncat",
  "netcat",
  "socat",
  "ssh",
  "http",
  "https",
  "xh",
  "rclone",
  "aws",
  "gsutil",
]);

// A read of a file a write restored some of a sensitive file's values into:
// those values are masked in its output, its own lines left as they are.
const restoredInto = (target: string, values: string[]): PreDecision => ({
  action: "mask-output",
  reason: `secretgate: '${target}' holds values restored from a sensitive file; they are masked wherever they show up in its output.`,
  values,
});

// A shell read of a file a sensitive one was copied to.
function copiedShellRead(analysis: ShellAnalysis, base: string): PreDecision | undefined {
  const restored: PreDecision[] = [];
  for (const [path, ref] of eachPath(analysis.refs.filter(readsContent), base)) {
    const values = restoredValuesIn(path);
    if (values) restored.push(restoredInto(ref.raw, values));
  }
  return copiedRead(analysis, base) ?? strongest(restored);
}

// These references, each path once (canonical), but for the walks, which differ below one directory.
function eachPath(refs: readonly PathRef[], base: string): Array<[string, PathRef]> {
  const seen = new Set<string>();
  return refs.flatMap((ref): Array<[string, PathRef]> => {
    const path = canonical(resolve(base, ref.path));
    if (!ref.walk && seen.has(path)) return [];
    if (!ref.walk) seen.add(path);
    return [[path, ref]];
  });
}

function copiedRead(analysis: ShellAnalysis, base: string): PreDecision | undefined {
  for (const [abs, ref] of eachPath(analysis.refs.filter(readsContent), base)) {
    const walk = ref.walk;
    const below = walk && isDirectory(abs) ? sensitiveCopyBelow(abs, (copy) => walkReaches(abs, copy, walk)) : undefined;
    if (isSensitiveCopy(abs) || below)
      return {
        action: "mask-output",
        reason: `secretgate: this command reads '${below ? relative(base, below) || below : ref.raw}', which holds a copy of a sensitive file, so every value in its output is masked.`,
      };
  }
  return undefined;
}

// What the shell analysis puts for a part of a word it cannot know (`$X`, `$(…)`).
const DYN = "\u0000";

// Archivers and copiers whose output the analysis does not follow: the words
// they write to (the archive, the destination), by argv. `unresolved`: one
// that cannot be told (a computed word).
function argvDestinations(argv: readonly string[]): { words: string[]; sources: string[]; unresolved: boolean } {
  const cmd = basename(argv[0] ?? "");
  const args = argv.slice(1);
  const none = { words: [], sources: [], unresolved: false };
  // Positionals, skipping options and the values of those that take one.
  const positionals = (valued: RegExp): string[] => {
    const out: string[] = [];
    for (let i = 0; i < args.length; i++) {
      const a = args[i]!;
      if (a === "--") {
        out.push(...args.slice(i + 1));
        break;
      }
      if (a.startsWith("-") && a !== "-") {
        if (valued.test(a)) i++;
        continue;
      }
      out.push(a);
    }
    return out;
  };
  if (/^(?:bsd|g)?tar$/.test(cmd)) {
    let create = false;
    let file: string | undefined;
    for (let i = 0; i < args.length; i++) {
      const a = args[i]!;
      if (a === "--") break;
      if (a.startsWith("--")) {
        if (/^--(?:create|append|update|catenate|concatenate)$/.test(a)) create = true;
        else if (a.startsWith("--file=")) file = a.slice(7);
        else if (a === "--file") file = args[++i];
        continue;
      }
      // `-czf X` takes its values from the rest of the bundle or the next
      // word; the old style (`czf X`, the first word) from the next words, in order.
      const dash = a.startsWith("-");
      if (!dash && i !== 0) continue;
      const bundle = dash ? a.slice(1) : a;
      for (let j = 0; j < bundle.length; j++) {
        const c = bundle[j]!;
        if ("cruA".includes(c)) create = true;
        if (!"fCTXbHKLNVg".includes(c)) continue;
        const value = dash && j < bundle.length - 1 ? bundle.slice(j + 1) : args[++i];
        if (c === "f") file = value;
        if (dash) break;
      }
    }
    if (!create || file === undefined || file === "-") return none;
    return { words: [file], sources: [], unresolved: file.includes(DYN) };
  }
  if (cmd === "zip") {
    const archive = positionals(/^-(?:b|n|t|tt|P|Z|s|O|-password|-temp-path)$/)[0];
    return archive === undefined || archive === "-" ? none : { words: [archive], sources: [], unresolved: archive.includes(DYN) };
  }
  if (/^7z[az]?$/.test(cmd)) {
    const [verb, archive] = positionals(/^$/);
    if ((verb !== "a" && verb !== "u") || archive === undefined) return none;
    return { words: [archive], sources: [], unresolved: archive.includes(DYN) };
  }
  const valued =
    cmd === "rsync"
      ? /^(?:-e|--rsh|-T|--temp-dir|--partial-dir|--log-file|--password-file|--exclude|--include|--exclude-from|--include-from|--filter|-f|-B|-M)$/
      : cmd === "scp"
        ? /^-[PioFlScJDX]$/
        : cmd === "ditto"
          ? /^--(?:arch|bom)$/
          : undefined;
  if (!valued) return none;
  const pos = positionals(valued);
  if (pos.length < 2) return none;
  const dest = pos[pos.length - 1]!;
  // A remote destination (`host:path`, `user@host:path`, `rsync://…`): no copy here.
  if (/^(?:[a-z][\w+.-]*:\/\/|(?:[^/@:]+@)?[^/:]+:)/i.test(dest)) return none;
  return { words: [dest], sources: pos.slice(0, -1), unresolved: dest.includes(DYN) };
}

// Shell words that open or close a compound command: what it writes may come
// from any part of it (`for f in .env; do cat $f; done > out`).
const COMPOUND = new Set(["if", "then", "else", "elif", "fi", "do", "done", "while", "until", "for", "case", "esac", "select", "function", "coproc", "{", "}"]);
// Load a file into the shell's environment: nothing of it is printed as such.
const LOADERS = new Set(["source", "."]);
// Builtins that set variables a later command can print.
const SETS_VARIABLES = /^(?:read|export|declare|typeset|local|readonly|readarray|mapfile|eval|let|getopts)$/;
const ASSIGNS = /^[A-Za-z_][A-Za-z0-9_]*=/;
const readsContent = (r: PathRef): boolean => r.kind !== "write" && r.kind !== "list" && r.kind !== "exec";

/**
 * The list elements (PathRef.group) of a command whose output can hold what
 * it reads from a sensitive file, and so what they write: the element that
 * reads it as data (`cat .env > x`, `cp .env x`), and a later one fed by it
 * (a variable it set, a file it wrote, the environment a `source` loaded,
 * printed whole by `env`). Not another element's own output (`. ./.env &&
 * npm test > test.log`, `cat .env; echo done > status.txt`). Undefined: every
 * element (a compound command, or a read the analysis cannot place).
 * `loads`: the sensitive files only loaded into the environment.
 */
function carryingGroups(analysis: ShellAnalysis, allowlist: SecretgateConfig["allowlist"], base: string): { groups?: Set<number>; loads: string[] } {
  const loads: string[] = [];
  if (analysis.commands.some((argv) => COMPOUND.has(argv[0] ?? ""))) return { loads };
  const at = (r: PathRef): string => canonical(resolve(base, r.path));
  const sensitive = (r: PathRef): boolean =>
    Boolean(sensitivePathMatch(resolve(base, r.path), allowlist, base)) ||
    isSensitiveCopy(at(r)) ||
    restoredValuesIn(at(r)) !== undefined ||
    r.walk !== undefined;
  // By element: a command may have thousands, each looked at once.
  const refsOf = new Map<number, PathRef[]>();
  const argvsOf = new Map<number, string[][]>();
  const put = <T>(map: Map<number, T[]>, group: number, item: T): void => {
    const items = map.get(group);
    if (items) items.push(item);
    else map.set(group, [item]);
  };
  for (const r of analysis.refs) if (r.group !== undefined) put(refsOf, r.group, r);
  for (const [i, argv] of analysis.commands.entries()) put(argvsOf, analysis.commandGroups[i] ?? 0, argv);
  const groups = new Set<number>();
  const written = new Set<string>();
  let reads = false;
  let loaded = false;
  let tainted = false;
  for (const g of [...new Set([...refsOf.keys(), ...argvsOf.keys()])].sort((a, b) => a - b)) {
    const refs = refsOf.get(g) ?? [];
    const argvs = argvsOf.get(g) ?? [];
    const dataRead = refs.some((r) => readsContent(r) && (LOADERS.has(r.command) ? false : sensitive(r) || written.has(at(r))));
    for (const r of refs)
      if (readsContent(r) && LOADERS.has(r.command) && !r.walk && sensitive(r)) {
        loaded = true;
        loads.push(resolve(base, r.path));
      }
    const dumpsEnv =
      loaded &&
      argvs.some((a) => {
        const cmd = basename(a[0] ?? "");
        return cmd === "env" || cmd === "printenv" || (/^(?:export|set|declare|typeset|compgen)$/.test(cmd) && a.slice(1).every((w) => w.startsWith("-")));
      });
    if (!dataRead && !tainted && !dumpsEnv) continue;
    reads ||= dataRead;
    groups.add(g);
    if (argvs.some((a) => a.some((w) => ASSIGNS.test(w)) || SETS_VARIABLES.test(basename(a[0] ?? "")))) tainted = true;
    for (const r of refs) if (r.kind === "write" || r.aliasTo !== undefined) written.add(canonical(resolve(base, r.aliasTo ?? r.path)));
  }
  // A read the analysis did not place: every element.
  return reads || loaded ? { groups, loads } : { loads };
}

// Does the command read a sensitive file (or a copy of one) as data, not only load it into its environment?
function readsSensitiveData(analysis: ShellAnalysis, allowlist: SecretgateConfig["allowlist"], base: string): boolean {
  return analysis.refs.some(
    (r) =>
      readsContent(r) &&
      !LOADERS.has(r.command) &&
      (r.walk !== undefined || Boolean(sensitivePathMatch(resolve(base, r.path), allowlist, base)) || isSensitiveCopy(canonical(resolve(base, r.path)))),
  );
}

// A loaded file read whole, at most.
const LOAD_CAP = 256 * 1024;
const LOAD_DEADLINE_MS = 2000;

// The placeholders of every value in the files a command loads, recorded in
// the vault (sensitive mode). Undefined when one cannot be read, masked in
// time or recorded: the output is then masked whole, as for any sensitive read.
function loadedValues(files: readonly string[], allowlist: SecretgateConfig["allowlist"]): string[] | undefined {
  try {
    const vault = new Vault();
    const deadline = performance.now() + LOAD_DEADLINE_MS;
    const out = new Set<string>();
    for (const file of new Set(files)) {
      const st = statSync(file);
      if (!st.isFile() || st.size > LOAD_CAP) return undefined;
      const masked = maskSensitiveText(readFileSync(file, "utf8"), vault, "secretgate:load", { allowlist }, deadline);
      if (masked === undefined || masked.includes(SENSITIVE_LATE_NOTICE)) return undefined;
      for (const p of masked.match(/SECRETGATE_[0-9a-f]{12,16}/g) ?? []) out.add(p);
    }
    return [...out];
  } catch {
    return undefined;
  }
}

function loadReason(files: readonly string[], base: string): string {
  const names = [...new Set(files.map((f) => relative(base, f) || f))].map((n) => `'${n}'`).join(", ");
  return `secretgate: this command loads ${names}, which looks sensitive, into its environment, so the values of that file are masked wherever they show up in its output.`;
}

// Where a shell command writes what it reads: redirect and `tee` targets, the
// new names `cp`, `mv` and `ln` give (a directory: the file under it), the
// archive `tar`, `zip` or `7z` makes, where `rsync`, `scp` or `ditto` copy to;
// in `groups` only (see carryingGroups), when given.
// `unresolved`: it also writes somewhere the analysis cannot tell (`$OUT`,
// `$(…)`): a copy there is not tracked.
function shellDestinations(analysis: ShellAnalysis, base: string, groups?: ReadonlySet<number>): { paths: string[]; unresolved: boolean } {
  const out = new Set<string>();
  const inGroup = (g: number | undefined): boolean => groups === undefined || (g !== undefined && groups.has(g));
  let unresolved = groups?.size !== 0 && analysis.dynamic.includes("redirection to a computed path");
  for (const ref of analysis.refs) {
    if (!inGroup(ref.group)) continue;
    const target = ref.aliasTo ?? (ref.kind === "write" ? ref.path : undefined);
    if (target === undefined) continue;
    // A word the analysis could only keep the known tail of (`$D/x`).
    if (!isAbsolute(target)) {
      unresolved = true;
      continue;
    }
    const abs = canonical(resolve(base, target));
    if (abs.startsWith("/dev/") || (ref.aliasTo === undefined && isDirectory(abs))) continue;
    out.add(abs);
  }
  for (const [i, argv] of analysis.commands.entries()) {
    if (!inGroup(analysis.commandGroups[i])) continue;
    const cmd = basename(argv[0] ?? "");
    if (/^(?:cp|mv|ln|install|tee)$/.test(cmd) && argv.slice(1).some((w) => w.includes(DYN))) unresolved = true;
    const d = argvDestinations(argv);
    if (d.unresolved) unresolved = true;
    for (const word of d.words) {
      if (word.includes(DYN)) continue;
      // Resolved where the analysis met the word (after a `cd`), else from the command's directory.
      const met = analysis.refs.find((r) => r.command === cmd && r.raw === word && isAbsolute(r.path));
      if (!met && analysis.unknownCwd) {
        unresolved = true;
        continue;
      }
      const dest = met ? met.path : resolve(base, expandHome(word));
      const intoDir = d.sources.length > 1 || word.endsWith("/") || isDirectory(dest);
      if (!intoDir) out.add(canonical(dest));
      else for (const src of d.sources) if (!src.includes(DYN) && !isDirectory(resolve(base, expandHome(src)))) out.add(canonical(join(dest, basename(src))));
    }
  }
  return { paths: [...out], unresolved };
}

const shellCwd = (call: NormalizedToolCall, cwd: string): string => (call.workdir ? resolve(cwd, expandHome(call.workdir)) : cwd);

/** The same decision for a call nobody makes (`status`, a skill's command): nothing is recorded, in the vault or beside it. */
export const classifyCall = (call: NormalizedToolCall, cfg: SecretgateConfig, cwd: string, disabled: boolean): PreDecision | undefined =>
  withoutRecording(() => preToolPolicy(call, cfg, cwd, { disabled, classify: true }));

// What a call is given to be checked in, whatever it names: a hook that
// outlives its host's timeout (30 s) decides nothing, and the output goes as it is.
const POLICY_DEADLINE_MS = 6000;

export function preToolPolicy(
  call: NormalizedToolCall,
  cfg: SecretgateConfig,
  cwd: string,
  opts: { disabled: boolean; classify?: boolean },
): PreDecision | undefined {
  try {
    return withPathCache(() => decide(call, cfg, cwd, opts), performance.now() + POLICY_DEADLINE_MS);
  } catch (error) {
    if (!(error instanceof CheckLateError)) throw error;
    const late = "secretgate: this call names too much to be checked in time";
    if (cfg.scopes.length > 0) return { action: "withhold-output", reason: `${late}, and the project declares a scope.` };
    return opts.disabled ? undefined : { action: "mask-output", reason: `${late}, so every value in its output is masked.` };
  }
}

function decide(call: NormalizedToolCall, cfg: SecretgateConfig, cwd: string, opts: { disabled: boolean; classify?: boolean }): PreDecision | undefined {
  const decisions: Array<PreDecision | undefined> = [];
  if (cfg.error && !touchesOnly(call, cfg.error.file, cwd)) {
    decisions.push({
      action: "mask-output",
      reason: `secretgate: ${cfg.error.file} is invalid (${cfg.error.message}). It may declare a scope, so tool output is masked as sensitive until it is fixed.`,
    });
  }
  const analysis = call.kind === "shell" && call.command !== undefined ? analyzeShell(call.command, { cwd: shellCwd(call, cwd) }) : undefined;
  const scope = toolCallScopeViolation(cfg.scopes, call, cwd, analysis);
  // A write has happened by the time its output could be withheld.
  if (scope) decisions.push({ action: call.kind === "write" || call.kind === "patch" ? "warn" : "withhold-output", reason: scope });
  const tamper = tamperReason(call, cwd, analysis);
  if (tamper) decisions.push({ action: "warn", reason: `secretgate: ${tamper}. It was not stopped: make sure you asked for it.` });
  const sensitive = opts.disabled ? undefined : sensitiveDecision(call, cfg, cwd, analysis);
  decisions.push(sensitive);
  let decision = strongest(decisions);
  // What it read goes on with what it writes, for a later read of it: from
  // the part of the command that read it (scope: every part).
  if (decision && analysis && (scope || sensitive) && !opts.classify) {
    const base = shellCwd(call, cwd);
    const carrying = scope ? { loads: [] } : carryingGroups(analysis, cfg.allowlist, base);
    // Only loaded into its environment (`source .env && npm test`): its
    // output is masked for that file's values and by the rules.
    if (
      !scope &&
      sensitive &&
      decision.action === "mask-output" &&
      carrying.groups &&
      carrying.loads.length > 0 &&
      !readsSensitiveData(analysis, cfg.allowlist, base)
    ) {
      const values = loadedValues(carrying.loads, cfg.allowlist);
      if (values)
        decision =
          strongest([...decisions.filter((d) => d !== sensitive), { action: "mask-output", reason: loadReason(carrying.loads, base), values }]) ?? decision;
    }
    const { paths, unresolved } = shellDestinations(analysis, base, carrying.groups);
    if (paths.length > 0) decision.carries = paths;
    if (unresolved)
      decision.reason += ` It also writes somewhere secretgate cannot tell before it runs (a computed name): a copy there is not tracked, and a later read of it is masked only for the values secretgate already knows.`;
  }
  return decision;
}
