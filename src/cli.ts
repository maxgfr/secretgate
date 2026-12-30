import { execFileSync, spawnSync } from "node:child_process";
import {
  type Dirent,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, delimiter, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { byteDecoder } from "./bytes.js";
import { loadConfig, projectConfigFiles, readJsonFile, type SecretgateConfig, setTrust } from "./config.js";
import { describeScope, pathOutOfScope } from "./scope.js";
import {
  DEFAULT_DISABLE_MINUTES,
  MAX_DISABLE_MINUTES,
  activePauses,
  addPause,
  clearPauses,
  currentSession,
  describeDisable,
  disableState,
  envDisabled,
  envSessions,
  removePause,
} from "./disable.js";
import { isAllowedValue, isDisabledRule, pathMatchesGlob, sha256, type UserAllowlist } from "./engine/allowlist.js";
import { shannonEntropy } from "./engine/entropy.js";
import { gitleaksPath, scanWithGitleaks } from "./engine/gitleaks-bin.js";
import type { Finding } from "./engine/scanner.js";
import { isNonSecret, isNonSecretInContext, scan, sensitiveFileNameRule } from "./engine/scanner.js";
import {
  AUTO_PASS_ALIAS,
  AUTO_PASS_FLAG,
  type HistoryScrubOutcome,
  backgroundScrub,
  claudeProjectsDir,
  HISTORY_AGENTS,
  type HistoryAgent,
  historyFiles,
  historyScrubDisabled,
  OPENCODE_LOG_SETTLE_FLAG,
  scrubHistory,
  settleOpencodeLog,
} from "./history/agents.js";
import { readScrubState } from "./history/scrub.js";
import {
  clearSweepMarker,
  formatBytes,
  initialScrub,
  readSweepMarker,
  recordForegroundSweep,
  requestSweep,
  resumeSweep,
  runSweeper,
  SWEEP_FLAG,
  sweepStatus,
  sweepSyncBytes,
  transcriptBytes,
} from "./history/sweep.js";
import { failClosed, type HookResult, handleClaudeCode, isHostGeneratedPromptStart } from "./hooks/claude-code.js";
import { handleCodex } from "./hooks/codex.js";
import { maskerInvocation, WRAPPER_COMMANDS } from "./hooks/bash-mask.js";
import { refusingRuleSource } from "./hooks/permission-rules.js";
import { analyzeShell } from "./shell-paths.js";
import { AllowlistFileError, writeAllow } from "./install/allow-store.js";
import {
  BATCH_HOOK_MIN_VERSION,
  claudeCodeBatchHookWired,
  claudeCodeMatcherCurrent,
  claudeCodeTakesBatchHook,
  claudeCodeVersionOf,
  claudeCodeSkillHookCurrent,
  claudeCodeSkillHookWired,
  claudeCodeTakesSkillHook,
  installClaudeCode,
  SKILL_HOOK_MIN_VERSION,
  retiredRulesToRemove,
  uninstallClaudeCode,
} from "./install/claude-code.js";
import { CODEX_HOOK_COUNT, codexHome, codexWiringStatus, installCodex, uninstallCodex } from "./install/codex.js";
import { isSecretgateHook } from "./install/hook-marker.js";
import { installOpencode, opencodeConfigDir, opencodePluginFile, uninstallOpencode } from "./install/opencode.js";
import { confirmOnTerminal, purge } from "./install/purge.js";
import { aliasWords, installedRcPaths, installShell, loginShell, rcPath, shellInit, shellWired, uninstallShell } from "./install/shell.js";
import { runWrapped } from "./run/run.js";
import { leakingSkills } from "./skill-commands.js";
import { redactText } from "./redact.js";
import { readHiddenLine } from "./secret-prompt.js";
import {
  commandLine,
  currentContext,
  hookProgram,
  hookRuntime,
  type Invocation,
  pinnedBinaryPath,
  pinnedBundlePath,
  pinSelf,
  runningInvocation,
  selfForm,
  trustedExecutable,
  trustedPackageVersion,
} from "./self.js";
import { PLACEHOLDER_PREFIX } from "./vault/placeholder.js";
import { HOOK_LOCK_WAIT_MS, Vault, type VaultListing, defaultVaultHome, setLockPatience } from "./vault/vault.js";
import { VERSION } from "./version.js";

export interface Io {
  stdout: (s: string) => void;
  stderr: (s: string) => void;
  stdin?: () => Promise<string>;
  /** Hidden one-line prompt on the user's terminal; `undefined` when there is
   *  no terminal or the user cancels. Defaults to process.stdin. */
  readHidden?: (prompt: string) => Promise<string | undefined>;
  /** Asks the user before `vault clear`. Defaults to the terminal, when there
   *  is one. */
  confirm?: (prompt: string) => Promise<boolean>;
}

const USAGE = `secretgate ${VERSION} — local secrets firewall for coding agents

Usage: secretgate <command> [options]

Commands:
  init        One-shot: install for the agents on this machine (or --claude-code | --codex | --opencode | --all; --project: Claude Code's settings in this project), wire the shell wrappers (--no-shell: skip them), mask the secrets in local histories and verify the firewall fires
  install     Wire secretgate into an agent (--claude-code | --codex | --opencode | --all | --shell; --all wires the shell too unless --no-shell; --project: Claude Code's settings in this project)
  uninstall   Remove exactly what install added, the vault kept (--claude-code | --codex | --opencode | --all [--project]; --shell removes the shell wrapper; --purge removes every trace, the vault included [--yes] [--dry-run])
  run         \`run -- <agent>\`: run a command with arguments, stdin and terminal pastes masked
  shell-init  Print shell wrapper functions (zsh | bash; init wires them)
  status      Doctor: what is wired, versions, vault health, known limitations
  scan        Scan a file, directory or stdin (-) for secrets; exit 1 on findings (--no-gitleaks: JS engine only)
  pipe        Read stdin, write it back with secrets redacted to placeholders
  mask-stream Like pipe, as the text comes (--sensitive: every value; --withhold: nothing). The Bash hook pipes a call's output through it
  allow       Stop masking a value (kept as a hash; bare \`allow\` prompts for it hidden, \`allow -\` reads stdin, \`allow --placeholder SECRETGATE_…\` takes it from the vault), a rule id (--rule) or a path glob (--path)
  trust       Let the hooks honor this repo's .secretgate.json allowlist (--revoke to undo)
  scope       Show the project scope; \`scope check <path…>\` exits 1 if a path is outside it
  vault       Manage the placeholder vault — never prints secrets (list | clear [--yes]: cannot be undone, placeholders already written can never be restored)
  scrub-history  Mask secrets in the agents' local prompt history, Claude Code transcripts and OpenCode logs (--claude-code | --codex | --opencode | --all, --dry-run; --sweep: in a low-priority background process)
  verifier    The experimental, opt-in ML verifier (status | fetch | on [--threshold f1|f05|f2] | off)
  disable     Turn the firewall off for this run (--minutes N | --forever | --session, --project, --session <id>; --scope also lifts the project scope)
  enable      Turn it back on (--project, --session [id], --all)
  hook        Internal: agent hook entrypoint (secretgate hook <agent> <event>)

Options:
  --version   Print the version
  --help      Print this help; after a command too, which is then not run

Disabling: \`secretgate disable\` pauses the current agent run for ${DEFAULT_DISABLE_MINUTES} minutes and
expires on its own. \`secretgate disable --session\` pauses it for the session's
LIFETIME instead — off until this run ends, then a new session is protected with
no timer to wait on. \`SECRETGATE_DISABLE=1 <agent>\` disables one process without
touching any state. None stop placeholder restore or the project scope, and
\`scan\`/\`pipe\` always run.

Scope: a "scope" in .secretgate.json keeps the agent inside some directories of
the project (reads, edits, searches, shell commands, @mentions). Every
.secretgate.json from the working directory up to the repository root applies.
`;

// Read stdin, but STOP once we exceed `cap` bytes — an unbounded read would OOM
// (and crash) the hook on a huge tool output, which the agent treats as
// fail-open. Returns whether the stream was truncated so the caller can
// fail CLOSED instead of scanning a partial payload.
async function readIoStdinCapped(io: Io, cap: number): Promise<{ text: string; truncated: boolean }> {
  if (io.stdin) {
    const text = await io.stdin();
    return { text, truncated: text.length > cap };
  }
  let data = "";
  process.stdin.setEncoding("utf8");
  for await (const chunk of process.stdin) {
    data += chunk;
    if (data.length > cap) return { text: data.slice(0, cap), truncated: true };
  }
  return { text: data, truncated: false };
}

async function readIoStdin(io: Io): Promise<string> {
  if (io.stdin) return io.stdin();
  let data = "";
  process.stdin.setEncoding("utf8");
  for await (const chunk of process.stdin) data += chunk;
  return data;
}

// Generated trees: never hand-written, regenerated on every build, and gitignored
// — but full of key material (a Next.js `.next/` ships `previewModeSigningKey`,
// `encryptionKey`, and a copy of every bundled dependency). Scanning them is pure
// noise for the pre-commit use case `scan` serves.
const SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  ".pnpm",
  "dist",
  "coverage",
  ".venv",
  "__pycache__",
  ".next",
  ".nuxt",
  ".svelte-kit",
  ".turbo",
  ".output",
  ".parcel-cache",
  ".astro",
  ".vercel",
]);
const MAX_FILE_BYTES = 2 * 1024 * 1024;

/** Files under `root`. A directory that cannot be listed goes to `unreadable`: it must not cost the rest of the walk. */
function* walkFiles(root: string, unreadable: string[]): Generator<string> {
  let entries: Dirent[];
  try {
    entries = readdirSync(root, { withFileTypes: true });
  } catch {
    unreadable.push(root);
    return;
  }
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const full = join(root, entry.name);
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) yield* walkFiles(full, unreadable);
    } else if (entry.isFile()) {
      yield full;
    }
  }
}

// A text file's content, or why it is not scanned. Binary and empty files are
// skipped quietly; an oversized one is reported — a big dump is exactly where
// credentials hide, so `scan` never passes it in silence.
function readTextFile(path: string): { text: string } | { skipped: "empty" | "binary" | "too-large" | "unreadable" } {
  let buf: Buffer;
  try {
    const stats = statSync(path);
    if (stats.size === 0) return { skipped: "empty" };
    if (stats.size > MAX_FILE_BYTES) return { skipped: "too-large" };
    buf = readFileSync(path);
  } catch {
    return { skipped: "unreadable" };
  }
  // UTF-16 is full of NULs, yet it is text: what PowerShell's `>` writes.
  const utf16 = buf[0] === 0xff && buf[1] === 0xfe ? "utf-16le" : buf[0] === 0xfe && buf[1] === 0xff ? "utf-16be" : undefined;
  if (utf16) return { text: new TextDecoder(utf16).decode(buf) };
  const probe = buf.subarray(0, 8192);
  if (probe.includes(0)) return { skipped: "binary" };
  return { text: buf.toString("utf8") };
}

function hashPrefix(secret: string): string {
  return sha256(secret).slice(0, 12);
}

interface ScanHit {
  finding: Finding;
  path: string;
}

// Hybrid pass: findings the gitleaks binary adds on top of the JS engine
// (same secret already found → skipped; the user allowlist still applies).
async function gitleaksExtra(bin: string, text: string, found: Finding[], allowlist: UserAllowlist): Promise<Finding[]> {
  const known = new Set(found.map((f) => f.secret));
  // gitleaks decodes too, and reports the DECODED value: a secret that is not
  // in the text as written, on a line where the JS engine already flagged an
  // encoded string, is that string again.
  const encodedLines = new Set(found.filter((f) => f.encoding !== undefined).map((f) => f.line));
  const extra: Finding[] = [];
  let lineStarts: number[] | undefined;
  for (const g of await scanWithGitleaks(text, { bin })) {
    if (!g.secret || known.has(g.secret) || isNonSecret(g.secret) || isAllowedValue(g.secret, allowlist) || isDisabledRule(g.ruleId, allowlist)) continue;
    if (g.startLine !== undefined && encodedLines.has(g.startLine - 1) && !text.includes(g.secret)) continue;
    // gitleaks says which line; the first occurrence is only a fallback (a
    // repeated secret would otherwise always point at its first line).
    lineStarts ??= [0, ...[...text.matchAll(/\n/g)].map((m) => m.index + 1)];
    const reported = g.startLine !== undefined && g.startLine <= lineStarts.length ? text.indexOf(g.secret, lineStarts[g.startLine - 1]) : -1;
    const start = reported !== -1 ? reported : Math.max(0, text.indexOf(g.secret));
    // What the JS engine drops where the value stands, gitleaks must not bring back.
    if (isNonSecretInContext(text, start, g.secret, g.ruleId)) continue;
    known.add(g.secret);
    const line = g.startLine !== undefined && reported !== -1 ? g.startLine - 1 : text.slice(0, start).split("\n").length - 1;
    extra.push({
      ruleId: `gitleaks:${g.ruleId}`,
      match: g.secret,
      secret: g.secret,
      start,
      end: start + g.secret.length,
      entropy: shannonEntropy(g.secret),
      line,
    });
  }
  return extra;
}

const GITLEAKS_AT_ONCE = 8;

async function cmdScan(args: string[], io: Io): Promise<number> {
  let json = false;
  let hybrid = true;
  const excludes: string[] = [];
  let target: string | undefined;
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "--json") json = true;
    else if (a === "--no-gitleaks") hybrid = false;
    else if (a === "--exclude") {
      const g = args[++i];
      if (!g) {
        io.stderr("scan: --exclude requires a glob\n");
        return 2;
      }
      excludes.push(g);
    } else if (!target) target = a;
    else {
      io.stderr(`scan: unexpected argument ${a}\n`);
      return 2;
    }
  }
  if (!target) {
    io.stderr("scan: expected a file, a directory or '-' for stdin\n");
    return 2;
  }

  const cfg = loadConfig(process.cwd());
  // `scan` is the repository scanning itself (pre-commit): the repo's own
  // allowlist applies here, trusted or not.
  const allowlist = cfg.scanAllowlist;
  const gitleaks = hybrid && cfg.hybrid === "auto" ? gitleaksPath() : null;
  // One group per file, in walk order. The gitleaks pass spawns one process
  // per file, a few at a time, and what each adds is merged into its own file's
  // group by line (deterministic output). The next file is read only once there
  // is room for its process: the texts of a whole tree do not fit in memory.
  const groups: ScanHit[][] = [];
  const running = new Set<Promise<void>>();
  const merge = (group: number, added: ScanHit[]): void => {
    if (added.length > 0) groups[group] = [...groups[group]!, ...added].sort((a, b) => a.finding.line - b.finding.line || a.finding.start - b.finding.start);
  };
  const tooLarge: string[] = [];
  const unreadable: string[] = [];
  let gitleaksError: string | undefined;
  const scanText = async (text: string, sourcePath: string | undefined, label: string): Promise<void> => {
    const found = scan(text, { sourcePath, allowlist });
    const group = groups.push(found.map((finding) => ({ finding, path: label }))) - 1;
    if (!gitleaks) return;
    const task = (async () => {
      try {
        const added = await gitleaksExtra(gitleaks, text, found, allowlist);
        merge(
          group,
          added.map((finding) => ({ finding, path: label })),
        );
      } catch (err) {
        // A broken gitleaks must not cost the JS engine's findings.
        gitleaksError ??= err instanceof Error ? err.message.split("\n")[0] : String(err);
      }
    })();
    running.add(task);
    void task.then(() => running.delete(task));
    if (running.size >= GITLEAKS_AT_ONCE) await Promise.race(running);
  };

  if (target === "-") {
    await scanText(await readIoStdin(io), undefined, "stdin");
  } else {
    const root = resolve(target);
    const stats = statSync(root, { throwIfNoEntry: false });
    if (!stats) {
      io.stderr(`scan: no such file or directory: ${target}\n`);
      return 2;
    }
    const unlisted: string[] = [];
    const files = stats.isDirectory() ? [...walkFiles(root, unlisted)] : [root];
    const relOf = (file: string): string => (stats.isDirectory() ? relative(root, file) || target : file);
    // Path allowlists are written relative to the project (cwd), whatever
    // was passed to scan — `scan tests/x.ts` must honor `tests/**`.
    const excluded = (rel: string, fromCwd: string): boolean =>
      [...excludes, ...(allowlist.paths ?? [])].some((g) => pathMatchesGlob(rel, g) || pathMatchesGlob(fromCwd, g));
    for (const dir of unlisted) {
      const rel = relOf(dir);
      // `vendored/**` is about what the directory holds: so is not listing it.
      if (!excluded(`${rel}/x`, `${relative(process.cwd(), dir)}/x`)) unreadable.push(`${rel}/`);
    }
    for (const file of files) {
      const rel = relOf(file);
      const fromCwd = relative(process.cwd(), file);
      if (excluded(rel, fromCwd)) continue;
      const nameRule = sensitiveFileNameRule(rel);
      if (nameRule) {
        groups.push([{ finding: { ruleId: nameRule, match: rel, secret: "", start: 0, end: 0, entropy: 0, line: 0 }, path: rel }]);
        continue;
      }
      const read = readTextFile(file);
      if ("skipped" in read) {
        if (read.skipped === "too-large") tooLarge.push(rel);
        if (read.skipped === "unreadable") unreadable.push(rel);
        continue;
      }
      await scanText(read.text, fromCwd.startsWith("..") ? rel : fromCwd, rel);
    }
  }
  await Promise.all(running);
  const hits = groups.flat();
  if (gitleaksError) io.stderr(`secretgate: gitleaks failed (${gitleaksError}) — these results come from the JS engine only\n`);
  if (tooLarge.length > 0)
    io.stderr(
      `secretgate: ${tooLarge.length} file(s) over ${MAX_FILE_BYTES / 1024 / 1024} MB NOT scanned: ${tooLarge.slice(0, 5).join(", ")}${tooLarge.length > 5 ? ", …" : ""} — scan each with \`secretgate scan - < FILE\` (stdin has no size limit) or exclude them explicitly\n`,
    );
  if (unreadable.length > 0)
    io.stderr(
      `secretgate: ${unreadable.length} path(s) could not be read and were NOT scanned: ${unreadable.slice(0, 5).join(", ")}${unreadable.length > 5 ? ", …" : ""}\n`,
    );

  if (json) {
    io.stdout(
      `${JSON.stringify(
        {
          version: VERSION,
          findings: hits.map(({ finding, path }) => ({
            ruleId: finding.ruleId,
            path,
            line: finding.line + 1,
            entropy: Number(finding.entropy.toFixed(3)),
            length: finding.secret.length,
            sha256: hashPrefix(finding.secret),
            ...(finding.encoding !== undefined ? { encoding: finding.encoding } : {}),
          })),
        },
        null,
        2,
      )}\n`,
    );
  } else if (hits.length === 0) {
    io.stdout("secretgate: no secrets found\n");
  } else {
    for (const { finding, path } of hits) {
      const detail =
        finding.secret === ""
          ? "[sensitive file name]"
          : `[len ${finding.secret.length}, entropy ${finding.entropy.toFixed(2)}, sha256 ${hashPrefix(finding.secret)}]`;
      io.stdout(`${path}:${finding.line + 1}  ${finding.ruleId}  ${detail}\n`);
    }
    io.stdout(`secretgate: ${hits.length} finding(s). Allow a value with \`secretgate allow\` (prompts for it, hidden) or \`secretgate allow -\` (stdin).\n`);
  }
  if (hits.length > 0) return 1;
  // What was not read is not known to be clean.
  return unreadable.length > 0 ? 2 : 0;
}

async function cmdPipe(_args: string[], io: Io): Promise<number> {
  let text = "";
  if (io.stdin) text = await io.stdin();
  else {
    const decoder = byteDecoder();
    for await (const chunk of process.stdin) text += decoder.write(chunk);
    text += decoder.end();
  }
  const cfg = loadConfig(process.cwd());
  const vault = new Vault();
  let r: ReturnType<typeof redactText>;
  try {
    r = redactText(text, vault, "pipe", { allowlist: cfg.allowlist });
  } catch {
    // Nothing is written: a partly redacted stream would pass for a clean one.
    io.stderr("pipe: this input could not be redacted safely — nothing was written\n");
    return 2;
  }
  io.stdout(r.text);
  return 0;
}

async function cmdAllow(args: string[], io: Io): Promise<number> {
  try {
    if (args[0] === "--rule" && args[1]) {
      writeAllow({ rules: [args[1]] });
      io.stdout(`secretgate: rule '${args[1]}' allowlisted\n`);
      return 0;
    }
    if (args[0] === "--path" && args[1]) {
      writeAllow({ paths: [args[1]] });
      io.stdout(`secretgate: path glob '${args[1]}' allowlisted\n`);
      return 0;
    }
    if (args[0] === "--placeholder") return allowPlaceholder(args[1], io);
    // `allow -` takes the value on stdin, and a bare `allow` asks for it on the
    // terminal without echoing it: an argument shows up in the shell history,
    // in `ps` for every other user of the machine, and in an agent's tool call.
    const value =
      args[0] === "-"
        ? (await readIoStdin(io)).replace(/\r?\n$/, "")
        : args.length === 0
          ? await (io.readHidden ?? ((prompt) => readHiddenLine(prompt, process.stdin, (s) => process.stderr.write(s))))(
              "Value to allowlist (input hidden, Enter to confirm): ",
            )
          : args[0];
    if (!value || value.startsWith("--")) {
      io.stderr(
        `allow: expected <value>, - (the value on stdin), --placeholder <${PLACEHOLDER_PREFIX}…>, --rule <id> or --path <glob>${args.length === 0 ? "; run a bare `allow` in a terminal to type the value hidden" : ""}\n`,
      );
      return 2;
    }
    writeAllow({ sha256: [sha256(value)] });
    io.stdout(`secretgate: value allowlisted (stored as sha256 ${sha256(value).slice(0, 12)}…, never in clear)\n`);
    return 0;
  } catch (err) {
    if (!(err instanceof AllowlistFileError)) throw err;
    io.stderr(`allow: ${err.message}\n`);
    return 2;
  }
}

// `allow --placeholder SECRETGATE_…`: allowlist the value behind a placeholder
// the agent was shown, looked up in the local vault. The value itself never
// appears in argv or in the agent's tool call. The argument is never echoed:
// a shell restore may have replaced the placeholder with the real value.
function allowPlaceholder(placeholder: string | undefined, io: Io): number {
  if (!placeholder || !new RegExp(`^${PLACEHOLDER_PREFIX}[0-9a-f]{12,16}$`).test(placeholder)) {
    io.stderr(`allow --placeholder: expected a placeholder such as ${PLACEHOLDER_PREFIX}0123456789ab\n`);
    return 2;
  }
  const value = new Vault().secretFor(placeholder);
  if (value === undefined) {
    io.stderr(
      `allow --placeholder: ${placeholder} is not in the vault (${defaultVaultHome()}) — it was cleared, or the placeholder comes from another machine\n`,
    );
    return 2;
  }
  writeAllow({ sha256: [sha256(value)] });
  io.stdout(`secretgate: the value behind ${placeholder} is allowlisted (stored as sha256 ${sha256(value).slice(0, 12)}…, never in clear)\n`);
  return 0;
}

// `secretgate trust` — let the hooks honor this repository's allowlist. Scoped
// to the file's exact content: any later edit needs a new `trust`.
async function cmdTrust(args: string[], io: Io): Promise<number> {
  const revoke = args.includes("--revoke");
  const unknown = args.find((a) => a !== "--revoke");
  if (unknown) {
    io.stderr(`trust: unknown option ${unknown}\n`);
    return 2;
  }
  const files = projectConfigFiles(process.cwd());
  if (files.length === 0) {
    io.stderr("trust: no .secretgate.json found from here up to the repository root\n");
    return 2;
  }
  setTrust(files, revoke);
  for (const f of files) io.stdout(`secretgate: ${revoke ? "no longer trusting" : "trusting the current content of"} ${f}\n`);
  if (!revoke) io.stdout("secretgate: its allowlist now applies to the hooks. Any edit to the file needs `secretgate trust` again.\n");
  return 0;
}

// `secretgate scope` — the effective project scope; `scope check <path…>`
// tells whether paths are inside it (exit 1 when any is not).
async function cmdScope(args: string[], io: Io): Promise<number> {
  const cwd = process.cwd();
  const cfg = loadConfig(cwd);
  if (cfg.error) {
    io.stderr(`secretgate: ${cfg.error.file} is invalid: ${cfg.error.message}\n`);
    return 2;
  }
  if (args[0] === "check") {
    const paths = args.slice(1);
    if (paths.length === 0) {
      io.stderr("scope check: expected one or more paths\n");
      return 2;
    }
    let out = 0;
    for (const p of paths) {
      const why = cfg.scopes.map((s) => pathOutOfScope(s, p, cwd)).find(Boolean);
      io.stdout(why ? `out  ${p} — ${why}\n` : `in   ${p}\n`);
      if (why) out++;
    }
    return out > 0 ? 1 : 0;
  }
  if (args.length > 0) {
    io.stderr(`scope: unknown argument ${args[0]} (try \`secretgate scope check <path…>\`)\n`);
    return 2;
  }
  if (cfg.scopes.length === 0) {
    io.stdout("secretgate: no scope — the agent may read any file here (the values in sensitive ones are masked).\n");
    io.stdout('Declare one in .secretgate.json: { "scope": { "allow": ["src/**"], "deny": [], "bash": "paths" } }\n');
    return 0;
  }
  for (const s of cfg.scopes) {
    io.stdout(`scope from ${s.file}\n`);
    for (const line of describeScope(s)) io.stdout(`  ${line}\n`);
  }
  if (cfg.scopes.length > 1) io.stdout("Every scope above applies: a path must be inside all of them.\n");
  return 0;
}

const VAULT_KEY_LOST = "its vault.key is missing, or is not the one it was written with";

/** What the vault lists; undefined when it cannot be opened. */
function vaultListing(vault: Vault): VaultListing[] | undefined {
  try {
    return vault.list();
  } catch {
    return undefined;
  }
}

async function cmdVault(args: string[], io: Io): Promise<number> {
  const vault = new Vault();
  if (args[0] === "list") {
    const entries = vaultListing(vault);
    if (entries === undefined) {
      io.stderr(`vault list: the vault cannot be opened (${VAULT_KEY_LOST}). Put the key back, or start a new vault with \`secretgate vault clear\`\n`);
      return 1;
    }
    if (entries.length === 0) {
      io.stdout("secretgate: vault is empty\n");
      return 0;
    }
    for (const e of entries) {
      io.stdout(`${e.placeholder}  ${e.ruleId}  first seen ${e.firstSeen}  sources: ${e.sources.join(", ")}\n`);
    }
    return 0;
  }
  if (args[0] === "clear") {
    // It cannot be undone: an argument it does not know is not ignored.
    const unknown = args.slice(1).find((a) => a !== "--yes");
    if (unknown !== undefined) {
      io.stderr(`vault clear: unknown argument ${unknown}\n`);
      return 2;
    }
    // Scripts, which have no terminal, are not asked: they never were.
    const terminal = process.stdin.isTTY === true && process.stderr.isTTY === true;
    const confirm = io.confirm ?? (terminal ? (prompt: string) => confirmOnTerminal(prompt, { word: "clear" }) : undefined);
    const held = vaultListing(vault)?.length;
    if (confirm && held !== 0 && !args.includes("--yes")) {
      const what =
        held === undefined
          ? `The vault cannot be opened (${VAULT_KEY_LOST}). A new one takes its place, and the old file is kept beside it.`
          : `The vault maps ${held} placeholder(s) to the real values: once it is cleared, placeholders already written can never be restored.`;
      const prompt = `${what}\nType "clear" to clear it: `;
      if (!(await confirm(prompt))) {
        io.stderr("vault clear: not confirmed, the vault is kept\n");
        return 1;
      }
    }
    const aside = vault.clear();
    io.stdout(
      aside ? "secretgate: new vault started; the one that could not be opened is kept beside it (vault.json.corrupt-…)\n" : "secretgate: vault cleared\n",
    );
    return 0;
  }
  io.stderr("vault: expected 'list' or 'clear'\n");
  return 2;
}

interface DisableFlags {
  project: boolean;
  /** An explicit session id (`--session <id>`). */
  session?: string;
  /** `--session` with no id: act on the session live in this directory. */
  sessionCurrent: boolean;
  minutes: number | null;
  /** Whether a wall-clock bound (`--minutes`/`--forever`) was passed — lets the
   *  current-session scope default to session-lifetime while still honouring an
   *  explicit timer. */
  minutesExplicit: boolean;
  all: boolean;
  /** `disable --scope`: also lift the project scope. */
  liftScope: boolean;
}

function parseDisableFlags(args: string[], io: Io, verb: string): DisableFlags | undefined {
  const flags: DisableFlags = { project: false, sessionCurrent: false, minutes: DEFAULT_DISABLE_MINUTES, minutesExplicit: false, all: false, liftScope: false };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--project") flags.project = true;
    else if (a === "--all") flags.all = true;
    else if (a === "--scope" && verb === "disable") flags.liftScope = true;
    else if (a === "--forever") {
      flags.minutes = null;
      flags.minutesExplicit = true;
    } else if (a === "--session") {
      // `--session <id>` targets a specific run; a bare `--session` (no id, or
      // followed by another flag) means "the run live in this directory".
      const id = args[i + 1];
      if (!id || id.startsWith("--")) flags.sessionCurrent = true;
      else {
        flags.session = id;
        i++;
      }
    } else if (a === "--minutes") {
      const raw = args[++i];
      const n = Number(raw);
      if (!raw || !Number.isFinite(n) || n <= 0) {
        io.stderr(`${verb}: --minutes expects a positive number\n`);
        return undefined;
      }
      flags.minutes = Math.min(Math.floor(n), MAX_DISABLE_MINUTES);
      flags.minutesExplicit = true;
    } else {
      io.stderr(`unknown option: ${a}\n`);
      return undefined;
    }
  }
  if (flags.project && (flags.session || flags.sessionCurrent)) {
    io.stderr(`${verb}: --project and --session are different scopes; pass only one\n`);
    return undefined;
  }
  return flags;
}

// Turning a secrets firewall off is a security decision, so `disable` is loud by
// construction: it says exactly what stopped protecting the user, when it comes
// back, and how to bring it back sooner. The default TTL means a forgotten
// `disable` heals itself.
async function cmdDisable(args: string[], io: Io): Promise<number> {
  const flags = parseDisableFlags(args, io, "disable");
  if (!flags) return 2;
  if (flags.all) {
    io.stderr("disable: --all only applies to `secretgate enable`\n");
    return 2;
  }

  const cwd = process.cwd();
  let scope: "session" | "path";
  let target: string;
  // Session-lifetime scope: `--session` (no id) pauses THIS run until it ends,
  // with no timer, and no stale entry afterwards. It needs a session to have
  // been seen here — otherwise there is nothing session-shaped to bound it, and
  // silently pausing the whole directory instead would be a surprise on a
  // security tool, so ask for an explicit scope instead.
  let lifetime = false;
  if (flags.sessionCurrent) {
    const session = currentSession(cwd);
    if (!session) {
      io.stderr("disable: no agent run has been seen in this directory yet — run this from inside your agent (once a prompt has fired), or use --project.\n");
      return 2;
    }
    scope = "session";
    target = session;
    lifetime = !flags.minutesExplicit; // a passed --minutes/--forever wins over the default lifetime
  } else if (flags.project) {
    scope = "path";
    target = cwd;
  } else {
    // No --session: pause the agent run that is live in this directory. Falls
    // back to the directory itself when no session has been seen here — which is
    // what happens when `disable` is typed in a plain shell before any agent ran.
    const session = flags.session ?? currentSession(cwd);
    scope = session ? "session" : "path";
    target = session ?? cwd;
  }

  const until = addPause({ scope, target, minutes: flags.minutes, cwd, lifetime, liftScope: flags.liftScope });
  const what = scope === "session" ? `session ${target}` : `directory ${target}`;
  const bound = until ? `until ${until}` : lifetime ? "until this session ends" : "until you re-enable it";
  io.stdout(`secretgate: DISABLED for ${what} ${bound}\n`);
  io.stdout("secretgate: prompts, tool input and tool output are no longer scanned. Placeholder restore still runs, and `scan`/`pipe` still work.\n");
  if (flags.liftScope) io.stdout("secretgate: the project scope (.secretgate.json) is lifted too for this pause.\n");
  else if (loadConfig(cwd).scopes.length > 0) io.stdout("secretgate: the project scope stays enforced — add --scope to lift it too.\n");
  io.stdout(`secretgate: re-enable with \`secretgate enable${scope === "path" ? " --project" : flags.session ? ` --session ${target}` : " --session"}\`\n`);
  if (lifetime) io.stdout("secretgate: this pause covers ONLY this run — a new session (a new conversation) is protected automatically.\n");
  else if (scope === "session" && !flags.session)
    io.stdout("secretgate: this pause covers that one agent run — restarting the agent starts a new, protected session.\n");
  return 0;
}

async function cmdEnable(args: string[], io: Io): Promise<number> {
  const flags = parseDisableFlags(args, io, "enable");
  if (!flags) return 2;
  if (flags.all) {
    const cleared = clearPauses();
    io.stdout(`secretgate: re-enabled everywhere (${cleared} pause(s) cleared)\n`);
    return 0;
  }

  const cwd = process.cwd();
  const targets: Array<["session" | "path", string]> = [];
  if (flags.project) {
    targets.push(["path", cwd]);
  } else if (flags.session) {
    targets.push(["session", flags.session]);
  } else if (flags.sessionCurrent) {
    // `enable --session` mirrors `disable --session`: re-protect THIS run.
    const session = currentSession(cwd);
    if (session) targets.push(["session", session]);
  } else {
    // Mirror `disable` with no flag: clear the session live here AND the
    // directory pause, so one `enable` undoes one `disable` either way.
    const session = currentSession(cwd);
    if (session) targets.push(["session", session]);
    targets.push(["path", cwd]);
  }

  const removed = targets.flatMap(([scope, target]) => removePause(scope, target).map((cleared) => [scope, cleared] as const));
  for (const [scope, cleared] of removed) io.stdout(`secretgate: re-enabled for ${scope === "session" ? `session ${cleared}` : `directory ${cleared}`}\n`);
  if (removed.length === 0) {
    io.stdout("secretgate: nothing was disabled here — already protected\n");
    for (const p of activePauses()) io.stdout(`secretgate: note — ${p.scope} ${p.target} is still paused (\`secretgate enable --all\` clears everything)\n`);
  }
  // No file can undo an env var: say so, or the user re-enables and stays off.
  if (envDisabled())
    io.stderr("secretgate: WARNING — SECRETGATE_DISABLE is set in this environment; unset it (and restart the agent) or secretgate stays off.\n");
  return 0;
}

// Hooks fire on every prompt/tool call. HARD_READ_CAP is the OOM guard (stop
// reading past it): past it the event cannot be read whole, and the handler
// answers as it does when it cannot decide (failClosed: output withheld in its
// envelope, never a stopped agent). Below it, prompts and tool output are
// scanned in windows under the event's deadline, and only what the deadline
// leaves unscanned is withheld.
const HARD_READ_CAP = 64 * 1024 * 1024;

// The value of `"key": "…"` in JSON cut short, as far as it was read: a
// string that runs to the end of the text, its last escape completed or
// dropped. Undefined when the key is not there.
export function truncatedJsonString(text: string, key: string): string | undefined {
  const m = new RegExp(`"${key}"\\s*:\\s*"`).exec(text);
  if (!m) return undefined;
  const start = m.index + m[0].length;
  let i = start;
  let lastEscape = -1;
  while (i < text.length && text[i] !== '"') {
    if (text[i] === "\\") {
      lastEscape = i;
      i += 2;
    } else i++;
  }
  let end = Math.min(i, text.length);
  // An escape cut short (`\` alone, `\u12`) is dropped.
  if (lastEscape >= 0 && (lastEscape + 2 > end || (text[lastEscape + 1] === "u" && lastEscape + 6 > end))) end = lastEscape;
  try {
    return JSON.parse(`"${text.slice(start, end)}"`) as string;
  } catch {
    return undefined;
  }
}

async function cmdHook(args: string[], io: Io): Promise<number> {
  const [agent, event] = args;
  if (!agent || !event) {
    io.stderr("hook: usage: secretgate hook <agent> <event>\n");
    return 2;
  }
  setLockPatience(HOOK_LOCK_WAIT_MS);
  let raw: string;
  try {
    const read = await readIoStdinCapped(io, HARD_READ_CAP);
    // Truncated -> a sentinel envelope -> the handler's fallback answer.
    // Keep complete envelopes so the handler can produce schema-valid fallbacks.
    if (read.truncated) {
      // Agent metadata normally precedes tool_response. Recover only string
      // metadata from the prefix so a hard-cap failure can still replace the
      // output of a tool whose envelope is known by its name (Bash, MCP).
      const envelope: Record<string, unknown> = { __secretgate_unscannable: true };
      const cuts = ['"tool_response"', '"prompt"'].map((k) => read.text.indexOf(k)).filter((i) => i >= 0);
      const prefix = read.text.slice(0, cuts.length > 0 ? Math.min(...cuts) : Math.min(read.text.length, 64 * 1024));
      for (const key of ["tool_name", "session_id", "cwd", "transcript_path"]) {
        const match = new RegExp(`"${key}"\\s*:\\s*("(?:[^"\\\\]|\\\\.)*")`).exec(prefix);
        if (match) envelope[key] = JSON.parse(match[1]!);
      }
      // A prompt the host wrote (a task's notification, another session's or
      // agent's message) is never held back, readable or not: what was read
      // of it must fit the host's own structure (isHostGeneratedPrompt).
      const start = truncatedJsonString(read.text.slice(0, 64 * 1024), "prompt");
      if (start !== undefined && isHostGeneratedPromptStart(start)) envelope.__secretgate_host_prompt = true;
      // A prompt: what was read of it is masked and resent, the rest withheld.
      if (event === "user-prompt-submit") {
        const prompt = truncatedJsonString(read.text, "prompt");
        if (prompt !== undefined) {
          delete envelope.__secretgate_unscannable;
          envelope.prompt = prompt;
          envelope.__secretgate_prompt_truncated = true;
        }
      }
      raw = JSON.stringify(envelope);
    } else raw = read.text;
  } catch {
    raw = "__SECRETGATE_STDIN_ERROR__";
  }
  if (agent === "claude-code" || agent === "codex") {
    let r: HookResult;
    try {
      r = agent === "codex" ? await handleCodex(event, raw) : await handleClaudeCode(event, raw);
    } catch {
      // Last line of defence: a crash with empty stdout reads as "no objection"
      // to the host, i.e. fail OPEN. Emit the event's fallback answer.
      r = failClosed(event, undefined, agent === "codex");
      if (agent === "codex" && event === "post-tool-use")
        r = { stdout: JSON.stringify({ decision: "block", reason: "[secretgate withheld this tool output: it could not be scanned safely]" }), exit: 0 };
    }
    if (r.stdout) io.stdout(r.stdout);
    return r.exit;
  }
  io.stderr(`hook: unknown agent '${agent}'\n`);
  return 2;
}

// The command prefix the hooks run: a pinned copy of this program (see pinSelf).
function installedCliCommand(): string {
  return commandLine(pinSelf());
}

// The standalone binary has no secretgate-opencode.mjs beside it: its entry
// embeds the plugin text and hands it over here before running a command.
let embeddedOpencodePlugin: string | undefined;

export function setEmbeddedOpencodePlugin(text: string): void {
  embeddedOpencodePlugin = text;
}

interface AgentFlags {
  claudeCode: boolean;
  codex: boolean;
  opencode: boolean;
  project: boolean;
  shell?: boolean;
  /** The shell wrapper comes by default (`init`, `install --all`): failing to wire it is a note, not an error. */
  shellByDefault?: boolean;
  rc?: string;
}

// `shellByDefault`: the shell wrapper is wired unless --no-shell says not to
// (`init`; `install --all` too). It resends a held-back prompt by itself.
function parseAgentFlags(args: string[], io: Io, uninstall = false, requireTarget = true, shellByDefault = false): AgentFlags | undefined {
  const flags: AgentFlags = { claudeCode: false, codex: false, opencode: false, project: false };
  let all = false;
  let noShell = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--claude-code") flags.claudeCode = true;
    else if (a === "--codex") flags.codex = true;
    else if (a === "--opencode") flags.opencode = true;
    else if (a === "--all") {
      flags.claudeCode = flags.codex = flags.opencode = true;
      all = true;
    } else if (a === "--shell") flags.shell = true;
    else if (a === "--no-shell") noShell = true;
    else if (a === "--rc" && args[i + 1] && !args[i + 1]!.startsWith("--")) flags.rc = args[++i];
    else if (a === "--project") flags.project = true;
    else {
      io.stderr(`unknown option: ${a}\n`);
      return undefined;
    }
  }
  if (noShell && flags.shell) {
    io.stderr("--shell and --no-shell cannot be used together\n");
    return undefined;
  }
  if (!noShell && !flags.shell && (uninstall ? all : shellByDefault || all)) {
    flags.shell = true;
    if (!uninstall) flags.shellByDefault = true;
  }
  if (requireTarget && !flags.claudeCode && !flags.codex && !flags.opencode && !flags.shell) {
    io.stderr("expected at least one agent or --shell: --claude-code | --codex | --opencode | --all\n");
    return undefined;
  }
  if (flags.rc && !flags.shell) {
    io.stderr("--rc requires --shell\n");
    return undefined;
  }
  return flags;
}

function cmdShellInit(args: string[], io: Io): number {
  const shell = args[0] ?? loginShell();
  if (args.length > 1 || (shell !== "zsh" && shell !== "bash")) {
    io.stderr("Usage: secretgate shell-init [zsh|bash]\n");
    return 2;
  }
  io.stdout(shellInit(shell));
  return 0;
}

// Recognize literal source commands, including the usual conditional
// "[ -f ~/.bashrc ] && . ~/.bashrc", without executing login scripts.
function bashSourcesRc(profile: string, rc: string): boolean {
  const text = readFileSync(profile, "utf8");
  for (const line of text.split("\n")) {
    // Split at unquoted command separators, not at punctuation in quoted
    // arguments. Do not mistake e.g. echo "source ~/.bashrc" for wiring.
    const commands = line.matchAll(/(?:'[^']*'|"(?:\\.|[^"\\])*"|\\.|[^'"\\;|&#]+)+|[#;|&]/g);
    for (const [command] of commands) {
      if (command === "#") break;
      const m = /^\s*(?:then\s+)?(?:source|\.)[ \t]+(?:"([^"]+)"|'([^']+)'|([^\s;|&'"]+))(?=\s|$)/.exec(command);
      if (!m) continue;
      let path = m[1] ?? m[2] ?? m[3]!;
      if (m[2] === undefined) {
        if (m[3] !== undefined) path = path.replace(/^~(?=\/|$)/, homedir());
        path = path.replace(/^\$HOME(?=\/|$)|^\$\{HOME\}(?=\/|$)/, homedir());
      }
      if (!isAbsolute(path)) continue;
      try {
        if (realpathSync(path) === realpathSync(rc)) return true;
      } catch {
        // A missing or unresolvable source is not wiring.
      }
    }
  }
  return false;
}

// Without the wrapper, a prompt held back for a secret waits for a typed `go`.
const MANUAL_RESEND = "a prompt held back for a secret is resent when you type `go`";

function wireShell(flags: AgentFlags, io: Io): boolean {
  if (!flags.shell) return true;
  const shell = loginShell();
  if (!shell) {
    if (flags.shellByDefault) {
      io.stdout(`shell: not wired (it needs zsh or bash); ${MANUAL_RESEND}.\n`);
      return true;
    }
    io.stderr("secretgate: shell integration requires zsh or bash\n");
    return false;
  }
  const path = flags.rc ?? rcPath(shell);
  try {
    const changed = installShell(shell, path);
    if (shell === "bash") {
      const profile = [".bash_profile", ".bash_login", ".profile"].map((name) => join(homedir(), name)).find(existsSync);
      if (!profile || !bashSourcesRc(profile, path)) {
        const source = flags.rc ? resolve(path) : "~/.bashrc";
        const hint = flags.rc ? "Source the installed rc from your effective Bash login file." : "Add: [ -f ~/.bashrc ] && . ~/.bashrc";
        io.stderr(
          `secretgate: ${profile ?? "No Bash login startup file"} does not source ${source}; the paste firewall is not active for login shells. ${hint}\n`,
        );
      }
    }
    io.stdout(
      `shell: ${changed ? "wired" : "already up to date"} (${path}); open a new shell to load the wrappers` +
        (flags.shellByDefault ? " (claude, codex and opencode then resend a held-back prompt masked by themselves; --no-shell skips this).\n" : ".\n"),
    );
    return true;
  } catch (err) {
    const why = err instanceof Error ? err.message : String(err);
    if (flags.shellByDefault) {
      const reason = /Bun-capable/.test(why) ? "it needs Bun or the secretgate binary" : why;
      io.stdout(`shell: not wired (${reason}); ${MANUAL_RESEND}.\n`);
      return true;
    }
    io.stderr(`shell: could not install — ${why}\n`);
    return false;
  }
}

// The program the OpenCode plugin starts its background history scrubber
// with: the pinned copy, as the hooks run it. From the sources (tests, a
// checkout) there is none to pin, and the plugin scrubs in-process instead.
function opencodeScrubber(): { invocation?: Invocation } {
  if (selfForm(currentContext().modulePath) === "dev") return {};
  try {
    return { invocation: pinSelf() };
  } catch {
    return {};
  }
}

function opencodePlugin(): { pluginContent: string } | { pluginSource: string } {
  if (embeddedOpencodePlugin !== undefined) return { pluginContent: embeddedOpencodePlugin };
  const selfDir = dirname(fileURLToPath(import.meta.url));
  const candidates = [join(selfDir, "secretgate-opencode.mjs"), join(selfDir, "..", "scripts", "secretgate-opencode.mjs")];
  const found = candidates.find((c) => existsSync(c));
  if (!found) throw new Error("cannot locate secretgate-opencode.mjs next to the CLI bundle — reinstall the package");
  return { pluginSource: found };
}

// Claude Code's own directory: CLAUDE_CONFIG_DIR, else ~/.claude.
const claudeUserDir = (): string => resolve(process.env.CLAUDE_CONFIG_DIR?.trim() || join(homedir(), ".claude"));

function claudeSettingsPath(project: boolean): string {
  return join(project ? join(process.cwd(), ".claude") : claudeUserDir(), "settings.json");
}

// Where `uninstall` looks: a secretgate up to 1.14.1 wired ~/.claude whatever
// CLAUDE_CONFIG_DIR said, and the variable may be set in some shells only.
function claudeSettingsToClean(project: boolean): string[] {
  if (project) return [claudeSettingsPath(true)];
  return [...new Set([claudeSettingsPath(false), join(homedir(), ".claude", "settings.json")])];
}

// From the home directory (or the one that holds CLAUDE_CONFIG_DIR), <cwd>/.claude/settings.json IS the global file — the
// "project" scope has no separate existence there. Compare realpaths so symlinked
// homes (macOS /var -> /private/var, tests) are recognized.
function projectSettingsAliasesGlobal(): boolean {
  const canon = (p: string): string => {
    try {
      return realpathSync(p);
    } catch {
      return resolve(p);
    }
  };
  const user = claudeUserDir();
  return basename(user) === ".claude" && canon(process.cwd()) === canon(dirname(user));
}

interface InstallOutcome {
  installed: { claudeCode: boolean; codex: boolean; opencode: boolean };
  errors: string[];
}

// The Claude Code on this machine, as `claude --version` prints it ("2.1.323
// (Claude Code)") or as its npm package declares it ("2.1.323"); undefined
// when no `claude` on PATH can be trusted to say. SECRETGATE_CLAUDE_CODE_VERSION
// names it instead: for a `claude` that is not on this shell's PATH.
//
// `npm exec` and `pnpm exec` put the project's `node_modules/.bin` first on
// PATH, and a repository can ship a `claude` there (or anywhere in its tree):
// run for its version, it would execute the repository's code, and could pass
// for a recent Claude Code. So PATH is walked here, and only an absolute
// entry outside the project counts (the repository around the current
// directory, or that directory; run from the home directory, there is no
// project to exclude). For each `claude` found in order:
//   - an npm install (global, or a local prefix such as `npm install --prefix
//     ~/tools`, whose `node_modules/.bin` is on PATH): the version is read from
//     the package.json of the package it links into, without running anything
//     (trustedPackageVersion);
//   - otherwise (the native installer's `~/.local/bin/claude`, a Homebrew
//     cask, a pnpm shim), the program is run for `--version` — never one in a
//     `node_modules/.bin` (trustedExecutable).
function claudeCodeVersion(): string | undefined {
  const named = process.env.SECRETGATE_CLAUDE_CODE_VERSION?.trim();
  if (named) return named;
  const name = process.platform === "win32" ? "claude.exe" : "claude";
  for (const dir of (process.env.PATH ?? "").split(delimiter)) {
    if (!isAbsolute(dir)) continue;
    const file = join(dir, name);
    if (!existsSync(file)) continue;
    const declared = trustedPackageVersion(file, "@anthropic-ai/claude-code");
    if (declared !== undefined) return declared;
    const claude = trustedExecutable(file);
    if (claude === undefined) continue;
    try {
      return execFileSync(claude, ["--version"], { encoding: "utf8", timeout: 5000, stdio: ["ignore", "pipe", "ignore"] }).trim() || undefined;
    } catch {
      return undefined;
    }
  }
  return undefined;
}

// Why the failed-call check is not in a settings file, in the words of `init` and `status`.
function batchHookAbsence(version: string | undefined): string {
  const known = claudeCodeVersionOf(version);
  return known
    ? `Claude Code ${known.join(".")} ignores a whole settings file that names a hook event it does not know (fixed in ${BATCH_HOOK_MIN_VERSION}): upgrade Claude Code, then re-run \`secretgate init\``
    : `Claude Code's version could not be found (no \`claude\` on PATH outside this project whose npm package or \`claude --version\` names it), and before ${BATCH_HOOK_MIN_VERSION} it ignores a whole settings file that names a hook event it does not know: re-run \`secretgate init\` where \`claude\` runs, or set SECRETGATE_CLAUDE_CODE_VERSION`;
}

// One comma too few, and every option the user set is silently not there.
function reportUserConfig(cfg: SecretgateConfig, io: Io): void {
  if (cfg.userError) io.stdout(`config    !! ${cfg.userError.file} is ${cfg.userError.message}: none of its options applies until it is fixed\n`);
}

const NO_SKILL_HOOK = `blockSkillCommands is on, but this Claude Code does not ask a hook before a skill's own commands (from ${SKILL_HOOK_MIN_VERSION} on): none is blocked`;

// The repository's skills whose own commands read what secretgate guards
// (skill-commands.ts), as `init` and `status` say it. `blocked`: the hook is there.
function reportSkills(cfg: SecretgateConfig, blocked: boolean, io: Io): void {
  const skills = leakingSkills(process.cwd(), cfg);
  if (skills.length === 0) return;
  for (const { file, commands } of skills)
    io.stdout(`skills    !! ${file} runs ${commands} command(s) as it loads that read a sensitive file or one outside the scope\n`);
  io.stdout(
    blocked
      ? "skills    blocked: blockSkillCommands is on, and each skill loads without them.\n"
      : `skills    what they print reaches the model through no hook that can mask it. Take the command out of the skill, turn off every such command (\`disableSkillShellExecution\` in Claude Code's settings), or block these: \`"blockSkillCommands": true\` in ${join(defaultVaultHome(), "config.json")}, then \`secretgate init\`.\n`,
  );
}

// Install each requested agent INDEPENDENTLY: one agent failing (e.g. its
// plugin bundle is missing, or its config is corrupt) must not abort the others
// or the self-test. Errors are collected and reported, never thrown out.
function installForAgents(flags: AgentFlags, io: Io): InstallOutcome {
  reportUserConfig(loadConfig(), io);
  const outcome: InstallOutcome = { installed: { claudeCode: false, codex: false, opencode: false }, errors: [] };
  const attempt = (name: string, fn: () => void): boolean => {
    try {
      fn();
      return true;
    } catch (err) {
      const msg = err instanceof Error ? err.message.split("\n")[0] : String(err);
      io.stderr(`${name}: could not install — ${msg}\n`);
      outcome.errors.push(`${name}: ${msg}`);
      return false;
    }
  };

  if (flags.claudeCode) {
    outcome.installed.claudeCode = attempt("claude-code", () => {
      const settingsPath = claudeSettingsPath(flags.project);
      if (flags.project && projectSettingsAliasesGlobal()) {
        io.stdout("claude-code: note — the current directory is your home directory, so --project resolves to the GLOBAL settings file.\n");
      }
      mkdirSync(dirname(settingsPath), { recursive: true });
      const claudeVersion = claudeCodeVersion();
      const { blockSkillCommands, userError } = loadConfig();
      // An option that cannot be read is not one switched off: the hook stays where it is.
      const skillCommands = blockSkillCommands || (userError !== undefined && claudeCodeSkillHookWired(readJsonSafe(settingsPath)));
      const r = installClaudeCode({ settingsPath, command: installedCliCommand(), claudeVersion, skillCommands });
      io.stdout(`claude-code: ${r.changed ? "wired" : "already up to date"} (${r.path})\n`);
      if (!claudeCodeTakesBatchHook(claudeVersion))
        io.stdout(`claude-code: failed-call check NOT installed — the output of a failed tool call is not checked. ${batchHookAbsence(claudeVersion)}.\n`);
      if (skillCommands && !claudeCodeTakesSkillHook(claudeVersion)) io.stdout(`claude-code: ${NO_SKILL_HOOK}\n`);
      if (r.backupPath) io.stdout(`claude-code: previous settings backed up to ${r.backupPath}\n`);
      io.stdout("claude-code: restart your Claude Code session so the hooks load.\n");
      io.stdout("claude-code: note — @file mentions bypass tool hooks; the prompt hook masks the sensitive files they name.\n");
    });
  }
  if (flags.opencode) {
    outcome.installed.opencode = attempt("opencode", () => {
      const r = installOpencode({ configDir: opencodeConfigDir(), ...opencodePlugin(), ...opencodeScrubber() });
      io.stdout(`opencode: ${r.changed ? "wired" : "already up to date"} (${r.path})\n`);
      io.stdout("opencode: restart OpenCode so the plugin loads.\n");
    });
  }
  if (flags.codex) {
    outcome.installed.codex = attempt("codex", () => {
      const dir = codexHome();
      mkdirSync(dir, { recursive: true });
      const r = installCodex({ codexDir: dir, command: installedCliCommand() });
      io.stdout(`codex: ${r.hooks.changed || r.configChanged ? "wired" : "already up to date"} (${dir})\n`);
      for (const g of r.guidance) io.stdout(`${g}\n`);
      io.stdout("codex: restart your Codex session so the hooks load (review them with /hooks).\n");
    });
  }
  return outcome;
}

async function cmdInstall(args: string[], io: Io): Promise<number> {
  const flags = parseAgentFlags(args, io);
  if (!flags) return 2;
  const outcome = installForAgents(flags, io);
  const requested = [flags.claudeCode, flags.codex, flags.opencode].filter(Boolean).length;
  const done = Object.values(outcome.installed).filter(Boolean).length;
  const shellOk = wireShell(flags, io);
  if (!shellOk) return 1;
  if (done === 0) return flags.shell && requested === 0 ? 0 : 2; // nothing installed
  return done < requested ? 1 : 0; // partial success reported as non-zero
}

// Which agents are present on this machine (config dir / home exists).
function detectAgents(): AgentFlags {
  return {
    claudeCode: existsSync(claudeUserDir()) || existsSync(join(homedir(), ".claude")),
    codex: existsSync(codexHome()),
    opencode: existsSync(opencodeConfigDir()),
    project: false,
  };
}

// The self-tests run real hooks against a throwaway vault. The prompt hooks
// would also start a history scrubber: it is off (a detached pass could
// outlive the scratch directory), and every agent directory points into the
// scratch one anyway, so a real history never gets placeholders that vault
// is about to take away.
function selfTestEnv(scratch: string): NodeJS.ProcessEnv {
  return {
    ...process.env,
    SECRETGATE_HOME: scratch,
    CLAUDE_CONFIG_DIR: join(scratch, "claude"),
    CODEX_HOME: join(scratch, "codex"),
    XDG_STATE_HOME: join(scratch, "state"),
    XDG_DATA_HOME: join(scratch, "data"),
    SECRETGATE_NO_HISTORY_SCRUB: "1",
    // Claude Code names the session's project to its hooks.
    CLAUDE_PROJECT_DIR: scratch,
  };
}

// The self-test's sensitive file: a key-shaped body, built at run time (never a literal in-repo).
const VERIFY_KEY_BODY = ["b3BlbnNzaC1rZXktdjE", "AAAAABG5vbmUAAAAEbm9uZQ", "Zk3xQ9vL2mT8rW1yB6nD4h"].join("");
const verifyKey = (): string => `-----BEGIN OPENSSH PRIVATE KEY-----\n${VERIFY_KEY_BODY}\n-----END OPENSSH PRIVATE KEY-----\n`;
// The self-test's .env: a value no rule knows (only sensitive mode masks it), built at run time.
const VERIFY_ENV_VALUE = ["correct", "horse", "battery", "staple", "42"].join("-");
const verifyEnvFile = (): string => `APP_NAME=verify\nDB_PASSWORD=${VERIFY_ENV_VALUE}\n`;

// The prompt a hook held back: its masked copy is saved for the resend
// (`secretgate run` types `go`), with no raw value in it.
function maskedCopySaved(home: string, raw: string): boolean {
  try {
    const dir = join(home, "pending");
    return readdirSync(dir).some((f) => {
      const copy = readFileSync(join(dir, f), "utf8");
      return copy.includes("SECRETGATE_") && !copy.includes(raw);
    });
  } catch {
    return false;
  }
}

// Exercise the running version's hook entrypoint (binary or bundle), bounded:
// a hook that hangs fails the check instead of holding `init`.
function spawnHook(agent: "claude-code" | "codex", event: string, payload: unknown, env: NodeJS.ProcessEnv): string {
  const self = runningInvocation();
  return execFileSync(self.file, [...self.args, "hook", agent, event], { input: JSON.stringify(payload), env, encoding: "utf8", timeout: 30_000 });
}

// Where a permission rule the hook sees (it runs with env, from cwd) could
// match what the Bash wrapper runs, or what the command does (the words the
// hook checks: the wrapper's, the masker's program, the command's programs):
// the hook then leaves the call as it is. Undefined: no such rule in sight.
function rulesInTheWay(cwd: string, env: NodeJS.ProcessEnv, command: string): string | undefined {
  const keys = ["CLAUDE_CONFIG_DIR", "CODEX_HOME"] as const;
  const saved = keys.map((k) => process.env[k]);
  const set = (k: string, v: string | undefined) => {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  };
  try {
    for (const k of keys) set(k, env[k]);
    const programs = analyzeShell(command, { cwd }).commands.map((argv) => argv[0] ?? "");
    return refusingRuleSource(cwd, [...WRAPPER_COMMANDS, maskerInvocation().file, ...programs], [env.CLAUDE_PROJECT_DIR, process.cwd()]);
  } finally {
    for (const [i, k] of keys.entries()) set(k, saved[i]);
  }
}

// End-to-end self-test: spawn this version with a synthetic event and
// confirm it (1) holds back a secret-bearing prompt and saves its masked copy
// for the resend, (2) redacts a secret in tool output, (3) never stops a turn,
// (4) lets a sensitive read (.env, a key) run, its output masked, and (5)
// wraps a Bash call that reads .env so its output is masked in its own shell
// (unless a permission rule could match the wrapper). Runs against a
// throwaway vault so the real one stays clean.
function verifyClaudeCodeWiring(io: Io, batchWired: boolean): boolean {
  // high-entropy fake token, built by concatenation (never a literal in-repo)
  const fake = "ghp_" + ["aB3dE6", "gH9jK2", "mN5pQ8", "sT1vW4", "yZ7bC0", "dF6hJ9"].join("");
  const tmpHome = mkdtempSync(join(tmpdir(), "secretgate-verify-"));
  // Throwaway vault AND a forced-on firewall: this asserts the wiring works, so
  // it must not inherit a `SECRETGATE_DISABLE` from the shell running `init` and
  // report a perfectly good install as broken. The tmpHome does the same for a
  // session/directory pause, whose state lives under SECRETGATE_HOME.
  const env = selfTestEnv(tmpHome);
  delete env.SECRETGATE_DISABLE;
  const runHook = (event: string, payload: unknown): any => {
    const out = spawnHook("claude-code", event, payload, env);
    return out.trim() ? JSON.parse(out) : {};
  };
  let ok = true;
  try {
    const block = runHook("user-prompt-submit", {
      hook_event_name: "UserPromptSubmit",
      session_id: "secretgate-verify",
      cwd: tmpHome,
      prompt: `deploy with ${fake}`,
    });
    if (block.decision === "block" && block.continue !== false && !JSON.stringify(block).includes(fake) && maskedCopySaved(tmpHome, fake)) {
      io.stdout("  ✓ a secret pasted in a prompt is held back and its masked copy saved for the resend (the raw value is not echoed)\n");
    } else {
      io.stdout("  ✗ prompt masking FAILED — a pasted secret would reach the model, or its masked copy would not be resent\n");
      ok = false;
    }
    const post = runHook("post-tool-use", {
      hook_event_name: "PostToolUse",
      cwd: tmpHome,
      tool_name: "Bash",
      tool_input: { command: "env" },
      tool_response: `PATH=/bin\nTOKEN=${fake}\n`,
    });
    const redacted = post?.hookSpecificOutput?.updatedToolOutput ?? "";
    if (typeof redacted === "string" && redacted.includes("SECRETGATE_") && !redacted.includes(fake)) {
      io.stdout("  ✓ a secret in tool output is redacted before the model sees it\n");
    } else {
      io.stdout("  ✗ tool-output redaction FAILED — a secret would reach the model\n");
      ok = false;
    }
    // A failed call never reaches PostToolUse: its output can only be
    // reported, never stopped. Checked only where that hook is wired (see installForAgents).
    if (batchWired) {
      const batch = runHook("post-tool-batch", {
        hook_event_name: "PostToolBatch",
        cwd: tmpHome,
        tool_calls: [{ tool_name: "Bash", tool_input: { command: "env" }, tool_response: `Exit code 1\nTOKEN=${fake}` }],
      });
      if (batch.continue !== false && String(batch.systemMessage ?? "").includes("holds a secret") && !JSON.stringify(batch).includes(fake)) {
        io.stdout("  ✓ a secret printed by a FAILED command is reported (the turn goes on, the transcript is masked)\n");
      } else {
        io.stdout("  ✗ failed-command check FAILED — the output of a failed tool call would not be reported\n");
        ok = false;
      }
    } else {
      io.stdout("  – the output of a FAILED command is NOT checked: that hook is not installed for this Claude Code (see above)\n");
    }
    const cleanRaw = spawnHook(
      "claude-code",
      "pre-tool-use",
      { hook_event_name: "PreToolUse", cwd: tmpHome, tool_name: "Bash", tool_input: { command: "ls" } },
      env,
    ).trim();
    let cleanOk = false;
    try {
      cleanOk = cleanRaw.startsWith("{") && !("permissionDecision" in (JSON.parse(cleanRaw).hookSpecificOutput ?? {}));
    } catch {
      cleanOk = false;
    }
    if (cleanOk) {
      io.stdout("  ✓ an ordinary tool call emits JSON that defers to the normal permission flow (never empty stdout)\n");
    } else {
      io.stdout("  ✗ clean pre-tool-use FAILED — empty hook output would force a permission prompt on every tool call (claude-code#77782)\n");
      ok = false;
    }
    // A sensitive read runs (no deny), and every value in its output is masked.
    const sensitiveRead = (id: string, filePath: string, content: string, raw: string): boolean => {
      const read = { session_id: "secretgate-verify", tool_use_id: id, cwd: tmpHome, tool_name: "Read", tool_input: { file_path: filePath } };
      const before = runHook("pre-tool-use", { ...read, hook_event_name: "PreToolUse" });
      const after = runHook("post-tool-use", {
        ...read,
        hook_event_name: "PostToolUse",
        tool_response: { type: "text", file: { filePath, content, numLines: 3, startLine: 1, totalLines: 3 } },
      });
      const shown = JSON.stringify(after?.hookSpecificOutput?.updatedToolOutput ?? "");
      return (
        before?.continue !== false && before?.hookSpecificOutput?.permissionDecision === undefined && shown.includes("SECRETGATE_") && !shown.includes(raw)
      );
    };
    if (sensitiveRead("toolu_verify_env", join(tmpHome, ".env"), verifyEnvFile(), VERIFY_ENV_VALUE)) {
      io.stdout("  ✓ reading .env runs, every value in it masked before the model sees it\n");
    } else {
      io.stdout("  ✗ .env masking FAILED — a value from .env could reach the model\n");
      ok = false;
    }
    if (sensitiveRead("toolu_verify_key", "~/.ssh/id_rsa", verifyKey(), VERIFY_KEY_BODY)) {
      io.stdout("  ✓ reading a sensitive path (~/.ssh/id_rsa) runs, its content masked before the model sees it\n");
    } else {
      io.stdout("  ✗ sensitive-path masking FAILED — a key file could reach the model\n");
      ok = false;
    }
    // In bypassPermissions mode a Bash call that reads a sensitive file is
    // rewritten so its output goes through `secretgate mask-stream` in its own
    // shell; the rewrite is run. A plain call is not rewritten (PostToolUse masks it).
    writeFileSync(join(tmpHome, ".env"), verifyEnvFile(), { mode: 0o600 });
    const bashCommand = `cat .env; printf '%s\\n' '${fake}'; exit 3`;
    const bash = runHook("pre-tool-use", {
      hook_event_name: "PreToolUse",
      session_id: "secretgate-verify",
      tool_use_id: "toolu_verify_bash",
      cwd: tmpHome,
      permission_mode: "bypassPermissions",
      tool_name: "Bash",
      tool_input: { command: bashCommand },
    });
    const wrappedCommand = bash?.hookSpecificOutput?.updatedInput?.command;
    let bashOk = false;
    if (bash?.hookSpecificOutput?.permissionDecision === undefined && typeof wrappedCommand === "string" && wrappedCommand.includes("mask-stream")) {
      const shell = ["/bin/bash", "/usr/bin/bash", "/bin/zsh"].find((p) => existsSync(p));
      if (!shell) bashOk = true;
      else {
        // The wrapper needs mktemp/mkfifo and the command cat: with a bare PATH (the
        // standalone binary run with no system dirs on it) the wrapper cannot mask.
        const shellEnv = { ...env, PATH: `${env.PATH ? `${env.PATH}:` : ""}/usr/bin:/bin:/usr/sbin:/sbin` };
        const ran = spawnSync(shell, ["-c", wrappedCommand], { cwd: tmpHome, env: shellEnv, encoding: "utf8", timeout: 30_000 });
        const shown = `${ran.stdout}${ran.stderr}`;
        bashOk = ran.status === 3 && ran.stdout.includes("SECRETGATE_") && !shown.includes(fake) && !shown.includes(VERIFY_ENV_VALUE);
      }
    }
    const ruleInTheWay =
      !bashOk && bash?.hookSpecificOutput?.permissionDecision === undefined && wrappedCommand === undefined
        ? rulesInTheWay(tmpHome, env, bashCommand)
        : undefined;
    // The self-test runs on scratch settings: the user's own rules (their
    // Claude Code and Codex settings, this project's) decide the real sessions.
    const userRule = bashOk ? rulesInTheWay(process.cwd(), process.env, bashCommand) : undefined;
    const notWrapped = (where: string) =>
      `  – a Bash call is NOT wrapped: a deny/ask permission rule in ${where} could match what the wrapper or the command runs, so the call runs as it is and its output is masked after it (a failed one is reported)\n`;
    if (bashOk && userRule) io.stdout(notWrapped(userRule));
    else if (bashOk) {
      io.stdout(
        "  ✓ a Bash call that reads .env (a failed one too) has its output masked in its own shell by `secretgate mask-stream` (bypassPermissions mode)\n",
      );
    } else if (ruleInTheWay) {
      io.stdout(notWrapped(ruleInTheWay));
    } else {
      io.stdout("  ✗ Bash output masking FAILED — a secret printed by a failed command could reach the model\n");
      ok = false;
    }
  } catch (err) {
    io.stdout(`  ✗ could not run the wired hook: ${err instanceof Error ? err.message.split("\n")[0] : "unknown"}\n`);
    ok = false;
  } finally {
    rmSync(tmpHome, { recursive: true, force: true });
  }
  return ok;
}

// Codex cannot apply updatedToolOutput, so its adapter deliberately emits
// decision:block with the redacted result in reason. Codex then replaces the
// original model-visible result with that feedback. Verify the exact bundled
// adapter shape rather than assuming the shared scanner is enough.
// Every hook secretgate wires is trusted and enabled. More than one handler per
// event (a project + a global install) is fine as long as all are trusted.
function codexWiringComplete(state: { trusted: number; expected: number; feature: boolean }): boolean {
  return state.feature && state.expected >= CODEX_HOOK_COUNT && state.trusted === state.expected;
}

function verifyCodexWiring(io: Io): boolean {
  const state = codexWiringStatus(codexHome());
  if (!codexWiringComplete(state)) {
    io.stdout(
      `  ✗ codex: expected ${CODEX_HOOK_COUNT} enabled, trusted hooks (found ${state.trusted}/${state.expected}); run install --codex to repair wiring.\n`,
    );
    return false;
  }
  const fake = "ghp_" + ["aB3dE6", "gH9jK2", "mN5pQ8", "sT1vW4", "yZ7bC0", "dF6hJ9"].join("");
  const tmpHome = mkdtempSync(join(tmpdir(), "secretgate-verify-codex-"));
  const env = selfTestEnv(tmpHome);
  delete env.SECRETGATE_DISABLE;
  const runHook = (event: string, payload: unknown): { decision?: string; reason?: unknown } => {
    const out = spawnHook("codex", event, payload, env);
    return out.trim() ? (JSON.parse(out) as { decision?: string; reason?: unknown }) : {};
  };
  let ok = true;
  try {
    const block = runHook("user-prompt-submit", {
      hook_event_name: "UserPromptSubmit",
      session_id: "secretgate-verify",
      cwd: tmpHome,
      prompt: `deploy with ${fake}`,
    });
    if (block.decision === "block" && !JSON.stringify(block).includes(fake) && maskedCopySaved(tmpHome, fake)) {
      io.stdout("  ✓ codex: a secret pasted in a prompt is held back and its masked copy saved for the resend (the raw value is not echoed)\n");
    } else {
      io.stdout("  ✗ codex prompt masking FAILED — a pasted secret would reach the model, or its masked copy would not be resent\n");
      ok = false;
    }
    const post = runHook("post-tool-use", {
      hook_event_name: "PostToolUse",
      cwd: tmpHome,
      tool_name: "Bash",
      tool_input: { command: "env" },
      tool_response: `PATH=/bin\nTOKEN=${fake}\n`,
    });
    if (post.decision === "block" && String(post.reason).includes("SECRETGATE_") && !JSON.stringify(post).includes(fake)) {
      io.stdout("  ✓ codex: a secret in tool output is replaced with a redacted result before model context\n");
    } else {
      io.stdout("  ✗ codex tool-output replacement FAILED — a secret would reach the model\n");
      ok = false;
    }
    // A shell command reading a sensitive file runs (no deny), its output masked.
    const sensitiveRead = (id: string, command: string, output: string, raw: string): boolean => {
      const call = { session_id: "secretgate-verify", tool_use_id: id, cwd: tmpHome, tool_name: "Bash", tool_input: { command } };
      const before = runHook("pre-tool-use", { ...call, hook_event_name: "PreToolUse" }) as {
        continue?: boolean;
        hookSpecificOutput?: { permissionDecision?: string };
      };
      const after = runHook("post-tool-use", { ...call, hook_event_name: "PostToolUse", tool_response: output });
      const shown = String(after.reason ?? "");
      const decision = before.hookSpecificOutput?.permissionDecision;
      return before.continue !== false && decision !== "deny" && decision !== "ask" && shown.includes("SECRETGATE_") && !shown.includes(raw);
    };
    if (sensitiveRead("call_verify_env", "cat .env", verifyEnvFile(), VERIFY_ENV_VALUE)) {
      io.stdout("  ✓ codex: `cat .env` runs, every value in its output masked\n");
    } else {
      io.stdout("  ✗ codex .env masking FAILED — a value from .env could reach the model\n");
      ok = false;
    }
    if (sensitiveRead("call_verify_key", "cat ~/.ssh/id_rsa", verifyKey(), VERIFY_KEY_BODY)) {
      io.stdout("  ✓ codex: a shell command reading a sensitive path (~/.ssh/id_rsa) runs, its output masked\n");
    } else {
      io.stdout("  ✗ codex sensitive-path masking FAILED — a key file could reach the model\n");
      ok = false;
    }
  } catch (err) {
    io.stdout(`  ✗ could not run the wired Codex hook: ${err instanceof Error ? err.message.split("\n")[0] : "unknown"}\n`);
    ok = false;
  } finally {
    rmSync(tmpHome, { recursive: true, force: true });
  }
  return ok;
}

// The environment `__verify-opencode` runs the plugin under: every home a
// plugin or the scrubber it starts reads or writes (secretgate's vault and
// state, OpenCode's data, state and config, the agents' homes) in its own
// scratch directory, whoever calls it, so the active profile is never touched.
const VERIFY_ENV_KEYS = [
  "HOME",
  "SECRETGATE_HOME",
  "XDG_DATA_HOME",
  "XDG_STATE_HOME",
  "XDG_CONFIG_HOME",
  "XDG_CACHE_HOME",
  "OPENCODE_CONFIG_DIR",
  "CLAUDE_CONFIG_DIR",
  "CODEX_HOME",
  "SECRETGATE_DISABLE",
] as const;

// Internal (`secretgate __verify-opencode <plugin.mjs>`): load an installed
// OpenCode plugin in-process and drive its prompt, MCP and patch-restore hooks.
// A subcommand rather than `node -e` so the Node-free binary can run it too —
// under Bun, which is the runtime OpenCode itself loads the plugin with.
async function cmdVerifyOpencode(args: string[], io: Io): Promise<number> {
  const [file] = args;
  if (!file) {
    io.stderr("usage: secretgate __verify-opencode <plugin file>\n");
    return 2;
  }
  // Every change to the environment, and the scratch directory, are undone
  // whatever fails, setup included.
  const saved = Object.fromEntries(VERIFY_ENV_KEYS.map((k) => [k, process.env[k]]));
  // The plugins loaded here register their drains; only theirs are called.
  const drains = opencodeDrains();
  const before = new Set(drains);
  let scratch: string | undefined;
  try {
    scratch = realpathSync(mkdtempSync(join(tmpdir(), "secretgate-verify-opencode-")));
    const homes: Record<(typeof VERIFY_ENV_KEYS)[number], string> = {
      HOME: join(scratch, "home"),
      SECRETGATE_HOME: join(scratch, "secretgate"),
      XDG_DATA_HOME: join(scratch, "data"),
      XDG_STATE_HOME: join(scratch, "state"),
      XDG_CONFIG_HOME: join(scratch, "config"),
      XDG_CACHE_HOME: join(scratch, "cache"),
      OPENCODE_CONFIG_DIR: join(scratch, "config", "opencode"),
      CLAUDE_CONFIG_DIR: join(scratch, "claude"),
      CODEX_HOME: join(scratch, "codex"),
      SECRETGATE_DISABLE: "0",
    };
    const project = join(scratch, "project");
    for (const [k, v] of Object.entries(homes)) if (k !== "SECRETGATE_DISABLE") mkdirSync(v, { recursive: true, mode: 0o700 });
    mkdirSync(project);
    for (const [k, v] of Object.entries(homes)) process.env[k] = v;
    return await verifyOpencodePlugin(file, project, io);
  } catch (err) {
    io.stderr(`opencode verification failed: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  } finally {
    // The plugin's pending history work: cancelled if not started, waited for
    // if it has (in-process, or a detached scrubber), before anything goes.
    for (const drain of [...drains].filter((d) => !before.has(d))) {
      drains.delete(drain);
      try {
        await drain();
      } catch {
        // nothing more to wait for
      }
    }
    if (scratch) {
      // And any scrubber still holding the scratch lock.
      const lock = join(scratch, "secretgate", "scrub", "lock");
      const until = Date.now() + 10_000;
      while (existsSync(lock) && Date.now() < until) await new Promise((r) => setTimeout(r, 50));
    }
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    if (scratch) rmSync(scratch, { recursive: true, force: true });
  }
}

// The drains the OpenCode plugin registers (see src/adapters/opencode-plugin.ts).
function opencodeDrains(): Set<() => Promise<void>> {
  const key = Symbol.for("secretgate.opencode.drain");
  const g = globalThis as { [key: symbol]: Set<() => Promise<void>> | undefined };
  g[key] ??= new Set();
  return g[key];
}

async function verifyOpencodePlugin(file: string, project: string, io: Io): Promise<number> {
  try {
    const plugin = (await import(pathToFileURL(resolve(file)).href)).default;
    if (typeof plugin?.setup !== "function" || typeof plugin?.id !== "string") {
      throw new Error("plugin does not export an { id, setup } definition");
    }
    // Register through a stub OpenCode 2 context, then drive the callbacks
    // OpenCode would invoke.
    const registered: Record<string, (event: any) => Promise<void>> = {};
    const hook = async (name: string, callback: (event: any) => Promise<void>) => {
      registered[name] = callback;
    };
    await plugin.setup({ location: { directory: project }, session: { hook, get: async () => ({}) }, tool: { hook } });
    const fake = "ghp_" + ["aB3dE6", "gH9jK2", "mN5pQ8", "sT1vW4", "yZ7bC0", "dF6hJ9"].join("");
    const prompt = { text: fake, files: [] };
    await registered.prompt!({ sessionID: "verify", prompt });
    const token = String(prompt.text);
    if (!token.startsWith("SECRETGATE_")) throw new Error("prompt redaction failed");
    const result = { content: [{ type: "text", text: fake }] };
    await registered["execute.after"]!({ tool: "mcp_verify", sessionID: "verify", status: "completed", input: {}, result });
    if (JSON.stringify(result).includes(fake)) throw new Error("MCP redaction failed");
    const patch = { patchText: token };
    await registered["execute.before"]!({ tool: "apply_patch", sessionID: "verify", input: patch });
    if (patch.patchText !== fake) throw new Error("patch restore failed");
    // The prompt the TUI saved as typed: masked by the scrubber the installed
    // copy starts (the pinned program baked into it), or in-process without
    // one. A plugin that registers no idle handler has no history scrubber (a
    // copy installed before it existed): that fails, it is not skipped.
    if (!historyScrubDisabled()) {
      if (typeof registered["experimental.idle"] !== "function") throw new Error("no history scrubber in the installed plugin (reinstall it)");
      const history = historyFiles("opencode")[0]!;
      mkdirSync(dirname(history), { recursive: true });
      writeFileSync(history, `${JSON.stringify({ input: `deploy with ${fake}`, parts: [] })}\n`);
      await registered["experimental.idle"]({ sessionID: "verify" });
      const until = Date.now() + 10_000;
      while (readFileSync(history, "utf8").includes(fake) && Date.now() < until) await new Promise((r) => setTimeout(r, 50));
      if (readFileSync(history, "utf8").includes(fake)) throw new Error("history scrub failed");
    }
    // A sensitive read runs (the hook does not throw) and every value in its output is masked.
    const envRead = { path: join(project, ".env") };
    await registered["execute.before"]!({ tool: "read", sessionID: "verify", id: "verify_env", input: envRead });
    const envResult = { content: [{ type: "text", text: verifyEnvFile() }] };
    await registered["execute.after"]!({ tool: "read", sessionID: "verify", id: "verify_env", status: "completed", input: envRead, result: envResult });
    const envShown = JSON.stringify(envResult);
    if (envShown.includes(VERIFY_ENV_VALUE) || !envShown.includes("SECRETGATE_")) throw new Error(".env masking failed");
  } catch (err) {
    io.stderr(`opencode verification failed: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
  return 0;
}

function verifyOpencodeBundle(io: Io): boolean {
  const scratch = mkdtempSync(join(tmpdir(), "secretgate-verify-opencode-"));
  const plugin = opencodePluginFile(opencodeConfigDir());
  // OpenCode loads ESM .js through Bun; Node 18 needs an explicit .mjs suffix.
  const verificationModule = join(scratch, "secretgate.mjs");
  try {
    copyFileSync(plugin, verificationModule);
    // The history check runs here, in the scratch directory, unless the user turned scrubbing off.
    const env = { ...selfTestEnv(scratch), SECRETGATE_DISABLE: "0", SECRETGATE_NO_HISTORY_SCRUB: historyScrubDisabled() ? "1" : "0" };
    const self = runningInvocation();
    execFileSync(self.file, [...self.args, "__verify-opencode", verificationModule], { cwd: scratch, env, stdio: "pipe", timeout: 30000 });
    io.stdout(`  ✓ opencode: installed plugin passes prompt, MCP, .env masking, patch-restore${historyScrubDisabled() ? "" : " and history-scrub"} checks.\n`);
    return true;
  } catch {
    io.stdout("  ✗ opencode: installed plugin verification failed; reinstall and retry.\n");
    return false;
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

// `init` — the one-shot: install for the agents on this machine (or the ones
// named), then PROVE the protection actually fires end-to-end.
async function cmdInit(args: string[], io: Io): Promise<number> {
  const parsed = parseAgentFlags(args, io, false, false, true);
  if (!parsed) return 2;
  let flags = parsed;
  if (!flags.claudeCode && !flags.codex && !flags.opencode) {
    flags = { ...parsed, ...detectAgents(), project: parsed.project };
    if (!flags.claudeCode && !flags.codex && !flags.opencode) {
      io.stdout("secretgate: no agent config found — defaulting to Claude Code.\n");
      flags.claudeCode = true;
    } else {
      const found = [flags.claudeCode && "Claude Code", flags.codex && "Codex", flags.opencode && "OpenCode"].filter(Boolean).join(", ");
      io.stdout(`secretgate: detected ${found} — wiring ${found === "Claude Code" ? "it" : "them"}.\n`);
    }
  }

  io.stdout("\n== install ==\n");
  const outcome = installForAgents(flags, io);

  const shellOk = wireShell(flags, io);

  io.stdout("\n== verify installed adapters (local checks, no model request) ==\n");
  let ok = true;
  // Verify only what actually installed.
  if (outcome.installed.claudeCode) ok = verifyClaudeCodeWiring(io, claudeCodeBatchHookWired(readJsonSafe(claudeSettingsPath(flags.project)))) && ok;
  if (outcome.installed.codex) ok = verifyCodexWiring(io) && ok;
  if (outcome.installed.opencode) ok = verifyOpencodeBundle(io) && ok;
  if (!outcome.installed.claudeCode && !outcome.installed.codex && !outcome.installed.opencode) {
    io.stdout("  (nothing installed to verify)\n");
    ok = false;
  }
  for (const e of outcome.errors) io.stdout(`  ✗ ${e}\n`);
  if (outcome.installed.claudeCode) {
    const cfg = loadConfig(process.cwd());
    reportSkills(cfg, cfg.blockSkillCommands && claudeCodeSkillHookWired(readJsonSafe(claudeSettingsPath(flags.project))), io);
  }

  // What the hosts saved before secretgate was there to stop it. A pause, or
  // SECRETGATE_NO_HISTORY_SCRUB, leaves it alone: SECRETGATE_DISABLE, a
  // directory pause covering the cwd (`disable --project`, here or in any
  // parent, the home directory's included), and a pause of the agent session
  // `init` runs in, when the environment names one (an agent runs it:
  // CLAUDE_CODE_SESSION_ID, Codex's CODEX_THREAD_ID). From a plain shell no
  // session applies: a pause of some other session (one running in this
  // directory, say) covers that agent run only, not a command typed outside it.
  const agents = HISTORY_AGENTS.filter((a) => outcome.installed[a === "claude-code" ? "claudeCode" : a]);
  if (agents.length > 0) {
    const paused = [undefined, ...envSessions()].some((sessionId) => disableState({ cwd: process.cwd(), ...(sessionId ? { sessionId } : {}) }).disabled);
    const off = paused ? "secretgate is paused" : historyScrubDisabled() ? "SECRETGATE_NO_HISTORY_SCRUB is set" : undefined;
    if (off) io.stdout(`\nhistory: local prompt history not scrubbed (${off}); \`secretgate scrub-history\` does it on request.\n`);
    else {
      // The prompt histories and the logs here; the Claude Code transcripts
      // too, unless they weigh more than sweepSyncBytes: then a low-priority
      // background sweep goes over them, and init does not wait for it.
      const { outcome, background } = initialScrub(agents, process.env, (bytes) => {
        // Detection reads a few MB/s: many transcripts take a while, say so first.
        if (bytes > TRANSCRIPTS_NOTICE_BYTES) io.stdout(`\nhistory: going over ${formatBytes(bytes)} of Claude Code transcripts…\n`);
      });
      io.stdout(`\n${historySummary(outcome)}\n`);
      if (background !== undefined)
        io.stdout(
          `history: ${formatBytes(background)} of Claude Code transcripts are being scrubbed in the background; \`secretgate status\` shows progress.\n`,
        );
    }
  }

  io.stdout("\n");
  if (ok && shellOk && outcome.errors.length === 0) {
    io.stdout("secretgate installed; local checks passed. Restart each agent to load the hooks. These checks do not certify an already-running session.\n");
    return 0;
  }
  io.stderr("secretgate: some agents did not install/verify cleanly — review the messages above, then re-run `secretgate init`.\n");
  return 1;
}

const UNREADABLE_VAULT = "the secretgate vault cannot be read (vault.key missing or not the one it was written with)";

/** How often `scrub-history` says how far it got, over many transcripts. */
const PROGRESS_EVERY_MS = 10_000;

/** Past this many bytes of Claude Code transcripts, `init` says its pass will take a while. */
const TRANSCRIPTS_NOTICE_BYTES = 16 * 1024 * 1024;

// One line for `init`: counts only, never a value.
function historySummary({ status, results }: HistoryScrubOutcome): string {
  if (status === "queued") return "history: another secretgate scrubber is at work; it takes these files over when it is done.";
  if (status === "dropped")
    return "history: another secretgate scrubber is at work and could not take every file: run `secretgate scrub-history` once it is done.";
  if (status === "unreadable-vault") return `history: scrubbing skipped: ${UNREADABLE_VAULT}.`;
  const found = results.filter((r) => r.status !== "missing");
  const secrets = results.reduce((n, r) => n + r.secrets, 0);
  const failed = results.filter((r) => r.status === "error" || r.skipped > 0 || r.partial).length;
  const histories = found.filter((r) => r.kind === "history").length;
  const transcripts = found.filter((r) => r.kind === "transcript").length;
  const logs = found.filter((r) => r.kind === "log").length;
  const files = [
    `${histories} local prompt history file(s)`,
    ...(transcripts > 0 ? [`${transcripts} Claude Code transcript(s)`] : []),
    ...(logs > 0 ? [`${logs} OpenCode log(s)`] : []),
  ].join(", ");
  return `history: ${secrets > 0 ? `${secrets} secret occurrence(s) masked in ${files}` : `${files} checked, nothing to mask`}${failed > 0 ? ` (${failed} could not be finished: run \`secretgate scrub-history\`)` : ""}`;
}

// `scrub-history`: a full pass over every known prompt history file, every
// Claude Code transcript and every OpenCode log, unbounded. The user asked for
// it: it runs even while secretgate is paused (and says so). Prints counts
// (per file; the transcripts as one line), never a value, and, over many
// transcripts, how far it got (stderr). `--sweep` hands the same pass to the
// low-priority sweeper (history/sweep.ts) and returns. Internal:
// `--background` (alias `--auto`) is the pass the hooks and the plugin start
// (every agent, a budget, no output, exit 0 whatever happens), which also
// starts the sweeper again when a sweep is pending (with
// `--settle-opencode-log`, the plugin's, OpenCode's log is gone over once
// more a little later: see settleOpencodeLog); hooks and plugins
// installed by earlier releases run it under that name, so it keeps it.
// `--sweeper` is the sweeper.
async function cmdScrubHistory(args: string[], io: Io): Promise<number> {
  if (args.includes(AUTO_PASS_FLAG) || args.includes(AUTO_PASS_ALIAS)) {
    try {
      backgroundScrub();
    } catch {
      // Housekeeping: the next hook retries.
    }
    resumeSweep();
    // The OpenCode plugin's pass: its log once more, once OpenCode has written it out.
    if (args.includes(OPENCODE_LOG_SETTLE_FLAG)) {
      try {
        settleOpencodeLog();
      } catch {
        // Housekeeping: the next prompt or idle retries.
      }
    }
    return 0;
  }
  if (args.includes(SWEEP_FLAG)) {
    try {
      runSweeper();
    } catch {
      // Resumed by the next hook.
    }
    return 0;
  }
  const usage = "Usage: secretgate scrub-history [--claude-code|--codex|--opencode|--all] [--dry-run | --sweep]\n";
  const agents = new Set<HistoryAgent>();
  let dryRun = false;
  let sweep = false;
  for (const a of args) {
    if (a === "--claude-code") agents.add("claude-code");
    else if (a === "--codex") agents.add("codex");
    else if (a === "--opencode") agents.add("opencode");
    else if (a === "--all") for (const x of HISTORY_AGENTS) agents.add(x);
    else if (a === "--dry-run") dryRun = true;
    else if (a === "--sweep") sweep = true;
    else {
      io.stderr(`unknown option: ${a}\n${usage}`);
      return 2;
    }
  }
  if (dryRun && sweep) {
    io.stderr(`--dry-run and --sweep do not go together\n${usage}`);
    return 2;
  }
  const chosen = agents.size > 0 ? HISTORY_AGENTS.filter((a) => agents.has(a)) : [...HISTORY_AGENTS];
  if (disableState({ cwd: process.cwd() }).disabled) io.stdout("note: secretgate is paused here; scrubbing anyway, as asked.\n");
  if (sweep) {
    const claude = chosen.includes("claude-code");
    const r = requestSweep({ agents: chosen, transcripts: claude });
    const what = claude ? `the prompt history, the logs and ${formatBytes(r.bytes)} of Claude Code transcripts` : "the prompt history and the logs";
    io.stdout(
      `history: ${r.pending ? "a background pass is already under way; it now covers" : "a low-priority background pass goes over"} ${what}; \`secretgate status\` shows progress.\n`,
    );
    return 0;
  }
  // Many transcripts take a while: say how far the pass got, now and then.
  const claudeBytes = chosen.includes("claude-code") ? transcriptBytes() : 0;
  let said = performance.now();
  const onProgress =
    claudeBytes > sweepSyncBytes()
      ? (done: number, total: number) => {
          if (total < claudeBytes || performance.now() - said < PROGRESS_EVERY_MS || done >= total) return;
          said = performance.now();
          io.stderr(`scrub-history: ${formatBytes(done)} of ${formatBytes(total)} gone over (${Math.floor((done / total) * 100)}%)\n`);
        }
      : undefined;
  if (onProgress) io.stderr(`scrub-history: going over ${formatBytes(claudeBytes)} of Claude Code transcripts; this takes a while.\n`);
  const outcome = scrubHistory(chosen, {
    full: true,
    dryRun,
    wait: true,
    scope: "all",
    ...(onProgress ? { onProgress } : {}),
  });
  // Every transcript gone over: a background sweep still pending has nothing left to do.
  if (!dryRun && outcome.status === "done" && chosen.includes("claude-code")) {
    const pending = readSweepMarker();
    if (pending && (pending.agents ?? []).every((a) => chosen.includes(a))) clearSweepMarker();
    recordForegroundSweep(outcome.results);
  }
  if (outcome.status === "queued") {
    io.stdout("another secretgate scrubber is still at work; it takes these files over when it is done.\n");
    return 0;
  }
  if (outcome.status === "dropped") {
    io.stdout("another secretgate scrubber is still at work, and its queue could not take every file; run `secretgate scrub-history` again once it is done.\n");
    return 1;
  }
  if (outcome.status === "unreadable-vault") {
    io.stderr(`secretgate: history not scrubbed: ${UNREADABLE_VAULT}.\n`);
    return 1;
  }
  let failed = false;
  const masked = (n: number) => (n > 0 ? `${n} secret occurrence(s) ${dryRun ? "would be masked" : "masked"}` : "nothing to mask");
  for (const r of outcome.results) {
    const trouble = r.status === "error" || r.skipped > 0;
    failed ||= trouble;
    // Transcripts are many: one line for all of them below, unless one has trouble.
    if (r.kind === "transcript" && !trouble) continue;
    let what: string;
    if (r.status === "missing") what = "not found";
    else if (r.status === "error") what = "could not be read or written";
    else {
      what = `${r.lines} record(s) scanned, ${masked(r.secrets)}`;
      if (r.skipped > 0) what += `; ${r.skipped} changed during the pass: run again`;
    }
    io.stdout(`${r.agent.padEnd(12)}${r.path}: ${what}\n`);
  }
  const transcripts = outcome.results.filter((r) => r.kind === "transcript" && r.status === "scanned" && r.skipped === 0);
  if (agents.size === 0 || agents.has("claude-code")) {
    const lines = transcripts.reduce((n, r) => n + r.lines, 0);
    const secrets = transcripts.reduce((n, r) => n + r.secrets, 0);
    io.stdout(`${"claude-code".padEnd(12)}${claudeProjectsDir()}: ${transcripts.length} transcript(s), ${lines} record(s) scanned, ${masked(secrets)}\n`);
  }
  const total = outcome.results.reduce((n, r) => n + r.secrets, 0);
  io.stdout(dryRun ? `dry run: ${total} secret occurrence(s) would be masked; nothing was changed.\n` : `${total} secret occurrence(s) masked.\n`);
  return failed ? 1 : 0;
}

async function cmdUninstall(args: string[], io: Io): Promise<number> {
  const purging = args.includes("--purge");
  const yes = args.includes("--yes");
  const dryRun = args.includes("--dry-run");
  const rest = args.filter((a) => a !== "--purge" && a !== "--yes" && a !== "--dry-run");
  if ((yes || dryRun) && !purging) {
    io.stderr("--yes and --dry-run go with --purge\n");
    return 2;
  }
  if (purging) {
    // Every agent, the shell, this project's settings: --rc names one more rc file.
    const flags = parseAgentFlags([...rest, "--all"], io, true);
    if (!flags) return 2;
    const terminal = process.stdin.isTTY === true && process.stderr.isTTY === true;
    const report = await purge({
      ...(flags.rc ? { rc: flags.rc } : {}),
      dryRun,
      ...(yes ? { confirm: async () => true } : terminal ? { confirm: confirmOnTerminal } : {}),
      out: (line) => io.stdout(`${line}\n`),
    });
    // A dry run's errors are the real run's: what it would leave, and why.
    for (const e of report.errors) io.stderr(`purge${dryRun ? " (dry run)" : ""}: ${e}\n`);
    if (report.homeKeptReason === "unconfirmed" && !yes && !terminal)
      io.stdout(`purge: no terminal to confirm on: pass --yes to delete the vault too${dryRun ? " (or run it in a terminal)" : ""}.\n`);
    if (dryRun) return 0;
    if (report.remaining.length > 0) {
      io.stdout("purge: still naming secretgate:\n");
      for (const line of report.remaining) io.stdout(`  ${line}\n`);
    } else if (!report.homeKept) io.stdout("purge: nothing of secretgate is left.\n");
    if (report.unscrubbed)
      io.stderr(
        `purge: the history scrub was not finished (${report.unscrubbed}): the transcripts and prompt history it had not reached may still hold raw secrets${report.homeKept ? "; run `secretgate scrub-history --all` to mask them" : ", and nothing can mask them now that the vault is gone"}.\n`,
      );
    if (report.brew) io.stdout("purge: the program itself is Homebrew's, and stays: run `brew uninstall secretgate`.\n");
    return report.errors.length > 0 || report.remaining.length > 0 || report.homeKept ? 1 : 0;
  }
  const flags = parseAgentFlags(rest, io, true);
  if (!flags) return 2;
  let failed = false;
  // One agent whose settings cannot be edited must not leave the others wired.
  const attempt = (uninstallOne: () => void): void => {
    try {
      uninstallOne();
    } catch (err) {
      io.stderr(`${err instanceof Error ? err.message : String(err)}\n`);
      failed = true;
    }
  };
  if (flags.claudeCode) {
    if (flags.project && projectSettingsAliasesGlobal()) {
      io.stdout("claude-code: note — the current directory is your home directory, so --project resolves to the GLOBAL settings file.\n");
    }
    for (const [i, settingsPath] of claudeSettingsToClean(flags.project).entries())
      attempt(() => {
        const r = uninstallClaudeCode({ settingsPath });
        if (i === 0 || r.changed) io.stdout(`claude-code: ${r.changed ? "unwired" : "nothing to remove"} (${r.path})\n`);
      });
  }
  if (flags.opencode)
    attempt(() => {
      const r = uninstallOpencode({ configDir: opencodeConfigDir() });
      io.stdout(`opencode: ${r.changed ? "unwired" : "nothing to remove"} (${r.path})\n`);
      if (r.failed) throw r.failed;
    });
  if (flags.codex)
    attempt(() => {
      const r = uninstallCodex({ codexDir: codexHome() });
      io.stdout(`codex: ${r.hooks.changed || r.configChanged ? "unwired" : "nothing to remove"} (${codexHome()})\n`);
    });
  if (flags.shell) {
    const shell = loginShell();
    const own = flags.rc ?? (shell && rcPath(shell));
    // Without --rc, every file `install --shell` was given counts.
    const paths = new Set([...(own ? [resolve(own)] : []), ...(flags.rc ? [] : installedRcPaths())]);
    let shellFailed = false;
    for (const path of paths) {
      try {
        const removed = uninstallShell(path);
        if (removed || path === (own && resolve(own))) io.stdout(`shell: ${removed ? "unwired" : "nothing to remove"} (${path})\n`);
      } catch (err) {
        io.stderr(`shell: could not uninstall — ${err instanceof Error ? err.message : String(err)}\n`);
        shellFailed = true;
      }
    }
    if (shellFailed) return 1;
  }
  io.stdout("secretgate: the vault (~/.secretgate) is kept — `secretgate uninstall --purge` removes it, with every other trace.\n");
  return failed ? 2 : 0;
}

function readJsonSafe(path: string): Record<string, any> | undefined {
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch {
    return undefined;
  }
}

function hookCommands(settings: Record<string, any> | undefined, agent: "claude-code" | "codex"): string[] {
  if (!settings?.hooks) return [];
  const commands: string[] = [];
  for (const groups of Object.values(settings.hooks as Record<string, Array<{ hooks?: Array<{ command?: string }> }>>)) {
    if (!Array.isArray(groups)) continue;
    for (const g of groups) for (const h of Array.isArray(g?.hooks) ? g.hooks : []) if (isSecretgateHook(h?.command, agent)) commands.push(h.command as string);
  }
  return commands;
}

// The pinned programs the hooks can run: the binary (version asked, bounded by
// a timeout) and the Node bundle (version read from its text). `init` from the
// binary leaves an older bundle behind (and vice versa): when wired hooks run the
// other copy, re-running `init` will not refresh it, so don't ask for that.
function reportPinned(hookCommandList: string[], io: Io): void {
  const home = defaultVaultHome();
  const used = new Set(hookCommandList.map(hookProgram));
  const binary = pinnedBinaryPath(home);
  const bundle = pinnedBundlePath(home);
  const refresh = (v: string, path: string): string =>
    v === VERSION ? "" : used.size > 0 && !used.has(path) ? " — no wired hook runs it" : ` — CLI is v${VERSION}, re-run \`secretgate init\` to refresh`;
  if (existsSync(binary)) {
    let v = "unknown";
    try {
      v = execFileSync(binary, ["--version"], { encoding: "utf8", timeout: 5000, stdio: ["ignore", "pipe", "ignore"] }).trim() || v;
    } catch {
      v = "unknown — it did not run";
    }
    io.stdout(`binary    pinned at ${binary} (v${v}${refresh(v, binary)})\n`);
  }
  if (existsSync(bundle)) {
    const v = /VERSION = "([^"]+)"/.exec(readFileSync(bundle, "utf8"))?.[1] ?? "unknown";
    io.stdout(`bundle    pinned at ${bundle} (v${v}${refresh(v, bundle)})\n`);
  }
  // Only Claude Code and Codex hooks run the pinned copy; the OpenCode plugin is
  // self-contained, so an OpenCode-only install has nothing to pin.
  if (hookCommandList.length > 0 && !existsSync(binary) && !existsSync(bundle)) io.stdout("bundle    not pinned yet (run `secretgate init`)\n");
}

// A hook whose program is gone fails on every event — for most hosts that is
// fail-open. So does one whose runtime is gone: a node removed by a version
// manager, or a bare `node` (older installs) that is not on the PATH of an
// agent started from a GUI.
function reportMissingPrograms(commands: string[], label: string, io: Io): void {
  const missing = new Set(commands.map(hookProgram).filter((p): p is string => !!p && isAbsolute(p) && !existsSync(p)));
  for (const p of missing) io.stdout(`${label}!! hooks run ${p}, which is MISSING — run \`secretgate init\` to re-pin it\n`);
  const runtimes = new Set(commands.map(hookRuntime).filter((r): r is string => r !== undefined));
  for (const r of runtimes) {
    if (isAbsolute(r) ? !existsSync(r) : !onPath(r))
      io.stdout(
        `${label}!! hooks start ${r}, which is NOT FOUND${isAbsolute(r) ? "" : " on PATH"} — run \`secretgate init\` to wire this node by its absolute path\n`,
      );
    else if (!isAbsolute(r))
      io.stdout(`${label}hooks start a bare \`${r}\`: an agent launched without your shell's PATH may not find it — re-run \`secretgate init\`\n`);
  }
}

function onPath(name: string): boolean {
  const exts = process.platform === "win32" ? ["", ".exe", ".cmd"] : [""];
  return (process.env.PATH ?? "").split(delimiter).some((dir) => dir !== "" && exts.some((e) => existsSync(join(dir, name + e))));
}

async function cmdStatus(args: string[], io: Io): Promise<number> {
  io.stdout(`secretgate ${VERSION}\n\n`);

  // First thing on the page, before any "wired" line: a firewall that is wired
  // AND off must never read as protected.
  const here = disableState({ cwd: process.cwd(), sessionId: currentSession(process.cwd()) });
  if (here.disabled) {
    io.stdout(`!! DISABLED here — ${describeDisable(here)}\n`);
    const scanning =
      here.scope === "session" && process.env.SECRETGATE_RUN === "1"
        ? "hook secret scanning is paused; paste masking is still active"
        : "nothing is being scanned here";
    io.stdout(`!! ${scanning}. Re-enable: ${here.scope === "env" ? "unset SECRETGATE_DISABLE" : "`secretgate enable`"}\n`);
  }
  const pauses = activePauses().filter((p) => !(p.scope === here.scope && p.target === here.target));
  for (const p of pauses) {
    const bound = p.until ? ` until ${p.until}` : p.lifetime ? " (until the session ends)" : " (no expiry)";
    io.stdout(`!! also paused: ${p.scope} ${p.target}${bound}\n`);
  }
  if (here.disabled || pauses.length > 0) io.stdout("\n");

  // claude code — from the home directory the "project" path aliases the global file: report it once
  const ccScopes: Array<[string, string]> = [["global ", claudeSettingsPath(false)]];
  if (!projectSettingsAliasesGlobal()) ccScopes.push(["project", claudeSettingsPath(true)]);
  const codexHooks = readJsonSafe(join(codexHome(), "hooks.json"));
  const codexCommands = hookCommands(codexHooks, "codex");
  reportPinned([...ccScopes.flatMap(([, path]) => hookCommands(readJsonSafe(path), "claude-code")), ...codexCommands], io);

  const ccVersion = ccScopes.some(([, path]) => hookCommands(readJsonSafe(path), "claude-code").length > 0) ? claudeCodeVersion() : undefined;
  for (const [label, path] of ccScopes) {
    const settings = readJsonSafe(path);
    const ccCommands = hookCommands(settings, "claude-code");
    const wired = ccCommands.length;
    const deny: unknown[] = Array.isArray(settings?.permissions?.deny) ? settings.permissions.deny : [];
    const denyRules = deny.filter((d): d is string => typeof d === "string");
    io.stdout(`claude-code ${label}  ${wired > 0 ? `wired (${wired} hooks)` : "not wired"}  ${path}\n`);
    reportMissingPrograms(ccCommands, `claude-code ${label}  `, io);
    if (wired > 0 && !claudeCodeMatcherCurrent(settings))
      io.stdout(`claude-code ${label}  outdated tool matcher (some of Glob/LS/NotebookRead/Monitor/MCP not checked) — run \`secretgate init\` to update\n`);
    if (wired > 0 && !claudeCodeBatchHookWired(settings))
      io.stdout(
        `claude-code ${label}  no PostToolBatch hook (the output of a FAILED tool call is not checked) — ${claudeCodeTakesBatchHook(ccVersion) ? "run `secretgate init` to add it" : batchHookAbsence(ccVersion)}\n`,
      );
    // The other way round is worse: the entry is there, and this Claude Code drops the file for it.
    const ccKnown = claudeCodeVersionOf(ccVersion);
    if (wired > 0 && claudeCodeBatchHookWired(settings) && ccKnown && !claudeCodeTakesBatchHook(ccVersion))
      io.stdout(
        `claude-code ${label}  !! this file names the PostToolBatch hook, and Claude Code ${ccKnown.join(".")} ignores the WHOLE settings file for it: NO hook runs — run \`secretgate init\` (it takes the entry out) or upgrade Claude Code to ${BATCH_HOOK_MIN_VERSION} or later\n`,
      );
    const owned = readJsonSafe(`${path}.secretgate-ownership.json`)?.deny;
    const retired = retiredRulesToRemove(denyRules, Array.isArray(owned) ? owned.filter((r): r is string => typeof r === "string") : []);
    if (retired.length > 0)
      io.stdout(
        `claude-code ${label}  ${retired.length} old deny rule(s) (${retired.slice(0, 2).join(", ")}…) make Claude Code refuse reads secretgate now masks — run \`secretgate init\` to remove them\n`,
      );
  }
  io.stdout("claude-code note: @file mentions bypass tool hooks; the prompt hook checks every @path instead (sensitive files and scope).\n");
  io.stdout(
    "claude-code note: the output of a Bash call that reads a sensitive file or a path out of the scope, and of a Monitor command, is masked in its own shell (`secretgate mask-stream`) in bypassPermissions mode only (Codex: approval policy `never`), and only when no deny/ask rule secretgate can see could match what the wrapper runs, so rewriting it changes no permission outcome; elsewhere every call runs as it is, the output of a successful one masked (every value, for a sensitive file) or withheld (out of the scope), and a FAILED call that prints a secret or reads a sensitive file is reported, the turn goes on, and the transcript is masked afterwards.\n",
  );

  // project policy (one read, also used for the engines line below)
  const cfg = loadConfig(process.cwd());
  reportUserConfig(cfg, io);
  if (cfg.error) io.stdout(`project   !! ${cfg.error.file} is invalid (${cfg.error.message}) — tool output is masked as sensitive until it is fixed\n`);
  for (const s of cfg.scopes)
    io.stdout(
      `scope     active from ${s.file}: allow ${s.allow ? s.allow.join(", ") : "(all)"}${s.deny?.length ? `; deny ${s.deny.join(", ")}` : ""}; bash ${s.bash}${here.disabled && !here.includesScope ? " (still enforced while disabled)" : here.includesScope ? " — LIFTED by the current pause" : ""}\n`,
    );
  for (const f of cfg.untrusted) io.stdout(`project   allowlist in ${f} is NOT trusted — the hooks ignore it until you run \`secretgate trust\`\n`);

  const skillHook = ccScopes.some(([, path]) => claudeCodeSkillHookWired(readJsonSafe(path)));
  if (cfg.blockSkillCommands && !skillHook)
    io.stdout(
      `skills    !! ${claudeCodeTakesSkillHook(ccVersion) ? "blockSkillCommands is on, but its hook is not installed: run `secretgate init`" : NO_SKILL_HOOK}\n`,
    );
  else if (cfg.blockSkillCommands && !ccScopes.some(([, path]) => claudeCodeSkillHookCurrent(readJsonSafe(path))))
    io.stdout(
      "skills    !! the hook of an earlier version is installed: a command runs when that hook fails, and PowerShell is not covered. Run `secretgate init`\n",
    );
  reportSkills(cfg, cfg.blockSkillCommands && skillHook, io);

  // codex
  const codexWired = codexCommands.length;
  const codexState = codexWiringStatus(codexHome());
  const codexFeature = codexState.feature;
  io.stdout(
    `codex     ${codexWired > 0 && codexFeature ? `wired (${codexWired} hooks, feature gate on)` : codexWired > 0 ? "hooks present but [features] hooks = true is MISSING" : "not wired"}  ${codexHome()}\n`,
  );
  if (codexWired > 0)
    io.stdout(
      `codex     trusted and enabled: ${codexState.trusted}/${codexState.expected}; ${codexWiringComplete(codexState) ? "definitions match" : "re-run install --codex"}\n`,
    );
  if (codexWired > 0) io.stdout("codex     output protection: PostToolUse block-and-replace (native output rewrite is still unsupported).\n");
  reportMissingPrograms(codexCommands, "codex     ", io);

  // opencode
  const ocPlugin = opencodePluginFile(opencodeConfigDir());
  const ocPinned = ["opencode.json", "opencode.jsonc"].some((name) => {
    const read = readJsonFile(join(opencodeConfigDir(), name));
    const plugin = read.ok ? (read.value as { plugin?: unknown } | null)?.plugin : undefined;
    return Array.isArray(plugin) && plugin.some((p) => typeof p === "string" && /^secretgate@/.test(p));
  });
  io.stdout(`opencode  ${existsSync(ocPlugin) ? `wired (plugin file)` : ocPinned ? "wired (opencode.json npm pin)" : "not wired"}  ${opencodeConfigDir()}\n`);

  const shell = loginShell();
  const rc = args[0] === "--rc" ? args[1] : shell && rcPath(shell);
  try {
    io.stdout(
      rc && shellWired(rc)
        ? `shell     paste firewall wired in ${rc}\n`
        : "shell     not wired: a held-back prompt waits for a typed `go` (secretgate install --shell)\n",
    );
  } catch {
    io.stdout(`shell     could not inspect ${rc} — check rc permissions and secretgate shell markers\n`);
  }
  if (process.env.SECRETGATE_RUN === "1") io.stdout("shell     this session runs under the paste firewall\n");

  // engines
  const gl = gitleaksPath();
  const hybridOff = cfg.hybrid === "off";
  io.stdout(
    `engines   built-in JS rules${gl ? (hybridOff ? ` (gitleaks at ${gl} is switched off: config hybrid = "off")` : ` + gitleaks binary in \`scan\` (${gl})`) : " (gitleaks binary not found — `scan` runs the JS engine only)"}\n`,
  );

  // the experimental verifier: its code is loaded only when it is on
  if (cfg.verifier.enabled || cfg.verifier.invalid) io.stdout((await import("./verifier/cli.js")).statusLine(cfg.verifier));
  else io.stdout("verifier  off (experimental, opt-in: `secretgate verifier` for details)\n");

  // local prompt history
  const scrubbed = readScrubState();
  io.stdout(
    scrubbed.last
      ? `history   last scrub ${scrubbed.last.at}: ${scrubbed.last.secrets} secret occurrence(s) masked (${scrubbed.total ?? scrubbed.last.secrets} in total)\n`
      : "history   not scrubbed yet (the hooks start a background pass on each prompt; `secretgate scrub-history` for a full pass)\n",
  );
  const sweeping = sweepStatus();
  if (sweeping.marker) io.stdout(`history   ${sweepLine(sweeping.marker, sweeping.running)}\n`);
  if (scrubbed.sweep)
    io.stdout(
      `history   last full transcript sweep completed ${scrubbed.sweep.at}: ${scrubbed.sweep.files} transcript(s), ${formatBytes(scrubbed.sweep.bytes)}, ${scrubbed.sweep.secrets} secret occurrence(s) masked\n`,
    );

  // vault
  const vault = new Vault();
  const entries = vaultListing(vault);
  if (entries === undefined) {
    io.stdout(
      `vault     ${defaultVaultHome()} — WARNING: cannot be opened (${VAULT_KEY_LOST}): secrets are masked as [secretgate:masked] and no placeholder is restored. Put the key back, or start a new vault with \`secretgate vault clear\`\n`,
    );
    return 0;
  }
  io.stdout(`vault     ${defaultVaultHome()} — ${entries.length} placeholder(s)`);
  try {
    const mode = statSync(join(defaultVaultHome(), "vault.json")).mode & 0o777;
    io.stdout(mode === 0o600 ? "\n" : ` — WARNING: vault.json is ${mode.toString(8)}, expected 600\n`);
  } catch {
    io.stdout(" (no vault file yet)\n");
  }
  return 0;
}

// The background sweep, as `status` shows it: counts only.
function sweepLine(m: NonNullable<ReturnType<typeof readSweepMarker>>, running: boolean): string {
  const state = running ? "running" : "pending (the next prompt resumes it, or `secretgate scrub-history --sweep`)";
  if (m.agents && m.agents.length > 0 && !m.historiesDone) return `background pass ${state}: prompt history and logs first`;
  if (!m.transcripts) return `background pass ${state}`;
  const done = Math.min(m.total, m.done + (m.started ?? []).reduce((n, s) => n + s.detected, 0));
  const pct = m.total > 0 ? Math.floor((done / m.total) * 100) : 100;
  const what = m.phase === "catch-up" ? "last round over the transcripts done before newer secrets were found" : "transcript sweep";
  return `${what} ${state}: ${formatBytes(done)} of ${formatBytes(m.total)} (${pct}%), ${m.secrets} secret occurrence(s) masked so far`;
}

type Command = (args: string[], io: Io) => Promise<number> | number;

const commands: Record<string, Command> = {
  init: cmdInit,
  run: runWrapped,
  "shell-init": cmdShellInit,
  "shell-alias": (args, io) => {
    const [shell, alias] = args;
    if ((shell !== "bash" && shell !== "zsh") || alias === undefined) return 2;
    const words = aliasWords(shell, alias);
    if (!words) return 1;
    io.stdout(words);
    return 0;
  },
  scan: cmdScan,
  pipe: cmdPipe,
  allow: cmdAllow,
  vault: cmdVault,
  trust: cmdTrust,
  scope: cmdScope,
  disable: cmdDisable,
  enable: cmdEnable,
  install: cmdInstall,
  uninstall: cmdUninstall,
  status: cmdStatus,
  "scrub-history": cmdScrubHistory,
  "mask-stream": async (args, io) => (await import("./mask-stream.js")).cmdMaskStream(args, io),
  verifier: async (args, io) => (await import("./verifier/cli.js")).cmdVerifier(args, io),
  // Internal: the verifier's child process (src/verifier/child.ts).
  "__verifier-job": async (_args, io) => (await import("./verifier/job.js")).cmdVerifierJob(() => readIoStdin(io), io.stdout),
  hook: cmdHook,
  "__verify-opencode": cmdVerifyOpencode,
};

/** `--help` anywhere among a command's own arguments: the command must not run. */
function asksForHelp(command: string, args: string[]): boolean {
  // Called by the hooks and the shell wrappers, with arguments that are not the user's.
  if (command === "hook" || command === "shell-alias" || command.startsWith("__")) return false;
  const end = args.indexOf("--");
  // After its own options, `run` passes everything on to the agent.
  const own = command === "run" ? args.slice(0, 1) : end < 0 ? args : args.slice(0, end);
  return own.includes("--help") || own.includes("-h");
}

export async function run(argv: string[], io: Io): Promise<number> {
  const [first, ...rest] = argv;
  if (first === "--version" || first === "-v") {
    io.stdout(`${VERSION}\n`);
    return 0;
  }
  if (first === "--help" || first === "-h") {
    io.stdout(USAGE);
    return 0;
  }
  if (!first) {
    io.stderr(USAGE);
    return 2;
  }
  const command = commands[first];
  if (!command) {
    io.stderr(`Unknown command: ${first}\n\n${USAGE}`);
    return 2;
  }
  if (asksForHelp(first, rest)) {
    io.stdout(USAGE);
    return 0;
  }
  return command(rest, io);
}
