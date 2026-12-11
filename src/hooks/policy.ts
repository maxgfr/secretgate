import { basename, relative, resolve } from "node:path";
import type { SecretgateConfig } from "../config.js";
import { canonical, expandHome, sensitivePathMatch, sensitiveShellRead, TREE_LIMIT, withPathCache } from "../paths.js";
import { isPolicyFile, mayModify, toolCallScopeViolation } from "../scope.js";
import { analyzeShell, type ShellAnalysis, secretgateInvocation } from "../shell-paths.js";
import type { NormalizedToolCall } from "./tool-call.js";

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
//   4. a sensitive path (.env, keys…): the output is masked as sensitive
//      (every value in it) — withheld for secretgate's own vault —, skipped
//      while paused.
// When several apply, the most protective wins. A shell command is analysed
// once, for all of them. Placeholder restore runs after this, in the host adapter.

export interface PreDecision {
  action: "mask-output" | "withhold-output" | "warn";
  reason: string;
}

const RANK: Record<PreDecision["action"], number> = { warn: 0, "mask-output": 1, "withhold-output": 2 };

/** The most protective of several decisions (withhold > mask > warn), with every reason: a warning is not lost to a stronger action. */
export function strongest(decisions: ReadonlyArray<PreDecision | undefined>): PreDecision | undefined {
  const all = decisions.filter((d): d is PreDecision => d !== undefined).sort((a, b) => RANK[b.action] - RANK[a.action]);
  if (all.length === 0) return undefined;
  return { action: all[0]!.action, reason: all.map((d) => d.reason).join(" ") };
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

// secretgate's own vault (and its key) maps every placeholder back to its
// value: nothing of it is the model's to read, masked or not.
const VAULT_HIT = "secretgate vault";

function sensitiveDecision(call: NormalizedToolCall, cfg: SecretgateConfig, cwd: string, analysis: ShellAnalysis | undefined): PreDecision | undefined {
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
    case "other":
      for (const p of call.paths) {
        const hit = sensitivePathMatch(p, cfg.allowlist, cwd);
        if (hit) return deny(p, hit);
      }
      return undefined;
    case "search": {
      // Glob lists names; only a content search (Grep) can print a file.
      if (!call.content) return undefined;
      for (const p of call.paths) {
        // A sensitive directory itself counts: `**/.ssh/**` matches `~/.ssh`.
        const hit = sensitivePathMatch(p, cfg.allowlist, cwd);
        if (hit) return deny(p, hit);
      }
      const pattern = call.pattern ? patternLooksSensitive(call.pattern, call.searchRoot ?? ".", cfg.allowlist, cwd) : undefined;
      return pattern ? deny(pattern, "search pattern naming sensitive files") : undefined;
    }
    case "shell": {
      if (!analysis) return undefined;
      const base = shellCwd(call, cwd);
      const hit = sensitiveShellRead(analysis, cfg.allowlist, base);
      if (!hit) return undefined;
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
      if (sensitivePathMatch(resolve(base, expandHome(hit.raw)), cfg.allowlist, base) === VAULT_HIT) return deny(hit.raw, VAULT_HIT);
      return masked(`secretgate: this command reads '${hit.raw}', which looks sensitive, so every value in its output is masked.`);
    }
    default:
      return undefined;
  }
}

const shellCwd = (call: NormalizedToolCall, cwd: string): string => (call.workdir ? resolve(cwd, expandHome(call.workdir)) : cwd);

export function preToolPolicy(call: NormalizedToolCall, cfg: SecretgateConfig, cwd: string, opts: { disabled: boolean }): PreDecision | undefined {
  return withPathCache(() => {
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
    if (!opts.disabled) {
      decisions.push(sensitiveDecision(call, cfg, cwd, analysis));
    }
    return strongest(decisions);
  });
}
