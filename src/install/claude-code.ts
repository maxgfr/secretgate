import { placeOurGroup } from "./hook-groups.js";
import { isSecretgateHook } from "./hook-marker.js";
import { assertWithin, type EditReport, editJsonFile } from "./json-merge.js";
import { nextRestorePoint } from "./restore-point.js";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { dirname } from "node:path";

// secretgate installs no deny rule any more. A `permissions.deny` rule makes
// Claude Code refuse the call natively, and secretgate never stops the agent:
// a sensitive file is read, and its output masked (every value in it) by the
// hooks; an @file mention is checked by the prompt hook. Every rule it used to
// install is retired, and `init` removes the ones it owns.

// The rules secretgate 1.5 – 1.12 installed.
const FORMER_DENY_RULES = [
  "Read(**/.env)",
  "Read(**/.env.local)",
  "Read(**/.env.*.local)",
  "Read(**/.envrc)",
  "Read(**/.dev.vars)",
  "Read(~/.aws/**)",
  "Read(**/.aws/**)",
  "Read(~/.ssh/**)",
  "Read(**/.ssh/**)",
  "Read(~/.kube/config)",
  "Read(**/.kube/config)",
  "Read(**/.netrc)",
  "Read(**/.npmrc)",
  "Read(**/.docker/config.json)",
  "Read(**/.git-credentials)",
  "Read(**/.pgpass)",
  "Read(**/.pypirc)",
  "Read(~/.secretgate/vault.json)",
  "Read(~/.secretgate/vault.key)",
];

// Rules older versions installed and `init` now removes: every one of them.
export const RETIRED_DENY_RULES = [
  ...FORMER_DENY_RULES,
  "Read(**/*.pem)",
  "Read(**/*.key)",
  "Read(**/id_rsa*)",
  "Read(**/id_ed25519*)",
  "Read(**/id_ecdsa*)",
  "Read(**/credentials.json)",
  "Read(**/*.p12)",
  "Read(**/*.pfx)",
  "Read(**/*.tfstate)",
];

// Everything secretgate <= 1.4 installed, before it recorded ownership.
const LEGACY_DENY_RULES = [
  "Read(**/.env)",
  "Read(**/.env.local)",
  "Read(**/.env.*.local)",
  "Read(**/*.pem)",
  "Read(**/*.key)",
  "Read(**/id_rsa*)",
  "Read(**/id_ed25519*)",
  "Read(**/id_ecdsa*)",
  "Read(~/.aws/**)",
  "Read(**/.aws/**)",
  "Read(~/.ssh/**)",
  "Read(**/.ssh/**)",
  "Read(~/.kube/config)",
  "Read(**/.kube/config)",
  "Read(**/.netrc)",
  "Read(**/.npmrc)",
  "Read(**/.docker/config.json)",
  "Read(**/credentials.json)",
];

// The <= 1.4 rules secretgate 1.5 – 1.12 still shipped. An upgrade left them
// in place, so they never showed up among the rules it added.
const LEGACY_KEPT_RULES = LEGACY_DENY_RULES.filter((r) => FORMER_DENY_RULES.includes(r));

/**
 * Pre-ownership (<= 1.4) rules that are secretgate's although no record names
 * them: the complete legacy set when there is no record yet, or every legacy
 * rule still shipped — all present, none recorded — when an upgrade wrote a
 * record listing only the rules it added (secretgate 1.5 – 1.7.0).
 */
function unrecordedLegacyRules(deny: readonly unknown[], recorded: string[] | undefined): string[] {
  if (recorded === undefined) return LEGACY_DENY_RULES.every((r) => deny.includes(r)) ? LEGACY_DENY_RULES : [];
  return LEGACY_KEPT_RULES.every((r) => deny.includes(r) && !recorded.includes(r)) ? LEGACY_KEPT_RULES : [];
}

/**
 * Retired rules that are secretgate's to remove: recorded as installed by it,
 * or part of a complete pre-ownership (<= 1.4) rule set — all 18 of those
 * together can only come from secretgate. A lone rule the user wrote stays.
 */
export function retiredRulesToRemove(deny: string[], owned: string[]): string[] {
  const legacyInstall = LEGACY_DENY_RULES.every((r) => deny.includes(r));
  return RETIRED_DENY_RULES.filter((r) => deny.includes(r) && (owned.includes(r) || legacyInstall));
}

// Identifies OUR hook entries regardless of how the CLI is invoked
// (`secretgate hook claude-code …`, `node …/secretgate.mjs hook claude-code …`).

// PostToolUse redaction is the linchpin control, so it fires on EVERY tool
// (matcher "*") — an allow-list would silently miss MCP tools, custom tools and
// any future tool, letting their output reach the model unredacted. The
// deep-walk handles whatever shape the result has. PreToolUse stays targeted:
// its decisions (sensitive, scope, tamper) and restore apply to the file, search and shell tools
// named here, plus MCP tools (whose path arguments are checked too); any
// secret another tool pulls in is still redacted by PostToolUse. Monitor by
// name: a `Bash` matcher sees its command too (Claude Code 2.1.314), but as a
// Bash call whose `updatedInput` has no effect, so nothing masked its events.
const PRE_TOOL_MATCHER = "Read|Grep|Glob|LS|Edit|Write|MultiEdit|NotebookEdit|NotebookRead|Bash|Monitor|mcp__.*";

//
// PostToolUse only fires for a call that SUCCEEDED. A failed one (a shell
// command that exits non-zero, an MCP error result) goes to PostToolUseFailure,
// which can neither replace the output nor stop the turn. PostToolBatch is the
// one hook that still sees that output on its way to the model: it receives
// every result of the batch as the model will read it, and reports a secret
// in it (it never stops the turn; the transcript is masked afterwards).
//
// PostToolBatch is a recent event, and Claude Code before 2.1.101 ignores the
// WHOLE settings file when it names a hook event it does not know (its
// changelog for 2.1.101; seen on 2.0.0, where no hook ran and a pasted token
// went to the model). Checked on the npm releases: with PostToolBatch in the
// same file, a UserPromptSubmit hook did not run on 2.0.0 nor 2.1.100, in
// user or project settings, and did on 2.1.101 and 2.1.263. So that entry is
// written only for a Claude Code known to tolerate it; an older or unknown
// one keeps the hooks it runs, and `init` and `status` say the check is off.
export const BATCH_HOOK_MIN_VERSION = "2.1.101";

/**
 * The version in what `claude --version` printed: "2.1.323 (Claude Code)", or
 * the bare number. Exactly that shape — a number found anywhere in other
 * output (a wrapper that prints its own version first, a pre-release, a
 * different program) is not a version of Claude Code, and reads as unknown.
 */
export function claudeCodeVersionOf(output: string | undefined): [number, number, number] | undefined {
  const m = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?: \(Claude Code\))?$/.exec((output ?? "").trim());
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : undefined;
}

/** Is this Claude Code at `min` or later? Unknown or unreadable: no. */
function atLeast(version: string | undefined, min: string): boolean {
  const have = claudeCodeVersionOf(version);
  if (!have) return false;
  const need = min.split(".").map(Number);
  for (let i = 0; i < 3; i++) if (have[i] !== need[i]) return have[i]! > need[i]!;
  return true;
}

/** Does this Claude Code take a settings file that names PostToolBatch? */
export const claudeCodeTakesBatchHook = (version: string | undefined): boolean => atLeast(version, BATCH_HOOK_MIN_VERSION);

// PreSkillShellCommand runs before a command a skill runs as it loads, since
// this version (Claude Code's hooks reference); one before it warns about an
// event it does not know at every start.
export const SKILL_HOOK_MIN_VERSION = "2.1.332";

/** Does this Claude Code ask a hook about the commands a skill runs as it loads? */
export const claudeCodeTakesSkillHook = (version: string | undefined): boolean => atLeast(version, SKILL_HOOK_MIN_VERSION);

// Stop scrubs the local prompt history at the end of each turn, for what the
// host writes there after the prompt hook has run.
//
// `mustRun`: the action is blocked when the hook cannot start, fails or times
// out (Claude Code's `onFailure: "block"`; by default it goes on). Only the
// skill-command hook has it: nothing comes after it to mask what the command
// prints, and Claude Code knows the field since 2.1.295, before that hook. On
// any other event it would turn a Node that moved into an agent that takes no
// prompt and runs no tool, and secretgate never stops the agent.
const EVENTS: Array<{ event: string; arg: string; matcher?: string; since?: string; optional?: boolean; mustRun?: boolean }> = [
  { event: "UserPromptSubmit", arg: "user-prompt-submit" },
  { event: "PreToolUse", arg: "pre-tool-use", matcher: PRE_TOOL_MATCHER },
  { event: "PostToolUse", arg: "post-tool-use", matcher: "*" },
  { event: "PostToolBatch", arg: "post-tool-batch", since: BATCH_HOOK_MIN_VERSION },
  // Only with `blockSkillCommands`. The two tools that run such commands.
  {
    event: "PreSkillShellCommand",
    arg: "pre-skill-shell-command",
    matcher: "Bash|PowerShell",
    since: SKILL_HOOK_MIN_VERSION,
    optional: true,
    mustRun: true,
  },
  { event: "Stop", arg: "stop" },
];

/** Is a settings file wired with the current PreToolUse matcher? */
export function claudeCodeMatcherCurrent(settings: Record<string, any> | undefined): boolean {
  const groups = settings?.hooks?.PreToolUse;
  if (!Array.isArray(groups)) return false;
  return groups.some((g: HookGroup) => g.matcher === PRE_TOOL_MATCHER && (g.hooks ?? []).some((h) => isSecretgateHook(h.command, "claude-code")));
}

const eventWired = (settings: Record<string, any> | undefined, event: string): boolean => {
  const groups = settings?.hooks?.[event];
  return Array.isArray(groups) && groups.some((g: HookGroup) => (g.hooks ?? []).some((h) => isSecretgateHook(h.command, "claude-code")));
};

/** Is a settings file wired with the hook that checks failed tool calls? */
export const claudeCodeBatchHookWired = (settings: Record<string, any> | undefined): boolean => eventWired(settings, "PostToolBatch");

/** Is a settings file wired with the hook that can block a skill's own commands? */
export const claudeCodeSkillHookWired = (settings: Record<string, any> | undefined): boolean => eventWired(settings, "PreSkillShellCommand");

/** Is that hook wired as this version writes it: for both shells, and blocking when it fails? */
export function claudeCodeSkillHookCurrent(settings: Record<string, any> | undefined): boolean {
  const groups = settings?.hooks?.PreSkillShellCommand;
  if (!Array.isArray(groups)) return false;
  return groups.some(
    (g: HookGroup) => g.matcher === "Bash|PowerShell" && (g.hooks ?? []).some((h) => isSecretgateHook(h.command, "claude-code") && h.onFailure === "block"),
  );
}

interface HookGroup {
  matcher?: string;
  hooks: Array<{ type: string; command: string; timeout?: number; onFailure?: "block" }>;
}

const ours = (handler: unknown): boolean => isSecretgateHook((handler as { command?: unknown } | null)?.command, "claude-code");

const holdsOurs = (groups: unknown): boolean => Array.isArray(groups) && groups.some((g) => Array.isArray(g?.hooks) && g.hooks.some(ours));

// Our group for an event updated where it is, or taken out (group undefined);
// every other entry stays where it was, as it was (see hook-groups.ts).
function placeOurs(hooks: Record<string, unknown>, event: string, group: HookGroup | undefined): void {
  if (group === undefined && !Array.isArray(hooks[event])) return;
  const { groups } = placeOurGroup(hooks[event], ours, group);
  if (groups.length > 0) hooks[event] = groups;
  else delete hooks[event];
}

export interface InstallOptions {
  settingsPath: string;
  /** how the agent should invoke the CLI, e.g. `node /home/u/.secretgate/bin/secretgate.mjs` */
  command: string;
  /** The Claude Code that will read the file, as `claude --version` prints
   *  it. PostToolBatch is written only for one that tolerates it. */
  claudeVersion?: string;
  /** Wire the hook that can block the commands a skill runs as it loads (`blockSkillCommands`). */
  skillCommands?: boolean;
  /** The tree the settings belong to: a symlinked settings file is written
   *  through only when it resolves inside it. Default: the directory that
   *  holds `.claude/` — the project for project settings, the home directory
   *  for the global ones. */
  root?: string;
}

// Both files secretgate touches, checked before either is read or written: a
// link that leaves the tree stops the whole operation (see assertWithin).
function settingsTree(settingsPath: string, root: string | undefined): { ownershipPath: string; within: string[] } {
  const ownershipPath = `${settingsPath}.secretgate-ownership.json`;
  const within = [root ?? dirname(dirname(settingsPath))];
  assertWithin(settingsPath, within);
  assertWithin(ownershipPath, within);
  return { ownershipPath, within };
}

export function installClaudeCode({ settingsPath, command, root, claudeVersion, skillCommands = false }: InstallOptions): EditReport {
  const { ownershipPath, within } = settingsTree(settingsPath, root);
  const previous = existsSync(ownershipPath) ? JSON.parse(readFileSync(ownershipPath, "utf8")) : {};
  // Nothing of secretgate's in the file yet: what it holds is what an uninstall gives back.
  let clean = true;
  const report = editJsonFile(
    settingsPath,
    (s) => {
      if (EVENTS.some(({ event }) => holdsOurs(s.hooks?.[event]))) clean = false;
      s.hooks ??= {};
      for (const { event, arg, matcher, since, optional, mustRun } of EVENTS) {
        if ((since && !atLeast(claudeVersion, since)) || (optional && !skillCommands)) {
          // Not for this Claude Code, or not asked for: ours is taken out if an earlier install put it there.
          placeOurs(s.hooks, event, undefined);
          continue;
        }
        // 30s cap (seconds): a hung hook must not stall every tool call for the 600s default.
        const group: HookGroup = {
          hooks: [{ type: "command", command: `${command} hook claude-code ${arg}`, timeout: 30, ...(mustRun ? { onFailure: "block" as const } : {}) }],
        };
        if (matcher) group.matcher = matcher;
        placeOurs(s.hooks, event, group);
      }
      // Rules an older secretgate added and no longer ships are removed —
      // only the ones it owns: recorded, or part of a pre-ownership install.
      const current: unknown[] = Array.isArray(s.permissions?.deny) ? s.permissions.deny : [];
      const owned: string[] = previous.deny ?? [];
      const strings = current.filter((r): r is string => typeof r === "string");
      const retired = new Set([...owned, ...retiredRulesToRemove(strings, owned), ...unrecordedLegacyRules(current, previous.deny)]);
      const deny = current.filter((r) => !(typeof r === "string" && retired.has(r)));
      if (deny.length < current.length) clean = false;
      if (s.permissions && typeof s.permissions === "object") {
        if (deny.length > 0) s.permissions.deny = deny;
        else delete s.permissions.deny;
        if (Object.keys(s.permissions).length === 0) delete s.permissions;
      }
    },
    { within },
  );
  editJsonFile(
    ownershipPath,
    (state) => {
      // Nothing is owned any more: the rules it recorded are retired above.
      state.deny = [];
      const { before, after, backupPath } = report;
      const restore = after === undefined ? undefined : nextRestorePoint({ previous: previous.restore, before, after, backupPath, clean });
      if (restore) state.restore = restore;
      else delete state.restore;
    },
    { latestBackupOnly: true, within },
  );
  return report;
}

/** `dryRun`: the same reads and checks (parse, links), nothing written. */
export function uninstallClaudeCode({ settingsPath, root, dryRun = false }: { settingsPath: string; root?: string; dryRun?: boolean }): EditReport {
  const { ownershipPath, within } = settingsTree(settingsPath, root);
  const record = existsSync(ownershipPath) ? JSON.parse(readFileSync(ownershipPath, "utf8")) : undefined;
  const recorded: string[] | undefined = record && (record.deny ?? []);
  const report = editJsonFile(
    settingsPath,
    (s) => {
      if (s.hooks && typeof s.hooks === "object") {
        for (const { event } of EVENTS) placeOurs(s.hooks, event, undefined);
        // An object install created and uninstall emptied is not left behind.
        if (Object.keys(s.hooks).length === 0) delete s.hooks;
      }
      if (Array.isArray(s.permissions?.deny)) {
        // secretgate <= 1.4 kept no ownership record, and the upgrades that
        // started one did not adopt its rules (see unrecordedLegacyRules).
        const deny: unknown[] = s.permissions.deny;
        const owned = [...(recorded ?? []), ...unrecordedLegacyRules(deny, recorded)];
        s.permissions.deny = deny.filter((r) => !(typeof r === "string" && owned.includes(r)));
        if (s.permissions.deny.length === 0) delete s.permissions.deny;
        if (Object.keys(s.permissions).length === 0) delete s.permissions;
      }
    },
    { within, dryRun, restore: record?.restore },
  );
  if (!dryRun && existsSync(ownershipPath)) rmSync(ownershipPath);
  return report;
}
