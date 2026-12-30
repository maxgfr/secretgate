import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { rewriteFileAtomic, writeFileAtomic } from "../fs-atomic.js";
import { withLock } from "../vault/vault.js";
import { type HookPosition, placeOurGroup } from "./hook-groups.js";
import { isSecretgateHook } from "./hook-marker.js";
import { assertWithin, backUp, type EditReport, mutateSettings, parseSettings } from "./json-merge.js";
import { nextRestorePoint, restoredText, type RestorePoint, sha256 } from "./restore-point.js";
import { canonicalize } from "./source-edit.js";
import {
  assertSafeTomlEdit,
  configDefinesHooks,
  configHasPlugins,
  disableHooksFeature,
  enableHooksFeature,
  type HookTrustEntry,
  hooksFeatureEnabled,
  moveHookTrust,
  readHookTrust,
  removeHookTrust,
  staleHookTrustKeys,
  upsertHookTrust,
} from "./toml-touch.js";

export function codexHome(): string {
  return process.env.CODEX_HOME ?? join(homedir(), ".codex");
}

interface HookGroup {
  matcher?: string;
  hooks: Array<{ type: string; command?: string; timeout?: number; async?: boolean; statusMessage?: string }>;
}

const ours = (handler: unknown): boolean => isSecretgateHook((handler as { command?: unknown } | null)?.command, "codex");

// Codex does not apply PostToolUse output-rewrite fields, but decision:block
// replaces the model-visible result with the hook's safe feedback. Wire all
// three protection surfaces, and Stop, which scrubs the prompt history at the
// end of each turn (silently: no status message). hooks.json REQUIRES the
// top-level {"hooks":{}} wrapper (a documented footgun).
const EVENTS: Array<{ event: string; arg: string; matcher?: string; quiet?: boolean }> = [
  { event: "UserPromptSubmit", arg: "user-prompt-submit" },
  { event: "PreToolUse", arg: "pre-tool-use", matcher: ".*" },
  { event: "PostToolUse", arg: "post-tool-use", matcher: ".*" },
  { event: "Stop", arg: "stop", quiet: true },
];

/** How many hooks a complete Codex install wires (and must trust). */
export const CODEX_HOOK_COUNT = EVENTS.length;

const EVENT_KEY: Record<string, string> = {
  UserPromptSubmit: "user_prompt_submit",
  PreToolUse: "pre_tool_use",
  PostToolUse: "post_tool_use",
  Stop: "stop",
};

function hookTrustHash(event: string, group: HookGroup, handler: HookGroup["hooks"][number]): string {
  if (typeof handler.command !== "string") throw new Error("cannot trust a command hook without a command");
  const normalizedHandler = {
    type: "command",
    command: handler.command,
    timeout: Math.max(handler.timeout ?? 600, 1),
    async: handler.async ?? false,
    ...(handler.statusMessage === undefined ? {} : { statusMessage: handler.statusMessage }),
  };
  const identity = {
    event_name: EVENT_KEY[event],
    ...(event === "UserPromptSubmit" || group.matcher === undefined ? {} : { matcher: group.matcher }),
    hooks: [normalizedHandler],
  };
  const serialized = JSON.stringify(canonicalize(identity));
  return `sha256:${createHash("sha256").update(serialized).digest("hex")}`;
}

type HooksRoot = { hooks?: Record<string, HookGroup[]> };

function ourHookTrustEntries(hooksPath: string, root: HooksRoot): HookTrustEntry[] {
  const entries: HookTrustEntry[] = [];
  for (const { event } of EVENTS) {
    const groups = root.hooks?.[event];
    if (!Array.isArray(groups)) continue;
    for (const [groupIndex, group] of groups.entries()) {
      if (!Array.isArray(group?.hooks)) continue;
      for (const [handlerIndex, handler] of group.hooks.entries()) {
        if (typeof handler?.command !== "string" || !isSecretgateHook(handler.command, "codex")) continue;
        entries.push({
          key: `${hooksPath}:${EVENT_KEY[event]}:${groupIndex}:${handlerIndex}`,
          trustedHash: hookTrustHash(event, group, handler),
        });
      }
    }
  }
  return entries;
}

export function codexWiringStatus(codexDir: string): { trusted: number; expected: number; feature: boolean } {
  try {
    const hooksPath = join(realpathSync(codexDir), "hooks.json");
    const config = readFileSync(join(codexDir, "config.toml"), "utf8");
    const entries = ourHookTrustEntries(hooksPath, JSON.parse(readFileSync(hooksPath, "utf8")) as HooksRoot);
    const trust = readHookTrust(config);
    const trusted = entries.filter((entry) => {
      const state = trust.get(entry.key);
      return state?.trustedHash === entry.trustedHash && state.enabled !== "false";
    }).length;
    return { trusted, expected: entries.length, feature: hooksFeatureEnabled(config) };
  } catch {
    return { trusted: 0, expected: 0, feature: false };
  }
}

// Codex's files are the user's own, never a project's: a link may lead
// anywhere in the user's home (a dotfiles checkout), or stay next to the
// Codex directory when that one lives elsewhere (CODEX_HOME).
function assertCodexTree(codexDir: string): void {
  const within = [homedir(), dirname(resolve(codexDir))];
  assertWithin(join(codexDir, "hooks.json"), within);
  assertWithin(join(codexDir, "config.toml"), within);
}

const readText = (path: string): string | undefined => (existsSync(path) ? readFileSync(path, "utf8") : undefined);

function readRecord(path: string): Record<string, any> | undefined {
  try {
    const record: unknown = JSON.parse(readFileSync(path, "utf8"));
    return record !== null && typeof record === "object" ? record : undefined;
  } catch {
    return undefined;
  }
}

// hooks.json and config.toml are one thing in two files: the trust Codex keeps
// in the second names hooks by their position in the first. So one secretgate
// process at a time plans and writes them (LOCK), and before the first of the
// two is replaced, what both are to hold is on disk (PENDING): after a run that
// died in between, the next one starts from there.
const LOCK = ".secretgate.lock";
const PENDING = ".secretgate-pending.json";
// The restore points of both files (see restore-point.ts).
const OWNERSHIP = "hooks.json.secretgate-ownership.json";

/** The two files' texts; undefined: no such file. */
interface Pair {
  hooks?: string | undefined;
  config?: string | undefined;
}
interface Plan {
  next: Pair;
  /** The restore points to keep; none: secretgate is out of both files. */
  points?: (backups: Pair) => { hooks?: RestorePoint | undefined; config?: RestorePoint | undefined };
}
interface PairUpdate {
  hooks: EditReport;
  configChanged: boolean;
  next: Pair;
}

// Where a run that died halfway was going, when each file is still what it
// read or what it meant to write, and one of them already the latter.
// Anything else was written since: its plan is out of date.
function finished(disk: Pair, pendingPath: string): Pair {
  const pending = readRecord(pendingPath);
  const at = (["hooks", "config"] as const).map((name) => {
    const text = disk[name];
    if (typeof pending?.[name]?.after !== "string") return undefined;
    if (text === pending[name].after) return "after";
    return (text === undefined ? null : sha256(text)) === pending[name].before ? "before" : undefined;
  });
  if (!pending || at.includes(undefined) || !at.includes("after")) return disk;
  return { hooks: pending.hooks.after, config: pending.config.after };
}

function updatePair(codexDir: string, hooksPath: string, dryRun: boolean, plan: (now: Pair, record: Record<string, any> | undefined) => Plan): PairUpdate {
  const configPath = join(codexDir, "config.toml");
  const [pendingPath, ownershipPath] = [join(codexDir, PENDING), join(codexDir, OWNERSHIP)];
  const attempt = (stillOurs?: () => void): PairUpdate => {
    const disk: Pair = { hooks: readText(hooksPath), config: readText(configPath) };
    const { next, points } = plan(finished(disk, pendingPath), readRecord(ownershipPath));
    const hooksChanged = next.hooks !== undefined && next.hooks !== disk.hooks;
    const configChanged = next.config !== undefined && next.config !== disk.config;
    const report: PairUpdate = { hooks: { path: hooksPath, changed: hooksChanged }, configChanged, next };
    if (!stillOurs) return report;

    stillOurs();
    const backups: Pair = {
      hooks: hooksChanged && disk.hooks !== undefined ? backUp(hooksPath) : undefined,
      config: configChanged && disk.config !== undefined ? backUp(configPath) : undefined,
    };
    if (points) writeFileAtomic(ownershipPath, `${JSON.stringify(points(backups), null, 2)}\n`, 0o600);
    if (hooksChanged && configChanged) {
      const entry = (before: string | undefined, after: string | undefined) => ({ before: before === undefined ? null : sha256(before), after });
      // config.toml can hold keys: nobody else reads this one either.
      writeFileAtomic(pendingPath, JSON.stringify({ hooks: entry(disk.hooks, next.hooks), config: entry(disk.config, next.config) }), 0o600);
    }
    if (hooksChanged) rewriteFileAtomic(hooksPath, next.hooks!);
    if (configChanged) rewriteFileAtomic(configPath, next.config!);
    rmSync(pendingPath, { force: true });
    if (!points) rmSync(ownershipPath, { force: true });
    if (backups.hooks) report.hooks.backupPath = backups.hooks;
    return report;
  };
  if (dryRun) return attempt();
  try {
    return withLock(join(codexDir, LOCK), attempt);
  } catch (err) {
    if (err instanceof Error && err.message.startsWith("vault is locked"))
      throw new Error(`another secretgate process is changing ${codexDir}: nothing was changed, run this again`);
    throw err;
  }
}

// Other tools' handlers that changed position in hooks.json, per event.
type Moves = Array<{ event: string; from: HookPosition; to: HookPosition }>;

// Their trust, carried to their new keys: under the canonical path, and under
// the path as given when that differs (an older install keyed it so).
function trustMoves(moved: Moves, paths: string[]): Map<string, string> {
  const map = new Map<string, string>();
  for (const path of new Set(paths)) {
    for (const { event, from, to } of moved) {
      map.set(`${path}:${EVENT_KEY[event]}:${from[0]}:${from[1]}`, `${path}:${EVENT_KEY[event]}:${to[0]}:${to[1]}`);
    }
  }
  return map;
}

// Our trust entries for hooksPath at keys we no longer occupy (see staleHookTrustKeys).
function staleTrust(content: string, hooksPath: string, ours: HookTrustEntry[], keep: string[]): string[] {
  return staleHookTrustKeys(content, hooksPath, new Set(ours.map((e) => e.trustedHash)), new Set(keep));
}

export interface CodexInstallReport {
  hooks: EditReport;
  configChanged: boolean;
  guidance: string[];
}

// Codex keys the trust of every hook by its position in hooks.json: our
// entries are updated where they are, and no other tool's entry is moved,
// rewritten or untrusted (see hook-groups.ts). One that does move (one of
// ours was inside its group) keeps its trust under its new key.
//
// Both files are planned before either is written: a config.toml that cannot
// be edited safely stops the install with hooks.json untouched too.
export function installCodex({ codexDir, command }: { codexDir: string; command: string }): CodexInstallReport {
  mkdirSync(codexDir, { recursive: true });
  assertCodexTree(codexDir);
  const hooksPath = join(realpathSync(codexDir), "hooks.json");
  const { hooks, configChanged } = updatePair(codexDir, hooksPath, false, (now, record) => {
    const moved: Moves = [];
    const wasOurs = ourHookTrustEntries(hooksPath, parseSettings(hooksPath, now.hooks));
    const hooksText = mutateSettings(hooksPath, now.hooks, (root) => {
      root.hooks ??= {};
      for (const { event, arg, matcher, quiet } of EVENTS) {
        const group: HookGroup = {
          ...(matcher ? { matcher } : {}),
          hooks: [{ type: "command", command: `${command} hook codex ${arg}`, timeout: 30, ...(quiet ? {} : { statusMessage: "secretgate" }) }],
        };
        const placed = placeOurGroup(root.hooks[event], ours, group);
        root.hooks[event] = placed.groups;
        moved.push(...placed.moved.map((m) => ({ event, ...m })));
      }
    })!;
    const mine = ourHookTrustEntries(hooksPath, parseSettings(hooksPath, hooksText));

    const current = now.config ?? "";
    const featureEdit = enableHooksFeature(current);
    const legacyPath = resolve(codexDir, "hooks.json");
    const legacyKeys = legacyPath === hooksPath ? [] : mine.map((entry) => entry.key.replace(hooksPath, legacyPath));
    const migrated = removeHookTrust(featureEdit.content, legacyKeys);
    const moves = trustMoves(moved, [hooksPath, legacyPath]);
    const carried = moveHookTrust(migrated.content, moves);
    const stale = staleTrust(
      carried.content,
      hooksPath,
      mine,
      mine.map((e) => e.key),
    );
    const pruned = removeHookTrust(carried.content, stale);
    const config = upsertHookTrust(pruned.content, mine).content;
    assertSafeTomlEdit(current, config, [...legacyKeys, ...moves.keys(), ...moves.values(), ...stale, ...mine.map((e) => e.key)]);

    // Nothing of an earlier install in either file: this is what an uninstall gives back.
    const configClean = stale.length === 0 && !migrated.changed && mine.every((e) => !current.includes(e.trustedHash)) && !disableHooksFeature(current).changed;
    const clean = wasOurs.length === 0 && configClean;
    return {
      next: { hooks: hooksText, config },
      points: (backups) => ({
        hooks: nextRestorePoint({ previous: record?.hooks, before: now.hooks, after: hooksText, backupPath: backups.hooks, clean }),
        config: nextRestorePoint({ previous: record?.config, before: now.config, after: config, backupPath: backups.config, clean }),
      }),
    };
  });

  return {
    hooks,
    configChanged,
    guidance: [
      "codex: tool outputs are protected with PostToolUse block-and-replace: when a secret is found, Codex rejects the raw result and gives the model only Secretgate's locally redacted replacement.",
      'codex: for OS-enforced file protection, consider a permissions profile in config.toml, e.g.:\n  [permissions.secretgate.filesystem.":workspace_roots"]\n  "**/*.env" = "deny"\n  (not added automatically — it does not compose with legacy sandbox_mode settings).',
    ],
  };
}

// Is a hook handler left in hooks.json (an event emptied of them, `"Stop": []`, holds none)?
// A shape this does not know counts as one.
function hasHandlers(hooks: HooksRoot["hooks"] | undefined): boolean {
  if (hooks === undefined) return false;
  if (hooks === null || typeof hooks !== "object") return true;
  return Object.values(hooks as Record<string, unknown>).some(
    (groups) =>
      !Array.isArray(groups) ||
      groups.some((group) => {
        const handlers = (group as HookGroup | null)?.hooks;
        return !Array.isArray(handlers) || handlers.length > 0;
      }),
  );
}

/**
 * Take secretgate out of Codex. `dryRun`: write nothing; `config` and
 * `hooksRoot` are what config.toml and hooks.json would hold afterwards.
 */
export function uninstallCodex({ codexDir, dryRun = false }: { codexDir: string; dryRun?: boolean }): {
  hooks: EditReport;
  configChanged: boolean;
  config?: string;
  hooksRoot?: Record<string, any>;
} {
  assertCodexTree(codexDir);
  const hooksPath = existsSync(codexDir) ? join(realpathSync(codexDir), "hooks.json") : resolve(codexDir, "hooks.json");
  const plan = (now: Pair, record: Record<string, any> | undefined): Plan => {
    const moved: Moves = [];
    const mine = ourHookTrustEntries(hooksPath, parseSettings(hooksPath, now.hooks));
    const unwired = mutateSettings(hooksPath, now.hooks, (root) => {
      if (!root.hooks || typeof root.hooks !== "object") return;
      for (const { event } of EVENTS) {
        if (!Array.isArray(root.hooks[event])) continue;
        const placed = placeOurGroup(root.hooks[event], ours, undefined);
        moved.push(...placed.moved.map((m) => ({ event, ...m })));
        if (placed.groups.length > 0) root.hooks[event] = placed.groups;
        else delete root.hooks[event];
      }
      if (Object.keys(root.hooks).length === 0) delete root.hooks;
    });
    const hooks = (now.hooks === undefined ? undefined : restoredText(hooksPath, now.hooks, record?.hooks)) ?? unwired;
    const current = now.config;
    if (current === undefined) return { next: { hooks } };

    const trustKeys = mine.map((entry) => entry.key);
    const removed = removeHookTrust(current, trustKeys);
    // Taking ours out moves every entry after it: their trust goes along.
    const moves = trustMoves(moved, [hooksPath, resolve(codexDir, "hooks.json")]);
    const carried = moveHookTrust(removed.content, moves);
    const stale = staleTrust(carried.content, hooksPath, mine, []);
    const pruned = removeHookTrust(carried.content, stale);
    // The shared feature gate also enables foreign and inline hooks: it stays
    // while one is left. Plugins may carry hooks too, but the gate was not
    // theirs: then only what secretgate marked as its own goes (its
    // `hooks = true # secretgate` line), and a managed block Codex wrote more
    // settings into stays.
    const gateStays = hasHandlers((parseSettings(hooksPath, hooks) as HooksRoot).hooks) || configDefinesHooks(pruned.content);
    const config = gateStays
      ? pruned.content
      : (restoredText(join(codexDir, "config.toml"), current, record?.config) ??
        disableHooksFeature(pruned.content, { markedOnly: configHasPlugins(pruned.content) }).content);
    assertSafeTomlEdit(current, config, [...trustKeys, ...moves.keys(), ...moves.values(), ...stale]);
    return { next: { hooks, config } };
  };

  let done = updatePair(codexDir, hooksPath, true, plan);
  // Nothing to take out: nothing is written, not even the lock.
  const ownFiles = [LOCK, PENDING, OWNERSHIP].some((name) => existsSync(join(codexDir, name)));
  if (!dryRun && (done.hooks.changed || done.configChanged || ownFiles)) done = updatePair(codexDir, hooksPath, false, plan);
  const { hooks, config } = done.next;
  return {
    hooks: done.hooks,
    configChanged: done.configChanged,
    ...(config === undefined ? {} : { config }),
    ...(hooks === undefined ? {} : { hooksRoot: parseSettings(hooksPath, hooks) }),
  };
}
