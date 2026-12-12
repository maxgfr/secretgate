import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readFileSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { rewriteFileAtomic } from "../fs-atomic.js";
import { type HookPosition, placeOurGroup } from "./hook-groups.js";
import { isSecretgateHook } from "./hook-marker.js";
import { assertWithin, canonicalize, type EditReport, editJsonFile, SettingsParseError } from "./json-merge.js";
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

function ourHookTrustEntries(hooksPath: string, root: HooksRoot = JSON.parse(readFileSync(hooksPath, "utf8")) as HooksRoot): HookTrustEntry[] {
  const entries: HookTrustEntry[] = [];
  for (const { event } of EVENTS) {
    for (const [groupIndex, group] of (root.hooks?.[event] ?? []).entries()) {
      for (const [handlerIndex, handler] of (group.hooks ?? []).entries()) {
        if (typeof handler.command !== "string" || !isSecretgateHook(handler.command, "codex")) continue;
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
    const entries = ourHookTrustEntries(hooksPath);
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
function codexTree(codexDir: string): string[] {
  const within = [homedir(), dirname(resolve(codexDir))];
  assertWithin(join(codexDir, "hooks.json"), within);
  assertWithin(join(codexDir, "config.toml"), within);
  return within;
}

// hooks.json as editJsonFile will read it, to plan the config.toml edit
// before either file is written.
function readHooksRoot(path: string): Record<string, any> {
  if (!existsSync(path)) return {};
  const text = readFileSync(path, "utf8");
  if (text.trim() === "") return {};
  let root: unknown;
  try {
    root = JSON.parse(text);
  } catch (err) {
    throw new SettingsParseError(path, err instanceof Error ? err.message : "parse error");
  }
  if (root === null || typeof root !== "object" || Array.isArray(root)) throw new SettingsParseError(path, "top level is not an object");
  return root as Record<string, any>;
}

function writeTextWithBackup(path: string, content: string): void {
  if (existsSync(path)) {
    const stamp = new Date().toISOString().replaceAll(/[:.]/g, "-");
    copyFileSync(path, `${path}.secretgate-backup-${stamp}`);
  }
  rewriteFileAtomic(path, content);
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
  const within = codexTree(codexDir);
  const hooksPath = join(realpathSync(codexDir), "hooks.json");
  let moved: Moves = [];
  const wire = (root: Record<string, any>): void => {
    moved = [];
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
  };
  const planned = structuredClone(readHooksRoot(hooksPath));
  wire(planned);
  const mine = ourHookTrustEntries(hooksPath, planned as HooksRoot);

  const configPath = join(codexDir, "config.toml");
  const current = existsSync(configPath) ? readFileSync(configPath, "utf8") : "";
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
  const trustEdit = upsertHookTrust(pruned.content, mine);
  assertSafeTomlEdit(current, trustEdit.content, [...legacyKeys, ...moves.keys(), ...moves.values(), ...stale, ...mine.map((e) => e.key)]);

  const hooksReport = editJsonFile(hooksPath, wire, { within });
  const configChanged = trustEdit.content !== current;
  if (configChanged) writeTextWithBackup(configPath, trustEdit.content);

  return {
    hooks: hooksReport,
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
  const within = codexTree(codexDir);
  const hooksPath = existsSync(codexDir) ? join(realpathSync(codexDir), "hooks.json") : resolve(codexDir, "hooks.json");
  const hooksExist = existsSync(hooksPath);
  const mine = hooksExist ? ourHookTrustEntries(hooksPath) : [];
  let moved: Moves = [];
  const unwire = (root: Record<string, any>): void => {
    moved = [];
    if (!root.hooks || typeof root.hooks !== "object") return;
    for (const { event } of EVENTS) {
      if (!Array.isArray(root.hooks[event])) continue;
      const placed = placeOurGroup(root.hooks[event], ours, undefined);
      moved.push(...placed.moved.map((m) => ({ event, ...m })));
      if (placed.groups.length > 0) root.hooks[event] = placed.groups;
      else delete root.hooks[event];
    }
    if (Object.keys(root.hooks).length === 0) delete root.hooks;
  };
  const planned: Record<string, any> = hooksExist ? structuredClone(readHooksRoot(hooksPath)) : {};
  if (hooksExist) unwire(planned);

  const configPath = join(codexDir, "config.toml");
  const current = existsSync(configPath) ? readFileSync(configPath, "utf8") : undefined;
  let next = current;
  if (current !== undefined) {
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
    if (hasHandlers((planned as HooksRoot).hooks) || configDefinesHooks(pruned.content)) next = pruned.content;
    else next = disableHooksFeature(pruned.content, { markedOnly: configHasPlugins(pruned.content) }).content;
    assertSafeTomlEdit(current, next, [...trustKeys, ...moves.keys(), ...moves.values(), ...stale]);
  }

  const configChanged = current !== undefined && next !== current;
  if (dryRun) {
    assertWithin(hooksPath, within);
    const changed = hooksExist && JSON.stringify(planned) !== JSON.stringify(readHooksRoot(hooksPath));
    return { hooks: { path: hooksPath, changed }, configChanged, config: next, ...(hooksExist ? { hooksRoot: planned } : {}) };
  }
  const hooksReport: EditReport = hooksExist ? editJsonFile(hooksPath, unwire, { within }) : { path: hooksPath, changed: false };
  if (configChanged) writeTextWithBackup(configPath, next!);
  return { hooks: hooksReport, configChanged, config: next, ...(hooksExist ? { hooksRoot: planned } : {}) };
}
