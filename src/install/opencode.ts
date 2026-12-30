import { existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { type Node, type ParseError, parseTree, printParseErrorCode } from "jsonc-parser";
import { rewriteFileAtomic, writeFileAtomic } from "../fs-atomic.js";
import type { Invocation } from "../self.js";
import { assertWithin, backUp, type EditReport, SettingsParseError } from "./json-merge.js";
import { applySplices, removeChildren } from "./source-edit.js";

// OpenCode install = copy the self-contained plugin bundle to
// <config>/plugins/secretgate.js. secretgate is distributed as a skill, not an
// npm package, so there is no npm-pin mode — the file copy works fully offline.
//
// The file is secretgate's when it starts and reads as the build writes it, in
// every release so far: the shebang, and the comment that names the module it
// was made from. A word alone (`MySecretgatePlugin`) is not enough to
// overwrite or delete a file by.
const isOurPlugin = (text: string): boolean => /^#!\/usr\/bin\/env node\r?\n/.test(text) && /^\/\/ src\/adapters\/opencode-plugin\.ts\r?$/m.test(text);

// The directory OpenCode loads `plugins/*.js` from: OPENCODE_CONFIG_DIR when
// set (OpenCode honours it first), else the XDG config home.
export function opencodeConfigDir(): string {
  const custom = process.env.OPENCODE_CONFIG_DIR;
  if (custom && custom !== "") return custom;
  const xdg = process.env.XDG_CONFIG_HOME;
  return join(xdg && xdg !== "" ? xdg : join(homedir(), ".config"), "opencode");
}

/** Where the plugin file lives. */
export function opencodePluginFile(configDir: string): string {
  return join(configDir, "plugins", "secretgate.js");
}

// Earlier releases wrote `plugin/secretgate.js` (singular): OpenCode 2 still
// loads that directory, so a stale copy there would run beside the new one.
function staleOurs(configDir: string): boolean {
  const stale = join(configDir, "plugin", "secretgate.js");
  return existsSync(stale) && isOurPlugin(readFileSync(stale, "utf8"));
}

function removeStalePlugin(configDir: string): boolean {
  if (!staleOurs(configDir)) return false;
  rmSync(join(configDir, "plugin", "secretgate.js"));
  return true;
}

// The plugin starts the background history scrubber with the program the
// installer pinned: its JSON replaces this string literal in the copy.
const INVOCATION_SLOT = '"@@SECRETGATE_INVOCATION@@"';

/** The plugin text with the scrubber's invocation baked in (unchanged without one). */
export function bakeInvocation(content: string, invocation: Invocation | undefined): string {
  if (!invocation || !content.includes(INVOCATION_SLOT)) return content;
  return content.replace(INVOCATION_SLOT, () => JSON.stringify(JSON.stringify({ file: invocation.file, args: invocation.args })));
}

/** The invocation an installed plugin carries, if any. */
export function bakedInvocation(content: string): Invocation | undefined {
  const m = /\bBAKED\d* = \{\s*invocation: ("(?:[^"\\]|\\.)*")\s*\}/.exec(content);
  if (!m || m[1] === INVOCATION_SLOT) return undefined;
  try {
    const inv = JSON.parse(JSON.parse(m[1]!)) as Invocation;
    return typeof inv?.file === "string" && Array.isArray(inv.args) ? inv : undefined;
  } catch {
    return undefined;
  }
}

export type OpencodeInstallOptions = { configDir: string; invocation?: Invocation } & (
  | /** path to the built scripts/secretgate-opencode.mjs to copy */
  { pluginSource: string }
  /** the plugin text itself (the standalone binary embeds it) */
  | { pluginContent: string }
);

export function installOpencode(options: OpencodeInstallOptions): EditReport {
  const { configDir } = options;
  const target = opencodePluginFile(configDir);
  const content = bakeInvocation("pluginContent" in options ? options.pluginContent : readFileSync(options.pluginSource, "utf8"), options.invocation);
  if (existsSync(target)) {
    const existing = readFileSync(target, "utf8");
    if (!isOurPlugin(existing)) {
      throw new Error(`refusing to overwrite ${target}: the existing file is not ours (foreign plugin?). Remove it manually first.`);
    }
    if (existing === content) return { path: target, changed: removeStalePlugin(configDir) };
  }
  mkdirSync(dirname(target), { recursive: true });
  // A running OpenCode may load the plugin while it is being written.
  writeFileAtomic(target, content, 0o644);
  removeStalePlugin(configDir);
  return { path: target, changed: true };
}

const isPin = (node: Node): boolean => typeof node.value === "string" && /^secretgate@/.test(node.value);

// The legacy npm pin (`"plugin": ["secretgate@x"]`) taken out of an
// opencode.json / opencode.jsonc, every other byte as it was. Returns the new
// text, or undefined when there is nothing to change.
function withoutNpmPin(path: string): string | undefined {
  const text = readFileSync(path, "utf8");
  // A file that names no `secretgate@` pin has nothing to edit, parsed or not.
  if (text.trim() === "" || !text.includes("secretgate@")) return undefined;
  const errors: ParseError[] = [];
  const root = parseTree(text, errors, { allowTrailingComma: true, disallowComments: false });
  if (errors.length > 0) throw new SettingsParseError(path, printParseErrorCode(errors[0]!.error));
  if (root?.type !== "object") throw new SettingsParseError(path, "top level is not an object");
  const property = root.children!.filter((p) => p.children![0]!.value === "plugin").at(-1);
  const plugins = property?.children?.[1];
  if (plugins?.type !== "array" || !plugins.children!.some(isPin)) return undefined;
  const without = removeChildren(text, plugins, isPin);
  // An array the pin was all of goes with it; not the comments in it.
  const emptied = without.length === 1 && without[0]!.start === plugins.offset + 1 && without[0]!.end === plugins.offset + plugins.length - 1;
  return applySplices(text, emptied ? removeChildren(text, root, (p) => p === property) : without);
}

/**
 * The plugin files go whatever the configs hold: OpenCode would load them
 * still. A config's legacy `secretgate@` pin is edited out only when the file
 * can be read and parsed; one that cannot is left whole, and its error comes
 * back in `failed` (the plugin files are gone all the same), as does a plugin
 * under our name that is not ours, which stays. `dryRun`: the
 * same reads and checks, nothing written.
 */
export function uninstallOpencode({ configDir, dryRun = false }: { configDir: string; dryRun?: boolean }): EditReport & { failed?: Error } {
  const target = opencodePluginFile(configDir);
  const edits: Array<{ path: string; text: string }> = [];
  let failed: Error | undefined;
  for (const name of ["opencode.json", "opencode.jsonc"]) {
    const path = join(configDir, name);
    if (!existsSync(path)) continue;
    try {
      const text = withoutNpmPin(path);
      if (text === undefined) continue;
      // The user's own file: a link may lead into the home directory, no further.
      assertWithin(path, [homedir(), dirname(configDir)]);
      edits.push({ path, text });
    } catch (err) {
      failed ??= err instanceof Error ? err : new Error(String(err));
    }
  }
  let changed = false;
  if (existsSync(target)) {
    if (isOurPlugin(readFileSync(target, "utf8"))) {
      if (!dryRun) rmSync(target);
      changed = true;
    } else failed ??= new Error(`${target} is not secretgate's (a plugin of your own?): left alone`);
  }
  if (dryRun ? staleOurs(configDir) : removeStalePlugin(configDir)) changed = true;
  for (const { path, text } of edits) {
    if (!dryRun) {
      backUp(path);
      rewriteFileAtomic(path, text);
    }
    changed = true;
  }
  return { path: target, changed, ...(failed ? { failed } : {}) };
}
