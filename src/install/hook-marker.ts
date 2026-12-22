// Recognises secretgate's own hook entries in an agent's settings, whatever
// path the CLI is invoked by. Only the shape secretgate writes counts, word by
// word, in order:
//
//   [VAR=value …] [runtime [--flag …]] program hook <agent> <event>
//
// - optional environment assignments;
// - an optional JS runtime (node, nodejs, bun, tsx; node.exe, bun.exe), by
//   its file name, with optional flags (`--no-warnings`);
// - secretgate itself: the binary or the bundle by its file name
//   (`secretgate`, `secretgate.mjs`, `secretgate.exe`, …), or, run by one of
//   those runtimes, a checkout's `src/main.ts` (`src/cli.ts` before v1.6):
//   one whose `package.json` is named "secretgate", whatever the checkout's
//   directory is called (`node my-formatter/src/main.ts hook codex stop` is
//   another tool's). A checkout that no longer exists counts when its path
//   says secretgate;
// - then `hook <agent> <event>`, and nothing after it.
//
// Every form an installer has written since v1.0 has this shape:
// `node "<home>/bin/secretgate.mjs"` and `node "<checkout>/src/cli.ts"` (up to
// v1.5), `node "<checkout>/src/main.ts"` (v1.6), `"<abs node or bun>"
// "<home>/bin/secretgate.mjs"`, `"<home>/bin/secretgate"`, the Homebrew
// binary's own path. Another tool's `… hook codex stop` (team-audit, scopelet,
// `team-audit --component secretgate hook codex stop`) is not ours: counting
// it inflates `status`, and treating it as ours would let install/uninstall
// delete a hook secretgate never wrote.
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const EVENTS = new Set(["user-prompt-submit", "pre-tool-use", "post-tool-use", "post-tool-batch", "pre-skill-shell-command", "stop"]);
const PROGRAM = /^secretgate(?:\.(?:mjs|cjs|js|exe))?$/i;
const RUNTIME = /^(?:node|nodejs|bun|tsx)(?:\.exe)?$/i;
const ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/;

// Shell words, quotes removed: `"a b"c` is one word.
const words = (s: string): string[] =>
  [...s.matchAll(/(?:"[^"]*"|'[^']*'|[^\s"']+)+/g)].map((m) => m[0].replace(/"([^"]*)"|'([^']*)'/g, (_, d, q) => d ?? q ?? ""));
const base = (p: string): string => p.split(/[\\/]/).pop() ?? p;
// A checkout's entry point: only ever started through a runtime.
const CHECKOUT_ENTRY = /(?:^|[\\/])src[\\/](?:main|cli)\.ts$/;

// A checkout's entry point is secretgate's: its package.json says so, or,
// once the checkout is gone, its path does.
function ourCheckout(entry: string): boolean {
  const file = resolve(entry);
  if (!existsSync(file)) return /secretgate/i.test(entry);
  try {
    const pkg = JSON.parse(readFileSync(join(dirname(dirname(file)), "package.json"), "utf8")) as { name?: unknown };
    return pkg?.name === "secretgate";
  } catch {
    return false;
  }
}

export function isSecretgateHook(command: unknown, agent: "claude-code" | "codex"): boolean {
  if (typeof command !== "string") return false;
  const w = words(command.trim());
  let i = 0;
  while (i < w.length && ASSIGNMENT.test(w[i]!)) i++;
  let runtime = false;
  if (i < w.length && RUNTIME.test(base(w[i]!))) {
    runtime = true;
    i++;
    while (i < w.length && w[i]!.startsWith("-")) i++;
  }
  if (i >= w.length) return false;
  const program = w[i]!;
  if (!PROGRAM.test(base(program)) && !(runtime && CHECKOUT_ENTRY.test(program) && ourCheckout(program))) return false;
  const rest = w.slice(i + 1);
  return rest.length === 3 && rest[0] === "hook" && rest[1] === agent && EVENTS.has(rest[2]!);
}
