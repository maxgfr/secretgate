import { execFileSync } from "node:child_process";
import { basename } from "node:path";

function supportsNoDaemon(command: string, env: NodeJS.ProcessEnv): boolean {
  try {
    return /(?:^|\s)--no-daemon(?:\s|$)/m.test(
      execFileSync(command, ["--help"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 3000, env }),
    );
  } catch {
    return false;
  }
}

/** A shared Codex app server keeps the environment of its first launch, not
 * the current TUI. Use the local server so hooks see this PTY's run ID. Older
 * Codex versions do not expose --no-daemon and already run their own server. */
export function privateCodexArgv(argv: string[], supports?: (command: string) => boolean, env = process.env): string[] {
  const [command, ...args] = argv;
  if (!command || !/^codex(?:\.exe)?$/i.test(basename(command))) return argv;
  if (args.includes("--no-daemon") || args.some((arg) => arg === "--remote" || arg.startsWith("--remote="))) return argv;
  return (supports ? supports(command) : supportsNoDaemon(command, env)) ? [command, "--no-daemon", ...args] : argv;
}
