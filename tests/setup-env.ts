import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { afterAll } from "vitest";

// Hooks and `init` rewrite the agents' local prompt history, transcripts and
// logs. No test may reach the real ~/.claude, ~/.codex, ~/.local/state/opencode
// or ~/.local/share/opencode: each test file gets a throwaway home, and the
// agents' own directory variables point into it.
// Inside the checkout (outside the OS temp dir, unless the checkout itself is
// there: no test may depend on which).
const cache = join(process.cwd(), "node_modules", ".cache");
mkdirSync(cache, { recursive: true });
const home = mkdtempSync(join(cache, "secretgate-test-home-"));
process.env.HOME = home;
process.env.CLAUDE_CONFIG_DIR = join(home, ".claude");
process.env.CODEX_HOME = join(home, ".codex");
// CI runners export it; unset, OpenCode's configuration is under HOME, which some tests replace.
delete process.env.XDG_CONFIG_HOME;
delete process.env.OPENCODE_CONFIG_DIR;
process.env.XDG_STATE_HOME = join(home, ".local", "state");
process.env.XDG_DATA_HOME = join(home, ".local", "share");
// No hook starts a detached scrubber that could outlive its test's directory;
// the history tests turn it back on, with an in-process spawner.
process.env.SECRETGATE_NO_HISTORY_SCRUB = "1";
// Run from inside an agent, the suite would inherit its session; the tests that need one set it.
delete process.env.CLAUDE_CODE_SESSION_ID;
delete process.env.CODEX_THREAD_ID;
// Claude Code names the session's project to every hook: here, the throwaway home.
process.env.CLAUDE_PROJECT_DIR = home;
afterAll(() => rmSync(home, { recursive: true, force: true }));
