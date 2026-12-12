import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { accessSync, closeSync, constants, existsSync, fstatSync, mkdirSync, openSync, readFileSync, rmSync, watch } from "node:fs";
import { dirname, join } from "node:path";
import { homeFallbackDir, ownPrivateDir } from "../fallback-dir.js";
import { writeFileAtomic } from "../fs-atomic.js";
import { defaultVaultHome } from "../vault/vault.js";

// Where the resend signal goes: the home's `run/`, or, when the home cannot
// take it (read-only, owned by another user after a `sudo secretgate …`,
// being removed), `run/` in the home's private fallback directory.
function signalPaths(id: string | undefined): { home: string; fallback: string } | undefined {
  if (!id || !/^[a-f0-9]{32}$/.test(id)) return undefined;
  const home = defaultVaultHome();
  return { home: join(home, "run", id), fallback: join(homeFallbackDir(home), "run", id) };
}

// A directory for the signal, made if needed; false when it cannot take one.
function signalDir(path: string, fallback: boolean): boolean {
  const home = defaultVaultHome();
  // While `uninstall --purge` removes the home, the signal never makes it again.
  if (!fallback && !existsSync(home) && existsSync(`${home.replace(/[\\/]+$/, "")}.uninstalling`)) return false;
  try {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    if (fallback && !ownPrivateDir(homeFallbackDir(home))) return false;
    accessSync(dirname(path), constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

/** A process, as `ps` lists it: its parent, its process group, and whether it has a controlling terminal. */
export interface ProcessEntry {
  ppid: number;
  pgid: number;
  tty: boolean;
}

/** Every process on this host, from the system's own `ps`; undefined when it cannot be listed. */
export function processTable(): Map<number, ProcessEntry> | undefined {
  if (process.platform === "win32") return undefined;
  const ps = ["/bin/ps", "/usr/bin/ps"].find((p) => existsSync(p));
  if (!ps) return undefined;
  try {
    const out = execFileSync(ps, ["-A", "-o", "pid=,ppid=,pgid=,tty="], { encoding: "utf8", timeout: 1000, stdio: ["ignore", "pipe", "ignore"] });
    const table = new Map<number, ProcessEntry>();
    for (const line of out.split("\n")) {
      const parts = /^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\S+)/.exec(line);
      // No terminal: "??" on macOS and the BSDs, "?" on Linux.
      if (parts) table.set(Number(parts[1]), { ppid: Number(parts[2]), pgid: Number(parts[3]), tty: !/^\?+$/.test(parts[4]!) });
    }
    return table.size > 0 ? table : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Whether the hook process `pid` runs under a headless agent that the wrapped
 * agent started (`claude -p`, `codex exec` from its shell tool), not under the
 * wrapped agent itself. Claude Code runs its hooks, and its shell commands, in
 * a new session with no terminal; the agent on the wrapper's terminal has one.
 * So between the hook and its nearest ancestor that has a terminal, there are
 * only the hook's own launchers (`sh -c`, in the hook's process group) when
 * that ancestor is the agent that ran it. A process in another group, with no
 * terminal, is another agent: the headless one, whose signal is not this
 * wrapper's. Unknown (no `ps`, no ancestor with a terminal): not nested.
 */
export function nestedHook(table: Map<number, ProcessEntry> | undefined, pid = process.pid): boolean {
  const self = table?.get(pid);
  if (!table || !self || self.tty) return false;
  const between: ProcessEntry[] = [];
  const seen = new Set<number>([pid]);
  for (let at = self.ppid; at > 0 && !seen.has(at); ) {
    seen.add(at);
    const entry = table.get(at);
    if (!entry) return false;
    if (entry.tty) return between.some((p) => p.pgid !== self.pgid);
    between.push(entry);
    at = entry.ppid;
  }
  return false;
}

// How a hook tells it runs under a nested headless agent; tests replace it
// (the process tree they run in is the runner's, not an agent's).
let nestedCheck: () => boolean = () => nestedHook(processTable());

/** For tests: the nested-agent check signalPendingPrompt uses by default (undefined: the real one). */
export function setNestedCheck(check: (() => boolean) | undefined): void {
  nestedCheck = check ?? (() => nestedHook(processTable()));
}

/**
 * Called only after the pending masked prompt has been saved. `composer`: the
 * held-back prompt's length, which bounds what the host may have put back in
 * its input box (a collapsed paste there is shorter than its text here).
 * A headless agent run inside the wrapped session inherits its run id: its
 * hook does not signal, or the wrapper would type `go` into the user's session.
 */
export function signalPendingPrompt(session: string, id = process.env.SECRETGATE_RUN_ID, composer?: number, nested: () => boolean = nestedCheck): boolean {
  const paths = signalPaths(id);
  if (!paths || nested()) return false;
  const length = composer !== undefined && Number.isSafeInteger(composer) && composer >= 0 ? " " + Math.min(composer, 999_999_999) : "";
  const stamp = Date.now() + " " + createHash("sha256").update(session).digest("hex") + length;
  for (const [path, fallback] of [
    [paths.home, false],
    [paths.fallback, true],
  ] as const) {
    if (!signalDir(path, fallback)) continue;
    try {
      writeFileAtomic(path, stamp, 0o600);
      return true;
    } catch {
      // The next place, if any.
    }
  }
  return false;
}

// Backspaces past the prompt's length: an image chip, say, is not in the prompt text.
const ERASE_MARGIN = 64;
// Backspaces at most, past which a restored input is left as it is.
const MAX_ERASE = 64 * 1024;

/**
 * Clears the input box the host restored the held-back prompt into, then types
 * `go`. Ctrl-U clears the cursor's row; with `erase`, enough backspaces follow
 * to remove every other row (Claude Code puts back every line of a multiline
 * prompt, each wrapped row of a long one too, and leaves the cursor at its
 * end). Backspaces in an empty input do nothing.
 */
export function resendKeys(composer: number | undefined, erase: boolean): string {
  const count = erase && composer !== undefined ? Math.min(composer + ERASE_MARGIN, MAX_ERASE) : 0;
  return "\x15" + "\x7f".repeat(count) + "go";
}

// How old a signal may be when it is read: at least the hook timeout `init`
// writes (30 s), since a hook signals only at the end of its work.
const SIGNAL_MAX_AGE_MS = 60_000;
// Between two resends with no Enter in this terminal between them, at least
// this long: a prompt held back again and again cannot loop the wrapper.
const RESEND_GAP_MS = 3000;

/**
 * Watch the directory, not the inode: the hook replaces the file atomically.
 *
 * A signal is correlated with the composer, not with keystroke timing: it is
 * acted on when nothing was typed since the last Enter seen here (the input
 * box holds no draft of the user's that Ctrl-U would erase), and it is newer
 * than that Enter. So a prompt whose hook took long (a large mentioned file,
 * a vault lock), a message queued while the agent was busy and sent when its
 * turn ended, or one that came through Remote Control (no Enter here at all)
 * is resent too. `go` only acts when a masked copy is pending for the session.
 */
export function watchPendingPrompt(
  id: string,
  send: (data: string) => void,
  debounceMs = 450,
  pollMs = 1000,
  submitMs = 150,
  { erase = false }: { erase?: boolean } = {},
) {
  const paths = signalPaths(id);
  if (!paths) throw new Error("invalid run id");
  // The home's `run/`; when it cannot take a signal, the fallback the hook writes to then.
  const path = signalDir(paths.home, false) ? paths.home : signalDir(paths.fallback, true) ? paths.fallback : undefined;
  if (!path) throw new Error("no directory can take the resend signal");
  const dir = dirname(path);
  rmSync(path, { force: true });
  let stopped = false;
  let seen: string | undefined;
  let debounce: ReturnType<typeof setTimeout> | undefined;
  let submit: ReturnType<typeof setTimeout> | undefined;
  // The last Enter typed here, and whether anything was typed since.
  let entered = 0;
  let enters = 0;
  let typed = false;
  let lastResend = 0;
  let resentAt = -1;
  let injected = false;
  const cancel = () => {
    clearTimeout(debounce);
    clearTimeout(submit);
    if (injected) {
      injected = false;
      send("\x7f\x7f");
    }
  };
  // The input box may be cleared and `go` typed into it.
  const mayResend = (): boolean => !typed && (enters !== resentAt || Math.abs(Date.now() - lastResend) >= RESEND_GAP_MS);
  const check = () => {
    if (stopped) return;
    let identity: string;
    let timestamp: number;
    let composer: number | undefined;
    try {
      // Atomic replacement gives each signal a distinct inode, even if two
      // hook processes happen to record the same millisecond timestamp.
      const fd = openSync(path, "r");
      try {
        const stamp = readFileSync(fd, "utf8");
        const parts = /^(\d{13}) ([a-f0-9]{64})(?: (\d{1,9}))?$/.exec(stamp);
        if (!parts || parts[0] !== stamp) return;
        timestamp = Number(parts[1]);
        composer = parts[3] === undefined ? undefined : Number(parts[3]);
        identity = stamp + ":" + fstatSync(fd).ino;
      } finally {
        closeSync(fd);
      }
    } catch {
      return;
    }
    if (identity === seen) return;
    seen = identity;
    const now = Date.now();
    // Written before the last Enter: that prompt was superseded (its copy cleared).
    if (timestamp <= entered || timestamp > now || now - timestamp > SIGNAL_MAX_AGE_MS || !mayResend()) return;
    clearTimeout(debounce);
    debounce = setTimeout(() => {
      // Claude restores blocked text into the composer; resendKeys clears it.
      // Codex treats a rapid text + Enter burst as pasted text, not a submit.
      // Only the literal "go" is injected; the masked copy stays in the hook.
      if (!mayResend()) return;
      lastResend = Date.now();
      resentAt = enters;
      injected = true;
      send(resendKeys(composer, erase));
      clearTimeout(submit);
      submit = setTimeout(() => {
        injected = false;
        send("\r");
      }, submitMs);
    }, debounceMs);
  };
  let watcher: ReturnType<typeof watch> | undefined;
  try {
    watcher = watch(dir, check);
    watcher.on("error", () => watcher?.close());
  } catch {
    // Filesystems without watch support still have the polling fallback.
  }
  const poll = setInterval(check, pollMs);
  return {
    userInput(enter: boolean) {
      cancel();
      if (enter) {
        entered = Date.now();
        enters++;
        typed = false;
      } else typed = true;
    },
    stop() {
      stopped = true;
      watcher?.close();
      clearInterval(poll);
      clearTimeout(debounce);
      clearTimeout(submit);
      rmSync(path, { force: true });
    },
  };
}
