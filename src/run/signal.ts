import { createHash } from "node:crypto";
import { closeSync, fstatSync, mkdirSync, openSync, readFileSync, rmSync, watch } from "node:fs";
import { dirname, join } from "node:path";
import { writeFileAtomic } from "../fs-atomic.js";
import { defaultVaultHome } from "../vault/vault.js";

function signalPath(id: string | undefined): string | undefined {
  return id && /^[a-f0-9]{32}$/.test(id) ? join(defaultVaultHome(), "run", id) : undefined;
}

/**
 * Called only after the pending masked prompt has been saved. `composer`: the
 * held-back prompt's length, which bounds what the host may have put back in
 * its input box (a collapsed paste there is shorter than its text here).
 */
export function signalPendingPrompt(session: string, id = process.env.SECRETGATE_RUN_ID, composer?: number): boolean {
  const path = signalPath(id);
  if (!path) return false;
  try {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    const length = composer !== undefined && Number.isSafeInteger(composer) && composer >= 0 ? " " + Math.min(composer, 999_999_999) : "";
    writeFileAtomic(path, Date.now() + " " + createHash("sha256").update(session).digest("hex") + length, 0o600);
    return true;
  } catch {
    return false;
  }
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
  const path = signalPath(id);
  if (!path) throw new Error("invalid run id");
  const dir = dirname(path);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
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
