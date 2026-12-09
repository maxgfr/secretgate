import { createHash } from "node:crypto";
import { closeSync, fstatSync, mkdirSync, openSync, readFileSync, rmSync, watch } from "node:fs";
import { dirname, join } from "node:path";
import { writeFileAtomic } from "../fs-atomic.js";
import { defaultVaultHome } from "../vault/vault.js";

function signalPath(id: string | undefined): string | undefined {
  return id && /^[a-f0-9]{32}$/.test(id) ? join(defaultVaultHome(), "run", id) : undefined;
}

/** Called only after the pending masked prompt has been saved. */
export function signalPendingPrompt(session: string, id = process.env.SECRETGATE_RUN_ID): boolean {
  const path = signalPath(id);
  if (!path) return false;
  try {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    writeFileAtomic(path, Date.now() + " " + createHash("sha256").update(session).digest("hex"), 0o600);
    return true;
  } catch {
    return false;
  }
}

/** Watch the directory, not the inode: the hook replaces the file atomically. */
export function watchPendingPrompt(id: string, send: (data: string) => void, debounceMs = 450, pollMs = 1000, submitMs = 150) {
  const path = signalPath(id);
  if (!path) throw new Error("invalid run id");
  const dir = dirname(path);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  rmSync(path, { force: true });
  let stopped = false;
  let seen: string | undefined;
  let debounce: ReturnType<typeof setTimeout> | undefined;
  let submit: ReturnType<typeof setTimeout> | undefined;
  let entered = 0;
  let injected = false;
  const cancel = () => {
    clearTimeout(debounce);
    clearTimeout(submit);
    entered = 0;
    if (injected) {
      injected = false;
      send("\x7f\x7f");
    }
  };
  const check = () => {
    if (stopped) return;
    let identity: string;
    let timestamp: number;
    try {
      // Atomic replacement gives each signal a distinct inode, even if two
      // hook processes happen to record the same millisecond timestamp.
      const fd = openSync(path, "r");
      try {
        const stamp = readFileSync(fd, "utf8");
        const parts = /^(\d{13}) ([a-f0-9]{64})$/.exec(stamp);
        if (!parts || parts[0] !== stamp) return;
        timestamp = Number(parts[1]);
        identity = stamp + ":" + fstatSync(fd).ino;
      } finally {
        closeSync(fd);
      }
    } catch {
      return;
    }
    if (identity === seen) return;
    seen = identity;
    if (!entered || Date.now() - entered > 5000 || timestamp <= entered || timestamp > Date.now()) return;
    clearTimeout(debounce);
    debounce = setTimeout(() => {
      // Claude restores blocked text into the composer; Ctrl-U clears it.
      // Codex treats a rapid text + Enter burst as pasted text, not a submit.
      // Only the literal "go" is injected; the masked copy stays in the hook.
      if (!entered || Date.now() - entered > 5000) return;
      entered = 0;
      injected = true;
      send("\x15go");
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
      if (enter) entered = Date.now();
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
