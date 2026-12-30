import { randomBytes, webcrypto } from "node:crypto";
import {
  chmodSync,
  closeSync,
  existsSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { createRequire } from "node:module";
import { homedir, hostname } from "node:os";
import { join } from "node:path";
import { writeFileAtomic } from "../fs-atomic.js";
import { placeholderFor } from "./placeholder.js";

// The vault is encrypted with PQBox XChaCha20-Poly1305 under a random local
// key. Separate 0600 files protect a copied vault, not a compromised account.
// Node 18 does not expose Web Crypto globally by default.
if (!globalThis.crypto) Object.defineProperty(globalThis, "crypto", { value: webcrypto });

// Loading pqbox compiles its WebAssembly (5 ms): only once a vault has to be
// opened or written, which most tool calls never need. The bundle holds it as
// a module run by its first `require`; the sources, run as they are, have none.
const pqbox = (): typeof import("pqbox") => (typeof require === "function" ? require("pqbox") : createRequire(import.meta.url)("pqbox"));

const VAULT_AAD = new TextEncoder().encode("secretgate/v2/vault");

export interface VaultEntry {
  secret: string;
  ruleId: string;
  firstSeen: string;
  sources: string[];
  /** its placeholder was restored into a tool's input (a file the agent wrote) */
  restored?: boolean;
  /** it stood alone on a line of a sensitive file, without a key */
  alone?: boolean;
  /** a sensitive file holds it as an element of a JSON array, or as all of its JSON */
  listed?: boolean;
  /** a sensitive file holds it, though a rule named it (`ruleId`) first */
  sensitive?: boolean;
}

/** What sensitive mode records its values under. A value a rule named first keeps that rule, and is marked (VaultEntry.sensitive). */
export const SENSITIVE_RULE = "sensitive-file";

const ofSensitiveFile = (e: VaultEntry): boolean => e.sensitive === true || e.ruleId === SENSITIVE_RULE;

export interface VaultListing {
  placeholder: string;
  ruleId: string;
  firstSeen: string;
  sources: string[];
}

interface VaultFile {
  version: 1;
  entries: Record<string, VaultEntry>;
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

// An array takes entries by name and loses them when it is written.
function holdsEntries(file: { entries?: unknown }): boolean {
  if (!isObject(file.entries)) return false;
  return Object.values(file.entries).every(
    (e) => isObject(e) && typeof e.secret === "string" && typeof e.ruleId === "string" && typeof e.firstSeen === "string" && Array.isArray(e.sources),
  );
}

/** One secret to record, and where it was seen. */
export interface SecretRecord {
  secret: string;
  ruleId: string;
  source: string;
  /** see VaultEntry.alone */
  alone?: boolean;
  /** see VaultEntry.listed */
  listed?: boolean;
}

export function defaultVaultHome(): string {
  // Set but empty (`export SECRETGATE_HOME=`, an empty CI variable) is unset:
  // an empty home would be the current directory.
  const home = process.env.SECRETGATE_HOME;
  return home?.trim() ? home : join(homedir(), ".secretgate");
}

/** How long one holder of the lock is waited for: a hook answers sooner (see setLockPatience). */
const LOCK_WAIT_MS = 3000;
export const HOOK_LOCK_WAIT_MS = 500;
/** How long the lock is waited for in all, as it goes from one writer to the next. */
const LOCK_WAIT_TOTAL_MS = 3000;
/** Age past which a lock whose owner cannot be told (another host's, an earlier version's empty file) is left over. */
const LOCK_STALE_MS = 10_000;
/** The same, for an owner known to be gone. Not at once: a container may share the home and the host's name, not its processes. */
const LOCK_DEAD_MS = 1000;
/** The same, for one whose process number is still in use: by another program, after this long. */
const LOCK_REUSED_MS = 120_000;
/** How long an uninstall's tombstone holds (as history/agents.ts reads it). */
const TOMBSTONE_MAX_MS = 60 * 60_000;
const sleeper = new Int32Array(new SharedArrayBuffer(4));

let patienceMs = LOCK_WAIT_MS;

/** How long this process waits for a writer that keeps the vault's lock: a hook holds an agent back meanwhile. */
export function setLockPatience(ms: number): void {
  patienceMs = ms;
}

// Hooks run as separate processes, several at once when tool calls overlap.
// A read-merge-write without a lock lets the last rename win and silently
// drops the other process's mapping — whose placeholder would then be written
// to disk unrestored. An O_EXCL lock file serialises the cycle. It names its
// owner, so that one left by a killed process is taken over, and one whose
// owner is only stopped (Ctrl-Z, a machine asleep) is not. On timeout it
// throws, and the hook fails closed.
const lockOwner = (): string => `${process.pid} ${hostname()}\n`;

function isRunning(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EPERM";
  }
}

// Has the owner of this lock file gone? Its age and its text are read through
// one descriptor: the file at that path may be another one a moment later.
function isLeftOver(path: string): boolean {
  const fd = openSync(path, "r");
  try {
    const age = Date.now() - fstatSync(fd).mtimeMs;
    if (age <= LOCK_DEAD_MS) return false;
    const [, pid, host] = /^(\d+) (.*)\n$/.exec(readFileSync(fd, "utf8")) ?? [];
    if (pid === undefined || host !== hostname()) return age > LOCK_STALE_MS;
    return !isRunning(Number(pid)) || age > LOCK_REUSED_MS;
  } finally {
    closeSync(fd);
  }
}

function createLock(path: string): number {
  const fd = openSync(path, "wx", 0o600);
  try {
    writeSync(fd, lockOwner());
  } catch {
    // A full disk: an empty lock, told by its age.
  }
  return fd;
}

// A lock left over, removed. One process at a time does it, under a guard of
// its own, and looks at the lock again once it holds it: several find it left
// over at once, and the second would remove the fresh one the first took. The
// guard names its owner too: nobody else takes over from one that is stopped.
function breakStaleLock(lockPath: string): void {
  if (!isLeftOver(lockPath)) return;
  const guard = `${lockPath}.stale`;
  let fd: number;
  try {
    fd = createLock(guard);
  } catch {
    // Another is at it, or died there.
    if (isLeftOver(guard)) unlinkSync(guard);
    return;
  }
  try {
    if (isLeftOver(lockPath)) unlinkSync(lockPath);
  } finally {
    releaseLock(guard, fd);
  }
}

// Whether the lock is the one this process holds open: one that outlived its
// turn (a machine asleep) finds another's there.
function ownsLock(lockPath: string, fd: number): boolean {
  const mine = fstatSync(fd);
  const now = statSync(lockPath, { throwIfNoEntry: false });
  return now !== undefined && now.ino === mine.ino && now.dev === mine.dev;
}

function releaseLock(lockPath: string, fd: number): void {
  try {
    if (ownsLock(lockPath, fd)) unlinkSync(lockPath);
  } catch {
    // already gone
  }
  closeSync(fd);
}

function takeLock(lockPath: string): number {
  const start = performance.now();
  let holder = "";
  let since = start;
  for (;;) {
    try {
      return createLock(lockPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
    }
    const now = performance.now();
    try {
      const st = statSync(lockPath, { throwIfNoEntry: false });
      const id = st ? `${st.ino} ${st.mtimeMs}` : "";
      if (id !== holder) {
        holder = id;
        since = now;
      }
      breakStaleLock(lockPath);
    } catch {
      // released or taken over in between: retry
    }
    if (now - since > patienceMs || now - start > LOCK_WAIT_TOTAL_MS) throw new Error("vault is locked by another secretgate process");
    Atomics.wait(sleeper, 0, 0, 5);
  }
}

class LockLostError extends Error {
  constructor() {
    super("the vault's lock was taken over by another secretgate process");
  }
}
const LOCK_TURNS = 5;

/**
 * Exported for tests: one writer at a time, across processes. `fn` calls
 * `stillOurs` right before it puts a file in place: when the lock was taken
 * over meanwhile, what it read is out of date, and it runs again under a new one.
 */
export function withLock<T>(lockPath: string, fn: (stillOurs: () => void) => T): T {
  for (let turn = 1; ; turn++) {
    const fd = takeLock(lockPath);
    try {
      return fn(() => {
        if (!ownsLock(lockPath, fd)) throw new LockLostError();
      });
    } catch (err) {
      if (!(err instanceof LockLostError) || turn === LOCK_TURNS) throw err;
    } finally {
      releaseLock(lockPath, fd);
    }
  }
}

/**
 * Whether `uninstall --purge` is removing this home: it is gone and its
 * tombstone (`<home>.uninstalling`) is fresh. Nothing may make it again
 * meanwhile (a hook already started, a plugin loaded in a running OpenCode).
 */
export function homeBeingRemoved(home: string = defaultVaultHome()): boolean {
  if (existsSync(home)) return false;
  const tombstone = lstatSync(`${home.replace(/[\\/]+$/, "")}.uninstalling`, { throwIfNoEntry: false });
  return tombstone !== undefined && Date.now() - tombstone.mtimeMs < TOMBSTONE_MAX_MS;
}

export class Vault {
  private readonly home: string;
  private readonly vaultPath: string;
  private saltValue: string | undefined;

  constructor(home: string = defaultVaultHome()) {
    this.home = home;
    this.vaultPath = join(home, "vault.json");
  }

  // While `uninstall --purge` removes the home (its tombstone, `<home>.uninstalling`,
  // is there), a vault never makes it again: a plugin already loaded in a running
  // OpenCode, or a hook already started, would otherwise bring the home back.
  private ensureHome(): void {
    if (homeBeingRemoved(this.home)) throw new Error("secretgate is being uninstalled");
    mkdirSync(this.home, { recursive: true, mode: 0o700 });
  }

  private salt(stillOurs: () => void): string {
    if (this.saltValue) return this.saltValue;
    this.ensureHome();
    const saltPath = join(this.home, "salt");
    try {
      this.saltValue = readFileSync(saltPath, "utf8").trim();
    } catch {
      const salt = randomBytes(32).toString("hex");
      writeFileAtomic(saltPath, salt, 0o600, stillOurs);
      this.saltValue = salt;
    }
    if (!this.saltValue) throw new Error(`empty salt file: ${saltPath}`);
    return this.saltValue;
  }

  // Key creation happens only under the writer lock, and never when opening
  // an encrypted vault. Losing the key must not silently reset the mappings.
  private key(create?: { stillOurs: () => void }): Uint8Array {
    const path = join(this.home, "vault.key");
    try {
      const key = readFileSync(path);
      if (key.length !== 32) throw new Error("invalid vault key");
      return key;
    } catch (err) {
      if (!create || (err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
      const key = randomBytes(32);
      writeFileAtomic(path, key, 0o600, create.stillOurs);
      return key;
    }
  }

  private write(file: VaultFile, stillOurs: () => void): void {
    const key = this.key({ stillOurs });
    try {
      const encrypted = pqbox().encrypt(key, new TextEncoder().encode(JSON.stringify(file)), { aad: VAULT_AAD });
      writeFileAtomic(this.vaultPath, JSON.stringify({ version: 2, ciphertext: Buffer.from(encrypted).toString("base64") }), 0o600, stillOurs);
    } finally {
      key.fill(0);
    }
  }

  // Legacy plaintext is read without changing placeholders. Its next locked
  // write migrates atomically. A failed authentication is never treated as an
  // empty vault, so a wrong/missing key cannot destroy existing mappings.
  private read(): { file: VaultFile; corrupt: boolean; legacy?: boolean } {
    let raw: string;
    try {
      raw = readFileSync(this.vaultPath, "utf8");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
      return { file: { version: 1, entries: {} }, corrupt: false };
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return { file: { version: 1, entries: {} }, corrupt: true };
    }
    if (parsed && typeof parsed === "object" && "version" in parsed && parsed.version === 2 && "ciphertext" in parsed) {
      if (typeof parsed.ciphertext !== "string") throw new Error("invalid encrypted vault");
      const key = this.key();
      try {
        const decoded = JSON.parse(
          new TextDecoder().decode(pqbox().decrypt(key, Buffer.from(parsed.ciphertext, "base64"), { aad: VAULT_AAD })),
        ) as VaultFile | null;
        if (decoded?.version !== 1) throw new Error("invalid encrypted vault");
        // Its key opens it, but it holds no mappings (an earlier version kept a legacy array): a fresh one can take its place.
        return holdsEntries(decoded) ? { file: decoded, corrupt: false } : { file: { version: 1, entries: {} }, corrupt: true };
      } finally {
        key.fill(0);
      }
    }
    const legacy = parsed as VaultFile | null;
    if (legacy?.version === 1 && holdsEntries(legacy)) return { file: legacy, corrupt: false, legacy: true };
    return { file: { version: 1, entries: {} }, corrupt: true };
  }

  // Keep the unreadable file (it may hold the only copy of mappings still in
  // use) under a name nothing reads, before a fresh vault takes its place.
  private setAside(stillOurs: () => void): void {
    const aside = `${this.vaultPath}.corrupt-${new Date().toISOString().replaceAll(/[:.]/g, "-")}-${randomBytes(2).toString("hex")}`;
    stillOurs();
    renameSync(this.vaultPath, aside);
    chmodSync(aside, 0o600);
  }

  // A read-merge-write cycle under the vault lock, so concurrent hook
  // processes (tool calls in flight) never drop each other's entries.
  recordSecret(secret: string, ruleId: string, source: string): string {
    return this.recordSecrets([{ secret, ruleId, source }])[0]!;
  }

  /** Record many secrets in ONE locked read-merge-write cycle (a tool output
   *  can carry thousands); returns their placeholders, in order. */
  recordSecrets(items: SecretRecord[]): string[] {
    if (items.length === 0) return [];
    this.ensureHome();
    return withLock(`${this.vaultPath}.lock`, (stillOurs) => {
      const salt = this.salt(stillOurs);
      const { file, corrupt, legacy } = this.read();
      let dirty = Boolean(legacy);
      const placeholders = items.map(({ secret, ruleId, source, alone, listed }) => {
        // Collision handling: lengthen the placeholder until it's free or ours.
        let placeholder = "";
        for (const hexLen of [12, 16]) {
          placeholder = placeholderFor(secret, salt, hexLen);
          const existing = file.entries[placeholder];
          if (!existing || existing.secret === secret) break;
        }
        const entry = file.entries[placeholder];
        if (entry && entry.secret === secret) {
          if (!entry.sources.includes(source)) {
            entry.sources.push(source);
            dirty = true;
          }
          if (alone && entry.alone !== true) {
            entry.alone = true;
            dirty = true;
          }
          if (listed && entry.listed !== true) {
            entry.listed = true;
            dirty = true;
          }
          if (ruleId === SENSITIVE_RULE && !ofSensitiveFile(entry)) {
            entry.sensitive = true;
            dirty = true;
          }
        } else {
          file.entries[placeholder] = {
            secret,
            ruleId,
            firstSeen: new Date().toISOString(),
            sources: [source],
            ...(alone ? { alone: true } : {}),
            ...(listed ? { listed: true } : {}),
          };
          dirty = true;
        }
        return placeholder;
      });
      if (dirty) {
        if (corrupt) this.setAside(stillOurs);
        this.write(file, stillOurs);
      }
      return placeholders;
    });
  }

  secretFor(placeholder: string): string | undefined {
    return this.lookup()(placeholder);
  }

  /** A placeholder → secret resolver over ONE read of the vault, for callers
   *  that resolve many placeholders at once. */
  lookup(): (placeholder: string) => string | undefined {
    const { entries } = this.read().file;
    return (placeholder) => (Object.hasOwn(entries, placeholder) ? entries[placeholder]?.secret : undefined);
  }

  /** Every recorded value and its placeholder, oldest first (entries are only
   *  ever appended), from ONE read and without the lock: the history scrubber
   *  masks these in local files and must not hold the hooks back. */
  secrets(): Array<{ placeholder: string; secret: string }> {
    return Object.entries(this.read().file.entries).map(([placeholder, e]) => ({ placeholder, secret: e.secret }));
  }

  /** The placeholders of the values a sensitive file holds, from ONE read and without the lock. */
  sensitivePlaceholders(): string[] {
    return Object.entries(this.read().file.entries)
      .filter(([, e]) => ofSensitiveFile(e))
      .map(([placeholder]) => placeholder);
  }

  /** Every recorded value with its rule and what is known of it (see VaultEntry), from ONE read and without the lock. */
  entries(): Array<{ placeholder: string; secret: string; ruleId: string; restored: boolean; alone: boolean; listed: boolean; sensitive: boolean }> {
    return Object.entries(this.read().file.entries).map(([placeholder, e]) => ({
      placeholder,
      secret: e.secret,
      ruleId: e.ruleId,
      restored: e.restored === true,
      alone: e.alone === true,
      listed: e.listed === true,
      sensitive: ofSensitiveFile(e),
    }));
  }

  /** Mark these placeholders' values as restored into a tool's input; written only when one was not yet marked. */
  markRestored(placeholders: Iterable<string>): void {
    const wanted = [...new Set(placeholders)];
    if (wanted.length === 0) return;
    const { entries } = this.read().file;
    if (wanted.every((p) => !Object.hasOwn(entries, p) || entries[p]?.restored === true)) return;
    this.ensureHome();
    withLock(`${this.vaultPath}.lock`, (stillOurs) => {
      const { file, corrupt } = this.read();
      if (corrupt) return;
      let dirty = false;
      for (const p of wanted) {
        const entry = Object.hasOwn(file.entries, p) ? file.entries[p] : undefined;
        if (entry && entry.restored !== true) {
          entry.restored = true;
          dirty = true;
        }
      }
      if (dirty) this.write(file, stillOurs);
    });
  }

  /** Note that a sensitive file holds these values (recorded under SENSITIVE_RULE), most of them known already: written, and locked, only when that says something new. Throws when it cannot. */
  noteSensitive(items: SecretRecord[]): void {
    if (items.length === 0) return;
    const known = new Map(Object.values(this.read().file.entries).map((e) => [e.secret, e]));
    const news = items.filter(({ secret, alone, listed }) => {
      const entry = known.get(secret);
      return !entry || !ofSensitiveFile(entry) || (alone && entry.alone !== true) || (listed && entry.listed !== true);
    });
    // Not the override of a vault that masks with markers when it cannot write: nothing is masked here.
    Vault.prototype.recordSecrets.call(this, news);
  }

  list(): VaultListing[] {
    return Object.entries(this.read().file.entries).map(([placeholder, e]) => ({
      placeholder,
      ruleId: e.ruleId,
      firstSeen: e.firstSeen,
      sources: e.sources,
    }));
  }

  /**
   * Empty the vault. One that cannot be opened (its key is lost, or is another
   * one) is set aside rather than overwritten: with its key found again, it
   * still holds its mappings. Returns whether that is what happened.
   */
  clear(): boolean {
    this.ensureHome();
    return withLock(`${this.vaultPath}.lock`, (stillOurs) => {
      let unreadable = false;
      try {
        this.read();
      } catch {
        unreadable = true;
        this.setAside(stillOurs);
        // What is no key at all would keep the new vault from being written.
        const keyPath = join(this.home, "vault.key");
        if ((statSync(keyPath, { throwIfNoEntry: false })?.size ?? 32) !== 32) unlinkSync(keyPath);
      }
      this.write({ version: 1, entries: {} }, stillOurs);
      return unreadable;
    });
  }
}
