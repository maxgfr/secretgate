import { randomBytes, webcrypto } from "node:crypto";
import { decrypt, encrypt } from "pqbox";
import { chmodSync, closeSync, existsSync, fstatSync, lstatSync, mkdirSync, openSync, readFileSync, renameSync, statSync, unlinkSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { writeFileAtomic } from "../fs-atomic.js";
import { placeholderFor } from "./placeholder.js";

// The vault is encrypted with PQBox XChaCha20-Poly1305 under a random local
// key. Separate 0600 files protect a copied vault, not a compromised account.
// Node 18 does not expose Web Crypto globally by default.
if (!globalThis.crypto) Object.defineProperty(globalThis, "crypto", { value: webcrypto });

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

const LOCK_WAIT_MS = 3000;
const LOCK_STALE_MS = 10_000;
/** How long an uninstall's tombstone holds (as history/agents.ts reads it). */
const TOMBSTONE_MAX_MS = 60 * 60_000;
const sleeper = new Int32Array(new SharedArrayBuffer(4));

// Hooks run as separate processes, several at once when tool calls overlap.
// A read-merge-write without a lock lets the last rename win and silently
// drops the other process's mapping — whose placeholder would then be written
// to disk unrestored. An O_EXCL lock file serialises the cycle; a lock left
// by a killed process is taken over once stale. On timeout it throws, and the
// hook fails closed.
const lockAge = (path: string): number => Date.now() - statSync(path).mtimeMs;

// A lock whose owner is gone, removed. One process at a time does it, under a
// guard of its own, and looks at the lock again once it holds it: several find
// it stale at once, and the second would remove the fresh one the first took.
function breakStaleLock(lockPath: string): void {
  if (lockAge(lockPath) <= LOCK_STALE_MS) return;
  const guard = `${lockPath}.stale`;
  let fd: number;
  try {
    fd = openSync(guard, "wx", 0o600);
  } catch {
    // Another is at it, or died there.
    if (lockAge(guard) > LOCK_STALE_MS) unlinkSync(guard);
    return;
  }
  try {
    if (lockAge(lockPath) > LOCK_STALE_MS) unlinkSync(lockPath);
  } finally {
    closeSync(fd);
    unlinkSync(guard);
  }
}

// Whether the lock is the one this process holds open: one that outlived its
// turn (a machine asleep) finds another's there.
function ownsLock(lockPath: string, fd: number): boolean {
  const mine = fstatSync(fd);
  const now = statSync(lockPath, { throwIfNoEntry: false });
  return now !== undefined && now.ino === mine.ino && now.dev === mine.dev;
}

/** Exported for tests: one writer at a time, across processes. */
export function withLock<T>(lockPath: string, fn: () => T): T {
  const deadline = Date.now() + LOCK_WAIT_MS;
  let fd: number | undefined;
  while (fd === undefined) {
    try {
      fd = openSync(lockPath, "wx", 0o600);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
      try {
        breakStaleLock(lockPath);
      } catch {
        // released or taken over in between: retry
      }
      if (Date.now() > deadline) throw new Error("vault is locked by another secretgate process");
      Atomics.wait(sleeper, 0, 0, 5);
    }
  }
  try {
    return fn();
  } finally {
    try {
      if (ownsLock(lockPath, fd)) unlinkSync(lockPath);
    } catch {
      // already gone
    }
    closeSync(fd);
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

  private salt(): string {
    if (this.saltValue) return this.saltValue;
    this.ensureHome();
    const saltPath = join(this.home, "salt");
    try {
      this.saltValue = readFileSync(saltPath, "utf8").trim();
    } catch {
      this.saltValue = randomBytes(32).toString("hex");
      writeFileAtomic(saltPath, this.saltValue, 0o600);
    }
    if (!this.saltValue) throw new Error(`empty salt file: ${saltPath}`);
    return this.saltValue;
  }

  // Key creation happens only under the writer lock, and never when opening
  // an encrypted vault. Losing the key must not silently reset the mappings.
  private key(create: boolean): Uint8Array {
    const path = join(this.home, "vault.key");
    try {
      const key = readFileSync(path);
      if (key.length !== 32) throw new Error("invalid vault key");
      return key;
    } catch (err) {
      if (!create || (err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
      const key = randomBytes(32);
      writeFileAtomic(path, key, 0o600);
      return key;
    }
  }

  private write(file: VaultFile): void {
    const key = this.key(true);
    try {
      const encrypted = encrypt(key, new TextEncoder().encode(JSON.stringify(file)), { aad: VAULT_AAD });
      writeFileAtomic(this.vaultPath, JSON.stringify({ version: 2, ciphertext: Buffer.from(encrypted).toString("base64") }), 0o600);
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
      const key = this.key(false);
      try {
        const decoded = JSON.parse(new TextDecoder().decode(decrypt(key, Buffer.from(parsed.ciphertext, "base64"), { aad: VAULT_AAD }))) as VaultFile;
        if (decoded.version !== 1 || !decoded.entries || typeof decoded.entries !== "object") throw new Error("invalid encrypted vault");
        return { file: decoded, corrupt: false };
      } finally {
        key.fill(0);
      }
    }
    const legacy = parsed as VaultFile | null;
    if (legacy?.version === 1 && legacy.entries && typeof legacy.entries === "object") return { file: legacy, corrupt: false, legacy: true };
    return { file: { version: 1, entries: {} }, corrupt: true };
  }

  // Keep the unreadable file (it may hold the only copy of mappings still in
  // use) under a name nothing reads, before a fresh vault takes its place.
  private setAside(): void {
    const aside = `${this.vaultPath}.corrupt-${new Date().toISOString().replaceAll(/[:.]/g, "-")}-${randomBytes(2).toString("hex")}`;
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
    return withLock(`${this.vaultPath}.lock`, () => {
      const salt = this.salt();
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
        if (corrupt) this.setAside();
        this.write(file);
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
    withLock(`${this.vaultPath}.lock`, () => {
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
      if (dirty) this.write(file);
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
    return withLock(`${this.vaultPath}.lock`, () => {
      let unreadable = false;
      try {
        this.read();
      } catch {
        unreadable = true;
        this.setAside();
        // What is no key at all would keep the new vault from being written.
        const keyPath = join(this.home, "vault.key");
        if ((statSync(keyPath, { throwIfNoEntry: false })?.size ?? 32) !== 32) unlinkSync(keyPath);
      }
      this.write({ version: 1, entries: {} });
      return unreadable;
    });
  }
}
