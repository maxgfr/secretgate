import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { encrypt } from "pqbox";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { placeholderFor, PLACEHOLDER_RE } from "../../src/vault/placeholder.js";
import { Vault, withLock } from "../../src/vault/vault.js";

let home: string;

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "secretgate-vault-"));
});

afterEach(() => {
  rmSync(home, { recursive: true, force: true });
});

describe("placeholderFor", () => {
  it("is deterministic for the same secret and salt", () => {
    expect(placeholderFor("s3cret", "salt1")).toBe(placeholderFor("s3cret", "salt1"));
  });

  it("differs across secrets and across salts", () => {
    expect(placeholderFor("a", "salt1")).not.toBe(placeholderFor("b", "salt1"));
    expect(placeholderFor("a", "salt1")).not.toBe(placeholderFor("a", "salt2"));
  });

  it("round-trips through the extraction regex", () => {
    const p = placeholderFor("s3cret", "salt1");
    expect(p).toMatch(/^SECRETGATE_[0-9a-f]{12}$/);
    expect(`before ${p} after`.match(PLACEHOLDER_RE)).toEqual([p]);
  });
});

describe("Vault", () => {
  it("creates its home with restrictive permissions on first use", () => {
    const vault = new Vault(home);
    vault.recordSecret("tok-value", "github-pat", "prompt");
    expect(statSync(home).mode & 0o777).toBe(0o700);
    expect(statSync(join(home, "vault.json")).mode & 0o777).toBe(0o600);
    expect(statSync(join(home, "salt")).mode & 0o777).toBe(0o600);
  });

  it("returns a stable placeholder for the same secret and remembers the mapping", () => {
    const vault = new Vault(home);
    const p1 = vault.recordSecret("tok-value", "github-pat", "prompt");
    const p2 = vault.recordSecret("tok-value", "github-pat", "file:/x/.env");
    expect(p1).toBe(p2);
    expect(vault.secretFor(p1)).toBe("tok-value");
  });

  it("persists across instances (same home)", () => {
    const p = new Vault(home).recordSecret("tok-value", "github-pat", "prompt");
    expect(new Vault(home).secretFor(p)).toBe("tok-value");
  });

  it("lists entries WITHOUT ever exposing the secret", () => {
    const vault = new Vault(home);
    const p = vault.recordSecret("tok-value", "github-pat", "prompt");
    const listed = vault.list();
    expect(listed).toHaveLength(1);
    expect(listed[0]!.placeholder).toBe(p);
    expect(listed[0]!.ruleId).toBe("github-pat");
    expect(JSON.stringify(listed)).not.toContain("tok-value");
  });

  it("clear() wipes all entries", () => {
    const vault = new Vault(home);
    const p = vault.recordSecret("tok-value", "github-pat", "prompt");
    vault.clear();
    expect(new Vault(home).secretFor(p)).toBeUndefined();
  });

  it("merges concurrent writers instead of clobbering (last write re-reads)", () => {
    const a = new Vault(home);
    const b = new Vault(home);
    const pa = a.recordSecret("secret-A", "github-pat", "prompt");
    const pb = b.recordSecret("secret-B", "github-pat", "prompt");
    const fresh = new Vault(home);
    expect(fresh.secretFor(pa)).toBe("secret-A");
    expect(fresh.secretFor(pb)).toBe("secret-B");
  });

  it("does not store secrets in cleartext file names and keeps valid JSON on disk", () => {
    const vault = new Vault(home);
    vault.recordSecret("tok-value", "github-pat", "prompt");
    const raw = readFileSync(join(home, "vault.json"), "utf8");
    expect(JSON.parse(raw)).toMatchObject({ version: 2 });
    expect(raw).not.toContain("tok-value");
    expect(statSync(join(home, "vault.key")).mode & 0o777).toBe(0o600);
  });

  it("reads and migrates an old vault without changing existing placeholders", () => {
    const placeholder = placeholderFor("old-value", "old-salt");
    writeFileSync(join(home, "salt"), "old-salt");
    writeFileSync(
      join(home, "vault.json"),
      JSON.stringify({ version: 1, entries: { [placeholder]: { secret: "old-value", ruleId: "test", firstSeen: "", sources: ["fixture"] } } }),
    );
    const vault = new Vault(home);
    expect(vault.secretFor(placeholder)).toBe("old-value");
    expect(vault.recordSecret("old-value", "test", "fixture")).toBe(placeholder);
    expect(readFileSync(join(home, "vault.json"), "utf8")).not.toContain("old-value");
    expect(new Vault(home).secretFor(placeholder)).toBe("old-value");
  });

  it("does not replace an encrypted vault when the key is missing", () => {
    const vault = new Vault(home);
    vault.recordSecret("old-value", "test", "fixture");
    const raw = readFileSync(join(home, "vault.json"), "utf8");
    rmSync(join(home, "vault.key"));
    expect(() => vault.recordSecret("new-value", "test", "fixture")).toThrow();
    expect(readFileSync(join(home, "vault.json"), "utf8")).toBe(raw);
  });

  it("sets a corrupt vault aside before starting a fresh one", () => {
    writeFileSync(join(home, "vault.json"), "{ not json");
    const vault = new Vault(home);
    const p = vault.recordSecret("tok-value", "github-pat", "prompt");
    const aside = readdirSync(home).filter((f) => f.startsWith("vault.json.corrupt-"));
    expect(aside).toHaveLength(1);
    expect(readFileSync(join(home, aside[0]!), "utf8")).toBe("{ not json");
    expect(statSync(join(home, aside[0]!)).mode & 0o777).toBe(0o600);
    expect(new Vault(home).secretFor(p)).toBe("tok-value");
  });

  it("a vault with the wrong shape is set aside too, and reads never throw", () => {
    writeFileSync(join(home, "vault.json"), JSON.stringify({ version: 2 }));
    const vault = new Vault(home);
    expect(vault.secretFor("SECRETGATE_000000000000")).toBeUndefined();
    vault.recordSecret("tok-value", "github-pat", "prompt");
    expect(readdirSync(home).filter((f) => f.startsWith("vault.json.corrupt-"))).toHaveLength(1);
  });

  it.each([
    ["an array", []],
    ["an entry that is no mapping", { SECRETGATE_0123456789ab: "tok-value" }],
    ["an entry without its value", { SECRETGATE_0123456789ab: { ruleId: "github-pat", firstSeen: "", sources: [] } }],
  ])("a vault whose entries are not mappings is set aside, in clear or encrypted: %s", (_, entries) => {
    const text = JSON.stringify({ version: 1, entries });
    new Vault(home).recordSecret("before", "github-pat", "prompt");
    const aad = new TextEncoder().encode("secretgate/v2/vault");
    const ciphertext = encrypt(readFileSync(join(home, "vault.key")), new TextEncoder().encode(text), { aad });
    for (const kept of [text, JSON.stringify({ version: 2, ciphertext: Buffer.from(ciphertext).toString("base64") })]) {
      writeFileSync(join(home, "vault.json"), kept);
      expect(new Vault(home).list()).toEqual([]);
      const p = new Vault(home).recordSecret("tok-value", "github-pat", "prompt");
      expect(new Vault(home).secretFor(p)).toBe("tok-value");
      const aside = readdirSync(home).filter((name) => name.includes(".corrupt-"));
      expect(aside.map((name) => readFileSync(join(home, name), "utf8"))).toContain(kept);
    }
  });

  it("recordSecrets writes every mapping in one locked cycle", () => {
    const vault = new Vault(home);
    const placeholders = vault.recordSecrets([
      { secret: "s-one", ruleId: "a", source: "x" },
      { secret: "s-two", ruleId: "b", source: "x" },
      { secret: "s-one", ruleId: "a", source: "y" },
    ]);
    expect(placeholders[0]).toBe(placeholders[2]);
    expect(placeholders[0]).not.toBe(placeholders[1]);
    const listed = vault.list().find((e) => e.placeholder === placeholders[0]);
    expect(listed?.sources).toEqual(["x", "y"]);
    expect(vault.secretFor(placeholders[1]!)).toBe("s-two");
  });
});

describe("the writers' lock", () => {
  it("a writer that outlived its turn does not remove the lock another took meanwhile", () => {
    const lock = join(home, "vault.json.lock");
    withLock(lock, () => {
      // The machine slept past the lock's age: another writer found it stale and took its place.
      rmSync(lock);
      writeFileSync(lock, "another's");
    });
    expect(readFileSync(lock, "utf8")).toBe("another's");
  });

  it("takes the place of a lock whose owner is gone, and leaves nothing behind", () => {
    const lock = join(home, "vault.json.lock");
    writeFileSync(lock, "");
    const old = new Date(Date.now() - 60_000);
    utimesSync(lock, old, old);
    expect(withLock(lock, () => existsSync(lock))).toBe(true);
    expect(readdirSync(home)).toEqual([]);
  });
});
