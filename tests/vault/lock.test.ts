import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setLockPatience, Vault, withLock } from "../../src/vault/vault.js";

vi.mock("node:fs", { spy: true });

let home: string;
let lock: string;

beforeEach(() => {
  home = fs.mkdtempSync(join(tmpdir(), "secretgate-lock-"));
  lock = join(home, "vault.json.lock");
  setLockPatience(100);
});

afterEach(() => {
  vi.restoreAllMocks();
  setLockPatience(3000);
  fs.rmSync(home, { recursive: true, force: true });
});

const ago = (path: string, ms: number): void => {
  const then = new Date(Date.now() - ms);
  fs.utimesSync(path, then, then);
};
const owner = (pid: number): string => `${pid} ${hostname()}\n`;
const goneProcess = (): number => spawnSync(process.execPath, ["-e", ""]).pid;

// Runs `meanwhile` once, as a writer is about to put its vault.json in place: as if it had been stopped there.
async function stoppedBeforeRename(meanwhile: () => void): Promise<void> {
  const { closeSync } = await vi.importActual<typeof fs>("node:fs");
  let armed = true;
  vi.spyOn(fs, "closeSync").mockImplementation((fd) => {
    closeSync(fd);
    if (!armed || !fs.readdirSync(home).some((name) => /^vault\.json\..*\.tmp$/.test(name))) return;
    armed = false;
    meanwhile();
  });
}

describe("a writer stopped while it holds the vault's lock", () => {
  it("keeps it for as long as it runs, however old the lock", async () => {
    let other: unknown;
    await stoppedBeforeRename(() => {
      ago(lock, 11_000);
      try {
        new Vault(home).recordSecret("second-value", "github-pat", "prompt");
      } catch (err) {
        other = err;
      }
    });
    const first = new Vault(home).recordSecret("first-value", "github-pat", "prompt");
    expect(String(other)).toContain("locked by another secretgate process");
    expect(new Vault(home).secretFor(first)).toBe("first-value");
    expect(fs.existsSync(lock)).toBe(false);
  });

  it("starts over when its lock was taken over all the same: no mapping is lost", async () => {
    let second = "";
    await stoppedBeforeRename(() => {
      ago(lock, 10 * 60_000);
      second = new Vault(home).recordSecret("second-value", "github-pat", "prompt");
    });
    const first = new Vault(home).recordSecret("first-value", "github-pat", "prompt");
    const vault = new Vault(home);
    expect([vault.secretFor(first), vault.secretFor(second)]).toEqual(["first-value", "second-value"]);
    expect(fs.existsSync(lock)).toBe(false);
  });

  it("is not replaced as the one that removes a lock left over", () => {
    fs.writeFileSync(lock, "");
    ago(lock, 60_000);
    fs.writeFileSync(`${lock}.stale`, owner(process.pid));
    ago(`${lock}.stale`, 11_000);
    expect(() => withLock(lock, () => {})).toThrow("locked");
    expect(fs.existsSync(lock)).toBe(true);
    expect(fs.existsSync(`${lock}.stale`)).toBe(true);
  });
});

describe("a lock whose owner is gone", () => {
  it.each([
    ["killed a moment ago", () => owner(goneProcess()), 1500],
    ["on another host", () => `${process.pid} another-host.invalid\n`, 11_000],
    ["of an earlier version, which wrote nothing in it", () => "", 11_000],
  ])("is taken over: %s", (_, text, age) => {
    for (const path of [lock, `${lock}.stale`]) {
      fs.writeFileSync(path, text());
      ago(path, age);
    }
    expect(withLock(lock, () => fs.readFileSync(lock, "utf8"))).toBe(owner(process.pid));
    expect(fs.readdirSync(home)).toEqual([]);
  });

  it("is waited for while nothing says so", () => {
    fs.writeFileSync(lock, `${process.pid} another-host.invalid\n`);
    ago(lock, 5000);
    expect(() => withLock(lock, () => {})).toThrow("locked");
  });
});
