import * as fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { scrubFile } from "../../src/history/scrub.js";
import { Vault } from "../../src/vault/vault.js";

vi.mock("node:fs", { spy: true });

let dir: string;
let file: string;
let vault: Vault;
const scrub = () => scrubFile(file, vault, { statePath: join(dir, "scrub-state.json") });

beforeEach(() => {
  dir = fs.mkdtempSync(join(tmpdir(), "secretgate-short-write-"));
  file = join(dir, "history.jsonl");
  vault = new Vault(dir);
});
afterEach(() => {
  vi.restoreAllMocks();
  fs.rmSync(dir, { recursive: true, force: true });
});

// The mask's writes, the only ones at a position, stop after `left` bytes: a full disk.
async function fullAfter(left: number): Promise<void> {
  const { writeSync } = await vi.importActual<typeof fs>("node:fs");
  vi.spyOn(fs, "writeSync").mockImplementation(((fd: number, bytes: Buffer, at: number, length: number, position?: number) => {
    if (typeof position !== "number") return writeSync(fd, bytes, at, length);
    if (left === 0) throw Object.assign(new Error("ENOSPC: no space left on device, write"), { code: "ENOSPC" });
    const n = Math.min(left, length);
    left -= n;
    return writeSync(fd, bytes, at, n, position);
  }) as typeof fs.writeSync);
}

describe("a mask cut short by a full disk", () => {
  it("leaves a record that can be read, wherever it stops", async () => {
    const secret = 'aB3"dE6\\gH9\njK2mN5pQ8sT1vW4';
    vault.recordSecret(secret, "test", "test");
    const escaped = JSON.stringify(secret).slice(1, -1).replace("jK", "\\u006aK");
    const record = `{"text":"${escaped}","n":1}\n`;
    let whole = 0;
    for (let left = 0; left < 60; left++) {
      fs.writeFileSync(file, record);
      await fullAfter(left);
      const { secrets } = scrub();
      vi.restoreAllMocks();
      const after = fs.readFileSync(file, "utf8");
      expect(after.length).toBe(record.length);
      expect(JSON.parse(after).n, `${left} bytes written: ${after}`).toBe(1);
      if (secrets === 0) continue;
      whole++;
      expect(JSON.parse(after).text).toBe("*".repeat(escaped.length));
    }
    expect(whole).toBeGreaterThan(0);
  });
});
