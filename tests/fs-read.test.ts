import * as fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { readRegularFile } from "../src/fs-read.js";

vi.mock("node:fs", { spy: true });

let dir: string;
beforeEach(() => {
  dir = fs.mkdtempSync(join(tmpdir(), "secretgate-read-"));
});
afterEach(() => {
  vi.mocked(fs.readSync).mockReset();
  vi.restoreAllMocks();
  fs.rmSync(dir, { recursive: true, force: true });
});

it("reads a regular file up to the limit, and nothing else", () => {
  const file = join(dir, "a.txt");
  fs.writeFileSync(file, "twelve bytes");
  expect(readRegularFile(file, 12)?.toString()).toBe("twelve bytes");
  expect(readRegularFile(file, 11)).toBeUndefined();
  expect(readRegularFile(dir, 100)).toBeUndefined();
  expect(() => readRegularFile(join(dir, "none"), 100)).toThrow("ENOENT");
});

it("stops at the limit in a file that says it is empty and never ends", () => {
  const file = join(dir, "endless");
  fs.writeFileSync(file, "");
  // A stand-in for an endless file, which itself ends after 64 reads: a reader without a limit fails here, and fills no memory.
  let reads = 0;
  vi.mocked(fs.readSync).mockImplementation(((_fd: number, buffer: Buffer) => (++reads > 64 ? 0 : buffer.length)) as typeof fs.readSync);
  expect(readRegularFile(file, 256 * 1024)).toBeUndefined();
  expect(reads).toBeLessThan(10);
});
