import { chmodSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { rewriteFileAtomic } from "../src/fs-atomic.js";

// What a write does on a disk that is almost full: the bytes there is room for.
const disk = vi.hoisted(() => ({ atOnce: 9, room: Number.POSITIVE_INFINITY }));
vi.mock("node:fs", async (original) => {
  const fs = await original<typeof import("node:fs")>();
  const writeSync = (fd: number, content: string | Uint8Array, offset = 0, length?: number): number => {
    const bytes = typeof content === "string" ? Buffer.from(content) : content.subarray(offset, offset + (length ?? content.length));
    const n = Math.min(bytes.length, disk.atOnce, disk.room);
    if (n === 0 && bytes.length > 0) throw Object.assign(new Error("ENOSPC: no space left on device, write"), { code: "ENOSPC" });
    disk.room -= n;
    return fs.writeSync(fd, bytes, 0, n);
  };
  return { ...fs, writeSync };
});

let dir: string;
let file: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "secretgate-atomic-"));
  file = join(dir, "settings.json");
  writeFileSync(file, '{ "theme": "dark" }\n');
  disk.room = Number.POSITIVE_INFINITY;
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

const NEXT = `${JSON.stringify({ theme: "dark", note: "élève", hooks: ["a", "b"] }, null, 2)}\n`;

it("writes a text to its end when the system takes it in parts", () => {
  rewriteFileAtomic(file, NEXT);
  expect(readFileSync(file, "utf8")).toBe(NEXT);
});

it.runIf(process.platform !== "win32")("keeps every permission bit, those the umask would take included", () => {
  const link = join(dir, "link.json");
  symlinkSync(file, link);
  chmodSync(file, 0o660);
  const umask = process.umask(0o022);
  try {
    rewriteFileAtomic(link, NEXT);
    expect(statSync(file).mode & 0o7777).toBe(0o660);
    // A file that did not exist takes the umask, as any new file.
    rewriteFileAtomic(join(dir, "new.json"), NEXT, 0o666);
    expect(statSync(join(dir, "new.json")).mode & 0o7777).toBe(0o644);
  } finally {
    process.umask(umask);
  }
});

it("keeps the file as it was when the disk is full before the end", () => {
  disk.room = 20;
  expect(() => rewriteFileAtomic(file, NEXT)).toThrow(/ENOSPC/);
  expect(readFileSync(file, "utf8")).toBe('{ "theme": "dark" }\n');
  expect(readdirSync(dir)).toEqual(["settings.json"]);
});
