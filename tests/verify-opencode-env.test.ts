import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";

// A failure while `__verify-opencode` sets up its scratch homes (a full disk)
// must leave the caller's environment as it was.
const fail = vi.hoisted(() => ({ on: false }));
vi.mock("node:fs", async (original) => {
  const fs = await original<typeof import("node:fs")>();
  const mkdirSync = ((path: Parameters<typeof fs.mkdirSync>[0], options?: Parameters<typeof fs.mkdirSync>[1]) => {
    if (fail.on && String(path).includes("secretgate-verify-opencode-") && String(path).endsWith("data")) {
      throw Object.assign(new Error("ENOSPC: no space left on device, mkdir"), { code: "ENOSPC" });
    }
    return fs.mkdirSync(path, options);
  }) as typeof fs.mkdirSync;
  return { ...fs, default: { ...fs, mkdirSync }, mkdirSync };
});

const { run } = await import("../src/cli.js");
const KEYS = [
  "HOME",
  "SECRETGATE_HOME",
  "XDG_DATA_HOME",
  "XDG_STATE_HOME",
  "XDG_CONFIG_HOME",
  "XDG_CACHE_HOME",
  "OPENCODE_CONFIG_DIR",
  "CLAUDE_CONFIG_DIR",
  "CODEX_HOME",
  "SECRETGATE_DISABLE",
];

afterEach(() => {
  fail.on = false;
});

describe("__verify-opencode setup", () => {
  it("restores every variable when creating a scratch home fails", async () => {
    const before = Object.fromEntries(KEYS.map((k) => [k, process.env[k]]));
    fail.on = true;
    const err: string[] = [];
    const code = await run(["__verify-opencode", join(__dirname, "..", "scripts", "secretgate-opencode.mjs")], {
      stdout: () => {},
      stderr: (s) => err.push(s),
    });
    expect(code).toBe(1);
    expect(err.join("")).toContain("ENOSPC");
    expect(Object.fromEntries(KEYS.map((k) => [k, process.env[k]]))).toEqual(before);
  });
});
