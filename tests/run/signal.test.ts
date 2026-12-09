import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import { writeFileAtomic } from "../../src/fs-atomic.js";
import { signalPendingPrompt, watchPendingPrompt } from "../../src/run/signal.js";

it("ignores stale signals, injects once per new signal, and cleans up", async () => {
  const home = mkdtempSync(join(tmpdir(), "secretgate-signal-"));
  vi.stubEnv("SECRETGATE_HOME", home);
  const id = "a".repeat(32);
  const path = join(home, "run", id);
  mkdirSync(join(home, "run"));
  writeFileSync(path, "1");
  const inject = vi.fn();
  const stop = watchPendingPrompt(id, inject, 10, 20, 10);
  try {
    expect(existsSync(path)).toBe(false);
    await new Promise((r) => setTimeout(r, 60));
    expect(inject).not.toHaveBeenCalled();
    expect(signalPendingPrompt("b".repeat(32))).toBe(true);
    writeFileSync(path, "not a timestamp");
    await new Promise((r) => setTimeout(r, 60));
    expect(inject).not.toHaveBeenCalled();
    expect(signalPendingPrompt(id)).toBe(true);
    await vi.waitFor(() => expect(inject.mock.calls).toEqual([["\x15go"], ["\r"]]));
    await new Promise((r) => setTimeout(r, 80));
    expect(inject.mock.calls).toEqual([["\x15go"], ["\r"]]);
    // A new atomic signal with the same timestamp is still a new signal.
    writeFileAtomic(path, readFileSync(path, "utf8"), 0o600);
    await vi.waitFor(() => expect(inject.mock.calls).toEqual([["\x15go"], ["\r"], ["\x15go"], ["\r"]]));
  } finally {
    stop();
    expect(existsSync(path)).toBe(false);
    vi.unstubAllEnvs();
    rmSync(home, { recursive: true, force: true });
  }
});
