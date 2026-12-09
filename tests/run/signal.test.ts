import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import { signalPendingPrompt, watchPendingPrompt } from "../../src/run/signal.js";

const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));
it("requires a fresh user submission, accepts harmless nested-session go, and cancels on intervening input", async () => {
  const home = mkdtempSync(join(tmpdir(), "secretgate-signal-"));
  vi.stubEnv("SECRETGATE_HOME", home);
  const id = "a".repeat(32);
  const path = join(home, "run", id);
  mkdirSync(join(home, "run"));
  writeFileSync(path, "1");
  const inject = vi.fn();
  const watcher = watchPendingPrompt(id, inject, 50, 10, 100);
  const signal = (session = "s1") => expect(signalPendingPrompt(session, id)).toBe(true);
  try {
    expect(existsSync(path)).toBe(false);
    signal();
    await pause(180);
    expect(inject).not.toHaveBeenCalled();
    const sameTick = vi.spyOn(Date, "now").mockReturnValue(Date.now());
    watcher.userInput(true);
    signal();
    await pause(180);
    expect(inject).not.toHaveBeenCalled();
    sameTick.mockRestore();
    watcher.userInput(true);
    const now = Date.now();
    const clock = vi.spyOn(Date, "now").mockReturnValue(now + 6000);
    signal();
    await pause(180);
    expect(inject).not.toHaveBeenCalled();
    clock.mockRestore();
    watcher.userInput(true);
    writeFileSync(path, "not a timestamp");
    await pause(180);
    expect(inject).not.toHaveBeenCalled();
    writeFileSync(path, Date.now() + " " + "a".repeat(64) + "\n");
    await pause(180);
    expect(inject).not.toHaveBeenCalled();
    signal();
    expect(readFileSync(path, "utf8")).toMatch(/^\d{13} [a-f0-9]{64}$/);
    await pause(20);
    watcher.userInput(false);
    await pause(180);
    expect(inject).not.toHaveBeenCalled();
    watcher.userInput(true);
    await pause(2);
    signal();
    await vi.waitFor(() => expect(inject.mock.calls).toEqual([["\x15go"]]), { interval: 5 });
    watcher.userInput(false);
    inject("typed"); // wrapper forwards the user bytes only after userInput
    await pause(180);
    expect(inject.mock.calls.flat().join("")).toBe("\x15go\x7f\x7ftyped");
    signal();
    await pause(180);
    expect(inject).toHaveBeenCalledTimes(3);
    watcher.userInput(true);
    await pause(2);
    // A nested agent blocked within the submission window can send a harmless
    // go to the foreground conversation. Pending copies remain session-scoped.
    signal("other");
    await vi.waitFor(() => expect(inject.mock.calls).toEqual([["\x15go"], ["\x7f\x7f"], ["typed"], ["\x15go"], ["\r"]]));
    signal();
    await pause(180);
    expect(inject).toHaveBeenCalledTimes(5);
  } finally {
    watcher.stop();
    expect(existsSync(path)).toBe(false);
    vi.unstubAllEnvs();
    rmSync(home, { recursive: true, force: true });
  }
});
