import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import { resendKeys, signalPendingPrompt, watchPendingPrompt } from "../../src/run/signal.js";

const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));
it("resends when the composer holds no draft, however long the hook took, and cancels on intervening input", async () => {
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
    // No Enter here at all (a prompt sent through Remote Control): resent.
    signal();
    await vi.waitFor(() => expect(inject.mock.calls).toEqual([["\x15go"], ["\r"]]), { interval: 5 });
    inject.mockClear();
    // A draft typed since the last Enter: Ctrl-U would erase it, so nothing is sent.
    watcher.userInput(true);
    watcher.userInput(false);
    await pause(2);
    signal();
    await pause(180);
    expect(inject).not.toHaveBeenCalled();
    // A signal from before the last Enter belongs to a prompt that was superseded.
    const sameTick = vi.spyOn(Date, "now").mockReturnValue(Date.now());
    watcher.userInput(true);
    signal();
    await pause(180);
    expect(inject).not.toHaveBeenCalled();
    sameTick.mockRestore();
    // Malformed signals are ignored.
    writeFileSync(path, "not a timestamp");
    await pause(60);
    writeFileSync(path, Date.now() + " " + "a".repeat(64) + "\n");
    await pause(60);
    expect(inject).not.toHaveBeenCalled();
    // A hook that took 6 s after the Enter (a large mentioned file): still resent.
    watcher.userInput(true);
    const now = Date.now();
    const clock = vi.spyOn(Date, "now").mockReturnValue(now + 6000);
    signal();
    await vi.waitFor(() => expect(inject.mock.calls).toEqual([["\x15go"], ["\r"]]), { interval: 5 });
    clock.mockRestore();
    inject.mockClear();
    // Typing while the resend is on its way takes back what was injected.
    watcher.userInput(true);
    await pause(2);
    signal();
    await vi.waitFor(() => expect(inject.mock.calls).toEqual([["\x15go"]]), { interval: 5 });
    watcher.userInput(false);
    inject("typed"); // wrapper forwards the user bytes only after userInput
    await pause(180);
    expect(inject.mock.calls.flat().join("")).toBe("\x15go\x7f\x7ftyped");
    inject.mockClear();
    // A queued message, sent when the agent's turn ends: no new Enter, resent once.
    watcher.userInput(true);
    await pause(2);
    signal("other");
    await vi.waitFor(() => expect(inject.mock.calls).toEqual([["\x15go"], ["\r"]]), { interval: 5 });
    // Held back again at once, with no Enter in between: not resent in a loop.
    signal();
    await pause(180);
    expect(inject).toHaveBeenCalledTimes(2);
  } finally {
    watcher.stop();
    expect(existsSync(path)).toBe(false);
    vi.unstubAllEnvs();
    rmSync(home, { recursive: true, force: true });
  }
});

it("erases what Claude Code put back in its input box, every line of it, before go", () => {
  // Ctrl-U clears the cursor's row; the backspaces cover the prompt's length
  // (a multiline or wrapped prompt included) and a margin.
  expect(resendKeys(120, true)).toBe("\x15" + "\x7f".repeat(184) + "go");
  expect(resendKeys(10_000_000, true)).toBe("\x15" + "\x7f".repeat(64 * 1024) + "go");
  // Codex clears its own input box; an old signal says no length.
  expect(resendKeys(120, false)).toBe("\x15go");
  expect(resendKeys(undefined, true)).toBe("\x15go");
});

it("passes the held-back prompt's length from the hook to the wrapper", async () => {
  const home = mkdtempSync(join(tmpdir(), "secretgate-signal-"));
  vi.stubEnv("SECRETGATE_HOME", home);
  const id = "b".repeat(32);
  const inject = vi.fn();
  const watcher = watchPendingPrompt(id, inject, 20, 10, 20, { erase: true });
  try {
    watcher.userInput(true);
    await pause(2);
    expect(signalPendingPrompt("s1", id, "line one\nline two".length)).toBe(true);
    expect(readFileSync(join(home, "run", id), "utf8")).toMatch(/^\d{13} [a-f0-9]{64} 17$/);
    await vi.waitFor(() => expect(inject.mock.calls).toEqual([["\x15" + "\x7f".repeat(17 + 64) + "go"], ["\r"]]), { interval: 5 });
  } finally {
    watcher.stop();
    vi.unstubAllEnvs();
    rmSync(home, { recursive: true, force: true });
  }
});
