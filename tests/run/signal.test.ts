import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import { homeFallbackDir } from "../../src/fallback-dir.js";
import { createPasteFilter } from "../../src/run/paste-filter.js";
import { nestedHook, type ProcessEntry, processTable, resendKeys, setNestedCheck, signalPendingPrompt, watchPendingPrompt } from "../../src/run/signal.js";

// The runner's own process tree is no agent's: under a launcher that starts a
// new process group (`timeout`), the hook would look like a nested headless
// agent's and never signal the resend.
setNestedCheck(() => false);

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

it("still resends after focus, wheel and reply bytes the terminal sends between Enter and the signal", async () => {
  const home = mkdtempSync(join(tmpdir(), "secretgate-signal-"));
  vi.stubEnv("SECRETGATE_HOME", home);
  const id = "c".repeat(32);
  const inject = vi.fn();
  const watcher = watchPendingPrompt(id, inject, 30, 10, 30);
  const filter = createPasteFilter({ redact: (text) => text });
  // What runPty does with each stdin chunk.
  const input = (chunk: string) => {
    filter.push(chunk);
    if (filter.userInput) watcher.userInput(filter.userEnter);
  };
  try {
    input("deploy\r");
    await pause(2);
    for (const report of ["\x1b[O", "\x1b[<65;10;5M", "\x1b[I", "\x1b[12;40R"]) input(report);
    expect(signalPendingPrompt("s1", id, undefined, () => false)).toBe(true);
    // A report while the resend is on its way does not take it back either.
    await vi.waitFor(() => expect(inject.mock.calls[0]).toEqual(["\x15go"]), { interval: 2 });
    input("\x1b[O");
    await vi.waitFor(() => expect(inject.mock.calls).toEqual([["\x15go"], ["\r"]]), { interval: 2 });
    inject.mockClear();
    // A real keystroke still cancels.
    input("again\r");
    await pause(2);
    input("x");
    expect(signalPendingPrompt("s1", id, undefined, () => false)).toBe(true);
    await pause(120);
    expect(inject).not.toHaveBeenCalled();
  } finally {
    watcher.stop();
    vi.unstubAllEnvs();
    rmSync(home, { recursive: true, force: true });
  }
});

it.skipIf(process.getuid?.() === 0)("resends through the fallback directory when the home cannot be written", async () => {
  const home = mkdtempSync(join(tmpdir(), "secretgate-signal-"));
  chmodSync(home, 0o500);
  vi.stubEnv("SECRETGATE_HOME", home);
  const id = "e".repeat(32);
  const inject = vi.fn();
  const watcher = watchPendingPrompt(id, inject, 20, 10, 20);
  try {
    expect(signalPendingPrompt("s1", id, undefined, () => false)).toBe(true);
    expect(existsSync(join(homeFallbackDir(home), "run", id))).toBe(true);
    await vi.waitFor(() => expect(inject.mock.calls).toEqual([["\x15go"], ["\r"]]), { interval: 5 });
  } finally {
    watcher.stop();
    vi.unstubAllEnvs();
    chmodSync(home, 0o700);
    rmSync(homeFallbackDir(home), { recursive: true, force: true });
    rmSync(home, { recursive: true, force: true });
  }
});

it("does not signal from a headless agent run inside the wrapped session", () => {
  const home = mkdtempSync(join(tmpdir(), "secretgate-signal-"));
  vi.stubEnv("SECRETGATE_HOME", home);
  const id = "d".repeat(32);
  try {
    expect(signalPendingPrompt("nested", id, 10, () => true)).toBe(false);
    expect(existsSync(join(home, "run", id))).toBe(false);
    expect(signalPendingPrompt("s1", id, 10, () => false)).toBe(true);
  } finally {
    vi.unstubAllEnvs();
    rmSync(home, { recursive: true, force: true });
  }
});

it("tells the wrapped agent's hook from a nested headless agent's, by the process tree", () => {
  const table = (rows: [number, number, number, boolean][]) => new Map<number, ProcessEntry>(rows.map(([pid, ppid, pgid, tty]) => [pid, { ppid, pgid, tty }]));
  // As measured on Claude Code 2.1.345: the interactive agent on the wrapper's
  // terminal runs its hook through `sh -c`, in a new session with no terminal.
  const direct = table([
    [300, 200, 300, false], // the hook (`sh -c` exec'd it)
    [200, 100, 200, true], // claude, on the wrapper's terminal
    [100, 50, 100, true], // the wrapper
  ]);
  expect(nestedHook(direct, 300)).toBe(false);
  // The same, `sh -c` not exec'ing: the launcher is in the hook's group.
  expect(
    nestedHook(
      table([
        [301, 300, 300, false],
        [300, 200, 300, false],
        [200, 100, 200, true],
        [100, 50, 100, true],
      ]),
      301,
    ),
  ).toBe(false);
  // `claude -p` run from the agent's shell tool: the headless agent, with no
  // terminal and in the shell tool's group, sits between its hook and claude.
  const nested = table([
    [500, 450, 500, false], // the nested hook
    [450, 420, 420, false], // claude -p
    [420, 200, 420, false], // the shell tool's zsh
    [200, 100, 200, true],
    [100, 50, 100, true],
  ]);
  expect(nestedHook(nested, 500)).toBe(true);
  // A hook on a terminal (an agent that does not detach its hooks), no ancestor
  // with a terminal, an unknown process, no process list: never held back.
  expect(
    nestedHook(
      table([
        [300, 200, 200, true],
        [200, 100, 200, true],
      ]),
      300,
    ),
  ).toBe(false);
  expect(
    nestedHook(
      table([
        [300, 200, 300, false],
        [200, 1, 200, false],
        [1, 0, 1, false],
      ]),
      300,
    ),
  ).toBe(false);
  expect(nestedHook(table([[300, 200, 300, false]]), 300)).toBe(false);
  expect(nestedHook(undefined, 300)).toBe(false);
  // A loop in a bad listing ends.
  expect(
    nestedHook(
      table([
        [300, 200, 300, false],
        [200, 300, 200, false],
      ]),
      300,
    ),
  ).toBe(false);
});

it.skipIf(process.platform === "win32")("lists this process with its parent", () => {
  const entry = processTable()?.get(process.pid);
  expect(entry?.ppid).toBe(process.ppid);
});
