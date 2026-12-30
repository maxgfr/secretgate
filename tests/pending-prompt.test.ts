import { createHash } from "node:crypto";
import * as fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import { pendingFallbackDir, savePendingPrompt, takePendingPrompt } from "../src/pending-prompt.js";
import { setNestedCheck } from "../src/run/signal.js";

// The runner's own process tree is no agent's: under a launcher that starts a
// new process group (`timeout`), the hook would look like a nested headless
// agent's and never signal the resend.
setNestedCheck(() => false);

vi.mock("node:fs", { spy: true });

it("claims the pending file before reading so a concurrent save survives", async () => {
  const home = fs.mkdtempSync(join(tmpdir(), "secretgate-pending-"));
  vi.stubEnv("SECRETGATE_HOME", home);
  vi.stubEnv("SECRETGATE_RUN_ID", "");
  const path = join(home, "pending", createHash("sha256").update("s1").digest("hex") + ".json");
  const { readFileSync: read } = await vi.importActual<typeof fs>("node:fs");
  try {
    savePendingPrompt("s1", "first");
    const spy = vi.spyOn(fs, "readFileSync").mockImplementation(((file: Parameters<typeof read>[0], ...args: unknown[]) => {
      const raw = Reflect.apply(read, fs, [file, ...args]);
      if (typeof file === "string" && file.startsWith(path)) {
        savePendingPrompt("s1", "second");
        spy.mockRestore();
      }
      return raw;
    }) as typeof read);
    expect(takePendingPrompt("s1")).toBe("first");
    expect(takePendingPrompt("s1")).toBe("second");
    expect(takePendingPrompt("s1")).toBeUndefined();
    expect(fs.readdirSync(join(home, "pending"))).toEqual([]);
  } finally {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

it("isolates two wrapper runs using the same session", () => {
  const home = fs.mkdtempSync(join(tmpdir(), "secretgate-pending-"));
  vi.stubEnv("SECRETGATE_HOME", home);
  try {
    vi.stubEnv("SECRETGATE_RUN_ID", "a".repeat(32));
    savePendingPrompt("same", "first", false);
    vi.stubEnv("SECRETGATE_RUN_ID", "b".repeat(32));
    expect(takePendingPrompt("same")).toBeUndefined();
    savePendingPrompt("same", "second", false);
    vi.stubEnv("SECRETGATE_RUN_ID", "a".repeat(32));
    expect(takePendingPrompt("same")).toBe("first");
    vi.stubEnv("SECRETGATE_RUN_ID", "b".repeat(32));
    expect(takePendingPrompt("same")).toBe("second");
  } finally {
    vi.unstubAllEnvs();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

it("tells the wrapper how long the held-back prompt is, so it can clear what the host put back", () => {
  const home = fs.mkdtempSync(join(tmpdir(), "secretgate-pending-"));
  vi.stubEnv("SECRETGATE_HOME", home);
  const id = "c".repeat(32);
  try {
    vi.stubEnv("SECRETGATE_RUN_ID", id);
    expect(savePendingPrompt("s1", "deploy\nsecond line", true, "deploy\nsecond line")).toBe(true);
    expect(fs.readFileSync(join(home, "run", id), "utf8")).toMatch(/^\d{13} [a-f0-9]{64} 18$/);
  } finally {
    vi.unstubAllEnvs();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

it("resends the last prompt held back, whether the home or the fallback directory has it", () => {
  const home = fs.mkdtempSync(join(tmpdir(), "secretgate-pending-"));
  vi.stubEnv("SECRETGATE_HOME", home);
  vi.stubEnv("SECRETGATE_RUN_ID", "");
  let now = Date.now();
  vi.spyOn(Date, "now").mockImplementation(() => now++);
  const readOnly = (prompt: string): void => {
    fs.chmodSync(join(home, "pending"), 0o500);
    savePendingPrompt("s1", prompt, false);
    fs.chmodSync(join(home, "pending"), 0o700);
  };
  try {
    savePendingPrompt("s1", "first", false);
    readOnly("second");
    expect(takePendingPrompt("s1")).toBe("second");
    expect(takePendingPrompt("s1")).toBeUndefined();
    readOnly("third");
    savePendingPrompt("s1", "fourth", false);
    expect(takePendingPrompt("s1")).toBe("fourth");
    expect(takePendingPrompt("s1")).toBeUndefined();
  } finally {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(pendingFallbackDir(home), { recursive: true, force: true });
  }
});
