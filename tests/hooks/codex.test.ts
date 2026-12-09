import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { handleCodex } from "../../src/hooks/codex.js";
import { Vault } from "../../src/vault/vault.js";
import { FAKE } from "../fixtures/fake-tokens.js";

// The Codex adapter: same scanner as Claude Code, Codex-shaped answers.

let home: string;

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "secretgate-codex-"));
  process.env.SECRETGATE_HOME = home;
});

afterEach(() => {
  delete process.env.SECRETGATE_HOME;
  delete process.env.SECRETGATE_DISABLE;
  rmSync(home, { recursive: true, force: true });
});

const ev = (hook_event_name: string, extra: Record<string, unknown>) => JSON.stringify({ session_id: "c1", cwd: home, hook_event_name, ...extra });
const pre = (tool_name: string, tool_input: unknown) => ev("PreToolUse", { tool_name, tool_input });

describe("Codex PreToolUse", () => {
  it("abstains with EMPTY stdout (the {} workaround is Claude-only)", async () => {
    expect(await handleCodex("pre-tool-use", pre("Bash", { command: "ls" }))).toEqual({ stdout: "", exit: 0 });
  });

  it.each([
    ["Bash", { command: "cat ~/.ssh/id_rsa" }],
    ["exec_command", { cmd: "cat ~/.ssh/id_rsa" }],
    ["shell", { command: ["cat", "/home/u/.ssh/id_rsa"] }],
    ["shell", { command: ["bash", "-lc", "head -1 ~/.aws/credentials"] }],
  ])("denies a sensitive read through %s", async (tool, input) => {
    const out = JSON.parse((await handleCodex("pre-tool-use", pre(tool, input))).stdout);
    expect(out.hookSpecificOutput.permissionDecision).toBe("deny");
  });

  it("restores placeholders in apply_patch with the allow Codex requires", async () => {
    const placeholder = new Vault().recordSecret(FAKE.githubPat, "github-pat", "test");
    const patch = `*** Begin Patch\n*** Add File: copy.txt\n+${placeholder}\n*** End Patch`;
    const out = JSON.parse((await handleCodex("pre-tool-use", pre("apply_patch", { command: patch }))).stdout);
    expect(out.hookSpecificOutput.permissionDecision).toBe("allow");
    expect(out.hookSpecificOutput.updatedInput.command).toContain(FAKE.githubPat);
  });

  it("turns an `ask` into a deny that hands the decision back to the user", async () => {
    const out = JSON.parse((await handleCodex("pre-tool-use", pre("exec_command", { cmd: "secretgate disable --forever" }))).stdout);
    expect(out.hookSpecificOutput.permissionDecision).toBe("deny");
    expect(out.hookSpecificOutput.permissionDecisionReason).toMatch(/Codex cannot ask/);
  });
});

describe("Codex PostToolUse", () => {
  it("blocks the raw result and returns only a redacted replacement", async () => {
    const r = await handleCodex(
      "post-tool-use",
      ev("PostToolUse", { tool_name: "Bash", tool_input: { command: "env" }, tool_response: `T=${FAKE.githubPat}` }),
    );
    const out = JSON.parse(r.stdout);
    expect(out.decision).toBe("block");
    expect(out.reason).toMatch(/SECRETGATE_/);
    expect(r.stdout).not.toContain(FAKE.githubPat);
  });

  it("says nothing on clean output", async () => {
    expect((await handleCodex("post-tool-use", ev("PostToolUse", { tool_name: "Bash", tool_input: {}, tool_response: "ok" }))).stdout).toBe("");
  });

  it("withholds (never passes) output it cannot scan", async () => {
    const out = JSON.parse((await handleCodex("post-tool-use", "{broken")).stdout);
    expect(out.decision).toBe("block");
  });
});

// Codex rejects unknown JSON fields, even nested ones.
async function submit(raw: string) {
  const result = await handleCodex("user-prompt-submit", raw);
  expect(result.exit).toBe(0);
  if (result.stdout) {
    const out = JSON.parse(result.stdout);
    expect(["continue", "stopReason", "suppressOutput", "systemMessage", "decision", "reason", "hookSpecificOutput"]).toEqual(
      expect.arrayContaining(Object.keys(out)),
    );
    if (out.hookSpecificOutput) {
      expect(["hookEventName", "additionalContext"]).toEqual(expect.arrayContaining(Object.keys(out.hookSpecificOutput)));
    }
  }
  return result;
}

const send = (prompt: string, session: string | null = "c1") => submit(ev("UserPromptSubmit", { prompt, session_id: session ?? undefined }));
const pendingPath = () => join(home, "pending", createHash("sha256").update("c1").digest("hex") + ".json");

describe("Codex UserPromptSubmit", () => {
  it("blocks a secret-bearing prompt without returning it", async () => {
    const r = await send(`key ${FAKE.githubPat}`);
    expect(JSON.parse(r.stdout).decision).toBe("block");
    expect(r.stdout).not.toContain(FAKE.githubPat);
    expect(r.stdout).not.toContain("suppressOriginalPrompt");
  });

  it.each(["go", "."])("passes the saved masked copy once on %j", async (resend) => {
    const blocked = await send(`key ${FAKE.githubPat}`);
    expect(JSON.parse(blocked.stdout).reason).toContain("Type `go`");
    expect(statSync(pendingPath()).mode & 0o777).toBe(0o600);
    const raw = readFileSync(pendingPath(), "utf8");
    expect(raw).not.toContain(FAKE.githubPat);
    const { masked } = JSON.parse(raw);
    expect(masked).toMatch(/^key SECRETGATE_[0-9a-f]{12,16}$/);
    const replay = await send(resend);
    expect(JSON.parse(replay.stdout)).toEqual({
      hookSpecificOutput: { hookEventName: "UserPromptSubmit", additionalContext: expect.stringContaining(`<<<\n${masked}\n>>>`) },
    });
    expect(replay.stdout).not.toContain(FAKE.githubPat);
    expect(existsSync(pendingPath())).toBe(false);
    expect((await send("go")).stdout).toBe("");
  });

  it("clears a pending copy on a different prompt", async () => {
    await send(FAKE.githubPat);
    expect((await send("go ahead")).stdout).toBe("");
    expect(existsSync(pendingPath())).toBe(false);
    expect((await send("go")).stdout).toBe("");
  });

  it("expires old pending copies", async () => {
    await send(FAKE.githubPat);
    const entry = JSON.parse(readFileSync(pendingPath(), "utf8"));
    writeFileSync(pendingPath(), JSON.stringify({ ...entry, createdAt: Date.now() - 30 * 60_000 }));
    expect((await send("go")).stdout).toBe("");
    expect(existsSync(pendingPath())).toBe(false);
  });

  it("offers a manual copy without a session id", async () => {
    const blocked = await send(FAKE.githubPat, null);
    expect(JSON.parse(blocked.stdout).reason).toContain("A redacted copy you can resend");
    expect(blocked.stdout).not.toContain(FAKE.githubPat);
    expect(existsSync(join(home, "pending"))).toBe(false);
    expect((await send("go", null)).stdout).toBe("");
  });

  it("honors [allow-secret]", async () => {
    expect((await send(`[allow-secret] key ${FAKE.githubPat}`)).stdout).toBe("");
  });

  it("fails closed with Codex-compatible output", async () => {
    expect(JSON.parse((await submit("{broken")).stdout).decision).toBe("block");
  });

  it("does not replay while disabled", async () => {
    await send(FAKE.githubPat);
    process.env.SECRETGATE_DISABLE = "1";
    expect((await send("go")).stdout).toBe("");
    expect(existsSync(pendingPath())).toBe(false);
  });
});
