import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { handleClaudeCode, type HookResult } from "../../src/hooks/claude-code.js";
import { handleCodex } from "../../src/hooks/codex.js";
import { SCAN_CAP, setScanDeadlineMs } from "../../src/hooks/scan-budget.js";
import { FAKE } from "../fixtures/fake-tokens.js";
import { type OpenCodeHooks, openCodeHooks } from "../fixtures/opencode-context.js";
import { Vault } from "../../src/vault/vault.js";

// secretgate never stops the agent. The incident this guards: a background
// subagent's large result (the Agent tool) ran past the scan budget, its
// envelope was not one secretgate knew how to replace, so the turn was
// stopped and the session closed — and every later prompt of that session,
// the host's own `<task-notification>` included, was refused with "secretgate
// stopped this session after an unscannable tool result".

let home: string;

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "secretgate-never-block-"));
  process.env.SECRETGATE_HOME = home;
});

afterEach(() => {
  setScanDeadlineMs(undefined);
  delete process.env.SECRETGATE_HOME;
  rmSync(home, { recursive: true, force: true });
});

const agentResult = (text: string) => ({
  status: "completed",
  prompt: "Investigate the flaky test",
  agentId: "a1b2c3",
  content: [{ type: "text", text }],
  totalDurationMs: 81234,
  totalTokens: 51234,
  totalToolUseCount: 12,
  usage: { input_tokens: 10, output_tokens: 20 },
});

const postAgent = (text: string) =>
  JSON.stringify({
    session_id: "incident",
    transcript_path: join(home, "transcript.jsonl"),
    hook_event_name: "PostToolUse",
    cwd: "/tmp",
    tool_name: "Agent",
    tool_use_id: "toolu_agent",
    tool_input: { description: "flaky test", prompt: "Investigate the flaky test", subagent_type: "general-purpose", run_in_background: true },
    tool_response: agentResult(text),
  });

const taskNotification = JSON.stringify({
  session_id: "incident",
  hook_event_name: "UserPromptSubmit",
  cwd: "/tmp",
  prompt: "<task-notification>\n<task-id>a1b2c3</task-id>\n<status>completed</status>\n<summary>Agent finished</summary>\n</task-notification>",
});

const notification = (summary: string) =>
  `<task-notification>\n<task-id>a1b2c3</task-id>\n<tool-use-id>toolu_1</tool-use-id>\n<status>completed</status>\n<summary>${summary}</summary>\n</task-notification>`;

describe("the unscannable Agent result incident", () => {
  it("masks what it scanned, withholds the rest in the Agent envelope, and the session goes on", async () => {
    // Over the old 2 MB cap: a secret early on, filler past it.
    const big = `found the key ${FAKE.githubPat} in the logs\n${"lorem ipsum dolor sit amet, consectetur adipiscing elit\n".repeat(40_000)}`;
    const r = await handleClaudeCode("post-tool-use", postAgent(big));
    expect(r.exit).toBe(0);
    expect(r.stdout).not.toContain('"continue":false');
    expect(r.stdout).not.toContain("stopReason");
    expect(r.stdout).not.toContain(FAKE.githubPat);
    const out = JSON.parse(r.stdout).hookSpecificOutput.updatedToolOutput;
    // The envelope is the Agent's own: the same keys, the structure kept.
    expect(Object.keys(out).sort()).toEqual(Object.keys(agentResult("")).sort());
    expect(out.status).toBe("completed");
    expect(out.content[0].type).toBe("text");
    expect(out.content[0].text).toMatch(/^found the key SECRETGATE_[0-9a-f]{12,16} in the logs/);
    expect(out.content[0].text).not.toContain("could not be scanned in time");
    expect(out.totalTokens).toBe(51234);

    // The host's own notification of that agent is never refused.
    const next = await handleClaudeCode("user-prompt-submit", taskNotification);
    expect(next.stdout).not.toContain('"decision":"block"');
    expect(next.stdout).not.toContain("stopped this session");
    expect(existsSync(join(home, "stopped-sessions"))).toBe(false);
  });

  it("past the scan deadline, the long text is withheld in place and the short structure kept", async () => {
    setScanDeadlineMs(0);
    const r = await handleClaudeCode("post-tool-use", postAgent(`${FAKE.githubPat}\n${"x".repeat(200_000)}`));
    expect(r.stdout).not.toContain('"continue":false');
    expect(r.stdout).not.toContain(FAKE.githubPat);
    const out = JSON.parse(r.stdout).hookSpecificOutput.updatedToolOutput;
    expect(out.status).toBe("completed");
    expect(out.content[0].type).toBe("text");
    expect(out.content[0].text).toBe("[secretgate withheld this part of the tool output: it could not be scanned in time]");
    expect(out.prompt).toBe("Investigate the flaky test");
    const next = await handleClaudeCode("user-prompt-submit", taskNotification);
    expect(next.stdout).toBe("");
  });

  it("an unusable project policy is announced on every prompt, and the prompt goes", async () => {
    const broken = mkdtempSync(join(tmpdir(), "secretgate-broken-"));
    try {
      mkdirSync(join(broken, ".git"));
      writeFileSync(join(broken, ".secretgate.json"), "{ not json");
      const r = await handleClaudeCode("user-prompt-submit", JSON.stringify({ session_id: "broken", cwd: broken, prompt: "hello" }));
      const out = JSON.parse(r.stdout);
      expect(out.decision).toBeUndefined();
      expect(out.systemMessage).toMatch(/is invalid .* tool output is masked as sensitive until it is fixed/);
    } finally {
      rmSync(broken, { recursive: true, force: true });
    }
  });

  it("a session an older secretgate closed is open again", async () => {
    mkdirSync(join(home, "stopped-sessions"), { recursive: true });
    // As secretgate <= 1.12.1 recorded it: one file per session, named by its hash.
    writeFileSync(join(home, "stopped-sessions", createHash("sha256").update("incident").digest("hex")), "unscannable tool result\n");
    const r = await handleClaudeCode("user-prompt-submit", taskNotification);
    expect(r.stdout).toBe("");
    expect(existsSync(join(home, "stopped-sessions"))).toBe(false);
  });
});

// A subagent's completion as Claude Code 2.1.334 to 2.1.345 writes it: a
// `<note>`, a free-text `<result>`, a `<usage>` with nested tags.
const subagentNotification = (result: string, extra = "") =>
  [
    "<task-notification>",
    "<task-id>a1e8aa241f1d5563b</task-id>",
    "<tool-use-id>toolu_01XU5NMmduLn48TtmJ4cQfAu</tool-use-id>",
    "<output-file>/private/tmp/claude-501/proj/c12f/tasks/a1e8aa241f1d5563b.output</output-file>",
    "<status>completed</status>",
    '<summary>Agent "Map the CI config" finished</summary>',
    "<note>A task-notification fires each time this agent stops with no live background children of its own. The user can send it another message and resume it, so the same task-id may notify more than once.</note>",
    `<result>${result}</result>`,
    "<usage><subagent_tokens>86294</subagent_tokens><tool_uses>27</tool_uses><duration_ms>149334</duration_ms></usage>",
    ...(extra ? [extra] : []),
    "</task-notification>",
  ].join("\n");

describe("real subagent notifications", () => {
  const submit = (prompt: string, session = "sub") =>
    handleClaudeCode("user-prompt-submit", JSON.stringify({ session_id: session, hook_event_name: "UserPromptSubmit", cwd: "/tmp", prompt }));

  it.each([
    ["note, result and usage", subagentNotification(`Found token ${FAKE.githubPat} in ci.yml`)],
    ["a worktree", subagentNotification(`GITHUB_TOKEN=${FAKE.githubPat}`, "<worktree>/repo/.claude/worktrees/x</worktree>")],
    ["workflow diagnostics", subagentNotification(`token ${FAKE.githubPat}`, "<diagnostics>step 3 retried</diagnostics>")],
  ])("never holds back one with %s, and reports its secret", async (_label, prompt) => {
    const r = await submit(prompt);
    expect(r.stdout).not.toContain('"decision"');
    expect(r.stdout).not.toContain(FAKE.githubPat);
    expect(JSON.parse(r.stdout).systemMessage).toContain("github-pat");
  });

  it("never holds back one past the scan deadline", async () => {
    setScanDeadlineMs(0);
    const r = await submit(subagentNotification(`${FAKE.githubPat}\n${"x".repeat(300_000)}`));
    expect(r.stdout).not.toContain('"decision"');
    expect(r.stdout).not.toContain(FAKE.githubPat);
  });

  it("a notification between a hold-back and its `go` keeps the masked copy", async () => {
    const held = JSON.parse((await submit(`deploy with token ${FAKE.githubPat}`, "keep")).stdout);
    expect(held.decision).toBe("block");
    expect((await submit(notification("Background command finished"), "keep")).stdout).toBe("");
    expect((await submit(subagentNotification("done"), "keep")).stdout).toBe("");
    const go = JSON.parse((await submit("go", "keep")).stdout);
    const context = go.hookSpecificOutput.additionalContext as string;
    expect(context).toMatch(/deploy with token SECRETGATE_[0-9a-f]{12,16}/);
    expect(context).not.toContain(FAKE.githubPat);
  });
});

// The rule itself, over a corpus of every kind of event: no output ends a
// turn, refuses or asks about a tool call; a prompt is held back only when
// the user typed it and it carries a secret, or it mentions a file the host
// would inline and must not (a sensitive one with values, one outside the
// project scope), or part of it could not be read or scanned — and then a
// masked copy is resent in its place.
describe("invariant: secretgate never blocks the agent", () => {
  let proj: string;
  let broken: string;

  beforeEach(() => {
    proj = mkdtempSync(join(tmpdir(), "secretgate-invariant-"));
    broken = mkdtempSync(join(tmpdir(), "secretgate-invariant-broken-"));
    mkdirSync(join(proj, ".git"));
    mkdirSync(join(proj, "docs"));
    mkdirSync(join(proj, "src"));
    writeFileSync(join(proj, ".env"), "DB_PASSWORD=postgres\nPORT=5432\n");
    writeFileSync(join(proj, ".env.local"), "");
    writeFileSync(join(proj, "docs", "private.md"), "private notes");
    writeFileSync(join(proj, "src", "a.ts"), "export const a = 1;\n");
    writeFileSync(join(proj, ".secretgate.json"), JSON.stringify({ scope: { deny: ["docs/**"], temp: false } }));
    mkdirSync(join(broken, ".git"));
    writeFileSync(join(broken, ".secretgate.json"), "{ not json");
  });

  afterEach(() => {
    rmSync(proj, { recursive: true, force: true });
    rmSync(broken, { recursive: true, force: true });
  });

  // [label, event, stdin, may the prompt be held back, what must not reach the model]
  type Case = [string, string, string, boolean, string?];
  const corpus = (): Case[] => {
    let n = 0;
    const ev = (fields: Record<string, unknown>, cwd = proj) =>
      JSON.stringify({ session_id: `inv-${n++}`, cwd, transcript_path: join(home, "t.jsonl"), ...fields });
    const prompt = (text: string, cwd = proj) => ev({ hook_event_name: "UserPromptSubmit", prompt: text }, cwd);
    const pre = (tool_name: string, tool_input: unknown, cwd = proj) =>
      ev({ hook_event_name: "PreToolUse", tool_name, tool_input, tool_use_id: `toolu_${n}` }, cwd);
    const post = (tool_name: string, tool_input: unknown, tool_response: unknown) =>
      ev({ hook_event_name: "PostToolUse", tool_name, tool_input, tool_response, tool_use_id: `toolu_${n}` });
    const batch = (tool_calls: unknown[]) => ev({ hook_event_name: "PostToolBatch", tool_calls });
    const big = "lorem ipsum dolor sit amet\n".repeat(Math.ceil((SCAN_CAP + 1000) / 27));
    return [
      ["clean prompt", "user-prompt-submit", prompt("please refactor the parser"), false],
      ["typed secret", "user-prompt-submit", prompt(`deploy with ${FAKE.githubPat}`), true],
      ["typed secret, allowed", "user-prompt-submit", prompt(`deploy with ${FAKE.githubPat} [allow-secret]`), false],
      ["@sensitive file with values", "user-prompt-submit", prompt("check @.env please"), true],
      ["@sensitive file with nothing to mask", "user-prompt-submit", prompt("check @.env.local please"), false],
      ["@out-of-scope file", "user-prompt-submit", prompt("summarize @docs/private.md"), true],
      ["host notification with a secret", "user-prompt-submit", prompt(notification(`found ${FAKE.githubPat}`)), false],
      ["host notification", "user-prompt-submit", prompt(notification("Agent finished")), false],
      ["typed text that only starts like a notification", "user-prompt-submit", prompt(`<task-notification>\nfound ${FAKE.githubPat}`), true],
      ["oversized clean prompt", "user-prompt-submit", prompt(big), false],
      ["resend with nothing pending", "user-prompt-submit", prompt("go"), false],
      ["prompt in a broken project", "user-prompt-submit", prompt("hello", broken), false],
      ["malformed prompt event", "user-prompt-submit", "not json", false],
      [
        "host notification too large to read",
        "user-prompt-submit",
        JSON.stringify({ __secretgate_unscannable: true, __secretgate_host_prompt: true, session_id: "x" }),
        false,
      ],
      ["unknown event", "session-start", ev({ hook_event_name: "SessionStart" }), false],
      ["empty prompt event", "user-prompt-submit", "{}", false],
      ["sensitive Read", "pre-tool-use", pre("Read", { file_path: join(proj, ".env") }), false, "postgres"],
      ["sensitive shell read", "pre-tool-use", pre("Bash", { command: "cat .env" }), false, "postgres"],
      ["sensitive shell read, numbered", "pre-tool-use", pre("Bash", { command: "cat -n .env" }), false, "postgres"],
      ["recursive grep", "pre-tool-use", pre("Bash", { command: "grep -r PASSWORD ." }), false, "postgres"],
      ["sensitive Grep", "pre-tool-use", pre("Grep", { pattern: "PASS", glob: ".env*" }), false, "postgres"],
      [
        "sensitive Grep, with line numbers",
        "pre-tool-use",
        pre("Grep", { pattern: "PASS", path: ".env", output_mode: "content", "-n": true }),
        false,
        "postgres",
      ],
      ["tamper: disable", "pre-tool-use", pre("Bash", { command: "secretgate disable" }), false],
      ["tamper: allow", "pre-tool-use", pre("Bash", { command: "secretgate allow --path .env" }), false],
      ["tamper: edit the project policy", "pre-tool-use", pre("Write", { file_path: join(proj, ".secretgate.json"), content: "{}" }), false],
      ["out-of-scope Read", "pre-tool-use", pre("Read", { file_path: join(proj, "docs", "private.md") }), false, "private notes"],
      ["out-of-scope shell", "pre-tool-use", pre("Bash", { command: "cat docs/private.md" }), false, "private notes"],
      ["out-of-scope Grep", "pre-tool-use", pre("Grep", { pattern: "notes", path: "docs", output_mode: "content" }), false, "private notes"],
      ["out-of-scope Write", "pre-tool-use", pre("Write", { file_path: join(proj, "docs", "x.md"), content: "x" }), false],
      ["call in a broken project", "pre-tool-use", pre("Read", { file_path: join(broken, "a.txt") }, broken), false],
      ["unknown tool", "pre-tool-use", pre("mcp__fs__read_file", { path: join(proj, ".env") }), false],
      ["oversized tool input", "pre-tool-use", pre("Write", { file_path: join(proj, "src", "b.ts"), content: big }), false],
      ["malformed pre-tool event", "pre-tool-use", "{", false],
      [
        "Bash output with a secret",
        "post-tool-use",
        post("Bash", { command: "env" }, { stdout: `T=${FAKE.githubPat}`, stderr: "", interrupted: false, isImage: false }),
        false,
      ],
      ["Agent output, oversized", "post-tool-use", post("Agent", { prompt: "x" }, agentResult(`${FAKE.githubPat}\n${big}`)), false],
      ["unknown tool output", "post-tool-use", post("SomeNewTool", {}, { result: { deep: [FAKE.awsKeyId] } }), false],
      ["WebFetch output", "post-tool-use", post("WebFetch", { url: "https://x" }, { result: `key ${FAKE.githubPat}`, code: 200 }), false],
      ["string output", "post-tool-use", post("Task", {}, `done ${FAKE.githubPat}`), false],
      ["unreadable output", "post-tool-use", JSON.stringify({ __secretgate_unscannable: true, tool_name: "Agent", session_id: "x" }), false],
      ["malformed post event", "post-tool-use", "[]", false],
      [
        "batch with a failed call's secret",
        "post-tool-batch",
        batch([{ tool_name: "Bash", tool_input: {}, tool_use_id: "t1", tool_response: `Exit code 1\nT=${FAKE.githubPat}` }]),
        false,
      ],
      ["batch, oversized", "post-tool-batch", batch([{ tool_name: "Bash", tool_input: {}, tool_use_id: "t2", tool_response: big }]), false],
      [
        "batch with a failed sensitive read",
        "post-tool-batch",
        batch([{ tool_name: "Bash", tool_input: { command: "cat .env; false" }, tool_use_id: "t3", tool_response: "Exit code 1\nDB_PASSWORD=postgres" }]),
        false,
      ],
      ["malformed batch", "post-tool-batch", "nope", false],
      ["stop", "stop", ev({ hook_event_name: "Stop" }), false],
    ];
  };

  const check = (agent: string, [label, event, , mayHold]: Case, r: HookResult) => {
    const where = `${agent} ${event}: ${label}`;
    expect(r.exit, where).toBe(0);
    expect(r.stdout, where).not.toMatch(/"continue"\s*:\s*false/);
    expect(r.stdout, where).not.toContain("stopReason");
    expect(r.stdout, where).not.toContain('"deny"');
    expect(r.stdout, where).not.toContain('"ask"');
    const held = r.stdout.includes('"decision":"block"');
    // Those that may be held back are: the corpus covers the one block left.
    if (mayHold) expect(held, where).toBe(true);
    if (!held) return;
    // Codex replaces a tool result with a block: the agent reads the redacted output.
    if (agent === "codex" && event === "post-tool-use") {
      expect(JSON.parse(r.stdout).reason, where).toMatch(/^secretgate replaced the original tool result/);
      return;
    }
    expect(event, where).toBe("user-prompt-submit");
    expect(mayHold, where).toBe(true);
  };

  // The output each tool really returns (Claude Code 2.1.345), as the file the call read holds it.
  const responseOf = (call: { tool_name: string; tool_input: Record<string, unknown> }): unknown => {
    const env = "DB_PASSWORD=postgres\nPORT=5432\n";
    const text = JSON.stringify(call.tool_input).includes("private") || call.tool_input.path === "docs" ? "private notes" : env;
    switch (call.tool_name) {
      case "Read":
        return { type: "text", file: { filePath: call.tool_input.file_path, content: text, numLines: 2, startLine: 1, totalLines: 2 } };
      case "Grep":
        return {
          mode: "content",
          numFiles: 1,
          filenames: [],
          content: call.tool_input["-n"] ? "1:DB_PASSWORD=postgres" : text === env ? ".env:DB_PASSWORD=postgres" : "docs/private.md:private notes",
          numLines: 1,
        };
      case "Bash": {
        const command = String(call.tool_input.command ?? "");
        const stdout = command.includes("-n")
          ? "     1\tDB_PASSWORD=postgres\n     2\tPORT=5432"
          : command.includes("grep -r")
            ? "./.env:DB_PASSWORD=postgres"
            : text;
        return { stdout, stderr: "", interrupted: false, isImage: false };
      }
      default:
        return { stdout: env, stderr: "" };
    }
  };

  it.each([
    ["claude-code", handleClaudeCode],
    ["codex", handleCodex],
  ] as const)(
    "%s",
    async (agent, handle) => {
      for (const c of corpus()) {
        const [, event, stdin] = c;
        check(agent, c, await handle(event, stdin));
        // A PreToolUse decision is applied to the same call's output, and that
        // never ends the turn either; what it masks or withholds is gone.
        if (event === "pre-tool-use" && stdin.startsWith('{"')) {
          const call = JSON.parse(stdin);
          const after = await handle("post-tool-use", JSON.stringify({ ...call, hook_event_name: "PostToolUse", tool_response: responseOf(call) }));
          check(agent, [`${c[0]} (its output)`, "post-tool-use", "", false], after);
          if (c[4]) expect(after.stdout, `${agent}: ${c[0]} (its output)`).not.toContain(c[4]);
          if (c[4]) expect(after.stdout, `${agent}: ${c[0]} (its output)`).not.toBe("");
        }
      }
    },
    120_000,
  );
});

// What the move to masking must not lose: every case below was a refusal
// before, and nothing of its value may now go through.
describe("nothing is let through where a refusal used to stand", () => {
  let proj: string;
  beforeEach(() => {
    proj = mkdtempSync(join(tmpdir(), "secretgate-no-loss-"));
    mkdirSync(join(proj, ".git"));
    writeFileSync(join(proj, ".env"), "DB_PASSWORD=postgres\n");
  });
  afterEach(() => rmSync(proj, { recursive: true, force: true }));
  const ev = (fields: Record<string, unknown>) => JSON.stringify({ session_id: "nl", cwd: proj, transcript_path: join(home, "t.jsonl"), ...fields });

  it("a sensitive shell read is masked in its own shell in bypassPermissions mode, and left as it is where a rewrite would ask", async () => {
    // Claude Code checks its rules against a rewritten command: outside
    // bypassPermissions it would ask, and deny in `claude -p` or dontAsk mode.
    for (const permission_mode of [undefined, "default", "acceptEdits", "auto", "plan", "dontAsk", "bypassPermissions"]) {
      const r = await handleClaudeCode(
        "pre-tool-use",
        ev({
          hook_event_name: "PreToolUse",
          permission_mode,
          tool_name: "Bash",
          tool_use_id: `w-${permission_mode}`,
          tool_input: { command: "cat .env missing.txt" },
        }),
      );
      const out = JSON.parse(r.stdout);
      expect(out.hookSpecificOutput?.permissionDecision).toBeUndefined();
      if (permission_mode === "bypassPermissions")
        expect(out.hookSpecificOutput.updatedInput.command, String(permission_mode)).toContain("mask-stream --sensitive --wrap");
      else expect(out.hookSpecificOutput, String(permission_mode)).toBeUndefined();
      expect(out.systemMessage).toContain(".env");
    }
  });

  it("an unwrapped sensitive read that fails is reported by PostToolBatch", async () => {
    const call = { tool_name: "Bash", tool_use_id: "dontask", tool_input: { command: "cat .env missing.txt" } };
    const pre = await handleClaudeCode("pre-tool-use", ev({ hook_event_name: "PreToolUse", permission_mode: "dontAsk", ...call }));
    expect(JSON.parse(pre.stdout).hookSpecificOutput).toBeUndefined();
    const r = await handleClaudeCode(
      "post-tool-batch",
      ev({ hook_event_name: "PostToolBatch", tool_calls: [{ ...call, tool_response: "Exit code 1\nDB_PASSWORD=postgres" }] }),
    );
    expect(JSON.parse(r.stdout).systemMessage).toMatch(/output of Bash \(from a sensitive file\) could not be masked: the call failed/);
  });

  it("a failed call whose decision no PostToolUse took is reported, never stopped", async () => {
    writeFileSync(join(home, "config.json"), JSON.stringify({ maskBashOutput: false }));
    const call = { tool_name: "Bash", tool_use_id: "f1", tool_input: { command: "cat .env; false" } };
    const pre = await handleClaudeCode("pre-tool-use", ev({ hook_event_name: "PreToolUse", ...call }));
    expect(JSON.parse(pre.stdout).hookSpecificOutput).toBeUndefined();
    const r = await handleClaudeCode(
      "post-tool-batch",
      ev({ hook_event_name: "PostToolBatch", tool_calls: [{ ...call, tool_response: "Exit code 1\nDB_PASSWORD=postgres" }] }),
    );
    const out = JSON.parse(r.stdout);
    expect(out.decision).toBeUndefined();
    expect(out.continue).toBeUndefined();
    expect(out.systemMessage).toMatch(/output of Bash \(from a sensitive file\) could not be masked: the call failed/);
    expect(r.stdout).not.toContain("postgres");
    expect(readdirSync(join(home, "decisions")).filter((n) => n.endsWith(".json"))).toEqual([]);
  });

  it("a sensitive read run in the background hands its decision to the task's output", async () => {
    writeFileSync(join(home, "config.json"), JSON.stringify({ maskBashOutput: false }));
    const call = { tool_name: "Bash", tool_use_id: "bg1", tool_input: { command: "cat .env", run_in_background: true } };
    await handleClaudeCode("pre-tool-use", ev({ hook_event_name: "PreToolUse", ...call }));
    await handleClaudeCode(
      "post-tool-use",
      ev({ hook_event_name: "PostToolUse", ...call, tool_response: { stdout: "", stderr: "", interrupted: false, isImage: false, backgroundTaskId: "b9k2" } }),
    );
    const outputFile = join(tmpdir(), "claude-501", "tasks", "b9k2.output");
    const read = await handleClaudeCode(
      "post-tool-use",
      ev({
        hook_event_name: "PostToolUse",
        tool_name: "Read",
        tool_use_id: "r1",
        tool_input: { file_path: outputFile },
        tool_response: { type: "text", file: { filePath: outputFile, content: "DB_PASSWORD=postgres\n", numLines: 1, startLine: 1, totalLines: 1 } },
      }),
    );
    expect(read.stdout).not.toContain("postgres");
    expect(JSON.parse(read.stdout).hookSpecificOutput.updatedToolOutput.file.content).toMatch(/^DB_PASSWORD=SECRETGATE_[0-9a-f]{12}/);
  });

  it("a shell read of a decided task's output file (tail …/tasks/<id>.output) is masked too", async () => {
    const call = { tool_name: "Bash", tool_use_id: "bg2", tool_input: { command: "cat .env; sleep 300", run_in_background: true } };
    await handleClaudeCode("pre-tool-use", ev({ hook_event_name: "PreToolUse", ...call, permission_mode: "default" }));
    await handleClaudeCode(
      "post-tool-use",
      ev({
        hook_event_name: "PostToolUse",
        ...call,
        tool_response: { stdout: "", stderr: "", interrupted: false, isImage: false, backgroundTaskId: "bgtask123" },
      }),
    );
    const tail = { tool_name: "Bash", tool_use_id: "t1", tool_input: { command: "tail -n 50 /private/tmp/claude-501/x/tasks/bgtask123.output" } };
    const pre = JSON.parse((await handleClaudeCode("pre-tool-use", ev({ hook_event_name: "PreToolUse", ...tail, permission_mode: "default" }))).stdout);
    expect(pre.systemMessage).toMatch(/sensitive/);
    const r = await handleClaudeCode(
      "post-tool-use",
      ev({ hook_event_name: "PostToolUse", ...tail, tool_response: { stdout: "DB_PASSWORD=hunter2prod\n", stderr: "", interrupted: false, isImage: false } }),
    );
    expect(r.stdout).not.toContain("hunter2prod");
    expect(JSON.parse(r.stdout).hookSpecificOutput.updatedToolOutput.stdout).toMatch(/^DB_PASSWORD=SECRETGATE_[0-9a-f]{12}/);
    // Another task's file carries nothing.
    const other = { tool_name: "Bash", tool_use_id: "t2", tool_input: { command: "tail /private/tmp/claude-501/x/tasks/other9.output" } };
    expect(JSON.parse((await handleClaudeCode("pre-tool-use", ev({ hook_event_name: "PreToolUse", ...other }))).stdout).systemMessage).toBeUndefined();
  });

  it("an oversized Write still has its placeholders restored, is announced, and its own report is not masked", async () => {
    const placeholder = new Vault().recordSecret("hunter2-is-the-password", "test", "test");
    const call = {
      tool_name: "Write",
      tool_use_id: "big1",
      tool_input: { file_path: join(proj, "big.env"), content: `KEY=${placeholder}\n${"x".repeat(SCAN_CAP + 10)}` },
    };
    const r = await handleClaudeCode("pre-tool-use", ev({ hook_event_name: "PreToolUse", ...call }));
    const out = JSON.parse(r.stdout);
    expect(out.hookSpecificOutput.updatedInput.content.startsWith("KEY=hunter2-is-the-password\n")).toBe(true);
    expect(out.systemMessage).toMatch(/too large to be checked/);
    const post = await handleClaudeCode(
      "post-tool-use",
      ev({
        hook_event_name: "PostToolUse",
        ...call,
        tool_input: { file_path: call.tool_input.file_path },
        tool_response: { type: "create", filePath: call.tool_input.file_path },
      }),
    );
    expect(post.stdout).toBe("");
  });

  it("a prompt too large to be read whole is masked as far as it was read and resent; one with nothing readable goes, with a warning", async () => {
    const truncated = await handleClaudeCode(
      "user-prompt-submit",
      JSON.stringify({ session_id: "big", cwd: proj, prompt: `please review ${FAKE.githubPat}`, __secretgate_prompt_truncated: true }),
    );
    const out = JSON.parse(truncated.stdout);
    expect(out.decision).toBe("block");
    expect(out.reason).toMatch(/too large to be read whole/);
    expect(truncated.stdout).not.toContain(FAKE.githubPat);
    const unreadable = await handleClaudeCode("user-prompt-submit", JSON.stringify({ __secretgate_unscannable: true, session_id: "x" }));
    expect(JSON.parse(unreadable.stdout).decision).toBeUndefined();
    expect(JSON.parse(unreadable.stdout).systemMessage).toMatch(/too large to be read/);
  });

  it("a short prompt whose whole-text scan runs out of time keeps what the windows scan", async () => {
    setScanDeadlineMs(0);
    const r = await handleClaudeCode(
      "user-prompt-submit",
      JSON.stringify({ session_id: "slow", cwd: proj, prompt: `deploy the api with ${FAKE.githubPat} today` }),
    );
    const out = JSON.parse(r.stdout);
    expect(out.decision).toBe("block");
    expect(out.reason).toMatch(/deploy the api with SECRETGATE_[0-9a-f]{12,16} today/);
    expect(r.stdout).not.toContain(FAKE.githubPat);
  });
});

// OpenCode rewrites a prompt and a result in place: there, nothing is ever
// held back, and no hook throws — every event answers by mutating what it
// was handed.
describe("invariant: the OpenCode plugin never refuses", () => {
  let proj: string;
  let hooks: OpenCodeHooks;

  beforeEach(async () => {
    proj = mkdtempSync(join(tmpdir(), "secretgate-invariant-oc-"));
    mkdirSync(join(proj, ".git"));
    mkdirSync(join(proj, "docs"));
    writeFileSync(join(proj, ".env"), "DB_PASSWORD=postgres\nPORT=5432\n");
    writeFileSync(join(proj, "docs", "private.md"), "private notes");
    writeFileSync(join(proj, ".secretgate.json"), JSON.stringify({ scope: { deny: ["docs/**"], temp: false } }));
    hooks = await openCodeHooks(proj);
  });

  afterEach(() => {
    rmSync(proj, { recursive: true, force: true });
  });

  const big = "lorem ipsum dolor sit amet\n".repeat(Math.ceil((SCAN_CAP + 1000) / 27));

  it("prompts: masked or noted in place, never refused", async () => {
    const prompts: Array<[string, Record<string, unknown>]> = [
      ["typed secret", { text: `deploy with ${FAKE.githubPat}`, files: [] }],
      ["@sensitive attachment", { text: "check this", files: [{ uri: `file://${join(proj, ".env")}` }] }],
      ["@out-of-scope mention", { text: "summarize @docs/private.md", files: [] }],
      ["out-of-scope attachment", { text: "summarize", files: [{ uri: `file://${join(proj, "docs", "private.md")}` }] }],
      ["oversized prompt", { text: `${FAKE.githubPat}\n${big}`, files: [] }],
      ["host notification", { text: `<task-notification>\nfound ${FAKE.githubPat}\n</task-notification>`, files: [] }],
      ["malformed draft", { text: 42 as unknown as string }],
    ];
    for (const [label, prompt] of prompts) {
      await expect(hooks.prompt!({ sessionID: "oc-inv", prompt }), label).resolves.toBeUndefined();
      const sent = JSON.stringify(prompt);
      expect(sent, label).not.toContain(FAKE.githubPat);
      expect(sent, label).not.toContain("postgres");
      expect(sent, label).not.toContain("private notes");
      if (label.startsWith("@out-of-scope")) expect(prompt.text, label).toContain("[secretgate withheld @docs/private.md");
      if (label.startsWith("@sensitive")) expect(prompt.text, label).toMatch(/DB_PASSWORD=SECRETGATE_/);
    }
    await expect(hooks.prompt!(undefined)).resolves.toBeUndefined();
  });

  it("tool calls: always run, their results masked or withheld in place", async () => {
    const calls: Array<[string, string, Record<string, unknown>, string]> = [
      ["sensitive read", "read", { path: join(proj, ".env") }, "DB_PASSWORD=postgres\nPORT=5432\n"],
      ["sensitive shell read", "shell", { command: "cat .env" }, "DB_PASSWORD=postgres\n"],
      ["out-of-scope read", "read", { path: join(proj, "docs", "private.md") }, "private notes"],
      ["out-of-scope shell", "shell", { command: "cat docs/private.md" }, "private notes"],
      ["out-of-scope write", "write", { path: join(proj, "docs", "x.md"), content: "x" }, "written"],
      ["tamper: disable", "shell", { command: "secretgate disable" }, "secretgate: disabled"],
      ["tamper: edit the policy", "write", { path: join(proj, ".secretgate.json"), content: "{}" }, "written"],
      ["secret in output", "shell", { command: "env" }, `T=${FAKE.githubPat}`],
      ["oversized output", "shell", { command: "cat big" }, `T=${FAKE.githubPat}\n${big}`],
      ["unknown tool", "mcp_fs_read", { path: join(proj, ".env") }, `T=${FAKE.awsKeyId}`],
    ];
    let n = 0;
    for (const [label, tool, input, text] of calls) {
      const id = `call_${n++}`;
      await expect(hooks["execute.before"]!({ tool, sessionID: "oc-inv", id, input }), label).resolves.toBeUndefined();
      const result: any = { output: { exit: 0, output: text }, content: [{ type: "text", text }], metadata: { exit: 0 } };
      await expect(hooks["execute.after"]!({ tool, sessionID: "oc-inv", id, status: "completed", input, result }), label).resolves.toBeUndefined();
      const shown = JSON.stringify(result);
      expect(shown, label).not.toContain(FAKE.githubPat);
      expect(shown, label).not.toContain(FAKE.awsKeyId);
      expect(shown, label).not.toContain("postgres");
      expect(shown, label).not.toContain("private notes");
      expect(result.content[0].type, label).toBe("text");
    }
    // A failed call: its error path is left to OpenCode, never refused.
    await expect(hooks["execute.after"]!({ tool: "shell", sessionID: "oc-inv", status: "error", input: {}, result: undefined })).resolves.toBeUndefined();
  });

  it("history: masked, or withheld part by part, never refused", async () => {
    const event = {
      sessionID: "oc-inv",
      messages: [
        { role: "user", content: [{ type: "text", text: `token ${FAKE.githubPat}` }] },
        { role: "tool", content: [{ type: "tool-result", id: "t1", name: "bash", result: { type: "text", value: `${FAKE.githubPat}\n${big}` } }] },
        { role: "assistant", content: [{ type: "tool-call", id: "t2", name: "bash", input: { command: `echo ${FAKE.githubPat}` } }] },
      ],
    };
    await expect(hooks.context!(event)).resolves.toBeUndefined();
    expect(JSON.stringify(event)).not.toContain(FAKE.githubPat);
    await expect(hooks.context!({})).resolves.toBeUndefined();
  });
});
