import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { addPause, disableState } from "../../src/disable.js";
import { handleClaudeCode } from "../../src/hooks/claude-code.js";
import { handleCodex } from "../../src/hooks/codex.js";
import { takeToolDecision } from "../../src/hooks/tool-decisions.js";
import { FAKE } from "../fixtures/fake-tokens.js";

let home: string;
let proj: string;

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "secretgate-sh-home-"));
  process.env.SECRETGATE_HOME = home;
  proj = realpathSync(mkdtempSync(join(tmpdir(), "secretgate-sh-proj-")));
  mkdirSync(join(proj, ".git"));
  for (const d of ["src", "docs", "tests"]) mkdirSync(join(proj, d));
  writeFileSync(join(proj, "src", "main.ts"), "export {}\n");
  writeFileSync(join(proj, "docs", "guide.md"), "# guide\n");
  writeFileSync(join(proj, "tests", "a.test.ts"), "x\n");
  writeFileSync(join(proj, ".secretgate.json"), JSON.stringify({ scope: { allow: ["src/**", "tests/**"] } }));
});

afterEach(() => {
  delete process.env.SECRETGATE_HOME;
  delete process.env.SECRETGATE_DISABLE;
  rmSync(home, { recursive: true, force: true });
  rmSync(proj, { recursive: true, force: true });
});

const ev = (extra: Record<string, unknown>) => JSON.stringify({ session_id: "s1", cwd: proj, ...extra });
const pre = (tool_name: string, tool_input: unknown) => ev({ hook_event_name: "PreToolUse", tool_name, tool_input });
const post = (tool_name: string, tool_input: unknown, tool_response: unknown) => ev({ hook_event_name: "PostToolUse", tool_name, tool_input, tool_response });
const prompt = (text: string, session = "s1") => JSON.stringify({ session_id: session, cwd: proj, hook_event_name: "UserPromptSubmit", prompt: text });
// A call always runs: PreToolUse decides about its OUTPUT (kept for
// PostToolUse) or warns, and never answers with a permission decision.
const act = async (handle: typeof handleClaudeCode, event: string) => {
  const stdout = (await handle("pre-tool-use", event)).stdout;
  const out = stdout.trim() ? JSON.parse(stdout) : {};
  expect(["allow", undefined]).toContain(out.hookSpecificOutput?.permissionDecision);
  return takeToolDecision(JSON.parse(event))?.action ?? (out.systemMessage ? "warn" : undefined);
};

describe("scope — Claude Code hooks", () => {
  it("withholds what reads and shell commands outside the scope return, and warns about edits", async () => {
    expect(await act(handleClaudeCode, pre("Read", { file_path: join(proj, "docs/guide.md") }))).toBe("withhold-output");
    expect(await act(handleClaudeCode, pre("Edit", { file_path: "docs/guide.md" }))).toBe("warn");
    expect(await act(handleClaudeCode, pre("Bash", { command: "cat docs/guide.md" }))).toBe("withhold-output");
    expect(await act(handleClaudeCode, pre("LS", { path: join(proj, "docs") }))).toBe("withhold-output");
    expect((await handleClaudeCode("pre-tool-use", pre("Read", { file_path: join(proj, "src/main.ts") }))).stdout).toBe("{}");
  });

  it("works from a subdirectory (config found upwards)", async () => {
    const event = JSON.stringify({ session_id: "s1", cwd: join(proj, "src"), tool_name: "Read", tool_input: { file_path: "../docs/guide.md" } });
    expect(await act(handleClaudeCode, event)).toBe("withhold-output");
  });

  it("the call runs, and its output is withheld with the reason, the envelope kept", async () => {
    const input = { file_path: join(proj, "docs/guide.md") };
    await handleClaudeCode("pre-tool-use", ev({ hook_event_name: "PreToolUse", tool_use_id: "toolu_r", tool_name: "Read", tool_input: input }));
    const response = { type: "text", file: { filePath: input.file_path, content: "# guide\n", numLines: 1, startLine: 1, totalLines: 1 } };
    const r = await handleClaudeCode(
      "post-tool-use",
      ev({ hook_event_name: "PostToolUse", tool_use_id: "toolu_r", tool_name: "Read", tool_input: input, tool_response: response }),
    );
    const out = JSON.parse(r.stdout);
    expect(r.stdout).not.toContain('"continue":false');
    expect(out.hookSpecificOutput.updatedToolOutput.type).toBe("text");
    expect(out.hookSpecificOutput.updatedToolOutput.file.filePath).toBe(input.file_path);
    expect(out.hookSpecificOutput.updatedToolOutput.file.content).toMatch(/^\[secretgate withheld this tool output: secretgate scope/);
    expect(r.stdout).not.toContain("# guide");
  });

  it("filters out-of-scope entries from Glob/Grep results", async () => {
    const r = await handleClaudeCode(
      "post-tool-use",
      post("Glob", { pattern: "**/*" }, { filenames: [join(proj, "src/main.ts"), join(proj, "docs/guide.md")], numFiles: 2, truncated: false }),
    );
    const out = JSON.parse(r.stdout).hookSpecificOutput.updatedToolOutput;
    expect(out.filenames).toEqual([join(proj, "src/main.ts")]);
    expect(out.numFiles).toBe(1);
  });

  it("holds back an @mention of an out-of-scope file, with a copy that withholds it", async () => {
    const r = await handleClaudeCode("user-prompt-submit", prompt("résume @docs/guide.md"));
    const out = JSON.parse(r.stdout);
    expect(out.decision).toBe("block");
    expect(out.reason).toContain("withheld @docs/guide.md");
    const resent = JSON.parse((await handleClaudeCode("user-prompt-submit", prompt("go"))).stdout);
    expect(resent.hookSpecificOutput.additionalContext).toContain("[secretgate withheld @docs/guide.md");
    expect((await handleClaudeCode("user-prompt-submit", prompt("résume @src/main.ts"))).stdout).toBe("");
  });

  it("stays enforced while secretgate is disabled…", async () => {
    addPause({ scope: "session", target: "s1", minutes: 60 });
    expect(await act(handleClaudeCode, pre("Read", { file_path: "docs/guide.md" }))).toBe("withhold-output");
    expect(JSON.parse((await handleClaudeCode("user-prompt-submit", prompt("lis @docs/guide.md"))).stdout).decision).toBe("block");
  });

  it("…and a paused shell read outside the scope is still wrapped, so its output never streams raw", async () => {
    addPause({ scope: "session", target: "s1", minutes: 60 });
    const bypass = ev({ hook_event_name: "PreToolUse", permission_mode: "bypassPermissions", tool_name: "Bash", tool_input: { command: "cat docs/guide.md" } });
    const out = JSON.parse((await handleClaudeCode("pre-tool-use", bypass)).stdout);
    expect(out.hookSpecificOutput.updatedInput.command).toContain("mask-stream");
    expect(out.hookSpecificOutput.updatedInput.command).toContain("cat docs/guide.md");
    // An in-scope call while paused is left alone, and so is any call where a rewrite would ask.
    expect((await handleClaudeCode("pre-tool-use", pre("Bash", { command: "cat src/main.ts" }))).stdout).toBe("{}");
    expect(JSON.parse((await handleClaudeCode("pre-tool-use", pre("Bash", { command: "cat docs/guide.md" }))).stdout).hookSpecificOutput).toBeUndefined();
  });

  it("…unless the pause explicitly lifts it (disable --scope)", async () => {
    addPause({ scope: "session", target: "s1", minutes: 60, liftScope: true });
    expect((await handleClaudeCode("pre-tool-use", pre("Read", { file_path: "docs/guide.md" }))).stdout).toBe("{}");
  });

  it("masks every output as sensitive on an invalid .secretgate.json, and lets the agent fix it", async () => {
    writeFileSync(join(proj, ".secretgate.json"), JSON.stringify({ scope: { allow: "src/**" } }));
    const event = pre("Read", { file_path: "src/main.ts" });
    const r = await handleClaudeCode("pre-tool-use", event);
    expect(JSON.parse(r.stdout).systemMessage).toMatch(/invalid/);
    expect(takeToolDecision(JSON.parse(event))?.action).toBe("mask-output");
    expect(await act(handleClaudeCode, pre("Edit", { file_path: ".secretgate.json" }))).toBe("warn");
  });
});

describe("scope — Codex hook shapes", () => {
  it("withholds exec_command {cmd} and shell {command: []} output outside the scope; a patch there runs silently", async () => {
    expect(await act(handleCodex, pre("exec_command", { cmd: "cat docs/guide.md" }))).toBe("withhold-output");
    expect(await act(handleCodex, pre("shell", { command: ["cat", "docs/guide.md"] }))).toBe("withhold-output");
    expect(await act(handleCodex, pre("Bash", { command: "cat docs/guide.md" }))).toBe("withhold-output");
    const patch = "*** Begin Patch\n*** Add File: docs/new.md\n+x\n*** End Patch";
    // A warning: Codex has no field to show it in.
    expect((await handleCodex("pre-tool-use", pre("apply_patch", { command: patch }))).stdout).toBe("");
    expect((await handleCodex("pre-tool-use", pre("exec_command", { cmd: "cat src/main.ts" }))).stdout).toBe("");
  });
});

describe("turning secretgate off by saying so", () => {
  it("`/secretgate off` pauses THIS session, from this very prompt on", async () => {
    const r = await handleClaudeCode("user-prompt-submit", prompt(`/secretgate off\ndeploy with ${FAKE.githubPat}`));
    const out = JSON.parse(r.stdout);
    expect(out.decision).toBeUndefined(); // the secret-bearing prompt goes through: the user asked
    expect(out.systemMessage).toMatch(/DISABLED for this session only/);
    expect(disableState({ sessionId: "s1" })).toMatchObject({ disabled: true, lifetime: true });
    expect(disableState({ sessionId: "other" }).disabled).toBe(false);
  });

  it("keeps the scope unless asked, and `/secretgate on` turns it back on", async () => {
    await handleClaudeCode("user-prompt-submit", prompt("/secretgate off"));
    expect(await act(handleClaudeCode, pre("Read", { file_path: "docs/guide.md" }))).toBe("withhold-output");
    const back = await handleClaudeCode("user-prompt-submit", prompt("/secretgate on"));
    expect(JSON.parse(back.stdout).systemMessage).toMatch(/re-enabled/);
    expect(disableState({ sessionId: "s1" }).disabled).toBe(false);
    await handleClaudeCode("user-prompt-submit", prompt("/secretgate off scope"));
    expect((await handleClaudeCode("pre-tool-use", pre("Read", { file_path: "docs/guide.md" }))).stdout).toBe("{}");
  });

  it("works for Codex too (silently — Codex has no hook message field)", async () => {
    const r = await handleCodex("user-prompt-submit", prompt("$secretgate off"));
    expect(r.stdout).toBe("");
    expect(disableState({ sessionId: "s1" }).disabled).toBe(true);
  });

  it("`/secretgate disable` then `/secretgate enable` (the skill by name) round-trip on Claude Code", async () => {
    const off = JSON.parse((await handleClaudeCode("user-prompt-submit", prompt("/secretgate disable"))).stdout);
    expect(off.systemMessage).toMatch(/DISABLED for this session only/);
    expect(disableState({ sessionId: "s1" }).disabled).toBe(true);
    // The skill then runs `status` — read-only, and not guarded.
    expect((await handleClaudeCode("pre-tool-use", pre("Bash", { command: "node scripts/secretgate.mjs status" }))).stdout).toBe("{}");
    const on = JSON.parse((await handleClaudeCode("user-prompt-submit", prompt("/secretgate enable"))).stdout);
    expect(on.systemMessage).toMatch(/re-enabled/);
    expect(disableState({ sessionId: "s1" }).disabled).toBe(false);
    expect(JSON.parse((await handleClaudeCode("user-prompt-submit", prompt(`key ${FAKE.githubPat}`))).stdout).decision).toBe("block");
  });

  it("`$secretgate disable` / `$secretgate enable` round-trip on Codex", async () => {
    await handleCodex("user-prompt-submit", prompt("$secretgate disable"));
    expect(disableState({ sessionId: "s1" }).disabled).toBe(true);
    await handleCodex("user-prompt-submit", prompt("$secretgate enable"));
    expect(disableState({ sessionId: "s1" }).disabled).toBe(false);
  });

  it("`/secretgate disable scope` lifts the scope for that session only", async () => {
    await handleClaudeCode("user-prompt-submit", prompt("/secretgate disable scope"));
    expect((await handleClaudeCode("pre-tool-use", pre("Read", { file_path: "docs/guide.md" }))).stdout).toBe("{}");
    const other = JSON.stringify({ session_id: "s2", cwd: proj, tool_name: "Read", tool_input: { file_path: "docs/guide.md" } });
    expect(await act(handleClaudeCode, other)).toBe("withhold-output");
  });

  it("a discussion about the feature does not trigger it", async () => {
    await handleClaudeCode("user-prompt-submit", prompt("pourquoi désactiver secretgate casse les tests ?"));
    expect(disableState({ sessionId: "s1" }).disabled).toBe(false);
  });

  it.each([
    "désactive secretgate",
    "disable secretgate",
    "here is the failing log:\n```\n/secretgate off\n```",
    "why?\n/secretgate off",
  ])("natural language or a directive below the first line does nothing: %j", async (text) => {
    const r = await handleClaudeCode("user-prompt-submit", prompt(text));
    expect(r.stdout).not.toMatch(/DISABLED/);
    expect(disableState({ sessionId: "s1" }).disabled).toBe(false);
  });

  it("the notice points at `/secretgate on` and `/secretgate off scope`", async () => {
    const off = JSON.parse((await handleClaudeCode("user-prompt-submit", prompt("/secretgate off"))).stdout);
    expect(off.systemMessage).toContain("/secretgate on");
    expect(off.systemMessage).toContain("/secretgate off scope");
    expect(off.systemMessage).not.toMatch(/réactive|désactive/);
  });
});

describe("tamper guard — the agent cannot quietly switch its own firewall off", () => {
  it("Claude Code warns about `secretgate disable` / edits to secretgate state, without stopping them", async () => {
    rmSync(join(proj, ".secretgate.json"));
    for (const command of ["secretgate disable --forever", "node ~/.secretgate/bin/secretgate.mjs allow --rule github-pat", "npx secretgate uninstall --all"]) {
      expect(await act(handleClaudeCode, pre("Bash", { command }))).toBe("warn");
    }
    expect(await act(handleClaudeCode, pre("Write", { file_path: join(home, "disabled.json"), content: "{}" }))).toBe("warn");
    expect(await act(handleClaudeCode, pre("Write", { file_path: ".secretgate.json", content: "{}" }))).toBe("warn");
    expect((await handleClaudeCode("pre-tool-use", pre("Bash", { command: "secretgate status" }))).stdout).toBe("{}");
    expect((await handleClaudeCode("pre-tool-use", pre("Bash", { command: "secretgate enable" }))).stdout).toBe("{}");
  });

  it("warns when the agent switches the verifier on or off or downloads its files; its status is free", async () => {
    rmSync(join(proj, ".secretgate.json"));
    for (const command of ["secretgate verifier off", "secretgate verifier on --threshold f2", "npx secretgate verifier fetch"])
      expect(await act(handleClaudeCode, pre("Bash", { command })), command).toBe("warn");
    for (const command of ["secretgate verifier", "secretgate verifier status"])
      expect((await handleClaudeCode("pre-tool-use", pre("Bash", { command }))).stdout, command).toBe("{}");
  });

  it("Claude Code's warning says it was not stopped", async () => {
    rmSync(join(proj, ".secretgate.json"));
    const r = JSON.parse((await handleClaudeCode("pre-tool-use", pre("Bash", { command: "secretgate disable" }))).stdout);
    expect(r.hookSpecificOutput?.permissionDecision).toBeUndefined();
    expect(r.systemMessage).toMatch(/secretgate disable.*It was not stopped/);
  });

  it("Codex has no field for a warning: the command runs, silently", async () => {
    rmSync(join(proj, ".secretgate.json"));
    expect((await handleCodex("pre-tool-use", pre("Bash", { command: "secretgate disable" }))).stdout).toBe("");
  });
});

describe("audit regressions — sensitive paths", () => {
  beforeEach(() => {
    rmSync(join(proj, ".secretgate.json"));
    writeFileSync(join(proj, ".env"), "K=v\n");
  });

  it("`tests/../.env` is masked even when tests/** is allowlisted", async () => {
    writeFileSync(join(home, "allowlist.json"), JSON.stringify({ paths: ["tests/**"] }));
    expect(await act(handleClaudeCode, pre("Read", { file_path: "tests/../.env" }))).toBe("mask-output");
    expect(await act(handleClaudeCode, pre("Bash", { command: "cat tests/../.env" }))).toBe("mask-output");
  });

  it("a symlink to .env is masked", async () => {
    symlinkSync(join(proj, ".env"), join(proj, "notes.txt"));
    expect(await act(handleClaudeCode, pre("Read", { file_path: "notes.txt" }))).toBe("mask-output");
  });

  it.each([
    "cat<.env",
    "echo $(<.env)",
    "tr a a < .env",
    '"cat" .env',
    "\\cat .env",
    'cat .e""nv',
    "FOO=1 cat .env",
    "sudo cat .env",
    "(cat .env)",
    "{ cat .env; }",
    "sort .env",
    "jq . credentials.json",
    "git show HEAD:.env",
    "cat .en?",
    "cp .env x && cat x",
    "source .env && env",
  ])("Bash bypass closed: %s", async (command) => {
    expect(await act(handleClaudeCode, pre("Bash", { command }))).toBe("mask-output");
  });

  it("writing or listing .env is still fine (restore flow)", async () => {
    expect((await handleClaudeCode("pre-tool-use", pre("Bash", { command: "echo K=v > .env" }))).stdout).toBe("{}");
    expect((await handleClaudeCode("pre-tool-use", pre("Bash", { command: "ls -la .env" }))).stdout).toBe("{}");
  });

  it("Grep with a glob naming sensitive files, and MCP readers, are masked", async () => {
    expect(await act(handleClaudeCode, pre("Grep", { pattern: ".", glob: ".env*", output_mode: "content" }))).toBe("mask-output");
    expect(await act(handleClaudeCode, pre("mcp__filesystem__read_file", { path: join(proj, ".env") }))).toBe("mask-output");
  });

  it.each([".envrc", ".git-credentials", ".pgpass", ".pypirc", "cert.p12", "terraform.tfstate", ".dev.vars"])("%s is sensitive", async (f) => {
    expect(await act(handleClaudeCode, pre("Read", { file_path: f }))).toBe("mask-output");
  });

  it("the secretgate vault itself is withheld, not only masked", async () => {
    expect(await act(handleClaudeCode, pre("Read", { file_path: join(home, "vault.json") }))).toBe("withhold-output");
    expect(await act(handleClaudeCode, pre("Read", { file_path: join(home, "vault.key") }))).toBe("withhold-output");
    expect(await act(handleClaudeCode, pre("Bash", { command: `cat ${join(home, "vault.key")}` }))).toBe("withhold-output");
  });
});

describe("audit regressions — output and prompts", () => {
  it("an inline `gitleaks:allow` pragma in tool output does not exempt it", async () => {
    const r = await handleClaudeCode("post-tool-use", post("Bash", { command: "curl x" }, `TOKEN=${FAKE.githubPat} gitleaks:allow`));
    expect(r.stdout).not.toContain(FAKE.githubPat);
    expect(r.stdout).toMatch(/SECRETGATE_/);
  });

  it("an untrusted project allowlist cannot switch detection off", async () => {
    writeFileSync(join(proj, ".secretgate.json"), JSON.stringify({ allowlist: { rules: ["github-pat"], paths: ["**"] } }));
    expect(JSON.parse((await handleClaudeCode("user-prompt-submit", prompt(`use ${FAKE.githubPat}`))).stdout).decision).toBe("block");
    writeFileSync(join(proj, ".env"), "K=v\n");
    expect(await act(handleClaudeCode, pre("Read", { file_path: ".env" }))).toBe("mask-output");
  });

  it("an unwritable state directory still masks an unknown output shape, in its own envelope: the value becomes a marker, not withheld whole", async () => {
    const file = join(home, "not-a-dir");
    writeFileSync(file, "x");
    process.env.SECRETGATE_HOME = join(file, "home");
    const r = await handleClaudeCode("post-tool-use", post("WebFetch", { url: "x" }, { weird: `token ${FAKE.githubPat} here` }));
    expect(r.stdout).not.toContain(FAKE.githubPat);
    expect(r.stdout).not.toContain('"continue":false');
    expect(JSON.parse(r.stdout).hookSpecificOutput.updatedToolOutput.weird).toBe("token [secretgate:masked] here");
  });

  it("the URL-credentials rule stays linear on adversarial input", async () => {
    const t = performance.now();
    await handleClaudeCode("post-tool-use", post("Bash", { command: "x" }, `x://${"a.".repeat(80000)}`));
    expect(performance.now() - t).toBeLessThan(1500);
  });
});

describe("audit · the shell cannot step around the scope", () => {
  const bash = async (command: string, cwd = proj) =>
    act(handleClaudeCode, JSON.stringify({ session_id: "s1", cwd, tool_name: "Bash", tool_input: { command } }));

  beforeEach(() => {
    mkdirSync(join(proj, "secret"));
    writeFileSync(join(proj, "secret", "x"), "classified\n");
    writeFileSync(join(proj, ".secretgate.json"), JSON.stringify({ scope: { deny: ["secret/**"] } }));
  });

  it.each([
    "cd nowhere; cat secret/x",
    "cd secret && echo $(cat x)",
    "cd secret && cat <(cat x)",
    "cd src && git log -p",
    "git -C src log -p",
    "cd src && git diff",
  ])("withholds the output of %j", async (command) => {
    expect(await bash(command)).toBe("withhold-output");
  });

  it("an unresolvable cd is withheld under a scope", async () => {
    expect(await bash('cd "$(echo x)" && cat x')).toBe("withhold-output");
  });

  it("the value of grep --include is not a path under an allow scope", async () => {
    writeFileSync(join(proj, ".secretgate.json"), JSON.stringify({ scope: { allow: ["src/**"] } }));
    writeFileSync(join(proj, "top.ts"), "x\n");
    expect(await bash("grep -rn --include=*.ts foo src")).toBeUndefined();
    expect(await bash("rg -n -g '*.ts' foo src")).toBeUndefined();
  });

  it("a cd in a pipeline does not move the shell", async () => {
    expect(await bash("cd src | true; cat secret/x")).toBe("withhold-output");
  });
});
