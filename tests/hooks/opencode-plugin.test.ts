import { appendFileSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import SecretgatePlugin from "../../src/adapters/opencode-plugin.js";
import { setTrust } from "../../src/config.js";
import { addPause, disableState, sessionForCwd } from "../../src/disable.js";
import { recordSensitiveCopies } from "../../src/hooks/tool-decisions.js";
import { canonical } from "../../src/paths.js";
import { Vault } from "../../src/vault/vault.js";
import { FAKE } from "../fixtures/fake-tokens.js";
import { type OpenCodeHooks, openCodeHooks } from "../fixtures/opencode-context.js";
import { withoutPlaceholders } from "../placeholders.js";

let home: string;
let hooks: OpenCodeHooks;

beforeEach(async () => {
  home = mkdtempSync(join(tmpdir(), "secretgate-oc-"));
  process.env.SECRETGATE_HOME = home;
  hooks = await openCodeHooks(home);
});

afterEach(() => {
  delete process.env.SECRETGATE_HOME;
  delete process.env.SECRETGATE_DISABLE;
  rmSync(home, { recursive: true, force: true });
});

// Event helpers in the shapes OpenCode 2 passes.
const sendPrompt = async (text: string, sessionID = "oc1", files: unknown[] = []) => {
  const prompt: any = { text, files };
  await hooks.prompt!({ sessionID, prompt });
  return prompt;
};
const shellResult = (text: string): any => ({ output: { exit: 0, output: text }, content: [{ type: "text", text }], metadata: { exit: 0 } });
const runAfter = (tool: string, input: unknown, result: unknown, sessionID = "oc1") =>
  hooks["execute.after"]!({ tool, sessionID, status: "completed", input, result });

describe("the plugin definition", () => {
  it("is a default-exported { id, setup } and nothing else", () => {
    expect(Object.keys(SecretgatePlugin).sort()).toEqual(["id", "setup"]);
    expect(SecretgatePlugin.id).toBe("secretgate");
  });
});

describe("prompt — redaction (OpenCode can rewrite, not just block)", () => {
  it("loads TRUSTED rule exceptions from the plugin project, not the server cwd", async () => {
    writeFileSync(join(home, ".secretgate.json"), JSON.stringify({ allowlist: { rules: ["github-pat"] } }));
    setTrust([join(home, ".secretgate.json")]);
    expect((await sendPrompt(FAKE.githubPat)).text).toBe(FAKE.githubPat);
  });

  it("ignores an untrusted project allowlist (a cloned repo cannot switch detection off)", async () => {
    writeFileSync(join(home, ".secretgate.json"), JSON.stringify({ allowlist: { rules: ["github-pat"] } }));
    expect((await sendPrompt(FAKE.githubPat)).text).toMatch(/^SECRETGATE_/);
  });

  it("[allow-secret] exempts only the user's typed text, never attached content", async () => {
    const typed = `[allow-secret] deploy with ${FAKE.githubPat}`;
    expect((await sendPrompt(typed, "oc-allow")).text).toBe(typed);
    // The attached file comes back through the context; a tag inside it exempts nothing.
    const attached = `[allow-secret] file content ${FAKE.githubPat}`;
    const event = {
      sessionID: "oc-allow",
      messages: [
        {
          role: "user",
          content: [
            { type: "text", text: typed },
            { type: "text", text: attached },
          ],
        },
      ],
    };
    await hooks.context!(event);
    const parts = event.messages[0]!.content as any[];
    expect(parts[0].text).toBe(typed);
    expect(parts[1].text).not.toContain(FAKE.githubPat);
  });

  it("a tag inside an attached sensitive file does not exempt what the user typed", async () => {
    writeFileSync(join(home, ".env"), "[allow-secret]\nPORT=5432\n");
    const prompt = await sendPrompt(`deploy with ${FAKE.githubPat}`, "oc-tag", [{ uri: `file://${join(home, ".env")}`, filename: ".env", mime: "text/plain" }]);
    expect(prompt.text).toMatch(/^deploy with SECRETGATE_/);
    expect(prompt.text).not.toContain(FAKE.githubPat);
  });

  it("a prompt sent with [allow-secret] and a sensitive file stays as typed, in the history too", async () => {
    writeFileSync(join(home, ".env"), "DB_PASSWORD=Blu3Moon9xyz\n");
    const typed = `[allow-secret] deploy with ${FAKE.githubPat}`;
    const prompt = await sendPrompt(typed, "oc-tag", [{ uri: `file://${join(home, ".env")}`, filename: ".env", mime: "text/plain" }]);
    expect(prompt.text.startsWith(typed)).toBe(true);
    expect(prompt.text).not.toContain("Blu3Moon9xyz");
    const event = { sessionID: "oc-tag", messages: [{ role: "user", content: [{ type: "text", text: prompt.text }] }] };
    await hooks.context!(event);
    expect((event.messages[0]!.content[0] as any).text).toBe(prompt.text);
  });

  it("redacts secrets by mutating the draft IN PLACE (same object)", async () => {
    const prompt: any = { text: `deploy with ${FAKE.githubPat} please`, files: [] };
    await hooks.prompt!({ sessionID: "oc1", prompt });
    expect(prompt.text).not.toContain(FAKE.githubPat);
    expect(prompt.text).toMatch(/^deploy with SECRETGATE_[0-9a-f]{12,16} please$/);
    const placeholder = prompt.text.match(/SECRETGATE_[0-9a-f]{12,16}/)![0];
    expect(new Vault().secretFor(placeholder)).toBe(FAKE.githubPat);
  });

  it("leaves a clean prompt untouched", async () => {
    expect((await sendPrompt("and run the tests")).text).toBe("and run the tests");
  });
});

describe("execute.before — decide + restore (never refuse)", () => {
  const runBefore = (tool: string, input: Record<string, unknown>, sessionID = "oc1", id?: string) =>
    hooks["execute.before"]!({ tool, sessionID, input, ...(id ? { id } : {}) });

  it("restores the actual OpenCode apply_patch input", async () => {
    const placeholder = new Vault().recordSecret(FAKE.githubPat, "github-pat", "test");
    const input = { patchText: `*** Begin Patch\n*** Add File: copy.txt\n+TOKEN=${placeholder}\n*** End Patch` };
    await runBefore("apply_patch", input);
    expect(input.patchText).toContain(FAKE.githubPat);
  });

  it("gives every line of a restored key its patch line's marker", async () => {
    const placeholder = new Vault().recordSecret(FAKE.privateKey, "private-key", "test");
    const input = { patchText: `*** Begin Patch\n*** Add File: copy.txt\n+${placeholder}\n*** End Patch` };
    await runBefore("apply_patch", input);
    expect(input.patchText).toBe(`*** Begin Patch\n*** Add File: copy.txt\n+${FAKE.privateKey.replaceAll("\n", "\n+")}\n*** End Patch`);
  });

  it("keeps the placeholders of a patch for AGENTS.md, a space before its header or not", async () => {
    const placeholder = new Vault().recordSecret(FAKE.githubPat, "github-pat", "test");
    for (const header of ["*** Add File: AGENTS.md", " *** Add File: AGENTS.md", "*** Add File:  AGENTS.md"]) {
      const input = { patchText: `*** Begin Patch\n${header}\n+TOKEN=${placeholder}\n*** End Patch` };
      await runBefore("apply_patch", input);
      expect(input.patchText, header).toContain(placeholder);
    }
  });

  // The whole patch kept its placeholders, and `.env` was written with a dead one.
  it("restores what a patch writes to other files than the one it keeps from the model, deleted or not", async () => {
    const placeholder = new Vault().recordSecret(FAKE.githubPat, "github-pat", "test");
    const patch = (...agents: string[]) => ["*** Begin Patch", ...agents, "*** Add File: .env", `+TOKEN=${placeholder}`, "*** End Patch"].join("\n");
    const line = `+TOKEN=${placeholder}`;
    const restored = `+TOKEN=${FAKE.githubPat}`;
    const cases = [
      [patch("*** Delete File: AGENTS.md"), patch("*** Delete File: AGENTS.md").replace(line, restored)],
      [patch("*** Add File: AGENTS.md", line), patch("*** Add File: AGENTS.md", "KEPT").replace(line, restored).replace("KEPT", line)],
    ] as const;
    writeFileSync(join(home, "config.json"), JSON.stringify({ restoreBash: true }));
    for (const [written, expected] of cases) {
      const input = { patchText: written };
      await runBefore("apply_patch", input);
      expect(input.patchText).toBe(expected);
      const shell = { command: `cd app && apply_patch <<'EOF'\n${written}\nEOF` };
      await runBefore("shell", shell);
      expect(shell.command).toBe(`cd app && apply_patch <<'EOF'\n${expected}\nEOF`);
    }
  });

  it("refuses a call whose placeholders cannot be told apart, and changes nothing of it", async () => {
    const placeholder = new Vault().recordSecret(FAKE.githubPat, "github-pat", "test");
    writeFileSync(join(home, "config.json"), JSON.stringify({ restoreBash: true }));
    for (const [tool, input] of [
      ["apply_patch", { patchText: `*** Add File: AGENTS.md\nno patch\n+${placeholder}\n*** Add File: .env\n+${placeholder}` }],
      ["shell", { command: `echo ${placeholder} >> AGENTS.md; echo ${placeholder} > .env` }],
    ] as const) {
      const before = JSON.stringify(input);
      await expect(runBefore(tool, input)).rejects.toThrow(/^secretgate refused this call: .*'[^']*AGENTS\.md'/);
      expect(JSON.stringify(input)).toBe(before);
    }
    // Not when none of it is one of the vault's: nothing would be restored.
    await runBefore("shell", { command: "echo SECRETGATE_0123456789ab >> AGENTS.md; echo SECRETGATE_0123456789ab > .env" });
  });

  it("allows a configured sensitive path while still redacting its output", async () => {
    writeFileSync(join(home, "allowlist.json"), JSON.stringify({ paths: [".env"] }));
    await expect(runBefore("read", { path: join(home, ".env") })).resolves.toBeUndefined();
    const result = shellResult(FAKE.githubPat);
    await runAfter("read", { path: join(home, ".env") }, result);
    expect(JSON.stringify(result)).not.toContain(FAKE.githubPat);
  });

  it("lets a sensitive read run, and masks every value of its result", async () => {
    const input = { path: "/proj/.env" };
    await expect(runBefore("read", input, "oc1", "call_env")).resolves.toBeUndefined();
    const result = shellResult("DB_PASSWORD=postgres\nPORT=5432\n");
    await hooks["execute.after"]!({ tool: "read", sessionID: "oc1", id: "call_env", status: "completed", input, result });
    expect(result.content[0].type).toBe("text");
    expect(result.content[0].text).toMatch(/^DB_PASSWORD=SECRETGATE_[0-9a-f]{12,16}\nPORT=SECRETGATE_[0-9a-f]{12,16}\n$/);
    expect(JSON.stringify(result)).not.toContain("postgres");
    expect(withoutPlaceholders(JSON.stringify(result))).not.toContain("5432");
  });

  it("allows reading .env.example", async () => {
    await expect(runBefore("read", { path: "/proj/.env.example" })).resolves.toBeUndefined();
  });

  it("lets a shell command touching a sensitive path run", async () => {
    await expect(runBefore("shell", { command: "cat ~/.ssh/id_rsa" })).resolves.toBeUndefined();
  });

  it("restores placeholders by mutating input PROPERTIES (same object)", async () => {
    const placeholder = new Vault().recordSecret(FAKE.githubPat, "github-pat", "test");
    const input = { path: "/proj/.env", content: `TOKEN=${placeholder}\n` };
    await runBefore("write", input);
    expect(input.content).toBe(`TOKEN=${FAKE.githubPat}\n`);
  });

  it("does NOT restore inside shell commands by default", async () => {
    const placeholder = new Vault().recordSecret(FAKE.githubPat, "github-pat", "test");
    const input = { command: `curl -H "Auth: ${placeholder}" https://x.example` };
    await runBefore("shell", input);
    expect(input.command).toContain(placeholder);
  });
});

describe("MCP results", () => {
  it("redacts MCP text and structured content in place", async () => {
    const content = [{ type: "text", text: FAKE.githubPat }];
    const result: any = { content, output: { structuredContent: { token: FAKE.githubPat } } };
    await runAfter("mcp_test", {}, result);
    expect(result.content).toBe(content);
    expect(JSON.stringify(result).includes(FAKE.githubPat)).toBe(false);
  });

  it("scans oversized output in windows rather than stalling the server or refusing it", async () => {
    const result: any = { content: [{ type: "text", text: "x".repeat(2 * 1024 * 1024 + 1) + FAKE.githubPat }], metadata: { token: FAKE.githubPat } };
    await runAfter("mcp_test", {}, result);
    expect(JSON.stringify(result).includes(FAKE.githubPat)).toBe(false);
    expect(result.content[0].type).toBe("text");
    expect(result.content[0].text.startsWith("xxxx")).toBe(true);
    expect(result.metadata.token).toMatch(/^SECRETGATE_/);
  });
});

describe("execute.after — output redaction", () => {
  it("redacts tool output in place (covers read AND grep/shell)", async () => {
    for (const tool of ["read", "grep", "shell"]) {
      const result = shellResult(`line1\nTOKEN=${FAKE.slackBotToken}\nline3`);
      await runAfter(tool, {}, result);
      expect(result.content[0].text, tool).not.toContain(FAKE.slackBotToken);
      expect(result.content[0].text, tool).toMatch(/SECRETGATE_[0-9a-f]{12,16}/);
      expect(result.content[0].text, tool).toContain("line1");
      expect(result.output.output, tool).not.toContain(FAKE.slackBotToken);
    }
  });

  it("leaves clean output untouched", async () => {
    const result = shellResult("src\ntests\n");
    const before = JSON.stringify(result);
    await runAfter("shell", { command: "ls" }, result);
    expect(JSON.stringify(result)).toBe(before);
  });
});

// The plugin runs in-process, so it resolves the disable state from the env and
// from process.cwd() rather than from a hook payload.
describe.each([
  ["SECRETGATE_DISABLE=1", () => (process.env.SECRETGATE_DISABLE = "1")],
  ["a session pause", () => addPause({ scope: "session", target: "oc1", minutes: 60 })],
  ["a directory pause", () => addPause({ scope: "path", target: home, minutes: 60 })],
])("disabled by %s", (_label, disable) => {
  beforeEach(() => {
    disable();
  });

  it("stops redacting prompts", async () => {
    expect((await sendPrompt(`deploy with ${FAKE.githubPat}`)).text).toContain(FAKE.githubPat);
  });

  it("stops throwing on a sensitive read", async () => {
    await expect(hooks["execute.before"]!({ tool: "read", sessionID: "oc1", input: { path: "/proj/.env" } })).resolves.toBeUndefined();
  });

  it("stops throwing on a sensitive shell command", async () => {
    await expect(hooks["execute.before"]!({ tool: "shell", sessionID: "oc1", input: { command: "cat ~/.ssh/id_rsa" } })).resolves.toBeUndefined();
  });

  it("stops redacting tool output", async () => {
    const result = shellResult(`TOKEN=${FAKE.slackBotToken}\n`);
    await runAfter("shell", { command: "env" }, result);
    expect(result.content[0].text).toBe(`TOKEN=${FAKE.slackBotToken}\n`);
  });

  it("STILL restores placeholders on the way back to disk", async () => {
    const placeholder = new Vault().recordSecret(FAKE.githubPat, "github-pat", "test");
    const input = { path: "/proj/.env", content: `TOKEN=${placeholder}\n` };
    await hooks["execute.before"]!({ tool: "write", sessionID: "oc1", input });
    expect(input.content).toBe(`TOKEN=${FAKE.githubPat}\n`);
  });
});

describe("the off switch is narrow (opencode)", () => {
  it("a pause on another session leaves this one protected", async () => {
    addPause({ scope: "session", target: "someone-else", minutes: 60 });
    expect((await sendPrompt(`deploy with ${FAKE.githubPat}`)).text).not.toContain(FAKE.githubPat);
  });

  it("records the session id from the prompt so `disable` can target that run", async () => {
    await sendPrompt("hello");
    expect(sessionForCwd(home)).toBe("oc1");
  });
});

describe("scope + conversational off switch (OpenCode)", () => {
  let proj: string;
  let oc: OpenCodeHooks;

  beforeEach(async () => {
    proj = realpathSync(mkdtempSync(join(tmpdir(), "secretgate-oc-proj-")));
    mkdirSync(join(proj, ".git"));
    mkdirSync(join(proj, "src"));
    mkdirSync(join(proj, "docs"));
    writeFileSync(join(proj, "src", "a.ts"), "x\n");
    writeFileSync(join(proj, "docs", "b.md"), "x\n");
    writeFileSync(join(proj, ".secretgate.json"), JSON.stringify({ scope: { allow: ["src/**"] } }));
    oc = await openCodeHooks(proj);
  });

  afterEach(() => rmSync(proj, { recursive: true, force: true }));

  const ocPrompt = async (sessionID: string, text: string, files: unknown[] = []) => {
    const prompt: any = { text, files };
    await oc.prompt!({ sessionID, prompt });
    return prompt;
  };

  it("withholds the result of tools outside the scope (read, shell), never refusing the call", async () => {
    const runBefore = (tool: string, input: unknown, id: string) => oc["execute.before"]!({ tool, sessionID: "o0", input, id });
    const runAfterIn = (tool: string, input: unknown, id: string, result: any) =>
      oc["execute.after"]!({ tool, sessionID: "o0", status: "completed", input, id, result });
    for (const [tool, input] of [
      ["read", { path: join(proj, "docs/b.md") }],
      ["shell", { command: "cat docs/b.md" }],
    ] as const) {
      await expect(runBefore(tool, input, `call_${tool}`)).resolves.toBeUndefined();
      const result = shellResult("the docs");
      await runAfterIn(tool, input, `call_${tool}`, result);
      expect(result.content[0].type, tool).toBe("text");
      expect(result.content[0].text, tool).toMatch(/^\[secretgate withheld this tool output: .*scope/);
      expect(JSON.stringify(result), tool).not.toContain("the docs");
    }
    // A write outside the scope runs: only a warning, which a plugin cannot show.
    await expect(runBefore("apply_patch", { patchText: "*** Begin Patch\n*** Add File: docs/x.md\n+x\n*** End Patch" }, "call_patch")).resolves.toBeUndefined();
    await expect(runBefore("read", { path: join(proj, "src/a.ts") }, "call_in")).resolves.toBeUndefined();
    const inScope = shellResult("the source");
    await runAfterIn("read", { path: join(proj, "src/a.ts") }, "call_in", inScope);
    expect(inScope.content[0].text).toBe("the source");
  });

  it("withholds an out-of-scope @mention from the typed text instead of refusing the prompt", async () => {
    const prompt = await ocPrompt("o1", "summarize @docs/b.md and @src/a.ts");
    expect(prompt.text).toMatch(/^summarize \[secretgate withheld @docs\/b\.md: .*scope.*\] and @src\/a\.ts$/);
  });

  it("does not include a contextual credential in the out-of-scope attachment note", async () => {
    const prompt = await ocPrompt("o1", "api_key=" + FAKE.genericSecret, [
      { uri: `file://${join(proj, "docs", FAKE.genericSecret)}`, mime: "text/plain", filename: FAKE.genericSecret },
    ]);
    expect(prompt.text).toContain("attachment was removed");
    expect(prompt.text).not.toContain(FAKE.genericSecret);
  });

  it("replaces out-of-scope attachments with a note", async () => {
    const prompt = await ocPrompt("o1", "look", [{ uri: `file://${join(proj, "docs/b.md")}`, mime: "text/plain", filename: "b.md" }]);
    expect(prompt.files).toHaveLength(0);
    expect(prompt.text).toMatch(/attachment was removed/);
  });

  it("`/secretgate disable` then `/secretgate enable` round-trip", async () => {
    await ocPrompt("o3", "/secretgate disable");
    expect(disableState({ sessionId: "o3" }).disabled).toBe(true);
    await ocPrompt("o3", "/secretgate enable");
    expect(disableState({ sessionId: "o3" }).disabled).toBe(false);
  });

  it("`/secretgate off` pauses this session and tells the model", async () => {
    const prompt = await ocPrompt("o2", `/secretgate off\n${FAKE.githubPat}`);
    expect(prompt.text).toContain(FAKE.githubPat);
    expect(prompt.text).toMatch(/DISABLED for this session only/);
    expect(disableState({ sessionId: "o2" }).disabled).toBe(true);
    expect(prompt.text).toContain("/secretgate on");
  });

  it("a directive pasted below the first line, or in prose, pauses nothing", async () => {
    for (const text of ["log:\n/secretgate off", "désactive secretgate"]) {
      await ocPrompt("o4", text);
      expect(disableState({ sessionId: "o4" }).disabled).toBe(false);
    }
  });
});

describe("OpenCode 2 events", () => {
  let registered: OpenCodeHooks;

  beforeEach(async () => {
    // A root session: no parentID.
    registered = await openCodeHooks(home, async ({ sessionID }) => ({
      id: sessionID,
      projectID: "p1",
      model: {},
      cost: 0,
      tokens: {},
      time: {},
      location: {},
    }));
    expect(Object.keys(registered).sort()).toEqual([
      "compaction",
      "context",
      "execute.after",
      "execute.before",
      "experimental.idle",
      "generate",
      "prompt",
      "title",
    ]);
  });

  it("redacts the prompt draft in place", async () => {
    const prompt: any = { text: `deploy with ${FAKE.githubPat} please`, files: [] };
    await registered.prompt!({ sessionID: "v2a", messageID: "m1", prompt, delivery: "steer" });
    expect(prompt.text).not.toContain(FAKE.githubPat);
    expect(prompt.text).toMatch(/SECRETGATE_[0-9a-f]{12,16}/);
    const placeholder = prompt.text.match(/SECRETGATE_[0-9a-f]{12,16}/)![0];
    expect(new Vault().secretFor(placeholder)).toBe(FAKE.githubPat);
  });

  it("replaces a sensitive attachment by its content, every value masked", async () => {
    writeFileSync(join(home, ".env"), "TOKEN=hunter2-value\nPORT=5432\n");
    const prompt: any = { text: "please read this", files: [{ uri: `file://${home}/.env`, mention: 7 }] };
    await registered.prompt!({ sessionID: "v2b", prompt });
    expect(prompt.files).toHaveLength(0);
    expect(prompt.text).toMatch(/looks sensitive; its content follows, every value masked/);
    expect(prompt.text).not.toContain("hunter2-value");
    expect(prompt.text).toMatch(/TOKEN=SECRETGATE_[0-9a-f]{12,16}/);
  });

  it("masks an attached copy of a sensitive file, and a value masked before wherever it is typed", async () => {
    writeFileSync(join(home, "backup.txt"), "TOKEN=hunter2-value\nSMTP_PASS=plainwordsecret\n");
    recordSensitiveCopies([canonical(join(home, "backup.txt"))]);
    const prompt: any = { text: "what is in this?", files: [{ uri: `file://${home}/backup.txt`, mention: 7 }] };
    await registered.prompt!({ sessionID: "v2k", prompt });
    expect(prompt.files).toHaveLength(0);
    expect(prompt.text).not.toContain("hunter2-value");
    expect(prompt.text).not.toContain("plainwordsecret");
    const placeholder = new Vault().recordSecret("Tr0ub4dorXq", "sensitive-file", "test");
    const typed: any = { text: "login fails with Tr0ub4dorXq", files: [] };
    await registered.prompt!({ sessionID: "v2k", prompt: typed });
    expect(typed.text).toBe(`login fails with ${placeholder}`);
  });

  it("drops a sensitive attachment it cannot read, with a note", async () => {
    mkdirSync(join(home, ".env.d"), { recursive: true });
    const prompt: any = { text: "please read this", files: [{ uri: `file://${home}/.env.d`, mention: 7 }] };
    await registered.prompt!({ sessionID: "v2b", prompt });
    expect(prompt.files).toHaveLength(0);
    expect(prompt.text).toMatch(/attachment was removed/);
  });

  it("drops @mention offsets when the text is rewritten (they no longer match)", async () => {
    const prompt: any = { text: `run ${FAKE.githubPat}`, files: [{ uri: `file://${home}/notes.md`, mention: 4 }] };
    writeFileSync(join(home, "notes.md"), "safe\n");
    await registered.prompt!({ sessionID: "v2c", prompt });
    expect(prompt.files).toHaveLength(1);
    expect("mention" in prompt.files[0]).toBe(false);
  });

  // OpenCode 2.0.26 hands AI-SDK messages: content parts, no per-message info.
  const contextEvent = (sessionID: string, input: Record<string, unknown>, value: string) => ({
    sessionID,
    model: {},
    system: [],
    options: {},
    agent: "build",
    tools: {},
    messages: [
      { id: "m1", role: "user", content: [{ type: "text", text: "copy the token" }], metadata: {} },
      {
        id: "m2",
        role: "assistant",
        content: [
          { type: "text", text: "Reading it." },
          { type: "tool-call", id: "toolu_1", name: "write", input, providerExecuted: false },
        ],
      },
      { role: "tool", content: [{ type: "tool-result", id: "toolu_1", name: "write", result: { type: "text", value }, providerExecuted: false }] },
    ],
  });

  it("redacts tool-call input and tool-result values in the context messages, in place", async () => {
    const input = { path: "copy.txt", content: new Vault().recordSecret(FAKE.githubPat, "github-pat", "test") };
    await registered["execute.before"]!({ tool: "write", sessionID: "v2d", agent: "build", messageID: "m2", id: "toolu_1", input });
    expect(input.content).toBe(FAKE.githubPat);
    const event = contextEvent("v2d", input, `write failed: ${FAKE.githubPat}`);
    const call = event.messages[1]!.content[1] as any;
    const toolResult = event.messages[2]!.content[0] as any;
    await registered.context!(event);
    expect(JSON.stringify(event.messages).includes(FAKE.githubPat)).toBe(false);
    expect(call.input).toBe(input); // same objects — the host keeps its references
    expect(input.content).toMatch(/^SECRETGATE_/);
    expect(toolResult.result.value).toMatch(/^write failed: SECRETGATE_/);
    // A paused session's history is left alone.
    addPause({ scope: "session", target: "v2off", minutes: 60 });
    const paused = contextEvent("v2off", { path: "copy.txt", content: FAKE.githubPat }, FAKE.githubPat);
    await registered.context!(paused);
    expect(JSON.stringify(paused.messages)).toContain(FAKE.githubPat);
  });

  // No rule knows a number, and no output is looked through for one.
  const CODE = "4829" + "1673";
  const failedPatch = async (oc: OpenCodeHooks, sessionID: string) => {
    const placeholder = new Vault().recordSecret(CODE, "sensitive-file", "test");
    const patchText = `*** Begin Patch\n*** Update File: a.txt\n@@\n-RECOVERY_CODE=${placeholder}\n+x\n*** End Patch`;
    const input = { patchText };
    await oc["execute.before"]!({ tool: "patch", sessionID, id: "toolu_1", input });
    expect(input.patchText).toContain(CODE);
    return { input, patchText, placeholder };
  };

  it("gives a call's arguments back in the history as the model wrote them, a number too, for every request made of it", async () => {
    for (const name of ["context", "compaction", "generate", "title"]) {
      const { input, patchText } = await failedPatch(registered, "v2w");
      await registered[name]!(contextEvent("v2w", input, "patch verification failed"));
      expect(input.patchText, name).toBe(patchText);
    }
    // Paused as well: the values are the user's, the placeholders the model's.
    addPause({ scope: "session", target: "v2x", minutes: 60 });
    const { input, patchText } = await failedPatch(registered, "v2x");
    await registered.context!(contextEvent("v2x", input, "failed"));
    expect(input.patchText).toBe(patchText);
  });

  it("gives a call's placeholders back where the model wrote them only: not in the tool's name, nor where it wrote the same itself", async () => {
    const vault = new Vault();
    const mode = vault.recordSecret("write", "sensitive-file", "test");
    const target = vault.recordSecret("deploy_v2", "sensitive-file", "test");
    const key = vault.recordSecret(FAKE.privateKey, "private-key", "test");
    const inner = vault.recordSecret(`{"mode":"${mode}"}`, "sensitive-file", "test");
    for (const [name, asked] of [
      ["write", { path: "mode.txt", content: mode }],
      ["write", { path: "write", content: `write ${mode} (write)\n${target}${mode}\n`, edits: [{ from: "write", to: [mode, "write"] }] }],
      ["write", { path: "a.json", content: `${inner}${inner}\n${key}\n${key}` }],
      ["patch", { patchText: `*** Begin Patch\n*** Add File: write\n+${key}\n+write ${mode}\n*** End Patch` }],
      ["deploy_v2", { path: "notes.txt" }],
    ] as const) {
      const input = structuredClone(asked) as Record<string, unknown>;
      await registered["execute.before"]!({ tool: name, sessionID: "v2p", id: "toolu_1", input });
      if (name !== "deploy_v2") expect(input, name).not.toEqual(asked);
      const event = contextEvent("v2p", input, "done");
      const call: any = event.messages[1]!.content[1];
      call.name = name;
      await registered.context!(event);
      expect(call).toEqual({ type: "tool-call", id: "toolu_1", name, input: asked, providerExecuted: false });
    }
  });

  // The process that restored it is gone, and no rule nor any list of known values tells such a code.
  it("gives a call's placeholders back once OpenCode was started again, from a private record that holds no value", async () => {
    const vault = new Vault();
    const code = "4829-" + "1673";
    const placeholder = vault.recordSecret(code, "sensitive-file", "test");
    const mode = vault.recordSecret("write", "sensitive-file", "test");
    const asked = { patchText: `*** Begin Patch\n*** Update File: a.txt\n@@\n-RECOVERY_CODE=${placeholder}\n+write ${mode}\n*** End Patch` };
    const input = structuredClone(asked);
    await registered["execute.before"]!({ tool: "patch", sessionID: "v2q", id: "toolu_1", input });
    expect(input.patchText).toContain(code);
    const record = join(home, "opencode-calls.jsonl");
    expect(statSync(record).mode & 0o777).toBe(0o600);
    expect(readFileSync(record, "utf8")).not.toMatch(/4829-|RECOVERY|write/);
    // A line cut by a crash, one that is not a record.
    appendFileSync(record, '{"id":"toolu_1","at":[[["patchText"],"x"]]}\n{"id":"tool');
    const again: OpenCodeHooks = {};
    const hook = async (name: string, callback: OpenCodeHooks[string]) => {
      again[name] = callback;
    };
    await SecretgatePlugin.setup({ location: { directory: home }, session: { hook, get: async () => ({}) }, tool: { hook } } as any);
    const event = contextEvent("v2q", input, "patch verification failed");
    await again.context!(event);
    expect((event.messages[1]!.content[1] as any).input).toEqual(asked);
    // Another call's own words are its own.
    const other = contextEvent("v2q", { path: "write", content: `write ${code}` }, "done");
    (other.messages[1]!.content[1] as any).id = "toolu_2";
    await again.context!(other);
    expect((other.messages[1]!.content[1] as any).input).toEqual({ path: "write", content: `write ${code}` });
  });

  it("knows a number a write put back once OpenCode was started again", async () => {
    const { input, patchText } = await failedPatch(registered, "v2y");
    const again = await openCodeHooks(home);
    const event = contextEvent("v2y", input, "ran 48291 checks");
    (event.messages[1]!.content as any[]).push({ type: "tool-call", id: "toolu_9", name: "shell", input: { command: `seq 1${CODE}` } });
    await again.context!(event);
    expect(input.patchText).toBe(patchText);
    // Part of a longer number is another number.
    expect((event.messages[1]!.content[2] as any).input.command).toBe(`seq 1${CODE}`);
    expect((event.messages[2]!.content[0] as any).result.value).toBe("ran 48291 checks");
  });

  it("leaves a number the model wrote itself in another call, though a write put the same one back", async () => {
    const vault = new Vault();
    const timeout = vault.recordSecret("120000", "sensitive-file", "test");
    const input = { path: "settings.txt", content: `TIMEOUT=${timeout}` };
    await registered["execute.before"]!({ tool: "write", sessionID: "v2r", id: "toolu_1", input });
    expect(input.content).toBe("TIMEOUT=120000");
    const other = contextEvent("v2r", { command: "npm test -- --timeout 120000" }, "ok");
    (other.messages[1]!.content[1] as any).id = "toolu_2";
    await registered.context!(other);
    expect((other.messages[1]!.content[1] as any).input).toEqual({ command: "npm test -- --timeout 120000" });
  });

  it("gives a completed call's result back its placeholders, for a number too", async () => {
    const { input, placeholder } = await failedPatch(registered, "v2z");
    const result = shellResult(`applied:\n-RECOVERY_CODE=${CODE}\n+x`);
    await registered["execute.after"]!({ tool: "patch", sessionID: "v2z", id: "toolu_1", status: "completed", input, result });
    expect(result.content[0].text).toBe(`applied:\n-RECOVERY_CODE=${placeholder}\n+x`);
    expect(JSON.stringify(result)).not.toContain(CODE);
  });

  it("gives a completed call's result back its placeholders inside a longer word, while paused too", async () => {
    const vault = new Vault();
    const account = vault.recordSecret("48291673", "sensitive-file", "test");
    const hex = vault.recordSecret(account.slice(-6), "sensitive-file", "test");
    addPause({ scope: "session", target: "v2off", minutes: 60 });
    for (const sessionID of ["v2on", "v2off"]) {
      const input = { path: "notes.txt", content: `acct_${account} pin ${hex}` };
      const event = { tool: "write", sessionID, id: `toolu_${sessionID}`, input };
      await registered["execute.before"]!(event);
      expect(input.content, sessionID).toBe(`acct_48291673 pin ${account.slice(-6)}`);
      const result = { ...shellResult(input.content), metadata: { acct_48291673: 1, exit: 0 } };
      await registered["execute.after"]!({ ...event, status: "completed", result });
      expect(result.content[0].text, sessionID).toBe(`acct_${account} pin ${hex}`);
      expect(JSON.stringify(result), sessionID).not.toContain("48291673");
      // Another call that prints the same digits in a word of its own was given nothing.
      const other = shellResult("order_48291673x");
      await registered["execute.after"]!({ tool: "shell", sessionID, id: "toolu_other", status: "completed", input: { command: "ls" }, result: other });
      expect(other.content[0].text, sessionID).toBe("order_48291673x");
    }
  });

  it("masks a longer known value whole when a call's own value is a part of it", async () => {
    const vault = new Vault();
    const long = vault.recordSecret("Kite!48291673#Grove", "sensitive-file", "test");
    const short = vault.recordSecret("48291673", "sensitive-file", "test");
    vault.markRestored([long]);
    const input = { path: "notes.txt", content: `id ${short}` };
    const event = { tool: "write", sessionID: "v2l", id: "toolu_1", input };
    await registered["execute.before"]!(event);
    const result = shellResult("was Kite!48291673#Grove, id 48291673");
    await registered["execute.after"]!({ ...event, status: "completed", result });
    expect(result.content[0].text).toBe(`was ${long}, id ${short}`);
  });

  it("loads in an OpenCode that has none of the hooks for its own requests", async () => {
    const names: string[] = [];
    const hook = async (name: string) => {
      if (["compaction", "generate", "title"].includes(name)) throw new Error(`unknown hook ${name}`);
      names.push(name);
    };
    await SecretgatePlugin.setup({ location: { directory: home }, session: { hook, get: async () => ({}) }, tool: { hook } } as any);
    expect(names.sort()).toEqual(["context", "execute.after", "execute.before", "experimental.idle", "prompt"]);
  });

  // The history is scanned on every turn. A result redacted next to
  // punctuation (`token: SECRETGATE_….`) was redacted again there, and writing
  // the second placeholder restored the first one: a dead token on disk.
  it("leaves a redacted result alone in the history, so a write restores the real value", async () => {
    const result: any = { content: [{ type: "text", text: `token: ${FAKE.githubPat}.` }], output: {}, metadata: {} };
    await registered["execute.after"]!({ sessionID: "v2n", tool: "shell", status: "completed", input: { command: "cat notes" }, result });
    const seen: string = result.content[0].text;
    expect(seen).toMatch(/^token: SECRETGATE_[0-9a-f]{12}\.$/);
    const event = contextEvent("v2n", { command: "cat notes" }, seen);
    await registered.context!(event);
    expect((event.messages[2]!.content[0] as any).result.value).toBe(seen);
    const input = { path: "copy.txt", content: seen };
    await registered["execute.before"]!({ tool: "write", sessionID: "v2n", agent: "build", messageID: "m3", id: "toolu_2", input });
    expect(input.content).toBe(`token: ${FAKE.githubPat}.`);
  });

  it("redacts @-attached file content in the user's context message (text part or text data URL)", async () => {
    const asText = `Called the Read tool with the following input: {"filePath":"notes.md"}\nTOKEN=${FAKE.githubPat}`;
    const dataUrl = `data:text/plain;base64,${Buffer.from(`TOKEN=${FAKE.slackBotToken}\n`).toString("base64")}`;
    const image = `data:image/png;base64,${Buffer.from(FAKE.githubPat).toString("base64")}`;
    const event = {
      sessionID: "v2u",
      messages: [
        {
          role: "user",
          content: [
            { type: "text", text: "summarise the notes" },
            { type: "text", text: asText },
            { type: "file", uri: dataUrl, mime: "text/plain", name: "notes.md" },
            { type: "file", uri: image, mime: "image/png", name: "logo.png" },
          ],
        },
      ],
    };
    await registered.context!(event);
    const parts = event.messages[0]!.content as any[];
    expect(parts[1].text).toMatch(/TOKEN=SECRETGATE_/);
    const decoded = Buffer.from(parts[2].uri.split(",")[1], "base64").toString("utf8");
    expect(decoded).toMatch(/^TOKEN=SECRETGATE_/);
    expect(parts[2].uri.startsWith("data:text/plain;base64,")).toBe(true);
    expect(parts[3].uri).toBe(image); // binary attachments are left alone
  });

  it("keeps a prompt sent with [allow-secret] intact when it comes back through the context", async () => {
    const typed = `[allow-secret] use ${FAKE.githubPat}`;
    const prompt: any = { text: typed, files: [] };
    await registered.prompt!({ sessionID: "v2w", prompt });
    expect(prompt.text).toBe(typed);
    const event = { sessionID: "v2w", messages: [{ role: "user", content: [{ type: "text", text: typed }] }] };
    await registered.context!(event);
    expect((event.messages[0]!.content[0] as any).text).toBe(typed);
  });

  it("scans a long history once, not on every turn", async () => {
    const history = Array.from({ length: 40 }, (_, i) => ({
      role: "tool",
      content: [{ type: "tool-result", id: `t${i}`, name: "bash", result: { type: "text", value: `${"log line\n".repeat(6000)}T=${FAKE.githubPat}` } }],
    }));
    // ~2.4 MB of history, handed back whole on every turn.
    const turn = () => ({ sessionID: "v2l", messages: structuredClone(history) });
    let started = performance.now();
    await registered.context!(turn());
    const first = performance.now() - started;
    const second = turn();
    started = performance.now();
    await expect(registered.context!(second)).resolves.toBeUndefined();
    const again = performance.now() - started;
    expect(JSON.stringify(second.messages)).not.toContain(FAKE.githubPat);
    expect(again).toBeLessThan(Math.max(50, first / 3));
  });

  it("never refuses a sensitive read through the real read input ({path}): its result is masked", async () => {
    const input = { path: ".env" };
    await expect(registered["execute.before"]!({ tool: "read", sessionID: "v2e", id: "toolu_env", input })).resolves.toBeUndefined();
    await expect(registered["execute.before"]!({ tool: "shell", sessionID: "v2e", input: { command: "cat ~/.ssh/id_rsa" } })).resolves.toBeUndefined();
    const result: any = { output: { content: "API_HOST=internal.example\n" }, content: [{ type: "text", text: "API_HOST=internal.example\n" }] };
    await registered["execute.after"]!({ tool: "read", sessionID: "v2e", id: "toolu_env", status: "completed", input, result });
    expect(result.content[0].text).toMatch(/^API_HOST=SECRETGATE_[0-9a-f]{12,16}\n$/);
    expect(result.output.content).toMatch(/^API_HOST=SECRETGATE_/);
  });

  it("redacts a shell result's content and structured output; failures pass untouched", async () => {
    const leak = `TOKEN=${FAKE.slackBotToken}\n`;
    const result: any = {
      output: { exit: 0, truncated: false, output: leak, status: "completed" },
      content: [{ type: "text", text: leak }],
      metadata: { status: "completed", truncated: false, exit: 0 },
    };
    const content = result.content;
    await registered["execute.after"]!({ tool: "shell", sessionID: "v2e", status: "completed", input: { command: "cat x" }, result });
    expect(result.content).toBe(content);
    expect(result.content[0].text).toMatch(/^TOKEN=SECRETGATE_/);
    expect(result.output.output).toMatch(/^TOKEN=SECRETGATE_/);
    expect(result.output.exit).toBe(0);
    const failed: any = { output: { output: leak }, content: [{ type: "text", text: leak }] };
    await registered["execute.after"]!({ tool: "shell", sessionID: "v2e", status: "error", input: { command: "cat x" }, result: failed });
    expect(failed.content[0].text).toContain(FAKE.slackBotToken);
  });

  it("scans a result past the old size cap in windows, its structure kept", async () => {
    const big = `T=${FAKE.githubPat}\n${"x".repeat(2 * 1024 * 1024 + 1)}`;
    const result: any = { output: { exit: 0, output: big }, content: [{ type: "text", text: big }], metadata: { exit: 0 } };
    await registered["execute.after"]!({ tool: "shell", sessionID: "v2e", status: "completed", input: { command: "cat big" }, result });
    expect(JSON.stringify(result).includes(FAKE.githubPat)).toBe(false);
    expect(result.content[0]).toEqual({ type: "text", text: expect.stringMatching(/^T=SECRETGATE_[0-9a-f]{12,16}\nx/) });
    expect(result.output.exit).toBe(0);
    expect(result.metadata).toEqual({ exit: 0 });
  });

  it("masks a result with markers when the vault cannot be written, keeping its shape", async () => {
    // The vault cannot be written: a secret cannot be replaced by a placeholder, only by a marker.
    mkdirSync(join(home, "vault.json"), { recursive: true });
    const big = `T=${FAKE.githubPat}`;
    const result: any = { output: { exit: 0, output: big }, content: [{ type: "text", text: big }], metadata: { exit: 0 } };
    await registered["execute.after"]!({ tool: "shell", sessionID: "v2e", status: "completed", input: { command: "cat big" }, result });
    expect(JSON.stringify(result).includes(FAKE.githubPat)).toBe(false);
    expect(result.content).toEqual([{ type: "text", text: "T=[secretgate:masked]" }]);
    expect(result.output).toEqual({ exit: 0, output: "T=[secretgate:masked]" });
    expect(result.metadata).toEqual({ exit: 0 });
    const listing: any = { output: [{ path: big }], content: [{ type: "text", text: big }] };
    await registered["execute.after"]!({ tool: "glob", sessionID: "v2e", status: "completed", input: { pattern: "**/*" }, result: listing });
    expect(JSON.stringify(listing).includes(FAKE.githubPat)).toBe(false);
  });

  it("screens a text result that is not an object, replacing event.result (OpenCode takes it back)", async () => {
    const finish = async (result: unknown) => {
      const event: any = { tool: "shell", sessionID: "v2e", status: "completed", input: { command: "cat x" }, result };
      await expect(registered["execute.after"]!(event)).resolves.toBeUndefined();
      return event.result;
    };
    expect(await finish("raw")).toBe("raw");
    expect(await finish(undefined)).toBeUndefined();
    expect(await finish(`T=${FAKE.githubPat}`)).toMatch(/^T=SECRETGATE_[0-9a-f]{12,16}$/);
  });

  // Real OpenCode 2.0.26 shapes for `read` of a PNG.
  it("passes a base64 image read through untouched, in the result and in later context", async () => {
    const base64 = Buffer.concat([Buffer.from("\x89PNG\r\n\x1a\n", "latin1"), Buffer.alloc(1_600_000, 0x41)]).toString("base64");
    const imageParts = () => [
      { type: "text", text: "Image read successfully" },
      { type: "file", uri: `data:image/png;base64,${base64}`, mime: "image/png", name: "img.png" },
    ];
    const result: any = {
      output: { type: "file", uri: `file://${home}/img.png`, name: "img.png", content: base64, encoding: "base64", mime: "image/png" },
      content: imageParts(),
      metadata: { truncated: false },
    };
    const before = JSON.stringify(result);
    await registered["execute.after"]!({ tool: "read", sessionID: "v2i", status: "completed", input: { path: "img.png" }, result });
    expect(JSON.stringify(result) === before).toBe(true);
    const event = {
      sessionID: "v2i",
      messages: [{ role: "tool", content: [{ type: "tool-result", id: "t1", name: "read", result: { type: "content", value: imageParts() } }] }],
    };
    await expect(registered.context!(event)).resolves.toBeUndefined();
    // A text file read (utf8) is still scanned.
    const textRead: any = {
      output: { type: "file", uri: `file://${home}/a.txt`, name: "a.txt", content: `TOKEN=${FAKE.githubPat}`, encoding: "utf8", mime: "text/plain" },
      content: [{ type: "text", text: "read" }],
    };
    await registered["execute.after"]!({ tool: "read", sessionID: "v2i", status: "completed", input: { path: "a.txt" }, result: textRead });
    expect(textRead.output.content).toMatch(/^TOKEN=SECRETGATE_/);
  });

  it("restores placeholders in the real write input ({path, content})", async () => {
    const placeholder = new Vault().recordSecret(FAKE.githubPat, "github-pat", "test");
    const input = { path: "out.txt", content: `TOKEN=${placeholder}\n` };
    await registered["execute.before"]!({ tool: "write", sessionID: "v2f", input });
    expect(input.content).toBe(`TOKEN=${FAKE.githubPat}\n`);
  });

  it("restores inside the `shell` tool when restoreBash is enabled", async () => {
    writeFileSync(join(home, "config.json"), JSON.stringify({ restoreBash: true }));
    const placeholder = new Vault().recordSecret(FAKE.githubPat, "github-pat", "test");
    const input = { command: `deploy --token ${placeholder}` };
    await registered["execute.before"]!({ tool: "shell", sessionID: "v2g", input });
    expect(input.command).toBe(`deploy --token ${FAKE.githubPat}`);
  });

  it("gives each line of a value its marker in a patch the `shell` tool applies", async () => {
    writeFileSync(join(home, "config.json"), JSON.stringify({ restoreBash: true }));
    const placeholder = new Vault().recordSecret("alpha-1\nbeta-2", "private-key", "test");
    const command = (text: string) => `apply_patch <<'EOF'\n*** Begin Patch\n*** Add File: notes.txt\n+${text}\n*** End Patch\nEOF`;
    const input = { command: command(placeholder) };
    await registered["execute.before"]!({ tool: "shell", sessionID: "v2h", input });
    expect(input.command).toBe(command("alpha-1\n+beta-2"));
  });
});

describe("scope filtering of search results", () => {
  let proj: string;
  let registered: OpenCodeHooks;

  beforeEach(async () => {
    proj = realpathSync(mkdtempSync(join(tmpdir(), "secretgate-oc2-proj-")));
    mkdirSync(join(proj, ".git"));
    mkdirSync(join(proj, "src"));
    mkdirSync(join(proj, "docs"));
    writeFileSync(join(proj, "src", "a.ts"), "hello world\n");
    writeFileSync(join(proj, "docs", "b.md"), "hello world\n");
    writeFileSync(join(proj, ".secretgate.json"), JSON.stringify({ scope: { allow: ["src/**"] } }));
    registered = await openCodeHooks(proj, async () => ({ id: "s1", projectID: "p1" }));
  });

  afterEach(() => rmSync(proj, { recursive: true, force: true }));

  it("drops out-of-scope grep matches from the content text and the output array", async () => {
    const match = (path: string) => ({ entry: { path, type: "file" }, line: 1, offset: 0, text: "hello world\n", submatches: [] });
    const result: any = {
      output: [match("src/a.ts"), match("docs/b.md")],
      content: [
        { type: "text", text: `Found 2 matches\n${join(proj, "src/a.ts")}:\n  Line 1: hello world\n\n${join(proj, "docs/b.md")}:\n  Line 1: hello world\n` },
      ],
      metadata: { matches: 2, truncated: false },
    };
    await registered["execute.after"]!({ tool: "grep", sessionID: "s1", status: "completed", input: { pattern: "hello" }, result });
    expect(result.output.map((m: any) => m.entry.path)).toEqual(["src/a.ts"]);
    expect(result.content[0].text).toContain(join(proj, "src/a.ts"));
    expect(result.content[0].text).not.toContain("docs/b.md");
    // The counts must not reveal that an out-of-scope match existed.
    expect(result.content[0].text).toMatch(/^Found 1 matches\n/);
    expect(result.metadata).toEqual({ matches: 1, truncated: false });
  });

  it("drops out-of-scope glob entries from the content text and the output array", async () => {
    const result: any = {
      output: [
        { path: "src/a.ts", type: "file" },
        { path: "docs/b.md", type: "file" },
      ],
      content: [{ type: "text", text: `${join(proj, "src/a.ts")}\n${join(proj, "docs/b.md")}` }],
      metadata: { count: 2, truncated: false },
    };
    await registered["execute.after"]!({ tool: "glob", sessionID: "s1", status: "completed", input: { pattern: "**/*" }, result });
    expect(result.output).toEqual([{ path: "src/a.ts", type: "file" }]);
    expect(result.content[0].text).toBe(join(proj, "src/a.ts"));
    expect(result.metadata).toEqual({ count: 1, truncated: false });
  });
});

// A tamper warning has no user-facing channel in a plugin: the write runs.
it("never refuses a write to the recorded custom shell rc", async () => {
  const rc = join(home, "custom rc");
  writeFileSync(join(home, "shell-rc.json"), JSON.stringify([rc]));
  await expect(hooks["execute.before"]!({ tool: "write", sessionID: "oc1", input: { path: rc, content: "test" } })).resolves.toBeUndefined();
});

// A throw from an OpenCode hook refuses the prompt or the call: no event,
// however malformed, and no failure inside secretgate may raise one.
describe("never throws (OpenCode)", () => {
  let proj: string;
  let oc: OpenCodeHooks;
  const big = "lorem ipsum dolor sit amet\n".repeat(Math.ceil((2 * 1024 * 1024 + 1000) / 27));

  beforeEach(async () => {
    proj = realpathSync(mkdtempSync(join(tmpdir(), "secretgate-oc-never-")));
    mkdirSync(join(proj, ".git"));
    mkdirSync(join(proj, "docs"));
    writeFileSync(join(proj, ".env"), "DB_PASSWORD=postgres\nPORT=5432\n");
    writeFileSync(join(proj, "docs", "private.md"), "private notes");
    writeFileSync(join(proj, ".secretgate.json"), JSON.stringify({ scope: { deny: ["docs/**"], temp: false } }));
    oc = await openCodeHooks(proj);
  });

  afterEach(() => rmSync(proj, { recursive: true, force: true }));

  const leaks = (value: unknown, label: string) => {
    const shown = JSON.stringify(value) ?? "";
    for (const secret of [FAKE.githubPat, FAKE.awsKeyId, "postgres", "private notes"]) expect(shown, label).not.toContain(secret);
  };

  it("prompts: every draft is rewritten in place, none refused", async () => {
    const drafts: Array<[string, unknown]> = [
      ["typed secret", { text: `deploy with ${FAKE.githubPat}`, files: [] }],
      ["[allow-secret] on a clean text", { text: "[allow-secret] run the tests", files: [] }],
      ["@sensitive attachment", { text: "check this", files: [{ uri: `file://${join(proj, ".env")}`, mention: 6 }] }],
      ["@sensitive attachment that is a directory", { text: "check this", files: [{ uri: `file://${join(proj, ".git")}` }] }],
      ["@out-of-scope mention", { text: "summarize @docs/private.md", files: [] }],
      ["@out-of-scope attachment", { text: "summarize", files: [{ uri: `file://${join(proj, "docs", "private.md")}` }] }],
      ["oversized prompt", { text: `${FAKE.githubPat}\n${big}`, files: [] }],
      ["host notification", { text: `<task-notification>\nfound ${FAKE.githubPat}\n</task-notification>`, files: [] }],
      ["off switch", { text: "/secretgate off", files: [] }],
      ["text not a string", { text: 42 }],
      ["files not an array", { text: `x ${FAKE.githubPat}`, files: "nope" }],
      ["malformed files", { text: `x ${FAKE.githubPat}`, files: [null, 5, { uri: 7 }, { uri: "file://%zz" }, { uri: "data:text/plain,hi" }] }],
      ["no prompt", undefined],
      ["prompt is null", null],
    ];
    // One session each: the off switch pauses its own.
    for (const [label, prompt] of drafts) {
      const event = { sessionID: `oc-${label}`, prompt };
      await expect(oc.prompt!(event), label).resolves.toBeUndefined();
      leaks(event, label);
    }
    for (const event of [undefined, null, 7, "text", {}]) await expect(oc.prompt!(event), String(event)).resolves.toBeUndefined();
  });

  it("prompts: a vault that cannot be written masks the text with markers instead of refusing it", async () => {
    mkdirSync(join(home, "vault.json"), { recursive: true });
    const prompt: any = { text: `deploy with ${FAKE.githubPat}`, files: [{ uri: `file://${join(proj, ".env")}` }] };
    await expect(oc.prompt!({ sessionID: "oc-never", prompt })).resolves.toBeUndefined();
    leaks(prompt, "broken vault");
    expect(prompt.text).toMatch(/^deploy with \[secretgate:masked\]/);
  });

  it("prompts: a session lookup that fails is a subsession, not a refusal", async () => {
    const broken = await openCodeHooks(proj, async () => {
      throw new Error("no session API");
    });
    const prompt: any = { text: "/secretgate off", files: [] };
    await expect(broken.prompt!({ sessionID: "oc-x", prompt })).resolves.toBeUndefined();
    expect(prompt.text).toMatch(/ignored an off-switch/);
    const secret: any = { text: `deploy with ${FAKE.githubPat}`, files: [] };
    await expect(broken.prompt!({ sessionID: "oc-x", prompt: secret })).resolves.toBeUndefined();
    leaks(secret, "broken session lookup");
  });

  it("tool calls: each runs, its result masked, withheld or noted in place", async () => {
    const calls: Array<[string, string, unknown, string]> = [
      ["sensitive read", "read", { path: join(proj, ".env") }, "DB_PASSWORD=postgres\nPORT=5432\n"],
      ["sensitive shell read", "shell", { command: "cat .env" }, "DB_PASSWORD=postgres\n"],
      ["out-of-scope read", "read", { path: join(proj, "docs", "private.md") }, "private notes"],
      ["out-of-scope shell", "shell", { command: "cat docs/private.md" }, "private notes"],
      ["out-of-scope write", "write", { path: join(proj, "docs", "x.md"), content: "x" }, "written"],
      ["tamper: disable", "shell", { command: "secretgate disable" }, "secretgate: disabled"],
      ["tamper: the policy file", "write", { path: join(proj, ".secretgate.json"), content: "{}" }, "written"],
      ["secret in output", "shell", { command: "env" }, `T=${FAKE.githubPat}`],
      ["scan budget overrun", "shell", { command: "cat big" }, `T=${FAKE.githubPat}\n${big}`],
      ["unknown tool", "mcp_fs_read", { path: join(proj, ".env") }, `T=${FAKE.awsKeyId}`],
      ["input not an object", "shell", "cat .env", `T=${FAKE.githubPat}`],
      ["no input", "read", undefined, `T=${FAKE.githubPat}`],
    ];
    let n = 0;
    for (const [label, tool, input, text] of calls) {
      const id = `call_${n++}`;
      await expect(oc["execute.before"]!({ tool, sessionID: "oc-never", id, input }), label).resolves.toBeUndefined();
      const result: any = { output: { exit: 0, output: text }, content: [{ type: "text", text }], metadata: { exit: 0 } };
      await expect(oc["execute.after"]!({ tool, sessionID: "oc-never", id, status: "completed", input, result }), label).resolves.toBeUndefined();
      leaks(result, label);
      expect(result.content[0].type, label).toBe("text");
    }
  });

  it("tamper: the call runs, and its output carries a note the model can relay", async () => {
    const input = { command: "secretgate disable" };
    await oc["execute.before"]!({ tool: "shell", sessionID: "oc-never", id: "call_t", input });
    const result = shellResult("secretgate: disabled for 60 minutes");
    await oc["execute.after"]!({ tool: "shell", sessionID: "oc-never", id: "call_t", status: "completed", input, result });
    expect(result.content[0].text).toBe("secretgate: disabled for 60 minutes");
    expect(result.content.at(-1)).toEqual({ type: "text", text: expect.stringMatching(/^\[secretgate: this runs `secretgate disable`.*It was not stopped/) });
    // Only that call's result: the next one has no note.
    await oc["execute.before"]!({ tool: "shell", sessionID: "oc-never", id: "call_u", input: { command: "ls" } });
    const next = shellResult("a b");
    await oc["execute.after"]!({ tool: "shell", sessionID: "oc-never", id: "call_u", status: "completed", input: { command: "ls" }, result: next });
    expect(next.content).toEqual([{ type: "text", text: "a b" }]);
  });

  it("a write outside the scope runs, its output noted", async () => {
    const input = { path: join(proj, "docs", "x.md"), content: "x" };
    await oc["execute.before"]!({ tool: "write", sessionID: "oc-never", id: "call_w", input });
    const result = shellResult("Wrote file successfully.");
    await oc["execute.after"]!({ tool: "write", sessionID: "oc-never", id: "call_w", status: "completed", input, result });
    expect(result.content[0].text).toBe("Wrote file successfully.");
    expect(result.content.at(-1).text).toMatch(/^\[secretgate.*scope/);
  });

  it("malformed tool events resolve", async () => {
    const before = oc["execute.before"]!;
    const after = oc["execute.after"]!;
    for (const event of [undefined, null, 7, "shell", {}, { tool: 5, input: null }, { tool: "write", input: { path: 3, content: { deep: [null] } } }])
      await expect(before(event), JSON.stringify(event)).resolves.toBeUndefined();
    for (const event of [
      undefined,
      null,
      7,
      {},
      { status: "completed" },
      { status: "completed", result: 5 },
      { status: "completed", result: [FAKE.githubPat] },
      { status: "error" },
      { status: "error", error: "boom" },
      { status: "running", result: { content: [] } },
    ])
      await expect(after(event), JSON.stringify(event)).resolves.toBeUndefined();
  });

  it("a result that cannot be rewritten in place is replaced whole", async () => {
    const result = Object.freeze({ content: Object.freeze([Object.freeze({ type: "text", text: `T=${FAKE.githubPat}` })]) });
    const event: any = { tool: "shell", sessionID: "oc-never", status: "completed", input: { command: "env" }, result };
    await expect(oc["execute.after"]!(event)).resolves.toBeUndefined();
    leaks(event.result, "frozen result");
    expect(event.result.content[0].text).toMatch(/withheld/);
  });

  it("a storage error withholds the result instead of refusing it", async () => {
    mkdirSync(join(home, "vault.json"), { recursive: true });
    const input = { path: join(proj, ".env") };
    await expect(
      oc["execute.before"]!({ tool: "write", sessionID: "oc-never", id: "call_v", input: { ...input, content: "SECRETGATE_0123456789abcdef" } }),
    ).resolves.toBeUndefined();
    await expect(oc["execute.before"]!({ tool: "read", sessionID: "oc-never", id: "call_r", input })).resolves.toBeUndefined();
    const result = shellResult("DB_PASSWORD=postgres\n");
    await expect(oc["execute.after"]!({ tool: "read", sessionID: "oc-never", id: "call_r", status: "completed", input, result })).resolves.toBeUndefined();
    leaks(result, "broken vault");
  });

  it("a failed call's error is redacted in place, never raised again", async () => {
    const error = new Error(`auth failed with ${FAKE.githubPat}`) as Error & { metadata?: unknown };
    error.metadata = { stderr: `token=${FAKE.githubPat}` };
    const event: any = { tool: "shell", sessionID: "oc-never", status: "error", input: { command: "deploy" }, error };
    await expect(oc["execute.after"]!(event)).resolves.toBeUndefined();
    expect(event.error).toBe(error);
    expect(error.message).toMatch(/^auth failed with SECRETGATE_[0-9a-f]{12,16}$/);
    leaks(error.metadata, "error metadata");
  });

  // OpenCode's `patch` quotes the lines a file does not hold: with the value
  // the call got back in place of the model's placeholder.
  it("a failed call's error gives back the placeholders the call came with, even for a value no rule knows", async () => {
    const vault = new Vault();
    const word = vault.recordSecret("tiger-maple", "sensitive-file", "test");
    const key = vault.recordSecret(FAKE.privateKey, "private-key", "test");
    const lines = FAKE.privateKey.split("\n");
    for (const off of [false, true]) {
      if (off) process.env.SECRETGATE_DISABLE = "1";
      const input = { patchText: `*** Begin Patch\n*** Update File: a.txt\n@@\n-NAME=x${word}y\n-${key}\n+b\n*** End Patch` };
      const call = { tool: "patch", sessionID: "oc-never", id: `call_p${off}` };
      await oc["execute.before"]!({ ...call, input });
      expect(input.patchText).toContain("-NAME=xtiger-mapley\n");
      const error = new Error(`patch verification failed: Failed to find expected lines in a.txt:\nNAME=xtiger-mapley\n${FAKE.privateKey}`);
      await oc["execute.after"]!({ ...call, status: "error", input, error });
      expect(error.message).toBe(`patch verification failed: Failed to find expected lines in a.txt:\nNAME=x${word}y\n${key}`);
      // One line of a longer value.
      await oc["execute.before"]!({ ...call, input: { patchText: `*** Begin Patch\n${key}` } });
      const one = new Error(`Invalid hunk at line 2: '${lines[1]}' is not a valid hunk header`);
      await oc["execute.after"]!({ ...call, status: "error", input, error: one });
      expect(one.message).not.toContain(lines[1]);
      // Another call's error is none of its business.
      const other = new Error("no tiger-maple here");
      await oc["execute.after"]!({ ...call, id: "call_other", status: "error", input: {}, error: other });
      expect(other.message).toBe("no tiger-maple here");
    }
    delete process.env.SECRETGATE_DISABLE;
  });

  it("history: malformed or unscannable messages resolve, what cannot be scanned withheld", async () => {
    const frozen = Object.freeze({ type: "text", text: "frozen" });
    const events: unknown[] = [
      undefined,
      null,
      {},
      { messages: "nope" },
      { messages: [null, 5, { content: "x" }, { role: "user", content: [null, 5, frozen, { type: "file", url: 7 }] }] },
      {
        sessionID: "oc-never",
        messages: [
          {
            role: "user",
            content: [
              { type: "text", text: `token ${FAKE.githubPat}` },
              { type: "file", url: `data:text/plain;base64,${Buffer.from(`K=${FAKE.awsKeyId}`).toString("base64")}` },
            ],
          },
          {
            role: "tool",
            content: [{ type: "tool-result", toolCallId: "t1", toolName: "shell", output: { type: "text", value: `${FAKE.githubPat}\n${big}` } }],
          },
          { role: "assistant", content: [{ type: "tool-call", toolCallId: "t2", toolName: "shell", input: { command: `echo ${FAKE.githubPat}` } }] },
        ],
      },
    ];
    for (const event of events) {
      await expect(oc.context!(event), JSON.stringify(event)?.slice(0, 80)).resolves.toBeUndefined();
      leaks(event, "history");
    }
  });

  it("idle: the hook returns at once, the history pass only scheduled (OpenCode's session loop waits for it)", async () => {
    const idle = oc["experimental.idle"]! as (event: unknown) => unknown;
    for (const event of [undefined, null, {}, { sessionID: "oc-never", background: [] }]) {
      const t0 = performance.now();
      const returned = idle(event);
      expect(returned, JSON.stringify(event)).toBeUndefined();
      expect(performance.now() - t0).toBeLessThan(1_000);
    }
  });
});

describe("a vault that cannot be read (round-3 review)", () => {
  // A vault from another machine, or a restored home: its key is not here.
  beforeEach(() => {
    writeFileSync(join(home, "vault.json"), JSON.stringify({ version: 2, ciphertext: Buffer.from("x".repeat(64)).toString("base64") }));
  });

  it("masks the prompt's secret with a marker, and keeps the request", async () => {
    const text = `please refactor src/deploy.ts so the retry loop backs off exponentially; the key is ${FAKE.awsKeyId}`;
    const out = (await sendPrompt(text)).text as string;
    expect(out).not.toContain(FAKE.awsKeyId);
    expect(out).toContain("[secretgate:masked]");
    expect(out).toContain("please refactor src/deploy.ts so the retry loop backs off exponentially");
  });

  it("masks a tool output's secret with a marker, and keeps the rest of it", async () => {
    const result = shellResult(`HOME=/home/me\nAWS_ACCESS_KEY_ID=${FAKE.awsKeyId}\nPATH=/usr/bin\n`);
    await runAfter("shell", { command: "env" }, result);
    expect(JSON.stringify(result)).not.toContain(FAKE.awsKeyId);
    expect(result.content[0].text).toContain("[secretgate:masked]");
    expect(result.content[0].text).toContain("HOME=/home/me");
    expect(result.content[0].text).toContain("PATH=/usr/bin");
  });
});

describe("sensitive copies (round-3 review)", () => {
  const proj = () => {
    const dir = realpathSync(mkdtempSync(join(home, "proj-")));
    writeFileSync(join(dir, ".env"), "DB_PASSWORD=hunter2prod\n");
    return dir;
  };

  it("a `cp .env notes.txt` keeps the copy masked when it is read later", async () => {
    const dir = proj();
    const local = await openCodeHooks(dir);
    await local["execute.before"]!({ tool: "shell", sessionID: "oc1", id: "c1", input: { command: "cp .env notes.txt" } });
    writeFileSync(join(dir, "notes.txt"), "DB_PASSWORD=hunter2prod\n");
    const input = { filePath: join(dir, "notes.txt") };
    await local["execute.before"]!({ tool: "read", sessionID: "oc1", id: "c2", input });
    const result = shellResult("DB_PASSWORD=hunter2prod\n");
    await local["execute.after"]!({ tool: "read", sessionID: "oc1", id: "c2", status: "completed", input, result });
    expect(JSON.stringify(result)).not.toContain("hunter2prod");
  });

  it("a write that restores sensitive-mode placeholders makes its file a copy", async () => {
    const dir = proj();
    const local = await openCodeHooks(dir);
    const env = { filePath: join(dir, ".env") };
    await local["execute.before"]!({ tool: "read", sessionID: "oc1", id: "w0", input: env });
    const read = shellResult("DB_PASSWORD=hunter2prod\n");
    await local["execute.after"]!({ tool: "read", sessionID: "oc1", id: "w0", status: "completed", input: env, result: read });
    const placeholder = /SECRETGATE_[0-9a-f]{12,16}/.exec(read.content[0].text)![0];
    const write = { filePath: join(dir, "config.yml"), content: `password: ${placeholder}\n` };
    await local["execute.before"]!({ tool: "write", sessionID: "oc1", id: "w1", input: write });
    expect(write.content).toBe("password: hunter2prod\n");
    writeFileSync(join(dir, "config.yml"), write.content);
    // A plain-word value no known-value pass looks for: only the copy's tracking masks it.
    const input = { filePath: join(dir, "config.yml") };
    await local["execute.before"]!({ tool: "read", sessionID: "oc1", id: "w2", input });
    const result = shellResult("password: hunter\n");
    await local["execute.after"]!({ tool: "read", sessionID: "oc1", id: "w2", status: "completed", input, result });
    expect(JSON.stringify(result)).not.toContain("hunter\\n");
    expect(result.content[0].text).toMatch(/^password: SECRETGATE_/);
  });
});
