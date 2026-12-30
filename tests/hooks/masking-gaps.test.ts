import { mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { handleClaudeCode } from "../../src/hooks/claude-code.js";
import { decisionsDir } from "../../src/hooks/tool-decisions.js";
import { maskSensitiveText } from "../../src/redact.js";
import { promptMentions, replaceMentions } from "../../src/scope.js";
import { Vault } from "../../src/vault/vault.js";
import { FAKE } from "../fixtures/fake-tokens.js";
import { medianCpuMs } from "../timing.js";

// A value no rule knows: only what comes from a sensitive file is masked.
const VALUE = "Blu3Moon9xyz";
let home: string;
let proj: string;

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "secretgate-gaps-"));
  proj = realpathSync(mkdtempSync(join(tmpdir(), "secretgate-gaps-proj-")));
  mkdirSync(join(proj, ".git"));
  mkdirSync(join(proj, "app", "deep"), { recursive: true });
  writeFileSync(join(proj, ".env"), `DB_PASSWORD=${VALUE}\n`);
  writeFileSync(join(proj, "app", "deep", ".env"), `DB_PASSWORD=${VALUE}\n`);
  writeFileSync(join(proj, "notes.txt"), "nothing here\n");
  process.env.SECRETGATE_HOME = home;
});

afterEach(() => {
  delete process.env.SECRETGATE_HOME;
  rmSync(home, { recursive: true, force: true });
  rmSync(proj, { recursive: true, force: true });
});

const event = (fields: Record<string, unknown>) => JSON.stringify({ session_id: "gaps", cwd: proj, ...fields });
const submit = async (prompt: string) => {
  const { stdout } = await handleClaudeCode("user-prompt-submit", event({ prompt }));
  return stdout ? JSON.parse(stdout) : {};
};
const pre = (tool_name: string, tool_input: unknown, tool_use_id = "t1") => handleClaudeCode("pre-tool-use", event({ tool_name, tool_input, tool_use_id }));
const post = async (tool_name: string, tool_input: unknown, tool_response: unknown, tool_use_id = "t1") =>
  (await handleClaudeCode("post-tool-use", event({ tool_name, tool_input, tool_response, tool_use_id }))).stdout;
const shellOutput = (stdout: string) => ({ stdout, stderr: "", interrupted: false, isImage: false });

describe("an @mention among other marks", () => {
  it.each([
    "what is in @.env?",
    "why @.env?!",
    "fix [@.env]",
    "see {@.env}",
    "\u306f\u3044\u3002@.env",
    "\u770b\u770b @.env\u3002\u8c22\u8c22",
    'read @".env"?',
  ])("%s: the file is masked, and its name leaves the copy", async (prompt) => {
    const out = await submit(prompt);
    expect(out.decision).toBe("block");
    expect(out.reason).toContain("'.env' (a sensitive file");
    expect(out.reason).not.toContain(VALUE);
    expect(out.reason).not.toContain("@.env ");
  });

  it("a name that ends with such a mark is the file of that name", () => {
    writeFileSync(join(proj, "really?"), "");
    expect(promptMentions("open @really?", proj).map((m) => m.raw)).toEqual(["really?"]);
    expect(replaceMentions("open @really? now", new Map([["really?", "X"]]), proj)).toBe("open X now");
    expect(replaceMentions("open @.env.local and @.env?", new Map([[".env", "X"]]), proj)).toBe("open @.env.local and X?");
  });

  it("an address or a handle is still prose", async () => {
    expect(await submit("ask me@.env.example.com or @team!")).toEqual({});
  });
});

describe("a mentioned file too large to be read whole", () => {
  const filler = "all is well on this line\n".repeat(110_000);

  it("is held back when the part that is read holds a secret", async () => {
    writeFileSync(join(proj, "big.log"), `token ${FAKE.githubPat}\n${filler}`);
    const out = await submit("see @big.log");
    expect(out.decision).toBe("block");
    expect(out.reason).not.toContain(FAKE.githubPat);
  });

  it("goes when none is found, and the user is told", async () => {
    writeFileSync(join(proj, "big.log"), filler);
    const out = await submit("see @big.log");
    expect(out.decision).toBeUndefined();
    expect(out.systemMessage).toMatch(/@big\.log could not be scanned to the end/);
    expect((await submit("see @notes.txt")).systemMessage).toBeUndefined();
  });
});

describe("shell commands that read a sensitive file in a roundabout way", () => {
  it.each([
    "cat **/.env",
    "rg DB -g '.env*'",
    "rg --hidden --no-ignore-vcs DB",
    "git commit -m \"$(cat <<'EOF'\nfix: don't crash\nEOF\n)\" && cat .env",
    "# don't stop here\ncat .env",
    'KEY="${KEY:-$(grep DB .env)}"; echo "$KEY"',
    "echo DB | xargs -I{} grep {} .env",
    "setsid cat .env",
    "gtimeout 5 cat .env",
    "ghead -1 .env",
    "find . -name '.env' -exec sh -c 'cat \"$1\"' _ {} \\;",
    "zcat .env",
    "function show { cat .env; }; show",
  ])("%s", async (command) => {
    await pre("Bash", { command });
    const out = await post("Bash", { command }, shellOutput(`DB_PASSWORD=${VALUE}`));
    expect(out).toContain("SECRETGATE_");
    expect(out).not.toContain(VALUE);
  });

  it("leaves the output of a command that reads none alone", async () => {
    for (const command of ["cat **/notes.txt", "git commit -m \"$(cat <<'EOF'\nfix: don't crash\nEOF\n)\" && cat notes.txt", "rg x -g '*.txt'"]) {
      await pre("Bash", { command });
      expect(await post("Bash", { command }, shellOutput(`DB_PASSWORD=${VALUE}`)), command).toBe("");
    }
  });

  it("reads secretgate's vault: withheld, whatever is read before it", async () => {
    const command = `cat .env ${join(home, "vault.key")}`;
    await pre("Bash", { command });
    const out = await post("Bash", { command }, shellOutput("k"));
    expect(out).toContain("secretgate withheld this tool output");
  });

  it("answers in time for a command that changes directory over and over", async () => {
    const command = `${"cd x || true; ".repeat(40)}cat .env`;
    const start = performance.now();
    await pre("Bash", { command });
    expect(performance.now() - start).toBeLessThan(8000);
    expect(await post("Bash", { command }, shellOutput(`DB_PASSWORD=${VALUE}`))).not.toContain(VALUE);
  });
});

describe("a call whose check before it ran left nothing", () => {
  it("is checked again when its output comes", async () => {
    for (const [tool, input, response] of [
      ["Bash", { command: "cat .env" }, shellOutput(`DB_PASSWORD=${VALUE}`)],
      ["Read", { file_path: ".env" }, { type: "text", file: { filePath: ".env", content: `DB_PASSWORD=${VALUE}` } }],
    ] as const) {
      const out = await post(tool, input, response);
      expect(out, tool).toContain("SECRETGATE_");
      expect(out, tool).not.toContain(VALUE);
    }
  });

  it("is not when it was checked and found harmless, even from another directory", async () => {
    // `cd ..` moved the session: read from there, the command would reach the .env of the project.
    const command = "cd .. && rg --hidden x deep";
    const input = { tool_name: "Bash", tool_input: { command }, tool_use_id: "moved", session_id: "gaps" };
    await handleClaudeCode("pre-tool-use", JSON.stringify({ ...input, cwd: join(home) }));
    const r = await handleClaudeCode("post-tool-use", JSON.stringify({ ...input, cwd: join(proj, "app", "deep"), tool_response: shellOutput("PORT=5432") }));
    expect(r.stdout).toBe("");
    expect(readdirSync(decisionsDir()).filter((name) => name.endsWith(".json"))).toEqual([]);
  });

  it("a write is left alone: its output is what the agent wrote", async () => {
    expect(await post("Write", { file_path: ".env", content: "A=1" }, { type: "create", filePath: ".env", content: "A=1" })).toBe("");
  });
});

describe("a withheld output that is not text", () => {
  it("an MCP tool's image and audio go with the rest", async () => {
    writeFileSync(join(proj, ".secretgate.json"), JSON.stringify({ scope: { allow: ["app/**"] } }));
    const data = Buffer.from("not really a picture").toString("base64");
    const input = { path: "notes.txt" };
    await pre("mcp__fs__read_media", input);
    for (const response of [
      [
        { type: "image", data, mimeType: "image/png" },
        { type: "audio", data, mimeType: "audio/wav" },
      ],
      { content: [{ type: "image", source: { type: "base64", media_type: "image/png", data } }] },
      { content: [{ type: "resource", resource: { uri: "file:///x", blob: data } }] },
    ]) {
      await pre("mcp__fs__read_media", input);
      const out = await post("mcp__fs__read_media", input, response);
      expect(out).toContain("secretgate withheld this tool output");
      expect(out).not.toContain(data);
    }
  });
});

describe("a long line of a sensitive file", () => {
  it("is masked in time that grows with its length", () => {
    const vault = new Vault();
    const line = (n: number) => `${"a.".repeat(n)}\nDB_PASSWORD=${VALUE}\n`;
    const small = medianCpuMs(() => maskSensitiveText(line(2000), vault, "test", { allowlist: {} }, performance.now() + 60_000), 3);
    const large = medianCpuMs(() => maskSensitiveText(line(16_000), vault, "test", { allowlist: {} }, performance.now() + 60_000), 3);
    // 8 times the line: 64 times the work when it was quadratic.
    expect(large).toBeLessThan(Math.max(small, 2) * 24);
    expect(maskSensitiveText(line(16_000), vault, "test", { allowlist: {} }, performance.now() + 60_000)).not.toContain(VALUE);
  });
});
