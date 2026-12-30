import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { handleClaudeCode } from "../../src/hooks/claude-code.js";
import { handleCodex } from "../../src/hooks/codex.js";
import { writeAllow } from "../../src/install/allow-store.js";
import { StreamMasker } from "../../src/mask-stream.js";
import { scrubFile } from "../../src/history/scrub.js";
import { knownSensitiveValues } from "../../src/redact.js";
import { sha256 } from "../../src/engine/allowlist.js";
import { Vault } from "../../src/vault/vault.js";
import { FAKE } from "../fixtures/fake-tokens.js";
import { openCodeHooks } from "../fixtures/opencode-context.js";

// A sensitive file's value stays that file's whichever rule names it first:
// printed later without its key, where no rule finds it, it is masked as any
// other value of the file is.

let home: string;
let proj: string;
const handlers = { "Claude Code": handleClaudeCode, Codex: handleCodex };

// Found by a rule only next to the name of what they open.
const VALUES: Array<[rule: string, key: string, value: string]> = [
  ["generic-api-key", "DB_PASSWORD", FAKE.genericSecret],
  ["heroku-api-key", "HEROKU_API_KEY", "3f8a1c5e-" + "7b2d-4e9f-a6c1-" + "d05b8e2f7a94"],
  ["datadog-access-token", "DATADOG_API_KEY", "q7w2e9r4t1" + "y6u3i8o5p0" + "a1s2d3f4g5" + "h6j7k8l9z0"],
  ["fastly-api-token", "FASTLY_API_TOKEN", "nV4bX9cQ2m" + "K7zL1pW8sD" + "3fG6hJ0tRy" + "Aa"],
];
const ENV = VALUES.map(([, key, value]) => `${key}=${value}\n`).join("");

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "secretgate-origin-"));
  proj = realpathSync(mkdtempSync(join(tmpdir(), "secretgate-origin-proj-")));
  mkdirSync(join(proj, ".git"));
  writeFileSync(join(proj, ".env"), ENV);
  process.env.SECRETGATE_HOME = home;
});

afterEach(() => {
  delete process.env.SECRETGATE_HOME;
  rmSync(home, { recursive: true, force: true });
  rmSync(proj, { recursive: true, force: true });
});

const ev = (fields: Record<string, unknown>) => JSON.stringify({ session_id: "so", cwd: proj, transcript_path: join(home, "t.jsonl"), ...fields });
let calls = 0;
/** What a command printed, as the model gets it. */
async function shell(command: string, stdout: string, handle: typeof handleClaudeCode = handleClaudeCode): Promise<string> {
  const call = { tool_name: "Bash", tool_use_id: `so${calls++}`, tool_input: { command } };
  await handle("pre-tool-use", ev({ hook_event_name: "PreToolUse", ...call }));
  const r = await handle("post-tool-use", ev({ hook_event_name: "PostToolUse", ...call, tool_response: { stdout, stderr: "", interrupted: false } }));
  return r.stdout === "" ? stdout : r.stdout;
}
const rulesOf = () => new Map(new Vault().entries().map((e) => [e.secret, e.ruleId]));

describe("a sensitive file's value a rule names", () => {
  for (const [name, handle] of Object.entries(handlers))
    it(`is masked when it is printed alone later (${name})`, async () => {
      expect(await shell("cat .env", ENV, handle)).not.toMatch(new RegExp(VALUES.map((v) => v[2]).join("|")));
      const rules = rulesOf();
      for (const [rule, , value] of VALUES) {
        expect(rules.get(value)).toBe(rule);
        const out = await shell("cat notes.txt", `it is ${value} now\n`, handle);
        expect(out, rule).not.toContain(value);
        expect(out, rule).toMatch(/it is SECRETGATE_[0-9a-f]{12,16} now/);
      }
    });

  it("is masked in a prompt and in the file it mentions", async () => {
    await shell("cat .env", ENV);
    const value = FAKE.genericSecret;
    writeFileSync(join(proj, "notes.txt"), `it is ${value}\n`);
    for (const prompt of [`login fails with ${value} here`, "look at @notes.txt"]) {
      const r = await handleClaudeCode("user-prompt-submit", ev({ hook_event_name: "UserPromptSubmit", prompt }));
      expect(JSON.parse(r.stdout), prompt).toMatchObject({ decision: "block" });
      expect(r.stdout, prompt).not.toContain(value);
    }
  });

  it("is masked by OpenCode's plugin, in an output and in a prompt", async () => {
    const oc = await openCodeHooks(proj);
    const run = async (id: string, command: string, text: string) => {
      const input = { command };
      const result = { output: { exit: 0, output: text }, content: [{ type: "text", text }], metadata: { exit: 0 } };
      await oc["execute.before"]!({ tool: "shell", sessionID: "so", id, input });
      await oc["execute.after"]!({ tool: "shell", sessionID: "so", id, status: "completed", input, result });
      return JSON.stringify(result);
    };
    await run("a", "cat .env", ENV);
    const prompt = { text: `login fails with ${FAKE.genericSecret} here`, files: [] };
    await oc.prompt!({ sessionID: "so", prompt });
    expect(prompt.text).toMatch(/^login fails with SECRETGATE_[0-9a-f]{12,16} here/);
    for (const [rule, , value] of VALUES) expect(await run(rule, "cat notes.txt", `it is ${value} now\n`), rule).not.toContain(value);
  });

  it("is noted when the call's own shell masks the file, in one write or cut by a pause", () => {
    for (const pieces of [[ENV], [ENV.slice(0, 24), ENV.slice(24)]]) {
      const vault = new Vault(mkdtempSync(join(home, "v-")));
      const m = new StreamMasker({ vault, source: "test", mode: "sensitive", write: () => {} });
      for (const piece of pieces) {
        m.push(piece);
        m.flush(false, true);
      }
      m.end();
      expect(knownSensitiveValues(vault).map((v) => v.secret)).toContain(FAKE.genericSecret);
    }
  });

  it("is noted when it was masked before the file was read, under a name of its own or not", async () => {
    const value = FAKE.genericSecret;
    // As an earlier version left it: the rule's name, and nothing of the file.
    await shell("make config", `api_key = "${value}"\n`);
    expect(knownSensitiveValues(new Vault())).toEqual([]);
    expect(await shell("cat notes.txt", `it is ${value} now\n`)).toContain(value);
    // The file shows it where the rule does not find it.
    await shell("cat .env", `${value}\n`);
    expect(rulesOf().get(value)).not.toBe("sensitive-file");
    expect(await shell("cat notes.txt", `it is ${value} now\n`)).not.toContain(value);
  });

  it("keeps where it stood alone, whichever came first", () => {
    const vault = new Vault();
    const entry = () => vault.entries().find((e) => e.secret === "x9-tiger");
    const note = (alone?: true) => vault.noteSensitive([{ secret: "x9-tiger", ruleId: "sensitive-file", source: "test", alone }]);
    vault.recordSecret("x9-tiger", "generic-api-key", "test");
    expect(entry()).toMatchObject({ sensitive: false, alone: false });
    note();
    expect(entry()).toMatchObject({ ruleId: "generic-api-key", sensitive: true, alone: false });
    note(true);
    expect(entry()).toMatchObject({ ruleId: "generic-api-key", sensitive: true, alone: true });
    // Nothing new to say, nothing written.
    const written = statSync(join(home, "vault.json")).ino;
    note(true);
    note();
    expect(statSync(join(home, "vault.json")).ino).toBe(written);
    expect(vault.entries()).toHaveLength(1);
  });

  it("is masked whole and in part, however the rule cut it", async () => {
    const [quoted, inUrl] = ["G5p1o4xa3" + "DSdft", "nV4bX9cQ2m" + "K7zL1pW8sD"];
    const url = `postgres://app:${inUrl}@db.internal:5432/app`;
    await shell("cat .env", `ADMIN_PASSWORD="${quoted}"\nDATABASE_URL=${url}\n`);
    // One rule takes the quotes for a part of the value.
    expect([...rulesOf().keys()]).toContain(`"${quoted}"`);
    for (const value of [quoted, url, inUrl]) {
      const out = await shell("cat notes.txt", `it is ${value} now\n`);
      expect(out, value).toMatch(/it is SECRETGATE_[0-9a-f]{12,16} now/);
    }
  });

  it("is masked in the transcript wherever it stands, whole and in part", async () => {
    const [quoted, inUrl] = ["G5p1o4xa3" + "DSdft", "nV4bX9cQ2m" + "K7zL1pW8sD"];
    const url = `postgres://app:${inUrl}@db.internal:5432/app`;
    await shell("cat .env", `ADMIN_PASSWORD="${quoted}"\nDATABASE_URL=${url}\n${ENV}`);
    const file = join(home, "t.jsonl");
    const values = [quoted, url, inUrl, ...VALUES.map((v) => v[2])];
    writeFileSync(file, values.map((v) => `${JSON.stringify({ type: "user", message: { role: "user", content: `it is ${v} now` } })}\n`).join(""));
    scrubFile(file, new Vault());
    const got = readFileSync(file, "utf8");
    for (const value of values) expect(got).not.toContain(value);
  });

  it("makes a write that puts the file back under another name a copy of it", async () => {
    const read = await shell("cat .env", ENV);
    const content = VALUES.map(([, key], i) => `${key}=${read.match(/SECRETGATE_[0-9a-f]{12,16}/g)![i]}\n`).join("");
    const file_path = join(proj, "settings.txt");
    await handleClaudeCode("pre-tool-use", ev({ hook_event_name: "PreToolUse", tool_name: "Write", tool_use_id: "w", tool_input: { file_path, content } }));
    writeFileSync(file_path, ENV);
    expect(await shell("cat settings.txt", "PLAIN_WORD=postgres\n")).toContain("PLAIN_WORD=SECRETGATE_");
  });
});

describe("what is not a sensitive file's", () => {
  it("a value a rule found anywhere else is still masked where a rule finds it, and nowhere else", async () => {
    const value = FAKE.genericSecret;
    expect(await shell("cat app.js", `const api_key = "${value}";\n`)).not.toContain(value);
    expect(await shell("git log", `fix ${value} at last\n`)).toContain(value);
  });

  it("ordinary text of the file stays readable, whatever rule names it", async () => {
    const vault = new Vault();
    const words = ["eu-west-1", "v20.11.0", "gpt-4o-2024-08-06", "my-app-server", "/var/run/app-1"];
    for (const ruleId of ["generic-api-key", "sensitive-file"]) vault.recordSecrets(words.map((secret) => ({ secret, ruleId, source: "test" })));
    const text = `${words.join(" ")}\n`;
    expect(await shell("cat notes.txt", text)).toBe(text);
  });

  it("a value the user allowed goes back to being readable outside the file", async () => {
    await shell("cat .env", ENV);
    writeAllow({ sha256: [sha256(FAKE.genericSecret)] });
    await shell("cat .env", ENV);
    expect(await shell("cat notes.txt", `it is ${FAKE.genericSecret} now\n`)).toContain(FAKE.genericSecret);
    expect(await shell("cat notes.txt", `it is ${VALUES[1]![2]} now\n`)).not.toContain(VALUES[1]![2]);
  });
});

describe("what a sensitive file holds beside its secrets", () => {
  const lines = { APP_VERSION: "1.2.3-beta.1+build.284", ENTRYPOINT: "src/v2/main.ts", CONFIG: "apps/web2/next.config.mjs" };

  it("stays readable elsewhere: a version, a file of the project", async () => {
    const text = Object.entries(lines).map(([key, value]) => `${key}=${value}\n`);
    expect(await shell("cat .env", text.join(""))).not.toContain("main.ts");
    for (const value of Object.values(lines)) expect(await shell("npm start", `    at main (${value}:42:13)\n`), value).toContain(value);
  });

  it("not a password that has a slash and a dot in it", async () => {
    const password = ["kT9x/", "Qz4mW8rL.", "ts"].join("");
    await shell("cat .env", `PASS=${password}\n`);
    expect(await shell("npm start", `using ${password}\n`)).not.toContain(password);
  });
});

describe("a file named after a sensitive one", () => {
  const read = async (name: string, text: string): Promise<string> => {
    writeFileSync(join(proj, name), text);
    const call = { tool_name: "Read", tool_use_id: `so${calls++}`, tool_input: { file_path: join(proj, name) } };
    await handleClaudeCode("pre-tool-use", ev({ hook_event_name: "PreToolUse", ...call }));
    const file = { filePath: join(proj, name), content: text, numLines: 1, startLine: 1, totalLines: 1 };
    return (await handleClaudeCode("post-tool-use", ev({ hook_event_name: "PostToolUse", ...call, tool_response: { type: "text", file } }))).stdout;
  };

  it("is ordinary when it is a template, a document or source code", async () => {
    for (const name of [".env.local.example", ".env.production.sample", ".env.development.template", ".env.test.dist"])
      expect(await read(name, "PORT=8080\n"), name).not.toContain("SECRETGATE_");
    for (const name of ["id_rsa.md", "id_ed25519.test.ts", "id_ecdsa_helpers.py"])
      expect(await read(name, "export const algorithm = parse(name)\n"), name).not.toContain("SECRETGATE_");
  });

  it("is masked otherwise", async () => {
    for (const name of [".env.local", ".env.example.local", ".env.sample.bak", "id_rsa", "id_rsa.bak", "id_ed25519_work", "id_rsa.old"])
      expect(await read(name, "PORT=8080\n"), name).toContain("SECRETGATE_");
  });
});
