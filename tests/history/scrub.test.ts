import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  appendFileSync,
  chmodSync,
  closeSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { BACKGROUND_SCRUB_BUDGET_MS, QUEUE_CAP, scrubHistoryAsync, scrubTargets } from "../../src/history/agents.js";
import { readScrubState, runStepsSliced, type ScrubOptions, type ScrubPhase, scrubFile, scrubFilesSteps } from "../../src/history/scrub.js";
import { maskSensitiveText, redactText, restorePlaceholders } from "../../src/redact.js";
import { childInvocation } from "../../src/self.js";
import { Vault } from "../../src/vault/vault.js";
import { FAKE } from "../fixtures/fake-tokens.js";
import { cpuMs } from "../timing.js";
import { scrubReferenceMs } from "./scrub-reference.js";

const SECRET = FAKE.githubPat;
const OTHER = FAKE.slackBotToken;
// High entropy, but not a secret on its own: only a key next to it makes it one.
const CONTEXTUAL = "Zq8vN3xLp2" + "Rt7Kw9Mb4Yc6Hd";

let dir: string;
let vault: Vault;
let opts: ScrubOptions;
let file: string;
let savedHome: string | undefined;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "secretgate-scrub-"));
  savedHome = process.env.SECRETGATE_HOME;
  process.env.SECRETGATE_HOME = join(dir, "state");
  // As `init` leaves it: a background pass never makes secretgate's home.
  mkdirSync(join(dir, "state"), { mode: 0o700 });
  vault = new Vault(join(dir, "state"));
  opts = { statePath: join(dir, "state", "scrub-state.json") };
  file = join(dir, "history.jsonl");
});

afterEach(() => {
  if (savedHome === undefined) delete process.env.SECRETGATE_HOME;
  else process.env.SECRETGATE_HOME = savedHome;
  rmSync(dir, { recursive: true, force: true });
});

const line = (text: string, extra: Record<string, unknown> = {}) => `${JSON.stringify({ session_id: "s1", ts: 1, text, ...extra })}\n`;
const read = () => readFileSync(file, "utf8");
const bytes = () => readFileSync(file);

// Every byte outside the secret spans is the one that was there before.
function sameOutside(before: Buffer, after: Buffer, secrets: string[]): void {
  expect(after.length).toBe(before.length);
  const mask = Buffer.from(before);
  for (const s of secrets) {
    const needle = Buffer.from(s);
    for (let at = mask.indexOf(needle); at !== -1; at = mask.indexOf(needle, at + 1)) mask.fill(0, at, at + needle.length);
  }
  for (let i = 0; i < before.length; i++) if (mask[i] !== 0) expect(after[i], `byte ${i}`).toBe(before[i]);
}

describe("in-place masking", () => {
  it("overwrites only the secret's bytes, with as many `*`", () => {
    const original = line(`deploy with ${SECRET} please`, { pasted: [{ text: `token ${OTHER}` }] });
    writeFileSync(file, original);
    const before = bytes();
    const r = scrubFile(file, vault, opts);
    expect(r).toMatchObject({ status: "scanned", lines: 1, secrets: 2, skipped: 0, partial: false });
    const out = read();
    expect(out).not.toContain(SECRET);
    expect(out).not.toContain(OTHER);
    sameOutside(before, bytes(), [SECRET, OTHER]);
    const record = JSON.parse(out);
    expect(record.text).toBe(`deploy with ${"*".repeat(SECRET.length)} please`);
    expect(record.pasted[0].text).toBe(`token ${"*".repeat(OTHER.length)}`);
  });

  it("leaves nothing in the history that restores to anything", () => {
    // A 40-byte token: a padded placeholder in its place once restored to 57 bytes.
    const token = FAKE.githubPat;
    expect(token.length).toBe(40);
    writeFileSync(file, line(`deploy with ${token} please`) + line(`and ${OTHER}`));
    scrubFile(file, vault, opts);
    const out = read();
    expect(vault.list().length).toBeGreaterThan(0);
    expect(out).not.toContain("SECRETGATE_");
    expect(restorePlaceholders(out, vault)).toEqual({ text: out, restored: 0 });
  });

  it("writes stars for a value shorter than a placeholder", () => {
    const short = "Pw9xK2mQ7z";
    vault.recordSecret(short, "test", "test");
    writeFileSync(file, line(`pw ${short} end`));
    expect(scrubFile(file, vault, opts).secrets).toBe(1);
    expect(JSON.parse(read()).text).toBe(`pw ${"*".repeat(short.length)} end`);
  });

  it("keeps the inode, the mode and the owner, and an O_APPEND writer's later write", () => {
    writeFileSync(file, line(`first ${SECRET}`));
    chmodSync(file, 0o640);
    const st = statSync(file);
    const writer = openSync(file, "a");
    try {
      expect(scrubFile(file, vault, opts).secrets).toBe(1);
      // The host appends through the descriptor it held across the pass.
      writeSync(writer, line("second, acknowledged"));
    } finally {
      closeSync(writer);
    }
    const after = statSync(file);
    expect([after.ino, after.dev, after.mode, after.uid, after.gid]).toEqual([st.ino, st.dev, st.mode, st.uid, st.gid]);
    const lines = read().split("\n").filter(Boolean);
    expect(lines).toHaveLength(2);
    expect(JSON.parse(lines[1]!).text).toBe("second, acknowledged");
    expect(read()).not.toContain(SECRET);
  });

  it("leaves a CRLF line with an invalid UTF-8 byte identical outside the secret", () => {
    const head = Buffer.from(`plain ${SECRET} and `);
    const before = Buffer.concat([head, Buffer.from([0xff, 0xfe]), Buffer.from(' tail\r\n{"text":"ok"}\r\n')]);
    writeFileSync(file, before);
    expect(scrubFile(file, vault, opts).secrets).toBe(1);
    const after = bytes();
    sameOutside(before, after, [SECRET]);
    expect(after.includes(Buffer.from([0xff, 0xfe]))).toBe(true);
    expect(after.includes(Buffer.from(SECRET))).toBe(false);
  });

  it("never reserializes: a 64-bit id and the record's layout survive", () => {
    const original = `{ "id": 9007199254740993,  "text": "use ${SECRET}" , "n": 1.50 }\n`;
    writeFileSync(file, original);
    scrubFile(file, vault, opts);
    expect(read()).toBe(`{ "id": 9007199254740993,  "text": "use ${"*".repeat(SECRET.length)}" , "n": 1.50 }\n`);
    sameOutside(Buffer.from(original), bytes(), [SECRET]);
  });

  it("finds a JSON-escaped copy of a value, and one written with \\u escapes", () => {
    const quoted = 'Qx7"mN3\\vL9pR2tK8wZ';
    const accented = "Kp4é" + "Wn8xR2mQ7vL3";
    vault.recordSecrets([
      { secret: quoted, ruleId: "test", source: "test" },
      { secret: accented, ruleId: "test", source: "test" },
    ]);
    const ascii = JSON.stringify(accented).replace("é", "\\u00e9");
    writeFileSync(file, `{"text":${JSON.stringify(`a ${quoted} b`)}}\n{"text":${ascii}}\n`);
    expect(scrubFile(file, vault, opts).secrets).toBe(2);
    const out = read();
    expect(out).not.toContain(JSON.stringify(quoted).slice(1, -1));
    expect(out).not.toContain(ascii.slice(1, -1));
    // Still one valid record per line.
    for (const l of out.split("\n").filter(Boolean)) expect(() => JSON.parse(l)).not.toThrow();
  });

  it("masks a JSON record only inside its string literals: a number stays valid JSON", () => {
    vault.recordSecret("12345678", "test", "test");
    const original = '{"id":12345678,"text":"fixture"}\n{"id": 12345678, "text": "pin 12345678 ok", "n": [12345678]}\n';
    writeFileSync(file, original);
    expect(scrubFile(file, vault, opts).secrets).toBe(1);
    const [first, second] = read().split("\n");
    expect(first).toBe('{"id":12345678,"text":"fixture"}');
    expect(JSON.parse(second!)).toEqual({ id: 12345678, text: "pin ******** ok", n: [12345678] });
  });

  it("never splits a JSON escape sequence", () => {
    // The value's bytes follow a backslash in the record: `\u00e9…` and `\n…`.
    const value = "u00e9Wn8xR2mQ7";
    const other = "nWn8xR2mQ7vL3k";
    vault.recordSecrets([
      { secret: value, ruleId: "test", source: "test" },
      { secret: other, ruleId: "test", source: "test" },
    ]);
    const original = '{"text":"Kp4\\u00e9Wn8xR2mQ7 ok"}\n{"text":"line\\nWn8xR2mQ7vL3k"}\n';
    writeFileSync(file, original);
    expect(scrubFile(file, vault, opts).secrets).toBe(0);
    expect(read()).toBe(original);
    for (const l of read().split("\n").filter(Boolean)) expect(() => JSON.parse(l)).not.toThrow();
  });

  it("masks a line that is not JSON as text", () => {
    vault.recordSecret("12345678", "test", "test");
    writeFileSync(file, "id 12345678 here\n");
    expect(scrubFile(file, vault, opts).secrets).toBe(1);
    expect(read()).toBe("id ******** here\n");
  });

  it("matches a value on the decoded JSON text, whatever escape spelling the writer used", () => {
    const accented = "café-test";
    const slashed = "a/b/c/d/e/f";
    const emoji = "key\u{1F600}x7Qm2";
    vault.recordSecrets([accented, slashed, emoji].map((secret) => ({ secret, ruleId: "test", source: "test" })));
    const records = [
      String.raw`{"text":"caf\u00E9-test"}`, // uppercase hex
      String.raw`{"text":"a\/b\/c\/d\/e\/f"}`, // escaped solidus
      String.raw`{"text":"key\uD83D\uDE00x7Qm2"}`, // a surrogate pair, uppercase
      String.raw`{"text":"key\ud83d\ude00x7Qm2 and caf\u00e9-test"}`,
    ];
    writeFileSync(file, `${records.join("\n")}\n`);
    expect(scrubFile(file, vault, opts).secrets).toBe(5);
    const out = read().split("\n").filter(Boolean);
    expect(out).toHaveLength(4);
    for (const l of out) {
      // Still valid JSON, and nothing recoverable once decoded.
      const text = JSON.parse(l).text as string;
      for (const v of [accented, slashed, emoji]) expect(text).not.toContain(v);
      expect(text).toMatch(/^[*]+( and [*]+)?$/);
    }
    // The masks cover whole escape sequences: as many stars as raw bytes.
    expect(out[0]).toBe(`{"text":"${"*".repeat(String.raw`caf\u00E9-test`.length)}"}`);
  });

  it("an unfinished record after leading whitespace is JSON: its numbers stay, only its closed strings are masked", () => {
    vault.recordSecret("12345678", "test", "test");
    const head = `${" ".repeat(64)}{"id":12345678,"text":"pin 12345678 ok","more":"1234`;
    writeFileSync(file, head);
    scrubFile(file, vault, opts);
    expect(read()).toBe(`${" ".repeat(64)}{"id":12345678,"text":"pin ******** ok","more":"1234`);
    // The host finishes the record: valid JSON, the number intact.
    appendFileSync(file, '5678"}\n');
    scrubFile(file, vault, opts);
    expect(JSON.parse(read())).toEqual({ id: 12345678, text: "pin ******** ok", more: "********" });
  });

  it("masks inside a record still being written only the literals it has closed", () => {
    vault.recordSecret(OTHER, "slack", "test");
    writeFileSync(file, `{"a":"${OTHER}","b":"${OTHER}`);
    expect(scrubFile(file, vault, opts).secrets).toBe(1);
    expect(read()).toBe(`{"a":"${"*".repeat(OTHER.length)}","b":"${OTHER}`);
  });
});

describe("ordinary values of a sensitive file", () => {
  // Sensitive mode records every value of the file, not only its secrets.
  const PROJECT = "/work/acme/storefront";
  const PASSWORD = "Tr0ub4dor" + "-x9Q";
  const ENV = [
    "NODE_ENV=production",
    "DB_USER=username",
    "ROLE=assistant",
    `APP_ROOT=${PROJECT}`,
    "LLM_MODEL=claude-opus-4-5-20251101",
    "RESULT_KIND=tool_result",
    "SESSION_COOKIE_NAME=sessionId",
    "RELEASED=2026-01-01",
    "DB_PASS=Wintergreen",
    `DB_PASSWORD=${PASSWORD}`,
  ];
  const record = (content: unknown, extra: Record<string, unknown> = {}) =>
    `${JSON.stringify({
      type: "assistant",
      cwd: PROJECT,
      sessionId: "s1",
      timestamp: "2026-01-01T10:00:00.000Z",
      message: { role: "assistant", model: "claude-opus-4-5-20251101", content },
      ...extra,
    })}\n`;
  beforeEach(() => {
    maskSensitiveText(`${ENV.join("\n")}\n`, vault, "test", {}, performance.now() + 5000);
    // The premise: they are all in the vault.
    const known = vault.secrets().map((e) => e.secret);
    for (const v of ["production", "username", "assistant", PROJECT, "sessionId", "Wintergreen", PASSWORD]) expect(known).toContain(v);
  });

  it("leaves a transcript's own structure and prose alone", () => {
    const original =
      record([{ type: "tool_result", content: "The production build is ready, ask for a username." }]) +
      record([{ type: "text", text: `see ${PROJECT}/src/index.ts` }], { parent: "sessionId" });
    writeFileSync(file, original);
    expect(scrubFile(file, vault, opts).secrets).toBe(0);
    expect(read()).toBe(original);
  });

  it("still leaves nothing of a raw copy of the file, quoted or not", () => {
    writeFileSync(file, record([{ type: "tool_result", content: ENV.join("\n") }]) + record([{ type: "text", text: 'const pass = "Wintergreen";' }]));
    scrubFile(file, vault, opts);
    const [copy, code] = read()
      .split("\n")
      .filter(Boolean)
      .map((l) => JSON.parse(l));
    for (const l of copy.message.content[0].content.split("\n")) expect(l).toMatch(/^[A-Z_]+=\*+$/);
    expect(code.message.content[0].text).toBe('const pass = "***********";');
    expect(copy).toMatchObject({ type: "assistant", cwd: PROJECT, message: { role: "assistant" } });
  });

  it("nor of a raw .netrc, whose values follow a word", () => {
    const netrc = "machine api.example.com login deployer password Wintergreen\nmachine b.example.com\n\tlogin\tdeployer\n\tpassword Wintergreen\n";
    maskSensitiveText(netrc, vault, "test", {}, performance.now() + 5000);
    writeFileSync(file, record([{ type: "tool_result", content: netrc }]) + record([{ type: "text", text: "the deployer signs in" }]));
    scrubFile(file, vault, opts);
    const [copy, prose] = read().split("\n");
    expect(copy).not.toMatch(/deployer|Wintergreen/);
    expect(copy).toContain("login ******** password ***********");
    expect(prose).toContain("the deployer signs in");
  });

  // A file that is just a password: no key, so nothing assigns it in a raw copy either.
  it("nor of a file that is a bare word, wherever a text shows it", () => {
    maskSensitiveText("     1\u2192correct-horse-battery\n", vault, "test", {}, performance.now() + 5000);
    maskSensitiveText("production\n/work/acme/storefront\n", vault, "test", {}, performance.now() + 5000);
    const lines = [
      record([{ type: "tool_result", content: "     1\u2192correct-horse-battery" }], { toolUseResult: { file: { content: "correct-horse-battery\n" } } }),
      record("so it is correct-horse-battery, then\ncorrect-horse-battery", { slug: "correct-horse-battery" }),
      record("the production build, in production/\nproduction\n     2\t/work/acme/storefront\n/work/acme/storefront/src"),
      "plain text: correct-horse-battery\n",
    ];
    writeFileSync(file, lines.join(""));
    scrubFile(file, vault, opts);
    const got = read().split("\n");
    const stars = "*".repeat("correct-horse-battery".length);
    expect(JSON.parse(got[0]!)).toMatchObject({
      type: "assistant",
      cwd: PROJECT,
      message: { role: "assistant", content: [{ content: `     1\u2192${stars}` }] },
      toolUseResult: { file: { content: `${stars}\n` } },
    });
    expect(JSON.parse(got[1]!)).toMatchObject({ slug: "correct-horse-battery", message: { content: `so it is ${stars}, then\n${stars}` } });
    // What a transcript is made of too goes on its own line only.
    expect(JSON.parse(got[2]!)).toMatchObject({
      cwd: PROJECT,
      message: { content: "the production build, in production/\n**********\n     2\t*********************\n/work/acme/storefront/src" },
    });
    expect(got[3]).toBe(`plain text: ${stars}`);
  });

  // `--resume` looks for the session of a directory, and shows its branch.
  it("but not in the directory or the branch the host notes of a session", () => {
    maskSensitiveText("     1\u2192correct-horse-battery\n", vault, "test", {}, performance.now() + 5000);
    maskSensitiveText("production\n", vault, "test", {}, performance.now() + 5000);
    const lines = [
      record("hello", { cwd: "/work/release-2-production", gitBranch: "deploy/release-2-production" }),
      record("hello", { cwd: "/work/correct-horse-battery/api", gitBranch: "fix/correct-horse-battery" }),
      `${JSON.stringify({ display: "hello", project: "/work/correct-horse-battery" })}\n`,
    ];
    writeFileSync(file, lines.join(""));
    expect(scrubFile(file, vault, opts).secrets).toBe(0);
    expect(read()).toBe(lines.join(""));
    // What a tool was given is a text like another.
    writeFileSync(file, record([{ type: "tool_use", input: { command: "login correct-horse-battery now" } }]));
    scrubFile(file, vault, opts);
    expect(read()).toContain(`login ${"*".repeat("correct-horse-battery".length)} now`);
  });

  // No key, and not alone on its line: an array's elements, or a JSON file that is one string.
  it("nor of a JSON file without keys, where a text lists its values", () => {
    const list = '["blueberry","dragonfly"]';
    const lines = '[\n  "blueberry",\n  "dragonfly"\n]\n';
    maskSensitiveText(list, vault, "test", {}, performance.now() + 5000);
    maskSensitiveText('"evergreens"\n', vault, "test", {}, performance.now() + 5000);
    maskSensitiveText('["production","username"]', vault, "test", {}, performance.now() + 5000);
    const numbered = lines
      .trimEnd()
      .split("\n")
      .map((l, i) => `     ${i + 1}\t${l}`)
      .join("\n");
    writeFileSync(
      file,
      record([{ type: "tool_result", content: list }], { toolUseResult: { stdout: lines } }) +
        record([{ type: "tool_result", content: numbered }]) +
        record('"evergreens"') +
        `${list}\n` +
        `log: ${list}\n` +
        // The words elsewhere, the host's own lists, and the words any list may hold.
        record('a blueberry pie, "blueberry" jam, "dragonfly", she said; f(blueberry)', { tools: ["blueberry", "dragonfly"] }) +
        record('envs: ["production","username"]'),
    );
    scrubFile(file, vault, opts);
    const got = read().split("\n");
    const nine = "*".repeat(9);
    expect(JSON.parse(got[0]!)).toMatchObject({
      type: "assistant",
      message: { content: [{ content: `["${nine}","${nine}"]` }] },
      toolUseResult: { stdout: `[\n  "${nine}",\n  "${nine}"\n]\n` },
    });
    expect(JSON.parse(got[1]!).message.content[0].content).toBe(`     1\t[\n     2\t  "${nine}",\n     3\t  "${nine}"\n     4\t]`);
    expect(JSON.parse(got[2]!).message.content).toBe(`"${"*".repeat(10)}"`);
    expect(got[3]).toBe(`["${nine}","${nine}"]`);
    expect(got[4]).toBe(`log: ["${nine}","${nine}"]`);
    expect(JSON.parse(got[5]!)).toMatchObject({
      message: { content: 'a blueberry pie, "blueberry" jam, "dragonfly", she said; f(blueberry)' },
      tools: ["blueberry", "dragonfly"],
    });
    expect(JSON.parse(got[6]!).message.content).toBe('envs: ["production","username"]');
  });

  // `grep -n -C1`, and a diff: what they put before a line is no part of it.
  it("nor of the lines a search or a diff shows, whatever stands before them", () => {
    maskSensitiveText('["blueberry","dragonfly"]', vault, "test", {}, performance.now() + 5000);
    maskSensitiveText("production\n", vault, "test", {}, performance.now() + 5000);
    maskSensitiveText("machine api.example.com login deployer password Wintergreen\n", vault, "test", {}, performance.now() + 5000);
    const nine = "*".repeat(9);
    const shown = (word: string, other: string, name: string, pass: string) => [
      `./credentials.json-1-[\n./credentials.json-2-  "${word}",\n./credentials.json:3:  "${other}"\n./credentials.json-4-]`,
      `logs/2026-12-23/list-7-  "${word}",\n12-  "${other}"\n12:  "${word}",\nlist.json-  "${word}",\nlist.json-["${word}","${other}"]`,
      `@@ -1,3 +1,3 @@\n [\n-  "${word}",\n+  "${other}",`,
      `etc/stage-2-${name}\n./env.txt:2:${name}\n2-${name}`,
      `.netrc-2-password ${pass}\n.netrc:2:password ${pass}\n-password ${pass}`,
    ];
    const copies = shown("blueberry", "dragonfly", "production", "Wintergreen");
    const prose = [
      'a pie-2-go "blueberry", they said\n- "blueberry"\nsee x.md-2-3 for "dragonfly", then',
      "web-2-production\nstage-production\nforgot-password Wintergreen",
    ];
    writeFileSync(file, copies.map((c) => record([{ type: "tool_result", content: c }])).join("") + copies[0] + "\n" + prose.map((p) => record(p)).join(""));
    scrubFile(file, vault, opts);
    const got = read().trimEnd().split("\n");
    const masked = shown(nine, nine, "*".repeat(10), "*".repeat(11));
    expect(got.slice(0, 5).map((l) => JSON.parse(l).message.content[0].content)).toEqual(masked);
    expect(got.slice(5, 9).join("\n")).toBe(masked[0]);
    expect(got.slice(9).map((l) => JSON.parse(l).message.content)).toEqual(prose);
  });

  it("masks a word recorded with its key once it is read alone, over the whole file again", () => {
    writeFileSync(file, record("Wintergreen"));
    expect(scrubFile(file, vault, opts).secrets).toBe(0);
    maskSensitiveText("Wintergreen\n", vault, "test", {}, performance.now() + 5000);
    expect(scrubFile(file, vault, opts).secrets).toBe(1);
    expect(read()).not.toContain("Wintergreen");
  });

  it("masks its secrets wherever they are", () => {
    writeFileSync(file, record([{ type: "text", text: `login refused for ${PASSWORD}` }]) + record(PASSWORD));
    expect(scrubFile(file, vault, opts).secrets).toBe(2);
    expect(read()).not.toContain(PASSWORD);
  });

  it("masks a word written back to a file everywhere, on the pass after it was restored", () => {
    writeFileSync(file, record([{ type: "text", text: "access denied for Wintergreen" }]));
    expect(scrubFile(file, vault, opts).secrets).toBe(0);
    const entry = vault.entries().find((e) => e.secret === "Wintergreen")!;
    vault.markRestored([entry.placeholder]);
    expect(scrubFile(file, vault, { ...opts, dryRun: true }).secrets).toBe(1);
    expect(scrubFile(file, vault, opts).secrets).toBe(1);
    expect(read()).not.toContain("Wintergreen");
  });

  it("masks one where a rule finds it, in that record only", () => {
    const url = "postgres://app:" + "assistant@db.internal/app";
    writeFileSync(file, record([{ type: "text", text: url }]) + record([{ type: "text", text: "the assistant" }]));
    const dry = scrubFile(file, vault, { ...opts, dryRun: true }).secrets;
    expect(scrubFile(file, vault, opts).secrets).toBe(dry);
    const [first, second] = read().split("\n");
    expect(first).not.toContain(":assistant@");
    expect(second).toBe(record([{ type: "text", text: "the assistant" }]).trimEnd());
  });
});

describe("placeholders", () => {
  it("masks a hex value after SECRETGATE_ when that is no complete placeholder", () => {
    vault.recordSecret("deadbeef", "test", "test");
    writeFileSync(file, line("see SECRETGATE_deadbeef now"));
    expect(scrubFile(file, vault, opts).secrets).toBe(1);
    expect(JSON.parse(read()).text).toBe("see SECRETGATE_******** now");
  });

  it("masks a hex value inside a 13-hex run, and one followed by more hex", () => {
    vault.recordSecret("0123abcd", "test", "test");
    writeFileSync(file, line("a SECRETGATE_0123abcd98765 b") + line("c SECRETGATE_0123abcd0123abcd01234 d"));
    expect(scrubFile(file, vault, opts).secrets).toBe(3);
    expect(read()).not.toContain("0123abcd");
  });

  it("leaves a complete 12- or 16-hex placeholder whole", () => {
    const placeholder = vault.recordSecret(SECRET, "github-pat", "test");
    const long = `SECRETGATE_${"0123456789abcdef"}`;
    writeFileSync(file, line(`x ${placeholder} y ${long} z`));
    const hex = placeholder.slice("SECRETGATE_".length, "SECRETGATE_".length + 9);
    vault.recordSecrets([
      { secret: hex, ruleId: "test", source: "test" },
      { secret: "456789abcdef", ruleId: "test", source: "test" },
    ]);
    expect(scrubFile(file, vault, opts).secrets).toBe(0);
    expect(read()).toContain(placeholder);
    expect(read()).toContain(long);
    expect(restorePlaceholders(read(), vault).text).toContain(SECRET);
  });
});

describe("occurrences by value", () => {
  it("masks a bare copy in the next record once a record gives it context", () => {
    writeFileSync(file, line(CONTEXTUAL) + line(`api_key = "${CONTEXTUAL}"`));
    scrubFile(file, vault, opts);
    expect(read()).not.toContain(CONTEXTUAL);
  });

  it("masks the copy an earlier pass left, when a later record gives it context", () => {
    writeFileSync(file, line(`see ${CONTEXTUAL} here`));
    expect(scrubFile(file, vault, opts).secrets).toBe(0);
    appendFileSync(file, line(`api_key: ${CONTEXTUAL}`));
    expect(scrubFile(file, vault, opts).secrets).toBe(2);
    expect(read()).not.toContain(CONTEXTUAL);
  });

  it("masks a copy embedded in a longer word", () => {
    writeFileSync(file, line(`token = "${CONTEXTUAL}" then prefix${CONTEXTUAL}suffix`));
    expect(scrubFile(file, vault, opts).secrets).toBe(2);
    expect(read()).not.toContain(CONTEXTUAL);
    expect(read()).toContain(`prefix${"*".repeat(CONTEXTUAL.length)}suffix`);
  });

  it("takes context from another field of the same record", () => {
    writeFileSync(file, `${JSON.stringify({ api_key: CONTEXTUAL, ts: 1 })}\n`);
    scrubFile(file, vault, opts);
    expect(read()).not.toContain(CONTEXTUAL);
  });
});

describe("incremental passes", () => {
  it("reads only what was appended, and nothing at all when nothing was", () => {
    writeFileSync(file, line("one") + line("two"));
    expect(scrubFile(file, vault, opts)).toMatchObject({ lines: 2, secrets: 0 });
    expect(scrubFile(file, vault, opts)).toMatchObject({ lines: 0, secrets: 0 });
    appendFileSync(file, line(`now ${SECRET}`));
    expect(scrubFile(file, vault, opts)).toMatchObject({ lines: 1, secrets: 1 });
    expect(scrubFile(file, vault, opts)).toMatchObject({ lines: 0, secrets: 0 });
  });

  it("reads a line still being written once it is complete, and masks its closed literals at once", () => {
    vault.recordSecret(OTHER, "slack", "test");
    writeFileSync(file, line("one"));
    appendFileSync(file, `{"text":"half ${OTHER} and ${SECRET.slice(0, 10)}`);
    // Its literal is still open: nothing in it is masked yet.
    expect(scrubFile(file, vault, opts)).toMatchObject({ lines: 1, secrets: 0 });
    appendFileSync(file, `${SECRET.slice(10)}"}\n`);
    expect(scrubFile(file, vault, opts)).toMatchObject({ lines: 1, secrets: 2 });
    expect(read()).not.toContain(SECRET);
    expect(read()).not.toContain(OTHER);
  });

  it("masks a value the prompt hook recorded, everywhere in the verified prefix", () => {
    writeFileSync(file, line(`see ${CONTEXTUAL}`) + line("other"));
    scrubFile(file, vault, opts);
    expect(read()).toContain(CONTEXTUAL);
    // The hook redacted a prompt with this value: the vault knows it now.
    vault.recordSecret(CONTEXTUAL, "generic-api-key", "prompt");
    expect(scrubFile(file, vault, opts)).toMatchObject({ lines: 0, secrets: 1 });
    expect(read()).not.toContain(CONTEXTUAL);
  });

  it("masks again in full a file rewritten from memory (OpenCode), past its first 4 KiB", () => {
    const prefix = line("p".repeat(4200));
    const raw = prefix + line(`deploy ${SECRET}`);
    writeFileSync(file, raw);
    scrubFile(file, vault, { ...opts, budgetMs: 2000 });
    expect(read()).not.toContain(SECRET);
    // OpenCode writes its whole in-memory list back, raw entries included, then the next prompt.
    writeFileSync(file, raw + line("one more prompt"));
    const r = scrubFile(file, vault, { ...opts, budgetMs: 2000 });
    expect(r.secrets).toBe(1);
    expect(read()).not.toContain(SECRET);
    expect(read().startsWith(prefix)).toBe(true);
  });

  it("starts over after a rotation or a truncation", () => {
    writeFileSync(file, line("one") + line("two") + line("three"));
    scrubFile(file, vault, opts);
    rmSync(file);
    writeFileSync(file, line(`rotated ${SECRET}`));
    expect(scrubFile(file, vault, opts)).toMatchObject({ lines: 1, secrets: 1 });
    writeFileSync(file, line(`short ${OTHER}`));
    expect(scrubFile(file, vault, opts)).toMatchObject({ secrets: 1 });
    expect(read()).not.toContain(OTHER);
  });

  it("finishes a single 2.48 MB record across budgeted passes, and in one background pass", () => {
    const filler = "lorem ipsum dolor api_key token sit amet ".repeat(60_000);
    const record = `${JSON.stringify({ text: `${filler.slice(0, 1_240_000)} ${SECRET} ${filler.slice(0, 1_240_000)}` })}\n`;
    expect(record.length).toBeGreaterThan(2_480_000);
    writeFileSync(file, record);
    // A budget far below the record's scan time still progresses, slice by
    // slice. In references of this runner's speed, so that each pass gets past
    // re-reading and verifying the record on a slow runner too: it takes 4 to
    // 5 passes, idle or under load, with or without coverage.
    const budgetMs = Math.round(scrubReferenceMs() + 10);
    let r = scrubFile(file, vault, { ...opts, budgetMs });
    expect(r.partial, `budget ${budgetMs} ms`).toBe(true);
    let passes = 1;
    while (r.partial && passes < 500) {
      r = scrubFile(file, vault, { ...opts, budgetMs });
      passes++;
    }
    expect(r.partial).toBe(false);
    expect(read()).not.toContain(SECRET);

    // The background pass, from scratch.
    writeFileSync(file, record);
    rmSync(join(dir, "state"), { recursive: true, force: true });
    // An empty home: a background pass never makes one.
    mkdirSync(join(dir, "state"), { mode: 0o700 });
    const out = scrubTargets([{ agent: "codex", path: file }], { budgetMs: BACKGROUND_SCRUB_BUDGET_MS });
    expect(out.results[0]).toMatchObject({ partial: false, secrets: 1 });
    expect(read()).not.toContain(SECRET);
    expect(read().length).toBe(record.length);
  });
});

describe("concurrency", () => {
  it("skips a span whose bytes changed under the pass (compare-and-swap)", () => {
    writeFileSync(file, line(`first ${SECRET}`) + line(`second ${SECRET}`));
    let n = 0;
    const r = scrubFile(file, vault, {
      ...opts,
      beforeWrite: () => {
        // The host edits the second occurrence in place before this pass reaches it.
        if (n++ === 0) {
          const fd = openSync(file, "r+");
          writeSync(fd, "X", read().lastIndexOf(SECRET));
          closeSync(fd);
        }
      },
    });
    expect(r).toMatchObject({ secrets: 1, skipped: 1 });
    expect(read()).toContain(`X${SECRET.slice(1)}`);
    // Nothing recorded as verified: the next pass looks again.
    expect(readScrubState(opts.statePath).files).toEqual({});
  });

  it("leaves no NUL hole when the host shrinks the file between the check and the write", () => {
    writeFileSync(file, line("p".repeat(120)) + line(`deploy ${SECRET}`));
    let n = 0;
    const r = scrubFile(file, vault, {
      ...opts,
      beforeWrite: ({ offset }) => {
        // The host rewrites its file in place, shorter than the span's offset.
        if (n++ === 0) {
          expect(offset).toBeGreaterThan(3);
          writeFileSync(file, "abc");
        }
      },
    });
    expect(bytes().includes(0)).toBe(false);
    expect(read()).toBe("abc");
    expect(r).toMatchObject({ status: "scanned", secrets: 0, skipped: 1 });
    expect(readScrubState(opts.statePath).files).toEqual({});
  });

  it("truncates only NULs it caused: NUL bytes the file already held before a final span stay", () => {
    // The value is known already; the line still being written ends the file.
    vault.recordSecret(SECRET, "github-pat", "test");
    const before = Buffer.concat([Buffer.from("x"), Buffer.alloc(10), Buffer.from(SECRET)]);
    writeFileSync(file, before);
    expect(scrubFile(file, vault, opts).secrets).toBe(1);
    expect(bytes()).toEqual(Buffer.concat([Buffer.from("x"), Buffer.alloc(10), Buffer.alloc(SECRET.length, "*")]));
  });

  it("loses and corrupts nothing when the file is rotated between the check and the write", () => {
    writeFileSync(file, line(`first ${SECRET}`) + line(`second ${OTHER}`));
    const fresh = line("new file, first line") + line(`new ${SECRET}`);
    let n = 0;
    const r = scrubFile(file, vault, {
      ...opts,
      beforeWrite: () => {
        if (n++ === 0) {
          renameSync(file, `${file}.1`);
          writeFileSync(file, fresh);
        }
      },
    });
    // The write in flight landed in the rotated file; the rest waits for the new one.
    expect(r.skipped).toBe(1);
    expect(read()).toBe(fresh);
    const rotated = readFileSync(`${file}.1`, "utf8");
    expect(rotated.split("\n").filter(Boolean)).toHaveLength(2);
    expect(rotated).not.toContain(SECRET);
    // The next pass masks the new file.
    scrubFile(file, vault, opts);
    expect(read()).not.toContain(SECRET);
    expect(read().length).toBe(fresh.length);
  });

  it("never duplicates a line when a second scrubber runs at the worst moment", () => {
    writeFileSync(file, line(`first ${SECRET}`) + line(`second ${OTHER}`));
    let n = 0;
    scrubFile(file, vault, {
      ...opts,
      beforeWrite: () => {
        if (n++ === 0) {
          appendFileSync(file, line("appended by the host"));
          scrubFile(file, vault, opts);
        }
      },
    });
    const lines = read().split("\n").filter(Boolean);
    expect(lines.map((l) => JSON.parse(l).text.split(" ")[0])).toEqual(["first", "second", "appended"]);
    expect(read()).not.toContain(SECRET);
    expect(read()).not.toContain(OTHER);
  });

  // The queue: a directory, one entry per history file, named after its path's hash.
  const scrubDir = () => join(dir, "state", "scrub");
  const queueDir = () => join(scrubDir(), "queue");
  const entries = () => (existsSync(queueDir()) ? readdirSync(queueDir()).filter((n) => /^[0-9a-f]{64}$/.test(n)) : []);
  const entryFor = (path: string) => join(queueDir(), createHash("sha256").update(path).digest("hex"));
  const holdLock = () => {
    mkdirSync(scrubDir(), { recursive: true });
    writeFileSync(join(scrubDir(), "lock"), "999999 held\n");
  };
  const profile = (name: string, text = `profile ${SECRET}`) => {
    const p = join(dir, name, "history.jsonl");
    mkdirSync(join(p, ".."), { recursive: true });
    writeFileSync(p, line(text));
    return p;
  };
  // An empty history file: the queue only takes one that is there.
  const empty = (...parts: string[]) => {
    const p = join(dir, ...parts, "history.jsonl");
    mkdirSync(join(p, ".."), { recursive: true });
    writeFileSync(p, "");
    return p;
  };

  it("serializes scrubbers: one holding the lock takes over the files of the next", () => {
    writeFileSync(file, line(`first ${SECRET}`));
    holdLock();
    expect(scrubTargets([{ agent: "codex", path: file }]).status).toBe("queued");
    expect(read()).toContain(SECRET);
    expect(entries()).toHaveLength(1);
    expect(readFileSync(entryFor(file), "utf8")).toBe(file);
    // The holder lets go; the next scrubber takes the queued file with its own.
    rmSync(join(scrubDir(), "lock"));
    const other = join(dir, "other.jsonl");
    writeFileSync(other, line(`x ${OTHER}`));
    const out = scrubTargets([{ agent: "claude-code", path: other }]);
    expect(out.results.map((r) => r.path).sort()).toEqual([file, other].sort());
    expect(read()).not.toContain(SECRET);
    expect(entries()).toEqual([]);
    expect(existsSync(join(scrubDir(), "lock"))).toBe(false);
  });

  it("takes over a stale lock", () => {
    writeFileSync(file, line(`first ${SECRET}`));
    holdLock();
    const old = new Date(Date.now() - 120_000);
    utimesSync(join(scrubDir(), "lock"), old, old);
    expect(scrubTargets([{ agent: "codex", path: file }]).status).toBe("done");
    expect(read()).not.toContain(SECRET);
  });

  it("never drops a file handed over during the holder's passes", () => {
    writeFileSync(file, line(`first ${SECRET}`));
    // One more profile handed over during each of the holder's passes.
    const profiles = Array.from({ length: 20 }, (_, i) => profile(`p${i}`));
    let handed = 0;
    const answers: string[] = [];
    const out = scrubTargets([{ agent: "codex", path: file }], {
      beforePass: () => {
        if (handed < profiles.length) answers.push(scrubTargets([{ agent: "codex", path: profiles[handed++]! }]).status);
      },
    });
    expect(out.status).toBe("done");
    expect(answers).toEqual(profiles.map(() => "queued"));
    for (const p of [file, ...profiles]) expect(readFileSync(p, "utf8"), p).not.toContain(SECRET);
    expect(entries()).toEqual([]);
  });

  it("takes a file submitted again while it was being scrubbed once more, and only then lets its entry go", () => {
    const p = profile("again", "first");
    holdLock();
    scrubTargets([{ agent: "codex", path: p }]);
    rmSync(join(scrubDir(), "lock"));
    let passes = 0;
    scrubTargets([], {
      beforePass: () => {
        if (passes++ > 0) return;
        // The host appends a raw prompt and asks again, while the holder works on that very file.
        appendFileSync(p, line(`later ${SECRET}`));
        expect(scrubTargets([{ agent: "codex", path: p }]).status).toBe("queued");
      },
    });
    expect(readFileSync(p, "utf8")).not.toContain(SECRET);
    // The entry read for the first pass was replaced meanwhile: it stayed, and a second pass took it.
    expect(passes).toBe(2);
    expect(entries()).toEqual([]);
  });

  it("stops after its time, and leaves what is still queued to the next scrubber", () => {
    writeFileSync(file, line(`first ${SECRET}`));
    let handed = 0;
    // A submission during every pass, forever: the holder stops at its time limit.
    const started = Date.now();
    scrubTargets([{ agent: "codex", path: file }], {
      holdMs: 300,
      beforePass: () => {
        scrubTargets([{ agent: "codex", path: profile(`q${handed++}`) }]);
      },
    });
    expect(Date.now() - started).toBeLessThan(5_000);
    const left = Array.from({ length: handed }, (_, i) => join(dir, `q${i}`, "history.jsonl")).filter((p) => readFileSync(p, "utf8").includes(SECRET));
    expect(left.length).toBeGreaterThan(0);
    for (const p of left) expect(readFileSync(entryFor(p), "utf8")).toBe(p);
    // The next scrubber takes them.
    scrubTargets([]);
    for (const p of left) expect(readFileSync(p, "utf8")).not.toContain(SECRET);
    expect(entries()).toEqual([]);
  });

  it("queues each path once, holds at most QUEUE_CAP entries, and still takes a new profile below the cap", () => {
    holdLock();
    const four = ["a", "b", "c", "d"].map((x) => ({ agent: "codex" as const, path: empty(x) }));
    for (let i = 0; i < 50; i++) expect(scrubTargets(four).status).toBe("queued");
    expect(entries()).toHaveLength(4);
    // Many distinct profiles, up to one below the cap.
    for (let i = 0; entries().length < QUEUE_CAP - 1; i++) scrubTargets([{ agent: "codex", path: empty("many", String(i)) }]);
    // A profile never seen before still gets its entry, and is drained.
    const custom = profile("custom");
    scrubTargets([{ agent: "codex", path: custom }]);
    expect(entries()).toHaveLength(QUEUE_CAP);
    // Past the cap a submission is dropped: the directory stays bounded.
    for (let i = 0; i < 100; i++) scrubTargets([{ agent: "codex", path: empty("over", String(i)) }]);
    expect(entries()).toHaveLength(QUEUE_CAP);
    expect(readdirSync(queueDir())).toHaveLength(QUEUE_CAP);
    rmSync(join(scrubDir(), "lock"));
    scrubTargets([]);
    expect(readFileSync(custom, "utf8")).not.toContain(SECRET);
    expect(entries()).toEqual([]);
  });

  it("picks up the entries a crashed holder left, whatever it was doing", () => {
    const p = profile("crashed");
    holdLock();
    scrubTargets([{ agent: "codex", path: p }]);
    // The holder dies: its lock goes stale, its entry and a half-written submission stay.
    const old = new Date(Date.now() - 120_000);
    utimesSync(join(scrubDir(), "lock"), old, old);
    const half = join(queueDir(), `.${"0".repeat(64)}.1.dead`);
    writeFileSync(half, "/x/history.jsonl");
    utimesSync(half, old, old);
    expect(scrubTargets([]).status).toBe("done");
    expect(readFileSync(p, "utf8")).not.toContain(SECRET);
    expect(readdirSync(queueDir())).toEqual([]);
  });

  it("drops an entry that is no history file, a link, or under another name, and never loops on one it cannot remove", () => {
    const elsewhere = join(dir, "notes.txt");
    writeFileSync(elsewhere, `kept ${SECRET}\n`);
    writeFileSync(file, line(`x ${SECRET}`));
    mkdirSync(queueDir(), { recursive: true });
    writeFileSync(entryFor(elsewhere), elsewhere);
    writeFileSync(entryFor(file), file);
    const misnamed = profile("misnamed");
    writeFileSync(join(queueDir(), "a".repeat(64)), misnamed);
    const linked = profile("linked");
    symlinkSync(misnamed, entryFor(linked));
    // A directory under an entry's name cannot be unlinked: it is skipped, not retried forever.
    mkdirSync(join(queueDir(), "b".repeat(64)));
    const started = Date.now();
    const out = scrubTargets([]);
    expect(Date.now() - started).toBeLessThan(5_000);
    expect(out.results.map((r) => r.path)).toEqual([file]);
    expect(readFileSync(elsewhere, "utf8")).toContain(SECRET);
    expect(readFileSync(misnamed, "utf8")).toContain(SECRET);
    expect(readFileSync(linked, "utf8")).toContain(SECRET);
    expect(readdirSync(queueDir())).toEqual(["b".repeat(64)]);
  });

  it("refuses a symlinked queue directory or lock, and never writes through it", () => {
    const victim = join(dir, "victim");
    mkdirSync(victim);
    writeFileSync(file, line(`x ${SECRET}`));
    mkdirSync(scrubDir(), { recursive: true });
    // A held lock: the submission goes to the queue, which leads elsewhere.
    holdLock();
    symlinkSync(victim, queueDir());
    expect(() => scrubTargets([{ agent: "codex", path: file }])).toThrow(/symlink/);
    expect(readdirSync(victim)).toEqual([]);
    rmSync(queueDir());
    // A lock that is a link, stale or not, is never taken over nor touched.
    rmSync(join(scrubDir(), "lock"));
    const target = join(dir, "victim.txt");
    writeFileSync(target, "untouched\n");
    symlinkSync(target, join(scrubDir(), "lock"));
    const old = new Date(Date.now() - 120_000);
    utimesSync(target, old, old);
    expect(() => scrubTargets([{ agent: "codex", path: file }])).toThrow(/symlink/);
    expect(readFileSync(target, "utf8")).toBe("untouched\n");
    expect(lstatSync(join(scrubDir(), "lock")).isSymbolicLink()).toBe(true);
    expect(read()).toContain(SECRET);
  });

  it("a dry run over four files predicts exactly what the next real pass masks", () => {
    // Context (`api_key:`) in one file only; the bare value in the three others.
    const files = ["a", "b", "c", "d"].map((x) => join(dir, x, "history.jsonl"));
    files.forEach((p, i) => {
      mkdirSync(join(p, ".."));
      writeFileSync(p, line(i === 3 ? `api_key: ${CONTEXTUAL}` : `see ${CONTEXTUAL} here`));
    });
    const targets = files.map((path) => ({ agent: "codex" as const, path }));
    const dry = scrubTargets(targets, { dryRun: true });
    const predicted = dry.results.reduce((n, r) => n + r.secrets, 0);
    for (const p of files) expect(readFileSync(p, "utf8")).toContain(CONTEXTUAL);
    const real = scrubTargets(targets);
    expect(real.results.reduce((n, r) => n + r.secrets, 0)).toBe(4);
    expect(predicted).toBe(4);
    for (const p of files) expect(readFileSync(p, "utf8")).not.toContain(CONTEXTUAL);
  });

  it("two scrubber processes at once: every line once, every secret masked", async () => {
    const lines = Array.from({ length: 200 }, (_, i) => line(i % 2 ? `n ${i} ${SECRET}` : `n ${i} ${OTHER}`)).join("");
    const codex = join(dir, "codex");
    mkdirSync(codex);
    const history = join(codex, "history.jsonl");
    writeFileSync(history, lines);
    const self = childInvocation();
    const env: NodeJS.ProcessEnv = { ...process.env, CODEX_HOME: codex, CLAUDE_CONFIG_DIR: join(dir, "claude"), XDG_STATE_HOME: join(dir, "xdg") };
    delete env.SECRETGATE_NO_HISTORY_SCRUB;
    const runOne = () =>
      new Promise<number>((resolve) => {
        const child = spawn(self.file, [...self.args, "scrub-history", "--background"], { env, stdio: "ignore" });
        child.on("exit", (code) => resolve(code ?? -1));
      });
    expect(await Promise.all([runOne(), runOne()])).toEqual([0, 0]);
    const out = readFileSync(history, "utf8");
    expect(out.length).toBe(lines.length);
    expect(
      out
        .split("\n")
        .filter(Boolean)
        .map((l) => JSON.parse(l).text.split(" ")[1]),
    ).toEqual(Array.from({ length: 200 }, (_, i) => String(i)));
    expect(out).not.toContain(SECRET);
    expect(out).not.toContain(OTHER);
  }, 60_000);
});

describe("files and results", () => {
  it("masks the file a symlink points to, and keeps the link", () => {
    const real = join(dir, "real.jsonl");
    writeFileSync(real, line(`x ${SECRET}`));
    symlinkSync(real, file);
    expect(scrubFile(file, vault, opts).secrets).toBe(1);
    expect(readFileSync(real, "utf8")).not.toContain(SECRET);
    expect(lstatSync(file).isSymbolicLink()).toBe(true);
    expect(readlinkSync(file)).toBe(real);
  });

  it("never puts a value in its result or its state, and keeps the state private", () => {
    writeFileSync(file, line(`x ${SECRET}`) + `raw ${OTHER}\n`);
    const r = scrubFile(file, vault, opts);
    expect(r.secrets).toBe(2);
    expect(JSON.stringify(r)).not.toContain(SECRET);
    const state = readFileSync(opts.statePath!, "utf8");
    expect(state).not.toContain(SECRET);
    expect(state).not.toContain(OTHER);
    expect(statSync(opts.statePath!).mode & 0o777).toBe(0o600);
  });

  it("counts without changing or recording anything in a dry run", () => {
    writeFileSync(file, line(`x ${SECRET}`) + line(CONTEXTUAL) + line(`api_key: ${CONTEXTUAL}`));
    const before = read();
    expect(scrubFile(file, vault, { ...opts, dryRun: true })).toMatchObject({ lines: 3, secrets: 3 });
    expect(read()).toBe(before);
    expect(vault.list()).toEqual([]);
    expect(readScrubState(opts.statePath).files).toEqual({});
  });

  // chmod 0400 does not stop root (a container): the case cannot be made there.
  it.skipIf(process.getuid?.() === 0)("reports a missing file, and an unwritable one as an error", () => {
    expect(scrubFile(join(dir, "nope.jsonl"), vault, opts).status).toBe("missing");
    writeFileSync(file, line(`x ${SECRET}`));
    chmodSync(file, 0o400);
    expect(scrubFile(file, vault, opts).status).toBe("error");
    expect(read()).toContain(SECRET);
  });

  it("leaves no file of its own next to the history", () => {
    writeFileSync(file, line(`x ${SECRET}`));
    scrubFile(file, vault, opts);
    expect(readdirSync(dir).sort()).toEqual(["history.jsonl", "state"]);
  });
});

describe("state cursors", () => {
  it("never trusts a detection cursor over bytes that changed: a same-length rewrite after masking ran out of time", () => {
    // A known value: masking has something to search for.
    vault.recordSecret(OTHER, "slack", "test");
    const safe = "x".repeat(SECRET.length);
    writeFileSync(file, line(safe));
    // Detection reaches the end; masking runs out of time before it starts.
    expect(scrubFile(file, vault, { ...opts, full: true, maskDeadline: performance.now() - 1 }).partial).toBe(true);
    const saved = Object.values(readScrubState(opts.statePath).files)[0]!;
    expect(saved).toMatchObject({ size: 0, detected: read().length });
    // The host rewrites the file in place, same length, with a secret in it.
    writeFileSync(file, line(SECRET));
    expect(scrubFile(file, vault, opts)).toMatchObject({ lines: 1, secrets: 1 });
    expect(read()).not.toContain(SECRET);
  });

  it.each([
    ["the masked prefix's hash", { hash: "0".repeat(32) }],
    ["the detection cursor's hash", { detectedHash: "0".repeat(32) }],
    ["the inode", { ino: -1 }],
    ["a detection cursor past the end", { detected: 1e9 }],
    ["a missing detection hash", { detectedHash: undefined }],
  ])("starts the file over from 0 when %s does not match", (_label, change) => {
    writeFileSync(file, line("one") + line("two"));
    scrubFile(file, vault, opts);
    const state = JSON.parse(readFileSync(opts.statePath!, "utf8"));
    const key = Object.keys(state.files)[0]!;
    state.files[key] = { ...state.files[key], ...change };
    writeFileSync(opts.statePath!, JSON.stringify(state));
    expect(scrubFile(file, vault, opts).lines).toBe(2);
    // And trusts the state it leaves.
    expect(scrubFile(file, vault, opts).lines).toBe(0);
  });

  it("starts over from a state written by an older version (cursors without hashes)", () => {
    writeFileSync(file, line("one") + line(`two ${SECRET}`));
    const st = statSync(file);
    mkdirSync(join(dir, "state"), { recursive: true });
    writeFileSync(
      opts.statePath!,
      JSON.stringify({
        version: 2,
        files: { [file]: { dev: st.dev, ino: st.ino, size: 0, hash: "", detected: st.size, vaultCount: 0, vaultHash: "" } },
        total: 3,
      }),
    );
    expect(scrubFile(file, vault, opts)).toMatchObject({ lines: 2, secrets: 1 });
    expect(readScrubState(opts.statePath).total).toBe(3);
  });
});

describe("invalid UTF-8", () => {
  it.each([
    ["a byte that is never UTF-8", Buffer.from([0xff]), 1],
    ["a truncated sequence (one U+FFFD for both bytes)", Buffer.from([0xe2, 0x82]), 2],
  ])("masks a value holding U+FFFD over %s inside a literal", (_label, invalid, n) => {
    vault.recordSecret("abc\uFFFDdefghi", "test", "test");
    writeFileSync(file, Buffer.concat([Buffer.from('{"text":"x abc'), invalid, Buffer.from('defghi y"}\n')]));
    expect(scrubFile(file, vault, opts).secrets).toBe(1);
    // The mask covers the raw bytes the replacement character came from.
    expect(bytes()).toEqual(Buffer.concat([Buffer.from('{"text":"x '), Buffer.alloc(9 + n, "*"), Buffer.from(' y"}\n')]));
  });

  it("masks it in a text line too, and leaves a valid multi-byte neighbour whole", () => {
    vault.recordSecret("key\uFFFDvalue9", "test", "test");
    writeFileSync(file, Buffer.concat([Buffer.from("é key"), Buffer.from([0xc0]), Buffer.from("value9 é\n")]));
    expect(scrubFile(file, vault, opts).secrets).toBe(1);
    expect(bytes()).toEqual(Buffer.concat([Buffer.from("é "), Buffer.alloc(10, "*"), Buffer.from(" é\n")]));
  });
});

describe("huge records", () => {
  it("masks a value that overlaps itself all along a long run", () => {
    // `IV=0000000000000000` in a .env, then an image or a hex dump full of zeros in a transcript.
    const zeros = "0".repeat(16);
    vault.recordSecret(zeros, "sensitive-file", "test");
    writeFileSync(file, line("0".repeat(300_000)) + line(`the token is ${SECRET}`));
    expect(scrubFile(file, vault, opts)).toMatchObject({ status: "scanned", partial: false });
    expect(read()).not.toContain(SECRET);
    expect(read()).not.toContain(zeros);
  });

  // The masking windows are 256 KiB of raw bytes, cut anywhere in a line.
  const WINDOW = 256 * 1024;
  it("never cuts an escape sequence or a UTF-8 character at a window edge", () => {
    vault.recordSecret("café-\u{1F600}-fixture", "test", "test");
    const escaped = String.raw`caf\u00E9-\uD83D\uDE00-fixture`;
    const raw = "café-\u{1F600}-fixture";
    const head = '{"text":"';
    for (const spelling of [escaped, raw]) {
      const length = Buffer.byteLength(spelling);
      for (let cut = 0; cut <= length; cut++) {
        // The window edge falls `cut` bytes into the value.
        const pad = "a".repeat(WINDOW - head.length - cut);
        writeFileSync(file, `${head}${pad}${spelling} z"}\n`);
        rmSync(opts.statePath!, { force: true });
        expect(scrubFile(file, vault, opts).secrets, `cut at ${cut}`).toBe(1);
        expect(read()).toBe(`${head}${pad}${"*".repeat(length)} z"}\n`);
      }
    }
  }, 60_000);

  it("masks a value on each line of a long file that has no escape, in time that grows with its length", () => {
    const rows = 40_000;
    writeFileSync(file, line("look at known-value-1234 and tell me what is wrong with it").repeat(rows));
    scrubFile(file, vault, opts);
    vault.recordSecret("known-value-1234", "test", "test");
    // A few references; with each line reading to the end of the file for its next escape, about 70.
    const reference = scrubReferenceMs();
    const took = cpuMs(() => expect(scrubFile(file, vault, { ...opts, dryRun: true }).secrets).toBe(rows));
    expect(took / reference).toBeLessThan(40);
  }, 60_000);

  it("masks each value of a large vault wherever it stands, in about the time a small one takes", () => {
    const values = Array.from({ length: 3000 }, (_, i) => `v${i}-${(i * 7919) % 100_003}-é"${i % 7}`);
    const prose = "function value(i) { return v0 + 12-34 } // nothing here \n".repeat(20);
    writeFileSync(file, values.map((v, i) => line(prose + (i % 3 === 0 ? `it is ${v} there` : ""))).join(""));
    scrubFile(file, vault, opts);
    vault.recordSecrets(values.map((secret) => ({ secret, ruleId: "test", source: "test" })));
    const reference = scrubReferenceMs();
    // A few references; with every window searched for every value, about 90.
    const took = cpuMs(() => expect(scrubFile(file, vault, opts).secrets).toBe(1000));
    expect(took / reference).toBeLessThan(40);
    const left = read();
    expect(values.filter((v) => left.includes(JSON.stringify(v).slice(1, -1)))).toEqual([]);
  }, 60_000);

  it("works through an 18 MB escaped multi-line record in short steps, and masks it", () => {
    // This runner's speed: a whole pass over a record of the same shape, about
    // 60 times smaller, under the same instrumentation if any.
    const reference = scrubReferenceMs();
    vault.recordSecret("known-value-1234", "test", "test");
    writeFileSync(file, `${JSON.stringify({ input: `${"let x = 1;\n".repeat(1_500_000)}known-value-1234` })}\n`);
    const steps = scrubFilesSteps([{ path: file }], vault, { ...opts, sliced: true });
    // CPU time, not wall time: a loaded machine preempting a step does not count.
    let worst = 0;
    for (;;) {
      const before = process.cpuUsage();
      const r = steps.next();
      const used = process.cpuUsage(before);
      worst = Math.max(worst, (used.user + used.system) / 1000);
      if (r.done) break;
    }
    // A bounded step takes a fraction of the reference (0.06 to 0.75 of it
    // measured, with or without coverage, idle or under load; 89 ms on a slow
    // CI runner under coverage). One step over the whole record is the whole
    // pass, 50 to 60 references; with every chunk 64 MiB the longest step is
    // 15 to 35. Eight references, plus a floor for a machine so fast the
    // reference is a few ms, sit between.
    expect(worst, `reference ${reference.toFixed(1)} ms`).toBeLessThanOrEqual(8 * reference + 20);
    expect(read()).not.toContain("known-value-1234");
    expect(read().endsWith(`${"*".repeat(16)}"}\n`)).toBe(true);
  }, 60_000);
});

describe("cancellation", () => {
  const openFds = () => readdirSync("/dev/fd").length;
  it.skipIf(process.platform === "win32")(
    "closes every descriptor when a pass is stopped at any step of any phase, 50 times per phase",
    () => {
      vault.recordSecret(OTHER, "slack", "test");
      // Several read and hash chunks, then lines to detect and spans to mask.
      const content = line("p".repeat(2_200_000)) + Array.from({ length: 40 }, (_, i) => line(`n ${i} ${OTHER}`)).join("");
      // A first pass leaves a state, so the next ones verify it too.
      writeFileSync(file, content);
      scrubFile(file, vault, opts);
      // Where each phase starts, in steps.
      const starts = new Map<ScrubPhase, number>();
      let count = 0;
      writeFileSync(file, content);
      const probe = scrubFilesSteps([{ path: file }], vault, { ...opts, budgetMs: 200, onPhase: (p) => starts.set(p, count) });
      while (!probe.next().done) count++;
      const phases = [...starts.entries()].sort((a, b) => a[1] - b[1]);
      expect(phases.map(([p]) => p)).toEqual(["read", "verify", "detect", "mask", "state"]);
      const before = openFds();
      phases.forEach(([phase, from], i) => {
        const to = Math.max(from + 1, i + 1 < phases.length ? phases[i + 1]![1] : count);
        for (let k = 0; k < 50; k++) {
          writeFileSync(file, content);
          const steps = scrubFilesSteps([{ path: file }], vault, { ...opts, budgetMs: 200 });
          const at = from + Math.floor((k * (to - from)) / 50);
          let done = false;
          for (let n = 0; n <= at && !done; n++) done = !!steps.next().done;
          if (k % 2) {
            try {
              steps.throw(new Error("cancelled"));
            } catch {
              // thrown back out: the generator ended there
            }
          }
          steps.return([]);
          expect(openFds(), `${phase}, step ${at}`).toBe(before);
        }
      });
    },
    120_000,
  );
});

describe("the sliced pass on a slow machine", () => {
  // The clock while the rules run: `cost(n)` ms go by before its n-th reading.
  const detectAt = async (cost: (n: number) => number) => {
    const real = performance.now.bind(performance);
    let lost = 0;
    let readings: number | undefined;
    const clock = vi.spyOn(performance, "now").mockImplementation(() => {
      if (readings !== undefined) lost += cost(++readings);
      return real() + lost;
    });
    try {
      const onPhase = (phase: ScrubPhase) => (readings = phase === "detect" ? 0 : undefined);
      return (await runStepsSliced(scrubFilesSteps([{ path: file }], vault, { ...opts, sliced: true, budgetMs: 2_000, onPhase })))[0]!;
    } finally {
      clock.mockRestore();
    }
  };

  it("does not give the pass up when one detection call is held up", async () => {
    // Held up for 50 ms once, at each reading of the clock in turn: a busy machine, or a pause of the runtime.
    for (let at = 1; at <= 20; at++) {
      vault = new Vault(join(dir, `vault-${at}`));
      opts = { statePath: join(dir, `state-${at}.json`) };
      writeFileSync(file, line(`deploy with ${SECRET} please`));
      const result = await detectAt((n) => (n === at ? 50 : 0));
      expect(readFileSync(file, "utf8"), `held up at reading ${at}`).not.toContain(SECRET);
      expect(result, `held up at reading ${at}`).toMatchObject({ lines: 1, secrets: 1, partial: false });
    }
  });

  it("goes past a line that always takes longer than a slice", async () => {
    writeFileSync(file, line(`deploy with ${SECRET} please`) + line(`then ${SECRET}`));
    const result = await detectAt(() => 3);
    expect(readFileSync(file, "utf8")).not.toContain(SECRET);
    expect(result).toMatchObject({ lines: 2, secrets: 2, partial: false });
  });
});

describe("queue and lock, round 5", () => {
  const scrubDir = () => join(dir, "state", "scrub");
  const queueDir = () => join(scrubDir(), "queue");
  const lockFile = () => join(scrubDir(), "lock");
  const entries = () => (existsSync(queueDir()) ? readdirSync(queueDir()).filter((n) => /^[0-9a-f]{64}$/.test(n)) : []);
  const entryFor = (path: string) => join(queueDir(), createHash("sha256").update(path).digest("hex"));
  const holdLock = (content = `${process.ppid} ${hostname()} held\n`) => {
    mkdirSync(scrubDir(), { recursive: true, mode: 0o700 });
    writeFileSync(lockFile(), content);
  };
  const age = (ms: number) => {
    const t = new Date(Date.now() - ms);
    utimesSync(lockFile(), t, t);
  };
  const profile = (name: string, text = `profile ${SECRET}`) => {
    const p = join(dir, name, "history.jsonl");
    mkdirSync(join(p, ".."), { recursive: true });
    writeFileSync(p, line(text));
    return p;
  };
  // An empty history file: the queue only takes one that is there.
  const empty = (...parts: string[]) => {
    const p = join(dir, ...parts, "history.jsonl");
    mkdirSync(join(p, ".."), { recursive: true });
    writeFileSync(p, "");
    return p;
  };
  const posix = process.platform !== "win32";
  const root = typeof process.getuid === "function" && process.getuid() === 0;

  it.skipIf(!posix || root)("passes over an entry it cannot remove for the rest of its run, instead of looping on it", () => {
    const p = profile("stuck");
    holdLock();
    expect(scrubTargets([{ agent: "codex", path: p }]).status).toBe("queued");
    rmSync(lockFile());
    // The entry cannot be unlinked: its directory is read-only.
    chmodSync(queueDir(), 0o500);
    let passes = 0;
    try {
      const started = Date.now();
      scrubTargets([], { holdMs: 2_000, beforePass: () => passes++ });
      expect(Date.now() - started).toBeLessThan(1_500);
    } finally {
      chmodSync(queueDir(), 0o700);
    }
    expect(passes).toBe(1);
    expect(readFileSync(p, "utf8")).not.toContain(SECRET);
    expect(entries()).toHaveLength(1);
  });

  it("reports `dropped`, not `queued`, when the queue is full or the entry cannot be written", () => {
    holdLock();
    for (let i = 0; entries().length < QUEUE_CAP; i++) scrubTargets([{ agent: "codex", path: empty("many", String(i)) }]);
    const extra = profile("extra");
    expect(scrubTargets([{ agent: "codex", path: extra }]).status).toBe("dropped");
    expect(existsSync(entryFor(extra))).toBe(false);
    rmSync(queueDir(), { recursive: true });
    // A directory where the entry should go: the rename fails, nothing is stored.
    mkdirSync(join(entryFor(extra), "x"), { recursive: true });
    const started = Date.now();
    expect(scrubTargets([{ agent: "codex", path: extra }]).status).toBe("dropped");
    expect(Date.now() - started).toBeLessThan(1_000);
    // Taken by the scrubber itself when it gets the lock after all.
    rmSync(lockFile());
    const out = scrubTargets([{ agent: "codex", path: extra }]);
    expect(out.status).toBe("done");
    expect(readFileSync(extra, "utf8")).not.toContain(SECRET);
  }, 30_000);

  it("stays within QUEUE_CAP when several processes submit at once", async () => {
    holdLock();
    for (let i = 0; entries().length < QUEUE_CAP - 4; i++) scrubTargets([{ agent: "codex", path: empty("many", String(i)) }]);
    const self = childInvocation();
    // Each process submits its four history files (Claude Code, Codex, two OpenCode).
    const runOne = (i: number) =>
      new Promise<number>((resolve) => {
        const base = join(dir, `racer${i}`);
        empty(`racer${i}`, "claude");
        empty(`racer${i}`, "codex");
        mkdirSync(join(base, "xdg", "opencode"), { recursive: true });
        for (const name of ["prompt-history.jsonl", "prompt-stash.jsonl"]) writeFileSync(join(base, "xdg", "opencode", name), "");
        const env: NodeJS.ProcessEnv = {
          ...process.env,
          SECRETGATE_HOME: join(dir, "state"),
          CLAUDE_CONFIG_DIR: join(base, "claude"),
          CODEX_HOME: join(base, "codex"),
          XDG_STATE_HOME: join(base, "xdg"),
        };
        delete env.SECRETGATE_NO_HISTORY_SCRUB;
        const child = spawn(self.file, [...self.args, "scrub-history", "--background"], { env, stdio: "ignore" });
        child.on("exit", (code) => resolve(code ?? -1));
      });
    expect(await Promise.all(Array.from({ length: 6 }, (_, i) => runOne(i)))).toEqual([0, 0, 0, 0, 0, 0]);
    expect(entries().length).toBeLessThanOrEqual(QUEUE_CAP);
    expect(readdirSync(queueDir()).length).toBeLessThanOrEqual(QUEUE_CAP);
  }, 60_000);

  it.skipIf(!posix)("refuses a scrub directory or queue that is writable by others", () => {
    writeFileSync(file, line(`x ${SECRET}`));
    scrubTargets([{ agent: "codex", path: file }]);
    chmodSync(queueDir(), 0o777);
    holdLock();
    expect(() => scrubTargets([{ agent: "codex", path: profile("q1") }])).toThrow(/not yours alone/);
    chmodSync(queueDir(), 0o700);
    chmodSync(scrubDir(), 0o775);
    expect(() => scrubTargets([{ agent: "codex", path: profile("q2") }])).toThrow(/not yours alone/);
    chmodSync(scrubDir(), 0o700);
    expect(scrubTargets([{ agent: "codex", path: profile("q3") }]).status).toBe("queued");
    // Made private when it creates them.
    expect(statSync(queueDir()).mode & 0o777).toBe(0o700);
  });

  it("never takes over the lock of a live holder on this host, however long it has gone unrefreshed, up to 10 minutes", () => {
    writeFileSync(file, line(`x ${SECRET}`));
    holdLock();
    age(120_000);
    expect(scrubTargets([{ agent: "codex", path: file }]).status).toBe("queued");
    expect(read()).toContain(SECRET);
    // Very old: taken over whatever it says.
    age(11 * 60_000);
    expect(scrubTargets([{ agent: "codex", path: file }]).status).toBe("done");
    expect(read()).not.toContain(SECRET);
  });

  it("takes over the lock of a holder that is gone", () => {
    writeFileSync(file, line(`x ${SECRET}`));
    const dead = spawnSync(process.execPath, ["-e", ""]).pid!;
    holdLock(`${dead} ${hostname()} held\n`);
    // Fresh: left alone for now.
    expect(scrubTargets([{ agent: "codex", path: file }]).status).toBe("queued");
    age(120_000);
    expect(scrubTargets([{ agent: "codex", path: file }]).status).toBe("done");
    expect(read()).not.toContain(SECRET);
  });

  it("a waiter in the process holding the lock hands its files over at once; the holder keeps its lock fresh", async () => {
    // A pass long enough to watch: one huge record, in slices. The holder
    // refreshes its lock once a second, so the pass must outlast that on any
    // runner: 18 MB is about 50 references of this runner's speed, under a
    // second on a fast machine without coverage. As many times 18 MB as make
    // about 2.5 s, up to 4.
    const copies = Math.min(4, Math.max(1, Math.ceil(2500 / (50 * scrubReferenceMs()))));
    const big = join(dir, "codex", "history.jsonl");
    mkdirSync(join(big, ".."), { recursive: true });
    writeFileSync(big, `${JSON.stringify({ text: `${"let x = 1;\n".repeat(1_500_000 * copies)}known-value-1234` })}\n`);
    vault.recordSecret("known-value-1234", "test", "test");
    const other = profile("waiter");
    const holder = scrubHistoryAsync(["codex"], { home: join(dir, "state") }, { ...process.env, CODEX_HOME: join(dir, "codex") });
    let ticks = 0;
    const timer = setInterval(() => ticks++, 5);
    try {
      while (!existsSync(lockFile())) await new Promise((r) => setTimeout(r, 5));
      await new Promise((r) => setTimeout(r, 100));
      const before = ticks;
      const started = Date.now();
      // Would have waited for its own process's lock, freezing the event loop, for 60 s.
      expect(scrubTargets([{ agent: "codex", path: other }], { wait: true, full: true }).status).toBe("queued");
      expect(Date.now() - started).toBeLessThan(1_000);
      // The holder, aged by hand, refreshes its lock as it works.
      age(120_000);
      let refreshed = false;
      while (!refreshed && existsSync(lockFile())) {
        await new Promise((r) => setTimeout(r, 50));
        try {
          refreshed = Date.now() - statSync(lockFile()).mtimeMs < 10_000;
        } catch {
          // released
        }
      }
      expect(refreshed, `${copies} times 18 MB`).toBe(true);
      expect(ticks).toBeGreaterThan(before);
      expect((await holder).status).toBe("done");
    } finally {
      clearInterval(timer);
    }
    // It took the waiter's file too.
    expect(readFileSync(other, "utf8")).not.toContain(SECRET);
    expect(readFileSync(big, "utf8")).not.toContain("known-value-1234");
  }, 60_000);
});

// A value shorter than MIN_VALUE_BYTES is never searched for across the file:
// out of context it matches too much. Found by detection, it is masked in the
// record it was found in.
describe("short values where detection finds them", () => {
  const PW = "mQ7" + "x2Z";
  const url = `connect to postgres://audit:${PW}@db.invalid/ci`;

  it("masks a six-byte database password in its record, in background passes (pipe recorded it first)", () => {
    redactText(url, vault, "pipe");
    writeFileSync(file, line(url));
    scrubFile(file, vault, opts);
    scrubFile(file, vault, opts);
    expect(read()).not.toContain(PW);
    expect(JSON.parse(read()).text).toBe(`connect to postgres://audit:${"*".repeat(PW.length)}@db.invalid/ci`);
  });

  it("masks it on a full pass too, and counts it", () => {
    writeFileSync(file, line(url));
    const dry = scrubFile(file, vault, { ...opts, full: true, dryRun: true });
    expect(dry.secrets).toBe(1);
    expect(read()).toContain(PW);
    expect(scrubFile(file, vault, { ...opts, full: true }).secrets).toBe(1);
    expect(read()).not.toContain(PW);
  });

  it("masks its escaped copies in that record, never a key, and never a bare copy in another record", () => {
    // The password's third character written as a \u escape: 5 more raw bytes.
    const escaped = `${PW.slice(0, 2)}\\u00${PW.charCodeAt(2).toString(16)}${PW.slice(3)}`;
    const record = `${JSON.stringify({ [PW]: 1, text: url }).replace(`audit:${PW}`, `audit:${escaped}`)}\n`;
    const bare = line(`the word ${PW} alone`);
    writeFileSync(file, record + bare);
    scrubFile(file, vault, opts);
    const [first, second] = read().trimEnd().split("\n");
    const parsed = JSON.parse(first!);
    expect(Object.keys(parsed)).toContain(PW);
    expect(parsed.text).toBe(`connect to postgres://audit:${"*".repeat(PW.length + 5)}@db.invalid/ci`);
    expect(second).toBe(bare.trimEnd());
  });
});

// A line still being written: neither cursor may pass its start.
describe("records completed after a pass", () => {
  const filler = "ordinary editing instructions ".repeat(60);

  it("masks a known token once its record is complete, ~1.7 KB before the end of the pass", () => {
    redactText(`deploy with ${SECRET}`, vault, "pipe");
    writeFileSync(file, `{"session_id":"fixture","text":"deploy with ${SECRET} ${filler}`);
    scrubFile(file, vault, opts);
    expect(read()).toContain(SECRET);
    appendFileSync(file, '"}\n');
    scrubFile(file, vault, opts);
    scrubFile(file, vault, opts);
    expect(JSON.parse(read()).text).toBe(`deploy with ${"*".repeat(SECRET.length)} ${filler}`);
  });

  it("masks a value only the vault knows (no context in the record) once the record is complete", () => {
    vault.recordSecret(CONTEXTUAL, "test", "test");
    const head = line("an earlier prompt");
    writeFileSync(file, `${head}{"session_id":"s1","text":"use ${CONTEXTUAL} ${filler}`);
    scrubFile(file, vault, opts);
    const state = readScrubState(opts.statePath).files[realpathSync(file)]!;
    expect(state.size).toBeLessThanOrEqual(head.length);
    expect(state.detected).toBeLessThanOrEqual(head.length);
    appendFileSync(file, '"}\n');
    scrubFile(file, vault, opts);
    expect(read()).not.toContain(CONTEXTUAL);
  });
});

describe("the allowlist the cursors were taken under", () => {
  it("starts over under another allowlist: a value the first one let through is detected under the next", () => {
    writeFileSync(file, line(`deploy with ${SECRET}`));
    scrubFile(file, vault, { ...opts, allowlist: { rules: ["github-pat"] } });
    expect(read()).toContain(SECRET);
    // The same allowlist, with a duplicate, is the same one: the cursors stay.
    scrubFile(file, vault, { ...opts, allowlist: { rules: ["github-pat", "github-pat"] } });
    expect(readScrubState(opts.statePath).files[realpathSync(file)]?.detected).toBe(read().length);
    scrubFile(file, vault, opts);
    expect(read()).not.toContain(SECRET);
  });
});

describe("values that are the names of a record's keys", () => {
  const A = SECRET;
  const B = `${SECRET.slice(0, -1)}${SECRET.endsWith("9") ? "8" : "9"}`;
  const masked = "*".repeat(A.length);

  it("keeps two of one length apart: what each holds is still there", () => {
    writeFileSync(file, `${JSON.stringify({ text: `${A} ${B}`, meta: { [A]: 1, [B]: 2 } })}\n${JSON.stringify({ meta: { [B]: 3 } })}\n`);
    const { length } = bytes();
    scrubFile(file, vault, opts);
    const after = read();
    expect(after).not.toContain(A);
    expect(after).not.toContain(B);
    expect(bytes().length).toBe(length);
    const [first, second] = after
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l));
    expect(first).toEqual({ text: `${masked} ${masked}`, meta: { [masked]: 1, [`${masked.slice(1)}2`]: 2 } });
    expect(second).toEqual({ meta: { [masked]: 3 } });
    scrubFile(file, vault, { ...opts, full: true });
    expect(read()).toBe(after);
  });

  it("does so when the first one was masked by an earlier pass", () => {
    writeFileSync(file, `${JSON.stringify({ meta: { [masked]: 1, [B]: 2 } })}\n`);
    vault.recordSecret(B, "github-pat", "test");
    scrubFile(file, vault, opts);
    expect(Object.values(JSON.parse(read()).meta)).toEqual([1, 2]);
  });
});
