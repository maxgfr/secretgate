import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { handleCodex } from "../../src/hooks/codex.js";
import { Vault } from "../../src/vault/vault.js";
import { FAKE } from "../fixtures/fake-tokens.js";
import { withoutPlaceholders } from "../placeholders.js";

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

describe("Codex PostToolUse", () => {
  it("keeps every field of an MCP result that has a stdout field", async () => {
    const result = { stdout: `token ${FAKE.githubPat}`, exitCode: 3, items: [1, 2], summary: "all good" };
    const { stdout } = await handleCodex("post-tool-use", ev("PostToolUse", { tool_name: "mcp__runner__exec", tool_input: {}, tool_response: result }));
    const shown = (JSON.parse(stdout).reason as string).split("\n\n")[1]!;
    expect(JSON.parse(shown)).toEqual({ ...result, stdout: expect.stringMatching(/^token SECRETGATE_[0-9a-f]{12,16}$/) });
  });
});

describe("Codex PreToolUse", () => {
  it("abstains with EMPTY stdout (the {} workaround is Claude-only)", async () => {
    expect(await handleCodex("pre-tool-use", pre("Bash", { command: "ls" }))).toEqual({ stdout: "", exit: 0 });
  });

  it.each([
    ["Bash", { command: "cat ~/.ssh/id_rsa" }, "command"],
    ["exec_command", { cmd: "cat ~/.ssh/id_rsa" }, "cmd"],
    ["shell", { command: ["bash", "-lc", "head -1 ~/.aws/credentials"] }, "command"],
  ])(
    "lets a sensitive read through %s run, its output masked in its own shell under approval policy `never` (Codex's PostToolUse fires for a successful call only)",
    async (tool, input, key) => {
      // Codex sends bypassPermissions for approval policy `never`: nothing asks, so the rewrite changes no outcome.
      const out = JSON.parse(
        (await handleCodex("pre-tool-use", ev("PreToolUse", { tool_name: tool, tool_input: input, permission_mode: "bypassPermissions" }))).stdout,
      );
      expect(out.hookSpecificOutput.permissionDecision).toBe("allow");
      expect(JSON.stringify(out.hookSpecificOutput.updatedInput[key])).toContain("mask-stream --sensitive --wrap");
      expect(out.systemMessage).toBeUndefined();
    },
  );

  it("leaves a sensitive read as it is where Codex judges its approval policy on the rewrite (permission_mode default)", async () => {
    // untrusted, on-request, granular: a rewritten command could ask where the original ran.
    for (const permission_mode of [undefined, "default"])
      expect(
        await handleCodex("pre-tool-use", ev("PreToolUse", { tool_name: "exec_command", tool_input: { cmd: "cat ~/.ssh/id_rsa" }, permission_mode })),
      ).toEqual({
        stdout: "",
        exit: 0,
      });
  });

  it("lets an argv read it cannot wrap run, silently (its output is masked by PostToolUse)", async () => {
    expect(await handleCodex("pre-tool-use", pre("shell", { command: ["cat", "/home/u/.ssh/id_rsa"] }))).toEqual({ stdout: "", exit: 0 });
  });

  it("masks every value of the sensitive read's output in its replacement", async () => {
    const call = { tool_name: "exec_command", tool_use_id: "call_1", tool_input: { cmd: "cat .env" } };
    expect((await handleCodex("pre-tool-use", ev("PreToolUse", call))).stdout).toBe("");
    const r = await handleCodex("post-tool-use", ev("PostToolUse", { ...call, tool_response: "DB_PASSWORD=postgres\nPORT=5432\n" }));
    const out = JSON.parse(r.stdout);
    expect(out.decision).toBe("block");
    expect(out.reason).toMatch(/DB_PASSWORD=SECRETGATE_[0-9a-f]{12,16}\nPORT=SECRETGATE_[0-9a-f]{12,16}/);
    expect(r.stdout).not.toContain("postgres");
    expect(withoutPlaceholders(r.stdout)).not.toContain("5432");
  });

  it("restores placeholders in apply_patch with the allow Codex requires", async () => {
    const placeholder = new Vault().recordSecret(FAKE.githubPat, "github-pat", "test");
    const patch = `*** Begin Patch\n*** Add File: copy.txt\n+${placeholder}\n*** End Patch`;
    const out = JSON.parse((await handleCodex("pre-tool-use", pre("apply_patch", { command: patch }))).stdout);
    expect(out.hookSpecificOutput.permissionDecision).toBe("allow");
    expect(out.hookSpecificOutput.updatedInput.command).toContain(FAKE.githubPat);
  });

  // A patch line without a marker is no patch: Codex refused the call and quoted
  // the key's second line to the model ("'MIIE…' is not a valid hunk header").
  it("gives every line of a restored key its patch line's marker", async () => {
    const placeholder = new Vault().recordSecret(FAKE.privateKey, "private-key", "test");
    writeFileSync(join(home, "old.txt"), `head\n${FAKE.privateKey}\ntail\n`);
    const patch = [
      "*** Begin Patch",
      "*** Add File: copy.txt",
      `+${placeholder}`,
      "+end",
      "*** Update File: old.txt",
      "@@",
      " head",
      `-${placeholder}`,
      "+gone",
      "*** End Patch",
    ];
    const out = JSON.parse((await handleCodex("pre-tool-use", pre("apply_patch", { command: patch.join("\n") }))).stdout);
    const [first, second, third] = FAKE.privateKey.split("\n");
    expect(out.hookSpecificOutput.updatedInput.command.split("\n")).toEqual([
      ...patch.slice(0, 2),
      `+${first}`,
      `+${second}`,
      `+${third}`,
      ...patch.slice(3, 7),
      `-${first}`,
      `-${second}`,
      `-${third}`,
      ...patch.slice(8),
    ]);
  });

  // It loads AGENTS.md into every session, and reads a header without the spaces before it.
  it("keeps the placeholders of a patch for AGENTS.md, a space before its header or not", async () => {
    const placeholder = new Vault().recordSecret(FAKE.githubPat, "github-pat", "test");
    const patch = (header: string) => `*** Begin Patch\n${header}\n+TOKEN=${placeholder}\n*** End Patch`;
    for (const header of ["*** Add File: AGENTS.md", " *** Add File: AGENTS.md"])
      expect(await handleCodex("pre-tool-use", pre("apply_patch", { command: patch(header) })), header).toEqual({ stdout: "", exit: 0 });
    // The same through its shell, which it applies itself.
    writeFileSync(join(home, "config.json"), JSON.stringify({ restoreBash: true, maskBashOutput: false }));
    for (const file of ["AGENTS.md", "notes.txt"]) {
      const { stdout } = await handleCodex(
        "pre-tool-use",
        pre("exec_command", { cmd: `cd docs && apply_patch <<'EOF'\n${patch(`*** Add File: ${file}`)}\nEOF` }),
      );
      expect(stdout.includes(FAKE.githubPat), file).toBe(file === "notes.txt");
    }
  });

  it("gives each line of a value its marker in a patch the shell applies", async () => {
    const value = "alpha-1\nbeta-2\ngamma-3";
    const placeholder = new Vault().recordSecret(value, "private-key", "test");
    writeFileSync(join(home, "config.json"), JSON.stringify({ restoreBash: true, maskBashOutput: false }));
    const patch = (text: string) => `*** Begin Patch\n*** Add File: notes.txt\n+${text}\n*** End Patch`;
    const marked = value.replaceAll("\n", "\n+");
    // What is no part of the patch gets the value as it is.
    const commands: ((text: string, plain: string) => string)[] = [
      (text, plain) => `echo "${plain}" > a.pem && apply_patch <<'EOF'\n${patch(text)}\nEOF\necho "${plain}" > b.pem`,
      (text) => `apply_patch '${patch(text)}'`,
    ];
    for (const command of commands) {
      const { stdout } = await handleCodex("pre-tool-use", pre("exec_command", { cmd: command(placeholder, placeholder) }));
      expect(JSON.parse(stdout).hookSpecificOutput.updatedInput.cmd).toBe(command(marked, value));
    }
  });

  it("keeps the placeholders of AGENTS.md in a patch the shell gets between quotes", async () => {
    const placeholder = new Vault().recordSecret(FAKE.githubPat, "github-pat", "test");
    writeFileSync(join(home, "config.json"), JSON.stringify({ restoreBash: true, maskBashOutput: false }));
    const agents = ["*** Add File: AGENTS.md", `+A=${placeholder}`];
    const env = ["*** Add File: .env", `+B=${placeholder}`];
    const patch = (...files: string[]) => ["*** Begin Patch", ...files, "*** End Patch"].join("\n");
    const commands: ((patch: string) => string)[] = [
      (p) => `apply_patch '${p}'`,
      (p) => `cd . && apply_patch "${p}" && echo ok`,
      (p) => `printf '%s\\n' '${p}' | apply_patch`,
    ];
    for (const command of commands) {
      expect(await handleCodex("pre-tool-use", pre("exec_command", { cmd: command(patch(...agents)) }))).toEqual({ stdout: "", exit: 0 });
      const { stdout } = await handleCodex("pre-tool-use", pre("exec_command", { cmd: command(patch(...agents, ...env)) }));
      expect(JSON.parse(stdout).hookSpecificOutput.updatedInput.cmd).toBe(
        command(patch(...agents, ...env)).replace(`+B=${placeholder}`, `+B=${FAKE.githubPat}`),
      );
    }
  });

  it("restores what a patch writes to other files than AGENTS.md, and refuses the call when that cannot be told apart", async () => {
    const placeholder = new Vault().recordSecret(FAKE.githubPat, "github-pat", "test");
    const patch = (...agents: string[]) => ["*** Begin Patch", ...agents, "*** Add File: .env", `+B=${placeholder}`, "*** End Patch"].join("\n");
    writeFileSync(join(home, "AGENTS.md"), "notes\n");
    for (const agents of [["*** Delete File: AGENTS.md"], ["*** Update File: AGENTS.md", "@@", "-notes", `+A=${placeholder}`]]) {
      const out = JSON.parse((await handleCodex("pre-tool-use", pre("apply_patch", { command: patch(...agents) }))).stdout).hookSpecificOutput;
      expect(out.permissionDecision).toBe("allow");
      expect(out.updatedInput.command).toBe(patch(...agents).replace(`+B=${placeholder}`, `+B=${FAKE.githubPat}`));
    }
    writeFileSync(join(home, "config.json"), JSON.stringify({ restoreBash: true, maskBashOutput: false }));
    const mixed = { cmd: `echo ${placeholder} >> AGENTS.md; echo ${placeholder} > .env` };
    const out = JSON.parse((await handleCodex("pre-tool-use", pre("exec_command", mixed))).stdout).hookSpecificOutput;
    expect(out).toMatchObject({ permissionDecision: "deny", permissionDecisionReason: expect.stringContaining("AGENTS.md") });
    expect(out.updatedInput).toBeUndefined();
  });

  // Codex answers a patch that does not apply with the lines it looked for,
  // and runs no PostToolUse: a value restored into them went to the model.
  describe("a patch Codex will refuse keeps its placeholders", () => {
    const refused = async (...body: string[]) =>
      (await handleCodex("pre-tool-use", pre("apply_patch", { command: ["*** Begin Patch", ...body, "*** End Patch"].join("\n") }))).stdout === "";
    let placeholder: string;
    beforeEach(() => {
      placeholder = new Vault().recordSecret(FAKE.githubPat, "github-pat", "test");
      writeFileSync(join(home, "ci.txt"), `[prod]\nTOKEN = "${FAKE.githubPat}"\n\nURL=https://example.com\n`);
    });

    it("when the file does not hold the lines it removes or keeps", async () => {
      expect(await refused("*** Update File: ci.txt", "@@", `-NAME=${placeholder}`, "+NAME=x")).toBe(true);
      expect(await refused("*** Update File: ci.txt", "@@", " [staging]", `-TOKEN = "${placeholder}"`, "+TOKEN = x")).toBe(true);
      expect(await refused("*** Update File: ci.txt", `@@ NAME=${placeholder}`, "-URL=https://example.com", "+URL=x")).toBe(true);
      // Every file is checked before any is written.
      expect(await refused("*** Add File: b.txt", `+${placeholder}`, "*** Update File: ci.txt", "@@", "-absent", "+x")).toBe(true);
    });

    // It looks for each hunk after the one before it.
    it("when its hunks are not in the file's order", async () => {
      const token = [`-TOKEN = "${placeholder}"`, "+TOKEN = x"];
      const url = ["-URL=https://example.com", "+URL=x"];
      expect(await refused("*** Update File: ci.txt", "@@", ...url, "@@", ...token)).toBe(true);
      expect(await refused("*** Update File: ci.txt", "@@ URL=https://example.com", ...token)).toBe(true);
      expect(await refused("*** Update File: ci.txt", "@@ [prod]", ...url, "@@ [prod]", ...token)).toBe(true);
      expect(await refused("*** Update File: ci.txt", "@@", ...token, "@@", ...token)).toBe(true);
      expect(await refused("*** Update File: ci.txt", "@@", ...token, "@@", ...url)).toBe(false);
      expect(await refused("*** Update File: ci.txt", "@@ [prod]", ...token, "@@", ...url)).toBe(false);
    });

    it("when a hunk that ends the file is not at its end", async () => {
      expect(await refused("*** Update File: ci.txt", "@@", `-TOKEN = "${placeholder}"`, "+TOKEN = x", "*** End of File")).toBe(true);
    });

    it("when any of its files does not take its hunks, each looked through from its start", async () => {
      writeFileSync(join(home, "a.txt"), "one\ntwo\n");
      const first = ["*** Update File: a.txt", "@@", "-two", "+2"];
      const token = [`-TOKEN = "${placeholder}"`, "+TOKEN = x"];
      expect(await refused(...first, "*** Update File: ci.txt", "@@", ...token)).toBe(false);
      expect(await refused("*** Update File: ci.txt", "@@", ...token, ...first)).toBe(false);
      expect(await refused("*** Update File: ci.txt", "@@", ...token, ...first, "@@", "-one", "+1")).toBe(true);
      expect(await refused(...first, "*** Update File: ci.txt", "@@", "-two", "+2", "@@", ...token)).toBe(true);
    });

    it("when a line holding one has no marker, or one its place does not take", async () => {
      expect(await refused("*** Add File: b.txt", `TOKEN=${placeholder}`)).toBe(true);
      expect(await refused("*** Add File: b.txt", ` TOKEN=${placeholder}`)).toBe(true);
      expect(await refused("*** Add File: b.txt", "+one", `-TOKEN=${placeholder}`)).toBe(true);
      expect(await refused("*** Delete File: ci.txt", `+${placeholder}`)).toBe(true);
      expect(await refused("*** Update File: ci.txt", "@@", "-URL=https://example.com", "*** End of File", `+${placeholder}`)).toBe(true);
      expect(await refused("*** Update File: ci.txt", "@@", "-URL=https://example.com", `@@${placeholder}`)).toBe(true);
    });

    // Codex forgives spaces around a line and typographic quotes and dashes, nothing inside it:
    // `TOKEN=` for `TOKEN = ` is refused, and quoted.
    it("when a line differs by a space or a sign inside it", async () => {
      for (const line of [`TOKEN="${placeholder}"`, `TOKEN: "${placeholder}"`, `TOKEN = '${placeholder}'`, `TOKEN = "${placeholder}";`])
        expect(await refused("*** Update File: ci.txt", "@@", `-${line}`, "+TOKEN = x"), line).toBe(true);
      expect(await refused("*** Update File: ci.txt", `@@ TOKEN=${placeholder}`, "-URL=https://example.com", "+URL=x")).toBe(true);
    });

    it("and not one it applies, however loosely the lines match", async () => {
      expect(await refused("*** Update File: ci.txt", "@@", `-TOKEN = "${placeholder}"`, "+TOKEN=x")).toBe(false);
      expect(
        await refused("*** Update File: ci.txt", "@@ [prod]", `-  TOKEN = \u201c${placeholder}\u201d  `, "+TOKEN=x", " ", "-URL=https://example.com", ""),
      ).toBe(false);
      expect(await refused("*** Update File: ci.txt", "@@", "-URL=https://example.com", `+NEW=${placeholder}`, "*** End of File")).toBe(false);
      expect(await refused(`*** Update File: ${join(home, "ci.txt")}`, "*** Move to: d.txt", "@@", "-URL=https://example.com", `+URL=${placeholder}`)).toBe(
        false,
      );
      // A value in a file's name does not cost the lines theirs.
      expect(await refused(`*** Add File: ${placeholder}.txt`, `+${placeholder}`)).toBe(false);
      expect(await refused("*** Update File: ci.txt", `*** Move to: ${placeholder}.txt`, "@@", "-URL=https://example.com", `+URL=${placeholder}`)).toBe(false);
      // CRLF, in the patch and in the file; a header Codex trims.
      writeFileSync(join(home, "crlf.txt"), "one\r\n\r\ntwo\r\n");
      expect(await refused("*** Update File: crlf.txt\r", "@@\r", " one\r", "\r", "-two\r", `+${placeholder}\r`)).toBe(false);
      expect(await refused("*** Add File: b.txt", "+b", " *** Update File: crlf.txt", "@@", " one", "", "-two", `+${placeholder}`)).toBe(false);
      // Codex reads a lone carriage return as a line's end, an older one does not: nothing is known.
      writeFileSync(join(home, "mac.txt"), "one\rtwo\r");
      expect(await refused("*** Update File: mac.txt", "@@", "-two", `+${placeholder}`)).toBe(false);
      // A file it cannot read: nothing is known, the value is restored as before.
      expect(await refused("*** Update File: elsewhere.txt", "@@", `-${placeholder}`)).toBe(false);
    });
  });

  // What Codex 0.179.0 does (codex-rs/apply-patch), checked against the program
  // itself: each comparison is tried on the whole file before a looser one.
  describe("the lines of a patch are looked for as Codex does", () => {
    const refused = async (...body: string[]) =>
      (await handleCodex("pre-tool-use", pre("apply_patch", { command: ["*** Begin Patch", ...body, "*** End Patch"].join("\n") }))).stdout === "";
    let placeholder: string;
    const file = (content: string | Buffer): void => writeFileSync(join(home, "f.txt"), content);
    const update = (...lines: string[]) => refused("*** Update File: f.txt", "@@", ...lines);
    beforeEach(() => {
      placeholder = new Vault().recordSecret(FAKE.githubPat, "github-pat", "test");
    });

    it("takes the exact line over a looser one before it, so what follows may be missing after it", async () => {
      file(`  key\nTOKEN=${FAKE.githubPat}\nkey\nend\n`);
      expect(await update(" key", `-TOKEN=${placeholder}`)).toBe(false);
      expect(await refused("*** Update File: f.txt", "@@ key", `-TOKEN=${placeholder}`)).toBe(true);
      expect(await update("-key", "@@", `-TOKEN=${placeholder}`)).toBe(true);
      expect(await update("-  key", "@@", `-TOKEN=${placeholder}`)).toBe(false);
    });

    it("looks for an empty line as for any other, and only leaves out the last one when the rest is not found", async () => {
      file(`TOKEN=${FAKE.githubPat}\nend\n\nlast\n`);
      expect(await update(`-TOKEN=${placeholder}`, " ")).toBe(false);
      expect(await update(`-TOKEN=${placeholder}`, " ", " ")).toBe(true);
      expect(await update(" end", "", "@@", " last", `+NEW=${placeholder}`)).toBe(false);
      expect(await update("-", "@@", `-TOKEN=${placeholder}`)).toBe(true);
      // Spaces alone are no blank line to leave out.
      expect(await update(`-TOKEN=${placeholder}`, "   ")).toBe(true);
    });

    it("forgives the spaces, dashes and quotes Codex does, and no other", async () => {
      file(`a b-c 'd' "e" ${FAKE.githubPat}\n`);
      const line = ([sp, dash, single, double]: readonly string[]): string => `-a${sp}b${dash}c ${single}d${single} ${double}e${double} ${placeholder}`;
      for (const args of [
        ["\u00a0", "\u2010", "\u2018", "\u201c"],
        ["\u2002", "\u2015", "\u201b", "\u201f"],
        ["\u3000", "\u2212", "\u201a", "\u201e"],
      ] as const)
        expect(await update(line(args)), JSON.stringify(args)).toBe(false);
      for (const args of [
        ["\u1680", "-", "'", '"'],
        ["\u2000", "-", "'", '"'],
        ["\u0085", "-", "'", '"'],
        [" ", "\u2e3a", "'", '"'],
        [" ", "\uff0d", "'", '"'],
        [" ", "\u058a", "'", '"'],
        [" ", "-", "\u2032", '"'],
        [" ", "-", "'", "\u2033"],
      ] as const)
        expect(await update(line(args)), JSON.stringify(args)).toBe(true);
      // Around the line it takes any white space off, but a byte order mark is none.
      for (const [mark, no] of [
        ["\u0085", false],
        ["\u1680", false],
        ["\u2028", false],
        ["\ufeff", true],
        ["\u200b", true],
      ] as const)
        expect(await update(`-${mark}a b-c 'd' "e" ${placeholder}${mark}`), JSON.stringify(mark)).toBe(no);
    });

    it("keeps the byte order mark on the first line, and reads valid UTF-8 only", async () => {
      file(`\ufeffTOKEN=${FAKE.githubPat}\nend\n`);
      expect(await update(`-TOKEN=${placeholder}`)).toBe(true);
      expect(await update(`-\ufeffTOKEN=${placeholder}`)).toBe(false);
      // Codex cannot read this one: it names the file and quotes nothing.
      file(Buffer.concat([Buffer.from("one\n"), Buffer.from([0xff, 0xfe, 0x0a])]));
      expect(await update(`-TOKEN=${placeholder}`)).toBe(false);
    });

    it("ends lines at a lone carriage return too, unless an earlier version would then quote a value", async () => {
      file(`one\rTOKEN=${FAKE.githubPat}\rend\r`);
      expect(await update("-end", `+${placeholder}`)).toBe(false);
      expect(await update(`-TOKEN=${placeholder}`)).toBe(true);
      file(`one\r\nTOKEN=${FAKE.githubPat}\r\nend\r\n`);
      expect(await update(`-TOKEN=${placeholder}`)).toBe(false);
    });

    it("refuses what the text of a patch may not hold", async () => {
      file(`TOKEN=${FAKE.githubPat}\nend\n`);
      const token = [`-TOKEN=${placeholder}`, "+x"];
      expect(await update(...token)).toBe(false);
      expect(await update(...token, "*** End of File")).toBe(true);
      // A hunk without a line, a header without a hunk, a line no patch has.
      expect(await update("@@", ...token)).toBe(true);
      expect(await update(...token, "@@")).toBe(true);
      expect(await refused("*** Update File: f.txt", "*** Add File: g.txt", `+${placeholder}`)).toBe(true);
      expect(await update(...token, "*** Move to: g.txt")).toBe(true);
      expect(await refused("*** Add File: g.txt", `+${placeholder}`, "plain")).toBe(true);
      expect(await refused("*** Environment ID:", "*** Add File: g.txt", `+${placeholder}`)).toBe(true);
      expect(await refused("*** Environment ID: local", "*** Add File: g.txt", `+${placeholder}`)).toBe(false);
      // As a here-document, which Codex unwraps; anything around it, which it does not.
      const patch = `*** Begin Patch\n*** Add File: g.txt\n+${placeholder}\n*** End Patch`;
      const sent = async (command: string) => (await handleCodex("pre-tool-use", pre("apply_patch", { command }))).stdout !== "";
      expect(await sent(`<<'EOF'\n${patch}\nEOF\n`)).toBe(true);
      expect(await sent(`\n  ${patch}  \n`)).toBe(true);
      expect(await sent(`see:\n${patch}`)).toBe(false);
      expect(await sent(`${patch}\nmore`)).toBe(false);
    });
  });

  describe("a value in a patch's file name", () => {
    const name = "Kd8sPq2vXw9z";
    let placeholder: string;
    const refused = async (...body: string[]) =>
      (await handleCodex("pre-tool-use", pre("apply_patch", { command: ["*** Begin Patch", ...body, "*** End Patch"].join("\n") }))).stdout === "";
    beforeEach(() => {
      placeholder = new Vault().recordSecret(name, "sensitive-file", "test");
    });

    it("stays a placeholder when Codex could not read or write that file: it answers with the name", async () => {
      expect(await refused(`*** Update File: ${placeholder}.txt`, "@@", "-a", "+b")).toBe(true);
      expect(await refused(`*** Delete File: ${placeholder}.txt`)).toBe(true);
      expect(await refused(`*** Update File: gone/${placeholder}/x.txt`, "@@", "-a", "+b")).toBe(true);
      writeFileSync(join(home, `${name}.txt`), "a\n");
      expect(await refused(`*** Update File: ${placeholder}.txt`, "@@", "-a", "+b")).toBe(false);
      expect(await refused(`*** Delete File: ${placeholder}.txt`)).toBe(false);
      // The same file twice.
      expect(await refused(`*** Update File: ${placeholder}.txt`, "@@", "-a", "+b", `*** Delete File: ${placeholder}.txt`)).toBe(true);
      expect(await refused(`*** Add File: ${placeholder}.txt/x`, "+a")).toBe(true);
      mkdirSync(join(home, name));
      for (const header of ["Update", "Add", "Delete"])
        expect(await refused(`*** ${header} File: ${placeholder}`, ...(header === "Update" ? ["@@", "-a"] : header === "Add" ? ["+a"] : [])), header).toBe(
          true,
        );
      expect(await refused(`*** Update File: ${placeholder}.txt`, `*** Move to: ${placeholder}`, "@@", "-a", "+b")).toBe(true);
      expect(await refused(`*** Update File: ${placeholder}.txt`, `*** Move to: ${placeholder}/new.txt`, "@@", "-a", "+b")).toBe(false);
    });
  });

  // The hook reads the file the patch names: whatever that is, it answers.
  describe("a patch that names something else than an ordinary file", () => {
    const patch = (path: string, ...lines: string[]) =>
      pre("apply_patch", { command: ["*** Begin Patch", `*** Update File: ${path}`, "@@", ...lines, "*** End Patch"].join("\n") });
    const refused = async (path: string, ...lines: string[]) => (await handleCodex("pre-tool-use", patch(path, ...lines))).stdout === "";
    let placeholder: string;
    beforeEach(() => {
      placeholder = new Vault().recordSecret(FAKE.githubPat, "github-pat", "test");
    });

    it.skipIf(process.platform === "win32")("is never read, and keeps a placeholder Codex could quote", async () => {
      const fifo = join(home, "pipe");
      execFileSync("mkfifo", [fifo]);
      // Never an endless device (/dev/zero) here: code that reads it fills the memory of the machine before the test fails.
      for (const path of ["/dev/null", fifo]) {
        const from = performance.now();
        expect(await refused(path, `-TOKEN=${placeholder}`), path).toBe(true);
        expect(await refused(path, "-one", `+TOKEN=${placeholder}`), path).toBe(false);
        expect(performance.now() - from, path).toBeLessThan(2000);
      }
    });

    it("is not looked through past 8 MiB", async () => {
      const big = join(home, "big.log");
      writeFileSync(big, `TOKEN=${FAKE.githubPat}\n`);
      expect(await refused(big, `-TOKEN=${placeholder}`)).toBe(false);
      truncateSync(big, 3 * 1024 * 1024 * 1024);
      const from = performance.now();
      expect(await refused(big, `-TOKEN=${placeholder}`)).toBe(true);
      expect(await refused(big, "-one", `+TOKEN=${placeholder}`)).toBe(false);
      expect(performance.now() - from).toBeLessThan(2000);
    });

    it("answers in a bounded time however much there is to compare", async () => {
      writeFileSync(join(home, "same.txt"), "a\n".repeat(400_000));
      const from = performance.now();
      expect(await refused("same.txt", ...Array.from({ length: 20_000 }, () => " a"), `-TOKEN=${placeholder}`)).toBe(true);
      expect(performance.now() - from).toBeLessThan(10_000);
    });
  });

  it("never refuses a guarded command: Codex has no warning channel, so it stays silent", async () => {
    expect(await handleCodex("pre-tool-use", pre("exec_command", { cmd: "secretgate disable --forever" }))).toEqual({ stdout: "", exit: 0 });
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

  it("passes an unreadable event: there is no prompt in it to hold back", async () => {
    expect((await submit("{broken")).stdout).toBe("");
  });

  it("does not replay while disabled", async () => {
    await send(FAKE.githubPat);
    process.env.SECRETGATE_DISABLE = "1";
    expect((await send("go")).stdout).toBe("");
    expect(existsSync(pendingPath())).toBe(false);
  });
});

// Codex answers a call that outlasts its yield time with what the command has
// printed so far, and runs no hook for it.
describe("the output of a Codex command still running", () => {
  const start = (cmd: string, extra: Record<string, unknown> = {}) =>
    handleCodex("pre-tool-use", ev("PreToolUse", { tool_name: "exec_command", tool_input: { cmd }, ...extra }));
  const never = { permission_mode: "bypassPermissions" };

  it("is announced as unmasked, once per session, and the call left as it is", async () => {
    const out = JSON.parse((await start("npm run dev")).stdout);
    expect(Object.keys(out)).toEqual(["systemMessage"]);
    expect(out.systemMessage).toContain("NOT masked");
    expect(out.systemMessage).not.toContain("maskCodexOutput");
    expect(await start("npm run dev")).toEqual({ stdout: "", exit: 0 });
    expect(await start("tail -f app.log", never)).toEqual({ stdout: "", exit: 0 });
    const other = JSON.parse((await start("tail -f app.log", { ...never, session_id: "c2" })).stdout);
    expect(other.systemMessage).toContain("maskCodexOutput");
  });

  it("is not announced for a call that ends, while secretgate is off, nor twice when that cannot be kept", async () => {
    for (const cmd of [
      "ls",
      "npm test",
      "npm install serve",
      "pnpm --filter dev build",
      "npm --prefix start run build",
      "yarn workspace server test",
      "docker compose up -d",
      "docker compose -f dev.yml logs --tail 20 api",
      "tail -n 20 app.log",
      "git switch dev",
      "vite build",
      "sleep 2",
    ])
      expect(await start(cmd), cmd).toEqual({ stdout: "", exit: 0 });
    process.env.SECRETGATE_DISABLE = "1";
    expect(await start("npm run dev")).toEqual({ stdout: "", exit: 0 });
    delete process.env.SECRETGATE_DISABLE;
    expect(await start("npm run dev", { session_id: undefined })).toEqual({ stdout: "", exit: 0 });
  });

  it.each([
    "pnpm dev",
    "yarn start:web",
    "pnpm --filter web dev",
    "pnpm -r -F ./apps/web -C repo run dev",
    "npm --prefix web run dev",
    "npm -w web start",
    "yarn --cwd web dev",
    "yarn workspace web dev",
    "bun --cwd web run dev",
    "cd app && PORT=3000 npm run dev",
    "docker compose -f dev.yml up",
    "docker logs -f api",
    "kubectl logs --follow pod/api",
    "python -m http.server 8000",
    "python3 manage.py runserver",
    "npx next dev",
    "nohup env DEBUG=1 yarn start &",
    "vitest --watch",
    "sleep 60; cat out.log",
    "bash -c 'tail -F app.log'",
  ])("is announced for `%s`", async (cmd) => {
    expect((await start(cmd)).stdout).toContain("systemMessage");
  });

  it("is masked in the command's own shell with maskCodexOutput, under approval policy `never` only", async () => {
    writeFileSync(join(home, "config.json"), JSON.stringify({ maskCodexOutput: true }));
    for (const cmd of ["npm run dev", "cat ci.txt"]) {
      const out = JSON.parse((await start(cmd, never)).stdout);
      expect(out.hookSpecificOutput.permissionDecision).toBe("allow");
      expect(out.hookSpecificOutput.updatedInput.cmd).toContain("mask-stream --wrap");
      expect(out.systemMessage).toBeUndefined();
    }
    expect(await start("cat ci.txt")).toEqual({ stdout: "", exit: 0 });
    expect(JSON.parse((await start("npm run dev")).stdout).systemMessage).not.toContain("maskCodexOutput");
    writeFileSync(join(home, "config.json"), JSON.stringify({ maskCodexOutput: true, maskBashOutput: false }));
    expect(await start("cat ci.txt", never)).toEqual({ stdout: "", exit: 0 });
  });

  it("is not something a project can turn on", async () => {
    writeFileSync(join(home, ".secretgate.json"), JSON.stringify({ maskCodexOutput: true }));
    expect(await start("cat ci.txt", never)).toEqual({ stdout: "", exit: 0 });
  });
});
