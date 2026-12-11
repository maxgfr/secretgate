import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { handleClaudeCode } from "../../src/hooks/claude-code.js";
import { takeToolDecision } from "../../src/hooks/tool-decisions.js";
import { installClaudeCode } from "../../src/install/claude-code.js";
import { installCodex } from "../../src/install/codex.js";
import { isSecretgateHook } from "../../src/install/hook-marker.js";
import { FAKE } from "../fixtures/fake-tokens.js";

// Fixing security bugs means reading the fake keys and .env files that test
// suites ship. secretgate must let that work happen — and still keep real
// secrets out of the model.

let home: string;
let base: string;
let proj: string;

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "sg-sw-home-"));
  process.env.SECRETGATE_HOME = home;
  // The project sits under a directory literally named `tests`: that must not
  // exempt the project's own root files.
  base = realpathSync(mkdtempSync(join(tmpdir(), "sg-sw-")));
  proj = join(base, "tests", "proj");
  for (const d of ["tests/fixtures", "testdata", "src", "__mocks__"]) mkdirSync(join(proj, d), { recursive: true });
  writeFileSync(join(proj, "tests", "fixtures", "server.key"), "-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----\n");
  writeFileSync(join(proj, "testdata", ".env"), `GITHUB_TOKEN=${FAKE.githubPat}\n`);
  writeFileSync(join(proj, "src", "server.key"), "real\n");
  writeFileSync(join(proj, ".env"), "REAL=1\n");
});

afterEach(() => {
  delete process.env.SECRETGATE_HOME;
  rmSync(home, { recursive: true, force: true });
  rmSync(base, { recursive: true, force: true });
});

// The call always runs: what PreToolUse decides is about its OUTPUT, kept for
// PostToolUse (a warning is only shown). Never a permission decision.
const preTool = async (tool_name: string, tool_input: unknown) => {
  const event = { session_id: "w", tool_use_id: "toolu_w", cwd: proj, tool_name, tool_input };
  const stdout = (await handleClaudeCode("pre-tool-use", JSON.stringify(event))).stdout;
  const out = stdout.trim() ? JSON.parse(stdout) : {};
  expect(out.hookSpecificOutput?.permissionDecision).toBeUndefined();
  const decision = takeToolDecision(event);
  return { action: decision?.action ?? (out.systemMessage ? "warn" : undefined), message: out.systemMessage as string | undefined };
};
const decide = async (tool_name: string, tool_input: unknown) => (await preTool(tool_name, tool_input)).action;

describe("test fixtures are readable, real secret locations are not", () => {
  it.each([
    ["Read", { file_path: "tests/fixtures/server.key" }],
    ["Read", { file_path: "testdata/.env" }],
    ["Bash", { command: "cat testdata/.env tests/fixtures/server.key" }],
    ["Grep", { pattern: "TOKEN", path: "testdata", glob: ".env*", output_mode: "content" }],
  ])("%s %j is allowed", async (tool, input) => {
    expect(await decide(tool, input)).toBeUndefined();
  });

  it.each([
    ["Read", { file_path: "src/server.key" }],
    ["Read", { file_path: ".env" }],
    ["Bash", { command: "cat .env" }],
  ])("%s %j is still masked (a parent dir named `tests` outside the project exempts nothing)", async (tool, input) => {
    expect(await decide(tool, input)).toBe("mask-output");
  });

  it("a fixture's content is still redacted before it reaches the model", async () => {
    const r = await handleClaudeCode(
      "post-tool-use",
      JSON.stringify({
        session_id: "w",
        cwd: proj,
        tool_name: "Bash",
        tool_input: { command: "cat testdata/.env" },
        tool_response: readFileSync(join(proj, "testdata", ".env"), "utf8"),
      }),
    );
    expect(r.stdout).not.toContain(FAKE.githubPat);
    expect(r.stdout).toMatch(/SECRETGATE_/);
  });
});

describe("Claude Code deny rules stay out of the way", () => {
  it("installs no deny rule: a native refusal would stop the agent", () => {
    const settingsPath = join(base, "fresh-settings.json");
    installClaudeCode({ settingsPath, command: "node /x/secretgate.mjs" });
    expect(JSON.parse(readFileSync(settingsPath, "utf8")).permissions).toBeUndefined();
  });

  it("re-installing removes the retired rules secretgate added — and only those", () => {
    const settingsPath = join(base, "settings.json");
    writeFileSync(settingsPath, JSON.stringify({ permissions: { deny: ["Read(**/*.pem)", "Read(**/*.key)", "Read(./mine)"] } }));
    writeFileSync(`${settingsPath}.secretgate-ownership.json`, JSON.stringify({ deny: ["Read(**/*.pem)", "Read(**/*.key)"] }));
    installClaudeCode({ settingsPath, command: "node /x/secretgate.mjs" });
    const deny: string[] = JSON.parse(readFileSync(settingsPath, "utf8")).permissions.deny;
    expect(deny).not.toContain("Read(**/*.pem)");
    expect(deny).not.toContain("Read(**/*.key)");
    expect(deny).toEqual(["Read(./mine)"]);
    const owned: string[] = JSON.parse(readFileSync(`${settingsPath}.secretgate-ownership.json`, "utf8")).deny;
    expect(owned).toEqual([]);
  });

  it("a pre-ownership (<= 1.4) install loses its retired rules too — seen on a real machine", () => {
    const legacy = [
      "Read(**/.env)",
      "Read(**/.env.local)",
      "Read(**/.env.*.local)",
      "Read(**/*.pem)",
      "Read(**/*.key)",
      "Read(**/id_rsa*)",
      "Read(**/id_ed25519*)",
      "Read(**/id_ecdsa*)",
      "Read(~/.aws/**)",
      "Read(**/.aws/**)",
      "Read(~/.ssh/**)",
      "Read(**/.ssh/**)",
      "Read(~/.kube/config)",
      "Read(**/.kube/config)",
      "Read(**/.netrc)",
      "Read(**/.npmrc)",
      "Read(**/.docker/config.json)",
      "Read(**/credentials.json)",
    ];
    const settingsPath = join(base, "legacy.json");
    writeFileSync(settingsPath, JSON.stringify({ permissions: { deny: legacy } }));
    installClaudeCode({ settingsPath, command: "node /x/secretgate.mjs" });
    // Every rule of it is secretgate's, and none is installed any more.
    expect(JSON.parse(readFileSync(settingsPath, "utf8")).permissions?.deny).toBeUndefined();
  });

  it("a lone rule the user wrote themselves is never removed", () => {
    const settingsPath = join(base, "mine.json");
    writeFileSync(settingsPath, JSON.stringify({ permissions: { deny: ["Read(**/*.pem)"] } }));
    installClaudeCode({ settingsPath, command: "node /x/secretgate.mjs" });
    expect(JSON.parse(readFileSync(settingsPath, "utf8")).permissions.deny).toContain("Read(**/*.pem)");
  });
});

describe("another tool's hooks are never taken for secretgate's", () => {
  it("recognises only `hook <agent> <secretgate event>`", () => {
    expect(isSecretgateHook('node "/x/secretgate.mjs" hook codex pre-tool-use', "codex")).toBe(true);
    expect(isSecretgateHook("secretgate hook claude-code user-prompt-submit", "claude-code")).toBe(true);
    expect(isSecretgateHook("SCOPELET_CONFIG_DIR=/x /x/scopelet hook codex", "codex")).toBe(false);
    expect(isSecretgateHook("/x/scopelet hook claude-code", "claude-code")).toBe(false);
  });

  it("install keeps a foreign `hook codex` handler on the same event", () => {
    const codexDir = join(base, "codex");
    mkdirSync(codexDir, { recursive: true });
    writeFileSync(
      join(codexDir, "hooks.json"),
      JSON.stringify({ hooks: { PreToolUse: [{ matcher: ".*", hooks: [{ type: "command", command: "/x/scopelet hook codex" }] }] } }),
    );
    installCodex({ codexDir, command: "node /x/secretgate.mjs" });
    const hooks = JSON.parse(readFileSync(join(codexDir, "hooks.json"), "utf8")).hooks.PreToolUse.flatMap((g: { hooks: Array<{ command: string }> }) =>
      g.hooks.map((h) => h.command),
    );
    expect(hooks).toContain("/x/scopelet hook codex");
    expect(hooks).toContain("node /x/secretgate.mjs hook codex pre-tool-use");
  });
});

describe("audit · shell constructs that reached a sensitive file", () => {
  it.each([
    "cat <<E\nE\ncat .env",
    "cat $'.env\\x00junk'",
    "cat .e{m..o}v",
    "cat <<EOF\n`cat .env`\nEOF",
    "sudo -u root cat .env",
    "nice -n 5 cat .env",
    "timeout -k 1 5 cat .env",
    "env -u FOO cat .env",
    "env -S 'cat .env'",
    "doas cat .env",
    "bash -o pipefail -c 'cat .env'",
    "bash -c 'cat $1' x .env",
    'cd "$(echo x)" && cat .env',
    "cat ~root/.env",
    "cat $DIR/.env",
    "perl -pe1 .env",
    "ruby -ne print .env",
    "python3 tool.py .env",
    "xargs -a .env echo",
    'bash <<< "cat .env"',
    "ln -s .env notes.txt && cat notes.txt",
    "mv .env notes.txt",
    "grep -r REAL .",
    "grep -R REAL",
    "rg --hidden REAL",
    "find . -name '*' -exec cat {} +",
    "tar cf - .",
    "zip -r out.zip .",
    "git --git-dir=.git show HEAD:.env",
    "git -C src show HEAD:../.env",
    "grep --color KEY .env",
    "grep --colour KEY .env",
    "grep --context KEY .env",
    "sed -n -l p .env",
    "python3 -m tokenize .env",
  ])("masks the output of %j", async (command) => {
    expect(await decide("Bash", { command })).toBe("mask-output");
  });

  it.each([
    "cat > doc.md <<EOF\ncat ~/.ssh/id_rsa\nEOF",
    "grep -rn --include=*.ts foo src",
    "grep -r foo testdata",
    "grep -rn --include=*.ts foo .",
    "rg -n REAL testdata",
    "find . -name '*.ts'",
    "find testdata -exec cat {} +",
    "mv .env .env.bak",
    "ls [z-a]",
    "cat '[z-a]'",
    "node --env-file=.env server.js",
    "python3 tool.py src/server.ts",
  ])("allows %j", async (command) => {
    expect(await decide("Bash", { command })).toBeUndefined();
  });

  // A fixture directory is readable. Moving the real `.env` there used to be
  // allowed (the new name is still `.env`, so it "stays sensitive"), and the
  // file could then be read as a fixture.
  it.each([
    "mv .env testdata/.env",
    "mv .env tests/fixtures/",
    "ln .env __mocks__/.env",
    "mv src/server.key tests/fixtures/second.key",
    "mv .env testdata/.env && cat testdata/.env",
  ])("masks the output of %j: a fixture directory is not a place to park a real secret", async (command) => {
    expect(await decide("Bash", { command })).toBe("mask-output");
  });

  // The same move, in the other spellings a shell has for it.
  it.each([
    "mv -t tests .env",
    "mv -t testdata/ .env",
    "mv -vt tests .env",
    "mv --target-directory tests .env",
    "ln -t __mocks__ .env",
    "git mv src/server.key tests/fixtures/second.key",
    "git mv -k .env tests/.env",
    "git -C . mv .env tests/",
    "ditto .env tests/.env",
    "find . -maxdepth 1 -name .env -exec mv {} tests/ ;",
    "find src -name '*.key' -exec ln {} tests/fixtures/ ;",
    "find . -type f -exec mv -t testdata {} ;",
    "find src -name '*.key' -exec mv {} {}.txt ;",
    "find . -name .env -execdir mv {} tests/ ;",
  ])("masks the output of %j", async (command) => {
    expect(await decide("Bash", { command })).toBe("mask-output");
  });

  it.each([
    "mv tests/fixtures/server.key tests/fixtures/old.key",
    "mv -t src tests/fixtures/server.key",
    "git mv tests/fixtures/server.key tests/fixtures/old.key",
    "git mv src/a.ts src/b.ts",
    "git mv .env .env.bak",
    "find . -name '*.log' -exec mv {} testdata/ ;",
    // A project that merely CONTAINS a .env and a key file: moving or linking
    // them through find leaves them under names that are still masked,
    // exactly as `mv src/server.key lib/` does.
    "mv src/server.key lib/",
    "find . -path ./node_modules -prune -o -type f -name '*.js' -exec mv {} dist/ ;",
    "find . \\( -name '*.js' -o -name '*.mjs' \\) -exec mv {} dist/ ;",
    "find . -not -name '*.env' -type f -exec mv {} dist/ ;",
    "find src -type f -exec mv {} lib/ ;",
    "find . -maxdepth 1 -type f -exec mv {} archive/ ;",
    "find . -type f -exec ln -s {} links/ ;",
    "find . -name .env -exec mv {} {}.bak ;",
  ])("still allows %j: no real secret changes place", async (command) => {
    expect(await decide("Bash", { command })).toBeUndefined();
  });

  it("a recursive read of a tree holding a real key is masked, and says which file", async () => {
    const r = await preTool("Bash", { command: "grep -r foo src" });
    expect(r.action).toBe("mask-output");
    expect(r.message).toContain("server.key");
  });

  it("rg skips hidden and .gitignored files, as it does by default", async () => {
    expect(await decide("Bash", { command: "rg REAL" })).toBe("mask-output"); // src/server.key is read
    mkdirSync(join(proj, ".git"));
    writeFileSync(join(proj, ".gitignore"), "# keys stay local\n*.key\n");
    expect(await decide("Bash", { command: "rg REAL" })).toBeUndefined(); // .env is hidden, the key ignored
    expect(await decide("Bash", { command: "rg --no-ignore REAL" })).toBe("mask-output");
    expect(await decide("Bash", { command: "rg -uu REAL" })).toBe("mask-output");
  });

  it("outside a git repository rg reads .gitignored files, and so does the check", async () => {
    writeFileSync(join(proj, ".gitignore"), "*.key\n");
    expect(await decide("Bash", { command: "rg REAL" })).toBe("mask-output");
  });

  it("a fixture is exempt only when it exists", async () => {
    expect(await decide("Bash", { command: "cat testdata/.env" })).toBeUndefined();
    expect(await decide("Bash", { command: "cat testdata/missing/../../.env" })).toBe("mask-output");
    expect(await decide("Read", { file_path: "tests/fixtures/nope/.env" })).toBe("mask-output");
  });

  it("a recursive read too large to check is masked", async () => {
    const big = join(proj, "big");
    mkdirSync(big);
    for (let i = 0; i < 205; i++) {
      const d = join(big, `d${i}`);
      mkdirSync(d);
      for (let j = 0; j < 100; j++) writeFileSync(join(d, `f${j}`), "");
    }
    const r = await preTool("Bash", { command: "grep -r x big" });
    expect(r.action).toBe("mask-output");
    expect(r.message).toMatch(/too many/);
  }, 60_000);
});
