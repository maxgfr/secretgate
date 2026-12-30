import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { handleClaudeCode } from "../../src/hooks/claude-code.js";
import { replaceMention } from "../../src/scope.js";

// What looks like a read of a sensitive file and is not one: the output must
// come back as it was. Each case has a neighbour that is one, and is masked.
let home: string;
let proj: string;

const file = (path: string, text: string) => {
  mkdirSync(dirname(join(proj, path)), { recursive: true });
  writeFileSync(join(proj, path), text);
};

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "secretgate-alone-"));
  proj = realpathSync(mkdtempSync(join(tmpdir(), "secretgate-alone-proj-")));
  mkdirSync(join(proj, ".git"));
  file(".env", "COLOR=Blu3Moon9xyz\n");
  file("README.md", "copy .env.example\n");
  process.env.SECRETGATE_HOME = home;
});

afterEach(() => {
  delete process.env.SECRETGATE_HOME;
  rmSync(home, { recursive: true, force: true });
  rmSync(proj, { recursive: true, force: true });
});

let calls = 0;
/** Is what this command prints masked as the content of a sensitive file? */
async function masked(command: string): Promise<boolean> {
  // A value masked by the case before would be masked in this one, whatever it reads.
  rmSync(home, { recursive: true, force: true });
  const event = { session_id: "alone", cwd: proj, tool_name: "Bash", tool_input: { command }, tool_use_id: `t${++calls}` };
  await handleClaudeCode("pre-tool-use", JSON.stringify(event));
  const tool_response = { stdout: "COLOR=Blu3Moon9xyz\n", stderr: "", interrupted: false, isImage: false };
  const { stdout } = await handleClaudeCode("post-tool-use", JSON.stringify({ ...event, tool_response }));
  return stdout.includes("SECRETGATE_");
}

describe("ripgrep's own file filters", () => {
  it("a filter with a directory in it starts at the searched directory", async () => {
    file("src/index.ts", "ok\n");
    file("vendor/src/.env", "ok\n");
    expect(await masked("rg --hidden -g 'src/*' ok .")).toBe(false);
    expect(await masked("rg --hidden -g '**/src/*' ok .")).toBe(true);
    expect(await masked("rg --hidden -g 'vendor/src/*' ok .")).toBe(true);
  });

  it("the last filter that matches wins, a directory left out stays out", async () => {
    file(".env", "");
    rmSync(join(proj, ".env"));
    file("config/credentials.json", "name\n");
    file("package.json", "name\n");
    expect(await masked("rg -g '*.json' -g '!config/**' name .")).toBe(false);
    expect(await masked("rg -g '*.json' -g '!config' name .")).toBe(false);
    expect(await masked("rg -g '*.json' -g '!credentials.json' name .")).toBe(false);
    expect(await masked("rg -g '!credentials.json' -g '*.json' name .")).toBe(true);
    expect(await masked("rg -g '*.json' -g '!src/**' name .")).toBe(true);
  });
});

describe("a default that is not used", () => {
  it("runs nothing", async () => {
    expect(await masked(`sh -c 'echo "\${1:-$(cat .env)}"' _ hello`)).toBe(false);
    expect(await masked(`sh -c 'echo "\${1-$(cat .env)}"' _ hello`)).toBe(false);
    expect(await masked(`sh -c 'echo "\${1:-$(cat .env)}"' _ ''`)).toBe(true);
    expect(await masked(`sh -c 'echo "\${1:+$(cat .env)}"' _ hello`)).toBe(true);
    expect(await masked(`echo "\${NAME:-$(cat .env)}"`)).toBe(true);
  });
});

describe("a script find runs on names", () => {
  it("reads no file when the names only go through a pipe", async () => {
    file("data/.env", "");
    expect(await masked(`find data -type f -exec sh -c 'echo "$1" | sed "s,^data/,,"' _ {} \\;`)).toBe(false);
    expect(await masked(`find data -type f -exec sh -c 'basename "$1" | tr a-z A-Z' _ {} \\;`)).toBe(false);
    expect(await masked(`find data -type f -exec sh -c 'sed "s,a,b," "$1"' _ {} \\;`)).toBe(true);
    expect(await masked(`find data -type f -exec sh -c 'cat "$@" | sed "s,a,b,"' _ {} +`)).toBe(true);
    expect(await masked(`find data -type f -exec sh -c 'sed s,a,b, < "$1"' _ {} \\;`)).toBe(true);
    expect(await masked(`find data -type f -exec sh -c 'echo "$1" | xargs cat' _ {} \\;`)).toBe(true);
    expect(await masked(`find data -type f -exec sh -c 'for f; do cat "$f"; done' _ {} +`)).toBe(true);
    expect(await masked("find data -type f -exec sh -c 'cat {}' \\;")).toBe(true);
  });
});

describe("words that are not files to read", () => {
  it("the pattern of zgrep and its kin", async () => {
    for (const cmd of ["zgrep", "zegrep", "zfgrep", "bzgrep", "xzgrep"]) {
      expect(await masked(`${cmd} .env README.md`), cmd).toBe(false);
      expect(await masked(`${cmd} -e COLOR .env`), cmd).toBe(true);
      expect(await masked(`${cmd} COLOR .env`), cmd).toBe(true);
    }
  });

  it("the pattern of git grep, numbered lines or not", async () => {
    for (const flag of ["", "-n ", "-in ", "-A 2 "]) expect(await masked(`git grep ${flag}'\\.env' README.md`), flag).toBe(false);
    expect(await masked("git grep -n -e COLOR .env")).toBe(true);
    expect(await masked("git grep -n COLOR .env")).toBe(true);
    expect(await masked("git grep -n COLOR")).toBe(true);
  });

  it("two files compared without showing them", async () => {
    for (const command of ["diff -q .env README.md", "diff --brief .env README.md", "cmp .env README.md", "cmp -s .env README.md"])
      expect(await masked(command), command).toBe(false);
    for (const command of ["diff .env README.md", "diff -u README.md .env", "cmp -l .env README.md"]) expect(await masked(command), command).toBe(true);
  });

  it("what shuf is given to shuffle, and where it writes", async () => {
    expect(await masked("shuf -e .env README.md")).toBe(false);
    expect(await masked("shuf -o .env README.md && echo done")).toBe(false);
    expect(await masked("shuf -n 1 .env")).toBe(true);
    expect(await masked("shuf .env")).toBe(true);
  });
});

describe("two mentions whose names share a start", () => {
  it("each keeps its own name", () => {
    file(".env!", "# ordinary\n");
    const names = (text: string) => replaceMention(text, ".env", "'COPY'", proj);
    expect(names("Compare @.env and @.env!")).toBe("Compare 'COPY' and @.env!");
    expect(names("Compare @.env! and @.env")).toBe("Compare @.env! and 'COPY'");
  });
});
