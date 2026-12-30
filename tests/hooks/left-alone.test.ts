import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { handleClaudeCode } from "../../src/hooks/claude-code.js";
import { CheckLateError, sensitiveFileBelow, withPathCache } from "../../src/paths.js";
import { replaceMentions } from "../../src/scope.js";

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

  it("a filter on what a directory holds does not name the directory", async () => {
    file("config/credentials.json", "{}\n");
    file("package.json", "{}\n");
    file(".gitignore", "config/\n");
    expect(await masked("rg -g 'config/**' -g '*.json' name .")).toBe(false);
    expect(await masked("rg -g 'config/' -g '*.json' name .")).toBe(true);
    file(".gitignore", "\n");
    expect(await masked("rg -g 'config/**' -g '*.json' name .")).toBe(true);
  });

  it("the last word on the case of names counts", async () => {
    file("config/credentials.json", "{}\n");
    const filters = "-g package.json -g CREDENTIALS.JSON name .";
    expect(await masked(`rg --glob-case-insensitive --no-glob-case-insensitive ${filters}`)).toBe(false);
    expect(await masked(`rg --no-glob-case-insensitive --glob-case-insensitive ${filters}`)).toBe(true);
  });

  it("are given up on in time, however many they are", () => {
    for (let i = 0; i < 400; i++) file(`flat/file${i}.txt`, "");
    const globs = Array.from({ length: 4000 }, (_, i) => ({ glob: `!*${i}*/**`, base: proj }));
    const walk = { hidden: true, ignore: false, include: [], exclude: [], excludeDir: [], globs };
    const check = () => withPathCache(() => sensitiveFileBelow(join(proj, "flat"), walk, undefined, proj), performance.now() + 25);
    expect(check).toThrow(CheckLateError);
  });
});

describe("a default that is not used", () => {
  it("runs nothing", async () => {
    expect(await masked(`sh -c 'echo "\${1:-$(cat .env)}"' _ hello`)).toBe(false);
    expect(await masked(`sh -c 'echo "\${1-$(cat .env)}"' _ hello`)).toBe(false);
    expect(await masked(`sh -c 'echo "\${1:-$(cat .env)}"' _ ''`)).toBe(true);
    expect(await masked(`sh -c 'echo "\${1:+$(cat .env)}"' _ hello`)).toBe(true);
    expect(await masked(`echo "\${NAME:-$(cat .env)}"`)).toBe(true);
    expect(await masked(`sh -c 'echo "\${1-$(cat .env)}"' _ ''`)).toBe(false);
    expect(await masked(`sh -c 'echo "\${1:+$(cat .env)}"' _ ''`)).toBe(false);
    expect(await masked(`sh -c 'echo "\${1+$(cat .env)}"' _`)).toBe(false);
    expect(await masked(`sh -c 'echo "\${1+$(cat .env)}"' _ ''`)).toBe(true);
    expect(await masked(`sh -c 'echo "\${1-$(cat .env)}"' _`)).toBe(true);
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
    expect(await masked(`find data -type f -execdir sh -c 'echo "$1" | sed "s,^./,,"' _ {} \\;`)).toBe(false);
    expect(await masked(`find data -type f -exec sh -c 'echo "$1" | grep -F "$1"' _ {} \\;`)).toBe(false);
    expect(await masked(`find data -type f -exec sh -c 'echo "$1" | xargs basename' _ {} \\;`)).toBe(false);
    expect(await masked("find data -type f -exec grep -l COLOR {} +")).toBe(false);
    expect(await masked("find data -type f -exec grep COLOR {} +")).toBe(true);
    expect(await masked(`find data -type f -execdir sh -c 'sed "s,a,b," "$1"' _ {} \\;`)).toBe(true);
    expect(await masked("find data -type f -execdir sh -c 'cat .env' \\;")).toBe(true);
    expect(await masked(`find data -type f -exec sh -c 'grep COLOR "$1"' _ {} \\;`)).toBe(true);
    expect(await masked(`find data -type f -exec sh -c 'grep -r COLOR "$1"' _ {} \\;`)).toBe(true);
    expect(await masked(`find data -type f -exec sh -c 'f=$1; sed "s,a,b," "$f"' _ {} \\;`)).toBe(true);
    expect(await masked(`find data -type f -exec sh -c 'xargs -a "$1" echo' _ {} \\;`)).toBe(true);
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

  it("a search that prints names or counts only", async () => {
    for (const cmd of ["grep", "zgrep", "bzgrep", "xzgrep", "rg"])
      for (const flag of ["-l", "-c", "-q"]) expect(await masked(`${cmd} ${flag} COLOR .env && echo done`), `${cmd} ${flag}`).toBe(false);
    // The files it names are read next.
    for (const command of ["grep -l COLOR .env | xargs cat", "cat $(grep -l COLOR .env)", 'rg -l COLOR .env | while read f; do cat "$f"; done'])
      expect(await masked(command), command).toBe(true);
    // The value of an option is not a list of options.
    expect(await masked("grep -ecl .env")).toBe(true);
    expect(await masked("grep -ic COLOR .env")).toBe(false);
  });

  it("two files compared without showing them", async () => {
    for (const command of ["diff -q .env README.md", "diff --brief .env README.md", "cmp .env README.md", "cmp -s .env README.md"])
      expect(await masked(command), command).toBe(false);
    for (const command of ["diff .env README.md", "diff -u README.md .env", "cmp -l .env README.md"]) expect(await masked(command), command).toBe(true);
  });

  it("what shuf is given to shuffle, and where it writes", async () => {
    expect(await masked("shuf -e .env README.md")).toBe(false);
    expect(await masked("shuf -en1 .env README.md")).toBe(false);
    expect(await masked("shuf -o .env README.md && echo done")).toBe(false);
    expect(await masked("shuf -n 1 .env")).toBe(true);
    expect(await masked("shuf .env")).toBe(true);
  });
});

describe("two mentions whose names share a start", () => {
  it("each keeps its own name", () => {
    file(".env!", "# ordinary\n");
    const names = (text: string) => replaceMentions(text, new Map([[".env", "'COPY'"]]), proj);
    expect(names("Compare @.env and @.env!")).toBe("Compare 'COPY' and @.env!");
    expect(names("Compare @.env! and @.env")).toBe("Compare @.env! and 'COPY'");
  });

  it("many out-of-scope ones are taken out in one pass", async () => {
    file(".secretgate.json", JSON.stringify({ scope: { deny: ["docs/**"] } }));
    const cost = async (n: number): Promise<number> => {
      for (let i = 0; i < n; i++) file(`docs/a${i}.md`, "hello\n");
      const prompt = Array.from({ length: n }, (_, i) => `@./docs/a${i}.md`).join(" ");
      const event = JSON.stringify({ session_id: "many", cwd: proj, prompt });
      const times: number[] = [];
      for (let run = 0; run < 3; run++) {
        const before = process.cpuUsage();
        await handleClaudeCode("user-prompt-submit", event);
        times.push(process.cpuUsage(before).user);
      }
      return times.sort((a, b) => a - b)[1]!;
    };
    // Four times the mentions: about four times the work, sixteen when each one reads the whole prompt again.
    const few = await cost(100);
    expect(await cost(400)).toBeLessThan(few * 9);
  }, 60_000);
});
