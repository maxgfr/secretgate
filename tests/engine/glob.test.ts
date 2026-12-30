import { describe, expect, it } from "vitest";
import { pathMatchesGlob } from "../../src/engine/allowlist.js";
import { sensitivePathMatch, sensitiveShellRead } from "../../src/paths.js";
import { analyzeShell } from "../../src/shell-paths.js";

describe("pathMatchesGlob — **/ matches whole segments, not filename prefixes", () => {
  it("**/.env matches the file .env at any depth but NOT restored.env", () => {
    expect(pathMatchesGlob(".env", "**/.env")).toBe(true);
    expect(pathMatchesGlob("foo/.env", "**/.env")).toBe(true);
    expect(pathMatchesGlob("a/b/c/.env", "**/.env")).toBe(true);
    expect(pathMatchesGlob("restored.env", "**/.env")).toBe(false);
    expect(pathMatchesGlob("foo/restored.env", "**/.env")).toBe(false);
    expect(pathMatchesGlob("production.env", "**/.env")).toBe(false);
  });

  it("**/.env.* matches .env.local but not restored.env.bak collisions", () => {
    expect(pathMatchesGlob(".env.local", "**/.env.*")).toBe(true);
    expect(pathMatchesGlob("cfg/.env.production", "**/.env.*")).toBe(true);
    expect(pathMatchesGlob("my.env.local", "**/.env.*")).toBe(false);
  });

  it("* stays within a segment; ** crosses segments", () => {
    expect(pathMatchesGlob("src/app.ts", "src/*.ts")).toBe(true);
    expect(pathMatchesGlob("src/x/app.ts", "src/*.ts")).toBe(false);
    expect(pathMatchesGlob("src/x/app.ts", "src/**/*.ts")).toBe(true);
    expect(pathMatchesGlob("tests/fixtures/a.txt", "tests/fixtures/**")).toBe(true);
  });

  it("**/*.pem matches keys at any depth, not arbitrary .pem-suffixed names mid-path", () => {
    expect(pathMatchesGlob("certs/server.pem", "**/*.pem")).toBe(true);
    expect(pathMatchesGlob("server.pem", "**/*.pem")).toBe(true);
    expect(pathMatchesGlob("notes.txt", "**/*.pem")).toBe(false);
  });
});

describe("pathMatchesGlob — a path without the glob's plain text is told at once", () => {
  it("and answers the same as going through it", () => {
    for (const [path, glob, matches] of [
      ["a/b", "a/**/b", true],
      ["a/x/y/b", "a/**/b", true],
      ["ab", "a*b", true],
      ["acb", "a?b", true],
      ["ab", "a?b", false],
      ["b.env/x", "**/.env", false],
      ["x.pem.txt", "**/*.pem", false],
      ["src", "src/**", true],
      ["", "**", true],
    ] as const)
      expect(pathMatchesGlob(path, glob), `${path} ~ ${glob}`).toBe(matches);
  });
});

describe("sensitivePathMatch — real .env only", () => {
  it("flags real sensitive files", () => {
    expect(sensitivePathMatch("/proj/.env")).toBeDefined();
    expect(sensitivePathMatch("/proj/.env.local")).toBeDefined();
    expect(sensitivePathMatch("/home/u/.ssh/id_rsa")).toBeDefined();
  });

  it("does NOT flag ordinary files that merely end in .env", () => {
    expect(sensitivePathMatch("/proj/restored.env")).toBeUndefined();
    expect(sensitivePathMatch("/proj/production.env")).toBeUndefined();
  });

  it("keeps exempting .env.example and friends", () => {
    expect(sensitivePathMatch("/proj/.env.example")).toBeUndefined();
    expect(sensitivePathMatch("/proj/.env.sample")).toBeUndefined();
  });

  it("catches case variants so .ENV / ID_RSA can't evade on macOS/Windows", () => {
    expect(sensitivePathMatch("/proj/.ENV")).toBeDefined();
    expect(sensitivePathMatch("/proj/.Env")).toBeDefined();
    expect(sensitivePathMatch("/home/u/.SSH/ID_RSA")).toBeDefined();
    expect(sensitivePathMatch("/proj/SECRET.PEM")).toBeDefined();
  });
});

const sensitiveRead = (command: string) => sensitiveShellRead(analyzeShell(command, { cwd: process.cwd() }), undefined, process.cwd())?.raw;

describe("sensitiveShellRead — read commands only", () => {
  it("denies reads of sensitive files", () => {
    expect(sensitiveRead("cat .env")).toBe(".env");
    expect(sensitiveRead("head -n5 ~/.aws/credentials")).toBeDefined();
    expect(sensitiveRead("ls src && cat /proj/.env | grep KEY")).toBeDefined();
  });

  it("does NOT deny WRITING to an env-suffixed file (restore target)", () => {
    expect(sensitiveRead("echo 'CI_TOKEN=x' > restored.env")).toBeUndefined();
    expect(sensitiveRead("printf 'K=v\\n' > production.env")).toBeUndefined();
  });

  it("does NOT deny innocuous commands", () => {
    expect(sensitiveRead("ls -la src/")).toBeUndefined();
    expect(sensitiveRead("git status")).toBeUndefined();
    expect(sensitiveRead("npm run build")).toBeUndefined();
  });
});

describe("pathMatchesGlob — braces and linear time", () => {
  it("supports {a,b} alternations, nested, and keeps comma-less braces literal", () => {
    expect(pathMatchesGlob("src/a.ts", "{src,lib}/**")).toBe(true);
    expect(pathMatchesGlob("lib/x/y.js", "{src,lib}/**/*.{ts,js}")).toBe(true);
    expect(pathMatchesGlob("docs/a.md", "{src,lib}/**")).toBe(false);
    expect(pathMatchesGlob("a{b}c", "a{b}c")).toBe(true);
  });

  it("does not backtrack on crafted globs (a repo's scope must not stall a hook)", () => {
    const t = performance.now();
    expect(pathMatchesGlob("a".repeat(4000), "**a**a**a**a**a**a**a**b")).toBe(false);
    expect(pathMatchesGlob(`${"x/".repeat(500)}y`, "**/**/**/**/**/z")).toBe(false);
    expect(performance.now() - t).toBeLessThan(500);
  });
});
