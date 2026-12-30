// Which Claude Code `init` writes the settings for: the PostToolBatch hook is
// written only for one known to tolerate it (2.1.101 or later), so a `claude`
// whose version cannot be found loses the failed-call check.
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { run } from "../src/cli.js";

let home: string;
let work: string;
const saved = { HOME: process.env.HOME, CLAUDE_CONFIG_DIR: process.env.CLAUDE_CONFIG_DIR, PATH: process.env.PATH, cwd: process.cwd() };

function capture() {
  const out: string[] = [];
  return {
    io: { stdout: (s: string) => out.push(s), stderr: (_: string) => {}, stdin: () => Promise.resolve("") },
    text: () => out.join(""),
  };
}

// A program that leaves a mark when it runs, and claims an old Claude Code: run
// for its version, it would also take the failed-call check out.
function program(file: string, mark: string, version = "2.0.0") {
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, `#!/bin/sh\ntouch "${join(home, mark)}"\necho "${version} (Claude Code)"\n`);
  chmodSync(file, 0o755);
}

// What `npm install --prefix <prefix> @anthropic-ai/claude-code` lays out:
// node_modules/.bin/claude links into the package, next to its package.json.
function npmPrefix(prefix: string, mark: string, pkg = { name: "@anthropic-ai/claude-code", version: "2.1.263" }) {
  const pkgDir = join(prefix, "node_modules", ...pkg.name.split("/"));
  program(join(pkgDir, "bin", "claude.exe"), mark);
  writeFileSync(join(pkgDir, "package.json"), JSON.stringify({ ...pkg, bin: { claude: "bin/claude.exe" } }));
  mkdirSync(join(prefix, "node_modules", ".bin"), { recursive: true });
  symlinkSync(join("..", ...pkg.name.split("/"), "bin", "claude.exe"), join(prefix, "node_modules", ".bin", "claude"));
  return join(prefix, "node_modules", ".bin");
}

async function initAndStatus(pathEntries: string[]) {
  process.env.PATH = [...pathEntries, "/usr/bin", "/bin"].join(":");
  const install = capture();
  expect(await run(["install", "--claude-code"], install.io)).toBe(0);
  const status = capture();
  await run(["status"], status.io);
  const events = Object.keys(JSON.parse(readFileSync(join(home, ".claude", "settings.json"), "utf8")).hooks);
  return { install: install.text(), status: status.text(), events };
}

beforeEach(() => {
  home = realpathSync(mkdtempSync(join(tmpdir(), "secretgate-ccv-home-")));
  work = realpathSync(mkdtempSync(join(tmpdir(), "secretgate-ccv-work-")));
  process.env.SECRETGATE_HOME = join(home, ".secretgate");
  process.env.HOME = home;
  process.env.CLAUDE_CONFIG_DIR = join(home, ".claude");
  delete process.env.SECRETGATE_CLAUDE_CODE_VERSION;
  process.chdir(work);
});

afterEach(() => {
  process.chdir(saved.cwd);
  process.env.HOME = saved.HOME;
  process.env.CLAUDE_CONFIG_DIR = saved.CLAUDE_CONFIG_DIR;
  process.env.PATH = saved.PATH;
  delete process.env.SECRETGATE_HOME;
  rmSync(home, { recursive: true, force: true });
  rmSync(work, { recursive: true, force: true });
});

describe.runIf(process.platform !== "win32")("claude code version detection", () => {
  it("reads a local npm prefix's version from its package.json, without running it", async () => {
    const bin = npmPrefix(join(home, "tools"), "ran-prefix");
    const r = await initAndStatus([bin]);
    expect(r.install).not.toContain("failed-call check NOT installed");
    expect(r.events).toContain("PostToolBatch");
    expect(r.status).toContain("wired (5 hooks");
    expect(r.status).not.toContain("no PostToolBatch hook");
    expect(existsSync(join(home, "ran-prefix"))).toBe(false);
  });

  it("does not trust a node_modules/.bin inside the project, nor run it", async () => {
    const bin = npmPrefix(work, "ran-project", { name: "@anthropic-ai/claude-code", version: "9.9.9" });
    const r = await initAndStatus([bin]);
    expect(r.install).toContain("failed-call check NOT installed");
    expect(r.install).toContain("could not be found");
    expect(r.events).not.toContain("PostToolBatch");
    expect(r.status).toContain("no PostToolBatch hook");
    expect(r.status).toContain("could not be found");
    expect(existsSync(join(home, "ran-project"))).toBe(false);
  });

  it("does not trust a link outside the project that leads into it", async () => {
    npmPrefix(work, "ran-project", { name: "@anthropic-ai/claude-code", version: "9.9.9" });
    const link = join(home, "links");
    mkdirSync(link);
    symlinkSync(join(work, "node_modules", "@anthropic-ai", "claude-code", "bin", "claude.exe"), join(link, "claude"));
    const r = await initAndStatus([link]);
    expect(r.install).toContain("could not be found");
    expect(r.events).not.toContain("PostToolBatch");
    expect(existsSync(join(home, "ran-project"))).toBe(false);
  });

  it("takes no version from another package's package.json, and runs nothing in node_modules/.bin", async () => {
    const bin = npmPrefix(join(home, "tools"), "ran-other", { name: "not-claude-code", version: "9.9.9" });
    const r = await initAndStatus([bin]);
    expect(r.install).toContain("could not be found");
    expect(r.events).not.toContain("PostToolBatch");
    expect(existsSync(join(home, "ran-other"))).toBe(false);
  });

  it("still asks a native install (no package.json) for its version", async () => {
    // The native installer: ~/.local/bin/claude links to a versioned binary.
    const target = join(home, ".local", "share", "claude", "versions", "2.1.263");
    program(target, "ran-native", "2.1.263");
    mkdirSync(join(home, ".local", "bin"), { recursive: true });
    symlinkSync(target, join(home, ".local", "bin", "claude"));
    const r = await initAndStatus([join(home, ".local", "bin")]);
    expect(r.install).not.toContain("failed-call check NOT installed");
    expect(r.events).toContain("PostToolBatch");
    expect(existsSync(join(home, "ran-native"))).toBe(true);
  });

  it("follows PATH order: an untrusted project entry first does not hide the prefix after it", async () => {
    const project = npmPrefix(work, "ran-project", { name: "@anthropic-ai/claude-code", version: "9.9.9" });
    const prefix = npmPrefix(join(home, "tools"), "ran-prefix");
    const r = await initAndStatus([project, prefix]);
    expect(r.events).toContain("PostToolBatch");
    expect(existsSync(join(home, "ran-project"))).toBe(false);
    expect(existsSync(join(home, "ran-prefix"))).toBe(false);
  });
});
