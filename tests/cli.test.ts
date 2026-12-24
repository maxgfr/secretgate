import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { run } from "../src/cli.js";
import { VERSION } from "../src/version.js";
import { FAKE } from "./fixtures/fake-tokens.js";

function capture() {
  const out: string[] = [];
  const err: string[] = [];
  return {
    io: { stdout: (s: string) => out.push(s), stderr: (s: string) => err.push(s) },
    out,
    err,
  };
}

describe("cli router", () => {
  it("--version prints the version and exits 0", async () => {
    const { io, out } = capture();
    const code = await run(["--version"], io);
    expect(code).toBe(0);
    expect(out.join("")).toContain(VERSION);
  });

  it("no arguments prints usage and exits 2", async () => {
    const { io, err } = capture();
    const code = await run([], io);
    expect(code).toBe(2);
    expect(err.join("")).toContain("Usage");
  });

  it("an unknown command prints usage and exits 2", async () => {
    const { io, err } = capture();
    const code = await run(["frobnicate"], io);
    expect(code).toBe(2);
    expect(err.join("")).toContain("Unknown command");
  });

  it("--help lists every public command", async () => {
    const { io, out } = capture();
    const code = await run(["--help"], io);
    expect(code).toBe(0);
    const help = out.join("");
    for (const cmd of ["install", "uninstall", "status", "scan", "pipe", "allow", "vault", "disable", "enable", "hook"]) {
      expect(help).toContain(cmd);
    }
  });
});

describe("scan — gitleaks hybrid findings", () => {
  it("are placed at the line gitleaks reports, in file order", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sg-hybrid-"));
    const bin = join(dir, "bin");
    const repo = join(dir, "repo");
    const savedPath = process.env.PATH;
    const savedCwd = process.cwd();
    try {
      for (const d of [bin, repo]) mkdirSync(d, { recursive: true });
      // A stub gitleaks: a file holding `extra-value-1` gets one finding, on line 3.
      writeFileSync(
        join(bin, "gitleaks"),
        `#!/bin/sh\ninput=$(cat)\ncase "$input" in *extra-value-1*) echo '[{"RuleID":"stub","Secret":"extra-value-1","StartLine":3}]' > "$8"; exit 99;; esac\necho '[]' > "$8"\nexit 0\n`,
      );
      chmodSync(join(bin, "gitleaks"), 0o755);
      writeFileSync(join(repo, "a.txt"), `token ${FAKE.githubPat}\nextra-value-1\nextra-value-1 again\n`);
      writeFileSync(join(repo, "b.txt"), `token ${FAKE.githubPat}\n`);
      process.env.PATH = `${bin}:${savedPath}`;
      process.chdir(repo);
      vi.resetModules();
      const { run: freshRun } = await import("../src/cli.js");
      const { io, out } = capture();
      await freshRun(["scan", ".", "--json"], io);
      const findings = JSON.parse(out.join("")).findings as Array<{ path: string; line: number; ruleId: string }>;
      expect(findings.map((f) => `${f.path}:${f.line}`)).toEqual(["a.txt:1", "a.txt:3", "b.txt:1"]);
      expect(findings[1]!.ruleId).toBe("gitleaks:stub");
    } finally {
      process.env.PATH = savedPath;
      process.chdir(savedCwd);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reads a file only once there is room for its process, not the whole tree first", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sg-hybrid-"));
    const bin = join(dir, "bin");
    const repo = join(dir, "repo");
    const savedPath = process.env.PATH;
    const savedCwd = process.cwd();
    try {
      for (const d of [bin, repo]) mkdirSync(d, { recursive: true });
      // The first process to run writes the last file: a scan that read it before then finds nothing.
      writeFileSync(
        join(bin, "gitleaks"),
        `#!/bin/sh\ncat > /dev/null\necho 'token ${FAKE.githubPat}' > "$8.z"\nmv "$8.z" '${join(repo, "z.txt")}'\necho '[]' > "$8"\n`,
      );
      chmodSync(join(bin, "gitleaks"), 0o755);
      for (let i = 10; i < 34; i++) writeFileSync(join(repo, `f${i}.txt`), "nothing\n");
      writeFileSync(join(repo, "z.txt"), "nothing\n");
      process.env.PATH = `${bin}:${savedPath}`;
      process.chdir(repo);
      vi.resetModules();
      const { run: freshRun } = await import("../src/cli.js");
      const { io, out } = capture();
      await freshRun(["scan", ".", "--json"], io);
      const findings = JSON.parse(out.join("")).findings as Array<{ path: string }>;
      expect(findings.map((f) => f.path)).toEqual(["z.txt"]);
    } finally {
      process.env.PATH = savedPath;
      process.chdir(savedCwd);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // gitleaks' own generic rule flags what the JS engine drops on purpose: the
  // second engine must not bring those back.
  it("leave out what the JS engine drops by context", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sg-hybrid-"));
    const bin = join(dir, "bin");
    const repo = join(dir, "repo");
    const savedPath = process.env.PATH;
    const savedCwd = process.cwd();
    try {
      for (const d of [bin, repo]) mkdirSync(d, { recursive: true });
      const example = "ghp_" + "PersonalAccessToken0124567890" + "0000000";
      const found = [
        { RuleID: "generic-api-key", Secret: "obj1Keys.length", StartLine: 1 },
        { RuleID: "github-pat", Secret: example, StartLine: 2 },
        { RuleID: "generic-api-key", Secret: "extra-value-1", StartLine: 3 },
      ];
      writeFileSync(join(bin, "gitleaks"), `#!/bin/sh\ncat > /dev/null\necho '${JSON.stringify(found)}' > "$8"\nexit 99\n`);
      chmodSync(join(bin, "gitleaks"), 0o755);
      writeFileSync(join(repo, "a.js"), `var obj1KeysLength = obj1Keys.length;\nauth("${example}");\nsetting: extra-value-1\n`);
      process.env.PATH = `${bin}:${savedPath}`;
      process.chdir(repo);
      vi.resetModules();
      const { run: freshRun } = await import("../src/cli.js");
      const { io, out } = capture();
      await freshRun(["scan", ".", "--json"], io);
      const findings = JSON.parse(out.join("")).findings as Array<{ line: number; ruleId: string }>;
      expect(findings.map((f) => `${f.line}:${f.ruleId}`)).toEqual(["3:gitleaks:generic-api-key"]);
    } finally {
      process.env.PATH = savedPath;
      process.chdir(savedCwd);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // gitleaks decodes base64 too and reports the decoded value, which is not in
  // the file as written: on a line where the JS engine flagged the encoded
  // string, it is the same secret again.
  it("leave out the decoded value of an encoded string the JS engine flagged", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sg-hybrid-"));
    const bin = join(dir, "bin");
    const repo = join(dir, "repo");
    const savedPath = process.env.PATH;
    const savedCwd = process.cwd();
    try {
      for (const d of [bin, repo]) mkdirSync(d, { recursive: true });
      const token = "ghp_" + "Ab3dE6gH9jK2mN5pQ8rS1tU4vW7xY0zC3fG6";
      const found = [
        { RuleID: "github-pat", Secret: token, StartLine: 2 },
        // Absent from the text too, but on no line of an encoded finding: kept.
        { RuleID: "stub", Secret: "absent-value-9", StartLine: 3 },
      ];
      writeFileSync(join(bin, "gitleaks"), `#!/bin/sh\ncat > /dev/null\necho '${JSON.stringify(found)}' > "$8"\nexit 99\n`);
      chmodSync(join(bin, "gitleaks"), 0o755);
      writeFileSync(join(repo, "a.txt"), `token ${FAKE.githubPat}\nblob: ${Buffer.from(token).toString("base64")}\nplain line\n`);
      process.env.PATH = `${bin}:${savedPath}`;
      process.chdir(repo);
      vi.resetModules();
      const { run: freshRun } = await import("../src/cli.js");
      const { io, out } = capture();
      await freshRun(["scan", ".", "--json"], io);
      const findings = JSON.parse(out.join("")).findings as Array<{ line: number; ruleId: string; encoding?: string }>;
      expect(findings.map((f) => [f.line, f.ruleId, f.encoding])).toEqual([
        // Not in the text, the stub's value is placed at offset 0 (as today).
        [1, "gitleaks:stub", undefined],
        [1, "github-pat", undefined],
        [2, "github-pat", "base64"],
      ]);
      expect(findings.filter((f) => "encoding" in f)).toHaveLength(1);
    } finally {
      process.env.PATH = savedPath;
      process.chdir(savedCwd);
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
