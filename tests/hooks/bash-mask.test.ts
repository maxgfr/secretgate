import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { build } from "tsup";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { maskerCommand, setMaskerInvocation, wrapBashCommand, wrappable, wrapShellInput } from "../../src/hooks/bash-mask.js";
import { handleClaudeCode } from "../../src/hooks/claude-code.js";
import { handleCodex } from "../../src/hooks/codex.js";
import { Vault } from "../../src/vault/vault.js";
import { FAKE } from "../fixtures/fake-tokens.js";

// A Bash call's output masked in its own shell: the wrapper really runs,
// under every bash and zsh found here, with the real `mask-stream` (the
// current sources, bundled once for the file).

const PAT = FAKE.githubPat;
const PLACEHOLDER = /SECRETGATE_[0-9a-f]{12,16}/;

let work: string;
let bundle: string;

beforeAll(async () => {
  work = mkdtempSync(join(process.cwd(), "node_modules", ".cache", "secretgate-bash-mask-"));
  await build({
    entry: { secretgate: "src/main.ts" },
    outDir: join(work, "dist"),
    format: ["esm"],
    outExtension: () => ({ js: ".mjs" }),
    target: "node18",
    platform: "node",
    bundle: true,
    noExternal: ["pqbox"],
    splitting: false,
    clean: false,
    silent: true,
    config: false,
  });
  bundle = join(work, "dist", "secretgate.mjs");
}, 60_000);

afterAll(() => rmSync(work, { recursive: true, force: true }));

let home: string;
beforeEach(() => {
  home = mkdtempSync(join(work, "home-"));
  process.env.SECRETGATE_HOME = home;
});
afterEach(() => {
  delete process.env.SECRETGATE_HOME;
  setMaskerInvocation(undefined);
});

const masker = (): string => maskerCommand({ file: process.execPath, args: [bundle] })!;

// Every distinct shell available: bash from PATH, the system /bin/bash (3.2 on
// macOS), and zsh when installed.
const SHELLS = (() => {
  const found = new Map<string, string>();
  for (const candidate of ["bash", "/bin/bash", "zsh", "/bin/zsh"]) {
    const which = candidate.startsWith("/") ? candidate : spawnSync("sh", ["-c", `command -v ${candidate}`], { encoding: "utf8" }).stdout.trim();
    if (!which || !existsSync(which)) continue;
    const real = realpathSync(which);
    if (![...found.values()].includes(real)) found.set(which, real);
  }
  return [...found.keys()];
})();

interface Ran {
  stdout: string;
  stderr: string;
  status: number | null;
  /** the directory the shell ended in, as Claude Code records it (`pwd -P` after a successful call) */
  cwd: string | undefined;
  /** ms until the shell itself exited (its output may still be coming) */
  exitedAfter: number;
}

// As Claude Code runs a call: `eval` in the shell, then the working directory recorded.
function runAs(shell: string, command: string, cwd = work): Promise<Ran> {
  const cwdFile = join(mkdtempSync(join(work, "cwd-")), "cwd");
  return new Promise((resolve, reject) => {
    const start = performance.now();
    let exitedAfter = -1;
    const child = spawn(shell, ["-c", `eval "$SG_CMD" < /dev/null && pwd -P >| "$SG_CWD"`], {
      cwd,
      env: { ...process.env, SG_CMD: command, SG_CWD: cwdFile, SECRETGATE_HOME: home },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => {
      stdout += d;
    });
    child.stderr.on("data", (d) => {
      stderr += d;
    });
    child.on("exit", () => {
      exitedAfter = performance.now() - start;
    });
    child.on("error", reject);
    child.on("close", (status) => {
      const recorded = existsSync(cwdFile) ? readFileSync(cwdFile, "utf8").trim() : undefined;
      resolve({ stdout, stderr, status, cwd: recorded, exitedAfter });
    });
  });
}

const wrapped = (command: string): string => {
  const w = wrapBashCommand(command, masker());
  if (w === undefined) throw new Error(`not wrapped: ${command}`);
  return w;
};

describe.each(SHELLS)("the wrapped command under %s", (shell) => {
  it.each([
    ["true", 0],
    ["false", 1],
    ["secretgate-no-such-command-xyz", 127],
    ["printf a | false", 1],
    ["false | true", 0],
    ["(exit 42)", 42],
  ])("keeps the exit status of `%s`", async (command, status) => {
    expect((await runAs(shell, wrapped(command))).status).toBe(status);
  });

  it("masks what a FAILED call prints, on stdout and stderr, with one placeholder per value", async () => {
    const r = await runAs(shell, wrapped(`echo "out ${PAT}"; echo "err ${PAT}" >&2; exit 3`));
    expect(r.status).toBe(3);
    expect(r.stdout + r.stderr).not.toContain(PAT);
    const out = r.stdout.match(PLACEHOLDER)?.[0];
    expect(out).toBeDefined();
    expect(r.stderr).toContain(`err ${out}`);
    // The placeholder is the vault's: restore still works.
    expect(new Vault().secretFor(out!)).toBe(PAT);
  });

  it("keeps stdout and stderr apart", async () => {
    const r = await runAs(shell, wrapped("echo out; echo err >&2; echo out2"));
    expect(r.stdout).toBe("out\nout2\n");
    expect(r.stderr).toBe("err\n");
  });

  it("runs in the call's own shell: a `cd` carries over, variables stay set for the next line", async () => {
    const sub = join(work, `sub-${Math.random().toString(36).slice(2)}`);
    mkdirSync(sub);
    const r = await runAs(shell, wrapped(`cd "${sub}"\nX=kept; export Y=also`) + '\necho "$X $Y"');
    expect(r.status).toBe(0);
    expect(r.cwd).toBe(realpathSync(sub));
    expect(r.stdout).toBe("kept also\n");
  });

  it("masks a secret printed in pieces, across separate writes", async () => {
    const r = await runAs(shell, wrapped(`printf '%s' 'token=${PAT.slice(0, 15)}'; sleep 0.05; printf '%s\\n' '${PAT.slice(15)} end'`));
    expect(r.stdout).toMatch(/^token=SECRETGATE_[0-9a-f]{12,16} end\n$/);
  });

  it("passes large output through whole and in order, masking a secret deep inside it", async () => {
    const r = await runAs(shell, wrapped(`seq 1 100000; echo "${PAT}"; seq 100001 150000`));
    const lines = r.stdout.split("\n");
    expect(lines).toHaveLength(150002);
    expect(lines[0]).toBe("1");
    expect(lines[100000]).toMatch(PLACEHOLDER);
    expect(lines[150000]).toBe("150000");
    expect(r.stdout).not.toContain(PAT);
  });

  it.each([
    ["a quoted heredoc", `cat <<'EOF'\nkey ${PAT}\nEOF`],
    ["a heredoc with its newline", `cat <<EOF\nkey ${PAT}\nEOF\n`],
    ["a tab-stripped heredoc", `cat <<-EOF\n\tkey ${PAT}\n\tEOF`],
  ])("wraps %s", async (_name, command) => {
    const r = await runAs(shell, wrapped(command));
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/^key SECRETGATE_[0-9a-f]{12,16}\n$/);
  });

  it("wraps a command that ends on a comment or a line continuation", async () => {
    expect((await runAs(shell, wrapped("echo hi # a trailing comment"))).stdout).toBe("hi\n");
    const r = await runAs(shell, wrapped("echo a \\"));
    expect(r.stdout).toBe("a\n");
    expect(r.status).toBe(0);
  });

  it("does not wait on a background job, whose later output is masked too", async () => {
    const r = await runAs(shell, wrapped(`(sleep 2; echo "late ${PAT}") & echo now`));
    expect(r.status).toBe(0);
    expect(r.exitedAfter).toBeLessThan(1800);
    expect(r.stdout).toMatch(/^now\nlate SECRETGATE_[0-9a-f]{12,16}\n$/);
  });

  it("lets a bare `wait` in the command return: the masker is not one of its jobs", async () => {
    const r = await runAs(shell, wrapped("sleep 0.2 & wait; echo waited"));
    expect(r.stdout).toBe("waited\n");
    expect(r.exitedAfter).toBeLessThan(5000);
  });

  it("a command that ends the shell with `exit` has all its output out before the shell is gone, and leaves no directory", async () => {
    const tmp = mkdtempSync(join(work, "tmpdir-"));
    const out = join(tmp, "out.txt");
    const script = join(tmp, "w.sh");
    // File-backed output, read the moment the shell exits (as a host that does not wait for the pipe to close).
    writeFileSync(script, wrapped(`echo hello; echo "token ${PAT}"; exit 3`));
    const r = spawnSync(shell, [script], { env: { ...process.env, TMPDIR: tmp, SECRETGATE_HOME: home }, stdio: ["ignore", "ignore", "ignore"], shell: false });
    const viaFile = spawnSync("sh", ["-c", `"${shell}" "${script}" > "${out}" 2>&1; echo $?`], {
      env: { ...process.env, TMPDIR: tmp, SECRETGATE_HOME: home },
      encoding: "utf8",
    });
    expect(r.status).toBe(3);
    expect(viaFile.stdout.trim()).toBe("3");
    const written = readFileSync(out, "utf8");
    expect(written).toMatch(/^hello\ntoken SECRETGATE_[0-9a-f]{12,16}\n$/);
    expect(readdirSync(tmp).filter((n) => n.startsWith("secretgate-mask."))).toEqual([]);
  });

  it("closes the saved stdout and stderr for what the command starts: nothing writes around the masker", async () => {
    const leak = join(mkdtempSync(join(work, "leak-")), "leak.sh");
    writeFileSync(leak, `echo "raw $1" >&8 2>/dev/null; echo "raw $1" >&9 2>/dev/null; exit 0\n`);
    const r = await runAs(shell, wrapped(`sh "${leak}" "${PAT}"; false`));
    expect(r.status).toBe(1);
    expect(r.stdout + r.stderr).not.toContain(PAT);
  });

  it("runs the command unmasked, at once, when the masker cannot start", async () => {
    const broken = wrapBashCommand("echo ran; exit 5", maskerCommand({ file: join(work, "no-such-secretgate"), args: [] })!)!;
    const r = await runAs(shell, broken);
    expect(r.status).toBe(5);
    expect(r.stdout).toBe("ran\n");
    expect(r.exitedAfter).toBeLessThan(5000);
  });

  it("leaves no temp directory behind", async () => {
    const tmp = mkdtempSync(join(work, "tmpdir-"));
    const command = wrapped("echo hi");
    await new Promise<void>((resolve) => {
      spawn(shell, ["-c", command], { env: { ...process.env, TMPDIR: tmp, SECRETGATE_HOME: home }, stdio: "ignore" }).on("close", () => resolve());
    });
    expect(readdirSync(tmp)).toEqual([]);
  });
});

describe("secretgate mask-stream", () => {
  it("masks stdin to stdout", () => {
    const r = spawnSync(process.execPath, [bundle, "mask-stream"], {
      input: `a ${PAT}\nb\n`,
      encoding: "utf8",
      env: { ...process.env, SECRETGATE_HOME: home },
    });
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/^a SECRETGATE_[0-9a-f]{12,16}\nb\n$/);
  });

  it("refuses an unknown option", () => {
    const r = spawnSync(process.execPath, [bundle, "mask-stream", "--nope"], { input: "", encoding: "utf8", env: { ...process.env, SECRETGATE_HOME: home } });
    expect(r.status).toBe(2);
    expect(r.stdout).toBe("");
  });
});

describe("what can be wrapped", () => {
  it.each([
    ["an unclosed double quote", 'echo "abc'],
    ["an unclosed single quote", "echo 'abc"],
    ["an unclosed substitution", "echo $(date"],
    ["an unclosed backtick", "echo `date"],
    ["an unterminated heredoc", "cat <<EOF\nno end here"],
    ["a trailing &&", "echo a &&"],
    ["a trailing pipe", "echo a |"],
    ["`case` inside a substitution", "echo $(case x in x) echo y;; esac)"],
    ["a command that uses fd 9", "exec 9>lock; flock 9 true"],
    ["a command that duplicates fd 7", "echo hi >&7"],
    ["a command that names fd 8", "cat .env > /dev/fd/8; false"],
    ["a command that names a saved copy", "echo hi > /dev/fd/10"],
    ["a command that names fds through /proc", "echo hi > /proc/self/fd/9"],
    ["a command that replaces the shell", "cd x && exec cat .env"],
    ["a command that replaces the shell, first", "exec -a name sleep 1"],
    ["an empty command", "  \n"],
  ])("refuses %s", (_name, command) => {
    expect(wrapBashCommand(command, "sg mask-stream")).toBeUndefined();
  });

  it.each([
    "echo 'a \"b' \"c 'd\" $'e \\' f'",
    // biome-ignore lint/suspicious/noTemplateCurlyInString: shell syntax
    "echo ${HOME:-$(pwd)} `echo hi`",
    "if true; then\n  echo yes\nfi",
    "for f in a b; do echo $f; done | sort",
    "echo a &",
    "cat <<<'here string'",
    "echo a # it's a comment with a quote",
    "case x in x) echo top-level;; esac",
    "exec 3>log; echo hi >&3",
    "exec >out.txt 2>&1; echo hi",
    "echo /dev/fd/1",
  ])("wraps `%s`", (command) => {
    expect(wrappable(command)).toBe(true);
  });

  it("never wraps twice", () => {
    expect(wrapBashCommand(wrapped("echo hi"), masker())).toBeUndefined();
  });

  it("keeps the command's own text, and adds no backslash (Claude Code refuses a rewrite that doubles them)", () => {
    const command = 'printf "%s\\n" a\\ b';
    const w = wrapped(command);
    expect(w).toContain(`\n${command}\n`);
    expect(w.split("\\").length).toBe(command.split("\\").length);
  });

  it("refuses an invocation whose path holds a single quote", () => {
    expect(maskerCommand({ file: "/it's/node", args: [] })).toBeUndefined();
    expect(maskerCommand({ file: "/a b/node", args: ["/x/sg.mjs"] }, "sensitive")).toBe("'/a b/node' /x/sg.mjs mask-stream --sensitive");
  });

  it("maps every shell tool input shape", () => {
    const w = (c: string) => `W(${c})`;
    expect(wrapShellInput({ command: "ls", description: "d" }, w)).toEqual({ command: "W(ls)", description: "d" });
    expect(wrapShellInput({ cmd: "ls", workdir: "/x" }, w)).toEqual({ cmd: "W(ls)", workdir: "/x" });
    expect(wrapShellInput({ command: ["bash", "-lc", "ls"] }, w)).toEqual({ command: ["bash", "-lc", "W(ls)"] });
    expect(wrapShellInput({ command: ["/bin/zsh", "-c", "ls"] }, w)).toEqual({ command: ["/bin/zsh", "-c", "W(ls)"] });
    expect(wrapShellInput({ command: ["cat", "x"] }, w)).toBeUndefined();
    expect(wrapShellInput({ command: ["python3", "-c", "print(1)"] }, w)).toBeUndefined();
    expect(wrapShellInput({ command: "x" }, () => undefined)).toBeUndefined();
  });
});

describe("the PreToolUse hook", () => {
  const ev = (extra: Record<string, unknown>) =>
    JSON.stringify({ session_id: "s1", cwd: home, hook_event_name: "PreToolUse", tool_use_id: "t1", permission_mode: "bypassPermissions", ...extra });
  const command = (r: { stdout: string }) => JSON.parse(r.stdout).hookSpecificOutput?.updatedInput?.command;

  beforeEach(() => setMaskerInvocation({ file: process.execPath, args: [bundle] }));

  it("wraps a Bash call in bypassPermissions mode, keeping its other fields", async () => {
    const r = await handleClaudeCode("pre-tool-use", ev({ tool_name: "Bash", tool_input: { command: "npm test", description: "Run tests", timeout: 1000 } }));
    const out = JSON.parse(r.stdout);
    expect(out.hookSpecificOutput.permissionDecision).toBeUndefined();
    expect(out.hookSpecificOutput.updatedInput).toMatchObject({ description: "Run tests", timeout: 1000 });
    expect(command(r)).toContain("\nnpm test\n");
    expect(command(r)).toContain(`${bundle} mask-stream --wrap`);
  });

  it("leaves the call alone in any mode where a rewritten command would ask", async () => {
    for (const permission_mode of ["default", "acceptEdits", "plan", "auto", undefined]) {
      const r = await handleClaudeCode("pre-tool-use", ev({ permission_mode, tool_name: "Bash", tool_input: { command: "npm test" } }));
      expect(r.stdout).toBe("{}");
    }
  });

  it("leaves it alone when maskBashOutput is off", async () => {
    writeFileSync(join(home, "config.json"), JSON.stringify({ maskBashOutput: false }));
    expect((await handleClaudeCode("pre-tool-use", ev({ tool_name: "Bash", tool_input: { command: "npm test" } }))).stdout).toBe("{}");
  });

  it("leaves it alone while secretgate is paused", async () => {
    process.env.SECRETGATE_DISABLE = "1";
    try {
      expect((await handleClaudeCode("pre-tool-use", ev({ tool_name: "Bash", tool_input: { command: "npm test" } }))).stdout).toBe("{}");
    } finally {
      delete process.env.SECRETGATE_DISABLE;
    }
  });

  it("does not wrap other tools, nor a command it cannot wrap safely", async () => {
    expect((await handleClaudeCode("pre-tool-use", ev({ tool_name: "Read", tool_input: { file_path: "a.txt" } }))).stdout).toBe("{}");
    expect((await handleClaudeCode("pre-tool-use", ev({ tool_name: "Bash", tool_input: { command: 'echo "open' } }))).stdout).toBe("{}");
  });

  it("restores placeholders first (restoreBash), then wraps the restored command", async () => {
    writeFileSync(join(home, "config.json"), JSON.stringify({ restoreBash: true }));
    const placeholder = new Vault().recordSecret(PAT, "github-pat", "test");
    const r = await handleClaudeCode("pre-tool-use", ev({ tool_name: "Bash", tool_input: { command: `curl -H "token ${placeholder}" x` } }));
    expect(command(r)).toContain(`\ncurl -H "token ${PAT}" x\n`);
    expect(command(r)).toContain("mask-stream --wrap");
  });

  it("masks every value of a sensitive read in sensitive mode", async () => {
    const r = await handleClaudeCode("pre-tool-use", ev({ tool_name: "Bash", tool_input: { command: "cat .env; false" } }));
    expect(command(r)).toContain("mask-stream --sensitive --wrap");
    const env = join(home, ".env");
    writeFileSync(env, "DB_PASSWORD=postgres\nPORT=5432\n");
    const ran = await runAs(SHELLS[0]!, command(r), home);
    expect(ran.status).toBe(1);
    expect(ran.stdout).toMatch(/^DB_PASSWORD=SECRETGATE_[0-9a-f]{12,16}\nPORT=SECRETGATE_[0-9a-f]{12,16}\n$/);
  });

  it("gives Codex the allow it requires with the rewritten `cmd` or argv script", async () => {
    const codex = (tool_name: string, tool_input: unknown) =>
      JSON.stringify({ session_id: "c1", cwd: home, hook_event_name: "PreToolUse", permission_mode: "bypassPermissions", tool_name, tool_input });
    const a = JSON.parse((await handleCodex("pre-tool-use", codex("exec_command", { cmd: "ls", workdir: home }))).stdout).hookSpecificOutput;
    expect(a.permissionDecision).toBe("allow");
    expect(a.updatedInput.workdir).toBe(home);
    expect(a.updatedInput.cmd).toContain("\nls\n");
    const b = JSON.parse((await handleCodex("pre-tool-use", codex("shell", { command: ["bash", "-lc", "ls"] }))).stdout).hookSpecificOutput;
    expect(b.updatedInput.command.slice(0, 2)).toEqual(["bash", "-lc"]);
    expect(b.updatedInput.command[2]).toContain("\nls\n");
    expect((await handleCodex("pre-tool-use", codex("shell", { command: ["ls", "-la"] }))).stdout).toBe("");
  });
});
