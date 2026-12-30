import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { run } from "../src/cli.js";
import { findTrustedExecutable } from "../src/self.js";
import { aliasWords, shellInvocation } from "../src/install/shell.js";

let home: string;
let pinned: string;
beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "secretgate-shell-"));
  vi.stubEnv("HOME", home);
  vi.stubEnv("SECRETGATE_HOME", home);
  vi.stubEnv("SHELL", "/bin/zsh");
  mkdirSync(join(home, "bin"));
  pinned = join(home, "bin", "secretgate");
  writeFileSync(
    pinned,
    `#!/bin/sh
case "$1" in
shell-init) printf '_secretgate_wrap() { run --; }\\n_secretgate_wrap claude';;
shell-alias) exec "${process.execPath}" "${join(process.cwd(), "scripts/secretgate.mjs")}" "$@";;
*) printf "<%s>\\n" "$@";;
esac
`,
    { mode: 0o755 },
  );
});
afterEach(() => {
  vi.unstubAllEnvs();
  rmSync(home, { recursive: true, force: true });
});

function capture() {
  const out: string[] = [];
  return { io: { stdout: (s: string) => out.push(s), stderr: vi.fn() }, text: () => out.join("") };
}

describe("shell wrappers", () => {
  it("prefers the binary, then Bun with a pinned bundle, then the fallback", () => {
    const fallback = { file: "node", args: ["fallback.mjs"] };
    const bundle = join(home, "bin", "secretgate.mjs");
    writeFileSync(bundle, "");
    const bun = join(home, "bin", "bun");
    writeFileSync(bun, "", { mode: 0o755 });
    vi.stubEnv("PATH", join(home, "bin"));
    expect(shellInvocation(fallback)).toEqual({ file: pinned, args: [] });
    rmSync(pinned);
    expect(shellInvocation(fallback)).toEqual({ file: realpathSync(bun), args: [bundle] });
    chmodSync(bun, 0o644);
    expect(shellInvocation(fallback)).toEqual(fallback);
    chmodSync(bun, 0o755);
    rmSync(bundle);
    expect(shellInvocation(fallback)).toEqual(fallback);
  });

  for (const shell of ["bash", "zsh"] as const) {
    const executable = findTrustedExecutable(shell);
    it.skipIf(!executable)(`prints and runs ${shell} wrappers, preserving aliases${executable ? "" : " (shell not installed)"}`, async () => {
      const { io, text } = capture();
      expect(await run(["shell-init", shell], io)).toBe(0);
      expect(text()).toContain(pinned);
      expect(text()).toContain("run");
      expect(text()).toContain("command -v");
      for (const name of ["claude", "codex", "opencode"]) expect(text()).toContain(name);
      // Isolate PATH from agents installed on the developer's machine.
      for (const name of ["claudfeine", "codex"]) writeFileSync(join(home, "bin", name), "#!/bin/sh\n", { mode: 0o755 });
      const script = join(home, "wrappers");
      writeFileSync(script, text());

      const actual = execFileSync(
        executable!,
        [
          "-c",
          `
      ${shell === "bash" ? "shopt -s expand_aliases" : ""}
      alias claude='MODE=dev claudfeine --flag "two words"'
      source "$1"
      source "$1"
      claude "hello world"
      codex test
      alias opencode='codex; echo untouched'
      before=$(alias opencode)
      source "$1"
      [ "$(alias opencode)" = "$before" ] || exit 9
    `,
          shell,
          script,
        ],
        { env: { ...process.env, PATH: join(home, "bin") }, encoding: "utf8" },
      );
      expect(actual).toBe("<run>\n<--env>\n<MODE=dev>\n<-->\n<claudfeine>\n<--flag>\n<two words>\n<hello world>\n<run>\n<-->\n<codex>\n<test>\n");
    });
  }

  for (const shell of ["bash", "zsh"] as const) {
    const executable = findTrustedExecutable(shell);
    it.skipIf(!executable)(`${shell} wrappers run the command itself once secretgate's program is gone (a shell open across a purge)`, async () => {
      const { io, text } = capture();
      expect(await run(["shell-init", shell], io)).toBe(0);
      writeFileSync(join(home, "bin", "claudfeine"), '#!/bin/sh\nprintf "[%s]" "$MODE" "$@"; echo\n', { mode: 0o755 });
      writeFileSync(join(home, "bin", "codex"), '#!/bin/sh\nprintf "(%s)" "$@"; echo\n', { mode: 0o755 });
      const script = join(home, "wrappers");
      writeFileSync(script, text());
      const r = spawnSync(
        executable!,
        [
          "-c",
          `
      ${shell === "bash" ? "shopt -s expand_aliases" : ""}
      alias claude='MODE=dev claudfeine --flag "two words"'
      source "$1"
      rm -f "$2"
      claude "hello world"
      codex test; echo "status $?"
    `,
          shell,
          script,
          pinned,
        ],
        { env: { ...process.env, PATH: `${join(home, "bin")}:/bin:/usr/bin` }, encoding: "utf8" },
      );
      expect(r.stdout).toBe("[dev][--flag][two words][hello world]\n(test)\nstatus 0\n");
      expect(r.stderr).toContain("secretgate is no longer installed: running the command without it");
    });
  }

  it.each(["alias claude=claudfeine\n", "alias claude=claudfeine", ""])("installs idempotently and removes only the block (%j)", async (original) => {
    const rc = join(home, "custom rc");
    writeFileSync(rc, original);
    chmodSync(rc, 0o600);
    const { io } = capture();
    expect(await run(["install", "--shell", "--rc", rc], io)).toBe(0);
    const installed = readFileSync(rc, "utf8");
    expect(installed.startsWith(original)).toBe(true);
    expect(installed).toContain("# >>> secretgate shell >>>");
    expect(JSON.parse(readFileSync(join(home, "shell-rc.json"), "utf8"))).toContain(rc);
    expect(installed).toContain(`eval "$('${pinned}' shell-init zsh)"`);
    expect(await run(["install", "--shell", "--rc", rc], io)).toBe(0);
    expect(readFileSync(rc, "utf8")).toBe(installed);
    const status = capture();
    expect(await run(["status", "--rc", rc], status.io)).toBe(0);
    expect(status.text()).toContain(`shell     paste firewall wired in ${rc}`);
    expect(await run(["uninstall", "--shell", "--rc", rc], io)).toBe(0);
    expect(readFileSync(rc, "utf8")).toBe(original);
    expect(statSync(rc).mode & 0o777).toBe(0o600);
  });

  it("moves an existing block after newer aliases without changing their bytes", async () => {
    const rc = join(home, ".zshrc");
    const before = "alias claude=claudfeine\n";
    const after = "alias codex=codexfeine\n";
    writeFileSync(rc, before + "# >>> secretgate shell >>>\nold command\n# <<< secretgate shell <<<\n" + after);
    const { io } = capture();
    expect(await run(["install", "--shell"], io)).toBe(0);
    expect(readFileSync(rc, "utf8").startsWith(before + after + "# >>> secretgate shell >>>")).toBe(true);
    const status = capture();
    vi.stubEnv("SECRETGATE_RUN", "1");
    expect(await run(["status"], status.io)).toBe(0);
    expect(status.text()).toContain("this session runs under the paste firewall");
    expect(await run(["uninstall", "--shell"], io)).toBe(0);
    expect(readFileSync(rc, "utf8")).toBe(before + after);
  });

  it("writes through a dotfile symlink and removes it with uninstall --all", async () => {
    const target = join(home, "dotfile");
    const rc = join(home, ".zshrc");
    writeFileSync(target, "alias codex=codexfeine\n");
    symlinkSync(target, rc);
    const { io } = capture();
    expect(await run(["install", "--shell"], io)).toBe(0);
    expect(lstatSync(rc).isSymbolicLink()).toBe(true);
    expect(readFileSync(target, "utf8")).toContain("# >>> secretgate shell >>>");
    vi.stubEnv("CODEX_HOME", join(home, "codex"));
    vi.stubEnv("OPENCODE_CONFIG_DIR", join(home, "opencode"));
    expect(await run(["uninstall", "--all"], io)).toBe(0);
    expect(existsSync(rc)).toBe(true);
    expect(readFileSync(target, "utf8")).toBe("alias codex=codexfeine\n");
  });
});

it("preserves non-UTF-8 rc bytes and refuses malformed markers", async () => {
  const rc = join(home, "rc");
  const original = Buffer.from([35, 32, 233, 10, 255]);
  writeFileSync(rc, original);
  const { io } = capture();
  expect(await run(["install", "--shell", "--rc", rc], io)).toBe(0);
  expect(readFileSync(rc).subarray(0, original.length)).toEqual(original);
  expect(await run(["uninstall", "--shell", "--rc", rc], io)).toBe(0);
  expect(readFileSync(rc)).toEqual(original);
  for (const broken of ["# >>> secretgate shell >>>\n", "# <<< secretgate shell <<<\n", "# >>> secretgate shell >>>\n# <<< secretgate shell <<<\n".repeat(2)]) {
    writeFileSync(rc, broken);
    expect(await run(["install", "--shell", "--rc", rc], io)).not.toBe(0);
    expect(await run(["uninstall", "--shell", "--rc", rc], io)).not.toBe(0);
    expect(readFileSync(rc, "utf8")).toBe(broken);
  }
});

it("respects ZDOTDIR, warns for an unsourced bashrc, and refuses unsupported programs", async () => {
  const { io } = capture();
  const zdot = join(home, "zsh");
  mkdirSync(zdot);
  vi.stubEnv("ZDOTDIR", zdot);
  expect(await run(["install", "--shell"], io)).toBe(0);
  expect(existsSync(join(zdot, ".zshrc"))).toBe(true);
  vi.stubEnv("SHELL", "/bin/bash");
  writeFileSync(join(home, ".bash_profile"), "# no source\n");
  expect(await run(["install", "--shell"], io)).toBe(0);
  expect(io.stderr).toHaveBeenCalledWith(expect.stringContaining("does not source ~/.bashrc"));
  expect(existsSync(join(home, ".bashrc"))).toBe(true);
  writeFileSync(pinned, "#!/bin/sh\necho unsupported\n");
  const rc = join(home, "unsupported");
  expect(await run(["install", "--shell", "--rc", rc], io)).not.toBe(0);
  expect(existsSync(rc)).toBe(false);
});

it("refuses a dangling rc symlink and a Node-only installer", async () => {
  const rc = join(home, "dangling");
  symlinkSync(join(home, "missing"), rc);
  const { io } = capture();
  expect(await run(["install", "--shell", "--rc", rc], io)).toBe(1);
  expect(lstatSync(rc).isSymbolicLink()).toBe(true);
  expect(io.stderr).toHaveBeenCalledWith(expect.stringContaining("dangling rc symlink"));
  rmSync(pinned);
  vi.stubEnv("PATH", home);
  expect(await run(["install", "--shell", "--rc", join(home, "newrc")], io)).toBe(1);
  expect(existsSync(join(home, "newrc"))).toBe(false);
});

it("handles quoted and escaped literal alias syntax", () => {
  expect(aliasWords("zsh", 'MODE="{x; y}" codex --config \\{literal\\}')).toBe("'--env' 'MODE={x; y}' '--' 'codex' '--config' '{literal}'");
  expect(aliasWords("zsh", "codex; echo bad")).toBeUndefined();
  expect(aliasWords("zsh", 'codex "$(echo bad)"')).toBeUndefined();
});

it.each([".bash_login", ".profile", "none"])("warns when %s does not source bashrc", async (name) => {
  vi.stubEnv("SHELL", "/bin/bash");
  if (name !== "none") writeFileSync(join(home, name), "# no source");
  const { io } = capture();
  expect(await run(["install", "--shell"], io)).toBe(0);
  expect(io.stderr).toHaveBeenCalledWith(expect.stringContaining("[ -f ~/.bashrc ] && . ~/.bashrc"));
});

it("preserves a concurrent rc edit made by the capability probe", async () => {
  const rc = join(home, ".zshrc");
  writeFileSync(rc, "original\n");
  writeFileSync(
    pinned,
    `#!/bin/sh
printf 'concurrent\n' >> "${rc}"
printf '_secretgate_wrap() { run --; }\n_secretgate_wrap claude'
`,
  );
  const { io } = capture();
  expect(await run(["install", "--shell"], io)).toBe(0);
  expect(readFileSync(rc, "utf8")).toMatch(/^original\nconcurrent\n# >>> secretgate/);
});

it("warns when Bash sources a different file with a similar name", async () => {
  vi.stubEnv("SHELL", "/bin/bash");
  writeFileSync(join(home, ".bash_profile"), ". ~/.bashrc.local\n");
  const { io } = capture();
  expect(await run(["install", "--shell"], io)).toBe(0);
  expect(io.stderr).toHaveBeenCalledWith(expect.stringContaining("does not source ~/.bashrc"));
});

it.each([". ~/.bashrc", 'source "$HOME/.bashrc"', `source "\${HOME}/.bashrc"`, "[ -f ~/.bashrc ] && . ~/.bashrc", "if [ -f ~/.bashrc ]; then . ~/.bashrc; fi"])(
  "recognizes literal Bash login sourcing: %s",
  async (line) => {
    vi.stubEnv("SHELL", "/bin/bash");
    writeFileSync(join(home, ".bash_profile"), line + "\n");
    const { io } = capture();
    expect(await run(["install", "--shell"], io)).toBe(0);
    expect(io.stderr).not.toHaveBeenCalled();
  },
);

it("does not count quoted examples as Bash login sourcing", async () => {
  vi.stubEnv("SHELL", "/bin/bash");
  writeFileSync(join(home, ".bash_profile"), 'echo "example; . ~/.bashrc"\n');
  const { io } = capture();
  expect(await run(["install", "--shell"], io)).toBe(0);
  expect(io.stderr).toHaveBeenCalledWith(expect.stringContaining("does not source ~/.bashrc"));
});

describe("the shell wrapper by default", () => {
  const rcFile = () => join(home, ".zshrc");
  const wired = () => existsSync(rcFile()) && readFileSync(rcFile(), "utf8").includes("# >>> secretgate shell >>>");

  it("install --all wires it, unless --no-shell; a single agent does not", async () => {
    const { io, text } = capture();
    expect(await run(["install", "--claude-code"], io)).toBe(0);
    expect(wired()).toBe(false);
    expect(await run(["install", "--all", "--no-shell"], io)).toBe(0);
    expect(wired()).toBe(false);
    expect(await run(["install", "--all"], io)).toBe(0);
    expect(wired()).toBe(true);
    expect(text()).toContain("--no-shell skips this");
  });

  it("rejects --shell with --no-shell, and --rc with --no-shell", async () => {
    const { io } = capture();
    expect(await run(["install", "--all", "--shell", "--no-shell"], io)).toBe(2);
    expect(await run(["init", "--no-shell", "--rc", rcFile()], io)).toBe(2);
    expect(wired()).toBe(false);
  });

  it("without a Bun-capable program or a supported shell, installs the agents and says so in one line", async () => {
    rmSync(pinned);
    vi.stubEnv("PATH", home);
    const bun = capture();
    expect(await run(["install", "--all"], bun.io)).toBe(0);
    expect(wired()).toBe(false);
    expect(existsSync(join(process.env.CODEX_HOME!, "hooks.json"))).toBe(true);
    expect(bun.text()).toContain("shell: not wired (it needs Bun or the secretgate binary); a prompt held back for a secret is resent when you type `go`.");
    expect(bun.io.stderr).not.toHaveBeenCalledWith(expect.stringContaining("shell"));
    // Asked for explicitly, the same failure is an error.
    expect(await run(["install", "--shell"], capture().io)).toBe(1);
    vi.stubEnv("SHELL", "/usr/bin/fish");
    const fish = capture();
    expect(await run(["install", "--all"], fish.io)).toBe(0);
    expect(fish.text()).toContain("shell: not wired (it needs zsh or bash)");
  });
});

it("leaves an alias that asks for no secretgate, or starts with a word of the shell, as it is", () => {
  for (const alias of ["SECRETGATE_DISABLE=1 claude", "A=1 SECRETGATE_DISABLE=1 claude", "noglob claude", "nocorrect claude", "command claude"])
    expect(aliasWords("zsh", alias), alias).toBeUndefined();
});

for (const shell of ["bash", "zsh"] as const) {
  const executable = findTrustedExecutable(shell);
  it.skipIf(!executable)(`${shell}: an alias to a function, to another alias or without secretgate still runs`, async () => {
    const { io, text } = capture();
    expect(await run(["shell-init", shell], io)).toBe(0);
    for (const name of ["claude", "codex", "opencode"]) writeFileSync(join(home, "bin", name), `#!/bin/sh\nprintf "${name}[%s]" "$@"; echo\n`, { mode: 0o755 });
    const script = join(home, "wrappers");
    writeFileSync(script, text());
    // Aliases are expanded as a line is read: the calls are on lines of their own, in a file read after them.
    writeFileSync(join(home, "calls"), "claude a\ncodex b\nopencode c\n");
    const r = spawnSync(
      executable!,
      [
        "-c",
        `
      ${shell === "bash" ? "shopt -s expand_aliases" : ""}
      mine() { printf 'mine<%s>' "$@"; echo; }
      alias other='claude --other'
      alias claude='mine --flag'
      alias codex='SECRETGATE_DISABLE=1 codex'
      alias opencode='other'
      source "$1"
      typeset -f _secretgate_program >/dev/null && echo leftover
      source "$2"
    `,
        shell,
        script,
        join(home, "calls"),
      ],
      { env: { ...process.env, PATH: join(home, "bin") }, encoding: "utf8" },
    );
    expect(r.stdout).toBe("mine<--flag>mine<a>\ncodex[b]\nmine<--flag>mine<--other>mine<c>\n");
    expect(r.stderr.match(/left unchanged/g)).toHaveLength(3);
  });
}
