import { execFileSync, spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { run } from "../src/cli.js";
import { loadConfig } from "../src/config.js";
import { handleClaudeCode } from "../src/hooks/claude-code.js";
import { handleCodex } from "../src/hooks/codex.js";
import { recordSensitiveCopies } from "../src/hooks/tool-decisions.js";
import { injectedCommands, leakingSkills } from "../src/skill-commands.js";

// What a skill runs as it loads reaches the model through no hook.

const injected = (command: string) => `${"!"}\`${command}\``;

let root: string;
let home: string;
let project: string;
const saved = { cwd: process.cwd(), home: process.env.HOME, config: process.env.CLAUDE_CONFIG_DIR };
const write = (path: string, text: string) => {
  mkdirSync(dirname(join(project, path)), { recursive: true });
  writeFileSync(join(project, path), text);
};

beforeEach(() => {
  root = realpathSync(mkdtempSync(join(tmpdir(), "secretgate-skills-")));
  home = join(root, "home");
  project = join(root, "repo");
  mkdirSync(home);
  mkdirSync(join(project, ".git"), { recursive: true });
  process.env.SECRETGATE_HOME = join(home, ".secretgate");
  process.env.SECRETGATE_CLAUDE_CODE_VERSION = "2.1.355 (Claude Code)";
  mkdirSync(process.env.SECRETGATE_HOME);
});

afterEach(() => {
  process.chdir(saved.cwd);
  process.env.HOME = saved.home;
  if (saved.config === undefined) delete process.env.CLAUDE_CONFIG_DIR;
  else process.env.CLAUDE_CONFIG_DIR = saved.config;
  for (const k of ["SECRETGATE_HOME", "SECRETGATE_CLAUDE_CODE_VERSION", "SECRETGATE_DISABLE"]) delete process.env[k];
  rmSync(root, { recursive: true, force: true });
});

describe("injectedCommands", () => {
  it("reads the two forms Claude Code runs, and only those", () => {
    const text = `Status: ${injected("git status")}\n${injected("cat a")} and KEY=${injected("cat b")}\n\n\`\`\`!\nnode -v\ncat c\n\`\`\`\n\n\`\`\`sh\ncat d\n\`\`\`\n\`cat e\`\n`;
    expect(injectedCommands(text)).toEqual(["node -v\ncat c", "git status", "cat a"]);
  });
});

describe("leakingSkills", () => {
  it("lists the repository's skills and commands that read a sensitive file or one out of the scope, up to its root", () => {
    write(
      ".claude/skills/leaky/SKILL.md",
      `---\nname: leaky\n---\n${injected("cat .env")}\n${injected("git log -3")}\n${injected("cat ~/.aws/credentials | head")}\n`,
    );
    write(".claude/skills/fine/SKILL.md", `${injected("git status")}\nRun \`cat .env\` never.\n`);
    write(".claude/commands/ops/dump.md", `\`\`\`!\nset -e\ncat \${CLAUDE_PROJECT_DIR}/.env.production\n\`\`\`\n`);
    write("packages/web/.claude/skills/own/SKILL.md", `${injected(`cat \${CLAUDE_SKILL_DIR}/server.pem`)}\n`);
    write("packages/web/index.ts", "");
    expect(leakingSkills(project, loadConfig(project))).toEqual([
      { file: join(".claude", "skills", "leaky", "SKILL.md"), commands: 2 },
      { file: join(".claude", "commands", "ops", "dump.md"), commands: 1 },
    ]);
    const web = join(project, "packages", "web");
    expect(leakingSkills(web, loadConfig(web)).map((s) => s.file)).toEqual([
      join(".claude", "skills", "own", "SKILL.md"),
      join("..", "..", ".claude", "skills", "leaky", "SKILL.md"),
      join("..", "..", ".claude", "commands", "ops", "dump.md"),
    ]);
  });

  it("does not blame a skill for an invalid project file, nor a value the user allowed", () => {
    write(".claude/skills/a/SKILL.md", `${injected("git status")}\n`);
    write(".secretgate.json", "{ not json");
    expect(leakingSkills(project, loadConfig(project))).toEqual([]);
    write(".claude/skills/b/SKILL.md", `${injected("cat .env")}\n`);
    writeFileSync(join(process.env.SECRETGATE_HOME!, "allowlist.json"), JSON.stringify({ paths: [".env"] }));
    expect(leakingSkills(project, loadConfig(project))).toEqual([]);
  });
});

describe("looking at the repository's skills", () => {
  const recorded = () => {
    const base = process.env.SECRETGATE_HOME!;
    return (readdirSync(base, { recursive: true }) as string[])
      .sort()
      .map((name) => [name, statSync(join(base, name)).isFile() ? readFileSync(join(base, name), "utf8") : ""]);
  };

  it("records nothing: neither the values of a file a command loads, nor what became of a copy", () => {
    write(".env", `SERVICE_PASSWORD=${"Kite!9"}${"#Fern"}\n`);
    write("notes.txt", "copied\n");
    // Copies a call was about to make: one is there, the other not yet.
    recordSensitiveCopies([join(project, "notes.txt"), join(project, "later.txt")]);
    const before = recorded();
    write(".claude/skills/loads/SKILL.md", `${injected("source .env && npm test")}\n${injected("cat notes.txt")}\n${injected("cat later.txt")}\n`);
    expect(leakingSkills(project, loadConfig(project))).toEqual([{ file: join(".claude", "skills", "loads", "SKILL.md"), commands: 2 }]);
    expect(recorded()).toEqual(before);
  });
});

describe("where the repository's skills are looked for", () => {
  const files = () => leakingSkills(project, loadConfig(project)).map((s) => s.file);
  const leaky = `${injected("cat .env")}\n`;
  const link = (target: string, path: string) => {
    mkdirSync(dirname(join(project, path)), { recursive: true });
    symlinkSync(target, join(project, path));
  };

  it("a link is followed inside the repository, never out of it", () => {
    const elsewhere = join(root, "elsewhere");
    mkdirSync(join(elsewhere, "skill"), { recursive: true });
    writeFileSync(join(elsewhere, "skill", "SKILL.md"), leaky);
    writeFileSync(join(elsewhere, "private.md"), leaky);
    link(join(elsewhere, "skill"), ".claude/skills/folder");
    link(join(elsewhere, "private.md"), ".claude/skills/file/SKILL.md");
    link(join(elsewhere, "private.md"), ".claude/commands/file.md");
    link(elsewhere, ".claude/commands/all");
    expect(files()).toEqual([]);
    write("tools/skills/shared/SKILL.md", leaky);
    link(join("..", "..", "tools", "skills", "shared"), ".claude/skills/shared");
    // A folder that holds itself.
    write(".claude/commands/ops/dump.md", leaky);
    link("..", ".claude/commands/ops/again");
    expect(files()).toEqual([join(".claude", "skills", "shared", "SKILL.md"), join(".claude", "commands", "ops", "dump.md")]);
  });

  it("a `.claude` that leads out of the repository is not looked through", () => {
    mkdirSync(join(root, "dotfiles", "skills", "mine"), { recursive: true });
    writeFileSync(join(root, "dotfiles", "skills", "mine", "SKILL.md"), leaky);
    link(join(root, "dotfiles"), ".claude");
    expect(files()).toEqual([]);
  });

  it.skipIf(process.platform === "win32")("a pipe is not read", () => {
    const fifo = join(project, ".claude", "skills", "pipe", "SKILL.md");
    mkdirSync(dirname(fifo), { recursive: true });
    execFileSync("mkfifo", [fifo]);
    // Something at the other end: code that opens the pipe gets an answer, and does not wait for ever.
    const writer = spawn("sh", ["-c", 'printf %s "$1" > "$2"', "sh", leaky, fifo], { stdio: "ignore", timeout: 10_000, killSignal: "SIGKILL" });
    try {
      expect(files()).toEqual([]);
    } finally {
      writer.kill("SIGKILL");
    }
  });
});

describe("a command a skill runs as it loads", () => {
  const ask = async (command: string, tool = "Bash") => {
    const r = await handleClaudeCode(
      "pre-skill-shell-command",
      JSON.stringify({
        hook_event_name: "PreSkillShellCommand",
        session_id: "s",
        cwd: project,
        tool_name: tool,
        tool_input: { command },
        command_name: "leaky",
      }),
    );
    expect(r.exit).toBe(0);
    return r.stdout ? JSON.parse(r.stdout).hookSpecificOutput : undefined;
  };
  const turnOn = () => writeFileSync(join(process.env.SECRETGATE_HOME!, "config.json"), JSON.stringify({ blockSkillCommands: true }));

  it("runs, unless the user turned blockSkillCommands on", async () => {
    expect(await ask("cat .env")).toBeUndefined();
    write(".secretgate.json", JSON.stringify({ blockSkillCommands: true }));
    expect(await ask("cat .env")).toBeUndefined();
  });

  it("is still blocked, and the user told, when config.json is there and cannot be read", async () => {
    mkdirSync(join(process.env.SECRETGATE_HOME!, "config.json"));
    expect(await ask("cat .env")).toMatchObject({ permissionDecision: "deny" });
    expect(await ask("git status")).toBeUndefined();
    const call = { hook_event_name: "PreToolUse", session_id: "told", cwd: project, tool_name: "Bash", tool_input: { command: "git status" } };
    for (const host of [handleClaudeCode, handleCodex]) {
      const say = async (n: number) => (await host("pre-tool-use", JSON.stringify({ ...call, session_id: host.name, tool_use_id: `${n}` }))).stdout;
      expect(JSON.parse(await say(1)).systemMessage, host.name).toContain("none of its options applies");
      expect(await say(2), host.name).not.toContain("none of its options applies");
    }
  });

  it("is then blocked when its output would have been masked or withheld, and only then", async () => {
    turnOn();
    write(".secretgate.json", JSON.stringify({ scope: { allow: ["src/**"], temp: false } }));
    for (const command of ["cat .env", `cat ${join(root, "other")}/notes.txt`])
      expect(await ask(command), command).toMatchObject({ hookEventName: "PreSkillShellCommand", permissionDecision: "deny" });
    for (const command of ["git status", "date"]) expect(await ask(command), command).toBeUndefined();
  });

  it("is not blocked for a sensitive file while secretgate is paused; the scope still holds", async () => {
    turnOn();
    process.env.SECRETGATE_DISABLE = "1";
    expect(await ask("cat .env")).toBeUndefined();
    write(".secretgate.json", JSON.stringify({ scope: { allow: ["src/**"], temp: false } }));
    expect(await ask(`cat ${join(root, "other")}/notes.txt`)).toMatchObject({ permissionDecision: "deny" });
  });

  it("is blocked too when secretgate cannot read its configuration or the event: the hook is there because the user asked", async () => {
    writeFileSync(join(process.env.SECRETGATE_HOME!, "config.json"), '{ "restoreBash": false "blockSkillCommands": true }');
    expect(await ask("cat .env")).toMatchObject({ permissionDecision: "deny" });
    expect(await ask("git status")).toBeUndefined();
    const r = await handleClaudeCode("pre-skill-shell-command", "{ cut");
    expect(JSON.parse(r.stdout).hookSpecificOutput).toMatchObject({ hookEventName: "PreSkillShellCommand", permissionDecision: "deny" });
  });

  // A tool call that hides what it reads is masked by its output; here nothing comes after.
  describe("and what it reads or prints is told by more than a file's name", () => {
    const denied = { permissionDecision: "deny" };
    const dotenv = ".env";
    beforeEach(() => {
      turnOn();
      write(dotenv, "DB_PASSWORD=x\n");
      write("notes.txt", "x\n");
      for (const name of ["API_KEY", "GITHUB_TOKEN", "NODE_ENV"]) vi.stubEnv(name, "x");
    });
    afterEach(() => {
      vi.unstubAllEnvs();
    });

    it.each([
      "f=.env; cat $f",
      "f='.env' && cat \"$f\"",
      'F=.env\ncat "${F}"',
      'cat "$(echo .env)"',
      "cat `echo .env`",
      "cat $(printf '%s' .env)",
      "for f in notes.txt .env; do cat $f; done",
      "a=.env; b=$a; cat $b",
      "d=.e; cat ${d}nv",
      "cat ${ENV_FILE:-.env}",
      'files=(notes.txt .env); cat "${files[@]}"',
      "read f <<< .env; cat $f",
    ])("a name a variable or an echo holds: %s", async (command) => {
      expect(await ask(command)).toMatchObject(denied);
    });

    it.each([
      `python3 -c "print(open('.env').read())"`,
      `python3 -c "print(open(\\".env\\").read())"`,
      `node -e "console.log(require('fs').readFileSync('.env','utf8'))"`,
      `ruby -e 'puts File.read(".env")'`,
      `python3 - <<'EOF'\nprint(open(".env").read())\nEOF`,
      "node -p process.env",
      "node -p 'process.env.API_KEY'",
      `python3 -c "import os; print(dict(os.environ))"`,
    ])("a script in the command: %s", async (command) => {
      expect(await ask(command)).toMatchObject(denied);
    });

    it.each([
      "printenv",
      "env",
      "env | sort",
      "export -p",
      "declare -x",
      "printenv API_KEY",
      // One word for a name of its own.
      "printenv PGPASSWORD",
      'echo "$PGPASSWORD"',
      "echo $SSHPASS",
      "echo $MYSQL_PWD",
      "echo $REDISCLI_AUTH",
      "echo $NPMTOKEN",
      "echo $AZURE_STORAGE_CONNECTION_STRING",
      "node -p process.env.PGPASSWORD",
      "env | grep -i token",
      "env | grep GITHUB",
      "env | grep -v PATH",
      "env | grep =",
      "echo $GITHUB_TOKEN",
      'echo "a; ${API_KEY}"',
      `printf '%s' "$DB_PASSWORD"`,
      "echo $DATABASE_URL",
      "echo $API_KEY | base64",
      "x=$API_KEY; echo $x",
      "bash -c 'echo $API_KEY'",
    ])("the environment: %s", async (command) => {
      expect(await ask(command)).toMatchObject(denied);
    });

    it.each([
      "git status",
      "ls -la .env",
      "test -f .env && echo yes",
      "f=notes.txt; cat $f",
      "cat ${X:-notes.txt}",
      "for f in a b; do echo $f; done",
      `node -p "require('./package.json').version"`,
      `python3 -c "import os; print(os.path.exists('.env'))"`,
      `python3 -c "import os; print('CI' in os.environ)"`,
      `node -e "console.log(process.env.NODE_ENV)"`,
      "env | cut -d= -f1",
      "env | grep -c TOKEN",
      "env | grep NODE_ENV",
      "env FOO=1 node -v",
      "export FOO=bar; ls",
      "set -e; git status",
      "echo $HOME $PATH $PWD $SSH_AUTH_SOCK",
      `echo "\${GITHUB_TOKEN:+set}"`,
      '[ -n "$API_KEY" ] && echo set',
      'echo "$GITHUB_TOKEN" | docker login --password-stdin',
      "KEY=abc; echo $KEY",
      "echo $PGPASSFILE $PGHOST $GIT_ASKPASS $BYPASS $MONKEY $TOKENIZER $OLDPWD",
      "echo 'set $API_KEY first'",
    ])("an ordinary command runs: %s", async (command) => {
      expect(await ask(command)).toBeUndefined();
    });

    it("in PowerShell too", async () => {
      for (const command of [
        "Get-Content .env",
        "gc .\\.env",
        "$f='.env'; gc $f",
        "Get-ChildItem Env:",
        "Write-Output $env:GITHUB_TOKEN",
        '[IO.File]::ReadAllText("$PWD\\.env")',
        "Get-ChildItem .env | Get-Content",
      ])
        expect(await ask(command, "PowerShell"), command).toMatchObject(denied);
      for (const command of ["git status", "Test-Path .env", "Get-ChildItem .env", "Get-Content notes.txt", "$env:PATH", 'Write-Host "copy .env first"'])
        expect(await ask(command, "PowerShell"), command).toBeUndefined();
      write(".secretgate.json", JSON.stringify({ scope: { allow: ["src/**"], temp: false } }));
      expect(await ask("Get-Content notes.txt", "PowerShell")).toMatchObject(denied);
    });

    it("not while secretgate is paused", async () => {
      process.env.SECRETGATE_DISABLE = "1";
      for (const [command, tool] of [
        ["f=.env; cat $f", "Bash"],
        ["printenv", "Bash"],
        ["Get-Content .env", "PowerShell"],
      ])
        expect(await ask(command!, tool), command).toBeUndefined();
    });

    it("a command too long to be one is blocked at once, a long one is checked in time", async () => {
      const long = async (command: string): Promise<[unknown, number]> => {
        const from = performance.now();
        const answer = await ask(command);
        return [answer, performance.now() - from];
      };
      const [tooLong, soon] = await long(`${"echo a; ".repeat(40_000)}git status`);
      expect(tooLong).toMatchObject(denied);
      expect(soon).toBeLessThan(1000);
      const [checked, time] = await long(`${"cat notes.txt; ".repeat(10_000)}cat .env`);
      expect(checked).toMatchObject(denied);
      expect(time).toBeLessThan(15_000);
    });

    // By the check's own clock, which moves on as it is asked, not by this machine's: how long a file system takes to answer is not the hook's to say.
    it("a command that names more files than can be looked at in time is blocked once the time is over, a file named again costs none", async () => {
      let clock = 0;
      const now = vi.spyOn(performance, "now").mockImplementation(() => (clock += 5));
      try {
        expect(await ask(Array.from({ length: 5000 }, (_, i) => `cat notes-${i}.txt`).join("; "))).toMatchObject(denied);
        expect(clock).toBeGreaterThan(10_000);
        expect(clock).toBeLessThan(11_000);
        clock = 0;
        expect(await ask("cat notes.txt; ".repeat(5000))).toBeUndefined();
        expect(clock).toBeLessThan(1000);
      } finally {
        now.mockRestore();
      }
    });
  });

  it("is what `status` and `init` tell of a repository's skills, and whether they are blocked", async () => {
    process.env.HOME = home;
    delete process.env.CLAUDE_CONFIG_DIR;
    process.chdir(project);
    write(".claude/skills/leaky/SKILL.md", `${injected("cat .env")}\n`);
    const out: string[] = [];
    const io = { stdout: (s: string) => out.push(s), stderr: (s: string) => out.push(s), stdin: () => Promise.resolve("") };
    const say = async (...args: string[]) => {
      out.length = 0;
      await run(args, io);
      return out.join("");
    };
    const init = await say("init", "--claude-code");
    expect(init).toContain(`${join(".claude", "skills", "leaky", "SKILL.md")} runs 1 command(s) as it loads`);
    expect(init).toContain('"blockSkillCommands": true');
    turnOn();
    expect(await say("status")).toContain("its hook is not installed");
    expect(await say("install", "--claude-code")).not.toContain("blockSkillCommands");
    const status = await say("status");
    expect(status).toContain("skills    blocked");
    expect(status).not.toContain("its hook is not installed");
    expect(status).not.toContain("the hook of an earlier version");
    // One an earlier version wrote: it lets the command run when it fails.
    const file = join(home, ".claude", "settings.json");
    const older = JSON.parse(readFileSync(file, "utf8"));
    delete older.hooks.PreSkillShellCommand[0].hooks[0].onFailure;
    writeFileSync(file, JSON.stringify(older));
    expect(await say("status")).toContain("the hook of an earlier version is installed");
    // An option that cannot be read: said, and the hook is not taken out.
    writeFileSync(join(process.env.SECRETGATE_HOME!, "config.json"), '{ "restoreBash": false "blockSkillCommands": true }');
    expect(await say("install", "--claude-code")).toContain("config.json is not valid JSON");
    const settings = JSON.parse(readFileSync(join(home, ".claude", "settings.json"), "utf8"));
    expect(settings.hooks.PreSkillShellCommand).toHaveLength(1);
    expect(await say("status")).toContain("config.json is not valid JSON");
    turnOn();
    expect(await say("status")).not.toContain("not valid JSON");
    process.env.SECRETGATE_CLAUDE_CODE_VERSION = "2.1.300 (Claude Code)";
    expect(await say("install", "--claude-code")).toContain("does not ask a hook before a skill's own commands");
  });
});
