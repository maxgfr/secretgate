import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { run } from "../src/cli.js";
import { loadConfig } from "../src/config.js";
import { handleClaudeCode } from "../src/hooks/claude-code.js";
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

describe("a command a skill runs as it loads", () => {
  const ask = async (command: string) => {
    const r = await handleClaudeCode(
      "pre-skill-shell-command",
      JSON.stringify({
        hook_event_name: "PreSkillShellCommand",
        session_id: "s",
        cwd: project,
        tool_name: "Bash",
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
