import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { installClaudeCode, uninstallClaudeCode } from "../../src/install/claude-code.js";
import { codexWiringStatus, installCodex, uninstallCodex } from "../../src/install/codex.js";
import { isSecretgateHook } from "../../src/install/hook-marker.js";

// Another tool whose CLI happens to take the same words: `team-audit hook codex stop`.
// Install and uninstall must never take it for secretgate's own.
let dir: string;
const command = "node /home/u/.secretgate/bin/secretgate.mjs";

beforeEach(() => {
  dir = realpathSync(mkdtempSync(join(tmpdir(), "secretgate-foreign-")));
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

const commandsOf = (hooks: Record<string, Array<{ hooks: Array<{ command: string }> }>>, event: string): string[] =>
  (hooks[event] ?? []).flatMap((g) => g.hooks.map((h) => h.command));

describe("isSecretgateHook", () => {
  it.each([
    ["secretgate hook codex stop", "codex", true],
    ['"/h/.secretgate/bin/secretgate" hook claude-code stop', "claude-code", true],
    ['"/usr/local/bin/node" "/h/.secretgate/bin/secretgate.mjs" hook codex user-prompt-submit', "codex", true],
    ['"/usr/bin/node" "/src/secretgate/src/main.ts" hook codex post-tool-use', "codex", true],
    ['node "/src/secretgate/src/cli.ts" hook codex pre-tool-use', "codex", true],
    ['SECRETGATE_HOME=/h/.sg FOO="a b" node --no-warnings "/h/.secretgate/bin/secretgate.mjs" hook codex stop', "codex", true],
    ['"/h/.bun/bin/bun" /h/.secretgate/bin/secretgate.mjs hook claude-code stop', "claude-code", true],
    ["tsx /src/secretgate/src/main.ts hook codex stop", "codex", true],
    // A checkout that is gone counts when its path says secretgate; another one does not.
    ['node "/home/u/fw/src/main.ts" hook codex pre-tool-use', "codex", false],
    ['"/usr/local/bin/node" /work/repo/src/cli.ts hook claude-code stop', "claude-code", false],
    ["node my-formatter/src/main.ts hook codex stop", "codex", false],
    ["/home/u/fw/src/main.ts hook codex stop", "codex", false],
    ["team-audit /home/u/fw/src/main.ts hook codex stop", "codex", false],
    ["node /home/u/fw/src/other.ts hook codex stop", "codex", false],
    ['"C:\\Program Files\\nodejs\\node.exe" "C:\\Users\\u\\.secretgate\\bin\\secretgate.mjs" hook codex stop', "codex", true],
    ['"C:\\Users\\u\\.secretgate\\bin\\secretgate.exe" hook claude-code stop', "claude-code", true],
    ["team-audit hook codex stop", "codex", false],
    ["team-audit --component secretgate hook codex stop", "codex", false],
    ["team-audit secretgate hook codex stop", "codex", false],
    ["node team-audit.js --component secretgate hook codex stop", "codex", false],
    ["secretgate-wrapper secretgate hook codex stop", "codex", false],
    ["sudo secretgate hook codex stop", "codex", false],
    ["npx -y secretgate hook claude-code pre-tool-use", "claude-code", false],
    ["node --no-warnings team-audit hook codex stop", "codex", false],
    ["/opt/team-audit/bin/audit hook claude-code stop", "claude-code", false],
    ["node /opt/team-audit/cli.js hook codex pre-tool-use", "codex", false],
    ["secretgate hook codex stop --and-more", "codex", false],
    ["secretgate extra hook codex stop", "codex", false],
    ["secretgate hook codex unknown-event", "codex", false],
    ["/x/scopelet hook codex", "codex", false],
  ])("%s → %s", (cmd, agent, ours) => {
    expect(isSecretgateHook(cmd, agent as "codex" | "claude-code")).toBe(ours);
  });
});

// A checkout's entry point, run by a runtime: secretgate's only when its package.json says so.
describe("a checkout's entry point", () => {
  const checkout = (name: string, pkg: string | undefined, entry = "main.ts") => {
    const root = join(dir, name);
    mkdirSync(join(root, "src"), { recursive: true });
    writeFileSync(join(root, "src", entry), "// entry\n");
    if (pkg !== undefined) writeFileSync(join(root, "package.json"), pkg);
    return join(root, "src", entry);
  };

  it("is secretgate's under any directory name when its package.json is named secretgate", () => {
    expect(isSecretgateHook(`node "${checkout("fw", '{"name":"secretgate"}')}" hook codex pre-tool-use`, "codex")).toBe(true);
    expect(isSecretgateHook(`"/usr/local/bin/node" ${checkout("repo", '{"name":"secretgate"}', "cli.ts")} hook claude-code stop`, "claude-code")).toBe(true);
  });

  it("is another tool's otherwise, even under a directory called secretgate", () => {
    expect(isSecretgateHook(`node ${checkout("my-formatter", '{"name":"my-formatter"}')} hook codex stop`, "codex")).toBe(false);
    expect(isSecretgateHook(`node ${checkout("secretgate-tools", undefined)} hook codex stop`, "codex")).toBe(false);
    expect(isSecretgateHook(`node ${checkout("broken", "{not json")} hook codex stop`, "codex")).toBe(false);
  });

  it("an unrelated checkout's handler survives a Codex install", () => {
    const foreign = `node ${checkout("my-formatter", '{"name":"my-formatter"}')} hook codex stop`;
    writeFileSync(join(dir, "hooks.json"), JSON.stringify({ hooks: { Stop: [{ hooks: [{ type: "command", command: foreign }] }] } }));
    installCodex({ codexDir: dir, command });
    expect(commandsOf(JSON.parse(readFileSync(join(dir, "hooks.json"), "utf8")).hooks, "Stop")).toEqual([foreign, `${command} hook codex stop`]);
  });
});

describe("a foreign `hook <agent> <event>` survives install and uninstall", () => {
  const CODEX: Array<[string, string]> = [
    ["UserPromptSubmit", "user-prompt-submit"],
    ["PreToolUse", "pre-tool-use"],
    ["PostToolUse", "post-tool-use"],
    ["Stop", "stop"],
  ];
  const CLAUDE: Array<[string, string]> = [...CODEX, ["PostToolBatch", "post-tool-batch"]];

  it("Codex, every event", () => {
    const foreign = Object.fromEntries(CODEX.map(([event, arg]) => [event, [{ hooks: [{ type: "command", command: `team-audit hook codex ${arg}` }] }]]));
    writeFileSync(join(dir, "hooks.json"), JSON.stringify({ hooks: foreign }));
    installCodex({ codexDir: dir, command });
    const installed = JSON.parse(readFileSync(join(dir, "hooks.json"), "utf8")).hooks;
    for (const [event, arg] of CODEX) {
      expect(commandsOf(installed, event)).toEqual([`team-audit hook codex ${arg}`, `${command} hook codex ${arg}`]);
    }
    // Only secretgate's own handlers count as wired.
    expect(codexWiringStatus(dir).trusted).toBe(codexWiringStatus(dir).expected);
    installCodex({ codexDir: dir, command });
    uninstallCodex({ codexDir: dir });
    const left = JSON.parse(readFileSync(join(dir, "hooks.json"), "utf8")).hooks;
    for (const [event, arg] of CODEX) expect(commandsOf(left, event)).toEqual([`team-audit hook codex ${arg}`]);
  });

  it("Claude Code, every event", () => {
    const settingsPath = join(dir, "settings.json");
    const foreign = Object.fromEntries(
      CLAUDE.map(([event, arg]) => [event, [{ hooks: [{ type: "command", command: `team-audit hook claude-code ${arg}` }] }]]),
    );
    writeFileSync(settingsPath, JSON.stringify({ hooks: foreign }));
    installClaudeCode({ settingsPath, command, claudeVersion: "2.1.341 (Claude Code)" });
    const installed = JSON.parse(readFileSync(settingsPath, "utf8")).hooks;
    for (const [event, arg] of CLAUDE) {
      expect(commandsOf(installed, event)[0]).toBe(`team-audit hook claude-code ${arg}`);
      expect(commandsOf(installed, event)).toContain(`${command} hook claude-code ${arg}`);
    }
    installClaudeCode({ settingsPath, command, claudeVersion: "2.1.341 (Claude Code)" });
    uninstallClaudeCode({ settingsPath });
    const left = JSON.parse(readFileSync(settingsPath, "utf8")).hooks;
    for (const [event, arg] of CLAUDE) expect(commandsOf(left, event)).toEqual([`team-audit hook claude-code ${arg}`]);
  });
});

// The settings the v1.11.0 installers left, one per command form secretgate
// has ever written (tests/fixtures/v1.11.0-hooks.json, generated by running
// that release's installers). Upgrading from any of them ends with exactly one
// secretgate handler per event, another tool's handlers kept.
describe("upgrading from what v1.11.0 installed", () => {
  const fixtures = JSON.parse(readFileSync(join(__dirname, "..", "fixtures", "v1.11.0-hooks.json"), "utf8")) as Record<
    string,
    {
      command: string;
      claude: { hooks: Record<string, Array<{ hooks: Array<{ command: string }> }>> };
      codex: { hooks: Record<string, Array<{ hooks: Array<{ command: string }> }>> };
    }
  >;
  const forms = Object.entries(fixtures).filter(([name]) => !name.startsWith("_"));
  const ours = (hooks: Record<string, Array<{ hooks: Array<{ command: string }> }>>, event: string, agent: "codex" | "claude-code") =>
    commandsOf(hooks, event).filter((c) => isSecretgateHook(c, agent));

  it("the fixtures cover every form, and every v1.11.0 handler is recognised as secretgate's", () => {
    expect(forms.length).toBeGreaterThanOrEqual(9);
    for (const [, f] of forms) {
      for (const [event, groups] of Object.entries(f.codex.hooks))
        for (const c of groups.flatMap((g) => g.hooks.map((h) => h.command)))
          expect(isSecretgateHook(c, "codex"), `${event}: ${c}`).toBe(!c.startsWith("team-audit"));
      for (const [event, groups] of Object.entries(f.claude.hooks))
        for (const c of groups.flatMap((g) => g.hooks.map((h) => h.command)))
          expect(isSecretgateHook(c, "claude-code"), `${event}: ${c}`).toBe(!c.startsWith("team-audit"));
    }
  });

  it.each(forms.map(([name]) => name))("Codex, from %s", (name) => {
    const f = fixtures[name]!;
    writeFileSync(join(dir, "hooks.json"), JSON.stringify(f.codex));
    installCodex({ codexDir: dir, command });
    const hooks = JSON.parse(readFileSync(join(dir, "hooks.json"), "utf8")).hooks;
    for (const event of ["UserPromptSubmit", "PreToolUse", "PostToolUse", "Stop"]) expect(ours(hooks, event, "codex"), event).toHaveLength(1);
    expect(commandsOf(hooks, "Stop")).toContain("team-audit --component secretgate hook codex stop");
    uninstallCodex({ codexDir: dir });
    const left = JSON.parse(readFileSync(join(dir, "hooks.json"), "utf8")).hooks;
    expect(Object.values(left).flat().length).toBe(1);
    expect(commandsOf(left, "Stop")).toEqual(["team-audit --component secretgate hook codex stop"]);
  });

  // v1.11.0 run from a checkout whose directory is not called secretgate.
  it.each([
    ["codex", "fw"],
    ["claude-code", "fw"],
    ["codex", "repo"],
  ] as const)("%s, from a checkout named %s", (agent, name) => {
    const f = fixtures["checkout-main-ts"]!;
    // A real checkout, as `init` left it wired: its package.json names it.
    const root = join(dir, name);
    mkdirSync(join(root, "src"), { recursive: true });
    writeFileSync(join(root, "src", "main.ts"), "// entry\n");
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "secretgate" }));
    const moved = (o: unknown) => JSON.parse(JSON.stringify(o).replaceAll("/home/u/src/secretgate/", `${root}/`));
    const events =
      agent === "codex"
        ? ["UserPromptSubmit", "PreToolUse", "PostToolUse", "Stop"]
        : ["UserPromptSubmit", "PreToolUse", "PostToolUse", "PostToolBatch", "Stop"];
    const path = join(dir, agent === "codex" ? "hooks.json" : "settings.json");
    writeFileSync(path, JSON.stringify(moved(agent === "codex" ? f.codex : f.claude)));
    expect(readFileSync(path, "utf8")).toContain(`${root}/src/main.ts`);
    if (agent === "codex") installCodex({ codexDir: dir, command });
    else installClaudeCode({ settingsPath: path, command, claudeVersion: "2.1.341 (Claude Code)" });
    const hooks = JSON.parse(readFileSync(path, "utf8")).hooks;
    for (const event of events)
      expect(ours(hooks, event, agent), event).toEqual([`${command} hook ${agent} ${event.replace(/[A-Z]/g, (c, i) => (i ? "-" : "") + c.toLowerCase())}`]);
    expect(JSON.stringify(hooks)).not.toContain(`${root}/`);
  });

  it.each(forms.map(([name]) => name))("Claude Code, from %s", (name) => {
    const f = fixtures[name]!;
    const settingsPath = join(dir, "settings.json");
    writeFileSync(settingsPath, JSON.stringify(f.claude));
    installClaudeCode({ settingsPath, command, claudeVersion: "2.1.341 (Claude Code)" });
    const hooks = JSON.parse(readFileSync(settingsPath, "utf8")).hooks;
    for (const event of ["UserPromptSubmit", "PreToolUse", "PostToolUse", "PostToolBatch", "Stop"])
      expect(ours(hooks, event, "claude-code"), event).toHaveLength(1);
    expect(commandsOf(hooks, "Stop")).toContain("team-audit --component secretgate hook claude-code stop");
    uninstallClaudeCode({ settingsPath });
    const left = JSON.parse(readFileSync(settingsPath, "utf8")).hooks;
    expect(Object.values(left).flat().length).toBe(1);
    expect(commandsOf(left, "Stop")).toEqual(["team-audit --component secretgate hook claude-code stop"]);
  });
});
