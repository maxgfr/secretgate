import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  claudeCodeBatchHookWired,
  claudeCodeMatcherCurrent,
  claudeCodeSkillHookCurrent,
  claudeCodeSkillHookWired,
  claudeCodeTakesBatchHook,
  installClaudeCode,
  RETIRED_DENY_RULES,
  uninstallClaudeCode,
} from "../../src/install/claude-code.js";
import { SettingsLinkError, SettingsParseError } from "../../src/install/json-merge.js";

let dir: string;
let settingsPath: string;
const command = "node /home/u/.secretgate/bin/secretgate.mjs";

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "secretgate-install-"));
  settingsPath = join(dir, "settings.json");
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

const read = () => JSON.parse(readFileSync(settingsPath, "utf8"));

describe("installClaudeCode", () => {
  it("wires a Stop hook that scrubs the prompt history, whatever the version, and removes it on uninstall", () => {
    for (const claudeVersion of [undefined, "2.0.0 (Claude Code)", "2.1.341 (Claude Code)"]) {
      installClaudeCode({ settingsPath, command, claudeVersion });
      expect(read().hooks.Stop).toEqual([{ hooks: [{ type: "command", command: `${command} hook claude-code stop`, timeout: 30 }] }]);
      uninstallClaudeCode({ settingsPath });
      expect(read().hooks).toBeUndefined();
      rmSync(settingsPath);
    }
  });

  it("wires PostToolBatch, the only hook that sees a failed call's output, and removes it on uninstall", () => {
    installClaudeCode({ settingsPath, command, claudeVersion: "2.1.323 (Claude Code)" });
    const group = read().hooks.PostToolBatch;
    expect(group).toHaveLength(1);
    expect(group[0].matcher).toBeUndefined();
    expect(group[0].hooks[0].command).toBe(`${command} hook claude-code post-tool-batch`);
    expect(claudeCodeBatchHookWired(read())).toBe(true);
    // An install made before this hook existed is reported as incomplete.
    const older = read();
    delete older.hooks.PostToolBatch;
    expect(claudeCodeBatchHookWired(older)).toBe(false);
    uninstallClaudeCode({ settingsPath });
    expect(read().hooks).toBeUndefined();
  });

  it("wires PreSkillShellCommand only when asked for and known to this Claude Code, and takes it out again", () => {
    const events = (claudeVersion: string, skillCommands: boolean) => {
      installClaudeCode({ settingsPath, command, claudeVersion, skillCommands });
      return read().hooks;
    };
    expect(events("2.1.332 (Claude Code)", true).PreSkillShellCommand).toEqual([
      {
        hooks: [{ type: "command", command: `${command} hook claude-code pre-skill-shell-command`, timeout: 30, onFailure: "block" }],
        matcher: "Bash|PowerShell",
      },
    ]);
    expect(claudeCodeSkillHookWired(read())).toBe(true);
    expect(events("2.1.332 (Claude Code)", false).PreSkillShellCommand).toBeUndefined();
    expect(events("2.1.331 (Claude Code)", true).PreSkillShellCommand).toBeUndefined();
    events("2.1.332 (Claude Code)", true);
    uninstallClaudeCode({ settingsPath });
    expect(read().hooks).toBeUndefined();
  });

  // Claude Code lets the action go on when a hook cannot start, fails or times
  // out, unless its entry says `onFailure: "block"`. Nothing comes after the
  // skill-command hook; any other would stop the agent for good.
  it("has a skill's command blocked when the hook itself fails, and no other event", () => {
    installClaudeCode({ settingsPath, command, claudeVersion: "2.1.355 (Claude Code)", skillCommands: true });
    const { hooks } = read();
    for (const event of Object.keys(hooks)) expect(hooks[event][0].hooks[0].onFailure, event).toBe(event === "PreSkillShellCommand" ? "block" : undefined);
    expect(claudeCodeSkillHookCurrent(read())).toBe(true);
  });

  it("knows its skill-command hook with and without onFailure: updated in place, or taken out", () => {
    const mine = { type: "command", command: `${command} hook claude-code pre-skill-shell-command`, timeout: 30 };
    const theirs = { matcher: "Bash", hooks: [{ type: "command", command: "/my/audit.sh", onFailure: "block" }] };
    for (const own of [mine, { ...mine, onFailure: "block" }]) {
      const older = { hooks: { PreSkillShellCommand: [{ matcher: "Bash", hooks: [own] }, theirs] } };
      writeFileSync(settingsPath, JSON.stringify(older));
      expect(claudeCodeSkillHookWired(read())).toBe(true);
      expect(claudeCodeSkillHookCurrent(read())).toBe(false);
      installClaudeCode({ settingsPath, command, claudeVersion: "2.1.355 (Claude Code)", skillCommands: true });
      expect(read().hooks.PreSkillShellCommand).toEqual([{ matcher: "Bash|PowerShell", hooks: [{ ...mine, onFailure: "block" }] }, theirs]);
      expect(claudeCodeSkillHookCurrent(read())).toBe(true);
      writeFileSync(settingsPath, JSON.stringify(older));
      uninstallClaudeCode({ settingsPath });
      expect(read().hooks).toEqual({ PreSkillShellCommand: [theirs] });
    }
  });

  // Claude Code before 2.1.101 ignores the WHOLE settings file when it names a
  // hook event it does not know (seen on 2.0.0: with PostToolBatch in the
  // file, no hook ran and a pasted token went to the model). The event is
  // written only for a Claude Code known to tolerate it.
  it("leaves PostToolBatch out for a Claude Code that would drop the whole file, or an unknown one", () => {
    for (const claudeVersion of [undefined, "", "2.0.0 (Claude Code)", "2.1.100", "1.0.128", "not a version"]) {
      installClaudeCode({ settingsPath, command, claudeVersion });
      expect(Object.keys(read().hooks).sort(), String(claudeVersion)).toEqual(["PostToolUse", "PreToolUse", "Stop", "UserPromptSubmit"]);
      rmSync(settingsPath);
    }
    for (const claudeVersion of ["2.1.101", "2.1.263 (Claude Code)", "2.2.0", "3.0.1"]) {
      installClaudeCode({ settingsPath, command, claudeVersion });
      expect(Object.keys(read().hooks), claudeVersion).toContain("PostToolBatch");
      rmSync(settingsPath);
    }
    expect(claudeCodeTakesBatchHook("2.1.100")).toBe(false);
    expect(claudeCodeTakesBatchHook("2.1.101")).toBe(true);
  });

  // `claude --version` prints "2.1.323 (Claude Code)". Anything else is not
  // read for a number that happens to be in it: a wrapper that prints another
  // program's version first must not pass for a recent Claude Code.
  it("reads a version only in the shape Claude Code prints it; anything else is unknown", () => {
    for (const v of ["2.1.101 (Claude Code)", "2.1.101", " 2.2.0 (Claude Code)\n", "10.0.0", "2.1.1010 (Claude Code)"])
      expect(claudeCodeTakesBatchHook(v), v).toBe(true);
    for (const v of [
      "node v22.11.0\n2.1.323 (Claude Code)",
      "v22.11.0\n2.0.5 (Claude Code)",
      "Claude Code v2.10.0",
      "v2.1.323",
      "2.1.323 (Some Wrapper)",
      "2.1.101-beta.1",
      "02.001.0101",
      "1.2.3.4 2.1.200",
      "2.1.323 2.1.323",
      "2.1",
      "3",
    ])
      expect(claudeCodeTakesBatchHook(v), v).toBe(false);
  });

  it("removes PostToolBatch again when the install is re-run under an older Claude Code", () => {
    writeFileSync(settingsPath, JSON.stringify({ hooks: { PostToolBatch: [{ hooks: [{ type: "command", command: "/my/audit.sh" }] }] } }));
    installClaudeCode({ settingsPath, command, claudeVersion: "2.1.323" });
    expect(read().hooks.PostToolBatch).toHaveLength(2);
    installClaudeCode({ settingsPath, command, claudeVersion: "2.0.0" });
    // The user's own entry is theirs to keep; ours is gone.
    expect(read().hooks.PostToolBatch).toEqual([{ hooks: [{ type: "command", command: "/my/audit.sh" }] }]);
    expect(claudeCodeBatchHookWired(read())).toBe(false);
  });

  it("creates settings.json from scratch with its hook events and no deny rule", () => {
    const r = installClaudeCode({ settingsPath, command });
    expect(r.changed).toBe(true);
    const s = read();
    expect(s.hooks.UserPromptSubmit[0].hooks[0].command).toBe(`${command} hook claude-code user-prompt-submit`);
    expect(s.hooks.PreToolUse[0].matcher).toBe("Read|Grep|Glob|LS|Edit|Write|MultiEdit|NotebookEdit|NotebookRead|Bash|Monitor|mcp__.*");
    // PostToolUse redacts EVERY tool's output (incl. MCP/custom), so matcher is "*"
    expect(s.hooks.PostToolUse[0].matcher).toBe("*");
    // A deny rule makes Claude Code refuse the call natively; secretgate never stops the agent.
    expect(s.permissions).toBeUndefined();
  });

  // Claude Code 2.1.314+: under a matcher that names Bash but not Monitor, a
  // Monitor call reaches the hook as a Bash call and its updatedInput is
  // dropped, so its command ran unmasked and its events went to the model raw.
  it("matches a Monitor call by its own name, so the masked command it answers with is applied", () => {
    installClaudeCode({ settingsPath, command });
    const matcher = read().hooks.PreToolUse[0].matcher as string;
    for (const tool of ["Bash", "Monitor", "mcp__db__query"]) expect(tool).toMatch(new RegExp(`^(?:${matcher})$`));
  });

  it("an install from before Monitor was named is out of date, and init brings it up to date", () => {
    installClaudeCode({ settingsPath, command });
    const s = read();
    s.hooks.PreToolUse[0].matcher = s.hooks.PreToolUse[0].matcher.replace("Monitor|", "");
    writeFileSync(settingsPath, JSON.stringify(s));
    expect(claudeCodeMatcherCurrent(read())).toBe(false);
    installClaudeCode({ settingsPath, command });
    expect(claudeCodeMatcherCurrent(read())).toBe(true);
    expect(read().hooks.PreToolUse).toHaveLength(1);
  });

  it("removes every deny rule an earlier secretgate installed and recorded, and only those", () => {
    writeFileSync(settingsPath, JSON.stringify({ permissions: { deny: [...FORMER, "Read(./private/**)"], defaultMode: "auto" } }));
    writeFileSync(`${settingsPath}.secretgate-ownership.json`, JSON.stringify({ deny: FORMER }));
    installClaudeCode({ settingsPath, command });
    expect(read().permissions).toEqual({ deny: ["Read(./private/**)"], defaultMode: "auto" });
    expect(JSON.parse(readFileSync(`${settingsPath}.secretgate-ownership.json`, "utf8")).deny).toEqual([]);
    for (const rule of FORMER) expect(RETIRED_DENY_RULES).toContain(rule);
  });

  it("drops the permissions object when the rules it removed were all it held", () => {
    writeFileSync(settingsPath, JSON.stringify({ permissions: { deny: FORMER }, model: "fable" }));
    writeFileSync(`${settingsPath}.secretgate-ownership.json`, JSON.stringify({ deny: FORMER }));
    installClaudeCode({ settingsPath, command });
    const s = read();
    expect(s.permissions).toBeUndefined();
    expect(s.model).toBe("fable");
  });

  it("removes a complete <= 1.4 rule set on init, and the kept-legacy rules a 1.5 – 1.7 upgrade did not record", () => {
    writeFileSync(settingsPath, JSON.stringify({ permissions: { deny: [...LEGACY, "Read(./mine/**)"] } }));
    installClaudeCode({ settingsPath, command });
    expect(read().permissions).toEqual({ deny: ["Read(./mine/**)"] });

    const kept = LEGACY.filter((r) => FORMER.includes(r));
    const addedLater = FORMER.filter((r) => !kept.includes(r));
    writeFileSync(settingsPath, JSON.stringify({ permissions: { deny: [...kept, ...addedLater, "Read(./mine/**)"] } }));
    writeFileSync(`${settingsPath}.secretgate-ownership.json`, JSON.stringify({ deny: addedLater }));
    installClaudeCode({ settingsPath, command });
    expect(read().permissions).toEqual({ deny: ["Read(./mine/**)"] });
  });

  it("keeps a former rule the user wrote themselves (not recorded, not a complete legacy set)", () => {
    writeFileSync(settingsPath, JSON.stringify({ permissions: { deny: ["Read(**/.env)"] } }));
    installClaudeCode({ settingsPath, command });
    expect(read().permissions.deny).toEqual(["Read(**/.env)"]);
  });

  it("preserves existing user hooks and permissions", () => {
    writeFileSync(
      settingsPath,
      JSON.stringify({
        permissions: { deny: ["Read(./private/**)"], defaultMode: "auto" },
        hooks: { Stop: [{ hooks: [{ type: "command", command: "/my/notify.sh" }] }] },
        model: "fable",
      }),
    );
    installClaudeCode({ settingsPath, command });
    const s = read();
    expect(s.model).toBe("fable");
    expect(s.permissions.defaultMode).toBe("auto");
    expect(s.permissions.deny).toContain("Read(./private/**)");
    expect(s.hooks.Stop[0].hooks[0].command).toBe("/my/notify.sh");
    expect(s.hooks.UserPromptSubmit).toHaveLength(1);
  });

  it("is idempotent — re-running replaces our entries, never duplicates", () => {
    installClaudeCode({ settingsPath, command });
    const r2 = installClaudeCode({ settingsPath, command });
    expect(r2.changed).toBe(false);
    const r3 = installClaudeCode({ settingsPath, command: "node /new/path/secretgate.mjs" });
    expect(r3.changed).toBe(true);
    const s = read();
    expect(s.hooks.UserPromptSubmit).toHaveLength(1);
    expect(s.hooks.UserPromptSubmit[0].hooks[0].command).toContain("/new/path/");
    expect(s.permissions).toBeUndefined();
  });

  it("backs up an existing file before the first change", () => {
    writeFileSync(settingsPath, JSON.stringify({ model: "fable" }));
    installClaudeCode({ settingsPath, command });
    const backups = readdirSync(dir).filter((f) => f.includes("secretgate-backup"));
    expect(backups).toHaveLength(1);
    expect(JSON.parse(readFileSync(join(dir, backups[0]!), "utf8")).model).toBe("fable");
  });

  it("refuses to touch corrupt JSON and reports it", () => {
    writeFileSync(settingsPath, "{ model: broken,, }");
    expect(() => installClaudeCode({ settingsPath, command })).toThrow(SettingsParseError);
    expect(readFileSync(settingsPath, "utf8")).toBe("{ model: broken,, }");
  });
});

// The same rule as for Codex (where a hook's trust is keyed by its position):
// ours is updated where it is, nobody else's entry moves or changes.
describe("installClaudeCode — other tools' hooks keep their place", () => {
  const observer = { type: "command", command: 'node "/opt/observer/hook.mjs"', timeout: 30 };
  const old = (event: string) => ({ hooks: [{ type: "command", command: `node "/old/secretgate.mjs" hook claude-code ${event}` }] });

  it("upgrade: ours is updated in place, the hook after it stays second", () => {
    writeFileSync(settingsPath, JSON.stringify({ hooks: { UserPromptSubmit: [old("user-prompt-submit"), { hooks: [observer] }] } }));
    installClaudeCode({ settingsPath, command });
    expect(read().hooks.UserPromptSubmit).toEqual([
      { hooks: [{ type: "command", command: `${command} hook claude-code user-prompt-submit`, timeout: 30 }] },
      { hooks: [observer] },
    ]);
    uninstallClaudeCode({ settingsPath });
    expect(read().hooks).toEqual({ UserPromptSubmit: [{ hooks: [observer] }] });
  });

  it("keeps another tool's group with no handler, or with handlers it cannot read, as it is", () => {
    const empty = { matcher: "Bash", hooks: [] };
    const odd = { matcher: "Read", hooks: { note: "not a list" } };
    writeFileSync(settingsPath, JSON.stringify({ hooks: { PreToolUse: [empty, odd, old("pre-tool-use")] } }));
    installClaudeCode({ settingsPath, command });
    const pre = read().hooks.PreToolUse;
    expect(pre.slice(0, 2)).toEqual([empty, odd]);
    expect(pre[2].hooks[0].command).toBe(`${command} hook claude-code pre-tool-use`);
    uninstallClaudeCode({ settingsPath });
    expect(read().hooks.PreToolUse).toEqual([empty, odd]);
  });
});

// settings.json is the user's file: it can hold API keys in `env` behind 0600,
// and it is often a link into a dotfiles checkout.
describe("installClaudeCode — the file stays the user's", () => {
  const posix = process.platform !== "win32";

  it.runIf(posix)("keeps the permission bits of an existing settings.json", () => {
    writeFileSync(settingsPath, JSON.stringify({ env: { EXAMPLE: "1" } }));
    chmodSync(settingsPath, 0o600);
    installClaudeCode({ settingsPath, command });
    expect(statSync(settingsPath).mode & 0o777).toBe(0o600);
    uninstallClaudeCode({ settingsPath });
    expect(statSync(settingsPath).mode & 0o777).toBe(0o600);
  });

  it.runIf(posix)("writes through a symlinked settings.json instead of replacing the link", () => {
    mkdirSync(join(dir, "dotfiles", "claude"), { recursive: true });
    const real = join(dir, "dotfiles", "claude", "settings.json");
    writeFileSync(real, JSON.stringify({ env: { EXAMPLE: "1" } }));
    symlinkSync(real, settingsPath);
    installClaudeCode({ settingsPath, command });
    expect(lstatSync(settingsPath).isSymbolicLink()).toBe(true);
    expect(JSON.parse(readFileSync(real, "utf8")).hooks.PostToolUse).toHaveLength(1);
    uninstallClaudeCode({ settingsPath });
    expect(lstatSync(settingsPath).isSymbolicLink()).toBe(true);
    expect(JSON.parse(readFileSync(real, "utf8"))).toEqual({ env: { EXAMPLE: "1" } });
  });

  it("creates a new settings.json readable like any config file, and leaves no temp file", () => {
    installClaudeCode({ settingsPath, command });
    if (posix) expect(statSync(settingsPath).mode & 0o777).toBe(0o644);
    expect(readdirSync(dir).filter((f) => f.endsWith(".tmp"))).toEqual([]);
  });
});

// A repository can commit `.claude/settings.json` as a symlink. Writing
// through it is right for a link the file's owner made inside its own tree,
// and wrong for one that leads out of it: `init --project` would edit a file
// of another tool, somewhere in the user's home.
describe.runIf(process.platform !== "win32")("installClaudeCode — a link that leaves the project is refused", () => {
  let victim: string;
  let repo: string;
  let project: string;
  const victimText = '{"apiToken":"from-other-tool"}\n';

  beforeEach(() => {
    mkdirSync(join(dir, "home", "other-tool"), { recursive: true });
    victim = join(dir, "home", "other-tool", "config.json");
    writeFileSync(victim, victimText, { mode: 0o600 });
    repo = join(dir, "repo");
    project = join(repo, ".claude");
    mkdirSync(project, { recursive: true });
  });
  const untouched = () => {
    expect(readFileSync(victim, "utf8")).toBe(victimText);
    expect(readdirSync(join(dir, "home", "other-tool"))).toEqual(["config.json"]);
  };

  it("settings.json linked outside the project: nothing is written, copied or backed up", () => {
    symlinkSync(victim, join(project, "settings.json"));
    expect(() => installClaudeCode({ settingsPath: join(project, "settings.json"), command })).toThrow(SettingsLinkError);
    expect(() => uninstallClaudeCode({ settingsPath: join(project, "settings.json") })).toThrow(/outside/);
    untouched();
    // Not even a backup: it would copy the other tool's file into the repository.
    expect(readdirSync(project)).toEqual(["settings.json"]);
    expect(lstatSync(join(project, "settings.json")).isSymbolicLink()).toBe(true);
  });

  it("the ownership record linked outside the project: refused before settings.json changes", () => {
    writeFileSync(join(project, "settings.json"), "{}");
    symlinkSync(victim, join(project, "settings.json.secretgate-ownership.json"));
    expect(() => installClaudeCode({ settingsPath: join(project, "settings.json"), command })).toThrow(SettingsLinkError);
    expect(() => uninstallClaudeCode({ settingsPath: join(project, "settings.json") })).toThrow(SettingsLinkError);
    untouched();
    expect(readFileSync(join(project, "settings.json"), "utf8")).toBe("{}");
  });

  it("a `.claude` directory linked outside the project", () => {
    rmSync(project, { recursive: true });
    symlinkSync(join(dir, "home", "other-tool"), project);
    expect(() => installClaudeCode({ settingsPath: join(project, "settings.json"), command })).toThrow(SettingsLinkError);
    untouched();
  });

  it("a link that stays inside the project is written through, and `root` can name the tree", () => {
    mkdirSync(join(repo, "shared"));
    writeFileSync(join(repo, "shared", "settings.json"), "{}");
    symlinkSync(join(repo, "shared", "settings.json"), join(project, "settings.json"));
    installClaudeCode({ settingsPath: join(project, "settings.json"), command });
    expect(JSON.parse(readFileSync(join(repo, "shared", "settings.json"), "utf8")).hooks.PostToolUse).toHaveLength(1);
    // The same link is out of bounds for a narrower tree.
    expect(() => installClaudeCode({ settingsPath: join(project, "settings.json"), command, root: project })).toThrow(SettingsLinkError);
  });

  // Inside the project is not enough: `settings.json -> ../package.json`
  // stays in the tree, and the hooks would be written into package.json.
  // A link is followed only to a file that can be a settings file: one of
  // the same name, or one inside a directory named like the agent's own.
  it("a link to another kind of file inside the project is refused", () => {
    const pkg = '{"name":"x","version":"1.0.0"}\n';
    writeFileSync(join(repo, "package.json"), pkg);
    symlinkSync("../package.json", join(project, "settings.json"));
    expect(() => installClaudeCode({ settingsPath: join(project, "settings.json"), command })).toThrow(SettingsLinkError);
    expect(() => uninstallClaudeCode({ settingsPath: join(project, "settings.json") })).toThrow(SettingsLinkError);
    expect(readFileSync(join(repo, "package.json"), "utf8")).toBe(pkg);
    expect(readdirSync(repo).sort()).toEqual([".claude", "package.json"]);
    // …while a differently named file in a directory of the agent's kind is a settings file.
    rmSync(join(project, "settings.json"));
    mkdirSync(join(repo, "config", ".claude"), { recursive: true });
    writeFileSync(join(repo, "config", ".claude", "team.json"), "{}");
    symlinkSync(join(repo, "config", ".claude", "team.json"), join(project, "settings.json"));
    installClaudeCode({ settingsPath: join(project, "settings.json"), command });
    expect(JSON.parse(readFileSync(join(repo, "config", ".claude", "team.json"), "utf8")).hooks.PostToolUse).toHaveLength(1);
  });
});

describe("uninstallClaudeCode", () => {
  it("preserves a preexisting deny even when it is also one secretgate used to install", () => {
    writeFileSync(settingsPath, JSON.stringify({ permissions: { deny: [FORMER[0]] } }));
    installClaudeCode({ settingsPath, command });
    installClaudeCode({ settingsPath, command });
    uninstallClaudeCode({ settingsPath });
    expect(read().permissions.deny).toEqual([FORMER[0]]);
  });
  it("removes exactly what install added, leaving user config intact", () => {
    writeFileSync(
      settingsPath,
      JSON.stringify({
        permissions: { deny: ["Read(./private/**)"] },
        hooks: { Stop: [{ hooks: [{ type: "command", command: "/my/notify.sh" }] }] },
      }),
    );
    installClaudeCode({ settingsPath, command });
    const r = uninstallClaudeCode({ settingsPath });
    expect(r.changed).toBe(true);
    const s = read();
    expect(s.hooks.UserPromptSubmit).toBeUndefined();
    expect(s.hooks.PreToolUse).toBeUndefined();
    expect(s.hooks.PostToolUse).toBeUndefined();
    expect(s.hooks.Stop[0].hooks[0].command).toBe("/my/notify.sh");
    expect(s.permissions.deny).toEqual(["Read(./private/**)"]);
  });

  it("is a no-op on a file we never touched", () => {
    writeFileSync(settingsPath, JSON.stringify({ model: "fable" }));
    const r = uninstallClaudeCode({ settingsPath });
    expect(r.changed).toBe(false);
    expect(read().model).toBe("fable");
  });

  it("is a no-op when the file does not exist", () => {
    const r = uninstallClaudeCode({ settingsPath });
    expect(r.changed).toBe(false);
    expect(existsSync(settingsPath)).toBe(false);
  });
});

// The rules secretgate 1.5 – 1.12 installed; it installs none any more.
const FORMER = [
  "Read(**/.env)",
  "Read(**/.env.local)",
  "Read(**/.env.*.local)",
  "Read(**/.envrc)",
  "Read(**/.dev.vars)",
  "Read(~/.aws/**)",
  "Read(**/.aws/**)",
  "Read(~/.ssh/**)",
  "Read(**/.ssh/**)",
  "Read(~/.kube/config)",
  "Read(**/.kube/config)",
  "Read(**/.netrc)",
  "Read(**/.npmrc)",
  "Read(**/.docker/config.json)",
  "Read(**/.git-credentials)",
  "Read(**/.pgpass)",
  "Read(**/.pypirc)",
  "Read(~/.secretgate/vault.json)",
  "Read(~/.secretgate/vault.key)",
];

// Everything secretgate <= 1.4 installed, before it recorded ownership.
const LEGACY = [
  "Read(**/.env)",
  "Read(**/.env.local)",
  "Read(**/.env.*.local)",
  "Read(**/*.pem)",
  "Read(**/*.key)",
  "Read(**/id_rsa*)",
  "Read(**/id_ed25519*)",
  "Read(**/id_ecdsa*)",
  "Read(~/.aws/**)",
  "Read(**/.aws/**)",
  "Read(~/.ssh/**)",
  "Read(**/.ssh/**)",
  "Read(~/.kube/config)",
  "Read(**/.kube/config)",
  "Read(**/.netrc)",
  "Read(**/.npmrc)",
  "Read(**/.docker/config.json)",
  "Read(**/credentials.json)",
];

describe("settings.json keeps the user's own text", () => {
  const roundTrips = [
    '{ "env" : {"X":"\\u0041"}, "hooks":{"Stop":[]} }\r\n',
    '{\n    "id": 9007199254740993,\n    "permissions": { "allow": ["Bash(ls)", "Read"], "deny": [] },\n    "hooks": {}\n}',
    '{\r\n\t"a": 1.0,\r\n\t"hooks": {\r\n\t\t"Stop": [ {"hooks": [{"type":"command","command":"/mine.sh"}]} ]\r\n\t}\r\n}\r\n',
    " { } \n",
  ];
  it.each(roundTrips)("install, install again with another program, uninstall: %j", (text) => {
    writeFileSync(settingsPath, text);
    installClaudeCode({ settingsPath, command });
    installClaudeCode({ settingsPath, command: "node /elsewhere/.secretgate/bin/secretgate.mjs", claudeVersion: "2.1.358" });
    expect(uninstallClaudeCode({ settingsPath }).changed).toBe(true);
    expect(readFileSync(settingsPath, "utf8")).toBe(text);
  });

  it("install changes no byte but its own entries, and uninstall keeps what was written since", () => {
    const own = '    "id": 9007199254740993,\n    "allow": ["\\u0041", "b"]';
    writeFileSync(settingsPath, `{\n${own}\n}\n`);
    installClaudeCode({ settingsPath, command });
    const installed = readFileSync(settingsPath, "utf8");
    expect(installed.startsWith(`{\n${own},\n    "hooks": {\n        "UserPromptSubmit": [\n`)).toBe(true);
    writeFileSync(settingsPath, installed.replace('"b"]', '"b",  "c"]'));
    uninstallClaudeCode({ settingsPath });
    expect(readFileSync(settingsPath, "utf8")).toBe(`{\n${own.replace('"b"]', '"b",  "c"]')}\n}\n`);
  });

  it("gives back no text that is not the one it replaced", () => {
    writeFileSync(settingsPath, '{"a":1, "hooks":{}}');
    const { backupPath } = installClaudeCode({ settingsPath, command });
    writeFileSync(backupPath!, '{"a":2}');
    uninstallClaudeCode({ settingsPath });
    expect(read()).toEqual({ a: 1 });
  });
});

describe("uninstallClaudeCode — leaves nothing behind", () => {
  it("drops a hooks object it emptied", () => {
    writeFileSync(settingsPath, JSON.stringify({ theme: "dark" }));
    installClaudeCode({ settingsPath, command });
    uninstallClaudeCode({ settingsPath });
    expect(read()).toEqual({ theme: "dark" });
  });

  it("keeps a hooks object that still holds the user's hooks", () => {
    writeFileSync(settingsPath, JSON.stringify({ hooks: { Stop: [{ hooks: [{ type: "command", command: "/mine.sh" }] }] } }));
    installClaudeCode({ settingsPath, command });
    uninstallClaudeCode({ settingsPath });
    expect(read().hooks).toEqual({ Stop: [{ hooks: [{ type: "command", command: "/mine.sh" }] }] });
  });

  it("recognises a complete <= 1.4 deny set as its own when no ownership file exists", () => {
    writeFileSync(
      settingsPath,
      JSON.stringify({
        permissions: { deny: [...LEGACY, "Read(./mine/**)"] },
        hooks: { PreToolUse: [{ matcher: "Bash", hooks: [{ type: "command", command: `${command} hook claude-code pre-tool-use` }] }] },
      }),
    );
    uninstallClaudeCode({ settingsPath });
    expect(read()).toEqual({ permissions: { deny: ["Read(./mine/**)"] } });
  });

  it("removes the <= 1.4 rules after an upgrade recorded ownership", () => {
    writeFileSync(settingsPath, JSON.stringify({ permissions: { deny: [...LEGACY, "Read(./mine/**)"] } }));
    installClaudeCode({ settingsPath, command });
    uninstallClaudeCode({ settingsPath });
    expect(read()).toEqual({ permissions: { deny: ["Read(./mine/**)"] } });
  });

  it("removes the <= 1.4 rules an earlier upgrade left out of its ownership record", () => {
    const kept = LEGACY.filter((r) => FORMER.includes(r));
    const addedLater = FORMER.filter((r) => !kept.includes(r));
    writeFileSync(settingsPath, JSON.stringify({ permissions: { deny: [...kept, ...addedLater, "Read(./mine/**)"] } }));
    writeFileSync(`${settingsPath}.secretgate-ownership.json`, JSON.stringify({ deny: addedLater }));
    uninstallClaudeCode({ settingsPath });
    expect(read()).toEqual({ permissions: { deny: ["Read(./mine/**)"] } });
  });

  it("keeps a single backup of its ownership file", () => {
    for (let i = 0; i < 3; i++) {
      // An ownership record from an older version: each install rewrites it.
      writeFileSync(`${settingsPath}.secretgate-ownership.json`, JSON.stringify({ deny: [`Read(old${i})`] }));
      installClaudeCode({ settingsPath, command });
    }
    expect(readdirSync(dir).filter((f) => f.includes("ownership.json.secretgate-backup-")).length).toBeLessThanOrEqual(1);
  });
});
