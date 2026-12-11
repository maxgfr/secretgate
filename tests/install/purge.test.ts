import { type ChildProcess, spawn } from "node:child_process";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { parse as parseToml } from "smol-toml";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { run } from "../../src/cli.js";
import { HISTORY_AGENTS, requestBackgroundScrub, scrubHistory, scrubLockDir, setScrubSpawner, uninstallTombstone } from "../../src/history/agents.js";
import { requestSweep, resumeSweep, runSweeper, setSweepSpawner, sweepMarkerPath } from "../../src/history/sweep.js";
import { installClaudeCode } from "../../src/install/claude-code.js";
import { installCodex } from "../../src/install/codex.js";
import { installOpencode } from "../../src/install/opencode.js";
import { purge } from "../../src/install/purge.js";
import { Vault } from "../../src/vault/vault.js";

// `uninstall --purge` in a throwaway machine: a home directory, the agents'
// directories under it, a project, and secretgate installed by its own
// installers (as `init` does), with what `npx skills add` and earlier
// installs leave around it.

const ENV_KEYS = [
  "HOME",
  "SECRETGATE_HOME",
  "CLAUDE_CONFIG_DIR",
  "CODEX_HOME",
  "XDG_CONFIG_HOME",
  "XDG_STATE_HOME",
  "XDG_DATA_HOME",
  "OPENCODE_CONFIG_DIR",
  "SHELL",
  "ZDOTDIR",
  "SECRETGATE_NO_HISTORY_SCRUB",
] as const;

let saved: Record<string, string | undefined>;
let t: string;
let home: string;
let sg: string;
let project: string;
let children: ChildProcess[];

const command = () => `"${join(sg, "bin", "secretgate")}"`;
const skill = (name: string) => `---\nname: ${name}\ndescription: test\n---\n\n# ${name}\n`;

function makeSkill(dir: string, name = "secretgate"): void {
  mkdirSync(join(dir, "scripts"), { recursive: true });
  writeFileSync(join(dir, "SKILL.md"), skill(name));
  writeFileSync(join(dir, "scripts", "secretgate.mjs"), "// bundle\n");
}

// Every path under `root` (links not followed), with what it holds.
function snapshot(root: string): Record<string, string> {
  const out: Record<string, string> = {};
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const path = join(dir, name);
      const st = lstatSync(path);
      if (st.isSymbolicLink()) out[path] = `link:${readlinkSync(path)}`;
      else if (st.isDirectory()) {
        out[path] = "dir";
        walk(path);
      } else out[path] = `file:${readFileSync(path, "utf8")}`;
    }
  };
  walk(root);
  return out;
}

const alive = (child: ChildProcess) => child.exitCode === null && child.signalCode === null;

// A sleeping node process whose command line is a scrubber's, holding the scrub lock.
function fakeScrubber(argv = ["scrub-history", "--background"]): ChildProcess {
  const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)", ...argv], { stdio: "ignore" });
  children.push(child);
  mkdirSync(scrubLockDir(sg), { recursive: true, mode: 0o700 });
  writeFileSync(join(scrubLockDir(sg), "lock"), `${child.pid} ${hostname()} ${new Date().toISOString()}\n`, { mode: 0o600 });
  return child;
}

const exited = (child: ChildProcess) =>
  new Promise<void>((done) => {
    if (!alive(child)) done();
    else child.once("exit", () => done());
  });

function install(): void {
  // Claude Code, global and project: settings that existed before, so each install leaves a backup.
  const globalSettings = join(home, ".claude", "settings.json");
  mkdirSync(join(home, ".claude"), { recursive: true });
  writeFileSync(globalSettings, '{ "model": "opus" }\n');
  installClaudeCode({ settingsPath: globalSettings, command: command() });
  const projectSettings = join(project, ".claude", "settings.json");
  mkdirSync(join(project, ".claude"), { recursive: true });
  writeFileSync(projectSettings, "{}\n");
  installClaudeCode({ settingsPath: projectSettings, command: command(), root: project });

  // Codex: a shared [features] table (secretgate adds its marked line), a
  // plugin, and trust for directories: one of secretgate's that is gone, one
  // that is not secretgate's, one that is still there.
  const codex = join(home, ".codex");
  mkdirSync(codex, { recursive: true });
  writeFileSync(
    join(codex, "config.toml"),
    [
      'model = "gpt-5"',
      "",
      "[features]",
      "web_search = true",
      "",
      `[projects.${JSON.stringify(join(t, "secretgate-verify-codex-AbC123", "project"))}]`,
      'trust_level = "trusted"',
      "",
      `[projects.${JSON.stringify(join(t, "Code", "secretgate"))}]`,
      'trust_level = "trusted"',
      "",
      `[projects.${JSON.stringify(join(t, "gone-elsewhere"))}]`,
      'trust_level = "trusted"',
      "",
      `[projects.${JSON.stringify(project)}]`,
      'trust_level = "trusted"',
      "",
      '[plugins."github@openai-curated"]',
      "enabled = true",
      "",
    ].join("\n"),
  );
  installCodex({ codexDir: codex, command: command() });
  expect(readFileSync(join(codex, "config.toml"), "utf8")).toContain("hooks = true # secretgate");

  // OpenCode: the plugin, and a legacy npm pin uninstall takes out (leaving a backup).
  const opencode = join(home, ".config", "opencode");
  installOpencode({ configDir: opencode, pluginContent: "export const SecretgatePlugin = async () => ({});\n" });
  writeFileSync(join(opencode, "opencode.json"), '{ "plugin": ["secretgate@1.0.0", "other-plugin"] }\n');

  // The shell wrapper.
  writeFileSync(
    join(home, ".zshrc"),
    'export PATH="$HOME/bin:$PATH"\n# >>> secretgate shell >>>\neval "$(secretgate shell-init zsh)"\n# <<< secretgate shell <<<\n',
  );

  // The skill, as `npx skills add -g` leaves it: the canonical copy, a link to
  // it, a copy; and a skill of the same name that is not secretgate's.
  makeSkill(join(home, ".agents", "skills", "secretgate"));
  mkdirSync(join(home, ".claude", "skills"), { recursive: true });
  symlinkSync("../../.agents/skills/secretgate", join(home, ".claude", "skills", "secretgate"));
  makeSkill(join(home, ".continue", "skills", "secretgate"));
  makeSkill(join(home, ".codex", "skills", "secretgate"));
  makeSkill(join(home, ".kiro", "skills", "secretgate"), "not-secretgate");
  makeSkill(join(project, ".claude", "skills", "secretgate"));
  mkdirSync(join(home, ".local", "state", "skills"), { recursive: true });
  writeFileSync(
    join(home, ".local", "state", "skills", ".skill-lock.json"),
    JSON.stringify({ version: 3, skills: { secretgate: { source: "maxgfr/secretgate" }, other: { source: "someone/other" } } }, null, 2),
  );

  // secretgate's home: the pinned program and a vault with one mapping.
  mkdirSync(join(sg, "bin"), { recursive: true, mode: 0o700 });
  writeFileSync(join(sg, "bin", "secretgate"), "#!/bin/sh\n");
  new Vault(sg).recordSecret("not-a-real-secret-value-1234", "test-rule", "test");
}

beforeEach(() => {
  saved = Object.fromEntries(ENV_KEYS.map((k) => [k, process.env[k]]));
  children = [];
  // No "secretgate" in the paths: Codex trust is dropped only for directories that name it.
  t = realpathSync(mkdtempSync(join(tmpdir(), "sg-purge-")));
  home = join(t, "home");
  project = join(t, "project");
  sg = join(home, ".secretgate");
  mkdirSync(home);
  mkdirSync(project);
  process.env.HOME = home;
  process.env.SECRETGATE_HOME = sg;
  process.env.CLAUDE_CONFIG_DIR = join(home, ".claude");
  process.env.CODEX_HOME = join(home, ".codex");
  process.env.XDG_CONFIG_HOME = join(home, ".config");
  process.env.XDG_STATE_HOME = join(home, ".local", "state");
  process.env.XDG_DATA_HOME = join(home, ".local", "share");
  process.env.SHELL = "/bin/zsh";
  delete process.env.OPENCODE_CONFIG_DIR;
  delete process.env.ZDOTDIR;
  install();
});

afterEach(() => {
  for (const child of children) if (alive(child)) child.kill("SIGKILL");
  setScrubSpawner(undefined);
  setSweepSpawner(undefined);
  for (const k of ENV_KEYS) {
    if (saved[k] === undefined) delete process.env[k];
    else process.env[k] = saved[k];
  }
  rmSync(t, { recursive: true, force: true });
});

const lines: string[] = [];
const out = (line: string) => lines.push(line);

describe("uninstall --purge", () => {
  it("stops the scrubber, removes every trace, and the home does not come back", async () => {
    const scrubber = fakeScrubber();
    const report = await purge({ cwd: project, confirm: async () => true, out, graceMs: 2000 });

    // The scrubber holding the lock was stopped.
    await exited(scrubber);
    expect(report.stopped).toContain(scrubber.pid);

    expect(report.errors).toEqual([]);
    expect(report.remaining).toEqual([]);
    expect(report.homeKept).toBe(false);
    expect(existsSync(sg)).toBe(false);
    expect(existsSync(uninstallTombstone(sg))).toBe(false);

    // Agents unwired.
    const settings = readFileSync(join(home, ".claude", "settings.json"), "utf8");
    expect(settings).not.toContain("secretgate");
    expect(JSON.parse(settings)).toEqual({ model: "opus" });
    expect(readFileSync(join(project, ".claude", "settings.json"), "utf8")).not.toContain("secretgate");
    expect(existsSync(join(home, ".config", "opencode", "plugins", "secretgate.js"))).toBe(false);
    expect(JSON.parse(readFileSync(join(home, ".config", "opencode", "opencode.json"), "utf8"))).toEqual({ plugin: ["other-plugin"] });
    expect(readFileSync(join(home, ".zshrc"), "utf8")).toBe('export PATH="$HOME/bin:$PATH"\n');
    // hooks.json held only ours: it goes.
    expect(existsSync(join(home, ".codex", "hooks.json"))).toBe(false);

    // config.toml: no feature line of ours, no trust for the gone secretgate
    // directory; everything else kept, and still valid TOML.
    const toml = readFileSync(join(home, ".codex", "config.toml"), "utf8");
    expect(toml).not.toMatch(/secretgate-verify|# secretgate|hooks = true/);
    const parsed = parseToml(toml) as Record<string, any>;
    expect(parsed.features).toEqual({ web_search: true });
    // A checkout of the user's that names secretgate stays, gone or not (a drive not mounted).
    expect(Object.keys(parsed.projects).sort()).toEqual([join(t, "Code", "secretgate"), join(t, "gone-elsewhere"), project].sort());
    expect(parsed.plugins).toEqual({ "github@openai-curated": { enabled: true } });
    expect(parsed.model).toBe("gpt-5");

    // No backup left next to any file secretgate edited.
    for (const dir of [join(home, ".claude"), join(project, ".claude"), join(home, ".codex"), join(home, ".config", "opencode"), home]) {
      expect(readdirSync(dir).filter((n) => n.includes(".secretgate-backup-"))).toEqual([]);
    }
    expect(existsSync(join(home, ".claude", "settings.json.secretgate-ownership.json"))).toBe(false);

    // The skill: every copy and link of secretgate's, and its lock entry; not another skill of that name.
    for (const dir of [".agents", ".claude", ".continue", ".codex"])
      expect(lstatSync(join(home, dir, "skills", "secretgate"), { throwIfNoEntry: false })).toBeUndefined();
    expect(existsSync(join(project, ".claude", "skills", "secretgate"))).toBe(false);
    expect(readFileSync(join(home, ".kiro", "skills", "secretgate", "SKILL.md"), "utf8")).toContain("name: not-secretgate");
    const lock = JSON.parse(readFileSync(join(home, ".local", "state", "skills", ".skill-lock.json"), "utf8"));
    expect(lock.skills).toEqual({ other: { source: "someone/other" } });

    // Nothing brings the home back: a hook's background pass, the sweeper, a resumed sweep.
    process.env.SECRETGATE_NO_HISTORY_SCRUB = "";
    let spawned = 0;
    setScrubSpawner(() => {
      spawned++;
    });
    setSweepSpawner(() => {
      spawned++;
    });
    requestBackgroundScrub(project);
    expect(scrubHistory(HISTORY_AGENTS, { budgetMs: 1000 })).toEqual({ status: "done", results: [] });
    expect(runSweeper()).toBe("idle");
    expect(resumeSweep()).toBe(false);
    expect(spawned).toBe(0);
    expect(existsSync(sg)).toBe(false);
  });

  it("--dry-run lists what would go and changes nothing", async () => {
    const scrubber = fakeScrubber();
    const before = snapshot(t);
    const report = await purge({ cwd: project, dryRun: true, confirm: async () => true, out });

    expect(snapshot(t)).toEqual(before);
    expect(alive(scrubber)).toBe(true);
    expect(report.stopped).toEqual([scrubber.pid]);
    expect(report.removed).toContain(sg);
    expect(report.removed).toContain(join(home, ".agents", "skills", "secretgate"));
    expect(report.removed.some((line) => line.includes("secretgate-verify-codex-AbC123"))).toBe(true);
    expect(report.removed.some((line) => line.includes(join(t, "Code", "secretgate")))).toBe(false);
    expect(report.removed.some((line) => line.includes(".secretgate-backup-"))).toBe(true);
  });

  it("keeps the home, vault included, without confirmation; everything else still goes", async () => {
    const report = await purge({ cwd: project, confirm: async () => false, out });

    expect(report.homeKept).toBe(true);
    expect(new Vault(sg).list()).toHaveLength(1);
    expect(existsSync(uninstallTombstone(sg))).toBe(false);
    expect(report.remaining).toEqual([]);
    expect(readFileSync(join(home, ".claude", "settings.json"), "utf8")).not.toContain("secretgate");
    expect(existsSync(join(home, ".agents", "skills", "secretgate"))).toBe(false);
  });

  it("never follows a link out of the directory it expects", async () => {
    // ~/.cursor leads outside the home: its skill directory is left alone.
    const outside = join(t, "outside-cursor");
    makeSkill(join(outside, "skills", "secretgate"));
    symlinkSync(outside, join(home, ".cursor"));
    // A link to a skill directory outside: the link goes, what it leads to stays.
    makeSkill(join(t, "outside-skill", "secretgate"));
    mkdirSync(join(home, ".vibe", "skills"), { recursive: true });
    symlinkSync(join(t, "outside-skill", "secretgate"), join(home, ".vibe", "skills", "secretgate"));

    const report = await purge({ cwd: project, confirm: async () => true, out });

    expect(existsSync(join(outside, "skills", "secretgate", "SKILL.md"))).toBe(true);
    expect(report.errors.some((e) => e.includes(join(home, ".cursor", "skills", "secretgate")))).toBe(true);
    expect(report.remaining).toContain(join(home, ".cursor", "skills", "secretgate"));
    expect(lstatSync(join(home, ".vibe", "skills", "secretgate"), { throwIfNoEntry: false })).toBeUndefined();
    expect(existsSync(join(t, "outside-skill", "secretgate", "SKILL.md"))).toBe(true);
  });

  it("leaves a home that holds files that are not secretgate's whole, and asks nothing", async () => {
    writeFileSync(join(sg, "my-notes.txt"), "mine\n");
    const before = readdirSync(sg).sort();
    let asked = false;
    const report = await purge({
      cwd: project,
      confirm: async () => {
        asked = true;
        return true;
      },
      out,
    });

    expect(asked).toBe(false);
    // Nothing in it was removed (the shell uninstall may record its state there).
    expect(readdirSync(sg)).toEqual(expect.arrayContaining(before));
    expect(report.homeKept).toBe(true);
    expect(report.errors.some((e) => e.includes("my-notes.txt"))).toBe(true);
  });

  it("a shared directory with no vault in it is not emptied by name", async () => {
    // SECRETGATE_HOME pointed at a directory of the user's that holds a `bin`.
    const shared = join(home, ".local");
    mkdirSync(join(shared, "bin"), { recursive: true });
    writeFileSync(join(shared, "bin", "tool"), "#!/bin/sh\n");
    writeFileSync(join(shared, "notes.txt"), "mine\n");
    const report = await purge({ home: shared, cwd: project, confirm: async () => true, out });
    expect(readFileSync(join(shared, "bin", "tool"), "utf8")).toBe("#!/bin/sh\n");
    expect(report.homeKept).toBe(true);
  });

  it("OS litter alone does not keep the home", async () => {
    writeFileSync(join(sg, ".DS_Store"), "\u0000");
    const report = await purge({ cwd: project, confirm: async () => true, out });
    expect(existsSync(sg)).toBe(false);
    expect(report.remaining).toEqual([]);
    expect(report.errors).toEqual([]);
  });

  it("never empties a skills directory that is a link (a checkout's skills folder)", async () => {
    // ~/.claude/skills -> the repository's skills/, whose secretgate/ is the source.
    const checkout = join(t, "checkout");
    makeSkill(join(checkout, "skills", "secretgate"));
    rmSync(join(home, ".claude", "skills"), { recursive: true, force: true });
    symlinkSync(join(checkout, "skills"), join(home, ".claude", "skills"));
    const report = await purge({ cwd: project, confirm: async () => true, out });
    expect(readFileSync(join(checkout, "skills", "secretgate", "SKILL.md"), "utf8")).toContain("name: secretgate");
    expect(report.errors.some((e) => e.includes(join(home, ".claude", "skills", "secretgate")))).toBe(true);
  });

  it("never signals a pid a stale lock names, nor a live process that is not a scrubber", async () => {
    // A lock a day old whose pid is now the user's own `secretgate run claude`.
    const bystander = fakeScrubber(["secretgate-run-claude"]);
    const lock = join(scrubLockDir(sg), "lock");
    const old = new Date(Date.now() - 24 * 60 * 60_000);
    utimesSync(lock, old, old);
    const report = await purge({ cwd: project, confirm: async () => true, out, graceMs: 200 });
    expect(alive(bystander)).toBe(true);
    expect(report.stopped).toEqual([]);
    // A fresh lock held by a process that is not a scrubber (OpenCode's own
    // in-process scrub): it is left running, and the home and tombstone stay.
    mkdirSync(scrubLockDir(sg), { recursive: true, mode: 0o700 });
    writeFileSync(lock, `${bystander.pid} ${hostname()} ${new Date().toISOString()}\n`);
    const again = await purge({ cwd: project, confirm: async () => true, out, graceMs: 200 });
    expect(alive(bystander)).toBe(true);
    expect(again.homeKept).toBe(true);
    expect(existsSync(sg)).toBe(true);
    expect(existsSync(uninstallTombstone(sg))).toBe(true);
    expect(again.errors.some((e) => e.includes(String(bystander.pid)))).toBe(true);
  });

  it("a vault does not make the home again while the uninstall's tombstone is there", () => {
    rmSync(sg, { recursive: true, force: true });
    writeFileSync(uninstallTombstone(sg), `${process.pid} ${hostname()} ${new Date().toISOString()}\n`);
    expect(() => new Vault(sg).recordSecret("a-value-to-record-123", "r", "test")).toThrow(/being uninstalled/);
    expect(existsSync(sg)).toBe(false);
    rmSync(uninstallTombstone(sg));
    new Vault(sg).recordSecret("a-value-to-record-123", "r", "test");
    expect(existsSync(sg)).toBe(true);
  });

  it("keeps the trust of a project it cannot look into", async () => {
    const locked = join(t, "locked");
    mkdirSync(join(locked, "secretgate-verify-x"), { recursive: true });
    const config = join(home, ".codex", "config.toml");
    writeFileSync(config, `${readFileSync(config, "utf8")}\n[projects.${JSON.stringify(join(locked, "secretgate-verify-x"))}]\ntrust_level = "trusted"\n`);
    chmodSync(locked, 0o000);
    try {
      const report = await purge({ cwd: project, confirm: async () => true, out });
      expect(report.errors.filter((e) => e.includes("config.toml"))).toEqual([]);
    } finally {
      chmodSync(locked, 0o755);
    }
    expect(readFileSync(config, "utf8")).toContain(join(locked, "secretgate-verify-x"));
  });
});

describe("scrubs and the uninstall", () => {
  beforeEach(() => {
    process.env.SECRETGATE_NO_HISTORY_SCRUB = "";
    setScrubSpawner(() => {});
    setSweepSpawner(() => {});
  });

  it("a scrub started while the tombstone is there exits, and writes nothing", () => {
    writeFileSync(uninstallTombstone(sg), `${process.pid} ${hostname()} ${new Date().toISOString()}\n`);
    expect(scrubHistory(HISTORY_AGENTS, { budgetMs: 1000 })).toEqual({ status: "done", results: [] });
    expect(scrubHistory(HISTORY_AGENTS, { budgetMs: 1000, wait: true })).toEqual({ status: "done", results: [] });
    expect(existsSync(scrubLockDir(sg))).toBe(false);
  });

  it("a sweeper stops at the tombstone", () => {
    requestSweep({ transcripts: true });
    expect(existsSync(sweepMarkerPath(sg))).toBe(true);
    writeFileSync(uninstallTombstone(sg), `${process.pid} ${hostname()} ${new Date().toISOString()}\n`);
    expect(runSweeper({ lowPriority: false })).toBe("uninstalling");
    expect(resumeSweep()).toBe(false);
  });

  it("a tombstone its writer left behind, gone, holds nothing up", () => {
    const dead = spawn(process.execPath, ["-e", ""]);
    return new Promise<void>((done) => {
      dead.once("exit", () => {
        writeFileSync(uninstallTombstone(sg), `${dead.pid} ${hostname()} ${new Date().toISOString()}\n`);
        expect(scrubHistory(HISTORY_AGENTS, { budgetMs: 1000 }).status).toBe("done");
        expect(existsSync(scrubLockDir(sg))).toBe(true);
        done();
      });
    });
  });

  it("a background scrub that finds no home exits without making it; the user's own scrub makes it", () => {
    rmSync(sg, { recursive: true });
    expect(scrubHistory(HISTORY_AGENTS, { budgetMs: 1000 })).toEqual({ status: "done", results: [] });
    requestBackgroundScrub(project);
    expect(existsSync(sg)).toBe(false);
    expect(scrubHistory(HISTORY_AGENTS, { budgetMs: 1000, wait: true }).status).toBe("done");
    expect(existsSync(sg)).toBe(true);
  });
});

describe("secretgate uninstall --purge (CLI)", () => {
  const capture = () => {
    const o: string[] = [];
    const e: string[] = [];
    return { io: { stdout: (s: string) => o.push(s), stderr: (s: string) => e.push(s) }, text: () => o.join(""), err: () => e.join("") };
  };
  let cwd: string;
  beforeEach(() => {
    cwd = process.cwd();
    process.chdir(project);
  });
  afterEach(() => process.chdir(cwd));

  it("without a terminal or --yes, keeps the vault and says how to delete it", async () => {
    const c = capture();
    expect(await run(["uninstall", "--purge"], c.io)).toBe(1);
    expect(existsSync(join(sg, "vault.json"))).toBe(true);
    expect(c.text()).toContain("--yes");
    expect(readFileSync(join(home, ".claude", "settings.json"), "utf8")).not.toContain("secretgate");
  });

  it("--yes removes the vault too", async () => {
    const c = capture();
    expect(await run(["uninstall", "--purge", "--yes"], c.io)).toBe(0);
    expect(existsSync(sg)).toBe(false);
    expect(c.text()).toContain("nothing of secretgate is left");
  });

  it("--dry-run changes nothing", async () => {
    const before = snapshot(t);
    const c = capture();
    expect(await run(["uninstall", "--purge", "--dry-run"], c.io)).toBe(0);
    expect(snapshot(t)).toEqual(before);
    expect(c.text()).toContain("dry run: nothing was changed.");
  });

  it("--yes and --dry-run go with --purge only", async () => {
    expect(await run(["uninstall", "--all", "--yes"], capture().io)).toBe(2);
    expect(await run(["uninstall", "--all", "--dry-run"], capture().io)).toBe(2);
  });
});
