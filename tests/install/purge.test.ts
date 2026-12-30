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
  renameSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { hostname, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { PassThrough } from "node:stream";
import { parse as parseToml } from "smol-toml";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { run } from "../../src/cli.js";
import { HISTORY_AGENTS, requestBackgroundScrub, scrubHistory, scrubLockDir, setScrubSpawner, uninstallTombstone } from "../../src/history/agents.js";
import { requestSweep, resumeSweep, runSweeper, setSweepSpawner, sweepMarkerPath } from "../../src/history/sweep.js";
import { installClaudeCode } from "../../src/install/claude-code.js";
import { installCodex } from "../../src/install/codex.js";
import { installOpencode } from "../../src/install/opencode.js";
import { recordSensitiveCopies } from "../../src/hooks/tool-decisions.js";
import { confirmOnTerminal, purge } from "../../src/install/purge.js";
import { pendingFallbackDir, savePendingPrompt } from "../../src/pending-prompt.js";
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

const PLUGIN = "#!/usr/bin/env node\n\n// src/adapters/opencode-plugin.ts\nvar SecretgatePlugin = {};\n";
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
  installOpencode({ configDir: opencode, pluginContent: PLUGIN });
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
    // in-process scrub): it is left running, and the home stays. The
    // tombstone does not: it names the purge, and holds nothing up once it exits.
    mkdirSync(scrubLockDir(sg), { recursive: true, mode: 0o700 });
    writeFileSync(lock, `${bystander.pid} ${hostname()} ${new Date().toISOString()}\n`);
    const again = await purge({ cwd: project, confirm: async () => true, out, graceMs: 200 });
    expect(alive(bystander)).toBe(true);
    expect(again.homeKept).toBe(true);
    expect(again.homeKeptReason).toBe("held");
    expect(existsSync(sg)).toBe(true);
    expect(existsSync(uninstallTombstone(sg))).toBe(false);
    expect(again.remaining).toEqual([]);
    expect(again.errors.some((e) => e.includes(String(bystander.pid)))).toBe(true);
  });

  it("a fresh lock naming another host, or none, keeps the home: its holder cannot be stopped from here", async () => {
    const lock = join(scrubLockDir(sg), "lock");
    // Another machine on a shared home: a pid that is not running here.
    const dead = spawn(process.execPath, ["-e", ""]);
    await new Promise<void>((done) => dead.once("exit", () => done()));
    mkdirSync(scrubLockDir(sg), { recursive: true, mode: 0o700 });
    writeFileSync(lock, `${dead.pid} some-other-host ${new Date().toISOString()}\n`);
    const report = await purge({ cwd: project, confirm: async () => true, out, graceMs: 200 });
    expect(report.homeKept).toBe(true);
    expect(report.homeKeptReason).toBe("held");
    expect(existsSync(join(sg, "vault.json"))).toBe(true);
    expect(report.errors.some((e) => e.includes(String(dead.pid)) && e.includes("some-other-host"))).toBe(true);
    expect(existsSync(uninstallTombstone(sg))).toBe(false);

    // An older lock that names no host, its pid alive here but no scrubber.
    const bystander = fakeScrubber(["secretgate-run-claude"]);
    writeFileSync(lock, `${bystander.pid} ${new Date().toISOString()}\n`);
    const again = await purge({ cwd: project, confirm: async () => true, out, graceMs: 200 });
    expect(alive(bystander)).toBe(true);
    expect(again.homeKeptReason).toBe("held");
    expect(again.errors.some((e) => e.includes(String(bystander.pid)) && e.includes("no host"))).toBe(true);
  });

  it("a scrubber whose lock names this machine's earlier host name is stopped", async () => {
    const scrubber = fakeScrubber();
    writeFileSync(join(scrubLockDir(sg), "lock"), `${scrubber.pid} ${hostname()}-before ${new Date().toISOString()}\n`);
    const report = await purge({ cwd: project, confirm: async () => true, out, graceMs: 2000 });
    await exited(scrubber);
    expect(report.stopped).toContain(scrubber.pid);
    expect(report.homeKept).toBe(false);
    expect(existsSync(sg)).toBe(false);
  });

  it("a confirmation aborted with Ctrl-C or Ctrl-D is a no: the report comes back, the tombstone goes", async () => {
    const aborted = Object.assign(new Error("Aborted with Ctrl+C"), { code: "ABORT_ERR", name: "AbortError" });
    const report = await purge({
      cwd: project,
      confirm: async () => {
        throw aborted;
      },
      out,
    });
    expect(report.homeKept).toBe(true);
    expect(report.homeKeptReason).toBe("unconfirmed");
    expect(new Vault(sg).list()).toHaveLength(1);
    expect(existsSync(uninstallTombstone(sg))).toBe(false);
    expect(report.remaining).toEqual([]);
    expect(readFileSync(join(home, ".claude", "settings.json"), "utf8")).not.toContain("secretgate");
  });

  it("the terminal prompt takes Ctrl-C, Ctrl-D and a closed input for a no, and only `purge` for a yes", async () => {
    const ask = (feed: (input: PassThrough) => void, terminal: boolean) => {
      const input = new PassThrough();
      if (terminal) Object.assign(input, { isTTY: true, setRawMode: () => input });
      const answer = confirmOnTerminal("delete? ", { input, output: new PassThrough(), terminal });
      setTimeout(() => feed(input), 10);
      return answer;
    };
    expect(await ask((i) => i.write("\x03"), true)).toBe(false);
    expect(await ask((i) => i.write("\x04"), true)).toBe(false);
    expect(await ask((i) => i.end(), false)).toBe(false);
    expect(await ask((i) => i.write("yes\n"), false)).toBe(false);
    expect(await ask((i) => i.write("purge\n"), false)).toBe(true);
  });

  it("--dry-run reports what the real run does: what stays, why, and what it would ask", async () => {
    // A home that holds a file of the user's, and a skills directory linked to dotfiles.
    writeFileSync(join(sg, "notes.txt"), "mine\n");
    const dotfiles = join(t, "dotfiles", "skills");
    mkdirSync(dirname(dotfiles), { recursive: true });
    renameSync(join(home, ".agents", "skills"), dotfiles);
    symlinkSync(dotfiles, join(home, ".agents", "skills"));
    const before = snapshot(t);
    const dryLines: string[] = [];
    const dry = await purge({ cwd: project, dryRun: true, confirm: async () => true, out: (l) => dryLines.push(l) });
    expect(snapshot(t)).toEqual(before);
    expect(dry.removed).not.toContain(sg);
    expect(dry.removed).not.toContain(join(home, ".agents", "skills", "secretgate"));
    expect(dry.homeKeptReason).toBe("foreign");

    const real = await purge({ cwd: project, confirm: async () => true, out });
    expect(dry.errors).toEqual(real.errors);
    expect(dry.homeKept).toBe(real.homeKept);
    expect(dry.homeKeptReason).toBe(real.homeKeptReason);
    // The real run also removes the backups its own uninstall just made.
    const extra = real.removed.filter((line) => !dry.removed.includes(line));
    expect(extra.every((line) => /\.secretgate-backup-/.test(line))).toBe(true);
    expect(dry.removed.filter((line) => !real.removed.includes(line))).toEqual([]);
  });

  it.each(["12345678-1234-4abc-8123-123456789abc", "stale"])("the guard a killed process left of a vault lock (.lock.%s) is secretgate's", async (suffix) => {
    writeFileSync(join(sg, `vault.json.lock.${suffix}`), "");
    const dry = await purge({ cwd: project, dryRun: true, confirm: async () => true, out });
    expect([dry.homeKept, dry.homeKeptReason]).toEqual([false, undefined]);
    expect(dry.removed).toContain(sg);
  });

  it("--dry-run without anyone to confirm says the vault would stay", async () => {
    const dry = await purge({ cwd: project, dryRun: true, out });
    expect(dry.removed).not.toContain(sg);
    expect(dry.homeKeptReason).toBe("unconfirmed");
    const asked: string[] = [];
    await purge({ cwd: project, dryRun: true, confirm: async () => true, out: (l) => asked.push(l) });
    expect(asked.some((l) => l.startsWith("would ask before deleting the vault"))).toBe(true);
  });

  it("Codex plugins and a managed block Codex wrote into: the marks go, the gate stays, nothing is left to name secretgate", async () => {
    const codex = join(home, ".codex");
    const config = join(codex, "config.toml");
    writeFileSync(config, 'model = "gpt-5"\n\n[plugins."github@openai-curated"]\nenabled = true\n');
    rmSync(join(codex, "hooks.json"), { force: true });
    installCodex({ codexDir: codex, command: command() });
    // Codex writes one more setting under the block's [features].
    writeFileSync(config, readFileSync(config, "utf8").replace("hooks = true\n", "hooks = true\nweb_search = true\n"));
    expect(readFileSync(config, "utf8")).toContain("secretgate managed");

    const dry = await purge({ cwd: project, dryRun: true, confirm: async () => true, out });
    expect(dry.removed.some((line) => line.includes("secretgate's marks"))).toBe(true);
    const report = await purge({ cwd: project, confirm: async () => true, out });
    expect(report.errors).toEqual([]);
    expect(report.remaining).toEqual([]);
    const toml = readFileSync(config, "utf8");
    expect(toml).not.toContain("secretgate");
    const parsed = parseToml(toml) as Record<string, any>;
    expect(parsed.features).toEqual({ hooks: true, web_search: true });
    expect(parsed.plugins).toEqual({ "github@openai-curated": { enabled: true } });
    // A second run has nothing to do.
    const again = await purge({ cwd: project, confirm: async () => true, out });
    expect(again.remaining).toEqual([]);
    expect(again.errors).toEqual([]);
  });

  it("a home with recorded sensitive copies goes once confirmed", async () => {
    process.env.SECRETGATE_HOME = sg;
    recordSensitiveCopies([join(project, "notes.txt")]);
    expect(existsSync(join(sg, "sensitive-copies"))).toBe(true);
    const report = await purge({ cwd: project, confirm: async () => true, out });
    expect(report.errors).toEqual([]);
    expect(report.homeKept).toBe(false);
    expect(existsSync(sg)).toBe(false);
  });

  it("never takes the current directory, or a directory whose entries merely share secretgate's names, for its home", async () => {
    // An empty SECRETGATE_HOME is unset, not the current directory.
    const proj = join(t, "proj");
    mkdirSync(join(proj, "bin"), { recursive: true });
    for (const name of ["config.json", "run.sh", "salt.txt", "config.json.bak"]) writeFileSync(join(proj, name), "mine\n");
    writeFileSync(join(proj, "bin", "tool"), "#!/bin/sh\n");
    const before = snapshot(proj);
    process.env.SECRETGATE_HOME = "";
    const unset = await purge({ cwd: proj, confirm: async () => true, out });
    expect(snapshot(proj)).toEqual(before);
    expect(existsSync(`${proj}.uninstalling`)).toBe(false);
    // ~/.secretgate was the home.
    expect(unset.removed).toContain(sg);
    process.env.SECRETGATE_HOME = sg;

    // The current directory, named as the home: refused, and no tombstone next to it.
    const cwdHome = await purge({ home: proj, cwd: proj, confirm: async () => true, out });
    expect(snapshot(proj)).toEqual(before);
    expect(cwdHome.homeKept).toBe(true);
    expect(cwdHome.errors.some((e) => e.includes("current directory"))).toBe(true);
    expect(existsSync(`${proj}.uninstalling`)).toBe(false);

    // `run.sh`, `salt.txt`, `config.json.bak` are not secretgate's names.
    const named = await purge({ home: proj, cwd: project, confirm: async () => true, out });
    expect(snapshot(proj)).toEqual(before);
    expect(named.homeKeptReason).toBe("foreign");

    // Only names secretgate uses, and no vault, salt or pinned program: not taken for its home either.
    const lookalike = join(t, "lookalike");
    mkdirSync(join(lookalike, "bin"), { recursive: true });
    writeFileSync(join(lookalike, "config.json"), "{}\n");
    writeFileSync(join(lookalike, "bin", "tool"), "#!/bin/sh\n");
    const look = await purge({ home: lookalike, cwd: project, confirm: async () => true, out });
    expect(existsSync(join(lookalike, "bin", "tool"))).toBe(true);
    expect(look.homeKept).toBe(true);
    expect(look.errors.some((e) => e.includes("nothing in it shows it is secretgate's home"))).toBe(true);
  });

  it("a Codex uninstall that fails keeps the gate's marks, and says what is left; the next run removes the gate", async () => {
    const codex = join(home, ".codex");
    const hooksJson = join(codex, "hooks.json");
    const config = join(codex, "config.toml");
    const good = readFileSync(hooksJson, "utf8");
    writeFileSync(hooksJson, good.replace(/\}\s*$/, ",}\n"));
    const first = await purge({ cwd: project, confirm: async () => true, out });
    expect(first.errors.some((e) => e.startsWith(`codex ${codex}`))).toBe(true);
    expect(first.remaining).toContain(`${hooksJson}: unreadable, names secretgate`);
    expect(readFileSync(config, "utf8")).toContain("hooks = true # secretgate");
    expect(first.removed.some((line) => line.includes("secretgate's marks"))).toBe(false);

    // Fixed by hand: the next run takes the hooks and the gate out.
    writeFileSync(hooksJson, good);
    const again = await purge({ cwd: project, confirm: async () => true, out });
    expect(again.errors).toEqual([]);
    expect(again.remaining).toEqual([]);
    const parsed = parseToml(readFileSync(config, "utf8")) as Record<string, any>;
    expect(parsed.features).toEqual({ web_search: true });
  });

  it("an unparseable Claude Code settings file that names secretgate is reported as left", async () => {
    const settings = join(home, ".claude", "settings.json");
    writeFileSync(settings, readFileSync(settings, "utf8").replace(/\}\s*$/, ",}\n"));
    const report = await purge({ cwd: project, confirm: async () => true, out });
    expect(report.remaining).toContain(`${settings}: unreadable, names secretgate`);
  });

  it("a custom home already gone is not made again to forget the shell wrapper, and the purge finishes", async () => {
    const custom = join(home, ".config", "secretgate");
    process.env.SECRETGATE_HOME = custom;
    expect(existsSync(custom)).toBe(false);
    const report = await purge({ cwd: project, confirm: async () => true, out });
    expect(readFileSync(join(home, ".zshrc"), "utf8")).toBe('export PATH="$HOME/bin:$PATH"\n');
    expect(existsSync(custom)).toBe(false);
    expect(report.homeKept).toBe(false);
    expect(report.errors.filter((e) => e.includes(custom))).toEqual([]);
    const again = await purge({ cwd: project, confirm: async () => true, out });
    expect(existsSync(custom)).toBe(false);
    expect(again.errors.filter((e) => e.includes(custom))).toEqual([]);
  });

  it("--dry-run makes the Claude Code checks the real run makes: a settings file reached through a link out of the home", async () => {
    const settings = join(home, ".claude", "settings.json");
    const outside = join(t, "outside");
    mkdirSync(outside);
    renameSync(settings, join(outside, "settings.json"));
    symlinkSync(join(outside, "settings.json"), settings);
    const dry = await purge({ cwd: project, dryRun: true, confirm: async () => true, out });
    expect(dry.removed.some((line) => line.includes(`claude-code hooks and deny rules (${settings})`))).toBe(false);
    expect(dry.errors.some((e) => e.includes(settings) && /symbolic link/.test(e))).toBe(true);
    const real = await purge({ cwd: project, confirm: async () => true, out });
    expect(real.errors.some((e) => e.includes(settings) && /symbolic link/.test(e))).toBe(true);
  });

  it("a broken settings file with nothing of secretgate in it fails neither the dry run nor the real one", async () => {
    const settings = join(project, ".claude", "settings.json");
    writeFileSync(settings, '{ "model": "opus", }\n');
    rmSync(`${settings}.secretgate-ownership.json`, { force: true });
    const dry = await purge({ cwd: project, dryRun: true, confirm: async () => true, out });
    expect(dry.errors.filter((e) => e.includes(settings))).toEqual([]);
    const real = await purge({ cwd: project, confirm: async () => true, out });
    expect(real.errors.filter((e) => e.includes(settings))).toEqual([]);
    expect(readFileSync(settings, "utf8")).toBe('{ "model": "opus", }\n');
  });

  it("a truncated opencode.json does not keep the OpenCode plugin installed; the dry run says it fails too", async () => {
    const config = join(home, ".config", "opencode", "opencode.json");
    writeFileSync(config, '{ "theme": "x" ');
    const plugin = join(home, ".config", "opencode", "plugins", "secretgate.js");
    expect(existsSync(plugin)).toBe(true);
    const dry = await purge({ cwd: project, dryRun: true, confirm: async () => true, out });
    expect(dry.errors.filter((e) => e.includes("opencode"))).toEqual([]);
    expect(dry.removed.some((line) => line.includes("opencode plugin"))).toBe(true);
    const real = await purge({ cwd: project, confirm: async () => true, out });
    expect(existsSync(plugin)).toBe(false);
    expect(real.errors.filter((e) => e.includes("opencode"))).toEqual([]);
    expect(readFileSync(config, "utf8")).toBe('{ "theme": "x" ');
    // One that names the pin and cannot be parsed is reported, in both runs, and the plugin still goes.
    installOpencode({ configDir: join(home, ".config", "opencode"), pluginContent: PLUGIN });
    writeFileSync(config, '{ "plugin": ["secretgate@1.0.0" ');
    const dry2 = await purge({ cwd: project, dryRun: true, confirm: async () => true, out });
    expect(dry2.errors.some((e) => e.includes("opencode"))).toBe(true);
    const real2 = await purge({ cwd: project, confirm: async () => true, out });
    expect(real2.errors.some((e) => e.includes("opencode"))).toBe(true);
    expect(existsSync(plugin)).toBe(false);
  });

  it("removes the backups written through a dotfiles link (~/.claude -> ~/dotfiles/claude), and says why when it cannot", async () => {
    rmSync(join(home, ".claude", "skills"), { recursive: true, force: true });
    mkdirSync(join(home, "dotfiles"));
    renameSync(join(home, ".claude"), join(home, "dotfiles", "claude"));
    symlinkSync(join(home, "dotfiles", "claude"), join(home, ".claude"));
    const backups = () => readdirSync(join(home, "dotfiles", "claude")).filter((n) => n.includes(".secretgate-backup-"));
    expect(backups().length).toBeGreaterThan(0);
    const report = await purge({ cwd: project, confirm: async () => true, out });
    expect(report.errors.filter((e) => e.includes("backup"))).toEqual([]);
    expect(backups()).toEqual([]);
    expect(report.remaining.filter((line) => line.includes(".secretgate-backup-"))).toEqual([]);
  });

  it("removes a skill reached through a dotfiles link (~/.claude -> ~/dotfiles/claude); names a skill it cannot reach", async () => {
    rmSync(join(home, ".claude", "skills"), { recursive: true, force: true });
    mkdirSync(join(home, "dotfiles"));
    renameSync(join(home, ".claude"), join(home, "dotfiles", "claude"));
    symlinkSync(join(home, "dotfiles", "claude"), join(home, ".claude"));
    makeSkill(join(home, "dotfiles", "claude", "skills", "secretgate"));
    const report = await purge({ cwd: project, confirm: async () => true, out });
    expect(existsSync(join(home, "dotfiles", "claude", "skills", "secretgate"))).toBe(false);
    expect(report.errors.filter((e) => e.includes("skill"))).toEqual([]);
    expect(report.remaining).toEqual([]);
  });

  it("a removal of the home that fails partway leaves a home the next run still knows for secretgate's (custom home)", async () => {
    const custom = join(t, "custom-home");
    process.env.SECRETGATE_HOME = custom;
    new Vault(custom).recordSecret("not-a-real-secret-value-5678", "test-rule", "test");
    mkdirSync(join(custom, "scrub", "x"), { recursive: true });
    writeFileSync(join(custom, "scrub", "x", "f"), "");
    chmodSync(join(custom, "scrub", "x"), 0o500);
    try {
      const first = await purge({ cwd: project, confirm: async () => true, out });
      expect(first.errors.some((e) => e.startsWith(`home ${custom}`))).toBe(true);
      // The markers go last: still there.
      expect(existsSync(join(custom, "vault.json"))).toBe(true);
    } finally {
      chmodSync(join(custom, "scrub", "x"), 0o700);
    }
    const second = await purge({ cwd: project, confirm: async () => true, out });
    expect(second.errors).toEqual([]);
    expect(existsSync(custom)).toBe(false);
  });

  it("says when the history scrub is not finished, and finishes it first once confirmed", async () => {
    requestSweep({ agents: ["claude-code"], transcripts: true });
    const asked: string[] = [];
    const kept = await purge({
      cwd: project,
      confirm: async (q) => {
        asked.push(q);
        return !q.includes("history scrub");
      },
      out,
    });
    expect(asked[0]).toMatch(/The history scrub was not finished \(a sweep of the transcripts is pending\)/);
    expect(kept.unscrubbed).toMatch(/sweep of the transcripts is pending/);
    // The CLI tells the user.
    install();
    requestSweep({ agents: ["claude-code"], transcripts: true });
    const err: string[] = [];
    await run(["uninstall", "--purge", "--yes"], { stdout: () => {}, stderr: (t) => err.push(t) });
    expect(err.join("")).not.toMatch(/history scrub was not finished/);
    expect(existsSync(sweepMarkerPath(sg))).toBe(false);
  });

  it("tells the user to open a new shell when it removed a shell wrapper", async () => {
    lines.length = 0;
    await purge({ cwd: project, confirm: async () => true, out });
    expect(lines.join("\n")).toMatch(/Open a new shell, or run `unset -f claude codex opencode`/);
  });

  it("a backup reached through a link that leads out of the home is left alone, with the reason", async () => {
    const outside = join(t, "elsewhere");
    rmSync(join(home, ".claude", "skills"), { recursive: true, force: true });
    renameSync(join(home, ".claude"), outside);
    symlinkSync(outside, join(home, ".claude"));
    const report = await purge({ cwd: project, confirm: async () => true, out });
    const backupErrors = report.errors.filter((e) => e.includes("backup"));
    expect(backupErrors.length).toBeGreaterThan(0);
    for (const e of backupErrors) expect(e).toMatch(/reached through a link .* leads outside .* and your home: left alone/);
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

  it("prompt copies kept under the system temp directory while the home was going go with it", async () => {
    rmSync(sg, { recursive: true, force: true });
    writeFileSync(uninstallTombstone(sg), `${process.pid} ${hostname()} ${new Date().toISOString()}\n`);
    savePendingPrompt("purge-session", "deploy with SECRETGATE_0123456789ab", false, "deploy with SECRETGATE_0123456789ab");
    rmSync(uninstallTombstone(sg));
    const fallback = pendingFallbackDir(sg);
    expect(existsSync(sg)).toBe(false);
    expect(readdirSync(fallback)).toHaveLength(1);
    try {
      new Vault(sg).recordSecret("a-value-to-record-123", "r", "test");
      const kept = await purge({ cwd: project, confirm: async () => false, out });
      expect(kept.homeKept).toBe(true);
      expect(existsSync(fallback)).toBe(true);
      expect(kept.remaining).toEqual([]);
      const report = await purge({ cwd: project, confirm: async () => true, out });
      expect(report.removed).toContain(fallback);
      expect(existsSync(fallback)).toBe(false);
      expect(report.remaining).toEqual([]);
    } finally {
      rmSync(fallback, { recursive: true, force: true });
    }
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

  it("--yes without a terminal never says to pass --yes: it says why the home stayed", async () => {
    writeFileSync(join(sg, "notes.txt"), "mine\n");
    const c = capture();
    expect(await run(["uninstall", "--purge", "--yes"], c.io)).toBe(1);
    expect(c.text()).not.toContain("pass --yes");
    expect(c.err()).toContain("notes.txt");
  });

  it("--dry-run prints the errors the real run would print", async () => {
    const bystander = fakeScrubber(["secretgate-run-claude"]);
    const c = capture();
    expect(await run(["uninstall", "--purge", "--dry-run", "--yes"], c.io)).toBe(0);
    expect(c.err()).toContain(`pid ${bystander.pid}`);
    expect(c.text()).toContain(`would keep: ${sg}`);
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
