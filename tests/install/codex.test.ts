import { createHash } from "node:crypto";
import { chmodSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { parse as parseToml } from "smol-toml";
import { CODEX_HOOK_COUNT, codexWiringStatus, installCodex, uninstallCodex } from "../../src/install/codex.js";

let dir: string;
const command = "node /home/u/.secretgate/bin/secretgate.mjs";

beforeEach(() => {
  dir = realpathSync(mkdtempSync(join(tmpdir(), "secretgate-codex-")));
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe("installCodex", () => {
  it("registers trust against the canonical config path through a directory symlink", () => {
    const actual = join(dir, "actual");
    mkdirSync(actual);
    const alias = join(dir, "alias");
    symlinkSync(actual, alias, "junction");
    installCodex({ codexDir: alias, command });
    const config = readFileSync(join(actual, "config.toml"), "utf8");
    expect(config).toContain(JSON.stringify(`${join(realpathSync(actual), "hooks.json")}:user_prompt_submit:0:0`));
    expect(config).not.toContain(`${alias}/hooks.json`);
  });
  it("writes hooks.json WITH the required top-level hooks wrapper", () => {
    const r = installCodex({ codexDir: dir, command });
    expect(r.hooks.changed).toBe(true);
    const parsed = JSON.parse(readFileSync(join(dir, "hooks.json"), "utf8"));
    expect(Object.keys(parsed)).toEqual(["hooks"]); // the wrapper, nothing else at top level
    expect(parsed.hooks.UserPromptSubmit[0].hooks[0].command).toBe(`${command} hook codex user-prompt-submit`);
    expect(parsed.hooks.PreToolUse[0].matcher).toBe(".*");
    expect(parsed.hooks.PostToolUse[0].matcher).toBe(".*");
    expect(parsed.hooks.PostToolUse[0].hooks[0].command).toBe(`${command} hook codex post-tool-use`);
  });

  it("enables the hooks feature gate in config.toml, preserving user content", () => {
    writeFileSync(join(dir, "config.toml"), 'model = "o4"\n');
    const r = installCodex({ codexDir: dir, command });
    expect(r.configChanged).toBe(true);
    const toml = readFileSync(join(dir, "config.toml"), "utf8");
    expect(toml).toContain('model = "o4"');
    expect(toml).toContain("hooks = true");
  });

  it("trusts the exact installed hooks so Codex does not prompt or skip them", () => {
    writeFileSync(
      join(dir, "hooks.json"),
      JSON.stringify({ hooks: { PostToolUse: [{ matcher: ".*", hooks: [{ type: "command", command: "/foreign.sh" }] }] } }),
    );

    installCodex({ codexDir: dir, command });

    const toml = readFileSync(join(dir, "config.toml"), "utf8");
    expect(toml).toContain(`${join(dir, "hooks.json")}:user_prompt_submit:0:0`);
    expect(toml).toContain(`${join(dir, "hooks.json")}:pre_tool_use:0:0`);
    expect(toml).toContain(`${join(dir, "hooks.json")}:post_tool_use:1:0`);
    expect(toml).toContain(`${join(dir, "hooks.json")}:stop:0:0`);
    expect(toml.match(/trusted_hash = "sha256:[a-f0-9]{64}"/g)).toHaveLength(CODEX_HOOK_COUNT);
    expect(CODEX_HOOK_COUNT).toBe(4);
    expect(codexWiringStatus(dir)).toMatchObject({ trusted: CODEX_HOOK_COUNT, expected: CODEX_HOOK_COUNT, feature: true });
  });

  it("wires a silent Stop hook that scrubs the prompt history at the end of each turn", () => {
    installCodex({ codexDir: dir, command });
    const parsed = JSON.parse(readFileSync(join(dir, "hooks.json"), "utf8"));
    expect(parsed.hooks.Stop).toEqual([{ hooks: [{ type: "command", command: `${command} hook codex stop`, timeout: 30 }] }]);
    uninstallCodex({ codexDir: dir });
    expect(JSON.parse(readFileSync(join(dir, "hooks.json"), "utf8")).hooks).toBeUndefined();
  });

  it("preserves native MCP hooks that have no command field", () => {
    writeFileSync(
      join(dir, "hooks.json"),
      JSON.stringify({
        hooks: {
          PostToolUse: [{ matcher: ".*", hooks: [{ type: "mcp_tool", server: "audit", tool: "record" }] }],
        },
      }),
    );

    expect(() => installCodex({ codexDir: dir, command })).not.toThrow();
    const parsed = JSON.parse(readFileSync(join(dir, "hooks.json"), "utf8"));
    expect(parsed.hooks.PostToolUse[0].hooks[0]).toEqual({ type: "mcp_tool", server: "audit", tool: "record" });
    expect(parsed.hooks.PostToolUse[1].hooks[0].command).toContain("hook codex post-tool-use");
  });

  it("is idempotent", () => {
    installCodex({ codexDir: dir, command });
    const r2 = installCodex({ codexDir: dir, command });
    expect(r2.hooks.changed).toBe(false);
    expect(r2.configChanged).toBe(false);
  });

  it("explains Codex block-and-replace output protection", () => {
    const r = installCodex({ codexDir: dir, command });
    const guidance = r.guidance.join("\n");
    expect(guidance).not.toMatch(/codex exec/);
    expect(guidance).toMatch(/block-and-replace/i);
    expect(guidance).not.toMatch(/not possible|not covered/i);
  });
});

// config.toml holds provider and MCP server credentials for many users.
describe.runIf(process.platform !== "win32")("installCodex — config.toml stays the user's", () => {
  it("keeps the permission bits of config.toml and hooks.json", () => {
    writeFileSync(join(dir, "config.toml"), 'model = "x"\n');
    writeFileSync(join(dir, "hooks.json"), "{}");
    chmodSync(join(dir, "config.toml"), 0o600);
    chmodSync(join(dir, "hooks.json"), 0o600);
    installCodex({ codexDir: dir, command });
    expect(statSync(join(dir, "config.toml")).mode & 0o777).toBe(0o600);
    expect(statSync(join(dir, "hooks.json")).mode & 0o777).toBe(0o600);
    uninstallCodex({ codexDir: dir });
    expect(statSync(join(dir, "config.toml")).mode & 0o777).toBe(0o600);
  });

  it("refuses a config.toml linked out of the user's own tree, and changes nothing", () => {
    const elsewhere = realpathSync(mkdtempSync(join(tmpdir(), "secretgate-elsewhere-")));
    try {
      const codex = join(dir, "codex");
      mkdirSync(codex);
      writeFileSync(join(elsewhere, "other.toml"), 'token = "x"\n');
      symlinkSync(join(elsewhere, "other.toml"), join(codex, "config.toml"));
      expect(() => installCodex({ codexDir: codex, command })).toThrow(/outside/);
      expect(readFileSync(join(elsewhere, "other.toml"), "utf8")).toBe('token = "x"\n');
      expect(() => uninstallCodex({ codexDir: codex })).toThrow(/outside/);
    } finally {
      rmSync(elsewhere, { recursive: true, force: true });
    }
  });

  it("writes through a symlinked config.toml instead of replacing the link", () => {
    mkdirSync(join(dir, "dotfiles"));
    const real = join(dir, "dotfiles", "config.toml");
    writeFileSync(real, 'model = "x"\n');
    mkdirSync(join(dir, "codex"));
    symlinkSync(real, join(dir, "codex", "config.toml"));
    installCodex({ codexDir: join(dir, "codex"), command });
    expect(lstatSync(join(dir, "codex", "config.toml")).isSymbolicLink()).toBe(true);
    expect(readFileSync(real, "utf8")).toContain("hooks = true");
  });

  it("refuses a config.toml linked to a file of another kind", () => {
    writeFileSync(join(dir, "notes.toml"), 'title = "x"\n');
    mkdirSync(join(dir, "codex"));
    symlinkSync(join(dir, "notes.toml"), join(dir, "codex", "config.toml"));
    expect(() => installCodex({ codexDir: join(dir, "codex"), command })).toThrow(/not a settings file/);
    expect(readFileSync(join(dir, "notes.toml"), "utf8")).toBe('title = "x"\n');
  });
});

describe("uninstallCodex", () => {
  it("removes our hooks and the feature gate, preserving user config", () => {
    writeFileSync(join(dir, "config.toml"), 'model = "o4"\n');
    installCodex({ codexDir: dir, command });
    const r = uninstallCodex({ codexDir: dir });
    expect(r.hooks.changed).toBe(true);
    expect(r.configChanged).toBe(true);
    const parsed = JSON.parse(readFileSync(join(dir, "hooks.json"), "utf8"));
    expect(parsed.hooks).toBeUndefined();
    const toml = readFileSync(join(dir, "config.toml"), "utf8");
    expect(toml).toContain('model = "o4"');
    expect(toml).not.toContain("secretgate");
  });

  it("a dry run writes nothing, and says what both files would hold", () => {
    writeFileSync(join(dir, "config.toml"), 'model = "o4"\n');
    installCodex({ codexDir: dir, command });
    const hooks = readFileSync(join(dir, "hooks.json"), "utf8");
    const config = readFileSync(join(dir, "config.toml"), "utf8");
    const dry = uninstallCodex({ codexDir: dir, dryRun: true });
    expect(readFileSync(join(dir, "hooks.json"), "utf8")).toBe(hooks);
    expect(readFileSync(join(dir, "config.toml"), "utf8")).toBe(config);
    expect(dry.hooks.changed).toBe(true);
    expect(dry.configChanged).toBe(true);
    const real = uninstallCodex({ codexDir: dir });
    expect(dry.config).toBe(readFileSync(join(dir, "config.toml"), "utf8"));
    expect(dry.hooksRoot).toEqual(JSON.parse(readFileSync(join(dir, "hooks.json"), "utf8")));
    expect(real.config).toBe(dry.config);
  });

  it("keeps foreign hooks intact", () => {
    writeFileSync(join(dir, "hooks.json"), JSON.stringify({ hooks: { UserPromptSubmit: [{ hooks: [{ type: "command", command: "/my/own.sh" }] }] } }));
    installCodex({ codexDir: dir, command });
    uninstallCodex({ codexDir: dir });
    const parsed = JSON.parse(readFileSync(join(dir, "hooks.json"), "utf8"));
    expect(parsed.hooks.UserPromptSubmit[0].hooks[0].command).toBe("/my/own.sh");
    expect(readFileSync(join(dir, "config.toml"), "utf8")).toMatch(/hooks\s*=\s*true/);
  });

  it("removes only Secretgate hook trust and preserves a foreign hook state", () => {
    const foreignKey = `${join(dir, "hooks.json")}:post_tool_use:0:0`;
    writeFileSync(
      join(dir, "hooks.json"),
      JSON.stringify({ hooks: { PostToolUse: [{ matcher: ".*", hooks: [{ type: "command", command: "/foreign.sh" }] }] } }),
    );
    writeFileSync(join(dir, "config.toml"), `[hooks.state."${foreignKey}"]\ntrusted_hash = "sha256:foreign"\n`);
    installCodex({ codexDir: dir, command });

    uninstallCodex({ codexDir: dir });

    const toml = readFileSync(join(dir, "config.toml"), "utf8");
    expect(toml).toContain(`[hooks.state."${foreignKey}"]`);
    expect(toml).toContain('trusted_hash = "sha256:foreign"');
    expect(toml).not.toContain(":user_prompt_submit:0:0");
    expect(toml).not.toContain(":pre_tool_use:0:0");
    expect(toml).not.toContain(":post_tool_use:1:0");
  });

  it("preserves Codex settings appended inside a legacy managed block", () => {
    writeFileSync(
      join(dir, "config.toml"),
      `model = "gpt-5.6-sol"
# >>> secretgate managed >>>
notify = ["/usr/local/bin/notify"]

[features]
hooks = true
js_repl = false

[plugins.browser]
enabled = true

[mcp_servers.node_repl]
command = "/usr/local/bin/node_repl"
# <<< secretgate managed <<<`,
    );
    writeFileSync(
      join(dir, "hooks.json"),
      JSON.stringify({
        hooks: {
          UserPromptSubmit: [{ hooks: [{ type: "command", command: `${command} hook codex user-prompt-submit` }] }],
          PreToolUse: [{ matcher: ".*", hooks: [{ type: "command", command: `${command} hook codex pre-tool-use` }] }],
        },
      }),
    );

    uninstallCodex({ codexDir: dir });

    const toml = readFileSync(join(dir, "config.toml"), "utf8");
    expect(toml).toContain('notify = ["/usr/local/bin/notify"]');
    expect(toml).toContain("js_repl = false");
    expect(toml).toContain("[plugins.browser]\nenabled = true");
    expect(toml).toContain('[mcp_servers.node_repl]\ncommand = "/usr/local/bin/node_repl"');
    expect(toml).toContain("secretgate managed");
    expect(toml).toMatch(/^hooks\s*=\s*true$/m);
  });
  it("takes its marked feature line out once no hook is left, a configured plugin notwithstanding", () => {
    writeFileSync(join(dir, "config.toml"), '[features]\nweb_search = true\n\n[plugins."github@openai-curated"]\nenabled = true\n');
    installCodex({ codexDir: dir, command });
    expect(readFileSync(join(dir, "config.toml"), "utf8")).toContain("hooks = true # secretgate");
    // An event another tool emptied holds no hook.
    const hooks = JSON.parse(readFileSync(join(dir, "hooks.json"), "utf8"));
    hooks.hooks.SessionStart = [];
    writeFileSync(join(dir, "hooks.json"), JSON.stringify(hooks));

    uninstallCodex({ codexDir: dir });

    const toml = readFileSync(join(dir, "config.toml"), "utf8");
    expect(toml).toBe('[features]\nweb_search = true\n\n[plugins."github@openai-curated"]\nenabled = true\n');
    expect(parseToml(toml)).toEqual({ features: { web_search: true }, plugins: { "github@openai-curated": { enabled: true } } });
  });

  it("keeps the feature gate while another tool's hook is left", () => {
    writeFileSync(join(dir, "config.toml"), "[features]\nweb_search = true\n");
    writeFileSync(join(dir, "hooks.json"), JSON.stringify({ hooks: { Stop: [{ hooks: [{ type: "command", command: "/usr/local/bin/other-tool" }] }] } }));
    installCodex({ codexDir: dir, command });

    uninstallCodex({ codexDir: dir });

    expect(readFileSync(join(dir, "config.toml"), "utf8")).toContain("hooks = true # secretgate");
  });
});

// Codex keys the trust of each hook by its position in hooks.json
// (`<path>:<event>:<group>:<handler>`): moving another tool's hook, even by one,
// untrusts it, and Codex stops running it.
describe("another tool's hooks keep their place and their trust", () => {
  // Codex's own trust hash: the event, the matcher (not for UserPromptSubmit), the normalized handler.
  const codexHash = (event: string, handler: { command: string; timeout?: number }, matcher?: string) =>
    `sha256:${createHash("sha256")
      .update(
        JSON.stringify({
          event_name: event,
          hooks: [{ async: false, command: handler.command, timeout: handler.timeout ?? 600, type: "command" }],
          ...(matcher === undefined ? {} : { matcher }),
        }),
      )
      .digest("hex")}`;
  const observer = { type: "command", command: 'node "/opt/observer/hook.mjs"', timeout: 30 };
  const hooksPath = () => join(dir, "hooks.json");
  const readHooks = () => JSON.parse(readFileSync(hooksPath(), "utf8")).hooks as Record<string, Array<{ matcher?: string; hooks: Array<{ command: string }> }>>;
  const state = () =>
    (parseToml(readFileSync(join(dir, "config.toml"), "utf8")) as { hooks: { state: Record<string, { trusted_hash?: string }> } }).hooks.state;
  const v1110 = JSON.parse(readFileSync(join(__dirname, "..", "fixtures", "v1.11.0-hooks.json"), "utf8"))["bundle-bare-node"].codex;

  // What the review did: a trusted UserPromptSubmit hook appended after v1.11.0's.
  function upgradeFixture(): string {
    const hooks = structuredClone(v1110);
    hooks.hooks.UserPromptSubmit.push({ hooks: [observer] });
    writeFileSync(hooksPath(), JSON.stringify(hooks));
    const hash = codexHash("user_prompt_submit", observer);
    writeFileSync(join(dir, "config.toml"), `[features]\nhooks = true\n\n[hooks.state."${hooksPath()}:user_prompt_submit:1:0"]\ntrusted_hash = "${hash}"\n`);
    return hash;
  }

  it("upgrade: ours is updated in place, the other hook stays at index 1 with its trust", () => {
    const hash = upgradeFixture();
    installCodex({ codexDir: dir, command });
    const submit = readHooks().UserPromptSubmit!;
    expect(submit.map((g) => g.hooks[0]!.command)).toEqual([`${command} hook codex user-prompt-submit`, observer.command]);
    expect(state()[`${hooksPath()}:user_prompt_submit:1:0`]).toEqual({ trusted_hash: hash });
    expect(codexWiringStatus(dir)).toMatchObject({ trusted: CODEX_HOOK_COUNT, expected: CODEX_HOOK_COUNT });
  });

  it("uninstall: the hook moves to index 0, and its trust goes with it, unchanged", () => {
    const hash = upgradeFixture();
    installCodex({ codexDir: dir, command });
    uninstallCodex({ codexDir: dir });
    expect(readHooks()).toEqual({ Stop: v1110.hooks.Stop, UserPromptSubmit: [{ hooks: [observer] }] });
    expect(state()).toEqual({ [`${hooksPath()}:user_prompt_submit:0:0`]: { trusted_hash: hash } });
    expect(readFileSync(join(dir, "config.toml"), "utf8")).toMatch(/^hooks\s*=\s*true/m);
  });

  it("reinstall after uninstall: ours goes after it, its trust untouched", () => {
    const hash = upgradeFixture();
    installCodex({ codexDir: dir, command });
    uninstallCodex({ codexDir: dir });
    installCodex({ codexDir: dir, command });
    expect(readHooks().UserPromptSubmit!.map((g) => g.hooks[0]!.command)).toEqual([observer.command, `${command} hook codex user-prompt-submit`]);
    expect(state()[`${hooksPath()}:user_prompt_submit:0:0`]).toEqual({ trusted_hash: hash });
    expect(codexWiringStatus(dir)).toMatchObject({ trusted: CODEX_HOOK_COUNT, expected: CODEX_HOOK_COUNT });
  });

  it("a handler of ours inside another tool's group is taken out; the handler after it keeps its trust under its new key", () => {
    const mine = { type: "command", command: `${command} hook codex pre-tool-use`, timeout: 30 };
    writeFileSync(hooksPath(), JSON.stringify({ hooks: { PreToolUse: [{ matcher: "Bash", hooks: [mine, observer] }] } }));
    const hash = codexHash("pre_tool_use", observer, "Bash");
    writeFileSync(
      join(dir, "config.toml"),
      `[hooks.state."${hooksPath()}:pre_tool_use:0:0"]\ntrusted_hash = "sha256:ours-old"\nenabled = true\n\n[hooks.state."${hooksPath()}:pre_tool_use:0:1"]\ntrusted_hash = "${hash}"\n`,
    );
    installCodex({ codexDir: dir, command });
    const pre = readHooks().PreToolUse!;
    expect(pre[0]).toEqual({ matcher: "Bash", hooks: [observer] });
    expect(pre[1]!.hooks[0]!.command).toBe(`${command} hook codex pre-tool-use`);
    const s = state();
    expect(s[`${hooksPath()}:pre_tool_use:0:0`]).toEqual({ trusted_hash: hash });
    expect(s[`${hooksPath()}:pre_tool_use:0:1`]).toBeUndefined();
    expect(s[`${hooksPath()}:pre_tool_use:1:0`]?.trusted_hash).toMatch(/^sha256:[0-9a-f]{64}$/);
  });

  it("keeps another tool's group with no handler, and drops a second group of ours, carrying the trust of what follows", () => {
    const mine = (event: string) => ({ hooks: [{ type: "command", command: `${command} hook codex ${event}`, timeout: 30 }] });
    const empty = { matcher: "noop", hooks: [] };
    writeFileSync(
      hooksPath(),
      JSON.stringify({ hooks: { UserPromptSubmit: [mine("user-prompt-submit"), empty, mine("user-prompt-submit"), { hooks: [observer] }] } }),
    );
    const hash = codexHash("user_prompt_submit", observer);
    writeFileSync(join(dir, "config.toml"), `[hooks.state."${hooksPath()}:user_prompt_submit:3:0"]\ntrusted_hash = "${hash}"\n`);
    installCodex({ codexDir: dir, command });
    const submit = readHooks().UserPromptSubmit!;
    expect(submit).toHaveLength(3);
    expect(submit[1]).toEqual(empty);
    expect(submit[2]).toEqual({ hooks: [observer] });
    expect(state()[`${hooksPath()}:user_prompt_submit:2:0`]).toEqual({ trusted_hash: hash });
    expect(state()[`${hooksPath()}:user_prompt_submit:3:0`]).toBeUndefined();
  });

  it("never writes the trust of another tool's hook it did not move", () => {
    const hash = upgradeFixture();
    const before = readFileSync(join(dir, "config.toml"), "utf8");
    installCodex({ codexDir: dir, command });
    installCodex({ codexDir: dir, command: "/usr/local/bin/secretgate" });
    const after = readFileSync(join(dir, "config.toml"), "utf8");
    const table = (toml: string) => toml.slice(toml.indexOf(`[hooks.state."${hooksPath()}:user_prompt_submit:1:0"]`)).split("\n\n")[0];
    expect(table(after)).toBe(table(before)!.trimEnd());
    expect(state()[`${hooksPath()}:user_prompt_submit:1:0`]).toEqual({ trusted_hash: hash });
  });
});

describe("codex trust state stays in step with hooks.json", () => {
  it("drops our trust entries left at positions another tool moved us from", () => {
    installCodex({ codexDir: dir, command });
    const hooksPath = join(dir, "hooks.json");
    const hooks = JSON.parse(readFileSync(hooksPath, "utf8"));
    hooks.hooks.PreToolUse.unshift({ matcher: "x", hooks: [{ type: "command", command: "/foreign.sh" }] });
    writeFileSync(hooksPath, JSON.stringify(hooks));
    installCodex({ codexDir: dir, command });
    const state = (parseToml(readFileSync(join(dir, "config.toml"), "utf8")) as { hooks: { state: Record<string, unknown> } }).hooks.state;
    expect(Object.keys(state).filter((k) => k.includes(":pre_tool_use:"))).toEqual([`${hooksPath}:pre_tool_use:1:0`]);
    expect(codexWiringStatus(dir)).toMatchObject({ trusted: CODEX_HOOK_COUNT, expected: CODEX_HOOK_COUNT, feature: true });
  });

  it("uninstall drops stale entries too, and keeps a foreign one", () => {
    const hooksPath = join(dir, "hooks.json");
    installCodex({ codexDir: dir, command });
    const ours = readFileSync(join(dir, "config.toml"), "utf8");
    const hash = /pre_tool_use:0:0"\]\ntrusted_hash = ("[^"]+")/.exec(ours)![1];
    writeFileSync(
      join(dir, "config.toml"),
      `${ours}\n[hooks.state."${hooksPath}:pre_tool_use:7:0"]\ntrusted_hash = ${hash}\n\n[hooks.state."${hooksPath}:pre_tool_use:8:0"]\ntrusted_hash = "sha256:foreign"\n`,
    );
    uninstallCodex({ codexDir: dir });
    const toml = readFileSync(join(dir, "config.toml"), "utf8");
    expect(toml).not.toContain(":pre_tool_use:7:0");
    expect(toml).toContain(":pre_tool_use:8:0");
  });

  it("installs over dotted feature keys and reports the gate as on", () => {
    writeFileSync(join(dir, "config.toml"), 'model = "o4"\nfeatures.web_search = true\n');
    installCodex({ codexDir: dir, command });
    const toml = readFileSync(join(dir, "config.toml"), "utf8");
    expect((parseToml(toml) as { features: unknown }).features).toEqual({ web_search: true, hooks: true });
    expect(codexWiringStatus(dir).feature).toBe(true);
  });
});
