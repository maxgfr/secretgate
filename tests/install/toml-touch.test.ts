import { parse as parseToml } from "smol-toml";
import { describe, expect, it } from "vitest";
import {
  disableHooksFeature,
  enableHooksFeature,
  removeHookTrust,
  removeProjectTables,
  unmarkHooksFeature,
  upsertHookTrust,
} from "../../src/install/toml-touch.js";

describe("enableHooksFeature — targeted config.toml editing without a TOML parser", () => {
  it("creates a managed block when the file is empty/missing", () => {
    const r = enableHooksFeature("");
    expect(r.changed).toBe(true);
    expect(r.content).toContain(">>> secretgate managed >>>");
    expect(r.content).toContain("[features]");
    expect(r.content).toContain("hooks = true");
    expect(r.content).toContain("<<< secretgate managed <<<");
  });

  it("appends the managed block after existing content", () => {
    const r = enableHooksFeature('model = "o4"\napproval_policy = "on-request"\n');
    expect(r.changed).toBe(true);
    expect(r.content).toContain('model = "o4"');
    expect(r.content.indexOf("[features]")).toBeGreaterThan(r.content.indexOf('model = "o4"'));
  });

  it("patches INSIDE an existing [features] table instead of duplicating it", () => {
    const r = enableHooksFeature('model = "o4"\n\n[features]\nweb_search = true\n\n[tui]\ntheme = "dark"\n');
    expect(r.changed).toBe(true);
    expect(r.content.match(/\[features\]/g)).toHaveLength(1);
    const featuresBlock = r.content.slice(r.content.indexOf("[features]"), r.content.indexOf("[tui]"));
    expect(featuresBlock).toContain("hooks = true # secretgate");
    expect(featuresBlock).toContain("web_search = true");
  });

  it("is a no-op when hooks = true is already set", () => {
    const r = enableHooksFeature("[features]\nhooks = true\n");
    expect(r.changed).toBe(false);
  });

  it("refuses when hooks = false is explicitly set (prints manual guidance)", () => {
    expect(() => enableHooksFeature("[features]\nhooks = false\n")).toThrow(/hooks = false|manually/);
  });

  it("is idempotent — running twice changes nothing the second time", () => {
    const once = enableHooksFeature('model = "o4"\n');
    const twice = enableHooksFeature(once.content);
    expect(twice.changed).toBe(false);
  });
});

describe("disableHooksFeature — uninstall mirror", () => {
  it("removes the managed block", () => {
    const installed = enableHooksFeature('model = "o4"\n').content;
    const r = disableHooksFeature(installed);
    expect(r.changed).toBe(true);
    expect(r.content).not.toContain("secretgate managed");
    expect(r.content).not.toContain("[features]");
    expect(r.content).toContain('model = "o4"');
  });

  it("preserves settings that Codex later wrote inside a legacy managed block", () => {
    const legacyConfig = `model = "gpt-5.6-sol"
# >>> secretgate managed >>>
notify = ["/usr/local/bin/notify"]

[features]
hooks = true
js_repl = false

[plugins.browser]
enabled = true

[mcp_servers.node_repl]
command = "/usr/local/bin/node_repl"
# <<< secretgate managed <<<`;

    const r = disableHooksFeature(legacyConfig);

    expect(r.changed).toBe(true);
    expect(r.content).not.toContain("secretgate managed");
    expect(r.content).not.toMatch(/^hooks\s*=\s*true$/m);
    expect(r.content).toContain('notify = ["/usr/local/bin/notify"]');
    expect(r.content).toContain("[features]\njs_repl = false");
    expect(r.content).toContain("[plugins.browser]\nenabled = true");
    expect(r.content).toContain('[mcp_servers.node_repl]\ncommand = "/usr/local/bin/node_repl"');
  });

  it("keeps a feature the user wrote right after the managed block, and its table", () => {
    const written = `${enableHooksFeature('model = "o4"\n').content}web_search = true\n`;
    const r = disableHooksFeature(written);
    expect(r.changed).toBe(true);
    expect(r.content).not.toContain("secretgate");
    expect(parseToml(r.content)).toEqual({ model: "o4", features: { web_search: true } });
    // The marks go, the gate and the feature stay.
    expect(parseToml(unmarkHooksFeature(written).content)).toEqual(parseToml(written));
  });

  it("removes only OUR line from a shared [features] table", () => {
    const installed = enableHooksFeature("[features]\nweb_search = true\n").content;
    const r = disableHooksFeature(installed);
    expect(r.content).toContain("web_search = true");
    expect(r.content).not.toContain("hooks = true # secretgate");
    expect(r.content).toContain("[features]");
  });

  it("leaves a user's own hooks = true alone", () => {
    const r = disableHooksFeature("[features]\nhooks = true\n");
    expect(r.changed).toBe(false);
    expect(r.content).toContain("hooks = true");
  });
});

describe("unmarkHooksFeature — a gate that stays loses secretgate's marks only", () => {
  it("drops a managed block's markers, and keeps what is in it", () => {
    const installed = enableHooksFeature('model = "o4"\n\n[plugins."x@y"]\nenabled = true\n').content;
    const written = installed.replace("hooks = true\n", "hooks = true\nweb_search = true\n");
    const r = unmarkHooksFeature(written);
    expect(r.changed).toBe(true);
    expect(r.enabled).toBe(true);
    expect(r.content).not.toContain("secretgate");
    expect(parseToml(r.content)).toEqual(parseToml(written));
  });

  it("drops the `# secretgate` comment of its line, dotted or in a table, and the inline table's mark", () => {
    for (const config of ["[features]\nweb_search = true\n", "features.web_search = true\n", "features = { web_search = true }\n"]) {
      const installed = enableHooksFeature(config).content;
      expect(installed).toContain("# secretgate");
      const r = unmarkHooksFeature(installed);
      expect(r.content).not.toContain("secretgate");
      expect(parseToml(r.content)).toEqual(parseToml(installed));
      expect(r.enabled).toBe(true);
    }
  });

  it("leaves a config without marks alone, and a user's comment", () => {
    const config = "# secretgate is great\n[features]\nhooks = true # mine\n";
    expect(unmarkHooksFeature(config)).toEqual({ content: config, changed: false, enabled: true });
  });
});

describe("Codex hook trust state — targeted config.toml editing", () => {
  const first = {
    key: "/home/u/.codex/hooks.json:user_prompt_submit:0:0",
    trustedHash: `sha256:${"a".repeat(64)}`,
  };
  const second = {
    key: "/home/u/.codex/hooks.json:post_tool_use:1:0",
    trustedHash: `sha256:${"b".repeat(64)}`,
  };

  it("appends trusted hashes without changing unrelated config", () => {
    const r = upsertHookTrust('model = "gpt-5.6-sol"\n', [first, second]);

    expect(r.changed).toBe(true);
    expect(r.content).toContain('model = "gpt-5.6-sol"');
    expect(r.content).toContain(`[hooks.state."${first.key}"]`);
    expect(r.content).toContain(`trusted_hash = "${first.trustedHash}"`);
    expect(r.content).toContain(`[hooks.state."${second.key}"]`);
    expect(r.content).toContain(`trusted_hash = "${second.trustedHash}"`);
  });

  it("is idempotent and updates only a stale hash", () => {
    const once = upsertHookTrust("", [first]).content;
    expect(upsertHookTrust(once, [first]).changed).toBe(false);

    const updated = upsertHookTrust(once, [{ ...first, trustedHash: second.trustedHash }]);
    expect(updated.changed).toBe(true);
    expect(updated.content).not.toContain(first.trustedHash);
    expect(updated.content).toContain(second.trustedHash);
  });

  it("preserves other fields in an existing hook-state table", () => {
    const original = `[hooks.state."${first.key}"]\nenabled = false\n`;
    const r = upsertHookTrust(original, [first]);

    expect(r.content).toContain("enabled = false");
    expect(r.content).toContain(`trusted_hash = "${first.trustedHash}"`);
  });

  it("removes only the selected trust hashes and preserves foreign state", () => {
    const foreignKey = "/home/u/.codex/hooks.json:post_tool_use:0:0";
    const installed = upsertHookTrust(`[hooks.state."${foreignKey}"]\ntrusted_hash = "sha256:foreign"\n`, [first, second]).content;
    const withSetting = installed.replace(`[hooks.state."${first.key}"]`, `[hooks.state."${first.key}"]\nenabled = false`);
    const r = removeHookTrust(withSetting, [first.key, second.key]);

    expect(r.changed).toBe(true);
    expect(r.content).toContain(`[hooks.state."${foreignKey}"]`);
    expect(r.content).toContain('trusted_hash = "sha256:foreign"');
    expect(r.content).toContain(`[hooks.state."${first.key}"]\nenabled = false`);
    expect(r.content).not.toContain(first.trustedHash);
    expect(r.content).not.toContain(second.key);
  });
});

describe("enableHooksFeature — every way TOML can spell [features]", () => {
  const valid = (content: string) => expect(() => parseToml(content)).not.toThrow();

  it("recognises a header with spaces inside the brackets", () => {
    const r = enableHooksFeature("[ features ]\nweb_search = true\n");
    valid(r.content);
    expect(parseToml(r.content).features).toEqual({ web_search: true, hooks: true });
    expect(r.content.match(/\[\s*features\s*\]/g)).toHaveLength(1);
  });

  it("adds a dotted key next to root-level dotted feature keys, never a second table", () => {
    const r = enableHooksFeature('model = "o4"\nfeatures.web_search = true\n\n[mcp_servers.x]\ncommand = "y"\n');
    valid(r.content);
    expect(parseToml(r.content).features).toEqual({ web_search: true, hooks: true });
    expect(r.content).not.toMatch(/^\s*\[features\]/m);
    expect(enableHooksFeature(r.content).changed).toBe(false);
  });

  it("extends a one-line inline table in place", () => {
    const r = enableHooksFeature("features = { web_search = true }\n");
    valid(r.content);
    expect(parseToml(r.content).features).toEqual({ web_search: true, hooks: true });
    expect(enableHooksFeature(r.content).changed).toBe(false);
  });

  it("refuses what it cannot edit safely, with the snippet to paste", () => {
    expect(() => enableHooksFeature("features = { web_search = true } # mine\n")).toThrow(/hooks = true/);
    expect(() => enableHooksFeature("features.hooks = false\n")).toThrow(/hooks = false/);
    expect(() => enableHooksFeature("features = { hooks = false }\n")).toThrow(/hooks = false/);
  });

  it("is a no-op when a dotted or inline hooks = true is there", () => {
    expect(enableHooksFeature("features.hooks = true\n").changed).toBe(false);
    expect(enableHooksFeature("features = { hooks = true }\n").changed).toBe(false);
  });

  it("uninstall removes what it added in those forms", () => {
    for (const before of ["features.web_search = true\n", "features = { web_search = true }\n"]) {
      const after = disableHooksFeature(enableHooksFeature(before).content).content;
      valid(after);
      expect(parseToml(after).features).toEqual({ web_search: true });
    }
  });

  it("keeps CRLF line endings and compares trust entries without the \\r", () => {
    const crlf = "[features]\r\nweb_search = true\r\n";
    const r = enableHooksFeature(crlf);
    expect(r.content).not.toMatch(/[^\r]\n/);
    const entry = { key: "/x/hooks.json:pre_tool_use:0:0", trustedHash: "sha256:abc" };
    const once = upsertHookTrust(r.content, [entry]);
    expect(once.content).not.toMatch(/[^\r]\n/);
    expect(upsertHookTrust(once.content, [entry]).changed).toBe(false);
    valid(once.content);
  });
});

describe("removeProjectTables — Codex's trust for directories that are gone", () => {
  const config = [
    'model = "gpt-5" # mine',
    "",
    '[projects."/home/u/old-secretgate"]',
    'trust_level = "trusted"',
    "",
    "# my projects",
    '[projects."/home/u/work"]',
    'trust_level = "trusted"',
    "",
    "[projects.'/home/u/secretgate-literal']",
    'trust_level = "trusted"',
    "",
    "[features]",
    "web_search = true",
    "",
  ].join("\n");

  it("takes out only the tables picked, whole, and the result parses as the original less them", () => {
    const r = removeProjectTables(config, (path) => path.includes("secretgate"));

    expect(r.removed).toEqual(["/home/u/old-secretgate", "/home/u/secretgate-literal"]);
    expect(r.content).toBe(
      ['model = "gpt-5" # mine', "", "# my projects", '[projects."/home/u/work"]', 'trust_level = "trusted"', "", "[features]", "web_search = true", ""].join(
        "\n",
      ),
    );
    expect(parseToml(r.content)).toEqual({ model: "gpt-5", projects: { "/home/u/work": { trust_level: "trusted" } }, features: { web_search: true } });
  });

  it("drops the projects table once it is empty, and changes nothing when nothing is picked", () => {
    const only = '[projects."/x/secretgate"]\ntrust_level = "trusted"\n';
    expect(parseToml(removeProjectTables(only, () => true).content)).toEqual({});
    expect(removeProjectTables(config, () => false)).toEqual({ content: config, changed: false, removed: [] });
  });

  it("leaves an entry written in another form alone (a sub-table, dotted keys, an inline table)", () => {
    const shapes = [
      '[projects."/x/secretgate"]\ntrust_level = "trusted"\n\n[projects."/x/secretgate".extra]\na = 1\n',
      '[projects]\n"/x/secretgate".trust_level = "trusted"\n',
      'projects = { "/x/secretgate" = { trust_level = "trusted" } }\n',
    ];
    for (const text of shapes) expect(removeProjectTables(text, () => true).changed).toBe(false);
  });
});
