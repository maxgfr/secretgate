import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { SettingsParseError } from "../../src/install/json-merge.js";
import { installOpencode, uninstallOpencode } from "../../src/install/opencode.js";

let dir: string;
let bundle: string;
const bundleContent = `#!/usr/bin/env node\n// fake bundle\nexport const SecretgatePlugin = async () => ({});\n`;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "secretgate-oc-install-"));
  bundle = join(dir, "secretgate-opencode.mjs");
  writeFileSync(bundle, bundleContent);
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

const configDir = () => join(dir, "opencode");

describe("installOpencode (self-contained plugin file)", () => {
  it("copies the plugin bundle into plugins/secretgate.js", () => {
    const r = installOpencode({ configDir: configDir(), pluginSource: bundle });
    expect(r.changed).toBe(true);
    expect(readFileSync(join(configDir(), "plugins", "secretgate.js"), "utf8")).toBe(bundleContent);
  });

  it("writes plugin text handed over directly (the standalone binary embeds it)", () => {
    const r = installOpencode({ configDir: configDir(), pluginContent: bundleContent });
    expect(r.changed).toBe(true);
    expect(readFileSync(join(configDir(), "plugins", "secretgate.js"), "utf8")).toBe(bundleContent);
    // same content as the file-based install: nothing to change
    expect(installOpencode({ configDir: configDir(), pluginSource: bundle }).changed).toBe(false);
  });

  it("is idempotent and overwrites only our own file", () => {
    installOpencode({ configDir: configDir(), pluginSource: bundle });
    const r2 = installOpencode({ configDir: configDir(), pluginSource: bundle });
    expect(r2.changed).toBe(false);
  });

  it("refuses to overwrite a foreign file at the target path", () => {
    mkdirSync(join(configDir(), "plugins"), { recursive: true });
    writeFileSync(join(configDir(), "plugins", "secretgate.js"), "// someone else's plugin\n");
    expect(() => installOpencode({ configDir: configDir(), pluginSource: bundle })).toThrow(/foreign|not ours/i);
  });
});

describe("the plugin/ (singular) copy earlier releases wrote", () => {
  const stale = () => join(configDir(), "plugin", "secretgate.js");
  const writeStale = (text: string) => {
    mkdirSync(join(configDir(), "plugin"), { recursive: true });
    writeFileSync(stale(), text);
  };

  it("is removed by install, so OpenCode does not load the plugin twice", () => {
    writeStale("// old SecretgatePlugin bundle\n");
    expect(installOpencode({ configDir: configDir(), pluginSource: bundle }).changed).toBe(true);
    expect(existsSync(stale())).toBe(false);
    expect(existsSync(join(configDir(), "plugins", "secretgate.js"))).toBe(true);
  });

  it("is removed even when the new file is already up to date", () => {
    installOpencode({ configDir: configDir(), pluginSource: bundle });
    writeStale("// old SecretgatePlugin bundle\n");
    expect(installOpencode({ configDir: configDir(), pluginSource: bundle }).changed).toBe(true);
    expect(existsSync(stale())).toBe(false);
  });

  it("is removed by uninstall", () => {
    writeStale("// old SecretgatePlugin bundle\n");
    expect(uninstallOpencode({ configDir: configDir() }).changed).toBe(true);
    expect(existsSync(stale())).toBe(false);
  });

  it("is left alone when it is not ours", () => {
    writeStale("// someone else's plugin\n");
    installOpencode({ configDir: configDir(), pluginSource: bundle });
    uninstallOpencode({ configDir: configDir() });
    expect(existsSync(stale())).toBe(true);
  });
});

describe("uninstallOpencode", () => {
  it("removes our plugin file, leaves foreign things alone", () => {
    installOpencode({ configDir: configDir(), pluginSource: bundle });
    const r = uninstallOpencode({ configDir: configDir() });
    expect(r.changed).toBe(true);
    expect(existsSync(join(configDir(), "plugins", "secretgate.js"))).toBe(false);
  });

  it("still cleans up a legacy opencode.json npm pin if present", () => {
    installOpencode({ configDir: configDir(), pluginSource: bundle });
    mkdirSync(configDir(), { recursive: true });
    writeFileSync(join(configDir(), "opencode.json"), JSON.stringify({ plugin: ["other", "secretgate@0.0.1"] }));
    uninstallOpencode({ configDir: configDir() });
    const cfg = JSON.parse(readFileSync(join(configDir(), "opencode.json"), "utf8"));
    expect(cfg.plugin ?? []).not.toContain("secretgate@0.0.1");
  });

  it.runIf(process.platform !== "win32")("keeps the permission bits of an opencode.json it edits (provider keys live there)", () => {
    mkdirSync(configDir(), { recursive: true });
    const file = join(configDir(), "opencode.json");
    writeFileSync(file, JSON.stringify({ plugin: ["secretgate@0.0.1"] }));
    chmodSync(file, 0o600);
    uninstallOpencode({ configDir: configDir() });
    expect(statSync(file).mode & 0o777).toBe(0o600);
  });

  it.runIf(process.platform !== "win32")("says nothing of a config that is a link out of the home when it holds no pin of ours", () => {
    mkdirSync(configDir(), { recursive: true });
    const elsewhere = mkdtempSync(join(tmpdir(), "secretgate-elsewhere-"));
    const file = join(elsewhere, "opencode.json");
    writeFileSync(file, '{ "theme": "dark" }');
    symlinkSync(file, join(configDir(), "opencode.json"));
    expect(uninstallOpencode({ configDir: configDir() }).failed).toBeUndefined();
    // With one, it is still refused: the file is not the home's to edit.
    writeFileSync(file, '{ "plugin": ["secretgate@1.0.0"] }');
    expect(uninstallOpencode({ configDir: configDir() }).failed).toBeDefined();
    rmSync(elsewhere, { recursive: true, force: true });
  });

  it("does not delete a foreign secretgate.js", () => {
    mkdirSync(join(configDir(), "plugins"), { recursive: true });
    writeFileSync(join(configDir(), "plugins", "secretgate.js"), "// someone else's plugin\n");
    uninstallOpencode({ configDir: configDir() });
    expect(existsSync(join(configDir(), "plugins", "secretgate.js"))).toBe(true);
  });
});

describe("uninstallOpencode — JSONC configs", () => {
  it.each(["opencode.json", "opencode.jsonc"])("edits %s in place, comments included", (name) => {
    installOpencode({ configDir: configDir(), pluginSource: bundle });
    const text = '{\n  // my theme\n  "theme": "dark",\n  "plugin": ["secretgate@1.0.0", "other"],\n}\n';
    writeFileSync(join(configDir(), name), text);
    expect(uninstallOpencode({ configDir: configDir() }).changed).toBe(true);
    const after = readFileSync(join(configDir(), name), "utf8");
    expect(after).toContain("// my theme");
    expect(after).toContain('"other"');
    expect(after).not.toContain("secretgate@");
  });

  it("removes the plugin even when a config cannot be parsed, and reports one that names the pin", () => {
    installOpencode({ configDir: configDir(), pluginSource: bundle });
    writeFileSync(join(configDir(), "opencode.json"), '{ "plugin": [');
    const r = uninstallOpencode({ configDir: configDir() });
    expect(r.changed).toBe(true);
    expect(r.failed).toBeUndefined();
    expect(existsSync(join(configDir(), "plugins", "secretgate.js"))).toBe(false);
    installOpencode({ configDir: configDir(), pluginSource: bundle });
    writeFileSync(join(configDir(), "opencode.json"), '{ "plugin": ["secretgate@1.0.0" ');
    const again = uninstallOpencode({ configDir: configDir() });
    expect(again.failed).toBeInstanceOf(SettingsParseError);
    expect(existsSync(join(configDir(), "plugins", "secretgate.js"))).toBe(false);
    expect(readFileSync(join(configDir(), "opencode.json"), "utf8")).toBe('{ "plugin": ["secretgate@1.0.0" ');
  });

  it("a dry run removes nothing and says what would go", () => {
    installOpencode({ configDir: configDir(), pluginSource: bundle });
    expect(uninstallOpencode({ configDir: configDir(), dryRun: true }).changed).toBe(true);
    expect(existsSync(join(configDir(), "plugins", "secretgate.js"))).toBe(true);
  });

  it("writes the plugin file atomically (no temp file left behind)", () => {
    installOpencode({ configDir: configDir(), pluginSource: bundle });
    expect(readdirSync(join(configDir(), "plugins"))).toEqual(["secretgate.js"]);
  });
});
