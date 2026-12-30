// config.toml must never come out of an install or an uninstall in a shape
// Codex refuses (it then refuses to start), and an uninstall must give the
// user's own text back byte for byte. Round 6 of the review found both: a
// comment on a generated trust header made the next install add the table a
// second time ("duplicate key"), foreign trust written inline or with a
// 'literal' key did the same through uninstall -> install, and uninstall
// squeezed blank lines inside a multiline string.
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse as parseToml } from "smol-toml";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { CODEX_HOOK_COUNT, codexWiringStatus, installCodex, uninstallCodex } from "../../src/install/codex.js";
import {
  assertSafeTomlEdit,
  disableHooksFeature,
  enableHooksFeature,
  hooksFeatureEnabled,
  moveHookTrust,
  readHookTrust,
  removeHookTrust,
  upsertHookTrust,
} from "../../src/install/toml-touch.js";

let dir: string;
const command = "node /home/u/.secretgate/bin/secretgate.mjs";
const configPath = () => join(dir, "config.toml");
const hooksPath = () => join(dir, "hooks.json");
const config = () => readFileSync(configPath(), "utf8");
const key = (event: string, group: number) => `${hooksPath()}:${event}:${group}:0`;
const observer = { type: "command", command: 'node "/opt/observer/hook.mjs"', timeout: 30 };
const observerHash = `sha256:${createHash("sha256")
  .update(JSON.stringify({ event_name: "user_prompt_submit", hooks: [{ async: false, command: observer.command, timeout: 30, type: "command" }] }))
  .digest("hex")}`;
type State = Record<string, { trusted_hash?: string }>;
const state = (): State => ((parseToml(config()) as { hooks?: { state?: State } }).hooks?.state ?? {}) as State;
// No header, no key defined twice: what Codex's TOML parser checks first.
const valid = () => expect(() => parseToml(config())).not.toThrow();

beforeEach(() => {
  dir = realpathSync(mkdtempSync(join(tmpdir(), "secretgate-codex-toml-")));
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

// Ours installed first, then another tool's UserPromptSubmit hook appended
// after it (index 1), trusted the way `trust` writes it.
function foreignAfterOurs(trust: (k: string) => string): void {
  installCodex({ codexDir: dir, command });
  const hooks = JSON.parse(readFileSync(hooksPath(), "utf8"));
  hooks.hooks.UserPromptSubmit.push({ hooks: [observer] });
  writeFileSync(hooksPath(), JSON.stringify(hooks, null, 2));
  writeFileSync(configPath(), `${config()}\n${trust(key("user_prompt_submit", 1))}`);
  valid();
}

describe("a reinstall never defines a trust table twice", () => {
  it("over a generated header the user commented (`# locally reviewed`)", () => {
    installCodex({ codexDir: dir, command });
    const header = `[hooks.state.${JSON.stringify(key("user_prompt_submit", 0))}]`;
    writeFileSync(configPath(), config().replace(header, `${header} # locally reviewed`));
    const commented = config();
    const report = installCodex({ codexDir: dir, command });
    valid();
    expect(report.configChanged).toBe(false);
    expect(config()).toBe(commented);
    expect(codexWiringStatus(dir)).toMatchObject({ trusted: CODEX_HOOK_COUNT, expected: CODEX_HOOK_COUNT });
  });

  it.each([
    ["spaces and a comment", (k: string) => `[ hooks . state . ${JSON.stringify(k)} ]   # mine\ntrusted_hash = "sha256:stale"\n`],
    ["a 'literal' key", (k: string) => `[hooks.state.'${k}']\ntrusted_hash = "sha256:stale"\n`],
    ["quoted parent keys", (k: string) => `["hooks"."state".${JSON.stringify(k)}]\ntrusted_hash = "sha256:stale"\n`],
    ["dotted keys", (k: string) => `[hooks.state]\n${JSON.stringify(k)}.trusted_hash = "sha256:stale"\n`],
    ["an inline table", (k: string) => `[hooks.state]\n${JSON.stringify(k)} = { trusted_hash = "sha256:stale" }\n`],
  ])("over our own trust entry written with %s: updated in place", (_label, write) => {
    writeFileSync(configPath(), `model = "o4"\n\n${write(key("user_prompt_submit", 0))}`);
    installCodex({ codexDir: dir, command });
    valid();
    expect(codexWiringStatus(dir)).toMatchObject({ trusted: CODEX_HOOK_COUNT, expected: CODEX_HOOK_COUNT });
    expect(config()).not.toContain("sha256:stale");
  });
});

describe("another tool's trust, in any TOML form, follows its hook through uninstall -> install", () => {
  const forms: Array<[string, (k: string) => string]> = [
    ["a table with comments", (k) => `# why this observer runs\n[hooks.state.${JSON.stringify(k)}] # header comment\ntrusted_hash = "${observerHash}"\n`],
    ["an inline table", (k) => `[hooks.state]\n${JSON.stringify(k)} = { trusted_hash = "${observerHash}" }\n`],
    ["a 'literal' key", (k) => `[hooks.state.'${k}']\ntrusted_hash = "${observerHash}"\n`],
    ["dotted keys", (k) => `[hooks.state]\n${JSON.stringify(k)}.trusted_hash = "${observerHash}"\n`],
  ];

  it.each(forms)("%s", (label, trust) => {
    foreignAfterOurs(trust);
    uninstallCodex({ codexDir: dir });
    valid();
    expect(state()).toEqual({ [key("user_prompt_submit", 0)]: { trusted_hash: observerHash } });
    installCodex({ codexDir: dir, command });
    valid();
    expect(state()[key("user_prompt_submit", 0)]).toEqual({ trusted_hash: observerHash });
    expect(codexWiringStatus(dir)).toMatchObject({ trusted: CODEX_HOOK_COUNT, expected: CODEX_HOOK_COUNT });
    if (label === "a table with comments") {
      expect(config()).toContain("# why this observer runs\n[hooks.state.");
      expect(config()).toContain("] # header comment\n");
    }
  });

  it("our own entry written with a 'literal' key is taken out at uninstall", () => {
    installCodex({ codexDir: dir, command });
    writeFileSync(configPath(), config().replace(JSON.stringify(key("user_prompt_submit", 0)), `'${key("user_prompt_submit", 0)}'`));
    uninstallCodex({ codexDir: dir });
    valid();
    expect(existsSync(configPath()) ? config() : "").not.toContain("hooks.state");
  });
});

describe("uninstall after install gives the original config.toml back, byte for byte", () => {
  const trustedForeign = (crlf = false) => {
    // Another tool's hook, there before secretgate, at index 0 of UserPromptSubmit.
    writeFileSync(hooksPath(), JSON.stringify({ hooks: { UserPromptSubmit: [{ hooks: [observer] }] } }, null, 2));
    const text = `model = "o4"\n\n[features]\nhooks = true\n\n# why this observer runs\n# (reviewed by hand)\n[hooks.state.${JSON.stringify(key("user_prompt_submit", 0))}] # reviewed\ntrusted_hash = "${observerHash}"\n\n# trailing note\n`;
    return crlf ? text.replaceAll("\n", "\r\n") : text;
  };
  const cases: Array<[string, () => string]> = [
    ["comments before a foreign trust table", () => trustedForeign()],
    [
      "a multiline string with blank runs (and lines that look like ours)",
      () =>
        `developer_instructions = """line one\n\n\nline four\n[hooks.state."${key("user_prompt_submit", 0)}"]\nhooks = true # secretgate\n# >>> secretgate managed >>>\n\n\n"""\nliteral = '''\n\n\n[features]\n\n'''\n\n\n[tui]\ntheme = "dark"\n`,
    ],
    ["CRLF line endings", () => `model = "o4"\r\n\r\n\r\n[tui]\r\ntheme = "dark"\r\n`],
    ["CRLF with a foreign trust table", () => trustedForeign(true)],
    ["an inline features table", () => `model = "o4"\nfeatures = { web_search = true }\ntui = { theme = "dark", alt = [1, 2] }\n`],
    ["an empty inline features table", () => `features = { }\n`],
    ["root dotted feature keys", () => `features.web_search = true\nmodel = "o4"\n`],
    ["a [features] table", () => `[features]\nweb_search = true # keep\n\n[tui]\ntheme = "dark"\n`],
    ["no trust tables at all", () => `# my config\nmodel = "o4"\n[projects."/project"] # untouched\ntrust_level = "trusted"\n`],
    ["an empty file", () => ""],
  ];

  it.each(cases)("%s", (_label, original) => {
    const before = original();
    writeFileSync(configPath(), before);
    installCodex({ codexDir: dir, command });
    valid();
    expect(codexWiringStatus(dir)).toMatchObject({ trusted: CODEX_HOOK_COUNT, expected: CODEX_HOOK_COUNT, feature: true });
    uninstallCodex({ codexDir: dir });
    expect(config()).toBe(before);
  });

  it("install, uninstall, install: the second install is the first one, byte for byte", () => {
    writeFileSync(configPath(), `# before\nmodel = "test"\n[projects."/project"] # untouched\ntrust_level = "trusted"\n`);
    installCodex({ codexDir: dir, command });
    const first = config();
    uninstallCodex({ codexDir: dir });
    installCodex({ codexDir: dir, command });
    expect(config()).toBe(first);
  });
});

describe("both files come back byte for byte", () => {
  it.each([
    ['{"hooks":{"Stop":[]},"id":9007199254740993}', '# mine\r\nmodel = "x"'],
    ['{ "hooks": {} }\r\n', 'model = "x"\n\n\n'],
    [undefined, '# mine\r\nmodel = "x"'],
  ])("hooks.json %j, config.toml %j", (hooks, toml) => {
    if (hooks !== undefined) writeFileSync(hooksPath(), hooks);
    writeFileSync(configPath(), toml);
    installCodex({ codexDir: dir, command });
    if (hooks) expect(readFileSync(hooksPath(), "utf8").includes("9007199254740992")).toBe(false);
    installCodex({ codexDir: dir, command: "node /elsewhere/.secretgate/bin/secretgate.mjs" });
    uninstallCodex({ codexDir: dir });
    if (hooks !== undefined) expect(readFileSync(hooksPath(), "utf8")).toBe(hooks);
    expect(config()).toBe(toml);
  });
});

describe("what cannot be edited safely is left as it is, with a clear error", () => {
  const untouched = (text: string, pattern: RegExp) => {
    writeFileSync(configPath(), text);
    expect(() => installCodex({ codexDir: dir, command })).toThrow(pattern);
    expect(config()).toBe(text);
    // hooks.json is planned with config.toml, and not written either.
    expect(existsSync(hooksPath())).toBe(false);
  };

  it("trust inside a larger inline table", () => {
    untouched(
      `hooks = { state = { ${JSON.stringify(`${realpathSync(dir)}/hooks.json:user_prompt_submit:0:0`)} = { trusted_hash = "x" } } }\n`,
      /cannot .* safely/,
    );
  });

  it("a config.toml that is not valid TOML", () => {
    untouched(`[features]\nweb_search = true\n[features]\nother = true\n`, /not valid TOML \(line \d+, column \d+\).*untouched/s);
  });

  it("an unterminated multiline string, with no value echoed", () => {
    untouched(`token = """sk-not-a-real-value\n`, /config\.toml line 1: unterminated multiline string/);
    try {
      installCodex({ codexDir: dir, command });
    } catch (err) {
      expect(String(err)).not.toContain("sk-not-a-real-value");
    }
  });

  it("a features inline table spread over several lines", () => {
    untouched(`features = {\n  web_search = true,\n}\n`, /multiline inline table/);
  });
});

describe("the last check before writing", () => {
  it("refuses an edit that changes a setting secretgate does not own", () => {
    expect(() => assertSafeTomlEdit(`a = """x\n\n\ny"""\n`, `a = """x\n\ny"""\n`, [])).toThrow(/settings it does not own/);
  });

  it("refuses an edit that defines a trust table twice", () => {
    const k = JSON.stringify("/h/hooks.json:stop:0:0");
    expect(() =>
      assertSafeTomlEdit("", `[hooks.state.${k}]\ntrusted_hash = "a"\n[hooks.state.${k}]\ntrusted_hash = "a"\n`, ["/h/hooks.json:stop:0:0"]),
    ).toThrow(/not be valid TOML/);
  });

  it("accepts the touched trust entries and the feature gate changing", () => {
    const k = "/h/hooks.json:stop:0:0";
    expect(() =>
      assertSafeTomlEdit("a = 1\n", `a = 1\n\n[features]\nhooks = true\n\n[hooks.state.${JSON.stringify(k)}]\ntrusted_hash = "a"\n`, [k]),
    ).not.toThrow();
  });
});

describe("toml-touch reads TOML structure, not lines", () => {
  const k = "/h/hooks.json:user_prompt_submit:0:0";

  it("reads trust in every key form: bare, quoted, literal, dotted, inline, with comments and spaces", () => {
    const text = [
      `[hooks.state.bare-key] # c`,
      `trusted_hash = "h1"`,
      `[ hooks . "state" . '${k}' ]`,
      `trusted_hash = 'h2' # c`,
      `enabled = false`,
      `[hooks.state]`,
      `"/x:stop:0:0" = { trusted_hash = "h3" }`,
      `"/x:stop:1:0".trusted_hash = "h4"`,
      ``,
    ].join("\n");
    expect(Object.fromEntries(readHookTrust(text))).toEqual({
      "bare-key": { trustedHash: "h1" },
      [k]: { trustedHash: "h2", enabled: "false" },
      "/x:stop:0:0": { trustedHash: "h3" },
      "/x:stop:1:0": { trustedHash: "h4" },
    });
  });

  it("never reads a line of a multiline string as a header or a key", () => {
    const text = `notes = """\n[features]\nhooks = true # secretgate\n[hooks.state."${k}"]\ntrusted_hash = "x"\n"""\n`;
    expect(hooksFeatureEnabled(text)).toBe(false);
    expect(readHookTrust(text).size).toBe(0);
    expect(disableHooksFeature(text)).toEqual({ content: text, changed: false });
    expect(removeHookTrust(text, [k])).toEqual({ content: text, changed: false });
    const enabled = enableHooksFeature(text).content;
    expect(parseToml(enabled)).toMatchObject({ notes: expect.stringContaining("hooks = true # secretgate"), features: { hooks: true } });
  });

  it("moves an entry in any form, its bytes kept, and drops a stale one at the destination", () => {
    const from = "/h:user_prompt_submit:1:0";
    const to = "/h:user_prompt_submit:0:0";
    const text = `[hooks.state."${to}"]\ntrusted_hash = "ours"\n\n# kept\n[hooks.state]\n'${from}' = { trusted_hash = "theirs" } # note\n`;
    const moved = moveHookTrust(text, new Map([[from, to]])).content;
    expect(moved).toBe(`\n# kept\n[hooks.state]\n"${to}" = { trusted_hash = "theirs" } # note\n`);
    expect(parseToml(moved)).toEqual({ hooks: { state: { [to]: { trusted_hash: "theirs" } } } });
  });

  it("removes only the lines it added, and tidies only the blank line next to them", () => {
    const original = `a = 1\n\n\n# three blank lines above stay\nb = """\n\n\n"""\n`;
    const added = upsertHookTrust(original, [{ key: k, trustedHash: "h" }]).content;
    expect(removeHookTrust(added, [k]).content).toBe(original);
  });

  it("keeps a table's other settings when it takes out the trusted hash", () => {
    const text = `[hooks.state."${k}"]\ntrusted_hash = "h"\nenabled = false\n`;
    expect(removeHookTrust(text, [k]).content).toBe(`[hooks.state."${k}"]\nenabled = false\n`);
  });

  it("keeps a header written without a final newline as it was after uninstall", () => {
    const original = `[features]\nweb_search = true`;
    expect(disableHooksFeature(enableHooksFeature(original).content).content).toBe(original);
  });

  it.each([
    [`[ "features" ]   # mine\nweb_search = true\n`, { features: { web_search: true, hooks: true } }],
    [`'features' . web_search = true\n`, { features: { web_search: true, hooks: true } }],
    [`features = { 'web_search' = true }\n`, { features: { web_search: true, hooks: true } }],
  ])("finds the features table however it is spelled: %j", (original, parsed) => {
    const enabled = enableHooksFeature(original).content;
    expect(parseToml(enabled)).toEqual(parsed);
    expect(hooksFeatureEnabled(enabled)).toBe(true);
    expect(enableHooksFeature(enabled).changed).toBe(false);
    expect(disableHooksFeature(enabled).content).toBe(original);
  });

  it.each([`[features]\n"hooks" = true # mine\n`, `"features".'hooks' = true\n`, `features = { "hooks" = true }\n`])(
    "sees the user's own hooks = true in any key form, and leaves it: %j",
    (original) => {
      expect(hooksFeatureEnabled(original)).toBe(true);
      expect(enableHooksFeature(original).changed).toBe(false);
      expect(disableHooksFeature(original).changed).toBe(false);
    },
  );
});
