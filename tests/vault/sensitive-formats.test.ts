import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { maskSensitiveText, maskSensitiveValues, restorePlaceholders, SENSITIVE_LATE_NOTICE, sensitiveSpans } from "../../src/redact.js";
import { Vault } from "../../src/vault/vault.js";

// Sensitive mode: the output of a read of a sensitive file. Every value goes,
// whatever the format, and what is not understood is masked whole: none of
// these values is one a rule flags.

let home: string;
let vault: Vault;
beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "secretgate-sensitive-"));
  vault = new Vault(home);
});
afterEach(() => rmSync(home, { recursive: true, force: true }));

const mask = (text: string): string => maskSensitiveValues(text, vault, "test")!;

describe("sensitive mode: formats", () => {
  it.each([
    ["cat -n", "     1\tDB_PASS=Xk29fjQ", "Xk29fjQ"],
    ["nl", "     1  DB_PASS=Xk29fjQ", "Xk29fjQ"],
    ["grep -n", "3:DB_PASS=Xk29fjQ", "Xk29fjQ"],
    ["grep -n, a context line", "4-DB_USER=bobby", "bobby"],
    ["grep -r", "./.env:DB_PASS=Xk29fjQ", "Xk29fjQ"],
    ["grep -r, absolute", "/Users/me/proj/.env:DB_PASS=Xk29fjQ", "Xk29fjQ"],
    ["grep -rn, a path with spaces", "/Users/me/my proj/.env:12:DB_PASSWORD=postgres", "postgres"],
    ["the Read tool's arrow", "     1→PW=hunter2", "hunter2"],
    ["export -p", 'declare -x PW="hunter2"', "hunter2"],
    [".netrc", "machine h login u password Xk29fj!Q", "Xk29fj!Q"],
    [".pgpass", "db:5432:app:bob:Xk29fj!Q", "Xk29fj!Q"],
    ["a key with no space", "password:Xk29fj!Q", "Xk29fj!Q"],
    ["a YAML block scalar", "smtp_password: |\n  Xk29fj!Q\n  second line", "Xk29fj!Q"],
    ["a JSON array", '{"passwords": ["Xk29fj!Q"]}', "Xk29fj!Q"],
    ["a JSON scalar", '{"pin": 482913}', "482913"],
    ["a multiline quoted value", 'SMTP_PASSWORD="first\nXk29fj!Q"\nNEXT=1', "Xk29fj!Q"],
    ["a multiline value that looks like a comment", "KEY='line one\n# Xk29fj!Q'", "Xk29fj!Q"],
    ["a bare value", "Xk29fj!Q", "Xk29fj!Q"],
    ["a commented-out assignment", "# DB_PASSWORD=oldhunter2", "oldhunter2"],
    ["a YAML flow list", "passwords: [Xk29fj!Q, other]", "Xk29fj!Q"],
  ])("%s", (_label, text, value) => {
    const out = mask(text);
    expect(out).not.toContain(value);
    expect(out).toMatch(/SECRETGATE_[0-9a-f]{12}/);
    expect(restorePlaceholders(out, vault).text).toBe(text);
  });

  it("keeps the shape: keys, prefixes, comments, structure", () => {
    expect(mask("     1\tDB_PASS=Xk29fjQ")).toMatch(/^ {5}1\tDB_PASS=SECRETGATE_[0-9a-f]{12}$/);
    expect(mask("./.env:DB_PASS=Xk29fjQ")).toMatch(/^\.\/\.env:DB_PASS=SECRETGATE_[0-9a-f]{12}$/);
    expect(mask("machine h login u password p4ss")).toMatch(/^machine h login SECRETGATE_\w+ password SECRETGATE_\w+$/);
    expect(mask("db:5432:app:bob:p4ss")).toMatch(/^db:5432:app:bob:SECRETGATE_\w+$/);
    const structure = "# settings\n\n{\n  [section]\n},\n---\nparent:\n";
    expect(mask(structure)).toBe(structure);
  });

  it("is linear: a 2 MB file is masked in well under the hook budget", () => {
    const big = Array.from({ length: 200_000 }, (_, i) => `A${i}=${i}`).join("\n");
    expect(big.length).toBeGreaterThan(2_000_000);
    const t0 = performance.now();
    const { spans, stop } = sensitiveSpans(big);
    expect(performance.now() - t0).toBeLessThan(3000);
    // Past the cap on values, the rest is withheld rather than recorded.
    expect(stop).toBeLessThan(big.length);
    expect(spans.length).toBeGreaterThan(20_000);
    expect(spans.length).toBeLessThan(20_000 + 300);
  });

  it("stops at the deadline and withholds the rest", () => {
    const text = Array.from({ length: 1000 }, (_, i) => `K${i}=v${i}`).join("\n");
    const out = maskSensitiveValues(text, vault, "test", performance.now() - 1)!;
    expect(out).toBe(SENSITIVE_LATE_NOTICE);
    const full = maskSensitiveText(text, vault, "test", {}, performance.now() + 5000)!;
    expect(full).not.toContain("v999");
    expect(full).not.toContain(SENSITIVE_LATE_NOTICE);
  });
});
