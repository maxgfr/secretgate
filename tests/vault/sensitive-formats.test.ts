import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { maskSensitiveText, maskSensitiveValues, restorePlaceholders, SENSITIVE_LATE_NOTICE, sensitiveSpans } from "../../src/redact.js";
import { Vault } from "../../src/vault/vault.js";
import { medianCpuMs } from "../timing.js";
import { withoutPlaceholders } from "../placeholders.js";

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
    // Round-2 review: lines the parser took for comments or structure.
    [".npmrc _password", "//npm.corp.example/:_password=aHVudGVyMg==", "aHVudGVyMg=="],
    [".npmrc username", "//registry.corp.example/:username=bobby", "bobby"],
    [".npmrc _authToken, with a port", '//localhost:4873/:_authToken="Xk29fj!Q"', "Xk29fj!Q"],
    [".npmrc, after cat -n", "     1\t//npm.corp.example/:_password=aHVudGVyMg==", "aHVudGVyMg=="],
    [
      ".git-credentials, a token-only URL",
      "https://kq3zvh5yx7lbn2wq4oja6tdc8rmseu1fpgx9yzicw3hbn5vd7aok@dev.azure.com/org",
      "kq3zvh5yx7lbn2wq4oja6tdc8rmseu1fpgx9yzicw3hbn5vd7aok",
    ],
    [".git-credentials, user and password", "https://bob:Xk29fjQ@github.com", "Xk29fjQ"],
    ["OpenCode's read prefix", "00004| HOOK=https://hooks.example/T0/B1/xyzSecretPath", "xyzSecretPath"],
    ["a YAML list item URL", "- https://TOKEN123abc@host", "TOKEN123abc"],
    ["a YAML list item webhook", "  - https://hooks.example.com/incoming/T9x8c7v6b5n4m3", "T9x8c7v6b5n4m3"],
    ["a bare URL", "https://calendar.example.com/private-Zq81kd02/basic.ics", "private-Zq81kd02"],
    ["a one-line JSON array", '["Xk29fj!Q", "other"]', "Xk29fj!Q"],
    ["a bracketed value", "[Xk29fj!Q]", "Xk29fj!Q"],
    ["a bracketed token that looks like a section", "[Xk29fjQ]", "Xk29fjQ"],
    ["a list of bare words", "[hunter2, other]", "hunter2"],
    ["a prose comment naming a password", "# staging password is Xk29fj!Q", "Xk29fj!Q"],
    ["a prose comment with a token", "# old prod token Zx9Qw8Er7Ty6Ui5OpAs3Df4Gh", "Zx9Qw8Er7Ty6Ui5OpAs3Df4Gh"],
    ["a // comment with a key", "// apikey 9f8e7d6c5b4a39281706f5e4d3c2b1a0", "9f8e7d6c5b4a39281706f5e4d3c2b1a0"],
    ["a comment holding a bare value", "; hunter2pass", "hunter2pass"],
    ["a comment that names a credential", "# the password: hunter", "hunter"],
    ["an HTML comment", "<!-- api token: abcdefg -->", "abcdefg"],
    ["a comment that gives a lowercase password", "# the db password is hunter", "hunter"],
    ["JSON strings with a bare word next to them", '- Xk29fjQ "note"', "Xk29fjQ"],
    ["a value after a closed quote and a comment", 'APP_NAME="myapp" # display name\nSMTP_PASS="correct horse battery staple"', "correct horse battery staple"],
    ["the same, single quotes", "APP_ENV='production' # do not change\nS='Zq9!horse'", "Zq9!horse"],
    ["the same, in YAML", 'password: "abc" # c\ntoken: "Zq9!horse-staple"', "Zq9!horse-staple"],
    ["a closed quote followed by more text", 'K="abc"Xk29fjQ', "Xk29fjQ"],
    ["a comment after a closed quote naming a credential", 'K="a" # old token Xk29fjQ', "Xk29fjQ"],
    ["a multiline value closed before more", 'K="first\nlast" # the token Xk29fjQ\nS=secretvalue', "Xk29fjQ"],
    ["a value that looks like a YAML block opener", "key: >-+2", ">-+2"],
    // Round-3 review: grep lines read as .pgpass, context lines cut at the value's first colon.
    ["grep -n, a match with colons in its value", "/Users/me/proj/.env:2:ADMIN_AUTH=admin:Winter2024:readonly", "Winter2024"],
    ["grep -n, a context line with colons in its value", "/Users/me/proj/.env-1-SMTP_LOGIN=mailer:Spring2025:relay", "mailer"],
    ["grep -n, a context line, the rest of its value", "/Users/me/proj/.env-1-SMTP_LOGIN=mailer:Spring2025:relay", "Spring2025"],
    ["grep -rn, relative", "./.env:3:KEY=pw:x", "pw"],
    ["grep, a context line without -n", "/Users/me/proj/.env-KEY=pw:x", "pw"],
    // Comments that name a credential without `is`, `:` or `=`.
    ["a comment naming a password", "# password hunter", "hunter"],
    ["a commented-out .netrc entry", "# machine db login admin password Summer", "Summer"],
    ["a commented-out .netrc login", "# machine db login admin password Summer", "admin"],
    ["a comment naming a pw", "# staging pw Autumn", "Autumn"],
    ["an HTML comment naming a password", "<!-- password Summer -->", "Summer"],
    ["a note in .env", "# old password Summer", "Summer"],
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
    const structure = '# settings\n\n{\n  [section]\n  [remote "origin"]\n  [[servers]]\n},\n---\nparent:\n// plain words here\n';
    expect(mask(structure)).toBe(structure);
    // A comment after a closed quote stays when it is plain words.
    expect(mask('APP_NAME="myapp" # display name')).toMatch(/^APP_NAME="SECRETGATE_[0-9a-f]{12}" # display name$/);
    // An .npmrc key stays, its value goes.
    expect(mask("//npm.corp.example/:_password=aHVudGVyMg==")).toMatch(/^\/\/npm\.corp\.example\/:_password=SECRETGATE_[0-9a-f]{12}$/);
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

describe("sensitive mode: around a PEM block", () => {
  const cert = (nl: string) => `-----BEGIN CERTIFICATE-----${nl}MIIBszCCAVmgAwIBAgIUQ${nl}-----END CERTIFICATE-----`;

  it("reads the rest of a minified JSON line that holds a certificate", () => {
    const text = `{"type":"service_account","client_secret":"cs-Hq2x9","private_key":"${cert("\\n")}\\n","db_password":"Tr0ub4dor-3"}`;
    const out = mask(text);
    for (const value of ["cs-Hq2x9", "Tr0ub4dor-3", "MIIBszCCAVmgAwIBAgIUQ"]) expect(out).not.toContain(value);
    expect(out).toContain('"client_secret":"SECRETGATE_');
    expect(restorePlaceholders(out, vault).text).toBe(text);
  });

  it("reads what is before and after a block on real lines", () => {
    const text = `{"client_secret":"cs-Hq2x9","key":"${cert("\n")}","db_password":"Tr0ub4dor-3"}\nNEXT=after-Xk29`;
    const out = mask(text);
    for (const value of ["cs-Hq2x9", "Tr0ub4dor-3", "MIIBszCCAVmgAwIBAgIUQ", "after-Xk29"]) expect(out).not.toContain(value);
    expect(restorePlaceholders(out, vault).text).toBe(text);
  });

  it("reads two blocks on one line, and a quoted block in an .env", () => {
    const text = `A=lead-Xk29 ${cert("\\n")} mid-Zq81 ${cert("\\n")} tail-Pw77\nCERT="${cert("\n")}"\nPASS=hunter2`;
    const out = mask(text);
    for (const value of ["lead-Xk29", "mid-Zq81", "tail-Pw77", "MIIBszCCAVmgAwIBAgIUQ", "hunter2"]) expect(out).not.toContain(value);
    expect(out).toMatch(/\nCERT="SECRETGATE_[0-9a-f]{12}"\nPASS=SECRETGATE_[0-9a-f]{12}$/);
    expect(restorePlaceholders(out, vault).text).toBe(text);
  });
});

// Many shapes of credential files, with random values, under every prefix a
// tool puts before a line: no value survives, and restore gives the text back.
describe("sensitive mode: no value survives (property)", () => {
  // A small seeded generator: the same cases on every run.
  const rng = (seed: number) => () => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  const ALNUM = `${LETTERS}0123456789`;
  const SYMBOLS = "!@$%^&*()_+-=[]{}:;,.<>?/~|#";
  type Shape = (v: [string, string, string]) => string;
  const cert = (body: string, nl: string) => `-----BEGIN CERTIFICATE-----${nl}${body}${nl}-----END CERTIFICATE-----`;
  // [name, values' alphabet, shape]
  const SHAPES: Array<[string, string, Shape]> = [
    [".env", ALNUM + SYMBOLS, ([a]) => `DB_PASSWORD=${a}`],
    [".env export", ALNUM + SYMBOLS, ([a]) => `export API_KEY=${a}`],
    [".env spaced", ALNUM + SYMBOLS, ([a]) => `TOKEN = ${a}`],
    [".env double quotes", ALNUM + SYMBOLS, ([a, b]) => `A="${a}"\nB="${b}"`],
    [".env single quotes", ALNUM + SYMBOLS, ([a, b]) => `A='${a}'\nB='${b}'`],
    [".env inline comments", ALNUM + SYMBOLS, ([a, b, c]) => `APP_NAME="${a}" # display name\nAPP_ENV='${b}' # do not change\nSMTP_PASS="${c}"`],
    [".env multiline", ALNUM + SYMBOLS, ([a, b, c]) => `KEY="${a}\n${b}" # the key\nNEXT=${c}`],
    [".env comments", ALNUM + SYMBOLS, ([a, b, c]) => `# DB_PASSWORD=${a}\n#OLD="${b}"\n# old prod token ${c}`],
    ["YAML", ALNUM + SYMBOLS, ([a, b, c]) => `db:\n  password: ${a}\n  token: "${b}" # c\n  key: '${c}'`],
    ["YAML list", ALNUM + SYMBOLS, ([a, b]) => `passwords:\n  - ${a}\n  - "${b}"`],
    ["YAML flow", ALNUM, ([a, b]) => `keys: [${a}, ${b}]`],
    ["YAML block scalar", ALNUM + SYMBOLS, ([a, b, c]) => `smtp_password: |\n  ${a}\n  ${b}\nnext: ${c}`],
    ["JSON", ALNUM + SYMBOLS, ([a, b, c]) => `{\n  "password": "${a}",\n  "nested": {"token": "${b}"},\n  "list": ["${c}"]\n}`],
    ["JSON minified", ALNUM + SYMBOLS, ([a, b, c]) => `{"user":"${a}","pass":"${b}","keys":["${c}"]}`],
    ["JSON array", ALNUM + SYMBOLS, ([a, b]) => `["${a}", "${b}"]`],
    ["INI", ALNUM + SYMBOLS, ([a, b, c]) => `[default]\naws_access_key_id = ${a}\naws_secret_access_key=${b}\n; ${c}`],
    [".netrc", ALNUM + SYMBOLS, ([a, b, c]) => `machine api.example.com login ${a} password ${b}\nmachine other\n  login bob\n  password ${c}`],
    [
      ".npmrc",
      ALNUM + SYMBOLS,
      ([a, b, c]) => `registry=https://npm.corp.example/\n//npm.corp.example/:_password=${a}\n//localhost:4873/:_authToken="${b}"\n_auth=${c}`,
    ],
    [".git-credentials", ALNUM, ([a, b, c]) => `https://${a}@dev.azure.com/org\nhttps://bob:${b}@github.com\nhttps://${c}:x-oauth-basic@github.com`],
    [".pgpass", ALNUM + SYMBOLS, ([a, b]) => `db.example.com:5432:app:bob:${a}\n*:*:*:alice:${b}`],
    ["URLs", ALNUM, ([a, b]) => `https://hooks.example.com/incoming/${a}\n  - https://${b}@host/path`],
    ["bare values", ALNUM + SYMBOLS, ([a, b]) => `${a}\n${b}`],
    ["PEM in JSON", ALNUM, ([a, b, c]) => `{"client_secret":"${a}","private_key":"${cert(b, "\\n")}\\n","db_password":"${c}"}`],
    ["PEM in .env", ALNUM, ([a, b, c]) => `CERT="${cert(b, "\n")}"\nPASS=${a}\nlead-${c} ${cert(b, "\\n")}`],
  ];
  const PREFIXES: Array<[string, (n: number) => string]> = [
    ["none", () => ""],
    ["cat -n", (n) => `${String(n).padStart(6)}\t`],
    ["Read", (n) => `${String(n).padStart(6)}→`],
    ["grep -rn", (n) => `./config/.env:${n}:`],
    ["OpenCode", (n) => `${String(n).padStart(5, "0")}| `],
  ];

  it("masks every value of 600 generated files", () => {
    const next = rng(20261212);
    const value = (alphabet: string): string => {
      const length = 8 + Math.floor(next() * 17);
      let v = "";
      for (let i = 0; i < length; i++) v += alphabet[Math.floor(next() * alphabet.length)];
      // A digit makes it a value no comment reads as plain words.
      return `${v}${Math.floor(next() * 10)}`;
    };
    const failures: string[] = [];
    for (let i = 0; i < 600; i++) {
      const [shapeName, alphabet, shape] = SHAPES[i % SHAPES.length]!;
      const [prefixName, prefix] = PREFIXES[Math.floor(i / SHAPES.length) % PREFIXES.length]!;
      const values: [string, string, string] = [value(alphabet), value(alphabet), value(alphabet)];
      const text = shape(values)
        .split("\n")
        .map((line, n) => prefix(n + 1) + line)
        .join("\n");
      const out = i % 4 === 0 ? maskSensitiveText(text, vault, "test", {}, performance.now() + 5000)! : mask(text);
      const used = values.filter((v) => text.includes(v));
      const left = used.filter((v) => out.includes(v));
      if (left.length > 0 || restorePlaceholders(out, vault).text !== text)
        failures.push(`${shapeName} / ${prefixName}: ${JSON.stringify(text)} -> ${JSON.stringify(out)}`);
    }
    expect(failures).toEqual([]);
  }, 30_000);

  it("keeps the names of a compact JSON object, whatever its number of fields", () => {
    // With no space and four colons, it once passed for a .pgpass line, whose password is all that follows the fourth.
    const out = mask('{"user":"bob","pass":"Xk29fj!Q","host":"db1","port":5432,"tls":true,"name":"prod"}\n');
    expect(withoutPlaceholders(out)).not.toMatch(/bob|Xk29fj|db1|5432|prod/);
    expect(out.replaceAll(/SECRETGATE_[0-9a-f]{12}/g, "*")).toBe('{"user":"*","pass":"*","host":"*","port":*,"tls":*,"name":"*"}\n');
  });

  it("reads one long line in time that grows with its length", () => {
    // Names long enough to be looked at as tokens: each was compared with every value of the line.
    const line = (n: number): string => `{${Array.from({ length: n }, (_, i) => `"key${i}Abcdefgh12345678":${i}`).join(",")}}`;
    const [short, long] = [line(5000), line(40_000)];
    expect(sensitiveSpans(short).spans).toHaveLength(10_000);
    const base = medianCpuMs(() => sensitiveSpans(short), 5);
    expect(medianCpuMs(() => sensitiveSpans(long), 3)).toBeLessThan(Math.max(base, 5) * 8 * 4);
  });
});
