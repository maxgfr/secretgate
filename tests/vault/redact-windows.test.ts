import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  detectWindows,
  isBinaryText,
  maskSensitiveText,
  maskSensitiveValues,
  redactTextWindowed,
  restorePlaceholders,
  WINDOW_CHARS,
} from "../../src/redact.js";
import { Vault } from "../../src/vault/vault.js";
import { FAKE } from "../fixtures/fake-tokens.js";
import { withoutPlaceholders } from "../placeholders.js";

let home: string;
let vault: Vault;

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "secretgate-windows-"));
  vault = new Vault(home);
});

afterEach(() => {
  rmSync(home, { recursive: true, force: true });
});

const later = () => performance.now() + 60_000;

describe("detectWindows", () => {
  it("finds a secret cut by a window's edge, whole, in the next window", () => {
    // One long line (no line break to cut at): the token straddles the first window's end.
    const text = `${"a".repeat(WINDOW_CHARS - 10)} ${FAKE.githubPat} ${"b".repeat(WINDOW_CHARS)}`;
    const d = detectWindows(text, {}, later());
    expect(d.safeEnd).toBe(text.length);
    expect(d.findings.some((f) => text.slice(f.start, f.end) === FAKE.githubPat)).toBe(true);
  });

  it("finds a PEM key that spans a window's edge", () => {
    const text = `${"filler line\n".repeat(Math.ceil((WINDOW_CHARS - 40) / 12))}${FAKE.privateKey}\n${"tail\n".repeat(100)}`;
    const d = detectWindows(text, {}, later());
    expect(d.findings.some((f) => f.ruleId === "private-key")).toBe(true);
  });

  it("past the deadline, nothing counts as scanned", () => {
    const d = detectWindows(`${FAKE.githubPat}\n${"x".repeat(WINDOW_CHARS * 2)}`, {}, performance.now() - 1);
    expect(d).toEqual({ findings: [], safeEnd: 0 });
  });
});

describe("redactTextWindowed", () => {
  it("redacts every secret of a text longer than a window, and they restore", () => {
    const text = `${FAKE.githubPat}\n${"lorem ipsum\n".repeat(20_000)}${FAKE.awsKeyId}\n`;
    const r = redactTextWindowed(text, vault, "test", {}, later());
    expect(r.withheld).toBe(false);
    expect(r.text).not.toContain(FAKE.githubPat);
    expect(r.text).not.toContain(FAKE.awsKeyId);
    expect(restorePlaceholders(r.text, vault).text).toBe(text);
  });

  it("settles on one long line, wherever a window's edge falls in its placeholders", () => {
    // Minified JSON: the placeholders of a first round stand under names a rule trusts, and an edge cuts one of them.
    const pad = (i: number): string => ((i * 2654435761) % 2 ** 32).toString(36);
    const text = `{${Array.from({ length: 5000 }, (_, i) => `"key${i}":"val-${pad(i)}x${i}-Abcdefgh12345678"`).join(",")}}`;
    for (const lead of [0, 7, 14, 21, 28]) {
      const shifted = `${" ".repeat(lead)}${text}`;
      const r = redactTextWindowed(shifted, vault, "test", {}, later());
      expect(r.withheld).toBe(false);
      expect(detectWindows(r.text, {}, later()).findings).toEqual([]);
      expect(restorePlaceholders(r.text, vault).text).toBe(shifted);
    }
    expect(vault.secrets().filter(({ secret }) => secret.includes("SECRETGATE"))).toEqual([]);
  }, 60_000);

  it("past the deadline, keeps nothing it could not scan", () => {
    const r = redactTextWindowed(`${FAKE.githubPat}\n${"x".repeat(WINDOW_CHARS * 3)}`, vault, "test", {}, performance.now() - 1);
    expect(r).toMatchObject({ text: "", withheld: true });
  });
});

describe("sensitive mode", () => {
  it("masks every assignment value, whether or not a rule fires", () => {
    const env = ["# local settings", "DB_PASSWORD=postgres", "export API_URL='https://api.internal'", "PORT=5432", "EMPTY=", ""].join("\n");
    const out = maskSensitiveValues(env, vault, "test")!;
    expect(out).toContain("# local settings");
    expect(out).not.toContain("postgres");
    expect(out).not.toContain("https://api.internal");
    expect(withoutPlaceholders(out)).not.toContain("5432");
    expect(out).toMatch(/^DB_PASSWORD=SECRETGATE_[0-9a-f]{12,16}$/m);
    expect(out).toMatch(/^export API_URL='SECRETGATE_[0-9a-f]{12,16}'$/m);
    expect(out).toContain("EMPTY=");
    expect(restorePlaceholders(out, vault).text).toBe(env);
  });

  it("masks YAML and JSON values, keeping the keys", () => {
    const yaml = "db:\n  user: admin\n  password: hunter2\n- token: xyz\n";
    const y = maskSensitiveValues(yaml, vault, "test")!;
    expect(y).toContain("db:\n");
    expect(y).not.toMatch(/admin|hunter2|xyz/);
    const json = '{"user": "admin", "nested": {"secret": "s3cr3t"}, "port": 5432}';
    const j = maskSensitiveValues(json, vault, "test")!;
    expect(j).toContain('"user": "SECRETGATE_');
    expect(j).not.toMatch(/admin|s3cr3t/);
  });

  it("masks a PEM block and a high-entropy token as wholes", () => {
    const text = `${FAKE.privateKey}\nsome words here\n${FAKE.genericSecret}\n`;
    const out = maskSensitiveValues(text, vault, "test")!;
    expect(out).not.toContain("PRIVATE KEY");
    expect(out).not.toContain(FAKE.genericSecret);
    // A line it does not understand is masked whole (fail safe).
    expect(out).not.toContain("some words here");
    expect(restorePlaceholders(out, vault).text).toBe(text);
  });

  it("leaves placeholders alone and withholds what is not text", () => {
    const placeholder = vault.recordSecret(FAKE.githubPat, "github-pat", "test");
    expect(maskSensitiveValues(`TOKEN=${placeholder}`, vault, "test")).toBe(`TOKEN=${placeholder}`);
    expect(isBinaryText("ELF\u0000\u0001\u0002")).toBe(true);
    expect(maskSensitiveValues("ELF\u0000\u0001\u0002", vault, "test")).toBeUndefined();
  });

  it("runs the rules first", () => {
    const out = maskSensitiveText(`note ${FAKE.githubPat}`, vault, "test", {}, performance.now() + 5000)!;
    expect(out).not.toContain(FAKE.githubPat);
  });
});

// A PEM block longer than the windows' overlap (an RSA-8192 key is about
// 6.4 KiB): wherever the window edge falls in it, it is whole in one window.
describe("a key longer than the overlap", () => {
  const body = (n: number): string => {
    const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let seed = 7;
    let s = "";
    for (let i = 0; i < n; i++) {
      seed = (seed * 1103515245 + 12345) & 0x7fffffff;
      s += chars[seed % 64];
    }
    return s.match(/.{1,64}/g)!.join("\n");
  };
  const key = `-----BEGIN PRIVATE KEY-----\n${body(6300)}\n-----END PRIVATE KEY-----`;
  const keyLine = key.split("\n")[20]!;

  it.each([5000, 4500, 3000, 1000, 200])("is caught %i characters before the first window ends", (before) => {
    const filler = "log line with nothing in it\n";
    const head = filler.repeat(Math.ceil((WINDOW_CHARS - before) / filler.length));
    const text = `${head}${key}\n${filler.repeat(4000)}`;
    const r = redactTextWindowed(text, vault, "test", {}, later());
    expect(r.withheld).toBe(false);
    expect(r.findings.length).toBeGreaterThan(0);
    expect(r.text).not.toContain(keyLine);
  });
});
