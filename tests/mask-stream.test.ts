import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { MASK_FAILED_NOTICE, MarkerFallbackVault, StreamMasker, UNRESTORABLE_MARKER, WITHHELD_STREAM_NOTICE } from "../src/mask-stream.js";
import { WINDOW_CHARS, WINDOW_OVERLAP } from "../src/redact.js";
import { Vault } from "../src/vault/vault.js";
import { FAKE } from "./fixtures/fake-tokens.js";

// The streaming masker behind `secretgate mask-stream`, in process.

const PAT = FAKE.githubPat;
const PLACEHOLDER = /SECRETGATE_[0-9a-f]{12,16}/g;

let home: string;
beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "secretgate-mask-stream-"));
  process.env.SECRETGATE_HOME = home;
});
afterEach(() => {
  delete process.env.SECRETGATE_HOME;
  rmSync(home, { recursive: true, force: true });
});

function masker(mode?: "rules" | "sensitive" | "withhold", vault: Vault = new Vault()) {
  let out = "";
  const m = new StreamMasker({ vault, source: "test", mode, write: (s) => (out += s) });
  return { m, out: () => out };
}

describe("StreamMasker", () => {
  it("masks a secret pushed in pieces", () => {
    const { m, out } = masker();
    m.push(`token ${PAT.slice(0, 10)}`);
    m.push(`${PAT.slice(10, 20)}`);
    m.push(`${PAT.slice(20)} end\n`);
    expect(out()).toBe("");
    m.flush();
    expect(out()).toMatch(/^token SECRETGATE_[0-9a-f]{12,16} end\n$/);
  });

  it("on a quiet pause writes complete lines only, keeping an unfinished one back", () => {
    const { m, out } = masker();
    m.push(`one\ntwo ${PAT.slice(0, 12)}`);
    m.flush(true);
    expect(out()).toBe("one\n");
    m.push(`${PAT.slice(12)}\n`);
    m.flush(true);
    expect(out()).toMatch(/^one\ntwo SECRETGATE_[0-9a-f]{12,16}\n$/);
  });

  it("writes a full window without waiting, never cutting a secret at its edge", () => {
    const { m, out } = masker();
    // The window is cut WINDOW_OVERLAP before its end: 10 characters into the secret here.
    const filler = "x".repeat(WINDOW_CHARS - 10);
    const tail = "y".repeat(WINDOW_OVERLAP - (PAT.length - 9));
    m.push(`${filler} ${PAT} `);
    m.push(tail);
    expect(out()).toBe(`${filler} `);
    m.flush();
    expect(out().match(PLACEHOLDER)).toHaveLength(1);
    expect(out().replace(PLACEHOLDER, "P")).toBe(`${filler} P ${tail}`);
  });

  // A PEM block longer than the lookback (an RSA-8192 key is about 6.4 KiB):
  // wherever the window falls in it, it is masked whole.
  const longKey = (() => {
    const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let seed = 11;
    let body = "";
    for (let i = 0; i < 6300; i++) {
      seed = (seed * 1103515245 + 12345) & 0x7fffffff;
      body += chars[seed % 64];
    }
    return `-----BEGIN PRIVATE KEY-----\n${body.match(/.{1,64}/g)!.join("\n")}\n-----END PRIVATE KEY-----`;
  })();
  const keyLine = longKey.split("\n")[30]!;

  it.each([6000, 4500, 3000, 1500, 500])("masks a key longer than the lookback, %i characters before the window's end", (before) => {
    const { m, out } = masker();
    const filler = "log line with nothing in it\n";
    const head = filler.repeat(Math.ceil((WINDOW_CHARS - before) / filler.length));
    for (const piece of [head, `${longKey}\n`, filler.repeat(3000)]) m.push(piece);
    m.flush(false, true);
    expect(out()).not.toContain(keyLine);
    expect(out()).toMatch(PLACEHOLDER);
  });

  it("holds an open key back on a quiet pause, until it closes", () => {
    const { m, out } = masker();
    const lines = longKey.split("\n");
    m.push(`${lines.slice(0, 20).join("\n")}\n`);
    m.flush(true);
    m.flush();
    expect(out()).not.toContain(lines[5]!);
    m.push(`${lines.slice(20).join("\n")}\n`);
    m.flush(true);
    expect(out()).not.toContain(keyLine);
    expect(out()).toMatch(PLACEHOLDER);
  });

  it("masks a later copy of a value found earlier, even without the context a rule needs", () => {
    const { m, out } = masker();
    m.push(`api_key = "${FAKE.genericSecret}"\n`);
    m.flush();
    m.push(`echoed: ${FAKE.genericSecret}\n`);
    m.flush();
    const [first, second] = out().match(PLACEHOLDER) ?? [];
    expect(first).toBeDefined();
    expect(second).toBe(first);
    expect(out()).not.toContain(FAKE.genericSecret);
  });

  it("masks every value in sensitive mode", () => {
    const { m, out } = masker("sensitive");
    m.push("DB_PASSWORD=postgres\nPORT=5432\n");
    m.flush();
    expect(out()).toMatch(/^DB_PASSWORD=SECRETGATE_[0-9a-f]{12,16}\nPORT=SECRETGATE_[0-9a-f]{12,16}\n$/);
  });

  it("withholds everything in withhold mode, with one notice", () => {
    const { m, out } = masker("withhold");
    m.push(`a ${PAT}\n`);
    m.flush();
    m.push("b\n");
    m.flush();
    expect(out()).toBe(WITHHELD_STREAM_NOTICE);
  });

  it("withholds the rest, never the raw text, once masking fails", () => {
    const broken = new Vault();
    broken.recordSecrets = () => {
      throw new Error("boom");
    };
    const { m, out } = masker("rules", broken);
    m.push("clean line\n");
    m.flush();
    m.push(`a ${PAT}\n`);
    m.flush();
    m.push(`b ${PAT}\n`);
    m.flush();
    expect(out()).toBe(`clean line\n${MASK_FAILED_NOTICE}`);
  });

  it("masks with a fixed marker when the vault cannot be written (a read-only sandbox)", () => {
    const file = join(home, "not-a-directory");
    writeFileSync(file, "");
    const { m, out } = masker("rules", new MarkerFallbackVault(join(file, "vault")));
    m.push(`a ${PAT}\n`);
    m.flush();
    expect(out()).toBe(`a ${UNRESTORABLE_MARKER}\n`);
  });
});
