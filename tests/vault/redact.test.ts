import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { scan } from "../../src/engine/scanner.js";
import { expandCopies, knownSensitiveValues, RedactionUnsettledError, redactText, restorePlaceholders, searchedEverywhere } from "../../src/redact.js";
import { placeholderFor } from "../../src/vault/placeholder.js";
import { Vault } from "../../src/vault/vault.js";
import { FAKE } from "../fixtures/fake-tokens.js";
import { cpuMs, medianCpuMs } from "../timing.js";

let home: string;
let vault: Vault;

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "secretgate-redact-"));
  vault = new Vault(home);
});

afterEach(() => {
  rmSync(home, { recursive: true, force: true });
});

describe("redactText", () => {
  it("replaces each secret with a stable placeholder and keeps the rest intact", () => {
    const text = `before\nkey: ${FAKE.awsKeyId}\nafter`;
    const r = redactText(text, vault, "test");
    expect(r.text).not.toContain(FAKE.awsKeyId);
    expect(r.text).toMatch(/key: SECRETGATE_[0-9a-f]{12,16}/);
    expect(r.text.startsWith("before\n")).toBe(true);
    expect(r.text.endsWith("\nafter")).toBe(true);
    expect(r.findings).toHaveLength(1);
  });

  it("uses the SAME placeholder for the same secret appearing twice", () => {
    const r = redactText(`a=${FAKE.githubPat}\nb=${FAKE.githubPat}`, vault, "test");
    const found = r.text.match(/SECRETGATE_[0-9a-f]{12,16}/g)!;
    expect(found).toHaveLength(2);
    expect(found[0]).toBe(found[1]);
  });

  it("handles multiple distinct secrets with offset-safe replacement", () => {
    const text = `x=${FAKE.awsKeyId} then y=${FAKE.githubPat} end`;
    const r = redactText(text, vault, "test");
    expect(r.text).not.toContain(FAKE.awsKeyId);
    expect(r.text).not.toContain(FAKE.githubPat);
    expect(r.text.endsWith(" end")).toBe(true);
    expect(new Set(r.text.match(/SECRETGATE_[0-9a-f]{12,16}/g)).size).toBe(2);
  });

  it("leaves no part of a flagged value behind when a vendor token sits inside it", () => {
    const rest = "wJalrXUtnFEMI" + "K7MDENGbPxRfiCY" + "zQ9kT4mB2x";
    const r = redactText(`api_key = "${FAKE.awsKeyId}:${rest}"`, vault, "test");
    expect(r.text).not.toContain(rest);
    expect(r.text).not.toContain(FAKE.awsKeyId);
    expect(restorePlaceholders(r.text, vault).text).toBe(`api_key = "${FAKE.awsKeyId}:${rest}"`);
  });

  // A wider rule often captures a stray character around a token (the dot that
  // ends a sentence). Once the token is a placeholder, that rule saw
  // `SECRETGATE_….` as a new secret: the redacted text was flagged again.
  it("is stable: redacted text holds nothing to redact", () => {
    for (const text of [
      `token: ${FAKE.githubPat}.`,
      `TOKEN=${FAKE.githubPat}.\n`,
      `api_key = "x-${FAKE.githubPat}"`,
      `password = "ab:${FAKE.awsKeyId}"`,
      `secret = "${FAKE.awsKeyId}!"`,
      `key=${FAKE.awsKeyId}=`,
      `auth_token = '${FAKE.slackBotToken}.x'`,
      `secret_key = ${FAKE.groqKey}__`,
    ]) {
      const once = redactText(text, vault, "test");
      expect(once.findings.length, text).toBeGreaterThan(0);
      const twice = redactText(once.text, vault, "test");
      expect(twice.findings, once.text).toEqual([]);
      expect(restorePlaceholders(once.text, vault).text).toBe(text);
    }
  });

  // What the model receives is scanned again by the hook that runs before the
  // next request. Whatever redactText returns must hold nothing it would flag.
  it("returns a fixed point: its own output holds no finding", () => {
    const random = FAKE.genericSecret;
    for (const text of [
      `${FAKE.githubPat}: ${random}`,
      `${FAKE.githubPat}=${random}`,
      `${FAKE.awsKeyId},${random}`,
      `id,key\n1,${FAKE.githubPat} ${random}`,
      `pushed with ${FAKE.githubPat}: build-2026.11.14-r7xQ`,
      `${FAKE.awsKeyId},${"wJalrXUtnFEMI" + "/K7MDENG/" + "bPxRfiCYzQ9kT4mB2x"},${random}`,
      `auth_token = "${FAKE.githubPat}:1234"`,
      `{"a":"${FAKE.githubPat}","b":"${random}"}`,
      `url: https://svc:${random}@host/x, token: ${FAKE.githubPat}.`,
    ]) {
      const once = redactText(text, vault, "test");
      expect(redactText(once.text, vault, "test").findings, once.text).toEqual([]);
      expect(restorePlaceholders(once.text, vault).text, text).toBe(text);
    }
  });

  // The name in front of a value is read to decide about it. Once the token
  // before that name is a placeholder, the placeholder's text ("SECRET…") must
  // not read as part of the name: here it used to cancel an exemption one
  // value per round, and the rounds ran out with values left.
  it("settles when names and values follow a token, however many", () => {
    const value = (i: number) => `Zx9kLm2Qw8rT5yUq${i}Pk3Rt7`;
    for (const name of ["cache_key", "public_key", "pubkey", "fingerprint", "api_key"]) {
      const text = `auth=${FAKE.githubPat} ${[1, 2, 3, 4, 5, 6].map((i) => `${name}=${value(i)}`).join(" ")}`;
      const once = redactText(text, vault, "test");
      expect(redactText(once.text, vault, "test").findings, once.text).toEqual([]);
      // The verdict on each value is the one it gets with no token in front.
      const alone = redactText(`${name}=${value(1)}`, vault, "test").findings.length > 0;
      expect(once.text.includes(value(6)), name).toBe(!alone);
    }
    // The spelling upstream's own allowlist does not cover: the exemption is
    // secretgate's, and it read the placeholder as a word of the name.
    const spaced = `${FAKE.githubPat} public key: ${value(1)}\n${FAKE.githubPat} Public key: ${value(2)}`;
    const once = redactText(spaced, vault, "test");
    expect(redactText(once.text, vault, "test").findings, once.text).toEqual([]);
    expect(once.text).toContain(value(2));
  });

  // Tokens, names, separators and placeholders (real, forged, long) in random
  // order: whatever redactText returns holds nothing a second scan flags, and
  // restores to what the input restores to.
  it("returns a fixed point over generated mixes", () => {
    const awsSecret = "wJalrXUtnFEMI" + "/K7MDENG/" + "bPxRfiCYzQ9kT4mB2x";
    const tokens = [FAKE.githubPat, FAKE.awsKeyId, FAKE.slackBotToken, FAKE.genericSecret, awsSecret, FAKE.groqKey, "Zx9kLm2Qw8rT5yU", FAKE.visaPan];
    const names = [
      "password",
      "pwd",
      "api_key",
      "token",
      "secret",
      "auth",
      "cache_key",
      "public_key",
      "public key",
      "pubkey",
      "fingerprint",
      "stripe_publishable_key",
      "id",
      "AWS",
    ];
    const separators = [":", "=", ",", " ", " ", '"', "'", "\n", "\r\n", ".", "-", "_", "/", "@", "://", "!", ": ", " = ", "; "];
    const placeholders = [vault.recordSecret("Pq7Lm2Zx9kRt5Wv8", "test", "mix"), "SECRETGATE_" + "0123456789ab", "SECRETGATE_" + "0123456789abcdef"];
    const words = ["postgres", "admin", "é", "x", "cafe", "12", "abc", "pk_live_", "Bearer", "3f786850e387550fdab836ed7e6dc881de23001b"];
    const parts = [...tokens, ...tokens, ...names, ...names, ...separators, ...separators, ...placeholders, ...words];
    let seed = 20261114;
    const next = (n: number) => {
      seed = (seed * 1103515245 + 12345) & 0x7fffffff;
      return seed % n;
    };
    for (let i = 0; i < 4000; i++) {
      let text = "";
      for (let k = 2 + next(9); k > 0; k--) text += parts[next(parts.length)];
      const once = redactText(text, vault, "mix");
      const again = scan(once.text, { pragmas: false });
      expect(
        again.map((f) => `${f.ruleId}:${f.secret}`),
        JSON.stringify(text),
      ).toEqual([]);
      expect(restorePlaceholders(once.text, vault).text, JSON.stringify(text)).toBe(restorePlaceholders(text, vault).text);
    }
  }, 30_000); // 4,000 cases each decrypt the vault, including on Node 20 with coverage.

  // If the rounds ever run out with something left, the text is not clean and
  // must not be returned as if it were: the caller fails closed.
  it("throws rather than return text it could not settle", () => {
    let n = 0;
    const neverClean = {
      recordSecrets: (items: unknown[]) => items.map(() => `ghp_${"aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0dF6h".slice(0, 34)}${String(n++).padStart(2, "0")}`),
    } as unknown as Vault;
    expect(() => redactText(`token: ${FAKE.githubPat}`, neverClean, "test")).toThrow(RedactionUnsettledError);
  });

  it("still redacts what is added around a placeholder", () => {
    const first = redactText(`key: ${FAKE.awsKeyId}`, vault, "test").text.slice("key: ".length);
    const composed = `password = "${first}:Zx9kLm2Qw8rT5yU"`;
    const r = redactText(composed, vault, "test");
    expect(r.text).not.toContain("Zx9kLm2Qw8rT5yU");
    // The placeholder of a value that held a placeholder leads back to the real thing.
    expect(restorePlaceholders(r.text, vault).text).toBe(`password = "${FAKE.awsKeyId}:Zx9kLm2Qw8rT5yU"`);
  });

  it("returns the text unchanged when nothing is found", () => {
    const r = redactText("nothing to see here", vault, "test");
    expect(r.text).toBe("nothing to see here");
    expect(r.findings).toEqual([]);
  });
});

describe("restorePlaceholders", () => {
  it("substitutes known placeholders back to the real value", () => {
    const r = redactText(`key=${FAKE.awsKeyId}`, vault, "test");
    const placeholder = r.text.match(/SECRETGATE_[0-9a-f]{12,16}/)![0];
    const restored = restorePlaceholders(`export AWS_KEY=${placeholder} # from agent`, vault);
    expect(restored.text).toBe(`export AWS_KEY=${FAKE.awsKeyId} # from agent`);
    expect(restored.restored).toBe(1);
  });

  it("leaves unknown placeholders untouched", () => {
    const restored = restorePlaceholders("value=SECRETGATE_deadbeef1234", vault);
    expect(restored.text).toBe("value=SECRETGATE_deadbeef1234");
    expect(restored.restored).toBe(0);
  });

  it("is idempotent: redacting already-redacted text finds nothing (placeholders are not secrets)", () => {
    const once = redactText(`CI_TOKEN=${FAKE.githubPat}`, vault, "test");
    expect(once.replaced).toHaveLength(1);
    // the redacted text (containing a placeholder in assignment context) must
    // NOT be flagged again — otherwise a resent redacted prompt would re-block
    const twice = redactText(once.text, vault, "test");
    expect(twice.findings).toEqual([]);
    expect(twice.text).toBe(once.text);
  });
});

describe("redaction at volume", () => {
  const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  const token = (i: number): string => {
    let s = "";
    let x = i * 7919 + 97;
    for (let k = 0; k < 36; k++) {
      x = (x * 1103515245 + 12345) & 0x7fffffff;
      s += ALNUM[x % ALNUM.length];
    }
    return `ghp${"_"}${s}`;
  };

  it("redacts 3000 distinct secrets in one text in time linear in their number", () => {
    // The reference: 300 other secrets into a vault of their own, on this
    // runner. Linear, 3000 take 5 to 10 times as long (measured: 6 to 7, with
    // or without coverage); per-secret work over all the others, 100 times.
    let run = 0;
    let other!: Vault;
    const reference = medianCpuMs(
      () => redactText(Array.from({ length: 300 }, (_, i) => `T${i}=${token(1_000_000 + run * 300 + i)}`).join("\n"), other, "bulk"),
      5,
      () => {
        other = new Vault(join(home, `reference-${++run}`));
      },
    );
    const secrets = Array.from({ length: 3000 }, (_, i) => token(i));
    const text = secrets.map((s, i) => `T${i}=${s}`).join("\n");
    let r!: ReturnType<typeof redactText>;
    const ms = cpuMs(() => {
      r = redactText(text, vault, "bulk");
    });
    expect(ms, `reference ${reference.toFixed(1)} ms`).toBeLessThanOrEqual(30 * reference + 50);
    expect(r.replaced).toHaveLength(3000);
    for (const s of secrets.slice(0, 50)) expect(r.text).not.toContain(s);
    expect(restorePlaceholders(r.text, vault).text).toBe(text);
  });

  it("gives each secret the same placeholder as one-at-a-time recording", () => {
    const otherHome = mkdtempSync(join(tmpdir(), "secretgate-redact-b-"));
    try {
      const secrets = [FAKE.githubPat, FAKE.awsKeyId];
      const bulk = redactText(secrets.join("\n"), vault, "bulk").replaced.map((r) => r.placeholder);
      writeFileSync(join(otherHome, "salt"), readFileSync(join(home, "salt"), "utf8"));
      const other = new Vault(otherHome);
      expect(secrets.map((s) => other.recordSecret(s, "x", "one"))).toEqual(bulk);
    } finally {
      rmSync(otherHome, { recursive: true, force: true });
    }
  });
});

describe("restorePlaceholders next to hex characters", () => {
  it.each(["cafe", "0", "beef42", "0123456789abcdef"])("restores a placeholder followed by %j", (suffix) => {
    const { text } = redactText(`k: ${FAKE.githubPat}`, vault, "test");
    const placeholder = /SECRETGATE_[0-9a-f]+/.exec(text)![0];
    expect(restorePlaceholders(`${placeholder}${suffix}`, vault).text).toBe(`${FAKE.githubPat}${suffix}`);
  });

  it("restores a 16-hex placeholder (collision form) even when followed by hex", () => {
    // Occupy the secret's 12-hex slot with another value so it is recorded under 16.
    vault.recordSecret("seed-value-1", "x", "t");
    const salt = readFileSync(join(home, "salt"), "utf8");
    const short = placeholderFor(FAKE.githubPat, salt, 12);
    const file = { version: 1, entries: {} as Record<string, { secret: string; ruleId: string; firstSeen: string; sources: string[] }> };
    file.entries[short] = { secret: "occupant", ruleId: "x", firstSeen: "", sources: [] };
    writeFileSync(join(home, "vault.json"), JSON.stringify(file));
    const long = vault.recordSecret(FAKE.githubPat, "x", "t");
    expect(long).toBe(placeholderFor(FAKE.githubPat, salt, 16));
    expect(restorePlaceholders(`${long}ff`, vault).text).toBe(`${FAKE.githubPat}ff`);
    expect(restorePlaceholders(`${short}ff`, vault).text).toBe("occupantff");
  });

  it("leaves unknown placeholders untouched", () => {
    expect(restorePlaceholders("SECRETGATE_0123456789abcdef00", vault).text).toBe("SECRETGATE_0123456789abcdef00");
  });
});

it("expands short punctuation-trimmed copies only at token boundaries", () => {
  const secret = "abc123!";
  const seed = { secret, start: 0, end: secret.length, match: secret, ruleId: "test", line: 0, entropy: 4 };
  const text = "abc123! (abc123) Xabc123 abc123X abc123_ SECRETGATE_abc123def456";
  const found = expandCopies(text, [seed]);
  expect(found.map((f) => text.slice(f.start, f.end))).toEqual([secret, "abc123"]);
});

// The same shapes at a tenth of the size are each test's reference, on this
// runner. Linear, the full size takes 3 to 10 times as long (measured: 3 to 5
// for distinct values, 4 to 9 for a shared prefix, with or without coverage);
// a search over all the values at each one, 100 times. Both sides are medians:
// at a few ms, the reference cannot absorb a collection in a single run.
const distinctValues = (n: number) => {
  const values = Array.from({ length: n }, (_, i) => "value" + i.toString(36).padStart(6, "0"));
  const text = values.map((value) => value + " " + "padding ".repeat(10)).join("\n");
  let start = 0;
  const seeds = values.map((secret) => {
    const f = { secret, start, end: start + secret.length, match: secret, ruleId: "test", line: 0, entropy: 4 };
    start += secret.length + 82;
    return f;
  });
  return { text, seeds };
};
const sharedPrefix = (n: number) => {
  const values = Array.from({ length: n }, (_, i) => "value" + i.toString(36).padStart(6, "0"));
  const text = Array(17).fill(values.join("\n")).join("\n");
  let start = 0;
  const seeds = values.map((secret) => {
    const f = { secret, start, end: start + secret.length, match: secret, ruleId: "test", line: 0, entropy: 4 };
    start += secret.length + 1;
    return f;
  });
  return { values, text, seeds };
};

it("expands 10k distinct findings in about 1 MB in time linear in their number", () => {
  const small = distinctValues(1000);
  const reference = medianCpuMs(() => expandCopies(small.text, small.seeds));
  const { text, seeds } = distinctValues(10000);
  let found: ReturnType<typeof expandCopies> = [];
  const ms = medianCpuMs(() => {
    found = expandCopies(text, seeds);
  }, 3);
  expect(found).toHaveLength(10000);
  expect(ms, `reference ${reference.toFixed(1)} ms`).toBeLessThanOrEqual(30 * reference + 50);
});

it("expands 5k values sharing one prefix, copied 16 times, in time linear in their number", () => {
  // Every value starts with "value0": a search that walks all values under a
  // prefix at each position is quadratic here, and hit the 5 s deadline.
  const small = sharedPrefix(500);
  const reference = medianCpuMs(() => expandCopies(small.text, small.seeds));
  const { values, text, seeds } = sharedPrefix(5000);
  let found: ReturnType<typeof expandCopies> = [];
  const ms = medianCpuMs(() => {
    found = expandCopies(text, seeds);
  }, 3);
  expect(ms, `reference ${reference.toFixed(1)} ms`).toBeLessThanOrEqual(30 * reference + 50);
  expect(found).toHaveLength(85000);
  expect(found.every((f) => text.slice(f.start, f.end) === f.secret)).toBe(true);
  expect(found.at(-1)).toMatchObject({ secret: values.at(-1), line: 84999 });
});

describe("expandCopies against a reference", () => {
  type F = { secret: string; start: number; end: number; match: string; ruleId: string; line: number; entropy: number };
  const word = (c: string | undefined) => c !== undefined && /[A-Za-z0-9_]/.test(c);

  // Obviously correct, and slow: at each position, the longest value that
  // matches there, is bounded by non-identifier characters, and overlaps no
  // finding or placeholder is a copy; the scan resumes after it.
  function reference(text: string, detected: F[], seeds: F[] = detected): F[] {
    const values = new Map<string, F>();
    for (const f of seeds)
      for (const v of [f.secret, f.secret.replace(/[.,;:!?]+$/, "")]) if (v.length >= 6 && !values.has(v)) values.set(v, { ...f, secret: v });
    const ordered = [...detected].sort((a, b) => a.start - b.start);
    if (!values.size) return ordered;
    const spans = [...ordered, ...Array.from(text.matchAll(/SECRETGATE_[0-9a-f]{12,16}/g), (m) => ({ start: m.index, end: m.index + m[0].length }))];
    const byLength = [...values.values()].sort((a, b) => b.secret.length - a.secret.length);
    const added: F[] = [];
    for (let at = 0; at < text.length; at++) {
      if (word(text[at - 1])) continue;
      for (const f of byLength) {
        const end = at + f.secret.length;
        if (!text.startsWith(f.secret, at) || word(text[end]) || spans.some((s) => s.start < end && at < s.end)) continue;
        added.push({ ...f, start: at, end, line: text.slice(0, at).split("\n").length - 1, match: f.secret });
        at = end - 1;
        break;
      }
    }
    return [...ordered, ...added].sort((a, b) => a.start - b.start);
  }

  // mulberry32: a fixed seed keeps every run on the same cases.
  function rng(seed: number) {
    return () => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  it("agrees on random texts with shared prefixes, nested values, placeholders and boundaries", () => {
    const random = rng(0x5ec2e7);
    const int = (n: number) => Math.floor(random() * n);
    const pick = <T>(xs: readonly T[]): T => xs[int(xs.length)]!;
    const separators = ["/", " ", "\n", "-", ".", "=", ":", "!", '"', "\t", ""];
    let copies = 0;
    for (let n = 0; n < 3000; n++) {
      // Few letters, so values share prefixes and some are prefixes of others;
      // a value can start and end outside [A-Za-z0-9_], so copies can abut,
      // and can start with a newline, which a copy's line must not count.
      const stems = ["abcdef", "abcdeg", "value0", "SECRETGATE_", "x_1234", "-.key9", "\nkey_9"];
      const placeholder = () => `SECRETGATE_${Array.from({ length: 12 + int(5) }, () => pick([..."0123456789abcdef"])).join("")}`;
      const values = Array.from({ length: 1 + int(6) }, () => {
        let v = pick(stems).slice(0, 3 + int(9));
        for (let k = int(6); k > 0; k--) v += pick(["a", "b", "1", "_", "f", "0"]);
        return v + (int(4) === 0 ? pick([".", "!", ",", "-", "/"]) : "");
      });
      for (let k = int(3); k > 0; k--) {
        const base = pick(values);
        values.push(base + pick(["a", "1", "_", ".", "-"]).repeat(1 + int(3)));
      }
      const pieces: string[] = [];
      const detected: F[] = [];
      let length = 0;
      for (let k = 2 + int(14); k > 0; k--) {
        const roll = int(10);
        let piece: string;
        if (roll < 5) piece = pick(values);
        // A finding that holds a placeholder: the spans to skip then nest.
        else if (roll < 6) piece = placeholder() + pick(separators) + pick(values);
        else if (roll < 7) piece = placeholder();
        else if (roll < 8) piece = pick(values).slice(0, 2 + int(10));
        else piece = pick(["X", "_", "9", "ab", "a1"]);
        const sep = pick(separators);
        if ((roll < 5 && int(3) === 0) || roll === 5) {
          const start = length + sep.length;
          detected.push({ secret: piece, start, end: start + piece.length, match: piece, ruleId: `r${k}`, line: 0, entropy: k });
        }
        pieces.push(sep, piece);
        length += sep.length + piece.length;
      }
      if (int(2) === 0) pieces.push(pick(separators));
      const text = pieces.join("");
      // Sometimes the values come from elsewhere (as a reason is redacted with
      // the whole prompt's findings), sometimes from the findings themselves.
      const seeds =
        int(3) === 0 ? values.map((secret, i) => ({ secret, start: 0, end: secret.length, match: secret, ruleId: `s${i}`, line: 0, entropy: i })) : detected;
      const expected = reference(text, detected, seeds);
      expect(expandCopies(text, detected, seeds), JSON.stringify({ text, detected, seeds })).toEqual(expected);
      copies += expected.length - detected.length;
    }
    // The cases do exercise copies, not only empty results.
    expect(copies).toBeGreaterThan(3000);
  });
});

it("does not expand a detected value over an existing placeholder span", () => {
  const secret = "SECRETGATE_" + "abcdef123456";
  const seed = { secret, start: 0, end: secret.length, match: secret, ruleId: "test", line: 0, entropy: 4 };
  expect(expandCopies(secret + " " + secret, [seed])).toEqual([seed]);
});

it("treats every non-identifier character as a copy boundary", () => {
  const secret = "abc123xyz";
  const seed = { secret, start: 0, end: secret.length, match: secret, ruleId: "test", line: 0, entropy: 4 };
  const text = [secret, ...["/", "-", "+", "=", "."].map((c) => c + secret + c), "X" + secret, secret + "_"].join(" ");
  expect(expandCopies(text, [seed]).map((f) => f.secret)).toEqual(Array(6).fill(secret));
});

describe("ordinary values of a sensitive file", () => {
  const everywhere = (secret: string) => searchedEverywhere({ secret, ruleId: "sensitive-file", restored: false });

  it("are words, names, dates, paths and addresses made of words", () => {
    const plain = [
      ..."production PRODUCTION sessionId MyApp HTTPServer OpenAIChatApp WebFetch tool_result LOG_LEVEL text/plain owner/repo user.name".split(" "),
      ..."2026-01-01 v20.11.0 eu-west-1 gpt-4o-mini gpt-4o-2024-08-06 claude-opus-4-5-20251101 meta-llama-3-70b-instruct".split(" "),
      ..."/work/acme/storefront /Users/jdoe42/Code/MyApp2/src /opt/python3.12/lib/x86_64 ~/Documents/Code/my-app ./dist/index.js ../shared/config.yaml".split(
        " ",
      ),
      ..."http://localhost:3000 https://api.example.com/v1/users https://github.com/owner/repo.git".split(" "),
      "/home/zo\u00e9/Projets/caf\u00e9",
      "~/Library/Application Support/Code",
    ];
    expect(plain.filter(everywhere)).toEqual([]);
  });

  // Only a known model family's name may end on a release date.
  it("are not words and a date, unless they name a model", () => {
    const passwords = [
      ..."tiger-maple-2020-11-01 horse-key-2025-06-06 rain-5-anna-2023-05-12 maple-v2-20200125 river.admin-2023-01-01 anna-2024-05-12".split(" "),
      ..."claude-maple-2024-05-12 gpt-anna-20240512 mini-claude-2024-05-12 claudette-2024-05-12 maple-gpt-4-2024-05-12".split(" "),
    ];
    const models = [
      ..."claude-opus-4-5-20251101 claude-3-5-sonnet-20241022 gpt-4o-2024-08-06 gpt-4o-mini-2024-07-18 gpt-4.1-nano-2025-04-14".split(" "),
      ..."gpt-4o-mini-search-preview-2025-03-11 o3-mini-2025-01-31 o3-deep-research-2025-06-26 qwen-plus-2025-01-25".split(" "),
    ];
    expect(passwords.filter((p) => !everywhere(p))).toEqual([]);
    expect(models.filter(everywhere)).toEqual([]);
    vault.recordSecrets([...passwords, ...models].map((secret) => ({ secret, ruleId: "sensitive-file", source: "test" })));
    expect(new Set(knownSensitiveValues(vault).map((k) => k.secret))).toEqual(new Set(passwords));
  });

  it("are never a key, whatever it starts with and wherever it stands", () => {
    let seed = 7;
    const pick = (n: number, set: string) =>
      Array.from({ length: n }, () => {
        seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff;
        return set[Math.floor((seed / 0x80000000) * set.length)];
      }).join("");
    const lower = "abcdefghijklmnopqrstuvwxyz";
    const digits = "0123456789";
    const upper = lower.toUpperCase();
    const hex = `${digits}abcdef`;
    const word = upper + lower + digits;
    const base64 = `${word}+/`;
    const keys: Record<string, () => string> = {
      "aws key id": () => `AK${"IA"}${pick(16, `${upper}234567`)}`,
      "aws secret": () => pick(40, base64),
      "aws secret after a slash": () => `/${pick(39, base64)}`,
      "short base64 after a slash": () => `/${pick(22, base64)}=`,
      "after ~/": () => `~/${pick(32, word)}`,
      "after ./": () => `./${pick(32, word)}`,
      "after ../": () => `../${pick(32, base64)}`,
      github: () => `gh${"p_"}${pick(36, word)}`,
      stripe: () => `sk${"_live_"}${pick(24, word)}`,
      npm: () => `np${"m_"}${pick(36, word)}`,
      "hugging face": () => `h${"f_"}${pick(34, upper + lower)}`,
      gitlab: () => `gl${"pat-"}${pick(20, `${word}_-`)}`,
      sendgrid: () => `S${"G."}${pick(22, word)}.${pick(43, word)}`,
      slack: () => `xo${"xb-"}${pick(12, digits)}-${pick(24, word)}`,
      pulumi: () => `pu${"l-"}${pick(40, hex)}`,
      mailgun: () => `ke${"y-"}${pick(32, hex)}`,
      databricks: () => `da${"pi"}${pick(32, hex)}`,
      digitalocean: () => `do${"p_v1_"}${pick(64, hex)}`,
      postman: () => `PM${"AK-"}${pick(24, hex)}-${pick(34, hex)}`,
      brevo: () => `xk${"eysib-"}${pick(64, hex)}-${pick(16, lower + digits)}`,
      linear: () => `li${"n_api_"}${pick(40, word)}`,
      twilio: () => `S${"K"}${pick(32, hex)}`,
      telegram: () => `${pick(9, digits)}:${"AA"}${pick(33, word)}`,
      uuid: () => [8, 4, 4, 4, 12].map((n) => pick(n, hex)).join("-"),
      "slack webhook": () => `https://hooks.slack.com/${"services"}/T${pick(8, upper + digits)}/B${pick(8, upper + digits)}/${pick(24, word)}`,
      "token in a path": () => `https://api.example.com/hook/${pick(24, lower + digits)}`,
      "token in a query": () => `https://api.example.com/x?token=${pick(20, word)}`,
      "password in an address": () => `https://app:${pick(6, lower)}@db.example.com/app`,
    };
    for (const [name, key] of Object.entries(keys)) {
      const plain = Array.from({ length: 300 }, key).filter((k) => !everywhere(k));
      expect(plain, name).toEqual([]);
    }
  });

  // `A-A-…-9` took twice as long for each segment more: hours at 40.
  it("are told in no time, whatever their shape", () => {
    const shapes: Record<string, (n: number) => string> = {
      "one capital, a dash": (n) => `${"A-".repeat(n)}9`,
      "one letter, a dash": (n) => `${"a-".repeat(n)}%`,
      "alternating case": (n) => `${"Aa".repeat(n)}_%`,
      capitals: (n) => `${"A".repeat(2 * n)}-%`,
      "small letters": (n) => `${"a".repeat(2 * n)}9%`,
      digits: (n) => `${"1".repeat(2 * n)}x`,
      separators: (n) => "-_./:".repeat(n / 2),
      version: (n) => `${"1.".repeat(n)}x`,
      "version suffix": (n) => `1.0-${"a.".repeat(n)}%`,
      region: (n) => `us${"-a".repeat(n)}%`,
      date: (n) => `2026-01-01T${"1:".repeat(n)}x`,
      path: (n) => `${"/a".repeat(n)}%`,
      host: (n) => `http://${"a.".repeat(n)}%`,
      scheme: (n) => `${"a+".repeat(n)}%`,
      "dashed name": (n) => `${"4o-mini.".repeat(n / 4)}%`,
      accents: (n) => `/${"\u00e9".repeat(n)}\u0301%`,
    };
    for (const n of [30, 250, 5000])
      for (const [name, shape] of Object.entries(shapes)) {
        const value = shape(n);
        vault.recordSecret(value, "sensitive-file", "test");
        expect(
          cpuMs(() => everywhere(value)),
          `${name}, ${value.length} characters`,
        ).toBeLessThan(500);
      }
    expect(cpuMs(() => knownSensitiveValues(vault))).toBeLessThan(500);
  });
});
