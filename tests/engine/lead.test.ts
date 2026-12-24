import { describe, expect, it } from "vitest";
import { RULES } from "../../src/engine/rules.gen.js";
import { allowlistPatterns, rulePatterns, scan } from "../../src/engine/scanner.js";

// A hundred rules start on what may stand before a name. The engine looks for
// the name and takes that in afterwards (matchesOf): it must make the matches
// the whole pattern makes, and a long word must cost next to nothing.

// A fixed pseudo-random sequence: the same texts on every run.
function sequence(seed: number): () => number {
  let s = seed;
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return (s >>> 8) / 2 ** 24;
  };
}

describe("allowlist patterns that start on a run of characters", () => {
  it("give the answer of the upstream pattern", () => {
    const next = sequence(7);
    const rewritten = allowlistPatterns().filter((p) => p.asked.source !== p.upstream.source);
    expect(rewritten.map((p) => p.id)).toContain("generic-api-key");
    const bits = ["api", "jar", ":jar:", ":", "=", "\n", "a", "B", "_", ".", "-", "key", "EXAMPLE", "{{", "}}", '"', "'", "|", ">-", "[", "]", " "];
    bits.push("password", "token", "x", "*", "\\", "\t", "é", "Api", "A.b=\nC.d=", "aa=\nbb=\n", "$");
    let yes = 0;
    for (let i = 0; i < 20_000; i++) {
      const text = Array.from({ length: 1 + Math.floor(next() * 12) }, () => bits[Math.floor(next() * bits.length)]).join("");
      for (const p of rewritten) {
        const answer = p.upstream.test(text);
        if (p.asked.test(text) !== answer) expect.fail(`${p.id}: ${JSON.stringify(text)}`);
        if (answer) yes++;
      }
    }
    expect(yes).toBeGreaterThan(1000);
  });

  it("read a long value after a credential's name well within a hook's budget", () => {
    const next = sequence(3);
    const value = Array.from({ length: 64 * 1024 }, () => Math.floor(next() * 36).toString(36)).join("");
    for (const text of [`key: ${value}api${value}\n`, `apiVersion: v1\ndata:\n  tls.key: ${value}\nkind: Secret\n`])
      expect(() => scan(text, { deadlineMs: 2500 })).not.toThrow();
  });
});

describe("rules that start on what stands before a name", () => {
  it("make the matches of their whole pattern", () => {
    const next = sequence(20261224);
    const pick = <T>(list: readonly T[]): T => list[Math.floor(next() * list.length)]!;
    const chars = (n: number, alphabet: string): string => Array.from({ length: n }, () => pick([...alphabet])).join("");
    const HEX = "0123456789abcdef";
    const WORD = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    const value = (): string =>
      pick([() => chars(pick([15, 24, 32, 40, 64]), HEX), () => chars(pick([15, 16, 24, 32, 40, 64]), WORD), () => `00${chars(40, WORD)}`])();
    const lead = (): string => pick(["", "", "MY_APP.", "é", " ", chars(Math.floor(next() * 130), `${WORD}._-`)]);
    let matches = 0;
    for (const rule of rulePatterns()) {
      const keywords = RULES.find((r) => r.id === rule.id)?.keywords ?? ["password"];
      for (let round = 0; round < 60; round++) {
        const parts = Array.from({ length: 4 }, () => {
          const name = pick(keywords);
          return `${lead()}${pick([name, name, name.toUpperCase()])}${pick(["", "_token", ".key"])}${pick(["=", ": ", " = '", '": "', " "])}${value()}${pick(["", "'", '"', "\n", "é"])}`;
        });
        const text = parts.join(pick(["\n", "", " "]));
        const whole = [...text.matchAll(rule.re)].map((m) => [m.index, m[0], ...m.slice(1)]);
        const found = [...rule.matches(text)].map(({ match, index }) => [index, text.slice(index, match.index + match[0].length), ...match.slice(1)]);
        expect(found, rule.id).toEqual(whole);
        matches += whole.length;
      }
    }
    // The texts do trip the rules: the comparison is not between empty lists.
    expect(matches).toBeGreaterThan(500);
  }, 60_000);

  it("read a megabyte of long words well within a hook's budget", () => {
    // "coherent" and "sumo" are the keywords of two of the slowest.
    const word = "Zm9vYmFyYmF6cXV4".repeat(4000);
    const text = Array.from({ length: 16 }, () => `a coherent text on sumo\n${word}`).join("\n");
    expect(text.length).toBeGreaterThan(1_000_000);
    expect(scan(text, { deadlineMs: 2500 })).toEqual([]);
  });
});
