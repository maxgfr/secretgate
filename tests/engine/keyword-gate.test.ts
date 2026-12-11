import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { keywordGate, ruleKeywords } from "../../src/engine/scanner.js";
import { FAKE } from "../fixtures/fake-tokens.js";
import { CORPUS } from "../fixtures/sg-cand-corpus.mjs";

// The scanner runs a rule only on a text that holds one of its keywords. The
// gate that answers that (one pass over the text, then a confirming search)
// must say exactly what `includes` says, for every keyword and every text:
// then the rules that run, and so the findings, are the same as without it.

const root = join(__dirname, "..", "..");
const walk = (dir: string, out: string[] = []): string[] => {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) walk(p, out);
    else out.push(p);
  }
  return out;
};

// The corpus: the fixtures, the generator's corpus, this repository's sources,
// and transcript-shaped records holding the fake tokens.
function corpus(): string[] {
  const texts: string[] = [];
  for (const f of walk(join(root, "tests", "fixtures"))) texts.push(readFileSync(f, "utf8"));
  for (const [, body] of CORPUS as Array<[string | null, string | string[]]>) texts.push(Array.isArray(body) ? body.join("\n") : body);
  for (const f of walk(join(root, "src"))) if (f.endsWith(".ts") && statSync(f).size < 300_000) texts.push(readFileSync(f, "utf8"));
  const fakes = Object.values(FAKE);
  for (let i = 0; i < 200; i++) {
    const fake = fakes[i % fakes.length]!;
    const code = texts[i % texts.length]!.slice(i * 37, i * 37 + 200 + ((i * 131) % 6000));
    texts.push(JSON.stringify({ type: "user", message: { content: [{ type: "tool_result", content: `${code}\nexport TOKEN=${fake}\n` }] } }));
  }
  // Around the size the gate starts at, and text that lowercases to a different length.
  for (const n of [0, 1, 2, 3, 200, 255, 256, 257, 300, 4096])
    texts.push("a".repeat(n), `${"İ".repeat(n)}key=${FAKE.githubPat}`, `${"x".repeat(n)}ghp_`, `api${"z".repeat(n)}_key secret ${FAKE.slackBotToken}`);
  return texts;
}

describe("keyword gate", () => {
  const keywords = ruleKeywords();
  const texts = corpus();

  it("answers exactly as includes does, for every rule keyword over the corpus", () => {
    expect(keywords.length).toBeGreaterThan(200);
    let checks = 0;
    for (const text of texts) {
      const lower = text.toLowerCase();
      const holds = keywordGate(lower);
      // Every rule keyword, and pieces of the text itself (keywords it surely holds).
      const pieces = [0, 7, 101].map((at) => lower.slice(at, at + 3 + (at % 9))).filter((p) => p.length > 0);
      for (const k of [...keywords, ...pieces]) {
        expect(holds(k), k).toBe(lower.includes(k));
        checks++;
      }
    }
    expect(checks).toBeGreaterThan(50_000);
  });

  it("stays exact once a newer text has its table: an older gate falls back to includes", () => {
    const a = "x".repeat(300) + " github ghp_ token";
    const b = "y".repeat(300) + " slack xoxb";
    const ga = keywordGate(a);
    const gb = keywordGate(b);
    for (const k of ["ghp_", "github", "xoxb", "slack", "token"]) {
      expect(ga(k)).toBe(a.includes(k));
      expect(gb(k)).toBe(b.includes(k));
    }
  });
});
