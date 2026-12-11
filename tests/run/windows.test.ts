import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it } from "vitest";
import { redactTextSafely } from "../../src/redact.js";
import { createWindowMasker, windowCut } from "../../src/run/windows.js";
import { Vault } from "../../src/vault/vault.js";
import { FAKE } from "../fixtures/fake-tokens.js";

let home: string;
beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "secretgate-windows-"));
});
afterEach(() => rmSync(home, { recursive: true, force: true }));

it("ends a window on a line break, a space, or a character no token holds, never in a surrogate pair", () => {
  expect(windowCut("aaaaaa\nbbb ccccccc", 10)).toBe(7);
  expect(windowCut("aaaa\nbbbbbbbbbbbb", 10)).toBe(5);
  expect(windowCut("aaaa bbbbbbbbbbbb", 10)).toBe(5);
  expect(windowCut('{"k":"vvvvvvvvvvvvv"}', 10)).toBe(6);
  expect(windowCut("x".repeat(20), 10)).toBe(10);
  expect(windowCut("x".repeat(9) + "😀x", 10)).toBe(9);
});

it("never ends a window inside a PEM block that opens before it", () => {
  const text = "notes\n" + FAKE.privateKey + "\nmore notes";
  const inside = text.indexOf("-----END ");
  expect(windowCut(text, inside)).toBe(6);
  expect(windowCut(text, inside + 3)).toBe(6);
  // Past the block, the cut is the usual one.
  expect(windowCut(text, text.length - 2)).toBe(text.lastIndexOf("\n") + 1);
});

it("masks a long input window by window: every secret masked, every other byte kept", () => {
  const vault = new Vault(home);
  const mask = (text: string) => redactTextSafely(text, vault, "run:stdin").text;
  const notes = Array.from({ length: 30 }, (_, i) => `note ${i}`).join("\n");
  const text = [notes, `token=${FAKE.githubPat}`, notes, FAKE.privateKey, notes, `"key": "${FAKE.githubPat}"`, notes].join("\n");
  // A PEM block longer than a window is the one thing a window can still cut.
  for (const size of [200, 1000]) {
    const masker = createWindowMasker(mask, size);
    let out = "";
    for (let i = 0; i < text.length; i += 37) out += masker.push(text.slice(i, i + 37));
    expect(masker.held).toBeLessThanOrEqual(size);
    out += masker.end();
    expect(out).not.toContain(FAKE.githubPat);
    expect(out).not.toContain(FAKE.privateKey.split("\n")[1]!);
    expect(out.split(notes)).toHaveLength(5);
    expect(out.replace(/SECRETGATE_[0-9a-f]{12,16}/g, "")).toBe(text.replaceAll(FAKE.githubPat, "").replace(/-----BEGIN[\s\S]*?-----END [A-Z ]+-----/, ""));
  }
});
