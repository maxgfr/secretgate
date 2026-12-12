import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { redactText, redactTextSafely } from "../../src/redact.js";
import { createPasteFilter } from "../../src/run/paste-filter.js";
import { Vault } from "../../src/vault/vault.js";
import { FAKE } from "../fixtures/fake-tokens.js";

const START = "\x1b[200~";
const END = "\x1b[201~";
const paste = (text: string) => START + text + END;
let home: string;
beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "secretgate-paste-"));
});
afterEach(() => rmSync(home, { recursive: true, force: true }));

describe("paste filter", () => {
  it("redacts a paste split at every offset, including both markers", () => {
    const vault = new Vault(home);
    const redact = (text: string) => redactText(text, vault, "run:paste").text;
    const input = paste(`🔑 token=${FAKE.githubPat}\n`);
    const expected = createPasteFilter({ redact }).push(input);
    expect(expected).toMatch(/SECRETGATE_[0-9a-f]{12,16}/);
    expect(expected).not.toContain(FAKE.githubPat);
    for (let i = 0; i <= input.length; i++) {
      const filter = createPasteFilter({ redact });
      expect(filter.push(input.slice(0, i)) + filter.push(input.slice(i)) + filter.flush()).toBe(expected);
    }
    const filter = createPasteFilter({ redact });
    expect([...input].map((char) => filter.push(char)).join("") + filter.flush()).toBe(expected);
  });

  it("handles two pastes in a single chunk", () => {
    const filter = createPasteFilter({ redact: (s) => s.toUpperCase() });
    expect(filter.push("x" + paste("one") + "y" + paste("two") + "z")).toBe("x" + paste("ONE") + "y" + paste("TWO") + "z");
  });

  it("passes keystrokes immediately, buffering only a possible opening marker", () => {
    const filter = createPasteFilter({ redact: (s) => s });
    expect(filter.push("a\x03b\x1b[20")).toBe("a\x03b");
    expect(filter.push("0~private")).toBe("");
    expect(filter.push(END + "c")).toBe(paste("private") + "c");
    expect(filter.push("d")).toBe("d");
  });

  it("releases partial opening markers, but never a partial closing marker", () => {
    const filter = createPasteFilter({ redact: (s) => s.toUpperCase() });
    for (const partial of ["\x1b", "\x1b["]) {
      expect(filter.push(partial)).toBe("");
      expect(filter.hasHeldBytes).toBe(true);
      expect(filter.release()).toBe(partial);
      expect(filter.hasHeldBytes).toBe(false);
    }
    expect(filter.push("\x1b[20")).toBe("");
    expect(filter.push("0~secret" + END.slice(0, 3))).toBe("");
    expect(filter.release()).toBe("");
    expect(filter.push(END.slice(3))).toBe(paste("SECRET"));
  });

  it("passes other escape sequences unchanged", () => {
    const filter = createPasteFilter({
      redact: () => {
        throw new Error("not a paste");
      },
    });
    expect(filter.push("\x1b[")).toBe("");
    expect(filter.push("A\x1b[201~\x1b[200x")).toBe("\x1b[A\x1b[201~\x1b[200x");
    expect(filter.push("\x1b")).toBe("");
    expect(filter.flush()).toBe("\x1b");
  });

  it("drops a failed scan and continues with the next paste", () => {
    const filter = createPasteFilter({
      redact: (s) => {
        if (s === FAKE.githubPat) throw new Error("failed");
        return s;
      },
    });
    expect(filter.push(paste(FAKE.githubPat) + "x" + paste("clean"))).toBe("\x07x" + paste("clean"));
  });

  it("forwards an oversized paste masked, a window at a time, including a split end marker", () => {
    const filter = createPasteFilter({ redact: (s) => s.toUpperCase(), window: 4 });
    expect(filter.push(START + "ab")).toBe("");
    // Past the window, the first one goes out at once, inside the opened paste.
    expect(filter.push("c d e" + END.slice(0, 4))).toBe(START + "ABC ");
    expect(filter.push(END.slice(4) + "x" + paste("éé"))).toBe("D E" + END + "x" + paste("ÉÉ"));
  });

  it("never forwards a secret of a long paste unmasked, whatever the chunks", () => {
    const vault = new Vault(home);
    const redact = (text: string) => redactTextSafely(text, vault, "run:paste").text;
    const filler = (n: number) => Array.from({ length: n }, (_, i) => `line ${i} of notes`).join("\n");
    const text = `${filler(40)}\ntoken=${FAKE.githubPat}\n${filler(40)}\n${FAKE.privateKey}\n${filler(40)}\nexport KEY=${FAKE.githubPat}`;
    for (const step of [1, 7, 333, text.length]) {
      const filter = createPasteFilter({ redact, window: 512 });
      let out = filter.push(START);
      for (let i = 0; i < text.length; i += step) out += filter.push(text.slice(i, i + step));
      out += filter.push(END);
      expect(out.startsWith(START) && out.endsWith(END)).toBe(true);
      expect(out.split(START)).toHaveLength(2);
      expect(out).not.toContain(FAKE.githubPat);
      expect(out).not.toContain(FAKE.privateKey.split("\n")[1]!);
      expect(out.match(/SECRETGATE_[0-9a-f]{12,16}/g)!.length).toBeGreaterThanOrEqual(3);
      // What is not a secret goes through as it came.
      expect(out).toContain(filler(40));
    }
  });

  it("masks a long paste even with the one-off bypass in it, and leaves out a window it cannot mask", () => {
    const filter = createPasteFilter({ redact: (s) => s.replace(FAKE.githubPat, "masked"), window: 64 });
    const long = "[allow-secret] " + "x".repeat(80) + " " + FAKE.githubPat;
    expect(filter.push(paste(long))).not.toContain(FAKE.githubPat);
    let calls = 0;
    const failing = createPasteFilter({
      redact: (s) => {
        if (calls++ === 1) throw new Error("failed");
        return s;
      },
      window: 4,
    });
    expect(failing.push(paste("aaa bbb ccc"))).toBe(START + "aaa " + "ccc" + END + "\x07");
    expect(failing.push(paste("next"))).toBe(paste("next"));
  });

  it("closes a partly forwarded paste it then drops", () => {
    const filter = createPasteFilter({ redact: (s) => s, window: 4 });
    expect(filter.push(START + "aaa bbb ")).toBe(START + "aaa ");
    expect(filter.expire()).toBe(END + "\x07");
    expect(filter.push("rest" + END + "next")).toBe("next");
    expect(filter.push(START + "aaa bbb ")).toBe(START + "aaa ");
    expect(filter.flush()).toBe(END + "\x07");
  });

  it("forwards a clean paste byte-identically", () => {
    const text = paste("hello\nこんにちは 🌍\x1b[A");
    const filter = createPasteFilter({ redact: (s) => redactText(s, new Vault(home), "run:paste").text });
    expect(filter.push(text)).toBe(text);
  });

  it("drops an unterminated paste at EOF and resets", () => {
    const filter = createPasteFilter({ redact: (s) => s });
    expect(filter.push(START + FAKE.githubPat + END.slice(0, 4))).toBe("");
    expect(filter.flush()).toBe("\x07");
    expect(filter.flush()).toBe("");
    expect(filter.push("next")).toBe("next");
  });
});

it("holds delayed opening marker prefixes until decided", async () => {
  const filter = createPasteFilter({ redact: () => "masked" });
  expect(filter.push("\x1b[20")).toBe("");
  await new Promise((r) => setTimeout(r, 50));
  expect(filter.release()).toBe("");
  expect(filter.push("0~" + FAKE.githubPat + END)).toBe(paste("masked"));
});
it("drops malformed and expired pastes and discards their remaining bytes", () => {
  const filter = createPasteFilter({ redact: (s) => s });
  expect(filter.push(START + FAKE.githubPat + START + "more" + END + FAKE.githubPat + END)).toBe("\x07");
  expect(filter.push(START + FAKE.githubPat)).toBe("");
  expect(filter.expire()).toBe("\x07");
  expect(filter.push("more" + FAKE.githubPat)).toBe("");
  expect(filter.push("\x03")).toBe("\x03");
  expect(filter.push("next")).toBe("next");
});

it.each([
  ["\x1b", 150],
  ["\x1b[", 1300],
])("recognizes a delayed opening marker after releasing %j (%i ms)", (prefix, ms) => {
  vi.useFakeTimers();
  try {
    const redact = vi.fn(() => "masked");
    const filter = createPasteFilter({ redact });
    expect(filter.push(prefix)).toBe("");
    vi.advanceTimersByTime(filter.releaseDelay!);
    const released = filter.release();
    expect(released).toBe(prefix);
    vi.advanceTimersByTime(ms);
    const rest = filter.push(START.slice(prefix.length) + FAKE.githubPat + END);
    expect(redact).toHaveBeenCalledExactlyOnceWith(FAKE.githubPat);
    expect(released + rest).toBe(paste("masked"));
  } finally {
    vi.useRealTimers();
  }
});
it("discards a stalled paste until END, regardless of silence", () => {
  vi.useFakeTimers();
  try {
    const filter = createPasteFilter({ redact: (s) => s });
    expect(filter.push(START + FAKE.genericSecret)).toBe("");
    vi.advanceTimersByTime(3000);
    expect(filter.expire()).toBe("\x07");
    vi.advanceTimersByTime(3000);
    expect(filter.expire()).toBe("");
    expect(filter.push("tail" + END)).toBe("");
    expect(filter.push("next")).toBe("next");
  } finally {
    vi.useRealTimers();
  }
});
it("masks known copies in a complete paste", () => {
  const value = FAKE.genericSecret;
  const redact = (s: string) => redactTextSafely(s, new Vault(home), "run:paste").text;
  const input = `token = "${value}" then https://x.invalid/hooks/${value} and prefix${value}suffix`;
  const output = createPasteFilter({ redact }).push(paste(input));
  const placeholder = output.match(/SECRETGATE_[a-f0-9]{12,16}/)![0];
  expect(output).toBe(paste(input.replaceAll(value, placeholder)));
});
it("allows an explicit one-off paste bypass", () => {
  const filter = createPasteFilter({ redact: () => "masked" });
  const text = paste("[allow-secret] " + FAKE.githubPat);
  expect(filter.push(text)).toBe(text);
});

it.each(["\x1b", "\x1b["])("does not hold typed characters after a released %j", (prefix) => {
  vi.useFakeTimers();
  try {
    const redact = vi.fn((s: string) => s);
    const filter = createPasteFilter({ redact });
    expect(filter.push(prefix)).toBe("");
    vi.advanceTimersByTime(filter.releaseDelay!);
    const released = filter.release();
    expect(released).toBe(prefix);
    vi.advanceTimersByTime(1400);
    const typed = START.slice(prefix.length) + "notes next\r";
    let delivered = released;
    for (const char of typed) {
      const output = filter.push(char);
      expect(output).toBe(char);
      expect(filter.hasHeldBytes).toBe(false);
      expect(filter.releaseDelay).toBeUndefined();
      delivered += output;
    }
    expect(filter.userEnter).toBe(true);
    delivered += filter.expire() + filter.flush();
    expect(delivered).toBe(prefix + typed);
    expect(delivered).not.toContain("\x07");
    expect(redact).not.toHaveBeenCalled();
  } finally {
    vi.useRealTimers();
  }
});

it("tells what the terminal wrote on its own from what the user typed", () => {
  const filter = createPasteFilter({ redact: (text) => text });
  // Focus out/in, a wheel report (SGR, urxvt, X10), a cursor-position and
  // device-attribute reply, keyboard flags, a window size, OSC and DCS replies.
  for (const report of [
    "\x1b[O",
    "\x1b[I",
    "\x1b[<65;10;5M",
    "\x1b[<0;3;4m",
    "\x1b[96;10;5M",
    "\x1b[Ma!#",
    "\x1b[12;40R",
    "\x1b[?62;22c",
    "\x1b[>1;10;0c",
    "\x1b[0n",
    "\x1b[?997;1n",
    "\x1b[?2026;2$y",
    "\x1b[?1u",
    "\x1b[48;24;80;480;960t",
    "\x1b]11;rgb:0000/0000/0000\x07",
    "\x1b]10;rgb:ffff/ffff/ffff\x1b\\",
    "\x1bP>|xterm(390)\x1b\\",
    "\x1b[O\x1b[I",
  ]) {
    expect(filter.push(report)).toBe(report);
    expect(filter.userInput).toBe(false);
    expect(filter.userEnter).toBe(false);
  }
  // Keys, arrows, Escape (held a moment), a paste: the user's.
  for (const typed of ["a", "\x1b[A", "\x7f", "\x1b", paste("text")]) {
    filter.push(typed);
    expect(filter.userInput).toBe(true);
    filter.flush();
  }
  // An Enter that comes with a report is still an Enter.
  filter.push("\r\x1b[O");
  expect(filter.userInput).toBe(true);
  expect(filter.userEnter).toBe(true);
  filter.push("\x1b[I\r");
  expect(filter.userEnter).toBe(true);
});
