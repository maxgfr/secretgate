import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  HOLD_MS,
  MARKER_NOTICE,
  MASK_FAILED_NOTICE,
  MarkerFallbackVault,
  StreamMasker,
  UNRESTORABLE_MARKER,
  WITHHELD_STREAM_NOTICE,
} from "../src/mask-stream.js";
import { knownSensitiveValues } from "../src/redact.js";
import { WINDOW_CHARS, WINDOW_OVERLAP } from "../src/redact.js";
import { childInvocation } from "../src/self.js";
import { Vault } from "../src/vault/vault.js";
import { FAKE } from "./fixtures/fake-tokens.js";
import { streamCase } from "./fixtures/stream-texts.js";
import { withoutPlaceholders } from "./placeholders.js";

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

  it("writes a full window without waiting, never cutting a secret (nor the text a rule needs before it) at its edge", () => {
    const { m, out } = masker();
    // The window is cut WINDOW_OVERLAP before its end: 10 characters into the secret here.
    const filler = "x".repeat(WINDOW_CHARS - 10);
    const tail = "y".repeat(WINDOW_OVERLAP - (PAT.length - 9));
    m.push(`${filler} ${PAT} `);
    m.push(tail);
    // Cut before the secret and the keyword context before it: part of the filler.
    expect(out().length).toBeGreaterThan(WINDOW_CHARS / 2);
    expect(filler.startsWith(out())).toBe(true);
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

  it("never cuts a character outside the BMP in two: each piece is encoded on its own", () => {
    for (const shift of [0, 1]) {
      const pieces: Buffer[] = [];
      const m = new StreamMasker({ vault: new Vault(), source: "test", write: (s) => pieces.push(Buffer.from(s, "utf8")) });
      const text = " ".repeat(shift) + "\u{1f98a}".repeat(WINDOW_CHARS) + " ";
      m.push(text);
      m.end();
      expect(pieces.length).toBeGreaterThan(1);
      expect(Buffer.concat(pieces).toString("utf8") === text).toBe(true);
    }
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
    // Once the output ends, it says so, once.
    m.end();
    m.end();
    expect(out()).toBe(`a ${UNRESTORABLE_MARKER}\n\n${MARKER_NOTICE}\n`);
  });

  it("adds no note when every value went to the vault", () => {
    const { m, out } = masker("rules", new MarkerFallbackVault());
    m.push(`a ${PAT}\n`);
    m.end();
    expect(out()).toMatch(/^a SECRETGATE_[0-9a-f]{12,16}\n$/);
  });

  it("masks a value sensitive mode recorded before wherever it shows up, by its placeholder", () => {
    const vault = new Vault();
    const placeholder = vault.recordSecret("hunter2prod", "sensitive-file", "test");
    vault.recordSecret("localhost", "sensitive-file", "test");
    let out = "";
    const m = new StreamMasker({ vault, known: knownSensitiveValues(vault), source: "test", write: (t) => (out += t) });
    m.push("+  password: hunter2prod\n+  host: localhost\n");
    m.end();
    expect(out).toBe(`+  password: ${placeholder}\n+  host: localhost\n`);
  });
});

describe("StreamMasker: a long line cut between a keyword and its value", () => {
  // One line longer than a window, as `curl` of a JSON API prints it: the
  // window's cut falls just before, in or after the keyword the rule needs.
  const SECRET = "Zx9Qw8Er7Ty6Ui5OpAs3Df4Gh";
  it.each([-300, -40, -24, -18, -10, -5, -1, 0, 1, 5, 9, 10, 20])("masks the value when the cut is %i characters from it", (offset) => {
    const { m, out } = masker();
    const total = WINDOW_CHARS + WINDOW_OVERLAP + 100;
    // The first cut of a single push is WINDOW_OVERLAP before its end (no line break to move it to).
    const valueAt = total - WINDOW_OVERLAP - offset;
    const key = '"client_secret": "';
    const head = `{"pad": "${"lorem ipsum ".repeat(Math.ceil(valueAt / 12))}`.slice(0, valueAt - key.length - 3);
    const line = `${head}", ${key}${SECRET}", "tail": "${"z".repeat(total)}`.slice(0, total);
    expect(line.indexOf(SECRET)).toBe(valueAt);
    m.push(line);
    m.push('"}\n');
    m.flush(false, true);
    expect(out()).not.toContain(SECRET);
    expect(out()).toContain(key);
  });
});

// `flush()` is what a pause of LINE_IDLE_MS does, a line unfinished or not.
describe("StreamMasker: a line printed in several writes, with pauses", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["performance"] });
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it.each([4, 12, 20, PAT.length - 1])("masks a token whole when the pause falls %i characters into it", (n) => {
    const { m, out } = masker();
    m.push(`token ${PAT.slice(0, n)}`);
    m.flush();
    expect(out()).toBe("token ");
    expect(m.holding).toBe(true);
    m.push(`${PAT.slice(n)} end\n`);
    m.flush(true);
    expect(out()).toMatch(/^token SECRETGATE_[0-9a-f]{12,16} end\n$/);
    expect(m.holding).toBe(false);
  });

  it("lets a prompt, a progress bar and plain words out at once", () => {
    for (const text of [
      "Password: ",
      "Continue? [y/N] ",
      "Enter your API key: ",
      "Downloading 45%",
      "12.3MB/s",
      "\r[####    ] 1024/2048",
      "Waiting for the server",
      "user@host-1234:/srv/app1234$ ",
      "mysql> ",
    ]) {
      const { m, out } = masker();
      m.push(text);
      m.flush();
      expect(out(), text).toBe(text);
      expect(m.holding, text).toBe(false);
    }
  });

  it("holds nothing forever: past the bound the word goes out, however the output drips, and the end of the value is masked", () => {
    const { m, out } = masker();
    m.push(`token ${PAT.slice(0, 20)}`);
    m.flush();
    expect(out()).toBe("token ");
    vi.advanceTimersByTime(HOLD_MS / 2);
    m.push(PAT.slice(20, 22));
    m.flush();
    expect(out()).toBe("token ");
    vi.advanceTimersByTime(HOLD_MS / 2);
    m.flush();
    expect(out()).toBe(`token ${PAT.slice(0, 22)}`);
    expect(m.holding).toBe(false);
    m.push(`${PAT.slice(22)} end\nagain ${PAT}\n`);
    m.flush(true);
    expect(out()).toMatch(new RegExp(`^token ${PAT.slice(0, 22)}\\[secretgate:masked\\] end\nagain SECRETGATE_[0-9a-f]{12,16}\n$`));
  });

  it("masks a value that comes after its name went out, by the name", () => {
    const { m, out } = masker();
    m.push('{"client_secret": ');
    m.flush();
    expect(out()).toBe('{"client_secret": ');
    m.push(`"${FAKE.genericSecret}"}\n`);
    m.flush(true);
    expect(out()).toMatch(/^\{"client_secret": "SECRETGATE_[0-9a-f]{12,16}"\}\n$/);
  });

  it("masks a value it knows, cut anywhere, and holds its start back", () => {
    const vault = new Vault();
    vault.recordSecret("tiger-Maple-93x7q", "sensitive-file", "test");
    let out = "";
    const m = new StreamMasker({ vault, known: knownSensitiveValues(vault), source: "test", write: (t) => (out += t) });
    m.push("say tiger-Ma");
    m.flush();
    expect(out).toBe("say ");
    vi.advanceTimersByTime(HOLD_MS);
    m.flush();
    expect(out).toBe("say tiger-Ma");
    m.push("ple-93x7q now\n");
    m.end();
    expect(out).toBe(`say tiger-Ma${UNRESTORABLE_MARKER} now\n`);
  });

  const FERN = "Kite!9" + "#Fern";

  it("masks a later copy of a value whose name went out before it", () => {
    const { m, out } = masker();
    m.push("password=");
    m.flush();
    expect(out()).toBe("password=");
    m.push(`"${FERN}"\nretry ${FERN}\n`);
    m.flush(true);
    expect(out()).toMatch(/^password="(SECRETGATE_[0-9a-f]{12,16})"\nretry \1\n$/);
  });

  // Each piece is read with the end of what is out, and a call to the vault locks it and opens it again.
  it.each(["rules", "sensitive"] as const)("tells the vault of a value once, not again with every piece that comes after it (%s)", (mode) => {
    let told = 0;
    let opened = 0;
    class Counting extends Vault {
      override recordSecrets(items: Parameters<Vault["recordSecrets"]>[0]): string[] {
        told += items.length;
        return super.recordSecrets(items);
      }
      override noteSensitive(items: Parameters<Vault["noteSensitive"]>[0]): void {
        told += items.length;
        super.noteSensitive(items);
      }
      override lookup(): (placeholder: string) => string | undefined {
        opened++;
        return super.lookup();
      }
    }
    const { m, out } = masker(mode, new Counting());
    // Too short a value to be looked for by itself.
    const line = `postgres://app:${"ab" + "c9"}@db.local/test\n`;
    for (let n = 0; n < 3; n++) {
      m.push(line);
      m.flush(true);
    }
    [told, opened] = [0, 0];
    for (let n = 0; n < 5; n++) {
      m.push(line);
      m.flush(true);
      m.push("\n");
      m.flush(true);
    }
    m.end();
    expect({ told, opened }).toEqual({ told: 0, opened: 0 });
    expect(withoutPlaceholders(out())).not.toContain("ab" + "c9");
    expect(out().match(PLACEHOLDER)).toHaveLength(8);
  });

  // Its start is out once it is held no longer, and is a value of its own until the rest comes.
  it("masks a password whole in what follows, when its end came long after its start", () => {
    const END = "Grove" + "!42";
    for (const after of [
      [`${END}"\nretry ${FERN}${END}\n`],
      [`${END}"\n`, `retry ${FERN}${END}\n`],
      [`${END}"\nretry ${FERN}${END.slice(0, 3)}`, `${END.slice(3)}\n`],
    ]) {
      const { m, out } = masker();
      m.push(`password="${FERN}`);
      m.flush();
      vi.advanceTimersByTime(HOLD_MS);
      m.flush();
      for (const piece of after) {
        m.push(piece);
        m.flush(true);
      }
      m.end();
      expect(out(), String(after)).toMatch(/^password="SECRETGATE_[0-9a-f]{12,16}\[secretgate:masked\]"\nretry SECRETGATE_[0-9a-f]{12,16}\n$/);
    }
  });

  it("masks a password that begins with another one whole, whichever was known first", () => {
    const longer = `${FERN}-2` + "024Xq";
    const vault = new Vault();
    vault.recordSecret(FERN, "sensitive-file", "test");
    for (const known of [[], knownSensitiveValues(vault)]) {
      let out = "";
      const m = new StreamMasker({ vault, known, source: "test", write: (s) => (out += s) });
      m.push(`password="${FERN}"\n`);
      m.flush(true);
      m.push(`db_password="${longer}"\nretry ${longer}, not ${FERN}\n`);
      m.flush(true);
      m.push(`again ${longer}\n`);
      m.end();
      expect(out).toMatch(/^password="(SECRETGATE_[0-9a-f]{12,16})"\ndb_password="(SECRETGATE_[0-9a-f]{12,16})"\nretry \2, not \1\nagain \2\n$/);
    }
  });

  // Read without its name, a value that ends on `=` passes for a name with no value.
  it("masks an assignment of a sensitive file cut from its value, however long the pause", () => {
    const value = Buffer.from("abcd1").toString("base64");
    for (const wait of [0, HOLD_MS]) {
      const { m, out } = masker("sensitive");
      m.push("PASSWORD=");
      m.flush();
      vi.advanceTimersByTime(wait);
      m.flush();
      m.push(`${value}\nNOTE="${FERN}\n`);
      m.flush(true);
      m.push(`${value}\n${value}"\n`);
      m.end();
      expect(out(), String(wait)).not.toContain(value);
      expect(out(), String(wait)).toMatch(/^PASSWORD=SECRETGATE_[0-9a-f]{12,16}\nNOTE="SECRETGATE_[0-9a-f]{12,16}\n/);
    }
  });

  it("masks the end of a sensitive value whose start is out, and records it whole", () => {
    const vault = new Vault();
    const { m, out } = masker("sensitive", vault);
    m.push(`CODE=${FERN.slice(0, 5)}`);
    m.flush();
    vi.advanceTimersByTime(HOLD_MS);
    m.flush();
    expect(out()).toMatch(/^CODE=SECRETGATE_[0-9a-f]{12,16}$/);
    m.push(`${FERN.slice(5)}\n`);
    m.end();
    expect(out()).toMatch(/^CODE=SECRETGATE_[0-9a-f]{12,16}\[secretgate:masked\]\n$/);
    expect(vault.secrets().map((e) => e.secret)).toContain(FERN);
  });

  it("masks a value whose end a rule waits for, once it is held no longer", () => {
    for (const [head, tail] of [
      [`export DB_PASSWORD='${FERN}`, "'"],
      [`postgres://app:${FAKE.genericSecret}`, "@db.internal:5432/app"],
      [`postgres://app:${FAKE.genericSecret}@`, "db.internal:5432/app"],
    ] as const) {
      const { m, out } = masker();
      m.push(head);
      m.flush();
      vi.advanceTimersByTime(HOLD_MS);
      m.flush();
      m.push(`${tail}\n`);
      m.end();
      expect(out(), head).toMatch(/SECRETGATE_[0-9a-f]{12,16}/);
      expect(out(), head).not.toContain(FERN);
      expect(out(), head).not.toContain(FAKE.genericSecret);
    }
  });

  it("lets an address without a password go out after the same wait", () => {
    const { m, out } = masker();
    m.push("listening on http://localhost:3000");
    m.flush();
    vi.advanceTimersByTime(HOLD_MS);
    m.flush();
    expect(out()).toBe("listening on http://localhost:3000");
  });

  // Fixed seeds (see fixtures/stream-texts.ts): what the whole text hides, no way to print it shows.
  it.each(["rules", "sensitive"] as const)("hides in pieces and with pauses what it hides in one go (%s)", (mode) => {
    for (let seed = 1; seed <= 120; seed++) {
      const { text, secrets, ordinary, steps } = streamCase(seed, mode);
      const whole = masker(mode, new Vault(join(home, `w${seed}`)));
      whole.m.push(text);
      whole.m.end();
      const cut = masker(mode, new Vault(join(home, `c${seed}`)));
      for (const { piece, pause } of steps) {
        cut.m.push(piece);
        if (pause !== "none") cut.m.flush(true);
        if (pause === "long" || pause === "over") cut.m.flush();
        if (pause !== "over") continue;
        vi.advanceTimersByTime(HOLD_MS);
        cut.m.flush();
      }
      cut.m.end();
      const what = `seed ${seed}: ${JSON.stringify(steps)}`;
      for (const secret of secrets) if (!whole.out().includes(secret)) expect(cut.out(), what).not.toContain(secret);
      // Nor its end: what begins it may be known already.
      for (const end of secrets.map((s) => s.slice(-6))) if (!whole.out().includes(end)) expect(cut.out(), what).not.toContain(end);
      const lines = cut.out().split("\n");
      for (const line of ordinary) if (whole.out().split("\n").includes(line)) expect(lines, what).toContain(line);
    }
  });

  it("holds a key back until its last line is whole", () => {
    const { m, out } = masker();
    const at = FAKE.privateKey.length - 8;
    m.push(FAKE.privateKey.slice(0, at));
    m.flush();
    expect(out()).toBe("");
    m.push(`${FAKE.privateKey.slice(at)}\n`);
    m.flush(true);
    expect(out()).toMatch(/^SECRETGATE_[0-9a-f]{12,16}\n$/);
  });

  // `cat` of a file that ends on no line break: the last line is the pause's unfinished one.
  it("holds a key back with its last line, not without it", () => {
    for (const mode of ["rules", "sensitive"] as const) {
      const { m, out } = masker(mode);
      m.push(`first\n${FAKE.privateKey}`);
      m.flush(true);
      expect(out(), mode).not.toContain("BEGIN");
      m.flush();
      m.end();
      expect(out(), mode).toMatch(/^(?:first|SECRETGATE_[0-9a-f]{12,16})\nSECRETGATE_[0-9a-f]{12,16}$/);
    }
  });

  it("gives everything at the end, and forgets a line once it has ended", () => {
    const { m, out } = masker();
    m.push("build ab12cd34");
    m.flush();
    expect(out()).toBe("build ");
    m.end();
    expect(out()).toBe("build ab12cd34");
    m.push("\nplain\n");
    m.end();
    expect(out()).toBe("build ab12cd34\nplain\n");
  });
});

describe("secretgate mask-stream, the command", () => {
  // `full`: writes to that descriptor fail with this error.
  const command = (input: Buffer, args: string[] = [], full?: { fd: number; code: string }) => {
    const self = childInvocation();
    const preload = join(home, "full.mjs");
    if (full)
      writeFileSync(
        preload,
        `import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
const { writeSync } = fs;
fs.writeSync = (fd, ...args) => {
  if (fd === ${full.fd}) throw Object.assign(new Error("failed"), { code: "${full.code}" });
  return writeSync(fd, ...args);
};
syncBuiltinESMExports();
`,
      );
    return spawnSync(self.file, [...(full ? ["--import", pathToFileURL(preload).href] : []), ...self.args, "mask-stream", ...args], {
      input,
      env: { ...process.env, SECRETGATE_HOME: home },
      timeout: 20_000,
    });
  };

  it("passes on every byte that is not UTF-8, and masks what is around them", () => {
    const image = Buffer.from([0x00, 0xff, 0x80, 0x41, 0x0a, 0xe9, 0x0a]);
    expect(command(image).stdout).toEqual(image);
    const r = command(Buffer.concat([image, Buffer.from(`token=${PAT} caf`), Buffer.from([0xe9, 0x0a, 0xc3])]));
    expect(r.status).toBe(0);
    expect(r.stdout.toString("latin1").replace(PLACEHOLDER, "P")).toBe(`${image.toString("latin1")}token=P caf\xe9\n\xc3`);
  });

  it("still withholds the part of a sensitive file that is mostly such bytes", () => {
    const r = command(Buffer.from([0xff, 0xfe, 0x80, 0x81, 0x41, 0x0a]), ["--sensitive"]);
    expect(r.stdout.toString()).toContain("secretgate withheld this part of the output");
  });

  it("says so, and fails, when the output cannot be written; a reader that is gone is no failure", () => {
    const lost = command(Buffer.from("a\n"), [], { fd: 1, code: "ENOSPC" });
    expect(lost.status).toBe(1);
    expect(lost.stderr.toString()).toContain("could not be written (ENOSPC)");
    const gone = command(Buffer.from("a\n"), [], { fd: 1, code: "EPIPE" });
    expect([gone.status, gone.stderr.toString()]).toEqual([0, ""]);
  });
});
