import * as fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import { installShell } from "../../src/install/shell.js";

vi.mock("node:fs", { spy: true });

it("aborts without writing the rc when a second concurrent edit races the retry", async () => {
  const home = fs.mkdtempSync(join(tmpdir(), "secretgate-shell-race-"));
  vi.stubEnv("SECRETGATE_HOME", home);
  const rc = join(home, ".zshrc");
  fs.writeFileSync(rc, "original\n");
  fs.mkdirSync(join(home, "bin"));
  fs.writeFileSync(
    join(home, "bin", "secretgate"),
    `#!/bin/sh
printf 'first edit\\n' >> "${rc}"
printf '_secretgate_wrap() { run --; }\\n_secretgate_wrap claude'
`,
    { mode: 0o755 },
  );
  const ino = fs.statSync(rc).ino;
  const { readFileSync: read } = await vi.importActual<typeof fs>("node:fs");
  let reads = 0;
  vi.spyOn(fs, "readFileSync").mockImplementation(((file: Parameters<typeof read>[0], ...args: unknown[]) => {
    const raw = Reflect.apply(read, fs, [file, ...args]);
    if (typeof file === "number" && fs.fstatSync(file).ino === ino && ++reads === 2) fs.appendFileSync(rc, "second edit\n");
    return raw;
  }) as typeof read);
  try {
    expect(() => installShell("zsh", rc)).toThrow(/rc file changed concurrently/);
    expect(read(rc, "utf8")).toBe("original\nfirst edit\nsecond edit\n");
    expect(fs.existsSync(join(home, "shell-rc.json"))).toBe(false);
  } finally {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    fs.rmSync(home, { recursive: true, force: true });
  }
});
