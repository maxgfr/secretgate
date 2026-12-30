import * as fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import { installedRcPaths, installShell, uninstallShell } from "../../src/install/shell.js";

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

it.each([
  ["install", "content"],
  ["install", "mtime"],
  ["uninstall", "content"],
  ["uninstall", "mtime"],
] as const)("aborts %s if rc %s changes after the temporary file is staged", async (action, change) => {
  const home = fs.mkdtempSync(join(tmpdir(), "secretgate-shell-late-race-"));
  vi.stubEnv("SECRETGATE_HOME", home);
  const rc = join(home, ".zshrc");
  const original = "original\n";
  fs.writeFileSync(rc, original);
  fs.mkdirSync(join(home, "bin"));
  fs.writeFileSync(join(home, "bin", "secretgate"), "#!/bin/sh\nprintf '_secretgate_wrap() { run --; }\n_secretgate_wrap claude'\n", { mode: 0o755 });
  try {
    if (action === "uninstall") installShell("zsh", rc);
    const before = fs.readFileSync(rc, "utf8");
    const timestamp = 1_700_000_000;
    fs.utimesSync(rc, timestamp, timestamp);
    const changed = change === "content" ? "O" + before.slice(1) : before;
    const changedTime = change === "mtime" ? timestamp + 60 : timestamp;
    const target = fs.realpathSync(rc);
    const { openSync, closeSync } = await vi.importActual<typeof fs>("node:fs");
    let staged: number | undefined;
    vi.spyOn(fs, "openSync").mockImplementation((file, flags, mode) => {
      const fd = openSync(file, flags, mode);
      if (typeof file === "string" && file.startsWith(target + ".") && flags === "wx") staged = fd;
      return fd;
    });
    vi.spyOn(fs, "closeSync").mockImplementation((fd) => {
      closeSync(fd);
      if (fd === staged) {
        staged = undefined;
        if (change === "content") fs.writeFileSync(rc, changed);
        fs.utimesSync(rc, changedTime, changedTime);
      }
    });
    expect(() => (action === "install" ? installShell("zsh", rc) : uninstallShell(rc))).toThrow(/rc file changed concurrently/);
    expect(fs.readFileSync(rc, "utf8")).toBe(changed);
    expect(fs.statSync(rc).mtimeMs).toBe(changedTime * 1000);
    expect(fs.readdirSync(home).filter((name) => name.endsWith(".tmp"))).toEqual([]);
    expect(fs.existsSync(join(home, "shell-rc.json"))).toBe(action === "uninstall");
  } finally {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

it("knows of a custom rc file before it writes to it, so that a kill right after is undone by uninstall", async () => {
  const home = fs.mkdtempSync(join(tmpdir(), "secretgate-shell-kill-"));
  vi.stubEnv("SECRETGATE_HOME", home);
  const actual = join(home, "actual");
  const rc = join(home, "extra");
  fs.writeFileSync(actual, "# h\u00e9\r\nexport X=1");
  fs.symlinkSync(actual, rc);
  fs.mkdirSync(join(home, "bin"));
  fs.writeFileSync(join(home, "bin", "secretgate"), "#!/bin/sh\nprintf '_secretgate_wrap() { run --; }\n_secretgate_wrap claude'\n", { mode: 0o755 });
  try {
    const { renameSync } = await vi.importActual<typeof fs>("node:fs");
    const target = fs.realpathSync(rc);
    let known: string[] | undefined;
    vi.spyOn(fs, "renameSync").mockImplementation((from, to) => {
      if (to === target) known ??= installedRcPaths();
      renameSync(from, to);
    });
    installShell("zsh", rc);
    expect(known).toEqual([rc]);
    expect(uninstallShell(rc)).toBe(true);
    expect(fs.readFileSync(actual, "utf8")).toBe("# h\u00e9\r\nexport X=1");
    expect(installedRcPaths()).toEqual([]);
    // Killed before the write: nothing to take out, and the file is forgotten.
    fs.writeFileSync(join(home, "shell-rc.json"), JSON.stringify([rc]));
    expect(uninstallShell(rc)).toBe(false);
    expect(installedRcPaths()).toEqual([]);
  } finally {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    fs.rmSync(home, { recursive: true, force: true });
  }
});
