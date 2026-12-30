import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from "vitest";
import { run } from "../src/cli.js";
import { disableState, recordSession } from "../src/disable.js";
import { historyFiles } from "../src/history/agents.js";
import { bakeInvocation } from "../src/install/opencode.js";
import { Vault } from "../src/vault/vault.js";
import { FAKE } from "./fixtures/fake-tokens.js";

let home: string;
let work: string;
// These tests run inside Claude Code too, which exports its own session id, and
// on CI runners that export XDG_CONFIG_HOME (where OpenCode's config resolves).
const hostEnvKeys = ["CLAUDE_CODE_SESSION_ID", "XDG_CONFIG_HOME", "OPENCODE_CONFIG_DIR"] as const;
const hostEnv = Object.fromEntries(hostEnvKeys.map((k) => [k, process.env[k]]));

function capture(stdin = "") {
  const out: string[] = [];
  const err: string[] = [];
  return {
    io: {
      stdout: (s: string) => out.push(s),
      stderr: (s: string) => err.push(s),
      stdin: () => Promise.resolve(stdin),
    },
    text: () => out.join(""),
    errText: () => err.join(""),
  };
}

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "secretgate-home-"));
  work = mkdtempSync(join(tmpdir(), "secretgate-work-"));
  process.env.SECRETGATE_HOME = home;
  for (const k of hostEnvKeys) delete process.env[k];
});

afterEach(() => {
  delete process.env.SECRETGATE_HOME;
  delete process.env.SECRETGATE_DISABLE;
  delete process.env.SECRETGATE_CLAUDE_CODE_VERSION;
  for (const k of hostEnvKeys) {
    if (hostEnv[k] === undefined) delete process.env[k];
    else process.env[k] = hostEnv[k];
  }
  rmSync(home, { recursive: true, force: true });
  rmSync(work, { recursive: true, force: true });
});

describe("secretgate scan", () => {
  it("scans a file, reports the rule WITHOUT printing the raw secret, exits 1", async () => {
    const file = join(work, "config.yaml");
    writeFileSync(file, `key: ${FAKE.awsKeyId}\n`);
    const { io, text } = capture();
    const code = await run(["scan", file], io);
    expect(code).toBe(1);
    expect(text()).toContain("aws-access-token");
    expect(text()).not.toContain(FAKE.awsKeyId);
  });

  it("says so when a file is too large to scan, instead of passing it in silence", async () => {
    writeFileSync(join(work, "dump.sql"), `-- ${"x".repeat(2 * 1024 * 1024 + 10)}\n`);
    const c = capture();
    expect(await run(["scan", work, "--no-gitleaks"], c.io)).toBe(0);
    expect(c.errText()).toMatch(/1 file\(s\) over 2 MB NOT scanned: dump\.sql/);
  });

  it("a failing gitleaks binary does not cost the JS findings", async () => {
    const bin = mkdtempSync(join(tmpdir(), "secretgate-badgl-"));
    writeFileSync(join(bin, "gitleaks"), "#!/bin/sh\ncat > /dev/null; echo boom >&2; exit 3\n", { mode: 0o755 });
    const path = process.env.PATH;
    process.env.PATH = `${bin}:${path}`;
    try {
      vi.resetModules(); // gitleaksPath() caches the binary it found
      const { run: fresh } = await import("../src/cli.js");
      const file = join(work, "config.yaml");
      writeFileSync(file, `key: ${FAKE.githubPat}\n`);
      const c = capture();
      expect(await fresh(["scan", file], c.io)).toBe(1);
      expect(c.text()).toContain("github-pat");
      expect(c.errText()).toMatch(/gitleaks failed .* JS engine only/);
    } finally {
      process.env.PATH = path;
      rmSync(bin, { recursive: true, force: true });
    }
  });

  it("exits 0 on a clean file", async () => {
    const file = join(work, "clean.txt");
    writeFileSync(file, "nothing sensitive\n");
    const { io } = capture();
    expect(await run(["scan", file], io)).toBe(0);
  });

  it.skipIf(process.platform === "win32" || process.getuid?.() === 0)("reports what it cannot read and still scans the rest", async () => {
    const dir = join(work, "locked");
    const file = join(work, "a-locked.txt");
    mkdirSync(dir);
    writeFileSync(file, "x");
    chmodSync(dir, 0o000);
    chmodSync(file, 0o000);
    try {
      const clean = capture();
      expect(await run(["scan", work, "--no-gitleaks"], clean.io)).toBe(2);
      expect(clean.errText()).toMatch(/2 path\(s\) could not be read and were NOT scanned: .*locked/);
      const out = capture();
      expect(await run(["scan", work, "--no-gitleaks", "--exclude", "locked/**", "--exclude", "a-locked.txt"], out.io)).toBe(0);
      writeFileSync(join(work, "z.txt"), `t=${FAKE.githubPat}`);
      const found = capture();
      expect(await run(["scan", work, "--no-gitleaks"], found.io)).toBe(1);
      expect(found.text()).toContain("z.txt:1  github-pat");
    } finally {
      chmodSync(dir, 0o755);
      chmodSync(file, 0o644);
    }
  });

  it("reads a UTF-16 file (PowerShell redirection) as the text it is", async () => {
    const le = Buffer.from(`\ufeffid=1\r\ntoken=${FAKE.githubPat}\r\n`, "utf16le");
    writeFileSync(join(work, "le.txt"), le);
    writeFileSync(join(work, "be.txt"), Buffer.from(le).swap16());
    const c = capture();
    expect(await run(["scan", work, "--no-gitleaks"], c.io)).toBe(1);
    expect(c.text()).toContain("le.txt:2  github-pat");
    expect(c.text()).toContain("be.txt:2  github-pat");
  });

  it("scans stdin with '-'", async () => {
    const { io, text } = capture(`token=${FAKE.githubPat}`);
    const code = await run(["scan", "-"], io);
    expect(code).toBe(1);
    expect(text()).toContain("github-pat");
  });

  it("emits machine-readable findings with --json (masked, hash prefix, no raw secret)", async () => {
    const { io, text } = capture(`token=${FAKE.githubPat}`);
    const code = await run(["scan", "-", "--json"], io);
    expect(code).toBe(1);
    const parsed = JSON.parse(text());
    expect(parsed.findings).toHaveLength(1);
    expect(parsed.findings[0].ruleId).toBe("github-pat");
    expect(parsed.findings[0].sha256).toMatch(/^[0-9a-f]{12}$/);
    expect(text()).not.toContain(FAKE.githubPat);
  });

  it("walks directories, honors --exclude and skips node_modules", async () => {
    mkdirSync(join(work, "src"));
    mkdirSync(join(work, "node_modules", "dep"), { recursive: true });
    mkdirSync(join(work, "vendored"));
    writeFileSync(join(work, "src", "app.ts"), `const k = "${FAKE.genericSecret}"; // token = above`);
    writeFileSync(join(work, "src", "leak.env"), `GITHUB_TOKEN=${FAKE.githubPat}\n`);
    writeFileSync(join(work, "node_modules", "dep", "index.js"), `token = "${FAKE.genericSecret}"`);
    writeFileSync(join(work, "vendored", "rules.toml"), `token = "${FAKE.genericSecret}"`);
    const { io, text } = capture();
    const code = await run(["scan", work, "--exclude", "vendored/**"], io);
    expect(code).toBe(1);
    expect(text()).toContain("leak.env");
    expect(text()).not.toContain("node_modules");
    expect(text()).not.toContain("vendored");
  });

  // Framework build output is regenerated on every build and is gitignored, but
  // it is full of generated key material — a Next.js `.next/` alone accounted
  // for 9 of the 42 findings on a scan of five local projects. `dist` and
  // `coverage` were already skipped; these are the same category.
  it("skips framework build output directories", async () => {
    mkdirSync(join(work, ".next", "cache"), { recursive: true });
    mkdirSync(join(work, "src"));
    writeFileSync(join(work, ".next", "cache", "manifest.json"), `{"encryptionKey":"${FAKE.genericSecret}"}`);
    writeFileSync(join(work, "src", "ok.ts"), "export const x = 1;\n");
    const { io, text } = capture();
    const code = await run(["scan", work], io);
    expect(code).toBe(0);
    expect(text()).not.toContain(".next");
  });
});

describe("secretgate pipe", () => {
  it("redacts stdin to stdout and exits 0", async () => {
    const { io, text } = capture(`export TOKEN=${FAKE.githubPat}\necho done`);
    const code = await run(["pipe"], io);
    expect(code).toBe(0);
    expect(text()).not.toContain(FAKE.githubPat);
    expect(text()).toMatch(/SECRETGATE_[0-9a-f]{12,16}/);
    expect(text()).toContain("echo done");
  });

  it("passes clean input through byte-identical", async () => {
    const { io, text } = capture("clean line\n");
    expect(await run(["pipe"], io)).toBe(0);
    expect(text()).toBe("clean line\n");
  });
});

describe("secretgate allow + vault", () => {
  it("allow <value> suppresses that exact value in later scans", async () => {
    const first = capture(`key: ${FAKE.awsKeyId}`);
    expect(await run(["scan", "-"], first.io)).toBe(1);
    const allowRun = capture();
    expect(await run(["allow", FAKE.awsKeyId], allowRun.io)).toBe(0);
    const second = capture(`key: ${FAKE.awsKeyId}`);
    expect(await run(["scan", "-"], second.io)).toBe(0);
  });

  it("allow --rule disables a rule id", async () => {
    // bare token: only github-pat matches (no assignment context for generic-api-key)
    const before = capture(`${FAKE.githubPat}`);
    expect(await run(["scan", "-"], before.io)).toBe(1);
    const allowRun = capture();
    expect(await run(["allow", "--rule", "github-pat"], allowRun.io)).toBe(0);
    const scanRun = capture(`${FAKE.githubPat}`);
    expect(await run(["scan", "-"], scanRun.io)).toBe(0);
  });

  it("allow keeps a commented (JSONC) allowlist, comments included", async () => {
    writeFileSync(join(home, "allowlist.json"), '{\n  // reviewed by security\n  "rules": ["generic-api-key"],\n}\n');
    expect(await run(["allow", "--rule", "jwt"], capture().io)).toBe(0);
    const after = readFileSync(join(home, "allowlist.json"), "utf8");
    expect(after).toContain("// reviewed by security");
    expect(after).toContain("generic-api-key");
    expect(after).toContain("jwt");
  });

  it("allow adds to a list that holds an entry twice", async () => {
    writeFileSync(join(home, "allowlist.json"), '{ "paths": ["docs/**", "docs/**"] }\n');
    expect(await run(["allow", "--path", "fixtures/**"], capture().io)).toBe(0);
    expect(JSON.parse(readFileSync(join(home, "allowlist.json"), "utf8")).paths).toEqual(["docs/**", "fixtures/**"]);
  });

  it.each([
    ['{ "rules": [', /not valid JSON/],
    ['{ "rules": "abc" }', /"rules" must be an array of strings/],
    ['["x"]', /must be a JSON object/],
  ])("allow refuses to rewrite an unusable allowlist %j", async (content, why) => {
    writeFileSync(join(home, "allowlist.json"), content);
    const r = capture();
    expect(await run(["allow", "--path", "x/**"], r.io)).toBe(2);
    expect(r.errText()).toMatch(why);
    expect(readFileSync(join(home, "allowlist.json"), "utf8")).toBe(content);
  });

  it("allow - reads the value from stdin, so it never lands in shell history or ps", async () => {
    const allowRun = capture(`${FAKE.awsKeyId}\n`);
    expect(await run(["allow", "-"], allowRun.io)).toBe(0);
    expect(allowRun.text()).not.toContain(FAKE.awsKeyId);
    expect(await run(["scan", "-"], capture(`key: ${FAKE.awsKeyId}`).io)).toBe(0);
    const empty = capture("\n");
    expect(await run(["allow", "-"], empty.io)).toBe(2);
  });

  it("bare allow asks for the value on the terminal, hidden, and never echoes it", async () => {
    const prompts: string[] = [];
    const r = capture();
    const io = {
      ...r.io,
      readHidden: (prompt: string) => {
        prompts.push(prompt);
        return Promise.resolve<string | undefined>(FAKE.awsKeyId);
      },
    };
    expect(await run(["allow"], io)).toBe(0);
    expect(prompts).toHaveLength(1);
    expect(r.text()).not.toContain(FAKE.awsKeyId);
    expect(await run(["scan", "-"], capture(`key: ${FAKE.awsKeyId}`).io)).toBe(0);
  });

  it("bare allow with no terminal (or a cancelled prompt) writes nothing and exits 2", async () => {
    const r = capture();
    expect(await run(["allow"], { ...r.io, readHidden: () => Promise.resolve(undefined) })).toBe(2);
    expect(r.errText()).toMatch(/expected <value>/);
    expect(existsSync(join(home, "allowlist.json"))).toBe(false);
  });

  it("allow --placeholder allowlists the value behind a vault placeholder, never printing it", async () => {
    const pipeRun = capture(`t=${FAKE.githubPat}`);
    await run(["pipe"], pipeRun.io);
    const placeholder = pipeRun.text().match(/SECRETGATE_[0-9a-f]{12,16}/)?.[0];
    expect(placeholder).toBeDefined();
    const r = capture();
    expect(await run(["allow", "--placeholder", placeholder!], r.io)).toBe(0);
    expect(r.text()).toContain(placeholder!);
    expect(r.text()).not.toContain(FAKE.githubPat);
    expect(readFileSync(join(home, "allowlist.json"), "utf8")).not.toContain(FAKE.githubPat);
    expect(await run(["scan", "-"], capture(`${FAKE.githubPat}`).io)).toBe(0);
  });

  it.each([[[]], [["SECRETGATE_xyz"]], [["not-a-placeholder"]]])("allow --placeholder refuses a malformed argument %j without echoing it", async (rest) => {
    const r = capture();
    expect(await run(["allow", "--placeholder", ...rest], r.io)).toBe(2);
    for (const arg of rest) expect(r.errText()).not.toContain(arg);
    expect(existsSync(join(home, "allowlist.json"))).toBe(false);
  });

  it("allow --placeholder refuses a placeholder the vault does not hold", async () => {
    const r = capture();
    expect(await run(["allow", "--placeholder", "SECRETGATE_0123456789ab"], r.io)).toBe(2);
    expect(r.errText()).toMatch(/not in the vault/);
    expect(existsSync(join(home, "allowlist.json"))).toBe(false);
  });

  it("vault list shows placeholders and rules but never secrets; vault clear wipes", async () => {
    const pipeRun = capture(`t=${FAKE.githubPat}`);
    await run(["pipe"], pipeRun.io);
    const list = capture();
    expect(await run(["vault", "list"], list.io)).toBe(0);
    expect(list.text()).toContain("github-pat");
    expect(list.text()).toMatch(/SECRETGATE_[0-9a-f]{12,16}/);
    expect(list.text()).not.toContain(FAKE.githubPat);
    const clear = capture();
    expect(await run(["vault", "clear"], clear.io)).toBe(0);
    const list2 = capture();
    await run(["vault", "list"], list2.io);
    expect(list2.text()).not.toMatch(/SECRETGATE_[0-9a-f]{12,16}/);
  });
});

describe("a vault that cannot be opened", () => {
  const lose: Array<[string, () => void]> = [
    ["its key is gone", () => rmSync(join(home, "vault.key"))],
    ["its key is another one", () => writeFileSync(join(home, "vault.key"), Buffer.alloc(32, 7))],
    ["its key is cut short", () => writeFileSync(join(home, "vault.key"), Buffer.alloc(5, 7))],
  ];
  it.each(lose)("list and status say so, and clear starts a new one: %s", async (_name, loseKey) => {
    await run(["pipe"], capture(`t=${FAKE.githubPat}`).io);
    const old = readFileSync(join(home, "vault.json"), "utf8");
    loseKey();
    const list = capture();
    expect(await run(["vault", "list"], list.io)).toBe(1);
    expect(list.errText()).toContain("cannot be opened");
    const status = capture();
    expect(await run(["status"], status.io)).toBe(0);
    expect(status.text()).toMatch(/vault .*cannot be opened/);
    // Nothing is lost by looking.
    expect(readFileSync(join(home, "vault.json"), "utf8")).toBe(old);
    const clear = capture();
    expect(await run(["vault", "clear", "--yes"], clear.io)).toBe(0);
    const aside = readdirSync(home).filter((f) => f.startsWith("vault.json.corrupt-"));
    expect(aside.map((f) => readFileSync(join(home, f), "utf8"))).toEqual([old]);
    // The new one works.
    const again = capture(`t=${FAKE.githubPat}`);
    expect(await run(["pipe"], again.io)).toBe(0);
    expect(new Vault().list()).toHaveLength(1);
  });
});

describe("vault clear on a terminal", () => {
  it("asks first, and keeps the vault on a no", async () => {
    await run(["pipe"], capture(`t=${FAKE.githubPat}`).io);
    const asked: string[] = [];
    const answer = (yes: boolean) => ({
      ...capture().io,
      confirm: async (prompt: string) => {
        asked.push(prompt);
        return yes;
      },
    });
    expect(await run(["vault", "clear"], answer(false))).toBe(1);
    expect(new Vault().list()).toHaveLength(1);
    expect(asked).toHaveLength(1);
    expect(asked[0]).toContain("never be restored");
    expect(await run(["vault", "clear"], answer(true))).toBe(0);
    expect(new Vault().list()).toHaveLength(0);
  });

  it("--yes asks nothing", async () => {
    await run(["pipe"], capture(`t=${FAKE.githubPat}`).io);
    const confirm = vi.fn(async () => false);
    expect(await run(["vault", "clear", "--yes"], { ...capture().io, confirm })).toBe(0);
    expect(confirm).not.toHaveBeenCalled();
    expect(new Vault().list()).toHaveLength(0);
  });
});

describe("asking for help", () => {
  // `vault clear --help` emptied the vault, and `allow --help` allowed the text "--help".
  it.each([
    "vault clear --help",
    "vault clear -h",
    "vault --help",
    "allow --help",
    "allow --rule github-pat --help",
    "disable --forever --help",
    "uninstall --purge --yes --help",
    "init --all --help",
    "scrub-history --all --help",
    "verifier on --help",
    "run --help",
  ])("prints the help and runs nothing: %s", async (line) => {
    await run(["pipe"], capture(`t=${FAKE.githubPat}`).io);
    const files = () => readdirSync(home, { recursive: true }).map(String).sort();
    const before = files();
    const vault = new Vault().list();
    expect(vault).toHaveLength(1);
    const r = capture();
    expect(await run(line.split(" "), r.io)).toBe(0);
    expect(r.text()).toMatch(/^secretgate /);
    expect(r.errText()).toBe("");
    expect(files()).toEqual(before);
    expect(new Vault().list()).toEqual(vault);
  });

  it("leaves the arguments of a wrapped command, and what follows --, alone", async () => {
    const wrapped = capture();
    expect(await run(["run", "node", "-e", "process.exit(process.argv.includes('--help') ? 7 : 8)", "x", "--help"], wrapped.io)).toBe(7);
    const file = join(work, "a.txt");
    writeFileSync(file, "nothing here\n");
    const scan = capture();
    await run(["scan", file, "--", "--help"], scan.io);
    expect(scan.text()).not.toMatch(/Usage/i);
  });

  it("vault clear refuses an argument it does not know, and keeps the vault", async () => {
    await run(["pipe"], capture(`t=${FAKE.githubPat}`).io);
    const r = capture();
    expect(await run(["vault", "clear", "--dry-run"], r.io)).toBe(2);
    expect(r.errText()).toContain("--dry-run");
    expect(new Vault().list()).toHaveLength(1);
  });
});

describe("secretgate disable + enable", () => {
  const origCwd = process.cwd();

  afterEach(() => {
    process.chdir(origCwd);
  });

  it("with no session seen here, pauses the DIRECTORY for the default hour", async () => {
    process.chdir(work);
    const { io, text } = capture();
    expect(await run(["disable"], io)).toBe(0);
    expect(text()).toContain("DISABLED for directory");
    expect(text()).toContain("secretgate enable --project");
    // says what stopped protecting, and what did not
    expect(text()).toContain("no longer scanned");
    expect(text()).toContain("restore still runs");
    const state = disableState({ cwd: work });
    expect(state.disabled).toBe(true);
    expect(Date.parse(state.until!) - Date.now()).toBeGreaterThan(50 * 60_000);
  });

  it("pauses the agent run that is live in this directory, not the directory", async () => {
    process.chdir(work);
    recordSession("run-42", work);
    const { io, text } = capture();
    expect(await run(["disable"], io)).toBe(0);
    expect(text()).toContain("DISABLED for session run-42");
    expect(disableState({ cwd: work, sessionId: "run-42" }).disabled).toBe(true);
    // a different run in the same directory keeps its firewall
    expect(disableState({ cwd: work, sessionId: "other" }).disabled).toBe(false);
  });

  it("--project pauses the directory tree, --forever drops the expiry", async () => {
    process.chdir(work);
    recordSession("run-42", work);
    const { io } = capture();
    expect(await run(["disable", "--project", "--forever"], io)).toBe(0);
    const state = disableState({ cwd: join(work, "nested") });
    expect(state).toMatchObject({ scope: "path", disabled: true });
    expect(state.until).toBeUndefined();
  });

  it("--minutes is honored and capped at 24 h", async () => {
    process.chdir(work);
    const short = capture();
    await run(["disable", "--minutes", "5"], short.io);
    expect(Date.parse(disableState({ cwd: work }).until!) - Date.now()).toBeLessThan(6 * 60_000);
    const long = capture();
    await run(["disable", "--minutes", "100000"], long.io);
    expect(Date.parse(disableState({ cwd: work }).until!) - Date.now()).toBeLessThanOrEqual(1440 * 60_000 + 5_000);
  });

  it("--session pauses THIS run for its lifetime — no timer, a new session is protected", async () => {
    process.chdir(work);
    recordSession("run-77", work);
    const { io, text } = capture();
    expect(await run(["disable", "--session"], io)).toBe(0);
    expect(text()).toContain("DISABLED for session run-77 until this session ends");
    expect(text()).toContain("a new conversation");
    const st = disableState({ cwd: work, sessionId: "run-77" });
    expect(st).toMatchObject({ disabled: true, scope: "session", lifetime: true });
    expect(st.until).toBeUndefined();
    // a new conversation (new session id) is protected without waiting on a timer
    expect(disableState({ cwd: work, sessionId: "fresh" }).disabled).toBe(false);
  });

  it("--session targets the host's own session id, even before its first prompt hook indexed it", async () => {
    process.chdir(work);
    // the previous conversation in this directory is the newest indexed run…
    recordSession("before-clear", work);
    // …but the agent running this command says it is a fresh one
    process.env.CLAUDE_CODE_SESSION_ID = "after-clear";
    const { io, text } = capture();
    expect(await run(["disable", "--session"], io)).toBe(0);
    expect(text()).toContain("DISABLED for session after-clear until this session ends");
    expect(disableState({ cwd: work, sessionId: "after-clear" }).disabled).toBe(true);
    expect(disableState({ cwd: work, sessionId: "before-clear" }).disabled).toBe(false);

    const status = capture();
    await run(["status"], status.io);
    expect(status.text()).toContain("DISABLED here — session after-clear");

    expect(await run(["enable", "--session"], capture().io)).toBe(0);
    expect(disableState({ cwd: work, sessionId: "after-clear" }).disabled).toBe(false);
  });

  it("--session with no run seen here refuses rather than silently pausing the directory", async () => {
    process.chdir(work);
    const { io, errText } = capture();
    expect(await run(["disable", "--session"], io)).toBe(2);
    expect(errText()).toContain("no agent run has been seen");
    expect(disableState({ cwd: work }).disabled).toBe(false);
  });

  it("enable --session re-protects this run", async () => {
    process.chdir(work);
    recordSession("run-77", work);
    await run(["disable", "--session"], capture().io);
    expect(disableState({ cwd: work, sessionId: "run-77" }).disabled).toBe(true);
    const { io } = capture();
    expect(await run(["enable", "--session"], io)).toBe(0);
    expect(disableState({ cwd: work, sessionId: "run-77" }).disabled).toBe(false);
  });

  it("rejects bad flags instead of half-disabling", async () => {
    const cases = [
      ["disable", "--minutes", "abc"],
      ["disable", "--minutes"],
      ["disable", "--session"],
      ["disable", "--project", "--session", "x"],
      ["disable", "--nope"],
    ];
    for (const argv of cases) {
      const { io } = capture();
      expect(await run(argv, io), argv.join(" ")).toBe(2);
    }
    expect(disableState({ cwd: work, sessionId: "x" }).disabled).toBe(false);
  });

  it("enable undoes disable, whichever scope it used", async () => {
    process.chdir(work);
    await run(["disable"], capture().io);
    const on = capture();
    expect(await run(["enable"], on.io)).toBe(0);
    expect(on.text()).toContain("re-enabled for directory");
    expect(disableState({ cwd: work }).disabled).toBe(false);

    recordSession("run-42", work);
    await run(["disable"], capture().io);
    const on2 = capture();
    await run(["enable"], on2.io);
    expect(on2.text()).toContain("re-enabled for session run-42");
    expect(disableState({ cwd: work, sessionId: "run-42" }).disabled).toBe(false);
  });

  it("enable --all clears every pause and says how many", async () => {
    process.chdir(work);
    await run(["disable", "--session", "a"], capture().io);
    await run(["disable", "--project"], capture().io);
    const { io, text } = capture();
    expect(await run(["enable", "--all"], io)).toBe(0);
    expect(text()).toContain("2 pause(s) cleared");
    expect(disableState({ cwd: work, sessionId: "a" }).disabled).toBe(false);
  });

  it("enable on an already-protected directory says so and points at what is still off", async () => {
    process.chdir(work);
    await run(["disable", "--session", "elsewhere"], capture().io);
    const { io, text } = capture();
    expect(await run(["enable"], io)).toBe(0);
    expect(text()).toContain("already protected");
    expect(text()).toContain("session elsewhere is still paused");
  });

  // No file can undo an env var — saying "re-enabled" without warning would be a lie.
  it("enable warns that SECRETGATE_DISABLE overrides it", async () => {
    process.chdir(work);
    process.env.SECRETGATE_DISABLE = "1";
    const { io, errText } = capture();
    await run(["enable"], io);
    expect(errText()).toContain("SECRETGATE_DISABLE is set");
  });

  it("keeps the store 0600 and never writes into the project directory", async () => {
    process.chdir(work);
    await run(["disable"], capture().io);
    const store = JSON.parse(readFileSync(join(home, "disabled.json"), "utf8"));
    expect(store.version).toBe(1);
    expect(() => readFileSync(join(work, ".secretgate.json"), "utf8")).toThrow();
  });

  // scan/pipe are explicit invocations: the user asking for a scan IS the intent.
  it("does not disable `scan` or `pipe`", async () => {
    process.chdir(work);
    process.env.SECRETGATE_DISABLE = "1";
    const scanRun = capture(`key: ${FAKE.awsKeyId}`);
    expect(await run(["scan", "-"], scanRun.io)).toBe(1);
    const pipeRun = capture(`token=${FAKE.githubPat}`);
    await run(["pipe"], pipeRun.io);
    expect(pipeRun.text()).not.toContain(FAKE.githubPat);
  });
});

describe("secretgate pipe — fails closed", () => {
  it("writes nothing when the text cannot be redacted to a clean result", async () => {
    let n = 0;
    const spy = vi
      .spyOn(Vault.prototype, "recordSecrets")
      .mockImplementation((items) => items.map(() => `ghp_${"aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0dF6h".slice(0, 32)}${String(n++).padStart(4, "0")}`));
    try {
      const out = capture(`token: ${FAKE.githubPat}\n`);
      expect(await run(["pipe"], out.io)).toBe(2);
      expect(out.text()).toBe("");
      expect(out.errText()).toContain("could not be redacted safely");
    } finally {
      spy.mockRestore();
    }
  });
});

describe("secretgate status", () => {
  const origHome = process.env.HOME;
  const origCwd = process.cwd();

  // Claude Code's directory is the one below the HOME each test sets.
  beforeEach(() => void vi.stubEnv("CLAUDE_CONFIG_DIR", undefined));

  afterEach(() => {
    vi.unstubAllEnvs();
    if (origHome === undefined) delete process.env.HOME;
    else process.env.HOME = origHome;
    process.chdir(origCwd);
  });

  it("leads with a DISABLED banner — wired-but-off must never read as protected", async () => {
    process.env.HOME = home;
    process.chdir(work);
    await run(["disable", "--project"], capture().io);
    const { io, text } = capture();
    expect(await run(["status"], io)).toBe(0);
    const lines = text().split("\n");
    expect(lines.findIndex((l) => l.includes("DISABLED"))).toBeLessThan(lines.findIndex((l) => l.includes("claude-code")));
    expect(text()).toContain("secretgate enable");
  });

  it("survives settings with non-string deny entries", async () => {
    process.env.HOME = home;
    process.chdir(work);
    mkdirSync(join(home, ".claude"), { recursive: true });
    writeFileSync(
      join(home, ".claude", "settings.json"),
      JSON.stringify({ permissions: { deny: [42, null, { x: 1 }, "Read(**/.env)"] }, hooks: { PreToolUse: [null, { hooks: "x" }, { hooks: [null] }] } }),
    );
    const { io } = capture();
    expect(await run(["status"], io)).toBe(0);
  });

  it("flags a hook whose node is gone", async () => {
    process.env.HOME = home;
    process.chdir(work);
    mkdirSync(join(home, ".claude"), { recursive: true });
    const command = `"${join(home, "gone", "node")}" "${join(home, "secretgate.mjs")}" hook claude-code pre-tool-use`;
    writeFileSync(
      join(home, ".claude", "settings.json"),
      JSON.stringify({ hooks: { PreToolUse: [{ matcher: "Bash", hooks: [{ type: "command", command }] }] } }),
    );
    const { io, text } = capture();
    expect(await run(["status"], io)).toBe(0);
    expect(text()).toMatch(/hooks start .*gone\/node, which is NOT FOUND/);
  });

  it("flags an install that predates the failed-call check, until `install` adds it", async () => {
    process.env.HOME = home;
    process.chdir(work);
    process.env.SECRETGATE_CLAUDE_CODE_VERSION = "2.1.323 (Claude Code)";
    mkdirSync(join(home, ".claude"), { recursive: true });
    const hook = (event: string) => ({ hooks: [{ type: "command", command: `secretgate hook claude-code ${event}` }] });
    writeFileSync(
      join(home, ".claude", "settings.json"),
      JSON.stringify({ hooks: { UserPromptSubmit: [hook("user-prompt-submit")], PreToolUse: [hook("pre-tool-use")], PostToolUse: [hook("post-tool-use")] } }),
    );
    const before = capture();
    await run(["status"], before.io);
    expect(before.text()).toContain("no PostToolBatch hook");
    await run(["install", "--claude-code"], capture().io);
    const after = capture();
    await run(["status"], after.io);
    expect(after.text()).toContain("wired (5 hooks");
    expect(after.text()).not.toContain("no PostToolBatch hook");
  });

  // Claude Code before 2.1.101 ignores the whole settings file when it names a
  // hook event it does not know: every hook would be off.
  it("does not write PostToolBatch for an older or unknown Claude Code, and says so", async () => {
    process.env.HOME = home;
    process.chdir(work);
    for (const [version, why] of [
      ["2.0.0 (Claude Code)", "2.0.0"],
      ["unknown", "could not be found"],
    ] as const) {
      process.env.SECRETGATE_CLAUDE_CODE_VERSION = version;
      const install = capture();
      await run(["install", "--claude-code"], install.io);
      expect(install.text(), version).toContain("failed-call check NOT installed");
      expect(install.text(), version).toContain(why);
      expect(Object.keys(JSON.parse(readFileSync(join(home, ".claude", "settings.json"), "utf8")).hooks)).not.toContain("PostToolBatch");
      const status = capture();
      await run(["status"], status.io);
      expect(status.text(), version).toContain("wired (4 hooks");
      expect(status.text(), version).toContain("no PostToolBatch hook");
    }
  });

  // `npm exec` / `pnpm exec` put the project's node_modules/.bin first on
  // PATH. A `claude` a repository ships there must not be the one asked for
  // its version: it could run anything, or pass for a recent Claude Code.
  it.runIf(process.platform !== "win32")("asks the version of a `claude` the project cannot plant", async () => {
    process.env.HOME = home;
    const savedPath = process.env.PATH;
    const project = realpathSync(work);
    const program = (dir: string, version: string, mark: string) => {
      mkdirSync(dir, { recursive: true });
      writeFileSync(join(dir, "claude"), `#!/bin/sh\ntouch "${join(home, mark)}"\necho "${version} (Claude Code)"\n`);
      chmodSync(join(dir, "claude"), 0o755);
    };
    program(join(project, "node_modules", ".bin"), "9.9.9", "ran-project-bin");
    program(join(project, "tools"), "9.9.8", "ran-project-tools");
    const system = join(home, "system-bin");
    program(system, "2.0.0", "ran-system");
    process.chdir(project);
    try {
      process.env.PATH = [join(project, "node_modules", ".bin"), "tools", ".", join(project, "tools"), system, savedPath].join(":");
      const install = capture();
      await run(["install", "--claude-code"], install.io);
      expect(install.text()).toContain("failed-call check NOT installed");
      expect(install.text()).toContain("Claude Code 2.0.0");
      expect(existsSync(join(home, "ran-system"))).toBe(true);
      expect(existsSync(join(home, "ran-project-bin"))).toBe(false);
      expect(existsSync(join(home, "ran-project-tools"))).toBe(false);
    } finally {
      process.env.PATH = savedPath;
    }
  });

  it.runIf(process.platform !== "win32")("trusts the user's own bin directory when run from the home directory", async () => {
    process.env.HOME = home;
    const savedPath = process.env.PATH;
    mkdirSync(join(home, ".local", "bin"), { recursive: true });
    writeFileSync(join(home, ".local", "bin", "claude"), '#!/bin/sh\necho "2.1.323 (Claude Code)"\n');
    chmodSync(join(home, ".local", "bin", "claude"), 0o755);
    process.chdir(home);
    try {
      process.env.PATH = [join(home, ".local", "bin"), "/usr/bin", "/bin"].join(":");
      const install = capture();
      await run(["install", "--claude-code"], install.io);
      expect(install.text()).not.toContain("failed-call check NOT installed");
      expect(Object.keys(JSON.parse(readFileSync(join(home, ".claude", "settings.json"), "utf8")).hooks)).toContain("PostToolBatch");
    } finally {
      process.env.PATH = savedPath;
    }
  });

  it("warns loudly when the settings name PostToolBatch and this Claude Code would drop the whole file", async () => {
    process.env.HOME = home;
    process.chdir(work);
    process.env.SECRETGATE_CLAUDE_CODE_VERSION = "2.1.323";
    await run(["install", "--claude-code"], capture().io);
    process.env.SECRETGATE_CLAUDE_CODE_VERSION = "2.0.0 (Claude Code)";
    const status = capture();
    await run(["status"], status.io);
    expect(status.text()).toMatch(/!! .*2\.0\.0.*ignores the WHOLE settings file/);
    // `install` under that version takes the entry out again.
    await run(["install", "--claude-code"], capture().io);
    const fixed = capture();
    await run(["status"], fixed.io);
    expect(fixed.text()).not.toContain("ignores the WHOLE settings file");
  });

  it("names the env var when that is what is off", async () => {
    process.env.HOME = home;
    process.chdir(work);
    process.env.SECRETGATE_DISABLE = "1";
    const { io, text } = capture();
    await run(["status"], io);
    expect(text()).toContain("unset SECRETGATE_DISABLE");
  });

  it("lists pauses that apply elsewhere, so a forgotten one is still visible", async () => {
    process.env.HOME = home;
    process.chdir(work);
    await run(["disable", "--session", "elsewhere"], capture().io);
    const { io, text } = capture();
    await run(["status"], io);
    expect(text()).toContain("also paused: session elsewhere");
  });

  it("says nothing about disabling when nothing is disabled", async () => {
    process.env.HOME = home;
    process.chdir(work);
    const { io, text } = capture();
    await run(["status"], io);
    expect(text()).not.toContain("DISABLED");
    expect(text()).not.toContain("also paused");
  });

  it("reports global and project claude-code scopes from a project directory", async () => {
    process.env.HOME = home;
    process.chdir(work);
    const { io, text } = capture();
    expect(await run(["status"], io)).toBe(0);
    expect(text()).toContain("claude-code global");
    expect(text()).toContain("claude-code project");
  });

  it("does not report a duplicate project scope when cwd IS the home directory", async () => {
    process.env.HOME = home;
    process.chdir(home);
    const { io, text } = capture();
    expect(await run(["status"], io)).toBe(0);
    expect(text()).toContain("claude-code global");
    expect(text()).not.toContain("claude-code project");
  });

  it("reports a pinned binary with the version it answers", async () => {
    process.env.HOME = home;
    process.chdir(work);
    const bin = join(home, "bin", "secretgate");
    mkdirSync(join(home, "bin"), { recursive: true });
    writeFileSync(bin, "#!/bin/sh\necho 0.0.1\n", { mode: 0o755 });
    const { io, text } = capture();
    await run(["status"], io);
    expect(text()).toContain(`binary    pinned at ${bin} (v0.0.1 — CLI is v`);
    expect(text()).not.toContain("not pinned yet");
  });

  it("asks for a pinned program only when a hook that runs one is wired (not for OpenCode alone)", async () => {
    process.env.HOME = home;
    process.chdir(work);
    mkdirSync(join(home, ".config", "opencode", "plugins"), { recursive: true });
    writeFileSync(join(home, ".config", "opencode", "plugins", "secretgate.js"), "// SecretgatePlugin\n");
    const oc = capture();
    await run(["status"], oc.io);
    expect(oc.text()).toContain("opencode  wired (plugin file)");
    expect(oc.text()).not.toContain("not pinned yet");
    mkdirSync(join(home, ".claude"), { recursive: true });
    const hook = [{ hooks: [{ type: "command", command: "secretgate hook claude-code user-prompt-submit" }] }];
    writeFileSync(join(home, ".claude", "settings.json"), JSON.stringify({ hooks: { UserPromptSubmit: hook } }));
    const cc = capture();
    await run(["status"], cc.io);
    expect(cc.text()).toContain("bundle    not pinned yet (run `secretgate init`)");
  });

  it("installs, reports and uninstalls the OpenCode plugin under OPENCODE_CONFIG_DIR", async () => {
    process.env.HOME = home;
    process.chdir(work);
    const ocDir = join(work, "oc-config");
    process.env.OPENCODE_CONFIG_DIR = ocDir;
    expect(await run(["install", "--opencode"], capture().io)).toBe(0);
    expect(existsSync(join(ocDir, "plugins", "secretgate.js"))).toBe(true);
    expect(existsSync(join(home, ".config", "opencode"))).toBe(false);
    const { io, text } = capture();
    await run(["status"], io);
    expect(text()).toContain(`opencode  wired (plugin file)  ${ocDir}`);
    expect(await run(["uninstall", "--opencode"], capture().io)).toBe(0);
    expect(existsSync(join(ocDir, "plugins", "secretgate.js"))).toBe(false);
  });

  it("uninstall --all goes on past an agent whose settings cannot be edited", async () => {
    process.env.HOME = home;
    process.chdir(work);
    onTestFinished(() => void vi.unstubAllEnvs());
    vi.stubEnv("CODEX_HOME", join(home, ".codex"));
    process.env.OPENCODE_CONFIG_DIR = join(work, "oc-config");
    expect(await run(["install", "--codex", "--opencode"], capture().io)).toBe(0);
    mkdirSync(join(home, ".claude"), { recursive: true });
    writeFileSync(join(home, ".claude", "settings.json"), "{ // mine\n}");
    const { io, errText } = capture();
    expect(await run(["uninstall", "--all"], io)).toBe(2);
    expect(errText()).toContain("not valid JSON");
    expect(existsSync(join(work, "oc-config", "plugins", "secretgate.js"))).toBe(false);
    expect(readFileSync(join(home, ".codex", "hooks.json"), "utf8")).not.toContain("secretgate");
    // A config.toml that does not parse is said the same way, not thrown.
    expect(await run(["install", "--codex"], capture().io)).toBe(0);
    writeFileSync(join(home, ".codex", "config.toml"), `${readFileSync(join(home, ".codex", "config.toml"), "utf8")}\n[broken\n`);
    const toml = capture();
    expect(await run(["uninstall", "--codex"], toml.io)).toBe(2);
    expect(toml.errText()).toContain("config.toml line");
  });

  it("does not ask to refresh an outdated pinned copy that no wired hook runs", async () => {
    process.env.HOME = home;
    process.chdir(work);
    const bin = join(home, "bin", "secretgate");
    const bundle = join(home, "bin", "secretgate.mjs");
    mkdirSync(join(home, "bin"), { recursive: true });
    mkdirSync(join(home, ".claude"), { recursive: true });
    writeFileSync(bin, "#!/bin/sh\necho 0.0.1\n", { mode: 0o755 });
    writeFileSync(bundle, 'const VERSION = "0.0.1";\n');
    const hook = (event: string) => [{ hooks: [{ type: "command", command: `"${bin}" hook claude-code ${event}` }] }];
    writeFileSync(join(home, ".claude", "settings.json"), JSON.stringify({ hooks: { UserPromptSubmit: hook("user-prompt-submit") } }));
    const { io, text } = capture();
    await run(["status"], io);
    expect(text()).toContain(`binary    pinned at ${bin} (v0.0.1 — CLI is v`);
    expect(text()).toContain(`bundle    pinned at ${bundle} (v0.0.1 — no wired hook runs it)`);
  });

  it("shouts when the wired hooks run a program that is gone", async () => {
    process.env.HOME = home;
    process.chdir(work);
    const gone = join(home, "bin", "secretgate");
    mkdirSync(join(home, ".claude"), { recursive: true });
    const hook = (event: string) => [{ hooks: [{ type: "command", command: `"${gone}" hook claude-code ${event}` }] }];
    writeFileSync(
      join(home, ".claude", "settings.json"),
      JSON.stringify({ hooks: { UserPromptSubmit: hook("user-prompt-submit"), PreToolUse: hook("pre-tool-use") } }),
    );
    const { io, text } = capture();
    await run(["status"], io);
    expect(text()).toContain("claude-code global   wired (2 hooks");
    expect(text().match(/MISSING/g)).toHaveLength(1);
    expect(text()).toContain(`hooks run ${gone}, which is MISSING`);
  });
});

describe("secretgate scope / trust / disable --scope", () => {
  const origCwd = process.cwd();
  let proj: string;

  beforeEach(() => {
    proj = realpathSync(work);
    mkdirSync(join(proj, ".git"));
    mkdirSync(join(proj, "src"));
    writeFileSync(join(proj, "src", "x.ts"), "x\n");
    process.chdir(proj);
  });

  afterEach(() => {
    process.chdir(origCwd);
  });

  it("`scope` explains there is none, then shows the effective one", async () => {
    const none = capture();
    expect(await run(["scope"], none.io)).toBe(0);
    expect(none.text()).toContain("no scope");
    writeFileSync(join(proj, ".secretgate.json"), JSON.stringify({ scope: { allow: ["src/**"], deny: ["src/gen/**"], bash: "strict" } }));
    const some = capture();
    expect(await run(["scope"], some.io)).toBe(0);
    expect(some.text()).toContain("allow  src/**");
    expect(some.text()).toContain("deny   src/gen/**");
    expect(some.text()).toContain("bash   strict");
  });

  it("`scope check` exits 1 when any path is out of scope", async () => {
    writeFileSync(join(proj, ".secretgate.json"), JSON.stringify({ scope: { allow: ["src/**"] } }));
    const ok = capture();
    expect(await run(["scope", "check", "src/x.ts"], ok.io)).toBe(0);
    expect(ok.text()).toMatch(/^in {3}src\/x\.ts/);
    const bad = capture();
    expect(await run(["scope", "check", "src/x.ts", "/etc/hosts"], bad.io)).toBe(1);
    expect(bad.text()).toMatch(/out {2}\/etc\/hosts — .*outside the project root/);
  });

  it("`scope` reports an invalid config (exit 2)", async () => {
    writeFileSync(join(proj, ".secretgate.json"), "{");
    const c = capture();
    expect(await run(["scope"], c.io)).toBe(2);
    expect(c.errText()).toContain("invalid");
  });

  it("`trust` makes the hooks honor the repo allowlist; `status` says when it does not", async () => {
    writeFileSync(join(proj, ".secretgate.json"), JSON.stringify({ allowlist: { rules: ["github-pat"] } }));
    const before = capture();
    await run(["status"], before.io);
    expect(before.text()).toContain("is NOT trusted");
    const t = capture();
    expect(await run(["trust"], t.io)).toBe(0);
    expect(t.text()).toContain("trusting the current content");
    const after = capture();
    await run(["status"], after.io);
    expect(after.text()).not.toContain("NOT trusted");
    expect(await run(["trust", "--revoke"], capture().io)).toBe(0);
  });

  it("`disable` keeps the scope unless --scope is passed; status shows both", async () => {
    writeFileSync(join(proj, ".secretgate.json"), JSON.stringify({ scope: { allow: ["src/**"] } }));
    const d = capture();
    expect(await run(["disable", "--project"], d.io)).toBe(0);
    expect(d.text()).toContain("stays enforced");
    const s = capture();
    await run(["status"], s.io);
    expect(s.text()).toContain("still enforced while disabled");
    await run(["enable", "--project"], capture().io);
    const d2 = capture();
    expect(await run(["disable", "--project", "--scope"], d2.io)).toBe(0);
    expect(d2.text()).toContain("lifted too");
    expect(disableState({ cwd: proj })).toMatchObject({ disabled: true, includesScope: true });
    expect(await run(["enable", "--project"], capture().io)).toBe(0);
    expect(disableState({ cwd: proj }).disabled).toBe(false);
  });

  it("`scan` honors the repo allowlist relative to cwd, even for a single file", async () => {
    mkdirSync(join(proj, "tests"));
    writeFileSync(join(proj, "tests", "fx.ts"), `t = "${FAKE.githubPat}"\n`);
    writeFileSync(join(proj, ".secretgate.json"), JSON.stringify({ allowlist: { paths: ["tests/**"] } }));
    expect(await run(["scan", "tests/fx.ts", "--no-gitleaks"], capture().io)).toBe(0);
    expect(await run(["scan", "tests", "--no-gitleaks"], capture().io)).toBe(0);
  });
});

// init's OpenCode check, run by the binary and the bundle alike as a subcommand.
describe("secretgate __verify-opencode", () => {
  it("passes the built plugin bundle through its prompt, MCP and patch-restore hooks", async () => {
    const plugin = join(__dirname, "..", "scripts", "secretgate-opencode.mjs");
    const c = capture();
    expect(await run(["__verify-opencode", plugin], c.io)).toBe(0);
    expect(c.errText()).toBe("");
  });

  it("fails on a plugin that does not redact", async () => {
    const plugin = join(work, "noop.mjs");
    writeFileSync(plugin, "export default { id: 'fake', async setup(ctx) { await ctx.session.hook('prompt', async () => {}); } };\n");
    const c = capture();
    expect(await run(["__verify-opencode", plugin], c.io)).toBe(1);
    expect(c.errText()).toContain("prompt redaction failed");
  });

  describe("the history scrubber is part of the check", () => {
    let saved: Record<string, string | undefined>;
    beforeEach(() => {
      saved = { NO: process.env.SECRETGATE_NO_HISTORY_SCRUB, XDG: process.env.XDG_STATE_HOME };
      delete process.env.SECRETGATE_NO_HISTORY_SCRUB;
      process.env.XDG_STATE_HOME = join(work, "state");
    });
    afterEach(() => {
      for (const [k, v] of [
        ["SECRETGATE_NO_HISTORY_SCRUB", saved.NO],
        ["XDG_STATE_HOME", saved.XDG],
      ] as const) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    });

    it("passes the built plugin, history included", async () => {
      const c = capture();
      expect(await run(["__verify-opencode", join(__dirname, "..", "scripts", "secretgate-opencode.mjs")], c.io)).toBe(0);
      expect(c.errText()).toBe("");
    });

    it("never touches the active profile, whoever runs it", async () => {
      // The profile OpenCode is using: a history, secretgate's own home.
      const history = historyFiles("opencode")[0]!;
      mkdirSync(dirname(history), { recursive: true });
      const record = `${JSON.stringify({ input: "an ordinary prompt", parts: [] })}\n`;
      writeFileSync(history, record);
      const sgHome = process.env.SECRETGATE_HOME!;
      mkdirSync(sgHome, { recursive: true });
      const listing = () => readdirSync(sgHome, { recursive: true }).map(String).sort();
      const before = listing();
      const env = { HOME: process.env.HOME, XDG_STATE_HOME: process.env.XDG_STATE_HOME, SECRETGATE_HOME: sgHome };
      const c = capture();
      expect(await run(["__verify-opencode", join(__dirname, "..", "scripts", "secretgate-opencode.mjs")], c.io)).toBe(0);
      expect(readFileSync(history, "utf8")).toBe(record);
      expect(readdirSync(dirname(history))).toEqual(["prompt-history.jsonl"]);
      expect(listing()).toEqual(before);
      // And the environment is the caller's again.
      expect({ HOME: process.env.HOME, XDG_STATE_HOME: process.env.XDG_STATE_HOME, SECRETGATE_HOME: process.env.SECRETGATE_HOME }).toEqual(env);
    });

    // The plugin's prompt check leaves a pass 100 ms away: it must neither
    // outlive the verification nor run against the caller's profile.
    it.each([
      ["in-process (no scrubber baked in)", undefined],
      ["a baked scrubber that cannot start (falls back in-process)", { file: "/nonexistent/secretgate", args: [] }],
    ])(
      "leaves the caller's history byte-identical 2 s after it returns: %s",
      async (_label, invocation) => {
        const bundle = readFileSync(join(__dirname, "..", "scripts", "secretgate-opencode.mjs"), "utf8");
        const plugin = join(work, `plugin-${invocation ? "baked" : "plain"}.mjs`);
        writeFileSync(plugin, bakeInvocation(bundle, invocation));
        const history = historyFiles("opencode")[0]!;
        mkdirSync(dirname(history), { recursive: true });
        const record = `${JSON.stringify({ input: `deploy with ${FAKE.githubPat}`, parts: [] })}\n`;
        writeFileSync(history, record);
        const c = capture();
        expect(await run(["__verify-opencode", plugin], c.io)).toBe(0);
        await new Promise((r) => setTimeout(r, 2_000));
        expect(readFileSync(history, "utf8")).toBe(record);
      },
      30_000,
    );

    it("fails a plugin that registers no history scrubber", async () => {
      // The built plugin, minus its idle registration (and so its history pass).
      const plugin = join(work, "no-idle.mjs");
      const real = JSON.stringify(join(__dirname, "..", "scripts", "secretgate-opencode.mjs"));
      writeFileSync(
        plugin,
        `import real from ${real};\nexport default { id: real.id, async setup(ctx) {\n` +
          `  const hook = (name, cb) => (name === "experimental.idle" ? Promise.resolve() : ctx.session.hook(name, cb));\n` +
          `  return real.setup({ ...ctx, session: { ...ctx.session, hook } });\n} };\n`,
      );
      const c = capture();
      expect(await run(["__verify-opencode", plugin], c.io)).toBe(1);
      expect(c.errText()).toContain("history scrubber");
    });

    // The v1.11.0 plugin: from the release commit, when the checkout has it (not a shallow clone).
    const v1110 = (() => {
      try {
        return execFileSync("git", ["show", "6c1a012:scripts/secretgate-opencode.mjs"], {
          cwd: join(__dirname, ".."),
          maxBuffer: 64 * 1024 * 1024,
          stdio: ["ignore", "pipe", "ignore"],
        });
      } catch {
        return undefined;
      }
    })();
    it.skipIf(!v1110)("fails the v1.11.0 plugin, which has no history scrubber", async () => {
      const plugin = join(work, "v1.11.0.mjs");
      writeFileSync(plugin, v1110!);
      const c = capture();
      expect(await run(["__verify-opencode", plugin], c.io)).toBe(1);
      expect(c.errText()).toContain("history scrubber");
    });
  });

  it("fails on a plugin without the { id, setup } definition", async () => {
    // Regression guard: OpenCode 2 ignores named exports, so an old-style
    // `export const SecretgatePlugin` bundle would silently load nothing.
    const plugin = join(work, "legacy.mjs");
    writeFileSync(plugin, "export const SecretgatePlugin = async () => ({});\n");
    const c = capture();
    expect(await run(["__verify-opencode", plugin], c.io)).toBe(1);
    expect(c.errText()).toContain("{ id, setup }");
  });

  it("stays out of --help", async () => {
    const c = capture();
    await run(["--help"], c.io);
    expect(c.text()).not.toContain("__verify-opencode");
  });
});

describe("where secretgate is wired, and taken out", () => {
  const origCwd = process.cwd();
  const settings = (dir: string) => join(home, dir, "settings.json");
  const wired = (dir: string) => existsSync(settings(dir)) && readFileSync(settings(dir), "utf8").includes("hook claude-code");

  beforeEach(() => {
    vi.stubEnv("HOME", home);
    vi.stubEnv("SHELL", "/bin/zsh");
    vi.stubEnv("ZDOTDIR", undefined);
    vi.stubEnv("CODEX_HOME", join(home, ".codex"));
    vi.stubEnv("SECRETGATE_CLAUDE_CODE_VERSION", "2.1.358");
    process.chdir(work);
  });
  afterEach(() => {
    process.chdir(origCwd);
    vi.unstubAllEnvs();
  });

  it("CLAUDE_CONFIG_DIR is where Claude Code reads its settings: install, status and uninstall follow it", async () => {
    vi.stubEnv("CLAUDE_CONFIG_DIR", join(home, "work-profile"));
    expect(await run(["install", "--claude-code"], capture().io)).toBe(0);
    expect([wired("work-profile"), wired(".claude")]).toEqual([true, false]);
    const status = capture();
    await run(["status"], status.io);
    expect(status.text()).toContain(settings("work-profile"));
    expect(await run(["uninstall", "--claude-code"], capture().io)).toBe(0);
    expect(wired("work-profile")).toBe(false);
  });

  it("uninstall also cleans ~/.claude, where an earlier secretgate wired it whatever the variable said", async () => {
    vi.stubEnv("CLAUDE_CONFIG_DIR", undefined);
    expect(await run(["install", "--claude-code"], capture().io)).toBe(0);
    expect(wired(".claude")).toBe(true);
    vi.stubEnv("CLAUDE_CONFIG_DIR", join(home, "work-profile"));
    expect(await run(["uninstall", "--claude-code"], capture().io)).toBe(0);
    expect(wired(".claude")).toBe(false);
  });

  it("uninstall cleans one profile when the settings of the other cannot be read, and says so", async () => {
    vi.stubEnv("CLAUDE_CONFIG_DIR", undefined);
    expect(await run(["install", "--claude-code"], capture().io)).toBe(0);
    vi.stubEnv("CLAUDE_CONFIG_DIR", join(home, "work-profile"));
    mkdirSync(join(home, "work-profile"), { recursive: true });
    writeFileSync(settings("work-profile"), "{");
    expect(await run(["uninstall", "--claude-code"], capture().io)).toBe(2);
    expect(wired(".claude")).toBe(false);
    expect(readFileSync(settings("work-profile"), "utf8")).toBe("{");
  });

  it("a plugin of the user's own under our name is reported and left alone, and the exit code says so", async () => {
    vi.stubEnv("OPENCODE_CONFIG_DIR", join(home, "oc"));
    const plugin = join(home, "oc", "plugins", "secretgate.js");
    mkdirSync(join(home, "oc", "plugins"), { recursive: true });
    writeFileSync(plugin, "export const MySecretgatePlugin = async () => ({})");
    for (const action of ["install", "uninstall"]) {
      const c = capture();
      expect(await run([action, "--opencode"], c.io), action).toBe(2);
      expect(c.errText()).toContain(plugin);
      expect(readFileSync(plugin, "utf8")).toBe("export const MySecretgatePlugin = async () => ({})");
    }
  });

  it("uninstall --shell takes the block out of every rc file it was put in", async () => {
    const block = `# >>> secretgate shell >>>\neval "$(secretgate shell-init zsh)"\n# <<< secretgate shell <<<\n`;
    const rc = join(work, "work.zsh");
    for (const file of [rc, join(home, ".zshrc")]) writeFileSync(file, `export A=1\n${block}`);
    writeFileSync(join(home, "shell-rc.json"), JSON.stringify([rc, join(home, ".zshrc")]));
    const out = capture();
    expect(await run(["uninstall", "--shell"], out.io)).toBe(0);
    for (const file of [rc, join(home, ".zshrc")]) expect(readFileSync(file, "utf8"), file).toBe("export A=1\n");
    expect(out.text()).toContain(rc);
  });
});
