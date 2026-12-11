#!/usr/bin/env bun
// Real interactive terminal clients; no real credentials, no shared agent state.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { stripVTControlCharacters } from "node:util";
import { Database } from "bun:sqlite";
import { anthropic, fake, responses } from "./loopback.mjs";

const bundle = resolve(fileURLToPath(new URL("../../scripts/secretgate.mjs", import.meta.url)));
const agents = process.argv.slice(2).length ? process.argv.slice(2) : ["claude-code", "codex", "opencode"];
const pause = (ms) => new Promise((r) => setTimeout(r, ms));
const placeholder = /SECRETGATE_[a-f0-9]{12,16}/;
const paste = "\x1b[200~deploy with " + fake + " please\x1b[201~";
const timeout = Number(process.env.SECRETGATE_TEST_TIMEOUT ?? 60_000);

async function waitFor(predicate, label, ms = timeout) {
  const deadline = Date.now() + ms;
  do {
    if (predicate()) return;
    await pause(50);
  } while (Date.now() < deadline);
  throw new Error("Timed out: " + label);
}

// Transport regressions with a tiny raw-mode child, independent of the
// agent versions: a redirected stdout must stay separate from the TTY,
// and a Node launch must still get a Bun PTY with live pause checking.
async function transport() {
  const scratch = realpathSync(mkdtempSync(join(tmpdir(), "secretgate-transport-")));
  const env = {
    PATH: process.env.PATH,
    HOME: scratch,
    SHELL: "/bin/zsh",
    TERM: "xterm-256color",
    SECRETGATE_HOME: join(scratch, "vault"),
    SECRETGATE_DISABLE: "0",
  };
  const cli = (...args) => execFileSync("node", [bundle, ...args], { cwd: scratch, env, stdio: "pipe" });
  const captured = join(scratch, "stdout");
  const raw = join(scratch, "raw");
  let child;
  let stubbornPid;
  let screen = "";
  const terminal = {
    cols: 80,
    rows: 24,
    data(_term, bytes) {
      screen += Buffer.from(bytes).toString("utf8");
    },
  };
  try {
    // An old pinned binary must not win over the bundle just installed.
    const bin = join(env.SECRETGATE_HOME, "bin");
    mkdirSync(bin, { recursive: true });
    writeFileSync(join(bin, "secretgate"), "#!/bin/sh\necho old version\n", { mode: 0o755 });
    const rc = join(scratch, ".zshrc");
    cli("install", "--shell", "--rc", rc);
    assert(readFileSync(rc, "utf8").includes("'" + Bun.which("bun") + "'"));
    assert.deepEqual(readFileSync(join(bin, "secretgate.mjs")), readFileSync(bundle));
    console.log("PASS shell install pins current bundle and absolute Bun");

    const redirect = [
      "sh",
      "-c",
      'exec "$@" > "$CAPTURE"',
      "sh",
      "bun",
      bundle,
      "run",
      "--",
      "node",
      "-e",
      'console.log(JSON.stringify({input:process.stdin.isTTY, output:!!process.stdout.isTTY, arg:process.argv[1]})); console.error("separate stderr")',
      fake,
    ];
    child = Bun.spawn(redirect, { cwd: scratch, env: { ...env, CAPTURE: captured }, terminal });
    assert.equal(await child.exited, 0);
    child.terminal.close();
    const result = JSON.parse(readFileSync(captured, "utf8"));
    assert.equal(result.input, true);
    assert.equal(result.output, false);
    assert.match(result.arg, placeholder);
    assert(screen.includes("separate stderr"));
    assert(!readFileSync(captured, "utf8").includes("separate stderr"));
    console.log("PASS wrapper redirected stdout");

    screen = "";
    const node = Bun.which("node");
    const command = join(scratch, "plain-child");
    writeFileSync(command, "#!/bin/sh\nprintf 'plain child ready\\n'\n", { mode: 0o755 });
    child = Bun.spawn([node, bundle, "run", "--", command], { cwd: scratch, env: { ...env, PATH: scratch }, terminal });
    assert.equal(await child.exited, 1);
    child.terminal.close();
    assert(!screen.includes("plain child ready"));
    assert(screen.includes("paste masking needs"));
    assert(!screen.includes(command), "fallback warning echoed command name");
    console.log("PASS wrapper fails closed without Bun");
    screen = "";
    child = Bun.spawn([node, bundle, "run", "--", command], { cwd: scratch, env: { ...env, PATH: scratch, SECRETGATE_RUN_UNPROTECTED: "1" }, terminal });
    assert.equal(await child.exited, 0);
    child.terminal.close();
    assert(screen.includes("plain child ready"));

    // Start paused, then re-enable without restarting. Node must transparently
    // select Bun so the bracketed paste still gets intercepted.
    cli("disable", "--project");
    screen = "";
    const script =
      'const fs=require("node:fs");process.stdin.setRawMode(true);process.stdin.on("data", b=>fs.appendFileSync(process.argv[1],b));console.log("ready "+process.env.SECRETGATE_RUN)';
    const codex = join(scratch, "codex");
    writeFileSync(
      codex,
      `#!/bin/sh
if [ "$1" = --help ]; then exit 0; fi
exec "${node}" -e '${script}' "${raw}"
`,
      { mode: 0o755 },
    );
    child = Bun.spawn([node, bundle, "run", "--", codex, "acp"], { cwd: scratch, env, terminal });
    await waitFor(() => screen.includes("ready 1"), "Node to Bun PTY");
    child.terminal.write(paste);
    await waitFor(() => existsSync(raw) && readFileSync(raw, "utf8").includes(fake), "paused paste");
    cli("enable", "--project");
    writeFileSync(raw, "");
    child.terminal.write("\x1b[20");
    await pause(50);
    child.terminal.write("0~deploy with " + fake + " please\x1b[201~");
    const recorded = () => readFileSync(raw, "utf8");
    await waitFor(() => placeholder.test(recorded()), "delayed split paste masked after re-enable");
    assert(!recorded().includes(fake));
    assert.match(recorded(), /deploy with SECRETGATE_[a-f0-9]{12,16} please/);
    const generic = "kQ9zX2mP7v" + "B4wL8nR3tY" + "6hG5jD1fC0";
    const copies = `token = "${generic}" then https://x.invalid/hooks/${generic} and prefix${generic}suffix`;
    for (const [prefix, delay] of [
      ["\x1b", 150],
      ["\x1b[", 1300],
    ]) {
      writeFileSync(raw, "");
      child.terminal.write(prefix);
      await waitFor(() => recorded() === prefix, "released opening prefix");
      await pause(delay);
      child.terminal.write("\x1b[200~".slice(prefix.length) + copies + "\x1b[201~");
      await waitFor(() => recorded().endsWith("\x1b[201~"), "transformed delayed paste");
      const token = recorded().match(placeholder)?.[0];
      assert(token);
      assert.equal(recorded(), "\x1b[200~" + copies.replaceAll(generic, token) + "\x1b[201~");
    }
    writeFileSync(raw, "");
    child.terminal.write("\x1b[200~" + fake);
    await waitFor(() => recorded().includes("\x07"), "paste timeout", 5000);
    await pause(3100);
    child.terminal.write(fake + "\x1b[201~done");
    await waitFor(() => recorded().includes("done"), "discarded paste tail and resumed keyboard");
    assert(!recorded().includes(fake));
    console.log("PASS wrapper Node fallback, live pause, split marker, timeout and discard");
    child.kill("SIGTERM");
    await child.exited;
    child.terminal.close();
    const stubborn = 'process.on("SIGHUP", () => {}); process.on("SIGTERM", () => {}); console.log("ready " + process.pid); setInterval(() => {}, 1000)';
    for (const [runtime, action] of [
      ["bun", "SIGHUP"],
      ["node", "SIGTERM"],
      ["bun", "close"],
    ]) {
      screen = "";
      child = Bun.spawn([runtime, bundle, "run", "--", "node", "-e", stubborn], { cwd: scratch, env, terminal });
      await waitFor(() => /ready \d+/.test(screen), "PTY ready before shutdown");
      stubbornPid = Number(screen.match(/ready (\d+)/)[1]);
      if (action === "close") child.terminal.close();
      else child.kill(action);
      await Promise.race([child.exited, pause(3000)]);
      assert.notEqual(child.exitCode, null, "wrapper did not exit on " + action);
      await waitFor(
        () => {
          try {
            process.kill(stubbornPid, 0);
            return false;
          } catch {
            return true;
          }
        },
        "stubborn child killed on " + action,
        1000,
      );
      stubbornPid = undefined;
      if (action !== "close") child.terminal.close();
      console.log("PASS wrapper bounded shutdown on " + action);
    }

    // Literal alias assignments must not replace the Codex executable with
    // env: the private-server flag must still be applied by the PTY wrapper.
    screen = "";
    writeFileSync(codex, '#!/bin/sh\nif [ "$1" = --help ]; then echo --no-daemon; exit; fi\nprintf "%s %s\\n" "$MODE" "$1"\n', { mode: 0o755 });
    child = Bun.spawn(["bun", bundle, "run", "--env", "MODE={dev}", "--", codex], { cwd: scratch, env, terminal });
    assert.equal(await child.exited, 0);
    child.terminal.close();
    assert(screen.includes("{dev} --no-daemon"));
    console.log("PASS wrapper alias assignments preserve private Codex mode");
  } finally {
    if (stubbornPid) {
      try {
        process.kill(stubbornPid, "SIGKILL");
      } catch {}
    }
    if (child && child.exitCode === null) {
      child.kill("SIGTERM");
      await Promise.race([child.exited, pause(2000)]);
      if (child.exitCode === null) child.kill("SIGKILL");
      await child.exited;
      child.terminal.close();
    }
    rmSync(scratch, { recursive: true, force: true });
  }
}

async function fixture(agent) {
  const scratch = realpathSync(mkdtempSync(join(process.env.RUNNER_TEMP ?? tmpdir(), "secretgate-paste-")));
  const cwd = join(scratch, "project");
  const home = join(scratch, "home");
  const state = join(scratch, "vault");
  mkdirSync(cwd);
  mkdirSync(home);
  // An allowlist instead of inheriting real keys, auth, proxy, agent session
  // variables, or configuration overrides from the invoking shell.
  const env = {
    PATH: process.env.PATH,
    HOME: home,
    USER: process.env.USER ?? "audit",
    SHELL: "/bin/sh",
    TERM: "xterm-256color",
    COLORTERM: "truecolor",
    LANG: "en_US.UTF-8",
    PWD: cwd,
    SECRETGATE_HOME: state,
    SECRETGATE_DISABLE: "0",
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1",
    DISABLE_AUTOUPDATER: "1",
    XDG_CONFIG_HOME: join(scratch, "config"),
    XDG_DATA_HOME: join(scratch, "data"),
    XDG_CACHE_HOME: join(scratch, "cache"),
    XDG_STATE_HOME: join(scratch, "state"),
  };
  let failure;
  let writeToken = false;
  let wrote = false;
  const requests = [];
  const server = createServer(async (req, res) => {
    let raw = "";
    for await (const chunk of req) raw += chunk;
    try {
      assert(!raw.includes(fake), agent + ": raw synthetic secret reached the model");
      if (req.url.includes("count_tokens")) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end('{"input_tokens":10}');
        return;
      }
      if (!req.url.includes("messages") && !req.url.includes("responses")) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end("{}");
        return;
      }
      const body = JSON.parse(raw);
      requests.push({ body, raw });
      let tool;
      const token = raw.match(placeholder)?.[0];
      const tools = (body.tools ?? (agent === "codex" ? [{ name: "apply_patch", type: "custom", namespace: "functions" }] : [])).flatMap((t) =>
        t.type === "namespace" ? t.tools.map((x) => ({ ...x, namespace: t.name })) : [t],
      );
      if (writeToken && !wrote && token && tools.length) {
        wrote = true;
        if (agent === "codex") {
          const spec = tools.find((t) => t.name === "apply_patch");
          assert(spec, "Missing apply_patch tool");
          const patch = "*** Begin Patch\n*** Add File: token.txt\n+" + token + "\n*** End Patch";
          tool = { name: "apply_patch", custom: spec.type === "custom", args: spec.type === "custom" ? patch : { patch }, namespace: spec.namespace };
        } else {
          tool =
            agent === "claude-code"
              ? { name: "Write", args: { file_path: join(cwd, "token.txt"), content: token + "\n" } }
              : { name: "write", args: { path: join(cwd, "token.txt"), content: token + "\n" } };
        }
      }
      if (agent === "codex") responses(res, body.model, tool);
      else anthropic(res, body.model, tool);
    } catch (error) {
      failure = error;
      res.writeHead(500);
      res.end("audit assertion failed");
    }
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const url = "http://127.0.0.1:" + server.address().port;
  const install = (...args) => execFileSync("node", [bundle, "install", "--" + agent, ...args], { cwd, env, stdio: "pipe" });
  let command, interactive, noninteractive, ready;
  try {
    if (agent === "claude-code") {
      command = "claude";
      const key = "secretgate-loopback-test-key";
      env.ANTHROPIC_BASE_URL = url;
      env.ANTHROPIC_API_KEY = key;
      env.CLAUDE_CONFIG_DIR = join(home, ".claude");
      mkdirSync(env.CLAUDE_CONFIG_DIR);
      // With CLAUDE_CONFIG_DIR set, 2.1.340 reads its onboarding state
      // inside that directory, not HOME/.claude.json.
      writeFileSync(
        join(env.CLAUDE_CONFIG_DIR, ".claude.json"),
        JSON.stringify({
          hasCompletedOnboarding: true,
          customApiKeyResponses: { approved: [key.slice(-20)], rejected: [] },
          projects: { [cwd]: { hasTrustDialogAccepted: true, hasCompletedProjectOnboarding: true } },
        }),
      );
      install("--project");
      const common = [
        "--model",
        "claude-fable-5-1",
        "--setting-sources",
        "project",
        "--strict-mcp-config",
        "--permission-mode",
        "acceptEdits",
        "--tools",
        "Read,Write,Bash",
      ];
      interactive = common;
      noninteractive = ["-p", ...common, "--output-format", "json", "--no-session-persistence"];
      ready = /bypass|accept edits|for shortcuts/i;
    } else if (agent === "codex") {
      command = "codex";
      env.CODEX_HOME = join(scratch, "codex");
      mkdirSync(env.CODEX_HOME);
      writeFileSync(
        join(env.CODEX_HOME, "config.toml"),
        'model = "gpt-6-sol"\ncheck_for_update_on_startup = false\nmodel_provider = "audit"\n[model_providers.audit]\nname = "Local audit"\nbase_url = "' +
          url +
          '/v1"\nwire_api = "responses"\n[projects.' +
          JSON.stringify(cwd) +
          ']\ntrust_level = "trusted"\n',
      );
      install();
      interactive = ["--sandbox", "workspace-write", "-a", "never"];
      noninteractive = ["exec", "--skip-git-repo-check", "--json", "--ephemeral", "--sandbox", "workspace-write"];
      // Unlike the loading screen, the model status means the app server
      // is ready to accept a prompt. The current model avoids the upgrade dialog.
      ready = /GPT-6-Sol default|context left/i;
    } else {
      command = "opencode";
      install();
      writeFileSync(
        join(env.XDG_CONFIG_HOME, "opencode", "opencode.json"),
        JSON.stringify({
          model: "anthropic/claude-fable-5-1",
          providers: { anthropic: { settings: { baseURL: url + "/v1", apiKey: "test" } } },
          permissions: [{ action: "*", resource: "*", effect: "allow" }],
        }),
      );
      interactive = ["--standalone", "--auto", cwd];
      noninteractive = ["run", "--standalone", "--auto", "--format", "json"];
      ready = /Ask anything/i;
    }
    const version = execFileSync(command, ["--version"], { cwd, env, encoding: "utf8" }).trim();
    console.log(agent + " " + version);
    let expected = /deploy with SECRETGATE_[a-f0-9]{12,16} please/;
    // A direct prompt is a user text block. For a blocked prompt, the
    // user's "go" is the turn and the hook supplies the actual request as
    // additional context (the host may encode it as a system message).
    const counts = () => {
      let direct = 0;
      let replay = 0;
      let distinct = 0;
      for (const { body } of requests) {
        const turns = body.messages ?? body.input ?? [];
        if (!Array.isArray(turns)) continue;
        const user = turns.filter((turn) => turn.role === "user");
        const masked = user.filter((turn) => {
          const blocks = Array.isArray(turn.content) ? turn.content.map((b) => b.text) : [turn.content];
          return blocks.some((value) => typeof value === "string" && expected.test(value) && value.match(expected)?.[0] === value);
        });
        const hasReplay = [...turns, { content: body.system }].some((turn) => {
          const content = JSON.stringify(turn.content ?? "");
          return content.includes("the user's previous message") && expected.test(content);
        });
        const go = user.filter((turn) => turn.content === "go" || (Array.isArray(turn.content) && turn.content.some((block) => block.text === "go")));
        direct = Math.max(direct, masked.length);
        replay = Math.max(replay, hasReplay ? go.length : 0);
        // A repeated conversation history can contain the same user turn in
        // several model calls. Count new submissions only when there is no
        // later assistant/tool continuation in this request.
        const submitted = [...masked, ...(hasReplay ? go : [])];
        const last = Math.max(-1, ...submitted.map((turn) => turns.indexOf(turn)));
        if (
          last >= 0 &&
          !turns
            .slice(last + 1)
            .some(
              (turn) =>
                turn.role === "assistant" ||
                turn.role === "tool" ||
                /(?:function_call|tool_use|tool_result|tool_call)/.test(turn.type ?? "") ||
                (Array.isArray(turn.content) && turn.content.some((block) => /(?:tool_use|tool_result|tool_call)/.test(block.type ?? ""))),
            )
        )
          distinct++;
      }
      return { direct, replay, distinct };
    };
    const submissions = () => counts().direct + counts().replay;
    const exact = (direct, replay) => assert.deepEqual(counts(), { direct, replay, distinct: direct + replay });
    const goCount = () =>
      Math.max(
        0,
        ...requests.map(({ body }) => {
          const turns = body.messages ?? body.input ?? [];
          return Array.isArray(turns)
            ? turns.filter(
                (turn) => turn.role === "user" && (turn.content === "go" || (Array.isArray(turn.content) && turn.content.some((b) => b.text === "go"))),
              ).length
            : 0;
        }),
      );
    function check() {
      if (failure) throw failure;
      return submissions() > 0;
    }
    function reset(restore = false) {
      requests.length = 0;
      writeToken = restore;
      wrote = false;
      failure = undefined;
    }
    async function tui(wrapped, run) {
      let screen = "";
      const decoder = new TextDecoder();
      // The direct Codex TUI uses a private server; the wrapped one must select
      // that mode itself so its hook sees the new run ID, not a daemon
      // environment left over from an earlier session.
      const argv = [command, ...(agent === "codex" && !wrapped ? ["--no-daemon"] : []), ...interactive];
      const child = Bun.spawn(wrapped ? ["bun", bundle, "run", "--", ...argv] : argv, {
        cwd,
        env,
        terminal: {
          cols: 120,
          rows: 40,
          data(_term, bytes) {
            screen = (screen + decoder.decode(bytes, { stream: true })).slice(-120_000);
          },
        },
      });
      // biome-ignore lint/suspicious/noControlCharactersInRegex: terminal cursor-right escape sequences stand for spaces.
      const text = () => stripVTControlCharacters(screen.replace(/\x1b\[(\d*)C/g, (_, n) => " ".repeat(Number(n || 1))));
      const send = (value) => child.terminal.write(value);
      const debug = process.env.SECRETGATE_TEST_DEBUG
        ? setInterval(() => console.error("SCREEN", text().replaceAll(fake, "[FAKE]").slice(-3500)), 3000)
        : undefined;
      try {
        await waitFor(() => {
          assert(child.exitCode === null, "Agent exited before ready");
          return ready.test(text());
        }, agent + " prompt readiness");
        await pause(agent === "opencode" ? 2000 : 500);
        await run(send, text);
        await pause(300);
        check();
      } catch (error) {
        console.error("Last screen:", text().replaceAll(fake, "[FAKE]").slice(-8000));
        throw error;
      } finally {
        clearInterval(debug);
        child.kill("SIGTERM");
        await Promise.race([child.exited, pause(2000)]);
        if (child.exitCode === null) child.kill("SIGKILL");
        await child.exited;
        child.terminal.close();
      }
    }
    const pass = (scenario) => console.log("PASS " + agent + " " + scenario);
    // The records that hold the raw synthetic secret, each as a hash of its
    // content: the lines of a text file; the rows of a SQLite database
    // (Codex's thread store), each as its table and the values in it that hold
    // the raw value. A row counts, not its bytes: rewriting a page that holds
    // an old row (a checkpoint, a new row in the same page) copies that row
    // again in the write-ahead log, which is no new record. The database file
    // and its -wal and -shm are one. The same record twice is two keys
    // (`<hash>#1`, `<hash>#2`), so a duplicate is a new record too.
    const SQLITE = /\.sqlite(?:-wal|-shm)?$/;
    const keyed = (records) => {
      const seen = new Map();
      return records.map((record) => {
        const h = createHash("sha256").update(record).digest("hex");
        const n = (seen.get(h) ?? 0) + 1;
        seen.set(h, n);
        return h + "#" + n;
      });
    };
    const lineRecords = (bytes) =>
      keyed(
        bytes
          .toString("latin1")
          .split("\n")
          .filter((line) => line.includes(fake)),
      );
    const rowRecords = (db) => {
      const sqlite = new Database(db, { readonly: true });
      try {
        const records = [];
        for (const { name } of sqlite.query("SELECT name FROM sqlite_master WHERE type = 'table'").all())
          for (const row of sqlite.query(`SELECT * FROM "${name.replaceAll('"', '""')}"`).all()) {
            const raw = Object.entries(row)
              .map(([column, value]) => [
                column,
                typeof value === "string" ? value : value instanceof Uint8Array ? Buffer.from(value).toString("latin1") : undefined,
              ])
              .filter(([, value]) => value?.includes(fake));
            if (raw.length > 0) records.push(JSON.stringify([name, raw]));
          }
        return keyed(records);
      } finally {
        sqlite.close();
      }
    };
    // Every file outside the project (where restore-on-write puts the real
    // value on purpose) that holds the raw synthetic secret, with the records
    // that hold it.
    const rawOnDisk = () => {
      const found = new Map();
      const databases = new Set();
      const walk = (dir) => {
        let entries = [];
        try {
          entries = readdirSync(dir, { withFileTypes: true });
        } catch {
          return;
        }
        for (const entry of entries) {
          const path = join(dir, entry.name);
          if (path === cwd) continue;
          if (entry.isDirectory()) walk(path);
          else if (entry.isFile()) {
            try {
              if (SQLITE.test(path)) databases.add(path.replace(/-(?:wal|shm)$/, ""));
              else {
                const records = lineRecords(readFileSync(path));
                if (records.length > 0) found.set(path.slice(scratch.length + 1), records);
              }
            } catch {
              // Gone in between: a lock or temporary file.
            }
          }
        }
      };
      walk(scratch);
      for (const db of databases) {
        let records;
        try {
          records = existsSync(db) ? rowRecords(db) : [];
        } catch {
          // Unreadable as a database right now: its files' lines.
          records = lineRecords(Buffer.concat(["", "-wal", "-shm"].map((ext) => (existsSync(db + ext) ? readFileSync(db + ext) : Buffer.alloc(0)))));
        }
        if (records.length > 0) found.set(db.slice(scratch.length + 1), records);
      }
      return found;
    };
    // The hosts' local prompt history, wherever each keeps it.
    const histories = [
      join(env.CODEX_HOME ?? join(scratch, "none"), "history.jsonl"),
      join(env.XDG_STATE_HOME, "opencode", "prompt-history.jsonl"),
      join(env.XDG_STATE_HOME, "opencode", "prompt-stash.jsonl"),
      join(env.CLAUDE_CONFIG_DIR ?? join(home, ".claude"), "history.jsonl"),
    ].map((path) => path.slice(scratch.length + 1));
    // Restore-on-write puts the real value in a file on purpose, and the host
    // logs that write in the restore turn's own transcript (Claude Code's
    // session file, Codex's rollout and thread store). Those records are
    // taken once, each by the hash of its content; any other record holding
    // the raw value fails the run, whatever the counts: one in another file (a
    // later turn's transcript, any prompt history), and a new one in a
    // recorded file, even one that took the place of a recorded record.
    let restoreTranscripts = new Map();
    const rawLeft = () => {
      const found = rawOnDisk();
      return {
        history: [...found.keys()].filter((path) => histories.includes(path)),
        other: [...found]
          .map(([path, records]) => [path, records.filter((r) => !restoreTranscripts.get(path)?.has(r)).length])
          .filter(([, n]) => n > 0)
          .map(([path, n]) => path + " (" + n + " new record(s))"),
      };
    };
    const noRawOnDisk = (label) => {
      const { history, other } = rawLeft();
      assert.deepEqual(history, [], label + ": raw secret in local prompt history");
      assert.deepEqual(other, [], label + ": raw secret in a history or transcript file");
    };

    reset(true);
    await tui(true, async (send, screen) => {
      send(paste);
      await pause(200);
      send("\r");
      await waitFor(check, "masked paste request");
      // The restore below writes the bare value, and Codex may already be
      // showing that diff; a raw paste would show up with its own words.
      assert(!screen().includes("with " + fake), "raw paste reached the agent input");
      assert(!/nothing\s*was\s*sent/i.test(screen()), "paste fell through to the prompt hook");
      exact(1, 0);
      pass("paste firewall");
      const path = join(cwd, "token.txt");
      await waitFor(() => {
        check();
        return existsSync(path) && readFileSync(path, "utf8") === fake + "\n";
      }, "restore token.txt");
      exact(1, 0);
      pass("restore");
    });
    // The only exception: the records of the restore turn itself, taken once,
    // here. The host logs the tool call the PreToolUse hook restored (the real
    // value, on purpose) in that turn's transcript and, for Codex, that
    // thread's database. Any file holding the raw value later, a new thread
    // database included, fails the run.
    restoreTranscripts = new Map([...rawOnDisk()].map(([path, records]) => [path, new Set(records)]));
    console.log(
      "INFO " + agent + " restore turn records: " + ([...restoreTranscripts].map(([path, records]) => path + " (" + records.size + ")").join(", ") || "none"),
    );
    for (const path of restoreTranscripts.keys())
      assert.match(
        path,
        /\/projects\/.*\.jsonl$|\/sessions\/.*\/rollout-.*\.jsonl$|\/thread_history_\d+\.sqlite(-wal|-shm)?$/,
        "raw value outside the restore turn's transcript",
      );
    noRawOnDisk("paste firewall");

    const history =
      agent === "codex"
        ? join(env.CODEX_HOME, "history.jsonl")
        : agent === "opencode"
          ? join(env.XDG_STATE_HOME, "opencode", "prompt-history.jsonl")
          : join(env.CLAUDE_CONFIG_DIR, "history.jsonl");
    assert(existsSync(history), "agent prompt history missing: " + history);
    assert(!readFileSync(history, "utf8").includes(fake), "raw paste reached local prompt history");
    assert.match(readFileSync(history, "utf8"), expected);

    reset();
    await tui(false, async (send, screen) => {
      send(paste);
      await pause(200);
      send("\r");
      if (agent !== "opencode") {
        await waitFor(() => /Type\s*`go`/i.test(screen()), "block and go notice");
        await pause(2500);
        assert.equal(requests.length, 0, "blocked prompt sent a model request");
        // Claude restores the rejected text; Codex clears the composer.
        if (agent === "claude-code") send("\x15");
        send("go");
        await pause(200);
        send("\r");
      }
      await waitFor(check, "masked prompt request");
      exact(agent === "opencode" ? 1 : 0, agent === "opencode" ? 0 : 1);
      pass(agent === "opencode" ? "in-place prompt redaction" : "two-step");
      // Without the wrapper the raw paste reaches the host's composer, and
      // Codex and OpenCode save it before any hook runs: the hooks alone
      // must have rewritten it by the end of the turn.
      await waitFor(() => rawLeft().other.length === 0, "hooks scrub the unwrapped prompt", 10_000).catch(() => {});
      noRawOnDisk("unwrapped prompt, hooks only, during the session");
    });
    noRawOnDisk("unwrapped prompt, hooks only");
    pass("unwrapped prompt scrubbed from local history by the hooks");

    reset();
    expected = /Token SECRETGATE_[a-f0-9]{12,16}/;
    const result = Bun.spawn(["bun", bundle, "run", "--", command, ...noninteractive, "Token " + fake], {
      cwd,
      env,
      stdin: "ignore",
      stdout: "pipe",
      stderr: "pipe",
    });
    const killArgv = setTimeout(() => result.kill("SIGKILL"), timeout);
    const [out, err, code] = await Promise.all([new Response(result.stdout).text(), new Response(result.stderr).text(), result.exited]).finally(() =>
      clearTimeout(killArgv),
    );
    assert.equal(code, 0, (out + err).replaceAll(fake, "[FAKE]").slice(-2000));
    assert(check(), "argv did not reach the model masked");
    exact(1, 0);
    pass("argv");
    noRawOnDisk("argv");

    // The same prompt typed on the command line WITHOUT the wrapper: the hooks
    // and the plugin alone. Claude Code copies it into the session transcript
    // (a queue-operation record) before its hook blocks it; OpenCode logs its
    // command line in its log file; Codex's hook blocks it before Codex saves
    // it. Sessions are persisted here (the wrapped case above does not need
    // them). After the automatic passes, and a bounded wait for the
    // scrubber's lock and queue to drain, no file under the temp homes holds
    // the raw token.
    reset();
    expected = /Token SECRETGATE_[a-f0-9]{12,16} deploy/;
    const persisted = noninteractive.filter((a) => a !== "--no-session-persistence" && a !== "--ephemeral");
    const direct = Bun.spawn([command, ...persisted, "Token " + fake + " deploy"], { cwd, env, stdin: "ignore", stdout: "pipe", stderr: "pipe" });
    const killDirect = setTimeout(() => direct.kill("SIGKILL"), timeout);
    const [dout, derr, dcode] = await Promise.all([new Response(direct.stdout).text(), new Response(direct.stderr).text(), direct.exited]).finally(() =>
      clearTimeout(killDirect),
    );
    assert.equal(dcode, 0, (dout + derr).replaceAll(fake, "[FAKE]").slice(-2000));
    assert(!(dout + derr).includes(fake), "the unwrapped argv echoed the raw token");
    if (agent === "opencode") {
      assert(check(), "unwrapped argv did not reach the model masked");
      exact(1, 0);
    } else {
      check();
      assert.equal(requests.length, 0, "the hook let an unwrapped secret-bearing argv through");
    }
    const lock = join(state, "scrub", "lock");
    const queued = () =>
      existsSync(join(state, "scrub", "queue")) ? readdirSync(join(state, "scrub", "queue")).filter((n) => /^[0-9a-f]{64}$/.test(n)).length : 0;
    await waitFor(
      () => {
        const { history, other } = rawLeft();
        return history.length === 0 && other.length === 0 && !existsSync(lock) && queued() === 0;
      },
      "background scrub of the unwrapped argv",
      20_000,
    ).catch(() => {});
    assert(!existsSync(lock) && queued() === 0, "the scrubber did not drain its lock and queue");
    noRawOnDisk("unwrapped argv, hooks only");
    pass("unwrapped argv scrubbed from transcripts, logs and history by the hooks");

    // The record the host saves of a typed prompt, as typed, once the
    // scrubber has masked it: its own words, `*` where the token was.
    const typedRecord = new RegExp("deploy with \\*{" + fake.length + "} please");
    const typedRecords = () =>
      existsSync(history)
        ? readFileSync(history, "utf8")
            .split("\n")
            .filter((line) => typedRecord.test(line)).length
        : 0;
    const typedBefore = typedRecords();
    reset();
    expected = /deploy with SECRETGATE_[a-f0-9]{12,16} please/;
    await tui(true, async (send, screen) => {
      for (const char of "deploy with " + fake + " please") {
        send(char);
        await pause(20);
      }
      assert.equal(requests.length, 0);
      send("\r");
      if (agent !== "opencode") {
        await waitFor(() => /Resending\s*this\s*masked\s*version\s*automatically/i.test(screen()), "automatic resend notice");
        assert.equal(requests.length, 0, "original typed prompt sent a model request");
        const signals = readdirSync(join(state, "run"));
        assert.equal(signals.length, 1, "hook did not signal this wrapper");
        assert.match(signals[0], /^[a-f0-9]{32}$/);
        assert.match(readFileSync(join(state, "run", signals[0]), "utf8"), /^\d{13} [a-f0-9]{64}$/);
      }
      await waitFor(check, "automatic masked request");
      await pause(1000);
      const count = requests.length;
      await pause(5000);
      assert.equal(requests.length, count, "automatic resend loop");
      exact(agent === "opencode" ? 1 : 0, agent === "opencode" ? 0 : 1);
      assert.equal(goCount(), agent === "opencode" ? 0 : 1, "unexpected go count");
      pass(agent === "opencode" ? "typed in-place redaction" : "auto-go");
    });
    // The typed prompt the host saved as typed is gone once the wrapper exits;
    // its masked form takes its place.
    if (agent !== "claude-code") {
      // First that the typed record is there (Codex and OpenCode save it before
      // any hook runs), masked in place; only then does the raw token's
      // absence say anything. Claude Code saves only what its hook let
      // through: the masked resend.
      await waitFor(() => typedRecords() > typedBefore, "typed record masked in local history", 10_000).catch(() => {});
      assert(typedRecords() > typedBefore, "typed prompt record missing from local history, or not masked in place");
    }
    noRawOnDisk("typed prompt");
    pass("typed secret absent from local history and transcripts");
    if (agent === "claude-code") {
      reset();
      await tui(true, async (send, screen) => {
        const submit = async () => {
          for (const char of "deploy with " + fake + " please") {
            send(char);
            await pause(20);
          }
          send("\r");
          await waitFor(check, "auto-go");
          await pause(1000);
          exact(0, 1);
        };
        await submit();
        const signalFile = join(state, "run", readdirSync(join(state, "run"))[0]);
        const firstSession = readFileSync(signalFile, "utf8").split(" ")[1];
        await waitFor(() => /Audit\s*complete/i.test(screen()), "Claude response completed");
        send("/clear");
        await pause(200);
        const prior = screen().length;
        send("\r");
        await waitFor(() => /for agents/i.test(screen().slice(prior)) && /effor/i.test(screen().slice(prior)), "Claude clear readiness");
        await pause(1000);
        reset();
        await submit();
        assert.notEqual(readFileSync(signalFile, "utf8").split(" ")[1], firstSession, "/clear did not change the session");
        pass("auto-go after /clear");
      });
      reset();
      await tui(true, async (send, screen) => {
        // The unwrapped `claude -p` above left its own blocked prompt pending.
        const pendingBefore = new Set(existsSync(join(state, "pending")) ? readdirSync(join(state, "pending")) : []);
        for (const char of "deploy with " + fake + " please") {
          send(char);
          await pause(20);
        }
        send("\\");
        send("\r");
        await pause(200);
        send("second line");
        await pause(200);
        send("\r");
        await waitFor(() => /Type\s*`go`/i.test(screen()), "manual multiline fallback");
        assert.equal(requests.length, 0, "blocked multiline prompt sent a request");
        await pause(5000);
        assert.equal(requests.length, 0, "multiline automatic resend loop");
        assert.deepEqual(readdirSync(join(state, "run")), [], "multiline signalled an unsafe auto-go");
        assert.equal(goCount(), 0);
        check(); // Surface any raw-request failure, even if it was rejected.
        assert.match(screen(), /second\s*line/i);
        const pending = readdirSync(join(state, "pending")).filter((name) => !pendingBefore.has(name));
        assert.equal(pending.length, 1);
        const copy = JSON.parse(readFileSync(join(state, "pending", pending[0]), "utf8")).masked;
        assert.match(copy, /deploy with SECRETGATE_[a-f0-9]{12,16} please\nsecond line/);
        // Manual fallback is still a complete replay, not a partial prompt.
        send("\x03");
        await pause(300);
        send("go");
        await pause(200);
        send("\r");
        expected = /deploy with SECRETGATE_[a-f0-9]{12,16} please\\nsecond line/;
        await waitFor(check, "complete multiline replay");
        assert.equal(goCount(), 1);
        exact(0, 1);
        await pause(1000);
        const count = requests.length;
        await pause(5000);
        assert.equal(requests.length, count, "multiline manual replay loop");
        check();
        expected = /deploy with SECRETGATE_[a-f0-9]{12,16} please/;
        pass("multiline safe fallback");
      });
    }
    assert.deepEqual(readdirSync(join(state, "run")), [], "wrapper left a stale signal");
  } finally {
    server.closeAllConnections();
    await new Promise((r) => server.close(r));
    rmSync(scratch, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  }
}

try {
  await transport();
} catch (error) {
  console.error("FAIL wrapper transport", error);
  process.exitCode = 1;
}

for (const agent of agents) {
  assert(["claude-code", "codex", "opencode"].includes(agent), "Unknown agent: " + agent);
  try {
    await fixture(agent);
  } catch (error) {
    console.error("FAIL " + agent, error);
    process.exitCode = 1;
  }
}
