#!/usr/bin/env bun
// Real interactive terminal clients; no real credentials, no shared agent state.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { stripVTControlCharacters } from "node:util";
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
        'model = "gpt-6-sol"\nmodel_provider = "audit"\n[model_providers.audit]\nname = "Local audit"\nbase_url = "' +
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
      ready = /Ask anything|ctrl\+p|ctrl\+x|tab.*agent/i;
    }
    const version = execFileSync(command, ["--version"], { cwd, env, encoding: "utf8" }).trim();
    console.log(agent + " " + version);
    function check() {
      if (failure) throw failure;
      return requests.some((r) => placeholder.test(r.raw));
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
        await pause(500);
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

    reset(true);
    await tui(true, async (send, screen) => {
      send(paste);
      await pause(200);
      send("\r");
      await waitFor(check, "masked paste request");
      assert(!screen().includes(fake), "raw paste reached the agent input");
      assert(!/nothing\s*was\s*sent/i.test(screen()), "paste fell through to the prompt hook");
      pass("paste firewall");
      const path = join(cwd, "token.txt");
      await waitFor(() => {
        check();
        return existsSync(path) && readFileSync(path, "utf8") === fake + "\n";
      }, "restore token.txt");
      pass("restore");
    });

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
      pass(agent === "opencode" ? "in-place prompt redaction" : "two-step");
    });

    reset();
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
    pass("argv");

    reset();
    await tui(true, async (send, screen) => {
      for (const char of "deploy with " + fake) {
        send(char);
        await pause(20);
      }
      assert.equal(requests.length, 0);
      send("\r");
      if (agent !== "opencode") {
        await waitFor(() => /Sending\s*this\s*masked\s*version\s*automatically/i.test(screen()), "automatic resend notice");
        assert.equal(requests.length, 0, "original typed prompt sent a model request");
        const signals = readdirSync(join(state, "run"));
        assert.equal(signals.length, 1, "hook did not signal this wrapper");
        assert.match(signals[0], /^[a-f0-9]{32}$/);
        assert.match(readFileSync(join(state, "run", signals[0]), "utf8"), /^\d+$/);
      }
      await waitFor(check, "automatic masked request");
      pass(agent === "opencode" ? "typed in-place redaction" : "auto-go");
    });
    assert.deepEqual(readdirSync(join(state, "run")), [], "wrapper left a stale signal");
  } finally {
    server.closeAllConnections();
    await new Promise((r) => server.close(r));
    rmSync(scratch, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  }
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
