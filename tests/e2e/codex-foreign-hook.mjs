#!/usr/bin/env node
// Real Codex, a throwaway CODEX_HOME and HOME: another tool's TRUSTED hook,
// appended after what secretgate v1.11.0 installed, must keep running after an
// upgrade, a reinstall, an uninstall and an install again. Codex keys the trust
// of each hook by its position in hooks.json: an installer that moves the
// hook, or writes over its trust entry, silently turns it off.
//
//   node tests/e2e/codex-foreign-hook.mjs   (after `pnpm run build`)
import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { responses } from "./loopback.mjs";

const root = resolve(fileURLToPath(new URL("../..", import.meta.url)));
const bundle = join(root, "scripts/secretgate.mjs");
// Codex refuses to place its helper binaries below Linux /tmp.
const scratch = realpathSync(mkdtempSync(join(process.env.RUNNER_TEMP ?? tmpdir(), "secretgate-codex-trust-")));
const codexHome = join(scratch, "codex");
const project = join(scratch, "project");
const marker = join(scratch, "observations");
const observer = join(scratch, "observer.mjs");
mkdirSync(codexHome);
mkdirSync(project);
writeFileSync(observer, `import fs from "node:fs";\nfs.appendFileSync(${JSON.stringify(marker)}, "ran\\n");\n`);
const env = {
  ...process.env,
  HOME: scratch,
  CFFIXED_USER_HOME: scratch,
  PWD: project,
  CODEX_HOME: codexHome,
  SECRETGATE_HOME: join(scratch, "vault"),
  SECRETGATE_DISABLE: "0",
  XDG_CONFIG_HOME: join(scratch, "config"),
  XDG_STATE_HOME: join(scratch, "state"),
  CLAUDE_CONFIG_DIR: join(scratch, "claude"),
};
const server = createServer(async (req, res) => {
  let raw = "";
  for await (const chunk of req) raw += chunk;
  if (req.url.includes("responses")) responses(res, JSON.parse(raw).model);
  else res.end("{}");
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));

const hooksPath = join(realpathSync(codexHome), "hooks.json");
const configPath = join(codexHome, "config.toml");
const command = `node ${JSON.stringify(observer)}`;
const handler = { type: "command", command, timeout: 30 };
// Codex's own trust hash for that handler.
const hash = `sha256:${createHash("sha256")
  .update(JSON.stringify({ event_name: "user_prompt_submit", hooks: [{ async: false, command, timeout: 30, type: "command" }] }))
  .digest("hex")}`;
const sandbox = process.platform === "linux" && process.env.GITHUB_ACTIONS === "true" ? "danger-full-access" : "workspace-write";
const count = () => (existsSync(marker) ? readFileSync(marker, "utf8").trim().split("\n").length : 0);
const bunOnPath = () => spawnSync("bun", ["--version"], { env, stdio: "ignore" }).status === 0;
const cli = (...args) => execFileSync(process.execPath, [bundle, ...args], { cwd: project, env, stdio: "pipe" });

function codex() {
  return new Promise((resolveRun, reject) => {
    const child = spawn("codex", ["exec", "--skip-git-repo-check", "--json", "--ephemeral", "--sandbox", sandbox, "Reply briefly."], {
      cwd: project,
      env,
      stdio: ["ignore", "ignore", "pipe"],
    });
    let stderr = "";
    child.stderr.on("data", (x) => {
      stderr += x;
    });
    const timer = setTimeout(() => child.kill("SIGTERM"), 60_000);
    child.on("error", reject);
    child.on("close", (code) => {
      clearTimeout(timer);
      resolveRun({ code, stderr });
    });
  });
}

async function step(label) {
  const before = count();
  const { code, stderr } = await codex();
  assert.equal(code, 0, `${label}: codex failed: ${stderr.slice(-700)}`);
  const groups = JSON.parse(readFileSync(hooksPath, "utf8")).hooks.UserPromptSubmit;
  const index = groups.findIndex((g) => g.hooks.some((h) => h.command === command));
  assert.equal(count() - before, 1, `${label}: the trusted third-party hook (index ${index}) did not run`);
  assert(readFileSync(configPath, "utf8").includes(hash), `${label}: its trust entry is gone`);
  console.log(`PASS codex ${label}: the trusted third-party hook ran (index ${index})`);
}

try {
  const version = execFileSync("codex", ["--version"], { encoding: "utf8", env }).trim();
  writeFileSync(
    configPath,
    `model = "gpt-5.6-sol"\nmodel_provider = "audit"\n[model_providers.audit]\nname = "Audit"\nbase_url = "http://127.0.0.1:${server.address().port}/v1"\nwire_api = "responses"\n[projects.${JSON.stringify(project)}]\ntrust_level = "trusted"\n`,
  );
  // What secretgate v1.11.0 left (tests/fixtures/v1.11.0-hooks.json), wired to this bundle and trusted
  // (an install over it, which keeps its layout), then the other tool's hook appended after it, and trusted.
  const fixture = JSON.parse(readFileSync(join(root, "tests/fixtures/v1.11.0-hooks.json"), "utf8"))["bundle-bare-node"];
  const quoted = (s) => JSON.stringify(s).slice(1, -1);
  const hooks = JSON.parse(JSON.stringify(fixture.codex).replaceAll(quoted(fixture.command), quoted(`node ${JSON.stringify(bundle)}`)));
  writeFileSync(hooksPath, JSON.stringify(hooks, null, 2));
  cli("install", "--codex");
  const installed = JSON.parse(readFileSync(hooksPath, "utf8"));
  assert.equal(installed.hooks.UserPromptSubmit.length, 1, "the setup install left one UserPromptSubmit group");
  installed.hooks.UserPromptSubmit.push({ hooks: [handler] });
  writeFileSync(hooksPath, JSON.stringify(installed, null, 2));
  appendFileSync(configPath, `\n[hooks.state.${JSON.stringify(`${hooksPath}:user_prompt_submit:1:0`)}]\ntrusted_hash = ${JSON.stringify(hash)}\n`);
  console.log(`codex ${version}`);
  await step("before the upgrade");
  // As the review ran it: HOME is the scratch directory, so the shell wiring lands there too.
  // The shell wrapper needs Bun and fails closed without it: with no Bun on
  // PATH, the upgrade runs without the shell part, and says so.
  if (bunOnPath()) {
    cli("init", "--shell", "--codex");
  } else {
    console.log("SKIP codex shell wiring: no `bun` on PATH (the shell wrapper needs Bun); upgrading with `init --codex` alone");
    cli("init", "--codex");
  }
  await step("after the upgrade");
  cli("install", "--codex");
  await step("after a reinstall");
  cli("uninstall", "--codex");
  await step("after uninstall");
  cli("install", "--codex");
  await step("after installing again");
} finally {
  server.closeAllConnections();
  await new Promise((r) => server.close(r));
  rmSync(scratch, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
}
