// hooks.json and config.toml change together: Codex keys the trust it keeps in
// one by the position of a hook in the other. A run that dies between the two
// writes, or meets another one there, must not leave them apart.
import * as fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse as parseToml } from "smol-toml";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { CODEX_HOOK_COUNT, codexWiringStatus, installCodex, uninstallCodex } from "../../src/install/codex.js";

vi.mock("node:fs", { spy: true });

let dir: string;
const command = "node /home/u/.secretgate/bin/secretgate.mjs";
const FOREIGN = `sha256:${"1".repeat(64)}`;
const hooksPath = () => join(dir, "hooks.json");
const configPath = () => join(dir, "config.toml");
const text = (path: string) => fs.readFileSync(path, "utf8");
const trust = () => (parseToml(text(configPath())) as { hooks?: { state?: Record<string, { trusted_hash?: string }> } }).hooks?.state ?? {};
const key = (index: number) => `${hooksPath()}:stop:${index}:0`;

beforeEach(() => {
  dir = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "secretgate-codex-tx-")));
  installCodex({ codexDir: dir, command });
  // Another tool's hook after ours, trusted.
  const root = JSON.parse(text(hooksPath()));
  root.hooks.Stop.push({ hooks: [{ type: "command", command: "echo done" }] });
  fs.writeFileSync(hooksPath(), JSON.stringify(root));
  fs.appendFileSync(configPath(), `\n[hooks.state.${JSON.stringify(key(1))}]\ntrusted_hash = "${FOREIGN}"\n`);
});
afterEach(() => {
  vi.restoreAllMocks();
  fs.rmSync(dir, { recursive: true, force: true });
});

// `then` runs right after hooks.json was put in place, before config.toml is.
async function betweenTheWrites(then: () => void): Promise<void> {
  const { renameSync } = await vi.importActual<typeof fs>("node:fs");
  let done = false;
  vi.spyOn(fs, "renameSync").mockImplementation((from, to) => {
    renameSync(from, to);
    if (done || to !== hooksPath()) return;
    done = true;
    then();
  });
}
const die = () => {
  throw new Error("killed");
};
const leftovers = () => fs.readdirSync(dir).filter((n) => !/^(?:hooks\.json|config\.toml)(?:\.secretgate-backup-.*)?$/.test(n));

describe("a run that stops between hooks.json and config.toml", () => {
  it("uninstall, then uninstall again: the other hook is trusted where it now is, and nothing of ours is left", async () => {
    await betweenTheWrites(die);
    expect(() => uninstallCodex({ codexDir: dir })).toThrow("killed");
    // A dry run already says what the next run will do.
    expect(uninstallCodex({ codexDir: dir, dryRun: true }).configChanged).toBe(true);
    uninstallCodex({ codexDir: dir });
    expect(JSON.parse(text(hooksPath())).hooks).toEqual({ Stop: [{ hooks: [{ type: "command", command: "echo done" }] }] });
    expect(trust()).toEqual({ [key(0)]: { trusted_hash: FOREIGN } });
    expect(leftovers()).toEqual([]);
  });

  it("uninstall, then install: every hook is trusted at its place", async () => {
    await betweenTheWrites(die);
    expect(() => uninstallCodex({ codexDir: dir })).toThrow("killed");
    installCodex({ codexDir: dir, command });
    expect(codexWiringStatus(dir)).toMatchObject({ trusted: CODEX_HOOK_COUNT, expected: CODEX_HOOK_COUNT });
    expect(trust()[key(0)]).toEqual({ trusted_hash: FOREIGN });
    expect(Object.keys(trust())).toHaveLength(CODEX_HOOK_COUNT + 1);
  });

  it("does not bring an old plan back over what was written since", async () => {
    await betweenTheWrites(die);
    expect(() => uninstallCodex({ codexDir: dir })).toThrow("killed");
    fs.appendFileSync(configPath(), '\n[projects."/new"]\ntrust_level = "trusted"\n');
    uninstallCodex({ codexDir: dir });
    expect(text(configPath())).toContain('[projects."/new"]');
    expect(leftovers()).toEqual([]);
  });
});

it("an install that comes between an uninstall's two writes waits for it, and the files agree", async () => {
  let other: unknown;
  await betweenTheWrites(() => {
    try {
      installCodex({ codexDir: dir, command });
    } catch (err) {
      other = err;
    }
  });
  uninstallCodex({ codexDir: dir });
  // The same process cannot let the uninstall go on: here it gives up waiting.
  expect(String(other)).toMatch(/another secretgate process is changing/);
  const { trusted, expected } = codexWiringStatus(dir);
  expect([trusted, expected]).toEqual([0, 0]);
  expect(trust()).toEqual({ [key(0)]: { trusted_hash: FOREIGN } });
  installCodex({ codexDir: dir, command });
  expect(codexWiringStatus(dir)).toMatchObject({ trusted: CODEX_HOOK_COUNT, expected: CODEX_HOOK_COUNT });
});
