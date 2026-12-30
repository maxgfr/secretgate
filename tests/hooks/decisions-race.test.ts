import { mkdtempSync, readdirSync, rmSync, utimesSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

// What another hook does between two looks at the same entry.
const meanwhile = vi.hoisted(() => ({ run: undefined as undefined | ((path: string) => void) }));
vi.mock("node:fs", async (original) => {
  const fs = await original<typeof import("node:fs")>();
  const statSync = ((path: string, options?: never) => {
    const st = fs.statSync(path, options);
    if (path.endsWith(".json")) meanwhile.run?.(path);
    return st;
  }) as typeof fs.statSync;
  return { ...fs, statSync, default: { ...fs, statSync } };
});

const { decisionsDir, saveToolDecision, takeToolDecision } = await import("../../src/hooks/tool-decisions.js");

let home: string;
beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "secretgate-decisions-"));
  process.env.SECRETGATE_HOME = home;
});
afterEach(() => {
  meanwhile.run = undefined;
  delete process.env.SECRETGATE_HOME;
  rmSync(home, { recursive: true, force: true });
});

it("keeps a decision recorded anew while old ones are cleared", () => {
  // No id: the same call again has the same entry.
  const call = { session_id: "s", tool_name: "Bash", tool_input: { command: "true" } };
  const old = (path: string, hours: number) => utimesSync(path, new Date(Date.now() - hours * 3_600_000), new Date(Date.now() - hours * 3_600_000));
  saveToolDecision(call, undefined);
  const dir = decisionsDir();
  old(join(dir, readdirSync(dir).find((name) => name.endsWith(".json"))!), 25);
  old(join(dir, "pruned"), 2);
  meanwhile.run = () => {
    meanwhile.run = undefined;
    saveToolDecision(call, undefined);
  };
  saveToolDecision({ ...call, tool_use_id: "other" }, undefined);
  expect(meanwhile.run).toBeUndefined();
  expect(takeToolDecision(call)).toBeNull();
  expect(readdirSync(dir).filter((name) => name.endsWith(".tmp"))).toEqual([]);
});
