import { mkdtempSync, readdirSync, rmSync, statSync, utimesSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it } from "vitest";
import { decisionsDir, saveToolDecision, takeToolDecision } from "../../src/hooks/tool-decisions.js";

let home: string;
beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "secretgate-decisions-"));
  process.env.SECRETGATE_HOME = home;
});
afterEach(() => {
  delete process.env.SECRETGATE_HOME;
  rmSync(home, { recursive: true, force: true });
});

const call = (id: string) => ({ session_id: "s", tool_use_id: id, tool_name: "Bash", tool_input: { command: "true" } });
const entries = () => readdirSync(decisionsDir()).filter((name) => name.endsWith(".json"));
const age = (path: string, hours: number) => utimesSync(path, new Date(Date.now() - hours * 3_600_000), new Date(Date.now() - hours * 3_600_000));

it("looks for old entries once an hour, whatever the number of calls", () => {
  saveToolDecision(call("old"), undefined);
  age(join(decisionsDir(), entries()[0]!), 25);
  for (let i = 0; i < 20; i++) saveToolDecision(call(`c${i}`), undefined);
  // Not yet: it was looked at less than an hour ago.
  expect(entries()).toHaveLength(21);
  const marker = join(decisionsDir(), "pruned");
  age(marker, 2);
  saveToolDecision(call("next"), undefined);
  expect(entries()).toHaveLength(21);
  expect(Date.now() - statSync(marker).mtimeMs).toBeLessThan(60_000);
  expect(takeToolDecision(call("old"))).toBeUndefined();
  expect(takeToolDecision(call("next"))).toBeNull();
});
