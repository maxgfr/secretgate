import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { run } from "../src/cli.js";

const skill = readFileSync(join(import.meta.dirname, "..", "skills", "secretgate", "SKILL.md"), "utf8");

describe("SKILL.md", () => {
  // It is read whole each time the skill is used: what a command takes belongs in --help.
  it("stays short", () => {
    expect(Buffer.byteLength(skill)).toBeLessThan(10_000);
    expect(/^description: (.*)$/m.exec(skill)![1]!.length).toBeLessThan(400);
  });

  // Claude Code runs an exclamation mark followed by a command in backquotes when the skill loads.
  it("holds no command that runs as it loads", () => {
    expect(skill).not.toMatch(/(?:^|\s)!`[^`]+`/m);
    expect(skill).not.toContain("```!");
  });

  it("keeps the rules nobody may lose", () => {
    const text = skill.replace(/\s+/g, " ");
    for (const rule of [
      "Never handle a secret value",
      "never ask the user to paste one",
      "run it only on the user's explicit yes",
      "Do not work around a mask, a note or the scope",
      "Never run `allow <value>` yourself",
      "cannot be undone",
      "`scrub-history` (it overwrites local transcripts)",
      "Do not edit the file that defines the scope",
    ])
      expect(text).toContain(rule);
  });

  it("names only commands and options the help knows", async () => {
    let all = "";
    await run(["--help"], { stdout: (s) => (all += s), stderr: () => {} });
    const names = [...skill.matchAll(/`(?:secretgate )?([a-z][a-z-]+)(?: [^`]*)?`/g)].map((m) => m[1]!);
    const commands = [...all.matchAll(/^ {2}([a-z][a-z-]+) /gm)].map((m) => m[1]!);
    expect(commands.filter((c) => names.includes(c)).length).toBeGreaterThan(12);
    for (const [, option] of skill.matchAll(/`[^`]*?(--[a-z][a-z-]+)[^`]*`/g)) expect(all, option).toContain(option!);
  });
});
