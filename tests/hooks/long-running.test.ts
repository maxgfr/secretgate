import { expect, it } from "vitest";
import { keepsRunning } from "../../src/hooks/long-running.js";

it("--watch makes a command go on, but not among the words another prints or searches", () => {
  for (const command of ["vitest --watch", "npm test -- --watch", "npx jest --watchAll", "echo ok && tsc --watch"])
    expect(keepsRunning(command, "/"), command).toBe(true);
  for (const command of ["echo --watch", "rg -- --watch src", "git log --grep --watch", "printf '%s' --watch"])
    expect(keepsRunning(command, "/"), command).toBe(false);
});
