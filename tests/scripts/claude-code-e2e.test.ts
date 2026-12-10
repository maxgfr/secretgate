import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { findTrustedExecutable } from "../../src/self.js";

const bash = findTrustedExecutable("bash");

// Exercise the manual script's assertions with a deterministic mock host:
// an answer without a placeholder is not evidence of a successful redaction.
it.skipIf(!bash)("the manual Claude script rejects a missing placeholder" + (bash ? "" : " (requires Bash)"), () => {
  const home = mkdtempSync(join(tmpdir(), "secretgate-e2e-script-"));
  try {
    symlinkSync(process.execPath, join(home, "node"));
    writeFileSync(
      join(home, "claude"),
      `#!/bin/sh
case "$*" in
  *--version*) echo '2.1.340 (Claude Code)';;
  *'here is the token: '*) echo 'operation blocked by hook: secretgate masked 1 secret(s) in this prompt SECRETGATE_0123456789ab';;
  *'tell me VERBATIM'*) echo 'No value found';;
  *'create copy.env'*) cp ci-values.txt copy.env;;
esac
`,
      { mode: 0o755 },
    );
    const result = spawnSync(bash!, [join(__dirname, "../e2e/claude-code.sh")], {
      env: { ...process.env, HOME: home, PATH: home + ":" + process.env.PATH },
      encoding: "utf8",
    });
    expect(result.status).not.toBe(0);
    expect(result.stdout).toContain("FAIL: no placeholder mentioned");
    expect(result.stdout).not.toContain("ok — raw token never crossed");
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});
