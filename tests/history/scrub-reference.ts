import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scrubFile } from "../../src/history/scrub.js";
import { Vault } from "../../src/vault/vault.js";
import { medianCpuMs } from "../timing.js";

/**
 * The reference for the history scrubber's timings (see tests/timing.ts): the
 * median CPU time of a whole pass (read, detection, masking, state) over one
 * escaped multi-line record of about 280 KiB, the shape of the huge records
 * the tests use, with its own vault and state. About 13 ms on a recent laptop,
 * 40 ms there under coverage instrumentation.
 */
export function scrubReferenceMs(runs = 7): number {
  const dir = mkdtempSync(join(tmpdir(), "secretgate-timing-"));
  try {
    const vault = new Vault(join(dir, "vault"));
    vault.recordSecret("reference-value-1234", "test", "test");
    const file = join(dir, "history.jsonl");
    const record = `${JSON.stringify({ input: `${"let x = 1;\n".repeat(24_000)}reference-value-1234` })}\n`;
    let run = 0;
    return medianCpuMs(
      () => scrubFile(file, vault, { statePath: join(dir, `state-${run}.json`) }),
      runs,
      () => {
        run++;
        writeFileSync(file, record);
      },
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
