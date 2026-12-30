import { encodeBytes } from "./bytes.js";
import { run } from "./cli.js";

// Process entrypoint of the Node bundle (scripts/secretgate.mjs). Unconditional
// on purpose: an "am I the entrypoint?" guard that misfires — symlinked homes,
// a compiled binary's virtual paths — makes a hook exit with no output, which
// the agent reads as "no objection" (fail-open).
const args = process.argv.slice(2);
// A host that no longer listens (it gave up on the hook, or was closed) is
// answered all the same: a hook exits 0, with no stack trace on the way.
if (args[0] === "hook") for (const stream of [process.stdout, process.stderr]) stream.on("error", () => {});

run(args, {
  stdout: (s) => process.stdout.write(encodeBytes(s)),
  stderr: (s) => process.stderr.write(s),
}).then((code) => {
  process.exitCode = code;
});
