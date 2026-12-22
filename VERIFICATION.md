# Integration verification

Validated locally on macOS with Node 24.19.0 and the install-free bundle on
Node 18.17.0 (the declared minimum). The CI workflow repeats the portable
runtime checks on Linux, macOS and Windows. Real agent process tests run on
Linux and macOS; Windows coverage is limited to the bundle and installers.
On GitHub's Linux runners the Codex fixture runs without Codex's OS sandbox:
the runner denies bwrap's uid-map and loopback setup. It uses deterministic
local model responses and synthetic files on a disposable runner. Local runs
and macOS CI keep the sandbox. Installed agent configuration is unchanged.

| Agent | Version | Checks |
| --- | --- | --- |
| Claude Code | 2.1.354 | Prompt interception, native Read/Write round trip, MCP output, a failed command whose output reaches the model as printed while the turn goes on, out-of-scope read withheld, outgoing model requests, session-only skill pause |
| Codex CLI | 0.179.0 | Prompt interception, shell/apply_patch round trip, MCP output, outgoing model requests, symlinked config trust, out-of-scope read withheld and session-only skill pause |
| OpenCode | 2.6.6 | Prompt rewrite, read/write round trip, MCP output, restored arguments remasked in outgoing history, out-of-scope read withheld, session-only skill pause (OpenCode 1 is not supported) |

The deterministic tests use a loopback model endpoint and synthetic tokens.
They assert that outgoing requests contain no raw fixture token, that the next
request contains a placeholder, and that writes restore the value on disk.
They do not require an authenticated model account.

Scripted turns against the same loopback endpoint also showed two gaps no hook
closes: what a Codex command still running has printed so far, and the output
of a command a Claude Code skill runs by itself (`` !`command` ``), reach the
model as printed. See the README's residual risks.

An additional authenticated Claude Code run using `claude-fable-5-1` passed the
three service scenarios in `tests/e2e/claude-code.sh`. A separate Fable 5.1 review
identified output-envelope, mixed-result and permission-flow issues addressed
by this patch. This model review complements executable checks; it is not a
guarantee of exhaustive protection.

Reproduce the checks:

```sh
pnpm run typecheck
pnpm run lint
pnpm run test:coverage
SECRETGATE_DIFFERENTIAL=1 pnpm test # requires gitleaks
pnpm run check:build              # bundles must match the index/commit
pnpm run test:live                # requires all three agent CLIs
node tests/e2e/runtime.mjs
node tests/e2e/skills-install.mjs  # exercises npx skills add for each agent
bash tests/e2e/claude-code.sh      # authenticated Fable 5.1 service test
node scripts/secretgate.mjs scan .
```

The optional external-corpus test is skipped without its separately supplied
dataset. Clean Claude hook execution
measured a 24 ms median and 26 ms p95 across 25 local samples; these figures
are machine-specific, not a performance guarantee.

Tests cover normal permission abstention, scoped exceptions/pauses, preservation
of foreign settings, malformed/oversized output, shared text budgets and binary
attachments. Limits still include images, unrecognized secrets, old history,
host timeouts, Claude `@file` expansion and Codex failed MCP calls that do not
emit a post hook, Codex commands still running and commands a Claude Code skill
runs by itself. See the skill's verification section before claiming coverage
for another transport or agent version.
