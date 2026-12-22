---
name: secretgate
description: Install, verify, and manage Secretgate protections or scan text, files, and repositories for exposed credentials.
license: MIT
metadata:
  version: 1.13.1
---

# Secretgate

When `secretgate` is on `PATH` (the Homebrew binary), run `secretgate <command>`,
e.g. `secretgate status`, `secretgate init`. Otherwise run the bundle shown below,
`node scripts/secretgate.mjs <command>`, from this skill's directory or by its
absolute path. Both take the same arguments. No npm installation or API key is
required.

Two rules hold throughout:

- **Never handle a secret value.** Do not read, echo, copy or put one in a
  command, a file or a reply. Refer to it by its `SECRETGATE_…` placeholder,
  its env-var name or its rule id. When a value must reach a command, the user
  types it in their own terminal (see Exceptions).
- **Changes to the user's setup are the user's decision.** `init`, `install`,
  `uninstall`, `allow`, `trust`, `disable` and `vault clear` change persistent
  state. Before running one, give the exact command and what it changes, and
  run it only on the user's explicit yes, or let them run it. Read-only
  commands (`status`, `scan`, `scope`, `vault list`, `verifier status`) need no
  approval.

## Install or update

When asked to install or protect the user's agent:

1. Run `node scripts/secretgate.mjs status` to inspect the current installation.
2. Propose `node scripts/secretgate.mjs init`, saying what it changes: hooks
   (or a plugin) in each detected agent's settings, and a pinned copy under
   `~/.secretgate/bin/`. Run it once the user says yes. It detects installed
   agents, installs the bundled hooks/plugin and checks their adapters. Use
   `init --all` when the user requests all three; individual flags are
   `--claude-code`, `--codex`, `--opencode`.
3. Read every agent's result. Report failures individually. Installation is
   complete when the requested integrations pass their local checks.
4. Tell the user to restart the affected agent sessions. Existing sessions do
   not reload hooks automatically. Local adapter checks do not prove an agent
   session has loaded them; never describe an untested session as verified.

For an audit, start with `status` and read-only checks. Installation is only
needed when requested or included in the task.

Install pins the program that ran it under `~/.secretgate/bin/`: `secretgate`
(binary) or `secretgate.mjs` (bundle). The hooks run that copy, so the last
`init` decides which one. It also copies a standalone plugin into OpenCode 2's
config directory (`plugins/`; OpenCode 1 is not supported). These survive `brew upgrade` and eviction of the skill cache.
`--project` scopes only Claude Code settings to the current project.

## Everyday behavior

- For one-step masking of terminal pastes in all three agents, the user can
  launch `secretgate run -- claude` (or `codex` / `opencode`). The standalone
  binary masks bracketed pastes before the agent sees them; arguments and piped
  stdin are masked too. `secretgate init` adds shell wrapper functions
  through the rc file by default (`--no-shell` skips them), preserving
  executable aliases. Keep the hooks installed for placeholder restoration. Typed secrets
  rely on the prompt hook, and the wrapper resends its masked copy. Images and direct clipboard reads are not
  covered; the Node bundle lacks interactive paste masking. Session pauses do
  not affect the wrapper; use `SECRETGATE_DISABLE=1` or `disable --project`
  before launching instead.

- secretgate never stops you: no call is denied or needs approval because of
  it, no turn or session is stopped. What must not reach the model is masked
  (`SECRETGATE_…` placeholders) or withheld (a `[secretgate …]` note in place of
  the output), and a `systemMessage` warning may tell the user why. Carry on
  with the placeholders; do not retry a call to get around a mask or a note.
- A Claude Code/Codex prompt that cannot go as typed is the one thing held
  back (a hook cannot rewrite it): one the user typed with a detected secret,
  one that `@`-mentions a sensitive file with values or a file outside the
  project scope (Claude Code inlines it itself), one too large to scan whole.
  Its masked copy is saved, and the
  `secretgate run` wrapper resends it automatically; without the wrapper, the
  user types `go` or `.` in the same session within 30 minutes (any other
  prompt discards it). Without a session ID, the user must resend the masked
  text manually. Prompts the host writes itself, exactly as
  Claude Code writes them (a `<task-notification>` with `<task-id>` first, a
  `<summary>` and escaped children such as `<note>`; a
  `<cross-session-message from="…">`; an `<agent-message from="…">`), are
  never held back and leave a pending copy in place. When the vault cannot be
  used, the copy's values become `[secretgate:masked]` markers (not restored)
  and it is still resent. OpenCode rewrites prompt text in place.
- Supported tool results are masked automatically. Claude Code uses a native
  output rewrite; Codex replaces the result with redacted hook feedback;
  OpenCode redacts tool results and restored arguments in model-bound history.
  Long output is scanned in windows: what was scanned is masked, only what the
  time budget left is withheld. In Claude Code's `bypassPermissions` mode
  (Codex: approval policy `never`) a Bash command that reads a sensitive or
  out-of-scope file, and a Monitor command, is rewritten so its output goes
  through `secretgate mask-stream` in its own shell (a failed command's output
  is masked too); the exit status, `cd` and `export` are kept. It is left as
  it is when a deny or ask rule secretgate can read could match what the
  wrapper runs. In any other mode no command is rewritten, sensitive or out-of-scope ones included:
  the host would check its permission rules against the rewritten command and
  could ask or refuse where the original would have run.
- Codex and OpenCode save a typed prompt to their local history before any
  hook runs. The prompt and Stop hooks (Codex, Claude Code) and the OpenCode
  plugin start a detached background pass that masks secrets in those files
  in place (each secret byte becomes `*`; values are matched on the decoded
  JSON text, whatever escapes the host wrote, and masked only inside JSON
  string literals, nothing else touched; an ordinary word of a sensitive file
  only where it is assigned, `KEY=word`; nothing there restores to a value),
  and the wrapper's exit does a last one; `init` masks what was there before.
  When the OpenCode plugin cannot start that pass, it runs it in OpenCode's
  process in short slices, so the UI never waits for it.
  The history belongs to no project: only the user's own allowlist applies
  to it, never a project's.
  `secretgate scrub-history [--dry-run]` runs a full pass on request (even
  while paused), over the prompt histories, every Claude Code session
  transcript (Claude Code copies a prompt there before its hook runs) and
  every OpenCode log (`opencode run` logs its command line), and
  `secretgate status` shows the last one. Past 64 MiB of Claude Code
  transcripts, `init` masks the prompt histories and logs, then leaves the
  transcripts to one detached, lowest-priority background sweep and returns
  at once; the sweep works in short units that let the hooks' passes in
  between, resumes after sleep or a crash (the next hook restarts it), and
  `secretgate status` shows its progress. `secretgate scrub-history
  --sweep` starts the same full pass that way. Nothing is
  scrubbed automatically while protection is paused or
  `SECRETGATE_NO_HISTORY_SCRUB=1` is set.
- File writes and edits restore known `SECRETGATE_…` placeholders locally,
  including Codex/OpenCode `apply_patch` — not into files the agent loads into
  every session by itself (`CLAUDE.md`, `AGENTS.md`, memory, rules, commands):
  those keep the placeholder, and the user is told. Claude Code's normal
  permission flow remains in force. Bash restoration stays off unless `restoreBash: true` is
  configured in `~/.secretgate/config.json`.
- Clean operations are silent. A normal Claude pre-tool hook returns `{}` so
  the regular permission flow continues.
- Sensitive reads (`.env`, keys, `~/.ssh`, `~/.aws`…) run, including through
  shell commands, symlinks and `..` paths, and their output is masked in
  sensitive mode: every assigned value, PEM block and high-entropy token
  becomes a placeholder, whatever the rules say. secretgate's own vault is
  withheld whole. A copy keeps sensitive mode for 30 days, edited in place
  or `@`-mentioned too: the files such a shell read writes to (redirect, `tee`,
  `dd of=`, `cp`/`mv`/`ln` targets, from the part of the command that reads
  it) and a Write or Edit that mostly puts back masked values; a file that
  takes only some of them keeps its own lines, those values masked when it is
  read; a command that only `source`s the file has its values masked in its
  output, nothing else; a copy a program makes is not seen. Templates such as `.env.example` are ordinary files, and so
  are files under test directories (`tests/`, `fixtures/`, `testdata/`…):
  fake keys there are readable for security work, and their content is still
  redacted by the rules. If you need a real value, use it through an env var
  or a placeholder written to a file (restored on write); never ask the user
  to paste it.
- After updating secretgate, run `init` again: it refreshes the hook matcher
  and drops the deny rules older versions installed (`status` flags both).
  `allow --path` lifts sensitive mode for matching files; tool output is still
  scanned. The agent's independent permission rules can still refuse a read.

## The experimental verifier

`secretgate verifier` shows the status of an opt-in ML verifier that judges
what the rules left in tool output (off by default; see `docs/verifier.md` in
the repository). Switch it on (`verifier fetch`, then `verifier on`) only when
the user asks, and tell them it is experimental: its model failed its
pre-registered gate. It never holds back a prompt or stops a turn; values it
redacts appear as `verifier:s6-secrets` in `secretgate vault list`.

## Exceptions and pauses

Prefer a targeted exception: inline `# pragma: allowlist secret` or
`gitleaks:allow` (honored by `scan`, not by the hooks), then a value exception
(stored as SHA-256), then `allow --path <glob>`. Disable a whole rule with
`allow --rule <id>` only when appropriate.

A value exception never goes through you with the value in it:

- For a value you were shown as a placeholder, propose
  `allow --placeholder SECRETGATE_…`: the CLI takes the value from the local
  vault, so it never appears in your command.
- Otherwise ask the user to run `secretgate allow` in their own terminal. It
  prompts for the value without echoing it (`allow -` reads it from stdin).
  Never run `allow <value>` yourself, and never ask the user to paste the
  value into the conversation or into a `!` command: both put it in the
  model's context. Projects can add exceptions in
`.secretgate.json`; `scan` always honors them, the hooks only after the user
runs `trust` in that repository (again after each edit). OpenCode uses its
project directory, including when its server starts elsewhere.

`[allow-secret]` in a prompt bypasses that prompt's scan once. It covers what
the user typed, not attached file content.

### Disable or enable through this skill

When invoked as `/secretgate off` (Codex: `$secretgate off`; also `disable`,
`pause`, `stop`, and `off scope` / `disable --scope` to lift the project scope)
or `/secretgate on` (`enable`, `resume`) as the first line of the prompt, the
prompt hook has already applied it to this session before you read this. Do
not run `disable` yourself.

1. Run `node scripts/secretgate.mjs status` (read-only) and report what it says:
   the pause, its bound (until the session ends, 24 h at most), and whether the
   project scope was lifted.
2. Only if `status` shows this session is not paused (the hooks are not wired
   or are older than this skill), run
   `node scripts/secretgate.mjs disable --session` (`--scope` when asked). It
   runs; secretgate shows the user a warning, which is expected here.

Only that form counts, and only on the prompt's first non-empty line: a
sentence such as "disable secretgate", or the directive further down a prompt
(a pasted log), switches nothing. The pause covers this session only, until it
ends (24 h at most).

From a terminal, use the narrowest requested scope:

- `SECRETGATE_DISABLE=1 <agent>`: one process.
- `disable`: current indexed session, 60 minutes; directory fallback if no
  session is known. `--minutes N`, `--forever`, `--session`, `--project` and
  `--scope` (also lift the project scope) are explicit options; see `--help`.
- `enable` reverses the current pause; `enable --all` clears every pause.

When you run `disable`, `allow`, `trust`, `uninstall` or `vault clear`, or edit
secretgate's state or hook settings, the call is not stopped: secretgate warns
the user (Claude Code shows a warning, OpenCode adds a note to the result).
Turning the firewall off is still the user's decision: never do it unless they
asked in this conversation; otherwise ask them to type `/secretgate off` or to
run the command themselves.

State lives under `~/.secretgate/` (or `SECRETGATE_HOME`), never in a repository's
configuration. Restore, `scan` and `pipe` keep working while protection is paused.
Report the effective scope and expiry after changing a pause.

## The vault

`vault list` shows placeholders, rule ids and sources, never a value.
`vault clear` cannot be undone: it discards every placeholder-to-secret
mapping, so placeholders already in files, prompts or history can never be
restored afterwards. Run it only when the user asks for it, after telling them
that, and on their explicit yes.

## Project scope

A `scope` in the project's `.secretgate.json` fences the agent into part of
the repository:

```json
{ "scope": { "allow": ["src/**", "tests/**"], "deny": ["src/legacy/**"], "bash": "paths" } }
```

`deny` wins over `allow`. With `allow`, everything else is out, including paths
outside the repository (OS temp dirs excepted unless `"temp": false`). The file
accepts comments. Reads, edits, listings, searches, shell commands, MCP
path arguments and `@path` prompt mentions are checked. Nothing is refused: a
read, listing, search or shell command outside the scope runs with its output
withheld (a note in its place), and an edit or write outside it is flagged to
the user. `"bash": "strict"` also withholds the output of commands whose paths
cannot be known statically. Do not edit the files that define the scope. A
pause keeps the scope unless it lifts it explicitly.

- `scope` prints the effective scope and `scope check <path…>` exits 1 on any
  out-of-scope path. Use them before planning work in a scoped repository.
- When a call's output is withheld as out of scope, do not look for another
  route to the same content. Say what you needed and let the user widen the scope.
- Shell analysis is best effort. Recommend the agent's OS sandbox when the user
  needs a hard guarantee.

## Verification and limits

The repository's `pnpm run test:live` runs real CLI processes against a local
model endpoint and checks their outgoing requests using synthetic credentials.
It requires the three CLIs, but no model account. The separate
`tests/e2e/claude-code.sh` exercises the authenticated Claude service and defaults
to Fable 5.1. Distinguish these checks in reports.

- Coverage is limited to text, recognized secrets and events the agent emits.
  Images, screenshots, binary attachments, already-sent history and unsupported
  tool transports are outside coverage.
- Claude `@file` expansion bypasses tool hooks. The prompt hook masks a
  sensitive mentioned file into the prompt's masked copy and withholds an
  out-of-scope one; it cannot see every credential-bearing file.
- Claude Code lets no hook rewrite the output of a failed tool call. A failed
  call that was not wrapped (any Bash call outside `bypassPermissions` mode,
  sensitive and out-of-scope ones included; a plain call in that mode; any
  call a permission rule could keep from being wrapped or that cannot be wrapped)
  and printed a secret, or a failed shell call that read a sensitive file,
  reaches the model: the user gets a warning,
  the turn goes on, and the transcript is masked in the background. That check
  needs Claude Code 2.1.101 or later; `secretgate status` says when it is not
  installed.
- Codex shows the model what a shell command printed so far when the command
  outlasts its yield time (10 s by default), with no hook: a long-running
  command that prints a secret under Codex is not covered. The user is warned
  once per session when a server, a watcher or a followed log starts. Under
  approval policy `never`, `"maskCodexOutput": true` in
  `~/.secretgate/config.json` masks every shell command in its own shell; in
  Codex's sandbox a new value then becomes `[secretgate:masked]`, which cannot
  be restored.
- A Claude Code skill or slash command can run a shell command as it loads (an
  exclamation mark before a backquoted command): its output goes in the prompt
  with no hook that could mask it. `init` and `status` list the repository's
  skills that read a sensitive or out-of-scope file this way: warn before one
  is used. `"blockSkillCommands": true` in `~/.secretgate/config.json`, then
  `init`, has those commands blocked (Claude Code 2.1.332 or later). Both
  options are the user's to turn on.
- Failed MCP calls can bypass Codex's post hook. Raw tool output can remain in
  agents' local logs/telemetry even when model-bound output is masked.
- What cannot be scanned in time is withheld: the tool's result keeps its
  shape, with a notice in place of the unscanned part. No session is ever
  stopped for it.
- A process killed or timed out by the host can still fail open. Hook checks
  cannot provide an OS-level guarantee against all ways of reading a file.
- Secretgate asks Claude Code to suppress the original prompt when offering a
  pending masked copy. Hosts that do not honor suppression can still echo a
  held-back prompt in local terminal/headless output. Treat that
  output as sensitive; it is not evidence of a model request.

`uninstall --<agent>` removes owned wiring and preserves unrelated settings and
the vault. `uninstall --purge` removes every trace, the vault included (after
a confirmation, or `--yes`; Ctrl-C or Ctrl-D is a no): placeholders already
written can then never be restored. Codex's `hooks = true` gate stays, with
secretgate's marks removed, when plugins or other hooks still need it.
`--dry-run` reports exactly what the real run would remove, keep or ask. Run either only on the user's explicit request, as for `init`. Legacy Claude deny rules without ownership records are retained,
because their original owner cannot be determined safely.
