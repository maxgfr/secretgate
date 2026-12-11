# secretgate

**Local secrets firewall for coding agents.** Detects credentials in prompts,
file reads and tool output **before they are sent to the LLM API**, redacts
them to stable placeholders, and restores the real values locally when the
agent writes them back. Works with **Claude Code**, **OpenAI Codex CLI** and
**OpenCode 2**. 100% local — no proxy, no network calls, no keys.

```
you paste a token in a prompt        -> BLOCKED, then type go to send the masked copy
the agent reads .env                 -> DENIED (the value never enters the model)
a bash command prints a credential   -> the model sees SECRETGATE_a1b2c3d4e5f6
the agent writes that placeholder
into a file                          -> the REAL value lands on disk
the repo scopes the agent to src/,
and it reads docs/private.md         -> DENIED (out of scope, never sent)
```

## Install

There is no npm package to publish or trust. Pick one of two ways in, then run
`init` once.

**CLI (Homebrew, macOS and Linux)**: a standalone binary, no Node needed:

```bash
brew install maxgfr/tap/secretgate
secretgate init
```

**Agent skill**: install the skill and let the agent run `init`:

```bash
npx skills add maxgfr/secretgate -g          # installs the skill globally
# then just tell your agent:  "install secretgate"
```

`secretgate init` **auto-detects** Claude Code / Codex / OpenCode on this
machine, wires each, and then checks the installed adapters with synthetic
secrets. These local checks cover prompt masking/blocking, tool output and
OpenCode MCP/patch handling; they do not certify that an already-running agent
has loaded the hooks. Restart the agent session afterwards so the hooks load.

`init` pins a copy of the program that ran it under `~/.secretgate/bin/`
(`secretgate` for the binary, `secretgate.mjs` for the skill's Node bundle)
and the hooks run that copy, so they survive `brew upgrade`/`brew cleanup` and
evicted npx caches. Re-run `secretgate init` after an update to refresh it.
Both installs can coexist; the last `init` decides which one the hooks run.

With the skill and no Homebrew, run the bundle yourself. It lands next to the
installed `SKILL.md` (e.g. `~/.claude/skills/secretgate/scripts/secretgate.mjs`,
or `./.claude/skills/secretgate/…` for a project install):

```bash
node <skill-dir>/scripts/secretgate.mjs init
```

Once wired, protection is **fully automatic and deterministic**: the hooks — not
the model — scan and redact on every prompt and tool call. You never invoke
anything per-use.

## What it does

- **Detection engine**: 221 rules converted from [gitleaks](https://github.com/gitleaks/gitleaks)'
  default config (vendored, pinned, `pnpm run rules:sync` to refresh) + per-rule
  entropy thresholds + upstream stopword allowlists + secretgate built-ins for
  Luhn/IIN-gated credit cards, **URL-embedded credentials** (`postgres://user:pass@…`,
  basic-auth URLs), **quoted passwords with punctuation** that gitleaks' generic
  rule misses, the AWS secret access key written next to its key id (a
  credentials CSV row, `<key id>:<secret key>`), and Groq, Replicate and xAI
  keys and Discord webhook URLs, which gitleaks has no rule for. Secrets behind
  a single layer of base64, base64url, hex or percent-encoding are found too,
  and the encoded string is redacted whole (and restored as written); nested
  encodings, base64 wrapped across lines and secrets split between encoded and
  plain text are not decoded. Zero runtime dependencies, single bundled `.mjs`, ~50ms per scan.
  If the real `gitleaks` binary is installed, `secretgate scan` runs it as a
  second engine and reports what it adds (`--no-gitleaks`, or `"hybrid": "off"`
  in `~/.secretgate/config.json`, to skip it). Hooks always use the JS engine only.
- **Redact-and-restore**: each secret maps to a stable `SECRETGATE_<hmac>`
  placeholder (per-install salt, PQBox-encrypted vault at `~/.secretgate/vault.json`, 0600; its separate local `vault.key` is also 0600. This protects a copied vault, not someone who can read both files. Keep both files for recovery. Legacy plaintext is migrated on the next recorded secret).
  The model only ever sees placeholders; consistent across sessions, restored
  on Write/Edit. Restoring inside Bash commands is **off by default** — a
  prompt-injected `curl $PLACEHOLDER` must not exfiltrate the real value.
- **Sensitive-file deny**: reads of `.env`, `.env.*`, `.envrc`, `*.pem`, `*.key`,
  `*.p12`/`*.pfx`, `id_rsa*`, `~/.aws/**`, `~/.ssh/**`, `~/.kube/config`, `.npmrc`,
  `.netrc`, `.git-credentials`, `.pgpass`, `.pypirc`, `*.tfstate`, `.dev.vars`,
  the secretgate vault… are refused outright (`.env.example`/`.sample`/`.template`/`.dist`
  stay readable). Paths are resolved first — `..`, `~`, symlinks and case
  variants all land on the same file. Files under test directories inside the
  project (`tests/`, `fixtures/`, `testdata/`, `__mocks__/`, `examples/`…) are
  **not** denied: fake keys there are what a security fix has to read, and their
  content is still redacted on the way to the model. In the shell, only
  commands that print, copy, upload or source a file count as reading it:
  `node --env-file=.env`, `docker compose --env-file .env`, `mv .env .env.bak`,
  `openssl genrsa -out server.key` are fine; `cat`, `cp`, `curl -d @.env`,
  `source .env`, `< .env` are not.
- **Experimental ML verifier** (opt-in, **off by default**): after the rules,
  the 250 KB model [`s6-secrets-verify-pico`](https://huggingface.co/maxgfr/s6-secrets-verify-pico)
  from skycmd judges the candidates they left in tool output and redacts the
  ones it accepts, as `verifier:s6-secrets`. It **failed its pre-registered
  gate** (line F1 0.856 against 0.733 for the best rule scanner and 0.704 for
  Gitleaks on 221 real repositories, +0.123 where +0.15 was asked) and is
  offered as an experiment. On 8,825 clean real files it redacts something in
  0.46% of them without a path (most tool output) and 0.27% with one (a Read);
  the model's own 0.35% was measured with the path. The rules' result is
  computed first and never changes; the verifier runs in a child process killed
  at 1 s and adds at most about 1.25 s to a hook (median 44 to 59 ms measured); it
  never blocks a prompt or stops a turn, and any failure leaves the rules'
  result exactly as with it off. Its four data files are downloaded only by
  `secretgate verifier fetch`, pinned by sha256 — see
  [docs/verifier.md](docs/verifier.md).
- **Project scope** (optional): a `.secretgate.json` can keep the agent inside
  some directories of the repository — see [Scope](#scope).
- **Standalone scanner**: `secretgate scan <dir>` (exit 1 on findings) doubles
  as a pre-commit hook; `secretgate pipe` redacts any stream. Files over 2 MB
  are skipped **and listed** on stderr (scan one with `secretgate scan - < FILE`);
  if the gitleaks binary fails, the JS engine's findings are still reported.

## Coverage per agent (honest threat model)

| Surface | Claude Code | Codex CLI | OpenCode |
|---|---|---|---|
| Secret pasted in a prompt | ✅ masked at paste time with `secretgate run`; otherwise blocked, then `go` | ✅ masked at paste time with `secretgate run`; otherwise blocked, then `go` | ✅ masked at paste time with `secretgate run`; otherwise redacted in place |
| Agent reads a sensitive file | ✅ hook deny + `permissions.deny` | ✅ hook deny | ✅ hook deny (`.env` also needs approval in OpenCode itself) |
| Secret in tool/bash/MCP output | ✅ redacted — PostToolUse fires on **every** tool (`*`); a **failed** call's output cannot be rewritten, so the turn is stopped before it is sent | ✅ successful supported tools: raw result blocked, redacted result substituted | ✅ redacted (incl. grep/glob) |
| Placeholder written to a file | ✅ real value restored (built-in file tools; never through MCP tools, which may write remotely) | ✅ real value restored (`apply_patch`) | ✅ real value restored (built-in file tools) |
| Oversized / un-scannable output | ✅ **withheld** (fail-closed), never passed raw | ✅ **withheld** via block-and-replace | ✅ withheld on scan failure |
| Agent leaves the project [scope](#scope) | ✅ Read/Edit/Write/LS/Glob/Grep/Bash/MCP denied, search results filtered, `@path` blocked | ✅ shell/`apply_patch` denied | ✅ tools denied, glob/grep/list filtered, attachments removed |
| Agent tries to switch secretgate off | ✅ **asks you** first | ✅ refused — you run it | ✅ refused — you run it |
| Secret left in the host's local prompt history | ✅ never written raw to `history.jsonl`, but copied raw into the session transcript before the hook runs: both masked by a background pass each turn | ✅ `history.jsonl` masked by a background pass the prompt and Stop hooks start | ✅ `prompt-history.jsonl` and the log (`opencode run`'s command line) masked by a background pass the plugin starts on each prompt and idle |

On Claude Code and Codex, a secret-bearing prompt is blocked before it reaches
the model. Without the wrapper, review the masked copy, clear any restored
input and type `go` (or `.`) in the same session to send it. Pending copies are valid for 30 minutes and stored locally in
`~/.secretgate/pending` (or under `SECRETGATE_HOME`), with detected secrets
replaced by placeholders. They are removed on resend, on a different prompt,
or when their expiry is checked. Without a session ID, copy and resend the
masked text manually.

**Scan failures are explicit.** Supported output envelopes are replaced with a
withholding notice. If Claude Code cannot accept a safe replacement, Secretgate
stops the turn and blocks later prompts for that session ID; start a fresh
session. The same happens when a **failed** tool call printed a secret (a
command that exits non-zero, an MCP error result): Claude Code runs
`PostToolUse` for successful calls only and lets no hook rewrite a failed one,
so a `PostToolBatch` hook reads every result as the model is about to receive
it and stops the turn if a secret is still there. Malformed events without a session ID cannot be marked for this
resume protection. Host process kills/timeouts remain a fail-open limitation. A
per-scan wall-clock budget stops a maliciously slow payload from stalling a hook
past the agent's timeout (which would otherwise fail open).

**Not covered — know your residual risk:**

| Gap | Why | Mitigation |
|---|---|---|
| Claude Code `@file` mentions | inlined without firing tool hooks | the prompt hook checks every `@path` in the prompt: a sensitive file (`@.env`, `@server.pem`, `@credentials.json`; test fixtures exempt) blocks the prompt, and with a scope so does an out-of-scope one. `permissions.deny` rules add a native layer for real secret locations (`.env`, `.env.local`, `.envrc`, `~/.ssh`, `~/.aws`, `.netrc`, `.npmrc`, `.git-credentials`, the vault…); project-wide `*.pem`/`*.key` rules are not installed, since they cannot exempt fixtures (`init` removes the ones older versions added) |
| Shell commands are analysed, not sandboxed | what a program computes at run time (`$(…)` output, variables, `python -c`, a script's own `open()`) is invisible to any static check | quotes, `$'…'`, heredocs, brace lists and sequences, globs, `x/../y`, wrappers (`sudo -u`, `env -C`, `timeout`…), `bash -c '…' a0 a1`, scripts fed to a shell on stdin, `git -C`, and every `cd` (a `cd` that may fail keeps both directories) are resolved; a word that cannot be resolved is still checked by name (`$DIR/.env` is a `.env`); `ln`/`mv` of a sensitive file to an ordinary name, or into a fixture directory, is refused (also as `mv -t`, `git mv`, `ditto`, `find -exec mv`), but a rename done by a program or fed through a pipe is not seen as one (`python -c "os.rename(…)"`, `node -e`, `perl -e`, `… | xargs mv`); recursive readers (`grep -r`, `rg`, `tar c`, `find -exec cat`) are checked against the files really below them (`rg` skipping hidden and `.gitignore`d ones, as it does), and refused past 20,000 entries; `"bash": "strict"` refuses what cannot be checked; for a hard guarantee add the agent's OS sandbox (Claude Code sandbox, Codex permission profiles) |
| An agent running as you | it can reach anything your user can, given enough indirection | switching secretgate off from the agent needs your approval (Claude Code) or is refused (Codex, OpenCode); the OS sandbox is the hard boundary |
| Claude Code failed tool calls | the output of a failed call cannot be redacted, only withheld by stopping (seen on Claude Code 2.1.263 and 2.1.323) | the turn stops before the request and the session is closed, because its transcript holds the raw output: start a fresh one. A false positive stops the turn too — `secretgate allow` the value, or pause with `/secretgate off` before running such a command. The hook behind it (`PostToolBatch`) is installed only for Claude Code 2.1.101 or later: an older one ignores a whole settings file that names a hook event it does not know (seen on 2.0.0 and 2.1.100, where no hook ran at all). `init` asks the `claude` on your PATH for its version and leaves the hook out otherwise (a `claude` inside the project or in a `node_modules/.bin` is never run, and output that is not `x.y.z (Claude Code)` counts as unknown); `status` says so, and warns if the entry and an older Claude Code ever meet |
| Codex failed/unsupported tool output | `PostToolUse` only fires for successful supported tools; native output rewrite remains unsupported | Bash/apply_patch and successful MCP/local-function results are block-and-replace protected; an MCP result marked as an error can still bypass the post hook |
| Host prompt history, before the hook runs | Codex and OpenCode save a typed or unwrapped prompt as typed, a few milliseconds before any hook sees it; Claude Code copies it into the session transcript, and OpenCode logs `opencode run`'s command line; OpenCode also keeps its last 50 prompts in memory and rewrites the file from them when it overflows | a background pass (started by the prompt hook, then every prompt, Stop/idle and wrapper exit) masks it in place with placeholders — see [Local prompt history](#local-prompt-history); paste under the wrapper to keep it off disk entirely; Codex users can also set `history.persistence = "none"` |
| A secret inside a Claude Code thinking block | the API checks a `thinking` block's `signature` (and a `redacted_thinking` block's `data`) when `--resume` or `--continue` sends it back, so masking a byte there would break the session | the transcript scrub leaves those blocks' `thinking`, `signature` and `data` byte for byte; the same value anywhere else in the transcript is still masked, and prompt histories are masked in full |
| A value pasted alone after typing its key context (e.g. `api_key = "` then paste) | the paste filter sees only the value, so contextual detection happens at submit time; the raw value appears in the composer and, until the hooks scrub it, in the host's prompt history | the prompt hook blocks or auto-resends the masked prompt before it reaches the model; paste the key and value together to mask before the composer |
| Fragmented paste-start marker | the terminal writes `ESC[200~` in a single write; transport fragmentation into three or more reads with delays after a released Escape can prevent paste recognition, leaving the raw text in the composer | none needed for local terminals; the prompt hook still blocks the prompt before it reaches the model, then the wrapper automatically resends it masked |
| Nested agent auto-resend | a nested agent launched under the same wrapper and blocked within 5 seconds of your Enter can cause the wrapper to submit a harmless `go` to the foreground conversation | the nested session’s pending prompt is not replayed into the foreground session |
| Codex local telemetry/logs | block-and-replace changes the model-visible result, not Codex's local logging copy | the raw result stays local; protect access to Codex logs and telemetry configuration |
| Low-entropy secrets (`password: hunter2`) | indistinguishable from prose without huge false positives | catches strong/quoted passwords; use a real password manager |
| Values the text itself declares public | a value whose own name says "public key" and names no credential (`public_key_pwd` is still flagged); a "value" that is its own variable name; a whole Stripe `pk_live_`/`pk_test_` key under a name that says public or publishable; a GitHub token with one character eight times in a row | dropped only where the text makes it certain. What a value merely looks like (dictionary words, a masked middle, an `EXAMPLE` suffix) or is used for (a cache key, a fingerprint) never exempts it: a false redaction is restored locally, a miss is a leak ([measurement](https://github.com/maxgfr/skycmd/blob/main/docs/secretgate-model-comparison.md)) |
| Passphrases with spaces (`password = "correct horse battery"`) | a spaced value after a `password` key is a UI label or a sentence far more often than a credential — 155 of 649 such matches on a 42k-file corpus were labels like `"password": "Client Secret"` | gitleaks' own generic rule stops at `[\w.=-]` for the same reason; use a real password manager |
| Restore → off-machine exfil | a prompt-injected agent could write a placeholder to a file (restored to the real value) then `git push` / upload it | Bash restore is **off** by default; the secret never reaches the model, only a file the agent already had write access to |
| Images / clipboard / screenshots | no hook surface | — |
| Secrets already in context before install | a conversation already sent is not rewritten (`init` does scrub the local prompt history, Claude Code transcripts and OpenCode logs; over many transcripts it says how long that will take first, about 2 MB/s) | start a fresh session |
| A disabled run (see below) | you asked for it — nothing is scanned while it lasts | pauses expire on their own (60 min default, 24 h at most for a session pause), `status` leads with a banner, and no in-repo file can trigger one |

> A blocked prompt is never sent to the LLM. Secretgate asks Claude Code to
> suppress the original prompt when offering a masked copy. Other
> block paths or hosts that do not honor suppression may still echo your
> `Original prompt:` in the **local** terminal or headless output
> (`claude -p --output-format json`, `result` field), so treat that output as
> sensitive before piping it to other systems.

## Local prompt history

Each agent keeps the prompts you typed in a local file, for its up-arrow
recall. Codex and OpenCode write a prompt there **as typed, before any hook
runs**, so a secret typed into the composer would stay on disk even though
the model never saw it. Secretgate masks it in those files, without being
asked:

| Agent | File | Pass started by |
|---|---|---|
| Claude Code | `history.jsonl` in `CLAUDE_CONFIG_DIR` (default `~/.claude`) | prompt hook and Stop hook (Claude Code itself never saves a blocked or masked prompt raw) |
| Claude Code | the session transcript, `projects/<project>/<session>.jsonl` in `CLAUDE_CONFIG_DIR`: Claude Code 2.1.345 copies every prompt into it (a `queue-operation` record) **before** the prompt hook runs, even one the hook then blocks (`claude -p "<prompt>"` included) | prompt hook and Stop hook, which queue that session's transcript for the pass; `scrub-history` and `init` go over every transcript, subagents' (`<session>/subagents/agent-*.jsonl`) included (past 64 MiB of transcripts, `init` leaves them to a [background sweep](#the-transcript-sweep)) |
| Codex | `$CODEX_HOME/history.jsonl` (default `~/.codex`) | prompt hook and Stop hook |
| OpenCode | `prompt-history.jsonl` and `prompt-stash.jsonl` in `$XDG_STATE_HOME/opencode` (default `~/.local/state`) | plugin, just after each prompt and when the session goes idle |
| OpenCode | its log, `*.log` in `$XDG_DATA_HOME/opencode/log` (default `~/.local/share`): OpenCode 2.5.1 logs its command line there, so `opencode run "<prompt>"` leaves the prompt as typed (non-JSON lines, masked as text) | every background pass (the newest log); `scrub-history` and `init` go over every log |

The hooks never do the work themselves: once the prompt hook has decided (or
at Stop), it starts one detached background pass (`secretgate scrub-history
--auto`, an internal option) and answers at once, so a prompt waits no longer than without
it (measured: within 1 ms of the baseline with a 3 MB history). That pass
covers every agent's files. The OpenCode plugin starts the same pass with the
program `init` pinned and wrote into the installed plugin; a plugin without
one (a copy from a checkout), or whose program no longer starts (moved,
deleted), does the pass in OpenCode's process instead, in slices of a few
milliseconds that hand the event loop back in between (reading, hashing,
detection and masking alike; a record of many megabytes is tokenized, decoded
and searched a window at a time), so OpenCode's UI never waits for it; such a
pass stops after a few seconds, and the next prompt or idle goes on from where
it stopped. The plugin settles everything a pass needs (the environment,
secretgate's home, your allowlist, whether it is paused) when the pass is asked
for, not when it runs. `init` checks the installed plugin, in a scratch
directory of its own (the profile in use is never touched, and the check waits
for, or cancels, the plugin's pending passes before it removes that
directory), and fails when it has no history scrubber (a copy from before it
existed).
`secretgate run` does a last pass when the agent exits, over the files of the
agent's own environment (`--env CODEX_HOME=…` included), and `init` masks what
was there before install (one summary line). Codex rollouts hold no typed
secret (the hook blocks or masks it first), so they are left alone; neither
Codex (0.177: its log is a SQLite table that holds no prompt, even under
`RUST_LOG=trace`) nor Claude Code (2.1.345: no log by default, and its
`--debug` file holds only the hook's masked answer) logs a prompt as typed.

A transcript is masked like a history file (every record stays valid JSON, so
`claude --resume` and `--continue` load it as before: the masked turn reads
`Token **** deploy`), except inside its `thinking` and `redacted_thinking`
content blocks, which the API verifies when the session is resumed: their
`thinking`, `signature` and `data` are left as they are. Claude Code creates a
session's transcript only once its prompt hook has returned (under `-p` at
least), so the scrubber waits for a queued transcript that does not exist yet,
ten seconds at most. Cost, measured on synthetic transcripts (records shaped
like 2.1.345's, tool results filled with source code) on an Apple M-series
machine: detection reads about 11 MB/s, twice what it read before the
detector looked for its rules' keywords in one pass over the text (a change a
differential test over the test fixtures and 50 MB of transcripts shows
alters no finding); transcripts dense with code and tool output read slower.
The background pass gives detection 10 s per run and goes on from where it
stopped at the next prompt or Stop, while every value the vault already knows
(what the prompt hook just masked) is masked across the whole file in that same
first run; after that, a pass takes about 0.1 s (only what was appended is
detected). The hooks themselves only write a
queue entry and start the pass (40–50 ms for the whole hook process).

How it masks: the file is never rewritten, renamed or truncated. Each
occurrence of a secret is overwritten **in place** with as many `*` as it has
bytes: a 40-character token becomes 40 `*`. A mask is not a placeholder:
nothing in a history file restores to anything, and no value can be read back
from it. Every other byte, the file's inode, mode, owner and any symlink to it
stay as they were, and an agent appending to it keeps appending. A JSON record
(one per line, as every agent writes them: an object or an array, whatever
whitespace leads to it) is matched on its decoded string literals, so any
escape spelling the writer chose (`\u00E9` or `\u00e9`, `\/`, surrogate
pairs) is found, and the mask covers the whole escape sequences the value was
written with: it stays inside one string literal, the record stays valid JSON,
and an `"id": 12345678` that happens to equal a secret stays a number. A
record still being written is masked only inside the string literals it has
already closed. A line that is not JSON is masked as text. Invalid UTF-8 reads as U+FFFD,
as the detector saw it, and a value holding one is masked over the raw bytes
it stands for. The detector
decides which values are secret and records them in the vault; every copy of a
recorded value is then masked wherever it is in the file, JSON-escaped or
inside a longer word,
including copies in older records (say `api_key = VALUE` arrives after a bare
`VALUE`), and in every other history file of the same pass: detection goes
over all of them before any is masked, so `--dry-run` counts exactly what the
next pass masks. A hex value that is part of a complete `SECRETGATE_…`
placeholder (12 or 16 hex digits) is left alone; anything else is a copy.
A recorded value shorter than 8 bytes is not searched for across the file (out
of context, it would match too much): when detection finds one in a record
(a 6-character database password in its URL), its copies in that record's
string values are masked, never a key, and a bare copy elsewhere stays.
The history files belong to no project: the passes honor only your own
allowlist (`~/.secretgate/allowlist.json`), never a project's
`.secretgate.json`, whichever project a hook, the plugin, `run` or the command
is started from; when your allowlist changes, every file is detected and
masked again from its start.
Only what was appended since the last pass is scanned
(state in `~/.secretgate/scrub-state.json`, guarded from the agent like the
rest of that directory). Every position the state keeps (how far masking got,
how far detection got) carries a hash of the bytes it covers and the file's
inode, and is checked against the file before it is used: a file whose
earlier content changed in any way (OpenCode rewrites its file from memory,
which can bring a raw entry back, even at the same length), was rotated or
truncated is detected and masked again in full. Neither position ever goes
past the start of a record still being written: once it is complete, it is
masked and detected again, whole. A pass cut short by its time
budget records how far it got, and the next one goes on from there. One
scrubber runs at a time; the others hand it their files and exit. The lock
names its holder; the holder refreshes it as it works, and it is taken over
only once it has gone a minute without a refresh and its process is no longer
running on this machine (or after ten minutes, whatever it says). A second
scrubber in the same process never waits for that process's own lock. The
hand-over is a queue directory (`~/.secretgate/scrub/queue`), one entry per
history file, so a file queued twice is one entry; the scrubber holding the
lock takes the entries for up to 30 seconds and removes each one once its
file is done, so an entry left by a crash is simply taken by the next
scrubber (an entry it cannot remove is left for the next one). The queue holds
256 entries at most, and a submission past that is dropped, and reported as
such (`scrub-history` exits 1 and says to run it again): an install has a
handful of profiles, so the cap only bounds a runaway. The lock and the queue
must belong to you and be writable by no one else (they are created `0700`;
anything else is refused), are never followed through a symlink, and only a
file named like an agent's history is ever taken from the queue: since only
you can write there, an entry naming any such file is your own request, as
long as it is a regular file under that name (a symlink to a file of another
name is refused). A transcript or a log is held to its place as well, checked
(links resolved) against the environment of the scrubber that takes it: a
`.jsonl` file under `<CLAUDE_CONFIG_DIR or ~/.claude>/projects/`, a `.log` file
directly inside OpenCode's log directory; any other entry is dropped. The
transcript path a Claude Code hook receives is queued only as such a
transcript, never as a history file, whatever its name. A transcript queued
under one `CLAUDE_CONFIG_DIR` and taken by a scrubber started under another is
dropped too: the session's next hook queues it again.

A vault that cannot be read (its `vault.key` missing, or not the one the vault
was written with) masks nothing: `init` finishes and says history scrubbing was
skipped, `scrub-history` says so in one line and exits 1, a background pass
exits quietly and leaves the queue for a pass that can read it.

**The race that remains.** Each write is checked first: the bytes must still
be the secret, and the path must still lead to the same file. Between that
check and the write there is a window of a few microseconds. An agent that
truncates and rewrites the file in place exactly then would get those few
bytes of `*` over its new content at the same offset. If the new file is
shorter than that offset, the write would leave a hole of NUL bytes up to it:
that is detected right after the write and the file cut back to where the
hole starts, the agent's own end of file. Appends and rename-based rewrites
are not affected.

Nothing is masked while secretgate is [turned off](#turning-it-off-for-one-run):
the next pass after the pause catches up. `SECRETGATE_NO_HISTORY_SCRUB=1`
turns every automatic and `init` pass off (test harnesses that run an agent
against your real config directory with a throwaway `SECRETGATE_HOME` must set
it: a pass would rewrite your real history from a vault that is about to go).
`init` honors `SECRETGATE_DISABLE`, a directory pause covering where it runs
and, when an agent runs it (`CLAUDE_CODE_SESSION_ID` or Codex's
`CODEX_THREAD_ID` in its environment), a pause of exactly that session: a
pause of another session, even one last seen in the same directory, does not
count. From a plain shell no session pause applies: it covers that agent run
only.
An explicit `scrub-history` always runs, and says so when secretgate is paused.

```sh
secretgate scrub-history --dry-run     # what would change, per file
secretgate scrub-history               # every agent, no time limit
secretgate scrub-history --codex       # one agent
secretgate scrub-history --background  # the same, in a low-priority background process
```

`secretgate status` shows when the last pass ran and how many occurrences it
masked. Recalling a scrubbed prompt with the up arrow brings back its masked
form, `*` where the secret was.

### The transcript sweep

Claude Code transcripts add up: gigabytes, on a machine that has used it for
a while, which would keep `init` busy for an hour. So `init` does the small,
fast part itself (every prompt history, OpenCode's logs, and the transcripts
when they weigh 64 MiB at most) and leaves the rest to a background sweep: it
records a marker (`~/.secretgate/scrub/sweep.json`), starts one detached
sweeper, says so in one line and returns:

```
history: 8.7 GB of Claude Code transcripts are being scrubbed in the background; `secretgate status` shows progress.
```

The sweeper runs at the lowest priority the system offers (`nice` 19; the idle
priority class on Windows) and works in units of about a second: it takes the
scrub lock for a unit, then lets go of it, and before each unit it goes over
what the hooks queued meanwhile, so a secret typed in Codex while the sweep
runs is still masked within a second or so. Each unit records how far it got (per
file in `scrub-state.json`, and the last transcript done in the marker), so a
sweeper stopped by sleep, a logout or a crash goes on from there: the next
hook, the OpenCode plugin or `init` starts it again whenever the marker is
there and no sweeper is at work (one at a time: it holds
`~/.secretgate/scrub/sweeper`, a lock with the scrub lock's rules). A value a
later transcript shows to be secret is masked in the earlier ones too, in a
last, incremental round. Once done, the sweeper removes the marker.
Measured on an Apple M-series machine with 1 GB of synthetic transcripts:
`init` returned in 0.4 s, the sweep went over everything in about two minutes
(8 MB/s, the last round included), and a secret typed in Codex meanwhile was
masked 0.6 to 1.1 s after its prompt hook ran.
`secretgate status` shows a sweep pending or running, how far it got, and when
the last one completed:

```
history   transcript sweep running: 1.2 GB of 8.7 GB (14%), 3 secret occurrence(s) masked so far
history   last full transcript sweep completed 2026-12-11T13:02:41.118Z: 4120 transcript(s), 8.7 GB, 12 secret occurrence(s) masked
```

`secretgate scrub-history --background` asks for the same pass as
`scrub-history` (the prompt histories and logs first, then the transcripts)
and returns at once; `scrub-history` itself still runs in the foreground, and
over more than 64 MiB of transcripts says how far it got on stderr every ten
seconds. A full `scrub-history` that goes to its end also ends a pending
sweep.

## Paste firewall (`secretgate run`)

For a one-step paste instead of the prompt hook's block-and-`go` flow, launch
the agent through Secretgate:

```bash
secretgate run claude
secretgate run -- codex
secretgate run opencode
```

The wrapper sits between your terminal and the agent. It forwards keystrokes
normally, but buffers bracketed pastes and replaces detected secrets with the
vault's `SECRETGATE_…` placeholders before the agent receives the paste. Clean
pastes are unchanged; an oversized (over 4 MiB), incomplete or unscannable
paste is dropped with a bell. Arguments and piped stdin are masked too, so
headless commands such as `claude -p` and `codex exec` get the masked text.
An unterminated paste is discarded; the wrapper recovers at the closing
marker or when you press Ctrl-C. A paste that stalls for three seconds is
dropped; silence never releases the remaining paste bytes.
A paste containing `[allow-secret]` is forwarded unmasked, just like the
typed one-off bypass.

Non-TTY stdin is buffered to EOF (up to 4 MiB) and scanned as a whole.
With non-TTY stdin, machine protocol modes pass stdin through untouched
(regardless of executable name): `--input-format stream-json` (or
`--input-format=stream-json`), or any argument equal to `app-server`,
`mcp`, `mcp-server`, or `acp`. Interactive terminal runs retain the paste filter.
A TTY stdin with redirected stdout uses plain execution (headless prompts via
argv are still masked); redirecting only stderr retains the PTY, whose child
stdout and stderr share the terminal output.

Keep the hooks installed: they restore placeholders when the agent writes files.

To install hooks for detected agents and wire their commands automatically:

```bash
secretgate init --shell    # install --shell wires only the wrappers
# or install all three agents and shell wrappers together:
secretgate init --all --shell
```

This appends an idempotent block to your `~/.zshrc` or `~/.bashrc` (based on
`$SHELL`; override with `--rc <path>`). Open a new shell to load the wrappers.
They compose with existing executable aliases: for example, if you have
`alias claude=claudfeine`, the wrapper runs `claudfeine` with the paste firewall
rather than replacing it with the unaliased command. Existing command aliases
with arguments and literal environment assignments are supported (equivalent to
`secretgate run --env NAME=value -- command args`); compound shell expressions and custom functions
are not wrapped. `secretgate status` reports the wiring and whether the current
session is running under it. Bash login shells must source `~/.bashrc` from the effective
login startup file; the installer warns if they do not. `secretgate uninstall --shell` (or `uninstall --all`)
removes the block; restart your shell afterwards.

Under `secretgate run`, nothing to do: pasted keys are masked before the agent
sees them; a typed key is blocked and its masked copy is resent automatically
(Claude Code and Codex); if nothing happens, type `go`. OpenCode redacts typed keys in place. Without the
wrapper, clear any restored prompt input before typing `go` or `.`.
For multi-line typed Claude Code prompts the hook offers manual resend instead: the host
may restore multiple composer lines and clearing only one is not safe.

Limits: images and clipboard contents read directly by the agent are not seen.
Interactive paste masking needs the standalone Bun-compiled binary or the
bundle run with Bun. The Node bundle automatically uses Bun when available on
a trusted PATH; otherwise interactive execution fails closed. Install Bun or
the standalone binary, or run the agent directly. To explicitly opt out of
interactive paste protection, set `SECRETGATE_RUN_UNPROTECTED=1`. The shell
installer refuses to wire wrappers without a Bun-capable runtime.
Codex versions with `--no-daemon` use a private
app server under the wrapper so prompt hooks inherit the current run ID, not
a background server's older environment. Remote agent servers are outside
this local auto-resend mechanism.
Session-specific pauses do not apply to the wrapper: launch with
`SECRETGATE_DISABLE=1` or run `secretgate disable --project` to bypass it. Project pauses are
checked for each paste, including in already-running wrappers.

## False positives

Narrowest fix first:

1. inline `# pragma: allowlist secret` (or `# gitleaks:allow`) on the line —
   honored by `secretgate scan`, **not** by the hooks: text on its way to the
   model (a fetched page, a tool result) could carry a forged pragma
2. `secretgate allow` — prompts for the value without echoing it; stored as
   SHA-256, never in clear. `secretgate allow -` reads it from stdin, and
   `secretgate allow <value>` still takes it as an argument (it then lands in
   your shell history and in `ps`). For a value an agent was shown as a
   placeholder, `secretgate allow --placeholder SECRETGATE_…` looks it up in
   the local vault: the agent can propose that one without ever handling the
   value. Never paste the value into the agent's chat or a `!` command
3. `secretgate allow --path 'tests/fixtures/**'`
4. `secretgate allow --rule <rule-id>` (last resort)
5. one-off prompt bypass: include `[allow-secret]` in the prompt. On OpenCode
   it exempts what you typed, never a file attached to the prompt. Claude Code
   and Codex inline `@file` mentions themselves: there the tag also lets a
   sensitive `@file` through, as the block message says
6. whole firewall off for one run: type `/secretgate off` (see below)

Projects can commit shared entries in `.secretgate.json`:
`{"allowlist": {"paths": ["testdata/**"]}}`. `secretgate scan` always honors
them (the repository describing its own fixtures). The **hooks** honor them only
after you run `secretgate trust` in that repository — and again after every
edit of the file — so a repository you clone cannot allowlist every rule and
quietly switch detection off for itself. `secretgate status` lists untrusted files.

## Turning it off for one run

Sometimes you *are* working on the credentials — debugging an auth flow, an
incident, a fixtures repo. The quickest way is to **invoke the skill by name**,
as the first line of your prompt:

```
/secretgate off          (or disable, pause, stop — Codex: $secretgate off)
/secretgate off scope    … also lifting the project scope (or: disable --scope)
/secretgate on           back on (or enable, resume)
```

That pauses **this session only**, from that very prompt on, until the session
ends (24 h at most); a new conversation is protected again. Claude Code shows a
confirmation; on OpenCode it is added to the prompt; Codex applies it silently
(`secretgate status` shows it). Only prompts you submit are read, and only their
**first non-empty line**, which must be the directive and nothing else: the same
words further down — a pasted log, a quoted block — do nothing, and there is no
plain-language form ("disable secretgate" is just a sentence), since prose is
what a model or a fetched page can write.
The skill form is applied by the same prompt hook before the skill even loads,
so the agent has nothing to run and nothing to approve; the skill then just
confirms with `secretgate status`. `pnpm test:live` checks this on all three
agents.

From a terminal, three scopes, narrowest first:

```bash
SECRETGATE_DISABLE=1 claude       # one process. No state, dies with the shell.
secretgate disable                # this agent run, 60 min (--minutes N | --forever)
secretgate disable --session      # this agent run, for its whole lifetime (no timer)
secretgate disable --project      # this directory tree, until `enable --project`
secretgate disable --scope …      # any of the above, also lifting the project scope
secretgate enable                 # back on   (--all clears every pause)
```

If the **agent** runs `secretgate disable` (or `allow`, `trust`, `uninstall`,
or changes `~/.secretgate/`, `.secretgate.json` or its own hook settings — with an
editor, a redirection, `sed -i`, `perl -pi`, `dd of=`…),
Claude Code asks you first; Codex and OpenCode cannot ask from a hook, so they
refuse and tell you to run it yourself — or to type `/secretgate off`.

`secretgate disable` with no flag pauses the **agent session** running in this
directory — another session in the same repo stays protected. Run it from the
agent's own shell to pause exactly that run. A pause **expires on its own**, and
`secretgate status` leads with a loud banner while any of them is active.

`secretgate disable --session` pauses that same run for the **session's
lifetime** instead of a fixed 60 minutes: it ends with the run (a new
conversation is protected automatically), with a 24 h ceiling in case the run
is resumed for days. `secretgate enable --session` turns it back on now.
"Most recent session" means the one that last received a prompt, so running it
from the session you are talking to pauses that one.

Three things a disable never switches off: **placeholder restore** (otherwise the
agent would write dead `SECRETGATE_…` tokens into your files), the standalone
`scan` / `pipe` commands (running one is the intent), and the **project scope**
unless you add `--scope` (or say "… et le scope").

> The off switch lives in `~/.secretgate/` and **only** there. A
> `.secretgate.json` in a repository cannot disable the firewall, and its
> allowlist only reaches the hooks once you `secretgate trust` it — otherwise
> any repo you cloned could ship its own kill switch.

## Scope

Keep the agent inside part of a repository, so content outside it is never sent
to the model. Declare it in the project's `.secretgate.json`:

```jsonc
{
  // comments and trailing commas are fine (JSONC)
  "scope": {
    "allow": ["src/**", "tests/**", "package.json"], // present → everything else is out
    "deny":  ["src/legacy/**"],                       // wins over allow
    "bash":  "paths",                                 // "paths" (default) | "strict"
    "temp":  true                                     // OS temp dirs are scratch space (default)
  }
}
```

- **Root**: the directory holding the `.secretgate.json`. It is found from the
  agent's working directory upwards, up to the repository root, so a session
  started in `src/` sees it too. The directory the Claude Code session was
  started in (`CLAUDE_PROJECT_DIR`) is always searched as well, so a `cd` into
  a submodule or a nested repository does not drop the project's scope. If
  several files declare a scope, all apply (a path must satisfy each). A
  `.secretgate.json` owned by another account (one left in `/tmp`, a shared
  parent directory) is ignored.
- **Globs** are relative to the root (`*`, `**`, `?`, `{a,b}`); `src` and
  `src/**` both cover the whole directory. Absolute or `~/` globs are allowed.
  With an `allow` list, anything outside the root is out of scope — except the
  OS temp dirs (`cmd > /tmp/log; tail /tmp/log`), unless `"temp": false`.
- **Paths are resolved first**: `~`, `~+`, `..`, symlinks (a link in `src/`
  pointing at `secret/` is out), `/var` vs `/private/var`, and case on
  macOS/Windows.
- **What is checked**:
  - reads, edits and writes (Read/Edit/Write/MultiEdit/NotebookEdit/`apply_patch`,
    MCP tools naming existing paths, including move/copy `source`/`destination`);
  - listings: a directory leading to allowed paths may be listed, and `cd`
    targets are checked the same way;
  - Glob/Grep: refused on an unrelated root, results filtered otherwise
    (Glob lists, grep lines, directory trees);
  - every path of every shell command — redirections, globs, `$'…'`,
    `git show HEAD:path`, and `bash -c '…'` scripts, which are analysed in place;
  - recursive readers (`grep -r`, `rg`, `find`, `ls -R`, `tree`, `tar c`,
    `git diff`/`show`/`log -p` without pathspec — judged on the whole
    repository, not just the current directory) against the files actually
    below their target: refused only if one of them is out of scope, with a
    hint naming a directory that is fully in scope;
  - a `cd` that may fail (`cd x; …`, `cd x || …`) leaves both directories
    possible, and a `cd` that cannot be resolved makes the command fail closed;
  - `@path` mentions in the prompt (Claude Code/Codex block the prompt,
    OpenCode removes the attachment). `@docs team` is prose; a directory
    mention is written `@docs/`.
- **Normal project work keeps working** in the default `"bash": "paths"` mode:
  project-wide tools that take a directory (`tsc -p .`, `biome check .`,
  `go test ./...`) count as listings, and a program an interpreter runs
  (`node node_modules/x/cli.js`, `python tools/gen.py`) is executed, not
  printed. `"bash": "strict"` treats both as full reads, and additionally
  refuses what cannot be checked statically: `$(…)`, backticks, variables,
  `eval`, `python -c`, `node -e`, `xargs`, `find -exec`…
- **The fence cannot be moved from inside**: while a scope is active, any
  `.secretgate.json`, `.claude/settings*.json`, Codex and OpenCode
  configuration and secretgate's own state are read-only for the agent. The
  policy stays readable (`cat .secretgate.json`), and secretgate's own CLI
  (`secretgate scope`, `status`) always runs.
- **A pause keeps the scope** (it switches off secret scanning, not the
  boundary): lift it with `secretgate disable --scope` or `/secretgate off
  scope`, or edit `.secretgate.json` yourself.
- **An invalid `.secretgate.json`** (broken JSON, `"allow": "src/**"`, unknown
  keys in `scope`…) makes every tool call fail closed — except reading and
  editing that file (the edit asks for your approval) — until it is fixed: it
  might have held a scope.

`secretgate scope` prints the effective scope; `secretgate scope check <path…>`
exits 1 if any path is outside it (handy in scripts and CI).

Compared with the agents' own `permissions.deny`: one file for three agents,
an allow-list rather than a deny-list, and it also covers shell commands, search
results and `@mentions`. It is still a static check of what the agent asks to
do, not an OS sandbox — pair it with the agent's sandbox when you need a hard
guarantee.

## Commands

```
secretgate init       Install for the agents on this machine + verify the firewall fires
secretgate install    --claude-code|--codex|--opencode|--all [--project]
secretgate uninstall  (same flags — removes exactly what install added)
secretgate status     doctor: wiring, engines, vault health, limitations
secretgate scan       <file|dir|-> [--json] [--exclude <glob>] [--no-gitleaks]   exit 1 on findings
secretgate pipe       stdin -> stdout, secrets redacted
secretgate scrub-history  [--claude-code|--codex|--opencode|--all] [--dry-run | --background]   mask secrets in the agents' local prompt history, Claude Code transcripts and OpenCode logs, in place (--background: in a low-priority background process; `status` shows progress)
secretgate allow      [<value> | - | --placeholder SECRETGATE_…] | --rule <id> | --path <glob>   no value: hidden prompt
secretgate trust      [--revoke]   let the hooks honor this repo's .secretgate.json allowlist
secretgate scope      [check <path…>]   show the project scope / exit 1 if a path is outside it
secretgate vault      list | clear   (clear is irreversible: placeholders already written can no longer be restored)
secretgate verifier   [status] | fetch | on [--threshold f1|f05|f2] | off   the experimental ML verifier (docs/verifier.md)
secretgate disable    [--minutes N | --forever | --session] [--project] [--session <id>] [--scope]
secretgate enable     [--project] [--session [id]] [--all]
secretgate hook       <agent> <event>        (internal hook entrypoint)
```

Environment: `SECRETGATE_HOME` (state dir, default `~/.secretgate`),
`SECRETGATE_DISABLE=1` (firewall off for this process),
`SECRETGATE_NO_HISTORY_SCRUB=1` (no automatic or `init` pass over the agents' prompt history; `scrub-history` still runs on request),
`SECRETGATE_DEBUG=verifier` (each hook writes what the verifier did to stderr: counts and times, never a value),
`SECRETGATE_CLAUDE_CODE_VERSION` (the Claude Code version `init` and `status`
should assume when `claude --version` cannot be run from their shell).

## How it's validated

- 450+ tests incl. per-event hook replays for all three hosts, the shell
  analyser, the scope, known bypass regressions, and a **zero-budget
  false-positive corpus** (lockfiles, minified JS, uuids, git logs, base64
  blobs). CI enforces a coverage floor on `src/`.
- A **differential CI job** runs the real gitleaks binary against the same
  payloads and requires the JS engine to find everything gitleaks finds
  (machine check on the Go→JS regex conversion).
- A **`skills-install` CI job**: `npx skills add` → run the bundle's `install`
  → adapters installed → a secret-bearing prompt is actually blocked (the whole
  no-npm distribution path).
- A **`binary-smoke` CI job** (Linux and macOS): compile the standalone binary,
  `init --all` in a throwaway home, and require every hook to run the pinned
  binary and block a secret with no `node` on `PATH`.
- A **self-scan CI job**: secretgate scans its own repo → 0 findings.
- The rules' own **false positives on 8,823 real files** with no secret:
  40, then 21 once the rules drop what the text itself makes certain is public
  ([measurement](https://github.com/maxgfr/skycmd/blob/main/docs/secretgate-model-comparison.md)).
  The rest is left flagged on purpose: a false redaction is restored locally,
  a miss is a leak.
- Verified against **real `claude -p` sessions** by inspecting the session
  transcript: a secret in a tool result never appears in what reached the
  model (only the placeholder does), and restore-on-write puts the real value
  on disk. E2E script: `tests/e2e/claude-code.sh`.

## Integration verification

`pnpm run test:live` launches the actual Claude Code, Codex and OpenCode binaries
against a loopback model endpoint. It inspects outgoing requests for synthetic
secrets and confirms restore-on-write on disk, including MCP results. No model
account is needed. `node tests/e2e/live-agents.mjs codex` selects one agent.

`pnpm run test:paste` builds the bundle and launches the three real interactive
TUIs in isolated PTYs against loopback models. It verifies paste masking,
restore-on-write, manual prompt resend (or OpenCode's in-place redaction),
argument masking, and automatic typed-secret resend. After each scenario, with
and without the wrapper, it also requires the raw synthetic secret to be absent
from every prompt history and session transcript the agent wrote (the restore
turn's own transcript excepted, since it logs the restored file). No account is needed;
Bun and the agent CLIs must be installed. To select a single agent after
building, use `bun tests/e2e/paste-agents.mjs codex`.

`bash tests/e2e/claude-code.sh` additionally uses an authenticated Claude account
and defaults to `claude-fable-5-1` (`SECRETGATE_TEST_MODEL` overrides it). This
service test complements the deterministic request-capture tests.

Clean hooks are silent. Path exceptions lift Secretgate's read denial while
keeping output redaction; the agent's own permissions can still deny access.
OpenCode also scans tool history before model conversion, including restored
write arguments and errors. Disabling protection intentionally skips this scan.

Install/uninstall preserve existing rules and foreign hooks, and keep a
settings file's permissions. Secretgate's own hook entries are updated where
they are, appended only when new, and removed alone on uninstall; no other
tool's entry is reordered or rewritten. Codex keys the trust of each hook by
its position in `hooks.json`, so secretgate never writes another tool's trust
entry, and when taking its own entry out moves the hooks after it, their trust
entries move to their new keys, unchanged (checked against the real Codex). A settings file that is a symlink is written
through when it resolves inside its own tree (the project for `--project`, your
home directory otherwise: a dotfiles checkout) to a file of the same name, or
to one in a `.claude`/`.codex`/`opencode` directory. Any other link is refused
with nothing changed: a repository can commit `.claude/settings.json` as a
link to any file of yours, or to its own `package.json`. Claude ownership
is recorded beside settings; legacy rules without an ownership record are
retained on uninstall. `status` checks Codex trust definitions as well as wiring.

## Development

```bash
pnpm install
pnpm test                 # vitest
pnpm run rules:sync       # refresh rules/gitleaks.toml from upstream + regenerate
pnpm run check:build      # reproducible-bundle + fresh-rules gate
SECRETGATE_DIFFERENTIAL=1 pnpm exec vitest run tests/engine/differential.test.ts  # needs gitleaks
node scripts/rule-candidates.mjs src --out /tmp/candidates.jsonl   # every rule finding with its context, values masked (dev tool)
pnpm run build && pnpm run build:binaries --native   # needs Bun; dist/secretgate-<platform>-<arch>
pnpm run smoke:binary dist/secretgate-macos-arm64    # init + hooks through the binary, no node on PATH
```

Distributed as a skill and a Homebrew binary — no npm package. Releases
(GitHub, via semantic-release) publish the install-free bundle plus the
Bun-compiled binaries for macOS and Linux (arm64, x64) with their
`SHA256SUMS`; the [tap](https://github.com/maxgfr/homebrew-tap) installs those.
The `OpenCode` install writes a self-contained OpenCode 2 plugin file,
`<config>/plugins/secretgate.js` (embedded in the binary); there is no npm-pin
mode. OpenCode 1 is not supported.

MIT — rule definitions derived from [gitleaks](https://github.com/gitleaks/gitleaks) (MIT).

## Automatic or manual

`secretgate` is **automatic by default**, and that is the point of it.
One `secretgate init` wires the hooks into Claude Code, Codex and
OpenCode, and from then on every prompt, file read and tool result is
scanned and redacted by the hooks — not by the model, and not on request.
Turning the firewall off is typing `/secretgate off`, `secretgate disable`
for a run, or removing the hooks; nothing about it depends on a skill being invoked.

The shipped skill is also model-invocable, so the agent can reach
`secretgate`'s own commands when a task calls for them. Making it explicit-only
is one setting, read by Claude Code and OpenCode:

| Host | Shipped, automatic | Explicit-only |
| --- | --- | --- |
| Claude Code, OpenCode | no `disable-model-invocation` in `SKILL.md` | add `disable-model-invocation: true` |

Claude Code can do it without touching the file:
`"skillOverrides": { "secretgate": "user-invocable-only" }` in `settings.json`
leaves `/secretgate` working while hiding the skill from the model. Updating or
reinstalling the skill restores the shipped default, so reapply a file edit afterwards.

