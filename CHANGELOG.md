# Changelog

All notable changes to this project are documented here, generated automatically from the Conventional Commits by semantic-release.

## [1.14.2](https://github.com/maxgfr/secretgate/compare/v1.14.1...v1.14.2) (2026-12-30)


### Bug Fixes

* **cli:** uninstall each Claude Code profile on its own, and describe scopes and masking as they are ([eca99f6](https://github.com/maxgfr/secretgate/commit/eca99f68e3624c4c69a0ad26c94acbcf030c23b8))
* **engine:** find every URL and curl credential, and keep every rule linear ([85c549e](https://github.com/maxgfr/secretgate/commit/85c549e9bbde2a2100d3152cb8f963be74a025fb))
* **engine:** find passwords given as an argument, in a .netrc line and in an XML setting ([5d2342a](https://github.com/maxgfr/secretgate/commit/5d2342a34b7b8de8c313d4891c36e68b369332a0))
* **engine:** leave generated ids, versions, project files and form metadata alone, and search copies faster ([507435f](https://github.com/maxgfr/secretgate/commit/507435f9876073374a22de76ea91fa5ce370da99))
* **hooks:** keep masking a search for names whose files are read next ([521a577](https://github.com/maxgfr/secretgate/commit/521a5778b954c11c8744d80a61ea20438d9fb9fb))
* **hooks:** leave alone what only looks like a read of a sensitive file ([53d7f23](https://github.com/maxgfr/secretgate/commit/53d7f235e01f0fb2511021941e0efe4c319291ad))
* **hooks:** rebuild a prompt once, bound ripgrep filters, and read search modes and script arguments exactly ([06f94a9](https://github.com/maxgfr/secretgate/commit/06f94a9b7de0a33cdcb414d78bdd5704953c18a6))
* **hooks:** see mentions among punctuation, scan large mentioned files, check again a call that was not ([d332172](https://github.com/maxgfr/secretgate/commit/d332172c5ab3d7f99a053870a93a50a69ff923f8))
* **install:** follow CLAUDE_CONFIG_DIR, and uninstall every shell block ([5b1bd67](https://github.com/maxgfr/secretgate/commit/5b1bd67d4bbb72b8fae76dc9dac6c986c082e80b))
* **install:** give settings back byte for byte, leave a foreign OpenCode plugin alone, and finish an interrupted Codex install ([694aa27](https://github.com/maxgfr/secretgate/commit/694aa2725a5960b4166544b57104f4746272252c))
* **opencode:** read [allow-secret] from what the user typed only ([54ba1b1](https://github.com/maxgfr/secretgate/commit/54ba1b1c07c57c303dc74d769ae52d744171a9b2))
* **run:** hand piped bytes that are not UTF-8 over as they are ([7195f41](https://github.com/maxgfr/secretgate/commit/7195f4138e14bdae8c138672a0bf4a619b6843ed))
* **run:** wake an agent up whatever comes with Ctrl-Z, and however long it takes to stop ([9141b51](https://github.com/maxgfr/secretgate/commit/9141b51fa7285dadb6ac64e885d74db53e9938d2))
* **run:** wake up an agent that suspended itself on Ctrl-Z ([834a12e](https://github.com/maxgfr/secretgate/commit/834a12ecd5495cdc68d6995962df718dc2518997))
* **shell:** follow a sensitive read through globs, substitutions, heredocs and wrappers ([7183108](https://github.com/maxgfr/secretgate/commit/7183108f908f680c51256decb865a0daa23bdc12))
* **shell:** read git grep's options as grep's, and a comparison that shows nothing as such ([de0d0dc](https://github.com/maxgfr/secretgate/commit/de0d0dc580541fb62bdf7720f63f07d6c670f56d))
* **vault:** keep every mapping when a writer is suspended, and answer sooner on a held lock ([54a88dd](https://github.com/maxgfr/secretgate/commit/54a88dddc4483222bf11f7b2b94839483cf879b4))
* **vault:** never remove another writer's lock ([cab4c96](https://github.com/maxgfr/secretgate/commit/cab4c96baaf135630eaeecc7901f61eff601bd5c))
* **vault:** take over a stale lock under a guard, so a live one is never moved ([3865100](https://github.com/maxgfr/secretgate/commit/38651002af18f0b5fbe22fb3f700ac806253edb7))


### Performance Improvements

* **engine:** search less of the text, and take neither a port nor another command's -u for a credential ([59b20d3](https://github.com/maxgfr/secretgate/commit/59b20d3b473a151d9c60619d4524dad938ad0da8))

## [1.14.1](https://github.com/maxgfr/secretgate/compare/v1.14.0...v1.14.1) (2026-12-25)


### Bug Fixes

* **allow:** add to a list that already holds an entry twice ([ac9840e](https://github.com/maxgfr/secretgate/commit/ac9840e6c5cff3207fc081355e62ce85ec29d227))
* **codex:** keep every field of a masked MCP result ([de12fd9](https://github.com/maxgfr/secretgate/commit/de12fd9cb9639024b43b836c17e89a8ea230f5f0))
* **codex:** uninstall when a feature follows the managed block ([9d0cd13](https://github.com/maxgfr/secretgate/commit/9d0cd13793cdb9abb8c1953abd6c2e82720c0ec7))
* **engine:** find a named value in a document written in a JSON string ([65223e6](https://github.com/maxgfr/secretgate/commit/65223e6e087cc9a8e4c23966dd601c8b14719412))
* **engine:** find a value whose name or start stands next to a colour code ([353a8c3](https://github.com/maxgfr/secretgate/commit/353a8c353f6d4f14d521a7a0d9786979042dfaad))
* **history:** leave the directory and the branch of a session alone ([4973851](https://github.com/maxgfr/secretgate/commit/4973851df4127b9467650d2cd3fe4efb9d21186f))
* **history:** mask a file in which a value overlaps itself many times ([768715e](https://github.com/maxgfr/secretgate/commit/768715e4e9447205ab66f57c1284f4891bd910b8))
* **mask-stream:** never cut an emoji in two at a window's edge ([607ffff](https://github.com/maxgfr/secretgate/commit/607ffff1563d0bba8affa443961f6c1f3ff6f13f))
* never replace a file by the start of its text ([514df99](https://github.com/maxgfr/secretgate/commit/514df99aadc1f7ff18b51c1c259194934eee922f))
* **patch:** give each line of a value its marker in a patch the shell applies ([ec1c60c](https://github.com/maxgfr/secretgate/commit/ec1c60c0cdc36b6a7cea3365c9a4ed7a7a543540))
* **redact:** keep the names of compact JSON read from a sensitive file ([abdb3e6](https://github.com/maxgfr/secretgate/commit/abdb3e6437b459dde73387923ec0dd9d72857fc3))
* **redact:** never cut a placeholder at a window's edge ([d44ed1c](https://github.com/maxgfr/secretgate/commit/d44ed1ca2ac9b94817ebcc918cc842d5e4cac0af))
* **scan:** go on past a file or a directory that cannot be read ([5910e58](https://github.com/maxgfr/secretgate/commit/5910e582b499fb523b6a1f67a14b9f0948aa2134))
* **scan:** read a UTF-16 file as text, not as a binary to skip ([bad0174](https://github.com/maxgfr/secretgate/commit/bad0174ef3eb5bde511991a9fd1f64671b27ee8a))
* **uninstall:** unwire the other agents when one's settings cannot be edited ([e70d648](https://github.com/maxgfr/secretgate/commit/e70d648ece7ce43694159ea203bba640866e40bc))
* **vault:** ask on a terminal before vault clear deletes the vault ([cecada2](https://github.com/maxgfr/secretgate/commit/cecada25da95c3d48718c0ac78d2eb9d459b56ec))
* **vault:** say that the vault cannot be opened, and let clear start a new one ([c71ba7a](https://github.com/maxgfr/secretgate/commit/c71ba7a4b4b38f02523f2e521952bd4a1d56a02e))


### Performance Improvements

* **engine:** answer an allowlist without reading a long value over and over ([d057ce7](https://github.com/maxgfr/secretgate/commit/d057ce7b5d69364ecf88dfa777e16ae36907fbef))
* **engine:** look for a jar address before what stands in front of it ([62f2b51](https://github.com/maxgfr/secretgate/commit/62f2b51e623792f3e11cd202a12619b600ad2ac6))
* **engine:** look for a rule's name before what stands in front of it ([8e7a037](https://github.com/maxgfr/secretgate/commit/8e7a0375254c35948eff32fef7062595f405e5f7))
* **history:** look for a line's next escape in that line only ([19e4425](https://github.com/maxgfr/secretgate/commit/19e44251d3cb4135ee9afc5b25d83126278f7c84))
* **history:** search a window only for the values it may hold ([ba75c8a](https://github.com/maxgfr/secretgate/commit/ba75c8a1d3816b80089f2b683b17d39aaea7f466))
* **redact:** read a long line of a sensitive file in linear time ([69ca777](https://github.com/maxgfr/secretgate/commit/69ca7779552b4b591c4d673bdefda149e780e35e))
* **scan:** keep eight files in memory with gitleaks, not the whole tree ([5571e0d](https://github.com/maxgfr/secretgate/commit/5571e0d403f3cdc97b3d01f348d4d13464869479))

# [1.14.0](https://github.com/maxgfr/secretgate/compare/v1.13.1...v1.14.0) (2026-12-24)


### Bug Fixes

* **claude-code:** mask what a Monitor prints, by naming it in the hook matcher ([ebc541a](https://github.com/maxgfr/secretgate/commit/ebc541ad2bfdf80367588c097ff58772c6dd2ecd))
* **cli:** asking a command for its help never runs it ([a28e235](https://github.com/maxgfr/secretgate/commit/a28e2358eefdb3592a51d90be5ab441f7afe2d48))
* **codex:** compare a patch's lines as Codex does, not looser ([ab0f629](https://github.com/maxgfr/secretgate/commit/ab0f6290d27e2c4aa008de4cdd69150ddf68ca3c))
* **codex:** never let a refused patch quote a restored value to the model ([b8ea0b8](https://github.com/maxgfr/secretgate/commit/b8ea0b80e2bfa74267e1ed095ed7a918f09a1aee))
* **codex:** read a patch and look for its lines exactly as Codex does ([eea946c](https://github.com/maxgfr/secretgate/commit/eea946c2b910727227ad02b814d28164793dbaa8))
* **codex:** tell a server started in a monorepo by its script's name ([ef7955c](https://github.com/maxgfr/secretgate/commit/ef7955ca5c18e53dc617604e6a844f380f7b68f9))
* **config:** a config.json that cannot be read is not a missing one ([5a3bf7b](https://github.com/maxgfr/secretgate/commit/5a3bf7b2fbe78f65cf79e8a03ca60b617c9cbef7))
* **history:** do not give a pass up when one scan takes longer than its slice ([e0c169a](https://github.com/maxgfr/secretgate/commit/e0c169a1b127dc1ed997730c5285ea1cdfd939a1))
* **history:** keep a password made of a word and numbers masked ([c92b4af](https://github.com/maxgfr/secretgate/commit/c92b4af822c4642d2e392f04b1b22fc86c0ec280))
* **history:** keep the scrubber off a transcript's own words ([bb409a1](https://github.com/maxgfr/secretgate/commit/bb409a1df796955c3e340752390bfabace32a136))
* **history:** keep words and a date, and a file that is one word, masked ([c68edea](https://github.com/maxgfr/secretgate/commit/c68edea051755c2371eb008a26e611df4c029410))
* **history:** mask a value on a context line of a search or in a diff ([3dc2141](https://github.com/maxgfr/secretgate/commit/3dc21412f01f17bbce9f9affb1a3a097c32b59f5))
* **history:** mask the values of a JSON array or a lone JSON string ([2ceca2c](https://github.com/maxgfr/secretgate/commit/2ceca2cb7919966844f1ff3bd62d4e4bafbc5874))
* **history:** tell a history's agent by its directory, not by the whole path ([db82002](https://github.com/maxgfr/secretgate/commit/db820025958be44e6f371d1aad504857cd59fabc))
* keep a sensitive file's value masked whichever rule named it first ([8543574](https://github.com/maxgfr/secretgate/commit/8543574ab404114a922259242def463e0329725f))
* **mask-stream:** hold a key back with its last line ([1c735b0](https://github.com/maxgfr/secretgate/commit/1c735b07d4e9f3f4dce0c4f2064d6b76d06bd993))
* **mask-stream:** mask a token printed in two writes with a pause between ([e297a2b](https://github.com/maxgfr/secretgate/commit/e297a2b04ad34021c86df0177f1f119b73471b87))
* **mask-stream:** mask a value whole when it begins with one known before ([e6149dc](https://github.com/maxgfr/secretgate/commit/e6149dccb120127ed51ffcd45b26e80d0eb8368a))
* **mask-stream:** read each piece of an output with what came before it ([ebd3414](https://github.com/maxgfr/secretgate/commit/ebd34147003453dd22ed470ec610ae71c93f48b1))
* **mask-stream:** tell the vault of a value once ([a94220f](https://github.com/maxgfr/secretgate/commit/a94220f22ca29009625c709dc585a0a91c01d3e0))
* **opencode:** give a call's arguments back as the model wrote them ([a8a0750](https://github.com/maxgfr/secretgate/commit/a8a075017e71c9bfc432ccebd4297021d4d50572))
* **opencode:** give a completed call its placeholders back inside a word ([2fd9c9d](https://github.com/maxgfr/secretgate/commit/2fd9c9d7943bb4c00a43d8019503dac196ece2a5))
* **opencode:** give a failed call's error its placeholders back ([fa9432e](https://github.com/maxgfr/secretgate/commit/fa9432e5d8bd3b367e74a8d190ab31dabcbccf97))
* **opencode:** give placeholders back where the model wrote them, nowhere else ([fda330b](https://github.com/maxgfr/secretgate/commit/fda330bba0e4b39d9d74b54ade80ae3c45a96c49))
* **opencode:** know where a call's placeholders stood after a restart ([22b1e16](https://github.com/maxgfr/secretgate/commit/22b1e16137b268e4679f6bc17bf6052611bf978e))
* **opencode:** leave a number the model wrote itself in another call ([c41e7fd](https://github.com/maxgfr/secretgate/commit/c41e7fdea9d837a0f77421fb7379b6ed7de5fe7b))
* **patch:** keep the placeholders of AGENTS.md in a patch between quotes ([67cc1ed](https://github.com/maxgfr/secretgate/commit/67cc1ed3e4ac2b220a816f83989ae4deff092819))
* **patch:** read a patch's destinations with the parser that checks it ([20f3047](https://github.com/maxgfr/secretgate/commit/20f3047ec08c56050629b5ef7a6778a8ba0d5a74))
* **patch:** restore what goes to other files than one the host loads ([163d5d6](https://github.com/maxgfr/secretgate/commit/163d5d64247483455ba8995aa3c503aacb9ea93d))
* **scanner:** find a vendor's token whatever stands around it ([35e9b08](https://github.com/maxgfr/secretgate/commit/35e9b08214cd76ac81373c18684ba2e515b8581d))
* **skills:** block a skill's command when the check fails, and see more of them ([fd3933f](https://github.com/maxgfr/secretgate/commit/fd3933fa1fae4b259447f127477a404c01a918dc))
* **skills:** check a skill's command by its own deadline, each file once ([41bd468](https://github.com/maxgfr/secretgate/commit/41bd46887158314f66fd6c82a95da5c9f9f38bdb))
* **skills:** do not leave the repository when looking for its skills ([3db0b93](https://github.com/maxgfr/secretgate/commit/3db0b9347ae89969011ec72203b8b1674270b62a))
* **skills:** know PGPASSWORD and the other names written as one word ([3603a50](https://github.com/maxgfr/secretgate/commit/3603a502d8cea23e6b89910b90be9734e57da884))
* **skills:** look at a repository's skills without recording anything ([025d407](https://github.com/maxgfr/secretgate/commit/025d407ff09536608a098b79c66d3569d4261ac9))
* **skills:** say when config.json cannot be read, and keep blocking ([3b30abd](https://github.com/maxgfr/secretgate/commit/3b30abda55b5dac7353ad14d3ee13c529b769fe6))


### Features

* **scanner:** find Claude Code's sign-in tokens and OpenRouter keys ([6d4e673](https://github.com/maxgfr/secretgate/commit/6d4e673297420a70bd6df8164a7ecbe57241d016))
* warn of, and close on request, two outputs no hook sees ([9b56f33](https://github.com/maxgfr/secretgate/commit/9b56f338f3cc42751207f6c17af945b8c11b5fca))


### Performance Improvements

* **engine:** tell a path unlike a glob without filling the match table ([1e49fbe](https://github.com/maxgfr/secretgate/commit/1e49fbe707e8d2e86efc72f1c2f98453ba874476))

## [1.13.1](https://github.com/maxgfr/secretgate/compare/v1.13.0...v1.13.1) (2026-12-13)


### Bug Fixes

* **opencode:** start the history scrubber at idle and look at OpenCode's log again once it is written out, so an unwrapped run leaves no raw prompt there ([be992a2](https://github.com/maxgfr/secretgate/commit/be992a2856b0711937840f34d831c1f5822d4108))

# [1.13.0](https://github.com/maxgfr/secretgate/compare/v1.12.1...v1.13.0) (2026-12-13)


### Bug Fixes

* **ci:** give init's Bash self-test the system tools, wait longer for background scrubs in tests ([5aba76d](https://github.com/maxgfr/secretgate/commit/5aba76d5390608f34444a9163e443763b3c95944))
* **mask-stream:** poll the output FIFOs so a missed end of file can no longer hang a wrapped command; keep masking background jobs ([a249b59](https://github.com/maxgfr/secretgate/commit/a249b5918722b96b6ed447a28f04360d8bc5170b))
* never change the host's permission outcome; harden sensitive mode, copies, the wrapper and purge ([31707d9](https://github.com/maxgfr/secretgate/commit/31707d9f56d71739098633314ecd5e8359c17dbb))


### Features

* never block — mask or withhold instead of denying, stopping or refusing; uninstall --purge ([169337d](https://github.com/maxgfr/secretgate/commit/169337dad7408aae50a7dd4684a7c4e22a00242b))

## [1.12.1](https://github.com/maxgfr/secretgate/compare/v1.12.0...v1.12.1) (2026-12-11)


### Bug Fixes

* **history:** keep --background as the hook pass, name the user sweep option --sweep ([187a868](https://github.com/maxgfr/secretgate/commit/187a868741b10ea84f7f70cfa69667608c6d19c6))
* **history:** leave large Claude Code transcripts to a low-priority background sweep ([6d909a4](https://github.com/maxgfr/secretgate/commit/6d909a434aec454b4845239d54104e56ff196a53))


### Performance Improvements

* **history:** look for the detector's rule keywords in one pass over the text ([6c750cf](https://github.com/maxgfr/secretgate/commit/6c750cf91afad3fc3910e36b88be9f2fb84c3345))

# [1.12.0](https://github.com/maxgfr/secretgate/compare/v1.11.0...v1.12.0) (2026-12-11)


### Bug Fixes

* **history:** queue a hook's transcript_path only as a transcript, keep thinking blocks intact ([5118913](https://github.com/maxgfr/secretgate/commit/51189132ec963c7e5087c207b9e17bb20e2634b0))


### Features

* **history:** scrub typed secrets from agent prompt history, transcripts and logs ([2bfd5a0](https://github.com/maxgfr/secretgate/commit/2bfd5a06084d8d730456f34ce25ff479adc79df6))

# [1.11.0](https://github.com/maxgfr/secretgate/compare/v1.10.1...v1.11.0) (2026-12-10)


### Bug Fixes

* **ci:** stabilize verifier deadline tests and validate Codex 0.174 ([7848595](https://github.com/maxgfr/secretgate/commit/78485957d77bd5f9d1352c0ab5ad8a45692a45a3))
* harden the paste firewall, auto-resend and shell wiring after review; mask every copy of a detected secret ([1962b33](https://github.com/maxgfr/secretgate/commit/1962b33275d7214f81189b1a45c110691893173b))
* mask copies across URL boundaries, keep delayed and stalled pastes closed, bound shutdown and refuse split secrets ([74c20a6](https://github.com/maxgfr/secretgate/commit/74c20a6cc16357e8fe9568beb925620213c7b785))
* positional protocol detection, never swallow typing after Escape, recheck the rc before writing ([c9bc403](https://github.com/maxgfr/secretgate/commit/c9bc4039c6c2ecc67d662a5b647026bed45eb2ff))
* **run:** detect protocol subcommands whatever the executable is called; document a fragmented paste marker ([264d7a7](https://github.com/maxgfr/secretgate/commit/264d7a73eba73f93e41760e29c17d68b07ef0294))
* simplify stdin and auto-resend, never keep a raw value in a pending copy, fail closed without a PTY runtime ([7cd4a97](https://github.com/maxgfr/secretgate/commit/7cd4a9727ee96f02ae9ba3105138607293bdcbdd))
* verify with the running program, keep copy masking fast on Node 20, portable tests ([6c3c579](https://github.com/maxgfr/secretgate/commit/6c3c579107ccada665c12f814e4bb141520febf2))


### Features

* encrypt the local vault with PQBox without changing placeholders ([8ed050d](https://github.com/maxgfr/secretgate/commit/8ed050d98687a621833913218450addb8cd9e159))
* **prompt:** masked two-step resend with `go` instead of a copy-paste on Claude Code and Codex ([f856f33](https://github.com/maxgfr/secretgate/commit/f856f33ffdb437c1a77ffe299fcbb850e57c215e))
* **run:** paste firewall — mask secrets in terminal pastes, arguments and stdin before the agent sees them ([9aba6b1](https://github.com/maxgfr/secretgate/commit/9aba6b1e37756a2856d5d0a49adee79819d202db))
* **run:** resend a typed secret masked automatically under the wrapper; e2e on the real Claude Code, Codex and OpenCode TUIs ([f378b7b](https://github.com/maxgfr/secretgate/commit/f378b7bf5988b1d6885fc69a643b12ed76ce5d3d))


### Performance Improvements

* **redact:** index copies by prefix and length so many look-alike secrets stay linear ([9ecc18b](https://github.com/maxgfr/secretgate/commit/9ecc18b90a854a392df7e66eb0aa9dcd4e4bf806))

## [1.10.1](https://github.com/maxgfr/secretgate/compare/v1.10.0...v1.10.1) (2026-12-02)


### Bug Fixes

* **allow:** allowlist a value without it ever reaching argv or an agent's tool call ([#26](https://github.com/maxgfr/secretgate/issues/26)) ([e1875cb](https://github.com/maxgfr/secretgate/commit/e1875cbb65c75e2a269e9041d50913e661b9d3db))

# [1.10.0](https://github.com/maxgfr/secretgate/compare/v1.9.0...v1.10.0) (2026-11-27)


### Features

* **scanner:** find secrets behind one layer of base64, hex or percent-encoding ([880e2fa](https://github.com/maxgfr/secretgate/commit/880e2fa2926554618e3817730c32937d16b74c85))

# [1.9.0](https://github.com/maxgfr/secretgate/compare/v1.8.1...v1.9.0) (2026-11-16)


### Bug Fixes

* **verifier:** a hard time bound in a child process, and the user's disabled rules ([312f5b3](https://github.com/maxgfr/secretgate/commit/312f5b3a1befc75e0d80ab379a58419455f314a2))
* **verifier:** delete batch records older than 24 hours ([f3b5f9a](https://github.com/maxgfr/secretgate/commit/f3b5f9ae5734a1032bb1d082ccd2511e7d790592))
* **verifier:** redact only the spans it accepts; drop value propagation ([bc7ae98](https://github.com/maxgfr/secretgate/commit/bc7ae98f6b0f42cc95b7f29cd4b415278322ef20))
* **verifier:** spread a value only as a whole, unusual token; never touch keys; one deadline per event; no path from a session id ([4dc10a5](https://github.com/maxgfr/secretgate/commit/4dc10a5ff236bd5881074832ab61df33070720eb))


### Features

* an experimental, opt-in ML verifier after the rules (s6-secrets-verify-pico) ([93522bd](https://github.com/maxgfr/secretgate/commit/93522bdff35329c34851f7604d35a2af3c956b39))

## [1.8.1](https://github.com/maxgfr/secretgate/compare/v1.8.0...v1.8.1) (2026-11-14)


### Bug Fixes

* **claude-code:** reading a PDF or an image no longer stops the session ([9ecc588](https://github.com/maxgfr/secretgate/commit/9ecc588cfc06f94d622505cc6dd717f7389d3620))
* **claude-code:** stop the turn when a failed tool call printed a secret ([09aa615](https://github.com/maxgfr/secretgate/commit/09aa615dfe439f1e1b5daa517a215e44863a5497))
* **engine:** a forged placeholder no longer hides the value written around it ([8768a57](https://github.com/maxgfr/secretgate/commit/8768a5767450200236bf2d4cb922428d4990f658))
* **engine:** drop a value only when the text makes it certain, not on its look ([e5834b9](https://github.com/maxgfr/secretgate/commit/e5834b988dcb69825f0f5bd512cac6d57b570cf8))
* **engine:** nothing around a value reads placeholder text, and unsettled redaction fails closed ([e482c17](https://github.com/maxgfr/secretgate/commit/e482c173c041a72e8c13413949f08f1db60fe17a))
* **engine:** only a name that says "public" exempts a value, and no credential word may stand beside it ([4f4ddee](https://github.com/maxgfr/secretgate/commit/4f4ddeede3545b17a1efdc452b1c233c0e4a59d3))
* **engine:** only a separator or two may stand around a placeholder ([0ebd2bf](https://github.com/maxgfr/secretgate/commit/0ebd2bf7bed2b31025074ea80be933cd13e72b12))
* **engine:** redact the whole flagged value when a vendor token is only part of it ([f1e41cc](https://github.com/maxgfr/secretgate/commit/f1e41cc242c95a789ac270a78de9160f6814c2c3))
* **engine:** redacted text is no longer flagged a second time ([7dddcc2](https://github.com/maxgfr/secretgate/commit/7dddcc28cc120e99af4f238aed10aa538d3a0533))
* **engine:** stop flagging values that say themselves they are not secrets ([bc9633e](https://github.com/maxgfr/secretgate/commit/bc9633e14c01305552a6590a40cc3c47c4d1e3c7))
* **engine:** the value-after-a-credential rule is the AWS key pair, nothing wider ([7c0bfa6](https://github.com/maxgfr/secretgate/commit/7c0bfa60d954362f14138d4f7c93fc6547175c88))
* **hooks:** a binary field is skipped for what it holds, not for what it is called ([0f19bfe](https://github.com/maxgfr/secretgate/commit/0f19bfe08d67561fa5ab4cef1b50f5379c7cfae6))
* **hooks:** find -exec mv/ln is refused for where the file lands, not for what the tree holds ([7d0a99d](https://github.com/maxgfr/secretgate/commit/7d0a99de2872c6ff6cd6e88b3c2da6e5ab8ad453))
* **hooks:** moving a sensitive file into a fixture directory, in its other spellings ([95451f9](https://github.com/maxgfr/secretgate/commit/95451f9ad396138becfe30516f0982f959a1c609))
* **hooks:** PostToolBatch no longer stops on output PostToolUse redacted ([2f4eb2d](https://github.com/maxgfr/secretgate/commit/2f4eb2d52b3d55ac1e13efc8d087054a97601fa0))
* **hooks:** refuse moving a sensitive file into a fixture directory ([6179c4d](https://github.com/maxgfr/secretgate/commit/6179c4dbe5e8ca62124562e44be2c8b096c01d37))
* **hooks:** text in a base64-shaped field is scanned again ([743e20e](https://github.com/maxgfr/secretgate/commit/743e20ea9a7e71e76491f0b133326669b79ef204))
* **install:** a settings link is followed only to a file that can be a settings file ([aba4dc3](https://github.com/maxgfr/secretgate/commit/aba4dc33aa9d2da7a1b6bfc5f8c2b0878959fd12))
* **install:** Claude Code's version comes from a claude the project cannot plant, in the shape it prints ([bf523d3](https://github.com/maxgfr/secretgate/commit/bf523d3bc0f7b934e4796e50d67acc72d7cfbd9d))
* **install:** keep the permission bits and the symlink of the settings it edits ([ca9f065](https://github.com/maxgfr/secretgate/commit/ca9f065e534a8299f2cd888288d522032eb80b4b))
* **install:** refuse a settings symlink that leads out of its own tree ([0cee9ee](https://github.com/maxgfr/secretgate/commit/0cee9eeafeda5fa6a8d031b5744ce6a86799f348))
* **install:** write the PostToolBatch hook only for a Claude Code that tolerates it ([a11138c](https://github.com/maxgfr/secretgate/commit/a11138cabd79f654f4a0a7fc30053ac68161548c))

# [1.8.0](https://github.com/maxgfr/secretgate/compare/v1.7.1...v1.8.0) (2026-10-20)


### Features

* support OpenCode 2 only ([#13](https://github.com/maxgfr/secretgate/issues/13)) ([22c2715](https://github.com/maxgfr/secretgate/commit/22c27157a4b94f26cedc43cf0ec11feb679ad448))

## [1.7.1](https://github.com/maxgfr/secretgate/compare/v1.7.0...v1.7.1) (2026-10-13)


### Bug Fixes

* **install:** uninstall removes the deny rules a <= 1.4 install left unrecorded ([#12](https://github.com/maxgfr/secretgate/issues/12)) ([ea41b72](https://github.com/maxgfr/secretgate/commit/ea41b7220a9621ccf8dda50d49bddd38c139b615))

# [1.7.0](https://github.com/maxgfr/secretgate/compare/v1.6.4...v1.7.0) (2026-10-12)


### Features

* **engine:** detect Groq, Replicate and xAI keys and Discord webhook URLs ([e497a3c](https://github.com/maxgfr/secretgate/commit/e497a3ce87667fa075cfdb403d83f5fc9bcd5876))

## [1.6.4](https://github.com/maxgfr/secretgate/compare/v1.6.3...v1.6.4) (2026-10-12)


### Bug Fixes

* close the gaps a review of the audit fixes found ([073ac99](https://github.com/maxgfr/secretgate/commit/073ac999513a7f67d555400bd0b26ef7b41159d2))
* **engine:** record a text's secrets in one vault cycle and restore hex-adjacent placeholders ([4fc01b9](https://github.com/maxgfr/secretgate/commit/4fc01b9f67701cd27dc7b23381ffd12e49768dfe))
* **hooks:** only a first-line /secretgate directive pauses a session; harden config, allow and status ([87b6473](https://github.com/maxgfr/secretgate/commit/87b6473faa022304095c819ae1e1c36925e88494))
* **install:** valid Codex TOML, JSONC-safe OpenCode uninstall, absolute node in hooks ([098ca40](https://github.com/maxgfr/secretgate/commit/098ca40a5dd75ed5fad3da8bdb2702be949db21c))
* **shell:** close the analyser bypasses found in the audit ([328f595](https://github.com/maxgfr/secretgate/commit/328f5953791219e5360441095da2c96b68a0a7bb))

## [1.6.3](https://github.com/maxgfr/secretgate/compare/v1.6.2...v1.6.3) (2026-10-11)


### Bug Fixes

* **scope:** restate search counts after filtering, honour OPENCODE_CONFIG_DIR ([49e3c4f](https://github.com/maxgfr/secretgate/commit/49e3c4f4c2552831855b7c6b398bb4294813b631))

## [1.6.2](https://github.com/maxgfr/secretgate/compare/v1.6.1...v1.6.2) (2026-10-11)


### Bug Fixes

* **opencode:** support the OpenCode 2 plugin API ([#9](https://github.com/maxgfr/secretgate/issues/9)) ([9b71a40](https://github.com/maxgfr/secretgate/commit/9b71a40d50bda5345c1b7ec614f06698e1697bfe))

## [1.6.1](https://github.com/maxgfr/secretgate/compare/v1.6.0...v1.6.1) (2026-10-01)


### Bug Fixes

* catch sed -I and gawk inplace edits of policy files, and check pins against the right program ([#8](https://github.com/maxgfr/secretgate/issues/8)) ([d312b3c](https://github.com/maxgfr/secretgate/commit/d312b3c73b2e774c770051f4b11503477f8a5343))

# [1.6.0](https://github.com/maxgfr/secretgate/compare/v1.5.2...v1.6.0) (2026-09-30)


### Features

* standalone binary for Homebrew, no Node required ([#7](https://github.com/maxgfr/secretgate/issues/7)) ([76d7479](https://github.com/maxgfr/secretgate/commit/76d74796c122892b6c5035d9e24d223b7397b179))

## [1.5.2](https://github.com/maxgfr/secretgate/compare/v1.5.1...v1.5.2) (2026-09-30)


### Bug Fixes

* **status:** say that [@file](https://github.com/file) mentions are checked by the prompt hook ([52748d8](https://github.com/maxgfr/secretgate/commit/52748d8bf8eb0a97c64318b5e0a8b10812339256))

## [1.5.1](https://github.com/maxgfr/secretgate/compare/v1.5.0...v1.5.1) (2026-09-30)


### Bug Fixes

* act on the GLM 5.3 review — in-place edits, @-mentions, vault lock, scan reporting ([8daff63](https://github.com/maxgfr/secretgate/commit/8daff636666b3d3d0abda9873b828454a6102d8d))
* **install:** remove retired deny rules from pre-ownership installs, and never take another tool's hook for secretgate's ([11bd9af](https://github.com/maxgfr/secretgate/commit/11bd9af91dd8ff61a079a525e7f1dd348838558e))

# [1.5.0](https://github.com/maxgfr/secretgate/compare/v1.4.1...v1.5.0) (2026-09-30)


### Bug Fixes

* act on the branch review, and stop blocking security-fix work on test fixtures ([6d39d61](https://github.com/maxgfr/secretgate/commit/6d39d61f17f38c25a0d42f542928f90ce6c69fa1))


### Features

* **scope:** fence agents into part of a repo, and harden every hook path ([cea9af3](https://github.com/maxgfr/secretgate/commit/cea9af3717217872e43363fbe811b8301b72adfe))

## [1.4.1](https://github.com/maxgfr/secretgate/compare/v1.4.0...v1.4.1) (2026-09-30)


### Bug Fixes

* **disable:** target the host's session id, not the newest indexed run ([4ec5c82](https://github.com/maxgfr/secretgate/commit/4ec5c82855a745ea69d53dade3b871fe6ff113f1))

# [1.4.0](https://github.com/maxgfr/secretgate/compare/v1.3.3...v1.4.0) (2026-09-11)


### Features

* **skill:** let the agent invoke secretgate, with an explicit-only opt-out ([36ebfb0](https://github.com/maxgfr/secretgate/commit/36ebfb012fc21d79bd5bf59edd22ee2f93bcdf07))

## [1.3.3](https://github.com/maxgfr/secretgate/compare/v1.3.2...v1.3.3) (2026-09-09)


### Bug Fixes

* **skills:** preserve manual invocation across agent hosts ([1d90e8a](https://github.com/maxgfr/secretgate/commit/1d90e8a59a226bb495674469f2ed340a9d61a2fe))

## [1.3.2](https://github.com/maxgfr/secretgate/compare/v1.3.1...v1.3.2) (2026-09-08)


### Bug Fixes

* harden and verify Claude Code, Codex and OpenCode integrations ([eb2367b](https://github.com/maxgfr/secretgate/commit/eb2367b2c401ca236052fc45a8642c389b390d0c))

## [1.3.1](https://github.com/maxgfr/secretgate/compare/v1.3.0...v1.3.1) (2026-08-25)


### Bug Fixes

* **codex:** protect tool output and trust hooks ([3a57198](https://github.com/maxgfr/secretgate/commit/3a57198936b39a69ad6c301cb8604223cb85ff1a))

# [1.3.0](https://github.com/maxgfr/secretgate/compare/v1.2.0...v1.3.0) (2026-08-10)


### Features

* **disable:** session-lifetime scope — off for this run, auto re-enabled next session ([#4](https://github.com/maxgfr/secretgate/issues/4)) ([581aceb](https://github.com/maxgfr/secretgate/commit/581aceb658ba0f55b20ea0e7446bb0da253b18ab))

# [1.2.0](https://github.com/maxgfr/secretgate/compare/v1.1.9...v1.2.0) (2026-08-10)


### Features

* **cli:** disable the firewall for one run, three scopes, always time-bounded ([7e722d6](https://github.com/maxgfr/secretgate/commit/7e722d696107fad7e4c3ab882148f7dca997db2f))

## [1.1.9](https://github.com/maxgfr/secretgate/compare/v1.1.8...v1.1.9) (2026-07-25)


### Bug Fixes

* **engine:** cut the false positives measured on a 42k-file corpus ([6718aaa](https://github.com/maxgfr/secretgate/commit/6718aaab4da6b52d7cdcc3ea4303b3a8afc6d26a))

## [1.1.8](https://github.com/maxgfr/secretgate/compare/v1.1.7...v1.1.8) (2026-07-25)


### Bug Fixes

* **engine:** write the path example as a real path so the self-scan passes ([ac571fe](https://github.com/maxgfr/secretgate/commit/ac571fec5acc746870034cd91683e8f52f7cf8dc))

## [1.1.7](https://github.com/maxgfr/secretgate/compare/v1.1.6...v1.1.7) (2026-07-25)


### Bug Fixes

* **engine:** stop redacting filesystem paths and placeholder values ([b677343](https://github.com/maxgfr/secretgate/commit/b6773437a0b3f59e464172c10f2aad1d9f7c85c7)), closes [hi#entropy](https://github.com/hi/issues/entropy)

## [1.1.6](https://github.com/maxgfr/secretgate/compare/v1.1.5...v1.1.6) (2026-07-17)


### Bug Fixes

* **cli:** report a single claude-code scope when cwd is the home directory ([4c16ac8](https://github.com/maxgfr/secretgate/commit/4c16ac8785b3b7575aee7682a3941fc50ab55e55))

## [1.1.5](https://github.com/maxgfr/secretgate/compare/v1.1.4...v1.1.5) (2026-07-17)


### Bug Fixes

* **claude-code:** emit "{}" instead of empty stdout on clean pre-tool-use (claude-code[#77782](https://github.com/maxgfr/secretgate/issues/77782)) ([1df2053](https://github.com/maxgfr/secretgate/commit/1df2053a0a56bb51f4b0b81f0a4470d14b025bd0))

## [1.1.4](https://github.com/maxgfr/secretgate/compare/v1.1.3...v1.1.4) (2026-07-17)


### Bug Fixes

* **deps:** force esbuild >=0.28.1 (GHSA dev-server arbitrary file read) ([#3](https://github.com/maxgfr/secretgate/issues/3)) ([e79518c](https://github.com/maxgfr/secretgate/commit/e79518c05c08018964db3efcde1a36ff9d49cc32))

## [1.1.3](https://github.com/maxgfr/secretgate/compare/v1.1.2...v1.1.3) (2026-07-17)


### Bug Fixes

* **engine:** never flag the scanner's own rule database ([#2](https://github.com/maxgfr/secretgate/issues/2)) ([0d0d5d6](https://github.com/maxgfr/secretgate/commit/0d0d5d6126f7993772e69711b0f0780979be67d8))

## [1.1.2](https://github.com/maxgfr/secretgate/compare/v1.1.1...v1.1.2) (2026-07-13)


### Bug Fixes

* **opencode:** plugin bundle must export ONLY the plugin function ([6f51eaa](https://github.com/maxgfr/secretgate/commit/6f51eaa1f31f5702be192945f90ab7b2bfa09044))

## [1.1.1](https://github.com/maxgfr/secretgate/compare/v1.1.0...v1.1.1) (2026-07-13)


### Bug Fixes

* **install:** ship the OpenCode plugin bundle in the skill + make init/install fault-tolerant per agent ([390af62](https://github.com/maxgfr/secretgate/commit/390af622cc1b8526660db73b5a6951d9b915a1ed))

# [1.1.0](https://github.com/maxgfr/secretgate/compare/v1.0.1...v1.1.0) (2026-07-13)


### Features

* **security:** init command + close secret-leak paths found by adversarial audit ([3c44f1b](https://github.com/maxgfr/secretgate/commit/3c44f1b257452fa27771dcfc81e42c37866546aa))

## [1.0.1](https://github.com/maxgfr/secretgate/compare/v1.0.0...v1.0.1) (2026-07-13)


### Bug Fixes

* **ci:** use a high-entropy fake token in the Node-18 floor pipe smoke (low-entropy token was filtered by the entropy gate) ([657a368](https://github.com/maxgfr/secretgate/commit/657a368a469cc86648937ad5dc7af2f5db346e05)), closes [hi#entropy](https://github.com/hi/issues/entropy)

# 1.0.0 (2026-07-13)


### Bug Fixes

* **cli:** resolve real paths in entrypoint guard so the pinned bundle runs behind symlinks ([9dde7de](https://github.com/maxgfr/secretgate/commit/9dde7de6fd3f135781ba7b1069b5560953ef7085))
* skills-only distribution + 3 correctness bugs found by real-world Claude testing ([d5fc796](https://github.com/maxgfr/secretgate/commit/d5fc796365bf068382f49aff2a961262a7c3356a))


### Features

* **claude-code:** full adapter — prompt block with redacted copy, sensitive-path deny, redact-and-restore hooks, idempotent installer ([5a37b72](https://github.com/maxgfr/secretgate/commit/5a37b72729b15a559b24939411cab03162f0d104))
* **cli:** vault with HMAC placeholders + redact/restore + scan/pipe/allow/vault commands ([ee7d251](https://github.com/maxgfr/secretgate/commit/ee7d2519f56b49fbd900070942017029b55bf9be))
* **codex:** adapter (prompt block + tool-input protection, post no-op documented) + hooks.json/config.toml installer with managed TOML block ([30d43c8](https://github.com/maxgfr/secretgate/commit/30d43c8e68b4a9be6172c5acd83444700b49781d))
* **engine:** gitleaks-derived detection engine — 222 converted rules, entropy/keyword/stopword gates, Luhn+IIN card rule, hybrid gitleaks pass ([1ea6363](https://github.com/maxgfr/secretgate/commit/1ea6363b38eb37a6df95e1f3cc9551de45ebc7e1))
* **opencode:** plugin with in-place prompt redaction, tool deny/restore, output redaction + installer (plugin-file and via-config modes) ([9d8e4c8](https://github.com/maxgfr/secretgate/commit/9d8e4c848b7373ce71787b08917c72798f9c9a6b))
* scaffold secretgate CLI (family conventions, two-bundle tsup, vendored gitleaks rules) ([6537602](https://github.com/maxgfr/secretgate/commit/65376021ac2f37e54020e9704084d7f2bde9f9cf))
* status doctor, path-only/scoped rule semantics, self-scan dogfood clean, SKILL.md + README threat model, rules:sync ([6bc1a6e](https://github.com/maxgfr/secretgate/commit/6bc1a6e2bd2464aa4cf302760cb2abab6202f03b))
