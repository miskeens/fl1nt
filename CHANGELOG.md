# Changelog

## [v0.4.8] — 2026-12-16

### Changed

- Upgraded `github.com/v0lka/flowsh` from `v0.10.3` to `v0.11.0`. The dependency's frozen contracts stay at `effect-ir/v2` and `flowsh/v3`. The `engine` package — the effect IR fl1nt's shell analysis consumes — is unchanged in the release, and fl1nt never calls the `api.Parse` surface (whose contract tag moves to `parse-surface/v2`), so no fl1nt API changed and no fl1nt code needed adapting. Shell analysis gains the release's fail-closed fixes: GNU `getopt_long` option grammar for `env` (a `-S` split string in any spelling consumes the rest of the line, so trailing words are never bound as a benign effective command), nameref and subscripted writes to `PATH`/`BASH_CMDS` planting the resolution shadow, `export`/`declare` `NAME+=value` appending like a plain assignment, host-assumed values never deciding a `case` match and `case` patterns expanding with bash's pattern rule, `git remote show` reporting its network egress, git writes kept behind option scoping and read forms, sqlite3's archive split and dot-command scan failing closed, nuget's dynamic verb never read as `list`, and array subscripts kept in assignment words. The example modules that carry flowsh transitively (07, 08, 09, 10, 12, 13 and 17) move to `v0.11.0` together with the root module.

## [v0.4.7] — 2026-12-15

### Fixed

- Pinned `github.com/v0lka/flowsh` to `v0.10.3`, reverting the blanket detached-job ⊤ added in `v0.10.1`: a background/coprocess statement is analyzed for its own concrete effects again (`sleep 5 &` stays bounded/Low instead of degrading to ⊤ while the report carries no bound). Only a child-shell program launched detached (`bash -c '…' &`, `coproc bash -c …`, or a statically-known stdin body) keeps the sink's ⊤. The `sqlite3` attached-schema scoping from `v0.10.1`/`v0.10.2` is unchanged. No fl1nt API changed.

## [v0.4.6] — 2026-12-15

### Fixed

- Pinned `github.com/v0lka/flowsh` to `v0.10.2`, closing a `sqlite3` analysis regression in `v0.10.1`: `ATTACH ... AS main` / `AS temp` is rejected by SQLite while the remaining statements still execute against the opened database, so the built-in schema names are never treated as attached-schema scoping and the main-database write stays reported. `TEMP`-qualified mutations are non-main storage, and a redirection-only background statement (`> f &`) carries the detached-job ⊤ like any other background job. No fl1nt API changed.

## [v0.4.5] — 2026-12-15

### Fixed

- Pinned `github.com/v0lka/flowsh` to `v0.10.1`, fixing two regressions introduced by `v0.10.0` in the deterministic shell analysis: a background/`coproc` job is again reported conservative with a ⊤ `CodeExec` (the shell `-c` payload recursion had silently bounded detached jobs), and a `sqlite3` mutation scoped to an `ATTACH`ed schema no longer fabricates an `FSWrite` on the opened database. No fl1nt API changed.

## [v0.4.4] — 2026-12-15

### Changed

- Upgraded `github.com/v0lka/flowsh` from `v0.9.1` to `v0.10.0`. The dependency's frozen contracts stay at `effect-ir/v2` and `flowsh/v3`; the new `api.Parse` surface is additive. PowerShell `NetEgress` provenance rules (available since Flowsh `v0.9.2`) are now emitted, so `tools.ShellEffectDigest.Provenance` is populated in standalone builds. Flowsh `v0.10.0` requires Go `1.27.5`, so the root module, the example modules, CI and the documented toolchain pin move to `1.27.5` together. Shell analysis gains the tightened and broadened rules from the release (download-then-run cradle linking, shell `-c` payload recursion, SSH stdin egress, package-manager/curl/git coverage and the listed fixes); no fl1nt API changed.

## [v0.4.2] — 2026-12-10

### Fixed

- Host-dependent containment verdicts for name-limit components in `pathutil`. The strict-prefix climb treated only `ErrNotExist` as "the tail does not exist (yet)"; `ENAMETOOLONG` — a single component longer than the filesystem's per-component name limit — failed the whole resolution, and since `IsWithinPath`/`IsWithinPathFold` fail closed on any resolution error, a path whose earlier components existed on the host was judged outside the root while a host without that prefix took the `ErrNotExist` climb and decided it in-root. The same spelling could produce opposite verdicts on different machines (seen end-to-end by a downstream host's deterministic corpus replay, whose baseline regenerated on one host class failed its CI on the other). The climb now passes the name-limit family exactly like a missing tail: `syscall.ENAMETOOLONG` plus the Windows codes a real lookup surfaces (`ERROR_INVALID_NAME`, `ERROR_FILENAME_EXCED_RANGE` — the same pair the symlink walk's `isInvalidPathErrorOS` matches), split per platform in `pathutil/errnametoolong_{unix,windows}.go`. Nothing else loosens: permission/I/O failures still fail the strict resolve, `ENOTDIR`/`EINVAL` are untouched, and the raw remainder still resolves `symlink/..` in OS component order, so traversal escapes in the tail are still decided (and still rejected). See ADR-021 (`specs/decisions/021-namelimit-climb-in-strict-resolve.md`) and the updated domain spec (`specs/domains/pathutil.md`).

## [v0.4.1] — 2026-12-10

### Fixed

- Fail-closed elicitation answer contract in `tools/mcp`. An `ElicitationAnswer` that declines or cancels the question while also carrying `Content` is a host-side contradiction — the user refused the question, yet answer bytes were attached — and the previous behavior sent the bare refusal with those bytes silently dropped. Both wire paths that run the host seam (the raw `tools/call` multi round-trip loop and the task `input_required` path) now surface the contradiction as a clean, attributable error naming the server, tool, request id, and action: no retry leg is sent, and the server is never marked unhealthy. Regression tests pin both paths. The `ElicitationAnswer.Content` documentation now states the full contract — content conforming to the question's schema for accept, and none on decline or cancel — matching the answer contract in ADR-019.

- The best-effort `tasks/cancel` leg no longer grows the consecutive-timeout streak in `tools/mcp`. The cancel leg fires exactly when the caller is abandoning the task (caller cancellation or overall task budget expiry) and its outcome is discarded by contract, but a server slow to acknowledge the cancellation while unwinding real work was still counted toward the back-to-back timeout threshold (3 legs) that marks it unhealthy — repeated abandoned tasks could flip a healthy server to `Unhealthy` on slow cancel acknowledgments alone. Genuine per-leg timeouts on the streak-eligible legs (`tasks/get` and `tasks/update`, the ADR-019 enumeration) extend the streak exactly as before, and the overall task budget expiring (`TimeoutError{op:"task"}`) already never did. A regression test pins that a server hanging on `tasks/cancel` across repeated abandoned tasks stays healthy.

## [v0.4.0] — 2026-12-10

### Added

- Era-gated raw `tools/call` path in `tools/mcp` with the library's own multi round-trip elicitation loop (SEP-2322 manual mode, ADR-019). The raw path activates only on modern-era connections (`2026-07-28`+) with an elicitation seam or task support configured; every other configuration — the whole legacy era included — keeps the mcp-go client path byte-for-byte. Each wire leg carries its own `callTimeout` budget (a slow leg never eats the retry's, and the human wait between legs is the host's own deadline to bind), the modern `_meta`/`Mcp-Method`/`Mcp-Name`/`Mcp-Param-*` decoration, and a fresh JSON-RPC id. `input_required` results round-trip through the new fl1nt-native host seam — `GatewayConfig.ElicitationFunc` (`ElicitationQuestion`/`ElicitationAnswer`, no mcp-go types) plus `ElicitationMaxRoundTrips` (default 3, clamped to 10) — with the server's `requestState` echoed back verbatim, load-shedding retried immediately inside the same budget, questions validated before the seam is called (form-mode `elicitation/create` only, ≤ 8 questions, message ≤ 8 KiB, schema ≤ 64 KiB), and url-mode/sampling/roots plus the `task` result type refused with clean, attributable errors that never mark the server unhealthy. A missing handler keeps the verbatim `no elicitation handler configured` attribution on both wire paths.

- SEP-2663 task execution on the raw `tools/call` path in `tools/mcp` (ADR-019, extended). With `ServerEntry.TasksEnabled` on, every tools/call leg declares the `io.modelcontextprotocol/tasks` extension in `_meta.clientCapabilities` — the per-request handshake point — and a server may answer with a flat `resultType:"task"` CreateTaskResult, which the new task loop (`tools/mcp/tasks.go`) drives to a terminal state through the extension's three methods: `tasks/get` polling (the server's `pollIntervalMs` respected, re-read every poll, 1s package default otherwise; every leg carries the `Mcp-Name: taskId` routing header, its own `callTimeout` budget, and a fresh high-counter id), `tasks/update` for mid-flight input (an `input_required` task's `inputRequests` go through the same elicitation seam and caps as the MRTR loop, on the caller's context, with the request keys deduplicated across polls and the same round-trip budget), and best-effort `tasks/cancel` on caller cancellation or budget expiry. A completed task's embedded result maps through the existing `CallToolResult` decode (`isError` included); a failed task surfaces its embedded JSON-RPC error; a cancelled task returns the new typed `TaskCancelledError`. The overall budget is the new `ServerEntry.TaskTimeout` / `ServerConfig.TaskTimeout` (default `defaultMCPTimeout`, 60s — deliberately NOT inheriting `Timeout`), optionally shortened by a live `ttlMs` window; its expiry is the typed `TimeoutError{op:"task"}` and never marks the server unhealthy. mcp-go v1.8.0's own task types are unusable here (they model the pre-redesign experimental morphology), so all wire shapes are package-local and pinned by tests against a hand-rolled spec-text server; poll-interval waits are injectable, so no task timing test sleeps for real. A task result without the extension declared (seam-only configuration) fails with a clean capability-contract error. The subscription optimization (`notifications/tasks`) is deliberately out of scope for v1.

- Live MCP tool-list refresh in `tools/mcp`. Every connection now listens for `notifications/tools/list_changed` and keeps the registered tool set current: on modern-era connections (protocol `2026-07-28` or later) the refresh opens the opt-in `subscriptions/listen` stream SEP-2575 requires, while initialize-era connections receive the notifications on the transport's own stream (a legacy connection never sends `subscriptions/listen`). A burst of notifications coalesces through a 500 ms trailing-edge debounce into exactly one `tools/list`, re-run through the raw paging path under the connection's handshake bound with every `inputSchema` preserved byte-for-byte. When the fresh list differs, the gateway swaps the server's registry entries (`UnregisterBySource` + `RegisterWithSourceCategory` over the fresh list) — added tools appear, removed tools disappear, unchanged tools are untouched. A failed re-list is non-fatal: the previous list stays in force and the connection stays open. `Close` cancels and joins the refresh goroutine before the transport closes, and `Reconfigure` now closes a server before unregistering its tools so an in-flight refresh cannot re-register them. The SEP-2549 response cache hints (`ttlMs`/`cacheScope`) are a deliberate no-op — invalidation is the notification, never a timer. Hosts must stop gateways (`Stop`/`Close`) before tearing down the HTTP infrastructure underneath them: a modern-era connection now holds one live stream for its lifetime. See ADR-020 (`specs/decisions/020-dynamic-tool-list-refresh.md`).

## [v0.3.0] — 2026-12-09

### Changed

- Upgraded `github.com/mark3labs/mcp-go` from `v0.45.0` to `v1.8.0`, adding wire support for the MCP `2026-07-28` stateless protocol core. The mcp-go client negotiates the modern revision (`server/discover`) first and falls back to the initialize/initialized handshake, so servers of both eras keep working. Raw `tools/list` paging in `tools/mcp` now carries the per-request `_meta` (`protocolVersion`, `clientCapabilities`) and the `Mcp-Method` header on modern connections, while initialize-era servers keep the pre-upgrade wire form byte-identical. The negotiated revision is captured per connection, reset on close and at the start of each new connection attempt, and exposed through `Server.ProtocolVersion()` and the new `ServerStatus.ProtocolVersion` field (`protocol_version`). Tool input schemas are still preserved byte-for-byte, never decoded through `mcp.Tool`. A tool that answers `input_required` while the host handles no elicitation fails the call with a clean error — no panic, no hang. The worst-case HTTP connect time stays bounded at twice the configured handshake timeout: the modern discovery probe shares the handshake budget instead of adding to it.

## [v0.2.0] — 2026-12-05

This release, based on `d2c6b37`, strengthens the library's safety checks, fixes tool argument handling in OpenAI Responses, and adds runnable integration examples.

### Added

- 17 standalone Go modules in [examples/](examples/README.md), from a first request through the LLM router to a small agent. The examples run offline with local stubs by default; where supported, `-live` switches to a real provider.
- `tools.ShellEffectDigest` now exposes a `Provenance` field in Go that identifies the recognized rules used to classify PowerShell outbound network effects. The field does not change the JSON sent to the judge or affect its decisions, and remains empty with the pinned Flowsh `v0.9.1` dependency.
- Added the MIT license text in [LICENSE](LICENSE).

### Changed

- `finish` now requires a string `answer` field. An omitted or `null` answer returns `invalid_call`; an explicitly empty string is still valid. The agent-loop examples no longer treat a failed `finish` call as successful completion.
- Subagent and skill profile parsers now enforce stricter YAML front matter delimiters.

### Fixed

- The OpenAI Responses integration disables strict mode for tools whose argument schemas contain free-form objects. Schema normalization preserves explicit `additionalProperties` settings so those arguments are not reduced to empty objects.
- `safeio` confines directory creation to the configured root, and `list_directory` no longer hangs on named pipes. When accessed through an alias for the parent directory, `MkdirAllRealWithin` correctly returns `ErrNotDirectory` for a component that is not a directory.
- `pathutil`, `ignore`, and `skills` reject paths when the existing portion cannot be verified reliably. Reads of ignore files are size-limited and support cancellation.
- `llmtls` and `webfetch` preserve certificate pinning and network safety checks, respectively, when custom dial functions are used. MCP permits HTTP-to-HTTPS redirects only to the default HTTPS port. `proxy` and `llmtls` no longer expose secrets from URLs in diagnostics, and invalid proxy addresses are exported as empty values.
- The tool registry rejects unrecognized policies. Canceling a shell command no longer signals the process group after the child has been reaped.
- `llmbudget` limits the time spent inspecting request bodies, supports streaming large request bodies, and no longer increases its adaptive budget in response to provider-side timeouts.
- `appendcodec` reuses an open writer only after verifying that it still refers to the same file. If the file identity does not match, it returns `ErrPathAlias`.
- `prompt` processes longer substitution keys first so shorter keys cannot shadow them.

### Documentation and Development

- Added task-oriented package guides in [docs/](docs/README.md). The tool safety guide clarifies that the library provides contracts and heuristics, while the application implements the LLM judge.
- Expanded the [specifications and architecture decision records](specs/INDEX.md). CI now builds and tests the example modules and runs the race detector for selected packages. Cross-platform path and `appendcodec` tests were refined.
- The root module's Go version (`1.27.4`) and dependencies are unchanged from `v0.1.0`.

## [v0.1.0] — 2026-12-03

Initial release of `github.com/v0lka/fl1nt`, a standalone Go library of low-level components for LLM integrations and agent loops. The library does not depend on the applications or engines that use it.

### Added

- `llm`: provider clients, routing and a model registry, streaming responses, token counting, and data normalization. `llmbudget`, `llmtls`, and `proxy`: adaptive request budgets, TLS pinning, and HTTP proxy configuration.
- `agent` and `memory`: contracts for steps, results, and events; user approval hooks; context window management and compaction; and step storage.
- `tools`: tool contracts and registry, input validation, shell command analysis, built-in tools, and an MCP gateway. The library includes prompt templates for an LLM judge, not a judge implementation.
- `agents`, `skills`, `prompt`, and `oneshot`: subagent profiles, skill discovery, prompt assembly, and one-shot structured requests.
- `pathutil`, `safeio`, `sysproc`, `ignore`, `appendcodec`, `security`, and `strutil`: path containment checks, hardened file I/O, process management, ignore rules, append-only writing, wrappers for untrusted content, and string utilities.

### Documentation and Development

- Specifications for migrated components are collected in `specs/`. The initial architecture decisions document independence from host applications, the shell analysis output format, TLS pinning, adaptive budgets, and tool error classification.
- The root module pins Go `1.27.4` and reviewed dependency versions, including Flowsh `v0.9.1`. CI builds, lints, and tests on Linux, macOS, and Windows. Text files use LF line endings.

[v0.2.0]: https://github.com/v0lka/fl1nt/compare/v0.1.0...d2c6b37c171bb4e138ccdd7dcd4fed3aa6fbab0e

[v0.1.0]: https://github.com/v0lka/fl1nt/tree/v0.1.0
