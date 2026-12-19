# Specs Index

> fl1nt is a standalone library of low-level primitives for LLM and agent loops, and the security floor those loops stand on. This spec set is the canonical documentation of the primitive domains; copies retained elsewhere are historical origin only. Cross-repository decisions (the extraction program, the descend waves, the spec split, the local `go.work` cycle) belong to the cycle's root checkout and are never duplicated here; the fl1nt-internal decisions live in [decisions/](decisions/) and are listed below.

> **Read before writing any code:** [AGENTS.md](../AGENTS.md) (project shape, dependency floor, commands, conventions) and [SECURITY.md](../SECURITY.md) (threat model and hard constraints).

## Navigation by Task

| If your task involves...                                        | Read these specs                                                                |
| ---------------------------------------------------------------- | -------------------------------------------------------------------------------- |
| Writing or editing code (dependency floor, leaf rule)           | [../AGENTS.md](../AGENTS.md), [../SECURITY.md](../SECURITY.md)                  |
| Spec formats, update protocol, ADR creation                     | [META.md](META.md)                                                               |
| The shared agent-loop vocabulary (Step, LLMCaller, Events, HITL, sentinels, finish tool, watchdog exemption sets) | [domains/agent.md](domains/agent.md) |
| LLM providers, router, model registry, token counting, stop reasons, truncation signal | [domains/llm-providers.md](domains/llm-providers.md), [contracts/llm-providers.md](contracts/llm-providers.md) |
| Adaptive per-model request budgets (learning model, classes, escalation, kill-switch) | [domains/llmbudget.md](domains/llmbudget.md) |
| Per-provider TLS pinning (SPKI pins, proxy-wins, resolver table) | [domains/llmtls.md](domains/llmtls.md) |
| HTTP proxy infrastructure (bypass matcher, CA pool, env export)  | [domains/proxy.md](domains/proxy.md) |
| One-shot structured LLM calls, the parse-repair loop            | [domains/oneshot.md](domains/oneshot.md) |
| Context window, compaction strategies                           | [domains/memory/README.md](domains/memory/README.md), [domains/memory/compaction.md](domains/memory/compaction.md) |
| Tool registry, execution pipeline, input validation             | [domains/tool-system/README.md](domains/tool-system/README.md), [contracts/tools.md](contracts/tools.md) |
| Built-in tool catalog (filesystem, search, web, batch)          | [domains/tool-system/builtins.md](domains/tool-system/builtins.md) |
| MCP servers, dynamic tools, gateway lifecycle                   | [domains/tool-system/mcp-gateway.md](domains/tool-system/mcp-gateway.md) |
| MCP protocol eras, the mcp-go pin (2026-07-28 stateless core, raw-request decoration) | [decisions/018-mcp-go-v1-protocol-2026-07-28.md](decisions/018-mcp-go-v1-protocol-2026-07-28.md), [domains/tool-system/mcp-gateway.md](domains/tool-system/mcp-gateway.md) |
| MCP dynamic tool lists (notifications/tools/list_changed live refresh) | [decisions/020-dynamic-tool-list-refresh.md](decisions/020-dynamic-tool-list-refresh.md), [domains/tool-system/mcp-gateway.md](domains/tool-system/mcp-gateway.md) |
| MCP elicitation round-trips and task execution, the raw `tools/call` MRTR path (seam, budgets, caps, SEP-2663 tasks) | [decisions/019-mrtr-elicitation-raw-call-path.md](decisions/019-mrtr-elicitation-raw-call-path.md), [domains/tool-system/mcp-gateway.md](domains/tool-system/mcp-gateway.md#multi-round-trip-elicitation-raw-toolscall-path) |
| WebFetch origin checks and configured loopback proxy tunnels | [domains/tool-system/builtins.md](domains/tool-system/builtins.md#webfetch-transport-and-ssrf-boundary), [decisions/017-webfetch-pinned-loopback-proxy-tunnels.md](decisions/017-webfetch-pinned-loopback-proxy-tunnels.md) |
| Web search tool, provider backends                              | [domains/tool-system/websearch.md](domains/tool-system/websearch.md) |
| Prompt builder, system-prompt composition                       | [domains/prompt-building.md](domains/prompt-building.md) |
| Skill system, activation, resources                             | [domains/skills.md](domains/skills.md) |
| Subagent Profiles, AGENT.md discovery, tool budgets             | [domains/agents.md](domains/agents.md) |
| Untrusted-content wrapping (prompt-injection boundary)          | [domains/security.md](domains/security.md) |
| Safe file reads/writes (regular-files-only, size caps, atomic publish) | [domains/safeio.md](domains/safeio.md) |
| Path algorithms (symlink-aware containment, component splitting, case probing) | [domains/pathutil.md](domains/pathutil.md) |
| Child-process containment (console suppression, process groups, tree kill, Job Objects) | [domains/sysproc.md](domains/sysproc.md) |
| Ignore rules (.gitignore/.aiignore), glob & ripgrep filtering   | [domains/ignore.md](domains/ignore.md) |
| Lazy ignore resolution (no root walk, per-directory cache), the `.aiignore` access boundary, discovery-only `.gitignore`, shell reads scope, overlapping roots, negation | [decisions/022-lazy-ignore-resolution-and-aiignore-access-boundary.md](decisions/022-lazy-ignore-resolution-and-aiignore-access-boundary.md), [domains/ignore.md](domains/ignore.md) |
| UTF-8 string helpers (truncation, invisible content)            | [domains/strutil.md](domains/strutil.md) |
| Append-safe compressed logging (gzip/zstd, xz rejected)         | [domains/appendcodec.md](domains/appendcodec.md) |
| The consumer-agnostic boundary, dependency floor, `go.work` placement | [decisions/001-consumer-agnostic-boundary.md](decisions/001-consumer-agnostic-boundary.md) |
| Symlink walk scope, literal-path extraction, `symlink_suspicious` retention | [decisions/006-symlink-walk-literal-paths-only.md](decisions/006-symlink-walk-literal-paths-only.md) |
| The `mvdan.cc/sh/v3` shell-parser dependency (why an AST, alternatives rejected) | [decisions/011-mvdan-shell-parser-for-symlink-detection.md](decisions/011-mvdan-shell-parser-for-symlink-detection.md) |
| Exec-scope criterion C10, non-canonical hardness, severity-first winner selection | [decisions/007-c10-exec-scope-criterion.md](decisions/007-c10-exec-scope-criterion.md), [domains/tool-system/README.md](domains/tool-system/README.md) |
| One-shot service client design, two-nudge policy, reason-off tiers, judge caller | [decisions/008-unified-oneshot-service-client.md](decisions/008-unified-oneshot-service-client.md), [domains/oneshot.md](domains/oneshot.md) |
| Request-scoped streaming channel (`DeltaSink`, `deltaGuard`, provider support) | [decisions/009-opt-in-request-scoped-streaming.md](decisions/009-opt-in-request-scoped-streaming.md), [domains/llm-providers.md](domains/llm-providers.md#streaming) |
| Anthropic prompt-cache breakpoints and thinking-block round-trip | [decisions/013-anthropic-prompt-caching-thinking-carriage.md](decisions/013-anthropic-prompt-caching-thinking-carriage.md), [domains/llm-providers.md](domains/llm-providers.md) |
| Tool results carrying images (vision loop), eviction and compaction flattening | [decisions/015-tool-result-image-channel.md](decisions/015-tool-result-image-channel.md), [contracts/tools.md](contracts/tools.md) |
| Output-token truncation signal (`TruncatedByTokenLimit`) independent of `StopReason` | [decisions/016-truncated-by-token-limit-signal.md](decisions/016-truncated-by-token-limit-signal.md), [contracts/llm-providers.md](contracts/llm-providers.md) |
| Append-safe compressed logging (gzip/zstd framing, one encoder per path) | [decisions/010-appendcodec-gzip-zstd-xz-rejected.md](decisions/010-appendcodec-gzip-zstd-xz-rejected.md) |
| Per-call provider pinning, unknown-provider errors, dump composition | [decisions/012-per-request-provider-override.md](decisions/012-per-request-provider-override.md) |
| Task-oriented guides with runnable examples | [../docs/README.md](../docs/README.md) |

## Package Layout (import direction flows downward, never the reverse)

```
tools/mcp                  → llm, sysproc, tools, tools/builtins
tools/builtins/websearch   → tools, tools/builtins
tools/builtins             → agent, internal/proxyroute, llm, pathutil, safeio, strutil, sysproc, tools
tools                      → llm, memory, pathutil, sysproc
skills                     → tools, pathutil, safeio
agent                      → llm, memory, tools
memory                     → llm, prompt, security, strutil
oneshot                    → llm
llm                        → security, strutil
proxy                      → internal/proxyroute, safeio
appendcodec, agents        → safeio
ignore                     → pathutil, safeio
safeio                     → pathutil
internal/proxyroute        → stdlib (configured-proxy-route provenance for WebFetch; leaf)
pathutil, strutil, sysproc, prompt, security, llmbudget, llmtls,
tools/judgeprompts         → stdlib (sysproc's Windows build adds the pinned
                             `golang.org/x/sys` shim) / parameters only (leaf
                             packages)
fl1nt (root: doc.go only)  → no imports (module-root package documentation)
```

Leaf rule: no package here may depend on an engine concept (router loop, session, host application); that material belongs to a consumer. Every package stays free of imports from an application, engine or host module; third-party dependencies are pinned and reviewed, and the dependency floor is enforced by CI (see [decision 001](decisions/001-consumer-agnostic-boundary.md)).

## Directory Listing

```
specs/
├── META.md
├── INDEX.md                       (this file)
├── domains/
│   ├── agent.md                   shared agent-loop types (the floor both engines stand on)
│   ├── llm-providers.md           provider abstraction, router, model registry, token counting
│   ├── llmbudget.md               adaptive per-model request budgets (see decision 004)
│   ├── llmtls.md                  per-provider TLS pinning (see decision 003)
│   ├── proxy.md                   HTTP proxy infrastructure (bypass matcher, CA pool, env export)
│   ├── oneshot.md                 one-shot structured-output LLM client
│   ├── prompt-building.md         prompt builder and system-prompt composition
│   ├── skills.md                  skill system, activation, resource access
│   ├── agents.md                  Subagent Profiles (AGENT.md discovery, parsing, management)
│   ├── security.md                untrusted-content wrapping (the prompt-injection boundary)
│   ├── safeio.md                  safe file-read/write primitives
│   ├── pathutil.md                filesystem-path algorithms
│   ├── sysproc.md                 child-process containment
│   ├── strutil.md                 UTF-8-safe string helpers
│   ├── appendcodec.md             append-safe compressed logging codecs
│   ├── ignore.md                  multi-root .gitignore/.aiignore resolver
│   ├── memory/
│   │   ├── README.md              context management overview
│   │   └── compaction.md          compaction strategies and thresholds
│   └── tool-system/
│       ├── README.md              tool registry, execution pipeline, input validation
│       ├── builtins.md            built-in tool catalog and extension guide
│       ├── mcp-gateway.md         MCP server lifecycle and dynamic tools
│       └── websearch.md           web search tool and provider backends
├── contracts/
│   ├── llm-providers.md           LLM provider interface contract
│   └── tools.md                   tool and ToolJudger interface contract
└── decisions/
    ├── 001-consumer-agnostic-boundary.md     consumer-agnostic boundary, dependency floor, go.work placement
    ├── 002-shell-analysis-digest-contract.md shell-analysis digest: schema tag, criteria, marker, signature
    ├── 003-per-provider-tls-pinning.md       SPKI pin, proxy-wins, bypass re-arm, resolver table
    ├── 004-adaptive-llm-request-budgets.md   learned per-model deadlines, classes, escalation, kill-switch
    ├── 005-tool-error-kind-contract.md       invalid_call/execution classes and the AST guard
    ├── 006-symlink-walk-literal-paths-only.md  symlink walk is a literal-path extractor
    ├── 007-c10-exec-scope-criterion.md       exec-scope criterion C10 and the digest re-baseline
    ├── 008-unified-oneshot-service-client.md unified one-shot client, nudges, failure policies
    ├── 009-opt-in-request-scoped-streaming.md  request-scoped `DeltaSink`, `deltaGuard`, provider support
    ├── 010-appendcodec-gzip-zstd-xz-rejected.md  append-safe codecs: gzip/zstd, xz rejected
    ├── 011-mvdan-shell-parser-for-symlink-detection.md  why an AST shell parser, alternatives rejected
    ├── 012-per-request-provider-override.md  per-request provider pin on ChatRequest
    ├── 013-anthropic-prompt-caching-thinking-carriage.md  cache breakpoints, thinking round-trip, narrowed fail-safe
    ├── 015-tool-result-image-channel.md      tool result images: carriage, eviction, compaction flattening
    ├── 016-truncated-by-token-limit-signal.md  advisory truncation signal beside StopReason
    ├── 017-webfetch-pinned-loopback-proxy-tunnels.md  pinned origin tunnels for SDK-configured loopback proxies
    ├── 018-mcp-go-v1-protocol-2026-07-28.md   mcp-go v1.8.0: dual-era wire, raw-path decoration, unwired elicitation
    ├── 019-mrtr-elicitation-raw-call-path.md  era-gated raw tools/call MRTR loop, host elicitation seam, SEP-2663 task execution
    ├── 020-dynamic-tool-list-refresh.md      live tool-list refresh via notifications/tools/list_changed
    ├── 021-namelimit-climb-in-strict-resolve.md  ENAMETOOLONG climbs in strict prefix resolution
    └── 022-lazy-ignore-resolution-and-aiignore-access-boundary.md  lazy git-style ignore resolution, the .aiignore access boundary, overlapping roots, negation
```

## Decisions

| ADR | Title | Decision |
| --- | ----- | -------- |
| [001](decisions/001-consumer-agnostic-boundary.md) | Consumer-agnostic boundary | No consumer named in prose, identifiers or test data; the dependency floor is a graph property, not a module deny-list; the cross-repository `go.work` lives outside this repository |
| [002](decisions/002-shell-analysis-digest-contract.md) | Shell-analysis digest contract | Schema tag `fl1nt-shell-analysis/v1`, the digest shape, the C5/C7/C10 flow criteria, the workspace-scoped verification marker, the effect signature and the bump rule |
| [003](decisions/003-per-provider-tls-pinning.md) | Per-provider TLS pinning | The SPKI pin as the only switch, proxy-wins with bypass re-arming, the non-https refusal, the resolver table and the direct-dial clone |
| [004](decisions/004-adaptive-llm-request-budgets.md) | Adaptive LLM request budgets | Learned per-model deadlines (D1–D11), class envelopes, ×2 escalation, the `AdaptiveEnabled` kill-switch and the budget `RoundTripper` |
| [005](decisions/005-tool-error-kind-contract.md) | Tool-error-kind contract | The `invalid_call` / `execution` / unspecified classes, the remedy rule that assigns them, and the executable AST guard |
| [006](decisions/006-symlink-walk-literal-paths-only.md) | Symlink walk is a literal-path extractor | The `suspicious` flag and the expansion-benign machinery are gone; dynamic constructs are the shell-analysis criteria's domain, and `symlink_suspicious` survives only as a published code |
| [007](decisions/007-c10-exec-scope-criterion.md) | The C10 exec-scope criterion | A bounded direct code-execution/process-spawn effect with a resolvable target outside every session root fires the hard, non-canonical `command_exec_outside_roots`, and severity-first winner selection keeps the hard C10 above the soft C9 |
| [008](decisions/008-unified-oneshot-service-client.md) | Unified one-shot service client | One `oneshot.Do` loop with exactly two corrective nudges, caller-owned timeout, tier-Off reasoning, catalog temperature, and judges that ride the router instead of pinning a provider/model pair |
| [009](decisions/009-opt-in-request-scoped-streaming.md) | Opt-in request-scoped streaming channel | `ChatRequest.DeltaSink` + `StreamDelta` carry deltas without a new interface method, the assembled response is unchanged, and the router's `deltaGuard` refuses to retry an attempt that already delivered text |
| [010](decisions/010-appendcodec-gzip-zstd-xz-rejected.md) | Append-safe codec writers | gzip and zstd only, one live encoder per path enforced by an advisory lock, xz rejected for lack of a usable `Flush` |
| [011](decisions/011-mvdan-shell-parser-for-symlink-detection.md) | mvdan.cc/sh/v3 for symlink-traversal detection | The shell tool resolves argument paths with a real AST rather than string matching; the dependency is confined to `tools/symlink.go` |
| [012](decisions/012-per-request-provider-override.md) | Per-request provider override on `ChatRequest` | An additive `Provider` field routes one call to a named provider, an unknown name is an immediate non-retryable error, and the legacy path stays byte-identical |
| [013](decisions/013-anthropic-prompt-caching-thinking-carriage.md) | Anthropic prompt caching and thinking carriage | Three `cache_control` breakpoints on cache-armed requests, signed thinking blocks round-trip byte-for-byte, and the blanket thinking fail-safe narrows to the one shape the API rejects |
| [015](decisions/015-tool-result-image-channel.md) | Tool result image channel | `ToolResult.Images` threads to `Step.Images` and the tool-role message's content blocks; eviction names the re-call recovery path, compaction flattens to `[image attached]` |
| [016](decisions/016-truncated-by-token-limit-signal.md) | Truncated-by-token-limit signal | `ChatResponse.TruncatedByTokenLimit` is set from the raw wire signal before any `tool_use` stop-reason override, and stays strictly advisory |
| [017](decisions/017-webfetch-pinned-loopback-proxy-tunnels.md) | WebFetch pinned loopback proxy tunnels | Permit only the SDK-configured loopback proxy hop; pin hostname tunnels to locally vetted addresses while preserving the original origin URL and TLS identity |
| [018](decisions/018-mcp-go-v1-protocol-2026-07-28.md) | mcp-go v1.8.0 and the 2026-07-28 protocol era | One-time bump onto the stateless core; the era negotiates per connection (`server/discover` → initialize fallback), raw `tools/list` keeps schema fidelity and gains the modern `_meta`/`Mcp-Method` decoration, MRTR/elicitation stay unwired, origin pinning stays defense-in-depth |
| [020](decisions/020-dynamic-tool-list-refresh.md) | Live tool-list refresh via `notifications/tools/list_changed` | Per-connection refresh goroutine: a universal `OnNotification` sink plus the modern-era `subscriptions/listen` opt-in (legacy never sends it), a 500 ms trailing-edge debounce, the re-list under the handshake bound through the raw paging path, full-source-swap re-registration on real diffs only, non-fatal re-list failures, and a Close-join stop; the SEP-2549 TTL cache hints are a documented no-op |
| [019](decisions/019-mrtr-elicitation-raw-call-path.md) | Era-gated raw `tools/call` with a manual MRTR elicitation loop and SEP-2663 task execution | The raw path runs only on modern-era connections with an elicitation seam or `TasksEnabled`; per-leg `callTimeout` budgets, form-only elicitation through the fl1nt-native host seam, capped questions, a clamped round-trip budget, verbatim `requestState` echo, clean refusals (url-mode, sampling, roots), and — with the extension declared — flat task results driven to terminal state by the local polling loop (`tasks/get`/`update`/`cancel`, `Mcp-Name` routing, `TaskTimeout`+TTL budget, cooperative cancellation, key-deduplicated elicitation via the same seam), while the client path stays byte-for-byte otherwise |
| [021](decisions/021-namelimit-climb-in-strict-resolve.md) | Name-limit errors climb in strict resolve | `ENAMETOOLONG` (plus the Windows `ERROR_INVALID_NAME`/`ERROR_FILENAME_EXCED_RANGE` pair) is climbed like `ErrNotExist` — an over-long component cannot hold a directory entry, so strict-prefix resolution decides the tail instead of fail-closing host-dependently; `ENOTDIR`/`EINVAL` and permission/I/O failures are untouched |
| [022](decisions/022-lazy-ignore-resolution-and-aiignore-access-boundary.md) | Lazy ignore resolution and the `.aiignore` access boundary | `NewResolver*` touches only the root (no walk); queries load and cache the ignore files of the ancestor chain per directory (stat-validated TTL, explicit invalidation, LRU-bounded). Matching follows git per origin — deeper file wins, last rule wins, `!` honours, an excluded ancestor cannot be re-included (D1). `.aiignore` is a hard access deny (`IgnoredByAIIgnore`, unioned over every containing root, D2); `.gitignore` is discovery-only and its negation never re-includes an access exclusion; `Multi.Ignored` keeps first-root delegation. The boundary covers shell reads the analysis can name and says so |

Cross-repository decisions (the extraction program, the descend waves, the spec split, the cross-repository `go.work` cycle) are recorded in the consuming repositories' `specs/decisions/` and are never duplicated here. Numbering starts at `001` and covers fl1nt-internal decisions only. Number `014` is intentionally absent from this log: that decision is engine-side (loop completion at a step-budget boundary) and is not fl1nt-internal, so the slot is never filled here.
