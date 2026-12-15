# fl1nt

> [!WARNING]
> **Early Alpha Stage** — This project is under active development and not yet stable.
> Features, APIs, and internal parts may change without notice.
> Use at your own risk. Do not rely on it for production or critical workflows.

A standalone Go library of **low-level primitives for LLM and agent loops** and for the **security floor** those loops stand on. fl1nt sits at the bottom of a multi-repository dependency chain: downstream codebases import it directly, it imports none of them, and it depends on the Go standard library plus deliberately reviewed, pinned third-party dependencies.

## Mission

- **LLM / agent-loop primitives** — the small, well-tested building blocks agent loops keep re-inventing: the shared agent-loop vocabulary, provider clients with a router and model registry, structured-output extraction and schema sanitising, token and string math, and prompt assembly helpers.
- **Tool-system primitives** — a tool registry with its policy, validation and execution pipeline; built-in tools (filesystem, search, web, shell, batch); an MCP gateway; web-search backends; and the embedded judge prompt templates.
- **Security primitives** — the fail-closed algorithms agent tooling stands on: path containment and resolution, symlink-refusing hardened I/O, bounded reads, process containment, untrusted-content wrapping.

fl1nt knows about providers, models and tool registries; it does not know about **consumers**. Its packages are layered bottom-up — the import map lives in [specs/INDEX.md](specs/INDEX.md) — so a primitive may depend on the primitives below it, but no package may depend on an application, engine or host module. A router loop over a session, host configuration, or a specific downstream product is engine material and belongs in an engine, not here.

## Status

The primitive set is in place: the agent-loop types (`agent`), LLM providers with a router and model registry (`llm`), the tool system (`tools`, `tools/builtins`, `tools/builtins/websearch`, `tools/mcp`, and the embedded judge prompt templates in `tools/judgeprompts`), memory/compaction, oneshot, skills, agents, prompt building, and the low-level libraries (`pathutil`, `safeio`, `strutil`, `sysproc`, `appendcodec`, `ignore`, `security`, `prompt`), followed by the transport and budget primitives (`llmbudget`, `llmtls`, `proxy`). Packages arrived through reviewed migration **waves**, each moving code and tests together with the combined suite kept green through every step; the canonical specs for every primitive domain live in [specs/](specs/).

Two standing criteria gate every change:

- **Dependency floor** — the Go standard library plus deliberately reviewed, pinned third-party dependencies. fl1nt never depends on a module that consumes it: no edge from this module to a downstream application, agent engine or host. `GOWORK=off go build ./...` stays green in this checkout.
- **Security does not drop** — security-relevant primitives migrate with their tests and their fail-closed semantics preserved verbatim.

## Development

- Go `1.27.5` (see `go.mod`). The `go` directive and the `go-version` pins in `.github/workflows/ci.yml` must stay in lockstep.
- `make build` — build every package
- `make test` — run the test suite
- `make lint` — golangci-lint (config in `.golangci.yml`, v2 schema; runs the enabled linters, `govet` among them, plus the `gofmt` formatter)
- CI (`.github/workflows/ci.yml`) runs lint + test + build on Linux, macOS and Windows with the pinned Go toolchain and a pinned `golangci-lint`

Code agent guidance lives in [AGENTS.md](AGENTS.md). Formal specifications live in [specs/](specs/) — start at [specs/INDEX.md](specs/INDEX.md). Prose guides with runnable examples live in [docs/](docs/README.md). The security policy lives in [SECURITY.md](SECURITY.md).

## Examples

Runnable, end-to-end examples for every primitive live in [`examples/`](examples/README.md). Each numbered directory is a standalone Go module ordered from "hello, router" to a full mini-agent; they run offline by default (in-process fake endpoints) and accept `-live` where a real provider applies. Build or run them all with `make -C examples build` / `make -C examples run`.

## Cross-repository development workspace

Cross-repository development cycles run in a local workspace owned by the cycle, not by this repository: the gitignored `go.work` that wires several checkouts together sits at that cycle's root checkout, while every `go.mod` still pins published commits as the source of truth. A `go.work` file must never exist in this repository — the checkout here always builds standalone. Rationale in [specs/decisions/001](specs/decisions/001-consumer-agnostic-boundary.md).
