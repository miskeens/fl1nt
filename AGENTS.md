# AGENTS.md

Guidance for coding agents working on **fl1nt** — a standalone Go library of low-level primitives for LLM/agent loops and for the security floor those loops stand on. fl1nt is a leaf: downstream codebases import it directly, it imports none of them, ever.

## Security Policy

This project maintains a security policy in [SECURITY.md](./SECURITY.md).
All AI coding agents MUST read and follow SECURITY.md before making changes.
It carries the threat model sketch, the hard constraints (fail-closed defaults, bounded operations, no unreviewed dependencies), and the rules that apply to security-relevant primitives. A code contribution that violates SECURITY.md is rejected.

## Specifications

Formal design specifications live in [`specs/`](specs/) — see [`specs/INDEX.md`](specs/INDEX.md) for navigation and [`specs/META.md`](specs/META.md) for formats and update rules. The spec set here is the canonical documentation of every primitive domain. Before making structural changes, read the relevant spec; before creating or updating one, follow META.md. Decisions that shape a primitive are recorded in [`specs/decisions/`](specs/decisions/) (numbering starts at `001`) and argued against in this repository; a spec never has to reach into another repository's decision log to justify local behavior. The boundary rules that govern this repository are [decision 001](specs/decisions/001-consumer-agnostic-boundary.md).

Prose guides with runnable examples live in [`docs/`](docs/README.md): task-oriented usage for each primitive domain, written consumer-agnostically — examples import fl1nt packages directly and never assume an application, an engine, or a host module.

## Project shape

- Single Go module: `github.com/v0lka/fl1nt` (this directory). Go `1.27.5` (see `go.mod`). The `go` directive in `go.mod` and the `go-version` pins in `.github/workflows/ci.yml` must stay in lockstep: CI builds with exactly this toolchain — bump both together whenever Go ships a security patch, or local and CI results drift apart.
- **This is a library, not an application.** Every exported symbol is public API consumed by downstream repositories — exported symbols exercised only by tests in this repo are NOT dead code (tests stand in for real consumers).
- **Dependency floor — the defining constraint.** fl1nt depends on the Go standard library plus deliberately reviewed, pinned third-party dependencies; the current set is pinned in `go.mod`/`go.sum`. The floor is a graph property, stated in [decision 001](specs/decisions/001-consumer-agnostic-boundary.md): fl1nt MUST NOT depend on a module that consumes it — no edge from this module to a downstream application, agent engine or host module ever enters `go.mod` — a change that adds one is wrong by construction. A **new** third-party module requires a reviewed decision record under [`specs/decisions/`](specs/decisions/); the pins already in `go.mod` have no per-module ADR. Consumers import fl1nt packages directly; never add re-export/alias layers.
- **No `go.work` in this repository.** A local workspace file that wires this checkout into a multi-repository cycle belongs to that cycle's root checkout and is gitignored there; it is never committed to, nor present in, this repository. fl1nt's own checkout always builds standalone: `GOWORK=off go build ./...` must stay green.
- Package layout: layered primitives, with imports flowing strictly downward; the full map is in [`specs/INDEX.md`](specs/INDEX.md). Standalone leaves (no fl1nt imports): `pathutil`, `strutil`, `sysproc`, `prompt`, `security`, `llmbudget`, `llmtls`, `tools/judgeprompts`, plus the doc-only `fl1nt` root package. Above them: `safeio` (→ `pathutil`), `ignore`/`appendcodec`/`proxy`/`agents` (→ `safeio`); then `llm` (provider clients, router, model registry → `security`, `strutil`), `oneshot` (→ `llm`), `memory` (→ `llm`, `prompt`, `security`, `strutil`); and at the top the tool system (`tools`, `tools/builtins`, `tools/builtins/websearch`, `tools/mcp`), `skills` and `agent` — `tools/builtins` imports `agent`, and `agent` imports `llm`, `memory` and `tools`. The invariant is the consumer boundary, not a ban on provider/registry code: no package may depend on an application, engine or host concept (a router loop over a session, host configuration, a named downstream product) — that material belongs in an engine.

## Commands

Use the Makefile (or run the Go tooling directly from the module root):

- `make build` — `go build ./...`
- `make test` — `go test ./...`
- `make lint` — `golangci-lint run` (config `.golangci.yml`, v2 schema). It runs the enabled linters — `govet` among them — and the `gofmt` formatter, so formatting and vet findings fail this target.
- Single test: `go test ./pathutil -run TestIsWithinPath -v`. Tests are in-package by default (`package pathutil`, not `pathutil_test`); the one deliberate exception is `tools/builtins/toolcall_diagnostics_ext_test.go`, which is `package builtins_test` and exercises the exported API from outside the package.
- `go vet ./...` and `gofmt -l .` repeat checks that `make lint` already performs; use them as a fast local subset, not as an extra gate.

## Conventions & gotchas

- **Logging**: `log/slog` everywhere. Pass `*slog.Logger` through constructors or a `SetLogger` method; do not reach for a package-global logger in new code. A nil logger falls back to a per-package documented default rather than a global: `slog.Default()` where diagnostics matter (the `llm` providers, the MCP gateway, `tools` symlink scanning), a discard or stderr handler where logging is optional (`memory` compaction, `skills`), and silence where the seam is advisory (the `llm` router logs only when a logger is configured). Follow the local precedent when you add an injection point.
- **Errors**: `errorlint` + `perfsprint` are on. Wrap with `%w`, use `errors.Is/As`, never `fmt.Errorf` where `errors.New` suffices, never `fmt.Sprintf("%s", s)`.
- **Linters enabled** (`.golangci.yml`, v2 schema): `errcheck` (incl. type assertions), `govet`, `staticcheck`, `ineffassign`, `unused`, `errorlint`, `nilerr`, `gocritic` (diagnostic+performance+style, except `hugeParam`/`rangeValCopy`), `revive` (the rule set is configured explicitly, including `exported` and `var-naming` — keep exported identifiers and naming idiomatic), `unconvert`, `wastedassign`, `copyloopvar`, `durationcheck`, `whitespace`, `noctx`, `bodyclose`, `sqlclosecheck`, `perfsprint`, `prealloc`.
- **Formatters**: `gofmt` is enabled in the same config, so `make lint` fails on unformatted code. The only configured exclusion silences `revive`'s `empty-block` check in `_test.go` files.
- **golangci-lint version**: CI installs `golangci-lint@v2.14.0` (`.github/workflows/ci.yml`); match it locally so results do not drift.
- **Security-relevant primitives**: fail-closed defaults, bounds on every untrusted-input operation, tests mandatory in the same change, and no observable behavior change without an ADR/spec update — the "security does not drop" criterion in [SECURITY.md](./SECURITY.md).
- **Migration waves**: when a package arrives from another repository, move code AND tests together, keep the source repository's public API source-compatible through a temporary re-export if needed, and verify that every affected repository's suite stays green before declaring the wave complete.
- Run `make build`, `make lint` and `make test` before declaring any task done.
