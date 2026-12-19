# Tool Safety & Execution Context

Beyond the [`Tool` interface](tools.md) and the [policy/Judger enforcement](tools.md#toolpolicy) in `ToolRegistry.Execute`, the `tools` package ships a set of **execution-context intelligence** that the layers owning mutation gating consult while a tool call is being assessed and executed. This document covers the subsystems that have no other home:

- **The judge contract** — the per-tool `ToolJudger` heuristic, its `JudgeOutcome` vocabulary and the confirmation funnel a host-owned LLM judge plugs into.
- **Shell command analysis (flowsh)** — the deterministic effect-IR criteria the shell-exec judges consume; the engine is also specified in the [security model](../specs/domains/tool-system/builtins.md#shell-tools-bash_exec-posh_exec).
- **File coherence** — cross-session conflict detection so two concurrent agents don't silently clobber each other's reads/writes.
- **Environment info (`EnvInfo`)** — a one-shot snapshot of the host (OS, arch, runtimes) injected into prompts and judge reasoning.
- **Symlink detection** — defense-in-depth against symlink-escape paths in tool input.
- **Path extraction** — the helpers the above use to pull path-like tokens out of arbitrary JSON tool input.

## Table of contents

- [The LLM-backed judge is host-owned](#the-llm-backed-judge-is-host-owned)
  - [What the registry guarantees](#what-the-registry-guarantees)
  - [What a host judge must preserve](#what-a-host-judge-must-preserve)
- [Shell command analysis (flowsh)](#shell-command-analysis-flowsh)
- [File coherence](#file-coherence)
  - [FileCoherenceChecker](#filecoherencechecker)
  - [FileSig and CoherenceConflict](#filesig-and-coherenceconflict)
  - [Context helpers](#coherence-context-helpers)
- [Environment info](#environment-info)
  - [EnvInfo](#envinfo)
  - [CollectEnvInfo](#collectenvinfo)
  - [Formatting blocks](#formatting-blocks)
- [Symlink detection](#symlink-detection)
  - [SymlinkTraversal](#symlinktraversal)
  - [DetectSymlinksInToolInput](#detectsymlinksintoolinput)
  - [OS-level symlink classification](#os-level-symlink-classification)
  - [FormatSymlinkReasoning](#formatsymlinkreasoning)
- [Path extraction helpers](#path-extraction-helpers)
- [How it all fits together](#how-it-all-fits-together)

---

## The LLM-backed judge is host-owned

This package does **not** ship a judge that calls an LLM. The layer that decides whether a mutating tool call may be auto-approved — its request envelope, verdict scale, response parser, cache and sampling policy — belongs to the consuming host. What `tools` provides is the contract that layer plugs into, plus the reusable pieces it is built from:

- [`ToolJudger`](tools.md#tooljudger-optional) — the per-tool heuristic a tool implements (the shell tools return the host-attached flowsh outcome there). The registry calls it before executing a `PolicyAlwaysAllow` tool.
- `JudgeOutcome` / `JudgeSeverity` / `JudgeReasonCode` — the vocabulary a heuristic reports through (`Allow`, `Reason`, `Severity`, `ReasonCode`), with `IsCanonicalReasonCode` for the published code set.
- The escalation funnel — `ConfirmationRequest` (carrying `JudgeReasoning`, `JudgeSeverity`, `JudgeReasonCode`) and `ConfirmFunc`. A judge escalation reaches the host through it, and a `nil` `ConfirmFunc` denies the call: fail-closed by construction.
- The path-locality building blocks a host judge's cheap fast path is built from: `SessionRoots`, `WithAllowedRoots` and `AllPathsInSessionRoots` (see [Path extraction helpers](#path-extraction-helpers)).
- `github.com/v0lka/fl1nt/tools/judgeprompts` — the embedded prompt templates a host judge loads: `JudgeSystem` (advisory assessment), `JudgeStrictSystem` (strict resolution of an existing confirmation gate) and `StepLimitSystem` (whether an unattended run continues past a step-budget or circuit-breaker boundary).
- The deterministic shell floor — `AnalyzeShellCommandForJudge` + `WithShellAnalysis` + `ShellJudgeOutcome` (see [Shell command analysis](#shell-command-analysis-flowsh)). It needs no LLM and runs before any judge is consulted.

### What the registry guarantees

When a `PolicyAlwaysAllow` tool implements `ToolJudger`, `ToolRegistry.Execute` calls `Judge` before executing it:

- `Allow=true`, or `Allow=false` with an empty `Reason` — no tool-specific concern; the call proceeds.
- `Allow=false` with a non-empty `Reason` — the call is escalated to `ConfirmFunc`, with `JudgeReasoning`, `JudgeSeverity` and `JudgeReasonCode` populated from the outcome. `JudgeSeverityHard` (a fired security control) must never be auto-resolved; `JudgeSeveritySoft` (a scope question) is what a host-side judge may settle on its own.
- No `ConfirmFunc` configured — the call is **denied**. Nothing widens automatically because a judge is absent.

### What a host judge must preserve

The judge that calls an LLM is host material, but the fail-safe rules are part of this package's contract and a host judge must keep them:

- an ambiguous, failed, timed-out or unparseable evaluation escalates for confirmation — it never auto-allows;
- a `hard` severity finding is never auto-resolved;
- the deterministic shell floor stays attached (`AnalyzeShellCommandForJudge` → `WithShellAnalysis`), so a shell call is never assessed by the LLM alone;
- every value quoted into a judge prompt (tool arguments, host directory data, analysis digests) is wrapped as untrusted content.

`judgeprompts.JudgeSystem`, `JudgeStrictSystem` and `StepLimitSystem` are the templates such a judge sends; the envelopes, parsers and verdict scales in front of them are the host's own.

---

## Shell command analysis (flowsh)

`bash_exec`/`posh_exec` commands get a **deterministic structural analysis** before any LLM is consulted. The engine wraps [`github.com/v0lka/flowsh`](https://github.com/v0lka/flowsh) (AST-based; bash and PowerShell dialects) and maps its effect IR onto fixed-priority criteria:

```go
func AnalyzeShellCommandForJudge(ctx context.Context, toolName string, input json.RawMessage) (*ShellAnalysis, error)
func AnalyzeShellCommandForJudgeWithDialect(ctx context.Context, lang api.Lang, input json.RawMessage) (*ShellAnalysis, error)
func ShellAnalysisLangForTool(tool any, toolName string) (api.Lang, bool)
func WithShellAnalysis(ctx context.Context, analysis *ShellAnalysis, err error) context.Context
func ShellAnalysisFrom(ctx context.Context) (*ShellAnalysis, error)
func WithShellVarBindings(ctx context.Context, vars map[string]string) context.Context
func ShellVarBindingsFrom(ctx context.Context) map[string]string
func ShellJudgeOutcome(ctx context.Context, toolName string) JudgeOutcome
```

- `AnalyzeShellCommandForJudge` — runs the analysis once (dialect keyed by tool name; `bash_exec` → bash, `posh_exec` → PowerShell; anything else errors, fail-closed). Returns `ShellAnalysis{Digest, Outcome, Canonical}` where `Outcome` carries the winning criterion's `Allow` (true when nothing fired) and `Canonical` its canonicality.
- **Operator invocation overrides** change the syntax contract: when the host reconfigures a shell tool's launch wrapper, the tool name no longer implies the dialect. Resolve the dialect from the tool's DECLARED shell kind with `ShellAnalysisLangForTool` (the declared kinds come from `ParseShellKind`/`ShellInvocation`, `tools/shell_invocation.go`) and call `AnalyzeShellCommandForJudgeWithDialect` — passing the declared dialect rather than the tool name, so a bash-family wrapper on `posh_exec` (or vice versa) is analyzed in the right grammar.
- `WithShellAnalysis` / `ShellAnalysisFrom` — context attachment. The **host** precomputes the analysis exactly once per call and attaches it; the built-in shell tools' `Judge` then returns the winning outcome **verbatim** via `ShellJudgeOutcome` — it never recomputes. With nothing attached it degrades to an empty outcome (the Judge defers to the LLM judges); with an **error** attached it **fails closed** with the hard canonical `command_analysis_unavailable` reason.
- The **digest** (`fl1nt-shell-analysis/v1`: schemaVersion, lang, top/conservative, reason, commands, resolution, effects, score, exfiltration pairs (`exfilPairs`, a top-level array — not part of `score`), network data-flows (`cradleFlows`/`ingestFlows`, top-level arrays of source/sink effect keys), destructive classes, fired criteria, the workspace-scoped verification marker (positive ALLOW evidence for a `command_unbounded_analysis` escalation; never a criteria override), and the effect `signature` — the deterministic identity of the command's effect, used for verdict memoization) is stable JSON with no why-traces and no input echo. It is meant for judge prompts: `StrictJudgeRequest.AnalysisContext` (strict path) and the `## Static Analysis Report` block (advisory path) both render it behind an untrusted `shell_analysis` boundary.

### Criteria C1–C11 (fixed priority; all fired criteria recorded)

| # | Condition (structural facts only — never scores/grades) | Reason code | Severity | Canonical |
| --- | --- | --- | --- | --- |
| C1 | exfiltration pair: secret read → tainted network egress | `command_exfil_flow` | hard | yes |
| C2 | privilege-escalation effect (e.g. SUID install) | `command_privilege_escalation` | hard | yes |
| C3 | direct write/metadata on a system path (`/etc`, `/usr`, `/boot`, `/bin`, `/sbin`; Windows `c:\windows`, `c:\program files`, `c:\program files (x86)` **plus** the drive-less `\windows`, `\program files`, `\program files (x86)` forms covering current-drive-relative targets — the drive-less forms are skipped for a bash POSIX-rooted target; all component-boundary matched) or a non-harmless raw device | `command_system_write` | hard | yes |
| C4 | destructive KB class D/E ∧ irreversible ∧ concrete write target outside the session roots | `command_destructive_outside_roots` | hard | yes |
| C5 | an established network→code-execution **cradle flow** — fetched content reaching a shell/interpreter (a pipe to `sh`, a sourced or process-substituted fetch, a command-substitution sink); keyed on the proven flow, never on a bare NetEgress/CodeExec co-occurrence | `command_download_cradle` | hard | yes |
| C6 | analyzer ⊤/conservative **without** a cradle flow, **or** an irreversible write whose target the analyzer could not resolve (⊤ target — e.g. abbreviated PowerShell parameters) | `command_unbounded_analysis` | hard | **no** |
| C7 | an established network→filesystem **ingest flow** — a download client (`curl -o`/`-O`, `wget -O`/default) wrote content it fetched to a file; a stdout fetch is not an ingest | `command_external_content_ingest` | hard | **no** |
| C8 | credential access without an exfil pair | `credential_access` | soft | — |
| C9 | direct FS effect outside the session roots — writes/metadata on a non-system path, and reads even of a system path (system writes/metadata are C3's; raw-device reads are exempt) | `outside_session_roots` (reused) | soft | — |
| C10 | direct code-execution/process-spawn effect (a driver/interpreter's executed-code operand) outside the session roots — the invoked binary's own path is not an operand, and no system-path exclusion applies; fires only on a bounded report | `command_exec_outside_roots` | hard | **no** |
| C11 | the `.aiignore` access boundary (ADR-022 D3/D4) over the report's concrete, path-shaped filesystem effect targets: a `KindFSRead` target the host-attached `IgnoreChecker`'s `IgnoredByAIIgnore` excludes (leaf kind probed from the filesystem, so directory-only rules match an existing directory operand), or a `KindFSWrite`/`KindFSMeta` target whose base name is `.aiignore` (any depth; case per the session's case-sensitivity flag) — `cat .env`, `echo x > .aiignore`, `rm .aiignore`, `mv`/`chmod`/`touch .aiignore` | `ai_ignored_path` / `ai_ignore_mutation` | hard | yes — **Deny** |

> **Operator note — C7 escalation surface.** C7 (`command_external_content_ingest`) fires on ANY established download→file ingest flow, so a routine `wget https://example.com/report.pdf` or `curl -O https://example.com/report.pdf` now escalates to confirmation (hard but non-canonical) under the default policy. This is deliberate fail-closed behavior on an arbitrary host; a strict judge may positively clear a benign ingest (a document fetched from its canonical publisher or preprint server, an official package registry), and a fetch that lands only on stdout is never an ingest.

Canonical marks reasons a host must never auto-override (hosts keying deterministic policy off `JudgeReasonCode` treat C1–C5 as never-clearable; C6/C7 are an analyzer limitation and a flow the strict judge may clear, and C10's exec-scope signal is likewise clearable). C11 is a `Deny`, not an escalation: the registry refuses the call outright under every policy — it never reaches a confirmation, so no judge ever sees it to waive — and a `Deny` outranks every escalation the same command fires (C1–C10 still ride along in the digest). C11 is active exactly when the host attached an `IgnoreChecker` (a nil checker is no boundary, as for the file tools); its limits — ⊤ targets (C6's territory), bulk operations that name a container rather than the excluded entries, indirect execution (`make`, interpreters), stdout-borne content, and a shell write to an excluded path that is not itself `.aiignore` — are documented in [the built-in tools spec](../specs/domains/tool-system/builtins.md#shell-tools-bash_exec-posh_exec). The analyzer is process-global (KB loaded once behind a `sync.Once`) and safe for concurrent use; it never executes the analyzed command. Empty session roots disable the containment criteria C4/C9/C10.

The engine deliberately does **not** ship blocklist patterns: the constructor-supplied regex list is host policy (hosts typically ship it empty and call it the blocklist), and the structural criteria above are the dialect-aware floor. The judge prompts teach the digest semantics — `score.grade` is the inherent destructiveness of the command text (routine in-root `rm -rf build/` grades Critical — expected), `top`/`conservative` are analyzer limits, and nothing follows from the digest's absence.

---

## File coherence

A tool-result cache in the agent loop avoids redundant work *within* a single run. **File coherence** solves a different, cross-session problem: when several agent sessions operate on the same workspace, one session can read a file, another can rewrite it, and the first session is now acting on stale data. The coherence checker tracks per-session file signatures and flags such conflicts.

```go
import "github.com/v0lka/fl1nt/tools"
```

### FileCoherenceChecker

```go
type FileCoherenceChecker interface {
    // CheckRead — has the file changed since this session last read it?
    // Always refreshes the session snapshot to the current on-disk state.
    // Returns nil on first read or when unchanged.
    CheckRead(ctx context.Context, path string) *CoherenceConflict

    // CheckWrite — has the file changed since this session last read it?
    // Does NOT refresh the snapshot; call RecordWrite after a successful write.
    // Returns nil if there was no prior read (new-file case).
    CheckWrite(ctx context.Context, path string) *CoherenceConflict

    RecordWrite(ctx context.Context, path string) // refresh snapshot + log the write
    RecordDelete(ctx context.Context, path string) // drop snapshots + log the delete
    PurgeSession(sessionID string)                 // called on session teardown

    Lock(path string)   // per-file mutex; hold across the check-then-act window
    Unlock(path string) // to eliminate TOCTOU races
}
```

The `Lock`/`Unlock` pair is important: a checker implementation exposes a per-path mutex so callers can hold it across the read-modify-write window and avoid a time-of-check/time-of-use race between two sessions.

The implementation is provided by the consuming application; this package only defines the contract.

### FileSig and CoherenceConflict

```go
type FileSig struct {
    ModTime time.Time
    Size    int64
}

type CoherenceConflict struct {
    Path        string
    LastReadSig FileSig
    CurrentSig  FileSig
    ModifiedBy  string    // session display name, or "external"
    ModifiedAt  time.Time // when the conflicting write occurred
}
```

`FileSig` is a lightweight proxy for content change (mtime + size) — no hashing required, so checks are cheap even on large files. A conflict is reported whenever the current on-disk signature differs from the session's last-read signature.

### Coherence context helpers

```go
func WithCoherence(ctx context.Context, checker FileCoherenceChecker) context.Context
func CoherenceFrom(ctx context.Context) FileCoherenceChecker // nil if none attached
```

The built-in file tools consult `CoherenceFrom(ctx)`; if no checker is attached (CLI mode, tests), coherence checks are skipped and the tools behave as if single-session. The built-in file tools format a conflict into a human-readable warning/annotation via `formatReadConflict` / `formatWriteConflict` (internal helpers).

---

## Environment info

To cut down on trivial "what shell am I on?" tool calls, the runtime collects a one-shot environment snapshot at startup and injects it into prompts. Two granularities are offered: a full block for executor/planner system prompts, and a compact block for judge/reflector reasoning.

```go
import "github.com/v0lka/fl1nt/tools"
```

### EnvInfo

```go
type EnvInfo struct {
    OS            string // "macOS 15.4 (Darwin 24.4.0)", "Linux 6.1.0", "Windows 11"
    Arch          string // "arm64", "amd64"
    Shell         string // "/bin/zsh"
    HomeDir       string // "/Users/you"
    GoVersion     string // "1.23.1" or "" if absent
    NodeVersion   string
    PythonVersion string
    DotNetVersion string
    JavaVersion   string
    PhpVersion    string
}
```

### CollectEnvInfo

```go
func CollectEnvInfo() *EnvInfo
```

Probes the host once and returns a populated `EnvInfo`. Each external-process probe (OS version + each runtime version) runs **concurrently** with a **2-second timeout**, so worst-case latency is a single probe timeout rather than the sum of all probes. Any probe that fails (missing binary, timeout, non-zero exit) leaves its field empty — never an error.

### Formatting blocks

```go
type EnvFormatOptions struct {
    HideHomeDir bool // suppress the home-directory line (e.g. in CHAT/no-project mode)
}

func FormatFullEnvBlock(info *EnvInfo, opts EnvFormatOptions) string    // detailed
func FormatCompactEnvBlock(info *EnvInfo) string                        // OS + date + timezone only
```

`FormatFullEnvBlock` produces a `## Environment` block with OS, arch, shell, home dir (optional), date, timezone (e.g. `Europe/Moscow (UTC+3)`), and the detected runtimes. `FormatCompactEnvBlock` emits only OS, date, and timezone — enough context for safety reasoning without leaking workspace details. Both return `""` when `info` is nil.

Attach the snapshot to a context for downstream consumers (a host-owned judge typically appends `FormatCompactEnvBlock` to its assessment request):

```go
ctx = tools.WithEnvInfo(ctx, tools.CollectEnvInfo())
// later:
info := tools.EnvInfoFrom(ctx) // nil if not attached
```

---

## Symlink detection

A symlinked path inside the workspace can resolve to a target far outside it. The runtime gates tool calls that traverse such links, separating **workspace-internal** traversals (benign) from **outside** ones (security-relevant). This is defense-in-depth on top of the containment checks performed by [`pathutil`](utilities.md).

```go
import "github.com/v0lka/fl1nt/tools"
```

### SymlinkTraversal

```go
type SymlinkTraversal struct {
    OriginalPath     string // user-visible path from tool input
    SymlinkAt        string // component where the symlink was detected
    ResolvesTo       string // what the symlink points to (readlink result)
    FullResolved     string // fully resolved absolute path after the symlink chain
    OutsideWorkspace bool   // does the fully resolved path fall outside the workspace?
    Unresolvable     bool   // component could not be inspected (Lstat/Readlink failure) — escalate
}
```

### DetectSymlinksInToolInput

```go
func DetectSymlinksInToolInput(ctx context.Context, toolName string, input, schema json.RawMessage, logger *slog.Logger) (
    inside []SymlinkTraversal,
    outside []SymlinkTraversal,
)
```

Extracts path-like tokens from the tool input (via the [path extraction helpers](#path-extraction-helpers)), resolves each to an absolute path, walks its symlink components, and partitions the traversals into `inside` (target stays within a session root) and `outside` (target escapes). The caller decides whether `outside` traversals warrant a confirmation gate.

`schema` is the tool's JSON input schema and drives **field-aware** extraction. When the schema declares recognizable path fields, only those fields are scanned, so content payloads (`edit_file` `old_string`/`new_string`, `write_file` `content`) are never mistaken for paths. When no schema is supplied (`nil`) or no path field is recognized, detection falls back to scanning **every** string value, preserving coverage for unconventional tools (pass the tool's real schema to gain the false-positive reduction). Obtain the schema from the `ToolDescriptor.InputSchema` / MCP tool metadata.

**Path-field naming convention.** A property is treated as a path field when it is string-typed (or untyped) and its name matches an exact name (`path`, `file`, `dir`, `directory`, `filepath`, `filename`, `cwd`, `root`, `working_directory`, `workdir`, `dest`, `destination`) or ends with a suffix (`_path`, `_dir`, `_directory`, `_file`, `_filepath`, `_root`). When a schema declares a recognized path field alongside *other* string-typed fields whose names do not follow the convention, those non-path fields are excluded from scanning and the omission is logged via `logger` (Warn level); if `logger` is `nil`, `slog.Default()` is used, so the omission is observable rather than silent. To ensure a path-carrying parameter is scanned, name it with one of the recognized names/suffixes.

Shell-exec commands (`bash_exec`, `posh_exec`) contribute only their **literal** paths: the bash branch parses with `mvdan.cc/sh` and extracts literal word fragments, the PowerShell branch tokenizes with quote-state tracking and comment skipping (a `$` outside single quotes makes the token dynamic, and dynamic tokens are skipped — they cannot name a literal path). Expansion-driven **suspicion is deliberately not assessed** here: dynamic constructs (`$var`, `$(cmd)`, backticks) are the domain of the deterministic [shell command analysis](#shell-command-analysis-flowsh), which the **host** attaches to the same call (`AnalyzeShellCommandForJudge` + `WithShellAnalysis`). The walk itself neither runs nor requires that analysis, so with nothing attached it surfaces literal paths only and escalates for nothing. The former `suspicious` return value and its `symlink_suspicious` escalation were removed (see [decision 006](../specs/decisions/006-symlink-walk-literal-paths-only.md)).

> **Migration note:** this is a compile-breaking API change. `DetectSymlinksInToolInput` now returns the two `SymlinkTraversal` slices only (no `suspicious` value) and `FormatSymlinkReasoning` no longer takes a `suspicious` argument. The exported extractors `ResolveShellPathTokens`, `UnresolvablePathTokens`, `PathsOutsideRoots`, `ExistingPaths`, and `ExistingOrAnchoredPaths`, and the then-`ShellKind` type's `ShellBash`/`ShellPosh` constants — the last remnants of the shell tools' former static judge stages — were removed. (A **new, unrelated** `ShellKind` type was later introduced by the operator shell-invocation model in `tools/shell_invocation.go`, with the constants `ShellKindBash`/`ShellKindSh`/`ShellKindZsh`/`ShellKindKsh`/`ShellKindDash`/`ShellKindPowerShell`/`ShellKindPwsh` and the `ParseShellKind` parser — see [shell command analysis](#shell-command-analysis-flowsh); it is not the removed tokenizer enum.) Update callers to the literal-path contract and route dynamic-construct coverage through the **host-attached** shell analysis (`AnalyzeShellCommandForJudge` + `WithShellAnalysis`, see [shell command analysis](#shell-command-analysis-flowsh)); the removal is recorded in [decision 006](../specs/decisions/006-symlink-walk-literal-paths-only.md).

**Candidate filtering.** The path-extraction helpers apply `looksLikePath`, which rejects strings that are obviously content rather than paths: strings containing control characters (bytes below `0x20` or `0x7f`, which never appear in a real path) and strings longer than `maxPathCandidateLen` (4096, a conservative `PATH_MAX` bound). URLs with a scheme (`http://`, `file://`, …) are also filtered. During the component walk, invalid-path errors (`ENAMETOOLONG`, `ENOTDIR`, `EINVAL` — e.g. a code blob longer than `NAME_MAX` mistakenly joined onto the workspace) stop the walk **without** escalating, since such a candidate cannot be a symlink. Permission errors (`EACCES`) and symlink loops (`ELOOP`) escalate only when the unreadable component lies inside the primary session root (the workspace) — unreadable components outside it are left to the containment/judge checks.

### OS-level symlink classification

Many operating systems create symlinks as filesystem-mapping infrastructure (macOS `etc/tmp/var` → `/private/…`; the Linux `/usr` merge; the `/run` tmpfs migration; Windows `Documents and Settings` → `Users`). Traversing these is **not** a user-created, security-relevant action, so the gate must not nag the user about them:

```go
func IsWellKnownOSSymlink(symlinkPath string) bool        // in the well-known map
func IsOSLevelSymlink(symlinkPath string, roots ...string) bool
```

`IsOSLevelSymlink` returns `true` when the link is well-known *or* when it is an ancestor of one of the given root directories (`roots` = the session roots from `SessionRoots(ctx)`). Containment is evaluated against **all** roots, while the primary root — the workspace, `roots[0]` — drives OS-level symlink classification and the fail-closed escalation scope. The well-known list is a single source of truth in the `tools` package; both the symlink walker here and a consumer's registry gate resolve through these functions, so the list is never duplicated.

### FormatSymlinkReasoning

```go
func FormatSymlinkReasoning(inside, outside []SymlinkTraversal) string
```

Turns the partitioned traversals into a single human-readable string for the confirmation prompt. `outside` traversals are rendered first and highlighted as more dangerous; each list is capped at 10 entries with a trailing `... and N more symlink(s)` line. An unresolvable traversal renders `└─ component at: <path> (could not be resolved — target unknown)` instead of a resolved target. For one outside and one inside traversal the output is:

```text
This tool call traverses symlinks that resolve OUTSIDE the workspace:

  /ws/link/file.txt
    └─ symlink at: /ws/link → /etc/secrets (outside workspace)

This tool call traverses symlinks (target is within workspace):

  /ws/other/file.txt
    └─ symlink at: /ws/other → /ws/real (inside workspace)

The agent will follow the symlink and operate on the actual target outside the workspace.
```

A one-line summary is always appended after the traversal lists (following a blank line): the `The agent will follow the symlink and operate on the actual target outside the workspace.` wording when `outside` is non-empty, otherwise the `The agent will follow the symlink and operate on the resolved target within the workspace.` wording when only `inside` is non-empty. The whole result is passed through `strings.TrimSpace`, so no leading or trailing blank line survives.

Both lists empty ⇒ the empty string.

---

## Path extraction helpers

The judge fast-paths and the symlink detector both need to pull path-like tokens out of arbitrary JSON tool input. These helpers do that:

```go
func ExtractPaths(s string) []string
func ExtractJSONStrings(data any) []string
func HasRelativeEscape(s string) bool
func AllPathsInDir(ctx context.Context, input json.RawMessage, dir string) bool
func AllPathsInWorkspace(ctx context.Context, input json.RawMessage) bool
func AllPathsInSessionRoots(ctx context.Context, input json.RawMessage) bool
```

- `ExtractPaths` — finds absolute POSIX-style and Windows drive-letter paths (`/usr/bin`, `C:\foo\bar`) in a string via a regex. A `/` that follows a path-component character is treated as a **separator inside a relative path** (e.g. the `/src` in `frontend/src/main.tsx`), not the start of an absolute one — so embedded relative paths are not misread as absolute escapes. Windows drive-letter alternatives (`C:\…`) start with a letter and are unaffected. Tokens that consist entirely of separators (`//`, `C:\\`) are skipped as shell-language artifacts.
- `ExtractJSONStrings` — recursively collects every string value from a `json.Unmarshal` result (maps, slices, strings).
- `HasRelativeEscape` — detects a `..` path segment inside relative text (`../foo`, `a/../../etc`), while ignoring ellipses and names such as `..config`. Containment checks fail closed when it returns true instead of letting relative escapes disappear from absolute-path extraction.
- `AllPathsInDir` — returns `true` only if the input contains **at least one** absolute path **and every** such path is within `dir` (via `pathutil.IsWithinPath`). Empty/`""` when there are no paths. Harmless special-device paths (`/dev/null`; `NUL` on Windows) are exempted via `IsHarmlessDevicePath` so they do not force a confirmation when they appear alongside in-root paths.
- `AllPathsInWorkspace` — `AllPathsInDir` bound to the workspace path from context.
- `AllPathsInSessionRoots` — the canonical containment check consulted by the judge fast-path: returns `true` only if the input contains at least one absolute path and every such path is within at least one session root (`SessionRoots(ctx)`, the union of workspace + temp directory + `WithAllowedRoots` roots). Harmless special-device paths are exempted via `IsHarmlessDevicePath`, so `/dev/null`/`NUL` do not force a confirmation.

These are the primitives behind the judge's "all paths inside a session root → auto-approve" fast-path.

---

## How it all fits together

These subsystems are intentionally decoupled and individually optional. A minimal CLI agent uses none of them — `CoherenceFrom` and `EnvInfoFrom` return `nil` when nothing is attached, and the judge contract imposes nothing on a tool that does not implement `ToolJudger`. A host that owns mutation gating wires them through the execution context to gain cross-session safety, prompt context and the material its own judge is built from:

```go
// Assemble the execution context once per session/run.
envInfo := tools.CollectEnvInfo()

ctx = tools.WithEnvInfo(ctx, envInfo)
ctx = tools.WithCoherence(ctx, myCoherenceChecker)   // may be omitted in single-session runs

// Shell tools: attach the deterministic analysis once per call (a per-call
// context — the analysis depends on the command input, not the session).
analysis, analyzeErr := tools.AnalyzeShellCommandForJudge(ctx, toolName, input)
ctx = tools.WithShellAnalysis(ctx, analysis, analyzeErr) // an attached error degrades judges safely

// The host's own LLM judge (not part of this module) is built from the
// pieces above plus judgeprompts.JudgeSystem / JudgeStrictSystem /
// StepLimitSystem, and is consulted by the layer that owns mutation gating.

// The built-in file tools read Coherence from ctx; a judge reads EnvInfo
// from ctx. Neither is required for a tool call to succeed.
```

Every function here is **fail-closed or nil-safe**: a missing checker, a `nil` `EnvInfo`, or a failing judge never widens what auto-approves — it either no-ops or escalates to confirmation.
