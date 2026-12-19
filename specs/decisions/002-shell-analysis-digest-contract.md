# ADR-002: Shell-analysis digest contract

## Status

Accepted — amended by [ADR-022](./022-lazy-ignore-resolution-and-aiignore-access-boundary.md) (`.aiignore` access boundary, criterion C11): the digest gains the additive criterion C11, whose two codes (`ai_ignored_path`, `ai_ignore_mutation`) are recorded in the existing `criteria` array exactly like every other fired criterion; no field is gained, lost or reshaped, and the signature keeps its `sig1` component set (the new codes are values of the existing `crit=` component), so the schema tag stays `fl1nt-shell-analysis/v1` — a consumer that ignores unknown codes parses the digest unchanged, and the tag is bumped only when a field changes shape. C11's distinct outcome (a `Deny`, which the registry turns into a flat refusal rather than an escalation) is carried by the analysis outcome, never by the digest.

## Context

The shell-exec tools (`bash_exec`, `posh_exec`) run every command through a deterministic analyzer before a judge sees it. The analyzer returns a frozen effect report; the digest is the compact, judge-facing projection of that report. It crosses a boundary: it is produced here, forwarded by the advisory and strict judges (wrapped in an untrusted-content envelope), and a host may persist it, compare it and memoize verdicts on it.

That makes three properties load-bearing. The digest is the input of a security control, so its criteria — not its prose — carry the verdict and its canonicality. It is wire-visible, so a shape change must be detectable by a consumer rather than silently reinterpreted. And it must stay bounded and free of attacker-controlled echoes, because it is rendered to an LLM and stored by a host.

The schema tag previously carried the name of the codebase the analyzer was extracted from. Under [decision 001](./001-consumer-agnostic-boundary.md) a consumer-side origin cannot appear in a wire contract, so the tag is re-qualified by this repository's own name and re-based at version 1.

## Decision

**Schema tag.** `ShellDigestSchemaVersion` is `fl1nt-shell-analysis/v1` — qualified by this repository's name, versioned monotonically. The tag is bumped whenever the digest gains, loses or reshapes a field. Version 1 is the baseline recorded by this ADR and covers every field listed below, including the exec-scope criterion and both network data-flow key sets. A consumer that does not recognize the tag treats the digest as opaque evidence instead of parsing it.

**Shape.** `ShellAnalysisDigest` carries, in this order:

| Field | Content |
| ----- | ------- |
| `schemaVersion` | the tag above |
| `lang` | the analyzed dialect (`bash`, `powershell`) |
| `top`, `conservative` | whether the analysis degraded to an unknown/over-approximated result |
| `reason` | the analyzer's degradation reason, when any |
| `commands` | the number of statements the analyzer accounted for |
| `resolution` | `invoked`, `kind`, `name` of the command the analysis resolved to |
| `effects` | one bounded record per effect: `kind`, `mode`, `certainty`, `targets`, `arbitrary`, `reversible` |
| `score` | the analyzer's composite score (`destructiveness`, `irreversibility`, `breadth`, `influence`, `exfil`, `confidence`, `reversible`, `grade`) |
| `exfilPairs` | credential-exfiltration pairings, as the stable source/sink keys of the paired effects |
| `cradleFlows` | established network→code-execution flows (source/sink keys) — the evidence behind C5 |
| `ingestFlows` | established network→filesystem flows (source/sink keys) — the evidence behind C7 |
| `destructive` | matched destructive-command knowledge-base entries: `command`, `spec`, `class` |
| `criteria` | every fired criterion: `fired` (a stable `JudgeReasonCode`), `severity`, `canonical` |
| `workspaceScopedVerification` | the verification marker (below) |
| `signature` | the deterministic effect signature (below) |

The digest contains no echo of the raw command, no taint detail and no why-trace; effect keys are the only command-derived text, and they are structural. The score and grade travel for context and are deliberately **not** decision thresholds: criteria fire on structural facts (effect kinds, targets, knowledge-base classes), never on a score threshold.

**Criteria.** Criteria are evaluated in the fixed priority order C1–C10; every fired criterion is recorded, and the winner is the highest-severity fired criterion with ties broken by that fixed order, so a hard criterion is never dominated by a lower-numbered soft one. Canonicality is part of the contract: C1–C5 are hard **and** canonical — a host must never auto-override them; C6 (unbounded analysis), C7 (external-content ingest) and C10 (exec scope) are hard but **non-canonical** — a strict judge may clear them; C8/C9 are soft scope questions. Published reason codes are never renamed or reused; a new classification adds a new code (see [contracts/tools.md](../contracts/tools.md)).

**C5 — download cradle.** Fires only on an established network→code-execution **flow** the analysis proved: fetched content reaching a shell or interpreter (a pipe to a shell, a sourced or process-substituted fetch, a command-substitution sink). A bare network-effect/code-execution co-occurrence does not fire it, because a canonical verdict must rest on a proven flow. `cradleFlows` surfaces the flows themselves so a judge sees what the analysis proved.

**C7 — external-content ingest.** Fires only on an established network→filesystem **flow**: a download client (`curl -o`/`-O`, `wget -O`/default) wrote content it fetched over the network to a file. A fetch to stdout is not an ingest and yields no entry in `ingestFlows`.

**C10 — exec scope.** Fires on a direct code-execution or process-spawn effect whose path-shaped concrete targets resolve outside the session roots, consults only those path-shaped targets (CLI noise is discarded by a path-shape check), and requires an explicitly bounded report — so it never co-fires with the C6 unbounded-analysis shape. Empty session roots disable the containment criteria entirely rather than reading "no roots" as "unbounded".

**Workspace-scoped verification marker.** `workspaceScopedVerification` is deterministic positive evidence for a judge when a verification-driver run over the session roots escalates anyway. Every condition must hold; any miss leaves the marker off (fail-closed):

- session roots are attached;
- the report is not unknown/over-approximated, and every statement is accounted for (`len(CommandCalls) == Commands` — sinks, code-executing builtins, user functions and dynamically named commands break the count and are exactly the forms whose effects the analyzer cannot see);
- every resolved binary is catalogued: at least one verification driver plus any number of benign plumbing utilities, each passing its argument screens; package runners and `node_modules/.bin` wrappers normalize to the driven binary;
- every path-shaped file operand, call argument and write-redirection target resolves inside a session root (the raw device tree is exempt);
- every environment assignment names a safe variable and carries a safe literal value;
- no network effect of any kind, no write to a dependency-manifest file, and no unresolved expansion — a ⊤ target is tolerated only on a code-execution effect (the unknown-driver signature).

The marker is evidence only: it never suppresses a criterion. A shape that still escalates on C6 keeps the judge in the loop while the marker supplies context; a shape that breaks the call-coverage condition keeps the marker off so the judge decides without positive evidence.

**Effect signature.** `signature` is the comparable identity of a command's *effect*, not of its text, so a verdict memoized on it survives a retry through an equivalent spelling while separating genuinely different commands. It is the union of four components — the catalogued verification drivers invoked (binary plus subcommand for subcommand-scoped drivers), the canonical effect set (`Kind|Mode|[targets]` plus reversibility, staging-folded), the fired criteria codes (sorted), and the verification marker — rendered as one string under the format tag `sig1`, bumped when the component set changes. Every component is sorted and deduplicated, so the rendering is a pure function of the analysis. The signature is evidence for memoizing verdicts; it never suppresses a criterion and never overrides canonicality.

**Failure mode.** An unsupported tool name or dialect, an unparsable tool input, or a failed knowledge-base load is an error; callers fail closed on it. The judge reports the hard canonical `command_analysis_unavailable` reason when the analysis it needs is unavailable, and an unsupported shell kind is rejected at tool construction rather than silently dropping the deterministic floor.

## Consequences

- Consumers get two stable handles: the criteria decide the verdict and its canonicality, the signature supports verdict memoization; both are documented contract, not implementation detail.
- Field additions are cheap for a consumer that ignores unknown fields, but the tag bump makes the change explicit and the digest never silently changes meaning under a fixed tag.
- The marker gives a judge positive evidence for the everyday workspace verification loop without removing the judge from the loop, because C6 keeps escalating and the marker cannot clear it.
- Cost: two format tags (schema and signature) must be kept in step; the criteria set is closed and a new classification costs a new reason code plus the digest field that exposes its evidence.
- The digest grows only by structural facts, so its size is bounded by the analysis rather than by the length of the command.

## Alternatives Considered

- **Leave the digest unversioned.** Rejected: a consumer cannot then distinguish a shape change from a parse bug, and a stored digest would be reinterpreted under a different meaning.
- **Echo the raw command in the digest.** Rejected: the digest is rendered to an LLM judge and persisted by hosts; echoing attacker-controlled text duplicates the untrusted input with no evidentiary gain over the structural effect keys.
- **Fire C5 on a network/code-execution co-occurrence.** Rejected: a co-occurrence is not a flow, so a canonical hard block would rest on a guess; keying on the proven flow keeps canonical verdicts defensible.
- **Let the verification marker clear C6.** Rejected: the marker exists to explain a limitation, not to remove the judge from exactly the case it flags; inference from an analysis limitation must stay a judge question.
- **Tag the digest without a repository qualifier.** Rejected: an unqualified tag is mintable by any codebase, so two independent producers could publish colliding tags with different shapes — the qualifier makes the tag unambiguous on the wire and satisfies [decision 001](./001-consumer-agnostic-boundary.md).
- **Drive the criteria from the analyzer's score/grade.** Rejected: scores are heuristics with tunable weights; criteria keyed on structural facts stay stable when the scoring model is retuned.

## Related

- [decision 001](./001-consumer-agnostic-boundary.md) — the naming boundary the schema tag follows
- [domains/tool-system/builtins.md](../domains/tool-system/builtins.md) — the shell-exec tools, the judge criteria table and the reason-code catalogue
- [contracts/tools.md](../contracts/tools.md) — `JudgeReasonCode`, `StrictJudgeRequest.AnalysisContext`, and the "published codes are never renamed" rule
- [domains/security.md](../domains/security.md) — the untrusted-content boundary the digest is wrapped in

## Amendment (Go-only egress provenance)

*2026-12-05.* `ShellEffectDigest.Provenance` optionally lists the distinct, sorted Flowsh PowerShell `NetEgress` rule IDs for that effect key: `ps.net.egress.opaque-body` (text marker in an opaque body), `ps.net.egress.method-name` (method-name match without a resolved receiver type), and `ps.net.egress.modeled` (modeled egress, possibly with an unresolved target). Mixed evidence is retained. The pinned Flowsh v0.9.1 does not emit these rule IDs, so provenance is unavailable in standalone builds with that version. Missing or unknown rules are not evidence of a modeled operation. No rule proves that a transfer ran. The field is excluded from JSON; the v1 judge wire, signature, score, criteria, and network flow roles are unchanged.

## Amendment (Go-only egress provenance emitted)

*2026-12-15.* Flowsh v0.10.0 is pinned. It emits the classified PowerShell `NetEgress` rule IDs introduced in v0.9.2, so `ShellEffectDigest.Provenance` is now populated in standalone builds. The allowlist, mixed-evidence retention, JSON exclusion and decision semantics above are unchanged.

## Historical Note

*2026-12-03.* The judge surface named in `Related` above is no longer in this repository. `StrictJudgeRequest` and its `AnalysisContext` field do not exist here. The digest's current path is: `tools.AnalyzeShellCommandForJudge` (or `tools.AnalyzeShellCommandForJudgeWithDialect`) produces a `tools.ShellAnalysis`; `tools.WithShellAnalysis` attaches it to the request context; `tools.ShellAnalysisFrom` reads it back; and `tools.ShellJudgeOutcome(ctx, toolName)` turns it into the deterministic `tools.JudgeOutcome` (failing closed with `ReasonCodeCommandAnalysisUnavailable` when the attachment carries an error). The LLM-powered advisory/strict judges themselves are not part of this module — only their prompt templates remain, as the exported strings `JudgeSystem`, `JudgeStrictSystem` and `StepLimitSystem` in `tools/judgeprompts`. The digest, its schema tag, its criteria and its signature are unchanged by that move.
