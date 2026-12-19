# ADR-022: Lazy Ignore Resolution and the `.aiignore` Access Boundary

## Status

Accepted

## Context

`ignore` resolved `.gitignore`/`.aiignore` eagerly: `NewResolver*` walked the
whole root, compiled every nested ignore file into root-anchored globs and
published an immutable rule list. The walk was the price of correct nested
precedence, and the price had grown unacceptable:

- **Unbounded construction.** A root with hundreds of thousands of entries
  (a module cache, a monorepo vendor tree) took minutes to build; a context
  parameter existed only so a shutdown could abandon the walk.
- **Construction failed on content it never needed.** An unreadable directory
  anywhere beneath the root, or one oversized ignore file, failed the entire
  build — every path under the root then lost its rules.
- **Negation was unsupported.** `!` lines were silently skipped because a
  flat first-match list cannot express "the last match wins".
- **Load-time pruning produced access false negatives.** A directory excluded
  by `.gitignore` (or by a config pattern) was pruned, so a nested `.aiignore`
  beneath it never contributed — a `.aiignore` exclusion, which is an ACCESS
  decision, silently did not apply.

At the same time the two files serve different roles that the resolver did not
model. `.gitignore` is a DISCOVERY filter: it shapes listings, globs and
search, and the authoritative `.gitignore` verdict already exists — git's own,
which honours the global excludes and negation. `.aiignore` is an ACCESS
boundary: whatever it excludes must not be readable by the agent's file tools
or by read-only shell commands, regardless of what any other rule says.

## Decision

**1. Lazy, git-style resolution; no root walk.** `NewResolver*` performs only
root canonicalization (`pathutil.ResolveExistingPrefixStrict`) and the
filesystem case probe. A query loads the ignore files of the directories on
the path's ancestor chain — the root, every intermediate directory and the
directory holding the path — through a per-directory cache
(`dir → {rules with origin, dirMtime, ignore-file mtimes/sizes}`). Entries are
served without I/O inside a short TTL (default 1 s, injectable clock), then
validated by stat and reloaded only when the evidence changed; `Invalidate()`
and `InvalidateDir(abs)` make an edit visible immediately. The cache is bounded
(LRU by directory entry, plus a total cached-rules cap); the per-file caps
(1 MiB, 10 000 rules) are kept and now fail the FILE's layer closed at query
time instead of failing a build. The `*Context` constructors stay as
API-compatible aliases: there is no walk left to cancel, so the context is
checked once, up front.

**2. Git's matching order, per origin.** Within one origin (`.gitignore`,
`.aiignore`, or `config` for `Options.ExtraPatterns`), a deeper directory's
file takes precedence over a shallower one, the last matching rule inside a
file decides, and `!` re-includes what an earlier rule excluded — except that
an excluded ancestor directory decides for everything beneath it and no deeper
rule can re-include it (D1). Each origin is evaluated as its own layer:
`Ignored` is the union of the layers; `IgnoredByAIIgnore` is the `.aiignore`
layer alone.

**3. `.aiignore` is a hard access deny; `.gitignore` is discovery-only.** A
`!` in `.gitignore` or in config patterns never re-includes an `.aiignore`
exclusion, and an `.aiignore` file is consulted for the access verdict even
beneath a directory that a discovery layer excludes. Consumers gate READ access
(file-read tools and read-only shell commands) on `IgnoredByAIIgnore` and take
the `.gitignore` verdict for discovery from git itself. Writes and execution
are governed by their own policies and do not consult `.gitignore` as an
access rule.

**4. Shell reads: scope and limits.** The access boundary covers shell READS
only — a read-only command whose path-shaped operands the shell tool can
extract. Its limits are explicit: the resolver answers path queries and parses
no commands; which operands are reads is the shell analysis' decision (flowsh
criteria), and a read reached through a dynamic construct (command
substitution, a variable, an indirection the analysis cannot resolve) is not
gated by this boundary but by the shell judge's own criteria. A
`chmod`-style write or a process spawn is out of scope here by construction.

**5. Overlapping roots.** `Multi.Ignored` keeps single-root delegation — the
FIRST containing root answers (and `RootFor` returns it), so a nested root's
own configuration never widens or narrows the outer root's discovery verdict.
`Multi.IgnoredByAIIgnore` is the UNION over every containing root (D2): an
access exclusion from any root that contains the path holds, whichever root
`RootFor` would have picked. An undecidable containment check fails closed in
both queries.

**6. Fail closed, per origin.** A path whose real location cannot be proven, a
directory on the chain that cannot be inspected, or an ignore file over its
caps is reported ignored. A file that cannot be read fails only its own
origin: an unreadable `.gitignore` never blinds the `.aiignore` layer.

The consumer-side wiring of decisions 3 and 4 (which tools consult which
query) is implemented by the follow-on changes this record anchors; this
change lands the resolver contract they depend on.

## Consequences

- Construction is O(1) in tree size and cannot fail on subtree content; a
  root with an unreadable or enormous subtree builds instantly.
- First query under a directory costs one directory stat, at most two file
  stats and the reads; steady-state queries inside the TTL do no I/O. Per-query
  cost is independent of sibling count (`BenchmarkResolver_QuerySiblingCount`).
- Edits to an ignore file become visible within the TTL, or immediately after
  `InvalidateDir`/`Invalidate`; a watcher can therefore promise immediacy.
- `!` rules now change verdicts. Rule sets that relied on negation lines being
  inert (none in this repository's consumers) see the git-conformant answer.
- The former pruning false negative is gone: `.aiignore` beneath a
  discovery-excluded directory applies to access queries. Discovery queries
  for paths outside that directory are unaffected (the nested file is never
  loaded for them).
- Cache memory is bounded by `maxCachedDirs`/`maxCachedRules` rather than by
  the tree; a very deep chain or a huge rule set evicts LRU entries, never
  correctness.
- A stat-based TTL cannot see an edit that preserves both size and mtime
  granularity; `InvalidateDir` is the contract for callers that need certainty.

## Alternatives Considered

- **Keep the eager walk, cache by mtime.** Rejected: the walk is the problem —
  minutes on large trees, construction failure on unreadable subtrees, and a
  cancellation API to make the join survivable. Caching the result does not
  help the first build or a cold root.
- **Flat root-anchored glob list with first-match (the previous model).**
  Rejected: first-match cannot express negation, and load-time pruning baked
  access false negatives into `.aiignore` queries.
- **One cross-origin rule list with negation.** Rejected: a `!` in
  `.gitignore` would undo an `.aiignore` exclusion, turning a discovery
  preference into an access override. Per-origin layers keep the hard deny
  hard.
- **Union for `Ignored` as well as `IgnoredByAIIgnore`.** Rejected: `Ignored`
  is the discovery verdict consumed through `IgnoreChecker` under the contract
  "the containing root decides"; making it consult every overlapping root's
  configuration changes existing consumers' answers for a benefit (access)
  that the dedicated query already provides.
- **TTL-only invalidation.** Rejected: a filesystem watcher can see an edit
  the moment it happens; forcing a TTL wait on it would be an arbitrary
  latency. Explicit invalidation plus TTL covers both watcher-driven and
  watcher-less hosts.
- **Unbounded per-directory cache.** Rejected: a long-lived resolver over a
  huge tree would grow with every directory ever queried. The LRU bounds keep
  memory proportional to recent work; eviction costs a reload, never a wrong
  answer.
- **Fail the whole query closed on any file error.** Rejected for per-file
  errors: an oversized `.gitignore` is not evidence that `.aiignore` is
  unreadable; isolating failures per origin keeps the access layer answering
  while the failing layer still fails closed.

## Related

- [../domains/ignore.md](../domains/ignore.md) — the resolver contract this
  decision governs.
- [../domains/safeio.md](../domains/safeio.md) — the non-blocking,
  regularity-checked opens behind every ignore-file read.
- [../domains/pathutil.md](../domains/pathutil.md) — root canonicalization,
  case probing and the containment checks `Multi` relies on.
- [../domains/tool-system/builtins.md](../domains/tool-system/builtins.md) —
  the `IgnoreChecker` consumers of the discovery verdict.
