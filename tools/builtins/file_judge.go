package builtins

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/v0lka/fl1nt/tools"
)

// ---------------------------------------------------------------------------
// .aiignore access boundary (ADR-022 D3)
// ---------------------------------------------------------------------------

// aiIgnoreFileName is the ignore file whose rules form the agent's ACCESS
// boundary. Its sibling .gitignore is discovery-only and never an access
// rule: a .gitignored path passes every judge below untouched, and so does a
// write to .gitignore itself.
const aiIgnoreFileName = ".aiignore"

// aiIgnoredPathOutcome builds the Deny outcome for a target excluded by an
// .aiignore rule. The registry turns a Deny into a flat, policy-independent
// refusal (no confirmation), so Severity is informational only; it is hard
// because the boundary is a fired access control. The prose names the refused
// path and the rule SOURCE — the resolver reports a verdict, not the matching
// line — and the registry appends the typed code.
func aiIgnoredPathOutcome(absPath string) tools.JudgeOutcome {
	return tools.JudgeOutcome{
		Deny:       true,
		Reason:     "path is excluded by an " + aiIgnoreFileName + " rule (agent access boundary): " + absPath,
		Severity:   tools.JudgeSeverityHard,
		ReasonCode: tools.ReasonCodeAIIgnoredPath,
	}
}

// aiIgnoreMutationOutcome builds the Deny outcome for a mutating call whose
// target IS an .aiignore file: the boundary's own rules are not model-mutable,
// otherwise the model could delete or rewrite the very rules that exclude it.
func aiIgnoreMutationOutcome(absPath string) tools.JudgeOutcome {
	return tools.JudgeOutcome{
		Deny:       true,
		Reason:     "refusing to modify " + aiIgnoreFileName + " — the agent access boundary's own rules are not model-mutable: " + absPath,
		Severity:   tools.JudgeSeverityHard,
		ReasonCode: tools.ReasonCodeAIIgnoreMutation,
	}
}

// isAIIgnoreFile reports whether absPath names an .aiignore file at any depth.
// The base-name comparison follows the session's case-sensitivity flag
// ([tools.CaseInsensitivePathsFrom]): on a case-insensitive filesystem
// ".AIIGNORE" IS the ignore file and is refused; on a case-sensitive one it
// is an unrelated dotfile and passes.
func isAIIgnoreFile(ctx context.Context, absPath string) bool {
	base := filepath.Base(absPath)
	if tools.CaseInsensitivePathsFrom(ctx) {
		return strings.EqualFold(base, aiIgnoreFileName)
	}
	return base == aiIgnoreFileName
}

// aiIgnoreBoundaryActive reports whether the .aiignore boundary is in force
// for this session: it is exactly when the host attached an ignore checker.
// Without one there are no .aiignore rules at all — nothing is denied, not
// even a write to a file named .aiignore (which would be inert) — so a host
// that never wired the checker keeps its pre-boundary behaviour byte for byte.
func aiIgnoreBoundaryActive(ctx context.Context) bool {
	return tools.IgnoreCheckerFrom(ctx) != nil
}

// aiIgnored reports whether absPath crosses the .aiignore access boundary.
// The verdict is the context checker's IgnoredByAIIgnore — the .aiignore
// layer ALONE, so a .gitignore rule never trips it and a "!" in any other
// layer never lifts it. A nil checker (none attached) means no .aiignore
// rules exist: nothing is denied and the tools keep their pre-boundary
// behaviour. isDir selects directory-only patterns ("secrets/") for the leaf;
// an excluded ancestor directory decides for everything beneath it whatever
// isDir says.
func aiIgnored(ctx context.Context, absPath string, isDir bool) bool {
	checker := tools.IgnoreCheckerFrom(ctx)
	if checker == nil {
		return false
	}
	return checker.IgnoredByAIIgnore(absPath, isDir)
}

// pathIsDir reports whether absPath is an existing directory (false for a
// missing or non-directory path), so a read-side judge can evaluate
// directory-only .aiignore patterns for a leaf whose kind the tool does not
// fix in advance (glob/ripgrep search a directory, read_file a file).
func pathIsDir(absPath string) bool {
	info, err := os.Stat(absPath)
	return err == nil && info.IsDir()
}

// judgeAIIgnoreRead is the read-side boundary: when any spelling of the
// target is .aiignore-excluded the call is DENIED (ai_ignored_path). It runs
// BEFORE the containment check, which would otherwise auto-allow an in-root
// path. spellings are the target's absolute locations — the path as resolved
// by the caller and, when different, its symlink-resolved location — so
// neither an alias pointing into an excluded tree nor an excluded alias
// pointing out of one is read through.
func judgeAIIgnoreRead(ctx context.Context, isDir bool, spellings ...string) (tools.JudgeOutcome, bool) {
	for _, spelling := range spellings {
		if aiIgnored(ctx, spelling, isDir) {
			return aiIgnoredPathOutcome(spelling), true
		}
	}
	return tools.JudgeOutcome{}, false
}

// aiIgnoreMutationSpelled is the mutation gate on the path AS SPELLED, before
// any symlink resolution: write_file and edit_file resolve a final-component
// symlink and write THROUGH it (edit rewrites the target; write renames over
// the resolved target), so a link NAMED ".aiignore" whose target lies
// elsewhere would let the model rewrite the ignore rules via that target.
// The NAME is what must be refused. Returns the Deny outcome
// (ai_ignore_mutation) when the spelling's final component is .aiignore.
func aiIgnoreMutationSpelled(ctx context.Context, spelled string) (tools.JudgeOutcome, bool) {
	if !aiIgnoreBoundaryActive(ctx) || spelled == "" {
		return tools.JudgeOutcome{}, false
	}
	// Only the final component matters, and it is invariant under lexical
	// cleaning (a ".." or "." tail is folded away, never renamed).
	cleaned := filepath.Clean(spelled)
	if !isAIIgnoreFile(ctx, cleaned) {
		return tools.JudgeOutcome{}, false
	}
	return aiIgnoreMutationOutcome(cleaned), true
}

// judgeAIIgnoreWrite is the write-side boundary on a RESOLVED target: the
// mutation gate first (a symlink whose TARGET is an .aiignore file — edit_file
// writes through it, write_file renames over it), then the excluded-target
// deny. isDir is the calling tool's notion of the target (a directory for
// create_directory/delete_directory, a file otherwise) so a not-yet-existing
// target still evaluates directory-only patterns correctly; when the target
// EXISTS its real kind wins, so an existing excluded directory is refused by
// every mutating tool alike, and a directory-only rule ("drafts/") never
// matches a same-named FILE target (git's own semantics).
func judgeAIIgnoreWrite(ctx context.Context, absPath string, isDir bool) (tools.JudgeOutcome, bool) {
	if !aiIgnoreBoundaryActive(ctx) {
		return tools.JudgeOutcome{}, false
	}
	if isAIIgnoreFile(ctx, absPath) {
		return aiIgnoreMutationOutcome(absPath), true
	}
	if aiIgnored(ctx, absPath, isDir || pathIsDir(absPath)) {
		return aiIgnoredPathOutcome(absPath), true
	}
	return tools.JudgeOutcome{}, false
}

// softOutcome wraps an (allowed, reason) pair from a containment check into a
// JudgeOutcome with soft severity and the passed reason code: path-locality
// escalations are advisory — the operation may be legitimate, only its scope
// is in question. Allowed outcomes pass an empty code (nothing to classify);
// denied outcomes carry the code matching their escalation branch.
func softOutcome(allowed bool, reason string, code tools.JudgeReasonCode) tools.JudgeOutcome {
	return tools.JudgeOutcome{Allow: allowed, Reason: reason, Severity: tools.JudgeSeveritySoft, ReasonCode: code}
}

// hardOutcome wraps an (allowed, reason) pair into a JudgeOutcome with hard
// severity and the passed reason code. Used for unassessable inputs ("cannot
// determine target path") — mirroring the web_fetch judge's "cannot determine
// target URL" — because an input that cannot be assessed at all must never be
// auto-resolved by Smart Approve or weakened by the advisory judge
// (JudgeSeverityHard contract in tools/safety.go).
func hardOutcome(allowed bool, reason string, code tools.JudgeReasonCode) tools.JudgeOutcome {
	return tools.JudgeOutcome{Allow: allowed, Reason: reason, Severity: tools.JudgeSeverityHard, ReasonCode: code}
}

// judgeWriteInSessionRoots checks whether a write operation targets a path
// inside the session workspace or the session temp directory. Both roots are
// treated as equal peers: writes inside either are auto-approved (when
// auto_approve_workspace_writes is enabled); writes outside both escalate to
// user confirmation. Returns an allowed outcome if permitted, or a denied
// outcome with an explanatory reason to defer to the confirmation flow.
//
// .aiignore boundary: the resolved target is refused outright (Deny, never an
// escalation) when it is an .aiignore file (ai_ignore_mutation) or is excluded
// by an .aiignore rule (ai_ignored_path), BEFORE the git-internal guard and
// the containment check run — a Deny is the stronger outcome, and an in-root
// path would otherwise auto-approve. targetIsDir is the calling tool's notion
// of the target (true for create_directory), so directory-only patterns apply
// to a directory that does not exist yet.
//
// Git-internal guard: a target whose resolved path contains a ".git" path
// component (case-insensitively) at or below the workspace root or any
// additional allowed root escalates as a HARD reason
// ([tools.ReasonCodeGitInternal]) before the soft containment check runs —
// mutating the repository's object database, refs, config, or hooks can
// rewrite history or plant executable code, so the escalation must never be
// auto-resolved, only confirmed interactively. This mirrors the symlink-escape
// control's severity contract and covers every mutating file tool that routes
// through this judge (write_file, edit_file, delete_file, create_directory,
// delete_directory).
func judgeWriteInSessionRoots(ctx context.Context, path string, targetIsDir bool) tools.JudgeOutcome {
	absPath, err := filepath.Abs(path)
	if err != nil {
		// Cannot determine path — fail closed and escalate to confirmation
		// (mirrors the read-side judge). Unassessable input is hard: it must
		// not be auto-resolved by Smart Approve.
		return hardOutcome(false, "cannot determine target path", tools.ReasonCodeUnassessablePath)
	}
	absPath = filepath.Clean(absPath)
	if resolved, evalErr := filepath.EvalSymlinks(absPath); evalErr == nil {
		absPath = resolved
	} else {
		parentDir := filepath.Dir(absPath)
		if resolvedParent, parentErr := filepath.EvalSymlinks(parentDir); parentErr == nil {
			absPath = filepath.Join(resolvedParent, filepath.Base(absPath))
		}
	}

	// .aiignore access boundary — a flat refusal, ahead of every escalation.
	if outcome, denied := judgeAIIgnoreWrite(ctx, absPath, targetIsDir); denied {
		return outcome
	}

	// Hard git-internal guard: fires on the fully resolved path so a symlink
	// into the workspace's .git is caught just like a literal path.
	if isPathInGitDir(ctx, absPath) {
		return hardOutcome(false,
			"target path is inside git internals (.git): "+absPath,
			tools.ReasonCodeGitInternal)
	}

	if isPathInSessionRoots(ctx, absPath) {
		return softOutcome(true, "target is within session workspace or temp directory", "")
	}
	return softOutcome(false, formatOutsideRootsError(absPath).Error(), tools.ReasonCodeOutsideSessionRoots)
}

// judgeWriteInSessionRootsUnresolved is the destructive-tools variant of
// judgeWriteInSessionRoots: it judges the path exactly as spelled in its
// final component (only the parent directory is symlink-resolved), mirroring
// the POSIX rm semantics of delete_file/delete_directory — those tools unlink
// the path itself, never a symlink's target, so containment and the
// git-internal guard must be evaluated against the LINK path, not the
// fully-resolved target. A symlink whose target leaves the session roots
// still escalates (soft outside_session_roots): isPathInSessionRoots resolves
// through the link, so only confirming users reach the unlink — which then
// removes just the link. A dangling link is judged by its longest existing
// prefix (its parent), so it is auto-approved like any other in-root path.
//
// .aiignore boundary: identical to judgeWriteInSessionRoots, evaluated on the
// path as spelled in its final component — so a link NAMED ".aiignore" is a
// mutation (removing it removes the ignore file), and an excluded target is
// refused, both as a Deny ahead of the git guard and the containment check.
func judgeWriteInSessionRootsUnresolved(ctx context.Context, path string, targetIsDir bool) tools.JudgeOutcome {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return hardOutcome(false, "cannot determine target path", tools.ReasonCodeUnassessablePath)
	}
	absPath = filepath.Clean(absPath)
	if resolvedParent, parentErr := filepath.EvalSymlinks(filepath.Clean(filepath.Dir(absPath))); parentErr == nil {
		absPath = filepath.Join(resolvedParent, filepath.Base(absPath))
	}

	// .aiignore access boundary — a flat refusal, ahead of every escalation.
	if outcome, denied := judgeAIIgnoreWrite(ctx, absPath, targetIsDir); denied {
		return outcome
	}

	if isPathInGitDir(ctx, absPath) {
		return hardOutcome(false,
			"target path is inside git internals (.git): "+absPath,
			tools.ReasonCodeGitInternal)
	}

	if isPathInSessionRoots(ctx, absPath) {
		return softOutcome(true, "target is within session workspace or temp directory", "")
	}
	return softOutcome(false, formatOutsideRootsError(absPath).Error(), tools.ReasonCodeOutsideSessionRoots)
}

// judgeReadInSessionRootsForPath is the shared containment core for read-side
// judges: it makes the path absolute, resolves symlinks (falling back to the
// resolved parent for not-yet-existing paths), and checks session-root
// membership. Callers supply a non-empty path already resolved according to
// the tool's own semantics (e.g. glob/ripgrep defaulting an empty `path` to
// the workspace root); path resolution and validation are the caller's
// responsibility so each tool can apply its own defaults.
//
// Returns an allowed outcome to auto-execute, or a denied outcome to escalate
// to user confirmation.
//
// .aiignore boundary: the target — both the spelling handed in and, when
// different, its symlink-resolved location — is refused outright (Deny,
// ai_ignored_path, never an escalation) when an .aiignore rule excludes it,
// BEFORE the containment check, which would otherwise auto-allow an in-root
// path. The leaf's kind comes from the filesystem so directory-only patterns
// apply to a directory target (list_directory, a glob/ripgrep search root).
func judgeReadInSessionRootsForPath(ctx context.Context, resolvedPath string) tools.JudgeOutcome {
	absPath, err := filepath.Abs(resolvedPath)
	if err != nil {
		// Cannot determine path — fail closed and escalate to confirmation.
		// Unassessable input is hard (see hardOutcome).
		return hardOutcome(false, "cannot determine target path", tools.ReasonCodeUnassessablePath)
	}
	spelled := filepath.Clean(absPath)
	absPath = spelled
	if evaled, evalErr := filepath.EvalSymlinks(absPath); evalErr == nil {
		absPath = evaled
	} else {
		parentDir := filepath.Dir(absPath)
		if resolvedParent, parentErr := filepath.EvalSymlinks(parentDir); parentErr == nil {
			absPath = filepath.Join(resolvedParent, filepath.Base(absPath))
		}
	}

	// .aiignore access boundary — a flat refusal, ahead of the containment check.
	if outcome, denied := judgeAIIgnoreRead(ctx, pathIsDir(absPath), spelled, absPath); denied {
		return outcome
	}

	if isPathInSessionRoots(ctx, absPath) {
		return softOutcome(true, "read-only file operation within session workspace or temp directory", "")
	}

	return softOutcome(false, formatOutsideRootsError(absPath).Error(), tools.ReasonCodeOutsideSessionRoots)
}

// judgeReadInSessionRoots checks whether a read operation targets a path inside
// the session workspace or the session temp directory, for tools whose `path`
// parameter is REQUIRED (read_file, list_directory). Both roots are treated as
// equal peers: reads inside either auto-execute without confirmation; reads
// outside escalate to user confirmation. A missing `path` fails closed.
//
// Returns an allowed outcome to auto-execute, or a denied outcome to escalate
// to user confirmation.
func judgeReadInSessionRoots(ctx context.Context, input json.RawMessage) tools.JudgeOutcome {
	return judgeReadWithPathDefault(ctx, input, false)
}

// judgeReadInSessionRootsOptionalPath is the read-side judge for tools whose
// `path` parameter is OPTIONAL and defaults to the workspace root when omitted
// (glob, ripgrep). An omitted `path` resolves to the workspace — the safest
// case — and is auto-approved; an explicit path is validated and checked for
// session-root membership like the required variant. If no workspace is
// available, the call fails closed.
//
// Returns an allowed outcome to auto-execute, or a denied outcome to escalate
// to user confirmation.
func judgeReadInSessionRootsOptionalPath(ctx context.Context, input json.RawMessage) tools.JudgeOutcome {
	return judgeReadWithPathDefault(ctx, input, true)
}

// judgeReadWithPathDefault is the shared implementation for the read-side
// judges. When pathOptional is true, an empty `path` is resolved to the
// workspace root (matching the Execute semantics of glob/ripgrep); otherwise
// an empty `path` fails closed.
func judgeReadWithPathDefault(ctx context.Context, input json.RawMessage, pathOptional bool) tools.JudgeOutcome {
	var params struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal(input, &params); err != nil {
		// Cannot determine path — fail closed and escalate to confirmation.
		// Unassessable input is hard (see hardOutcome).
		return hardOutcome(false, "cannot determine target path", tools.ReasonCodeUnassessablePath)
	}

	if params.Path == "" {
		if !pathOptional {
			return hardOutcome(false, "cannot determine target path", tools.ReasonCodeUnassessablePath)
		}
		ws := tools.WorkspacePathFrom(ctx)
		if ws == "" {
			return hardOutcome(false, "cannot determine target path", tools.ReasonCodeUnassessablePath)
		}
		return judgeReadInSessionRootsForPath(ctx, ws)
	}

	resolved := resolvePath(ctx, params.Path)
	if err := validateResolvedPath(resolved); err != nil {
		return softOutcome(false, err.Error(), tools.ReasonCodeOutsideSessionRoots)
	}
	return judgeReadInSessionRootsForPath(ctx, resolved)
}
