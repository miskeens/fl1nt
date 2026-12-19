package tools

import (
	"context"

	"github.com/v0lka/fl1nt/pathutil"
)

// This file carries the session context plumbing consumed by the dispatch
// layer: the workspace/temp-dir/allowed-roots/ignore state every
// path-containment check consults, plus the task description.

// workspacePathKey is the context key for the session workspace path.
type workspacePathKey struct{}

// WithWorkspacePath returns a new context with the session workspace path
// attached. It also probes the filesystem at the workspace root (via
// [pathutil.DetectCaseInsensitive]) to auto-attach the session-wide
// case-folding flag, so path-containment checks correctly treat case-insensitive
// filesystems (macOS APFS, Windows NTFS) and case-sensitive ones (Linux ext4)
// according to their actual behaviour rather than a hardcoded assumption.
//
// The probe climbs to the nearest existing ancestor when the workspace does
// not exist yet, and fails safe to case-sensitive when detection is impossible.
// Its result is memoized per directory for the process lifetime, so repeated
// calls never re-create the temporary probe file — but hosts that attach a
// workspace on every request should still prefer resolving the flag once and
// using [WithWorkspacePathNoProbe] plus [WithCaseInsensitivePaths].
// Hosts may override the auto-detected value with [WithCaseInsensitivePaths]
// after this call (last-writer-wins).
func WithWorkspacePath(ctx context.Context, path string) context.Context {
	ctx = context.WithValue(ctx, workspacePathKey{}, path)
	if path != "" {
		ctx = WithCaseInsensitivePaths(ctx, pathutil.DetectCaseInsensitive(path))
	}
	return ctx
}

// WithWorkspacePathNoProbe attaches the session workspace path WITHOUT probing
// the filesystem for case-sensitivity. Use this when the caller has already
// determined (or wishes to override) case-sensitivity via
// [WithCaseInsensitivePaths], to avoid the one-time probe cost. Equivalent to
// attaching the raw value as in earlier versions.
func WithWorkspacePathNoProbe(ctx context.Context, path string) context.Context {
	return context.WithValue(ctx, workspacePathKey{}, path)
}

// WorkspacePathFrom extracts the session workspace path from the context.
// Returns an empty string if not found.
func WorkspacePathFrom(ctx context.Context) string {
	if v, ok := ctx.Value(workspacePathKey{}).(string); ok {
		return v
	}
	return ""
}

// tempDirKey is the context key for the temporary directory path.
type tempDirKey struct{}

// WithTempDir returns a new context with the temporary directory path attached.
func WithTempDir(ctx context.Context, path string) context.Context {
	return context.WithValue(ctx, tempDirKey{}, path)
}

// TempDirFrom extracts the temporary directory path from the context.
// Returns an empty string if not found.
func TempDirFrom(ctx context.Context) string {
	if v, ok := ctx.Value(tempDirKey{}).(string); ok {
		return v
	}
	return ""
}

// allowedRootsKey is the context key for additional containment roots
// (auxiliary working directories) that are treated as peers of the workspace
// and temp directory by every path-containment check. Roots must be absolute.
type allowedRootsKey struct{}

// WithAllowedRoots attaches additional containment roots (auxiliary working
// directories) to the context. Operations inside any of these roots are
// treated the same as the workspace and temp directory (auto-allow in the
// judge fast-path, no confirmation for path-local AlwaysAllow tools). Roots
// must be absolute paths.
func WithAllowedRoots(ctx context.Context, roots []string) context.Context {
	return context.WithValue(ctx, allowedRootsKey{}, roots)
}

// AllowedRootsFrom extracts the additional containment roots. Returns nil if none set.
func AllowedRootsFrom(ctx context.Context) []string {
	if v, ok := ctx.Value(allowedRootsKey{}).([]string); ok {
		return v
	}
	return nil
}

// IgnoreChecker reports whether an absolute path is ignored by the ignore
// rules of the root that contains it, through two queries with different
// roles (ADR-022 D3):
//
//   - Ignored is the DISCOVERY verdict — the union of the `.gitignore`,
//     `.aiignore` and host-config layers. Read-style tools (glob, ripgrep)
//     consult it to honour ignore rules for both the workspace and any
//     work-directory root.
//   - IgnoredByAIIgnore is the `.aiignore` layer alone — the ACCESS boundary.
//     The structured file tools' judges consult it first and refuse the call
//     outright when it reports true (tools.ReasonCodeAIIgnoredPath); a `!` in
//     any other layer never re-includes an `.aiignore` exclusion, and a
//     `.gitignore`d path never trips it.
//
// It is satisfied structurally by github.com/v0lka/fl1nt/ignore.Resolver and
// ignore.Multi, so it is plumbed through tool context without the tools
// package taking a direct dependency on the ignore package.
type IgnoreChecker interface {
	Ignored(absPath string, isDir bool) bool
	IgnoredByAIIgnore(absPath string, isDir bool) bool
}

// ignoreCheckerKey is the context key for the session ignore checker.
type ignoreCheckerKey struct{}

// WithIgnoreChecker returns a new context with the ignore checker attached.
// Passing a nil checker is equivalent to not attaching one: downstream tools
// treat a missing checker as "no ignore filtering" and preserve their default
// behaviour.
func WithIgnoreChecker(ctx context.Context, checker IgnoreChecker) context.Context {
	return context.WithValue(ctx, ignoreCheckerKey{}, checker)
}

// IgnoreCheckerFrom extracts the ignore checker from the context. Returns nil
// when none is attached; callers MUST then skip ignore filtering and keep
// their pre-ignore behaviour (graceful, no regression). For the access
// boundary this means a nil checker carries no `.aiignore` rules at all:
// nothing is denied and the file tools behave exactly as before the boundary
// existed.
func IgnoreCheckerFrom(ctx context.Context) IgnoreChecker {
	if v, ok := ctx.Value(ignoreCheckerKey{}).(IgnoreChecker); ok {
		return v
	}
	return nil
}

// SessionRoots returns the deduplicated, non-empty union of the workspace
// path, the temp directory, and any additional allowed roots. This is the
// canonical list consulted by ALL path-containment checks.
func SessionRoots(ctx context.Context) []string {
	seen := make(map[string]struct{})
	var roots []string
	add := func(r string) {
		if r == "" {
			return
		}
		if _, ok := seen[r]; ok {
			return
		}
		seen[r] = struct{}{}
		roots = append(roots, r)
	}
	add(WorkspacePathFrom(ctx))
	add(TempDirFrom(ctx))
	for _, r := range AllowedRootsFrom(ctx) {
		add(r)
	}
	return roots
}

// taskContextKey is the context key for passing task context through Go's context.Context.
type taskContextKey struct{}

// WithTaskContext returns a new context with the task description attached.
func WithTaskContext(ctx context.Context, desc string) context.Context {
	return context.WithValue(ctx, taskContextKey{}, desc)
}

// TaskContextFrom extracts the task description from the context.
// Returns an empty string if not found.
func TaskContextFrom(ctx context.Context) string {
	if v, ok := ctx.Value(taskContextKey{}).(string); ok {
		return v
	}
	return ""
}
