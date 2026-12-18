// Package pathutil provides reusable filesystem-path algorithms with no
// knowledge of any application's directory layout. Safe for use from any layer.
package pathutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

// IsWithinPath returns true if child is equal to or a descendant of parent.
// Both paths are symlink-resolved through their longest existing prefix
// (ResolveExistingPrefix) to handle OS-level symlinks like macOS
// /var → /private/var even when paths don't exist on disk.
//
// The child is resolved in OS component order from its raw spelling: it is
// NOT lexically cleaned first, so a "symlink/.." sequence is evaluated the
// way the OS evaluates it — the symlink is resolved, and ".." then climbs
// from the link TARGET's directory. A path like <parent>/<link-to-outside>/../x
// therefore resolves outside the parent and is correctly rejected; cleaning
// it first would erase the link and wrongly approve the escape.
//
// Both parent and child must be absolute paths. Passing a relative path
// produces undefined results; callers must resolve paths to absolute form
// before calling this function.
//
// The comparison is case-SENSITIVE. Use [IsWithinPathFold] for the
// case-insensitive variant required by path-locality decisions on
// case-insensitive filesystems (the default on macOS and Windows), where
// "/Users/Foo" and "/Users/foo" denote the same location.
//
// Returns an error when containment cannot be decided: parent is empty, parent
// and child live on different volumes (e.g. different Windows drives), or
// either path's existing prefix cannot be resolved (permission denied, I/O
// error, or a relative spelling with no existing component; a component
// longer than the filesystem's name limit is NOT such a failure — it is
// climbed past as a non-existent tail, see [ResolveExistingPrefixStrict]).
// Resolution is strict — see [ResolveExistingPrefixStrict] — so a path that
// could not be inspected never counts as contained; callers must treat an
// error as "not contained" (fail closed).
func IsWithinPath(parent, child string) (bool, error) {
	return isWithinPath(parent, child, false)
}

// IsWithinPathFold is the case-insensitive variant of [IsWithinPath]: two
// path components that differ only by Unicode case (via strings.ToLower) are
// treated as equal. This mirrors the semantics of case-insensitive
// filesystems — the default on macOS (APFS) and Windows (NTFS) — where a path
// written with different casing than the session root still resolves to the
// same on-disk location.
//
// Both parent and child must be absolute paths. Passing a relative path
// produces undefined results; callers must resolve paths to absolute form
// before calling this function.
//
// This is the primitive consulted by tool-argument path-locality checks
// (judge fast-path auto-approval, file-tool judges, symlink inside/outside
// classification, working-directory validation): a tool path that is local
// must be recognized as such regardless of letter case. The folding applies
// to existing and not-yet-existing paths alike: EvalSymlinks inside
// ResolveExistingPrefix resolves symlinks but does NOT normalize letter
// case on a case-insensitive filesystem (APFS and NTFS keep the caller's
// spelling), so an existing "…/project" stays spelled that way and would
// compare unequal against an "…/Project" root without the fold. (A
// write_file target with no existing tail is merely the most common case.)
// [CanonicalPath] is the re-spelling counterpart when an identity form,
// not a containment verdict, is what the caller needs.
//
// Case folding never weakens escape prevention: it can only cause an
// otherwise-mismatched path to be considered "within" a root; the ".."
// traversal and symlink-escape logic is unaffected. Returns an error when
// parent is empty, matching IsWithinPath.
func IsWithinPathFold(parent, child string) (bool, error) {
	return isWithinPath(parent, child, true)
}

// ErrDifferentVolume marks a DECIDED containment verdict: parent and child live
// on different volumes (e.g. two Windows drives) and therefore cannot nest.
// [IsWithinPath] and [IsWithinPathFold] return it alongside a false result so
// callers can tell "certainly outside" from "containment could not be decided"
// (an uninspectable component, which those callers treat fail-closed). It never
// appears on Unix, where filepath.VolumeName is empty for every path.
var ErrDifferentVolume = errors.New("pathutil: parent and child on different volumes")

// isWithinPath is the shared implementation of [IsWithinPath] (case-sensitive)
// and [IsWithinPathFold] (case-insensitive). When fold is true, both resolved
// paths are lowercased so the final containment check is case-insensitive.
// Lowercasing both sides preserves volume-prefix agreement (e.g. "C:" / "c:").
//
// Containment is decided by an explicit prefix check rather than filepath.Rel,
// which compares path components case-insensitively on Windows
// (strings.EqualFold) and would treat a differing-case sibling as a genuine
// descendant. Two safeguards surround the prefix check:
//   - a volume mismatch (filepath.VolumeName differs) means parent and child
//     live in different roots and cannot nest — it returns an error;
//     VolumeName is empty on Unix, so this is a no-op there.
//   - the parent is terminated with a separator before the prefix test, but
//     never doubled (a root parent already ends in one), so a filesystem root
//     or a Windows volume root is correctly recognized as containing its
//     children. That separator also rejects a prefix-only sibling whose name
//     merely starts with the parent's last component (e.g. "/usr" vs "/us").
func isWithinPath(parent, child string, fold bool) (bool, error) {
	// Empty parent means containment cannot be determined — fail closed.
	if parent == "" {
		return false, errors.New("pathutil: empty parent path — containment cannot be determined")
	}
	parentResolved, err := ResolveExistingPrefixStrict(filepath.Clean(parent))
	if err != nil {
		return false, fmt.Errorf("pathutil: cannot determine containment (parent): %w", err)
	}
	// The child is deliberately NOT lexically cleaned before resolution.
	// filepath.Clean collapses "symlink/.." into a single directory jump
	// that erases the link before any symlink is resolved, so a link
	// pointing outside the parent would silently disappear and a path like
	// <parent>/<link-outside-root>/../x would be (wrongly) judged within.
	// The OS resolves the symlink first and applies ".." against the
	// target's directory, so containment must be decided on the raw
	// component order: EvalSymlinks inside ResolveExistingPrefix resolves
	// each symlink as it is encountered and evaluates ".." segments in that
	// same OS order. Only the trusted parent root keeps its Clean.
	//
	// Resolution is STRICT: a child whose existing prefix cannot be
	// inspected (permission denied, I/O error, a relative spelling) fails
	// the predicate instead of being compared in its unverified spelling.
	// Best-effort resolution would let an unresolvable — and therefore
	// unprovable — path pass a boundary check purely because its spelling
	// looked contained.
	childResolved, err := ResolveExistingPrefixStrict(child)
	if err != nil {
		return false, fmt.Errorf("pathutil: cannot determine containment (child): %w", err)
	}
	if fold {
		parentResolved = strings.ToLower(parentResolved)
		childResolved = strings.ToLower(childResolved)
	}

	// A volume mismatch (e.g. different Windows drives) means parent and child
	// live in different roots and cannot nest. filepath.VolumeName is empty on
	// Unix, so this is a no-op there.
	if filepath.VolumeName(parentResolved) != filepath.VolumeName(childResolved) {
		return false, ErrDifferentVolume
	}

	// Decide containment with an explicit prefix check: child is within parent
	// only when, after the optional case folding applied above, it is parent
	// followed by a separator (or identical to it). Terminate the parent with a
	// separator so the prefix test cannot match a prefix-only sibling whose
	// last component merely starts with the parent's (e.g. "/usr" vs "/us"), but
	// never double it — a root parent already ends in one, and "//" (or
	// "C:\\") would match no real child. The fold variant lowercased both
	// sides, so this same check is case-insensitive for it — the desired split
	// between IsWithinPath and IsWithinPathFold.
	sep := string(filepath.Separator)
	if !strings.HasSuffix(parentResolved, sep) {
		parentResolved += sep
	}
	return childResolved == strings.TrimSuffix(parentResolved, sep) ||
		strings.HasPrefix(childResolved, parentResolved), nil
}

// volumePrefix returns the volume prefix of p — the drive letter ("C:"), UNC
// share ("\\server\share"), or device prefix — spelled EXACTLY as p spells it.
//
// filepath.VolumeName cannot be used for the value itself: it returns
// FromSlash(path[:volumeNameLen(path)]), so on Windows a forward-slash UNC
// spelling ("//server/share/x") comes back backslashed
// ("\\server\share") — the standard library normalizes the prefix it hands
// out. Callers here must not rewrite any part of the spelling they were given,
// only remove duplicated components, so only the LENGTH is taken from
// filepath.VolumeName and the characters are sliced from the caller's own
// string. The two lengths are identical by construction: FromSlash maps one
// separator byte to one separator byte. On unix the volume length is always 0,
// so this returns "".
func volumePrefix(p string) string {
	return p[:len(filepath.VolumeName(p))]
}

// SplitPathComponents splits a cleaned absolute path into non-empty components,
// stripping the root separator and any volume prefix. For example:
//
//	"/home/user/file.txt"           → ["home", "user", "file.txt"]
//	"C:\Users\file.txt"             → ["Users", "file.txt"]   (Windows)
//	"/"                             → []
//
// Splitting follows the platform's separator RULES rather than the native
// separator alone: Windows accepts both "\" and "/" in a path, so a
// forward-slash spelling ("C:/Users/file.txt", or a POSIX-style "/a/b" rooted
// in the current drive) yields exactly the components its backslash form does.
// On unix only "/" separates components — a backslash there is an ordinary
// filename byte and stays inside its component.
func SplitPathComponents(absPath string) []string {
	// Strip the volume prefix (e.g. "C:" on Windows, "\\server\share" for a
	// UNC path) so it is not mistaken for a path component. On Unix the volume
	// is always empty, so this is a no-op there.
	vol := volumePrefix(absPath)
	rest := absPath[len(vol):]
	// Scan for os.IsPathSeparator rather than strings.Split on
	// filepath.Separator: the latter recognizes only the native separator and
	// would leave a Windows forward-slash spelling as one giant component.
	var result []string
	start := 0
	for i := 0; i < len(rest); i++ {
		if !os.IsPathSeparator(rest[i]) {
			continue
		}
		if i > start {
			result = append(result, rest[start:i])
		}
		start = i + 1
	}
	if start < len(rest) {
		result = append(result, rest[start:])
	}
	return result
}

// DetectCaseInsensitive reports whether the filesystem at dir treats names
// that differ only by Unicode case as the same file. It probes by creating a
// temporary file whose name carries an upper-case letter, then checking
// whether the lower-cased name resolves to it. This mirrors the default
// behaviour of macOS APFS and Windows NTFS (case-insensitive) versus Linux
// ext4/tmpfs/btrfs (case-sensitive).
//
// Results are memoized per probed directory for the lifetime of the process:
// case-sensitivity is a property of the filesystem mount and cannot change
// while the process runs, so the probe file is created and deleted at most
// ONCE per directory no matter how often the function is called. This keeps
// incidental re-invocations (e.g. hosts that rebuild ignore resolvers or
// workspace contexts per request) from churning probe files in the workspace
// root. A failed probe (unwritable directory → false, the fail-safe default)
// is cached too, so a permanently read-only root is not re-probed forever.
//
// When dir does not exist (e.g. a brand-new session workspace) or is not
// writable, the probe climbs to the nearest existing ancestor directory:
// case-sensitivity is a filesystem property shared by the whole mount, so an
// ancestor on the same volume yields the correct answer for the target. If no
// usable ancestor is found, it returns false — the fail-safe default, since
// assuming case-insensitivity on an actually case-sensitive filesystem can
// turn a non-local path into a "local" one (an authorization-bypass risk for
// path-locality checks such as [IsWithinPathFold]).
//
// Hosts that already resolve the flag once at session-root resolution time
// and pass it down explicitly (via [tools.WithCaseInsensitivePaths]) keep
// working unchanged; the memoization is transparent to them.
//
// Identity comparisons — "does path A denote the same location as path B"
// — must NOT call this. [CanonicalPath] and [SamePath] recover the on-disk
// case by READING the directories involved (one ReadDir per component) and
// never write, which is what keeps them safe on detached goroutines and in
// directories the process must not write to; routing such a comparison
// through the probe re-introduces a transient file per probed directory on
// exactly the paths that must stay write-free.
func DetectCaseInsensitive(dir string) bool {
	probeDir, ok := existingAncestorDir(filepath.Clean(dir))
	if !ok {
		return false
	}
	caseInsensitiveMu.Lock()
	defer caseInsensitiveMu.Unlock()
	if ci, known := caseInsensitiveKnown[probeDir]; known {
		return ci
	}
	ci := probeCaseInsensitive(probeDir)
	caseInsensitiveKnown[probeDir] = ci
	return ci
}

// caseInsensitiveKnown memoizes probeCaseInsensitive results, keyed by the
// existing-ancestor directory the probe ran in. caseInsensitiveMu guards both
// the map and the probe itself, so concurrent first-time callers of the same
// directory perform exactly one probe between them (losers block briefly on
// the mutex and then read the stored result) rather than racing to create
// duplicate probe files.
var (
	caseInsensitiveMu    sync.Mutex
	caseInsensitiveKnown = make(map[string]bool)
)

// existingAncestorDir returns the deepest existing directory at or above dir,
// climbing toward the filesystem root. It returns ("", false) when no existing
// directory is found (e.g. an unreachable root). Writability is confirmed by
// the probe itself: a non-writable ancestor simply fails the probe.
func existingAncestorDir(dir string) (string, bool) {
	candidate := dir
	for {
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return candidate, true
		}
		parent := filepath.Dir(candidate)
		if parent == candidate {
			// Reached the filesystem root without an existing directory.
			return "", false
		}
		candidate = parent
	}
}

// probeCaseInsensitive creates a uniquely-named temporary file with a
// mixed-case name in dir and reports whether the opposite-case name resolves
// to it. All created entries are removed before returning.
func probeCaseInsensitive(dir string) bool {
	f, err := os.CreateTemp(dir, "CaseSense-*.probe")
	if err != nil {
		return false
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if err := f.Close(); err != nil {
		return false
	}

	// The "CaseSense-" prefix guarantees an upper-case letter, so the
	// lower-cased name always differs and the test is meaningful.
	name := filepath.Base(f.Name())
	flipped := strings.ToLower(name)
	if flipped == name {
		flipped = strings.ToUpper(name)
	}
	if flipped == name {
		return false
	}
	if _, err := os.Stat(filepath.Join(dir, flipped)); err == nil {
		// The differently-cased name resolves — the filesystem is
		// case-insensitive. On such a filesystem this is the same file, so
		// the deferred Remove of the original name already cleaned it up.
		return true
	}
	return false
}

// ResolveExistingPrefix resolves symlinks on the longest existing prefix of
// path, joining the non-existent suffix back. Used when validating paths for
// files or directories that may not exist yet (e.g., write/mkdir tool targets).
//
// Example: if "/ws/link" is a symlink but "/ws/link/newfile.txt" doesn't exist,
// returns the symlink-resolved prefix + "/newfile.txt".
//
// The path is evaluated in OS component order: symlinks are resolved as they
// are encountered and ".." segments climb from the resolved location, so
// "<link>/.." refers to the link target's parent directory, not to the
// link's lexical parent. Callers deciding containment MUST pass the path
// un-cleaned for this reason — cleaning "symlink/.." first would erase the
// link and defeat the check (see [IsWithinPath]). The climb to the longest
// existing prefix shares that rule: it cuts off raw components without
// calling filepath.Dir (which Clean()s and would erase the link before the
// next resolution attempt).
func ResolveExistingPrefix(path string) string {
	resolved, err := resolveExistingPrefix(path)
	if err != nil {
		// Best-effort contract: a path that cannot be resolved is returned in
		// its original spelling. Callers deciding CONTAINMENT must not use this
		// form (success and degradation are indistinguishable) — use
		// [ResolveExistingPrefixStrict] or [IsWithinPath], which fail closed.
		return path
	}
	return resolved
}

// ResolveExistingPrefixStrict resolves symlinks on the longest existing prefix
// of path exactly like [ResolveExistingPrefix], but reports a failure to
// resolve instead of silently returning the original spelling.
//
// It is the resolution primitive for security decisions: a containment check
// that degrades to the caller's spelling cannot tell "the path really is
// here" from "the path could not be inspected (permission denied, I/O error,
// a relative spelling)" and may therefore approve a path it never resolved.
// [IsWithinPath] and [IsWithinPathFold] use this variant and fail closed on
// any error.
//
// A path whose components simply do not exist yet is NOT an error: resolution
// climbs to the longest existing prefix and joins the raw remainder, exactly
// as [ResolveExistingPrefix] does. A component longer than the filesystem's
// per-component name limit belongs to the same class: no directory entry (and
// no symlink) can ever exist at that position, so the climb passes it like a
// missing component instead of failing the resolution — the verdict for a
// not-yet-existing target must not depend on whether its spelling could
// physically exist on the host that runs the check. The error cases are a
// genuine inspection failure (permission denied, I/O error) and a relative
// spelling that runs out of components before any existing prefix is found.
func ResolveExistingPrefixStrict(path string) (string, error) {
	return resolveExistingPrefix(path)
}

// isErrNameTooLong reports whether err marks a path component as impossible
// to hold a directory entry because of its spelling's length: the POSIX
// ENAMETOOLONG, plus the Windows codes a real lookup surfaces for the same
// condition (see isErrNameTooLongOS). resolveExistingPrefix treats it exactly
// like ErrNotExist — the component cannot exist, so resolution climbs past
// it — because failing closed on it instead made the containment verdict
// depend on whether the path's earlier components happened to exist on the
// host that ran the check.
func isErrNameTooLong(err error) bool {
	return errors.Is(err, syscall.ENAMETOOLONG) || isErrNameTooLongOS(err)
}

// resolveExistingPrefix is the shared implementation: resolve the longest
// existing prefix of path, joining the raw remainder.
func resolveExistingPrefix(path string) (string, error) {
	candidate := path
	for {
		resolved, err := filepath.EvalSymlinks(candidate)
		if err == nil {
			if candidate == path {
				return resolved, nil
			}
			// Join the RAW remainder: it may still contain "symlink/.."
			// sequences that must not be lexically collapsed against the
			// resolved prefix. Everything in `resolved` is a real directory
			// by construction, so the single Clean inside Join matches what
			// the OS would do with the remaining components.
			return filepath.Join(resolved, path[len(candidate):]), nil
		}
		// The two "tail cannot exist" error families both climb, one raw
		// component at a time, to the longest existing prefix:
		//
		//   - ErrNotExist: the tail does not exist yet. A not-yet-created
		//     write target must resolve through its future parent, so a
		//     missing suffix is a normal input here, not a failure.
		//   - isErrNameTooLong (ENAMETOOLONG and its Windows peers): the
		//     component CANNOT exist — its spelling exceeds the filesystem's
		//     per-component name limit, so no directory entry, and in
		//     particular no symlink, can ever sit at that position, and a
		//     future creation of it would land inside the resolved prefix.
		//
		// Treating the name-limit error as a resolution failure instead made
		// the strict resolve fail closed on hosts where the path's earlier
		// components exist (a long quoted shell operand flowsh modeled as a
		// path-shaped CodeExec target under an existing workspace), while
		// hosts without that prefix took the ErrNotExist climb for the exact
		// same spelling — the containment verdict depended on which machine
		// ran the check. Climbing past both families keeps the verdict
		// host-independent; the raw remainder is joined back and judged by
		// the caller's prefix check exactly as for a missing tail.
		if errors.Is(err, os.ErrNotExist) || isErrNameTooLong(err) {
			parent, ok := rawParent(candidate)
			if !ok {
				// No separator left (relative path at its top) — nothing
				// existing to resolve, and containment is undefined for a
				// relative spelling.
				return "", fmt.Errorf("pathutil: cannot resolve %q: no existing prefix (relative path): %w", path, err)
			}
			candidate = parent
			continue
		}
		// Permission or other error — the caller must decide, and every
		// security-relevant caller treats it as a refusal.
		return "", fmt.Errorf("pathutil: resolve %q: %w", path, err)
	}
}

// rawParent returns candidate minus its last path component, cutting at the
// raw byte level WITHOUT cleaning: intermediate "symlink/.." spellings must
// survive to the next resolution attempt, because the OS resolves the link
// before applying the ".." (filepath.Dir would Clean first and erase the
// link). It returns ok=false when candidate has no separator (a relative
// path at its top — there is nothing left to climb to).
func rawParent(candidate string) (string, bool) {
	i := -1
	for j := len(candidate) - 1; j >= 0; j-- {
		if os.IsPathSeparator(candidate[j]) {
			i = j
			break
		}
	}
	if i < 0 {
		return "", false
	}
	// Collapse any run of separators, but never cross the root separator.
	for i > 0 && os.IsPathSeparator(candidate[i-1]) {
		i--
	}
	if i == 0 {
		i = 1 // preserve the root separator itself
	}
	return candidate[:i], true
}

// CollapseDuplicateComponents repairs a path spelling whose components are
// duplicated: either the leading component sequence appears twice in a row
// (the classic doubled workspace prefix, "<root>/<root>/rest" — the result of
// concatenating an absolute path onto a root that already contains it), or a
// component immediately repeats ("<dir>/<dir>/file"). The function is PURE: it
// never touches the filesystem and makes no judgement about whether the
// collapse is semantically right — the caller decides when a repair is worth
// attempting (e.g. only after the original spelling failed to open) and must
// verify containment of the result before using it.
//
// The repair collapses at most one duplicated leading run plus adjacent
// repeats in the remainder, in a single deterministic pass:
//
//	"/a/b/a/b/c" → "/a/b/c"  (doubled leading run "a/b")
//	"/x/x/f.txt" → "/x/f.txt" (adjacent repeat)
//	"/a/a/a"     → "/a"       (leading run first, then adjacent repeat)
//	"/a/b/c"     → "/a/b/c"   (no duplication — spelling returned as-is)
//
// A spelling containing ANY traversal component ("." / "..") is returned
// unchanged: their positions are semantically load-bearing — each ".." climbs
// a level — so removing any component (a duplicated leading run or an adjacent
// repeat) would shift the level every later ".." climbs from and re-point the
// spelling at a different path.
//
// A spelling without duplication is returned byte-for-byte unchanged — no
// separator normalization happens either — so callers can rely on comparing
// the result to the input to detect "nothing to repair". Relative and
// volume-relative spellings (e.g. Windows "C:foo") are returned unchanged:
// rebuilding their components would change the meaning of the path, not just
// its redundancy. The volume prefix and the root separator are preserved AS
// WRITTEN — a forward-slash UNC spelling stays forward-slash ("//server/share"
// is not rewritten to "\\server\share"), which is why the prefix is sliced
// from the input rather than taken from filepath.VolumeName (see
// volumePrefix).
//
// Duplication is detected with the platform's separator rules, not the native
// separator alone: on Windows both "\" and "/" separate components, so the
// forward-slash spelling of a doubled prefix ("D:/ws/D:/ws/rest", or the
// current-drive-rooted "/a/b/a/b/c") repairs exactly like its backslash form,
// and a repaired spelling keeps the separator style it was written with. On
// unix a backslash is an ordinary filename byte, never a separator.
func CollapseDuplicateComponents(absPath string) string {
	vol := volumePrefix(absPath)
	rest := absPath[len(vol):]
	// Only a true absolute spelling (volume root or leading separator) has a
	// reconstructable prefix. A relative or volume-relative spelling would
	// silently change meaning if rebuilt from components, so it is returned
	// untouched.
	if rest == "" || !os.IsPathSeparator(rest[0]) {
		return absPath
	}
	comps := SplitPathComponents(absPath)
	if len(comps) == 0 {
		return absPath // the root itself — nothing to collapse
	}

	// Longest duplicated leading run: comps[:k] == comps[k:2k]. Scanning from
	// the largest candidate down collapses "/a/b/a/b/c" as one "a/b" run
	// instead of two misleading single-component runs. A spelling containing
	// traversal components ("." / "..") skips the prefix scan entirely: their
	// positions are semantically load-bearing, never a redundant duplicate.
	hasDot := false
	for _, c := range comps {
		if isDotComponent(c) {
			hasDot = true
			break
		}
	}
	best := 0
	if !hasDot {
		for k := len(comps) / 2; k >= 1; k-- {
			if equalComponents(comps[:k], comps[k:2*k]) {
				best = k
				break
			}
		}
	}
	if best > 0 {
		comps = comps[best:] // drop the first copy; the second copy stays
	}

	// Collapse adjacent repeats in what remains. The whole pass is disabled
	// when any traversal component is present: removing even one non-dot
	// component shifts the level every later ".." climbs from, silently
	// re-pointing the spelling ("/a/a/../a" resolves to "/a/a", but the
	// collapsed "/a/../a" resolves to "/a" — a different path, and one that
	// may exist as a different real file). A dot-bearing spelling is therefore
	// returned unchanged, mirroring the prefix scan above. A fresh backing
	// array is forced by the zero-cap slice so the input's array is never
	// overwritten.
	out := comps[:0:0]
	for i, c := range comps {
		if !hasDot && i > 0 && !isDotComponent(c) && c == comps[i-1] {
			continue
		}
		out = append(out, c)
	}
	if best == 0 && len(out) == len(comps) {
		return absPath // no duplication — keep the original spelling exactly
	}

	// Rebuild with the spelling's OWN root separator, not the native one: the
	// repair removes duplicated components and changes nothing else about how
	// the path is written. rest[0] is a separator here (guarded above), so a
	// forward-slash spelling stays forward-slash — accepted by Windows, and
	// the CWD-relative POSIX-style spellings are reproduced on every platform.
	rootSep := rest[0]
	var b strings.Builder
	b.WriteString(vol)
	for _, c := range out {
		b.WriteByte(rootSep)
		b.WriteString(c)
	}
	return b.String()
}

// isDotComponent reports whether c is a traversal component ("." or "..").
// Traversal components never take part in duplicate collapsing.
func isDotComponent(c string) bool {
	return c == "." || c == ".."
}

// equalComponents reports element-wise equality of two component slices.
func equalComponents(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
