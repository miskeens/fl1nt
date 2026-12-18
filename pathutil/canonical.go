package pathutil

import (
	"os"
	"path/filepath"
	"strings"
)

// CanonicalPath returns the canonical spelling of path: lexically cleaned,
// re-spelled in the ON-DISK letter case of every existing component, and
// symlink-resolved. It is the identity form for comparing a stored path
// against a path another program reported on a case-insensitive filesystem
// (macOS APFS, Windows NTFS), where filepath.EvalSymlinks preserves the
// caller's letter case: the user's "…/Flawgate" and git's "…/flawgate" name
// the same directory but compare unequal as strings, so a registry or list
// keyed on one spelling never matches the other.
//
// On a case-sensitive filesystem (Linux ext4/tmpfs) the re-spelling is a
// no-op and the result is exactly EvalSymlinks' (Clean'd) — no behavior
// change there.
//
// Fail-soft, like the EvalSymlinks-based canonicalization it generalizes: a
// component that does not exist (or whose parent cannot be read) keeps its
// given spelling and every later component is appended lexically — a
// not-yet-existing tail has no on-disk case to recover — and an unresolvable
// path returns its cleaned form. The function never errors and never
// widens anything: it changes HOW a location is spelled, never WHICH
// location is meant. Pass absolute paths; a relative spelling is returned
// cleaned and best-effort resolved like any other.
//
// The re-spelling is read-only: it never creates a file in the directories it
// inspects (DetectCaseInsensitive's probe does, once per directory). The
// canonical form is derived on paths that must stay write-free — git spawn
// trust probes, cache keys, registry lookups — some of them on detached
// goroutines, where a transient file would race directory teardown and trip
// workspace watchers.
func CanonicalPath(path string) string {
	if path == "" {
		return ""
	}
	clean := filepath.Clean(path)
	respelled := respellExistingCase(clean)
	resolved := resolveSymlinksBestEffort(respelled)
	if resolved == respelled {
		return resolved
	}
	// EvalSymlinks carried a crossed symlink's target in its stored
	// spelling, possibly onto another volume: re-spell the resolved form on
	// its own filesystem so the result is on-disk-cased end to end. The
	// lstat verification in onDiskComponentName keeps that safe on a
	// case-sensitive target volume too.
	return respellExistingCase(resolved)
}

// SamePath reports whether a and b denote the same filesystem location:
// both are brought into canonical form (CanonicalPath: symlink-resolved and
// on-disk-cased) and compared for equality — nothing else. There is
// deliberately NO letter-case fold on top of that comparison. Every EXISTING
// component already carries its on-disk case once canonicalized, so two
// spellings of one existing location meet on one form without a fold; and a
// not-yet-existing tail has no on-disk case to recover, so whether two of
// its spellings would denote the same future location is a filesystem
// property only [DetectCaseInsensitive] can tell — and SamePath never
// probes: the probe creates a file under a process-global mutex, while
// identity comparisons run per list entry on paths that must stay
// write-free (git-spawn trust probes, focus and membership checks, some on
// detached goroutines). Two differently-cased non-existent tails therefore
// compare unequal — fail-closed for a membership or trust decision. An
// empty path is never the same location as a non-empty one.
func SamePath(a, b string) bool {
	if a == b {
		return true
	}
	if a == "" || b == "" {
		return false
	}
	return CanonicalPath(a) == CanonicalPath(b)
}

// resolveSymlinksBestEffort returns the Clean'd symlink-resolved spelling of
// path, or path itself when it cannot be resolved.
func resolveSymlinksBestEffort(path string) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return filepath.Clean(resolved)
	}
	return path
}

// respellExistingCase re-spells every EXISTING component of an absolute
// path in its on-disk letter case, reading each parent directory once and
// matching the component with strings.EqualFold — each adoption verified by
// lstat under the given spelling (see onDiskComponentName), which is what
// makes the walk correct on case-sensitive filesystems without a probe. The
// first component that is missing (or whose parent cannot be read) ends the
// walk: it and every later component are appended in their given spelling.
// Relative and volume-relative spellings are returned unchanged — rebuilding
// their components would change what they denote, not just how.
func respellExistingCase(absPath string) string {
	vol := volumePrefix(absPath)
	rest := absPath[len(vol):]
	if rest == "" || !os.IsPathSeparator(rest[0]) {
		return absPath
	}
	sep := rest[:1]
	rootLen := len(vol) + 1
	comps := SplitPathComponents(absPath)
	var b strings.Builder
	b.WriteString(vol)
	b.WriteString(sep)
	for i, c := range comps {
		actual, ok := onDiskComponentName(b.String(), c)
		if !ok {
			if b.Len() > rootLen {
				b.WriteString(sep)
			}
			b.WriteString(strings.Join(comps[i:], sep))
			return b.String()
		}
		if b.Len() > rootLen {
			b.WriteString(sep)
		}
		b.WriteString(actual)
	}
	return b.String()
}

// onDiskComponentName returns the directory entry in dir that denotes the
// same component as name on a case-insensitive filesystem: name itself when
// it is already spelled as on disk, else the on-disk spelling. A fold
// match is adopted only when the GIVEN spelling resolves on this filesystem
// (lstat reaches the entry) — the read-only test for case-insensitivity:
// where the filesystem distinguishes case, a fold-matching entry is a
// sibling directory, the given spelling names a missing one, and ok=false
// keeps the caller's spelling rather than moving it onto the sibling.
// ok=false also when dir cannot be read or no entry matches (the component
// does not exist) — a fail-soft miss, never a guess. The exact pass runs
// first so the common already-canonical input costs one comparison per
// entry and never depends on case folding.
func onDiskComponentName(dir, name string) (string, bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", false
	}
	for _, e := range entries {
		if e.Name() == name {
			return name, true
		}
	}
	for _, e := range entries {
		if !strings.EqualFold(e.Name(), name) {
			continue
		}
		if _, err := os.Lstat(filepath.Join(dir, name)); err != nil {
			return "", false
		}
		return e.Name(), true
	}
	return "", false
}
