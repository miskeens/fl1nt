package pathutil

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// skipUnlessCaseInsensitive skips a scenario that models the macOS/Windows
// aliasing CanonicalPath exists for: on a case-sensitive filesystem the two
// spellings are genuinely different directories, so there is nothing to fold.
func skipUnlessCaseInsensitive(t *testing.T) {
	t.Helper()
	if !DetectCaseInsensitive(t.TempDir()) {
		t.Skip("filesystem is case-sensitive: a differently-cased spelling denotes a different directory here")
	}
}

// canonicalTempDir returns t.TempDir() with its symlink prefix resolved:
// on macOS the temp root lives behind /var → /private/var, and CanonicalPath
// resolves that prefix, so expectations must be stated in the resolved form.
func canonicalTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatalf("resolve the temp dir: %v", err)
	}
	return resolved
}

// TestCanonicalPath_RespellsOnDiskCase pins the identity contract on a
// case-insensitive filesystem: a differently-cased spelling of an existing
// directory comes back in its ON-DISK case, so a stored path and a path git
// reported compare equal after canonicalization.
func TestCanonicalPath_RespellsOnDiskCase(t *testing.T) {
	skipUnlessCaseInsensitive(t)
	dir := canonicalTempDir(t)
	onDisk := filepath.Join(dir, "Project", "Sub")
	if err := os.MkdirAll(onDisk, 0o755); err != nil {
		t.Fatal(err)
	}
	aliased := filepath.Join(flipCaseTail(filepath.Join(dir, "Project")), "sub")

	if got := CanonicalPath(aliased); got != onDisk {
		t.Errorf("CanonicalPath(%q) = %q, want the on-disk spelling %q", aliased, got, onDisk)
	}
	// The on-disk spelling is a fixed point.
	if got := CanonicalPath(onDisk); got != onDisk {
		t.Errorf("CanonicalPath(%q) = %q, want it unchanged", onDisk, got)
	}
	// Both spellings land on ONE canonical form.
	if CanonicalPath(aliased) != CanonicalPath(onDisk) {
		t.Error("the two spellings must canonicalize to the same form")
	}
}

// TestCanonicalPath_CaseSensitiveFilesystemKeepsSpelling pins the no-op
// contract on a case-sensitive filesystem: EvalSymlinks semantics only, the
// caller's spelling preserved — "/a/B" and "/a/b" are different directories
// and must stay different.
func TestCanonicalPath_CaseSensitiveFilesystemKeepsSpelling(t *testing.T) {
	if DetectCaseInsensitive(t.TempDir()) {
		t.Skip("filesystem is case-insensitive: this scenario models Linux")
	}
	dir := t.TempDir()
	onDisk := filepath.Join(dir, "Project")
	if err := os.MkdirAll(onDisk, 0o755); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "project")
	if got := CanonicalPath(other); got != other {
		t.Errorf("CanonicalPath(%q) = %q, want the spelling unchanged on a case-sensitive filesystem", other, got)
	}
	if SamePath(onDisk, other) {
		t.Error("SamePath must keep differently-cased directories apart on a case-sensitive filesystem")
	}
}

// TestCanonicalPath_NonExistentTailKeepsSpelling pins the fail-soft tail:
// the existing prefix is re-spelled, the not-yet-existing remainder keeps
// its given spelling — the watcher/pre-provision probes rely on this.
func TestCanonicalPath_NonExistentTailKeepsSpelling(t *testing.T) {
	skipUnlessCaseInsensitive(t)
	dir := canonicalTempDir(t)
	onDisk := filepath.Join(dir, "Project")
	if err := os.MkdirAll(onDisk, 0o755); err != nil {
		t.Fatal(err)
	}
	aliased := filepath.Join(flipCaseTail(onDisk), "NewDir", "File.TXT")
	want := filepath.Join(onDisk, "NewDir", "File.TXT")
	if got := CanonicalPath(aliased); got != want {
		t.Errorf("CanonicalPath(%q) = %q, want %q (re-spelled prefix, lexical tail)", aliased, got, want)
	}
}

// TestCanonicalPath_ReadOnlyDirectory pins that canonicalization is itself
// read-only: in a directory the process cannot write to, the on-disk case is
// still recovered. (A probe file could not be created there and its failure
// would read as "case-sensitive"; the lstat-verified re-spelling does not
// depend on writing into the inspected directory.) Trust probes and detached
// background work canonicalize user checkouts and test directories alike — a
// transient file there races directory teardown and trips workspace watchers.
func TestCanonicalPath_ReadOnlyDirectory(t *testing.T) {
	skipUnlessCaseInsensitive(t)
	if runtime.GOOS == "windows" {
		t.Skip("directory permission bits are not enforced on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permission bits")
	}
	dir := canonicalTempDir(t)
	onDisk := filepath.Join(dir, "Project")
	if err := os.MkdirAll(onDisk, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(onDisk, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(onDisk, 0o755) }) // let TempDir's cleanup remove it
	aliased := flipCaseTail(onDisk)

	if got := CanonicalPath(aliased); got != onDisk {
		t.Errorf("CanonicalPath(%q) = %q, want the on-disk spelling %q in a read-only directory", aliased, got, onDisk)
	}
}

// TestCanonicalPath_ResolvesSymlinks pins that the re-spelling did not
// displace the EvalSymlinks half: a symlinked ancestor still resolves onto
// its target, and a case alias OF the link resolves through it.
func TestCanonicalPath_ResolvesSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory symlinks on Windows require elevated privileges")
	}
	dir := canonicalTempDir(t)
	targetDir := filepath.Join(dir, "Target")
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(targetDir, link); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	throughLink := filepath.Join(link, "Sub")
	if err := os.MkdirAll(throughLink, 0o755); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(targetDir, "Sub")
	if got := CanonicalPath(throughLink); got != want {
		t.Errorf("CanonicalPath(%q) = %q, want the symlink target %q", throughLink, got, want)
	}
	// A differently-cased spelling of the LINK name resolves to the same
	// target on a case-insensitive filesystem (the link entry is found by a
	// case-insensitive lookup, then resolved).
	if DetectCaseInsensitive(dir) {
		aliasedLink := filepath.Join(flipCaseTail(link), "Sub")
		if got := CanonicalPath(aliasedLink); got != want {
			t.Errorf("CanonicalPath(%q) = %q, want the symlink target %q", aliasedLink, got, want)
		}
	}
}

// TestCanonicalPath_RelativeAndEmpty pins the degenerate inputs: "" stays
// "", a relative spelling is returned cleaned (and resolvable relative to
// the working directory), never absolutized.
func TestCanonicalPath_RelativeAndEmpty(t *testing.T) {
	if got := CanonicalPath(""); got != "" {
		t.Errorf("CanonicalPath(\"\") = %q, want \"\"", got)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if got := CanonicalPath("a/../b"); got != "b" {
		t.Errorf("CanonicalPath(\"a/../b\") = %q, want the cleaned relative spelling \"b\"", got)
	}
	if got := CanonicalPath(filepath.Join(wd, "a", "..")); !strings.HasSuffix(got, filepath.Base(wd)) && got != wd {
		t.Errorf("CanonicalPath(<wd>/a/..) = %q, want the working directory %q", got, wd)
	}
}

// TestSamePath pins the comparison contract: equal spellings, case aliases
// of an EXISTING directory on a case-insensitive filesystem, and symlink
// aliases all compare equal; different directories and an empty operand
// never do.
func TestSamePath(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "Alpha")
	b := filepath.Join(dir, "Beta")
	for _, p := range []string{a, b} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if !SamePath(a, a) {
		t.Error("SamePath(a, a) = false, want true")
	}
	if SamePath(a, b) {
		t.Error("SamePath(distinct directories) = true, want false")
	}
	if SamePath("", a) || SamePath(a, "") {
		t.Error("SamePath with an empty operand = true, want false")
	}
	if !SamePath(a, a+string(filepath.Separator)) {
		t.Error("SamePath must ignore a trailing separator")
	}
	if got, want := SamePath(a, flipCaseTail(a)), DetectCaseInsensitive(dir); got != want {
		t.Errorf("SamePath(case alias of an existing directory) = %v, want %v (the filesystem's case-sensitivity, recovered by CanonicalPath)", got, want)
	}
	if runtime.GOOS != "windows" {
		link := filepath.Join(dir, "alpha-link")
		if err := os.Symlink(a, link); err != nil {
			t.Fatalf("create symlink: %v", err)
		}
		if !SamePath(a, link) {
			t.Error("SamePath(symlink alias) = false, want true")
		}
	}
}

// TestSamePath_NonExistentTailIsNotFolded pins that SamePath compares
// canonical forms and nothing more: an existing directory's case alias
// matches (CanonicalPath re-spells it in its on-disk case), but two
// differently-cased spellings of a NOT-YET-EXISTING tail are not the same
// location even on a case-insensitive filesystem — there is no on-disk case
// to recover, and deciding otherwise would need the DetectCaseInsensitive
// probe, which writes a file and has no place on an identity comparison
// (fail-closed for the membership and trust decisions built on it).
func TestSamePath_NonExistentTailIsNotFolded(t *testing.T) {
	skipUnlessCaseInsensitive(t)
	dir := canonicalTempDir(t)
	existing := filepath.Join(dir, "Project")
	if err := os.MkdirAll(existing, 0o755); err != nil {
		t.Fatal(err)
	}
	if !SamePath(existing, flipCaseTail(existing)) {
		t.Error("SamePath(case alias of an existing directory) = false, want true")
	}
	newA := filepath.Join(existing, "NewDir")
	newB := filepath.Join(existing, "newdir")
	if SamePath(newA, newB) {
		t.Errorf("SamePath(%q, %q) = true, want false: a non-existent tail has no on-disk case to fold onto", newA, newB)
	}
	if !SamePath(newA, newA) {
		t.Error("SamePath(x, x) = false, want true")
	}
	if !SamePath(newA, filepath.Join(flipCaseTail(existing), "NewDir")) {
		t.Error("SamePath must re-spell the existing prefix and keep the identical tail: want true")
	}
}

// TestSamePath_NeverProbes pins that SamePath never reaches
// DetectCaseInsensitive. The probe creates a CaseSense-*.probe file in the
// nearest existing ancestor UNDER a process-global mutex and memoizes that
// directory for the process lifetime; SamePath runs per list entry on the
// identity paths (worktree membership, Git-panel focus, trust probes — some
// on detached goroutines), where a transient file races directory teardown
// and trips workspace watchers, and the lock would serialize every
// comparison behind a stalled volume. The memo table is the observable: a
// comparison must leave no probed-directory key behind for any operand, in
// either the given or the canonical spelling (the earlier fold probed the
// canonical form). Runs on every filesystem — on a case-sensitive one the
// case alias of an existing directory is a non-match whose fold would have
// probed its parent just the same.
func TestSamePath_NeverProbes(t *testing.T) {
	dir := t.TempDir()
	alpha := filepath.Join(dir, "Alpha")
	beta := filepath.Join(dir, "Beta")
	for _, p := range []string{alpha, beta} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	operands := []string{
		alpha,
		beta,
		flipCaseTail(alpha),              // existing alias (CI) / non-existent sibling (CS)
		filepath.Join(alpha, "NewDir"),   // non-existent tail
		filepath.Join(alpha, "newdir"),   // differently-cased non-existent tail
		filepath.Join(alpha, "Sub", "x"), // deeper non-existent tail
	}
	for _, a := range operands {
		for _, b := range operands {
			SamePath(a, b)
		}
	}
	caseInsensitiveMu.Lock()
	defer caseInsensitiveMu.Unlock()
	for _, p := range operands {
		for _, form := range []string{p, CanonicalPath(p)} {
			probeDir, ok := existingAncestorDir(filepath.Clean(form))
			if !ok {
				t.Fatalf("no existing ancestor for %q", form)
			}
			if _, probed := caseInsensitiveKnown[probeDir]; probed {
				t.Errorf("SamePath probed %q: an identity comparison must never create a probe file", probeDir)
			}
		}
	}
}

// TestSamePath_ReadOnlyDirectory pins the write-free contract the way
// TestCanonicalPath_ReadOnlyDirectory does: in a directory the process
// cannot write to — where a probe could not be created and its failure
// would read as "case-sensitive" — the comparison still recovers the
// on-disk case of an existing directory and matches its alias.
func TestSamePath_ReadOnlyDirectory(t *testing.T) {
	skipUnlessCaseInsensitive(t)
	if runtime.GOOS == "windows" {
		t.Skip("directory permission bits are not enforced on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permission bits")
	}
	dir := canonicalTempDir(t)
	onDisk := filepath.Join(dir, "Project")
	if err := os.MkdirAll(onDisk, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{onDisk, dir} {
		if err := os.Chmod(d, 0o555); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { // let TempDir's cleanup remove them
		_ = os.Chmod(dir, 0o755)
		_ = os.Chmod(onDisk, 0o755)
	})
	aliased := flipCaseTail(onDisk)
	if !SamePath(aliased, onDisk) {
		t.Errorf("SamePath(%q, %q) = false in a read-only directory, want true", aliased, onDisk)
	}
	if !SamePath(filepath.Join(aliased, "Sub"), filepath.Join(onDisk, "Sub")) {
		t.Errorf("SamePath through a read-only directory = false, want true")
	}
	if entries, err := os.ReadDir(onDisk); err != nil || len(entries) != 0 {
		t.Errorf("the read-only directory must stay empty after the comparison; entries=%v err=%v", entries, err)
	}
}

// TestCanonicalPath_DoesNotNormalizeSiblingPrefix pins that re-spelling is
// component-wise: a sibling whose name merely starts with another entry's
// name is never folded onto it.
func TestCanonicalPath_DoesNotNormalizeSiblingPrefix(t *testing.T) {
	skipUnlessCaseInsensitive(t)
	dir := canonicalTempDir(t)
	if err := os.MkdirAll(filepath.Join(dir, "Project"), 0o755); err != nil {
		t.Fatal(err)
	}
	sibling := filepath.Join(dir, "projectx")
	if err := os.MkdirAll(sibling, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := CanonicalPath(sibling); got != sibling {
		t.Errorf("CanonicalPath(%q) = %q, want it unchanged (a prefix sibling is a different entry)", sibling, got)
	}
}
