package ignore

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/v0lka/fl1nt/pathutil"
)

// writeFile is a small helper that writes content to a path under dir,
// creating parent directories as needed.
func writeFile(tb testing.TB, dir, rel, content string) {
	tb.Helper()
	full := joinRel(dir, rel)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		tb.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		tb.Fatalf("write %s: %v", full, err)
	}
}

// touchFile creates an empty regular file at dir/rel (parents created).
func touchFile(tb testing.TB, dir, rel string) {
	tb.Helper()
	writeFile(tb, dir, rel, "")
}

// joinRel joins a slash-separated relative path to dir using filepath.Join so
// that no path separator appears inside any single argument (avoids the
// gocritic filepathJoin check while keeping test paths readable).
func joinRel(dir, rel string) string {
	parts := []string{dir}
	for _, seg := range splitSlash(rel) {
		if seg != "" {
			parts = append(parts, seg)
		}
	}
	return filepath.Join(parts...)
}

// splitSlash splits a slash-separated string into segments.
func splitSlash(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '/' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}

// assertIgnored fails the test if path is not ignored by the checker.
func assertIgnored(t *testing.T, c IgnoreChecker, absPath string, isDir bool) {
	t.Helper()
	if !c.Ignored(absPath, isDir) {
		t.Errorf("expected %q (isDir=%v) to be ignored, but it was not", absPath, isDir)
	}
}

// assertNotIgnored fails the test if path is ignored by the checker.
func assertNotIgnored(t *testing.T, c IgnoreChecker, absPath string, isDir bool) {
	t.Helper()
	if c.Ignored(absPath, isDir) {
		t.Errorf("expected %q (isDir=%v) NOT to be ignored, but it was", absPath, isDir)
	}
}

// canonicalRoot returns the symlink-resolved absolute form a resolver stores
// for dir, mirroring NewResolver's canonicalization. Used by tests that assert
// on Resolver.Root().
func canonicalRoot(t *testing.T, dir string) string {
	t.Helper()
	return pathutil.ResolveExistingPrefix(filepath.Clean(dir))
}

// ---------------------------------------------------------------------------
// compile / analyze unit checks
// ---------------------------------------------------------------------------

func TestCompile_BareNameMatchesAnyDepth(t *testing.T) {
	// Bare name (no slash) at root -> matches at any depth, including root.
	p := compile("", "node_modules")
	if p.glob != "**/node_modules" {
		t.Fatalf("bare name root glob = %q, want **/node_modules", p.glob)
	}
	if p.dirOnly {
		t.Fatalf("bare name should not be dirOnly")
	}
}

func TestCompile_LeadingSlashIsAnchored(t *testing.T) {
	// A leading slash anchors the rule to the root (no **/ prefix).
	p := compile("", "/secret")
	if p.glob != "secret" {
		t.Fatalf("anchored root glob = %q, want secret", p.glob)
	}
}

func TestCompile_TrailingSlashIsDirOnly(t *testing.T) {
	p := compile("", "build/")
	if !p.dirOnly {
		t.Fatalf("trailing slash should set dirOnly")
	}
}

func TestCompile_InternalSlashAnchors(t *testing.T) {
	// A slash inside the body anchors to the root even without a leading slash.
	p := compile("", "src/temp")
	if p.glob != "src/temp" {
		t.Fatalf("internal-slash glob = %q, want src/temp", p.glob)
	}
}

func TestCompile_ScopedToNestedDir(t *testing.T) {
	// Bare name from a nested ignore file is scoped beneath that directory.
	p := compile("sub", "local")
	if p.glob != "sub/**/local" {
		t.Fatalf("nested bare glob = %q, want sub/**/local", p.glob)
	}
	// Anchored rule from a nested ignore file is prefixed with its directory.
	a := compile("sub", "/local")
	if a.glob != "sub/local" {
		t.Fatalf("nested anchored glob = %q, want sub/local", a.glob)
	}
}

// ---------------------------------------------------------------------------
// Resolver: root .gitignore + .aiignore, nested files, anchoring, dirOnly
// ---------------------------------------------------------------------------

func TestResolver_RootGitignoreAndAiignore(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".gitignore", "*.log\n")
	writeFile(t, root, ".aiignore", "*.secret\n")
	touchFile(t, root, "app.log")
	touchFile(t, root, "creds.secret")
	touchFile(t, root, "keep.txt")

	r, err := NewResolver(root)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}

	assertIgnored(t, r, joinRel(root, "app.log"), false)      // root .gitignore
	assertIgnored(t, r, joinRel(root, "creds.secret"), false) // root .aiignore
	assertNotIgnored(t, r, joinRel(root, "keep.txt"), false)  // not ignored
}

func TestResolver_NestedIgnoreFiles(t *testing.T) {
	root := t.TempDir()
	// Nested .gitignore deep in the tree.
	writeFile(t, root, "src/pkg/.gitignore", "*.gen.go\n")
	// Nested .aiignore.
	writeFile(t, root, "src/pkg/.aiignore", "drafts/\n")
	touchFile(t, root, "src/pkg/thing.gen.go")
	touchFile(t, root, "src/pkg/drafts/old.txt")
	touchFile(t, root, "src/pkg/keep.go")
	// A file with the same name outside the nested scope.
	touchFile(t, root, "other.gen.go")

	r, err := NewResolver(root)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}

	// Nested .gitignore matches the file under that directory.
	assertIgnored(t, r, joinRel(root, "src/pkg/thing.gen.go"), false)
	// Nested .aiignore dir pattern: the dir and its contents are ignored.
	assertIgnored(t, r, joinRel(root, "src/pkg/drafts"), true)
	assertIgnored(t, r, joinRel(root, "src/pkg/drafts/old.txt"), false)
	// Same name outside the nested scope is NOT ignored.
	assertNotIgnored(t, r, joinRel(root, "other.gen.go"), false)
	assertNotIgnored(t, r, joinRel(root, "src/pkg/keep.go"), false)
}

func TestResolver_BareNameMatchesAnyDepth(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".gitignore", "node_modules\n")
	touchFile(t, root, "node_modules/dummy")
	touchFile(t, root, "deep/node_modules/x")

	r, err := NewResolver(root)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}

	// Bare name matches the directory at the root...
	assertIgnored(t, r, joinRel(root, "node_modules"), true)
	// ...and at any depth.
	assertIgnored(t, r, joinRel(root, "deep/node_modules"), true)
	assertIgnored(t, r, joinRel(root, "deep/node_modules/x"), false)
	// A file within the ignored dir is matched too (ancestor is ignored).
	assertIgnored(t, r, joinRel(root, "node_modules/dummy"), false)
}

func TestResolver_AnchoredMatchesRootRelativeOnly(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".gitignore", "/secret\n")
	touchFile(t, root, "secret")
	touchFile(t, root, "deep/secret")

	r, err := NewResolver(root)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}

	// Anchored pattern matches only the root-relative path.
	assertIgnored(t, r, joinRel(root, "secret"), false)
	assertNotIgnored(t, r, joinRel(root, "deep/secret"), false)
}

func TestResolver_DirOnlyPatternsOnlyMatchDirs(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".gitignore", "build/\n")

	r, err := NewResolver(root)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}

	// "build/" matches a directory named build...
	assertIgnored(t, r, joinRel(root, "build"), true)
	// ...and its contents (because the ancestor dir is ignored).
	touchFile(t, root, "build/out.txt")
	assertIgnored(t, r, joinRel(root, "build/out.txt"), false)
	// ...but a plain FILE named build is NOT matched by a dirOnly pattern.
	_ = os.RemoveAll(joinRel(root, "build"))
	writeFile(t, root, "build", "not a dir")
	assertNotIgnored(t, r, joinRel(root, "build"), false)
}

func TestResolver_NonMatchingPathNotIgnored(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".gitignore", "*.log\n/dist/\n")
	touchFile(t, root, "src/main.go")
	touchFile(t, root, "README.md")

	r, err := NewResolver(root)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}

	assertNotIgnored(t, r, joinRel(root, "src/main.go"), false)
	assertNotIgnored(t, r, joinRel(root, "README.md"), false)
	// Path outside the root entirely.
	assertNotIgnored(t, r, joinRel(t.TempDir(), "x.log"), false)
}

// TestResolver_NegationLastMatchWins pins git's '!' semantics: a later rule
// re-includes what an earlier rule excluded, while every other path the
// earlier rule matched stays ignored.
func TestResolver_NegationLastMatchWins(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".gitignore", "*.tmp\n!keep.tmp\n")
	touchFile(t, root, "keep.tmp")
	touchFile(t, root, "other.tmp")

	r, err := NewResolver(root)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	assertNotIgnored(t, r, joinRel(root, "keep.tmp"), false) // re-included by '!'
	assertIgnored(t, r, joinRel(root, "other.tmp"), false)   // still excluded
}

func TestResolver_UnionOfGitignoreAndAiignore(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".gitignore", "*.log\n")
	writeFile(t, root, ".aiignore", "*.bin\n")
	touchFile(t, root, "a.log")
	touchFile(t, root, "b.bin")
	touchFile(t, root, "c.txt")

	r, err := NewResolver(root)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	assertIgnored(t, r, joinRel(root, "a.log"), false)
	assertIgnored(t, r, joinRel(root, "b.bin"), false)
	assertNotIgnored(t, r, joinRel(root, "c.txt"), false)
}

// ---------------------------------------------------------------------------
// Resolver.Match direct API (root-relative paths)
// ---------------------------------------------------------------------------

func TestResolver_MatchRootRelativeAPI(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".gitignore", "/dist\n*.log\nbuild/\n")
	r, err := NewResolver(root)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	cases := []struct {
		rel  string
		dir  bool
		want bool
	}{
		{"dist", false, true},      // anchored root file
		{"sub/dist", false, false}, // anchored -> not nested
		{"app.log", false, true},   // bare name any depth
		{"deep/app.log", false, true},
		{"build", true, true},    // dirOnly matches dir
		{"build", false, false},  // dirOnly not a file
		{"build/x", false, true}, // contents under ignored dir
		{"src/main.go", false, false},
		{".", false, false}, // root itself
		{"", false, false},
	}
	for _, c := range cases {
		if got := r.Match(c.rel, c.dir); got != c.want {
			t.Errorf("Match(%q, dir=%v) = %v, want %v", c.rel, c.dir, got, c.want)
		}
	}
}

// TestResolver_MatchRootEscapeGuard verifies the root-escape guard matches only
// paths whose first segment is ".." (i.e. they escape the root), and not in-root
// files whose name merely begins with two dots. Previously the guard used
// strings.HasPrefix(relPath, ".."), which also matched an in-root "..foo" and
// wrongly reported it as not-ignored regardless of any matching rule.
func TestResolver_MatchRootEscapeGuard(t *testing.T) {
	root := t.TempDir()
	// A rule that explicitly matches a file whose name begins with two dots.
	writeFile(t, root, ".gitignore", "..foo\n")
	r, err := NewResolver(root)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}

	// "..foo" is an in-root file matched by the rule -> ignored.
	if got := r.Match("..foo", false); got != true {
		t.Errorf(`Match("..foo") = %v, want true (in-root file matched by rule)`, got)
	}
	// A genuine root-escape path is still rejected (never ignored).
	if got := r.Match("../sibling", false); got != false {
		t.Errorf(`Match("../sibling") = %v, want false (escapes root)`, got)
	}
}

// ---------------------------------------------------------------------------
// Options: NewResolverWithOptions — ignore-file subsets, extra patterns
// ---------------------------------------------------------------------------

// TestResolverWithOptions_NilIgnoreFilesMeansBoth verifies the zero Options is
// exactly NewResolver: both ignore files are honoured.
func TestResolverWithOptions_NilIgnoreFilesMeansBoth(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".gitignore", "*.log\n")
	writeFile(t, root, ".aiignore", "*.secret\n")
	touchFile(t, root, "app.log")
	touchFile(t, root, "creds.secret")

	r, err := NewResolverWithOptions(root, Options{})
	if err != nil {
		t.Fatalf("NewResolverWithOptions: %v", err)
	}

	assertIgnored(t, r, joinRel(root, "app.log"), false)      // .gitignore
	assertIgnored(t, r, joinRel(root, "creds.secret"), false) // .aiignore

	// An explicitly listed pair behaves the same as nil.
	rb, err := NewResolverWithOptions(root, Options{IgnoreFiles: []string{".gitignore", ".aiignore"}})
	if err != nil {
		t.Fatalf("NewResolverWithOptions (explicit both): %v", err)
	}
	assertIgnored(t, rb, joinRel(root, "app.log"), false)
	assertIgnored(t, rb, joinRel(root, "creds.secret"), false)
}

// TestResolverWithOptions_OnlyGitignore verifies a narrowed set honours
// .gitignore (root and nested) while .aiignore files contribute nothing.
func TestResolverWithOptions_OnlyGitignore(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".gitignore", "*.log\n")
	writeFile(t, root, ".aiignore", "*.secret\n")
	writeFile(t, root, "pkg/.aiignore", "*.draft\n")
	touchFile(t, root, "app.log")
	touchFile(t, root, "creds.secret")
	touchFile(t, root, "pkg/notes.draft")

	r, err := NewResolverWithOptions(root, Options{IgnoreFiles: []string{".gitignore"}})
	if err != nil {
		t.Fatalf("NewResolverWithOptions: %v", err)
	}

	assertIgnored(t, r, joinRel(root, "app.log"), false)            // .gitignore honoured
	assertNotIgnored(t, r, joinRel(root, "creds.secret"), false)    // .aiignore not honoured
	assertNotIgnored(t, r, joinRel(root, "pkg/notes.draft"), false) // nested .aiignore not honoured
}

// TestResolverWithOptions_OnlyAiignore verifies the mirrored narrowing: only
// .aiignore files (root and nested) contribute rules.
func TestResolverWithOptions_OnlyAiignore(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".gitignore", "*.log\n")
	writeFile(t, root, ".aiignore", "*.secret\n")
	writeFile(t, root, "pkg/.gitignore", "*.gen.go\n")
	touchFile(t, root, "app.log")
	touchFile(t, root, "creds.secret")
	touchFile(t, root, "pkg/thing.gen.go")

	r, err := NewResolverWithOptions(root, Options{IgnoreFiles: []string{".aiignore"}})
	if err != nil {
		t.Fatalf("NewResolverWithOptions: %v", err)
	}

	assertNotIgnored(t, r, joinRel(root, "app.log"), false)          // .gitignore not honoured
	assertIgnored(t, r, joinRel(root, "creds.secret"), false)        // .aiignore honoured
	assertNotIgnored(t, r, joinRel(root, "pkg/thing.gen.go"), false) // nested .gitignore not honoured
}

// TestResolverWithOptions_NoIgnoreFilesOnlyExtraPatterns verifies an empty
// non-nil IgnoreFiles honours no ignore file at all, leaving only
// ExtraPatterns in effect (on-disk .gitignore/.aiignore are ignored as sources).
func TestResolverWithOptions_NoIgnoreFilesOnlyExtraPatterns(t *testing.T) {
	root := t.TempDir()
	// Both ignore files exist on disk but must not be read.
	writeFile(t, root, ".gitignore", "*.log\n")
	writeFile(t, root, ".aiignore", "*.secret\n")
	touchFile(t, root, "app.log")
	touchFile(t, root, "creds.secret")
	touchFile(t, root, "cache/blob.bin")

	r, err := NewResolverWithOptions(root, Options{
		IgnoreFiles:   []string{},
		ExtraPatterns: []string{"cache/"},
	})
	if err != nil {
		t.Fatalf("NewResolverWithOptions: %v", err)
	}

	assertNotIgnored(t, r, joinRel(root, "app.log"), false)      // .gitignore not honoured
	assertNotIgnored(t, r, joinRel(root, "creds.secret"), false) // .aiignore not honoured
	assertIgnored(t, r, joinRel(root, "cache"), true)            // extra pattern honoured
	assertIgnored(t, r, joinRel(root, "cache/blob.bin"), false)  // contents via ignored ancestor
}

// TestResolverWithOptions_ExtraPatternsDirOnly verifies a trailing-slash
// extra pattern matches directories (and their contents) but not a plain file
// with the same name.
func TestResolverWithOptions_ExtraPatternsDirOnly(t *testing.T) {
	root := t.TempDir()
	touchFile(t, root, "build/out.txt")
	touchFile(t, root, "src/build/inner.txt")

	r, err := NewResolverWithOptions(root, Options{ExtraPatterns: []string{"build/"}})
	if err != nil {
		t.Fatalf("NewResolverWithOptions: %v", err)
	}

	assertIgnored(t, r, joinRel(root, "build"), true)          // dir matched (any depth)
	assertIgnored(t, r, joinRel(root, "build/out.txt"), false) // contents via ancestor
	assertIgnored(t, r, joinRel(root, "src/build"), true)      // bare name: any depth
	assertIgnored(t, r, joinRel(root, "src/build/inner.txt"), false)

	// A plain FILE named build is not matched by the dir-only rule.
	fileRoot := t.TempDir()
	writeFile(t, fileRoot, "build", "not a dir")
	fr, err := NewResolverWithOptions(fileRoot, Options{ExtraPatterns: []string{"build/"}})
	if err != nil {
		t.Fatalf("NewResolverWithOptions (file named build): %v", err)
	}
	assertNotIgnored(t, fr, joinRel(fileRoot, "build"), false)
}

// TestResolverWithOptions_ExtraPatternsAnchoring verifies a leading-slash
// extra pattern is anchored to the root and does not match nested namesakes.
func TestResolverWithOptions_ExtraPatternsAnchoring(t *testing.T) {
	root := t.TempDir()
	touchFile(t, root, "dist/bundle.js")
	touchFile(t, root, "pkg/dist/other.js")

	r, err := NewResolverWithOptions(root, Options{ExtraPatterns: []string{"/dist"}})
	if err != nil {
		t.Fatalf("NewResolverWithOptions: %v", err)
	}

	assertIgnored(t, r, joinRel(root, "dist"), true)            // anchored: root-level dir
	assertIgnored(t, r, joinRel(root, "dist/bundle.js"), false) // contents via ancestor
	assertNotIgnored(t, r, joinRel(root, "pkg/dist"), true)     // anchored: nested namesake NOT matched
	assertNotIgnored(t, r, joinRel(root, "pkg/dist/other.js"), false)
}

// TestResolverWithOptions_ExtraPatternsAnyDepth verifies a bare-name extra
// pattern matches at the root and at any depth beneath it.
func TestResolverWithOptions_ExtraPatternsAnyDepth(t *testing.T) {
	root := t.TempDir()
	touchFile(t, root, "app.log")
	touchFile(t, root, "deep/nested/b.log")

	r, err := NewResolverWithOptions(root, Options{ExtraPatterns: []string{"*.log"}})
	if err != nil {
		t.Fatalf("NewResolverWithOptions: %v", err)
	}

	assertIgnored(t, r, joinRel(root, "app.log"), false)
	assertIgnored(t, r, joinRel(root, "deep/nested/b.log"), false)
}

// TestResolverWithOptions_ExtraPatternsLayerOnTopOfFiles verifies extra
// patterns apply in addition to (not instead of) the ignore files' rules.
func TestResolverWithOptions_ExtraPatternsLayerOnTopOfFiles(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".gitignore", "*.log\n")
	touchFile(t, root, "app.log")
	touchFile(t, root, "vendor/lib.a")
	touchFile(t, root, "keep.txt")

	r, err := NewResolverWithOptions(root, Options{ExtraPatterns: []string{"vendor/"}})
	if err != nil {
		t.Fatalf("NewResolverWithOptions: %v", err)
	}

	assertIgnored(t, r, joinRel(root, "app.log"), false) // from .gitignore
	assertIgnored(t, r, joinRel(root, "vendor"), true)   // from extra patterns
	assertIgnored(t, r, joinRel(root, "vendor/lib.a"), false)
	assertNotIgnored(t, r, joinRel(root, "keep.txt"), false)
}

// TestResolverWithOptions_ExtraPatternsDoNotLeakNestedRules replaces the
// former load-time pruning probe. There is no load walk any more; the
// equivalent property is that a nested ignore file beneath a directory an
// extra pattern excludes never leaks rules into the rest of the tree, because
// a query for any other path never loads that directory's files.
func TestResolverWithOptions_ExtraPatternsDoNotLeakNestedRules(t *testing.T) {
	root := t.TempDir()
	// vendored/ is ignored only by the extra pattern, not by any ignore file.
	writeFile(t, root, "vendored/.gitignore", "*.txt\n")
	writeFile(t, root, "vendored/.aiignore", "*.md\n")
	touchFile(t, root, "notes.txt")
	touchFile(t, root, "readme.md")
	touchFile(t, root, "vendored/doc.md")

	r, err := NewResolverWithOptions(root, Options{ExtraPatterns: []string{"vendored/"}})
	if err != nil {
		t.Fatalf("NewResolverWithOptions: %v", err)
	}

	// The vendored/ dir and its contents are ignored by the extra pattern...
	assertIgnored(t, r, joinRel(root, "vendored"), true)
	assertIgnored(t, r, joinRel(root, "vendored/doc.md"), false)
	// ...and its nested ignore files never leak: a root-level query consults
	// only the root's files, so the directory-scoped "*.txt" / "*.md" rules
	// do not exist for any other path.
	assertNotIgnored(t, r, joinRel(root, "notes.txt"), false)
	assertNotIgnored(t, r, joinRel(root, "readme.md"), false)
	// The .aiignore query is a separate (hard-deny) layer: the extra pattern
	// does not exclude vendored/ for it, so the nested .aiignore IS consulted
	// for a path beneath vendored/. The former load-time pruning produced a
	// false negative here; lazy resolution has none.
	if !r.IgnoredByAIIgnore(joinRel(root, "vendored/doc.md"), false) {
		t.Errorf("IgnoredByAIIgnore(vendored/doc.md) = false, want true (the nested .aiignore is a hard deny the config layer cannot prune)")
	}
	// And that nested .aiignore still does not leak to the root level.
	if r.IgnoredByAIIgnore(joinRel(root, "readme.md"), false) {
		t.Errorf("IgnoredByAIIgnore(readme.md) = true, want false (nested .aiignore is scoped to vendored/)")
	}
}

// TestResolverWithOptions_ExtraPatternsExcludedFromAIQuery verifies extra
// patterns carry the "config" origin and are therefore excluded from the
// .aiignore-scoped query, like .gitignore-sourced rules.
func TestResolverWithOptions_ExtraPatternsExcludedFromAIQuery(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".aiignore", "*.secret\n")
	touchFile(t, root, "creds.secret")
	touchFile(t, root, "app.log")

	r, err := NewResolverWithOptions(root, Options{ExtraPatterns: []string{"*.log"}})
	if err != nil {
		t.Fatalf("NewResolverWithOptions: %v", err)
	}

	assertIgnored(t, r, joinRel(root, "app.log"), false)      // full query sees the config rule
	assertIgnored(t, r, joinRel(root, "creds.secret"), false) // .aiignore rule still works
	if r.IgnoredByAIIgnore(joinRel(root, "app.log"), false) {
		t.Errorf("IgnoredByAIIgnore(app.log) = true, want false (rule has origin %q)", configOrigin)
	}
	if !r.IgnoredByAIIgnore(joinRel(root, "creds.secret"), false) {
		t.Errorf("IgnoredByAIIgnore(creds.secret) = false, want true (rule is from .aiignore)")
	}
}

// TestResolverWithOptions_ExtraPatternLineNormalization verifies extra
// patterns go through the same line normalization as ignore files — comments
// and blank lines are skipped, surrounding whitespace is trimmed — and that
// a '!' line re-includes within the config layer.
func TestResolverWithOptions_ExtraPatternLineNormalization(t *testing.T) {
	root := t.TempDir()
	touchFile(t, root, "app.log")
	touchFile(t, root, "keep.txt")
	touchFile(t, root, "other.txt")

	r, err := NewResolverWithOptions(root, Options{ExtraPatterns: []string{
		"# comment line",
		"",
		"*.txt",
		"!keep.txt",   // negation: re-includes keep.txt
		"   *.log   ", // surrounding whitespace trimmed
	}})
	if err != nil {
		t.Fatalf("NewResolverWithOptions: %v", err)
	}

	assertIgnored(t, r, joinRel(root, "app.log"), false)     // real pattern honoured
	assertIgnored(t, r, joinRel(root, "other.txt"), false)   // excluded by *.txt
	assertNotIgnored(t, r, joinRel(root, "keep.txt"), false) // re-included by '!'
}

// TestResolverWithOptions_UnknownIgnoreFileRejected verifies an unrecognized
// IgnoreFiles entry fails the build instead of silently honouring nothing.
func TestResolverWithOptions_UnknownIgnoreFileRejected(t *testing.T) {
	root := t.TempDir()
	_, err := NewResolverWithOptions(root, Options{IgnoreFiles: []string{".gitignore", ".ignore"}})
	if err == nil {
		t.Fatalf("NewResolverWithOptions with unknown ignore file: want error, got nil")
	}
	if _, err := NewResolverWithOptionsContext(context.Background(), root, Options{IgnoreFiles: []string{".hgignore"}}); err == nil {
		t.Fatalf("NewResolverWithOptionsContext with unknown ignore file: want error, got nil")
	}
}

// ---------------------------------------------------------------------------
// Multi: root selection, containment, IgnoreChecker
// ---------------------------------------------------------------------------

func TestMulti_RootForSelectsContainingRoot(t *testing.T) {
	alpha := t.TempDir()
	beta := t.TempDir()
	writeFile(t, alpha, ".gitignore", "*.alpha\n")
	writeFile(t, beta, ".gitignore", "*.beta\n")
	touchFile(t, alpha, "x.alpha")
	touchFile(t, beta, "y.beta")

	m, err := NewMulti(nil, alpha, beta)
	if err != nil {
		t.Fatalf("NewMulti: %v", err)
	}

	// Each root's own patterns apply only within that root.
	assertIgnored(t, m, joinRel(alpha, "x.alpha"), false)
	assertNotIgnored(t, m, joinRel(alpha, "y.beta"), false)
	assertIgnored(t, m, joinRel(beta, "y.beta"), false)
	assertNotIgnored(t, m, joinRel(beta, "x.alpha"), false)

	// RootFor returns the matching resolver. Its root is stored in
	// symlink-resolved (canonical) form, so compare against canonicalRoot.
	if got := m.RootFor(joinRel(alpha, "x.alpha")); got == nil || got.Root() != canonicalRoot(t, alpha) {
		t.Errorf("RootFor(alpha path) = %v, want alpha root %s", got, canonicalRoot(t, alpha))
	}
	if got := m.RootFor(joinRel(beta, "y.beta")); got == nil || got.Root() != canonicalRoot(t, beta) {
		t.Errorf("RootFor(beta path) = %v, want beta root %s", got, canonicalRoot(t, beta))
	}
}

func TestMulti_IgnoredFalseOutsideAllRoots(t *testing.T) {
	alpha := t.TempDir()
	writeFile(t, alpha, ".gitignore", "*.log\n")
	m, err := NewMulti(nil, alpha)
	if err != nil {
		t.Fatalf("NewMulti: %v", err)
	}

	// A path under no known root is never ignored (resolver is path-based, no
	// stat required).
	outside := joinRel(t.TempDir(), "sneaky.log")
	if m.RootFor(outside) != nil {
		t.Error("RootFor should be nil for a path under no known root")
	}
	assertNotIgnored(t, m, outside, false)
}

func TestMulti_BothImplementIgnoreChecker(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".gitignore", "*.log\n")
	r, err := NewResolver(root)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	m, err := NewMulti(nil, root)
	if err != nil {
		t.Fatalf("NewMulti: %v", err)
	}

	// Compile-time assertion: both concrete types satisfy IgnoreChecker.
	var _ IgnoreChecker = r
	var _ IgnoreChecker = m

	touchFile(t, root, "a.log")
	assertIgnored(t, r, joinRel(root, "a.log"), false)
	assertIgnored(t, m, joinRel(root, "a.log"), false)
}

func TestNewMulti_RequiresAtLeastOneRoot(t *testing.T) {
	if _, err := NewMulti(nil); err == nil {
		t.Fatal("NewMulti() should error without roots")
	}
}

// TestResolver_SymlinkedRootDoesNotLeak is the regression guard for a
// path-form mismatch that silently leaked ignored files (including
// .aiignore-gated secrets). Previously NewResolver stored the root as a raw
// (un-resolved) path while the tools' resolvePath and IsWithinPath symlink-
// resolve both sides: a resolver built from a symlinked/raw root (e.g. macOS
// /tmp) queried with a resolved path (e.g. /private/tmp/...) yielded a
// filepath.Rel of "../../private/tmp/...", and Match's ".." guard reported the
// file as NOT ignored. The resolver now canonicalizes its root and resolves
// query paths, so either form the caller supplies resolves correctly.
//
// This reproduces the macOS /tmp -> /private/tmp scenario portably by creating
// an explicit symlink, so it is not platform-dependent.
func TestResolver_SymlinkedRootDoesNotLeak(t *testing.T) {
	realDir := t.TempDir()
	writeFile(t, realDir, ".gitignore", "*.log\n")
	writeFile(t, realDir, ".aiignore", "*.secret\n")
	touchFile(t, realDir, "app.log")
	touchFile(t, realDir, "creds.secret")
	touchFile(t, realDir, "keep.txt")

	// Create a symlink "link" -> realDir. Skip the test on systems that cannot
	// create symlinks (some restricted Windows setups).
	linkParent := t.TempDir()
	link := filepath.Join(linkParent, "link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Skipf("cannot create symlink, skipping symlink-root regression test: %v", err)
	}

	// resolved form of the target dir (what EvalSymlinks / the tools produce).
	resolvedReal, err := filepath.EvalSymlinks(realDir)
	if err != nil {
		resolvedReal = realDir
	}

	// Sanity: the symlink form and the resolved form actually differ on this
	// system — otherwise the test exercises nothing. When they coincide the
	// assertions below still hold, but they would not prove anything new.
	if link == resolvedReal {
		t.Logf("symlink form == resolved form on this system; test still passes but does not exercise the mismatch")
	}

	r, err := NewResolver(link) // build from the SYMLINK (raw) path
	if err != nil {
		t.Fatalf("NewResolver(symlink): %v", err)
	}

	// The stored root must be the canonical (resolved) form, not the symlink.
	if r.Root() != resolvedReal {
		t.Errorf("root = %q, want canonical %q (symlink must be resolved)", r.Root(), resolvedReal)
	}

	// Query with the RESOLVED target form — the form the tools emit when a
	// workspace is in context. This is the case that previously leaked.
	assertIgnored(t, r, filepath.Join(resolvedReal, "app.log"), false)
	assertIgnored(t, r, filepath.Join(resolvedReal, "creds.secret"), false)
	assertNotIgnored(t, r, filepath.Join(resolvedReal, "keep.txt"), false)

	// Query with the SYMLINK form too — the form callers without a workspace
	// in context supply. Belt-and-suspenders: both forms must agree.
	assertIgnored(t, r, filepath.Join(link, "app.log"), false)
	assertIgnored(t, r, filepath.Join(link, "creds.secret"), false)
	assertNotIgnored(t, r, filepath.Join(link, "keep.txt"), false)
}

// TestResolver_NeverLoadsGitDirRules verifies that ignore files below a .git
// directory are never consulted — not for a root-level query (which never
// reaches .git) and not even for a query INSIDE .git, whose chain would
// otherwise load .git/objects/.gitignore. The .git directory is skipped on
// the chain without being inspected at all.
func TestResolver_NeverLoadsGitDirRules(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".gitignore", "build/\n")
	// A .gitignore under .git that would (wrongly) ignore *.go if collected.
	writeFile(t, root, ".git/info/exclude", "*.go\n")
	writeFile(t, root, ".git/objects/.gitignore", "*.go\n")
	touchFile(t, root, "main.go")
	touchFile(t, root, ".git/objects/pack.go")

	r, err := NewResolver(root)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}

	// main.go must NOT be ignored: the .gitignore files under .git are never
	// loaded.
	assertNotIgnored(t, r, joinRel(root, "main.go"), false)
	// build/ (from the real root .gitignore) is still honoured.
	assertIgnored(t, r, joinRel(root, "build"), true)
	// Even a path inside .git does not pick up .git/objects/.gitignore...
	assertNotIgnored(t, r, joinRel(root, ".git/objects/pack.go"), false)
	// ...while the root's own rules still apply beneath .git.
	assertIgnored(t, r, joinRel(root, ".git/objects/build"), true)
}

// TestResolver_IgnoredSubtreeNestedRulesDoNotLeak verifies the lazy
// replacement for load-time pruning: a directory that is itself ignored by an
// earlier (root-level) rule never contributes its nested ignore file to any
// OTHER path, because a query for another path never loads it. For a path
// BENEATH the ignored directory the nested file is irrelevant for a different
// reason — the excluded ancestor already decides (D1) and the chain stops
// before reaching it.
func TestResolver_IgnoredSubtreeNestedRulesDoNotLeak(t *testing.T) {
	root := t.TempDir()
	// Ignore the whole vendored/ directory at the root.
	writeFile(t, root, ".gitignore", "vendored/\n")
	// A nested ignore file under the ignored dir that would (wrongly) ignore
	// *.txt everywhere reachable from vendored/ if it were consulted for other
	// paths.
	writeFile(t, root, "vendored/.gitignore", "*.txt\n")
	touchFile(t, root, "notes.txt")
	touchFile(t, root, "vendored/doc.md")

	r, err := NewResolver(root)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}

	// notes.txt at the root is NOT ignored: vendored/'s nested ignore file is
	// never loaded for a root-level query.
	assertNotIgnored(t, r, joinRel(root, "notes.txt"), false)
	// The ignored dir and its contents are still ignored by the root rule.
	assertIgnored(t, r, joinRel(root, "vendored"), true)
	assertIgnored(t, r, joinRel(root, "vendored/doc.md"), false)
}

// TestResolver_IgnoredByAIIgnore verifies that the origin-scoped query reports
// only .aiignore-sourced ignores, leaving .gitignore-sourced ignores to git
// (which honours negation). This is the key behaviour the ListDirectory OR-merge
// relies on: layering only .aiignore on top of git preserves git's un-ignore.
func TestResolver_IgnoredByAIIgnore(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".gitignore", "*.log\nbuild/\n")
	writeFile(t, root, ".aiignore", "*.secret\ndrafts/\n")
	touchFile(t, root, "app.log")
	touchFile(t, root, "build/app")
	touchFile(t, root, "creds.secret")
	touchFile(t, root, "drafts/old.txt")
	touchFile(t, root, "keep.txt")

	r, err := NewResolver(root)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}

	// Full Ignored honours both files.
	assertIgnored(t, r, joinRel(root, "app.log"), false)      // .gitignore
	assertIgnored(t, r, joinRel(root, "creds.secret"), false) // .aiignore
	assertIgnored(t, r, joinRel(root, "build"), true)         // .gitignore dir
	assertIgnored(t, r, joinRel(root, "drafts"), true)        // .aiignore dir

	// IgnoredByAIIgnore honours ONLY .aiignore rules.
	assertNotIgnoredAI := func(absPath string, isDir bool) {
		t.Helper()
		if r.IgnoredByAIIgnore(absPath, isDir) {
			t.Errorf("IgnoredByAIIgnore(%q) = true, want false (rule is from .gitignore)", absPath)
		}
	}
	assertIgnoredAI := func(absPath string, isDir bool) {
		t.Helper()
		if !r.IgnoredByAIIgnore(absPath, isDir) {
			t.Errorf("IgnoredByAIIgnore(%q) = false, want true (rule is from .aiignore)", absPath)
		}
	}

	// .gitignore-sourced ignores are NOT reported by the AI-only query.
	assertNotIgnoredAI(joinRel(root, "app.log"), false) // *.log from .gitignore
	assertNotIgnoredAI(joinRel(root, "build"), true)    // build/ from .gitignore
	// .aiignore-sourced ignores ARE reported.
	assertIgnoredAI(joinRel(root, "creds.secret"), false) // *.secret from .aiignore
	assertIgnoredAI(joinRel(root, "drafts"), true)        // drafts/ from .aiignore
	// Contents of an .aiignore-ignored dir are reported (ancestor walking).
	assertIgnoredAI(joinRel(root, "drafts/old.txt"), false)
	// Unignored file stays unignored.
	assertNotIgnoredAI(joinRel(root, "keep.txt"), false)
}

// TestResolver_IgnoredByAIIgnoreOutOfRoot verifies that a path outside the
// resolver's root is never reported as .aiignore-ignored. filepath.Rel of such
// a path escapes the root (".."), which match's guard rejects.
func TestResolver_IgnoredByAIIgnoreOutOfRoot(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".aiignore", "*.secret\n")

	r, err := NewResolver(root)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}

	outside := joinRel(t.TempDir(), "sneaky.secret")
	if got := r.IgnoredByAIIgnore(outside, false); got {
		t.Errorf("IgnoredByAIIgnore(out-of-root %q) = true, want false", outside)
	}
}

// TestResolver_IgnoredByAIIgnoreNestedAiignore verifies that a nested
// .aiignore (beneath a directory that is NOT git-ignored) contributes
// .aiignore-scoped rules, and that a nested .gitignore rule in the same
// subtree is excluded from the .aiignore-only query.
func TestResolver_IgnoredByAIIgnoreNestedAiignore(t *testing.T) {
	root := t.TempDir()
	// Nested .gitignore and .aiignore under a non-ignored directory.
	writeFile(t, root, "pkg/.gitignore", "*.gen.go\n")
	writeFile(t, root, "pkg/.aiignore", "drafts/\n")
	touchFile(t, root, "pkg/thing.gen.go")
	touchFile(t, root, "pkg/drafts/old.txt")
	touchFile(t, root, "pkg/keep.go")

	r, err := NewResolver(root)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}

	// Sanity: the full Ignored query honours both nested files.
	assertIgnored(t, r, joinRel(root, "pkg/thing.gen.go"), false) // nested .gitignore
	assertIgnored(t, r, joinRel(root, "pkg/drafts"), true)        // nested .aiignore

	// The .aiignore-only query reports the nested .aiignore rule...
	if got := r.IgnoredByAIIgnore(joinRel(root, "pkg/drafts"), true); !got {
		t.Errorf("IgnoredByAIIgnore(pkg/drafts) = false, want true (nested .aiignore)")
	}
	if got := r.IgnoredByAIIgnore(joinRel(root, "pkg/drafts/old.txt"), false); !got {
		t.Errorf("IgnoredByAIIgnore(pkg/drafts/old.txt) = false, want true (contents of nested .aiignore dir)")
	}
	// ...but NOT the nested .gitignore rule.
	if got := r.IgnoredByAIIgnore(joinRel(root, "pkg/thing.gen.go"), false); got {
		t.Errorf("IgnoredByAIIgnore(pkg/thing.gen.go) = true, want false (nested .gitignore)")
	}
	// Unignored file stays unignored.
	if got := r.IgnoredByAIIgnore(joinRel(root, "pkg/keep.go"), false); got {
		t.Errorf("IgnoredByAIIgnore(pkg/keep.go) = true, want false")
	}
}

// TestMulti_IgnoredByAIIgnore verifies the multi-root mirror: each root's
// .aiignore rules apply only within that root, a path outside all roots is
// never ignored, and the per-root resolver (via RootFor) agrees with the
// Multi-level convenience method.
func TestMulti_IgnoredByAIIgnore(t *testing.T) {
	alpha := t.TempDir()
	beta := t.TempDir()
	writeFile(t, alpha, ".gitignore", "*.log\n")
	writeFile(t, alpha, ".aiignore", "*.secret\n")
	writeFile(t, beta, ".aiignore", "*.key\n")
	touchFile(t, alpha, "creds.secret")
	touchFile(t, beta, "priv.key")
	touchFile(t, alpha, "app.log")

	m, err := NewMulti(nil, alpha, beta)
	if err != nil {
		t.Fatalf("NewMulti: %v", err)
	}

	// alpha's .aiignore applies only within alpha.
	if got := m.IgnoredByAIIgnore(joinRel(alpha, "creds.secret"), false); !got {
		t.Errorf("Multi.IgnoredByAIIgnore(alpha creds.secret) = false, want true")
	}
	// alpha's .gitignore-only ignore (*.log) is NOT reported by the AI query.
	if got := m.IgnoredByAIIgnore(joinRel(alpha, "app.log"), false); got {
		t.Errorf("Multi.IgnoredByAIIgnore(alpha app.log) = true, want false (.gitignore)")
	}
	// beta's .aiignore applies within beta, and alpha's rule does not leak.
	if got := m.IgnoredByAIIgnore(joinRel(beta, "priv.key"), false); !got {
		t.Errorf("Multi.IgnoredByAIIgnore(beta priv.key) = false, want true")
	}
	if got := m.IgnoredByAIIgnore(joinRel(beta, "creds.secret"), false); got {
		t.Errorf("Multi.IgnoredByAIIgnore(beta creds.secret) = true, want false (alpha rule must not leak)")
	}
	// Out-of-root path is never ignored.
	outside := joinRel(t.TempDir(), "stray.secret")
	if got := m.IgnoredByAIIgnore(outside, false); got {
		t.Errorf("Multi.IgnoredByAIIgnore(out-of-root) = true, want false")
	}

	// The per-root resolver selected by RootFor agrees with the Multi method.
	r := m.RootFor(joinRel(alpha, "creds.secret"))
	if r == nil {
		t.Fatal("RootFor(alpha creds.secret) = nil, want the alpha resolver")
	}
	if gotAI, gotMulti := r.IgnoredByAIIgnore(joinRel(alpha, "creds.secret"), false),
		m.IgnoredByAIIgnore(joinRel(alpha, "creds.secret"), false); gotAI != gotMulti {
		t.Errorf("RootFor().IgnoredByAIIgnore = %v, Multi.IgnoredByAIIgnore = %v, want equal", gotAI, gotMulti)
	}
}

// TestNewMultiFromResolvers verifies that a Multi can be assembled from
// pre-built resolvers (so callers can skip+log roots that failed to build
// instead of failing the whole workspace atomically).
func TestNewMultiFromResolvers(t *testing.T) {
	a := t.TempDir()
	writeFile(t, a, ".aiignore", "*.secret\n")
	touchFile(t, a, "x.secret")

	ra, err := NewResolver(a)
	if err != nil {
		t.Fatalf("NewResolver(a): %v", err)
	}

	// Empty input → nil.
	if m := NewMultiFromResolvers(nil); m != nil {
		t.Fatalf("NewMultiFromResolvers() = %v, want nil", m)
	}

	m := NewMultiFromResolvers(nil, ra)
	if m == nil {
		t.Fatalf("NewMultiFromResolvers(nil, ra) = nil, want non-nil")
	}
	assertIgnored(t, m, joinRel(a, "x.secret"), false)
}

func TestNewResolverContext_PreCancelledContextReturnsCanceled(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".gitignore", "build/\n")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	r, err := NewResolverContext(ctx, root)
	if err == nil {
		t.Fatal("expected an error from a pre-cancelled context")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error must wrap context.Canceled, got %v", err)
	}
	if r != nil {
		t.Fatal("a cancelled build must not publish a resolver")
	}
}

// TestNewResolverContext_ConstructionDoesNotWalk replaces the former
// mid-walk cancellation test. Construction touches only the root, so there is
// nothing to cancel: a context cancelled AFTER the build leaves the resolver
// fully functional, and the build over a 10 000-entry tree is not where the
// entries get read — the first query under a directory loads that directory
// alone.
func TestNewResolverContext_ConstructionDoesNotWalk(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".gitignore", "build/\n")
	for i := 0; i < 100; i++ {
		dir := fmt.Sprintf("d%03d", i)
		for j := 0; j < 100; j++ {
			touchFile(t, root, dir+fmt.Sprintf("/f%03d.txt", j))
		}
	}
	// A rule that only a nested file contributes: nothing reads it until a
	// query under its directory arrives.
	writeFile(t, root, "d042/.gitignore", "*.txt\n")

	ctx, cancel := context.WithCancel(context.Background())
	r, err := NewResolverContext(ctx, root)
	if err != nil {
		t.Fatalf("NewResolverContext: %v", err)
	}
	// Only the root has been resolved so far.
	r.mu.Lock()
	cached := len(r.cache)
	r.mu.Unlock()
	if cached != 0 {
		t.Fatalf("construction cached %d directory entries, want 0 (no walk)", cached)
	}

	// Cancelling after the build changes nothing for the already-built
	// resolver: queries keep resolving lazily.
	cancel()
	assertIgnored(t, r, joinRel(root, "build/out.o"), true)
	assertIgnored(t, r, joinRel(root, "d042/f000.txt"), false) // nested file loaded on demand
	assertNotIgnored(t, r, joinRel(root, "d041/f000.txt"), false)
}

func TestNewResolverContext_NilContextMeansBackground(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".gitignore", "build/\n")

	//nolint:staticcheck // SA1012: passing a nil ctx is the exact behavior under test (nil means context.Background).
	r, err := NewResolverContext(nil, root)
	if err != nil {
		t.Fatalf("NewResolverContext(nil, %q): %v", root, err)
	}
	assertIgnored(t, r, joinRel(root, "build/out.o"), true)
}

// TestReadIgnoreFile_ByteLimitExceeded verifies that an ignore file larger
// than the per-file byte cap is refused instead of being loaded partially.
// Under lazy resolution the refusal happens when the directory is first
// queried, not at construction, and it fails that FILE's layer closed: every
// path under the directory is reported ignored by the full query, while the
// other origin's layer is unaffected.
func TestReadIgnoreFile_ByteLimitExceeded(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	// ~1.2 MiB of comment lines: above the 1 MiB per-file cap, but well under
	// the rule cap (comments compile to no rules).
	var b strings.Builder
	line := strings.Repeat("x", 4096)
	for i := 0; i < 300; i++ {
		b.WriteString("# ")
		b.WriteString(line)
		b.WriteByte('\n')
	}
	writeFile(t, root, ".gitignore", b.String())
	writeFile(t, root, ".aiignore", "*.secret\n")
	touchFile(t, root, "keep.txt")
	touchFile(t, root, "creds.secret")

	// Construction succeeds: nothing is read until a query arrives.
	r, err := NewResolver(root)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	// The first query loads the root's files; the oversized .gitignore fails
	// the full query closed for every path under the root...
	assertIgnored(t, r, joinRel(root, "keep.txt"), false)
	// ...but only for its own origin: the .aiignore layer still answers, and
	// answers correctly.
	if r.IgnoredByAIIgnore(joinRel(root, "keep.txt"), false) {
		t.Errorf("IgnoredByAIIgnore(keep.txt) = true, want false (an oversized .gitignore must not fail the .aiignore layer)")
	}
	if !r.IgnoredByAIIgnore(joinRel(root, "creds.secret"), false) {
		t.Errorf("IgnoredByAIIgnore(creds.secret) = false, want true (the .aiignore layer is intact)")
	}
	// The read itself refuses with the limit named.
	if _, err := readIgnoreFile(joinRel(root, ".gitignore"), "", gitIgnoreFile); err == nil || !strings.Contains(err.Error(), "byte limit") {
		t.Errorf("readIgnoreFile() error = %v, want an error mentioning the byte limit", err)
	}
}

// TestReadIgnoreFile_RuleLimitExceeded verifies that an ignore file with more
// compiled rules than the per-file cap is refused instead of applying a
// truncated rule set — at query time, failing the file's layer closed.
func TestReadIgnoreFile_RuleLimitExceeded(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	var b strings.Builder
	for i := 0; i <= maxIgnoreFileRules; i++ {
		fmt.Fprintf(&b, "pattern-%d\n", i)
	}
	writeFile(t, root, ".gitignore", b.String())
	touchFile(t, root, "keep.txt")

	r, err := NewResolver(root)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	assertIgnored(t, r, joinRel(root, "keep.txt"), false) // fail closed
	if _, err := readIgnoreFile(joinRel(root, ".gitignore"), "", gitIgnoreFile); err == nil || !strings.Contains(err.Error(), "rule limit") {
		t.Errorf("readIgnoreFile() error = %v, want an error mentioning the rule limit", err)
	}
}

// TestReadIgnoreFile_NormalFile guards that streaming with limits leaves the
// parsing behaviour for ordinary files unchanged, negation included.
func TestReadIgnoreFile_NormalFile(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	writeFile(t, root, ".gitignore", "# comment\nbuild/\n*.log\n!keep.log\n\n")

	pats, err := readIgnoreFile(joinRel(root, ".gitignore"), "", gitIgnoreFile)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(pats) != 3 {
		t.Fatalf("len(patterns) = %d, want 3: %+v", len(pats), pats)
	}
	if !pats[0].dirOnly || pats[0].negate || pats[0].origin != gitIgnoreFile {
		t.Errorf("first pattern = %+v, want a dirOnly .gitignore rule", pats[0])
	}
	if pats[1].negate || pats[1].origin != gitIgnoreFile || pats[1].glob != "**/*.log" {
		t.Errorf("second pattern = %+v, want origin .gitignore glob **/*.log", pats[1])
	}
	if !pats[2].negate || pats[2].glob != "**/keep.log" {
		t.Errorf("third pattern = %+v, want a negation rule for keep.log", pats[2])
	}
}

// TestResolverIgnored_FailsClosedOnUnresolvablePath pins the fail-closed rule
// for a path whose real location cannot be proven (an unreadable ancestor): it
// is treated as ignored instead of silently reported as "not ignored", which
// would disable every rule for it.
func TestResolverIgnored_FailsClosedOnUnresolvablePath(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".gitignore"), []byte("locked/\n"), 0o644); err != nil {
		t.Fatalf("WriteFile(.gitignore): %v", err)
	}
	r, err := NewResolver(root)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	locked := filepath.Join(root, "locked")
	if err := os.Mkdir(locked, 0o755); err != nil {
		t.Fatalf("Mkdir(%q): %v", locked, err)
	}
	child := filepath.Join(locked, "file.txt")
	if err := os.WriteFile(child, []byte("x"), 0o644); err != nil {
		t.Fatalf("WriteFile(%q): %v", child, err)
	}
	lockPermissionDir(t, locked)

	if !r.Ignored(child, false) {
		t.Fatalf("Resolver.Ignored(%q) = false; want true (fail closed on an unresolvable path)", child)
	}
	if !r.IgnoredByAIIgnore(child, false) {
		t.Fatalf("Resolver.IgnoredByAIIgnore(%q) = false; want true (fail closed)", child)
	}
}

// TestMultiIgnored_FailsClosedOnUnresolvablePath is the multi-root half: when
// no root can decide containment because resolution failed, the path is hidden.
func TestMultiIgnored_FailsClosedOnUnresolvablePath(t *testing.T) {
	root := t.TempDir()
	m, err := NewMulti(nil, root)
	if err != nil {
		t.Fatalf("NewMulti: %v", err)
	}
	locked := filepath.Join(root, "locked")
	if err := os.Mkdir(locked, 0o755); err != nil {
		t.Fatalf("Mkdir(%q): %v", locked, err)
	}
	child := filepath.Join(locked, "file.txt")
	if err := os.WriteFile(child, []byte("x"), 0o644); err != nil {
		t.Fatalf("WriteFile(%q): %v", child, err)
	}
	lockPermissionDir(t, locked)

	if !m.Ignored(child, false) {
		t.Fatalf("Multi.Ignored(%q) = false; want true (fail closed)", child)
	}
}

// TestNewResolver_UnresolvableRootFailsClosed pins the construction-side half
// of the fail-closed rule: the resolver root is canonicalized with the STRICT
// symlink resolution, so a root whose existing prefix cannot be inspected is a
// construction error. Degrading to the caller's raw spelling here would pin the
// resolver to an unresolved root while Ignored resolves query paths — the
// path-form mismatch that leaks every ignored file as "not ignored" (see
// TestResolver_SymlinkedRootDoesNotLeak).
func TestNewResolver_UnresolvableRootFailsClosed(t *testing.T) {
	base := t.TempDir()
	locked := filepath.Join(base, "locked")
	root := filepath.Join(locked, "root")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatalf("MkdirAll(%q): %v", root, err)
	}
	lockPermissionDir(t, locked)

	if _, err := NewResolverWithOptionsContext(context.Background(), root, Options{}); err == nil {
		t.Fatalf("NewResolverWithOptionsContext(%q) error = nil; want a fail-closed resolution error", root)
	}
	if _, err := NewMulti(nil, root); err == nil {
		t.Fatalf("NewMulti(nil, %q) error = nil; want a fail-closed resolution error", root)
	}
}

// TestIgnored_RelativeSpellingIsNotIgnored pins the "decided outside" side of
// the fail-closed rule: a relative spelling names no location, so it cannot be
// inside an absolute root and must be reported as NOT ignored. Answering
// "ignored" (the naive fail-closed reading) would hide every relative query —
// a silent listing outage rather than a security decision.
func TestIgnored_RelativeSpellingIsNotIgnored(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".gitignore", "*.log\n")
	writeFile(t, root, ".aiignore", "*.secret\n")
	touchFile(t, root, "app.log")
	touchFile(t, root, "creds.secret")

	r, err := NewResolver(root)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	m, err := NewMulti(nil, root)
	if err != nil {
		t.Fatalf("NewMulti: %v", err)
	}

	for _, rel := range []string{"app.log", "creds.secret", filepath.Join("sub", "app.log")} {
		if r.Ignored(rel, false) {
			t.Errorf("Resolver.Ignored(%q) = true; want false (a relative spelling is outside every absolute root)", rel)
		}
		if r.IgnoredByAIIgnore(rel, false) {
			t.Errorf("Resolver.IgnoredByAIIgnore(%q) = true; want false", rel)
		}
		if m.Ignored(rel, false) {
			t.Errorf("Multi.Ignored(%q) = true; want false", rel)
		}
		if m.IgnoredByAIIgnore(rel, false) {
			t.Errorf("Multi.IgnoredByAIIgnore(%q) = true; want false", rel)
		}
	}

	// The absolute forms of the same files are still ignored: the guard only
	// reclassifies spellings that name no location.
	if !r.Ignored(filepath.Join(root, "app.log"), false) {
		t.Error("Resolver.Ignored(abs app.log) = false; want true")
	}
}

// TestDecidedOutside pins the classification that keeps a cross-volume verdict
// from being mistaken for an undecidable one: only pathutil.ErrDifferentVolume
// decides the question "outside"; an inspection failure must stay undecidable
// (fail closed). The volume case itself needs Windows volume names, so this
// pins the mapping rather than producing the error.
func TestDecidedOutside(t *testing.T) {
	wrapped := fmt.Errorf("pathutil: cannot determine containment (child): %w", pathutil.ErrDifferentVolume)
	if !decidedOutside(wrapped) {
		t.Error("decidedOutside(wrapped ErrDifferentVolume) = false; want true")
	}
	if !decidedOutside(pathutil.ErrDifferentVolume) {
		t.Error("decidedOutside(ErrDifferentVolume) = false; want true")
	}
	if decidedOutside(fmt.Errorf("resolve: %w", fs.ErrPermission)) {
		t.Error("decidedOutside(permission error) = true; want false (an uninspectable path must stay undecidable)")
	}
	if decidedOutside(nil) {
		t.Error("decidedOutside(nil) = true; want false")
	}
}

// lockPermissionDir removes every permission bit from dir and skips the test
// when the platform does not let mode bits deny access. Windows maps them onto
// the read-only file attribute, which neither stops a directory being read nor
// its children being looked up, and a privileged user bypasses them everywhere.
// The probe asks for a permission error on a child of dir, so a test that
// asserts a resolution failure is skipped instead of failing on a platform that
// cannot produce one.
func lockPermissionDir(t *testing.T, dir string) {
	t.Helper()
	if err := os.Chmod(dir, 0o000); err != nil {
		t.Skipf("cannot deny access by mode on this platform: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	if _, err := os.Lstat(filepath.Join(dir, "probe")); !errors.Is(err, os.ErrPermission) {
		t.Skip("mode bits do not deny directory access on this platform")
	}
}

// ---------------------------------------------------------------------------
// Lazy resolution: no walk, fail-closed queries, cache semantics
// ---------------------------------------------------------------------------

// TestResolver_UnreadableSubtreeConstructsAndFailsClosed is the headline
// property of lazy resolution: a root whose subtree contains an unreadable
// directory builds fine (the former load walk would have failed here), paths
// outside that directory answer normally, and every entry point fails closed
// for a query under it — Ignored (strict resolution refuses), Match (the
// directory's ignore files cannot be loaded) and IgnoredByAIIgnore.
func TestResolver_UnreadableSubtreeConstructsAndFailsClosed(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".gitignore", "*.log\n")
	touchFile(t, root, "keep.txt")
	touchFile(t, root, "app.log")
	locked := filepath.Join(root, "locked")
	if err := os.Mkdir(locked, 0o755); err != nil {
		t.Fatalf("Mkdir(%q): %v", locked, err)
	}
	child := filepath.Join(locked, "file.txt")
	if err := os.WriteFile(child, []byte("x"), 0o644); err != nil {
		t.Fatalf("WriteFile(%q): %v", child, err)
	}
	lockPermissionDir(t, locked)

	r, err := NewResolver(root)
	if err != nil {
		t.Fatalf("NewResolver over a root with an unreadable subtree: %v (construction must not walk)", err)
	}

	// Paths outside the unreadable directory are unaffected by it.
	assertNotIgnored(t, r, joinRel(root, "keep.txt"), false)
	assertIgnored(t, r, joinRel(root, "app.log"), false)

	// A query under the unreadable directory fails closed on every entry
	// point.
	assertIgnored(t, r, child, false)                                   // Ignored: strict resolve refuses
	assertIgnored(t, r, joinRel(root, "locked/file.txt"), false)        // Match: the directory cannot be loaded
	assertIgnored(t, r, joinRel(root, "locked/deeper/file.txt"), false) // Match: ...as does its chain
	if !r.IgnoredByAIIgnore(child, false) {
		t.Errorf("IgnoredByAIIgnore(%q) = false, want true (fail closed)", child)
	}
	if !r.IgnoredByAIIgnore(joinRel(root, "locked/file.txt"), false) {
		t.Errorf("IgnoredByAIIgnore(locked/file.txt) = false, want true (fail closed)")
	}
	// The directory itself is resolvable (its parent is readable) and, like
	// any directory, is judged by its PARENT's rules — its own ignore files
	// never apply to itself — so it is not ignored; everything beneath it is.
	assertNotIgnored(t, r, joinRel(root, "locked"), true)
	assertIgnored(t, r, joinRel(root, "locked/anything.txt"), false)
}

// TestResolver_GitignoreConformance pins gitignore matching semantics through
// the public Match API, one root per case.
func TestResolver_GitignoreConformance(t *testing.T) {
	cases := []struct {
		name      string
		gitignore string
		path      string
		isDir     bool
		want      bool
	}{
		// Anchoring.
		{"leading slash anchors to the root", "/secret\n", "secret", false, true},
		{"leading slash does not match nested", "/secret\n", "deep/secret", false, false},
		{"internal slash anchors implicitly", "src/temp\n", "src/temp", false, true},
		{"internal slash does not match nested", "src/temp\n", "other/src/temp", false, false},
		{"bare name matches at any depth", "node_modules\n", "a/b/node_modules", true, true},
		{"bare name matches the directory itself", "node_modules\n", "node_modules", true, true},
		{"bare name matches a file at any depth", "*.log\n", "deep/app.log", false, true},
		// Directory-only rules.
		{"trailing slash matches a directory", "build/\n", "build", true, true},
		{"trailing slash does not match a file", "build/\n", "build", false, false},
		{"trailing slash carries to the contents", "build/\n", "build/out.txt", false, true},
		// Doublestar. doublestar's "docs/**" also matches docs itself, where git
		// matches only what is inside; the deviation is pinned as documented.
		{"doublestar suffix matches inside", "docs/**\n", "docs/a/b.md", false, true},
		{"doublestar suffix matches the directory itself (doublestar deviation)", "docs/**\n", "docs", true, true},
		{"doublestar prefix matches any depth", "**/generated\n", "x/y/generated", true, true},
		{"doublestar prefix matches depth zero", "**/generated\n", "generated", true, true},
		{"doublestar middle matches zero directories", "foo/**/bar\n", "foo/bar", false, true},
		{"doublestar middle matches several directories", "foo/**/bar\n", "foo/a/b/bar", false, true},
		{"bare doublestar matches everything", "**\n", "a/b/c", false, true},
		// Negation.
		{"last match wins: negation re-includes", "*.log\n!keep.log\n", "keep.log", false, false},
		{"last match wins: re-inclusion is per path", "*.log\n!keep.log\n", "other.log", false, true},
		{"order matters: a later exclusion wins", "!keep.log\n*.log\n", "keep.log", false, true},
		{"negation cannot re-include inside an excluded directory (D1)", "parent/\n!parent/keep.txt\n", "parent/keep.txt", false, true},
		{"the excluded directory itself can be re-included", "parent/\n!parent/\n", "parent/keep.txt", false, false},
		{"dir-only negation leaves a same-named file excluded", "build\n!build/\n", "build", false, true},
		{"dir-only negation re-includes the directory", "build\n!build/\n", "build", true, false},
		{"escaped leading bang is a literal, not a negation", "\\!keep.log\n", "!keep.log", false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, root, ".gitignore", c.gitignore)
			r, err := NewResolver(root)
			if err != nil {
				t.Fatalf("NewResolver: %v", err)
			}
			if got := r.Match(c.path, c.isDir); got != c.want {
				t.Errorf("Match(%q, dir=%v) with %q = %v, want %v", c.path, c.isDir, c.gitignore, got, c.want)
			}
		})
	}
}

// TestResolver_NestedFilePrecedence pins git's cross-file order: a deeper
// directory's file takes precedence over a shallower one, for exclusions and
// negations alike, and never reaches outside its directory.
func TestResolver_NestedFilePrecedence(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".gitignore", "*.log\n")
	writeFile(t, root, "pkg/.gitignore", "!keep.log\n*.gen.go\n")
	r, err := NewResolver(root)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	cases := []struct {
		rel  string
		want bool
	}{
		{"keep.log", true},          // root rule: the nested file does not reach the root
		{"pkg/keep.log", false},     // deeper file re-includes
		{"pkg/sub/keep.log", false}, // ...at any depth beneath it
		{"pkg/x.gen.go", true},      // deeper file excludes
		{"x.gen.go", false},         // ...only beneath its directory
		{"other/x.gen.go", false},   // ...not in a sibling
	}
	for _, c := range cases {
		if got := r.Match(c.rel, false); got != c.want {
			t.Errorf("Match(%q) = %v, want %v", c.rel, got, c.want)
		}
	}
}

// TestResolver_ParentExcludedByRootNotReincludedByNestedFile is D1 across
// files: once the root file excludes a directory, a negation in that
// directory's own file cannot re-include anything beneath it.
func TestResolver_ParentExcludedByRootNotReincludedByNestedFile(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".gitignore", "parent/\n")
	writeFile(t, root, "parent/.gitignore", "!keep.txt\n")
	r, err := NewResolver(root)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	if got := r.Match("parent/keep.txt", false); !got {
		t.Errorf("Match(parent/keep.txt) = false, want true (a nested negation cannot re-include inside an excluded directory)")
	}

	// The same nested negation does apply when the root does NOT exclude the
	// directory: keep.txt is re-included, other.txt is excluded.
	root2 := t.TempDir()
	writeFile(t, root2, "parent/.gitignore", "*.txt\n!keep.txt\n")
	r2, err := NewResolver(root2)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	if got := r2.Match("parent/keep.txt", false); got {
		t.Errorf("Match(parent/keep.txt) = true, want false (the nested negation applies when the parent is not excluded)")
	}
	if got := r2.Match("parent/other.txt", false); !got {
		t.Errorf("Match(parent/other.txt) = false, want true")
	}
}

// TestResolver_LayersAreIndependentUnion pins the hard-deny model: each
// origin is evaluated as its own layer with last-match-wins inside it, and
// Ignored is the union. A '!' in one origin never re-includes what another
// origin excludes.
func TestResolver_LayersAreIndependentUnion(t *testing.T) {
	t.Run("aiignore negation does not re-include a gitignore exclusion", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, ".gitignore", "*.log\n")
		writeFile(t, root, ".aiignore", "!keep.log\n")
		touchFile(t, root, "keep.log")
		r, err := NewResolver(root)
		if err != nil {
			t.Fatalf("NewResolver: %v", err)
		}
		assertIgnored(t, r, joinRel(root, "keep.log"), false) // the .gitignore layer decides for Ignored
		if r.IgnoredByAIIgnore(joinRel(root, "keep.log"), false) {
			t.Errorf("IgnoredByAIIgnore(keep.log) = true, want false (the .aiignore layer re-includes it)")
		}
	})
	t.Run("gitignore negation does not re-include an aiignore exclusion", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, ".gitignore", "!creds.secret\n")
		writeFile(t, root, ".aiignore", "*.secret\n")
		touchFile(t, root, "creds.secret")
		r, err := NewResolver(root)
		if err != nil {
			t.Fatalf("NewResolver: %v", err)
		}
		assertIgnored(t, r, joinRel(root, "creds.secret"), false) // the .aiignore layer holds (hard deny)
		if !r.IgnoredByAIIgnore(joinRel(root, "creds.secret"), false) {
			t.Errorf("IgnoredByAIIgnore(creds.secret) = false, want true")
		}
	})
	t.Run("config negation does not re-include a gitignore exclusion", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, ".gitignore", "*.log\n")
		touchFile(t, root, "app.log")
		r, err := NewResolverWithOptions(root, Options{ExtraPatterns: []string{"!app.log"}})
		if err != nil {
			t.Fatalf("NewResolverWithOptions: %v", err)
		}
		assertIgnored(t, r, joinRel(root, "app.log"), false)
	})
	t.Run("aiignore negation of a parent-excluded path is still hard-denied", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, ".aiignore", "secret/\n")
		// The nested .aiignore sits inside the excluded directory: it cannot
		// re-include (D1) even within the same origin.
		writeFile(t, root, "secret/.aiignore", "!*.key\n")
		r, err := NewResolver(root)
		if err != nil {
			t.Fatalf("NewResolver: %v", err)
		}
		if !r.IgnoredByAIIgnore(joinRel(root, "secret/a.key"), false) {
			t.Errorf("IgnoredByAIIgnore(secret/a.key) = false, want true (D1: the excluded parent decides)")
		}
	})
}

// cachedEntry returns the cached resolution of dir (nil when absent) under
// the resolver's mutex — a white-box probe for the cache-semantics tests.
func (r *Resolver) cachedEntry(dir string) *dirEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cache[dir]
}

// TestResolver_EditedIgnoreFileVisibleAfterTTLAndInvalidate pins the cache
// contract with a virtual clock (no sleeps): an edit is served stale inside
// the TTL, becomes visible once the TTL elapses, and becomes visible
// immediately through InvalidateDir / Invalidate.
func TestResolver_EditedIgnoreFileVisibleAfterTTLAndInvalidate(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".aiignore", "*.log\n")
	touchFile(t, root, "app.log")
	touchFile(t, root, "note.tmp")
	touchFile(t, root, "readme.md")
	r, err := NewResolver(root)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	now := time.Unix(1_700_000_000, 0)
	r.clock = func() time.Time { return now }

	assertIgnored(t, r, joinRel(root, "app.log"), false)
	assertNotIgnored(t, r, joinRel(root, "note.tmp"), false)

	// Edit: also exclude *.tmp (the size changes, so stat validation sees it).
	writeFile(t, root, ".aiignore", "*.log\n*.tmp\n")
	// Inside the TTL the cached entry is served as-is: the edit is not yet
	// visible...
	assertNotIgnored(t, r, joinRel(root, "note.tmp"), false)
	// ...until the TTL elapses on the injected clock.
	now = now.Add(2 * r.ttl)
	assertIgnored(t, r, joinRel(root, "note.tmp"), false)

	// Edit again; InvalidateDir makes the change visible immediately, with
	// the clock not advanced.
	writeFile(t, root, ".aiignore", "*.log\n*.tmp\n*.md\n")
	assertNotIgnored(t, r, joinRel(root, "readme.md"), false) // served from the cache reloaded above
	r.InvalidateDir(root)
	assertIgnored(t, r, joinRel(root, "readme.md"), false)

	// Invalidate() forgets everything just the same.
	writeFile(t, root, ".aiignore", "*.log\n*.tmp\n*.md\n!readme.md\n")
	assertIgnored(t, r, joinRel(root, "readme.md"), false) // still cached
	r.Invalidate()
	assertNotIgnored(t, r, joinRel(root, "readme.md"), false)

	// A nested directory's edit follows the same rule through its own key.
	writeFile(t, root, "pkg/.aiignore", "*.gen\n")
	assertIgnored(t, r, joinRel(root, "pkg/x.gen"), false)
	writeFile(t, root, "pkg/.aiignore", "*.gen\n*.old\n")
	assertNotIgnored(t, r, joinRel(root, "pkg/x.old"), false)
	r.InvalidateDir(joinRel(root, "pkg"))
	assertIgnored(t, r, joinRel(root, "pkg/x.old"), false)
}

// TestResolver_ExpiredEntryIsValidatedNotReloaded pins that a TTL-expired
// entry is re-STAT'ed, not re-read: an unrelated sibling appearing in the
// directory (which moves the directory mtime but no ignore file) keeps the
// very same entry, while an ignore-file edit produces a new one.
func TestResolver_ExpiredEntryIsValidatedNotReloaded(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".aiignore", "*.log\n")
	touchFile(t, root, "a.log")
	r, err := NewResolver(root)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	now := time.Unix(1_700_000_000, 0)
	r.clock = func() time.Time { return now }

	assertIgnored(t, r, joinRel(root, "a.log"), false)
	first := r.cachedEntry(r.Root())
	if first == nil {
		t.Fatal("root entry not cached after a query")
	}

	// Unrelated sibling: directory mtime moves, ignore files do not.
	touchFile(t, root, "unrelated.txt")
	now = now.Add(2 * r.ttl)
	assertIgnored(t, r, joinRel(root, "a.log"), false)
	if got := r.cachedEntry(r.Root()); got != first {
		t.Errorf("root entry was reloaded after an unrelated sibling appeared; want the same entry validated by stat")
	}

	// Ignore-file edit: a new entry with the new rule.
	writeFile(t, root, ".aiignore", "*.log\n*.tmp\n")
	now = now.Add(2 * r.ttl)
	assertIgnored(t, r, joinRel(root, "a.tmp"), false)
	if got := r.cachedEntry(r.Root()); got == first {
		t.Errorf("root entry was not reloaded after its ignore file changed")
	}
}

// TestResolver_CacheIsBoundedLRU pins both cache bounds: the entry count
// evicts the least-recently-used directory, and the rule budget evicts LRU
// entries until the total is back under it.
func TestResolver_CacheIsBoundedLRU(t *testing.T) {
	newTree := func(t *testing.T) (*Resolver, string) {
		t.Helper()
		root := t.TempDir()
		for _, name := range []string{"a", "b", "c"} {
			writeFile(t, root, name+"/.aiignore", "*."+name+"\n")
			touchFile(t, root, name+"/x."+name)
		}
		r, err := NewResolver(root)
		if err != nil {
			t.Fatalf("NewResolver: %v", err)
		}
		return r, root
	}

	t.Run("entry count", func(t *testing.T) {
		r, root := newTree(t)
		r.maxDirs = 2
		base := r.Root() // cache keys are the canonical root plus segments
		assertIgnored(t, r, joinRel(root, "a/x.a"), false)
		assertIgnored(t, r, joinRel(root, "b/x.b"), false) // evicts a (root was touched by this query)
		if r.cachedEntry(joinRel(base, "a")) != nil {
			t.Errorf("a still cached after exceeding maxDirs; want the LRU entry evicted")
		}
		if r.cachedEntry(joinRel(base, "b")) == nil || r.cachedEntry(base) == nil {
			t.Errorf("root/b not cached; want {root, b}")
		}
		assertIgnored(t, r, joinRel(root, "a/x.a"), false) // reloads a, evicts b
		if r.cachedEntry(joinRel(base, "b")) != nil {
			t.Errorf("b still cached after a was reloaded; want the LRU entry evicted")
		}
	})

	t.Run("rule budget", func(t *testing.T) {
		r, root := newTree(t)
		r.maxRules = 2
		assertIgnored(t, r, joinRel(root, "a/x.a"), false)
		assertIgnored(t, r, joinRel(root, "b/x.b"), false)
		assertIgnored(t, r, joinRel(root, "c/x.c"), false) // 3 rules > budget: evicts a
		r.mu.Lock()
		total := r.cachedRules
		r.mu.Unlock()
		if total > r.maxRules {
			t.Errorf("cachedRules = %d, want <= %d", total, r.maxRules)
		}
		if r.cachedEntry(joinRel(r.Root(), "a")) != nil {
			t.Errorf("a still cached after exceeding maxRules; want the LRU entry evicted")
		}
	})
}

// TestResolver_ConcurrentQueries exercises the mutex-guarded cache under
// concurrency so the race detector can vet the lock discipline (loads run
// outside the mutex; a load racing an invalidation is not cached).
func TestResolver_ConcurrentQueries(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".aiignore", "*.log\n")
	for i := 0; i < 16; i++ {
		dir := "d" + strconv.Itoa(i%4)
		writeFile(t, root, dir+"/.aiignore", "*."+dir+"\n")
		touchFile(t, root, dir+"/x."+dir)
		touchFile(t, root, dir+"/keep.txt")
	}
	r, err := NewResolver(root)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				dir := "d" + strconv.Itoa((g+i)%4)
				if !r.Ignored(joinRel(root, dir+"/x."+dir), false) {
					t.Errorf("x.%s not ignored", dir)
					return
				}
				if r.Ignored(joinRel(root, dir+"/keep.txt"), false) {
					t.Errorf("keep.txt ignored")
					return
				}
				if i%50 == 0 {
					r.InvalidateDir(joinRel(root, dir))
				}
			}
		}(g)
	}
	wg.Wait()
}

// TestMulti_OverlappingRoots pins D2 and the first-match rule for overlapping
// roots (a workspace root A containing a work directory B).
//
// With identical options, the outer resolver's ancestor chain reaches B's
// directory like any other directory, so B's ignore files are ordinary nested
// files of A's tree and first-match Ignored already honours them; the
// direction that differs is the OUTER root's rules, which a nested-first
// delegation does not consult. IgnoredByAIIgnore unions every containing
// root's resolver, which becomes decisive when the delegated root's resolver
// cannot see the file at all — an outer resolver that does not honour
// .aiignore: the nested root's exclusion is then reported by the union alone.
func TestMulti_OverlappingRoots(t *testing.T) {
	outer := t.TempDir()
	inner := filepath.Join(outer, "work")
	writeFile(t, inner, ".aiignore", "*.inner\nboth.txt\n")
	writeFile(t, inner, ".gitignore", "gitonly.txt\n")
	writeFile(t, outer, ".aiignore", "*.outer\nboth.txt\n")
	for _, name := range []string{"x.inner", "x.outer", "both.txt", "gitonly.txt", "keep.txt"} {
		touchFile(t, inner, name)
	}

	// outer first: RootFor/Ignored delegate to outer, whose chain reaches
	// the nested directory and its ignore files.
	m, err := NewMulti(nil, outer, inner)
	if err != nil {
		t.Fatalf("NewMulti: %v", err)
	}
	if got := m.RootFor(joinRel(inner, "keep.txt")); got == nil || got.Root() != canonicalRoot(t, outer) {
		t.Errorf("RootFor(inner path) = %v, want the outer (first) resolver", got)
	}
	assertIgnored(t, m, joinRel(inner, "x.inner"), false) // inner's .aiignore, a nested file of outer's tree
	assertIgnored(t, m, joinRel(inner, "gitonly.txt"), false)
	assertIgnored(t, m, joinRel(inner, "x.outer"), false)  // outer's own rule
	assertIgnored(t, m, joinRel(inner, "both.txt"), false) // excluded by both roots
	assertNotIgnored(t, m, joinRel(inner, "keep.txt"), false)

	// The .aiignore union reports every containing root's exclusion and
	// keeps .gitignore out.
	for _, name := range []string{"x.inner", "x.outer", "both.txt"} {
		if !m.IgnoredByAIIgnore(joinRel(inner, name), false) {
			t.Errorf("Multi.IgnoredByAIIgnore(%s) = false, want true", name)
		}
	}
	if m.IgnoredByAIIgnore(joinRel(inner, "gitonly.txt"), false) {
		t.Errorf("Multi.IgnoredByAIIgnore(gitonly.txt) = true, want false (.gitignore is not an .aiignore rule)")
	}
	if m.IgnoredByAIIgnore(joinRel(inner, "keep.txt"), false) {
		t.Errorf("Multi.IgnoredByAIIgnore(keep.txt) = true, want false")
	}

	// inner first: the delegation flips, so the OUTER root's rules are no
	// longer consulted by Ignored (first match); the union still reports them.
	m2, err := NewMulti(nil, inner, outer)
	if err != nil {
		t.Fatalf("NewMulti: %v", err)
	}
	if got := m2.RootFor(joinRel(inner, "keep.txt")); got == nil || got.Root() != canonicalRoot(t, inner) {
		t.Errorf("RootFor(inner path) = %v, want the inner (first) resolver", got)
	}
	assertIgnored(t, m2, joinRel(inner, "x.inner"), false)
	assertIgnored(t, m2, joinRel(inner, "gitonly.txt"), false)
	assertNotIgnored(t, m2, joinRel(inner, "x.outer"), false) // outer-only rule: outside the inner delegation
	if !m2.IgnoredByAIIgnore(joinRel(inner, "x.outer"), false) {
		t.Errorf("Multi.IgnoredByAIIgnore(x.outer) = false, want true (union over the outer root)")
	}
	// A path under the outer root but outside inner: inner never contains it.
	assertIgnored(t, m2, joinRel(outer, "y.outer"), false)
	if m2.IgnoredByAIIgnore(joinRel(outer, "y.inner"), false) {
		t.Errorf("Multi.IgnoredByAIIgnore(outer y.inner) = true, want false (inner's rules do not reach the parent)")
	}

	// Heterogeneous resolvers: the delegated (outer) resolver does not honour
	// .aiignore at all, so the nested root's exclusion is invisible to Ignored
	// and reported by the union alone — the D2 case proper.
	outerR, err := NewResolverWithOptions(outer, Options{IgnoreFiles: []string{".gitignore"}})
	if err != nil {
		t.Fatalf("NewResolverWithOptions(outer): %v", err)
	}
	innerR, err := NewResolver(inner)
	if err != nil {
		t.Fatalf("NewResolver(inner): %v", err)
	}
	m3 := NewMultiFromResolvers(nil, outerR, innerR)
	if m3 == nil {
		t.Fatal("NewMultiFromResolvers = nil")
	}
	assertNotIgnored(t, m3, joinRel(inner, "x.inner"), false) // delegated to the .gitignore-only outer resolver
	if !m3.IgnoredByAIIgnore(joinRel(inner, "x.inner"), false) {
		t.Errorf("Multi.IgnoredByAIIgnore(x.inner) = false, want true (exclusion by the non-delegated root alone)")
	}
	assertIgnored(t, m3, joinRel(inner, "gitonly.txt"), false) // outer's .gitignore layer still applies
}

// ---------------------------------------------------------------------------
// Benchmarks: per-query cost is independent of sibling count
// ---------------------------------------------------------------------------

// BenchmarkResolver_QuerySiblingCount measures steady-state queries (the
// directory cache warm) in a directory holding 10 vs 10 000 siblings: the
// cost must not depend on how many siblings the directory has, because a
// query stats and reads only the directory's own ignore files.
func BenchmarkResolver_QuerySiblingCount(b *testing.B) {
	for _, n := range []int{10, 10_000} {
		b.Run("siblings="+strconv.Itoa(n), func(b *testing.B) {
			root := b.TempDir()
			writeFile(b, root, ".gitignore", "*.log\nignored/\n")
			for i := 0; i < n; i++ {
				touchFile(b, root, "pkg/f"+strconv.Itoa(i)+".txt")
			}
			r, err := NewResolver(root)
			if err != nil {
				b.Fatalf("NewResolver: %v", err)
			}
			target := filepath.Join(root, "pkg", "f0.txt")
			ignoredDir := filepath.Join(root, "pkg", "ignored")
			// Warm the per-directory cache so the loop measures steady state.
			r.Ignored(target, false)
			r.Ignored(ignoredDir, true)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if r.Ignored(target, false) {
					b.Fatal("target unexpectedly ignored")
				}
				if !r.Ignored(ignoredDir, true) {
					b.Fatal("ignored/ not ignored")
				}
			}
		})
	}
}

// BenchmarkNewResolver_SiblingCount measures construction over a directory
// holding 10 vs 10 000 siblings: construction canonicalizes the root and
// probes case sensitivity only, so it is independent of the sibling count.
func BenchmarkNewResolver_SiblingCount(b *testing.B) {
	for _, n := range []int{10, 10_000} {
		b.Run("siblings="+strconv.Itoa(n), func(b *testing.B) {
			root := b.TempDir()
			writeFile(b, root, ".gitignore", "*.log\n")
			for i := 0; i < n; i++ {
				touchFile(b, root, "pkg/f"+strconv.Itoa(i)+".txt")
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := NewResolver(root); err != nil {
					b.Fatalf("NewResolver: %v", err)
				}
			}
		})
	}
}
