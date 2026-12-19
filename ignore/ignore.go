// Package ignore is a multi-root ignore resolver that answers whether a path
// is ignored by the .gitignore and .aiignore files of the root that contains
// it. Resolution is lazy and git-style: constructing a resolver touches only
// the root (canonicalization plus a filesystem case probe), and a query loads
// the ignore files of the directories on the path's ancestor chain — the root,
// every intermediate directory, and the directory holding the path — and
// caches them per directory. Nothing is walked: a root with an unreadable or
// enormous subtree builds in constant time, and an edit to a directory's
// ignore file is seen by the next query once that directory's cache entry is
// invalidated or its TTL elapses.
//
// Matching follows git's order. A deeper directory's file takes precedence
// over a shallower one, the last matching rule inside a file decides, and a
// '!' rule re-includes what an earlier rule excluded — except inside an
// excluded directory, which no rule can re-include (D1). Each origin is its
// own layer: .gitignore rules (and Options.ExtraPatterns, origin "config")
// never override an .aiignore exclusion and vice versa. Ignored is the union
// of the layers; IgnoredByAIIgnore is the .aiignore layer alone — a hard deny
// a caller layers on top of git's own .gitignore verdict, which honours the
// global gitignore and negation that this resolver does not.
//
// It is a pure algorithmic building block: it performs no hidden-dotfile or
// binary-file filtering. Those universal guards are caller-side concerns that
// layer on top of this resolver.
//
// NewResolver honours both ignore files by default. NewResolverWithOptions
// narrows the honoured file set to a subset of the two and/or layers extra
// gitignore-style patterns (origin "config", scoped as if written in a root
// ignore file) on top of whatever the honoured files contribute.
package ignore

import (
	"bufio"
	"container/list"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/v0lka/fl1nt/pathutil"
	"github.com/v0lka/fl1nt/safeio"
)

// gitIgnoreFile and aiIgnoreFile are the two ignore file names the resolver
// knows. aiIgnoreFile augments .gitignore with project-specific AI
// exclusions; patterns sourced from it are tracked so callers can query
// .aiignore-only verdicts separately from .gitignore ones (git itself honours
// .gitignore, including the global excludes, that the resolver does not).
const (
	gitIgnoreFile = ".gitignore"
	aiIgnoreFile  = ".aiignore"
)

// configOrigin stamps patterns compiled from Options.ExtraPatterns. Like
// .gitignore-sourced rules, they are excluded from the .aiignore-scoped query
// (IgnoredByAIIgnore): neither originates from .aiignore.
const configOrigin = "config"

// ignoreFileNames is the set of files, in any directory, whose patterns are
// honoured. A directory's ignore file applies to that directory and below.
// It is both the default honoured set (Options.IgnoreFiles == nil) and the
// universe of names Options.IgnoreFiles may restrict it to.
var ignoreFileNames = map[string]bool{
	gitIgnoreFile: true,
	aiIgnoreFile:  true,
}

// Ignore-file read limits. Ignore files are attacker-controlled content (a
// planted .gitignore can be arbitrarily large), so each file's read is
// bounded. Exceeding a limit fails that file's layer closed — queries under
// its directory are reported ignored — instead of silently applying a
// truncated, partial rule set, which could leak paths the file meant to
// exclude.
const (
	// maxIgnoreLineBytes bounds a single line (the bufio.Scanner buffer); a
	// longer line fails the scan rather than allocating without bound.
	maxIgnoreLineBytes = 1 << 20 // 1 MiB
	// maxIgnoreFileBytes bounds the bytes scanned from one ignore file.
	maxIgnoreFileBytes = 1 << 20 // 1 MiB
	// maxIgnoreFileRules bounds the compiled rules one ignore file may add.
	maxIgnoreFileRules = 10_000
)

// Per-resolver cache bounds. The rule cache is keyed by directory and evicted
// least-recently-used, so a query over a tree of any size costs memory
// proportional to the directories it actually touched (bounded here), never
// to the tree. A single directory's entry is never evicted in favour of an
// empty cache: the per-file caps already bound it (two files, 10 000 rules
// each) well below the rule budget.
const (
	// defaultCacheTTL is how long a directory's cached rules are served
	// without a stat. After it elapses, the next query re-stats the directory
	// and its ignore files and reloads only what changed.
	defaultCacheTTL = time.Second
	// defaultMaxCachedDirs bounds the number of directory entries.
	defaultMaxCachedDirs = 4096
	// defaultMaxCachedRules bounds the compiled rules held across entries.
	defaultMaxCachedRules = 50_000
)

// pattern is a single compiled ignore rule. glob is a doublestar-compatible
// pattern expressed relative to the directory of the file the rule came from.
// dirOnly marks rules that originated from a trailing-slash form and therefore
// match directories only. negate marks '!' rules, which re-include what an
// earlier rule excluded. origin records the rule's source (".gitignore",
// ".aiignore", or "config" for Options.ExtraPatterns), enabling the
// .aiignore-only query.
type pattern struct {
	glob    string
	dirOnly bool
	negate  bool
	origin  string
}

// fileStamp is the stat identity of one ignore file: the evidence a later
// validation compares against. ok is false when no regular file was present
// (absent, or a FIFO/socket/device/directory that is skipped rather than
// read), in which case the other fields are zero.
type fileStamp struct {
	ok    bool
	mtime time.Time
	size  int64
}

func (s fileStamp) sameAs(other fileStamp) bool {
	return s.ok == other.ok && s.size == other.size && s.mtime.Equal(other.mtime)
}

// dirEntry is the cached resolution of one directory: the compiled rules of
// its ignore files (every honoured origin, in file order), the per-origin
// load failures that fail queries closed, and the stat evidence (directory
// mtime plus each ignore file's mtime/size) a TTL-expired validation compares
// against. An entry is immutable once published; only stamp (the validation
// clock) and elem (the LRU position) change, under the resolver's mutex.
type dirEntry struct {
	dir   string
	rules []pattern
	// failed records, per origin, why that origin's file could not be read
	// (cap exceeded, I/O error). A query for that origin under this directory
	// fails closed; the other origins are unaffected.
	failed map[string]error
	// stamps records, per honoured file name, the stat evidence at load time.
	stamps map[string]fileStamp
	dirMod time.Time
	stamp  time.Time
	nRules int
	elem   *list.Element
}

// noRules is the shared entry for directories whose ignore files are never
// consulted (a .git directory below the root). It carries no rules and no
// failures and is never cached or mutated.
var noRules = &dirEntry{}

// Resolver is the ignore resolver for a single root directory. It resolves
// lazily: construction canonicalizes the root and probes its filesystem's
// case sensitivity, and each query loads the ignore files of the directories
// on the path's ancestor chain, caching them per directory.
//
// caseInsensitive records whether the root's filesystem folds letter case
// (macOS APFS / Windows NTFS). It is obtained via
// [pathutil.DetectCaseInsensitive], which memoizes its result per directory
// for the process lifetime, so constructing Resolvers repeatedly (e.g. one
// per listing request) never re-creates the temporary probe file. It selects
// the containment variant used by RootFor / RootFor in Multi, so containment
// matches the filesystem's actual case-sensitivity rather than a hardcoded
// assumption.
//
// A Resolver is safe for concurrent use: the cache is mutex-guarded, and
// directory loads run outside the mutex so a slow read never serializes
// unrelated queries.
type Resolver struct {
	root            string
	caseInsensitive bool
	// ignoreFiles is the honoured ignore-file name set for this resolver
	// (the package default unless Options.IgnoreFiles narrows it).
	ignoreFiles map[string]bool
	// fileNames is ignoreFiles in deterministic (sorted) order: the order
	// rules are appended in within a directory entry and the order stamps
	// are validated in.
	fileNames []string
	// layers lists every origin a full Ignored query evaluates: the config
	// origin plus each honoured file name.
	layers []string
	// extra holds the Options.ExtraPatterns rules, root-scoped and immutable.
	extra []pattern

	mu          sync.Mutex
	cache       map[string]*dirEntry
	lru         list.List
	cachedRules int
	// gen counts invalidations. A directory load that began before an
	// invalidation and finishes after it is served to its own query but not
	// cached, so the invalidation is never lost to the load/insert race.
	gen uint64

	ttl      time.Duration
	maxDirs  int
	maxRules int
	// clock is the cache's time source; tests inject a virtual clock so TTL
	// expiry is exercised without sleeping.
	clock func() time.Time
}

// NewResolver builds the ignore resolver for root. root may be absolute or
// relative; it is canonicalized to an absolute, symlink-resolved form so that
// ignore queries work regardless of the path form callers supply. Root
// resolution uses pathutil's longest-existing-prefix resolution (rather than
// a strict EvalSymlinks on the whole path) so a root that does not fully
// exist yet still builds cleanly. Only the root is touched: no file beneath
// it is read or walked, so an unreadable or enormous subtree cannot fail or
// slow construction. A failure to resolve the root returns a wrapping error.
//
// It is NewResolverContext over context.Background().
func NewResolver(root string) (*Resolver, error) {
	return NewResolverContext(context.Background(), root)
}

// NewResolverContext is NewResolver with a context that is checked once, up
// front: a context that is already done fails the build with an error
// wrapping its error (detect via errors.Is(err, context.Canceled)). A nil ctx
// means context.Background. Construction no longer walks the tree, so there
// is nothing for a cancellation to interrupt after that check; the
// constructor is kept so existing callers build unchanged.
func NewResolverContext(ctx context.Context, root string) (*Resolver, error) {
	return NewResolverWithOptionsContext(ctx, root, Options{})
}

// Options configures a Resolver beyond the NewResolver defaults. The zero
// Options is exactly NewResolver: both ignore files honoured, no extra
// patterns.
type Options struct {
	// IgnoreFiles restricts which ignore file names are honoured. nil (the
	// zero value) means both .gitignore and .aiignore, matching NewResolver.
	// A non-nil slice is the exact honoured set: each entry must be
	// ".gitignore" or ".aiignore" (anything else fails the build with an
	// error, so a typo cannot silently disable an ignore file), and an empty
	// non-nil slice honours no ignore file at all, leaving only
	// ExtraPatterns in effect.
	IgnoreFiles []string

	// ExtraPatterns are gitignore-style lines compiled on top of whatever the
	// honoured ignore files contribute. They are scoped as if written in a
	// root ignore file: a leading slash (or an internal slash) anchors the
	// pattern to the root, a bare name matches at any depth, and a trailing
	// slash marks it directory-only. Blank lines and comments are skipped
	// exactly as in an ignore file, and a '!' line re-includes what an earlier
	// ExtraPatterns line excluded (the lines form one layer; they never
	// override a .gitignore or .aiignore rule). Compiled patterns carry the
	// origin "config", so they are excluded from the .aiignore-scoped query
	// (IgnoredByAIIgnore) like .gitignore-sourced rules.
	ExtraPatterns []string
}

// NewResolverWithOptions is NewResolver honouring opts: a narrowed ignore-file
// set (Options.IgnoreFiles) and/or extra root-scoped patterns
// (Options.ExtraPatterns) layered on top of the honoured files. It is the
// context.Background form, like NewResolver.
func NewResolverWithOptions(root string, opts Options) (*Resolver, error) {
	return NewResolverWithOptionsContext(context.Background(), root, opts)
}

// NewResolverWithOptionsContext is NewResolverWithOptions with the one-time
// context check of NewResolverContext. A nil ctx means context.Background.
// Options are validated before any filesystem access, so an invalid Options
// fails fast without touching the root.
func NewResolverWithOptionsContext(ctx context.Context, root string, opts Options) (*Resolver, error) {
	files, err := resolveIgnoreFiles(opts.IgnoreFiles)
	if err != nil {
		return nil, fmt.Errorf("ignore: options for root %q: %w", root, err)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if cerr := ctx.Err(); cerr != nil {
		return nil, fmt.Errorf("ignore: build root %q cancelled: %w", root, cerr)
	}
	absRoot, err := filepath.Abs(filepath.Clean(root))
	if err != nil {
		return nil, fmt.Errorf("ignore: resolve root %q: %w", root, err)
	}
	// Canonicalize via STRICT symlink resolution of the longest existing
	// prefix. This makes the stored root match the form IsWithinPath and the
	// tools produce (the tools' resolvePath runs symlink resolution whenever a
	// workspace is in context, yielding e.g. /private/tmp on macOS rather than
	// the raw /tmp). Without this, a raw root (/tmp) queried with a resolved
	// path (/private/tmp/...) would yield a Rel of "../../private/..." and
	// every ignored file would leak as "not ignored".
	//
	// The strict variant is required for the same reason Ignored uses it: the
	// best-effort form silently returns the caller's spelling when the root (or
	// the longest prefix of it that exists) cannot be inspected, which would
	// pin the resolver to an unresolved root while queries resolve — the very
	// mismatch above, arriving by the back door. A root that cannot be resolved
	// is a construction failure, not a resolver that quietly ignores nothing.
	absRoot, err = pathutil.ResolveExistingPrefixStrict(absRoot)
	if err != nil {
		return nil, fmt.Errorf("ignore: resolve root %q: %w", root, err)
	}
	fileNames := make([]string, 0, len(files))
	for name := range files {
		fileNames = append(fileNames, name)
	}
	slices.Sort(fileNames)
	layers := make([]string, 0, len(fileNames)+1)
	layers = append(layers, configOrigin)
	layers = append(layers, fileNames...)
	return &Resolver{
		root:            absRoot,
		caseInsensitive: pathutil.DetectCaseInsensitive(absRoot),
		ignoreFiles:     files,
		fileNames:       fileNames,
		layers:          layers,
		extra:           parsePatternLines(opts.ExtraPatterns, "", configOrigin),
		cache:           make(map[string]*dirEntry),
		ttl:             defaultCacheTTL,
		maxDirs:         defaultMaxCachedDirs,
		maxRules:        defaultMaxCachedRules,
		clock:           time.Now,
	}, nil
}

// resolveIgnoreFiles maps Options.IgnoreFiles to the honoured set of ignore
// file names. nil selects the default both-files set; a non-nil slice (an
// empty one included) is the exact honoured set, and every entry must be a
// known ignore file name — anything else is an error rather than a silent
// skip, so a typo cannot quietly disable an entire ignore file.
func resolveIgnoreFiles(names []string) (map[string]bool, error) {
	if names == nil {
		return ignoreFileNames, nil
	}
	files := make(map[string]bool, len(names))
	for _, name := range names {
		if !ignoreFileNames[name] {
			return nil, fmt.Errorf("ignore: IgnoreFiles entry %q must be %q or %q", name, gitIgnoreFile, aiIgnoreFile)
		}
		files[name] = true
	}
	return files, nil
}

// Root returns the cleaned absolute root this resolver was built for.
func (r *Resolver) Root() string {
	return r.root
}

// Invalidate forgets every cached directory resolution. The next query under
// any directory reloads its ignore files. Call it after an external change
// that the stat-based TTL validation cannot see (or must not wait for).
func (r *Resolver) Invalidate() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.gen++
	r.cache = make(map[string]*dirEntry)
	r.lru.Init()
	r.cachedRules = 0
}

// InvalidateDir forgets the cached resolution of one directory (an absolute
// path), so an edit to its .gitignore/.aiignore is visible to the next query
// immediately instead of after the TTL. Only that directory's entry is
// dropped: ignore files apply to their own directory, so other directories'
// entries stay valid. abs is matched after cleaning and best-effort symlink
// resolution (and, on a case-insensitive root, case-insensitively), so either
// path form a query uses can name the entry.
func (r *Resolver) InvalidateDir(abs string) {
	if abs == "" {
		return
	}
	clean := filepath.Clean(abs)
	keys := []string{clean}
	if resolved := pathutil.ResolveExistingPrefix(clean); resolved != clean {
		keys = append(keys, resolved)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.gen++
	for _, key := range keys {
		r.removeLocked(key)
	}
	if r.caseInsensitive {
		for key := range r.cache {
			if strings.EqualFold(key, clean) {
				r.removeLocked(key)
			}
		}
	}
}

// Match reports whether relPath (relative to the resolver root, slash or
// OS separators accepted) is ignored by any honoured rule: a .gitignore, an
// .aiignore, or an Options.ExtraPatterns rule.
//
// isDir indicates whether the path itself is a directory. Directory
// semantics are honoured throughout: a directory-only rule matches only when
// the candidate is a directory, and if any ancestor directory of relPath is
// ignored, the path is ignored too (the standard gitignore "once a directory
// is ignored, so are its contents" rule — and, per D1, no rule beneath that
// ancestor re-includes it).
//
// The ignore files of every directory on the ancestor chain are loaded
// lazily and cached (see Resolver). A directory whose ignore files cannot be
// loaded — an unreadable directory, a file over its byte or rule cap — fails
// the query closed: the path is reported ignored. The root itself, an empty
// path, and a path escaping the root are never ignored.
func (r *Resolver) Match(relPath string, isDir bool) bool {
	rel := normalizeRel(relPath)
	if rel == "" {
		return false
	}
	segs := strings.Split(rel, "/")
	levels := r.chain(segs)
	for _, origin := range r.layers {
		if layerIgnored(levels, segs, isDir, origin, r.extra) {
			return true
		}
	}
	return false
}

// Ignored reports whether absPath (an absolute path) is ignored. absPath is
// canonicalized via STRICT longest-existing-prefix symlink resolution and then
// converted to a root-relative path; this makes the resolver robust to either
// path form callers supply (raw /tmp/... or resolved /private/tmp/...), which
// matters because the tools emit different forms depending on whether a
// workspace is in context.
//
// Three outcomes are distinguished. A path that resolves but lies outside the
// root (an escaping spelling) is not ignored. A RELATIVE spelling names no
// location and is a decided "outside" too, so it is not ignored. A path whose
// existing prefix cannot be inspected (permission denied, I/O error, symlink
// loop) is reported as IGNORED — fail closed, since it may sit inside an
// ignored subtree and "not ignored" would silently disable every rule for it.
// The same applies when a directory on the path's chain cannot be resolved
// (see Match).
func (r *Resolver) Ignored(absPath string, isDir bool) bool {
	if !filepath.IsAbs(absPath) {
		// A relative spelling is not a LOCATION: it cannot be inside this
		// (absolute) root, and there is nothing to resolve or inspect. It is a
		// decided "outside", not an undecidable one — the fail-closed rule
		// below is for paths whose existing prefix exists but cannot be
		// looked at, and answering "ignored" for a spelling that names no
		// location would hide every relative query (a silent listing outage,
		// which is the pre-existing behaviour this preserves).
		return false
	}
	resolved, err := pathutil.ResolveExistingPrefixStrict(absPath)
	if err != nil {
		// Fail closed: the real location of the path cannot be proven, so it
		// may sit inside an ignored subtree. Hiding it is the safe answer —
		// the alternative (reporting "not ignored") would silently disable
		// every rule for a path that could not be inspected.
		return true
	}
	rel, err := filepath.Rel(r.root, resolved)
	if err != nil {
		// Outside this root (different volume or an escaping spelling): not
		// this resolver's business, and never ignored by its rules.
		return false
	}
	return r.Match(rel, isDir)
}

// IgnoredByAIIgnore reports whether absPath is ignored by rules sourced
// exclusively from .aiignore files. Rules originating from .gitignore or from
// Options.ExtraPatterns (origin "config") are excluded from this query — and
// a '!' in either of those never re-includes an .aiignore exclusion, because
// each origin is evaluated as its own layer. It is the hard-deny half of the
// resolver: intended for callers that gate access (reads) on .aiignore while
// taking the .gitignore verdict from git itself, which honours negation and
// the global gitignore that the resolver does not.
//
// Like Ignored, absPath is canonicalized via strict longest-existing-prefix
// symlink resolution, ancestor directories are considered with directory
// semantics (an .aiignore-excluded ancestor ignores everything beneath it,
// D1), and a path whose real location cannot be proven — or whose chain
// crosses a directory whose ignore files cannot be loaded — is reported as
// ignored (fail closed).
func (r *Resolver) IgnoredByAIIgnore(absPath string, isDir bool) bool {
	if !filepath.IsAbs(absPath) {
		// A relative spelling names no location — decided "outside", exactly as
		// in Ignored.
		return false
	}
	resolved, err := pathutil.ResolveExistingPrefixStrict(absPath)
	if err != nil {
		// Fail closed, for the same reason as Ignored: an unresolvable path
		// may be beneath an .aiignore-ignored directory.
		return true
	}
	rel, err := filepath.Rel(r.root, resolved)
	if err != nil {
		return false
	}
	if !r.ignoreFiles[aiIgnoreFile] {
		// .aiignore is not honoured by this resolver: nothing can be
		// .aiignore-ignored, and no directory needs loading.
		return false
	}
	relPath := normalizeRel(rel)
	if relPath == "" {
		return false
	}
	segs := strings.Split(relPath, "/")
	return layerIgnored(r.chain(segs), segs, isDir, aiIgnoreFile, nil)
}

// normalizeRel cleans a root-relative path to slash form and reports ""
// for the spellings that can never be ignored: the root itself, an empty
// path, and a path escaping the root (".." or a "../" prefix). An in-root
// name that merely begins with two dots ("..foo") is kept.
func normalizeRel(relPath string) string {
	rel := filepath.ToSlash(filepath.Clean(relPath))
	if rel == "" || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return ""
	}
	return rel
}

// level is one directory on a query's ancestor chain: its cached rule entry,
// or the error that made the directory undecidable (entry nil). Index i holds
// the directory root/segs[:i], so a path's segments relative to it are
// segs[i:].
type level struct {
	entry *dirEntry
	err   error
}

// chain resolves the rule entries of every directory from the root (index 0)
// down to the parent of segs (the last index), loading and caching each.
func (r *Resolver) chain(segs []string) []level {
	levels := make([]level, len(segs))
	for i := range segs {
		if slices.Contains(segs[:i], ".git") {
			// A .git directory below the root never contributes rules: its
			// ignore files are not honoured, and it is not even inspected.
			levels[i] = level{entry: noRules}
			continue
		}
		e, err := r.rulesFor(joinSegments(r.root, segs[:i]))
		levels[i] = level{entry: e, err: err}
	}
	return levels
}

// joinSegments joins a root and slash-free path segments with the OS
// separator, without a separator inside any single argument.
func joinSegments(root string, segs []string) string {
	parts := make([]string, 0, len(segs)+1)
	parts = append(parts, root)
	parts = append(parts, segs...)
	return filepath.Join(parts...)
}

// layerIgnored reports whether the path segs (relative to the root) with the
// given directory flag is ignored by the rules of one origin across the
// chain, in git's order. Every ancestor directory is decided first, from the
// root down: once one is excluded, the path is excluded and no deeper rule
// is consulted (D1 — a negation cannot re-include inside an excluded
// directory). The path itself is then decided against the whole chain.
func layerIgnored(levels []level, segs []string, isDir bool, origin string, extra []pattern) bool {
	for i := 1; i < len(segs); i++ {
		if verdict(levels[:i], segs[:i], true, origin, extra) {
			return true
		}
	}
	return verdict(levels, segs, isDir, origin, extra)
}

// verdict decides one candidate (segs, relative to the root; isDir) against
// the rules of origin held by the directories in levels. It walks from the
// deepest directory to the root and, inside each directory, from the last
// rule to the first: the first match found is the last matching rule of the
// deepest file that says anything, and it decides — a '!' rule reports "not
// ignored". The extra (config) rules are the root directory's own.
//
// A level whose rules could not be loaded fails the verdict closed (true),
// for the queried origin only: a directory whose .gitignore is unreadable
// still answers .aiignore queries from its (readable) .aiignore.
func verdict(levels []level, segs []string, isDir bool, origin string, extra []pattern) bool {
	for j := len(levels) - 1; j >= 0; j-- {
		lv := levels[j]
		if lv.err != nil || lv.entry.failed[origin] != nil {
			return true
		}
		rel := strings.Join(segs[j:], "/")
		if ignored, matched := lastMatch(lv.entry.rules, rel, isDir, origin); matched {
			return ignored
		}
		if j == 0 {
			if ignored, matched := lastMatch(extra, rel, isDir, origin); matched {
				return ignored
			}
		}
	}
	return false
}

// lastMatch finds the last rule of origin that matches rel. dirOnly rules
// are skipped when isDir is false. matched reports whether any rule matched;
// ignored is that rule's verdict — false for a '!' rule.
func lastMatch(rules []pattern, rel string, isDir bool, origin string) (ignored, matched bool) {
	for i := len(rules) - 1; i >= 0; i-- {
		p := rules[i]
		if p.origin != origin || (p.dirOnly && !isDir) {
			continue
		}
		ok, err := doublestar.Match(p.glob, rel)
		if err != nil || !ok {
			continue
		}
		return !p.negate, true
	}
	return false, false
}

// rulesFor returns the cached resolution of absDir, loading it on first use,
// re-validating it by stat once its TTL has elapsed, and reloading only when
// the stat evidence changed. A directory that cannot be inspected (other
// than not existing) returns an error: the caller fails closed.
func (r *Resolver) rulesFor(absDir string) (*dirEntry, error) {
	now := r.clock()
	r.mu.Lock()
	cached, ok := r.cache[absDir]
	if ok && now.Sub(cached.stamp) < r.ttl {
		r.lru.MoveToFront(cached.elem)
		r.mu.Unlock()
		return cached, nil
	}
	gen := r.gen
	r.mu.Unlock()

	// Validation and loading run outside the mutex: a slow or cold read must
	// not serialize unrelated queries. A load that races an invalidation is
	// identified by gen and simply not cached.
	var e *dirEntry
	if ok && r.validate(cached) {
		e = cached
	} else {
		loaded, err := r.loadDir(absDir)
		if err != nil {
			return nil, err
		}
		e = loaded
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.gen != gen {
		return e, nil
	}
	e.stamp = now
	r.putLocked(absDir, e)
	return e, nil
}

// validate re-stats a cached entry's directory and ignore files and reports
// whether the evidence still matches, in which case the compiled rules stay
// valid without a reload. The ignore files' stamps are the complete evidence:
// a new or removed ignore file, or a changed mtime or size, means "changed".
// The directory's own mtime is refreshed but never compared — it moves every
// time an unrelated sibling appears, which says nothing about the ignore
// files. A directory that vanished or stopped being a directory is a change.
func (r *Resolver) validate(e *dirEntry) bool {
	info, err := os.Stat(e.dir)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) || !e.dirMod.IsZero() {
			return false
		}
	} else if !info.IsDir() {
		return false
	}
	for _, name := range r.fileNames {
		st, serr := statIgnoreFile(filepath.Join(e.dir, name))
		if serr != nil || !st.sameAs(e.stamps[name]) {
			return false
		}
	}
	return true
}

// statIgnoreFile records the stat evidence of one ignore file. A missing
// entry, and a non-regular entry (a FIFO, socket, device or directory named
// like an ignore file, which is skipped rather than read), both stamp as
// absent; any other stat failure is reported so the caller can fail closed.
func statIgnoreFile(path string) (fileStamp, error) {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fileStamp{}, nil
		}
		return fileStamp{}, err
	}
	if !info.Mode().IsRegular() {
		return fileStamp{}, nil
	}
	return fileStamp{ok: true, mtime: info.ModTime(), size: info.Size()}, nil
}

// loadDir resolves one directory: the compiled rules of its honoured ignore
// files, the per-origin failures, and the stat evidence. A directory that
// does not exist, or is not a directory, holds no rules and is no error —
// there is nothing to read. An unreadable directory is an error. A file that
// cannot be read (cap exceeded, I/O error) fails only its own origin.
func (r *Resolver) loadDir(absDir string) (*dirEntry, error) {
	e := &dirEntry{dir: absDir, stamps: make(map[string]fileStamp, len(r.fileNames))}
	info, err := os.Stat(absDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return e, nil //nolint:nilerr // a missing directory holds no rules; only inspection failures are errors
		}
		return nil, fmt.Errorf("ignore: inspect directory %q: %w", absDir, err)
	}
	if !info.IsDir() {
		return e, nil
	}
	e.dirMod = info.ModTime()
	for _, name := range r.fileNames {
		path := filepath.Join(absDir, name)
		st, serr := statIgnoreFile(path)
		if serr != nil {
			e.setFailed(name, serr)
			continue
		}
		e.stamps[name] = st
		if !st.ok {
			continue
		}
		pats, rerr := readIgnoreFile(path, "", name)
		if rerr != nil {
			if errors.Is(rerr, safeio.ErrNotRegular) {
				// A non-regular file swapped in after the stat (the Stat→Open
				// race) is skipped by safeio's fstat, like any other
				// non-regular entry.
				e.stamps[name] = fileStamp{}
				continue
			}
			e.setFailed(name, rerr)
			continue
		}
		e.rules = append(e.rules, pats...)
	}
	e.nRules = len(e.rules)
	return e, nil
}

// setFailed records a load failure for the origin named by the ignore file.
func (e *dirEntry) setFailed(origin string, err error) {
	if e.failed == nil {
		e.failed = make(map[string]error, 1)
	}
	e.failed[origin] = err
}

// putLocked publishes an entry under key, replacing any previous one, and
// evicts least-recently-used entries until both cache bounds hold.
func (r *Resolver) putLocked(key string, e *dirEntry) {
	r.removeLocked(key)
	e.dir = key
	e.elem = r.lru.PushFront(key)
	r.cache[key] = e
	r.cachedRules += e.nRules
	for len(r.cache) > r.maxDirs || r.cachedRules > r.maxRules {
		oldest := r.lru.Back()
		if oldest == nil || len(r.cache) <= 1 {
			// A lone entry over the rule budget stays: evicting it would only
			// make the next query reload it.
			return
		}
		key, ok := oldest.Value.(string)
		if !ok {
			r.lru.Remove(oldest)
			continue
		}
		r.removeLocked(key)
	}
}

// removeLocked drops one cached entry and its rule accounting.
func (r *Resolver) removeLocked(key string) {
	e, ok := r.cache[key]
	if !ok {
		return
	}
	r.cachedRules -= e.nRules
	delete(r.cache, key)
	r.lru.Remove(e.elem)
}

// readIgnoreFile parses a single ignore file at absPath and compiles its
// non-empty, non-comment lines into patterns scoped to relDir (the
// slash-relative directory containing the file, "" for the resolver's lazy
// per-directory loads). source is the ignore file's base name (".gitignore"
// or ".aiignore"); it is stamped onto each compiled pattern so callers can
// later query patterns by origin.
//
// Lines are compiled as they are scanned (never accumulated in memory). The
// per-file byte and rule limits (the maxIgnoreFile* constants) are enforced
// here; exceeding either returns an error that fails this file's layer closed
// rather than silently returning a partial rule set.
func readIgnoreFile(absPath, relDir, source string) ([]pattern, error) {
	// safeio.Open is O_NONBLOCK and fstat-checks the already-open descriptor,
	// so a FIFO/socket/device at absPath is refused without blocking. Because
	// the open itself is guarded, a FIFO swapped in after the caller's stat
	// (a Stat→Open TOCTOU) can no longer defeat the check: the open is now its
	// own authority, not a second trust of the earlier Stat.
	f, err := safeio.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	var pats []pattern
	var fileBytes int
	sc := bufio.NewScanner(f)
	// Allow generously long lines (gitignore patterns can be wide globs).
	sc.Buffer(make([]byte, 64*1024), maxIgnoreLineBytes)
	for sc.Scan() {
		line := sc.Text()
		// Count the line plus its newline so a file without a trailing newline
		// is still bounded by its actual contents.
		fileBytes += len(line) + 1
		if fileBytes > maxIgnoreFileBytes {
			return nil, fmt.Errorf("ignore: file %q exceeds the %d-byte limit", absPath, maxIgnoreFileBytes)
		}
		p, ok := parsePatternLine(line, relDir, source)
		if !ok {
			continue
		}
		pats = append(pats, p)
		if len(pats) > maxIgnoreFileRules {
			return nil, fmt.Errorf("ignore: file %q exceeds the %d-rule limit", absPath, maxIgnoreFileRules)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return pats, nil
}

// parsePatternLine normalizes one gitignore-style line and compiles it into a
// pattern scoped to relDir with the given origin. ok is false when the line
// is blank, a comment, or compiles to no glob. A leading '!' marks a negation
// (the rest is compiled as usual); a leading "\!" is a literal '!' and not a
// negation.
func parsePatternLine(raw, relDir, origin string) (pattern, bool) {
	line := strings.TrimSpace(raw)
	if line == "" || strings.HasPrefix(line, "#") {
		return pattern{}, false
	}
	negate := false
	if strings.HasPrefix(line, "!") {
		negate = true
		line = strings.TrimPrefix(line, "!")
	}
	// Strip unescaped trailing spaces (a simplification: escaped literal
	// trailing spaces are not honoured, matching prior behaviour).
	line = strings.TrimRight(line, " ")
	if line == "" {
		return pattern{}, false
	}
	p := compile(relDir, line)
	if p.glob == "" {
		return pattern{}, false
	}
	p.origin = origin
	p.negate = negate
	return p, true
}

// parsePatternLines normalizes gitignore-style lines and compiles the
// non-empty, non-comment ones into patterns scoped to relDir with the given
// origin. NewResolverWithOptionsContext feeds it Options.ExtraPatterns with
// relDir "" (root scoping) and origin "config"; readIgnoreFile compiles
// ignore-file lines one at a time via parsePatternLine as it scans, so a file
// is never accumulated in memory.
func parsePatternLines(lines []string, relDir, origin string) []pattern {
	var pats []pattern
	for _, raw := range lines {
		if p, ok := parsePatternLine(raw, relDir, origin); ok {
			pats = append(pats, p)
		}
	}
	return pats
}

// compile converts a raw gitignore-style pattern line into a doublestar glob
// anchored relative to relDir (the directory of the file the line came from,
// "" for the root).
//
// Semantics:
//   - A leading slash anchors the pattern to relDir (root-relative only).
//   - Any internal slash (after trimming leading/trailing slashes) also
//     anchors the pattern to relDir, per gitignore rules.
//   - A bare name with no slash matches at any depth beneath relDir.
//   - A trailing slash marks the rule as directory-only.
func compile(relDir, line string) pattern {
	anchored, dirOnly, core := analyze(line)
	var glob string
	switch {
	case core == "":
		glob = ""
	case !anchored && relDir == "":
		glob = "**/" + core
	case !anchored:
		glob = relDir + "/**/" + core
	case relDir == "":
		glob = core
	default:
		glob = relDir + "/" + core
	}
	return pattern{glob: glob, dirOnly: dirOnly}
}

// analyze splits a trimmed pattern line into its anchoring, directory-only
// flag, and core glob body (leading and trailing slashes stripped).
func analyze(line string) (anchored, dirOnly bool, core string) {
	core = line
	if strings.HasPrefix(core, "/") {
		anchored = true
		core = strings.TrimPrefix(core, "/")
	}
	if strings.HasSuffix(core, "/") {
		dirOnly = true
		core = strings.TrimSuffix(core, "/")
	}
	// A pattern containing a slash anywhere besides a trailing slash is
	// implicitly anchored to its file's directory.
	if strings.Contains(core, "/") {
		anchored = true
	}
	return anchored, dirOnly, core
}

// Multi is the multi-root ignore resolver. It holds a Resolver per root and
// answers ignore queries through the roots that contain the path: Ignored
// delegates to the FIRST containing root, IgnoredByAIIgnore unions every
// containing root (D2).
type Multi struct {
	resolvers []*Resolver
	logger    *slog.Logger
}

// NewMulti builds a Resolver for each root and returns a Multi over them.
// Roots may be absolute or relative; each is resolved to an absolute path.
// A failure building any resolver returns a wrapping error. logger is used
// for debug-level diagnostics; pass nil to suppress.
func NewMulti(logger *slog.Logger, roots ...string) (*Multi, error) {
	if len(roots) == 0 {
		return nil, errors.New("ignore: NewMulti requires at least one root")
	}
	resolvers := make([]*Resolver, 0, len(roots))
	for _, root := range roots {
		r, err := NewResolver(root)
		if err != nil {
			return nil, fmt.Errorf("ignore: NewMulti root %q: %w", root, err)
		}
		resolvers = append(resolvers, r)
	}
	return &Multi{resolvers: resolvers, logger: logger}, nil
}

// NewMultiFromResolvers wraps pre-built resolvers into a Multi without
// touching their roots. It is intended for callers that need per-root error
// handling — building each Resolver individually and skipping (rather than
// failing the whole workspace on) roots whose resolver could not be built
// (e.g. a vanished or unreadable work directory) — instead of the
// all-or-nothing failure of NewMulti. Returns nil when no non-nil resolvers
// are supplied (nil entries are silently filtered). logger is used for
// debug-level diagnostics; pass nil to suppress.
func NewMultiFromResolvers(logger *slog.Logger, resolvers ...*Resolver) *Multi {
	// Filter nil entries so callers can append without nil-guarding.
	filtered := make([]*Resolver, 0, len(resolvers))
	for _, r := range resolvers {
		if r != nil {
			filtered = append(filtered, r)
		}
	}
	if len(filtered) == 0 {
		return nil
	}
	return &Multi{resolvers: filtered, logger: logger}
}

// Resolvers returns the per-root resolvers. The returned slice is a copy; it
// is safe for callers to retain or reorder without affecting the Multi.
func (m *Multi) Resolvers() []*Resolver {
	out := make([]*Resolver, len(m.resolvers))
	copy(out, m.resolvers)
	return out
}

// RootFor returns the FIRST Resolver whose root contains absPath, or nil when
// no known root contains it — with overlapping roots (a workspace and a work
// directory beneath it) the earlier root wins, and so does Ignored. The
// winning resolver's ancestor chain still reaches a nested root's directory,
// so that root's ignore files apply as ordinary nested files; what a later
// root contributes beyond them — its own Options, narrowed file set or extra
// patterns — is consulted only by IgnoredByAIIgnore, which unions every
// containing root. Containment is symlink-aware via pathutil and respects
// each resolver's detected filesystem case-sensitivity: case-insensitive
// roots (macOS APFS / Windows NTFS) fold letter case via
// [pathutil.IsWithinPathFold], case-sensitive roots (Linux ext4) use
// [pathutil.IsWithinPath].
func (m *Multi) RootFor(absPath string) *Resolver {
	r, _ := m.rootFor(absPath)
	return r
}

// decidedOutside reports whether a containment-check error DECIDES the
// question — the two paths cannot nest, so the answer is "outside" — rather
// than leaving it open. Only a different-volume verdict qualifies
// (pathutil.ErrDifferentVolume); every other failure (an uninspectable
// component, a relative spelling that slipped through) means the real location
// could not be proven and the caller must fail closed.
func decidedOutside(err error) bool { return errors.Is(err, pathutil.ErrDifferentVolume) }

// contains reports whether cand's root contains absPath, using the
// case-sensitivity cand detected at construction.
func contains(cand *Resolver, absPath string) (bool, error) {
	if cand.caseInsensitive {
		return pathutil.IsWithinPathFold(cand.root, absPath)
	}
	return pathutil.IsWithinPath(cand.root, absPath)
}

// rootFor is RootFor plus the information the ignore queries need to fail
// closed: undecidable reports that at least one containment check errored
// (the path's real location could not be proven), as opposed to the path
// simply lying outside every root.
func (m *Multi) rootFor(absPath string) (r *Resolver, undecidable bool) {
	if !filepath.IsAbs(absPath) {
		// A relative spelling names no location and cannot be inside any
		// (absolute) root: decided "outside", not undecidable — see
		// Resolver.Ignored.
		return nil, false
	}
	for _, cand := range m.resolvers {
		ok, err := contains(cand, absPath)
		if err != nil {
			// A volume mismatch is a DECIDED "outside": the two paths cannot
			// nest (different Windows drives), so this root simply does not
			// contain the path and the verdict is still decidable. Counting it
			// as undecidable would report every path on another drive as
			// IGNORED (fail-closed on a failure that decided the question the
			// other way) — a silent empty listing for e.g. a glob over D:.
			// Everything else (an uninspectable component) stays undecidable
			// and is answered fail-closed by the caller.
			if !decidedOutside(err) {
				undecidable = true
			}
			if m.logger != nil {
				m.logger.Debug("ignore: RootFor containment check failed, skipping resolver",
					"root", cand.root, "path", absPath, "error", err)
			}
			continue
		}
		if ok {
			return cand, false
		}
	}
	return nil, undecidable
}

// Ignored reports whether absPath is ignored by the root that contains it —
// the FIRST containing root, exactly the resolver RootFor returns. With
// overlapping roots, that resolver's chain reaches the nested root's directory
// (its ignore files apply as ordinary nested files), but the later root's own
// configuration — its Options, narrowed file set or extra patterns — is not
// consulted here; IgnoredByAIIgnore is the query that unions every containing
// root (D2), because an access exclusion from any of them must hold. A path
// outside every root is not ignored, mirroring the IgnoreChecker contract;
// the exception is an UNDECIDABLE containment check (a path whose real
// location could not be resolved), which returns true — fail closed, exactly
// as Resolver.Ignored does for a single root.
func (m *Multi) Ignored(absPath string, isDir bool) bool {
	r, undecidable := m.rootFor(absPath)
	if r == nil {
		// No root contains the path. When the verdict is merely "outside every
		// root" the path is not ignored; when containment could not be decided
		// (resolution failed), hide it — fail closed, as Resolver.Ignored does.
		return undecidable
	}
	return r.Ignored(absPath, isDir)
}

// IgnoredByAIIgnore reports whether absPath is ignored by the .aiignore rules
// of ANY root that contains it — the UNION over every containing root (D2),
// mirroring the hard-deny role of Resolver.IgnoredByAIIgnore: with
// overlapping roots, an .aiignore exclusion from the nested root counts even
// when RootFor would delegate to the outer one, and vice versa. A path
// outside every root is not ignored, while an undecidable containment check
// returns true (fail closed). Use this for the multi-root case where a single
// IgnoreChecker-like query over .aiignore-only verdicts is needed; the
// per-root resolver is available via RootFor for finer control.
func (m *Multi) IgnoredByAIIgnore(absPath string, isDir bool) bool {
	if !filepath.IsAbs(absPath) {
		// A relative spelling names no location — decided "outside", exactly as
		// in Resolver.Ignored.
		return false
	}
	undecidable := false
	for _, cand := range m.resolvers {
		ok, err := contains(cand, absPath)
		if err != nil {
			if !decidedOutside(err) {
				undecidable = true
			}
			if m.logger != nil {
				m.logger.Debug("ignore: IgnoredByAIIgnore containment check failed, skipping resolver",
					"root", cand.root, "path", absPath, "error", err)
			}
			continue
		}
		if ok && cand.IgnoredByAIIgnore(absPath, isDir) {
			return true
		}
	}
	// No containing root excludes the path. A containment check that could
	// not decide might belong to a root whose .aiignore does: fail closed.
	return undecidable
}

// IgnoreChecker is the abstraction tools depend on: given an absolute path and
// whether it is a directory, report whether it is ignored. Both Resolver and
// Multi satisfy this interface.
type IgnoreChecker interface { //nolint:revive // name mandated by spec; stutter with package name is acceptable for the canonical interface name
	Ignored(absPath string, isDir bool) bool
}
