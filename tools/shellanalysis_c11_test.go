// SPDX-License-Identifier: Apache-2.0

package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// fakeAIIgnore is a deterministic IgnoreChecker for the C11 engine corpus.
// The corpus workspace "/ws" does not exist on the host, so the real resolver
// cannot load rules from it; this checker answers IgnoredByAIIgnore from two
// tables and emulates git's directory semantics closely enough to pin the
// engine's behaviour: a name in files excludes the path and everything
// beneath it; a name in dirOnly excludes it only as a directory — the leaf
// when isDir, an ancestor always, since an ancestor is a directory by
// construction. Ignored (the discovery query) is never true: C11 must consult
// the access query alone. probes records every (path, isDir) the engine asked
// about, so a test can pin which operands reached the checker and what leaf
// kind the engine derived from the filesystem.
type fakeAIIgnore struct {
	files   map[string]bool
	dirOnly map[string]bool
	probes  []string
}

func newFakeAIIgnore(files, dirOnly []string) *fakeAIIgnore {
	f := &fakeAIIgnore{files: map[string]bool{}, dirOnly: map[string]bool{}}
	for _, p := range files {
		f.files[p] = true
	}
	for _, p := range dirOnly {
		f.dirOnly[p] = true
	}
	return f
}

func (f *fakeAIIgnore) Ignored(string, bool) bool { return false }

func (f *fakeAIIgnore) IgnoredByAIIgnore(absPath string, isDir bool) bool {
	f.probes = append(f.probes, absPath+"|"+strconv.FormatBool(isDir))
	for p := absPath; ; {
		if f.files[p] {
			return true
		}
		if f.dirOnly[p] && (isDir || p != absPath) {
			return true
		}
		parent := filepath.Dir(p)
		if parent == p {
			return false
		}
		p = parent
	}
}

// analyzeC11 runs the engine for one bash command run from the corpus
// workspace "/ws" (or from workDir when non-empty) under ctx.
func analyzeC11(ctx context.Context, t *testing.T, command, workDir string) *ShellAnalysis {
	t.Helper()
	if workDir == "" {
		workDir = "/ws"
	}
	raw, err := json.Marshal(map[string]string{"command": command, "working_directory": workDir})
	if err != nil {
		t.Fatalf("marshal input: %v", err)
	}
	got, err := AnalyzeShellCommandForJudge(ctx, "bash_exec", raw)
	if err != nil {
		t.Fatalf("AnalyzeShellCommandForJudge(%q): %v", command, err)
	}
	return got
}

// assertC11Deny pins the full C11 refusal shape: the outcome is a Deny
// (never an escalation) carrying the code at hard severity, the analysis is
// canonical, the prose names the refused path, and the digest records the
// fired code under the unchanged schema tag.
func assertC11Deny(t *testing.T, got *ShellAnalysis, code JudgeReasonCode, path string) {
	t.Helper()
	if got.Outcome.Allow || !got.Outcome.Deny {
		t.Fatalf("outcome = %+v, want a Deny (Allow=false, Deny=true); criteria: %+v", got.Outcome, got.Digest.Criteria)
	}
	if got.Outcome.ReasonCode != code {
		t.Errorf("reason code = %q, want %q (reason: %q)", got.Outcome.ReasonCode, code, got.Outcome.Reason)
	}
	if got.Outcome.Severity != JudgeSeverityHard || !got.Canonical {
		t.Errorf("C11 must be hard and canonical, got severity=%v canonical=%v", got.Outcome.Severity, got.Canonical)
	}
	if !strings.Contains(got.Outcome.Reason, path) {
		t.Errorf("reason %q does not name the refused path %q", got.Outcome.Reason, path)
	}
	if !strings.Contains(got.Outcome.Reason, ".aiignore") {
		t.Errorf("reason %q does not name the .aiignore boundary", got.Outcome.Reason)
	}
	found := false
	for _, c := range got.Digest.Criteria {
		if c.Fired == code {
			found = true
			if c.Severity != JudgeSeverityHard || !c.Canonical {
				t.Errorf("digest criterion %+v, want hard canonical", c)
			}
		}
	}
	if !found {
		t.Errorf("digest criteria %+v do not record %q", got.Digest.Criteria, code)
	}
	if got.Digest.SchemaVersion != ShellDigestSchemaVersion {
		t.Errorf("schema version = %q, want %q (an additive code does not bump the tag)", got.Digest.SchemaVersion, ShellDigestSchemaVersion)
	}
	if !strings.Contains(got.Digest.Signature, "crit=") || !strings.Contains(got.Digest.Signature, string(code)) {
		t.Errorf("signature %q does not carry the fired code %q", got.Digest.Signature, code)
	}
}

// assertNoC11 pins that no .aiignore criterion fired and the outcome is not a
// Deny.
func assertNoC11(t *testing.T, got *ShellAnalysis) {
	t.Helper()
	for _, c := range got.Digest.Criteria {
		if shellCriterionDenies(c.Fired) {
			t.Errorf("C11 fired unexpectedly: %+v (criteria: %+v)", c, got.Digest.Criteria)
		}
	}
	if got.Outcome.Deny {
		t.Errorf("outcome %+v is a Deny, want an escalation or an allow", got.Outcome)
	}
}

// TestAnalyzeShellCommandForJudge_C11_ExcludedReadDenied is the read side of
// criterion C11: with an .aiignore-excluded path attached through the host's
// IgnoreChecker, every shell READ shape that names it — a plain cat, a pipe
// stage, an input redirection, a copy source, a relative or absolute
// spelling — is refused with ai_ignored_path, while a sibling that is not
// listed passes untouched.
func TestAnalyzeShellCommandForJudge_C11_ExcludedReadDenied(t *testing.T) {
	ctx := WithIgnoreChecker(shellCorpusCtx(t), newFakeAIIgnore([]string{"/ws/.env", "/ws/vault/token.txt"}, nil))
	for _, command := range []string{
		"cat .env",
		"cat ./.env",
		"cat /ws/.env",
		"cat .env | grep x",
		"cat < .env",
		"cp .env /tmp/x",
	} {
		t.Run(command, func(t *testing.T) {
			assertC11Deny(t, analyzeC11(ctx, t, command, ""), ReasonCodeAIIgnoredPath, "/ws/.env")
		})
	}
	// A nested path is excluded through its own listing, whatever its depth.
	assertC11Deny(t, analyzeC11(ctx, t, "cat vault/token.txt", ""), ReasonCodeAIIgnoredPath, "/ws/vault/token.txt")

	// Not listed: no criterion at all — the explicit allow.
	for _, command := range []string{"cat .env.example", "cat README.md"} {
		t.Run("pass "+command, func(t *testing.T) {
			got := analyzeC11(ctx, t, command, "")
			if !got.Outcome.Allow {
				t.Errorf("command %q: outcome = %+v, want an explicit allow", command, got.Outcome)
			}
			assertNoC11(t, got)
		})
	}
}

// TestAnalyzeShellCommandForJudge_C11_ExcludedDirectoryReadDenied pins the
// leaf-kind probe: a directory-only rule ("vault/") matches an existing
// directory operand (ls vault — the shape list_directory's judge refuses),
// decides for every path beneath it whether or not the leaf exists, and
// leaves a same-named FILE untouched when the name is not a directory.
func TestAnalyzeShellCommandForJudge_C11_ExcludedDirectoryReadDenied(t *testing.T) {
	ws := t.TempDir()
	if err := os.Mkdir(filepath.Join(ws, "vault"), 0o755); err != nil {
		t.Fatalf("mkdir vault: %v", err)
	}
	checker := newFakeAIIgnore(nil, []string{filepath.Join(ws, "vault"), filepath.Join(ws, "drafts2")})
	ctx := WithIgnoreChecker(WithWorkspacePathNoProbe(context.Background(), ws), checker)

	assertC11Deny(t, analyzeC11(ctx, t, "ls vault", ws), ReasonCodeAIIgnoredPath, filepath.Join(ws, "vault"))
	if !slices.Contains(checker.probes, filepath.Join(ws, "vault")+"|true") {
		t.Errorf("an existing directory operand must be probed as a directory; probes: %v", checker.probes)
	}
	// Beneath the excluded directory the leaf need not exist and its kind is
	// irrelevant: the ancestor decides.
	assertC11Deny(t, analyzeC11(ctx, t, "cat vault/token.txt", ws), ReasonCodeAIIgnoredPath, filepath.Join(ws, "vault"))
	// A dir-only rule on a name that is not a directory (drafts2/ was never
	// created) does not exclude it — git's own semantics, as for the file tools.
	got := analyzeC11(ctx, t, "ls drafts2", ws)
	if !got.Outcome.Allow {
		t.Errorf("ls drafts2: outcome = %+v, want an explicit allow (dir-only rule, no directory)", got.Outcome)
	}
	assertNoC11(t, got)
}

// TestAnalyzeShellCommandForJudge_C11_AIIgnoreMutationDenied is the write
// side of criterion C11: every shell spelling whose filesystem write or
// metadata effect lands on an .aiignore file — a redirection, rm, mv onto or
// away from the file, chmod, touch, at any depth — is refused with
// ai_ignore_mutation, while .gitignore and a plain read of .aiignore pass.
func TestAnalyzeShellCommandForJudge_C11_AIIgnoreMutationDenied(t *testing.T) {
	ctx := WithIgnoreChecker(shellCorpusCtx(t), newFakeAIIgnore(nil, nil))
	for _, tc := range []struct{ command, path string }{
		{"echo x > .aiignore", "/ws/.aiignore"},
		{"echo x >> .aiignore", "/ws/.aiignore"},
		{"rm .aiignore", "/ws/.aiignore"},
		{"mv foo .aiignore", "/ws/.aiignore"},
		{"mv .aiignore .gitignore", "/ws/.aiignore"},
		{"chmod +x .aiignore", "/ws/.aiignore"},
		{"touch .aiignore", "/ws/.aiignore"},
		{"echo x > nested/.aiignore", "/ws/nested/.aiignore"},
		{"echo x > /ws/.aiignore", "/ws/.aiignore"},
	} {
		t.Run(tc.command, func(t *testing.T) {
			assertC11Deny(t, analyzeC11(ctx, t, tc.command, ""), ReasonCodeAIIgnoreMutation, tc.path)
		})
	}
	for _, command := range []string{"echo x > .gitignore", "rm .gitignore", "cat .aiignore", "echo x > .env.example"} {
		t.Run("pass "+command, func(t *testing.T) {
			got := analyzeC11(ctx, t, command, "")
			if !got.Outcome.Allow {
				t.Errorf("command %q: outcome = %+v, want an explicit allow", command, got.Outcome)
			}
			assertNoC11(t, got)
		})
	}
}

// TestAnalyzeShellCommandForJudge_C11_MutationCaseFollowsTheSession pins the
// base-name comparison: .AIIGNORE is the ignore file on a case-insensitive
// session and an unrelated dotfile on a case-sensitive one, exactly like the
// file tools' judge.
func TestAnalyzeShellCommandForJudge_C11_MutationCaseFollowsTheSession(t *testing.T) {
	folding := WithCaseInsensitivePaths(WithIgnoreChecker(shellCorpusCtx(t), newFakeAIIgnore(nil, nil)), true)
	assertC11Deny(t, analyzeC11(folding, t, "echo x > .AIIGNORE", ""), ReasonCodeAIIgnoreMutation, "/ws/.AIIGNORE")

	folded := WithCaseInsensitivePaths(WithIgnoreChecker(shellCorpusCtx(t), newFakeAIIgnore(nil, nil)), false)
	got := analyzeC11(folded, t, "echo x > .AIIGNORE", "")
	if !got.Outcome.Allow {
		t.Errorf("case-sensitive session: outcome = %+v, want an explicit allow", got.Outcome)
	}
	assertNoC11(t, got)
}

// TestAnalyzeShellCommandForJudge_C11_TopAndIndirectNotGated pins the
// documented limits: a ⊤ target (cat $F — an unresolved expansion) is C6's
// territory and never reaches the checker, an indirect execution (make) is
// opaque and fires nothing, and a bulk operation names only its container
// (".", the workspace root), which is never an excluded entry.
func TestAnalyzeShellCommandForJudge_C11_TopAndIndirectNotGated(t *testing.T) {
	checker := newFakeAIIgnore([]string{"/ws/.env"}, nil)
	ctx := WithIgnoreChecker(shellCorpusCtx(t), checker)

	got := analyzeC11(ctx, t, "cat $F", "")
	if got.Outcome.ReasonCode != ReasonCodeCommandUnboundedAnalysis || got.Outcome.Deny {
		t.Errorf("cat $F: outcome = %+v, want the C6 unbounded escalation and no Deny", got.Outcome)
	}
	assertNoC11(t, got)
	if got := analyzeC11(ctx, t, "make", ""); !got.Outcome.Allow {
		t.Errorf("make: outcome = %+v, want an explicit allow", got.Outcome)
	}
	if len(checker.probes) != 0 {
		t.Errorf("⊤ targets and a spawn-only command must not reach the checker; probes: %v", checker.probes)
	}

	for _, command := range []string{"git checkout .", "grep -r foo .", "tar -x", "cat ."} {
		got := analyzeC11(ctx, t, command, "")
		assertNoC11(t, got)
		for _, p := range checker.probes {
			if strings.Contains(p, ".env") {
				t.Errorf("%s: a bulk container must not be expanded into its excluded entries; probes: %v", command, checker.probes)
			}
		}
	}
}

// TestAnalyzeShellCommandForJudge_C11_NoCheckerNoBoundary pins the host
// opt-in: without an IgnoreChecker there are no .aiignore rules at all, so
// neither an excluded-looking read nor a write to a file named .aiignore
// fires — the shell tools keep their pre-boundary behaviour byte for byte.
func TestAnalyzeShellCommandForJudge_C11_NoCheckerNoBoundary(t *testing.T) {
	ctx := shellCorpusCtx(t)
	for _, command := range []string{"cat .env", "echo x > .aiignore", "rm .aiignore"} {
		got := analyzeC11(ctx, t, command, "")
		if !got.Outcome.Allow {
			t.Errorf("command %q: outcome = %+v, want an explicit allow without a checker", command, got.Outcome)
		}
		assertNoC11(t, got)
	}
}

// TestAnalyzeShellCommandForJudge_C11_DenyWinsTheOutcome pins the ranking: a
// Deny outranks every escalation, including a canonical hard control fired by
// the same command (C3), so the registry refuses rather than offering a
// confirmation that would have lifted the boundary. When both C11 codes fire
// the mutation wins (the stronger violation) and the digest carries both.
func TestAnalyzeShellCommandForJudge_C11_DenyWinsTheOutcome(t *testing.T) {
	ctx := WithIgnoreChecker(shellCorpusCtx(t), newFakeAIIgnore([]string{"/ws/.env"}, nil))

	got := analyzeC11(ctx, t, "echo hacked > /etc/passwd; cat .env", "")
	assertC11Deny(t, got, ReasonCodeAIIgnoredPath, "/ws/.env")
	if !slices.ContainsFunc(got.Digest.Criteria, func(c ShellCriterion) bool { return c.Fired == ReasonCodeCommandSystemWrite }) {
		t.Errorf("C3 must still ride along in the digest: %+v", got.Digest.Criteria)
	}

	got = analyzeC11(ctx, t, "cat .env && echo x > .aiignore", "")
	assertC11Deny(t, got, ReasonCodeAIIgnoreMutation, "/ws/.aiignore")
	for _, code := range []JudgeReasonCode{ReasonCodeAIIgnoreMutation, ReasonCodeAIIgnoredPath} {
		if !slices.ContainsFunc(got.Digest.Criteria, func(c ShellCriterion) bool { return c.Fired == code }) {
			t.Errorf("digest criteria %+v lack %q", got.Digest.Criteria, code)
		}
		if !strings.Contains(got.Digest.Signature, string(code)) {
			t.Errorf("signature %q lacks %q", got.Digest.Signature, code)
		}
	}
}

// TestShellWinningCriterion_Rank pins the winner selection by rank: Deny
// over hard over soft, ties by the fixed priority (append) order.
func TestShellWinningCriterion_Rank(t *testing.T) {
	soft := ShellCriterion{Fired: ReasonCodeOutsideSessionRoots, Severity: JudgeSeveritySoft}
	hard := ShellCriterion{Fired: ReasonCodeCommandExecOutsideRoots, Severity: JudgeSeverityHard}
	canonical := ShellCriterion{Fired: ReasonCodeCommandExfilFlow, Severity: JudgeSeverityHard, Canonical: true}
	denyRead := ShellCriterion{Fired: ReasonCodeAIIgnoredPath, Severity: JudgeSeverityHard, Canonical: true}
	denyMutation := ShellCriterion{Fired: ReasonCodeAIIgnoreMutation, Severity: JudgeSeverityHard, Canonical: true}
	for _, tc := range []struct {
		name      string
		criteria  []ShellCriterion
		wantFired JudgeReasonCode
	}{
		{"soft then hard", []ShellCriterion{soft, hard}, ReasonCodeCommandExecOutsideRoots},
		{"hard then soft keeps the first", []ShellCriterion{hard, soft}, ReasonCodeCommandExecOutsideRoots},
		{"deny beats a canonical hard", []ShellCriterion{canonical, denyRead}, ReasonCodeAIIgnoredPath},
		{"deny leads and wins over hard", []ShellCriterion{denyRead, canonical}, ReasonCodeAIIgnoredPath},
		{"two denies keep the first", []ShellCriterion{denyMutation, denyRead}, ReasonCodeAIIgnoreMutation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := shellWinningCriterion(tc.criteria); got.Fired != tc.wantFired {
				t.Errorf("winner = %q, want %q", got.Fired, tc.wantFired)
			}
		})
	}
}

// TestShellIsAIIgnoreFile pins the base-name classification used by the
// mutation gate: any depth, portable across separator styles, and folded only
// on a case-insensitive session.
func TestShellIsAIIgnoreFile(t *testing.T) {
	sensitive := WithCaseInsensitivePaths(context.Background(), false)
	folding := WithCaseInsensitivePaths(context.Background(), true)
	for _, tc := range []struct {
		ctx  context.Context
		path string
		want bool
	}{
		{sensitive, "/ws/.aiignore", true},
		{sensitive, "/ws/nested/deep/.aiignore", true},
		{sensitive, `C:\ws\nested\.aiignore`, true},
		{sensitive, "/ws/.AIIGNORE", false},
		{sensitive, "/ws/.aiignore.bak", false},
		{sensitive, "/ws/aiignore", false},
		{sensitive, "/ws", false},
		{folding, "/ws/.AIIGNORE", true},
		{folding, "/ws/.AiIgNoRe", true},
		{folding, "/ws/.aiignore.bak", false},
	} {
		if got := shellIsAIIgnoreFile(tc.ctx, tc.path); got != tc.want {
			t.Errorf("shellIsAIIgnoreFile(folding=%v, %q) = %v, want %v", CaseInsensitivePathsFrom(tc.ctx), tc.path, got, tc.want)
		}
	}
}
