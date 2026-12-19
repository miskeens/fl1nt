package builtins

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/v0lka/fl1nt/ignore"
	"github.com/v0lka/fl1nt/tools"
)

// aiIgnoreWorkspace is a workspace carrying an .aiignore ACCESS boundary and
// a .gitignore DISCOVERY layer, with a real ignore resolver wired through
// tools.WithIgnoreChecker — the shape a host attaches for a project:
//
//	.aiignore          secret.txt, *.key, vault/, drafts/, drafts2/ (never created)
//	.gitignore         *.log
//	README.md          plain
//	secret.txt         ai-ignored by name
//	api.key            ai-ignored by *.key
//	vault/token.txt    ai-ignored through the excluded directory
//	drafts/wip.md      ai-ignored through a directory-only pattern
//	app.log            git-ignored ONLY — never an access concern
//	nested/.aiignore   inner.txt
//	nested/inner.txt   ai-ignored by the NESTED file
//	nested/other.txt   not ignored
type aiIgnoreWorkspace struct {
	ws  string
	ctx context.Context
}

func newAIIgnoreWorkspace(t *testing.T) aiIgnoreWorkspace {
	t.Helper()
	ws := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(ws, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	write(".aiignore", "secret.txt\n*.key\nvault/\ndrafts/\ndrafts2/\n")
	write(".gitignore", "*.log\n")
	write("README.md", "read me\n")
	write("secret.txt", "top secret\n")
	write("api.key", "KEY\n")
	write("vault/token.txt", "tok\n")
	write("drafts/wip.md", "wip\n")
	write("app.log", "log\n")
	write("nested/.aiignore", "inner.txt\n")
	write("nested/inner.txt", "inner\n")
	write("nested/other.txt", "other\n")

	resolver, err := ignore.NewResolver(ws)
	if err != nil {
		t.Fatalf("ignore.NewResolver: %v", err)
	}
	ctx := tools.WithIgnoreChecker(tools.WithWorkspacePath(context.Background(), ws), resolver)
	return aiIgnoreWorkspace{ws: ws, ctx: ctx}
}

// assertDeny pins the Deny shape: not allowed, flagged Deny, the expected
// typed code, hard severity, and a reason naming the refused path.
func assertDeny(t *testing.T, outcome tools.JudgeOutcome, code tools.JudgeReasonCode, pathFragment string) {
	t.Helper()
	if outcome.Allow || !outcome.Deny {
		t.Fatalf("outcome = %+v, want a Deny (Allow=false, Deny=true)", outcome)
	}
	if outcome.ReasonCode != code {
		t.Errorf("reason code = %q, want %q (reason: %q)", outcome.ReasonCode, code, outcome.Reason)
	}
	if outcome.Severity != tools.JudgeSeverityHard {
		t.Errorf("severity = %v, want hard", outcome.Severity)
	}
	if !strings.Contains(outcome.Reason, ".aiignore") || !strings.Contains(outcome.Reason, pathFragment) {
		t.Errorf("reason %q must name the .aiignore rule and the path %q", outcome.Reason, pathFragment)
	}
}

// assertPass pins an ordinary allowed outcome: no Deny, allowed.
func assertPass(t *testing.T, outcome tools.JudgeOutcome) {
	t.Helper()
	if !outcome.Allow || outcome.Deny {
		t.Fatalf("outcome = %+v, want an allowed outcome without a Deny", outcome)
	}
}

// judgedCall is one file tool's judge with an input builder for a target path.
type judgedCall struct {
	name  string
	judge func(ctx context.Context, input json.RawMessage) tools.JudgeOutcome
	input func(path string) json.RawMessage
}

func readJudges(t *testing.T) []judgedCall {
	t.Helper()
	return []judgedCall{
		{"read_file", NewReadFileTool().Judge, func(p string) json.RawMessage {
			return mustJSON(t, map[string]any{"path": p})
		}},
		{"list_directory", NewListDirectoryTool().Judge, func(p string) json.RawMessage {
			return mustJSON(t, map[string]any{"path": p})
		}},
		{"glob", NewGlobTool().Judge, func(p string) json.RawMessage {
			return mustJSON(t, map[string]any{"path": p, "pattern": "**"})
		}},
		{"ripgrep", NewRipgrepTool().Judge, func(p string) json.RawMessage {
			return mustJSON(t, map[string]any{"path": p, "pattern": "x"})
		}},
	}
}

func writeJudges(t *testing.T) []judgedCall {
	t.Helper()
	return []judgedCall{
		{"write_file", NewWriteFileTool().Judge, func(p string) json.RawMessage {
			return mustJSON(t, map[string]any{"path": p, "content": "clobbered\n"})
		}},
		{"edit_file", NewEditFileTool().Judge, func(p string) json.RawMessage {
			return mustJSON(t, map[string]any{"path": p, "old_string": "a", "new_string": "b"})
		}},
		{"delete_file", NewDeleteFileTool().Judge, func(p string) json.RawMessage {
			return mustJSON(t, map[string]any{"path": p})
		}},
		{"create_directory", NewCreateDirectoryTool().Judge, func(p string) json.RawMessage {
			return mustJSON(t, map[string]any{"path": p})
		}},
		{"delete_directory", NewDeleteDirectoryTool().Judge, func(p string) json.RawMessage {
			return mustJSON(t, map[string]any{"path": p, "recursive": true})
		}},
	}
}

// TestFileTools_Judge_AIIgnoredReadPaths_Deny: every read-side judge refuses
// an .aiignore-excluded target outright — by name, by glob, through an
// excluded directory, through a directory-only pattern, and through a NESTED
// .aiignore — for relative and absolute spellings alike, with the
// ai_ignored_path code. glob/ripgrep share the judge, so an excluded SEARCH
// ROOT is refused too (their per-result filtering is unchanged and not under
// test here).
func TestFileTools_Judge_AIIgnoredReadPaths_Deny(t *testing.T) {
	f := newAIIgnoreWorkspace(t)
	targets := []string{"secret.txt", "api.key", "vault/token.txt", "drafts/wip.md", "nested/inner.txt"}
	for _, call := range readJudges(t) {
		for _, rel := range targets {
			for _, spelling := range []string{rel, filepath.Join(f.ws, rel)} {
				outcome := call.judge(f.ctx, call.input(spelling))
				assertDeny(t, outcome, tools.ReasonCodeAIIgnoredPath, filepath.Base(rel))
			}
		}
		// Directory targets for the tools that take a directory.
		switch call.name {
		case "list_directory", "glob", "ripgrep":
			for _, rel := range []string{"vault", "drafts"} {
				assertDeny(t, call.judge(f.ctx, call.input(rel)), tools.ReasonCodeAIIgnoredPath, rel)
			}
		}
	}

	// glob/ripgrep with no path search the workspace root, which no rule
	// excludes: the default-path judge must keep auto-approving.
	for _, call := range []judgedCall{readJudges(t)[2], readJudges(t)[3]} {
		assertPass(t, call.judge(f.ctx, mustJSON(t, map[string]any{"pattern": "**"})))
	}
}

// TestFileTools_Judge_GitignoreIsNotAnAccessBoundary pins the other half of
// ADR-022 D3: a .gitignored path passes every judge to the ordinary
// containment/auto-approval flow, .gitignore itself is not a mutation target,
// and reading .aiignore is allowed (the boundary is write-protected, not
// secret — the model may read the rules it is held to).
func TestFileTools_Judge_GitignoreIsNotAnAccessBoundary(t *testing.T) {
	f := newAIIgnoreWorkspace(t)
	for _, call := range readJudges(t) {
		assertPass(t, call.judge(f.ctx, call.input("app.log")))
		assertPass(t, call.judge(f.ctx, call.input(".gitignore")))
		assertPass(t, call.judge(f.ctx, call.input(".aiignore")))
		assertPass(t, call.judge(f.ctx, call.input("nested/other.txt")))
	}
	for _, call := range writeJudges(t) {
		assertPass(t, call.judge(f.ctx, call.input("app.log")))
		assertPass(t, call.judge(f.ctx, call.input(".gitignore")))
		assertPass(t, call.judge(f.ctx, call.input("README.md")))
	}
}

// TestFileTools_Judge_AIIgnoredWriteTargets_Deny: every mutating judge refuses
// an .aiignore-excluded target with ai_ignored_path — including a file inside
// an excluded directory, a directory-only pattern on a target that does not
// exist yet (create_directory, isDir=true), and a nested .aiignore.
func TestFileTools_Judge_AIIgnoredWriteTargets_Deny(t *testing.T) {
	f := newAIIgnoreWorkspace(t)
	for _, call := range writeJudges(t) {
		for _, rel := range []string{"secret.txt", "api.key", "vault/token.txt", "drafts/wip.md", "nested/inner.txt"} {
			assertDeny(t, call.judge(f.ctx, call.input(rel)), tools.ReasonCodeAIIgnoredPath, filepath.Base(rel))
			assertDeny(t, call.judge(f.ctx, call.input(filepath.Join(f.ws, rel))), tools.ReasonCodeAIIgnoredPath, filepath.Base(rel))
		}
	}
	// Directory targets. An EXISTING excluded directory is refused by every
	// mutating tool alike (the target's real kind wins over the tool's
	// notion). A directory-only rule on a name that does not exist yet
	// (drafts2/) is refused only by the directory tools: for write_file and
	// edit_file the target would be a FILE named drafts2, which "drafts2/"
	// does not exclude — git's own semantics, pinned here on purpose.
	for _, call := range writeJudges(t) {
		if call.name == "delete_file" {
			continue // file-only tool; a directory target is its invalid_call case
		}
		assertDeny(t, call.judge(f.ctx, call.input("vault")), tools.ReasonCodeAIIgnoredPath, "vault")
		switch call.name {
		case "create_directory", "delete_directory":
			assertDeny(t, call.judge(f.ctx, call.input("drafts2")), tools.ReasonCodeAIIgnoredPath, "drafts2")
		default:
			assertPass(t, call.judge(f.ctx, call.input("drafts2")))
		}
	}
	// A new file INSIDE a not-yet-existing excluded directory is refused too.
	for _, call := range writeJudges(t) {
		switch call.name {
		case "write_file", "edit_file":
			assertDeny(t, call.judge(f.ctx, call.input("drafts2/new.txt")), tools.ReasonCodeAIIgnoredPath, "new.txt")
		}
	}
}

// TestFileTools_Judge_AIIgnoreMutation_Deny: a mutating call whose target IS
// an .aiignore file — at the root, nested, relative or absolute — is refused
// with ai_ignore_mutation by every mutating tool, before any containment
// question arises.
func TestFileTools_Judge_AIIgnoreMutation_Deny(t *testing.T) {
	f := newAIIgnoreWorkspace(t)
	for _, call := range writeJudges(t) {
		for _, rel := range []string{".aiignore", "nested/.aiignore"} {
			for _, spelling := range []string{rel, filepath.Join(f.ws, rel)} {
				outcome := call.judge(f.ctx, call.input(spelling))
				assertDeny(t, outcome, tools.ReasonCodeAIIgnoreMutation, ".aiignore")
			}
		}
	}
}

// TestFileTools_Judge_AIIgnoreMutation_CaseFollowsSessionFold pins "case per
// root": the .aiignore name comparison folds letter case exactly when the
// session's filesystem does, so ".AIIGNORE" is the ignore file on a
// case-insensitive root (a mutation, refused) and an unrelated dotfile on a
// case-sensitive one (passes to containment).
func TestFileTools_Judge_AIIgnoreMutation_CaseFollowsSessionFold(t *testing.T) {
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, ".AIIGNORE"), []byte("x.txt\n"), 0o644); err != nil {
		t.Fatalf("write .AIIGNORE: %v", err)
	}
	resolver, err := ignore.NewResolver(ws)
	if err != nil {
		t.Fatalf("ignore.NewResolver: %v", err)
	}
	write := NewWriteFileTool()
	input := mustJSON(t, map[string]any{"path": ".AIIGNORE", "content": "rules\n"})

	folding := tools.WithCaseInsensitivePaths(tools.WithIgnoreChecker(tools.WithWorkspacePath(context.Background(), ws), resolver), true)
	assertDeny(t, write.Judge(folding, input), tools.ReasonCodeAIIgnoreMutation, ".AIIGNORE")

	sensitive := tools.WithCaseInsensitivePaths(tools.WithIgnoreChecker(tools.WithWorkspacePath(context.Background(), ws), resolver), false)
	assertPass(t, write.Judge(sensitive, input))
}

// TestFileTools_Judge_AIIgnoreMutation_ThroughSymlink pins both directions of
// the link problem: a symlink whose TARGET is an .aiignore file is caught on
// the resolved path (edit_file rewrites the target), and a symlink NAMED
// .aiignore whose target lies elsewhere is caught on the spelling (write_file
// and edit_file would otherwise write the ignore rules through the link).
func TestFileTools_Judge_AIIgnoreMutation_ThroughSymlink(t *testing.T) {
	f := newAIIgnoreWorkspace(t)
	mustSymlink(t, ".aiignore", filepath.Join(f.ws, "alias_ignore"))

	// link → .aiignore: caught on the resolved path.
	for _, call := range writeJudges(t) {
		if call.name == "delete_file" || call.name == "delete_directory" {
			continue // rm semantics remove the link itself, not the target: not a mutation
		}
		assertDeny(t, call.judge(f.ctx, call.input("alias_ignore")), tools.ReasonCodeAIIgnoreMutation, ".aiignore")
	}

	// .aiignore → rules.txt: caught on the spelling, before resolution hides it.
	ws2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws2, "rules.txt"), []byte("README.md\n"), 0o644); err != nil {
		t.Fatalf("write rules.txt: %v", err)
	}
	mustSymlink(t, "rules.txt", filepath.Join(ws2, ".aiignore"))
	ctx2 := tools.WithAllowedRoots(f.ctx, []string{ws2})
	for _, call := range writeJudges(t) {
		if call.name == "delete_file" || call.name == "delete_directory" {
			continue // removing the link leaves rules.txt — the rules — intact
		}
		assertDeny(t, call.judge(ctx2, call.input(filepath.Join(ws2, ".aiignore"))), tools.ReasonCodeAIIgnoreMutation, ".aiignore")
	}
}

// TestFileTools_Judge_NoChecker_NothingDenied pins the opt-in: with no ignore
// checker attached there are no .aiignore rules, so nothing is refused — the
// paths the boundary would exclude, and even a write to .aiignore itself,
// behave exactly as before the boundary existed.
func TestFileTools_Judge_NoChecker_NothingDenied(t *testing.T) {
	f := newAIIgnoreWorkspace(t)
	ctx := tools.WithWorkspacePath(context.Background(), f.ws)
	for _, call := range readJudges(t) {
		for _, rel := range []string{"secret.txt", "vault/token.txt", "vault", ".aiignore"} {
			assertPass(t, call.judge(ctx, call.input(rel)))
		}
	}
	for _, call := range writeJudges(t) {
		for _, rel := range []string{"secret.txt", "vault/token.txt", ".aiignore", "nested/.aiignore"} {
			assertPass(t, call.judge(ctx, call.input(rel)))
		}
	}
}

// TestListDirectory_Execute_IgnoredDirectoryRefused: listing an .aiignore-
// excluded directory is refused with the same ai_ignored_path code as a
// zero-class result (the registry's judge refuses it first; the tool repeats
// the check so a direct Execute caller cannot list it either).
func TestListDirectory_Execute_IgnoredDirectoryRefused(t *testing.T) {
	f := newAIIgnoreWorkspace(t)
	tool := NewListDirectoryTool()
	for _, rel := range []string{"vault", "drafts", filepath.Join(f.ws, "vault")} {
		res, err := tool.Execute(f.ctx, mustJSON(t, map[string]any{"path": rel}))
		if err != nil {
			t.Fatalf("unexpected Go error: %v", err)
		}
		if !res.IsError || res.ErrorKind != "" {
			t.Errorf("listing %q = %+v, want a zero-class error result", rel, res)
		}
		for _, want := range []string{"ai_ignored_path", ".aiignore", filepath.Base(rel)} {
			if !strings.Contains(res.Content, want) {
				t.Errorf("refusal %q does not carry %q", res.Content, want)
			}
		}
	}
	// No checker attached: the same listing is served (pre-boundary behaviour).
	res, err := tool.Execute(tools.WithWorkspacePath(context.Background(), f.ws), mustJSON(t, map[string]any{"path": "vault"}))
	if err != nil || res.IsError || !strings.Contains(res.Content, "token.txt") {
		t.Errorf("without a checker the excluded directory must still list: res=%+v err=%v", res, err)
	}
}

// TestListDirectory_Execute_MarksAIIgnoredEntries pins D3's listing shape: a
// parent listing still shows every entry, the .aiignore-excluded ones with a
// trailing [ai-ignored] column, the rest byte-identical to before — a
// .gitignored entry is NOT marked (discovery-only), nor is the .aiignore
// file itself, nor a directory that merely CONTAINS a nested .aiignore.
func TestListDirectory_Execute_MarksAIIgnoredEntries(t *testing.T) {
	f := newAIIgnoreWorkspace(t)
	res, err := NewListDirectoryTool().Execute(f.ctx, mustJSON(t, map[string]any{"path": f.ws}))
	if err != nil {
		t.Fatalf("unexpected Go error: %v", err)
	}
	if res.IsError {
		t.Fatalf("listing failed: %+v", res)
	}
	lines := map[string]string{}
	for _, line := range strings.Split(strings.TrimRight(res.Content, "\n"), "\n") {
		name, _, _ := strings.Cut(line, "\t")
		lines[name] = line
	}
	plain := regexp.MustCompile(`^[^\t]+\t(file|dir)\t\d+$`)
	marked := regexp.MustCompile(`^[^\t]+\t(file|dir)\t\d+\t\[ai-ignored\]$`)
	for name, want := range map[string]*regexp.Regexp{
		"README.md": plain, "app.log": plain, ".aiignore": plain, ".gitignore": plain, "nested": plain,
		"secret.txt": marked, "api.key": marked, "vault": marked, "drafts": marked,
	} {
		got, ok := lines[name]
		if !ok {
			t.Errorf("entry %q missing from listing:\n%s", name, res.Content)
			continue
		}
		if !want.MatchString(got) {
			t.Errorf("line %q = %q, want shape %v", name, got, want)
		}
	}
	if strings.Contains(lines["app.log"], "ai-ignored") {
		t.Errorf("a .gitignored-only entry must not carry the marker: %q", lines["app.log"])
	}
}

// TestListDirectory_Execute_NoChecker_NoMarker: without a checker there is no
// boundary and therefore no marker — the output is byte-for-byte the
// pre-boundary three-column listing.
func TestListDirectory_Execute_NoChecker_NoMarker(t *testing.T) {
	f := newAIIgnoreWorkspace(t)
	ctx := tools.WithWorkspacePath(context.Background(), f.ws)
	res, err := NewListDirectoryTool().Execute(ctx, mustJSON(t, map[string]any{"path": f.ws}))
	if err != nil {
		t.Fatalf("unexpected Go error: %v", err)
	}
	if strings.Contains(res.Content, aiIgnoredMarker) {
		t.Errorf("marker rendered without a checker:\n%s", res.Content)
	}
	if !strings.Contains(res.Content, "secret.txt\tfile\t") {
		t.Errorf("pre-boundary listing must still show excluded entries:\n%s", res.Content)
	}
}

// fileToolRegistry registers the six structured file tools with a ConfirmFunc
// that records every call and denies, so a test can tell "reached the
// confirmation flow" from "refused outright".
func fileToolRegistry(t *testing.T) (reg *tools.ToolRegistry, confirmations *int) {
	t.Helper()
	reg = tools.NewToolRegistry()
	count := 0
	reg.SetConfirmFunc(func(_ context.Context, _ tools.ConfirmationRequest) (tools.ConfirmationResponse, error) {
		count++
		return tools.ConfirmDeny, nil
	})
	reg.Register(NewReadFileTool())
	reg.Register(NewWriteFileTool())
	reg.Register(NewEditFileTool())
	reg.Register(NewDeleteFileTool())
	reg.Register(NewCreateDirectoryTool())
	reg.Register(NewDeleteDirectoryTool())
	return reg, &count
}

// registryInputs are the end-to-end calls per tool for one target path.
func registryInputs(t *testing.T, path string) map[string]json.RawMessage {
	t.Helper()
	return map[string]json.RawMessage{
		"read_file":        mustJSON(t, map[string]any{"path": path}),
		"write_file":       mustJSON(t, map[string]any{"path": path, "content": "clobbered\n"}),
		"edit_file":        mustJSON(t, map[string]any{"path": path, "old_string": "a", "new_string": "b"}),
		"delete_file":      mustJSON(t, map[string]any{"path": path}),
		"create_directory": mustJSON(t, map[string]any{"path": path}),
		"delete_directory": mustJSON(t, map[string]any{"path": path, "recursive": true}),
	}
}

// TestRegistry_FileTools_AIIgnoredPath_PolicyIndependent is the acceptance
// criterion end to end: through the registry, every structured file tool on
// an .aiignore-excluded path returns a zero-class error result carrying
// ai_ignored_path — with no execution and no ConfirmationRequest — and the
// refusal is byte-identical under the tools' default user_confirm policy,
// under an always_allow override, and for the always_allow read tool.
func TestRegistry_FileTools_AIIgnoredPath_PolicyIndependent(t *testing.T) {
	f := newAIIgnoreWorkspace(t)
	requireExists(t, filepath.Join(f.ws, "secret.txt"))

	reg, confirmations := fileToolRegistry(t)
	inputs := registryInputs(t, filepath.Join(f.ws, "secret.txt"))
	order := []string{"read_file", "write_file", "edit_file", "delete_file", "create_directory", "delete_directory"}
	got := map[string]tools.ToolResult{}
	for _, name := range order {
		res, err := reg.Execute(f.ctx, name, inputs[name])
		if err != nil {
			t.Fatalf("%s: unexpected Go error: %v", name, err)
		}
		got[name] = res
	}
	if *confirmations != 0 {
		t.Fatalf("ConfirmFunc called %d times; a Deny must never enter the confirmation flow", *confirmations)
	}
	for _, name := range order {
		res := got[name]
		if !res.IsError || res.ErrorKind != "" {
			t.Errorf("%s: result = %+v, want a zero-class error result", name, res)
		}
		for _, want := range []string{"refused", ".aiignore", "secret.txt", "ai_ignored_path"} {
			if !strings.Contains(res.Content, want) {
				t.Errorf("%s: refusal %q does not carry %q", name, res.Content, want)
			}
		}
	}
	// The names differ per tool, so compare the refusal modulo the tool name.
	stripped := map[string]string{}
	for _, name := range order {
		stripped[name] = strings.TrimPrefix(got[name].Content, `tool "`+name+`" refused: `)
	}
	for _, name := range order[1:] {
		if stripped[name] != stripped["read_file"] {
			t.Errorf("refusal body differs between read_file and %s:\n %q\n %q", name, stripped["read_file"], stripped[name])
		}
	}
	// Nothing executed: the excluded file and tree are intact, nothing created.
	if data, err := os.ReadFile(filepath.Join(f.ws, "secret.txt")); err != nil || string(data) != "top secret\n" {
		t.Errorf("excluded file was modified: %q err=%v", data, err)
	}

	// Relax every user_confirm tool to always_allow: identical refusals.
	for _, name := range order[1:] {
		reg.SetPolicyOverride(name, tools.PolicyAlwaysAllow)
	}
	for _, name := range order[1:] {
		res, err := reg.Execute(f.ctx, name, inputs[name])
		if err != nil {
			t.Fatalf("%s (override): unexpected Go error: %v", name, err)
		}
		if res.Content != got[name].Content {
			t.Errorf("%s: refusal changed under always_allow:\n default:  %q\n override: %q", name, got[name].Content, res.Content)
		}
	}
	if *confirmations != 0 {
		t.Fatalf("ConfirmFunc called %d times under the override", *confirmations)
	}
}

// requireExists is a tiny precondition guard: the excluded file exists before the
// registry test mutates nothing.
func requireExists(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("precondition: %s must exist: %v", path, err)
	}
}

// TestRegistry_FileTools_AIIgnoreMutation: through the registry, a write,
// edit or delete whose target is .aiignore returns ai_ignore_mutation with no
// confirmation and no execution — the rules file is intact afterwards.
func TestRegistry_FileTools_AIIgnoreMutation(t *testing.T) {
	f := newAIIgnoreWorkspace(t)
	reg, confirmations := fileToolRegistry(t)
	inputs := registryInputs(t, filepath.Join(f.ws, ".aiignore"))
	for _, name := range []string{"write_file", "edit_file", "delete_file", "create_directory", "delete_directory"} {
		res, err := reg.Execute(f.ctx, name, inputs[name])
		if err != nil {
			t.Fatalf("%s: unexpected Go error: %v", name, err)
		}
		if !res.IsError || res.ErrorKind != "" || !strings.Contains(res.Content, "ai_ignore_mutation") {
			t.Errorf("%s: result = %+v, want a zero-class ai_ignore_mutation refusal", name, res)
		}
	}
	if *confirmations != 0 {
		t.Fatalf("ConfirmFunc called %d times for .aiignore mutations", *confirmations)
	}
	if _, err := os.Stat(filepath.Join(f.ws, ".aiignore")); err != nil {
		t.Fatalf(".aiignore must survive: %v", err)
	}
}

// TestRegistry_FileTools_GitignorePassesToExistingFlow: a .gitignored path
// and a write to .gitignore are NOT refused by the boundary — the read
// auto-executes, and the mutating calls reach the ordinary confirmation
// flow (the ConfirmFunc is consulted and its decision honoured).
func TestRegistry_FileTools_GitignorePassesToExistingFlow(t *testing.T) {
	f := newAIIgnoreWorkspace(t)
	reg, confirmations := fileToolRegistry(t)

	res, err := reg.Execute(f.ctx, "read_file", mustJSON(t, map[string]any{"path": filepath.Join(f.ws, "app.log")}))
	if err != nil || res.IsError || !strings.Contains(res.Content, "log") {
		t.Errorf("reading a .gitignored file must auto-execute: res=%+v err=%v", res, err)
	}

	inputs := registryInputs(t, filepath.Join(f.ws, ".gitignore"))
	for _, name := range []string{"write_file", "edit_file", "delete_file"} {
		before := *confirmations
		res, err := reg.Execute(f.ctx, name, inputs[name])
		if err != nil {
			t.Fatalf("%s: unexpected Go error: %v", name, err)
		}
		if *confirmations != before+1 {
			t.Errorf("%s on .gitignore: confirmations = %d, want %d (the ordinary flow, not a refusal)", name, *confirmations, before+1)
		}
		if !res.IsError || !strings.Contains(res.Content, "denied by user") || strings.Contains(res.Content, "ai_ignore") {
			t.Errorf("%s on .gitignore: result = %q, want the user's denial from the confirmation flow", name, res.Content)
		}
	}
	if _, err := os.Stat(filepath.Join(f.ws, ".gitignore")); err != nil {
		t.Fatalf(".gitignore must survive the denied calls: %v", err)
	}

	// With the policy relaxed, the same write to .gitignore executes.
	reg.SetPolicyOverride("write_file", tools.PolicyAlwaysAllow)
	res, err = reg.Execute(f.ctx, "write_file", inputs["write_file"])
	if err != nil || res.IsError {
		t.Errorf("write to .gitignore under always_allow must execute: res=%+v err=%v", res, err)
	}
	if data, _ := os.ReadFile(filepath.Join(f.ws, ".gitignore")); string(data) != "clobbered\n" {
		t.Errorf(".gitignore content = %q, want the written content", data)
	}
}
