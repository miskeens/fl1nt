//go:build !windows

package builtins

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/v0lka/fl1nt/ignore"
	"github.com/v0lka/fl1nt/tools"
)

// bash_exec and the .aiignore access boundary (criterion C11): the host
// attaches an IgnoreChecker, pre-computes the analysis from that same context
// and the Judge returns the engine's Deny verbatim; through the registry the
// refusal is policy-independent and never enters the confirmation flow.

// shellAIIgnoreWorkspace is a workspace carrying an .aiignore ACCESS boundary
// and a .gitignore DISCOVERY layer, with a real ignore resolver wired through
// tools.WithIgnoreChecker:
//
//	.aiignore        .env, vault/
//	.gitignore       *.log
//	.env             ai-ignored by name
//	.env.example     not listed
//	vault/token.txt  ai-ignored through the excluded directory
//	app.log          git-ignored ONLY — never an access concern
type shellAIIgnoreWorkspace struct {
	ws  string
	ctx context.Context
}

func newShellAIIgnoreWorkspace(t *testing.T) shellAIIgnoreWorkspace {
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
	write(".aiignore", ".env\nvault/\n")
	write(".gitignore", "*.log\n")
	write(".env", "SECRET=1\n")
	write(".env.example", "SECRET=\n")
	write("README.md", "read me\n")
	write("vault/token.txt", "tok\n")
	write("app.log", "log\n")

	resolver, err := ignore.NewResolver(ws)
	if err != nil {
		t.Fatalf("ignore.NewResolver: %v", err)
	}
	ctx := tools.WithIgnoreChecker(tools.WithWorkspacePath(context.Background(), ws), resolver)
	return shellAIIgnoreWorkspace{ws: ws, ctx: ctx}
}

// shellAIIgnoreInput builds the bash_exec input for a command run from the
// workspace root itself.
func (f shellAIIgnoreWorkspace) input(t *testing.T, command string) []byte {
	t.Helper()
	return mustJSON(t, map[string]string{"command": command, "working_directory": f.ws})
}

// judgeC11 plays the host for one command: pre-compute the analysis from the
// workspace context and let the tool's Judge read it back.
func judgeC11(t *testing.T, f shellAIIgnoreWorkspace, tool *BashExecTool, command string) tools.JudgeOutcome {
	t.Helper()
	input := f.input(t, command)
	return tool.Judge(attachShellAnalysis(f.ctx, t, input), input)
}

// assertShellDeny pins the Judge-level Deny: not an escalation, the typed
// code, hard severity, and prose naming the refused path.
func assertShellDeny(t *testing.T, outcome tools.JudgeOutcome, code tools.JudgeReasonCode, path string) {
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
	if !strings.Contains(outcome.Reason, path) {
		t.Errorf("reason %q does not name the refused path %q", outcome.Reason, path)
	}
}

// TestBashExecTool_Judge_C11_AIIgnoredReadDenied covers the read side and its
// limits through the real judge pipeline: an .aiignore-excluded operand is a
// Deny (ai_ignored_path) whatever read shape names it; an unlisted sibling
// is an explicit allow; a ⊤ target (cat $F) stays the C6 escalation with no
// Deny; make fires nothing.
func TestBashExecTool_Judge_C11_AIIgnoredReadDenied(t *testing.T) {
	f := newShellAIIgnoreWorkspace(t)
	tool := mustNewBashExecTool(t, nil)

	for _, command := range []string{"cat .env", "cat ./.env", "cat .env | grep SECRET", "cat < .env", "cp .env /tmp/x", "cat " + filepath.Join(f.ws, ".env")} {
		t.Run(command, func(t *testing.T) {
			assertShellDeny(t, judgeC11(t, f, tool, command), tools.ReasonCodeAIIgnoredPath, filepath.Join(f.ws, ".env"))
		})
	}
	t.Run("excluded directory", func(t *testing.T) {
		assertShellDeny(t, judgeC11(t, f, tool, "ls vault"), tools.ReasonCodeAIIgnoredPath, filepath.Join(f.ws, "vault"))
		assertShellDeny(t, judgeC11(t, f, tool, "cat vault/token.txt"), tools.ReasonCodeAIIgnoredPath, filepath.Join(f.ws, "vault"))
	})
	t.Run("unlisted sibling", func(t *testing.T) {
		for _, command := range []string{"cat .env.example", "cat README.md", "cat app.log", "cat .aiignore"} {
			got := judgeC11(t, f, tool, command)
			if !got.Allow || got.Deny {
				t.Errorf("%s: outcome = %+v, want an explicit allow", command, got)
			}
		}
	})
	t.Run("top target stays C6", func(t *testing.T) {
		got := judgeC11(t, f, tool, "cat $F")
		if got.Allow || got.Deny {
			t.Fatalf("cat $F: outcome = %+v, want the C6 escalation and no Deny", got)
		}
		if got.ReasonCode != tools.ReasonCodeCommandUnboundedAnalysis {
			t.Errorf("cat $F: reason code = %q, want %q", got.ReasonCode, tools.ReasonCodeCommandUnboundedAnalysis)
		}
	})
	t.Run("make", func(t *testing.T) {
		if got := judgeC11(t, f, tool, "make"); !got.Allow || got.Deny {
			t.Errorf("make: outcome = %+v, want an explicit allow", got)
		}
	})
}

// TestBashExecTool_Judge_C11_AIIgnoreMutationDenied covers the write side:
// every shell spelling that lands a write or metadata effect on an .aiignore
// file is a Deny (ai_ignore_mutation); .gitignore is never an access rule.
func TestBashExecTool_Judge_C11_AIIgnoreMutationDenied(t *testing.T) {
	f := newShellAIIgnoreWorkspace(t)
	tool := mustNewBashExecTool(t, nil)
	for _, command := range []string{"echo x > .aiignore", "echo x >> .aiignore", "rm .aiignore", "mv foo .aiignore", "mv .aiignore .gitignore", "chmod +x .aiignore", "touch .aiignore"} {
		t.Run(command, func(t *testing.T) {
			assertShellDeny(t, judgeC11(t, f, tool, command), tools.ReasonCodeAIIgnoreMutation, filepath.Join(f.ws, ".aiignore"))
		})
	}
	for _, command := range []string{"echo x > .gitignore", "rm .gitignore", "echo x > .env.example"} {
		t.Run("pass "+command, func(t *testing.T) {
			got := judgeC11(t, f, tool, command)
			if !got.Allow || got.Deny {
				t.Errorf("%s: outcome = %+v, want an explicit allow", command, got)
			}
		})
	}
}

// TestBashExecTool_Judge_C11_NoCheckerNoBoundary: without an IgnoreChecker
// attached there is no boundary — the same commands are explicit allows.
func TestBashExecTool_Judge_C11_NoCheckerNoBoundary(t *testing.T) {
	f := newShellAIIgnoreWorkspace(t)
	f.ctx = tools.WithWorkspacePath(context.Background(), f.ws)
	tool := mustNewBashExecTool(t, nil)
	for _, command := range []string{"cat .env", "echo x > .aiignore", "rm .aiignore"} {
		got := judgeC11(t, f, tool, command)
		if !got.Allow || got.Deny {
			t.Errorf("%s: outcome = %+v, want an explicit allow without a checker", command, got)
		}
	}
}

// TestRegistry_BashExec_C11_PolicyIndependent is the acceptance criterion end
// to end: through the registry, a bash_exec call that reads an .aiignore-excluded
// path or mutates an .aiignore file returns a zero-class error result carrying
// the typed code — with no execution and no ConfirmationRequest — identically
// under the tool's default user_confirm policy and under an always_allow
// override.
func TestRegistry_BashExec_C11_PolicyIndependent(t *testing.T) {
	f := newShellAIIgnoreWorkspace(t)
	reg := tools.NewToolRegistry()
	confirmations := 0
	reg.SetConfirmFunc(func(_ context.Context, _ tools.ConfirmationRequest) (tools.ConfirmationResponse, error) {
		confirmations++
		return tools.ConfirmDeny, nil
	})
	reg.Register(mustNewBashExecTool(t, nil))

	cases := []struct {
		name, command, code string
	}{
		{"excluded read", "cat .env && touch pwned", "ai_ignored_path"},
		{"aiignore mutation", "echo x > .aiignore", "ai_ignore_mutation"},
	}
	run := func(policy string) {
		t.Helper()
		for _, tc := range cases {
			input := f.input(t, tc.command)
			ctx := attachShellAnalysis(f.ctx, t, input)
			res, err := reg.Execute(ctx, "bash_exec", input)
			if err != nil {
				t.Fatalf("%s (%s): unexpected Go error: %v", tc.name, policy, err)
			}
			if !res.IsError || res.ErrorKind != "" {
				t.Errorf("%s (%s): result = %+v, want a zero-class error result", tc.name, policy, res)
			}
			for _, want := range []string{"refused", ".aiignore", tc.code} {
				if !strings.Contains(res.Content, want) {
					t.Errorf("%s (%s): refusal %q does not carry %q", tc.name, policy, res.Content, want)
				}
			}
		}
		if confirmations != 0 {
			t.Fatalf("%s: ConfirmFunc called %d times; a Deny must never enter the confirmation flow", policy, confirmations)
		}
		if _, err := os.Stat(filepath.Join(f.ws, "pwned")); !os.IsNotExist(err) {
			t.Errorf("%s: the refused command executed (pwned marker stat err = %v)", policy, err)
		}
		if data, err := os.ReadFile(filepath.Join(f.ws, ".env")); err != nil || string(data) != "SECRET=1\n" {
			t.Errorf("%s: excluded file was modified: %q err=%v", policy, data, err)
		}
		if data, err := os.ReadFile(filepath.Join(f.ws, ".aiignore")); err != nil || string(data) != ".env\nvault/\n" {
			t.Errorf("%s: .aiignore was modified: %q err=%v", policy, data, err)
		}
	}

	run("user_confirm")
	reg.SetPolicyOverride("bash_exec", tools.PolicyAlwaysAllow)
	run("always_allow")
}

// TestBashExecTool_Judge_C11_DenyOutranksBlocklist pins the Judge's ordering:
// the analysis runs before the blocklist, so a listed command that also reads
// an excluded path is a Deny (refused, never confirmable), while the same
// blocklist still escalates a clean command as command_blacklist.
func TestBashExecTool_Judge_C11_DenyOutranksBlocklist(t *testing.T) {
	f := newShellAIIgnoreWorkspace(t)
	tool := mustNewBashExecTool(t, []string{`^cat `})

	excluded := f.input(t, "cat .env")
	outcome := tool.Judge(attachShellAnalysis(f.ctx, t, excluded), excluded)
	if !outcome.Deny || outcome.ReasonCode != tools.ReasonCodeAIIgnoredPath {
		t.Fatalf("listed + excluded read: Judge = %+v, want a Deny carrying ai_ignored_path", outcome)
	}

	clean := f.input(t, "cat .env.example")
	outcome = tool.Judge(attachShellAnalysis(f.ctx, t, clean), clean)
	if outcome.Deny || outcome.ReasonCode != tools.ReasonCodeCommandBlacklist || outcome.Severity != tools.JudgeSeverityHard {
		t.Fatalf("listed clean read: Judge = %+v, want the command_blacklist escalation", outcome)
	}
}
