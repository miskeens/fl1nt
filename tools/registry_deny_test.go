package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// denyOutcome is the judge verdict these tests revolve around: a flat refusal
// carrying the .aiignore access-boundary code and a reason naming the path.
func denyOutcome() JudgeOutcome {
	return JudgeOutcome{
		Deny:       true,
		Reason:     "path is excluded by an .aiignore rule (agent access boundary): /ws/secret.txt",
		Severity:   JudgeSeverityHard,
		ReasonCode: ReasonCodeAIIgnoredPath,
	}
}

// newDenyJudger builds an always-allow judger mock whose Judge returns the
// given outcome, counting its calls, with an execution counter.
func newDenyJudger(name string, policy ToolPolicy, outcome JudgeOutcome) (tool *judgerMockTool, executions, judgeCalls *int) {
	base := newMockToolWithPolicy(name, "judged tool", policy)
	execCount, judgeCount := 0, 0
	base.execFn = func(_ context.Context, _ json.RawMessage) (ToolResult, error) {
		execCount++
		return ToolResult{Content: "done"}, nil
	}
	tool = &judgerMockTool{mockTool: base, judgeFn: func(_ context.Context, _ json.RawMessage) JudgeOutcome {
		judgeCount++
		return outcome
	}}
	return tool, &execCount, &judgeCount
}

// TestExecute_JudgeDeny_RefusedWithoutConfirmation pins the core contract: a
// Deny outcome is a flat refusal — a zero-class error result naming the
// reason and the typed code — under every policy a host can select for the
// tool, with no confirmation request, no execution and no Go error. The
// three policies (always-allow, user-confirm with a ConfirmFunc configured,
// and user-confirm relaxed to always-allow by override) must produce the
// byte-identical refusal: the boundary is policy-independent.
func TestExecute_JudgeDeny_RefusedWithoutConfirmation(t *testing.T) {
	ctx := context.Background()
	input := json.RawMessage(`{"path":"/ws/secret.txt"}`)

	reg := NewToolRegistry()
	allow, allowExec, _ := newDenyJudger("denied", PolicyAlwaysAllow, denyOutcome())
	confirmCalls := 0
	reg.SetConfirmFunc(func(_ context.Context, _ ConfirmationRequest) (ConfirmationResponse, error) {
		confirmCalls++
		return ConfirmAllowOnce, nil
	})
	reg.Register(allow)
	resAllow, err := reg.Execute(ctx, "denied", input)
	if err != nil {
		t.Fatalf("unexpected Go error: %v", err)
	}
	if *allowExec != 0 {
		t.Fatal("tool must NOT execute on a Deny")
	}
	if confirmCalls != 0 {
		t.Fatalf("ConfirmFunc called %d times; a Deny must never enter the confirmation flow", confirmCalls)
	}
	if !resAllow.IsError {
		t.Fatal("expected IsError=true for a judge refusal")
	}
	if resAllow.ErrorKind != "" {
		t.Errorf("ErrorKind = %q, want the zero class (a policy refusal is not an invalid call)", resAllow.ErrorKind)
	}
	for _, want := range []string{"refused", "/ws/secret.txt", ".aiignore", "ai_ignored_path"} {
		if !strings.Contains(resAllow.Content, want) {
			t.Errorf("refusal %q does not carry %q", resAllow.Content, want)
		}
	}

	// user_confirm, ConfirmFunc configured: the user is never asked.
	reg2 := NewToolRegistry()
	confirm, confirmExec, _ := newDenyJudger("denied", PolicyUserConfirm, denyOutcome())
	confirmCalls = 0
	reg2.SetConfirmFunc(func(_ context.Context, _ ConfirmationRequest) (ConfirmationResponse, error) {
		confirmCalls++
		return ConfirmAllowOnce, nil
	})
	reg2.Register(confirm)
	resConfirm, err := reg2.Execute(ctx, "denied", input)
	if err != nil {
		t.Fatalf("unexpected Go error: %v", err)
	}
	if *confirmExec != 0 || confirmCalls != 0 {
		t.Fatalf("under user_confirm: executions=%d confirmations=%d, want 0/0", *confirmExec, confirmCalls)
	}
	if resConfirm.Content != resAllow.Content {
		t.Errorf("refusal differs by policy:\n allow:    %q\n confirm: %q", resAllow.Content, resConfirm.Content)
	}

	// user_confirm with NO ConfirmFunc: the fail-closed "no ConfirmFunc"
	// message must not preempt the judge's own, more specific refusal.
	reg3 := NewToolRegistry()
	noFunc, noFuncExec, _ := newDenyJudger("denied", PolicyUserConfirm, denyOutcome())
	reg3.Register(noFunc)
	resNoFunc, err := reg3.Execute(ctx, "denied", input)
	if err != nil {
		t.Fatalf("unexpected Go error: %v", err)
	}
	if *noFuncExec != 0 {
		t.Fatal("tool must NOT execute on a Deny without a ConfirmFunc")
	}
	if strings.Contains(resNoFunc.Content, "no ConfirmFunc is configured") {
		t.Errorf("the policy fail-closed message preempted the judge refusal: %q", resNoFunc.Content)
	}
	if resNoFunc.Content != resAllow.Content {
		t.Errorf("refusal without ConfirmFunc differs:\n allow:   %q\n nofunc:  %q", resAllow.Content, resNoFunc.Content)
	}

	// A host override relaxing the policy cannot lift the refusal either.
	reg4 := NewToolRegistry()
	override, overrideExec, _ := newDenyJudger("denied", PolicyUserConfirm, denyOutcome())
	reg4.Register(override)
	reg4.SetPolicyOverride("denied", PolicyAlwaysAllow)
	resOverride, err := reg4.Execute(ctx, "denied", input)
	if err != nil {
		t.Fatalf("unexpected Go error: %v", err)
	}
	if *overrideExec != 0 {
		t.Fatal("tool must NOT execute on a Deny under a relaxing override")
	}
	if resOverride.Content != resAllow.Content {
		t.Errorf("refusal under override differs:\n allow:    %q\n override: %q", resAllow.Content, resOverride.Content)
	}
}

// TestExecute_JudgeDeny_AlwaysDeny_PolicyWinsAndJudgeNotConsulted pins the
// one policy under which the judge is skipped: an always-deny tool is already
// refused by policy with its own message, and Judge — which may do real work
// (a DNS lookup for SSRF) — is not run for a call that can never execute.
func TestExecute_JudgeDeny_AlwaysDeny_PolicyWinsAndJudgeNotConsulted(t *testing.T) {
	reg := NewToolRegistry()
	tool, executions, judgeCalls := newDenyJudger("deny_policy", PolicyAlwaysDeny, denyOutcome())
	reg.Register(tool)
	res, err := reg.Execute(context.Background(), "deny_policy", nil)
	if err != nil {
		t.Fatalf("unexpected Go error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Content, "blocked by security policy") {
		t.Errorf("always-deny result = %+v, want the policy-block message", res)
	}
	if *executions != 0 {
		t.Fatal("tool must NOT execute under always-deny")
	}
	if *judgeCalls != 0 {
		t.Errorf("Judge called %d times under always-deny, want 0", *judgeCalls)
	}
}

// TestExecute_JudgeCalledOnce_NonDenyOutcome pins that the pre-policy judge
// call is the ONLY call: the always-allow escalation path reuses its outcome
// instead of judging again, and a user-confirm tool — whose judge now runs
// for the Deny check — also sees exactly one call while its confirmation
// flow stays as before (zero-reason hard gate, no judge reasoning threaded).
func TestExecute_JudgeCalledOnce_NonDenyOutcome(t *testing.T) {
	escalate := JudgeOutcome{Reason: "outside the roots", Severity: JudgeSeveritySoft, ReasonCode: ReasonCodeOutsideSessionRoots}

	reg := NewToolRegistry()
	tool, executions, judgeCalls := newDenyJudger("escalate", PolicyAlwaysAllow, escalate)
	var gotReq ConfirmationRequest
	reg.SetConfirmFunc(func(_ context.Context, req ConfirmationRequest) (ConfirmationResponse, error) {
		gotReq = req
		return ConfirmAllowOnce, nil
	})
	reg.Register(tool)
	res, err := reg.Execute(context.Background(), "escalate", nil)
	if err != nil {
		t.Fatalf("unexpected Go error: %v", err)
	}
	if *judgeCalls != 1 {
		t.Errorf("Judge called %d times on the always-allow escalation path, want exactly 1", *judgeCalls)
	}
	if *executions != 1 || res.IsError {
		t.Fatalf("confirmed escalation must execute exactly once: executions=%d res=%+v", *executions, res)
	}
	if gotReq.JudgeReasoning != escalate.Reason || gotReq.JudgeSeverity != JudgeSeveritySoft || gotReq.JudgeReasonCode != ReasonCodeOutsideSessionRoots {
		t.Errorf("confirmation request lost the judge outcome: %+v", gotReq)
	}

	reg2 := NewToolRegistry()
	tool2, executions2, judgeCalls2 := newDenyJudger("escalate_confirm", PolicyUserConfirm, escalate)
	gotReq = ConfirmationRequest{}
	reg2.SetConfirmFunc(func(_ context.Context, req ConfirmationRequest) (ConfirmationResponse, error) {
		gotReq = req
		return ConfirmAllowOnce, nil
	})
	reg2.Register(tool2)
	if _, err := reg2.Execute(context.Background(), "escalate_confirm", nil); err != nil {
		t.Fatalf("unexpected Go error: %v", err)
	}
	if *judgeCalls2 != 1 {
		t.Errorf("Judge called %d times under user_confirm, want exactly 1", *judgeCalls2)
	}
	if *executions2 != 1 {
		t.Errorf("executions = %d, want 1", *executions2)
	}
	// The user-confirm gate is unchanged by the judge's non-deny verdict: a
	// plain hard gate with no judge reasoning threaded (as before this change).
	if gotReq.JudgeReasoning != "" || gotReq.JudgeSeverity != JudgeSeverityHard || gotReq.JudgeReasonCode != "" {
		t.Errorf("user_confirm gate changed shape: %+v", gotReq)
	}
}

// TestExecute_JudgeDeny_EmptyReason_FailClosed pins that a Deny is honoured
// even when the judge forgot the prose: the call is still refused, with a
// generic reason, and the code (when present) still reaches the result.
func TestExecute_JudgeDeny_EmptyReason_FailClosed(t *testing.T) {
	for _, tc := range []struct {
		name     string
		outcome  JudgeOutcome
		wantCode bool
	}{
		{"no reason, code set", JudgeOutcome{Deny: true, ReasonCode: ReasonCodeAIIgnoreMutation}, true},
		{"no reason, no code", JudgeOutcome{Deny: true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := NewToolRegistry()
			tool, executions, _ := newDenyJudger("deny_bare", PolicyAlwaysAllow, tc.outcome)
			reg.Register(tool)
			res, err := reg.Execute(context.Background(), "deny_bare", nil)
			if err != nil {
				t.Fatalf("unexpected Go error: %v", err)
			}
			if *executions != 0 {
				t.Fatal("tool must NOT execute on a Deny without a reason")
			}
			if !res.IsError || res.ErrorKind != "" {
				t.Fatalf("result = %+v, want a zero-class error", res)
			}
			if !strings.Contains(res.Content, "refused by the tool's safety judge") {
				t.Errorf("generic reason missing: %q", res.Content)
			}
			if hasCode := strings.Contains(res.Content, string(ReasonCodeAIIgnoreMutation)); hasCode != tc.wantCode {
				t.Errorf("code presence = %v, want %v: %q", hasCode, tc.wantCode, res.Content)
			}
		})
	}
}

// TestExecute_JudgeDeny_SystemGroupToolWithoutJudger_Unaffected documents that
// the refusal is a JUDGE contract, not a group policy: a system-group tool
// that does not implement ToolJudger is judged by nobody and executes under
// its own policy exactly as before — the registry never keys off the group.
func TestExecute_JudgeDeny_SystemGroupToolWithoutJudger_Unaffected(t *testing.T) {
	reg := NewToolRegistry()
	tool := newMockToolWithPolicy("system_tool", "host-trusted infra tool", PolicyAlwaysAllow)
	tool.ToolGroup = GroupSystem
	executions := 0
	tool.execFn = func(_ context.Context, _ json.RawMessage) (ToolResult, error) {
		executions++
		return ToolResult{Content: "ok"}, nil
	}
	reg.Register(tool)
	res, err := reg.Execute(context.Background(), "system_tool", nil)
	if err != nil {
		t.Fatalf("unexpected Go error: %v", err)
	}
	if res.IsError || executions != 1 {
		t.Fatalf("system-group tool without a judger must execute as before: executions=%d res=%+v", executions, res)
	}
}

// TestJudgeDenyResult pins the rendering of a refusal: the zero class, the
// tool name, the judge's reason and the bracketed typed code; an empty reason
// falls back to generic prose and an empty code omits the bracket.
func TestJudgeDenyResult(t *testing.T) {
	full := judgeDenyResult("read_file", denyOutcome())
	if full.ErrorKind != "" || !full.IsError {
		t.Errorf("full refusal = %+v, want IsError with the zero ErrorKind", full)
	}
	want := `tool "read_file" refused: path is excluded by an .aiignore rule (agent access boundary): /ws/secret.txt [ai_ignored_path]`
	if full.Content != want {
		t.Errorf("content = %q, want %q", full.Content, want)
	}

	bare := judgeDenyResult("read_file", JudgeOutcome{Deny: true})
	if bare.ErrorKind != "" {
		t.Errorf("bare refusal ErrorKind = %q, want zero", bare.ErrorKind)
	}
	if bare.Content != `tool "read_file" refused: refused by the tool's safety judge` {
		t.Errorf("bare content = %q", bare.Content)
	}

	uncoded := judgeDenyResult("t", JudgeOutcome{Deny: true, Reason: "r"})
	if strings.Contains(uncoded.Content, "[") {
		t.Errorf("an empty code must not render a bracket: %q", uncoded.Content)
	}
}
