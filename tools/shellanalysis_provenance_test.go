package tools

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"github.com/v0lka/flowsh/api"
	"github.com/v0lka/flowsh/engine"
)

func TestShellDigestEgressProvenance(t *testing.T) {
	direct := engine.Effect{Kind: engine.KindNetEgress, Mode: engine.ModeDirect}
	transitive := engine.Effect{Kind: engine.KindNetEgress, Mode: engine.ModeTransitive}
	read := engine.Effect{Kind: engine.KindFSRead, Mode: engine.ModeDirect}
	report := &api.Report{Lang: string(api.LangPowerShell), Effects: []engine.Effect{direct, transitive, read}}
	plain := newShellAnalysisDigest(t.Context(), t.TempDir(), "", report, nil)
	step := func(rule string) engine.WhyStep {
		return engine.WhyStep{Rule: rule, Premises: []string{"not for the digest"}, Note: "not for the digest"}
	}
	report.Why = []engine.WhyTrace{
		{Effect: direct.Key(), Because: []engine.WhyStep{step("effect.derive"), step(ShellEgressProvenanceModeled), step("ps.net.egress.future")}},
		{Effect: direct.Key(), Because: []engine.WhyStep{step(ShellEgressProvenanceMethodName), step(ShellEgressProvenanceModeled)}},
		{Effect: transitive.Key(), Because: []engine.WhyStep{step("ps.net.egress.future")}},
		{Effect: read.Key(), Because: []engine.WhyStep{step(ShellEgressProvenanceOpaqueBody)}},
		{Effect: "unmatched", Because: []engine.WhyStep{step(ShellEgressProvenanceOpaqueBody)}},
	}
	got := newShellAnalysisDigest(t.Context(), t.TempDir(), "", report, nil)
	if want := []string{ShellEgressProvenanceMethodName, ShellEgressProvenanceModeled}; !slices.Equal(got.Effects[0].Provenance, want) {
		t.Errorf("mixed direct provenance = %v, want %v", got.Effects[0].Provenance, want)
	}
	for _, effects := range [][]ShellEffectDigest{plain.Effects, got.Effects[1:]} {
		for _, effect := range effects {
			if effect.Provenance != nil {
				t.Errorf("unexpected evidence on %s/%s: %v", effect.Kind, effect.Mode, effect.Provenance)
			}
		}
	}
	marshal := func(d ShellAnalysisDigest) []byte {
		t.Helper()
		b, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if a, b := marshal(plain), marshal(got); !bytes.Equal(a, b) {
		t.Errorf("provenance changed judge wire:\n%s\n%s", a, b)
	}
	report.Lang = string(api.LangBash)
	if got := shellEgressProvenance(report); got != nil {
		t.Errorf("Bash provenance = %v", got)
	}
}

func TestPowerShellEgressProvenanceRule(t *testing.T) {
	// The v0.10.0 pin reports NetEgress with classified provenance rules.
	// The command is analyzed as text; no PowerShell or network call runs.
	input := shellCorpusInput(t, `Invoke-WebRequest -Uri https://example.invalid/`)
	analysis, err := AnalyzeShellCommandForJudge(t.Context(), "posh_exec", input)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, effect := range analysis.Digest.Effects {
		if effect.Kind != string(engine.KindNetEgress) {
			continue
		}
		found = true
		if want := []string{ShellEgressProvenanceModeled}; !slices.Equal(effect.Provenance, want) {
			t.Errorf("NetEgress provenance = %v, want %v with Flowsh v0.10.0", effect.Provenance, want)
		}
	}
	if !found {
		t.Fatal("expected PowerShell NetEgress effect")
	}
}
