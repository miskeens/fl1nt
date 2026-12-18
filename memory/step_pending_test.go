package memory

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/v0lka/fl1nt/llm"
)

// TestStep_Pending_WireEncoding pins the pending-marker contract of Step: an
// interrupted tool call's step (recorded by a cooperative pause while the call
// was in flight) serializes the marker as "pending":true and decodes back as
// pending, every ordinary step omits the key entirely, and a payload written
// before the field existed decodes as not-pending — the additive,
// wire-compatible encoding every existing checkpoint relies on.
func TestStep_Pending_WireEncoding(t *testing.T) {
	pending := Step{
		Thought: "delegate the refactor",
		Action:  llm.ToolCall{ID: "call_1", Name: "delegate", Input: json.RawMessage(`{"tasks":[]}`)},
		Pending: true,
	}
	raw, err := json.Marshal(pending)
	if err != nil {
		t.Fatalf("marshal pending step: %v", err)
	}
	if !strings.Contains(string(raw), `"pending":true`) {
		t.Fatalf("a pending step must serialize the marker, got %s", raw)
	}

	var back Step
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatalf("unmarshal pending step: %v", err)
	}
	if !back.Pending {
		t.Fatalf("the marker must round-trip, got Pending=false from %s", raw)
	}
	if back.Observation != "" {
		t.Fatalf("a pending step carries no observation until the resume path substitutes one, got %q", back.Observation)
	}

	ordinary := Step{
		Thought:     "read the file",
		Action:      llm.ToolCall{ID: "call_2", Name: "read_file"},
		Observation: "file content",
	}
	raw, err = json.Marshal(ordinary)
	if err != nil {
		t.Fatalf("marshal ordinary step: %v", err)
	}
	if strings.Contains(string(raw), `"pending"`) {
		t.Fatalf("an ordinary step must omit the pending key (omitempty), got %s", raw)
	}
	var decoded Step
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal ordinary step: %v", err)
	}
	if decoded.Pending {
		t.Fatalf("an ordinary step must decode as not-pending, got Pending=true from %s", raw)
	}

	// A checkpoint written before the field existed carries no key at all.
	var legacy Step
	if err := json.Unmarshal([]byte(`{"thought":"t","action":{"id":"c","name":"read_file"},"observation":"ok"}`), &legacy); err != nil {
		t.Fatalf("unmarshal legacy step: %v", err)
	}
	if legacy.Pending {
		t.Fatal("a legacy payload without the pending key must decode as not-pending")
	}
}
