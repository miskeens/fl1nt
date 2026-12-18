package llm_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/v0lka/fl1nt/llm"
	"github.com/v0lka/fl1nt/memory"
)

func TestToolErrorFlowsFromHistoryToAnthropicWire(t *testing.T) {
	var request struct {
		Messages []struct {
			Content []map[string]any `json:"content"`
		} `json:"messages"`
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/messages" {
			t.Errorf("request = %s %s, want POST /v1/messages", r.Method, r.URL.Path)
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"msg_1","type":"message","role":"assistant","model":"claude-3-5-sonnet-latest","content":[{"type":"text","text":"acknowledged"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`))
	}))
	defer server.Close()

	counter := llm.NewSimpleTokenCounter()
	tracker := llm.NewContextTokenTracker(counter)
	window := memory.NewContextWindow(memory.ContextWindowConfig{
		SystemPrompt: "You are a test assistant.",
		ModelMeta:    llm.ModelMetadata{ContextWindow: 128000, OutputLimit: 4096, TokenizerType: "approximate"},
		Tracker:      tracker,
	})
	window.SetTask("Write a file")
	window.AddStep(memory.Step{
		Thought: "I will try to write the file.",
		Action: llm.ToolCall{
			ID:    "toolu_1",
			Name:  "file_write",
			Input: json.RawMessage(`{"path":"out.txt"}`),
		},
		Observation: "permission denied",
		IsError:     true,
	})

	provider, err := llm.NewAnthropicProvider(llm.AnthropicProviderConfig{APIKey: "test-key", BaseURL: server.URL})
	if err != nil {
		t.Fatalf("NewAnthropicProvider: %v", err)
	}
	_, err = provider.ChatCompletion(context.Background(), llm.ChatRequest{
		Model:     "claude-3-5-sonnet-latest",
		Messages:  window.BuildPrompt(),
		MaxTokens: 16,
	})
	if err != nil {
		t.Fatalf("ChatCompletion: %v", err)
	}

	for _, message := range request.Messages {
		for _, block := range message.Content {
			if block["type"] == "tool_result" {
				if block["is_error"] != true {
					t.Fatalf("tool_result is_error = %v, want true", block["is_error"])
				}
				return
			}
		}
	}
	t.Fatal("Anthropic request did not contain a tool_result block")
}
