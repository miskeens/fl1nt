package llm

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestToolResultErrorIsIgnoredByOtherProviders(t *testing.T) {
	provider, err := NewOpenAIProvider(OpenAIProviderConfig{APIKey: "test-key"})
	if err != nil {
		t.Fatalf("NewOpenAIProvider: %v", err)
	}

	for _, protocol := range []string{"chat", "responses", "google"} {
		t.Run(protocol, func(t *testing.T) {
			marshal := func(isError bool) []byte {
				msg := Message{Role: "tool", Content: "result", ToolCallID: "call-1", ToolResultIsError: isError}
				var value any
				switch protocol {
				case "chat":
					value = provider.buildChatParams(ChatRequest{Model: "gpt-4o", Messages: []Message{msg}}, nil)
				case "responses":
					value = convertToResponsesInput([]Message{msg}, nil, nil, false)
				case "google":
					value = buildGoogleRequest(ChatRequest{Model: "gemini-1.5-pro", Messages: []Message{msg}}, nil)
				}
				data, err := json.Marshal(value)
				if err != nil {
					t.Fatalf("marshal %s request: %v", protocol, err)
				}
				return data
			}

			if want, got := marshal(false), marshal(true); !bytes.Equal(want, got) {
				t.Fatalf("ToolResultIsError changed %s request:\nwithout: %s\nwith:    %s", protocol, want, got)
			}
		})
	}
}
