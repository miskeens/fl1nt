package memory

import (
	"context"

	"github.com/v0lka/fl1nt/llm"
)

// Step — single iteration of the ReAct loop.
type Step struct {
	Thought          string `json:"thought"`
	ReasoningContent string `json:"reasoning_content,omitempty"` // chain-of-thought from reasoning models (DeepSeek)
	// ReasoningItems carries reasoning output items from the OpenAI Responses API.
	// Each item has an ID required for round-tripping to the API to maintain the
	// reasoning chain across ReAct iterations. Populated only by the Responses API
	// provider; mirrors llm.Message.ReasoningItems so it survives the Step boundary.
	ReasoningItems []llm.ReasoningItem `json:"reasoning_items,omitempty"`
	// ThinkingBlocks carries the Anthropic extended-thinking blocks
	// (thinking + redacted_thinking, with their signatures) the provider
	// returned for this step. Mirrors llm.Message.ThinkingBlocks so they
	// survive the Step boundary: the Anthropic Messages API rejects a
	// thinking-enabled continuation whose assistant turns lack their original
	// thinking blocks, so these must round-trip through BuildPrompt back onto
	// the wire byte-for-byte (the signature covers the exact thinking text).
	ThinkingBlocks []llm.ThinkingBlock `json:"thinking_blocks,omitempty"`
	// Action is the tool call requested by the model in this step.
	Action llm.ToolCall `json:"action"`
	// Observation is the tool result (possibly truncated) fed back to the model.
	Observation string `json:"observation"`
	// Pending marks the step as an INTERRUPTED tool call recorded by a
	// cooperative pause while the call was in flight: the model's thought,
	// reasoning and the action were received and are preserved, but the call
	// has no observation yet (Observation is empty). The host's resume path
	// substitutes one before the trajectory is seeded into a ContextWindow or
	// persisted — a consumer that rebuilds a prompt must never render a
	// Pending step as a completed assistant+tool pair without substituting the
	// observation. False for every ordinary step. Additive and wire-compatible:
	// a step serialized without the field decodes as not-pending, so every
	// existing checkpoint loads unchanged.
	Pending bool `json:"pending,omitempty"`
	// IsError is true when the tool execution returned an error result
	// (ToolResult.IsError). Used by the mutation gate to avoid counting failed
	// mutating tools (e.g. a write_file that errored) as successful mutations.
	IsError bool `json:"is_error,omitempty"`
	// ErrorKind classifies the error when IsError is true, carrying the typed
	// class of the ToolResult the step was built from (tools.ToolErrorInvalidCall
	// for a malformed call — schema/parse/lookup rejection; execution for a
	// tool that ran and failed or an executor-synthesised error) so hosts can
	// tell a fix-your-arguments failure from a genuine execution failure
	// without parsing Observation. "" when the step is not an error or the
	// producing result was unclassified (ErrorResult keeps the zero kind).
	ErrorKind  ToolErrorKind `json:"error_kind,omitempty"`
	TokensUsed int           `json:"tokens_used"`
	// UserNudge is an optional user message injected into the context (e.g., step limit nudges).
	// When set, this is added as a user message after the step's normal messages.
	UserNudge string `json:"user_nudge,omitempty"`
	// ResponseGroup links steps from the same LLM response when multiple tool calls were returned.
	// Steps with the same non-zero ResponseGroup value came from one response and should be
	// rendered as one assistant message with multiple tool_calls in BuildPrompt().
	// Zero means standalone step (single tool call).
	ResponseGroup int64 `json:"response_group,omitempty"`
	// IsUntrusted indicates the Observation came from an untrusted external source
	// (web, MCP, filesystem) and should be wrapped in <untrusted-content> tags
	// before entering the LLM context as a prompt injection defense.
	IsUntrusted bool `json:"is_untrusted,omitempty"`
	// CacheHash holds the short (abbreviated) hash of the full (pre-truncation)
	// tool result stored in ToolResultCache — a git-style prefix of the SHA256,
	// unique within the session. Empty for non-cacheable tools or when the cache
	// is disabled. Used by ContextWindow to replace old tool results with a
	// cache reference (regular history mutation), reducing O(n²) replay cost.
	CacheHash string `json:"cache_hash,omitempty"`
	// Images carries the visual content blocks (screenshots, rendered
	// previews) the tool returned in this step's result (mirrors
	// tools.ToolResult.Images). They ride the tool-role message built by
	// memory.ContextWindow (as Message.ContentBlocks) while the step's live
	// observation is rendered; when history mutation or pruning replaces the
	// content, the images are dropped and a
	// "[image evicted — re-call <tool>]" note is appended instead (images
	// are not in the textual ToolResultCache). Compaction flattens them to
	// "[image attached]". Empty for text-only results — the zero value
	// preserves the legacy behavior byte-for-byte.
	Images []llm.ContentBlock `json:"images,omitempty"`
	// MutationEpoch records the ContextWindow history-mutation epoch the step
	// was created in. The window bumps its epoch counter whenever a history
	// rewrite invalidates the request prefix (tool-result eviction or output
	// pruning crossing a new boundary, or compaction freezing the prefix), and
	// BuildPrompt renders ThinkingBlocks only for steps whose epoch matches
	// the current one: an Anthropic thinking block's signature is bound to the
	// exact prefix it was generated against, so replaying it over a mutated
	// prefix is rejected by the API (or silently dropped). Steps created after
	// the mutation keep carrying (valid) blocks; steps created before it stop
	// — the "strip the thinking blocks from the edited turn on" contract.
	// Stamped by the ContextWindow on AddStep/SeedSteps; hosts that rebuild
	// history from their own persistence leave the zero value, which renders
	// blocks against a fresh window's epoch 0 (faithful rebuilds keep them
	// valid).
	MutationEpoch int `json:"mutation_epoch,omitempty"`
}

// FillCheck represents the result of a context window fill check.
type FillCheck struct {
	Percent float64
	Status  string // "ok", "compact", "warning", "emergency", "reject"
	Used    int
	Max     int
}

// CompactionStrategy defines an algorithm for compressing step history.
type CompactionStrategy interface {
	Compact(ctx context.Context, steps []Step, budgetTokens int) []llm.Message
}

// CompactionResult holds before/after fill percentages from a compaction operation.
type CompactionResult struct {
	BeforePercent float64
	AfterPercent  float64
}

// VulnerableOutput describes a tool output that will be pruned on the next pruning cycle.
type VulnerableOutput struct {
	ToolName  string // name of the tool that produced the output
	InputHint string // human-readable summary of tool input (file path, pattern, etc.)
}
