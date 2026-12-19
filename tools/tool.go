// Package tools provides the tool layer shared by agent engines and hosts:
// the Tool interface, ToolResult, BaseTool, capability groups (see specs/domains/tool-system/README.md),
// cache modes, the tool-name taxonomy, the registry with its policy and
// confirmation funnel, input validation (Gate 1), the symlink gate, file
// coherence, the flowsh-backed shell analysis (criteria C1–C11) and shell
// invocation plumbing, the built-in tool catalog, and the MCP gateway
// (Gate 2b source-tag). The LLM-backed judge implementation is host material
// (session-pinned) and lives in the host; this package owns the
// per-tool ToolJudger contract, the judge prompts, and the path-safety
// recognizers every judge consults.
package tools

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/v0lka/fl1nt/llm"
	"github.com/v0lka/fl1nt/memory"
)

// ToolPolicy defines the security policy for a tool.
//
// The value set is CLOSED: [PolicyAlwaysAllow], [PolicyAlwaysDeny] and
// [PolicyUserConfirm] are the only valid policies, as reported by
// [ToolPolicy.Valid]. Every enforcement point treats any other value as
// [PolicyUserConfirm] rather than as an implicit allow — [ParseToolPolicy]
// already fails closed for an unrecognized string, and [ToolRegistry.Execute]
// and [ToolRegistry.SetPolicyOverride] apply the same clamp to a numeric
// value. A value outside the set can only reach the registry through an
// untyped conversion, a configuration typo, or a constant defined by a
// version newer than the running binary; none of those may execute a tool
// without confirmation.
type ToolPolicy int

const (
	// PolicyAlwaysAllow executes the tool without any confirmation or judge check.
	PolicyAlwaysAllow ToolPolicy = iota
	// PolicyAlwaysDeny blocks the tool from executing.
	PolicyAlwaysDeny
	// PolicyUserConfirm always requires user confirmation before executing.
	PolicyUserConfirm
)

// Valid reports whether p is one of the defined policy constants
// ([PolicyAlwaysAllow], [PolicyAlwaysDeny], [PolicyUserConfirm]).
//
// The policy set is closed (see [ToolPolicy]); a false result means the value
// is an untyped conversion, a typo, or a future constant, and every consumer
// MUST treat it as the fail-closed [PolicyUserConfirm] instead of assuming the
// zero value's "allow".
func (p ToolPolicy) Valid() bool {
	switch p {
	case PolicyAlwaysAllow, PolicyAlwaysDeny, PolicyUserConfirm:
		return true
	default:
		return false
	}
}

// Tool is the unified interface for all tools (Core and MCP).
//
// The interface is deliberately minimal and stable: external tool implementors
// only need to implement the methods below. Capability-group metadata (see
// [ToolGroup]) is exposed through the OPTIONAL [GroupProvider] interface, not
// as a required method, so adding group awareness does not break existing
// tool implementations. Read a tool's group via [ToolGroupOf], which is
// fail-closed to the undeclared "" group when the tool does not implement
// [GroupProvider].
type Tool interface {
	Name() string
	Description() string
	InputSchema() json.RawMessage
	Execute(ctx context.Context, input json.RawMessage) (ToolResult, error)
	DefaultPolicy() ToolPolicy
	// IsUntrusted reports whether this tool returns external/untrusted data
	// (web, MCP, filesystem) that should be sanitized before LLM context.
	IsUntrusted() bool
}

// GroupProvider is the OPTIONAL interface a tool implements to declare its
// capability group (see [ToolGroup]). It is intentionally not part of [Tool]:
// tools that do not declare a group simply omit the method, and [ToolGroupOf]
// treats them as undeclared (""), which matches no group-based allow-list
// (fail-closed for group filtering).
type GroupProvider interface {
	// Group returns the tool's capability group.
	Group() ToolGroup
}

// ToolGroupOf returns the capability group of t, or "" when t does not
// implement [GroupProvider]. An empty group means the group was not declared
// and matches no group-based allow-list (fail-closed).
func ToolGroupOf(t Tool) ToolGroup {
	if gp, ok := t.(GroupProvider); ok {
		return gp.Group()
	}
	return ""
}

// ToolErrorKind classifies an error ToolResult (IsError=true) by what the
// MODEL must do about it, so emitters and hosts can distinguish "the call
// itself was wrong — fix the arguments" from "the call was fine and the work
// failed" without parsing prose. The zero value ("") means unspecified — the
// legacy behaviour of ErrorResult and of any ToolResult built before the
// field existed. The definition lives in fl1nt/memory (the Step history
// model that carries ErrorKind moved there; this package remains the
// producer of the values) — the alias preserves the tools.ToolErrorKind
// spelling.
type ToolErrorKind = memory.ToolErrorKind

const (
	// ToolErrorInvalidCall marks a result whose call violated its argument
	// contract, so the fix is on the caller's side — correct the arguments
	// and retry: a schema violation caught by the registry's pre-dispatch
	// validator or the batch pre-flight, an input the tool could not parse
	// (ParseInputError), a name that resolved to no tool (ToolNotFoundResult),
	// or a builtin's own contract check (InvalidCallResult), which may follow
	// a cheap look at the argument's referent (a path of the wrong kind for
	// the tool, an old_string that does not match the file). What makes a
	// result invalid_call is that remedy, not whether a syscall ran first;
	// an environmental failure after the arguments were accepted is
	// execution, never invalid_call.
	ToolErrorInvalidCall = memory.ToolErrorInvalidCall
	// ToolErrorExecution marks a result whose arguments were acceptable but
	// whose work failed: a tool that ran (or was dispatched) and reported an
	// error (a missing path or URL, permission denied, a timeout, a failed
	// write), or an executor-synthesised error that is not a call-shape
	// problem (a truncation interception, a HITL rejection, a user denial, a
	// repeat-circuit-breaker interception, or the batch path's
	// infrastructure-error conversion). The validation/parse breaker aborts
	// are call-shape problems and stamp invalid_call instead; a non-error
	// breaker nudge (the fruitless breaker) carries no class.
	ToolErrorExecution = memory.ToolErrorExecution
)

// ToolResult is the result of tool execution.
type ToolResult struct {
	Content string
	IsError bool
	// ErrorKind classifies the error when IsError is true (see
	// [ToolErrorKind]). The zero value is the legacy "unspecified" class:
	// [ErrorResult] keeps it, so a plain error result is indistinguishable
	// from a pre-field result by design. Constructors that know the failure
	// stage ([InvalidCallResult], [ParseInputError], [ToolNotFoundResult])
	// stamp it, and so do tools whose failure classification is part of
	// their published contract (e.g. web_fetch's image path stamps
	// [ToolErrorExecution] for its refusals — see
	// specs/domains/tool-system/builtins.md); everything else keeps the
	// zero legacy class.
	ErrorKind ToolErrorKind
	// Images carries optional visual content blocks (screenshots, rendered
	// previews) returned alongside the textual Content. Empty for every
	// text-only result — the zero value preserves the legacy behavior
	// byte-for-byte. Blocks must satisfy the [llm.ContentBlock] image
	// contract (MediaType + base64 ImageB64 without the "data:" prefix);
	// providers validate at the boundary. Images are NOT written to the
	// executor's textual ToolResultCache: they ride [agent.Step.Images]
	// into the LLM context only, so history eviction replaces them with a
	// re-call placeholder instead of a cache reference (see
	// memory.ContextWindow).
	Images []llm.ContentBlock
}

// ToolSourceCategory classifies a tool's origin for routing and display.
type ToolSourceCategory string

const (
	// SourceCategoryCore marks tools built into this library.
	SourceCategoryCore ToolSourceCategory = "core"
	// SourceCategoryMCP marks tools provided by MCP servers.
	SourceCategoryMCP ToolSourceCategory = "mcp"
)

// ToolDescriptor — describes a tool for a tool catalog / executor (metadata only, no execution).
type ToolDescriptor struct {
	Name           string             `json:"name"`
	Description    string             `json:"description"`
	InputSchema    json.RawMessage    `json:"input_schema"`
	Source         string             `json:"source"` // "core" or the MCP server name for MCP-sourced tools
	SourceCategory ToolSourceCategory `json:"-"`      // cached category for fast checks
	// Group is the tool's capability group (see [ToolGroup]). It is the
	// grouping key for group-based toolset selection (subagent delegation,
	// verification passes). A tool whose group is not declared (zero value
	// "") matches no group-based allow-list — fail-closed by design.
	Group ToolGroup `json:"-"`
}

// ParseToolPolicy converts a policy string to a ToolPolicy constant.
func ParseToolPolicy(s string) ToolPolicy {
	switch s {
	case "always_allow":
		return PolicyAlwaysAllow
	case "always_deny":
		return PolicyAlwaysDeny
	case "user_confirm":
		return PolicyUserConfirm
	default:
		return PolicyUserConfirm
	}
}

// ErrorResult creates a ToolResult with IsError=true and the UNSPECIFIED
// (zero) ErrorKind — the legacy class for a call whose arguments were
// acceptable but whose work failed (rendered as execution). Use
// [InvalidCallResult] instead when the failure is a call the model must
// correct rather than retry.
func ErrorResult(format string, args ...any) ToolResult {
	return ToolResult{Content: fmt.Sprintf(format, args...), IsError: true}
}

// InvalidCallResult creates a ToolResult with IsError=true and
// ErrorKind=ToolErrorInvalidCall: the call violated the tool's argument
// contract (a contract/validation check the tool enforces on its input,
// possibly after a cheap look at the argument's referent — a path of the
// wrong kind, a non-matching old_string), so the model must fix the
// arguments rather than retry the same call. Builtins use it for their own
// argument checks; the registry, ParseInputError and ToolNotFoundResult
// produce the same class for schema, parse and lookup failures. An
// environmental failure (I/O error, permission denied, timeout) is never
// invalid_call — use ErrorResult for those.
func InvalidCallResult(format string, args ...any) ToolResult {
	return ToolResult{Content: fmt.Sprintf(format, args...), IsError: true, ErrorKind: ToolErrorInvalidCall}
}

// ParseInputError returns a standard parse-error ToolResult, classified as
// an invalid call: the input JSON did not decode into the tool's parameters.
func ParseInputError(err error) (ToolResult, error) {
	return InvalidCallResult("failed to parse input: %v", err), nil
}

// BaseTool provides default implementations of Name, Description, InputSchema,
// DefaultPolicy, IsUntrusted, and Group so concrete tools only need to
// implement Execute.
type BaseTool struct {
	ToolName        string
	ToolDescription string
	Schema          json.RawMessage
	Policy          ToolPolicy
	Untrusted       bool      // marks tool output as external/untrusted data for prompt injection defense
	ToolGroup       ToolGroup // capability group; every tool must declare one (see [ToolGroup])
}

// Name returns the tool name.
func (b *BaseTool) Name() string { return b.ToolName }

// Description returns the tool description.
func (b *BaseTool) Description() string { return b.ToolDescription }

// InputSchema returns the tool's JSON input schema.
func (b *BaseTool) InputSchema() json.RawMessage { return b.Schema }

// DefaultPolicy returns the tool's default security policy.
func (b *BaseTool) DefaultPolicy() ToolPolicy { return b.Policy }

// IsUntrusted returns whether this tool produces external/untrusted data.
func (b *BaseTool) IsUntrusted() bool { return b.Untrusted }

// Group returns the tool's declared capability group. Constructors embedding
// BaseTool must set the ToolGroup field; an empty value means the group was
// not declared and matches no group-based allow-list (fail-closed for group
// filtering).
func (b *BaseTool) Group() ToolGroup { return b.ToolGroup }
