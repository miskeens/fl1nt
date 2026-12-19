package builtins

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/v0lka/fl1nt/tools"
)

const toolCreateDirectoryDescription = `Purpose: create a directory including any missing parents (mkdir -p). Succeeds silently if it already exists.
Use when: an empty directory is needed for its own sake, or you want the structure step explicit before emitting several files. Note write_file already auto-creates parent directories, so a separate create is usually unnecessary.
Inputs: path (directory to create).
Outputs: confirmation (idempotent — no error when it exists).
Example: create src/gen/out before writing several generated artifacts into it.
Anti-example: not needed before a single write_file (parents are auto-created); not for removing directories (delete_directory).`

// CreateDirectoryTool creates directories.
type CreateDirectoryTool struct {
	*tools.BaseTool
}

// NewCreateDirectoryTool creates a new CreateDirectoryTool instance.
func NewCreateDirectoryTool() *CreateDirectoryTool {
	return &CreateDirectoryTool{
		BaseTool: &tools.BaseTool{
			ToolName:        "create_directory",
			ToolGroup:       tools.GroupLocalWrite,
			ToolDescription: toolCreateDirectoryDescription,
			Schema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"path": {
						"type": "string",
						"description": "Absolute or relative path of the directory to create. All intermediate parent directories are created as needed."
					}
				},
				"required": ["path"]
			}`),
			Policy: tools.PolicyUserConfirm,
		},
	}
}

// CreateDirectoryInput represents the input parameters for create_directory.
type CreateDirectoryInput struct {
	Path string `json:"path"`
}

// Judge refuses a target excluded by .aiignore — or an .aiignore file itself
// — outright (a Deny the registry turns into a flat refusal), then applies
// the session-roots check for write operations. The target is a directory, so
// directory-only .aiignore patterns apply even before it exists.
func (t *CreateDirectoryTool) Judge(ctx context.Context, input json.RawMessage) tools.JudgeOutcome {
	var params CreateDirectoryInput
	if err := json.Unmarshal(input, &params); err != nil {
		return tools.JudgeOutcome{}
	}
	// Mutation gate on the spelling — the same invariant as the other mutating
	// tools: no create targets a path named ".aiignore", whatever it resolves to.
	if outcome, denied := aiIgnoreMutationSpelled(ctx, params.Path); denied {
		return outcome
	}
	params.Path = resolvePath(ctx, params.Path)
	if err := validateResolvedPath(params.Path); err != nil {
		return softOutcome(false, err.Error(), tools.ReasonCodeOutsideSessionRoots)
	}
	return judgeWriteInSessionRoots(ctx, params.Path, true)
}

// Execute creates a directory and all parent directories.
func (t *CreateDirectoryTool) Execute(ctx context.Context, input json.RawMessage) (tools.ToolResult, error) {
	var params CreateDirectoryInput
	if err := json.Unmarshal(input, &params); err != nil {
		return tools.ParseInputError(err)
	}

	if params.Path == "" {
		return tools.InvalidCallResult("validation error: path is required"), nil
	}

	params.Path = resolvePath(ctx, params.Path)
	if err := validateResolvedPath(params.Path); err != nil {
		return tools.ToolResult{Content: err.Error(), IsError: true}, nil //nolint:nilerr // error embedded in ToolResult by design
	}

	if err := os.MkdirAll(params.Path, 0o755); err != nil {
		return tools.ToolResult{Content: fmt.Sprintf("failed to create directory: %v", err), IsError: true}, nil
	}
	return tools.ToolResult{Content: "successfully created directory: " + params.Path, IsError: false}, nil
}
