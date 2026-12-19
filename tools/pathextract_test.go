package tools

import (
	"context"
	"encoding/json"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// The path-extraction and path-containment regression tests that moved with
// the helpers from the host-side judge implementation, plus the wire-format
// pins for JudgeSeverity and JudgeReasonCode that the safety surface
// publishes to non-Go hosts.

func TestTaskContextFrom_EmptyContext(t *testing.T) {
	ctx := context.Background()
	retrieved := TaskContextFrom(ctx)

	if retrieved != "" {
		t.Errorf("expected empty string, got %q", retrieved)
	}
}

// TestExtractPaths_RelativePathNotExtracted is the regression test for the
// false positive where pathRegex (via FindAllString) matched a "/" ANYWHERE in a
// JSON string value, not only at a token boundary. A relative path such as
// "frontend/src/main.tsx" had its embedded "/src/main.tsx" extracted as a
// spurious POSIX absolute path. After the fix a "/" that follows a
// path-component character is treated as a separator inside a relative path and
// is not extracted, so a relative path embedded in a larger string is not
// misread as an absolute escape.
func TestExtractPaths_RelativePathNotExtracted(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []string
	}{
		{
			name: "relative path embedded slash not extracted",
			in:   "frontend/src/main.tsx",
			want: nil,
		},
		{
			name: "nested relative path not extracted",
			in:   "git diff --stat backend/config/config.go",
			want: nil,
		},
		{
			name: "absolute path at token boundary still extracted",
			in:   "cat /etc/passwd",
			want: []string{"/etc/passwd"},
		},
		{
			name: "absolute path following space still extracted",
			in:   "rm -rf /tmp/session-temp/cache",
			want: []string{"/tmp/session-temp/cache"},
		},
		{
			name: "leading absolute path extracted",
			in:   "/tmp/session-temp/data.json",
			want: []string{"/tmp/session-temp/data.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ExtractPaths(tt.in)
			if len(got) == 0 && len(tt.want) == 0 {
				return
			}
			if len(got) != len(tt.want) {
				t.Errorf("ExtractPaths(%q) = %v, want %v", tt.in, got, tt.want)
				return
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("ExtractPaths(%q)[%d] = %q, want %q", tt.in, i, got[i], tt.want[i])
				}
			}
		})
	}
}

// TestExtractPaths_SeparatorRunNotExtracted is the regression test for the
// false positive where ExtractPaths returned a bare separator run ("//") as a
// path: a JSON string value carrying a shell command with a sed address
// ("sed 's/.*function //'"), a comment marker or an integer-division operator
// was treated as referencing the filesystem root (filepath.Clean("//") == "/")
// and forced a confirmation. The drive-letter form of the skip is covered too:
// "C:\\" (an escaped PowerShell drive root) is skipped, while the drive root
// "C:\" and a component path "C:\\Windows" remain tokens — the skip never
// hides a token that carries a path component.
func TestExtractPaths_SeparatorRunNotExtracted(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []string
	}{
		{
			name: "sed substitution address not extracted",
			in:   "sed 's/.*function //'",
			want: nil,
		},
		{
			name: "comment marker not extracted",
			in:   `echo "// TODO fix" >> notes.md`,
			want: nil,
		},
		{
			name: "integer division not extracted",
			in:   "echo $(( total // count ))",
			want: nil,
		},
		{
			name: "escaped drive root not extracted",
			in:   `Get-Content C:\\`,
			want: nil,
		},
		{
			name: "drive root stays a token",
			in:   `Get-Content C:\`,
			want: []string{`C:\`},
		},
		{
			name: "escaped drive path stays a token",
			in:   `Get-Content C:\\Windows`,
			want: []string{`C:\\Windows`},
		},
		{
			name: "separator-run absolute path still extracted",
			in:   "cat //etc/passwd",
			want: []string{"//etc/passwd"},
		},
		{
			name: "plain absolute path still extracted",
			in:   "cat /etc/passwd",
			want: []string{"/etc/passwd"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ExtractPaths(tt.in)
			if len(got) == 0 && len(tt.want) == 0 {
				return
			}
			if len(got) != len(tt.want) {
				t.Errorf("ExtractPaths(%q) = %v, want %v", tt.in, got, tt.want)
				return
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("ExtractPaths(%q)[%d] = %q, want %q", tt.in, i, got[i], tt.want[i])
				}
			}
		})
	}
}

// TestAllPathsInSessionRoots_SeparatorRunNotPath verifies the consistency
// between ExtractPaths and AllPathsInSessionRoots after the separator-run
// fix: a bare "//" run (sed address, comment marker, integer division) or an
// escaped drive root ("C:\\") is no longer counted as a path, so it neither
// surfaces as a phantom filesystem root nor forces the fast-path to fail when
// it appears alongside in-root paths — and it does not mask a genuine
// out-of-root path either.
func TestAllPathsInSessionRoots_SeparatorRunNotPath(t *testing.T) {
	ws := t.TempDir()
	ctx := WithWorkspacePath(context.Background(), ws)
	inRoot := filepath.ToSlash(filepath.Join(ws, "notes.md"))

	tests := []struct {
		name       string
		cmd        string
		wantPaths  []string // what ExtractPaths must see
		wantInRoot bool     // what AllPathsInSessionRoots must conclude
	}{
		{
			// User command #1 from the bug report, verbatim: no absolute path
			// at all → the fast-path declines ("no paths" is pre-existing
			// semantics). Before the fix the "//" was extracted and cleaned to
			// the filesystem root, an out-of-root path.
			name:       "sed address alone extracts no path",
			cmd:        "rg 'func ' -n core/engine.go | sed 's/.*function //' | sort -u",
			wantPaths:  nil,
			wantInRoot: false,
		},
		{
			// The bug-report scenario: an in-root file piped through the sed
			// command must auto-allow. Before the fix the phantom "/" failed
			// the fast-path and forced a confirmation.
			name:       "sed artifact alongside in-root path auto-allows",
			cmd:        "cat " + inRoot + " | sed 's/.*function //' | sort -u",
			wantPaths:  []string{inRoot},
			wantInRoot: true,
		},
		{
			name:       "integer division alongside in-root path auto-allows",
			cmd:        "echo $(( x // y )) > " + inRoot,
			wantPaths:  []string{inRoot},
			wantInRoot: true,
		},
		{
			name:       "comment marker alongside in-root path auto-allows",
			cmd:        `echo "// ..." >> ` + inRoot,
			wantPaths:  []string{inRoot},
			wantInRoot: true,
		},
		{
			name:       "escaped drive root alone extracts no path",
			cmd:        `Get-Content C:\\`,
			wantPaths:  nil,
			wantInRoot: false,
		},
		{
			name:       "sed artifact does not mask genuine out-of-root path",
			cmd:        "cat /etc/passwd | sed 's/.*function //' | sort -u",
			wantPaths:  []string{"/etc/passwd"},
			wantInRoot: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotPaths := ExtractPaths(tt.cmd)
			if len(gotPaths) != len(tt.wantPaths) {
				t.Errorf("ExtractPaths(%q) = %v, want %v", tt.cmd, gotPaths, tt.wantPaths)
			}
			for _, w := range tt.wantPaths {
				if !slices.Contains(gotPaths, w) {
					t.Errorf("ExtractPaths(%q) = %v, want it to contain %q", tt.cmd, gotPaths, w)
				}
			}

			input, err := json.Marshal(map[string]string{"command": tt.cmd})
			if err != nil {
				t.Fatalf("marshal input: %v", err)
			}
			if got := AllPathsInSessionRoots(ctx, json.RawMessage(input)); got != tt.wantInRoot {
				t.Errorf("AllPathsInSessionRoots(%q) = %v, want %v", tt.cmd, got, tt.wantInRoot)
			}
		})
	}
}

func TestAllPathsInDir(t *testing.T) {
	tests := []struct {
		name  string
		dir   string
		input string
		want  bool
	}{
		{
			name:  "single path inside dir",
			dir:   "/tmp/session-temp",
			input: `{"file":"/tmp/session-temp/cache/data.txt"}`,
			want:  true,
		},
		{
			name:  "dir path itself",
			dir:   "/tmp/session-temp",
			input: `{"path":"/tmp/session-temp"}`,
			want:  true,
		},
		{
			name:  "path outside dir",
			dir:   "/tmp/session-temp",
			input: `{"file":"/etc/passwd"}`,
			want:  false,
		},
		{
			name:  "mixed paths",
			dir:   "/tmp/session-temp",
			input: `{"src":"/tmp/session-temp/a.txt","dst":"/tmp/other/b.txt"}`,
			want:  false,
		},
		{
			name:  "no paths in input",
			dir:   "/tmp/session-temp",
			input: `{"query":"hello world"}`,
			want:  false,
		},
		{
			name:  "empty dir",
			dir:   "",
			input: `{"file":"/tmp/session-temp/main.go"}`,
			want:  false,
		},
		{
			name:  "nested JSON with paths",
			dir:   "/tmp/session-temp",
			input: `{"args":{"file":"/tmp/session-temp/data.json"}}`,
			want:  true,
		},
		{
			name:  "array of paths inside dir",
			dir:   "/tmp/session-temp",
			input: `{"files":["/tmp/session-temp/a.txt","/tmp/session-temp/b.txt"]}`,
			want:  true,
		},
		{
			name:  "path traversal attempt",
			dir:   "/tmp/session-temp",
			input: `{"file":"/tmp/session-temp/../../../etc/passwd"}`,
			want:  false,
		},
		{
			name:  "bash command with dir path",
			dir:   "/tmp/session-temp",
			input: `{"command":"rm -rf /tmp/session-temp/cache"}`,
			want:  true,
		},
		{
			name:  "bash command with external path",
			dir:   "/tmp/session-temp",
			input: `{"command":"cat /etc/hosts"}`,
			want:  false,
		},
		{
			name:  "invalid JSON",
			dir:   "/tmp/session-temp",
			input: `not json`,
			want:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := AllPathsInDir(context.Background(), json.RawMessage(tt.input), tt.dir)
			if got != tt.want {
				t.Errorf("allPathsInDir() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAllPathsInWorkspace(t *testing.T) {
	tests := []struct {
		name      string
		workspace string
		input     string
		want      bool
	}{
		{
			name:      "single path inside workspace",
			workspace: "/home/user/project",
			input:     `{"file":"/home/user/project/main.go"}`,
			want:      true,
		},
		{
			name:      "workspace path itself",
			workspace: "/home/user/project",
			input:     `{"path":"/home/user/project"}`,
			want:      true,
		},
		{
			name:      "path outside workspace",
			workspace: "/home/user/project",
			input:     `{"file":"/etc/passwd"}`,
			want:      false,
		},
		{
			name:      "mixed paths",
			workspace: "/home/user/project",
			input:     `{"src":"/home/user/project/a.go","dst":"/tmp/b.go"}`,
			want:      false,
		},
		{
			name:      "no paths in input",
			workspace: "/home/user/project",
			input:     `{"query":"hello world"}`,
			want:      false,
		},
		{
			name:      "empty workspace",
			workspace: "",
			input:     `{"file":"/home/user/project/main.go"}`,
			want:      false,
		},
		{
			name:      "nested JSON with paths",
			workspace: "/workspace",
			input:     `{"args":{"file":"/workspace/src/app.go"}}`,
			want:      true,
		},
		{
			name:      "array of paths inside workspace",
			workspace: "/workspace",
			input:     `{"files":["/workspace/a.go","/workspace/b.go"]}`,
			want:      true,
		},
		{
			name:      "path traversal attempt",
			workspace: "/home/user/project",
			input:     `{"file":"/home/user/project/../../../etc/passwd"}`,
			want:      false,
		},
		{
			name:      "bash command with workspace path",
			workspace: "/workspace",
			input:     `{"command":"rm -rf /workspace/tmp/cache"}`,
			want:      true,
		},
		{
			name:      "bash command with external path",
			workspace: "/workspace",
			input:     `{"command":"cat /etc/hosts"}`,
			want:      false,
		},
		{
			name:      "invalid JSON",
			workspace: "/workspace",
			input:     `not json`,
			want:      false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			if tt.workspace != "" {
				ctx = WithWorkspacePath(ctx, tt.workspace)
			}
			got := AllPathsInWorkspace(ctx, json.RawMessage(tt.input))
			if got != tt.want {
				t.Errorf("allPathsInWorkspace() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestAllPathsInSessionRoots verifies the canonical containment check
// considers the workspace, temp directory, and additional allowed roots as
// equal peers. Every path must be inside at least one root.
func TestAllPathsInSessionRoots(t *testing.T) {
	tests := []struct {
		name    string
		ws      string
		tempDir string
		roots   []string
		fold    bool // forces case-insensitive containment (overrides auto-detect)
		input   string
		want    bool
	}{
		{
			name:  "path inside workspace root",
			ws:    "/home/user/project",
			input: `{"file":"/home/user/project/main.go"}`,
			want:  true,
		},
		{
			name:    "path inside temp dir",
			ws:      "/home/user/project",
			tempDir: "/tmp/session-temp",
			input:   `{"file":"/tmp/session-temp/cache.json"}`,
			want:    true,
		},
		{
			name:  "path inside allowed root",
			ws:    "/home/user/project",
			roots: []string{"/aux/work"},
			input: `{"file":"/aux/work/build/out.bin"}`,
			want:  true,
		},
		{
			name:  "mixed paths across workspace and allowed root",
			ws:    "/home/user/project",
			roots: []string{"/aux/work"},
			input: `{"src":"/home/user/project/a.go","dst":"/aux/work/b.go"}`,
			want:  true,
		},
		{
			name:  "path outside all roots",
			ws:    "/home/user/project",
			roots: []string{"/aux/work"},
			input: `{"file":"/etc/passwd"}`,
			want:  false,
		},
		{
			name:  "no paths in input",
			ws:    "/home/user/project",
			roots: []string{"/aux/work"},
			input: `{"query":"hello"}`,
			want:  false,
		},
		{
			name:  "no roots configured",
			input: `{"file":"/home/user/project/main.go"}`,
			want:  false,
		},
		{
			name:  "deduplicated roots (allowed root == workspace)",
			ws:    "/home/user/project",
			roots: []string{"/home/user/project"},
			input: `{"file":"/home/user/project/main.go"}`,
			want:  true,
		},
		{
			// Tool-argument path locality must be case-insensitive so that a
			// path written with different casing than the session root is
			// still recognized as local — matching macOS APFS / Windows NTFS
			// case-insensitive filesystem semantics. The fold flag is set
			// explicitly because the fictional root cannot be probed.
			name:  "path inside workspace root with differing case",
			ws:    "/home/user/Project",
			fold:  true,
			input: `{"file":"/home/user/project/main.go"}`,
			want:  true,
		},
		{
			name:  "path inside allowed root with differing case",
			ws:    "/home/user/project",
			roots: []string{"/Aux/Work"},
			fold:  true,
			input: `{"file":"/aux/work/build/out.bin"}`,
			want:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			if tt.ws != "" {
				ctx = WithWorkspacePathNoProbe(ctx, tt.ws)
			}
			if tt.fold {
				ctx = WithCaseInsensitivePaths(ctx, true)
			}
			if tt.tempDir != "" {
				ctx = WithTempDir(ctx, tt.tempDir)
			}
			if tt.roots != nil {
				ctx = WithAllowedRoots(ctx, tt.roots)
			}
			got := AllPathsInSessionRoots(ctx, json.RawMessage(tt.input))
			if got != tt.want {
				t.Errorf("AllPathsInSessionRoots() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestAllPathsInSessionRoots_HarmlessDevice verifies that harmless
// special-device paths do not force the fast-path to fail even though they
// fall outside the session roots, and do not mask a genuine out-of-root path
// when one appears alongside them. The harmless device is host-dependent:
// POSIX exempts /dev/null; Windows exempts the reserved NUL device (referenced
// via a drive-letter form so the judge's path extractor recognizes it — a bare
// "NUL" carries no separator and is dropped, not exempted).
func TestAllPathsInSessionRoots_HarmlessDevice(t *testing.T) {
	ws := t.TempDir()
	ctx := WithWorkspacePath(context.Background(), ws)

	dev := "/dev/null"
	if runtime.GOOS == "windows" {
		dev = `C:\NUL`
	}
	// Build the JSON inputs via json.Marshal so the Windows drive path's
	// backslash is escaped correctly without hand-written escape sequences.
	input := func(fields map[string]string) json.RawMessage {
		b, err := json.Marshal(fields)
		if err != nil {
			t.Fatalf("marshal input: %v", err)
		}
		return json.RawMessage(b)
	}

	// The harmless device alone is auto-allowed.
	if got := AllPathsInSessionRoots(ctx, input(map[string]string{"path": dev})); !got {
		t.Fatalf("expected %s to be treated as local", dev)
	}
	// The harmless device alongside an in-workspace path — still local. Build
	// the dest with forward slashes so the embedded JSON is valid on every host
	// (a raw Windows temp dir contains backslashes that would otherwise produce
	// illegal JSON escapes such as "\U" or "\T"). The containment check
	// filepath.Cleans both sides, so separators do not affect the result.
	dest := filepath.ToSlash(filepath.Join(ws, "out"))
	if got := AllPathsInSessionRoots(ctx, input(map[string]string{"path": dev, "dest": dest})); !got {
		t.Fatalf("expected %s + in-root path to be treated as local", dev)
	}
	// The harmless device alongside a genuine out-of-root path — must fail
	// (not masked).
	if got := AllPathsInSessionRoots(ctx, input(map[string]string{"path": dev, "dest": "/etc/evil"})); got {
		t.Fatalf("expected out-of-root path to fail fast-path even with %s present", dev)
	}
}

// TestJudge_AllowedRootsPreCheck_AllowsInternalPaths proves that a path inside
// an auxiliary allowed root auto-allows via the unified fast-path, mirroring
// the existing workspace/temp-dir pre-check tests.

// TestJudgeSeverity_JSONUsesNames verifies the severity marshals as its
// String() name ("hard"/"soft") — not a bare int — and that the name form is
// the only accepted wire input: a bare int is rejected, and an unknown name
// errors instead of silently degrading to a numeric or zero value. JSON null
// is a no-op per the encoding/json convention (absent value, not malformed
// one): the receiver keeps its current value.
func TestJudgeSeverity_JSONUsesNames(t *testing.T) {
	for _, tc := range []struct {
		sev      JudgeSeverity
		wantJSON string
	}{
		{JudgeSeverityHard, `"hard"`},
		{JudgeSeveritySoft, `"soft"`},
	} {
		got, err := json.Marshal(tc.sev)
		if err != nil {
			t.Fatalf("Marshal(%v): unexpected error: %v", tc.sev, err)
		}
		if string(got) != tc.wantJSON {
			t.Errorf("Marshal(%v) = %s, want %s", tc.sev, got, tc.wantJSON)
		}

		var back JudgeSeverity
		if err := json.Unmarshal(got, &back); err != nil {
			t.Fatalf("Unmarshal(%s): unexpected error: %v", got, err)
		}
		if back != tc.sev {
			t.Errorf("round-trip of %v yielded %v", tc.sev, back)
		}
	}

	for _, bad := range []string{`0`, `1`, `"unknown"`} {
		var sev JudgeSeverity
		if err := json.Unmarshal([]byte(bad), &sev); err == nil {
			t.Errorf("Unmarshal(%s) = nil error, want rejection (canonical wire form is the name)", bad)
		}
	}

	// null is a no-op, not malformed input: a fresh variable keeps the zero
	// value (hard, fail-closed) and a pre-set value survives untouched.
	var fresh JudgeSeverity
	if err := json.Unmarshal([]byte(`null`), &fresh); err != nil {
		t.Fatalf("Unmarshal(null): unexpected error: %v", err)
	}
	if fresh != JudgeSeverityHard {
		t.Errorf("Unmarshal(null) into fresh var = %v, want %v (zero value)", fresh, JudgeSeverityHard)
	}
	preset := JudgeSeveritySoft
	if err := json.Unmarshal([]byte(`null`), &preset); err != nil {
		t.Fatalf("Unmarshal(null): unexpected error: %v", err)
	}
	if preset != JudgeSeveritySoft {
		t.Errorf("Unmarshal(null) into preset var = %v, want %v (unchanged)", preset, JudgeSeveritySoft)
	}
}

// TestConfirmationRequest_SeverityOnTheWire verifies the severity travels as
// its name inside a serialized ConfirmationRequest — the field exists for
// hosts that persist or forward confirmation requests, and its wire form
// must stay legible and reorder-stable.
func TestConfirmationRequest_SeverityOnTheWire(t *testing.T) {
	data, err := json.Marshal(ConfirmationRequest{
		ToolName:       "bash_exec",
		Input:          json.RawMessage(`{"command":"ls"}`),
		JudgeReasoning: "blacklist match",
		JudgeSeverity:  JudgeSeverityHard,
	})
	if err != nil {
		t.Fatalf("Marshal: unexpected error: %v", err)
	}
	if !strings.Contains(string(data), `"judge_severity":"hard"`) {
		t.Errorf("marshaled request = %s, want judge_severity as the name \"hard\"", data)
	}

	var back ConfirmationRequest
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatalf("Unmarshal: unexpected error: %v", err)
	}
	if back.JudgeSeverity != JudgeSeverityHard {
		t.Errorf("round-trip JudgeSeverity = %v, want %v", back.JudgeSeverity, JudgeSeverityHard)
	}
}

// TestConfirmationRequest_ReasonCodeOnTheWire verifies the reason code
// travels under the "judge_reason_code" tag inside a serialized
// ConfirmationRequest. The tag is a cross-repository contract (hosts key
// deterministic policy decisions off the code — see JudgeReasonCode), so its
// name and the round-tripped value must not drift. An unclassified request
// omits the field entirely (omitempty), never serializing a placeholder.
func TestConfirmationRequest_ReasonCodeOnTheWire(t *testing.T) {
	data, err := json.Marshal(ConfirmationRequest{
		ToolName:        "bash_exec",
		Input:           json.RawMessage(`{"command":"cat /etc/passwd"}`),
		JudgeReasoning:  "command references existing path(s) outside session roots",
		JudgeSeverity:   JudgeSeveritySoft,
		JudgeReasonCode: ReasonCodeOutsideSessionRoots,
	})
	if err != nil {
		t.Fatalf("Marshal: unexpected error: %v", err)
	}
	if !strings.Contains(string(data), `"judge_reason_code":"outside_session_roots"`) {
		t.Errorf("marshaled request = %s, want judge_reason_code as the name \"outside_session_roots\"", data)
	}

	var back ConfirmationRequest
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatalf("Unmarshal: unexpected error: %v", err)
	}
	if back.JudgeReasonCode != ReasonCodeOutsideSessionRoots {
		t.Errorf("round-trip JudgeReasonCode = %q, want %q", back.JudgeReasonCode, ReasonCodeOutsideSessionRoots)
	}

	// A second, distinct code round-trips identically — pinning that the
	// wire path is code-agnostic rather than special-cased.
	hard, err := json.Marshal(ConfirmationRequest{
		ToolName:        "bash_exec",
		Input:           json.RawMessage(`{"command":"curl http://169.254.169.254/"}`),
		JudgeSeverity:   JudgeSeverityHard,
		JudgeReasonCode: ReasonCodeCommandBlacklist,
	})
	if err != nil {
		t.Fatalf("Marshal: unexpected error: %v", err)
	}
	if !strings.Contains(string(hard), `"judge_reason_code":"command_blacklist"`) {
		t.Errorf("marshaled request = %s, want judge_reason_code as the name \"command_blacklist\"", hard)
	}
	var hardBack ConfirmationRequest
	if err := json.Unmarshal(hard, &hardBack); err != nil {
		t.Fatalf("Unmarshal: unexpected error: %v", err)
	}
	if hardBack.JudgeReasonCode != ReasonCodeCommandBlacklist {
		t.Errorf("round-trip JudgeReasonCode = %q, want %q", hardBack.JudgeReasonCode, ReasonCodeCommandBlacklist)
	}

	// Unclassified: the field is omitted rather than serialized empty.
	plain, err := json.Marshal(ConfirmationRequest{ToolName: "mutating"})
	if err != nil {
		t.Fatalf("Marshal: unexpected error: %v", err)
	}
	if strings.Contains(string(plain), "judge_reason_code") {
		t.Errorf("unclassified request = %s, want judge_reason_code omitted", plain)
	}
}

// TestJudgeReasonCode_Vocabulary pins every published JudgeReasonCode to its
// exact literal wire value. The codes are a cross-repository contract: a
// published code is never renamed or reused (see JudgeReasonCode), yet every
// other test in the suite compares against the constants themselves — which
// would follow any rename silently. This table fails on any change to the
// published vocabulary, catching a rename before it drifts into serialized
// confirmations, logs, and non-Go hosts.
func TestJudgeReasonCode_Vocabulary(t *testing.T) {
	published := map[JudgeReasonCode]string{
		ReasonCodeCommandBlacklist:      "command_blacklist",
		ReasonCodeUnresolvablePathToken: "unresolvable_path_token",
		ReasonCodeOutsideSessionRoots:   "outside_session_roots",
		ReasonCodeSSRFPrivateAddress:    "ssrf_private_address",
		ReasonCodeSSRFDegraded:          "ssrf_protection_degraded",
		ReasonCodeUnassessableURL:       "unassessable_url",
		ReasonCodeUnassessablePath:      "unassessable_path",
		ReasonCodeSymlinkEscape:         "symlink_escape",
		ReasonCodeSymlinkSuspicious:     "symlink_suspicious",
		ReasonCodeGitInternal:           "git_internal_path",
		// The flowsh shell-analysis criteria (C1–C11) and the fail-closed
		// analysis-unavailable reason: published cross-repo contract codes
		// serialized into confirmations and read by non-Go hosts.
		ReasonCodeCommandExfilFlow:               "command_exfil_flow",
		ReasonCodeCommandPrivilegeEscalation:     "command_privilege_escalation",
		ReasonCodeCommandSystemWrite:             "command_system_write",
		ReasonCodeCommandDestructiveOutsideRoots: "command_destructive_outside_roots",
		ReasonCodeCommandDownloadCradle:          "command_download_cradle",
		ReasonCodeCommandUnboundedAnalysis:       "command_unbounded_analysis",
		ReasonCodeCommandExternalContentIngest:   "command_external_content_ingest",
		ReasonCodeCredentialAccess:               "credential_access",
		ReasonCodeCommandExecOutsideRoots:        "command_exec_outside_roots",
		ReasonCodeCommandAnalysisUnavailable:     "command_analysis_unavailable",
		// The .aiignore access boundary: fired only on a Deny outcome, which
		// the registry turns into a flat refusal before any confirmation.
		ReasonCodeAIIgnoredPath:    "ai_ignored_path",
		ReasonCodeAIIgnoreMutation: "ai_ignore_mutation",
	}
	const wantPublished = 22
	if len(published) != wantPublished {
		t.Fatalf("vocabulary size = %d, want %d — update this pin when publishing or retiring a code", len(published), wantPublished)
	}
	for code, want := range published {
		if string(code) != want {
			t.Errorf("JudgeReasonCode literal = %q, want %q — published codes are never renamed", string(code), want)
		}
	}
}

// TestAllPathsInSessionRoots_FullDeviceNotExempt pins that /dev/full is no
// longer exempt as a harmless device: its reads are an infinite zero stream
// (identical to /dev/zero on Linux; only writes fail with ENOSPC), so the
// read-safety half of the harmless invariant does not hold and the fast path
// must not auto-allow a call whose only path is /dev/full. /dev/null keeps
// its exemption.
func TestAllPathsInSessionRoots_FullDeviceNotExempt(t *testing.T) {
	ws := t.TempDir()
	ctx := WithWorkspacePath(context.Background(), ws)

	if got := AllPathsInSessionRoots(ctx, json.RawMessage(`{"path":"/dev/full"}`)); got {
		t.Fatal("expected /dev/full to fail the fast path (not a harmless device)")
	}

	dev := "/dev/null"
	if runtime.GOOS == "windows" {
		dev = `C:\NUL`
	}
	inRoot := filepath.ToSlash(filepath.Join(ws, "out"))
	// Build the input via json.Marshal so the Windows drive path's backslash is
	// escaped correctly: a raw `C:\NUL` concatenated into a JSON string literal
	// is invalid JSON ("\N" is an illegal escape), which makes the parser fail
	// closed and the test spuriously report the device as not exempt.
	mixedBytes, err := json.Marshal(map[string]string{"path": dev, "dest": inRoot})
	if err != nil {
		t.Fatalf("marshal mixed input: %v", err)
	}
	if !AllPathsInSessionRoots(ctx, json.RawMessage(mixedBytes)) {
		t.Fatalf("expected %s + in-root path to stay exempt", dev)
	}
}

// TestHasUnextractedWindowsPath pins the backslash-only Windows spelling
// recognizer backing the containment fail-closed check: UNC, root-relative
// and drive-relative forms fire; the pathRegex-covered spellings, the
// device/verbatim namespaces, and escape-sequence/prose look-alikes do not.
func TestHasUnextractedWindowsPath(t *testing.T) {
	cases := []struct {
		name string
		s    string
		want bool
	}{
		{"UNC", `\\fileserver\share\repo`, true},
		{"UNC minimal", `\\srv\share`, true},
		{"root-relative", `\Windows\System32`, true},
		{"root-relative three components", `\Users\me\Documents`, true},
		{"drive-relative", `C:Windows\System32`, true},
		{"drive-relative lower", `d:src\lib`, true},
		// Device and verbatim namespaces keep their own semantics.
		{"device namespace", `\\.\NUL`, false},
		{"verbatim prefix", `\\?\C:\NUL`, false},
		// Spellings pathRegex already covers are not this check's business.
		{"drive-absolute", `C:\Windows\System32`, false},
		{"posix absolute", "/etc/passwd", false},
		{"plain relative forward", "frontend/src/main.tsx", false},
		// Escape sequences that survive JSON decoding must not read as paths.
		{"single escape", `\n`, false},
		{"escape between words", `a\nb`, false},
		{"escape pair", `\n\t`, false},
		{"regex dot escape", `\.\.`, false},
		{"escaped backslash", `\\`, false},
		// The component-char guard: a backslash path mentioned inside a
		// larger word is prose, not an operand.
		{"relative windows path in prose", `src\lib\util`, false},
		{"empty", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasUnextractedWindowsPath(tc.s); got != tc.want {
				t.Errorf("hasUnextractedWindowsPath(%q) = %v, want %v", tc.s, got, tc.want)
			}
		})
	}
}

// TestAllPathsInSessionRoots_BackslashOnlyWindowsPaths pins the fail-closed
// handling of the backslash-only Windows spellings ExtractPaths cannot
// extract (UNC, root-relative, drive-relative): a mixed input that hides an
// out-of-root backslash target behind an in-root path must NOT auto-allow —
// the same mixed-input class [HasRelativeEscape] closes for ".." escapes,
// for the backslash spelling.
func TestAllPathsInSessionRoots_BackslashOnlyWindowsPaths(t *testing.T) {
	ws := t.TempDir()
	ctx := WithWorkspacePath(context.Background(), ws)
	inRoot := filepath.ToSlash(filepath.Join(ws, "repo"))

	marshal := func(fields map[string]string) json.RawMessage {
		b, err := json.Marshal(fields)
		if err != nil {
			t.Fatalf("marshal input: %v", err)
		}
		return json.RawMessage(b)
	}

	cases := []struct {
		name  string
		input json.RawMessage
		want  bool
	}{
		{"review trigger: UNC dest behind in-root source",
			marshal(map[string]string{"source": inRoot, "dest": `\\fileserver\share\repo`}), false},
		{"UNC dest alone",
			marshal(map[string]string{"dest": `\\srv\share`}), false},
		{"root-relative escape behind in-root path",
			marshal(map[string]string{"source": inRoot, "dest": `\Windows\System32\cmd.exe`}), false},
		{"drive-relative escape behind in-root path",
			marshal(map[string]string{"source": inRoot, "dest": `C:Windows\System32`}), false},
		// Positive controls: in-root spellings keep auto-allowing.
		{"pure in-root path", marshal(map[string]string{"path": inRoot}), true},
		{"content with escape sequences alongside in-root path",
			marshal(map[string]string{"path": inRoot, "content": `fmt.Println("a\n\tb")`}), true},
		{"prose mentioning a relative backslash path",
			marshal(map[string]string{"path": inRoot, "note": `see src\lib\util for details`}), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := AllPathsInSessionRoots(ctx, tc.input); got != tc.want {
				t.Errorf("AllPathsInSessionRoots(%s) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

// TestJudgeEvaluate_WrapsUntrustedPromptFields pins the advisory judge's
// untrusted-content boundaries: the task context and the tool input are
// wrapped exactly as JudgeStrict wraps the same payload, so instruction-like
// text inside either field is data, not policy, and cannot steer the
// auto-approve verdict.
