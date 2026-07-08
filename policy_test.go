package hookrunner

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBuiltinBashDestructiveDenial(t *testing.T) {
	t.Parallel()

	t.Run("blocks a destructive command", func(t *testing.T) {
		t.Parallel()
		input := ClaudeHookInput{
			ToolName:  "Bash",
			ToolInput: map[string]any{"command": "rm -rf /"},
		}
		denial := BuiltinBashDestructiveDenial(input)
		if denial == nil {
			t.Fatal("expected a denial for `rm -rf /`")
		}
		if denial.PolicyClass != "destructive" {
			t.Errorf("policy class = %q, want %q", denial.PolicyClass, "destructive")
		}
	})

	t.Run("allows a safe command", func(t *testing.T) {
		t.Parallel()
		input := ClaudeHookInput{
			ToolName:  "Bash",
			ToolInput: map[string]any{"command": "git status"},
		}
		if denial := BuiltinBashDestructiveDenial(input); denial != nil {
			t.Errorf("expected no denial, got %+v", denial)
		}
	})

	t.Run("ignores non-Bash tools", func(t *testing.T) {
		t.Parallel()
		input := ClaudeHookInput{
			ToolName:  "Write",
			ToolInput: map[string]any{"command": "rm -rf /"},
		}
		if denial := BuiltinBashDestructiveDenial(input); denial != nil {
			t.Errorf("expected no denial for non-Bash tool, got %+v", denial)
		}
	})
}

func TestBuiltinTrustAnchorDenial(t *testing.T) {
	t.Parallel()

	t.Run("blocks a write to a protected path", func(t *testing.T) {
		t.Parallel()
		input := ClaudeHookInput{
			ToolName:  "Write",
			CWD:       "/repo",
			ToolInput: map[string]any{"file_path": "/repo/internal/safety/command_classifier.go"},
		}
		denial := BuiltinTrustAnchorDenial(input)
		if denial == nil {
			t.Fatal("expected a denial for a trust-anchor path")
		}
		if denial.PolicyClass != "trust_anchor" {
			t.Errorf("policy class = %q, want %q", denial.PolicyClass, "trust_anchor")
		}
	})

	t.Run("allows a write outside protected paths", func(t *testing.T) {
		t.Parallel()
		input := ClaudeHookInput{
			ToolName:  "Write",
			CWD:       "/repo",
			ToolInput: map[string]any{"file_path": "/repo/README.md"},
		}
		if denial := BuiltinTrustAnchorDenial(input); denial != nil {
			t.Errorf("expected no denial, got %+v", denial)
		}
	})

	t.Run("ignores read-only tools", func(t *testing.T) {
		t.Parallel()
		input := ClaudeHookInput{
			ToolName:  "Read",
			CWD:       "/repo",
			ToolInput: map[string]any{"file_path": "/repo/internal/safety/command_classifier.go"},
		}
		if denial := BuiltinTrustAnchorDenial(input); denial != nil {
			t.Errorf("expected no denial for a Read tool, got %+v", denial)
		}
	})
}

func TestBuiltinPolicyDenial_TrustAnchorTakesPrecedence(t *testing.T) {
	t.Parallel()
	// A Bash command that both touches an anchor path (via a plain arg, which
	// BuiltinTrustAnchorDenial does not itself inspect) and is destructive
	// should still surface as destructive — this just exercises the
	// composition order (trust-anchor check first, then bash check).
	input := ClaudeHookInput{
		ToolName:  "Bash",
		ToolInput: map[string]any{"command": "rm -rf /"},
	}
	denial := BuiltinPolicyDenial(input)
	if denial == nil || denial.PolicyClass != "destructive" {
		t.Fatalf("got %+v, want a destructive denial", denial)
	}
}

func TestBuiltinInflightReservation(t *testing.T) {
	dir := t.TempDir()
	registryPath := filepath.Join(dir, "registry.jsonl")
	t.Setenv("HOOKRUNNER_INFLIGHT_REGISTRY_PATH", registryPath)

	target := filepath.Join(dir, "shared.go")

	first := ClaudeHookInput{
		ToolName:  "Edit",
		SessionID: "session-A",
		ToolInput: map[string]any{"file_path": target},
	}
	if warn := BuiltinInflightReservation(first); warn != "" {
		t.Errorf("first session should see no overlap, got %q", warn)
	}

	second := ClaudeHookInput{
		ToolName:  "Edit",
		SessionID: "session-B",
		ToolInput: map[string]any{"file_path": target},
	}
	warn := BuiltinInflightReservation(second)
	if warn == "" {
		t.Fatal("second session should see an overlap warning from session-A")
	}

	if _, err := os.Stat(registryPath); err != nil {
		t.Errorf("expected registry file to exist: %v", err)
	}
}

func TestBuiltinInflightReservation_NoSessionID(t *testing.T) {
	t.Parallel()
	input := ClaudeHookInput{
		ToolName:  "Edit",
		ToolInput: map[string]any{"file_path": "/tmp/x.go"},
	}
	if warn := BuiltinInflightReservation(input); warn != "" {
		t.Errorf("expected no-op without a session ID, got %q", warn)
	}
}

func TestBuiltinInflightReservation_IgnoresNonEditTools(t *testing.T) {
	t.Parallel()
	input := ClaudeHookInput{
		ToolName:  "Bash",
		SessionID: "session-A",
		ToolInput: map[string]any{"command": "ls"},
	}
	if warn := BuiltinInflightReservation(input); warn != "" {
		t.Errorf("expected no-op for non-edit tool, got %q", warn)
	}
}
