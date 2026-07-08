package hookrunner

import "testing"

func TestProviderApprovalAllowlist_DowngradesMidStreamBypass(t *testing.T) {
	t.Setenv("HOOKRUNNER_ALLOW_PROVIDER_BYPASS", "")
	for _, p := range []string{"codex", "gemini"} {
		got := ProviderApprovalAllowlist(p, "dangerously-bypass-approvals-and-sandbox")
		if got != ApprovalAutoEditPromptShell {
			t.Errorf("%s bypass should downgrade to %q, got %q", p, ApprovalAutoEditPromptShell, got)
		}
	}
}

func TestProviderApprovalAllowlist_ClaudeUnchanged(t *testing.T) {
	t.Setenv("HOOKRUNNER_ALLOW_PROVIDER_BYPASS", "")
	// claude can prevent per-tool, so a bypass request is not downgraded here.
	if got := ProviderApprovalAllowlist("claude", "bypass"); got != "bypass" {
		t.Fatalf("claude bypass should be unchanged, got %q", got)
	}
}

func TestProviderApprovalAllowlist_NonBypassUnchanged(t *testing.T) {
	t.Setenv("HOOKRUNNER_ALLOW_PROVIDER_BYPASS", "")
	if got := ProviderApprovalAllowlist("codex", "auto"); got != "auto" {
		t.Fatalf("non-bypass request should be unchanged, got %q", got)
	}
}

func TestProviderApprovalAllowlist_OperatorOptIn(t *testing.T) {
	t.Setenv("HOOKRUNNER_ALLOW_PROVIDER_BYPASS", "1")
	if got := ProviderApprovalAllowlist("codex", "yolo"); got != "yolo" {
		t.Fatalf("operator opt-in should preserve bypass, got %q", got)
	}
}
