package hookrunner

// provider_hook_adapter.go — provider hook parity (AFH-36). Maps a provider's
// stream-event type to a Claude-Code hook event so the policy-denial chain fires
// for codex and gemini, not just claude.
//
// W6 correction #2: codex/gemini execute tools MID-STREAM, so an out-of-band
// hook verdict arrives after the tool already ran. Per-tool *prevention* is
// therefore impossible for them; a violated policy class is enforced by
// terminating the session (SIGTERM). claude reads hook verdicts mid-stream and
// can prevent per-tool. EnforcementForDenial encodes that distinction.

import (
	"os"
	"strings"
)

// StreamEventToHookEvent maps a provider stream-event type string to a
// CCHookEvent. ok is false for event types that do not correspond to a hook
// (e.g. plain content deltas).
func StreamEventToHookEvent(eventType string) (CCHookEvent, bool) {
	switch strings.ToLower(strings.TrimSpace(eventType)) {
	case "tool_use", "tool_call", "function_call", "tool", "use_tool":
		return CCPreToolUse, true
	case "tool_result", "tool_output", "function_result", "tool_response":
		return CCPostToolUse, true
	case "agent", "agent_message", "subagent", "subagent_start":
		return CCSubagentStart, true
	case "compact", "compaction", "pre_compact":
		return CCPreCompact, true
	case "result", "done", "complete", "completed", "stop", "session_end":
		return CCStop, true
	case "notification", "notice":
		return CCNotification, true
	default:
		return "", false
	}
}

// IsMidStreamProvider reports whether a provider executes tools mid-stream and
// therefore cannot honor a per-tool hook verdict (codex, gemini).
func IsMidStreamProvider(provider string) bool {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "codex", "gemini":
		return true
	default:
		return false
	}
}

// DenialEnforcement describes how a policy denial is enforced for a provider.
type DenialEnforcement string

const (
	// EnforcePrevent blocks the tool before it runs (claude — reads mid-stream).
	EnforcePrevent DenialEnforcement = "prevent"
	// EnforceTerminate SIGTERMs the session because the tool already executed
	// mid-stream (codex/gemini).
	EnforceTerminate DenialEnforcement = "terminate"
)

// EnforcementForDenial returns how a policy denial must be enforced for a
// provider: prevent (claude) or terminate (codex/gemini).
func EnforcementForDenial(provider string) DenialEnforcement {
	if IsMidStreamProvider(provider) {
		return EnforceTerminate
	}
	return EnforcePrevent
}

// ApprovalAllowlist names the safe launch-time approval modes for a provider
// whose mid-stream tool execution cannot be prevented per-tool (AFH-90).
const (
	// ApprovalAutoEditPromptShell auto-applies file edits but prompts before
	// shell commands — the safe default for codex/gemini, closing the
	// mid-stream shell-exec bypass window.
	ApprovalAutoEditPromptShell = "auto-edit-prompt-shell"
	// ApprovalBypass is the dangerous full-bypass mode (operator-gated).
	ApprovalBypass = "bypass"
)

// isBypassRequest reports whether a requested approval/permission mode is a
// dangerous full bypass.
func isBypassRequest(requested string) bool {
	r := strings.ToLower(strings.TrimSpace(requested))
	switch r {
	case "bypass", "bypasspermissions", "bypass-permissions",
		"danger-full-access", "danger_full_access", "yolo", "full-auto",
		"dangerously-bypass-approvals-and-sandbox", "--dangerously-bypass-approvals-and-sandbox":
		return true
	default:
		return false
	}
}

// ProviderApprovalAllowlist returns the launch-time approval mode to actually
// use for a provider, downgrading a dangerous full-bypass request to the safe
// auto-edit/prompt-shell allowlist for MID-STREAM providers (codex/gemini),
// since their tools cannot be prevented per-tool (W6 #2). The downgrade is
// skipped when the operator sets HOOKRUNNER_ALLOW_PROVIDER_BYPASS. Non-mid-stream
// providers and non-bypass requests are returned unchanged.
func ProviderApprovalAllowlist(provider, requested string) string {
	if !isBypassRequest(requested) {
		return requested
	}
	if !IsMidStreamProvider(provider) {
		return requested
	}
	if strings.TrimSpace(os.Getenv("HOOKRUNNER_ALLOW_PROVIDER_BYPASS")) != "" {
		return requested // operator opted in
	}
	return ApprovalAutoEditPromptShell
}
