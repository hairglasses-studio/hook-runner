package hookrunner

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hairglasses-studio/hook-runner/internal/inflight"
	"github.com/hairglasses-studio/hook-runner/internal/safety"
)

// HookPolicyDenial captures a blocked policy decision plus machine-readable
// diagnostics to help operators differentiate denials from hook failures.
type HookPolicyDenial struct {
	Reason      string
	PolicyClass string
}

// BuiltinBashDestructiveDenial blocks Bash tool calls whose command the
// command-safety classifier flags as destructive, privileged, a force push,
// or a secret-bearing write (see internal/safety.ClassifyCommand). This is a
// direct, worked example of wiring the safety classifier into a PreToolUse
// gate — swap the tool-name check and reason formatting for your own
// policy vocabulary.
func BuiltinBashDestructiveDenial(input ClaudeHookInput) *HookPolicyDenial {
	if input.ToolName != "Bash" {
		return nil
	}
	command := toolInputString(input.ToolInput, "command")
	if command == "" {
		return nil
	}
	classification := safety.ClassifyCommand(command)
	if !classification.ShouldBlock {
		return nil
	}
	return &HookPolicyDenial{
		Reason:      classification.Reason,
		PolicyClass: string(classification.Risk),
	}
}

// BuiltinTrustAnchorDenial blocks Edit/Write/MultiEdit calls that target a
// path internal/safety.IsTrustAnchorPath considers protected (see that
// package's doc comment for the trust-anchor concept). Paths are evaluated
// relative to input.CWD when the tool input path is relative.
func BuiltinTrustAnchorDenial(input ClaudeHookInput) *HookPolicyDenial {
	switch input.ToolName {
	case "Edit", "Write", "MultiEdit", "Replace", "NotebookEdit":
	default:
		return nil
	}
	target := toolInputString(input.ToolInput, "file_path")
	if target == "" {
		target = toolInputString(input.ToolInput, "path")
	}
	if target == "" {
		return nil
	}
	rel := target
	if filepath.IsAbs(target) && input.CWD != "" {
		if r, err := filepath.Rel(input.CWD, target); err == nil {
			rel = r
		}
	}
	if !safety.IsTrustAnchorPath(rel) {
		return nil
	}
	return &HookPolicyDenial{
		Reason:      fmt.Sprintf("refusing to modify trust-anchor path %q without an out-of-band approval", rel),
		PolicyClass: "trust_anchor",
	}
}

// BuiltinPolicyDenial evaluates the built-in blocking policy gates in
// precedence order (trust-anchor first, then destructive-command) and
// returns the first matching deny verdict. Host applications composing
// their own EvaluateHook dispatcher will typically call this first in the
// PreToolUse / PermissionRequest branches, then layer on their own checks.
func BuiltinPolicyDenial(input ClaudeHookInput) *HookPolicyDenial {
	if denial := BuiltinTrustAnchorDenial(input); denial != nil {
		return denial
	}
	if denial := BuiltinBashDestructiveDenial(input); denial != nil {
		return denial
	}
	return nil
}

// inflightRegistryPath resolves the backing file for BuiltinInflightReservation
// from HOOKRUNNER_INFLIGHT_REGISTRY_PATH, falling back to
// internal/inflight.DefaultRegistryPath under $HOME when unset.
func inflightRegistryPath() string {
	return strings.TrimSpace(os.Getenv("HOOKRUNNER_INFLIGHT_REGISTRY_PATH"))
}

// BuiltinInflightReservation wires the file-level in-flight edit registry
// (internal/inflight) into PreToolUse for Edit/Write-family tools. It detects
// when a *different* session already holds an active write reservation on
// the same file — the cross-agent overwrite hazard the registry exists to
// surface — and registers this session's own reservation so peers can see
// it in turn. Advisory only: it returns a warning context string and never
// blocks. Returns "" when the tool is not an edit, the path can't be
// resolved, or there is no session ID to attribute the reservation to.
func BuiltinInflightReservation(input ClaudeHookInput) string {
	switch input.ToolName {
	case "Edit", "Write", "MultiEdit", "Replace", "NotebookEdit":
	default:
		return ""
	}
	sessionID := strings.TrimSpace(input.SessionID)
	if sessionID == "" {
		return "" // no owner → can't reserve or attribute overlaps
	}
	filePath := toolInputString(input.ToolInput, "file_path")
	if filePath == "" {
		filePath = toolInputString(input.ToolInput, "path")
	}
	if filePath == "" {
		return ""
	}
	if !filepath.IsAbs(filePath) {
		cwd := input.CWD
		if cwd == "" {
			cwd, _ = os.Getwd()
		}
		filePath = filepath.Join(cwd, filePath)
	}

	reg, err := inflight.New(inflightRegistryPath())
	if err != nil {
		return ""
	}
	overlaps, err := reg.OverlappingEdits(filePath, sessionID)
	if err != nil {
		return ""
	}
	// Register our own reservation (best-effort) so peer sessions detect us.
	_ = reg.RegisterEdit(filePath, sessionID, inflight.DefaultTTL)

	if len(overlaps) == 0 {
		return ""
	}
	owners := make([]string, 0, len(overlaps))
	for _, e := range overlaps {
		owners = append(owners, e.SessionID)
	}
	return fmt.Sprintf("WARN: %d other session(s) hold an active write reservation on %s (owners: %s). Re-read the file before writing to avoid overwriting peer work in progress.",
		len(overlaps), filePath, strings.Join(owners, ", "))
}
