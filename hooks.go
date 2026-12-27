package hookrunner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/hairglasses-studio/hook-runner/eventbus"
	"github.com/hairglasses-studio/hook-runner/internal/safety"
)

// HookDef defines a single hook to execute on an event.
//
// Two handler types are supported:
//
//   - "command" (default, empty string) — execute Command via sh(1). This is
//     the original behaviour and remains fully backwards-compatible.
//   - "mcp_tool" — invoke an MCP tool in-process via the MCPToolInvoker
//     callback set on the Executor. Command is ignored for this type.
type HookDef struct {
	Name      string                `yaml:"name"`
	Type      string                `yaml:"type"`    // "command" (default) or "mcp_tool"
	Command   string                `yaml:"command"` // used when Type == "command" (or empty)
	Sync      bool                  `yaml:"sync"`    // if true, blocks the action
	Timeout   int                   `yaml:"timeout"` // seconds (default: 5 sync, 30 async)
	Lifecycle HookLifecycleMetadata `yaml:"lifecycle"`
	Budget    HookBudgetPolicy      `yaml:"budget"`
	// mcp_tool fields — only used when Type == "mcp_tool".
	ToolName     string            `yaml:"tool_name"`
	ParamMapping map[string]string `yaml:"param_mapping"`
}

// HookLifecycleEvent is the provider-neutral lifecycle phase a repo hook
// represents. The names intentionally mirror common Claude/Codex/Gemini hook
// phases without exposing provider-specific config shapes in hooks.yaml.
type HookLifecycleEvent string

const (
	HookLifecycleSessionStart HookLifecycleEvent = "session_start"
	HookLifecycleSessionStop  HookLifecycleEvent = "session_stop"
	HookLifecyclePreTool      HookLifecycleEvent = "pre_tool"
	HookLifecyclePostTool     HookLifecycleEvent = "post_tool"
	HookLifecycleNotification HookLifecycleEvent = "notification"
	HookLifecycleBudget       HookLifecycleEvent = "budget"
)

// HookLifecycleMetadata annotates a hook with typed lifecycle intent. Omitted
// fields are defaulted from the host event name and the hook's Sync setting.
type HookLifecycleMetadata struct {
	Event    HookLifecycleEvent `yaml:"event" json:"event,omitempty"`
	Blocking bool               `yaml:"blocking" json:"blocking,omitempty"`
}

// HookBudgetPolicy describes when a cost-bearing helper hook should run.
// Existing hooks have an empty policy and run exactly as before.
type HookBudgetPolicy struct {
	Helper           bool    `yaml:"helper" json:"helper,omitempty"`
	EstimatedCostUSD float64 `yaml:"estimated_cost_usd" json:"estimated_cost_usd,omitempty"`
	MinRemainingUSD  float64 `yaml:"min_remaining_usd" json:"min_remaining_usd,omitempty"`
	SkipOnExceeded   bool    `yaml:"skip_on_exceeded" json:"skip_on_exceeded,omitempty"`
	BlockOnExceeded  bool    `yaml:"block_on_exceeded" json:"block_on_exceeded,omitempty"`
}

// HookConfig maps event types to hook definitions.
type HookConfig struct {
	Hooks map[eventbus.EventType][]HookDef `yaml:"hooks"`
}

// Executor subscribes to the event bus and runs hooks.
type Executor struct {
	bus        *eventbus.Bus
	configs    map[string]*HookConfig // keyed by repo path
	mu         sync.RWMutex
	cancel     context.CancelFunc
	mcpInvoker MCPToolInvoker // optional; nil means mcp_tool hooks are no-ops
}

// NewExecutor creates a hook executor wired to the given event bus.
func NewExecutor(bus *eventbus.Bus) *Executor {
	return &Executor{
		bus:     bus,
		configs: make(map[string]*HookConfig),
	}
}

// LoadConfig reads hooks.yaml for a repo.
// SECURITY: The Command field in hooks.yaml is executed directly by the system shell
// without sanitization. The hooks.yaml file must only contain trusted content
// and its modification should be tightly controlled.
func (e *Executor) LoadConfig(repoPath string) error {
	hooksFile := filepath.Join(repoPath, "hooks.yaml")
	data, err := os.ReadFile(hooksFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // no hooks configured
		}
		return fmt.Errorf("read hooks config: %w", err)
	}

	var cfg HookConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return fmt.Errorf("parse hooks config: %w", err)
	}

	for eventType, hooks := range cfg.Hooks {
		for i, h := range hooks {
			normalized, err := normalizeHookDef(eventType, h)
			if err != nil {
				return fmt.Errorf("hook at index %d for event %s: %w", i, eventType, err)
			}
			cfg.Hooks[eventType][i] = normalized
		}
	}

	e.mu.Lock()
	e.configs[repoPath] = &cfg
	e.mu.Unlock()
	return nil
}

// Start subscribes to the event bus and dispatches hooks.
func (e *Executor) Start() {
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel

	ch := e.bus.Subscribe("hooks-executor")
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case event, ok := <-ch:
				if !ok {
					return
				}
				e.dispatch(event)
			}
		}
	}()
}

// Stop unsubscribes and shuts down the executor.
func (e *Executor) Stop() {
	if e.cancel != nil {
		e.cancel()
	}
	e.bus.Unsubscribe("hooks-executor")
}

func (e *Executor) dispatch(event eventbus.Event) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	for repoPath, cfg := range e.configs {
		hooks, ok := cfg.Hooks[event.Type]
		if !ok {
			continue
		}
		// Only run hooks for events matching this repo (or global events)
		if event.RepoPath != "" && event.RepoPath != repoPath {
			continue
		}
		for _, h := range hooks {
			e.runHook(h, event, repoPath)
		}
	}
}

func (e *Executor) runHook(h HookDef, event eventbus.Event, repoPath string) {
	decision := evaluateHookBudget(h, event)
	blocking := effectiveHookLifecycle(h, event.Type).Blocking
	if !decision.Run {
		if decision.Block {
			slog.Warn("hook budget policy blocked execution", "hook", h.Name, "reason", decision.Reason)
			e.publishHookBlocked(repoPath, event.RepoName, h.Name, decision.Reason)
			return
		}
		slog.Info("hook budget policy skipped execution", "hook", h.Name, "reason", decision.Reason)
		return
	}

	// Dispatch mcp_tool hooks to the dedicated handler.
	if h.Type == "mcp_tool" {
		ctx := context.Background()
		if h.Sync {
			e.runMCPToolHook(ctx, h, event, repoPath)
		} else {
			go e.runMCPToolHook(ctx, h, event, repoPath)
		}
		return
	}

	// --- command hook (default) ---
	timeout := effectiveHookTimeout(h)

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	payload, hasPayload := toolHookPayload(event)
	payloadBody := []byte(nil)
	if hasPayload {
		body, err := payload.JSON()
		if err != nil {
			slog.Warn("hook payload marshal failed", "hook", h.Name, "error", err)
		} else {
			payloadBody = body
		}
	}

	sanitize := func(s string) string {
		return strings.Map(func(r rune) rune {
			if r < 32 || r == '=' || r == '\'' || r == '"' || r == '`' || r == '$' {
				return '_'
			}
			return r
		}, s)
	}

	run := func() {
		defer cancel()
		cmd := exec.Command("sh", "-c", h.Command)
		setCommandProcessGroup(cmd)
		cmd.Dir = repoPath

		lifecycle := effectiveHookLifecycle(h, event.Type)
		env := append(
			os.Environ(),
			"HOOK_EVENT_TYPE="+sanitize(string(event.Type)),
			"HOOK_REPO_NAME="+sanitize(event.RepoName),
			"HOOK_REPO_PATH="+sanitize(event.RepoPath),
			"HOOK_SESSION_ID="+sanitize(event.SessionID),
			"HOOK_PROVIDER="+sanitize(event.Provider),
			"HOOK_NAME="+sanitize(h.Name),
			"HOOK_TYPE="+sanitize(effectiveHookType(h.Type)),
			"HOOK_LIFECYCLE_EVENT="+sanitize(string(lifecycle.Event)),
			"HOOK_BLOCKING="+boolEnv(lifecycle.Blocking),
			"HOOK_BUDGET_HELPER="+boolEnv(h.Budget.helperLike()),
			"HOOK_ESTIMATED_COST_USD="+formatHookFloat(h.Budget.EstimatedCostUSD),
			"HOOK_MIN_REMAINING_USD="+formatHookFloat(h.Budget.MinRemainingUSD),
		)
		if hasPayload {
			for key, value := range payload.Env() {
				env = append(env, key+"="+value)
			}
		}
		cmd.Env = env
		if len(payloadBody) > 0 {
			cmd.Stdin = bytes.NewReader(payloadBody)
		}

		var stdout strings.Builder
		var stderr strings.Builder
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr

		if err := cmd.Start(); err != nil {
			e.hookFailed(h, blocking, repoPath, event.RepoName, "could not start: "+err.Error())
			return
		}
		done := make(chan error, 1)
		go func() {
			done <- cmd.Wait()
		}()
		select {
		case err := <-done:
			if err != nil {
				if hasPayload && e.handleToolHookExit(err, h, event, repoPath, stdout.String(), stderr.String(), blocking) {
					return
				}
				e.hookFailed(h, blocking, repoPath, event.RepoName, describeExit(err, stdout.String(), stderr.String()))
				return
			}
			e.handleHookStdout(h, event, repoPath, stdout.String(), blocking)
		case <-ctx.Done():
			_ = killCommandProcessGroup(cmd)
			<-done
			if ctx.Err() == context.DeadlineExceeded {
				e.hookFailed(h, blocking, repoPath, event.RepoName, fmt.Sprintf("timed out after %s", timeout))
				return
			}
			e.hookFailed(h, blocking, repoPath, event.RepoName, "cancelled: "+ctx.Err().Error())
		}
	}

	if h.Sync {
		run()
	} else {
		go run()
	}
}

func normalizeHookDef(eventType eventbus.EventType, h HookDef) (HookDef, error) {
	if h.Name == "" {
		return h, fmt.Errorf("empty name")
	}
	switch h.Type {
	case "", "command":
		// command type: validate active shell metacharacters and destructive
		// operations while ignoring quoted literals and heredoc bodies.
		if safety.HasActiveShellMetacharacter(h.Command) {
			return h, fmt.Errorf("hook %q contains shell metacharacters", h.Name)
		}
		if reason := safety.DestructiveBlockReason(h.Command); reason != "" {
			return h, fmt.Errorf("hook %q contains destructive command: %s", h.Name, reason)
		}
	case "mcp_tool":
		// mcp_tool type: Command is ignored; tool_name is required.
		if h.ToolName == "" {
			return h, fmt.Errorf("hook %q (type=mcp_tool) has empty tool_name", h.Name)
		}
	default:
		return h, fmt.Errorf("hook %q has unknown type %q (want \"command\" or \"mcp_tool\")", h.Name, h.Type)
	}
	lifecycleEvent, err := normalizeHookLifecycleEvent(h.Lifecycle.Event)
	if err != nil {
		return h, fmt.Errorf("hook %q lifecycle: %w", h.Name, err)
	}
	if lifecycleEvent == "" {
		lifecycleEvent = defaultHookLifecycleEvent(eventType)
	}
	h.Lifecycle.Event = lifecycleEvent
	if h.Sync {
		h.Lifecycle.Blocking = true
	}
	if err := validateHookBudgetPolicy(h.Budget); err != nil {
		return h, fmt.Errorf("hook %q budget: %w", h.Name, err)
	}
	return h, nil
}

func normalizeHookLifecycleEvent(event HookLifecycleEvent) (HookLifecycleEvent, error) {
	switch event {
	case "", HookLifecycleSessionStart, HookLifecycleSessionStop, HookLifecyclePreTool, HookLifecyclePostTool, HookLifecycleNotification, HookLifecycleBudget:
		return event, nil
	case HookLifecycleEvent(CCSessionStart):
		return HookLifecycleSessionStart, nil
	case HookLifecycleEvent(CCStop):
		return HookLifecycleSessionStop, nil
	case "BeforeTool", HookLifecycleEvent(CCPreToolUse):
		return HookLifecyclePreTool, nil
	case "AfterTool", HookLifecycleEvent(CCPostToolUse):
		return HookLifecyclePostTool, nil
	case HookLifecycleEvent(CCNotification):
		return HookLifecycleNotification, nil
	default:
		return "", fmt.Errorf("unknown lifecycle event %q", event)
	}
}

func defaultHookLifecycleEvent(eventType eventbus.EventType) HookLifecycleEvent {
	switch eventType {
	case eventbus.SessionStarted:
		return HookLifecycleSessionStart
	case eventbus.SessionEnded, eventbus.SessionStopped:
		return HookLifecycleSessionStop
	case eventbus.ToolCalled:
		return HookLifecyclePostTool
	case eventbus.BudgetAlert, eventbus.BudgetExceeded:
		return HookLifecycleBudget
	default:
		return HookLifecycleNotification
	}
}

func effectiveHookLifecycle(h HookDef, eventType eventbus.EventType) HookLifecycleMetadata {
	lifecycle := h.Lifecycle
	if lifecycle.Event == "" {
		lifecycle.Event = defaultHookLifecycleEvent(eventType)
	}
	if h.Sync {
		lifecycle.Blocking = true
	}
	return lifecycle
}

func validateHookBudgetPolicy(policy HookBudgetPolicy) error {
	if policy.EstimatedCostUSD < 0 {
		return fmt.Errorf("estimated_cost_usd must be non-negative")
	}
	if policy.MinRemainingUSD < 0 {
		return fmt.Errorf("min_remaining_usd must be non-negative")
	}
	if policy.SkipOnExceeded && policy.BlockOnExceeded {
		return fmt.Errorf("skip_on_exceeded and block_on_exceeded are mutually exclusive")
	}
	return nil
}

func effectiveHookType(raw string) string {
	if raw == "" {
		return "command"
	}
	return raw
}

func effectiveHookTimeout(h HookDef) time.Duration {
	if h.Timeout != 0 {
		return time.Duration(h.Timeout) * time.Second
	}
	if h.Type == "mcp_tool" {
		return 60 * time.Second
	}
	if h.Sync {
		return 5 * time.Second
	}
	return 30 * time.Second
}

func (p HookBudgetPolicy) active() bool {
	return p.Helper || p.EstimatedCostUSD > 0 || p.MinRemainingUSD > 0 || p.SkipOnExceeded || p.BlockOnExceeded
}

func (p HookBudgetPolicy) helperLike() bool {
	return p.Helper || p.EstimatedCostUSD > 0 || p.MinRemainingUSD > 0
}

type hookBudgetDecision struct {
	Run    bool
	Block  bool
	Reason string
}

func evaluateHookBudget(h HookDef, event eventbus.Event) hookBudgetDecision {
	policy := h.Budget
	if !policy.active() {
		return hookBudgetDecision{Run: true}
	}
	state := hookBudgetStateFromEvent(event)
	insufficient := state.Exceeded
	required := policy.EstimatedCostUSD + policy.MinRemainingUSD
	if required > 0 && state.RemainingKnown && state.RemainingUSD < required {
		insufficient = true
	}
	if !insufficient {
		return hookBudgetDecision{Run: true}
	}
	reason := hookBudgetReason(h.Name, policy, state)
	if policy.BlockOnExceeded {
		return hookBudgetDecision{Run: false, Block: true, Reason: reason}
	}
	if policy.SkipOnExceeded || policy.helperLike() {
		return hookBudgetDecision{Run: false, Reason: reason}
	}
	return hookBudgetDecision{Run: true}
}

type hookBudgetState struct {
	RemainingKnown bool
	RemainingUSD   float64
	Exceeded       bool
}

func hookBudgetStateFromEvent(event eventbus.Event) hookBudgetState {
	state := hookBudgetState{
		Exceeded: event.Type == eventbus.BudgetExceeded || hookDataBool(event.Data, "budget_exceeded"),
	}
	if remaining, ok := hookDataFloat(event.Data, "remaining_budget_usd", "budget_remaining_usd", "remaining_usd"); ok {
		state.RemainingKnown = true
		state.RemainingUSD = remaining
		if remaining <= 0 {
			state.Exceeded = true
		}
		return state
	}
	budget, hasBudget := hookDataFloat(event.Data, "budget_usd", "max_budget_usd", "budget_cap_usd")
	spent, hasSpent := hookDataFloat(event.Data, "spent_usd", "total_spent_usd", "total_cost_usd")
	if hasBudget && hasSpent {
		state.RemainingKnown = true
		state.RemainingUSD = budget - spent
		if budget > 0 && spent >= budget {
			state.Exceeded = true
		}
	}
	return state
}

func hookBudgetReason(name string, policy HookBudgetPolicy, state hookBudgetState) string {
	parts := []string{fmt.Sprintf("hook %q skipped by budget policy", name)}
	if policy.BlockOnExceeded {
		parts[0] = fmt.Sprintf("hook %q blocked by budget policy", name)
	}
	if state.RemainingKnown {
		parts = append(parts, fmt.Sprintf("remaining=$%s", formatHookFloat(state.RemainingUSD)))
	}
	if policy.EstimatedCostUSD > 0 {
		parts = append(parts, fmt.Sprintf("estimated=$%s", formatHookFloat(policy.EstimatedCostUSD)))
	}
	if policy.MinRemainingUSD > 0 {
		parts = append(parts, fmt.Sprintf("min_remaining=$%s", formatHookFloat(policy.MinRemainingUSD)))
	}
	return strings.Join(parts, " ")
}

func boolEnv(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

func formatHookFloat(v float64) string {
	return strconv.FormatFloat(v, 'f', -1, 64)
}

// hookFailed records that a hook could not run to a verdict. A blocking hook
// fails closed: the failure is published as a HookBlocked event whose reason
// names the cause. A non-blocking hook only logs.
func (e *Executor) hookFailed(h HookDef, blocking bool, repoPath, repoName, cause string) {
	slog.Error("hook failed", "hook", h.Name, "blocking", blocking, "cause", cause)
	if !blocking {
		return
	}
	e.publishHookBlocked(repoPath, repoName, h.Name, fmt.Sprintf("blocking hook %q failed closed: %s", h.Name, cause))
}

// describeExit names why a command hook that started did not exit 0. The
// shell reports a missing script as 127 and a script it cannot execute as 126.
func describeExit(err error, stdout, stderr string) string {
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return "wait failed: " + err.Error()
	}
	code := exitErr.ExitCode()
	var desc string
	switch code {
	case 127:
		desc = "exited with status 127 (command or script not found)"
	case 126:
		desc = "exited with status 126 (command or script not executable)"
	case -1:
		desc = "terminated by signal: " + exitErr.Error()
	default:
		desc = fmt.Sprintf("exited with status %d", code)
	}
	detail := strings.TrimSpace(stderr)
	if detail == "" {
		detail = strings.TrimSpace(stdout)
	}
	if len(detail) > 200 {
		detail = detail[:200] + "..."
	}
	if detail != "" {
		desc += ": " + detail
	}
	return desc
}

func (e *Executor) handleHookStdout(h HookDef, event eventbus.Event, repoPath, raw string, blocking bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return
	}
	if !strings.HasPrefix(trimmed, "{") {
		return
	}
	verdict, parseErr := ParseHookOutput([]byte(trimmed))
	if parseErr != nil {
		slog.Warn("hook stdout not valid verdict JSON", "hook", h.Name, "error", parseErr)
		if blocking {
			e.hookFailed(h, blocking, repoPath, event.RepoName, "unparsable verdict output: "+parseErr.Error())
		}
		return
	}
	if blocking {
		switch verdict.Decision {
		case "", "approve", "ask", "block":
		default:
			e.hookFailed(h, blocking, repoPath, event.RepoName, fmt.Sprintf("unrecognized verdict decision %q", verdict.Decision))
			return
		}
	}
	if verdict.Decision == "block" {
		reason := verdict.Reason
		if reason == "" {
			reason = fmt.Sprintf("hook %q blocked event %s", h.Name, event.Type)
		}
		slog.Warn("hook verdict: blocked", "hook", h.Name, "reason", reason)
		e.publishHookBlocked(repoPath, event.RepoName, h.Name, reason)
		return
	}
	if verdict.Decision != "" {
		slog.Info("hook verdict", "hook", h.Name, "decision", verdict.Decision)
	}
}

func (e *Executor) handleToolHookExit(err error, h HookDef, event eventbus.Event, repoPath, stdout, stderr string, blocking bool) bool {
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return false
	}
	message := strings.TrimSpace(stdout)
	if message == "" {
		message = strings.TrimSpace(stderr)
	}
	switch exitErr.ExitCode() {
	case 2:
		if message == "" {
			message = fmt.Sprintf("hook %q denied tool execution", h.Name)
		}
		slog.Warn("hook verdict: blocked", "hook", h.Name, "reason", message, "event", event.Type)
		e.publishHookBlocked(repoPath, event.RepoName, h.Name, message)
		return true
	default:
		if blocking {
			return false
		}
		if message == "" {
			message = fmt.Sprintf("hook %q exited with status %d; allowing execution to continue", h.Name, exitErr.ExitCode())
		}
		slog.Warn("hook returned non-zero status", "hook", h.Name, "status", exitErr.ExitCode(), "message", message)
		return true
	}
}

func (e *Executor) publishHookBlocked(repoPath, repoName, hookName, reason string) {
	if e.bus == nil {
		return
	}
	e.bus.Publish(eventbus.Event{
		Type:     eventbus.HookBlocked,
		RepoPath: repoPath,
		RepoName: repoName,
		Data: map[string]any{
			"hook":   hookName,
			"reason": reason,
		},
	})
}

type toolHookPayloadData struct {
	HookEventName string `json:"hook_event_name"`
	ToolName      string `json:"tool_name"`
	ToolInputJSON string `json:"tool_input_json"`
	ToolOutput    string `json:"tool_output,omitempty"`
	ToolIsError   bool   `json:"tool_result_is_error"`
}

func newToolHookPayload(toolName, toolInputJSON, toolOutput string, toolIsError bool) toolHookPayloadData {
	return toolHookPayloadData{
		HookEventName: "PostToolUse",
		ToolName:      toolName,
		ToolInputJSON: toolInputJSON,
		ToolOutput:    toolOutput,
		ToolIsError:   toolIsError,
	}
}

func (p toolHookPayloadData) JSON() ([]byte, error) {
	return json.Marshal(p)
}

func (p toolHookPayloadData) Env() map[string]string {
	isError := "0"
	if p.ToolIsError {
		isError = "1"
	}
	return map[string]string{
		"HOOK_EVENT_NAME":      p.HookEventName,
		"HOOK_TOOL_NAME":       p.ToolName,
		"HOOK_TOOL_INPUT":      p.ToolInputJSON,
		"HOOK_TOOL_INPUT_JSON": p.ToolInputJSON,
		"HOOK_TOOL_OUTPUT":     p.ToolOutput,
		"HOOK_TOOL_IS_ERROR":   isError,
	}
}

func toolHookPayload(event eventbus.Event) (toolHookPayloadData, bool) {
	if event.Type != eventbus.ToolCalled {
		return toolHookPayloadData{}, false
	}
	toolName := hookDataString(event.Data, "tool")
	if toolName == "" {
		toolName = hookDataString(event.Data, "name")
	}
	toolInputJSON := hookDataString(event.Data, "tool_input_json")
	if toolInputJSON == "" {
		if raw, ok := event.Data["tool_input"]; ok {
			data, err := json.Marshal(raw)
			if err == nil {
				toolInputJSON = string(data)
			}
		}
	}
	if toolInputJSON == "" {
		toolInputJSON = "{}"
	}
	payload := newToolHookPayload(
		toolName,
		toolInputJSON,
		hookDataString(event.Data, "tool_output"),
		hookDataBool(event.Data, "tool_result_is_error"),
	)
	return payload, true
}

func hookDataString(data map[string]any, key string) string {
	if len(data) == 0 {
		return ""
	}
	value, ok := data[key]
	if !ok {
		return ""
	}
	asString, ok := value.(string)
	if !ok {
		return ""
	}
	return asString
}

func hookDataBool(data map[string]any, key string) bool {
	if len(data) == 0 {
		return false
	}
	value, ok := data[key]
	if !ok {
		return false
	}
	asBool, ok := value.(bool)
	if !ok {
		return false
	}
	return asBool
}

func hookDataFloat(data map[string]any, keys ...string) (float64, bool) {
	if len(data) == 0 {
		return 0, false
	}
	for _, key := range keys {
		value, ok := data[key]
		if !ok {
			continue
		}
		switch v := value.(type) {
		case float64:
			return v, true
		case float32:
			return float64(v), true
		case int:
			return float64(v), true
		case int8:
			return float64(v), true
		case int16:
			return float64(v), true
		case int32:
			return float64(v), true
		case int64:
			return float64(v), true
		case uint:
			return float64(v), true
		case uint8:
			return float64(v), true
		case uint16:
			return float64(v), true
		case uint32:
			return float64(v), true
		case uint64:
			return float64(v), true
		case json.Number:
			parsed, err := v.Float64()
			if err == nil {
				return parsed, true
			}
		case string:
			parsed, err := strconv.ParseFloat(strings.TrimPrefix(strings.TrimSpace(v), "$"), 64)
			if err == nil {
				return parsed, true
			}
		}
	}
	return 0, false
}
