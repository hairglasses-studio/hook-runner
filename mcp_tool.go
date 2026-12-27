package hookrunner

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/hairglasses-studio/hook-runner/eventbus"
)

// MCPToolInvoker is a callback for invoking an MCP tool by name with a set of
// resolved parameters. It returns a HookResult so the caller can treat the
// invocation like any other hook execution.
//
// The invoker is provided by the MCP server at initialization time via
// Executor.SetMCPInvoker. Using a callback (rather than a direct import of
// internal/mcpserver) avoids a circular dependency.
type MCPToolInvoker func(ctx context.Context, toolName string, params map[string]any) (*HookResult, error)

// SetMCPInvoker installs the MCP tool invoker on the executor. Calling it
// multiple times replaces the previous invoker. Thread-safe via e.mu.
func (e *Executor) SetMCPInvoker(inv MCPToolInvoker) {
	e.mu.Lock()
	e.mcpInvoker = inv
	e.mu.Unlock()
}

// runMCPToolHook resolves template parameters from the event payload and
// invokes the named MCP tool via the executor's MCPToolInvoker.
//
// Graceful degradation: if no invoker is set, the hook is a no-op (logged at
// Info level) so existing deployments without an invoker do not break.
func (e *Executor) runMCPToolHook(ctx context.Context, h HookDef, event eventbus.Event, repoPath string) {
	e.mu.RLock()
	inv := e.mcpInvoker
	e.mu.RUnlock()

	blocking := effectiveHookLifecycle(h, event.Type).Blocking

	if inv == nil {
		if blocking {
			e.hookFailed(h, blocking, repoPath, event.RepoName, "no MCPToolInvoker set")
			return
		}
		slog.Info("mcp_tool hook skipped: no MCPToolInvoker set",
			"hook", h.Name, "tool", h.ToolName)
		return
	}

	def := MCPToolHookDef{
		ToolName:     h.ToolName,
		ParamMapping: h.ParamMapping,
		Timeout:      h.Timeout,
	}

	timeout := time.Duration(h.Timeout) * time.Second
	if timeout == 0 {
		timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	payload := buildMCPEventPayload(event)
	params, err := def.ResolveParams(payload)
	if err != nil {
		slog.Error("mcp_tool hook param resolution failed",
			"hook", h.Name, "error", err)
		if blocking {
			e.hookFailed(h, blocking, repoPath, event.RepoName, "param resolution failed: "+err.Error())
		}
		return
	}

	result, err := inv(ctx, h.ToolName, params)
	if err != nil {
		slog.Error("mcp_tool hook invocation failed",
			"hook", h.Name, "tool", h.ToolName, "error", err)
		if blocking {
			cause := "invocation failed: " + err.Error()
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
				cause = fmt.Sprintf("timed out after %s", timeout)
			}
			e.hookFailed(h, blocking, repoPath, event.RepoName, cause)
		}
		return
	}
	if result == nil {
		if blocking {
			e.hookFailed(h, blocking, repoPath, event.RepoName, "invoker returned no result")
		}
		return
	}

	// Propagate block decisions the same way command hooks do.
	if result.ExitCode == 2 {
		reason := result.Stdout
		if reason == "" {
			reason = result.Stderr
		}
		if reason == "" {
			reason = fmt.Sprintf("mcp_tool hook %q blocked event %s", h.Name, event.Type)
		}
		slog.Warn("mcp_tool hook verdict: blocked",
			"hook", h.Name, "tool", h.ToolName, "reason", reason)
		e.publishHookBlocked(repoPath, event.RepoName, h.Name, reason)
		return
	}
	if result.Err != nil {
		slog.Error("mcp_tool hook returned error",
			"hook", h.Name, "tool", h.ToolName, "error", result.Err)
		if blocking {
			e.hookFailed(h, blocking, repoPath, event.RepoName, "tool returned error: "+result.Err.Error())
		}
		return
	}
	if blocking && result.ExitCode != 0 {
		e.hookFailed(h, blocking, repoPath, event.RepoName, fmt.Sprintf("tool exited with status %d", result.ExitCode))
	}
}

// MCPToolHookDef carries the mcp_tool-specific configuration extracted from a
// HookDef. It is used to resolve template parameters independently of the
// broader HookDef struct.
type MCPToolHookDef struct {
	ToolName     string            `yaml:"tool_name"     json:"tool_name"`
	ParamMapping map[string]string `yaml:"param_mapping" json:"param_mapping"` // tool param → template expression
	Timeout      int               `yaml:"timeout"       json:"timeout"`       // seconds
}

// ResolveParams evaluates every entry in ParamMapping against the given event
// payload map and returns the resolved parameter map. Template expressions of
// the form ${dot.separated.path} are resolved by walking the nested payload;
// all other values are passed through as literals.
func (d *MCPToolHookDef) ResolveParams(eventPayload map[string]any) (map[string]any, error) {
	out := make(map[string]any, len(d.ParamMapping))
	for param, tmpl := range d.ParamMapping {
		val, err := resolveTemplate(tmpl, eventPayload)
		if err != nil {
			return nil, fmt.Errorf("param %q: %w", param, err)
		}
		out[param] = val
	}
	return out, nil
}

// resolveTemplate evaluates a single template expression against the data map.
// If tmpl does not start with "${", it is returned as a literal string.
// Otherwise the path inside ${...} is split on "." and walked through the
// nested map hierarchy. Returns an error if the path cannot be resolved.
func resolveTemplate(tmpl string, data map[string]any) (any, error) {
	if !strings.HasPrefix(tmpl, "${") {
		return tmpl, nil
	}
	if !strings.HasSuffix(tmpl, "}") {
		return nil, fmt.Errorf("malformed template %q: missing closing }", tmpl)
	}
	path := tmpl[2 : len(tmpl)-1]
	if path == "" {
		return nil, fmt.Errorf("empty template path in %q", tmpl)
	}
	parts := strings.Split(path, ".")
	var current any = data
	for i, part := range parts {
		m, ok := current.(map[string]any)
		if !ok {
			walked := strings.Join(parts[:i], ".")
			return nil, fmt.Errorf("path %q: at %q: intermediate value is not a map (got %T)", path, walked, current)
		}
		val, exists := m[part]
		if !exists {
			return nil, fmt.Errorf("path %q: key %q not found", path, part)
		}
		current = val
	}
	return current, nil
}

// buildMCPEventPayload constructs the two-level payload map passed to
// template resolution. The top-level "event" key contains the standard event
// fields; for tool.called events a "tool_input" key is also populated with a
// copy of event.Data.
func buildMCPEventPayload(event eventbus.Event) map[string]any {
	eventMap := map[string]any{
		"type":       string(event.Type),
		"repo_path":  event.RepoPath,
		"repo_name":  event.RepoName,
		"session_id": event.SessionID,
		"provider":   event.Provider,
	}
	for k, v := range event.Data {
		eventMap[k] = v
	}
	payload := map[string]any{"event": eventMap}
	if event.Type == eventbus.ToolCalled && len(event.Data) > 0 {
		toolInput := make(map[string]any, len(event.Data))
		for k, v := range event.Data {
			toolInput[k] = v
		}
		payload["tool_input"] = toolInput
	}
	return payload
}
