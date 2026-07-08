package hookrunner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/hairglasses-studio/hook-runner/eventbus"
)

// ---------------------------------------------------------------------------
// resolveTemplate
// ---------------------------------------------------------------------------

func TestResolveTemplate_Literal(t *testing.T) {
	t.Parallel()
	data := map[string]any{"key": "value"}
	got, err := resolveTemplate("literal string", data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "literal string" {
		t.Errorf("got %v, want %q", got, "literal string")
	}
}

func TestResolveTemplate_SimplePath(t *testing.T) {
	t.Parallel()
	data := map[string]any{"repo_path": "/tmp/repo"}
	got, err := resolveTemplate("${repo_path}", data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "/tmp/repo" {
		t.Errorf("got %v, want %q", got, "/tmp/repo")
	}
}

func TestResolveTemplate_NestedPath(t *testing.T) {
	t.Parallel()
	data := map[string]any{
		"event": map[string]any{
			"repo_path": "/home/testuser/repo",
		},
	}
	got, err := resolveTemplate("${event.repo_path}", data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "/home/testuser/repo" {
		t.Errorf("got %v, want %q", got, "/home/testuser/repo")
	}
}

func TestResolveTemplate_DeepNested(t *testing.T) {
	t.Parallel()
	data := map[string]any{
		"tool_input": map[string]any{
			"nested": map[string]any{
				"file_path": "/src/main.go",
			},
		},
	}
	got, err := resolveTemplate("${tool_input.nested.file_path}", data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "/src/main.go" {
		t.Errorf("got %v, want %q", got, "/src/main.go")
	}
}

func TestResolveTemplate_MissingKey(t *testing.T) {
	t.Parallel()
	data := map[string]any{"present": "yes"}
	_, err := resolveTemplate("${missing.key}", data)
	if err == nil {
		t.Fatal("expected error for missing key, got nil")
	}
}

func TestResolveTemplate_MalformedTemplate(t *testing.T) {
	t.Parallel()
	data := map[string]any{}
	_, err := resolveTemplate("${no_closing_brace", data)
	if err == nil {
		t.Fatal("expected error for malformed template, got nil")
	}
}

func TestResolveTemplate_EmptyPath(t *testing.T) {
	t.Parallel()
	data := map[string]any{}
	_, err := resolveTemplate("${}", data)
	if err == nil {
		t.Fatal("expected error for empty path, got nil")
	}
}

func TestResolveTemplate_IntermediateNotMap(t *testing.T) {
	t.Parallel()
	data := map[string]any{
		"event": "not-a-map",
	}
	_, err := resolveTemplate("${event.repo_path}", data)
	if err == nil {
		t.Fatal("expected error when intermediate is not a map, got nil")
	}
}

// ---------------------------------------------------------------------------
// MCPToolHookDef.ResolveParams
// ---------------------------------------------------------------------------

func TestResolveParams_FullMapping(t *testing.T) {
	t.Parallel()
	def := MCPToolHookDef{
		ToolName: "my_tool",
		ParamMapping: map[string]string{
			"step":    "tool.called",
			"event":   "${event.type}",
			"context": "${tool_input.file_path}",
			"outcome": "audit_logged",
		},
	}
	payload := map[string]any{
		"event": map[string]any{
			"type": "tool.called",
		},
		"tool_input": map[string]any{
			"file_path": "/src/handler.go",
		},
	}
	params, err := def.ResolveParams(payload)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if params["step"] != "tool.called" {
		t.Errorf("step = %v, want %q", params["step"], "tool.called")
	}
	if params["event"] != "tool.called" {
		t.Errorf("event = %v, want %q", params["event"], "tool.called")
	}
	if params["context"] != "/src/handler.go" {
		t.Errorf("context = %v, want %q", params["context"], "/src/handler.go")
	}
	if params["outcome"] != "audit_logged" {
		t.Errorf("outcome = %v, want %q", params["outcome"], "audit_logged")
	}
}

func TestResolveParams_PartialMapping(t *testing.T) {
	t.Parallel()
	def := MCPToolHookDef{
		ToolName: "my_tool",
		ParamMapping: map[string]string{
			"repo": "${event.repo_path}",
		},
	}
	payload := map[string]any{
		"event": map[string]any{
			"repo_path": "/tmp/myrepo",
		},
	}
	params, err := def.ResolveParams(payload)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(params) != 1 {
		t.Errorf("params len = %d, want 1", len(params))
	}
	if params["repo"] != "/tmp/myrepo" {
		t.Errorf("repo = %v, want %q", params["repo"], "/tmp/myrepo")
	}
}

func TestResolveParams_EmptyMapping(t *testing.T) {
	t.Parallel()
	def := MCPToolHookDef{
		ToolName:     "my_tool",
		ParamMapping: map[string]string{},
	}
	params, err := def.ResolveParams(map[string]any{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(params) != 0 {
		t.Errorf("expected empty params, got %v", params)
	}
}

func TestResolveParams_MissingPath(t *testing.T) {
	t.Parallel()
	def := MCPToolHookDef{
		ToolName: "my_tool",
		ParamMapping: map[string]string{
			"x": "${does.not.exist}",
		},
	}
	_, err := def.ResolveParams(map[string]any{})
	if err == nil {
		t.Fatal("expected error for missing path, got nil")
	}
}

// ---------------------------------------------------------------------------
// buildMCPEventPayload
// ---------------------------------------------------------------------------

func TestBuildMCPEventPayload_ToolCalled(t *testing.T) {
	t.Parallel()
	event := eventbus.Event{
		Type:      eventbus.ToolCalled,
		RepoPath:  "/tmp/repo",
		RepoName:  "myrepo",
		SessionID: "sess-1",
		Provider:  "claude",
		Data: map[string]any{
			"file_path": "/src/foo.go",
		},
	}
	payload := buildMCPEventPayload(event)

	eventMap, ok := payload["event"].(map[string]any)
	if !ok {
		t.Fatal("payload[\"event\"] is not a map")
	}
	if eventMap["repo_path"] != "/tmp/repo" {
		t.Errorf("event.repo_path = %v, want %q", eventMap["repo_path"], "/tmp/repo")
	}
	if eventMap["type"] != string(eventbus.ToolCalled) {
		t.Errorf("event.type = %v, want %q", eventMap["type"], eventbus.ToolCalled)
	}

	toolInput, ok := payload["tool_input"].(map[string]any)
	if !ok {
		t.Fatal("payload[\"tool_input\"] is not a map")
	}
	if toolInput["file_path"] != "/src/foo.go" {
		t.Errorf("tool_input.file_path = %v, want %q", toolInput["file_path"], "/src/foo.go")
	}
}

func TestBuildMCPEventPayload_NonToolCalled(t *testing.T) {
	t.Parallel()
	event := eventbus.Event{
		Type:     eventbus.SessionStarted,
		RepoPath: "/tmp/repo",
	}
	payload := buildMCPEventPayload(event)
	if _, ok := payload["tool_input"]; ok {
		t.Error("tool_input should not be present for non-tool.called events")
	}
}

// ---------------------------------------------------------------------------
// Executor.SetMCPInvoker / runMCPToolHook (integration)
// ---------------------------------------------------------------------------

func TestExecutor_MCPToolHook_NoInvoker(t *testing.T) {
	t.Parallel()
	// Without an invoker, mcp_tool hooks must be a no-op (no panic).
	bus := eventbus.NewBus()
	e := NewExecutor(bus)

	h := HookDef{
		Name:     "audit",
		Type:     "mcp_tool",
		ToolName: "example_policy_decision_record",
		Sync:     true,
		Timeout:  5,
	}
	event := eventbus.Event{
		Type:     eventbus.ToolCalled,
		RepoPath: "/tmp/repo",
		RepoName: "repo",
	}
	// Should not panic or block.
	e.runMCPToolHook(context.Background(), h, event, "/tmp/repo")
}

func TestExecutor_MCPToolHook_InvokerCalled(t *testing.T) {
	t.Parallel()
	bus := eventbus.NewBus()
	e := NewExecutor(bus)

	var mu sync.Mutex
	var capturedTool string
	var capturedParams map[string]any

	e.SetMCPInvoker(func(_ context.Context, toolName string, params map[string]any) (*HookResult, error) {
		mu.Lock()
		capturedTool = toolName
		capturedParams = params
		mu.Unlock()
		return &HookResult{Name: toolName, ExitCode: 0}, nil
	})

	h := HookDef{
		Name:     "audit",
		Type:     "mcp_tool",
		ToolName: "my_tool",
		ParamMapping: map[string]string{
			"step":  "tool.called",
			"event": "${event.type}",
		},
		Sync:    true,
		Timeout: 5,
	}
	event := eventbus.Event{
		Type:     eventbus.ToolCalled,
		RepoPath: "/tmp/repo",
		RepoName: "repo",
	}
	e.runMCPToolHook(context.Background(), h, event, "/tmp/repo")

	mu.Lock()
	defer mu.Unlock()
	if capturedTool != "my_tool" {
		t.Errorf("invoker called with tool %q, want %q", capturedTool, "my_tool")
	}
	if capturedParams["step"] != "tool.called" {
		t.Errorf("step param = %v, want %q", capturedParams["step"], "tool.called")
	}
	if capturedParams["event"] != string(eventbus.ToolCalled) {
		t.Errorf("event param = %v, want %q", capturedParams["event"], eventbus.ToolCalled)
	}
}

func TestExecutor_MCPToolHook_InvokerError(t *testing.T) {
	t.Parallel()
	// A failing invoker should not panic; the error is logged and the hook is a
	// no-op from the caller's perspective.
	bus := eventbus.NewBus()
	e := NewExecutor(bus)
	e.SetMCPInvoker(func(_ context.Context, _ string, _ map[string]any) (*HookResult, error) {
		return nil, errors.New("simulated invoker error")
	})

	h := HookDef{
		Name:     "fail",
		Type:     "mcp_tool",
		ToolName: "broken_tool",
		Sync:     true,
	}
	event := eventbus.Event{Type: eventbus.SessionStarted}
	// Must not panic.
	e.runMCPToolHook(context.Background(), h, event, "/tmp/repo")
}

func TestExecutor_MCPToolHook_BlockPublished(t *testing.T) {
	t.Parallel()
	bus := eventbus.NewBus()
	watcher := bus.Subscribe("test-watcher")
	defer bus.Unsubscribe("test-watcher")

	e := NewExecutor(bus)
	e.SetMCPInvoker(func(_ context.Context, _ string, _ map[string]any) (*HookResult, error) {
		return &HookResult{ExitCode: 2, Stdout: "blocked by policy"}, nil
	})

	h := HookDef{
		Name:     "block",
		Type:     "mcp_tool",
		ToolName: "policy_tool",
		Sync:     true,
	}
	event := eventbus.Event{
		Type:     eventbus.ToolCalled,
		RepoPath: "/tmp/repo",
		RepoName: "repo",
	}
	e.runMCPToolHook(context.Background(), h, event, "/tmp/repo")

	select {
	case evt := <-watcher:
		if evt.Type != eventbus.HookBlocked {
			t.Fatalf("event type = %v, want HookBlocked", evt.Type)
		}
		if evt.Data["hook"] != "block" {
			t.Errorf("hook name = %v, want %q", evt.Data["hook"], "block")
		}
		reason, _ := evt.Data["reason"].(string)
		if reason == "" {
			t.Error("expected non-empty block reason")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for HookBlocked event")
	}
}

func TestExecutor_MCPToolHook_TimeoutEnforced(t *testing.T) {
	t.Parallel()
	bus := eventbus.NewBus()
	e := NewExecutor(bus)
	e.SetMCPInvoker(func(ctx context.Context, _ string, _ map[string]any) (*HookResult, error) {
		// Block until the context is cancelled.
		<-ctx.Done()
		return nil, ctx.Err()
	})

	h := HookDef{
		Name:     "slow",
		Type:     "mcp_tool",
		ToolName: "slow_tool",
		Timeout:  0, // triggers 60s default — we cancel parent ctx early
		Sync:     true,
	}
	event := eventbus.Event{Type: eventbus.SessionStarted}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	// Must return within the parent deadline, not block forever.
	e.runMCPToolHook(ctx, h, event, "/tmp/repo")
}

// ---------------------------------------------------------------------------
// LoadConfig: mcp_tool type validation
// ---------------------------------------------------------------------------

func TestLoadConfig_MCPToolHook_Valid(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	yaml := `hooks:
  tool.called:
    - name: audit
      type: mcp_tool
      tool_name: example_policy_decision_record
      param_mapping:
        step: "tool.called"
        event: "${event.type}"
      sync: true
      timeout: 10
`
	_ = os.WriteFile(filepath.Join(dir, "hooks.yaml"), []byte(yaml), 0o644)

	bus := eventbus.NewBus()
	e := NewExecutor(bus)
	if err := e.LoadConfig(dir); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	e.mu.RLock()
	cfg := e.configs[dir]
	e.mu.RUnlock()

	hooks := cfg.Hooks[eventbus.ToolCalled]
	if len(hooks) != 1 {
		t.Fatalf("hooks count = %d, want 1", len(hooks))
	}
	h := hooks[0]
	if h.Type != "mcp_tool" {
		t.Errorf("hook type = %q, want %q", h.Type, "mcp_tool")
	}
	if h.ToolName != "example_policy_decision_record" {
		t.Errorf("tool_name = %q, want %q", h.ToolName, "example_policy_decision_record")
	}
}

func TestLoadConfig_MCPToolHook_MissingToolName(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	yaml := `hooks:
  session.started:
    - name: broken
      type: mcp_tool
`
	_ = os.WriteFile(filepath.Join(dir, "hooks.yaml"), []byte(yaml), 0o644)

	bus := eventbus.NewBus()
	e := NewExecutor(bus)
	if err := e.LoadConfig(dir); err == nil {
		t.Fatal("expected error for missing tool_name, got nil")
	}
}

func TestLoadConfig_UnknownHookType(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	yaml := `hooks:
  session.started:
    - name: weird
      type: unknown_type
      command: echo hello
`
	_ = os.WriteFile(filepath.Join(dir, "hooks.yaml"), []byte(yaml), 0o644)

	bus := eventbus.NewBus()
	e := NewExecutor(bus)
	if err := e.LoadConfig(dir); err == nil {
		t.Fatal("expected error for unknown hook type, got nil")
	}
}

// ---------------------------------------------------------------------------
// End-to-end dispatch: mcp_tool hook via event bus
// ---------------------------------------------------------------------------

func TestDispatch_MCPToolHook_AsyncViaEventBus(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	yaml := `hooks:
  tool.called:
    - name: audit
      type: mcp_tool
      tool_name: my_async_tool
      sync: false
      timeout: 5
`
	_ = os.WriteFile(filepath.Join(dir, "hooks.yaml"), []byte(yaml), 0o644)

	bus := eventbus.NewBus()
	e := NewExecutor(bus)
	if err := e.LoadConfig(dir); err != nil {
		t.Fatalf("load: %v", err)
	}

	called := make(chan struct{}, 1)
	e.SetMCPInvoker(func(_ context.Context, _ string, _ map[string]any) (*HookResult, error) {
		called <- struct{}{}
		return &HookResult{ExitCode: 0}, nil
	})

	e.Start()
	defer e.Stop()

	bus.Publish(eventbus.Event{
		Type:     eventbus.ToolCalled,
		RepoPath: dir,
		RepoName: "repo",
		Data:     map[string]any{"tool": "demo"},
	})

	select {
	case <-called:
		// success
	case <-time.After(2 * time.Second):
		t.Fatal("mcp_tool invoker was not called within deadline")
	}
}

func TestDispatch_MCPToolHook_SyncViaEventBus(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	yaml := `hooks:
  tool.called:
    - name: audit_sync
      type: mcp_tool
      tool_name: my_sync_tool
      sync: true
      timeout: 5
`
	_ = os.WriteFile(filepath.Join(dir, "hooks.yaml"), []byte(yaml), 0o644)

	bus := eventbus.NewBus()
	e := NewExecutor(bus)
	if err := e.LoadConfig(dir); err != nil {
		t.Fatalf("load: %v", err)
	}

	called := make(chan struct{}, 1)
	e.SetMCPInvoker(func(_ context.Context, _ string, _ map[string]any) (*HookResult, error) {
		called <- struct{}{}
		return &HookResult{ExitCode: 0}, nil
	})

	e.Start()
	defer e.Stop()

	bus.Publish(eventbus.Event{
		Type:     eventbus.ToolCalled,
		RepoPath: dir,
		RepoName: "repo",
		Data:     map[string]any{"tool": "demo"},
	})

	select {
	case <-called:
		// success
	case <-time.After(2 * time.Second):
		t.Fatal("mcp_tool sync invoker was not called within deadline")
	}
}
