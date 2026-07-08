package hookrunner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hairglasses-studio/hook-runner/eventbus"
)

func TestLoadConfigNotExist(t *testing.T) {
	t.Parallel()
	bus := eventbus.NewBus()
	e := NewExecutor(bus)
	// Should not error on missing file
	if err := e.LoadConfig("/nonexistent/path"); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestLoadConfigValid(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	hooksYaml := `hooks:
  session.started:
    - name: notify
      command: "echo started"
      sync: false
`
	_ = os.WriteFile(filepath.Join(dir, "hooks.yaml"), []byte(hooksYaml), 0o644)

	bus := eventbus.NewBus()
	e := NewExecutor(bus)
	if err := e.LoadConfig(dir); err != nil {
		t.Fatalf("load config: %v", err)
	}

	e.mu.RLock()
	cfg, ok := e.configs[dir]
	e.mu.RUnlock()
	if !ok {
		t.Fatal("config not loaded")
	}
	hooks := cfg.Hooks[eventbus.SessionStarted]
	if len(hooks) != 1 {
		t.Fatalf("hooks count = %d, want 1", len(hooks))
	}
	if hooks[0].Name != "notify" {
		t.Errorf("hook name = %q, want notify", hooks[0].Name)
	}
}

func TestDispatchHook(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	markerFile := filepath.Join(dir, "hook_ran")

	hooksYaml := `hooks:
  session.started:
    - name: marker
      command: "touch ` + markerFile + `"
      sync: true
      timeout: 5
`
	_ = os.WriteFile(filepath.Join(dir, "hooks.yaml"), []byte(hooksYaml), 0o644)

	bus := eventbus.NewBus()
	e := NewExecutor(bus)
	if err := e.LoadConfig(dir); err != nil {
		t.Fatalf("load: %v", err)
	}

	e.Start()
	defer e.Stop()

	bus.Publish(eventbus.Event{
		Type:     eventbus.SessionStarted,
		RepoPath: dir,
		RepoName: "test",
	})

	// Wait for hook to execute
	for range 20 {
		if _, err := os.Stat(markerFile); err == nil {
			return // success
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Error("hook did not create marker file")
}

func TestStartStop(t *testing.T) {
	t.Parallel()
	bus := eventbus.NewBus()
	e := NewExecutor(bus)
	e.Start()
	e.Stop()
	// Should not panic
}

func TestLoadConfig_InvalidYAML(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// Write garbled YAML content
	_ = os.WriteFile(filepath.Join(dir, "hooks.yaml"), []byte("{{{{not: valid: yaml: [[["), 0o644)

	bus := eventbus.NewBus()
	e := NewExecutor(bus)
	err := e.LoadConfig(dir)
	if err == nil {
		t.Fatal("expected parse error for invalid YAML, got nil")
	}
	if !strings.Contains(err.Error(), "parse hooks config") {
		t.Errorf("error should contain 'parse hooks config', got: %v", err)
	}
}

func TestDispatchHook_RepoPathFiltering(t *testing.T) {
	t.Parallel()

	// Set up repo A with a hook that creates a marker file
	repoA := t.TempDir()
	markerFile := filepath.Join(repoA, "should_not_exist")

	hooksYaml := `hooks:
  session.started:
    - name: marker
      command: "touch ` + markerFile + `"
      sync: true
      timeout: 5
`
	_ = os.WriteFile(filepath.Join(repoA, "hooks.yaml"), []byte(hooksYaml), 0o644)

	// Repo B is a different path
	repoB := t.TempDir()

	bus := eventbus.NewBus()
	e := NewExecutor(bus)
	if err := e.LoadConfig(repoA); err != nil {
		t.Fatalf("load: %v", err)
	}

	e.Start()
	defer e.Stop()

	// Dispatch event for repo B — hook for repo A should NOT fire
	bus.Publish(eventbus.Event{
		Type:     eventbus.SessionStarted,
		RepoPath: repoB,
		RepoName: "repo-b",
	})

	// Give enough time for hook to potentially run
	time.Sleep(500 * time.Millisecond)

	if _, err := os.Stat(markerFile); err == nil {
		t.Error("marker file exists — hook ran for wrong repo")
	}
}

func TestDispatchHook_EnvironmentVariables(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	envFile := filepath.Join(dir, "env_output")

	// Hook writes env vars to a file
	hooksYaml := `hooks:
  session.started:
    - name: env-check
      command: "env > ` + envFile + `"
      sync: true
      timeout: 5
`
	_ = os.WriteFile(filepath.Join(dir, "hooks.yaml"), []byte(hooksYaml), 0o644)

	bus := eventbus.NewBus()
	e := NewExecutor(bus)
	if err := e.LoadConfig(dir); err != nil {
		t.Fatalf("load: %v", err)
	}

	e.Start()
	defer e.Stop()

	bus.Publish(eventbus.Event{
		Type:     eventbus.SessionStarted,
		RepoPath: dir,
		RepoName: "env-test",
	})

	// Wait for hook to execute
	var envData []byte
	for range 20 {
		var err error
		envData, err = os.ReadFile(envFile)
		if err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if envData == nil {
		t.Fatal("env file was not created by hook")
	}

	envStr := string(envData)

	// Verify HOOK_EVENT_TYPE is set
	if !strings.Contains(envStr, "HOOK_EVENT_TYPE=session.started") {
		t.Error("HOOK_EVENT_TYPE not found or incorrect in hook environment")
	}

	// Verify HOOK_REPO_PATH is set to the correct directory
	if !strings.Contains(envStr, "HOOK_REPO_PATH="+dir) {
		t.Errorf("HOOK_REPO_PATH not found or incorrect in hook environment, want %s", dir)
	}
	if !strings.Contains(envStr, "HOOK_TYPE=command") {
		t.Error("HOOK_TYPE not found or incorrect in hook environment")
	}
	if !strings.Contains(envStr, "HOOK_LIFECYCLE_EVENT=session_start") {
		t.Error("HOOK_LIFECYCLE_EVENT not found or incorrect in hook environment")
	}
	if !strings.Contains(envStr, "HOOK_BLOCKING=1") {
		t.Error("HOOK_BLOCKING not found or incorrect in hook environment")
	}
	if !strings.Contains(envStr, "HOOK_BUDGET_HELPER=0") {
		t.Error("HOOK_BUDGET_HELPER not found or incorrect in hook environment")
	}
}

func TestLoadConfig_EmptyFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// Write empty file
	_ = os.WriteFile(filepath.Join(dir, "hooks.yaml"), []byte(""), 0o644)

	bus := eventbus.NewBus()
	e := NewExecutor(bus)
	err := e.LoadConfig(dir)
	if err != nil {
		t.Fatalf("empty YAML should not error, got: %v", err)
	}

	// Config should be stored (possibly with nil/empty Hooks map)
	e.mu.RLock()
	cfg, ok := e.configs[dir]
	e.mu.RUnlock()
	if !ok {
		t.Fatal("config not stored for empty file")
	}
	if len(cfg.Hooks) != 0 {
		t.Errorf("expected empty hooks map, got %d entries", len(cfg.Hooks))
	}
}

func TestLoadConfig_LifecycleAndBudgetMetadata(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	hooksYaml := `hooks:
  tool.called:
    - name: audit-helper
      type: mcp_tool
      tool_name: example_policy_decision_record
      lifecycle:
        event: PostToolUse
      budget:
        helper: true
        estimated_cost_usd: 0.25
        min_remaining_usd: 0.50
        skip_on_exceeded: true
`
	_ = os.WriteFile(filepath.Join(dir, "hooks.yaml"), []byte(hooksYaml), 0o644)

	bus := eventbus.NewBus()
	e := NewExecutor(bus)
	if err := e.LoadConfig(dir); err != nil {
		t.Fatalf("load config: %v", err)
	}

	e.mu.RLock()
	cfg := e.configs[dir]
	e.mu.RUnlock()
	if cfg == nil {
		t.Fatal("config not loaded")
	}
	hooks := cfg.Hooks[eventbus.ToolCalled]
	if len(hooks) != 1 {
		t.Fatalf("hooks count = %d, want 1", len(hooks))
	}
	h := hooks[0]
	if h.Lifecycle.Event != HookLifecyclePostTool {
		t.Errorf("lifecycle event = %q, want %q", h.Lifecycle.Event, HookLifecyclePostTool)
	}
	if h.Lifecycle.Blocking {
		t.Error("lifecycle blocking = true, want false for async helper")
	}
	if !h.Budget.Helper {
		t.Error("budget helper = false, want true")
	}
	if h.Budget.EstimatedCostUSD != 0.25 {
		t.Errorf("estimated cost = %v, want 0.25", h.Budget.EstimatedCostUSD)
	}
	if h.Budget.MinRemainingUSD != 0.50 {
		t.Errorf("min remaining = %v, want 0.50", h.Budget.MinRemainingUSD)
	}
	if !h.Budget.SkipOnExceeded {
		t.Error("skip_on_exceeded = false, want true")
	}
}

func TestLoadConfig_DefaultLifecycleAndTimeouts(t *testing.T) {
	t.Parallel()

	sessionHook, err := normalizeHookDef(eventbus.SessionStarted, HookDef{
		Name:    "session",
		Command: "echo ok",
	})
	if err != nil {
		t.Fatalf("normalize session hook: %v", err)
	}
	if sessionHook.Lifecycle.Event != HookLifecycleSessionStart {
		t.Errorf("session lifecycle = %q, want %q", sessionHook.Lifecycle.Event, HookLifecycleSessionStart)
	}
	if sessionHook.Lifecycle.Blocking {
		t.Error("session lifecycle blocking = true, want false")
	}
	if got := effectiveHookType(sessionHook.Type); got != "command" {
		t.Errorf("hook type = %q, want command", got)
	}
	if got := effectiveHookTimeout(sessionHook); got != 30*time.Second {
		t.Errorf("async command timeout = %s, want 30s", got)
	}

	syncHook, err := normalizeHookDef(eventbus.SessionStarted, HookDef{
		Name:    "sync",
		Command: "echo ok",
		Sync:    true,
	})
	if err != nil {
		t.Fatalf("normalize sync hook: %v", err)
	}
	if !syncHook.Lifecycle.Blocking {
		t.Error("sync hook lifecycle blocking = false, want true")
	}
	if got := effectiveHookTimeout(syncHook); got != 5*time.Second {
		t.Errorf("sync command timeout = %s, want 5s", got)
	}

	mcpHook, err := normalizeHookDef(eventbus.ToolCalled, HookDef{
		Name:     "mcp",
		Type:     "mcp_tool",
		ToolName: "example_policy_decision_record",
	})
	if err != nil {
		t.Fatalf("normalize mcp hook: %v", err)
	}
	if mcpHook.Lifecycle.Event != HookLifecyclePostTool {
		t.Errorf("mcp lifecycle = %q, want %q", mcpHook.Lifecycle.Event, HookLifecyclePostTool)
	}
	if got := effectiveHookTimeout(mcpHook); got != 60*time.Second {
		t.Errorf("mcp timeout = %s, want 60s", got)
	}
}

func TestNormalizeHookLifecycleEventAliases(t *testing.T) {
	t.Parallel()

	tests := []struct {
		raw  HookLifecycleEvent
		want HookLifecycleEvent
	}{
		{raw: "SessionStart", want: HookLifecycleSessionStart},
		{raw: "BeforeTool", want: HookLifecyclePreTool},
		{raw: "AfterTool", want: HookLifecyclePostTool},
		{raw: "PreToolUse", want: HookLifecyclePreTool},
		{raw: "PostToolUse", want: HookLifecyclePostTool},
		{raw: "Notification", want: HookLifecycleNotification},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(string(tt.raw), func(t *testing.T) {
			t.Parallel()
			got, err := normalizeHookLifecycleEvent(tt.raw)
			if err != nil {
				t.Fatalf("normalize lifecycle event: %v", err)
			}
			if got != tt.want {
				t.Fatalf("lifecycle event = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestLoadConfig_LifecycleAndBudgetValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		hook HookDef
		want string
	}{
		{
			name: "unknown lifecycle",
			hook: HookDef{
				Name:      "bad-lifecycle",
				Command:   "echo ok",
				Lifecycle: HookLifecycleMetadata{Event: "fake"},
			},
			want: "unknown lifecycle event",
		},
		{
			name: "negative estimated cost",
			hook: HookDef{
				Name:    "bad-cost",
				Command: "echo ok",
				Budget:  HookBudgetPolicy{EstimatedCostUSD: -0.01},
			},
			want: "estimated_cost_usd must be non-negative",
		},
		{
			name: "negative min remaining",
			hook: HookDef{
				Name:    "bad-min",
				Command: "echo ok",
				Budget:  HookBudgetPolicy{MinRemainingUSD: -0.01},
			},
			want: "min_remaining_usd must be non-negative",
		},
		{
			name: "ambiguous skip and block",
			hook: HookDef{
				Name:    "ambiguous",
				Command: "echo ok",
				Budget: HookBudgetPolicy{
					SkipOnExceeded:  true,
					BlockOnExceeded: true,
				},
			},
			want: "mutually exclusive",
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := normalizeHookDef(eventbus.SessionStarted, tt.hook)
			if err == nil {
				t.Fatal("expected validation error, got nil")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want containing %q", err, tt.want)
			}
		})
	}
}

func TestRunHook_BudgetHelperSkipsWhenRemainingInsufficient(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	markerFile := filepath.Join(dir, "should_not_run")
	hook, err := normalizeHookDef(eventbus.BudgetAlert, HookDef{
		Name:    "helper",
		Command: "touch " + markerFile,
		Sync:    true,
		Budget: HookBudgetPolicy{
			Helper:           true,
			EstimatedCostUSD: 0.25,
			MinRemainingUSD:  0.25,
		},
	})
	if err != nil {
		t.Fatalf("normalize hook: %v", err)
	}

	bus := eventbus.NewBus()
	e := NewExecutor(bus)
	e.runHook(hook, eventbus.Event{
		Type:     eventbus.BudgetAlert,
		RepoPath: dir,
		RepoName: "repo",
		Data: map[string]any{
			"remaining_budget_usd": 0.40,
		},
	}, dir)

	if _, err := os.Stat(markerFile); err == nil {
		t.Fatal("budget helper command ran despite insufficient remaining budget")
	} else if !os.IsNotExist(err) {
		t.Fatalf("stat marker: %v", err)
	}
}

func TestRunHook_BudgetPolicyBlockPublishesHookBlocked(t *testing.T) {
	t.Parallel()
	bus := eventbus.NewBus()
	watcher := bus.Subscribe("budget-policy-test")
	defer bus.Unsubscribe("budget-policy-test")

	dir := t.TempDir()
	hook, err := normalizeHookDef(eventbus.BudgetExceeded, HookDef{
		Name:    "budget-gate",
		Command: "touch " + filepath.Join(dir, "should_not_run"),
		Sync:    true,
		Budget: HookBudgetPolicy{
			BlockOnExceeded: true,
		},
	})
	if err != nil {
		t.Fatalf("normalize hook: %v", err)
	}
	e := NewExecutor(bus)
	e.runHook(hook, eventbus.Event{
		Type:     eventbus.BudgetExceeded,
		RepoPath: dir,
		RepoName: "repo",
		Data: map[string]any{
			"spent_usd":  1.00,
			"budget_usd": 1.00,
		},
	}, dir)

	select {
	case evt := <-watcher:
		if evt.Type != eventbus.HookBlocked {
			t.Fatalf("event type = %v, want %v", evt.Type, eventbus.HookBlocked)
		}
		if evt.Data["hook"] != "budget-gate" {
			t.Errorf("hook = %v, want budget-gate", evt.Data["hook"])
		}
		reason, _ := evt.Data["reason"].(string)
		if !strings.Contains(reason, "blocked by budget policy") {
			t.Errorf("reason = %q, want budget policy block", reason)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for HookBlocked event")
	}
}

func TestLoadConfig_MissingFile(t *testing.T) {
	t.Parallel()

	// Use a temp dir that exists but has no hooks.yaml
	dir := t.TempDir()
	// Do NOT create hooks.yaml

	bus := eventbus.NewBus()
	e := NewExecutor(bus)
	err := e.LoadConfig(dir)
	if err != nil {
		t.Fatalf("missing hooks.yaml should return nil, got: %v", err)
	}

	// Should not store a config entry
	e.mu.RLock()
	_, ok := e.configs[dir]
	e.mu.RUnlock()
	if ok {
		t.Error("config should not be stored when hooks.yaml is missing")
	}
}

// ---------------------------------------------------------------------------
// Security: Vuln 4 — shell metacharacter rejection in LoadConfig
// ---------------------------------------------------------------------------

func TestLoadConfig_RejectsShellMetacharacters(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		command string
	}{
		{"semicolon", "echo hello; rm -rf /"},
		{"pipe", "echo hello | cat"},
		{"ampersand", "echo hello && rm -rf /"},
		{"backtick", "echo `whoami`"},
		{"dollar-paren", "echo $(id)"},
		{"curly-braces", "echo ${PATH}"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()

			hooksYaml := `hooks:
  session.started:
    - name: bad-hook
      command: "` + tc.command + `"
`
			_ = os.WriteFile(filepath.Join(dir, "hooks.yaml"), []byte(hooksYaml), 0o644)

			bus := eventbus.NewBus()
			e := NewExecutor(bus)
			err := e.LoadConfig(dir)
			if err == nil {
				t.Fatalf("expected error for metacharacter command %q, got nil", tc.command)
			}
			if !strings.Contains(err.Error(), "metacharacters") {
				t.Errorf("error should contain 'metacharacters', got: %v", err)
			}
		})
	}
}

func TestLoadConfig_RejectsEmptyHookName(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	hooksYaml := `hooks:
  session.started:
    - name: ""
      command: "echo hello"
`
	_ = os.WriteFile(filepath.Join(dir, "hooks.yaml"), []byte(hooksYaml), 0o644)

	bus := eventbus.NewBus()
	e := NewExecutor(bus)
	err := e.LoadConfig(dir)
	if err == nil {
		t.Fatal("expected error for empty hook name, got nil")
	}
	if !strings.Contains(err.Error(), "empty name") {
		t.Errorf("error should contain 'empty name', got: %v", err)
	}
}

func TestLoadConfig_AllowsCleanCommand(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	hooksYaml := `hooks:
  session.started:
    - name: safe-hook
      command: "echo started"
      sync: true
`
	_ = os.WriteFile(filepath.Join(dir, "hooks.yaml"), []byte(hooksYaml), 0o644)

	bus := eventbus.NewBus()
	e := NewExecutor(bus)
	if err := e.LoadConfig(dir); err != nil {
		t.Fatalf("expected clean command to pass, got: %v", err)
	}
}

func TestLoadConfig_AllowsQuotedShellMetacharacterLiteral(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	hooksYaml := `hooks:
  session.started:
    - name: quoted-literal
      command: "echo \"literal ; not control\""
      sync: true
`
	_ = os.WriteFile(filepath.Join(dir, "hooks.yaml"), []byte(hooksYaml), 0o644)

	bus := eventbus.NewBus()
	e := NewExecutor(bus)
	if err := e.LoadConfig(dir); err != nil {
		t.Fatalf("expected quoted literal metacharacter to pass, got: %v", err)
	}
}

func TestLoadConfig_RejectsDestructiveCommandWithoutMetacharacter(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	hooksYaml := `hooks:
  session.started:
    - name: destructive-hook
      command: "rm -rf build"
      sync: true
`
	_ = os.WriteFile(filepath.Join(dir, "hooks.yaml"), []byte(hooksYaml), 0o644)

	bus := eventbus.NewBus()
	e := NewExecutor(bus)
	err := e.LoadConfig(dir)
	if err == nil {
		t.Fatal("expected destructive hook command to be rejected")
	}
	if !strings.Contains(err.Error(), "destructive command") {
		t.Fatalf("error = %v, want destructive command", err)
	}
}

func TestDispatchHook_ToolCalledPayloadAndEnv(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	payloadFile := filepath.Join(dir, "tool_payload.json")
	envFile := filepath.Join(dir, "tool_env.txt")
	scriptPath := filepath.Join(dir, "capture-tool-hook.sh")
	script := "#!/bin/sh\ncat > \"" + payloadFile + "\"\nenv > \"" + envFile + "\"\n"
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write script: %v", err)
	}

	hooksYaml := "hooks:\n  tool.called:\n    - name: capture\n      command: \"" + scriptPath + "\"\n      sync: true\n      timeout: 5\n"
	if err := os.WriteFile(filepath.Join(dir, "hooks.yaml"), []byte(hooksYaml), 0o644); err != nil {
		t.Fatalf("write hooks config: %v", err)
	}

	bus := eventbus.NewBus()
	e := NewExecutor(bus)
	if err := e.LoadConfig(dir); err != nil {
		t.Fatalf("load: %v", err)
	}
	e.Start()
	defer e.Stop()

	bus.Publish(eventbus.Event{
		Type:     eventbus.ToolCalled,
		RepoPath: dir,
		RepoName: "tool-repo",
		Data: map[string]any{
			"tool":                 "demo_tool",
			"tool_input_json":      `{"repo":"demo","count":2}`,
			"tool_output":          "done",
			"tool_result_is_error": false,
		},
	})

	var payloadData []byte
	var envData []byte
	for range 20 {
		var payloadErr error
		payloadData, payloadErr = os.ReadFile(payloadFile)
		envData, _ = os.ReadFile(envFile)
		if payloadErr == nil && len(envData) > 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if len(payloadData) == 0 || len(envData) == 0 {
		t.Fatal("tool hook did not capture payload and environment")
	}

	payloadText := string(payloadData)
	if strings.Contains(payloadText, `"hook_event_name":"PostToolUse"`) == false {
		t.Fatalf("missing hook event in payload: %s", payloadText)
	}
	if strings.Contains(payloadText, `"tool_name":"demo_tool"`) == false {
		t.Fatalf("missing tool name in payload: %s", payloadText)
	}
	if strings.Contains(payloadText, `"tool_output":"done"`) == false {
		t.Fatalf("missing tool output in payload: %s", payloadText)
	}

	envText := string(envData)
	if strings.Contains(envText, "HOOK_TOOL_NAME=demo_tool") == false {
		t.Fatalf("missing HOOK_TOOL_NAME in env: %s", envText)
	}
	if strings.Contains(envText, "HOOK_TOOL_OUTPUT=done") == false {
		t.Fatalf("missing HOOK_TOOL_OUTPUT in env: %s", envText)
	}
	if strings.Contains(envText, "HOOK_TOOL_IS_ERROR=0") == false {
		t.Fatalf("missing HOOK_TOOL_IS_ERROR in env: %s", envText)
	}
	if strings.Contains(envText, "HOOK_EVENT_TYPE=tool.called") == false {
		t.Fatalf("missing HOOK_EVENT_TYPE in env: %s", envText)
	}
}

func TestDispatchHook_ToolCalledExitTwoPublishesBlocked(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "deny-tool-hook.sh")
	script := "#!/bin/sh\nprintf 'blocked by hook'\nexit 2\n"
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write script: %v", err)
	}

	hooksYaml := "hooks:\n  tool.called:\n    - name: deny\n      command: \"" + scriptPath + "\"\n      sync: true\n      timeout: 5\n"
	if err := os.WriteFile(filepath.Join(dir, "hooks.yaml"), []byte(hooksYaml), 0o644); err != nil {
		t.Fatalf("write hooks config: %v", err)
	}

	bus := eventbus.NewBus()
	watch := bus.Subscribe("watch")
	e := NewExecutor(bus)
	if err := e.LoadConfig(dir); err != nil {
		t.Fatalf("load: %v", err)
	}
	e.Start()
	defer e.Stop()
	defer bus.Unsubscribe("watch")

	bus.Publish(eventbus.Event{
		Type:     eventbus.ToolCalled,
		RepoPath: dir,
		RepoName: "tool-repo",
		Data: map[string]any{
			"tool":                 "demo_tool",
			"tool_input_json":      `{}`,
			"tool_result_is_error": false,
		},
	})

	deadline := time.After(2 * time.Second)
	for {
		select {
		case evt := <-watch:
			if evt.Type != eventbus.HookBlocked {
				continue
			}
			if evt.Data["hook"] != "deny" {
				t.Fatalf("hook name = %v, want deny", evt.Data["hook"])
			}
			reason, _ := evt.Data["reason"].(string)
			if strings.Contains(reason, "blocked by hook") == false {
				t.Fatalf("reason = %q, want blocked by hook", reason)
			}
			return
		case <-deadline:
			t.Fatal("timed out waiting for hook.blocked event")
		}
	}
}
