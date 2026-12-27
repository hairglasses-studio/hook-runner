package hookrunner

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hairglasses-studio/hook-runner/eventbus"
)

// failClosedCase describes one way a hook can fail to produce a verdict.
type failClosedCase struct {
	name string
	// script is written to <dir>/hook.sh with the given mode; empty means the
	// script is not created at all.
	script string
	mode   os.FileMode
	// missingDir makes the hook run in a directory that does not exist.
	missingDir bool
	timeout    int
	// wantReason is a substring that every denial reason must contain.
	wantReason string
}

func failClosedCases() []failClosedCase {
	return []failClosedCase{
		{name: "script missing", wantReason: "status 127"},
		{name: "not executable", script: "#!/bin/sh\nexit 0\n", mode: 0o644, wantReason: "status 126"},
		{name: "start error", script: "#!/bin/sh\nexit 0\n", mode: 0o755, missingDir: true, wantReason: "could not start"},
		{name: "timeout", script: "#!/bin/sh\nsleep 5\n", mode: 0o755, timeout: 1, wantReason: "timed out after 1s"},
		{name: "non-zero exit", script: "#!/bin/sh\necho boom >&2\nexit 1\n", mode: 0o755, wantReason: "status 1: boom"},
		{name: "unparsable output", script: "#!/bin/sh\necho '{\"decision\":'\n", mode: 0o755, wantReason: "unparsable verdict output"},
		{name: "unknown decision", script: "#!/bin/sh\necho '{\"decision\":\"deny\"}'\n", mode: 0o755, wantReason: "unrecognized verdict decision \"deny\""},
	}
}

func drainBlocked(w <-chan eventbus.Event) []eventbus.Event {
	var out []eventbus.Event
	for {
		select {
		case ev := <-w:
			if ev.Type == eventbus.HookBlocked {
				out = append(out, ev)
			}
		default:
			return out
		}
	}
}

func setupFailCase(t *testing.T, c failClosedCase) (dir, repoPath string) {
	t.Helper()
	dir = t.TempDir()
	repoPath = dir
	if c.script != "" {
		if err := os.WriteFile(filepath.Join(dir, "hook.sh"), []byte(c.script), c.mode); err != nil {
			t.Fatalf("write script: %v", err)
		}
		// WriteFile does not change the mode of an existing file but the
		// umask can strip bits from a new one, so set it explicitly.
		if err := os.Chmod(filepath.Join(dir, "hook.sh"), c.mode); err != nil {
			t.Fatalf("chmod script: %v", err)
		}
	}
	if c.missingDir {
		repoPath = filepath.Join(dir, "no-such-dir")
	}
	return dir, repoPath
}

// eventsUnderTest covers both code paths: a tool event (payload on stdin, exit
// code 2 handled by handleToolHookExit) and a plain lifecycle event.
func eventsUnderTest(repoPath string) map[string]eventbus.Event {
	return map[string]eventbus.Event{
		"tool event": {
			Type:     eventbus.ToolCalled,
			RepoPath: repoPath,
			RepoName: "repo",
			Data:     map[string]any{"tool": "Write", "tool_input_json": `{"file_path":"secret.env"}`},
		},
		"session event": {
			Type:     eventbus.SessionStarted,
			RepoPath: repoPath,
			RepoName: "repo",
		},
	}
}

func TestRunHook_BlockingFailureDenies(t *testing.T) {
	t.Parallel()
	for _, c := range failClosedCases() {
		for evName := range eventsUnderTest("") {
			t.Run(c.name+"/"+evName, func(t *testing.T) {
				t.Parallel()
				_, repoPath := setupFailCase(t, c)
				bus := eventbus.NewBus()
				w := bus.Subscribe("w")
				e := NewExecutor(bus)
				h := HookDef{Name: "gate", Command: "./hook.sh", Sync: true, Timeout: c.timeout}
				if c.timeout == 0 {
					h.Timeout = 5
				}
				e.runHook(h, eventsUnderTest(repoPath)[evName], repoPath)

				got := drainBlocked(w)
				if len(got) != 1 {
					t.Fatalf("HookBlocked events = %d, want 1", len(got))
				}
				if got[0].Data["hook"] != "gate" {
					t.Errorf("hook = %v, want gate", got[0].Data["hook"])
				}
				reason, _ := got[0].Data["reason"].(string)
				if !strings.Contains(reason, c.wantReason) {
					t.Errorf("reason = %q, want it to contain %q", reason, c.wantReason)
				}
				if !strings.Contains(reason, "failed closed") {
					t.Errorf("reason = %q, want it to say failed closed", reason)
				}
			})
		}
	}
}

// A hook declared blocking through lifecycle.blocking (without sync) fails
// closed too.
func TestRunHook_LifecycleBlockingFailureDenies(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	bus := eventbus.NewBus()
	w := bus.Subscribe("w")
	e := NewExecutor(bus)
	h := HookDef{Name: "gate", Command: "./missing.sh", Timeout: 5, Lifecycle: HookLifecycleMetadata{Blocking: true}}
	e.runHook(h, eventbus.Event{Type: eventbus.SessionStarted, RepoPath: dir, RepoName: "repo"}, dir)

	deadline := time.After(3 * time.Second)
	for {
		if got := drainBlocked(w); len(got) > 0 {
			reason, _ := got[0].Data["reason"].(string)
			if !strings.Contains(reason, "status 127") {
				t.Fatalf("reason = %q, want status 127", reason)
			}
			return
		}
		select {
		case <-deadline:
			t.Fatal("no HookBlocked event for lifecycle-blocking hook with missing script")
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// The scenario from the bug report, end to end: hooks.yaml names a blocking
// hook whose script is gone, a tool event arrives through the bus.
func TestDispatch_BlockingHookWithMissingScriptDenies(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	yaml := "hooks:\n  tool.called:\n    - name: deny-secret-write\n      command: ./gone.sh\n      sync: true\n      timeout: 5\n"
	if err := os.WriteFile(filepath.Join(dir, "hooks.yaml"), []byte(yaml), 0o644); err != nil {
		t.Fatalf("write hooks.yaml: %v", err)
	}
	bus := eventbus.NewBus()
	w := bus.Subscribe("w")
	e := NewExecutor(bus)
	if err := e.LoadConfig(dir); err != nil {
		t.Fatalf("load: %v", err)
	}
	e.Start()
	defer e.Stop()

	bus.Publish(eventbus.Event{
		Type:     eventbus.ToolCalled,
		RepoPath: dir,
		RepoName: "repo",
		Data:     map[string]any{"tool": "Write", "tool_input_json": `{"file_path":"secret.env"}`},
	})

	deadline := time.After(3 * time.Second)
	for {
		select {
		case ev := <-w:
			if ev.Type != eventbus.HookBlocked {
				continue
			}
			reason, _ := ev.Data["reason"].(string)
			if !strings.Contains(reason, "status 127") || !strings.Contains(reason, "deny-secret-write") {
				t.Fatalf("reason = %q, want hook name and status 127", reason)
			}
			return
		case <-deadline:
			t.Fatal("no HookBlocked event: blocking hook with a missing script was allowed")
		}
	}
}

// Controls: the same failures on a non-blocking hook stay allowed (logged only),
// and a blocking hook that answers cleanly is not denied.
func TestRunHook_NonBlockingFailureStaysAllowed(t *testing.T) {
	t.Parallel()
	for _, c := range failClosedCases() {
		for evName := range eventsUnderTest("") {
			t.Run(c.name+"/"+evName, func(t *testing.T) {
				t.Parallel()
				_, repoPath := setupFailCase(t, c)
				bus := eventbus.NewBus()
				w := bus.Subscribe("w")
				e := NewExecutor(bus)
				h := HookDef{Name: "audit", Command: "./hook.sh", Timeout: c.timeout}
				if c.timeout == 0 {
					h.Timeout = 5
				}
				e.runHook(h, eventsUnderTest(repoPath)[evName], repoPath)

				// The hook is asynchronous; failures here finish in
				// milliseconds, the timeout case needs its 1s limit.
				time.Sleep(1700 * time.Millisecond)
				if got := drainBlocked(w); len(got) != 0 {
					t.Fatalf("non-blocking hook published %d HookBlocked events, want 0", len(got))
				}
			})
		}
	}
}

func TestRunHook_BlockingCleanVerdictsAreNotDenied(t *testing.T) {
	t.Parallel()
	scripts := map[string]string{
		"empty output":    "#!/bin/sh\nexit 0\n",
		"plain text":      "#!/bin/sh\necho all good\n",
		"approve":         "#!/bin/sh\necho '{\"decision\":\"approve\"}'\n",
		"empty object":    "#!/bin/sh\necho '{}'\n",
		"approve + noise": "#!/bin/sh\necho '{\"decision\":\"approve\",\"reason\":\"ok\"}'\n",
	}
	for name, body := range scripts {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := failClosedCase{script: body, mode: 0o755}
			_, repoPath := setupFailCase(t, c)
			bus := eventbus.NewBus()
			w := bus.Subscribe("w")
			e := NewExecutor(bus)
			h := HookDef{Name: "gate", Command: "./hook.sh", Sync: true, Timeout: 5}
			e.runHook(h, eventsUnderTest(repoPath)["tool event"], repoPath)
			if got := drainBlocked(w); len(got) != 0 {
				t.Fatalf("clean verdict denied: %v", got[0].Data["reason"])
			}
		})
	}
}

func TestRunHook_BlockingExplicitBlockKeepsHookReason(t *testing.T) {
	t.Parallel()
	c := failClosedCase{script: "#!/bin/sh\necho '{\"decision\":\"block\",\"reason\":\"no secrets\"}'\n", mode: 0o755}
	_, repoPath := setupFailCase(t, c)
	bus := eventbus.NewBus()
	w := bus.Subscribe("w")
	e := NewExecutor(bus)
	h := HookDef{Name: "gate", Command: "./hook.sh", Sync: true, Timeout: 5}
	e.runHook(h, eventsUnderTest(repoPath)["tool event"], repoPath)
	got := drainBlocked(w)
	if len(got) != 1 || got[0].Data["reason"] != "no secrets" {
		t.Fatalf("events = %v, want one block with reason %q", got, "no secrets")
	}
}

func TestMCPToolHook_BlockingFailureDenies(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		invoker    MCPToolInvoker
		mapping    map[string]string
		wantReason string
	}{
		{name: "no invoker", wantReason: "no MCPToolInvoker set"},
		{
			name: "invoker error",
			invoker: func(context.Context, string, map[string]any) (*HookResult, error) {
				return nil, errors.New("backend down")
			},
			wantReason: "invocation failed: backend down",
		},
		{
			name: "invoker timeout",
			invoker: func(ctx context.Context, _ string, _ map[string]any) (*HookResult, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			},
			wantReason: "timed out after 1s",
		},
		{
			name:       "param resolution",
			invoker:    func(context.Context, string, map[string]any) (*HookResult, error) { return &HookResult{}, nil },
			mapping:    map[string]string{"x": "${event.nope}"},
			wantReason: "param resolution failed",
		},
		{
			name:       "nil result",
			invoker:    func(context.Context, string, map[string]any) (*HookResult, error) { return nil, nil },
			wantReason: "invoker returned no result",
		},
		{
			name: "result error",
			invoker: func(context.Context, string, map[string]any) (*HookResult, error) {
				return &HookResult{Err: errors.New("tool crashed")}, nil
			},
			wantReason: "tool returned error: tool crashed",
		},
		{
			name: "non-zero exit",
			invoker: func(context.Context, string, map[string]any) (*HookResult, error) {
				return &HookResult{ExitCode: 3}, nil
			},
			wantReason: "tool exited with status 3",
		},
	}
	for _, tc := range tests {
		for _, blocking := range []bool{true, false} {
			name := tc.name + "/blocking"
			if !blocking {
				name = tc.name + "/non-blocking"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				bus := eventbus.NewBus()
				w := bus.Subscribe("w")
				e := NewExecutor(bus)
				if tc.invoker != nil {
					e.SetMCPInvoker(tc.invoker)
				}
				h := HookDef{Name: "mcp-gate", Type: "mcp_tool", ToolName: "t", Timeout: 1, ParamMapping: tc.mapping}
				h.Lifecycle.Blocking = blocking
				e.runMCPToolHook(context.Background(), h, eventbus.Event{Type: eventbus.ToolCalled, RepoName: "repo"}, "/nonexistent/repo")
				got := drainBlocked(w)
				if !blocking {
					if len(got) != 0 {
						t.Fatalf("non-blocking mcp hook published HookBlocked: %v", got[0].Data["reason"])
					}
					return
				}
				if len(got) != 1 {
					t.Fatalf("HookBlocked events = %d, want 1", len(got))
				}
				reason, _ := got[0].Data["reason"].(string)
				if !strings.Contains(reason, tc.wantReason) {
					t.Errorf("reason = %q, want it to contain %q", reason, tc.wantReason)
				}
			})
		}
	}
}

func TestDescribeExit(t *testing.T) {
	t.Parallel()
	if got := describeExit(errors.New("pipe closed"), "", ""); !strings.HasPrefix(got, "wait failed") {
		t.Errorf("non-exit error = %q, want wait failed prefix", got)
	}
	killed := exec.Command("sh", "-c", "kill -KILL $$")
	if got := describeExit(killed.Run(), "", ""); !strings.HasPrefix(got, "terminated by signal") {
		t.Errorf("signal exit = %q, want terminated by signal prefix", got)
	}
	long := exec.Command("sh", "-c", "head -c 500 /dev/zero | tr '\\0' x >&2; exit 4")
	var longErr strings.Builder
	long.Stderr = &longErr
	got := describeExit(long.Run(), "", longErr.String())
	if !strings.HasPrefix(got, "exited with status 4: xxx") || !strings.HasSuffix(got, "...") || len(got) > 260 {
		t.Errorf("long stderr exit = %q, want status 4 with truncated detail", got)
	}
}
