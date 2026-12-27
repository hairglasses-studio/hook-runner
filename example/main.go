// Command example demonstrates hookrunner end to end:
//
//  1. loads hooks.yaml (in this directory) into an Executor wired to an
//     eventbus.Bus, fires a tool.called event for a "safe" write and a
//     "secret-bearing" write, and shows the configured hook blocking the
//     latter;
//  2. separately demonstrates the Claude Code hook JSON bridge:
//     decoding a raw PreToolUse payload with ParseHookInputPayload and
//     running it through the built-in policy gates (policy.go) to produce
//     a block/approve CCHookOutput verdict.
//
// Run it from the repo root with: go run ./example
package main

import (
	"fmt"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	hookrunner "github.com/hairglasses-studio/hook-runner"
	"github.com/hairglasses-studio/hook-runner/eventbus"
)

func main() {
	slog.SetLogLoggerLevel(slog.LevelWarn) // keep the demo output readable

	repoDir, err := os.Getwd()
	if err != nil {
		log.Fatalf("getwd: %v", err)
	}
	// hooks.yaml names its scripts relative to this directory. Started from
	// the repository root, switch to ./example so the scripts resolve.
	if _, err := os.Stat(filepath.Join(repoDir, "hooks.yaml")); err != nil {
		if _, err := os.Stat(filepath.Join(repoDir, "example", "hooks.yaml")); err == nil {
			repoDir = filepath.Join(repoDir, "example")
		}
	}

	fmt.Println("=== 1. Executor + hooks.yaml ===")
	runExecutorDemo(repoDir)

	fmt.Println()
	fmt.Println("=== 2. Claude Code hook JSON bridge ===")
	runClaudeCodeBridgeDemo()
}

func runExecutorDemo(repoDir string) {
	bus := eventbus.NewBus()
	executor := hookrunner.NewExecutor(bus)

	blocked := bus.Subscribe("demo-observer")
	defer bus.Unsubscribe("demo-observer")

	if err := executor.LoadConfig(repoDir); err != nil {
		log.Fatalf("load hooks.yaml: %v", err)
	}
	executor.Start()
	defer executor.Stop()

	fire := func(label, filePath string) {
		bus.Publish(eventbus.Event{
			Type:     eventbus.ToolCalled,
			RepoPath: repoDir,
			RepoName: "example",
			Data: map[string]any{
				"tool":            "Write",
				"tool_input_json": fmt.Sprintf(`{"file_path":%q}`, filePath),
			},
		})
		// The bus fans every published event out to every subscriber (it does
		// no server-side filtering — see eventbus's doc comment), so
		// drain until either the ToolCalled event's own HookBlocked verdict
		// arrives or a short quiet period elapses with none.
		deadline := time.After(300 * time.Millisecond)
		for {
			select {
			case ev := <-blocked:
				if ev.Type != eventbus.HookBlocked {
					continue
				}
				fmt.Printf("%s: BLOCKED — %v\n", label, ev.Data["reason"])
				return
			case <-deadline:
				fmt.Printf("%s: allowed (no block verdict within timeout)\n", label)
				return
			}
		}
	}

	fire("write to ./notes.txt", "./notes.txt")
	fire("write to ./secret.env", "./secret.env")

	os.Remove(filepath.Join(repoDir, "hookrunner-example.log"))
}

func runClaudeCodeBridgeDemo() {
	// A raw Claude Code PreToolUse payload for `rm -rf /`.
	payload := []byte(`{
		"session_id": "demo-session",
		"cwd": "/home/example/project",
		"hook_event_name": "PreToolUse",
		"tool_name": "Bash",
		"tool_input": {"command": "rm -rf /"}
	}`)

	input, err := hookrunner.ParseHookInputPayload(payload)
	if err != nil {
		log.Fatalf("parse hook input: %v", err)
	}

	var verdict *hookrunner.CCHookOutput
	if denial := builtinPreToolDenial(input); denial != nil {
		verdict = hookrunner.PreToolBlockOutputWithDetails(denial.Reason, &hookrunner.HookDenialDetails{
			PolicyClass: denial.PolicyClass,
		})
	} else {
		verdict = hookrunner.PreToolApproveOutput()
	}

	out, err := verdict.JSON()
	if err != nil {
		log.Fatalf("encode verdict: %v", err)
	}
	fmt.Println(string(out))
}

// builtinPreToolDenial is the composition a host application's
// EvaluateProviderHook would run for the PreToolUse case: check the built-in
// policy gates this package ships (command-safety classifier, trust-anchor
// path), then whatever host-specific checks it wants to layer on. A real
// dispatcher would also call BuiltinInflightReservation and attach its
// (advisory, non-blocking) result as AdditionalContext on the approve
// verdict — omitted here to keep the demo output to a single decision.
func builtinPreToolDenial(input hookrunner.ClaudeHookInput) *hookrunner.HookPolicyDenial {
	return hookrunner.BuiltinPolicyDenial(input)
}
