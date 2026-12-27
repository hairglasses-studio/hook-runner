// Package hookrunner is a governed hook-execution engine for agent tool-use.
//
// It gives an agent host (a CLI, an MCP server, a CI gate) a single,
// provider-neutral pipeline for reacting to tool-use lifecycle events:
// load a declarative hooks.yaml, dispatch typed HookLifecycleEvent phases
// (session_start, pre_tool, post_tool, session_stop, notification, budget)
// to configured hooks, run them synchronously (blocking) or asynchronously
// with per-hook timeouts, and — for the mcp_tool hook type — invoke an
// MCP tool in-process instead of shelling out.
//
// # Two ways to run a hook
//
// Command hooks (the default) execute Command via `sh -c` with a bounded
// timeout, the event's fields injected as HOOK_* environment variables, and
// (for tool-lifecycle events) the tool payload piped to stdin as JSON. Their
// stdout is parsed as a CCHookOutput verdict: a top-level `{"decision":
// "block", "reason": "..."}` blocks the action and publishes a HookBlocked
// event. A blocking hook (sync or lifecycle.blocking) that cannot produce a
// verdict (script missing or not executable, start error, timeout, non-zero
// exit, unparsable output) is denied the same way, with a reason naming the
// cause; for a non-blocking hook such failures are only logged.
//
// mcp_tool hooks skip the shell entirely: Executor.SetMCPInvoker installs a
// callback that resolves the hook's ParamMapping template expressions
// (`${event.repo_name}`, `${tool_input.command}`, …) against the event
// payload and invokes the named tool in-process, avoiding fork/exec
// overhead and the need to serialize back through a subprocess boundary.
//
// # Claude Code / Codex / Gemini bridging
//
// cc_hooks.go and provider_hook_adapter.go give the same HookLifecycleEvent
// model a second face: the JSON protocol Claude Code (and, via
// StreamEventToHookEvent, Codex/Gemini-style mid-stream providers) speaks on
// hook stdin/stdout. ClaudeHookInput/ParseHookInputPayload decode the
// provider payload; CCHookOutput/BlockOutput/ContextOutput/etc encode a
// verdict back. EnforcementForDenial encodes an important asymmetry: a
// provider that reads hook verdicts mid-stream (Claude) can *prevent* a
// tool call; one that executes tools mid-stream before the verdict arrives
// (Codex, Gemini) can only *terminate* the session after the fact.
//
// # Budget gating
//
// A HookDef with a Budget policy (helper: true, estimated_cost_usd, …) is a
// cost-bearing "helper" hook — one that calls out to something metered
// (an LLM, a paid API). evaluateHookBudget reads remaining-budget signals
// off the triggering Event.Data and skips or blocks the hook when funds are
// insufficient, so optional helper hooks degrade gracefully under a budget
// cap instead of either silently overspending or hard-failing the pipeline.
//
// # What is (and isn't) included
//
// This package ships the execution engine: types, lifecycle normalization,
// chain/timeout/process-group handling, the mcp_tool invocation path, and
// the Claude Code JSON bridge. It also ships three small, genuinely
// reusable policy building blocks in policy.go — a command-safety
// classifier gate, a protected-path ("trust anchor") gate, and a
// cross-session in-flight-edit registry — as worked examples of wiring
// policy into PreToolUse. It deliberately does NOT ship a fleet
// orchestrator, a multi-provider handoff state machine, budget/usage
// telemetry storage, or any business-specific policy content: those are
// host-application concerns that belong on top of, not inside, a hook
// runner. See example/ for a runnable end-to-end demonstration.
package hookrunner
