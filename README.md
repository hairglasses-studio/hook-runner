# hook-runner

> **Maintenance has ended.** The source and tagged releases remain available under the MIT license. No further releases or security updates are planned.

[![ci](https://github.com/hairglasses-studio/hook-runner/actions/workflows/ci.yml/badge.svg)](https://github.com/hairglasses-studio/hook-runner/actions/workflows/ci.yml) [![Go Reference](https://pkg.go.dev/badge/github.com/hairglasses-studio/hook-runner.svg)](https://pkg.go.dev/github.com/hairglasses-studio/hook-runner) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A governed hook-execution engine for agent tool-use: load a declarative
`hooks.yaml`, dispatch typed lifecycle events (session start/stop, pre/post
tool call, notification, budget) to configured hooks, run them synchronously
(blocking) or asynchronously with per-hook timeouts, gate optional
cost-bearing hooks behind a remaining-budget check, and — for the
`mcp_tool` hook type — invoke an MCP tool in-process instead of shelling out.

It also speaks the Claude Code hook JSON protocol directly (`cc_hooks.go`,
`input.go`), and gives Codex/Gemini-style mid-stream providers the same
lifecycle model via `provider_hook_adapter.go`.

## Why

Most "hook" support in agent tooling is decision-only: a script that
returns allow/block. This is the other half — the thing that actually
*runs* the hooks a config describes, on a schedule, with timeouts, budget
awareness, process-group cleanup, and two different invocation strategies
(shell out, or call an MCP tool in-process).

## How a hook runs

```mermaid
flowchart TD
    A[Event published on the bus] --> B[Executor selects hooks by event type and repo path]
    B --> C{Budget policy}
    C -- skip --> S[Skipped and logged]
    C -- block_on_exceeded --> V[HookBlocked event]
    C -- run --> D{Hook type}
    D -- command --> E[sh -c command, HOOK_ env, payload on stdin]
    D -- mcp_tool --> F[MCPToolInvoker call in process]
    E --> G{Outcome}
    F --> G
    G -- exit 2 or decision block --> V
    G -- exit 0 and approve, ask or no verdict --> OK[Allowed]
    G -- could not run or bad output --> H{Blocking hook?}
    H -- yes: sync or lifecycle.blocking --> V
    H -- no --> L[Logged only, allowed]
```

The host application reads `HookBlocked` from the bus and stops the action.
The `Executor` selects hooks by event type and repo path. The `matchers`
field belongs to the Claude Code settings that `cc_hooks.go` generates; the
`Executor` does not use it.

## Quick start

From the directory containing your application’s `go.mod`, add the library:

```sh
go get github.com/hairglasses-studio/hook-runner
```

Import the executor and its event bus:

```go
import (
	hookrunner "github.com/hairglasses-studio/hook-runner"
	"github.com/hairglasses-studio/hook-runner/eventbus"
)
```

```go
bus := eventbus.NewBus()
executor := hookrunner.NewExecutor(bus)
executor.LoadConfig(repoDir) // reads <repoDir>/hooks.yaml
executor.Start()
defer executor.Stop()

bus.Publish(eventbus.Event{
    Type:     eventbus.ToolCalled,
    RepoPath: repoDir,
    Data: map[string]any{
        "tool":            "Write",
        "tool_input_json": `{"file_path":"secret.env"}`,
    },
})
```

A hook whose stdout is `{"decision":"block","reason":"..."}` publishes an
`eventbus.HookBlocked` event and (for blocking hooks) the caller can
treat the action as denied. A blocking hook that cannot produce a verdict
is denied too; see [Blocking hooks fail closed](#blocking-hooks-fail-closed).

See [`example/`](example/) for a runnable, end-to-end demo: it loads
[`example/hooks.yaml`](example/hooks.yaml), fires a safe write and a
secret-bearing write through the `Executor`, and shows the configured hook
blocking the latter — then separately decodes a raw Claude Code
`PreToolUse` payload and runs it through the built-in policy gates to
produce a block verdict. Run it from the repository root with:

```sh
go run ./example
```

## hooks.yaml

```yaml
hooks:
  tool.called:
    - name: deny-secret-write
      command: ./deny_secret_write.sh   # sh -c; payload piped to stdin as JSON
      sync: true                        # blocking; caller waits for a verdict
      timeout: 5
      lifecycle:
        event: pre_tool
        blocking: true

    - name: audit-via-mcp
      type: mcp_tool                    # invoked in-process, no fork/exec
      tool_name: my_audit_tool
      param_mapping:
        repo: "${event.repo_name}"
      sync: false
      timeout: 10
```

`command` (the default type) runs via `sh -c`, with the triggering event's
fields injected as `HOOK_*` environment variables and — for tool-lifecycle
events — the tool payload piped to stdin as JSON. As a defense-in-depth
measure, `Executor.LoadConfig` rejects any `command` containing active shell
metacharacters (`|`, `;`, `` ` ``, `$(...)`, etc — see
`internal/safety.HasActiveShellMetacharacter`) or an unambiguously
destructive pattern (`rm -rf /`, `git push --force`, ...); point `command`
at a script instead of inlining a pipeline.

`mcp_tool` hooks skip the shell: `Executor.SetMCPInvoker` installs a
callback that resolves `param_mapping` template expressions
(`${event.repo_name}`, `${tool_input.command}`, ...) against the event
payload and invokes the named tool directly.

## Blocking hooks fail closed

A hook is blocking when it has `sync: true` or `lifecycle.blocking: true`.
If a blocking hook cannot produce a verdict, the `Executor` publishes an
`eventbus.HookBlocked` event whose `reason` starts with
`blocking hook "<name>" failed closed:` and names the cause. A missing
script therefore denies the action instead of letting it through.

| Outcome of a blocking `command` hook | Result |
| --- | --- |
| Script path missing (the shell exits 127) | denied, reason `exited with status 127 (command or script not found)` |
| Script not executable (the shell exits 126) | denied, reason `exited with status 126 (command or script not executable)` |
| Process cannot start (for example the repo directory is gone) | denied, reason `could not start: ...` |
| Timeout | denied, reason `timed out after <duration>` |
| Non-zero exit other than a tool-event exit 2 | denied, reason `exited with status N` plus the first 200 bytes of stderr (or stdout) |
| Killed by a signal | denied, reason `terminated by signal` |
| Stdout starts with `{` but is not valid JSON | denied, reason `unparsable verdict output` |
| Valid JSON whose `decision` is not `approve`, `ask`, `block` or empty | denied, reason `unrecognized verdict decision` |
| Exit 2 on a tool event, or `{"decision":"block"}` | denied with the hook's own message (unchanged) |
| Exit 0 with empty output, plain text, or `approve` / `ask` / empty `decision` | allowed |

A blocking `mcp_tool` hook is denied when no invoker is installed, parameter
resolution fails, the invoker returns an error or times out, returns no
result, returns a result with `Err` set, or returns a non-zero exit code.

A non-blocking hook keeps the old behaviour: the failure is logged with
`log/slog` and nothing is published. The `mcp_tool` no-invoker case stays a
logged no-op for non-blocking hooks.

Limits: exit 126 and 127 are the shell's codes, so a script that itself exits
127 for another reason gets the same reason text. A blocking hook that prints
plain text and exits 0 is treated as having no verdict, which is allow. The
`Executor` publishes the denial; the host application must read `HookBlocked`
and stop the action. The tests are in `hooks_failclosed_test.go`.

## Budget gating

A hook with a `budget` policy is a cost-bearing "helper" — one that calls
out to something metered (an LLM, a paid API):

```yaml
    - name: llm-summarize-diff
      command: ./summarize.sh
      budget:
        helper: true
        estimated_cost_usd: 0.02
        min_remaining_usd: 1.00
        skip_on_exceeded: true   # or block_on_exceeded: true
```

`Executor` reads remaining-budget signals off the triggering event's `Data`
(`remaining_budget_usd`, or a `budget_usd`/`spent_usd` pair) and skips or
blocks the hook when funds are insufficient, so optional helper hooks
degrade gracefully instead of either silently overspending or hard-failing
the whole pipeline.

## Claude Code / Codex / Gemini bridging

```go
input, _ := hookrunner.ParseHookInputPayload(rawStdinPayload)

var verdict *hookrunner.CCHookOutput
if denial := hookrunner.BuiltinPolicyDenial(input); denial != nil {
    verdict = hookrunner.PreToolBlockOutputWithDetails(denial.Reason,
        &hookrunner.HookDenialDetails{PolicyClass: denial.PolicyClass})
} else {
    verdict = hookrunner.PreToolApproveOutput()
}
out, _ := verdict.JSON()
fmt.Println(string(out)) // write to stdout for the provider to read
```

`EnforcementForDenial` encodes an asymmetry worth knowing about: a provider
that reads hook verdicts mid-stream (Claude Code) can *prevent* a tool call
before it runs; a provider that executes tools mid-stream before the
verdict arrives (Codex, Gemini in some configurations) can only
*terminate* the session after the fact. `StreamEventToHookEvent` maps a
provider's stream-event names onto the same `CCHookEvent` enum so the same
policy logic covers both shapes.

## Built-in policy hooks

Three small, genuinely reusable building blocks ship in `policy.go`, backed
by `internal/safety` and `internal/inflight`:

- **`BuiltinBashDestructiveDenial`** — blocks `Bash` calls whose command a
  quote/heredoc-aware classifier flags as destructive, privileged, a force
  push, or a secret-bearing write.
- **`BuiltinTrustAnchorDenial`** — blocks `Edit`/`Write`/... calls targeting
  a path your host application has marked as protected (the "trust anchor"
  concept in `internal/safety/trust_anchor.go` — swap `TrustAnchorPaths()`
  for your own list).
- **`BuiltinInflightReservation`** — advisory cross-session in-flight-edit
  detection: warns (never blocks) when a *different* agent session already
  holds a write reservation on the same file, closing the "two parallel
  agents silently overwrite each other's WIP" hazard.

The classifier is a text heuristic with measured gaps; see
[docs/classifier-error-rates.md](docs/classifier-error-rates.md).

`BuiltinPolicyDenial` composes the first two in precedence order as a
starting point; host applications are expected to layer their own checks
around it.

## Package layout

```
.                          package hookrunner — the execution engine
├── hooks.go               HookDef, HookConfig, Executor, lifecycle + budget gating
├── chain.go               HookChain: sequential/parallel execution, per-hook timeouts
├── mcp_tool.go            mcp_tool hook type: in-process MCP tool invocation
├── cc_hooks.go            Claude Code hook JSON types (CCHookDef, CCHookOutput, ...)
├── input.go               ClaudeHookInput parsing (tool_input/tool_response coercion)
├── policy.go              Built-in policy hooks (see above)
├── provider_hook_adapter.go  Codex/Gemini mid-stream hook-event mapping
├── process_group_{unix,other}.go  Process-group start/kill per OS
├── eventbus/              Minimal in-process pub/sub (the subset Executor needs)
├── internal/safety/       Command-safety classifier + trust-anchor path check
├── internal/jsonl/        Validated, concurrency-safe append-only JSONL writes
├── internal/inflight/     Cross-session file-edit reservation registry
└── example/               Runnable end-to-end demo (see Quick start)
```

## What this is not

This ships the execution engine and a few worked policy examples — not a
fleet orchestrator, a multi-provider handoff state machine, budget/usage
telemetry storage, or any business-specific policy content. Those are
host-application concerns that belong on top of a hook runner, not inside
one.

## How it was built

The repository owner designed hook-runner and directed AI coding agents to
write most of the code, using the owner's own agent-fleet harness (more at
[hairglasses.net](https://hairglasses.net)). The checks that gate a change are
gofmt, `go vet`, `govulncheck` and `go test -race`, defined in
[`.github/workflows/go.yml`](.github/workflows/go.yml). One early commit in
the history carries an AI co-author trailer; later commits do not. The
hairglasses-oss AI policy asks for disclosure in the pull request description
rather than in commit trailers, so new changes disclose there. The history was
not rewritten.

## Status

[v0.2.0](https://github.com/hairglasses-studio/hook-runner/releases/tag/v0.2.0) is the final tagged release. The original Go module path remains unchanged.

## Related

Part of a set of small Go packages for running fleets of coding agents:

- [mcp-gateway](https://github.com/hairglasses-studio/mcp-gateway): JSON-RPC reverse proxy for MCP servers
- [agent-patterns](https://github.com/hairglasses-studio/agent-patterns): multi-agent coordination primitives
- [durable-recovery](https://github.com/hairglasses-studio/durable-recovery): crash recovery and resume for agent sessions
- [leasequeue](https://github.com/hairglasses-studio/leasequeue): crash-safe work leases with fencing tokens
- [worktree-isolate](https://github.com/hairglasses-studio/worktree-isolate): git worktrees for parallel agents
- [agentloop](https://github.com/hairglasses-studio/agentloop): guarded control loop with budget enforcement
- [agent-consensus](https://github.com/hairglasses-studio/agent-consensus): quorum before an agent acts
- [provider-quota](https://github.com/hairglasses-studio/provider-quota): LLM rate-limit headroom signal
- [provider-shim](https://github.com/hairglasses-studio/provider-shim): one interface over the Claude, Codex and Gemini CLIs
- [browserctl](https://github.com/hairglasses-studio/browserctl): Chrome DevTools Protocol reliability facade
- [syspressure](https://github.com/hairglasses-studio/syspressure): system pressure classifier

## Contributing

The [contribution guide](CONTRIBUTING.md) is retained for reference. See [SECURITY.md](SECURITY.md) for private reporting guidance.

## License

MIT — see [LICENSE](LICENSE).
