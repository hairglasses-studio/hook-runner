package hookrunner

import "testing"

func TestStreamEventToHookEvent(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		want CCHookEvent
		ok   bool
	}{
		"tool_use":      {CCPreToolUse, true},
		"function_call": {CCPreToolUse, true},
		"tool_result":   {CCPostToolUse, true},
		"agent_message": {CCSubagentStart, true},
		"compact":       {CCPreCompact, true},
		"result":        {CCStop, true},
		"notification":  {CCNotification, true},
		"content_delta": {"", false},
		"":              {"", false},
		"  TOOL_USE  ":  {CCPreToolUse, true}, // case/space tolerant
	}
	for in, exp := range cases {
		got, ok := StreamEventToHookEvent(in)
		if ok != exp.ok || got != exp.want {
			t.Errorf("StreamEventToHookEvent(%q) = (%q,%v), want (%q,%v)", in, got, ok, exp.want, exp.ok)
		}
	}
}

func TestEnforcementForDenial(t *testing.T) {
	t.Parallel()
	if EnforcementForDenial("claude") != EnforcePrevent {
		t.Error("claude should prevent per-tool (reads mid-stream)")
	}
	for _, p := range []string{"codex", "gemini", "GEMINI", " Codex "} {
		if EnforcementForDenial(p) != EnforceTerminate {
			t.Errorf("%q should enforce by termination (executes mid-stream)", p)
		}
	}
}

func TestIsMidStreamProvider(t *testing.T) {
	t.Parallel()
	if IsMidStreamProvider("claude") {
		t.Error("claude is not mid-stream")
	}
	if !IsMidStreamProvider("codex") || !IsMidStreamProvider("gemini") {
		t.Error("codex and gemini are mid-stream")
	}
}
