package hookrunner

import "testing"

func TestParseHookInputPayload_Empty(t *testing.T) {
	t.Parallel()
	input, err := ParseHookInputPayload(nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if input.ToolName != "" {
		t.Errorf("expected zero-value input, got %+v", input)
	}
}

func TestParseHookInputPayload_JSONObject(t *testing.T) {
	t.Parallel()
	payload := []byte(`{"tool_name":"Bash","tool_input":{"command":"ls"},"session_id":"s1"}`)
	input, err := ParseHookInputPayload(payload)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if input.ToolName != "Bash" {
		t.Errorf("tool_name = %q, want %q", input.ToolName, "Bash")
	}
	if input.SessionID != "s1" {
		t.Errorf("session_id = %q, want %q", input.SessionID, "s1")
	}
	if toolInputString(input.ToolInput, "command") != "ls" {
		t.Errorf("tool_input.command = %q, want %q", toolInputString(input.ToolInput, "command"), "ls")
	}
}

func TestParseHookInputPayload_BareCommandFallback(t *testing.T) {
	t.Parallel()
	input, err := ParseHookInputPayload([]byte("rm -rf /tmp/scratch"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if input.ToolName != "Bash" {
		t.Errorf("fallback tool_name = %q, want Bash", input.ToolName)
	}
	if toolInputString(input.ToolInput, "command") != "rm -rf /tmp/scratch" {
		t.Errorf("fallback command = %q, want the raw payload", toolInputString(input.ToolInput, "command"))
	}
}

func TestParseHookInputPayload_MalformedJSONNotFallback(t *testing.T) {
	t.Parallel()
	// Starts with '{' so it must surface the JSON error, not silently guess.
	_, err := ParseHookInputPayload([]byte(`{"tool_name": `))
	if err == nil {
		t.Fatal("expected a parse error for malformed JSON, not a silent fallback")
	}
}

func TestClaudeHookInput_ToolInputAsJSONString(t *testing.T) {
	t.Parallel()
	// Some providers encode tool_input as a JSON-in-a-string rather than a
	// nested object.
	payload := []byte(`{"tool_name":"Bash","tool_input":"{\"command\":\"echo hi\"}"}`)
	input, err := ParseHookInputPayload(payload)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if toolInputString(input.ToolInput, "command") != "echo hi" {
		t.Errorf("command = %q, want %q", toolInputString(input.ToolInput, "command"), "echo hi")
	}
}

func TestClaudeHookInput_ToolInputPlainStringForBash(t *testing.T) {
	t.Parallel()
	payload := []byte(`{"tool_name":"Bash","tool_input":"ls -la"}`)
	input, err := ParseHookInputPayload(payload)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if toolInputString(input.ToolInput, "command") != "ls -la" {
		t.Errorf("command = %q, want %q", toolInputString(input.ToolInput, "command"), "ls -la")
	}
}

func TestClaudeHookInput_ToolResponseVariants(t *testing.T) {
	t.Parallel()

	t.Run("object", func(t *testing.T) {
		t.Parallel()
		payload := []byte(`{"tool_response":{"ok":true}}`)
		input, err := ParseHookInputPayload(payload)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if input.ToolResponse["ok"] != true {
			t.Errorf("tool_response.ok = %v, want true", input.ToolResponse["ok"])
		}
	})

	t.Run("json string", func(t *testing.T) {
		t.Parallel()
		payload := []byte(`{"tool_response":"{\"ok\":true}"}`)
		input, err := ParseHookInputPayload(payload)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if input.ToolResponse["ok"] != true {
			t.Errorf("tool_response.ok = %v, want true", input.ToolResponse["ok"])
		}
	})

	t.Run("plain string", func(t *testing.T) {
		t.Parallel()
		payload := []byte(`{"tool_response":"boom"}`)
		input, err := ParseHookInputPayload(payload)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if input.ToolResponse["error"] != "boom" {
			t.Errorf("tool_response.error = %v, want %q", input.ToolResponse["error"], "boom")
		}
	})

	t.Run("null", func(t *testing.T) {
		t.Parallel()
		payload := []byte(`{"tool_response":null}`)
		input, err := ParseHookInputPayload(payload)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if input.ToolResponse != nil {
			t.Errorf("tool_response = %v, want nil", input.ToolResponse)
		}
	})
}

func TestParseFallbackHookInput(t *testing.T) {
	t.Parallel()
	if _, ok := ParseFallbackHookInput(""); ok {
		t.Error("empty string should not produce a fallback input")
	}
	if _, ok := ParseFallbackHookInput("{not json"); ok {
		t.Error("strings starting with '{' should not fall back (should surface the JSON error upstream instead)")
	}
	if _, ok := ParseFallbackHookInput("[1,2]"); ok {
		t.Error("strings starting with '[' should not fall back")
	}
	input, ok := ParseFallbackHookInput("git status")
	if !ok {
		t.Fatal("expected a fallback input for a bare command")
	}
	if input.ToolName != "Bash" || toolInputString(input.ToolInput, "command") != "git status" {
		t.Errorf("got %+v", input)
	}
}

func TestToolInputString(t *testing.T) {
	t.Parallel()
	if got := toolInputString(nil, "command"); got != "" {
		t.Errorf("nil map: got %q, want empty", got)
	}
	m := map[string]any{"command": "ls", "count": 3}
	if got := toolInputString(m, "command"); got != "ls" {
		t.Errorf("got %q, want %q", got, "ls")
	}
	if got := toolInputString(m, "count"); got != "" {
		t.Errorf("non-string value: got %q, want empty", got)
	}
	if got := toolInputString(m, "missing"); got != "" {
		t.Errorf("missing key: got %q, want empty", got)
	}
}
