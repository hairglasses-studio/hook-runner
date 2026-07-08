package hookrunner

import (
	"encoding/json"
	"fmt"
	"strings"
)

// ClaudeHookInput captures the common Claude Code hook payload fields a
// provider-neutral hook runner needs to evaluate policy and produce a
// verdict.
type ClaudeHookInput struct {
	SessionID    string         `json:"session_id,omitempty"`
	Transcript   string         `json:"transcript_path,omitempty"`
	CWD          string         `json:"cwd,omitempty"`
	HookEvent    string         `json:"hook_event_name,omitempty"`
	ToolName     string         `json:"tool_name,omitempty"`
	ToolInput    map[string]any `json:"tool_input,omitempty"`
	ToolResponse map[string]any `json:"tool_response,omitempty"`
	Prompt       string         `json:"prompt,omitempty"`
}

// UnmarshalJSON tolerates tool_input/tool_response payload variants (object,
// JSON string, or plain string). Non-object payloads are coerced into
// lightweight maps so hook policy evaluation remains robust instead of
// failing with parse errors — providers are not always consistent about
// whether these fields are JSON objects or JSON-encoded strings.
func (c *ClaudeHookInput) UnmarshalJSON(data []byte) error {
	type alias ClaudeHookInput
	var raw struct {
		alias
		ToolInput    json.RawMessage `json:"tool_input,omitempty"`
		ToolResponse json.RawMessage `json:"tool_response,omitempty"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*c = ClaudeHookInput(raw.alias)
	toolInput, err := decodeHookToolInput(raw.ToolInput, c.ToolName)
	if err != nil {
		return err
	}
	c.ToolInput = toolInput
	if len(raw.ToolResponse) == 0 || string(raw.ToolResponse) == "null" {
		return nil
	}

	var responseMap map[string]any
	if err := json.Unmarshal(raw.ToolResponse, &responseMap); err == nil {
		c.ToolResponse = responseMap
		return nil
	}

	var responseText string
	if err := json.Unmarshal(raw.ToolResponse, &responseText); err != nil {
		return nil
	}
	responseText = strings.TrimSpace(responseText)
	if responseText == "" {
		return nil
	}
	if strings.HasPrefix(responseText, "{") && strings.HasSuffix(responseText, "}") {
		if err := json.Unmarshal([]byte(responseText), &responseMap); err == nil {
			c.ToolResponse = responseMap
			return nil
		}
	}
	c.ToolResponse = map[string]any{"error": responseText}
	return nil
}

func decodeHookToolInput(raw json.RawMessage, toolName string) (map[string]any, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}

	var inputMap map[string]any
	if err := json.Unmarshal(raw, &inputMap); err == nil {
		return inputMap, nil
	}

	var inputText string
	if err := json.Unmarshal(raw, &inputText); err == nil {
		inputText = strings.TrimSpace(inputText)
		if inputText == "" {
			return nil, nil
		}
		if strings.HasPrefix(inputText, "{") && strings.HasSuffix(inputText, "}") {
			if err := json.Unmarshal([]byte(inputText), &inputMap); err == nil {
				return inputMap, nil
			}
		}
		if strings.EqualFold(strings.TrimSpace(toolName), "Bash") {
			return map[string]any{"command": inputText}, nil
		}
		return map[string]any{"value": inputText}, nil
	}

	return nil, fmt.Errorf("unsupported tool_input payload shape")
}

// ParseHookInputPayload decodes a raw Claude Code hook stdin payload into a
// ClaudeHookInput. Empty payloads decode to the zero value. Payloads that
// are not valid JSON but look like a bare shell command fall back to a
// synthetic Bash ClaudeHookInput via ParseFallbackHookInput, matching the
// historical behaviour of hook scripts invoked with a raw command line
// instead of a JSON envelope.
func ParseHookInputPayload(payload []byte) (ClaudeHookInput, error) {
	var input ClaudeHookInput
	trimmed := strings.TrimSpace(string(payload))
	if trimmed == "" {
		return input, nil
	}
	if err := json.Unmarshal([]byte(trimmed), &input); err == nil {
		return input, nil
	}
	if fallback, ok := ParseFallbackHookInput(trimmed); ok {
		return fallback, nil
	}
	return ClaudeHookInput{}, fmt.Errorf("parse hook input: not valid JSON and not a bare command")
}

// ParseFallbackHookInput synthesizes a Bash ClaudeHookInput from a raw,
// non-JSON string. ok is false when trimmed is empty or looks like it was
// meant to be JSON (starts with '{' or '[') but failed to parse — in that
// case the caller should surface the original JSON parse error instead of
// silently guessing.
func ParseFallbackHookInput(trimmed string) (input ClaudeHookInput, ok bool) {
	if trimmed == "" {
		return ClaudeHookInput{}, false
	}
	switch trimmed[0] {
	case '{', '[':
		return ClaudeHookInput{}, false
	default:
		return ClaudeHookInput{
			ToolName: "Bash",
			ToolInput: map[string]any{
				"command": trimmed,
			},
		}, true
	}
}

// toolInputString reads a string field from a ClaudeHookInput.ToolInput map,
// returning "" if the key is absent or not a string.
func toolInputString(toolInput map[string]any, key string) string {
	if len(toolInput) == 0 {
		return ""
	}
	v, ok := toolInput[key]
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return s
}
