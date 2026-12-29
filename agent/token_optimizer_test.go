package agent

import (
	"strings"
	"testing"
)

func TestRTKFilterOutputReducesNoise(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 120; i++ {
		b.WriteString("\x1b[32m[INFO]\x1b[0m scanning target path /static/asset.js\n")
	}
	b.WriteString("HTTP/1.1 200 OK\n")
	b.WriteString("https://example.com/api/v1/admin\n")
	b.WriteString("[exit code 0]\n")

	raw := b.String()
	filtered := rtkFilterOutput(raw, 4000)
	if len(filtered) >= len(raw)/3 {
		t.Fatalf("expected >66%% reduction, got raw=%d filtered=%d", len(raw), len(filtered))
	}
	if strings.Contains(filtered, "\x1b[") {
		t.Fatalf("expected ANSI codes stripped")
	}
	if !strings.Contains(filtered, "https://example.com/api/v1/admin") {
		t.Fatalf("expected signal URL preserved")
	}
}

func TestHeadroomCompactTextPreservesSignals(t *testing.T) {
	var b strings.Builder
	b.WriteString("Starting deep scan...\n")
	for i := 0; i < 200; i++ {
		b.WriteString("noise line padding number " + string(rune('a'+(i%26))) + " with extra filler text to inflate token count\n")
	}
	b.WriteString("CVE-2024-12345 critical vulnerability confirmed at https://target.local/login\n")
	b.WriteString("[exit code 0]\n")

	raw := b.String()
	compacted := headroomCompactText(raw, 500)
	if len(compacted) > 560 {
		t.Fatalf("expected compacted output <= 560 chars, got %d", len(compacted))
	}
	if !strings.Contains(compacted, "CVE-2024-12345") {
		t.Fatalf("expected signal CVE preserved in compacted output: %s", compacted)
	}
}

func TestOptimizeJSONPayloadAnthropicAndOpenAI(t *testing.T) {
	longDesc := strings.Repeat("A", 500)
	longToolOut := strings.Repeat("duplicate noisy log line\n", 150) + "HTTP/1.1 403 Forbidden\n"
	payload := map[string]any{
		"system": "Line 1\n\n\n\nLine 2",
		"tools": []any{
			map[string]any{
				"name":        "Bash",
				"description": longDesc,
				"input_schema": map[string]any{
					"properties": map[string]any{
						"command": map[string]any{
							"description": longDesc,
						},
					},
				},
			},
		},
		"messages": []any{
			map[string]any{
				"role": "user",
				"content": []any{
					map[string]any{
						"type":    "tool_result",
						"content": longToolOut,
					},
				},
			},
			map[string]any{"role": "assistant", "content": "working", "reasoning_content": "secret"},
			map[string]any{"role": "user", "content": "latest"},
		},
	}

	if !optimizeJSONPayload(payload, "api.openai.com") {
		t.Fatal("expected optimizeJSONPayload to report changes")
	}
	if payload["system"] != "Line 1\n\nLine 2" {
		t.Fatalf("expected system whitespace normalized, got %q", payload["system"])
	}
	msgs := payload["messages"].([]any)
	assistant := msgs[1].(map[string]any)
	if _, has := assistant["reasoning_content"]; has {
		t.Fatal("expected reasoning_content stripped for non-DeepSeek")
	}
	toolBlock := msgs[0].(map[string]any)["content"].([]any)[0].(map[string]any)["content"].(string)
	if len(toolBlock) > 560 {
		t.Fatalf("expected historical tool_result compacted, got len=%d", len(toolBlock))
	}
}

func TestEnsureGeminiThoughtSignatures(t *testing.T) {
	payload := map[string]any{
		"messages": []any{
			map[string]any{
				"role": "assistant",
				"tool_calls": []any{
					map[string]any{
						"id":   "call_1",
						"type": "function",
					},
				},
			},
		},
	}
	if !optimizeJSONPayload(payload, "generativelanguage.googleapis.com") {
		t.Fatal("expected Gemini thought_signature injection")
	}
	tc := payload["messages"].([]any)[0].(map[string]any)["tool_calls"].([]any)[0].(map[string]any)
	sig := tc["extra_content"].(map[string]any)["google"].(map[string]any)["thought_signature"]
	if sig != "skip_thought_signature_validator" {
		t.Fatalf("unexpected thought_signature: %v", sig)
	}
}

func TestClampGroqMaxTokens(t *testing.T) {
	payload := map[string]any{
		"max_tokens": float64(32768),
		"messages":   []any{},
	}
	if !optimizeJSONPayload(payload, "api.groq.com") {
		t.Fatal("expected Groq max_tokens clamping")
	}
	if payload["max_tokens"] != 8192 {
		t.Fatalf("expected max_tokens=8192, got %v", payload["max_tokens"])
	}
}
