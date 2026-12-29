package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

var (
	ansiEscapeRe     = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	multiNewlineRe   = regexp.MustCompile(`\n{3,}`)
	signalLinePrefix = []string{
		"http/", "status:", "error", "err:", "warn", "fail", "exception",
		"cve-", "cwe-", "vuln", "finding", "critical", "high", "medium",
		"set-cookie:", "location:", "www-authenticate:", "content-security-policy:",
		"access-control-", "authorization:", "[exit code", "http://", "https://",
	}
)

// optimizeJSONPayload applies RTK-style noise stripping and Headroom-style
// context compression to outbound LLM JSON payloads (OpenAI, Anthropic, Ollama, Gemini).
// Returns true if payload was modified.
func optimizeJSONPayload(payload map[string]any, host string) bool {
	if payload == nil {
		return false
	}
	changed := false
	lowHost := strings.ToLower(host)
	isDeepSeek := strings.Contains(lowHost, "deepseek.com")
	isGemini := strings.Contains(lowHost, "generativelanguage.googleapis.com")
	isGroq := strings.Contains(lowHost, "api.groq.com")

	if isGroq {
		for _, k := range []string{"max_tokens", "max_completion_tokens"} {
			if v, ok := payload[k].(float64); ok && v > 8192 {
				payload[k] = 8192
				changed = true
			}
		}
	}

	// 1. Compact tool definitions (both OpenAI function-style and Anthropic input_schema-style).
	if tools, ok := payload["tools"].([]any); ok {
		for _, item := range tools {
			tm, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if fn, ok := tm["function"].(map[string]any); ok {
				name, _ := fn["name"].(string)
				if compactToolSchemaMap(fn, name, "parameters") {
					changed = true
				}
			} else {
				name, _ := tm["name"].(string)
				if compactToolSchemaMap(tm, name, "input_schema") {
					changed = true
				}
			}
		}
	}

	// 2. Normalize Anthropic top-level system prompt whitespace if present.
	switch sys := payload["system"].(type) {
	case string:
		if norm := normalizePromptWhitespace(sys); norm != sys {
			payload["system"] = norm
			changed = true
		}
	case []any:
		for _, blk := range sys {
			if bm, ok := blk.(map[string]any); ok {
				if txt, ok := bm["text"].(string); ok {
					if norm := normalizePromptWhitespace(txt); norm != txt {
						bm["text"] = norm
						changed = true
					}
				}
			}
		}
	}

	// 3. Sanitize messages & apply RTK + Headroom compression.
	if msgs, ok := payload["messages"].([]any); ok {
		cutoff := len(msgs) - 2
		for i, item := range msgs {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if !isDeepSeek {
				if _, has := m["reasoning_content"]; has {
					delete(m, "reasoning_content")
					changed = true
				}
			}
			role, _ := m["role"].(string)
			if i == 0 && role == "system" {
				if txt, ok := m["content"].(string); ok {
					if norm := normalizePromptWhitespace(txt); norm != txt {
						m["content"] = norm
						changed = true
					}
				}
				continue
			}

			isHistorical := i > 0 && i < cutoff
			if compactMessageContent(m, role, isHistorical) {
				changed = true
			}
			if isGemini && role == "assistant" {
				if ensureGeminiThoughtSignatures(m) {
					changed = true
				}
			}
			if role == "assistant" {
				if ensureValidToolCallArgs(m) {
					changed = true
				}
			}
		}
	}

	return changed
}

func ensureValidToolCallArgs(m map[string]any) bool {
	tcs, ok := m["tool_calls"].([]any)
	if !ok || len(tcs) == 0 {
		return false
	}
	changed := false
	for _, item := range tcs {
		tc, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if fn, ok := tc["function"].(map[string]any); ok {
			if args, ok := fn["arguments"].(string); !ok || strings.TrimSpace(args) == "" {
				fn["arguments"] = "{}"
				changed = true
			}
		}
	}
	return changed
}

// ensureGeminiThoughtSignatures injects Google's documented dummy
// thought_signature on historical assistant tool_calls when missing so
// Gemini's OpenAI-compatible endpoint never rejects multi-turn tool calls.
func ensureGeminiThoughtSignatures(m map[string]any) bool {
	tcs, ok := m["tool_calls"].([]any)
	if !ok || len(tcs) == 0 {
		return false
	}
	changed := false
	for _, item := range tcs {
		tc, ok := item.(map[string]any)
		if !ok {
			continue
		}
		extra, _ := tc["extra_content"].(map[string]any)
		if extra == nil {
			extra = map[string]any{}
		}
		google, _ := extra["google"].(map[string]any)
		if google == nil {
			google = map[string]any{}
		}
		if sig, _ := google["thought_signature"].(string); sig == "" {
			google["thought_signature"] = "skip_thought_signature_validator"
			extra["google"] = google
			tc["extra_content"] = extra
			changed = true
		}
	}
	return changed
}

func compactToolSchemaMap(m map[string]any, name, schemaKey string) bool {
	changed := false
	descLimit := 200
	if name == "Skill" {
		descLimit = 450
	}
	if desc, ok := m["description"].(string); ok && len(desc) > descLimit {
		m["description"] = desc[:descLimit] + " [compacted]"
		changed = true
	}
	if schema, ok := m[schemaKey].(map[string]any); ok {
		if typ, _ := schema["type"].(string); typ == "object" {
			if props, has := schema["properties"]; !has || props == nil {
				schema["properties"] = map[string]any{}
				changed = true
			}
		}
		if props, ok := schema["properties"].(map[string]any); ok {
			for _, pv := range props {
				pm, ok := pv.(map[string]any)
				if !ok {
					continue
				}
				if pdesc, ok := pm["description"].(string); ok && len(pdesc) > 100 {
					pm["description"] = pdesc[:100] + "…"
					changed = true
				}
			}
		}
	}
	return changed
}

func compactMessageContent(m map[string]any, role string, isHistorical bool) bool {
	changed := false
	switch content := m["content"].(type) {
	case string:
		var updated string
		if isHistorical {
			limit := 500
			if role == "assistant" {
				limit = 800
			}
			if len(content) > limit {
				updated = headroomCompactText(content, limit)
			} else {
				updated = content
			}
		} else if role == "tool" && len(content) > 1500 {
			updated = rtkFilterOutput(content, 4000)
		} else {
			updated = content
		}
		if updated != content {
			m["content"] = updated
			changed = true
		}
	case []any:
		for _, blk := range content {
			bm, ok := blk.(map[string]any)
			if !ok {
				continue
			}
			btype, _ := bm["type"].(string)
			switch btype {
			case "tool_result":
				if txt, ok := bm["content"].(string); ok {
					updated := txt
					if isHistorical && len(txt) > 500 {
						updated = headroomCompactText(txt, 500)
					} else if !isHistorical && len(txt) > 1500 {
						updated = rtkFilterOutput(txt, 4000)
					}
					if updated != txt {
						bm["content"] = updated
						changed = true
					}
				}
			case "text":
				if txt, ok := bm["text"].(string); ok {
					updated := txt
					if isHistorical && len(txt) > 800 {
						updated = headroomCompactText(txt, 800)
					}
					if updated != txt {
						bm["text"] = updated
						changed = true
					}
				}
			}
		}
	}
	return changed
}

func normalizePromptWhitespace(s string) string {
	if !strings.Contains(s, "\n\n\n") && !strings.Contains(s, "\r") {
		return s
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return multiNewlineRe.ReplaceAllString(s, "\n\n")
}

// rtkFilterOutput strips ANSI codes, progress-bar carriage returns, redundant
// blank/duplicate lines, and pretty-printed JSON indentation, then caps to maxChars.
func rtkFilterOutput(s string, maxChars int) string {
	cleaned := ansiEscapeRe.ReplaceAllString(s, "")
	cleaned = strings.ReplaceAll(cleaned, "\r\n", "\n")

	lines := strings.Split(cleaned, "\n")
	out := make([]string, 0, len(lines))
	seenCounts := make(map[string]int, len(lines))
	var prev string
	repeat := 0

	for _, line := range lines {
		// Handle \r spinner/progress bar overwrites by keeping only the last segment.
		if idx := strings.LastIndexByte(line, '\r'); idx >= 0 {
			line = line[idx+1:]
		}
		trimmed := strings.TrimRight(line, " \t")
		if trimmed == "" && prev == "" {
			continue
		}
		if trimmed == prev {
			repeat++
			continue
		}
		if repeat > 0 {
			out = append(out, fmt.Sprintf("[... repeated %d more time(s)]", repeat))
			repeat = 0
		}
		// Global deduplication for noisy repeated non-empty lines (>3 occurrences).
		if len(trimmed) > 12 {
			seenCounts[trimmed]++
			if seenCounts[trimmed] > 3 {
				if seenCounts[trimmed] == 4 {
					out = append(out, "[... duplicate line suppressed ...]")
				}
				prev = trimmed
				continue
			}
		}
		out = append(out, trimmed)
		prev = trimmed
	}
	if repeat > 0 {
		out = append(out, fmt.Sprintf("[... repeated %d more time(s)]", repeat))
	}

	joined := strings.Join(out, "\n")
	// Minify standalone JSON payloads if it saves space.
	trimmedJSON := strings.TrimSpace(joined)
	if (strings.HasPrefix(trimmedJSON, "{") && strings.HasSuffix(trimmedJSON, "}")) ||
		(strings.HasPrefix(trimmedJSON, "[") && strings.HasSuffix(trimmedJSON, "]")) {
		var buf bytes.Buffer
		if err := json.Compact(&buf, []byte(trimmedJSON)); err == nil && buf.Len() < len(joined) {
			joined = buf.String()
		}
	}

	if maxChars <= 0 || len(joined) <= maxChars {
		return joined
	}
	head := maxChars * 60 / 100
	tail := maxChars * 25 / 100
	if head+tail >= len(joined) {
		return joined
	}
	omitted := len(joined) - head - tail
	return joined[:head] + fmt.Sprintf("\n\n[... %d chars filtered by RedLoop Token Optimizer ...]\n\n", omitted) + joined[len(joined)-tail:]
}

// headroomCompactText applies RTK filtering and then extracts high-signal lines
// (HTTP status, URLs, findings, errors, exit codes) + head/tail summary within maxChars.
func headroomCompactText(s string, maxChars int) string {
	filtered := rtkFilterOutput(s, 0)
	if len(filtered) <= maxChars {
		return filtered
	}
	lines := strings.Split(filtered, "\n")
	var signals []string
	seen := make(map[string]bool)
	for _, line := range lines {
		low := strings.ToLower(strings.TrimSpace(line))
		if low == "" {
			continue
		}
		isSignal := false
		for _, p := range signalLinePrefix {
			if strings.Contains(low, p) {
				isSignal = true
				break
			}
		}
		if isSignal && !seen[line] {
			seen[line] = true
			if len(line) > 160 {
				signals = append(signals, line[:160]+"…")
			} else {
				signals = append(signals, line)
			}
			if len(signals) >= 5 {
				break
			}
		}
	}
	signalBlock := ""
	if len(signals) > 0 {
		signalBlock = "\n[signals]\n" + strings.Join(signals, "\n")
	}
	budget := maxChars - len(signalBlock) - 64
	if budget < 120 {
		if len(filtered) > maxChars {
			return filtered[:maxChars-24] + "\n[... compacted ...]"
		}
		return filtered
	}
	head := budget * 65 / 100
	tail := budget - head
	if head+tail >= len(filtered) {
		return filtered
	}
	omitted := len(filtered) - head - tail
	return filtered[:head] + fmt.Sprintf("\n[... %d chars compacted ...]\n", omitted) + filtered[len(filtered)-tail:] + signalBlock
}
