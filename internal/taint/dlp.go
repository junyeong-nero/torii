package taint

import (
	"encoding/json"
	"regexp"
)

type secretRule struct {
	name string
	re   *regexp.Regexp
}

var secretRules = []secretRule{
	{
		name: "PRIVATE_KEY",
		re:   regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
	},
	{
		name: "AWS_ACCESS_KEY",
		re:   regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
	},
	{
		name: "GITHUB_TOKEN",
		re:   regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`),
	},
	{
		name: "OPENROUTER_KEY",
		re:   regexp.MustCompile(`\bsk-or-v1-[A-Za-z0-9]{32,}\b`),
	},
	{
		name: "ANTHROPIC_KEY",
		re:   regexp.MustCompile(`\bsk-ant-[A-Za-z0-9\-_]{20,}\b`),
	},
	{
		name: "OPENAI_KEY",
		re:   regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9\-_]{20,}\b`),
	},
	{
		name: "GOOGLE_API_KEY",
		re:   regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`),
	},
	{
		name: "GITLAB_TOKEN",
		re:   regexp.MustCompile(`\bglpat-[A-Za-z0-9\-_]{20,}\b`),
	},
	{
		name: "NPM_TOKEN",
		re:   regexp.MustCompile(`\bnpm_[A-Za-z0-9]{30,}\b`),
	},
	{
		name: "PYPI_TOKEN",
		re:   regexp.MustCompile(`\bpypi-[A-Za-z0-9\-_]{30,}\b`),
	},
	{
		name: "HUGGINGFACE_TOKEN",
		re:   regexp.MustCompile(`\bhf_[A-Za-z0-9]{25,}\b`),
	},
	{
		name: "SLACK_TOKEN",
		re:   regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9\-]{10,}\b`),
	},
	{
		name: "STRIPE_KEY",
		re:   regexp.MustCompile(`\bsk_live_[A-Za-z0-9]{16,}\b`),
	},
}

// RedactSecrets replaces high-confidence secret literals with deterministic placeholders.
func RedactSecrets(text string) (string, []string) {
	if text == "" {
		return text, nil
	}
	var findings []string
	seen := make(map[string]struct{})
	out := text
	for _, rule := range secretRules {
		if rule.re.MatchString(out) {
			out = rule.re.ReplaceAllString(out, "[TORII_REDACTED:"+rule.name+"]")
			if _, ok := seen[rule.name]; !ok {
				seen[rule.name] = struct{}{}
				findings = append(findings, rule.name)
			}
		}
	}
	return out, findings
}

// RedactToolResultsJSON redacts secrets inside tool outputs in Anthropic Messages,
// OpenAI Chat Completions, and OpenAI Responses request payloads.
func RedactToolResultsJSON(body []byte) ([]byte, []string, bool) {
	var root map[string]any
	if err := json.Unmarshal(body, &root); err != nil {
		return body, nil, false
	}

	var allFindings []string
	seen := make(map[string]struct{})
	modified := false

	record := func(f []string) {
		for _, item := range f {
			if _, ok := seen[item]; !ok {
				seen[item] = struct{}{}
				allFindings = append(allFindings, item)
			}
		}
	}

	redactValue := func(v any) (any, bool) {
		switch x := v.(type) {
		case string:
			redacted, f := RedactSecrets(x)
			if len(f) > 0 {
				record(f)
				return redacted, true
			}
		case []any:
			changed := false
			for i, elem := range x {
				m, ok := elem.(map[string]any)
				if !ok {
					continue
				}
				if s, ok := m["text"].(string); ok {
					redacted, f := RedactSecrets(s)
					if len(f) > 0 {
						m["text"] = redacted
						record(f)
						changed = true
					}
				}
				if s, ok := m["content"].(string); ok {
					redacted, f := RedactSecrets(s)
					if len(f) > 0 {
						m["content"] = redacted
						record(f)
						changed = true
					}
				}
				x[i] = m
			}
			return x, changed
		}
		return v, false
	}

	// Anthropic Messages & OpenAI Chat Completions: messages[]
	if msgs, ok := root["messages"].([]any); ok {
		for _, rawMsg := range msgs {
			msg, ok := rawMsg.(map[string]any)
			if !ok {
				continue
			}
			role, _ := msg["role"].(string)
			if role == "tool" {
				if v, ch := redactValue(msg["content"]); ch {
					msg["content"] = v
					modified = true
				}
				continue
			}
			// Anthropic tool_result blocks inside user messages.
			if blocks, ok := msg["content"].([]any); ok {
				for _, rawBlk := range blocks {
					blk, ok := rawBlk.(map[string]any)
					if !ok {
						continue
					}
					if blk["type"] == "tool_result" {
						if v, ch := redactValue(blk["content"]); ch {
							blk["content"] = v
							modified = true
						}
					}
				}
			}
		}
	}

	// OpenAI Responses API: input[]
	if inputs, ok := root["input"].([]any); ok {
		for _, rawItem := range inputs {
			item, ok := rawItem.(map[string]any)
			if !ok {
				continue
			}
			if item["type"] == "function_call_output" {
				if v, ch := redactValue(item["output"]); ch {
					item["output"] = v
					modified = true
				}
			}
		}
	}

	// Gemini / Cloud Code v1internal: contents[].parts[].functionResponse.response
	var redactRecursive func(v any) (any, bool)
	redactRecursive = func(v any) (any, bool) {
		switch x := v.(type) {
		case string:
			redacted, f := RedactSecrets(x)
			if len(f) > 0 {
				record(f)
				return redacted, true
			}
		case []any:
			changed := false
			for i, elem := range x {
				if nv, ch := redactRecursive(elem); ch {
					x[i] = nv
					changed = true
				}
			}
			return x, changed
		case map[string]any:
			changed := false
			for k, val := range x {
				if nv, ch := redactRecursive(val); ch {
					x[k] = nv
					changed = true
				}
			}
			return x, changed
		}
		return v, false
	}

	if geminiRoot := unwrapGeminiRoot(root); geminiRoot != nil {
		if contents, ok := geminiRoot["contents"].([]any); ok {
			for _, rawContent := range contents {
				cm, ok := rawContent.(map[string]any)
				if !ok {
					continue
				}
				parts, ok := cm["parts"].([]any)
				if !ok {
					continue
				}
				for _, rawPart := range parts {
					part, ok := rawPart.(map[string]any)
					if !ok {
						continue
					}
					fr, ok := part["functionResponse"].(map[string]any)
					if !ok {
						continue
					}
					if v, ch := redactRecursive(fr["response"]); ch {
						fr["response"] = v
						modified = true
					}
				}
			}
		}
	}

	if !modified {
		return body, nil, false
	}
	out, err := json.Marshal(root)
	if err != nil {
		return body, nil, false
	}
	return out, allFindings, true
}
