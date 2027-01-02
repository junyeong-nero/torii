package taint

import (
	"encoding/json"
	"regexp"
)

type secretRule struct {
	name string
	re   *regexp.Regexp
	repl string
}

const secretLead = `(^|[^A-Za-z0-9_]|\\[nrt])`

var secretRules = []secretRule{
	{
		name: "PGP_PRIVATE_KEY",
		re:   regexp.MustCompile(`(?s)-----BEGIN PGP PRIVATE KEY BLOCK-----(?:.*?-----END PGP PRIVATE KEY BLOCK-----|(?:(?:\r?\n|\\r?\\n)(?:[A-Za-z0-9._-]+:[^\r\n\\]*|))*(?:(?:\r?\n|\\r?\\n)[A-Za-z0-9+/=]{16,})(?:(?:\r?\n|\\r?\\n)[A-Za-z0-9+/=]{1,})*)`),
		repl: "[TORII_REDACTED:PGP_PRIVATE_KEY]",
	},
	{
		name: "PRIVATE_KEY",
		re:   regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:.*?-----END [A-Z0-9 ]*PRIVATE KEY-----|(?:(?:\r?\n|\\r?\\n)[A-Za-z0-9+/=]{16,})(?:(?:\r?\n|\\r?\\n)[A-Za-z0-9+/=]{1,})*)`),
		repl: "[TORII_REDACTED:PRIVATE_KEY]",
	},
	{
		name: "AWS_ACCESS_KEY",
		re:   regexp.MustCompile(secretLead + `AKIA[0-9A-Z]{16}\b`),
		repl: "${1}[TORII_REDACTED:AWS_ACCESS_KEY]",
	},
	{
		name: "AWS_STS_KEY",
		re:   regexp.MustCompile(secretLead + `ASIA[0-9A-Z]{16}\b`),
		repl: "${1}[TORII_REDACTED:AWS_STS_KEY]",
	},
	{
		name: "AWS_SECRET",
		re:   regexp.MustCompile(`(?i)` + secretLead + `(AWS_(?:SECRET_ACCESS_KEY|SESSION_TOKEN)\s*[=:]\s*["']?)([A-Za-z0-9/+=_-]{20,})`),
		repl: "${1}${2}[TORII_REDACTED:AWS_SECRET]",
	},
	{
		name: "GITHUB_TOKEN",
		re:   regexp.MustCompile(secretLead + `(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`),
		repl: "${1}[TORII_REDACTED:GITHUB_TOKEN]",
	},
	{
		name: "OPENROUTER_KEY",
		re:   regexp.MustCompile(secretLead + `sk-or-v1-[A-Za-z0-9]{32,}\b`),
		repl: "${1}[TORII_REDACTED:OPENROUTER_KEY]",
	},
	{
		name: "ANTHROPIC_KEY",
		re:   regexp.MustCompile(secretLead + `sk-ant-[A-Za-z0-9\-_]{20,}\b`),
		repl: "${1}[TORII_REDACTED:ANTHROPIC_KEY]",
	},
	{
		name: "OPENAI_KEY",
		re:   regexp.MustCompile(secretLead + `sk-(?:proj-)?[A-Za-z0-9\-_]{20,}\b`),
		repl: "${1}[TORII_REDACTED:OPENAI_KEY]",
	},
	{
		name: "GOOGLE_API_KEY",
		re:   regexp.MustCompile(secretLead + `AIza[0-9A-Za-z\-_]{35}\b`),
		repl: "${1}[TORII_REDACTED:GOOGLE_API_KEY]",
	},
	{
		name: "GITLAB_TOKEN",
		re:   regexp.MustCompile(secretLead + `glpat-[A-Za-z0-9\-_]{20,}\b`),
		repl: "${1}[TORII_REDACTED:GITLAB_TOKEN]",
	},
	{
		name: "NPM_TOKEN",
		re:   regexp.MustCompile(secretLead + `npm_[A-Za-z0-9]{30,}\b`),
		repl: "${1}[TORII_REDACTED:NPM_TOKEN]",
	},
	{
		name: "PYPI_TOKEN",
		re:   regexp.MustCompile(secretLead + `pypi-[A-Za-z0-9\-_]{30,}\b`),
		repl: "${1}[TORII_REDACTED:PYPI_TOKEN]",
	},
	{
		name: "HUGGINGFACE_TOKEN",
		re:   regexp.MustCompile(secretLead + `hf_[A-Za-z0-9]{25,}\b`),
		repl: "${1}[TORII_REDACTED:HUGGINGFACE_TOKEN]",
	},
	{
		name: "SLACK_TOKEN",
		re:   regexp.MustCompile(secretLead + `xox[baprs]-[A-Za-z0-9\-]{10,}\b`),
		repl: "${1}[TORII_REDACTED:SLACK_TOKEN]",
	},
	{
		name: "SLACK_WEBHOOK",
		re:   regexp.MustCompile(`https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}`),
		repl: "[TORII_REDACTED:SLACK_WEBHOOK]",
	},
	{
		name: "STRIPE_KEY",
		re:   regexp.MustCompile(secretLead + `(?:[sr]k_live_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{20,})\b`),
		repl: "${1}[TORII_REDACTED:STRIPE_KEY]",
	},
	{
		name: "DOCKER_PAT",
		re:   regexp.MustCompile(secretLead + `dckr_pat_[A-Za-z0-9_\-]{20,}\b`),
		repl: "${1}[TORII_REDACTED:DOCKER_PAT]",
	},
	{
		name: "JWT_TOKEN",
		re:   regexp.MustCompile(secretLead + `eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b`),
		repl: "${1}[TORII_REDACTED:JWT_TOKEN]",
	},
	{
		name: "AUTH_HEADER",
		re:   regexp.MustCompile(`(?i)` + secretLead + `(Authorization\s*:\s*(?:Bearer|Basic)\s+)([A-Za-z0-9._~+/=\-]{12,})`),
		repl: "${1}${2}[TORII_REDACTED:AUTH_HEADER]",
	},
	{
		name: "DB_CREDENTIAL",
		re:   regexp.MustCompile(`(?i)((?:postgres|postgresql|mysql|mongodb|mongodb\+srv|redis|rediss)://[^:\s/"'\\]+:)([^@\s/"'\\]+)(@)`),
		repl: "${1}[TORII_REDACTED:DB_CREDENTIAL]${3}",
	},
	{
		name: "ENV_SECRET",
		re:   regexp.MustCompile(`(?i)` + secretLead + `([A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|API_KEY|ACCESS_TOKEN|PRIVATE_KEY|AUTH_TOKEN)[A-Z0-9_]*\s*=\s*["']?)([^\s"'<>$\[\]\\,;}]{12,})`),
		repl: "${1}${2}[TORII_REDACTED:ENV_SECRET]",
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
			out = rule.re.ReplaceAllString(out, rule.repl)
			if _, ok := seen[rule.name]; !ok {
				seen[rule.name] = struct{}{}
				findings = append(findings, rule.name)
			}
		}
	}
	return out, findings
}

// RedactAny recursively redacts secrets across nested strings, slices, and maps
// (including MCP resource.text blocks and structured tool outputs).
func RedactAny(v any) (any, []string, bool) {
	var allFindings []string
	seen := make(map[string]struct{})
	record := func(f []string) {
		for _, item := range f {
			if _, ok := seen[item]; !ok {
				seen[item] = struct{}{}
				allFindings = append(allFindings, item)
			}
		}
	}

	var walk func(cur any) (any, bool)
	walk = func(cur any) (any, bool) {
		switch x := cur.(type) {
		case string:
			redacted, f := RedactSecrets(x)
			if len(f) > 0 {
				record(f)
				return redacted, true
			}
		case []any:
			changed := false
			for i, elem := range x {
				if nv, ch := walk(elem); ch {
					x[i] = nv
					changed = true
				}
			}
			return x, changed
		case map[string]any:
			changed := false
			for k, val := range x {
				if nv, ch := walk(val); ch {
					x[k] = nv
					changed = true
				}
			}
			return x, changed
		}
		return cur, false
	}

	out, changed := walk(v)
	return out, allFindings, changed
}

// RedactToolResultsJSON redacts secrets inside tool outputs in Anthropic Messages,
// OpenAI Chat Completions, Pi AgentMessage, OpenAI Responses, and Gemini/Cloud Code payloads.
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

	redactRecursive := func(v any) (any, bool) {
		nv, f, ch := RedactAny(v)
		if ch {
			record(f)
		}
		return nv, ch
	}

	// Anthropic Messages, OpenAI Chat Completions, and Pi AgentMessages: messages[]
	if msgs, ok := root["messages"].([]any); ok {
		for _, rawMsg := range msgs {
			msg, ok := rawMsg.(map[string]any)
			if !ok {
				continue
			}
			role, _ := msg["role"].(string)
			if role == "tool" || role == "toolResult" {
				if v, ch := redactRecursive(msg["content"]); ch {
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
						if v, ch := redactRecursive(blk["content"]); ch {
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
			if item["type"] == "function_call_output" || item["type"] == "custom_tool_call_output" {
				if v, ch := redactRecursive(item["output"]); ch {
					item["output"] = v
					modified = true
				}
			}
		}
	}

	// Gemini / Cloud Code v1internal: contents[].parts[].functionResponse.response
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
