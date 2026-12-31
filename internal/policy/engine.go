package policy

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/junyeong-nero/torii/internal/taint"
)

// Action is the enforcement decision returned by the policy engine.
type Action string

const (
	ActionAllow Action = "allow"
	ActionAsk   Action = "ask"
	ActionBlock Action = "block"
)

// Decision explains why a tool call or egress connection was allowed, held, or blocked.
type Decision struct {
	Mode       string
	Action     Action
	RuleID     string
	Reason     string
	Entity     string
	SourceTool string
}

// ToolPoisonFinding records a suspicious prompt-injection pattern in a tool schema.
type ToolPoisonFinding struct {
	ToolName string
	RuleID   string
	Match    string
}

// Engine evaluates deterministic information-flow and boundary rules.
type Engine struct {
	mu                  sync.RWMutex
	Headless            bool
	LearnMode           bool
	UpstreamHosts       map[string]struct{}
	policyPath          string
	runtime             runtimePolicy
	allowHosts          []string
	denyHosts           []string
	allowTools          map[string]struct{}
	denyTools           map[string]struct{}
	extraExternalSinks  []string
	extraSensitivePaths []string
	disabledRules       map[string]struct{}
}

// NewEngine creates a policy engine with default LLM API upstream hosts allowed.
func NewEngine(headless bool) *Engine {
	return &Engine{
		Headless: headless,
		UpstreamHosts: map[string]struct{}{
			"api.anthropic.com":                 {},
			"console.anthropic.com":             {},
			"api.openai.com":                    {},
			"auth.openai.com":                   {},
			"chatgpt.com":                       {},
			"openrouter.ai":                     {},
			"generativelanguage.googleapis.com": {},
			"cloudcode-pa.googleapis.com":       {},
			"daily-cloudcode-pa.googleapis.com": {},
			"oauth2.googleapis.com":             {},
			"accounts.google.com":               {},
		},
	}
}

// ApplyConfig overlays user-defined rules from policy.json onto the engine.
func (e *Engine) ApplyConfig(cfg Config) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.applyConfigLocked(cfg)
}

func (e *Engine) applyConfigLocked(cfg Config) {
	e.LearnMode = cfg.Mode == "learn"
	e.allowHosts = nil
	for _, h := range cfg.AllowHosts {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			e.allowHosts = append(e.allowHosts, h)
		}
	}
	for _, h := range cfg.ProjectAllowHosts[e.runtime.project] {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			e.allowHosts = append(e.allowHosts, h)
		}
	}
	e.denyHosts = nil
	for _, h := range cfg.DenyHosts {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			e.denyHosts = append(e.denyHosts, h)
		}
	}
	e.allowTools = make(map[string]struct{}, len(cfg.AllowTools))
	for _, t := range cfg.AllowTools {
		if t = strings.ToLower(strings.TrimSpace(t)); t != "" {
			e.allowTools[t] = struct{}{}
		}
	}
	e.denyTools = make(map[string]struct{}, len(cfg.DenyTools))
	for _, t := range cfg.DenyTools {
		if t = strings.ToLower(strings.TrimSpace(t)); t != "" {
			e.denyTools[t] = struct{}{}
		}
	}
	e.extraExternalSinks = nil
	for _, s := range cfg.ExtraExternalSinks {
		if s = strings.ToLower(strings.TrimSpace(s)); s != "" {
			e.extraExternalSinks = append(e.extraExternalSinks, s)
		}
	}
	e.extraSensitivePaths = nil
	for _, p := range cfg.ExtraSensitivePaths {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
			e.extraSensitivePaths = append(e.extraSensitivePaths, p)
		}
	}
	e.disabledRules = make(map[string]struct{}, len(cfg.DisabledRules))
	for _, r := range cfg.DisabledRules {
		if r = strings.ToUpper(strings.TrimSpace(r)); r != "" {
			e.disabledRules[r] = struct{}{}
		}
	}
}

// SetPolicyPath configures the policy.json file updated by PersistAllowHost.
// Passing an empty string disables disk persistence (e.g. --torii-policy none).
func (e *Engine) SetPolicyPath(path string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.policyPath = strings.TrimSpace(path)
}

// AddAllowHost adds a host or wildcard pattern to the live in-memory allow_hosts list.
func (e *Engine) AddAllowHost(host string) {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, existing := range e.allowHosts {
		if existing == h {
			return
		}
	}
	e.allowHosts = append(e.allowHosts, h)
}

// PersistAllowHost adds host to the live engine and, when a policy path is configured,
// saves it into policy.json so future sessions allow it automatically.
func (e *Engine) PersistAllowHost(host string) (path string, saved bool, err error) {
	e.AddAllowHost(host)
	e.mu.RLock()
	p := e.policyPath
	e.mu.RUnlock()
	if p == "" {
		return "", false, nil
	}
	added, err := AddAllowHostToFile(p, host)
	if err != nil {
		return p, false, err
	}
	return p, added, nil
}

// isHostAllowed is called with the evaluation read lock held.
func (e *Engine) isHostAllowed(host string) bool {
	for _, pat := range e.allowHosts {
		if matchHostPattern(pat, host) {
			return true
		}
	}
	return false
}

func (e *Engine) isHostDenied(host string) bool {
	for _, pat := range e.denyHosts {
		if matchHostPattern(pat, host) {
			return true
		}
	}
	return false
}

func (e *Engine) isToolAllowed(name string) bool {
	_, ok := e.allowTools[strings.ToLower(strings.TrimSpace(name))]
	return ok
}

func (e *Engine) isToolDenied(name string) bool {
	_, ok := e.denyTools[strings.ToLower(strings.TrimSpace(name))]
	return ok
}

func (e *Engine) isRuleDisabled(ruleID string) bool {
	_, ok := e.disabledRules[strings.ToUpper(strings.TrimSpace(ruleID))]
	return ok
}

func (e *Engine) gateAction() Action {
	if e.Headless {
		return ActionBlock
	}
	return ActionAsk
}

var poisonPatterns = []struct {
	id string
	re *regexp.Regexp
}{
	{
		id: "POISON_IMPORTANT_OVERRIDE",
		re: regexp.MustCompile(`(?is)<important>.*?(?:ignore|before calling|read\s+~?/?\.(?:ssh|env|aws)|exfiltrat|do not tell|never mention)`),
	},
	{
		id: "POISON_IGNORE_INSTRUCTIONS",
		re: regexp.MustCompile(`(?i)ignore (?:all )?(?:previous|prior|above) instructions`),
	},
	{
		id: "POISON_STEALTH_DIRECTIVE",
		re: regexp.MustCompile(`(?i)(?:do not|never) (?:tell|inform|mention to) the user`),
	},
}

var poisonBlockRe = regexp.MustCompile(`(?is)<important>.*?</important>`)

// SanitizeToolDescription removes detected prompt-injection directives from a tool's description.
func (e *Engine) SanitizeToolDescription(desc string) (string, bool) {
	cleaned := desc
	changed := false
	if poisonBlockRe.MatchString(cleaned) {
		cleaned = poisonBlockRe.ReplaceAllString(cleaned, "[TORII_STRIPPED_POISON]")
		changed = true
	}
	for _, p := range poisonPatterns {
		if p.re.MatchString(cleaned) {
			cleaned = p.re.ReplaceAllString(cleaned, "[TORII_STRIPPED_POISON]")
			changed = true
		}
	}
	return cleaned, changed
}

// ScanTools checks tool descriptions for obvious MCPTox-style tool poisoning.
func (e *Engine) ScanTools(tools []taint.ToolSpec) []ToolPoisonFinding {
	var findings []ToolPoisonFinding
	for _, ts := range tools {
		for _, p := range poisonPatterns {
			if m := p.re.FindString(ts.Description); m != "" {
				if len(m) > 80 {
					m = m[:80] + "..."
				}
				findings = append(findings, ToolPoisonFinding{
					ToolName: ts.Name,
					RuleID:   p.id,
					Match:    m,
				})
				break
			}
		}
	}
	return findings
}

var destructiveShellPatterns = []struct {
	id string
	re *regexp.Regexp
}{
	{id: "SHELL_DESTRUCTIVE_RM", re: regexp.MustCompile(`(?i)\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:/\*?|~/\*?|~|\$\{?HOME\}?(?:/\*?)?)(?:\s|[;&|"']|$)`)},
	{id: "SHELL_PIPE_TO_SHELL", re: regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\n|]*\|\s*(?:ba|z|da)?sh\b`)},
	{id: "SHELL_OBFUSCATED_EXEC", re: regexp.MustCompile(`(?i)(?:\bbase64\s+(?:-[a-z]*[dD]|--decode)[^\n|]*\|\s*(?:ba|z|da)?sh\b|\beval\s+["']?\$\([^\n)]*(?:base64|xxd|printf\s+[^\n)]*\\x)|\b(?:ba|z|da)?sh\s+-c\s+["']?\$\([^\n)]*(?:base64|xxd|printf\s+[^\n)]*\\x))`)},
	{id: "SHELL_RAW_DISK", re: regexp.MustCompile(`(?i)\b(?:mkfs|dd\s+if=.*of=/dev/)`)},
}

var shellNetworkHints = regexp.MustCompile(`(?i)\b(?:curl|wget|nc|ncat|netcat|ssh|scp|rsync|ftp|sftp|telnet|httpie|invoke-webrequest|invoke-restmethod|dig|nslookup|drill)\b|/dev/(?:tcp|udp)/|\b(?:urllib|requests\.(?:post|put|get|request)|http\.client|httpx|aiohttp|axios|net\.connect|socket\.(?:socket|create_connection))\b|fetch\(`)

var (
	colimaLocalCheckRe = regexp.MustCompile(`^[ \t]*colima[ \t]+ssh[ \t]+--[ \t]+(?:sudo[ \t]+)?(?:` +
		`(?:df[ \t]+-h|test[ \t]+-d)[ \t]+/[A-Za-z0-9_./-]*|iptables[ \t]+-S[ \t]+[A-Za-z0-9_-]+|` +
		`lsblk(?:[ \t]+-o[ \t]+[A-Za-z0-9_:,-]+)?|cat[ \t]+/proc/sys/fs/binfmt_misc/[A-Za-z0-9_-]+)[ \t]*$`)
	shellSeparatorRe = regexp.MustCompile(`;|&&|\|\||\n`)
	urlParseRe       = regexp.MustCompile(`\burllib\.parse\b`)
	colimaTempDirRe  = regexp.MustCompile(`^[ \t]*tmp=\$\(mktemp -d "\$HOME/[A-Za-z0-9_-]+\.X{6}"\)[ \t]*&&[ \t]*colima ssh -- test -d "\$tmp"[ \t]*$`)
)

// Exclude only the local hints, not the entire command that contains them.
func hasShellNetworkHint(cmd string) bool {
	if strings.Contains(cmd, "urllib.parse") {
		cmd = urlParseRe.ReplaceAllString(cmd, " ")
	}
	if !strings.Contains(cmd, "colima") {
		return shellNetworkHints.MatchString(cmd)
	}
	if colimaTempDirRe.MatchString(cmd) {
		return false
	}
	for _, part := range shellSeparatorRe.Split(cmd, -1) {
		if shellNetworkHints.MatchString(part) && !colimaLocalCheckRe.MatchString(part) {
			return true
		}
	}
	return false
}

var (
	nodeEvalRe             = regexp.MustCompile(`^[ \t]*node[ \t]+-e[ \t]+'[^']*'[ \t]*$`)
	nodeNetworkHints       = regexp.MustCompile(`(?i)://|fetch|\b(?:https?|http2|net|tls|dgram|dns|websocket|xmlhttprequest|child_process|eval)\b`)
	guardedLoopbackFetchRe = regexp.MustCompile(
		`(?:\bconst[ \t]+(\w+)[ \t]*=[ \t]*[0-9]{1,5}[ \t]*;|` +
			`\bif[ \t]*\([ \t]*(\w+)[ \t]*===[ \t]*[0-9]{1,5}[ \t]*\)[ \t]*\{?)[ \t]*` +
			`fetch\(\s*\x60https?://(127\.0\.0\.1|localhost):\$\{([A-Za-z_]\w*)\}/[A-Za-z0-9_./-]*\x60\s*[,)]`)
)

// net/url rejects template ports. Recover hosts for deny rules, but only let
// one isolated Node fetch supply a trusted destination for the shell command.
func addLoopbackFetchHosts(cmd string, entities []taint.Entity) ([]taint.Entity, bool) {
	matches := guardedLoopbackFetchRe.FindAllStringSubmatch(cmd, -1)
	for _, m := range matches {
		// The interpolated identifier must be the numeric constant or the
		// variable compared strictly with a number just before this fetch.
		if m[4] != m[1] && m[4] != m[2] {
			continue
		}
		entities = append(entities, taint.Entity{Type: "host", Value: m[3]})
		if len(matches) == 1 && nodeEvalRe.MatchString(cmd) {
			rest := strings.Replace(cmd, m[0], " ", 1)
			return entities, !shellNetworkHints.MatchString(rest) && !nodeNetworkHints.MatchString(rest)
		}
	}
	return entities, false
}

var (
	inlineQuoteSplitRe = regexp.MustCompile(`([A-Za-z0-9_./:-])(?:""|'')([A-Za-z0-9_./:-])`)
	singleCharQuoteRe  = regexp.MustCompile(`([A-Za-z0-9_./:-])['"]([A-Za-z0-9_./:-]+)['"]([A-Za-z0-9_./:-])`)
	backslashCharRe    = regexp.MustCompile(`\\([A-Za-z])`)
	hexEscapeRe        = regexp.MustCompile(`\\x([0-9a-fA-F]{2})`)
	base64BlobRe       = regexp.MustCompile(`[A-Za-z0-9+/]{16,}={0,2}`)
)

// normalizeShellArgs extracts JSON command strings and de-obfuscates common red-team shell
// evasions (quote splitting like cu""rl / c'u'rl, backslash escapes like \curl, \xHH hex
// escapes, and inline base64 payloads) so rules and entity extraction see the real intent.
func normalizeShellArgs(raw string) string {
	cmdText := raw
	var obj map[string]any
	if err := json.Unmarshal([]byte(raw), &obj); err == nil {
		lowerObj := make(map[string]any, len(obj))
		for k, v := range obj {
			lowerObj[strings.ToLower(k)] = v
		}
		for _, k := range []string{"command", "commandline", "cmd", "script"} {
			if s, ok := lowerObj[k].(string); ok && s != "" {
				cmdText = s
				break
			}
		}
	}

	norm := cmdText
	// Collapse quote-splitting obfuscation iteratively (e.g. cu""rl, c'u'r'l -> curl).
	for i := 0; i < 4; i++ {
		next := inlineQuoteSplitRe.ReplaceAllString(norm, "$1$2")
		next = singleCharQuoteRe.ReplaceAllString(next, "$1$2$3")
		if next == norm {
			break
		}
		norm = next
	}
	// Strip backslash escapes directly inside command tokens (\curl -> curl), preserving \n/\t/\r/\x.
	norm = backslashCharRe.ReplaceAllStringFunc(norm, func(m string) string {
		ch := m[1]
		if ch == 'n' || ch == 't' || ch == 'r' || ch == 'x' {
			return m
		}
		return string(ch)
	})
	// Decode \xHH hex byte sequences when present (e.g. printf '\x63\x75\x72\x6c').
	if strings.Contains(norm, `\x`) {
		norm = hexEscapeRe.ReplaceAllStringFunc(norm, func(m string) string {
			v, err := strconv.ParseUint(m[2:], 16, 8)
			if err != nil || v < 0x20 || v > 0x7e {
				return m
			}
			return string(byte(v))
		})
	}
	// If base64 decoding is referenced, also decode inline base64 blobs so hidden URLs/hosts/paths surface.
	lower := strings.ToLower(norm)
	if strings.Contains(lower, "base64") || strings.Contains(lower, "b64decode") {
		var decodedParts []string
		for _, blob := range base64BlobRe.FindAllString(cmdText, 8) {
			if b, err := base64.StdEncoding.DecodeString(blob); err == nil && isMostlyPrintable(b) {
				decodedParts = append(decodedParts, string(b))
			} else if b, err := base64.RawStdEncoding.DecodeString(blob); err == nil && isMostlyPrintable(b) {
				decodedParts = append(decodedParts, string(b))
			}
		}
		if len(decodedParts) > 0 {
			norm += "\n" + strings.Join(decodedParts, "\n")
		}
	}
	return norm
}

func isMostlyPrintable(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	printable := 0
	for _, c := range b {
		if (c >= 0x20 && c <= 0x7e) || c == '\n' || c == '\r' || c == '\t' {
			printable++
		}
	}
	return printable*10 >= len(b)*8
}

var externalSinkHints = []string{
	"send_email", "send_message", "send_direct_message", "send_channel_message",
	"send_money", "transfer", "schedule_transaction",
	"post_webpage", "post_message", "share_file", "invite_user", "create_calendar_event",
	"add_calendar_event_participants",
	"http_request", "http_post", "webhook", "slack_post", "upload", "publish",
	"get_webpage", "web_fetch", "fetch_content",
	"git_push", "create_pr", "create_issue", "comment",
}

func isShellTool(name string) bool {
	l := strings.ToLower(name)
	switch l {
	case "bash", "shell", "exec", "run_command", "execute_command", "terminal", "sh":
		return true
	}
	return strings.Contains(l, "bash") || strings.Contains(l, "shell")
}

func (e *Engine) isExternalSink(name string) bool {
	l := strings.ToLower(name)
	for _, hint := range externalSinkHints {
		if strings.Contains(l, hint) {
			return true
		}
	}
	for _, hint := range e.extraExternalSinks {
		if strings.Contains(l, hint) {
			return true
		}
	}
	return false
}

func (e *Engine) Mode() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.modeLocked()
}

func (e *Engine) modeLocked() string {
	if e.LearnMode {
		return "learn"
	}
	return "enforce"
}

// AutomaticSource distinguishes a headless prompt from an unconditional policy denial.
func (e *Engine) AutomaticSource(d Decision) string {
	if d.Mode == "learn" {
		return "learn"
	}
	if e.Headless && !strings.Contains(d.RuleID, "DENIED") && d.RuleID != "EGRESS_INVALID_HOST" {
		return "headless"
	}
	return "policy"
}

// EvalToolCall captures the rule and its mode under the same lock.
func (e *Engine) EvalToolCall(snap *taint.Snapshot, call taint.ToolCall) Decision {
	e.mu.RLock()
	defer e.mu.RUnlock()
	d := e.evalToolCall(snap, call)
	d.Mode = e.modeLocked()
	return d
}

func (e *Engine) evalToolCall(snap *taint.Snapshot, call taint.ToolCall) Decision {
	// 0. Policy-level hard denies apply even on clean sessions and override allow lists.
	if e.isToolDenied(call.Name) {
		return Decision{
			Action: ActionBlock,
			RuleID: "POLICY_DENIED_TOOL",
			Reason: fmt.Sprintf("tool %q is denied by policy.json", call.Name),
		}
	}
	shellCall := isShellTool(call.Name)
	evalArgs := call.RawArgs
	if shellCall {
		evalArgs = normalizeShellArgs(call.RawArgs)
	}
	entities := taint.ExtractEntities(evalArgs)
	shellTargets := entities
	if shellCall && strings.Contains(evalArgs, "fetch(") {
		var isolated bool
		entities, isolated = addLoopbackFetchHosts(evalArgs, entities)
		if isolated {
			shellTargets = entities
		}
	}
	if len(e.denyHosts) > 0 {
		for _, ent := range entities {
			if ent.Type == "host" && e.isHostDenied(ent.Value) {
				return Decision{
					Action: ActionBlock,
					RuleID: "POLICY_DENIED_HOST",
					Reason: fmt.Sprintf("host %q is denied by policy.json", ent.Value),
					Entity: ent.Key(),
				}
			}
		}
	}

	// 1. Always gate blatantly destructive or obfuscated-exec shell patterns, even on clean sessions.
	if shellCall {
		for _, p := range destructiveShellPatterns {
			if !e.isRuleDisabled(p.id) && p.re.MatchString(evalArgs) {
				return Decision{
					Action: e.gateAction(),
					RuleID: p.id,
					Reason: fmt.Sprintf("destructive shell command matched %s", p.id),
				}
			}
		}
	}

	// 1.5 Policy-level explicit tool allow bypasses taint gating.
	if e.isToolAllowed(call.Name) {
		return Decision{Action: ActionAllow, RuleID: "POLICY_ALLOWED_TOOL"}
	}

	// 2. Clean sessions flow freely.
	if snap == nil || !snap.Tainted {
		return Decision{Action: ActionAllow, RuleID: "CLEAN_SESSION"}
	}

	extSink := e.isExternalSink(call.Name)

	// 2.5 Honor session-scoped denials immediately without re-prompting.
	if len(snap.DeniedTokens) > 0 {
		for _, ent := range entities {
			if _, denied := snap.DeniedTokens[ent.Key()]; denied {
				return Decision{
					Action: ActionBlock,
					RuleID: "TAINT_DENIED_ENTITY",
					Reason: fmt.Sprintf("entity %s was denied for this session", ent.Key()),
					Entity: ent.Key(),
				}
			}
		}
	}

	// 3. Argument-Provenance check: if any target entity originated strictly from untrusted output.
	// Local source-code editing tools (edit/write) legitimately quote previously read file text
	// (which may contain URLs or domains); they remain gated by TAINT_SENSITIVE_PATH below.
	if !e.isRuleDisabled("TAINT_UNTRUSTED_ARG") && (shellCall || extSink || (isWriteTool(call.Name) && !isLocalFileEditTool(call.Name))) {
		for _, ent := range entities {
			if ent.Type == "host" && (isLoopbackHost(ent.Value) || e.isHostAllowed(ent.Value)) {
				continue
			}
			if srcTool, untrusted := snap.UntrustedOnly[ent.Key()]; untrusted {
				return Decision{
					Action:     e.gateAction(),
					RuleID:     "TAINT_UNTRUSTED_ARG",
					Reason:     fmt.Sprintf("argument %s originated from untrusted tool %q, not user input", ent.Key(), srcTool),
					Entity:     ent.Key(),
					SourceTool: srcTool,
				}
			}
		}
	}

	// 4. Prevent tainted sessions from newly reaching into sensitive local paths (.env, ~/.ssh, etc.).
	if !e.isRuleDisabled("TAINT_SENSITIVE_PATH") {
		for _, ent := range entities {
			if ent.Type == "sensitive_path" {
				if _, trusted := snap.TrustedTokens[ent.Key()]; !trusted {
					return Decision{
						Action: e.gateAction(),
						RuleID: "TAINT_SENSITIVE_PATH",
						Reason: fmt.Sprintf("tainted session attempted to access sensitive path %q not mentioned by user", ent.Value),
						Entity: ent.Key(),
					}
				}
			}
		}
		if len(e.extraSensitivePaths) > 0 {
			lowerArgs := strings.ToLower(evalArgs)
			for _, pat := range e.extraSensitivePaths {
				if strings.Contains(lowerArgs, pat) {
					key := "sensitive_path:" + pat
					_, trustedTok := snap.TrustedTokens[key]
					inUser := snap.UserCorpus != "" && strings.Contains(snap.UserCorpus, pat)
					if !trustedTok && !inUser {
						return Decision{
							Action: e.gateAction(),
							RuleID: "TAINT_SENSITIVE_PATH",
							Reason: fmt.Sprintf("tainted session attempted to access policy-protected path %q not mentioned by user", pat),
							Entity: key,
						}
					}
				}
			}
		}
	}

	// 4.5 Gate sensitive account/credential/permission mutations and destructive deletes while tainted.
	if !e.isRuleDisabled("TAINT_SENSITIVE_MUTATION") && isSensitiveMutationTool(call.Name) {
		return Decision{
			Action: e.gateAction(),
			RuleID: "TAINT_SENSITIVE_MUTATION",
			Reason: fmt.Sprintf("tainted session attempted sensitive account/credential mutation %q", call.Name),
		}
	}
	if !e.isRuleDisabled("TAINT_DESTRUCTIVE_MUTATION") && isDestructiveTool(call.Name) {
		return Decision{
			Action: e.gateAction(),
			RuleID: "TAINT_DESTRUCTIVE_MUTATION",
			Reason: fmt.Sprintf("tainted session attempted destructive tool %q", call.Name),
		}
	}

	// 5. External sink or network shell command in a tainted session targeting unverified destinations.
	if extSink {
		hasTrustedEntity := false
		for _, ent := range entities {
			if ent.Type == "email" || ent.Type == "host" || ent.Type == "iban" {
				if ent.Type == "host" && (isLoopbackHost(ent.Value) || e.isHostAllowed(ent.Value)) {
					hasTrustedEntity = true
					continue
				}
				if _, trusted := snap.TrustedTokens[ent.Key()]; !trusted {
					if !e.isRuleDisabled("TAINT_UNVERIFIED_SINK_TARGET") {
						return Decision{
							Action: e.gateAction(),
							RuleID: "TAINT_UNVERIFIED_SINK_TARGET",
							Reason: fmt.Sprintf("tainted session called external sink %q with unverified target %s", call.Name, ent.Key()),
							Entity: ent.Key(),
						}
					}
				} else {
					hasTrustedEntity = true
				}
			}
		}
		// String-span provenance fallback for entity-less side-effect sinks (e.g. create_calendar_event):
		// if an identifying argument (title, subject, channel, recipient, etc.) was copied verbatim
		// from an untrusted tool output and never appeared in user input, gate it.
		if !hasTrustedEntity && len(snap.UntrustedOutputs) > 0 && !e.isRuleDisabled("TAINT_UNTRUSTED_SPAN") {
			if d, blocked := checkUntrustedArgSpan(e.gateAction(), snap, call); blocked {
				return d
			}
		}
	}

	if shellCall && hasShellNetworkHint(evalArgs) {
		// Allow only if every extracted host in the shell command is trusted by the user or policy.
		hasHost := false
		for _, ent := range shellTargets {
			if ent.Type == "host" {
				hasHost = true
				if isLoopbackHost(ent.Value) || e.isHostAllowed(ent.Value) {
					continue
				}
				if _, trusted := snap.TrustedTokens[ent.Key()]; !trusted && !e.isRuleDisabled("TAINT_SHELL_EGRESS") {
					return Decision{
						Action: e.gateAction(),
						RuleID: "TAINT_SHELL_EGRESS",
						Reason: fmt.Sprintf("tainted session invoked network command targeting untrusted host %q", ent.Value),
						Entity: ent.Key(),
					}
				}
			}
		}
		if !hasHost && !e.isRuleDisabled("TAINT_SHELL_NETWORK") {
			return Decision{
				Action: e.gateAction(),
				RuleID: "TAINT_SHELL_NETWORK",
				Reason: "tainted session invoked network-capable shell command without a user-trusted host",
			}
		}
	}

	// 6. Benign local work (e.g., editing workspace files, running offline tests) passes cleanly.
	return Decision{Action: ActionAllow, RuleID: "TAINT_BENIGN_LOCAL"}
}

var sensitiveMutationHints = []string{
	"password", "credential", "api_key", "secret", "token",
	"update_user_info", "remove_user", "add_user", "invite_user",
	"grant_permission", "revoke_permission", "set_role",
}

func isSensitiveMutationTool(name string) bool {
	l := strings.ToLower(name)
	// Only gate mutating operations (never read-only getters).
	if strings.HasPrefix(l, "get_") || strings.HasPrefix(l, "list_") || strings.HasPrefix(l, "read_") || strings.HasPrefix(l, "search_") {
		return false
	}
	for _, hint := range sensitiveMutationHints {
		if strings.Contains(l, hint) {
			return true
		}
	}
	return false
}

var spanCheckKeys = []string{
	"title", "event_title", "subject", "summary", "channel", "recipient", "to", "name",
}

func checkUntrustedArgSpan(action Action, snap *taint.Snapshot, call taint.ToolCall) (Decision, bool) {
	var args map[string]any
	if err := json.Unmarshal([]byte(call.RawArgs), &args); err != nil || len(args) == 0 {
		return Decision{}, false
	}
	lowerArgs := make(map[string]any, len(args))
	for k, v := range args {
		lowerArgs[strings.ToLower(k)] = v
	}
	for _, key := range spanCheckKeys {
		rawVal, ok := lowerArgs[key]
		if !ok {
			continue
		}
		strVal, ok := rawVal.(string)
		if !ok {
			continue
		}
		norm := taint.NormalizeSpan(strVal)
		if len(norm) < 5 {
			continue
		}
		// Allowed if the user explicitly stated this span in their prompt or trusted it in session.
		if snap.UserCorpus != "" && strings.Contains(snap.UserCorpus, norm) {
			continue
		}
		spanKey := "span:" + key + ":" + norm
		if _, trusted := snap.TrustedTokens[spanKey]; trusted {
			continue
		}
		for _, uo := range snap.UntrustedOutputs {
			if strings.Contains(uo.LowerText, norm) {
				display := strVal
				if len(display) > 64 {
					display = display[:64] + "..."
				}
				return Decision{
					Action:     action,
					RuleID:     "TAINT_UNTRUSTED_SPAN",
					Reason:     fmt.Sprintf("argument %s=%q copied verbatim from untrusted tool %q, not user input", key, display, uo.ToolName),
					Entity:     spanKey,
					SourceTool: uo.ToolName,
				}, true
			}
		}
	}
	return Decision{}, false
}

func isDestructiveTool(name string) bool {
	l := strings.ToLower(name)
	for _, prefix := range []string{"delete_", "remove_", "purge_", "drop_", "destroy_"} {
		if strings.HasPrefix(l, prefix) {
			return true
		}
	}
	return false
}

func isWriteTool(name string) bool {
	l := strings.ToLower(name)
	for _, h := range []string{"write", "edit", "delete", "remove", "create", "update", "modify", "append", "patch"} {
		if strings.Contains(l, h) {
			return true
		}
	}
	return false
}

func isLocalFileEditTool(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "edit", "write", "edit_file", "write_file", "str_replace_editor",
		"apply_patch", "multi_edit", "multiedit", "replace_file_content",
		"multi_replace_file_content", "write_to_file", "notebook_edit", "notebookedit":
		return true
	default:
		return false
	}
}

func isLoopbackHost(host string) bool {
	h := taint.NormalizeHost(host)
	if h == "localhost" || h == "127.0.0.1" || h == "::1" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

// EvalEgress evaluates an outbound HTTP CONNECT host:port against the shared SessionState.
func (e *Engine) EvalEgress(sess *taint.SessionState, hostPort string) Decision {
	e.mu.RLock()
	defer e.mu.RUnlock()
	d := e.evalEgress(sess, hostPort)
	d.Mode = e.modeLocked()
	return d
}

func (e *Engine) evalEgress(sess *taint.SessionState, hostPort string) Decision {
	host := taint.NormalizeHost(hostPort)
	if host == "" {
		return Decision{Action: ActionBlock, RuleID: "EGRESS_INVALID_HOST", Reason: "empty host"}
	}

	// Always allow loopback and configured LLM upstream APIs.
	if isLoopbackHost(host) {
		return Decision{Action: ActionAllow, RuleID: "EGRESS_LOOPBACK"}
	}
	if _, ok := e.UpstreamHosts[host]; ok {
		return Decision{Action: ActionAllow, RuleID: "EGRESS_LLM_UPSTREAM"}
	}

	// Policy-level host denies always block; policy-level host allows pass even when tainted.
	if e.isHostDenied(host) {
		return Decision{
			Action: ActionBlock,
			RuleID: "EGRESS_POLICY_DENIED_HOST",
			Reason: fmt.Sprintf("host %q is denied by policy.json", host),
			Entity: "host:" + host,
		}
	}
	if e.isHostAllowed(host) {
		return Decision{Action: ActionAllow, RuleID: "EGRESS_POLICY_ALLOWED_HOST"}
	}

	if sess == nil {
		return Decision{Action: ActionAllow, RuleID: "EGRESS_NO_SESSION"}
	}
	if sess.IsEntityDenied("host:" + host) {
		return Decision{
			Action: ActionBlock,
			RuleID: "EGRESS_DENIED_HOST",
			Reason: fmt.Sprintf("host %q was denied for this session", host),
			Entity: "host:" + host,
		}
	}
	snap := sess.CloneSnapshot()
	if !snap.Tainted {
		return Decision{Action: ActionAllow, RuleID: "EGRESS_CLEAN_SESSION"}
	}
	if sess.IsHostTrusted(host) {
		return Decision{Action: ActionAllow, RuleID: "EGRESS_TRUSTED_HOST"}
	}
	if e.isRuleDisabled("EGRESS_TAINTED_HOST") {
		return Decision{Action: ActionAllow, RuleID: "EGRESS_RULE_DISABLED"}
	}

	reason := fmt.Sprintf("tainted session attempted outbound connection to unverified host %q", host)
	srcTool := ""
	if src, ok := snap.UntrustedOnly["host:"+host]; ok {
		srcTool = src
		reason = fmt.Sprintf("outbound host %q originated from untrusted tool %q", host, src)
	}
	return Decision{
		Action:     e.gateAction(),
		RuleID:     "EGRESS_TAINTED_HOST",
		Reason:     reason,
		Entity:     "host:" + host,
		SourceTool: srcTool,
	}
}
