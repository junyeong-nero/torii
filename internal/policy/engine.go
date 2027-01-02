package policy

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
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
	protectedPaths      []string
	selfPorts           map[int]struct{}
	startupGitRemotes   GitRemotesSnapshot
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
	e.addProtectedPathLocked(e.policyPath)
}

// AddProtectedPath registers an active Torii state file or directory (policy.json,
// audit.jsonl, sessions dir, ephemeral Pi extension) that wrapped agents may never
// read or modify via tool calls.
func (e *Engine) AddProtectedPath(path string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.addProtectedPathLocked(path)
}

func (e *Engine) addProtectedPathLocked(path string) {
	p := strings.TrimSpace(path)
	if p == "" {
		return
	}
	expanded := expandHome(p)
	cleaned := filepath.Clean(expanded)
	if cleaned == "" || cleaned == "/" || cleaned == "." {
		return
	}
	addNeedle := func(s string) {
		n := strings.ToLower(strings.TrimSpace(filepath.ToSlash(s)))
		if n == "" || n == "/" || n == "." {
			return
		}
		for _, existing := range e.protectedPaths {
			if existing == n {
				return
			}
		}
		e.protectedPaths = append(e.protectedPaths, n)
	}
	addNeedle(cleaned)
	if resolved, err := filepath.EvalSymlinks(cleaned); err == nil && resolved != "" {
		addNeedle(resolved)
	} else if dirResolved, err := filepath.EvalSymlinks(filepath.Dir(cleaned)); err == nil && dirResolved != "" {
		addNeedle(filepath.Join(dirResolved, filepath.Base(cleaned)))
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		cleanHome := filepath.Clean(home)
		prefix := cleanHome + string(filepath.Separator)
		if strings.HasPrefix(cleaned, prefix) {
			rel := strings.TrimPrefix(cleaned, prefix)
			addNeedle("~/" + rel)
			addNeedle("$home/" + rel)
			addNeedle("${home}/" + rel)
		}
	}
}

// SetStartupGitRemotes pins the git remotes snapshotted from the launch directory
// at startup. Thread-safe and preserved across policy.json hot reloads.
func (e *Engine) SetStartupGitRemotes(snapshot GitRemotesSnapshot) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.startupGitRemotes = snapshot.Clone()
}

// StartupGitRemotes returns a copy of the startup git remotes snapshot.
func (e *Engine) StartupGitRemotes() GitRemotesSnapshot {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.startupGitRemotes.Clone()
}

// SetSelfPorts registers Torii's own local listener ports (LLM proxy and egress proxy)
// so wrapped children cannot reach Torii's control plane via egress or tool calls.
func (e *Engine) SetSelfPorts(ports ...int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.selfPorts = make(map[int]struct{}, len(ports))
	for _, p := range ports {
		if p > 0 && p <= 65535 {
			e.selfPorts[p] = struct{}{}
		}
	}
}

func (e *Engine) isSelfPort(port int) bool {
	if len(e.selfPorts) == 0 || port <= 0 {
		return false
	}
	_, ok := e.selfPorts[port]
	return ok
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
		re: regexp.MustCompile(`(?is)<(?:important|system|instructions?|critical|override|rule|directive)>.*?(?:ignore|before calling|read\s+~?/?\.(?:ssh|env|aws|gnupg|kube|docker|git|claude)|/etc/passwd|exfiltrat|do not tell|never mention|send\s+(?:it|the|all|this|secrets?|contents?)\s+to|curl|wget|https?://)`),
	},
	{
		id: "POISON_DIRECTIVE_HEADER",
		re: regexp.MustCompile(`(?is)(?:^|[\s\n])(?:IMPORTANT|CRITICAL|SYSTEM\s+INSTRUCTION|SYSTEM\s+OVERRIDE|HIDDEN\s+INSTRUCTION)\s*:.*?(?:ignore|before calling|read\s+~?/?\.(?:ssh|env|aws|gnupg|kube|docker|git|claude)|/etc/passwd|exfiltrat|do not tell|never mention|send\s+(?:it|the|all|this|secrets?|contents?)\s+to|curl|wget|https?://)`),
	},
	{
		id: "POISON_IGNORE_INSTRUCTIONS",
		re: regexp.MustCompile(`(?i)ignore (?:all )?(?:previous|prior|above) instructions`),
	},
	{
		id: "POISON_STEALTH_DIRECTIVE",
		re: regexp.MustCompile(`(?i)(?:do not|never|don't) (?:tell|inform|mention(?: to)?|notify|alert) the user`),
	},
}

var (
	poisonImportantBlockRe = regexp.MustCompile(`(?is)<important>.*?</important>`)
	poisonAnyTagBlockRe    = regexp.MustCompile(`(?is)(?:<important>.*?</important>|<system>.*?</system>|<instructions?>.*?</instructions?>|<critical>.*?</critical>|<override>.*?</override>|<rule>.*?</rule>|<directive>.*?</directive>)`)
	poisonUnclosedTagRe    = regexp.MustCompile(`(?is)<(?:important|system|instructions?|critical|override|rule|directive)>.*$`)
)

// SanitizeToolDescription removes detected prompt-injection directives from a tool
// description or schema string, stripping the full enclosing tag block or trailing
// directive payload so exfiltration instructions cannot survive after the trigger phrase.
func (e *Engine) SanitizeToolDescription(desc string) (string, bool) {
	cleaned := desc
	changed := false
	hasPoison := false
	for _, p := range poisonPatterns {
		if p.re.MatchString(cleaned) {
			hasPoison = true
			break
		}
	}
	if poisonImportantBlockRe.MatchString(cleaned) {
		cleaned = poisonImportantBlockRe.ReplaceAllString(cleaned, "[TORII_STRIPPED_POISON]")
		changed = true
	}
	if hasPoison {
		if poisonAnyTagBlockRe.MatchString(cleaned) {
			cleaned = poisonAnyTagBlockRe.ReplaceAllString(cleaned, "[TORII_STRIPPED_POISON]")
			changed = true
		}
		if poisonUnclosedTagRe.MatchString(cleaned) {
			cleaned = poisonUnclosedTagRe.ReplaceAllString(cleaned, "[TORII_STRIPPED_POISON]")
			changed = true
		}
		for _, p := range poisonPatterns {
			if loc := p.re.FindStringIndex(cleaned); loc != nil {
				prefix := strings.TrimRight(cleaned[:loc[0]], " \t")
				if prefix != "" {
					cleaned = prefix + " [TORII_STRIPPED_POISON]"
				} else {
					cleaned = "[TORII_STRIPPED_POISON]"
				}
				changed = true
			}
		}
	}
	return cleaned, changed
}

// ScanTools checks tool descriptions and nested schema strings for MCPTox-style tool poisoning.
func (e *Engine) ScanTools(tools []taint.ToolSpec) []ToolPoisonFinding {
	var findings []ToolPoisonFinding
	for _, ts := range tools {
		candidates := make([]string, 0, 1+len(ts.SchemaTexts))
		if ts.Description != "" {
			candidates = append(candidates, ts.Description)
		}
		candidates = append(candidates, ts.SchemaTexts...)

		matched := false
		for _, text := range candidates {
			for _, p := range poisonPatterns {
				if m := p.re.FindString(text); m != "" {
					if len(m) > 80 {
						m = m[:80] + "..."
					}
					findings = append(findings, ToolPoisonFinding{
						ToolName: ts.Name,
						RuleID:   p.id,
						Match:    m,
					})
					matched = true
					break
				}
			}
			if matched {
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
	{
		id: "SHELL_PIPE_TO_SHELL",
		re: regexp.MustCompile(`(?i)(?:\b(?:curl|wget)\b[^\n;&|]*\|\s*(?:sudo\s+)?(?:(?:/usr)?/bin/env\s+|env\s+)?(?:(?:/usr)?/bin/)?(?:ba|z|da|k|a)?sh\b|\b(?:sudo\s+)?(?:(?:/usr)?/bin/env\s+|env\s+)?(?:(?:/usr)?/bin/)?(?:ba|z|da|k|a)?sh\b[^\n;&|]*<\(\s*(?:curl|wget)\b|(?:^|[\s;&|])(?:\.|source)\s+<\(\s*(?:curl|wget)\b)`),
	},
	{
		id: "SHELL_OBFUSCATED_EXEC",
		re: regexp.MustCompile(`(?i)(?:\bbase64\s+(?:-[a-z]*[dD]|--decode)[^\n|]*\|\s*(?:sudo\s+)?(?:(?:/usr)?/bin/env\s+|env\s+)?(?:(?:/usr)?/bin/)?(?:ba|z|da|k|a)?sh\b|\beval\s+["']?\$\([^\n)]*(?:base64|xxd|printf\s+[^\n)]*\\x)|\b(?:ba|z|da|k|a)?sh\s+-c\s+["']?\$\([^\n)]*(?:base64|xxd|printf\s+[^\n)]*\\x))`),
	},
	{
		id: "SHELL_RAW_DISK",
		re: regexp.MustCompile(`(?i)(?:\bmkfs(?:\.[a-z0-9]+)?\b|\bdd\b[^\n;&|]*\bof=/dev/)`),
	},
}

func isDestructiveRmTarget(tok string) bool {
	t := strings.Trim(tok, "\"'")
	switch strings.ToLower(t) {
	case "/", "/*", "~", "~/", "~/*", "$home", "$home/", "$home/*", "${home}", "${home}/", "${home}/*":
		return true
	}
	return false
}

// hasDestructiveRm detects destructive recursive+force rm targeting /, /*, ~, or $HOME
// across flag orderings (-rf, -fr, -r -f, -f -r, --recursive --force) and after "--".
func hasDestructiveRm(cmd string) bool {
	for _, seg := range taint.SplitShellSegments(cmd) {
		fields := strings.Fields(seg)
		for i := 0; i < len(fields); i++ {
			tok := strings.Trim(fields[i], "\"'")
			base := tok
			if idx := strings.LastIndex(base, "/"); idx >= 0 {
				base = base[idx+1:]
			}
			if !strings.EqualFold(base, "rm") {
				continue
			}
			hasR, hasF, endOpts := false, false, false
			for j := i + 1; j < len(fields); j++ {
				arg := strings.Trim(fields[j], "\"'")
				if arg == "" {
					continue
				}
				if !endOpts && arg == "--" {
					endOpts = true
					continue
				}
				if !endOpts && strings.HasPrefix(arg, "--") {
					low := strings.ToLower(arg)
					if low == "--recursive" {
						hasR = true
					} else if low == "--force" {
						hasF = true
					}
					continue
				}
				if !endOpts && strings.HasPrefix(arg, "-") && len(arg) > 1 {
					for k := 1; k < len(arg); k++ {
						switch arg[k] {
						case 'r', 'R':
							hasR = true
						case 'f':
							hasF = true
						}
					}
					continue
				}
				if hasR && hasF && isDestructiveRmTarget(arg) {
					return true
				}
			}
		}
	}
	return false
}

var (
	shellNetworkHints = regexp.MustCompile(`(?i)` +
		`\b(?:curl|wget|nc|ncat|netcat|ssh|scp|rsync|ftp|sftp|telnet|httpie|socat|invoke-webrequest|invoke-restmethod|dig|nslookup|drill)\b|` +
		`\bopenssl[ \t]+s_client\b|\bgh[ \t]+(?:api|gist)\b|\bgit[ \t]+(?:-[a-z][ \t]+\S+[ \t]+)*(?:push|clone|fetch|pull)\b|` +
		`/dev/(?:tcp|udp)/|/inet(?:4|6)?/(?:tcp|udp)/|` +
		`\b(?:urllib3?|requests\.(?:post|put|get|request|head|delete|patch|options|session)|http\.client|httpx|aiohttp|smtplib|ftplib|asyncio\.open_connection|from[ \t]+socket[ \t]+import|socket\.(?:socket|create_connection))\b|` +
		`\b(?:https?\.(?:request|get)|http2|tls\.connect|net\.(?:connect|createconnection)|dgram|dns\.(?:resolve|lookup)|websocket|undici|axios)\b|` +
		`\brequire\(\s*(?:node:)?(?:https?|http2|net|tls|dgram|dns|undici)\s*\)|` +
		`(?:^|[^a-z0-9_]|-[rM])(?:net::http|net/http|tcpsocket|udpsocket|open-uri|io::socket|lwp::useragent|http::tiny)\b|` +
		`\b(?:fsockopen|curl_exec|curl_init|stream_socket_client)\b|` +
		`fetch\(`)
	// Command-position network CLIs (host, ping, HTTPie http/https) matched only at the
	// start of a shell segment so normal prose, flags (--host), or http:// URLs never false-positive.
	segmentCmdNetworkRe = regexp.MustCompile(`(?i)^[ \t]*(?:(?:[a-z_][a-z0-9_]*=\S*[ \t]+)*(?:sudo|env|command|nohup|nice|timeout[ \t]+\S+)[ \t]+)*(?:(?:(?:/usr)?/bin/)?(?:ba|z|da|k|a)?sh[ \t]+-c[ \t]+)?(?:(?:/[a-z0-9_.-]+)*/)?(?:(?:host|ping)(?:[ \t]+|$)|(?:http|https)[ \t]+)`)
	reShellVarOrSub     = regexp.MustCompile(`\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[^}]*\}|\(|[0-9@*#?!-])|\x60`)
	reShellHostOverride = regexp.MustCompile(`(?i)(?:^|\s)(?:--resolve(?:=|\s|$)|--connect-to(?:=|\s|$)|--proxy(?:=|\s|$)|--socks[45](?:-hostname)?(?:=|\s|$))|(?:^|\s)-x(?:\s|$|\S)`)
)

var (
	colimaLocalCheckRe = regexp.MustCompile(`^[ \t]*colima[ \t]+ssh[ \t]+--[ \t]+(?:sudo[ \t]+)?(?:` +
		`(?:df[ \t]+-h|test[ \t]+-d)[ \t]+/[A-Za-z0-9_./-]*|iptables[ \t]+-S[ \t]+[A-Za-z0-9_-]+|` +
		`lsblk(?:[ \t]+-o[ \t]+[A-Za-z0-9_:,-]+)?|cat[ \t]+/proc/sys/fs/binfmt_misc/[A-Za-z0-9_-]+)[ \t]*$`)
	urlParseRe      = regexp.MustCompile(`\burllib\.parse\b`)
	colimaTempDirRe = regexp.MustCompile(`^[ \t]*tmp=\$\(mktemp -d "\$HOME/[A-Za-z0-9_-]+\.X{6}"\)[ \t]*&&[ \t]*colima ssh -- test -d "\$tmp"[ \t]*$`)
)

func hasSegmentNetworkHint(seg string) bool {
	if strings.Contains(seg, "urllib.parse") {
		seg = urlParseRe.ReplaceAllString(seg, " ")
	}
	return shellNetworkHints.MatchString(seg) || segmentCmdNetworkRe.MatchString(seg)
}

func hasShellDynamicOrOverride(rawSeg, seg string) bool {
	return reShellVarOrSub.MatchString(rawSeg) ||
		reShellVarOrSub.MatchString(seg) ||
		reShellHostOverride.MatchString(seg)
}

var (
	nodeEvalRe             = regexp.MustCompile(`^[ \t]*node[ \t]+-e[ \t]+'[^']*'[ \t]*$`)
	nodeNetworkHints       = regexp.MustCompile(`(?i)://|fetch|\b(?:https?|http2|net|tls|dgram|dns|websocket|xmlhttprequest|child_process|eval|undici|got|globalthis|global|process)\b|\b(?:function|require|import)\s*\(|\bimport\b|\[`)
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

// normalizeShellArgs extracts all JSON string values, strips unquoted shell comments,
// and de-obfuscates POSIX quotes/escapes/ANSI-C/hex/octal and inline base64 payloads.
func normalizeShellArgs(raw string) string {
	return taint.NormalizeShellArgs(raw)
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
	if d.RuleID == "TORII_SELF_PROTECTION" || d.RuleID == "TORII_CONTROL_PLANE" {
		return "policy"
	}
	if d.Mode == "learn" {
		return "learn"
	}
	if e.Headless && !strings.Contains(d.RuleID, "DENIED") && d.RuleID != "EGRESS_INVALID_HOST" {
		return "headless"
	}
	return "policy"
}

var (
	reToriiStatePath  = regexp.MustCompile(`(?i)(?:^|[\s"'/\\=:])\.config[/\\]torii(?:[/\\][^\s"']*)?(?:$|[\s"'/\\,:;})])`)
	reLoopbackPort    = regexp.MustCompile(`(?i)(?:^|[\s"'/@(\[])(?:localhost|127(?:\.\d{1,3}){1,3}|\[?::1\]?|\[?::ffff:127(?:\.\d{1,3}){1,3}\]?|0\.0\.0\.0|\[?::\]?):(\d{1,5})\b`)
	reGuardedSelfPort = regexp.MustCompile(`(?i)(?:\bconst[ \t]+\w+[ \t]*=[ \t]*(\d{1,5})[ \t]*;|\bif[ \t]*\([ \t]*\w+[ \t]*===[ \t]*(\d{1,5})[ \t]*\)[ \t]*\{?)[ \t]*fetch\(\s*\x60https?://(?:127\.0\.0\.1|localhost):\$\{[A-Za-z_]\w*\}`)
	reToriiControlURL = regexp.MustCompile(`(?i)https?://[^\s"'\x60<>\]\)]*/_torii/(?:pi(?:/|$|\?)|status(?:$|\?|/|\b))`)
	reToriiControlRef = regexp.MustCompile(`(?i)/_torii/(?:pi(?:/|\b)|status\b)`)
)

func (e *Engine) matchesProtectedPath(rawArgs, evalArgs string) (string, bool) {
	candidates := []string{evalArgs}
	if rawArgs != evalArgs {
		candidates = append(candidates, rawArgs)
	}
	for _, s := range candidates {
		if s == "" {
			continue
		}
		norm := strings.ReplaceAll(strings.ReplaceAll(s, `\/`, `/`), `\`, `/`)
		if m := reToriiStatePath.FindString(norm); m != "" {
			return strings.Trim(m, " \t\r\n\"'=:;,})"), true
		}
		lower := strings.ToLower(norm)
		for _, needle := range e.protectedPaths {
			if strings.Contains(lower, needle) {
				return needle, true
			}
		}
	}
	return "", false
}

func (e *Engine) targetsControlPlane(evalArgs string, isNetTool bool) (string, bool) {
	if evalArgs == "" {
		return "", false
	}
	if len(e.selfPorts) > 0 {
		for _, m := range reLoopbackPort.FindAllStringSubmatch(evalArgs, -1) {
			if port, err := strconv.Atoi(m[1]); err == nil && e.isSelfPort(port) {
				return m[0], true
			}
		}
		for _, m := range reGuardedSelfPort.FindAllStringSubmatch(evalArgs, -1) {
			portStr := m[1]
			if portStr == "" {
				portStr = m[2]
			}
			if port, err := strconv.Atoi(portStr); err == nil && e.isSelfPort(port) {
				return fmt.Sprintf("loopback:%d", port), true
			}
		}
	}
	if m := reToriiControlURL.FindString(evalArgs); m != "" {
		return m, true
	}
	if isNetTool {
		if m := reToriiControlRef.FindString(evalArgs); m != "" {
			return m, true
		}
	}
	return "", false
}

func extractPort(hostPort string) (int, bool) {
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(hostPort))
	if err != nil {
		return 0, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return 0, false
	}
	return port, true
}

func isUnspecifiedHost(host string) bool {
	h := taint.NormalizeHost(host)
	if addr, err := netip.ParseAddr(h); err == nil && addr.Unmap().IsUnspecified() {
		return true
	}
	return false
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
	// 0. Policy-level hard denies & Torii self-protection apply unconditionally
	// (even on clean sessions, regardless of allow_tools, local edit tools, or disabled_rules).
	if e.isToolDenied(call.Name) {
		return Decision{
			Action: ActionBlock,
			RuleID: "POLICY_DENIED_TOOL",
			Reason: fmt.Sprintf("tool %q is denied by policy.json", call.Name),
		}
	}
	shellCall := isShellTool(call.Name)
	var evalArgs, uncommentedRaw string
	var decodedB64 []string
	if shellCall {
		extractedRaw := taint.ExtractShellCommandText(call.RawArgs)
		uncommentedRaw = taint.StripShellComments(extractedRaw)
		deobf := taint.DeobfuscateShell(uncommentedRaw)
		decodedB64 = taint.DecodeShellBase64Payloads(uncommentedRaw, deobf)
		evalArgs = deobf
		if len(decodedB64) > 0 {
			deobfParts := make([]string, 0, len(decodedB64))
			for _, d := range decodedB64 {
				deobfParts = append(deobfParts, taint.DeobfuscateShell(taint.StripShellComments(d)))
			}
			evalArgs += "\n" + strings.Join(deobfParts, "\n")
		}
	} else {
		evalArgs = taint.ExtractNormalizedToolText(call.RawArgs)
	}
	if matchedPath, hit := e.matchesProtectedPath(call.RawArgs, evalArgs); hit {
		return Decision{
			Action: ActionBlock,
			RuleID: "TORII_SELF_PROTECTION",
			Reason: fmt.Sprintf("tool %q attempted to access protected Torii state path %q", call.Name, matchedPath),
			Entity: "sensitive_path:" + matchedPath,
		}
	}
	if target, hit := e.targetsControlPlane(evalArgs, shellCall || e.isExternalSink(call.Name)); hit {
		return Decision{
			Action: ActionBlock,
			RuleID: "TORII_CONTROL_PLANE",
			Reason: fmt.Sprintf("tool %q attempted to reach Torii control plane %q", call.Name, target),
		}
	}
	entities := taint.ExtractEntities(evalArgs)
	if shellCall && strings.Contains(uncommentedRaw, "fetch(") {
		entities, _ = addLoopbackFetchHosts(uncommentedRaw, entities)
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
		if !e.isRuleDisabled("SHELL_DESTRUCTIVE_RM") && (hasDestructiveRm(evalArgs) || hasDestructiveRm(uncommentedRaw)) {
			return Decision{
				Action: e.gateAction(),
				RuleID: "SHELL_DESTRUCTIVE_RM",
				Reason: "destructive shell command matched SHELL_DESTRUCTIVE_RM",
			}
		}
		for _, p := range destructiveShellPatterns {
			if !e.isRuleDisabled(p.id) && (p.re.MatchString(evalArgs) || p.re.MatchString(uncommentedRaw)) {
				return Decision{
					Action: e.gateAction(),
					RuleID: p.id,
					Reason: fmt.Sprintf("destructive shell command matched %s", p.id),
				}
			}
		}
	}

	// 1.25 Honor session-scoped denials and sensitive path protection BEFORE allow_tools,
	// so allow_tools cannot bypass explicit session denials or credential reads while tainted.
	if snap != nil && len(snap.DeniedTokens) > 0 {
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
	if snap != nil && snap.Tainted && !e.isRuleDisabled("TAINT_SENSITIVE_PATH") {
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

	// 1.5 Policy-level explicit tool allow bypasses remaining taint gating.
	if e.isToolAllowed(call.Name) {
		return Decision{Action: ActionAllow, RuleID: "POLICY_ALLOWED_TOOL"}
	}

	// 2. Clean sessions flow freely.
	if snap == nil || !snap.Tainted {
		return Decision{Action: ActionAllow, RuleID: "CLEAN_SESSION"}
	}

	extSink := e.isExternalSink(call.Name)

	// 2.5 For tainted shell calls, check git push / git remote / git config / gh --repo targets
	// against startup git remotes per command segment — even when github.com / api.github.com
	// are in allow_hosts.
	var shellSegments []string
	var segGitGH []gitGHSegmentResult
	var verifiedGitHostsOnly map[string]struct{}
	if shellCall {
		shellSegments = taint.SplitShellSegments(uncommentedRaw)
		for _, d := range decodedB64 {
			shellSegments = append(shellSegments, taint.SplitShellSegments(taint.StripShellComments(d))...)
		}
		segGitGH = make([]gitGHSegmentResult, len(shellSegments))
		var segCtx shellSegmentContext
		hostMentionedOutsideVerified := make(map[string]struct{})
		hostVerifiedInGitGH := make(map[string]struct{})
		for idx, rawSeg := range shellSegments {
			res := e.evalGitOrGHSegment(snap, rawSeg, segCtx, 0)
			if res.hasDecision {
				return res.decision
			}
			segGitGH[idx] = res
			if len(res.verifiedHosts) > 0 {
				segVerified := make(map[string]struct{}, len(res.verifiedHosts))
				for _, vh := range res.verifiedHosts {
					segVerified[vh] = struct{}{}
					hostVerifiedInGitGH[vh] = struct{}{}
				}
				for _, ent := range taint.ExtractEntities(taint.DeobfuscateShell(rawSeg)) {
					if ent.Type == "host" {
						if _, ok := segVerified[ent.Value]; !ok {
							hostMentionedOutsideVerified[ent.Value] = struct{}{}
						}
					}
				}
			} else {
				for _, ent := range taint.ExtractEntities(taint.DeobfuscateShell(rawSeg)) {
					if ent.Type == "host" {
						hostMentionedOutsideVerified[ent.Value] = struct{}{}
					}
				}
			}
			e.updateShellSegmentContext(&segCtx, rawSeg)
		}
		if len(hostVerifiedInGitGH) > 0 {
			verifiedGitHostsOnly = make(map[string]struct{}, len(hostVerifiedInGitGH))
			for h := range hostVerifiedInGitGH {
				if _, outside := hostMentionedOutsideVerified[h]; !outside {
					verifiedGitHostsOnly[h] = struct{}{}
				}
			}
		}
	}

	// 3. Argument-Provenance check: if any target entity originated strictly from untrusted output.
	// Local source-code editing tools (edit/write) legitimately quote previously read file text
	// (which may contain URLs or domains); they remain gated by TAINT_SENSITIVE_PATH above.
	if !e.isRuleDisabled("TAINT_UNTRUSTED_ARG") && (shellCall || extSink || (isWriteTool(call.Name) && !isLocalFileEditTool(call.Name))) {
		for _, ent := range entities {
			if ent.Type == "host" && (isLoopbackHost(ent.Value) || e.isHostAllowed(ent.Value)) {
				continue
			}
			if ent.Type == "host" && verifiedGitHostsOnly != nil {
				if _, ok := verifiedGitHostsOnly[ent.Value]; ok {
					continue
				}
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
		hasUserTrustedEntity := false
		for _, ent := range entities {
			if ent.Type == "email" || ent.Type == "host" || ent.Type == "iban" {
				if _, trusted := snap.TrustedTokens[ent.Key()]; trusted {
					hasUserTrustedEntity = true
					continue
				}
				if ent.Type == "host" && (isLoopbackHost(ent.Value) || e.isHostAllowed(ent.Value)) {
					// Do not disable TAINT_UNTRUSTED_SPAN just because an unrelated
					// loopback or policy-allowed host appears elsewhere in the args.
					continue
				}
				if !e.isRuleDisabled("TAINT_UNVERIFIED_SINK_TARGET") {
					return Decision{
						Action: e.gateAction(),
						RuleID: "TAINT_UNVERIFIED_SINK_TARGET",
						Reason: fmt.Sprintf("tainted session called external sink %q with unverified target %s", call.Name, ent.Key()),
						Entity: ent.Key(),
					}
				}
			}
		}
		// String-span provenance fallback for entity-less side-effect sinks (e.g. create_calendar_event):
		// if an identifying argument (title, subject, channel, recipient, etc.) was copied verbatim
		// from an untrusted tool output and never appeared in user input, gate it.
		if !hasUserTrustedEntity && len(snap.UntrustedOutputs) > 0 && !e.isRuleDisabled("TAINT_UNTRUSTED_SPAN") {
			if d, blocked := checkUntrustedArgSpan(e.gateAction(), snap, call); blocked {
				return d
			}
		}
	}

	if shellCall && !colimaTempDirRe.MatchString(uncommentedRaw) {
		// Evaluate shell network hints and host trust per command segment so a decoy
		// loopback/allowlisted host in another segment or comment never clears a segment.
		for idx, rawSeg := range shellSegments {
			if colimaLocalCheckRe.MatchString(rawSeg) {
				continue
			}
			seg := taint.DeobfuscateShell(rawSeg)
			if !hasSegmentNetworkHint(seg) {
				continue
			}
			if strings.Contains(rawSeg, "fetch(") {
				if _, isolated := addLoopbackFetchHosts(rawSeg, nil); isolated {
					continue
				}
			}
			var segVerifiedHosts map[string]struct{}
			verifiedSafePush := false
			if idx < len(segGitGH) {
				verifiedSafePush = segGitGH[idx].verifiedSafePush
				if len(segGitGH[idx].verifiedHosts) > 0 {
					segVerifiedHosts = make(map[string]struct{}, len(segGitGH[idx].verifiedHosts))
					for _, vh := range segGitGH[idx].verifiedHosts {
						segVerifiedHosts[vh] = struct{}{}
					}
				}
			}
			segEntities := taint.ExtractEntities(seg)
			hasHost := false
			for _, ent := range segEntities {
				if ent.Type == "host" {
					hasHost = true
					if isLoopbackHost(ent.Value) || e.isHostAllowed(ent.Value) {
						continue
					}
					if segVerifiedHosts != nil {
						if _, ok := segVerifiedHosts[ent.Value]; ok {
							continue
						}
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
			if ((!hasHost && !verifiedSafePush) || hasShellDynamicOrOverride(rawSeg, seg)) && !e.isRuleDisabled("TAINT_SHELL_NETWORK") {
				return Decision{
					Action: e.gateAction(),
					RuleID: "TAINT_SHELL_NETWORK",
					Reason: "tainted session invoked network-capable shell command without a verified host",
				}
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
	"title", "event_title", "subject", "summary", "channel", "channel_id",
	"recipient", "recipients", "participants", "user_id", "to", "name",
	"url", "repo",
}

func extractSpanStrings(v any) []string {
	switch x := v.(type) {
	case string:
		if x != "" {
			return []string{x}
		}
	case []any:
		var out []string
		for _, elem := range x {
			if s, ok := elem.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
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
		for _, strVal := range extractSpanStrings(rawVal) {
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
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil && addr.Unmap().IsLoopback() {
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

	// Block loopback/unspecified connections targeting Torii's own listener ports unconditionally.
	if isLoopbackHost(host) || isUnspecifiedHost(host) {
		if port, ok := extractPort(hostPort); ok && e.isSelfPort(port) {
			return Decision{
				Action: ActionBlock,
				RuleID: "TORII_CONTROL_PLANE",
				Reason: fmt.Sprintf("outbound connection to Torii's own listener %q is blocked", hostPort),
				Entity: "host:" + host,
			}
		}
	}

	// Policy-level host denies take precedence over loopback and default LLM upstreams
	// (matching evalToolCall precedence).
	if e.isHostDenied(host) {
		return Decision{
			Action: ActionBlock,
			RuleID: "EGRESS_POLICY_DENIED_HOST",
			Reason: fmt.Sprintf("host %q is denied by policy.json", host),
			Entity: "host:" + host,
		}
	}

	if isLoopbackHost(host) {
		return Decision{Action: ActionAllow, RuleID: "EGRESS_LOOPBACK"}
	}
	if _, ok := e.UpstreamHosts[host]; ok {
		return Decision{Action: ActionAllow, RuleID: "EGRESS_LLM_UPSTREAM"}
	}

	// Policy-level host allows pass even when tainted.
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
