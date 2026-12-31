package status

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/junyeong-nero/torii/internal/taint"
)

const maxRecentEvents = 30

// Event captures one recent traffic or enforcement observation in memory.
type Event struct {
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"` // llm, tool_call, egress, dlp, poison
	Action string    `json:"action"`
	Target string    `json:"target"`
	RuleID string    `json:"rule_id,omitempty"`
	Detail string    `json:"detail,omitempty"`
}

// Count tracks allowed vs blocked occurrences for a tool or host.
type Count struct {
	Allowed int `json:"allowed"`
	Blocked int `json:"blocked"`
}

// Registration is persisted while a Torii instance is alive so `torii status`
// can discover active sessions without a background daemon.
type Registration struct {
	InstanceID string    `json:"instance_id,omitempty"`
	Version    string    `json:"version,omitempty"`
	PID        int       `json:"pid"`
	Agent      string    `json:"agent"`
	CWD        string    `json:"cwd"`
	LLMAddr    string    `json:"llm_addr"`
	EgressAddr string    `json:"egress_addr"`
	PromptMode string    `json:"prompt_mode"`
	Mode       string    `json:"mode,omitempty"` // "enforce" or "learn"
	StartedAt  time.Time `json:"started_at"`
}

// Snapshot is the JSON payload returned by GET /_torii/status.
type Snapshot struct {
	Registration
	SavedMode        string           `json:"saved_mode,omitempty"`
	PolicyState      string           `json:"policy_state,omitempty"`
	VersionState     string           `json:"version_state,omitempty"`
	Tainted          bool             `json:"tainted"`
	PrivateAccessed  bool             `json:"private_accessed"`
	UntrustedSources []string         `json:"untrusted_sources,omitempty"`
	LLMRequests      int              `json:"llm_requests"`
	ToolsAllowed     int              `json:"tools_allowed"`
	ToolsBlocked     int              `json:"tools_blocked"`
	EgressAllowed    int              `json:"egress_allowed"`
	EgressBlocked    int              `json:"egress_blocked"`
	WouldBlock       int              `json:"would_block"`
	DLPRedacted      int              `json:"dlp_redacted"`
	PoisonStripped   int              `json:"poison_stripped"`
	Tools            map[string]Count `json:"tools,omitempty"`
	Hosts            map[string]Count `json:"hosts,omitempty"`
	Recent           []Event          `json:"recent,omitempty"`
}

// Tracker records live in-memory telemetry for one running Torii proxy instance.
type Tracker struct {
	mu             sync.RWMutex
	reg            Registration
	seenHTTPLLM    bool
	llmRequests    int
	toolsAllowed   int
	toolsBlocked   int
	egressAllowed  int
	egressBlocked  int
	wouldBlock     int
	dlpRedacted    int
	poisonStripped int
	tools          map[string]Count
	hosts          map[string]Count
	recent         []Event
}

// NewTracker constructs a Tracker for a running Torii instance.
func NewTracker(reg Registration) *Tracker {
	if reg.StartedAt.IsZero() {
		reg.StartedAt = time.Now().UTC()
	}
	return &Tracker{
		reg:   reg,
		tools: make(map[string]Count),
		hosts: make(map[string]Count),
	}
}

func (t *Tracker) pushEventLocked(ev Event) {
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
	if len(t.recent) >= maxRecentEvents {
		copy(t.recent, t.recent[1:])
		t.recent[len(t.recent)-1] = ev
		return
	}
	t.recent = append(t.recent, ev)
}

// RecordLLM records an LLM API request forwarded through the HTTP reverse proxy.
func (t *Tracker) RecordLLM(host, path string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.seenHTTPLLM = true
	t.llmRequests++
	h := normalizeHost(host)
	if h != "" {
		c := t.hosts[h]
		c.Allowed++
		t.hosts[h] = c
	}
	t.pushEventLocked(Event{
		Kind:   "llm",
		Action: "allow",
		Target: h,
		Detail: truncate(path, 80),
	})
}

// RecordPiContextTurn records a Pi context turn for custom providers that bypass
// the HTTP LLM reverse proxy (e.g. raw-TLS vault providers).
func (t *Tracker) RecordPiContextTurn() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.seenHTTPLLM {
		return
	}
	t.llmRequests++
}

// RecordTool records an allowed or blocked tool invocation.
func (t *Tracker) RecordTool(name, action, ruleID, detail string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	name = strings.TrimSpace(name)
	if name == "" {
		name = "unknown"
	}
	c := t.tools[name]
	if isBlockedAction(action) {
		t.toolsBlocked++
		c.Blocked++
	} else {
		t.toolsAllowed++
		c.Allowed++
		if action == "would_block" {
			t.wouldBlock++
		}
	}
	t.tools[name] = c
	t.pushEventLocked(Event{
		Kind:   "tool_call",
		Action: action,
		Target: name,
		RuleID: ruleID,
		Detail: truncate(detail, 100),
	})
}

// RecordEgress records an allowed or blocked outbound host connection.
func (t *Tracker) RecordEgress(target, action, ruleID string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	h := normalizeHost(target)
	c := t.hosts[h]
	if isBlockedAction(action) {
		t.egressBlocked++
		c.Blocked++
	} else {
		t.egressAllowed++
		c.Allowed++
		if action == "would_block" {
			t.wouldBlock++
		}
	}
	t.hosts[h] = c
	t.pushEventLocked(Event{
		Kind:   "egress",
		Action: action,
		Target: target,
		RuleID: ruleID,
	})
}

// RecordDLP records a secret redaction event.
func (t *Tracker) RecordDLP(target, detail string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.dlpRedacted++
	t.pushEventLocked(Event{
		Kind:   "dlp",
		Action: "redacted",
		Target: target,
		RuleID: "DLP_SECRET_REDACTED",
		Detail: truncate(detail, 100),
	})
}

// RecordPoison records a stripped MCP/tool schema poisoning finding.
func (t *Tracker) RecordPoison(toolName, ruleID, detail string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.poisonStripped++
	t.pushEventLocked(Event{
		Kind:   "poison",
		Action: "stripped",
		Target: toolName,
		RuleID: ruleID,
		Detail: truncate(detail, 100),
	})
}

// Snapshot builds a thread-safe point-in-time Snapshot combining telemetry and taint state.
func (t *Tracker) Snapshot(taintSnap *taint.Snapshot) Snapshot {
	if t == nil {
		return Snapshot{}
	}
	t.mu.RLock()
	defer t.mu.RUnlock()

	snap := Snapshot{
		Registration:   t.reg,
		LLMRequests:    t.llmRequests,
		ToolsAllowed:   t.toolsAllowed,
		ToolsBlocked:   t.toolsBlocked,
		EgressAllowed:  t.egressAllowed,
		EgressBlocked:  t.egressBlocked,
		WouldBlock:     t.wouldBlock,
		DLPRedacted:    t.dlpRedacted,
		PoisonStripped: t.poisonStripped,
		Tools:          make(map[string]Count, len(t.tools)),
		Hosts:          make(map[string]Count, len(t.hosts)),
		Recent:         append([]Event(nil), t.recent...),
	}
	for k, v := range t.tools {
		snap.Tools[k] = v
	}
	for k, v := range t.hosts {
		snap.Hosts[k] = v
	}
	if taintSnap != nil {
		snap.Tainted = taintSnap.Tainted
		snap.PrivateAccessed = taintSnap.PrivateAccessed
		snap.UntrustedSources = append([]string(nil), taintSnap.UntrustedSources...)
	}
	return snap
}

func isBlockedAction(action string) bool {
	a := strings.ToLower(strings.TrimSpace(action))
	return a == "block" || a == "deny" || a == "deny_session"
}

func normalizeHost(target string) string {
	s := strings.ToLower(strings.TrimSpace(target))
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return s
}

func truncate(s string, maxLen int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	runes := []rune(s)
	if len(runes) > maxLen {
		return string(runes[:maxLen-1]) + "…"
	}
	return s
}

// SessionsDir returns ~/.config/torii/sessions unless TORII_SESSIONS_DIR overrides it.
func SessionsDir() string {
	if env := strings.TrimSpace(os.Getenv("TORII_SESSIONS_DIR")); env != "" {
		return env
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".config", "torii", "sessions")
}

// Register writes a live session registration file for PID and returns a cleanup callback.
func Register(dir string, reg Registration) (func(), error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return func() {}, nil
	}
	if reg.PID <= 0 {
		reg.PID = os.Getpid()
	}
	if reg.StartedAt.IsZero() {
		reg.StartedAt = time.Now().UTC()
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return func() {}, err
	}
	path := filepath.Join(dir, fmt.Sprintf("%d.json", reg.PID))
	data, err := json.Marshal(reg)
	if err != nil {
		return func() {}, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return func() {}, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return func() {}, err
	}
	return func() { _ = os.Remove(path) }, nil
}

// Discover scans dir for active Torii session files, queries each live proxy's
// /_torii/status endpoint, and prunes stale files left behind by crashed processes.
func Discover(ctx context.Context, dir string) []Snapshot {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}

	client := &http.Client{Timeout: 400 * time.Millisecond}
	var out []Snapshot
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		fullPath := filepath.Join(dir, ent.Name())
		raw, err := os.ReadFile(fullPath)
		if err != nil {
			continue
		}
		var reg Registration
		if err := json.Unmarshal(raw, &reg); err != nil || reg.LLMAddr == "" {
			_ = os.Remove(fullPath)
			continue
		}

		// Client.Timeout covers the response body as well as the headers.
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+reg.LLMAddr+"/_torii/status", nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			if reg.PID > 0 && !processAlive(reg.PID) {
				_ = os.Remove(fullPath)
			}
			continue
		}
		var snap Snapshot
		decErr := json.NewDecoder(resp.Body).Decode(&snap)
		resp.Body.Close()
		if decErr != nil {
			continue
		}
		// Fill registration metadata if server omitted any field.
		if snap.PID == 0 {
			snap.Registration = reg
		}
		out = append(out, snap)
	}

	sort.Slice(out, func(i, j int) bool {
		if !out[i].StartedAt.Equal(out[j].StartedAt) {
			return out[i].StartedAt.Before(out[j].StartedAt)
		}
		return out[i].PID < out[j].PID
	})
	return out
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}
