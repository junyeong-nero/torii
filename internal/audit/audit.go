package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Instance identifies a running wrapper, independently of the provider's session ID.
type Instance struct {
	InstanceID string `json:"instance_id,omitempty"`
	PID        int    `json:"pid,omitempty"`
	Agent      string `json:"agent,omitempty"`
	Version    string `json:"version,omitempty"`
	Project    string `json:"project,omitempty"`
	ProjectID  string `json:"project_id,omitempty"`
}

// Event represents a single structured Torii security audit entry written as JSONL.
type Event struct {
	Instance
	Mode              string `json:"mode,omitempty"`
	Source            string `json:"source,omitempty"`
	CallID            string `json:"call_id,omitempty"`
	DecisionSource    string `json:"decision_source,omitempty"`
	ApprovalLatencyMS *int64 `json:"approval_latency_ms,omitempty"`

	Timestamp  time.Time `json:"ts"`
	SessionID  string    `json:"session"`
	Kind       string    `json:"kind"`   // "tool_call", "egress", "dlp", "poison"
	Action     string    `json:"action"` // "block", "allow_once", "allow_session", "deny_session", "redacted", "stripped"
	RuleID     string    `json:"rule"`
	Target     string    `json:"target"`
	Entity     string    `json:"entity,omitempty"`
	SourceTool string    `json:"source_tool,omitempty"`
	Detail     string    `json:"detail,omitempty"`
	Reason     string    `json:"reason,omitempty"`
}

// Filter selects a subset of audit events when reading.
type Filter struct {
	Session string
	Kind    string
	Action  string
	Rule    string // case-insensitive substring match
	Last    int    // <= 0 returns all matches
}

// Summary aggregates audit events by action, rule, and target.
type Summary struct {
	Total     int            `json:"total"`
	ByAction  map[string]int `json:"by_action"`
	ByKind    map[string]int `json:"by_kind"`
	ByRule    map[string]int `json:"by_rule"`
	ByTarget  map[string]int `json:"by_target"`
	FirstTime time.Time      `json:"first_ts,omitempty"`
	LastTime  time.Time      `json:"last_ts,omitempty"`
}

// DefaultPath returns the default audit log path (~/.config/torii/audit.jsonl),
// honoring TORII_AUDIT_LOG when set ("none" or "off" disables logging).
func DefaultPath() string {
	if env := strings.TrimSpace(os.Getenv("TORII_AUDIT_LOG")); env != "" {
		l := strings.ToLower(env)
		if l == "none" || l == "off" || l == "false" {
			return ""
		}
		return expandHome(env)
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".config", "torii", "audit.jsonl")
}

// ResolvePath resolves an explicit CLI flag, config override, and default path in priority order.
func ResolvePath(cliFlag, configPath string) string {
	for _, candidate := range []string{cliFlag, strings.TrimSpace(os.Getenv("TORII_AUDIT_LOG")), configPath} {
		c := strings.TrimSpace(candidate)
		if c == "" {
			continue
		}
		l := strings.ToLower(c)
		if l == "none" || l == "off" || l == "false" {
			return ""
		}
		return expandHome(c)
	}
	return DefaultPath()
}

func expandHome(p string) string {
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

// Logger appends JSONL security events to a file safely across goroutines.
// A nil *Logger is a safe no-op.
type Logger struct {
	// Set once at startup, before either listener starts.
	Instance Instance
	Mode     func() string

	mu   sync.Mutex
	path string
}

// Open creates an append-only JSONL audit logger at path.
// If path is empty, it returns nil (logging disabled).
func Open(path string) (*Logger, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	path = expandHome(path)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create audit dir: %w", err)
	}
	// Verify the file is writable up front without truncating existing entries.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log %s: %w", path, err)
	}
	_ = f.Close()
	return &Logger{path: path}, nil
}

// Path returns the underlying file path, or "" if the logger is nil.
func (l *Logger) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || len(s) <= maxRunes {
		return s
	}
	count := 0
	for i := range s {
		if count == maxRunes {
			return s[:i] + "..."
		}
		count++
	}
	return s
}

// Record writes a single Event as a JSONL line. Safe on a nil receiver.
func (l *Logger) Record(ev Event) {
	if l == nil || l.path == "" {
		return
	}
	if l.Instance.InstanceID != "" {
		ev.Instance = l.Instance
	}
	if ev.Mode == "" && l.Mode != nil {
		ev.Mode = l.Mode()
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	ev.InstanceID = truncateRunes(ev.InstanceID, 128)
	ev.Agent = truncateRunes(ev.Agent, 128)
	ev.Version = truncateRunes(ev.Version, 128)
	ev.Project = truncateRunes(ev.Project, 256)
	ev.ProjectID = truncateRunes(ev.ProjectID, 128)
	ev.Mode = truncateRunes(ev.Mode, 64)
	ev.Source = truncateRunes(ev.Source, 128)
	ev.CallID = truncateRunes(ev.CallID, 256)
	ev.DecisionSource = truncateRunes(ev.DecisionSource, 128)
	ev.SessionID = truncateRunes(ev.SessionID, 256)
	ev.Kind = truncateRunes(ev.Kind, 64)
	ev.Action = truncateRunes(ev.Action, 64)
	ev.RuleID = truncateRunes(ev.RuleID, 128)
	ev.Target = truncateRunes(ev.Target, 512)
	ev.Entity = truncateRunes(ev.Entity, 512)
	ev.SourceTool = truncateRunes(ev.SourceTool, 256)
	ev.Detail = truncateRunes(ev.Detail, 240)
	ev.Reason = truncateRunes(ev.Reason, 320)
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(line)
}

// ReadEvents reads and filters events from path. Missing files return an empty slice, not an error.
func ReadEvents(path string, filter Filter) ([]Event, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	f, err := os.Open(expandHome(path))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	var matched []Event
	ringPos := 0
	wrapped := false

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		raw := strings.TrimSpace(scanner.Text())
		if raw == "" {
			continue
		}
		var ev Event
		if err := json.Unmarshal([]byte(raw), &ev); err != nil {
			continue // skip corrupt/partial lines gracefully
		}
		if !matchesFilter(ev, filter) {
			continue
		}
		if filter.Last > 0 {
			if len(matched) < filter.Last {
				matched = append(matched, ev)
			} else {
				matched[ringPos] = ev
				ringPos = (ringPos + 1) % filter.Last
				wrapped = true
			}
		} else {
			matched = append(matched, ev)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if wrapped {
		out := make([]Event, len(matched))
		n := copy(out, matched[ringPos:])
		copy(out[n:], matched[:ringPos])
		matched = out
	}
	return matched, nil
}

func matchesFilter(ev Event, f Filter) bool {
	if f.Session != "" && ev.SessionID != f.Session {
		return false
	}
	if f.Kind != "" && !strings.EqualFold(ev.Kind, f.Kind) {
		return false
	}
	if f.Action != "" && !strings.EqualFold(ev.Action, f.Action) {
		return false
	}
	if f.Rule != "" && !strings.Contains(strings.ToUpper(ev.RuleID), strings.ToUpper(f.Rule)) {
		return false
	}
	return true
}

// Summarize computes aggregate counts over a slice of events.
func Summarize(events []Event) Summary {
	s := Summary{
		Total:    len(events),
		ByAction: make(map[string]int),
		ByKind:   make(map[string]int),
		ByRule:   make(map[string]int),
		ByTarget: make(map[string]int),
	}
	for _, ev := range events {
		s.ByAction[ev.Action]++
		s.ByKind[ev.Kind]++
		if ev.RuleID != "" {
			s.ByRule[ev.RuleID]++
		}
		if ev.Target != "" {
			s.ByTarget[ev.Target]++
		}
		if !ev.Timestamp.IsZero() {
			if s.FirstTime.IsZero() || ev.Timestamp.Before(s.FirstTime) {
				s.FirstTime = ev.Timestamp
			}
			if s.LastTime.IsZero() || ev.Timestamp.After(s.LastTime) {
				s.LastTime = ev.Timestamp
			}
		}
	}
	return s
}

// Clear truncates the audit log file if it exists.
func Clear(path string) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	p := expandHome(path)
	if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return os.Truncate(p, 0)
}
