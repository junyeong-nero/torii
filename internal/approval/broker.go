package approval

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// DefaultTimeout is how long Hold & Ask waits before failing closed.
const DefaultTimeout = 60 * time.Second

// Decision source values returned by DecisionSource.
const (
	SourceUserAllow    = "user_allow"
	SourceUserDeny     = "user_deny"
	SourceTimeout      = "timeout"
	SourceCanceled     = "canceled"
	SourceUIError      = "ui_error"
	SourceScreenLocked = "screen_locked"
	SourceUnavailable  = "unavailable"
)

// Sentinel errors distinguishing fail-closed approval outcomes from explicit user denials.
var (
	ErrTimeout      = errors.New("approval timed out")
	ErrCanceled     = errors.New("approval canceled")
	ErrUIError      = errors.New("approval UI error")
	ErrScreenLocked = errors.New("approval screen locked")
	ErrUnavailable  = errors.New("approval broker unavailable")
)

// Decision captures the developer's choice for a held boundary crossing.
type Decision int

const (
	DecisionDeny Decision = iota
	DecisionAllowOnce
	DecisionAllowSession
	DecisionAllowAlways
	DecisionDenySession
	DecisionTimeout
	DecisionCanceled
	DecisionUIError
)

// Allowed reports whether the held action should proceed.
func (d Decision) Allowed() bool {
	return d == DecisionAllowOnce || d == DecisionAllowSession || d == DecisionAllowAlways
}

// String returns a human-readable label for logging.
func (d Decision) String() string {
	switch d {
	case DecisionAllowOnce:
		return "allow_once"
	case DecisionAllowSession:
		return "allow_session"
	case DecisionAllowAlways:
		return "allow_always"
	case DecisionDenySession:
		return "deny_session"
	case DecisionTimeout:
		return "timeout"
	case DecisionCanceled:
		return "canceled"
	case DecisionUIError:
		return "ui_error"
	default:
		return "deny"
	}
}

// ParseDecision parses a string decision value (e.g. from the Pi UI hook bridge).
// Explicit non-user outcomes ("timeout", "canceled", "ui_error") and unknown inputs
// never become user denials and always remain fail-closed.
func ParseDecision(raw string) Decision {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "allow_once":
		return DecisionAllowOnce
	case "allow_session":
		return DecisionAllowSession
	case "allow_always":
		return DecisionAllowAlways
	case "deny":
		return DecisionDeny
	case "deny_session":
		return DecisionDenySession
	case "timeout":
		return DecisionTimeout
	case "canceled":
		return DecisionCanceled
	case "ui_error":
		return DecisionUIError
	default:
		return DecisionUIError
	}
}

// DecisionSource classifies why an approval request was allowed or denied.
func DecisionSource(b Broker, d Decision, err error) string {
	if err != nil {
		switch {
		case errors.Is(err, ErrScreenLocked):
			return SourceScreenLocked
		case errors.Is(err, ErrUnavailable):
			return SourceUnavailable
		case errors.Is(err, ErrTimeout), errors.Is(err, context.DeadlineExceeded):
			return SourceTimeout
		case errors.Is(err, ErrCanceled), errors.Is(err, context.Canceled):
			return SourceCanceled
		case errors.Is(err, ErrUIError):
			return SourceUIError
		default:
			return SourceUIError
		}
	}

	switch d {
	case DecisionAllowOnce, DecisionAllowSession, DecisionAllowAlways:
		return SourceUserAllow
	case DecisionTimeout:
		return SourceTimeout
	case DecisionCanceled:
		return SourceCanceled
	case DecisionUIError:
		return SourceUIError
	case DecisionDeny, DecisionDenySession:
		if isUnavailableBroker(b) {
			return SourceUnavailable
		}
		return SourceUserDeny
	default:
		return SourceUIError
	}
}

func isUnavailableBroker(b Broker) bool {
	if b == nil {
		return true
	}
	switch v := b.(type) {
	case DenyAllBroker:
		return true
	case *DenyAllBroker:
		return true
	case *TTYBroker:
		return v == nil
	case *DialogBroker:
		return v == nil
	case *QueueBroker:
		return v == nil
	case FuncBroker:
		return v == nil
	default:
		return false
	}
}

func wrapContextErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %w", ErrTimeout, err)
	}
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("%w: %w", ErrCanceled, err)
	}
	return fmt.Errorf("%w: %w", ErrUIError, err)
}

// HostFromEntity returns the bare hostname when entity is of the form "host:<hostname>".
func HostFromEntity(entity string) string {
	e := strings.ToLower(strings.TrimSpace(entity))
	if !strings.HasPrefix(e, "host:") {
		return ""
	}
	h := strings.TrimSpace(strings.TrimPrefix(e, "host:"))
	if h == "" {
		return ""
	}
	return h
}

// Request describes a boundary crossing awaiting developer confirmation.
type Request struct {
	Kind       string // "tool_use" or "egress"
	Target     string // tool name or host:port
	RuleID     string
	Reason     string
	Detail     string // raw JSON args or extra context
	Entity     string // normalized entity key, e.g. "host:httpbin.org", "email:mallory@evil.com"
	SourceTool string // untrusted tool that introduced Entity, if known
	Timeout    time.Duration
}

// DetailField is one parsed, human-readable line extracted from a tool call's raw arguments.
type DetailField struct {
	Label string
	Value string
}

// Broker decides whether a held action is approved by the developer.
type Broker interface {
	Approve(ctx context.Context, req Request) (Decision, error)
}

// DenyAllBroker fails closed on every approval request (headless / benchmark mode).
type DenyAllBroker struct{}

func (DenyAllBroker) Approve(_ context.Context, _ Request) (Decision, error) {
	return DecisionDeny, ErrUnavailable
}

// FuncBroker adapts a function to the Broker interface (useful in tests).
type FuncBroker func(ctx context.Context, req Request) (Decision, error)

func (f FuncBroker) Approve(ctx context.Context, req Request) (Decision, error) {
	return f(ctx, req)
}

// SummarizeDetail parses JSON tool arguments into concise, scannable fields
// so developers see "Command: curl ..." instead of escaped raw JSON.
func SummarizeDetail(raw string) []DetailField {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "{}" {
		return nil
	}

	var obj map[string]any
	if err := json.Unmarshal([]byte(raw), &obj); err == nil && len(obj) > 0 {
		lowerObj := make(map[string]any, len(obj))
		for k, v := range obj {
			lk := strings.ToLower(k)
			if _, exists := lowerObj[lk]; !exists {
				lowerObj[lk] = v
			}
		}
		priority := []struct {
			key   string
			label string
		}{
			{"command", "Command"},
			{"commandline", "Command"},
			{"cmd", "Command"},
			{"script", "Script"},
			{"to", "To"},
			{"recipient", "Recipient"},
			{"recipients", "Recipients"},
			{"url", "URL"},
			{"uri", "URI"},
			{"endpoint", "Endpoint"},
			{"host", "Host"},
			{"path", "Path"},
			{"file_path", "Path"},
			{"filepath", "Path"},
			{"subject", "Subject"},
			{"body", "Body"},
			{"message", "Message"},
			{"content", "Content"},
			{"query", "Query"},
		}
		var fields []DetailField
		for _, p := range priority {
			v, ok := lowerObj[p.key]
			if !ok || v == nil {
				continue
			}
			s := formatAnyValue(v, 140)
			if s == "" {
				continue
			}
			fields = append(fields, DetailField{Label: p.label, Value: s})
			if len(fields) >= 4 {
				return fields
			}
		}
		if len(fields) > 0 {
			return fields
		}
	}

	return []DetailField{{Label: "Args", Value: truncateSingleLine(raw, 160)}}
}

func formatAnyValue(v any, maxLen int) string {
	switch x := v.(type) {
	case string:
		return truncateSingleLine(x, maxLen)
	case []any:
		var parts []string
		for _, elem := range x {
			if s, ok := elem.(string); ok {
				parts = append(parts, s)
			}
		}
		if len(parts) > 0 {
			return truncateSingleLine(strings.Join(parts, ", "), maxLen)
		}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return truncateSingleLine(string(b), maxLen)
}

func truncateSingleLine(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\n", " ↵ ")
	s = strings.ReplaceAll(s, "\t", " ")
	runes := []rune(s)
	if len(runes) > maxLen {
		return string(runes[:maxLen-1]) + "…"
	}
	return s
}

// FormatProvenance returns a concise provenance line for cards and dialogs.
func FormatProvenance(req Request, unicodeArrow bool) string {
	arrow := "->"
	if unicodeArrow {
		arrow = "─▶"
	}
	if req.SourceTool != "" && req.Entity != "" {
		return fmt.Sprintf("untrusted tool %q %s %s", req.SourceTool, arrow, req.Entity)
	}
	if req.Entity != "" {
		return fmt.Sprintf("%s (%s)", req.Entity, req.Reason)
	}
	return req.Reason
}

// TTYBroker prompts the developer interactively on a terminal with an ANSI card.
type TTYBroker struct {
	mu      sync.Mutex
	reader  *bufio.Reader
	out     io.Writer
	Color   bool
	Timeout time.Duration
}

// NewTTYBroker tries to open /dev/tty so prompts do not collide with redirected stdio;
// falls back to nil if no controlling TTY is available (caller should fail closed).
func NewTTYBroker() *TTYBroker {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil
	}
	return &TTYBroker{
		reader:  bufio.NewReader(f),
		out:     f,
		Color:   os.Getenv("NO_COLOR") == "",
		Timeout: DefaultTimeout,
	}
}

// NewStreamBroker creates an interactive broker backed by custom streams (for tests/demos).
func NewStreamBroker(in io.Reader, out io.Writer) *TTYBroker {
	return &TTYBroker{
		reader:  bufio.NewReader(in),
		out:     out,
		Color:   false,
		Timeout: DefaultTimeout,
	}
}

func (b *TTYBroker) Approve(ctx context.Context, req Request) (Decision, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.reader == nil || b.out == nil {
		return DecisionDeny, ErrUnavailable
	}

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = b.Timeout
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	b.renderCard(req, timeout)

	type lineResult struct {
		line string
		err  error
	}
	ch := make(chan lineResult, 1)
	go func() {
		line, err := b.reader.ReadString('\n')
		ch <- lineResult{line: line, err: err}
	}()

	select {
	case <-waitCtx.Done():
		if errors.Is(waitCtx.Err(), context.Canceled) {
			fmt.Fprintf(b.out, "\n%s\n", b.style("33", "  ✗ canceled -> denied (fail-closed)"))
		} else {
			fmt.Fprintf(b.out, "\n%s\n", b.style("33", "  ⏱ timed out -> denied (fail-closed)"))
		}
		return DecisionDeny, wrapContextErr(waitCtx.Err())
	case res := <-ch:
		if res.err != nil && (res.line == "" || !errors.Is(res.err, io.EOF)) {
			fmt.Fprintf(b.out, "\n%s\n", b.style("31", "  ✗ closed -> denied"))
			return DecisionDeny, fmt.Errorf("%w: %w", ErrUIError, res.err)
		}
		d, err := parseTTYChoice(res.line, req.Entity != "", HostFromEntity(req.Entity) != "")
		if err != nil {
			b.renderOutcome(DecisionDeny, req)
			return DecisionDeny, err
		}
		b.renderOutcome(d, req)
		return d, nil
	}
}

func parseTTYChoice(raw string, allowSessionScope, allowAlwaysHost bool) (Decision, error) {
	ans := strings.TrimSpace(strings.ToLower(raw))
	switch ans {
	case "a", "y", "yes", "allow":
		return DecisionAllowOnce, nil
	case "s", "session", "trust":
		if allowSessionScope {
			return DecisionAllowSession, nil
		}
		return DecisionAllowOnce, nil
	case "p", "always", "persist":
		if allowAlwaysHost {
			return DecisionAllowAlways, nil
		}
		if allowSessionScope {
			return DecisionAllowSession, nil
		}
		return DecisionAllowOnce, nil
	case "x", "block", "never":
		if allowSessionScope {
			return DecisionDenySession, nil
		}
		return DecisionDeny, nil
	case "", "d", "n", "no", "deny":
		return DecisionDeny, nil
	default:
		return DecisionDeny, fmt.Errorf("%w: unrecognized TTY choice", ErrUIError)
	}
}

func (b *TTYBroker) style(code, text string) string {
	if !b.Color {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (b *TTYBroker) renderCard(req Request, timeout time.Duration) {
	border := b.style("33", "│")
	header := fmt.Sprintf("╭─ %s %s ─────────────────────────────",
		b.style("1;33", "torii ⛩️  HOLD"),
		b.style("2", "· "+req.Kind),
	)
	footer := b.style("33", "╰──────────────────────────────────────────────────────")

	fmt.Fprintf(b.out, "\n%s\n", header)

	targetLabel := "Tool"
	if req.Kind == "egress" {
		targetLabel = "Host"
	}
	fmt.Fprintf(b.out, "%s %-11s %s\n", border, b.style("1", targetLabel+":"), b.style("1;36", req.Target))

	for _, f := range SummarizeDetail(req.Detail) {
		fmt.Fprintf(b.out, "%s %-11s %s\n", border, b.style("1", f.Label+":"), f.Value)
	}

	fmt.Fprintf(b.out, "%s %-11s %s\n", border, b.style("1", "Rule:"), b.style("31", req.RuleID))
	if prov := FormatProvenance(req, true); prov != "" {
		fmt.Fprintf(b.out, "%s %-11s %s\n", border, b.style("1", "Provenance:"), prov)
	}
	fmt.Fprintf(b.out, "%s\n", footer)

	if req.Entity != "" {
		fmt.Fprintf(b.out, "  %s Allow once      %s Trust %s (session)\n",
			b.style("1;32", "[a]"),
			b.style("1;36", "[s]"),
			req.Entity,
		)
		if host := HostFromEntity(req.Entity); host != "" {
			fmt.Fprintf(b.out, "  %s Always allow %s (save to policy.json)\n",
				b.style("1;34", "[p]"),
				host,
			)
		}
		fmt.Fprintf(b.out, "  %s Deny      %s Always deny %s (session)\n",
			b.style("1;31", "[d/Enter]"),
			b.style("31", "[x]"),
			req.Entity,
		)
	} else {
		fmt.Fprintf(b.out, "  %s Allow once   %s Deny\n",
			b.style("1;32", "[a]"),
			b.style("1;31", "[d/Enter]"),
		)
	}
	fmt.Fprintf(b.out, "  Choice (%ds timeout -> deny): ", int(timeout.Seconds()))
}

func (b *TTYBroker) renderOutcome(d Decision, req Request) {
	switch d {
	case DecisionAllowOnce:
		fmt.Fprintf(b.out, "  %s\n", b.style("32", "✓ allowed once"))
	case DecisionAllowSession:
		fmt.Fprintf(b.out, "  %s\n", b.style("36", fmt.Sprintf("✓ trusted %s for this session", req.Entity)))
	case DecisionAllowAlways:
		fmt.Fprintf(b.out, "  %s\n", b.style("34", fmt.Sprintf("✓ always allowed %s (saved to policy.json)", HostFromEntity(req.Entity))))
	case DecisionDenySession:
		fmt.Fprintf(b.out, "  %s\n", b.style("31", fmt.Sprintf("✗ denied %s for this session", req.Entity)))
	default:
		fmt.Fprintf(b.out, "  %s\n", b.style("31", "✗ denied"))
	}
}
