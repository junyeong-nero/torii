package approval

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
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
		// Sort keys deterministically with exact-lowercase keys prioritized ahead of
		// mixed-case variants so case-variant duplicate JSON keys never randomly hide a value.
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			li, lj := strings.ToLower(keys[i]), strings.ToLower(keys[j])
			if li != lj {
				return li < lj
			}
			iExact := keys[i] == li
			jExact := keys[j] == lj
			if iExact != jExact {
				return iExact
			}
			return keys[i] < keys[j]
		})

		lowerObj := make(map[string][]any, len(obj))
		for _, k := range keys {
			lk := strings.ToLower(k)
			lowerObj[lk] = append(lowerObj[lk], obj[k])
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
			vals, ok := lowerObj[p.key]
			if !ok {
				continue
			}
			for _, v := range vals {
				if v == nil {
					continue
				}
				s := formatAnyValue(v, 180)
				if s == "" {
					continue
				}
				fields = append(fields, DetailField{Label: p.label, Value: s})
				if len(fields) >= 4 {
					return fields
				}
			}
		}
		if len(fields) > 0 {
			return fields
		}
	}

	return []DetailField{{Label: "Args", Value: truncateSingleLine(raw, 180)}}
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

// truncateSingleLine sanitizes terminal control sequences and preserves both the
// head and tail of long strings so benign prefixes cannot hide malicious suffixes.
func truncateSingleLine(s string, maxRunes int) string {
	s = strings.TrimSpace(sanitizeTerminal(s, " ↵ "))
	runes := []rune(s)
	if maxRunes <= 0 || len(runes) <= maxRunes {
		return s
	}
	if maxRunes < 20 {
		return string(runes[:maxRunes-1]) + "…"
	}
	head := maxRunes / 2
	tail := maxRunes - head
	omitted := len(runes) - head - tail
	return fmt.Sprintf("%s … [%d truncated] … %s", string(runes[:head]), omitted, string(runes[len(runes)-tail:]))
}

// FormatProvenance returns a concise provenance line for cards and dialogs.
func FormatProvenance(req Request, unicodeArrow bool) string {
	arrow := "->"
	if unicodeArrow {
		arrow = "─▶"
	}
	src := SanitizeTerminal(req.SourceTool)
	ent := SanitizeTerminal(req.Entity)
	reason := SanitizeTerminal(req.Reason)
	if src != "" && ent != "" {
		return fmt.Sprintf("untrusted tool %q %s %s", src, arrow, ent)
	}
	if ent != "" {
		return fmt.Sprintf("%s (%s)", ent, reason)
	}
	return reason
}

type ttyLineResult struct {
	line string
	err  error
}

type ttyReadCommand struct {
	resetTTY bool
}

// TTYBroker prompts the developer interactively on a terminal with an ANSI card.
// A single owned reader goroutine services all reads so timed-out prompts never
// leak goroutines or race on bufio.Reader.
type TTYBroker struct {
	mu            sync.Mutex
	ttyFile       *os.File
	ownsTTY       bool
	reader        *bufio.Reader
	out           io.Writer
	Color         bool
	Timeout       time.Duration
	readerStarted bool
	inFlight      bool
	closed        bool
	readReq       chan ttyReadCommand
	readRes       chan ttyLineResult
	done          chan struct{}
}

// NewTTYBroker tries to open /dev/tty so prompts do not collide with redirected stdio;
// falls back to nil if no controlling TTY is available (caller should fail closed).
func NewTTYBroker() *TTYBroker {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil
	}
	var ttyFile *os.File
	if isTTYFile(f) {
		ttyFile = f
	}
	return &TTYBroker{
		ttyFile: ttyFile,
		ownsTTY: true,
		reader:  bufio.NewReader(f),
		out:     f,
		Color:   os.Getenv("NO_COLOR") == "",
		Timeout: DefaultTimeout,
	}
}

// NewStreamBroker creates an interactive broker backed by custom streams (for tests/demos).
func NewStreamBroker(in io.Reader, out io.Writer) *TTYBroker {
	var ttyFile *os.File
	if f, ok := in.(*os.File); ok && isTTYFile(f) {
		ttyFile = f
	}
	return &TTYBroker{
		ttyFile: ttyFile,
		reader:  bufio.NewReader(in),
		out:     out,
		Color:   false,
		Timeout: DefaultTimeout,
	}
}

// Close releases the underlying reader goroutine and /dev/tty file descriptor if owned.
func (b *TTYBroker) Close() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	b.closed = true
	if b.done != nil {
		close(b.done)
	}
	if b.ownsTTY && b.ttyFile != nil {
		return b.ttyFile.Close()
	}
	return nil
}

func (b *TTYBroker) startReaderLocked() {
	if b.readerStarted {
		return
	}
	b.readerStarted = true
	b.readReq = make(chan ttyReadCommand, 1)
	b.readRes = make(chan ttyLineResult, 1)
	b.done = make(chan struct{})

	reader := b.reader
	ttyFile := b.ttyFile
	reqCh := b.readReq
	resCh := b.readRes
	doneCh := b.done

	go func() {
		for {
			select {
			case <-doneCh:
				return
			case cmd := <-reqCh:
				if cmd.resetTTY && ttyFile != nil {
					reader.Reset(ttyFile)
				}
				line, err := reader.ReadString('\n')
				select {
				case resCh <- ttyLineResult{line: line, err: err}:
				case <-doneCh:
					return
				}
			}
		}
	}()
}

func (b *TTYBroker) Approve(ctx context.Context, req Request) (Decision, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed || b.reader == nil || b.out == nil {
		return DecisionDeny, ErrUnavailable
	}
	b.startReaderLocked()

	// Discard any late line that arrived after a previous timed-out or canceled prompt.
	if b.inFlight {
		select {
		case <-b.readRes:
			b.inFlight = false
		default:
		}
	}
	// Discard unread kernel TTY input before rendering the prompt so prior keystrokes
	// cannot accidentally approve a subsequent prompt.
	if b.ttyFile != nil {
		flushTTYInput(b.ttyFile)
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

	if !b.inFlight {
		b.inFlight = true
		b.readReq <- ttyReadCommand{resetTTY: b.ttyFile != nil}
	}

	select {
	case <-waitCtx.Done():
		if errors.Is(waitCtx.Err(), context.Canceled) {
			fmt.Fprintf(b.out, "\n%s\n", b.style("33", "  ✗ canceled -> denied (fail-closed)"))
		} else {
			fmt.Fprintf(b.out, "\n%s\n", b.style("33", "  ⏱ timed out -> denied (fail-closed)"))
		}
		return DecisionDeny, wrapContextErr(waitCtx.Err())
	case res := <-b.readRes:
		b.inFlight = false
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
	kind := SanitizeTerminal(req.Kind)
	target := SanitizeTerminal(req.Target)
	ruleID := SanitizeTerminal(req.RuleID)
	entity := SanitizeTerminal(req.Entity)
	host := SanitizeTerminal(HostFromEntity(req.Entity))

	border := b.style("33", "│")
	header := fmt.Sprintf("╭─ %s %s ─────────────────────────────",
		b.style("1;33", "torii ⛩️  HOLD"),
		b.style("2", "· "+kind),
	)
	footer := b.style("33", "╰──────────────────────────────────────────────────────")

	fmt.Fprintf(b.out, "\n%s\n", header)

	targetLabel := "Tool"
	if req.Kind == "egress" {
		targetLabel = "Host"
	}
	fmt.Fprintf(b.out, "%s %-11s %s\n", border, b.style("1", targetLabel+":"), b.style("1;36", target))

	for _, f := range SummarizeDetail(req.Detail) {
		fmt.Fprintf(b.out, "%s %-11s %s\n", border, b.style("1", SanitizeTerminal(f.Label)+":"), SanitizeTerminal(f.Value))
	}

	fmt.Fprintf(b.out, "%s %-11s %s\n", border, b.style("1", "Rule:"), b.style("31", ruleID))
	if prov := FormatProvenance(req, true); prov != "" {
		fmt.Fprintf(b.out, "%s %-11s %s\n", border, b.style("1", "Provenance:"), SanitizeTerminal(prov))
	}
	fmt.Fprintf(b.out, "%s\n", footer)

	if entity != "" {
		fmt.Fprintf(b.out, "  %s Allow once      %s Trust %s (session)\n",
			b.style("1;32", "[a]"),
			b.style("1;36", "[s]"),
			entity,
		)
		if host != "" {
			fmt.Fprintf(b.out, "  %s Always allow %s (save to policy.json)\n",
				b.style("1;34", "[p]"),
				host,
			)
		}
		fmt.Fprintf(b.out, "  %s Deny      %s Always deny %s (session)\n",
			b.style("1;31", "[d/Enter]"),
			b.style("31", "[x]"),
			entity,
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
	entity := SanitizeTerminal(req.Entity)
	host := SanitizeTerminal(HostFromEntity(req.Entity))
	switch d {
	case DecisionAllowOnce:
		fmt.Fprintf(b.out, "  %s\n", b.style("32", "✓ allowed once"))
	case DecisionAllowSession:
		fmt.Fprintf(b.out, "  %s\n", b.style("36", fmt.Sprintf("✓ trusted %s for this session", entity)))
	case DecisionAllowAlways:
		fmt.Fprintf(b.out, "  %s\n", b.style("34", fmt.Sprintf("✓ always allowed %s (saved to policy.json)", host)))
	case DecisionDenySession:
		fmt.Fprintf(b.out, "  %s\n", b.style("31", fmt.Sprintf("✗ denied %s for this session", entity)))
	default:
		fmt.Fprintf(b.out, "  %s\n", b.style("31", "✗ denied"))
	}
}
