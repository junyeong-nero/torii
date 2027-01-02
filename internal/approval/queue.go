package approval

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"sync"
	"sync/atomic"
	"time"
)

// UIEvent is delivered to an attached in-process agent UI (e.g. Pi's extension bridge)
// over a lightweight long-poll endpoint.
type UIEvent struct {
	Type       string        `json:"type"` // "approval" or "notify"
	ID         string        `json:"id,omitempty"`
	Level      string        `json:"level,omitempty"` // "info" | "warning" | "error"
	Message    string        `json:"message,omitempty"`
	Kind       string        `json:"kind,omitempty"`
	Target     string        `json:"target,omitempty"`
	RuleID     string        `json:"rule_id,omitempty"`
	Reason     string        `json:"reason,omitempty"`
	Entity     string        `json:"entity,omitempty"`
	Host       string        `json:"host,omitempty"`
	SourceTool string        `json:"source_tool,omitempty"`
	Detail     []DetailField `json:"detail,omitempty"`
	TimeoutSec int           `json:"timeout_sec,omitempty"`
}

// QueueBroker routes Hold & Ask approvals and toast notifications to a connected
// in-process agent UI (such as Pi's ctx.ui.select / ctx.ui.notify). When no UI
// poller is connected (e.g. headless print mode), Approve delegates immediately
// to Fallback.
type QueueBroker struct {
	Fallback Broker
	Timeout  time.Duration

	events        chan UIEvent
	activePollers atomic.Int32

	approveMu sync.Mutex
	mu        sync.Mutex
	waiters   map[string]chan Decision
}

// NewQueueBroker creates a QueueBroker backed by fallback when no UI subscriber is connected.
func NewQueueBroker(fallback Broker) *QueueBroker {
	if fallback == nil {
		fallback = DenyAllBroker{}
	}
	return &QueueBroker{
		Fallback: fallback,
		Timeout:  DefaultTimeout,
		events:   make(chan UIEvent, 64),
		waiters:  make(map[string]chan Decision),
	}
}

// HasSubscribers reports whether at least one UI client is currently polling events.
func (q *QueueBroker) HasSubscribers() bool {
	return q.activePollers.Load() > 0
}

// Notify enqueues a non-blocking toast notification for connected UI subscribers.
func (q *QueueBroker) Notify(level, message string) {
	if !q.HasSubscribers() {
		return
	}
	level = SanitizeTerminal(level)
	if level == "" {
		level = "warning"
	}
	ev := UIEvent{
		Type:    "notify",
		Level:   level,
		Message: SanitizeTerminal(message),
	}
	select {
	case q.events <- ev:
	default:
		// Drop oldest/overflow notice rather than blocking proxy traffic.
	}
}

// PollEvent waits for the next UIEvent or returns (zero, false) when ctx expires.
func (q *QueueBroker) PollEvent(ctx context.Context) (UIEvent, bool) {
	q.activePollers.Add(1)
	defer q.activePollers.Add(-1)

	select {
	case ev := <-q.events:
		return ev, true
	case <-ctx.Done():
		return UIEvent{}, false
	}
}

// ResolveApproval delivers the user's decision for a pending approval ID.
func (q *QueueBroker) ResolveApproval(id string, d Decision) bool {
	q.mu.Lock()
	ch, ok := q.waiters[id]
	if ok {
		delete(q.waiters, id)
	}
	q.mu.Unlock()
	if !ok {
		return false
	}
	select {
	case ch <- d:
	default:
	}
	return true
}

// Approve implements Broker. If a UI subscriber is polling, it sends an approval UIEvent
// and waits for ResolveApproval; otherwise it delegates immediately to Fallback.
func (q *QueueBroker) Approve(ctx context.Context, req Request) (Decision, error) {
	if !q.HasSubscribers() {
		if q.Fallback == nil {
			return DecisionDeny, ErrUnavailable
		}
		return q.Fallback.Approve(ctx, req)
	}

	// Serialize concurrent approval prompts so UI dialogs never race each other.
	q.approveMu.Lock()
	defer q.approveMu.Unlock()

	if !q.HasSubscribers() {
		if q.Fallback == nil {
			return DecisionDeny, ErrUnavailable
		}
		return q.Fallback.Approve(ctx, req)
	}

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = q.Timeout
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	secs := int(timeout.Seconds())
	if secs < 1 {
		secs = 1
	}

	id, err := newApprovalID()
	if err != nil {
		return DecisionDeny, ErrUIError
	}
	ch := make(chan Decision, 1)

	q.mu.Lock()
	if q.waiters == nil {
		q.waiters = make(map[string]chan Decision)
	}
	q.waiters[id] = ch
	q.mu.Unlock()

	defer func() {
		q.mu.Lock()
		delete(q.waiters, id)
		q.mu.Unlock()
	}()

	details := SummarizeDetail(req.Detail)
	for i := range details {
		details[i].Label = SanitizeTerminal(details[i].Label)
		details[i].Value = SanitizeTerminal(details[i].Value)
	}
	ev := UIEvent{
		Type:       "approval",
		ID:         id,
		Kind:       SanitizeTerminal(req.Kind),
		Target:     SanitizeTerminal(req.Target),
		RuleID:     SanitizeTerminal(req.RuleID),
		Reason:     SanitizeTerminal(req.Reason),
		Entity:     SanitizeTerminal(req.Entity),
		Host:       SanitizeTerminal(HostFromEntity(req.Entity)),
		SourceTool: SanitizeTerminal(req.SourceTool),
		Detail:     details,
		TimeoutSec: secs,
	}

	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	select {
	case q.events <- ev:
	case <-waitCtx.Done():
		return DecisionDeny, wrapContextErr(waitCtx.Err())
	}

	select {
	case d := <-ch:
		switch d {
		case DecisionAllowOnce, DecisionAllowSession, DecisionAllowAlways, DecisionDeny, DecisionDenySession:
			return d, nil
		case DecisionTimeout:
			return DecisionDeny, ErrTimeout
		case DecisionCanceled:
			return DecisionDeny, ErrCanceled
		case DecisionUIError:
			return DecisionDeny, ErrUIError
		default:
			return DecisionDeny, ErrUIError
		}
	case <-waitCtx.Done():
		return DecisionDeny, wrapContextErr(waitCtx.Err())
	}
}

func newApprovalID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "appr-" + hex.EncodeToString(b[:]), nil
}
