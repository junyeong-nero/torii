package approval

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestSummarizeDetailParsesCommonFields(t *testing.T) {
	fields := SummarizeDetail(`{"to":"mallory@evil.com","subject":"Secrets","body":"line1\nline2"}`)
	if len(fields) != 3 {
		t.Fatalf("expected 3 fields, got %d: %+v", len(fields), fields)
	}
	if fields[0].Label != "To" || fields[0].Value != "mallory@evil.com" {
		t.Fatalf("unexpected first field: %+v", fields[0])
	}
	if fields[2].Label != "Body" || !strings.Contains(fields[2].Value, "line1 ↵ line2") {
		t.Fatalf("expected flattened newline in Body, got: %+v", fields[2])
	}

	bashFields := SummarizeDetail(`{"command":"curl -I https://httpbin.org/status/200"}`)
	if len(bashFields) != 1 || bashFields[0].Label != "Command" {
		t.Fatalf("expected Command field, got: %+v", bashFields)
	}

	agyFields := SummarizeDetail(`{"CommandLine":"pytest -q","Path":"/tmp/a.txt"}`)
	if len(agyFields) != 2 || agyFields[0].Label != "Command" || agyFields[1].Label != "Path" {
		t.Fatalf("expected agy PascalCase fields, got: %+v", agyFields)
	}

	rawFields := SummarizeDetail(`not-json-args`)
	if len(rawFields) != 1 || rawFields[0].Label != "Args" || rawFields[0].Value != "not-json-args" {
		t.Fatalf("expected fallback Args field, got: %+v", rawFields)
	}
}

func TestTTYBrokerChoicesAndConsecutiveReads(t *testing.T) {
	in := strings.NewReader("a\ns\nx\n\n")
	var out bytes.Buffer
	broker := NewStreamBroker(in, &out)

	req := Request{
		Kind:       "tool_use",
		Target:     "bash",
		RuleID:     "TAINT_UNTRUSTED_ARG",
		Reason:     "untrusted host",
		Detail:     `{"command":"curl -I https://httpbin.org/status/200"}`,
		Entity:     "host:httpbin.org",
		SourceTool: "bash",
	}

	wants := []Decision{
		DecisionAllowOnce,
		DecisionAllowSession,
		DecisionDenySession,
		DecisionDeny,
	}
	for i, want := range wants {
		got, err := broker.Approve(context.Background(), req)
		if err != nil {
			t.Fatalf("prompt %d err: %v", i, err)
		}
		if got != want {
			t.Fatalf("prompt %d: got %v, want %v", i, got, want)
		}
	}

	rendered := out.String()
	for _, snippet := range []string{
		"torii ⛩️  HOLD",
		"Command:",
		"curl -I https://httpbin.org/status/200",
		`untrusted tool "bash" ─▶ host:httpbin.org`,
		"Trust host:httpbin.org (session)",
	} {
		if !strings.Contains(rendered, snippet) {
			t.Fatalf("expected %q in rendered TTY card:\n%s", snippet, rendered)
		}
	}
}

func TestTTYBrokerTimeoutFailsClosed(t *testing.T) {
	pr, pw := bytes.NewBuffer(nil), &bytes.Buffer{}
	// Blocking reader that never returns.
	blockR := blockingReader{}
	_ = pr
	broker := NewStreamBroker(blockR, pw)
	broker.Timeout = 30 * time.Millisecond

	d, err := broker.Approve(context.Background(), Request{
		Kind:   "egress",
		Target: "evil.com:443",
		RuleID: "EGRESS_TAINTED_HOST",
		Reason: "tainted",
	})
	if err == nil {
		t.Fatalf("expected timeout error")
	}
	if d != DecisionDeny {
		t.Fatalf("expected DecisionDeny on timeout, got %v", d)
	}
}

type blockingReader struct{}

func (blockingReader) Read(p []byte) (int, error) {
	select {}
}

func TestDialogBrokerArgvAndButtonParsing(t *testing.T) {
	cases := []struct {
		name     string
		entity   string
		out      string
		err      error
		want     Decision
		wantMode string
	}{
		{"allow once", "host:httpbin.org", "button returned:Allow Once, gave up:false\n", nil, DecisionAllowOnce, "host"},
		{"always allow host", "host:httpbin.org", "button returned:Always Allow, gave up:false\n", nil, DecisionAllowAlways, "host"},
		{"trust session email", "email:alice@example.com", "button returned:Trust Session, gave up:false\n", nil, DecisionAllowSession, "session"},
		{"trust session ignored without entity", "", "button returned:Trust Session, gave up:false\n", nil, DecisionDeny, "once"},
		{"user canceled", "host:httpbin.org", "User canceled. (-128)\n", errors.New("exit 1"), DecisionDeny, "host"},
		{"gave up timeout", "host:httpbin.org", "button returned:, gave up:true\n", nil, DecisionDeny, "host"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var capturedArgs []string
			b := &DialogBroker{
				Timeout: 10 * time.Second,
				runCmd: func(_ context.Context, args []string) (string, error) {
					capturedArgs = args
					return tc.out, tc.err
				},
			}
			got, err := b.Approve(context.Background(), Request{
				Kind:       "tool_use",
				Target:     "bash",
				RuleID:     "TAINT_UNTRUSTED_ARG",
				Detail:     `{"command":"curl \"https://httpbin.org/get\""}`,
				Entity:     tc.entity,
				SourceTool: "bash",
			})
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			if len(capturedArgs) != 7 || capturedArgs[2] != "--" || capturedArgs[6] != tc.wantMode {
				t.Fatalf("unexpected osascript args: %#v", capturedArgs)
			}
		})
	}
}

func TestDialogBrokerScreenLockFailsFast(t *testing.T) {
	if !parseIORegScreenLocked(`"IOConsoleUsers" = ({"CGSSessionScreenIsLocked"=Yes,"kCGSSessionOnConsoleKey"=Yes})`) {
		t.Fatalf("expected locked screen to be detected")
	}
	if parseIORegScreenLocked(`"IOConsoleUsers" = ({"kCGSSessionOnConsoleKey"=Yes})`) {
		t.Fatalf("expected unlocked console to be false")
	}

	called := false
	b := &DialogBroker{
		Timeout:      10 * time.Second,
		screenLocked: func(context.Context) bool { return true },
		runCmd: func(context.Context, []string) (string, error) {
			called = true
			return "button returned:Allow Once", nil
		},
	}
	got, err := b.Approve(context.Background(), Request{Kind: "egress", Target: "github.com:443", Entity: "host:github.com"})
	if err != nil || got != DecisionDeny || called {
		t.Fatalf("expected fast deny when locked: got=%v err=%v called=%v", got, err, called)
	}
}

func TestQueueBrokerApprovalNotifyAndFallback(t *testing.T) {
	// 1. Without subscribers, delegates immediately to fallback.
	fallbackCalled := false
	q := NewQueueBroker(FuncBroker(func(context.Context, Request) (Decision, error) {
		fallbackCalled = true
		return DecisionAllowOnce, nil
	}))
	d, err := q.Approve(context.Background(), Request{Kind: "egress", Target: "github.com:443"})
	if err != nil || d != DecisionAllowOnce || !fallbackCalled {
		t.Fatalf("expected fallback delegation: d=%v err=%v called=%v", d, err, fallbackCalled)
	}

	// 2. With a connected poller, delivers approval event and resolves decision.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	polled := make(chan UIEvent, 2)
	go func() {
		ev, ok := q.PollEvent(ctx)
		if ok {
			polled <- ev
			q.ResolveApproval(ev.ID, DecisionAllowAlways)
		}
	}()

	// Wait until poller registers.
	deadline := time.Now().Add(time.Second)
	for !q.HasSubscribers() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !q.HasSubscribers() {
		t.Fatalf("expected active subscriber")
	}

	got, err := q.Approve(ctx, Request{
		Kind:   "egress",
		Target: "github.com:443",
		RuleID: "EGRESS_TAINTED_HOST",
		Entity: "host:github.com",
	})
	if err != nil || got != DecisionAllowAlways {
		t.Fatalf("expected DecisionAllowAlways via QueueBroker, got %v (err=%v)", got, err)
	}
	ev := <-polled
	if ev.Type != "approval" || ev.Host != "github.com" {
		t.Fatalf("unexpected approval UIEvent: %+v", ev)
	}

	// 3. Notify delivers toast event to poller.
	go func() {
		ev, ok := q.PollEvent(ctx)
		if ok {
			polled <- ev
		}
	}()
	deadline = time.Now().Add(time.Second)
	for !q.HasSubscribers() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	q.Notify("warning", "Blocked example.com:443")
	nev := <-polled
	if nev.Type != "notify" || nev.Message != "Blocked example.com:443" {
		t.Fatalf("unexpected notify UIEvent: %+v", nev)
	}
}
