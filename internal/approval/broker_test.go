package approval

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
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

	wants := []struct {
		decision Decision
		source   string
	}{
		{DecisionAllowOnce, SourceUserAllow},
		{DecisionAllowSession, SourceUserAllow},
		{DecisionDenySession, SourceUserDeny},
		{DecisionDeny, SourceUserDeny},
	}
	for i, want := range wants {
		got, err := broker.Approve(context.Background(), req)
		if err != nil {
			t.Fatalf("prompt %d err: %v", i, err)
		}
		if got != want.decision {
			t.Fatalf("prompt %d: got %v, want %v", i, got, want.decision)
		}
		if src := DecisionSource(broker, got, err); src != want.source {
			t.Fatalf("prompt %d: got source %q, want %q", i, src, want.source)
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
	if !errors.Is(err, ErrTimeout) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected ErrTimeout wrapping DeadlineExceeded, got %v", err)
	}
	if d != DecisionDeny {
		t.Fatalf("expected DecisionDeny on timeout, got %v", d)
	}
	if src := DecisionSource(broker, d, err); src != SourceTimeout {
		t.Fatalf("expected source %q, got %q", SourceTimeout, src)
	}
}

type blockingReader struct{}

func (blockingReader) Read(p []byte) (int, error) {
	select {}
}

type cancelBlockingReader struct {
	done <-chan struct{}
}

func (r cancelBlockingReader) Read(p []byte) (int, error) {
	<-r.done
	return 0, io.EOF
}

type errReader struct {
	data []byte
	err  error
}

func (r errReader) Read(p []byte) (int, error) {
	n := copy(p, r.data)
	return n, r.err
}

func TestTTYBrokerErrorsCancelAndUnknownInput(t *testing.T) {
	req := Request{
		Kind:   "tool_use",
		Target: "bash",
		RuleID: "TAINT_UNTRUSTED_ARG",
		Entity: "host:httpbin.org",
	}

	t.Run("eof reader error", func(t *testing.T) {
		var out bytes.Buffer
		broker := NewStreamBroker(strings.NewReader(""), &out)
		d, err := broker.Approve(context.Background(), req)
		if d != DecisionDeny || !errors.Is(err, ErrUIError) || !errors.Is(err, io.EOF) {
			t.Fatalf("expected fail-closed ErrUIError(EOF), got d=%v err=%v", d, err)
		}
		if src := DecisionSource(broker, d, err); src != SourceUIError {
			t.Fatalf("expected source %q, got %q", SourceUIError, src)
		}
	})

	t.Run("io reader error", func(t *testing.T) {
		readErr := errors.New("broken tty")
		var out bytes.Buffer
		broker := NewStreamBroker(errReader{err: readErr}, &out)
		d, err := broker.Approve(context.Background(), req)
		if d != DecisionDeny || !errors.Is(err, ErrUIError) || !errors.Is(err, readErr) {
			t.Fatalf("expected fail-closed ErrUIError(readErr), got d=%v err=%v", d, err)
		}
		if src := DecisionSource(broker, d, err); src != SourceUIError {
			t.Fatalf("expected source %q, got %q", SourceUIError, src)
		}
	})

	t.Run("context canceled", func(t *testing.T) {
		done := make(chan struct{})
		defer close(done)
		var out bytes.Buffer
		broker := NewStreamBroker(cancelBlockingReader{done: done}, &out)
		broker.Timeout = 5 * time.Second

		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(15 * time.Millisecond)
			cancel()
		}()

		d, err := broker.Approve(ctx, req)
		if d != DecisionDeny || !errors.Is(err, ErrCanceled) || !errors.Is(err, context.Canceled) {
			t.Fatalf("expected fail-closed ErrCanceled, got d=%v err=%v", d, err)
		}
		if src := DecisionSource(broker, d, err); src != SourceCanceled {
			t.Fatalf("expected source %q, got %q", SourceCanceled, src)
		}
	})

	t.Run("unknown input is not user deny", func(t *testing.T) {
		var out bytes.Buffer
		broker := NewStreamBroker(strings.NewReader("bogus\n"), &out)
		d, err := broker.Approve(context.Background(), req)
		if d != DecisionDeny || !errors.Is(err, ErrUIError) {
			t.Fatalf("expected fail-closed ErrUIError for unknown input, got d=%v err=%v", d, err)
		}
		if src := DecisionSource(broker, d, err); src != SourceUIError {
			t.Fatalf("expected source %q, got %q", SourceUIError, src)
		}
	})

	t.Run("explicit d denies as user_deny", func(t *testing.T) {
		var out bytes.Buffer
		broker := NewStreamBroker(strings.NewReader("d\n"), &out)
		d, err := broker.Approve(context.Background(), req)
		if d != DecisionDeny || err != nil {
			t.Fatalf("expected DecisionDeny without err, got d=%v err=%v", d, err)
		}
		if src := DecisionSource(broker, d, err); src != SourceUserDeny {
			t.Fatalf("expected source %q, got %q", SourceUserDeny, src)
		}
	})
}

func TestDialogBrokerArgvAndButtonParsing(t *testing.T) {
	cases := []struct {
		name       string
		entity     string
		out        string
		err        error
		want       Decision
		wantErr    error
		wantSource string
		wantMode   string
	}{
		{"allow once", "host:httpbin.org", "button returned:Allow Once, gave up:false\n", nil, DecisionAllowOnce, nil, SourceUserAllow, "host"},
		{"always allow host", "host:httpbin.org", "button returned:Always Allow, gave up:false\n", nil, DecisionAllowAlways, nil, SourceUserAllow, "host"},
		{"trust session email", "email:alice@example.com", "button returned:Trust Session, gave up:false\n", nil, DecisionAllowSession, nil, SourceUserAllow, "session"},
		{"trust session ignored without entity", "", "button returned:Trust Session, gave up:false\n", nil, DecisionDeny, ErrUIError, SourceUIError, "once"},
		{"explicit deny button", "host:httpbin.org", "button returned:Deny, gave up:false\n", nil, DecisionDeny, nil, SourceUserDeny, "host"},
		{"user canceled", "host:httpbin.org", "User canceled. (-128)\n", errors.New("exit 1"), DecisionDeny, ErrCanceled, SourceCanceled, "host"},
		{"localized user canceled", "host:httpbin.org", "execution error: (-128)\n", errors.New("exit 1"), DecisionDeny, ErrCanceled, SourceCanceled, "host"},
		{"gave up timeout", "host:httpbin.org", "button returned:, gave up:true\n", nil, DecisionDeny, ErrTimeout, SourceTimeout, "host"},
		{"osascript failure", "host:httpbin.org", "execution error: No user interaction allowed. (-1713)\n", errors.New("exit 1"), DecisionDeny, ErrUIError, SourceUIError, "host"},
		{"unrecognized output", "host:httpbin.org", "unexpected stdout\n", nil, DecisionDeny, ErrUIError, SourceUIError, "host"},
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
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("unexpected err: %v", err)
				}
			} else if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got err %v, want errors.Is(_, %v)", err, tc.wantErr)
			}
			if got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			if src := DecisionSource(b, got, err); src != tc.wantSource {
				t.Fatalf("got source %q, want %q", src, tc.wantSource)
			}
			if len(capturedArgs) != 7 || capturedArgs[2] != "--" || capturedArgs[6] != tc.wantMode {
				t.Fatalf("unexpected osascript args: %#v", capturedArgs)
			}
		})
	}
}

func TestDialogBrokerContextTimeoutAndCancel(t *testing.T) {
	req := Request{Kind: "egress", Target: "github.com:443", Entity: "host:github.com"}

	t.Run("context canceled", func(t *testing.T) {
		started := make(chan struct{})
		b := &DialogBroker{
			Timeout: 10 * time.Second,
			runCmd: func(ctx context.Context, _ []string) (string, error) {
				close(started)
				<-ctx.Done()
				return "", ctx.Err()
			},
		}
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			<-started
			cancel()
		}()
		got, err := b.Approve(ctx, req)
		if got != DecisionDeny || !errors.Is(err, ErrCanceled) || !errors.Is(err, context.Canceled) {
			t.Fatalf("expected fail-closed ErrCanceled, got d=%v err=%v", got, err)
		}
		if src := DecisionSource(b, got, err); src != SourceCanceled {
			t.Fatalf("expected source %q, got %q", SourceCanceled, src)
		}
	})

	t.Run("context timeout", func(t *testing.T) {
		b := &DialogBroker{
			Timeout: 10 * time.Second,
			runCmd: func(ctx context.Context, _ []string) (string, error) {
				<-ctx.Done()
				return "", ctx.Err()
			},
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		got, err := b.Approve(ctx, req)
		if got != DecisionDeny || !errors.Is(err, ErrTimeout) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected fail-closed ErrTimeout, got d=%v err=%v", got, err)
		}
		if src := DecisionSource(b, got, err); src != SourceTimeout {
			t.Fatalf("expected source %q, got %q", SourceTimeout, src)
		}
	})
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
	if !errors.Is(err, ErrScreenLocked) || got != DecisionDeny || called {
		t.Fatalf("expected fast deny with ErrScreenLocked when locked: got=%v err=%v called=%v", got, err, called)
	}
	if src := DecisionSource(b, got, err); src != SourceScreenLocked {
		t.Fatalf("expected source %q, got %q", SourceScreenLocked, src)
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

func TestParseDecisionAndAttribution(t *testing.T) {
	interactive := FuncBroker(func(context.Context, Request) (Decision, error) {
		return DecisionDeny, nil
	})

	cases := []struct {
		raw         string
		want        Decision
		wantAllowed bool
		wantString  string
		wantSource  string
	}{
		{"allow_once", DecisionAllowOnce, true, "allow_once", SourceUserAllow},
		{"allow_session", DecisionAllowSession, true, "allow_session", SourceUserAllow},
		{"allow_always", DecisionAllowAlways, true, "allow_always", SourceUserAllow},
		{"deny", DecisionDeny, false, "deny", SourceUserDeny},
		{"  DENY  ", DecisionDeny, false, "deny", SourceUserDeny},
		{"deny_session", DecisionDenySession, false, "deny_session", SourceUserDeny},
		{"timeout", DecisionTimeout, false, "timeout", SourceTimeout},
		{" TIMEOUT ", DecisionTimeout, false, "timeout", SourceTimeout},
		{"canceled", DecisionCanceled, false, "canceled", SourceCanceled},
		{"ui_error", DecisionUIError, false, "ui_error", SourceUIError},
		{"", DecisionUIError, false, "ui_error", SourceUIError},
		{"   ", DecisionUIError, false, "ui_error", SourceUIError},
		{"unknown", DecisionUIError, false, "ui_error", SourceUIError},
		{"allow", DecisionUIError, false, "ui_error", SourceUIError},
	}

	for _, tc := range cases {
		got := ParseDecision(tc.raw)
		if got != tc.want {
			t.Fatalf("ParseDecision(%q) = %v, want %v", tc.raw, got, tc.want)
		}
		if got.Allowed() != tc.wantAllowed {
			t.Fatalf("ParseDecision(%q).Allowed() = %v, want %v", tc.raw, got.Allowed(), tc.wantAllowed)
		}
		if got.String() != tc.wantString {
			t.Fatalf("ParseDecision(%q).String() = %q, want %q", tc.raw, got.String(), tc.wantString)
		}
		if src := DecisionSource(interactive, got, nil); src != tc.wantSource {
			t.Fatalf("DecisionSource(interactive, ParseDecision(%q), nil) = %q, want %q", tc.raw, src, tc.wantSource)
		}
	}
}

func TestDecisionSource(t *testing.T) {
	interactive := FuncBroker(func(context.Context, Request) (Decision, error) {
		return DecisionDeny, nil
	})
	var nilTTY *TTYBroker
	var nilDialog *DialogBroker
	var nilQueue *QueueBroker
	var nilFunc FuncBroker

	cases := []struct {
		name string
		b    Broker
		d    Decision
		err  error
		want string
	}{
		{"user allow once", interactive, DecisionAllowOnce, nil, SourceUserAllow},
		{"user allow session", interactive, DecisionAllowSession, nil, SourceUserAllow},
		{"user allow always", interactive, DecisionAllowAlways, nil, SourceUserAllow},
		{"user deny", interactive, DecisionDeny, nil, SourceUserDeny},
		{"user deny session", interactive, DecisionDenySession, nil, SourceUserDeny},
		{"deny all broker with err", DenyAllBroker{}, DecisionDeny, ErrUnavailable, SourceUnavailable},
		{"deny all broker nil err", DenyAllBroker{}, DecisionDeny, nil, SourceUnavailable},
		{"deny all pointer broker", &DenyAllBroker{}, DecisionDeny, nil, SourceUnavailable},
		{"nil broker deny", nil, DecisionDeny, nil, SourceUnavailable},
		{"typed nil tty broker", nilTTY, DecisionDeny, nil, SourceUnavailable},
		{"typed nil dialog broker", nilDialog, DecisionDeny, nil, SourceUnavailable},
		{"typed nil queue broker", nilQueue, DecisionDeny, nil, SourceUnavailable},
		{"typed nil func broker", nilFunc, DecisionDeny, nil, SourceUnavailable},
		{"screen locked sentinel", interactive, DecisionDeny, fmt.Errorf("dialog: %w", ErrScreenLocked), SourceScreenLocked},
		{"unavailable sentinel", interactive, DecisionDeny, fmt.Errorf("fallback: %w", ErrUnavailable), SourceUnavailable},
		{"timeout sentinel", interactive, DecisionDeny, fmt.Errorf("wait: %w", ErrTimeout), SourceTimeout},
		{"raw deadline exceeded", interactive, DecisionDeny, context.DeadlineExceeded, SourceTimeout},
		{"canceled sentinel", interactive, DecisionDeny, fmt.Errorf("wait: %w", ErrCanceled), SourceCanceled},
		{"raw context canceled", interactive, DecisionDeny, context.Canceled, SourceCanceled},
		{"ui error sentinel", interactive, DecisionDeny, fmt.Errorf("tty: %w", ErrUIError), SourceUIError},
		{"generic reader error", interactive, DecisionDeny, io.EOF, SourceUIError},
		{"error takes precedence over allow", interactive, DecisionAllowOnce, ErrTimeout, SourceTimeout},
		{"decision timeout without err", interactive, DecisionTimeout, nil, SourceTimeout},
		{"decision canceled without err", interactive, DecisionCanceled, nil, SourceCanceled},
		{"decision ui_error without err", interactive, DecisionUIError, nil, SourceUIError},
		{"invalid decision enum", interactive, Decision(99), nil, SourceUIError},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := DecisionSource(tc.b, tc.d, tc.err); got != tc.want {
				t.Fatalf("DecisionSource() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDenyAllBrokerUnavailable(t *testing.T) {
	b := DenyAllBroker{}
	d, err := b.Approve(context.Background(), Request{Kind: "egress", Target: "evil.com:443"})
	if d != DecisionDeny || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected DecisionDeny with ErrUnavailable, got d=%v err=%v", d, err)
	}
	if src := DecisionSource(b, d, err); src != SourceUnavailable {
		t.Fatalf("expected source %q, got %q", SourceUnavailable, src)
	}
}

func TestQueueBrokerAttributionAndErrors(t *testing.T) {
	req := Request{
		Kind:   "egress",
		Target: "github.com:443",
		RuleID: "EGRESS_TAINTED_HOST",
		Entity: "host:github.com",
	}

	t.Run("default DenyAllBroker fallback is unavailable", func(t *testing.T) {
		q := NewQueueBroker(nil)
		d, err := q.Approve(context.Background(), req)
		if d != DecisionDeny || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("expected fail-closed ErrUnavailable, got d=%v err=%v", d, err)
		}
		if src := DecisionSource(q, d, err); src != SourceUnavailable {
			t.Fatalf("expected source %q, got %q", SourceUnavailable, src)
		}
	})

	t.Run("zero-value QueueBroker fallback is unavailable", func(t *testing.T) {
		var q QueueBroker
		d, err := q.Approve(context.Background(), req)
		if d != DecisionDeny || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("expected fail-closed ErrUnavailable, got d=%v err=%v", d, err)
		}
		if src := DecisionSource(&q, d, err); src != SourceUnavailable {
			t.Fatalf("expected source %q, got %q", SourceUnavailable, src)
		}
	})

	t.Run("fallback preserves screen_locked", func(t *testing.T) {
		dlg := &DialogBroker{
			Timeout:      time.Second,
			screenLocked: func(context.Context) bool { return true },
		}
		q := NewQueueBroker(dlg)
		d, err := q.Approve(context.Background(), req)
		if d != DecisionDeny || !errors.Is(err, ErrScreenLocked) {
			t.Fatalf("expected ErrScreenLocked via fallback, got d=%v err=%v", d, err)
		}
		if src := DecisionSource(q, d, err); src != SourceScreenLocked {
			t.Fatalf("expected source %q, got %q", SourceScreenLocked, src)
		}
	})

	t.Run("queue timeout waiting for UI resolution", func(t *testing.T) {
		q := NewQueueBroker(DenyAllBroker{})
		q.Timeout = 30 * time.Millisecond

		pollCtx, pollCancel := context.WithCancel(context.Background())
		defer pollCancel()
		pollerDone := make(chan struct{})
		go func() {
			defer close(pollerDone)
			_, _ = q.PollEvent(pollCtx)
		}()

		deadline := time.Now().Add(time.Second)
		for !q.HasSubscribers() && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if !q.HasSubscribers() {
			t.Fatalf("expected active subscriber")
		}

		d, err := q.Approve(context.Background(), req)
		pollCancel()
		<-pollerDone

		if d != DecisionDeny || !errors.Is(err, ErrTimeout) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected fail-closed ErrTimeout, got d=%v err=%v", d, err)
		}
		if src := DecisionSource(q, d, err); src != SourceTimeout {
			t.Fatalf("expected source %q, got %q", SourceTimeout, src)
		}
	})

	t.Run("queue canceled while waiting for UI resolution", func(t *testing.T) {
		q := NewQueueBroker(DenyAllBroker{})
		q.Timeout = 5 * time.Second

		pollCtx, pollCancel := context.WithCancel(context.Background())
		defer pollCancel()
		gotEvent := make(chan struct{}, 1)
		pollerDone := make(chan struct{})
		go func() {
			defer close(pollerDone)
			if _, ok := q.PollEvent(pollCtx); ok {
				gotEvent <- struct{}{}
			}
		}()

		deadline := time.Now().Add(time.Second)
		for !q.HasSubscribers() && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if !q.HasSubscribers() {
			t.Fatalf("expected active subscriber")
		}

		approveCtx, approveCancel := context.WithCancel(context.Background())
		go func() {
			<-gotEvent
			approveCancel()
		}()

		d, err := q.Approve(approveCtx, req)
		pollCancel()
		<-pollerDone

		if d != DecisionDeny || !errors.Is(err, ErrCanceled) || !errors.Is(err, context.Canceled) {
			t.Fatalf("expected fail-closed ErrCanceled, got d=%v err=%v", d, err)
		}
		if src := DecisionSource(q, d, err); src != SourceCanceled {
			t.Fatalf("expected source %q, got %q", SourceCanceled, src)
		}
	})

	t.Run("explicit Pi decisions and unknown inputs through ParseDecision", func(t *testing.T) {
		cases := []struct {
			raw        string
			want       Decision
			wantErr    error
			wantSource string
		}{
			{"allow_once", DecisionAllowOnce, nil, SourceUserAllow},
			{"deny", DecisionDeny, nil, SourceUserDeny},
			{"deny_session", DecisionDenySession, nil, SourceUserDeny},
			{"timeout", DecisionDeny, ErrTimeout, SourceTimeout},
			{"canceled", DecisionDeny, ErrCanceled, SourceCanceled},
			{"ui_error", DecisionDeny, ErrUIError, SourceUIError},
			{"unknown", DecisionDeny, ErrUIError, SourceUIError},
			{"", DecisionDeny, ErrUIError, SourceUIError},
		}

		for _, tc := range cases {
			t.Run("raw="+tc.raw, func(t *testing.T) {
				q := NewQueueBroker(DenyAllBroker{})
				pollCtx, pollCancel := context.WithCancel(context.Background())
				defer pollCancel()
				pollerDone := make(chan struct{})
				go func() {
					defer close(pollerDone)
					if ev, ok := q.PollEvent(pollCtx); ok {
						q.ResolveApproval(ev.ID, ParseDecision(tc.raw))
					}
				}()

				deadline := time.Now().Add(time.Second)
				for !q.HasSubscribers() && time.Now().Before(deadline) {
					time.Sleep(5 * time.Millisecond)
				}
				if !q.HasSubscribers() {
					t.Fatalf("expected active subscriber")
				}

				d, err := q.Approve(context.Background(), req)
				pollCancel()
				<-pollerDone

				if d != tc.want {
					t.Fatalf("raw=%q: got decision %v, want %v", tc.raw, d, tc.want)
				}
				if tc.wantErr == nil {
					if err != nil {
						t.Fatalf("raw=%q: unexpected err %v", tc.raw, err)
					}
				} else if !errors.Is(err, tc.wantErr) {
					t.Fatalf("raw=%q: got err %v, want errors.Is(_, %v)", tc.raw, err, tc.wantErr)
				}
				if src := DecisionSource(q, d, err); src != tc.wantSource {
					t.Fatalf("raw=%q: got source %q, want %q", tc.raw, src, tc.wantSource)
				}
			})
		}
	})
}

func TestQueueBrokerRandomApprovalIDs(t *testing.T) {
	q := NewQueueBroker(DenyAllBroker{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ids := make(chan string, 3)
	go func() {
		for range 3 {
			ev, ok := q.PollEvent(ctx)
			if !ok {
				return
			}
			ids <- ev.ID
			q.ResolveApproval(ev.ID, DecisionAllowOnce)
		}
	}()

	seen := make(map[string]struct{})
	for i := range 3 {
		deadline := time.Now().Add(time.Second)
		for !q.HasSubscribers() && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		d, err := q.Approve(ctx, Request{Kind: "egress", Target: "example.com:443"})
		if err != nil || d != DecisionAllowOnce {
			t.Fatalf("approve %d: d=%v err=%v", i, d, err)
		}
		id := <-ids
		if !strings.HasPrefix(id, "appr-") || len(id) != len("appr-")+32 {
			t.Fatalf("expected appr-<32 hex chars>, got %q", id)
		}
		if id == fmt.Sprintf("appr-%d", i+1) {
			t.Fatalf("approval ID must not be sequential: %q", id)
		}
		if _, dup := seen[id]; dup {
			t.Fatalf("duplicate approval ID: %q", id)
		}
		seen[id] = struct{}{}
	}
}
