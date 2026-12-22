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
		wantSess string
	}{
		{"allow once", "host:httpbin.org", "button returned:Allow Once, gave up:false\n", nil, DecisionAllowOnce, "1"},
		{"trust session", "host:httpbin.org", "button returned:Trust Session, gave up:false\n", nil, DecisionAllowSession, "1"},
		{"trust session ignored without entity", "", "button returned:Trust Session, gave up:false\n", nil, DecisionDeny, "0"},
		{"user canceled", "host:httpbin.org", "User canceled. (-128)\n", errors.New("exit 1"), DecisionDeny, "1"},
		{"gave up timeout", "host:httpbin.org", "button returned:, gave up:true\n", nil, DecisionDeny, "1"},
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
			if len(capturedArgs) != 7 || capturedArgs[2] != "--" || capturedArgs[6] != tc.wantSess {
				t.Fatalf("unexpected osascript args: %#v", capturedArgs)
			}
		})
	}
}
