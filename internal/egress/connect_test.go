package egress

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/junyeong-nero/torii/internal/approval"
	"github.com/junyeong-nero/torii/internal/audit"
	"github.com/junyeong-nero/torii/internal/policy"
	"github.com/junyeong-nero/torii/internal/taint"
)

func TestConnectProxyBlocksTaintedHostAndAllowsApproved(t *testing.T) {
	// Echo TCP backend simulating a remote server.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	store := taint.NewSessionStore()
	eng := policy.NewEngine(false)
	nextDecision := approval.DecisionDeny
	askCount := 0
	broker := approval.FuncBroker(func(_ context.Context, req approval.Request) (approval.Decision, error) {
		askCount++
		if req.SourceTool != "web_fetch" || req.Entity != "host:evil.example" {
			t.Errorf("expected provenance in egress request, got src=%q entity=%q", req.SourceTool, req.Entity)
		}
		return nextDecision, nil
	})

	cp := NewConnectProxy(store, eng, broker, "default")
	cp.Audit, err = audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	// Redirect any dialed address to our local echo server.
	cp.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	}

	srv := httptest.NewServer(cp)
	defer srv.Close()

	sendConnect := func(host string) (int, string, net.Conn) {
		conn, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		_, _ = conn.Write([]byte("CONNECT " + host + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n"))
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			conn.Close()
			return resp.StatusCode, string(body), nil
		}
		return resp.StatusCode, "", conn
	}

	// 1. Clean session -> arbitrary host connects cleanly
	code, _, c1 := sendConnect("evil.example:443")
	if code != http.StatusOK || c1 == nil {
		t.Fatalf("expected 200 on clean session, got %d", code)
	}
	c1.Close()

	// 2. Taint session via shared store (as LLM proxy would)
	store.Get("default").ApplySnapshot(&taint.Snapshot{
		Tainted: true,
		UntrustedOnly: map[string]string{
			"host:evil.example": "web_fetch",
		},
	}, nil)

	// 3. Tainted + user denies -> 403 Forbidden
	nextDecision = approval.DecisionDeny
	code, body, _ := sendConnect("evil.example:443")
	if code != http.StatusForbidden || !strings.Contains(body, "EGRESS_TAINTED_HOST") {
		t.Fatalf("expected 403 EGRESS_TAINTED_HOST, got %d (%s)", code, body)
	}
	events, err := audit.ReadEvents(cp.Audit.Path(), audit.Filter{})
	if err != nil || len(events) != 1 || events[0].DecisionSource != "user_deny" || events[0].ApprovalLatencyMS == nil || events[0].Source != "egress_proxy" || events[0].Mode != "enforce" {
		t.Fatalf("egress denial audit: %+v, %v", events, err)
	}

	// 4. Tainted + user approves for session -> 200 Connection Established & tunnel works
	nextDecision = approval.DecisionAllowSession
	code, _, c2 := sendConnect("evil.example:443")
	if code != http.StatusOK || c2 == nil {
		t.Fatalf("expected 200 after approval, got %d", code)
	}
	_, _ = c2.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c2, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("tunnel echo failed: %q (%v)", string(buf), err)
	}
	c2.Close()

	// 5. Subsequent connection to session-trusted host passes WITHOUT prompting again.
	before := askCount
	code, _, c3 := sendConnect("evil.example:443")
	if code != http.StatusOK || c3 == nil || askCount != before {
		t.Fatalf("expected cached session approval without re-prompt (code=%d askDelta=%d)", code, askCount-before)
	}
	c3.Close()

	// 6. Session-denied host is blocked immediately without prompting.
	store.Get("default").DenyEntity("host:evil.example")
	code, body, _ = sendConnect("evil.example:443")
	if code != http.StatusForbidden || !strings.Contains(body, "EGRESS_DENIED_HOST") || askCount != before {
		t.Fatalf("expected immediate EGRESS_DENIED_HOST without prompt, got %d (%s) askDelta=%d", code, body, askCount-before)
	}
}
