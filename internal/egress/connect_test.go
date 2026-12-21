package egress

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/junyeong-nero/torii/internal/approval"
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
	approveNext := false
	broker := approval.FuncBroker(func(_ context.Context, req approval.Request) (bool, error) {
		return approveNext, nil
	})

	cp := NewConnectProxy(store, eng, broker, "default")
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
	approveNext = false
	code, body, _ := sendConnect("evil.example:443")
	if code != http.StatusForbidden || !strings.Contains(body, "EGRESS_TAINTED_HOST") {
		t.Fatalf("expected 403 EGRESS_TAINTED_HOST, got %d (%s)", code, body)
	}

	// 4. Tainted + user approves -> 200 Connection Established & tunnel works
	approveNext = true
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
}
