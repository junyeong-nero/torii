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

func TestConnectProxySessionPinningUnknownSessionAndControlPlane(t *testing.T) {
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
			c.Close()
		}
	}()

	store := taint.NewSessionStore()
	eng := policy.NewEngine(true) // headless fail-closed
	eng.SetSelfPorts(8787, 8788)

	cp := NewConnectProxy(store, eng, approval.DenyAllBroker{}, "default")
	cp.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	}
	srv := httptest.NewServer(cp)
	defer srv.Close()

	sendConnectWithHeader := func(host, sessionHdr string) (int, string) {
		conn, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer conn.Close()
		raw := "CONNECT " + host + " HTTP/1.1\r\nHost: " + host + "\r\n"
		if sessionHdr != "" {
			raw += "X-Torii-Session: " + sessionHdr + "\r\n"
		}
		raw += "\r\n"
		_, _ = conn.Write([]byte(raw))
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, string(body)
		}
		return resp.StatusCode, ""
	}

	// 1. Control-plane self-ports are always blocked even on clean sessions; other loopback ports allowed.
	for _, selfTarget := range []string{"127.0.0.1:8787", "localhost:8788", "[::1]:8787"} {
		code, body := sendConnectWithHeader(selfTarget, "")
		if code != http.StatusForbidden || !strings.Contains(body, "TORII_CONTROL_PLANE") {
			t.Fatalf("expected 403 TORII_CONTROL_PLANE for %s, got %d (%s)", selfTarget, code, body)
		}
	}
	if code, body := sendConnectWithHeader("127.0.0.1:3000", ""); code != http.StatusOK {
		t.Fatalf("expected 200 for non-Torii loopback port 3000, got %d (%s)", code, body)
	}

	// 2. When AllowSessionOverride == false (single-agent wrapper), X-Torii-Session is ignored.
	store.Get("default").ApplySnapshot(&taint.Snapshot{Tainted: true}, nil)
	code, body := sendConnectWithHeader("evil.example:443", "forged-clean-session")
	if code != http.StatusForbidden || !strings.Contains(body, "EGRESS_TAINTED_HOST") {
		t.Fatalf("expected pinned wrapper to ignore X-Torii-Session and block, got %d (%s)", code, body)
	}
	if _, exists := store.Lookup("forged-clean-session"); exists {
		t.Fatalf("forged session must not be created in store")
	}

	// 3. When AllowSessionOverride == true (torii serve):
	cp.AllowSessionOverride = true
	// 3a. Known clean session in Store is allowed even while default is tainted.
	_ = store.Get("legit-clean")
	if code, body := sendConnectWithHeader("evil.example:443", "legit-clean"); code != http.StatusOK {
		t.Fatalf("expected known clean session allowed on torii serve, got %d (%s)", code, body)
	}
	// 3b. Unknown session ID while ANY session is tainted must NOT auto-create clean session and MUST block.
	code, body = sendConnectWithHeader("evil.example:443", "unknown-forged")
	if code != http.StatusForbidden || !strings.Contains(body, "EGRESS_TAINTED_HOST") {
		t.Fatalf("expected unknown session blocked while another session is tainted, got %d (%s)", code, body)
	}
	if _, exists := store.Lookup("unknown-forged"); exists {
		t.Fatalf("unknown egress session must not be inserted into Store")
	}

	// 3c. On a clean store (no tainted sessions), unknown session header still passes without polluting Store.
	cleanStore := taint.NewSessionStore()
	cp.Store = cleanStore
	if code, body := sendConnectWithHeader("example.com:443", "pre-llm-session"); code != http.StatusOK {
		t.Fatalf("expected clean store unknown session allowed, got %d (%s)", code, body)
	}
	if _, exists := cleanStore.Lookup("pre-llm-session"); exists {
		t.Fatalf("pre-llm unknown egress session must not pollute Store")
	}
}

func TestConnectProxyPlainHTTPHardening(t *testing.T) {
	var seenHost string
	var seenHeaders http.Header
	var dialedAddrs []string

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHost = r.Host
		seenHeaders = r.Header.Clone()
		w.Header().Set("X-Resp-Keep", "ok")
		w.Header().Set("X-Resp-Hop", "secret-resp-hop")
		w.Header().Set("Connection", "X-Resp-Hop, Keep-Alive")
		w.Header().Set("Keep-Alive", "timeout=5")
		w.Header().Set("Proxy-Authenticate", "Basic realm=proxy")
		w.Header().Set("X-Torii-Session", "should-not-leak")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "backend-ok")
	}))
	defer backend.Close()

	store := taint.NewSessionStore()
	eng := policy.NewEngine(true)
	eng.AddAllowHost("trusted.example")

	cp := NewConnectProxy(store, eng, approval.DenyAllBroker{}, "default")
	// Swap Dial after NewConnectProxy to verify shared transport dynamically calls p.Dial.
	cp.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialedAddrs = append(dialedAddrs, addr)
		var d net.Dialer
		return d.DialContext(ctx, "tcp", backend.Listener.Addr().String())
	}
	proxySrv := httptest.NewServer(cp)
	defer proxySrv.Close()

	sendRawProxyHTTP := func(rawReq string) (*http.Response, string) {
		t.Helper()
		conn, err := net.Dial("tcp", proxySrv.Listener.Addr().String())
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer conn.Close()
		if _, err := conn.Write([]byte(rawReq)); err != nil {
			t.Fatalf("write raw req: %v", err)
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}

	// 1. Plain HTTP forwarding strips Proxy-Authorization, Proxy-Connection, X-Torii-Session,
	// and hop-by-hop headers (including Connection-nominated headers) in both directions,
	// and aligns both Host and URL.Host to URL.Host.
	rawReq := "" +
		"GET http://target.example:8080/data HTTP/1.1\r\n" +
		"Host: decoy.example\r\n" +
		"Proxy-Authorization: Basic dXNlcjpwYXNz\r\n" +
		"Proxy-Connection: keep-alive\r\n" +
		"X-Torii-Session: leaked-session\r\n" +
		"Connection: X-Custom-Hop, Keep-Alive\r\n" +
		"X-Custom-Hop: secret-hop-val\r\n" +
		"Keep-Alive: timeout=10\r\n" +
		"TE: trailers\r\n" +
		"Upgrade: h2c\r\n" +
		"X-End-To-End: preserve-me\r\n" +
		"\r\n"
	resp1, body1 := sendRawProxyHTTP(rawReq)
	if resp1.StatusCode != http.StatusOK || body1 != "backend-ok" {
		t.Fatalf("plain HTTP 1 failed: %d %q", resp1.StatusCode, body1)
	}
	if seenHost != "target.example:8080" {
		t.Fatalf("expected Host aligned to URL.Host target.example:8080, got %q", seenHost)
	}
	if len(dialedAddrs) != 1 || dialedAddrs[0] != "target.example:8080" {
		t.Fatalf("expected dial target target.example:8080, got %v", dialedAddrs)
	}
	if seenHeaders.Get("X-End-To-End") != "preserve-me" {
		t.Fatalf("expected end-to-end header preserved, got %v", seenHeaders)
	}
	for _, stripped := range []string{
		"Proxy-Authorization", "Proxy-Connection", "X-Torii-Session",
		"X-Custom-Hop", "Keep-Alive", "Te", "Upgrade",
	} {
		if got := seenHeaders.Get(stripped); got != "" {
			t.Fatalf("expected request header %q stripped, got %q", stripped, got)
		}
	}
	if resp1.Header.Get("X-Resp-Keep") != "ok" {
		t.Fatalf("expected response end-to-end header preserved, got %v", resp1.Header)
	}
	for _, stripped := range []string{"X-Resp-Hop", "Keep-Alive", "Proxy-Authenticate", "X-Torii-Session"} {
		if got := resp1.Header.Get(stripped); got != "" {
			t.Fatalf("expected response header %q stripped, got %q", stripped, got)
		}
	}
	firstTransport := cp.transport
	if firstTransport == nil {
		t.Fatalf("expected shared transport initialized on ConnectProxy")
	}

	// 2. Second request reuses the exact same *http.Transport instance (no per-request leak).
	resp2, body2 := sendRawProxyHTTP("GET http://target.example:8080/second HTTP/1.1\r\nHost: target.example:8080\r\n\r\n")
	if resp2.StatusCode != http.StatusOK || body2 != "backend-ok" {
		t.Fatalf("plain HTTP 2 failed: %d %q", resp2.StatusCode, body2)
	}
	if cp.transport != firstTransport {
		t.Fatalf("expected ConnectProxy to reuse the same *http.Transport across requests")
	}

	// 3. Tainted session: Host vs URL.Host smuggling (URL.Host=evil.example, Host=trusted.example)
	// MUST evaluate policy on URL.Host (evil.example) and BLOCK with 403!
	store.Get("default").ApplySnapshot(&taint.Snapshot{
		Tainted:       true,
		UntrustedOnly: map[string]string{"host:evil.example": "read"},
	}, nil)
	smuggleReq := "" +
		"GET http://evil.example/steal HTTP/1.1\r\n" +
		"Host: trusted.example\r\n" +
		"\r\n"
	respSmug, bodySmug := sendRawProxyHTTP(smuggleReq)
	if respSmug.StatusCode != http.StatusForbidden || !strings.Contains(bodySmug, "EGRESS_TAINTED_HOST") {
		t.Fatalf("expected Host/URL.Host smuggling blocked with 403, got %d (%s)", respSmug.StatusCode, bodySmug)
	}
}

func TestEnsureConnectPortIPv6(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"example.com", "example.com:443"},
		{"example.com:8443", "example.com:8443"},
		{"example.com:", "example.com:443"},
		{"127.0.0.1", "127.0.0.1:443"},
		{"[::1]", "[::1]:443"},
		{"[::1]:8787", "[::1]:8787"},
		{"::1", "[::1]:443"},
	}
	for _, tc := range cases {
		if got := ensureConnectPort(tc.in); got != tc.want {
			t.Fatalf("ensureConnectPort(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// Live CONNECT with bracketed IPv6 literal without port -> dials "[::1]:443".
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			c.Close()
		}
	}()

	var dialed string
	cp := NewConnectProxy(taint.NewSessionStore(), policy.NewEngine(true), approval.DenyAllBroker{}, "default")
	cp.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = addr
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	}
	srv := httptest.NewServer(cp)
	defer srv.Close()

	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("CONNECT [::1] HTTP/1.1\r\nHost: [::1]\r\n\r\n"))
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if resp.StatusCode != http.StatusOK || dialed != "[::1]:443" {
		t.Fatalf("expected 200 and dialed [::1]:443, got status=%d dialed=%q", resp.StatusCode, dialed)
	}
}
