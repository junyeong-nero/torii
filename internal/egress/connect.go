package egress

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/junyeong-nero/torii/internal/approval"
	"github.com/junyeong-nero/torii/internal/audit"
	"github.com/junyeong-nero/torii/internal/policy"
	"github.com/junyeong-nero/torii/internal/status"
	"github.com/junyeong-nero/torii/internal/taint"
)

// ConnectProxy is a CA-free HTTP CONNECT domain egress proxy coupled to Torii's SessionStore.
type ConnectProxy struct {
	Store                *taint.SessionStore
	Policy               *policy.Engine
	Broker               approval.Broker
	Audit                *audit.Logger
	Status               *status.Tracker
	Notify               func(level, message string)
	SessionID            string
	AllowSessionOverride bool
	Logger               *log.Logger
	Verbose              bool
	Dial                 func(ctx context.Context, network, addr string) (net.Conn, error)

	transportOnce sync.Once
	transport     *http.Transport
}

func (p *ConnectProxy) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if p.Dial != nil {
		return p.Dial(ctx, network, addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

func (p *ConnectProxy) httpTransport() *http.Transport {
	p.transportOnce.Do(func() {
		p.transport = &http.Transport{
			DialContext:           p.dialContext,
			ForceAttemptHTTP2:     false,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			DisableCompression:    true,
		}
	})
	return p.transport
}

func (p *ConnectProxy) notify(level, msg string) {
	if p.Notify != nil {
		p.Notify(level, msg)
	}
}

// NewConnectProxy constructs a ConnectProxy sharing store, engine, and broker.
func NewConnectProxy(store *taint.SessionStore, eng *policy.Engine, broker approval.Broker, sessionID string) *ConnectProxy {
	if sessionID == "" {
		sessionID = "default"
	}
	if broker == nil {
		broker = approval.DenyAllBroker{}
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return &ConnectProxy{
		Store:     store,
		Policy:    eng,
		Broker:    broker,
		SessionID: sessionID,
		Logger:    log.New(io.Discard, "", 0),
		Dial:      dialer.DialContext,
	}
}

func (p *ConnectProxy) resolveSession(r *http.Request) (string, *taint.SessionState) {
	if !p.AllowSessionOverride {
		return p.SessionID, p.Store.Get(p.SessionID)
	}
	reqSID := strings.TrimSpace(r.Header.Get("X-Torii-Session"))
	if reqSID == "" || reqSID == p.SessionID {
		return p.SessionID, p.Store.Get(p.SessionID)
	}
	if sess, ok := p.Store.Lookup(reqSID); ok {
		return reqSID, sess
	}
	// Unknown session ID on multi-session egress: never auto-create a clean session in Store.
	// If any active session is tainted, fail safe by treating the unknown session as tainted.
	ephemeral := taint.NewSessionState()
	ephemeral.ID = reqSID
	if p.Store.AnyTainted() {
		ephemeral.ApplySnapshot(&taint.Snapshot{
			Tainted:          true,
			UntrustedSources: []string{"unknown_session"},
		}, nil)
	}
	return reqSID, ephemeral
}

func (p *ConnectProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sid, sess := p.resolveSession(r)

	target := ""
	if r.URL != nil {
		target = strings.TrimSpace(r.URL.Host)
	}
	if target == "" {
		target = strings.TrimSpace(r.Host)
	}
	if target == "" {
		http.Error(w, "[torii] missing target host", http.StatusBadRequest)
		return
	}

	decision := p.Policy.EvalEgress(sess, target)
	switch decision.Action {
	case policy.ActionBlock, policy.ActionAsk:
		ev := audit.Event{
			SessionID: sid, Kind: "egress", Source: "egress_proxy", Mode: decision.Mode,
			RuleID: decision.RuleID, Target: target, Entity: decision.Entity,
			SourceTool: decision.SourceTool, Reason: decision.Reason,
			DecisionSource: p.Policy.AutomaticSource(decision),
		}
		if decision.Mode == "learn" && decision.RuleID != "TORII_SELF_PROTECTION" && decision.RuleID != "TORII_CONTROL_PLANE" {
			if p.Verbose {
				p.Logger.Printf("[torii learn] egress would_block %s (%s): %s", target, decision.RuleID, decision.Reason)
			}
			ev.Action = "would_block"
			p.Audit.Record(ev)
			p.Status.RecordEgress(target, "would_block", decision.RuleID)
			if r.Method == http.MethodConnect {
				p.handleConnect(w, r, target)
				return
			}
			p.handlePlainHTTP(w, r, target)
			return
		}
		if decision.Action == policy.ActionBlock {
			ev.Action = "block"
			p.Audit.Record(ev)
			p.reject(w, target, decision)
			return
		}
		started := time.Now()
		choice, err := p.Broker.Approve(r.Context(), approval.Request{
			Kind:       "egress",
			Target:     target,
			RuleID:     decision.RuleID,
			Reason:     decision.Reason,
			Entity:     decision.Entity,
			SourceTool: decision.SourceTool,
		})
		elapsed := time.Since(started).Milliseconds()
		ev.ApprovalLatencyMS = &elapsed
		ev.DecisionSource = approval.DecisionSource(p.Broker, choice, err)
		if err != nil || !choice.Allowed() {
			action := "block"
			if choice == approval.DecisionDenySession {
				action = "deny_session"
				if decision.Entity != "" {
					sess.DenyEntity(decision.Entity)
				}
			}
			ev.Action = action
			p.Audit.Record(ev)
			p.reject(w, target, decision)
			return
		}
		if choice == approval.DecisionAllowSession {
			sess.ApproveHost(target)
		} else if choice == approval.DecisionAllowAlways {
			sess.ApproveHost(target)
			host := approval.HostFromEntity(decision.Entity)
			if host == "" {
				host = target
				if h, _, splitErr := net.SplitHostPort(target); splitErr == nil {
					host = h
				}
			}
			if host != "" {
				if _, saved, perr := p.Policy.PersistAllowHost(host); perr != nil {
					p.Logger.Printf("[torii policy] failed to save allow_hosts %q: %v", host, perr)
				} else if saved {
					p.notify("info", fmt.Sprintf("⛩️ Always allowed %s (saved to policy.json)", host))
				}
			}
		}
		ev.Action = choice.String()
		p.Audit.Record(ev)
	}

	if p.Verbose {
		p.Logger.Printf("[torii egress] ALLOW %s (%s)", target, decision.RuleID)
	}
	p.Status.RecordEgress(target, "allow", decision.RuleID)

	if r.Method == http.MethodConnect {
		p.handleConnect(w, r, target)
		return
	}
	p.handlePlainHTTP(w, r, target)
}

func (p *ConnectProxy) reject(w http.ResponseWriter, target string, d policy.Decision) {
	p.Logger.Printf("[torii egress] BLOCK %s (%s): %s", target, d.RuleID, d.Reason)
	p.Status.RecordEgress(target, "block", d.RuleID)
	p.notify("warning", fmt.Sprintf("⛩️ Blocked %s (%s)", target, d.RuleID))
	w.Header().Set("X-Torii-Blocked", "1")
	w.Header().Set("X-Torii-Rule", d.RuleID)
	http.Error(w, fmt.Sprintf("[torii] blocked outbound connection to %s (%s): %s", target, d.RuleID, d.Reason), http.StatusForbidden)
}

func ensureConnectPort(target string) string {
	if host, port, err := net.SplitHostPort(target); err == nil {
		if port == "" {
			return net.JoinHostPort(host, "443")
		}
		return net.JoinHostPort(host, port)
	}
	host := strings.TrimPrefix(strings.TrimSuffix(target, "]"), "[")
	return net.JoinHostPort(host, "443")
}

func (p *ConnectProxy) handleConnect(w http.ResponseWriter, r *http.Request, target string) {
	dialTarget := ensureConnectPort(target)
	upstream, err := p.dialContext(r.Context(), "tcp", dialTarget)
	if err != nil {
		http.Error(w, fmt.Sprintf("[torii] dial %s failed: %v", dialTarget, err), http.StatusBadGateway)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		upstream.Close()
		http.Error(w, "[torii] hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, buf, err := hj.Hijack()
	if err != nil {
		upstream.Close()
		return
	}

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		clientConn.Close()
		upstream.Close()
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if buf != nil && buf.Reader.Buffered() > 0 {
			_, _ = io.CopyN(upstream, buf, int64(buf.Reader.Buffered()))
		}
		_, _ = io.Copy(upstream, clientConn)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upstream)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
	clientConn.Close()
	upstream.Close()
}

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func stripHopByHopHeaders(h http.Header) {
	for _, connVal := range h.Values("Connection") {
		for _, field := range strings.Split(connVal, ",") {
			if name := strings.TrimSpace(field); name != "" {
				h.Del(name)
			}
		}
	}
	for _, k := range hopByHopHeaders {
		h.Del(k)
	}
	h.Del("X-Torii-Session")
}

func (p *ConnectProxy) handlePlainHTTP(w http.ResponseWriter, r *http.Request, target string) {
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	stripHopByHopHeaders(outReq.Header)
	if outReq.URL.Scheme == "" {
		outReq.URL.Scheme = "http"
	}
	outReq.URL.Host = target
	outReq.Host = target

	resp, err := p.httpTransport().RoundTrip(outReq)
	if err != nil {
		http.Error(w, fmt.Sprintf("[torii] forward failed: %v", err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	respHdr := resp.Header.Clone()
	stripHopByHopHeaders(respHdr)
	for k, vals := range respHdr {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}
