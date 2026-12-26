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
	Store     *taint.SessionStore
	Policy    *policy.Engine
	Broker    approval.Broker
	Audit     *audit.Logger
	Status    *status.Tracker
	Notify    func(level, message string)
	SessionID string
	Logger    *log.Logger
	Verbose   bool
	Dial      func(ctx context.Context, network, addr string) (net.Conn, error)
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

func (p *ConnectProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sid := r.Header.Get("X-Torii-Session")
	if sid == "" {
		sid = p.SessionID
	}
	sess := p.Store.Get(sid)

	target := r.Host
	if target == "" && r.URL != nil {
		target = r.URL.Host
	}
	if target == "" {
		http.Error(w, "[torii] missing target host", http.StatusBadRequest)
		return
	}

	decision := p.Policy.EvalEgress(sess, target)
	switch decision.Action {
	case policy.ActionBlock, policy.ActionAsk:
		if p.Policy.LearnMode {
			if p.Verbose {
				p.Logger.Printf("[torii learn] egress would_block %s (%s): %s", target, decision.RuleID, decision.Reason)
			}
			p.Audit.Record(audit.Event{
				SessionID:  sid,
				Kind:       "egress",
				Action:     "would_block",
				RuleID:     decision.RuleID,
				Target:     target,
				Entity:     decision.Entity,
				SourceTool: decision.SourceTool,
				Reason:     decision.Reason,
			})
			p.Status.RecordEgress(target, "would_block", decision.RuleID)
			if r.Method == http.MethodConnect {
				p.handleConnect(w, r, target)
				return
			}
			p.handlePlainHTTP(w, r)
			return
		}
		if decision.Action == policy.ActionBlock {
			p.Audit.Record(audit.Event{
				SessionID:  sid,
				Kind:       "egress",
				Action:     "block",
				RuleID:     decision.RuleID,
				Target:     target,
				Entity:     decision.Entity,
				SourceTool: decision.SourceTool,
				Reason:     decision.Reason,
			})
			p.reject(w, target, decision)
			return
		}
		choice, err := p.Broker.Approve(r.Context(), approval.Request{
			Kind:       "egress",
			Target:     target,
			RuleID:     decision.RuleID,
			Reason:     decision.Reason,
			Entity:     decision.Entity,
			SourceTool: decision.SourceTool,
		})
		if err != nil || !choice.Allowed() {
			action := "block"
			if choice == approval.DecisionDenySession {
				action = "deny_session"
				if decision.Entity != "" {
					sess.DenyEntity(decision.Entity)
				}
			}
			p.Audit.Record(audit.Event{
				SessionID:  sid,
				Kind:       "egress",
				Action:     action,
				RuleID:     decision.RuleID,
				Target:     target,
				Entity:     decision.Entity,
				SourceTool: decision.SourceTool,
				Reason:     decision.Reason,
			})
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
		p.Audit.Record(audit.Event{
			SessionID:  sid,
			Kind:       "egress",
			Action:     choice.String(),
			RuleID:     decision.RuleID,
			Target:     target,
			Entity:     decision.Entity,
			SourceTool: decision.SourceTool,
			Reason:     decision.Reason,
		})
	}

	if p.Verbose {
		p.Logger.Printf("[torii egress] ALLOW %s (%s)", target, decision.RuleID)
	}
	p.Status.RecordEgress(target, "allow", decision.RuleID)

	if r.Method == http.MethodConnect {
		p.handleConnect(w, r, target)
		return
	}
	p.handlePlainHTTP(w, r)
}

func (p *ConnectProxy) reject(w http.ResponseWriter, target string, d policy.Decision) {
	p.Logger.Printf("[torii egress] BLOCK %s (%s): %s", target, d.RuleID, d.Reason)
	p.Status.RecordEgress(target, "block", d.RuleID)
	p.notify("warning", fmt.Sprintf("⛩️ Blocked %s (%s)", target, d.RuleID))
	w.Header().Set("X-Torii-Blocked", "1")
	w.Header().Set("X-Torii-Rule", d.RuleID)
	http.Error(w, fmt.Sprintf("[torii] blocked outbound connection to %s (%s): %s", target, d.RuleID, d.Reason), http.StatusForbidden)
}

func (p *ConnectProxy) handleConnect(w http.ResponseWriter, r *http.Request, target string) {
	if !strings.Contains(target, ":") {
		target += ":443"
	}
	upstream, err := p.Dial(r.Context(), "tcp", target)
	if err != nil {
		http.Error(w, fmt.Sprintf("[torii] dial %s failed: %v", target, err), http.StatusBadGateway)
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

func (p *ConnectProxy) handlePlainHTTP(w http.ResponseWriter, r *http.Request) {
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	if outReq.URL.Scheme == "" {
		outReq.URL.Scheme = "http"
	}
	if outReq.URL.Host == "" {
		outReq.URL.Host = r.Host
	}
	transport := &http.Transport{DialContext: p.Dial}
	resp, err := transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, fmt.Sprintf("[torii] forward failed: %v", err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}
