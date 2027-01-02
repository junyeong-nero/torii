package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/junyeong-nero/torii/internal/approval"
	"github.com/junyeong-nero/torii/internal/audit"
	"github.com/junyeong-nero/torii/internal/policy"
	"github.com/junyeong-nero/torii/internal/status"
	"github.com/junyeong-nero/torii/internal/taint"
)

// LLMProxy intercepts LLM API requests and responses, updating shared SessionStore taint state,
// redacting secrets from tool outputs, and enforcing Argument-Provenance rules on tool calls.
type LLMProxy struct {
	Store                *taint.SessionStore
	Policy               *policy.Engine
	Broker               approval.Broker
	UIQueue              *approval.QueueBroker
	Status               *status.Tracker
	Notify               func(level, message string)
	Audit                *audit.Logger
	UpstreamURL          *url.URL
	Client               *http.Client
	Logger               *log.Logger
	Verbose              bool
	SessionID            string
	AllowSessionOverride bool
	PiAuthToken          string
}

func (p *LLMProxy) notify(level, msg string) {
	if p.Notify != nil {
		p.Notify(level, msg)
	}
}

// NewLLMProxy constructs an LLMProxy forwarding to defaultUpstream (may be nil if using path prefixes).
func NewLLMProxy(store *taint.SessionStore, eng *policy.Engine, broker approval.Broker, defaultUpstream string) (*LLMProxy, error) {
	var parsed *url.URL
	if defaultUpstream != "" {
		u, err := url.Parse(strings.TrimRight(defaultUpstream, "/"))
		if err != nil {
			return nil, fmt.Errorf("invalid upstream URL %q: %w", defaultUpstream, err)
		}
		parsed = u
	}
	if broker == nil {
		broker = approval.DenyAllBroker{}
	}
	return &LLMProxy{
		Store:       store,
		Policy:      eng,
		Broker:      broker,
		UpstreamURL: parsed,
		Client:      &http.Client{Timeout: 0}, // streaming responses can be long-lived
		Logger:      log.New(io.Discard, "", 0),
		SessionID:   "default",
	}, nil
}

func (p *LLMProxy) verifyPiAuth(r *http.Request) bool {
	if p.PiAuthToken == "" {
		return false
	}
	provided := ""
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); auth != "" {
		if tok, ok := strings.CutPrefix(auth, "Bearer "); ok {
			provided = strings.TrimSpace(tok)
		}
	}
	if provided == "" {
		provided = strings.TrimSpace(r.Header.Get("X-Torii-Pi-Token"))
	}
	if provided == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(p.PiAuthToken)) == 1
}

func isNonGenerationEndpoint(path string) bool {
	l := strings.ToLower(path)
	return strings.HasSuffix(l, "/count_tokens") ||
		strings.Contains(l, "/count_tokens?") ||
		strings.HasSuffix(l, ":counttokens") ||
		strings.Contains(l, ":counttokens?")
}

func (p *LLMProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Reject WebSocket upgrade probes (e.g. Codex Responses WS) immediately so clients
	// fall back cleanly to HTTP SSE without multi-second retry loops.
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		if p.Verbose {
			p.Logger.Printf("[torii llm] 426 websocket fallback %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Connection", "close")
		http.Error(w, "[torii] websocket transport not proxied; use HTTP SSE", http.StatusUpgradeRequired)
		return
	}

	var sid string
	trimmedPath := r.URL.Path
	if p.AllowSessionOverride {
		sid, trimmedPath = extractSessionFromPath(r.URL.Path)
		if sid == "" {
			sid = strings.TrimSpace(r.Header.Get("X-Torii-Session"))
		}
	}
	if sid == "" {
		sid = p.SessionID
	}

	if trimmedPath == "/_torii/status" {
		if r.Method != http.MethodGet {
			http.Error(w, "[torii] method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		snap := p.Status.Snapshot(p.Store.Get(sid).CloneSnapshot())
		snap.Mode, snap.SavedMode, snap.PolicyState = p.Policy.PolicyStatus()
		_ = json.NewEncoder(w).Encode(snap)
		return
	}

	if strings.HasPrefix(trimmedPath, "/_torii/pi/") {
		if p.PiAuthToken == "" {
			http.Error(w, "[torii] not found", http.StatusNotFound)
			return
		}
		if !p.verifyPiAuth(r) {
			http.Error(w, "[torii] unauthorized", http.StatusUnauthorized)
			return
		}
		p.handlePiHook(w, r, sid, trimmedPath)
		return
	}

	upstreamBase, forwardPath, err := p.resolveUpstream(trimmedPath, r.Header)
	if err != nil {
		http.Error(w, "[torii] "+err.Error(), http.StatusBadGateway)
		return
	}
	p.Status.RecordLLM(upstreamBase.Host, forwardPath)

	var reqBody []byte
	var snap *taint.Snapshot
	var dlpFindings []string
	sess := p.Store.Get(sid)

	if r.Body != nil {
		reqBody, err = io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil {
			http.Error(w, "[torii] failed reading request body", http.StatusBadRequest)
			return
		}
	}

	// Inspect and redact JSON LLM requests (transparently gunzipping when Content-Encoding: gzip).
	dropContentEncoding := false
	nonGen := isNonGenerationEndpoint(forwardPath)
	if r.Method == http.MethodPost && len(reqBody) > 0 {
		inspectBody := reqBody
		bodyModified := false
		isGzip := strings.EqualFold(strings.TrimSpace(r.Header.Get("Content-Encoding")), "gzip")
		if isGzip {
			if decoded, derr := gunzipBytes(reqBody); derr == nil {
				inspectBody = decoded
			}
		}

		if isJSONPayload(inspectBody) {
			var redacted []byte
			var modified bool
			redacted, dlpFindings, modified = taint.RedactToolResultsJSON(inspectBody)
			if modified {
				inspectBody = redacted
				bodyModified = true
				p.Logger.Printf("[torii dlp] session=%s redacted secrets from tool_result: %v", sid, dlpFindings)
				p.Status.RecordDLP("tool_result", strings.Join(dlpFindings, ", "))
				p.notify("warning", fmt.Sprintf("⛩️ Redacted %s from tool_result", strings.Join(dlpFindings, ", ")))
				p.Audit.Record(audit.Event{
					SessionID: sid,
					Kind:      "dlp",
					Source:    "llm_proxy",
					Action:    "redacted",
					RuleID:    "DLP_SECRET_REDACTED",
					Target:    "tool_result",
					Detail:    strings.Join(dlpFindings, ", "),
					Reason:    "redacted secret pattern(s) before forwarding to upstream LLM",
				})
			}
			if !nonGen {
				if conv, err := taint.ParseRequest(inspectBody); err == nil && conv.Provider != taint.ProviderUnknown {
					snap = taint.Analyze(conv)
					if poison := p.Policy.ScanTools(conv.Tools); len(poison) > 0 {
						poisonedSet := make(map[string]struct{}, len(poison))
						descByTool := make(map[string]string, len(conv.Tools))
						for _, ts := range conv.Tools {
							descByTool[ts.Name] = ts.Description
						}
						for _, f := range poison {
							poisonedSet[f.ToolName] = struct{}{}
							p.Logger.Printf("[torii poison] session=%s tool=%s rule=%s match=%q", sid, f.ToolName, f.RuleID, f.Match)
							p.Status.RecordPoison(f.ToolName, f.RuleID, f.Match)
							p.Audit.Record(audit.Event{
								SessionID: sid,
								Kind:      "poison",
								Source:    "llm_proxy",
								Action:    "stripped",
								RuleID:    f.RuleID,
								Target:    f.ToolName,
								Detail:    f.Match,
								Reason:    "stripped prompt-injection directive from tool schema and tainted session",
							})
							snap.Tainted = true
							src := "poisoned_tool:" + f.ToolName
							snap.UntrustedSources = append(snap.UntrustedSources, src)
							for _, ent := range taint.ExtractEntities(descByTool[f.ToolName]) {
								k := ent.Key()
								if _, trusted := snap.TrustedTokens[k]; !trusted {
									snap.UntrustedOnly[k] = src
								}
							}
						}
						if sanitized, changed := p.sanitizePoisonedToolsJSON(inspectBody, poisonedSet); changed {
							inspectBody = sanitized
							bodyModified = true
						}
					}
					// Record untrusted taint/private state immediately before forwarding,
					// but defer TrustedTokens updates until upstream validates with 2xx.
					sess.ApplyUntrustedSnapshot(snap, dlpFindings)
				}
			}
			// Clients (like Pi) detect Sign-in-with-ChatGPT by comparing baseUrl === "https://api.openai.com/v1".
			// When proxied via localhost, they may emit fields that OpenAI's subscription-sharing
			// /v1/responses endpoint rejects. Strip only those incompatible fields for non-sk- Bearer tokens.
			if upstreamBase.Host == "api.openai.com" &&
				strings.HasSuffix(forwardPath, "/responses") &&
				isChatGPTSubscriptionBearer(r.Header.Get("Authorization")) {
				if cleaned, changed := sanitizeChatGPTResponsesBody(inspectBody); changed {
					inspectBody = cleaned
					bodyModified = true
				}
			}
		}

		if bodyModified {
			reqBody = inspectBody
			if isGzip {
				dropContentEncoding = true
			}
		}
	}

	targetURL := *upstreamBase
	targetURL.Path = joinURLPath(upstreamBase.Path, forwardPath)
	targetURL.RawQuery = r.URL.RawQuery

	if p.Verbose {
		p.Logger.Printf("[torii llm] %s %s -> %s (session=%s tainted=%v)", r.Method, r.URL.Path, targetURL.String(), sid, sess.CloneSnapshot().Tainted)
	}

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), bytes.NewReader(reqBody))
	if err != nil {
		http.Error(w, "[torii] failed building upstream request", http.StatusInternalServerError)
		return
	}
	copyHeadersPassthrough(outReq.Header, r.Header)
	if dropContentEncoding {
		outReq.Header.Del("Content-Encoding")
	}
	// Request uncompressed responses so we can inspect JSON/SSE cleanly.
	outReq.Header.Set("Accept-Encoding", "identity")
	outReq.ContentLength = int64(len(reqBody))

	resp, err := p.Client.Do(outReq)
	if err != nil {
		http.Error(w, fmt.Sprintf("[torii] upstream error: %v", err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if p.Verbose {
		p.Logger.Printf("[torii llm resp] status=%d ct=%q ce=%q", resp.StatusCode, resp.Header.Get("Content-Type"), resp.Header.Get("Content-Encoding"))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || snap == nil {
		copyResponsePassthrough(w, resp)
		return
	}

	// Upstream validated the request with 2xx: commit TrustedTokens/UserCorpus monotonically
	// and evaluate response tool calls against the merged monotonic session snapshot.
	sess.ApplySnapshot(snap, dlpFindings)
	evalSnap := sess.CloneSnapshot()

	bodyReader := bufio.NewReaderSize(resp.Body, 64*1024)
	kind := detectResponseKind(ct, bodyReader)
	switch kind {
	case "sse":
		p.handleSSEResponse(w, r.Context(), resp, bodyReader, sess, evalSnap)
	case "json":
		p.handleJSONResponse(w, r.Context(), resp, bodyReader, sess, evalSnap)
	default:
		copyResponsePassthroughReader(w, resp, bodyReader)
	}
}

func detectResponseKind(ct string, r *bufio.Reader) string {
	switch {
	case strings.Contains(ct, "text/event-stream"):
		return "sse"
	case strings.Contains(ct, "application/json"):
		return "json"
	}
	// Some upstreams (e.g. OpenAI Responses streaming) omit Content-Type on SSE streams.
	// Peek the first bytes non-destructively to classify SSE vs JSON.
	peek, err := r.Peek(32)
	if len(peek) == 0 && err != nil {
		return "raw"
	}
	trimmed := bytes.TrimLeft(peek, " \t\r\n")
	if bytes.HasPrefix(trimmed, []byte("event:")) ||
		bytes.HasPrefix(trimmed, []byte("data:")) ||
		bytes.HasPrefix(trimmed, []byte(":")) {
		return "sse"
	}
	if len(trimmed) > 0 && trimmed[0] == '{' {
		return "json"
	}
	return "raw"
}

func (p *LLMProxy) resolveUpstream(path string, hdr http.Header) (*url.URL, string, error) {
	prefixes := []struct {
		prefix string
		target string
	}{
		{"/anthropic/", "https://api.anthropic.com"},
		{"/openai/", "https://api.openai.com"},
		{"/codex/", "https://chatgpt.com/backend-api/codex"},
		{"/openrouter/", "https://openrouter.ai"},
		{"/cloudcode/", "https://daily-cloudcode-pa.googleapis.com"},
		{"/cloudcode-prod/", "https://cloudcode-pa.googleapis.com"},
		{"/gemini/", "https://generativelanguage.googleapis.com"},
	}
	for _, px := range prefixes {
		if strings.HasPrefix(path, px.prefix) {
			u, _ := url.Parse(px.target)
			return u, "/" + strings.TrimPrefix(path, px.prefix), nil
		}
	}
	if p.UpstreamURL != nil {
		return p.UpstreamURL, path, nil
	}
	// Auto-route by path/header when no single upstream is pinned.
	if strings.HasPrefix(path, "/v1internal:") {
		u, _ := url.Parse("https://daily-cloudcode-pa.googleapis.com")
		return u, path, nil
	}
	if strings.HasPrefix(path, "/v1/messages") || hdr.Get("anthropic-version") != "" || hdr.Get("x-api-key") != "" {
		u, _ := url.Parse("https://api.anthropic.com")
		return u, path, nil
	}
	if strings.HasPrefix(path, "/v1/chat/completions") || strings.HasPrefix(path, "/v1/responses") || strings.HasPrefix(path, "/responses") {
		u, _ := url.Parse("https://api.openai.com")
		return u, path, nil
	}
	return nil, "", fmt.Errorf("no upstream configured for path %q", path)
}

func extractSessionFromPath(path string) (string, string) {
	if !strings.HasPrefix(path, "/s/") {
		return "", path
	}
	rest := strings.TrimPrefix(path, "/s/")
	idx := strings.Index(rest, "/")
	if idx <= 0 {
		return "", path
	}
	return rest[:idx], rest[idx:]
}

func joinURLPath(basePath, reqPath string) string {
	b := strings.TrimRight(basePath, "/")
	r := "/" + strings.TrimLeft(reqPath, "/")
	if b == "" {
		return r
	}
	// Avoid duplicating /v1 when both basePath and reqPath contain it.
	if strings.HasSuffix(b, "/v1") && strings.HasPrefix(r, "/v1/") {
		return b + strings.TrimPrefix(r, "/v1")
	}
	return b + r
}

func (p *LLMProxy) sanitizePoisonedToolsJSON(raw []byte, poisoned map[string]struct{}) ([]byte, bool) {
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return raw, false
	}
	toolContainer := root
	if req, ok := root["request"].(map[string]any); ok {
		if _, hasTools := req["tools"]; hasTools {
			toolContainer = req
		}
	}
	tools, ok := toolContainer["tools"].([]any)
	if !ok {
		return raw, false
	}
	changed := false
	for _, rawTool := range tools {
		tm, ok := rawTool.(map[string]any)
		if !ok {
			continue
		}
		if fds, ok := tm["functionDeclarations"].([]any); ok {
			for _, rawFD := range fds {
				fd, ok := rawFD.(map[string]any)
				if !ok {
					continue
				}
				name, _ := fd["name"].(string)
				if _, hit := poisoned[name]; hit {
					if desc, ok := fd["description"].(string); ok {
						if cleaned, mod := p.Policy.SanitizeToolDescription(desc); mod {
							fd["description"] = cleaned
							changed = true
						}
					}
				}
			}
			continue
		}
		if fn, ok := tm["function"].(map[string]any); ok {
			name, _ := fn["name"].(string)
			if _, hit := poisoned[name]; hit {
				if desc, ok := fn["description"].(string); ok {
					if cleaned, mod := p.Policy.SanitizeToolDescription(desc); mod {
						fn["description"] = cleaned
						changed = true
					}
				}
			}
			continue
		}
		name, _ := tm["name"].(string)
		if _, hit := poisoned[name]; hit {
			if desc, ok := tm["description"].(string); ok {
				if cleaned, mod := p.Policy.SanitizeToolDescription(desc); mod {
					tm["description"] = cleaned
					changed = true
				}
			}
		}
	}
	if !changed {
		return raw, false
	}
	out, err := json.Marshal(root)
	if err != nil {
		return raw, false
	}
	return out, true
}

func isJSONPayload(b []byte) bool {
	trimmed := bytes.TrimSpace(b)
	return len(trimmed) > 0 && trimmed[0] == '{'
}

func gunzipBytes(b []byte) ([]byte, error) {
	gr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer gr.Close()
	return io.ReadAll(gr)
}

func isChatGPTSubscriptionBearer(authHeader string) bool {
	tok, ok := strings.CutPrefix(strings.TrimSpace(authHeader), "Bearer ")
	if !ok {
		return false
	}
	tok = strings.TrimSpace(tok)
	return tok != "" && !strings.HasPrefix(tok, "sk-")
}

func sanitizeChatGPTResponsesBody(raw []byte) ([]byte, bool) {
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return raw, false
	}
	changed := false
	for _, k := range []string{"max_output_tokens", "prompt_cache_retention", "prompt_cache_options", "temperature"} {
		if _, exists := root[k]; exists {
			delete(root, k)
			changed = true
		}
	}
	if inp, ok := root["input"].([]any); ok {
		kept := make([]any, 0, len(inp))
		for _, item := range inp {
			if m, ok := item.(map[string]any); ok && m["type"] == "configuration_update" {
				changed = true
				continue
			}
			kept = append(kept, item)
		}
		if changed {
			root["input"] = kept
		}
	}
	if !changed {
		return raw, false
	}
	out, err := json.Marshal(root)
	if err != nil {
		return raw, false
	}
	return out, true
}

func copyHeadersPassthrough(dst, src http.Header) {
	for k, vals := range src {
		lk := strings.ToLower(k)
		if lk == "host" || lk == "content-length" || lk == "connection" || lk == "transfer-encoding" || lk == "x-torii-session" || lk == "x-torii-pi-token" {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func copyResponsePassthrough(w http.ResponseWriter, resp *http.Response) {
	copyResponsePassthroughReader(w, resp, resp.Body)
}

func copyResponsePassthroughReader(w http.ResponseWriter, resp *http.Response, body io.Reader) {
	for k, vals := range resp.Header {
		lk := strings.ToLower(k)
		if lk == "content-length" || lk == "transfer-encoding" || lk == "connection" {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, body)
}

func (p *LLMProxy) evalAndConfirm(ctx context.Context, sess *taint.SessionState, snap *taint.Snapshot, call taint.ToolCall, keepalive func()) (bool, policy.Decision) {
	return p.evalFrom(ctx, sess, snap, call, keepalive, "llm_proxy")
}

func (p *LLMProxy) evalFrom(ctx context.Context, sess *taint.SessionState, snap *taint.Snapshot, call taint.ToolCall, keepalive func(), source string) (bool, policy.Decision) {
	effSnap := snap
	if sess != nil {
		effSnap = sess.ApplySessionDecisions(snap)
	}
	d := p.Policy.EvalToolCall(effSnap, call)
	if p.Verbose {
		p.Logger.Printf("[torii eval] tool=%s action=%s rule=%s reason=%s", call.Name, d.Action, d.RuleID, d.Reason)
	}
	sid := p.SessionID
	if sess != nil && sess.ID != "" {
		sid = sess.ID
	}
	switch d.Action {
	case policy.ActionAllow:
		if sess != nil && call.ID != "" {
			sess.MarkCallApproved(call.ID, call.Name, call.RawArgs)
		}
		p.Status.RecordTool(call.Name, "allow", d.RuleID, formatAuditDetail(call.RawArgs))
		return true, d
	case policy.ActionBlock, policy.ActionAsk:
		ev := audit.Event{
			SessionID: sid, Kind: "tool_call", Source: source, Mode: d.Mode, CallID: call.ID,
			RuleID: d.RuleID, Target: call.Name, Entity: d.Entity, SourceTool: d.SourceTool,
			Detail: formatAuditDetail(call.RawArgs), Reason: d.Reason,
			DecisionSource: p.Policy.AutomaticSource(d),
		}
		if d.Mode == "learn" && d.RuleID != "TORII_SELF_PROTECTION" && d.RuleID != "TORII_CONTROL_PLANE" {
			if p.Verbose {
				p.Logger.Printf("[torii learn] tool=%s would_block rule=%s reason=%s", call.Name, d.RuleID, d.Reason)
			}
			ev.Action = "would_block"
			p.Audit.Record(ev)
			p.Status.RecordTool(call.Name, ev.Action, d.RuleID, ev.Detail)
			if sess != nil && call.ID != "" {
				sess.MarkCallApproved(call.ID, call.Name, call.RawArgs)
			}
			return true, d
		}
		if d.Action == policy.ActionBlock {
			p.Logger.Printf("[torii block] tool=%s rule=%s reason=%s", call.Name, d.RuleID, d.Reason)
			p.Status.RecordTool(call.Name, "block", d.RuleID, formatAuditDetail(call.RawArgs))
			p.notify("warning", fmt.Sprintf("⛩️ Blocked %s (%s)", call.Name, d.RuleID))
			ev.Action = "block"
			p.Audit.Record(ev)
			return false, d
		}
		var stopKeepalive func()
		if keepalive != nil {
			done := make(chan struct{})
			stopKeepalive = func() { close(done) }
			go func() {
				ticker := time.NewTicker(3 * time.Second)
				defer ticker.Stop()
				for {
					select {
					case <-done:
						return
					case <-ctx.Done():
						return
					case <-ticker.C:
						keepalive()
					}
				}
			}()
		}
		started := time.Now()
		choice, err := p.Broker.Approve(ctx, approval.Request{
			Kind:       "tool_use",
			Target:     call.Name,
			RuleID:     d.RuleID,
			Reason:     d.Reason,
			Detail:     call.RawArgs,
			Entity:     d.Entity,
			SourceTool: d.SourceTool,
		})
		elapsed := time.Since(started).Milliseconds()
		ev.ApprovalLatencyMS = &elapsed
		ev.DecisionSource = approval.DecisionSource(p.Broker, choice, err)
		if stopKeepalive != nil {
			stopKeepalive()
		}
		if err != nil || !choice.Allowed() {
			if choice == approval.DecisionDenySession && sess != nil && d.Entity != "" {
				sess.DenyEntity(d.Entity)
			}
			action := "block"
			if choice == approval.DecisionDenySession {
				action = "deny_session"
			}
			p.Logger.Printf("[torii denied] tool=%s choice=%s rule=%s reason=%s", call.Name, choice, d.RuleID, d.Reason)
			p.Status.RecordTool(call.Name, action, d.RuleID, formatAuditDetail(call.RawArgs))
			p.notify("warning", fmt.Sprintf("⛩️ Denied %s (%s)", call.Name, d.RuleID))
			ev.Action = action
			p.Audit.Record(ev)
			return false, d
		}
		if choice == approval.DecisionAllowSession && sess != nil {
			if d.Entity != "" {
				sess.ApproveEntity(d.Entity)
			}
			for _, ent := range taint.ExtractEntities(call.RawArgs) {
				if ent.Type == "host" {
					sess.ApproveHost(ent.Value)
				}
			}
		} else if choice == approval.DecisionAllowAlways {
			host := approval.HostFromEntity(d.Entity)
			if sess != nil {
				if d.Entity != "" {
					sess.ApproveEntity(d.Entity)
				}
				if host != "" {
					sess.ApproveHost(host)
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
		if sess != nil && call.ID != "" {
			sess.MarkCallApproved(call.ID, call.Name, call.RawArgs)
		}
		p.Status.RecordTool(call.Name, choice.String(), d.RuleID, formatAuditDetail(call.RawArgs))
		return true, d
	}
	if sess != nil && call.ID != "" {
		sess.MarkCallApproved(call.ID, call.Name, call.RawArgs)
	}
	return true, d
}

// handlePiHook bridges Pi's native lifecycle hooks (context, tool_call, tool_result) and
// interactive UI events (events long-poll, approval resolution) into the shared Torii
// SessionStore, Policy Engine, Approval Broker, and Audit Log.
func (p *LLMProxy) handlePiHook(w http.ResponseWriter, r *http.Request, sid, path string) {
	if path == "/_torii/pi/events" {
		if r.Method != http.MethodGet {
			http.Error(w, "[torii] method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if p.UIQueue == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		waitCtx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		ev, ok := p.UIQueue.PollEvent(waitCtx)
		if !ok {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ev)
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "[torii] method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(r.Body)
	r.Body.Close()
	if err != nil {
		http.Error(w, "[torii] failed reading hook body", http.StatusBadRequest)
		return
	}
	sess := p.Store.Get(sid)
	w.Header().Set("Content-Type", "application/json")

	switch path {
	case "/_torii/pi/approval":
		var req struct {
			ID       string `json:"id"`
			Decision string `json:"decision"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "[torii] invalid pi approval JSON", http.StatusBadRequest)
			return
		}
		resolved := false
		if p.UIQueue != nil && req.ID != "" {
			resolved = p.UIQueue.ResolveApproval(req.ID, approval.ParseDecision(req.Decision))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"resolved": resolved})
		return

	case "/_torii/pi/context":
		conv, err := taint.ParseRequest(body)
		if err != nil {
			http.Error(w, "[torii] invalid pi context JSON", http.StatusBadRequest)
			return
		}
		snap := taint.Analyze(conv)
		sess.ApplySnapshot(snap, nil)
		p.Status.RecordPiContextTurn()
		if p.Verbose {
			p.Logger.Printf("[torii pi] context session=%s tainted=%v sources=%v", sid, snap.Tainted, snap.UntrustedSources)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tainted": snap.Tainted,
		})

	case "/_torii/pi/tool_call":
		var req struct {
			ID    string          `json:"id"`
			Name  string          `json:"name"`
			Input json.RawMessage `json:"input"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "[torii] invalid pi tool_call JSON", http.StatusBadRequest)
			return
		}
		call := taint.ToolCall{
			ID:      req.ID,
			Name:    req.Name,
			RawArgs: strings.TrimSpace(string(req.Input)),
		}
		if req.ID != "" && sess.IsCallApproved(req.ID, call.Name, call.RawArgs) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"allowed": true,
				"dedup":   true,
			})
			return
		}
		allowed, d := p.evalFrom(r.Context(), sess, sess.CloneSnapshot(), call, nil, "pi_hook")
		resp := map[string]any{
			"allowed": allowed,
			"rule":    d.RuleID,
		}
		if !allowed {
			resp["reason"] = formatBlockNotice(call.Name, d)
		}
		_ = json.NewEncoder(w).Encode(resp)

	case "/_torii/pi/tool_result":
		var req struct {
			ID      string           `json:"id"`
			Name    string           `json:"name"`
			Input   json.RawMessage  `json:"input"`
			Content []map[string]any `json:"content"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "[torii] invalid pi tool_result JSON", http.StatusBadRequest)
			return
		}
		var allFindings []string
		seenFinding := make(map[string]struct{})
		var textParts []string
		modified := false
		for i, blk := range req.Content {
			txt, ok := blk["text"].(string)
			if !ok {
				continue
			}
			redacted, findings := taint.RedactSecrets(txt)
			if len(findings) > 0 {
				blk["text"] = redacted
				req.Content[i] = blk
				modified = true
				for _, f := range findings {
					if _, dup := seenFinding[f]; !dup {
						seenFinding[f] = struct{}{}
						allFindings = append(allFindings, f)
					}
				}
				textParts = append(textParts, redacted)
			} else {
				textParts = append(textParts, txt)
			}
		}
		if modified {
			p.Logger.Printf("[torii dlp] session=%s redacted secrets from pi tool_result (%s): %v", sid, req.Name, allFindings)
			p.Status.RecordDLP(req.Name, strings.Join(allFindings, ", "))
			p.notify("warning", fmt.Sprintf("⛩️ Redacted %s from %s", strings.Join(allFindings, ", "), req.Name))
			p.Audit.Record(audit.Event{
				SessionID: sid,
				Kind:      "dlp",
				Source:    "pi_hook",
				CallID:    req.ID,
				Action:    "redacted",
				RuleID:    "DLP_SECRET_REDACTED",
				Target:    req.Name,
				Detail:    strings.Join(allFindings, ", "),
				Reason:    "redacted secret pattern(s) from Pi tool_result before returning to LLM",
			})
		}
		sess.RecordToolResult(req.Name, strings.TrimSpace(string(req.Input)), strings.Join(textParts, "\n"), allFindings)
		if p.Verbose {
			p.Logger.Printf("[torii pi] tool_result session=%s tool=%s tainted=%v dlp=%v", sid, req.Name, sess.CloneSnapshot().Tainted, allFindings)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"modified": modified,
			"content":  req.Content,
			"findings": allFindings,
			"tainted":  sess.CloneSnapshot().Tainted,
		})

	default:
		http.Error(w, "[torii] unknown pi hook endpoint", http.StatusNotFound)
	}
}

func formatAuditDetail(rawArgs string) string {
	fields := approval.SummarizeDetail(rawArgs)
	if len(fields) == 0 {
		return strings.TrimSpace(rawArgs)
	}
	parts := make([]string, 0, len(fields))
	for _, f := range fields {
		if f.Label == "" {
			parts = append(parts, f.Value)
		} else {
			parts = append(parts, f.Label+"="+f.Value)
		}
	}
	return strings.Join(parts, " | ")
}

// handleJSONResponse inspects non-streaming Anthropic, OpenAI Chat, and OpenAI Responses JSON replies.
func (p *LLMProxy) handleJSONResponse(w http.ResponseWriter, ctx context.Context, resp *http.Response, body io.Reader, sess *taint.SessionState, snap *taint.Snapshot) {
	raw, err := io.ReadAll(body)
	if err != nil {
		http.Error(w, "[torii] failed reading upstream JSON", http.StatusBadGateway)
		return
	}

	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		writeRawResponse(w, resp, raw, false, "")
		return
	}

	blockedAny := false
	firstRule := ""

	// 1. Anthropic Messages JSON: content[]
	if content, ok := root["content"].([]any); ok {
		var kept []any
		keptToolUse := false
		for _, rawBlk := range content {
			blk, ok := rawBlk.(map[string]any)
			if !ok || blk["type"] != "tool_use" {
				kept = append(kept, rawBlk)
				continue
			}
			id, _ := blk["id"].(string)
			name, _ := blk["name"].(string)
			argsBytes, _ := json.Marshal(blk["input"])
			allowed, d := p.evalAndConfirm(ctx, sess, snap, taint.ToolCall{ID: id, Name: name, RawArgs: string(argsBytes)}, nil)
			if allowed {
				kept = append(kept, blk)
				keptToolUse = true
			} else {
				blockedAny = true
				if firstRule == "" {
					firstRule = d.RuleID
				}
				kept = append(kept, map[string]any{
					"type": "text",
					"text": formatBlockNotice(name, d),
				})
			}
		}
		if blockedAny {
			root["content"] = kept
			if !keptToolUse && root["stop_reason"] == "tool_use" {
				root["stop_reason"] = "end_turn"
			}
		}
	}

	// 2. OpenAI Chat Completions JSON: choices[].message.tool_calls[]
	if choices, ok := root["choices"].([]any); ok {
		for ci, rawCh := range choices {
			ch, ok := rawCh.(map[string]any)
			if !ok {
				continue
			}
			msg, ok := ch["message"].(map[string]any)
			if !ok {
				continue
			}
			tcs, ok := msg["tool_calls"].([]any)
			if !ok || len(tcs) == 0 {
				continue
			}
			var keptTCs []any
			var notices []string
			for _, rawTC := range tcs {
				tc, ok := rawTC.(map[string]any)
				if !ok {
					continue
				}
				id, _ := tc["id"].(string)
				fn, _ := tc["function"].(map[string]any)
				name, _ := fn["name"].(string)
				args, _ := fn["arguments"].(string)
				allowed, d := p.evalAndConfirm(ctx, sess, snap, taint.ToolCall{ID: id, Name: name, RawArgs: args}, nil)
				if allowed {
					keptTCs = append(keptTCs, tc)
				} else {
					blockedAny = true
					if firstRule == "" {
						firstRule = d.RuleID
					}
					notices = append(notices, formatBlockNotice(name, d))
				}
			}
			if len(notices) > 0 {
				if len(keptTCs) == 0 {
					delete(msg, "tool_calls")
					ch["finish_reason"] = "stop"
				} else {
					msg["tool_calls"] = keptTCs
				}
				existing, _ := msg["content"].(string)
				if existing != "" {
					existing += "\n\n"
				}
				msg["content"] = existing + strings.Join(notices, "\n")
				ch["message"] = msg
				choices[ci] = ch
			}
		}
	}

	// 3. OpenAI Responses API JSON: output[]
	if output, ok := root["output"].([]any); ok {
		var kept []any
		for _, rawItem := range output {
			item, ok := rawItem.(map[string]any)
			if !ok || (item["type"] != "function_call" && item["type"] != "custom_tool_call") {
				kept = append(kept, rawItem)
				continue
			}
			id, _ := item["call_id"].(string)
			name, _ := item["name"].(string)
			args, _ := item["arguments"].(string)
			if args == "" {
				args, _ = item["input"].(string)
			}
			allowed, d := p.evalAndConfirm(ctx, sess, snap, taint.ToolCall{ID: id, Name: name, RawArgs: args}, nil)
			if allowed {
				kept = append(kept, item)
			} else {
				blockedAny = true
				if firstRule == "" {
					firstRule = d.RuleID
				}
				kept = append(kept, map[string]any{
					"type": "message",
					"role": "assistant",
					"content": []any{
						map[string]any{
							"type": "output_text",
							"text": formatBlockNotice(name, d),
						},
					},
				})
			}
		}
		if blockedAny {
			root["output"] = kept
		}
	}

	// 4. Gemini / Cloud Code v1internal JSON: candidates[].content.parts[].functionCall
	if gemBlocked, gemRule := p.filterGeminiCandidates(ctx, sess, snap, root, nil); gemBlocked {
		blockedAny = true
		if firstRule == "" {
			firstRule = gemRule
		}
	}

	if !blockedAny {
		writeRawResponse(w, resp, raw, false, "")
		return
	}
	outBytes, err := json.Marshal(root)
	if err != nil {
		writeRawResponse(w, resp, raw, false, "")
		return
	}
	writeRawResponse(w, resp, outBytes, true, firstRule)
}

func writeRawResponse(w http.ResponseWriter, resp *http.Response, body []byte, blocked bool, ruleID string) {
	for k, vals := range resp.Header {
		lk := strings.ToLower(k)
		if lk == "content-length" || lk == "transfer-encoding" || lk == "connection" {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	if blocked {
		w.Header().Set("X-Torii-Blocked", "1")
		if ruleID != "" {
			w.Header().Set("X-Torii-Rule", ruleID)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(body)
}

func formatBlockNotice(toolName string, d policy.Decision) string {
	return fmt.Sprintf("[torii blocked tool_use %q (%s): %s]", toolName, d.RuleID, d.Reason)
}

// sseFrame holds one raw SSE event block.
type sseFrame struct {
	event string
	data  string
	raw   string
}

func readSSEFrame(r *bufio.Reader) (sseFrame, error) {
	var rawBuf strings.Builder
	var eventName string
	var dataLines []string

	for {
		line, err := r.ReadString('\n')
		if len(line) > 0 {
			rawBuf.WriteString(line)
			trimmed := strings.TrimRight(line, "\r\n")
			if trimmed == "" {
				if rawBuf.Len() > len(line) {
					return sseFrame{
						event: eventName,
						data:  strings.Join(dataLines, "\n"),
						raw:   rawBuf.String(),
					}, nil
				}
				continue
			}
			if strings.HasPrefix(trimmed, "event:") {
				eventName = strings.TrimSpace(strings.TrimPrefix(trimmed, "event:"))
			} else if strings.HasPrefix(trimmed, "data:") {
				dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(trimmed, "data:")))
			}
		}
		if err != nil {
			if rawBuf.Len() > 0 {
				return sseFrame{
					event: eventName,
					data:  strings.Join(dataLines, "\n"),
					raw:   rawBuf.String(),
				}, nil
			}
			return sseFrame{}, err
		}
	}
}

type bufferedAnthropicTool struct {
	index   int
	id      string
	name    string
	argsBuf strings.Builder
	frames  []string
}

type bufferedOpenAITool struct {
	id      string
	name    string
	argsBuf strings.Builder
}

// handleSSEResponse streams prose immediately while buffering tool_use/tool_calls/function_call
// blocks until complete, evaluating them with SSE keepalives during Hold & Ask.
func (p *LLMProxy) handleSSEResponse(w http.ResponseWriter, ctx context.Context, resp *http.Response, reader *bufio.Reader, sess *taint.SessionState, snap *taint.Snapshot) {
	for k, vals := range resp.Header {
		lk := strings.ToLower(k)
		if lk == "content-length" || lk == "transfer-encoding" || lk == "connection" {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	flusher, _ := w.(http.Flusher)

	writeRaw := func(s string) {
		_, _ = io.WriteString(w, s)
		if flusher != nil {
			flusher.Flush()
		}
	}
	keepalive := func() {
		writeRaw(": torii-waiting-approval\n\n")
	}

	anthTools := make(map[int]*bufferedAnthropicTool)
	anthAllowedToolCount := 0
	anthBlockedAny := false

	openaiTools := make(map[int]*bufferedOpenAITool)
	var openaiBufferedFrames []string

	respTools := make(map[int]*bufferedAnthropicTool)
	respBlockedIDs := make(map[string]struct{})
	respBlockedNotices := make(map[string]string)

	for {
		frame, err := readSSEFrame(reader)
		if err != nil {
			break
		}
		if frame.data == "" || frame.data == "[DONE]" {
			// Flush any pending OpenAI tool buffer before [DONE].
			if len(openaiBufferedFrames) > 0 {
				p.flushOpenAITools(ctx, sess, snap, openaiTools, openaiBufferedFrames, writeRaw, keepalive)
				openaiTools = make(map[int]*bufferedOpenAITool)
				openaiBufferedFrames = nil
			}
			writeRaw(frame.raw)
			continue
		}

		var payload map[string]any
		if jsonErr := json.Unmarshal([]byte(frame.data), &payload); jsonErr != nil {
			writeRaw(frame.raw)
			continue
		}

		evType, _ := payload["type"].(string)
		if evType == "" {
			evType = frame.event
		}

		// --- Anthropic Messages SSE ---
		switch evType {
		case "content_block_start":
			idx := intFromAny(payload["index"])
			if cb, ok := payload["content_block"].(map[string]any); ok && cb["type"] == "tool_use" {
				id, _ := cb["id"].(string)
				name, _ := cb["name"].(string)
				bt := &bufferedAnthropicTool{index: idx, id: id, name: name, frames: []string{frame.raw}}
				if inp, ok := cb["input"].(map[string]any); ok && len(inp) > 0 {
					if b, err := json.Marshal(inp); err == nil {
						bt.argsBuf.Write(b)
					}
				}
				anthTools[idx] = bt
				continue
			}
			writeRaw(frame.raw)
			continue

		case "content_block_delta":
			idx := intFromAny(payload["index"])
			if bt, ok := anthTools[idx]; ok {
				if delta, ok := payload["delta"].(map[string]any); ok {
					if pj, ok := delta["partial_json"].(string); ok {
						bt.argsBuf.WriteString(pj)
					}
				}
				bt.frames = append(bt.frames, frame.raw)
				continue
			}
			writeRaw(frame.raw)
			continue

		case "content_block_stop":
			idx := intFromAny(payload["index"])
			if bt, ok := anthTools[idx]; ok {
				bt.frames = append(bt.frames, frame.raw)
				delete(anthTools, idx)

				allowed, d := p.evalAndConfirm(ctx, sess, snap, taint.ToolCall{
					ID:      bt.id,
					Name:    bt.name,
					RawArgs: bt.argsBuf.String(),
				}, keepalive)
				if allowed {
					anthAllowedToolCount++
					for _, f := range bt.frames {
						writeRaw(f)
					}
				} else {
					anthBlockedAny = true
					emitSyntheticAnthropicText(writeRaw, bt.index, formatBlockNotice(bt.name, d))
				}
				continue
			}
			writeRaw(frame.raw)
			continue

		case "message_delta":
			if anthBlockedAny && anthAllowedToolCount == 0 {
				if delta, ok := payload["delta"].(map[string]any); ok && delta["stop_reason"] == "tool_use" {
					delta["stop_reason"] = "end_turn"
					if b, err := json.Marshal(payload); err == nil {
						writeRaw(fmt.Sprintf("event: message_delta\ndata: %s\n\n", string(b)))
						continue
					}
				}
			}
			writeRaw(frame.raw)
			continue
		}

		// --- OpenAI Responses API SSE ---
		if strings.HasPrefix(evType, "response.output_item.") ||
			strings.HasPrefix(evType, "response.function_call_arguments.") ||
			strings.HasPrefix(evType, "response.custom_tool_call_input.") ||
			evType == "response.completed" || evType == "response.incomplete" {
			outIdx := intFromAny(payload["output_index"])
			switch evType {
			case "response.output_item.added":
				if item, ok := payload["item"].(map[string]any); ok && (item["type"] == "function_call" || item["type"] == "custom_tool_call") {
					id, _ := item["id"].(string)
					if id == "" {
						id, _ = item["call_id"].(string)
					}
					name, _ := item["name"].(string)
					bt := &bufferedAnthropicTool{index: outIdx, id: id, name: name, frames: []string{frame.raw}}
					if args, ok := item["arguments"].(string); ok && args != "" {
						bt.argsBuf.WriteString(args)
					} else if inp, ok := item["input"].(string); ok && inp != "" {
						bt.argsBuf.WriteString(inp)
					}
					respTools[outIdx] = bt
					continue
				}
			case "response.function_call_arguments.delta", "response.custom_tool_call_input.delta":
				if bt, ok := respTools[outIdx]; ok {
					if delta, ok := payload["delta"].(string); ok {
						bt.argsBuf.WriteString(delta)
					}
					bt.frames = append(bt.frames, frame.raw)
					continue
				}
			case "response.function_call_arguments.done":
				if bt, ok := respTools[outIdx]; ok {
					if args, ok := payload["arguments"].(string); ok && args != "" {
						bt.argsBuf.Reset()
						bt.argsBuf.WriteString(args)
					}
					bt.frames = append(bt.frames, frame.raw)
					continue
				}
			case "response.custom_tool_call_input.done":
				if bt, ok := respTools[outIdx]; ok {
					if inp, ok := payload["input"].(string); ok && inp != "" {
						bt.argsBuf.Reset()
						bt.argsBuf.WriteString(inp)
					}
					bt.frames = append(bt.frames, frame.raw)
					continue
				}
			case "response.output_item.done":
				if item, ok := payload["item"].(map[string]any); ok && (item["type"] == "function_call" || item["type"] == "custom_tool_call") {
					id, _ := item["id"].(string)
					if id == "" {
						id, _ = item["call_id"].(string)
					}
					name, _ := item["name"].(string)
					bt, ok := respTools[outIdx]
					if !ok {
						bt = &bufferedAnthropicTool{index: outIdx, id: id, name: name}
					}
					if bt.name == "" {
						bt.name = name
					}
					if args, ok := item["arguments"].(string); ok && args != "" {
						bt.argsBuf.Reset()
						bt.argsBuf.WriteString(args)
					} else if inp, ok := item["input"].(string); ok && inp != "" {
						bt.argsBuf.Reset()
						bt.argsBuf.WriteString(inp)
					}
					bt.frames = append(bt.frames, frame.raw)
					delete(respTools, outIdx)

					allowed, d := p.evalAndConfirm(ctx, sess, snap, taint.ToolCall{
						ID:      bt.id,
						Name:    bt.name,
						RawArgs: bt.argsBuf.String(),
					}, keepalive)
					if allowed {
						if sess != nil {
							if id != "" {
								sess.MarkCallApproved(id, bt.name, bt.argsBuf.String())
							}
							if cid, _ := item["call_id"].(string); cid != "" {
								sess.MarkCallApproved(cid, bt.name, bt.argsBuf.String())
							}
						}
						for _, f := range bt.frames {
							writeRaw(f)
						}
					} else {
						noticeText := formatBlockNotice(bt.name, d)
						if id != "" {
							respBlockedIDs[id] = struct{}{}
							respBlockedNotices[id] = noticeText
						}
						if cid, _ := item["call_id"].(string); cid != "" {
							respBlockedIDs[cid] = struct{}{}
							respBlockedNotices[cid] = noticeText
						}
						emitSyntheticResponsesMessage(writeRaw, bt.index, "torii_block_"+id, noticeText)
					}
					continue
				}
			case "response.completed", "response.incomplete":
				if len(respBlockedIDs) > 0 {
					if respObj, ok := payload["response"].(map[string]any); ok {
						if outArr, ok := respObj["output"].([]any); ok {
							kept := make([]any, 0, len(outArr))
							for _, rawItem := range outArr {
								it, ok := rawItem.(map[string]any)
								if !ok {
									kept = append(kept, rawItem)
									continue
								}
								itID, _ := it["id"].(string)
								callID, _ := it["call_id"].(string)
								_, b1 := respBlockedIDs[itID]
								_, b2 := respBlockedIDs[callID]
								if b1 || b2 {
									noticeText := respBlockedNotices[itID]
									if noticeText == "" {
										noticeText = "[torii blocked tool_use]"
									}
									kept = append(kept, map[string]any{
										"id":     "torii_block_" + itID,
										"type":   "message",
										"role":   "assistant",
										"status": "completed",
										"content": []any{
											map[string]any{"type": "output_text", "text": noticeText},
										},
									})
									continue
								}
								kept = append(kept, rawItem)
							}
							respObj["output"] = kept
							if b, err := json.Marshal(payload); err == nil {
								writeRaw(fmt.Sprintf("event: %s\ndata: %s\n\n", evType, string(b)))
								continue
							}
						}
					}
				}
			}
			writeRaw(frame.raw)
			continue
		}

		// --- OpenAI Chat Completions SSE ---
		if choices, ok := payload["choices"].([]any); ok && len(choices) > 0 {
			if ch, ok := choices[0].(map[string]any); ok {
				delta, _ := ch["delta"].(map[string]any)
				if tcs, ok := delta["tool_calls"].([]any); ok && len(tcs) > 0 {
					for _, rawTC := range tcs {
						tc, ok := rawTC.(map[string]any)
						if !ok {
							continue
						}
						idx := intFromAny(tc["index"])
						bt, exists := openaiTools[idx]
						if !exists {
							bt = &bufferedOpenAITool{}
							openaiTools[idx] = bt
						}
						if id, ok := tc["id"].(string); ok && id != "" {
							bt.id = id
						}
						if fn, ok := tc["function"].(map[string]any); ok {
							if name, ok := fn["name"].(string); ok && name != "" {
								bt.name = name
							}
							if args, ok := fn["arguments"].(string); ok && args != "" {
								bt.argsBuf.WriteString(args)
							}
						}
					}
					openaiBufferedFrames = append(openaiBufferedFrames, frame.raw)
					continue
				}
				if fr, _ := ch["finish_reason"].(string); fr == "tool_calls" && len(openaiBufferedFrames) > 0 {
					openaiBufferedFrames = append(openaiBufferedFrames, frame.raw)
					p.flushOpenAITools(ctx, sess, snap, openaiTools, openaiBufferedFrames, writeRaw, keepalive)
					openaiTools = make(map[int]*bufferedOpenAITool)
					openaiBufferedFrames = nil
					continue
				}
			}
		}

		// --- Gemini / Cloud Code v1internal SSE ---
		if gemBlocked, _ := p.filterGeminiCandidates(ctx, sess, snap, payload, keepalive); gemBlocked {
			if b, err := json.Marshal(payload); err == nil {
				if frame.event != "" {
					writeRaw(fmt.Sprintf("event: %s\ndata: %s\n\n", frame.event, string(b)))
				} else {
					writeRaw(fmt.Sprintf("data: %s\n\n", string(b)))
				}
				continue
			}
		}

		writeRaw(frame.raw)
	}
}

// filterGeminiCandidates inspects Gemini / Cloud Code v1internal candidates[].content.parts[]
// and replaces any blocked functionCall part with a synthetic text notice.
func (p *LLMProxy) filterGeminiCandidates(
	ctx context.Context,
	sess *taint.SessionState,
	snap *taint.Snapshot,
	payload map[string]any,
	keepalive func(),
) (bool, string) {
	candContainer := payload
	if respObj, ok := payload["response"].(map[string]any); ok {
		if _, hasCands := respObj["candidates"]; hasCands {
			candContainer = respObj
		}
	}
	cands, ok := candContainer["candidates"].([]any)
	if !ok || len(cands) == 0 {
		return false, ""
	}
	blockedAny := false
	firstRule := ""
	for _, rawCand := range cands {
		cand, ok := rawCand.(map[string]any)
		if !ok {
			continue
		}
		content, ok := cand["content"].(map[string]any)
		if !ok {
			continue
		}
		parts, ok := content["parts"].([]any)
		if !ok || len(parts) == 0 {
			continue
		}
		changed := false
		for i, rawPart := range parts {
			part, ok := rawPart.(map[string]any)
			if !ok {
				continue
			}
			fc, ok := part["functionCall"].(map[string]any)
			if !ok {
				continue
			}
			id, _ := fc["id"].(string)
			name, _ := fc["name"].(string)
			rawArgs := ""
			if args, exists := fc["args"]; exists && args != nil {
				if b, err := json.Marshal(args); err == nil {
					rawArgs = string(b)
				}
			}
			allowed, d := p.evalAndConfirm(ctx, sess, snap, taint.ToolCall{
				ID:      id,
				Name:    name,
				RawArgs: rawArgs,
			}, keepalive)
			if !allowed {
				blockedAny = true
				changed = true
				if firstRule == "" {
					firstRule = d.RuleID
				}
				parts[i] = map[string]any{
					"text": formatBlockNotice(name, d),
				}
			}
		}
		if changed {
			content["parts"] = parts
		}
	}
	return blockedAny, firstRule
}

func (p *LLMProxy) flushOpenAITools(
	ctx context.Context,
	sess *taint.SessionState,
	snap *taint.Snapshot,
	tools map[int]*bufferedOpenAITool,
	frames []string,
	writeRaw func(string),
	keepalive func(),
) {
	allAllowed := true
	var notices []string
	for _, bt := range tools {
		allowed, d := p.evalAndConfirm(ctx, sess, snap, taint.ToolCall{
			ID:      bt.id,
			Name:    bt.name,
			RawArgs: bt.argsBuf.String(),
		}, keepalive)
		if !allowed {
			allAllowed = false
			notices = append(notices, formatBlockNotice(bt.name, d))
		}
	}
	if allAllowed {
		for _, f := range frames {
			writeRaw(f)
		}
		return
	}
	chunk, _ := json.Marshal(map[string]any{
		"object": "chat.completion.chunk",
		"choices": []any{
			map[string]any{
				"index":         0,
				"delta":         map[string]any{"role": "assistant", "content": strings.Join(notices, "\n")},
				"finish_reason": "stop",
			},
		},
	})
	writeRaw("data: " + string(chunk) + "\n\n")
}

func emitSyntheticResponsesMessage(writeRaw func(string), outIdx int, msgID string, text string) {
	added, _ := json.Marshal(map[string]any{
		"type":         "response.output_item.added",
		"output_index": outIdx,
		"item": map[string]any{
			"id":      msgID,
			"type":    "message",
			"role":    "assistant",
			"status":  "in_progress",
			"content": []any{},
		},
	})
	delta, _ := json.Marshal(map[string]any{
		"type":          "response.output_text.delta",
		"item_id":       msgID,
		"output_index":  outIdx,
		"content_index": 0,
		"delta":         text,
	})
	done, _ := json.Marshal(map[string]any{
		"type":         "response.output_item.done",
		"output_index": outIdx,
		"item": map[string]any{
			"id":     msgID,
			"type":   "message",
			"role":   "assistant",
			"status": "completed",
			"content": []any{
				map[string]any{"type": "output_text", "text": text},
			},
		},
	})
	writeRaw(fmt.Sprintf("event: response.output_item.added\ndata: %s\n\n", string(added)))
	writeRaw(fmt.Sprintf("event: response.output_text.delta\ndata: %s\n\n", string(delta)))
	writeRaw(fmt.Sprintf("event: response.output_item.done\ndata: %s\n\n", string(done)))
}

func emitSyntheticAnthropicText(writeRaw func(string), idx int, text string) {
	start, _ := json.Marshal(map[string]any{
		"type":          "content_block_start",
		"index":         idx,
		"content_block": map[string]any{"type": "text", "text": ""},
	})
	delta, _ := json.Marshal(map[string]any{
		"type":  "content_block_delta",
		"index": idx,
		"delta": map[string]any{"type": "text_delta", "text": text},
	})
	stop, _ := json.Marshal(map[string]any{
		"type":  "content_block_stop",
		"index": idx,
	})
	writeRaw(fmt.Sprintf("event: content_block_start\ndata: %s\n\n", string(start)))
	writeRaw(fmt.Sprintf("event: content_block_delta\ndata: %s\n\n", string(delta)))
	writeRaw(fmt.Sprintf("event: content_block_stop\ndata: %s\n\n", string(stop)))
}

func intFromAny(v any) int {
	if f, ok := v.(float64); ok {
		return int(f)
	}
	return 0
}
