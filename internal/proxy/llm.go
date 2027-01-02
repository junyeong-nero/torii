package proxy

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/junyeong-nero/torii/internal/approval"
	"github.com/junyeong-nero/torii/internal/audit"
	"github.com/junyeong-nero/torii/internal/policy"
	"github.com/junyeong-nero/torii/internal/status"
	"github.com/junyeong-nero/torii/internal/taint"
)

const (
	maxLLMRequestBytes    = 32 << 20 // 32 MiB
	maxPiHookRequestBytes = 4 << 20  // 4 MiB
	maxDecompressedBytes  = 32 << 20 // 32 MiB
	maxJSONResponseBytes  = 32 << 20 // 32 MiB
)

var errBodyTooLarge = errors.New("body exceeds maximum allowed size")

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
		Client: &http.Client{
			Timeout: 0, // streaming responses can be long-lived
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		Logger:    log.New(io.Discard, "", 0),
		SessionID: "default",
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
		reqBody, err = readAllBounded(r.Body, maxLLMRequestBytes)
		r.Body.Close()
		if err != nil {
			if errors.Is(err, errBodyTooLarge) {
				http.Error(w, "[torii] request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "[torii] failed reading request body", http.StatusBadRequest)
			return
		}
	}

	// Validate and transparently decompress supported request Content-Encoding (gzip/deflate);
	// fail closed on unsupported or corrupt encodings instead of bypassing inspection.
	reqEncs := parseContentEncodings(r.Header)
	if len(reqEncs) > 0 {
		if len(reqEncs) > 1 || (reqEncs[0] != "gzip" && reqEncs[0] != "x-gzip" && reqEncs[0] != "deflate") {
			http.Error(w, fmt.Sprintf("[torii] unsupported request Content-Encoding %q", r.Header.Get("Content-Encoding")), http.StatusBadRequest)
			return
		}
	}

	// Inspect and redact JSON LLM requests (transparently decompressing gzip/deflate).
	dropContentEncoding := false
	nonGen := isNonGenerationEndpoint(forwardPath)
	if len(reqBody) > 0 {
		inspectBody := reqBody
		bodyModified := false
		wasCompressed := len(reqEncs) == 1
		if wasCompressed {
			var decoded []byte
			var derr error
			switch reqEncs[0] {
			case "gzip", "x-gzip":
				decoded, derr = gunzipBytes(reqBody, maxDecompressedBytes)
			case "deflate":
				decoded, derr = inflateBytes(reqBody, maxDecompressedBytes)
			}
			if derr != nil {
				if errors.Is(derr, errBodyTooLarge) {
					http.Error(w, "[torii] decompressed request body too large", http.StatusRequestEntityTooLarge)
					return
				}
				http.Error(w, fmt.Sprintf("[torii] invalid %s request body", reqEncs[0]), http.StatusBadRequest)
				return
			}
			inspectBody = decoded
		}

		if r.Method == http.MethodPost && isJSONPayload(inspectBody) {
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
						textsByTool := make(map[string][]string, len(conv.Tools))
						for _, ts := range conv.Tools {
							allTexts := make([]string, 0, 1+len(ts.SchemaTexts))
							if ts.Description != "" {
								allTexts = append(allTexts, ts.Description)
							}
							allTexts = append(allTexts, ts.SchemaTexts...)
							textsByTool[ts.Name] = allTexts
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
							for _, txt := range textsByTool[f.ToolName] {
								for _, ent := range taint.ExtractEntities(txt) {
									k := ent.Key()
									if _, trusted := snap.TrustedTokens[k]; !trusted {
										snap.UntrustedOnly[k] = src
									}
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
			if wasCompressed {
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
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || resp.StatusCode == http.StatusNoContent {
		copyResponsePassthrough(w, resp)
		return
	}

	var evalSnap *taint.Snapshot
	if snap != nil {
		// Upstream validated the request with 2xx: commit TrustedTokens/UserCorpus monotonically
		// and evaluate response tool calls against the merged monotonic session snapshot.
		sess.ApplySnapshot(snap, dlpFindings)
		evalSnap = sess.CloneSnapshot()
	} else {
		evalSnap = sess.CloneSnapshot()
	}

	inspectableCT := strings.Contains(ct, "json") || strings.Contains(ct, "text/event-stream") || ct == ""
	if snap == nil && !evalSnap.Tainted && !(resp.StatusCode == http.StatusOK && inspectableCT) {
		copyResponsePassthrough(w, resp)
		return
	}

	respBody, decompCloser, wasDecompressed, err := openUpstreamBody(resp, maxDecompressedBytes)
	if err != nil {
		http.Error(w, "[torii] "+err.Error(), http.StatusBadGateway)
		return
	}
	if decompCloser != nil {
		defer decompCloser.Close()
	}
	if wasDecompressed {
		resp.Header.Del("Content-Encoding")
		resp.Header.Del("Content-Length")
	}

	bodyReader := bufio.NewReaderSize(respBody, 64*1024)
	if wasDecompressed {
		if _, perr := bodyReader.Peek(1); perr != nil && !errors.Is(perr, io.EOF) {
			http.Error(w, fmt.Sprintf("[torii] failed decompressing upstream response: %v", perr), http.StatusBadGateway)
			return
		}
	}

	kind := detectResponseKind(ct, bodyReader)
	switch kind {
	case "sse":
		p.handleSSEResponse(w, r.Context(), resp, bodyReader, decompCloser, sess, evalSnap)
	case "json":
		p.handleJSONResponse(w, r.Context(), resp, bodyReader, decompCloser, sess, evalSnap)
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
	hadTrailingSlash := strings.HasSuffix(reqPath, "/")
	cleaned := path.Clean("/" + reqPath)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	if hadTrailingSlash && cleaned != "/" && !strings.HasSuffix(cleaned, "/") {
		cleaned += "/"
	}
	if b == "" {
		return cleaned
	}
	// Avoid duplicating /v1 when both basePath and reqPath contain it.
	if strings.HasSuffix(b, "/v1") && (cleaned == "/v1" || strings.HasPrefix(cleaned, "/v1/")) {
		suffix := strings.TrimPrefix(cleaned, "/v1")
		if suffix == "" {
			return b
		}
		return b + suffix
	}
	return b + cleaned
}

func (p *LLMProxy) sanitizeSchemaValue(v any) (any, bool) {
	switch x := v.(type) {
	case string:
		if cleaned, mod := p.Policy.SanitizeToolDescription(x); mod {
			return cleaned, true
		}
		return v, false
	case []any:
		changed := false
		for i, elem := range x {
			if nv, mod := p.sanitizeSchemaValue(elem); mod {
				x[i] = nv
				changed = true
			}
		}
		return x, changed
	case map[string]any:
		changed := false
		for k, val := range x {
			if nv, mod := p.sanitizeSchemaValue(val); mod {
				x[k] = nv
				changed = true
			}
		}
		return x, changed
	default:
		return v, false
	}
}

func (p *LLMProxy) sanitizeToolObject(obj map[string]any) bool {
	changed := false
	if desc, ok := obj["description"].(string); ok {
		if cleaned, mod := p.Policy.SanitizeToolDescription(desc); mod {
			obj["description"] = cleaned
			changed = true
		}
	}
	for _, field := range []string{"input_schema", "parameters", "parametersJsonSchema"} {
		if schema, ok := obj[field]; ok && schema != nil {
			if nv, mod := p.sanitizeSchemaValue(schema); mod {
				obj[field] = nv
				changed = true
			}
		}
	}
	return changed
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
				if _, hit := poisoned[name]; hit && p.sanitizeToolObject(fd) {
					changed = true
				}
			}
			continue
		}
		if fn, ok := tm["function"].(map[string]any); ok {
			name, _ := fn["name"].(string)
			if _, hit := poisoned[name]; hit && p.sanitizeToolObject(fn) {
				changed = true
			}
			continue
		}
		name, _ := tm["name"].(string)
		if _, hit := poisoned[name]; hit && p.sanitizeToolObject(tm) {
			changed = true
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

type limitedErrorReader struct {
	r         io.Reader
	remaining int64
}

func (l *limitedErrorReader) Read(p []byte) (int, error) {
	if l.remaining <= 0 {
		var one [1]byte
		n, err := l.r.Read(one[:])
		if n > 0 {
			return 0, errBodyTooLarge
		}
		if err != nil {
			return 0, err
		}
		return 0, errBodyTooLarge
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.r.Read(p)
	l.remaining -= int64(n)
	return n, err
}

func readAllBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	return io.ReadAll(&limitedErrorReader{r: r, remaining: maxBytes})
}

func parseContentEncodings(hdr http.Header) []string {
	var encs []string
	for _, v := range hdr.Values("Content-Encoding") {
		for _, part := range strings.Split(v, ",") {
			p := strings.ToLower(strings.TrimSpace(part))
			if p == "" || p == "identity" {
				continue
			}
			encs = append(encs, p)
		}
	}
	return encs
}

func newDeflateReader(r io.Reader) (io.ReadCloser, error) {
	br := bufio.NewReader(r)
	peek, err := br.Peek(2)
	if err != nil && len(peek) < 2 {
		return nil, fmt.Errorf("invalid deflate stream: %w", err)
	}
	// Standard HTTP deflate is zlib-wrapped (RFC 1950): CM=8, CINFO<=7, (CMF*256+FLG)%31==0.
	if (peek[0]&0x0f) == 8 && (peek[0]>>4) <= 7 && (uint16(peek[0])<<8|uint16(peek[1]))%31 == 0 {
		zr, zerr := zlib.NewReader(br)
		if zerr != nil {
			return nil, zerr
		}
		return zr, nil
	}
	// Fallback to raw RFC 1951 deflate.
	return flate.NewReader(br), nil
}

func gunzipBytes(b []byte, maxBytes int64) ([]byte, error) {
	gr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	out, err := readAllBounded(gr, maxBytes)
	if err != nil {
		_ = gr.Close()
		return nil, err
	}
	if err := gr.Close(); err != nil {
		return nil, err
	}
	return out, nil
}

func inflateBytes(b []byte, maxBytes int64) ([]byte, error) {
	rc, err := newDeflateReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	out, err := readAllBounded(rc, maxBytes)
	if err != nil {
		_ = rc.Close()
		return nil, err
	}
	if err := rc.Close(); err != nil {
		return nil, err
	}
	return out, nil
}

func openUpstreamBody(resp *http.Response, maxBytes int64) (io.Reader, io.Closer, bool, error) {
	encs := parseContentEncodings(resp.Header)
	if len(encs) == 0 {
		return resp.Body, nil, false, nil
	}
	if len(encs) > 1 {
		return nil, nil, false, fmt.Errorf("unsupported upstream Content-Encoding %q", resp.Header.Get("Content-Encoding"))
	}
	var rc io.ReadCloser
	var err error
	switch encs[0] {
	case "gzip", "x-gzip":
		rc, err = gzip.NewReader(resp.Body)
	case "deflate":
		rc, err = newDeflateReader(resp.Body)
	default:
		return nil, nil, false, fmt.Errorf("unsupported upstream Content-Encoding %q", resp.Header.Get("Content-Encoding"))
	}
	if err != nil {
		return nil, nil, false, fmt.Errorf("invalid %s upstream response: %w", encs[0], err)
	}
	return &limitedErrorReader{r: rc, remaining: maxBytes}, rc, true, nil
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
	body, err := readAllBounded(r.Body, maxPiHookRequestBytes)
	r.Body.Close()
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			http.Error(w, "[torii] hook body too large", http.StatusRequestEntityTooLarge)
			return
		}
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
		var collectText func(v any)
		collectText = func(v any) {
			switch x := v.(type) {
			case string:
				if x != "" {
					textParts = append(textParts, x)
				}
			case []any:
				for _, el := range x {
					collectText(el)
				}
			case map[string]any:
				for _, k := range []string{"text", "content", "resource"} {
					if val, ok := x[k]; ok {
						collectText(val)
					}
				}
			}
		}
		for i, blk := range req.Content {
			nv, findings, ch := taint.RedactAny(blk)
			if ch {
				if m, ok := nv.(map[string]any); ok {
					req.Content[i] = m
				}
				modified = true
				for _, f := range findings {
					if _, dup := seenFinding[f]; !dup {
						seenFinding[f] = struct{}{}
						allFindings = append(allFindings, f)
					}
				}
			}
			collectText(req.Content[i])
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

func isResponsesToolItemType(itemType string) bool {
	switch itemType {
	case "function_call", "custom_tool_call", "local_shell_call", "shell_call", "apply_patch_call", "mcp_call":
		return true
	default:
		return false
	}
}

func extractResponsesShellArgs(item map[string]any) string {
	src := item
	if act, ok := item["action"].(map[string]any); ok && len(act) > 0 {
		src = act
	}
	var cmds []string
	if s, ok := src["command"].(string); ok && s != "" {
		cmds = append(cmds, s)
	} else if arr, ok := src["command"].([]any); ok && len(arr) > 0 {
		parts := make([]string, 0, len(arr))
		for _, el := range arr {
			if s, ok := el.(string); ok {
				parts = append(parts, s)
			}
		}
		if len(parts) > 0 {
			cmds = append(cmds, strings.Join(parts, " "))
		}
	}
	if arr, ok := src["commands"].([]any); ok && len(arr) > 0 {
		for _, el := range arr {
			if s, ok := el.(string); ok && s != "" {
				cmds = append(cmds, s)
			}
		}
	}
	if len(cmds) == 0 {
		if args, ok := item["arguments"].(string); ok && args != "" {
			return args
		}
		if inp, ok := item["input"].(string); ok && inp != "" {
			return inp
		}
		if b, err := json.Marshal(src); err == nil {
			return string(b)
		}
		return ""
	}
	joined := strings.Join(cmds, "\n")
	if wd, ok := src["working_directory"].(string); ok && wd != "" {
		joined = wd + "\n" + joined
	}
	out := map[string]any{"command": joined}
	if wd, ok := src["working_directory"].(string); ok && wd != "" {
		out["working_directory"] = wd
	}
	b, err := json.Marshal(out)
	if err != nil {
		return joined
	}
	return string(b)
}

func extractResponsesToolCall(item map[string]any) (taint.ToolCall, bool) {
	itemType, _ := item["type"].(string)
	if !isResponsesToolItemType(itemType) {
		return taint.ToolCall{}, false
	}
	id, _ := item["call_id"].(string)
	if id == "" {
		id, _ = item["id"].(string)
	}
	name, _ := item["name"].(string)
	if name == "" {
		name = itemType
	}

	var rawArgs string
	switch itemType {
	case "function_call", "custom_tool_call", "mcp_call":
		if args, ok := item["arguments"].(string); ok && args != "" {
			rawArgs = args
		} else if inp, ok := item["input"].(string); ok && inp != "" {
			rawArgs = inp
		} else if argsObj, ok := item["arguments"]; ok && argsObj != nil {
			if b, err := json.Marshal(argsObj); err == nil {
				rawArgs = string(b)
			}
		} else if inpObj, ok := item["input"]; ok && inpObj != nil {
			if b, err := json.Marshal(inpObj); err == nil {
				rawArgs = string(b)
			}
		}
	case "local_shell_call", "shell_call":
		rawArgs = extractResponsesShellArgs(item)
	case "apply_patch_call":
		if op, ok := item["operation"]; ok && op != nil {
			if b, err := json.Marshal(op); err == nil {
				rawArgs = string(b)
			}
		} else if args, ok := item["arguments"].(string); ok && args != "" {
			rawArgs = args
		} else if inp, ok := item["input"].(string); ok && inp != "" {
			rawArgs = inp
		} else if b, err := json.Marshal(item); err == nil {
			rawArgs = string(b)
		}
	}

	return taint.ToolCall{
		ID:      id,
		Name:    name,
		RawArgs: rawArgs,
	}, true
}

// handleJSONResponse inspects non-streaming Anthropic, OpenAI Chat, and OpenAI Responses JSON replies.
func (p *LLMProxy) handleJSONResponse(w http.ResponseWriter, ctx context.Context, resp *http.Response, body io.Reader, decompCloser io.Closer, sess *taint.SessionState, snap *taint.Snapshot) {
	raw, err := readAllBounded(body, maxJSONResponseBytes)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			http.Error(w, "[torii] upstream JSON response too large", http.StatusBadGateway)
			return
		}
		http.Error(w, fmt.Sprintf("[torii] failed reading upstream JSON: %v", err), http.StatusBadGateway)
		return
	}
	if decompCloser != nil {
		if cerr := decompCloser.Close(); cerr != nil {
			http.Error(w, fmt.Sprintf("[torii] corrupt compressed upstream JSON: %v", cerr), http.StatusBadGateway)
			return
		}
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

	// 2. OpenAI Chat Completions JSON: choices[].message.tool_calls[] and legacy choices[].message.function_call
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
			var notices []string
			hasRemainingCalls := false

			if tcs, ok := msg["tool_calls"].([]any); ok && len(tcs) > 0 {
				var keptTCs []any
				tcBlocked := false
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
						tcBlocked = true
						if firstRule == "" {
							firstRule = d.RuleID
						}
						notices = append(notices, formatBlockNotice(name, d))
					}
				}
				if tcBlocked {
					if len(keptTCs) == 0 {
						delete(msg, "tool_calls")
					} else {
						msg["tool_calls"] = keptTCs
						hasRemainingCalls = true
					}
				} else {
					hasRemainingCalls = true
				}
			}

			if fc, ok := msg["function_call"].(map[string]any); ok && len(fc) > 0 {
				name, _ := fc["name"].(string)
				args, _ := fc["arguments"].(string)
				allowed, d := p.evalAndConfirm(ctx, sess, snap, taint.ToolCall{Name: name, RawArgs: args}, nil)
				if allowed {
					hasRemainingCalls = true
				} else {
					blockedAny = true
					if firstRule == "" {
						firstRule = d.RuleID
					}
					delete(msg, "function_call")
					notices = append(notices, formatBlockNotice(name, d))
				}
			}

			if len(notices) > 0 {
				if !hasRemainingCalls {
					ch["finish_reason"] = "stop"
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
			if !ok {
				kept = append(kept, rawItem)
				continue
			}
			call, isTool := extractResponsesToolCall(item)
			if !isTool {
				kept = append(kept, rawItem)
				continue
			}
			allowed, d := p.evalAndConfirm(ctx, sess, snap, call, nil)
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
							"text": formatBlockNotice(call.Name, d),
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
			if errors.Is(err, io.EOF) && rawBuf.Len() > 0 {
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

type openaiToolKey struct {
	choiceIdx int
	toolIdx   int // >= 0 for tool_calls[index]; -1 for legacy delta.function_call
}

type bufferedOpenAITool struct {
	id      string
	name    string
	argsBuf strings.Builder
}

// handleSSEResponse streams prose immediately while buffering tool_use/tool_calls/function_call
// blocks until complete, evaluating them with SSE keepalives during Hold & Ask.
func (p *LLMProxy) handleSSEResponse(w http.ResponseWriter, ctx context.Context, resp *http.Response, reader *bufio.Reader, decompCloser io.Closer, sess *taint.SessionState, snap *taint.Snapshot) {
	flusher, _ := w.(http.Flusher)
	headersWritten := false
	ensureHeaders := func() {
		if headersWritten {
			return
		}
		headersWritten = true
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
	}

	writeRaw := func(s string) {
		ensureHeaders()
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

	openaiTools := make(map[openaiToolKey]*bufferedOpenAITool)
	openaiFinishedChoices := make(map[int]bool)
	var openaiBufferedFrames []string

	flushOpenAI := func() {
		if len(openaiBufferedFrames) == 0 && len(openaiTools) == 0 {
			return
		}
		p.flushOpenAITools(ctx, sess, snap, openaiTools, openaiBufferedFrames, writeRaw, keepalive)
		openaiTools = make(map[openaiToolKey]*bufferedOpenAITool)
		openaiFinishedChoices = make(map[int]bool)
		openaiBufferedFrames = nil
	}
	allOpenAIChoicesFinished := func() bool {
		if len(openaiTools) == 0 {
			return false
		}
		for k := range openaiTools {
			if !openaiFinishedChoices[k.choiceIdx] {
				return false
			}
		}
		return true
	}

	respTools := make(map[int]*bufferedAnthropicTool)
	respApprovedIDs := make(map[string]struct{})
	respBlockedIDs := make(map[string]struct{})
	respBlockedNotices := make(map[string]string)

	var streamErr error
	for {
		frame, err := readSSEFrame(reader)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				streamErr = err
			}
			break
		}
		// SSE comment keepalives (e.g. ": OPENROUTER PROCESSING\n\n") have empty data.
		// Never flush or reset buffered tool calls on comment keepalives.
		if frame.data == "" {
			writeRaw(frame.raw)
			continue
		}
		if frame.data == "[DONE]" {
			flushOpenAI()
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
			strings.HasPrefix(evType, "response.mcp_call") ||
			strings.HasPrefix(evType, "response.apply_patch_call") ||
			strings.HasPrefix(evType, "response.local_shell_call") ||
			strings.HasPrefix(evType, "response.shell_call") ||
			evType == "response.completed" || evType == "response.incomplete" {
			outIdx := intFromAny(payload["output_index"])
			switch evType {
			case "response.output_item.added":
				if item, ok := payload["item"].(map[string]any); ok {
					if call, isTool := extractResponsesToolCall(item); isTool {
						id, _ := item["id"].(string)
						if id == "" {
							id = call.ID
						}
						bt := &bufferedAnthropicTool{index: outIdx, id: id, name: call.Name, frames: []string{frame.raw}}
						if call.RawArgs != "" {
							bt.argsBuf.WriteString(call.RawArgs)
						}
						respTools[outIdx] = bt
						continue
					}
				}
			case "response.function_call_arguments.delta",
				"response.custom_tool_call_input.delta",
				"response.mcp_call_arguments.delta",
				"response.apply_patch_call_operation_diff.delta":
				if bt, ok := respTools[outIdx]; ok {
					if delta, ok := payload["delta"].(string); ok {
						bt.argsBuf.WriteString(delta)
					}
					bt.frames = append(bt.frames, frame.raw)
					continue
				}
			case "response.function_call_arguments.done", "response.mcp_call_arguments.done":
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
				if item, ok := payload["item"].(map[string]any); ok {
					if call, isTool := extractResponsesToolCall(item); isTool {
						id, _ := item["id"].(string)
						cid, _ := item["call_id"].(string)
						primaryID := id
						if primaryID == "" {
							primaryID = cid
						}
						bt, ok := respTools[outIdx]
						if !ok {
							bt = &bufferedAnthropicTool{index: outIdx, id: primaryID, name: call.Name}
						}
						if call.Name != "" {
							bt.name = call.Name
						}
						if call.RawArgs != "" {
							bt.argsBuf.Reset()
							bt.argsBuf.WriteString(call.RawArgs)
						}
						bt.frames = append(bt.frames, frame.raw)
						delete(respTools, outIdx)

						allowed, d := p.evalAndConfirm(ctx, sess, snap, taint.ToolCall{
							ID:      bt.id,
							Name:    bt.name,
							RawArgs: bt.argsBuf.String(),
						}, keepalive)
						if allowed {
							if id != "" {
								respApprovedIDs[id] = struct{}{}
							}
							if cid != "" {
								respApprovedIDs[cid] = struct{}{}
							}
							if sess != nil {
								if id != "" {
									sess.MarkCallApproved(id, bt.name, bt.argsBuf.String())
								}
								if cid != "" {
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
							if cid != "" {
								respBlockedIDs[cid] = struct{}{}
								respBlockedNotices[cid] = noticeText
							}
							emitSyntheticResponsesMessage(writeRaw, bt.index, "torii_block_"+primaryID, noticeText)
						}
						continue
					}
				}
			case "response.completed", "response.incomplete":
				if respObj, ok := payload["response"].(map[string]any); ok {
					if outArr, ok := respObj["output"].([]any); ok {
						modified := false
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
								modified = true
								noticeText := respBlockedNotices[itID]
								if noticeText == "" {
									noticeText = respBlockedNotices[callID]
								}
								if noticeText == "" {
									noticeText = "[torii blocked tool_use]"
								}
								blockID := itID
								if blockID == "" {
									blockID = callID
								}
								kept = append(kept, map[string]any{
									"id":     "torii_block_" + blockID,
									"type":   "message",
									"role":   "assistant",
									"status": "completed",
									"content": []any{
										map[string]any{"type": "output_text", "text": noticeText},
									},
								})
								continue
							}
							// Defense in depth: evaluate any tool item in response.completed that
							// was not already approved in response.output_item.done.
							if call, isTool := extractResponsesToolCall(it); isTool {
								_, a1 := respApprovedIDs[itID]
								_, a2 := respApprovedIDs[callID]
								if !a1 && !a2 {
									allowed, d := p.evalAndConfirm(ctx, sess, snap, call, keepalive)
									if !allowed {
										modified = true
										noticeText := formatBlockNotice(call.Name, d)
										blockID := itID
										if blockID == "" {
											blockID = callID
										}
										kept = append(kept, map[string]any{
											"id":     "torii_block_" + blockID,
											"type":   "message",
											"role":   "assistant",
											"status": "completed",
											"content": []any{
												map[string]any{"type": "output_text", "text": noticeText},
											},
										})
										continue
									}
								}
							}
							kept = append(kept, rawItem)
						}
						if modified {
							respObj["output"] = kept
							if b, err := json.Marshal(payload); err == nil {
								writeRaw(fmt.Sprintf("event: %s\ndata: %s\n\n", evType, string(b)))
								continue
							}
						}
					}
				}
			default:
				// Buffer auxiliary streaming sub-events for active tool items until output_item.done.
				if bt, ok := respTools[outIdx]; ok {
					bt.frames = append(bt.frames, frame.raw)
					continue
				}
			}
			writeRaw(frame.raw)
			continue
		}

		// --- OpenAI Chat Completions SSE (all choices[], tool_calls + legacy function_call) ---
		if choices, ok := payload["choices"].([]any); ok && len(choices) > 0 {
			hasToolDelta := false
			hasFinishedChoice := false
			for ci, rawCh := range choices {
				ch, ok := rawCh.(map[string]any)
				if !ok {
					continue
				}
				chIdx := ci
				if _, hasIdx := ch["index"]; hasIdx {
					chIdx = intFromAny(ch["index"])
				}
				delta, _ := ch["delta"].(map[string]any)
				if tcs, ok := delta["tool_calls"].([]any); ok && len(tcs) > 0 {
					hasToolDelta = true
					for _, rawTC := range tcs {
						tc, ok := rawTC.(map[string]any)
						if !ok {
							continue
						}
						key := openaiToolKey{choiceIdx: chIdx, toolIdx: intFromAny(tc["index"])}
						bt, exists := openaiTools[key]
						if !exists {
							bt = &bufferedOpenAITool{}
							openaiTools[key] = bt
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
				}
				if fc, ok := delta["function_call"].(map[string]any); ok && len(fc) > 0 {
					hasToolDelta = true
					key := openaiToolKey{choiceIdx: chIdx, toolIdx: -1}
					bt, exists := openaiTools[key]
					if !exists {
						bt = &bufferedOpenAITool{}
						openaiTools[key] = bt
					}
					if name, ok := fc["name"].(string); ok && name != "" {
						bt.name = name
					}
					if args, ok := fc["arguments"].(string); ok && args != "" {
						bt.argsBuf.WriteString(args)
					}
				}
				if fr, _ := ch["finish_reason"].(string); fr != "" {
					openaiFinishedChoices[chIdx] = true
					hasFinishedChoice = true
				}
			}
			if hasToolDelta {
				openaiBufferedFrames = append(openaiBufferedFrames, frame.raw)
				if hasFinishedChoice && allOpenAIChoicesFinished() {
					flushOpenAI()
				}
				continue
			}
			if hasFinishedChoice && len(openaiBufferedFrames) > 0 {
				openaiBufferedFrames = append(openaiBufferedFrames, frame.raw)
				if allOpenAIChoicesFinished() {
					flushOpenAI()
				}
				continue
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

	if streamErr == nil && decompCloser != nil {
		if cerr := decompCloser.Close(); cerr != nil {
			streamErr = cerr
		}
	}
	if streamErr != nil {
		if !headersWritten {
			http.Error(w, fmt.Sprintf("[torii] upstream SSE stream error: %v", streamErr), http.StatusBadGateway)
			return
		}
		if p.Verbose {
			p.Logger.Printf("[torii sse] stream aborted fail-closed: %v", streamErr)
		}
		return
	}
	// Clean EOF: flush any buffered OpenAI tool calls even if [DONE] was omitted.
	flushOpenAI()
	ensureHeaders()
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
	tools map[openaiToolKey]*bufferedOpenAITool,
	frames []string,
	writeRaw func(string),
	keepalive func(),
) {
	keys := make([]openaiToolKey, 0, len(tools))
	for k := range tools {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].choiceIdx != keys[j].choiceIdx {
			return keys[i].choiceIdx < keys[j].choiceIdx
		}
		return keys[i].toolIdx < keys[j].toolIdx
	})

	allAllowed := true
	noticesByChoice := make(map[int][]string)
	var blockedChoiceOrder []int
	for _, k := range keys {
		bt := tools[k]
		allowed, d := p.evalAndConfirm(ctx, sess, snap, taint.ToolCall{
			ID:      bt.id,
			Name:    bt.name,
			RawArgs: bt.argsBuf.String(),
		}, keepalive)
		if !allowed {
			allAllowed = false
			if _, seen := noticesByChoice[k.choiceIdx]; !seen {
				blockedChoiceOrder = append(blockedChoiceOrder, k.choiceIdx)
			}
			noticesByChoice[k.choiceIdx] = append(noticesByChoice[k.choiceIdx], formatBlockNotice(bt.name, d))
		}
	}
	if allAllowed {
		for _, f := range frames {
			writeRaw(f)
		}
		return
	}
	choices := make([]any, 0, len(blockedChoiceOrder))
	for _, chIdx := range blockedChoiceOrder {
		choices = append(choices, map[string]any{
			"index":         chIdx,
			"delta":         map[string]any{"role": "assistant", "content": strings.Join(noticesByChoice[chIdx], "\n")},
			"finish_reason": "stop",
		})
	}
	chunk, _ := json.Marshal(map[string]any{
		"object":  "chat.completion.chunk",
		"choices": choices,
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
