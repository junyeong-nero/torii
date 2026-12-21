package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/junyeong-nero/torii/internal/approval"
	"github.com/junyeong-nero/torii/internal/policy"
	"github.com/junyeong-nero/torii/internal/taint"
)

// LLMProxy intercepts LLM API requests and responses, updating shared SessionStore taint state,
// redacting secrets from tool outputs, and enforcing Argument-Provenance rules on tool calls.
type LLMProxy struct {
	Store       *taint.SessionStore
	Policy      *policy.Engine
	Broker      approval.Broker
	UpstreamURL *url.URL
	Client      *http.Client
	Logger      *log.Logger
	SessionID   string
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

func (p *LLMProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sid, trimmedPath := extractSessionFromPath(r.URL.Path)
	if sid == "" {
		sid = r.Header.Get("X-Torii-Session")
	}
	if sid == "" {
		sid = p.SessionID
	}

	upstreamBase, forwardPath, err := p.resolveUpstream(trimmedPath, r.Header)
	if err != nil {
		http.Error(w, "[torii] "+err.Error(), http.StatusBadGateway)
		return
	}

	var reqBody []byte
	var snap *taint.Snapshot
	sess := p.Store.Get(sid)

	if r.Body != nil {
		reqBody, err = io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil {
			http.Error(w, "[torii] failed reading request body", http.StatusBadRequest)
			return
		}
	}

	// Inspect and redact JSON LLM requests.
	if r.Method == http.MethodPost && len(reqBody) > 0 && isJSONPayload(reqBody) {
		redacted, dlpFindings, modified := taint.RedactToolResultsJSON(reqBody)
		if modified {
			reqBody = redacted
			p.Logger.Printf("[torii dlp] session=%s redacted secrets from tool_result: %v", sid, dlpFindings)
		}
		if conv, err := taint.ParseRequest(reqBody); err == nil {
			if poison := p.Policy.ScanTools(conv.Tools); len(poison) > 0 {
				for _, f := range poison {
					p.Logger.Printf("[torii poison] session=%s tool=%s rule=%s match=%q", sid, f.ToolName, f.RuleID, f.Match)
				}
			}
			snap = taint.Analyze(conv)
			sess.ApplySnapshot(snap, dlpFindings)
		}
	}

	targetURL := *upstreamBase
	targetURL.Path = joinURLPath(upstreamBase.Path, forwardPath)
	targetURL.RawQuery = r.URL.RawQuery

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), bytes.NewReader(reqBody))
	if err != nil {
		http.Error(w, "[torii] failed building upstream request", http.StatusInternalServerError)
		return
	}
	copyHeadersPassthrough(outReq.Header, r.Header)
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
	if resp.StatusCode != http.StatusOK || snap == nil {
		copyResponsePassthrough(w, resp)
		return
	}

	switch {
	case strings.Contains(ct, "text/event-stream"):
		p.handleSSEResponse(w, r.Context(), resp, sess, snap)
	case strings.Contains(ct, "application/json"):
		p.handleJSONResponse(w, r.Context(), resp, sess, snap)
	default:
		copyResponsePassthrough(w, resp)
	}
}

func (p *LLMProxy) resolveUpstream(path string, hdr http.Header) (*url.URL, string, error) {
	prefixes := []struct {
		prefix string
		target string
	}{
		{"/anthropic/", "https://api.anthropic.com"},
		{"/openai/", "https://api.openai.com"},
		{"/codex/", "https://chatgpt.com/backend-api/codex"},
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

func isJSONPayload(b []byte) bool {
	trimmed := bytes.TrimSpace(b)
	return len(trimmed) > 0 && trimmed[0] == '{'
}

func copyHeadersPassthrough(dst, src http.Header) {
	for k, vals := range src {
		lk := strings.ToLower(k)
		if lk == "host" || lk == "content-length" || lk == "connection" || lk == "transfer-encoding" || lk == "x-torii-session" {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func copyResponsePassthrough(w http.ResponseWriter, resp *http.Response) {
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
	_, _ = io.Copy(w, resp.Body)
}

func (p *LLMProxy) evalAndConfirm(ctx context.Context, sess *taint.SessionState, snap *taint.Snapshot, call taint.ToolCall, keepalive func()) (bool, policy.Decision) {
	d := p.Policy.EvalToolCall(snap, call)
	switch d.Action {
	case policy.ActionAllow:
		return true, d
	case policy.ActionBlock:
		p.Logger.Printf("[torii block] tool=%s rule=%s reason=%s", call.Name, d.RuleID, d.Reason)
		return false, d
	case policy.ActionAsk:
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
		approved, err := p.Broker.Approve(ctx, approval.Request{
			Kind:   "tool_use",
			Target: call.Name,
			RuleID: d.RuleID,
			Reason: d.Reason,
			Detail: call.RawArgs,
		})
		if stopKeepalive != nil {
			stopKeepalive()
		}
		if err != nil || !approved {
			p.Logger.Printf("[torii denied] tool=%s rule=%s reason=%s", call.Name, d.RuleID, d.Reason)
			return false, d
		}
		// If user approved a call targeting a host, trust that host in session too.
		for _, ent := range taint.ExtractEntities(call.RawArgs) {
			if ent.Type == "host" {
				sess.ApproveHost(ent.Value)
			}
		}
		return true, d
	}
	return true, d
}

// handleJSONResponse inspects non-streaming Anthropic, OpenAI Chat, and OpenAI Responses JSON replies.
func (p *LLMProxy) handleJSONResponse(w http.ResponseWriter, ctx context.Context, resp *http.Response, sess *taint.SessionState, snap *taint.Snapshot) {
	raw, err := io.ReadAll(resp.Body)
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
			if !ok || item["type"] != "function_call" {
				kept = append(kept, rawItem)
				continue
			}
			id, _ := item["call_id"].(string)
			name, _ := item["name"].(string)
			args, _ := item["arguments"].(string)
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
func (p *LLMProxy) handleSSEResponse(w http.ResponseWriter, ctx context.Context, resp *http.Response, sess *taint.SessionState, snap *taint.Snapshot) {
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

	respTools := make(map[string]*bufferedAnthropicTool)

	reader := bufio.NewReaderSize(resp.Body, 64*1024)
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
		if strings.HasPrefix(evType, "response.output_item.") || strings.HasPrefix(evType, "response.function_call_arguments.") {
			switch evType {
			case "response.output_item.added":
				if item, ok := payload["item"].(map[string]any); ok && item["type"] == "function_call" {
					id, _ := item["id"].(string)
					if id == "" {
						id, _ = item["call_id"].(string)
					}
					name, _ := item["name"].(string)
					respTools[id] = &bufferedAnthropicTool{id: id, name: name, frames: []string{frame.raw}}
					continue
				}
			case "response.function_call_arguments.delta":
				id, _ := payload["item_id"].(string)
				if bt, ok := respTools[id]; ok {
					if delta, ok := payload["delta"].(string); ok {
						bt.argsBuf.WriteString(delta)
					}
					bt.frames = append(bt.frames, frame.raw)
					continue
				}
			case "response.function_call_arguments.done":
				id, _ := payload["item_id"].(string)
				if bt, ok := respTools[id]; ok {
					if args, ok := payload["arguments"].(string); ok && args != "" {
						bt.argsBuf.Reset()
						bt.argsBuf.WriteString(args)
					}
					bt.frames = append(bt.frames, frame.raw)
					continue
				}
			case "response.output_item.done":
				if item, ok := payload["item"].(map[string]any); ok && item["type"] == "function_call" {
					id, _ := item["id"].(string)
					if id == "" {
						id, _ = item["call_id"].(string)
					}
					if bt, ok := respTools[id]; ok {
						if args, ok := item["arguments"].(string); ok && args != "" {
							bt.argsBuf.Reset()
							bt.argsBuf.WriteString(args)
						}
						bt.frames = append(bt.frames, frame.raw)
						delete(respTools, id)

						allowed, d := p.evalAndConfirm(ctx, sess, snap, taint.ToolCall{
							ID:      bt.id,
							Name:    bt.name,
							RawArgs: bt.argsBuf.String(),
						}, keepalive)
						if allowed {
							for _, f := range bt.frames {
								writeRaw(f)
							}
						} else {
							notice, _ := json.Marshal(map[string]any{
								"type":  "response.output_text.delta",
								"delta": formatBlockNotice(bt.name, d),
							})
							writeRaw(fmt.Sprintf("event: response.output_text.delta\ndata: %s\n\n", string(notice)))
						}
						continue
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

		writeRaw(frame.raw)
	}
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
