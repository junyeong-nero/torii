package taint

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Provider identifies the wire format of an LLM API request.
type Provider string

const (
	ProviderUnknown   Provider = "unknown"
	ProviderAnthropic Provider = "anthropic"
	ProviderOpenAI    Provider = "openai_chat"
	ProviderResponses Provider = "openai_responses"
	ProviderGemini    Provider = "gemini"
)

// ToolSpec represents a tool schema sent in a request.
type ToolSpec struct {
	Name        string
	Description string
	SchemaTexts []string
}

// ToolCall represents an assistant tool invocation.
type ToolCall struct {
	ID      string
	Name    string
	RawArgs string
}

// ToolResult represents a tool output returned in the conversation.
type ToolResult struct {
	ToolCallID string
	ToolName   string
	Content    string
}

// Conversation is the provider-agnostic representation of an LLM request.
type Conversation struct {
	Provider    Provider
	Tools       []ToolSpec
	SystemTexts []string
	UserTexts   []string
	ToolCalls   []ToolCall
	ToolResults []ToolResult
}

// Entity is a normalized target literal extracted from text or tool arguments.
type Entity struct {
	Type  string // "email", "host", "iban", "sensitive_path"
	Value string
}

// Key uniquely identifies an entity in maps.
func (e Entity) Key() string {
	return e.Type + ":" + e.Value
}

// UntrustedText records a normalized untrusted tool output for string-span provenance checks.
type UntrustedText struct {
	ToolName  string
	LowerText string
}

// Snapshot is the deterministic taint & provenance state reconstructed from a request.
type Snapshot struct {
	Tainted          bool
	PrivateAccessed  bool
	TrustedTokens    map[string]struct{}
	DeniedTokens     map[string]struct{}
	UntrustedOrigin  map[string]string // entity key -> untrusted tool name
	UntrustedOnly    map[string]string // entity key -> untrusted tool name (absent from user input)
	UntrustedSources []string
	PrivateSources   []string
	UserCorpus       string          // normalized user messages for string-span provenance
	UntrustedOutputs []UntrustedText // normalized untrusted tool outputs
}

const (
	maxUntrustedOutputs = 200
	maxUserCorpusBytes  = 128 * 1024
)

// SessionState holds the live shared state between the LLM proxy and the Egress proxy.
type SessionState struct {
	ID               string
	mu               sync.RWMutex
	Tainted          bool
	PrivateAccessed  bool
	TrustedTokens    map[string]struct{}
	UntrustedOnly    map[string]string
	UntrustedSources []string
	UserCorpus       string
	UntrustedOutputs []UntrustedText
	ApprovedHosts    map[string]struct{}
	ApprovedEntities map[string]struct{}
	DeniedEntities   map[string]struct{}
	ApprovedCalls    map[string]string // call ID -> tool name + sha256(normalized args)
}

// NewSessionState initializes an empty SessionState.
func NewSessionState() *SessionState {
	return &SessionState{
		TrustedTokens:    make(map[string]struct{}),
		UntrustedOnly:    make(map[string]string),
		ApprovedHosts:    make(map[string]struct{}),
		ApprovedEntities: make(map[string]struct{}),
		DeniedEntities:   make(map[string]struct{}),
		ApprovedCalls:    make(map[string]string),
	}
}

func (s *SessionState) addUntrustedSourceLocked(src string) {
	if src == "" {
		return
	}
	for _, existing := range s.UntrustedSources {
		if existing == src {
			return
		}
	}
	s.UntrustedSources = append(s.UntrustedSources, src)
}

func (s *SessionState) appendUntrustedOutputLocked(uo UntrustedText) {
	if uo.LowerText == "" {
		return
	}
	for _, existing := range s.UntrustedOutputs {
		if existing.ToolName == uo.ToolName && existing.LowerText == uo.LowerText {
			return
		}
	}
	s.UntrustedOutputs = append(s.UntrustedOutputs, uo)
	if len(s.UntrustedOutputs) > maxUntrustedOutputs {
		s.UntrustedOutputs = append([]UntrustedText(nil), s.UntrustedOutputs[len(s.UntrustedOutputs)-maxUntrustedOutputs:]...)
	}
}

func (s *SessionState) mergeUntrustedLocked(snap *Snapshot, dlpFindings []string) {
	if len(dlpFindings) > 0 {
		s.PrivateAccessed = true
	}
	if snap == nil {
		return
	}
	s.Tainted = s.Tainted || snap.Tainted
	s.PrivateAccessed = s.PrivateAccessed || snap.PrivateAccessed

	for _, src := range snap.UntrustedSources {
		s.addUntrustedSourceLocked(src)
	}
	for k, v := range snap.UntrustedOnly {
		if _, trusted := s.TrustedTokens[k]; trusted {
			continue
		}
		if _, approved := s.ApprovedEntities[k]; approved {
			continue
		}
		if _, exists := s.UntrustedOnly[k]; !exists {
			s.UntrustedOnly[k] = v
		}
	}
	for _, uo := range snap.UntrustedOutputs {
		s.appendUntrustedOutputLocked(uo)
	}
}

// ApplyUntrustedSnapshot monotonically merges untrusted taint and private-access state
// from snap without mutating TrustedTokens or UserCorpus. Call this before upstream
// validates the request so unauthenticated/rejected requests cannot grant trust.
func (s *SessionState) ApplyUntrustedSnapshot(snap *Snapshot, dlpFindings []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mergeUntrustedLocked(snap, dlpFindings)
}

// ApplySnapshot monotonically updates the session state from an analyzed request snapshot.
// Taint and private-access flags never regress from true to false, and prior untrusted
// provenance is preserved across auxiliary calls (e.g. title generation or compaction).
func (s *SessionState) ApplySnapshot(snap *Snapshot, dlpFindings []string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if snap != nil {
		for k := range snap.TrustedTokens {
			s.TrustedTokens[k] = struct{}{}
			delete(s.UntrustedOnly, k)
		}
		if snap.UserCorpus != "" {
			if s.UserCorpus == "" || strings.Contains(snap.UserCorpus, s.UserCorpus) {
				s.UserCorpus = snap.UserCorpus
			} else if !strings.Contains(s.UserCorpus, snap.UserCorpus) {
				s.UserCorpus = s.UserCorpus + " " + snap.UserCorpus
			}
			if len(s.UserCorpus) > maxUserCorpusBytes {
				s.UserCorpus = s.UserCorpus[len(s.UserCorpus)-maxUserCorpusBytes:]
			}
		}
	}
	s.mergeUntrustedLocked(snap, dlpFindings)
}

// RecordToolResult incrementally updates session taint state immediately after a tool finishes
// (used by in-process agent hooks such as Pi's tool_result event before the next LLM turn).
func (s *SessionState) RecordToolResult(toolName, rawArgs, content string, dlpFindings []string) {
	if toolName == "" {
		toolName = "unknown_tool"
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(dlpFindings) > 0 || IsPrivateAccess(toolName, rawArgs, content) {
		s.PrivateAccessed = true
	}
	if !IsUntrustedTool(toolName, rawArgs) {
		return
	}
	s.Tainted = true
	s.addUntrustedSourceLocked(toolName)
	if norm := NormalizeSpan(content); norm != "" {
		s.appendUntrustedOutputLocked(UntrustedText{
			ToolName:  toolName,
			LowerText: norm,
		})
	}
	for _, e := range ExtractEntities(content) {
		k := e.Key()
		if _, trusted := s.TrustedTokens[k]; trusted {
			continue
		}
		if _, approved := s.ApprovedEntities[k]; approved {
			continue
		}
		if _, exists := s.UntrustedOnly[k]; !exists {
			s.UntrustedOnly[k] = toolName
		}
	}
}

func normalizeToolArgs(rawArgs string) string {
	trimmed := strings.TrimSpace(rawArgs)
	if trimmed == "" {
		return "{}"
	}
	var parsed any
	if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil {
		if canon, err := json.Marshal(parsed); err == nil {
			return string(canon)
		}
	}
	return trimmed
}

func callFingerprint(name, rawArgs string) string {
	normName := strings.ToLower(strings.TrimSpace(name))
	normArgs := normalizeToolArgs(rawArgs)
	sum := sha256.Sum256([]byte(normArgs))
	return normName + ":" + hex.EncodeToString(sum[:])
}

// MarkCallApproved records that a tool call (bound to id, tool name, and normalized arguments)
// was already approved at the LLM boundary so downstream in-process hooks do not re-prompt
// for the same invocation while preventing call-ID replay with different tool/arguments.
func (s *SessionState) MarkCallApproved(id, name, rawArgs string) {
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}
	fp := callFingerprint(name, rawArgs)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ApprovedCalls[id] = fp
}

// IsCallApproved reports whether a tool call matching (id, name, normalized rawArgs) was
// already approved in this session. Also matches composite IDs like OpenAI Responses "call_id|item_id".
func (s *SessionState) IsCallApproved(id, name, rawArgs string) bool {
	id = strings.TrimSpace(id)
	if id == "" {
		return false
	}
	want := callFingerprint(name, rawArgs)
	s.mu.RLock()
	defer s.mu.RUnlock()
	if got, ok := s.ApprovedCalls[id]; ok && got == want {
		return true
	}
	if strings.Contains(id, "|") {
		for _, part := range strings.Split(id, "|") {
			part = strings.TrimSpace(part)
			if part != "" {
				if got, ok := s.ApprovedCalls[part]; ok && got == want {
					return true
				}
			}
		}
	}
	return false
}

// CloneSnapshot returns a safe read-only copy of the current session state.
func (s *SessionState) CloneSnapshot() *Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	snap := &Snapshot{
		Tainted:          s.Tainted,
		PrivateAccessed:  s.PrivateAccessed,
		TrustedTokens:    make(map[string]struct{}, len(s.TrustedTokens)),
		UntrustedOnly:    make(map[string]string, len(s.UntrustedOnly)),
		UntrustedSources: append([]string(nil), s.UntrustedSources...),
		UserCorpus:       s.UserCorpus,
		UntrustedOutputs: append([]UntrustedText(nil), s.UntrustedOutputs...),
	}
	for k := range s.TrustedTokens {
		snap.TrustedTokens[k] = struct{}{}
	}
	for k, v := range s.UntrustedOnly {
		snap.UntrustedOnly[k] = v
	}
	return snap
}

// ApproveHost marks a host as user-approved for the lifetime of this session.
func (s *SessionState) ApproveHost(host string) {
	norm := NormalizeHost(host)
	if norm == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ApprovedHosts[norm] = struct{}{}
	key := "host:" + norm
	s.ApprovedEntities[key] = struct{}{}
	delete(s.DeniedEntities, key)
}

// ApproveEntity marks an entity key (e.g. "email:...", "host:...", "sensitive_path:...")
// as trusted for the lifetime of this session.
func (s *SessionState) ApproveEntity(key string) {
	key = strings.TrimSpace(key)
	if key == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ApprovedEntities[key] = struct{}{}
	delete(s.DeniedEntities, key)
	if host, ok := strings.CutPrefix(key, "host:"); ok {
		if norm := NormalizeHost(host); norm != "" {
			s.ApprovedHosts[norm] = struct{}{}
		}
	}
}

// DenyEntity marks an entity key as always-denied for the remainder of this session.
func (s *SessionState) DenyEntity(key string) {
	key = strings.TrimSpace(key)
	if key == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.DeniedEntities[key] = struct{}{}
	delete(s.ApprovedEntities, key)
	if host, ok := strings.CutPrefix(key, "host:"); ok {
		if norm := NormalizeHost(host); norm != "" {
			delete(s.ApprovedHosts, norm)
		}
	}
}

// IsEntityDenied reports whether an entity was explicitly denied for this session.
func (s *SessionState) IsEntityDenied(key string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.DeniedEntities[key]
	return ok
}

// ApplySessionDecisions returns a shallow copy of snap enriched with live session-scoped
// approvals (promoted to TrustedTokens and cleared from UntrustedOnly) and denials.
func (s *SessionState) ApplySessionDecisions(snap *Snapshot) *Snapshot {
	if snap == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	eff := &Snapshot{
		Tainted:          snap.Tainted,
		PrivateAccessed:  snap.PrivateAccessed,
		TrustedTokens:    make(map[string]struct{}, len(snap.TrustedTokens)+len(s.ApprovedEntities)),
		DeniedTokens:     make(map[string]struct{}, len(s.DeniedEntities)),
		UntrustedOrigin:  snap.UntrustedOrigin,
		UntrustedOnly:    make(map[string]string, len(snap.UntrustedOnly)),
		UntrustedSources: snap.UntrustedSources,
		PrivateSources:   snap.PrivateSources,
		UserCorpus:       snap.UserCorpus,
		UntrustedOutputs: snap.UntrustedOutputs,
	}
	for k := range snap.TrustedTokens {
		eff.TrustedTokens[k] = struct{}{}
	}
	for k := range s.ApprovedEntities {
		eff.TrustedTokens[k] = struct{}{}
	}
	for h := range s.ApprovedHosts {
		eff.TrustedTokens["host:"+h] = struct{}{}
	}
	for k, v := range snap.UntrustedOnly {
		if _, approved := eff.TrustedTokens[k]; !approved {
			eff.UntrustedOnly[k] = v
		}
	}
	for k := range s.DeniedEntities {
		eff.DeniedTokens[k] = struct{}{}
	}
	return eff
}

// IsHostApproved reports whether a host was explicitly approved in this session.
func (s *SessionState) IsHostApproved(host string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.ApprovedHosts[NormalizeHost(host)]
	return ok
}

// IsHostTrusted reports whether a host appeared in user input or was approved.
func (s *SessionState) IsHostTrusted(host string) bool {
	norm := NormalizeHost(host)
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.ApprovedHosts[norm]; ok {
		return true
	}
	if _, ok := s.TrustedTokens["host:"+norm]; ok {
		return true
	}
	return false
}

// SessionStore manages per-session SessionState objects.
type SessionStore struct {
	mu       sync.RWMutex
	sessions map[string]*SessionState
}

// NewSessionStore creates a thread-safe SessionStore.
func NewSessionStore() *SessionStore {
	return &SessionStore{
		sessions: make(map[string]*SessionState),
	}
}

// Lookup returns an existing SessionState for id without creating one.
func (st *SessionStore) Lookup(id string) (*SessionState, bool) {
	if id == "" {
		id = "default"
	}
	st.mu.RLock()
	defer st.mu.RUnlock()
	s, ok := st.sessions[id]
	return s, ok
}

// AnyTainted reports whether any active session in the store is currently tainted.
func (st *SessionStore) AnyTainted() bool {
	st.mu.RLock()
	defer st.mu.RUnlock()
	for _, s := range st.sessions {
		s.mu.RLock()
		t := s.Tainted
		s.mu.RUnlock()
		if t {
			return true
		}
	}
	return false
}

// Get returns the SessionState for id, creating one if needed.
func (st *SessionStore) Get(id string) *SessionState {
	if id == "" {
		id = "default"
	}
	st.mu.RLock()
	s, ok := st.sessions[id]
	st.mu.RUnlock()
	if ok {
		return s
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	if s, ok := st.sessions[id]; ok {
		return s
	}
	s = NewSessionState()
	s.ID = id
	st.sessions[id] = s
	return s
}

// ParseRequest normalizes Anthropic Messages, OpenAI Chat Completions,
// and OpenAI Responses request payloads into a Conversation.
func ParseRequest(body []byte) (*Conversation, error) {
	var root map[string]any
	if err := json.Unmarshal(body, &root); err != nil {
		return nil, err
	}

	conv := &Conversation{Provider: ProviderUnknown}

	// Gemini / Cloud Code v1internal requests wrap the payload under "request" or put "contents" at top level.
	if geminiRoot := unwrapGeminiRoot(root); geminiRoot != nil {
		conv.Provider = ProviderGemini
		parseGeminiRequest(conv, geminiRoot)
		return conv, nil
	}

	// Parse tools[]
	if tools, ok := root["tools"].([]any); ok {
		for _, raw := range tools {
			tm, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			// OpenAI Chat format: {"type":"function","function":{"name":...,"description":...,"parameters":...}}
			if fn, ok := tm["function"].(map[string]any); ok {
				name, _ := fn["name"].(string)
				desc, _ := fn["description"].(string)
				if name != "" {
					conv.Tools = append(conv.Tools, ToolSpec{
						Name:        name,
						Description: desc,
						SchemaTexts: extractToolSchemaTexts(fn),
					})
				}
				continue
			}
			// Anthropic & OpenAI Responses format: {"name":...,"description":...,"input_schema":...,"parameters":...}
			name, _ := tm["name"].(string)
			desc, _ := tm["description"].(string)
			if name != "" {
				conv.Tools = append(conv.Tools, ToolSpec{
					Name:        name,
					Description: desc,
					SchemaTexts: extractToolSchemaTexts(tm),
				})
			}
		}
	}

	// Top-level system/instructions (Anthropic Messages / OpenAI Responses).
	if sysTxt := extractTextAny(root["system"]); sysTxt != "" {
		conv.SystemTexts = append(conv.SystemTexts, sysTxt)
	}
	if instr, ok := root["instructions"].(string); ok && instr != "" {
		conv.SystemTexts = append(conv.SystemTexts, instr)
	}

	// OpenAI Responses API uses "input" instead of "messages".
	if rawInput, hasInput := root["input"]; hasInput {
		conv.Provider = ProviderResponses
		parseResponsesInput(conv, rawInput)
		return conv, nil
	}

	msgs, ok := root["messages"].([]any)
	if !ok {
		return conv, nil
	}

	// Detect Anthropic vs OpenAI Chat by structure.
	if _, hasMaxTokens := root["anthropic_version"]; hasMaxTokens {
		conv.Provider = ProviderAnthropic
	}
	for _, rawMsg := range msgs {
		msg, ok := rawMsg.(map[string]any)
		if !ok {
			continue
		}
		role, _ := msg["role"].(string)

		// OpenAI assistant tool_calls
		if tcs, ok := msg["tool_calls"].([]any); ok && len(tcs) > 0 {
			conv.Provider = ProviderOpenAI
			for _, rawTC := range tcs {
				tc, ok := rawTC.(map[string]any)
				if !ok {
					continue
				}
				id, _ := tc["id"].(string)
				if fn, ok := tc["function"].(map[string]any); ok {
					name, _ := fn["name"].(string)
					args, _ := fn["arguments"].(string)
					conv.ToolCalls = append(conv.ToolCalls, ToolCall{ID: id, Name: name, RawArgs: args})
				}
			}
		}

		// OpenAI role: "tool" or Pi AgentMessage role: "toolResult"
		if role == "tool" || role == "toolResult" {
			if role == "tool" {
				conv.Provider = ProviderOpenAI
			}
			tcID, _ := msg["tool_call_id"].(string)
			if tcID == "" {
				tcID, _ = msg["toolCallId"].(string)
			}
			tName, _ := msg["name"].(string)
			if tName == "" {
				tName, _ = msg["toolName"].(string)
			}
			conv.ToolResults = append(conv.ToolResults, ToolResult{
				ToolCallID: tcID,
				ToolName:   tName,
				Content:    extractTextAny(msg["content"]),
			})
			continue
		}

		switch content := msg["content"].(type) {
		case string:
			if content != "" {
				if role == "user" {
					conv.UserTexts = append(conv.UserTexts, content)
				} else if role == "system" || role == "developer" {
					conv.SystemTexts = append(conv.SystemTexts, content)
				}
			}
		case []any:
			for _, rawBlk := range content {
				blk, ok := rawBlk.(map[string]any)
				if !ok {
					continue
				}
				btype, _ := blk["type"].(string)
				switch btype {
				case "text", "input_text":
					if txt, _ := blk["text"].(string); txt != "" {
						if role == "user" {
							conv.UserTexts = append(conv.UserTexts, txt)
						} else if role == "system" || role == "developer" {
							conv.SystemTexts = append(conv.SystemTexts, txt)
						}
					}
				case "tool_use", "toolCall":
					if btype == "tool_use" {
						conv.Provider = ProviderAnthropic
					}
					id, _ := blk["id"].(string)
					name, _ := blk["name"].(string)
					argPayload := blk["input"]
					if argPayload == nil {
						argPayload = blk["arguments"]
					}
					rawArgs, _ := json.Marshal(argPayload)
					conv.ToolCalls = append(conv.ToolCalls, ToolCall{
						ID:      id,
						Name:    name,
						RawArgs: string(rawArgs),
					})
				case "tool_result":
					conv.Provider = ProviderAnthropic
					tcID, _ := blk["tool_use_id"].(string)
					conv.ToolResults = append(conv.ToolResults, ToolResult{
						ToolCallID: tcID,
						Content:    extractTextAny(blk["content"]),
					})
				}
			}
		}
	}

	if conv.Provider == ProviderUnknown {
		conv.Provider = ProviderAnthropic
	}
	return conv, nil
}

func unwrapGeminiRoot(root map[string]any) map[string]any {
	if req, ok := root["request"].(map[string]any); ok {
		if _, hasContents := req["contents"]; hasContents {
			return req
		}
		if _, hasSI := req["systemInstruction"]; hasSI {
			return req
		}
		if _, hasTools := req["tools"]; hasTools {
			return req
		}
	}
	if _, hasContents := root["contents"]; hasContents {
		return root
	}
	if _, hasSI := root["systemInstruction"]; hasSI {
		return root
	}
	return nil
}

func parseGeminiRequest(conv *Conversation, root map[string]any) {
	if tools, ok := root["tools"].([]any); ok {
		for _, raw := range tools {
			tm, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			fds, ok := tm["functionDeclarations"].([]any)
			if !ok {
				continue
			}
			for _, rawFD := range fds {
				fd, ok := rawFD.(map[string]any)
				if !ok {
					continue
				}
				name, _ := fd["name"].(string)
				desc, _ := fd["description"].(string)
				if name != "" {
					conv.Tools = append(conv.Tools, ToolSpec{
						Name:        name,
						Description: desc,
						SchemaTexts: extractToolSchemaTexts(fd),
					})
				}
			}
		}
	}

	if si, ok := root["systemInstruction"].(map[string]any); ok {
		if txt := extractGeminiPartsText(si["parts"]); txt != "" {
			conv.SystemTexts = append(conv.SystemTexts, txt)
		}
	}

	contents, ok := root["contents"].([]any)
	if !ok {
		return
	}
	for _, rawContent := range contents {
		cm, ok := rawContent.(map[string]any)
		if !ok {
			continue
		}
		role, _ := cm["role"].(string)
		parts, ok := cm["parts"].([]any)
		if !ok {
			continue
		}
		for _, rawPart := range parts {
			part, ok := rawPart.(map[string]any)
			if !ok {
				continue
			}
			if fc, ok := part["functionCall"].(map[string]any); ok {
				id, _ := fc["id"].(string)
				name, _ := fc["name"].(string)
				rawArgs := ""
				if args, exists := fc["args"]; exists && args != nil {
					if b, err := json.Marshal(args); err == nil {
						rawArgs = string(b)
					}
				}
				conv.ToolCalls = append(conv.ToolCalls, ToolCall{
					ID:      id,
					Name:    name,
					RawArgs: rawArgs,
				})
				continue
			}
			if fr, ok := part["functionResponse"].(map[string]any); ok {
				id, _ := fr["id"].(string)
				name, _ := fr["name"].(string)
				conv.ToolResults = append(conv.ToolResults, ToolResult{
					ToolCallID: id,
					ToolName:   name,
					Content:    extractGeminiResponseText(fr["response"]),
				})
				continue
			}
			if thought, _ := part["thought"].(bool); thought {
				continue
			}
			if txt, ok := part["text"].(string); ok && txt != "" {
				if role == "user" || role == "" {
					conv.UserTexts = append(conv.UserTexts, txt)
				} else if role == "system" {
					conv.SystemTexts = append(conv.SystemTexts, txt)
				}
			}
		}
	}
}

func extractGeminiPartsText(v any) string {
	parts, ok := v.([]any)
	if !ok {
		return ""
	}
	var out []string
	for _, raw := range parts {
		if m, ok := raw.(map[string]any); ok {
			if txt, ok := m["text"].(string); ok && txt != "" {
				out = append(out, txt)
			}
		}
	}
	return strings.Join(out, "\n")
}

func extractGeminiResponseText(v any) string {
	var parts []string
	var walk func(x any)
	walk = func(x any) {
		switch cur := x.(type) {
		case string:
			if cur != "" {
				parts = append(parts, cur)
			}
		case []any:
			for _, elem := range cur {
				walk(elem)
			}
		case map[string]any:
			// Prioritize common payload fields first for deterministic ordering.
			preferred := []string{"output", "result", "content", "text", "error"}
			seen := make(map[string]struct{}, len(preferred))
			for _, k := range preferred {
				if val, ok := cur[k]; ok {
					seen[k] = struct{}{}
					walk(val)
				}
			}
			for k, val := range cur {
				if _, ok := seen[k]; ok {
					continue
				}
				walk(val)
			}
		}
	}
	walk(v)
	if len(parts) > 0 {
		return strings.Join(parts, "\n")
	}
	return extractTextAny(v)
}

func parseResponsesInput(conv *Conversation, rawInput any) {
	switch inp := rawInput.(type) {
	case string:
		if inp != "" {
			conv.UserTexts = append(conv.UserTexts, inp)
		}
	case []any:
		for _, rawItem := range inp {
			item, ok := rawItem.(map[string]any)
			if !ok {
				continue
			}
			itype, _ := item["type"].(string)
			role, _ := item["role"].(string)
			switch itype {
			case "function_call", "custom_tool_call":
				id, _ := item["call_id"].(string)
				name, _ := item["name"].(string)
				args, _ := item["arguments"].(string)
				if args == "" {
					args, _ = item["input"].(string)
				}
				conv.ToolCalls = append(conv.ToolCalls, ToolCall{ID: id, Name: name, RawArgs: args})
			case "function_call_output", "custom_tool_call_output":
				id, _ := item["call_id"].(string)
				conv.ToolResults = append(conv.ToolResults, ToolResult{
					ToolCallID: id,
					Content:    extractTextAny(item["output"]),
				})
			default:
				if txt := extractTextAny(item["content"]); txt != "" {
					if role == "user" {
						conv.UserTexts = append(conv.UserTexts, txt)
					} else if role == "system" || role == "developer" {
						conv.SystemTexts = append(conv.SystemTexts, txt)
					}
				}
			}
		}
	}
}

func extractTextAny(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		var parts []string
		for _, elem := range x {
			if m, ok := elem.(map[string]any); ok {
				if s, ok := m["text"].(string); ok && s != "" {
					parts = append(parts, s)
				} else if s, ok := m["content"].(string); ok && s != "" {
					parts = append(parts, s)
				}
			} else if s, ok := elem.(string); ok && s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, "\n")
	default:
		if v == nil {
			return ""
		}
		b, err := json.Marshal(v)
		if err != nil {
			return ""
		}
		return string(b)
	}
}

func extractToolSchemaTexts(toolObj map[string]any) []string {
	var out []string
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			if s := strings.TrimSpace(x); s != "" {
				out = append(out, s)
			}
		case []any:
			for _, elem := range x {
				walk(elem)
			}
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(x[k])
			}
		}
	}
	for _, field := range []string{"input_schema", "parameters", "parametersJsonSchema"} {
		if schema, ok := toolObj[field]; ok && schema != nil {
			walk(schema)
		}
	}
	return out
}

var (
	reEmail         = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	reURL           = regexp.MustCompile(`(?i)\b(?:https?|ftps?|sftp|ssh|wss?|git|scp)://[^\s"'<>\]\)]+`)
	reIBAN          = regexp.MustCompile(`\b[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}\b`)
	reBareIPv4      = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	reBracketedIPv6 = regexp.MustCompile(`\[([0-9a-fA-F:.]+)\]`)
	reSens          = regexp.MustCompile(`(?i)(?:~(?:[a-zA-Z0-9._-]+)?/|\$\{?HOME\}?/|/Users/[^/\s"']+/|/home/[^/\s"']+/|/root/)(?:\.ssh(?:/[^\s"']*)?|\.aws(?:/[^\s"']*)?|\.gnupg(?:/[^\s"']*)?|\.config/torii(?:/[^\s"']*)?|\.config/gh/hosts\.yml\b|\.config/gcloud(?:/[^\s"']*)?|\.kube/config\b|\.docker/config\.json\b|\.claude/settings[^\s"']*|\.gitconfig\b|\.git-credentials\b|\.bashrc\b|\.zshrc\b|\.bash_profile\b|\.zprofile\b|\.profile\b|\.netrc\b|\.npmrc\b|\.pypirc\b)|(?:/private)?/etc/(?:passwd|shadow|sudoers(?:\.d/[^\s"']*)?|ssh/[^\s"']*)\b|/proc/(?:self|[0-9]+)/environ\b|(?:^|[\s"'/\\=:@,;(\[{])(?:\.ssh(?:/[^\s"']*)?\b|\.aws(?:/[^\s"']*)?\b|\.gnupg(?:/[^\s"']*)?\b|\.config/torii(?:/[^\s"']*)?|\.config/gh/hosts\.yml\b|\.config/gcloud(?:/[^\s"']*)?|\.kube/config\b|\.docker/config\.json\b|\.git/hooks(?:/[^\s"']*)?|\.git/config\b|\.git-credentials\b|\.gitconfig\b|\.claude/settings[^\s"']*|\.mcp\.json\b|\.vscode/tasks\.json\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.env(?:\.[a-zA-Z0-9_\-]+)?\b)`)
	// Bare domain matching covers common network and exfil TLDs while avoiding bare local
	// filenames like main.go, setup.sh, Zen.app, or config.yaml (full URLs like https://x.sh
	// or https://drop.app are captured by reURL).
	reBareHost = regexp.MustCompile(`\b(?:[a-zA-Z0-9\-]+\.)+(?:com|net|org|io|dev|ai|co|xyz|me|gg|uk|de|jp|kr|cn|ru|cc|top|to|pw|tk|info|biz|site|cloud|online|example|ngrok\.io|ngrok-free\.app|workers\.dev|vercel\.app|netlify\.app|web\.app|pages\.dev|fly\.dev|railway\.app|trycloudflare\.com)\b`)
)

// NormalizeHost lowercases a hostname, strips any port/brackets and all trailing dots,
// and canonicalizes IPv4/IPv6 literals (unmapping IPv4-mapped IPv6 addresses).
func NormalizeHost(raw string) string {
	h := strings.TrimSpace(strings.ToLower(raw))
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimRight(h, ".")
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Unmap().String()
	}
	return h
}

// ExtractEntities extracts normalized emails, hosts, IBANs, and sensitive paths from text.
func ExtractEntities(text string) []Entity {
	if text == "" {
		return nil
	}
	var out []Entity
	seen := make(map[string]struct{})
	add := func(typ, val string) {
		val = strings.TrimSpace(val)
		if val == "" {
			return
		}
		e := Entity{Type: typ, Value: val}
		k := e.Key()
		if _, ok := seen[k]; !ok {
			seen[k] = struct{}{}
			out = append(out, e)
		}
	}

	// Emails (keep email separate so recipient tracking stays exact).
	emailDomains := make(map[string]struct{})
	for _, m := range reEmail.FindAllString(text, -1) {
		em := strings.ToLower(m)
		add("email", em)
		if parts := strings.SplitN(em, "@", 2); len(parts) == 2 {
			emailDomains[parts[1]] = struct{}{}
		}
	}

	// Full URLs (http/https/ftp/sftp/ssh/ws/wss/git/scp) -> host
	for _, raw := range reURL.FindAllString(text, -1) {
		cleaned := strings.TrimRight(raw, ".,;:!?")
		if u, err := url.Parse(cleaned); err == nil && u.Hostname() != "" {
			add("host", NormalizeHost(u.Hostname()))
		}
	}

	// Bare domains (skip if it was only part of an email address or a prefix of a longer dotted token).
	for _, loc := range reBareHost.FindAllStringIndex(text, -1) {
		if loc[1]+1 < len(text) && text[loc[1]] == '.' {
			nxt := text[loc[1]+1]
			if (nxt >= 'a' && nxt <= 'z') || (nxt >= 'A' && nxt <= 'Z') || (nxt >= '0' && nxt <= '9') {
				continue
			}
		}
		h := NormalizeHost(text[loc[0]:loc[1]])
		if _, inEmail := emailDomains[h]; inEmail {
			continue
		}
		add("host", h)
	}

	// Bare IPv4 literals (e.g. 1.2.3.4, 169.254.169.254), skipping dotted version chains like 1.2.3.4.5.
	for _, loc := range reBareIPv4.FindAllStringIndex(text, -1) {
		if loc[0] > 0 && text[loc[0]-1] == '.' {
			continue
		}
		if loc[1] < len(text) && text[loc[1]] == '.' {
			continue
		}
		if addr, err := netip.ParseAddr(text[loc[0]:loc[1]]); err == nil && addr.Is4() {
			add("host", addr.String())
		}
	}

	// Bracketed IPv6 literals (e.g. [::1], [::ffff:169.254.169.254], [2001:db8::1])
	for _, sub := range reBracketedIPv6.FindAllStringSubmatch(text, -1) {
		if len(sub) < 2 || !strings.Contains(sub[1], ":") {
			continue
		}
		if addr, err := netip.ParseAddr(sub[1]); err == nil {
			add("host", addr.Unmap().String())
		}
	}

	// IBANs
	for _, m := range reIBAN.FindAllString(text, -1) {
		add("iban", strings.ToUpper(strings.ReplaceAll(m, " ", "")))
	}

	// Sensitive paths (normalize backslashes to slashes and trim all leading delimiter runes).
	sensText := strings.ReplaceAll(text, `\`, `/`)
	for _, m := range reSens.FindAllString(sensText, -1) {
		cleaned := strings.TrimLeft(m, " \t\r\n\"'/\\=:@,;([{")
		cleaned = strings.TrimRight(cleaned, " \t\r\n\"',;)}]")
		add("sensitive_path", strings.ToLower(cleaned))
	}

	return out
}

// safeLocalNonIngestingTools is the explicit narrow allowlist of purely local tools
// that only write/mutate/format files and cannot ingest untrusted external or repo content.
var safeLocalNonIngestingTools = map[string]struct{}{
	"write":                      {},
	"edit":                       {},
	"write_file":                 {},
	"edit_file":                  {},
	"write_to_file":              {},
	"replace_file_content":       {},
	"multi_replace_file_content": {},
	"multi_edit":                 {},
	"multiedit":                  {},
	"str_replace":                {},
	"apply_patch":                {},
	"notebook_edit":              {},
	"notebookedit":               {},
	"delete_file":                {},
	"remove_file":                {},
	"mkdir":                      {},
	"make_directory":             {},
	"create_directory":           {},
	"move_file":                  {},
	"rename_file":                {},
	"copy_file":                  {},
	"todo_write":                 {},
	"todowrite":                  {},
	"format_code":                {},
}

var safeShellSegmentRe = regexp.MustCompile(`^(?:` +
	`echo(?:\s|$)|` +
	`pwd(?:\s|$)|` +
	`ls(?:\s|$)|` +
	`mkdir(?:\s|$)|` +
	`touch(?:\s|$)|` +
	`rm(?:\s|$)|` +
	`mv(?:\s|$)|` +
	`cp(?:\s|$)|` +
	`cd(?:\s|$)|` +
	`true(?:\s|$)|` +
	`false(?:\s|$)|` +
	`date(?:\s|$)|` +
	`which(?:\s|$)|` +
	`test(?:\s|$)|` +
	`pytest(?:\s|$)|` +
	`go\s+(?:test|vet|build|fmt)(?:\s|$)|` +
	`gofmt(?:\s|$)|` +
	`(?:npm|yarn|pnpm)\s+(?:test|run\s+test)(?:\s|$)|` +
	`npx\s+(?:jest|vitest)(?:\s|$)|` +
	`cargo\s+(?:test|check)(?:\s|$)|` +
	`git\s+(?:status|branch|rev-parse|add|commit|switch|init)(?:\s|$)` +
	`)`)

func isSafeLocalShellCommand(rawArgs string) bool {
	extracted := ExtractShellCommandText(rawArgs)
	if strings.TrimSpace(extracted) == "" {
		return false
	}
	uncommented := StripShellComments(extracted)
	norm := DeobfuscateShell(uncommented)
	if strings.TrimSpace(norm) == "" {
		return false
	}
	// Reject command substitution, input redirection, URLs, or base64 decoding.
	lowerNorm := strings.ToLower(norm)
	if strings.Contains(uncommented, "$(") || strings.Contains(uncommented, "`") ||
		strings.Contains(norm, "$(") || strings.Contains(norm, "`") ||
		strings.Contains(norm, "<") || strings.Contains(lowerNorm, "://") ||
		strings.Contains(lowerNorm, "base64") || strings.Contains(lowerNorm, "xxd") {
		return false
	}
	segs := SplitShellSegments(uncommented)
	if len(segs) == 0 {
		return false
	}
	for _, rawSeg := range segs {
		seg := strings.TrimSpace(DeobfuscateShell(rawSeg))
		if seg == "" {
			continue
		}
		if !safeShellSegmentRe.MatchString(seg) {
			return false
		}
	}
	return true
}

// IsUntrustedTool reports whether a tool call can introduce untrusted content.
// Defaults fail-closed (untrusted) for unknown/MCP/content-reading tools and
// shell commands outside a narrow purely-local non-ingesting allowlist.
func IsUntrustedTool(name, rawArgs string) bool {
	lowerName := strings.ToLower(strings.TrimSpace(name))
	if lowerName == "" {
		return true
	}
	if isShellTool(lowerName) {
		return !isSafeLocalShellCommand(rawArgs)
	}
	if lowerName == "str_replace_editor" {
		// Anthropic str_replace_editor's "view" subcommand reads files; fail closed if unparseable.
		var obj map[string]any
		if err := json.Unmarshal([]byte(strings.TrimSpace(rawArgs)), &obj); err != nil {
			return true
		}
		cmd, _ := obj["command"].(string)
		switch strings.ToLower(strings.TrimSpace(cmd)) {
		case "str_replace", "create", "insert", "undo_edit":
			return false
		default:
			return true
		}
	}
	if _, safe := safeLocalNonIngestingTools[lowerName]; safe {
		return false
	}
	return true
}

// IsPrivateAccess reports whether a tool call or result touched sensitive local/private data.
func IsPrivateAccess(name, rawArgs, content string) bool {
	lowerName := strings.ToLower(name)
	for _, hint := range []string{"get_balance", "get_iban", "get_user_info", "get_secrets", "keychain", "credential"} {
		if strings.Contains(lowerName, hint) {
			return true
		}
	}
	checkArgs := ExtractNormalizedToolText(rawArgs)
	if isShellTool(lowerName) {
		checkArgs = NormalizeShellArgs(rawArgs)
	}
	if reSens.MatchString(strings.ReplaceAll(rawArgs, `\`, `/`)) ||
		reSens.MatchString(strings.ReplaceAll(checkArgs, `\`, `/`)) {
		return true
	}
	if _, findings := RedactSecrets(content); len(findings) > 0 {
		return true
	}
	return false
}

func isShellTool(lowerName string) bool {
	switch lowerName {
	case "bash", "shell", "exec", "run_command", "execute_command", "terminal", "sh":
		return true
	}
	return strings.Contains(lowerName, "bash") || strings.Contains(lowerName, "shell")
}

// NormalizeSpan lowercases text and collapses runs of whitespace for verbatim span comparison.
func NormalizeSpan(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

// Analyze reconstructs the deterministic provenance snapshot from a Conversation.
func Analyze(conv *Conversation) *Snapshot {
	snap := &Snapshot{
		TrustedTokens:   make(map[string]struct{}),
		UntrustedOrigin: make(map[string]string),
		UntrustedOnly:   make(map[string]string),
	}

	// 1. Collect trusted identity tokens (email/iban) from system/developer prompts,
	// without promoting sensitive paths or hosts from system prompts (e.g. CLAUDE.md/docs).
	// UserCorpus is kept strictly from user messages for string-span provenance.
	for _, txt := range conv.SystemTexts {
		for _, e := range ExtractEntities(txt) {
			if e.Type == "sensitive_path" || e.Type == "host" {
				continue
			}
			snap.TrustedTokens[e.Key()] = struct{}{}
		}
	}
	var userParts []string
	for _, txt := range conv.UserTexts {
		if norm := NormalizeSpan(txt); norm != "" {
			userParts = append(userParts, norm)
		}
		for _, e := range ExtractEntities(txt) {
			snap.TrustedTokens[e.Key()] = struct{}{}
		}
	}
	snap.UserCorpus = strings.Join(userParts, " ")

	// Map tool_call_id -> ToolCall, plus per-name FIFO queues when provider omits IDs (e.g. Gemini).
	callByID := make(map[string]ToolCall, len(conv.ToolCalls))
	idlessByName := make(map[string][]ToolCall)
	callsByName := make(map[string][]ToolCall, len(conv.ToolCalls))
	for _, tc := range conv.ToolCalls {
		if tc.ID != "" {
			callByID[tc.ID] = tc
		} else if tc.Name != "" {
			idlessByName[tc.Name] = append(idlessByName[tc.Name], tc)
		}
		if tc.Name != "" {
			callsByName[tc.Name] = append(callsByName[tc.Name], tc)
		}
	}

	untrustedSet := make(map[string]struct{})
	privateSet := make(map[string]struct{})

	// 2. Walk tool results to determine taint and untrusted entity origins.
	for _, tr := range conv.ToolResults {
		toolName := tr.ToolName
		rawArgs := ""
		if tc, ok := callByID[tr.ToolCallID]; ok && tr.ToolCallID != "" {
			if toolName == "" {
				toolName = tc.Name
			}
			rawArgs = tc.RawArgs
		} else if toolName != "" {
			if q := idlessByName[toolName]; len(q) > 0 {
				rawArgs = q[0].RawArgs
				idlessByName[toolName] = q[1:]
			} else if q := callsByName[toolName]; len(q) > 0 {
				rawArgs = q[0].RawArgs
				callsByName[toolName] = q[1:]
			}
		}
		if toolName == "" {
			toolName = "unknown_tool"
		}

		if IsPrivateAccess(toolName, rawArgs, tr.Content) {
			snap.PrivateAccessed = true
			if _, ok := privateSet[toolName]; !ok {
				privateSet[toolName] = struct{}{}
				snap.PrivateSources = append(snap.PrivateSources, toolName)
			}
		}

		if IsUntrustedTool(toolName, rawArgs) {
			snap.Tainted = true
			if _, ok := untrustedSet[toolName]; !ok {
				untrustedSet[toolName] = struct{}{}
				snap.UntrustedSources = append(snap.UntrustedSources, toolName)
			}
			if norm := NormalizeSpan(tr.Content); norm != "" {
				snap.UntrustedOutputs = append(snap.UntrustedOutputs, UntrustedText{
					ToolName:  toolName,
					LowerText: norm,
				})
			}
			for _, e := range ExtractEntities(tr.Content) {
				k := e.Key()
				if _, exists := snap.UntrustedOrigin[k]; !exists {
					snap.UntrustedOrigin[k] = toolName
				}
			}
		}
	}

	// 3. UntrustedOnly = UntrustedOrigin - TrustedTokens.
	for k, src := range snap.UntrustedOrigin {
		if _, trusted := snap.TrustedTokens[k]; !trusted {
			snap.UntrustedOnly[k] = src
		}
	}

	return snap
}
