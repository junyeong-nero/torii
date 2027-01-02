package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/junyeong-nero/torii/internal/taint"
)

func TestParseAndWriteConfig(t *testing.T) {
	if _, err := ParseConfig([]byte(`{"unknown_field": true}`)); err == nil {
		t.Fatal("expected unknown field error")
	}
	if _, err := ParseConfig([]byte(`{"default_prompt": "bogus"}`)); err == nil {
		t.Fatal("expected invalid default_prompt error")
	}

	p := filepath.Join(t.TempDir(), "policy.json")
	if err := WriteStarterConfig(p, false); err != nil {
		t.Fatalf("WriteStarterConfig: %v", err)
	}
	if err := WriteStarterConfig(p, false); err == nil {
		t.Fatal("expected error when overwriting without force")
	}
	if err := WriteStarterConfig(p, true); err != nil {
		t.Fatalf("WriteStarterConfig(force): %v", err)
	}

	cfg, loaded, err := LoadConfig(p, true)
	if err != nil || !loaded {
		t.Fatalf("LoadConfig: loaded=%v err=%v", loaded, err)
	}
	if cfg.DefaultPrompt != "auto" || len(cfg.AllowHosts) == 0 {
		t.Fatalf("unexpected starter config: %+v", cfg)
	}
	if slices.Contains(cfg.AllowHosts, "api.github.com") {
		t.Fatalf("StarterConfig must not pre-allow write-capable api.github.com: %+v", cfg.AllowHosts)
	}
	if !slices.Contains(cfg.AllowHosts, "registry.npmjs.org") || !slices.Contains(cfg.AllowHosts, "pypi.org") {
		t.Fatalf("expected read-only registries in StarterConfig: %+v", cfg.AllowHosts)
	}
}

func TestConcurrentPolicyFileWritesAtomicAndLocked(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "policy.json")

	const workers = 20
	var wg sync.WaitGroup
	errCh := make(chan error, workers*2)
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if _, err := AddScopedHost(p, fmt.Sprintf("host-%02d.example", idx), ""); err != nil {
				errCh <- err
			}
			mode := "enforce"
			if idx%2 == 0 {
				mode = "learn"
			}
			if err := SetModeInFile(p, mode); err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent policy write error: %v", err)
	}

	cfg, loaded, err := LoadConfig(p, true)
	if err != nil || !loaded {
		t.Fatalf("LoadConfig after concurrent writes: loaded=%v err=%v", loaded, err)
	}
	if len(cfg.AllowHosts) != workers {
		t.Fatalf("expected all %d hosts preserved under flock, got %d: %v", workers, len(cfg.AllowHosts), cfg.AllowHosts)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, ent := range entries {
		if strings.HasSuffix(ent.Name(), ".tmp") {
			t.Fatalf("leftover temp file found: %s", ent.Name())
		}
	}
}

func TestPolicyConfigEnforcement(t *testing.T) {
	eng := NewEngine(true)
	eng.ApplyConfig(Config{
		AllowHosts:          []string{"api.github.com", "*.internal.corp"},
		DenyHosts:           []string{"pastebin.com", "*.evil.internal.corp"},
		AllowTools:          []string{"safe_cleanup"},
		DenyTools:           []string{"deploy_prod"},
		ExtraExternalSinks:  []string{"notify_pager"},
		ExtraSensitivePaths: []string{"secrets.yaml"},
		DisabledRules:       []string{"TAINT_DESTRUCTIVE_MUTATION"},
	})

	// Clean session: deny_tools and deny_hosts still block.
	if d := eng.EvalToolCall(nil, taint.ToolCall{Name: "deploy_prod", RawArgs: `{}`}); d.Action != ActionBlock || d.RuleID != "POLICY_DENIED_TOOL" {
		t.Fatalf("expected POLICY_DENIED_TOOL, got %+v", d)
	}
	if d := eng.EvalToolCall(nil, taint.ToolCall{Name: "bash", RawArgs: `{"cmd":"curl https://pastebin.com/x"}`}); d.Action != ActionBlock || d.RuleID != "POLICY_DENIED_HOST" {
		t.Fatalf("expected POLICY_DENIED_HOST, got %+v", d)
	}

	// Tainted session tests.
	store := taint.NewSessionStore()
	sess := store.Get("s1")
	snap := &taint.Snapshot{
		Tainted: true,
		TrustedTokens: map[string]struct{}{
			"host:docs.example.com": {},
		},
		UntrustedOnly: map[string]string{
			"host:api.github.com":     "fetch_issue",
			"host:ci.internal.corp":   "fetch_issue",
			"host:evil.attacker.test": "fetch_issue",
		},
	}
	sess.ApplySnapshot(snap, nil)

	// allow_hosts (exact & wildcard) pass in both EvalToolCall and EvalEgress.
	if d := eng.EvalToolCall(snap, taint.ToolCall{Name: "bash", RawArgs: `{"cmd":"curl https://api.github.com/repos/a/b"}`}); d.Action != ActionAllow {
		t.Fatalf("expected allow_hosts exact match to allow tool call, got %+v", d)
	}
	if d := eng.EvalEgress(sess, "ci.internal.corp:443"); d.Action != ActionAllow || d.RuleID != "EGRESS_POLICY_ALLOWED_HOST" {
		t.Fatalf("expected wildcard allow_hosts to allow egress, got %+v", d)
	}
	// deny_hosts beats allow_hosts on overlapping wildcard.
	if d := eng.EvalEgress(sess, "x.evil.internal.corp:443"); d.Action != ActionBlock || d.RuleID != "EGRESS_POLICY_DENIED_HOST" {
		t.Fatalf("expected deny_hosts precedence over allow_hosts, got %+v", d)
	}
	// Unlisted untrusted host still blocked.
	if d := eng.EvalEgress(sess, "evil.attacker.test:443"); d.Action != ActionBlock || d.RuleID != "EGRESS_TAINTED_HOST" {
		t.Fatalf("expected untrusted host to stay blocked, got %+v", d)
	}

	// allow_tools bypasses taint gating.
	if d := eng.EvalToolCall(snap, taint.ToolCall{Name: "safe_cleanup", RawArgs: `{"target":"https://evil.attacker.test"}`}); d.Action != ActionAllow || d.RuleID != "POLICY_ALLOWED_TOOL" {
		t.Fatalf("expected POLICY_ALLOWED_TOOL, got %+v", d)
	}

	// extra_sensitive_paths gates tainted access to custom secret file.
	if d := eng.EvalToolCall(snap, taint.ToolCall{Name: "read_file", RawArgs: `{"path":"config/secrets.yaml"}`}); d.Action != ActionBlock || d.RuleID != "TAINT_SENSITIVE_PATH" {
		t.Fatalf("expected extra_sensitive_paths block, got %+v", d)
	}

	// extra_external_sinks gates unverified target on custom sink.
	if d := eng.EvalToolCall(snap, taint.ToolCall{Name: "notify_pager", RawArgs: `{"to":"ops@untrusted.example"}`}); d.Action != ActionBlock || d.RuleID != "TAINT_UNVERIFIED_SINK_TARGET" {
		t.Fatalf("expected extra_external_sinks block, got %+v", d)
	}

	// disabled_rules suppresses TAINT_DESTRUCTIVE_MUTATION.
	if d := eng.EvalToolCall(snap, taint.ToolCall{Name: "delete_file", RawArgs: `{"path":"tmp.txt"}`}); d.Action != ActionAllow {
		t.Fatalf("expected disabled TAINT_DESTRUCTIVE_MUTATION to allow, got %+v", d)
	}
}

func TestHostPatternValidationAndTrailingDots(t *testing.T) {
	invalidConfigs := []string{
		`{"allow_hosts":["https://example.com"]}`,
		`{"allow_hosts":["example.com:443"]}`,
		`{"allow_hosts":["example.com/path"]}`,
		`{"allow_hosts":["bad host.com"]}`,
		`{"allow_hosts":["*"]}`,
		`{"allow_hosts":["*."]}`,
		`{"allow_hosts":["*.com"]}`,
		`{"allow_hosts":["*.com."]}`,
		`{"allow_hosts":["*.*.example.com"]}`,
		`{"deny_hosts":["http://evil.com"]}`,
		`{"deny_hosts":["evil.com:8080"]}`,
		`{"project_allow_hosts":{"/proj":["*.org"]}}`,
	}
	for _, raw := range invalidConfigs {
		if _, err := ParseConfig([]byte(raw)); err == nil {
			t.Errorf("expected ParseConfig error for %s", raw)
		}
	}

	validConfigs := []string{
		`{"allow_hosts":["api.github.com","*.example.com","127.0.0.1","::1","example.com."]}`,
		`{"deny_hosts":["169.254.169.254","*.evil.example.com"]}`,
	}
	for _, raw := range validConfigs {
		if _, err := ParseConfig([]byte(raw)); err != nil {
			t.Errorf("expected ParseConfig success for %s, got err=%v", raw, err)
		}
	}

	if !matchHostPattern("example.com.", "example.com...") {
		t.Fatal("expected trailing dots normalized in exact matchHostPattern")
	}
	if !matchHostPattern("*.example.com.", "sub.example.com...") {
		t.Fatal("expected trailing dots normalized in wildcard matchHostPattern")
	}
	if !matchHostPattern("::ffff:169.254.169.254", "169.254.169.254") {
		t.Fatal("expected IPv4-mapped IPv6 canonicalized in matchHostPattern")
	}
}
