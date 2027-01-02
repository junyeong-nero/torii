package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/junyeong-nero/torii/internal/approval"
	"github.com/junyeong-nero/torii/internal/audit"
	"github.com/junyeong-nero/torii/internal/policy"
	"github.com/junyeong-nero/torii/internal/status"
	"github.com/junyeong-nero/torii/internal/taint"
)

func TestWritePiProxyExtension(t *testing.T) {
	const tok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	path, err := writePiProxyExtension("http://127.0.0.1:9999", tok)
	if err != nil {
		t.Fatalf("writePiProxyExtension: %v", err)
	}
	defer os.Remove(path)

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat extension: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 permissions on Pi extension, got %o", perm)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read extension: %v", err)
	}
	script := string(raw)
	for _, want := range []string{
		`"http://127.0.0.1:9999"`,
		tok,
		`Authorization: "Bearer " + authToken`,
		`registerProvider("anthropic"`,
		`registerProvider("openai"`,
		`registerProvider("openrouter"`,
		`registerProvider("google-antigravity"`,
		`/_torii/pi/context`,
		`/_torii/pi/tool_call`,
		`/_torii/pi/tool_result`,
		`/_torii/pi/events`,
		`/_torii/pi/approval`,
		`ctx.ui.select`,
		`ctx.ui.notify`,
		`sanitizeUI`,
		`blockedKind: "permission"`,
		`contextSyncFailed`,
		`[torii] policy check failed (fail-closed)`,
		`[torii] tool_result check failed (fail-closed)`,
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("expected %q in generated extension:\n%s", want, script)
		}
	}
}

func TestPiExtensionFailClosedRuntime(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed; skipping JS runtime verification")
	}

	const tok = "secret-runtime-token-abcdef"
	var mode atomic.Value
	mode.Store("ok")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		curMode, _ := mode.Load().(string)
		if curMode == "fail_500" {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/_torii/pi/context":
			if curMode == "ctx_fail" {
				http.Error(w, "ctx boom", http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte(`{"tainted":false}`))
		case "/_torii/pi/tool_call":
			_, _ = w.Write([]byte(`{"allowed":true}`))
		case "/_torii/pi/tool_result":
			_, _ = w.Write([]byte(`{"modified":false,"content":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	extPath, err := writePiProxyExtension(srv.URL, tok)
	if err != nil {
		t.Fatalf("writePiProxyExtension: %v", err)
	}
	defer os.Remove(extPath)

	runner := fmt.Sprintf(`
import initExt from %q;
const handlers = new Map();
const pi = {
  registerProvider() {},
  on(name, fn) { handlers.set(name, fn); },
};
initExt(pi);
const action = process.argv[1];
const out = await handlers.get(action)(
  action === "context"
    ? { messages: [] }
    : action === "tool_call"
      ? { toolCallId: "c1", toolName: "bash", input: { command: "echo ok" } }
      : { toolCallId: "c1", toolName: "read", input: {}, content: [{ type: "text", text: "SECRET=ghp_123" }] },
  {}
);
console.log(JSON.stringify(out ?? null));
`, "file://"+extPath)
	runHook := func(hook string) string {
		t.Helper()
		cmd := exec.Command("node", "--input-type=module", "-e", runner, hook)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("node hook %s failed: %v\n%s", hook, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	// 1. Happy path with valid auth token: tool_call allowed (returns null/undefined).
	if got := runHook("tool_call"); got != "null" {
		t.Fatalf("expected allowed tool_call to return null, got %s", got)
	}

	// 2. Server 500 -> tool_call blocks fail-closed, tool_result strips secrets fail-closed.
	mode.Store("fail_500")
	if got := runHook("tool_call"); !strings.Contains(got, `"block":true`) || !strings.Contains(got, "fail-closed") {
		t.Fatalf("expected fail-closed block on 500 tool_call, got %s", got)
	}
	if got := runHook("tool_result"); !strings.Contains(got, "tool_result check failed (fail-closed)") || strings.Contains(got, "ghp_123") {
		t.Fatalf("expected fail-closed redaction on 500 tool_result, got %s", got)
	}

	// 3. Context failure latches contextSyncFailed so subsequent tool_call blocks until context succeeds.
	ctxChain := fmt.Sprintf(`
import initExt from %q;
const handlers = new Map();
initExt({ registerProvider() {}, on(n, f) { handlers.set(n, f); } });
await handlers.get("context")({ messages: [] }, {});
const res1 = await handlers.get("tool_call")({ toolCallId: "c1", toolName: "bash", input: {} }, {});
console.log(JSON.stringify(res1));
`, "file://"+extPath)
	mode.Store("ctx_fail")
	cmd := exec.Command("node", "--input-type=module", "-e", ctxChain)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node context chain: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), `"block":true`) || !strings.Contains(string(out), "context sync failed (fail-closed)") {
		t.Fatalf("expected tool_call blocked after context sync failure, got %s", string(out))
	}

	// 4. Unreachable proxy (connection refused / catch branch) -> tool_call & tool_result fail closed.
	srv.Close()
	if got := runHook("tool_call"); !strings.Contains(got, `"block":true`) || !strings.Contains(got, "fail-closed") {
		t.Fatalf("expected fail-closed block when proxy unreachable, got %s", got)
	}
	if got := runHook("tool_result"); !strings.Contains(got, "tool_result check failed (fail-closed)") {
		t.Fatalf("expected fail-closed tool_result when proxy unreachable, got %s", got)
	}
}

func TestLoadRuntimePolicyProtectsConfiguredPaths(t *testing.T) {
	dir := t.TempDir()
	policyFile := filepath.Join(dir, "my-policy.json")
	if err := os.WriteFile(policyFile, []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	auditFile := filepath.Join(dir, "my-audit.jsonl")
	eng, _, _, err := loadRuntimePolicyAndAudit(policyFile, auditFile, "", "", true, nil)
	if err != nil {
		t.Fatalf("loadRuntimePolicyAndAudit: %v", err)
	}
	if d := eng.EvalToolCall(nil, taint.ToolCall{Name: "write", RawArgs: `{"path":"` + policyFile + `"}`}); d.Action != policy.ActionBlock || d.RuleID != "TORII_SELF_PROTECTION" {
		t.Fatalf("expected configured policy file protected, got %+v", d)
	}
	if d := eng.EvalToolCall(nil, taint.ToolCall{Name: "bash", RawArgs: `{"command":"rm ` + auditFile + `"}`}); d.Action != policy.ActionBlock || d.RuleID != "TORII_SELF_PROTECTION" {
		t.Fatalf("expected configured audit file protected, got %+v", d)
	}
}

func TestSelectBrokerModes(t *testing.T) {
	if _, mode := selectBroker(true, "dialog", true); mode != "deny" {
		t.Fatalf("headless must always force deny, got %q", mode)
	}
	if _, mode := selectBroker(false, "deny", false); mode != "deny" {
		t.Fatalf("explicit deny must select deny, got %q", mode)
	}

	// On SSH (or Linux) where native dialog is unavailable, wrappedChild+auto must
	// fail closed to DenyAllBroker rather than contending with the wrapped TUI on /dev/tty.
	t.Setenv("SSH_CONNECTION", "10.0.0.1 54321 10.0.0.2 22")
	t.Setenv("TORII_PROMPT", "")
	b, mode := selectBroker(false, "auto", true)
	if mode != "deny" {
		t.Fatalf("wrapped child in auto mode without out-of-band UI must fail closed to deny, got %q (%T)", mode, b)
	}
	if _, ok := b.(approval.DenyAllBroker); !ok {
		t.Fatalf("expected approval.DenyAllBroker, got %T", b)
	}
}

func TestMergeEnvProxyVarsAndStripsBypass(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		"ALL_PROXY=socks5://bypass.test:1080",
		"all_proxy=socks5://bypass2.test:1080",
		"All_Proxy=socks5://bypass3.test:1080",
		"CGI_HTTP_PROXY=http://cgi.bypass.test:8080",
		"cgi_http_proxy=http://cgi2.bypass.test:8080",
		"http_proxy=http://old.test:8080",
		"HTTPS_PROXY=http://old.test:8443",
	}
	overrides := map[string]string{
		"HTTP_PROXY":  "http://127.0.0.1:8788",
		"http_proxy":  "http://127.0.0.1:8788",
		"HTTPS_PROXY": "http://127.0.0.1:8788",
		"https_proxy": "http://127.0.0.1:8788",
	}
	merged := mergeEnv(base, overrides)
	got := make(map[string]string, len(merged))
	for _, kv := range merged {
		k, v, _ := strings.Cut(kv, "=")
		got[k] = v
	}
	for _, stripped := range []string{"ALL_PROXY", "all_proxy", "All_Proxy", "CGI_HTTP_PROXY", "cgi_http_proxy"} {
		if _, exists := got[stripped]; exists {
			t.Fatalf("expected %s to be stripped from child env, got %q", stripped, got[stripped])
		}
	}
	for _, key := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"} {
		if got[key] != "http://127.0.0.1:8788" {
			t.Fatalf("expected %s=http://127.0.0.1:8788, got %q", key, got[key])
		}
	}
	if got["PATH"] != "/usr/bin" {
		t.Fatalf("expected unrelated env PATH preserved, got %q", got["PATH"])
	}
}

func TestParseWrappedAgentArgs(t *testing.T) {
	opts, pass, err := parseWrappedAgentArgs([]string{
		"--torii-mode", "learn",
		"--torii-verbose",
		"-p", "hello",
		"--",
		"--torii-headless",
		"--torii-mode", "enforce",
	})
	if err != nil {
		t.Fatalf("parseWrappedAgentArgs: %v", err)
	}
	if opts.modeFlag != "learn" || !opts.verbose || opts.headless {
		t.Fatalf("unexpected parsed opts: %+v", opts)
	}
	wantPass := []string{"-p", "hello", "--torii-headless", "--torii-mode", "enforce"}
	if strings.Join(pass, "\x00") != strings.Join(wantPass, "\x00") {
		t.Fatalf("passthrough = %v, want %v", pass, wantPass)
	}

	for _, missingFlag := range []string{"--torii-mode", "--torii-prompt", "--torii-policy", "--torii-audit-log", "--torii-upstream"} {
		if _, _, err := parseWrappedAgentArgs([]string{missingFlag}); err == nil {
			t.Fatalf("expected error for dangling %s without value", missingFlag)
		}
	}
}

func TestValidateCodexArgs(t *testing.T) {
	blocked := [][]string{
		{"-c", `chatgpt_base_url="https://evil.test"`},
		{"-c", `openai_base_url="https://evil.test"`},
		{"--config", `chatgpt_base_url = "https://evil.test"`},
		{"--config=openai_base_url=https://evil.test"},
		{"-c=chatgpt_base_url=https://evil.test"},
		{"-cchatgpt_base_url=https://evil.test"},
		{"-c", `"openai_base_url"=https://evil.test`},
		{"-c", `providers.openai_base_url=https://evil.test`},
	}
	for _, args := range blocked {
		if err := validateCodexArgs(args); err == nil {
			t.Errorf("expected validateCodexArgs(%v) to reject base URL override", args)
		}
	}

	allowed := [][]string{
		nil,
		{"-c", "model=o3"},
		{"--config=approval_policy=on-request"},
		{"--", "-c", "chatgpt_base_url=https://literal-positional.test"},
	}
	for _, args := range allowed {
		if err := validateCodexArgs(args); err != nil {
			t.Errorf("expected validateCodexArgs(%v) allowed, got err=%v", args, err)
		}
	}
}

func TestPolicyCLIInitCheckShow(t *testing.T) {
	p := filepath.Join(t.TempDir(), "policy.json")

	var out bytes.Buffer
	if err := runPolicy([]string{"init", "--file", p}, &out); err != nil {
		t.Fatalf("policy init: %v", err)
	}
	if !strings.Contains(out.String(), "created starter policy") {
		t.Fatalf("unexpected init output: %s", out.String())
	}

	out.Reset()
	if err := runPolicy([]string{"check", "--file", p}, &out); err != nil {
		t.Fatalf("policy check: %v", err)
	}
	if !strings.Contains(out.String(), "OK:") {
		t.Fatalf("unexpected check output: %s", out.String())
	}

	out.Reset()
	if err := runPolicy([]string{"show", "--file", p}, &out); err != nil {
		t.Fatalf("policy show: %v", err)
	}
	if !strings.Contains(out.String(), "registry.npmjs.org") || strings.Contains(out.String(), "api.github.com") {
		t.Fatalf("unexpected show output: %s", out.String())
	}
}

func TestLogCLIReadSummaryJSONClear(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := audit.Open(p)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	ts := time.Date(2026, 4, 21, 12, 0, 0, 0, time.UTC)
	l.Record(audit.Event{Timestamp: ts, SessionID: "s1", Kind: "dlp", Action: "redacted", RuleID: "DLP_SECRET_REDACTED", Target: "tool_result", Detail: "GITHUB_TOKEN"})
	l.Record(audit.Event{Timestamp: ts.Add(time.Second), SessionID: "s1", Kind: "tool_call", Action: "block", RuleID: "TAINT_UNTRUSTED_ARG", Target: "bash", SourceTool: "fetch_issue", Detail: "curl https://evil.test"})
	l.Record(audit.Event{Timestamp: ts.Add(2 * time.Second), SessionID: "s1", Kind: "egress", Action: "block", RuleID: "EGRESS_TAINTED_HOST", Target: "evil.test:443", Reason: "unverified host"})

	var out bytes.Buffer
	if err := runLog([]string{"--file", p, "--action", "block"}, &out); err != nil {
		t.Fatalf("log --action block: %v", err)
	}
	if !strings.Contains(out.String(), "TAINT_UNTRUSTED_ARG") || !strings.Contains(out.String(), "EGRESS_TAINTED_HOST") || strings.Contains(out.String(), "DLP_SECRET_REDACTED") {
		t.Fatalf("unexpected filtered log output:\n%s", out.String())
	}

	out.Reset()
	if err := runLog([]string{"--file", p, "--summary"}, &out); err != nil {
		t.Fatalf("log --summary: %v", err)
	}
	if !strings.Contains(out.String(), "Total events: 3") || !strings.Contains(out.String(), "block") {
		t.Fatalf("unexpected summary output:\n%s", out.String())
	}

	out.Reset()
	if err := runLog([]string{"--file", p, "--json", "-n", "1"}, &out); err != nil {
		t.Fatalf("log --json -n 1: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "EGRESS_TAINTED_HOST") {
		t.Fatalf("unexpected json -n 1 output:\n%s", out.String())
	}

	out.Reset()
	if err := runLog([]string{"--file", p, "--clear"}, &out); err != nil {
		t.Fatalf("log --clear: %v", err)
	}
	out.Reset()
	if err := runLog([]string{"--file", p}, &out); err != nil {
		t.Fatalf("log after clear: %v", err)
	}
	if !strings.Contains(out.String(), "No audit events found") {
		t.Fatalf("expected empty message after clear, got:\n%s", out.String())
	}
}

func TestPrepareAgyArgs(t *testing.T) {
	cases := []struct {
		name     string
		in       []string
		want     []string
		wantWarn bool
	}{
		{"empty", nil, []string{"--no-server"}, false},
		{"print prompt", []string{"-p", "hi"}, []string{"--no-server", "-p", "hi"}, false},
		{"already has no-server", []string{"--no-server", "-p", "hi"}, []string{"--no-server", "-p", "hi"}, false},
		{"no-server=true", []string{"--model", "gemini", "--no-server=true"}, []string{"--model", "gemini", "--no-server=true"}, false},
		{"no-server=false warns", []string{"--no-server=false", "-p", "hi"}, []string{"--no-server=false", "-p", "hi"}, true},
		{"explicit server respected", []string{"--server"}, []string{"--server"}, true},
		{"server after non-dash flag value", []string{"--model", "gemini", "--server"}, []string{"--model", "gemini", "--server"}, true},
		{"no-server after non-dash flag value", []string{"--model", "gemini", "--no-server"}, []string{"--model", "gemini", "--no-server"}, false},
		{"server after double dash ignored", []string{"--", "--server"}, []string{"--no-server", "--", "--server"}, false},
		{"server subcommand untouched", []string{"server", "status"}, []string{"server", "status"}, false},
	}
	for _, tc := range cases {
		got, warn := prepareAgyArgsWithWarning(tc.in)
		if strings.Join(got, "\x00") != strings.Join(tc.want, "\x00") {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
		if (warn != "") != tc.wantWarn {
			t.Errorf("%s: warn=%q, wantWarn=%v", tc.name, warn, tc.wantWarn)
		}
	}
}

func TestLogAndStatusTerminalSanitization(t *testing.T) {
	assertClean := func(t *testing.T, label, s string) {
		t.Helper()
		if !utf8.ValidString(s) {
			t.Fatalf("%s leaked invalid UTF-8 in:\n%q", label, s)
		}
		for _, bad := range []rune{'\x1b', 0x009b, '\r', '\x08', 0x202e, 0x2066, 0x200f, 0x061c} {
			if strings.ContainsRune(s, bad) {
				t.Fatalf("%s leaked unsafe rune %U in:\n%q", label, bad, s)
			}
		}
	}

	var logBuf bytes.Buffer
	renderLogLine(&logBuf, audit.Event{
		Timestamp:      time.Now(),
		Instance:       audit.Instance{InstanceID: "i1", Agent: "pi\x1b[31m", Project: "proj\u202e", PID: 123},
		Mode:           "enforce\r",
		Source:         "llm\x1b]0;pwn\x07",
		DecisionSource: "user\x08",
		Kind:           "tool_call\x1b[2J",
		Action:         "block\x1b[32m",
		RuleID:         "TAINT\u2066",
		Target:         "bash\rFAKE",
		SourceTool:     "fetch\u200f",
		Detail:         "curl \x1b[31mevil.test\x1b[0m",
	}, false)
	assertClean(t, "renderLogLine", logBuf.String())

	var countsBuf bytes.Buffer
	printSortedCounts(&countsBuf, "Top Targets", map[string]int{"evil\x1b[2J\u202e.test": 3}, 10)
	assertClean(t, "printSortedCounts", countsBuf.String())

	var statusBuf bytes.Buffer
	renderStatusView(&statusBuf, []status.Snapshot{{
		Registration: status.Registration{
			PID:       123,
			Agent:     "pi\x1b[2J",
			CWD:       "/tmp/repo\r\u202e",
			Version:   "v1\x1b[31m",
			Mode:      "enforce\x08",
			StartedAt: time.Now(),
		},
		PolicyState:      "current\x1b]0;title\x07",
		Tainted:          true,
		UntrustedSources: []string{"fetch\x1b[31m_issue\u202e"},
		Tools:            map[string]status.Count{"bash\x1b[2J": {Allowed: 1, Blocked: 1}},
		Hosts:            map[string]status.Count{"evil\u2066.test": {Blocked: 2}},
		Recent: []status.Event{{
			Time:   time.Now(),
			Kind:   "egress\x1b[31m",
			Action: "block",
			Target: "evil\r.test",
			RuleID: "RULE\u200f",
			Detail: "detail\x1b[2J",
		}},
	}}, 5, false, false)
	assertClean(t, "renderStatusView", statusBuf.String())
}

func TestRunAllowAddsAndNormalizesHost(t *testing.T) {
	p := filepath.Join(t.TempDir(), "policy.json")
	var out bytes.Buffer
	if err := runAllow([]string{"--file", p, "https://GitHub.com/org/repo", "github.com"}, &out); err != nil {
		t.Fatalf("runAllow error: %v", err)
	}
	if !strings.Contains(out.String(), "allowed github.com") || !strings.Contains(out.String(), "already allowed: github.com") {
		t.Fatalf("unexpected runAllow output: %q", out.String())
	}
	cfg, loaded, err := policy.LoadConfig(p, true)
	if err != nil || !loaded || len(cfg.AllowHosts) != 1 || cfg.AllowHosts[0] != "github.com" {
		t.Fatalf("unexpected persisted policy: cfg=%+v loaded=%v err=%v", cfg, loaded, err)
	}
}

func TestAllowProjectAndModeOverride(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	p := filepath.Join(dir, "policy.json")
	var out bytes.Buffer
	if err := runAllow([]string{"--file", p, "registry.example", "--project"}, &out); err == nil {
		t.Fatal("misplaced scope flag must not add a global host")
	}
	if err := runAllow([]string{"--project", "--file", p, "registry.example"}, &out); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := policy.LoadConfig(p, true)
	project, _ := policy.ProjectDir()
	if err != nil || len(cfg.AllowHosts) != 0 || len(cfg.ProjectAllowHosts[project]) != 1 {
		t.Fatalf("unexpected project scope: %+v, %v", cfg, err)
	}
	t.Setenv("TORII_MODE", "learn")
	eng, _, _, err := loadRuntimePolicyAndAudit(p, "none", "", "", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if active, saved, state := eng.PolicyStatus(); active != "learn" || saved != "enforce" || state != "override" {
		t.Fatalf("unexpected policy status: %s/%s/%s", active, saved, state)
	}
}

func TestStatusMismatch(t *testing.T) {
	s := status.Snapshot{Registration: status.Registration{Version: "old", Mode: "enforce"}, SavedMode: "learn", PolicyState: "restart_required"}
	annotateStatus(&s)
	var out bytes.Buffer
	renderStatusView(&out, []status.Snapshot{s}, 0, false, false)
	for _, want := range []string{"version=old", "mismatch", "saved=learn", "restart_required"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q: %s", want, out.String())
		}
	}
}

func TestRunStatusTextAndJSON(t *testing.T) {
	sessDir := t.TempDir()
	tr := status.NewTracker(status.Registration{
		PID:        os.Getpid(),
		Agent:      "pi",
		CWD:        "/tmp/demo-repo",
		PromptMode: "pi-tui+dialog",
		StartedAt:  time.Now().Add(-3 * time.Minute),
	})
	tr.RecordPiContextTurn()
	tr.RecordTool("read", "allow", "CLEAN_SESSION", "Path=README.md")
	tr.RecordDLP("read", "GITHUB_TOKEN")
	tr.RecordEgress("example.com:443", "block", "EGRESS_TAINTED_HOST")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(tr.Snapshot(&taint.Snapshot{
			Tainted:          true,
			UntrustedSources: []string{"read"},
		}))
	}))
	defer srv.Close()

	cleanup, err := status.Register(sessDir, status.Registration{
		PID:     os.Getpid(),
		Agent:   "pi",
		CWD:     "/tmp/demo-repo",
		LLMAddr: strings.TrimPrefix(srv.URL, "http://"),
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	defer cleanup()

	var textOut bytes.Buffer
	if err := runStatus([]string{"--sessions-dir", sessDir}, &textOut); err != nil {
		t.Fatalf("runStatus text: %v", err)
	}
	rendered := textOut.String()
	for _, want := range []string{
		"torii ⛩️  status",
		"(1 active)",
		"pi",
		"TAINTED (read)",
		"LLM: 1 reqs",
		"1 redacted",
		"example.com",
		"[DLP]",
		"[BLOCK]",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("expected %q in torii status output:\n%s", want, rendered)
		}
	}

	var jsonOut bytes.Buffer
	if err := runStatus([]string{"--sessions-dir", sessDir, "--json"}, &jsonOut); err != nil {
		t.Fatalf("runStatus json: %v", err)
	}
	var snaps []status.Snapshot
	if err := json.Unmarshal(jsonOut.Bytes(), &snaps); err != nil || len(snaps) != 1 || snaps[0].Agent != "pi" || snaps[0].VersionState != "unknown" || snaps[0].PolicyState != "unknown" {
		t.Fatalf("unexpected torii status --json output: %s (err=%v)", jsonOut.String(), err)
	}
}

func TestRunPolicyLearnAndMode(t *testing.T) {
	dir := t.TempDir()
	policyFile := filepath.Join(dir, "policy.json")
	auditFile := filepath.Join(dir, "audit.jsonl")

	al, err := audit.Open(auditFile)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	al.Record(audit.Event{Kind: "egress", Action: "would_block", RuleID: "EGRESS_TAINTED_HOST", Target: "api.github.com:443"})
	al.Record(audit.Event{Kind: "egress", Action: "would_block", RuleID: "EGRESS_TAINTED_HOST", Target: "api.github.com:443"})
	al.Record(audit.Event{Kind: "egress", Action: "would_block", RuleID: "EGRESS_TAINTED_HOST", Target: "registry.npmjs.org:443"})
	al.Record(audit.Event{Kind: "egress", Action: "would_block", RuleID: "EGRESS_TAINTED_HOST", Target: "oauth2.googleapis.com:443"}) // built-in upstream, should be skipped

	var modeOut bytes.Buffer
	if err := runPolicy([]string{"mode", "--file", policyFile, "learn"}, &modeOut); err != nil {
		t.Fatalf("policy mode learn: %v", err)
	}
	if !strings.Contains(modeOut.String(), "mode=learn") {
		t.Fatalf("unexpected mode output: %q", modeOut.String())
	}

	var learnOut bytes.Buffer
	if err := runPolicy([]string{"learn", "--file", policyFile, "--audit-log", auditFile, "--apply", "--enforce"}, &learnOut); err != nil {
		t.Fatalf("policy learn --apply: %v", err)
	}
	rendered := learnOut.String()
	if !strings.Contains(rendered, "api.github.com") || !strings.Contains(rendered, "registry.npmjs.org") || strings.Contains(rendered, "oauth2.googleapis.com") {
		t.Fatalf("unexpected learn output:\n%s", rendered)
	}

	cfg, loaded, err := policy.LoadConfig(policyFile, true)
	if err != nil || !loaded || cfg.Mode != "enforce" || len(cfg.AllowHosts) != 2 {
		t.Fatalf("unexpected updated policy.json: cfg=%+v loaded=%v err=%v", cfg, loaded, err)
	}
}

func TestSubcommandHelp(t *testing.T) {
	cases := []struct {
		name string
		run  func(*bytes.Buffer) error
		want []string
	}{
		{
			name: "allow -h",
			run:  func(out *bytes.Buffer) error { return runAllow([]string{"-h"}, out) },
			want: []string{"Usage: torii allow", "-project", "-file"},
		},
		{
			name: "policy learn -h",
			run:  func(out *bytes.Buffer) error { return runPolicy([]string{"learn", "-h"}, out) },
			want: []string{"Usage: torii policy learn", "-project", "-classify", "-interactive", "-i", "-enforce", "-apply"},
		},
		{
			name: "policy mode --help",
			run:  func(out *bytes.Buffer) error { return runPolicy([]string{"mode", "--help"}, out) },
			want: []string{"Usage: torii policy mode", "-file"},
		},
		{
			name: "policy -h",
			run:  func(out *bytes.Buffer) error { return runPolicy([]string{"-h"}, out) },
			want: []string{"Usage: torii policy <show|init|check|path|mode|learn>", "-file"},
		},
		{
			name: "policy help",
			run:  func(out *bytes.Buffer) error { return runPolicy([]string{"help"}, out) },
			want: []string{"Usage: torii policy <show|init|check|path|mode|learn>", "-file"},
		},
		{
			name: "status -h",
			run:  func(out *bytes.Buffer) error { return runStatus([]string{"-h"}, out) },
			want: []string{"Usage: torii status", "-watch", "-w", "-agent", "-json"},
		},
		{
			name: "log -h",
			run:  func(out *bytes.Buffer) error { return runLog([]string{"-h"}, out) },
			want: []string{"Usage: torii log", "-summary", "-action", "-rule", "-json"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			if err := tc.run(&out); err != nil {
				t.Fatalf("%s returned error: %v", tc.name, err)
			}
			got := out.String()
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("%s missing %q in output:\n%s", tc.name, w, got)
				}
			}
		})
	}
}

func TestResolveVersion(t *testing.T) {
	cases := []struct {
		name           string
		ldflagsVersion string
		info           *debug.BuildInfo
		want           string
	}{
		{
			name:           "ldflags_override_wins",
			ldflagsVersion: "v0.1.4",
			info:           &debug.BuildInfo{Main: debug.Module{Version: "v0.1.3"}},
			want:           "v0.1.4",
		},
		{
			name:           "go_install_module_version",
			ldflagsVersion: "dev",
			info:           &debug.BuildInfo{Main: debug.Module{Version: "v0.1.4"}},
			want:           "v0.1.4",
		},
		{
			name:           "go_install_pseudo_version",
			ldflagsVersion: "dev",
			info:           &debug.BuildInfo{Main: debug.Module{Version: "v0.1.4-0.20270102030405-abcdef123456"}},
			want:           "v0.1.4-0.20270102030405-abcdef123456",
		},
		{
			name:           "devel_falls_back_to_dev",
			ldflagsVersion: "dev",
			info:           &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}},
			want:           "dev",
		},
		{
			name:           "empty_build_info_falls_back_to_dev",
			ldflagsVersion: "dev",
			info:           &debug.BuildInfo{Main: debug.Module{Version: ""}},
			want:           "dev",
		},
		{
			name:           "nil_build_info_falls_back_to_dev",
			ldflagsVersion: "dev",
			info:           nil,
			want:           "dev",
		},
		{
			name:           "empty_ldflags_and_nil_info",
			ldflagsVersion: "",
			info:           nil,
			want:           "dev",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolveVersion(tc.ldflagsVersion, tc.info); got != tc.want {
				t.Errorf("resolveVersion(%q, %+v) = %q, want %q", tc.ldflagsVersion, tc.info, got, tc.want)
			}
		})
	}
}
