package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/junyeong-nero/torii/internal/audit"
)

func TestWritePiProxyExtension(t *testing.T) {
	path, err := writePiProxyExtension("http://127.0.0.1:9999")
	if err != nil {
		t.Fatalf("writePiProxyExtension: %v", err)
	}
	defer os.Remove(path)

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read extension: %v", err)
	}
	script := string(raw)
	for _, want := range []string{
		`"http://127.0.0.1:9999"`,
		`registerProvider("anthropic"`,
		`registerProvider("openai"`,
		`registerProvider("openrouter"`,
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("expected %q in generated extension:\n%s", want, script)
		}
	}
}

func TestSelectBrokerModes(t *testing.T) {
	if _, mode := selectBroker(true, "dialog", true); mode != "deny" {
		t.Fatalf("headless must always force deny, got %q", mode)
	}
	if _, mode := selectBroker(false, "deny", false); mode != "deny" {
		t.Fatalf("explicit deny must select deny, got %q", mode)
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
	if !strings.Contains(out.String(), "api.github.com") {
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
		name string
		in   []string
		want []string
	}{
		{"empty", nil, []string{"--no-server"}},
		{"print prompt", []string{"-p", "hi"}, []string{"--no-server", "-p", "hi"}},
		{"already has no-server", []string{"--no-server", "-p", "hi"}, []string{"--no-server", "-p", "hi"}},
		{"explicit server respected", []string{"--server"}, []string{"--server"}},
		{"server subcommand untouched", []string{"server", "status"}, []string{"server", "status"}},
	}
	for _, tc := range cases {
		got := prepareAgyArgs(tc.in)
		if strings.Join(got, "\x00") != strings.Join(tc.want, "\x00") {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
