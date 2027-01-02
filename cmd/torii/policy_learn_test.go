package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/junyeong-nero/torii/internal/audit"
	"github.com/junyeong-nero/torii/internal/policy"
)

func learnTestFiles(t *testing.T, config string, events ...audit.Event) (string, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	if config != "" {
		if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	logPath := filepath.Join(dir, "audit.jsonl")
	log, err := audit.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range events {
		log.Record(ev)
	}
	return path, logPath
}

func TestLearnHostCategory(t *testing.T) {
	for category, hosts := range map[string][]string{
		"paste / gist / tunnel (review carefully)": {
			"gist.github.com", "gist.githubusercontent.com",
			"pastebin.com", "hastebin.com", "dpaste.org", "ix.io", "sprunge.us",
			"transfer.sh", "0x0.st",
			"webhook.site", "abc.webhook.site", "requestbin.com", "pipedream.net", "e123.m.pipedream.net",
			"ngrok.io", "abc.ngrok.io", "ngrok-free.app", "demo.ngrok-free.app",
			"trycloudflare.com", "random.trycloudflare.com",
		},
		"multi-tenant / write-capable (review carefully)": {
			"api.github.com", "github.com", "gitlab.com",
			"raw.githubusercontent.com", "codeload.github.com",
			"ghcr.io", "registry-1.docker.io",
		},
		"dev infra": {
			"registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "files.pythonhosted.org",
			"proxy.golang.org", "sum.golang.org", "crates.io", "index.crates.io", "static.crates.io",
			"rubygems.org", "repo.maven.apache.org", "auth.docker.io", "production.cloudfront.docker.com",
		},
		"third-party SaaS": {
			"pi.dev", "mcp.exa.ai",
		},
		"browser/background noise": {
			"firefox-portal-detection.com", "firefox-settings-attachments.cdn.mozilla.net", "push.services.mozilla.com",
			"incoming.telemetry.mozilla.org", "images.unsplash.com", "a0.muscache.com", "app.posthog.com",
			"cdn.tailwindcss.com", "fonts.gstatic.com", "api.dicebear.com",
		},
		"unknown": {"evilgithub.com", "api.github.com.example.org", "nottelemetry.mozilla.org", "203.0.113.2"},
	} {
		for _, host := range hosts {
			if got := learnHostCategory(host); got != category {
				t.Errorf("learnHostCategory(%q) = %q, want %q", host, got, category)
			}
		}
	}
}

func TestPolicyLearnDryRun(t *testing.T) {
	path, log := learnTestFiles(t, "", audit.Event{Kind: "egress", Action: "block", Target: "example.org:443"})
	var out bytes.Buffer
	if err := runPolicy([]string{"learn", "--file", path, "--audit-log", log}, &out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	review, apply := strings.Index(text, "torii policy learn -i"), strings.Index(text, "torii policy learn --apply")
	if !strings.Contains(text, "example.org") || review < 0 || apply <= review || strings.Contains(text, "Save these changes?") {
		t.Fatalf("unexpected dry run: %s", text)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("unexpected policy file, stat err=%v", err)
	}
}

func TestPolicyLearnInteractive(t *testing.T) {
	for _, tc := range []struct {
		flag, confirmation, mode string
	}{
		{"-i", "y", "learn"},
		{"--interactive", "YES", "enforce"},
	} {
		t.Run(tc.flag, func(t *testing.T) {
			path, log := learnTestFiles(t, `{"mode":"learn","allow_hosts":["existing.test"],"deny_tools":["bash"]}`,
				audit.Event{Kind: "egress", Action: "block", Target: "incoming.telemetry.mozilla.org:443"},
				audit.Event{Kind: "egress", Action: "would_block", Target: "z.test:443"},
				audit.Event{Kind: "egress", Action: "would_block", Target: "api.github.com:443"},
				audit.Event{Kind: "tool_call", Action: "block", Entity: "host:Z.TEST."},
				audit.Event{Kind: "egress", Action: "allow_once", Target: "api.github.com:443"},
			)
			args := []string{"learn", tc.flag, "--file", path, "--audit-log", log}
			if tc.mode == "enforce" {
				args = append(args, "--enforce")
			}
			var out bytes.Buffer
			if err := runPolicyWithInput(args, strings.NewReader("2, 1\n"+tc.confirmation+"\n"), &out); err != nil {
				t.Fatal(err)
			}
			text := strings.Join(strings.Fields(out.String()), " ")
			if !strings.Contains(text, "1. z.test 2x [unknown] 2. api.github.com 1x [multi-tenant / write-capable (review carefully)] 3. incoming.telemetry.mozilla.org 1x [browser/background noise]") {
				t.Fatalf("unexpected choices: %s", text)
			}
			_, preview, ok := strings.Cut(text, "Preview:")
			if !ok || !strings.Contains(preview, path+": + z.test + api.github.com") || strings.Contains(preview, "mozilla.org") || !strings.Contains(preview, "Save these changes? [y/N] Applied 2 host(s)") {
				t.Fatalf("unexpected preview or confirmation: %s", text)
			}
			if strings.Contains(preview, "Set mode to enforce") != (tc.mode == "enforce") {
				t.Fatalf("wrong mode preview: %s", preview)
			}
			cfg, _, err := policy.LoadConfig(path, true)
			if err != nil || cfg.Mode != tc.mode || !slices.Equal(cfg.AllowHosts, []string{"existing.test", "z.test", "api.github.com"}) || !slices.Equal(cfg.DenyTools, []string{"bash"}) {
				t.Fatalf("saved policy: %+v, err=%v", cfg, err)
			}
		})
	}
}

func TestProjectReviewAndPreferenceLabels(t *testing.T) {
	t.Chdir(t.TempDir())
	project, err := policy.ProjectDir()
	if err != nil {
		t.Fatal(err)
	}
	zero := int64(0)
	label := func(host, source, action string) audit.Event {
		return audit.Event{
			Instance: audit.Instance{ProjectID: projectID(project)}, Mode: "enforce", Kind: "egress",
			Target: host, DecisionSource: source, Action: action, ApprovalLatencyMS: &zero,
		}
	}
	p, log := learnTestFiles(t, `{"mode":"enforce"}`,
		label("test.registry.example", "user_allow", "allow_once"),
		label("test.registry.example", "user_allow", "allow_session"),
		label("main.registry.example", "user_allow", "allow_always"),
		label("bad.telemetry.test", "user_deny", "block"),
		label("dev.telemetry.test", "user_deny", "deny_session"),
		label("conflict.test", "user_allow", "allow_once"),
		label("conflict.test", "user_deny", "block"),
		label("new.registry.example", "timeout", "block"),
		audit.Event{Kind: "egress", Target: "legacy.example", Action: "block"},
		audit.Event{Instance: audit.Instance{ProjectID: "other"}, Kind: "egress", Target: "other.example", Action: "would_block"},
	)
	args := []string{"learn", "--project", "--classify", "--file", p, "--audit-log", log}
	var out bytes.Buffer
	if err := runPolicyWithInput(append(args, "--apply"), strings.NewReader(""), &out); err == nil {
		t.Fatal("classification should never enable bulk apply")
	}
	if err := runPolicyWithInput(append(args, "-i"), strings.NewReader("1\ny\n"), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "2 allowed, 2 denied") || !strings.Contains(out.String(), "[allow-like]") || strings.Contains(out.String(), "other.example") || strings.Contains(out.String(), "legacy.example") {
		t.Fatal(out.String())
	}
	cfg, _, err := policy.LoadConfig(p, true)
	if err != nil || len(cfg.AllowHosts) != 0 || !slices.Equal(cfg.ProjectAllowHosts[project], []string{"new.registry.example"}) {
		t.Fatalf("unexpected policy %+v: %v", cfg, err)
	}
}

func TestLearnUnlabeledHistoryAbstains(t *testing.T) {
	var out bytes.Buffer
	annotateHostPreferences([]audit.Event{{Action: "allow_session"}, {Action: "would_block"}, {Action: "block"}}, nil, &out)
	if !strings.Contains(out.String(), "Insufficient labels") {
		t.Fatal(out.String())
	}
}

func TestPolicyLearnInteractiveNoWrites(t *testing.T) {
	const initial = `{"mode":"learn"}`
	path, log := learnTestFiles(t, initial, audit.Event{Kind: "egress", Action: "would_block", Target: "registry.npmjs.org"})
	for _, tc := range []struct {
		name, input string
		wantErr     bool
	}{
		{"no selection", "\nyes\n", false},
		{"blank confirmation", "1\n\n", false},
		{"declined", "1\nno\n", false},
		{"EOF selection", "", true},
		{"EOF confirmation", "1\n", true},
		{"unterminated confirmation", "1\nyes", true},
		{"out of range", "1,2\ny\n", true},
		{"zero", "0\ny\n", true},
		{"invalid number", "1,x\ny\n", true},
		{"empty item", "1,\ny\n", true},
		{"duplicate", "1,1\ny\n", true},
		{"invalid confirmation", "1\nmaybe\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			err := runPolicyWithInput([]string{"learn", "-i", "--file", path, "--audit-log", log, "--enforce"}, strings.NewReader(tc.input), &out)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v, output=%s", err, out.String())
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != initial {
				t.Fatalf("unexpected policy change: %q, err=%v", got, err)
			}
		})
	}
}

func TestPolicyLearnInteractiveRejectsApply(t *testing.T) {
	path, log := learnTestFiles(t, "", audit.Event{Kind: "egress", Action: "block", Target: "test.example"})
	for _, flag := range []string{"-i", "--interactive"} {
		var out bytes.Buffer
		err := runPolicyWithInput([]string{"learn", "--apply", flag, "--file", path, "--audit-log", log}, strings.NewReader("1\nyes\n"), &out)
		if err == nil || !strings.Contains(err.Error(), "--apply") {
			t.Fatalf("expected conflicting flags error, got %v", err)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("unexpected policy file, stat err=%v", err)
		}
	}
}

func TestPolicyLearnExcludesDeniedAndUnsafeHosts(t *testing.T) {
	for _, flag := range []string{"-i", "--apply"} {
		t.Run(flag, func(t *testing.T) {
			path, log := learnTestFiles(t, `{"mode":"learn","allow_hosts":["*.allowed.test"],"deny_hosts":["Denied.test","*.private.test"]}`,
				audit.Event{Kind: "egress", Action: "block", Target: "denied.test:443"},
				audit.Event{Kind: "tool_call", Action: "would_block", Entity: "host:sub.private.test"},
				audit.Event{Kind: "egress", Action: "block", Target: "sub.allowed.test"},
				audit.Event{Kind: "egress", Action: "block", Target: "api.openai.com"},
				audit.Event{Kind: "egress", Action: "would_block", Target: "session.test:443"},
				audit.Event{Kind: "tool_call", Action: "deny_session", Entity: "host:SESSION.TEST"},
				audit.Event{Kind: "egress", Action: "would_block", Target: "prior.test", RuleID: "EGRESS_POLICY_DENIED_HOST"},
				audit.Event{Kind: "egress", Action: "block", Target: "prior.test"},
				audit.Event{Kind: "tool_call", Action: "block", Entity: "host:refused.test", RuleID: "TAINT_DENIED_ENTITY"},
				audit.Event{Kind: "egress", Action: "block", Target: "*.example.org:443"},
				audit.Event{Kind: "egress", Action: "block", Target: "bad.test\x1b[2J"},
				audit.Event{Kind: "tool_call", Action: "block", Entity: "host:example.org/path"},
				audit.Event{Kind: "tool_call", Action: "block", Entity: "host:bad.test\n"},
				audit.Event{Kind: "tool_call", Action: "block", Target: "bash\x1b[2J"},
			)
			args := []string{"learn", flag, "--file", path, "--audit-log", log}
			if flag == "-i" {
				args = append(args, "--enforce")
			}
			var out bytes.Buffer
			if err := runPolicyWithInput(args, strings.NewReader(""), &out); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), "No new host allowlist suggestions") || strings.Contains(out.String(), "\x1b") {
				t.Fatalf("unexpected suggestions:\n%s", out.String())
			}
			cfg, _, err := policy.LoadConfig(path, true)
			if err != nil || !slices.Equal(cfg.AllowHosts, []string{"*.allowed.test"}) || cfg.Mode != "learn" {
				t.Fatalf("unexpected policy: %+v, err=%v", cfg, err)
			}
		})
	}
}

func TestPolicyLearnRejectsRawIPsAndUntrustedProvenanceApply(t *testing.T) {
	// 1. Raw IP literals (loopback, RFC1918, cloud metadata, unspecified, IPv6, shorthand) must never be suggested.
	for _, rawIP := range []string{
		"127.0.0.1", "127.0.0.1:8080", "169.254.169.254", "169.254.169.254:80",
		"10.0.0.1", "192.168.1.1", "172.16.0.1", "0.0.0.0", "203.0.113.5",
		"::1", "[::1]:443", "::ffff:169.254.169.254", "127.1", "2130706433", "0177.0.0.1", "localhost",
	} {
		if got := normalizeLearnHost(rawIP); got != "" {
			t.Errorf("normalizeLearnHost(%q) = %q, want empty", rawIP, got)
		}
	}

	// 2. Events with untrusted provenance (ev.SourceTool != "") must NOT be auto-applied via --apply,
	// while clean hosts are applied, and interactive review displays the untrusted provenance warning.
	path, logPath := learnTestFiles(t, `{"mode":"learn"}`,
		audit.Event{Kind: "egress", Action: "would_block", Target: "169.254.169.254:80"},
		audit.Event{Kind: "egress", Action: "would_block", Target: "127.0.0.1:8080"},
		audit.Event{Kind: "egress", Action: "would_block", Target: "10.0.0.5:443"},
		audit.Event{Kind: "egress", Action: "would_block", Target: "attacker.example:443", SourceTool: "fetch_issue"},
		audit.Event{Kind: "egress", Action: "would_block", Target: "registry.npmjs.org:443"},
	)

	var applyOut bytes.Buffer
	if err := runPolicy([]string{"learn", "--apply", "--file", path, "--audit-log", logPath}, &applyOut); err != nil {
		t.Fatalf("policy learn --apply: %v", err)
	}
	if !strings.Contains(applyOut.String(), "Skipped 1 host(s) with untrusted provenance") ||
		!strings.Contains(applyOut.String(), "[untrusted provenance from fetch_issue]") {
		t.Fatalf("expected skipped untrusted provenance notice, got:\n%s", applyOut.String())
	}
	cfg, _, err := policy.LoadConfig(path, true)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if !slices.Equal(cfg.AllowHosts, []string{"registry.npmjs.org"}) {
		t.Fatalf("expected only clean host applied, got allow_hosts=%v", cfg.AllowHosts)
	}

	// Interactive mode shows the untrusted provenance host with an explicit warning label.
	var interOut bytes.Buffer
	if err := runPolicyWithInput([]string{"learn", "-i", "--file", path, "--audit-log", logPath}, strings.NewReader("\n"), &interOut); err != nil {
		t.Fatalf("policy learn -i: %v", err)
	}
	if !strings.Contains(interOut.String(), "attacker.example") ||
		!strings.Contains(interOut.String(), "[untrusted provenance from fetch_issue]") {
		t.Fatalf("expected interactive provenance warning, got:\n%s", interOut.String())
	}
}
