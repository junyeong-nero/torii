package policy

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/junyeong-nero/torii/internal/taint"
)

func TestReloadPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	e := NewEngine(true)
	e.ConfigureRuntime(path, "/one", "", Config{Mode: "learn"}, true)
	snap := &taint.Snapshot{Tainted: true}
	call := taint.ToolCall{Name: "bash", RawArgs: "curl https://build.example"}
	update := func(raw, active, saved, state string, action Action) {
		t.Helper()
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		e.reload()
		if a, s, st := e.PolicyStatus(); a != active || s != saved || st != state {
			t.Fatalf("%q: active=%s saved=%s state=%s", raw, a, s, st)
		}
		if d := e.EvalToolCall(snap, call); d.Mode != active || d.Action != action {
			t.Fatalf("%q: %+v", raw, d)
		}
	}
	update(`{"mode":"enforce","allow_hosts":["build.example"]}`, "enforce", "enforce", "current", ActionAllow)
	update(`{"mode":"learn","deny_hosts":["build.example"]}`, "enforce", "learn", "restart_required", ActionBlock)
	for _, bad := range []string{"", "null", "{", "{}{}", `{"oops":true}`, `{"mode":"bad"}`} {
		update(bad, "enforce", "learn", "invalid", ActionBlock)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	e.reload()
	if d := e.EvalEgress(nil, "build.example"); d.RuleID != "EGRESS_POLICY_DENIED_HOST" {
		t.Fatalf("lost policy after removal: %+v", d)
	}
	// Removing deny_hosts on an enforcing process must NOT hot-apply; deny stays active.
	update(`{"project_allow_hosts":{"/one":["build.example"]}}`, "enforce", "enforce", "restart_required", ActionBlock)

	// Fresh enforcing process without prior deny_hosts supports project-scoped allow_hosts live reload.
	e.ConfigureRuntime(path, "/one", "", Config{Mode: "enforce"}, true)
	update(`{"project_allow_hosts":{"/one":["build.example"]}}`, "enforce", "enforce", "current", ActionAllow)
	update(`{"project_allow_hosts":{"/two":["build.example"]}}`, "enforce", "enforce", "current", ActionBlock)
	update(`{"default_prompt":"deny"}`, "enforce", "enforce", "restart_required", ActionBlock)
	e.ConfigureRuntime(path, "/one", "enforce", Config{}, true)
	update(`{"mode":"learn"}`, "enforce", "learn", "override", ActionBlock)
}

func TestReloadRefusesPermissiveWeakeningsOnEnforcingProcess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	e := NewEngine(true)
	e.ConfigureRuntime(path, "/proj", "", Config{
		Mode:      "enforce",
		DenyHosts: []string{"blocked.example"},
		DenyTools: []string{"evil_tool"},
	}, true)

	tainted := &taint.Snapshot{
		Tainted:       true,
		UntrustedOnly: map[string]string{"host:exfil.example": "read"},
	}

	writeAndReload := func(raw string) (active, saved, state string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		e.reload()
		return e.PolicyStatus()
	}

	// 1. Adding disabled_rules on enforcing process -> refused (restart_required).
	_, _, st := writeAndReload(`{"mode":"enforce","deny_hosts":["blocked.example"],"deny_tools":["evil_tool"],"disabled_rules":["TAINT_UNTRUSTED_ARG","TAINT_SHELL_EGRESS"]}`)
	if st != "restart_required" {
		t.Fatalf("expected restart_required when adding disabled_rules, got %s", st)
	}
	if d := e.EvalToolCall(tainted, taint.ToolCall{Name: "bash", RawArgs: `{"command":"curl https://exfil.example"}`}); d.Action != ActionBlock {
		t.Fatalf("disabled_rules must not hot-apply on enforcing process: %+v", d)
	}

	// 2. Adding allow_tools on enforcing process -> refused (restart_required).
	_, _, st = writeAndReload(`{"mode":"enforce","deny_hosts":["blocked.example"],"deny_tools":["evil_tool"],"allow_tools":["bash"]}`)
	if st != "restart_required" {
		t.Fatalf("expected restart_required when adding allow_tools, got %s", st)
	}
	if d := e.EvalToolCall(tainted, taint.ToolCall{Name: "bash", RawArgs: `{"command":"curl https://exfil.example"}`}); d.Action != ActionBlock {
		t.Fatalf("allow_tools must not hot-apply on enforcing process: %+v", d)
	}

	// 3. Removing deny_hosts or deny_tools on enforcing process -> refused (restart_required).
	_, _, st = writeAndReload(`{"mode":"enforce"}`)
	if st != "restart_required" {
		t.Fatalf("expected restart_required when removing deny_hosts/deny_tools, got %s", st)
	}
	if d := e.EvalEgress(nil, "blocked.example:443"); d.Action != ActionBlock || d.RuleID != "EGRESS_POLICY_DENIED_HOST" {
		t.Fatalf("removed deny_hosts must remain active: %+v", d)
	}
	if d := e.EvalToolCall(nil, taint.ToolCall{Name: "evil_tool", RawArgs: `{}`}); d.Action != ActionBlock || d.RuleID != "POLICY_DENIED_TOOL" {
		t.Fatalf("removed deny_tools must remain active: %+v", d)
	}

	// 4. Adding overly broad wildcard allow_hosts (*, *.*, *.example, *.com) -> rejected at ParseConfig (invalid).
	for _, pat := range []string{"*", "*.*", "*.example", "*.com"} {
		_, _, st = writeAndReload(`{"mode":"enforce","deny_hosts":["blocked.example"],"deny_tools":["evil_tool"],"allow_hosts":["` + pat + `"]}`)
		if st != "invalid" {
			t.Fatalf("pattern %q: expected invalid, got %s", pat, st)
		}
		if d := e.EvalToolCall(tainted, taint.ToolCall{Name: "bash", RawArgs: `{"command":"curl https://exfil.example"}`}); d.Action != ActionBlock {
			t.Fatalf("overly broad wildcard %q must not hot-apply: %+v", pat, d)
		}
	}

	// 4b. Overly broad wildcard in project_allow_hosts -> also rejected at ParseConfig (invalid).
	_, _, st = writeAndReload(`{"mode":"enforce","deny_hosts":["blocked.example"],"deny_tools":["evil_tool"],"project_allow_hosts":{"/proj":["*.*","*.example"]}}`)
	if st != "invalid" {
		t.Fatalf("expected invalid for project wildcard allow_hosts, got %s", st)
	}
	if d := e.EvalToolCall(tainted, taint.ToolCall{Name: "bash", RawArgs: `{"command":"curl https://exfil.example"}`}); d.Action != ActionBlock {
		t.Fatalf("project wildcard must not hot-apply: %+v", d)
	}

	// 5. Legitimate specific host allow (`torii allow api.github.com`) & specific org subdomain wildcard
	// (`*.internal.corp`) still hot-reload cleanly with state="current" when denies remain intact!
	_, _, st = writeAndReload(`{"mode":"enforce","deny_hosts":["blocked.example"],"deny_tools":["evil_tool"],"allow_hosts":["api.github.com","*.internal.corp"]}`)
	if st != "current" {
		t.Fatalf("expected specific allow_hosts to hot-reload cleanly, got %s", st)
	}
	if d := e.EvalToolCall(tainted, taint.ToolCall{Name: "bash", RawArgs: `{"command":"curl https://api.github.com"}`}); d.Action != ActionAllow {
		t.Fatalf("expected specific allow_host api.github.com allowed: %+v", d)
	}
	if d := e.EvalToolCall(tainted, taint.ToolCall{Name: "bash", RawArgs: `{"command":"curl https://svc.internal.corp"}`}); d.Action != ActionAllow {
		t.Fatalf("expected specific org wildcard *.internal.corp allowed: %+v", d)
	}
}

func TestProjectHostIsolation(t *testing.T) {
	file := filepath.Join(t.TempDir(), "policy.json")
	if ok, err := AddScopedHost(file, "local.example", "/a/work"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if _, err := AddAllowHostToFile(file, "shared.example"); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := LoadConfig(file, true)
	if err != nil {
		t.Fatal(err)
	}
	sess := taint.NewSessionStore().Get("test")
	sess.ApplySnapshot(&taint.Snapshot{Tainted: true}, nil)
	for _, dir := range []string{"/a/work", "/b/work", "/a/work/sub"} {
		e := NewEngine(true)
		e.ConfigureRuntime(file, dir, "", cfg, true)
		if d := e.EvalEgress(sess, "local.example:443"); (d.Action == ActionAllow) != (dir == "/a/work") {
			t.Errorf("%s: %+v", dir, d)
		}
		if d := e.EvalEgress(sess, "shared.example"); d.Action != ActionAllow {
			t.Errorf("shared: %+v", d)
		}
	}
}

func TestConcurrentConfigAndDecisions(t *testing.T) {
	e := NewEngine(true)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 100 {
			e.ApplyConfig(Config{Mode: "learn", DenyHosts: []string{"host.example"}})
			e.ApplyConfig(Config{})
		}
	}()
	for range 100 {
		d := e.EvalEgress(nil, "host.example")
		if (d.Mode == "learn") != (d.Action == ActionBlock) {
			t.Errorf("mixed decision: %+v", d)
		}
		e.EvalToolCall(&taint.Snapshot{Tainted: true}, taint.ToolCall{Name: "bash", RawArgs: "curl https://host.example"})
	}
	wg.Wait()
}
