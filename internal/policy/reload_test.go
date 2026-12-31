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
	update(`{"project_allow_hosts":{"/one":["build.example"]}}`, "enforce", "enforce", "current", ActionAllow)
	update(`{"project_allow_hosts":{"/two":["build.example"]}}`, "enforce", "enforce", "current", ActionBlock)
	update(`{"default_prompt":"deny"}`, "enforce", "enforce", "restart_required", ActionBlock)
	e.ConfigureRuntime(path, "/one", "enforce", Config{}, true)
	update(`{"mode":"learn"}`, "enforce", "learn", "override", ActionBlock)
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
