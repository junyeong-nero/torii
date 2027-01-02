package status

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/junyeong-nero/torii/internal/taint"
)

func TestTrackerCountsRingBufferAndSnapshot(t *testing.T) {
	tr := NewTracker(Registration{
		PID:        1234,
		Agent:      "pi",
		CWD:        "/tmp/proj",
		LLMAddr:    "127.0.0.1:9999",
		EgressAddr: "127.0.0.1:9998",
		PromptMode: "pi-tui+dialog",
		StartedAt:  time.Now().UTC(),
	})

	tr.RecordPiContextTurn()
	tr.RecordTool("read", "allow", "CLEAN_SESSION", `{"path":"README.md"}`)
	tr.RecordDLP("read", "GITHUB_TOKEN")
	tr.RecordTool("bash", "block", "TAINT_UNTRUSTED_ARG", `{"command":"curl https://evil.test"}`)
	tr.RecordEgress("github.com:443", "allow", "EGRESS_POLICY_ALLOWED_HOST")
	tr.RecordEgress("evil.test:443", "block", "EGRESS_TAINTED_HOST")
	tr.RecordPoison("mcp_tool", "POISON_IMPORTANT_OVERRIDE", "<IMPORTANT>")

	// Exceed ring buffer capacity to verify bounded size.
	for i := 0; i < 35; i++ {
		tr.RecordEgress("api.github.com:443", "allow", "EGRESS_TRUSTED_HOST")
	}

	snap := tr.Snapshot(&taint.Snapshot{
		Tainted:          true,
		PrivateAccessed:  true,
		UntrustedSources: []string{"read"},
	})

	if !snap.Tainted || !snap.PrivateAccessed || len(snap.UntrustedSources) != 1 {
		t.Fatalf("unexpected taint state in snapshot: %+v", snap)
	}
	if snap.LLMRequests != 1 || snap.ToolsAllowed != 1 || snap.ToolsBlocked != 1 {
		t.Fatalf("unexpected llm/tool counters: %+v", snap)
	}
	if snap.EgressAllowed != 36 || snap.EgressBlocked != 1 || snap.DLPRedacted != 1 || snap.PoisonStripped != 1 {
		t.Fatalf("unexpected egress/dlp/poison counters: %+v", snap)
	}
	if snap.Hosts["evil.test"].Blocked != 1 || snap.Hosts["github.com"].Allowed != 1 {
		t.Fatalf("unexpected host counts: %+v", snap.Hosts)
	}
	if len(snap.Recent) != maxRecentEvents {
		t.Fatalf("expected ring buffer capped at %d, got %d", maxRecentEvents, len(snap.Recent))
	}
}

func TestRegisterDiscoverAndStalePruning(t *testing.T) {
	dir := t.TempDir()

	tr := NewTracker(Registration{
		PID:   os.Getpid(),
		Agent: "pi",
		CWD:   "/tmp/work",
	})
	tr.RecordTool("read", "allow", "CLEAN_SESSION", "")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/_torii/status" {
			http.NotFound(w, r)
			return
		}
		// A busy session's snapshot can arrive separately from its headers.
		w.(http.Flusher).Flush()
		time.Sleep(10 * time.Millisecond)
		_ = json.NewEncoder(w).Encode(tr.Snapshot(&taint.Snapshot{Tainted: true, UntrustedSources: []string{"read"}}))
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "http://")
	cleanup, err := Register(dir, Registration{
		PID:     os.Getpid(),
		Agent:   "pi",
		CWD:     "/tmp/work",
		LLMAddr: addr,
	})
	if err != nil {
		t.Fatalf("Register error: %v", err)
	}
	defer cleanup()

	// Write a stale registration for a non-existent PID.
	stalePath := filepath.Join(dir, "99999999.json")
	_ = os.WriteFile(stalePath, []byte(`{"pid":99999999,"agent":"claude","llm_addr":"127.0.0.1:1"}`), 0o600)

	snaps := Discover(context.Background(), dir)
	if len(snaps) != 1 || snaps[0].Agent != "pi" || !snaps[0].Tainted || snaps[0].ToolsAllowed != 1 {
		t.Fatalf("unexpected discovered snapshots: %+v", snaps)
	}
	if _, err := os.Stat(stalePath); !os.IsNotExist(err) {
		t.Fatalf("expected stale registration to be pruned, stat err=%v", err)
	}
}

func TestValidateLoopbackAddrAndDiscoverHardening(t *testing.T) {
	badAddrs := []string{
		"",
		"169.254.169.254:80",
		"10.0.0.1:8080",
		"8.8.8.8:443",
		"evil.example:443",
		"127.0.0.1:8080@evil.com",
		"127.0.0.1:8080/extra",
		"127.0.0.1:8080?x=1",
		"127.0.0.1:8080#frag",
		"127.0.0.1:0",
		"127.0.0.1:70000",
		"127.0.0.1:080",
		"127.0.0.1",
		"[::1%25lo0]:8080",
		"127.0.0.1:8080 ",
	}
	for _, addr := range badAddrs {
		if _, ok := validateLoopbackAddr(addr); ok {
			t.Errorf("validateLoopbackAddr(%q) = ok, want rejected", addr)
		}
	}
	for _, addr := range []string{"127.0.0.1:8787", "[::1]:8787", "localhost:8787"} {
		if _, ok := validateLoopbackAddr(addr); !ok {
			t.Errorf("validateLoopbackAddr(%q) = rejected, want ok", addr)
		}
	}

	dir := t.TempDir()

	// 1. Redirect target must never be followed.
	var targetHits atomic.Int32
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		_ = json.NewEncoder(w).Encode(Snapshot{Registration: Registration{PID: os.Getpid(), Agent: "ssrf"}})
	}))
	defer redirectTarget.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTarget.URL, http.StatusFound)
	}))
	defer redirector.Close()

	// 2. Oversized >1 MiB body must be rejected cleanly.
	hugeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"pid":1,"agent":"` + strings.Repeat("a", maxDiscoverBodySize+1024) + `"}`))
	}))
	defer hugeSrv.Close()

	_ = os.WriteFile(filepath.Join(dir, "1.json"), []byte(`{"pid":`+fmt.Sprint(os.Getpid())+`,"llm_addr":"169.254.169.254:80"}`), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "2.json"), []byte(`{"pid":`+fmt.Sprint(os.Getpid())+`,"llm_addr":"`+strings.TrimPrefix(redirector.URL, "http://")+`"}`), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "3.json"), []byte(`{"pid":`+fmt.Sprint(os.Getpid())+`,"llm_addr":"`+strings.TrimPrefix(hugeSrv.URL, "http://")+`"}`), 0o600)

	snaps := Discover(context.Background(), dir)
	if len(snaps) != 0 {
		t.Fatalf("expected 0 snapshots from invalid/redirect/oversized servers, got %+v", snaps)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("Discover followed HTTP redirect (%d hits)", targetHits.Load())
	}
}

func TestTrackerCardinalityCapAndSanitization(t *testing.T) {
	tr := NewTracker(Registration{PID: 1, Agent: "pi"})
	for i := range maxTrackedKeys + 50 {
		tr.RecordTool(fmt.Sprintf("tool-%d", i), "allow", "OK", fmt.Sprintf("detail \x1b[31m%d\x1b[0m\u202e", i))
		tr.RecordEgress(fmt.Sprintf("host-%d.example:443", i), "block", "EGRESS_TAINTED_HOST")
	}

	snap := tr.Snapshot(nil)
	if len(snap.Tools) != maxTrackedKeys+1 {
		t.Fatalf("expected tools capped at %d, got %d", maxTrackedKeys+1, len(snap.Tools))
	}
	if snap.Tools[overflowKey].Allowed != 50 {
		t.Fatalf("expected 50 overflow tool calls in %q, got %+v", overflowKey, snap.Tools[overflowKey])
	}
	if len(snap.Hosts) != maxTrackedKeys+1 {
		t.Fatalf("expected hosts capped at %d, got %d", maxTrackedKeys+1, len(snap.Hosts))
	}
	if snap.Hosts[overflowKey].Blocked != 50 {
		t.Fatalf("expected 50 overflow blocked hosts in %q, got %+v", overflowKey, snap.Hosts[overflowKey])
	}
	for _, ev := range snap.Recent {
		if strings.Contains(ev.Detail, "\x1b") || strings.Contains(ev.Detail, "\u202e") {
			t.Fatalf("unsanitized control/BiDi sequence in recent detail: %q", ev.Detail)
		}
	}
}
