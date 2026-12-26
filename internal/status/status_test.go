package status

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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
