package audit

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func TestRecordReadFilterSummarizeAndClear(t *testing.T) {
	p := filepath.Join(t.TempDir(), "nested", "audit.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// Nil receiver must be a safe no-op.
	var nilLogger *Logger
	nilLogger.Record(Event{Kind: "tool_call", Action: "block"})

	base := time.Date(2026, 4, 21, 10, 0, 0, 0, time.UTC)
	events := []Event{
		{Timestamp: base, SessionID: "s1", Kind: "dlp", Action: "redacted", RuleID: "DLP_SECRET_REDACTED", Target: "tool_result", Detail: "GITHUB_TOKEN"},
		{Timestamp: base.Add(time.Second), SessionID: "s1", Kind: "tool_call", Action: "block", RuleID: "TAINT_UNTRUSTED_ARG", Target: "bash", Entity: "host:evil.example", SourceTool: "fetch_issue"},
		{Timestamp: base.Add(2 * time.Second), SessionID: "s2", Kind: "egress", Action: "block", RuleID: "EGRESS_TAINTED_HOST", Target: "evil.example:443"},
		{Timestamp: base.Add(3 * time.Second), SessionID: "s2", Kind: "egress", Action: "allow_session", RuleID: "EGRESS_TAINTED_HOST", Target: "api.github.com:443"},
	}
	for _, ev := range events {
		l.Record(ev)
	}

	all, err := ReadEvents(p, Filter{})
	if err != nil {
		t.Fatalf("ReadEvents: %v", err)
	}
	if len(all) != 4 {
		t.Fatalf("got %d events, want 4", len(all))
	}

	blocks, err := ReadEvents(p, Filter{Action: "block"})
	if err != nil {
		t.Fatalf("ReadEvents(block): %v", err)
	}
	if len(blocks) != 2 {
		t.Fatalf("got %d block events, want 2", len(blocks))
	}

	last2, err := ReadEvents(p, Filter{Last: 2})
	if err != nil {
		t.Fatalf("ReadEvents(last=2): %v", err)
	}
	if len(last2) != 2 || last2[0].Kind != "egress" || last2[1].Action != "allow_session" {
		t.Fatalf("unexpected last2: %+v", last2)
	}

	egressRule, err := ReadEvents(p, Filter{Rule: "egress", Session: "s2"})
	if err != nil {
		t.Fatalf("ReadEvents(rule): %v", err)
	}
	if len(egressRule) != 2 {
		t.Fatalf("got %d egressRule events, want 2", len(egressRule))
	}

	sum := Summarize(all)
	if sum.Total != 4 || sum.ByAction["block"] != 2 || sum.ByRule["EGRESS_TAINTED_HOST"] != 2 {
		t.Fatalf("unexpected summary: %+v", sum)
	}

	if err := Clear(p); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	after, err := ReadEvents(p, Filter{})
	if err != nil {
		t.Fatalf("ReadEvents after clear: %v", err)
	}
	if len(after) != 0 {
		t.Fatalf("expected 0 events after clear, got %d", len(after))
	}
}

func TestConcurrentRecords(t *testing.T) {
	p := filepath.Join(t.TempDir(), "concurrent.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l.Record(Event{SessionID: "s", Kind: "tool_call", Action: "block", RuleID: "TEST", Target: "bash"})
		}()
	}
	wg.Wait()

	got, err := ReadEvents(p, Filter{})
	if err != nil {
		t.Fatalf("ReadEvents: %v", err)
	}
	if len(got) != 20 {
		t.Fatalf("got %d events, want 20", len(got))
	}
}

func TestRecordCapsAllFieldsUTF8Safe(t *testing.T) {
	p := filepath.Join(t.TempDir(), "capped.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	hugeUTF8 := strings.Repeat("🔒日", 2000) // 4000 multi-byte runes (~14 KiB per field)
	l.Record(Event{
		Instance: Instance{
			InstanceID: hugeUTF8,
			Agent:      hugeUTF8,
			Version:    hugeUTF8,
			Project:    hugeUTF8,
			ProjectID:  hugeUTF8,
		},
		Mode:           hugeUTF8,
		Source:         hugeUTF8,
		CallID:         hugeUTF8,
		DecisionSource: hugeUTF8,
		SessionID:      hugeUTF8,
		Kind:           hugeUTF8,
		Action:         hugeUTF8,
		RuleID:         hugeUTF8,
		Target:         hugeUTF8,
		Entity:         hugeUTF8,
		SourceTool:     hugeUTF8,
		Detail:         hugeUTF8,
		Reason:         hugeUTF8,
	})

	events, err := ReadEvents(p, Filter{})
	if err != nil {
		t.Fatalf("ReadEvents: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	ev := events[0]
	for name, val := range map[string]string{
		"Target":     ev.Target,
		"Entity":     ev.Entity,
		"SourceTool": ev.SourceTool,
		"Detail":     ev.Detail,
		"Reason":     ev.Reason,
		"SessionID":  ev.SessionID,
		"Project":    ev.Project,
	} {
		if !utf8.ValidString(val) {
			t.Errorf("%s is not valid UTF-8 after truncation", name)
		}
		if utf8.RuneCountInString(val) > 520 {
			t.Errorf("%s exceeded cap: %d runes", name, utf8.RuneCountInString(val))
		}
	}
}

func TestReadEventsLastRingBuffer(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ring.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	for i := range 200 {
		l.Record(Event{SessionID: "s", Kind: "egress", Action: "block", Target: fmt.Sprintf("host-%03d.test", i)})
	}

	got, err := ReadEvents(p, Filter{Last: 5})
	if err != nil {
		t.Fatalf("ReadEvents(Last: 5): %v", err)
	}
	if len(got) != 5 {
		t.Fatalf("got %d events, want 5", len(got))
	}
	for i, ev := range got {
		want := fmt.Sprintf("host-%03d.test", 195+i)
		if ev.Target != want {
			t.Fatalf("got[%d].Target = %q, want %q", i, ev.Target, want)
		}
	}

	gotOne, err := ReadEvents(p, Filter{Last: 1})
	if err != nil || len(gotOne) != 1 || gotOne[0].Target != "host-199.test" {
		t.Fatalf("ReadEvents(Last: 1): got=%+v err=%v", gotOne, err)
	}

	gotMore, err := ReadEvents(p, Filter{Last: 500})
	if err != nil || len(gotMore) != 200 || gotMore[0].Target != "host-000.test" || gotMore[199].Target != "host-199.test" {
		t.Fatalf("ReadEvents(Last: 500): len=%d err=%v", len(gotMore), err)
	}
}
