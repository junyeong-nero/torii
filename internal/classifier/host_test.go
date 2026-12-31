package classifier

import (
	"strings"
	"testing"
)

func TestTrainInsufficientData(t *testing.T) {
	cases := []struct {
		name            string
		allowed, denied []string
	}{
		{"both-empty", nil, nil},
		{"one-allowed", []string{"api.github.com"}, []string{"ads.tracker.bad", "pixel.tracker.bad"}},
		{"one-denied", []string{"api.github.com", "raw.github.com"}, []string{"ads.tracker.bad"}},
		{"empty-host-allowed", []string{"", "api.github.com"}, []string{"ads.tracker.bad", "pixel.tracker.bad"}},
		{"empty-host-denied", []string{"api.github.com", "raw.github.com"}, []string{"", "ads.tracker.bad"}},
	}
	for _, tc := range cases {
		if m := Train(tc.allowed, tc.denied); m != nil {
			t.Errorf("%s: got non-nil model, want nil", tc.name)
		}
	}

	var nilModel *Model
	if got := nilModel.Hint("api.github.com"); got != "unknown" {
		t.Errorf("nil model Hint = %q, want %q", got, "unknown")
	}
}

func TestHintHeldOutSimilarAndUnknown(t *testing.T) {
	allowed := []string{
		"api.github.com",
		"uploads.github.com",
		"raw.github.com",
		"registry.npmjs.org",
		"docs.npmjs.org",
	}
	denied := []string{
		"ads.doubleclick.net",
		"stats.doubleclick.net",
		"pixel.tracker.bad",
		"telemetry.tracker.bad",
		"metrics.tracker.bad",
	}
	m := Train(allowed, denied)
	if m == nil {
		t.Fatal("Train returned nil for valid training sets")
	}

	cases := []struct {
		host string
		want string
	}{
		{"gist.github.com", "allow-like"},
		{"cdn.npmjs.org", "allow-like"},
		{"click.doubleclick.net", "deny-like"},
		{"events.tracker.bad", "deny-like"},
		{"", "unknown"},
		{"a", "unknown"},
		{"quartz.zebra.museum", "unknown"},
		{"xylophone.fjord.invalid", "unknown"},
	}
	for _, tc := range cases {
		if got := m.Hint(tc.host); got != tc.want {
			t.Errorf("Hint(%q) = %q, want %q", tc.host, got, tc.want)
		}
	}
}

func TestHintSharedSuffixAndConflictingSignal(t *testing.T) {
	allowed := []string{"api-us.corp.example", "api-eu.corp.example", "api-ap.corp.example"}
	denied := []string{"ads-us.corp.example", "ads-eu.corp.example", "ads-ap.corp.example"}
	m := Train(allowed, denied)
	if m == nil {
		t.Fatal("Train returned nil")
	}

	cases := []struct {
		host string
		want string
	}{
		{"api-ca.corp.example", "allow-like"},
		{"ads-ca.corp.example", "deny-like"},
		{"status-ca.corp.example", "unknown"},
	}
	for _, tc := range cases {
		if got := m.Hint(tc.host); got != tc.want {
			t.Errorf("Hint(%q) = %q, want %q", tc.host, got, tc.want)
		}
	}

	tied := Train([]string{"a.example.com", "b.example.com"}, []string{"a.example.com", "b.example.com"})
	if tied == nil {
		t.Fatal("Train returned nil for tied sets")
	}
	for _, host := range []string{"a.example.com", "b.example.com"} {
		if got := tied.Hint(host); got != "unknown" {
			t.Errorf("tied Hint(%q) = %q, want %q", host, got, "unknown")
		}
	}
}

func TestHintClassImbalance(t *testing.T) {
	allowed := []string{
		"svc1.good.example",
		"svc2.good.example",
		"svc3.good.example",
		"svc4.good.example",
		"svc5.good.example",
		"svc6.good.example",
		"svc7.good.example",
		"svc8.good.example",
	}
	denied := []string{
		"ad1.evil.test",
		"ad2.evil.test",
	}
	m := Train(allowed, denied)
	if m == nil {
		t.Fatal("Train returned nil")
	}

	cases := []struct {
		host string
		want string
	}{
		{"svc9.good.example", "allow-like"},
		{"ad9.evil.test", "deny-like"},
		{"quartz.zebra.museum", "unknown"},
	}
	for _, tc := range cases {
		if got := m.Hint(tc.host); got != tc.want {
			t.Errorf("Hint(%q) = %q, want %q", tc.host, got, tc.want)
		}
	}
}

func TestDeterminismAndNoFeedback(t *testing.T) {
	allowed := []string{"api.github.com", "uploads.github.com", "raw.github.com"}
	denied := []string{"ads.tracker.bad", "pixel.tracker.bad", "metrics.tracker.bad"}

	m1 := Train(allowed, denied)
	m2 := Train(allowed, denied)
	if m1 == nil || m2 == nil {
		t.Fatal("Train returned nil")
	}
	if m1.w != m2.w {
		t.Fatal("identical inputs produced different model weights")
	}

	revAllowed := []string{"raw.github.com", "uploads.github.com", "api.github.com"}
	revDenied := []string{"metrics.tracker.bad", "pixel.tracker.bad", "ads.tracker.bad"}
	m3 := Train(revAllowed, revDenied)
	if m3 == nil {
		t.Fatal("Train returned nil on reversed inputs")
	}

	probes := []string{
		"gist.github.com",
		"events.tracker.bad",
		"quartz.zebra.museum",
		strings.Repeat("a", 5000),
	}
	before := m1.w
	for _, h := range probes {
		h1 := m1.Hint(h)
		if h1 != "allow-like" && h1 != "deny-like" && h1 != "unknown" {
			t.Fatalf("Hint(%q) returned invalid label %q", h, h1)
		}
		if h2 := m2.Hint(h); h1 != h2 {
			t.Errorf("Hint(%q) mismatch across identical runs: %q vs %q", h, h1, h2)
		}
		if h3 := m3.Hint(h); h1 != h3 {
			t.Errorf("Hint(%q) mismatch on reversed training order: %q vs %q", h, h1, h3)
		}
		if again := m1.Hint(h); h1 != again {
			t.Errorf("Hint(%q) changed on repeat call: %q vs %q", h, h1, again)
		}
	}
	if m1.w != before {
		t.Fatal("Hint mutated model weights")
	}
}
