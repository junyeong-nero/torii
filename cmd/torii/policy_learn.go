package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/junyeong-nero/torii/internal/approval"
	"github.com/junyeong-nero/torii/internal/audit"
	"github.com/junyeong-nero/torii/internal/classifier"
	"github.com/junyeong-nero/torii/internal/taint"
)

// Use one vote per host. Neither automatic blocks nor the model's own output
// are training labels. Discard hosts with conflicting human decisions.
func annotateHostPreferences(events []audit.Event, hosts []learnedHost, out io.Writer) {
	votes := make(map[string]int)
	for _, ev := range events {
		if ev.Mode != "enforce" || ev.ApprovalLatencyMS == nil {
			continue
		}
		raw := approval.HostFromEntity(ev.Entity)
		if ev.Kind == "egress" {
			raw = ev.Target
		} else if ev.Kind != "tool_call" {
			continue
		}
		h := normalizeLearnHost(raw)
		if h == "" || net.ParseIP(h) != nil {
			continue
		}
		switch ev.DecisionSource {
		case approval.SourceUserAllow:
			if ev.Action == "allow_once" || ev.Action == "allow_session" || ev.Action == "allow_always" {
				votes[h] |= 1
			}
		case approval.SourceUserDeny:
			if ev.Action == "block" || ev.Action == "deny_session" {
				votes[h] |= 2
			}
		}
	}
	var allowed, denied []string
	for h, vote := range votes {
		switch vote {
		case 1:
			allowed = append(allowed, h)
		case 2:
			denied = append(denied, h)
		}
	}
	sort.Strings(allowed)
	sort.Strings(denied)
	fmt.Fprintf(out, "  Reviewed labels: %d allowed, %d denied (distinct hosts)\n", len(allowed), len(denied))
	model := classifier.Train(allowed, denied)
	if model == nil {
		fmt.Fprintln(out, "  Insufficient labels: need at least two hosts per class. No hints shown.")
		return
	}
	fmt.Fprintln(out, "  Local name similarity only, not a safety verdict.")
	for i := range hosts {
		hosts[i].hint = "  [" + model.Hint(hosts[i].name) + "]"
	}
}

func isExplicitHostDenial(ev audit.Event) bool {
	if ev.DecisionSource == approval.SourceUserDeny {
		return true
	}
	switch ev.RuleID {
	case "POLICY_DENIED_HOST", "EGRESS_POLICY_DENIED_HOST", "EGRESS_DENIED_HOST", "TAINT_DENIED_ENTITY":
		return true
	}
	return ev.Action == "deny_session" || ev.Action == "deny"
}

var learnHostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Audit targets are untrusted. Only promote concrete DNS hostnames — never
// policy patterns, single-label local names, or raw IP literals (loopback,
// RFC1918, cloud metadata, or public IPs).
func normalizeLearnHost(raw string) string {
	if strings.IndexFunc(raw, func(r rune) bool { return r <= ' ' || r >= 127 }) >= 0 {
		return ""
	}
	if h, port, err := net.SplitHostPort(raw); err == nil {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return ""
		}
		raw = h
	}
	if strings.ContainsAny(raw, "[]:") {
		return ""
	}
	host := taint.NormalizeHost(raw)
	if host == "" || len(host) > 253 {
		return ""
	}
	if net.ParseIP(host) != nil {
		return ""
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return ""
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return ""
	}
	for _, label := range labels {
		if !learnHostLabel.MatchString(label) {
			return ""
		}
	}
	// Reject all-numeric final labels (catches legacy IPv4 shorthand like 127.1 or 0177.0.0.1).
	if isAllDigits(labels[len(labels)-1]) {
		return ""
	}
	return host
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func learnHostCategory(host string) string {
	switch host {
	case "gist.github.com", "gist.githubusercontent.com",
		"pastebin.com", "hastebin.com", "dpaste.org", "ix.io", "sprunge.us",
		"transfer.sh", "0x0.st",
		"webhook.site", "requestbin.com", "pipedream.net",
		"ngrok.io", "ngrok-free.app", "trycloudflare.com":
		return "paste / gist / tunnel (review carefully)"
	case "api.github.com", "github.com", "gitlab.com",
		"raw.githubusercontent.com", "codeload.github.com",
		"ghcr.io", "registry-1.docker.io":
		return "multi-tenant / write-capable (review carefully)"
	case "registry.npmjs.org", "registry.yarnpkg.com",
		"pypi.org", "files.pythonhosted.org",
		"proxy.golang.org", "sum.golang.org",
		"crates.io", "index.crates.io", "static.crates.io",
		"rubygems.org", "repo.maven.apache.org",
		"auth.docker.io", "production.cloudfront.docker.com":
		return "dev infra"
	case "mcp.exa.ai", "pi.dev":
		return "third-party SaaS"
	case "firefox-portal-detection.com", "firefox-settings-attachments.cdn.mozilla.net", "detectportal.firefox.com",
		"aus5.mozilla.org", "telemetry.mozilla.org", "content-signature-2.cdn.mozilla.net",
		"clients2.google.com", "clients4.google.com", "safebrowsing.googleapis.com", "update.googleapis.com",
		"images.unsplash.com", "a0.muscache.com", "app.posthog.com", "cdn.tailwindcss.com", "fonts.gstatic.com", "api.dicebear.com":
		return "browser/background noise"
	}
	if strings.HasSuffix(host, ".ngrok.io") ||
		strings.HasSuffix(host, ".ngrok-free.app") ||
		strings.HasSuffix(host, ".trycloudflare.com") ||
		strings.HasSuffix(host, ".pipedream.net") ||
		strings.HasSuffix(host, ".webhook.site") {
		return "paste / gist / tunnel (review carefully)"
	}
	if strings.HasSuffix(host, ".telemetry.mozilla.org") || strings.HasSuffix(host, ".services.mozilla.com") {
		return "browser/background noise"
	}
	return "unknown"
}

func reviewLearnHosts(in io.Reader, out io.Writer, path string, hosts []learnedHost, enforce bool) ([]learnedHost, error) {
	if len(hosts) == 0 {
		return nil, nil
	}
	r := bufio.NewReader(in)
	w := bufio.NewWriter(out)
	readAnswer := func() (string, error) {
		if err := w.Flush(); err != nil {
			return "", err
		}
		line, err := r.ReadString('\n')
		if err != nil {
			return "", fmt.Errorf("policy review aborted; no changes saved: %w", err)
		}
		return strings.TrimSpace(line), nil
	}

	fmt.Fprintln(w, "\nSuggested allow_hosts (categories are hints only):")
	for i, host := range hosts {
		fmt.Fprintf(w, "  %d. %-32s %dx  [%s]%s%s\n",
			i+1, host.name, host.count, learnHostCategory(host.name), host.hint, formatProvenanceWarning(host.sourceTools))
	}
	fmt.Fprint(w, "Select host numbers separated by commas (none selected; Enter to cancel): ")
	answer, err := readAnswer()
	if err != nil {
		return nil, err
	}
	if answer == "" {
		fmt.Fprintln(out, "No changes saved.")
		return nil, nil
	}
	chosen := make([]bool, len(hosts))
	for _, item := range strings.Split(answer, ",") {
		item = strings.TrimSpace(item)
		n, err := strconv.Atoi(item)
		if err != nil || n < 1 || n > len(hosts) || strconv.Itoa(n) != item || chosen[n-1] {
			return nil, fmt.Errorf("invalid host selection %q; no changes saved", item)
		}
		chosen[n-1] = true
	}

	var selected []learnedHost
	fmt.Fprintf(w, "\nPreview: add to allow_hosts in %s:\n", path)
	for i, host := range hosts {
		if chosen[i] {
			selected = append(selected, host)
			fmt.Fprintf(w, "  + %s\n", host.name)
		}
	}
	if enforce {
		fmt.Fprintln(w, "  Set mode to enforce")
	}
	fmt.Fprint(w, "Save these changes? [y/N] ")
	answer, err = readAnswer()
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(answer) {
	case "y", "yes":
		return selected, nil
	case "", "n", "no":
		fmt.Fprintln(out, "No changes saved.")
		return nil, nil
	default:
		return nil, fmt.Errorf("invalid confirmation; no changes saved")
	}
}
