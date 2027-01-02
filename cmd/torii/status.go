package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/junyeong-nero/torii/internal/approval"
	"github.com/junyeong-nero/torii/internal/audit"
	"github.com/junyeong-nero/torii/internal/status"
)

func annotateStatus(s *status.Snapshot) {
	switch s.Version {
	case "":
		s.VersionState = "unknown"
	case effectiveVersion():
		s.VersionState = "current"
	default:
		s.VersionState = "mismatch"
	}
	if s.PolicyState == "" {
		s.PolicyState = "unknown"
	}
}

func runStatus(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	watch := fs.Bool("watch", false, "refresh status continuously")
	watchShort := fs.Bool("w", false, "shorthand for --watch")
	interval := fs.Duration("interval", time.Second, "refresh interval for --watch")
	asJSON := fs.Bool("json", false, "output live snapshots as JSON")
	agentFilter := fs.String("agent", "", "filter by agent/harness name (e.g. pi, claude, codex, agy)")
	recentLimit := fs.Int("recent", 5, "max recent events per session (0 = hide)")
	sessionsDir := fs.String("sessions-dir", "", "override sessions directory (default: ~/.config/torii/sessions)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printFlagHelp(out, fs, "torii status [flags]")
			return nil
		}
		return fmt.Errorf("torii status: %w", err)
	}

	dir := strings.TrimSpace(*sessionsDir)
	if dir == "" {
		dir = status.SessionsDir()
	}
	doWatch := *watch || *watchShort
	if *interval < 200*time.Millisecond {
		*interval = 200 * time.Millisecond
	}
	color := isTerminalWriter(out) && os.Getenv("NO_COLOR") == ""

	renderOnce := func(ctx context.Context) error {
		snaps := status.Discover(ctx, dir)
		for i := range snaps {
			annotateStatus(&snaps[i])
		}
		if f := strings.ToLower(strings.TrimSpace(*agentFilter)); f != "" {
			filtered := snaps[:0]
			for _, s := range snaps {
				if strings.ToLower(s.Agent) == f {
					filtered = append(filtered, s)
				}
			}
			snaps = filtered
		}
		if *asJSON {
			if snaps == nil {
				snaps = []status.Snapshot{}
			}
			raw, err := json.MarshalIndent(snaps, "", "  ")
			if err != nil {
				return err
			}
			fmt.Fprintln(out, string(raw))
			return nil
		}
		if doWatch && color {
			fmt.Fprint(out, "\x1b[2J\x1b[H")
		}
		renderStatusView(out, snaps, *recentLimit, color, doWatch)
		return nil
	}

	if !doWatch {
		return renderOnce(context.Background())
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := renderOnce(ctx); err != nil {
		return err
	}
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := renderOnce(ctx); err != nil {
				return err
			}
		}
	}
}

func renderStatusView(out io.Writer, snaps []status.Snapshot, recentLimit int, color, watching bool) {
	style := func(code, text string) string {
		if !color {
			return text
		}
		return "\x1b[" + code + "m" + text + "\x1b[0m"
	}

	title := style("1", "torii ⛩️  status")
	suffix := fmt.Sprintf("(%d active)", len(snaps))
	if watching {
		suffix += "  " + style("2", "watching · Ctrl+C to quit")
	}
	fmt.Fprintf(out, "%s  %s\n", title, suffix)

	if len(snaps) == 0 {
		fmt.Fprintln(out, "\nNo active torii sessions.")
		fmt.Fprintln(out, "Start a wrapped agent with: torii pi | torii claude | torii codex | torii agy")
		if p := audit.DefaultPath(); p != "" {
			if events, err := audit.ReadEvents(p, audit.Filter{Last: 0}); err == nil && len(events) > 0 {
				sum := audit.Summarize(events)
				fmt.Fprintf(out, "\nAudit log (%s): %d events total  (run `torii log` for details)\n",
					abbreviateHome(p), sum.Total)
			}
		}
		return
	}

	now := time.Now()
	for _, s := range snaps {
		fmt.Fprintln(out)
		stateBadge := style("32", "CLEAN")
		if s.Tainted {
			label := "TAINTED"
			if len(s.UntrustedSources) > 0 {
				cleanSources := make([]string, 0, len(s.UntrustedSources))
				for _, src := range s.UntrustedSources {
					cleanSources = append(cleanSources, approval.SanitizeTerminal(src))
				}
				label += " (" + strings.Join(cleanSources, ", ") + ")"
			}
			stateBadge = style("1;33", label)
		}
		dot := style("32", "●")
		if s.ToolsBlocked > 0 || s.EgressBlocked > 0 {
			dot = style("31", "●")
		} else if s.Tainted {
			dot = style("33", "●")
		}

		agentName := approval.SanitizeTerminal(s.Agent)
		if agentName == "" {
			agentName = "torii"
		}
		modeBadge := ""
		if s.Mode == "learn" {
			modeBadge = " " + style("1;34", "[LEARN]")
		}
		fmt.Fprintf(out, "%s %-8s %s  %-28s  %s%s  %s\n",
			dot,
			style("1;36", agentName),
			style("2", fmt.Sprintf("pid=%d", s.PID)),
			approval.SanitizeTerminal(abbreviateHome(s.CWD)),
			stateBadge,
			modeBadge,
			style("2", "up "+formatDurationShort(now.Sub(s.StartedAt))),
		)

		v := approval.SanitizeTerminal(s.Version)
		switch s.VersionState {
		case "unknown":
			v = "unknown (restart to refresh)"
		case "mismatch":
			v += " (mismatch: CLI " + approval.SanitizeTerminal(effectiveVersion()) + ")"
		}
		mode := approval.SanitizeTerminal(s.Mode)
		policyState := approval.SanitizeTerminal(s.PolicyState)
		savedMode := approval.SanitizeTerminal(s.SavedMode)
		fmt.Fprintf(out, "  version=%s  mode=%s  policy=%s", v, mode, policyState)
		if savedMode != "" && savedMode != mode {
			fmt.Fprintf(out, "  saved=%s", savedMode)
		}
		fmt.Fprintln(out)

		toolsPart := fmt.Sprintf("%d ok", s.ToolsAllowed)
		if s.ToolsBlocked > 0 {
			toolsPart += " / " + style("31", fmt.Sprintf("%d blocked", s.ToolsBlocked))
		}
		egressPart := fmt.Sprintf("%d ok", s.EgressAllowed)
		if s.EgressBlocked > 0 {
			egressPart += " / " + style("31", fmt.Sprintf("%d blocked", s.EgressBlocked))
		}
		dlpPart := fmt.Sprintf("%d redacted", s.DLPRedacted)
		if s.DLPRedacted > 0 {
			dlpPart = style("35", dlpPart)
		}
		learnPart := ""
		if s.WouldBlock > 0 {
			learnPart = " │ Learn: " + style("34", fmt.Sprintf("%d would_block", s.WouldBlock))
		}
		fmt.Fprintf(out, "  LLM: %d reqs │ Tools: %s │ Egress: %s │ DLP: %s%s\n",
			s.LLMRequests, toolsPart, egressPart, dlpPart, learnPart)

		if len(s.Tools) > 0 {
			fmt.Fprintf(out, "  Tools:  %s\n", formatCountSummary(s.Tools, 6, style))
		}
		if len(s.Hosts) > 0 {
			fmt.Fprintf(out, "  Hosts:  %s\n", formatCountSummary(s.Hosts, 6, style))
		}

		if recentLimit > 0 && len(s.Recent) > 0 {
			start := len(s.Recent) - recentLimit
			if start < 0 {
				start = 0
			}
			fmt.Fprintln(out, "  Recent:")
			for _, ev := range s.Recent[start:] {
				ts := ev.Time.Local().Format("15:04:05")
				badge := formatEventBadge(ev, style)
				kind := approval.SanitizeTerminal(ev.Kind)
				target := approval.SanitizeTerminal(ev.Target)
				ruleID := approval.SanitizeTerminal(ev.RuleID)
				detail := approval.SanitizeTerminal(ev.Detail)
				line := fmt.Sprintf("    %s  %-10s %-10s %s", style("2", ts), badge, kind, target)
				if ruleID != "" && (ev.Action == "block" || ev.Action == "deny_session" || ev.Action == "would_block" || ev.Kind == "poison") {
					line += " " + style("2", "("+ruleID+")")
				}
				if detail != "" {
					line += "  " + style("2", detail)
				}
				fmt.Fprintln(out, line)
			}
		}
	}
}

func formatEventBadge(ev status.Event, style func(string, string) string) string {
	switch ev.Kind {
	case "dlp":
		return style("35", "[DLP]")
	case "poison":
		return style("35", "[POISON]")
	}
	switch ev.Action {
	case "block", "deny", "deny_session":
		return style("1;31", "[BLOCK]")
	case "would_block":
		return style("1;34", "[LEARN]")
	case "allow_once", "allow_session", "allow_always":
		return style("36", "[APPROVE]")
	default:
		return style("32", "[ALLOW]")
	}
}

func formatCountSummary(m map[string]status.Count, limit int, style func(string, string) string) string {
	type item struct {
		name  string
		count status.Count
		total int
	}
	items := make([]item, 0, len(m))
	for k, v := range m {
		items = append(items, item{name: k, count: v, total: v.Allowed + v.Blocked})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].count.Blocked != items[j].count.Blocked {
			return items[i].count.Blocked > items[j].count.Blocked
		}
		if items[i].total != items[j].total {
			return items[i].total > items[j].total
		}
		return items[i].name < items[j].name
	})

	extra := 0
	if len(items) > limit {
		extra = len(items) - limit
		items = items[:limit]
	}
	parts := make([]string, 0, len(items)+1)
	for _, it := range items {
		name := approval.SanitizeTerminal(it.name)
		if it.count.Blocked > 0 && it.count.Allowed > 0 {
			parts = append(parts, fmt.Sprintf("%s(%d, %s)", name, it.count.Allowed, style("31", fmt.Sprintf("%d blocked", it.count.Blocked))))
		} else if it.count.Blocked > 0 {
			parts = append(parts, fmt.Sprintf("%s(%s)", name, style("31", fmt.Sprintf("%d blocked", it.count.Blocked))))
		} else {
			parts = append(parts, fmt.Sprintf("%s(%d)", name, it.count.Allowed))
		}
	}
	if extra > 0 {
		parts = append(parts, style("2", fmt.Sprintf("+%d more", extra)))
	}
	return strings.Join(parts, ", ")
}

func abbreviateHome(p string) string {
	if p == "" {
		return ""
	}
	home, err := os.UserHomeDir()
	if err == nil && home != "" && strings.HasPrefix(p, home) {
		return "~" + strings.TrimPrefix(p, home)
	}
	return p
}

func formatDurationShort(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	if m == 0 {
		return fmt.Sprintf("%dh", h)
	}
	return fmt.Sprintf("%dh%dm", h, m)
}
