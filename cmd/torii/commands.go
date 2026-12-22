package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"sort"
	"strings"

	"github.com/junyeong-nero/torii/internal/audit"
	"github.com/junyeong-nero/torii/internal/policy"
)

func loadRuntimePolicyAndAudit(policyFlag, auditFlag, promptFlag string, headless bool, logger *log.Logger) (*policy.Engine, *audit.Logger, string, error) {
	eng := policy.NewEngine(headless)

	policyPath, explicitPolicy := policy.ResolveConfigPath(policyFlag)
	cfg, loaded, err := policy.LoadConfig(policyPath, explicitPolicy)
	if err != nil {
		return nil, nil, "", err
	}
	if loaded {
		eng.ApplyConfig(cfg)
		if logger != nil {
			logger.Printf("[torii policy] loaded %s (allow_hosts=%d deny_hosts=%d allow_tools=%d deny_tools=%d disabled_rules=%d)",
				policyPath, len(cfg.AllowHosts), len(cfg.DenyHosts), len(cfg.AllowTools), len(cfg.DenyTools), len(cfg.DisabledRules))
		}
	}

	effectivePrompt := strings.TrimSpace(promptFlag)
	if effectivePrompt == "" && cfg.DefaultPrompt != "" {
		effectivePrompt = cfg.DefaultPrompt
	}

	auditPath := audit.ResolvePath(auditFlag, cfg.AuditLog)
	auditLog, err := audit.Open(auditPath)
	if err != nil {
		return nil, nil, "", err
	}

	return eng, auditLog, effectivePrompt, nil
}

func runLog(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	last := fs.Int("last", 30, "maximum number of recent events to show (0 = all)")
	lastShort := fs.Int("n", -1, "shorthand for --last")
	action := fs.String("action", "", "filter by action (block, allow_once, allow_session, deny_session, redacted, stripped)")
	kind := fs.String("kind", "", "filter by kind (tool_call, egress, dlp, poison)")
	rule := fs.String("rule", "", "filter by rule ID substring (e.g. TAINT, EGRESS, DLP)")
	session := fs.String("session", "", "filter by session ID")
	summary := fs.Bool("summary", false, "show aggregate counts by action, rule, and target")
	asJSON := fs.Bool("json", false, "output raw JSONL (or JSON summary with --summary)")
	clearLog := fs.Bool("clear", false, "truncate the audit log file")
	filePath := fs.String("file", "", "audit log file path (default: ~/.config/torii/audit.jsonl)")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("torii log: %w", err)
	}

	limit := *last
	if *lastShort >= 0 {
		limit = *lastShort
	}

	path := *filePath
	if strings.TrimSpace(path) == "" {
		path = audit.DefaultPath()
	}
	if path == "" {
		return fmt.Errorf("audit logging is disabled (TORII_AUDIT_LOG=none); pass --file <path> to read a specific log")
	}

	if *clearLog {
		if err := audit.Clear(path); err != nil {
			return err
		}
		fmt.Fprintf(out, "cleared audit log: %s\n", path)
		return nil
	}

	filter := audit.Filter{
		Session: *session,
		Kind:    *kind,
		Action:  *action,
		Rule:    *rule,
		Last:    limit,
	}
	if *summary {
		// Summaries aggregate over all matching events unless -n was explicitly set.
		if *lastShort < 0 && !flagPassed(fs, "last") {
			filter.Last = 0
		}
	}

	events, err := audit.ReadEvents(path, filter)
	if err != nil {
		return err
	}

	if *summary {
		sum := audit.Summarize(events)
		if *asJSON {
			raw, err := json.MarshalIndent(sum, "", "  ")
			if err != nil {
				return err
			}
			fmt.Fprintln(out, string(raw))
			return nil
		}
		renderLogSummary(out, path, sum)
		return nil
	}

	if *asJSON {
		for _, ev := range events {
			raw, err := json.Marshal(ev)
			if err != nil {
				return err
			}
			fmt.Fprintln(out, string(raw))
		}
		return nil
	}

	if len(events) == 0 {
		fmt.Fprintf(out, "No audit events found (%s)\n", path)
		return nil
	}

	useColor := isTerminalWriter(out)
	for _, ev := range events {
		renderLogLine(out, ev, useColor)
	}
	return nil
}

func renderLogLine(out io.Writer, ev audit.Event, color bool) {
	ts := ev.Timestamp.Local().Format("2006-01-02 15:04:05")
	badge := formatActionBadge(ev.Action, color)
	dimStart, dimEnd, boldStart, boldEnd := "", "", "", ""
	if color {
		dimStart, dimEnd = "\x1b[2m", "\x1b[0m"
		boldStart, boldEnd = "\x1b[1m", "\x1b[0m"
	}

	fmt.Fprintf(out, "%s%s%s  %s  %-9s  %-26s  %s%s%s",
		dimStart, ts, dimEnd,
		badge,
		ev.Kind,
		ev.RuleID,
		boldStart, ev.Target, boldEnd,
	)
	if ev.SourceTool != "" {
		fmt.Fprintf(out, "  %s(from %s)%s", dimStart, ev.SourceTool, dimEnd)
	}
	fmt.Fprintln(out)
	if ev.Detail != "" {
		fmt.Fprintf(out, "                     %sdetail:%s %s\n", dimStart, dimEnd, ev.Detail)
	} else if ev.Reason != "" {
		fmt.Fprintf(out, "                     %sreason:%s %s\n", dimStart, dimEnd, ev.Reason)
	}
}

func formatActionBadge(action string, color bool) string {
	label := fmt.Sprintf("%-13s", strings.ToUpper(action))
	if !color {
		return "[" + strings.TrimSpace(label) + "]" + strings.Repeat(" ", max(0, 13-len(strings.TrimSpace(label))))
	}
	switch strings.ToLower(action) {
	case "block", "deny_session":
		return "\x1b[1;31m" + label + "\x1b[0m"
	case "redacted", "stripped":
		return "\x1b[1;33m" + label + "\x1b[0m"
	case "allow_once", "allow_session":
		return "\x1b[1;32m" + label + "\x1b[0m"
	default:
		return "\x1b[1;36m" + label + "\x1b[0m"
	}
}

func renderLogSummary(out io.Writer, path string, s audit.Summary) {
	fmt.Fprintf(out, "Torii Audit Summary (%s)\n", path)
	fmt.Fprintf(out, "  Total events: %d\n", s.Total)
	if !s.FirstTime.IsZero() {
		fmt.Fprintf(out, "  Window:       %s -> %s\n",
			s.FirstTime.Local().Format("2006-01-02 15:04:05"),
			s.LastTime.Local().Format("2006-01-02 15:04:05"))
	}
	printSortedCounts(out, "By Action", s.ByAction, 10)
	printSortedCounts(out, "By Rule", s.ByRule, 10)
	printSortedCounts(out, "Top Targets", s.ByTarget, 10)
}

func printSortedCounts(out io.Writer, title string, counts map[string]int, maxItems int) {
	if len(counts) == 0 {
		return
	}
	type kv struct {
		k string
		v int
	}
	items := make([]kv, 0, len(counts))
	for k, v := range counts {
		items = append(items, kv{k, v})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].v != items[j].v {
			return items[i].v > items[j].v
		}
		return items[i].k < items[j].k
	})
	fmt.Fprintf(out, "\n%s:\n", title)
	for i, it := range items {
		if i >= maxItems {
			break
		}
		fmt.Fprintf(out, "  %-28s %d\n", it.k, it.v)
	}
}

func runPolicy(args []string, out io.Writer) error {
	sub := "show"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	}

	fs := flag.NewFlagSet("policy "+sub, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	filePath := fs.String("file", "", "policy config file path (default: ~/.config/torii/policy.json)")
	force := fs.Bool("force", false, "overwrite existing policy file (for init)")
	if err := fs.Parse(rest); err != nil {
		return fmt.Errorf("torii policy %s: %w", sub, err)
	}

	path, explicit := policy.ResolveConfigPath(*filePath)
	switch sub {
	case "path":
		if path == "" {
			fmt.Fprintln(out, "(disabled)")
		} else {
			fmt.Fprintln(out, path)
		}
		return nil

	case "init":
		if path == "" {
			return fmt.Errorf("policy path is disabled (TORII_POLICY=none); pass --file <path>")
		}
		if err := policy.WriteStarterConfig(path, *force); err != nil {
			return err
		}
		fmt.Fprintf(out, "created starter policy: %s\n", path)
		return nil

	case "show":
		cfg, loaded, err := policy.LoadConfig(path, explicit)
		if err != nil {
			return err
		}
		if !loaded {
			fmt.Fprintf(out, "# No custom policy file at %s (using built-in defaults).\n# Run `torii policy init` to create one.\n", path)
		} else {
			fmt.Fprintf(out, "# Active policy: %s\n", path)
		}
		raw, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			return err
		}
		fmt.Fprintln(out, string(raw))
		return nil

	case "check":
		cfg, loaded, err := policy.LoadConfig(path, true)
		if err != nil {
			return err
		}
		if !loaded {
			return fmt.Errorf("policy config disabled")
		}
		fmt.Fprintf(out, "OK: %s\n", path)
		fmt.Fprintf(out, "  allow_hosts=%d deny_hosts=%d allow_tools=%d deny_tools=%d extra_sinks=%d extra_sensitive_paths=%d disabled_rules=%d\n",
			len(cfg.AllowHosts), len(cfg.DenyHosts), len(cfg.AllowTools), len(cfg.DenyTools),
			len(cfg.ExtraExternalSinks), len(cfg.ExtraSensitivePaths), len(cfg.DisabledRules))
		return nil

	default:
		return fmt.Errorf("unknown policy subcommand %q (want: show, init, check, path)", sub)
	}
}

func flagPassed(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

func isTerminalWriter(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return (st.Mode() & os.ModeCharDevice) != 0
}
