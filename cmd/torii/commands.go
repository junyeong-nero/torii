package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"github.com/junyeong-nero/torii/internal/approval"
	"github.com/junyeong-nero/torii/internal/audit"
	"github.com/junyeong-nero/torii/internal/policy"
	"github.com/junyeong-nero/torii/internal/status"
)

func loadRuntimePolicyAndAudit(policyFlag, auditFlag, promptFlag, modeFlag string, headless bool, logger *log.Logger) (*policy.Engine, *audit.Logger, string, error) {
	eng := policy.NewEngine(headless)

	policyPath, explicitPolicy := policy.ResolveConfigPath(policyFlag)
	cfg, loaded, err := policy.LoadConfig(policyPath, explicitPolicy)
	if err != nil {
		return nil, nil, "", err
	}
	project, err := policy.ProjectDir()
	if err != nil {
		return nil, nil, "", err
	}

	modeVal := strings.ToLower(strings.TrimSpace(modeFlag))
	if modeVal == "" {
		modeVal = strings.ToLower(strings.TrimSpace(os.Getenv("TORII_MODE")))
	}
	switch modeVal {
	case "", "enforce", "learn":
	case "observe", "audit":
		modeVal = "learn"
	default:
		return nil, nil, "", fmt.Errorf("invalid mode %q (want enforce or learn)", modeVal)
	}

	eng.ConfigureRuntime(policyPath, project, modeVal, cfg, loaded)
	if loaded && logger != nil {
		logger.Printf("[torii policy] loaded %s (mode=%s allow_hosts=%d project_hosts=%d deny_hosts=%d)",
			policyPath, eng.Mode(), len(cfg.AllowHosts), len(cfg.ProjectAllowHosts[project]), len(cfg.DenyHosts))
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
	eng.AddProtectedPath(auditPath)
	eng.AddProtectedPath(status.SessionsDir())

	return eng, auditLog, effectivePrompt, nil
}

func projectID(dir string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(dir)))[:24]
}

func runtimeRegistration(agent, prompt string, llm, egress net.Listener, eng *policy.Engine, logger *audit.Logger) status.Registration {
	cwd := eng.Project()
	ver := effectiveVersion()
	reg := status.Registration{
		InstanceID: rand.Text(), Version: ver, PID: os.Getpid(), Agent: agent,
		CWD: cwd, LLMAddr: llm.Addr().String(), EgressAddr: egress.Addr().String(),
		PromptMode: prompt, Mode: eng.Mode(),
	}
	if logger != nil {
		logger.Instance = audit.Instance{
			InstanceID: reg.InstanceID, PID: reg.PID, Version: ver,
			Agent: agent, Project: filepath.Base(cwd), ProjectID: projectID(cwd),
		}
		logger.Mode = eng.Mode
	}
	return reg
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
		if errors.Is(err, flag.ErrHelp) {
			printFlagHelp(out, fs, "torii log [flags]")
			return nil
		}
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

	kind := approval.SanitizeTerminal(ev.Kind)
	ruleID := approval.SanitizeTerminal(ev.RuleID)
	target := approval.SanitizeTerminal(ev.Target)

	fmt.Fprintf(out, "%s%s%s  %s  %-9s  %-26s  %s%s%s",
		dimStart, ts, dimEnd,
		badge,
		kind,
		ruleID,
		boldStart, target, boldEnd,
	)
	if ev.InstanceID != "" {
		fmt.Fprintf(out, "  [%s/%s pid=%d %s %s]",
			approval.SanitizeTerminal(ev.Agent),
			approval.SanitizeTerminal(ev.Project),
			ev.PID,
			approval.SanitizeTerminal(ev.Mode),
			approval.SanitizeTerminal(ev.Source),
		)
	}
	if ev.DecisionSource != "" {
		fmt.Fprintf(out, "  %s", approval.SanitizeTerminal(ev.DecisionSource))
		if ev.ApprovalLatencyMS != nil {
			fmt.Fprintf(out, " (%dms)", *ev.ApprovalLatencyMS)
		}
	}
	if ev.SourceTool != "" {
		fmt.Fprintf(out, "  %s(from %s)%s", dimStart, approval.SanitizeTerminal(ev.SourceTool), dimEnd)
	}
	fmt.Fprintln(out)
	if ev.Detail != "" {
		fmt.Fprintf(out, "                     %sdetail:%s %s\n", dimStart, dimEnd, approval.SanitizeTerminal(ev.Detail))
	} else if ev.Reason != "" {
		fmt.Fprintf(out, "                     %sreason:%s %s\n", dimStart, dimEnd, approval.SanitizeTerminal(ev.Reason))
	}
}

func formatActionBadge(action string, color bool) string {
	clean := approval.SanitizeTerminal(action)
	label := fmt.Sprintf("%-13s", strings.ToUpper(clean))
	if !color {
		return "[" + strings.TrimSpace(label) + "]" + strings.Repeat(" ", max(0, 13-len(strings.TrimSpace(label))))
	}
	switch strings.ToLower(clean) {
	case "block", "deny_session":
		return "\x1b[1;31m" + label + "\x1b[0m"
	case "would_block":
		return "\x1b[1;34m" + label + "\x1b[0m"
	case "redacted", "stripped":
		return "\x1b[1;33m" + label + "\x1b[0m"
	case "allow_once", "allow_session", "allow_always":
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
		fmt.Fprintf(out, "  %-28s %d\n", approval.SanitizeTerminal(it.k), it.v)
	}
}

func runPolicy(args []string, out io.Writer) error {
	return runPolicyWithInput(args, os.Stdin, out)
}

func runPolicyWithInput(args []string, in io.Reader, out io.Writer) error {
	sub := "show"
	explicitSub := false
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		explicitSub = true
		rest = args[1:]
	}

	fs := flag.NewFlagSet("policy "+sub, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	filePath := fs.String("file", "", "policy config file path (default: ~/.config/torii/policy.json)")
	auditFile := fs.String("audit-log", "", "audit JSONL log path (for learn; default: ~/.config/torii/audit.jsonl)")
	force := fs.Bool("force", false, "overwrite existing policy file (for init)")
	var learn learnOptions
	fs.BoolVar(&learn.apply, "apply", false, "write suggested allow_hosts to policy.json (for learn)")
	fs.BoolVar(&learn.enforce, "enforce", false, "also switch mode to enforce when saving learned hosts")
	if sub == "learn" {
		fs.BoolVar(&learn.classify, "classify", false, "show local preference hints from explicit human decisions")
		fs.BoolVar(&learn.project, "project", false, "review and save only for this launch directory")
		fs.BoolVar(&learn.interactive, "interactive", false, "select and confirm hosts before saving")
		fs.BoolVar(&learn.interactive, "i", false, "shorthand for --interactive")
	}
	if sub == "help" {
		printFlagHelp(out, fs, "torii policy <show|init|check|path|mode|learn> [flags]")
		return nil
	}
	if err := fs.Parse(rest); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usageLine := "torii policy <show|init|check|path|mode|learn> [flags]"
			if explicitSub {
				switch sub {
				case "mode":
					usageLine = "torii policy mode [flags] [enforce|learn]"
				default:
					usageLine = "torii policy " + sub + " [flags]"
				}
			}
			printFlagHelp(out, fs, usageLine)
			return nil
		}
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

	case "mode":
		if path == "" {
			return fmt.Errorf("policy path is disabled (TORII_POLICY=none); pass --file <path>")
		}
		if fs.NArg() == 0 {
			cfg, _, err := policy.LoadConfig(path, false)
			if err != nil {
				return err
			}
			m := cfg.Mode
			if m == "" {
				m = "enforce"
			}
			fmt.Fprintf(out, "mode: %s (%s)\n", m, path)
			return nil
		}
		targetMode := strings.ToLower(strings.TrimSpace(fs.Arg(0)))
		if err := policy.SetModeInFile(path, targetMode); err != nil {
			return err
		}
		if targetMode == "observe" || targetMode == "audit" {
			targetMode = "learn"
		}
		fmt.Fprintf(out, "set mode=%s in %s\n", targetMode, path)
		return nil

	case "learn":
		if fs.NArg() != 0 {
			return fmt.Errorf("torii policy learn: unexpected argument %q", fs.Arg(0))
		}
		if learn.interactive && learn.apply {
			return fmt.Errorf("torii policy learn: --interactive (-i) and --apply cannot be combined")
		}
		if learn.classify && learn.apply {
			return fmt.Errorf("torii policy learn: --classify is for review, not --apply")
		}
		return runPolicyLearn(path, *auditFile, learn, in, out)

	default:
		return fmt.Errorf("unknown policy subcommand %q (want: show, init, check, path, mode, learn)", sub)
	}
}

type learnOptions struct {
	apply, enforce, interactive, project, classify bool
}

type learnedHost struct {
	name        string
	count       int
	hint        string
	sourceTools []string
}

func formatProvenanceWarning(tools []string) string {
	if len(tools) == 0 {
		return ""
	}
	return "  [untrusted provenance from " + strings.Join(tools, ", ") + "]"
}

func runPolicyLearn(policyPath, auditFlag string, opts learnOptions, in io.Reader, out io.Writer) error {
	cfg, _, err := policy.LoadConfig(policyPath, false)
	if err != nil {
		return err
	}
	auditPath := audit.ResolvePath(auditFlag, cfg.AuditLog)
	if auditPath == "" {
		return fmt.Errorf("audit logging is disabled; pass --audit-log <path>")
	}
	events, err := audit.ReadEvents(auditPath, audit.Filter{})
	if err != nil {
		return err
	}

	project := ""
	if opts.project {
		project, err = policy.ProjectDir()
		if err != nil {
			return err
		}
		id := projectID(project)
		filtered := events[:0]
		for _, ev := range events {
			if ev.ProjectID == id {
				filtered = append(filtered, ev)
			}
		}
		events = filtered
		fmt.Fprintf(out, "Project scope: %s (unscoped legacy events excluded)\n", project)
	}
	eng := policy.NewEngine(true)
	eng.ConfigureRuntime(policyPath, project, "", cfg, true)

	deniedHosts := make(map[string]bool)
	hostCounts := make(map[string]int)
	hostSources := make(map[string]map[string]struct{})
	otherRuleCounts := make(map[string]int)
	totalInspected := 0

	for _, ev := range events {
		if ev.Action != "would_block" && ev.Action != "block" && ev.Action != "deny_session" && ev.Action != "deny" {
			continue
		}
		totalInspected++
		rawHost := ev.Target
		if ev.Kind != "egress" {
			if strings.IndexFunc(ev.Entity, unicode.IsControl) >= 0 {
				continue
			}
			rawHost = approval.HostFromEntity(ev.Entity)
		}
		if rawHost == "" {
			key := ev.RuleID + " (" + ev.Target + ")"
			if strings.IndexFunc(key, func(r rune) bool { return !unicode.IsPrint(r) }) == -1 {
				otherRuleCounts[key]++
			}
			continue
		}
		host := normalizeLearnHost(rawHost)
		if host == "" {
			continue
		}
		if isExplicitHostDenial(ev) {
			deniedHosts[host] = true
		}
		if src := strings.TrimSpace(approval.SanitizeTerminal(ev.SourceTool)); src != "" {
			if hostSources[host] == nil {
				hostSources[host] = make(map[string]struct{})
			}
			hostSources[host][src] = struct{}{}
		}
		hostCounts[host]++
	}

	hosts := make([]learnedHost, 0, len(hostCounts))
	for h, c := range hostCounts {
		// With no session, only hosts not covered by policy or built-ins reach EGRESS_NO_SESSION.
		if deniedHosts[h] || eng.EvalEgress(nil, h).RuleID != "EGRESS_NO_SESSION" {
			continue
		}
		var srcs []string
		for src := range hostSources[h] {
			srcs = append(srcs, src)
		}
		sort.Strings(srcs)
		hosts = append(hosts, learnedHost{name: h, count: c, sourceTools: srcs})
	}
	sort.Slice(hosts, func(i, j int) bool {
		if hosts[i].count != hosts[j].count {
			return hosts[i].count > hosts[j].count
		}
		return hosts[i].name < hosts[j].name
	})

	fmt.Fprintf(out, "Torii Policy Learn (%s)\n", auditPath)
	fmt.Fprintf(out, "  Reviewed %d blocked/would_block events\n", totalInspected)
	if opts.classify {
		annotateHostPreferences(events, hosts, out)
	}

	if len(hosts) == 0 {
		fmt.Fprintln(out, "\nNo new host allowlist suggestions found.")
	} else if !opts.interactive {
		fmt.Fprintln(out, "\nSuggested allow_hosts:")
		for _, it := range hosts {
			fmt.Fprintf(out, "  %-32s %dx%s%s\n", it.name, it.count, it.hint, formatProvenanceWarning(it.sourceTools))
		}
	}

	if len(otherRuleCounts) > 0 {
		printSortedCounts(out, "Other non-host events (review manually)", otherRuleCounts, 10)
	}

	if opts.apply || opts.interactive {
		if policyPath == "" {
			return fmt.Errorf("policy path is disabled; pass --file <path>")
		}
		if opts.interactive {
			hosts, err = reviewLearnHosts(in, out, policyPath, hosts, opts.enforce)
			if err != nil || len(hosts) == 0 {
				return err
			}
		} else {
			// Bulk --apply must never silently allowlist hosts introduced via untrusted tool provenance.
			var cleanHosts []learnedHost
			var skippedUntrusted []learnedHost
			for _, it := range hosts {
				if len(it.sourceTools) > 0 {
					skippedUntrusted = append(skippedUntrusted, it)
					continue
				}
				cleanHosts = append(cleanHosts, it)
			}
			if len(skippedUntrusted) > 0 {
				fmt.Fprintf(out, "\nSkipped %d host(s) with untrusted provenance (review interactively with `torii policy learn -i`):\n", len(skippedUntrusted))
				for _, it := range skippedUntrusted {
					fmt.Fprintf(out, "  %-32s%s\n", it.name, formatProvenanceWarning(it.sourceTools))
				}
			}
			hosts = cleanHosts
		}
		addedCount := 0
		for _, it := range hosts {
			added, err := policy.AddScopedHost(policyPath, it.name, project)
			if err != nil {
				return err
			}
			if added {
				addedCount++
			}
		}
		fmt.Fprintf(out, "\nApplied %d host(s) to %s\n", addedCount, policyPath)
		if opts.enforce {
			if err := policy.SetModeInFile(policyPath, "enforce"); err != nil {
				return err
			}
			fmt.Fprintf(out, "Switched mode to enforce in %s\n", policyPath)
		}
		return nil
	}

	if len(hosts) > 0 {
		fmt.Fprintln(out, "\nNext steps:")
		if opts.project {
			fmt.Fprintln(out, "  Review and select hosts:        torii policy learn --project -i")
			return nil
		}
		fmt.Fprintln(out, "  Review and select hosts:        torii policy learn -i")
		fmt.Fprintln(out, "  Apply all suggestions:          torii policy learn --apply")
		fmt.Fprintln(out, "  Apply and switch to enforce:    torii policy learn --apply --enforce")
		fmt.Fprintln(out, "  Or allow selectively:           torii allow <host>")
	}
	return nil
}

func runAllow(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("allow", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	filePath := fs.String("file", "", "policy.json path (default: ~/.config/torii/policy.json)")
	local := fs.Bool("project", false, "scope to wrappers launched from this directory")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printFlagHelp(out, fs, "torii allow [--file <path>] [--project] <host> [<host2>...]")
			return nil
		}
		return fmt.Errorf("torii allow: %w", err)
	}
	hosts := fs.Args()
	if len(hosts) == 0 {
		return fmt.Errorf("usage: torii allow [--file <path>] [--project] <host> [<host2>...]")
	}
	path, _ := policy.ResolveConfigPath(*filePath)
	if path == "" {
		return fmt.Errorf("policy config disabled (TORII_POLICY=none); pass --file <path>")
	}
	// flag stops at the first host. Never silently turn a misplaced --project into a global grant.
	for _, host := range hosts {
		if strings.HasPrefix(strings.TrimSpace(host), "-") {
			return fmt.Errorf("torii allow: put flags before hosts (torii allow --project <host>)")
		}
	}
	project := ""
	if *local {
		var err error
		project, err = policy.ProjectDir()
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "Project scope: %s\n", project)
	}
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		// Strip scheme/path if user pasted a URL like https://github.com/org/repo.
		if idx := strings.Index(h, "://"); idx != -1 {
			h = h[idx+3:]
		}
		if idx := strings.IndexAny(h, "/:"); idx != -1 {
			h = h[:idx]
		}
		added, err := policy.AddScopedHost(path, h, project)
		if err != nil {
			return err
		}
		if added {
			fmt.Fprintf(out, "allowed %s in %s\n", strings.ToLower(h), path)
		} else {
			fmt.Fprintf(out, "already allowed: %s (%s)\n", strings.ToLower(h), path)
		}
	}
	return nil
}

func printFlagHelp(out io.Writer, fs *flag.FlagSet, usageLine string) {
	fmt.Fprintf(out, "Usage: %s\n\nFlags:\n", usageLine)
	fs.SetOutput(out)
	fs.PrintDefaults()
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
