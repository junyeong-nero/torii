package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/junyeong-nero/torii/internal/approval"
	"github.com/junyeong-nero/torii/internal/egress"
	"github.com/junyeong-nero/torii/internal/policy"
	"github.com/junyeong-nero/torii/internal/proxy"
	"github.com/junyeong-nero/torii/internal/status"
	"github.com/junyeong-nero/torii/internal/taint"
)

// Set at build time via -ldflags "-X main.version=v0.1.0".
var version = "dev"

func resolveVersion(ldflagsVersion string, info *debug.BuildInfo) string {
	v := strings.TrimSpace(ldflagsVersion)
	if v != "" && v != "dev" {
		return v
	}
	if info != nil {
		mv := strings.TrimSpace(info.Main.Version)
		if mv != "" && mv != "(devel)" {
			return mv
		}
	}
	if v != "" {
		return v
	}
	return "dev"
}

func effectiveVersion() string {
	if v := strings.TrimSpace(version); v != "" && v != "dev" {
		return v
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return resolveVersion(version, nil)
	}
	return resolveVersion(version, info)
}

const serverReadHeaderTimeout = 15 * time.Second

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "serve":
		err = runServe(os.Args[2:])
	case "claude":
		err = runWrappedAgent("claude", os.Args[2:])
	case "codex":
		err = runWrappedAgent("codex", os.Args[2:])
	case "pi":
		err = runWrappedAgent("pi", os.Args[2:])
	case "agy":
		err = runWrappedAgent("agy", os.Args[2:])
	case "wrap":
		err = runWrap(os.Args[2:])
	case "log":
		err = runLog(os.Args[2:], os.Stdout)
	case "status":
		err = runStatus(os.Args[2:], os.Stdout)
	case "policy":
		err = runPolicy(os.Args[2:], os.Stdout)
	case "allow":
		err = runAllow(os.Args[2:], os.Stdout)
	case "version", "-v", "--version":
		fmt.Printf("torii %s\n", effectiveVersion())
		return
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}

	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			os.Exit(exitErr.ExitCode())
		}
		fmt.Fprintf(os.Stderr, "torii: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `torii ⛩️ — local flow-based security proxy for AI coding agents

Usage:
  torii serve [flags]            Run standalone LLM API + CONNECT egress proxies
  torii claude [claude args...]  Wrap Claude Code (claude.ai OAuth, API key, or OpenRouter)
  torii codex  [codex args...]   Wrap Codex CLI (ChatGPT OAuth or OPENAI_API_KEY)
  torii pi     [pi args...]      Wrap Pi (routes providers via ephemeral -e extension)
  torii agy    [agy args...]     Wrap Antigravity CLI (routes CLOUD_CODE_URL + --no-server)
  torii wrap -- <cmd> [args...]  Wrap any coding agent with BASE_URL + HTTPS_PROXY
  torii status [-w|--watch]      Inspect live wrapped agents, traffic, hosts & taint state
  torii log [flags]              Inspect persistent security audit log (~/.config/torii/audit.jsonl)
  torii policy <init|show|check|path|mode|learn>  Manage ~/.config/torii/policy.json & adaptive learning
  torii policy learn [-i] [--project] [--classify]
                                 Review host suggestions with optional local preference hints
  torii allow [--project] <host...>  Trust hosts globally or in this launch directory
  torii version                  Print Torii version

Wrapper flags (claude / codex / pi / agy):
  --torii-mode <enforce|learn>   Enforcement mode: enforce (default) or learn (log would_block, keep DLP)
  --torii-headless               Fail closed without interactive prompts
  --torii-prompt <mode>          Approval UX: auto (default), dialog, tty, deny (or TORII_PROMPT)
  --torii-policy <path>          Custom policy.json path (default: ~/.config/torii/policy.json)
  --torii-audit-log <path>       Audit JSONL log path, or "none" to disable (or TORII_AUDIT_LOG)
  --torii-verbose                Log routed LLM & egress decisions (or set TORII_VERBOSE=1)
  --torii-upstream <url>         Override default upstream (e.g. https://openrouter.ai/api)
`)
}

func normalizePromptMode(mode string) string {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		m = strings.ToLower(strings.TrimSpace(os.Getenv("TORII_PROMPT")))
	}
	if m == "" {
		return "auto"
	}
	return m
}

func selectBroker(headless bool, mode string, wrappedChild bool) (approval.Broker, string) {
	if headless {
		return approval.DenyAllBroker{}, "deny"
	}
	m := normalizePromptMode(mode)

	switch m {
	case "deny", "none", "headless":
		return approval.DenyAllBroker{}, "deny"
	case "dialog":
		if d := approval.NewDialogBroker(); d != nil {
			return d, "dialog"
		}
		return approval.DenyAllBroker{}, "deny"
	case "tty":
		if tty := approval.NewTTYBroker(); tty != nil {
			return tty, "tty"
		}
		return approval.DenyAllBroker{}, "deny"
	default: // "auto"
		if wrappedChild {
			// Wrapped full-screen TUI agents own /dev/tty in raw mode; prefer out-of-band
			// UI (native macOS dialog or Pi UI) and fail closed instead of contending on /dev/tty.
			if d := approval.NewDialogBroker(); d != nil {
				return d, "dialog"
			}
			return approval.DenyAllBroker{}, "deny"
		}
		// Standalone torii serve owns its own terminal; prefer rich ANSI TTY cards.
		if tty := approval.NewTTYBroker(); tty != nil {
			return tty, "tty"
		}
		if d := approval.NewDialogBroker(); d != nil {
			return d, "dialog"
		}
		return approval.DenyAllBroker{}, "deny"
	}
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	llmAddr := fs.String("llm-addr", "127.0.0.1:8787", "listen address for the LLM API reverse proxy")
	egressAddr := fs.String("egress-addr", "127.0.0.1:8788", "listen address for the HTTP CONNECT egress proxy")
	upstream := fs.String("upstream", "", "default upstream LLM base URL (optional; /anthropic, /openai, /codex, /openrouter, /cloudcode always work)")
	headless := fs.Bool("headless", false, "fail closed without interactive prompts")
	promptMode := fs.String("prompt", "", "approval prompt mode: auto, tty, dialog, deny")
	modeFlag := fs.String("mode", "", "enforcement mode: enforce (default) or learn (or TORII_MODE)")
	policyPath := fs.String("policy", "", "path to custom policy.json (default: ~/.config/torii/policy.json)")
	auditPath := fs.String("audit-log", "", "path to audit JSONL log, or \"none\" to disable (default: ~/.config/torii/audit.jsonl)")
	verbose := fs.Bool("verbose", os.Getenv("TORII_VERBOSE") != "", "log routed LLM requests and egress decisions")
	if err := fs.Parse(args); err != nil {
		return err
	}

	logger := log.New(os.Stderr, "", log.LstdFlags)
	store := taint.NewSessionStore()
	eng, auditLog, effectivePrompt, err := loadRuntimePolicyAndAudit(*policyPath, *auditPath, *promptMode, *modeFlag, *headless, logger)
	if err != nil {
		return err
	}
	eng.SetStartupGitRemotes(policy.SnapshotGitRemotes(eng.Project()))
	stopWatching := eng.Watch()
	defer stopWatching()
	broker, activePrompt := selectBroker(*headless, effectivePrompt, false)

	lp, err := proxy.NewLLMProxy(store, eng, broker, *upstream)
	if err != nil {
		return err
	}
	lp.Logger = logger
	lp.Verbose = *verbose
	lp.Audit = auditLog
	lp.AllowSessionOverride = true

	ep := egress.NewConnectProxy(store, eng, broker, "default")
	ep.Logger = logger
	ep.Verbose = *verbose
	ep.Audit = auditLog
	ep.AllowSessionOverride = true

	llmLn, err := net.Listen("tcp", *llmAddr)
	if err != nil {
		return fmt.Errorf("listen llm proxy %s: %w", *llmAddr, err)
	}
	egressLn, err := net.Listen("tcp", *egressAddr)
	if err != nil {
		llmLn.Close()
		return fmt.Errorf("listen egress proxy %s: %w", *egressAddr, err)
	}
	eng.SetSelfPorts(listenerPort(llmLn), listenerPort(egressLn))

	reg := runtimeRegistration("serve", activePrompt, llmLn, egressLn, eng, auditLog)
	tracker := status.NewTracker(reg)
	lp.Status = tracker
	ep.Status = tracker
	if unregister, rerr := status.Register(status.SessionsDir(), reg); rerr == nil {
		defer unregister()
	}

	llmSrv := &http.Server{Handler: lp, ReadHeaderTimeout: serverReadHeaderTimeout}
	egressSrv := &http.Server{Handler: ep, ReadHeaderTimeout: serverReadHeaderTimeout}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		_ = llmSrv.Close()
		_ = egressSrv.Close()
	}()

	logger.Printf("[torii ⛩️] LLM proxy listening on    http://%s (prompt=%s)", llmLn.Addr().String(), activePrompt)
	logger.Printf("[torii ⛩️] Egress proxy listening on http://%s", egressLn.Addr().String())
	logger.Printf("  Claude Code: ANTHROPIC_BASE_URL=http://%s/anthropic HTTPS_PROXY=http://%s NO_PROXY=127.0.0.1,localhost claude",
		llmLn.Addr().String(), egressLn.Addr().String())
	logger.Printf("  OpenAI/Eval: OPENAI_BASE_URL=http://%s/openai/v1 HTTPS_PROXY=http://%s",
		llmLn.Addr().String(), egressLn.Addr().String())

	errCh := make(chan error, 2)
	go func() { errCh <- llmSrv.Serve(llmLn) }()
	go func() { errCh <- egressSrv.Serve(egressLn) }()

	err = <-errCh
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

type wrappedAgentOptions struct {
	headless   bool
	verbose    bool
	upstream   string
	promptMode string
	modeFlag   string
	policyPath string
	auditPath  string
}

func parseWrappedAgentArgs(agentArgs []string) (wrappedAgentOptions, []string, error) {
	opts := wrappedAgentOptions{
		verbose: os.Getenv("TORII_VERBOSE") != "",
	}
	var passthrough []string
	for i := 0; i < len(agentArgs); i++ {
		a := agentArgs[i]
		if a == "--" {
			passthrough = append(passthrough, agentArgs[i+1:]...)
			break
		}
		switch {
		case a == "--torii-headless":
			opts.headless = true
		case a == "--torii-verbose":
			opts.verbose = true
		case a == "--torii-mode":
			if i+1 >= len(agentArgs) {
				return opts, nil, fmt.Errorf("flag %s requires a value", a)
			}
			opts.modeFlag = agentArgs[i+1]
			i++
		case strings.HasPrefix(a, "--torii-mode="):
			opts.modeFlag = strings.TrimPrefix(a, "--torii-mode=")
		case a == "--torii-prompt":
			if i+1 >= len(agentArgs) {
				return opts, nil, fmt.Errorf("flag %s requires a value", a)
			}
			opts.promptMode = agentArgs[i+1]
			i++
		case strings.HasPrefix(a, "--torii-prompt="):
			opts.promptMode = strings.TrimPrefix(a, "--torii-prompt=")
		case a == "--torii-policy":
			if i+1 >= len(agentArgs) {
				return opts, nil, fmt.Errorf("flag %s requires a value", a)
			}
			opts.policyPath = agentArgs[i+1]
			i++
		case strings.HasPrefix(a, "--torii-policy="):
			opts.policyPath = strings.TrimPrefix(a, "--torii-policy=")
		case a == "--torii-audit-log":
			if i+1 >= len(agentArgs) {
				return opts, nil, fmt.Errorf("flag %s requires a value", a)
			}
			opts.auditPath = agentArgs[i+1]
			i++
		case strings.HasPrefix(a, "--torii-audit-log="):
			opts.auditPath = strings.TrimPrefix(a, "--torii-audit-log=")
		case a == "--torii-upstream":
			if i+1 >= len(agentArgs) {
				return opts, nil, fmt.Errorf("flag %s requires a value", a)
			}
			opts.upstream = agentArgs[i+1]
			i++
		case strings.HasPrefix(a, "--torii-upstream="):
			opts.upstream = strings.TrimPrefix(a, "--torii-upstream=")
		default:
			passthrough = append(passthrough, a)
		}
	}
	return opts, passthrough, nil
}

func runWrappedAgent(kind string, agentArgs []string) error {
	opts, passthrough, err := parseWrappedAgentArgs(agentArgs)
	if err != nil {
		return err
	}
	return launchChild(kind, kind, passthrough, opts.upstream, opts.headless, opts.verbose, opts.promptMode, opts.modeFlag, opts.policyPath, opts.auditPath)
}

func runWrap(args []string) error {
	fs := flag.NewFlagSet("wrap", flag.ExitOnError)
	upstream := fs.String("upstream", "", "optional default upstream LLM base URL")
	headless := fs.Bool("headless", false, "fail closed without interactive prompts")
	promptMode := fs.String("prompt", "", "approval prompt mode: auto, dialog, tty, deny")
	modeFlag := fs.String("mode", "", "enforcement mode: enforce (default) or learn")
	policyPath := fs.String("policy", "", "path to custom policy.json (default: ~/.config/torii/policy.json)")
	auditPath := fs.String("audit-log", "", "path to audit JSONL log, or \"none\" to disable")
	verbose := fs.Bool("verbose", os.Getenv("TORII_VERBOSE") != "", "log routed LLM requests and egress decisions")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rest := fs.Args()
	if len(rest) == 0 {
		return fmt.Errorf("wrap requires a command, e.g. torii wrap -- pi")
	}
	return launchChild("wrap", rest[0], rest[1:], *upstream, *headless, *verbose, *promptMode, *modeFlag, *policyPath, *auditPath)
}

func launchChild(kind, bin string, args []string, upstream string, headless, verbose bool, promptMode, modeFlag, policyPath, auditPath string) error {
	if kind == "codex" {
		if err := validateCodexArgs(args); err != nil {
			return err
		}
	}
	if kind == "agy" && upstream == "" {
		if existing := strings.TrimSpace(os.Getenv("CLOUD_CODE_URL")); existing != "" {
			upstream = existing
		}
	}

	store := taint.NewSessionStore()
	startupLogger := log.New(os.Stderr, "", 0)
	runtimeLogger := log.New(io.Discard, "", 0)
	if verbose {
		runtimeLogger = startupLogger
	}
	var policyBannerLogger *log.Logger
	if verbose {
		policyBannerLogger = startupLogger
	}
	eng, auditLog, effectivePrompt, err := loadRuntimePolicyAndAudit(policyPath, auditPath, promptMode, modeFlag, headless, policyBannerLogger)
	if err != nil {
		return err
	}
	eng.SetStartupGitRemotes(policy.SnapshotGitRemotes(eng.Project()))
	stopWatching := eng.Watch()
	defer stopWatching()
	promptSetting := normalizePromptMode(effectivePrompt)
	broker, activePrompt := selectBroker(headless, promptSetting, true)

	var piQueue *approval.QueueBroker
	var piAuthToken string
	if kind == "pi" {
		tok, err := randomHex(32)
		if err != nil {
			return fmt.Errorf("generate pi auth token: %w", err)
		}
		piAuthToken = tok
		piQueue = approval.NewQueueBroker(broker)
		if !headless && promptSetting != "deny" && promptSetting != "none" && promptSetting != "headless" && promptSetting != "tty" {
			broker = piQueue
			activePrompt = "pi-tui+" + activePrompt
		}
	} else if !headless && promptSetting == "auto" && activePrompt == "deny" {
		startupLogger.Printf("[torii ⛩️] no out-of-band approval UI available; failing closed on Hold & Ask prompts (run 'torii serve' in a separate pane, or pass '--torii-prompt tty' / '--torii-headless')")
	}

	lp, err := proxy.NewLLMProxy(store, eng, broker, upstream)
	if err != nil {
		return err
	}
	lp.Logger = runtimeLogger
	lp.Verbose = verbose
	lp.Audit = auditLog
	lp.PiAuthToken = piAuthToken
	if piQueue != nil {
		lp.UIQueue = piQueue
		lp.Notify = piQueue.Notify
	}

	ep := egress.NewConnectProxy(store, eng, broker, "default")
	ep.Logger = runtimeLogger
	ep.Verbose = verbose
	ep.Audit = auditLog
	if piQueue != nil {
		ep.Notify = piQueue.Notify
	}

	llmLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer llmLn.Close()

	egressLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer egressLn.Close()
	eng.SetSelfPorts(listenerPort(llmLn), listenerPort(egressLn))

	agentLabel := kind
	if agentLabel == "wrap" || agentLabel == "" {
		agentLabel = filepath.Base(bin)
	}
	reg := runtimeRegistration(agentLabel, activePrompt, llmLn, egressLn, eng, auditLog)
	tracker := status.NewTracker(reg)
	lp.Status = tracker
	ep.Status = tracker
	if unregister, rerr := status.Register(status.SessionsDir(), reg); rerr == nil {
		defer unregister()
	}

	llmSrv := &http.Server{Handler: lp, ReadHeaderTimeout: serverReadHeaderTimeout}
	egressSrv := &http.Server{Handler: ep, ReadHeaderTimeout: serverReadHeaderTimeout}
	go func() { _ = llmSrv.Serve(llmLn) }()
	go func() { _ = egressSrv.Serve(egressLn) }()
	defer llmSrv.Close()
	defer egressSrv.Close()

	llmBase := "http://" + llmLn.Addr().String()
	egressBase := "http://" + egressLn.Addr().String()

	anthropicBase := llmBase + "/anthropic"
	openaiBase := llmBase + "/openai/v1"
	cloudCodeBase := llmBase + "/cloudcode"
	if upstream != "" {
		anthropicBase = llmBase
		openaiBase = llmBase
		cloudCodeBase = llmBase
	}

	envOverrides := map[string]string{
		"ANTHROPIC_BASE_URL": anthropicBase,
		"OPENAI_BASE_URL":    openaiBase,
		"CLOUD_CODE_URL":     cloudCodeBase,
		"HTTPS_PROXY":        egressBase,
		"https_proxy":        egressBase,
		"HTTP_PROXY":         egressBase,
		"http_proxy":         egressBase,
		"NO_PROXY":           "127.0.0.1,localhost",
		"no_proxy":           "127.0.0.1,localhost",
	}

	finalArgs := args
	switch kind {
	case "agy":
		// Run with an embedded language server so CLOUD_CODE_URL and HTTPS_PROXY apply
		// to this session without attaching to an unproxied shared CLI server.
		var agyWarn string
		finalArgs, agyWarn = prepareAgyArgsWithWarning(args)
		if agyWarn != "" {
			startupLogger.Printf("[torii ⛩️] warning: %s", agyWarn)
		}
	case "codex":
		// Route both ChatGPT OAuth subscriptions and OpenAI API-key mode through Torii
		// without modifying ~/.codex/config.toml.
		finalArgs = append([]string{
			"-c", fmt.Sprintf("chatgpt_base_url=%q", llmBase+"/codex"),
			"-c", fmt.Sprintf("openai_base_url=%q", openaiBase),
		}, args...)
		// When no ChatGPT OAuth login exists and OPENAI_API_KEY is available, forward it to
		// CODEX_API_KEY so Codex works out of the box without a subscription.
		if os.Getenv("CODEX_API_KEY") == "" && os.Getenv("OPENAI_API_KEY") != "" && !codexOAuthLoggedIn() {
			envOverrides["CODEX_API_KEY"] = os.Getenv("OPENAI_API_KEY")
		}
	case "pi":
		// Inject a lightweight runtime extension (-e) instead of symlinking PI_CODING_AGENT_DIR
		// so ~/.pi/agent/auth.json stays a real file and vault/auth extensions keep working cleanly.
		extPath, err := writePiProxyExtension(llmBase, piAuthToken)
		if err != nil {
			return fmt.Errorf("prepare pi proxy extension: %w", err)
		}
		defer os.Remove(extPath)
		eng.AddProtectedPath(extPath)
		finalArgs = append([]string{"-e", extPath}, args...)
	}

	cmd := exec.Command(bin, finalArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = mergeEnv(os.Environ(), envOverrides)

	if verbose {
		fmt.Fprintf(os.Stderr, "[torii ⛩️] wrapping %s (mode=%s, llm=%s, egress=%s, prompt=%s)\n", bin, eng.Mode(), llmBase, egressBase, activePrompt)
	}
	return cmd.Run()
}

func validateCodexArgs(args []string) error {
	checkAssignment := func(flagName, assignment string) error {
		key, _, hasEq := strings.Cut(assignment, "=")
		if !hasEq {
			return nil
		}
		k := strings.ToLower(strings.Trim(strings.TrimSpace(key), `"'`))
		if k == "chatgpt_base_url" || k == "openai_base_url" ||
			strings.HasSuffix(k, ".chatgpt_base_url") || strings.HasSuffix(k, ".openai_base_url") {
			return fmt.Errorf("torii codex: overriding %s via %s is not allowed (use --torii-upstream instead)", k, flagName)
		}
		return nil
	}

	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		switch {
		case a == "-c" || a == "--config":
			if i+1 < len(args) {
				if err := checkAssignment(a, args[i+1]); err != nil {
					return err
				}
				i++
			}
		case strings.HasPrefix(a, "--config="):
			if err := checkAssignment("--config", strings.TrimPrefix(a, "--config=")); err != nil {
				return err
			}
		case strings.HasPrefix(a, "-c="):
			if err := checkAssignment("-c", strings.TrimPrefix(a, "-c=")); err != nil {
				return err
			}
		case len(a) > 2 && strings.HasPrefix(a, "-c"):
			if err := checkAssignment("-c", a[2:]); err != nil {
				return err
			}
		}
	}
	return nil
}

func prepareAgyArgs(args []string) []string {
	out, _ := prepareAgyArgsWithWarning(args)
	return out
}

func prepareAgyArgsWithWarning(args []string) ([]string, string) {
	if len(args) > 0 && args[0] == "server" {
		return args, ""
	}
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--no-server" {
			return args, ""
		}
		if strings.HasPrefix(a, "--no-server=") {
			val := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(a, "--no-server=")))
			if val == "true" || val == "1" {
				return args, ""
			}
			return args, fmt.Sprintf("agy flag %q disables embedded --no-server mode and may attach to a shared server outside Torii's proxy", a)
		}
		if a == "--server" || strings.HasPrefix(a, "--server=") {
			return args, fmt.Sprintf("agy flag %q may attach to a shared server outside Torii's proxy", a)
		}
	}
	out := make([]string, 0, len(args)+1)
	out = append(out, "--no-server")
	out = append(out, args...)
	return out, ""
}

func codexOAuthLoggedIn() bool {
	home, err := os.UserHomeDir()
	if err != nil {
		return false
	}
	info, err := os.Stat(filepath.Join(home, ".codex", "auth.json"))
	return err == nil && info.Size() > 0
}

func listenerPort(ln net.Listener) int {
	if ln == nil {
		return 0
	}
	if addr, ok := ln.Addr().(*net.TCPAddr); ok {
		return addr.Port
	}
	return 0
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// writePiProxyExtension writes a tiny ephemeral Pi extension that redirects built-in
// providers through Torii's LLM proxy via pi.registerProvider() and bridges Pi's
// native lifecycle hooks (context, tool_call, tool_result) to Torii's shared
// SessionStore, Policy Engine, DLP, Approval Broker, and Audit Log. That way even
// custom auth/vault extensions using raw TLS sockets get tool checks without
// touching PI_CODING_AGENT_DIR, auth.json, or models.json.
func writePiProxyExtension(llmBase, authToken string) (string, error) {
	f, err := os.CreateTemp("", "torii-pi-proxy-*.mjs")
	if err != nil {
		return "", err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		os.Remove(f.Name())
		return "", err
	}
	script := fmt.Sprintf(`export default function (pi) {
  const base = %q;
  const authToken = %q;
  const authHeaders = { Authorization: "Bearer " + authToken };
  pi.registerProvider("anthropic", { baseUrl: base + "/anthropic" });
  pi.registerProvider("openai", { baseUrl: base + "/openai/v1" });
  pi.registerProvider("openai-codex", { baseUrl: base + "/codex" });
  pi.registerProvider("openrouter", { baseUrl: base + "/openrouter/api/v1" });
  pi.registerProvider("google-gemini-cli", { baseUrl: base + "/cloudcode-prod" });
  pi.registerProvider("google-antigravity", { baseUrl: base + "/cloudcode" });

  const post = async (path, payload, signal) => {
    const res = await fetch(base + path, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...authHeaders,
      },
      body: JSON.stringify(payload),
      signal,
    });
    if (!res.ok) return { ok: false, status: res.status };
    const data = await res.json();
    return { ok: true, data };
  };

  let pollAbort = null;
  let polling = false;
  let contextSyncFailed = false;

  const sanitizeUI = (s) =>
    String(s ?? "")
      .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?/g, "")
      .replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, "")
      .replace(/\u009b[0-?]*[ -/]*[@-~]/g, "")
      .replace(/\x1b[ -/]*[0-~]?/g, "")
      .replace(/[\r\n\t]+/g, " ")
      .replace(/[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, "");

  const formatApprovalPrompt = (ev) => {
    const lines = [];
    lines.push("⛩️ Torii Hold & Ask (" + sanitizeUI(ev.kind || "guard") + ")");
    lines.push((ev.kind === "egress" ? "Host: " : "Tool: ") + sanitizeUI(ev.target || ""));
    if (Array.isArray(ev.detail)) {
      for (const f of ev.detail.slice(0, 3)) {
        if (f && f.Label && f.Value) lines.push(sanitizeUI(f.Label) + ": " + sanitizeUI(f.Value));
      }
    }
    if (ev.rule_id) lines.push("Rule: " + sanitizeUI(ev.rule_id));
    if (ev.source_tool && ev.entity) {
      lines.push("From: " + sanitizeUI(ev.source_tool) + " -> " + sanitizeUI(ev.entity));
    } else if (ev.reason) {
      lines.push("Why: " + sanitizeUI(ev.reason));
    }
    return lines.join("\n");
  };

  const handleApproval = async (ev, ctx) => {
    const options = [];
    const map = new Map();
    const add = (label, value) => {
      options.push(label);
      map.set(label, value);
    };
    add("Deny", "deny");
    add("Allow Once", "allow_once");
    if (ev.host) {
      add("Always Allow " + sanitizeUI(ev.host) + " (policy.json)", "allow_always");
    }
    if (ev.entity) {
      const safeEntity = sanitizeUI(ev.entity);
      add("Trust " + safeEntity + " (this session)", "allow_session");
      add("Always Deny " + safeEntity + " (this session)", "deny_session");
    }
    const timeoutMs = Math.max(5, Number(ev.timeout_sec) || 60) * 1000;
    const started = Date.now();
    let decision = "canceled";
    try {
      const picked = await ctx.ui.select(formatApprovalPrompt(ev), options, {
        timeout: timeoutMs,
        blockedKind: "permission",
      });
      if (picked && map.has(picked)) {
        decision = map.get(picked);
      } else if (Date.now() - started >= timeoutMs) {
        decision = "timeout";
      }
    } catch {
      decision = "ui_error";
    }
    try {
      await post("/_torii/pi/approval", { id: ev.id, decision });
    } catch {}
  };

  const startPoll = (ctx) => {
    if (polling || !ctx || !ctx.hasUI) return;
    polling = true;
    pollAbort = new AbortController();
    (async () => {
      while (pollAbort && !pollAbort.signal.aborted) {
        try {
          const res = await fetch(base + "/_torii/pi/events", {
            headers: authHeaders,
            signal: pollAbort.signal,
          });
          if (res.status === 204) continue;
          if (!res.ok) {
            await new Promise((r) => setTimeout(r, 500));
            continue;
          }
          const ev = await res.json();
          if (!ev || !ev.type) continue;
          if (ev.type === "notify" && ev.message) {
            ctx.ui.notify(sanitizeUI(ev.message), sanitizeUI(ev.level || "warning"));
          } else if (ev.type === "approval" && ev.id) {
            await handleApproval(ev, ctx);
          }
        } catch {
          if (!pollAbort || pollAbort.signal.aborted) break;
          await new Promise((r) => setTimeout(r, 500));
        }
      }
    })();
  };

  pi.on("session_start", async (_event, ctx) => {
    startPoll(ctx);
  });

  pi.on("session_shutdown", async () => {
    if (pollAbort) {
      pollAbort.abort();
      pollAbort = null;
    }
    polling = false;
  });

  pi.on("context", async (event, ctx) => {
    try {
      const res = await post("/_torii/pi/context", { messages: event.messages || [] }, ctx?.signal);
      if (!res || res.ok !== true) {
        contextSyncFailed = true;
        return;
      }
      contextSyncFailed = false;
    } catch {
      contextSyncFailed = true;
    }
  });

  pi.on("tool_call", async (event, ctx) => {
    if (contextSyncFailed) {
      return {
        block: true,
        reason: "[torii] context sync failed (fail-closed)",
      };
    }
    try {
      const res = await post(
        "/_torii/pi/tool_call",
        {
          id: event.toolCallId || "",
          name: event.toolName || "",
          input: event.input ?? {},
        },
        ctx?.signal,
      );
      if (!res || res.ok !== true || !res.data || res.data.allowed !== true) {
        return {
          block: true,
          reason: (res && res.data && res.data.reason) || "[torii] policy check failed (fail-closed)",
        };
      }
    } catch {
      return {
        block: true,
        reason: "[torii] policy check failed (fail-closed)",
      };
    }
  });

  pi.on("tool_result", async (event, ctx) => {
    try {
      const res = await post(
        "/_torii/pi/tool_result",
        {
          id: event.toolCallId || "",
          name: event.toolName || "",
          input: event.input ?? {},
          content: Array.isArray(event.content) ? event.content : [],
        },
        ctx?.signal,
      );
      if (!res || res.ok !== true || !res.data) {
        return {
          content: [{ type: "text", text: "[torii] tool_result check failed (fail-closed)" }],
        };
      }
      if (res.data.modified && Array.isArray(res.data.content)) {
        return { content: res.data.content };
      }
    } catch {
      return {
        content: [{ type: "text", text: "[torii] tool_result check failed (fail-closed)" }],
      };
    }
  });
}
`, llmBase, authToken)
	if _, err := f.WriteString(script); err != nil {
		f.Close()
		os.Remove(f.Name())
		return "", err
	}
	if err := f.Close(); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

func isStrippedProxyBypassEnv(k string) bool {
	return strings.EqualFold(k, "ALL_PROXY") || strings.EqualFold(k, "CGI_HTTP_PROXY")
}

func mergeEnv(base []string, overrides map[string]string) []string {
	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		if _, replaced := overrides[k]; replaced {
			continue
		}
		if isStrippedProxyBypassEnv(k) {
			continue
		}
		out = append(out, kv)
	}
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out
}
