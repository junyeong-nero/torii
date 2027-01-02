package approval

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const macOSDialogScript = `on run argv
	set dlgTitle to item 1 of argv
	set dlgBody to item 2 of argv
	set dlgTimeout to (item 3 of argv) as integer
	set mode to (item 4 of argv)
	if mode is "host" then
		display dialog dlgBody with title dlgTitle buttons {"Deny", "Always Allow", "Allow Once"} default button "Deny" with icon caution giving up after dlgTimeout
	else if mode is "session" then
		display dialog dlgBody with title dlgTitle buttons {"Deny", "Trust Session", "Allow Once"} default button "Deny" with icon caution giving up after dlgTimeout
	else
		display dialog dlgBody with title dlgTitle buttons {"Deny", "Allow Once"} default button "Deny" with icon caution giving up after dlgTimeout
	end if
end run`

// IsDialogAvailable reports whether macOS native GUI dialogs (osascript) can be shown.
func IsDialogAvailable() bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != "" {
		return false
	}
	_, err := exec.LookPath("osascript")
	return err == nil
}

var (
	ioregScreenLockedRe = regexp.MustCompile(`"?CGSSessionScreenIsLocked"?\s*=\s*(?:Yes|1)\b`)
	ioregOnConsoleRe    = regexp.MustCompile(`"?kCGSSessionOnConsoleKey"?\s*=\s*(?:Yes|1)\b`)
)

// isMacOSScreenLocked returns true when the macOS GUI console screen is locked,
// inactive, or cannot be verified (fail-closed), so remote/headless sessions
// fail fast instead of hanging on an invisible desktop dialog.
func isMacOSScreenLocked(ctx context.Context) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	cctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(cctx, "/usr/sbin/ioreg", "-n", "Root", "-d1").Output()
	if err != nil {
		return true
	}
	return parseIORegScreenLocked(string(out))
}

func parseIORegScreenLocked(out string) bool {
	if ioregScreenLockedRe.MatchString(out) {
		return true
	}
	if !ioregOnConsoleRe.MatchString(out) {
		return true
	}
	return false
}

// DialogBroker shows a native macOS dialog via osascript so wrapped full-screen TUI
// agents (claude, codex, pi) never suffer /dev/tty raw-mode collisions.
type DialogBroker struct {
	mu           sync.Mutex
	Timeout      time.Duration
	runCmd       func(ctx context.Context, args []string) (string, error)
	screenLocked func(ctx context.Context) bool
}

// NewDialogBroker returns a macOS native dialog broker if available, otherwise nil.
func NewDialogBroker() *DialogBroker {
	if !IsDialogAvailable() {
		return nil
	}
	return &DialogBroker{
		Timeout:      DefaultTimeout,
		runCmd:       execOsaScript,
		screenLocked: isMacOSScreenLocked,
	}
}

func execOsaScript(ctx context.Context, args []string) (string, error) {
	cmd := exec.CommandContext(ctx, "osascript", args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (b *DialogBroker) Approve(ctx context.Context, req Request) (Decision, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.screenLocked != nil && b.screenLocked(ctx) {
		return DecisionDeny, ErrScreenLocked
	}

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = b.Timeout
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	secs := int(timeout.Seconds())
	if secs < 1 {
		secs = 1
	}

	title := fmt.Sprintf("torii ⛩️ Hold & Ask (%s)", SanitizeTerminal(req.Kind))
	body := formatDialogBody(req)
	mode := "once"
	if HostFromEntity(req.Entity) != "" {
		mode = "host"
	} else if req.Entity != "" {
		mode = "session"
	}

	// Pass all untrusted request fields via argv so AppleScript injection is impossible.
	args := []string{"-e", macOSDialogScript, "--", title, body, strconv.Itoa(secs), mode}

	waitCtx, cancel := context.WithTimeout(ctx, timeout+5*time.Second)
	defer cancel()

	runner := b.runCmd
	if runner == nil {
		runner = execOsaScript
	}
	out, err := runner(waitCtx, args)
	if waitCtx.Err() != nil {
		return DecisionDeny, wrapContextErr(waitCtx.Err())
	}
	// Keep Deny a normal button so a click is distinguishable from a canceled dialog.
	if err != nil {
		if isDialogUserCanceled(out) {
			return DecisionDeny, fmt.Errorf("%w: %w", ErrCanceled, err)
		}
		return DecisionDeny, fmt.Errorf("%w: %w", ErrUIError, err)
	}
	return parseDialogOutput(out, req.Entity != "", HostFromEntity(req.Entity) != "")
}

func isDialogUserCanceled(out string) bool {
	lower := strings.ToLower(out)
	return strings.Contains(lower, "user canceled") || strings.Contains(lower, "(-128)")
}

func formatDialogBody(req Request) string {
	var sb strings.Builder
	targetLabel := "Tool"
	if req.Kind == "egress" {
		targetLabel = "Host"
	}
	fmt.Fprintf(&sb, "%s: %s\n", targetLabel, SanitizeTerminal(req.Target))

	for _, f := range SummarizeDetail(req.Detail) {
		fmt.Fprintf(&sb, "%s: %s\n", SanitizeTerminal(f.Label), SanitizeTerminal(f.Value))
	}

	fmt.Fprintf(&sb, "Rule: %s\n", SanitizeTerminal(req.RuleID))
	if prov := FormatProvenance(req, false); prov != "" {
		fmt.Fprintf(&sb, "Provenance: %s", SanitizeTerminal(prov))
	}
	return strings.TrimSpace(sb.String())
}

func parseDialogOutput(out string, allowSession, allowAlways bool) (Decision, error) {
	if strings.Contains(out, "gave up:true") {
		return DecisionDeny, ErrTimeout
	}
	if strings.Contains(out, "button returned:Allow Once") {
		return DecisionAllowOnce, nil
	}
	if allowAlways && strings.Contains(out, "button returned:Always Allow") {
		return DecisionAllowAlways, nil
	}
	if allowSession && strings.Contains(out, "button returned:Trust Session") {
		return DecisionAllowSession, nil
	}
	if strings.Contains(out, "button returned:Deny") {
		return DecisionDeny, nil
	}
	return DecisionDeny, fmt.Errorf("%w: unrecognized dialog output", ErrUIError)
}
