package approval

import (
	"context"
	"fmt"
	"os"
	"os/exec"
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
	set allowSession to (item 4 of argv)
	if allowSession is "1" then
		display dialog dlgBody with title dlgTitle buttons {"Deny", "Trust Session", "Allow Once"} default button "Deny" cancel button "Deny" with icon caution giving up after dlgTimeout
	else
		display dialog dlgBody with title dlgTitle buttons {"Deny", "Allow Once"} default button "Deny" cancel button "Deny" with icon caution giving up after dlgTimeout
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

// DialogBroker shows a native macOS dialog via osascript so wrapped full-screen TUI
// agents (claude, codex, pi) never suffer /dev/tty raw-mode collisions.
type DialogBroker struct {
	mu      sync.Mutex
	Timeout time.Duration
	runCmd  func(ctx context.Context, args []string) (string, error)
}

// NewDialogBroker returns a macOS native dialog broker if available, otherwise nil.
func NewDialogBroker() *DialogBroker {
	if !IsDialogAvailable() {
		return nil
	}
	return &DialogBroker{
		Timeout: DefaultTimeout,
		runCmd:  execOsaScript,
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

	title := fmt.Sprintf("torii ⛩️ Hold & Ask (%s)", req.Kind)
	body := formatDialogBody(req)
	allowSession := "0"
	if req.Entity != "" {
		allowSession = "1"
	}

	// Pass all untrusted request fields via argv so AppleScript injection is impossible.
	args := []string{"-e", macOSDialogScript, "--", title, body, strconv.Itoa(secs), allowSession}

	waitCtx, cancel := context.WithTimeout(ctx, timeout+5*time.Second)
	defer cancel()

	runner := b.runCmd
	if runner == nil {
		runner = execOsaScript
	}
	out, err := runner(waitCtx, args)
	if waitCtx.Err() != nil {
		return DecisionDeny, waitCtx.Err()
	}
	// Clicking "Deny" or pressing Esc exits osascript with status 1 ("User canceled").
	// Treat any non-zero exit or unrecognized output as fail-closed Deny.
	if err != nil {
		return DecisionDeny, nil
	}
	return parseDialogOutput(out, req.Entity != ""), nil
}

func formatDialogBody(req Request) string {
	var sb strings.Builder
	targetLabel := "Tool"
	if req.Kind == "egress" {
		targetLabel = "Host"
	}
	fmt.Fprintf(&sb, "%s: %s\n", targetLabel, req.Target)

	for _, f := range SummarizeDetail(req.Detail) {
		fmt.Fprintf(&sb, "%s: %s\n", f.Label, f.Value)
	}

	fmt.Fprintf(&sb, "Rule: %s\n", req.RuleID)
	if prov := FormatProvenance(req, false); prov != "" {
		fmt.Fprintf(&sb, "Provenance: %s", prov)
	}
	return strings.TrimSpace(sb.String())
}

func parseDialogOutput(out string, allowSession bool) Decision {
	if strings.Contains(out, "gave up:true") {
		return DecisionDeny
	}
	if strings.Contains(out, "button returned:Allow Once") {
		return DecisionAllowOnce
	}
	if allowSession && strings.Contains(out, "button returned:Trust Session") {
		return DecisionAllowSession
	}
	return DecisionDeny
}
