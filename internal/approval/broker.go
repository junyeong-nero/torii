package approval

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
)

// Request describes a boundary crossing awaiting developer confirmation.
type Request struct {
	Kind   string // "tool_use" or "egress"
	Target string // tool name or host:port
	RuleID string
	Reason string
	Detail string
}

// Broker decides whether a held action is approved by the developer.
type Broker interface {
	Approve(ctx context.Context, req Request) (bool, error)
}

// DenyAllBroker fails closed on every approval request (headless / benchmark mode).
type DenyAllBroker struct{}

func (DenyAllBroker) Approve(_ context.Context, _ Request) (bool, error) {
	return false, nil
}

// FuncBroker adapts a function to the Broker interface (useful in tests).
type FuncBroker func(ctx context.Context, req Request) (bool, error)

func (f FuncBroker) Approve(ctx context.Context, req Request) (bool, error) {
	return f(ctx, req)
}

// TTYBroker prompts the developer interactively on the controlling terminal.
type TTYBroker struct {
	mu  sync.Mutex
	in  io.Reader
	out io.Writer
}

// NewTTYBroker tries to open /dev/tty so prompts do not collide with child stdout/stderr;
// falls back to nil if no controlling TTY is available (caller should fail closed).
func NewTTYBroker() *TTYBroker {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil
	}
	return &TTYBroker{in: f, out: f}
}

// NewStreamBroker creates an interactive broker backed by custom streams (for tests/demos).
func NewStreamBroker(in io.Reader, out io.Writer) *TTYBroker {
	return &TTYBroker{in: in, out: out}
}

func (b *TTYBroker) Approve(ctx context.Context, req Request) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	fmt.Fprintf(b.out, "\n[torii ⛩️] HOLD (%s) %s\n", req.Kind, req.Target)
	fmt.Fprintf(b.out, "  rule:   %s\n", req.RuleID)
	fmt.Fprintf(b.out, "  reason: %s\n", req.Reason)
	if req.Detail != "" {
		detail := req.Detail
		if len(detail) > 200 {
			detail = detail[:200] + "..."
		}
		fmt.Fprintf(b.out, "  detail: %s\n", detail)
	}
	fmt.Fprintf(b.out, "  allow? [y/N]: ")

	type lineResult struct {
		line string
		err  error
	}
	ch := make(chan lineResult, 1)
	go func() {
		r := bufio.NewReader(b.in)
		line, err := r.ReadString('\n')
		ch <- lineResult{line: line, err: err}
	}()

	select {
	case <-ctx.Done():
		fmt.Fprintf(b.out, "\n[torii] timed out -> denied\n")
		return false, ctx.Err()
	case res := <-ch:
		if res.err != nil && res.line == "" {
			return false, res.err
		}
		ans := strings.TrimSpace(strings.ToLower(res.line))
		return ans == "y" || ans == "yes", nil
	}
}
