//go:build linux

package approval

import (
	"os"
	"syscall"
)

func isTTYFile(f *os.File) bool {
	if f == nil {
		return false
	}
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return (st.Mode() & os.ModeCharDevice) != 0
}

// flushTTYInput discards any unread bytes sitting in the kernel TTY input queue.
func flushTTYInput(f *os.File) {
	if !isTTYFile(f) {
		return
	}
	const (
		tcflsh   = 0x540b
		tciflush = 0
	)
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(tcflsh), uintptr(tciflush))
}
