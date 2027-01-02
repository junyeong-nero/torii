//go:build darwin

package approval

import (
	"os"
	"syscall"
	"unsafe"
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
	which := int32(syscall.TCIFLUSH)
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TIOCFLUSH), uintptr(unsafe.Pointer(&which)))
}
