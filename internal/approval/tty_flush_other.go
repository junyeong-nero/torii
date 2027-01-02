//go:build !darwin && !linux

package approval

import "os"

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

func flushTTYInput(_ *os.File) {}
