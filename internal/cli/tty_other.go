//go:build !windows && !linux && !darwin

package cli

import "os"

func isTerminalFile(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	for _, nonTTYDev := range []string{os.DevNull, "/dev/zero", "/dev/random", "/dev/urandom", "/dev/full"} {
		if devInfo, err := os.Stat(nonTTYDev); err == nil && os.SameFile(fi, devInfo) {
			return false
		}
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	_ = tty.Close()
	return true
}

// disableTerminalEcho is a safe no-op on platforms without termios/console support.
func disableTerminalEcho(f *os.File) (func(), bool) {
	return func() {}, false
}
