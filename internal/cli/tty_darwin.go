//go:build darwin

package cli

import (
	"os"
	"runtime"
	"sync"
	"syscall"
	"unsafe"
)

func isTerminalFile(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	var termios syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TIOCGETA, uintptr(unsafe.Pointer(&termios)))
	runtime.KeepAlive(f)
	return errno == 0
}

// disableTerminalEcho clears ECHO on a Darwin terminal via TIOCGETA/TIOCSETA and
// returns an idempotent restore callback restoring the original termios flags.
func disableTerminalEcho(f *os.File) (func(), bool) {
	if f == nil {
		return func() {}, false
	}
	fi, err := f.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return func() {}, false
	}
	var orig syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TIOCGETA, uintptr(unsafe.Pointer(&orig)))
	runtime.KeepAlive(f)
	if errno != 0 {
		return func() {}, false
	}
	updated := orig
	updated.Lflag &^= syscall.ECHO
	_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TIOCSETA, uintptr(unsafe.Pointer(&updated)))
	runtime.KeepAlive(f)
	if errno != 0 {
		return func() {}, false
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TIOCSETA, uintptr(unsafe.Pointer(&orig)))
			runtime.KeepAlive(f)
		})
	}, true
}
