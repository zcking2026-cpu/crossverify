//go:build windows

package cli

import (
	"os"
	"runtime"
	"sync"
	"syscall"
	"unsafe"
)

const enableEchoInput uint32 = 0x0004

var (
	modKernel32        = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode = modKernel32.NewProc("GetConsoleMode")
	procSetConsoleMode = modKernel32.NewProc("SetConsoleMode")
)

func winGetConsoleMode(handle uintptr, mode *uint32) error {
	if err := procGetConsoleMode.Find(); err != nil {
		return err
	}
	r1, _, callErr := procGetConsoleMode.Call(handle, uintptr(unsafe.Pointer(mode)))
	if r1 == 0 {
		return callErr
	}
	return nil
}

func winSetConsoleMode(handle uintptr, mode uint32) error {
	if err := procSetConsoleMode.Find(); err != nil {
		return err
	}
	r1, _, callErr := procSetConsoleMode.Call(handle, uintptr(mode))
	if r1 == 0 {
		return callErr
	}
	return nil
}

func isTerminalFile(f *os.File) bool {
	if f == nil {
		return false
	}
	var mode uint32
	err := winGetConsoleMode(f.Fd(), &mode)
	runtime.KeepAlive(f)
	return err == nil
}

func disableConsoleEchoWith(
	f *os.File,
	getMode func(uintptr, *uint32) error,
	setMode func(uintptr, uint32) error,
) (func(), bool) {
	if f == nil || getMode == nil || setMode == nil {
		return func() {}, false
	}
	var origMode uint32
	if err := getMode(f.Fd(), &origMode); err != nil {
		runtime.KeepAlive(f)
		return func() {}, false
	}
	newMode := origMode &^ enableEchoInput
	if err := setMode(f.Fd(), newMode); err != nil {
		runtime.KeepAlive(f)
		return func() {}, false
	}
	runtime.KeepAlive(f)
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = setMode(f.Fd(), origMode)
			runtime.KeepAlive(f)
		})
	}, true
}

// disableTerminalEcho clears ENABLE_ECHO_INPUT on a Windows console handle and
// returns an idempotent restore callback restoring the original console mode.
func disableTerminalEcho(f *os.File) (func(), bool) {
	return disableConsoleEchoWith(f, winGetConsoleMode, winSetConsoleMode)
}
