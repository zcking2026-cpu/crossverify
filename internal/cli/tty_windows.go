//go:build windows

package cli

import (
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

var (
	modKernel32        = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode = modKernel32.NewProc("GetConsoleMode")
)

func isTerminalFile(f *os.File) bool {
	if f == nil {
		return false
	}
	if err := procGetConsoleMode.Find(); err != nil {
		return false
	}
	var mode uint32
	r1, _, _ := procGetConsoleMode.Call(f.Fd(), uintptr(unsafe.Pointer(&mode)))
	runtime.KeepAlive(f)
	return r1 != 0
}
