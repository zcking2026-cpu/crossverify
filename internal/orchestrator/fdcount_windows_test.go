//go:build windows

package orchestrator

import (
	"fmt"
	"syscall"
	"unsafe"
)

var (
	fdCountKernel32           = syscall.NewLazyDLL("kernel32.dll")
	procGetProcessHandleCount = fdCountKernel32.NewProc("GetProcessHandleCount")
)

func currentProcessFDCount() (int, error) {
	h, err := syscall.GetCurrentProcess()
	if err != nil {
		return 0, fmt.Errorf("GetCurrentProcess: %w", err)
	}
	var count uint32
	r1, _, callErr := procGetProcessHandleCount.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&count)),
	)
	if r1 == 0 {
		return 0, fmt.Errorf("GetProcessHandleCount: %w", callErr)
	}
	return int(count), nil
}
