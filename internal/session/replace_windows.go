//go:build windows

package session

import (
	"errors"
	"fmt"
	"syscall"
	"time"
	"unsafe"
)

var (
	replaceKernel32 = syscall.NewLazyDLL("kernel32.dll")
	procMoveFileExW = replaceKernel32.NewProc("MoveFileExW")
)

const (
	movefileReplaceExisting = 0x00000001
	movefileWriteThrough    = 0x00000008

	errAccessDenied     syscall.Errno = 5
	errSharingViolation syscall.Errno = 32
)

func atomicReplaceFile(src, dst string) error {
	srcPtr, err := syscall.UTF16PtrFromString(src)
	if err != nil {
		return fmt.Errorf("encode source path %s: %w", src, err)
	}
	dstPtr, err := syscall.UTF16PtrFromString(dst)
	if err != nil {
		return fmt.Errorf("encode target path %s: %w", dst, err)
	}
	const flags = uintptr(movefileReplaceExisting | movefileWriteThrough)
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		r1, _, callErr := procMoveFileExW.Call(
			uintptr(unsafe.Pointer(srcPtr)),
			uintptr(unsafe.Pointer(dstPtr)),
			flags,
		)
		if r1 != 0 {
			return nil
		}
		lastErr = callErr
		if !errors.Is(callErr, errSharingViolation) && !errors.Is(callErr, errAccessDenied) {
			break
		}
		if attempt < 4 {
			time.Sleep(time.Duration(attempt+1) * 5 * time.Millisecond)
		}
	}
	return fmt.Errorf("MoveFileExW %s -> %s: %w", src, dst, lastErr)
}
