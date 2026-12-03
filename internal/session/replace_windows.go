//go:build windows

package session

import (
	"errors"
	"fmt"
	"os"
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
	errFileExists       syscall.Errno = 80
	errAlreadyExists    syscall.Errno = 183
)

func moveFileExWithRetry(src, dst string, flags uintptr) error {
	srcPtr, err := syscall.UTF16PtrFromString(src)
	if err != nil {
		return fmt.Errorf("encode source path %s: %w", src, err)
	}
	dstPtr, err := syscall.UTF16PtrFromString(dst)
	if err != nil {
		return fmt.Errorf("encode target path %s: %w", dst, err)
	}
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
	return lastErr
}

func atomicReplaceFile(src, dst string) error {
	if err := moveFileExWithRetry(src, dst, uintptr(movefileReplaceExisting|movefileWriteThrough)); err != nil {
		return fmt.Errorf("MoveFileExW %s -> %s: %w", src, dst, err)
	}
	return nil
}

func atomicCreateFileNoReplace(src, dst string) error {
	if err := moveFileExWithRetry(src, dst, uintptr(movefileWriteThrough)); err != nil {
		_ = os.Remove(src)
		if errors.Is(err, errAlreadyExists) || errors.Is(err, errFileExists) || errors.Is(err, os.ErrExist) {
			return fmt.Errorf("MoveFileExW %s -> %s: %w", src, dst, errors.Join(os.ErrExist, err))
		}
		return fmt.Errorf("MoveFileExW %s -> %s: %w", src, dst, err)
	}
	return nil
}
