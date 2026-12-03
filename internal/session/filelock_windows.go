//go:build windows

package session

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

var (
	lockKernel32     = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = lockKernel32.NewProc("LockFileEx")
	procUnlockFileEx = lockKernel32.NewProc("UnlockFileEx")
)

const lockfileExclusiveLock = 0x00000002

type fileLock struct {
	f *os.File
}

func checkNoSymlinkLock(lockPath string) error {
	fi, err := os.Lstat(lockPath)
	if err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink lock file %s", lockPath)
	}
	return nil
}

func isReadOnlyLockErr(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission)
}

func acquireFileLockWithFlags(lockPath string, openFlags int, lockFlags uintptr) (*fileLock, error) {
	if err := checkNoSymlinkLock(lockPath); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, openFlags, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file %s: %w", lockPath, err)
	}
	var ol syscall.Overlapped
	r1, _, callErr := procLockFileEx.Call(
		f.Fd(),
		lockFlags,
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ol)),
	)
	runtime.KeepAlive(f)
	if r1 == 0 {
		_ = f.Close()
		return nil, fmt.Errorf("LockFileEx %s: %w", lockPath, callErr)
	}
	return &fileLock{f: f}, nil
}

func acquireFileLock(lockPath string) (*fileLock, error) {
	return acquireFileLockWithFlags(lockPath, os.O_CREATE|os.O_RDWR, lockfileExclusiveLock)
}

func acquireReadOnlyFileLock(lockPath string) (*fileLock, error) {
	return acquireFileLockWithFlags(lockPath, os.O_RDONLY, 0)
}

func (l *fileLock) Unlock() error {
	if l == nil || l.f == nil {
		return nil
	}
	f := l.f
	l.f = nil

	var ol syscall.Overlapped
	r1, _, callErr := procUnlockFileEx.Call(
		f.Fd(),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ol)),
	)
	runtime.KeepAlive(f)
	closeErr := f.Close()
	if r1 == 0 {
		if closeErr != nil {
			return fmt.Errorf("UnlockFileEx: %v (close: %w)", callErr, closeErr)
		}
		return fmt.Errorf("UnlockFileEx: %w", callErr)
	}
	return closeErr
}
