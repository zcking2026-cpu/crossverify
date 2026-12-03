//go:build !windows

package session

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
)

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
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EROFS)
}

func acquireFileLockWithFlags(lockPath string, openFlags int, flockHow int) (*fileLock, error) {
	if err := checkNoSymlinkLock(lockPath); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, openFlags, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file %s: %w", lockPath, err)
	}
	for {
		err := syscall.Flock(int(f.Fd()), flockHow)
		if err == nil {
			break
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		_ = f.Close()
		return nil, fmt.Errorf("flock %s: %w", lockPath, err)
	}
	runtime.KeepAlive(f)
	return &fileLock{f: f}, nil
}

func acquireFileLock(lockPath string) (*fileLock, error) {
	return acquireFileLockWithFlags(lockPath, os.O_CREATE|os.O_RDWR, syscall.LOCK_EX)
}

func acquireReadOnlyFileLock(lockPath string) (*fileLock, error) {
	return acquireFileLockWithFlags(lockPath, os.O_RDONLY, syscall.LOCK_SH)
}

func (l *fileLock) Unlock() error {
	if l == nil || l.f == nil {
		return nil
	}
	f := l.f
	l.f = nil

	for {
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN); !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	runtime.KeepAlive(f)
	return f.Close()
}
