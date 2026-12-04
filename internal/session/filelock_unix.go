//go:build !windows

package session

import (
	"errors"
	"fmt"
	"io"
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

func isReadOnlyDirLockErr(err error) bool {
	return errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EROFS)
}

func acquireFileLockWithFlags(lockPath string, openFlags int, flockHow int) (*fileLock, error) {
	if err := checkNoSymlinkLock(lockPath); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, openFlags|syscall.O_NOFOLLOW, 0o600)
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

// acquireFileLockReadOnly acquires a shared LOCK_SH lock on lockPath, creating it
// when the parent directory is writable. When the directory or filesystem is read-only
// and no lockfile can be opened or created, it still refuses symlinks and returns
// (nil, nil) so callers can safely read immutable/atomic files.
func acquireFileLockReadOnly(lockPath string) (*fileLock, error) {
	fl, err := acquireFileLockWithFlags(lockPath, os.O_RDONLY, syscall.LOCK_SH)
	if err == nil {
		return fl, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		fl2, createErr := acquireFileLockWithFlags(lockPath, os.O_CREATE|os.O_RDWR, syscall.LOCK_SH)
		if createErr == nil {
			return fl2, nil
		}
		if isReadOnlyDirLockErr(createErr) {
			if serr := checkNoSymlinkLock(lockPath); serr != nil {
				return nil, serr
			}
			return nil, nil
		}
		return nil, createErr
	}
	if isReadOnlyDirLockErr(err) {
		if serr := checkNoSymlinkLock(lockPath); serr != nil {
			return nil, serr
		}
		return nil, nil
	}
	return nil, err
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

func readFileNoSymlink(path, label string) ([]byte, error) {
	if err := lstatNoSymlink(path, label); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("refusing symlink %s file %s: %w", label, path, err)
		}
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}
