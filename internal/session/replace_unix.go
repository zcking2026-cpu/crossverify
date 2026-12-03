//go:build !windows

package session

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func atomicReplaceFile(src, dst string) error {
	if err := os.Rename(src, dst); err != nil {
		return err
	}
	dirPath := filepath.Dir(dst)
	if dir, err := os.Open(dirPath); err == nil {
		syncErr := dir.Sync()
		closeErr := dir.Close()
		if syncErr != nil &&
			!errors.Is(syncErr, syscall.EINVAL) &&
			!errors.Is(syncErr, syscall.EROFS) &&
			!errors.Is(syncErr, syscall.ENOTSUP) {
			return fmt.Errorf("sync dir %s: %w", dirPath, syncErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close dir %s: %w", dirPath, closeErr)
		}
	}
	return nil
}
