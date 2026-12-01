//go:build !windows

package sandbox

import (
	"os"
	"path/filepath"
)

// linkShadowDir creates a directory symlink from dst -> src for shadow GIT_DIR isolation.
// Removal MUST use os.Remove(dst) before os.RemoveAll(parent).
func linkShadowDir(src, dst string) error {
	absSrc, err := filepath.Abs(src)
	if err != nil {
		return err
	}
	return os.Symlink(filepath.Clean(absSrc), dst)
}
