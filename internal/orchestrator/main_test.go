package orchestrator

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

var (
	seedCleanupMu   sync.Mutex
	seedCleanupDirs []string
)

func registerSeedTempDir(dir string) {
	if dir == "" {
		return
	}
	seedCleanupMu.Lock()
	seedCleanupDirs = append(seedCleanupDirs, dir)
	seedCleanupMu.Unlock()
}

func removeAllForce(root string) error {
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			_ = os.Chmod(p, 0o700)
		} else if d.Type()&os.ModeSymlink == 0 {
			_ = os.Chmod(p, 0o600)
		}
		return nil
	})
	return os.RemoveAll(root)
}

func copyDirTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		target := filepath.Join(dst, rel)
		if d.Type()&os.ModeSymlink != 0 {
			linkTarget, err := os.Readlink(path)
			if err != nil {
				return fmt.Errorf("readlink %s: %w", path, err)
			}
			return os.Symlink(linkTarget, target)
		}
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		mode := info.Mode().Perm() | 0o200
		if err := os.WriteFile(target, data, mode); err != nil {
			return err
		}
		_ = os.Chtimes(target, info.ModTime(), info.ModTime())
		return nil
	})
}

func TestMain(m *testing.M) {
	code := m.Run()

	seedCleanupMu.Lock()
	dirs := append([]string(nil), seedCleanupDirs...)
	seedCleanupDirs = nil
	seedCleanupMu.Unlock()

	for _, dir := range dirs {
		_ = removeAllForce(dir)
	}
	os.Exit(code)
}
