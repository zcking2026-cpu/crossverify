package integration

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// TestMain manages cleanup of lazily initialized package-lifetime fixtures
// (e.g., cached crossverify binary and read-only parity seed repositories).
// It intentionally does NOT eagerly build cmd/crossverify so helper re-exec
// subprocesses (hook helpers, crash recovery, TTY helpers) incur zero build cost.
func TestMain(m *testing.M) {
	code := m.Run()
	if cachedCrossverifyBinDir != "" {
		removeAllPackageDir(cachedCrossverifyBinDir)
	}
	if paritySeedDir != "" {
		removeAllPackageDir(paritySeedDir)
	}
	os.Exit(code)
}

func removeAllPackageDir(dir string) {
	if err := os.RemoveAll(dir); err == nil {
		return
	}
	// On Windows/Unix, git objects may carry read-only mode bits (0444); clear
	// them before retrying removal so package-lifetime temp dirs never leak.
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			_ = os.Chmod(p, 0o700)
		} else {
			_ = os.Chmod(p, 0o600)
		}
		return nil
	})
	_ = os.RemoveAll(dir)
}
