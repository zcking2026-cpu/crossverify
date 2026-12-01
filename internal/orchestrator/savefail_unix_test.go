//go:build !windows

package orchestrator

import (
	"os"
	"testing"
)

// blockSessionSaveForTest makes the session directory read-only so Store.Load succeeds
// while Store.Save fails creating its temporary file.
func blockSessionSaveForTest(t *testing.T, dir string, _ string) func() {
	t.Helper()
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatalf("chmod dir read-only: %v", err)
	}
	return func() {
		_ = os.Chmod(dir, 0o755)
	}
}
