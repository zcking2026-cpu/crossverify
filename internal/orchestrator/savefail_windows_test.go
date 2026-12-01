//go:build windows

package orchestrator

import (
	"syscall"
	"testing"
)

// blockSessionSaveForTest opens target with FILE_SHARE_READ only (disallowing delete/rename/write)
// so Store.Load succeeds while Store.Save reliably fails with ERROR_SHARING_VIOLATION on Windows.
func blockSessionSaveForTest(t *testing.T, _ string, targetFile string) func() {
	t.Helper()
	p, err := syscall.UTF16PtrFromString(targetFile)
	if err != nil {
		t.Fatalf("UTF16PtrFromString: %v", err)
	}
	h, err := syscall.CreateFile(
		p,
		syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		t.Fatalf("CreateFile lock on %s: %v", targetFile, err)
	}
	return func() {
		_ = syscall.CloseHandle(h)
	}
}
