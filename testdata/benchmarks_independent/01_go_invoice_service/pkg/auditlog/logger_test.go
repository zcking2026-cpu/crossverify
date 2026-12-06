package auditlog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoggerRecordAndClose(t *testing.T) {
	p := filepath.Join(t.TempDir(), "events.log")
	lg, err := Open(p)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := lg.Record("invoice.created:inv_1"); err != nil {
		t.Fatalf("Record: %v", err)
	}
	if err := lg.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	raw, err := os.ReadFile(p)
	if err != nil || !strings.Contains(string(raw), "invoice.created:inv_1") {
		t.Fatalf("unexpected log content: %q err=%v", string(raw), err)
	}
}
