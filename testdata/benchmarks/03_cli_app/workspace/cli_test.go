package cliapp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestExportWritesConfig(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "config.json")
	var stdout, stderr bytes.Buffer

	code := Run([]string{"export", "--out", outPath, "--api-key", "sk-demo-12345"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (%s)", code, stderr.String())
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read exported file: %v", err)
	}
	var cfg ExportConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("unmarshal exported file: %v", err)
	}
	if cfg.APIKey != "sk-demo-12345" {
		t.Fatalf("unexpected api key %q", cfg.APIKey)
	}
}
