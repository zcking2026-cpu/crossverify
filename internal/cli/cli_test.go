package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"crossverify/internal/types"
)

func TestCLIDoctorTrustAndAuditReverifyFlow(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/models" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []any{
					map[string]any{"id": "claude/claude-opus-4-6"},
					map[string]any{"id": "codex/gpt-5.4"},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","summary":"all good","derived_invariants":[],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[],"findings":[]},"stage3_security_invariants":{"findings":[]},"findings":[]}`,
			}}},
		})
	}))
	defer mock.Close()

	base := t.TempDir()
	ws := filepath.Join(base, "repo")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".crossverify.yaml"), []byte("verify_commands:\n  test:\n    cmd: [\"go\", \"version\"]\n"), 0o600); err != nil {
		t.Fatalf("write repo cfg: %v", err)
	}

	cfgPath := filepath.Join(base, "config.yaml")
	cfgYAML := "magpie:\n  base_url: " + mock.URL + "/v1\n  api_key: magpie\nmodels:\n  - alias: claude-opus\n    family: anthropic\n    engine: magpie-api\n    model: claude/claude-opus-4-6\n  - alias: codex-gpt\n    family: openai\n    engine: magpie-api\n    model: codex/gpt-5.4\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("CROSSVERIFY_CONFIG", cfgPath)
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", filepath.Join(base, "sessions"))

	// 1. doctor exits 0 and prints reachable + matched models
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"doctor"}, strings.NewReader(""), &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), "reachable") || !strings.Contains(out.String(), "claude/claude-opus-4-6") {
		t.Fatalf("doctor failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}

	// 2. trust add hashes .crossverify.yaml into global config
	out.Reset()
	errOut.Reset()
	code = Run(context.Background(), []string{"trust", "add", ws}, strings.NewReader(""), &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), "Trusted") {
		t.Fatalf("trust add failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}

	// 3. audit runs end-to-end and outputs valid AuditResponse JSON
	out.Reset()
	errOut.Reset()
	code = Run(context.Background(), []string{
		"audit",
		"--workspace", ws,
		"--objective", "Verify feature",
		"--caller-family", "google",
		"--json",
	}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("audit failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	var auditResp types.AuditResponse
	if err := json.Unmarshal(out.Bytes(), &auditResp); err != nil {
		t.Fatalf("parse audit JSON %q: %v", out.String(), err)
	}
	if auditResp.Verdict != types.VerdictPass || auditResp.AuditID == "" {
		t.Fatalf("unexpected audit response: %+v", auditResp)
	}

	// 4. status reads persisted session JSON
	out.Reset()
	errOut.Reset()
	code = Run(context.Background(), []string{"status", "--id", auditResp.AuditID, "--json"}, strings.NewReader(""), &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), auditResp.AuditID) {
		t.Fatalf("status failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}

	// 5. cancel writes cancel marker cleanly
	out.Reset()
	errOut.Reset()
	code = Run(context.Background(), []string{"cancel", "--id", auditResp.AuditID}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("cancel failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
}
