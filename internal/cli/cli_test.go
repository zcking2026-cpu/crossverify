package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"crossverify/internal/gate"
	"crossverify/internal/hook"
	"crossverify/internal/persistence"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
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
		if strings.Contains(r.URL.Path, "chat/completions") {
			body, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(body), `"role":"tool"`) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role": "assistant",
						"tool_calls": []any{
							map[string]any{
								"id":       "c1",
								"type":     "function",
								"function": map[string]any{"name": "read_file", "arguments": `{"path":".crossverify.yaml"}`},
							},
							map[string]any{
								"id":       "c2",
								"type":     "function",
								"function": map[string]any{"name": "run_verify_command", "arguments": `{"command_id":"test"}`},
							},
						},
					}}},
					"usage": map[string]any{"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120},
				})
				return
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","summary":"all good","derived_invariants":[{"id":"INV-1","description":"go toolchain passes","source_ref":".crossverify.yaml:1"}],"stage1_plan_checks":[{"requirement":"Verify feature","status":"IMPLEMENTED","evidence":"inline:verified"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			}}},
			"usage": map[string]any{"prompt_tokens": 150, "completion_tokens": 40, "total_tokens": 190},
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
	var auditResp transport.AuditResponse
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

func TestCLICodeDeliveryNeedsHostEvidenceAndReverifyHostCmdJSON(t *testing.T) {
	// F-019: CLI-only caller without trusted verify_commands can drive a deferred
	// NEEDS_HOST_EVIDENCE audit to PASS by supplying --host-cmd-json on reverify!
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodyStr := string(body)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(bodyStr, "Adversarial Re-Verification Round") {
			// Round 2: host supplied passing go test output -> return PASS!
			if !strings.Contains(bodyStr, "go test ./...") {
				t.Fatalf("expected reverify prompt to include --host-cmd-json output")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"host test output verified","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"Verify app","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
			return
		}
		if !strings.Contains(bodyStr, `"role":"tool"`) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "h1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}}},
				}}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"NEEDS_HOST_EVIDENCE","summary":"need go test","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"Verify app","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":["go test ./..."]},"stage3_security_invariants":{},"findings":[]}`,
			}}},
		})
	}))
	defer mock.Close()

	base := t.TempDir()
	ws := filepath.Join(base, "repo")
	_ = os.MkdirAll(ws, 0o755)
	_ = os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Ok() {}\n"), 0o600)

	cfgPath := filepath.Join(base, "config.yaml")
	cfgYAML := "magpie:\n  base_url: " + mock.URL + "/v1\n  api_key: magpie\nmodels:\n  - alias: codex-gpt\n    family: openai\n    engine: magpie-api\n    model: codex/gpt-5.4\n"
	_ = os.WriteFile(cfgPath, []byte(cfgYAML), 0o600)
	t.Setenv("CROSSVERIFY_CONFIG", cfgPath)
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", filepath.Join(base, "sessions"))

	// Round 1: audit defers to NEEDS_HOST_EVIDENCE.
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{
		"audit", "--workspace", ws, "--objective", "Verify app", "--caller-family", "google", "--json",
	}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("audit failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	var r1 transport.AuditResponse
	if err := json.Unmarshal(out.Bytes(), &r1); err != nil || r1.Verdict != types.VerdictNeedsHostEvidence {
		t.Fatalf("Round 1 want NEEDS_HOST_EVIDENCE, got resp=%+v err=%v", r1, err)
	}

	// Missing exit_code in --host-cmd-json must fail validation (exit 2).
	out.Reset()
	errOut.Reset()
	badCode := Run(context.Background(), []string{
		"reverify", "--id", r1.AuditID, "--host-cmd-json", `{"command":"go test ./...","output":"ok"}`,
	}, strings.NewReader(""), &out, &errOut)
	if badCode != 2 {
		t.Fatalf("expected exit 2 for --host-cmd-json missing exit_code, got %d stderr=%q", badCode, errOut.String())
	}

	// Round 2: supply passing host output via @file JSON -> PASS!
	hostFile := filepath.Join(base, "host_out.json")
	_ = os.WriteFile(hostFile, []byte(`[{"command":"go test ./...","exit_code":0,"output":"ok crossverify/app"}]`), 0o600)
	out.Reset()
	errOut.Reset()
	code = Run(context.Background(), []string{
		"reverify", "--id", r1.AuditID, "--response", "ran go test", "--host-cmd-json", "@" + hostFile, "--json",
	}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("reverify failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	var r2 transport.AuditResponse
	if err := json.Unmarshal(out.Bytes(), &r2); err != nil || r2.Verdict != types.VerdictPass {
		t.Fatalf("F-019: CLI reverify with --host-cmd-json want PASS, got resp=%+v err=%v", r2, err)
	}
}

func TestCLIArtifactFlagPreservesBoundaryWhitespace(t *testing.T) {
	// F-008: CLI --artifact MUST preserve literal boundary whitespace (" spec.md" != "spec.md")
	// on both `audit` and `reverify` rather than trimming via splitCSV!
	var reqCount int
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCount++
		w.Header().Set("Content-Type", "application/json")
		switch reqCount {
		case 1:
			// Round 1: reads wrong file "spec.md" instead of requested " spec.md"!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "c1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"spec.md"}`}}},
				}}},
			})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"read wrong file","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"spec.md:1"}],"stage1_plan_checks":[{"requirement":"check spec","status":"IMPLEMENTED","evidence":"spec.md:1"}],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		case 3:
			// Round 2: reads actual requested " spec.md"!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "c3", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":" spec.md"}`}}},
				}}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"read actual leading-space spec","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":" spec.md:1"}],"stage1_plan_checks":[{"requirement":"check spec","status":"IMPLEMENTED","evidence":" spec.md:1"}],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		}
	}))
	defer mock.Close()

	base := t.TempDir()
	ws := filepath.Join(base, "ws")
	_ = os.MkdirAll(ws, 0o755)
	_ = os.WriteFile(filepath.Join(ws, "spec.md"), []byte("# Plain\n"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, " spec.md"), []byte("# Leading Space\n"), 0o600)

	cfgPath := filepath.Join(base, "config.yaml")
	cfgYAML := "magpie:\n  base_url: " + mock.URL + "/v1\n  api_key: magpie\nmodels:\n  - alias: codex-gpt\n    family: openai\n    engine: magpie-api\n    model: codex/gpt-5.4\n"
	_ = os.WriteFile(cfgPath, []byte(cfgYAML), 0o600)
	t.Setenv("CROSSVERIFY_CONFIG", cfgPath)
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", filepath.Join(base, "sessions"))

	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{
		"audit", "--workspace", ws, "--type", "design_or_plan", "--artifact", " spec.md",
		"--objective", "Check leading-space artifact", "--caller-family", "google", "--json",
	}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("audit failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	var r1 transport.AuditResponse
	if err := json.Unmarshal(out.Bytes(), &r1); err != nil || r1.Verdict != types.VerdictFail {
		t.Fatalf("F-008: CLI --artifact \" spec.md\" must FAIL when reviewer only reads \"spec.md\", got resp=%+v err=%v", r1, err)
	}

	out.Reset()
	errOut.Reset()
	code = Run(context.Background(), []string{
		"reverify", "--id", r1.AuditID, "--artifact", " spec.md", "--response", "read leading-space spec", "--json",
	}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("reverify failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	var r2 transport.AuditResponse
	if err := json.Unmarshal(out.Bytes(), &r2); err != nil || r2.Verdict != types.VerdictPass {
		t.Fatalf("F-008: CLI reverify --artifact \" spec.md\" should PASS once \" spec.md\" is inspected, got resp=%+v err=%v", r2, err)
	}

	// F-015: Literal comma-bearing filename "a,b.md" MUST remain intact (NOT split into "a" and "b.md")
	// on BOTH `audit` AND `reverify` even when files named "a" and "b.md" also exist!
	_ = os.WriteFile(filepath.Join(ws, "a,b.md"), []byte("# Literal Comma File\n"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, "a"), []byte("decoy a\n"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, "b.md"), []byte("decoy b\n"), 0o600)
	var commaReqs int
	commaMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		commaReqs++
		w.Header().Set("Content-Type", "application/json")
		switch commaReqs {
		case 1:
			// Round 1: reads decoys "a" and "b.md", NOT "a,b.md"!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{"id": "cm1a", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"a"}`}},
						map[string]any{"id": "cm1b", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"b.md"}`}},
					},
				}}},
			})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"read decoys","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"a:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"a:1"}],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		case 3:
			// Round 2 (CLI reverify --artifact "a,b.md"): reads ONLY "a,b.md"!
			// If CLI reverify split "a,b.md" into ["a","b.md"], reading only "a,b.md" would FAIL!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "cm3", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"a,b.md"}`}}},
				}}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"read literal comma file","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"a,b.md:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"a,b.md:1"}],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		}
	}))
	defer commaMock.Close()

	commaCfgPath := filepath.Join(base, "config_comma.yaml")
	_ = os.WriteFile(commaCfgPath, []byte("magpie:\n  base_url: "+commaMock.URL+"/v1\n  api_key: magpie\nmodels:\n  - alias: codex-gpt\n    family: openai\n    engine: magpie-api\n    model: codex/gpt-5.4\n"), 0o600)
	t.Setenv("CROSSVERIFY_CONFIG", commaCfgPath)

	out.Reset()
	errOut.Reset()
	code = Run(context.Background(), []string{
		"audit", "--workspace", ws, "--type", "design_or_plan", "--artifact", "a,b.md",
		"--objective", "Check comma artifact", "--caller-family", "google", "--json",
	}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("F-015 audit failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	var cr1 transport.AuditResponse
	if err := json.Unmarshal(out.Bytes(), &cr1); err != nil || cr1.Verdict != types.VerdictFail {
		t.Fatalf("F-015: audit --artifact \"a,b.md\" must FAIL when only decoys read, got resp=%+v err=%v", cr1, err)
	}
	out.Reset()
	errOut.Reset()
	code = Run(context.Background(), []string{
		"reverify", "--id", cr1.AuditID, "--artifact", "a,b.md", "--response", "read a,b.md", "--json",
	}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("F-015 reverify failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	var cr2 transport.AuditResponse
	if err := json.Unmarshal(out.Bytes(), &cr2); err != nil || cr2.Verdict != types.VerdictPass {
		t.Fatalf("F-015: reverify --artifact \"a,b.md\" must preserve literal comma path and PASS when only \"a,b.md\" is read, got resp=%+v err=%v", cr2, err)
	}
}

func TestCLIApproveRequiresTTYAndUnlocksWorkspace(t *testing.T) {
	repo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.email", "t@e.com")
	runGit("config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc V1() {}\n"), 0o600)
	runGit("add", "app.go")
	runGit("commit", "-m", "init")
	_ = os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc V2() {}\n"), 0o600)

	sessDir := t.TempDir()
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	const auditID = "aud_human_cli_test"
	if err := store.Save(&persistence.Session{
		AuditID:       auditID,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: repo,
		LatestVerdict: types.VerdictEscalate,
		LatestSingle: &types.RoundResult{
			Verdict: types.VerdictEscalate,
			Findings: []types.Finding{
				{ID: "F-011", Severity: types.SeverityHigh, Status: types.StatusOpen, Summary: "exotic edge case", MinimalFix: "defer out-of-scope edge case per THREAT_MODEL"},
				{ID: "F-001", Severity: types.SeverityHigh, Status: types.StatusFixed, Summary: "already fixed"},
			},
		},
		UpdatedAt: time.Now().UTC(),
		Reviewers: map[string]*persistence.ReviewerState{},
	}); err != nil {
		t.Fatalf("save session: %v", err)
	}

	// 1. Non-TTY stdin must be rejected.
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"approve", "--id", auditID, "--reason", "accepted"}, strings.NewReader("APPROVE\n"), &out, &errOut)
	if code == 0 || !strings.Contains(errOut.String(), "TTY") {
		t.Fatalf("expected non-TTY approve rejection, got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}

	// 2. Simulate interactive TTY: wrong confirmation cancels without modifying session.
	prevHook := isInteractiveTerminalHook
	isInteractiveTerminalHook = func(io.Reader) bool { return true }
	t.Cleanup(func() { isInteractiveTerminalHook = prevHook })

	out.Reset()
	errOut.Reset()
	code = Run(context.Background(), []string{"approve", "--id", auditID, "--reason", "accepted"}, strings.NewReader("yes\n"), &out, &errOut)
	if code == 0 {
		t.Fatalf("expected wrong confirmation to cancel approve, got code=0 out=%q", out.String())
	}
	loaded, _ := store.Load(auditID)
	if loaded.HumanApproval != nil {
		t.Fatalf("cancelled approve must not write HumanApproval")
	}

	// 3. Exact "APPROVE" confirmation records HumanApproval, binds Git snapshot, and unlocks hook.
	runGit("add", "app.go")
	out.Reset()
	errOut.Reset()
	code = Run(context.Background(), []string{"approve", "--id", auditID, "--reason", "out of threat model"}, strings.NewReader("APPROVE\n"), &out, &errOut)
	if code != 0 {
		t.Fatalf("approve failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	loaded, err = store.Load(auditID)
	if err != nil || loaded.HumanApproval == nil {
		t.Fatalf("expected saved HumanApproval, got err=%v approval=%+v", err, loaded.HumanApproval)
	}
	if !loaded.HumanApproval.ApprovedByTTY || loaded.HumanApproval.Reason != "out of threat model" ||
		len(loaded.HumanApproval.AcknowledgedIDs) != 1 || loaded.HumanApproval.AcknowledgedIDs[0] != "F-011" {
		t.Fatalf("unexpected HumanApproval metadata: %+v", loaded.HumanApproval)
	}
	if loaded.SchemaVersion != persistence.CurrentSessionSchemaVersion || loaded.MigratedFromLegacy {
		t.Fatalf("approve must promote to native v2 schema, got schema=%d migrated=%v", loaded.SchemaVersion, loaded.MigratedFromLegacy)
	}
	if loaded.HumanApproval.Binding == nil || loaded.HumanApproval.Binding.PolicyVersion != gate.CurrentPolicyVersion {
		t.Fatalf("approve must populate v2 HumanApproval.Binding, got %+v", loaded.HumanApproval.Binding)
	}
	wantApprovalDigest := session.ComputeHumanApprovalDigest(loaded.AuditID, loaded.TotalRounds, loaded.HumanApproval.OriginalVerdict, loaded.HumanApproval.Reason, loaded.HumanApproval.AcknowledgedIDs, loaded.HumanApproval.Binding)
	if loaded.HumanApproval.Binding.EvidenceDigest != wantApprovalDigest {
		t.Fatalf("HumanApproval.Binding.EvidenceDigest = %q, want %q", loaded.HumanApproval.Binding.EvidenceDigest, wantApprovalDigest)
	}
	if ok, reason := hook.CheckWorkspacePass(sessDir, repo, time.Now().UTC()); !ok {
		t.Fatalf("expected approved workspace to unlock commit/push gate, got ok=false reason=%q", reason)
	}

	// 4. Subsequent file modification invalidates the approval!
	_ = os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc V3_unreviewed() {}\n"), 0o600)
	if ok, _ := hook.CheckWorkspacePass(sessDir, repo, time.Now().UTC()); ok {
		t.Fatalf("post-approval workspace edit must invalidate approval")
	}

	// 5. CLI status displays Human Approval line and finding minimal_fix.
	out.Reset()
	errOut.Reset()
	code = Run(context.Background(), []string{"status", "--id", auditID}, strings.NewReader(""), &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), "Human Approval:") || !strings.Contains(out.String(), "minimal_fix: defer out-of-scope edge case per THREAT_MODEL") {
		t.Fatalf("expected status to print Human Approval and minimal_fix, got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
}

type hookBeforeReadReader struct {
	before func()
	fired  bool
	r      *strings.Reader
}

func (h *hookBeforeReadReader) Read(p []byte) (int, error) {
	if !h.fired && h.before != nil {
		h.fired = true
		h.before()
	}
	return h.r.Read(p)
}

func TestCLIApproveConcurrencyGitUnavailableAndDoctorEligibility(t *testing.T) {
	prevHook := isInteractiveTerminalHook
	isInteractiveTerminalHook = func(io.Reader) bool { return true }
	t.Cleanup(func() { isInteractiveTerminalHook = prevHook })

	sessDir := t.TempDir()
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// 1. F-007: Concurrent reverify update during interactive prompt MUST abort approval without overwriting!
	repo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.email", "t@e.com")
	runGit("config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\n"), 0o600)
	runGit("add", "app.go")
	runGit("commit", "-m", "init")

	t0 := time.Now().UTC().Truncate(time.Second)
	const concID = "aud_approve_concurrent"
	_ = store.Save(&persistence.Session{
		AuditID:       concID,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: repo,
		TotalRounds:   1,
		LatestVerdict: types.VerdictEscalate,
		UpdatedAt:     t0,
		Reviewers:     map[string]*persistence.ReviewerState{},
	})

	mutatingReader := &hookBeforeReadReader{
		r: strings.NewReader("APPROVE\n"),
		before: func() {
			s, _ := store.Load(concID)
			s.TotalRounds = 2
			s.UpdatedAt = t0.Add(5 * time.Second)
			_ = store.Save(s)
		},
	}
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"approve", "--id", concID, "--reason", "accepted"}, mutatingReader, &out, &errOut)
	if code == 0 || !strings.Contains(errOut.String(), "changed while awaiting confirmation") {
		t.Fatalf("F-007: concurrent session update during approve must fail, got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	reloaded, _ := store.Load(concID)
	if reloaded.TotalRounds != 2 || reloaded.HumanApproval != nil {
		t.Fatalf("F-007: aborted approve must preserve newer round 2 and write no approval, got rounds=%d approval=%+v", reloaded.TotalRounds, reloaded.HumanApproval)
	}

	// 2. F-008: Non-Git workspace MUST fail approve with non-zero exit (never print fake "Approved")!
	nonGitDir := t.TempDir()
	const nonGitID = "aud_approve_nongit"
	_ = store.Save(&persistence.Session{
		AuditID:       nonGitID,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: nonGitDir,
		LatestVerdict: types.VerdictEscalate,
		UpdatedAt:     t0,
		Reviewers:     map[string]*persistence.ReviewerState{},
	})
	out.Reset()
	errOut.Reset()
	code = Run(context.Background(), []string{"approve", "--id", nonGitID, "--reason", "accepted"}, strings.NewReader("APPROVE\n"), &out, &errOut)
	if code == 0 || strings.Contains(out.String(), "Approved audit") || !strings.Contains(errOut.String(), "Git workspace snapshot is unavailable") {
		t.Fatalf("F-008: approve in non-Git workspace must fail closed, got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}

	// 3. F-012: doctor fails on empty models and when no online cross-family model exists for known host family!
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []any{map[string]any{"id": "codex/gpt-5.4"}},
		})
	}))
	defer mock.Close()

	base := t.TempDir()
	emptyCfg := filepath.Join(base, "empty.yaml")
	_ = os.WriteFile(emptyCfg, []byte("magpie:\n  base_url: "+mock.URL+"/v1\n  api_key: magpie\nmodels: []\n"), 0o600)
	t.Setenv("CROSSVERIFY_CONFIG", emptyCfg)
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), []string{"doctor"}, strings.NewReader(""), &out, &errOut); code == 0 {
		t.Fatalf("F-012: doctor with empty models must return non-zero, got 0 out=%q", out.String())
	}

	sameFamCfg := filepath.Join(base, "same.yaml")
	_ = os.WriteFile(sameFamCfg, []byte("magpie:\n  base_url: "+mock.URL+"/v1\n  api_key: magpie\nmodels:\n  - alias: codex-gpt\n    family: openai\n    engine: magpie-api\n    model: codex/gpt-5.4\n"), 0o600)
	t.Setenv("CROSSVERIFY_CONFIG", sameFamCfg)
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "openai")
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), []string{"doctor"}, strings.NewReader(""), &out, &errOut); code == 0 || !strings.Contains(errOut.String(), "cross-family") {
		t.Fatalf("F-012: doctor with only same-family online model must fail citing cross-family, got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
}

func TestCLIApprovePrefersCanonicalWorkspacePathOverRelativeRequest(t *testing.T) {
	prevHook := isInteractiveTerminalHook
	isInteractiveTerminalHook = func(io.Reader) bool { return true }
	t.Cleanup(func() { isInteractiveTerminalHook = prevHook })

	initRepo := func(file, v1, v2 string) (repoDir, headSHA, fileHash string) {
		t.Helper()
		repoDir = t.TempDir()
		runGit := func(args ...string) string {
			t.Helper()
			cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, string(out))
			}
			return strings.TrimSpace(string(out))
		}
		runGit("init", "-b", "main")
		runGit("config", "user.email", "t@e.com")
		runGit("config", "user.name", "T")
		if err := os.WriteFile(filepath.Join(repoDir, file), []byte(v1), 0o600); err != nil {
			t.Fatalf("write %s v1: %v", file, err)
		}
		runGit("add", file)
		runGit("commit", "-m", "init "+file)
		headSHA = runGit("rev-parse", "HEAD")
		if err := os.WriteFile(filepath.Join(repoDir, file), []byte(v2), 0o600); err != nil {
			t.Fatalf("write %s v2: %v", file, err)
		}
		runGit("add", file)
		sb, err := sandbox.New(repoDir, nil, nil)
		if err != nil {
			t.Fatalf("sandbox.New(%s): %v", repoDir, err)
		}
		gc := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
		fileHash = gc.FileHashes[file]
		if !gc.Available || fileHash == "" {
			t.Fatalf("expected non-empty FileHashes[%s], got avail=%v hashes=%+v", file, gc.Available, gc.FileHashes)
		}
		return repoDir, headSHA, fileHash
	}

	repoA, headA, hashA := initRepo("a.go", "package a\nfunc A1() {}\n", "package a\nfunc A2() {}\n")
	repoB, headB, _ := initRepo("b.go", "package b\nfunc B1() {}\n", "package b\nfunc B2() {}\n")

	sessDir := t.TempDir()
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	const auditID = "aud_approve_canonical_ws"
	if err := store.Save(&persistence.Session{
		AuditID:       auditID,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: repoA,
		Request: persistence.PersistedAuditSpec{
			WorkspacePath: ".",
			AuditType:     types.AuditCodeDelivery,
		},
		LatestVerdict: types.VerdictEscalate,
		UpdatedAt:     time.Now().UTC(),
		Reviewers:     map[string]*persistence.ReviewerState{},
	}); err != nil {
		t.Fatalf("store.Save: %v", err)
	}

	t.Chdir(repoB)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"approve", "--id", auditID, "--reason", "canonical ws"}, strings.NewReader("APPROVE\n"), &out, &errOut)
	if code != 0 {
		t.Fatalf("approve failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}

	loaded, err := store.Load(auditID)
	if err != nil || loaded.HumanApproval == nil || loaded.HumanApproval.Binding == nil {
		t.Fatalf("expected saved HumanApproval binding, err=%v approval=%+v", err, loaded.HumanApproval)
	}
	binding := loaded.HumanApproval.Binding
	if binding.HeadSHA != headA || binding.HeadSHA == headB {
		t.Fatalf("approve bound wrong repo HEAD: got %q, want repoA=%q (not repoB=%q)", binding.HeadSHA, headA, headB)
	}
	if binding.FileHashes["a.go"] != hashA {
		t.Fatalf("approve missing repoA FileHashes[a.go]=%q, got %+v", hashA, binding.FileHashes)
	}
	if _, hasB := binding.FileHashes["b.go"]; hasB {
		t.Fatalf("approve leaked repoB FileHashes into binding: %+v", binding.FileHashes)
	}
	if ok, reason := hook.CheckWorkspacePass(sessDir, repoA, time.Now().UTC()); !ok {
		t.Fatalf("expected CheckWorkspacePass(repoA) == true, got reason=%q", reason)
	}
	if ok, _ := hook.CheckWorkspacePass(sessDir, repoB, time.Now().UTC()); ok {
		t.Fatalf("expected CheckWorkspacePass(repoB) == false")
	}
}

func TestCLIApproveIncludesRegressedFindingsInAckAndPrompt(t *testing.T) {
	prevHook := isInteractiveTerminalHook
	isInteractiveTerminalHook = func(io.Reader) bool { return true }
	t.Cleanup(func() { isInteractiveTerminalHook = prevHook })

	repo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.email", "t@e.com")
	runGit("config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\n"), 0o600)
	runGit("add", "app.go")
	runGit("commit", "-m", "init")

	sessDir := t.TempDir()
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	const auditID = "aud_approve_regressed"
	if err := store.Save(&persistence.Session{
		AuditID:       auditID,
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: repo,
		LatestVerdict: types.VerdictFail,
		LatestSingle: &types.RoundResult{
			Verdict: types.VerdictFail,
			Findings: []types.Finding{
				{ID: "F-OPEN", Severity: types.SeverityHigh, Status: types.StatusOpen, Summary: "open issue"},
				{ID: "F-FIXED", Severity: types.SeverityMedium, Status: types.StatusFixed, Summary: "fixed issue"},
			},
		},
		Reviewers: map[string]*persistence.ReviewerState{
			"r1": {
				LatestResult: &types.RoundResult{
					Verdict: types.VerdictFail,
					Findings: []types.Finding{
						{ID: "F-DISP", Severity: types.SeverityHigh, Status: types.StatusDisputed, Summary: "disputed issue"},
						{ID: "F-REG", Severity: types.SeverityCritical, Status: types.StatusRegressed, Summary: "regressed issue"},
						{ID: "F-WD", Severity: types.SeverityLow, Status: types.StatusWithdrawn, Summary: "withdrawn issue"},
					},
				},
			},
		},
		UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("store.Save: %v", err)
	}

	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"approve", "--id", auditID, "--reason", "ack regressed"}, strings.NewReader("APPROVE\n"), &out, &errOut)
	if code != 0 {
		t.Fatalf("approve failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	// TTY prompt must display Open Findings including F-DISP, F-OPEN, F-REG (sorted).
	if !strings.Contains(out.String(), "Open Findings:    F-DISP, F-OPEN, F-REG") {
		t.Fatalf("TTY prompt missing REGRESSED finding in Open Findings:\n%s", out.String())
	}
	loaded, err := store.Load(auditID)
	if err != nil || loaded.HumanApproval == nil {
		t.Fatalf("Load after approve: err=%v approval=%+v", err, loaded.HumanApproval)
	}
	wantAck := []string{"F-DISP", "F-OPEN", "F-REG"}
	if !slices.Equal(loaded.HumanApproval.AcknowledgedIDs, wantAck) {
		t.Fatalf("AcknowledgedIDs = %v, want %v", loaded.HumanApproval.AcknowledgedIDs, wantAck)
	}
}

func clearOverrideInitEnv(t *testing.T) {
	t.Helper()
	for _, key := range overrideInitBlockedEnvVars {
		t.Setenv(key, "")
	}
}

func TestCLIOverrideInitCreateRotateAndRevoke(t *testing.T) {
	clearOverrideInitEnv(t)
	sessDir := t.TempDir()
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
	authPath := filepath.Join(t.TempDir(), "override_auth.json")

	prevAuthHook := overrideAuthPathHook
	overrideAuthPathHook = func() (string, error) { return authPath, nil }
	t.Cleanup(func() { overrideAuthPathHook = prevAuthHook })

	repo := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	runGit("init", "-b", "main")
	runGit("config", "user.name", "T")
	runGit("config", "user.email", "t@e.com")
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc Base() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	runGit("add", "app.go")
	runGit("commit", "-m", "init")
	runGit("checkout", "-b", "feat")
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc Feat() {}\n"), 0o600); err != nil {
		t.Fatalf("write feat app.go: %v", err)
	}
	runGit("add", "app.go")
	runGit("commit", "-m", "feat commit")
	featSHA := runGit("rev-parse", "HEAD")
	featTree := runGit("rev-parse", "HEAD^{tree}")
	runGit("tag", "-a", "v1.0", "-m", "release v1.0")

	var out, errOut bytes.Buffer

	// 0. Usage documents override commands.
	if code := Run(context.Background(), []string{"--help"}, strings.NewReader(""), &out, &errOut); code != 0 {
		t.Fatalf("--help failed: %d", code)
	}
	for _, want := range []string{"override init", "override --action", "override revoke"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("--help missing %q:\n%s", want, out.String())
		}
	}

	// 1. Non-TTY rejected for init, create, revoke.
	for _, args := range [][]string{
		{"override", "init"},
		{"override", "--action", "commit", "--reason", "hotfix", "--workspace", repo},
		{"override", "revoke", "--id", "ovr_0123456789abcdef"},
	} {
		out.Reset()
		errOut.Reset()
		if code := Run(context.Background(), args, strings.NewReader("secret1234\nsecret1234\n"), &out, &errOut); code == 0 || !strings.Contains(errOut.String(), "TTY") {
			t.Fatalf("non-TTY %v expected TTY failure, got code=%d out=%q err=%q", args, code, out.String(), errOut.String())
		}
	}

	prevTTY := isInteractiveTerminalHook
	isInteractiveTerminalHook = func(io.Reader) bool { return true }
	t.Cleanup(func() { isInteractiveTerminalHook = prevTTY })

	// 2. Uninitialized override_auth.json fails closed on create.
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), []string{"override", "--action", "commit", "--reason", "hotfix", "--workspace", repo}, strings.NewReader("secret1234\nOVERRIDE\n"), &out, &errOut); code == 0 {
		t.Fatalf("create before init expected non-zero, got 0 out=%q", out.String())
	}

	// 3. Reject passing passphrase via flag on init; reject mismatch; init succeeds cleanly.
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), []string{"override", "init", "--passphrase", "secret1234"}, strings.NewReader(""), &out, &errOut); code == 0 {
		t.Fatalf("init with --passphrase flag must fail")
	}
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), []string{"override", "init"}, strings.NewReader("secret1234\ndifferent1234\n"), &out, &errOut); code == 0 {
		t.Fatalf("init with mismatched passphrases must fail")
	}

	const pass1 = "human-override-pass-1"
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), []string{"override", "init"}, strings.NewReader(pass1+"\n"+pass1+"\n"), &out, &errOut); code != 0 {
		t.Fatalf("override init failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	if strings.Contains(out.String(), pass1) {
		t.Fatalf("override init must not echo passphrase")
	}

	// Second init without --rotate refuses overwrite.
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), []string{"override", "init"}, strings.NewReader(pass1+"\n"+pass1+"\n"), &out, &errOut); code == 0 || !strings.Contains(errOut.String(), "--rotate") {
		t.Fatalf("second init expected --rotate error, got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}

	// 4. Flag/validation errors on override create.
	badArgs := [][]string{
		{"override", "--action", "all", "--reason", "r", "--workspace", repo},
		{"override", "--action", "commit", "--reason", "   ", "--workspace", repo},
		{"override", "--action", "commit", "--reason", "r", "--workspace", repo, "--ttl", "61m"},
		{"override", "--action", "commit", "--reason", "r", "--workspace", repo, "--ttl", "0s"},
		{"override", "--action", "commit", "--reason", "r", "--workspace", repo, "--ref", "HEAD"},
		{"override", "--action", "commit", "--reason", "r", "--workspace", t.TempDir()},
		{"override", "--action", "push", "--reason", "r", "--workspace", repo, "--ref", "refs/heads/does-not-exist"},
	}
	for _, args := range badArgs {
		out.Reset()
		errOut.Reset()
		if code := Run(context.Background(), args, strings.NewReader(pass1+"\nOVERRIDE\n"), &out, &errOut); code == 0 {
			t.Fatalf("expected failure for %v, got code=0 out=%q", args, out.String())
		}
	}

	// Wrong passphrase & wrong confirmation fail closed.
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), []string{"override", "--action", "commit", "--reason", "hotfix", "--workspace", repo}, strings.NewReader("wrong-pass-1\nOVERRIDE\n"), &out, &errOut); code == 0 {
		t.Fatalf("wrong passphrase must fail")
	}
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), []string{"override", "--action", "commit", "--reason", "hotfix", "--workspace", repo}, strings.NewReader(pass1+"\nYES\n"), &out, &errOut); code == 0 {
		t.Fatalf("non-OVERRIDE confirmation must fail")
	}

	// 5. Commit override using readSecretHook + staged file snapshot.
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc StagedOverride() {}\n"), 0o600); err != nil {
		t.Fatalf("write staged app.go: %v", err)
	}
	runGit("add", "app.go")
	prevSecretHook := readSecretHook
	readSecretHook = func(prompt string, _ io.Reader, _ io.Writer) (string, error) {
		return pass1, nil
	}
	t.Cleanup(func() { readSecretHook = prevSecretHook })

	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), []string{"override", "--action", "commit", "--reason", "urgent commit", "--workspace", repo}, strings.NewReader("OVERRIDE\n"), &out, &errOut); code != 0 {
		t.Fatalf("override commit failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	readSecretHook = prevSecretHook
	if !strings.Contains(out.String(), "CROSSVERIFY_OVERRIDE_TOKEN=ovr_") {
		t.Fatalf("expected CROSSVERIFY_OVERRIDE_TOKEN output, got %q", out.String())
	}
	var commitTok string
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(line, "CROSSVERIFY_OVERRIDE_TOKEN=") {
			commitTok = strings.TrimSpace(strings.TrimPrefix(line, "CROSSVERIFY_OVERRIDE_TOKEN="))
			break
		}
	}
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	commitRec, err := store.VerifyHumanOverrideToken(commitTok, authPath, time.Now().UTC())
	if err != nil || commitRec.Action != "commit" || commitRec.CommitBinding == nil || commitRec.CommitBinding.FileHashes["app.go"] == "" {
		t.Fatalf("VerifyHumanOverrideToken(commitTok) failed: rec=%+v err=%v", commitRec, err)
	}

	// 6. Push override with explicit branch + annotated tag refs (multi-line stdin without readSecretHook).
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), []string{"override", "--action", "push", "--reason", "ship feat and tag", "--workspace", repo, "--ref", "feat", "--ref", "v1.0", "--ttl", "30m"}, strings.NewReader(pass1+"\nOVERRIDE\n"), &out, &errOut); code != 0 {
		t.Fatalf("override push failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "refs/heads/feat") || !strings.Contains(out.String(), "refs/tags/v1.0") || !strings.Contains(out.String(), featSHA) || !strings.Contains(out.String(), featTree) {
		t.Fatalf("push summary missing ref/commit/tree details:\n%s", out.String())
	}
	var pushTok string
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(line, "CROSSVERIFY_OVERRIDE_TOKEN=") {
			pushTok = strings.TrimSpace(strings.TrimPrefix(line, "CROSSVERIFY_OVERRIDE_TOKEN="))
			break
		}
	}
	pushRec, err := store.VerifyHumanOverrideToken(pushTok, authPath, time.Now().UTC())
	if err != nil || pushRec.Action != "push" || len(pushRec.AuthorizedRefs) != 2 {
		t.Fatalf("VerifyHumanOverrideToken(pushTok) failed: rec=%+v err=%v", pushRec, err)
	}
	if pushRec.AuthorizedRefs[0].Ref != "refs/heads/feat" || pushRec.AuthorizedRefs[0].CommitSHA != featSHA || pushRec.AuthorizedRefs[0].TreeSHA != featTree {
		t.Fatalf("unexpected feat ref snapshot: %+v", pushRec.AuthorizedRefs[0])
	}
	if pushRec.AuthorizedRefs[1].Ref != "refs/tags/v1.0" || pushRec.AuthorizedRefs[1].CommitSHA != featSHA || pushRec.AuthorizedRefs[1].TreeSHA != featTree {
		t.Fatalf("unexpected v1.0 tag ref snapshot (must peel annotated tag to commit/tree): %+v", pushRec.AuthorizedRefs[1])
	}

	// 7. Revoke fails on wrong passphrase, succeeds on right passphrase, and invalidates token.
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), []string{"override", "revoke", "--id", pushRec.OverrideID}, strings.NewReader("wrong-pass\n"), &out, &errOut); code == 0 {
		t.Fatalf("revoke with wrong passphrase must fail")
	}
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), []string{"override", "revoke", "--id", pushRec.OverrideID}, strings.NewReader(pass1+"\n"), &out, &errOut); code != 0 {
		t.Fatalf("override revoke failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	if _, err := store.VerifyHumanOverrideToken(pushTok, authPath, time.Now().UTC()); !errors.Is(err, session.ErrOverrideRevoked) {
		t.Fatalf("revoked token expected ErrOverrideRevoked, got %v", err)
	}

	// 8. Rotate passphrase invalidates prior commit token (ErrOverrideAuthMismatch).
	const pass2 = "human-override-pass-2"
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), []string{"override", "init", "--rotate"}, strings.NewReader(pass1+"\n"+pass2+"\n"+pass2+"\n"), &out, &errOut); code != 0 {
		t.Fatalf("override init --rotate failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	if _, err := store.VerifyHumanOverrideToken(commitTok, authPath, time.Now().UTC()); !errors.Is(err, session.ErrOverrideAuthMismatch) {
		t.Fatalf("token after auth rotation expected ErrOverrideAuthMismatch, got %v", err)
	}

	// 9. Phase 2 CLI override v2 binding checks (--remote-ref, detached/raw-SHA rejection, --action merge).
	// Push: explicit --remote-ref stores RemoteRef != Ref and prints both.
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), []string{
		"override", "--action", "push", "--reason", "push feat to staging", "--workspace", repo,
		"--ref", "feat", "--remote-ref", "refs/heads/staging",
	}, strings.NewReader(pass2+"\nOVERRIDE\n"), &out, &errOut); code != 0 {
		t.Fatalf("override push with --remote-ref failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "refs/heads/feat -> refs/heads/staging") {
		t.Fatalf("expected source -> remote ref in stdout, got:\n%s", out.String())
	}
	var pushRemoteTok string
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(line, "CROSSVERIFY_OVERRIDE_TOKEN=") {
			pushRemoteTok = strings.TrimSpace(strings.TrimPrefix(line, "CROSSVERIFY_OVERRIDE_TOKEN="))
			break
		}
	}
	pushRemoteRec, err := store.VerifyHumanOverrideToken(pushRemoteTok, authPath, time.Now().UTC())
	if err != nil || pushRemoteRec.SchemaVersion != 2 || len(pushRemoteRec.AuthorizedRefs) != 1 ||
		pushRemoteRec.AuthorizedRefs[0].Ref != "refs/heads/feat" || pushRemoteRec.AuthorizedRefs[0].RemoteRef != "refs/heads/staging" {
		t.Fatalf("unexpected push --remote-ref record: rec=%+v err=%v", pushRemoteRec, err)
	}

	// Push: reject raw commit SHA --ref, non-canonical --remote-ref, mismatched --remote-ref count, and --remote-ref on non-push.
	for _, badCmd := range [][]string{
		{"override", "--action", "push", "--reason", "r", "--workspace", repo, "--ref", featSHA},
		{"override", "--action", "push", "--reason", "r", "--workspace", repo, "--ref", "feat", "--remote-ref", "main"},
		{"override", "--action", "push", "--reason", "r", "--workspace", repo, "--ref", "feat", "--ref", "v1.0", "--remote-ref", "refs/heads/main"},
		{"override", "--action", "merge", "--reason", "r", "--workspace", repo, "--ref", "feat", "--remote-ref", "refs/heads/main"},
		{"override", "--action", "merge", "--reason", "r", "--workspace", repo}, // merge MUST require explicit --ref
	} {
		out.Reset()
		errOut.Reset()
		if code := Run(context.Background(), badCmd, strings.NewReader(pass2+"\nOVERRIDE\n"), &out, &errOut); code == 0 {
			t.Fatalf("expected CLI rejection for %v, got code=0 out=%q", badCmd, out.String())
		}
	}

	// Merge: on main, requires explicit --ref feat, binds TargetBranch=refs/heads/main, prints both Target & Ref.
	runGit("reset", "--hard", "HEAD")
	runGit("checkout", "main")
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), []string{
		"override", "--action", "merge", "--reason", "merge feat into main", "--workspace", repo, "--ref", "feat",
	}, strings.NewReader(pass2+"\nOVERRIDE\n"), &out, &errOut); code != 0 {
		t.Fatalf("override merge failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "refs/heads/main") || !strings.Contains(out.String(), "refs/heads/feat") {
		t.Fatalf("merge summary missing Target/Ref:\n%s", out.String())
	}
	var mergeTok string
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(line, "CROSSVERIFY_OVERRIDE_TOKEN=") {
			mergeTok = strings.TrimSpace(strings.TrimPrefix(line, "CROSSVERIFY_OVERRIDE_TOKEN="))
			break
		}
	}
	mergeRec, err := store.VerifyHumanOverrideToken(mergeTok, authPath, time.Now().UTC())
	if err != nil || mergeRec.SchemaVersion != 2 || mergeRec.TargetBranch != "refs/heads/main" ||
		len(mergeRec.AuthorizedRefs) != 1 || mergeRec.AuthorizedRefs[0].Ref != "refs/heads/feat" || mergeRec.AuthorizedRefs[0].CommitSHA != featSHA {
		t.Fatalf("unexpected merge record: rec=%+v err=%v", mergeRec, err)
	}

	// Detached HEAD: BOTH push (default HEAD / --ref HEAD) AND merge MUST be rejected!
	runGit("checkout", "--detach", "HEAD")
	for _, detachedCmd := range [][]string{
		{"override", "--action", "push", "--reason", "r", "--workspace", repo},
		{"override", "--action", "push", "--reason", "r", "--workspace", repo, "--ref", "HEAD"},
		{"override", "--action", "merge", "--reason", "r", "--workspace", repo, "--ref", "feat"},
	} {
		out.Reset()
		errOut.Reset()
		if code := Run(context.Background(), detachedCmd, strings.NewReader(pass2+"\nOVERRIDE\n"), &out, &errOut); code == 0 {
			t.Fatalf("detached HEAD expected CLI rejection for %v, got code=0 out=%q", detachedCmd, out.String())
		}
	}
}

func TestCLIHookPreToolFormatFlagAndEnv(t *testing.T) {
	sessDir := t.TempDir()
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
	t.Setenv("CROSSVERIFY_PRETOOL_FORMAT", "")

	var out, errOut bytes.Buffer

	// 1. Usage documents --format on hook pre-tool.
	if code := Run(context.Background(), []string{"--help"}, strings.NewReader(""), &out, &errOut); code != 0 {
		t.Fatalf("--help failed: %d", code)
	}
	if !strings.Contains(out.String(), "hook pre-tool") || !strings.Contains(out.String(), "--format") {
		t.Fatalf("--help should document hook pre-tool --format:\n%s", out.String())
	}

	// 2. --format antigravity fails closed in Antigravity JSON (exit 0 + stdout decision=deny) on markerless invalid inputs.
	for _, bad := range []string{"", "{bad"} {
		out.Reset()
		errOut.Reset()
		code := Run(context.Background(), []string{"hook", "pre-tool", "--format", "antigravity"}, strings.NewReader(bad), &out, &errOut)
		if code != 0 || errOut.Len() != 0 {
			t.Fatalf("hook pre-tool --format antigravity on %q want exit 0 + empty stderr, got code=%d out=%q err=%q", bad, code, out.String(), errOut.String())
		}
		var resp map[string]string
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil || resp["decision"] != "deny" || !strings.Contains(resp["reason"], string(hook.DenialMalformedPayload)) {
			t.Fatalf("hook pre-tool --format antigravity on %q want JSON deny with MALFORMED_PAYLOAD, got out=%q err=%v", bad, out.String(), err)
		}
	}

	// 3. --format claude and --format codex fail closed on stderr + exit 2 even on empty, {bad, or Antigravity-marked invalid input.
	for _, fmtName := range []string{"claude", "codex"} {
		for _, bad := range []string{"", "{bad", `{"hookEventName":"PreToolUse"`} {
			out.Reset()
			errOut.Reset()
			code := Run(context.Background(), []string{"hook", "pre-tool", "--format", fmtName}, strings.NewReader(bad), &out, &errOut)
			if code != 2 || out.Len() != 0 || !strings.Contains(errOut.String(), string(hook.DenialMalformedPayload)) {
				t.Fatalf("hook pre-tool --format %s on %q want exit 2 + stderr MALFORMED_PAYLOAD, got code=%d out=%q err=%q", fmtName, bad, code, out.String(), errOut.String())
			}
		}
	}

	// 4. Invalid --format value and unexpected positional args exit 2 with error on stderr.
	for _, args := range [][]string{
		{"hook", "pre-tool", "--format", "bogus"},
		{"hook", "pre-tool", "--format", "antigravity", "extra-arg"},
		{"hook", "pre-tool", "--unknown-flag"},
	} {
		out.Reset()
		errOut.Reset()
		code := Run(context.Background(), args, strings.NewReader("{}"), &out, &errOut)
		if code != 2 || errOut.Len() == 0 {
			t.Fatalf("%v want exit 2 + stderr error, got code=%d out=%q err=%q", args, code, out.String(), errOut.String())
		}
	}

	// 5. CROSSVERIFY_PRETOOL_FORMAT env support: antigravity, claude, invalid (exit 2), and flag overrides env.
	t.Run("env_antigravity", func(t *testing.T) {
		t.Setenv("CROSSVERIFY_PRETOOL_FORMAT", "antigravity")
		out.Reset()
		errOut.Reset()
		code := Run(context.Background(), []string{"hook", "pre-tool"}, strings.NewReader("{bad"), &out, &errOut)
		if code != 0 || !strings.Contains(out.String(), `"decision":"deny"`) || errOut.Len() != 0 {
			t.Fatalf("env antigravity on {bad want JSON deny + exit 0, got code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
	})
	t.Run("env_invalid_exits_2", func(t *testing.T) {
		t.Setenv("CROSSVERIFY_PRETOOL_FORMAT", "invalid_proto")
		out.Reset()
		errOut.Reset()
		code := Run(context.Background(), []string{"hook", "pre-tool"}, strings.NewReader(`{"tool_name":"Read","tool_input":{"file_path":"README.md"}}`), &out, &errOut)
		if code != 2 || !strings.Contains(errOut.String(), "invalid PreToolUse format") {
			t.Fatalf("invalid env format want exit 2 + stderr error, got code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
	})
	t.Run("flag_overrides_env", func(t *testing.T) {
		t.Setenv("CROSSVERIFY_PRETOOL_FORMAT", "claude")
		out.Reset()
		errOut.Reset()
		code := Run(context.Background(), []string{"hook", "pre-tool", "--format", "antigravity"}, strings.NewReader("{bad"), &out, &errOut)
		if code != 0 || !strings.Contains(out.String(), `"decision":"deny"`) || errOut.Len() != 0 {
			t.Fatalf("--format antigravity should override env=claude, got code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
	})

	// 6. Valid non-shell tool payloads allow cleanly in both Antigravity and Claude/Codex formats.
	out.Reset()
	errOut.Reset()
	agRead := `{"hookEventName":"PreToolUse","toolCall":{"name":"read_file","args":{"Path":"README.md"}}}`
	if code := Run(context.Background(), []string{"hook", "pre-tool", "--format", "antigravity"}, strings.NewReader(agRead), &out, &errOut); code != 0 || !strings.Contains(out.String(), `"decision":"allow"`) {
		t.Fatalf("valid Antigravity read_file want allow JSON + exit 0, got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	out.Reset()
	errOut.Reset()
	claudeRead := `{"tool_name":"Read","tool_input":{"file_path":"README.md"}}`
	if code := Run(context.Background(), []string{"hook", "pre-tool", "--format", "claude"}, strings.NewReader(claudeRead), &out, &errOut); code != 0 || out.Len() != 0 || errOut.Len() != 0 {
		t.Fatalf("valid Claude Read want exit 0 + empty stdout/stderr, got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
}

func TestIsInteractiveTerminalRejectsDevNullPipeAndRegularFile(t *testing.T) {
	clearOverrideInitEnv(t)

	prevTTY := isInteractiveTerminalHook
	isInteractiveTerminalHook = nil
	t.Cleanup(func() { isInteractiveTerminalHook = prevTTY })

	authPath := filepath.Join(t.TempDir(), "override_auth.json")
	prevAuthHook := overrideAuthPathHook
	overrideAuthPathHook = func() (string, error) { return authPath, nil }
	t.Cleanup(func() { overrideAuthPathHook = prevAuthHook })

	// 1. Null device (NUL on Windows, /dev/null on Unix) MUST NOT be treated as a TTY.
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("os.Open(%q): %v", os.DevNull, err)
	}
	defer devNull.Close()
	if isInteractiveTerminal(devNull) {
		t.Fatalf("F-002: isInteractiveTerminal(os.Open(%q)) = true, want false", os.DevNull)
	}
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"override", "init"}, devNull, &out, &errOut)
	if code == 0 || !strings.Contains(errOut.String(), "TTY") {
		t.Fatalf("F-002: override init with %q stdin want non-zero + TTY error, got code=%d out=%q err=%q", os.DevNull, code, out.String(), errOut.String())
	}
	out.Reset()
	errOut.Reset()
	code = Run(context.Background(), []string{"approve", "--id", "aud_devnull", "--reason", "r"}, devNull, &out, &errOut)
	if code == 0 || !strings.Contains(errOut.String(), "TTY") {
		t.Fatalf("F-002: approve with %q stdin want non-zero + TTY error, got code=%d out=%q err=%q", os.DevNull, code, out.String(), errOut.String())
	}

	// 2. Pipe MUST NOT be treated as a TTY.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer pr.Close()
	_, _ = pw.WriteString("human-pass-1\nhuman-pass-1\n")
	_ = pw.Close()
	if isInteractiveTerminal(pr) {
		t.Fatalf("F-002: isInteractiveTerminal(os.Pipe()) = true, want false")
	}
	out.Reset()
	errOut.Reset()
	code = Run(context.Background(), []string{"override", "init"}, pr, &out, &errOut)
	if code == 0 || !strings.Contains(errOut.String(), "TTY") {
		t.Fatalf("F-002: override init with pipe stdin want non-zero + TTY error, got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}

	// 3. Regular temp file MUST NOT be treated as a TTY.
	tmpFilePath := filepath.Join(t.TempDir(), "stdin.txt")
	if err := os.WriteFile(tmpFilePath, []byte("human-pass-1\nhuman-pass-1\n"), 0o600); err != nil {
		t.Fatalf("write temp stdin file: %v", err)
	}
	regFile, err := os.Open(tmpFilePath)
	if err != nil {
		t.Fatalf("open temp stdin file: %v", err)
	}
	defer regFile.Close()
	if isInteractiveTerminal(regFile) {
		t.Fatalf("F-002: isInteractiveTerminal(regular file) = true, want false")
	}
	out.Reset()
	errOut.Reset()
	code = Run(context.Background(), []string{"override", "init"}, regFile, &out, &errOut)
	if code == 0 || !strings.Contains(errOut.String(), "TTY") {
		t.Fatalf("F-002: override init with regular file stdin want non-zero + TTY error, got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}

	// 4. Nil *os.File and non-file io.Reader MUST NOT be treated as a TTY or panic.
	var nilFile *os.File
	if isInteractiveTerminal(nilFile) {
		t.Fatalf("F-002: isInteractiveTerminal((*os.File)(nil)) = true, want false")
	}
	if isInteractiveTerminal(strings.NewReader("human-pass-1\nhuman-pass-1\n")) {
		t.Fatalf("F-002: isInteractiveTerminal(strings.Reader) = true, want false")
	}

	// 5. On non-Windows, another non-TTY character device (/dev/zero) MUST NOT be treated as a TTY.
	if runtime.GOOS != "windows" {
		devZero, err := os.Open("/dev/zero")
		if err != nil {
			t.Fatalf("os.Open(/dev/zero): %v", err)
		}
		defer devZero.Close()
		if isInteractiveTerminal(devZero) {
			t.Fatalf("F-004: isInteractiveTerminal(os.Open(/dev/zero)) = true, want false")
		}
		out.Reset()
		errOut.Reset()
		code = Run(context.Background(), []string{"override", "init"}, devZero, &out, &errOut)
		if code == 0 || !strings.Contains(errOut.String(), "TTY") {
			t.Fatalf("F-004: override init with /dev/zero stdin want non-zero + TTY error, got code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
	}

	// 6. Verify helper subprocess reports "false" when invoked with non-TTY (pipe) stdin.
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	helperCmd := exec.Command(exe, "-test.run=^TestHelperIsInteractiveTerminal$")
	helperCmd.Env = append(os.Environ(), "CROSSVERIFY_TEST_HELPER_TTY=1")
	helperCmd.Stdin = strings.NewReader("")
	helperOut, err := helperCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper subprocess failed: %v\noutput=%q", err, string(helperOut))
	}
	if got := strings.TrimSpace(string(helperOut)); got != "false" {
		t.Fatalf("helper subprocess with pipe stdin = %q, want %q", got, "false")
	}

	if _, err := os.Stat(authPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("F-002: rejected override init attempts must not create %s (stat err=%v)", authPath, err)
	}
}

func TestHelperIsInteractiveTerminal(t *testing.T) {
	if os.Getenv("CROSSVERIFY_TEST_HELPER_TTY") != "1" {
		return
	}
	if isInteractiveTerminal(os.Stdin) {
		fmt.Fprintln(os.Stdout, "true")
	} else {
		fmt.Fprintln(os.Stdout, "false")
	}
	os.Exit(0)
}

func TestIsInteractiveTerminalDarwinAndUnixPTYDescriptor(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skipf("POSIX PTY descriptor test only applies to darwin/linux (current GOOS=%s)", runtime.GOOS)
	}
	python3, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("python3 not available in PATH: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	runHelperViaPython := func(t *testing.T, script string) string {
		t.Helper()
		cmd := exec.Command(python3, "-c", script, exe)
		cmd.Env = append(os.Environ(), "CROSSVERIFY_TEST_HELPER_TTY=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("python3 PTY harness failed: %v\noutput:\n%s", err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	t.Run("pty_slave_stdin_without_controlling_terminal_returns_true", func(t *testing.T) {
		const pyDetachedPTY = `
import os, pty, subprocess, sys

exe = sys.argv[1]
master_fd, slave_fd = pty.openpty()
try:
    def assert_no_ctty():
        try:
            fd = os.open("/dev/tty", os.O_RDWR)
            os.close(fd)
        except OSError:
            return
        raise RuntimeError("detached child unexpectedly has /dev/tty")

    res = subprocess.run(
        [exe, "-test.run=^TestHelperIsInteractiveTerminal$"],
        stdin=slave_fd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        preexec_fn=assert_no_ctty,
        text=True,
    )
    if res.returncode != 0:
        sys.stderr.write(res.stderr)
        sys.exit(res.returncode)
    sys.stdout.write(res.stdout)
finally:
    os.close(slave_fd)
    os.close(master_fd)
`
		got := runHelperViaPython(t, pyDetachedPTY)
		if got != "true" {
			t.Fatalf("F-004: detached PTY slave stdin without /dev/tty got %q, want %q", got, "true")
		}
	})

	t.Run("dev_zero_stdin_with_controlling_terminal_returns_false", func(t *testing.T) {
		const pyDevZeroWithCTTY = `
import fcntl, os, pty, subprocess, sys, termios

exe = sys.argv[1]
master_fd, slave_fd = pty.openpty()
try:
    devzero = os.open("/dev/zero", os.O_RDONLY)
    try:
        def attach_ctty():
            fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
            os.close(slave_fd)
            ctty = os.open("/dev/tty", os.O_RDWR)
            os.close(ctty)

        res = subprocess.run(
            [exe, "-test.run=^TestHelperIsInteractiveTerminal$"],
            stdin=devzero,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            pass_fds=(slave_fd,),
            preexec_fn=attach_ctty,
            text=True,
        )
        if res.returncode != 0:
            sys.stderr.write(res.stderr)
            sys.exit(res.returncode)
        sys.stdout.write(res.stdout)
    finally:
        os.close(devzero)
finally:
    os.close(slave_fd)
    os.close(master_fd)
`
		got := runHelperViaPython(t, pyDevZeroWithCTTY)
		if got != "false" {
			t.Fatalf("F-004: /dev/zero stdin with active PTY controlling terminal got %q, want %q", got, "false")
		}
	})
}

func TestCLIOverrideInitRefusesAgentAndCIEnvMarkers(t *testing.T) {
	prevTTY := isInteractiveTerminalHook
	isInteractiveTerminalHook = func(io.Reader) bool { return true }
	t.Cleanup(func() { isInteractiveTerminalHook = prevTTY })

	markers := []struct {
		key string
		val string
	}{
		{"CLAUDECODE", "1"},
		{"CLAUDE_CODE_ENTRYPOINT", "cli"},
		{"CODEX_CI", "1"},
		{"CODEX_SANDBOX", "seatbelt"},
		{"ANTIGRAVITY_SESSION_ID", "test"},
		{"CURSOR_AGENT", "1"},
		{"CI", "true"},
		{"GITHUB_ACTIONS", "true"},
	}

	for _, tc := range markers {
		t.Run("blocks_"+tc.key, func(t *testing.T) {
			clearOverrideInitEnv(t)
			t.Setenv(tc.key, tc.val)

			authPath := filepath.Join(t.TempDir(), "override_auth.json")
			prevAuthHook := overrideAuthPathHook
			overrideAuthPathHook = func() (string, error) { return authPath, nil }
			t.Cleanup(func() { overrideAuthPathHook = prevAuthHook })

			var out, errOut bytes.Buffer
			code := Run(context.Background(), []string{"override", "init"}, strings.NewReader("human-pass-1\nhuman-pass-1\n"), &out, &errOut)
			if code == 0 {
				t.Fatalf("F-002: override init with %s=%q must fail even with TTY hook, got code=0 out=%q", tc.key, tc.val, out.String())
			}
			if !strings.Contains(errOut.String(), tc.key) || !strings.Contains(errOut.String(), "agent/CI") {
				t.Fatalf("F-002: override init with %s=%q expected clear agent/CI error mentioning %s, got err=%q", tc.key, tc.val, tc.key, errOut.String())
			}
			if _, err := os.Stat(authPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("F-002: blocked override init must not create %s (stat err=%v)", authPath, err)
			}
		})
	}

	// Succeeds when terminal check passes and all agent/CI markers are cleared; --rotate works even if marker set.
	t.Run("succeeds_when_cleared_and_rotate_allowed", func(t *testing.T) {
		clearOverrideInitEnv(t)

		authPath := filepath.Join(t.TempDir(), "override_auth.json")
		prevAuthHook := overrideAuthPathHook
		overrideAuthPathHook = func() (string, error) { return authPath, nil }
		t.Cleanup(func() { overrideAuthPathHook = prevAuthHook })

		const pass1 = "human-override-pass-1"
		const pass2 = "human-override-pass-2"
		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"override", "init"}, strings.NewReader(pass1+"\n"+pass1+"\n"), &out, &errOut)
		if code != 0 {
			t.Fatalf("override init with cleared env expected exit 0, got code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
		if _, err := os.Stat(authPath); err != nil {
			t.Fatalf("expected override auth file created at %s: %v", authPath, err)
		}

		// Non-rotate safeguard applies ONLY to first-time enrollment; --rotate already requires current passphrase.
		t.Setenv("CI", "true")
		out.Reset()
		errOut.Reset()
		code = Run(context.Background(), []string{"override", "init", "--rotate"}, strings.NewReader(pass1+"\n"+pass2+"\n"+pass2+"\n"), &out, &errOut)
		if code != 0 {
			t.Fatalf("override init --rotate should not be blocked by first-enrollment env check, got code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
	})
}

func TestPhase3CLICredentialRedaction(t *testing.T) {
	clearOverrideInitEnv(t)
	sessDir := t.TempDir()
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
	t.Setenv("CROSSVERIFY_CONFIG", filepath.Join(t.TempDir(), "config.yaml"))
	authPath := filepath.Join(t.TempDir(), "override_auth.json")
	prevAuthHook := overrideAuthPathHook
	overrideAuthPathHook = func() (string, error) { return authPath, nil }
	t.Cleanup(func() { overrideAuthPathHook = prevAuthHook })

	const pass = "phase3-cli-passphrase"
	if err := session.InitHumanOverrideAuth(authPath, pass, time.Now().UTC()); err != nil {
		t.Fatalf("InitHumanOverrideAuth: %v", err)
	}

	prevTTY := isInteractiveTerminalHook
	isInteractiveTerminalHook = func(io.Reader) bool { return true }
	t.Cleanup(func() { isInteractiveTerminalHook = prevTTY })

	secret := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	tok := "ovr_deadbeef01234567." + secret

	cases := []struct {
		name string
		args []string
		in   string
	}{
		{
			name: "override_unexpected_positional_arg",
			args: []string{"override", "--action", "push", "unexpected_" + tok},
			in:   "",
		},
		{
			name: "override_unknown_flag_with_token",
			args: []string{"override", "--action", "push", "--bad-" + tok},
			in:   "",
		},
		{
			name: "override_bad_ttl_value_with_token",
			args: []string{"override", "--action", "push", "--ttl", tok},
			in:   "",
		},
		{
			name: "override_invalid_action_with_token",
			args: []string{"override", "--action", tok, "--reason", "r"},
			in:   "",
		},
		{
			name: "override_invalid_remote_ref_with_token",
			args: []string{"override", "--action", "push", "--reason", "r", "--remote-ref", tok},
			in:   "",
		},
		{
			name: "override_init_unexpected_positional_arg",
			args: []string{"override", "init", tok},
			in:   "",
		},
		{
			name: "override_init_unknown_flag_with_token",
			args: []string{"override", "init", "--unknown-" + tok},
			in:   "",
		},
		{
			name: "override_revoke_unexpected_positional_arg",
			args: []string{"override", "revoke", "--id", "ovr_0123456789abcdef", tok},
			in:   "",
		},
		{
			name: "override_revoke_store_error_invalid_id_with_token",
			args: []string{"override", "revoke", "--id", tok},
			in:   pass + "\n",
		},
		{
			name: "unknown_subcommand_with_token",
			args: []string{tok},
			in:   "",
		},
		{
			name: "unknown_subcommand_env_assignment_with_token",
			args: []string{"CROSSVERIFY_OVERRIDE_TOKEN=" + tok},
			in:   "",
		},
		{
			name: "hook_pre_tool_invalid_format_with_token",
			args: []string{"hook", "pre-tool", "--format", tok},
			in:   "{}",
		},
		{
			name: "hook_pre_tool_unknown_flag_with_token",
			args: []string{"hook", "pre-tool", "--bad-" + tok},
			in:   "{}",
		},
		{
			name: "hook_pre_tool_unexpected_arg_with_token",
			args: []string{"hook", "pre-tool", "--format", "claude", tok},
			in:   "{}",
		},
		{
			name: "hook_unknown_mode_with_token",
			args: []string{"hook", "badmode_" + tok},
			in:   "{}",
		},
		{
			name: "trust_add_failed_with_token",
			args: []string{"trust", "add", filepath.Join(t.TempDir(), "ws_"+tok)},
			in:   "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := Run(context.Background(), tc.args, strings.NewReader(tc.in), &out, &errOut)
			if code == 0 {
				t.Fatalf("expected non-zero exit for %v, got 0 (out=%q err=%q)", tc.args, out.String(), errOut.String())
			}
			combined := out.String() + "\n" + errOut.String()
			if strings.Contains(combined, secret) || strings.Contains(combined, tok) {
				t.Fatalf("CLI error leaked sensitive token/secret in output:\nargs=%v\nstdout=%q\nstderr=%q", tc.args, out.String(), errOut.String())
			}
		})
	}
}

func TestF004DoctorRedactsSensitiveTokens(t *testing.T) {
	t.Run("unreachable_health_body_url_host_family_paths_and_models", func(t *testing.T) {
		const (
			secretBody  = "1111111111111111111111111111111111111111111111111111111111111111"
			secretURL   = "2222222222222222222222222222222222222222222222222222222222222222"
			secretFam   = "3333333333333333333333333333333333333333333333333333333333333333"
			secretCfg   = "4444444444444444444444444444444444444444444444444444444444444444"
			secretSess  = "5555555555555555555555555555555555555555555555555555555555555555"
			secretModel = "6666666666666666666666666666666666666666666666666666666666666666"
		)
		tokBody := "ovr_aaaa1111bbbb2222." + secretBody
		tokURL := "ovr_cccc3333dddd4444." + secretURL
		tokFam := "ovr_eeee5555ffff6666." + secretFam
		tokCfg := "ovr_0000111122223333." + secretCfg
		tokSess := "ovr_4444555566667777." + secretSess
		tokModel := "ovr_88889999aaaabbbb." + secretModel

		mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = fmt.Fprintf(w, "upstream error with token %s", tokBody)
		}))
		defer mock.Close()

		base := t.TempDir()
		cfgPath := filepath.Join(base, "config_"+tokCfg+".yaml")
		sessDir := filepath.Join(base, "sessions_"+tokSess)
		cfgYAML := fmt.Sprintf(`magpie:
  base_url: "%s/gw_%s/v1"
  api_key: magpie
models:
  - alias: "alias_%s"
    family: "fam_%s"
    engine: magpie-api
    model: "model_%s"
`, mock.URL, tokURL, tokModel, tokModel, tokModel)
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}

		t.Setenv("CROSSVERIFY_CONFIG", cfgPath)
		t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
		t.Setenv("CROSSVERIFY_HOST_FAMILY", tokFam)

		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"doctor"}, strings.NewReader(""), &out, &errOut)
		if code == 0 {
			t.Fatalf("expected non-zero exit when Magpie health fails, got 0 (out=%q err=%q)", out.String(), errOut.String())
		}

		combined := out.String() + "\n" + errOut.String()
		for _, leaked := range []string{
			tokBody, secretBody,
			tokURL, secretURL,
			tokFam, secretFam,
			tokCfg, secretCfg,
			tokSess, secretSess,
			tokModel, secretModel,
		} {
			if strings.Contains(combined, leaked) {
				t.Fatalf("doctor leaked sensitive token material %q\nstdout:\n%s\nstderr:\n%s", leaked, out.String(), errOut.String())
			}
		}

		for _, linePrefix := range []string{
			"Config path:",
			"Sessions dir:",
			"Magpie URL:",
			"Host family:",
			"Magpie status: UNREACHABLE",
		} {
			var foundLine string
			for _, line := range strings.Split(out.String(), "\n") {
				if strings.Contains(line, linePrefix) {
					foundLine = line
					break
				}
			}
			if foundLine == "" || (!strings.Contains(foundLine, "ovr_[REDACTED]") && !strings.Contains(foundLine, sandbox.RedactionMarker)) {
				t.Fatalf("expected %q line to include redacted placeholder ovr_[REDACTED] or %s, got line=%q\nfull stdout:\n%s", linePrefix, sandbox.RedactionMarker, foundLine, out.String())
			}
		}
	})

	t.Run("reachable_same_family_and_missing_config_paths_redacted", func(t *testing.T) {
		const (
			secretFam = "7777777777777777777777777777777777777777777777777777777777777777"
			secretCfg = "8888888888888888888888888888888888888888888888888888888888888888"
		)
		tokFam := "ovr_abcd1234ef005678." + secretFam
		tokCfg := "ovr_1234abcd5678ef00." + secretCfg

		mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []any{map[string]any{"id": "codex/gpt-5.4"}},
			})
		}))
		defer mock.Close()

		base := t.TempDir()
		cfgPath := filepath.Join(base, "cfg_"+tokCfg+".yaml")
		cfgYAML := fmt.Sprintf(`magpie:
  base_url: "%s/v1"
  api_key: magpie
models:
  - alias: codex-gpt
    family: "%s"
    engine: magpie-api
    model: codex/gpt-5.4
`, mock.URL, tokFam)
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		t.Setenv("CROSSVERIFY_CONFIG", cfgPath)
		t.Setenv("CROSSVERIFY_SESSIONS_DIR", filepath.Join(base, "sessions"))
		t.Setenv("CROSSVERIFY_HOST_FAMILY", tokFam)

		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"doctor"}, strings.NewReader(""), &out, &errOut)
		if code == 0 {
			t.Fatalf("expected non-zero exit when no cross-family model is usable, got 0 (out=%q err=%q)", out.String(), errOut.String())
		}
		combined := out.String() + "\n" + errOut.String()
		for _, leaked := range []string{tokFam, secretFam, tokCfg, secretCfg} {
			if strings.Contains(combined, leaked) {
				t.Fatalf("doctor leaked sensitive token %q\nstdout:\n%s\nstderr:\n%s", leaked, out.String(), errOut.String())
			}
		}
		if !strings.Contains(out.String(), "ovr_[REDACTED]") || !strings.Contains(errOut.String(), "ovr_[REDACTED]") {
			t.Fatalf("expected ovr_[REDACTED] in both stdout and stderr\nstdout:\n%s\nstderr:\n%s", out.String(), errOut.String())
		}

		// Missing config path with token in CROSSVERIFY_CONFIG also must not leak in starter config instructions.
		missingCfg := filepath.Join(base, "missing_"+tokCfg+".yaml")
		t.Setenv("CROSSVERIFY_CONFIG", missingCfg)
		out.Reset()
		errOut.Reset()
		code = Run(context.Background(), []string{"doctor"}, strings.NewReader(""), &out, &errOut)
		if code == 0 {
			t.Fatalf("expected non-zero exit for missing config, got 0")
		}
		if strings.Contains(out.String()+errOut.String(), tokCfg) || strings.Contains(out.String()+errOut.String(), secretCfg) {
			t.Fatalf("doctor leaked missing config path token\nstdout:\n%s\nstderr:\n%s", out.String(), errOut.String())
		}
		if !strings.Contains(out.String(), "Create ") || !strings.Contains(out.String(), "ovr_[REDACTED]") {
			t.Fatalf("expected redacted Create <path> prompt for missing config, got:\n%s", out.String())
		}
	})
}

func testAckFile() (*os.File, bool) {
	raw := strings.TrimSpace(os.Getenv("CROSSVERIFY_TEST_ACK_FD"))
	if raw == "" {
		return nil, false
	}
	fd, err := strconv.Atoi(raw)
	if err != nil || fd <= 2 {
		return nil, false
	}
	return os.NewFile(uintptr(fd), "ack"), true
}

func TestHelperReadSecretPTY(t *testing.T) {
	if os.Getenv("CROSSVERIFY_TEST_HELPER_READSECRET") != "1" {
		return
	}
	mode := os.Getenv("CROSSVERIFY_TEST_HELPER_MODE")
	switch mode {
	case "override_init":
		authPath := os.Getenv("CROSSVERIFY_TEST_AUTH_PATH")
		code := RunWithOverrideAuthPathForTest(context.Background(), []string{"override", "init"}, authPath, os.Stdin, os.Stdout, os.Stderr)
		fmt.Fprintf(os.Stdout, "OVERRIDE_INIT_DONE=%d\n", code)
		// Wait for parent ACK before exiting so macOS/BSD does not revoke the
		// controlling PTY slave before the parent inspects restored termios flags.
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
		os.Exit(code)
	case "ctrl_c_prompt":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		br := bufio.NewReader(os.Stdin)
		_, err := readSecretLineCtx(ctx, "Passphrase: ", br, os.Stdin, os.Stdout)
		if err == nil {
			fmt.Fprintln(os.Stderr, "expected cancellation error, got nil")
			os.Exit(3)
		}
		fmt.Fprintf(os.Stdout, "CANCELLED_RESTORED err=%v\n", err)
		if ackFD, ok := testAckFile(); ok {
			_, _ = bufio.NewReader(ackFD).ReadString('\n')
			_ = ackFD.Close()
		}
		os.Exit(promptCancelExitCode(err))
	case "ctrl_c_override_init":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		authPath := os.Getenv("CROSSVERIFY_TEST_AUTH_PATH")
		code := RunWithOverrideAuthPathForTest(ctx, []string{"override", "init"}, authPath, os.Stdin, os.Stdout, os.Stderr)
		fmt.Fprintf(os.Stdout, "OVERRIDE_INIT_CANCELLED_CODE=%d\n", code)
		if ackFD, ok := testAckFile(); ok {
			_, _ = bufio.NewReader(ackFD).ReadString('\n')
			_ = ackFD.Close()
		}
		os.Exit(code)
	}
	br := bufio.NewReader(os.Stdin)
	secret, err := readSecretLine("Passphrase: ", br, os.Stdin, os.Stdout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "readSecretLine error: %v\n", err)
		os.Exit(2)
	}
	sum := sha256.Sum256([]byte(secret))
	fmt.Fprintf(os.Stdout, "SHA256=%x\n", sum)
	// Wait for parent ACK before exiting so macOS/BSD does not revoke the
	// controlling PTY slave before the parent inspects restored termios flags.
	_, _ = br.ReadString('\n')
	os.Exit(0)
}

func TestPhase3ReadSecretLineNoEchoRealPTY(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skipf("POSIX PTY no-echo test only applies to darwin/linux (current GOOS=%s)", runtime.GOOS)
	}
	python3, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("python3 not available in PATH: %v", err)
	}
	if err := exec.Command(python3, "-c", "import pty, termios, select").Run(); err != nil {
		t.Skipf("python3 pty/termios/select unavailable: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	const secretPass = "PtyNoEchoSecret!9876"
	wantSum := fmt.Sprintf("%x", sha256.Sum256([]byte(secretPass)))

	t.Run("readSecretLine_no_echo_and_restores_termios", func(t *testing.T) {
		const pyScript = `
import fcntl, os, pty, select, subprocess, sys, termios, time

exe, secret_pass, want_sha = sys.argv[1], sys.argv[2], sys.argv[3]
master_fd, slave_fd = pty.openpty()
try:
    attrs = termios.tcgetattr(slave_fd)
    attrs[3] |= termios.ECHO
    termios.tcsetattr(slave_fd, termios.TCSANOW, attrs)
    orig_lflag = termios.tcgetattr(slave_fd)[3]

    def attach_ctty():
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    proc = subprocess.Popen(
        [exe, "-test.run=^TestHelperReadSecretPTY$"],
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        start_new_session=True,
        preexec_fn=attach_ctty,
        close_fds=True,
    )

    out = bytearray()
    deadline = time.monotonic() + 30.0
    prompt_seen = False
    while time.monotonic() < deadline:
        r, _, _ = select.select([master_fd], [], [], 0.2)
        if r:
            try:
                chunk = os.read(master_fd, 4096)
            except OSError:
                chunk = b""
            if chunk:
                out.extend(chunk)
                if b"Passphrase: " in out:
                    prompt_seen = True
                    break
        if proc.poll() is not None:
            break

    if not prompt_seen:
        proc.kill()
        raise RuntimeError(f"prompt not observed on PTY master; out={bytes(out)!r}")

    cur_lflag = termios.tcgetattr(slave_fd)[3]
    if (cur_lflag & termios.ECHO) != 0:
        proc.kill()
        raise RuntimeError(f"ECHO flag still enabled on PTY slave while reading secret (lflag={cur_lflag:#x})")

    os.write(master_fd, (secret_pass + "\n").encode("utf-8"))

    want_marker = f"SHA256={want_sha}".encode("utf-8")
    marker_seen = False
    while time.monotonic() < deadline:
        if want_marker in out:
            marker_seen = True
            break
        r, _, _ = select.select([master_fd], [], [], 0.2)
        if r:
            try:
                chunk = os.read(master_fd, 4096)
            except OSError:
                chunk = b""
            if chunk:
                out.extend(chunk)
                if want_marker in out:
                    marker_seen = True
                    break
        if proc.poll() is not None:
            break

    if not marker_seen:
        if proc.poll() is None:
            proc.kill()
        raise RuntimeError(f"missing expected SHA256={want_sha} before exit; out={bytes(out)!r}")

    # Inspect restored termios BEFORE the session-leader child exits (macOS/BSD
    # revokes the controlling TTY slave vnode on session leader exit).
    after_lflag = termios.tcgetattr(slave_fd)[3]
    if after_lflag != orig_lflag:
        if proc.poll() is None:
            proc.kill()
        raise RuntimeError(f"ECHO/lflag not restored after readSecretLine: orig={orig_lflag:#x} after={after_lflag:#x}")

    os.write(master_fd, b"ack\n")
    while time.monotonic() < deadline:
        r, _, _ = select.select([master_fd], [], [], 0.2)
        if r:
            try:
                chunk = os.read(master_fd, 4096)
            except OSError:
                chunk = b""
            if chunk:
                out.extend(chunk)
        if proc.poll() is not None:
            while True:
                r2, _, _ = select.select([master_fd], [], [], 0.05)
                if not r2:
                    break
                try:
                    c2 = os.read(master_fd, 4096)
                except OSError:
                    break
                if not c2:
                    break
                out.extend(c2)
            break

    rc = proc.wait(timeout=5)
    if rc != 0:
        raise RuntimeError(f"child exited {rc}; out={bytes(out)!r}")

    out_text = out.decode("utf-8", errors="replace")
    if secret_pass in out_text or "PtyNoEchoSecret" in out_text:
        raise RuntimeError(f"passphrase echoed back on PTY master! out={out_text!r}")
    if f"SHA256={want_sha}" not in out_text:
        raise RuntimeError(f"missing expected SHA256={want_sha} in out={out_text!r}")
    if "Passphrase: \n" not in out_text and "Passphrase: \r\n" not in out_text:
        raise RuntimeError(f"expected clean newline after prompt when echo disabled; out={out_text!r}")
finally:
    os.close(slave_fd)
    os.close(master_fd)
    if "proc" in locals() and proc.poll() is None:
        proc.kill()
        proc.wait(timeout=5)
`
		cmd := exec.Command(python3, "-c", pyScript, exe, secretPass, wantSum)
		cmd.Env = append(os.Environ(), "CROSSVERIFY_TEST_HELPER_READSECRET=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("PTY readSecretLine no-echo check failed: %v\noutput:\n%s", err, string(out))
		}
	})

	t.Run("override_init_over_real_pty_no_echo", func(t *testing.T) {
		clearOverrideInitEnv(t)
		authPath := filepath.Join(t.TempDir(), "override_auth.json")
		const pyInit = `
import fcntl, os, pty, select, subprocess, sys, termios, time

exe, secret_pass = sys.argv[1], sys.argv[2]
master_fd, slave_fd = pty.openpty()
try:
    attrs = termios.tcgetattr(slave_fd)
    attrs[3] |= termios.ECHO
    termios.tcsetattr(slave_fd, termios.TCSANOW, attrs)
    orig_lflag = termios.tcgetattr(slave_fd)[3]

    def attach_ctty():
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    proc = subprocess.Popen(
        [exe, "-test.run=^TestHelperReadSecretPTY$"],
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        start_new_session=True,
        preexec_fn=attach_ctty,
        close_fds=True,
    )

    out = bytearray()
    deadline = time.monotonic() + 30.0

    def wait_for(substr):
        while time.monotonic() < deadline:
            if substr in out:
                return
            r, _, _ = select.select([master_fd], [], [], 0.2)
            if r:
                try:
                    c = os.read(master_fd, 4096)
                except OSError:
                    c = b""
                if c:
                    out.extend(c)
            if proc.poll() is not None and substr not in out:
                raise RuntimeError(f"child exited {proc.returncode} before {substr!r}; out={bytes(out)!r}")
        raise RuntimeError(f"timeout waiting for {substr!r}; out={bytes(out)!r}")

    wait_for(b"Enter new human override passphrase (min 8 chars): ")
    cur_lflag_1 = termios.tcgetattr(slave_fd)[3]
    if (cur_lflag_1 & termios.ECHO) != 0:
        proc.kill()
        raise RuntimeError(f"ECHO still enabled at first override init prompt (lflag={cur_lflag_1:#x})")
    os.write(master_fd, (secret_pass + "\n").encode("utf-8"))
    wait_for(b"Confirm human override passphrase: ")
    cur_lflag_2 = termios.tcgetattr(slave_fd)[3]
    if (cur_lflag_2 & termios.ECHO) != 0:
        proc.kill()
        raise RuntimeError(f"ECHO still enabled at confirm override init prompt (lflag={cur_lflag_2:#x})")
    os.write(master_fd, (secret_pass + "\n").encode("utf-8"))
    wait_for(b"Initialized human override auth at ")
    wait_for(b"OVERRIDE_INIT_DONE=")

    # Inspect restored termios BEFORE the session-leader child exits.
    after_lflag = termios.tcgetattr(slave_fd)[3]
    if after_lflag != orig_lflag:
        proc.kill()
        raise RuntimeError(f"lflag not restored after override init: orig={orig_lflag:#x} after={after_lflag:#x}")

    os.write(master_fd, b"ack\n")
    while time.monotonic() < deadline:
        r, _, _ = select.select([master_fd], [], [], 0.2)
        if r:
            try:
                c2 = os.read(master_fd, 4096)
            except OSError:
                c2 = b""
            if c2:
                out.extend(c2)
        if proc.poll() is not None:
            while True:
                r2, _, _ = select.select([master_fd], [], [], 0.05)
                if not r2:
                    break
                try:
                    c2 = os.read(master_fd, 4096)
                except OSError:
                    break
                if not c2:
                    break
                out.extend(c2)
            break

    rc = proc.wait(timeout=5)

    if rc != 0:
        raise RuntimeError(f"override init exited {rc}; out={bytes(out)!r}")
    out_text = out.decode("utf-8", errors="replace")
    if secret_pass in out_text or "PtyNoEchoSecret" in out_text:
        raise RuntimeError(f"override init echoed passphrase over PTY! out={out_text!r}")
finally:
    os.close(slave_fd)
    os.close(master_fd)
    if "proc" in locals() and proc.poll() is None:
        proc.kill()
        proc.wait(timeout=5)
`
		cmd := exec.Command(python3, "-c", pyInit, exe, secretPass)
		cmd.Env = append(os.Environ(),
			"CROSSVERIFY_TEST_HELPER_READSECRET=1",
			"CROSSVERIFY_TEST_HELPER_MODE=override_init",
			"CROSSVERIFY_TEST_AUTH_PATH="+authPath,
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("PTY override init failed: %v\noutput:\n%s", err, string(out))
		}
		if _, err := session.VerifyHumanOverridePassphrase(authPath, secretPass); err != nil {
			t.Fatalf("VerifyHumanOverridePassphrase after PTY init failed: %v", err)
		}
	})

	t.Run("ctrl_c_cancels_prompt_and_restores_termios", func(t *testing.T) {
		clearOverrideInitEnv(t)
		const pyCtrlC = `
import fcntl, os, pty, select, subprocess, sys, termios, time

exe = sys.argv[1]
master_fd, slave_fd = pty.openpty()
ack_r, ack_w = os.pipe()
ack_w_closed = False
ack_r_closed = False
try:
    attrs = termios.tcgetattr(slave_fd)
    attrs[3] |= termios.ECHO | termios.ISIG | termios.ICANON
    if isinstance(attrs[6][termios.VINTR], bytes):
        attrs[6][termios.VINTR] = b"\x03"
    termios.tcsetattr(slave_fd, termios.TCSANOW, attrs)
    orig_lflag = termios.tcgetattr(slave_fd)[3]

    def attach_ctty():
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    env = os.environ.copy()
    env["CROSSVERIFY_TEST_ACK_FD"] = str(ack_r)
    proc = subprocess.Popen(
        [exe, "-test.run=^TestHelperReadSecretPTY$"],
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        env=env,
        start_new_session=True,
        preexec_fn=attach_ctty,
        close_fds=True,
        pass_fds=(ack_r,),
    )
    os.close(ack_r)
    ack_r_closed = True

    out = bytearray()
    deadline = time.monotonic() + 30.0

    def wait_for(substr):
        while time.monotonic() < deadline:
            if substr in out:
                return
            r, _, _ = select.select([master_fd], [], [], 0.2)
            if r:
                try:
                    c = os.read(master_fd, 4096)
                except OSError:
                    c = b""
                if c:
                    out.extend(c)
            if proc.poll() is not None and substr not in out:
                raise RuntimeError(f"child exited {proc.returncode} before {substr!r}; out={bytes(out)!r}")
        raise RuntimeError(f"timeout waiting for {substr!r}; out={bytes(out)!r}")

    wait_for(b"Passphrase: ")
    cur_lflag = termios.tcgetattr(slave_fd)[3]
    if (cur_lflag & termios.ECHO) != 0:
        proc.kill()
        raise RuntimeError(f"ECHO still enabled at prompt before Ctrl-C (lflag={cur_lflag:#x})")

    # Send Ctrl-C WITHOUT a newline.
    os.write(master_fd, b"\x03")

    wait_for(b"CANCELLED_RESTORED")

    # Inspect restored termios BEFORE sending ACK so macOS/BSD does not revoke ctty first.
    after_lflag = termios.tcgetattr(slave_fd)[3]
    if after_lflag != orig_lflag:
        proc.kill()
        raise RuntimeError(f"ECHO/lflag not restored after Ctrl-C: orig={orig_lflag:#x} after={after_lflag:#x}")

    os.write(ack_w, b"ack\n")
    os.close(ack_w)
    ack_w_closed = True

    while time.monotonic() < deadline:
        r, _, _ = select.select([master_fd], [], [], 0.2)
        if r:
            try:
                c = os.read(master_fd, 4096)
            except OSError:
                c = b""
            if c:
                out.extend(c)
        if proc.poll() is not None:
            break

    rc = proc.wait(timeout=5)
    if rc == 0:
        raise RuntimeError(f"expected non-zero exit after Ctrl-C, got 0; out={bytes(out)!r}")
    if rc != 130:
        raise RuntimeError(f"expected clean exit code 130 after Ctrl-C, got {rc}; out={bytes(out)!r}")
finally:
    if not ack_r_closed:
        os.close(ack_r)
    if not ack_w_closed:
        os.close(ack_w)
    os.close(slave_fd)
    os.close(master_fd)
    if "proc" in locals() and proc.poll() is None:
        proc.kill()
        proc.wait(timeout=5)
`
		cmd := exec.Command(python3, "-c", pyCtrlC, exe)
		cmd.Env = append(os.Environ(),
			"CROSSVERIFY_TEST_HELPER_READSECRET=1",
			"CROSSVERIFY_TEST_HELPER_MODE=ctrl_c_prompt",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("PTY Ctrl-C prompt cancellation check failed: %v\noutput:\n%s", err, string(out))
		}
	})

	t.Run("ctrl_c_cancels_override_init_and_restores_termios", func(t *testing.T) {
		clearOverrideInitEnv(t)
		authPath := filepath.Join(t.TempDir(), "override_auth.json")
		const pyInitCtrlC = `
import fcntl, os, pty, select, subprocess, sys, termios, time

exe = sys.argv[1]
master_fd, slave_fd = pty.openpty()
ack_r, ack_w = os.pipe()
ack_w_closed = False
ack_r_closed = False
try:
    attrs = termios.tcgetattr(slave_fd)
    attrs[3] |= termios.ECHO | termios.ISIG | termios.ICANON
    if isinstance(attrs[6][termios.VINTR], bytes):
        attrs[6][termios.VINTR] = b"\x03"
    termios.tcsetattr(slave_fd, termios.TCSANOW, attrs)
    orig_lflag = termios.tcgetattr(slave_fd)[3]

    def attach_ctty():
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    env = os.environ.copy()
    env["CROSSVERIFY_TEST_ACK_FD"] = str(ack_r)
    proc = subprocess.Popen(
        [exe, "-test.run=^TestHelperReadSecretPTY$"],
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        env=env,
        start_new_session=True,
        preexec_fn=attach_ctty,
        close_fds=True,
        pass_fds=(ack_r,),
    )
    os.close(ack_r)
    ack_r_closed = True

    out = bytearray()
    deadline = time.monotonic() + 30.0

    def wait_for(substr):
        while time.monotonic() < deadline:
            if substr in out:
                return
            r, _, _ = select.select([master_fd], [], [], 0.2)
            if r:
                try:
                    c = os.read(master_fd, 4096)
                except OSError:
                    c = b""
                if c:
                    out.extend(c)
            if proc.poll() is not None and substr not in out:
                raise RuntimeError(f"child exited {proc.returncode} before {substr!r}; out={bytes(out)!r}")
        raise RuntimeError(f"timeout waiting for {substr!r}; out={bytes(out)!r}")

    wait_for(b"Enter new human override passphrase (min 8 chars): ")
    cur_lflag = termios.tcgetattr(slave_fd)[3]
    if (cur_lflag & termios.ECHO) != 0:
        proc.kill()
        raise RuntimeError(f"ECHO still enabled at override init prompt (lflag={cur_lflag:#x})")

    os.write(master_fd, b"\x03")
    wait_for(b"OVERRIDE_INIT_CANCELLED_CODE=")

    after_lflag = termios.tcgetattr(slave_fd)[3]
    if after_lflag != orig_lflag:
        proc.kill()
        raise RuntimeError(f"ECHO/lflag not restored after override init Ctrl-C: orig={orig_lflag:#x} after={after_lflag:#x}")

    os.write(ack_w, b"ack\n")
    os.close(ack_w)
    ack_w_closed = True

    rc = proc.wait(timeout=5)
    if rc != 130:
        raise RuntimeError(f"expected exit 130 from override init Ctrl-C, got {rc}; out={bytes(out)!r}")
finally:
    if not ack_r_closed:
        os.close(ack_r)
    if not ack_w_closed:
        os.close(ack_w)
    os.close(slave_fd)
    os.close(master_fd)
    if "proc" in locals() and proc.poll() is None:
        proc.kill()
        proc.wait(timeout=5)
`
		cmd := exec.Command(python3, "-c", pyInitCtrlC, exe)
		cmd.Env = append(os.Environ(),
			"CROSSVERIFY_TEST_HELPER_READSECRET=1",
			"CROSSVERIFY_TEST_HELPER_MODE=ctrl_c_override_init",
			"CROSSVERIFY_TEST_AUTH_PATH="+authPath,
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("PTY Ctrl-C override init check failed: %v\noutput:\n%s", err, string(out))
		}
		if _, statErr := os.Stat(authPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("cancelled override init must not write %s (stat err=%v)", authPath, statErr)
		}
	})
}

func TestPhase3ReadSecretLineEchoControlAndNonTTY(t *testing.T) {
	// 1. disableTerminalEcho on non-TTY handles (nil, DevNull, pipe) is always a safe no-op.
	if restore, disabled := disableTerminalEcho(nil); disabled {
		t.Fatalf("disableTerminalEcho(nil) = true, want false")
	} else {
		restore()
	}
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("os.Open(%s): %v", os.DevNull, err)
	}
	defer devNull.Close()
	if restore, disabled := disableTerminalEcho(devNull); disabled {
		t.Fatalf("disableTerminalEcho(DevNull) = true, want false")
	} else {
		restore()
	}

	// 2. readSecretLineWithEcho disables echo BEFORE reading, prints newline when disabled=true,
	//    and ALWAYS invokes restore via defer (even on EOF/read error).
	prevTTY := isInteractiveTerminalHook
	isInteractiveTerminalHook = func(io.Reader) bool { return true }
	t.Cleanup(func() { isInteractiveTerminalHook = prevTTY })

	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer pr.Close()
	_, _ = pw.WriteString("top-secret-pass\n")
	_ = pw.Close()

	var events []string
	var out bytes.Buffer
	got, err := readSecretLineWithEcho("Enter pass: ", bufio.NewReader(pr), pr, &out, func(f *os.File) (func(), bool) {
		if f != pr {
			t.Fatalf("expected *os.File passed to disableEcho")
		}
		events = append(events, "disable")
		return func() {
			events = append(events, "restore")
		}, true
	})
	if err != nil || got != "top-secret-pass" {
		t.Fatalf("readSecretLineWithEcho = (%q, %v), want (%q, nil)", got, err, "top-secret-pass")
	}
	if out.String() != "Enter pass: \n" {
		t.Fatalf("expected trailing newline when echo disabled, got %q", out.String())
	}
	if len(events) != 2 || events[0] != "disable" || events[1] != "restore" {
		t.Fatalf("unexpected disable/restore order: %v", events)
	}

	// EOF error path still restores echo cleanly.
	pr2, pw2, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 2: %v", err)
	}
	defer pr2.Close()
	_ = pw2.Close()
	restored := false
	out.Reset()
	if _, err := readSecretLineWithEcho("Enter pass: ", bufio.NewReader(pr2), pr2, &out, func(*os.File) (func(), bool) {
		return func() { restored = true }, true
	}); err == nil {
		t.Fatalf("expected EOF error on empty pipe")
	}
	if !restored {
		t.Fatalf("restore() must run on read error")
	}
}

func TestF001ReadSecretFailsClosedWhenEchoDisableFails(t *testing.T) {
	prevTTY := isInteractiveTerminalHook
	isInteractiveTerminalHook = func(io.Reader) bool { return true }
	t.Cleanup(func() { isInteractiveTerminalHook = prevTTY })

	for _, tc := range []struct {
		name        string
		disableEcho func(*os.File) (func(), bool)
	}{
		{
			name: "disableEcho_returns_false",
			disableEcho: func(*os.File) (func(), bool) {
				return func() {}, false
			},
		},
		{
			name:        "disableEcho_is_nil",
			disableEcho: nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pr, pw, err := os.Pipe()
			if err != nil {
				t.Fatalf("os.Pipe: %v", err)
			}
			defer pr.Close()
			const unread = "secret-must-not-be-read\n"
			if _, err := pw.WriteString(unread); err != nil {
				t.Fatalf("pw.WriteString: %v", err)
			}
			_ = pw.Close()

			br := bufio.NewReader(pr)
			var out bytes.Buffer
			got, err := readSecretLineWithEcho("Passphrase: ", br, pr, &out, tc.disableEcho)
			if err == nil {
				t.Fatalf("expected error when echo disable fails on interactive *os.File, got val=%q err=nil", got)
			}
			if out.Len() != 0 {
				t.Fatalf("prompt MUST NOT be written to out when echo disable fails, got %q", out.String())
			}
			remaining, readErr := io.ReadAll(br)
			if readErr != nil {
				t.Fatalf("io.ReadAll(br): %v", readErr)
			}
			if string(remaining) != unread {
				t.Fatalf("stdin MUST NOT be read when echo disable fails: got remaining %q, want %q", string(remaining), unread)
			}
		})
	}

	t.Run("non_os_file_reader_still_works_in_unit_tests", func(t *testing.T) {
		var out bytes.Buffer
		r := strings.NewReader("unit-test-secret\n")
		got, err := readSecretLineWithEcho("Passphrase: ", bufio.NewReader(r), r, &out, func(*os.File) (func(), bool) {
			t.Fatalf("disableEcho must not be called for non-*os.File reader")
			return nil, false
		})
		if err != nil || got != "unit-test-secret" {
			t.Fatalf("readSecretLineWithEcho(strings.Reader) = (%q, %v), want (%q, nil)", got, err, "unit-test-secret")
		}
	})
}

type syncEventWriter struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	events  []string
	watch   string
	watchCh chan struct{}
	watched bool
}

func (w *syncEventWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p)
	w.events = append(w.events, "out:"+string(p))
	if w.watch != "" && !w.watched && strings.Contains(w.buf.String(), w.watch) {
		w.watched = true
		if w.watchCh != nil {
			close(w.watchCh)
		}
	}
	return len(p), nil
}

func (w *syncEventWriter) Record(event string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.events = append(w.events, event)
}

func (w *syncEventWriter) Events() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]string, len(w.events))
	copy(out, w.events)
	return out
}

func (w *syncEventWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func TestF002ReadSecretLineWithEchoCtxCancelsAndRestoresBeforeReturn(t *testing.T) {
	prevTTY := isInteractiveTerminalHook
	isInteractiveTerminalHook = func(io.Reader) bool { return true }
	t.Cleanup(func() { isInteractiveTerminalHook = prevTTY })

	t.Run("os_pipe_blocks_forever_cancel_restores_before_return", func(t *testing.T) {
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe: %v", err)
		}
		t.Cleanup(func() {
			_ = pw.Close()
			_ = pr.Close()
		})

		promptCh := make(chan struct{})
		ew := &syncEventWriter{watch: "Passphrase: ", watchCh: promptCh}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		type res struct {
			val string
			err error
		}
		done := make(chan res, 1)
		go func() {
			v, e := readSecretLineWithEchoCtx(ctx, "Passphrase: ", bufio.NewReader(pr), pr, ew, func(f *os.File) (func(), bool) {
				if f != pr {
					return func() {}, false
				}
				ew.Record("disable")
				return func() {
					ew.Record("restore")
				}, true
			})
			done <- res{val: v, err: e}
		}()

		select {
		case <-promptCh:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for prompt to be written")
		}

		cancel()

		var got res
		select {
		case got = <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("readSecretLineWithEchoCtx did not return immediately on cancel()")
		}
		if !errors.Is(got.err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got (%q, %v)", got.val, got.err)
		}
		events := ew.Events()
		want := []string{"disable", "out:Passphrase: ", "restore", "out:\n"}
		// Normalize CRLF if any platform prints \n directly
		if len(events) != len(want) || events[0] != want[0] || events[1] != want[1] || events[2] != want[2] || !strings.HasPrefix(events[3], "out:") {
			t.Fatalf("unexpected event order (restore MUST run before newline and before return): got %v, want %v", events, want)
		}
	})

	t.Run("io_pipe_blocks_forever_cancel_returns_immediately", func(t *testing.T) {
		pr, pw := io.Pipe()
		t.Cleanup(func() {
			_ = pw.Close()
			_ = pr.Close()
		})

		promptCh := make(chan struct{})
		ew := &syncEventWriter{watch: "Passphrase: ", watchCh: promptCh}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		done := make(chan error, 1)
		go func() {
			_, err := readSecretLineWithEchoCtx(ctx, "Passphrase: ", bufio.NewReader(pr), pr, ew, disableTerminalEcho)
			done <- err
		}()

		select {
		case <-promptCh:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for prompt on io.Pipe")
		}
		cancel()

		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("expected context.Canceled, got %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("readSecretLineWithEchoCtx on blocking io.Pipe did not return immediately on cancel()")
		}
	})

	t.Run("cli_commands_cancel_immediately_without_newline", func(t *testing.T) {
		clearOverrideInitEnv(t)
		sessDir := t.TempDir()
		t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
		authDir := t.TempDir()
		initAuthPath := filepath.Join(authDir, "init_override_auth.json")
		createAuthPath := filepath.Join(authDir, "create_override_auth.json")
		if err := session.InitHumanOverrideAuth(createAuthPath, "valid-passphrase-1", time.Now().UTC()); err != nil {
			t.Fatalf("InitHumanOverrideAuth: %v", err)
		}

		store, err := session.NewStore(sessDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		const auditID = "aud_f002_cancel"
		if err := store.Save(&persistence.Session{
			AuditID:       auditID,
			Status:        types.JobCompleted,
			AuditType:     types.AuditCodeDelivery,
			WorkspacePath: t.TempDir(),
			LatestVerdict: types.VerdictEscalate,
			UpdatedAt:     time.Now().UTC(),
			Reviewers:     map[string]*persistence.ReviewerState{},
		}); err != nil {
			t.Fatalf("store.Save: %v", err)
		}

		cases := []struct {
			name       string
			args       []string
			authPath   string
			waitPrompt string
		}{
			{
				name:       "override_init",
				args:       []string{"override", "init"},
				authPath:   initAuthPath,
				waitPrompt: "Enter new human override passphrase",
			},
			{
				name:       "override_create",
				args:       []string{"override", "--action", "commit", "--reason", "cancel test"},
				authPath:   createAuthPath,
				waitPrompt: "Enter human override passphrase:",
			},
			{
				name:       "approve",
				args:       []string{"approve", "--id", auditID, "--reason", "cancel test"},
				authPath:   createAuthPath,
				waitPrompt: `Type "APPROVE"`,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name+"_pre_cancelled", func(t *testing.T) {
				pr, pw := io.Pipe()
				t.Cleanup(func() { _ = pw.Close(); _ = pr.Close() })
				ctx, cancel := context.WithCancel(context.Background())
				cancel()

				var out, errOut bytes.Buffer
				done := make(chan int, 1)
				go func() {
					done <- RunWithOverrideAuthPathForTest(ctx, tc.args, tc.authPath, pr, &out, &errOut)
				}()
				select {
				case code := <-done:
					if code != 130 {
						t.Fatalf("expected exit 130 on pre-cancelled %s, got %d (out=%q err=%q)", tc.name, code, out.String(), errOut.String())
					}
				case <-time.After(2 * time.Second):
					t.Fatalf("%s hung on pre-cancelled context without newline", tc.name)
				}
				if errOut.Len() == 0 {
					t.Fatalf("expected redacted cancellation error on stderr for %s", tc.name)
				}
			})

			t.Run(tc.name+"_cancelled_mid_prompt", func(t *testing.T) {
				pr, pw := io.Pipe()
				t.Cleanup(func() { _ = pw.Close(); _ = pr.Close() })
				promptCh := make(chan struct{})
				ew := &syncEventWriter{watch: tc.waitPrompt, watchCh: promptCh}
				var errOut bytes.Buffer
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()

				done := make(chan int, 1)
				go func() {
					done <- RunWithOverrideAuthPathForTest(ctx, tc.args, tc.authPath, pr, ew, &errOut)
				}()
				select {
				case <-promptCh:
				case <-time.After(2 * time.Second):
					t.Fatalf("timed out waiting for prompt %q in %s (out=%q err=%q)", tc.waitPrompt, tc.name, ew.String(), errOut.String())
				}
				cancel()
				select {
				case code := <-done:
					if code != 130 {
						t.Fatalf("expected exit 130 on mid-prompt cancel for %s, got %d (out=%q err=%q)", tc.name, code, ew.String(), errOut.String())
					}
				case <-time.After(2 * time.Second):
					t.Fatalf("%s did not return immediately when cancelled mid-prompt", tc.name)
				}
				if errOut.Len() == 0 {
					t.Fatalf("expected cancellation error on stderr for %s", tc.name)
				}
			})
		}

		if _, statErr := os.Stat(initAuthPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("cancelled override init must not write auth file (stat err=%v)", statErr)
		}
		reloaded, lerr := store.Load(auditID)
		if lerr != nil || reloaded.HumanApproval != nil {
			t.Fatalf("cancelled approve must not record HumanApproval, got err=%v approval=%+v", lerr, reloaded.HumanApproval)
		}
	})
}

func TestRunWithOverrideAuthPathForTestRestoresHook(t *testing.T) {
	clearOverrideInitEnv(t)
	prevTTY := isInteractiveTerminalHook
	isInteractiveTerminalHook = func(io.Reader) bool { return true }
	t.Cleanup(func() { isInteractiveTerminalHook = prevTTY })

	sentinelPath := filepath.Join(t.TempDir(), "sentinel_override_auth.json")
	prevAuth := overrideAuthPathHook
	overrideAuthPathHook = func() (string, error) { return sentinelPath, nil }
	t.Cleanup(func() { overrideAuthPathHook = prevAuth })

	isolatedAuthPath := filepath.Join(t.TempDir(), "isolated_override_auth.json")
	var out, errOut bytes.Buffer
	code := RunWithOverrideAuthPathForTest(
		context.Background(),
		[]string{"override", "init"},
		isolatedAuthPath,
		strings.NewReader("isolated-pass-1\nisolated-pass-1\n"),
		&out,
		&errOut,
	)
	if code != 0 {
		t.Fatalf("RunWithOverrideAuthPathForTest failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	if _, err := os.Stat(isolatedAuthPath); err != nil {
		t.Fatalf("expected isolated auth file created at %s: %v", isolatedAuthPath, err)
	}
	if _, err := os.Stat(sentinelPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected sentinel auth file untouched, stat err=%v", err)
	}
	gotAfter, err := resolveOverrideAuthPath()
	if err != nil || gotAfter != sentinelPath {
		t.Fatalf("overrideAuthPathHook was not restored after RunWithOverrideAuthPathForTest: got (%q, %v), want %q", gotAfter, err, sentinelPath)
	}
}

func TestF001CLIRedactsHumanReadableOutputsAndPreservesIssuance(t *testing.T) {
	const (
		secretWS     = "1111111111111111111111111111111111111111111111111111111111111111"
		secretCmd    = "2222222222222222222222222222222222222222222222222222222222222222"
		secretCfg    = "3333333333333333333333333333333333333333333333333333333333333333"
		secretReason = "4444444444444444444444444444444444444444444444444444444444444444"
		secretEnv    = "5555555555555555555555555555555555555555555555555555555555555555"
		secretWarn   = "6666666666666666666666666666666666666666666666666666666666666666"
		secretErr    = "7777777777777777777777777777777777777777777777777777777777777777"
		secretBranch = "8888888888888888" // kept compact so Windows .git/refs path stays below MAX_PATH
		secretRepo   = "9999aaaabbbbcccc" // kept compact so Windows .git/objects path stays below MAX_PATH
		secretFind   = "9999999999999999999999999999999999999999999999999999999999999999"
		secretAuth   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	)
	tokWS := "ovr_1111aaaa2222bbbb." + secretWS
	tokCmd := "ovr_3333cccc4444dddd." + secretCmd
	tokCfg := "ovr_5555eeee6666ffff." + secretCfg
	tokReason := "ovr_7777000088881111." + secretReason
	tokEnv := "ovr_99992222aaaa3333." + secretEnv
	tokWarn := "ovr_bbbb4444cccc5555." + secretWarn
	tokErr := "ovr_dddd6666eeee7777." + secretErr
	tokBranch := "ovr_ffff8888." + secretBranch
	tokRepo := "ovr_1212abcd." + secretRepo
	tokFind := "ovr_1212343456567878." + secretFind
	tokAuth := "ovr_9090abab1212cdcd." + secretAuth

	assertNoLeaks := func(t *testing.T, label, outStr, errStr string, forbidden ...string) {
		t.Helper()
		combined := outStr + "\n" + errStr
		for _, s := range forbidden {
			if strings.Contains(combined, s) {
				t.Fatalf("%s leaked sensitive material %q\nstdout:\n%s\nstderr:\n%s", label, s, outStr, errStr)
			}
		}
	}

	assertLineHasRedacted := func(t *testing.T, label, text, prefix string) {
		t.Helper()
		for _, line := range strings.Split(text, "\n") {
			if strings.Contains(line, prefix) {
				if !strings.Contains(line, "ovr_[REDACTED]") {
					t.Fatalf("%s expected line %q (%q) to contain ovr_[REDACTED]\nfull output:\n%s", label, prefix, line, text)
				}
				return
			}
		}
		t.Fatalf("%s missing expected line %q\nfull output:\n%s", label, prefix, text)
	}

	t.Run("trust_add_redacts_workspace_command_names_and_config_path", func(t *testing.T) {
		base := t.TempDir()
		ws := filepath.Join(base, "ws_"+tokWS)
		if err := os.MkdirAll(ws, 0o755); err != nil {
			t.Fatalf("mkdir ws: %v", err)
		}
		repoYAML := fmt.Sprintf("verify_commands:\n  \"cmd_%s\":\n    cmd: [\"go\", \"version\"]\n", tokCmd)
		if err := os.WriteFile(filepath.Join(ws, ".crossverify.yaml"), []byte(repoYAML), 0o600); err != nil {
			t.Fatalf("write .crossverify.yaml: %v", err)
		}
		cfgPath := filepath.Join(base, "cfg_"+tokCfg+".yaml")
		t.Setenv("CROSSVERIFY_CONFIG", cfgPath)
		t.Setenv("CROSSVERIFY_SESSIONS_DIR", filepath.Join(base, "sessions"))

		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"trust", "add", ws}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("trust add failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
		}
		assertNoLeaks(t, "trust add", out.String(), errOut.String(),
			tokWS, secretWS, tokCmd, secretCmd, tokCfg, secretCfg)
		assertLineHasRedacted(t, "trust add", out.String(), "Trusted .crossverify.yaml for ")
		assertLineHasRedacted(t, "trust add", out.String(), "  Commands: ")
		assertLineHasRedacted(t, "trust add", out.String(), "  Saved to: ")
		if !strings.Contains(out.String(), "  SHA-256:  ") {
			t.Fatalf("trust add missing SHA-256 line:\n%s", out.String())
		}
	})

	t.Run("approve_preview_redacts_workspace_and_reason_when_declined", func(t *testing.T) {
		prevTTY := isInteractiveTerminalHook
		isInteractiveTerminalHook = func(io.Reader) bool { return true }
		t.Cleanup(func() { isInteractiveTerminalHook = prevTTY })

		sessDir := t.TempDir()
		t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
		repo := filepath.Join(t.TempDir(), "repo_"+tokWS)
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatalf("mkdir repo: %v", err)
		}
		store, err := session.NewStore(sessDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		const auditID = "aud_approve_preview_redact"
		if err := store.Save(&persistence.Session{
			AuditID:       auditID,
			Status:        types.JobCompleted,
			AuditType:     types.AuditCodeDelivery,
			WorkspacePath: repo,
			LatestVerdict: types.VerdictEscalate,
			LatestSingle: &types.RoundResult{
				Verdict: types.VerdictEscalate,
				Findings: []types.Finding{
					{ID: "F-101", Severity: types.SeverityHigh, Status: types.StatusOpen, Summary: "open"},
				},
			},
			UpdatedAt: time.Now().UTC(),
			Reviewers: map[string]*persistence.ReviewerState{},
		}); err != nil {
			t.Fatalf("store.Save: %v", err)
		}

		reasonArg := "accepting despite " + tokReason + " and CROSSVERIFY_OVERRIDE_TOKEN=" + tokEnv
		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"approve", "--id", auditID, "--reason", reasonArg}, strings.NewReader("NO\n"), &out, &errOut)
		if code == 0 {
			t.Fatalf("expected declined approve to return non-zero, got 0 (out=%q err=%q)", out.String(), errOut.String())
		}
		assertNoLeaks(t, "approve preview", out.String(), errOut.String(),
			tokWS, secretWS, tokReason, secretReason, tokEnv, secretEnv)
		if !strings.Contains(out.String(), "CrossVerify Human Sign-Off") {
			t.Fatalf("approve preview missing header:\n%s", out.String())
		}
		assertLineHasRedacted(t, "approve preview", out.String(), "  Workspace:        ")
		assertLineHasRedacted(t, "approve preview", out.String(), "  Reason:           ")
		if !strings.Contains(out.String(), "CROSSVERIFY_OVERRIDE_TOKEN=[REDACTED]") {
			t.Fatalf("approve preview expected CROSSVERIFY_OVERRIDE_TOKEN=[REDACTED] in Reason line:\n%s", out.String())
		}
		reloaded, lerr := store.Load(auditID)
		if lerr != nil || reloaded.HumanApproval != nil {
			t.Fatalf("declined approve must not write HumanApproval, got err=%v approval=%+v", lerr, reloaded.HumanApproval)
		}
	})

	t.Run("override_preview_redacts_and_issuance_preserves_new_token", func(t *testing.T) {
		clearOverrideInitEnv(t)
		prevTTY := isInteractiveTerminalHook
		isInteractiveTerminalHook = func(io.Reader) bool { return true }
		t.Cleanup(func() { isInteractiveTerminalHook = prevTTY })

		sessDir := t.TempDir()
		t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
		authDir := filepath.Join(t.TempDir(), "auth_"+tokAuth)
		if err := os.MkdirAll(authDir, 0o755); err != nil {
			t.Fatalf("mkdir authDir: %v", err)
		}
		authPath := filepath.Join(authDir, "override_auth.json")
		prevAuthHook := overrideAuthPathHook
		overrideAuthPathHook = func() (string, error) { return authPath, nil }
		t.Cleanup(func() { overrideAuthPathHook = prevAuthHook })

		const pass = "override-redact-pass-1"
		var initOut, initErr bytes.Buffer
		if code := Run(context.Background(), []string{"override", "init"}, strings.NewReader(pass+"\n"+pass+"\n"), &initOut, &initErr); code != 0 {
			t.Fatalf("override init failed: code=%d out=%q err=%q", code, initOut.String(), initErr.String())
		}
		assertNoLeaks(t, "override init", initOut.String(), initErr.String(), tokAuth, secretAuth)
		assertLineHasRedacted(t, "override init", initOut.String(), "Initialized human override auth at ")

		repo := filepath.Join(t.TempDir(), "r_"+tokRepo)
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatalf("mkdir repo: %v", err)
		}
		runGit := func(args ...string) {
			t.Helper()
			cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
			if gout, gerr := cmd.CombinedOutput(); gerr != nil {
				t.Fatalf("git %v: %v\n%s", args, gerr, string(gout))
			}
		}
		branchName := "feat_" + tokBranch
		runGit("init", "-b", branchName)
		runGit("config", "user.name", "T")
		runGit("config", "user.email", "t@e.com")
		if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc X() {}\n"), 0o600); err != nil {
			t.Fatalf("write app.go: %v", err)
		}
		runGit("add", "app.go")
		runGit("commit", "-m", "init")

		reasonArg := "hotfix with " + tokReason + " and CROSSVERIFY_OVERRIDE_TOKEN=" + tokEnv

		// 1. Declining confirmation on push preview: masks workspace/gitdir/reason/ref and NEVER prints a new token.
		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{
			"override", "--action", "push", "--reason", reasonArg, "--workspace", repo,
			"--ref", branchName, "--remote-ref", "refs/heads/remote_" + tokBranch,
		}, strings.NewReader(pass+"\nNO\n"), &out, &errOut)
		if code == 0 {
			t.Fatalf("expected declined override to return non-zero, got 0 (out=%q err=%q)", out.String(), errOut.String())
		}
		assertNoLeaks(t, "override preview declined", out.String(), errOut.String(),
			tokRepo, secretRepo, tokReason, secretReason, tokEnv, secretEnv, tokBranch, secretBranch)
		if strings.Contains(out.String(), "CROSSVERIFY_OVERRIDE_TOKEN=ovr_") {
			t.Fatalf("declined override must not issue token, got:\n%s", out.String())
		}
		if !strings.Contains(out.String(), "CrossVerify Human Override") {
			t.Fatalf("override preview missing header:\n%s", out.String())
		}
		assertLineHasRedacted(t, "override preview", out.String(), "  Workspace: ")
		assertLineHasRedacted(t, "override preview", out.String(), "  GitDir:    ")
		assertLineHasRedacted(t, "override preview", out.String(), "  Reason:    ")
		assertLineHasRedacted(t, "override preview", out.String(), "  Ref:       ")
		if !strings.Contains(out.String(), "CROSSVERIFY_OVERRIDE_TOKEN=[REDACTED]") {
			t.Fatalf("override preview expected CROSSVERIFY_OVERRIDE_TOKEN=[REDACTED] in Reason line:\n%s", out.String())
		}

		// 1b. Declining confirmation on merge preview also masks Target branch line.
		out.Reset()
		errOut.Reset()
		code = Run(context.Background(), []string{
			"override", "--action", "merge", "--reason", reasonArg, "--workspace", repo, "--ref", branchName,
		}, strings.NewReader(pass+"\nNO\n"), &out, &errOut)
		if code == 0 {
			t.Fatalf("expected declined merge override to return non-zero, got 0")
		}
		assertNoLeaks(t, "override merge preview declined", out.String(), errOut.String(),
			tokRepo, secretRepo, tokReason, secretReason, tokEnv, secretEnv, tokBranch, secretBranch)
		assertLineHasRedacted(t, "override merge preview", out.String(), "  Target:    ")

		// 2. Confirming with OVERRIDE: preview remains masked AND newly issued token is printed verbatim!
		out.Reset()
		errOut.Reset()
		code = Run(context.Background(), []string{
			"override", "--action", "push", "--reason", reasonArg, "--workspace", repo, "--ref", branchName,
		}, strings.NewReader(pass+"\nOVERRIDE\n"), &out, &errOut)
		if code != 0 {
			t.Fatalf("confirmed override failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
		assertNoLeaks(t, "override confirmed", out.String(), errOut.String(),
			tokRepo, secretRepo, tokReason, secretReason, tokEnv, secretEnv, tokBranch, secretBranch)
		assertLineHasRedacted(t, "override confirmed preview", out.String(), "  Workspace: ")
		assertLineHasRedacted(t, "override confirmed preview", out.String(), "  Reason:    ")
		assertLineHasRedacted(t, "override confirmed preview", out.String(), "  Ref:       ")

		var issuedTok string
		for _, line := range strings.Split(out.String(), "\n") {
			if strings.HasPrefix(line, "CROSSVERIFY_OVERRIDE_TOKEN=") {
				issuedTok = strings.TrimSpace(strings.TrimPrefix(line, "CROSSVERIFY_OVERRIDE_TOKEN="))
				break
			}
		}
		if !strings.HasPrefix(issuedTok, "ovr_") || strings.Contains(issuedTok, "[REDACTED]") {
			t.Fatalf("intentional override issuance must print unredacted token verbatim, got %q\nstdout:\n%s", issuedTok, out.String())
		}
		store, err := session.NewStore(sessDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		rec, err := store.VerifyHumanOverrideToken(issuedTok, authPath, time.Now().UTC())
		if err != nil {
			t.Fatalf("VerifyHumanOverrideToken(issuedTok=%q) failed: %v", issuedTok, err)
		}
		if !strings.Contains(out.String(), "Override ID: "+rec.OverrideID+" ") {
			t.Fatalf("expected Override ID %q line in stdout, got:\n%s", rec.OverrideID, out.String())
		}

		// 3. Rotate auth path also redacts authPath token.
		out.Reset()
		errOut.Reset()
		const pass2 = "override-redact-pass-2"
		if code := Run(context.Background(), []string{"override", "init", "--rotate"}, strings.NewReader(pass+"\n"+pass2+"\n"+pass2+"\n"), &out, &errOut); code != 0 {
			t.Fatalf("override init --rotate failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
		assertNoLeaks(t, "override init --rotate", out.String(), errOut.String(), tokAuth, secretAuth)
		assertLineHasRedacted(t, "override init --rotate", out.String(), "Rotated human override passphrase at ")
	})

	t.Run("audit_output_redacts_text_and_json_while_preserving_schema", func(t *testing.T) {
		sessDir := t.TempDir()
		t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
		t.Setenv("CROSSVERIFY_CONFIG", filepath.Join(t.TempDir(), "config.yaml"))

		store, err := session.NewStore(sessDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		const auditID = "aud_text_redact_status"
		if err := store.Save(&persistence.Session{
			AuditID:       auditID,
			Status:        types.JobFailed,
			AuditType:     types.AuditCodeDelivery,
			WorkspacePath: t.TempDir(),
			LatestVerdict: types.VerdictFail,
			LatestSingle: &types.RoundResult{
				Verdict: types.VerdictFail,
				Summary: "summary mentioning " + tokReason,
				Findings: []types.Finding{
					{
						ID:                     "F-201",
						Severity:               types.SeverityHigh,
						Status:                 types.StatusOpen,
						Location:               "file_" + tokFind + ".go:12",
						Summary:                "finding leaked " + tokFind,
						Evidence:               "evidence leaked " + tokFind,
						CounterexampleOrImpact: "impact leaked " + tokFind,
						WhyTestsMissedIt:       "missed " + tokFind,
						MinimalFix:             "fix without " + tokFind,
					},
				},
				OptionEvaluation: &types.OptionEvaluation{
					RecommendedOption:    "A",
					Rationale:            "rationale " + tokReason,
					SuggestedAlternative: "alt " + tokReason,
					Options: []types.OptionAssessment{
						{OptionID: "A", Feasibility: "HIGH", Title: "title " + tokReason},
					},
				},
			},
			HumanApproval: &persistence.HumanApproval{
				ApprovedAt:      time.Now().UTC(),
				Reason:          "approved despite " + tokReason,
				AcknowledgedIDs: []string{"F-201"},
				ApprovedByTTY:   true,
			},
			Warnings:  []string{"untrusted config warning with " + tokWarn + " and CROSSVERIFY_OVERRIDE_TOKEN=" + tokEnv},
			LastError: "worker failed with " + tokErr,
			UpdatedAt: time.Now().UTC(),
			Reviewers: map[string]*persistence.ReviewerState{},
		}); err != nil {
			t.Fatalf("store.Save: %v", err)
		}

		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"status", "--id", auditID}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("status failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
		assertNoLeaks(t, "status text output", out.String(), errOut.String(),
			tokReason, secretReason, tokFind, secretFind, tokWarn, secretWarn, tokEnv, secretEnv, tokErr, secretErr)
		assertLineHasRedacted(t, "status text output", out.String(), "Human Approval: ")
		assertLineHasRedacted(t, "status text output", out.String(), "Summary: ")
		assertLineHasRedacted(t, "status text output", out.String(), "Recommended Option: ")
		assertLineHasRedacted(t, "status text output", out.String(), "  - Option A ")
		assertLineHasRedacted(t, "status text output", out.String(), "Suggested Alternative: ")
		assertLineHasRedacted(t, "status text output", out.String(), "  - F-201 ")
		assertLineHasRedacted(t, "status text output", out.String(), "      minimal_fix: ")
		assertLineHasRedacted(t, "status text output", out.String(), "Warning: ")
		assertLineHasRedacted(t, "status text output", out.String(), "Error: ")
		if !strings.Contains(out.String(), "CROSSVERIFY_OVERRIDE_TOKEN=[REDACTED]") {
			t.Fatalf("status text output expected CROSSVERIFY_OVERRIDE_TOKEN=[REDACTED] in Warning:\n%s", out.String())
		}

		// Also verify direct printAuditResult text coverage for MultiModelReport and NextAction.
		var directOut bytes.Buffer
		printAuditResult(&directOut, &transport.AuditResponse{
			AuditID:   auditID,
			AuditType: types.AuditCodeDelivery,
			Status:    types.JobFailed,
			Verdict:   types.VerdictFail,
			MultiModelReport: &types.SynthesizedReport{
				PerModelVerdicts: map[string]types.Verdict{"m_" + tokCmd: types.VerdictFail},
				DirectDisagreements: []types.Disagreement{
					{Area: "area_" + tokWarn, Note: "note_" + tokErr},
				},
			},
			Warnings:   []string{"warn_" + tokWarn},
			NextAction: "next_" + tokReason,
			Error:      "err_" + tokErr,
		}, false)
		assertNoLeaks(t, "printAuditResult text", directOut.String(), "",
			tokCmd, secretCmd, tokWarn, secretWarn, tokErr, secretErr, tokReason, secretReason)
		assertLineHasRedacted(t, "printAuditResult text", directOut.String(), "Multi-model verdicts: ")
		assertLineHasRedacted(t, "printAuditResult text", directOut.String(), "  - Disagreement [")
		assertLineHasRedacted(t, "printAuditResult text", directOut.String(), "Warning: ")
		assertLineHasRedacted(t, "printAuditResult text", directOut.String(), "Next: ")
		assertLineHasRedacted(t, "printAuditResult text", directOut.String(), "Error: ")

		// Structured JSON (--json) must redact bearer tokens in error, warnings, report, and
		// approval strings while preserving valid JSON keys, value types, and non-sensitive text.
		out.Reset()
		errOut.Reset()
		code = Run(context.Background(), []string{"status", "--id", auditID, "--json"}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("status --json failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
		assertNoLeaks(t, "status --json", out.String(), errOut.String(),
			tokReason, secretReason, tokFind, secretFind, tokWarn, secretWarn, tokEnv, secretEnv, tokErr, secretErr)

		var raw map[string]any
		if err := json.Unmarshal(out.Bytes(), &raw); err != nil {
			t.Fatalf("status --json invalid JSON object: %v\n%s", err, out.String())
		}
		for _, k := range []string{"audit_id", "status", "audit_type", "verdict", "error"} {
			if _, ok := raw[k].(string); !ok {
				t.Fatalf("status --json key %q expected JSON string, got %T (%v)", k, raw[k], raw[k])
			}
		}
		if rawWarnings, ok := raw["warnings"].([]any); !ok || len(rawWarnings) != 1 {
			t.Fatalf("status --json key \"warnings\" expected 1-element JSON array, got %T (%v)", raw["warnings"], raw["warnings"])
		}
		if rawReport, ok := raw["report"].(map[string]any); !ok {
			t.Fatalf("status --json key \"report\" expected JSON object, got %T", raw["report"])
		} else if rawFindings, ok := rawReport["findings"].([]any); !ok || len(rawFindings) != 1 {
			t.Fatalf("status --json key \"report.findings\" expected 1-element JSON array, got %T (%v)", rawReport["findings"], rawReport["findings"])
		}
		if _, ok := raw["human_approval"].(map[string]any); !ok {
			t.Fatalf("status --json key \"human_approval\" expected JSON object, got %T", raw["human_approval"])
		}

		var parsed transport.AuditResponse
		if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
			t.Fatalf("status --json invalid AuditResponse JSON: %v\n%s", err, out.String())
		}
		if parsed.AuditID != auditID || parsed.Status != types.JobFailed || parsed.AuditType != types.AuditCodeDelivery || parsed.Verdict != types.VerdictFail {
			t.Fatalf("status --json altered core metadata: id=%q status=%q type=%q verdict=%q",
				parsed.AuditID, parsed.Status, parsed.AuditType, parsed.Verdict)
		}
		if parsed.Error != "worker failed with ovr_[REDACTED]" {
			t.Fatalf("status --json expected redacted error preserving non-sensitive text, got %q", parsed.Error)
		}
		wantWarn := "untrusted config warning with ovr_[REDACTED] and CROSSVERIFY_OVERRIDE_TOKEN=[REDACTED]"
		if len(parsed.Warnings) != 1 || parsed.Warnings[0] != wantWarn {
			t.Fatalf("status --json expected redacted warnings [%q], got %#v", wantWarn, parsed.Warnings)
		}
		if parsed.HumanApproval == nil || parsed.HumanApproval.Reason != "approved despite ovr_[REDACTED]" {
			t.Fatalf("status --json expected redacted human_approval.reason, got %#v", parsed.HumanApproval)
		}
		if parsed.Report == nil || parsed.Report.Summary != "summary mentioning ovr_[REDACTED]" {
			t.Fatalf("status --json expected redacted report.summary, got %#v", parsed.Report)
		}
		if len(parsed.Report.Findings) != 1 {
			t.Fatalf("status --json expected 1 finding, got %d", len(parsed.Report.Findings))
		}
		gotF := parsed.Report.Findings[0]
		if gotF.ID != "F-201" || gotF.Severity != types.SeverityHigh || gotF.Status != types.StatusOpen {
			t.Fatalf("status --json altered finding metadata: %+v", gotF)
		}
		if gotF.Location != "file_ovr_[REDACTED].go:12" ||
			gotF.Summary != "finding leaked ovr_[REDACTED]" ||
			gotF.Evidence != "evidence leaked ovr_[REDACTED]" ||
			gotF.CounterexampleOrImpact != "impact leaked ovr_[REDACTED]" ||
			gotF.WhyTestsMissedIt != "missed ovr_[REDACTED]" ||
			gotF.MinimalFix != "fix without ovr_[REDACTED]" {
			t.Fatalf("status --json expected all finding diagnostic strings redacted cleanly, got %+v", gotF)
		}
		if parsed.Report.OptionEvaluation == nil ||
			parsed.Report.OptionEvaluation.RecommendedOption != "A" ||
			parsed.Report.OptionEvaluation.Rationale != "rationale ovr_[REDACTED]" ||
			parsed.Report.OptionEvaluation.SuggestedAlternative != "alt ovr_[REDACTED]" ||
			len(parsed.Report.OptionEvaluation.Options) != 1 ||
			parsed.Report.OptionEvaluation.Options[0].Title != "title ovr_[REDACTED]" {
			t.Fatalf("status --json expected option_evaluation redacted cleanly, got %+v", parsed.Report.OptionEvaluation)
		}
	})

	t.Run("json_audit_output_redacts_nested_fields_without_mutating_caller", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		orig := &transport.AuditResponse{
			AuditID:          "aud_json_deep_redact",
			Status:           types.JobCompleted,
			AuditType:        types.AuditOptionSelection,
			DeliveryMode:     types.DeliveryPreCommit,
			HostFamily:       "host_" + tokCfg,
			Reviewers:        []string{"rev_" + tokCmd},
			Round:            2,
			SubstantiveRound: 1,
			MaxRounds:        3,
			Verdict:          types.VerdictFail,
			NextAction:       "retry without " + tokReason,
			SessionPath:      filepath.Join("/tmp", "sess_"+tokWS, "aud.json"),
			Warnings:         []string{"warn " + tokWarn, "env CROSSVERIFY_OVERRIDE_TOKEN=" + tokEnv},
			Error:            "err " + tokErr,
			Progress: &types.ProgressSnapshot{
				AuditID:    "aud_json_deep_redact",
				Status:     types.JobRunning,
				Round:      2,
				ModelAlias: "alias_" + tokCmd,
				Turn:       3,
				MaxTurns:   10,
				Activity:   "running check with " + tokErr,
				UpdatedAt:  now,
			},
			HumanApproval: &transport.ApprovalSummary{
				ApprovedAt:      now,
				Reason:          "human approved " + tokReason,
				AcknowledgedIDs: []string{"F-301"},
				ApprovedByTTY:   true,
				OriginalVerdict: types.VerdictFail,
				Binding: &types.PassBinding{
					PolicyVersion:    "v1",
					HeadSHA:          "abc1234",
					FileHashes:       map[string]string{"dir_" + tokWS + "/a.go": "100644:deadbeef"},
					StagedFileHashes: map[string]string{"staged_" + tokWS + "/b.go": "100644:cafebabe"},
					DeletedFiles:     []string{"del_" + tokWS + "/c.go"},
					BoundAt:          now,
				},
			},
			CompactSummary: &transport.CompactAuditSummary{
				Summary:               "compact " + tokReason,
				SeverityCounts:        map[string]int{"HIGH": 1},
				BlockingSummaries:     []string{"block " + tokFind},
				SuggestedFixGroups:    map[string][]string{"pkg_" + tokWS: []string{"F-301 " + tokFind}},
				RequestedHostCommands: []string{"go test -run " + tokCmd},
				OptionEvaluation: &types.OptionEvaluation{
					RecommendedOption:    "A",
					Rationale:            "compact rationale " + tokReason,
					SuggestedAlternative: "compact alt " + tokReason,
					Options: []types.OptionAssessment{
						{
							OptionID:         "A",
							Title:            "opt title " + tokReason,
							Feasibility:      "VIABLE",
							Pros:             []string{"pro " + tokFind},
							Cons:             []string{"con " + tokWarn},
							Dealbreakers:     []string{"deal " + tokErr},
							CodebaseEvidence: []string{"ev " + tokCmd},
						},
					},
				},
				PerModelOptionEvaluations: map[string]*types.OptionEvaluation{
					"m_" + tokCmd: {
						RecommendedOption: "A",
						Rationale:         "per model rationale " + tokReason,
					},
				},
				GateNotes:  []string{"gate " + tokWarn},
				DetailHint: "hint " + tokReason,
			},
			Report: &types.RoundResult{
				Verdict: types.VerdictFail,
				Summary: "report summary " + tokReason,
				DerivedInvariants: []types.DerivedInvariant{
					{ID: "INV-1", Description: "desc " + tokFind, SourceRef: "src_" + tokWS + ".go:1"},
				},
				Stage1PlanChecks: []types.Stage1Check{
					{Requirement: "req " + tokReason, Status: "PARTIAL", Evidence: "stage1 ev " + tokFind},
				},
				Stage2CodeAndTests: types.Stage2Result{
					TestIntegrityStatus: "SOLID",
					CommandsRun: []types.ExecutedCommandResult{
						{
							CommandID: "cmd_" + tokCmd,
							Command:   []string{"go", "test", "CROSSVERIFY_OVERRIDE_TOKEN=" + tokEnv},
							Status:    "executed",
							ExitCode:  1,
							Output:    "cmd out " + tokErr,
							Reason:    "cmd reason " + tokWarn,
						},
					},
					RequestedHostCommands: []string{"run " + tokCmd},
					Findings: []types.Finding{
						{ID: "F-302", Stage: 2, Severity: types.SeverityMedium, Status: types.StatusOpen, Location: "s2_" + tokFind, Summary: "s2 " + tokFind, Evidence: "s2 ev " + tokFind},
					},
				},
				Stage3SecurityInvariants: types.Stage3Result{
					Findings: []types.Finding{
						{ID: "F-303", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "s3_" + tokFind, Summary: "s3 " + tokFind, Evidence: "s3 ev " + tokFind},
					},
				},
				Findings: []types.Finding{
					{
						ID:                     "F-301",
						Stage:                  3,
						Severity:               types.SeverityCritical,
						Status:                 types.StatusOpen,
						OptionID:               "opt_" + tokReason,
						Location:               "loc_" + tokFind + ".go:9",
						Summary:                "sum " + tokFind,
						Evidence:               "ev " + tokFind,
						CounterexampleOrImpact: "imp " + tokErr,
						WhyTestsMissedIt:       "why " + tokWarn,
						MinimalFix:             "fix " + tokReason,
					},
				},
				GateNotes: []string{"report gate " + tokWarn},
			},
			MultiModelReport: &types.SynthesizedReport{
				AggregateVerdict: types.VerdictFail,
				PerModelVerdicts: map[string]types.Verdict{"m_" + tokCmd: types.VerdictFail},
				PerModelResults: map[string]*types.RoundResult{
					"m_" + tokCmd: {
						Verdict: types.VerdictFail,
						Summary: "indiv summary " + tokReason,
						Findings: []types.Finding{
							{ID: "F-401", Severity: types.SeverityHigh, Status: types.StatusOpen, Summary: "indiv finding " + tokFind},
						},
					},
				},
				UsedModels:   map[string]string{"m_" + tokCmd: "provider/" + tokCfg},
				FailedModels: map[string]string{"bad_" + tokCmd: "failed with " + tokErr},
				ConsensusIssues: []types.CorrelationGroup{
					{ID: "CG-1", Location: "cg_" + tokFind, Stage: 3, Severity: types.SeverityHigh, FindingIDs: []string{"F-301"}, Models: []string{"m_" + tokCmd}},
				},
				SingleModelCatches: []types.SingleModelCatch{
					{ModelAlias: "m_" + tokCmd, Finding: types.Finding{ID: "F-402", Severity: types.SeverityHigh, Status: types.StatusOpen, Summary: "single catch " + tokFind}},
				},
				DirectDisagreements: []types.Disagreement{
					{Area: "area " + tokWarn, ModelVerdicts: map[string]types.Verdict{"m_" + tokCmd: types.VerdictFail}, Note: "note " + tokErr},
				},
				AllRequestedHostCmds: []string{"hostcmd " + tokCmd},
			},
			LatestTelemetry: &types.RoundTelemetry{
				DurationMs: 42,
				ByModel:    map[string]types.TokenUsage{"m_" + tokCmd: {TotalTokens: 100}},
				Attempts: []types.AttemptTelemetry{
					{ModelAlias: "m_" + tokCmd, Model: "mod_" + tokCfg, Succeeded: false, Error: "attempt err " + tokErr},
				},
			},
			CumulativeUsage: &types.TokenUsage{TotalTokens: 100, Calls: 1, ReportedCalls: 1, UsageComplete: true},
		}

		var jsonOut bytes.Buffer
		printAuditResult(&jsonOut, orig, true)

		assertNoLeaks(t, "printAuditResult deep json", jsonOut.String(), "",
			tokWS, secretWS, tokCmd, secretCmd, tokCfg, secretCfg, tokReason, secretReason,
			tokEnv, secretEnv, tokWarn, secretWarn, tokErr, secretErr, tokFind, secretFind)

		var got transport.AuditResponse
		if err := json.Unmarshal(jsonOut.Bytes(), &got); err != nil {
			t.Fatalf("printAuditResult deep json invalid JSON: %v\n%s", err, jsonOut.String())
		}
		if got.AuditID != orig.AuditID || got.Status != orig.Status || got.AuditType != orig.AuditType || got.Verdict != orig.Verdict {
			t.Fatalf("deep json altered metadata: %+v", got)
		}
		if got.Error != "err ovr_[REDACTED]" ||
			len(got.Warnings) != 2 || got.Warnings[0] != "warn ovr_[REDACTED]" || got.Warnings[1] != "env CROSSVERIFY_OVERRIDE_TOKEN=[REDACTED]" ||
			got.Progress == nil || got.Progress.Activity != "running check with ovr_[REDACTED]" ||
			got.HumanApproval == nil || got.HumanApproval.Reason != "human approved ovr_[REDACTED]" ||
			got.CompactSummary == nil || got.CompactSummary.Summary != "compact ovr_[REDACTED]" ||
			got.MultiModelReport == nil || got.MultiModelReport.FailedModels["bad_ovr_[REDACTED]"] != "failed with ovr_[REDACTED]" ||
			got.LatestTelemetry == nil || len(got.LatestTelemetry.Attempts) != 1 || got.LatestTelemetry.Attempts[0].Error != "attempt err ovr_[REDACTED]" {
			t.Fatalf("deep json did not preserve expected redacted structure:\n%s", jsonOut.String())
		}

		// Caller's original AuditResponse and nested slices/maps/structs must NOT be mutated.
		if orig.Error != "err "+tokErr ||
			orig.Warnings[0] != "warn "+tokWarn ||
			orig.Progress.Activity != "running check with "+tokErr ||
			orig.HumanApproval.Reason != "human approved "+tokReason ||
			orig.CompactSummary.Summary != "compact "+tokReason ||
			orig.Report.Findings[0].Summary != "sum "+tokFind ||
			orig.MultiModelReport.FailedModels["bad_"+tokCmd] != "failed with "+tokErr ||
			orig.LatestTelemetry.Attempts[0].Error != "attempt err "+tokErr {
			t.Fatalf("printAuditResult mutated caller's AuditResponse")
		}

		// Nil response still serializes cleanly as JSON null.
		var nilOut bytes.Buffer
		printAuditResult(&nilOut, nil, true)
		if strings.TrimSpace(nilOut.String()) != "null" {
			t.Fatalf("printAuditResult(nil, true) expected null, got %q", nilOut.String())
		}
	})
}
