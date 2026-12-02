package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"

	"crossverify/internal/config"
	"crossverify/internal/gate"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

func TestMagpieStagedDiffDigestCaptureAndSensitivity(t *testing.T) {
	ws := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", ws}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init")
	runGit("config", "user.email", "t@e.com")
	runGit("config", "user.name", "T")

	appPath := filepath.Join(ws, "app.go")
	if err := os.WriteFile(appPath, []byte("package app\nfunc Work() int { return 0 }\n"), 0o600); err != nil {
		t.Fatalf("write init app.go: %v", err)
	}
	runGit("add", "app.go")
	runGit("commit", "-m", "init")

	workTreeBytes := []byte("package app\nfunc Work() int { return 1 }\n")

	runWithStagedBytes := func(stagedBytes []byte) RoundOutcome {
		if err := os.WriteFile(appPath, stagedBytes, 0o600); err != nil {
			t.Fatalf("write staged app.go: %v", err)
		}
		runGit("add", "app.go")
		// Keep working-tree bytes constant across both runs while only the staged index blob varies.
		if err := os.WriteFile(appPath, workTreeBytes, 0o600); err != nil {
			t.Fatalf("restore worktree app.go: %v", err)
		}

		sb, err := sandbox.New(ws, nil, nil)
		if err != nil {
			t.Fatalf("sandbox.New: %v", err)
		}

		var turn atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := turn.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []any{
								map[string]any{
									"id":       "tc_read",
									"type":     "function",
									"function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`},
								},
								map[string]any{
									"id":       "tc_staged",
									"type":     "function",
									"function": map[string]any{"name": "git_diff", "arguments": `{"base":"staged"}`},
								},
							},
						},
					}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"message": map[string]any{
						"role":    "assistant",
						"content": `{"verdict":"PASS","summary":"checked staged","derived_invariants":[{"id":"INV-1","description":"Work returns int","source_ref":"app.go:2"}],"stage1_plan_checks":[{"requirement":"Check app","status":"IMPLEMENTED","evidence":"app.go:2"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
					},
				}},
			})
		}))
		defer srv.Close()

		eng := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srv.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))
		out, err := eng.RunRound(context.Background(), RoundRequest{
			AuditID:             "aud_staged_digest",
			AuditType:           types.AuditCodeDelivery,
			Target:              types.ModelConfig{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4", APIFormat: "openai_chat"},
			Sandbox:             sb,
			SystemPrompt:        "sys",
			UserPrompt:          "user",
			MaxTurns:            6,
			SubstantiveRound:    1,
			MaxRounds:           3,
			FilteredStagedFiles: []string{"app.go"},
			HostCommandOutputs:  []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		}, nil)
		if err != nil {
			t.Fatalf("RunRound failed: %v", err)
		}
		return out
	}

	out1 := runWithStagedBytes([]byte("package app\nfunc Work() int { return 10 }\n"))
	out2 := runWithStagedBytes([]byte("package app\nfunc Work() int { return 20 }\n"))

	if out1.Eval.Result.Verdict != types.VerdictPass || out2.Eval.Result.Verdict != types.VerdictPass {
		t.Fatalf("expected PASS on both staged runs, got %q and %q (notes=%v / %v)",
			out1.Eval.Result.Verdict, out2.Eval.Result.Verdict, out1.Eval.GateNotes, out2.Eval.GateNotes)
	}
	if out1.Eval.PolicyVersion != gate.CurrentPolicyVersion || out2.Eval.PolicyVersion != gate.CurrentPolicyVersion {
		t.Fatalf("expected PolicyVersion %q, got %q and %q", gate.CurrentPolicyVersion, out1.Eval.PolicyVersion, out2.Eval.PolicyVersion)
	}
	if len(out1.InspectedStagedDigests) != 1 || out1.InspectedStagedDigests[0].Path != "app.go" || len(out1.InspectedStagedDigests[0].DiffSHA256) != 64 {
		t.Fatalf("expected 1 populated StagedEvidenceDigest for app.go, got %+v", out1.InspectedStagedDigests)
	}
	if len(out2.InspectedStagedDigests) != 1 || out2.InspectedStagedDigests[0].Path != "app.go" || len(out2.InspectedStagedDigests[0].DiffSHA256) != 64 {
		t.Fatalf("expected 1 populated StagedEvidenceDigest for app.go on run2, got %+v", out2.InspectedStagedDigests)
	}
	if out1.InspectedStagedDigests[0].DiffSHA256 == out2.InspectedStagedDigests[0].DiffSHA256 {
		t.Fatalf("expected different DiffSHA256 when staged bytes changed, both got %q", out1.InspectedStagedDigests[0].DiffSHA256)
	}
	if len(out1.InspectedEvidence) != 1 || len(out2.InspectedEvidence) != 1 ||
		out1.InspectedEvidence[0].ContentSHA256 != out2.InspectedEvidence[0].ContentSHA256 {
		t.Fatalf("expected identical working-tree ContentSHA256 across both runs, got %+v vs %+v", out1.InspectedEvidence, out2.InspectedEvidence)
	}
	if out1.Eval.EvidenceDigest == out2.Eval.EvidenceDigest {
		t.Fatalf("expected Eval.EvidenceDigest to change when staged diff bytes changed, both got %q", out1.Eval.EvidenceDigest)
	}
}
