package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
	if len(out1.InspectedStagedPaths) != 1 || out1.InspectedStagedPaths[0] != "app.go" {
		t.Fatalf("expected RoundOutcome.InspectedStagedPaths=[app.go], got %+v", out1.InspectedStagedPaths)
	}
	if len(out1.CitedWorkspacePaths) != 1 || out1.CitedWorkspacePaths[0] != "app.go" {
		t.Fatalf("expected RoundOutcome.CitedWorkspacePaths=[app.go], got %+v", out1.CitedWorkspacePaths)
	}
}

func TestMagpieStagedDiffDigestCapturesTailAfter32KiBTruncation(t *testing.T) {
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

	bigPath := filepath.Join(ws, "a_big.go")
	tailPath := filepath.Join(ws, "z_tail.go")
	if err := os.WriteFile(bigPath, []byte("package app\n"), 0o600); err != nil {
		t.Fatalf("write init a_big.go: %v", err)
	}
	if err := os.WriteFile(tailPath, []byte("package app\nfunc Tail() int { return 0 }\n"), 0o600); err != nil {
		t.Fatalf("write init z_tail.go: %v", err)
	}
	runGit("add", "a_big.go", "z_tail.go")
	runGit("commit", "-m", "init")

	// Build a staged patch for a_big.go exceeding sandbox.MaxOutputBytes (32 KiB) so
	// capText truncates inside a_big.go and leaves z_tail.go complete in the retained tail.
	var bigBuf strings.Builder
	bigBuf.WriteString("package app\n")
	for i := 0; i < 750; i++ {
		fmt.Fprintf(&bigBuf, "func BigFunc%04d() string { return \"payload_padding_line_%04d\" }\n", i, i)
	}
	if err := os.WriteFile(bigPath, []byte(bigBuf.String()), 0o600); err != nil {
		t.Fatalf("write large a_big.go: %v", err)
	}

	tailWorktree := []byte("package app\nfunc Tail() int { return 1 }\n")

	runWithTailStaged := func(tailStaged []byte) (RoundOutcome, bool) {
		if err := os.WriteFile(tailPath, tailStaged, 0o600); err != nil {
			t.Fatalf("write staged z_tail.go: %v", err)
		}
		runGit("add", "a_big.go", "z_tail.go")
		// Hold z_tail.go working-tree bytes identical across runs.
		if err := os.WriteFile(tailPath, tailWorktree, 0o600); err != nil {
			t.Fatalf("restore worktree z_tail.go: %v", err)
		}

		sb, err := sandbox.New(ws, nil, nil)
		if err != nil {
			t.Fatalf("sandbox.New: %v", err)
		}

		diffRes, err := sb.GitDiff(context.Background(), "staged", nil)
		if err != nil || !diffRes.Available {
			t.Fatalf("GitDiff staged failed: res=%+v err=%v", diffRes, err)
		}
		sawTrunc := diffRes.Truncated && strings.Contains(diffRes.Output, "... [truncated")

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
									"id":       "tc_read_tail",
									"type":     "function",
									"function": map[string]any{"name": "read_file", "arguments": `{"path":"z_tail.go"}`},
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
						"content": `{"verdict":"PASS","summary":"checked truncated staged diff","derived_invariants":[{"id":"INV-1","description":"Tail returns int","source_ref":"z_tail.go:2"}],"stage1_plan_checks":[{"requirement":"Check tail","status":"IMPLEMENTED","evidence":"z_tail.go:2"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
					},
				}},
			})
		}))
		defer srv.Close()

		eng := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srv.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))
		out, err := eng.RunRound(context.Background(), RoundRequest{
			AuditID:            "aud_staged_tail_trunc",
			AuditType:          types.AuditCodeDelivery,
			Target:             types.ModelConfig{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4", APIFormat: "openai_chat"},
			Sandbox:            sb,
			SystemPrompt:       "sys",
			UserPrompt:         "user",
			MaxTurns:           6,
			SubstantiveRound:   1,
			MaxRounds:          3,
			HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		}, nil)
		if err != nil {
			t.Fatalf("RunRound failed: %v", err)
		}
		return out, sawTrunc
	}

	out1, trunc1 := runWithTailStaged([]byte("package app\nfunc Tail() int { return 10 }\n"))
	out2, trunc2 := runWithTailStaged([]byte("package app\nfunc Tail() int { return 20 }\n"))
	if !trunc1 || !trunc2 {
		t.Fatalf("expected staged diff >32 KiB to truncate, got trunc1=%v trunc2=%v", trunc1, trunc2)
	}

	findDigest := func(ds []types.StagedEvidenceDigest, p string) (string, bool) {
		for _, d := range ds {
			if d.Path == p {
				return d.DiffSHA256, true
			}
		}
		return "", false
	}
	tailHash1, ok1 := findDigest(out1.InspectedStagedDigests, "z_tail.go")
	tailHash2, ok2 := findDigest(out2.InspectedStagedDigests, "z_tail.go")
	if !ok1 || !ok2 {
		t.Fatalf("expected z_tail.go in InspectedStagedDigests after truncation tail, got %+v and %+v",
			out1.InspectedStagedDigests, out2.InspectedStagedDigests)
	}
	if tailHash1 == tailHash2 {
		t.Fatalf("expected z_tail.go DiffSHA256 to change when tail staged bytes changed, both %q", tailHash1)
	}
	bigHash1, bigOK1 := findDigest(out1.InspectedStagedDigests, "a_big.go")
	bigHash2, bigOK2 := findDigest(out2.InspectedStagedDigests, "a_big.go")
	if !bigOK1 || !bigOK2 || bigHash1 != bigHash2 {
		t.Fatalf("expected unchanged a_big.go DiffSHA256 across both runs, got %q vs %q", bigHash1, bigHash2)
	}
	if out1.Eval.EvidenceDigest == out2.Eval.EvidenceDigest {
		t.Fatalf("expected Eval.EvidenceDigest to change when tail staged file changed, both %q", out1.Eval.EvidenceDigest)
	}
}

func TestExtractDiffStagedDigestsCapturesTailSectionsAfterTruncation(t *testing.T) {
	makeTruncated := func(tailLine string) string {
		return strings.Join([]string{
			"diff --git a/a_head.go b/a_head.go",
			"index 111..222 100644",
			"--- a/a_head.go",
			"+++ b/a_head.go",
			"@@ -1 +1 @@",
			"-old",
			"+head",
			"... [truncated; pass specific paths to git_diff] ...",
			"+orphaned_middle_line_of_a_head",
			"diff --git a/z_tail.go b/z_tail.go",
			"index 333..444 100644",
			"--- a/z_tail.go",
			"+++ b/z_tail.go",
			"@@ -1 +1 @@",
			"-old_tail",
			"+" + tailLine,
			"",
		}, "\n")
	}

	diff1 := makeTruncated("tail_v1")
	diff2 := makeTruncated("tail_v2")

	// ExtractDiffStagedPaths must keep pre-splice Rule 2 semantics intact (head only).
	paths := sandbox.ExtractDiffStagedPaths(diff1, "")
	if len(paths) != 1 || paths[0] != "a_head.go" {
		t.Fatalf("ExtractDiffStagedPaths must retain pre-splice credit behavior, got %v", paths)
	}

	d1 := sandbox.ExtractDiffStagedDigests(diff1, "")
	d2 := sandbox.ExtractDiffStagedDigests(diff2, "")
	if len(d1) != 2 || len(d2) != 2 {
		t.Fatalf("expected 2 staged digests (a_head.go + z_tail.go), got %+v and %+v", d1, d2)
	}
	if d1[0].Path != "a_head.go" || d1[1].Path != "z_tail.go" {
		t.Fatalf("unexpected digest paths: %+v", d1)
	}
	if d1[0].DiffSHA256 != d2[0].DiffSHA256 {
		t.Fatalf("a_head.go digest should remain identical, got %q vs %q", d1[0].DiffSHA256, d2[0].DiffSHA256)
	}
	if d1[1].DiffSHA256 == d2[1].DiffSHA256 {
		t.Fatalf("z_tail.go digest in retained tail MUST change when tail diff changes, both %q", d1[1].DiffSHA256)
	}
}
