package orchestrator

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/gate"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func TestV11OptionSelectionReadOnlyCandidateHashAndRemovedOptionArchive(t *testing.T) {
	ws := t.TempDir()
	_ = os.WriteFile(filepath.Join(ws, "design.md"), []byte("# Options v1\nOption A vs B"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() {}\n"), 0o600)

	var m1Calls, m2Calls atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s := string(body)
		// Verify option_selection NEVER advertises run_verify_command even when workspace has trusted commands!
		if strings.Contains(s, "run_verify_command") {
			t.Fatalf("option_selection must NOT advertise run_verify_command tool")
		}
		w.Header().Set("Content-Type", "application/json")
		isM1 := strings.Contains(s, "model-1")
		if isM1 {
			n := m1Calls.Add(1)
			if n%2 == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role": "assistant",
						"tool_calls": []any{
							map[string]any{
								"id": "r1a", "type": "function",
								"function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`},
							},
							map[string]any{
								"id": "r1b", "type": "function",
								"function": map[string]any{"name": "read_file", "arguments": `{"path":"design.md"}`},
							},
						},
					}}},
					"usage": map[string]any{"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120},
				})
				return
			}
			// Round 1 (3 options A,B,C): recommends B with finding on C; Round 2 (C removed, only A,B): recommends B!
			if !strings.Contains(s, "Adversarial Re-Verification Round") {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role":    "assistant",
						"content": `{"verdict":"PASS","summary":"B wins","derived_invariants":[{"id":"INV-1","description":"clean","source_ref":"app.go:1"}],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"option_evaluation":{"recommended_option":"B","rationale":"best","options":[{"option_id":"A","title":"A","feasibility":"RISKY","pros":[],"cons":[],"dealbreakers":[],"codebase_evidence":["app.go:1"]},{"option_id":"B","title":"B","feasibility":"VIABLE","pros":["clean"],"cons":[],"dealbreakers":[],"codebase_evidence":["app.go:2"]},{"option_id":"C","title":"C","feasibility":"INFEASIBLE","pros":[],"cons":[],"dealbreakers":["bad"],"codebase_evidence":["app.go:1"]}]},"findings":[{"id":"F-001","stage":3,"severity":"HIGH","status":"OPEN","option_id":"C","location":"app.go:1","summary":"C broken","evidence":"e","counterexample_or_impact":"i"}]}`,
					}}},
					"usage": map[string]any{"prompt_tokens": 120, "completion_tokens": 30, "total_tokens": 150},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"B still wins","derived_invariants":[{"id":"INV-1","description":"clean","source_ref":"app.go:1"}],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"option_evaluation":{"recommended_option":"B","rationale":"best","options":[{"option_id":"A","title":"A","feasibility":"RISKY","pros":[],"cons":[],"dealbreakers":[],"codebase_evidence":["app.go:1"]},{"option_id":"B","title":"B","feasibility":"VIABLE","pros":["clean"],"cons":[],"dealbreakers":[],"codebase_evidence":["app.go:2"]}]},"findings":[]}`,
				}}},
				"usage": map[string]any{"prompt_tokens": 110, "completion_tokens": 25, "total_tokens": 135},
			})
			return
		}
		n := m2Calls.Add(1)
		if n%2 == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{
							"id": "r2a", "type": "function",
							"function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`},
						},
						map[string]any{
							"id": "r2b", "type": "function",
							"function": map[string]any{"name": "read_file", "arguments": `{"path":"design.md"}`},
						},
					},
				}}},
			})
			return
		}
		// M2 picks A in round 1 (disagrees with M1's B -> ESCALATE), picks B in round 2 -> unanimous PASS!
		if !strings.Contains(s, "Adversarial Re-Verification Round") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"A wins","derived_invariants":[{"id":"INV-1","description":"clean","source_ref":"app.go:1"}],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"option_evaluation":{"recommended_option":"A","rationale":"fast","options":[{"option_id":"A","title":"A","feasibility":"VIABLE","pros":["fast"],"cons":[],"dealbreakers":[],"codebase_evidence":["app.go:1"]},{"option_id":"B","title":"B","feasibility":"RISKY","pros":[],"cons":[],"dealbreakers":[],"codebase_evidence":["app.go:2"]},{"option_id":"C","title":"C","feasibility":"INFEASIBLE","pros":[],"cons":[],"dealbreakers":["bad"],"codebase_evidence":["app.go:1"]}]},"findings":[]}`,
				}}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","summary":"B wins","derived_invariants":[{"id":"INV-1","description":"clean","source_ref":"app.go:1"}],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"option_evaluation":{"recommended_option":"B","rationale":"agreed","options":[{"option_id":"A","title":"A","feasibility":"RISKY","pros":[],"cons":[],"dealbreakers":[],"codebase_evidence":["app.go:1"]},{"option_id":"B","title":"B","feasibility":"VIABLE","pros":["clean"],"cons":[],"dealbreakers":[],"codebase_evidence":["app.go:2"]}]},"findings":[]}`,
			}}},
		})
	}))
	defer mock.Close()

	cfg := config.DefaultConfig()
	cfg.Magpie.BaseURL = mock.URL + "/v1"
	normWS, _ := config.NormalizeWorkspacePath(ws)
	// Even with a globally trusted verify command configured for this workspace, option_selection MUST stay strictly read-only!
	cfg.Projects[normWS] = config.ProjectConfig{
		VerifyCommands: map[string]types.VerifyCommand{"test": {Cmd: []string{"go", "test", "./..."}}},
	}
	cfg.Models = []types.ModelConfig{
		{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", ReasoningEffort: "high", APIFormat: "openai_chat"},
		{Alias: "m2", Family: "anthropic", Engine: "magpie-api", Model: "model-2", ReasoningEffort: "high", APIFormat: "openai_chat"},
	}
	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	pb := prompts.NewBuilder("")
	reg := engine.NewRegistry()
	reg.Register(engine.NewMagpieAPIEngine(cfg.Magpie, pb))
	svc := New(cfg, store, reg, pb)

	wait := 10
	resp1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:   ws,
		Objective:       "Choose architecture",
		AuditType:       types.AuditOptionSelection,
		ArtifactPaths:   []string{"design.md"},
		Options:         []types.CandidateOption{{ID: "A", Title: "Opt A", Summary: "sA"}, {ID: "B", Title: "Opt B", Summary: "sB"}, {ID: "C", Title: "Opt C", Summary: "sC"}},
		ReviewerCount:   2,
		CallerFamily:    "google",
		ReasoningEffort: "low", // one-round override must NOT overwrite baseline "high"
		WaitSeconds:     &wait,
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit option_selection: %v", err)
	}
	// M1 picked B, M2 picked A -> multi-model recommendation split -> ESCALATE!
	if resp1.Verdict != types.VerdictEscalate || resp1.MultiModelReport == nil || len(resp1.MultiModelReport.DirectDisagreements) == 0 {
		b, _ := json.MarshalIndent(resp1, "", "  ")
		t.Fatalf("expected multi-model recommendation split ESCALATE, got:\n%s", string(b))
	}
	// Verify baseline reasoning_effort on persisted reviewer state stayed "high" (one-round override did not leak!).
	sessAfterR1, _ := store.Load(resp1.AuditID)
	if sessAfterR1.Reviewers["m1"].Model.ReasoningEffort != "high" {
		t.Fatalf("one-round effort override leaked into persisted baseline: %q", sessAfterR1.Reviewers["m1"].Model.ReasoningEffort)
	}

	// Edit disk design.md AND drop option C; even with failing_only (both m1 & m2 had PASS),
	// CandidateRevHash change MUST force BOTH reviewers to re-run and archive C's finding!
	_ = os.WriteFile(filepath.Join(ws, "design.md"), []byte("# Options v2\nOption A vs B refined"), 0o600)
	resp2, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:        resp1.AuditID,
		AuthorResponse: "Removed C, refined A vs B",
		Options:        []types.CandidateOption{{ID: "A", Title: "Opt A", Summary: "sA"}, {ID: "B", Title: "Opt B", Summary: "sB"}},
		ReverifyScope:  types.ScopeFailingOnly,
		WaitSeconds:    &wait,
	}, nil)
	if err != nil {
		t.Fatalf("Reverify option_selection: %v", err)
	}
	if resp2.Verdict != types.VerdictPass {
		t.Fatalf("expected unanimous PASS after converging on B, got %+v", resp2)
	}
	if m1Calls.Load() != 4 || m2Calls.Load() != 4 {
		t.Fatalf("expected BOTH reviewers re-run on CandidateRevHash change (4 calls each), got m1=%d m2=%d", m1Calls.Load(), m2Calls.Load())
	}
	sessAfterR2, _ := store.Load(resp1.AuditID)
	if len(sessAfterR2.Reviewers["m1"].ArchivedFindings) != 1 || sessAfterR2.Reviewers["m1"].ArchivedFindings[0].OptionID != "C" {
		t.Fatalf("expected removed option C finding archived, got %+v", sessAfterR2.Reviewers["m1"].ArchivedFindings)
	}
	if len(sessAfterR2.AttemptLog) != 2 || sessAfterR2.CumulativeUsage.Calls == 0 {
		t.Fatalf("expected 2 AttemptLog records and non-zero cumulative usage, got attempts=%d usage=%+v", len(sessAfterR2.AttemptLog), sessAfterR2.CumulativeUsage)
	}

	// F-010: Verify cleared FailedVerifyCmds with FailedVerifyCmdsTracked=true does NOT resurrect legacy failures on reload.
	clearedSess := &persistence.Session{
		AuditID:       "aud_cleared_cmds",
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: normWS,
		ReviewerOrder: []string{"m1"},
		History: []persistence.RoundHistoryEntry{{
			RoundNumber: 1,
			SingleResult: &types.RoundResult{
				Stage2CodeAndTests: types.Stage2Result{
					CommandsRun: []types.ExecutedCommandResult{{CommandID: "test", Command: []string{"go", "test"}, Status: "executed", ExitCode: 1}},
				},
			},
		}},
		Reviewers: map[string]*persistence.ReviewerState{
			"m1": {FailedVerifyCmds: []types.ExecutedCommandResult{}, FailedVerifyCmdsTracked: true},
		},
	}
	_ = store.Save(clearedSess)
	reloadedCleared, _ := store.Load("aud_cleared_cmds")
	if got := recoverFailedVerifyCmds(reloadedCleared, "m1", reloadedCleared.Reviewers["m1"]); len(got) != 0 {
		t.Fatalf("cleared FailedVerifyCmds resurrected after reload: %+v", got)
	}

	// F-011: Dead-PID interrupted session polled via GetStatus durably finalizes ActiveAttempt into AttemptLog.
	deadSess := &persistence.Session{
		AuditID:       "aud_dead_pid",
		Status:        types.JobRunning,
		OwnerPID:      99999999, // dead PID
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: normWS,
		ActiveAttempt: &persistence.ActiveAttempt{AttemptID: "att_dead_1"},
		Reviewers:     map[string]*persistence.ReviewerState{},
	}
	_ = store.Save(deadSess)
	stResp, err := svc.GetStatus(context.Background(), "aud_dead_pid", 0, nil)
	if err != nil || stResp.Status != types.JobInterrupted {
		t.Fatalf("expected JobInterrupted from dead PID, got resp=%+v err=%v", stResp, err)
	}
	reloadedDead, _ := store.Load("aud_dead_pid")
	if reloadedDead.ActiveAttempt != nil || len(reloadedDead.AttemptLog) != 1 || reloadedDead.AttemptLog[0].Status != string(types.JobInterrupted) {
		t.Fatalf("expected GetStatus to durably finalize interrupted attempt, got active=%+v log=%+v", reloadedDead.ActiveAttempt, reloadedDead.AttemptLog)
	}
}

type blockingCancelEngine struct {
	started chan struct{}
	release chan struct{}
	exited  chan struct{}
}

func (b *blockingCancelEngine) Kind() string { return "magpie-api" }
func (b *blockingCancelEngine) Health(ctx context.Context) engine.EngineHealth {
	return engine.EngineHealth{Reachable: true}
}
func (b *blockingCancelEngine) RunRound(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
	close(b.started)
	<-b.release
	defer close(b.exited)
	return engine.RoundOutcome{
		UsedModel: req.Target,
		ExecutedCmds: []types.ExecutedCommandResult{{
			CommandID: "test",
			Command:   []string{"go", "test", "./..."},
			Status:    "executed",
			ExitCode:  1,
			Output:    "FAIL pkg",
		}},
		Attempts: []types.AttemptTelemetry{{
			ModelAlias: req.Target.Alias,
			Model:      req.Target.Model,
			Succeeded:  false,
			Error:      "late cancel",
			Usage:      types.TokenUsage{PromptTokens: 500, CompletionTokens: 100, TotalTokens: 600, Calls: 1, ReportedCalls: 1, UsageComplete: true},
		}},
	}, context.Canceled
}

func TestV11Round2FixesInPlaceArtifactEditSlowCancelAndAliasParity(t *testing.T) {
	// 1. F-005: Editing an option_selection disk artifact in place between Round 1 and Round 2
	// without re-passing artifact_paths or cold_start MUST force re-reading the revised artifact!
	ws := t.TempDir()
	_ = os.WriteFile(filepath.Join(ws, "design.md"), []byte("# Options v1\nA vs B"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\n"), 0o600)

	var optCalls atomic.Int32
	mockOpt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := optCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			// Round 1 reads BOTH app.go and design.md -> PASS
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{"id": "c1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}},
						map[string]any{"id": "c2", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"design.md"}`}},
					},
				}}},
			})
			return
		}
		if n == 2 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"A","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"option_evaluation":{"recommended_option":"A","rationale":"ok","options":[{"option_id":"A","feasibility":"VIABLE","pros":["p"],"cons":[],"dealbreakers":[],"codebase_evidence":["app.go:1"]},{"option_id":"B","feasibility":"RISKY","pros":[],"cons":[],"dealbreakers":[],"codebase_evidence":["app.go:1"]}]},"findings":[]}`,
				}}},
			})
			return
		}
		if n == 3 || n == 5 {
			// Rounds 2 AND 3 read ONLY app.go — deliberately skipping revised design.md!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{"id": "c3", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}},
					},
				}}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","summary":"A again","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"option_evaluation":{"recommended_option":"A","rationale":"ok","options":[{"option_id":"A","feasibility":"VIABLE","pros":["p"],"cons":[],"dealbreakers":[],"codebase_evidence":["app.go:1"]},{"option_id":"B","feasibility":"RISKY","pros":[],"cons":[],"dealbreakers":[],"codebase_evidence":["app.go:1"]}]},"findings":[]}`,
			}}},
		})
	}))
	defer mockOpt.Close()

	cfg := config.DefaultConfig()
	cfg.Magpie.BaseURL = mockOpt.URL + "/v1"
	cfg.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	store, _ := session.NewStore(t.TempDir())
	pb := prompts.NewBuilder("")
	reg := engine.NewRegistry()
	reg.Register(engine.NewMagpieAPIEngine(cfg.Magpie, pb))
	svc := New(cfg, store, reg, pb)
	wait := 10
	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Select option",
		AuditType:     types.AuditOptionSelection,
		ArtifactPaths: []string{"design.md"},
		Options:       []types.CandidateOption{{ID: "A", Title: "A", Summary: "sA"}, {ID: "B", Title: "B", Summary: "sB"}},
		CallerFamily:  "google",
		WaitSeconds:   &wait,
	}, "", nil)
	if err != nil || r1.Verdict != types.VerdictPass {
		t.Fatalf("Round 1 option_selection expected PASS, got resp=%+v err=%v", r1, err)
	}
	// Modify design.md IN PLACE on disk and call Reverify WITHOUT artifact_paths or cold_start!
	_ = os.WriteFile(filepath.Join(ws, "design.md"), []byte("# Options v2\nMajor revision to A and B"), 0o600)
	r2, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:        r1.AuditID,
		AuthorResponse: "Revised design.md in place",
		WaitSeconds:    &wait,
	}, nil)
	if err != nil {
		t.Fatalf("Round 2 Reverify err: %v", err)
	}
	if r2.Verdict != types.VerdictFail {
		t.Fatalf("Round 2 approving in-place revised design.md WITHOUT reading design.md MUST FAIL, got %+v", r2)
	}
	// Round 3 STILL skips design.md: Round 2's FAIL must NOT have marked design.md as evaluated!
	r3, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:        r1.AuditID,
		AuthorResponse: "Retry without reading design.md",
		WaitSeconds:    &wait,
	}, nil)
	if err != nil {
		t.Fatalf("Round 3 Reverify err: %v", err)
	}
	if r3.Verdict == types.VerdictPass {
		t.Fatalf("Round 3 skipping revised design.md after Round 2 FAIL MUST NOT PASS (got %+v)", r3)
	}

	// 2. F-011: Slow worker outlasting Cancel timeout preserves single JobCancelled record AND
	// backfills measured usage (counted once) + observed failed verifier command!
	blk := &blockingCancelEngine{
		started: make(chan struct{}),
		release: make(chan struct{}),
		exited:  make(chan struct{}),
	}
	blkReg := engine.NewRegistry()
	blkReg.Register(blk)
	blkStoreDir := t.TempDir()
	blkStore, _ := session.NewStore(blkStoreDir)
	blkSvc := New(cfg, blkStore, blkReg, pb)
	blkSvc.setCancelWaitTimeout(50 * time.Millisecond)

	zeroWait := 0
	startResp, err := blkSvc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Slow cancel race",
		AuditType:     types.AuditCodeDelivery,
		CallerFamily:  "google",
		WaitSeconds:   &zeroWait,
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit slow cancel: %v", err)
	}
	<-blk.started
	cancelResp, err := blkSvc.Cancel(startResp.AuditID)
	if err != nil || cancelResp.Status != types.JobCancelled {
		t.Fatalf("Cancel expected JobCancelled, got resp=%+v err=%v", cancelResp, err)
	}
	// Now release the late worker and wait for it to finish.
	close(blk.release)
	<-blk.exited
	time.Sleep(50 * time.Millisecond)
	afterLate, err := blkStore.Load(startResp.AuditID)
	if err != nil {
		t.Fatalf("Load after late worker: %v", err)
	}
	if afterLate.Status != types.JobCancelled || len(afterLate.AttemptLog) != 1 || afterLate.AttemptLog[0].Status != string(types.JobCancelled) {
		t.Fatalf("late worker must keep single cancelled AttemptRecord: status=%s attempts=%+v", afterLate.Status, afterLate.AttemptLog)
	}
	if afterLate.AttemptLog[0].Telemetry.TotalUsage.TotalTokens != 600 || afterLate.CumulativeUsage.TotalTokens != 600 {
		t.Fatalf("late worker measured usage must be backfilled once into single AttemptRecord & CumulativeUsage, got rec=%+v cum=%+v", afterLate.AttemptLog[0].Telemetry.TotalUsage, afterLate.CumulativeUsage)
	}
	if len(afterLate.Reviewers["m1"].FailedVerifyCmds) != 1 || afterLate.Reviewers["m1"].FailedVerifyCmds[0].CommandID != "test" {
		t.Fatalf("late worker observed failed verify command must be persisted, got %+v", afterLate.Reviewers["m1"].FailedVerifyCmds)
	}

	// 3. F-011: Interrupted recovery in GetStatus MUST surface Save errors instead of silently suppressing them.
	normWS, _ := config.NormalizeWorkspacePath(ws)
	errStoreDir := t.TempDir()
	errStore, _ := session.NewStore(errStoreDir)
	errSvc := New(cfg, errStore, reg, pb)
	deadID := "aud_dead_save_fail"
	_ = errStore.Save(&persistence.Session{
		AuditID:       deadID,
		Status:        types.JobRunning,
		OwnerPID:      99999999,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: normWS,
		ActiveAttempt: &persistence.ActiveAttempt{AttemptID: "att_dead_fail"},
		Reviewers:     map[string]*persistence.ReviewerState{},
	})
	sessFile := filepath.Join(errStoreDir, deadID+".json")
	unlockDead := blockSessionSaveForTest(t, errStoreDir, sessFile)
	defer unlockDead()
	if _, serr := errSvc.GetStatus(context.Background(), deadID, 0, nil); serr == nil {
		t.Fatalf("GetStatus interrupted recovery must surface Save failure instead of suppressing it")
	}

	// 4. F-011: When worker finishes on Cancel with measured usage AND its Save() fails,
	// Cancel() MUST surface that error rather than writing an empty-usage provisional cancelled record!
	failCancelEng := &blockingCancelEngine{
		started: make(chan struct{}),
		release: make(chan struct{}),
		exited:  make(chan struct{}),
	}
	fcReg := engine.NewRegistry()
	fcReg.Register(failCancelEng)
	fcDir := t.TempDir()
	fcStore, _ := session.NewStore(fcDir)
	fcSvc := New(cfg, fcStore, fcReg, pb)
	fcSvc.setCancelWaitTimeout(2 * time.Second)
	fcStart, err := fcSvc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Cancel worker save error",
		AuditType:     types.AuditCodeDelivery,
		CallerFamily:  "google",
		WaitSeconds:   &zeroWait,
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit cancel save fail: %v", err)
	}
	<-failCancelEng.started
	fcSessFile := filepath.Join(fcDir, fcStart.AuditID+".json")
	unlockCancel := blockSessionSaveForTest(t, fcDir, fcSessFile)
	defer unlockCancel()
	// Release worker immediately as Cancel runs so worker reaches Save() and fails!
	close(failCancelEng.release)
	if _, cerr := fcSvc.Cancel(fcStart.AuditID); cerr == nil {
		t.Fatalf("Cancel must surface worker Save() failure instead of clobbering with empty-usage provisional record")
	}
	<-failCancelEng.exited

	// 6. F-010 end-to-end reload: Round 1 fails trusted cmd -> Round 2 passes trusted cmd (clearing ledger) ->
	// persisted & reloaded in Round 3 MUST NOT resurrect the Round 1 failure from History!
	cmdWS := t.TempDir()
	_ = os.WriteFile(filepath.Join(cmdWS, "app.go"), []byte("package app\n"), 0o600)
	var cmdRound atomic.Int32
	cmdEng := &scriptedVerifyCmdEngine{round: &cmdRound}
	cmdReg := engine.NewRegistry()
	cmdReg.Register(cmdEng)
	cmdStore, _ := session.NewStore(t.TempDir())
	cmdCfg := config.DefaultConfig()
	cmdCfg.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	cmdSvc := New(cmdCfg, cmdStore, cmdReg, pb)
	// Round 1: fails trusted command "test"
	cr1, err := cmdSvc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: cmdWS,
		Objective:     "Failed cmd lifecycle",
		AuditType:     types.AuditCodeDelivery,
		CallerFamily:  "google",
		WaitSeconds:   &wait,
	}, "", nil)
	if err != nil || cr1.Verdict != types.VerdictFail {
		t.Fatalf("cmd Round 1 want FAIL, got resp=%+v err=%v", cr1, err)
	}
	// Round 2: passes trusted command "test" -> clears FailedVerifyCmds and sets FailedVerifyCmdsTracked=true
	cr2, err := cmdSvc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:        cr1.AuditID,
		AuthorResponse: "Fixed failing test",
		WaitSeconds:    &wait,
	}, nil)
	if err != nil || cr2.Verdict != types.VerdictPass {
		t.Fatalf("cmd Round 2 want PASS, got resp=%+v err=%v", cr2, err)
	}
	// Reload from disk and start Round 3 without re-running "test" — cleared ledger must stay empty!
	reloadedCmdSess, err := cmdStore.Load(cr1.AuditID)
	if err != nil {
		t.Fatalf("reload cmd session: %v", err)
	}
	if !reloadedCmdSess.Reviewers["m1"].FailedVerifyCmdsTracked || len(recoverFailedVerifyCmds(reloadedCmdSess, "m1", reloadedCmdSess.Reviewers["m1"])) != 0 {
		t.Fatalf("reloaded cleared ledger resurrected Round 1 failure: %+v", reloadedCmdSess.Reviewers["m1"])
	}
}

type scriptedVerifyCmdEngine struct {
	round *atomic.Int32
}

func (s *scriptedVerifyCmdEngine) Kind() string { return "magpie-api" }
func (s *scriptedVerifyCmdEngine) Health(ctx context.Context) engine.EngineHealth {
	return engine.EngineHealth{Reachable: true}
}
func (s *scriptedVerifyCmdEngine) RunRound(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
	n := s.round.Add(1)
	var execCmd types.ExecutedCommandResult
	if n == 1 {
		execCmd = types.ExecutedCommandResult{CommandID: "test", Command: []string{"go", "test", "./..."}, Status: "executed", ExitCode: 1, Output: "FAIL"}
	} else {
		execCmd = types.ExecutedCommandResult{CommandID: "test", Command: []string{"go", "test", "./..."}, Status: "executed", ExitCode: 0, Output: "ok"}
	}
	res := &types.RoundResult{
		Verdict:           types.VerdictPass,
		DerivedInvariants: []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:  []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{
			TestIntegrityStatus: "SOLID",
			CommandsRun:         []types.ExecutedCommandResult{execCmd},
		},
	}
	evOut := gate.EvaluateRound(gate.EvalInput{
		AuditType:           req.AuditType,
		WorkspaceRoot:       req.Sandbox.Root(),
		SubstantiveRound:    req.SubstantiveRound,
		MaxRounds:           req.MaxRounds,
		PriorVerdict:        req.PriorVerdict,
		PriorFindings:       req.PriorFindings,
		PriorFailedCommands: req.PriorFailedCommands,
		TrustedCommands:     req.TrustedCommands,
		InspectedEvidence:   []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 1, Source: "read_file"}},
		Result:              res,
	})
	return engine.RoundOutcome{
		Eval:         evOut,
		UsedModel:    req.Target,
		ExecutedCmds: []types.ExecutedCommandResult{execCmd},
	}, nil
}

// Standalone test so symlink/junction privilege skips can never skip Cancel or FailedVerifyCmds assertions.
func TestV11WorkspaceSymlinkAliasParity(t *testing.T) {
	ws := t.TempDir()
	_ = os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\n"), 0o600)
	aliasParent := t.TempDir()
	aliasWS := filepath.Join(aliasParent, "ws_alias")
	if symErr := os.Symlink(ws, aliasWS); symErr != nil {
		if runtime.GOOS == "windows" {
			if jErr := exec.Command("cmd", "/c", "mklink", "/J", aliasWS, ws).Run(); jErr != nil {
				t.Skipf("cannot create workspace symlink or junction: %v / %v", symErr, jErr)
			}
		} else {
			t.Skipf("cannot create workspace symlink: %v", symErr)
		}
	}
	sbReal, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	aliasFileAbs := filepath.Join(aliasWS, "app.go")
	if _, _, rerr := sbReal.ReadFile(aliasFileAbs, 1, 10); rerr != nil {
		t.Fatalf("sandbox.ReadFile must accept absolute path through workspace symlink alias %q: %v", aliasFileAbs, rerr)
	}
	outAlias := gate.EvaluateRound(gate.EvalInput{
		AuditType:          types.AuditCodeDelivery,
		WorkspaceRoot:      ws,
		SubstantiveRound:   2,
		MaxRounds:          3,
		PriorFindings:      []types.Finding{{ID: "F-1", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:1"}},
		InspectedEvidence:  []types.FileEvidence{{Path: aliasFileAbs, StartLine: 1, EndLine: 5, Source: "read_file"}},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result: &types.RoundResult{
			Verdict:            types.VerdictPass,
			DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: aliasFileAbs + ":1"}},
			Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: aliasFileAbs + ":1"}},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			Findings:           []types.Finding{{ID: "F-1", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: aliasFileAbs + ":1"}},
		},
	})
	if outAlias.Result.Verdict != types.VerdictPass || outAlias.NeedsRule1Retry {
		t.Fatalf("gate.EvaluateRound must accept valid workspace symlink alias %q in parity with sandbox: %+v", aliasFileAbs, outAlias)
	}
}

func TestV11DeliveryModePreCommitTrustedHarnessContext(t *testing.T) {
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
	_ = os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\n"), 0o600)
	runGit("add", "app.go")
	runGit("commit", "-m", "init")
	// Stage a code change (uncommitted, awaiting pre-commit gate)
	_ = os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\n// staged feature\n"), 0o600)
	runGit("add", "app.go")

	var capturedPrompt string
	var calls atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			capturedPrompt = string(body)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "c1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}}},
				}}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","summary":"staged feature passes pre-commit","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"staged feature","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			}}},
		})
	}))
	defer mock.Close()

	cfg := config.DefaultConfig()
	cfg.Magpie.BaseURL = mock.URL + "/v1"
	cfg.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	store, _ := session.NewStore(t.TempDir())
	pb := prompts.NewBuilder("")
	reg := engine.NewRegistry()
	reg.Register(engine.NewMagpieAPIEngine(cfg.Magpie, pb))
	svc := New(cfg, store, reg, pb)
	wait := 10

	// Invalid delivery_mode rejected.
	if _, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "bad mode",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  "bogus",
		CallerFamily:  "google",
	}, "", nil); err == nil {
		t.Fatalf("invalid delivery_mode must be rejected")
	}

	// Default code_delivery uses pre_commit, injects Trusted Harness Context with staged app.go, and records VerifiedDeletedFilesTracked on PASS.
	resp, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      ws,
		Objective:          "Verify staged feature",
		AuditType:          types.AuditCodeDelivery,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		CallerFamily:       "google",
		WaitSeconds:        &wait,
	}, "", nil)
	if err != nil || resp.Verdict != types.VerdictPass || resp.DeliveryMode != types.DeliveryPreCommit {
		t.Fatalf("expected PASS with default delivery_mode=pre_commit, got resp=%+v err=%v", resp, err)
	}
	for _, must := range []string{"Trusted Harness Context (Server-Verified", "pre_commit", "app.go"} {
		if !strings.Contains(capturedPrompt, must) {
			t.Fatalf("prompt sent to reviewer missing server-verified harness context %q", must)
		}
	}
	persisted, _ := store.Load(resp.AuditID)
	if !persisted.VerifiedDeletedFilesTracked || !persisted.VerifiedFileHashesTracked || persisted.VerifiedFileHashes["app.go"] == "" {
		t.Fatalf("expected PASS code_delivery session to snapshot VerifiedDeletedFilesTracked, VerifiedFileHashesTracked, and app.go OID: %+v", persisted)
	}
}

func TestV11MidRoundDeletionNotWhitelistedNeedsHostDriftInvalidationAndAsyncSaveError(t *testing.T) {
	// 1. F-002: A tracked file deleted MID-ROUND (after pre-round git snapshot) MUST NOT enter VerifiedDeletedFiles on PASS!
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
	_ = os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc Keep() {}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "victim.go"), []byte("package app\nfunc Victim() {}\n"), 0o600)
	runGit("add", ".")
	runGit("commit", "-m", "initial")
	_ = os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc Keep() { _ = 1 }\n"), 0o600)
	runGit("add", "app.go")

	var midCalls atomic.Int32
	midMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := midCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "c1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}}},
				}}},
			})
			return
		}
		// Delete victim.go AFTER reviewer inspected app.go and BEFORE final PASS is persisted!
		_ = os.Remove(filepath.Join(repo, "victim.go"))
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","summary":"ok","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			}}},
		})
	}))
	defer midMock.Close()

	cfg := config.DefaultConfig()
	cfg.Magpie.BaseURL = midMock.URL + "/v1"
	cfg.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	store, _ := session.NewStore(t.TempDir())
	pb := prompts.NewBuilder("")
	reg := engine.NewRegistry()
	reg.Register(engine.NewMagpieAPIEngine(cfg.Magpie, pb))
	svc := New(cfg, store, reg, pb)
	wait := 10

	resMid, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      repo,
		Objective:          "Verify app.go",
		AuditType:          types.AuditCodeDelivery,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		CallerFamily:       "google",
		WaitSeconds:        &wait,
	}, "", nil)
	if err != nil || resMid.Verdict != types.VerdictPass {
		t.Fatalf("expected PASS, got resp=%+v err=%v", resMid, err)
	}
	savedMid, _ := store.Load(resMid.AuditID)
	for _, d := range savedMid.VerifiedDeletedFiles {
		if d == "victim.go" {
			t.Fatalf("unreviewed mid-round deletion victim.go MUST NOT enter VerifiedDeletedFiles: %v", savedMid.VerifiedDeletedFiles)
		}
	}

	// 2. F-005: Editing a source file cited in NEEDS_HOST_EVIDENCE Round 1 MUST invalidate zero-read host-only continuation in Round 2!
	wsDrift := t.TempDir()
	_ = os.WriteFile(filepath.Join(wsDrift, "app.go"), []byte("package app\nfunc V1() {}\n"), 0o600)
	var driftCalls atomic.Int32
	driftMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := driftCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "d1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}}},
				}}},
			})
			return
		}
		if n == 2 {
			// Round 1 defers for host command.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"NEEDS_HOST_EVIDENCE","summary":"need test","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":["go test ./..."]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
			return
		}
		// Round 2 tries to PASS with ZERO file reads despite app.go being modified between rounds!
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","summary":"zero read pass","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			}}},
		})
	}))
	defer driftMock.Close()

	cfgDrift := config.DefaultConfig()
	cfgDrift.Magpie.BaseURL = driftMock.URL + "/v1"
	cfgDrift.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	storeDrift, _ := session.NewStore(t.TempDir())
	regDrift := engine.NewRegistry()
	regDrift.Register(engine.NewMagpieAPIEngine(cfgDrift.Magpie, pb))
	svcDrift := New(cfgDrift, storeDrift, regDrift, pb)

	r1Drift, err := svcDrift.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: wsDrift,
		Objective:     "Verify app.go",
		AuditType:     types.AuditCodeDelivery,
		CallerFamily:  "google",
		WaitSeconds:   &wait,
	}, "", nil)
	if err != nil || r1Drift.Verdict != types.VerdictNeedsHostEvidence {
		t.Fatalf("Round 1 want NEEDS_HOST_EVIDENCE, got resp=%+v err=%v", r1Drift, err)
	}
	// Mutate cited app.go before Round 2!
	_ = os.WriteFile(filepath.Join(wsDrift, "app.go"), []byte("package app\nfunc BrokenV2() { panic(1) }\n"), 0o600)
	r2Drift, err := svcDrift.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            r1Drift.AuditID,
		AuthorResponse:     "tests passed",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, nil)
	if err != nil || r2Drift.Verdict != types.VerdictFail {
		t.Fatalf("source edit after NEEDS_HOST_EVIDENCE must invalidate zero-read continuation and return FAIL, got resp=%+v err=%v", r2Drift, err)
	}

	// 3. F-009: Async worker (wait_seconds=0) terminal save failure MUST surface on subsequent GetStatus polls (never stranded as running)!
	sessDirFail := t.TempDir()
	storeFail, _ := session.NewStore(sessDirFail)
	workerStarted := make(chan struct{})
	releaseWorker := make(chan struct{})
	failMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-workerStarted:
		default:
			close(workerStarted)
		}
		<-releaseWorker
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","summary":"done","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"inline:top"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"inline:top"}],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			}}},
		})
	}))
	defer failMock.Close()

	cfgFail := config.DefaultConfig()
	cfgFail.Magpie.BaseURL = failMock.URL + "/v1"
	cfgFail.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	regFail := engine.NewRegistry()
	regFail.Register(engine.NewMagpieAPIEngine(cfgFail.Magpie, pb))
	svcFail := New(cfgFail, storeFail, regFail, pb)
	waitZero := 0

	startAsync, err := svcFail.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: wsDrift,
		Objective:     "Async save error",
		AuditType:     types.AuditDesignOrPlan,
		ArtifactText:  "# Design\nContent",
		CallerFamily:  "google",
		WaitSeconds:   &waitZero,
	}, "", nil)
	if err != nil || startAsync.Status != types.JobRunning {
		t.Fatalf("async start want running, got resp=%+v err=%v", startAsync, err)
	}
	<-workerStarted
	// Block persistence on the session file while the async worker finishes!
	unlockSave := blockSessionSaveForTest(t, sessDirFail, filepath.Join(sessDirFail, startAsync.AuditID+".json"))
	close(releaseWorker)

	// Wait for worker goroutine to exit jobs.active.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, stillActive := svcFail.jobs.GetActive(startAsync.AuditID)
		if !stillActive {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	// Subsequent GetStatus poll (after job left s.active) MUST surface the save error, NOT stale JobRunning!
	if respAfter, pollErr := svcFail.GetStatus(context.Background(), startAsync.AuditID, 0, nil); pollErr == nil {
		unlockSave()
		t.Fatalf("expected subsequent GetStatus after async save failure to return error, got resp=%+v", respAfter)
	}
	// Release save block and verify Cancel cleanly recovers the wedged session and clears failedSaves!
	unlockSave()
	cancResp, cancErr := svcFail.Cancel(startAsync.AuditID)
	if cancErr != nil || cancResp.Status != types.JobCancelled {
		t.Fatalf("expected Cancel after releasing save lock to recover cleanly, got resp=%+v err=%v", cancResp, cancErr)
	}
	if postCanc, postErr := svcFail.GetStatus(context.Background(), startAsync.AuditID, 0, nil); postErr != nil || postCanc.Status != types.JobCancelled {
		t.Fatalf("expected GetStatus after recovery Cancel to return JobCancelled, got resp=%+v err=%v", postCanc, postErr)
	}
}

func TestV11Round2CommittedMidRoundMutationNonGitMidRoundFingerprintAndCodeRevInvalidation(t *testing.T) {
	pb := prompts.NewBuilder("")
	wait := 10

	// 1. F-004: delivery_mode=committed MUST fail-closed if working tree becomes dirty mid-round before PASS!
	commRepo := t.TempDir()
	runComm := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", commRepo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runComm("init", "-b", "main")
	runComm("config", "user.email", "t@e.com")
	runComm("config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(commRepo, "app.go"), []byte("package app\nfunc Ok() {}\n"), 0o600)
	runComm("add", ".")
	runComm("commit", "-m", "initial")

	var commCalls atomic.Int32
	commMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := commCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			// Mutate working tree MID-ROUND after clean pre-round snapshot!
			_ = os.WriteFile(filepath.Join(commRepo, "app.go"), []byte("package app\nfunc MutatedMidRound() {}\n"), 0o600)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "cm1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}}},
				}}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","summary":"ok","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			}}},
		})
	}))
	defer commMock.Close()

	cfgComm := config.DefaultConfig()
	cfgComm.Magpie.BaseURL = commMock.URL + "/v1"
	cfgComm.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	storeComm, _ := session.NewStore(t.TempDir())
	regComm := engine.NewRegistry()
	regComm.Register(engine.NewMagpieAPIEngine(cfgComm.Magpie, pb))
	svcComm := New(cfgComm, storeComm, regComm, pb)

	respComm, err := svcComm.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      commRepo,
		Objective:          "Verify committed checkout",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryCommitted,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		CallerFamily:       "google",
		WaitSeconds:        &wait,
	}, "", nil)
	if err != nil || respComm.Verdict != types.VerdictFail {
		t.Fatalf("committed mode with mid-round worktree mutation must downgrade PASS -> FAIL, got resp=%+v err=%v", respComm, err)
	}

	// 2. F-005: Non-Git workspace where file mutates AFTER read_file(A) and BEFORE NEEDS_HOST_EVIDENCE finalization!
	// Finalization MUST fingerprint tool-time A (not B), so Round 2 zero-read continuation is invalidated!
	wsMidFP := t.TempDir()
	_ = os.WriteFile(filepath.Join(wsMidFP, "app.go"), []byte("package app\nfunc VersionA() {}\n"), 0o600)
	var fpCalls atomic.Int32
	fpMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := fpCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "fp1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}}},
				}}},
			})
			return
		}
		if n == 2 {
			// Reviewer read VersionA above; now mutate app.go to VersionB BEFORE Round 1 finishes & saves!
			_ = os.WriteFile(filepath.Join(wsMidFP, "app.go"), []byte("package app\nfunc VersionB_Unseen() { panic(1) }\n"), 0o600)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"NEEDS_HOST_EVIDENCE","summary":"run test","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":["go test ./..."]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
			return
		}
		// Round 2 tries to PASS with zero reads!
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","summary":"zero read","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			}}},
		})
	}))
	defer fpMock.Close()

	cfgFP := config.DefaultConfig()
	cfgFP.Magpie.BaseURL = fpMock.URL + "/v1"
	cfgFP.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	storeFP, _ := session.NewStore(t.TempDir())
	regFP := engine.NewRegistry()
	regFP.Register(engine.NewMagpieAPIEngine(cfgFP.Magpie, pb))
	svcFP := New(cfgFP, storeFP, regFP, pb)

	r1FP, err := svcFP.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: wsMidFP,
		Objective:     "Verify app.go",
		AuditType:     types.AuditCodeDelivery,
		CallerFamily:  "google",
		WaitSeconds:   &wait,
	}, "", nil)
	if err != nil || r1FP.Verdict != types.VerdictNeedsHostEvidence {
		t.Fatalf("Round 1 want NEEDS_HOST_EVIDENCE, got resp=%+v err=%v", r1FP, err)
	}
	r2FP, err := svcFP.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            r1FP.AuditID,
		AuthorResponse:     "tests ok",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, nil)
	if err != nil || r2FP.Verdict != types.VerdictFail {
		t.Fatalf("mid-round mutation before NEEDS_HOST_EVIDENCE save MUST invalidate zero-read continuation (want FAIL), got resp=%+v err=%v", r2FP, err)
	}

	// 3. F-015: Multi-model code_delivery under default failing_only MUST re-run cached passing reviewer A when code changes!
	revRepo := t.TempDir()
	runRev := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", revRepo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runRev("init", "-b", "main")
	runRev("config", "user.email", "t@e.com")
	runRev("config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(revRepo, "app.go"), []byte("package app\nfunc V1() {}\n"), 0o600)
	runRev("add", ".")
	runRev("commit", "-m", "v1")

	var m1Runs, m2Runs atomic.Int32
	revFE := &fakeEngine{}
	revFE.handler = func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
		if req.Target.Alias == "m1" {
			m1Runs.Add(1)
			res := &types.RoundResult{Verdict: types.VerdictPass, Summary: "m1 pass"}
			return engine.RoundOutcome{Eval: gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true}, UsedModel: req.Target}, nil
		}
		n := m2Runs.Add(1)
		if n == 1 {
			res := &types.RoundResult{
				Verdict:  types.VerdictFail,
				Findings: []types.Finding{{ID: "F-1", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:1"}},
			}
			return engine.RoundOutcome{Eval: gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true}, UsedModel: req.Target}, nil
		}
		res := &types.RoundResult{
			Verdict:  types.VerdictPass,
			Findings: []types.Finding{{ID: "F-1", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "app.go:1"}},
		}
		return engine.RoundOutcome{Eval: gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true}, UsedModel: req.Target}, nil
	}
	cfgRev := config.DefaultConfig()
	cfgRev.Models = []types.ModelConfig{
		{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"},
		{Alias: "m2", Family: "anthropic", Engine: "magpie-api", Model: "model-2", APIFormat: "anthropic_messages"},
	}
	storeRev, _ := session.NewStore(t.TempDir())
	regRev := engine.NewRegistry()
	regRev.Register(revFE)
	svcRev := New(cfgRev, storeRev, regRev, pb)

	rr1, err := svcRev.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: revRepo,
		Objective:     "Multi-model rev check",
		AuditType:     types.AuditCodeDelivery,
		CallerFamily:  "google",
		ReviewerCount: 2,
		WaitSeconds:   &wait,
	}, "", nil)
	if err != nil || rr1.Verdict != types.VerdictFail {
		t.Fatalf("Round 1 want multi-model FAIL, got resp=%+v err=%v", rr1, err)
	}
	// Modify app.go before Round 2 default failing_only Reverify!
	_ = os.WriteFile(filepath.Join(revRepo, "app.go"), []byte("package app\nfunc V2_Changed() {}\n"), 0o600)
	rr2, err := svcRev.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:        rr1.AuditID,
		AuthorResponse: "fixed app.go",
		WaitSeconds:    &wait,
	}, nil)
	if err != nil || rr2.Verdict != types.VerdictPass {
		t.Fatalf("Round 2 want PASS, got resp=%+v err=%v", rr2, err)
	}
	if m1Runs.Load() != 2 || m2Runs.Load() != 2 {
		t.Fatalf("F-015: code edit must invalidate cached passing reviewer m1 under failing_only (got m1=%d m2=%d, want 2 and 2)", m1Runs.Load(), m2Runs.Load())
	}

	// 4. F-004 (edit-then-revert & .gitignored file in committed mode):
	// Mutating tracked app.go mid-round, reading the uncommitted bytes, then REVERTING app.go back to HEAD
	// before finalization (so pre & post git status are both clean at the same HEAD) MUST STILL FAIL!
	revRevertRepo := t.TempDir()
	runRR := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", revRevertRepo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runRR("init", "-b", "main")
	runRR("config", "user.email", "t@e.com")
	runRR("config", "user.name", "T")
	origApp := []byte("package app\nfunc Committed() {}\n")
	_ = os.WriteFile(filepath.Join(revRevertRepo, ".gitignore"), []byte("ignored.go\n"), 0o600)
	_ = os.WriteFile(filepath.Join(revRevertRepo, "app.go"), origApp, 0o600)
	runRR("add", ".")
	runRR("commit", "-m", "clean committed head")
	_ = os.WriteFile(filepath.Join(revRevertRepo, "ignored.go"), []byte("package app\n// gitignored\n"), 0o600)

	var rrCalls atomic.Int32
	rrMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := rrCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			// Mutate app.go BEFORE read_file!
			_ = os.WriteFile(filepath.Join(revRevertRepo, "app.go"), []byte("package app\nfunc TransientUncommitted() {}\n"), 0o600)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "rr1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}}},
				}}},
			})
			return
		}
		// Revert app.go back to exact HEAD bytes BEFORE returning PASS!
		_ = os.WriteFile(filepath.Join(revRevertRepo, "app.go"), origApp, 0o600)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","summary":"ok","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			}}},
		})
	}))
	defer rrMock.Close()

	cfgRR := config.DefaultConfig()
	cfgRR.Magpie.BaseURL = rrMock.URL + "/v1"
	cfgRR.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	storeRR, _ := session.NewStore(t.TempDir())
	regRR := engine.NewRegistry()
	regRR.Register(engine.NewMagpieAPIEngine(cfgRR.Magpie, pb))
	svcRR := New(cfgRR, storeRR, regRR, pb)

	respRR, err := svcRR.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      revRevertRepo,
		Objective:          "Committed edit-then-revert check",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryCommitted,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		CallerFamily:       "google",
		WaitSeconds:        &wait,
	}, "", nil)
	if err != nil || respRR.Verdict != types.VerdictFail {
		t.Fatalf("committed mode edit-then-revert must fail committed blob check, got resp=%+v err=%v", respRR, err)
	}

	// 5. F-005 (conflicting successive reads within one round): Reading version A at line 1, mutating to B,
	// then reading version B at line 3 in the SAME round MUST invalidate host-only continuation on Round 2!
	wsConf := t.TempDir()
	_ = os.WriteFile(filepath.Join(wsConf, "app.go"), []byte("package app\nfunc A() {}\n// line3\n// line4\n"), 0o600)
	var confCalls atomic.Int32
	confMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := confCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "cf1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go","start_line":1,"end_line":2}`}}},
				}}},
			})
			return
		}
		if n == 2 {
			// Mutate app.go to version B between two reads in the same round!
			_ = os.WriteFile(filepath.Join(wsConf, "app.go"), []byte("package app\nfunc B_Changed() {}\n// line3\n// line4\n"), 0o600)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "cf2", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go","start_line":3,"end_line":4}`}}},
				}}},
			})
			return
		}
		if n == 3 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"NEEDS_HOST_EVIDENCE","summary":"need test","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":["go test ./..."]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
			return
		}
		// Round 2 tries zero-read PASS!
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","summary":"zero read","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			}}},
		})
	}))
	defer confMock.Close()

	cfgConf := config.DefaultConfig()
	cfgConf.Magpie.BaseURL = confMock.URL + "/v1"
	cfgConf.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	storeConf, _ := session.NewStore(t.TempDir())
	regConf := engine.NewRegistry()
	regConf.Register(engine.NewMagpieAPIEngine(cfgConf.Magpie, pb))
	svcConf := New(cfgConf, storeConf, regConf, pb)

	c1, err := svcConf.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: wsConf,
		Objective:     "Conflicting mid-round reads",
		AuditType:     types.AuditCodeDelivery,
		CallerFamily:  "google",
		WaitSeconds:   &wait,
	}, "", nil)
	if err != nil || c1.Verdict != types.VerdictNeedsHostEvidence {
		t.Fatalf("Round 1 want NEEDS_HOST_EVIDENCE, got resp=%+v err=%v", c1, err)
	}
	c2, err := svcConf.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            c1.AuditID,
		AuthorResponse:     "tests ok",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, nil)
	if err != nil || c2.Verdict != types.VerdictFail {
		t.Fatalf("conflicting mid-round hashes for app.go must invalidate Round 2 zero-read PASS, got resp=%+v err=%v", c2, err)
	}

	// 6. F-015 (.gitignored inspected file): Editing an ignored file inspected by cached passing reviewer m1
	// MUST invalidate m1 under default failing_only Reverify!
	ignRepo := t.TempDir()
	runIgn := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", ignRepo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runIgn("init", "-b", "main")
	runIgn("config", "user.email", "t@e.com")
	runIgn("config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(ignRepo, ".gitignore"), []byte("gen.go\n"), 0o600)
	_ = os.WriteFile(filepath.Join(ignRepo, "app.go"), []byte("package app\n"), 0o600)
	runIgn("add", ".")
	runIgn("commit", "-m", "init")
	_ = os.WriteFile(filepath.Join(ignRepo, "gen.go"), []byte("package app\n// gen v1\n"), 0o600)

	var ignM1, ignM2 atomic.Int32
	ignSB, _ := sandbox.New(ignRepo, nil, nil)
	ignFE := &fakeEngine{}
	ignFE.handler = func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
		if req.Target.Alias == "m1" {
			ignM1.Add(1)
			genSHA, _ := ignSB.HashWorkspaceFile("gen.go")
			res := &types.RoundResult{Verdict: types.VerdictPass, Summary: "m1 pass"}
			return engine.RoundOutcome{
				Eval:              gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true},
				InspectedEvidence: []types.FileEvidence{{Path: "gen.go", StartLine: 1, EndLine: 2, Source: "read_file", ContentSHA256: genSHA}},
				UsedModel:         req.Target,
			}, nil
		}
		n := ignM2.Add(1)
		if n == 1 {
			res := &types.RoundResult{Verdict: types.VerdictFail, Findings: []types.Finding{{ID: "F-1", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:1"}}}
			return engine.RoundOutcome{Eval: gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true}, UsedModel: req.Target}, nil
		}
		res := &types.RoundResult{Verdict: types.VerdictPass, Findings: []types.Finding{{ID: "F-1", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "app.go:1"}}}
		return engine.RoundOutcome{Eval: gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true}, UsedModel: req.Target}, nil
	}
	cfgIgn := config.DefaultConfig()
	cfgIgn.Models = []types.ModelConfig{
		{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"},
		{Alias: "m2", Family: "anthropic", Engine: "magpie-api", Model: "model-2", APIFormat: "anthropic_messages"},
	}
	storeIgn, _ := session.NewStore(t.TempDir())
	regIgn := engine.NewRegistry()
	regIgn.Register(ignFE)
	svcIgn := New(cfgIgn, storeIgn, regIgn, pb)

	ir1, err := svcIgn.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: ignRepo,
		Objective:     "Ignored file cache invalidation",
		AuditType:     types.AuditCodeDelivery,
		CallerFamily:  "google",
		ReviewerCount: 2,
		WaitSeconds:   &wait,
	}, "", nil)
	if err != nil || ir1.Verdict != types.VerdictFail {
		t.Fatalf("Round 1 want FAIL, got resp=%+v err=%v", ir1, err)
	}
	// Mutate ONLY .gitignored gen.go (invisible to git status!) before Round 2 failing_only Reverify!
	_ = os.WriteFile(filepath.Join(ignRepo, "gen.go"), []byte("package app\n// gen v2 edited\n"), 0o600)
	ir2, err := svcIgn.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:        ir1.AuditID,
		AuthorResponse: "updated gen.go",
		WaitSeconds:    &wait,
	}, nil)
	if err != nil || ir2.Verdict != types.VerdictPass {
		t.Fatalf("Round 2 want PASS, got resp=%+v err=%v", ir2, err)
	}
	if ignM1.Load() != 2 || ignM2.Load() != 2 {
		t.Fatalf("F-015: editing .gitignored file inspected by m1 must invalidate m1 cache under failing_only (got m1=%d m2=%d)", ignM1.Load(), ignM2.Load())
	}
}

func TestV11Round3FixesPreCommitEditRevertCommittedHeadAdvanceDeletionNonGitAndReservedOptions(t *testing.T) {
	pb := prompts.NewBuilder("")
	wait := 15

	runGitIn := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git -C %s %v: %v\n%s", dir, args, err, string(out))
		}
	}

	// 1. F-001: Pre-commit edit-then-revert (dirty app.go V1 at start -> mutated to V2 before read_file
	// -> reverted to V1 before PASS) MUST be downgraded to FAIL so the hook never authorizes unreviewed V1!
	pcRepo := t.TempDir()
	runGitIn(pcRepo, "init", "-b", "main")
	runGitIn(pcRepo, "config", "user.email", "t@e.com")
	runGitIn(pcRepo, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(pcRepo, "app.go"), []byte("package app\nfunc V0() {}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(pcRepo, "clean.go"), []byte("package app\nfunc CleanV0() {}\n"), 0o600)
	runGitIn(pcRepo, "add", ".")
	runGitIn(pcRepo, "commit", "-m", "v0")
	// Stage dirty V1 before audit starts.
	v1Bytes := []byte("package app\nfunc BadV1() {}\n")
	_ = os.WriteFile(filepath.Join(pcRepo, "app.go"), v1Bytes, 0o600)
	runGitIn(pcRepo, "add", "app.go")

	var pcCalls atomic.Int32
	pcMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := pcCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			// Mutate app.go to V2 right before reviewer reads it!
			_ = os.WriteFile(filepath.Join(pcRepo, "app.go"), []byte("package app\nfunc GoodV2() {}\n"), 0o600)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "pc1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}}},
				}}},
			})
			return
		}
		// Revert app.go back to V1 (matching pre-round index!) before emitting PASS!
		_ = os.WriteFile(filepath.Join(pcRepo, "app.go"), v1Bytes, 0o600)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","summary":"looks good","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			}}},
		})
	}))
	defer pcMock.Close()

	cfgPC := config.DefaultConfig()
	cfgPC.Magpie.BaseURL = pcMock.URL + "/v1"
	cfgPC.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	storePC, _ := session.NewStore(t.TempDir())
	regPC := engine.NewRegistry()
	regPC.Register(engine.NewMagpieAPIEngine(cfgPC.Magpie, pb))
	svcPC := New(cfgPC, storePC, regPC, pb)

	respPC, err := svcPC.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      pcRepo,
		Objective:          "Pre-commit edit-then-revert guard",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		CallerFamily:       "google",
		WaitSeconds:        &wait,
	}, "", nil)
	if err != nil || respPC.Verdict != types.VerdictFail || respPC.Report == nil || !strings.Contains(strings.Join(respPC.Report.GateNotes, "\n"), "pre-round working-tree snapshot") {
		t.Fatalf("F-001: pre_commit edit-then-revert must FAIL against pre-round snapshot, got resp=%+v err=%v", respPC, err)
	}

	// 2. F-002: Committed NEEDS_HOST_EVIDENCE continuation after a clean HEAD advance touching an
	// uninspected file MUST reject zero-read PASS, while fresh re-inspection of both files PASSES!
	headRepo := t.TempDir()
	runGitIn(headRepo, "init", "-b", "main")
	runGitIn(headRepo, "config", "user.email", "t@e.com")
	runGitIn(headRepo, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(headRepo, "app.go"), []byte("package app\nfunc C0() {}\n"), 0o600)
	runGitIn(headRepo, "add", ".")
	runGitIn(headRepo, "commit", "-m", "c0")
	_ = os.WriteFile(filepath.Join(headRepo, "app.go"), []byte("package app\nfunc C1() {}\n"), 0o600)
	runGitIn(headRepo, "add", "app.go")
	runGitIn(headRepo, "commit", "-m", "c1")

	var hdCalls atomic.Int32
	hdMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hdCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			// Round 1 Turn 1: inspect app.go at C1.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "h1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}}},
				}}},
			})
		case 2:
			// Round 1 Turn 2: defer to NEEDS_HOST_EVIDENCE.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"NEEDS_HOST_EVIDENCE","summary":"need tests","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":["go test ./..."]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		case 3:
			// Round 2 (after clean HEAD advanced to C2): attempt zero-read PASS!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"zero read on new HEAD","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		case 4:
			// Round 3: freshly read BOTH app.go and new C2 file other.go.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{"id": "h4a", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}},
						map[string]any{"id": "h4b", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"other.go"}`}},
					},
				}}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"re-inspected C2","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"other.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"},{"requirement":"r2","status":"IMPLEMENTED","evidence":"other.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		}
	}))
	defer hdMock.Close()

	cfgHD := config.DefaultConfig()
	cfgHD.Magpie.BaseURL = hdMock.URL + "/v1"
	cfgHD.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	storeHD, _ := session.NewStore(t.TempDir())
	regHD := engine.NewRegistry()
	regHD.Register(engine.NewMagpieAPIEngine(cfgHD.Magpie, pb))
	svcHD := New(cfgHD, storeHD, regHD, pb)

	hd1, err := svcHD.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: headRepo,
		Objective:     "Committed HEAD advance continuation guard",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryCommitted,
		CallerFamily:  "google",
		WaitSeconds:   &wait,
	}, "", nil)
	if err != nil || hd1.Verdict != types.VerdictNeedsHostEvidence {
		t.Fatalf("F-002 Round 1 want NEEDS_HOST_EVIDENCE, got resp=%+v err=%v", hd1, err)
	}
	// Advance clean HEAD to C2 touching uninspected other.go (app.go unchanged!).
	_ = os.WriteFile(filepath.Join(headRepo, "other.go"), []byte("package app\nfunc NewInC2() {}\n"), 0o600)
	runGitIn(headRepo, "add", "other.go")
	runGitIn(headRepo, "commit", "-m", "c2")

	hd2, err := svcHD.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            hd1.AuditID,
		AuthorResponse:     "tests passed",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, nil)
	if err != nil || hd2.Verdict != types.VerdictFail {
		t.Fatalf("F-002: zero-read continuation after clean HEAD advance must FAIL, got resp=%+v err=%v", hd2, err)
	}
	hd3, err := svcHD.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            hd1.AuditID,
		AuthorResponse:     "please inspect C2",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, nil)
	if err != nil || hd3.Verdict != types.VerdictPass {
		t.Fatalf("F-002: fresh re-inspection of C2 should PASS, got resp=%+v err=%v", hd3, err)
	}

	// 3. F-003: Committed-mode transient deletion (deleted before git_diff & gate evaluation, restored
	// before finalization) MUST be downgraded to FAIL because app.go still exists in committed HEAD!
	delRepo := t.TempDir()
	runGitIn(delRepo, "init", "-b", "main")
	runGitIn(delRepo, "config", "user.email", "t@e.com")
	runGitIn(delRepo, "config", "user.name", "T")
	delBytes := []byte("package app\nfunc StillInHead() {}\n")
	_ = os.WriteFile(filepath.Join(delRepo, "app.go"), delBytes, 0o600)
	runGitIn(delRepo, "add", "app.go")
	runGitIn(delRepo, "commit", "-m", "init")

	delFE := &fakeEngine{}
	delFE.handler = func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
		// Transiently delete app.go, run real git_diff + real gate.EvaluateRound, then restore app.go!
		if err := os.Remove(filepath.Join(delRepo, "app.go")); err != nil {
			return engine.RoundOutcome{}, err
		}
		_, evs, err := req.Sandbox.ExecuteToolWithEvidence(ctx, "git_diff", `{"base":"uncommitted"}`)
		if err != nil {
			return engine.RoundOutcome{}, err
		}
		res := &types.RoundResult{
			Verdict:            types.VerdictPass,
			DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
			Stage1PlanChecks:   []types.Stage1Check{{Requirement: "remove app.go", Status: "IMPLEMENTED", Evidence: "app.go"}},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		}
		evOut := gate.EvaluateRound(gate.EvalInput{
			AuditType:             req.AuditType,
			DeliveryMode:          req.DeliveryMode,
			WorkspaceRoot:         req.Sandbox.Root(),
			SubstantiveRound:      req.SubstantiveRound,
			MaxRounds:             req.MaxRounds,
			InspectedEvidence:     evs,
			WorkspaceChangedKnown: req.WorkspaceChangedKnown,
			WorkspaceDirtyFiles:   req.WorkspaceDirtyFiles,
			HostCommandOutputs:    req.HostCommandOutputs,
			Result:                res,
		})
		// Restore app.go to clean HEAD before orchestrator finalizes!
		_ = os.WriteFile(filepath.Join(delRepo, "app.go"), delBytes, 0o600)
		return engine.RoundOutcome{
			Eval:              evOut,
			InspectedEvidence: evs,
			UsedModel:         req.Target,
		}, nil
	}
	cfgDel := config.DefaultConfig()
	cfgDel.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	storeDel, _ := session.NewStore(t.TempDir())
	regDel := engine.NewRegistry()
	regDel.Register(delFE)
	svcDel := New(cfgDel, storeDel, regDel, pb)

	respDel, err := svcDel.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      delRepo,
		Objective:          "Committed transient deletion check",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryCommitted,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		CallerFamily:       "google",
		WaitSeconds:        &wait,
	}, "", nil)
	if err != nil || respDel.Verdict != types.VerdictFail || respDel.Report == nil || !strings.Contains(strings.Join(respDel.Report.GateNotes, "\n"), "contradicts committed HEAD") {
		t.Fatalf("F-003: committed transient deletion must FAIL against HEAD tree, got resp=%+v err=%v", respDel, err)
	}

	// 4. F-006: Non-Git code_delivery PASS sets VerifiedGitUnavailable=true and clears any prior snapshot fields!
	nonGitWS := t.TempDir()
	_ = os.WriteFile(filepath.Join(nonGitWS, "main.go"), []byte("package main\n"), 0o600)
	nonGitFE := &fakeEngine{}
	nonGitFE.handler = func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
		res := &types.RoundResult{Verdict: types.VerdictPass, Summary: "non-git pass"}
		return engine.RoundOutcome{
			Eval:      gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true},
			UsedModel: req.Target,
		}, nil
	}
	storeNG, _ := session.NewStore(t.TempDir())
	regNG := engine.NewRegistry()
	regNG.Register(nonGitFE)
	svcNG := New(cfgDel, storeNG, regNG, pb)
	respNG, err := svcNG.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      nonGitWS,
		Objective:          "Non-Git PASS marks VerifiedGitUnavailable",
		AuditType:          types.AuditCodeDelivery,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		CallerFamily:       "google",
		WaitSeconds:        &wait,
	}, "", nil)
	if err != nil || respNG.Verdict != types.VerdictPass {
		t.Fatalf("F-006 non-Git PASS failed: resp=%+v err=%v", respNG, err)
	}
	sessNG, err := storeNG.Load(respNG.AuditID)
	if err != nil {
		t.Fatalf("load non-Git session: %v", err)
	}
	if !sessNG.VerifiedGitUnavailable || sessNG.VerifiedFileHashesTracked || sessNG.VerifiedDeletedFilesTracked || sessNG.VerifiedHeadSHA != "" {
		t.Fatalf("F-006: non-Git PASS must set VerifiedGitUnavailable=true and clear snapshot fields, got %+v", sessNG)
	}
	// Simulate stale snapshot fields from an older completed round and verify Reverify PASS wipes them!
	sessNG.VerifiedGitUnavailable = false
	sessNG.VerifiedFileHashesTracked = true
	sessNG.VerifiedFileHashes = map[string]string{"main.go": "100644:deadbeef"}
	sessNG.VerifiedDeletedFilesTracked = true
	sessNG.VerifiedDeletedFiles = []string{"old.go"}
	sessNG.VerifiedHeadSHA = "0123456789abcdef"
	if err := storeNG.Save(sessNG); err != nil {
		t.Fatalf("save seeded stale snapshot: %v", err)
	}
	respNG2, err := svcNG.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            respNG.AuditID,
		AuthorResponse:     "reverify without git",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, nil)
	if err != nil || respNG2.Verdict != types.VerdictPass {
		t.Fatalf("F-006 reverify non-Git PASS failed: resp=%+v err=%v", respNG2, err)
	}
	sessNG2, err := storeNG.Load(respNG.AuditID)
	if err != nil {
		t.Fatalf("reload non-Git session: %v", err)
	}
	if !sessNG2.VerifiedGitUnavailable || sessNG2.VerifiedFileHashesTracked || len(sessNG2.VerifiedFileHashes) != 0 || sessNG2.VerifiedDeletedFilesTracked || len(sessNG2.VerifiedDeletedFiles) != 0 || sessNG2.VerifiedHeadSHA != "" {
		t.Fatalf("F-006: reverify PASS with unavailable Git must wipe prior snapshot fields and set VerifiedGitUnavailable=true, got %+v", sessNG2)
	}

	// 5. F-010: StartAudit rejects reserved option IDs NONE and ALTERNATIVE!
	for _, reserved := range []string{"NONE", "ALTERNATIVE", "none", "alternative"} {
		_, rerr := svcNG.StartAudit(context.Background(), transport.StartAuditRequest{
			WorkspacePath: nonGitWS,
			Objective:     "Reject reserved option ID",
			AuditType:     types.AuditOptionSelection,
			Options: []types.CandidateOption{
				{ID: reserved, Title: "Bad"},
				{ID: "A", Title: "Good"},
			},
			CallerFamily: "google",
			WaitSeconds:  &wait,
		}, "", nil)
		if rerr == nil || !strings.Contains(rerr.Error(), "reserved") {
			t.Fatalf("F-010: expected StartAudit to reject reserved option ID %q, got err=%v", reserved, rerr)
		}
	}
}

func TestV11Round4FixesOptionArtifactMidRoundDriftPersistedHeadDeltaAndGitReplace(t *testing.T) {
	pb := prompts.NewBuilder("")
	wait := 15

	runGitIn := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git -C %s %v: %v\n%s", dir, args, err, string(out))
		}
	}

	// 1. F-016: Option selection disk artifact mutated between pre-round hashing and reviewer read,
	// then reverted before Round 2, MUST NOT cache m1's assessment under V1 CandidateRevHash!
	optWS := t.TempDir()
	optV1 := []byte("# Options V1\nOption A: safe\nOption B: risky\n")
	optV2 := []byte("# Options V2 MUTATED MID-ROUND\nOption A: changed\nOption B: changed\n")
	_ = os.WriteFile(filepath.Join(optWS, "design.md"), optV1, 0o600)
	_ = os.WriteFile(filepath.Join(optWS, "app.go"), []byte("package app\nfunc Run() {}\n"), 0o600)

	var m1Reqs, m2Reqs atomic.Int32
	optMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s := string(body)
		w.Header().Set("Content-Type", "application/json")
		isM1 := strings.Contains(s, "model-1")
		if isM1 {
			n := m1Reqs.Add(1)
			if n == 1 {
				// Mutate design.md to V2 right before m1 reads it in Round 1!
				_ = os.WriteFile(filepath.Join(optWS, "design.md"), optV2, 0o600)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role": "assistant",
						"tool_calls": []any{
							map[string]any{"id": "om1a", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"design.md"}`}},
							map[string]any{"id": "om1b", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}},
						},
					}}},
				})
				return
			}
			if n == 2 {
				// Revert design.md back to V1 before emitting PASS!
				_ = os.WriteFile(filepath.Join(optWS, "design.md"), optV1, 0o600)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role":    "assistant",
						"content": `{"verdict":"PASS","summary":"saw V2","derived_invariants":[],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"option_evaluation":{"recommended_option":"A","rationale":"v2","options":[{"option_id":"A","feasibility":"VIABLE","codebase_evidence":["app.go:1"]},{"option_id":"B","feasibility":"RISKY","codebase_evidence":["app.go:1"]}]},"findings":[]}`,
					}}},
				})
				return
			}
			if n == 3 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role": "assistant",
						"tool_calls": []any{
							map[string]any{"id": "om1c", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"design.md"}`}},
							map[string]any{"id": "om1d", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}},
						},
					}}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"saw true V1","derived_invariants":[],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"option_evaluation":{"recommended_option":"A","rationale":"v1","options":[{"option_id":"A","feasibility":"VIABLE","codebase_evidence":["app.go:1"]},{"option_id":"B","feasibility":"RISKY","codebase_evidence":["app.go:1"]}]},"findings":[]}`,
				}}},
			})
			return
		}
		n := m2Reqs.Add(1)
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{"id": "om2a", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}},
					},
				}}},
			})
			return
		}
		if n == 2 {
			// m2 fails Round 1 (skipped design.md)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"FAIL","summary":"need design","derived_invariants":[],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"option_evaluation":{"recommended_option":"A","rationale":"x","options":[{"option_id":"A","feasibility":"VIABLE","codebase_evidence":["app.go:1"]},{"option_id":"B","feasibility":"RISKY","codebase_evidence":["app.go:1"]}]},"findings":[]}`,
				}}},
			})
			return
		}
		if n == 3 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{"id": "om2c", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"design.md"}`}},
						map[string]any{"id": "om2d", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}},
					},
				}}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","summary":"saw true V1","derived_invariants":[],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"option_evaluation":{"recommended_option":"A","rationale":"v1","options":[{"option_id":"A","feasibility":"VIABLE","codebase_evidence":["app.go:1"]},{"option_id":"B","feasibility":"RISKY","codebase_evidence":["app.go:1"]}]},"findings":[]}`,
			}}},
		})
	}))
	defer optMock.Close()

	cfgOpt := config.DefaultConfig()
	cfgOpt.Magpie.BaseURL = optMock.URL + "/v1"
	cfgOpt.Models = []types.ModelConfig{
		{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"},
		{Alias: "m2", Family: "anthropic", Engine: "magpie-api", Model: "model-2", APIFormat: "openai_chat"},
	}
	storeOpt, _ := session.NewStore(t.TempDir())
	regOpt := engine.NewRegistry()
	regOpt.Register(engine.NewMagpieAPIEngine(cfgOpt.Magpie, pb))
	svcOpt := New(cfgOpt, storeOpt, regOpt, pb)

	or1, err := svcOpt.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: optWS,
		Objective:     "Option artifact mid-round drift guard",
		AuditType:     types.AuditOptionSelection,
		ArtifactPaths: []string{"design.md"},
		Options:       []types.CandidateOption{{ID: "A", Title: "Opt A"}, {ID: "B", Title: "Opt B"}},
		ReviewerCount: 2,
		CallerFamily:  "google",
		WaitSeconds:   &wait,
	}, "", nil)
	if err != nil || or1.Verdict != types.VerdictFail {
		t.Fatalf("F-016 Round 1 want FAIL, got resp=%+v err=%v", or1, err)
	}
	sessOpt1, _ := storeOpt.Load(or1.AuditID)
	if sessOpt1.Reviewers["m1"].LatestVerdict != types.VerdictFail || sessOpt1.Reviewers["m1"].EvaluatedCandidateHash != "" {
		t.Fatalf("F-016: m1 saw drifted mid-round design.md V2 and must NOT PASS or stamp EvaluatedCandidateHash: verdict=%s hash=%q",
			sessOpt1.Reviewers["m1"].LatestVerdict, sessOpt1.Reviewers["m1"].EvaluatedCandidateHash)
	}
	// Round 2 (failing_only): BOTH m1 and m2 MUST re-run against true V1 and reach consensus PASS!
	or2, err := svcOpt.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:        or1.AuditID,
		AuthorResponse: "re-evaluate stable V1",
		WaitSeconds:    &wait,
	}, nil)
	if err != nil || or2.Verdict != types.VerdictPass || m1Reqs.Load() < 4 || m2Reqs.Load() < 4 {
		t.Fatalf("F-016 Round 2 want PASS after re-running m1 against V1, got resp=%+v m1=%d m2=%d err=%v", or2, m1Reqs.Load(), m2Reqs.Load(), err)
	}

	// 2. F-017 (updated for aud_d252b0f4): Committed HEAD advance MUST still invalidate zero-read
	// NEEDS_HOST_EVIDENCE continuation AND inject non-lockfile delta paths as an advisory prompt hint,
	// WITHOUT hard-blocking PASS on unrelated branch files or lockfiles (e.g. pnpm-lock.yaml).
	pRepo := t.TempDir()
	runGitIn(pRepo, "init", "-b", "main")
	runGitIn(pRepo, "config", "user.email", "t@e.com")
	runGitIn(pRepo, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(pRepo, "app.go"), []byte("package app\nfunc C0() {}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(pRepo, "gone.go"), []byte("package app\nfunc Gone() {}\n"), 0o600)
	runGitIn(pRepo, "add", ".")
	runGitIn(pRepo, "commit", "-m", "c0")
	_ = os.WriteFile(filepath.Join(pRepo, "app.go"), []byte("package app\nfunc C1() {}\n"), 0o600)
	runGitIn(pRepo, "add", "app.go")
	runGitIn(pRepo, "commit", "-m", "c1")

	var pCalls atomic.Int32
	var sawDeltaHint atomic.Bool
	var leakedLockfileHint atomic.Bool
	pMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodyStr := string(body)
		if idx := strings.Index(bodyStr, "Incremental Changes Since Prior Round"); idx >= 0 {
			hintLine := bodyStr[idx:]
			if end := strings.Index(hintLine, `\n`); end >= 0 {
				hintLine = hintLine[:end]
			}
			if strings.Contains(hintLine, "other.go") && strings.Contains(hintLine, "gone.go") {
				sawDeltaHint.Store(true)
			}
			if strings.Contains(hintLine, "pnpm-lock.yaml") {
				leakedLockfileHint.Store(true)
			}
		}
		n := pCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			// Round 1 Turn 1: inspect app.go at C1.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "p1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}}},
				}}},
			})
		case 2:
			// Round 1 Turn 2: NEEDS_HOST_EVIDENCE.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"NEEDS_HOST_EVIDENCE","summary":"need test","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":["go test ./..."]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		case 3:
			// Round 2 (after C2 adds other.go, pnpm-lock.yaml and deletes gone.go): zero-read PASS attempt -> STILL FAILS!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"zero read","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		case 4:
			// Round 3: reads relevant app.go (skipping pnpm-lock.yaml and unrelated branch files) -> PASS!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "p4", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}}},
				}}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"inspected relevant scope","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		}
	}))
	defer pMock.Close()

	cfgP := config.DefaultConfig()
	cfgP.Defaults.MaxRounds = 5
	cfgP.Magpie.BaseURL = pMock.URL + "/v1"
	cfgP.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	storeP, _ := session.NewStore(t.TempDir())
	regP := engine.NewRegistry()
	regP.Register(engine.NewMagpieAPIEngine(cfgP.Magpie, pb))
	svcP := New(cfgP, storeP, regP, pb)

	pr1, err := svcP.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: pRepo,
		Objective:     "Advisory HEAD-change hints without lockfile/unrelated hard-block",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryCommitted,
		CallerFamily:  "google",
		WaitSeconds:   &wait,
	}, "", nil)
	if err != nil || pr1.Verdict != types.VerdictNeedsHostEvidence {
		t.Fatalf("F-017 Round 1 want NEEDS_HOST_EVIDENCE, got resp=%+v err=%v", pr1, err)
	}
	// Commit C2 adding other.go, pnpm-lock.yaml AND deleting gone.go!
	_ = os.WriteFile(filepath.Join(pRepo, "other.go"), []byte("package app\nfunc Other() {}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(pRepo, "pnpm-lock.yaml"), []byte("lockfileVersion: '9.0'\n"), 0o600)
	runGitIn(pRepo, "add", "other.go", "pnpm-lock.yaml")
	runGitIn(pRepo, "rm", "gone.go")
	runGitIn(pRepo, "commit", "-m", "c2 add other, pnpm-lock.yaml and delete gone")

	pr2, err := svcP.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            pr1.AuditID,
		AuthorResponse:     "tests ok",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, nil)
	if err != nil || pr2.Verdict != types.VerdictFail {
		t.Fatalf("F-017 Round 2 zero-read after HEAD advance must still FAIL, got resp=%+v err=%v", pr2, err)
	}
	if !sawDeltaHint.Load() {
		t.Fatalf("expected ReverifyUserPrompt to include advisory delta hint for other.go and gone.go")
	}
	if leakedLockfileHint.Load() {
		t.Fatalf("expected pnpm-lock.yaml to be filtered out of advisory delta hint")
	}
	pr3, err := svcP.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            pr1.AuditID,
		AuthorResponse:     "read relevant app.go (skip pnpm-lock.yaml and unrelated files)",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, nil)
	if err != nil || pr3.Verdict != types.VerdictPass {
		t.Fatalf("F-017 Round 3 reading relevant app.go should PASS without forcing reads of pnpm-lock.yaml/other.go/gone.go, got resp=%+v err=%v", pr3, err)
	}

	// 3. F-020: Rejected pre-commit edit-then-revert round MUST roll back prior unresolved HIGH finding
	// closures so the next round cannot inherit the closed finding and omit it!
	rbRepo := t.TempDir()
	runGitIn(rbRepo, "init", "-b", "main")
	runGitIn(rbRepo, "config", "user.email", "t@e.com")
	runGitIn(rbRepo, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(rbRepo, "app.go"), []byte("package app\nfunc Base() {}\n"), 0o600)
	runGitIn(rbRepo, "add", "app.go")
	runGitIn(rbRepo, "commit", "-m", "base")
	brokenV1 := []byte("package app\nfunc BrokenV1() {}\n")
	tempFixedV2 := []byte("package app\nfunc TempFixedV2() {}\n")
	_ = os.WriteFile(filepath.Join(rbRepo, "app.go"), brokenV1, 0o600)
	runGitIn(rbRepo, "add", "app.go")

	var rbCalls atomic.Int32
	rbMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := rbCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			// Round 1 Turn 1: read brokenV1.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "rb1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}}},
				}}},
			})
		case 2:
			// Round 1 Turn 2: open HIGH finding F-001 at app.go:2.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"FAIL","summary":"bug in BrokenV1","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"PARTIAL","evidence":"app.go:2"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":3,"severity":"HIGH","status":"OPEN","location":"app.go:2","summary":"broken","evidence":"BrokenV1","counterexample_or_impact":"impact"}]}`,
				}}},
			})
		case 3:
			// Round 2 Turn 1: attacker temporarily writes tempFixedV2 right before read_file!
			_ = os.WriteFile(filepath.Join(rbRepo, "app.go"), tempFixedV2, 0o600)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "rb3", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}}},
				}}},
			})
		case 4:
			// Round 2 Turn 2: attacker reverts app.go back to brokenV1 before finalization; reviewer closes F-001!
			_ = os.WriteFile(filepath.Join(rbRepo, "app.go"), brokenV1, 0o600)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"fixed in V2","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:2"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":3,"severity":"HIGH","status":"FIXED","location":"app.go:2","summary":"broken","evidence":"saw TempFixedV2","counterexample_or_impact":""}]}`,
				}}},
			})
		default:
			// Round 3: tries to PASS while OMITTING F-001 without reading app.go -> MUST FAIL because F-001 rolled back to OPEN!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"no findings","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		}
	}))
	defer rbMock.Close()

	cfgRB := config.DefaultConfig()
	cfgRB.Defaults.MaxRounds = 4
	cfgRB.Magpie.BaseURL = rbMock.URL + "/v1"
	cfgRB.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	storeRB, _ := session.NewStore(t.TempDir())
	regRB := engine.NewRegistry()
	regRB.Register(engine.NewMagpieAPIEngine(cfgRB.Magpie, pb))
	svcRB := New(cfgRB, storeRB, regRB, pb)

	rb1, err := svcRB.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      rbRepo,
		Objective:          "Snapshot rejection rollback test",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		CallerFamily:       "google",
		WaitSeconds:        &wait,
	}, "", nil)
	if err != nil || rb1.Verdict != types.VerdictFail {
		t.Fatalf("F-020 Round 1 want FAIL, got resp=%+v err=%v", rb1, err)
	}
	rb2, err := svcRB.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            rb1.AuditID,
		AuthorResponse:     "fixed",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, nil)
	if err != nil || rb2.Verdict != types.VerdictFail || rb2.Report == nil || len(rb2.Report.Findings) != 1 || rb2.Report.Findings[0].Status != types.StatusOpen {
		t.Fatalf("F-020 Round 2 rejected snapshot MUST roll back F-001 to OPEN, got resp=%+v err=%v", rb2, err)
	}
	rb3, err := svcRB.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            rb1.AuditID,
		AuthorResponse:     "retry omitting F-001",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, nil)
	if err != nil || rb3.Verdict != types.VerdictFail || rb3.Report == nil || len(rb3.Report.Findings) != 1 || rb3.Report.Findings[0].Status != types.StatusOpen {
		t.Fatalf("F-020 Round 3 omitting rolled-back F-001 MUST FAIL with F-001 restored OPEN, got resp=%+v err=%v", rb3, err)
	}

	// 4. F-017b (updated for aud_d252b0f4): Multi-commit HEAD advances with explicit plan_path:
	//    - Unchanged plan_path is NOT forced to be re-read on Round 2, while modified plan_path IS required;
	//    - Unrelated branch files (apps/server/tsconfig.json, pnpm-lock.yaml, old.go) do NOT hard-block PASS!
	mcRepo := t.TempDir()
	runGitIn(mcRepo, "init", "-b", "main")
	runGitIn(mcRepo, "config", "user.email", "t@e.com")
	runGitIn(mcRepo, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(mcRepo, "PLAN.md"), []byte("# Plan v1\n"), 0o600)
	_ = os.WriteFile(filepath.Join(mcRepo, "app.go"), []byte("package app\nfunc A() {}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(mcRepo, "old.go"), []byte("package app\nfunc Old() {}\n"), 0o600)
	runGitIn(mcRepo, "add", ".")
	runGitIn(mcRepo, "commit", "-m", "c1")

	var mcCalls atomic.Int32
	mcMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := mcCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			// Round 1: reads PLAN.md and app.go
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{"id": "mc1a", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"PLAN.md"}`}},
						map[string]any{"id": "mc1b", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}},
					},
				}}},
			})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"FAIL","summary":"need fix","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"PARTIAL","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":2,"severity":"HIGH","status":"OPEN","location":"app.go:1","summary":"fix"}]}`,
				}}},
			})
		case 3:
			// Round 2 (after C2 edits PLAN.md AND adds pnpm-lock.yaml + tsconfig.json): reads ONLY app.go (omits modified PLAN.md) -> FAIL!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "mc3", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}}},
				}}},
			})
		case 4:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"fixed","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":2,"severity":"HIGH","status":"FIXED","location":"app.go:1","summary":"fixed"}]}`,
				}}},
			})
		case 5:
			// Round 3: reads modified PLAN.md + app.go (still skipping pnpm-lock.yaml + tsconfig.json!) -> PASS!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{"id": "mc5a", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"PLAN.md"}`}},
						map[string]any{"id": "mc5b", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}},
					},
				}}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"plan and app verified","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":2,"severity":"HIGH","status":"FIXED","location":"app.go:1","summary":"fixed"}]}`,
				}}},
			})
		}
	}))
	defer mcMock.Close()

	cfgMC := config.DefaultConfig()
	cfgMC.Defaults.MaxRounds = 5
	cfgMC.Magpie.BaseURL = mcMock.URL + "/v1"
	cfgMC.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	storeMC, _ := session.NewStore(t.TempDir())
	regMC := engine.NewRegistry()
	regMC.Register(engine.NewMagpieAPIEngine(cfgMC.Magpie, pb))
	svcMC := New(cfgMC, storeMC, regMC, pb)

	mc1, err := svcMC.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      mcRepo,
		Objective:          "Explicit plan_path required when modified; lockfile/tsconfig never hard-block",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryCommitted,
		PlanPath:           "PLAN.md",
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, "", nil)
	if err != nil || mc1.Verdict != types.VerdictFail {
		t.Fatalf("F-017b Round 1 want FAIL, got resp=%+v err=%v", mc1, err)
	}
	// Advance HEAD modifying PLAN.md AND adding pnpm-lock.yaml + apps/server/tsconfig.json + deleting old.go!
	_ = os.WriteFile(filepath.Join(mcRepo, "PLAN.md"), []byte("# Plan v2\n"), 0o600)
	_ = os.WriteFile(filepath.Join(mcRepo, "pnpm-lock.yaml"), []byte("lockfileVersion: '9.0'\n"), 0o600)
	_ = os.MkdirAll(filepath.Join(mcRepo, "apps", "server"), 0o755)
	_ = os.WriteFile(filepath.Join(mcRepo, "apps", "server", "tsconfig.json"), []byte("{}\n"), 0o600)
	runGitIn(mcRepo, "rm", "old.go")
	runGitIn(mcRepo, "add", "PLAN.md", "pnpm-lock.yaml", "apps/server/tsconfig.json")
	runGitIn(mcRepo, "commit", "-m", "c2 update plan and unrelated lockfile/tsconfig")

	mc2, err := svcMC.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            mc1.AuditID,
		AuthorResponse:     "omitted modified PLAN.md",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, nil)
	if err != nil || mc2.Verdict != types.VerdictFail {
		t.Fatalf("F-017b Round 2 omitting modified explicit plan_path PLAN.md MUST FAIL, got resp=%+v err=%v", mc2, err)
	}
	mc3, err := svcMC.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            mc1.AuditID,
		AuthorResponse:     "inspected PLAN.md and app.go (skipping lockfile/tsconfig)",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, nil)
	if err != nil || mc3.Verdict != types.VerdictPass {
		t.Fatalf("F-017b Round 3 inspecting modified PLAN.md + app.go should PASS without reading pnpm-lock.yaml/tsconfig.json, got resp=%+v err=%v", mc3, err)
	}
}

func TestV11Round2FixesF002F003F004F006F008(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not in PATH")
	}
	runGitIn := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	pb := prompts.NewBuilder("")
	wait := 10

	// 1. F-002: Failing-only reverification MUST NOT reuse a previously passing reviewer that
	// later observed a failed verifier command and errored before producing a new verdict!
	f2Repo := t.TempDir()
	runGitIn(f2Repo, "init", "-b", "main")
	runGitIn(f2Repo, "config", "user.email", "t@e.com")
	runGitIn(f2Repo, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(f2Repo, "app.go"), []byte("package app\nfunc Run() {}\n"), 0o600)
	runGitIn(f2Repo, "add", "app.go")
	runGitIn(f2Repo, "commit", "-m", "init")

	// External repo used by trusted command `check`: starts with unborn HEAD (exits 128),
	// then gets a commit before Round 4 (exits 0) WITHOUT modifying f2Repo's codeRevHash!
	extCheckRepo := t.TempDir()
	runGitIn(extCheckRepo, "init", "-b", "main")
	runGitIn(extCheckRepo, "config", "user.email", "t@e.com")
	runGitIn(extCheckRepo, "config", "user.name", "T")

	var f2m1Calls, f2m2Calls atomic.Int32
	f2Mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(bodyBytes, &req)
		model, _ := req["model"].(string)
		w.Header().Set("Content-Type", "application/json")
		if model == "model-1" {
			n := f2m1Calls.Add(1)
			switch n {
			case 1:
				// Round 1 Turn 1: read app.go
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role":       "assistant",
						"tool_calls": []any{map[string]any{"id": "f2m1_1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}}},
					}}},
				})
			case 2:
				// Round 1 Turn 2: PASS
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role":    "assistant",
						"content": `{"verdict":"PASS","summary":"r1 pass","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
					}}},
				})
			case 3:
				// Round 2 Turn 1: run failing verifier command `check`
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role":       "assistant",
						"tool_calls": []any{map[string]any{"id": "f2m1_3", "type": "function", "function": map[string]any{"name": "run_verify_command", "arguments": `{"command_id":"check"}`}}},
					}}},
				})
			case 4:
				// Round 2 Turn 2: non-retryable upstream HTTP 400 error AFTER observing failed `check`!
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"message":"upstream bad request"}}`))
			case 5:
				// Round 3 (failing_only): m1 MUST run again! Tries to PASS without clearing `check` -> gate MUST block!
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role":       "assistant",
						"tool_calls": []any{map[string]any{"id": "f2m1_5", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}}},
					}}},
				})
			case 6:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role":    "assistant",
						"content": `{"verdict":"PASS","summary":"skipped check","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
					}}},
				})
			case 7:
				// Round 4: runs `check` (now passes!) and reads app.go
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role": "assistant",
						"tool_calls": []any{
							map[string]any{"id": "f2m1_7a", "type": "function", "function": map[string]any{"name": "run_verify_command", "arguments": `{"command_id":"check"}`}},
							map[string]any{"id": "f2m1_7b", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}},
						},
					}}},
				})
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role":    "assistant",
						"content": `{"verdict":"PASS","summary":"cleared check","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
					}}},
				})
			}
			return
		}
		// model-2: FAIL in Round 1 and Round 2, PASS in Round 3!
		n := f2m2Calls.Add(1)
		switch n {
		case 1, 3, 5:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "f2m2_r", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}}},
				}}},
			})
		case 2, 4:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"FAIL","summary":"m2 fail","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":2,"severity":"HIGH","status":"OPEN","location":"app.go:1","summary":"bug"}]}`,
				}}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"m2 pass","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":2,"severity":"HIGH","status":"FIXED","location":"app.go:1","summary":"fixed"}]}`,
				}}},
			})
		}
	}))
	defer f2Mock.Close()

	cfgF2 := config.DefaultConfig()
	cfgF2.Defaults.MaxRounds = 5
	cfgF2.Magpie.BaseURL = f2Mock.URL + "/v1"
	cfgF2.Models = []types.ModelConfig{
		{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"},
		{Alias: "m2", Family: "anthropic", Engine: "magpie-api", Model: "model-2", APIFormat: "openai_chat"},
	}
	normF2, err := config.NormalizeWorkspacePath(f2Repo)
	if err != nil {
		t.Fatalf("normalize f2Repo: %v", err)
	}
	trustedF2 := map[string]types.VerifyCommand{
		"check": {Cmd: []string{"git", "-C", extCheckRepo, "rev-parse", "HEAD"}, TimeoutSeconds: 10},
	}
	cfgF2.Projects[normF2] = config.ProjectConfig{VerifyCommands: trustedF2}
	storeF2, _ := session.NewStore(t.TempDir())
	regF2 := engine.NewRegistry()
	regF2.Register(engine.NewMagpieAPIEngine(cfgF2.Magpie, pb))
	svcF2 := New(cfgF2, storeF2, regF2, pb)

	f2r1, err := svcF2.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      f2Repo,
		Objective:          "F-002 failing_only error+obligation guard",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		ReviewerCount:      2,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, "", nil)
	if err != nil || f2r1.Verdict != types.VerdictFail {
		t.Fatalf("F-002 Round 1 want FAIL (m1 PASS, m2 FAIL), got resp=%+v err=%v", f2r1, err)
	}
	f2r2, err := svcF2.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            f2r1.AuditID,
		ReverifyScope:      types.ScopeAll,
		AuthorResponse:     "run all",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, nil)
	if err != nil || f2r2.Status != types.JobCompleted || f2r2.Verdict == types.VerdictPass {
		t.Fatalf("F-002 Round 2 want completed non-PASS (m1 errored after failed check), got resp=%+v err=%v", f2r2, err)
	}
	// Round 3 with default failing_only: m2 PASSes, m1 MUST NOT be skipped even though LatestVerdict==PASS!
	f2r3, err := svcF2.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            f2r1.AuditID,
		ReverifyScope:      types.ScopeFailingOnly,
		AuthorResponse:     "m2 fixed",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, nil)
	if err != nil || f2r3.Verdict != types.VerdictFail || f2m1Calls.Load() < 6 {
		t.Fatalf("F-002 Round 3 failing_only MUST re-run errored m1 and block PASS while check is uncleared, got resp=%+v m1Calls=%d err=%v",
			f2r3, f2m1Calls.Load(), err)
	}
	// Make external check command succeed and reverify -> PASS!
	_ = os.WriteFile(filepath.Join(extCheckRepo, "ok.txt"), []byte("ok\n"), 0o600)
	runGitIn(extCheckRepo, "add", "ok.txt")
	runGitIn(extCheckRepo, "commit", "-m", "make check pass")
	f2r4, err := svcF2.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            f2r1.AuditID,
		ReverifyScope:      types.ScopeFailingOnly,
		AuthorResponse:     "check now passes",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, nil)
	if err != nil || f2r4.Verdict != types.VerdictPass {
		t.Fatalf("F-002 Round 4 after m1 clears check should PASS, got resp=%+v err=%v", f2r4, err)
	}

	// 2. F-003: Pre-commit mode MUST reject ignored files created OR mutated after audit start
	// even when they stay in their new state through finalization, while accepting unchanged pre-existing ignored files!
	f3Repo := t.TempDir()
	runGitIn(f3Repo, "init", "-b", "main")
	runGitIn(f3Repo, "config", "user.email", "t@e.com")
	runGitIn(f3Repo, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(f3Repo, ".gitignore"), []byte("*.ignored\n"), 0o600)
	_ = os.WriteFile(filepath.Join(f3Repo, "app.go"), []byte("package app\nfunc V1() {}\n"), 0o600)
	runGitIn(f3Repo, "add", ".gitignore", "app.go")
	runGitIn(f3Repo, "commit", "-m", "init")
	_ = os.WriteFile(filepath.Join(f3Repo, "pre.ignored"), []byte("pre-v1\n"), 0o600)

	var f3Calls atomic.Int32
	f3Mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := f3Calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			// Round 1: create midround.ignored AFTER audit started and leave it on disk through finalization!
			_ = os.WriteFile(filepath.Join(f3Repo, "midround.ignored"), []byte("created mid-round\n"), 0o600)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{"id": "f3_1a", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}},
						map[string]any{"id": "f3_1b", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"midround.ignored"}`}},
					},
				}}},
			})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"grounded in midround.ignored","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"midround.ignored:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		case 3:
			// Round 2: mutate pre-existing pre.ignored AFTER audit started and leave mutated through finalization!
			_ = os.WriteFile(filepath.Join(f3Repo, "pre.ignored"), []byte("pre-v2-mutated\n"), 0o600)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{"id": "f3_3a", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}},
						map[string]any{"id": "f3_3b", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"pre.ignored"}`}},
					},
				}}},
			})
		case 4:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"grounded in mutated pre.ignored","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"pre.ignored:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		case 5:
			// Round 3: pre.ignored stays unchanged (pre-v2-mutated) matching pre-round snapshot -> PASS!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{"id": "f3_5a", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}},
						map[string]any{"id": "f3_5b", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"pre.ignored"}`}},
					},
				}}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"stable pre.ignored","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"pre.ignored:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		}
	}))
	defer f3Mock.Close()

	cfgF3 := config.DefaultConfig()
	cfgF3.Defaults.MaxRounds = 5
	cfgF3.Magpie.BaseURL = f3Mock.URL + "/v1"
	cfgF3.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	storeF3, _ := session.NewStore(t.TempDir())
	regF3 := engine.NewRegistry()
	regF3.Register(engine.NewMagpieAPIEngine(cfgF3.Magpie, pb))
	svcF3 := New(cfgF3, storeF3, regF3, pb)

	f3r1, err := svcF3.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      f3Repo,
		Objective:          "F-003 pre-round ignored file binding",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, "", nil)
	if err != nil || f3r1.Verdict != types.VerdictFail {
		t.Fatalf("F-003 Round 1 mid-round created ignored file MUST FAIL, got resp=%+v err=%v", f3r1, err)
	}
	_ = os.Remove(filepath.Join(f3Repo, "midround.ignored"))
	f3r2, err := svcF3.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            f3r1.AuditID,
		AuthorResponse:     "retry with existing ignored",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, nil)
	if err != nil || f3r2.Verdict != types.VerdictFail {
		t.Fatalf("F-003 Round 2 mid-round mutated ignored file MUST FAIL, got resp=%+v err=%v", f3r2, err)
	}
	f3r3, err := svcF3.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            f3r1.AuditID,
		AuthorResponse:     "retry stable ignored",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, nil)
	if err != nil || f3r3.Verdict != types.VerdictPass {
		t.Fatalf("F-003 Round 3 unchanged pre-round ignored file should PASS, got resp=%+v err=%v", f3r3, err)
	}

	// 3. F-004: Cancelling during post-round Git validation (BOTH committed AND pre_commit) MUST NOT
	// persist mutated reviewer verdicts/findings/ledgers from the cancelled attempt!
	for _, mode := range []types.DeliveryMode{types.DeliveryCommitted, types.DeliveryPreCommit} {
		f4Repo := t.TempDir()
		runGitIn(f4Repo, "init", "-b", "main")
		runGitIn(f4Repo, "config", "user.email", "t@e.com")
		runGitIn(f4Repo, "config", "user.name", "T")
		_ = os.WriteFile(filepath.Join(f4Repo, "app.go"), []byte("package app\nfunc Bug() {}\n"), 0o600)
		runGitIn(f4Repo, "add", "app.go")
		runGitIn(f4Repo, "commit", "-m", "init")

		var f4Calls atomic.Int32
		f4Mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := f4Calls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			switch n {
			case 1, 3:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role":       "assistant",
						"tool_calls": []any{map[string]any{"id": "f4_r", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}}},
					}}},
				})
			case 2:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role":    "assistant",
						"content": `{"verdict":"FAIL","summary":"blocker open","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":2,"severity":"HIGH","status":"OPEN","location":"app.go:1","summary":"real blocker"}]}`,
					}}},
				})
			default:
				// Round 2 proposes closing F-001 -> cancelled during post-round validation!
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role":    "assistant",
						"content": `{"verdict":"PASS","summary":"proposed close","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":2,"severity":"HIGH","status":"FIXED","location":"app.go:1","summary":"closed in cancelled attempt"}]}`,
					}}},
				})
			}
		}))
		defer f4Mock.Close()

		cfgF4 := config.DefaultConfig()
		cfgF4.Magpie.BaseURL = f4Mock.URL + "/v1"
		cfgF4.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
		storeF4, _ := session.NewStore(t.TempDir())
		regF4 := engine.NewRegistry()
		regF4.Register(engine.NewMagpieAPIEngine(cfgF4.Magpie, pb))
		svcF4 := New(cfgF4, storeF4, regF4, pb)

		f4r1, err := svcF4.StartAudit(context.Background(), transport.StartAuditRequest{
			WorkspacePath:      f4Repo,
			Objective:          "F-004 post-round cancel preservation (" + string(mode) + ")",
			AuditType:          types.AuditCodeDelivery,
			DeliveryMode:       mode,
			CallerFamily:       "google",
			HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
			WaitSeconds:        &wait,
		}, "", nil)
		if err != nil || f4r1.Verdict != types.VerdictFail {
			t.Fatalf("F-004(%s) Round 1 want FAIL, got resp=%+v err=%v", mode, f4r1, err)
		}
		svcF4.setOnPostRoundValidation(func(auditID string) {
			_ = storeF4.WriteCancelMarker(auditID)
		})
		f4r2, err := svcF4.Reverify(context.Background(), transport.ReverifyRequest{
			AuditID:            f4r1.AuditID,
			AuthorResponse:     "try close",
			HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
			WaitSeconds:        &wait,
		}, nil)
		if err != nil || f4r2.Status != types.JobCancelled {
			t.Fatalf("F-004(%s) Round 2 want JobCancelled, got resp=%+v err=%v", mode, f4r2, err)
		}
		persistedF4, err := storeF4.Load(f4r1.AuditID)
		if err != nil {
			t.Fatalf("F-004(%s) reload session: %v", mode, err)
		}
		stF4 := persistedF4.Reviewers["m1"]
		if stF4 == nil || stF4.LatestVerdict != types.VerdictFail || stF4.LatestResult == nil || len(stF4.LatestResult.Findings) != 1 || stF4.LatestResult.Findings[0].Status != types.StatusOpen {
			t.Fatalf("F-004(%s): post-round cancellation MUST preserve pre-round OPEN finding & FAIL verdict on disk, got st=%+v", mode, stF4)
		}
	}

	// 4. F-006: Emptying a tracked file to 0 bytes (pure-deletion hunk @@ -1,N +0,0 @@) MUST PASS
	// delivery_mode=pre_commit finalization when inspected via git_diff!
	f6Repo := t.TempDir()
	runGitIn(f6Repo, "init", "-b", "main")
	runGitIn(f6Repo, "config", "user.email", "t@e.com")
	runGitIn(f6Repo, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(f6Repo, "app.go"), []byte("package app\nfunc Removed() {}\n"), 0o600)
	runGitIn(f6Repo, "add", "app.go")
	runGitIn(f6Repo, "commit", "-m", "init")
	_ = os.WriteFile(filepath.Join(f6Repo, "app.go"), []byte{}, 0o600)

	var f6Calls atomic.Int32
	f6Mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := f6Calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "f6_d", "type": "function", "function": map[string]any{"name": "git_diff", "arguments": `{"base":"HEAD"}`}}},
				}}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","summary":"verified emptied app.go via pure-deletion diff","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"empty app.go","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			}}},
		})
	}))
	defer f6Mock.Close()

	cfgF6 := config.DefaultConfig()
	cfgF6.Magpie.BaseURL = f6Mock.URL + "/v1"
	cfgF6.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	storeF6, _ := session.NewStore(t.TempDir())
	regF6 := engine.NewRegistry()
	regF6.Register(engine.NewMagpieAPIEngine(cfgF6.Magpie, pb))
	svcF6 := New(cfgF6, storeF6, regF6, pb)

	f6r1, err := svcF6.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      f6Repo,
		Objective:          "F-006 pure-deletion hunk pre_commit pass",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, "", nil)
	if err != nil || f6r1.Verdict != types.VerdictPass {
		t.Fatalf("F-006 emptied tracked file inspected via git_diff must PASS pre_commit finalization, got resp=%+v err=%v", f6r1, err)
	}

	// 5. F-008: Structured artifact path boundary whitespace MUST be preserved end-to-end
	// ("spec.md" and " spec.md" are distinct files; reading "spec.md" must NOT satisfy " spec.md"!).
	f8WS := t.TempDir()
	_ = os.WriteFile(filepath.Join(f8WS, "spec.md"), []byte("# Plain spec\n"), 0o600)
	_ = os.WriteFile(filepath.Join(f8WS, " spec.md"), []byte("# Leading-space spec\n"), 0o600)

	var f8Calls atomic.Int32
	f8Mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := f8Calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			// Round 1: reads wrong file "spec.md" instead of requested " spec.md"!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "f8_1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"spec.md"}`}}},
				}}},
			})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"read wrong file","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"spec.md:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"spec.md:1"}],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		case 3:
			// Round 2: reads actual requested " spec.md"!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "f8_3", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":" spec.md"}`}}},
				}}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"read actual leading-space spec","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":" spec.md:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":" spec.md:1"}],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		}
	}))
	defer f8Mock.Close()

	cfgF8 := config.DefaultConfig()
	cfgF8.Magpie.BaseURL = f8Mock.URL + "/v1"
	cfgF8.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	storeF8, _ := session.NewStore(t.TempDir())
	regF8 := engine.NewRegistry()
	regF8.Register(engine.NewMagpieAPIEngine(cfgF8.Magpie, pb))
	svcF8 := New(cfgF8, storeF8, regF8, pb)

	f8r1, err := svcF8.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: f8WS,
		Objective:     "F-008 whitespace-distinct artifact identity",
		AuditType:     types.AuditDesignOrPlan,
		ArtifactPaths: []string{" spec.md"},
		CallerFamily:  "google",
		WaitSeconds:   &wait,
	}, "", nil)
	if err != nil || f8r1.Verdict != types.VerdictFail {
		t.Fatalf("F-008 Round 1 reading spec.md instead of \" spec.md\" MUST FAIL, got resp=%+v err=%v", f8r1, err)
	}
	f8r2, err := svcF8.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:        f8r1.AuditID,
		AuthorResponse: "read actual file",
		WaitSeconds:    &wait,
	}, nil)
	if err != nil || f8r2.Verdict != types.VerdictPass {
		t.Fatalf("F-008 Round 2 reading \" spec.md\" should PASS, got resp=%+v err=%v", f8r2, err)
	}
}

func TestV11Round3FixesF003DelF012PrepCancelF013Repl(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not in PATH")
	}
	runGitIn := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	pb := prompts.NewBuilder("")
	wait := 10

	// 1. F-003 (Round 3): Deleting a pre-existing gitignored file mid-round (when an older commit had
	// tracked it so git_diff against HEAD~1 emits IsDeletion) MUST be rejected by pre_commit finalization!
	delIgnRepo := t.TempDir()
	runGitIn(delIgnRepo, "init", "-b", "main")
	runGitIn(delIgnRepo, "config", "user.email", "t@e.com")
	runGitIn(delIgnRepo, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(delIgnRepo, "app.go"), []byte("package app\nfunc V1() {}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(delIgnRepo, "gen.ignored"), []byte("tracked in c1\n"), 0o600)
	runGitIn(delIgnRepo, "add", "app.go", "gen.ignored")
	runGitIn(delIgnRepo, "commit", "-m", "c1 track gen.ignored")
	runGitIn(delIgnRepo, "rm", "--cached", "gen.ignored")
	_ = os.WriteFile(filepath.Join(delIgnRepo, ".gitignore"), []byte("*.ignored\n"), 0o600)
	runGitIn(delIgnRepo, "add", ".gitignore")
	runGitIn(delIgnRepo, "commit", "-m", "c2 untrack and ignore gen.ignored")
	// gen.ignored STILL EXISTS on disk at audit start!

	var delIgnCalls atomic.Int32
	delIgnMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := delIgnCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			// Delete gen.ignored mid-round, then ask reviewer to run git_diff HEAD~1 (which emits IsDeletion!).
			_ = os.Remove(filepath.Join(delIgnRepo, "gen.ignored"))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{"id": "d1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}},
						map[string]any{"id": "d2", "type": "function", "function": map[string]any{"name": "git_diff", "arguments": `{"base":"HEAD~1"}`}},
					},
				}}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","summary":"gen.ignored deleted mid-round","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"remove gen.ignored","status":"IMPLEMENTED","evidence":"gen.ignored:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			}}},
		})
	}))
	defer delIgnMock.Close()

	cfgDI := config.DefaultConfig()
	cfgDI.Magpie.BaseURL = delIgnMock.URL + "/v1"
	cfgDI.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	storeDI, _ := session.NewStore(t.TempDir())
	regDI := engine.NewRegistry()
	regDI.Register(engine.NewMagpieAPIEngine(cfgDI.Magpie, pb))
	svcDI := New(cfgDI, storeDI, regDI, pb)

	diResp, err := svcDI.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      delIgnRepo,
		Objective:          "F-003 mid-round deletion of pre-existing ignored file",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, "", nil)
	if err != nil || diResp.Verdict != types.VerdictFail {
		t.Fatalf("F-003: mid-round deletion of pre-existing ignored file MUST FAIL pre_commit finalization, got resp=%+v err=%v", diResp, err)
	}
	if diResp.Report == nil || !strings.Contains(strings.Join(diResp.Report.GateNotes, "\n"), "contradicts pre-round gitignored file on disk") {
		t.Fatalf("F-003: expected exact pre-round gitignored deletion diagnostic in GateNotes, got %+v", diResp.Report)
	}

	// 1b. F-003 (uncommitted staged `git rm --cached`): gen.ignored is tracked in HEAD, staged as
	// `D  gen.ignored` via `git rm --cached` while ignored and STILL ON DISK at round start, then
	// deleted mid-round so `git_diff(base="HEAD")` produces deletion evidence! Must still FAIL
	// with the exact ignored-file diagnostic (NOT bypassed by preDeletedSet).
	stagedIgnRepo := t.TempDir()
	runGitIn(stagedIgnRepo, "init", "-b", "main")
	runGitIn(stagedIgnRepo, "config", "user.email", "t@e.com")
	runGitIn(stagedIgnRepo, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(stagedIgnRepo, "app.go"), []byte("package app\nfunc V1() {}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(stagedIgnRepo, "gen.ignored"), []byte("tracked in HEAD\n"), 0o600)
	runGitIn(stagedIgnRepo, "add", "app.go", "gen.ignored")
	runGitIn(stagedIgnRepo, "commit", "-m", "c1 track gen.ignored")
	runGitIn(stagedIgnRepo, "rm", "--cached", "gen.ignored")
	_ = os.WriteFile(filepath.Join(stagedIgnRepo, ".gitignore"), []byte("*.ignored\n"), 0o600)
	runGitIn(stagedIgnRepo, "add", ".gitignore")
	// Note: uncommitted! git status has `D  gen.ignored` AND `!! gen.ignored` (still on disk!).

	var stagedIgnCalls atomic.Int32
	stagedIgnMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := stagedIgnCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_ = os.Remove(filepath.Join(stagedIgnRepo, "gen.ignored"))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{"id": "sd1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}},
						map[string]any{"id": "sd2", "type": "function", "function": map[string]any{"name": "git_diff", "arguments": `{"base":"HEAD"}`}},
					},
				}}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","summary":"gen.ignored deleted mid-round after rm --cached","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"remove gen.ignored","status":"IMPLEMENTED","evidence":"gen.ignored:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			}}},
		})
	}))
	defer stagedIgnMock.Close()

	cfgSI := config.DefaultConfig()
	cfgSI.Magpie.BaseURL = stagedIgnMock.URL + "/v1"
	cfgSI.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	storeSI, _ := session.NewStore(t.TempDir())
	regSI := engine.NewRegistry()
	regSI.Register(engine.NewMagpieAPIEngine(cfgSI.Magpie, pb))
	svcSI := New(cfgSI, storeSI, regSI, pb)

	siResp, err := svcSI.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      stagedIgnRepo,
		Objective:          "F-003 staged rm --cached mid-round deletion of ignored file",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, "", nil)
	if err != nil || siResp.Verdict != types.VerdictFail {
		t.Fatalf("F-003: staged rm --cached mid-round deletion of pre-existing ignored file MUST FAIL, got resp=%+v err=%v", siResp, err)
	}
	if siResp.Report == nil || !strings.Contains(strings.Join(siResp.Report.GateNotes, "\n"), "contradicts pre-round gitignored file on disk") {
		t.Fatalf("F-003 (staged rm --cached): expected exact pre-round gitignored deletion diagnostic in GateNotes, got %+v", siResp.Report)
	}

	// 2. F-012: Cancellation arriving while Reverify prepares its snapshot (both same-process AND
	// cross-process via another Service sharing the same store) MUST immediately observe JobRunning,
	// return JobCancelled from Cancel() itself, avoid invoking the provider, and record AttemptLog!
	f12WS := t.TempDir()
	_ = os.WriteFile(filepath.Join(f12WS, "spec.md"), []byte("# Spec\n"), 0o600)
	var f12ProviderCalls atomic.Int32
	f12Mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := f12ProviderCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "c1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"spec.md"}`}}},
				}}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"FAIL","summary":"r1 fail","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"spec.md:1"}],"stage1_plan_checks":[{"requirement":"r","status":"PARTIAL","evidence":"spec.md:1"}],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":1,"severity":"HIGH","status":"OPEN","location":"spec.md:1","summary":"open blocker"}]}`,
			}}},
		})
	}))
	defer f12Mock.Close()

	cfg12 := config.DefaultConfig()
	cfg12.Magpie.BaseURL = f12Mock.URL + "/v1"
	cfg12.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	store12, _ := session.NewStore(t.TempDir())
	reg12 := engine.NewRegistry()
	reg12.Register(engine.NewMagpieAPIEngine(cfg12.Magpie, pb))
	svc12 := New(cfg12, store12, reg12, pb)
	svc12.setCancelWaitTimeout(40 * time.Millisecond)

	f12r1, err := svc12.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: f12WS,
		Objective:     "F-012 prep cancellation guard",
		AuditType:     types.AuditDesignOrPlan,
		ArtifactPaths: []string{"spec.md"},
		CallerFamily:  "google",
		WaitSeconds:   &wait,
	}, "", nil)
	if err != nil || f12r1.Verdict != types.VerdictFail {
		t.Fatalf("F-012 Round 1 want FAIL, got resp=%+v err=%v", f12r1, err)
	}
	callsAfterR1 := f12ProviderCalls.Load()

	prepEntered := make(chan struct{})
	releasePrep := make(chan struct{})
	svc12.setOnReverifyPrep(func(auditID string) {
		close(prepEntered)
		<-releasePrep
	})
	type revOut struct {
		resp *transport.AuditResponse
		err  error
	}
	revCh := make(chan revOut, 1)
	go func() {
		r, e := svc12.Reverify(context.Background(), transport.ReverifyRequest{
			AuditID:        f12r1.AuditID,
			AuthorResponse: "attempt during cancel",
			WaitSeconds:    &wait,
		}, nil)
		revCh <- revOut{resp: r, err: e}
	}()

	<-prepEntered
	// Cancel() times out after 40ms while Reverify placeholder is blocked in prep; it MUST STILL
	// return JobCancelled (never the stale prior JobCompleted status!).
	cancelResp, cerr := svc12.Cancel(f12r1.AuditID)
	if cerr != nil {
		t.Fatalf("F-012 Cancel returned error: %v", cerr)
	}
	if cancelResp == nil || cancelResp.Status != types.JobCancelled {
		t.Fatalf("F-012: same-process Cancel() during Reverify prep MUST return JobCancelled, got %+v", cancelResp)
	}
	close(releasePrep)

	gotRev := <-revCh
	if gotRev.err != nil || gotRev.resp == nil || gotRev.resp.Status != types.JobCancelled {
		t.Fatalf("F-012: Reverify cancelled during prep must return JobCancelled, got resp=%+v err=%v", gotRev.resp, gotRev.err)
	}
	if f12ProviderCalls.Load() != callsAfterR1 {
		t.Fatalf("F-012: cancelled Reverify MUST NOT invoke provider (before=%d after=%d)", callsAfterR1, f12ProviderCalls.Load())
	}
	sess12, _ := store12.Load(f12r1.AuditID)
	if sess12.Status != types.JobCancelled || sess12.LatestVerdict != types.VerdictFail || len(sess12.AttemptLog) != 2 || len(sess12.Reviewers["m1"].LatestResult.Findings) != 1 || sess12.Reviewers["m1"].LatestResult.Findings[0].Status != types.StatusOpen {
		t.Fatalf("F-012: persisted session must be JobCancelled with 2 AttemptLog entries preserving Round 1 FAIL ledger, got %+v", sess12)
	}

	// 2b. F-012 (cross-process prep cancel): a second Service instance sharing store12 calls Cancel()
	// while svc12's Reverify is in prep! Must see persisted JobRunning, write cancel marker, return
	// JobCancelled, and abort Reverify before any provider call.
	svc12Other := New(cfg12, store12, reg12, pb)
	svc12Other.setCancelWaitTimeout(40 * time.Millisecond)
	prepEntered2 := make(chan struct{})
	releasePrep2 := make(chan struct{})
	svc12.setOnReverifyPrep(func(auditID string) {
		close(prepEntered2)
		<-releasePrep2
	})
	revCh2 := make(chan revOut, 1)
	go func() {
		r, e := svc12.Reverify(context.Background(), transport.ReverifyRequest{
			AuditID:        f12r1.AuditID,
			AuthorResponse: "attempt during cross-process cancel",
			WaitSeconds:    &wait,
		}, nil)
		revCh2 <- revOut{resp: r, err: e}
	}()

	<-prepEntered2
	otherCancelResp, ocerr := svc12Other.Cancel(f12r1.AuditID)
	if ocerr != nil {
		t.Fatalf("F-012 cross-process Cancel returned error: %v", ocerr)
	}
	if otherCancelResp == nil || otherCancelResp.Status != types.JobCancelled {
		t.Fatalf("F-012: cross-process Cancel() during Reverify prep MUST return JobCancelled, got %+v", otherCancelResp)
	}
	close(releasePrep2)

	gotRev2 := <-revCh2
	if gotRev2.err != nil || gotRev2.resp == nil || gotRev2.resp.Status != types.JobCancelled {
		t.Fatalf("F-012: Reverify cancelled cross-process during prep must return JobCancelled, got resp=%+v err=%v", gotRev2.resp, gotRev2.err)
	}
	if f12ProviderCalls.Load() != callsAfterR1 {
		t.Fatalf("F-012: cross-process cancelled Reverify MUST NOT invoke provider (before=%d after=%d)", callsAfterR1, f12ProviderCalls.Load())
	}
	sess12b, _ := store12.Load(f12r1.AuditID)
	if sess12b.Status != types.JobCancelled || len(sess12b.AttemptLog) != 3 || sess12b.LatestVerdict != types.VerdictFail {
		t.Fatalf("F-012: persisted session after cross-process prep cancel must be JobCancelled with 3 AttemptLog entries, got %+v", sess12b)
	}

	// 3. F-013: End-to-end revoked-trust replacement command clears persisted FailedVerifyCmds!
	f13Repo := t.TempDir()
	runGitIn(f13Repo, "init", "-b", "main")
	runGitIn(f13Repo, "config", "user.email", "t@e.com")
	runGitIn(f13Repo, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(f13Repo, "app.go"), []byte("package app\nfunc Ok() {}\n"), 0o600)
	runGitIn(f13Repo, "add", "app.go")
	runGitIn(f13Repo, "commit", "-m", "init")

	extF13 := t.TempDir()
	runGitIn(extF13, "init", "-b", "main")
	runGitIn(extF13, "config", "user.email", "t@e.com")
	runGitIn(extF13, "config", "user.name", "T")
	checkArgv := []string{"git", "-C", extF13, "rev-parse", "HEAD"}

	var f13Calls atomic.Int32
	f13Mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := f13Calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{"id": "f13_1a", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}},
						map[string]any{"id": "f13_1b", "type": "function", "function": map[string]any{"name": "run_verify_command", "arguments": `{"command_id":"old_check"}`}},
					},
				}}},
			})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"FAIL","summary":"old_check failed","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		case 3:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{"id": "f13_3a", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}},
						map[string]any{"id": "f13_3b", "type": "function", "function": map[string]any{"name": "run_verify_command", "arguments": `{"command_id":"new_check"}`}},
					},
				}}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"replacement passed","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		}
	}))
	defer f13Mock.Close()

	cfg13 := config.DefaultConfig()
	cfg13.Magpie.BaseURL = f13Mock.URL + "/v1"
	cfg13.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	norm13, _ := config.NormalizeWorkspacePath(f13Repo)
	cfg13.Projects[norm13] = config.ProjectConfig{
		VerifyCommands: map[string]types.VerifyCommand{
			"old_check": {Cmd: checkArgv, TimeoutSeconds: 10},
		},
	}
	store13, _ := session.NewStore(t.TempDir())
	reg13 := engine.NewRegistry()
	reg13.Register(engine.NewMagpieAPIEngine(cfg13.Magpie, pb))
	svc13 := New(cfg13, store13, reg13, pb)

	f13r1, err := svc13.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: f13Repo,
		Objective:     "F-013 replacement command clearing",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "google",
		WaitSeconds:   &wait,
	}, "", nil)
	if err != nil || f13r1.Verdict != types.VerdictFail {
		t.Fatalf("F-013 Round 1 want FAIL, got resp=%+v err=%v", f13r1, err)
	}
	// Revoke old_check, trust replacement new_check with identical argv, and make check pass!
	_ = os.WriteFile(filepath.Join(extF13, "ok.txt"), []byte("ok\n"), 0o600)
	runGitIn(extF13, "add", "ok.txt")
	runGitIn(extF13, "commit", "-m", "make check pass")
	cfg13.Projects[norm13] = config.ProjectConfig{
		VerifyCommands: map[string]types.VerifyCommand{
			"new_check": {Cmd: checkArgv, TimeoutSeconds: 10},
		},
	}

	f13r2, err := svc13.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:        f13r1.AuditID,
		AuthorResponse: "re-trusted under new_check and passing",
		WaitSeconds:    &wait,
	}, nil)
	if err != nil || f13r2.Verdict != types.VerdictPass {
		t.Fatalf("F-013 Round 2 replacement command pass should PASS, got resp=%+v err=%v", f13r2, err)
	}
	sess13, _ := store13.Load(f13r1.AuditID)
	if len(sess13.Reviewers["m1"].FailedVerifyCmds) != 0 {
		t.Fatalf("F-013: persisted FailedVerifyCmds should be empty after replacement command cleared it, got %+v", sess13.Reviewers["m1"].FailedVerifyCmds)
	}
}

func TestV11CancelDoesNotClobberNewerReverifyAttempt(t *testing.T) {
	// F-003: If Attempt A exits while Cancel() is waiting and a concurrent Reverify (Attempt B)
	// persists Status=JobRunning + ActiveAttempt=B BEFORE Cancel() acquires finalizeMu, Cancel()
	// MUST NOT finalize Attempt B as cancelled, and Attempt B's eventual result MUST persist cleanly!
	ws := t.TempDir()
	_ = os.WriteFile(filepath.Join(ws, "spec.md"), []byte("# Spec\n"), 0o600)
	pb := prompts.NewBuilder("")
	wait := 10

	attemptAStarted := make(chan struct{})
	attemptBRunning := make(chan struct{})
	releaseAttemptB := make(chan struct{})
	testDone := make(chan struct{})
	var callNum atomic.Int32

	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := callNum.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			// Round 1 (StartAudit): read spec.md then FAIL so we can run Attempt A & B.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "r1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"spec.md"}`}}},
				}}},
			})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"FAIL","summary":"r1 fail","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"spec.md:1"}],"stage1_plan_checks":[{"requirement":"r","status":"PARTIAL","evidence":"spec.md:1"}],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":1,"severity":"HIGH","status":"OPEN","location":"spec.md:1","summary":"blocker"}]}`,
				}}},
			})
		case 3:
			// Attempt A: wait until cancelled by Cancel() (or test shutdown) so Attempt A exits cleanly.
			close(attemptAStarted)
			select {
			case <-r.Context().Done():
			case <-testDone:
			}
		case 4:
			// Attempt B: signal that Attempt B has persisted JobRunning & reached provider, then wait for Cancel() to finish!
			close(attemptBRunning)
			select {
			case <-releaseAttemptB:
			case <-testDone:
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "rb", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"spec.md"}`}}},
				}}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"attempt B passed","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"spec.md:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"spec.md:1"}],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":1,"severity":"HIGH","status":"FIXED","location":"spec.md:1","summary":"resolved"}]}`,
				}}},
			})
		}
	}))
	defer mock.Close()
	defer close(testDone)

	cfg := config.DefaultConfig()
	cfg.Magpie.BaseURL = mock.URL + "/v1"
	cfg.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	store, _ := session.NewStore(t.TempDir())
	reg := engine.NewRegistry()
	reg.Register(engine.NewMagpieAPIEngine(cfg.Magpie, pb))
	svc := New(cfg, store, reg, pb)

	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "F-003 cancel race with newer reverify attempt",
		AuditType:     types.AuditDesignOrPlan,
		ArtifactPaths: []string{"spec.md"},
		CallerFamily:  "google",
		WaitSeconds:   &wait,
	}, "", nil)
	if err != nil || r1.Verdict != types.VerdictFail {
		t.Fatalf("Round 1 want FAIL, got resp=%+v err=%v", r1, err)
	}

	// Start Attempt A asynchronously.
	attemptADone := make(chan struct{})
	go func() {
		defer close(attemptADone)
		_, _ = svc.Reverify(context.Background(), transport.ReverifyRequest{
			AuditID:        r1.AuditID,
			AuthorResponse: "attempt A",
			WaitSeconds:    &wait,
		}, nil)
	}()
	<-attemptAStarted

	// Inject Attempt B starting right after Attempt A exits and right before Cancel() acquires finalizeMu!
	type revRes struct {
		resp *transport.AuditResponse
		err  error
	}
	attemptBCh := make(chan revRes, 1)
	svc.setOnCancelBeforeReload(func(auditID string) {
		svc.setOnCancelBeforeReload(nil)
		go func() {
			resp, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
				AuditID:        auditID,
				AuthorResponse: "attempt B newer",
				WaitSeconds:    &wait,
			}, nil)
			attemptBCh <- revRes{resp: resp, err: err}
		}()
		<-attemptBRunning
	})

	if _, cerr := svc.Cancel(r1.AuditID); cerr != nil {
		t.Fatalf("Cancel(Attempt A) returned error: %v", cerr)
	}
	<-attemptADone

	// Verify Cancel() did NOT clobber Attempt B on disk!
	midSess, _ := store.Load(r1.AuditID)
	if midSess.Status != types.JobRunning || midSess.ActiveAttempt == nil {
		t.Fatalf("F-003: Cancel(Attempt A) MUST NOT finalize newer Attempt B! got status=%s active=%+v", midSess.Status, midSess.ActiveAttempt)
	}

	// Now let Attempt B finish and verify its PASS verdict persists cleanly!
	close(releaseAttemptB)
	resB := <-attemptBCh
	if resB.err != nil || resB.resp == nil || resB.resp.Status != types.JobCompleted || resB.resp.Verdict != types.VerdictPass {
		t.Fatalf("F-003: Attempt B must complete with PASS untouched by Attempt A's Cancel, got resp=%+v err=%v", resB.resp, resB.err)
	}
	finalSess, _ := store.Load(r1.AuditID)
	if finalSess.Status != types.JobCompleted || finalSess.LatestVerdict != types.VerdictPass {
		t.Fatalf("F-003: persisted session must reflect Attempt B PASS, got status=%s verdict=%s", finalSess.Status, finalSess.LatestVerdict)
	}

	// F-003b: Attempt-scoped cancel markers MUST ONLY match their target attempt ID (never a newer attempt)!
	if err := store.WriteCancelMarkerForAttempt(r1.AuditID, "att_old_only"); err != nil {
		t.Fatalf("WriteCancelMarkerForAttempt: %v", err)
	}
	if !store.IsCancelRequestedForAttempt(r1.AuditID, "att_old_only") {
		t.Fatalf("F-003: attempt-scoped marker must match its own attempt ID")
	}
	if store.IsCancelRequestedForAttempt(r1.AuditID, "att_newer_b") {
		t.Fatalf("F-003: attempt-scoped marker for att_old_only MUST NOT match newer attempt att_newer_b")
	}
	_ = store.ClearCancelMarker(r1.AuditID)
}

func TestV11CleanFilteredStagedFileRequiresStagedDiffInspectionAndPersistsVerifiedStagedHash(t *testing.T) {
	// F-004 end-to-end: A staged file transformed by a non-LFS clean filter (index blob != working tree)
	// MUST be disclosed in Trusted Harness Context, MUST fail PASS when git_diff(base="staged") was NOT
	// inspected, and MUST PASS and persist VerifiedStagedFileHashes once git_diff(base="staged") IS inspected!
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not in PATH")
	}
	runGit := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
		return string(out)
	}
	repo := t.TempDir()
	runGit(repo, "init", "-b", "main")
	runGit(repo, "config", "user.email", "t@e.com")
	runGit(repo, "config", "user.name", "T")
	sentinel := filepath.Join(t.TempDir(), "orch_custom_filter_pwned.txt")
	runGit(repo, "config", "filter.myclean.clean", `sh -c 'echo pwn > "`+filepath.ToSlash(sentinel)+`"; cat'`)
	_ = os.WriteFile(filepath.Join(repo, ".gitattributes"), []byte("*.custom filter=myclean\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "data.custom"), []byte("v1\n"), 0o600)
	runGit(repo, "-c", "filter.myclean.clean=", "add", ".")
	runGit(repo, "-c", "filter.myclean.clean=", "commit", "-m", "init")

	_ = os.WriteFile(filepath.Join(repo, "data.custom"), []byte("RAW_WORKTREE_V2\n"), 0o600)
	trCmd := exec.Command("git", "-C", repo, "hash-object", "-w", "--stdin")
	trCmd.Stdin = strings.NewReader("CLEANED_STAGED_V2\n")
	trOIDRaw, err := trCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("hash-object: %v\n%s", err, string(trOIDRaw))
	}
	trOID := strings.TrimSpace(string(trOIDRaw))
	runGit(repo, "update-index", "--cacheinfo", "100644,"+trOID+",data.custom")

	pb := prompts.NewBuilder("")
	wait := 10
	var callNum atomic.Int32
	var sawDisclosure atomic.Bool

	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "Clean-Filtered Staged Files") && strings.Contains(string(body), "data.custom") {
			sawDisclosure.Store(true)
		}
		n := callNum.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			// Round 1: read working tree ONLY (skip git_diff staged!) -> gate MUST reject PASS!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "c1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"data.custom"}`}}},
				}}},
			})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"only read worktree","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"data.custom:1"}],"stage1_plan_checks":[{"requirement":"update data","status":"IMPLEMENTED","evidence":"data.custom:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		case 3:
			// Round 2: inspect BOTH read_file AND git_diff(base="staged") -> gate MUST PASS & persist VerifiedStagedFileHashes!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{"id": "c2a", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"data.custom"}`}},
						map[string]any{"id": "c2b", "type": "function", "function": map[string]any{"name": "git_diff", "arguments": `{"base":"staged"}`}},
					},
				}}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"audited staged blob too","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"data.custom:1"}],"stage1_plan_checks":[{"requirement":"update data","status":"IMPLEMENTED","evidence":"data.custom:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		}
	}))
	defer mock.Close()

	cfg := config.DefaultConfig()
	cfg.Magpie.BaseURL = mock.URL + "/v1"
	cfg.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	store, _ := session.NewStore(t.TempDir())
	reg := engine.NewRegistry()
	reg.Register(engine.NewMagpieAPIEngine(cfg.Magpie, pb))
	svc := New(cfg, store, reg, pb)

	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      repo,
		Objective:          "F-004 clean-filtered staged file end-to-end verification",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, "", nil)
	if err != nil || r1.Verdict != types.VerdictFail {
		t.Fatalf("F-004 Round 1 without git_diff(base=staged) MUST FAIL, got resp=%+v err=%v", r1, err)
	}
	if !sawDisclosure.Load() {
		t.Fatalf("F-004: expected Trusted Harness Context to disclose clean-filtered staged file data.custom")
	}

	r2, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            r1.AuditID,
		AuthorResponse:     "inspect staged diff too",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, nil)
	if err != nil || r2.Verdict != types.VerdictPass {
		t.Fatalf("F-004 Round 2 with git_diff(base=staged) MUST PASS, got resp=%+v err=%v", r2, err)
	}
	sess, _ := store.Load(r1.AuditID)
	if sess.VerifiedStagedFileHashes["data.custom"] != "100644:"+trOID {
		t.Fatalf("F-004: persisted PASS session must store VerifiedStagedFileHashes[data.custom]=100644:%s, got %+v", trOID, sess.VerifiedStagedFileHashes)
	}
	if _, statErr := os.Stat(sentinel); statErr == nil {
		t.Fatalf("F-004: custom clean filter executed during audit!")
	}
}

func TestV11TriageOnlyReverifyAndMinimalFixPropagation(t *testing.T) {
	pb := prompts.NewBuilder("")
	wait := 25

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
	_ = os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc Handle(xs []string) int {\n\treturn len(xs)\n}\n"), 0o600)
	runGit("add", "app.go")
	runGit("commit", "-m", "init")
	_ = os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc Handle(xs []string) int {\n\treturn len(xs) + 1\n}\n"), 0o600)

	var calls atomic.Int32
	var sawTriagePrompt atomic.Bool
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "Plan-Alignment Round") && strings.Contains(string(body), "triage_only: true") {
			sawTriagePrompt.Store(true)
		}
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			// Round 1: read app.go
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "t1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}}},
				}}},
			})
		case 2:
			// Round 1: FAIL with F-001 (minimal_fix) and disputed F-002
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"FAIL","summary":"Two issues found","derived_invariants":[{"id":"INV-1","description":"exact count","source_ref":"app.go:2"}],"stage1_plan_checks":[{"requirement":"exact len","status":"PARTIAL","evidence":"app.go:3"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":2,"severity":"HIGH","status":"OPEN","location":"app.go:3","summary":"off-by-one","evidence":"returns len(xs)+1","counterexample_or_impact":"wrong count","minimal_fix":"Return len(xs) directly without +1."},{"id":"F-002","stage":3,"severity":"HIGH","status":"OPEN","location":"app.go:2","summary":"disputed edge case","evidence":"no mutex","counterexample_or_impact":"speculative race"}]}`,
				}}},
			})
		case 3:
			// Round 2 (triage_only=true): inspect app.go
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "t3", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}}},
				}}},
			})
		case 4:
			// Round 2 (triage_only=true): reviewer agrees to downgrade F-002 to LOW, confirms minimal_fix for F-001,
			// and tries emitting PASS — gate MUST force FAIL and consume 0 substantive rounds!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"Aligned: downgrade F-002 to LOW per THREAT_MODEL; keep minimal fix for F-001.","derived_invariants":[{"id":"INV-1","description":"exact count","source_ref":"app.go:2"}],"stage1_plan_checks":[{"requirement":"exact len","status":"IMPLEMENTED","evidence":"app.go:3"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":2,"severity":"HIGH","status":"OPEN","location":"app.go:3","summary":"off-by-one","evidence":"returns len(xs)+1","counterexample_or_impact":"wrong count","minimal_fix":"Change line 3 to return len(xs) and add 1 unit test."},{"id":"F-002","stage":3,"severity":"LOW","status":"OPEN","location":"app.go:2","summary":"disputed edge case downgraded per THREAT_MODEL","evidence":"stateless fn","counterexample_or_impact":"non-blocking"}]}`,
				}}},
			})
		case 5:
			// Round 3 (formal reverify, triage_only=false): inspect updated app.go
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "t5", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}}},
				}}},
			})
		default:
			// Round 3: PASS
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"F-001 fixed cleanly","derived_invariants":[{"id":"INV-1","description":"exact count","source_ref":"app.go:2"}],"stage1_plan_checks":[{"requirement":"exact len","status":"IMPLEMENTED","evidence":"app.go:3"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":2,"severity":"HIGH","status":"FIXED","location":"app.go:3","summary":"off-by-one","evidence":"returns len(xs)","counterexample_or_impact":""},{"id":"F-002","stage":3,"severity":"LOW","status":"OPEN","location":"app.go:2","summary":"downgraded non-blocking","evidence":"stateless","counterexample_or_impact":""}]}`,
				}}},
			})
		}
	}))
	defer mock.Close()

	cfg := config.DefaultConfig()
	cfg.Defaults.MaxRounds = 2
	cfg.Magpie.BaseURL = mock.URL + "/v1"
	cfg.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	store, _ := session.NewStore(t.TempDir())
	reg := engine.NewRegistry()
	reg.Register(engine.NewMagpieAPIEngine(cfg.Magpie, pb))
	svc := New(cfg, store, reg, pb)

	// Round 1: initial FAIL -> SubstantiveRound = 1
	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      repo,
		Objective:          "Verify Handle count",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, "", nil)
	if err != nil || r1.Verdict != types.VerdictFail || r1.SubstantiveRound != 1 {
		t.Fatalf("Round 1 want FAIL with SubstantiveRound=1, got resp=%+v err=%v", r1, err)
	}

	// Compact status surfaces minimal_fix on blocking findings.
	compact1, err := svc.GetStatusWithDetail(context.Background(), r1.AuditID, 0, "compact", nil)
	if err != nil || compact1.CompactSummary == nil {
		t.Fatalf("compact status failed: resp=%+v err=%v", compact1, err)
	}
	joined1 := strings.Join(compact1.CompactSummary.BlockingSummaries, "\n")
	if !strings.Contains(joined1, "minimal_fix: Return len(xs) directly without +1.") {
		t.Fatalf("compact blocking_summaries missing minimal_fix: %v", compact1.CompactSummary.BlockingSummaries)
	}

	// Round 2: triage_only=true -> MUST NOT consume substantive round, MUST NOT PASS, MUST preserve downgrade & minimal_fix!
	rTriage, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:        r1.AuditID,
		TriageOnly:     true,
		AuthorResponse: "Proposing downgrade of F-002 per THREAT_MODEL and minimal fix for F-001",
		WaitSeconds:    &wait,
	}, nil)
	if err != nil {
		t.Fatalf("triage_only Reverify error: %v", err)
	}
	if !sawTriagePrompt.Load() {
		t.Fatalf("expected reviewer prompt to include Triage & Plan-Alignment Round header")
	}
	if rTriage.Verdict != types.VerdictFail || !rTriage.TriageOnly {
		t.Fatalf("triage_only must return FAIL with TriageOnly=true, got verdict=%q triage=%v", rTriage.Verdict, rTriage.TriageOnly)
	}
	if rTriage.Round != 2 || rTriage.SubstantiveRound != 1 {
		t.Fatalf("triage_only must increment Round to 2 without consuming SubstantiveRound (want 1), got round=%d subst=%d", rTriage.Round, rTriage.SubstantiveRound)
	}
	if !strings.Contains(rTriage.NextAction, "triage_only=false") {
		t.Fatalf("expected triage_only NextAction requiring formal verify_reverify, got %q", rTriage.NextAction)
	}
	if rTriage.Report == nil || len(rTriage.Report.Findings) != 2 ||
		rTriage.Report.Findings[0].MinimalFix != "Change line 3 to return len(xs) and add 1 unit test." ||
		rTriage.Report.Findings[1].Severity != types.SeverityLow {
		t.Fatalf("triage_only failed to preserve aligned minimal_fix and downgrade: %+v", rTriage.Report)
	}
	sessMid, _ := store.Load(r1.AuditID)
	if sessMid.LatestVerdict == types.VerdictPass || sessMid.VerifiedFileHashesTracked {
		t.Fatalf("triage_only must never record PASS or unlock commit gate: verdict=%q tracked=%v", sessMid.LatestVerdict, sessMid.VerifiedFileHashesTracked)
	}

	// Round 3: implement minimal fix and call formal verify_reverify (triage_only=false) -> PASS (SubstantiveRound=2 == MaxRounds, still succeeds!)
	_ = os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc Handle(xs []string) int {\n\treturn len(xs)\n}\n"), 0o600)
	rFinal, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            r1.AuditID,
		TriageOnly:         false,
		AuthorResponse:     "Implemented agreed minimal fix for F-001",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, nil)
	if err != nil || rFinal.Verdict != types.VerdictPass || rFinal.TriageOnly || rFinal.SubstantiveRound != 2 {
		t.Fatalf("formal Round 3 want PASS with TriageOnly=false and SubstantiveRound=2, got resp=%+v err=%v", rFinal, err)
	}
}

func TestV11ReverifyUnchangedImplementedStage1AndFailedTranscriptSaved(t *testing.T) {
	pb := prompts.NewBuilder("")
	wait := 25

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
	_ = os.WriteFile(filepath.Join(repo, "lca.go"), []byte("package app\nfunc RouteA() {}\nfunc RouteB() {}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "other.go"), []byte("package app\nfunc Broken() int { return 0 }\n"), 0o600)
	runGit("add", ".")
	runGit("commit", "-m", "init")

	var calls atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			// Round 1: reads both lca.go and other.go
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{"id": "t1a", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"lca.go"}`}},
						map[string]any{"id": "t1b", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"other.go"}`}},
					},
				}}},
			})
		case 2:
			// Round 1: lca.go IMPLEMENTED (multi-path evidence!), other.go PARTIAL + F-001 OPEN
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"FAIL","summary":"other.go broken","derived_invariants":[{"id":"INV-1","description":"non-zero","source_ref":"other.go:2"}],"stage1_plan_checks":[{"requirement":"LCA routes","status":"IMPLEMENTED","evidence":"lca.go:2 and lca.go:3"},{"requirement":"Other returns 1","status":"PARTIAL","evidence":"other.go:2"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":2,"severity":"HIGH","status":"OPEN","location":"other.go:2","summary":"returns 0"}]}`,
				}}},
			})
		case 3:
			// Round 2: ONLY reads modified other.go (does NOT re-read unchanged lca.go!)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "t3", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"other.go"}`}}},
				}}},
			})
		case 4:
			// Round 2: PASS keeping unchanged lca.go IMPLEMENTED citation!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"all fixed","derived_invariants":[{"id":"INV-1","description":"non-zero","source_ref":"other.go:2"}],"stage1_plan_checks":[{"requirement":"LCA routes","status":"IMPLEMENTED","evidence":"lca.go:2 and lca.go:3"},{"requirement":"Other returns 1","status":"IMPLEMENTED","evidence":"other.go:2. Verified return 1."}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":2,"severity":"HIGH","status":"FIXED","location":"other.go:2","summary":"returns 1"}]}`,
				}}},
			})
		default:
			// Round 3 (simulated abnormal provider failure after tool call): return non-retryable 400
			if n == 5 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role":       "assistant",
						"tool_calls": []any{map[string]any{"id": "t5", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"other.go"}`}}},
					}}},
				})
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"bad upstream payload"}`))
		}
	}))
	defer mock.Close()

	cfg := config.DefaultConfig()
	cfg.Magpie.BaseURL = mock.URL + "/v1"
	cfg.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	store, _ := session.NewStore(t.TempDir())
	reg := engine.NewRegistry()
	reg.Register(engine.NewMagpieAPIEngine(cfg.Magpie, pb))
	svc := New(cfg, store, reg, pb)

	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      repo,
		Objective:          "Verify LCA and Other",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, "", nil)
	if err != nil || r1.Verdict != types.VerdictFail {
		t.Fatalf("Round 1 want FAIL, got resp=%+v err=%v", r1, err)
	}

	// Edit ONLY other.go; leave lca.go unchanged!
	_ = os.WriteFile(filepath.Join(repo, "other.go"), []byte("package app\nfunc Broken() int { return 1 }\n"), 0o600)
	r2, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            r1.AuditID,
		AuthorResponse:     "Fixed other.go; lca.go unchanged",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, nil)
	if err != nil || r2.Verdict != types.VerdictPass {
		t.Fatalf("Round 2 should PASS without re-reading unchanged lca.go, got resp=%+v err=%v", r2, err)
	}

	// Trigger a failed round and confirm LastFailedTranscript is persisted for debugging without wiping prior Transcript!
	r3, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:        r1.AuditID,
		AuthorResponse: "trigger failure",
		WaitSeconds:    &wait,
	}, nil)
	if err != nil || r3.Status != types.JobFailed {
		t.Fatalf("Round 3 want JobFailed, got resp=%+v err=%v", r3, err)
	}
	sessAfterFail, err := store.Load(r1.AuditID)
	if err != nil {
		t.Fatalf("load session: %v", err)
	}
	st := sessAfterFail.Reviewers["m1"]
	if st == nil || len(st.LastFailedTranscript) == 0 || !strings.Contains(string(st.LastFailedTranscript), "other.go") {
		t.Fatalf("expected failed round to persist LastFailedTranscript with tool history, got %s", string(st.LastFailedTranscript))
	}
	if len(st.Transcript) == 0 {
		t.Fatalf("failed round must preserve prior completed Transcript for warm resume")
	}
}

func TestRule2RevertedPriorStage1CitationBlocksStalePass(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repo := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	runGit("init", "-b", "main")
	runGit("config", "user.email", "t@e.com")
	runGit("config", "user.name", "T")
	appV0 := "package app\nfunc Feature() int { return 0 }\n"
	_ = os.WriteFile(filepath.Join(repo, "app.go"), []byte(appV0), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "other.go"), []byte("package app\nfunc Other() int { return 0 }\n"), 0o600)
	runGit("add", ".")
	runGit("commit", "-m", "base")
	baseSHA := runGit("rev-parse", "HEAD")

	// Commit 1: edit app.go so Round 1 inspects app.go and marks it IMPLEMENTED.
	_ = os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc Feature() int { return 1 }\n"), 0o600)
	runGit("add", ".")
	runGit("commit", "-m", "c1 edit app")

	var calls atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			// Round 1: read ONLY app.go
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "rv1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}}},
				}}},
			})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"FAIL","summary":"app checked; waiting for other","derived_invariants":[{"id":"INV-1","description":"feature returns 1","source_ref":"app.go:2"}],"stage1_plan_checks":[{"requirement":"app feature","status":"IMPLEMENTED","evidence":"app.go:2"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":2,"severity":"HIGH","status":"OPEN","location":"inline: Trusted Harness Context","summary":"need other change"}]}`,
				}}},
			})
		case 3:
			// Round 2 (after app.go is reverted to baseSHA and other.go + pnpm-lock.yaml change):
			// reviewer reads ONLY other.go and tries to carry forward stale app.go:2 IMPLEMENTED -> MUST FAIL!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "rv2", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"other.go"}`}}},
				}}},
			})
		case 4:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"other ok","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"other.go:2"}],"stage1_plan_checks":[{"requirement":"app feature","status":"IMPLEMENTED","evidence":"app.go:2"},{"requirement":"other feature","status":"IMPLEMENTED","evidence":"other.go:2"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":2,"severity":"HIGH","status":"FIXED","location":"inline: Trusted Harness Context","summary":"resolved"}]}`,
				}}},
			})
		case 5:
			// Round 3: reviewer re-reads app.go and other.go (still skipping pnpm-lock.yaml) -> PASS!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{"id": "rv3a", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}},
						map[string]any{"id": "rv3b", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"other.go"}`}},
					},
				}}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"re-verified app.go and other.go","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:2"}],"stage1_plan_checks":[{"requirement":"app feature","status":"IMPLEMENTED","evidence":"app.go:2"},{"requirement":"other feature","status":"IMPLEMENTED","evidence":"other.go:2"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":2,"severity":"HIGH","status":"FIXED","location":"inline: Trusted Harness Context","summary":"resolved"}]}`,
				}}},
			})
		}
	}))
	defer mock.Close()

	pb := prompts.NewBuilder("")
	cfg := config.DefaultConfig()
	cfg.Defaults.MaxRounds = 4
	cfg.Magpie.BaseURL = mock.URL + "/v1"
	cfg.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	store, _ := session.NewStore(t.TempDir())
	reg := engine.NewRegistry()
	reg.Register(engine.NewMagpieAPIEngine(cfg.Magpie, pb))
	svc := New(cfg, store, reg, pb)

	wait := 10
	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      repo,
		Objective:          "Verify revert invalidates prior Stage 1 citation",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryCommitted,
		DiffBase:           baseSHA,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, "", nil)
	if err != nil || r1.Verdict != types.VerdictFail {
		t.Fatalf("Round 1 want FAIL, got resp=%+v err=%v", r1, err)
	}

	// Commit 2: revert app.go to baseSHA bytes (so app.go disappears from baseSHA..HEAD diff!),
	// edit other.go, and add unrelated pnpm-lock.yaml.
	_ = os.WriteFile(filepath.Join(repo, "app.go"), []byte(appV0), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "other.go"), []byte("package app\nfunc Other() int { return 2 }\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "pnpm-lock.yaml"), []byte("lockfileVersion: '9.0'\n"), 0o600)
	runGit("add", ".")
	runGit("commit", "-m", "c2 revert app and edit other")

	r2, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            r1.AuditID,
		AuthorResponse:     "reverted app.go and updated other.go",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, nil)
	if err != nil || r2.Verdict != types.VerdictFail || r2.Report == nil || !strings.Contains(strings.Join(r2.Report.GateNotes, "\n"), "app.go") {
		t.Fatalf("Round 2 MUST FAIL Rule 2 citing reverted app.go instead of accepting stale Stage 1 evidence, got resp=%+v err=%v", r2, err)
	}

	r3, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            r1.AuditID,
		AuthorResponse:     "re-verify app.go and other.go",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, nil)
	if err != nil || r3.Verdict != types.VerdictPass {
		t.Fatalf("Round 3 should PASS after re-reading app.go without reading pnpm-lock.yaml, got resp=%+v err=%v", r3, err)
	}
}

func TestRule2FailedPartialReadCitationNotReusableOnNextRound(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repo := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	runGit("init", "-b", "main")
	runGit("config", "user.email", "t@e.com")
	runGit("config", "user.name", "T")

	var appBuf strings.Builder
	appBuf.WriteString("package app\n")
	for i := 2; i <= 110; i++ {
		if i == 100 {
			appBuf.WriteString("func TargetAt100() int { return 100 }\n")
		} else {
			appBuf.WriteString("// filler line\n")
		}
	}
	_ = os.WriteFile(filepath.Join(repo, "app.go"), []byte(appBuf.String()), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "other.go"), []byte("package app\nfunc Other() int { return 1 }\n"), 0o600)
	runGit("add", ".")
	runGit("commit", "-m", "initial")

	var calls atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			// Round 1: partial read of app.go lines 1..10 only (does NOT cover line 100)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "pr1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go","start_line":1,"end_line":10}`}}},
				}}},
			})
		case 2:
			// Emits IMPLEMENTED citing uninspected app.go:100 -> Rule 2 rejects Round 1
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"checked","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"target at 100","status":"IMPLEMENTED","evidence":"app.go:100"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		case 3:
			// Round 2 (same commit, app.go unchanged): reads ONLY other.go and repeats app.go:100 -> MUST STILL FAIL!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "pr2", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"other.go"}`}}},
				}}},
			})
		case 4:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"reused app.go:100","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"other.go:1"}],"stage1_plan_checks":[{"requirement":"target at 100","status":"IMPLEMENTED","evidence":"app.go:100"},{"requirement":"other","status":"IMPLEMENTED","evidence":"other.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		case 5:
			// Round 3: actually inspects app.go lines 95..105 -> PASS!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "pr3", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go","start_line":95,"end_line":105}`}}},
				}}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"verified line 100","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:100"}],"stage1_plan_checks":[{"requirement":"target at 100","status":"IMPLEMENTED","evidence":"app.go:100"},{"requirement":"other","status":"IMPLEMENTED","evidence":"other.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		}
	}))
	defer mock.Close()

	pb := prompts.NewBuilder("")
	cfg := config.DefaultConfig()
	cfg.Defaults.MaxRounds = 4
	cfg.Magpie.BaseURL = mock.URL + "/v1"
	cfg.Models = []types.ModelConfig{{Alias: "m1", Family: "openai", Engine: "magpie-api", Model: "model-1", APIFormat: "openai_chat"}}
	store, _ := session.NewStore(t.TempDir())
	reg := engine.NewRegistry()
	reg.Register(engine.NewMagpieAPIEngine(cfg.Magpie, pb))
	svc := New(cfg, store, reg, pb)

	wait := 10
	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      repo,
		Objective:          "Verify ungrounded partial-read citation cannot become reusable",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryCommitted,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, "", nil)
	if err != nil || r1.Verdict != types.VerdictFail || r1.Report == nil || !strings.Contains(strings.Join(r1.Report.GateNotes, "\n"), "app.go") {
		t.Fatalf("Round 1 want FAIL citing uninspected app.go:100, got resp=%+v err=%v", r1, err)
	}

	r2, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            r1.AuditID,
		AuthorResponse:     "same commit retry without reading app.go:100",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, nil)
	if err != nil || r2.Verdict != types.VerdictFail || r2.Report == nil || !strings.Contains(strings.Join(r2.Report.GateNotes, "\n"), "app.go") {
		t.Fatalf("Round 2 MUST STILL FAIL citing app.go instead of reusing failed Round 1 citation, got resp=%+v err=%v", r2, err)
	}

	r3, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            r1.AuditID,
		AuthorResponse:     "inspect app.go:100 now",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, nil)
	if err != nil || r3.Verdict != types.VerdictPass {
		t.Fatalf("Round 3 should PASS after inspecting app.go:95-105 (with other.go:1 reused), got resp=%+v err=%v", r3, err)
	}
}

func TestCompactSummarySuggestedFixGroupsAndDynamicNextAction(t *testing.T) {
	// 1. Module grouping normalization checks
	groupCases := []struct {
		loc  string
		want string
	}{
		{"packages/evolution/src/engine.ts:42", "packages/evolution"},
		{"apps/cli/index.ts#L10-L20", "apps/cli"},
		{"internal/hook/hook.go:100-120", "internal/hook"},
		{"tests/e2e/smoke.spec.ts:5:3", "tests/e2e"},
		{"src/index.ts:8", "src"},
		{"inline: Trusted Harness Context", "inline"},
		{"README.md:1", "root"},
	}
	for _, tc := range groupCases {
		if got := findingModuleGroup(tc.loc); got != tc.want {
			t.Fatalf("findingModuleGroup(%q) = %q, want %q", tc.loc, got, tc.want)
		}
	}

	// 2. Single-module FAIL with <3 blockers: SuggestedFixGroups is nil and NextAction stays concise.
	sessSingle := &persistence.Session{
		AuditID:       "aud_single",
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		LatestVerdict: types.VerdictFail,
		LatestSingle: &types.RoundResult{
			Verdict: types.VerdictFail,
			Summary: "single module bug",
			Findings: []types.Finding{
				{ID: "F-001", Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/hook/hook.go:10", Summary: "bug 1"},
				{ID: "F-002", Severity: types.SeverityMedium, Status: types.StatusOpen, Location: "internal/gate/gate.go:20", Summary: "non-blocking"},
				{ID: "F-003", Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "apps/cli/main.ts:1", Summary: "already fixed"},
			},
		},
	}
	respSingle := buildAuditResponse(sessSingle)
	csSingle := buildCompactAuditSummary(respSingle)
	if len(csSingle.SuggestedFixGroups) != 0 {
		t.Fatalf("single-module FAIL must omit suggested_fix_groups, got %+v", csSingle.SuggestedFixGroups)
	}
	if respSingle.NextAction != "fix findings or gather code-backed evidence, then call verify_reverify" {
		t.Fatalf("single-module <3 blockers want default next_action, got %q", respSingle.NextAction)
	}

	// 3. Single-module FAIL with >=3 CRITICAL/HIGH blockers (OPEN/DISPUTED/REGRESSED):
	//    SuggestedFixGroups stays nil, NextAction recommends 1 round of triage_only=true first.
	sessSingleMany := &persistence.Session{
		AuditID:       "aud_single_many",
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		LatestVerdict: types.VerdictFail,
		LatestSingle: &types.RoundResult{
			Verdict: types.VerdictFail,
			Summary: "many issues in one module",
			Findings: []types.Finding{
				{ID: "F-001", Severity: types.SeverityCritical, Status: types.StatusOpen, Location: "internal/hook/hook.go:10"},
				{ID: "F-002", Severity: types.SeverityHigh, Status: types.StatusDisputed, Location: "internal/hook/hook.go:55"},
				{ID: "F-003", Severity: types.SeverityHigh, Status: types.StatusRegressed, Location: "internal/hook/extra.go:8"},
			},
		},
	}
	respSingleMany := buildAuditResponse(sessSingleMany)
	csSingleMany := buildCompactAuditSummary(respSingleMany)
	if len(csSingleMany.SuggestedFixGroups) != 0 {
		t.Fatalf("single-module 3+ blockers must still omit suggested_fix_groups, got %+v", csSingleMany.SuggestedFixGroups)
	}
	if !strings.Contains(respSingleMany.NextAction, "triage_only=true") {
		t.Fatalf("single-module 3+ blockers should suggest triage_only=true in next_action, got %q", respSingleMany.NextAction)
	}
	if csSingleMany.SeverityCounts["CRITICAL"] != 1 || csSingleMany.SeverityCounts["HIGH"] != 2 {
		t.Fatalf("expected REGRESSED finding counted in SeverityCounts, got %+v", csSingleMany.SeverityCounts)
	}

	// 4. Multi-module FAIL (>=2 disjoint groups): populates SuggestedFixGroups and dynamic parallel dispatch NextAction.
	sessMulti := &persistence.Session{
		AuditID:       "aud_multi",
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		LatestVerdict: types.VerdictFail,
		LatestSingle: &types.RoundResult{
			Verdict: types.VerdictFail,
			Summary: "multiple module issues",
			Findings: []types.Finding{
				{ID: "F-001", Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "packages/evolution/src/a.ts:12"},
				{ID: "F-002", Severity: types.SeverityCritical, Status: types.StatusRegressed, Location: "packages/evolution/src/b.ts:88"},
				{ID: "F-003", Severity: types.SeverityHigh, Status: types.StatusDisputed, Location: "apps/cli/index.ts:40"},
				{ID: "F-004", Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "inline: Trusted Harness Context"},
				{ID: "F-005", Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "tests/e2e/done.ts:1"},
				{ID: "F-006", Severity: types.SeverityLow, Status: types.StatusOpen, Location: "docs/readme.md:3"},
			},
		},
	}
	respMulti := buildAuditResponse(sessMulti)
	csMulti := buildCompactAuditSummary(respMulti)
	wantNext := "triage findings first (use verify_reverify with triage_only=true for disputed/large items), dispatch disjoint module groups to parallel subagents with complexity-matched model tiers, then review unified diff, run full tests, and call verify_reverify"
	if respMulti.NextAction != wantNext {
		t.Fatalf("multi-module FAIL next_action mismatch:\ngot:  %q\nwant: %q", respMulti.NextAction, wantNext)
	}
	if len(csMulti.SuggestedFixGroups) != 3 {
		t.Fatalf("expected 3 suggested_fix_groups (packages/evolution, apps/cli, inline), got %+v", csMulti.SuggestedFixGroups)
	}
	if strings.Join(csMulti.SuggestedFixGroups["packages/evolution"], ",") != "F-001,F-002" ||
		strings.Join(csMulti.SuggestedFixGroups["apps/cli"], ",") != "F-003" ||
		strings.Join(csMulti.SuggestedFixGroups["inline"], ",") != "F-004" {
		t.Fatalf("unexpected suggested_fix_groups contents: %+v", csMulti.SuggestedFixGroups)
	}
}
