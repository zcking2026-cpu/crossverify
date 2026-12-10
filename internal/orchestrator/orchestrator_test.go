package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/prompts"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func fakeValidatedOutcome(
	req engine.RoundRequest,
	res *types.RoundResult,
	ev []types.FileEvidence,
	execCmds []types.ExecutedCommandResult,
	stagedPaths []string,
	stagedDigests []types.StagedEvidenceDigest,
) (engine.RoundOutcome, error) {
	if res == nil {
		res = &types.RoundResult{Verdict: types.VerdictPass}
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return engine.RoundOutcome{}, err
	}
	var vr engine.TurnValidationResult
	if req.Validator != nil {
		vr = req.Validator(engine.TurnValidationInput{
			AuditID:          req.AuditID,
			AttemptID:        req.AttemptID,
			Round:            req.Round,
			ReviewerAlias:    req.ReviewerAlias,
			CandidateIndex:   0,
			Turn:             1,
			MaxTurns:         req.MaxTurns,
			RawAssistantText: string(raw),
			Evidence:         ev,
			StagedPaths:      stagedPaths,
			StagedDigests:    stagedDigests,
			ExecutedCmds:     execCmds,
		})
		if vr.FatalErr != nil {
			return engine.RoundOutcome{}, vr.FatalErr
		}
		if !vr.Accepted {
			return engine.RoundOutcome{}, fmt.Errorf("validator rejected test turn (allowRule1=%v): %s", vr.AllowRule1ReadTools, vr.RetryPrompt)
		}
	}
	return engine.RoundOutcome{
		WinningCandidateIndex:  0,
		FinalTurn:              1,
		RawAssistantText:       string(raw),
		UsedModel:              req.Target,
		TurnsUsed:              1,
		InspectedEvidence:      ev,
		InspectedStagedPaths:   stagedPaths,
		InspectedStagedDigests: stagedDigests,
		CitedWorkspacePaths:    vr.CitedWorkspacePaths,
		ExecutedCmds:           execCmds,
	}, nil
}

func testPassCmds() []types.ExecutedCommandResult {
	return []types.ExecutedCommandResult{{
		CommandID: "test",
		Command:   []string{"go", "test", "./..."},
		Status:    "executed",
		ExitCode:  0,
	}}
}

func testPassInvariants() []types.DerivedInvariant {
	return []types.DerivedInvariant{{ID: "INV-1", Description: "verified invariant", SourceRef: "inline:inv"}}
}

func testPassResult(summary string) *types.RoundResult {
	return &types.RoundResult{
		Verdict:            types.VerdictPass,
		Summary:            summary,
		DerivedInvariants:  testPassInvariants(),
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "verified requirement", Status: "IMPLEMENTED", Evidence: "inline:stage1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
	}
}

func testFileEvidence(t testing.TB, ws, relPath string, startLine, endLine int) types.FileEvidence {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(ws, filepath.FromSlash(relPath)))
	if err != nil {
		t.Fatalf("read %s: %v", relPath, err)
	}
	return types.FileEvidence{
		Path:          relPath,
		StartLine:     startLine,
		EndLine:       endLine,
		Source:        "read_file",
		ContentSHA256: types.SHA256Hex(raw),
	}
}

type fakeEngine struct {
	mu      sync.Mutex
	calls   map[string]int
	handler func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error)
}

func (f *fakeEngine) Kind() string { return "magpie-api" }
func (f *fakeEngine) Health(ctx context.Context) engine.EngineHealth {
	return engine.EngineHealth{Reachable: true, AvailableModels: []string{"claude/claude-opus-4-6", "codex/gpt-5.4"}}
}
func (f *fakeEngine) RunRound(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
	f.mu.Lock()
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	f.calls[req.Target.Alias]++
	f.mu.Unlock()
	return f.handler(ctx, req, onProgress)
}
func (f *fakeEngine) CallCount(alias string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[alias]
}

func testConfig() *config.Config {
	cfg := config.DefaultConfig()
	cfg.Models = []types.ModelConfig{
		{Alias: "claude-opus", Family: "anthropic", Engine: "magpie-api", Model: "claude/claude-opus-4-6", APIFormat: "openai_chat"},
		{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4", APIFormat: "openai_chat"},
		{Alias: "agy-gemini", Family: "google", Engine: "magpie-api", Model: "antigravity/gemini-2.5-pro", APIFormat: "openai_chat"},
	}
	return cfg
}

func intPtr(v int) *int { return &v }

func TestHybridSyncWaitReturnsRunningThenCompletedOnPoll(t *testing.T) {
	t.Parallel()
	store, _ := session.NewStore(t.TempDir())
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			time.Sleep(200 * time.Millisecond)
			return fakeValidatedOutcome(req, testPassResult("ok"), []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 1)}, testPassCmds(), nil, nil)
		},
	})
	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))

	resp, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Verify feature",
		CallerFamily:  "google",
		WaitSeconds:   intPtr(0),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}
	if resp.Status != types.JobRunning || resp.AuditID == "" {
		t.Fatalf("expected immediate running response, got %+v", resp)
	}

	done, err := svc.GetStatus(context.Background(), resp.AuditID, 5, nil)
	if err != nil {
		t.Fatalf("GetStatus: %v", err)
	}
	if done.Status != types.JobCompleted || done.Verdict != types.VerdictPass {
		t.Fatalf("expected completed PASS, got %+v", done)
	}
}

func TestMultiModelConcurrentExecutionAndFailingOnlyReverify(t *testing.T) {
	t.Parallel()
	store, _ := session.NewStore(t.TempDir())
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "a.go"), []byte("package app\n"), 0o600); err != nil {
		t.Fatalf("write a.go: %v", err)
	}
	fe := &fakeEngine{}
	fe.handler = func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
		if req.Target.Alias == "claude-opus" {
			return fakeValidatedOutcome(req, testPassResult("claude pass"), []types.FileEvidence{testFileEvidence(t, ws, "a.go", 1, 1)}, testPassCmds(), nil, nil)
		}
		// codex-gpt fails round 1, passes round 2
		if req.Round == 1 {
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "a.go:1"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings:           []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "a.go:1"}},
			}
			return fakeValidatedOutcome(req, res, []types.FileEvidence{testFileEvidence(t, ws, "a.go", 1, 1)}, testPassCmds(), nil, nil)
		}
		res := &types.RoundResult{
			Verdict:            types.VerdictPass,
			DerivedInvariants:  testPassInvariants(),
			Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "a.go:1"}},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			Findings:           []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "a.go:1"}},
		}
		return fakeValidatedOutcome(req, res, []types.FileEvidence{testFileEvidence(t, ws, "a.go", 1, 1)}, testPassCmds(), nil, nil)
	}
	reg := engine.NewRegistry()
	reg.Register(fe)
	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))

	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Check auth",
		CallerFamily:  "google",
		ReviewerCount: 2,
		WaitSeconds:   intPtr(5),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}
	if r1.Verdict != types.VerdictFail || r1.MultiModelReport == nil {
		t.Fatalf("expected multi-model FAIL, got %+v", r1)
	}
	if fe.CallCount("claude-opus") != 1 || fe.CallCount("codex-gpt") != 1 {
		t.Fatalf("expected both called once, got claude=%d codex=%d", fe.CallCount("claude-opus"), fe.CallCount("codex-gpt"))
	}

	// Default failing_only: only codex-gpt re-runs!
	r2, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:        r1.AuditID,
		AuthorResponse: "fixed a.go:1",
		WaitSeconds:    intPtr(5),
	}, nil)
	if err != nil {
		t.Fatalf("Reverify failing_only: %v", err)
	}
	if r2.Verdict != types.VerdictPass {
		t.Fatalf("expected PASS after codex-gpt fixed, got %+v", r2)
	}
	if fe.CallCount("claude-opus") != 1 || fe.CallCount("codex-gpt") != 2 {
		t.Fatalf("failing_only should NOT re-run claude-opus: claude=%d codex=%d", fe.CallCount("claude-opus"), fe.CallCount("codex-gpt"))
	}

	// Explicit reverify_scope="all" runs both models on Round 2.
	fe2 := &fakeEngine{handler: fe.handler}
	reg2 := engine.NewRegistry()
	reg2.Register(fe2)
	svc2 := New(testConfig(), store, reg2, prompts.NewBuilder(""))
	a1, err := svc2.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Check auth 2",
		CallerFamily:  "google",
		ReviewerCount: 2,
		WaitSeconds:   intPtr(5),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit 2: %v", err)
	}
	_, err = svc2.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:        a1.AuditID,
		AuthorResponse: "fixed",
		ReverifyScope:  types.ScopeAll,
		WaitSeconds:    intPtr(5),
	}, nil)
	if err != nil {
		t.Fatalf("Reverify all: %v", err)
	}
	if fe2.CallCount("claude-opus") != 2 || fe2.CallCount("codex-gpt") != 2 {
		t.Fatalf("scope=all should re-run both: claude=%d codex=%d", fe2.CallCount("claude-opus"), fe2.CallCount("codex-gpt"))
	}
}

func TestReverifyRejectsRunningAuditAndHandlesRestart(t *testing.T) {
	t.Parallel()
	store, _ := session.NewStore(t.TempDir())
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	block := make(chan struct{})
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if req.Round == 1 {
				<-block
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					DerivedInvariants:  testPassInvariants(),
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				}
				return fakeValidatedOutcome(req, res, nil, nil, nil, nil)
			}
			return fakeValidatedOutcome(req, testPassResult("ok"), []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 1)}, testPassCmds(), nil, nil)
		},
	})
	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Check",
		CallerFamily:  "google",
		WaitSeconds:   intPtr(0),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}

	// Reverify while still running must error.
	if _, err := svc.Reverify(context.Background(), transport.ReverifyRequest{AuditID: r1.AuditID, AuthorResponse: "hi"}, nil); err == nil {
		t.Fatalf("expected conflict error when reverifying a running audit")
	}

	close(block)
	done1, err := svc.GetStatus(context.Background(), r1.AuditID, 5, nil)
	if err != nil || done1.Status != types.JobCompleted {
		t.Fatalf("expected Round 1 completed, got %+v err=%v", done1, err)
	}

	// Simulate MCP server restart (brand new Service over same store) -> Round 2 works!
	svcRestarted := New(testConfig(), store, reg, prompts.NewBuilder(""))
	r2, err := svcRestarted.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:        r1.AuditID,
		AuthorResponse: "fixed after restart",
		WaitSeconds:    intPtr(5),
	}, nil)
	if err != nil || r2.Verdict != types.VerdictPass {
		t.Fatalf("Reverify after restart failed: %+v err=%v", r2, err)
	}
}

func TestCancelStopsInFlightEngineCleanly(t *testing.T) {
	t.Parallel()
	store, _ := session.NewStore(t.TempDir())
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			<-ctx.Done()
			return engine.RoundOutcome{}, ctx.Err()
		},
	})
	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: t.TempDir(),
		Objective:     "Slow job",
		CallerFamily:  "google",
		WaitSeconds:   intPtr(0),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}

	canc, err := svc.Cancel(r1.AuditID)
	if err != nil || canc.Status != types.JobCancelled {
		t.Fatalf("Cancel failed: %+v err=%v", canc, err)
	}
	time.Sleep(50 * time.Millisecond)
	st, err := svc.GetStatus(context.Background(), r1.AuditID, 1, nil)
	if err != nil || st.Status != types.JobCancelled {
		t.Fatalf("expected cancelled after GetStatus, got %+v err=%v", st, err)
	}
}

func TestNeedsHostEvidenceDoesNotConsumeMaxRounds(t *testing.T) {
	t.Parallel()
	store, _ := session.NewStore(t.TempDir())
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 1)}
			if !strings.Contains(req.UserPrompt, "host_command_outputs") {
				res := &types.RoundResult{
					Verdict:            types.VerdictNeedsHostEvidence,
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID", RequestedHostCommands: []string{"go test ./..."}},
				}
				return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
			}
			return fakeValidatedOutcome(req, testPassResult("ok"), ev, nil, nil, nil)
		},
	})
	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Feature",
		CallerFamily:  "google",
		WaitSeconds:   intPtr(5),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}
	if r1.Verdict != types.VerdictNeedsHostEvidence || r1.SubstantiveRound != 0 {
		t.Fatalf("expected NEEDS_HOST_EVIDENCE with SubstantiveRound=0, got %+v", r1)
	}
	r2, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            r1.AuditID,
		AuthorResponse:     "ran tests",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0, Output: "ok"}},
		WaitSeconds:        intPtr(5),
	}, nil)
	if err != nil || r2.Verdict != types.VerdictPass || r2.SubstantiveRound != 1 {
		t.Fatalf("expected PASS with SubstantiveRound=1, got %+v err=%v", r2, err)
	}
}

func TestConcurrentReverifyRejectsSecondCallAtomically(t *testing.T) {
	t.Parallel()
	store, _ := session.NewStore(t.TempDir())
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if req.Round > 1 {
				started <- struct{}{}
				<-release
				return fakeValidatedOutcome(req, testPassResult("ok"), nil, testPassCmds(), nil, nil)
			}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				DerivedInvariants:  testPassInvariants(),
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			}
			return fakeValidatedOutcome(req, res, nil, nil, nil, nil)
		},
	})
	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: t.TempDir(),
		Objective:     "Race check",
		CallerFamily:  "google",
		WaitSeconds:   intPtr(5),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, errs[idx] = svc.Reverify(context.Background(), transport.ReverifyRequest{
				AuditID:        r1.AuditID,
				AuthorResponse: "fix",
				WaitSeconds:    intPtr(0),
			}, nil)
		}(i)
	}
	wg.Wait()
	close(release)

	okCount, errCount := 0, 0
	for _, e := range errs {
		if e == nil {
			okCount++
		} else {
			errCount++
		}
	}
	if okCount != 1 || errCount != 1 {
		t.Fatalf("expected exactly 1 Reverify accepted and 1 rejected atomically, got ok=%d err=%d (%v)", okCount, errCount, errs)
	}
	_, _ = svc.GetStatus(context.Background(), r1.AuditID, 5, nil)
}

func TestColdStartPreservesOriginalScopeAndInterruptedInlineHash(t *testing.T) {
	t.Parallel()
	store, _ := session.NewStore(t.TempDir())
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "docs"), 0o755); err != nil {
		t.Fatalf("mkdir docs: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "docs", "plan.md"), []byte("# Plan\n"), 0o600); err != nil {
		t.Fatalf("write plan.md: %v", err)
	}
	var capturedPrompts []string
	var mu sync.Mutex
	failRound2 := true

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			mu.Lock()
			capturedPrompts = append(capturedPrompts, req.UserPrompt)
			shouldFail := failRound2 && req.Round == 2
			mu.Unlock()
			if shouldFail {
				return engine.RoundOutcome{}, context.DeadlineExceeded
			}
			if req.Round == 1 {
				res := &types.RoundResult{
					Verdict:           types.VerdictFail,
					DerivedInvariants: testPassInvariants(),
					Findings: []types.Finding{
						{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "inline:sec-1"},
					},
				}
				return fakeValidatedOutcome(req, res, nil, nil, nil, nil)
			}
			// Verify changed=true in UserPrompt relative to last completed round even after retrying an interrupted/failed Round 2!
			if !strings.Contains(req.UserPrompt, "changed=true") {
				t.Errorf("expected changed=true in prompt relative to last completed round:\n%s", req.UserPrompt)
			}
			res := &types.RoundResult{
				Verdict:           types.VerdictPass,
				DerivedInvariants: testPassInvariants(),
				Stage1PlanChecks:  []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "docs/plan.md:1"}},
				Findings: []types.Finding{
					{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "inline:sec-1"},
				},
			}
			return fakeValidatedOutcome(req, res, []types.FileEvidence{testFileEvidence(t, ws, "docs/plan.md", 1, 1)}, nil, nil, nil)
		},
	})
	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "UNIQUE_OBJECTIVE_XYZ",
		AuditType:     types.AuditDesignOrPlan,
		PlanPath:      "docs/plan.md",
		ArtifactText:  "# Draft v1",
		CallerFamily:  "google",
		WaitSeconds:   intPtr(5),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}

	// Attempt 1 of Round 2 fails mid-round with revised Draft v2.
	r2Fail, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:        r1.AuditID,
		AuthorResponse: "updated draft",
		ArtifactText:   "# Draft v2",
		ColdStart:      true,
		WaitSeconds:    intPtr(5),
	}, nil)
	if err != nil {
		t.Fatalf("Reverify fail attempt: %v", err)
	}
	if r2Fail.Status != types.JobFailed || r2Fail.Round != 1 {
		t.Fatalf("failed Round 2 should NOT inflate Round counter and should report failed: %+v", r2Fail)
	}

	// Retry Round 2 with the same Draft v2 -> must STILL see Changed=true against completed Draft v1 AND include UNIQUE_OBJECTIVE_XYZ!
	mu.Lock()
	failRound2 = false
	mu.Unlock()
	r2OK, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:        r1.AuditID,
		AuthorResponse: "retrying updated draft",
		ArtifactText:   "# Draft v2",
		ColdStart:      true,
		WaitSeconds:    intPtr(5),
	}, nil)
	if err != nil || r2OK.Verdict != types.VerdictPass {
		t.Fatalf("Reverify retry failed: %+v err=%v", r2OK, err)
	}
	mu.Lock()
	lastPrompt := capturedPrompts[len(capturedPrompts)-1]
	mu.Unlock()
	if !strings.Contains(lastPrompt, "UNIQUE_OBJECTIVE_XYZ") || !strings.Contains(lastPrompt, "docs/plan.md") {
		t.Fatalf("cold_start Reverify prompt missing original scope (objective/plan_path):\n%s", lastPrompt)
	}
}
