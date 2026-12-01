package orchestrator

import (
	"context"
	"sync"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/gate"
	"crossverify/internal/prompts"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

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
	store, _ := session.NewStore(t.TempDir())
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			time.Sleep(200 * time.Millisecond)
			res := &types.RoundResult{Verdict: types.VerdictPass, Summary: "ok"}
			return engine.RoundOutcome{
				Eval:      gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true},
				UsedModel: req.Target,
			}, nil
		},
	})
	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))

	resp, err := svc.StartAudit(context.Background(), types.StartAuditRequest{
		WorkspacePath: t.TempDir(),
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
	store, _ := session.NewStore(t.TempDir())
	fe := &fakeEngine{}
	fe.handler = func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
		if req.Target.Alias == "claude-opus" {
			res := &types.RoundResult{Verdict: types.VerdictPass, Summary: "claude pass"}
			return engine.RoundOutcome{Eval: gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true}, UsedModel: req.Target}, nil
		}
		// codex-gpt fails round 1, passes round 2
		if req.SubstantiveRound == 1 {
			res := &types.RoundResult{
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "a.go:1"}},
			}
			return engine.RoundOutcome{Eval: gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true}, UsedModel: req.Target}, nil
		}
		res := &types.RoundResult{
			Verdict: types.VerdictPass,
			Findings: []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "a.go:1"}},
		}
		return engine.RoundOutcome{Eval: gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true}, UsedModel: req.Target}, nil
	}
	reg := engine.NewRegistry()
	reg.Register(fe)
	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))

	ws := t.TempDir()
	r1, err := svc.StartAudit(context.Background(), types.StartAuditRequest{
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
	r2, err := svc.Reverify(context.Background(), types.ReverifyRequest{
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
	a1, err := svc2.StartAudit(context.Background(), types.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Check auth 2",
		CallerFamily:  "google",
		ReviewerCount: 2,
		WaitSeconds:   intPtr(5),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit 2: %v", err)
	}
	_, err = svc2.Reverify(context.Background(), types.ReverifyRequest{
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
	store, _ := session.NewStore(t.TempDir())
	block := make(chan struct{})
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if req.SubstantiveRound == 1 {
				<-block
			}
			res := &types.RoundResult{Verdict: types.VerdictFail}
			if req.SubstantiveRound > 1 {
				res.Verdict = types.VerdictPass
			}
			return engine.RoundOutcome{Eval: gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true}, UsedModel: req.Target}, nil
		},
	})
	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	r1, err := svc.StartAudit(context.Background(), types.StartAuditRequest{
		WorkspacePath: t.TempDir(),
		Objective:     "Check",
		CallerFamily:  "google",
		WaitSeconds:   intPtr(0),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}

	// Reverify while still running must error.
	if _, err := svc.Reverify(context.Background(), types.ReverifyRequest{AuditID: r1.AuditID, AuthorResponse: "hi"}, nil); err == nil {
		t.Fatalf("expected conflict error when reverifying a running audit")
	}

	close(block)
	done1, err := svc.GetStatus(context.Background(), r1.AuditID, 5, nil)
	if err != nil || done1.Status != types.JobCompleted {
		t.Fatalf("expected Round 1 completed, got %+v err=%v", done1, err)
	}

	// Simulate MCP server restart (brand new Service over same store) -> Round 2 works!
	svcRestarted := New(testConfig(), store, reg, prompts.NewBuilder(""))
	r2, err := svcRestarted.Reverify(context.Background(), types.ReverifyRequest{
		AuditID:        r1.AuditID,
		AuthorResponse: "fixed after restart",
		WaitSeconds:    intPtr(5),
	}, nil)
	if err != nil || r2.Verdict != types.VerdictPass {
		t.Fatalf("Reverify after restart failed: %+v err=%v", r2, err)
	}
}

func TestCancelStopsInFlightEngineCleanly(t *testing.T) {
	store, _ := session.NewStore(t.TempDir())
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			<-ctx.Done()
			return engine.RoundOutcome{}, ctx.Err()
		},
	})
	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	r1, err := svc.StartAudit(context.Background(), types.StartAuditRequest{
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
	store, _ := session.NewStore(t.TempDir())
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if len(req.HostCommandOutputs) == 0 {
				res := &types.RoundResult{
					Verdict:            types.VerdictNeedsHostEvidence,
					Stage2CodeAndTests: types.Stage2Result{RequestedHostCommands: []string{"go test ./..."}},
				}
				return engine.RoundOutcome{Eval: gate.EvalOutput{Result: res, ConsumesSubstantiveRound: false}, UsedModel: req.Target}, nil
			}
			res := &types.RoundResult{Verdict: types.VerdictPass}
			return engine.RoundOutcome{Eval: gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true}, UsedModel: req.Target}, nil
		},
	})
	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	r1, err := svc.StartAudit(context.Background(), types.StartAuditRequest{
		WorkspacePath: t.TempDir(),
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
	r2, err := svc.Reverify(context.Background(), types.ReverifyRequest{
		AuditID:            r1.AuditID,
		AuthorResponse:     "ran tests",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0, Output: "ok"}},
		WaitSeconds:        intPtr(5),
	}, nil)
	if err != nil || r2.Verdict != types.VerdictPass || r2.SubstantiveRound != 1 {
		t.Fatalf("expected PASS with SubstantiveRound=1, got %+v err=%v", r2, err)
	}
}
