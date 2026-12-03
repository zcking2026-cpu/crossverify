package orchestrator

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"crossverify/internal/engine"
	"crossverify/internal/gate"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func TestStress100ConcurrentDistinctAudits(t *testing.T) {
	const totalAudits = 100
	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	workspaces := make([]string, totalAudits)
	for i := 0; i < totalAudits; i++ {
		ws := t.TempDir()
		if i%4 == 0 {
			initTestGitWorkspace(t, ws, map[string]string{"app.go": fmt.Sprintf("package app\nfunc ID%d() int { return %d }\n", i, i)})
		} else {
			if err := os.WriteFile(filepath.Join(ws, "spec.md"), []byte(fmt.Sprintf("# Spec %d\n", i)), 0o600); err != nil {
				t.Fatalf("write spec.md: %v", err)
			}
		}
		workspaces[i] = ws
	}

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if req.SubstantiveRound == 1 {
				loc := "spec.md:1"
				if req.AuditType == types.AuditCodeDelivery {
					loc = "app.go:1"
				}
				res := &types.RoundResult{
					Verdict:  types.VerdictFail,
					Summary:  "round 1 fail",
					Findings: []types.Finding{{ID: "F-001", Stage: 1, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: loc}},
				}
				return engine.RoundOutcome{
					Eval:      gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
					UsedModel: req.Target,
				}, nil
			}
			res := &types.RoundResult{
				Verdict:            types.VerdictPass,
				Summary:            "round 2 pass",
				DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "spec.md:1"}},
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "spec.md:1"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings:           []types.Finding{{ID: "F-001", Stage: 1, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "spec.md:1"}},
			}
			return engine.RoundOutcome{
				Eval:      gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
				UsedModel: req.Target,
			}, nil
		},
	})

	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))

	var wg sync.WaitGroup
	errCh := make(chan error, totalAudits)
	startGate := make(chan struct{})
	for i := 0; i < totalAudits; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startGate
			req := transport.StartAuditRequest{
				WorkspacePath: workspaces[idx],
				Objective:     fmt.Sprintf("stress audit %d", idx),
				CallerFamily:  "google",
				WaitSeconds:   intPtr(20),
			}
			if idx%4 == 0 {
				req.AuditType = types.AuditCodeDelivery
				req.DeliveryMode = types.DeliveryPreCommit
				req.HostCommandOutputs = []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}}
			} else {
				req.AuditType = types.AuditDesignOrPlan
				req.ArtifactPaths = []string{"spec.md"}
			}
			r1, err := svc.StartAudit(context.Background(), req, "", nil)
			if err != nil {
				errCh <- fmt.Errorf("audit %d StartAudit: %w", idx, err)
				return
			}
			if r1.Status != types.JobCompleted || r1.Verdict != types.VerdictFail {
				errCh <- fmt.Errorf("audit %d round 1 = %s/%s, want completed/FAIL", idx, r1.Status, r1.Verdict)
				return
			}

			r2, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
				AuditID:            r1.AuditID,
				AuthorResponse:     "fixed F-001",
				HostCommandOutputs: req.HostCommandOutputs,
				WaitSeconds:        intPtr(20),
			}, nil)
			if err != nil {
				errCh <- fmt.Errorf("audit %d Reverify: %w", idx, err)
				return
			}
			if r2.Status != types.JobCompleted || r2.Verdict != types.VerdictPass {
				errCh <- fmt.Errorf("audit %d round 2 = %s/%s err=%q, want completed/PASS", idx, r2.Status, r2.Verdict, r2.Error)
				return
			}
		}(i)
	}
	close(startGate)
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if svc.jobs.ActiveCount() == 0 && svc.locks.Len() == 0 && store.ActiveLockCount() == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := svc.jobs.ActiveCount(); got != 0 {
		t.Fatalf("svc.jobs.ActiveCount() = %d after 100 concurrent audits, want 0", got)
	}
	if got := svc.locks.Len(); got != 0 {
		t.Fatalf("svc.locks.Len() = %d after 100 concurrent audits, want 0", got)
	}
	if got := store.ActiveLockCount(); got != 0 {
		t.Fatalf("store.ActiveLockCount() = %d after 100 concurrent audits, want 0", got)
	}
}

func TestStress16WayConcurrentSameAuditReverifyStorm(t *testing.T) {
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "spec.md"), []byte("# Spec\n"), 0o600); err != nil {
		t.Fatalf("write spec.md: %v", err)
	}
	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if req.SubstantiveRound == 1 {
				res := &types.RoundResult{
					Verdict:  types.VerdictFail,
					Findings: []types.Finding{{ID: "F-001", Stage: 1, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "spec.md:1"}},
				}
				return engine.RoundOutcome{Eval: gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion}, UsedModel: req.Target}, nil
			}
			// Hold round 2 briefly so all 16 storm goroutines overlap in Reverify.
			time.Sleep(40 * time.Millisecond)
			res := &types.RoundResult{
				Verdict:  types.VerdictPass,
				Findings: []types.Finding{{ID: "F-001", Stage: 1, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "spec.md:1"}},
			}
			return engine.RoundOutcome{Eval: gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion}, UsedModel: req.Target}, nil
		},
	})
	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))

	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "16-way storm",
		AuditType:     types.AuditDesignOrPlan,
		ArtifactPaths: []string{"spec.md"},
		CallerFamily:  "google",
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || r1.Verdict != types.VerdictFail {
		t.Fatalf("StartAudit: resp=%+v err=%v", r1, err)
	}

	const storm = 16
	type outcome struct {
		resp *transport.AuditResponse
		err  error
	}
	results := make([]outcome, storm)
	startGate := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < storm; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startGate
			resp, rerr := svc.Reverify(context.Background(), transport.ReverifyRequest{
				AuditID:        r1.AuditID,
				AuthorResponse: fmt.Sprintf("storm-%d", idx),
				WaitSeconds:    intPtr(10),
			}, nil)
			results[idx] = outcome{resp: resp, err: rerr}
		}(i)
	}
	close(startGate)
	wg.Wait()

	winners := 0
	rejected := 0
	for i, res := range results {
		if res.err == nil {
			if res.resp == nil || res.resp.Status != types.JobCompleted || res.resp.Verdict != types.VerdictPass {
				t.Fatalf("winner[%d] unexpected resp: %+v", i, res.resp)
			}
			winners++
		} else {
			if !strings.Contains(res.err.Error(), "currently running") {
				t.Fatalf("loser[%d] unexpected error: %v", i, res.err)
			}
			rejected++
		}
	}
	if winners != 1 || rejected != storm-1 {
		t.Fatalf("16-way storm winners=%d rejected=%d, want 1/%d", winners, rejected, storm-1)
	}

	disk, err := store.Load(r1.AuditID)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if disk.TotalRounds != 2 || disk.SubstantiveRound != 2 || len(disk.History) != 2 || len(disk.AttemptLog) != 2 || disk.ActiveAttempt != nil {
		t.Fatalf("session corrupted after 16-way storm: rounds=%d/%d hist=%d attempts=%d active=%+v",
			disk.TotalRounds, disk.SubstantiveRound, len(disk.History), len(disk.AttemptLog), disk.ActiveAttempt)
	}
	if svc.jobs.ActiveCount() != 0 || svc.locks.Len() != 0 || store.ActiveLockCount() != 0 {
		t.Fatalf("leaked state after storm: active=%d locks=%d store=%d", svc.jobs.ActiveCount(), svc.locks.Len(), store.ActiveLockCount())
	}
}

func TestStressConcurrentCancelGetStatusWaitAndReverify(t *testing.T) {
	const numAudits = 8
	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if onProgress != nil {
				onProgress(types.ProgressSnapshot{
					AuditID:   req.AuditID,
					Status:    types.JobRunning,
					Round:     req.SubstantiveRound,
					Activity:  "reviewing",
					UpdatedAt: time.Now().UTC(),
				})
			}
			select {
			case <-ctx.Done():
				return engine.RoundOutcome{}, ctx.Err()
			case <-time.After(35 * time.Millisecond):
			}
			res := &types.RoundResult{
				Verdict:  types.VerdictFail,
				Summary:  "needs fix",
				Findings: []types.Finding{{ID: "F-001", Stage: 1, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "spec.md:1"}},
			}
			return engine.RoundOutcome{
				Eval:      gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
				UsedModel: req.Target,
			}, nil
		},
	})
	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	svc.setCancelWaitTimeout(25 * time.Millisecond)

	auditIDs := make([]string, numAudits)
	for i := 0; i < numAudits; i++ {
		ws := t.TempDir()
		if err := os.WriteFile(filepath.Join(ws, "spec.md"), []byte("# Spec\n"), 0o600); err != nil {
			t.Fatalf("write spec.md: %v", err)
		}
		r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     fmt.Sprintf("interleave-%d", i),
			AuditType:     types.AuditDesignOrPlan,
			ArtifactPaths: []string{"spec.md"},
			CallerFamily:  "google",
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if err != nil {
			t.Fatalf("StartAudit(%d): %v", i, err)
		}
		auditIDs[i] = r1.AuditID
	}

	var wg sync.WaitGroup
	for _, aid := range auditIDs {
		auditID := aid
		// 2 Reverify callers, 2 GetStatus(wait=1) callers, 2 Cancel callers interleaving per audit.
		for j := 0; j < 2; j++ {
			wg.Add(3)
			go func() {
				defer wg.Done()
				_, _ = svc.Reverify(context.Background(), transport.ReverifyRequest{
					AuditID:        auditID,
					AuthorResponse: "concurrent reverify",
					WaitSeconds:    intPtr(1),
				}, nil)
			}()
			go func() {
				defer wg.Done()
				_, _ = svc.GetStatus(context.Background(), auditID, 1, func(types.ProgressSnapshot) {})
			}()
			go func() {
				defer wg.Done()
				time.Sleep(10 * time.Millisecond)
				_, _ = svc.Cancel(auditID)
			}()
		}
	}
	wg.Wait()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if svc.jobs.ActiveCount() == 0 && svc.locks.Len() == 0 && store.ActiveLockCount() == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if svc.jobs.ActiveCount() != 0 || svc.locks.Len() != 0 || store.ActiveLockCount() != 0 {
		t.Fatalf("leaked resources after interleaved stress: active=%d locks=%d store=%d",
			svc.jobs.ActiveCount(), svc.locks.Len(), store.ActiveLockCount())
	}

	for _, aid := range auditIDs {
		sess, lerr := store.Load(aid)
		if lerr != nil {
			t.Fatalf("Load(%s): %v", aid, lerr)
		}
		if sess.Status == types.JobRunning || sess.ActiveAttempt != nil {
			t.Fatalf("audit %s not cleanly finalized: status=%s active=%+v", aid, sess.Status, sess.ActiveAttempt)
		}
	}
}

func TestStressSimultaneousLaunchRoundCompletionAndRecovery(t *testing.T) {
	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	locks := session.NewKeyedMutex()
	jobs := newJobManagerWithStore(store)
	rc := newRecoveryCoordinator(store, locks, jobs, nil, nil)

	var launchedWG sync.WaitGroup
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			time.Sleep(15 * time.Millisecond)
			res := &types.RoundResult{Verdict: types.VerdictPass, Summary: "done"}
			return engine.RoundOutcome{Eval: gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion}, UsedModel: req.Target}, nil
		},
	})
	cfg := testConfig()
	d := newRoundDispatcher(cfg, store, reg, locks, jobs, nil)

	const numLive = 10
	const numDead = 10
	now := time.Now().UTC()

	// Seed dead-owner interrupted sessions.
	deadIDs := make([]string, numDead)
	for i := 0; i < numDead; i++ {
		id := fmt.Sprintf("aud_dead_stress_%02d", i)
		deadIDs[i] = id
		if err := store.Save(&persistence.Session{
			SchemaVersion: persistence.CurrentSessionSchemaVersion,
			AuditID:       id,
			Status:        types.JobInterrupted,
			OwnerPID:      99999999,
			AuditType:     types.AuditDesignOrPlan,
			LastError:     "crashed",
			ActiveAttempt: &persistence.ActiveAttempt{AttemptID: fmt.Sprintf("att_dead_%02d", i), StartedAt: now.Add(-time.Minute)},
			Reviewers:     map[string]*persistence.ReviewerState{},
			CreatedAt:     now.Add(-time.Minute),
			UpdatedAt:     now.Add(-time.Minute),
		}); err != nil {
			t.Fatalf("Save dead %s: %v", id, err)
		}
	}

	// Launch live rounds and simultaneously hammer FinalizeInterruptedAudit across both live and dead sessions.
	liveJobs := make([]*activeJob, numLive)
	liveIDs := make([]string, numLive)
	for i := 0; i < numLive; i++ {
		ws := t.TempDir()
		if err := os.WriteFile(filepath.Join(ws, "spec.md"), []byte("# Spec\n"), 0o600); err != nil {
			t.Fatalf("write spec.md: %v", err)
		}
		sb, err := sandbox.New(ws, nil, nil)
		if err != nil {
			t.Fatalf("sandbox.New: %v", err)
		}
		id := fmt.Sprintf("aud_live_stress_%02d", i)
		att := fmt.Sprintf("att_live_%02d", i)
		liveIDs[i] = id
		sess := &persistence.Session{
			SchemaVersion: persistence.CurrentSessionSchemaVersion,
			AuditID:       id,
			Status:        types.JobRunning,
			OwnerPID:      os.Getpid(),
			HostFamily:    "google",
			AuditType:     types.AuditDesignOrPlan,
			WorkspacePath: ws,
			MaxRounds:     3,
			ActiveAttempt: &persistence.ActiveAttempt{AttemptID: att, StartedAt: now},
			ReviewerOrder: []string{"claude-opus"},
			Reviewers:     map[string]*persistence.ReviewerState{"claude-opus": {Model: cfg.Models[0]}},
			CreatedAt:     now,
			UpdatedAt:     now,
		}
		if err := store.Save(sess); err != nil {
			t.Fatalf("Save live %s: %v", id, err)
		}
		liveJobs[i] = d.LaunchRound(sess, sb, sess.ReviewerOrder, "sys", func(string, *persistence.ReviewerState, []types.Finding, []types.ExecutedCommandResult) string {
			return "user"
		}, nil, nil, false, false, "", nil, roundLaunchOptions{
			maxTurns:     5,
			attemptID:    att,
			attemptStart: now,
		})
	}

	// Hammer recovery concurrently while live rounds complete.
	for r := 0; r < 4; r++ {
		for _, id := range deadIDs {
			aid := id
			launchedWG.Add(1)
			go func() {
				defer launchedWG.Done()
				if _, err := rc.FinalizeInterruptedAudit(aid); err != nil {
					t.Errorf("FinalizeInterruptedAudit(%s): %v", aid, err)
				}
			}()
		}
		for _, id := range liveIDs {
			aid := id
			launchedWG.Add(1)
			go func() {
				defer launchedWG.Done()
				if _, err := rc.FinalizeInterruptedAudit(aid); err != nil {
					t.Errorf("FinalizeInterruptedAudit(live %s): %v", aid, err)
				}
			}()
		}
	}

	for _, j := range liveJobs {
		<-j.done
	}
	launchedWG.Wait()

	for _, id := range deadIDs {
		s, lerr := store.Load(id)
		if lerr != nil {
			t.Fatalf("Load dead %s: %v", id, lerr)
		}
		if s.ActiveAttempt != nil || len(s.AttemptLog) != 1 || s.Progress.Status != types.JobInterrupted {
			t.Fatalf("dead %s inconsistent: active=%+v log=%+v prog=%+v", id, s.ActiveAttempt, s.AttemptLog, s.Progress)
		}
	}
	for _, id := range liveIDs {
		s, lerr := store.Load(id)
		if lerr != nil {
			t.Fatalf("Load live %s: %v", id, lerr)
		}
		if s.Status != types.JobCompleted || s.LatestVerdict != types.VerdictPass || s.ActiveAttempt != nil || len(s.AttemptLog) != 1 {
			t.Fatalf("live %s inconsistent: status=%s verdict=%s active=%+v log=%+v",
				id, s.Status, s.LatestVerdict, s.ActiveAttempt, s.AttemptLog)
		}
	}
	if jobs.ActiveCount() != 0 || locks.Len() != 0 || store.ActiveLockCount() != 0 {
		t.Fatalf("leaked resources: active=%d locks=%d store=%d", jobs.ActiveCount(), locks.Len(), store.ActiveLockCount())
	}
}
