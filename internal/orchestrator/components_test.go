package orchestrator

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/engine"
	"crossverify/internal/gate"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

func TestOrchestratorComponentFilesHaveZeroServiceDependencies(t *testing.T) {
	fset := token.NewFileSet()
	componentFiles := []string{"jobs.go", "recovery.go", "dispatcher.go", "coordinator.go"}
	for _, fname := range componentFiles {
		f, err := parser.ParseFile(fset, fname, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", fname, err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if ok && id.Name == "Service" {
				pos := fset.Position(id.Pos())
				t.Errorf("%s:%d references Service; internal orchestrator components must not depend on Service", fname, pos.Line)
			}
			return true
		})
	}
}

func TestJobManagerAtomicSnapshotReserveCompleteAndFailedSaves(t *testing.T) {
	jm := newJobManager()
	if got := jm.ActiveCount(); got != 0 {
		t.Fatalf("initial ActiveCount = %d, want 0", got)
	}
	if job, ok := jm.GetActive("aud_1"); ok || job != nil {
		t.Fatalf("initial GetActive(aud_1) = (%v, %v), want (nil, false)", job, ok)
	}
	if job, running, fs, hasFS := jm.SnapshotState("aud_1"); running || job != nil || hasFS || fs.err != nil {
		t.Fatalf("initial SnapshotState(aud_1) = (%v, %v, %+v, %v), want zero state", job, running, fs, hasFS)
	}

	if _, _, err := jm.Reserve("aud_nil", nil); err == nil {
		t.Fatalf("expected Reserve with nil placeholder to fail")
	}
	if got := jm.ActiveCount(); got != 0 {
		t.Fatalf("ActiveCount after nil Reserve = %d, want 0", got)
	}

	jobA := &activeJob{attemptID: "att_a", done: make(chan struct{})}
	jm.Register("aud_1", jobA)
	if got := jm.ActiveCount(); got != 1 {
		t.Fatalf("ActiveCount after Register = %d, want 1", got)
	}
	if got, ok := jm.GetActive("aud_1"); !ok || got != jobA {
		t.Fatalf("GetActive(aud_1) = (%v, %v), want (%v, true)", got, ok, jobA)
	}

	saveErrA := errors.New("disk full")
	jm.RecordSaveErr(jobA, "aud_1", "att_a", saveErrA)
	jobA.mu.Lock()
	jobSaveErr := jobA.saveErr
	jobA.mu.Unlock()
	if !errors.Is(jobSaveErr, saveErrA) {
		t.Fatalf("jobA.saveErr = %v, want %v", jobSaveErr, saveErrA)
	}

	snapJob, snapRunning, snapFS, snapHasFS := jm.SnapshotState("aud_1")
	if !snapRunning || snapJob != jobA || !snapHasFS || snapFS.attemptID != "att_a" || !errors.Is(snapFS.err, saveErrA) {
		t.Fatalf("SnapshotState(aud_1) = (%v, %v, %+v, %v), want running jobA + att_a saveErr", snapJob, snapRunning, snapFS, snapHasFS)
	}

	placeholder := &activeJob{attemptID: "", done: make(chan struct{})}
	if _, _, err := jm.Reserve("aud_1", placeholder); err == nil {
		t.Fatalf("expected Reserve to reject duplicate active audit")
	}
	if got, ok := jm.GetActive("aud_1"); !ok || got != jobA {
		t.Fatalf("failed Reserve overwrote active job: got (%v, %v), want (%v, true)", got, ok, jobA)
	}

	otherJob := &activeJob{attemptID: "att_other", done: make(chan struct{})}
	jm.Complete("aud_1", otherJob)
	if got, ok := jm.GetActive("aud_1"); !ok || got != jobA {
		t.Fatalf("Complete with mismatched pointer removed active job: got (%v, %v)", got, ok)
	}

	jm.Complete("aud_1", jobA)
	if got := jm.ActiveCount(); got != 0 {
		t.Fatalf("ActiveCount after Complete(jobA) = %d, want 0", got)
	}
	snapJob, snapRunning, snapFS, snapHasFS = jm.SnapshotState("aud_1")
	if snapRunning || snapJob != nil || !snapHasFS || snapFS.attemptID != "att_a" || !errors.Is(snapFS.err, saveErrA) {
		t.Fatalf("SnapshotState after Complete = (%v, %v, %+v, %v), want inactive + preserved att_a saveErr", snapJob, snapRunning, snapFS, snapHasFS)
	}

	capFS, capHasFS, err := jm.Reserve("aud_1", placeholder)
	if err != nil {
		t.Fatalf("Reserve after Complete: %v", err)
	}
	if !capHasFS || capFS.attemptID != "att_a" || !errors.Is(capFS.err, saveErrA) {
		t.Fatalf("Reserve captured failedSave = (%+v, %v), want att_a saveErr", capFS, capHasFS)
	}
	if got, ok := jm.GetActive("aud_1"); !ok || got != placeholder {
		t.Fatalf("GetActive after Reserve = (%v, %v), want (%v, true)", got, ok, placeholder)
	}

	jm.ClearFailedSaveIfAttempt("aud_1", "att_mismatch")
	_, _, snapFS, snapHasFS = jm.SnapshotState("aud_1")
	if !snapHasFS || snapFS.attemptID != "att_a" {
		t.Fatalf("ClearFailedSaveIfAttempt with mismatched attempt cleared failedSave: (%+v, %v)", snapFS, snapHasFS)
	}

	jm.ClearFailedSaveIfAttempt("aud_1", "att_a")
	_, _, _, snapHasFS = jm.SnapshotState("aud_1")
	if snapHasFS {
		t.Fatalf("ClearFailedSaveIfAttempt with matching attempt did not clear failedSave")
	}

	jm.RecordSaveErr(placeholder, "aud_1", "att_b", errors.New("transient"))
	jm.RecordSaveErr(placeholder, "aud_1", "att_b", nil)
	_, _, _, snapHasFS = jm.SnapshotState("aud_1")
	if snapHasFS {
		t.Fatalf("RecordSaveErr(..., nil) should clear failedSave")
	}

	jm.RecordSaveErr(nil, "aud_2", "att_2", errors.New("err2"))
	jm.ClearFailedSave("aud_2")
	_, _, _, snapHasFS = jm.SnapshotState("aud_2")
	if snapHasFS {
		t.Fatalf("ClearFailedSave(aud_2) did not clear failedSave")
	}
	jm.Complete("aud_1", placeholder)
	if got := jm.ActiveCount(); got != 0 {
		t.Fatalf("final ActiveCount = %d, want 0", got)
	}
}

func TestJobManagerAtomicSnapshotStateConcurrency(t *testing.T) {
	jm := newJobManager()
	const auditID = "aud_atomic_snap"
	stop := make(chan struct{})
	var writerWG sync.WaitGroup
	var readerWG sync.WaitGroup

	// Protocol invariant: failedSave is ONLY present while job is active.
	// A non-atomic SnapshotState reading active and failedSaves separately could observe
	// !running && hasFailedSave; an atomic SnapshotState must never observe that torn state.
	writerWG.Add(1)
	go func() {
		defer writerWG.Done()
		defer close(stop)
		saveErr := errors.New("save failed")
		for i := 0; i < 400; i++ {
			job := &activeJob{attemptID: "att_loop", done: make(chan struct{})}
			if _, _, err := jm.Reserve(auditID, job); err != nil {
				t.Errorf("Reserve failed: %v", err)
				return
			}
			jm.RecordSaveErr(job, auditID, "att_loop", saveErr)
			jm.ClearFailedSave(auditID)
			jm.Complete(auditID, job)
		}
	}()

	for r := 0; r < 6; r++ {
		readerWG.Add(1)
		go func() {
			defer readerWG.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				job, running, fs, hasFS := jm.SnapshotState(auditID)
				if running && job == nil {
					t.Errorf("SnapshotState observed running=true with nil job")
					return
				}
				if !running && hasFS {
					t.Errorf("SnapshotState observed torn state !running with failedSave=%+v", fs)
					return
				}
				_ = jm.ActiveCount()
				_, _ = jm.GetActive(auditID)
			}
		}()
	}

	writerWG.Wait()
	readerWG.Wait()

	// Parallel contention across multiple keys under -race.
	const workers = 12
	var stormWG sync.WaitGroup
	for w := 0; w < workers; w++ {
		stormWG.Add(1)
		go func(id int) {
			defer stormWG.Done()
			key := "aud_storm_" + string(rune('A'+id%4))
			for j := 0; j < 100; j++ {
				ph := &activeJob{attemptID: "att", done: make(chan struct{})}
				if _, _, err := jm.Reserve(key, ph); err == nil {
					jm.RecordSaveErr(ph, key, "att", errors.New("boom"))
					_, _, _, _ = jm.SnapshotState(key)
					jm.ClearFailedSaveIfAttempt(key, "att")
					jm.Complete(key, ph)
				} else {
					_, _, _, _ = jm.SnapshotState(key)
				}
			}
		}(w)
	}
	stormWG.Wait()
	if got := jm.ActiveCount(); got != 0 {
		t.Fatalf("ActiveCount after concurrent storm = %d, want 0", got)
	}
}

func TestRecoveryCoordinatorIsolatedWithoutService(t *testing.T) {
	t.Run("finalize_interrupted_audit_and_idempotency", func(t *testing.T) {
		store, err := session.NewStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		locks := session.NewKeyedMutex()
		jobs := newJobManager()
		rc := newRecoveryCoordinator(store, locks, jobs, nil, nil)

		const auditID = "aud_rc_interrupted"
		now := time.Now().UTC()
		if err := store.Save(&types.Session{
			SchemaVersion: types.CurrentSessionSchemaVersion,
			AuditID:       auditID,
			Status:        types.JobInterrupted,
			AuditType:     types.AuditCodeDelivery,
			LastError:     "worker died",
			ActiveAttempt: &types.ActiveAttempt{AttemptID: "att_dead_1", StartedAt: now.Add(-time.Minute)},
			Reviewers:     map[string]*types.ReviewerState{},
			CreatedAt:     now.Add(-time.Minute),
			UpdatedAt:     now.Add(-time.Minute),
		}); err != nil {
			t.Fatalf("Save: %v", err)
		}

		updated, err := rc.FinalizeInterruptedAudit(auditID)
		if err != nil {
			t.Fatalf("FinalizeInterruptedAudit: %v", err)
		}
		if updated.ActiveAttempt != nil || len(updated.AttemptLog) != 1 || updated.AttemptLog[0].AttemptID != "att_dead_1" || updated.AttemptLog[0].Status != string(types.JobInterrupted) {
			t.Fatalf("unexpected finalized interrupted session: active=%+v log=%+v", updated.ActiveAttempt, updated.AttemptLog)
		}

		again, err := rc.FinalizeInterruptedAudit(auditID)
		if err != nil {
			t.Fatalf("second FinalizeInterruptedAudit: %v", err)
		}
		if len(again.AttemptLog) != 1 {
			t.Fatalf("second FinalizeInterruptedAudit duplicated AttemptLog: %+v", again.AttemptLog)
		}
		if locks.Len() != 0 || store.ActiveLockCount() != 0 {
			t.Fatalf("locks not evicted: locks.Len=%d store=%d", locks.Len(), store.ActiveLockCount())
		}
	})

	t.Run("cancel_active_and_clears_matching_failed_save", func(t *testing.T) {
		store, err := session.NewStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		locks := session.NewKeyedMutex()
		jobs := newJobManager()
		var reloadHookCalled atomic.Bool
		rc := newRecoveryCoordinator(
			store,
			locks,
			jobs,
			func() time.Duration { return 100 * time.Millisecond },
			func(id string) {
				if id == "aud_rc_cancel" {
					reloadHookCalled.Store(true)
				}
			},
		)

		const auditID = "aud_rc_cancel"
		now := time.Now().UTC()
		if err := store.Save(&types.Session{
			SchemaVersion: types.CurrentSessionSchemaVersion,
			AuditID:       auditID,
			Status:        types.JobRunning,
			OwnerPID:      os.Getpid(),
			AuditType:     types.AuditCodeDelivery,
			WorkspacePath: t.TempDir(),
			ActiveAttempt: &types.ActiveAttempt{AttemptID: "att_cancel_1", StartedAt: now},
			Reviewers:     map[string]*types.ReviewerState{},
		}); err != nil {
			t.Fatalf("Save: %v", err)
		}

		doneCh := make(chan struct{})
		job := &activeJob{
			attemptID: "att_cancel_1",
			done:      doneCh,
			cancel:    func() { close(doneCh) },
		}
		jobs.Register(auditID, job)
		jobs.RecordSaveErr(nil, auditID, "att_cancel_1", errors.New("stale transient save error"))
		defer jobs.Complete(auditID, job)

		resp, err := rc.Cancel(auditID)
		if err != nil {
			t.Fatalf("Cancel: %v", err)
		}
		if !reloadHookCalled.Load() {
			t.Fatalf("expected onCancelBeforeReload callback to run")
		}
		if resp.Status != types.JobCancelled {
			t.Fatalf("Cancel status = %s, want cancelled", resp.Status)
		}
		if !store.IsCancelRequestedForAttempt(auditID, "att_cancel_1") {
			t.Fatalf("expected cancel marker for att_cancel_1")
		}
		if _, _, _, hasFS := jobs.SnapshotState(auditID); hasFS {
			t.Fatalf("expected Cancel to clear matching failedSave for att_cancel_1")
		}
		disk, err := store.Load(auditID)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if disk.Status != types.JobCancelled || disk.ActiveAttempt != nil || len(disk.AttemptLog) != 1 {
			t.Fatalf("unexpected persisted cancelled session: status=%s active=%+v log=%+v", disk.Status, disk.ActiveAttempt, disk.AttemptLog)
		}
		if locks.Len() != 0 || store.ActiveLockCount() != 0 {
			t.Fatalf("locks not evicted: locks.Len=%d store=%d", locks.Len(), store.ActiveLockCount())
		}
	})

	t.Run("cancel_stale_local_attempt_does_not_clobber_newer_disk_attempt", func(t *testing.T) {
		store, err := session.NewStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		locks := session.NewKeyedMutex()
		jobs := newJobManager()
		rc := newRecoveryCoordinator(store, locks, jobs, nil, nil)

		const auditID = "aud_rc_stale"
		now := time.Now().UTC()
		if err := store.Save(&types.Session{
			SchemaVersion: types.CurrentSessionSchemaVersion,
			AuditID:       auditID,
			Status:        types.JobRunning,
			OwnerPID:      os.Getpid(),
			AuditType:     types.AuditCodeDelivery,
			WorkspacePath: t.TempDir(),
			ActiveAttempt: &types.ActiveAttempt{AttemptID: "att_newer", StartedAt: now},
			Reviewers:     map[string]*types.ReviewerState{},
		}); err != nil {
			t.Fatalf("Save: %v", err)
		}

		doneCh := make(chan struct{})
		stale := &activeJob{
			attemptID: "att_stale",
			done:      doneCh,
			cancel:    func() { close(doneCh) },
		}
		jobs.Register(auditID, stale)
		defer jobs.Complete(auditID, stale)

		resp, err := rc.Cancel(auditID)
		if err != nil {
			t.Fatalf("Cancel: %v", err)
		}
		if resp.Status != types.JobRunning {
			t.Fatalf("stale Cancel clobbered newer disk attempt: status=%s", resp.Status)
		}
		if store.IsCancelRequestedForAttempt(auditID, "att_newer") {
			t.Fatalf("stale Cancel wrote cancel marker for att_newer")
		}
		if locks.Len() != 0 || store.ActiveLockCount() != 0 {
			t.Fatalf("locks not evicted: locks.Len=%d store=%d", locks.Len(), store.ActiveLockCount())
		}
	})
}

func TestRoundDispatcherAndCoordinatorIsolatedWithoutService(t *testing.T) {
	t.Run("round_dispatcher_isolated", func(t *testing.T) {
		ws := t.TempDir()
		initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\nfunc Hello() {}\n"})
		store, err := session.NewStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		locks := session.NewKeyedMutex()
		jobs := newJobManager()

		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				res := &types.RoundResult{
					Verdict: types.VerdictPass,
					Summary: "isolated pass",
					DerivedInvariants: []types.DerivedInvariant{
						{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"},
					},
					Stage1PlanChecks: []types.Stage1Check{
						{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"},
					},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				}
				return engine.RoundOutcome{
					Eval:      gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
					UsedModel: req.Target,
				}, nil
			},
		})

		cfg := testConfig()
		var valHookCalled atomic.Bool
		d := newRoundDispatcher(cfg, store, reg, locks, jobs, func(id string) {
			if id == "aud_disp_iso" {
				valHookCalled.Store(true)
			}
		})

		sb, err := sandbox.New(ws, nil, nil)
		if err != nil {
			t.Fatalf("sandbox.New: %v", err)
		}
		gitCtx := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
		now := time.Now().UTC()
		sess := &types.Session{
			SchemaVersion: types.CurrentSessionSchemaVersion,
			AuditID:       "aud_disp_iso",
			Status:        types.JobRunning,
			OwnerPID:      os.Getpid(),
			HostFamily:    "google",
			AuditType:     types.AuditCodeDelivery,
			DeliveryMode:  types.DeliveryPreCommit,
			WorkspacePath: ws,
			MaxRounds:     3,
			ActiveAttempt: &types.ActiveAttempt{AttemptID: "att_disp_1", StartedAt: now},
			ReviewerOrder: []string{"claude-opus"},
			Reviewers: map[string]*types.ReviewerState{
				"claude-opus": {Model: cfg.Models[0]},
			},
			CreatedAt: now,
			UpdatedAt: now,
		}
		if err := store.Save(sess); err != nil {
			t.Fatalf("Save: %v", err)
		}

		job := d.LaunchRound(sess, sb, sess.ReviewerOrder, "sys", func(string, *types.ReviewerState, []types.Finding, []types.ExecutedCommandResult) string {
			return "user"
		}, nil, nil, false, false, "", nil, roundLaunchOptions{
			maxTurns:     5,
			gitCtx:       &gitCtx,
			attemptID:    "att_disp_1",
			attemptStart: now,
		})
		<-job.done

		if !valHookCalled.Load() {
			t.Fatalf("expected onPostRoundValidation callback to run")
		}
		loaded, err := store.Load("aud_disp_iso")
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if loaded.Status != types.JobCompleted || loaded.LatestVerdict != types.VerdictPass || loaded.PassBinding == nil {
			t.Fatalf("unexpected persisted session: status=%s verdict=%s binding=%+v err=%q", loaded.Status, loaded.LatestVerdict, loaded.PassBinding, loaded.LastError)
		}
		if jobs.ActiveCount() != 0 || locks.Len() != 0 || store.ActiveLockCount() != 0 {
			t.Fatalf("resources not cleaned up: active=%d locks=%d store=%d", jobs.ActiveCount(), locks.Len(), store.ActiveLockCount())
		}
	})

	t.Run("round_coordinator_start_reverify_and_prelaunch_cancel_isolated", func(t *testing.T) {
		ws := t.TempDir()
		initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\nfunc Hello() {}\n"})
		store, err := session.NewStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		locks := session.NewKeyedMutex()
		jobs := newJobManager()

		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				if req.SubstantiveRound == 1 {
					res := &types.RoundResult{
						Verdict: types.VerdictFail,
						Summary: "round 1 fail",
						Findings: []types.Finding{
							{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:1"},
						},
					}
					return engine.RoundOutcome{
						Eval:      gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
						UsedModel: req.Target,
					}, nil
				}
				res := &types.RoundResult{
					Verdict: types.VerdictPass,
					Summary: "round 2 pass",
					DerivedInvariants: []types.DerivedInvariant{
						{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"},
					},
					Stage1PlanChecks: []types.Stage1Check{
						{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"},
					},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{
						{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "app.go:1"},
					},
				}
				return engine.RoundOutcome{
					Eval:      gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
					UsedModel: req.Target,
				}, nil
			},
		})

		cfg := testConfig()
		var prepHook func(string)
		d := newRoundDispatcher(cfg, store, reg, locks, jobs, nil)
		rc := newRecoveryCoordinator(store, locks, jobs, func() time.Duration { return 50 * time.Millisecond }, nil)
		coord := newRoundCoordinator(cfg, store, prompts.NewBuilder(""), locks, jobs, d, func(id string) {
			if prepHook != nil {
				prepHook(id)
			}
		})

		auditID, job1, err := coord.StartAudit(context.Background(), types.StartAuditRequest{
			WorkspacePath:      ws,
			Objective:          "isolated coordinator flow",
			AuditType:          types.AuditCodeDelivery,
			DeliveryMode:       types.DeliveryPreCommit,
			CallerFamily:       "google",
			HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		}, "")
		if err != nil {
			t.Fatalf("coord.StartAudit: %v", err)
		}
		<-job1.done

		afterR1, err := store.Load(auditID)
		if err != nil || afterR1.Status != types.JobCompleted || afterR1.LatestVerdict != types.VerdictFail {
			t.Fatalf("after Round 1 want completed/FAIL, got sess=%+v err=%v", afterR1, err)
		}

		var prepCalled atomic.Bool
		prepHook = func(id string) {
			if id == auditID {
				prepCalled.Store(true)
			}
		}
		auditID2, job2, cancelledResp, err := coord.Reverify(context.Background(), types.ReverifyRequest{
			AuditID:            auditID,
			AuthorResponse:     "fixed F-001",
			HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		})
		if err != nil || cancelledResp != nil || auditID2 != auditID || job2 == nil {
			t.Fatalf("coord.Reverify: auditID=%s job=%v cancel=%+v err=%v", auditID2, job2, cancelledResp, err)
		}
		if !prepCalled.Load() {
			t.Fatalf("expected onReverifyPrep to be invoked")
		}
		<-job2.done

		afterR2, err := store.Load(auditID)
		if err != nil || afterR2.Status != types.JobCompleted || afterR2.LatestVerdict != types.VerdictPass {
			t.Fatalf("after Round 2 want completed/PASS, got sess=%+v err=%v", afterR2, err)
		}

		// Pre-launch cancellation directly through roundCoordinator + recoveryCoordinator (no Service).
		prepHook = func(id string) {
			if id == auditID {
				if _, cerr := rc.Cancel(id); cerr != nil {
					t.Errorf("rc.Cancel during prep: %v", cerr)
				}
			}
		}
		_, job3, cancelResp, err := coord.Reverify(context.Background(), types.ReverifyRequest{
			AuditID:            auditID,
			AuthorResponse:     "re-run cancelled in prep",
			HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		})
		if err != nil {
			t.Fatalf("pre-launch cancelled coord.Reverify err: %v", err)
		}
		if job3 != nil || cancelResp == nil || cancelResp.Status != types.JobCancelled {
			t.Fatalf("expected pre-launch cancelled response with nil job, got job=%v resp=%+v", job3, cancelResp)
		}
		if jobs.ActiveCount() != 0 || locks.Len() != 0 || store.ActiveLockCount() != 0 {
			t.Fatalf("resources not cleaned up: active=%d locks=%d store=%d", jobs.ActiveCount(), locks.Len(), store.ActiveLockCount())
		}
	})
}
