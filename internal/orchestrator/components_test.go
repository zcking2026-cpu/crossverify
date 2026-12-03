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
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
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

func TestServiceNewWiresComponentsWithoutServiceCycle(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "service.go", nil, 0)
	if err != nil {
		t.Fatalf("parse service.go: %v", err)
	}

	// Any helper type declared in service.go (e.g. orchestratorTestSeams) must not reference Service.
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.TYPE {
			continue
		}
		for _, spec := range gd.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok || ts.Name.Name == "Service" {
				continue
			}
			ast.Inspect(ts.Type, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && id.Name == "Service" {
					pos := fset.Position(id.Pos())
					t.Errorf("service.go:%d: helper type %s references Service", pos.Line, ts.Name.Name)
				}
				return true
			})
		}
	}

	var newFunc *ast.FuncDecl
	for _, decl := range f.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if ok && fd.Recv == nil && fd.Name.Name == "New" {
			newFunc = fd
			break
		}
	}
	if newFunc == nil || newFunc.Body == nil {
		t.Fatalf("service.go: func New(...) not found")
	}

	exprMentionsServiceOrBound := func(expr ast.Expr, bound map[string]bool) bool {
		found := false
		var walk func(ast.Node)
		walk = func(node ast.Node) {
			if node == nil || found {
				return
			}
			ast.Inspect(node, func(n ast.Node) bool {
				if found || n == nil {
					return false
				}
				switch v := n.(type) {
				case *ast.SelectorExpr:
					walk(v.X)
					return false
				case *ast.Ident:
					if v.Name == "Service" || bound[v.Name] {
						found = true
						return false
					}
				}
				return true
			})
		}
		walk(expr)
		return found
	}

	serviceBound := map[string]bool{}
	var serviceAllocPositions []token.Pos

	// First pass: collect Service allocations and explicitly Service-typed declarations in New.
	ast.Inspect(newFunc.Body, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.CompositeLit:
			if v.Type != nil && exprMentionsServiceOrBound(v.Type, nil) {
				serviceAllocPositions = append(serviceAllocPositions, v.Pos())
			}
		case *ast.CallExpr:
			if id, ok := v.Fun.(*ast.Ident); ok && id.Name == "new" && len(v.Args) == 1 && exprMentionsServiceOrBound(v.Args[0], nil) {
				serviceAllocPositions = append(serviceAllocPositions, v.Pos())
			}
		case *ast.ValueSpec:
			if v.Type != nil && exprMentionsServiceOrBound(v.Type, nil) {
				serviceAllocPositions = append(serviceAllocPositions, v.Pos())
				for _, name := range v.Names {
					if name.Name != "_" {
						serviceBound[name.Name] = true
					}
				}
			}
		}
		return true
	})

	// Fixpoint pass: propagate any local identifiers bound to Service / &Service{} / aliases.
	for changed := true; changed; {
		changed = false
		ast.Inspect(newFunc.Body, func(n ast.Node) bool {
			switch v := n.(type) {
			case *ast.AssignStmt:
				if len(v.Lhs) == len(v.Rhs) {
					for i, rhs := range v.Rhs {
						if exprMentionsServiceOrBound(rhs, serviceBound) {
							if id, ok := v.Lhs[i].(*ast.Ident); ok && id.Name != "_" && !serviceBound[id.Name] {
								serviceBound[id.Name] = true
								changed = true
							}
						}
					}
				} else {
					for _, rhs := range v.Rhs {
						if exprMentionsServiceOrBound(rhs, serviceBound) {
							for _, lhs := range v.Lhs {
								if id, ok := lhs.(*ast.Ident); ok && id.Name != "_" && !serviceBound[id.Name] {
									serviceBound[id.Name] = true
									changed = true
								}
							}
							break
						}
					}
				}
			case *ast.ValueSpec:
				if len(v.Names) == len(v.Values) {
					for i, val := range v.Values {
						if exprMentionsServiceOrBound(val, serviceBound) {
							if name := v.Names[i]; name.Name != "_" && !serviceBound[name.Name] {
								serviceBound[name.Name] = true
								changed = true
							}
						}
					}
				} else {
					for _, val := range v.Values {
						if exprMentionsServiceOrBound(val, serviceBound) {
							for _, name := range v.Names {
								if name.Name != "_" && !serviceBound[name.Name] {
									serviceBound[name.Name] = true
									changed = true
								}
							}
							break
						}
					}
				}
			}
			return true
		})
	}

	if len(serviceAllocPositions) == 0 {
		t.Fatalf("service.go: expected New(...) to allocate Service")
	}

	requiredConstructors := map[string]bool{
		"newRecoveryCoordinator": false,
		"newRoundDispatcher":     false,
		"newRoundCoordinator":    false,
	}

	ast.Inspect(newFunc.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		fnIdent, ok := call.Fun.(*ast.Ident)
		if !ok {
			return true
		}
		if _, tracked := requiredConstructors[fnIdent.Name]; !tracked {
			return true
		}
		requiredConstructors[fnIdent.Name] = true

		// Service must only be allocated strictly after component constructors complete.
		for _, allocPos := range serviceAllocPositions {
			if allocPos <= call.End() {
				t.Errorf("service.go:%d: Service allocated before %s completes at line %d; allocate &Service{} after component constructors to prevent Service->component->Service cycles",
					fset.Position(allocPos).Line, fnIdent.Name, fset.Position(call.End()).Line)
			}
		}

		// None of the constructor arguments or nested FuncLit bodies may reference Service or any Service-bound ident.
		for _, arg := range call.Args {
			var checkArg func(ast.Node)
			checkArg = func(node ast.Node) {
				if node == nil {
					return
				}
				ast.Inspect(node, func(inner ast.Node) bool {
					if inner == nil {
						return false
					}
					switch v := inner.(type) {
					case *ast.SelectorExpr:
						checkArg(v.X)
						return false
					case *ast.Ident:
						if v.Name == "Service" || serviceBound[v.Name] {
							pos := fset.Position(v.Pos())
							t.Errorf("service.go:%d: argument to %s references Service-bound identifier %q", pos.Line, fnIdent.Name, v.Name)
						}
					}
					return true
				})
			}
			checkArg(arg)
		}
		return true
	})

	for ctor, seen := range requiredConstructors {
		if !seen {
			t.Errorf("service.go: New(...) did not call expected constructor %s", ctor)
		}
	}
}

func TestServiceTestSeamsObservedByComponentsAfterNew(t *testing.T) {
	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	svc := New(testConfig(), store, engine.NewRegistry(), prompts.NewBuilder(""))

	// Default zero seams must return 0 and be nil-safe when invoked by components.
	if got := svc.recovery.cancelWaitTimeout(); got != 0 {
		t.Fatalf("initial recovery.cancelWaitTimeout() = %v, want 0", got)
	}
	svc.recovery.onCancelBeforeReload("aud_noop")
	svc.dispatcher.onPostRoundValidation("aud_noop")
	svc.coordinator.onReverifyPrep("aud_noop")

	// Mutating seam fields on Service after New(...) must be observed by each component.
	svc.cancelWaitTimeout = 75 * time.Millisecond
	if got := svc.recovery.cancelWaitTimeout(); got != 75*time.Millisecond {
		t.Fatalf("recovery.cancelWaitTimeout() after mutation = %v, want 75ms", got)
	}

	var gotCancelReload, gotPostRound, gotReverifyPrep string
	svc.onCancelBeforeReload = func(auditID string) { gotCancelReload = auditID }
	svc.onPostRoundValidation = func(auditID string) { gotPostRound = auditID }
	svc.onReverifyPrep = func(auditID string) { gotReverifyPrep = auditID }

	svc.recovery.onCancelBeforeReload("aud_cancel_seam")
	svc.dispatcher.onPostRoundValidation("aud_post_round_seam")
	svc.coordinator.onReverifyPrep("aud_reverify_seam")

	if gotCancelReload != "aud_cancel_seam" {
		t.Fatalf("onCancelBeforeReload observed %q, want %q", gotCancelReload, "aud_cancel_seam")
	}
	if gotPostRound != "aud_post_round_seam" {
		t.Fatalf("onPostRoundValidation observed %q, want %q", gotPostRound, "aud_post_round_seam")
	}
	if gotReverifyPrep != "aud_reverify_seam" {
		t.Fatalf("onReverifyPrep observed %q, want %q", gotReverifyPrep, "aud_reverify_seam")
	}

	// Clearing seam fields back to zero/nil must also be observed dynamically.
	svc.cancelWaitTimeout = 0
	svc.onCancelBeforeReload = nil
	svc.onPostRoundValidation = nil
	svc.onReverifyPrep = nil

	if got := svc.recovery.cancelWaitTimeout(); got != 0 {
		t.Fatalf("recovery.cancelWaitTimeout() after reset = %v, want 0", got)
	}
	gotCancelReload, gotPostRound, gotReverifyPrep = "", "", ""
	svc.recovery.onCancelBeforeReload("aud_after_clear")
	svc.dispatcher.onPostRoundValidation("aud_after_clear")
	svc.coordinator.onReverifyPrep("aud_after_clear")
	if gotCancelReload != "" || gotPostRound != "" || gotReverifyPrep != "" {
		t.Fatalf("cleared hooks still fired: cancel=%q postRound=%q reverify=%q", gotCancelReload, gotPostRound, gotReverifyPrep)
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
		if err := store.Save(&persistence.Session{
			SchemaVersion: persistence.CurrentSessionSchemaVersion,
			AuditID:       auditID,
			Status:        types.JobInterrupted,
			AuditType:     types.AuditCodeDelivery,
			LastError:     "worker died",
			ActiveAttempt: &persistence.ActiveAttempt{AttemptID: "att_dead_1", StartedAt: now.Add(-time.Minute)},
			Reviewers:     map[string]*persistence.ReviewerState{},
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
		if err := store.Save(&persistence.Session{
			SchemaVersion: persistence.CurrentSessionSchemaVersion,
			AuditID:       auditID,
			Status:        types.JobRunning,
			OwnerPID:      os.Getpid(),
			AuditType:     types.AuditCodeDelivery,
			WorkspacePath: t.TempDir(),
			ActiveAttempt: &persistence.ActiveAttempt{AttemptID: "att_cancel_1", StartedAt: now},
			Reviewers:     map[string]*persistence.ReviewerState{},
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
		if err := store.Save(&persistence.Session{
			SchemaVersion: persistence.CurrentSessionSchemaVersion,
			AuditID:       auditID,
			Status:        types.JobRunning,
			OwnerPID:      os.Getpid(),
			AuditType:     types.AuditCodeDelivery,
			WorkspacePath: t.TempDir(),
			ActiveAttempt: &persistence.ActiveAttempt{AttemptID: "att_newer", StartedAt: now},
			Reviewers:     map[string]*persistence.ReviewerState{},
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
		sess := &persistence.Session{
			SchemaVersion: persistence.CurrentSessionSchemaVersion,
			AuditID:       "aud_disp_iso",
			Status:        types.JobRunning,
			OwnerPID:      os.Getpid(),
			HostFamily:    "google",
			AuditType:     types.AuditCodeDelivery,
			DeliveryMode:  types.DeliveryPreCommit,
			WorkspacePath: ws,
			MaxRounds:     3,
			ActiveAttempt: &persistence.ActiveAttempt{AttemptID: "att_disp_1", StartedAt: now},
			ReviewerOrder: []string{"claude-opus"},
			Reviewers: map[string]*persistence.ReviewerState{
				"claude-opus": {Model: cfg.Models[0]},
			},
			CreatedAt: now,
			UpdatedAt: now,
		}
		if err := store.Save(sess); err != nil {
			t.Fatalf("Save: %v", err)
		}

		job := d.LaunchRound(sess, sb, sess.ReviewerOrder, "sys", func(string, *persistence.ReviewerState, []types.Finding, []types.ExecutedCommandResult) string {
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

		auditID, job1, err := coord.StartAudit(context.Background(), transport.StartAuditRequest{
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
		auditID2, job2, cancelledResp, err := coord.Reverify(context.Background(), transport.ReverifyRequest{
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
		_, job3, cancelResp, err := coord.Reverify(context.Background(), transport.ReverifyRequest{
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

func TestWorkstream3GateWiringBackfillMaxRoundsAndStagedDigestConsistency(t *testing.T) {
	// 1. backfillLateWorker respects MaxRounds when invalidating completed PASS at maxRounds -> ESCALATE.
	now := time.Now().UTC()
	sessAtMax := &persistence.Session{
		AuditID:          "aud_late_max",
		Status:           types.JobCompleted,
		AuditType:        types.AuditCodeDelivery,
		SubstantiveRound: 3,
		MaxRounds:        3,
		LatestVerdict:    types.VerdictPass,
		ReviewerOrder:    []string{"m1"},
		LatestSingle:     &types.RoundResult{Verdict: types.VerdictPass},
		Reviewers: map[string]*persistence.ReviewerState{
			"m1": {
				LatestVerdict: types.VerdictPass,
				LatestResult:  &types.RoundResult{Verdict: types.VerdictPass},
			},
		},
	}
	lateResults := []modelExecResult{{
		alias: "m1",
		outcome: engine.RoundOutcome{
			ExecutedCmds: []types.ExecutedCommandResult{{
				CommandID: "test", Command: []string{"go", "test", "./..."}, Status: "executed", ExitCode: 1,
			}},
		},
	}}
	if !backfillLateWorker(sessAtMax, lateResults, types.RoundTelemetry{}, "att_late", now) {
		t.Fatalf("expected backfillLateWorker to return true on late failure")
	}
	if sessAtMax.LatestVerdict != types.VerdictEscalate || sessAtMax.LatestSingle.Verdict != types.VerdictEscalate {
		t.Fatalf("backfillLateWorker at SubstantiveRound == MaxRounds must escalate to ESCALATE, got session=%q single=%q",
			sessAtMax.LatestVerdict, sessAtMax.LatestSingle.Verdict)
	}

	// 2. Dispatcher persists InspectedStagedPaths into EvaluatedEvidenceDigest matching Eval.EvidenceDigest.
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
				Verdict:            types.VerdictPass,
				DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			}
			evalIn := gate.EvalInput{
				AuditType:            types.AuditCodeDelivery,
				WorkspaceRoot:        ws,
				SubstantiveRound:     1,
				MaxRounds:            3,
				InspectedEvidence:    []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 2, Source: "read_file", ContentSHA256: "sha-app"}},
				InspectedStagedPaths: []string{"app.go"},
				HostCommandOutputs:   []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
				Result:               res,
			}
			evalOut := gate.EvaluateRound(evalIn)
			return engine.RoundOutcome{
				Eval:                 evalOut,
				UsedModel:            req.Target,
				InspectedEvidence:    evalIn.InspectedEvidence,
				InspectedStagedPaths: evalIn.InspectedStagedPaths,
				CitedWorkspacePaths:  []string{"app.go"},
			}, nil
		},
	})
	cfg := testConfig()
	d := newRoundDispatcher(cfg, store, reg, locks, jobs, nil)
	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	gitCtx := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	sess := &persistence.Session{
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		AuditID:       "aud_staged_path_digest",
		Status:        types.JobRunning,
		OwnerPID:      os.Getpid(),
		HostFamily:    "google",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		WorkspacePath: ws,
		MaxRounds:     3,
		ActiveAttempt: &persistence.ActiveAttempt{AttemptID: "att_1", StartedAt: now},
		ReviewerOrder: []string{"claude-opus"},
		Reviewers:     map[string]*persistence.ReviewerState{"claude-opus": {Model: cfg.Models[0]}},
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := store.Save(sess); err != nil {
		t.Fatalf("Save: %v", err)
	}
	job := d.LaunchRound(sess, sb, sess.ReviewerOrder, "sys", func(string, *persistence.ReviewerState, []types.Finding, []types.ExecutedCommandResult) string {
		return "user"
	}, []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}}, nil, false, false, "", nil, roundLaunchOptions{
		maxTurns:     5,
		gitCtx:       &gitCtx,
		attemptID:    "att_1",
		attemptStart: now,
	})
	<-job.done
	loaded, err := store.Load("aud_staged_path_digest")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	wantDigest := gate.ComputeEvidenceDigest(gate.EvidenceDigestInput{
		InspectedEvidence:       []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 2, Source: "read_file", ContentSHA256: "sha-app"}},
		HostCommandOutputs:      []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		InspectedStagedPaths:    []string{"app.go"},
		VerifiedStage1Citations: loaded.Reviewers["claude-opus"].VerifiedStage1Citations,
	})
	if loaded.Reviewers["claude-opus"].EvaluatedEvidenceDigest != wantDigest {
		t.Fatalf("EvaluatedEvidenceDigest lost InspectedStagedPaths: got %q, want %q",
			loaded.Reviewers["claude-opus"].EvaluatedEvidenceDigest, wantDigest)
	}
}
