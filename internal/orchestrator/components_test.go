package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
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
	t.Parallel()
	fset := token.NewFileSet()
	componentFiles := []string{
		"jobs.go",
		"recovery.go",
		"dispatcher.go",
		"coordinator.go",
		"assembly.go",
		"failed_commands.go",
		"revision.go",
		"reviewer_selection.go",
		"reverify.go",
		"post_round.go",
		"discuss.go",
		"decide.go",
		"baseline.go",
		"findings.go",
		"tasks.go",
	}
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
	t.Parallel()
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
		"newRecoveryCoordinator":   false,
		"newRoundDispatcher":       false,
		"newRoundCoordinator":      false,
		"newDiscussionCoordinator": false,
		"newDecisionCoordinator":   false,
		"newBaselineCoordinator":   false,
		"newFindingsCoordinator":   false,
		"newTasksCoordinator":      false,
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
	t.Parallel()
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
	svc.setCancelWaitTimeout(75 * time.Millisecond)
	if got := svc.recovery.cancelWaitTimeout(); got != 75*time.Millisecond {
		t.Fatalf("recovery.cancelWaitTimeout() after mutation = %v, want 75ms", got)
	}

	var gotCancelReload, gotPostRound, gotReverifyPrep string
	svc.setOnCancelBeforeReload(func(auditID string) { gotCancelReload = auditID })
	svc.setOnPostRoundValidation(func(auditID string) { gotPostRound = auditID })
	svc.setOnReverifyPrep(func(auditID string) { gotReverifyPrep = auditID })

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
	svc.setCancelWaitTimeout(0)
	svc.setOnCancelBeforeReload(nil)
	svc.setOnPostRoundValidation(nil)
	svc.setOnReverifyPrep(nil)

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

	// Concurrent seam reads and writes under -race must be completely race-free.
	var seamWG sync.WaitGroup
	for g := 0; g < 8; g++ {
		seamWG.Add(2)
		go func(i int) {
			defer seamWG.Done()
			for j := 0; j < 100; j++ {
				svc.setCancelWaitTimeout(time.Duration(j) * time.Millisecond)
				svc.setOnCancelBeforeReload(func(string) {})
				svc.setOnPostRoundValidation(func(string) {})
				svc.setOnReverifyPrep(func(string) {})
				if (i+j)%2 == 0 {
					svc.setOnCancelBeforeReload(nil)
					svc.setOnPostRoundValidation(nil)
					svc.setOnReverifyPrep(nil)
				}
			}
		}(g)
		go func() {
			defer seamWG.Done()
			for j := 0; j < 100; j++ {
				_ = svc.recovery.cancelWaitTimeout()
				svc.recovery.onCancelBeforeReload("aud_race")
				svc.dispatcher.onPostRoundValidation("aud_race")
				svc.coordinator.onReverifyPrep("aud_race")
			}
		}()
	}
	seamWG.Wait()
	svc.setCancelWaitTimeout(0)
	svc.setOnCancelBeforeReload(nil)
	svc.setOnPostRoundValidation(nil)
	svc.setOnReverifyPrep(nil)
}

func TestJobManagerAtomicSnapshotReserveCompleteAndFailedSaves(t *testing.T) {
	t.Parallel()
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
	jobSaveErr := jobA.saveError()
	if !errors.Is(jobSaveErr, saveErrA) {
		t.Fatalf("jobA.saveError() = %v, want %v", jobSaveErr, saveErrA)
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
				return fakeValidatedOutcome(req, res, []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}, testPassCmds(), nil, nil)
			},
		})

		cfg := testConfig()
		var valHookCalled atomic.Bool
		d := newRoundDispatcher(cfg, store, nil, reg, nil, locks, jobs, func(id string) {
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
				if req.Round == 1 {
					res := &types.RoundResult{
						Verdict:            types.VerdictFail,
						Summary:            "round 1 fail",
						DerivedInvariants:  testPassInvariants(),
						Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
						Findings: []types.Finding{
							{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:1"},
						},
					}
					return fakeValidatedOutcome(req, res, nil, nil, nil, nil)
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
				return fakeValidatedOutcome(req, res, []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}, nil, nil, nil)
			},
		})

		cfg := testConfig()
		var prepHook func(string)
		d := newRoundDispatcher(cfg, store, nil, reg, nil, locks, jobs, nil)
		rc := newRecoveryCoordinator(store, locks, jobs, func() time.Duration { return 50 * time.Millisecond }, nil)
		coord := newRoundCoordinator(cfg, store, nil, nil, nil, prompts.NewBuilder(""), locks, jobs, d, func(id string) {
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
		}, "", nil)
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
		}, nil)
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
		}, nil)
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
	t.Parallel()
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
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
			res := &types.RoundResult{
				Verdict:            types.VerdictPass,
				DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			}
			return fakeValidatedOutcome(req, res, ev, nil, []string{"app.go"}, nil)
		},
	})
	cfg := testConfig()
	d := newRoundDispatcher(cfg, store, nil, reg, nil, locks, jobs, nil)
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
	appEV := testFileEvidence(t, ws, "app.go", 1, 2)
	wantDigest := gate.ComputeEvidenceDigest(gate.EvidenceDigestInput{
		InspectedEvidence:       []types.FileEvidence{appEV},
		ExecutedCmds:            []types.ExecutedCommandResult{},
		HostCommandOutputs:      []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		InspectedStagedPaths:    []string{"app.go"},
		VerifiedStage1Citations: loaded.Reviewers["claude-opus"].VerifiedStage1Citations,
	})
	if loaded.Reviewers["claude-opus"].EvaluatedEvidenceDigest != wantDigest {
		t.Fatalf("EvaluatedEvidenceDigest lost InspectedStagedPaths: got %q, want %q",
			loaded.Reviewers["claude-opus"].EvaluatedEvidenceDigest, wantDigest)
	}
}

func buildBlockingGitShimDir(t *testing.T) string {
	t.Helper()
	shimDir := t.TempDir()
	srcPath := filepath.Join(shimDir, "main.go")
	src := `package main
import (
	"os"
	"strconv"
	"time"
)
func main() {
	if p := os.Getenv("CROSSVERIFY_GIT_SHIM_STARTED"); p != "" {
		_ = os.WriteFile(p, []byte("started"), 0o600)
	}
	sleepDur := 5 * time.Second
	if raw := os.Getenv("CROSSVERIFY_GIT_SHIM_SLEEP_MS"); raw != "" {
		if ms, err := strconv.Atoi(raw); err == nil && ms > 0 {
			sleepDur = time.Duration(ms) * time.Millisecond
		}
	}
	time.Sleep(sleepDur)
	if os.Getenv("CROSSVERIFY_GIT_SHIM_EXIT128") == "1" {
		os.Exit(128)
	}
}
`
	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		t.Fatalf("write git shim: %v", err)
	}
	binName := "git"
	if filepath.Separator == '\\' {
		binName = "git.exe"
	}
	binPath := filepath.Join(shimDir, binName)
	cmd := exec.Command("go", "build", "-o", binPath, srcPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build git shim: %v\n%s", err, string(out))
	}
	return shimDir
}

func TestStartAuditPreSaveReservationAndCtxCancel(t *testing.T) {
	shimDir := buildBlockingGitShimDir(t)

	t.Run("pre_claim_ctx_cancel_aborts_cleanly_and_post_claim_ctx_cancel_detaches", func(t *testing.T) {
		ws := t.TempDir()
		if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\n"), 0o600); err != nil {
			t.Fatalf("write app.go: %v", err)
		}
		sessDir := t.TempDir()
		store, err := session.NewStore(sessDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		var engineCalls atomic.Int32
		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				engineCalls.Add(1)
				return fakeValidatedOutcome(req, testPassResult("ok"), []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 1)}, testPassCmds(), nil, nil)
			},
		})
		svc := New(testConfig(), store, reg, prompts.NewBuilder(""))

		// 1. Pre-claim RPC cancel creates zero session and zero engine calls.
		preCancelCtx, preCancel := context.WithCancel(context.Background())
		preCancel()
		if _, perr := svc.StartAudit(preCancelCtx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "pre-claim cancel",
			AuditType:     types.AuditCodeDelivery,
			DeliveryMode:  types.DeliveryPreCommit,
			CallerFamily:  "google",
			WaitSeconds:   intPtr(0),
		}, "", nil); !errors.Is(perr, context.Canceled) {
			t.Fatalf("pre-claim cancelled StartAudit err = %v, want context.Canceled", perr)
		}
		if engineCalls.Load() != 0 {
			t.Fatalf("pre-claim cancelled StartAudit must NOT invoke engine (calls=%d)", engineCalls.Load())
		}
		preSessions, lerr := store.ListSessions()
		if lerr != nil || len(preSessions) != 0 {
			t.Fatalf("pre-claim cancelled StartAudit created sessions=%d err=%v, want 0", len(preSessions), lerr)
		}

		// 2. Post-claim RPC ctx cancel during slow git collect detaches onto background attempt
		// and finishes the claimed session without stranding JobRunning.
		startedMarker := filepath.Join(t.TempDir(), "git_started")
		t.Setenv("CROSSVERIFY_GIT_SHIM_STARTED", startedMarker)
		t.Setenv("CROSSVERIFY_GIT_SHIM_SLEEP_MS", "80")
		t.Setenv("CROSSVERIFY_GIT_SHIM_EXIT128", "1")
		t.Setenv("PATH", shimDir+string(os.PathListSeparator)+os.Getenv("PATH"))

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		type startOut struct {
			resp *transport.AuditResponse
			err  error
		}
		outCh := make(chan startOut, 1)
		go func() {
			resp, serr := svc.StartAudit(ctx, transport.StartAuditRequest{
				WorkspacePath: ws,
				Objective:     "cancel during git collect",
				AuditType:     types.AuditCodeDelivery,
				DeliveryMode:  types.DeliveryPreCommit,
				CallerFamily:  "google",
				WaitSeconds:   intPtr(5),
			}, "", nil)
			outCh <- startOut{resp: resp, err: serr}
		}()

		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if _, statErr := os.Stat(startedMarker); statErr == nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if _, statErr := os.Stat(startedMarker); statErr != nil {
			cancel()
			t.Fatalf("git shim never started: %v", statErr)
		}
		cancel()

		res := <-outCh
		if !errors.Is(res.err, context.Canceled) {
			t.Fatalf("StartAudit expected context.Canceled for RPC waiter after claim commit, got resp=%+v err=%v", res.resp, res.err)
		}
		sessions, lerr := store.ListSessions()
		if lerr != nil || len(sessions) != 1 {
			t.Fatalf("expected 1 durable session after post-claim cancel, got %d (err=%v)", len(sessions), lerr)
		}
		auditID := sessions[0].AuditID
		doneResp, gerr := svc.GetStatusWithDetail(context.Background(), auditID, 10, "full", nil)
		if gerr != nil || doneResp.Status != types.JobCompleted || doneResp.Verdict != types.VerdictPass {
			t.Fatalf("detached durable attempt must complete PASS, got resp=%+v err=%v", doneResp, gerr)
		}
		if engineCalls.Load() != 1 {
			t.Fatalf("detached attempt should run once, got calls=%d", engineCalls.Load())
		}
		if got := svc.jobs.ActiveCount(); got != 0 {
			t.Fatalf("jobs.ActiveCount() = %d after detached completion, want 0", got)
		}
	})

	t.Run("cancel_by_audit_id_during_git_collect_aborts_cleanly", func(t *testing.T) {
		ws := t.TempDir()
		if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\n"), 0o600); err != nil {
			t.Fatalf("write app.go: %v", err)
		}
		sessDir := t.TempDir()
		store, err := session.NewStore(sessDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		var engineCalls atomic.Int32
		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				engineCalls.Add(1)
				return fakeValidatedOutcome(req, testPassResult("ok"), []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 1)}, testPassCmds(), nil, nil)
			},
		})
		svc := New(testConfig(), store, reg, prompts.NewBuilder(""))

		startedMarker := filepath.Join(t.TempDir(), "git_started")
		t.Setenv("CROSSVERIFY_GIT_SHIM_STARTED", startedMarker)
		t.Setenv("PATH", shimDir+string(os.PathListSeparator)+os.Getenv("PATH"))

		type startOut struct {
			resp *transport.AuditResponse
			err  error
		}
		outCh := make(chan startOut, 1)
		go func() {
			resp, serr := svc.StartAudit(context.Background(), transport.StartAuditRequest{
				WorkspacePath: ws,
				Objective:     "Cancel by ID during git collect",
				AuditType:     types.AuditCodeDelivery,
				DeliveryMode:  types.DeliveryPreCommit,
				CallerFamily:  "google",
				WaitSeconds:   intPtr(0),
			}, "", nil)
			outCh <- startOut{resp: resp, err: serr}
		}()

		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if _, statErr := os.Stat(startedMarker); statErr == nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		sessions, lerr := store.ListSessions()
		if lerr != nil || len(sessions) != 1 {
			t.Fatalf("expected 1 saved session while git collect in progress, got %d (err=%v)", len(sessions), lerr)
		}
		auditID := sessions[0].AuditID

		cResp, cerr := svc.Cancel(auditID)
		if cerr != nil {
			t.Fatalf("Cancel(%s): %v", auditID, cerr)
		}
		if cResp.Status != types.JobCancelled {
			t.Fatalf("Cancel(%s) status = %s, want cancelled", auditID, cResp.Status)
		}

		res := <-outCh
		if res.err == nil {
			t.Fatalf("StartAudit expected cancellation error, got resp=%+v", res.resp)
		}
		if engineCalls.Load() != 0 {
			t.Fatalf("cancelled StartAudit must NOT invoke engine (calls=%d)", engineCalls.Load())
		}
		if got := svc.jobs.ActiveCount(); got != 0 {
			t.Fatalf("jobs.ActiveCount() = %d, want 0", got)
		}
		disk, derr := store.Load(auditID)
		if derr != nil {
			t.Fatalf("Load(%s): %v", auditID, derr)
		}
		if disk.Status != types.JobCancelled || disk.ActiveAttempt != nil {
			t.Fatalf("unexpected session after Cancel during StartAudit: status=%s active=%+v", disk.Status, disk.ActiveAttempt)
		}
	})
}

func TestFailedCancelSaveRecordsFailedSaveAndRecovers(t *testing.T) {
	t.Parallel()
	t.Run("prelaunch_cancel_save_failure_records_failed_save_and_recovers", func(t *testing.T) {
		ws := t.TempDir()
		initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\nfunc Hello() {}\n"})
		sessDir := t.TempDir()
		store, err := session.NewStore(sessDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					Summary:            "r1 fail",
					DerivedInvariants:  testPassInvariants(),
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings:           []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:1"}},
				}
				return fakeValidatedOutcome(req, res, nil, nil, nil, nil)
			},
		})
		svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
		svc.setCancelWaitTimeout(40 * time.Millisecond)

		r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
			WorkspacePath:      ws,
			Objective:          "prelaunch cancel save fail",
			AuditType:          types.AuditCodeDelivery,
			DeliveryMode:       types.DeliveryPreCommit,
			CallerFamily:       "google",
			HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
			WaitSeconds:        intPtr(10),
		}, "", nil)
		if err != nil || r1.Verdict != types.VerdictFail {
			t.Fatalf("StartAudit: resp=%+v err=%v", r1, err)
		}

		prepEntered := make(chan struct{})
		releasePrep := make(chan struct{})
		var unlockSave func()
		svc.setOnReverifyPrep(func(auditID string) {
			close(prepEntered)
			<-releasePrep
		})

		type revOut struct {
			resp *transport.AuditResponse
			err  error
		}
		revCh := make(chan revOut, 1)
		go func() {
			resp, rerr := svc.Reverify(context.Background(), transport.ReverifyRequest{
				AuditID:            r1.AuditID,
				AuthorResponse:     "reverify during prep",
				HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
				WaitSeconds:        intPtr(5),
			}, nil)
			revCh <- revOut{resp: resp, err: rerr}
		}()

		<-prepEntered
		// Trigger pre-launch cancel, then block disk writes right as abortPreLaunchCancel commits.
		// First wait for placeholder.cancelled via Cancel timing out while save is blocked!
		unlockSave = blockSessionSaveForTest(t, sessDir, filepath.Join(sessDir, r1.AuditID+".json"))
		_, cancelErr := svc.Cancel(r1.AuditID)
		if cancelErr == nil {
			unlockSave()
			close(releasePrep)
			t.Fatalf("expected Cancel UpdateTx to fail while save blocked")
		}
		close(releasePrep)

		revRes := <-revCh
		if revRes.err == nil {
			unlockSave()
			t.Fatalf("expected Reverify abortPreLaunchCancel to return save error while save blocked, got resp=%+v", revRes.resp)
		}
		svc.setOnReverifyPrep(nil)

		_, running, fs, hasFS := svc.jobs.SnapshotState(r1.AuditID)
		if running || !hasFS || fs.err == nil || fs.attemptID == "" {
			unlockSave()
			t.Fatalf("expected failedSave recorded after failed abortPreLaunchCancel, got running=%v hasFS=%v fs=%+v", running, hasFS, fs)
		}
		if _, stErr := svc.GetStatus(context.Background(), r1.AuditID, 0, nil); stErr == nil {
			unlockSave()
			t.Fatalf("GetStatus must surface failed cancel save error rather than returning stranded JobRunning")
		}

		unlockSave()
		cResp, cerr := svc.Cancel(r1.AuditID)
		if cerr != nil || cResp.Status != types.JobCancelled {
			t.Fatalf("recovery Cancel after unblock failed: resp=%+v err=%v", cResp, cerr)
		}
		if _, _, _, stillFS := svc.jobs.SnapshotState(r1.AuditID); stillFS {
			t.Fatalf("expected failedSave cleared after recovery Cancel")
		}
	})

	t.Run("cancel_after_worker_timeout_save_failure_records_failed_save_and_recovers", func(t *testing.T) {
		ws := t.TempDir()
		initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\nfunc Hello() {}\n"})
		sessDir := t.TempDir()
		store, err := session.NewStore(sessDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		started := make(chan struct{})
		release := make(chan struct{})
		exited := make(chan struct{})
		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				close(started)
				<-release
				defer close(exited)
				return engine.RoundOutcome{}, context.Canceled
			},
		})
		svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
		svc.setCancelWaitTimeout(25 * time.Millisecond)

		r, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
			WorkspacePath:      ws,
			Objective:          "cancel timeout save failure",
			AuditType:          types.AuditCodeDelivery,
			DeliveryMode:       types.DeliveryPreCommit,
			CallerFamily:       "google",
			HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
			WaitSeconds:        intPtr(0),
		}, "", nil)
		if err != nil {
			t.Fatalf("StartAudit: %v", err)
		}
		<-started

		unlockSave := blockSessionSaveForTest(t, sessDir, filepath.Join(sessDir, r.AuditID+".json"))
		_, cancelErr := svc.Cancel(r.AuditID)
		if cancelErr == nil {
			close(release)
			unlockSave()
			t.Fatalf("expected Cancel to return save error when UpdateTx fails after worker timeout")
		}
		_, _, fs, hasFS := svc.jobs.SnapshotState(r.AuditID)
		if !hasFS || fs.err == nil {
			close(release)
			unlockSave()
			t.Fatalf("expected failedSave recorded when Cancel UpdateTx fails after worker timeout, got hasFS=%v fs=%+v", hasFS, fs)
		}

		close(release)
		<-exited
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) && svc.jobs.ActiveCount() > 0 {
			time.Sleep(5 * time.Millisecond)
		}
		if _, stErr := svc.GetStatus(context.Background(), r.AuditID, 0, nil); stErr == nil {
			unlockSave()
			t.Fatalf("GetStatus must surface failed cancel save after worker exited")
		}

		unlockSave()
		recResp, recErr := svc.Cancel(r.AuditID)
		if recErr != nil || recResp.Status != types.JobCancelled {
			t.Fatalf("recovery Cancel after unblock failed: resp=%+v err=%v", recResp, recErr)
		}
	})
}

func TestTriageOnlyOnPriorPassRevokesPassBindingAndClearsLegacyVerifiedFields(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\nfunc Hello() {}\n"})
	sbTmp, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	appSHA, err := sbTmp.HashWorkspaceFile("app.go")
	if err != nil {
		t.Fatalf("HashWorkspaceFile: %v", err)
	}
	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			res := &types.RoundResult{
				Verdict: types.VerdictPass,
				Summary: "pass round",
				DerivedInvariants: []types.DerivedInvariant{
					{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"},
				},
				Stage1PlanChecks: []types.Stage1Check{
					{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"},
				},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			}
			ev := []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 2, Source: "read_file", ContentSHA256: appSHA}}
			return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
		},
	})
	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))

	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      ws,
		Objective:          "triage_only revokes prior pass",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(10),
	}, "", nil)
	if err != nil || r1.Verdict != types.VerdictPass {
		t.Fatalf("Round 1 want PASS, got resp=%+v err=%v", r1, err)
	}
	afterR1, err := store.Load(r1.AuditID)
	if err != nil || afterR1.PassBinding == nil || afterR1.VerifiedHeadSHA == "" || !afterR1.VerifiedFileHashesTracked {
		t.Fatalf("Round 1 must bind PassBinding and legacy Verified* fields, got %+v err=%v", afterR1, err)
	}

	r2, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            r1.AuditID,
		AuthorResponse:     "triage review on prior PASS",
		ReverifyScope:      types.ScopeAll,
		TriageOnly:         true,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(10),
	}, nil)
	if err != nil || r2.Verdict != types.VerdictFail {
		t.Fatalf("Round 2 triage_only want FAIL, got resp=%+v err=%v", r2, err)
	}
	afterR2, err := store.Load(r1.AuditID)
	if err != nil {
		t.Fatalf("Load after triage_only: %v", err)
	}
	if afterR2.PassBinding != nil {
		t.Fatalf("triage_only on prior PASS MUST revoke PassBinding, got %+v", afterR2.PassBinding)
	}
	if afterR2.VerifiedHeadSHA != "" || afterR2.VerifiedTreeSHA != "" ||
		afterR2.VerifiedFileHashes != nil || afterR2.VerifiedStagedFileHashes != nil ||
		afterR2.VerifiedDeletedFiles != nil || afterR2.VerifiedDeletedFilesTracked ||
		afterR2.VerifiedFileHashesTracked || afterR2.VerifiedGitUnavailable {
		t.Fatalf("triage_only PASS revocation MUST clear stale legacy Verified* fields, got head=%q tree=%q tracked=%v",
			afterR2.VerifiedHeadSHA, afterR2.VerifiedTreeSHA, afterR2.VerifiedFileHashesTracked)
	}

	// Also verify: when HumanApproval IS present on a previously-PASS session, triage_only
	// revokes PassBinding while preserving HumanApproval and syncing legacy Verified* fields to HumanApproval.Binding.
	r3, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      ws,
		Objective:          "triage_only preserves HumanApproval binding",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(10),
	}, "", nil)
	if err != nil || r3.Verdict != types.VerdictPass {
		t.Fatalf("r3 Round 1 want PASS, got resp=%+v err=%v", r3, err)
	}
	if _, _, aerr := store.ApproveAudit(session.ApproveAuditRequest{
		AuditID:       r3.AuditID,
		Reason:        "human approved",
		PolicyVersion: gate.CurrentPolicyVersion,
		GitContext: &types.TrustedGitContext{
			Available:         true,
			InventoryComplete: true,
			HeadFullSHA:       "1111111111111111111111111111111111111111",
			HeadTreeSHA:       "2222222222222222222222222222222222222222",
			FileHashes:        map[string]string{"app.go": "ha-sig"},
		},
	}); aerr != nil {
		t.Fatalf("ApproveAudit: %v", aerr)
	}
	r3Triage, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            r3.AuditID,
		AuthorResponse:     "triage with approval",
		ReverifyScope:      types.ScopeAll,
		TriageOnly:         true,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(10),
	}, nil)
	if err != nil || r3Triage.Verdict != types.VerdictFail {
		t.Fatalf("r3 triage_only want FAIL, got resp=%+v err=%v", r3Triage, err)
	}
	afterR3, err := store.Load(r3.AuditID)
	if err != nil {
		t.Fatalf("Load after r3 triage_only: %v", err)
	}
	if afterR3.PassBinding != nil {
		t.Fatalf("triage_only must revoke PassBinding even with HumanApproval, got %+v", afterR3.PassBinding)
	}
	if afterR3.HumanApproval == nil || afterR3.VerifiedHeadSHA != "1111111111111111111111111111111111111111" {
		t.Fatalf("triage_only must preserve HumanApproval and sync legacy fields to HumanApproval.Binding, got ha=%+v head=%q",
			afterR3.HumanApproval, afterR3.VerifiedHeadSHA)
	}
}

func TestFinalizeInterruptedAuditUpdatesProgress(t *testing.T) {
	t.Parallel()
	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	locks := session.NewKeyedMutex()
	jobs := newJobManager()
	rc := newRecoveryCoordinator(store, locks, jobs, nil, nil)

	const auditID = "aud_progress_interrupted"
	now := time.Now().UTC()
	if err := store.Save(&persistence.Session{
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		AuditID:       auditID,
		Status:        types.JobInterrupted,
		AuditType:     types.AuditCodeDelivery,
		TotalRounds:   1,
		LastError:     "worker died",
		ActiveAttempt: &persistence.ActiveAttempt{AttemptID: "att_dead_prog", StartedAt: now.Add(-time.Minute)},
		Reviewers:     map[string]*persistence.ReviewerState{},
		Progress: types.ProgressSnapshot{
			AuditID:   auditID,
			Status:    types.JobRunning,
			Round:     2,
			Activity:  "running model",
			UpdatedAt: now.Add(-time.Minute),
		},
		CreatedAt: now.Add(-time.Minute),
		UpdatedAt: now.Add(-time.Minute),
	}); err != nil {
		t.Fatalf("Save: %v", err)
	}

	updated, err := rc.FinalizeInterruptedAudit(auditID)
	if err != nil {
		t.Fatalf("FinalizeInterruptedAudit: %v", err)
	}
	if updated.Progress.Status != types.JobInterrupted {
		t.Fatalf("Progress.Status = %q, want %q", updated.Progress.Status, types.JobInterrupted)
	}
	if updated.Progress.Activity != "interrupted" {
		t.Fatalf("Progress.Activity = %q, want %q", updated.Progress.Activity, "interrupted")
	}
	if !updated.Progress.UpdatedAt.Equal(updated.UpdatedAt) {
		t.Fatalf("Progress.UpdatedAt = %v, want %v", updated.Progress.UpdatedAt, updated.UpdatedAt)
	}
}

func TestDeterminismComputeCodeRevHashAndDriftedArtifactOrder(t *testing.T) {
	t.Parallel()
	t.Run("computeCodeRevHash_sorts_slices_without_mutating", func(t *testing.T) {
		gc1 := &types.TrustedGitContext{
			Available:         true,
			InventoryComplete: true,
			HeadFullSHA:       "deadbeef",
			FileHashes:        map[string]string{"b.go": "h2", "a.go": "h1"},
			DeletedFiles:      []string{"z_del.go", "a_del.go"},
			ChangedFiles:      []string{"z_chg.go", "a_chg.go"},
			DirtyFiles:        []string{"z_drt.go", "a_drt.go"},
		}
		gc2 := &types.TrustedGitContext{
			Available:         true,
			InventoryComplete: true,
			HeadFullSHA:       "deadbeef",
			FileHashes:        map[string]string{"a.go": "h1", "b.go": "h2"},
			DeletedFiles:      []string{"a_del.go", "z_del.go"},
			ChangedFiles:      []string{"a_chg.go", "z_chg.go"},
			DirtyFiles:        []string{"a_drt.go", "z_drt.go"},
		}
		h1, err := computeCodeRevHash(nil, gc1, types.DeliveryPreCommit, nil, nil, nil)
		if err != nil {
			t.Fatalf("computeCodeRevHash(gc1): %v", err)
		}
		h2, err := computeCodeRevHash(nil, gc2, types.DeliveryPreCommit, nil, nil, nil)
		if err != nil {
			t.Fatalf("computeCodeRevHash(gc2): %v", err)
		}
		if h1 != h2 {
			t.Fatalf("computeCodeRevHash depended on slice order: %s vs %s", h1, h2)
		}
		if !slices.Equal(gc1.DeletedFiles, []string{"z_del.go", "a_del.go"}) ||
			!slices.Equal(gc1.ChangedFiles, []string{"z_chg.go", "a_chg.go"}) ||
			!slices.Equal(gc1.DirtyFiles, []string{"z_drt.go", "a_drt.go"}) {
			t.Fatalf("computeCodeRevHash mutated input gitCtx slices: del=%v chg=%v drt=%v",
				gc1.DeletedFiles, gc1.ChangedFiles, gc1.DirtyFiles)
		}
	})

	t.Run("prepareReviewerOutcome_drifted_artifact_order_deterministic", func(t *testing.T) {
		ws := t.TempDir()
		d := newRoundDispatcher(testConfig(), nil, nil, engine.NewRegistry(), nil, nil, nil, nil)
		opts := roundLaunchOptions{
			artifactHashes: map[string]string{
				"z_spec.md": "expected-z",
				"a_spec.md": "expected-a",
				"m_spec.md": "expected-m",
			},
		}
		for i := 0; i < 20; i++ {
			res := &types.RoundResult{Verdict: types.VerdictPass}
			r := modelExecResult{
				alias: "m1",
				eval:  gate.EvalOutput{Result: res},
				outcome: engine.RoundOutcome{
					InspectedEvidence: []types.FileEvidence{
						{Path: "z_spec.md", ContentSHA256: "drifted"},
						{Path: "a_spec.md", ContentSHA256: "drifted"},
						{Path: "m_spec.md", ContentSHA256: "drifted"},
					},
				},
			}
			pr, _ := d.prepareReviewerOutcome(r, nil, types.AuditDesignOrPlan, 3, 1, ws, opts)
			if len(pr.latestResult.GateNotes) == 0 || !strings.Contains(pr.latestResult.GateNotes[0], `"a_spec.md"`) {
				t.Fatalf("iter %d: expected deterministic first drifted artifact \"a_spec.md\", got notes=%v", i, pr.latestResult.GateNotes)
			}
		}
	})
}

func TestJobManagerFailedSavesBoundedEvictionAndReclaim(t *testing.T) {
	t.Parallel()
	t.Run("cap_eviction_keeps_stuck_same_pid_pinned_and_reclaims_buckets", func(t *testing.T) {
		store, err := session.NewStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		jm := newJobManagerWithStore(store)
		now := time.Now().UTC()

		saveSess := func(id string, status types.JobStatus, pid int, attemptID string) {
			t.Helper()
			var aa *persistence.ActiveAttempt
			if attemptID != "" {
				aa = &persistence.ActiveAttempt{AttemptID: attemptID, StartedAt: now}
			}
			if err := store.Save(&persistence.Session{
				SchemaVersion: persistence.CurrentSessionSchemaVersion,
				AuditID:       id,
				Status:        status,
				OwnerPID:      pid,
				AuditType:     types.AuditCodeDelivery,
				ActiveAttempt: aa,
				Reviewers:     map[string]*persistence.ReviewerState{},
				CreatedAt:     now,
				UpdatedAt:     now,
			}); err != nil {
				t.Fatalf("Save(%s): %v", id, err)
			}
		}

		// Pin 2 genuinely stuck same-PID active attempts.
		saveSess("aud_pinned_1", types.JobRunning, os.Getpid(), "att_pin_1")
		saveSess("aud_pinned_2", types.JobRunning, os.Getpid(), "att_pin_2")
		jm.RecordSaveErr(nil, "aud_pinned_1", "att_pin_1", errors.New("stuck 1"))
		jm.RecordSaveErr(nil, "aud_pinned_2", "att_pin_2", errors.New("stuck 2"))

		// Populate stale entries covering all 4 eviction reasons so total crosses maxFailedSaves (2 + (maxFailedSaves - 1) = maxFailedSaves + 1):
		// missing on disk, non-JobRunning, different PID, moved-on AttemptID.
		const totalStale = maxFailedSaves - 1
		for i := 0; i < totalStale; i++ {
			id := fmt.Sprintf("aud_stale_%04d", i)
			switch i % 4 {
			case 0:
				// Missing on disk (nothing saved).
			case 1:
				saveSess(id, types.JobCompleted, os.Getpid(), "")
			case 2:
				saveSess(id, types.JobRunning, 99999999, "att_other_pid")
			case 3:
				saveSess(id, types.JobRunning, os.Getpid(), "att_newer")
			}
			jm.RecordSaveErr(nil, id, "att_old", errors.New("stale fail"))
		}

		// Sweep on the 1025th insert must evict all 1022 prior stale entries, leaving only the 2 pinned + 1 trigger entry.
		if got := jm.FailedSaveCount(); got != 3 {
			t.Fatalf("FailedSaveCount() after cap sweep = %d, want 3 (2 pinned + 1 latest)", got)
		}
		for _, pinnedID := range []string{"aud_pinned_1", "aud_pinned_2"} {
			_, _, fs, hasFS := jm.SnapshotState(pinnedID)
			if !hasFS || fs.err == nil {
				t.Fatalf("genuinely stuck same-PID %s was falsely evicted!", pinnedID)
			}
		}

		// Clear remaining pinned/last entries down to 0 and verify high-water bucket reclamation.
		jm.ClearFailedSave("aud_pinned_1")
		jm.ClearFailedSave("aud_pinned_2")
		jm.ClearFailedSave(fmt.Sprintf("aud_stale_%04d", totalStale-1))
		if got := jm.FailedSaveCount(); got != 0 {
			t.Fatalf("FailedSaveCount() after clearing remaining = %d, want 0", got)
		}
		if got := jm.ReclaimCount(); got < 1 {
			t.Fatalf("ReclaimCount() after failedSaves peak >= %d drained to 0 = %d, want >= 1", reclaimThreshold, got)
		}
	})

	t.Run("ttl_eviction_and_active_map_reclamation", func(t *testing.T) {
		store, err := session.NewStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		curTime := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
		jm := newJobManagerWithStore(store)
		jm.now = func() time.Time { return curTime }

		if err := store.Save(&persistence.Session{
			SchemaVersion: persistence.CurrentSessionSchemaVersion,
			AuditID:       "aud_ttl_completed",
			Status:        types.JobCompleted,
			OwnerPID:      os.Getpid(),
			AuditType:     types.AuditCodeDelivery,
			Reviewers:     map[string]*persistence.ReviewerState{},
		}); err != nil {
			t.Fatalf("Save completed: %v", err)
		}
		if err := store.Save(&persistence.Session{
			SchemaVersion: persistence.CurrentSessionSchemaVersion,
			AuditID:       "aud_ttl_stuck",
			Status:        types.JobRunning,
			OwnerPID:      os.Getpid(),
			AuditType:     types.AuditCodeDelivery,
			ActiveAttempt: &persistence.ActiveAttempt{AttemptID: "att_ttl_stuck", StartedAt: curTime},
			Reviewers:     map[string]*persistence.ReviewerState{},
		}); err != nil {
			t.Fatalf("Save stuck: %v", err)
		}

		jm.RecordSaveErr(nil, "aud_ttl_completed", "att_1", errors.New("old completed"))
		jm.RecordSaveErr(nil, "aud_ttl_stuck", "att_ttl_stuck", errors.New("old stuck"))

		curTime = curTime.Add(failedSaveTTL + time.Minute)
		jm.RecordSaveErr(nil, "aud_ttl_trigger", "att_trig", errors.New("trigger ttl sweep"))

		if _, _, _, hasCompleted := jm.SnapshotState("aud_ttl_completed"); hasCompleted {
			t.Fatalf("TTL-expired completed audit was not evicted")
		}
		if _, _, _, hasStuck := jm.SnapshotState("aud_ttl_stuck"); !hasStuck {
			t.Fatalf("genuinely stuck same-PID audit should remain pinned past TTL")
		}

		// High-water active map bucket reclamation.
		reclaimsBefore := jm.ReclaimCount()
		jobs := make([]*activeJob, 0, reclaimThreshold)
		for i := 0; i < reclaimThreshold; i++ {
			id := fmt.Sprintf("aud_act_peak_%d", i)
			j := &activeJob{attemptID: "att", done: make(chan struct{})}
			jm.Register(id, j)
			jobs = append(jobs, j)
		}
		if got := jm.ActiveCount(); got != reclaimThreshold {
			t.Fatalf("ActiveCount = %d, want %d", got, reclaimThreshold)
		}
		for i, j := range jobs {
			jm.Complete(fmt.Sprintf("aud_act_peak_%d", i), j)
		}
		if got := jm.ActiveCount(); got != 0 {
			t.Fatalf("ActiveCount after completing all = %d, want 0", got)
		}
		if got := jm.ReclaimCount(); got != reclaimsBefore+1 {
			t.Fatalf("ReclaimCount after active peak drain = %d, want %d", got, reclaimsBefore+1)
		}
	})

	t.Run("two_independent_services_sharing_sessions_dir_same_pid", func(t *testing.T) {
		sharedDir := t.TempDir()
		store1, err := session.NewStore(sharedDir)
		if err != nil {
			t.Fatalf("NewStore 1: %v", err)
		}
		store2, err := session.NewStore(sharedDir)
		if err != nil {
			t.Fatalf("NewStore 2: %v", err)
		}
		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				return fakeValidatedOutcome(req, testPassResult("ok"), nil, testPassCmds(), nil, nil)
			},
		})
		svc1 := New(testConfig(), store1, reg, prompts.NewBuilder(""))
		svc2 := New(testConfig(), store2, reg, prompts.NewBuilder(""))

		now := time.Now().UTC()
		// svc1 has a genuinely stuck same-PID attempt on disk + stale entries moved/completed by svc2.
		if err := store1.Save(&persistence.Session{
			SchemaVersion: persistence.CurrentSessionSchemaVersion,
			AuditID:       "aud_shared_stuck",
			Status:        types.JobRunning,
			OwnerPID:      os.Getpid(),
			AuditType:     types.AuditCodeDelivery,
			ActiveAttempt: &persistence.ActiveAttempt{AttemptID: "att_svc1_stuck", StartedAt: now},
			Reviewers:     map[string]*persistence.ReviewerState{},
		}); err != nil {
			t.Fatalf("Save stuck: %v", err)
		}
		svc1.jobs.RecordSaveErr(nil, "aud_shared_stuck", "att_svc1_stuck", errors.New("svc1 stuck"))

		// svc2 writes completed and moved-attempt sessions to the SAME sessionsDir in the same PID.
		const total = maxFailedSaves + 10
		for i := 0; i < total; i++ {
			id := fmt.Sprintf("aud_shared_%04d", i)
			status := types.JobCompleted
			attempt := ""
			if i%2 == 0 {
				status = types.JobRunning
				attempt = "att_svc2_newer"
			}
			var aa *persistence.ActiveAttempt
			if attempt != "" {
				aa = &persistence.ActiveAttempt{AttemptID: attempt, StartedAt: now}
			}
			if err := store2.Save(&persistence.Session{
				SchemaVersion: persistence.CurrentSessionSchemaVersion,
				AuditID:       id,
				Status:        status,
				OwnerPID:      os.Getpid(),
				AuditType:     types.AuditCodeDelivery,
				ActiveAttempt: aa,
				Reviewers:     map[string]*persistence.ReviewerState{},
			}); err != nil {
				t.Fatalf("store2.Save(%s): %v", id, err)
			}
			svc1.jobs.RecordSaveErr(nil, id, "att_svc1_old", errors.New("old svc1 err"))
		}

		// Concurrently mutate sessions through svc2 while svc1 triggers another sweep under -race.
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				id := fmt.Sprintf("aud_shared_%04d", i)
				_, _ = svc2.Cancel(id)
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				svc1.jobs.RecordSaveErr(nil, fmt.Sprintf("aud_shared_trig_%d", i), "att_trig", errors.New("trig"))
			}
		}()
		wg.Wait()

		// svc1's genuinely stuck entry stays pinned; moved/completed entries on svc2 are evicted.
		if _, _, fs, hasFS := svc1.jobs.SnapshotState("aud_shared_stuck"); !hasFS || fs.err == nil {
			t.Fatalf("svc1's genuinely stuck audit should remain pinned")
		}
		if _, _, _, hasMoved := svc1.jobs.SnapshotState("aud_shared_0000"); hasMoved {
			t.Fatalf("svc1 failed to evict audit whose ActiveAttempt moved under svc2 in same PID")
		}
		if _, _, _, hasComp := svc1.jobs.SnapshotState("aud_shared_0001"); hasComp {
			t.Fatalf("svc1 failed to evict audit completed under svc2 in same PID")
		}
	})
}

func TestTwoServiceSamePIDCancelSaveFailureDoesNotPoisonNonOwnerReverify(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\nfunc OK() bool { return true }\n"})
	sbTmp, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	appSHA, err := sbTmp.HashWorkspaceFile("app.go")
	if err != nil {
		t.Fatalf("HashWorkspaceFile: %v", err)
	}

	sessDir := t.TempDir()
	storeA, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore A: %v", err)
	}
	storeB, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore B: %v", err)
	}

	started := make(chan struct{})
	release := make(chan struct{})
	regA := engine.NewRegistry()
	regA.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			close(started)
			<-release
			res := &types.RoundResult{
				Verdict: types.VerdictPass,
				Summary: "live pass",
				DerivedInvariants: []types.DerivedInvariant{
					{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"},
				},
				Stage1PlanChecks: []types.Stage1Check{
					{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"},
				},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			}
			ev := []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 2, Source: "read_file", ContentSHA256: appSHA}}
			return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
		},
	})
	regB := engine.NewRegistry()
	regB.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			return engine.RoundOutcome{}, errors.New("svcB engine must never be invoked for svcA's running audit")
		},
	})

	svcA := New(testConfig(), storeA, regA, prompts.NewBuilder(""))
	svcB := New(testConfig(), storeB, regB, prompts.NewBuilder(""))

	startResp, err := svcA.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      ws,
		Objective:          "two-service same-pid cancel save failure",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(0),
	}, "", nil)
	if err != nil {
		t.Fatalf("svcA.StartAudit: %v", err)
	}
	<-started

	unlockSave := blockSessionSaveForTest(t, sessDir, filepath.Join(sessDir, startResp.AuditID+".json"))
	_, cancelErr := svcB.Cancel(startResp.AuditID)
	if cancelErr == nil {
		unlockSave()
		close(release)
		t.Fatalf("expected svcB.Cancel to return save error while disk saves are blocked")
	}
	unlockSave()

	if _, _, fs, hasFS := svcB.jobs.SnapshotState(startResp.AuditID); hasFS {
		close(release)
		t.Fatalf("non-owner svcB.Cancel must NOT poison svcB.jobs.failedSaves, got %+v", fs)
	}

	_, revErr := svcB.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            startResp.AuditID,
		AuthorResponse:     "must be rejected while svcA is running",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(2),
	}, nil)
	if revErr == nil || !strings.Contains(revErr.Error(), "currently running") {
		close(release)
		t.Fatalf("expected svcB.Reverify to be rejected as currently running, got err=%v", revErr)
	}

	close(release)
	finalResp, err := svcA.GetStatus(context.Background(), startResp.AuditID, 5, nil)
	if err != nil {
		t.Fatalf("svcA.GetStatus: %v", err)
	}
	if finalResp.Status != types.JobCompleted || finalResp.Verdict != types.VerdictPass {
		t.Fatalf("expected svcA live attempt to complete cleanly to PASS, got status=%s verdict=%s err=%q",
			finalResp.Status, finalResp.Verdict, finalResp.Error)
	}
}

func TestRecoveryCancelPreSaveReservationLeavesNoOrphanFiles(t *testing.T) {
	t.Parallel()
	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	locks := session.NewKeyedMutex()
	jobs := newJobManagerWithStore(store)
	rc := newRecoveryCoordinator(store, locks, jobs, func() time.Duration { return 50 * time.Millisecond }, nil)

	const auditID = "aud_presave_cancel"
	prepCtx, prepCancel := context.WithCancel(context.Background())
	placeholder := newPlaceholderJob(auditID, "att_presave_1", "starting verification audit", prepCancel)
	if _, _, err := jobs.Reserve(auditID, placeholder); err != nil {
		prepCancel()
		t.Fatalf("Reserve: %v", err)
	}
	go func() {
		<-prepCtx.Done()
		jobs.Complete(auditID, placeholder)
		close(placeholder.done)
	}()

	resp, err := rc.Cancel(auditID)
	if err != nil {
		t.Fatalf("Cancel pre-save reservation failed: %v", err)
	}
	if resp == nil || resp.AuditID != auditID || resp.Status != types.JobCancelled {
		t.Fatalf("Cancel pre-save response = %+v, want AuditID=%s Status=cancelled", resp, auditID)
	}
	if !placeholder.isCancelled() || !errors.Is(prepCtx.Err(), context.Canceled) {
		t.Fatalf("expected placeholder and prepCtx cancelled, got cancelled=%v err=%v", placeholder.isCancelled(), prepCtx.Err())
	}
	if _, _, fs, hasFS := jobs.SnapshotState(auditID); hasFS {
		t.Fatalf("pre-save Cancel must not record failedSave, got %+v", fs)
	}
	entries, rerr := os.ReadDir(sessDir)
	if rerr != nil {
		t.Fatalf("ReadDir: %v", rerr)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, ent := range entries {
			names = append(names, ent.Name())
		}
		t.Fatalf("pre-save Cancel left orphan files on disk: %v", names)
	}
	if locks.Len() != 0 || store.ActiveLockCount() != 0 {
		t.Fatalf("locks not evicted: locks.Len=%d store=%d", locks.Len(), store.ActiveLockCount())
	}

	// Nonexistent audit with NO active reservation must still fail cleanly without orphan files.
	if _, err := rc.Cancel("aud_nonexistent_no_job"); err == nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Cancel nonexistent without job expected os.ErrNotExist, got %v", err)
	}
	entries, rerr = os.ReadDir(sessDir)
	if rerr != nil {
		t.Fatalf("ReadDir after nonexistent Cancel: %v", rerr)
	}
	if len(entries) != 0 {
		t.Fatalf("nonexistent Cancel created orphan files: %+v", entries)
	}
}

func TestLateWorkerFailureUpdatesDirectDisagreements(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	newTwoModelPassSession := func(substantiveRound, maxRounds int) *persistence.Session {
		return &persistence.Session{
			AuditID:          "aud_late_disagree",
			Status:           types.JobCompleted,
			AuditType:        types.AuditCodeDelivery,
			SubstantiveRound: substantiveRound,
			MaxRounds:        maxRounds,
			LatestVerdict:    types.VerdictPass,
			PassBinding:      &types.PassBinding{PolicyVersion: gate.CurrentPolicyVersion, EvidenceDigest: "dig"},
			ReviewerOrder:    []string{"m1", "m2"},
			Reviewers: map[string]*persistence.ReviewerState{
				"m1": {
					LatestVerdict: types.VerdictPass,
					LatestResult:  &types.RoundResult{Verdict: types.VerdictPass},
				},
				"m2": {
					LatestVerdict: types.VerdictPass,
					LatestResult:  &types.RoundResult{Verdict: types.VerdictPass},
				},
			},
			LatestReport: &types.SynthesizedReport{
				AggregateVerdict: types.VerdictPass,
				PerModelVerdicts: map[string]types.Verdict{
					"m1": types.VerdictPass,
					"m2": types.VerdictPass,
				},
				PerModelResults: map[string]*types.RoundResult{
					"m1": {Verdict: types.VerdictPass},
					"m2": {Verdict: types.VerdictPass},
				},
				DirectDisagreements: []types.Disagreement{},
			},
		}
	}

	t.Run("one_model_downgraded_to_fail_emits_overall_verdict_disagreement", func(t *testing.T) {
		sess := newTwoModelPassSession(1, 3)
		lateResults := []modelExecResult{{
			alias: "m1",
			outcome: engine.RoundOutcome{
				ExecutedCmds: []types.ExecutedCommandResult{{
					CommandID: "test", Command: []string{"go", "test", "./..."}, Status: "executed", ExitCode: 1,
				}},
			},
		}}
		if !backfillLateWorker(sess, lateResults, types.RoundTelemetry{}, "att_late", now) {
			t.Fatalf("expected backfillLateWorker to report update")
		}
		if sess.LatestVerdict != types.VerdictFail || sess.LatestReport.AggregateVerdict != types.VerdictFail {
			t.Fatalf("expected FAIL aggregate verdict, got session=%q report=%q", sess.LatestVerdict, sess.LatestReport.AggregateVerdict)
		}
		if sess.LatestReport.PerModelVerdicts["m1"] != types.VerdictFail || sess.LatestReport.PerModelVerdicts["m2"] != types.VerdictPass {
			t.Fatalf("unexpected PerModelVerdicts: %+v", sess.LatestReport.PerModelVerdicts)
		}
		if len(sess.LatestReport.DirectDisagreements) != 1 {
			t.Fatalf("expected 1 DirectDisagreement, got %+v", sess.LatestReport.DirectDisagreements)
		}
		d := sess.LatestReport.DirectDisagreements[0]
		if d.Area != "overall_verdict" || d.ModelVerdicts["m1"] != types.VerdictFail || d.ModelVerdicts["m2"] != types.VerdictPass || d.Note == "" {
			t.Fatalf("unexpected overall_verdict Disagreement: %+v", d)
		}
	})

	t.Run("one_model_downgraded_to_escalate_at_max_rounds_emits_overall_verdict_disagreement", func(t *testing.T) {
		sess := newTwoModelPassSession(3, 3)
		lateResults := []modelExecResult{{
			alias: "m1",
			outcome: engine.RoundOutcome{
				ExecutedCmds: []types.ExecutedCommandResult{{
					CommandID: "test", Command: []string{"go", "test", "./..."}, Status: "executed", ExitCode: 1,
				}},
			},
		}}
		if !backfillLateWorker(sess, lateResults, types.RoundTelemetry{}, "att_late", now) {
			t.Fatalf("expected backfillLateWorker to report update")
		}
		if sess.LatestVerdict != types.VerdictEscalate || sess.LatestReport.AggregateVerdict != types.VerdictEscalate {
			t.Fatalf("expected ESCALATE aggregate verdict, got session=%q report=%q", sess.LatestVerdict, sess.LatestReport.AggregateVerdict)
		}
		if len(sess.LatestReport.DirectDisagreements) != 1 {
			t.Fatalf("expected 1 DirectDisagreement, got %+v", sess.LatestReport.DirectDisagreements)
		}
		d := sess.LatestReport.DirectDisagreements[0]
		if d.Area != "overall_verdict" || d.ModelVerdicts["m1"] != types.VerdictEscalate || d.ModelVerdicts["m2"] != types.VerdictPass {
			t.Fatalf("unexpected overall_verdict Disagreement for ESCALATE: %+v", d)
		}
	})

	t.Run("both_models_downgraded_removes_stale_overall_verdict_disagreement", func(t *testing.T) {
		sess := newTwoModelPassSession(1, 3)
		sess.LatestReport.DirectDisagreements = []types.Disagreement{{
			Area:          "overall_verdict",
			ModelVerdicts: map[string]types.Verdict{"m1": types.VerdictFail, "m2": types.VerdictPass},
			Note:          "stale",
		}}
		lateResults := []modelExecResult{
			{
				alias: "m1",
				outcome: engine.RoundOutcome{
					ExecutedCmds: []types.ExecutedCommandResult{{
						CommandID: "test", Command: []string{"go", "test", "./..."}, Status: "executed", ExitCode: 1,
					}},
				},
			},
			{
				alias: "m2",
				outcome: engine.RoundOutcome{
					ExecutedCmds: []types.ExecutedCommandResult{{
						CommandID: "vet", Command: []string{"go", "vet", "./..."}, Status: "executed", ExitCode: 1,
					}},
				},
			},
		}
		if !backfillLateWorker(sess, lateResults, types.RoundTelemetry{}, "att_late", now) {
			t.Fatalf("expected backfillLateWorker to report update")
		}
		if sess.LatestReport.PerModelVerdicts["m1"] != types.VerdictFail || sess.LatestReport.PerModelVerdicts["m2"] != types.VerdictFail {
			t.Fatalf("expected both models FAIL, got %+v", sess.LatestReport.PerModelVerdicts)
		}
		for _, d := range sess.LatestReport.DirectDisagreements {
			if d.Area == "overall_verdict" {
				t.Fatalf("expected stale overall_verdict disagreement removed when both models FAIL, got %+v", sess.LatestReport.DirectDisagreements)
			}
		}
	})
}
