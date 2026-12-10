package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func TestPhase5SustainedMultiSessionEngineeringIntelligenceStress(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping heavy stress/scale test in -short mode; covered by linux-full & ci-full")
	}
	ctx := context.Background()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeAutonomous
	cfg.Autonomy.AllowWrites = true

	const numShards = 4
	workspaces := make([]string, numShards)
	wsHashes := make([]string, numShards)
	for i := 0; i < numShards; i++ {
		ws := t.TempDir()
		appCode := fmt.Sprintf("package app\n\nfunc Run%d() string { return \"bug_v1\" }\n", i)
		helperCode := fmt.Sprintf("package app\n\nfunc Helper%d(x int) int { return x + %d }\n", i, i)
		if i == 0 {
			// Exercise both Git-backed fast path and non-Git workspaces concurrently.
			initTestGitWorkspace(t, ws, map[string]string{
				"app.go":    appCode,
				"helper.go": helperCode,
			})
		} else {
			if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte(appCode), 0o600); err != nil {
				t.Fatalf("write app.go shard %d: %v", i, err)
			}
			if err := os.WriteFile(filepath.Join(ws, "helper.go"), []byte(helperCode), 0o600); err != nil {
				t.Fatalf("write helper.go shard %d: %v", i, err)
			}
		}
		workspaces[i] = ws
		_, h, err := config.WorkspaceIdentity(ws)
		if err != nil {
			t.Fatalf("WorkspaceIdentity(%d): %v", i, err)
		}
		wsHashes[i] = h
	}

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if strings.Contains(req.UserPrompt, "cancel-burst") {
				select {
				case <-ctx.Done():
					return engine.RoundOutcome{}, ctx.Err()
				case <-time.After(150 * time.Millisecond):
				}
			}
			ev := []types.FileEvidence{testFileEvidence(t, req.Sandbox.Root(), "app.go", 1, 3)}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "Stress fixture failing finding",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "handle boundary", Status: "MISSING", Evidence: "app.go:1-3"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Location: "app.go:3",
					Summary:  "Stress finding in app.go",
					Status:   types.StatusOpen,
				}},
			}
			return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))

	// Seed pinned shard sessions (separate audit IDs for Decide vs Tasks so CollabState.Revision doesn't race across groups while sharing the same workspace KG) + initial KG sync + initial KG-pinned decision.
	decideAuditIDs := make([]string, numShards)
	taskAuditIDs := make([]string, numShards)
	for i := 0; i < numShards; i++ {
		if _, err := svc.Project(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionSync,
			WorkspacePath: workspaces[i],
		}, nil); err != nil {
			t.Fatalf("initial Project(sync shard %d): %v", i, err)
		}
		stDec, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: workspaces[i],
			Objective:     fmt.Sprintf("Pinned decide shard %d baseline audit", i),
			AuditType:     types.AuditGeneralArtifact,
			ArtifactPaths: []string{"app.go"},
			CallerFamily:  "anthropic",
			Models:        []string{"codex-gpt"},
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if err != nil || stDec.Status != types.JobCompleted {
			t.Fatalf("StartAudit pinned decide shard %d: resp=%+v err=%v", i, stDec, err)
		}
		decideAuditIDs[i] = stDec.AuditID

		stTask, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: workspaces[i],
			Objective:     fmt.Sprintf("Pinned task shard %d baseline audit", i),
			AuditType:     types.AuditGeneralArtifact,
			ArtifactPaths: []string{"app.go"},
			CallerFamily:  "anthropic",
			Models:        []string{"codex-gpt"},
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if err != nil || stTask.Status != types.JobCompleted {
			t.Fatalf("StartAudit pinned task shard %d: resp=%+v err=%v", i, stTask, err)
		}
		taskAuditIDs[i] = stTask.AuditID

		if _, verr := svc.Findings(ctx, transport.FindingsRequest{
			Action:  "validate",
			AuditID: stTask.AuditID,
		}); verr != nil {
			t.Fatalf("initial task Findings(validate) shard %d: %v", i, verr)
		}

		if _, err := svc.Decide(ctx, transport.DecideRequest{
			Action:     "record",
			AuditID:    stDec.AuditID,
			FindingIDs: []string{"F-001"},
			Outcome:    types.DecisionAccept,
			Rationale:  fmt.Sprintf("Initial pinned decision for shard %d", i),
		}); err != nil {
			t.Fatalf("initial Decide shard %d: %v", i, err)
		}
		if _, err := svc.Decide(ctx, transport.DecideRequest{
			Action:     "record",
			AuditID:    stTask.AuditID,
			FindingIDs: []string{"F-001"},
			Outcome:    types.DecisionAccept,
			Rationale:  fmt.Sprintf("Initial pinned task decision for shard %d", i),
		}); err != nil {
			t.Fatalf("initial task Decide shard %d: %v", i, err)
		}
	}

	// Helper to backdate an existing collab sidecar's UpdatedAt alongside session UpdatedAt
	// during quiescent test setup/teardown so GC treats the audit as genuinely aged.
	ageCollabSidecar := func(auditID string, ts time.Time) {
		t.Helper()
		collabPath := filepath.Join(sessionsDir, "collab", auditID+".json")
		raw, rerr := os.ReadFile(collabPath)
		if rerr != nil {
			if errors.Is(rerr, os.ErrNotExist) {
				return
			}
			t.Fatalf("read collab sidecar %s: %v", auditID, rerr)
		}
		var st persistence.CollabState
		if uerr := json.Unmarshal(raw, &st); uerr != nil {
			t.Fatalf("unmarshal collab sidecar %s: %v", auditID, uerr)
		}
		st.UpdatedAt = ts
		out, merr := json.MarshalIndent(&st, "", "  ")
		if merr != nil {
			t.Fatalf("marshal collab sidecar %s: %v", auditID, merr)
		}
		if werr := os.WriteFile(collabPath, out, 0o600); werr != nil {
			t.Fatalf("write aged collab sidecar %s: %v", auditID, werr)
		}
	}

	// Seed an initial pool of expired unpinned sessions so GC archives real historical data during the run.
	const seededExpired = 6
	expiredIDs := make([]string, 0, seededExpired)
	oldTime := time.Now().UTC().Add(-24 * time.Hour)
	for i := 0; i < seededExpired; i++ {
		st, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: workspaces[i%numShards],
			Objective:     fmt.Sprintf("Seeded expired unpinned audit %d", i),
			AuditType:     types.AuditGeneralArtifact,
			ArtifactPaths: []string{"app.go"},
			CallerFamily:  "anthropic",
			Models:        []string{"codex-gpt"},
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if err != nil {
			t.Fatalf("StartAudit seeded expired %d: %v", i, err)
		}
		if _, err := store.Update(st.AuditID, func(s *persistence.Session) error {
			s.UpdatedAt = oldTime
			return nil
		}); err != nil {
			t.Fatalf("age seeded expired %s: %v", st.AuditID, err)
		}
		ageCollabSidecar(st.AuditID, oldTime)
		expiredIDs = append(expiredIDs, st.AuditID)
	}

	// Capture steady-state goroutine baseline after setup settles.
	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	errCh := make(chan error, 128)
	recordErr := func(err error) {
		if err != nil {
			errCh <- err
		}
	}

	var (
		archivedMu sync.Mutex
		archived   = append([]string{}, expiredIDs...)
		workersWG  sync.WaitGroup
		gcWG       sync.WaitGroup
		startGate  = make(chan struct{})
		stopGC     = make(chan struct{})
		gcRuns     atomic.Int32
	)

	// Group E: Periodic Session GC running concurrently with active orchestrator/KG/task mutations.
	gcWG.Add(1)
	go func() {
		defer gcWG.Done()
		<-startGate
		ticker := time.NewTicker(25 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopGC:
				return
			case <-ticker.C:
				if _, gerr := session.RunSessionGC(sessionsDir, session.GCOptions{
					MaxAge:  time.Hour,
					Archive: true,
					Now:     time.Now().UTC(),
				}); gerr != nil {
					recordErr(fmt.Errorf("periodic RunSessionGC failed: %w", gerr))
					return
				}
				gcRuns.Add(1)
			}
		}
	}()

	// Group A: Audit lifecycle + intentional Cancel bursts + dynamic expired-unpinned session generation.
	for w := 0; w < numShards; w++ {
		workersWG.Add(1)
		go func(shard int) {
			defer workersWG.Done()
			<-startGate
			ws := workspaces[shard]
			for iter := 0; iter < 4; iter++ {
				// 1. Complete a short unpinned audit, read GetStatus, and age half of them for dynamic GC archival.
				st, err := svc.StartAudit(ctx, transport.StartAuditRequest{
					WorkspacePath: ws,
					Objective:     fmt.Sprintf("Stress lifecycle shard=%d iter=%d", shard, iter),
					AuditType:     types.AuditGeneralArtifact,
					ArtifactPaths: []string{"app.go"},
					CallerFamily:  "anthropic",
					Models:        []string{"codex-gpt"},
					WaitSeconds:   intPtr(10),
				}, "", nil)
				if err != nil {
					recordErr(fmt.Errorf("shard %d iter %d StartAudit: %w", shard, iter, err))
					return
				}
				if _, gerr := svc.GetStatus(ctx, st.AuditID, 0, nil); gerr != nil {
					recordErr(fmt.Errorf("shard %d iter %d GetStatus: %w", shard, iter, gerr))
					return
				}
				if iter%2 == 0 {
					if _, uerr := store.Update(st.AuditID, func(s *persistence.Session) error {
						s.UpdatedAt = oldTime
						return nil
					}); uerr == nil {
						archivedMu.Lock()
						archived = append(archived, st.AuditID)
						archivedMu.Unlock()
					}
				}

				// 2. Launch async audit and hammer intentional Cancel + GetStatus concurrently.
				cStart, cerr := svc.StartAudit(ctx, transport.StartAuditRequest{
					WorkspacePath: ws,
					Objective:     fmt.Sprintf("cancel-burst shard=%d iter=%d", shard, iter),
					AuditType:     types.AuditGeneralArtifact,
					ArtifactPaths: []string{"app.go"},
					CallerFamily:  "anthropic",
					Models:        []string{"codex-gpt"},
					WaitSeconds:   intPtr(0),
				}, "", nil)
				if cerr != nil {
					recordErr(fmt.Errorf("shard %d iter %d async StartAudit: %w", shard, iter, cerr))
					return
				}
				var cwg sync.WaitGroup
				cwg.Add(2)
				go func(aid string) {
					defer cwg.Done()
					if _, xerr := svc.Cancel(aid); xerr != nil {
						recordErr(fmt.Errorf("Cancel(%s): %w", aid, xerr))
					}
				}(cStart.AuditID)
				go func(aid string) {
					defer cwg.Done()
					if _, xerr := svc.GetStatus(ctx, aid, 5, nil); xerr != nil {
						recordErr(fmt.Errorf("GetStatus after cancel(%s): %w", aid, xerr))
					}
				}(cStart.AuditID)
				cwg.Wait()
			}
		}(w)
	}

	// Group B: Concurrent verify_project (sync + query + understand) across all shards.
	for w := 0; w < numShards*2; w++ {
		workersWG.Add(1)
		go func(workerID int) {
			defer workersWG.Done()
			<-startGate
			shard := workerID % numShards
			ws := workspaces[shard]
			for iter := 0; iter < 4; iter++ {
				if workerID%2 == 0 {
					// Writers retry cleanly ONLY on optimistic CAS contention (ErrKnowledgeGenerationMismatch).
					var syncErr error
					for attempt := 0; attempt < 5; attempt++ {
						_, syncErr = svc.Project(ctx, transport.ProjectRequest{
							Action:        transport.ProjectActionSync,
							WorkspacePath: ws,
						}, nil)
						if syncErr == nil || !errors.Is(syncErr, session.ErrKnowledgeGenerationMismatch) {
							break
						}
					}
					if syncErr != nil {
						recordErr(fmt.Errorf("worker %d Project(sync): %w", workerID, syncErr))
						return
					}
				}
				if _, qerr := svc.Project(ctx, transport.ProjectRequest{
					Action:        transport.ProjectActionQuery,
					WorkspacePath: ws,
					QueryKind:     types.QueryBlastRadius,
					TargetPaths:   []string{"app.go"},
				}, nil); qerr != nil {
					recordErr(fmt.Errorf("worker %d Project(query blast): %w", workerID, qerr))
					return
				}
				if _, qerr := svc.Project(ctx, transport.ProjectRequest{
					Action:        transport.ProjectActionQuery,
					WorkspacePath: ws,
					QueryKind:     types.QueryDecisionsForScope,
					TargetPaths:   []string{"app.go"},
				}, nil); qerr != nil {
					recordErr(fmt.Errorf("worker %d Project(query decisions): %w", workerID, qerr))
					return
				}
				if _, uerr := svc.Project(ctx, transport.ProjectRequest{
					Action:        transport.ProjectActionUnderstand,
					WorkspacePath: ws,
					UseModel:      false,
				}, nil); uerr != nil {
					recordErr(fmt.Errorf("worker %d Project(understand): %w", workerID, uerr))
					return
				}
			}
		}(w)
	}

	// Group C: Concurrent verify_decide (record -> Knowledge Graph indexing) against pinned audits.
	for w := 0; w < numShards; w++ {
		workersWG.Add(1)
		go func(shard int) {
			defer workersWG.Done()
			<-startGate
			aid := decideAuditIDs[shard]
			for iter := 0; iter < 4; iter++ {
				_, derr := svc.Decide(ctx, transport.DecideRequest{
					Action:         "record",
					AuditID:        aid,
					FindingIDs:     []string{"F-001"},
					Outcome:        types.DecisionAccept,
					Rationale:      fmt.Sprintf("Concurrent stress decision shard=%d iter=%d", shard, iter),
					IdempotencyKey: fmt.Sprintf("stress-dec-%d-%d", shard, iter),
				})
				if derr != nil {
					recordErr(fmt.Errorf("shard %d iter %d Decide(record): %w", shard, iter, derr))
					return
				}
			}
		}(w)
	}

	// Group D: Concurrent verify_tasks (create -> plan -> execute -> rollback), 1 pipeline per workspace shard.
	for w := 0; w < numShards; w++ {
		workersWG.Add(1)
		go func(shard int) {
			defer workersWG.Done()
			<-startGate
			aid := taskAuditIDs[shard]
			for iter := 0; iter < 3; iter++ {
				created, err := svc.Tasks(ctx, transport.TasksRequest{
					Action:           "create",
					AuditID:          aid,
					Title:            fmt.Sprintf("Stress task shard=%d iter=%d", shard, iter),
					FindingIDs:       []string{"F-001"},
					AffectedFiles:    []string{"helper.go"},
					VerificationMode: types.TaskVerifyIndependentReviewOnly,
					IdempotencyKey:   fmt.Sprintf("stress-tsk-create-%d-%d", shard, iter),
				})
				if err != nil {
					recordErr(fmt.Errorf("shard %d iter %d Tasks(create): %w", shard, iter, err))
					return
				}
				edits := []types.FileEditOp{{
					Path:    "helper.go",
					Action:  "modify",
					Content: fmt.Sprintf("package app\n\nfunc Helper%d(x int) int { return x + %d }\n", shard, shard+iter+100),
				}}
				planned, err := svc.Tasks(ctx, transport.TasksRequest{
					Action:           "plan",
					AuditID:          aid,
					TaskID:           created.Task.ID,
					ExpectedRevision: created.Task.Revision,
					Edits:            edits,
					Reason:           "stress plan edit",
					IdempotencyKey:   fmt.Sprintf("stress-tsk-plan-%d-%d", shard, iter),
				})
				if err != nil {
					recordErr(fmt.Errorf("shard %d iter %d Tasks(plan): %w", shard, iter, err))
					return
				}
				executed, err := svc.Tasks(ctx, transport.TasksRequest{
					Action:           "execute",
					AuditID:          aid,
					TaskID:           planned.Task.ID,
					ExpectedRevision: planned.Task.Revision,
					IdempotencyKey:   fmt.Sprintf("stress-tsk-exec-%d-%d", shard, iter),
				})
				if err != nil {
					recordErr(fmt.Errorf("shard %d iter %d Tasks(execute): %w", shard, iter, err))
					return
				}
				rolled, err := svc.Tasks(ctx, transport.TasksRequest{
					Action:           "rollback",
					AuditID:          aid,
					TaskID:           executed.Task.ID,
					ExpectedRevision: executed.Task.Revision,
					Reason:           "stress rollback edit",
					IdempotencyKey:   fmt.Sprintf("stress-tsk-rb-%d-%d", shard, iter),
				})
				if err != nil {
					recordErr(fmt.Errorf("shard %d iter %d Tasks(rollback): %w", shard, iter, err))
					return
				}
				if rolled.ActiveExecution == nil || rolled.ActiveExecution.Status != types.TaskExecRolledBack {
					recordErr(fmt.Errorf("shard %d iter %d rollback status = %+v, want ROLLED_BACK", shard, iter, rolled.ActiveExecution))
					return
				}
			}
		}(w)
	}

	close(startGate)
	workersWG.Wait()
	close(stopGC)
	gcWG.Wait()

	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}

	// Wait for jobs & locks to reach complete quiescence.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if svc.jobs.ActiveCount() == 0 && svc.locks.Len() == 0 && store.ActiveLockCount() == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := svc.jobs.ActiveCount(); got != 0 {
		t.Fatalf("svc.jobs.ActiveCount() = %d after quiescence, want 0", got)
	}
	if got := svc.locks.Len(); got != 0 {
		t.Fatalf("svc.locks.Len() = %d after quiescence, want 0", got)
	}
	if got := store.ActiveLockCount(); got != 0 {
		t.Fatalf("store.ActiveLockCount() = %d after quiescence, want 0", got)
	}

	// Age collab sidecars for dynamically aged audits under quiescence before final GC pass
	// so both session and sidecar timestamps reflect expired unpinned history.
	archivedMu.Lock()
	for _, aid := range archived {
		ageCollabSidecar(aid, oldTime)
	}
	archivedMu.Unlock()

	// Run final quiescent GC pass to ensure all aged unpinned sessions are archived cleanly.
	if _, err := session.RunSessionGC(sessionsDir, session.GCOptions{
		MaxAge:  time.Hour,
		Archive: true,
		Now:     time.Now().UTC(),
	}); err != nil {
		t.Fatalf("final RunSessionGC: %v", err)
	}
	if gcRuns.Load() == 0 {
		t.Log("note: periodic GC loop completed before first ticker firing; final quiescent GC verified")
	}

	// Assert bounded goroutine count after quiescence + runtime.GC().
	const maxAllowedGoroutineDelta = 8
	var finalGoroutines int
	goroutineDeadline := time.Now().Add(2 * time.Second)
	for {
		runtime.GC()
		finalGoroutines = runtime.NumGoroutine()
		if finalGoroutines <= baseGoroutines+maxAllowedGoroutineDelta || time.Now().After(goroutineDeadline) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if finalGoroutines > baseGoroutines+maxAllowedGoroutineDelta {
		t.Fatalf("goroutine leak detected: base=%d final=%d (allowed <= %d)",
			baseGoroutines, finalGoroutines, baseGoroutines+maxAllowedGoroutineDelta)
	}

	// Assert zero orphaned .bundle.tmp files in sessionsDir/archive.
	archiveDir := filepath.Join(sessionsDir, "archive")
	if _, err := os.Stat(archiveDir); err == nil {
		var tmpFiles []string
		if walkErr := filepath.WalkDir(archiveDir, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			if !d.IsDir() && strings.HasSuffix(d.Name(), ".bundle.tmp") {
				tmpFiles = append(tmpFiles, p)
			}
			return nil
		}); walkErr != nil {
			t.Fatalf("walk archiveDir: %v", walkErr)
		}
		if len(tmpFiles) > 0 {
			t.Fatalf("found orphaned .bundle.tmp files: %v", tmpFiles)
		}
	}

	// Assert zero orphaned active exec_*.json execution lease locks after completion.
	locksDir := filepath.Join(sessionsDir, "locks")
	if entries, err := os.ReadDir(locksDir); err == nil {
		for _, ent := range entries {
			if !ent.IsDir() && strings.HasPrefix(ent.Name(), "exec_") && strings.HasSuffix(ent.Name(), ".json") {
				t.Fatalf("found orphaned execution lease lock file %q in %s", ent.Name(), locksDir)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ReadDir(%s): %v", locksDir, err)
	}
	if quarantined, releasedDead, rerr := svc.ExecutionLeaseStore().RecoverAllLeases(); rerr != nil {
		t.Fatalf("RecoverAllLeases after quiescence: %v", rerr)
	} else if len(quarantined) != 0 || len(releasedDead) != 0 {
		t.Fatalf("expected zero lingering/quarantined leases after quiescence, got quarantined=%+v released=%+v", quarantined, releasedDead)
	}

	// Assert active pinned sessions & Knowledge Graph decisions remain intact and readable.
	for i := 0; i < numShards; i++ {
		decAID := decideAuditIDs[i]
		if sess, err := store.Load(decAID); err != nil || sess == nil {
			t.Fatalf("pinned decide audit %s missing after GC stress: sess=%+v err=%v", decAID, sess, err)
		}
		decList, err := svc.Decide(ctx, transport.DecideRequest{
			Action:  "list",
			AuditID: decAID,
		})
		if err != nil || len(decList.Decisions) < 5 {
			t.Fatalf("expected >=5 decisions intact on pinned audit %s, got len=%d err=%v", decAID, len(decList.Decisions), err)
		}
		kgRec, err := svc.KnowledgeStore().Load(wsHashes[i])
		if err != nil || kgRec == nil || kgRec.Graph == nil {
			t.Fatalf("expected Knowledge Graph intact for shard %d: rec=%+v err=%v", i, kgRec, err)
		}
		decNodes := 0
		for _, n := range kgRec.Graph.Nodes {
			if n.Kind == types.NodeDecision {
				decNodes++
			}
		}
		if decNodes < 1 {
			t.Fatalf("expected >=1 NodeDecision in KG for shard %d, got 0 (nodes=%+v)", i, kgRec.Graph.Nodes)
		}
		taskAID := taskAuditIDs[i]
		if sess, err := store.Load(taskAID); err != nil || sess == nil {
			t.Fatalf("pinned task audit %s missing after GC stress: sess=%+v err=%v", taskAID, sess, err)
		}
		taskList, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:  "list",
			AuditID: taskAID,
		})
		if err != nil || len(taskList.Tasks) != 3 {
			t.Fatalf("expected 3 tasks intact on pinned audit %s, got %+v err=%v", taskAID, taskList, err)
		}
	}

	// Assert aged unpinned sessions were archived cleanly and remain readable via GetStatus.
	archivedMu.Lock()
	archivedCheck := append([]string{}, archived...)
	archivedMu.Unlock()
	for _, aid := range archivedCheck {
		if _, err := store.Load(aid); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected expired unpinned audit %s to be archived off live store, got err=%v", aid, err)
		}
		got, err := svc.GetStatus(ctx, aid, 0, nil)
		if err != nil || got == nil || got.AuditID != aid {
			t.Fatalf("expected archived audit %s readable via GetStatus archive fallback, got %+v err=%v", aid, got, err)
		}
	}
}
