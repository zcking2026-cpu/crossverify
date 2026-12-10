package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"crossverify/internal/collab"
	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func TestPhase8Collab3MilestonesAndPartialVerify(t *testing.T) {
	ctx := context.Background()
	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("GO_WANT_PHASE4_CONFINED_PASS", "1")
	t.Setenv("PHASE4_EXPECT_SUBSTR", "fixed_v2")
	t.Setenv("PHASE4_EXPECT_FILE", "app.go")

	t.Run("server_command_and_review_partial_verify_and_drift_invalidation", func(t *testing.T) {
		cfg := testConfig()
		cfg.Autonomy.Mode = config.AutonomyModeAutonomous
		cfg.Autonomy.AllowWrites = true
		cfg.Autonomy.AllowUnconfinedTestSubprocesses = true

		cmds := map[string]types.VerifyCommand{
			"safe_pass": {
				Cmd:            []string{exePath, "-test.run=^TestHelperPhase4ConfinedPass$"},
				TimeoutSeconds: 15,
				ExecutionSafe:  true,
			},
		}
		svc, _, _, ws, auditID, task, setReReview := setupPhase4AuditAndTask(
			t, cfg, []string{"app.go"}, cmds, []string{"safe_pass"}, types.TaskVerifyServerCommandAndReview,
		)
		t.Setenv("PHASE4_LIVE_WS", ws)

		// 1. Initial milestones on create: all false, TestsStatus="not_run".
		if task.Milestones == nil || task.Milestones.CodeModified || task.Milestones.TestsPassed ||
			task.Milestones.TestsStatus != "not_run" || task.Milestones.IndependentReviewPassed {
			t.Fatalf("unexpected initial milestones: %+v", task.Milestones)
		}

		// 2. Host edit + update(IMPLEMENTED) -> CodeModified=true, TestsPassed=false, IndependentReviewPassed=false.
		if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"fixed_v2\" }\n"), 0o600); err != nil {
			t.Fatalf("write app.go: %v", err)
		}
		implResp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "update",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: task.Revision,
			Status:           types.TaskImplemented,
			Reason:           "host implemented fixed_v2",
		})
		if err != nil {
			t.Fatalf("update IMPLEMENTED: %v", err)
		}
		ms := implResp.Task.Milestones
		if ms == nil || !ms.CodeModified || ms.CodeModifiedSnapshotSHA != implResp.Task.ImplementedSnapshotSHA ||
			ms.CodeModifiedRevision != int(implResp.Task.Revision) || ms.CodeModifiedAt == nil ||
			ms.TestsPassed || ms.TestsStatus != "not_run" || ms.TestsMode != "not_run" ||
			ms.IndependentReviewPassed {
			t.Fatalf("unexpected milestones after update(IMPLEMENTED): %+v", ms)
		}

		// 3. Call verify WITHOUT re_review_audit_id: Proof 1 + Proof 2 pass, Proof 3 missing ->
		//    atomically persists partial milestone progress while refusing VERIFIED!
		partialResp, perr := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "verify",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: implResp.Task.Revision,
		})
		if perr == nil || !strings.Contains(perr.Error(), "re_review_audit_id") {
			t.Fatalf("expected missing re_review_audit_id Proof 3 error, got %v", perr)
		}
		if partialResp == nil || partialResp.Task == nil || partialResp.Task.Status != types.TaskImplemented {
			t.Fatalf("expected partialResp task to remain IMPLEMENTED, got %+v", partialResp)
		}
		pms := partialResp.Task.Milestones
		if pms == nil || !pms.CodeModified || !pms.TestsPassed || pms.TestsStatus != "passed" ||
			pms.TestsMode != "materialized_command" || pms.TestsSnapshotSHA != implResp.Task.ImplementedSnapshotSHA ||
			pms.TestsRevision != int(implResp.Task.Revision) || !slices.Equal(pms.TestsCommandIDs, []string{"safe_pass"}) ||
			pms.TestsPassedAt == nil || pms.IndependentReviewPassed {
			t.Fatalf("unexpected partial verify milestones: %+v", pms)
		}

		// Confirm partial milestones persisted durably on disk via get, and revision stayed retryable!
		getAfterPartial, gerr := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID, TaskID: task.ID})
		if gerr != nil || getAfterPartial.Task.Revision != implResp.Task.Revision ||
			getAfterPartial.Task.Milestones == nil || !getAfterPartial.Task.Milestones.TestsPassed ||
			getAfterPartial.Task.Milestones.IndependentReviewPassed {
			t.Fatalf("partial verify milestones not persisted cleanly on disk: resp=%+v err=%v", getAfterPartial, gerr)
		}

		// 4. Full verify with independent PASS re-review -> all 3 milestones true & TaskVerified!
		setReReview(true)
		planText := getAfterPartial.WorkflowCoordination.PerTaskGuidance[task.ID].ReReviewPlanText
		rrResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Re-review for " + task.ID,
			PlanText:      planText,
			AuditType:     types.AuditGeneralArtifact,
			ArtifactPaths: []string{"app.go"},
			CallerFamily:  "anthropic",
			Models:        []string{"codex-gpt"},
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if err != nil || rrResp.Verdict != types.VerdictPass {
			t.Fatalf("StartAudit re-review failed: resp=%+v err=%v", rrResp, err)
		}

		verResp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "verify",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: getAfterPartial.Task.Revision,
			ReReviewAuditID:  rrResp.AuditID,
		})
		if err != nil {
			t.Fatalf("full Tasks(verify) failed: %v", err)
		}
		if verResp.Task.Status != types.TaskVerified {
			t.Fatalf("expected VERIFIED, got %s", verResp.Task.Status)
		}
		vms := verResp.Task.Milestones
		if vms == nil || !vms.CodeModified || !vms.TestsPassed || vms.TestsStatus != "passed" ||
			!vms.IndependentReviewPassed || vms.ReReviewAuditID != rrResp.AuditID ||
			vms.ReviewerModel == "" || vms.ReviewerModel != verResp.Task.ReReviewEffectiveModel ||
			vms.ReviewSnapshotSHA != verResp.Task.ImplementedSnapshotSHA ||
			vms.ReviewRevision != int(verResp.Task.Revision) || vms.ReviewPassedAt == nil {
			t.Fatalf("unexpected VERIFIED milestones: %+v (task=%+v)", vms, verResp.Task)
		}

		// 5. Live workspace drift invalidates TestsPassed and IndependentReviewPassed cleanly!
		if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"drifted_v3\" }\n"), 0o600); err != nil {
			t.Fatalf("write drifted app.go: %v", err)
		}
		driftedGet, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID, TaskID: task.ID})
		if err != nil {
			t.Fatalf("Tasks(get drifted): %v", err)
		}
		if driftedGet.Task.Status != types.TaskReReviewPending || !driftedGet.Task.DriftDetected {
			t.Fatalf("expected RE_REVIEW_PENDING + DriftDetected=true after live drift, got %+v", driftedGet.Task)
		}
		dms := driftedGet.Task.Milestones
		if dms == nil || !dms.CodeModified || dms.TestsPassed || dms.TestsStatus != "not_run" ||
			dms.IndependentReviewPassed || dms.InvalidatedReason == "" {
			t.Fatalf("expected TestsPassed & IndependentReviewPassed invalidated on live drift, got %+v", dms)
		}

		// 6. Moving back to IN_PROGRESS for replacement edit also invalidates milestones clearly.
		reopenResp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "update",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: driftedGet.Task.Revision,
			Status:           types.TaskInProgress,
			Reason:           "rework after drift",
		})
		if err != nil {
			t.Fatalf("update IN_PROGRESS: %v", err)
		}
		if rms := reopenResp.Task.Milestones; rms == nil || rms.TestsPassed || rms.IndependentReviewPassed ||
			rms.InvalidatedReason != "rework after drift" {
			t.Fatalf("expected InvalidatedReason preserved on reopen, got %+v", rms)
		}
	})

	t.Run("independent_review_only_staged_confined_and_rollback_invalidation", func(t *testing.T) {
		cfg := testConfig()
		cfg.Autonomy.Mode = config.AutonomyModeAutonomous
		cfg.Autonomy.AllowWrites = true
		cfg.Autonomy.AllowUnconfinedTestSubprocesses = true

		cmds := map[string]types.VerifyCommand{
			"safe_pass": {
				Cmd:            []string{exePath, "-test.run=^TestHelperPhase4ConfinedPass$"},
				TimeoutSeconds: 15,
				ExecutionSafe:  true,
			},
		}
		svc, _, _, ws, auditID, revOnlyTask, setReReview := setupPhase4AuditAndTask(
			t, cfg, []string{"app.go"}, cmds, nil, types.TaskVerifyIndependentReviewOnly,
		)
		t.Setenv("PHASE4_LIVE_WS", ws)

		// Initial review-only milestone state.
		if revOnlyTask.Milestones == nil || revOnlyTask.Milestones.TestsStatus != "not_applicable" ||
			revOnlyTask.Milestones.TestsMode != "independent_review_only" || revOnlyTask.Milestones.TestsPassed {
			t.Fatalf("unexpected initial review-only milestones: %+v", revOnlyTask.Milestones)
		}

		// Staged execute/promote sets CodeModified=true, TestsStatus="not_applicable", IndependentReviewPassed=false.
		execResp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           revOnlyTask.ID,
			ExpectedRevision: revOnlyTask.Revision,
			Edits: []types.FileEditOp{{
				Path:    "app.go",
				Action:  "modify",
				Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n",
			}},
		})
		if err != nil {
			t.Fatalf("staged execute review-only failed: %v", err)
		}
		if execResp.Task.Status != types.TaskImplemented {
			t.Fatalf("INV-4 violated: got %s", execResp.Task.Status)
		}
		ems := execResp.Task.Milestones
		if ems == nil || !ems.CodeModified || ems.TestsStatus != "not_applicable" || ems.TestsPassed ||
			ems.TestsMode != "independent_review_only" || ems.IndependentReviewPassed {
			t.Fatalf("unexpected milestones after review-only promotion: %+v", ems)
		}

		// Partial verify with missing re-review still preserves TestsStatus="not_applicable", TestsPassed=false.
		_, perr := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "verify",
			AuditID:          auditID,
			TaskID:           revOnlyTask.ID,
			ExpectedRevision: execResp.Task.Revision,
		})
		if perr == nil {
			t.Fatal("expected Proof 3 error")
		}
		afterPartial, _ := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID, TaskID: revOnlyTask.ID})
		if afterPartial.Task.Milestones == nil || !afterPartial.Task.Milestones.CodeModified ||
			afterPartial.Task.Milestones.TestsStatus != "not_applicable" || afterPartial.Task.Milestones.TestsPassed ||
			afterPartial.Task.Milestones.IndependentReviewPassed {
			t.Fatalf("unexpected review-only partial milestones: %+v", afterPartial.Task.Milestones)
		}

		// Full verify succeeds -> IndependentReviewPassed=true.
		setReReview(true)
		rrResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Review-only re-review for " + revOnlyTask.ID,
			AuditType:     types.AuditGeneralArtifact,
			ArtifactPaths: []string{"app.go"},
			CallerFamily:  "anthropic",
			Models:        []string{"codex-gpt"},
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if err != nil || rrResp.Verdict != types.VerdictPass {
			t.Fatalf("StartAudit: resp=%+v err=%v", rrResp, err)
		}
		verResp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "verify",
			AuditID:          auditID,
			TaskID:           revOnlyTask.ID,
			ExpectedRevision: afterPartial.Task.Revision,
			ReReviewAuditID:  rrResp.AuditID,
		})
		if err != nil || verResp.Task.Status != types.TaskVerified || !verResp.Task.Milestones.IndependentReviewPassed {
			t.Fatalf("review-only verify failed: resp=%+v err=%v", verResp, err)
		}

		// Rollback resets CodeModified=false, IndependentReviewPassed=false, TestsPassed=false, InvalidatedReason!
		rbResp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "rollback",
			AuditID:          auditID,
			TaskID:           revOnlyTask.ID,
			AttemptID:        execResp.ActiveExecution.AttemptID,
			ExpectedRevision: verResp.Task.Revision,
		})
		if err != nil {
			t.Fatalf("rollback failed: %v", err)
		}
		rbms := rbResp.Task.Milestones
		if rbms == nil || rbms.CodeModified || rbms.CodeModifiedSnapshotSHA != "" ||
			rbms.TestsPassed || rbms.TestsStatus != "not_applicable" ||
			rbms.IndependentReviewPassed || rbms.InvalidatedReason == "" {
			t.Fatalf("expected rollback to reset CodeModified=false & invalidate all milestones, got %+v", rbms)
		}

		// Create a server_command_and_review task and promote via staged execute WITH confined tests ->
		// sets TestsStatus="passed", TestsPassed=true, TestsMode="staged_confined", IndependentReviewPassed=false.
		t2Resp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "create",
			AuditID:          auditID,
			Title:            "Staged confined test milestone task",
			FindingIDs:       []string{"F-001"},
			AffectedFiles:    []string{"app.go"},
			VerificationMode: types.TaskVerifyServerCommandAndReview,
			VerifyCommandIDs: []string{"safe_pass"},
		})
		if err != nil {
			t.Fatalf("create t2: %v", err)
		}
		execT2, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           t2Resp.Task.ID,
			ExpectedRevision: t2Resp.Task.Revision,
			Edits: []types.FileEditOp{{
				Path:    "app.go",
				Action:  "modify",
				Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n",
			}},
		})
		if err != nil {
			t.Fatalf("execute t2: %v", err)
		}
		t2ms := execT2.Task.Milestones
		if t2ms == nil || !t2ms.CodeModified || !t2ms.TestsPassed || t2ms.TestsStatus != "passed" ||
			t2ms.TestsMode != "staged_confined" || !slices.Equal(t2ms.TestsCommandIDs, []string{"safe_pass"}) ||
			t2ms.IndependentReviewPassed || execT2.Task.Status != types.TaskImplemented {
			t.Fatalf("expected staged_confined milestone on promotion while staying IMPLEMENTED, got task=%+v ms=%+v", execT2.Task, t2ms)
		}
	})
}

func TestPhase8CollabHostLifecycleVsWriteGatedPath(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeCollaborative
	cfg.Autonomy.AllowWrites = false // Host Coding Agent mode (no server workspace writes!)

	svc, _, sessionsDir, ws, auditID, taskA, setReReview := setupPhase4AuditAndTask(
		t, cfg, []string{"app.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly,
	)
	if err := os.WriteFile(filepath.Join(ws, "b.go"), []byte("package app\nfunc B() string { return \"b1\" }\n"), 0o600); err != nil {
		t.Fatalf("write b.go: %v", err)
	}
	taskBResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Task B depending on Task A",
		DependsOnTaskIDs: []string{taskA.ID},
		AffectedFiles:    []string{"b.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("create taskB: %v", err)
	}
	taskB := taskBResp.Task

	// 1. Write-gated staged execute MUST still fail closed when allow_writes=false!
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           taskA.ID,
		ExpectedRevision: taskA.Revision,
		Edits: []types.FileEditOp{{
			Path:    "app.go",
			Action:  "modify",
			Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n",
		}},
	}); err == nil || !strings.Contains(err.Error(), "allow_writes") {
		t.Fatalf("expected execute rejected when allow_writes=false, got %v", err)
	}

	// 2. Metadata-only pause on taskB works with allow_writes=false and validates expected_revision CAS when provided.
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "pause",
		AuditID:          auditID,
		TaskID:           taskB.ID,
		ExpectedRevision: taskB.Revision + 9,
		Reason:           "stale rev",
	}); !errors.Is(err, collab.ErrTaskRevisionMismatch) {
		t.Fatalf("expected ErrTaskRevisionMismatch on stale pause CAS, got %v", err)
	}

	pauseResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "pause",
		AuditID:          auditID,
		TaskID:           taskB.ID,
		ExpectedRevision: taskB.Revision,
		Reason:           "waiting on taskA completion",
	})
	if err != nil {
		t.Fatalf("metadata-only pause failed with allow_writes=false: %v", err)
	}
	if pauseResp.Task.HostLifecycleStatus != "paused" || pauseResp.Task.HostLifecycleReason != "waiting on taskA completion" ||
		pauseResp.Task.Revision != taskB.Revision+1 {
		t.Fatalf("unexpected metadata-only pause result: %+v", pauseResp.Task)
	}
	if _, err := os.Stat(filepath.Join(sessionsDir, "locks")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("metadata-only pause must not create locks dir, stat=%v", err)
	}

	// 3. Metadata-only resume transitions paused -> active with allow_writes=false, surfaces dependency readiness & warnings!
	resumeResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "resume",
		AuditID:          auditID,
		TaskID:           taskB.ID,
		ExpectedRevision: pauseResp.Task.Revision,
		Reason:           "preparing work while taskA finishes",
	})
	if err != nil {
		t.Fatalf("metadata-only resume failed with allow_writes=false: %v", err)
	}
	if resumeResp.Task.HostLifecycleStatus != "active" || resumeResp.Task.Revision != pauseResp.Task.Revision+1 {
		t.Fatalf("unexpected metadata-only resume result: %+v", resumeResp.Task)
	}
	if !strings.Contains(strings.Join(resumeResp.Warnings, "\n"), taskA.ID) {
		t.Fatalf("expected unmet dependency warning on resume, got %v", resumeResp.Warnings)
	}
	if resumeResp.WorkflowCoordination == nil ||
		!slices.Equal(resumeResp.WorkflowCoordination.BlockedTasks[taskB.ID], []string{taskA.ID}) ||
		resumeResp.WorkflowCoordination.PerTaskGuidance[taskB.ID].Ready {
		t.Fatalf("expected taskB blocked by taskA in WorkflowCoordination, got %+v", resumeResp.WorkflowCoordination)
	}

	// Resuming a non-paused task without ActiveExecution fails cleanly.
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "resume",
		AuditID:          auditID,
		TaskID:           taskB.ID,
		ExpectedRevision: resumeResp.Task.Revision,
	}); err == nil {
		t.Fatal("expected resuming active task without ActiveExecution to fail")
	}

	// 4. Metadata-only cancel requires expected_revision > 0 and transitions to HostLifecycleStatus="cancelled" and Status=DEFERRED with allow_writes=false.
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:  "cancel",
		AuditID: auditID,
		TaskID:  taskB.ID,
		Reason:  "missing expected_revision must fail closed",
	}); !errors.Is(err, collab.ErrTaskRevisionMismatch) {
		t.Fatalf("expected ErrTaskRevisionMismatch when ExpectedRevision omitted on metadata-only cancel, got %v", err)
	}
	cancelResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "cancel",
		AuditID:          auditID,
		TaskID:           taskB.ID,
		ExpectedRevision: resumeResp.Task.Revision,
		Reason:           "superseded by host refactor",
	})
	if err != nil {
		t.Fatalf("metadata-only cancel failed with allow_writes=false: %v", err)
	}
	if cancelResp.Task.HostLifecycleStatus != "cancelled" || cancelResp.Task.Status != types.TaskDeferred ||
		cancelResp.Task.HostLifecycleReason != "superseded by host refactor" || cancelResp.Task.Revision != resumeResp.Task.Revision+1 {
		t.Fatalf("unexpected metadata-only cancel result: %+v", cancelResp.Task)
	}

	// 5. Server-owned VERIFIED task CANNOT be mutated by metadata-only pause/resume/cancel!
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"fixed_v2\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	implA, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           taskA.ID,
		ExpectedRevision: taskA.Revision,
		Status:           types.TaskImplemented,
	})
	if err != nil {
		t.Fatalf("update taskA IMPLEMENTED: %v", err)
	}
	setReReview(true)
	rrA, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Verify " + taskA.ID,
		PlanText:      implA.WorkflowCoordination.PerTaskGuidance[taskA.ID].ReReviewPlanText,
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || rrA.Verdict != types.VerdictPass {
		t.Fatalf("StartAudit: resp=%+v err=%v", rrA, err)
	}
	verA, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          auditID,
		TaskID:           taskA.ID,
		ExpectedRevision: implA.Task.Revision,
		ReReviewAuditID:  rrA.AuditID,
	})
	if err != nil || verA.Task.Status != types.TaskVerified {
		t.Fatalf("verify taskA: resp=%+v err=%v", verA, err)
	}
	for _, act := range []string{"pause", "resume", "cancel"} {
		if _, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           act,
			AuditID:          auditID,
			TaskID:           taskA.ID,
			ExpectedRevision: verA.Task.Revision,
		}); err == nil || !strings.Contains(err.Error(), "VERIFIED") {
			t.Fatalf("expected %s on server-owned VERIFIED task to fail, got %v", act, err)
		}
	}

	// 6. Contrast: when ActiveExecution != nil (planned staged execution), pause/resume/cancel stay on write-gated staged path!
	planA, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "plan",
		AuditID:          auditID,
		TaskID:           cancelResp.Task.ID,
		ExpectedRevision: cancelResp.Task.Revision,
	})
	_ = planA // cancelled/deferred cannot plan; re-open taskB explicitly first.
	reopenB, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           taskB.ID,
		ExpectedRevision: cancelResp.Task.Revision,
		Status:           types.TaskOpen,
	})
	if err != nil {
		t.Fatalf("reopen taskB: %v", err)
	}
	plannedB, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "plan",
		AuditID:          auditID,
		TaskID:           taskB.ID,
		ExpectedRevision: reopenB.Task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "b.go",
			Action:  "modify",
			Content: "package app\nfunc B() string { return \"b2\" }\n",
		}},
	})
	if err != nil {
		t.Fatalf("plan taskB: %v", err)
	}
	stagedPausedB, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "pause",
		AuditID:          auditID,
		TaskID:           taskB.ID,
		ExpectedRevision: plannedB.Task.Revision,
	})
	if err != nil || stagedPausedB.ActiveExecution == nil || stagedPausedB.ActiveExecution.Status != types.TaskExecPaused {
		t.Fatalf("expected staged PAUSED, got resp=%+v err=%v", stagedPausedB, err)
	}
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:    "resume",
		AuditID:   auditID,
		TaskID:    taskB.ID,
		AttemptID: stagedPausedB.ActiveExecution.AttemptID,
	}); err == nil || !strings.Contains(err.Error(), "allow_writes") {
		t.Fatalf("expected staged resume with ActiveExecution!=nil to still enforce allow_writes=true, got %v", err)
	}
}

func TestPhase8CollabStagedCheckpointsAndDiagnosisIterations(t *testing.T) {
	ctx := context.Background()
	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("GO_WANT_PHASE4_CONFINED_PASS", "1")
	t.Setenv("GO_WANT_PHASE4_CONFINED_FAIL", "1")
	t.Setenv("PHASE4_EXPECT_SUBSTR", "fixed_v2")
	t.Setenv("PHASE4_EXPECT_FILE", "app.go")

	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeAutonomous
	cfg.Autonomy.AllowWrites = true
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true

	cmds := map[string]types.VerifyCommand{
		"safe_pass": {
			Cmd:            []string{exePath, "-test.run=^TestHelperPhase4ConfinedPass$"},
			TimeoutSeconds: 15,
			ExecutionSafe:  true,
		},
		"safe_fail_secret": {
			Cmd:            []string{exePath, "-test.run=^TestHelperPhase4ConfinedFailSecret$"},
			TimeoutSeconds: 15,
			ExecutionSafe:  true,
		},
	}
	svc, _, _, ws, auditID, task, _ := setupPhase4AuditAndTask(
		t, cfg, []string{"app.go"}, cmds, []string{"safe_pass"}, types.TaskVerifyServerCommandAndReview,
	)
	t.Setenv("PHASE4_LIVE_WS", ws)

	var (
		mu          sync.Mutex
		checkpoints []types.TaskExecutionStatus
	)
	svc.tasks.setOnAfterTaskExecCheckpointFn(func(aID, tID, attID string, status types.TaskExecutionStatus) error {
		csDisk, lerr := svc.collabStore.LoadArtifactFree(aID)
		if lerr != nil {
			return lerr
		}
		idx := findTaskIdxByID(csDisk.Tasks, tID)
		if idx < 0 || csDisk.Tasks[idx].ActiveExecution == nil || csDisk.Tasks[idx].ActiveExecution.Status != status {
			return fmt.Errorf("expected persisted ActiveExecution.Status=%s on disk, got %+v", status, csDisk.Tasks)
		}
		mu.Lock()
		checkpoints = append(checkpoints, status)
		mu.Unlock()
		return nil
	})
	defer svc.tasks.setOnAfterTaskExecCheckpointFn(nil)

	edits := []types.FileEditOp{{
		Path:    "app.go",
		Action:  "modify",
		Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n",
	}}

	// 1. Attempt 1 fails with MaxDiagnosisIterations=2 -> returns populated resp + err,
	//    persists STAGED checkpoint, increments DiagnosisIterations=1, and surfaces redacted CommandResults + DiagnosisSummary!
	failResp1, failErr1 := svc.Tasks(ctx, transport.TasksRequest{
		Action:                 "execute",
		AuditID:                auditID,
		TaskID:                 task.ID,
		ExpectedRevision:       task.Revision,
		Edits:                  edits,
		VerifyCommandIDs:       []string{"safe_fail_secret"},
		MaxDiagnosisIterations: 2,
	})
	if failErr1 == nil {
		t.Fatal("expected staged confined command failure on attempt 1")
	}
	if failResp1 == nil || len(failResp1.CommandResults) != 1 || failResp1.DiagnosisSummary == "" {
		t.Fatalf("expected CommandResults + DiagnosisSummary on failed staged execute, got resp=%+v", failResp1)
	}
	if strings.Contains(failResp1.DiagnosisSummary, "sk-testsecret") ||
		strings.Contains(failResp1.CommandResults[0].Output, "sk-testsecret") ||
		!strings.Contains(failResp1.CommandResults[0].Output, sandbox.RedactionMarker) {
		t.Fatalf("expected secret redacted in CommandResults & DiagnosisSummary, got resp=%+v", failResp1)
	}
	if failResp1.ActiveExecution == nil || failResp1.ActiveExecution.DiagnosisIterations != 1 ||
		failResp1.ActiveExecution.MaxDiagnosisIterations != 2 {
		t.Fatalf("expected DiagnosisIterations=1 Max=2, got %+v", failResp1.ActiveExecution)
	}
	mu.Lock()
	cp1 := slices.Clone(checkpoints)
	checkpoints = nil
	mu.Unlock()
	if !slices.Equal(cp1, []types.TaskExecutionStatus{types.TaskExecStaged}) {
		t.Fatalf("expected only STAGED checkpoint on failed attempt 1, got %v", cp1)
	}

	// Tasks(get) also surfaces CommandResults & DiagnosisSummary from ActiveExecution.
	getAfterFail1, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID, TaskID: task.ID})
	if err != nil || len(getAfterFail1.CommandResults) != 1 || getAfterFail1.DiagnosisSummary == "" {
		t.Fatalf("expected get to surface CommandResults & DiagnosisSummary, got resp=%+v err=%v", getAfterFail1, err)
	}

	// 2. Attempt 2 succeeds within budget (MaxDiagnosisIterations=2, DiagnosisIterations=1 < 2) ->
	//    persists STAGED and TESTED checkpoints before promotion!
	passResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: getAfterFail1.Task.Revision,
		Edits:            edits,
		VerifyCommandIDs: []string{"safe_pass"},
	})
	if err != nil {
		t.Fatalf("retry execute with safe_pass failed: %v", err)
	}
	if passResp.ActiveExecution == nil || passResp.ActiveExecution.Status != types.TaskExecPromoted ||
		passResp.ActiveExecution.DiagnosisIterations != 1 || passResp.ActiveExecution.MaxDiagnosisIterations != 2 {
		t.Fatalf("unexpected promoted retry execution: %+v", passResp.ActiveExecution)
	}
	mu.Lock()
	cp2 := slices.Clone(checkpoints)
	checkpoints = nil
	mu.Unlock()
	if !slices.Equal(cp2, []types.TaskExecutionStatus{types.TaskExecStaged, types.TaskExecTested}) {
		t.Fatalf("expected STAGED -> TESTED checkpoints before promotion, got %v", cp2)
	}

	// 3. Separate task testing exact DiagnosisIterations budget exhaustion cap (MaxDiagnosisIterations=2).
	t2Created, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Diagnosis cap test task",
		FindingIDs:       []string{"F-001"},
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"safe_fail_secret"},
	})
	if err != nil {
		t.Fatalf("create t2: %v", err)
	}
	for round := 1; round <= 2; round++ {
		rResp, rErr := svc.Tasks(ctx, transport.TasksRequest{
			Action:                 "execute",
			AuditID:                auditID,
			TaskID:                 t2Created.Task.ID,
			ExpectedRevision:       t2Created.Task.Revision,
			Edits:                  edits,
			VerifyCommandIDs:       []string{"safe_fail_secret"},
			MaxDiagnosisIterations: 2,
		})
		if rErr == nil || rResp == nil || rResp.ActiveExecution == nil || rResp.ActiveExecution.DiagnosisIterations != round {
			t.Fatalf("round %d expected failure with DiagnosisIterations=%d, got resp=%+v err=%v", round, round, rResp, rErr)
		}
	}
	// 3rd attempt (even omitting MaxDiagnosisIterations -> inherits 2) MUST be capped BEFORE execution!
	capResp, capErr := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           t2Created.Task.ID,
		ExpectedRevision: t2Created.Task.Revision,
		Edits:            edits,
		VerifyCommandIDs: []string{"safe_pass"},
	})
	if capErr == nil || !strings.Contains(strings.ToLower(capErr.Error()), "budget exhausted") {
		t.Fatalf("expected diagnosis iteration budget exhausted error, got resp=%+v err=%v", capResp, capErr)
	}
	afterCapGet, _ := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID, TaskID: t2Created.Task.ID})
	if len(afterCapGet.Task.ExecutionHistory) != 2 {
		t.Fatalf("expected capped 3rd attempt not to execute or append ExecutionHistory, got %d entries", len(afterCapGet.Task.ExecutionHistory))
	}
}

func TestPhase8CollabWorkflowCoordinationAndReReviewPlanText(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg := testConfig()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	ws := t.TempDir()
	for _, fname := range []string{"a.go", "b.go", "c.go"} {
		if err := os.WriteFile(filepath.Join(ws, fname), []byte("package app\n// v1\n"), 0o600); err != nil {
			t.Fatalf("write %s: %v", fname, err)
		}
	}

	var reReviewMode atomic.Bool
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if !reReviewMode.Load() {
				ev := []types.FileEvidence{testFileEvidence(t, ws, "a.go", 1, 2)}
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					Summary:            "Initial issue in a.go",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "fix a.go nil guard", Status: "MISSING", Evidence: "a.go:1-2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{{
						ID:       "F-001",
						Stage:    2,
						Severity: types.SeverityHigh,
						Location: "a.go:2",
						Summary:  "Missing nil guard in a.go",
						Evidence: "v1",
						Status:   types.StatusOpen,
					}},
				}
				return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
			}
			// Extract the "Stage1PlanChecks requirement anchor:" line from PlanText (sent inside req.UserPrompt)
			// to prove WorkflowCoordination.PerTaskGuidance[id].ReReviewPlanText passes Proof 3 on first try!
			reqLine := ""
			for _, line := range strings.Split(req.UserPrompt, "\n") {
				const prefix = "Stage1PlanChecks requirement anchor:"
				if idx := strings.Index(line, prefix); idx >= 0 {
					reqLine = strings.TrimSpace(line[idx+len(prefix):])
					break
				}
			}
			if reqLine == "" {
				return engine.RoundOutcome{}, errors.New("expected Stage1PlanChecks requirement anchor in prompt from ReReviewPlanText")
			}
			ev := []types.FileEvidence{testFileEvidence(t, ws, "a.go", 1, 2)}
			res := &types.RoundResult{
				Verdict:            types.VerdictPass,
				Summary:            "Verified via ReReviewPlanText anchor",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: reqLine, Status: "IMPLEMENTED", Evidence: "a.go:1-2"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			}
			return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))
	orig, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Audit DAG tasks",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"a.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}
	auditID := orig.AuditID

	t1Resp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Guard nil request in a.go",
		Description:      "Return explicit error when request is nil",
		FindingIDs:       []string{"F-001"},
		AffectedFiles:    []string{"a.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("create T1: %v", err)
	}
	t1 := t1Resp.Task

	t2Resp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Update b.go caller",
		DependsOnTaskIDs: []string{t1.ID},
		AffectedFiles:    []string{"b.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("create T2: %v", err)
	}
	t2 := t2Resp.Task

	t3Resp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Update c.go integration",
		DependsOnTaskIDs: []string{t1.ID, t2.ID},
		AffectedFiles:    []string{"c.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("create T3: %v", err)
	}
	t3 := t3Resp.Task

	wc := t3Resp.WorkflowCoordination
	if wc == nil {
		t.Fatal("expected WorkflowCoordination on create")
	}
	if !slices.Equal(wc.TopologicalOrder, []string{t1.ID, t2.ID, t3.ID}) {
		t.Fatalf("TopologicalOrder = %v, want [%s %s %s]", wc.TopologicalOrder, t1.ID, t2.ID, t3.ID)
	}
	if !slices.Equal(wc.ReadyTaskIDs, []string{t1.ID}) {
		t.Fatalf("ReadyTaskIDs = %v, want [%s]", wc.ReadyTaskIDs, t1.ID)
	}
	if !slices.Equal(wc.BlockedTasks[t2.ID], []string{t1.ID}) ||
		!slices.Equal(wc.BlockedTasks[t3.ID], []string{t1.ID, t2.ID}) {
		t.Fatalf("unexpected BlockedTasks: %+v", wc.BlockedTasks)
	}
	if g1 := wc.PerTaskGuidance[t1.ID]; !g1.Ready || len(g1.BlockedBy) != 0 || g1.ReReviewPlanText == "" || g1.NextStep == "" {
		t.Fatalf("unexpected T1 guidance: %+v", g1)
	}
	if g2 := wc.PerTaskGuidance[t2.ID]; g2.Ready || !slices.Equal(g2.BlockedBy, []string{t1.ID}) {
		t.Fatalf("unexpected T2 guidance: %+v", g2)
	}

	// Non-breaking unmet dependency warning on update(IN_PROGRESS) for blocked T2.
	updT2, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           t2.ID,
		ExpectedRevision: t2.Revision,
		Status:           types.TaskInProgress,
	})
	if err != nil {
		t.Fatalf("update T2 IN_PROGRESS should be non-breaking: %v", err)
	}
	if !strings.Contains(strings.Join(updT2.Warnings, "\n"), t1.ID) ||
		updT2.WorkflowCoordination == nil || !slices.Equal(updT2.WorkflowCoordination.BlockedTasks[t2.ID], []string{t1.ID}) {
		t.Fatalf("expected unmet dependency warning & BlockedTasks for T2, got warnings=%v wc=%+v", updT2.Warnings, updT2.WorkflowCoordination)
	}

	// Complete T1 and run independent re-review using WorkflowCoordination.PerTaskGuidance[T1].ReReviewPlanText verbatim!
	if err := os.WriteFile(filepath.Join(ws, "a.go"), []byte("package app\n// fixed_v2\n"), 0o600); err != nil {
		t.Fatalf("write a.go v2: %v", err)
	}
	implT1, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           t1.ID,
		ExpectedRevision: t1.Revision,
		Status:           types.TaskImplemented,
	})
	if err != nil {
		t.Fatalf("update T1 IMPLEMENTED: %v", err)
	}

	reReviewMode.Store(true)
	planText := implT1.WorkflowCoordination.PerTaskGuidance[t1.ID].ReReviewPlanText
	rrResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Independent re-review using ReReviewPlanText",
		PlanText:      planText,
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"a.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || rrResp.Verdict != types.VerdictPass {
		t.Fatalf("StartAudit re-review: resp=%+v err=%v", rrResp, err)
	}

	verT1, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          auditID,
		TaskID:           t1.ID,
		ExpectedRevision: implT1.Task.Revision,
		ReReviewAuditID:  rrResp.AuditID,
	})
	if err != nil || verT1.Task.Status != types.TaskVerified {
		t.Fatalf("verify T1 with ReReviewPlanText failed: resp=%+v err=%v", verT1, err)
	}

	// After T1 is VERIFIED, T2 becomes READY and T3 is blocked only by T2!
	wcAfter := verT1.WorkflowCoordination
	if wcAfter == nil || !slices.Equal(wcAfter.ReadyTaskIDs, []string{t2.ID}) {
		t.Fatalf("expected ReadyTaskIDs=[%s] after T1 verified, got %+v", t2.ID, wcAfter)
	}
	if _, stillBlocked := wcAfter.BlockedTasks[t2.ID]; stillBlocked ||
		!slices.Equal(wcAfter.BlockedTasks[t3.ID], []string{t2.ID}) {
		t.Fatalf("expected T2 unblocked and T3 blocked only by T2, got %+v", wcAfter.BlockedTasks)
	}
}

func TestPhase8CollabFrictionFixes(t *testing.T) {
	t.Parallel()
	// 1. "outside_workspace" normalization maps cleanly to consequentialReasonScopeExpansion.
	if got := normalizeConfirmationCategory("outside_workspace"); got != consequentialReasonScopeExpansion {
		t.Fatalf("normalizeConfirmationCategory(outside_workspace) = %q, want %q", got, consequentialReasonScopeExpansion)
	}
	if got := normalizeConfirmationCategory(" OUTSIDE_WORKSPACE "); got != consequentialReasonScopeExpansion {
		t.Fatalf("normalizeConfirmationCategory(trim/case) = %q, want %q", got, consequentialReasonScopeExpansion)
	}

	// 2. Generalized isCoreArchitecturePath covers Go, JS/TS, Rust, Python, schemas, migrations, proto, and API schemas.
	archCases := []struct {
		path string
		want bool
	}{
		{"go.mod", true},
		{"services/auth/go.mod", true},
		{"go.sum", true},
		{"package.json", true},
		{"apps/web/package.json", true},
		{"pnpm-lock.yaml", true},
		{"Cargo.toml", true},
		{"crates/core/Cargo.toml", true},
		{"pyproject.toml", true},
		{"requirements.txt", true},
		{"schema/users.graphql", true},
		{"migrations/001_init.sql", true},
		{"proto/service.proto", true},
		{"internal/types/entities.go", true},
		{"internal/transport/dto.go", true},
		{"src/types/models.ts", true},
		{"api/schema/openapi.yaml", true},
		{"app.go", false},
		{"src/handlers/user.ts", false},
		{"pkg/math/add.go", false},
	}
	for _, tc := range archCases {
		if got := isCoreArchitecturePath(tc.path); got != tc.want {
			t.Fatalf("isCoreArchitecturePath(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}

	// 3. Empty AffectedFiles MUST NOT falsely trigger scope_expansion_beyond_affected_files for routine edits!
	rEmpty := detectConsequentialOperations(
		[]types.FileEditOp{{Path: "app.go", Action: "modify", Content: "package app\n"}},
		[]string{"app.go"},
		nil,
		config.DefaultAutonomyConfig().RequireConfirmationFor,
	)
	if slices.Contains(rEmpty, consequentialReasonScopeExpansion) {
		t.Fatalf("empty AffectedFiles must not trigger %s for routine workspace edit, got %v", consequentialReasonScopeExpansion, rEmpty)
	}

	// Non-empty AffectedFiles STILL triggers scope expansion when editing outside declared files.
	rOutside := detectConsequentialOperations(
		[]types.FileEditOp{{Path: "other.go", Action: "modify", Content: "package app\n"}},
		[]string{"other.go"},
		[]string{"app.go"},
		[]string{},
	)
	if !slices.Equal(rOutside, []string{consequentialReasonScopeExpansion}) {
		t.Fatalf("non-empty AffectedFiles edit outside scope expected [%s], got %v", consequentialReasonScopeExpansion, rOutside)
	}

	// End-to-end execute on a task with empty AffectedFiles promotes directly without false confirmation prompt!
	ctx := context.Background()
	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeCollaborative
	cfg.Autonomy.AllowWrites = true
	svc, _, _, ws, auditID, emptyScopeTask, _ := setupPhase4AuditAndTask(
		t, cfg, nil, nil, nil, types.TaskVerifyIndependentReviewOnly,
	)
	execResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           emptyScopeTask.ID,
		ExpectedRevision: emptyScopeTask.Revision,
		Edits: []types.FileEditOp{{
			Path:    "app.go",
			Action:  "modify",
			Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n",
		}},
	})
	if err != nil {
		t.Fatalf("execute routine edit on task with empty AffectedFiles failed: %v", err)
	}
	if execResp.ConfirmationRequired || execResp.Task.Status != types.TaskImplemented {
		t.Fatalf("expected direct promotion to IMPLEMENTED without scope_expansion confirmation, got %+v", execResp)
	}
	if raw, _ := os.ReadFile(filepath.Join(ws, "app.go")); !strings.Contains(string(raw), "fixed_v2") {
		t.Fatalf("expected app.go promoted to fixed_v2, got %q", string(raw))
	}
}

func TestPhase8CollabF005UnchangedWorkspaceNoCodeModified(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeAutonomous
	cfg.Autonomy.AllowWrites = true

	svc, _, _, ws, auditID, task, _ := setupPhase4AuditAndTask(
		t, cfg, []string{"app.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly,
	)
	origBytes, err := os.ReadFile(filepath.Join(ws, "app.go"))
	if err != nil {
		t.Fatalf("read baseline app.go: %v", err)
	}

	// 1. Baseline-equal update(IMPLEMENTED) MUST leave CodeModified=false and proof fields unset.
	unchangedImpl, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Status:           types.TaskImplemented,
		Reason:           "claimed implemented without edits",
	})
	if err != nil {
		t.Fatalf("baseline-equal update(IMPLEMENTED) failed: %v", err)
	}
	if ms := unchangedImpl.Task.Milestones; ms == nil || ms.CodeModified ||
		ms.CodeModifiedSnapshotSHA != "" || ms.CodeModifiedRevision != 0 || ms.CodeModifiedAt != nil {
		t.Fatalf("expected CodeModified=false & proof fields unset on baseline-equal update(IMPLEMENTED), got %+v", ms)
	}

	// 2. Baseline-equal manual update(RE_REVIEW_PENDING) MUST also leave CodeModified=false and proof fields unset.
	unchangedRR, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: unchangedImpl.Task.Revision,
		Status:           types.TaskReReviewPending,
		Reason:           "manual re_review_pending without edits",
	})
	if err != nil {
		t.Fatalf("baseline-equal update(RE_REVIEW_PENDING) failed: %v", err)
	}
	if ms := unchangedRR.Task.Milestones; ms == nil || ms.CodeModified ||
		ms.CodeModifiedSnapshotSHA != "" || ms.CodeModifiedRevision != 0 || ms.CodeModifiedAt != nil {
		t.Fatalf("expected CodeModified=false & proof fields unset on baseline-equal update(RE_REVIEW_PENDING), got %+v", ms)
	}

	// 3. Genuine workspace edit + update(IMPLEMENTED) sets CodeModified=true with populated proof fields.
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"fixed_v2\" }\n"), 0o600); err != nil {
		t.Fatalf("write modified app.go: %v", err)
	}
	editedImpl, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: unchangedRR.Task.Revision,
		Status:           types.TaskImplemented,
		Reason:           "genuine edit fixed_v2",
	})
	if err != nil {
		t.Fatalf("genuine edit update(IMPLEMENTED) failed: %v", err)
	}
	if ms := editedImpl.Task.Milestones; ms == nil || !ms.CodeModified ||
		ms.CodeModifiedSnapshotSHA == "" || ms.CodeModifiedSnapshotSHA != editedImpl.Task.ImplementedSnapshotSHA ||
		ms.CodeModifiedRevision != int(editedImpl.Task.Revision) || ms.CodeModifiedAt == nil {
		t.Fatalf("expected CodeModified=true & proof fields set on genuine edit, got %+v", ms)
	}

	// 4. Reverting back to baseline + update(RE_REVIEW_PENDING) clears CodeModified back to false.
	if err := os.WriteFile(filepath.Join(ws, "app.go"), origBytes, 0o600); err != nil {
		t.Fatalf("revert app.go: %v", err)
	}
	revertedRR, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: editedImpl.Task.Revision,
		Status:           types.TaskReReviewPending,
		Reason:           "reverted to baseline before re-review",
	})
	if err != nil {
		t.Fatalf("reverted update(RE_REVIEW_PENDING) failed: %v", err)
	}
	if ms := revertedRR.Task.Milestones; ms == nil || ms.CodeModified ||
		ms.CodeModifiedSnapshotSHA != "" || ms.CodeModifiedRevision != 0 || ms.CodeModifiedAt != nil {
		t.Fatalf("expected CodeModified cleared on baseline-equal update(RE_REVIEW_PENDING), got %+v", ms)
	}

	// 5. Staged promotion whose resulting workspace equals task baseline MUST leave CodeModified=false.
	noopExec, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: revertedRR.Task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "app.go",
			Action:  "modify",
			Content: string(origBytes),
		}},
	})
	if err != nil {
		t.Fatalf("baseline-equal staged execute failed: %v", err)
	}
	if ms := noopExec.Task.Milestones; ms == nil || ms.CodeModified ||
		ms.CodeModifiedSnapshotSHA != "" || ms.CodeModifiedRevision != 0 || ms.CodeModifiedAt != nil {
		t.Fatalf("expected CodeModified=false on baseline-equal staged promotion, got %+v", ms)
	}
}

func TestPhase8CollabF006PartialMilestoneDriftInvalidation(t *testing.T) {
	ctx := context.Background()
	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("GO_WANT_PHASE4_CONFINED_PASS", "1")
	t.Setenv("PHASE4_EXPECT_SUBSTR", "fixed_v2")
	t.Setenv("PHASE4_EXPECT_FILE", "app.go")

	setupPartialVerified := func(t *testing.T) (*Service, string, string, *types.ImprovementTask, []byte) {
		t.Helper()
		cfg := testConfig()
		cfg.Autonomy.Mode = config.AutonomyModeAutonomous
		cfg.Autonomy.AllowWrites = true
		cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
		cmds := map[string]types.VerifyCommand{
			"safe_pass": {
				Cmd:            []string{exePath, "-test.run=^TestHelperPhase4ConfinedPass$"},
				TimeoutSeconds: 15,
				ExecutionSafe:  true,
			},
		}
		svc, _, _, ws, auditID, task, _ := setupPhase4AuditAndTask(
			t, cfg, []string{"app.go"}, cmds, []string{"safe_pass"}, types.TaskVerifyServerCommandAndReview,
		)
		t.Setenv("PHASE4_LIVE_WS", ws)
		origBytes, rerr := os.ReadFile(filepath.Join(ws, "app.go"))
		if rerr != nil {
			t.Fatalf("read baseline app.go: %v", rerr)
		}
		if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"fixed_v2\" }\n"), 0o600); err != nil {
			t.Fatalf("write fixed_v2: %v", err)
		}
		implResp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "update",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: task.Revision,
			Status:           types.TaskImplemented,
		})
		if err != nil {
			t.Fatalf("update IMPLEMENTED: %v", err)
		}
		// Partial verify without re_review_audit_id -> persists TestsPassed=true!
		partialResp, perr := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "verify",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: implResp.Task.Revision,
		})
		if perr == nil || partialResp == nil || partialResp.Task == nil ||
			partialResp.Task.Milestones == nil || !partialResp.Task.Milestones.TestsPassed {
			t.Fatalf("expected partial verify to persist TestsPassed=true, got resp=%+v err=%v", partialResp, perr)
		}
		return svc, ws, auditID, partialResp.Task, origBytes
	}

	assertTestsInvalidated := func(t *testing.T, label string, m *types.TaskVerificationMilestones) {
		t.Helper()
		if m == nil || m.TestsPassed || m.TestsStatus != "not_run" || m.TestsMode != "not_run" ||
			m.TestsSnapshotSHA != "" || m.TestsRevision != 0 || len(m.TestsCommandIDs) != 0 || m.TestsPassedAt != nil ||
			m.IndependentReviewPassed || m.ReviewSnapshotSHA != "" || m.ReviewRevision != 0 ||
			strings.TrimSpace(m.InvalidatedReason) == "" {
			t.Fatalf("%s: expected stale test/review milestones invalidated, got %+v", label, m)
		}
	}

	t.Run("ordinary_subsequent_edit_invalidates_via_live_drift_and_verify", func(t *testing.T) {
		// Case 1: CheckLiveWorkspaceDrift via Tasks(get) on IMPLEMENTED task.
		svc, ws, auditID, task, _ := setupPartialVerified(t)
		if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"drifted_v3\" }\n"), 0o600); err != nil {
			t.Fatalf("write drifted_v3: %v", err)
		}
		gotResp, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID, TaskID: task.ID})
		if err != nil {
			t.Fatalf("Tasks(get) after drift: %v", err)
		}
		if gotResp.Task.Status != types.TaskImplemented || gotResp.Task.Revision != task.Revision {
			t.Fatalf("expected status IMPLEMENTED & retryable revision %d, got status=%s rev=%d", task.Revision, gotResp.Task.Status, gotResp.Task.Revision)
		}
		assertTestsInvalidated(t, "CheckLiveWorkspaceDrift(get)", gotResp.Task.Milestones)
		// Verify persisted durably on disk!
		diskCS, derr := svc.collabStore.LoadArtifactFree(auditID)
		if derr != nil || len(diskCS.Tasks) == 0 {
			t.Fatalf("LoadArtifactFree: cs=%+v err=%v", diskCS, derr)
		}
		assertTestsInvalidated(t, "disk after CheckLiveWorkspaceDrift", diskCS.Tasks[findTaskIdxByID(diskCS.Tasks, task.ID)].Milestones)

		// Case 2: Direct Tasks(verify) without calling get first -> rejects mismatch & persists invalidation.
		svc2, ws2, auditID2, task2, _ := setupPartialVerified(t)
		if err := os.WriteFile(filepath.Join(ws2, "app.go"), []byte("package app\nfunc Run() string { return \"drifted_v3\" }\n"), 0o600); err != nil {
			t.Fatalf("write drifted_v3 (case 2): %v", err)
		}
		verResp, verr := svc2.Tasks(ctx, transport.TasksRequest{
			Action:           "verify",
			AuditID:          auditID2,
			TaskID:           task2.ID,
			ExpectedRevision: task2.Revision,
		})
		if !errors.Is(verr, collab.ErrSnapshotMaterializationMismatch) {
			t.Fatalf("expected ErrSnapshotMaterializationMismatch on drifted verify, got %v", verr)
		}
		if verResp == nil || verResp.Task == nil {
			t.Fatalf("expected invalidated task returned with verify mismatch error")
		}
		assertTestsInvalidated(t, "verify(mismatch) resp", verResp.Task.Milestones)
		diskCS2, derr2 := svc2.collabStore.LoadArtifactFree(auditID2)
		if derr2 != nil {
			t.Fatalf("LoadArtifactFree case 2: %v", derr2)
		}
		assertTestsInvalidated(t, "disk after verify(mismatch)", diskCS2.Tasks[findTaskIdxByID(diskCS2.Tasks, task2.ID)].Milestones)

		// Case 3: RE_REVIEW_PENDING task retaining TestsPassed=true also invalidates on live drift.
		svc3, ws3, auditID3, task3, _ := setupPartialVerified(t)
		rrUpd, err := svc3.Tasks(ctx, transport.TasksRequest{
			Action:           "update",
			AuditID:          auditID3,
			TaskID:           task3.ID,
			ExpectedRevision: task3.Revision,
			Status:           types.TaskReReviewPending,
		})
		if err != nil || rrUpd.Task.Milestones == nil || !rrUpd.Task.Milestones.TestsPassed {
			t.Fatalf("expected TestsPassed preserved on same-snapshot RE_REVIEW_PENDING, got resp=%+v err=%v", rrUpd, err)
		}
		if err := os.WriteFile(filepath.Join(ws3, "app.go"), []byte("package app\nfunc Run() string { return \"drifted_v4\" }\n"), 0o600); err != nil {
			t.Fatalf("write drifted_v4: %v", err)
		}
		gotRR, err := svc3.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID3, TaskID: task3.ID})
		if err != nil {
			t.Fatalf("get RE_REVIEW_PENDING after drift: %v", err)
		}
		assertTestsInvalidated(t, "RE_REVIEW_PENDING drift", gotRR.Task.Milestones)
	})

	t.Run("revert_to_baseline_invalidates_before_proof1_rejection_and_on_get", func(t *testing.T) {
		// Case 1: Revert back to baseline -> direct verify hits Proof 1 baseline-equal FIRST,
		// MUST reject with ErrSnapshotUnchanged AND persist invalidated milestones (including CodeModified=false)!
		svc, ws, auditID, task, origBytes := setupPartialVerified(t)
		if err := os.WriteFile(filepath.Join(ws, "app.go"), origBytes, 0o600); err != nil {
			t.Fatalf("revert app.go to baseline: %v", err)
		}
		verResp, verr := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "verify",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: task.Revision,
		})
		if !errors.Is(verr, collab.ErrSnapshotUnchanged) {
			t.Fatalf("expected Proof 1 ErrSnapshotUnchanged after baseline revert, got %v", verr)
		}
		if verResp == nil || verResp.Task == nil {
			t.Fatalf("expected invalidated task returned with Proof 1 error")
		}
		assertTestsInvalidated(t, "verify(baseline revert) resp", verResp.Task.Milestones)
		if verResp.Task.Milestones.CodeModified || verResp.Task.Milestones.CodeModifiedSnapshotSHA != "" ||
			verResp.Task.Milestones.CodeModifiedRevision != 0 || verResp.Task.Milestones.CodeModifiedAt != nil {
			t.Fatalf("expected CodeModified cleared on baseline revert, got %+v", verResp.Task.Milestones)
		}
		diskCS, derr := svc.collabStore.LoadArtifactFree(auditID)
		if derr != nil {
			t.Fatalf("LoadArtifactFree after baseline revert verify: %v", derr)
		}
		diskTask := diskCS.Tasks[findTaskIdxByID(diskCS.Tasks, task.ID)]
		assertTestsInvalidated(t, "disk after baseline revert verify", diskTask.Milestones)
		if diskTask.Milestones.CodeModified || diskTask.Milestones.CodeModifiedSnapshotSHA != "" {
			t.Fatalf("expected persisted CodeModified=false on disk after baseline revert verify, got %+v", diskTask.Milestones)
		}

		// Case 2: Revert back to baseline -> Tasks(get) / CheckLiveWorkspaceDrift also persists invalidation!
		svc2, ws2, auditID2, task2, origBytes2 := setupPartialVerified(t)
		if err := os.WriteFile(filepath.Join(ws2, "app.go"), origBytes2, 0o600); err != nil {
			t.Fatalf("revert app.go to baseline (case 2): %v", err)
		}
		gotResp, gerr := svc2.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID2, TaskID: task2.ID})
		if gerr != nil {
			t.Fatalf("Tasks(get) after baseline revert: %v", gerr)
		}
		assertTestsInvalidated(t, "get after baseline revert", gotResp.Task.Milestones)
		if gotResp.Task.Milestones.CodeModified || gotResp.Task.Milestones.CodeModifiedSnapshotSHA != "" {
			t.Fatalf("expected CodeModified=false after baseline revert get, got %+v", gotResp.Task.Milestones)
		}
		diskCS2, derr2 := svc2.collabStore.LoadArtifactFree(auditID2)
		if derr2 != nil {
			t.Fatalf("LoadArtifactFree case 2: %v", derr2)
		}
		diskTask2 := diskCS2.Tasks[findTaskIdxByID(diskCS2.Tasks, task2.ID)]
		assertTestsInvalidated(t, "disk after baseline revert get", diskTask2.Milestones)
		if diskTask2.Milestones.CodeModified {
			t.Fatalf("expected persisted CodeModified=false on disk, got %+v", diskTask2.Milestones)
		}
	})

	t.Run("verified_task_manual_baseline_revert_clears_all_proof_fields_on_first_drift_check", func(t *testing.T) {
		assertAllMilestonesCleared := func(t *testing.T, label string, m *types.TaskVerificationMilestones) {
			t.Helper()
			assertTestsInvalidated(t, label, m)
			if m.CodeModified || m.CodeModifiedSnapshotSHA != "" || m.CodeModifiedRevision != 0 || m.CodeModifiedAt != nil ||
				m.ReReviewAuditID != "" || m.ReviewerModel != "" || m.ReviewPassedAt != nil {
				t.Fatalf("%s: expected CodeModified and all review/test proof fields cleared on first drift check, got %+v", label, m)
			}
		}

		setupVerifiedTask := func(t *testing.T) (*Service, string, string, *types.ImprovementTask, []byte) {
			t.Helper()
			cfg := testConfig()
			cfg.Autonomy.Mode = config.AutonomyModeAutonomous
			cfg.Autonomy.AllowWrites = true
			cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
			cmds := map[string]types.VerifyCommand{
				"safe_pass": {
					Cmd:            []string{exePath, "-test.run=^TestHelperPhase4ConfinedPass$"},
					TimeoutSeconds: 15,
					ExecutionSafe:  true,
				},
			}
			svc, _, _, ws, auditID, task, setReReview := setupPhase4AuditAndTask(
				t, cfg, []string{"app.go"}, cmds, []string{"safe_pass"}, types.TaskVerifyServerCommandAndReview,
			)
			t.Setenv("PHASE4_LIVE_WS", ws)
			origBytes, rerr := os.ReadFile(filepath.Join(ws, "app.go"))
			if rerr != nil {
				t.Fatalf("read baseline app.go: %v", rerr)
			}
			if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"fixed_v2\" }\n"), 0o600); err != nil {
				t.Fatalf("write fixed_v2: %v", err)
			}
			implResp, err := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "update",
				AuditID:          auditID,
				TaskID:           task.ID,
				ExpectedRevision: task.Revision,
				Status:           types.TaskImplemented,
			})
			if err != nil {
				t.Fatalf("update IMPLEMENTED: %v", err)
			}
			setReReview(true)
			planText := implResp.WorkflowCoordination.PerTaskGuidance[task.ID].ReReviewPlanText
			rrResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
				WorkspacePath: ws,
				Objective:     "Re-review for " + task.ID,
				PlanText:      planText,
				AuditType:     types.AuditGeneralArtifact,
				ArtifactPaths: []string{"app.go"},
				CallerFamily:  "anthropic",
				Models:        []string{"codex-gpt"},
				WaitSeconds:   intPtr(10),
			}, "", nil)
			if err != nil || rrResp.Verdict != types.VerdictPass {
				t.Fatalf("StartAudit re-review failed: resp=%+v err=%v", rrResp, err)
			}
			verResp, err := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "verify",
				AuditID:          auditID,
				TaskID:           task.ID,
				ExpectedRevision: implResp.Task.Revision,
				ReReviewAuditID:  rrResp.AuditID,
			})
			if err != nil || verResp.Task == nil || verResp.Task.Status != types.TaskVerified {
				t.Fatalf("verify VERIFIED failed: resp=%+v err=%v", verResp, err)
			}
			if vms := verResp.Task.Milestones; vms == nil || !vms.CodeModified || !vms.TestsPassed || !vms.IndependentReviewPassed {
				t.Fatalf("expected all 3 milestones true when VERIFIED, got %+v", vms)
			}
			return svc, ws, auditID, verResp.Task, origBytes
		}

		// Case 1: Manual baseline revert -> FIRST Tasks(get) clears ALL stale proof fields (including CodeModified)
		// in the same VERIFIED -> RE_REVIEW_PENDING transaction and persists on disk!
		svc1, ws1, auditID1, verTask1, origBytes1 := setupVerifiedTask(t)
		if err := os.WriteFile(filepath.Join(ws1, "app.go"), origBytes1, 0o600); err != nil {
			t.Fatalf("manual baseline revert (get): %v", err)
		}
		firstGet, err := svc1.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID1, TaskID: verTask1.ID})
		if err != nil {
			t.Fatalf("first Tasks(get) after verified baseline revert: %v", err)
		}
		if firstGet.Task == nil || firstGet.Task.Status != types.TaskReReviewPending || !firstGet.Task.DriftDetected {
			t.Fatalf("expected VERIFIED -> RE_REVIEW_PENDING + DriftDetected=true on first get, got %+v", firstGet.Task)
		}
		assertAllMilestonesCleared(t, "first Tasks(get) after verified baseline revert", firstGet.Task.Milestones)
		diskCS1, derr1 := svc1.collabStore.LoadArtifactFree(auditID1)
		if derr1 != nil {
			t.Fatalf("LoadArtifactFree (get): %v", derr1)
		}
		diskTask1 := diskCS1.Tasks[findTaskIdxByID(diskCS1.Tasks, verTask1.ID)]
		if diskTask1.Status != types.TaskReReviewPending || !diskTask1.DriftDetected {
			t.Fatalf("expected persisted RE_REVIEW_PENDING + DriftDetected on disk, got %+v", diskTask1)
		}
		assertAllMilestonesCleared(t, "disk after first Tasks(get)", diskTask1.Milestones)

		// Case 2: Manual baseline revert -> FIRST Tasks(list) also clears ALL stale proof fields on response & disk!
		svc2, ws2, auditID2, verTask2, origBytes2 := setupVerifiedTask(t)
		if err := os.WriteFile(filepath.Join(ws2, "app.go"), origBytes2, 0o600); err != nil {
			t.Fatalf("manual baseline revert (list): %v", err)
		}
		firstList, err := svc2.Tasks(ctx, transport.TasksRequest{Action: "list", AuditID: auditID2})
		if err != nil {
			t.Fatalf("first Tasks(list) after verified baseline revert: %v", err)
		}
		listIdx := findTaskIdxByID(firstList.Tasks, verTask2.ID)
		if listIdx < 0 || firstList.Tasks[listIdx].Status != types.TaskReReviewPending || !firstList.Tasks[listIdx].DriftDetected {
			t.Fatalf("expected VERIFIED -> RE_REVIEW_PENDING + DriftDetected=true on first list, got %+v", firstList.Tasks)
		}
		assertAllMilestonesCleared(t, "first Tasks(list) after verified baseline revert", firstList.Tasks[listIdx].Milestones)
		diskCS2, derr2 := svc2.collabStore.LoadArtifactFree(auditID2)
		if derr2 != nil {
			t.Fatalf("LoadArtifactFree (list): %v", derr2)
		}
		diskTask2 := diskCS2.Tasks[findTaskIdxByID(diskCS2.Tasks, verTask2.ID)]
		assertAllMilestonesCleared(t, "disk after first Tasks(list)", diskTask2.Milestones)
	})
}

func TestPhase8CollabF007TerminalExecMetadataLifecycleAndStrictCAS(t *testing.T) {
	ctx := context.Background()
	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("GO_WANT_PHASE4_CONFINED_FAIL", "1")
	t.Setenv("PHASE4_EXPECT_SUBSTR", "fixed_v2")
	t.Setenv("PHASE4_EXPECT_FILE", "app.go")

	// 1. Unit assertions on shared isActiveStagedExecution predicate across statuses.
	for _, st := range []types.TaskExecutionStatus{
		types.TaskExecPlanned,
		types.TaskExecStaged,
		types.TaskExecTested,
		types.TaskExecAwaitingConfirmation,
		types.TaskExecPaused,
		types.TaskExecPromoting,
		types.TaskExecPromotionInterrupted,
		types.TaskExecRollbackConflict,
	} {
		if !isActiveStagedExecution(&types.TaskExecutionAttempt{Status: st}) {
			t.Fatalf("expected isActiveStagedExecution(%s) == true", st)
		}
	}
	for _, st := range []types.TaskExecutionStatus{
		types.TaskExecFailed,
		types.TaskExecCancelled,
		types.TaskExecPromoted,
		types.TaskExecRolledBack,
		types.TaskExecInterrupted,
	} {
		if isActiveStagedExecution(&types.TaskExecutionAttempt{Status: st}) {
			t.Fatalf("expected isActiveStagedExecution(%s) == false", st)
		}
	}
	if isActiveStagedExecution(nil) {
		t.Fatal("expected isActiveStagedExecution(nil) == false")
	}

	// 2. Seed a real terminal FAILED execution record (allow_writes=true), then switch to allow_writes=false!
	writeCfg := testConfig()
	writeCfg.Autonomy.Mode = config.AutonomyModeAutonomous
	writeCfg.Autonomy.AllowWrites = true
	writeCfg.Autonomy.AllowUnconfinedTestSubprocesses = true
	cmds := map[string]types.VerifyCommand{
		"safe_fail_secret": {
			Cmd:            []string{exePath, "-test.run=^TestHelperPhase4ConfinedFailSecret$"},
			TimeoutSeconds: 15,
			ExecutionSafe:  true,
		},
	}
	writeSvc, store, _, ws, auditID, failedTask, _ := setupPhase4AuditAndTask(
		t, writeCfg, []string{"app.go"}, cmds, []string{"safe_fail_secret"}, types.TaskVerifyServerCommandAndReview,
	)
	t.Setenv("PHASE4_LIVE_WS", ws)

	edits := []types.FileEditOp{{
		Path:    "app.go",
		Action:  "modify",
		Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n",
	}}
	failResp, failErr := writeSvc.Tasks(ctx, transport.TasksRequest{
		Action:                 "execute",
		AuditID:                auditID,
		TaskID:                 failedTask.ID,
		ExpectedRevision:       failedTask.Revision,
		Edits:                  edits,
		VerifyCommandIDs:       []string{"safe_fail_secret"},
		MaxDiagnosisIterations: 3,
	})
	if failErr == nil || failResp == nil || failResp.Task == nil ||
		failResp.Task.ActiveExecution == nil || failResp.Task.ActiveExecution.Status != types.TaskExecFailed {
		t.Fatalf("expected retained TaskExecFailed execution, got resp=%+v err=%v", failResp, failErr)
	}
	failedAttemptID := failResp.Task.ActiveExecution.AttemptID

	// Also seed a second task with retained terminal CANCELLED execution record.
	t2Resp, err := writeSvc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Cancelled staged execution task",
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("create task2: %v", err)
	}
	plan2, err := writeSvc.Tasks(ctx, transport.TasksRequest{
		Action:           "plan",
		AuditID:          auditID,
		TaskID:           t2Resp.Task.ID,
		ExpectedRevision: t2Resp.Task.Revision,
		Edits:            edits,
	})
	if err != nil {
		t.Fatalf("plan task2: %v", err)
	}
	cancelStaged2, err := writeSvc.Tasks(ctx, transport.TasksRequest{
		Action:           "cancel",
		AuditID:          auditID,
		TaskID:           t2Resp.Task.ID,
		ExpectedRevision: plan2.Task.Revision,
		Reason:           "abandoning staged plan",
	})
	if err != nil || cancelStaged2.Task.ActiveExecution == nil || cancelStaged2.Task.ActiveExecution.Status != types.TaskExecCancelled {
		t.Fatalf("expected retained TaskExecCancelled on task2, got resp=%+v err=%v", cancelStaged2, err)
	}
	cancelledAttemptID := cancelStaged2.Task.ActiveExecution.AttemptID

	// Build a host-mode service with allow_writes=false against the SAME session store!
	hostCfg := testConfig()
	hostCfg.Autonomy.Mode = config.AutonomyModeCollaborative
	hostCfg.Autonomy.AllowWrites = false
	hostSvc := New(hostCfg, store, engine.NewRegistry(), prompts.NewBuilder(""))

	// 3. Omitted (0) and stale expected_revision MUST be rejected fail-closed on metadata-only pause/resume/cancel!
	curRev := failResp.Task.Revision
	if _, err := hostSvc.Tasks(ctx, transport.TasksRequest{
		Action:  "pause",
		AuditID: auditID,
		TaskID:  failedTask.ID,
	}); !errors.Is(err, collab.ErrTaskRevisionMismatch) {
		t.Fatalf("expected ErrTaskRevisionMismatch when expected_revision omitted on metadata-only pause, got %v", err)
	}
	if _, err := hostSvc.Tasks(ctx, transport.TasksRequest{
		Action:           "pause",
		AuditID:          auditID,
		TaskID:           failedTask.ID,
		ExpectedRevision: curRev + 7,
	}); !errors.Is(err, collab.ErrTaskRevisionMismatch) {
		t.Fatalf("expected ErrTaskRevisionMismatch when expected_revision stale on metadata-only pause, got %v", err)
	}

	// 4. Retained FAILED execution + allow_writes=false: metadata-only pause -> resume -> cancel ALL succeed
	//    while preserving terminal ActiveExecution diagnostics intact!
	pausedFailed, err := hostSvc.Tasks(ctx, transport.TasksRequest{
		Action:           "pause",
		AuditID:          auditID,
		TaskID:           failedTask.ID,
		ExpectedRevision: curRev,
		Reason:           "pausing after failed staged attempt",
	})
	if err != nil {
		t.Fatalf("metadata-only pause with retained FAILED execution failed: %v", err)
	}
	if pausedFailed.Task.HostLifecycleStatus != "paused" || pausedFailed.Task.Revision != curRev+1 ||
		pausedFailed.Task.ActiveExecution == nil || pausedFailed.Task.ActiveExecution.AttemptID != failedAttemptID ||
		pausedFailed.Task.ActiveExecution.Status != types.TaskExecFailed ||
		len(pausedFailed.Task.ActiveExecution.CommandResults) != 1 || pausedFailed.DiagnosisSummary == "" {
		t.Fatalf("expected paused lifecycle + preserved FAILED diagnostics, got resp=%+v", pausedFailed)
	}

	// Omitted and stale expected_revision rejected fail-closed on metadata-only resume!
	if _, err := hostSvc.Tasks(ctx, transport.TasksRequest{
		Action:  "resume",
		AuditID: auditID,
		TaskID:  failedTask.ID,
	}); !errors.Is(err, collab.ErrTaskRevisionMismatch) {
		t.Fatalf("expected ErrTaskRevisionMismatch when expected_revision omitted on metadata-only resume, got %v", err)
	}
	if _, err := hostSvc.Tasks(ctx, transport.TasksRequest{
		Action:           "resume",
		AuditID:          auditID,
		TaskID:           failedTask.ID,
		ExpectedRevision: curRev, // stale!
	}); !errors.Is(err, collab.ErrTaskRevisionMismatch) {
		t.Fatalf("expected ErrTaskRevisionMismatch when expected_revision stale on metadata-only resume, got %v", err)
	}

	resumedFailed, err := hostSvc.Tasks(ctx, transport.TasksRequest{
		Action:           "resume",
		AuditID:          auditID,
		TaskID:           failedTask.ID,
		ExpectedRevision: pausedFailed.Task.Revision,
		Reason:           "resuming host work after diagnosis",
	})
	if err != nil {
		t.Fatalf("metadata-only resume with retained FAILED execution failed: %v", err)
	}
	if resumedFailed.Task.HostLifecycleStatus != "active" ||
		resumedFailed.Task.ActiveExecution == nil || resumedFailed.Task.ActiveExecution.AttemptID != failedAttemptID ||
		resumedFailed.Task.ActiveExecution.Status != types.TaskExecFailed {
		t.Fatalf("expected resumed lifecycle + preserved FAILED diagnostics, got resp=%+v", resumedFailed)
	}

	// Omitted and stale expected_revision rejected fail-closed on metadata-only cancel!
	if _, err := hostSvc.Tasks(ctx, transport.TasksRequest{
		Action:  "cancel",
		AuditID: auditID,
		TaskID:  failedTask.ID,
	}); !errors.Is(err, collab.ErrTaskRevisionMismatch) {
		t.Fatalf("expected ErrTaskRevisionMismatch when expected_revision omitted on metadata-only cancel, got %v", err)
	}
	if _, err := hostSvc.Tasks(ctx, transport.TasksRequest{
		Action:           "cancel",
		AuditID:          auditID,
		TaskID:           failedTask.ID,
		ExpectedRevision: pausedFailed.Task.Revision, // stale!
	}); !errors.Is(err, collab.ErrTaskRevisionMismatch) {
		t.Fatalf("expected ErrTaskRevisionMismatch when expected_revision stale on metadata-only cancel, got %v", err)
	}

	cancelledFailed, err := hostSvc.Tasks(ctx, transport.TasksRequest{
		Action:           "cancel",
		AuditID:          auditID,
		TaskID:           failedTask.ID,
		ExpectedRevision: resumedFailed.Task.Revision,
		Reason:           "deferring task after diagnosis",
	})
	if err != nil {
		t.Fatalf("metadata-only cancel with retained FAILED execution failed: %v", err)
	}
	if cancelledFailed.Task.HostLifecycleStatus != "cancelled" || cancelledFailed.Task.Status != types.TaskDeferred ||
		cancelledFailed.Task.ActiveExecution == nil || cancelledFailed.Task.ActiveExecution.AttemptID != failedAttemptID ||
		cancelledFailed.Task.ActiveExecution.Status != types.TaskExecFailed || cancelledFailed.DiagnosisSummary == "" {
		t.Fatalf("expected cancelled/DEFERRED lifecycle + preserved FAILED diagnostics, got resp=%+v", cancelledFailed)
	}

	// 5. Retained CANCELLED execution + allow_writes=false: metadata-only pause -> resume -> cancel ALL succeed
	//    while preserving terminal CANCELLED ActiveExecution diagnostics intact!
	p2, err := hostSvc.Tasks(ctx, transport.TasksRequest{
		Action:           "pause",
		AuditID:          auditID,
		TaskID:           t2Resp.Task.ID,
		ExpectedRevision: cancelStaged2.Task.Revision,
		Reason:           "pausing after cancelled staged plan",
	})
	if err != nil || p2.Task.HostLifecycleStatus != "paused" ||
		p2.Task.ActiveExecution == nil || p2.Task.ActiveExecution.AttemptID != cancelledAttemptID ||
		p2.Task.ActiveExecution.Status != types.TaskExecCancelled {
		t.Fatalf("metadata-only pause after CANCELLED execution failed: resp=%+v err=%v", p2, err)
	}
	r2, err := hostSvc.Tasks(ctx, transport.TasksRequest{
		Action:           "resume",
		AuditID:          auditID,
		TaskID:           t2Resp.Task.ID,
		ExpectedRevision: p2.Task.Revision,
	})
	if err != nil || r2.Task.HostLifecycleStatus != "active" ||
		r2.Task.ActiveExecution == nil || r2.Task.ActiveExecution.Status != types.TaskExecCancelled {
		t.Fatalf("metadata-only resume after CANCELLED execution failed: resp=%+v err=%v", r2, err)
	}
	c2, err := hostSvc.Tasks(ctx, transport.TasksRequest{
		Action:           "cancel",
		AuditID:          auditID,
		TaskID:           t2Resp.Task.ID,
		ExpectedRevision: r2.Task.Revision,
		Reason:           "cancelling task after cancelled staged plan",
	})
	if err != nil || c2.Task.HostLifecycleStatus != "cancelled" || c2.Task.Status != types.TaskDeferred ||
		c2.Task.ActiveExecution == nil || c2.Task.ActiveExecution.AttemptID != cancelledAttemptID ||
		c2.Task.ActiveExecution.Status != types.TaskExecCancelled {
		t.Fatalf("metadata-only cancel after CANCELLED execution failed: resp=%+v err=%v", c2, err)
	}

	// 6. Active/interrupted promotion MUST still stay on staged/quarantine path (never bypassed by metadata-only path).
	t3Resp, err := hostSvc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Interrupted promotion guard task",
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("create task3: %v", err)
	}
	if _, err := hostSvc.collabStore.UpdateTx(auditID, func(st *persistence.CollabState) error {
		idx := findTaskIdxByID(st.Tasks, t3Resp.Task.ID)
		if idx < 0 {
			return errors.New("task3 missing")
		}
		st.Tasks[idx].ActiveExecution = &types.TaskExecutionAttempt{
			AttemptID: "exec_interrupted_guard",
			TaskID:    t3Resp.Task.ID,
			Status:    types.TaskExecPromotionInterrupted,
			PromotionIntent: &types.PromotionIntent{
				AttemptID: "exec_interrupted_guard",
				Status:    types.PromotionIntentInterrupted,
			},
		}
		return nil
	}); err != nil {
		t.Fatalf("seed PROMOTION_INTERRUPTED on task3: %v", err)
	}
	if _, err := hostSvc.Tasks(ctx, transport.TasksRequest{
		Action:           "pause",
		AuditID:          auditID,
		TaskID:           t3Resp.Task.ID,
		ExpectedRevision: t3Resp.Task.Revision,
	}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "promot") {
		t.Fatalf("expected PROMOTION_INTERRUPTED task pause refused, got %v", err)
	}
	if _, err := hostSvc.Tasks(ctx, transport.TasksRequest{
		Action:           "cancel",
		AuditID:          auditID,
		TaskID:           t3Resp.Task.ID,
		ExpectedRevision: t3Resp.Task.Revision,
	}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "rollback") {
		t.Fatalf("expected PROMOTION_INTERRUPTED task cancel refused directing to rollback, got %v", err)
	}
}
