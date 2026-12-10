package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/collab"
	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func TestAuditFixHelperCommand(t *testing.T) {
	if os.Getenv("GO_WANT_AUDIT_FIX_HELPER") != "1" {
		return
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "getwd error: %v\n", err)
		os.Exit(2)
	}

	if checkAbsent := os.Getenv("AUDIT_FIX_FORBID_REL_PATH"); checkAbsent != "" {
		target := filepath.Join(cwd, filepath.FromSlash(checkAbsent))
		if _, serr := os.Lstat(target); !errors.Is(serr, os.ErrNotExist) {
			fmt.Fprintf(os.Stderr, "denied path %q unexpectedly materialized in %s\n", checkAbsent, cwd)
			os.Exit(3)
		}
	}
	if checkPresent := os.Getenv("AUDIT_FIX_REQUIRE_REL_PATH"); checkPresent != "" {
		target := filepath.Join(cwd, filepath.FromSlash(checkPresent))
		if _, serr := os.Stat(target); serr != nil {
			fmt.Fprintf(os.Stderr, "required path %q missing in %s: %v\n", checkPresent, cwd, serr)
			os.Exit(4)
		}
	}

	if driftTarget := os.Getenv("AUDIT_FIX_DRIFT_TARGET"); driftTarget != "" {
		marker := os.Getenv("AUDIT_FIX_DRIFT_MARKER")
		shouldDrift := true
		if marker != "" {
			f, merr := os.OpenFile(marker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if merr != nil {
				shouldDrift = false
			} else {
				_ = f.Close()
			}
		}
		if shouldDrift {
			if werr := os.WriteFile(driftTarget, []byte("package app\nfunc Run() string { return \"drifted_during_verify\" }\n"), 0o600); werr != nil {
				fmt.Fprintf(os.Stderr, "drift write error: %v\n", werr)
				os.Exit(5)
			}
		}
	}

	if startedPath := os.Getenv("AUDIT_FIX_BARRIER_STARTED"); startedPath != "" {
		_ = os.WriteFile(startedPath, []byte("1"), 0o600)
		releasePath := os.Getenv("AUDIT_FIX_BARRIER_RELEASE")
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			if _, serr := os.Stat(releasePath); serr == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	fmt.Fprintln(os.Stdout, "audit fix helper command ok")
	os.Exit(0)
}

func waitForFileSignal(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for barrier file %s", path)
}

func TestAuditFixF001TaskCommitDriftClearsActiveAttemptAndRecovers(t *testing.T) {
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	collabStore := session.NewCollabStore(sessionsDir)
	ws := t.TempDir()
	appPath := filepath.Join(ws, "app.go")
	if err := os.WriteFile(appPath, []byte("package app\nfunc Run() string { return \"bug_v1\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go v1: %v", err)
	}

	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	driftMarker := filepath.Join(t.TempDir(), "drifted_once")
	t.Setenv("GO_WANT_AUDIT_FIX_HELPER", "1")
	t.Setenv("AUDIT_FIX_DRIFT_TARGET", appPath)
	t.Setenv("AUDIT_FIX_DRIFT_MARKER", driftMarker)

	cfg := testConfig()
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
	addTrustedVerifyCmdsForWS(t, cfg, ws, map[string]types.VerifyCommand{
		"mat_check": {
			Cmd:            []string{exePath, "-test.run=^TestAuditFixHelperCommand$"},
			TimeoutSeconds: 15,
			ExecutionSafe:  true,
		},
	})

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
			raw, _ := os.ReadFile(appPath)
			if strings.Contains(string(raw), "fixed_v2") || strings.Contains(string(raw), "drifted_during_verify") {
				reqText := "F-001: fix bug_v1 return value in app.go"
				if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
					reqText = fmt.Sprintf("%s (F-001): fix bug_v1 return value in app.go", tid)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictPass,
					Summary:            "Independent review verified current app.go",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: reqText, Status: "IMPLEMENTED", Evidence: "app.go:1-2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				}
				return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "bug_v1 present",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "fix bug_v1", Status: "MISSING", Evidence: "app.go:1-2"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Location: "app.go:2",
					Summary:  "Returns bug_v1",
					Status:   types.StatusOpen,
				}},
			}
			return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))
	ctx := context.Background()

	orig, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "F-001 commit drift cleanup test",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit(orig): %v", err)
	}
	dec, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    orig.AuditID,
		FindingIDs: []string{"F-001"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Fix bug_v1",
	})
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	created, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          orig.AuditID,
		Title:            "Fix bug_v1 return value in app.go",
		DecisionID:       dec.Decision.ID,
		FindingIDs:       []string{"F-001"},
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"mat_check"},
	})
	if err != nil {
		t.Fatalf("Tasks(create): %v", err)
	}
	task := created.Task

	// Edit workspace to fixed_v2 and mark IMPLEMENTED.
	if err := os.WriteFile(appPath, []byte("package app\nfunc Run() string { return \"fixed_v2\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go v2: %v", err)
	}
	implResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          orig.AuditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Status:           types.TaskImplemented,
	})
	if err != nil {
		t.Fatalf("Tasks(update IMPLEMENTED): %v", err)
	}

	// Independent PASS re-review bound to fixed_v2.
	rr1, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Re-review fixed_v2 for task " + task.ID,
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || rr1.Verdict != types.VerdictPass {
		t.Fatalf("StartAudit(rr1): resp=%+v err=%v", rr1, err)
	}

	// Verify triggers Proof 2 helper which drifts live app.go BEFORE Proof 4 commit recheck.
	_, verr := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          orig.AuditID,
		TaskID:           task.ID,
		ExpectedRevision: implResp.Task.Revision,
		ReReviewAuditID:  rr1.AuditID,
	})
	if !errors.Is(verr, collab.ErrSnapshotMaterializationMismatch) {
		t.Fatalf("expected ErrSnapshotMaterializationMismatch on commit-time drift, got %v", verr)
	}

	// Verify ActiveAttempt was cleared atomically, AttemptLog recorded failure, and TaskRegressed persisted.
	csAfterDrift, lerr := collabStore.Load(orig.AuditID)
	if lerr != nil {
		t.Fatalf("collabStore.Load after drift: %v", lerr)
	}
	if csAfterDrift.ActiveAttempt != nil {
		t.Fatalf("F-001 violation: ActiveAttempt wedged after commit rejection: %+v", csAfterDrift.ActiveAttempt)
	}
	if csAfterDrift.CollaborationState == types.CollabReReviewPending {
		t.Fatalf("F-001 violation: CollaborationState remained CollabReReviewPending after commit rejection")
	}
	if len(csAfterDrift.AttemptLog) == 0 {
		t.Fatalf("expected failed attempt logged in AttemptLog")
	}
	lastAtt := csAfterDrift.AttemptLog[len(csAfterDrift.AttemptLog)-1]
	if lastAtt.Kind != types.CollabAttemptTaskVerify || lastAtt.Status != "failed" || lastAtt.Error == "" {
		t.Fatalf("expected failed task_verify AttemptLog entry, got %+v", lastAtt)
	}
	if len(csAfterDrift.Tasks) != 1 || csAfterDrift.Tasks[0].Status != types.TaskRegressed || !csAfterDrift.Tasks[0].DriftDetected {
		t.Fatalf("expected persisted TaskRegressed with DriftDetected=true, got %+v", csAfterDrift.Tasks)
	}
	regTask := csAfterDrift.Tasks[0]

	// Retry flow: transition TaskRegressed -> TaskImplemented, run fresh PASS re-review, and verify SUCCEEDS.
	reImplResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          orig.AuditID,
		TaskID:           regTask.ID,
		ExpectedRevision: regTask.Revision,
		Status:           types.TaskImplemented,
		Reason:           "re-verify drifted code",
	})
	if err != nil {
		t.Fatalf("Tasks(update REGRESSED->IMPLEMENTED): %v", err)
	}
	rr2, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Fresh re-review after drift for task " + regTask.ID,
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || rr2.Verdict != types.VerdictPass {
		t.Fatalf("StartAudit(rr2): resp=%+v err=%v", rr2, err)
	}
	verOK, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          orig.AuditID,
		TaskID:           regTask.ID,
		ExpectedRevision: reImplResp.Task.Revision,
		ReReviewAuditID:  rr2.AuditID,
	})
	if err != nil {
		t.Fatalf("retry Tasks(verify) failed: %v", err)
	}
	if verOK.Task == nil || verOK.Task.Status != types.TaskVerified || verOK.Task.DriftDetected {
		t.Fatalf("expected retry Tasks(verify) to reach VERIFIED cleanly, got %+v", verOK.Task)
	}
	csFinal, _ := collabStore.Load(orig.AuditID)
	if csFinal.ActiveAttempt != nil {
		t.Fatalf("expected ActiveAttempt nil after retry verification, got %+v", csFinal.ActiveAttempt)
	}
}

func TestAuditFixF002TaskClosureRequiresCurrentSubstantivePass(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	ws := t.TempDir()
	appPath := filepath.Join(ws, "app.go")
	if err := os.WriteFile(appPath, []byte("package app\nfunc Run() string { return \"v1\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go v1: %v", err)
	}

	var mode atomic.Value
	mode.Store("fail")

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
			if mode.Load().(string) == "pass" {
				reqText := "F-001: fix Run return value in app.go"
				if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
					reqText = fmt.Sprintf("%s (F-001): fix Run return value in app.go", tid)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictPass,
					Summary:            "passed",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: reqText, Status: "IMPLEMENTED", Evidence: "app.go:1-2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				}
				if req.Round > 1 {
					res.Findings = []types.Finding{{
						ID:       "F-001",
						Stage:    2,
						Severity: types.SeverityHigh,
						Location: "app.go:2",
						Summary:  "Fixed",
						Status:   types.StatusFixed,
					}}
				}
				return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "failed",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "check", Status: "MISSING", Evidence: "app.go:1-2"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Location: "app.go:2",
					Summary:  "Still broken",
					Status:   types.StatusOpen,
				}},
			}
			return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
		},
	})

	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	ctx := context.Background()

	orig, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Original audit",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit(orig): %v", err)
	}
	dec, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    orig.AuditID,
		FindingIDs: []string{"F-001"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Fix app.go",
	})
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	created, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          orig.AuditID,
		Title:            "Fix Run return value in app.go",
		DecisionID:       dec.Decision.ID,
		FindingIDs:       []string{"F-001"},
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("Tasks(create): %v", err)
	}
	if err := os.WriteFile(appPath, []byte("package app\nfunc Run() string { return \"v2\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go v2: %v", err)
	}
	impl, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          orig.AuditID,
		TaskID:           created.Task.ID,
		ExpectedRevision: created.Task.Revision,
		Status:           types.TaskImplemented,
	})
	if err != nil {
		t.Fatalf("Tasks(update IMPLEMENTED): %v", err)
	}

	// Subtest A: Round 1 PASS followed by Round 2 FAIL displaces Round 1 evidence -> MUST REJECT round 1 and 0.
	mode.Store("pass")
	rrDisplaced, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Displaced PASS re-review for task " + created.Task.ID,
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || rrDisplaced.Verdict != types.VerdictPass {
		t.Fatalf("StartAudit(rrDisplaced): resp=%+v err=%v", rrDisplaced, err)
	}
	mode.Store("fail")
	rrAfterFail, err := svc.Reverify(ctx, transport.ReverifyRequest{
		AuditID:        rrDisplaced.AuditID,
		AuthorResponse: "follow-up check",
		WaitSeconds:    intPtr(10),
	}, nil)
	if err != nil || rrAfterFail.Verdict != types.VerdictFail {
		t.Fatalf("Reverify(FAIL): resp=%+v err=%v", rrAfterFail, err)
	}
	for _, reqRound := range []int{0, 1} {
		if _, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "verify",
			AuditID:          orig.AuditID,
			TaskID:           created.Task.ID,
			ExpectedRevision: impl.Task.Revision,
			ReReviewAuditID:  rrDisplaced.AuditID,
			ReReviewRound:    reqRound,
		}); err == nil {
			t.Fatalf("F-002 violation: expected displaced PASS round 1 (requestedRound=%d) to be rejected after Round 2 FAIL", reqRound)
		}
	}

	// Subtest B: Round 1 FAIL -> Round 2 triage_only -> Round 3 PASS (History.RoundNumber=3, SubstantiveRound=2).
	mode.Store("fail")
	rrTriageSeq, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Triage sequence re-review for task " + created.Task.ID,
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || rrTriageSeq.Verdict != types.VerdictFail {
		t.Fatalf("StartAudit(rrTriageSeq R1): resp=%+v err=%v", rrTriageSeq, err)
	}
	r2Triage, err := svc.Reverify(ctx, transport.ReverifyRequest{
		AuditID:        rrTriageSeq.AuditID,
		AuthorResponse: "triage round 2",
		TriageOnly:     true,
		WaitSeconds:    intPtr(10),
	}, nil)
	if err != nil || !r2Triage.TriageOnly || r2Triage.Round != 2 || r2Triage.SubstantiveRound != 1 {
		t.Fatalf("expected Round 2 triage_only (SubstantiveRound=1), got %+v err=%v", r2Triage, err)
	}
	mode.Store("pass")
	r3Pass, err := svc.Reverify(ctx, transport.ReverifyRequest{
		AuditID:        rrTriageSeq.AuditID,
		AuthorResponse: "substantive PASS round 3",
		WaitSeconds:    intPtr(10),
	}, nil)
	if err != nil || r3Pass.Verdict != types.VerdictPass || r3Pass.Round != 3 || r3Pass.SubstantiveRound != 2 {
		t.Fatalf("expected Round 3 PASS (Round=3, SubstantiveRound=2), got %+v err=%v", r3Pass, err)
	}

	// Passing ReReviewRound=2 (triage_only) MUST be rejected.
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          orig.AuditID,
		TaskID:           created.Task.ID,
		ExpectedRevision: impl.Task.Revision,
		ReReviewAuditID:  rrTriageSeq.AuditID,
		ReReviewRound:    2,
	}); err == nil {
		t.Fatalf("F-002 violation: expected triage_only ReReviewRound=2 to be rejected")
	}

	// Passing ReReviewRound=0 selects History.RoundNumber == 3 (NOT SubstantiveRound == 2).
	verResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          orig.AuditID,
		TaskID:           created.Task.ID,
		ExpectedRevision: impl.Task.Revision,
		ReReviewAuditID:  rrTriageSeq.AuditID,
		ReReviewRound:    0,
	})
	if err != nil {
		t.Fatalf("Tasks(verify round 3): %v", err)
	}
	if verResp.Task.Status != types.TaskVerified || verResp.Task.ReReviewRound != 3 {
		t.Fatalf("expected VERIFIED with ReReviewRound=3 (actual History.RoundNumber), got status=%s round=%d",
			verResp.Task.Status, verResp.Task.ReReviewRound)
	}
}

func TestAuditFixF003MaterializedSnapshotRespectsProjectDenyGlobs(t *testing.T) {
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"v1\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "extra.go"), []byte("package app\nfunc Extra() {}\n"), 0o600); err != nil {
		t.Fatalf("write extra.go: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(ws, "secret_notes"), 0o700); err != nil {
		t.Fatalf("mkdir secret_notes: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "secret_notes", "token.txt"), []byte("SECRET_TOKEN_XYZ\n"), 0o600); err != nil {
		t.Fatalf("write secret token: %v", err)
	}

	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("GO_WANT_AUDIT_FIX_HELPER", "1")
	t.Setenv("AUDIT_FIX_FORBID_REL_PATH", "secret_notes/token.txt")
	t.Setenv("AUDIT_FIX_REQUIRE_REL_PATH", "extra.go")

	cfg := testConfig()
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
	normWS, err := config.NormalizeWorkspacePath(ws)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath: %v", err)
	}
	cfg.Projects[normWS] = config.ProjectConfig{
		DenyGlobs: []string{"secret_notes/**"},
		VerifyCommands: map[string]types.VerifyCommand{
			"check_no_secret": {
				Cmd:            []string{exePath, "-test.run=^TestAuditFixHelperCommand$"},
				TimeoutSeconds: 15,
				ExecutionSafe:  true,
			},
		},
	}

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
			raw, _ := os.ReadFile(filepath.Join(ws, "app.go"))
			if strings.Contains(string(raw), "v2") {
				reqText := "F-001: return v2 value in app.go"
				if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
					reqText = fmt.Sprintf("%s (F-001): return v2 value in app.go", tid)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictPass,
					Summary:            "pass",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: reqText, Status: "IMPLEMENTED", Evidence: "app.go:1-2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				}
				return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "fail",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "fix", Status: "MISSING", Evidence: "app.go:1-2"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings:           []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Location: "app.go:2", Summary: "bug", Status: types.StatusOpen}},
			}
			return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))
	ctx := context.Background()

	orig, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "F-003 deny glob materialization test",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}
	dec, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    orig.AuditID,
		FindingIDs: []string{"F-001"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Fix app.go",
	})
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	created, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          orig.AuditID,
		Title:            "Return v2 value in app.go",
		DecisionID:       dec.Decision.ID,
		FindingIDs:       []string{"F-001"},
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"check_no_secret"},
	})
	if err != nil {
		t.Fatalf("Tasks(create): %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"v2\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go v2: %v", err)
	}
	impl, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          orig.AuditID,
		TaskID:           created.Task.ID,
		ExpectedRevision: created.Task.Revision,
		Status:           types.TaskImplemented,
	})
	if err != nil {
		t.Fatalf("Tasks(update): %v", err)
	}
	rr, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Re-review v2 for task " + created.Task.ID,
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || rr.Verdict != types.VerdictPass {
		t.Fatalf("StartAudit(rr): resp=%+v err=%v", rr, err)
	}

	verResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          orig.AuditID,
		TaskID:           created.Task.ID,
		ExpectedRevision: impl.Task.Revision,
		ReReviewAuditID:  rr.AuditID,
	})
	if err != nil {
		t.Fatalf("Tasks(verify) failed (secret_notes/token.txt leaked or full manifest mismatched): %v", err)
	}
	if verResp.Task.Status != types.TaskVerified {
		t.Fatalf("expected VERIFIED, got %s", verResp.Task.Status)
	}
}

func TestAuditFixF005F006DurableBudgetAuthorityAndRecovery(t *testing.T) {
	t.Parallel()
	t.Run("concurrent_budget_contention_non_raising_ceiling_and_attached_baseline_cleanup", func(t *testing.T) {
		sessionsDir := t.TempDir()
		store, err := session.NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		collabStore := session.NewCollabStore(sessionsDir)
		ws := t.TempDir()
		if err := os.WriteFile(filepath.Join(ws, "spec.md"), []byte("# Spec\n1. Must cap budget.\n"), 0o600); err != nil {
			t.Fatalf("write spec.md: %v", err)
		}

		pricing := types.ModelPricing{InputPer1M: 1e6, OutputPer1M: 1e6}
		var failBaseline atomic.Bool
		var baselineErrSentinel = errors.New("simulated baseline provider failure")

		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				if req.ReviewerAlias == "baseline" {
					if req.CostLedger == nil {
						return engine.RoundOutcome{}, errors.New("expected non-nil CostLedger on baseline")
					}
					resID, rerr := req.CostLedger.Reserve(req.AuditID, req.AttemptID, req.ReviewerAlias, "openai", req.Target.Model, "baseline", engine.BillableUpperBound{MaxCostUSD: 0.30})
					if rerr != nil {
						return engine.RoundOutcome{}, rerr
					}
					if failBaseline.Load() {
						req.CostLedger.MarkUncertain(resID)
						return engine.RoundOutcome{}, baselineErrSentinel
					}
					if serr := req.CostLedger.Settle(resID, types.TokenUsage{PromptTokens: 0, CompletionTokens: 0, UsageComplete: true}, types.ModelPricing{FixedPerCallUSD: 0.20}); serr != nil {
						return engine.RoundOutcome{}, serr
					}
					payload := `{"summary":"bsl","items":[{"id":"REQ-001","title":"Cap","description":"Cap budget","class":"EXPLICIT"}]}`
					if req.Validator != nil {
						vr := req.Validator(engine.TurnValidationInput{Round: 1, Turn: 1, MaxTurns: req.MaxTurns, RawAssistantText: payload})
						if !vr.Accepted || vr.FatalErr != nil {
							return engine.RoundOutcome{}, fmt.Errorf("baseline validator: %v", vr.FatalErr)
						}
					}
					return engine.RoundOutcome{FinalTurn: 1, RawAssistantText: payload, UsedModel: req.Target, TurnsUsed: 1}, nil
				}
				if strings.Contains(req.UserPrompt, "Discussion Thread") || strings.Contains(req.SystemPrompt, "DEBATE") {
					if req.CostLedger == nil {
						return engine.RoundOutcome{}, errors.New("expected non-nil CostLedger on discuss")
					}
					resID, rerr := req.CostLedger.Reserve(req.AuditID, req.AttemptID, req.ReviewerAlias, "anthropic", req.Target.Model, "discuss", engine.BillableUpperBound{MaxCostUSD: 0.05})
					if rerr != nil {
						return engine.RoundOutcome{}, rerr
					}
					if serr := req.CostLedger.Settle(resID, types.TokenUsage{UsageComplete: true}, types.ModelPricing{FixedPerCallUSD: 0.05}); serr != nil {
						return engine.RoundOutcome{}, serr
					}
					turn := &collab.DebateTurnOutput{
						Stance:            types.StanceDefend,
						Content:           "Budget constraint remains open.",
						ConclusionChanged: false,
					}
					return fakeValidatedDebateOutcome(req, turn, nil, nil)
				}

				if req.CostLedger != nil {
					resID, rerr := req.CostLedger.Reserve(req.AuditID, req.AttemptID, req.ReviewerAlias, "anthropic", req.Target.Model, "round", engine.BillableUpperBound{MaxCostUSD: 0.30})
					if rerr != nil {
						return engine.RoundOutcome{}, rerr
					}
					// Actual spend: 0.30 USD on Round 1 (single reviewer).
					if req.Round == 1 {
						if serr := req.CostLedger.Settle(resID, types.TokenUsage{PromptTokens: 0, CompletionTokens: 0, UsageComplete: true}, types.ModelPricing{FixedPerCallUSD: 0.30}); serr != nil {
							return engine.RoundOutcome{}, serr
						}
					} else {
						req.CostLedger.Release(resID)
					}
				}
				ev := []types.FileEvidence{testFileEvidence(t, ws, "spec.md", 1, 2)}
				res := &types.RoundResult{
					Verdict:           types.VerdictFail,
					Summary:           "needs work",
					DerivedInvariants: testPassInvariants(),
					Stage1PlanChecks:  []types.Stage1Check{{Requirement: "r", Status: "MISSING", Evidence: "spec.md:1-2"}},
					Findings:          []types.Finding{{ID: "F-001", Stage: 1, Severity: types.SeverityHigh, Location: "spec.md:1", Summary: "open", Status: types.StatusOpen}},
				}
				return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
			},
		})
		_ = pricing

		svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
		ctx := context.Background()

		// 1. Start audit with tight 1.00 USD ceiling; Round 1 spends 0.30 USD.
		r1, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Tight budget audit",
			AuditType:     types.AuditDesignOrPlan,
			ArtifactPaths: []string{"spec.md"},
			CallerFamily:  "google",
			Models:        []string{"claude-opus"},
			CostBudgetUSD: 1.00,
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if err != nil {
			t.Fatalf("StartAudit: %v", err)
		}
		if r1.CostLedger == nil || math.Abs(r1.CostLedger.BudgetUSD-1.00) > 1e-9 || math.Abs(r1.CostLedger.SpentUSD-0.30) > 1e-9 {
			t.Fatalf("unexpected r1 CostLedger: %+v", r1.CostLedger)
		}

		// 1b. Discuss turn shares the durable ledger, adds 0.05 USD without clobbering Round 1's 0.30 USD.
		if _, derr := svc.Discuss(ctx, transport.DiscussRequest{
			Action:          "start",
			AuditID:         r1.AuditID,
			Topic:           "Budget debate",
			FindingIDs:      []string{"fnd:r1:claude-opus:F-001#1"},
			Message:         "Is this really open?",
			TargetReviewers: []string{"claude-opus"},
		}, nil); derr != nil {
			t.Fatalf("Discuss(start with message): %v", derr)
		}
		csAfterDisc, _ := collabStore.Load(r1.AuditID)
		if math.Abs(csAfterDisc.CostLedger.SpentUSD-0.35) > 1e-9 || math.Abs(csAfterDisc.CostLedger.BudgetUSD-1.00) > 1e-9 {
			t.Fatalf("expected SpentUSD=0.35 and BudgetUSD=1.00 after Discuss, got %+v", csAfterDisc.CostLedger)
		}

		// 2. Attached Baseline(create) with HIGHER CostBudgetUSD=10.00 fails in RunRound after MarkUncertain(0.30):
		//    - Must NOT raise stored 1.00 ceiling.
		//    - Must durably persist UncertainUSD=0.30 even though RunRound failed.
		//    - Must release CollabActiveAttempt(baseline) cleanly.
		failBaseline.Store(true)
		_, berr := svc.Baseline(ctx, transport.BaselineRequest{
			Action:           "create",
			AuditID:          r1.AuditID,
			RequirementsText: "1. Must cap budget.",
			CallerFamily:     "google",
			CostBudgetUSD:    10.00,
		}, "", nil)
		if !errors.Is(berr, baselineErrSentinel) {
			t.Fatalf("expected baselineErrSentinel, got %v", berr)
		}
		csAfterFail, lerr := collabStore.Load(r1.AuditID)
		if lerr != nil {
			t.Fatalf("collabStore.Load: %v", lerr)
		}
		if csAfterFail.ActiveAttempt != nil {
			t.Fatalf("expected ActiveAttempt nil after failed attached baseline, got %+v", csAfterFail.ActiveAttempt)
		}
		if len(csAfterFail.AttemptLog) == 0 || csAfterFail.AttemptLog[len(csAfterFail.AttemptLog)-1].Kind != types.CollabAttemptBaseline || csAfterFail.AttemptLog[len(csAfterFail.AttemptLog)-1].Status != "failed" {
			t.Fatalf("expected failed baseline attempt record, got %+v", csAfterFail.AttemptLog)
		}
		if math.Abs(csAfterFail.CostLedger.BudgetUSD-1.00) > 1e-9 || math.Abs(csAfterFail.CostLedger.SpentUSD-0.35) > 1e-9 || math.Abs(csAfterFail.CostLedger.UncertainUSD-0.30) > 1e-9 {
			t.Fatalf("expected BudgetUSD=1.00, SpentUSD=0.35, UncertainUSD=0.30 after failed baseline, got %+v", csAfterFail.CostLedger)
		}

		// 3. Attached Baseline(create) succeeds with HIGHER CostBudgetUSD=10.00 -> spends 0.20 (total committed=0.85), ceiling stays 1.00!
		failBaseline.Store(false)
		bslOK, err := svc.Baseline(ctx, transport.BaselineRequest{
			Action:           "create",
			AuditID:          r1.AuditID,
			RequirementsText: "1. Must cap budget.",
			CallerFamily:     "google",
			CostBudgetUSD:    10.00,
			IdempotencyKey:   "bsl-attached-ok",
		}, "", nil)
		if err != nil || bslOK.BaselineID == "" {
			t.Fatalf("Baseline(create attached) failed: resp=%+v err=%v", bslOK, err)
		}
		csAfterOK, _ := collabStore.Load(r1.AuditID)
		if csAfterOK.ActiveAttempt != nil || math.Abs(csAfterOK.CostLedger.BudgetUSD-1.00) > 1e-9 || math.Abs(csAfterOK.CostLedger.SpentUSD-0.55) > 1e-9 || math.Abs(csAfterOK.CostLedger.UncertainUSD-0.30) > 1e-9 {
			t.Fatalf("unexpected CollabState after attached baseline success: active=%+v ledger=%+v", csAfterOK.ActiveAttempt, csAfterOK.CostLedger)
		}

		// 4. Reverify with HIGHER CostBudgetUSD=5.00 cannot raise session/collab ceiling (still 1.00) and
		//    concurrent independent CostLedgers contend atomically so total spent+reserved+uncertain <= 1.00!
		ledgerA := newAuditCostLedger(collabStore, r1.AuditID, 5.00, 1.00, true)
		ledgerB := newAuditCostLedger(collabStore, r1.AuditID, 5.00, 1.00, true)
		if math.Abs(ledgerA.BudgetUSD()-1.00) > 1e-9 || math.Abs(ledgerB.BudgetUSD()-1.00) > 1e-9 {
			t.Fatalf("expected effective BudgetUSD=1.00, got A=%v B=%v", ledgerA.BudgetUSD(), ledgerB.BudgetUSD())
		}
		// Remaining headroom is 1.00 - (0.55 + 0.30) = 0.15 USD.
		// Launch 2 concurrent Reserve(0.10) calls on independent ledgers: AT MOST ONE can succeed!
		var winCount, exceedCount atomic.Int32
		startGate := make(chan struct{})
		var wg sync.WaitGroup
		for idx, l := range []*engine.CostLedger{ledgerA, ledgerB} {
			wg.Add(1)
			go func(i int, cl *engine.CostLedger) {
				defer wg.Done()
				<-startGate
				_, rerr := cl.Reserve(r1.AuditID, fmt.Sprintf("att_c_%d", i), "claude-opus", "anthropic", "claude-opus-4-6", "contend", engine.BillableUpperBound{MaxCostUSD: 0.10})
				if rerr == nil {
					winCount.Add(1)
				} else if errors.Is(rerr, engine.ErrCostBudgetExceeded) {
					exceedCount.Add(1)
				} else {
					t.Errorf("unexpected Reserve error: %v", rerr)
				}
			}(idx, l)
		}
		close(startGate)
		wg.Wait()
		if winCount.Load() != 1 || exceedCount.Load() != 1 {
			t.Fatalf("expected exactly 1 budget winner and 1 ErrCostBudgetExceeded loser, got win=%d exceed=%d", winCount.Load(), exceedCount.Load())
		}

		// Also verify Reverify with higher CostBudgetUSD=5.00 does NOT raise stored Session.Request.CostBudgetUSD!
		r2, err := svc.Reverify(ctx, transport.ReverifyRequest{
			AuditID:        r1.AuditID,
			AuthorResponse: "reverify higher cap ignored",
			CostBudgetUSD:  5.00,
			WaitSeconds:    intPtr(10),
		}, nil)
		if err != nil {
			// Note: fakeEngine's Reverify attempts Reserve(0.30) which exceeds remaining 0.05 -> ErrCostBudgetExceeded inside Round -> JobFailed!
			t.Fatalf("Reverify returned unexpected RPC err: %v", err)
		}
		if r2.Status != types.JobFailed || !strings.Contains(r2.Error, "budget exceeded") {
			t.Fatalf("expected Reverify to fail closed on remaining 0.05 headroom even with CostBudgetUSD=5.00, got status=%s err=%q", r2.Status, r2.Error)
		}
		sessDisk, _ := store.Load(r1.AuditID)
		if math.Abs(sessDisk.Request.CostBudgetUSD-1.00) > 1e-9 {
			t.Fatalf("F-005 violation: Reverify raised Session.Request.CostBudgetUSD from 1.00 to %v", sessDisk.Request.CostBudgetUSD)
		}
		csFinal, _ := collabStore.Load(r1.AuditID)
		if math.Abs(csFinal.CostLedger.BudgetUSD-1.00) > 1e-9 {
			t.Fatalf("F-005 violation: CollabState.CostLedger.BudgetUSD raised to %v", csFinal.CostLedger.BudgetUSD)
		}
		totalAccounted := csFinal.CostLedger.SpentUSD + csFinal.CostLedger.ReservedUSD + csFinal.CostLedger.UncertainUSD
		if totalAccounted > 1.00+1e-9 {
			t.Fatalf("F-005 violation: total accounted USD %.6f exceeded ceiling 1.00", totalAccounted)
		}
	})

	t.Run("interrupted_core_round_recovers_dead_reservation_without_touching_live_pid", func(t *testing.T) {
		sessionsDir := t.TempDir()
		store, err := session.NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		collabStore := session.NewCollabStore(sessionsDir)
		ws := t.TempDir()
		if err := os.WriteFile(filepath.Join(ws, "spec.md"), []byte("# Spec\n"), 0o600); err != nil {
			t.Fatalf("write spec.md: %v", err)
		}

		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				if req.CostLedger != nil {
					if _, rerr := req.CostLedger.Reserve(req.AuditID, req.AttemptID, req.ReviewerAlias, "anthropic", req.Target.Model, "round", engine.BillableUpperBound{MaxCostUSD: 0.30}); rerr != nil {
						return engine.RoundOutcome{}, rerr
					}
				}
				return fakeValidatedOutcome(req, testPassResult("ok"), []types.FileEvidence{testFileEvidence(t, ws, "spec.md", 1, 1)}, nil, nil, nil)
			},
		})
		svc := New(testConfig(), store, reg, prompts.NewBuilder(""))

		const auditID = "aud_f006_core_crash"
		now := time.Now().UTC()
		if err := store.Save(&persistence.Session{
			SchemaVersion: persistence.CurrentSessionSchemaVersion,
			AuditID:       auditID,
			Status:        types.JobInterrupted,
			OwnerPID:      99999999,
			HostFamily:    "google",
			AuditType:     types.AuditDesignOrPlan,
			WorkspacePath: ws,
			Request: persistence.PersistedAuditSpec{
				WorkspacePath: ws,
				Objective:     "Crash recovery test",
				AuditType:     types.AuditDesignOrPlan,
				ArtifactPaths: []string{"spec.md"},
				CostBudgetUSD: 1.00,
			},
			MaxRounds:     3,
			ActiveAttempt: &persistence.ActiveAttempt{AttemptID: "att_dead_core", StartedAt: now.Add(-time.Minute)},
			ReviewerOrder: []string{"claude-opus"},
			Reviewers:     map[string]*persistence.ReviewerState{"claude-opus": {Model: testConfig().Models[0]}},
			CreatedAt:     now.Add(-time.Minute),
			UpdatedAt:     now.Add(-time.Minute),
		}); err != nil {
			t.Fatalf("store.Save: %v", err)
		}

		// Seed collab/<auditID>.json with NO CollabActiveAttempt, 1 dead core reservation (0.75) and 1 live PID reservation (0.15).
		if _, _, err := collabStore.ReserveBudget(auditID, 1.00, false, types.CostEntry{
			ReservationID: "res_dead_core",
			AuditID:       auditID,
			AttemptID:     "att_dead_core",
			OwnerPID:      99999999,
			ReviewerAlias: "claude-opus",
			Provider:      "anthropic",
			Model:         "claude-opus-4-6",
			Phase:         "round",
			ReservedUSD:   0.75,
		}); err != nil {
			t.Fatalf("ReserveBudget dead: %v", err)
		}
		if _, _, err := collabStore.ReserveBudget(auditID, 1.00, false, types.CostEntry{
			ReservationID: "res_live_other",
			AuditID:       auditID,
			AttemptID:     "att_live_other",
			OwnerPID:      os.Getpid(),
			ReviewerAlias: "other",
			Provider:      "openai",
			Model:         "gpt-5.4",
			Phase:         "other",
			ReservedUSD:   0.15,
		}); err != nil {
			t.Fatalf("ReserveBudget live: %v", err)
		}

		// FinalizeInterruptedAudit must transition att_dead_core's reservation to UncertainUSD=0.75
		// while preserving res_live_other (OwnerPID=os.Getpid()) as "reserved"!
		finalized, err := svc.recovery.FinalizeInterruptedAudit(auditID)
		if err != nil {
			t.Fatalf("FinalizeInterruptedAudit: %v", err)
		}
		if finalized.ActiveAttempt != nil {
			t.Fatalf("expected ActiveAttempt nil after FinalizeInterruptedAudit, got %+v", finalized.ActiveAttempt)
		}

		cs, err := collabStore.Load(auditID)
		if err != nil {
			t.Fatalf("collabStore.Load: %v", err)
		}
		if cs.ActiveAttempt != nil {
			t.Fatalf("expected CollabActiveAttempt nil")
		}
		if math.Abs(cs.CostLedger.UncertainUSD-0.75) > 1e-9 || math.Abs(cs.CostLedger.ReservedUSD-0.15) > 1e-9 {
			t.Fatalf("expected UncertainUSD=0.75 and ReservedUSD=0.15, got %+v", cs.CostLedger)
		}

		// Follow-up Reverify trying to reserve 0.30 USD (0.75 uncertain + 0.15 reserved + 0.30 > 1.00) must be blocked!
		r2, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
			AuditID:        auditID,
			AuthorResponse: "resume after crash",
			WaitSeconds:    intPtr(10),
		}, nil)
		if err != nil {
			t.Fatalf("Reverify RPC error: %v", err)
		}
		if r2.Status != types.JobFailed || !strings.Contains(r2.Error, "budget exceeded") {
			t.Fatalf("expected over-budget follow-up round blocked by UncertainUSD, got status=%s err=%q", r2.Status, r2.Error)
		}

		// Live PID's untouched reservation remains settleable!
		snapSettled, boundViolated, serr := collabStore.SettleBudget(auditID, "res_live_other", 0.10, true, true)
		if serr != nil || boundViolated {
			t.Fatalf("expected live reservation res_live_other still settleable, got err=%v bound=%v", serr, boundViolated)
		}
		if math.Abs(snapSettled.SpentUSD-0.10) > 1e-9 || math.Abs(snapSettled.ReservedUSD) > 1e-9 || math.Abs(snapSettled.UncertainUSD-0.75) > 1e-9 {
			t.Fatalf("unexpected ledger after settling live reservation: %+v", snapSettled)
		}
	})

	t.Run("reverify_step_a_and_cancel_recover_dead_reservations_and_settle_bound_violation_wraps_sentinel", func(t *testing.T) {
		sessionsDir := t.TempDir()
		store, err := session.NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		collabStore := session.NewCollabStore(sessionsDir)
		ws := t.TempDir()
		if err := os.WriteFile(filepath.Join(ws, "spec.md"), []byte("# Spec\n"), 0o600); err != nil {
			t.Fatalf("write spec.md: %v", err)
		}

		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				if req.CostLedger != nil {
					if _, rerr := req.CostLedger.Reserve(req.AuditID, req.AttemptID, req.ReviewerAlias, "anthropic", req.Target.Model, "round", engine.BillableUpperBound{MaxCostUSD: 0.30}); rerr != nil {
						return engine.RoundOutcome{}, rerr
					}
				}
				return fakeValidatedOutcome(req, testPassResult("ok"), []types.FileEvidence{testFileEvidence(t, ws, "spec.md", 1, 1)}, nil, nil, nil)
			},
		})
		svc := New(testConfig(), store, reg, prompts.NewBuilder(""))

		// 1. Reverify Step A inline recovery of ActiveAttempt moves reservation for interruptedAttemptID into UncertainUSD.
		const revID = "aud_f006_reverify_stepa"
		now := time.Now().UTC()
		if err := store.Save(&persistence.Session{
			SchemaVersion: persistence.CurrentSessionSchemaVersion,
			AuditID:       revID,
			Status:        types.JobInterrupted,
			OwnerPID:      99999999,
			HostFamily:    "google",
			AuditType:     types.AuditDesignOrPlan,
			WorkspacePath: ws,
			Request: persistence.PersistedAuditSpec{
				WorkspacePath: ws,
				Objective:     "Step A recovery test",
				AuditType:     types.AuditDesignOrPlan,
				ArtifactPaths: []string{"spec.md"},
				CostBudgetUSD: 1.00,
			},
			MaxRounds:     3,
			ActiveAttempt: &persistence.ActiveAttempt{AttemptID: "att_stepa_crash", StartedAt: now.Add(-time.Minute)},
			ReviewerOrder: []string{"claude-opus"},
			Reviewers:     map[string]*persistence.ReviewerState{"claude-opus": {Model: testConfig().Models[0]}},
			CreatedAt:     now.Add(-time.Minute),
			UpdatedAt:     now.Add(-time.Minute),
		}); err != nil {
			t.Fatalf("store.Save revID: %v", err)
		}
		if _, _, err := collabStore.ReserveBudget(revID, 1.00, false, types.CostEntry{
			ReservationID: "res_stepa",
			AuditID:       revID,
			AttemptID:     "att_stepa_crash",
			OwnerPID:      os.Getpid(), // Even if PID were recycled/same, Step A targets interruptedAttemptID!
			ReviewerAlias: "claude-opus",
			Provider:      "anthropic",
			Model:         "claude-opus-4-6",
			Phase:         "round",
			ReservedUSD:   0.80,
		}); err != nil {
			t.Fatalf("ReserveBudget stepa: %v", err)
		}
		rStepA, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
			AuditID:        revID,
			AuthorResponse: "resume inline",
			WaitSeconds:    intPtr(10),
		}, nil)
		if err != nil {
			t.Fatalf("Reverify(step A): %v", err)
		}
		if rStepA.Status != types.JobFailed || !strings.Contains(rStepA.Error, "budget exceeded") {
			t.Fatalf("expected Reverify blocked by recovered 0.80 UncertainUSD, got status=%s err=%q", rStepA.Status, rStepA.Error)
		}

		// 2. CancelWithRequest on a non-local crashed worker recovers dead-PID reservations cleanly.
		const cancelID = "aud_f006_cancel_dead"
		if err := store.Save(&persistence.Session{
			SchemaVersion: persistence.CurrentSessionSchemaVersion,
			AuditID:       cancelID,
			Status:        types.JobRunning,
			OwnerPID:      99999999,
			HostFamily:    "google",
			AuditType:     types.AuditDesignOrPlan,
			WorkspacePath: ws,
			Request: persistence.PersistedAuditSpec{
				WorkspacePath: ws,
				Objective:     "Cancel dead recovery test",
				AuditType:     types.AuditDesignOrPlan,
				ArtifactPaths: []string{"spec.md"},
				CostBudgetUSD: 1.00,
			},
			MaxRounds:     3,
			ActiveAttempt: &persistence.ActiveAttempt{AttemptID: "att_cancel_dead", StartedAt: now.Add(-time.Minute)},
			ReviewerOrder: []string{"claude-opus"},
			Reviewers:     map[string]*persistence.ReviewerState{"claude-opus": {Model: testConfig().Models[0]}},
			CreatedAt:     now.Add(-time.Minute),
			UpdatedAt:     now.Add(-time.Minute),
		}); err != nil {
			t.Fatalf("store.Save cancelID: %v", err)
		}
		if _, _, err := collabStore.ReserveBudget(cancelID, 1.00, false, types.CostEntry{
			ReservationID: "res_cancel_dead",
			AuditID:       cancelID,
			AttemptID:     "att_cancel_dead",
			OwnerPID:      99999999,
			ReviewerAlias: "claude-opus",
			Provider:      "anthropic",
			Model:         "claude-opus-4-6",
			Phase:         "round",
			ReservedUSD:   0.45,
		}); err != nil {
			t.Fatalf("ReserveBudget cancel_dead: %v", err)
		}
		cancelResp, err := svc.Cancel(cancelID)
		if err != nil {
			t.Fatalf("Cancel: %v", err)
		}
		if cancelResp.Status != types.JobCancelled || cancelResp.CostLedger == nil || math.Abs(cancelResp.CostLedger.UncertainUSD-0.45) > 1e-9 || math.Abs(cancelResp.CostLedger.ReservedUSD) > 1e-9 {
			t.Fatalf("expected Cancel to recover dead reservation into UncertainUSD=0.45, got resp=%+v", cancelResp)
		}

		// 3. Settle exceeding reserved bound wraps BOTH engine.ErrProviderBillingBoundViolated and session.ErrBudgetBoundViolated.
		const bvID = "aud_f005_bound_violated"
		ledger := newAuditCostLedger(collabStore, bvID, 1.00, 1.00, false)
		resID, err := ledger.Reserve(bvID, "att_bv", "claude-opus", "anthropic", "claude-opus-4-6", "round", engine.BillableUpperBound{MaxCostUSD: 0.10})
		if err != nil {
			t.Fatalf("Reserve bv: %v", err)
		}
		serr := ledger.Settle(resID, types.TokenUsage{UsageComplete: true}, types.ModelPricing{FixedPerCallUSD: 0.50})
		if !errors.Is(serr, engine.ErrProviderBillingBoundViolated) || !errors.Is(serr, session.ErrBudgetBoundViolated) {
			t.Fatalf("expected Settle to wrap ErrProviderBillingBoundViolated + ErrBudgetBoundViolated, got %v", serr)
		}
		if _, rerr := ledger.Reserve(bvID, "att_bv", "claude-opus", "anthropic", "claude-opus-4-6", "round", engine.BillableUpperBound{MaxCostUSD: 0.05}); !errors.Is(rerr, engine.ErrProviderBillingBoundViolated) || !errors.Is(rerr, session.ErrBudgetBoundViolated) {
			t.Fatalf("expected post-violation Reserve to fail closed with bound violation sentinels, got %v", rerr)
		}
	})

	t.Run("zero_budget_core_audit_persists_turn1_and_enforces_mid_round_ceiling_from_attached_baseline", func(t *testing.T) {
		sessionsDir := t.TempDir()
		store, err := session.NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		collabStore := session.NewCollabStore(sessionsDir)
		ws := t.TempDir()
		if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"ok\" }\n"), 0o600); err != nil {
			t.Fatalf("write app.go: %v", err)
		}

		var coreHTTPCalls atomic.Int32
		var baselineHTTPCalls atomic.Int32
		var turn1SawMaxTokens atomic.Bool
		var baselineSawMaxTokens atomic.Bool

		turn1InFlight := make(chan struct{})
		allowTurn1Resp := make(chan struct{})
		var onceTurn1 sync.Once

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rawBody, _ := io.ReadAll(r.Body)
			var payload map[string]any
			_ = json.Unmarshal(rawBody, &payload)
			hasMaxTokens := payload["max_tokens"] != nil

			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(string(rawBody), "Independent Pre-Rationale Functional Baseline Analysis") {
				baselineHTTPCalls.Add(1)
				baselineSawMaxTokens.Store(hasMaxTokens)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role":    "assistant",
						"content": `{"summary":"tight cap baseline","items":[{"id":"REQ-001","title":"Cap","description":"Enforce budget cap","class":"EXPLICIT"}]}`,
					}}},
					"usage": map[string]any{"prompt_tokens": 1000, "completion_tokens": 500},
				})
				return
			}

			n := coreHTTPCalls.Add(1)
			if n == 1 {
				turn1SawMaxTokens.Store(hasMaxTokens)
				onceTurn1.Do(func() { close(turn1InFlight) })
				select {
				case <-allowTurn1Resp:
				case <-r.Context().Done():
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role": "assistant",
						"tool_calls": []any{map[string]any{
							"id":       "tc_read_app",
							"type":     "function",
							"function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`},
						}},
					}}},
					"usage": map[string]any{"prompt_tokens": 1000, "completion_tokens": 500},
				})
				return
			}

			// Turn 2 must NEVER reach HTTP once tight ceiling is activated mid-round.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"unexpected","derived_invariants":[],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
				"usage": map[string]any{"prompt_tokens": 1000, "completion_tokens": 500},
			})
		}))
		defer srv.Close()

		pricing := types.ModelPricing{
			InputPer1M:      2.0,
			OutputPer1M:     4.0,
			FixedPerCallUSD: 0.25,
		}
		cfg := testConfig()
		cfg.Providers = map[string]config.ProviderConfig{
			"oai": {
				Type:    config.ProviderTypeOpenAICompat,
				BaseURL: srv.URL + "/v1",
				APIKey:  "test-key",
				Pricing: map[string]types.ModelPricing{
					"codex/gpt-5.4": pricing,
				},
			},
		}
		cfg.Models = []types.ModelConfig{
			{
				Alias:     "codex-gpt",
				Family:    "openai",
				Engine:    "multi-provider",
				Provider:  "oai",
				Model:     "codex/gpt-5.4",
				APIFormat: config.APIFormatOpenAIChat,
			},
		}

		reg := engine.NewRegistry()
		multi := engine.NewMultiProviderEngine(cfg, prompts.NewBuilder(""))
		multi.RegisterAliases(reg)
		svc := New(cfg, store, reg, prompts.NewBuilder(""))

		ctx := context.Background()
		r0, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Zero-budget mid-round ceiling activation test",
			AuditType:     types.AuditGeneralArtifact,
			ArtifactPaths: []string{"app.go"},
			CallerFamily:  "anthropic",
			Models:        []string{"codex-gpt"},
			CostBudgetUSD: 0, // Zero initial budget, no prior collab/<auditID>.json
			WaitSeconds:   intPtr(0),
		}, "", nil)
		if err != nil || r0.AuditID == "" {
			t.Fatalf("StartAudit(CostBudgetUSD=0): resp=%+v err=%v", r0, err)
		}

		<-turn1InFlight
		// Even during Turn 1 on a zero-budget core audit, Reserve created collab/<auditID>.json durably.
		csDuringT1, lerr := collabStore.Load(r0.AuditID)
		if lerr != nil {
			close(allowTurn1Resp)
			t.Fatalf("expected durable collab/%s.json created by Turn 1 Reserve on zero-budget audit, got err=%v", r0.AuditID, lerr)
		}
		if csDuringT1.CostLedger.BudgetUSD != 0 || csDuringT1.CostLedger.ReservedUSD <= 0 {
			close(allowTurn1Resp)
			t.Fatalf("expected BudgetUSD=0 and ReservedUSD>0 during Turn 1, got %+v", csDuringT1.CostLedger)
		}

		turn2Paused := make(chan struct{})
		releaseTurn2 := make(chan struct{})
		var onceTurn2 sync.Once

		type statusOut struct {
			resp *transport.AuditResponse
			err  error
		}
		statusCh := make(chan statusOut, 1)
		go func() {
			resp, gerr := svc.GetStatus(ctx, r0.AuditID, 20, func(snap types.ProgressSnapshot) {
				if snap.Turn == 2 {
					onceTurn2.Do(func() { close(turn2Paused) })
					<-releaseTurn2
				}
			})
			statusCh <- statusOut{resp: resp, err: gerr}
		}()

		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if job, ok := svc.jobs.GetActive(r0.AuditID); ok && job != nil {
				job.mu.Lock()
				subs := len(job.subscribers)
				job.mu.Unlock()
				if subs > 0 {
					break
				}
			}
			time.Sleep(5 * time.Millisecond)
		}

		close(allowTurn1Resp)
		<-turn2Paused

		// Before Turn 2 Reserve runs, Turn 1 settled 0.254 USD into collab/<auditID>.json (still BudgetUSD=0).
		csAfterT1, lerr := collabStore.Load(r0.AuditID)
		if lerr != nil {
			close(releaseTurn2)
			t.Fatalf("collabStore.Load after Turn 1: %v", lerr)
		}
		const wantSingleCallCost = 0.254 // 1000*2/1e6 + 500*4/1e6 + 0.25
		if csAfterT1.CostLedger.BudgetUSD != 0 || math.Abs(csAfterT1.CostLedger.SpentUSD-wantSingleCallCost) > 1e-9 || csAfterT1.CostLedger.ReservedUSD != 0 {
			close(releaseTurn2)
			t.Fatalf("expected BudgetUSD=0, SpentUSD=%.6f, ReservedUSD=0 after Turn 1 settle, got %+v", wantSingleCallCost, csAfterT1.CostLedger)
		}

		// While Turn 1->Turn 2 is active, attached Baseline(create) activates a tight positive 0.60 USD ceiling.
		// Turn 1 (0.254) + Baseline (0.254) = 0.508 <= 0.60 (so Baseline succeeds), leaving only 0.092 USD headroom
		// which blocks Turn 2's re-estimated bound (~0.29 USD) even though Turn 1 alone + Turn 2 would have fit!
		bslResp, berr := svc.Baseline(ctx, transport.BaselineRequest{
			Action:           "create",
			AuditID:          r0.AuditID,
			RequirementsText: "1. Enforce budget cap.",
			CallerFamily:     "anthropic",
			Models:           []string{"codex-gpt"},
			CostBudgetUSD:    0.60,
			IdempotencyKey:   "f005-midround-ceiling",
		}, "", nil)
		if berr != nil || bslResp == nil || bslResp.BaselineID == "" {
			close(releaseTurn2)
			t.Fatalf("attached Baseline(create) failed: resp=%+v err=%v", bslResp, berr)
		}
		if baselineHTTPCalls.Load() != 1 || !baselineSawMaxTokens.Load() {
			close(releaseTurn2)
			t.Fatalf("expected 1 enforced baseline HTTP call, hits=%d maxTokens=%v", baselineHTTPCalls.Load(), baselineSawMaxTokens.Load())
		}

		csAfterBsl, lerr := collabStore.Load(r0.AuditID)
		if lerr != nil {
			close(releaseTurn2)
			t.Fatalf("collabStore.Load after baseline: %v", lerr)
		}
		if math.Abs(csAfterBsl.CostLedger.BudgetUSD-0.60) > 1e-9 || math.Abs(csAfterBsl.CostLedger.SpentUSD-2*wantSingleCallCost) > 1e-9 {
			close(releaseTurn2)
			t.Fatalf("expected BudgetUSD=0.60 and SpentUSD=%.6f after baseline, got %+v", 2*wantSingleCallCost, csAfterBsl.CostLedger)
		}

		// Unblock Turn 2 -> ErrBudgetCeilingActivated triggers re-estimation -> ErrCostBudgetExceeded with ZERO Turn 2 HTTP calls!
		close(releaseTurn2)
		finalOut := <-statusCh
		if finalOut.err != nil || finalOut.resp == nil {
			t.Fatalf("GetStatus failed: %v", finalOut.err)
		}
		if finalOut.resp.Status != types.JobFailed || !strings.Contains(finalOut.resp.Error, engine.ErrCostBudgetExceeded.Error()) {
			t.Fatalf("expected core round to fail closed with %q after mid-round ceiling activation, got status=%s err=%q",
				engine.ErrCostBudgetExceeded.Error(), finalOut.resp.Status, finalOut.resp.Error)
		}
		if coreHTTPCalls.Load() != 1 || turn1SawMaxTokens.Load() {
			t.Fatalf("expected exactly 1 unenforced Turn-1 core HTTP call and 0 Turn-2 HTTP calls, got hits=%d t1MaxTokens=%v",
				coreHTTPCalls.Load(), turn1SawMaxTokens.Load())
		}
		csFinal, lerr := collabStore.Load(r0.AuditID)
		if lerr != nil {
			t.Fatalf("final collabStore.Load: %v", lerr)
		}
		if math.Abs(csFinal.CostLedger.BudgetUSD-0.60) > 1e-9 || math.Abs(csFinal.CostLedger.SpentUSD-2*wantSingleCallCost) > 1e-9 || csFinal.CostLedger.ReservedUSD != 0 {
			t.Fatalf("unexpected final CostLedger: %+v", csFinal.CostLedger)
		}
		if csFinal.CollaborationState != types.CollabFailed {
			t.Fatalf("expected CollabFailed synchronized after touched zero-budget audit failure, got %q", csFinal.CollaborationState)
		}
	})
}

func TestAuditFixF008IdempotencyInFlightConflictAndBaselineIntent(t *testing.T) {
	t.Run("concurrent_mismatched_fingerprint_waiters_immediate_conflict", func(t *testing.T) {
		sessionsDir := t.TempDir()
		store, err := session.NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		ws := t.TempDir()
		appPath := filepath.Join(ws, "app.go")
		if err := os.WriteFile(appPath, []byte("package app\nfunc Run() string { return \"bug_v1\" }\n"), 0o600); err != nil {
			t.Fatalf("write app.go: %v", err)
		}

		exePath, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		barrierDir := t.TempDir()
		startedFile := filepath.Join(barrierDir, "started")
		releaseFile := filepath.Join(barrierDir, "release")
		t.Setenv("GO_WANT_AUDIT_FIX_HELPER", "1")
		t.Setenv("AUDIT_FIX_BARRIER_STARTED", startedFile)
		t.Setenv("AUDIT_FIX_BARRIER_RELEASE", releaseFile)

		cfg := testConfig()
		cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
		addTrustedVerifyCmdsForWS(t, cfg, ws, map[string]types.VerifyCommand{
			"barrier_cmd": {
				Cmd:            []string{exePath, "-test.run=^TestAuditFixHelperCommand$"},
				TimeoutSeconds: 15,
				ExecutionSafe:  true,
			},
		})

		bslStarted := make(chan struct{})
		bslRelease := make(chan struct{})
		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				if req.ReviewerAlias == "baseline" {
					close(bslStarted)
					select {
					case <-bslRelease:
					case <-ctx.Done():
						return engine.RoundOutcome{}, ctx.Err()
					}
					payload := `{"summary":"bsl","items":[{"id":"REQ-001","title":"Run","description":"Desc","class":"EXPLICIT"}]}`
					if req.Validator != nil {
						_ = req.Validator(engine.TurnValidationInput{Round: 1, Turn: 1, MaxTurns: req.MaxTurns, RawAssistantText: payload})
					}
					return engine.RoundOutcome{FinalTurn: 1, RawAssistantText: payload, UsedModel: req.Target, TurnsUsed: 1}, nil
				}

				ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
				raw, _ := os.ReadFile(appPath)
				if strings.Contains(string(raw), "v2") {
					reqText := "F-001: return v2 value in app.go"
					if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
						reqText = fmt.Sprintf("%s (F-001): return v2 value in app.go", tid)
					}
					res := &types.RoundResult{
						Verdict:            types.VerdictPass,
						Summary:            "ok",
						DerivedInvariants:  testPassInvariants(),
						Stage1PlanChecks:   []types.Stage1Check{{Requirement: reqText, Status: "IMPLEMENTED", Evidence: "app.go:1-2"}},
						Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					}
					return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					Summary:            "fail",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "MISSING", Evidence: "app.go:1-2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings:           []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Location: "app.go:2", Summary: "bug", Status: types.StatusOpen}},
				}
				return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
			},
		})

		svc := New(cfg, store, reg, prompts.NewBuilder(""))
		ctx := context.Background()

		// 1. Baseline(create) concurrent mismatched-fingerprint waiter -> immediate IDEMPOTENCY_CONFLICT!
		bslErrCh := make(chan error, 1)
		go func() {
			_, rerr := svc.Baseline(ctx, transport.BaselineRequest{
				Action:           "create",
				WorkspacePath:    ws,
				RequirementsText: "Spec A",
				CallerFamily:     "anthropic",
				IdempotencyKey:   "inflight-bsl-k1",
			}, "", nil)
			bslErrCh <- rerr
		}()
		<-bslStarted
		_, bslConflictErr := svc.Baseline(ctx, transport.BaselineRequest{
			Action:           "create",
			WorkspacePath:    ws,
			RequirementsText: "Spec B (different)",
			CallerFamily:     "anthropic",
			IdempotencyKey:   "inflight-bsl-k1",
		}, "", nil)
		if bslConflictErr == nil || !strings.Contains(bslConflictErr.Error(), "IDEMPOTENCY_CONFLICT") || !errors.Is(bslConflictErr, session.ErrIdempotencyConflict) {
			close(bslRelease)
			t.Fatalf("expected immediate IDEMPOTENCY_CONFLICT on Baseline(create), got %v", bslConflictErr)
		}
		close(bslRelease)
		if leaderErr := <-bslErrCh; leaderErr != nil {
			t.Fatalf("Baseline leader failed: %v", leaderErr)
		}

		// Setup audit + decision + task for Findings(validate) and Tasks(verify) waiter tests.
		orig, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Waiter conflict test",
			AuditType:     types.AuditGeneralArtifact,
			ArtifactPaths: []string{"app.go"},
			CallerFamily:  "anthropic",
			Models:        []string{"codex-gpt"},
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if err != nil {
			t.Fatalf("StartAudit: %v", err)
		}
		dec, err := svc.Decide(ctx, transport.DecideRequest{
			Action:     "record",
			AuditID:    orig.AuditID,
			FindingIDs: []string{"F-001"},
			Outcome:    types.DecisionAccept,
			Rationale:  "Fix app.go",
		})
		if err != nil {
			t.Fatalf("Decide: %v", err)
		}
		created, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "create",
			AuditID:          orig.AuditID,
			Title:            "Return v2 value in app.go",
			DecisionID:       dec.Decision.ID,
			FindingIDs:       []string{"F-001"},
			AffectedFiles:    []string{"app.go"},
			VerificationMode: types.TaskVerifyServerCommandAndReview,
			VerifyCommandIDs: []string{"barrier_cmd"},
		})
		if err != nil {
			t.Fatalf("Tasks(create): %v", err)
		}

		// 2. Findings(validate) concurrent mismatched-fingerprint waiter -> immediate IDEMPOTENCY_CONFLICT!
		valErrCh := make(chan error, 1)
		go func() {
			_, ferr := svc.Findings(ctx, transport.FindingsRequest{
				Action:         "validate",
				AuditID:        orig.AuditID,
				VerifyCommands: []string{"barrier_cmd"},
				IdempotencyKey: "inflight-find-k1",
			})
			valErrCh <- ferr
		}()
		waitForFileSignal(t, startedFile)
		_, findConflictErr := svc.Findings(ctx, transport.FindingsRequest{
			Action:         "validate",
			AuditID:        orig.AuditID,
			VerifyCommands: []string{"barrier_cmd"},
			FindingChecks:  []types.FindingValidationCheck{{FindingID: "F-001", ExpectedSubstring: "bug_v1"}},
			IdempotencyKey: "inflight-find-k1",
		})
		if findConflictErr == nil || !strings.Contains(findConflictErr.Error(), "IDEMPOTENCY_CONFLICT") || !errors.Is(findConflictErr, session.ErrIdempotencyConflict) {
			_ = os.WriteFile(releaseFile, []byte("go"), 0o600)
			t.Fatalf("expected immediate IDEMPOTENCY_CONFLICT on Findings(validate), got %v", findConflictErr)
		}
		_ = os.WriteFile(releaseFile, []byte("go"), 0o600)
		if leaderErr := <-valErrCh; leaderErr != nil {
			t.Fatalf("Findings(validate) leader failed: %v", leaderErr)
		}

		// Reset barrier files for Tasks(verify).
		_ = os.Remove(startedFile)
		_ = os.Remove(releaseFile)

		if err := os.WriteFile(appPath, []byte("package app\nfunc Run() string { return \"v2\" }\n"), 0o600); err != nil {
			t.Fatalf("write app.go v2: %v", err)
		}
		impl, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "update",
			AuditID:          orig.AuditID,
			TaskID:           created.Task.ID,
			ExpectedRevision: created.Task.Revision,
			Status:           types.TaskImplemented,
		})
		if err != nil {
			t.Fatalf("Tasks(update): %v", err)
		}
		rr, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Re-review v2 for task " + created.Task.ID,
			AuditType:     types.AuditGeneralArtifact,
			ArtifactPaths: []string{"app.go"},
			CallerFamily:  "anthropic",
			Models:        []string{"codex-gpt"},
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if err != nil || rr.Verdict != types.VerdictPass {
			t.Fatalf("StartAudit(rr): resp=%+v err=%v", rr, err)
		}

		// 3. Tasks(verify) concurrent mismatched-fingerprint waiter -> immediate IDEMPOTENCY_CONFLICT!
		taskErrCh := make(chan error, 1)
		go func() {
			_, terr := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "verify",
				AuditID:          orig.AuditID,
				TaskID:           created.Task.ID,
				ExpectedRevision: impl.Task.Revision,
				ReReviewAuditID:  rr.AuditID,
				IdempotencyKey:   "inflight-task-k1",
			})
			taskErrCh <- terr
		}()
		waitForFileSignal(t, startedFile)
		_, taskConflictErr := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "verify",
			AuditID:          orig.AuditID,
			TaskID:           created.Task.ID,
			ExpectedRevision: impl.Task.Revision,
			ReReviewAuditID:  rr.AuditID,
			ReReviewRound:    99,
			IdempotencyKey:   "inflight-task-k1",
		})
		if taskConflictErr == nil || !strings.Contains(taskConflictErr.Error(), "IDEMPOTENCY_CONFLICT") || !errors.Is(taskConflictErr, session.ErrIdempotencyConflict) {
			_ = os.WriteFile(releaseFile, []byte("go"), 0o600)
			t.Fatalf("expected immediate IDEMPOTENCY_CONFLICT on Tasks(verify), got %v", taskConflictErr)
		}
		_ = os.WriteFile(releaseFile, []byte("go"), 0o600)
		if leaderErr := <-taskErrCh; leaderErr != nil {
			t.Fatalf("Tasks(verify) leader failed: %v", leaderErr)
		}
	})

	t.Run("cross_service_standalone_baseline_durable_intent_prevents_duplicate_call_and_heals_crash", func(t *testing.T) {
		sessionsDir := t.TempDir()
		store1, err := session.NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore 1: %v", err)
		}
		store2, err := session.NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore 2: %v", err)
		}
		ws := t.TempDir()

		var providerCalls atomic.Int32
		paused := make(chan struct{})
		release := make(chan struct{})
		var oncePaused sync.Once

		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				providerCalls.Add(1)
				oncePaused.Do(func() { close(paused) })
				select {
				case <-release:
				case <-ctx.Done():
					return engine.RoundOutcome{}, ctx.Err()
				}
				payload := `{"summary":"durable baseline","items":[{"id":"REQ-001","title":"Auth","description":"Auth flow","class":"EXPLICIT"}]}`
				if req.Validator != nil {
					vr := req.Validator(engine.TurnValidationInput{Round: 1, Turn: 1, MaxTurns: req.MaxTurns, RawAssistantText: payload})
					if !vr.Accepted || vr.FatalErr != nil {
						return engine.RoundOutcome{}, fmt.Errorf("validator error: %v", vr.FatalErr)
					}
				}
				return engine.RoundOutcome{FinalTurn: 1, RawAssistantText: payload, UsedModel: req.Target, TurnsUsed: 1}, nil
			},
		})

		svc1 := New(testConfig(), store1, reg, prompts.NewBuilder(""))
		svc2 := New(testConfig(), store2, reg, prompts.NewBuilder(""))

		ctx := context.Background()
		req := transport.BaselineRequest{
			Action:           "create",
			WorkspacePath:    ws,
			RequirementsText: "1. Multi-process durable intent test.",
			CallerFamily:     "anthropic",
			IdempotencyKey:   "mp-bsl-key-1",
		}

		type bslOut struct {
			resp *transport.BaselineResponse
			err  error
		}
		ch1 := make(chan bslOut, 1)
		go func() {
			r, rerr := svc1.Baseline(ctx, req, "", nil)
			ch1 <- bslOut{resp: r, err: rerr}
		}()
		<-paused

		// Second independent Service sharing sessionsDir sees durable PENDING intent -> ErrIdempotencyInProgress & 0 extra provider calls!
		_, err2 := svc2.Baseline(ctx, req, "", nil)
		if !errors.Is(err2, session.ErrIdempotencyInProgress) {
			close(release)
			t.Fatalf("expected ErrIdempotencyInProgress from second Service while first is in RunRound, got %v", err2)
		}
		if got := providerCalls.Load(); got != 1 {
			close(release)
			t.Fatalf("expected providerCalls=1 while second Service rejected in-progress, got %d", got)
		}

		close(release)
		out1 := <-ch1
		if out1.err != nil || out1.resp == nil || out1.resp.Replayed {
			t.Fatalf("svc1 Baseline(create) failed: resp=%+v err=%v", out1.resp, out1.err)
		}
		if err := collab.VerifyBaselineDigest(*out1.resp.Baseline); err != nil {
			t.Fatalf("VerifyBaselineDigest: %v", err)
		}

		// After svc1 commits, svc2 replays the exact persisted baseline without calling the provider again.
		replay2, err := svc2.Baseline(ctx, req, "", nil)
		if err != nil || !replay2.Replayed || replay2.BaselineID != out1.resp.BaselineID {
			t.Fatalf("expected svc2 replay of %s, got resp=%+v err=%v", out1.resp.BaselineID, replay2, err)
		}
		if got := providerCalls.Load(); got != 1 {
			t.Fatalf("expected providerCalls=1 after replay, got %d", got)
		}

		// Crash-after-SaveNew simulation: PENDING intent on disk with already-saved baseline JSON heals via auto-promotion!
		normWS, _ := config.NormalizeWorkspacePath(ws)
		healReq := transport.BaselineRequest{
			Action:           "create",
			WorkspacePath:    ws,
			RequirementsText: "1. Crash after SaveNew healing test.",
			CallerFamily:     "anthropic",
			IdempotencyKey:   "mp-bsl-crash-heal",
		}
		healScope := normWS + "\x00verify_baseline\x00" + healReq.IdempotencyKey
		healFP := computeBaselineRequestFingerprint(normWS, healReq)
		proposedID := collab.NewBaselineID()
		bsStore := session.NewBaselineStore(sessionsDir)
		claim, cerr := bsStore.ClaimIdempotencyIntent(healScope, healFP, proposedID, session.DefaultBaselineIntentLease)
		if cerr != nil || claim.Action != session.BaselineClaimProceed {
			t.Fatalf("ClaimIdempotencyIntent setup: claim=%+v err=%v", claim, cerr)
		}
		now := time.Now().UTC()
		healedBaseline, berr := collab.BuildAnalysisBaseline(
			&types.AnalysisBaseline{
				Summary: "healed",
				Items:   []types.BaselineRequirementItem{{ID: "REQ-001", Title: "H", Description: "D", Class: types.ReqExplicit}},
			},
			normWS, "", healReq.RequirementsText, "inline", "", "claude/claude-opus-4-6", "magpie-api", now,
		)
		if berr != nil {
			t.Fatalf("BuildAnalysisBaseline: %v", berr)
		}
		healedBaseline.ID = proposedID
		healedBaseline.BaselineDigest, _ = collab.ComputeBaselineDigest(healedBaseline)
		if serr := bsStore.SaveNew(&persistence.StandaloneBaselineRecord{
			BaselineSchemaVersion: persistence.CurrentBaselineSchemaVersion,
			Baseline:              healedBaseline,
			CreatedAt:             now,
			UpdatedAt:             now,
		}); serr != nil {
			t.Fatalf("SaveNew crash simulation: %v", serr)
		}

		healedResp, err := svc2.Baseline(ctx, healReq, "", nil)
		if err != nil || !healedResp.Replayed || healedResp.BaselineID != proposedID {
			t.Fatalf("expected healed replay of %s, got resp=%+v err=%v", proposedID, healedResp, err)
		}
		if got := providerCalls.Load(); got != 1 {
			t.Fatalf("expected 0 extra provider calls on crash-heal replay, got total %d", got)
		}
	})

	t.Run("attached_baseline_durable_intent_contention_crash_recovery_active_preservation_and_error_propagation", func(t *testing.T) {
		sessionsDir := t.TempDir()
		store1, err := session.NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore 1: %v", err)
		}
		store2, err := session.NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore 2: %v", err)
		}
		collabStore := session.NewCollabStore(sessionsDir)
		bsStore := session.NewBaselineStore(sessionsDir)
		ws := t.TempDir()
		if err := os.WriteFile(filepath.Join(ws, "spec.md"), []byte("# Attached Spec\n1. Must persist intent.\n"), 0o600); err != nil {
			t.Fatalf("write spec.md: %v", err)
		}

		var baselineCalls atomic.Int32
		var pauseNextBaseline atomic.Bool
		paused := make(chan struct{})
		release := make(chan struct{})
		var oncePaused sync.Once

		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				if req.ReviewerAlias == "baseline" {
					n := baselineCalls.Add(1)
					if pauseNextBaseline.Load() {
						oncePaused.Do(func() { close(paused) })
						select {
						case <-release:
						case <-ctx.Done():
							return engine.RoundOutcome{}, ctx.Err()
						}
					}
					payload := fmt.Sprintf(`{"summary":"attached bsl %d","items":[{"id":"REQ-001","title":"Auth %d","description":"Auth flow %d","class":"EXPLICIT"}]}`, n, n, n)
					if req.Validator != nil {
						vr := req.Validator(engine.TurnValidationInput{Round: 1, Turn: 1, MaxTurns: req.MaxTurns, RawAssistantText: payload})
						if !vr.Accepted || vr.FatalErr != nil {
							return engine.RoundOutcome{}, fmt.Errorf("validator error: %v", vr.FatalErr)
						}
					}
					return engine.RoundOutcome{FinalTurn: 1, RawAssistantText: payload, UsedModel: req.Target, TurnsUsed: 1}, nil
				}
				return fakeValidatedOutcome(req, testPassResult("ok"), []types.FileEvidence{testFileEvidence(t, ws, "spec.md", 1, 2)}, nil, nil, nil)
			},
		})

		svc1 := New(testConfig(), store1, reg, prompts.NewBuilder(""))
		svc2 := New(testConfig(), store2, reg, prompts.NewBuilder(""))
		ctx := context.Background()

		orig, err := svc1.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Attached F-008 base audit",
			AuditType:     types.AuditDesignOrPlan,
			ArtifactPaths: []string{"spec.md"},
			CallerFamily:  "anthropic",
			Models:        []string{"codex-gpt"},
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if err != nil {
			t.Fatalf("StartAudit(orig): %v", err)
		}

		// 1. Two-service attached contention: svc1 pauses in RunRound while svc2 gets immediate ErrIdempotencyInProgress (1 provider call total).
		pauseNextBaseline.Store(true)
		reqB1 := transport.BaselineRequest{
			Action:           "create",
			AuditID:          orig.AuditID,
			WorkspacePath:    ws,
			RequirementsText: "1. Attached contention baseline B1.",
			CallerFamily:     "anthropic",
			IdempotencyKey:   "att-bsl-k1",
		}
		type bslOut struct {
			resp *transport.BaselineResponse
			err  error
		}
		ch1 := make(chan bslOut, 1)
		go func() {
			r, rerr := svc1.Baseline(ctx, reqB1, "", nil)
			ch1 <- bslOut{resp: r, err: rerr}
		}()
		<-paused

		_, err2 := svc2.Baseline(ctx, reqB1, "", nil)
		if !errors.Is(err2, session.ErrIdempotencyInProgress) {
			close(release)
			t.Fatalf("expected ErrIdempotencyInProgress from svc2 during attached RunRound, got %v", err2)
		}
		if got := baselineCalls.Load(); got != 1 {
			close(release)
			t.Fatalf("expected exactly 1 provider call while svc2 rejected in-progress, got %d", got)
		}

		close(release)
		out1 := <-ch1
		if out1.err != nil || out1.resp == nil || out1.resp.Replayed || out1.resp.BaselineID == "" {
			t.Fatalf("svc1 attached Baseline(create) failed: resp=%+v err=%v", out1.resp, out1.err)
		}
		b1ID := out1.resp.BaselineID
		pauseNextBaseline.Store(false)

		// Retry after svc1 completes replays B1 cleanly with 0 extra provider calls.
		replayB1, err := svc2.Baseline(ctx, reqB1, "", nil)
		if err != nil || !replayB1.Replayed || replayB1.BaselineID != b1ID {
			t.Fatalf("expected svc2 replay of %s, got resp=%+v err=%v", b1ID, replayB1, err)
		}
		if got := baselineCalls.Load(); got != 1 {
			t.Fatalf("expected baselineCalls=1 after attached replay, got %d", got)
		}

		// Cross-audit and standalone-vs-attached same-key reuse yields IDEMPOTENCY_CONFLICT.
		if _, cerr := svc2.Baseline(ctx, transport.BaselineRequest{
			Action:           "create",
			WorkspacePath:    ws,
			RequirementsText: reqB1.RequirementsText,
			CallerFamily:     reqB1.CallerFamily,
			IdempotencyKey:   reqB1.IdempotencyKey,
		}, "", nil); cerr == nil || !errors.Is(cerr, session.ErrIdempotencyConflict) {
			t.Fatalf("expected IDEMPOTENCY_CONFLICT reusing attached key for standalone baseline, got %v", cerr)
		}

		// 2. Preserve newer ActiveBaselineID on replay: adopt B2, then replay B1 -> ActiveBaselineID MUST remain B2!
		b2Resp, err := svc1.Baseline(ctx, transport.BaselineRequest{
			Action:           "create",
			AuditID:          orig.AuditID,
			WorkspacePath:    ws,
			RequirementsText: "2. Newer attached baseline B2.",
			CallerFamily:     "anthropic",
			IdempotencyKey:   "att-bsl-k2",
		}, "", nil)
		if err != nil || b2Resp == nil || b2Resp.BaselineID == "" || b2Resp.BaselineID == b1ID {
			t.Fatalf("create B2 failed: resp=%+v err=%v", b2Resp, err)
		}
		b2ID := b2Resp.BaselineID
		csAfterB2, err := collabStore.Load(orig.AuditID)
		if err != nil || csAfterB2.ActiveBaselineID != b2ID {
			t.Fatalf("expected ActiveBaselineID=%s after B2, got cs=%+v err=%v", b2ID, csAfterB2, err)
		}

		replayB1AfterB2, err := svc2.Baseline(ctx, reqB1, "", nil)
		if err != nil || !replayB1AfterB2.Replayed || replayB1AfterB2.BaselineID != b1ID {
			t.Fatalf("expected replay of B1 (%s), got resp=%+v err=%v", b1ID, replayB1AfterB2, err)
		}
		csAfterReplayB1, err := collabStore.Load(orig.AuditID)
		if err != nil || csAfterReplayB1.ActiveBaselineID != b2ID {
			t.Fatalf("F-008 violation: replaying B1 clobbered newer ActiveBaselineID %s -> %s", b2ID, csAfterReplayB1.ActiveBaselineID)
		}
		if got := baselineCalls.Load(); got != 2 {
			t.Fatalf("expected baselineCalls=2 after B2 + B1 replay, got %d", got)
		}

		// 3. Two-service crash recovery after SaveNew before audit adoption:
		// Seed baselines/<id>.json + PENDING intent while collab/<orig2.AuditID>.json does NOT exist yet!
		orig2, err := svc1.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Attached F-008 crash recovery audit",
			AuditType:     types.AuditDesignOrPlan,
			ArtifactPaths: []string{"spec.md"},
			CallerFamily:  "anthropic",
			Models:        []string{"codex-gpt"},
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if err != nil {
			t.Fatalf("StartAudit(orig2): %v", err)
		}
		normWS, err := config.NormalizeWorkspacePath(ws)
		if err != nil {
			t.Fatalf("NormalizeWorkspacePath: %v", err)
		}
		healReq := transport.BaselineRequest{
			Action:           "create",
			AuditID:          orig2.AuditID,
			WorkspacePath:    ws,
			RequirementsText: "3. Crash recovery before attached adoption.",
			CallerFamily:     "anthropic",
			IdempotencyKey:   "att-bsl-crash-heal",
		}
		healScope := normWS + "\x00verify_baseline\x00" + healReq.IdempotencyKey
		healFP := computeBaselineRequestFingerprint(normWS, healReq)
		proposedID := collab.NewBaselineID()
		claim, cerr := bsStore.ClaimIdempotencyIntent(healScope, healFP, proposedID, session.DefaultBaselineIntentLease)
		if cerr != nil || claim.Action != session.BaselineClaimProceed {
			t.Fatalf("ClaimIdempotencyIntent setup: claim=%+v err=%v", claim, cerr)
		}
		now := time.Now().UTC()
		healedBaseline, berr := collab.BuildAnalysisBaseline(
			&types.AnalysisBaseline{
				Summary: "crash recovered attached baseline",
				Items:   []types.BaselineRequirementItem{{ID: "REQ-001", Title: "Recover", Description: "Recover", Class: types.ReqExplicit}},
			},
			normWS, orig2.AuditID, healReq.RequirementsText, "inline", "", "codex/gpt-5.4", "magpie-api", now,
		)
		if berr != nil {
			t.Fatalf("BuildAnalysisBaseline: %v", berr)
		}
		healedBaseline.ID = proposedID
		healedBaseline.BaselineDigest, _ = collab.ComputeBaselineDigest(healedBaseline)
		if serr := bsStore.SaveNew(&persistence.StandaloneBaselineRecord{
			BaselineSchemaVersion: persistence.CurrentBaselineSchemaVersion,
			Baseline:              healedBaseline,
			CreatedAt:             now,
			UpdatedAt:             now,
		}); serr != nil {
			t.Fatalf("SaveNew crash simulation: %v", serr)
		}
		if _, lerr := collabStore.Load(orig2.AuditID); !errors.Is(lerr, os.ErrNotExist) {
			t.Fatalf("expected collab/%s.json absent before crash-recovery retry, got err=%v", orig2.AuditID, lerr)
		}

		healedResp, err := svc2.Baseline(ctx, healReq, "", nil)
		if err != nil || !healedResp.Replayed || healedResp.BaselineID != proposedID {
			t.Fatalf("expected healed attached replay of %s, got resp=%+v err=%v", proposedID, healedResp, err)
		}
		if got := baselineCalls.Load(); got != 2 {
			t.Fatalf("expected 0 extra provider calls on attached crash-heal replay, got total %d", got)
		}
		csHealed, err := collabStore.Load(orig2.AuditID)
		if err != nil {
			t.Fatalf("collabStore.Load after crash heal: %v", err)
		}
		if csHealed.ActiveBaselineID != proposedID || len(csHealed.Baselines) != 1 || csHealed.Baselines[0].ID != proposedID {
			t.Fatalf("expected reconciled Baselines & ActiveBaselineID=%s, got active=%q baselines=%+v", proposedID, csHealed.ActiveBaselineID, csHealed.Baselines)
		}
		recpt, ok := csHealed.AppliedOpIDs["baseline:"+healReq.IdempotencyKey]
		if !ok || recpt.ResourceID != proposedID || recpt.Status != "applied" || recpt.RequestFingerprint != healFP {
			t.Fatalf("expected reconciled AppliedOpIDs receipt for %s, got %+v (ok=%v)", proposedID, recpt, ok)
		}
		// Verify intent was promoted to COMMITTED in baselines/idempotency.json.
		idempRaw, rerr := os.ReadFile(filepath.Join(sessionsDir, "baselines", "idempotency.json"))
		if rerr != nil || !strings.Contains(string(idempRaw), `"status": "COMMITTED"`) {
			t.Fatalf("expected promoted COMMITTED status in idempotency.json, err=%v raw=%s", rerr, string(idempRaw))
		}

		// 4. Propagate adoption error on replay: corrupt collab/<auditID>.json -> Baseline(create) AND replayAndReconcileBaseline fail closed!
		collabPath, perr := collabStore.Path(orig2.AuditID)
		if perr != nil {
			t.Fatalf("collabStore.Path: %v", perr)
		}
		if err := os.WriteFile(collabPath, []byte("{corrupt collab json"), 0o600); err != nil {
			t.Fatalf("corrupt collab file: %v", err)
		}
		if _, err := svc2.Baseline(ctx, healReq, "", nil); err == nil {
			t.Fatalf("F-008 violation: expected Baseline(create) replay to propagate error when collab state is corrupt")
		}
		sess2, serr := store2.Load(orig2.AuditID)
		if serr != nil {
			t.Fatalf("store2.Load(orig2): %v", serr)
		}
		if _, err := svc2.baseline.replayAndReconcileBaseline(proposedID, orig2.AuditID, sess2, "baseline:"+healReq.IdempotencyKey, healFP, "full"); err == nil {
			t.Fatalf("F-008 violation: expected replayAndReconcileBaseline to propagate UpdateTx error when collab state is corrupt")
		}
	})
}
