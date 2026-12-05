package orchestrator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

func TestPhase5HelperV1CommitDrift(t *testing.T) {
	if os.Getenv("GO_WANT_PHASE5_V1_COMMIT_DRIFT") != "1" {
		return
	}
	if driftTarget := os.Getenv("PHASE5_V1_DRIFT_TARGET"); driftTarget != "" {
		marker := os.Getenv("PHASE5_V1_DRIFT_MARKER")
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
			if werr := os.WriteFile(driftTarget, []byte("package app\nfunc Run() string { return \"drifted_v1_commit\" }\n"), 0o600); werr != nil {
				fmt.Fprintf(os.Stderr, "drift write error: %v\n", werr)
				os.Exit(5)
			}
		}
	}
	fmt.Fprintln(os.Stdout, "phase5 v1 helper command ok")
	os.Exit(0)
}

func TestPhase5LegacyV1TaskVerificationNoFalseDriftAndDetectsRealMutation(t *testing.T) {
	ctx := context.Background()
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
	t.Setenv("GO_WANT_PHASE5_V1_COMMIT_DRIFT", "1")

	cfg := testConfig()
	addTrustedVerifyCmdsForWS(t, cfg, ws, map[string]types.VerifyCommand{
		"mat_v1_check": {
			Cmd:            []string{exePath, "-test.run=^TestPhase5HelperV1CommitDrift$"},
			TimeoutSeconds: 15,
		},
	})

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
			raw, _ := os.ReadFile(appPath)
			if strings.Contains(string(raw), "fixed_v2") {
				reqText := "F-001: fix bug_v1 return value in app.go"
				if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
					reqText = fmt.Sprintf("%s (F-001): fix bug_v1 return value in app.go (Legacy compatibility remediation commit drift check)", tid)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictPass,
					Summary:            "Independent review verified fixed_v2 cleanly",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: reqText, Status: "IMPLEMENTED", Evidence: "app.go:1-2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				}
				return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "bug_v1 detected",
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

	sb, err := sandbox.New(ws, nil, config.ResolveProjectDenyGlobs(cfg, ws))
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	v1BaselineSHA, err := sb.HashWorkspaceTree()
	if err != nil {
		t.Fatalf("HashWorkspaceTree(baseline): %v", err)
	}
	if v1BaselineSHA == "" || sandbox.IsV2WorkspaceFingerprint(v1BaselineSHA) {
		t.Fatalf("expected non-v2 legacy v1 digest, got %q", v1BaselineSHA)
	}

	origAudit, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Legacy v1 backward compatibility audit",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || origAudit.Verdict != types.VerdictFail {
		t.Fatalf("StartAudit(orig): resp=%+v err=%v", origAudit, err)
	}
	decResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    origAudit.AuditID,
		FindingIDs: []string{"F-001"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Fix bug_v1 for legacy v1 task",
	})
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}

	// Create Task 1 (will be converted to legacy v1 IMPLEMENTED -> VERIFIED -> live drift test).
	created1, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          origAudit.AuditID,
		Title:            "Legacy compatibility remediation",
		DecisionID:       decResp.Decision.ID,
		FindingIDs:       []string{"F-001"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"mat_v1_check"},
	})
	if err != nil {
		t.Fatalf("Tasks(create 1): %v", err)
	}
	// Create Task 2 (DEFERRED initially until needed for mid-verify REGRESSED test so OpenTasks starts clean after verifying Task 1).
	created2, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          origAudit.AuditID,
		Title:            "Legacy commit drift check",
		DecisionID:       decResp.Decision.ID,
		FindingIDs:       []string{"F-001"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"mat_v1_check"},
	})
	if err != nil {
		t.Fatalf("Tasks(create 2): %v", err)
	}

	// Edit app.go to fixed_v2 and compute legacy v1 ImplementedSnapshotSHA.
	if err := os.WriteFile(appPath, []byte("package app\nfunc Run() string { return \"fixed_v2\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go v2: %v", err)
	}
	v1ImplSHA, err := sb.HashWorkspaceTree()
	if err != nil {
		t.Fatalf("HashWorkspaceTree(impl): %v", err)
	}
	if v1ImplSHA == v1BaselineSHA || sandbox.IsV2WorkspaceFingerprint(v1ImplSHA) {
		t.Fatalf("expected distinct legacy v1 impl digest, got %q", v1ImplSHA)
	}

	impl1, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          origAudit.AuditID,
		TaskID:           created1.Task.ID,
		ExpectedRevision: created1.Task.Revision,
		Status:           types.TaskImplemented,
	})
	if err != nil {
		t.Fatalf("Tasks(update 1 IMPLEMENTED): %v", err)
	}
	// Defer task 2 while verifying task 1 so CollabVerified is cleanly tested on unchanged workspace.
	def2, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          origAudit.AuditID,
		TaskID:           created2.Task.ID,
		ExpectedRevision: created2.Task.Revision,
		Status:           types.TaskDeferred,
	})
	if err != nil {
		t.Fatalf("Tasks(update 2 DEFERRED): %v", err)
	}

	// Overwrite Task 1 digests to simulate pre-upgrade v1 stored snapshots (no "v2:" prefix, nil file hash maps).
	if _, uerr := collabStore.UpdateTx(origAudit.AuditID, func(st *persistence.CollabState) error {
		for i := range st.Tasks {
			if st.Tasks[i].ID == impl1.Task.ID {
				st.Tasks[i].BaselineSnapshotSHA = v1BaselineSHA
				st.Tasks[i].BaselineFileHashes = nil
				st.Tasks[i].ImplementedSnapshotSHA = v1ImplSHA
				st.Tasks[i].ImplementedFileHashes = nil
				st.Tasks[i].VerificationProofs = []types.TaskVerificationProof{{
					Kind:           "snapshot_delta",
					SnapshotSHA:    v1ImplSHA,
					TaskRevision:   st.Tasks[i].Revision,
					ServerObserved: true,
					RecordedAt:     time.Now().UTC(),
				}}
			}
		}
		return nil
	}); uerr != nil {
		t.Fatalf("seed legacy v1 task snapshots: %v", uerr)
	}

	// Get/List before verify must report zero drift.
	preGet, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: origAudit.AuditID, TaskID: impl1.Task.ID})
	if err != nil || preGet.Task.DriftDetected {
		t.Fatalf("unexpected pre-verify drift on v1 task: resp=%+v err=%v", preGet, err)
	}
	preList, err := svc.Tasks(ctx, transport.TasksRequest{Action: "list", AuditID: origAudit.AuditID})
	if err != nil || len(preList.Tasks) != 2 {
		t.Fatalf("unexpected pre-verify list: resp=%+v err=%v", preList, err)
	}

	// Independent cross-family PASS re-review bound to fixed_v2.
	rrPass, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Independent re-review for " + impl1.Task.ID,
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || rrPass.Verdict != types.VerdictPass {
		t.Fatalf("StartAudit(rrPass): resp=%+v err=%v", rrPass, err)
	}

	// Verify Task 1 cleanly using legacy v1 BaselineSnapshotSHA and ImplementedSnapshotSHA.
	ver1, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          origAudit.AuditID,
		TaskID:           impl1.Task.ID,
		ExpectedRevision: impl1.Task.Revision,
		ReReviewAuditID:  rrPass.AuditID,
	})
	if err != nil || ver1.Task == nil || ver1.Task.Status != types.TaskVerified {
		t.Fatalf("Verify legacy v1 task failed: resp=%+v err=%v", ver1, err)
	}
	if ver1.Task.DriftDetected {
		t.Fatalf("verified legacy v1 task unexpectedly flagged DriftDetected=true: %+v", ver1.Task)
	}

	// Unchanged workspace Get / List / GetStatus MUST have zero false drift!
	unchangedStatus, err := svc.GetStatus(ctx, origAudit.AuditID, 0, nil)
	if err != nil || unchangedStatus.OpenTasks != 0 || unchangedStatus.CollaborationState != types.CollabVerified {
		t.Fatalf("expected CollabVerified and OpenTasks=0 on unchanged v1 task, got %+v err=%v", unchangedStatus, err)
	}
	unchangedGet, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: origAudit.AuditID, TaskID: impl1.Task.ID})
	if err != nil || unchangedGet.Task.Status != types.TaskVerified || unchangedGet.Task.DriftDetected {
		t.Fatalf("Get reported false drift on unchanged v1 task: resp=%+v err=%v", unchangedGet, err)
	}
	unchangedList, err := svc.Tasks(ctx, transport.TasksRequest{Action: "list", AuditID: origAudit.AuditID})
	if err != nil || unchangedList.Tasks[0].Status != types.TaskVerified || unchangedList.Tasks[0].DriftDetected {
		t.Fatalf("List reported false drift on unchanged v1 task: resp=%+v err=%v", unchangedList, err)
	}

	// Real workspace mutation MUST trigger v1 drift detection cleanly!
	if err := os.WriteFile(appPath, []byte("package app\nfunc Run() string { return \"fixed_v2_edited\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go mutated: %v", err)
	}
	driftedGet, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: origAudit.AuditID, TaskID: impl1.Task.ID})
	if err != nil || !driftedGet.Task.DriftDetected || driftedGet.Task.Status != types.TaskReReviewPending {
		t.Fatalf("expected real v1 mutation to trigger DriftDetected/TaskReReviewPending, got resp=%+v err=%v", driftedGet, err)
	}

	// Also prove mid-verify commit recheck on a legacy v1 task transitions to TaskRegressed on real mutation.
	if err := os.WriteFile(appPath, []byte("package app\nfunc Run() string { return \"fixed_v2\" }\n"), 0o600); err != nil {
		t.Fatalf("restore app.go fixed_v2: %v", err)
	}
	impl2, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          origAudit.AuditID,
		TaskID:           def2.Task.ID,
		ExpectedRevision: def2.Task.Revision,
		Status:           types.TaskInProgress,
	})
	if err != nil {
		t.Fatalf("Tasks(update 2 IN_PROGRESS): %v", err)
	}
	impl2, err = svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          origAudit.AuditID,
		TaskID:           impl2.Task.ID,
		ExpectedRevision: impl2.Task.Revision,
		Status:           types.TaskImplemented,
	})
	if err != nil {
		t.Fatalf("Tasks(update 2 IMPLEMENTED): %v", err)
	}
	if _, uerr := collabStore.UpdateTx(origAudit.AuditID, func(st *persistence.CollabState) error {
		for i := range st.Tasks {
			if st.Tasks[i].ID == impl2.Task.ID {
				st.Tasks[i].BaselineSnapshotSHA = v1BaselineSHA
				st.Tasks[i].BaselineFileHashes = nil
				st.Tasks[i].ImplementedSnapshotSHA = v1ImplSHA
				st.Tasks[i].ImplementedFileHashes = nil
			}
		}
		return nil
	}); uerr != nil {
		t.Fatalf("seed legacy v1 snapshots on task 2: %v", uerr)
	}
	rrPass2, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Independent re-review for " + impl2.Task.ID,
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || rrPass2.Verdict != types.VerdictPass {
		t.Fatalf("StartAudit(rrPass2): resp=%+v err=%v", rrPass2, err)
	}
	driftMarker := filepath.Join(t.TempDir(), "v1_drift_marker")
	t.Setenv("PHASE5_V1_DRIFT_TARGET", appPath)
	t.Setenv("PHASE5_V1_DRIFT_MARKER", driftMarker)
	if _, verr := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          origAudit.AuditID,
		TaskID:           impl2.Task.ID,
		ExpectedRevision: impl2.Task.Revision,
		ReReviewAuditID:  rrPass2.AuditID,
	}); !errors.Is(verr, collab.ErrSnapshotMaterializationMismatch) {
		t.Fatalf("expected ErrSnapshotMaterializationMismatch when v1 task mutated during verify, got %v", verr)
	}
	csAfter, err := collabStore.Load(origAudit.AuditID)
	if err != nil {
		t.Fatalf("collabStore.Load: %v", err)
	}
	var gotTask2 *types.ImprovementTask
	for i := range csAfter.Tasks {
		if csAfter.Tasks[i].ID == impl2.Task.ID {
			gotTask2 = &csAfter.Tasks[i]
			break
		}
	}
	if gotTask2 == nil || gotTask2.Status != types.TaskRegressed || !gotTask2.DriftDetected {
		t.Fatalf("expected TaskRegressed with DriftDetected=true on v1 commit drift, got %+v", gotTask2)
	}
}

func TestPhase5V2WorkspaceFingerprintTaskLifecycleAndDrift(t *testing.T) {
	ctx := context.Background()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{
		"app.go":   "package app\nfunc Run() string { return \"bug_v1\" }\n",
		"notes.md": "# Notes\ninitial\n",
	})

	cfg := testConfig()
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
			raw, _ := os.ReadFile(filepath.Join(ws, "app.go"))
			if strings.Contains(string(raw), "fixed_v2") {
				reqText := "F-001: fix bug_v1 return value in app.go"
				if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
					reqText = fmt.Sprintf("%s (F-001): V2 fingerprint lifecycle fix", tid)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictPass,
					Summary:            "Independent review verified fixed_v2 cleanly",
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
	orig, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "V2 fingerprint task lifecycle test",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		HostCommandOutputs: []types.HostCommandOutput{
			{Command: "go test ./...", ExitCode: 0},
		},
		WaitSeconds: intPtr(10),
	}, "", nil)
	if err != nil || orig.Verdict != types.VerdictFail {
		t.Fatalf("StartAudit(orig): resp=%+v err=%v", orig, err)
	}
	dec, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    orig.AuditID,
		FindingIDs: []string{"F-001"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Fix bug_v1 with v2 fingerprinting",
	})
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}

	// Create task WITHOUT AffectedFiles so full-tree v2 fingerprinting is used directly.
	created, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          orig.AuditID,
		Title:            "V2 fingerprint lifecycle fix",
		DecisionID:       dec.Decision.ID,
		FindingIDs:       []string{"F-001"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("Tasks(create): %v", err)
	}
	if !sandbox.IsV2WorkspaceFingerprint(created.Task.BaselineSnapshotSHA) {
		t.Fatalf("expected BaselineSnapshotSHA with v2: prefix, got %q", created.Task.BaselineSnapshotSHA)
	}

	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"fixed_v2\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go fixed_v2: %v", err)
	}
	// Adding a sensitive .env file must be ignored by ExcludeSensitive=true v2 fingerprinting.
	if err := os.WriteFile(filepath.Join(ws, ".env"), []byte("API_SECRET=ignored_secret\n"), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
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
	if !sandbox.IsV2WorkspaceFingerprint(impl.Task.ImplementedSnapshotSHA) {
		t.Fatalf("expected ImplementedSnapshotSHA with v2: prefix, got %q", impl.Task.ImplementedSnapshotSHA)
	}

	rr, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Independent re-review for " + created.Task.ID,
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		HostCommandOutputs: []types.HostCommandOutput{
			{Command: "go test ./...", ExitCode: 0},
		},
		WaitSeconds: intPtr(10),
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
	if err != nil || verResp.Task == nil || verResp.Task.Status != types.TaskVerified {
		t.Fatalf("Tasks(verify) failed: resp=%+v err=%v", verResp, err)
	}
	for _, proof := range verResp.Task.VerificationProofs {
		if (proof.Kind == "snapshot_delta" || proof.Kind == "commit_live_recheck") && !sandbox.IsV2WorkspaceFingerprint(proof.SnapshotSHA) {
			t.Fatalf("expected v2: SnapshotSHA on proof %q, got %q", proof.Kind, proof.SnapshotSHA)
		}
	}

	// Mutating .env alone must NOT trigger false drift because ExcludeSensitive=true ignores .env.
	if err := os.WriteFile(filepath.Join(ws, ".env"), []byte("API_SECRET=changed_secret\n"), 0o600); err != nil {
		t.Fatalf("mutate .env: %v", err)
	}
	stClean, err := svc.GetStatus(ctx, orig.AuditID, 0, nil)
	if err != nil || stClean.OpenTasks != 0 || stClean.CollaborationState != types.CollabVerified {
		t.Fatalf("sensitive .env change caused false drift: resp=%+v err=%v", stClean, err)
	}

	// Mutating real source file app.go MUST trigger v2 drift detection!
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"regressed_after_verify\" }\n"), 0o600); err != nil {
		t.Fatalf("mutate app.go: %v", err)
	}
	stDrift, err := svc.GetStatus(ctx, orig.AuditID, 0, nil)
	if err != nil || stDrift.OpenTasks != 1 || stDrift.CollaborationState != types.CollabReReviewPending {
		t.Fatalf("expected real mutation to trigger drift OpenTasks=1/CollabReReviewPending, got resp=%+v err=%v", stDrift, err)
	}
}

func TestPhase5ArchiveFallbackReadsImmutableAndInvisibleToAuthCandidates(t *testing.T) {
	ctx := context.Background()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{
		"app.go": "package app\nfunc Check() string {\n\tunusedToken := 1\n\t_ = unusedToken\n\treturn \"v1\"\n}\n",
	})

	cfg := testConfig()
	var modePass bool
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 6)}
			if modePass {
				reqText := "F-001: fix unusedToken in app.go"
				if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
					reqText = fmt.Sprintf("%s (F-001): Archive fallback verification check", tid)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictPass,
					Summary:            "Independent PASS review covering app.go",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: reqText, Status: "IMPLEMENTED", Evidence: "app.go:1-6"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				}
				return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "Found unusedToken issue",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "remove unusedToken", Status: "MISSING", Evidence: "app.go:3"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Location: "app.go:3",
					Summary:  "Found unusedToken := 1 assignment",
					Evidence: "app.go:3 unusedToken := 1",
					Status:   types.StatusOpen,
				}},
				FindingChecks: map[string]types.FindingValidationCheck{
					"F-001": {ExpectedSubstring: "unusedToken := 1"},
				},
			}
			return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))

	// 1. Create failing audit with validated findings & recorded decision, then age and archive via RunSessionGC.
	origAudit, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Archive fallback failing audit",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || origAudit.Verdict != types.VerdictFail {
		t.Fatalf("StartAudit(orig): resp=%+v err=%v", origAudit, err)
	}
	if _, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:  "validate",
		AuditID: origAudit.AuditID,
	}); err != nil {
		t.Fatalf("Findings(validate): %v", err)
	}
	if _, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    origAudit.AuditID,
		FindingIDs: []string{"F-001"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Accept and track fix",
	}); err != nil {
		t.Fatalf("Decide: %v", err)
	}

	// Age origAudit so RunSessionGC archives it cleanly.
	oldTime := time.Now().UTC().Add(-48 * time.Hour)
	if _, err := store.Update(origAudit.AuditID, func(s *persistence.Session) error {
		s.UpdatedAt = oldTime
		return nil
	}); err != nil {
		t.Fatalf("age origAudit: %v", err)
	}
	gcRep, err := session.RunSessionGC(sessionsDir, session.GCOptions{
		MaxAge:  time.Hour,
		Archive: true,
		Now:     time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("RunSessionGC: %v", err)
	}
	archivedOrig := false
	for _, aid := range gcRep.Archived {
		if aid == origAudit.AuditID {
			archivedOrig = true
		}
	}
	if !archivedOrig {
		t.Fatalf("expected RunSessionGC to archive %s, got Archived=%v Pinned=%+v", origAudit.AuditID, gcRep.Archived, gcRep.Pinned)
	}

	// 2. Create a LIVE audit + task, edit app.go, run a PASS code_delivery re-review WITH PassBinding, then archive the PASS re-review.
	liveAudit, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Live audit waiting on archived re-review",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit(live): %v", err)
	}
	liveTask, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          liveAudit.AuditID,
		Title:            "Archive fallback verification check",
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("Tasks(create live): %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Check() string { return \"fixed_v2\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go fixed_v2: %v", err)
	}
	liveImpl, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          liveAudit.AuditID,
		TaskID:           liveTask.Task.ID,
		ExpectedRevision: liveTask.Task.Revision,
		Status:           types.TaskImplemented,
	})
	if err != nil {
		t.Fatalf("Tasks(update live IMPLEMENTED): %v", err)
	}

	modePass = true
	rrPass, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Independent re-review for " + liveTask.Task.ID,
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		HostCommandOutputs: []types.HostCommandOutput{
			{Command: "go test ./...", ExitCode: 0},
		},
		WaitSeconds: intPtr(10),
	}, "", nil)
	if err != nil || rrPass.Verdict != types.VerdictPass {
		t.Fatalf("StartAudit(rrPass): resp=%+v err=%v", rrPass, err)
	}

	// Confirm rrPass is in ListAuthCandidates BEFORE archiving, and invisible AFTER archiving!
	candsBefore, err := store.ListAuthCandidates()
	if err != nil {
		t.Fatalf("ListAuthCandidates before archive: %v", err)
	}
	foundBefore := false
	for _, c := range candsBefore {
		if c.AuditID == rrPass.AuditID {
			foundBefore = true
		}
	}
	if !foundBefore {
		t.Fatalf("expected live PASS audit %s in ListAuthCandidates before archive", rrPass.AuditID)
	}

	if _, err := session.ArchiveAuditSession(sessionsDir, rrPass.AuditID, time.Now().UTC()); err != nil {
		t.Fatalf("ArchiveAuditSession(rrPass): %v", err)
	}

	candsAfter, err := store.ListAuthCandidates()
	if err != nil {
		t.Fatalf("ListAuthCandidates after archive: %v", err)
	}
	for _, c := range candsAfter {
		if c.AuditID == rrPass.AuditID || c.AuditID == origAudit.AuditID {
			t.Fatalf("INV-1 / F-014 violation: ListAuthCandidates returned archived audit %s", c.AuditID)
		}
	}

	origBundlePath := filepath.Join(sessionsDir, "archive", origAudit.AuditID+".bundle.json")
	origBundleBefore, err := os.ReadFile(origBundlePath)
	if err != nil {
		t.Fatalf("read archived bundle: %v", err)
	}

	// 3. Verify read-only archive fallback reads succeed cleanly.
	gotOrigStatus, err := svc.GetStatus(ctx, origAudit.AuditID, 0, nil)
	if err != nil {
		t.Fatalf("GetStatus(archived orig): %v", err)
	}
	if gotOrigStatus.Verdict != types.VerdictFail || gotOrigStatus.Status != types.JobCompleted {
		t.Fatalf("unexpected GetStatus on archived orig: %+v", gotOrigStatus)
	}
	if gotOrigStatus.CollaborationState != types.CollabImprovementPending {
		t.Fatalf("expected archived collab projection CollaborationState=%s, got %+v", types.CollabImprovementPending, gotOrigStatus)
	}

	gotRRStatus, err := svc.GetStatus(ctx, rrPass.AuditID, 0, nil)
	if err != nil || gotRRStatus.Verdict != types.VerdictPass {
		t.Fatalf("GetStatus(archived rrPass): resp=%+v err=%v", gotRRStatus, err)
	}

	listResp, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:  "list",
		AuditID: origAudit.AuditID,
	})
	if err != nil || len(listResp.Findings) != 1 {
		t.Fatalf("Findings(list archived): resp=%+v err=%v", listResp, err)
	}
	canonicalFID := listResp.Findings[0].FindingID

	getResp, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:    "get",
		AuditID:   origAudit.AuditID,
		FindingID: canonicalFID,
	})
	if err != nil || getResp.Finding == nil || getResp.Finding.FindingID != canonicalFID || len(getResp.Evidence) == 0 {
		t.Fatalf("Findings(get archived): resp=%+v err=%v", getResp, err)
	}

	replayResp, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:  "replay",
		AuditID: origAudit.AuditID,
	})
	if err != nil || replayResp.ReplayReport == nil || !replayResp.ReplayReport.Verified {
		t.Fatalf("Findings(replay archived): resp=%+v err=%v", replayResp, err)
	}

	// 4. Tasks(verify) on live audit referencing archived PASS re-review MUST succeed cleanly!
	verLiveResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          liveAudit.AuditID,
		TaskID:           liveTask.Task.ID,
		ExpectedRevision: liveImpl.Task.Revision,
		ReReviewAuditID:  rrPass.AuditID,
	})
	if err != nil || verLiveResp.Task == nil || verLiveResp.Task.Status != types.TaskVerified {
		t.Fatalf("Tasks(verify) referencing archived ReReviewAuditID failed: resp=%+v err=%v", verLiveResp, err)
	}

	// 5. Mutating operations on archived sessions MUST fail closed, and archive file must stay byte-identical.
	if _, err := svc.Reverify(ctx, transport.ReverifyRequest{
		AuditID:        origAudit.AuditID,
		AuthorResponse: "attempt mutating archived session",
	}, nil); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected Reverify on archived session to fail with os.ErrNotExist, got %v", err)
	}
	if _, err := svc.Cancel(origAudit.AuditID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected Cancel on archived session to fail with os.ErrNotExist, got %v", err)
	}
	if _, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:  "validate",
		AuditID: origAudit.AuditID,
	}); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected Findings(validate) on archived session to fail with os.ErrNotExist, got %v", err)
	}

	origBundleAfter, err := os.ReadFile(origBundlePath)
	if err != nil {
		t.Fatalf("re-read archived bundle: %v", err)
	}
	if !bytes.Equal(origBundleBefore, origBundleAfter) {
		t.Fatal("archived bundle mutated on disk during read/rejected-write operations")
	}
	if _, lerr := store.Load(origAudit.AuditID); !errors.Is(lerr, os.ErrNotExist) {
		t.Fatalf("live session file unexpectedly recreated for archived audit %s: err=%v", origAudit.AuditID, lerr)
	}
	collabStore := session.NewCollabStore(sessionsDir)
	if _, lerr := collabStore.Load(origAudit.AuditID); !errors.Is(lerr, os.ErrNotExist) {
		t.Fatalf("live collab file unexpectedly recreated for archived audit %s: err=%v", origAudit.AuditID, lerr)
	}
}
