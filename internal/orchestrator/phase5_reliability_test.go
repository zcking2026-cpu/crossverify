package orchestrator

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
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
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
	addTrustedVerifyCmdsForWS(t, cfg, ws, map[string]types.VerifyCommand{
		"mat_v1_check": {
			Cmd:            []string{exePath, "-test.run=^TestPhase5HelperV1CommitDrift$"},
			TimeoutSeconds: 15,
			ExecutionSafe:  true,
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
	v1BaselineSHA, v1BaselineHashes, err := captureLegacyV1WorkspaceSnapshot(sb)
	if err != nil {
		t.Fatalf("captureLegacyV1WorkspaceSnapshot(baseline): %v", err)
	}
	if v1BaselineSHA == "" || sandbox.IsV2WorkspaceFingerprint(v1BaselineSHA) ||
		v1BaselineSHA != computeMapSnapshotSHA(v1BaselineHashes) || len(v1BaselineHashes) == 0 {
		t.Fatalf("expected authentic non-v2 legacy v1 digest & hashes, got sha=%q hashes=%+v", v1BaselineSHA, v1BaselineHashes)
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

	// Edit app.go to fixed_v2 and compute legacy v1 ImplementedSnapshotSHA + raw ImplementedFileHashes.
	if err := os.WriteFile(appPath, []byte("package app\nfunc Run() string { return \"fixed_v2\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go v2: %v", err)
	}
	v1ImplSHA, v1ImplHashes, err := captureLegacyV1WorkspaceSnapshot(sb)
	if err != nil {
		t.Fatalf("captureLegacyV1WorkspaceSnapshot(impl): %v", err)
	}
	if v1ImplSHA == v1BaselineSHA || sandbox.IsV2WorkspaceFingerprint(v1ImplSHA) ||
		v1ImplSHA != computeMapSnapshotSHA(v1ImplHashes) || len(v1ImplHashes) == 0 {
		t.Fatalf("expected distinct authentic legacy v1 impl digest & hashes, got sha=%q hashes=%+v", v1ImplSHA, v1ImplHashes)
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

	// Overwrite Task 1 digests to simulate authentic pre-upgrade v1 stored snapshots (computeMapSnapshotSHA + raw file hash maps).
	if _, uerr := collabStore.UpdateTx(origAudit.AuditID, func(st *persistence.CollabState) error {
		for i := range st.Tasks {
			if st.Tasks[i].ID == impl1.Task.ID {
				st.Tasks[i].BaselineSnapshotSHA = v1BaselineSHA
				st.Tasks[i].BaselineFileHashes = types.CloneStringMap(v1BaselineHashes)
				st.Tasks[i].ImplementedSnapshotSHA = v1ImplSHA
				st.Tasks[i].ImplementedFileHashes = types.CloneStringMap(v1ImplHashes)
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
				st.Tasks[i].BaselineFileHashes = types.CloneStringMap(v1BaselineHashes)
				st.Tasks[i].ImplementedSnapshotSHA = v1ImplSHA
				st.Tasks[i].ImplementedFileHashes = types.CloneStringMap(v1ImplHashes)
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
	t.Parallel()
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
	t.Parallel()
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

	// Age origAudit so RunSessionGC archives it cleanly (advance GC Now past MaxAge so
	// both session and its recent collab sidecar are expired).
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
		Now:     time.Now().UTC().Add(2 * time.Hour),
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

func TestPhase5HelperOver5000FilesCheck(t *testing.T) {
	if os.Getenv("GO_WANT_PHASE5_OVER5K_VERIFY") != "1" {
		return
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "getwd error: %v\n", err)
		os.Exit(2)
	}
	if orig := os.Getenv("PHASE5_OVER5K_LIVE_WS"); orig != "" {
		normOrig, _ := filepath.EvalSymlinks(orig)
		normCWD, _ := filepath.EvalSymlinks(cwd)
		if strings.EqualFold(normOrig, normCWD) {
			fmt.Fprintf(os.Stderr, "expected materialized snapshot dir, got live workspace %s\n", cwd)
			os.Exit(3)
		}
	}
	raw, rerr := os.ReadFile(filepath.Join(cwd, "app.go"))
	if rerr != nil || !strings.Contains(string(raw), "fixed_5k_v2") {
		fmt.Fprintf(os.Stderr, "app.go mismatch: err=%v content=%q\n", rerr, string(raw))
		os.Exit(4)
	}
	if _, serr := os.Stat(filepath.Join(cwd, "pkg_49", "f_099.txt")); serr != nil {
		fmt.Fprintf(os.Stderr, "missing expected materialized 5k+ file pkg_49/f_099.txt: %v\n", serr)
		os.Exit(5)
	}
	fmt.Fprintln(os.Stdout, "phase5 >5000 files materialized check ok")
	os.Exit(0)
}

func TestPhase5TaskLifecycleAndCommandVerifyOver5000Files(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping heavy stress/scale test in -short mode; covered by linux-full & ci-full")
	}
	if _, lookErr := exec.LookPath("git"); lookErr != nil {
		t.Skip("git binary not found")
	}
	ctx := context.Background()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	ws := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", ws}, args...)...)
		if out, cerr := cmd.CombinedOutput(); cerr != nil {
			t.Fatalf("git %v failed: %v\n%s", args, cerr, string(out))
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test User")
	runGit("config", "core.autocrlf", "false")

	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"bug_5k_v1\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	for d := 0; d < 50; d++ {
		dirPath := filepath.Join(ws, fmt.Sprintf("pkg_%02d", d))
		if err := os.MkdirAll(dirPath, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dirPath, err)
		}
		for f := 0; f < 101; f++ {
			filePath := filepath.Join(dirPath, fmt.Sprintf("f_%03d.txt", f))
			if err := os.WriteFile(filePath, []byte(fmt.Sprintf("fixture-%02d-%03d\n", d, f)), 0o600); err != nil {
				t.Fatalf("write %s: %v", filePath, err)
			}
		}
	}
	// Total = 5,051 eligible workspace files (> 5,000 legacy WalkDir cap!).
	runGit("add", "-A")
	runGit("commit", "-q", "-m", "initial 5051 files")

	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("GO_WANT_PHASE5_OVER5K_VERIFY", "1")
	t.Setenv("PHASE5_OVER5K_LIVE_WS", ws)

	cfg := testConfig()
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
	addTrustedVerifyCmdsForWS(t, cfg, ws, map[string]types.VerifyCommand{
		"check_5k": {
			Cmd:            []string{exePath, "-test.run=^TestPhase5HelperOver5000FilesCheck$"},
			TimeoutSeconds: 30,
			ExecutionSafe:  true,
		},
	})

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
			raw, _ := os.ReadFile(filepath.Join(ws, "app.go"))
			if strings.Contains(string(raw), "fixed_5k_v2") {
				reqText := "F-001: Over-5000-file v2 task lifecycle and command verify"
				if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
					reqText = fmt.Sprintf("%s (F-001): Over-5000-file v2 task lifecycle and command verify", tid)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictPass,
					Summary:            "Verified fixed_5k_v2 in >5000-file repo",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: reqText, Status: "IMPLEMENTED", Evidence: "app.go:1-2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				}
				return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "bug_5k_v1 present",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "fix bug_5k_v1", Status: "MISSING", Evidence: "app.go:1-2"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Location: "app.go:2",
					Summary:  "Returns bug_5k_v1",
					Status:   types.StatusOpen,
				}},
			}
			return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))
	orig, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Over-5000-file repo audit",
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
		Rationale:  "Fix app.go in >5000-file repository",
	})
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}

	// 1. Workspace-wide task creation (no AffectedFiles) MUST capture v2 snapshot cleanly without 5,000-file cap!
	created, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          orig.AuditID,
		Title:            "Over-5000-file v2 task lifecycle and command verify",
		DecisionID:       dec.Decision.ID,
		FindingIDs:       []string{"F-001"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"check_5k"},
	})
	if err != nil {
		t.Fatalf("Tasks(create) on >5000-file repo: %v", err)
	}
	if !sandbox.IsV2WorkspaceFingerprint(created.Task.BaselineSnapshotSHA) {
		t.Fatalf("expected v2 BaselineSnapshotSHA, got %q", created.Task.BaselineSnapshotSHA)
	}
	if len(created.Task.BaselineFileHashes) <= 5000 {
		t.Fatalf("expected >5000 tracked entries in BaselineFileHashes, got %d", len(created.Task.BaselineFileHashes))
	}

	// 2. Edit app.go, transition to IMPLEMENTED, check zero false drift, run passing re-review.
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"fixed_5k_v2\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go fixed_5k_v2: %v", err)
	}
	impl, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          orig.AuditID,
		TaskID:           created.Task.ID,
		ExpectedRevision: created.Task.Revision,
		Status:           types.TaskImplemented,
	})
	if err != nil {
		t.Fatalf("Tasks(update IMPLEMENTED) on >5000-file repo: %v", err)
	}
	if !sandbox.IsV2WorkspaceFingerprint(impl.Task.ImplementedSnapshotSHA) || len(impl.Task.ImplementedFileHashes) <= 5000 {
		t.Fatalf("expected v2 ImplementedSnapshotSHA & >5000 ImplementedFileHashes, got sha=%q len=%d",
			impl.Task.ImplementedSnapshotSHA, len(impl.Task.ImplementedFileHashes))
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

	// 3. Command-backed verify_tasks(verify) MUST materialize & verify all >5000 files and pass!
	verResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          orig.AuditID,
		TaskID:           created.Task.ID,
		ExpectedRevision: impl.Task.Revision,
		ReReviewAuditID:  rr.AuditID,
	})
	if err != nil || verResp.Task == nil || verResp.Task.Status != types.TaskVerified {
		t.Fatalf("Tasks(verify) on >5000-file repo failed: resp=%+v err=%v", verResp, err)
	}

	// 4. Unchanged workspace GetStatus -> CollabVerified, zero drift; real mutation -> drift detected!
	stClean, err := svc.GetStatus(ctx, orig.AuditID, 0, nil)
	if err != nil || stClean.OpenTasks != 0 || stClean.CollaborationState != types.CollabVerified {
		t.Fatalf("expected CollabVerified on unchanged >5000-file workspace, got resp=%+v err=%v", stClean, err)
	}
	if err := os.WriteFile(filepath.Join(ws, "pkg_49", "f_099.txt"), []byte("mutated-after-verify\n"), 0o600); err != nil {
		t.Fatalf("mutate pkg_49/f_099.txt: %v", err)
	}
	stDrift, err := svc.GetStatus(ctx, orig.AuditID, 0, nil)
	if err != nil || stDrift.OpenTasks != 1 || stDrift.CollaborationState != types.CollabReReviewPending {
		t.Fatalf("expected drift transition on >5000-file repo mutation, got resp=%+v err=%v", stDrift, err)
	}
}

func TestPhase5WorkspaceWideV2TaskDetectsMutationOfRecordedGitIgnoredFile(t *testing.T) {
	t.Parallel()
	if _, lookErr := exec.LookPath("git"); lookErr != nil {
		t.Skip("git binary not found")
	}
	ctx := context.Background()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	collabStore := session.NewCollabStore(sessionsDir)

	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{
		".gitignore": "ignored_build/\n",
		"app.go":     "package app\nfunc Run() string { return \"bug_v1\" }\n",
	})
	ignoredRel := "ignored_build/artifact.txt"
	ignoredAbs := filepath.Join(ws, "ignored_build", "artifact.txt")
	if err := os.MkdirAll(filepath.Dir(ignoredAbs), 0o755); err != nil {
		t.Fatalf("mkdir ignored_build: %v", err)
	}
	ignoredV1 := []byte("build-artifact-v1\n")
	if err := os.WriteFile(ignoredAbs, ignoredV1, 0o600); err != nil {
		t.Fatalf("write ignored artifact: %v", err)
	}

	cfg := testConfig()
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
			raw, _ := os.ReadFile(filepath.Join(ws, "app.go"))
			if strings.Contains(string(raw), "fixed_v2") {
				reqText := "F-001: Detect drift on recorded gitignored file"
				if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
					reqText = fmt.Sprintf("%s (F-001): Detect drift on recorded gitignored file", tid)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictPass,
					Summary:            "Independent PASS review covering app.go",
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
		Objective:     "Workspace-wide v2 recorded gitignored drift check",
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
		Rationale:  "Fix app.go",
	})
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	created, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          orig.AuditID,
		Title:            "Detect drift on recorded gitignored file",
		DecisionID:       dec.Decision.ID,
		FindingIDs:       []string{"F-001"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("Tasks(create): %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"fixed_v2\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go fixed_v2: %v", err)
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
		t.Fatalf("Tasks(verify): resp=%+v err=%v", verResp, err)
	}

	rawSum := sha256.Sum256(ignoredV1)
	rawIgnoredDigest := hex.EncodeToString(rawSum[:])

	gitBlobSHA1 := func(data []byte) string {
		h := sha1.New()
		_, _ = fmt.Fprintf(h, "blob %d\x00", len(data))
		_, _ = h.Write(data)
		return "git:" + hex.EncodeToString(h.Sum(nil))
	}

	// Subcase A: Eligible Git-ignored file recorded in ImplementedFileHashes with raw SHA-256.
	if _, uerr := collabStore.UpdateTx(orig.AuditID, func(st *persistence.CollabState) error {
		st.Tasks[0].ImplementedFileHashes[ignoredRel] = rawIgnoredDigest
		return nil
	}); uerr != nil {
		t.Fatalf("record raw gitignored entry: %v", uerr)
	}
	cleanGet, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: orig.AuditID, TaskID: created.Task.ID})
	if err != nil || cleanGet.Task.Status != types.TaskVerified || cleanGet.Task.DriftDetected {
		t.Fatalf("expected zero false drift when recorded gitignored file unchanged, got resp=%+v err=%v", cleanGet, err)
	}
	if err := os.WriteFile(ignoredAbs, []byte("build-artifact-mutated\n"), 0o600); err != nil {
		t.Fatalf("mutate ignored artifact: %v", err)
	}
	driftedGet, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: orig.AuditID, TaskID: created.Task.ID})
	if err != nil || driftedGet.Task.Status != types.TaskReReviewPending || !driftedGet.Task.DriftDetected {
		t.Fatalf("expected mutation of recorded gitignored file to transition task out of VERIFIED, got resp=%+v err=%v", driftedGet, err)
	}

	// Subcase B: Re-seed TaskVerified with git:<40hex> entry for the Git-ignored file, check unchanged vs delete!
	if err := os.WriteFile(ignoredAbs, ignoredV1, 0o600); err != nil {
		t.Fatalf("restore ignored artifact: %v", err)
	}
	if _, uerr := collabStore.UpdateTx(orig.AuditID, func(st *persistence.CollabState) error {
		st.Tasks[0].Status = types.TaskVerified
		st.Tasks[0].DriftDetected = false
		st.Tasks[0].DriftReason = ""
		st.Tasks[0].ImplementedFileHashes[ignoredRel] = gitBlobSHA1(ignoredV1)
		st.CollaborationState = types.CollabVerified
		return nil
	}); uerr != nil {
		t.Fatalf("re-seed verified task with git blob entry: %v", uerr)
	}
	cleanStatus, err := svc.GetStatus(ctx, orig.AuditID, 0, nil)
	if err != nil || cleanStatus.CollaborationState != types.CollabVerified || cleanStatus.OpenTasks != 0 {
		t.Fatalf("expected zero false drift on unchanged git: recorded gitignored entry, got resp=%+v err=%v", cleanStatus, err)
	}
	if err := os.Remove(ignoredAbs); err != nil {
		t.Fatalf("remove ignored artifact: %v", err)
	}
	deletedStatus, err := svc.GetStatus(ctx, orig.AuditID, 0, nil)
	if err != nil || deletedStatus.CollaborationState != types.CollabReReviewPending || deletedStatus.OpenTasks != 1 {
		t.Fatalf("expected deletion of recorded gitignored file to transition VERIFIED task out of VERIFIED, got resp=%+v err=%v", deletedStatus, err)
	}
}

func TestPhase5HelperValidateBarrier(t *testing.T) {
	if os.Getenv("GO_WANT_PHASE5_VALIDATE_BARRIER") != "1" {
		return
	}
	if started := os.Getenv("PHASE5_VAL_BARRIER_STARTED"); started != "" {
		_ = os.WriteFile(started, []byte("started"), 0o600)
	}
	if release := os.Getenv("PHASE5_VAL_BARRIER_RELEASE"); release != "" {
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(release); err == nil {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
	}
	fmt.Fprintln(os.Stdout, "phase5 validate barrier cmd ok")
	os.Exit(0)
}

func TestPhase5ValidateVsArchiveRace(t *testing.T) {
	ctx := context.Background()

	seedFailingAudit := func(t *testing.T, svc *Service, ws string) string {
		t.Helper()
		resp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Validate vs archive race audit",
			AuditType:     types.AuditGeneralArtifact,
			ArtifactPaths: []string{"app.go"},
			CallerFamily:  "anthropic",
			Models:        []string{"codex-gpt"},
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if err != nil || resp.Verdict != types.VerdictFail {
			t.Fatalf("StartAudit: resp=%+v err=%v", resp, err)
		}
		return resp.AuditID
	}

	makeService := func(t *testing.T, sessionsDir, ws string, extraCmds map[string]types.VerifyCommand) (*Service, *session.Store, *session.CollabStore) {
		t.Helper()
		store, err := session.NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		cfg := testConfig()
		if len(extraCmds) > 0 {
			addTrustedVerifyCmdsForWS(t, cfg, ws, extraCmds)
		}
		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					Summary:            "Found bug",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "check app.go", Status: "MISSING", Evidence: "app.go:2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{{
						ID:       "F-001",
						Stage:    2,
						Severity: types.SeverityHigh,
						Location: "app.go:2",
						Summary:  "Bug at line 2",
						Evidence: `app.go:2 return "v1"`,
						Status:   types.StatusOpen,
					}},
					FindingChecks: map[string]types.FindingValidationCheck{
						"F-001": {ExpectedSubstring: `return "v1"`},
					},
				}
				return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
			},
		})
		return New(cfg, store, reg, prompts.NewBuilder("")), store, session.NewCollabStore(sessionsDir)
	}

	// 1. Archive wins first -> validate fails closed with os.ErrNotExist, zero stray live sidecar created,
	//    and archived Findings(list/get/replay) + GetStatus ignore any stray sidecar on disk!
	t.Run("archive_wins_first_prevents_validate_stray_sidecar", func(t *testing.T) {
		sessionsDir := t.TempDir()
		ws := t.TempDir()
		if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"v1\" }\n"), 0o600); err != nil {
			t.Fatalf("write app.go: %v", err)
		}
		svc, store, collabStore := makeService(t, sessionsDir, ws, nil)
		auditID := seedFailingAudit(t, svc, ws)

		// Remove collab/<auditID>.json before archive to prove validate after archive does NOT recreate it!
		if cp, err := collabStore.Path(auditID); err == nil {
			_ = os.Remove(cp)
		}
		if _, err := session.ArchiveAuditSession(sessionsDir, auditID, time.Now().UTC()); err != nil {
			t.Fatalf("ArchiveAuditSession: %v", err)
		}
		if _, err := svc.Findings(ctx, transport.FindingsRequest{
			Action:  "validate",
			AuditID: auditID,
		}); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected validate on archived session to fail with os.ErrNotExist, got %v", err)
		}
		if cp, err := collabStore.Path(auditID); err == nil {
			if _, serr := os.Lstat(cp); !errors.Is(serr, os.ErrNotExist) {
				t.Fatalf("validate recreated stray live collab sidecar %s after archival: stat=%v", cp, serr)
			}
		}

		// Plant a stray poisoned live collab sidecar; single-bundle reads MUST ignore it completely!
		if _, err := collabStore.UpdateTx(auditID, func(st *persistence.CollabState) error {
			st.CollaborationState = types.CollabFailed
			st.Tasks = []types.ImprovementTask{{
				ID:               "tsk_poisoned_stray",
				AuditID:          auditID,
				Revision:         1,
				Title:            "POISONED_STRAY",
				VerificationMode: types.TaskVerifyIndependentReviewOnly,
				Status:           types.TaskOpen,
			}}
			return nil
		}); err != nil {
			t.Fatalf("plant stray collab: %v", err)
		}
		if _, lerr := store.Load(auditID); !errors.Is(lerr, os.ErrNotExist) {
			t.Fatalf("expected live session absent, got %v", lerr)
		}
		gotStatus, err := svc.GetStatus(ctx, auditID, 0, nil)
		if err != nil || gotStatus.OpenTasks != 0 || gotStatus.CollaborationState == types.CollabFailed {
			t.Fatalf("GetStatus mixed archived session with stray live collab sidecar: resp=%+v err=%v", gotStatus, err)
		}
		listResp, err := svc.Findings(ctx, transport.FindingsRequest{Action: "list", AuditID: auditID})
		if err != nil || len(listResp.Findings) != 1 || listResp.CollaborationState == types.CollabFailed {
			t.Fatalf("Findings(list) on archived session mixed stray sidecar: resp=%+v err=%v", listResp, err)
		}
		getResp, err := svc.Findings(ctx, transport.FindingsRequest{Action: "get", AuditID: auditID, FindingID: listResp.Findings[0].FindingID})
		if err != nil || getResp.Finding == nil {
			t.Fatalf("Findings(get) on archived session: resp=%+v err=%v", getResp, err)
		}
		replayResp, err := svc.Findings(ctx, transport.FindingsRequest{Action: "replay", AuditID: auditID})
		if err != nil || replayResp.ReplayReport == nil || !replayResp.ReplayReport.Verified {
			t.Fatalf("Findings(replay) on archived session: resp=%+v err=%v", replayResp, err)
		}
	})

	// 2. Validate claims attempt first -> RunSessionGC sees active attempt and pins under GC Root 1!
	t.Run("validate_claim_pins_against_gc_until_completion", func(t *testing.T) {
		sessionsDir := t.TempDir()
		ws := t.TempDir()
		if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"v1\" }\n"), 0o600); err != nil {
			t.Fatalf("write app.go: %v", err)
		}
		exePath, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		barrierDir := t.TempDir()
		startedFile := filepath.Join(barrierDir, "started")
		releaseFile := filepath.Join(barrierDir, "release")
		t.Setenv("GO_WANT_PHASE5_VALIDATE_BARRIER", "1")
		t.Setenv("PHASE5_VAL_BARRIER_STARTED", startedFile)
		t.Setenv("PHASE5_VAL_BARRIER_RELEASE", releaseFile)

		svc, store, collabStore := makeService(t, sessionsDir, ws, map[string]types.VerifyCommand{
			"barrier_cmd": {
				Cmd:            []string{exePath, "-test.run=^TestPhase5HelperValidateBarrier$"},
				TimeoutSeconds: 20,
				ExecutionSafe:  true,
			},
		})
		auditID := seedFailingAudit(t, svc, ws)

		// Age session beyond GC MaxAge so ONLY active validation pinning protects it.
		oldTime := time.Now().UTC().Add(-48 * time.Hour)
		if _, err := store.Update(auditID, func(s *persistence.Session) error {
			s.UpdatedAt = oldTime
			return nil
		}); err != nil {
			t.Fatalf("age audit: %v", err)
		}

		type valRes struct {
			resp *transport.FindingsResponse
			err  error
		}
		valCh := make(chan valRes, 1)
		go func() {
			r, e := svc.Findings(ctx, transport.FindingsRequest{
				Action:         "validate",
				AuditID:        auditID,
				VerifyCommands: []string{"barrier_cmd"},
			})
			valCh <- valRes{resp: r, err: e}
		}()

		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if _, serr := os.Stat(startedFile); serr == nil {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if _, serr := os.Stat(startedFile); serr != nil {
			_ = os.WriteFile(releaseFile, []byte("go"), 0o600)
			t.Fatalf("validate barrier command never started: %v", serr)
		}

		gcRep, gerr := session.RunSessionGC(sessionsDir, session.GCOptions{
			MaxAge:  time.Hour,
			Archive: true,
			Now:     time.Now().UTC(),
		})
		if gerr != nil {
			_ = os.WriteFile(releaseFile, []byte("go"), 0o600)
			t.Fatalf("RunSessionGC during validate: %v", gerr)
		}
		for _, aid := range gcRep.Archived {
			if aid == auditID {
				_ = os.WriteFile(releaseFile, []byte("go"), 0o600)
				t.Fatalf("RunSessionGC archived %s while active validation attempt was in flight: %+v", auditID, gcRep)
			}
		}

		if err := os.WriteFile(releaseFile, []byte("go"), 0o600); err != nil {
			t.Fatalf("write release file: %v", err)
		}
		vr := <-valCh
		if vr.err != nil || vr.resp == nil || len(vr.resp.Findings) != 1 || vr.resp.Findings[0].ValidationState != types.ValidationConfirmed {
			t.Fatalf("Findings(validate) failed: resp=%+v err=%v", vr.resp, vr.err)
		}
		finalCS, err := collabStore.Load(auditID)
		if err != nil || finalCS.ActiveAttempt != nil {
			t.Fatalf("expected ActiveAttempt cleared after validate, got cs=%+v err=%v", finalCS, err)
		}
	})

	// 3. Concurrent -race stress loop: Findings(validate) vs ArchiveAuditSession vs readers.
	t.Run("concurrent_validate_vs_archive_race_clean", func(t *testing.T) {
		sessionsDir := t.TempDir()
		ws := t.TempDir()
		if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"v1\" }\n"), 0o600); err != nil {
			t.Fatalf("write app.go: %v", err)
		}
		svc, store, collabStore := makeService(t, sessionsDir, ws, nil)

		const n = 10
		auditIDs := make([]string, 0, n)
		for i := 0; i < n; i++ {
			aid := seedFailingAudit(t, svc, ws)
			auditIDs = append(auditIDs, aid)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		errs := make(chan error, n*8)

		for _, aid := range auditIDs {
			wg.Add(3)
			go func(id string) {
				defer wg.Done()
				<-start
				resp, verr := svc.Findings(ctx, transport.FindingsRequest{
					Action:  "validate",
					AuditID: id,
				})
				if verr != nil {
					if !errors.Is(verr, os.ErrNotExist) && !errors.Is(verr, session.ErrCollabAttemptMismatch) {
						errs <- fmt.Errorf("validate(%s) unexpected error: %w", id, verr)
					}
					return
				}
				if resp == nil || len(resp.Findings) != 1 {
					errs <- fmt.Errorf("validate(%s) unexpected resp: %+v", id, resp)
				}
			}(aid)

			go func(id string) {
				defer wg.Done()
				<-start
				if _, aerr := session.ArchiveAuditSession(sessionsDir, id, time.Now().UTC()); aerr != nil {
					errs <- fmt.Errorf("ArchiveAuditSession(%s): %w", id, aerr)
				}
			}(aid)

			go func(id string) {
				defer wg.Done()
				<-start
				for r := 0; r < 4; r++ {
					st, serr := svc.GetStatus(ctx, id, 0, nil)
					if serr != nil {
						errs <- fmt.Errorf("GetStatus(%s): %w", id, serr)
						return
					}
					if st.AuditID != id {
						errs <- fmt.Errorf("GetStatus(%s) bad audit_id %q", id, st.AuditID)
						return
					}
					lr, lerr := svc.Findings(ctx, transport.FindingsRequest{Action: "list", AuditID: id})
					if lerr != nil {
						errs <- fmt.Errorf("Findings(list %s): %w", id, lerr)
						return
					}
					if len(lr.Findings) != 1 {
						errs <- fmt.Errorf("Findings(list %s) len=%d, want 1", id, len(lr.Findings))
						return
					}
				}
			}(aid)
		}

		close(start)
		wg.Wait()
		close(errs)
		for e := range errs {
			t.Fatal(e)
		}

		// After all archives finish, ZERO live session or orphaned live collab files may remain!
		for _, id := range auditIDs {
			if _, serr := store.Load(id); !errors.Is(serr, os.ErrNotExist) {
				t.Fatalf("live session %s still present after archival: %v", id, serr)
			}
			if _, cerr := collabStore.LoadArtifactFree(id); !errors.Is(cerr, os.ErrNotExist) {
				t.Fatalf("orphaned live collab sidecar %s remained after archival: %v", id, cerr)
			}
			if lr, lerr := svc.Findings(ctx, transport.FindingsRequest{Action: "list", AuditID: id}); lerr != nil || len(lr.Findings) != 1 {
				t.Fatalf("archived Findings(list %s) after race failed: resp=%+v err=%v", id, lr, lerr)
			}
		}
	})
}

func TestPhase5HelperPriorV2IgnoredVerify(t *testing.T) {
	if os.Getenv("GO_WANT_PHASE5_PRIOR_V2_VERIFY") != "1" {
		return
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "getwd error: %v\n", err)
		os.Exit(2)
	}
	if orig := os.Getenv("PHASE5_PRIOR_V2_LIVE_WS"); orig != "" {
		normOrig, _ := filepath.EvalSymlinks(orig)
		normCWD, _ := filepath.EvalSymlinks(cwd)
		if strings.EqualFold(normOrig, normCWD) {
			fmt.Fprintf(os.Stderr, "expected materialized snapshot dir, got live workspace %s\n", cwd)
			os.Exit(3)
		}
	}
	appRaw, err := os.ReadFile(filepath.Join(cwd, "app.go"))
	if err != nil || !strings.Contains(string(appRaw), "fixed_v2") {
		fmt.Fprintf(os.Stderr, "app.go mismatch: err=%v content=%q\n", err, string(appRaw))
		os.Exit(4)
	}
	ignoredRaw, err := os.ReadFile(filepath.Join(cwd, "ignored_build", "artifact.txt"))
	if err != nil || !strings.Contains(string(ignoredRaw), "build-artifact-v2") {
		fmt.Fprintf(os.Stderr, "ignored_build/artifact.txt mismatch: err=%v content=%q\n", err, string(ignoredRaw))
		os.Exit(5)
	}
	fmt.Fprintln(os.Stdout, "phase5 prior v2 ignored verify ok")
	os.Exit(0)
}

func TestPhase5PriorFormatV2RawAndGitIgnoredCoverage(t *testing.T) {
	if _, lookErr := exec.LookPath("git"); lookErr != nil {
		t.Skip("git binary not found")
	}
	ctx := context.Background()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	collabStore := session.NewCollabStore(sessionsDir)

	ws := t.TempDir()
	gitignoreBody := "ignored_build/\n"
	appBugBody := "package app\nfunc Run() string { return \"bug_v1\" }\n"
	appFixedBody := "package app\nfunc Run() string { return \"fixed_v2\" }\n"
	cleanBody := "clean-v1\n"
	initTestGitWorkspace(t, ws, map[string]string{
		".gitignore": gitignoreBody,
		"app.go":     appBugBody,
		"clean.txt":  cleanBody,
	})
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", ws}, args...)...)
		out, gerr := cmd.CombinedOutput()
		if gerr != nil {
			t.Fatalf("git %v failed: %v\n%s", args, gerr, string(out))
		}
	}
	runGit("config", "core.autocrlf", "false")

	ignoredRel := "ignored_build/artifact.txt"
	ignoredAbs := filepath.Join(ws, "ignored_build", "artifact.txt")
	if err := os.MkdirAll(filepath.Dir(ignoredAbs), 0o755); err != nil {
		t.Fatalf("mkdir ignored_build: %v", err)
	}
	ignoredV1 := []byte("build-artifact-v1\n")
	ignoredV2 := []byte("build-artifact-v2\n")
	if err := os.WriteFile(ignoredAbs, ignoredV1, 0o600); err != nil {
		t.Fatalf("write ignored artifact v1: %v", err)
	}

	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("GO_WANT_PHASE5_PRIOR_V2_VERIFY", "1")
	t.Setenv("PHASE5_PRIOR_V2_LIVE_WS", ws)

	cfg := testConfig()
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
	addTrustedVerifyCmdsForWS(t, cfg, ws, map[string]types.VerifyCommand{
		"prior_v2_cmd": {
			Cmd:            []string{exePath, "-test.run=^TestPhase5HelperPriorV2IgnoredVerify$"},
			TimeoutSeconds: 20,
			ExecutionSafe:  true,
		},
	})

	var includeIgnoredEvidence atomic.Bool
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
			raw, _ := os.ReadFile(filepath.Join(ws, "app.go"))
			if strings.Contains(string(raw), "fixed_v2") {
				if includeIgnoredEvidence.Load() {
					ev = append(ev, testFileEvidence(t, ws, ignoredRel, 1, 1))
				}
				reqText := "F-001: Prior-format v2 raw SHA-256 and recorded gitignored coverage"
				if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
					reqText = fmt.Sprintf("%s (F-001): Prior-format v2 raw SHA-256 and recorded gitignored coverage", tid)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictPass,
					Summary:            "Independent PASS review covering prior-format v2 changes",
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
		Objective:     "Prior-format v2 compatibility and gitignored path coverage audit",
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
		Rationale:  "Fix app.go and update artifact.txt",
	})
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	created, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          orig.AuditID,
		Title:            "Prior-format v2 raw SHA-256 and recorded gitignored coverage",
		DecisionID:       dec.Decision.ID,
		FindingIDs:       []string{"F-001"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"prior_v2_cmd"},
	})
	if err != nil {
		t.Fatalf("Tasks(create): %v", err)
	}

	// Apply changes on disk and commit app.go so Git fast-path emits git:<40hex> for ALL tracked clean files (.gitignore, app.go, clean.txt).
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte(appFixedBody), 0o600); err != nil {
		t.Fatalf("write app.go fixed_v2: %v", err)
	}
	runGit("add", "app.go")
	runGit("commit", "-q", "-m", "fix app.go")
	if err := os.WriteFile(ignoredAbs, ignoredV2, 0o600); err != nil {
		t.Fatalf("write ignored artifact v2: %v", err)
	}

	rawHex := func(data []byte) string {
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:])
	}
	priorBaselineHashes := map[string]string{
		".gitignore": rawHex([]byte(gitignoreBody)),
		"app.go":     rawHex([]byte(appBugBody)),
		"clean.txt":  rawHex([]byte(cleanBody)),
		ignoredRel:   rawHex(ignoredV1),
	}
	priorImplHashes := map[string]string{
		".gitignore": rawHex([]byte(gitignoreBody)),
		"app.go":     rawHex([]byte(appFixedBody)),
		"clean.txt":  rawHex([]byte(cleanBody)),
		ignoredRel:   rawHex(ignoredV2),
	}

	// Re-seed the task with prior-format v2:<digest> + raw SHA-256 maps (simulating persisted v2 records before git:<oid> normalization).
	seededCS, uerr := collabStore.UpdateTx(orig.AuditID, func(st *persistence.CollabState) error {
		st.Tasks[0].BaselineSnapshotSHA = sandbox.WorkspaceFingerprintV2Prefix + computeMapSnapshotSHA(priorBaselineHashes)
		st.Tasks[0].BaselineFileHashes = priorBaselineHashes
		st.Tasks[0].ImplementedSnapshotSHA = sandbox.WorkspaceFingerprintV2Prefix + computeMapSnapshotSHA(priorImplHashes)
		st.Tasks[0].ImplementedFileHashes = priorImplHashes
		st.Tasks[0].Status = types.TaskImplemented
		st.Tasks[0].Revision++
		st.CollaborationState = types.CollabImplementationRunning
		return nil
	})
	if uerr != nil {
		t.Fatalf("seed prior-format v2 raw hashes: %v", uerr)
	}
	implRev := seededCS.Tasks[0].Revision

	// 1. Re-review omitting recorded changed git-ignored file MUST be rejected despite Git HEAD/Tree PassBinding.
	includeIgnoredEvidence.Store(false)
	rrIncomplete, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Incomplete re-review omitting gitignored file for " + created.Task.ID,
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		HostCommandOutputs: []types.HostCommandOutput{
			{Command: "go test ./...", ExitCode: 0},
		},
		WaitSeconds: intPtr(10),
	}, "", nil)
	if err != nil || rrIncomplete.Verdict != types.VerdictPass {
		t.Fatalf("StartAudit(rrIncomplete): resp=%+v err=%v", rrIncomplete, err)
	}
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          orig.AuditID,
		TaskID:           created.Task.ID,
		ExpectedRevision: implRev,
		ReReviewAuditID:  rrIncomplete.AuditID,
	}); !errors.Is(err, collab.ErrSnapshotMaterializationMismatch) {
		t.Fatalf("expected ErrSnapshotMaterializationMismatch when re-review omits recorded gitignored file, got %v", err)
	}

	// 2. Re-review inspecting BOTH app.go AND ignored_build/artifact.txt MUST pass Proof 1, F-006, MaterializeSnapshotDir, Proof 3, and Proof 4
	// even though live Git fast-path reports git:<40hex> while BaselineFileHashes/ImplementedFileHashes hold prior-format raw SHA-256!
	includeIgnoredEvidence.Store(true)
	rrFull, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Complete re-review for " + created.Task.ID,
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		HostCommandOutputs: []types.HostCommandOutput{
			{Command: "go test ./...", ExitCode: 0},
		},
		WaitSeconds: intPtr(10),
	}, "", nil)
	if err != nil || rrFull.Verdict != types.VerdictPass {
		t.Fatalf("StartAudit(rrFull): resp=%+v err=%v", rrFull, err)
	}
	verResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          orig.AuditID,
		TaskID:           created.Task.ID,
		ExpectedRevision: implRev,
		ReReviewAuditID:  rrFull.AuditID,
	})
	if err != nil || verResp.Task == nil || verResp.Task.Status != types.TaskVerified {
		t.Fatalf("expected prior-format v2 verification to succeed, got resp=%+v err=%v", verResp, err)
	}

	// 3. Unchanged workspace: prior-format v2 raw SHA-256 vs live git:<40hex> + unchanged gitignored file MUST show ZERO false drift.
	stClean, err := svc.GetStatus(ctx, orig.AuditID, 0, nil)
	if err != nil || stClean.CollaborationState != types.CollabVerified || stClean.OpenTasks != 0 {
		t.Fatalf("expected CollabVerified with zero false drift, got resp=%+v err=%v", stClean, err)
	}
	getClean, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: orig.AuditID, TaskID: created.Task.ID})
	if err != nil || getClean.Task.Status != types.TaskVerified || getClean.Task.DriftDetected {
		t.Fatalf("expected TaskVerified with zero false drift, got resp=%+v err=%v", getClean, err)
	}

	// 4. Mutate recorded gitignored file -> drift transitions to RE_REVIEW_PENDING; update(IMPLEMENTED) preserves & updates the gitignored digest.
	ignoredV3 := []byte("build-artifact-v3\n")
	if err := os.WriteFile(ignoredAbs, ignoredV3, 0o600); err != nil {
		t.Fatalf("write ignored artifact v3: %v", err)
	}
	stDrift, err := svc.GetStatus(ctx, orig.AuditID, 0, nil)
	if err != nil || stDrift.CollaborationState != types.CollabReReviewPending || stDrift.OpenTasks != 1 {
		t.Fatalf("expected CollabReReviewPending after mutating recorded gitignored file, got resp=%+v err=%v", stDrift, err)
	}
	driftedTask, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: orig.AuditID, TaskID: created.Task.ID})
	if err != nil || driftedTask.Task.Status != types.TaskReReviewPending {
		t.Fatalf("expected TaskReReviewPending, got resp=%+v err=%v", driftedTask, err)
	}
	updated, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          orig.AuditID,
		TaskID:           created.Task.ID,
		ExpectedRevision: driftedTask.Task.Revision,
		Status:           types.TaskImplemented,
	})
	if err != nil || updated.Task == nil {
		t.Fatalf("Tasks(update IMPLEMENTED) after ignored drift: resp=%+v err=%v", updated, err)
	}
	if gotIgn := updated.Task.ImplementedFileHashes[ignoredRel]; gotIgn != rawHex(ignoredV3) {
		t.Fatalf("expected update(IMPLEMENTED) to refresh %s hash to %q, got %q (all=%+v)", ignoredRel, rawHex(ignoredV3), gotIgn, updated.Task.ImplementedFileHashes)
	}
}

func TestPhase5HelperNonGitExcludedVerify(t *testing.T) {
	if os.Getenv("GO_WANT_PHASE5_NONGIT_EXCLUDED") != "1" {
		return
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "getwd error: %v\n", err)
		os.Exit(2)
	}
	if orig := os.Getenv("PHASE5_NONGIT_LIVE_WS"); orig != "" {
		normOrig, _ := filepath.EvalSymlinks(orig)
		normCWD, _ := filepath.EvalSymlinks(cwd)
		if strings.EqualFold(normOrig, normCWD) {
			fmt.Fprintf(os.Stderr, "expected materialized snapshot dir, got live workspace %s\n", cwd)
			os.Exit(3)
		}
	}
	appRaw, err := os.ReadFile(filepath.Join(cwd, "app.go"))
	if err != nil || !strings.Contains(string(appRaw), "fixed_nongit_v2") {
		fmt.Fprintf(os.Stderr, "app.go mismatch: err=%v content=%q\n", err, string(appRaw))
		os.Exit(4)
	}
	if _, err := os.Stat(filepath.Join(cwd, "vendor", "dep", "lib.go")); !os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "expected vendor/dep/lib.go to be excluded from materialized dir, err=%v\n", err)
		os.Exit(5)
	}
	if _, err := os.Stat(filepath.Join(cwd, "node_modules", "pkg", "index.js")); !os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "expected node_modules/pkg/index.js to be excluded from materialized dir, err=%v\n", err)
		os.Exit(6)
	}
	fmt.Fprintln(os.Stdout, "phase5 nongit excluded verify ok")
	os.Exit(0)
}

func TestPhase5NonGitCommandVerifyWithExcludedDirs(t *testing.T) {
	ctx := context.Background()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	ws := t.TempDir()
	for rel, body := range map[string]string{
		"app.go":                    "package app\nfunc Run() string { return \"bug_nongit_v1\" }\n",
		"vendor/dep/lib.go":         "package dep\nfunc Helper() string { return \"vendor_v1\" }\n",
		"node_modules/pkg/index.js": "module.exports = 'nm_v1';\n",
	} {
		full := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
	}

	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("GO_WANT_PHASE5_NONGIT_EXCLUDED", "1")
	t.Setenv("PHASE5_NONGIT_LIVE_WS", ws)

	cfg := testConfig()
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
	addTrustedVerifyCmdsForWS(t, cfg, ws, map[string]types.VerifyCommand{
		"nongit_cmd": {
			Cmd:            []string{exePath, "-test.run=^TestPhase5HelperNonGitExcludedVerify$"},
			TimeoutSeconds: 20,
			ExecutionSafe:  true,
		},
	})

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
			raw, _ := os.ReadFile(filepath.Join(ws, "app.go"))
			if strings.Contains(string(raw), "fixed_nongit_v2") {
				reqText := "F-001: Non-Git command verification with excluded directories"
				if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
					reqText = fmt.Sprintf("%s (F-001): Non-Git command verification with excluded directories", tid)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictPass,
					Summary:            "Independent PASS review covering app.go in non-Git workspace",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: reqText, Status: "IMPLEMENTED", Evidence: "app.go:1-2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				}
				return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "bug_nongit_v1 present",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "fix bug_nongit_v1", Status: "MISSING", Evidence: "app.go:1-2"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Location: "app.go:2",
					Summary:  "Returns bug_nongit_v1",
					Status:   types.StatusOpen,
				}},
			}
			return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))
	orig, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Non-Git workspace command verify with vendor and node_modules",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || orig.Verdict != types.VerdictFail {
		t.Fatalf("StartAudit(orig): resp=%+v err=%v", orig, err)
	}
	dec, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    orig.AuditID,
		FindingIDs: []string{"F-001"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Fix app.go in non-Git workspace",
	})
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	created, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          orig.AuditID,
		Title:            "Non-Git command verification with excluded directories",
		DecisionID:       dec.Decision.ID,
		FindingIDs:       []string{"F-001"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"nongit_cmd"},
	})
	if err != nil {
		t.Fatalf("Tasks(create): %v", err)
	}
	if _, ok := created.Task.BaselineFileHashes["vendor/dep/lib.go"]; ok {
		t.Fatalf("expected vendor/dep/lib.go excluded from BaselineFileHashes, got %+v", created.Task.BaselineFileHashes)
	}
	if _, ok := created.Task.BaselineFileHashes["node_modules/pkg/index.js"]; ok {
		t.Fatalf("expected node_modules/pkg/index.js excluded from BaselineFileHashes, got %+v", created.Task.BaselineFileHashes)
	}

	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"fixed_nongit_v2\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go fixed_nongit_v2: %v", err)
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
	rr, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Independent re-review for " + created.Task.ID,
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
	if err != nil || verResp.Task == nil || verResp.Task.Status != types.TaskVerified {
		t.Fatalf("Tasks(verify) on non-Git workspace with vendor/node_modules failed: resp=%+v err=%v", verResp, err)
	}

	// Mutating skipped vendor/ and node_modules/ files MUST NOT cause false drift.
	if err := os.WriteFile(filepath.Join(ws, "vendor", "dep", "lib.go"), []byte("package dep\nfunc Helper() string { return \"vendor_v2\" }\n"), 0o600); err != nil {
		t.Fatalf("mutate vendor file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "node_modules", "pkg", "index.js"), []byte("module.exports = 'nm_v2';\n"), 0o600); err != nil {
		t.Fatalf("mutate node_modules file: %v", err)
	}
	stClean, err := svc.GetStatus(ctx, orig.AuditID, 0, nil)
	if err != nil || stClean.CollaborationState != types.CollabVerified || stClean.OpenTasks != 0 {
		t.Fatalf("expected CollabVerified after mutating skipped dirs, got resp=%+v err=%v", stClean, err)
	}

	// Mutating included app.go MUST trigger drift!
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"drifted_nongit_v3\" }\n"), 0o600); err != nil {
		t.Fatalf("mutate app.go: %v", err)
	}
	stDrift, err := svc.GetStatus(ctx, orig.AuditID, 0, nil)
	if err != nil || stDrift.CollaborationState != types.CollabReReviewPending || stDrift.OpenTasks != 1 {
		t.Fatalf("expected CollabReReviewPending after mutating app.go, got resp=%+v err=%v", stDrift, err)
	}
}

func TestPhase5HelperPriorV2IgnoredOnlyVerify(t *testing.T) {
	if os.Getenv("GO_WANT_PHASE5_PRIOR_V2_IGNORED_ONLY") != "1" {
		return
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "getwd error: %v\n", err)
		os.Exit(2)
	}
	if orig := os.Getenv("PHASE5_PRIOR_V2_IGNORED_ONLY_LIVE_WS"); orig != "" {
		normOrig, _ := filepath.EvalSymlinks(orig)
		normCWD, _ := filepath.EvalSymlinks(cwd)
		if strings.EqualFold(normOrig, normCWD) {
			fmt.Fprintf(os.Stderr, "expected materialized snapshot dir, got live workspace %s\n", cwd)
			os.Exit(3)
		}
	}
	ignoredRaw, err := os.ReadFile(filepath.Join(cwd, "ignored_build", "artifact.txt"))
	if err != nil || !strings.Contains(string(ignoredRaw), "build-artifact-v2") {
		fmt.Fprintf(os.Stderr, "ignored_build/artifact.txt mismatch: err=%v content=%q\n", err, string(ignoredRaw))
		os.Exit(4)
	}
	fmt.Fprintln(os.Stdout, "phase5 prior v2 ignored-only verify ok")
	os.Exit(0)
}

func TestPhase5PriorFormatV2IgnoredOnlyChangeReachesReReview(t *testing.T) {
	if _, lookErr := exec.LookPath("git"); lookErr != nil {
		t.Skip("git binary not found")
	}
	ctx := context.Background()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	collabStore := session.NewCollabStore(sessionsDir)

	ws := t.TempDir()
	gitignoreBody := "ignored_build/\n"
	appBody := "package app\nfunc Run() string { return \"bug_v1\" }\n"
	cleanBody := "clean-v1\n"
	initTestGitWorkspace(t, ws, map[string]string{
		".gitignore": gitignoreBody,
		"app.go":     appBody,
		"clean.txt":  cleanBody,
	})
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", ws}, args...)...)
		if out, gerr := cmd.CombinedOutput(); gerr != nil {
			t.Fatalf("git %v failed: %v\n%s", args, gerr, string(out))
		}
	}
	runGit("config", "core.autocrlf", "false")

	ignoredRel := "ignored_build/artifact.txt"
	ignoredAbs := filepath.Join(ws, "ignored_build", "artifact.txt")
	if err := os.MkdirAll(filepath.Dir(ignoredAbs), 0o755); err != nil {
		t.Fatalf("mkdir ignored_build: %v", err)
	}
	ignoredV1 := []byte("build-artifact-v1\n")
	ignoredV2 := []byte("build-artifact-v2\n")
	if err := os.WriteFile(ignoredAbs, ignoredV1, 0o600); err != nil {
		t.Fatalf("write ignored artifact v1: %v", err)
	}

	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("GO_WANT_PHASE5_PRIOR_V2_IGNORED_ONLY", "1")
	t.Setenv("PHASE5_PRIOR_V2_IGNORED_ONLY_LIVE_WS", ws)

	cfg := testConfig()
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
	addTrustedVerifyCmdsForWS(t, cfg, ws, map[string]types.VerifyCommand{
		"prior_v2_ignored_only_cmd": {
			Cmd:            []string{exePath, "-test.run=^TestPhase5HelperPriorV2IgnoredOnlyVerify$"},
			TimeoutSeconds: 20,
			ExecutionSafe:  true,
		},
	})

	var reReviewMode atomic.Bool
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if reReviewMode.Load() {
				ev := []types.FileEvidence{testFileEvidence(t, ws, ignoredRel, 1, 1)}
				reqText := "F-001: Update recorded gitignored artifact to v2"
				if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
					reqText = fmt.Sprintf("%s (F-001): Update recorded gitignored artifact to v2", tid)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictPass,
					Summary:            "Independent PASS review covering ignored_build/artifact.txt v2",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: reqText, Status: "IMPLEMENTED", Evidence: ignoredRel + ":1-1"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				}
				return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			}
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "Need artifact update",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "update artifact", Status: "MISSING", Evidence: "app.go:1-2"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Location: "app.go:2",
					Summary:  "Update artifact to build-artifact-v2",
					Status:   types.StatusOpen,
				}},
			}
			return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))
	orig, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Prior-format v2 ignored-only change audit",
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
		Rationale:  "Update recorded gitignored artifact only",
	})
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	created, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          orig.AuditID,
		Title:            "Update recorded gitignored artifact to v2",
		DecisionID:       dec.Decision.ID,
		FindingIDs:       []string{"F-001"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"prior_v2_ignored_only_cmd"},
	})
	if err != nil {
		t.Fatalf("Tasks(create): %v", err)
	}

	// Seed authentic prior-format v2 record: Git v2: BaselineSnapshotSHA (unchanged by gitignored edits)
	// + raw 64-hex BaselineFileHashes including ignored_build/artifact.txt at v1.
	sb, err := sandbox.New(ws, nil, config.ResolveProjectDenyGlobs(cfg, ws))
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	baseV2Snap, err := sb.ComputeWorkspaceFileSnapshotV2(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFileSnapshotV2: %v", err)
	}
	rawHex := func(data []byte) string {
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:])
	}
	priorBaselineHashes := map[string]string{
		".gitignore": rawHex([]byte(gitignoreBody)),
		"app.go":     rawHex([]byte(appBody)),
		"clean.txt":  rawHex([]byte(cleanBody)),
		ignoredRel:   rawHex(ignoredV1),
	}
	seededCS, err := collabStore.UpdateTx(orig.AuditID, func(st *persistence.CollabState) error {
		st.Tasks[0].BaselineSnapshotSHA = baseV2Snap.Fingerprint
		st.Tasks[0].BaselineFileHashes = priorBaselineHashes
		return nil
	})
	if err != nil {
		t.Fatalf("seed prior-format baseline hashes: %v", err)
	}

	// Edit ONLY the recorded Git-ignored file (clean tracked files remain completely untouched!).
	if err := os.WriteFile(ignoredAbs, ignoredV2, 0o600); err != nil {
		t.Fatalf("write ignored artifact v2: %v", err)
	}

	implResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          orig.AuditID,
		TaskID:           created.Task.ID,
		ExpectedRevision: seededCS.Tasks[0].Revision,
		Status:           types.TaskImplemented,
	})
	if err != nil {
		t.Fatalf("Tasks(update IMPLEMENTED): %v", err)
	}
	if got := implResp.Task.ImplementedFileHashes[ignoredRel]; got != rawHex(ignoredV2) {
		t.Fatalf("expected update(IMPLEMENTED) to record %s=%s, got %q", ignoredRel, rawHex(ignoredV2), got)
	}
	if implResp.Task.ImplementedSnapshotSHA != seededCS.Tasks[0].BaselineSnapshotSHA {
		t.Fatalf("expected identical Git v2 fingerprint when only gitignored file changed (%q vs %q)",
			implResp.Task.ImplementedSnapshotSHA, seededCS.Tasks[0].BaselineSnapshotSHA)
	}

	reReviewMode.Store(true)
	rr, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Independent re-review for " + created.Task.ID,
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{ignoredRel},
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
		ExpectedRevision: implResp.Task.Revision,
		ReReviewAuditID:  rr.AuditID,
	})
	if err != nil || verResp.Task == nil || verResp.Task.Status != types.TaskVerified {
		t.Fatalf("expected verify to pass Proof 1..4 on ignored-only change to prior-format task, got resp=%+v err=%v", verResp, err)
	}
}

func TestPhase5HelperNonGitVendorAffectedVerify(t *testing.T) {
	if os.Getenv("GO_WANT_PHASE5_NONGIT_VENDOR_AFFECTED") != "1" {
		return
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "getwd error: %v\n", err)
		os.Exit(2)
	}
	if orig := os.Getenv("PHASE5_NONGIT_VENDOR_LIVE_WS"); orig != "" {
		normOrig, _ := filepath.EvalSymlinks(orig)
		normCWD, _ := filepath.EvalSymlinks(cwd)
		if strings.EqualFold(normOrig, normCWD) {
			fmt.Fprintf(os.Stderr, "expected materialized snapshot dir, got live workspace %s\n", cwd)
			os.Exit(3)
		}
	}
	patchRaw, err := os.ReadFile(filepath.Join(cwd, "vendor", "fix", "patch.go"))
	if err != nil || !strings.Contains(string(patchRaw), "fixed_vendor_v2") {
		fmt.Fprintf(os.Stderr, "vendor/fix/patch.go mismatch: err=%v content=%q\n", err, string(patchRaw))
		os.Exit(4)
	}
	if _, err := os.Stat(filepath.Join(cwd, "app.go")); err != nil {
		fmt.Fprintf(os.Stderr, "expected app.go in materialized dir: %v\n", err)
		os.Exit(5)
	}
	if _, err := os.Stat(filepath.Join(cwd, "vendor", "untouched", "dep.go")); !os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "expected vendor/untouched/dep.go excluded from materialized dir, err=%v\n", err)
		os.Exit(6)
	}
	fmt.Fprintln(os.Stdout, "phase5 nongit vendor affected verify ok")
	os.Exit(0)
}

func TestPhase5NonGitCommandVerifyWithExplicitVendorAffectedFile(t *testing.T) {
	ctx := context.Background()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	ws := t.TempDir()
	for rel, body := range map[string]string{
		"app.go":                  "package app\nfunc Run() string { return \"ok\" }\n",
		"vendor/untouched/dep.go": "package untouched\nfunc Dep() string { return \"dep_v1\" }\n",
		"vendor/fix/patch.go":     "package fix\nfunc Patch() string { return \"bug_vendor_v1\" }\n",
	} {
		full := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
	}

	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("GO_WANT_PHASE5_NONGIT_VENDOR_AFFECTED", "1")
	t.Setenv("PHASE5_NONGIT_VENDOR_LIVE_WS", ws)

	cfg := testConfig()
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
	addTrustedVerifyCmdsForWS(t, cfg, ws, map[string]types.VerifyCommand{
		"nongit_vendor_cmd": {
			Cmd:            []string{exePath, "-test.run=^TestPhase5HelperNonGitVendorAffectedVerify$"},
			TimeoutSeconds: 20,
			ExecutionSafe:  true,
		},
	})

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "vendor/fix/patch.go", 1, 2)}
			raw, _ := os.ReadFile(filepath.Join(ws, "vendor", "fix", "patch.go"))
			if strings.Contains(string(raw), "fixed_vendor_v2") {
				reqText := "F-001: Fix vendor/fix/patch.go in non-Git workspace"
				if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
					reqText = fmt.Sprintf("%s (F-001): Fix vendor/fix/patch.go in non-Git workspace", tid)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictPass,
					Summary:            "Independent PASS review covering vendor/fix/patch.go",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: reqText, Status: "IMPLEMENTED", Evidence: "vendor/fix/patch.go:1-2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				}
				return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "bug_vendor_v1 present",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "fix vendor/fix/patch.go", Status: "MISSING", Evidence: "vendor/fix/patch.go:1-2"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Location: "vendor/fix/patch.go:2",
					Summary:  "Returns bug_vendor_v1",
					Status:   types.StatusOpen,
				}},
			}
			return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))
	orig, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Non-Git explicit affected file under vendor/",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"vendor/fix/patch.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || orig.Verdict != types.VerdictFail {
		t.Fatalf("StartAudit(orig): resp=%+v err=%v", orig, err)
	}
	dec, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    orig.AuditID,
		FindingIDs: []string{"F-001"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Fix vendor/fix/patch.go",
	})
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	created, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          orig.AuditID,
		Title:            "Fix vendor/fix/patch.go in non-Git workspace",
		DecisionID:       dec.Decision.ID,
		FindingIDs:       []string{"F-001"},
		AffectedFiles:    []string{"vendor/fix/patch.go"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"nongit_vendor_cmd"},
	})
	if err != nil {
		t.Fatalf("Tasks(create): %v", err)
	}
	if _, ok := created.Task.BaselineFileHashes["vendor/fix/patch.go"]; !ok {
		t.Fatalf("expected vendor/fix/patch.go in BaselineFileHashes, got %+v", created.Task.BaselineFileHashes)
	}
	if _, ok := created.Task.BaselineFileHashes["vendor/untouched/dep.go"]; ok {
		t.Fatalf("expected vendor/untouched/dep.go excluded from BaselineFileHashes, got %+v", created.Task.BaselineFileHashes)
	}

	if err := os.WriteFile(filepath.Join(ws, "vendor", "fix", "patch.go"), []byte("package fix\nfunc Patch() string { return \"fixed_vendor_v2\" }\n"), 0o600); err != nil {
		t.Fatalf("write vendor/fix/patch.go: %v", err)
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
	rr, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Independent re-review for " + created.Task.ID,
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"vendor/fix/patch.go"},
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
	if err != nil || verResp.Task == nil || verResp.Task.Status != types.TaskVerified {
		t.Fatalf("expected non-Git command verify with explicit vendor/fix/patch.go to reach TaskVerified, got resp=%+v err=%v", verResp, err)
	}
}

func TestPhase5NativeWorkspaceWideV2DetectsExecutableModeDrift(t *testing.T) {
	t.Parallel()
	if _, lookErr := exec.LookPath("git"); lookErr != nil {
		t.Skip("git binary not found")
	}
	ctx := context.Background()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{
		"app.go":    "package app\nfunc Run() string { return \"bug_v1\" }\n",
		"script.sh": "#!/bin/sh\necho ok\n",
	})
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", ws}, args...)...)
		if out, gerr := cmd.CombinedOutput(); gerr != nil {
			t.Fatalf("git %v failed: %v\n%s", args, gerr, string(out))
		}
	}
	runGit("config", "core.autocrlf", "false")

	cfg := testConfig()
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
			raw, _ := os.ReadFile(filepath.Join(ws, "app.go"))
			if strings.Contains(string(raw), "fixed_v2") {
				reqText := "F-001: Fix app.go return value"
				if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
					reqText = fmt.Sprintf("%s (F-001): Fix app.go return value", tid)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictPass,
					Summary:            "Independent PASS review covering app.go",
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
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "fix app.go", Status: "MISSING", Evidence: "app.go:1-2"}},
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
		Objective:     "Native workspace-wide v2 executable mode drift audit",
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
		Rationale:  "Fix app.go",
	})
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}

	// Create Task 1 (native workspace-wide v2, AffectedFiles: nil) and take it all the way to TaskVerified + CollabVerified.
	created1, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          orig.AuditID,
		Title:            "Fix app.go return value",
		DecisionID:       dec.Decision.ID,
		FindingIDs:       []string{"F-001"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("Tasks(create 1): %v", err)
	}

	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"fixed_v2\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go fixed_v2: %v", err)
	}
	runGit("add", "app.go")
	runGit("commit", "-q", "-m", "fix app.go")

	impl1, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          orig.AuditID,
		TaskID:           created1.Task.ID,
		ExpectedRevision: created1.Task.Revision,
		Status:           types.TaskImplemented,
	})
	if err != nil {
		t.Fatalf("Tasks(update 1 IMPLEMENTED): %v", err)
	}

	// Also create & mark Task 2 IMPLEMENTED (at mode 100644), then defer it briefly so verifying Task 1 reaches CollabVerified,
	// or create Task 2 as DEFERRED? Wait: Task 2 needs ImplementedSnapshotSHA recorded BEFORE mode change, so record Task 2 IMPLEMENTED
	// at mode 100644 in a second independent audit so Task 1's audit reaches CollabVerified cleanly!
	orig2, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Native workspace-wide v2 executable mode drift F-006 audit",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		HostCommandOutputs: []types.HostCommandOutput{
			{Command: "go test ./...", ExitCode: 0},
		},
		WaitSeconds: intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit(orig2): %v", err)
	}
	created2, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          orig2.AuditID,
		Title:            "Fix app.go return value",
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("Tasks(create 2): %v", err)
	}
	impl2, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          orig2.AuditID,
		TaskID:           created2.Task.ID,
		ExpectedRevision: created2.Task.Revision,
		Status:           types.TaskImplemented,
	})
	if err != nil {
		t.Fatalf("Tasks(update 2 IMPLEMENTED): %v", err)
	}

	rr, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Independent re-review for " + created1.Task.ID + " " + created2.Task.ID,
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

	// 1. Before executable-mode change, Task 1 verifies cleanly to TaskVerified + CollabVerified!
	ver1, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          orig.AuditID,
		TaskID:           created1.Task.ID,
		ExpectedRevision: impl1.Task.Revision,
		ReReviewAuditID:  rr.AuditID,
	})
	if err != nil || ver1.Task == nil || ver1.Task.Status != types.TaskVerified || ver1.CollaborationState != types.CollabVerified {
		t.Fatalf("Tasks(verify 1) before mode change failed: resp=%+v err=%v", ver1, err)
	}

	// 2. Flip executable mode ONLY (identical bytes, 100644 -> 100755) via git update-index --chmod=+x!
	runGit("update-index", "--chmod=+x", "script.sh")

	// (a) verify_tasks(verify) on Task 2 MUST reject the mode-drifted workspace at F-006!
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          orig2.AuditID,
		TaskID:           created2.Task.ID,
		ExpectedRevision: impl2.Task.Revision,
		ReReviewAuditID:  rr.AuditID,
	}); !errors.Is(err, collab.ErrSnapshotMaterializationMismatch) {
		t.Fatalf("expected F-006 ErrSnapshotMaterializationMismatch on mode-drifted workspace (staged chmod +x), got %v", err)
	}

	// (b) Commit the mode change too so working tree is 100% clean with identical git:<oid> -> F-006 MUST STILL reject!
	runGit("commit", "-q", "-m", "chmod +x script.sh")
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          orig2.AuditID,
		TaskID:           created2.Task.ID,
		ExpectedRevision: impl2.Task.Revision,
		ReReviewAuditID:  rr.AuditID,
	}); !errors.Is(err, collab.ErrSnapshotMaterializationMismatch) {
		t.Fatalf("expected F-006 ErrSnapshotMaterializationMismatch on committed mode-drifted workspace (100644->100755), got %v", err)
	}

	// (c) GetStatus / CheckLiveWorkspaceDrift MUST transition VERIFIED Task 1 to TaskReReviewPending!
	stDrift, err := svc.GetStatus(ctx, orig.AuditID, 0, nil)
	if err != nil {
		t.Fatalf("GetStatus after mode flip: %v", err)
	}
	if stDrift.CollaborationState != types.CollabReReviewPending {
		t.Fatalf("expected CollabReReviewPending after executable mode drift, got %s", stDrift.CollaborationState)
	}
	getT1, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: orig.AuditID, TaskID: created1.Task.ID})
	if err != nil || getT1.Task == nil || getT1.Task.Status != types.TaskReReviewPending || !getT1.Task.DriftDetected {
		t.Fatalf("expected VERIFIED Task 1 transitioned to TaskReReviewPending with DriftDetected=true, got resp=%+v err=%v", getT1, err)
	}
}

func TestPhase5NativeDirtyTrackedEditCommittedWithChmodRejected(t *testing.T) {
	t.Parallel()
	if _, lookErr := exec.LookPath("git"); lookErr != nil {
		t.Skip("git binary not found")
	}
	ctx := context.Background()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{
		"app.go":    "package app\nfunc Run() string { return \"bug_v1\" }\n",
		"script.sh": "#!/bin/sh\necho ok\n",
	})
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", ws}, args...)...)
		if out, gerr := cmd.CombinedOutput(); gerr != nil {
			t.Fatalf("git %v failed: %v\n%s", args, gerr, string(out))
		}
	}
	runGit("config", "core.autocrlf", "false")

	cfg := testConfig()
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
			raw, _ := os.ReadFile(filepath.Join(ws, "app.go"))
			if strings.Contains(string(raw), "fixed_v2") {
				reqText := "F-001: Fix app.go return value"
				if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
					reqText = fmt.Sprintf("%s (F-001): Fix app.go return value", tid)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictPass,
					Summary:            "Independent PASS review covering app.go",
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
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "fix app.go", Status: "MISSING", Evidence: "app.go:1-2"}},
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
	orig1, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Native dirty tracked edit + commit chmod drift (task 1)",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		HostCommandOutputs: []types.HostCommandOutput{
			{Command: "go test ./...", ExitCode: 0},
		},
		WaitSeconds: intPtr(10),
	}, "", nil)
	if err != nil || orig1.Verdict != types.VerdictFail {
		t.Fatalf("StartAudit(orig1): resp=%+v err=%v", orig1, err)
	}
	created1, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          orig1.AuditID,
		Title:            "Fix app.go return value",
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("Tasks(create 1): %v", err)
	}
	if created1.Task.BaselineSnapshotFormat != taskSnapshotFormatV2Native {
		t.Fatalf("expected BaselineSnapshotFormat=%q, got %q", taskSnapshotFormatV2Native, created1.Task.BaselineSnapshotFormat)
	}

	orig2, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Native dirty tracked edit + commit chmod drift (task 2)",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		HostCommandOutputs: []types.HostCommandOutput{
			{Command: "go test ./...", ExitCode: 0},
		},
		WaitSeconds: intPtr(10),
	}, "", nil)
	if err != nil || orig2.Verdict != types.VerdictFail {
		t.Fatalf("StartAudit(orig2): resp=%+v err=%v", orig2, err)
	}
	created2, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          orig2.AuditID,
		Title:            "Fix app.go return value",
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("Tasks(create 2): %v", err)
	}

	// Edit app.go and leave it DIRTY (unstaged!) so ImplementedFileHashes["app.go"] is raw SHA-256!
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"fixed_v2\" }\n"), 0o600); err != nil {
		t.Fatalf("write dirty app.go fixed_v2: %v", err)
	}

	impl1, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          orig1.AuditID,
		TaskID:           created1.Task.ID,
		ExpectedRevision: created1.Task.Revision,
		Status:           types.TaskImplemented,
	})
	if err != nil {
		t.Fatalf("Tasks(update 1 IMPLEMENTED): %v", err)
	}
	if impl1.Task.ImplementedSnapshotFormat != taskSnapshotFormatV2Native {
		t.Fatalf("expected ImplementedSnapshotFormat=%q on Task 1, got %q", taskSnapshotFormatV2Native, impl1.Task.ImplementedSnapshotFormat)
	}
	if !isRawSHA256Hex(impl1.Task.ImplementedFileHashes["app.go"]) {
		t.Fatalf("expected dirty app.go recorded as raw SHA-256, got %q", impl1.Task.ImplementedFileHashes["app.go"])
	}

	impl2, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          orig2.AuditID,
		TaskID:           created2.Task.ID,
		ExpectedRevision: created2.Task.Revision,
		Status:           types.TaskImplemented,
	})
	if err != nil {
		t.Fatalf("Tasks(update 2 IMPLEMENTED): %v", err)
	}
	if impl2.Task.ImplementedSnapshotFormat != taskSnapshotFormatV2Native {
		t.Fatalf("expected ImplementedSnapshotFormat=%q on Task 2, got %q", taskSnapshotFormatV2Native, impl2.Task.ImplementedSnapshotFormat)
	}

	// Independent PASS re-review BEFORE commit+chmod -> verifies Task 1 cleanly.
	rr, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Independent re-review for " + created1.Task.ID + " " + created2.Task.ID,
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
	ver1, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          orig1.AuditID,
		TaskID:           created1.Task.ID,
		ExpectedRevision: impl1.Task.Revision,
		ReReviewAuditID:  rr.AuditID,
	})
	if err != nil || ver1.Task == nil || ver1.Task.Status != types.TaskVerified {
		t.Fatalf("Tasks(verify 1) before commit+chmod failed: resp=%+v err=%v", ver1, err)
	}

	// Counterexample: commit exact same app.go bytes TOGETHER with `git update-index --chmod=+x script.sh` (100644 -> 100755)!
	runGit("add", "app.go")
	runGit("update-index", "--chmod=+x", "script.sh")
	runGit("commit", "-q", "-m", "commit app.go and chmod +x script.sh")

	// 1. Task 2 verify MUST reject at F-006 with ErrSnapshotMaterializationMismatch!
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          orig2.AuditID,
		TaskID:           created2.Task.ID,
		ExpectedRevision: impl2.Task.Revision,
		ReReviewAuditID:  rr.AuditID,
	}); !errors.Is(err, collab.ErrSnapshotMaterializationMismatch) {
		t.Fatalf("expected F-006 ErrSnapshotMaterializationMismatch when dirty v2_native edit committed with chmod +x, got %v", err)
	}

	// 2. Task 1 (verified before commit+chmod) MUST transition to TaskReReviewPending on GetStatus!
	stDrift, err := svc.GetStatus(ctx, orig1.AuditID, 0, nil)
	if err != nil {
		t.Fatalf("GetStatus(orig1): %v", err)
	}
	if stDrift.CollaborationState != types.CollabReReviewPending {
		t.Fatalf("expected CollabReReviewPending after commit+chmod drift, got %s", stDrift.CollaborationState)
	}
	getT1, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: orig1.AuditID, TaskID: created1.Task.ID})
	if err != nil || getT1.Task == nil || getT1.Task.Status != types.TaskReReviewPending || !getT1.Task.DriftDetected {
		t.Fatalf("expected VERIFIED Task 1 transitioned to TaskReReviewPending with DriftDetected=true, got resp=%+v err=%v", getT1, err)
	}
}

func TestPhase5HelperGitSubmoduleVerify(t *testing.T) {
	if os.Getenv("GO_WANT_PHASE5_GIT_SUBMODULE") != "1" {
		return
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "getwd error: %v\n", err)
		os.Exit(2)
	}
	if orig := os.Getenv("PHASE5_SUBMOD_LIVE_WS"); orig != "" {
		normOrig, _ := filepath.EvalSymlinks(orig)
		normCWD, _ := filepath.EvalSymlinks(cwd)
		if strings.EqualFold(normOrig, normCWD) {
			fmt.Fprintf(os.Stderr, "expected materialized snapshot dir, got live workspace %s\n", cwd)
			os.Exit(3)
		}
	}
	appRaw, err := os.ReadFile(filepath.Join(cwd, "app.go"))
	if err != nil || !strings.Contains(string(appRaw), "fixed_submod_v2") {
		fmt.Fprintf(os.Stderr, "app.go mismatch: err=%v content=%q\n", err, string(appRaw))
		os.Exit(4)
	}
	if _, err := os.Stat(filepath.Join(cwd, "submod")); !os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "expected 160000 submodule directory to be excluded from materialized dir, err=%v\n", err)
		os.Exit(5)
	}
	fmt.Fprintln(os.Stdout, "phase5 git submodule command verify ok")
	os.Exit(0)
}

func TestPhase5GitSubmoduleCommandVerifyAndDrift(t *testing.T) {
	if _, lookErr := exec.LookPath("git"); lookErr != nil {
		t.Skip("git binary not found")
	}
	ctx := context.Background()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	childDir := t.TempDir()
	initTestGitWorkspace(t, childDir, map[string]string{
		"sub.txt": "sub_v1\n",
	})

	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{
		"app.go": "package app\nfunc Run() string { return \"bug_submod_v1\" }\n",
	})
	runGitDir := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, gerr := cmd.CombinedOutput(); gerr != nil {
			t.Fatalf("git -C %s %v failed: %v\n%s", dir, args, gerr, string(out))
		}
	}
	runGitDir(ws, "config", "core.autocrlf", "false")
	runGitDir(ws, "-c", "protocol.file.allow=always", "submodule", "add", childDir, "submod")
	runGitDir(ws, "commit", "-q", "-m", "add initialized submodule")

	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("GO_WANT_PHASE5_GIT_SUBMODULE", "1")
	t.Setenv("PHASE5_SUBMOD_LIVE_WS", ws)

	cfg := testConfig()
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
	addTrustedVerifyCmdsForWS(t, cfg, ws, map[string]types.VerifyCommand{
		"submod_cmd": {
			Cmd:            []string{exePath, "-test.run=^TestPhase5HelperGitSubmoduleVerify$"},
			TimeoutSeconds: 20,
			ExecutionSafe:  true,
		},
	})

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
			raw, _ := os.ReadFile(filepath.Join(ws, "app.go"))
			if strings.Contains(string(raw), "fixed_submod_v2") {
				reqText := "F-001: Fix app.go in repo with initialized submodule"
				if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
					reqText = fmt.Sprintf("%s (F-001): Fix app.go in repo with initialized submodule", tid)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictPass,
					Summary:            "Independent PASS review covering app.go",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: reqText, Status: "IMPLEMENTED", Evidence: "app.go:1-2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				}
				return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "bug_submod_v1 present",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "fix app.go", Status: "MISSING", Evidence: "app.go:1-2"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Location: "app.go:2",
					Summary:  "Returns bug_submod_v1",
					Status:   types.StatusOpen,
				}},
			}
			return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))
	orig, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Command verify with initialized submodule",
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
		Rationale:  "Fix app.go",
	})
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	created, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          orig.AuditID,
		Title:            "Fix app.go in repo with initialized submodule",
		DecisionID:       dec.Decision.ID,
		FindingIDs:       []string{"F-001"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"submod_cmd"},
	})
	if err != nil {
		t.Fatalf("Tasks(create): %v", err)
	}

	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"fixed_submod_v2\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go fixed_submod_v2: %v", err)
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
	if err != nil || verResp.Task == nil || verResp.Task.Status != types.TaskVerified || verResp.CollaborationState != types.CollabVerified {
		t.Fatalf("expected command-backed verify with submodule to reach TaskVerified + CollabVerified, got resp=%+v err=%v", verResp, err)
	}

	// Advance submodule commit in parent -> GetStatus MUST detect drift via v2: fingerprint!
	subWorktree := filepath.Join(ws, "submod")
	runGitDir(subWorktree, "config", "user.email", "test@example.com")
	runGitDir(subWorktree, "config", "user.name", "Test User")
	if err := os.WriteFile(filepath.Join(subWorktree, "sub.txt"), []byte("sub_v2\n"), 0o600); err != nil {
		t.Fatalf("write sub.txt v2: %v", err)
	}
	runGitDir(subWorktree, "add", "sub.txt")
	runGitDir(subWorktree, "commit", "-q", "-m", "advance submodule HEAD")
	runGitDir(ws, "add", "submod")
	runGitDir(ws, "commit", "-q", "-m", "advance submodule gitlink in parent")

	stDrift, err := svc.GetStatus(ctx, orig.AuditID, 0, nil)
	if err != nil {
		t.Fatalf("GetStatus after submodule advance: %v", err)
	}
	if stDrift.CollaborationState != types.CollabReReviewPending {
		t.Fatalf("expected CollabReReviewPending after submodule commit advance, got %s", stDrift.CollaborationState)
	}
	getT, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: orig.AuditID, TaskID: created.Task.ID})
	if err != nil || getT.Task == nil || getT.Task.Status != types.TaskReReviewPending || !getT.Task.DriftDetected {
		t.Fatalf("expected TaskReReviewPending + DriftDetected=true after submodule commit advance, got resp=%+v err=%v", getT, err)
	}
}

func TestPhase5HelperGitSparseVerify(t *testing.T) {
	if os.Getenv("GO_WANT_PHASE5_GIT_SPARSE") != "1" {
		return
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "getwd error: %v\n", err)
		os.Exit(2)
	}
	if orig := os.Getenv("PHASE5_SPARSE_LIVE_WS"); orig != "" {
		normOrig, _ := filepath.EvalSymlinks(orig)
		normCWD, _ := filepath.EvalSymlinks(cwd)
		if strings.EqualFold(normOrig, normCWD) {
			fmt.Fprintf(os.Stderr, "expected materialized snapshot dir, got live workspace %s\n", cwd)
			os.Exit(3)
		}
	}
	appRaw, err := os.ReadFile(filepath.Join(cwd, "app.go"))
	if err != nil || !strings.Contains(string(appRaw), "fixed_sparse_v2") {
		fmt.Fprintf(os.Stderr, "app.go mismatch: err=%v content=%q\n", err, string(appRaw))
		os.Exit(4)
	}
	if _, err := os.Stat(filepath.Join(cwd, "checkedout", "keep.go")); err != nil {
		fmt.Fprintf(os.Stderr, "expected checkedout/keep.go materialized: %v\n", err)
		os.Exit(5)
	}
	if _, err := os.Stat(filepath.Join(cwd, "omitted", "hidden.go")); !os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "expected sparse-omitted omitted/hidden.go absent in materialized dir, err=%v\n", err)
		os.Exit(6)
	}
	fmt.Fprintln(os.Stdout, "phase5 git sparse-checkout command verify ok")
	os.Exit(0)
}

func TestPhase5GitSparseCheckoutCommandVerify(t *testing.T) {
	if _, lookErr := exec.LookPath("git"); lookErr != nil {
		t.Skip("git binary not found")
	}
	ctx := context.Background()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{
		"app.go":             "package app\nfunc Run() string { return \"bug_sparse_v1\" }\n",
		"checkedout/keep.go": "package checkedout\nfunc Keep() string { return \"keep\" }\n",
		"omitted/hidden.go":  "package omitted\nfunc Hidden() string { return \"hidden\" }\n",
	})
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", ws}, args...)...)
		if out, gerr := cmd.CombinedOutput(); gerr != nil {
			t.Fatalf("git %v failed: %v\n%s", args, gerr, string(out))
		}
	}
	runGit("config", "core.autocrlf", "false")
	runGit("sparse-checkout", "init", "--cone")
	runGit("sparse-checkout", "set", "checkedout")
	if _, serr := os.Stat(filepath.Join(ws, "omitted", "hidden.go")); !os.IsNotExist(serr) {
		t.Fatalf("expected sparse-checkout to omit omitted/hidden.go from worktree, stat=%v", serr)
	}

	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("GO_WANT_PHASE5_GIT_SPARSE", "1")
	t.Setenv("PHASE5_SPARSE_LIVE_WS", ws)

	cfg := testConfig()
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
	addTrustedVerifyCmdsForWS(t, cfg, ws, map[string]types.VerifyCommand{
		"sparse_cmd": {
			Cmd:            []string{exePath, "-test.run=^TestPhase5HelperGitSparseVerify$"},
			TimeoutSeconds: 20,
			ExecutionSafe:  true,
		},
	})

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
			raw, _ := os.ReadFile(filepath.Join(ws, "app.go"))
			if strings.Contains(string(raw), "fixed_sparse_v2") {
				reqText := "F-001: Fix app.go in sparse-checkout repo"
				if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
					reqText = fmt.Sprintf("%s (F-001): Fix app.go in sparse-checkout repo", tid)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictPass,
					Summary:            "Independent PASS review covering app.go",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: reqText, Status: "IMPLEMENTED", Evidence: "app.go:1-2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				}
				return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "bug_sparse_v1 present",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "fix app.go", Status: "MISSING", Evidence: "app.go:1-2"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Location: "app.go:2",
					Summary:  "Returns bug_sparse_v1",
					Status:   types.StatusOpen,
				}},
			}
			return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))
	orig, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Command verify with git sparse-checkout",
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
		Rationale:  "Fix app.go",
	})
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	created, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          orig.AuditID,
		Title:            "Fix app.go in sparse-checkout repo",
		DecisionID:       dec.Decision.ID,
		FindingIDs:       []string{"F-001"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"sparse_cmd"},
	})
	if err != nil {
		t.Fatalf("Tasks(create): %v", err)
	}

	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"fixed_sparse_v2\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go fixed_sparse_v2: %v", err)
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
	if err != nil || verResp.Task == nil || verResp.Task.Status != types.TaskVerified || verResp.CollaborationState != types.CollabVerified {
		t.Fatalf("expected command-backed verify with sparse-checkout to reach TaskVerified + CollabVerified, got resp=%+v err=%v", verResp, err)
	}
}

func TestPhase5ArchiveCorruptReReviewCollabFailsClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	setupCorruptCollabVerifyCase := func(t *testing.T) (*Service, string, string, string, uint64, string) {
		t.Helper()
		sessionsDir := t.TempDir()
		store, err := session.NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		ws := t.TempDir()
		initTestGitWorkspace(t, ws, map[string]string{
			"app.go": "package app\nfunc Check() string { return \"bug_v1\" }\n",
		})

		cfg := testConfig()
		var modePass atomic.Bool
		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
				if modePass.Load() {
					reqText := "F-001: fix Check in app.go"
					if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
						reqText = fmt.Sprintf("%s (F-001): Archive corrupt collab check", tid)
					}
					res := &types.RoundResult{
						Verdict:            types.VerdictPass,
						Summary:            "Independent PASS review covering app.go",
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
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "fix Check", Status: "MISSING", Evidence: "app.go:1-2"}},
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
		liveAudit, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Live audit waiting on archived re-review with collab_json",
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
			Title:            "Archive corrupt collab check",
			AffectedFiles:    []string{"app.go"},
			VerificationMode: types.TaskVerifyIndependentReviewOnly,
		})
		if err != nil {
			t.Fatalf("Tasks(create): %v", err)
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
			t.Fatalf("Tasks(update IMPLEMENTED): %v", err)
		}

		modePass.Store(true)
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
		// Materialize a collab sidecar for rrPass so the sidecar/bundle includes valid collab state.
		if _, cerr := svc.collabStore.UpdateTx(rrPass.AuditID, func(st *persistence.CollabState) error {
			st.AuditID = rrPass.AuditID
			st.CollaborationState = types.CollabVerified
			return nil
		}); cerr != nil {
			t.Fatalf("UpdateTx(collab rrPass): %v", cerr)
		}
		return svc, sessionsDir, liveAudit.AuditID, liveTask.Task.ID, liveImpl.Task.Revision, rrPass.AuditID
	}

	t.Run("archived_tampered_collab_json_fails_closed", func(t *testing.T) {
		svc, sessionsDir, liveAuditID, liveTaskID, liveRev, rrAuditID := setupCorruptCollabVerifyCase(t)
		if _, err := session.ArchiveAuditSession(sessionsDir, rrAuditID, time.Now().UTC()); err != nil {
			t.Fatalf("ArchiveAuditSession(rrPass): %v", err)
		}

		bundlePath := filepath.Join(sessionsDir, "archive", rrAuditID+".bundle.json")
		rawBundle, err := os.ReadFile(bundlePath)
		if err != nil {
			t.Fatalf("ReadFile(bundle): %v", err)
		}
		var bundle session.ArchivedAuditBundle
		if err := json.Unmarshal(rawBundle, &bundle); err != nil {
			t.Fatalf("Unmarshal(bundle): %v", err)
		}
		if len(bundle.CollabJSON) == 0 {
			t.Fatal("expected archived re-review bundle to include non-empty collab_json")
		}
		// Tamper collab_json payload inside the archive bundle (leaving session_json intact).
		bundle.CollabJSON = json.RawMessage(`{"audit_id":"tampered_corrupt_collab"}`)
		tamperedBytes, err := json.MarshalIndent(bundle, "", "  ")
		if err != nil {
			t.Fatalf("Marshal tampered bundle: %v", err)
		}
		if err := os.WriteFile(bundlePath, tamperedBytes, 0o600); err != nil {
			t.Fatalf("write tampered bundle: %v", err)
		}

		if _, verr := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "verify",
			AuditID:          liveAuditID,
			TaskID:           liveTaskID,
			ExpectedRevision: liveRev,
			ReReviewAuditID:  rrAuditID,
		}); verr == nil {
			t.Fatalf("expected verify_tasks(verify) to fail closed when archived ReReviewAuditID collab_json is tampered/corrupt")
		}
		afterGet, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:  "get",
			AuditID: liveAuditID,
			TaskID:  liveTaskID,
		})
		if err != nil || afterGet.Task == nil || afterGet.Task.Status != types.TaskImplemented {
			t.Fatalf("expected task to remain TaskImplemented after failed verify, got resp=%+v err=%v", afterGet, err)
		}
	})

	t.Run("live_corrupt_collab_sidecar_fails_closed", func(t *testing.T) {
		svc, sessionsDir, liveAuditID, liveTaskID, liveRev, rrAuditID := setupCorruptCollabVerifyCase(t)
		collabPath := filepath.Join(sessionsDir, "collab", rrAuditID+".json")
		if err := os.WriteFile(collabPath, []byte(`{"audit_id": CORRUPT_JSON`), 0o600); err != nil {
			t.Fatalf("corrupt live collab sidecar: %v", err)
		}

		if _, verr := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "verify",
			AuditID:          liveAuditID,
			TaskID:           liveTaskID,
			ExpectedRevision: liveRev,
			ReReviewAuditID:  rrAuditID,
		}); verr == nil {
			t.Fatalf("expected verify_tasks(verify) to fail closed when live ReReviewAuditID collab sidecar is corrupt")
		}
		afterGet, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:  "get",
			AuditID: liveAuditID,
			TaskID:  liveTaskID,
		})
		if err != nil || afterGet.Task == nil || afterGet.Task.Status != types.TaskImplemented {
			t.Fatalf("expected task to remain TaskImplemented after failed verify, got resp=%+v err=%v", afterGet, err)
		}
	})
}

func TestPhase5HistoricalV2SubmoduleAndSparseUpgradeCompatibility(t *testing.T) {
	if _, lookErr := exec.LookPath("git"); lookErr != nil {
		t.Skip("git binary not found")
	}
	ctx := context.Background()

	t.Run("submodule_historical_v2", func(t *testing.T) {
		sessionsDir := t.TempDir()
		store, err := session.NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		collabStore := session.NewCollabStore(sessionsDir)

		childDir := t.TempDir()
		initTestGitWorkspace(t, childDir, map[string]string{
			"sub.txt": "sub_v1\n",
		})

		ws := t.TempDir()
		initTestGitWorkspace(t, ws, map[string]string{
			"app.go": "package app\nfunc Run() string { return \"bug_submod_v1\" }\n",
		})
		runGitDir := func(dir string, args ...string) {
			t.Helper()
			cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
			if out, gerr := cmd.CombinedOutput(); gerr != nil {
				t.Fatalf("git -C %s %v failed: %v\n%s", dir, args, gerr, string(out))
			}
		}
		runGitDir(ws, "config", "core.autocrlf", "false")
		runGitDir(ws, "-c", "protocol.file.allow=always", "submodule", "add", childDir, "submod")
		runGitDir(ws, "commit", "-q", "-m", "add initialized submodule")

		exePath, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		t.Setenv("GO_WANT_PHASE5_GIT_SUBMODULE", "1")
		t.Setenv("PHASE5_SUBMOD_LIVE_WS", ws)

		cfg := testConfig()
		cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
		addTrustedVerifyCmdsForWS(t, cfg, ws, map[string]types.VerifyCommand{
			"submod_cmd": {
				Cmd:            []string{exePath, "-test.run=^TestPhase5HelperGitSubmoduleVerify$"},
				TimeoutSeconds: 20,
				ExecutionSafe:  true,
			},
		})

		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
				raw, _ := os.ReadFile(filepath.Join(ws, "app.go"))
				if strings.Contains(string(raw), "fixed_submod_v2") {
					reqText := "F-001: Fix app.go in historical v2 submodule repo"
					if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
						reqText = fmt.Sprintf("%s (F-001): Fix app.go in historical v2 submodule repo", tid)
					}
					res := &types.RoundResult{
						Verdict:            types.VerdictPass,
						Summary:            "Independent PASS review covering app.go",
						DerivedInvariants:  testPassInvariants(),
						Stage1PlanChecks:   []types.Stage1Check{{Requirement: reqText, Status: "IMPLEMENTED", Evidence: "app.go:1-2"}},
						Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					}
					return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					Summary:            "bug_submod_v1 present",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "fix app.go", Status: "MISSING", Evidence: "app.go:1-2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{{
						ID:       "F-001",
						Stage:    2,
						Severity: types.SeverityHigh,
						Location: "app.go:2",
						Summary:  "Returns bug_submod_v1",
						Status:   types.StatusOpen,
					}},
				}
				return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
			},
		})

		svc := New(cfg, store, reg, prompts.NewBuilder(""))
		orig, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Historical v2 submodule upgrade compatibility",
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
			Rationale:  "Fix app.go",
		})
		if err != nil {
			t.Fatalf("Decide: %v", err)
		}
		created, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "create",
			AuditID:          orig.AuditID,
			Title:            "Fix app.go in historical v2 submodule repo",
			DecisionID:       dec.Decision.ID,
			FindingIDs:       []string{"F-001"},
			VerificationMode: types.TaskVerifyServerCommandAndReview,
			VerifyCommandIDs: []string{"submod_cmd"},
		})
		if err != nil {
			t.Fatalf("Tasks(create): %v", err)
		}

		sb, err := sandbox.New(ws, nil, nil)
		if err != nil {
			t.Fatalf("sandbox.New: %v", err)
		}
		baseSnap, err := sb.ComputeWorkspaceFileSnapshotV2(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
		if err != nil {
			t.Fatalf("base ComputeWorkspaceFileSnapshotV2: %v", err)
		}
		if baseSnap.MetadataHashes["submod"] == "" {
			t.Fatalf("expected submod in MetadataHashes, got %+v", baseSnap.MetadataHashes)
		}

		if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"fixed_submod_v2\" }\n"), 0o600); err != nil {
			t.Fatalf("write app.go fixed_submod_v2: %v", err)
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
		implSnap, err := sb.ComputeWorkspaceFileSnapshotV2(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
		if err != nil {
			t.Fatalf("impl ComputeWorkspaceFileSnapshotV2: %v", err)
		}

		// Re-encode task as an authentic 37d794b historical v2 record:
		// BaselineSnapshotFormat == "", ImplementedSnapshotFormat == "", no *MetadataHashes,
		// and 160000 submod gitlink stored directly inside *FileHashes.
		if _, uerr := collabStore.UpdateTx(orig.AuditID, func(st *persistence.CollabState) error {
			idx := findTaskIdxByID(st.Tasks, created.Task.ID)
			if idx < 0 {
				return errors.New("task not found")
			}
			tk := &st.Tasks[idx]
			tk.BaselineSnapshotFormat = ""
			tk.BaselineMetadataHashes = nil
			tk.BaselineFileHashes = types.CloneStringMap(baseSnap.FileHashes)
			tk.BaselineFileHashes["submod"] = baseSnap.MetadataHashes["submod"]

			tk.ImplementedSnapshotFormat = ""
			tk.ImplementedMetadataHashes = nil
			tk.ImplementedFileHashes = types.CloneStringMap(implSnap.FileHashes)
			tk.ImplementedFileHashes["submod"] = implSnap.MetadataHashes["submod"]
			return nil
		}); uerr != nil {
			t.Fatalf("seed historical 37d794b v2 submodule record: %v", uerr)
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
		if err != nil || verResp.Task == nil || verResp.Task.Status != types.TaskVerified || verResp.CollaborationState != types.CollabVerified {
			t.Fatalf("expected historical v2 submodule task to verify cleanly, got resp=%+v err=%v", verResp, err)
		}

		// Unchanged workspace GetStatus MUST stay CollabVerified / TaskVerified (zero false drift!).
		unchangedSt, err := svc.GetStatus(ctx, orig.AuditID, 0, nil)
		if err != nil || unchangedSt.CollaborationState != types.CollabVerified || unchangedSt.OpenTasks != 0 {
			t.Fatalf("expected CollabVerified and zero false drift on unchanged historical v2 submodule task, got %+v err=%v", unchangedSt, err)
		}
		unchangedGet, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: orig.AuditID, TaskID: created.Task.ID})
		if err != nil || unchangedGet.Task == nil || unchangedGet.Task.Status != types.TaskVerified || unchangedGet.Task.DriftDetected {
			t.Fatalf("expected TaskVerified without drift on unchanged historical v2 submodule task, got resp=%+v err=%v", unchangedGet, err)
		}

		// Advancing the submodule commit STILL triggers drift -> TaskReReviewPending!
		subWorktree := filepath.Join(ws, "submod")
		runGitDir(subWorktree, "config", "user.email", "test@example.com")
		runGitDir(subWorktree, "config", "user.name", "Test User")
		if err := os.WriteFile(filepath.Join(subWorktree, "sub.txt"), []byte("sub_v2\n"), 0o600); err != nil {
			t.Fatalf("write sub.txt v2: %v", err)
		}
		runGitDir(subWorktree, "add", "sub.txt")
		runGitDir(subWorktree, "commit", "-q", "-m", "advance submodule HEAD")
		runGitDir(ws, "add", "submod")
		runGitDir(ws, "commit", "-q", "-m", "advance submodule gitlink in parent")

		driftedSt, err := svc.GetStatus(ctx, orig.AuditID, 0, nil)
		if err != nil {
			t.Fatalf("GetStatus after submodule advance: %v", err)
		}
		if driftedSt.CollaborationState != types.CollabReReviewPending {
			t.Fatalf("expected CollabReReviewPending after submodule commit advance, got %s", driftedSt.CollaborationState)
		}
		driftedGet, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: orig.AuditID, TaskID: created.Task.ID})
		if err != nil || driftedGet.Task == nil || driftedGet.Task.Status != types.TaskReReviewPending || !driftedGet.Task.DriftDetected {
			t.Fatalf("expected TaskReReviewPending + DriftDetected=true after submodule commit advance, got resp=%+v err=%v", driftedGet, err)
		}
	})

	t.Run("sparse_checkout_historical_v2", func(t *testing.T) {
		sessionsDir := t.TempDir()
		store, err := session.NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		collabStore := session.NewCollabStore(sessionsDir)

		ws := t.TempDir()
		initTestGitWorkspace(t, ws, map[string]string{
			"app.go":             "package app\nfunc Run() string { return \"bug_sparse_v1\" }\n",
			"checkedout/keep.go": "package checkedout\nfunc Keep() string { return \"keep\" }\n",
			"omitted/hidden.go":  "package omitted\nfunc Hidden() string { return \"hidden\" }\n",
		})
		runGit := func(args ...string) {
			t.Helper()
			cmd := exec.Command("git", append([]string{"-C", ws}, args...)...)
			if out, gerr := cmd.CombinedOutput(); gerr != nil {
				t.Fatalf("git %v failed: %v\n%s", args, gerr, string(out))
			}
		}
		runGit("config", "core.autocrlf", "false")
		runGit("sparse-checkout", "init", "--cone")
		runGit("sparse-checkout", "set", "checkedout")
		if _, serr := os.Stat(filepath.Join(ws, "omitted", "hidden.go")); !os.IsNotExist(serr) {
			t.Fatalf("expected sparse-checkout to omit omitted/hidden.go from worktree, stat=%v", serr)
		}

		exePath, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		t.Setenv("GO_WANT_PHASE5_GIT_SPARSE", "1")
		t.Setenv("PHASE5_SPARSE_LIVE_WS", ws)

		cfg := testConfig()
		cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
		addTrustedVerifyCmdsForWS(t, cfg, ws, map[string]types.VerifyCommand{
			"sparse_cmd": {
				Cmd:            []string{exePath, "-test.run=^TestPhase5HelperGitSparseVerify$"},
				TimeoutSeconds: 20,
				ExecutionSafe:  true,
			},
		})

		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
				raw, _ := os.ReadFile(filepath.Join(ws, "app.go"))
				if strings.Contains(string(raw), "fixed_sparse_v2") {
					reqText := "F-001: Fix app.go in historical v2 sparse-checkout repo"
					if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
						reqText = fmt.Sprintf("%s (F-001): Fix app.go in historical v2 sparse-checkout repo", tid)
					}
					res := &types.RoundResult{
						Verdict:            types.VerdictPass,
						Summary:            "Independent PASS review covering app.go",
						DerivedInvariants:  testPassInvariants(),
						Stage1PlanChecks:   []types.Stage1Check{{Requirement: reqText, Status: "IMPLEMENTED", Evidence: "app.go:1-2"}},
						Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					}
					return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					Summary:            "bug_sparse_v1 present",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "fix app.go", Status: "MISSING", Evidence: "app.go:1-2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{{
						ID:       "F-001",
						Stage:    2,
						Severity: types.SeverityHigh,
						Location: "app.go:2",
						Summary:  "Returns bug_sparse_v1",
						Status:   types.StatusOpen,
					}},
				}
				return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
			},
		})

		svc := New(cfg, store, reg, prompts.NewBuilder(""))
		orig, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Historical v2 sparse-checkout upgrade compatibility",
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
			Rationale:  "Fix app.go",
		})
		if err != nil {
			t.Fatalf("Decide: %v", err)
		}
		created, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "create",
			AuditID:          orig.AuditID,
			Title:            "Fix app.go in historical v2 sparse-checkout repo",
			DecisionID:       dec.Decision.ID,
			FindingIDs:       []string{"F-001"},
			VerificationMode: types.TaskVerifyServerCommandAndReview,
			VerifyCommandIDs: []string{"sparse_cmd"},
		})
		if err != nil {
			t.Fatalf("Tasks(create): %v", err)
		}

		sb, err := sandbox.New(ws, nil, nil)
		if err != nil {
			t.Fatalf("sandbox.New: %v", err)
		}
		baseSnap, err := sb.ComputeWorkspaceFileSnapshotV2(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
		if err != nil {
			t.Fatalf("base ComputeWorkspaceFileSnapshotV2: %v", err)
		}
		if baseSnap.LegacySparseFingerprint == "" || baseSnap.LegacySparseFingerprint == baseSnap.Fingerprint || baseSnap.MetadataHashes["omitted/hidden.go"] == "" {
			t.Fatalf("expected distinct LegacySparseFingerprint and omitted/hidden.go in MetadataHashes, got %+v", baseSnap)
		}

		if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"fixed_sparse_v2\" }\n"), 0o600); err != nil {
			t.Fatalf("write app.go fixed_sparse_v2: %v", err)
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
		implSnap, err := sb.ComputeWorkspaceFileSnapshotV2(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
		if err != nil {
			t.Fatalf("impl ComputeWorkspaceFileSnapshotV2: %v", err)
		}
		if implSnap.LegacySparseFingerprint == "" || implSnap.LegacySparseFingerprint == implSnap.Fingerprint {
			t.Fatalf("expected distinct impl LegacySparseFingerprint, got %+v", implSnap)
		}

		// Re-encode task as authentic 37d794b historical v2 sparse-checkout record:
		// *SnapshotFormat == "", LegacySparseFingerprint as *SnapshotSHA, no *MetadataHashes,
		// and sparse-omitted entry stored inside *FileHashes.
		if _, uerr := collabStore.UpdateTx(orig.AuditID, func(st *persistence.CollabState) error {
			idx := findTaskIdxByID(st.Tasks, created.Task.ID)
			if idx < 0 {
				return errors.New("task not found")
			}
			tk := &st.Tasks[idx]
			tk.BaselineSnapshotFormat = ""
			tk.BaselineSnapshotSHA = baseSnap.LegacySparseFingerprint
			tk.BaselineMetadataHashes = nil
			tk.BaselineFileHashes = types.CloneStringMap(baseSnap.FileHashes)
			tk.BaselineFileHashes["omitted/hidden.go"] = baseSnap.MetadataHashes["omitted/hidden.go"]

			tk.ImplementedSnapshotFormat = ""
			tk.ImplementedSnapshotSHA = implSnap.LegacySparseFingerprint
			tk.ImplementedMetadataHashes = nil
			tk.ImplementedFileHashes = types.CloneStringMap(implSnap.FileHashes)
			tk.ImplementedFileHashes["omitted/hidden.go"] = implSnap.MetadataHashes["omitted/hidden.go"]
			return nil
		}); uerr != nil {
			t.Fatalf("seed historical 37d794b v2 sparse record: %v", uerr)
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
		if err != nil || verResp.Task == nil || verResp.Task.Status != types.TaskVerified || verResp.CollaborationState != types.CollabVerified {
			t.Fatalf("expected historical v2 sparse task to verify cleanly, got resp=%+v err=%v", verResp, err)
		}

		// Unchanged workspace GetStatus MUST stay CollabVerified / TaskVerified (zero false drift!).
		unchangedSt, err := svc.GetStatus(ctx, orig.AuditID, 0, nil)
		if err != nil || unchangedSt.CollaborationState != types.CollabVerified || unchangedSt.OpenTasks != 0 {
			t.Fatalf("expected CollabVerified and zero false drift on unchanged historical v2 sparse task, got %+v err=%v", unchangedSt, err)
		}
		unchangedGet, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: orig.AuditID, TaskID: created.Task.ID})
		if err != nil || unchangedGet.Task == nil || unchangedGet.Task.Status != types.TaskVerified || unchangedGet.Task.DriftDetected {
			t.Fatalf("expected TaskVerified without drift on unchanged historical v2 sparse task, got resp=%+v err=%v", unchangedGet, err)
		}
	})
}

func TestPhase5GitSubmoduleOnlyUpdateCompletesReReviewAndVerifies(t *testing.T) {
	if _, lookErr := exec.LookPath("git"); lookErr != nil {
		t.Skip("git binary not found")
	}
	ctx := context.Background()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	childDir := t.TempDir()
	initTestGitWorkspace(t, childDir, map[string]string{
		"sub.txt": "sub_v1\n",
	})

	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{
		"app.go": "package app\nfunc Run() string { return \"fixed_submod_v2\" }\n",
	})
	runGitDir := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, gerr := cmd.CombinedOutput(); gerr != nil {
			t.Fatalf("git -C %s %v failed: %v\n%s", dir, args, gerr, string(out))
		}
	}
	runGitDir(ws, "config", "core.autocrlf", "false")
	runGitDir(ws, "-c", "protocol.file.allow=always", "submodule", "add", childDir, "submod")
	runGitDir(ws, "commit", "-q", "-m", "add initialized submodule")

	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("GO_WANT_PHASE5_GIT_SUBMODULE", "1")
	t.Setenv("PHASE5_SUBMOD_LIVE_WS", ws)

	cfg := testConfig()
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
	addTrustedVerifyCmdsForWS(t, cfg, ws, map[string]types.VerifyCommand{
		"submod_cmd": {
			Cmd:            []string{exePath, "-test.run=^TestPhase5HelperGitSubmoduleVerify$"},
			TimeoutSeconds: 20,
			ExecutionSafe:  true,
		},
	})

	var mode atomic.Value
	mode.Store("orig_fail")

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			appEV := testFileEvidence(t, ws, "app.go", 1, 2)
			switch mode.Load().(string) {
			case "orig_fail":
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					Summary:            "submod points to outdated v1 commit",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "bump submod dependency", Status: "MISSING", Evidence: "app.go:1-2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{{
						ID:       "F-001",
						Stage:    2,
						Severity: types.SeverityHigh,
						Location: "app.go:2",
						Summary:  "Submodule dependency submod must be bumped to v2",
						Status:   types.StatusOpen,
					}},
				}
				return fakeValidatedOutcome(req, res, []types.FileEvidence{appEV}, nil, nil, nil)

			case "rereview_no_submod":
				reqText := "F-001: Bump submod dependency commit"
				if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
					reqText = fmt.Sprintf("%s (F-001): Bump submod dependency commit", tid)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictPass,
					Summary:            "PASS review inspecting only app.go",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: reqText, Status: "IMPLEMENTED", Evidence: "app.go:1-2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				}
				return fakeValidatedOutcome(req, res, []types.FileEvidence{appEV}, testPassCmds(), nil, nil)

			case "rereview_with_submod":
				_, diffEVs, derr := req.Sandbox.ExecuteToolWithEvidence(ctx, "git_diff", `{"base":"HEAD~1"}`)
				if derr != nil {
					return engine.RoundOutcome{}, derr
				}
				hasSubmodDiff := false
				for _, ev := range diffEVs {
					if ev.Path == "submod" && ev.Source == "git_diff" {
						hasSubmodDiff = true
						break
					}
				}
				if !hasSubmodDiff {
					return engine.RoundOutcome{}, fmt.Errorf("expected real git_diff to emit FileEvidence for submod, got %+v", diffEVs)
				}
				evs := append([]types.FileEvidence{appEV}, diffEVs...)
				reqText := "F-001: Bump submod dependency commit"
				if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
					reqText = fmt.Sprintf("%s (F-001): Bump submod dependency commit", tid)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictPass,
					Summary:            "Independent PASS review covering submod gitlink diff",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: reqText, Status: "IMPLEMENTED", Evidence: "app.go:1-2, submod:1"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				}
				return fakeValidatedOutcome(req, res, evs, testPassCmds(), nil, nil)

			default:
				return engine.RoundOutcome{}, fmt.Errorf("unexpected mode %q", mode.Load())
			}
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))
	orig, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Submodule gitlink-only update verify",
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
		Rationale:  "Bump submod gitlink",
	})
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	created, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          orig.AuditID,
		Title:            "Bump submod dependency commit",
		DecisionID:       dec.Decision.ID,
		FindingIDs:       []string{"F-001"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"submod_cmd"},
	})
	if err != nil {
		t.Fatalf("Tasks(create): %v", err)
	}
	if created.Task.BaselineMetadataHashes["submod"] == "" {
		t.Fatalf("expected BaselineMetadataHashes[submod] persisted on createTask, got %+v", created.Task.BaselineMetadataHashes)
	}

	// Advance ONLY submod commit in parent repo (ZERO changes to app.go or any regular file!).
	subWorktree := filepath.Join(ws, "submod")
	runGitDir(subWorktree, "config", "user.email", "test@example.com")
	runGitDir(subWorktree, "config", "user.name", "Test User")
	if err := os.WriteFile(filepath.Join(subWorktree, "sub.txt"), []byte("sub_v2\n"), 0o600); err != nil {
		t.Fatalf("write sub.txt v2: %v", err)
	}
	runGitDir(subWorktree, "add", "sub.txt")
	runGitDir(subWorktree, "commit", "-q", "-m", "advance submodule HEAD to v2")
	runGitDir(ws, "add", "submod")
	runGitDir(ws, "commit", "-q", "-m", "advance submod gitlink only")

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
	if impl.Task.ImplementedMetadataHashes["submod"] == "" || impl.Task.ImplementedMetadataHashes["submod"] == created.Task.BaselineMetadataHashes["submod"] {
		t.Fatalf("expected ImplementedMetadataHashes[submod] updated from baseline, base=%v impl=%v",
			created.Task.BaselineMetadataHashes, impl.Task.ImplementedMetadataHashes)
	}

	// 1. Passing re-review WITHOUT submod diff evidence MUST FAIL CLOSED!
	mode.Store("rereview_no_submod")
	rrMissing, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Independent re-review without submod for " + created.Task.ID,
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		HostCommandOutputs: []types.HostCommandOutput{
			{Command: "go test ./...", ExitCode: 0},
		},
		WaitSeconds: intPtr(10),
	}, "", nil)
	if err != nil || rrMissing.Verdict != types.VerdictPass {
		t.Fatalf("StartAudit(rrMissing): resp=%+v err=%v", rrMissing, err)
	}
	if _, verr := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          orig.AuditID,
		TaskID:           created.Task.ID,
		ExpectedRevision: impl.Task.Revision,
		ReReviewAuditID:  rrMissing.AuditID,
	}); !errors.Is(verr, collab.ErrSnapshotMaterializationMismatch) {
		t.Fatalf("expected ErrSnapshotMaterializationMismatch when re-review omits submod gitlink evidence, got %v", verr)
	}

	// 2. Passing re-review WITH git_diff FileEvidence covering submod MUST SUCCEED and verify!
	mode.Store("rereview_with_submod")
	rrCovered, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Independent re-review with submod git_diff for " + created.Task.ID,
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		HostCommandOutputs: []types.HostCommandOutput{
			{Command: "go test ./...", ExitCode: 0},
		},
		WaitSeconds: intPtr(10),
	}, "", nil)
	if err != nil || rrCovered.Verdict != types.VerdictPass {
		t.Fatalf("StartAudit(rrCovered): resp=%+v err=%v", rrCovered, err)
	}
	verResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          orig.AuditID,
		TaskID:           created.Task.ID,
		ExpectedRevision: impl.Task.Revision,
		ReReviewAuditID:  rrCovered.AuditID,
	})
	if err != nil || verResp.Task == nil || verResp.Task.Status != types.TaskVerified || verResp.CollaborationState != types.CollabVerified {
		t.Fatalf("expected submodule-only update with git_diff evidence to verify cleanly, got resp=%+v err=%v", verResp, err)
	}
}

func TestPhase5SubmoduleUpgradeCompatV1AndPreMetadataV2Native(t *testing.T) {
	if _, lookErr := exec.LookPath("git"); lookErr != nil {
		t.Skip("git binary not found")
	}

	setupSubmoduleRepo := func(t *testing.T) (string, func(dir string, args ...string)) {
		t.Helper()
		childDir := t.TempDir()
		initTestGitWorkspace(t, childDir, map[string]string{
			"sub.txt": "sub_v1\n",
		})
		ws := t.TempDir()
		initTestGitWorkspace(t, ws, map[string]string{
			"app.go": "package app\nfunc Run() string { return \"bug_v1\" }\n",
		})
		runGitDir := func(dir string, args ...string) {
			t.Helper()
			cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
			if out, gerr := cmd.CombinedOutput(); gerr != nil {
				t.Fatalf("git -C %s %v failed: %v\n%s", dir, args, gerr, string(out))
			}
		}
		runGitDir(ws, "config", "core.autocrlf", "false")
		runGitDir(ws, "-c", "protocol.file.allow=always", "submodule", "add", childDir, "submod")
		runGitDir(ws, "commit", "-q", "-m", "add initialized submodule")
		return ws, runGitDir
	}

	newServiceAndSeededTask := func(t *testing.T, ws string) (*Service, *session.CollabStore, string, *types.ImprovementTask, *atomic.Bool) {
		t.Helper()
		ctx := context.Background()
		sessionsDir := t.TempDir()
		store, err := session.NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		exePath, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		t.Setenv("GO_WANT_PHASE5_GIT_SUBMODULE", "1")
		t.Setenv("PHASE5_SUBMOD_LIVE_WS", ws)

		cfg := testConfig()
		cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
		addTrustedVerifyCmdsForWS(t, cfg, ws, map[string]types.VerifyCommand{
			"submod_cmd": {
				Cmd:            []string{exePath, "-test.run=^TestPhase5HelperGitSubmoduleVerify$"},
				TimeoutSeconds: 20,
				ExecutionSafe:  true,
			},
		})

		var reReviewMode atomic.Bool
		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				appEV := testFileEvidence(t, ws, "app.go", 1, 2)
				if reReviewMode.Load() {
					reqText := "F-001: Fix app.go in submodule workspace"
					if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
						reqText = fmt.Sprintf("%s (F-001): Fix app.go in submodule workspace", tid)
					}
					res := &types.RoundResult{
						Verdict:            types.VerdictPass,
						Summary:            "Independent PASS review covering app.go",
						DerivedInvariants:  testPassInvariants(),
						Stage1PlanChecks:   []types.Stage1Check{{Requirement: reqText, Status: "IMPLEMENTED", Evidence: "app.go:1-2"}},
						Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					}
					return fakeValidatedOutcome(req, res, []types.FileEvidence{appEV}, testPassCmds(), nil, nil)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					Summary:            "bug_v1 in app.go",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "fix app.go", Status: "MISSING", Evidence: "app.go:1-2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{{
						ID:       "F-001",
						Stage:    2,
						Severity: types.SeverityHigh,
						Location: "app.go:2",
						Summary:  "app.go returns bug_v1",
						Status:   types.StatusOpen,
					}},
				}
				return fakeValidatedOutcome(req, res, []types.FileEvidence{appEV}, nil, nil, nil)
			},
		})

		svc := New(cfg, store, reg, prompts.NewBuilder(""))
		orig, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Upgrade compat in submodule repo",
			AuditType:     types.AuditGeneralArtifact,
			ArtifactPaths: []string{"app.go"},
			CallerFamily:  "anthropic",
			Models:        []string{"codex-gpt"},
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if err != nil || orig.Verdict != types.VerdictFail {
			t.Fatalf("StartAudit(orig): resp=%+v err=%v", orig, err)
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
			Title:            "Fix app.go in submodule workspace",
			DecisionID:       dec.Decision.ID,
			FindingIDs:       []string{"F-001"},
			VerificationMode: types.TaskVerifyServerCommandAndReview,
			VerifyCommandIDs: []string{"submod_cmd"},
		})
		if err != nil {
			t.Fatalf("Tasks(create): %v", err)
		}
		collabStore := session.NewCollabStore(sessionsDir)
		return svc, collabStore, orig.AuditID, created.Task, &reReviewMode
	}

	t.Run("pre_phase5_v1_in_submodule_repo", func(t *testing.T) {
		ctx := context.Background()
		ws, _ := setupSubmoduleRepo(t)
		svc, collabStore, auditID, task, reReviewMode := newServiceAndSeededTask(t, ws)

		sb, err := sandbox.New(ws, nil, nil)
		if err != nil {
			t.Fatalf("sandbox.New: %v", err)
		}
		baseV1SHA, baseV1Hashes, err := captureLegacyV1WorkspaceSnapshot(sb)
		if err != nil {
			t.Fatalf("captureLegacyV1WorkspaceSnapshot(base): %v", err)
		}
		if sandbox.IsV2WorkspaceFingerprint(baseV1SHA) {
			t.Fatalf("expected unprefixed v1 SHA, got %q", baseV1SHA)
		}

		// 1. Unchanged pre-Phase-5 v1 task in a submodule repo MUST NOT fabricate a false baseline delta.
		seededUnchanged, err := collabStore.UpdateTx(auditID, func(st *persistence.CollabState) error {
			st.Tasks[0].Status = types.TaskImplemented
			st.Tasks[0].BaselineSnapshotSHA = baseV1SHA
			st.Tasks[0].BaselineSnapshotFormat = ""
			st.Tasks[0].BaselineFileHashes = types.CloneStringMap(baseV1Hashes)
			st.Tasks[0].BaselineMetadataHashes = nil
			st.Tasks[0].ImplementedSnapshotSHA = baseV1SHA
			st.Tasks[0].ImplementedSnapshotFormat = ""
			st.Tasks[0].ImplementedFileHashes = types.CloneStringMap(baseV1Hashes)
			st.Tasks[0].ImplementedMetadataHashes = nil
			return nil
		})
		if err != nil {
			t.Fatalf("seed unchanged v1 task: %v", err)
		}
		reReviewMode.Store(true)
		rrUnchanged, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Re-review unchanged v1 " + task.ID,
			AuditType:     types.AuditGeneralArtifact,
			ArtifactPaths: []string{"app.go"},
			CallerFamily:  "anthropic",
			Models:        []string{"codex-gpt"},
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if err != nil || rrUnchanged.Verdict != types.VerdictPass {
			t.Fatalf("StartAudit(rrUnchanged): resp=%+v err=%v", rrUnchanged, err)
		}
		if _, verr := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "verify",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: seededUnchanged.Tasks[0].Revision,
			ReReviewAuditID:  rrUnchanged.AuditID,
		}); !errors.Is(verr, collab.ErrSnapshotUnchanged) {
			t.Fatalf("expected ErrSnapshotUnchanged on unchanged v1 task in submodule repo, got %v", verr)
		}

		// 2. Edit app.go and seed pre-Phase-5 v1 implemented snapshot (submodule untouched).
		if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"fixed_submod_v2\" }\n"), 0o600); err != nil {
			t.Fatalf("write app.go v2: %v", err)
		}
		implV1SHA, implV1Hashes, err := captureLegacyV1WorkspaceSnapshot(sb)
		if err != nil {
			t.Fatalf("captureLegacyV1WorkspaceSnapshot(impl): %v", err)
		}
		seededImpl, err := collabStore.UpdateTx(auditID, func(st *persistence.CollabState) error {
			st.Tasks[0].Status = types.TaskImplemented
			st.Tasks[0].ImplementedSnapshotSHA = implV1SHA
			st.Tasks[0].ImplementedSnapshotFormat = ""
			st.Tasks[0].ImplementedFileHashes = types.CloneStringMap(implV1Hashes)
			st.Tasks[0].ImplementedMetadataHashes = nil
			return nil
		})
		if err != nil {
			t.Fatalf("seed implemented v1 task: %v", err)
		}

		rr, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Re-review v1 " + task.ID,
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
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: seededImpl.Tasks[0].Revision,
			ReReviewAuditID:  rr.AuditID,
		})
		if err != nil || verResp.Task == nil || verResp.Task.Status != types.TaskVerified || verResp.CollaborationState != types.CollabVerified {
			t.Fatalf("expected pre-Phase-5 v1 task in submodule repo to verify cleanly, got resp=%+v err=%v", verResp, err)
		}

		// 3. Unchanged workspace MUST remain TaskVerified with zero false drift.
		stUnchanged, err := svc.GetStatus(ctx, auditID, 0, nil)
		if err != nil || stUnchanged.CollaborationState != types.CollabVerified || stUnchanged.OpenTasks != 0 {
			t.Fatalf("expected CollabVerified on unchanged v1 submodule repo, got %+v err=%v", stUnchanged, err)
		}

		// 4. Subsequent regular-file edit MUST trigger drift -> TaskReReviewPending.
		if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"drifted_v3\" }\n"), 0o600); err != nil {
			t.Fatalf("write app.go v3: %v", err)
		}
		getDrifted, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID, TaskID: task.ID})
		if err != nil || getDrifted.Task == nil || getDrifted.Task.Status != types.TaskReReviewPending || !getDrifted.Task.DriftDetected {
			t.Fatalf("expected TaskReReviewPending with DriftDetected after regular-file mutation on v1 task, got resp=%+v err=%v", getDrifted, err)
		}
	})

	t.Run("pre_metadata_v2_native_in_submodule_repo", func(t *testing.T) {
		ctx := context.Background()
		ws, runGitDir := setupSubmoduleRepo(t)
		svc, collabStore, auditID, task, reReviewMode := newServiceAndSeededTask(t, ws)

		sb, err := sandbox.New(ws, nil, nil)
		if err != nil {
			t.Fatalf("sandbox.New: %v", err)
		}
		baseV2, err := sb.ComputeWorkspaceFileSnapshotV2(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
		if err != nil {
			t.Fatalf("ComputeWorkspaceFileSnapshotV2(base): %v", err)
		}
		if len(baseV2.MetadataHashes) == 0 || baseV2.MetadataHashes["submod"] == "" {
			t.Fatalf("expected submod in live MetadataHashes, got %+v", baseV2.MetadataHashes)
		}

		// 1. Unchanged pre-metadata v2_native (ccbc233-format) task MUST NOT fabricate a false baseline delta.
		seededUnchanged, err := collabStore.UpdateTx(auditID, func(st *persistence.CollabState) error {
			st.Tasks[0].Status = types.TaskImplemented
			st.Tasks[0].BaselineSnapshotSHA = baseV2.Fingerprint
			st.Tasks[0].BaselineSnapshotFormat = taskSnapshotFormatV2NativeLegacy
			st.Tasks[0].BaselineFileHashes = types.CloneStringMap(baseV2.FileHashes)
			st.Tasks[0].BaselineMetadataHashes = nil
			st.Tasks[0].ImplementedSnapshotSHA = baseV2.Fingerprint
			st.Tasks[0].ImplementedSnapshotFormat = taskSnapshotFormatV2NativeLegacy
			st.Tasks[0].ImplementedFileHashes = types.CloneStringMap(baseV2.FileHashes)
			st.Tasks[0].ImplementedMetadataHashes = nil
			return nil
		})
		if err != nil {
			t.Fatalf("seed unchanged pre-metadata v2_native task: %v", err)
		}
		reReviewMode.Store(true)
		rrUnchanged, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Re-review unchanged v2_native " + task.ID,
			AuditType:     types.AuditGeneralArtifact,
			ArtifactPaths: []string{"app.go"},
			CallerFamily:  "anthropic",
			Models:        []string{"codex-gpt"},
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if err != nil || rrUnchanged.Verdict != types.VerdictPass {
			t.Fatalf("StartAudit(rrUnchanged): resp=%+v err=%v", rrUnchanged, err)
		}
		if _, verr := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "verify",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: seededUnchanged.Tasks[0].Revision,
			ReReviewAuditID:  rrUnchanged.AuditID,
		}); !errors.Is(verr, collab.ErrSnapshotUnchanged) {
			t.Fatalf("expected ErrSnapshotUnchanged on unchanged pre-metadata v2_native task, got %v", verr)
		}

		// 2. Edit app.go and seed pre-metadata v2_native implemented snapshot (ImplementedMetadataHashes == nil).
		if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"fixed_submod_v2\" }\n"), 0o600); err != nil {
			t.Fatalf("write app.go v2: %v", err)
		}
		implV2, err := sb.ComputeWorkspaceFileSnapshotV2(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
		if err != nil {
			t.Fatalf("ComputeWorkspaceFileSnapshotV2(impl): %v", err)
		}
		seededImpl, err := collabStore.UpdateTx(auditID, func(st *persistence.CollabState) error {
			st.Tasks[0].Status = types.TaskImplemented
			st.Tasks[0].ImplementedSnapshotSHA = implV2.Fingerprint
			st.Tasks[0].ImplementedSnapshotFormat = taskSnapshotFormatV2NativeLegacy
			st.Tasks[0].ImplementedFileHashes = types.CloneStringMap(implV2.FileHashes)
			st.Tasks[0].ImplementedMetadataHashes = nil
			return nil
		})
		if err != nil {
			t.Fatalf("seed implemented pre-metadata v2_native task: %v", err)
		}

		rr, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Re-review v2_native " + task.ID,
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
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: seededImpl.Tasks[0].Revision,
			ReReviewAuditID:  rr.AuditID,
		})
		if err != nil || verResp.Task == nil || verResp.Task.Status != types.TaskVerified || verResp.CollaborationState != types.CollabVerified {
			t.Fatalf("expected pre-metadata v2_native task in submodule repo to verify cleanly, got resp=%+v err=%v", verResp, err)
		}

		// 3. Unchanged workspace MUST remain TaskVerified with zero false drift.
		stUnchanged, err := svc.GetStatus(ctx, auditID, 0, nil)
		if err != nil || stUnchanged.CollaborationState != types.CollabVerified || stUnchanged.OpenTasks != 0 {
			t.Fatalf("expected CollabVerified on unchanged pre-metadata v2_native task, got %+v err=%v", stUnchanged, err)
		}
		getUnchanged, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID, TaskID: task.ID})
		if err != nil || getUnchanged.Task == nil || getUnchanged.Task.Status != types.TaskVerified || getUnchanged.Task.DriftDetected {
			t.Fatalf("expected TaskVerified without drift on unchanged pre-metadata v2_native task, got resp=%+v err=%v", getUnchanged, err)
		}

		// 4. Advance ONLY submodule commit -> fullSnapshotSHA diverges -> MUST detect drift!
		subWorktree := filepath.Join(ws, "submod")
		runGitDir(subWorktree, "config", "user.email", "test@example.com")
		runGitDir(subWorktree, "config", "user.name", "Test User")
		if err := os.WriteFile(filepath.Join(subWorktree, "sub.txt"), []byte("sub_v2\n"), 0o600); err != nil {
			t.Fatalf("write sub.txt v2: %v", err)
		}
		runGitDir(subWorktree, "add", "sub.txt")
		runGitDir(subWorktree, "commit", "-q", "-m", "advance submodule HEAD to v2")
		runGitDir(ws, "add", "submod")

		getDrifted, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID, TaskID: task.ID})
		if err != nil || getDrifted.Task == nil || getDrifted.Task.Status != types.TaskReReviewPending || !getDrifted.Task.DriftDetected {
			t.Fatalf("expected TaskReReviewPending with DriftDetected after submodule advance on pre-metadata v2_native task, got resp=%+v err=%v", getDrifted, err)
		}

		// 5. F-006 fail-closed: verifying a pre-metadata v2_native task whose recorded ImplementedSnapshotSHA
		// predates the submodule advance MUST still fail with ErrSnapshotMaterializationMismatch.
		resetImpl, err := collabStore.UpdateTx(auditID, func(st *persistence.CollabState) error {
			st.Tasks[0].Status = types.TaskImplemented
			st.Tasks[0].DriftDetected = false
			st.Tasks[0].DriftReason = ""
			st.Tasks[0].ImplementedSnapshotSHA = implV2.Fingerprint
			st.Tasks[0].ImplementedSnapshotFormat = taskSnapshotFormatV2NativeLegacy
			st.Tasks[0].ImplementedFileHashes = types.CloneStringMap(implV2.FileHashes)
			st.Tasks[0].ImplementedMetadataHashes = nil
			return nil
		})
		if err != nil {
			t.Fatalf("reset task to stale pre-metadata v2_native impl: %v", err)
		}
		if _, verr := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "verify",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: resetImpl.Tasks[0].Revision,
			ReReviewAuditID:  rr.AuditID,
		}); !errors.Is(verr, collab.ErrSnapshotMaterializationMismatch) {
			t.Fatalf("expected ErrSnapshotMaterializationMismatch when submodule advanced after pre-metadata v2_native impl, got %v", verr)
		}
	})

	t.Run("current_v2_native_meta_added_submodule_still_requires_rereview_coverage", func(t *testing.T) {
		ctx := context.Background()
		childDir := t.TempDir()
		initTestGitWorkspace(t, childDir, map[string]string{"sub.txt": "sub_v1\n"})

		ws := t.TempDir()
		initTestGitWorkspace(t, ws, map[string]string{
			"app.go": "package app\nfunc Run() string { return \"bug_v1\" }\n",
		})
		runGitDir := func(dir string, args ...string) {
			t.Helper()
			cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
			if out, gerr := cmd.CombinedOutput(); gerr != nil {
				t.Fatalf("git -C %s %v failed: %v\n%s", dir, args, gerr, string(out))
			}
		}
		runGitDir(ws, "config", "core.autocrlf", "false")

		svc, _, auditID, task, reReviewMode := newServiceAndSeededTask(t, ws)
		if task.BaselineSnapshotFormat != taskSnapshotFormatV2Native || len(task.BaselineMetadataHashes) != 0 {
			t.Fatalf("expected current format %q with empty BaselineMetadataHashes, got format=%q meta=%v",
				taskSnapshotFormatV2Native, task.BaselineSnapshotFormat, task.BaselineMetadataHashes)
		}

		// Edit app.go AND newly add a submodule after baseline creation.
		if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"fixed_submod_v2\" }\n"), 0o600); err != nil {
			t.Fatalf("write app.go v2: %v", err)
		}
		runGitDir(ws, "-c", "protocol.file.allow=always", "submodule", "add", childDir, "submod")

		impl, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "update",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: task.Revision,
			Status:           types.TaskImplemented,
		})
		if err != nil {
			t.Fatalf("Tasks(update IMPLEMENTED): %v", err)
		}

		// Re-review inspecting ONLY app.go (omitting newly added submod) MUST fail closed!
		reReviewMode.Store(true)
		rr, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Re-review missing added submod " + task.ID,
			AuditType:     types.AuditGeneralArtifact,
			ArtifactPaths: []string{"app.go"},
			CallerFamily:  "anthropic",
			Models:        []string{"codex-gpt"},
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if err != nil || rr.Verdict != types.VerdictPass {
			t.Fatalf("StartAudit(rr): resp=%+v err=%v", rr, err)
		}
		if _, verr := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "verify",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: impl.Task.Revision,
			ReReviewAuditID:  rr.AuditID,
		}); !errors.Is(verr, collab.ErrSnapshotMaterializationMismatch) {
			t.Fatalf("expected ErrSnapshotMaterializationMismatch when current v2_native_meta task adds submodule omitted by re-review, got %v", verr)
		}
	})
}
