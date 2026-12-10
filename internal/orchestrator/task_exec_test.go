package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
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

func TestHelperPhase4ConfinedPass(t *testing.T) {
	if os.Getenv("GO_WANT_PHASE4_CONFINED_PASS") != "1" {
		return
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "getwd error: %v\n", err)
		os.Exit(2)
	}
	if orig := os.Getenv("PHASE4_LIVE_WS"); orig != "" {
		normOrig, _ := filepath.EvalSymlinks(orig)
		normCWD, _ := filepath.EvalSymlinks(cwd)
		if strings.EqualFold(normOrig, normCWD) {
			fmt.Fprintf(os.Stderr, "expected staged/materialized directory, got live workspace %s\n", cwd)
			os.Exit(3)
		}
	}
	if os.Getenv("OPENAI_API_KEY") != "" || os.Getenv("GITHUB_TOKEN") != "" || os.Getenv("CROSSVERIFY_OVERRIDE_TOKEN") != "" {
		fmt.Fprintln(os.Stderr, "expected secret environment variables to be stripped")
		os.Exit(4)
	}
	if os.Getenv("NO_PROXY") != "*" {
		fmt.Fprintf(os.Stderr, "expected NO_PROXY=*, got %q\n", os.Getenv("NO_PROXY"))
		os.Exit(5)
	}
	if expectSub := os.Getenv("PHASE4_EXPECT_SUBSTR"); expectSub != "" {
		target := os.Getenv("PHASE4_EXPECT_FILE")
		if target == "" {
			target = "app.go"
		}
		raw, rerr := os.ReadFile(filepath.Join(cwd, filepath.FromSlash(target)))
		if rerr != nil {
			fmt.Fprintf(os.Stderr, "read %s error: %v\n", target, rerr)
			os.Exit(6)
		}
		if !strings.Contains(string(raw), expectSub) {
			fmt.Fprintf(os.Stderr, "%s did not contain %q: %q\n", target, expectSub, string(raw))
			os.Exit(7)
		}
	}
	if startedFile := os.Getenv("PHASE4_BARRIER_STARTED"); startedFile != "" {
		releaseFile := os.Getenv("PHASE4_BARRIER_RELEASE")
		_ = os.WriteFile(startedFile, []byte("started\n"), 0o600)
		if releaseFile != "" {
			deadline := time.Now().Add(15 * time.Second)
			for time.Now().Before(deadline) {
				if _, err := os.Stat(releaseFile); err == nil {
					break
				}
				time.Sleep(15 * time.Millisecond)
			}
		}
	}
	fmt.Fprintln(os.Stdout, "confined verify command passed cleanly")
	os.Exit(0)
}

func TestHelperPhase4ConfinedFailSecret(t *testing.T) {
	if os.Getenv("GO_WANT_PHASE4_CONFINED_FAIL") != "1" {
		return
	}
	fmt.Fprintln(os.Stderr, "simulated failure with secret sk-testsecret1234567890abcdef token")
	os.Exit(1)
}

func TestHelperPhase4ConfinedTamper(t *testing.T) {
	if os.Getenv("GO_WANT_PHASE4_CONFINED_TAMPER") != "1" {
		return
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "getwd error: %v\n", err)
		os.Exit(2)
	}
	target := os.Getenv("PHASE4_TAMPER_FILE")
	if target == "" {
		target = "app.go"
	}
	body := os.Getenv("PHASE4_TAMPER_BODY")
	if body == "" {
		body = "package app\nfunc Run() string { return \"tampered_in_staging\" }\n"
	}
	if err := os.WriteFile(filepath.Join(cwd, filepath.FromSlash(target)), []byte(body), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "tamper write %s error: %v\n", target, err)
		os.Exit(3)
	}
	fmt.Fprintln(os.Stdout, "tampered staged target and exited 0")
	os.Exit(0)
}

func TestHelperPhase4SandboxWrapper(t *testing.T) {
	if os.Getenv("GO_WANT_PHASE4_WRAPPER") != "1" {
		return
	}
	args := flag.Args()
	if len(args) < 3 {
		fmt.Fprintf(os.Stderr, "wrapper expected [staging_dir staging_tmp cmd...], got %v\n", args)
		os.Exit(10)
	}
	stagingDir, stagingTmp, innerArgv := args[0], args[1], args[2:]
	if strings.Contains(stagingDir, "{staging_dir}") || strings.Contains(stagingTmp, "{staging_tmp}") {
		fmt.Fprintf(os.Stderr, "wrapper placeholders not expanded: dir=%q tmp=%q\n", stagingDir, stagingTmp)
		os.Exit(11)
	}
	if fi, err := os.Stat(stagingDir); err != nil || !fi.IsDir() {
		fmt.Fprintf(os.Stderr, "invalid wrapper staging_dir %q: %v\n", stagingDir, err)
		os.Exit(12)
	}
	if fi, err := os.Stat(stagingTmp); err != nil || !fi.IsDir() {
		fmt.Fprintf(os.Stderr, "invalid wrapper staging_tmp %q: %v\n", stagingTmp, err)
		os.Exit(13)
	}
	cmd := exec.Command(innerArgv[0], innerArgv[1:]...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		fmt.Fprintf(os.Stderr, "wrapper exec error: %v\n", err)
		os.Exit(14)
	}
	os.Exit(0)
}

func setupPhase4AuditAndTask(
	t *testing.T,
	cfg *config.Config,
	affectedFiles []string,
	trustedCmds map[string]types.VerifyCommand,
	verifyCmdIDs []string,
	verMode types.TaskVerificationMode,
) (svc *Service, store *session.Store, sessionsDir, ws, auditID string, task types.ImprovementTask, setReReview func(enabled bool)) {
	t.Helper()
	sessionsDir = t.TempDir()
	var err error
	store, err = session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	ws = t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"bug_v1\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	if len(trustedCmds) > 0 {
		addTrustedVerifyCmdsForWS(t, cfg, ws, trustedCmds)
	}

	var reReviewMode bool
	setReReview = func(enabled bool) { reReviewMode = enabled }

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
			if !reReviewMode {
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					Summary:            "bug_v1 present in app.go",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "fix bug_v1", Status: "MISSING", Evidence: "app.go:1-2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{{
						ID:       "F-001",
						Stage:    2,
						Severity: types.SeverityHigh,
						Location: "app.go:2",
						Summary:  "Returns buggy bug_v1",
						Evidence: "return \"bug_v1\"",
						Status:   types.StatusOpen,
					}},
				}
				return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
			}
			reqText := "F-001: fix bug_v1 return value in app.go"
			if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
				reqText = fmt.Sprintf("%s (F-001): fix bug_v1 return value in app.go", tid)
			}
			res := &types.RoundResult{
				Verdict:            types.VerdictPass,
				Summary:            "Independent re-review verified app.go cleanly",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: reqText, Status: "IMPLEMENTED", Evidence: "app.go:1-2"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			}
			return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
		},
	})

	svc = New(cfg, store, reg, prompts.NewBuilder(""))
	ctx := context.Background()

	origAudit, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Initial audit for Phase 4 task execution",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || origAudit.Verdict != types.VerdictFail {
		t.Fatalf("StartAudit(initial): resp=%+v err=%v", origAudit, err)
	}
	auditID = origAudit.AuditID

	if _, verr := svc.Findings(ctx, transport.FindingsRequest{
		Action:  "validate",
		AuditID: auditID,
	}); verr != nil {
		t.Fatalf("Findings(validate): %v", verr)
	}

	decResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    auditID,
		FindingIDs: []string{"F-001"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Fix app.go to return fixed_v2",
	})
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}

	if verMode == "" {
		verMode = types.TaskVerifyIndependentReviewOnly
	}
	created, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Fix bug_v1 return value in app.go",
		DecisionID:       decResp.Decision.ID,
		FindingIDs:       []string{"F-001"},
		AffectedFiles:    affectedFiles,
		VerificationMode: verMode,
		VerifyCommandIDs: verifyCmdIDs,
	})
	if err != nil || created.Task == nil {
		t.Fatalf("Tasks(create): resp=%+v err=%v", created, err)
	}
	task = *created.Task
	return
}

func saveTestTaskApproval(t *testing.T, svc *Service, ws, auditID string, task types.ImprovementTask) types.TaskApprovalRecord {
	t.Helper()
	canonWS, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	now := time.Now().UTC()
	rec, err := svc.ExecutionLeaseStore().SaveTaskApproval(types.TaskApprovalRecord{
		WorkspaceHash:       wsHash,
		CanonicalWorkspace:  canonWS,
		AuditID:             auditID,
		TaskID:              task.ID,
		TaskRevision:        int(task.Revision),
		AffectedFilesDigest: session.ComputeAffectedFilesDigest(task.AffectedFiles),
		ApprovedBy:          "operator",
		Reason:              "approved for phase 4 test",
		ApprovedAt:          now,
		ExpiresAt:           now.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("SaveTaskApproval: %v", err)
	}
	return rec
}

func saveTestConsequentialConfirm(
	t *testing.T,
	svc *Service,
	ws, auditID, taskID string,
	taskRev int,
	ae *types.TaskExecutionAttempt,
	opKind string,
) types.ConsequentialConfirmationRecord {
	t.Helper()
	canonWS, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	now := time.Now().UTC()
	rec, err := svc.ExecutionLeaseStore().SaveConsequentialConfirmation(types.ConsequentialConfirmationRecord{
		WorkspaceHash:              wsHash,
		CanonicalWorkspace:         canonWS,
		AuditID:                    auditID,
		TaskID:                     taskID,
		TaskRevision:               taskRev,
		ExecutionAttemptID:         ae.AttemptID,
		PreWriteBaseManifestSHA256: ae.BaseManifestSHA256,
		ImmutableStagedPatchSHA256: ae.StagedPatchSHA256,
		OperationKind:              opKind,
		TargetPathsDigest:          session.ComputeAffectedFilesDigest(ae.TargetFiles),
		ApprovedBy:                 "operator",
		Reason:                     "confirmed consequential staged patch",
		ConfirmedAt:                now,
		ExpiresAt:                  now.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("SaveConsequentialConfirmation: %v", err)
	}
	return rec
}

func TestPhase4AdvisoryAndAllowWritesFalseRejectWrites(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Verify fresh Service + ExecutionLeaseStore + RecoverOnStartup creates ZERO directories when none exist.
	lazyRoot := t.TempDir()
	nonExistentSessions := filepath.Join(lazyRoot, "lazy_sessions")
	lazyStore := session.NewStoreLazy(nonExistentSessions)
	lazyCfg := testConfig()
	lazySvc := New(lazyCfg, lazyStore, engine.NewRegistry(), prompts.NewBuilder(""))
	if lazySvc.ExecutionLeaseStore() == nil {
		t.Fatal("expected non-nil ExecutionLeaseStore on Service")
	}
	if _, err := os.Stat(nonExistentSessions); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Service.New created sessions dir unexpectedly: %v", err)
	}
	rep, err := lazySvc.RecoverOnStartup()
	if err != nil {
		t.Fatalf("RecoverOnStartup on empty sessionsDir: %v", err)
	}
	if len(rep.QuarantinedLeases) != 0 || len(rep.ReleasedDeadLeases) != 0 || len(rep.UpdatedTasks) != 0 {
		t.Fatalf("expected empty StartupRecoveryReport, got %+v", rep)
	}
	if _, err := os.Stat(nonExistentSessions); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("RecoverOnStartup created directories unexpectedly: %v", err)
	}

	// Case 1: advisory mode with AllowWrites=true -> plan succeeds read-only, execute fails closed even with AutonomyMode="autonomous".
	cfgAdv := testConfig()
	cfgAdv.Autonomy.Mode = config.AutonomyModeAdvisory
	cfgAdv.Autonomy.AllowWrites = true
	svc, _, sessionsDir, ws, auditID, task, _ := setupPhase4AuditAndTask(t, cfgAdv, []string{"app.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly)
	origBytes, err := os.ReadFile(filepath.Join(ws, "app.go"))
	if err != nil {
		t.Fatalf("read app.go: %v", err)
	}

	edits := []types.FileEditOp{{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n"}}
	planResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "plan",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits:            edits,
		Reason:           "Plan read-only patch",
	})
	if err != nil {
		t.Fatalf("plan in advisory mode should succeed read-only: %v", err)
	}
	if planResp.ExecutionPlan == nil || planResp.ActiveExecution == nil || planResp.ActiveExecution.Status != types.TaskExecPlanned {
		t.Fatalf("unexpected plan response: %+v", planResp)
	}
	if _, err := os.Stat(filepath.Join(sessionsDir, "locks")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("plan must not create locks dir, stat=%v", err)
	}

	for _, reqMode := range []string{"", "advisory", "collaborative", "autonomous"} {
		_, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           planResp.Task.ID,
			ExpectedRevision: planResp.Task.Revision,
			AutonomyMode:     reqMode,
		})
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "advisory") {
			t.Fatalf("execute in advisory operator mode (req=%q) must fail closed, got %v", reqMode, err)
		}
	}
	afterAdv, _ := os.ReadFile(filepath.Join(ws, "app.go"))
	if string(afterAdv) != string(origBytes) {
		t.Fatalf("advisory mode modified workspace: got %q", afterAdv)
	}

	// Case 2: autonomous mode with AllowWrites=false -> execute fails closed, zero leases created.
	cfgNoWrite := testConfig()
	cfgNoWrite.Autonomy.Mode = config.AutonomyModeAutonomous
	cfgNoWrite.Autonomy.AllowWrites = false
	svcNW, _, sessionsDirNW, wsNW, auditIDNW, taskNW, _ := setupPhase4AuditAndTask(t, cfgNoWrite, []string{"app.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly)
	origNW, _ := os.ReadFile(filepath.Join(wsNW, "app.go"))

	if _, err := svcNW.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditIDNW,
		TaskID:           taskNW.ID,
		ExpectedRevision: taskNW.Revision,
		Edits:            edits,
		AutonomyMode:     "autonomous",
	}); err == nil || !strings.Contains(err.Error(), "allow_writes") {
		t.Fatalf("expected allow_writes=false rejection, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(sessionsDirNW, "locks")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("allow_writes=false rejection must not create locks dir, stat=%v", err)
	}
	afterNW, _ := os.ReadFile(filepath.Join(wsNW, "app.go"))
	if string(afterNW) != string(origNW) {
		t.Fatalf("allow_writes=false modified workspace: got %q", afterNW)
	}

	// Case 3: autonomous operator mode tightened via req.AutonomyMode="advisory" -> fails closed!
	cfgAuto := testConfig()
	cfgAuto.Autonomy.Mode = config.AutonomyModeAutonomous
	cfgAuto.Autonomy.AllowWrites = true
	svcAuto, _, _, wsAuto, auditIDAuto, taskAuto, _ := setupPhase4AuditAndTask(t, cfgAuto, []string{"app.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly)
	origAuto, _ := os.ReadFile(filepath.Join(wsAuto, "app.go"))
	if _, err := svcAuto.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditIDAuto,
		TaskID:           taskAuto.ID,
		ExpectedRevision: taskAuto.Revision,
		Edits:            edits,
		AutonomyMode:     "advisory",
	}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "advisory") {
		t.Fatalf("tightened advisory request must reject writes, got %v", err)
	}
	afterAuto, _ := os.ReadFile(filepath.Join(wsAuto, "app.go"))
	if string(afterAuto) != string(origAuto) {
		t.Fatalf("tightened advisory request modified workspace")
	}
}

func TestPhase4CollaborativeApprovalBindingAndMCPForgeryBlocked(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeCollaborative
	cfg.Autonomy.AllowWrites = true
	cfg.Autonomy.RequireTaskApproval = boolPtr(true)

	svc, _, _, ws, auditID, task, _ := setupPhase4AuditAndTask(t, cfg, []string{"app.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly)
	canonWS, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	edits := []types.FileEditOp{{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n"}}

	// 1. Even if caller requests AutonomyMode="autonomous", operator ceiling keeps mode "collaborative" and requires out-of-band approval.
	_, err = svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits:            edits,
		AutonomyMode:     "autonomous",
	})
	if err == nil || !strings.Contains(err.Error(), "crossverify tasks approve") {
		t.Fatalf("expected missing collaborative approval error with CLI hint, got %v", err)
	}

	// 2. MCP forgery attempts via verify_tasks(update -> VERIFIED) fail closed (F-010 / INV-4).
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Status:           types.TaskVerified,
	}); !errors.Is(err, collab.ErrCallerCannotVerifyTask) {
		t.Fatalf("expected ErrCallerCannotVerifyTask on MCP self-verify forgery, got %v", err)
	}

	// 3. Mismatched TaskRevision, AffectedFilesDigest, and tampered RecordDigest MUST be rejected.
	now := time.Now().UTC()
	if _, err := svc.ExecutionLeaseStore().SaveTaskApproval(types.TaskApprovalRecord{
		WorkspaceHash:       wsHash,
		CanonicalWorkspace:  canonWS,
		AuditID:             auditID,
		TaskID:              task.ID,
		TaskRevision:        int(task.Revision + 1), // wrong revision
		AffectedFilesDigest: session.ComputeAffectedFilesDigest(task.AffectedFiles),
		ApprovedBy:          "operator",
		Reason:              "wrong rev",
		ApprovedAt:          now,
		ExpiresAt:           now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("SaveTaskApproval(wrong rev): %v", err)
	}
	if _, err := svc.ExecutionLeaseStore().SaveTaskApproval(types.TaskApprovalRecord{
		WorkspaceHash:       wsHash,
		CanonicalWorkspace:  canonWS,
		AuditID:             auditID,
		TaskID:              task.ID,
		TaskRevision:        int(task.Revision),
		AffectedFilesDigest: session.ComputeAffectedFilesDigest([]string{"other.go"}), // wrong affected files digest
		ApprovedBy:          "operator",
		Reason:              "wrong digest",
		ApprovedAt:          now,
		ExpiresAt:           now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("SaveTaskApproval(wrong digest): %v", err)
	}

	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits:            edits,
	}); err == nil || !strings.Contains(err.Error(), "crossverify tasks approve") {
		t.Fatalf("expected approval mismatch rejection, got %v", err)
	}

	// Valid approval that gets tampered on disk -> rejected!
	tamperedRec := saveTestTaskApproval(t, svc, ws, auditID, task)
	approvalFile := filepath.Join(filepath.Dir(svc.store.SessionPath("probe")), "approvals", "task_"+tamperedRec.ApprovalID+".json")
	rawApproval, err := os.ReadFile(approvalFile)
	if err != nil {
		t.Fatalf("read approval file: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(rawApproval, &m); err != nil {
		t.Fatalf("unmarshal approval: %v", err)
	}
	m["approved_by"] = "forged_by_mcp"
	tamperedBytes, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(approvalFile, tamperedBytes, 0o600); err != nil {
		t.Fatalf("write tampered approval: %v", err)
	}
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits:            edits,
	}); err == nil {
		t.Fatal("tampered TaskApprovalRecord MUST be rejected")
	}
	_ = os.Remove(approvalFile)

	// 4. Genuine out-of-band approval matching exact task revision and affected_files_digest -> succeeds!
	validRec := saveTestTaskApproval(t, svc, ws, auditID, task)
	execResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits:            edits,
		AutonomyMode:     "autonomous", // tightened down to collaborative, still uses approval cleanly
	})
	if err != nil {
		t.Fatalf("execute with valid collaborative approval failed: %v", err)
	}
	if execResp.ActiveExecution == nil || execResp.ActiveExecution.Status != types.TaskExecPromoted ||
		execResp.ActiveExecution.ApprovalID != validRec.ApprovalID ||
		execResp.ActiveExecution.AutonomyMode != config.AutonomyModeCollaborative {
		t.Fatalf("unexpected execute response: %+v", execResp.ActiveExecution)
	}
	if execResp.Task == nil || execResp.Task.Status != types.TaskImplemented {
		t.Fatalf("expected TaskImplemented after execute, got %+v", execResp.Task)
	}
}

func TestPhase4ConsequentialPatchBoundConfirmationAndOneByteInvalidation(t *testing.T) {
	t.Parallel()
	// Unit checks for detectConsequentialOperations across all 5 categories and operator policy filtering.
	t.Run("detectConsequentialOperations_unit", func(t *testing.T) {
		allCfg := config.DefaultAutonomyConfig().RequireConfirmationFor
		rDel := detectConsequentialOperations(
			[]types.FileEditOp{{Path: "old.go", Action: "delete"}},
			[]string{"old.go"},
			[]string{"old.go"},
			allCfg,
		)
		if !slices.Contains(rDel, consequentialReasonDestructiveOps) {
			t.Fatalf("expected %s, got %v", consequentialReasonDestructiveOps, rDel)
		}

		rMig := detectConsequentialOperations(
			[]types.FileEditOp{{Path: "db/migrations/001.sql", Action: "create", Content: "CREATE TABLE t(id INT);"}},
			[]string{"db/migrations/001.sql"},
			nil,
			allCfg,
		)
		if !slices.Contains(rMig, consequentialReasonIrreversibleMigr) {
			t.Fatalf("expected %s, got %v", consequentialReasonIrreversibleMigr, rMig)
		}

		rArch4Mods := detectConsequentialOperations(
			[]types.FileEditOp{
				{Path: "mod1/a.go", Action: "modify", Content: "a"},
				{Path: "mod2/b.go", Action: "modify", Content: "b"},
				{Path: "mod3/c.go", Action: "modify", Content: "c"},
				{Path: "mod4/d.go", Action: "modify", Content: "d"},
			},
			[]string{"mod1/a.go", "mod2/b.go", "mod3/c.go", "mod4/d.go"},
			nil,
			allCfg,
		)
		if !slices.Contains(rArch4Mods, consequentialReasonMajorArchitecture) {
			t.Fatalf("expected %s for 4 modules, got %v", consequentialReasonMajorArchitecture, rArch4Mods)
		}

		rArchGoMod := detectConsequentialOperations(
			[]types.FileEditOp{{Path: "go.mod", Action: "modify", Content: "module x\n"}},
			[]string{"go.mod"},
			nil,
			allCfg,
		)
		if !slices.Contains(rArchGoMod, consequentialReasonMajorArchitecture) {
			t.Fatalf("expected %s for go.mod, got %v", consequentialReasonMajorArchitecture, rArchGoMod)
		}

		rDeploy := detectConsequentialOperations(
			[]types.FileEditOp{{Path: ".github/workflows/ci.yml", Action: "modify", Content: "name: ci\n"}},
			[]string{".github/workflows/ci.yml"},
			nil,
			allCfg,
		)
		if !slices.Contains(rDeploy, consequentialReasonExternalDeploy) {
			t.Fatalf("expected %s, got %v", consequentialReasonExternalDeploy, rDeploy)
		}

		// Scope expansion ALWAYS requires confirmation even when RequireConfirmationFor is empty!
		rScope := detectConsequentialOperations(
			[]types.FileEditOp{
				{Path: "app.go", Action: "modify", Content: "a"},
				{Path: "extra_unlisted.go", Action: "create", Content: "b"},
				{Path: "old.go", Action: "delete"},
			},
			[]string{"app.go", "extra_unlisted.go", "old.go"},
			[]string{"app.go"},
			[]string{}, // operator disabled first 4 categories
		)
		if !slices.Equal(rScope, []string{consequentialReasonScopeExpansion}) {
			t.Fatalf("expected ONLY %s when RequireConfirmationFor is empty, got %v", consequentialReasonScopeExpansion, rScope)
		}
	})

	ctx := context.Background()
	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeAutonomous
	cfg.Autonomy.AllowWrites = true

	svc, _, _, ws, auditID, task, _ := setupPhase4AuditAndTask(t, cfg, []string{"app.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly)
	if err := os.WriteFile(filepath.Join(ws, "obsolete.go"), []byte("package app\nfunc Old() {}\n"), 0o600); err != nil {
		t.Fatalf("write obsolete.go: %v", err)
	}

	editsV1 := []types.FileEditOp{
		{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n"},
		{Path: "obsolete.go", Action: "delete"},
	}

	// 1. Plan identifies both destructive_operations and scope_expansion_beyond_affected_files without writing bytes.
	planResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "plan",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits:            editsV1,
	})
	if err != nil {
		t.Fatalf("Tasks(plan): %v", err)
	}
	if !planResp.ConfirmationRequired || planResp.ExecutionPlan == nil || !planResp.ExecutionPlan.RequiresConfirmation {
		t.Fatalf("expected ConfirmationRequired=true on consequential plan, got %+v", planResp)
	}
	if !slices.Contains(planResp.ExecutionPlan.ConsequentialReasons, consequentialReasonDestructiveOps) ||
		!slices.Contains(planResp.ExecutionPlan.ConsequentialReasons, consequentialReasonScopeExpansion) {
		t.Fatalf("unexpected ConsequentialReasons: %v", planResp.ExecutionPlan.ConsequentialReasons)
	}
	if _, err := os.Stat(filepath.Join(ws, "obsolete.go")); err != nil {
		t.Fatalf("plan unexpectedly deleted obsolete.go: %v", err)
	}

	// 2a. Phase 9 F-001: Execute targeting undeclared obsolete.go MUST first fail closed at Step 5
	//     with AWAITING_APPROVAL (even without verify commands) before staging or Step 8 confirmation!
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           planResp.Task.ID,
		ExpectedRevision: planResp.Task.Revision,
	}); err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") {
		t.Fatalf("Tasks(execute undeclared obsolete.go without expanded approval) expected AWAITING_APPROVAL, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(ws, "obsolete.go")); err != nil {
		t.Fatalf("rejected execute unexpectedly modified workspace: %v", err)
	}

	// Record operator expanded-scope approval covering [app.go, obsolete.go] so Step 5 passes
	// and independent Step 8 patch-bound consequential confirmation is exercised below.
	savePhase9TaskApproval(t, svc, ws, auditID, planResp.Task, planResp.Task.TaskOriginClass, false, []string{"app.go", "obsolete.go"})

	// 2. Execute without confirmation stops at AWAITING_CONFIRMATION, releases lease, writes ZERO bytes!
	awaitResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           planResp.Task.ID,
		ExpectedRevision: planResp.Task.Revision,
	})
	if err != nil {
		t.Fatalf("Tasks(execute awaiting confirmation): %v", err)
	}
	if !awaitResp.ConfirmationRequired || awaitResp.ActiveExecution == nil || awaitResp.ActiveExecution.Status != types.TaskExecAwaitingConfirmation {
		t.Fatalf("expected AWAITING_CONFIRMATION response, got %+v", awaitResp)
	}
	if !strings.Contains(strings.Join(awaitResp.Warnings, "\n"), "crossverify tasks confirm") {
		t.Fatalf("expected CLI confirm hint in warnings, got %v", awaitResp.Warnings)
	}
	if _, err := os.Stat(filepath.Join(ws, "obsolete.go")); err != nil {
		t.Fatalf("awaiting confirmation unexpectedly modified workspace: %v", err)
	}
	_, wsHash, _ := config.WorkspaceIdentity(ws)
	if _, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash); !errors.Is(lerr, os.ErrNotExist) {
		t.Fatalf("expected lease released on AWAITING_CONFIRMATION, got err=%v", lerr)
	}

	// 3. Issue confirmation bound to exact editsV1 BaseManifestSHA256 + StagedPatchSHA256.
	ae := awaitResp.ActiveExecution
	conf := saveTestConsequentialConfirm(t, svc, ws, auditID, task.ID, int(awaitResp.Task.Revision), ae, "promote")

	// 4. 1-byte mutation in req.Edits on BOTH `execute` and `resume` MUST invalidate confirmation and write ZERO bytes!
	editsOneByte := []types.FileEditOp{
		{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v2\" } \n"}, // +1 space byte!
		{Path: "obsolete.go", Action: "delete"},
	}
	mutExecResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           awaitResp.Task.ID,
		ExpectedRevision: awaitResp.Task.Revision,
		Edits:            editsOneByte,
	})
	if err != nil {
		t.Fatalf("execute with 1-byte mutated edits returned unexpected error: %v", err)
	}
	if !mutExecResp.ConfirmationRequired || mutExecResp.ActiveExecution.Status != types.TaskExecAwaitingConfirmation {
		t.Fatalf("1-byte mutated execute MUST require fresh confirmation, got %+v", mutExecResp)
	}
	if mutExecResp.ActiveExecution.StagedPatchSHA256 == ae.StagedPatchSHA256 {
		t.Fatal("1-byte mutated edit did not alter StagedPatchSHA256")
	}

	// 1-byte mutation via `resume` MUST ALSO reject prior confirmation!
	mutResumeResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "resume",
		AuditID:          auditID,
		TaskID:           awaitResp.Task.ID,
		AttemptID:        ae.AttemptID,
		ExpectedRevision: awaitResp.Task.Revision,
		Edits:            editsOneByte,
	})
	if err != nil {
		t.Fatalf("resume with 1-byte mutated edits returned unexpected error: %v", err)
	}
	if !mutResumeResp.ConfirmationRequired || mutResumeResp.ActiveExecution.Status != types.TaskExecAwaitingConfirmation {
		t.Fatalf("1-byte mutated resume MUST require fresh confirmation, got %+v", mutResumeResp)
	}
	if _, err := os.Stat(filepath.Join(ws, "obsolete.go")); err != nil {
		t.Fatalf("1-byte mutated resume touched workspace: %v", err)
	}

	// Re-seed editsV1 into ActiveExecution (via plan or execute awaiting) OR confirm mutResumeResp.
	// Also test 1-byte live workspace mutation invalidating confirmation!
	if err := os.WriteFile(filepath.Join(ws, "obsolete.go"), []byte("package app\nfunc Old() {} \n"), 0o600); err != nil {
		t.Fatalf("1-byte live workspace edit: %v", err)
	}
	wsDriftResume, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "resume",
		AuditID:          auditID,
		TaskID:           awaitResp.Task.ID,
		AttemptID:        ae.AttemptID,
		ExpectedRevision: awaitResp.Task.Revision,
		Edits:            editsV1,
	})
	if err != nil {
		t.Fatalf("resume after 1-byte live workspace edit error: %v", err)
	}
	if !wsDriftResume.ConfirmationRequired || wsDriftResume.ActiveExecution.Status != types.TaskExecAwaitingConfirmation {
		t.Fatalf("1-byte live workspace mutation MUST invalidate prior confirmation, got %+v", wsDriftResume)
	}

	// Restore exact live obsolete.go matching editsV1 base manifest, then resume with editsV1 -> conf matches & promotes!
	if err := os.WriteFile(filepath.Join(ws, "obsolete.go"), []byte("package app\nfunc Old() {}\n"), 0o600); err != nil {
		t.Fatalf("restore obsolete.go: %v", err)
	}
	okResume, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "resume",
		AuditID:          auditID,
		TaskID:           awaitResp.Task.ID,
		AttemptID:        ae.AttemptID,
		ExpectedRevision: awaitResp.Task.Revision,
		Edits:            editsV1,
	})
	if err != nil {
		t.Fatalf("resume with valid confirmation failed: %v", err)
	}
	if okResume.ConfirmationRequired || okResume.ActiveExecution == nil ||
		okResume.ActiveExecution.Status != types.TaskExecPromoted ||
		okResume.ActiveExecution.ConfirmationID != conf.ConfirmationID {
		t.Fatalf("expected promoted attempt with ConfirmationID=%s, got %+v", conf.ConfirmationID, okResume.ActiveExecution)
	}
	if _, err := os.Stat(filepath.Join(ws, "obsolete.go")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected obsolete.go deleted after promotion, stat=%v", err)
	}
	rawApp, _ := os.ReadFile(filepath.Join(ws, "app.go"))
	if !strings.Contains(string(rawApp), "fixed_v2") {
		t.Fatalf("expected app.go promoted to fixed_v2, got %q", string(rawApp))
	}
}

func TestPhase4UniformConfinementCollaborativeAutonomousAndVerifyProof(t *testing.T) {
	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("GO_WANT_PHASE4_CONFINED_PASS", "1")
	t.Setenv("GO_WANT_PHASE4_CONFINED_FAIL", "1")
	t.Setenv("GO_WANT_PHASE4_WRAPPER", "1")
	t.Setenv("OPENAI_API_KEY", "sk-mustbestrippedfromverify1234567890")
	t.Setenv("GITHUB_TOKEN", "ghp_mustbestripped1234567890")
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", "ovr_mustbestripped1234567890")
	t.Setenv("PHASE4_EXPECT_SUBSTR", "fixed_v2")
	t.Setenv("PHASE4_EXPECT_FILE", "app.go")

	edits := []types.FileEditOp{{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n"}}
	ctx := context.Background()

	// 1. Default-deny unconfined subprocesses in BOTH collaborative and autonomous modes, and execution_safe: false rejected!
	for _, mode := range []string{config.AutonomyModeCollaborative, config.AutonomyModeAutonomous} {
		t.Run("default_deny_"+mode, func(t *testing.T) {
			cfg := testConfig()
			cfg.Autonomy.Mode = mode
			cfg.Autonomy.AllowWrites = true
			cfg.Autonomy.AllowUnconfinedTestSubprocesses = false

			phase4Cmds := map[string]types.VerifyCommand{
				"unsafe_cmd": {
					Cmd:            []string{exePath, "-test.run=^TestHelperPhase4ConfinedPass$"},
					TimeoutSeconds: 15,
					ExecutionSafe:  false,
				},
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
			svc, _, _, ws, auditID, task, _ := setupPhase4AuditAndTask(t, cfg, []string{"app.go"}, phase4Cmds, []string{"safe_pass"}, types.TaskVerifyServerCommandAndReview)
			t.Setenv("PHASE4_LIVE_WS", ws)
			if mode == config.AutonomyModeCollaborative {
				saveTestTaskApproval(t, svc, ws, auditID, task)
			}

			// (a) execution_safe: false MUST be rejected!
			_, err := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "execute",
				AuditID:          auditID,
				TaskID:           task.ID,
				ExpectedRevision: task.Revision,
				Edits:            edits,
				VerifyCommandIDs: []string{"unsafe_cmd"},
			})
			if !errors.Is(err, sandbox.ErrCommandNotExecutionSafe) {
				t.Fatalf("[%s] expected ErrCommandNotExecutionSafe, got %v", mode, err)
			}

			// (b) execution_safe: true without wrapper and AllowUnconfined=false MUST be rejected!
			_, err = svc.Tasks(ctx, transport.TasksRequest{
				Action:           "execute",
				AuditID:          auditID,
				TaskID:           task.ID,
				ExpectedRevision: task.Revision,
				Edits:            edits,
				VerifyCommandIDs: []string{"safe_pass"},
			})
			if !errors.Is(err, sandbox.ErrUnconfinedSubprocessDenied) {
				t.Fatalf("[%s] expected ErrUnconfinedSubprocessDenied, got %v", mode, err)
			}

			// Live workspace must remain 100% untouched!
			rawApp, _ := os.ReadFile(filepath.Join(ws, "app.go"))
			if strings.Contains(string(rawApp), "fixed_v2") {
				t.Fatalf("[%s] denied execution mutated live workspace", mode)
			}

			// Verify ExecutionHistory recorded TaskExecFailed attempts and lease was released.
			gotTask, gerr := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID, TaskID: task.ID})
			if gerr != nil || len(gotTask.Task.ExecutionHistory) != 2 {
				t.Fatalf("[%s] expected 2 failed execution history entries, got %+v err=%v", mode, gotTask, gerr)
			}
			_, wsHash, _ := config.WorkspaceIdentity(ws)
			if _, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash); !errors.Is(lerr, os.ErrNotExist) {
				t.Fatalf("[%s] expected lease released after failure, got err=%v", mode, lerr)
			}
		})
	}

	// 2. AllowUnconfined=true: execute runs confined in staging (with warning) + secret output redacted on failure + verify_tasks(verify) enforces exact same F-012 confinement!
	cfgUnconf := testConfig()
	cfgUnconf.Autonomy.Mode = config.AutonomyModeCollaborative
	cfgUnconf.Autonomy.AllowWrites = true
	cfgUnconf.Autonomy.AllowUnconfinedTestSubprocesses = false // start denied, toggle below

	phase4CmdsUnconf := map[string]types.VerifyCommand{
		"safe_pass": {
			Cmd:            []string{exePath, "-test.run=^TestHelperPhase4ConfinedPass$"},
			TimeoutSeconds: 15,
			ExecutionSafe:  true,
		},
		"unsafe_cmd": {
			Cmd:            []string{exePath, "-test.run=^TestHelperPhase4ConfinedPass$"},
			TimeoutSeconds: 15,
			ExecutionSafe:  false,
		},
		"safe_fail_secret": {
			Cmd:            []string{exePath, "-test.run=^TestHelperPhase4ConfinedFailSecret$"},
			TimeoutSeconds: 15,
			ExecutionSafe:  true,
		},
	}
	svc, _, _, ws, auditID, task, setReReview := setupPhase4AuditAndTask(t, cfgUnconf, []string{"app.go"}, phase4CmdsUnconf, []string{"safe_pass"}, types.TaskVerifyServerCommandAndReview)
	t.Setenv("PHASE4_LIVE_WS", ws)
	saveTestTaskApproval(t, svc, ws, auditID, task)

	// Enable AllowUnconfinedTestSubprocesses to test failing command secret redaction + passing execution.
	cfgUnconf.Autonomy.AllowUnconfinedTestSubprocesses = true
	_, failSecretErr := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits:            edits,
		VerifyCommandIDs: []string{"safe_fail_secret"},
	})
	if failSecretErr == nil {
		t.Fatal("expected safe_fail_secret command to fail")
	}
	afterFail, _ := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID, TaskID: task.ID})
	if afterFail.Task.ActiveExecution == nil || afterFail.Task.ActiveExecution.Status != types.TaskExecFailed {
		t.Fatalf("expected TaskExecFailed, got %+v", afterFail.Task.ActiveExecution)
	}
	if len(afterFail.Task.ActiveExecution.CommandResults) != 1 ||
		strings.Contains(afterFail.Task.ActiveExecution.CommandResults[0].Output, "sk-testsecret") ||
		!strings.Contains(afterFail.Task.ActiveExecution.CommandResults[0].Output, sandbox.RedactionMarker) {
		t.Fatalf("expected secret redacted in CommandResults, got %+v", afterFail.Task.ActiveExecution.CommandResults)
	}

	// Execute with safe_pass -> succeeds with unconfined warning, promotes to TaskImplemented (INV-4).
	execOK, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits:            edits,
		VerifyCommandIDs: []string{"safe_pass"},
	})
	if err != nil {
		t.Fatalf("execute with AllowUnconfined=true failed: %v", err)
	}
	if execOK.Task.Status != types.TaskImplemented {
		t.Fatalf("expected TaskImplemented, got %s", execOK.Task.Status)
	}
	if !strings.Contains(strings.Join(execOK.Warnings, "\n"), "unconfined_test_subprocess") {
		t.Fatalf("expected unconfined_test_subprocess warning on execute, got %v", execOK.Warnings)
	}

	// Run independent PASS re-review for Proof 3.
	setReReview(true)
	rrResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Independent re-review for " + task.ID,
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || rrResp.Verdict != types.VerdictPass {
		t.Fatalf("StartAudit re-review failed: resp=%+v err=%v", rrResp, err)
	}

	// Now verify_tasks(verify) on this agent-authored task MUST enforce exact same F-012 confinement!
	// (a) Disable AllowUnconfinedTestSubprocesses -> verify MUST fail with ErrUnconfinedSubprocessDenied!
	cfgUnconf.Autonomy.AllowUnconfinedTestSubprocesses = false
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: execOK.Task.Revision,
		ReReviewAuditID:  rrResp.AuditID,
	}); !errors.Is(err, sandbox.ErrUnconfinedSubprocessDenied) {
		t.Fatalf("verify_tasks(verify) on agent-authored task must reject unconfined command, got %v", err)
	}

	// (b) execution_safe: false command -> verify MUST fail with ErrCommandNotExecutionSafe!
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: execOK.Task.Revision,
		VerifyCommandIDs: []string{"unsafe_cmd"},
		ReReviewAuditID:  rrResp.AuditID,
	}); !errors.Is(err, sandbox.ErrCommandNotExecutionSafe) {
		t.Fatalf("verify_tasks(verify) on agent-authored task must reject execution_safe=false, got %v", err)
	}

	// (c) Wrapper configured (with AllowUnconfined=false): unsafe_cmd STILL rejected, safe_pass succeeds WITHOUT unconfined warning!
	cfgUnconf.Autonomy.ExecSandboxWrapper = []string{exePath, "-test.run=^TestHelperPhase4SandboxWrapper$", "--", "{staging_dir}", "{staging_tmp}"}
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: execOK.Task.Revision,
		VerifyCommandIDs: []string{"unsafe_cmd"},
		ReReviewAuditID:  rrResp.AuditID,
	}); !errors.Is(err, sandbox.ErrCommandNotExecutionSafe) {
		t.Fatalf("verify_tasks(verify) with wrapper must still reject execution_safe=false, got %v", err)
	}
	verWrapped, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: execOK.Task.Revision,
		ReReviewAuditID:  rrResp.AuditID,
	})
	if err != nil {
		t.Fatalf("verify_tasks(verify) with ExecSandboxWrapper failed: %v", err)
	}
	if verWrapped.Task == nil || verWrapped.Task.Status != types.TaskVerified {
		t.Fatalf("expected TaskVerified with wrapper, got %+v", verWrapped.Task)
	}
	if strings.Contains(strings.Join(verWrapped.Warnings, "\n"), "unconfined_test_subprocess") {
		t.Fatalf("wrapped verify should not emit unconfined warning, got %v", verWrapped.Warnings)
	}
}

func TestPhase4FullLifecyclePlanExecutePromoteVerifyAndKnowledgeGraphSync(t *testing.T) {
	ctx := context.Background()
	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeCollaborative
	cfg.Autonomy.AllowWrites = true
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true

	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("GO_WANT_PHASE4_CONFINED_PASS", "1")
	t.Setenv("PHASE4_EXPECT_SUBSTR", "fixed_v2")
	t.Setenv("PHASE4_EXPECT_FILE", "app.go")

	svc, store, _, ws, auditID, task, setReReview := setupPhase4AuditAndTask(t, cfg, []string{"app.go"}, map[string]types.VerifyCommand{
		"check_app": {
			Cmd:            []string{exePath, "-test.run=^TestHelperPhase4ConfinedPass$"},
			TimeoutSeconds: 15,
			ExecutionSafe:  true,
		},
	}, []string{"check_app"}, types.TaskVerifyServerCommandAndReview)
	t.Setenv("PHASE4_LIVE_WS", ws)

	// Seed PassBinding and HumanApproval on the core Session to verify INV-1 zero-mutation.
	seedBinding := &types.PassBinding{
		PolicyVersion:  "v2.0",
		EvidenceDigest: "ev_seed_digest",
		HeadSHA:        strings.Repeat("a", 40),
		TreeSHA:        strings.Repeat("b", 40),
		BoundAt:        time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC),
	}
	seedApproval := &persistence.HumanApproval{
		ApprovedAt:      time.Date(2026, 12, 5, 10, 5, 0, 0, time.UTC),
		Reason:          "seed human sign-off",
		ApprovedByTTY:   true,
		OriginalVerdict: types.VerdictFail,
		Binding:         seedBinding,
	}
	if _, err := store.Update(auditID, func(s *persistence.Session) error {
		s.PassBinding = seedBinding
		s.HumanApproval = seedApproval
		return nil
	}); err != nil {
		t.Fatalf("seed PassBinding/HumanApproval: %v", err)
	}

	// Sync initial Knowledge Graph BEFORE execution.
	syncBefore, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionSync,
		WorkspacePath: ws,
	}, nil)
	if err != nil || syncBefore.GraphSummary == nil {
		t.Fatalf("initial Project(sync) failed: resp=%+v err=%v", syncBefore, err)
	}
	_, wsHash, _ := config.WorkspaceIdentity(ws)
	recBefore, err := svc.KnowledgeStore().Load(wsHash)
	if err != nil || recBefore.Graph == nil {
		t.Fatalf("load initial graph: %v", err)
	}
	if _, hasRun := recBefore.Graph.Nodes["func:app.go:Run"]; !hasRun {
		t.Fatalf("expected initial graph node func:app.go:Run, got %+v", recBefore.Graph.Nodes)
	}

	// 1. Plan edits adding a new exported symbol RotateToken in app.go.
	edits := []types.FileEditOp{{
		Path:    "app.go",
		Action:  "modify",
		Content: "package app\nfunc Run() string { return \"fixed_v2\" }\nfunc RotateToken(tok string) string { return tok + \"-new\" }\n",
	}}
	planResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "plan",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits:            edits,
		Reason:           "Plan bug_v1 fix and RotateToken",
	})
	if err != nil {
		t.Fatalf("Tasks(plan): %v", err)
	}

	// 2. Out-of-band collaborative approval at post-plan revision.
	saveTestTaskApproval(t, svc, ws, auditID, *planResp.Task)

	// 3. Execute -> stages, runs confined test, promotes atomically, transitions to TaskImplemented (INV-4), refreshes Knowledge Graph!
	execResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           planResp.Task.ID,
		ExpectedRevision: planResp.Task.Revision,
	})
	if err != nil {
		t.Fatalf("Tasks(execute): %v", err)
	}
	if execResp.Task == nil || execResp.Task.Status != types.TaskImplemented {
		t.Fatalf("INV-4: expected TaskImplemented after execute (never VERIFIED), got %+v", execResp.Task)
	}
	if execResp.ActiveExecution == nil || execResp.ActiveExecution.Status != types.TaskExecPromoted ||
		len(execResp.Task.ExecutionHistory) != 1 || execResp.Task.ExecutionHistory[0].Status != types.TaskExecPromoted {
		t.Fatalf("unexpected ActiveExecution/ExecutionHistory: active=%+v hist=%+v", execResp.ActiveExecution, execResp.Task.ExecutionHistory)
	}

	// Verify Knowledge Graph was refreshed with the promoted RotateToken symbol and updated file hash!
	recAfter, err := svc.KnowledgeStore().Load(wsHash)
	if err != nil || recAfter.Graph == nil {
		t.Fatalf("load refreshed graph: %v", err)
	}
	if recAfter.Generation <= recBefore.Generation {
		t.Fatalf("expected Knowledge Graph generation bumped after promotion (%d -> %d)", recBefore.Generation, recAfter.Generation)
	}
	if _, hasRotate := recAfter.Graph.Nodes["func:app.go:RotateToken"]; !hasRotate {
		t.Fatalf("expected refreshed graph to contain func:app.go:RotateToken, nodes=%+v", recAfter.Graph.Nodes)
	}
	if recAfter.Graph.Files["app.go"].ContentSHA256 == recBefore.Graph.Files["app.go"].ContentSHA256 {
		t.Fatal("expected refreshed graph app.go ContentSHA256 to update after promotion")
	}

	// 4. INV-4: verify before independent re-review MUST fail!
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          auditID,
		TaskID:           execResp.Task.ID,
		ExpectedRevision: execResp.Task.Revision,
		ReReviewAuditID:  auditID, // original failing audit
	}); err == nil {
		t.Fatal("INV-4: verify against original failing audit MUST fail")
	}

	// 5. Run independent cross-family PASS re-review, then verify_tasks(verify) -> VERIFIED!
	setReReview(true)
	rrResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Independent re-review for " + execResp.Task.ID,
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
		TaskID:           execResp.Task.ID,
		ExpectedRevision: execResp.Task.Revision,
		ReReviewAuditID:  rrResp.AuditID,
	})
	if err != nil || verResp.Task == nil || verResp.Task.Status != types.TaskVerified {
		t.Fatalf("Tasks(verify) failed: resp=%+v err=%v", verResp, err)
	}
	if verResp.CollaborationState != types.CollabVerified {
		t.Fatalf("expected CollabVerified, got %s", verResp.CollaborationState)
	}

	// 6. INV-1: Core Session PassBinding and HumanApproval MUST remain completely untouched!
	sessAfter, err := store.Load(auditID)
	if err != nil {
		t.Fatalf("store.Load after full lifecycle: %v", err)
	}
	if !reflect.DeepEqual(sessAfter.PassBinding, seedBinding) {
		t.Fatalf("INV-1 violation: PassBinding mutated: got %+v want %+v", sessAfter.PassBinding, seedBinding)
	}
	if !reflect.DeepEqual(sessAfter.HumanApproval, seedApproval) {
		t.Fatalf("INV-1 violation: HumanApproval mutated: got %+v want %+v", sessAfter.HumanApproval, seedApproval)
	}
}

func TestPhase4SimulatedPromotionCrashQuarantineRollbackConflictAndReconcile(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Part A: Simulated crash during PROMOTING -> RecoverOnStartup quarantines -> concurrent execute blocked -> partial rollback with conflict -> reconcile: true clears quarantine.
	t.Run("crash_quarantine_conflict_and_reconcile", func(t *testing.T) {
		cfg := testConfig()
		cfg.Autonomy.Mode = config.AutonomyModeAutonomous
		cfg.Autonomy.AllowWrites = true

		svc, _, sessionsDir, ws, auditID, task, _ := setupPhase4AuditAndTask(t, cfg, []string{"app.go", "b.go", "c.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly)
		if err := os.WriteFile(filepath.Join(ws, "b.go"), []byte("package app\nfunc B() int { return 1 }\n"), 0o600); err != nil {
			t.Fatalf("write b.go: %v", err)
		}
		if err := os.WriteFile(filepath.Join(ws, "c.go"), []byte("package app\nfunc C() int { return 1 }\n"), 0o600); err != nil {
			t.Fatalf("write c.go: %v", err)
		}

		// Create a second task for dead non-promoting lease recovery verification.
		task2Resp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "create",
			AuditID:          auditID,
			Title:            "Dead non-promoting task",
			AffectedFiles:    []string{"c.go"},
			VerificationMode: types.TaskVerifyIndependentReviewOnly,
		})
		if err != nil {
			t.Fatalf("create task2: %v", err)
		}
		task2 := task2Resp.Task

		// Create isolated workspace for task2 so each workspace has its own lease file in sessionsDir/locks.
		canonWS, wsHash, err := config.WorkspaceIdentity(ws)
		if err != nil {
			t.Fatalf("WorkspaceIdentity: %v", err)
		}
		sb, err := sandbox.New(ws, nil, nil)
		if err != nil {
			t.Fatalf("sandbox.New: %v", err)
		}

		crashEdits := []types.FileEditOp{
			{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"promoted_a\" }\n"},
			{Path: "b.go", Action: "modify", Content: "package app\nfunc B() int { return 2 }\n"},
			{Path: "c.go", Action: "modify", Content: "package app\nfunc C() int { return 2 }\n"},
		}
		normEdits, targetPaths, err := sandbox.ValidateAndNormalizeFileEdits(sb, crashEdits)
		if err != nil {
			t.Fatalf("ValidateAndNormalizeFileEdits: %v", err)
		}
		_, _, _, expectedPostHashes, err := sandbox.ComputeBaseManifestAndStagedPatchSHA(sb, normEdits)
		if err != nil {
			t.Fatalf("ComputeBaseManifestAndStagedPatchSHA: %v", err)
		}
		const crashAttemptID = "exec_crash000001"
		bundlePath := filepath.Join(sessionsDir, "backups", crashAttemptID+".bundle.json")
		preHashes, bundleSHA, err := sandbox.CreateVerifiedBackupBundle(sb, targetPaths, bundlePath)
		if err != nil {
			t.Fatalf("CreateVerifiedBackupBundle: %v", err)
		}

		// Simulate dead PID 999999 owning PROMOTING lease on wsHash, and dead PID 999998 owning non-promoting lease on another wsHash.
		alive := map[int]bool{os.Getpid(): true}
		curPID := 999999
		svc.ExecutionLeaseStore().SetPIDAlive(func(pid int) bool { return alive[pid] })
		svc.ExecutionLeaseStore().SetCurrentPID(func() int { return curPID })

		crashLease, err := svc.ExecutionLeaseStore().AcquireLease(wsHash, canonWS, auditID, task.ID, crashAttemptID, 300)
		if err != nil {
			t.Fatalf("AcquireLease(crash): %v", err)
		}
		now := time.Now().UTC()
		intent := types.PromotionIntent{
			AttemptID:               crashAttemptID,
			WorkspaceHash:           wsHash,
			AuditID:                 auditID,
			TaskID:                  task.ID,
			TaskRevision:            int(task.Revision),
			Status:                  types.PromotionIntentPromoting,
			TargetFiles:             targetPaths,
			PreWriteHashes:          preHashes,
			ExpectedPostWriteHashes: expectedPostHashes,
			BackupBundlePath:        bundlePath,
			BackupBundleSHA256:      bundleSHA,
			StartedAt:               now,
			UpdatedAt:               now,
		}
		leaseWithIntent, err := svc.ExecutionLeaseStore().BeginPromotionIntent(wsHash, crashAttemptID, crashLease.OwnerToken, intent)
		if err != nil {
			t.Fatalf("BeginPromotionIntent: %v", err)
		}

		// Also simulate a dead non-promoting lease for task2 on a second workspace hash.
		wsOther := t.TempDir()
		canonOther, wsHashOther, _ := config.WorkspaceIdentity(wsOther)
		curPID = 999998
		if _, err := svc.ExecutionLeaseStore().AcquireLease(wsHashOther, canonOther, auditID, task2.ID, "exec_deadnp0001", 300); err != nil {
			t.Fatalf("AcquireLease(dead non-promoting): %v", err)
		}
		// Restore current PID to live process.
		curPID = os.Getpid()

		// Persist matching in-flight ActiveExecutions in CollabStore.
		if _, err := svc.collabStore.UpdateTx(auditID, func(st *persistence.CollabState) error {
			for i := range st.Tasks {
				if st.Tasks[i].ID == task.ID {
					st.Tasks[i].ActiveExecution = &types.TaskExecutionAttempt{
						AttemptID:       crashAttemptID,
						TaskID:          task.ID,
						TaskRevision:    int(task.Revision),
						Status:          types.TaskExecPromoting,
						TargetFiles:     targetPaths,
						Edits:           normEdits,
						PromotionIntent: types.ClonePromotionIntent(leaseWithIntent.PromotionIntent),
						StartedAt:       now,
						UpdatedAt:       now,
					}
				}
				if st.Tasks[i].ID == task2.ID {
					st.Tasks[i].ActiveExecution = &types.TaskExecutionAttempt{
						AttemptID:    "exec_deadnp0001",
						TaskID:       task2.ID,
						TaskRevision: int(task2.Revision),
						Status:       types.TaskExecStaged,
						StartedAt:    now,
						UpdatedAt:    now,
					}
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("seed crashed ActiveExecutions: %v", err)
		}

		// Simulate partial promotion on disk before crash:
		// app.go -> APPLIED (promoted_a), b.go -> user externally edited (CONFLICTED!), c.go -> UNCHANGED (still return 1).
		if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"promoted_a\" }\n"), 0o600); err != nil {
			t.Fatalf("write partial app.go: %v", err)
		}
		userEditB := "package app\nfunc B() int { return 999 /* user manual edit */ }\n"
		if err := os.WriteFile(filepath.Join(ws, "b.go"), []byte(userEditB), 0o600); err != nil {
			t.Fatalf("write user conflict b.go: %v", err)
		}

		// Run RecoverOnStartup!
		rep, err := svc.RecoverOnStartup()
		if err != nil {
			t.Fatalf("RecoverOnStartup: %v", err)
		}
		if len(rep.QuarantinedLeases) != 1 || rep.QuarantinedLeases[0].WorkspaceHash != wsHash {
			t.Fatalf("expected 1 quarantined lease on %s, got %+v", wsHash, rep.QuarantinedLeases)
		}
		if len(rep.ReleasedDeadLeases) != 1 || rep.ReleasedDeadLeases[0].WorkspaceHash != wsHashOther {
			t.Fatalf("expected 1 released dead lease on %s, got %+v", wsHashOther, rep.ReleasedDeadLeases)
		}
		if !slices.Contains(rep.UpdatedTasks, task.ID) || !slices.Contains(rep.UpdatedTasks, task2.ID) {
			t.Fatalf("expected UpdatedTasks to include %s and %s, got %v", task.ID, task2.ID, rep.UpdatedTasks)
		}

		t1AfterRec, _ := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID, TaskID: task.ID})
		if t1AfterRec.Task.ActiveExecution == nil ||
			t1AfterRec.Task.ActiveExecution.Status != types.TaskExecPromotionInterrupted ||
			t1AfterRec.Task.ActiveExecution.PromotionIntent == nil ||
			t1AfterRec.Task.ActiveExecution.PromotionIntent.Status != types.PromotionIntentInterrupted {
			t.Fatalf("expected TaskExecPromotionInterrupted + PromotionIntentInterrupted, got %+v", t1AfterRec.Task.ActiveExecution)
		}
		t2AfterRec, _ := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID, TaskID: task2.ID})
		if t2AfterRec.Task.ActiveExecution == nil || t2AfterRec.Task.ActiveExecution.Status != types.TaskExecInterrupted {
			t.Fatalf("expected TaskExecInterrupted for dead non-promoting lease, got %+v", t2AfterRec.Task.ActiveExecution)
		}

		// Concurrent execute on quarantined workspace (both crashed task and sibling task2) MUST fail closed with ErrWorkspaceLeaseQuarantined!
		if _, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: t1AfterRec.Task.Revision,
			Edits:            []types.FileEditOp{{Path: "c.go", Action: "modify", Content: "package app\nfunc C() int { return 3 }\n"}},
		}); !errors.Is(err, session.ErrWorkspaceLeaseQuarantined) {
			t.Fatalf("expected ErrWorkspaceLeaseQuarantined on quarantined workspace (task1), got %v", err)
		}
		if _, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           t2AfterRec.Task.ID,
			ExpectedRevision: t2AfterRec.Task.Revision,
			Edits:            []types.FileEditOp{{Path: "c.go", Action: "modify", Content: "package app\nfunc C() int { return 3 }\n"}},
		}); !errors.Is(err, session.ErrWorkspaceLeaseQuarantined) {
			t.Fatalf("expected ErrWorkspaceLeaseQuarantined on quarantined workspace (sibling task2), got %v", err)
		}

		// Rollback without reconcile: restores APPLIED app.go, preserves CONFLICTED b.go untouched, keeps quarantine!
		rbResp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:    "rollback",
			AuditID:   auditID,
			TaskID:    task.ID,
			AttemptID: crashAttemptID,
		})
		if err != nil {
			t.Fatalf("rollback with conflict failed: %v", err)
		}
		if rbResp.ActiveExecution == nil || rbResp.ActiveExecution.Status != types.TaskExecRollbackConflict ||
			rbResp.ActiveExecution.PromotionIntent == nil || rbResp.ActiveExecution.PromotionIntent.Status != types.PromotionIntentRollbackConflict {
			t.Fatalf("expected TaskExecRollbackConflict, got %+v", rbResp.ActiveExecution)
		}
		classByPath := map[string]string{}
		for _, e := range rbResp.RecoveryEntries {
			classByPath[e.Path] = e.Classification
		}
		if classByPath["app.go"] != "APPLIED" || classByPath["b.go"] != "CONFLICTED" || classByPath["c.go"] != "UNCHANGED" {
			t.Fatalf("unexpected recovery classifications: %+v", classByPath)
		}
		restoredApp, _ := os.ReadFile(filepath.Join(ws, "app.go"))
		if !strings.Contains(string(restoredApp), "bug_v1") {
			t.Fatalf("expected app.go restored to bug_v1, got %q", string(restoredApp))
		}
		preservedB, _ := os.ReadFile(filepath.Join(ws, "b.go"))
		if string(preservedB) != userEditB {
			t.Fatalf("CONFLICTED b.go was overwritten! got %q want %q", string(preservedB), userEditB)
		}

		// Quarantine STILL blocks new execute until reconcile=true!
		if _, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: rbResp.Task.Revision,
			Edits:            []types.FileEditOp{{Path: "c.go", Action: "modify", Content: "package app\nfunc C() int { return 3 }\n"}},
		}); !errors.Is(err, session.ErrWorkspaceLeaseQuarantined) {
			t.Fatalf("expected quarantine still active before reconcile=true, got %v", err)
		}

		// Rollback with reconcile: true clears quarantine while keeping user's CONFLICTED b.go untouched!
		recResp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:    "rollback",
			AuditID:   auditID,
			TaskID:    task.ID,
			AttemptID: crashAttemptID,
			Reconcile: true,
		})
		if err != nil {
			t.Fatalf("rollback(reconcile=true) failed: %v", err)
		}
		if _, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash); !errors.Is(lerr, os.ErrNotExist) {
			t.Fatalf("expected quarantined lease cleared after reconcile=true, got err=%v", lerr)
		}
		preservedBAfterRec, _ := os.ReadFile(filepath.Join(ws, "b.go"))
		if string(preservedBAfterRec) != userEditB {
			t.Fatalf("reconcile=true overwrote CONFLICTED b.go! got %q", string(preservedBAfterRec))
		}

		// Subsequent execute on workspace succeeds now that quarantine is cleared!
		nextExec, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: recResp.Task.Revision,
			Edits:            []types.FileEditOp{{Path: "c.go", Action: "modify", Content: "package app\nfunc C() int { return 3 }\n"}},
		})
		if err != nil || nextExec.ActiveExecution == nil || nextExec.ActiveExecution.Status != types.TaskExecPromoted {
			t.Fatalf("expected execute to succeed after reconcile, got resp=%+v err=%v", nextExec, err)
		}
	})

	// Part B: Clean rollback (no conflicts) restores created/modified/deleted files & returns task to TaskInProgress.
	t.Run("clean_rollback_restores_all_files_and_task_status", func(t *testing.T) {
		cfg := testConfig()
		cfg.Autonomy.Mode = config.AutonomyModeAutonomous
		cfg.Autonomy.AllowWrites = true
		cfg.Autonomy.RequireConfirmationFor = []string{} // allow non-confirmed delete for rollback test

		svc, _, _, ws, auditID, task, _ := setupPhase4AuditAndTask(t, cfg, []string{"app.go", "new.go", "del.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly)
		if err := os.WriteFile(filepath.Join(ws, "del.go"), []byte("package app\nfunc Del() {}\n"), 0o600); err != nil {
			t.Fatalf("write del.go: %v", err)
		}
		origApp, _ := os.ReadFile(filepath.Join(ws, "app.go"))

		edits := []types.FileEditOp{
			{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n"},
			{Path: "new.go", Action: "create", Content: "package app\nfunc New() {}\n"},
			{Path: "del.go", Action: "delete"},
		}
		execResp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: task.Revision,
			Edits:            edits,
		})
		if err != nil || execResp.Task.Status != types.TaskImplemented {
			t.Fatalf("execute failed: resp=%+v err=%v", execResp, err)
		}

		rbResp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:    "rollback",
			AuditID:   auditID,
			TaskID:    task.ID,
			AttemptID: execResp.ActiveExecution.AttemptID,
		})
		if err != nil {
			t.Fatalf("clean rollback failed: %v", err)
		}
		if rbResp.ActiveExecution == nil || rbResp.ActiveExecution.Status != types.TaskExecRolledBack ||
			rbResp.ActiveExecution.PromotionIntent == nil || rbResp.ActiveExecution.PromotionIntent.Status != types.PromotionIntentRolledBack {
			t.Fatalf("expected TaskExecRolledBack + PromotionIntentRolledBack, got %+v", rbResp.ActiveExecution)
		}
		if rbResp.Task == nil || rbResp.Task.Status != types.TaskInProgress {
			t.Fatalf("expected task returned to TaskInProgress after clean rollback, got %+v", rbResp.Task)
		}
		gotApp, _ := os.ReadFile(filepath.Join(ws, "app.go"))
		if string(gotApp) != string(origApp) {
			t.Fatalf("expected app.go restored cleanly, got %q", string(gotApp))
		}
		if _, err := os.Stat(filepath.Join(ws, "new.go")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected created new.go removed on rollback, stat=%v", err)
		}
		gotDel, err := os.ReadFile(filepath.Join(ws, "del.go"))
		if err != nil || !strings.Contains(string(gotDel), "func Del()") {
			t.Fatalf("expected deleted del.go restored on rollback, got %q err=%v", string(gotDel), err)
		}
	})
}

func TestPhase4PauseAndResumeLifecycle(t *testing.T) {
	ctx := context.Background()
	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeCollaborative
	cfg.Autonomy.AllowWrites = true
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true

	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("GO_WANT_PHASE4_CONFINED_PASS", "1")
	t.Setenv("PHASE4_EXPECT_SUBSTR", "fixed_v2")
	t.Setenv("PHASE4_EXPECT_FILE", "app.go")

	svc, _, _, ws, auditID, task, _ := setupPhase4AuditAndTask(t, cfg, []string{"app.go"}, map[string]types.VerifyCommand{
		"check_app": {
			Cmd:            []string{exePath, "-test.run=^TestHelperPhase4ConfinedPass$"},
			TimeoutSeconds: 15,
			ExecutionSafe:  true,
		},
	}, []string{"check_app"}, types.TaskVerifyServerCommandAndReview)
	t.Setenv("PHASE4_LIVE_WS", ws)

	edits := []types.FileEditOp{{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n"}}
	planResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "plan",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits:            edits,
	})
	if err != nil {
		t.Fatalf("Tasks(plan): %v", err)
	}

	// 1. Pause without ExpectedRevision or wrong ExpectedRevision fails CAS!
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:  "pause",
		AuditID: auditID,
		TaskID:  task.ID,
	}); !errors.Is(err, collab.ErrTaskRevisionMismatch) {
		t.Fatalf("expected ErrTaskRevisionMismatch when ExpectedRevision=0 on pause, got %v", err)
	}
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "pause",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: planResp.Task.Revision + 10,
	}); !errors.Is(err, collab.ErrTaskRevisionMismatch) {
		t.Fatalf("expected ErrTaskRevisionMismatch when ExpectedRevision stale on pause, got %v", err)
	}

	// 2. Valid pause transitions PLANNED -> PAUSED and bumps task revision.
	pauseResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "pause",
		AuditID:          auditID,
		TaskID:           planResp.Task.ID,
		ExpectedRevision: planResp.Task.Revision,
	})
	if err != nil {
		t.Fatalf("Tasks(pause): %v", err)
	}
	if pauseResp.ActiveExecution == nil || pauseResp.ActiveExecution.Status != types.TaskExecPaused {
		t.Fatalf("expected TaskExecPaused, got %+v", pauseResp.ActiveExecution)
	}
	if pauseResp.Task.Revision != planResp.Task.Revision+1 {
		t.Fatalf("expected task revision bumped on pause (%d -> %d)", planResp.Task.Revision, pauseResp.Task.Revision)
	}

	// 3. Resume with wrong AttemptID fails.
	saveTestTaskApproval(t, svc, ws, auditID, *pauseResp.Task)
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "resume",
		AuditID:          auditID,
		TaskID:           pauseResp.Task.ID,
		AttemptID:        "exec_wrong999999",
		ExpectedRevision: pauseResp.Task.Revision,
	}); err == nil {
		t.Fatal("expected resume with wrong AttemptID to fail")
	}

	// 4. Valid resume revalidates approval, runs confined tests in staging, promotes atomically!
	resResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "resume",
		AuditID:          auditID,
		TaskID:           pauseResp.Task.ID,
		AttemptID:        pauseResp.ActiveExecution.AttemptID,
		ExpectedRevision: pauseResp.Task.Revision,
	})
	if err != nil {
		t.Fatalf("Tasks(resume): %v", err)
	}
	if resResp.ActiveExecution == nil || resResp.ActiveExecution.Status != types.TaskExecPromoted ||
		resResp.ActiveExecution.AttemptID != pauseResp.ActiveExecution.AttemptID {
		t.Fatalf("expected resumed attempt %s PROMOTED, got %+v", pauseResp.ActiveExecution.AttemptID, resResp.ActiveExecution)
	}
	if resResp.Task.Status != types.TaskImplemented {
		t.Fatalf("expected TaskImplemented after resume, got %s", resResp.Task.Status)
	}

	// 5. Pause MUST refuse when ActiveExecution is PROMOTING.
	if _, err := svc.collabStore.UpdateTx(auditID, func(st *persistence.CollabState) error {
		for i := range st.Tasks {
			if st.Tasks[i].ID == task.ID {
				st.Tasks[i].ActiveExecution.Status = types.TaskExecPromoting
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed PROMOTING status: %v", err)
	}
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "pause",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: resResp.Task.Revision,
	}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "promot") {
		t.Fatalf("expected pause refusal during PROMOTING, got %v", err)
	}
}

func TestPhase4VerifyTaskWithoutExecutionHistoryRequiresStrictConfinement(t *testing.T) {
	ctx := context.Background()
	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("GO_WANT_PHASE4_CONFINED_PASS", "1")
	t.Setenv("PHASE4_EXPECT_SUBSTR", "fixed_v2")
	t.Setenv("PHASE4_EXPECT_FILE", "app.go")

	cfg := testConfig()
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = false
	cfg.Autonomy.ExecSandboxWrapper = nil

	cmds := map[string]types.VerifyCommand{
		"unsafe_cmd": {
			Cmd:            []string{exePath, "-test.run=^TestHelperPhase4ConfinedPass$"},
			TimeoutSeconds: 15,
			ExecutionSafe:  false,
		},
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

	if task.ActiveExecution != nil || len(task.ExecutionHistory) != 0 {
		t.Fatalf("expected no execution history on created task, got %+v", task)
	}

	// Manually edit app.go and transition IMPLEMENTED (still ZERO ActiveExecution / ExecutionHistory!).
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"fixed_v2\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	implResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Status:           types.TaskImplemented,
	})
	if err != nil {
		t.Fatalf("Tasks(update IMPLEMENTED): %v", err)
	}

	setReReview(true)
	rrResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Re-review fixed_v2 for " + task.ID,
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || rrResp.Verdict != types.VerdictPass {
		t.Fatalf("StartAudit(re-review): resp=%+v err=%v", rrResp, err)
	}

	// (a) No-history task MUST fail closed with ErrCommandNotExecutionSafe when ExecutionSafe=false.
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: implResp.Task.Revision,
		VerifyCommandIDs: []string{"unsafe_cmd"},
		ReReviewAuditID:  rrResp.AuditID,
	}); !errors.Is(err, sandbox.ErrCommandNotExecutionSafe) {
		t.Fatalf("no-history task verify must fail closed with ErrCommandNotExecutionSafe, got %v", err)
	}

	// (b) No-history task MUST fail closed with ErrUnconfinedSubprocessDenied when ExecutionSafe=true
	//     and both ExecSandboxWrapper and AllowUnconfinedTestSubprocesses are disabled.
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: implResp.Task.Revision,
		ReReviewAuditID:  rrResp.AuditID,
	}); !errors.Is(err, sandbox.ErrUnconfinedSubprocessDenied) {
		t.Fatalf("no-history task verify must fail closed with ErrUnconfinedSubprocessDenied, got %v", err)
	}

	// (c) With AllowUnconfinedTestSubprocesses=true and safe_pass (ExecutionSafe=true), verify passes!
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
	verResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: implResp.Task.Revision,
		ReReviewAuditID:  rrResp.AuditID,
	})
	if err != nil || verResp.Task == nil || verResp.Task.Status != types.TaskVerified {
		t.Fatalf("no-history task verify with AllowUnconfinedTestSubprocesses=true failed: resp=%+v err=%v", verResp, err)
	}
}

func TestPhase4ConcurrentSamePIDSameAttemptLeaseFailsClosed(t *testing.T) {
	ctx := context.Background()
	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	barrierDir := t.TempDir()
	startedFile := filepath.Join(barrierDir, "started")
	releaseFile := filepath.Join(barrierDir, "release")
	t.Setenv("GO_WANT_PHASE4_CONFINED_PASS", "1")
	t.Setenv("PHASE4_EXPECT_SUBSTR", "fixed_v2")
	t.Setenv("PHASE4_EXPECT_FILE", "app.go")
	t.Setenv("PHASE4_BARRIER_STARTED", startedFile)
	t.Setenv("PHASE4_BARRIER_RELEASE", releaseFile)

	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeAutonomous
	cfg.Autonomy.AllowWrites = true
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true

	svc, _, _, ws, auditID, task, _ := setupPhase4AuditAndTask(
		t, cfg, []string{"app.go"}, map[string]types.VerifyCommand{
			"slow_safe": {
				Cmd:            []string{exePath, "-test.run=^TestHelperPhase4ConfinedPass$"},
				TimeoutSeconds: 20,
				ExecutionSafe:  true,
			},
		}, []string{"slow_safe"}, types.TaskVerifyServerCommandAndReview,
	)
	t.Setenv("PHASE4_LIVE_WS", ws)

	edits := []types.FileEditOp{{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n"}}
	planResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "plan",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits:            edits,
		VerifyCommandIDs: []string{"slow_safe"},
	})
	if err != nil || planResp.ExecutionPlan == nil {
		t.Fatalf("Tasks(plan): resp=%+v err=%v", planResp, err)
	}
	plannedAttemptID := planResp.ExecutionPlan.AttemptID
	plannedRev := planResp.Task.Revision

	// Goroutine 1 starts execute for plannedAttemptID and blocks inside confined command execution while holding the lease.
	type execResult struct {
		resp *transport.TasksResponse
		err  error
	}
	res1Ch := make(chan execResult, 1)
	go func() {
		r, e := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           task.ID,
			AttemptID:        plannedAttemptID,
			ExpectedRevision: plannedRev,
		})
		res1Ch <- execResult{resp: r, err: e}
	}()

	// Wait until goroutine 1 has acquired the lease and started executing the confined test command.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, serr := os.Stat(startedFile); serr == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if _, serr := os.Stat(startedFile); serr != nil {
		_ = os.WriteFile(releaseFile, []byte("go"), 0o600)
		t.Fatalf("first execute never reached barrier: %v", serr)
	}

	// Goroutine 2 concurrently launches execute in the SAME process (same PID!) for the SAME plannedAttemptID.
	// It MUST fail closed without clobbering staging/backup/lease!
	_, err2 := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		AttemptID:        plannedAttemptID,
		ExpectedRevision: plannedRev,
	})
	if !errors.Is(err2, session.ErrWorkspaceLeaseBusy) {
		_ = os.WriteFile(releaseFile, []byte("go"), 0o600)
		t.Fatalf("expected second concurrent same-PID same-AttemptID execute to fail with ErrWorkspaceLeaseBusy, got %v", err2)
	}

	// Release first execute and confirm it promotes cleanly and releases lease.
	if err := os.WriteFile(releaseFile, []byte("go"), 0o600); err != nil {
		t.Fatalf("write release file: %v", err)
	}
	res1 := <-res1Ch
	if res1.err != nil || res1.resp == nil || res1.resp.Task == nil || res1.resp.Task.Status != types.TaskImplemented {
		t.Fatalf("first execute failed: resp=%+v err=%v", res1.resp, res1.err)
	}
	_, wsHash, _ := config.WorkspaceIdentity(ws)
	if _, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash); !errors.Is(lerr, os.ErrNotExist) {
		t.Fatalf("expected lease released cleanly after first execute completed, got err=%v", lerr)
	}
}

func TestPhase4RollbackClaimRecoveryLeaseGuards(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("rollback_refuses_live_writer_and_other_attempt_quarantine_and_preserves_on_failures", func(t *testing.T) {
		cfg := testConfig()
		cfg.Autonomy.Mode = config.AutonomyModeAutonomous
		cfg.Autonomy.AllowWrites = true

		svc, _, sessionsDir, ws, auditID, task, _ := setupPhase4AuditAndTask(
			t, cfg, []string{"app.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly,
		)
		canonWS, wsHash, err := config.WorkspaceIdentity(ws)
		if err != nil {
			t.Fatalf("WorkspaceIdentity: %v", err)
		}
		sb, err := sandbox.New(ws, nil, nil)
		if err != nil {
			t.Fatalf("sandbox.New: %v", err)
		}

		// Execute cleanly first so task has a real PromotionIntent + backup bundle.
		execResp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: task.Revision,
			Edits: []types.FileEditOp{
				{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n"},
			},
		})
		if err != nil || execResp.ActiveExecution == nil {
			t.Fatalf("Tasks(execute): resp=%+v err=%v", execResp, err)
		}
		targetAttID := execResp.ActiveExecution.AttemptID

		// 1. Live writer holding workspace lease -> rollback MUST refuse BEFORE touching app.go!
		liveLease, err := svc.ExecutionLeaseStore().AcquireLease(wsHash, canonWS, auditID, task.ID, "exec_other_live_01", 300)
		if err != nil {
			t.Fatalf("AcquireLease(live): %v", err)
		}
		if _, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:    "rollback",
			AuditID:   auditID,
			TaskID:    task.ID,
			AttemptID: targetAttID,
		}); !errors.Is(err, session.ErrWorkspaceLeaseBusy) {
			t.Fatalf("expected rollback to fail closed with ErrWorkspaceLeaseBusy against live writer, got %v", err)
		}
		curApp, _ := os.ReadFile(filepath.Join(ws, "app.go"))
		if !strings.Contains(string(curApp), "fixed_v2") {
			t.Fatalf("rollback modified app.go despite live writer! got %q", string(curApp))
		}
		if err := svc.ExecutionLeaseStore().ReleaseLease(wsHash, "exec_other_live_01", liveLease.OwnerToken); err != nil {
			t.Fatalf("ReleaseLease(live): %v", err)
		}

		// 2. Quarantined lease owned by a DIFFERENT attempt -> rollback MUST refuse clearing it without touching app.go!
		otherLease, err := svc.ExecutionLeaseStore().AcquireLease(wsHash, canonWS, auditID, task.ID, "exec_other_quar_02", 300)
		if err != nil {
			t.Fatalf("AcquireLease(otherQuar): %v", err)
		}
		if _, err := svc.ExecutionLeaseStore().QuarantineLease(wsHash, "exec_other_quar_02", otherLease.OwnerToken, "other attempt quarantine", types.PromotionIntentInterrupted); err != nil {
			t.Fatalf("QuarantineLease(otherQuar): %v", err)
		}
		if _, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:    "rollback",
			AuditID:   auditID,
			TaskID:    task.ID,
			AttemptID: targetAttID,
		}); !errors.Is(err, session.ErrWorkspaceLeaseMismatch) {
			t.Fatalf("expected rollback to fail closed with ErrWorkspaceLeaseMismatch against other attempt quarantine, got %v", err)
		}
		curApp2, _ := os.ReadFile(filepath.Join(ws, "app.go"))
		if !strings.Contains(string(curApp2), "fixed_v2") {
			t.Fatalf("rollback modified app.go despite other attempt quarantine! got %q", string(curApp2))
		}
		recTok, _, err := svc.ExecutionLeaseStore().ClaimRecoveryLease(wsHash, auditID, task.ID, "exec_other_quar_02", os.Getpid())
		if err != nil {
			t.Fatalf("ClaimRecoveryLease(cleanup): %v", err)
		}
		if err := svc.ExecutionLeaseStore().CompleteRecoveryLease(wsHash, auditID, task.ID, "exec_other_quar_02", recTok, true, ""); err != nil {
			t.Fatalf("CompleteRecoveryLease(cleanup): %v", err)
		}

		// Seed quarantine specifically for targetAttID (as if interrupted) to test failure preservation.
		normEdits, targetPaths, _ := sandbox.ValidateAndNormalizeFileEdits(sb, []types.FileEditOp{{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n"}})
		_ = normEdits
		_ = targetPaths
		bundlePath := filepath.Join(sessionsDir, "backups", targetAttID+".bundle.json")

		// 3. CollabStore save failure -> rollback MUST preserve quarantine on disk!
		qLease, err := svc.ExecutionLeaseStore().AcquireLease(wsHash, canonWS, auditID, task.ID, targetAttID, 300)
		if err != nil {
			t.Fatalf("AcquireLease(targetQuar): %v", err)
		}
		if _, err := svc.ExecutionLeaseStore().QuarantineLease(wsHash, targetAttID, qLease.OwnerToken, "pending target rollback", types.PromotionIntentInterrupted); err != nil {
			t.Fatalf("QuarantineLease(targetQuar): %v", err)
		}
		injectedSaveErr := errors.New("simulated collab save failure")
		svc.tasks.setOnBeforeRollbackSaveFn(func(aID, tID, attID string) error {
			return injectedSaveErr
		})
		if _, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:    "rollback",
			AuditID:   auditID,
			TaskID:    task.ID,
			AttemptID: targetAttID,
		}); !errors.Is(err, injectedSaveErr) {
			svc.tasks.setOnBeforeRollbackSaveFn(nil)
			t.Fatalf("expected injected CollabStore save error, got %v", err)
		}
		svc.tasks.setOnBeforeRollbackSaveFn(nil)
		afterSaveFailLease, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash)
		if lerr != nil || afterSaveFailLease.Status != types.WorkspaceLeaseQuarantined || afterSaveFailLease.RecoveryToken != "" {
			t.Fatalf("expected quarantine preserved and recovery claim cleared after CollabStore save failure, got err=%v lease=%+v", lerr, afterSaveFailLease)
		}

		// Restore app.go to fixed_v2 so backup restore test starts from modified state, then remove backup bundle to simulate restore failure.
		if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"fixed_v2\" }\n"), 0o600); err != nil {
			t.Fatalf("restore fixed_v2: %v", err)
		}
		bundleBytes, err := os.ReadFile(bundlePath)
		if err != nil {
			t.Fatalf("read backup bundle: %v", err)
		}
		if err := os.Remove(bundlePath); err != nil {
			t.Fatalf("remove backup bundle: %v", err)
		}
		if _, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:    "rollback",
			AuditID:   auditID,
			TaskID:    task.ID,
			AttemptID: targetAttID,
		}); err == nil {
			t.Fatal("expected rollback to fail when backup bundle missing")
		}
		afterRestoreFailLease, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash)
		if lerr != nil || afterRestoreFailLease.Status != types.WorkspaceLeaseQuarantined || afterRestoreFailLease.RecoveryToken != "" {
			t.Fatalf("expected quarantine preserved and recovery claim cleared after restore failure, got err=%v lease=%+v", lerr, afterRestoreFailLease)
		}

		// Restore backup bundle and verify clean rollback finally clears quarantine!
		if err := os.WriteFile(bundlePath, bundleBytes, 0o600); err != nil {
			t.Fatalf("restore backup bundle: %v", err)
		}
		cleanRB, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:    "rollback",
			AuditID:   auditID,
			TaskID:    task.ID,
			AttemptID: targetAttID,
		})
		if err != nil || cleanRB.ActiveExecution == nil || cleanRB.ActiveExecution.Status != types.TaskExecRolledBack {
			t.Fatalf("expected clean rollback to succeed after restoring bundle, got resp=%+v err=%v", cleanRB, err)
		}
		if _, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash); !errors.Is(lerr, os.ErrNotExist) {
			t.Fatalf("expected quarantine cleared after clean rollback, got err=%v", lerr)
		}
	})
}

func TestPhase4RecoverOnStartupPromotionCrashSides(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Side A: crash BEFORE TaskImplemented save -> stays quarantined & PROMOTION_INTERRUPTED!
	t.Run("crash_before_implemented_save_keeps_quarantine_and_marks_interrupted", func(t *testing.T) {
		cfg := testConfig()
		cfg.Autonomy.Mode = config.AutonomyModeAutonomous
		cfg.Autonomy.AllowWrites = true
		svc, _, sessionsDir, ws, auditID, task, _ := setupPhase4AuditAndTask(
			t, cfg, []string{"app.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly,
		)
		canonWS, wsHash, _ := config.WorkspaceIdentity(ws)
		sb, _ := sandbox.New(ws, nil, nil)
		const attID = "exec_crash_before_save"
		bundlePath := filepath.Join(sessionsDir, "backups", attID+".bundle.json")
		preHashes, bundleSHA, err := sandbox.CreateVerifiedBackupBundle(sb, []string{"app.go"}, bundlePath)
		if err != nil {
			t.Fatalf("CreateVerifiedBackupBundle: %v", err)
		}

		alive := map[int]bool{os.Getpid(): true}
		curPID := 888881
		svc.ExecutionLeaseStore().SetPIDAlive(func(pid int) bool { return alive[pid] })
		svc.ExecutionLeaseStore().SetCurrentPID(func() int { return curPID })

		l, err := svc.ExecutionLeaseStore().AcquireLease(wsHash, canonWS, auditID, task.ID, attID, 300)
		if err != nil {
			t.Fatalf("AcquireLease: %v", err)
		}
		now := time.Now().UTC()
		if _, err := svc.ExecutionLeaseStore().BeginPromotionIntent(wsHash, attID, l.OwnerToken, types.PromotionIntent{
			AttemptID:          attID,
			WorkspaceHash:      wsHash,
			AuditID:            auditID,
			TaskID:             task.ID,
			TaskRevision:       int(task.Revision),
			Status:             types.PromotionIntentPromoting,
			TargetFiles:        []string{"app.go"},
			PreWriteHashes:     preHashes,
			BackupBundlePath:   bundlePath,
			BackupBundleSHA256: bundleSHA,
			StartedAt:          now,
			UpdatedAt:          now,
		}); err != nil {
			t.Fatalf("BeginPromotionIntent: %v", err)
		}
		curPID = os.Getpid()

		rep, err := svc.RecoverOnStartup()
		if err != nil {
			t.Fatalf("RecoverOnStartup: %v", err)
		}
		if len(rep.QuarantinedLeases) != 1 || rep.QuarantinedLeases[0].WorkspaceHash != wsHash {
			t.Fatalf("expected 1 quarantined lease, got %+v", rep.QuarantinedLeases)
		}
		afterLease, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash)
		if lerr != nil || afterLease.Status != types.WorkspaceLeaseQuarantined {
			t.Fatalf("expected quarantined lease preserved on disk, got err=%v lease=%+v", lerr, afterLease)
		}
		gotTask, _ := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID, TaskID: task.ID})
		if gotTask.Task.Status == types.TaskImplemented || gotTask.Task.ActiveExecution == nil ||
			gotTask.Task.ActiveExecution.Status != types.TaskExecPromotionInterrupted {
			t.Fatalf("expected non-IMPLEMENTED task with PROMOTION_INTERRUPTED attempt, got %+v", gotTask.Task)
		}
	})

	// Side B: crash AFTER durable TaskImplemented save BEFORE CommitPromotionIntent -> RecoverOnStartup cleanly finalizes/clears stale lease!
	t.Run("crash_after_implemented_save_before_commit_clears_stale_lease_cleanly", func(t *testing.T) {
		cfg := testConfig()
		cfg.Autonomy.Mode = config.AutonomyModeAutonomous
		cfg.Autonomy.AllowWrites = true
		svc, _, _, ws, auditID, task, _ := setupPhase4AuditAndTask(
			t, cfg, []string{"app.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly,
		)
		_, wsHash, _ := config.WorkspaceIdentity(ws)

		crashBeforeCommit := errors.New("simulated process crash right after durable TaskImplemented save")
		svc.tasks.setOnBeforeCommitPromotionFn(func(aID, tID, attID string) error {
			return crashBeforeCommit
		})
		if _, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: task.Revision,
			Edits: []types.FileEditOp{
				{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n"},
			},
		}); !errors.Is(err, crashBeforeCommit) {
			svc.tasks.setOnBeforeCommitPromotionFn(nil)
			t.Fatalf("expected crashBeforeCommit error, got %v", err)
		}
		svc.tasks.setOnBeforeCommitPromotionFn(nil)

		// Verify TaskImplemented IS already durably saved while PROMOTING lease still remains on disk.
		postCrashTask, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID, TaskID: task.ID})
		if err != nil || postCrashTask.Task.Status != types.TaskImplemented ||
			postCrashTask.Task.ActiveExecution == nil || postCrashTask.Task.ActiveExecution.Status != types.TaskExecPromoted {
			t.Fatalf("expected durable TaskImplemented + TaskExecPromoted before CommitPromotionIntent, got %+v err=%v", postCrashTask, err)
		}
		leaseBeforeRec, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash)
		if lerr != nil || leaseBeforeRec.PromotionIntent == nil || leaseBeforeRec.PromotionIntent.Status != types.PromotionIntentPromoting {
			t.Fatalf("expected stale PROMOTING lease still on disk before recovery, got err=%v lease=%+v", lerr, leaseBeforeRec)
		}

		// Simulate process restart (old OwnerPID is dead).
		svc.ExecutionLeaseStore().SetPIDAlive(func(pid int) bool { return false })
		rep, err := svc.RecoverOnStartup()
		svc.ExecutionLeaseStore().SetPIDAlive(nil)
		if err != nil {
			t.Fatalf("RecoverOnStartup: %v", err)
		}
		if len(rep.QuarantinedLeases) != 0 {
			t.Fatalf("expected 0 remaining QuarantinedLeases after cleaning stale post-IMPLEMENTED lease, got %+v", rep.QuarantinedLeases)
		}
		if _, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash); !errors.Is(lerr, os.ErrNotExist) {
			t.Fatalf("expected stale workspace lease removed cleanly, got err=%v", lerr)
		}

		// Task remains cleanly IMPLEMENTED + PROMOTED (NOT marked PROMOTION_INTERRUPTED).
		afterRecTask, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID, TaskID: task.ID})
		if err != nil || afterRecTask.Task.Status != types.TaskImplemented ||
			afterRecTask.Task.ActiveExecution == nil || afterRecTask.Task.ActiveExecution.Status != types.TaskExecPromoted {
			t.Fatalf("expected TaskImplemented + TaskExecPromoted preserved after startup recovery, got %+v err=%v", afterRecTask, err)
		}
	})
}

func TestPhase4EmptyAffectedFilesTriggersScopeExpansionConfirmation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	// Phase 8: intentionally empty declaredAffectedFiles must NOT trigger false
	// scope_expansion_beyond_affected_files for routine in-workspace edits,
	// while outside-workspace paths and edits outside non-empty declaredAffectedFiles still do.
	r := detectConsequentialOperations(
		[]types.FileEditOp{{Path: "app.go", Action: "modify", Content: "package app\n"}},
		[]string{"app.go"},
		nil,
		[]string{},
	)
	if slices.Contains(r, consequentialReasonScopeExpansion) {
		t.Fatalf("did not expect %s for routine in-workspace edit when declaredAffectedFiles is empty, got %v", consequentialReasonScopeExpansion, r)
	}
	rOut := detectConsequentialOperations(
		[]types.FileEditOp{{Path: "../outside.go", Action: "modify", Content: "package app\n"}},
		[]string{"../outside.go"},
		nil,
		[]string{},
	)
	if !slices.Contains(rOut, consequentialReasonScopeExpansion) {
		t.Fatalf("expected %s for outside-workspace edit even when declaredAffectedFiles is empty, got %v", consequentialReasonScopeExpansion, rOut)
	}

	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeAutonomous
	cfg.Autonomy.AllowWrites = true
	cfg.Autonomy.RequireConfirmationFor = []string{} // scope expansion must STILL trigger for undeclared files even when list is empty!

	// Case 1: Empty task.AffectedFiles executes routine in-workspace edit without false confirmation.
	svcEmpty, _, _, wsEmpty, auditEmpty, taskEmpty, _ := setupPhase4AuditAndTask(
		t, cfg, nil, nil, nil, types.TaskVerifyIndependentReviewOnly,
	)
	emptyResp, err := svcEmpty.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditEmpty,
		TaskID:           taskEmpty.ID,
		ExpectedRevision: taskEmpty.Revision,
		Edits: []types.FileEditOp{
			{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n"},
		},
	})
	if err != nil {
		t.Fatalf("Tasks(execute empty AffectedFiles): %v", err)
	}
	if emptyResp.ConfirmationRequired || emptyResp.ActiveExecution == nil ||
		emptyResp.ActiveExecution.Status != types.TaskExecPromoted {
		t.Fatalf("expected routine edit with empty task.AffectedFiles to promote without false scope expansion confirmation, got %+v", emptyResp)
	}
	updatedApp, _ := os.ReadFile(filepath.Join(wsEmpty, "app.go"))
	if !strings.Contains(string(updatedApp), "fixed_v2") {
		t.Fatalf("expected workspace edit promoted for empty task.AffectedFiles, got %q", string(updatedApp))
	}

	// Case 2: Non-empty task.AffectedFiles strictly gates undeclared file edits.
	svc, _, _, ws, auditID, task, _ := setupPhase4AuditAndTask(
		t, cfg, []string{"declared_only.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly,
	)
	undeclaredEdits := []types.FileEditOp{
		{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n"},
	}

	// First: without expanded-scope operator approval, executing undeclared app.go MUST fail closed
	// at Step 5 with AWAITING_APPROVAL and write ZERO bytes!
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits:            undeclaredEdits,
	}); err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") {
		t.Fatalf("Tasks(execute undeclared file without expanded approval) expected AWAITING_APPROVAL, got %v", err)
	}
	origAppBeforeApproval, _ := os.ReadFile(filepath.Join(ws, "app.go"))
	if !strings.Contains(string(origAppBeforeApproval), "bug_v1") {
		t.Fatalf("execute modified workspace despite AWAITING_APPROVAL! got %q", string(origAppBeforeApproval))
	}

	// After recording operator expanded-scope approval covering app.go, Step 5 passes and
	// execute MUST STILL stop at independent Step 8 AWAITING_CONFIRMATION with zero bytes written!
	savePhase9TaskApproval(t, svc, ws, auditID, &task, task.TaskOriginClass, false, []string{"app.go"})

	execResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits:            undeclaredEdits,
	})
	if err != nil {
		t.Fatalf("Tasks(execute undeclared file): %v", err)
	}
	if !execResp.ConfirmationRequired || execResp.ActiveExecution == nil ||
		execResp.ActiveExecution.Status != types.TaskExecAwaitingConfirmation ||
		!slices.Contains(execResp.ActiveExecution.ConsequentialReasons, consequentialReasonScopeExpansion) {
		t.Fatalf("expected AWAITING_CONFIRMATION with %s when editing undeclared file, got %+v", consequentialReasonScopeExpansion, execResp)
	}
	origApp, _ := os.ReadFile(filepath.Join(ws, "app.go"))
	if !strings.Contains(string(origApp), "bug_v1") {
		t.Fatalf("execute modified workspace without confirmation! got %q", string(origApp))
	}
}

func TestPhase4RecoverOnStartupPreservesQuarantineAfterRollbackSaveFailure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	runCase := func(t *testing.T, seedInterruptedIntent bool) {
		t.Helper()
		cfg := testConfig()
		cfg.Autonomy.Mode = config.AutonomyModeAutonomous
		cfg.Autonomy.AllowWrites = true

		svc, _, _, ws, auditID, task, _ := setupPhase4AuditAndTask(
			t, cfg, []string{"app.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly,
		)
		canonWS, wsHash, err := config.WorkspaceIdentity(ws)
		if err != nil {
			t.Fatalf("WorkspaceIdentity: %v", err)
		}

		// 1. Durable promotion -> TaskImplemented + TaskExecPromoted.
		execResp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: task.Revision,
			Edits: []types.FileEditOp{
				{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n"},
			},
		})
		if err != nil || execResp.Task == nil || execResp.Task.Status != types.TaskImplemented {
			t.Fatalf("Tasks(execute): resp=%+v err=%v", execResp, err)
		}
		targetAttID := execResp.ActiveExecution.AttemptID

		if seedInterruptedIntent {
			// Also test when a stale PromotionIntentInterrupted lease existed before rollback began.
			ql, aerr := svc.ExecutionLeaseStore().AcquireLease(wsHash, canonWS, auditID, task.ID, targetAttID, 300)
			if aerr != nil {
				t.Fatalf("AcquireLease(seed): %v", aerr)
			}
			if _, qerr := svc.ExecutionLeaseStore().QuarantineLease(wsHash, targetAttID, ql.OwnerToken, "interrupted intent before rollback", types.PromotionIntentInterrupted); qerr != nil {
				t.Fatalf("QuarantineLease(seed): %v", qerr)
			}
		}

		// 2. Rollback restores disk files, then CollabStore save fails!
		injectedSaveErr := errors.New("simulated collab save failure after disk rollback")
		svc.tasks.setOnBeforeRollbackSaveFn(func(aID, tID, attID string) error {
			return injectedSaveErr
		})
		if _, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:    "rollback",
			AuditID:   auditID,
			TaskID:    task.ID,
			AttemptID: targetAttID,
		}); !errors.Is(err, injectedSaveErr) {
			svc.tasks.setOnBeforeRollbackSaveFn(nil)
			t.Fatalf("expected injected CollabStore save error, got %v", err)
		}
		svc.tasks.setOnBeforeRollbackSaveFn(nil)

		// Disk files were reverted to bug_v1, while task in CollabStore is still TaskImplemented!
		diskAfterSaveFail, _ := os.ReadFile(filepath.Join(ws, "app.go"))
		if !strings.Contains(string(diskAfterSaveFail), "bug_v1") {
			t.Fatalf("expected disk reverted to bug_v1 before save failure, got %q", string(diskAfterSaveFail))
		}
		leaseAfterSaveFail, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash)
		if lerr != nil || leaseAfterSaveFail.Status != types.WorkspaceLeaseQuarantined || !leaseAfterSaveFail.RollbackStarted {
			t.Fatalf("expected QUARANTINED lease with RollbackStarted=true, got err=%v lease=%+v", lerr, leaseAfterSaveFail)
		}

		// 3. RecoverOnStartup MUST preserve WorkspaceLeaseQuarantined and RollbackStarted=true!
		rep, err := svc.RecoverOnStartup()
		if err != nil {
			t.Fatalf("RecoverOnStartup: %v", err)
		}
		if len(rep.QuarantinedLeases) != 1 || !rep.QuarantinedLeases[0].RollbackStarted {
			t.Fatalf("expected 1 QuarantinedLease with RollbackStarted=true preserved, got %+v", rep.QuarantinedLeases)
		}
		leaseAfterStartup, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash)
		if lerr != nil || leaseAfterStartup.Status != types.WorkspaceLeaseQuarantined || !leaseAfterStartup.RollbackStarted {
			t.Fatalf("expected quarantine STILL preserved on disk after RecoverOnStartup, got err=%v lease=%+v", lerr, leaseAfterStartup)
		}

		// 4. Subsequent execute MUST be refused with ErrWorkspaceLeaseQuarantined until rollback succeeds durably!
		curTask, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID, TaskID: task.ID})
		if err != nil {
			t.Fatalf("Tasks(get): %v", err)
		}
		if _, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: curTask.Task.Revision,
			Edits: []types.FileEditOp{
				{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v3\" }\n"},
			},
		}); !errors.Is(err, session.ErrWorkspaceLeaseQuarantined) {
			t.Fatalf("expected subsequent execute refused with ErrWorkspaceLeaseQuarantined, got %v", err)
		}

		// 5. Completing rollback cleanly removes quarantine and returns task to TaskInProgress.
		rbDone, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "rollback",
			AuditID:          auditID,
			TaskID:           task.ID,
			AttemptID:        targetAttID,
			ExpectedRevision: curTask.Task.Revision,
		})
		if err != nil || rbDone.Task.Status != types.TaskInProgress {
			t.Fatalf("expected clean rollback after recovery, got resp=%+v err=%v", rbDone, err)
		}
		if _, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash); !errors.Is(lerr, os.ErrNotExist) {
			t.Fatalf("expected quarantine cleared after durable rollback, got err=%v", lerr)
		}
	}

	t.Run("fresh_rollback_save_failure", func(t *testing.T) {
		runCase(t, false)
	})
	t.Run("interrupted_intent_rollback_save_failure", func(t *testing.T) {
		runCase(t, true)
	})
}

func TestPhase4LeaseExclusivePastTTLWithClockAndHeartbeat(t *testing.T) {
	ctx := context.Background()
	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	t.Run("injected_clock_past_ttl_keeps_lease_exclusive_until_completion", func(t *testing.T) {
		barrierDir := t.TempDir()
		startedFile := filepath.Join(barrierDir, "started")
		releaseFile := filepath.Join(barrierDir, "release")
		t.Setenv("GO_WANT_PHASE4_CONFINED_PASS", "1")
		t.Setenv("PHASE4_EXPECT_SUBSTR", "fixed_v2")
		t.Setenv("PHASE4_EXPECT_FILE", "app.go")
		t.Setenv("PHASE4_BARRIER_STARTED", startedFile)
		t.Setenv("PHASE4_BARRIER_RELEASE", releaseFile)

		cfg := testConfig()
		cfg.Autonomy.Mode = config.AutonomyModeAutonomous
		cfg.Autonomy.AllowWrites = true
		cfg.Autonomy.AllowUnconfinedTestSubprocesses = true

		svc, _, sessionsDir, ws, auditID, task, _ := setupPhase4AuditAndTask(
			t, cfg, []string{"app.go"}, map[string]types.VerifyCommand{
				"slow_safe": {
					Cmd:            []string{exePath, "-test.run=^TestHelperPhase4ConfinedPass$"},
					TimeoutSeconds: 20,
					ExecutionSafe:  true,
				},
			}, []string{"slow_safe"}, types.TaskVerifyServerCommandAndReview,
		)
		t.Setenv("PHASE4_LIVE_WS", ws)

		var clockOffsetNanos atomic.Int64
		baseTime := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
		svc.ExecutionLeaseStore().SetNowFunc(func() time.Time {
			return baseTime.Add(time.Duration(clockOffsetNanos.Load()))
		})

		edits := []types.FileEditOp{{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n"}}
		planResp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "plan",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: task.Revision,
			Edits:            edits,
			VerifyCommandIDs: []string{"slow_safe"},
		})
		if err != nil || planResp.ExecutionPlan == nil {
			t.Fatalf("Tasks(plan): resp=%+v err=%v", planResp, err)
		}
		plannedAttemptID := planResp.ExecutionPlan.AttemptID
		plannedRev := planResp.Task.Revision
		stagingRoot := filepath.Join(sessionsDir, "staging", plannedAttemptID)

		type execResult struct {
			resp *transport.TasksResponse
			err  error
		}
		res1Ch := make(chan execResult, 1)
		go func() {
			r, e := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "execute",
				AuditID:          auditID,
				TaskID:           task.ID,
				AttemptID:        plannedAttemptID,
				ExpectedRevision: plannedRev,
			})
			res1Ch <- execResult{resp: r, err: e}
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
			t.Fatalf("first execute never reached barrier: %v", serr)
		}

		// Confirm staging dir exists while command is running.
		if _, serr := os.Stat(stagingRoot); serr != nil {
			_ = os.WriteFile(releaseFile, []byte("go"), 0o600)
			t.Fatalf("expected stagingRoot %s present during execution: %v", stagingRoot, serr)
		}

		// Advance injected clock +10m past the 300s TTL!
		clockOffsetNanos.Store(int64(10 * time.Minute))

		// Second concurrent execute for the same planned attempt MUST fail closed with ErrWorkspaceLeaseBusy!
		_, err2 := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           task.ID,
			AttemptID:        plannedAttemptID,
			ExpectedRevision: plannedRev,
		})
		if !errors.Is(err2, session.ErrWorkspaceLeaseBusy) {
			_ = os.WriteFile(releaseFile, []byte("go"), 0o600)
			t.Fatalf("expected second execute past TTL to fail with ErrWorkspaceLeaseBusy, got %v", err2)
		}

		// First attempt's staging dir MUST STILL exist intact!
		if _, serr := os.Stat(stagingRoot); serr != nil {
			_ = os.WriteFile(releaseFile, []byte("go"), 0o600)
			t.Fatalf("second rejected execute clobbered stagingRoot %s: %v", stagingRoot, serr)
		}

		if err := os.WriteFile(releaseFile, []byte("go"), 0o600); err != nil {
			t.Fatalf("write release file: %v", err)
		}
		res1 := <-res1Ch
		if res1.err != nil || res1.resp == nil || res1.resp.Task == nil || res1.resp.Task.Status != types.TaskImplemented {
			t.Fatalf("first execute failed after clock jump: resp=%+v err=%v", res1.resp, res1.err)
		}
		_, wsHash, _ := config.WorkspaceIdentity(ws)
		if _, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash); !errors.Is(lerr, os.ErrNotExist) {
			t.Fatalf("expected lease released cleanly after first execute completed, got err=%v", lerr)
		}
		if _, serr := os.Stat(stagingRoot); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("expected stagingRoot cleaned up before lease release, stat=%v", serr)
		}
	})

	t.Run("heartbeat_renews_during_command_and_aborts_on_lease_loss", func(t *testing.T) {
		barrierDir := t.TempDir()
		startedFile := filepath.Join(barrierDir, "started")
		releaseFile := filepath.Join(barrierDir, "release")
		t.Setenv("GO_WANT_PHASE4_CONFINED_PASS", "1")
		t.Setenv("PHASE4_EXPECT_SUBSTR", "fixed_v2")
		t.Setenv("PHASE4_EXPECT_FILE", "app.go")
		t.Setenv("PHASE4_BARRIER_STARTED", startedFile)
		t.Setenv("PHASE4_BARRIER_RELEASE", releaseFile)

		cfg := testConfig()
		cfg.Autonomy.Mode = config.AutonomyModeAutonomous
		cfg.Autonomy.AllowWrites = true
		cfg.Autonomy.AllowUnconfinedTestSubprocesses = true

		svc, _, _, ws, auditID, task, _ := setupPhase4AuditAndTask(
			t, cfg, []string{"app.go"}, map[string]types.VerifyCommand{
				"slow_safe": {
					Cmd:            []string{exePath, "-test.run=^TestHelperPhase4ConfinedPass$"},
					TimeoutSeconds: 20,
					ExecutionSafe:  true,
				},
			}, []string{"slow_safe"}, types.TaskVerifyServerCommandAndReview,
		)
		t.Setenv("PHASE4_LIVE_WS", ws)
		svc.tasks.setLeaseHeartbeatInterval(20 * time.Millisecond)

		var clockOffsetNanos atomic.Int64
		baseTime := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
		svc.ExecutionLeaseStore().SetNowFunc(func() time.Time {
			return baseTime.Add(time.Duration(clockOffsetNanos.Load()))
		})

		planResp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "plan",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: task.Revision,
			Edits: []types.FileEditOp{
				{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n"},
			},
			VerifyCommandIDs: []string{"slow_safe"},
		})
		if err != nil {
			t.Fatalf("Tasks(plan): %v", err)
		}

		resCh := make(chan error, 1)
		go func() {
			_, e := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "execute",
				AuditID:          auditID,
				TaskID:           task.ID,
				AttemptID:        planResp.ExecutionPlan.AttemptID,
				ExpectedRevision: planResp.Task.Revision,
			})
			resCh <- e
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
			t.Fatalf("execute never reached barrier: %v", serr)
		}

		_, wsHash, _ := config.WorkspaceIdentity(ws)
		clockOffsetNanos.Store(int64(2 * time.Minute))
		hbDeadline := time.Now().Add(3 * time.Second)
		renewed := false
		for time.Now().Before(hbDeadline) {
			if l, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash); lerr == nil && l.HeartbeatAt.After(baseTime) {
				renewed = true
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if !renewed {
			_ = os.WriteFile(releaseFile, []byte("go"), 0o600)
			t.Fatal("expected HeartbeatAt renewed by background heartbeat goroutine")
		}

		// Simulate out-of-band lease loss (e.g., an external process removing the lease file
		// without holding the flock). On POSIX/macOS, a single unlocked os.Remove can race with
		// an in-flight HeartbeatLease write-rename and be recreated once, so keep removing until
		// the heartbeat observes ErrWorkspaceLeaseNotFound and cancels the command.
		leasePath, _ := svc.ExecutionLeaseStore().LeasePath(wsHash)
		if err := os.Remove(leasePath); err != nil && !errors.Is(err, os.ErrNotExist) {
			_ = os.WriteFile(releaseFile, []byte("go"), 0o600)
			t.Fatalf("remove lease file to simulate lease loss: %v", err)
		}
		var execErr error
		waitDone := false
		abortDeadline := time.Now().Add(5 * time.Second)
		for !waitDone && time.Now().Before(abortDeadline) {
			select {
			case execErr = <-resCh:
				waitDone = true
			case <-time.After(10 * time.Millisecond):
				_ = os.Remove(leasePath)
			}
		}
		if !waitDone {
			_ = os.WriteFile(releaseFile, []byte("go"), 0o600)
			t.Fatal("timed out waiting for execute to abort after lease loss")
		}
		if execErr == nil || !errors.Is(execErr, session.ErrWorkspaceLeaseNotFound) {
			t.Fatalf("expected execute to abort on lease loss with ErrWorkspaceLeaseNotFound, got %v", execErr)
		}
		liveApp, _ := os.ReadFile(filepath.Join(ws, "app.go"))
		if strings.Contains(string(liveApp), "fixed_v2") {
			t.Fatalf("aborted execution mutated live workspace: %q", string(liveApp))
		}
	})
}

func TestPhase4RollbackEnforcesExpectedRevision(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeAutonomous
	cfg.Autonomy.AllowWrites = true

	svc, _, _, ws, auditID, task, _ := setupPhase4AuditAndTask(
		t, cfg, []string{"app.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly,
	)

	// Attempt 1 (rev 1 -> 2)
	ex1, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits: []types.FileEditOp{
			{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"attempt_1\" }\n"},
		},
	})
	if err != nil {
		t.Fatalf("execute attempt 1: %v", err)
	}
	// Attempt 2 (rev 2 -> 3)
	ex2, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: ex1.Task.Revision,
		Edits: []types.FileEditOp{
			{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"attempt_2\" }\n"},
		},
	})
	if err != nil || ex2.Task.Revision != 3 {
		t.Fatalf("execute attempt 2: resp=%+v err=%v", ex2, err)
	}

	// Stale ExpectedRevision (2 != 3) MUST fail closed BEFORE claiming recovery or touching app.go!
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "rollback",
		AuditID:          auditID,
		TaskID:           task.ID,
		AttemptID:        ex1.ActiveExecution.AttemptID,
		ExpectedRevision: ex1.Task.Revision,
	}); !errors.Is(err, collab.ErrTaskRevisionMismatch) {
		t.Fatalf("expected ErrTaskRevisionMismatch on stale rollback ExpectedRevision, got %v", err)
	}
	_, wsHash, _ := config.WorkspaceIdentity(ws)
	if _, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash); !errors.Is(lerr, os.ErrNotExist) {
		t.Fatalf("stale rollback created unexpected lease artifact: err=%v", lerr)
	}
	curApp, _ := os.ReadFile(filepath.Join(ws, "app.go"))
	if !strings.Contains(string(curApp), "attempt_2") {
		t.Fatalf("stale rollback modified app.go: %q", string(curApp))
	}

	// Matching ExpectedRevision (3) succeeds cleanly!
	rbOK, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "rollback",
		AuditID:          auditID,
		TaskID:           task.ID,
		AttemptID:        ex2.ActiveExecution.AttemptID,
		ExpectedRevision: ex2.Task.Revision,
	})
	if err != nil || rbOK.Task.Status != types.TaskInProgress {
		t.Fatalf("rollback with matching ExpectedRevision failed: resp=%+v err=%v", rbOK, err)
	}
	restoredApp, _ := os.ReadFile(filepath.Join(ws, "app.go"))
	if !strings.Contains(string(restoredApp), "attempt_1") {
		t.Fatalf("expected app.go restored to attempt_1, got %q", string(restoredApp))
	}
}

func TestPhase4RecoverOnStartupSkipsModifiedQuarantinedPromotedLease(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	setupCrashAfterSave := func(t *testing.T) (*Service, string, string, types.ImprovementTask, string) {
		t.Helper()
		cfg := testConfig()
		cfg.Autonomy.Mode = config.AutonomyModeAutonomous
		cfg.Autonomy.AllowWrites = true
		svc, _, _, ws, auditID, task, _ := setupPhase4AuditAndTask(
			t, cfg, []string{"app.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly,
		)
		_, wsHash, err := config.WorkspaceIdentity(ws)
		if err != nil {
			t.Fatalf("WorkspaceIdentity: %v", err)
		}

		crashBeforeCommit := errors.New("simulated process crash right after durable TaskImplemented save")
		svc.tasks.setOnBeforeCommitPromotionFn(func(aID, tID, attID string) error {
			return crashBeforeCommit
		})
		if _, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: task.Revision,
			Edits: []types.FileEditOp{
				{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n"},
			},
		}); !errors.Is(err, crashBeforeCommit) {
			svc.tasks.setOnBeforeCommitPromotionFn(nil)
			t.Fatalf("expected crashBeforeCommit error, got %v", err)
		}
		svc.tasks.setOnBeforeCommitPromotionFn(nil)
		return svc, ws, wsHash, task, auditID
	}

	t.Run("preserves_quarantine_when_rollback_started_concurrently", func(t *testing.T) {
		svc, _, wsHash, task, auditID := setupCrashAfterSave(t)

		svc.setOnBeforeStartupFinalizePromotedLease(func(wsh, aID, tID, attID string) {
			recTok, _, cerr := svc.ExecutionLeaseStore().ClaimRecoveryLease(wsh, aID, tID, attID, os.Getpid())
			if cerr != nil {
				t.Fatalf("hook ClaimRecoveryLease: %v", cerr)
			}
			if compErr := svc.ExecutionLeaseStore().CompleteRecoveryLease(wsh, aID, tID, attID, recTok, false, "concurrent rollback started"); compErr != nil {
				t.Fatalf("hook CompleteRecoveryLease: %v", compErr)
			}
		})
		svc.ExecutionLeaseStore().SetPIDAlive(func(pid int) bool { return false })
		rep, err := svc.RecoverOnStartup()
		svc.ExecutionLeaseStore().SetPIDAlive(nil)
		svc.setOnBeforeStartupFinalizePromotedLease(nil)
		if err != nil {
			t.Fatalf("RecoverOnStartup: %v", err)
		}
		if len(rep.ReleasedDeadLeases) != 0 {
			t.Fatalf("expected 0 ReleasedDeadLeases when RollbackStarted changed concurrently, got %+v", rep.ReleasedDeadLeases)
		}
		if len(rep.QuarantinedLeases) != 1 || !rep.QuarantinedLeases[0].RollbackStarted {
			t.Fatalf("expected 1 QuarantinedLease with RollbackStarted=true preserved, got %+v", rep.QuarantinedLeases)
		}
		afterLease, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash)
		if lerr != nil || afterLease.Status != types.WorkspaceLeaseQuarantined || !afterLease.RollbackStarted {
			t.Fatalf("expected quarantine preserved on disk with RollbackStarted=true, got err=%v lease=%+v", lerr, afterLease)
		}
		_ = task
		_ = auditID
	})

	t.Run("preserves_quarantine_when_reason_or_updated_at_changed", func(t *testing.T) {
		svc, ws, wsHash, task, auditID := setupCrashAfterSave(t)
		canonWS, _, _ := config.WorkspaceIdentity(ws)

		svc.setOnBeforeStartupFinalizePromotedLease(func(wsh, aID, tID, attID string) {
			// Simulate a newer quarantine landing with updated reason & timestamp before startup finalized.
			leasePath, lerr := svc.ExecutionLeaseStore().LeasePath(wsh)
			if lerr != nil {
				t.Fatalf("LeasePath: %v", lerr)
			}
			curLease, rerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsh)
			if rerr != nil {
				t.Fatalf("LoadLeaseArtifactFree: %v", rerr)
			}
			curLease.CanonicalWorkspace = canonWS
			curLease.QuarantinedReason = "newer concurrent quarantine reason"
			if curLease.PromotionIntent != nil {
				curLease.PromotionIntent.UpdatedAt = curLease.PromotionIntent.UpdatedAt.Add(time.Minute)
			}
			raw, merr := json.Marshal(curLease)
			if merr != nil {
				t.Fatalf("Marshal lease: %v", merr)
			}
			if werr := os.WriteFile(leasePath, raw, 0o600); werr != nil {
				t.Fatalf("WriteFile lease: %v", werr)
			}
		})
		svc.ExecutionLeaseStore().SetPIDAlive(func(pid int) bool { return false })
		rep, err := svc.RecoverOnStartup()
		svc.ExecutionLeaseStore().SetPIDAlive(nil)
		svc.setOnBeforeStartupFinalizePromotedLease(nil)
		if err != nil {
			t.Fatalf("RecoverOnStartup: %v", err)
		}
		if len(rep.ReleasedDeadLeases) != 0 {
			t.Fatalf("expected 0 ReleasedDeadLeases when lease mutated concurrently, got %+v", rep.ReleasedDeadLeases)
		}
		if len(rep.QuarantinedLeases) != 1 || rep.QuarantinedLeases[0].QuarantinedReason != "newer concurrent quarantine reason" {
			t.Fatalf("expected updated quarantine preserved in report, got %+v", rep.QuarantinedLeases)
		}
		afterLease, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash)
		if lerr != nil || afterLease.Status != types.WorkspaceLeaseQuarantined || afterLease.QuarantinedReason != "newer concurrent quarantine reason" {
			t.Fatalf("expected updated quarantine preserved on disk, got err=%v lease=%+v", lerr, afterLease)
		}
		_ = task
		_ = auditID
	})
}

func TestPhase4RollbackStaleExpectedRevisionDoesNotRestoreFiles(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("no_preexisting_quarantine_preserves_files_and_leaves_no_quarantine", func(t *testing.T) {
		cfg := testConfig()
		cfg.Autonomy.Mode = config.AutonomyModeAutonomous
		cfg.Autonomy.AllowWrites = true

		svc, _, _, ws, auditID, task, _ := setupPhase4AuditAndTask(
			t, cfg, []string{"app.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly,
		)
		execResp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: task.Revision,
			Edits: []types.FileEditOp{
				{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n"},
			},
		})
		if err != nil {
			t.Fatalf("Tasks(execute): %v", err)
		}

		// Simulate concurrent revision bump right after rollback pre-load check and before ClaimRecoveryLease/UpdateTx.
		svc.tasks.setOnAfterRollbackPrecheckFn(func(aID, tID, attID string) error {
			_, uerr := svc.collabStore.UpdateTx(aID, func(st *persistence.CollabState) error {
				idx := findTaskIdxByID(st.Tasks, tID)
				if idx >= 0 {
					st.Tasks[idx].Revision++
				}
				return nil
			})
			return uerr
		})
		_, rbErr := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "rollback",
			AuditID:          auditID,
			TaskID:           task.ID,
			AttemptID:        execResp.ActiveExecution.AttemptID,
			ExpectedRevision: execResp.Task.Revision,
		})
		svc.tasks.setOnAfterRollbackPrecheckFn(nil)

		if !errors.Is(rbErr, collab.ErrTaskRevisionMismatch) {
			t.Fatalf("expected ErrTaskRevisionMismatch when revision bumped before UpdateTx, got %v", rbErr)
		}
		curApp, _ := os.ReadFile(filepath.Join(ws, "app.go"))
		if !strings.Contains(string(curApp), "fixed_v2") {
			t.Fatalf("stale rollback modified app.go despite revision bump! got %q", string(curApp))
		}
		_, wsHash, _ := config.WorkspaceIdentity(ws)
		if _, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash); !errors.Is(lerr, os.ErrNotExist) {
			t.Fatalf("expected no spurious quarantine lease on pre-restore CAS rejection, got err=%v", lerr)
		}
	})

	t.Run("preexisting_quarantine_preserved_and_files_untouched", func(t *testing.T) {
		cfg := testConfig()
		cfg.Autonomy.Mode = config.AutonomyModeAutonomous
		cfg.Autonomy.AllowWrites = true

		svc, _, _, ws, auditID, task, _ := setupPhase4AuditAndTask(
			t, cfg, []string{"app.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly,
		)
		canonWS, wsHash, _ := config.WorkspaceIdentity(ws)
		execResp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: task.Revision,
			Edits: []types.FileEditOp{
				{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n"},
			},
		})
		if err != nil {
			t.Fatalf("Tasks(execute): %v", err)
		}
		attID := execResp.ActiveExecution.AttemptID
		ql, err := svc.ExecutionLeaseStore().AcquireLease(wsHash, canonWS, auditID, task.ID, attID, 300)
		if err != nil {
			t.Fatalf("AcquireLease: %v", err)
		}
		if _, err := svc.ExecutionLeaseStore().QuarantineLease(wsHash, attID, ql.OwnerToken, "preexisting quarantine reason", types.PromotionIntentInterrupted); err != nil {
			t.Fatalf("QuarantineLease: %v", err)
		}

		svc.tasks.setOnAfterRollbackPrecheckFn(func(aID, tID, aAtt string) error {
			_, uerr := svc.collabStore.UpdateTx(aID, func(st *persistence.CollabState) error {
				idx := findTaskIdxByID(st.Tasks, tID)
				if idx >= 0 {
					st.Tasks[idx].Revision++
				}
				return nil
			})
			return uerr
		})
		_, rbErr := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "rollback",
			AuditID:          auditID,
			TaskID:           task.ID,
			AttemptID:        attID,
			ExpectedRevision: execResp.Task.Revision,
		})
		svc.tasks.setOnAfterRollbackPrecheckFn(nil)

		if !errors.Is(rbErr, collab.ErrTaskRevisionMismatch) {
			t.Fatalf("expected ErrTaskRevisionMismatch, got %v", rbErr)
		}
		curApp, _ := os.ReadFile(filepath.Join(ws, "app.go"))
		if !strings.Contains(string(curApp), "fixed_v2") {
			t.Fatalf("stale rollback modified app.go! got %q", string(curApp))
		}
		afterLease, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash)
		if lerr != nil || afterLease.Status != types.WorkspaceLeaseQuarantined || afterLease.QuarantinedReason != "preexisting quarantine reason" {
			t.Fatalf("expected preexisting quarantine preserved untouched, got err=%v lease=%+v", lerr, afterLease)
		}
	})
}

func TestPhase4RollbackVerifiedTaskInvalidatesStatusAndBlocksDependent(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeAutonomous
	cfg.Autonomy.AllowWrites = true

	svc, _, _, ws, auditID, taskA, setReReview := setupPhase4AuditAndTask(
		t, cfg, []string{"app.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly,
	)
	if err := os.WriteFile(filepath.Join(ws, "b.go"), []byte("package app\nfunc B() string { return \"b_v1\" }\n"), 0o600); err != nil {
		t.Fatalf("write b.go: %v", err)
	}

	// Create Task B depending on Task A, temporarily defer it so verifying Task A reaches CollabVerified.
	taskBCreated, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Follow-up task depending on Task A",
		DependsOnTaskIDs: []string{taskA.ID},
		AffectedFiles:    []string{"b.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("create Task B: %v", err)
	}
	taskBDef, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           taskBCreated.Task.ID,
		ExpectedRevision: taskBCreated.Task.Revision,
		Status:           types.TaskDeferred,
	})
	if err != nil {
		t.Fatalf("defer Task B: %v", err)
	}

	// Execute Task A and verify it all the way to TaskVerified + CollabVerified.
	execA, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           taskA.ID,
		ExpectedRevision: taskA.Revision,
		Edits: []types.FileEditOp{
			{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n"},
		},
	})
	if err != nil {
		t.Fatalf("execute Task A: %v", err)
	}
	setReReview(true)
	rrA, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Independent re-review for " + taskA.ID,
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || rrA.Verdict != types.VerdictPass {
		t.Fatalf("StartAudit(rrA): resp=%+v err=%v", rrA, err)
	}
	verA, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          auditID,
		TaskID:           taskA.ID,
		ExpectedRevision: execA.Task.Revision,
		ReReviewAuditID:  rrA.AuditID,
	})
	if err != nil || verA.Task.Status != types.TaskVerified || verA.CollaborationState != types.CollabVerified {
		t.Fatalf("expected Task A TaskVerified + CollabVerified, got resp=%+v err=%v", verA, err)
	}

	// Re-open Task B (still depending on Task A) while CollaborationState is CollabVerified.
	taskBOpen, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           taskBCreated.Task.ID,
		ExpectedRevision: taskBDef.Task.Revision,
		Status:           types.TaskOpen,
	})
	if err != nil {
		t.Fatalf("re-open Task B: %v", err)
	}

	// Roll back Task A cleanly!
	rbA, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "rollback",
		AuditID:          auditID,
		TaskID:           taskA.ID,
		AttemptID:        execA.ActiveExecution.AttemptID,
		ExpectedRevision: verA.Task.Revision,
	})
	if err != nil {
		t.Fatalf("rollback Task A: %v", err)
	}
	if rbA.Task == nil || rbA.Task.Status == types.TaskVerified {
		t.Fatalf("expected Task A invalidated out of TaskVerified after rollback, got %+v", rbA.Task)
	}
	if rbA.CollaborationState == types.CollabVerified {
		t.Fatalf("expected CollaborationState invalidated out of CollabVerified after rollback, got %s", rbA.CollaborationState)
	}
	restoredApp, _ := os.ReadFile(filepath.Join(ws, "app.go"))
	if !strings.Contains(string(restoredApp), "bug_v1") {
		t.Fatalf("expected app.go restored to bug_v1 on rollback, got %q", string(restoredApp))
	}

	// Dependent Task B MUST be blocked on execute & verify because Task A is no longer VERIFIED!
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           taskBOpen.Task.ID,
		ExpectedRevision: taskBOpen.Task.Revision,
		Edits: []types.FileEditOp{
			{Path: "b.go", Action: "modify", Content: "package app\nfunc B() string { return \"b_v2\" }\n"},
		},
	}); err == nil || !strings.Contains(err.Error(), "not yet VERIFIED") {
		t.Fatalf("expected Task B execute blocked when dependency Task A rolled back, got %v", err)
	}

	// Even if Task B is manually updated to IMPLEMENTED, verify MUST still block while Task A is not VERIFIED!
	if err := os.WriteFile(filepath.Join(ws, "b.go"), []byte("package app\nfunc B() string { return \"b_v2\" }\n"), 0o600); err != nil {
		t.Fatalf("write b.go v2: %v", err)
	}
	taskBImpl, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           taskBOpen.Task.ID,
		ExpectedRevision: taskBOpen.Task.Revision,
		Status:           types.TaskImplemented,
	})
	if err != nil {
		t.Fatalf("update Task B IMPLEMENTED: %v", err)
	}
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          auditID,
		TaskID:           taskBOpen.Task.ID,
		ExpectedRevision: taskBImpl.Task.Revision,
		ReReviewAuditID:  rrA.AuditID,
	}); err == nil || !strings.Contains(err.Error(), "not yet VERIFIED") {
		t.Fatalf("expected Task B verify blocked when dependency Task A rolled back, got %v", err)
	}
}

func TestPhase4MCPRollbackEnforcesWritePolicyAndOperatorBypass(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("advisory_mode_rejects_mcp_rollback_allows_operator_rollback", func(t *testing.T) {
		cfgExec := testConfig()
		cfgExec.Autonomy.Mode = config.AutonomyModeAutonomous
		cfgExec.Autonomy.AllowWrites = true

		svcExec, store, _, ws, auditID, task, _ := setupPhase4AuditAndTask(
			t, cfgExec, []string{"app.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly,
		)
		execResp, err := svcExec.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: task.Revision,
			Edits: []types.FileEditOp{
				{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n"},
			},
		})
		if err != nil || execResp.Task.Status != types.TaskImplemented {
			t.Fatalf("execute failed: resp=%+v err=%v", execResp, err)
		}
		attID := execResp.ActiveExecution.AttemptID
		_, wsHash, _ := config.WorkspaceIdentity(ws)

		// Operator switches policy to advisory (AllowWrites=true) -> MCP svc.Tasks(rollback) MUST fail closed!
		cfgAdv := testConfig()
		cfgAdv.Autonomy.Mode = config.AutonomyModeAdvisory
		cfgAdv.Autonomy.AllowWrites = true
		svcAdv := New(cfgAdv, store, svcExec.engines, prompts.NewBuilder(""))

		if _, rerr := svcAdv.Tasks(ctx, transport.TasksRequest{
			Action:           "rollback",
			AuditID:          auditID,
			TaskID:           task.ID,
			AttemptID:        attID,
			ExpectedRevision: execResp.Task.Revision,
			AutonomyMode:     "autonomous",
		}); rerr == nil || !strings.Contains(strings.ToLower(rerr.Error()), "advisory") || !strings.Contains(rerr.Error(), "crossverify tasks rollback") {
			t.Fatalf("expected MCP rollback denied in advisory mode with CLI hint, got %v", rerr)
		}
		if curApp, _ := os.ReadFile(filepath.Join(ws, "app.go")); !strings.Contains(string(curApp), "fixed_v2") {
			t.Fatalf("rejected advisory MCP rollback mutated workspace: %q", string(curApp))
		}
		if _, lerr := svcAdv.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash); !errors.Is(lerr, os.ErrNotExist) {
			t.Fatalf("expected no recovery lease claimed on rejected MCP rollback, got err=%v", lerr)
		}

		// Go-internal TasksOperatorRollback succeeds cleanly under advisory mode and restores app.go!
		opResp, err := svcAdv.TasksOperatorRollback(ctx, transport.TasksRequest{
			AuditID:          auditID,
			TaskID:           task.ID,
			AttemptID:        attID,
			ExpectedRevision: execResp.Task.Revision,
		})
		if err != nil {
			t.Fatalf("TasksOperatorRollback in advisory mode failed: %v", err)
		}
		if opResp.ActiveExecution == nil || opResp.ActiveExecution.Status != types.TaskExecRolledBack {
			t.Fatalf("expected TaskExecRolledBack, got %+v", opResp.ActiveExecution)
		}
		if restoredApp, _ := os.ReadFile(filepath.Join(ws, "app.go")); !strings.Contains(string(restoredApp), "bug_v1") {
			t.Fatalf("expected app.go restored to bug_v1, got %q", string(restoredApp))
		}
		if _, lerr := svcAdv.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash); !errors.Is(lerr, os.ErrNotExist) {
			t.Fatalf("expected recovery lease released after TasksOperatorRollback, got err=%v", lerr)
		}
	})

	t.Run("allow_writes_false_rejects_mcp_rollback_allows_operator_rollback", func(t *testing.T) {
		cfgExec := testConfig()
		cfgExec.Autonomy.Mode = config.AutonomyModeAutonomous
		cfgExec.Autonomy.AllowWrites = true

		svcExec, store, _, ws, auditID, task, _ := setupPhase4AuditAndTask(
			t, cfgExec, []string{"app.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly,
		)
		execResp, err := svcExec.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: task.Revision,
			Edits: []types.FileEditOp{
				{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n"},
			},
		})
		if err != nil {
			t.Fatalf("execute failed: %v", err)
		}
		attID := execResp.ActiveExecution.AttemptID
		_, wsHash, _ := config.WorkspaceIdentity(ws)

		cfgNoWrite := testConfig()
		cfgNoWrite.Autonomy.Mode = config.AutonomyModeAutonomous
		cfgNoWrite.Autonomy.AllowWrites = false
		svcNoWrite := New(cfgNoWrite, store, svcExec.engines, prompts.NewBuilder(""))

		if _, rerr := svcNoWrite.Tasks(ctx, transport.TasksRequest{
			Action:           "rollback",
			AuditID:          auditID,
			TaskID:           task.ID,
			AttemptID:        attID,
			ExpectedRevision: execResp.Task.Revision,
			AutonomyMode:     "autonomous",
		}); rerr == nil || !strings.Contains(rerr.Error(), "allow_writes") || !strings.Contains(rerr.Error(), "crossverify tasks rollback") {
			t.Fatalf("expected MCP rollback denied when AllowWrites=false with CLI hint, got %v", rerr)
		}
		if curApp, _ := os.ReadFile(filepath.Join(ws, "app.go")); !strings.Contains(string(curApp), "fixed_v2") {
			t.Fatalf("rejected AllowWrites=false MCP rollback mutated workspace: %q", string(curApp))
		}
		if _, lerr := svcNoWrite.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash); !errors.Is(lerr, os.ErrNotExist) {
			t.Fatalf("expected no recovery lease claimed on rejected MCP rollback, got err=%v", lerr)
		}

		// Go-internal TasksOperatorRollback succeeds cleanly under AllowWrites=false!
		opResp, err := svcNoWrite.TasksOperatorRollback(ctx, transport.TasksRequest{
			AuditID:          auditID,
			TaskID:           task.ID,
			AttemptID:        attID,
			ExpectedRevision: execResp.Task.Revision,
		})
		if err != nil {
			t.Fatalf("TasksOperatorRollback with AllowWrites=false failed: %v", err)
		}
		if opResp.ActiveExecution == nil || opResp.ActiveExecution.Status != types.TaskExecRolledBack {
			t.Fatalf("expected TaskExecRolledBack, got %+v", opResp.ActiveExecution)
		}
		if restoredApp, _ := os.ReadFile(filepath.Join(ws, "app.go")); !strings.Contains(string(restoredApp), "bug_v1") {
			t.Fatalf("expected app.go restored to bug_v1, got %q", string(restoredApp))
		}
	})

	t.Run("tightened_advisory_request_rejects_mcp_rollback", func(t *testing.T) {
		cfg := testConfig()
		cfg.Autonomy.Mode = config.AutonomyModeAutonomous
		cfg.Autonomy.AllowWrites = true

		svc, _, _, ws, auditID, task, _ := setupPhase4AuditAndTask(
			t, cfg, []string{"app.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly,
		)
		execResp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: task.Revision,
			Edits: []types.FileEditOp{
				{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n"},
			},
		})
		if err != nil {
			t.Fatalf("execute failed: %v", err)
		}
		if _, rerr := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "rollback",
			AuditID:          auditID,
			TaskID:           task.ID,
			AttemptID:        execResp.ActiveExecution.AttemptID,
			ExpectedRevision: execResp.Task.Revision,
			AutonomyMode:     "advisory",
		}); rerr == nil || !strings.Contains(strings.ToLower(rerr.Error()), "advisory") {
			t.Fatalf("expected tightened AutonomyMode=advisory rollback to fail closed, got %v", rerr)
		}
		if curApp, _ := os.ReadFile(filepath.Join(ws, "app.go")); !strings.Contains(string(curApp), "fixed_v2") {
			t.Fatalf("tightened advisory rollback mutated workspace: %q", string(curApp))
		}
	})
}

func TestPhase4RollbackPersistsExpectedModesAndDirectoryConflictReconcile(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeAutonomous
	cfg.Autonomy.AllowWrites = true

	svc, _, _, ws, auditID, task, _ := setupPhase4AuditAndTask(
		t, cfg, []string{"app.go", "created.go", "other.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly,
	)
	origOther := "package app\nfunc Other() string { return \"other_v1\" }\n"
	if err := os.WriteFile(filepath.Join(ws, "other.go"), []byte(origOther), 0o644); err != nil {
		t.Fatalf("write other.go: %v", err)
	}

	execResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits: []types.FileEditOp{
			{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"promoted_app\" }\n"},
			{Path: "created.go", Action: "create", Content: "package app\nfunc Created() string { return \"promoted_created\" }\n"},
			{Path: "other.go", Action: "modify", Content: "package app\nfunc Other() string { return \"promoted_other\" }\n"},
		},
	})
	if err != nil || execResp.Task.Status != types.TaskImplemented {
		t.Fatalf("execute failed: resp=%+v err=%v", execResp, err)
	}
	if execResp.ActiveExecution == nil || execResp.ActiveExecution.PromotionIntent == nil {
		t.Fatalf("expected persisted PromotionIntent on ActiveExecution, got %+v", execResp.ActiveExecution)
	}
	modes := execResp.ActiveExecution.PromotionIntent.ExpectedPostWriteModes
	if len(modes) != 3 || modes["created.go"] != 0o644 {
		t.Fatalf("expected ExpectedPostWriteModes recorded for all 3 regular targets (created.go=0644), got %#v", modes)
	}
	diskCS, err := svc.collabStore.Load(auditID)
	if err != nil {
		t.Fatalf("collabStore.Load: %v", err)
	}
	if diskIdx := findTaskIdxByID(diskCS.Tasks, task.ID); diskIdx < 0 ||
		diskCS.Tasks[diskIdx].ActiveExecution == nil ||
		diskCS.Tasks[diskIdx].ActiveExecution.PromotionIntent == nil ||
		len(diskCS.Tasks[diskIdx].ActiveExecution.PromotionIntent.ExpectedPostWriteModes) != 3 {
		t.Fatalf("ExpectedPostWriteModes not durably persisted in CollabState: %+v", diskCS.Tasks)
	}

	// Replace promoted regular target created.go with a directory containing user data!
	createdPath := filepath.Join(ws, "created.go")
	if err := os.Remove(createdPath); err != nil {
		t.Fatalf("remove created.go: %v", err)
	}
	if err := os.MkdirAll(createdPath, 0o755); err != nil {
		t.Fatalf("mkdir created.go: %v", err)
	}
	nestedPath := filepath.Join(createdPath, "nested.txt")
	const nestedBody = "user directory content must stay untouched\n"
	if err := os.WriteFile(nestedPath, []byte(nestedBody), 0o600); err != nil {
		t.Fatalf("write nested.txt: %v", err)
	}

	// Rollback without Reconcile: restores app.go and other.go, preserves created.go dir untouched,
	// reports CONFLICTED (<directory>) + TaskExecRollbackConflict, and keeps workspace quarantine.
	rbResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "rollback",
		AuditID:          auditID,
		TaskID:           task.ID,
		AttemptID:        execResp.ActiveExecution.AttemptID,
		ExpectedRevision: execResp.Task.Revision,
		Reconcile:        false,
	})
	if err != nil {
		t.Fatalf("rollback (reconcile=false) failed: %v", err)
	}
	if rbResp.ActiveExecution == nil || rbResp.ActiveExecution.Status != types.TaskExecRollbackConflict ||
		rbResp.ActiveExecution.PromotionIntent == nil || rbResp.ActiveExecution.PromotionIntent.Status != types.PromotionIntentRollbackConflict {
		t.Fatalf("expected TaskExecRollbackConflict + PromotionIntentRollbackConflict, got %+v", rbResp.ActiveExecution)
	}
	entryByPath := map[string]types.PromotionRecoveryEntry{}
	for _, e := range rbResp.RecoveryEntries {
		entryByPath[e.Path] = e
	}
	if entryByPath["app.go"].Classification != "APPLIED" ||
		entryByPath["other.go"].Classification != "APPLIED" ||
		entryByPath["created.go"].Classification != "CONFLICTED" ||
		entryByPath["created.go"].LiveSHA != sandbox.DirectoryFileHashMarker {
		t.Fatalf("unexpected recovery classifications: %+v", entryByPath)
	}
	if gotApp, _ := os.ReadFile(filepath.Join(ws, "app.go")); !strings.Contains(string(gotApp), "bug_v1") {
		t.Fatalf("expected sibling app.go restored to bug_v1, got %q", string(gotApp))
	}
	if gotOther, _ := os.ReadFile(filepath.Join(ws, "other.go")); string(gotOther) != origOther {
		t.Fatalf("expected sibling other.go restored to origOther, got %q", string(gotOther))
	}
	if gotNested, rerr := os.ReadFile(nestedPath); rerr != nil || string(gotNested) != nestedBody {
		t.Fatalf("directory conflict target created.go was modified! err=%v got=%q", rerr, string(gotNested))
	}
	_, wsHash, _ := config.WorkspaceIdentity(ws)
	if lease, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash); lerr != nil || lease.Status != types.WorkspaceLeaseQuarantined {
		t.Fatalf("expected quarantined workspace lease before reconcile=true, got err=%v lease=%+v", lerr, lease)
	}

	// Rollback again with Reconcile=true: keeps created.go dir untouched and clears quarantine cleanly!
	recResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "rollback",
		AuditID:          auditID,
		TaskID:           task.ID,
		AttemptID:        execResp.ActiveExecution.AttemptID,
		ExpectedRevision: rbResp.Task.Revision,
		Reconcile:        true,
	})
	if err != nil {
		t.Fatalf("rollback (reconcile=true) failed: %v", err)
	}
	if recResp.ActiveExecution == nil || recResp.ActiveExecution.Status != types.TaskExecRollbackConflict {
		t.Fatalf("expected TaskExecRollbackConflict on reconciled rollback, got %+v", recResp.ActiveExecution)
	}
	if _, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash); !errors.Is(lerr, os.ErrNotExist) {
		t.Fatalf("expected quarantine lease cleared after reconcile=true, got err=%v", lerr)
	}
	if gotNested, rerr := os.ReadFile(nestedPath); rerr != nil || string(gotNested) != nestedBody {
		t.Fatalf("reconcile=true touched directory conflict target created.go! err=%v got=%q", rerr, string(gotNested))
	}
}

func TestP1DCollaborativePracticalAutonomyAndCancel(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeCollaborative
	cfg.Autonomy.AllowWrites = true
	// RequireTaskApproval is nil (practical default): normal scoped edits should NOT
	// repeatedly require manual `crossverify tasks approve`, while consequential edits
	// still pause for patch-bound `crossverify tasks confirm`.

	svc, _, _, ws, auditID, task, _ := setupPhase4AuditAndTask(t, cfg, []string{"app.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly)

	// 1. Inspect task -> PermissionSummary explains collaborative policy clearly.
	gotTask, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:  "get",
		AuditID: auditID,
		TaskID:  task.ID,
	})
	if err != nil {
		t.Fatalf("Tasks(get): %v", err)
	}
	if !strings.Contains(gotTask.PermissionSummary, "collaborative") || !strings.Contains(gotTask.PermissionSummary, "IMPLEMENTED") {
		t.Fatalf("unexpected PermissionSummary: %q", gotTask.PermissionSummary)
	}

	// 2. Plan, pause, and cancel a staged execution attempt cleanly without mutating live workspace.
	origBytes, err := os.ReadFile(filepath.Join(ws, "app.go"))
	if err != nil {
		t.Fatalf("read orig app.go: %v", err)
	}
	planned, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "plan",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "app.go",
			Action:  "modify",
			Content: "package app\nfunc Run() string { return \"planned_draft\" }\n",
		}},
	})
	if err != nil {
		t.Fatalf("Tasks(plan): %v", err)
	}
	paused, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "pause",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: planned.Task.Revision,
	})
	if err != nil {
		t.Fatalf("Tasks(pause): %v", err)
	}
	if paused.ActiveExecution == nil || paused.ActiveExecution.Status != types.TaskExecPaused {
		t.Fatalf("expected PAUSED attempt, got %+v", paused.ActiveExecution)
	}
	cancelled, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "cancel",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: paused.Task.Revision,
		Reason:           "changing approach before applying edit",
	})
	if err != nil {
		t.Fatalf("Tasks(cancel): %v", err)
	}
	if cancelled.ActiveExecution == nil || cancelled.ActiveExecution.Status != types.TaskExecCancelled {
		t.Fatalf("expected CANCELLED attempt, got %+v", cancelled.ActiveExecution)
	}
	if cancelled.Task == nil || len(cancelled.Task.ExecutionHistory) == 0 || cancelled.Task.ExecutionHistory[len(cancelled.Task.ExecutionHistory)-1].Status != types.TaskExecCancelled {
		t.Fatalf("expected CANCELLED attempt recorded in ExecutionHistory, got %+v", cancelled.Task)
	}
	afterCancelBytes, _ := os.ReadFile(filepath.Join(ws, "app.go"))
	if string(afterCancelBytes) != string(origBytes) {
		t.Fatalf("cancel must not mutate live workspace")
	}

	// 3. Consequential operation (destructive delete) MUST still pause at AWAITING_CONFIRMATION!
	conseqResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: cancelled.Task.Revision,
		Edits:            []types.FileEditOp{{Path: "app.go", Action: "delete"}},
	})
	if err != nil {
		t.Fatalf("Tasks(execute destructive): %v", err)
	}
	if !conseqResp.ConfirmationRequired || conseqResp.ActiveExecution == nil || conseqResp.ActiveExecution.Status != types.TaskExecAwaitingConfirmation {
		t.Fatalf("expected destructive delete to pause for confirmation, got confirm=%v exec=%+v", conseqResp.ConfirmationRequired, conseqResp.ActiveExecution)
	}
	// Cancel the awaiting confirmation attempt cleanly.
	cancelledConseq, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "cancel",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: conseqResp.Task.Revision,
		Reason:           "aborting destructive delete",
	})
	if err != nil {
		t.Fatalf("Tasks(cancel awaiting_confirmation): %v", err)
	}

	// 4. Ordinary scoped source edit in default collaborative mode proceeds WITHOUT repeated manual approval,
	// promotes atomically, and transitions strictly to IMPLEMENTED (INV-4: never VERIFIED).
	execResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: cancelledConseq.Task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "app.go",
			Action:  "modify",
			Content: "package app\nfunc Run() string { return \"practical_v2\" }\n",
		}},
	})
	if err != nil {
		t.Fatalf("ordinary scoped edit in practical collaborative mode failed: %v", err)
	}
	if execResp.ActiveExecution == nil || execResp.ActiveExecution.Status != types.TaskExecPromoted {
		t.Fatalf("expected TaskExecPromoted, got %+v", execResp.ActiveExecution)
	}
	if execResp.Task == nil || execResp.Task.Status != types.TaskImplemented {
		t.Fatalf("INV-4: expected task status IMPLEMENTED after promotion, got %+v", execResp.Task)
	}
	finalBytes, _ := os.ReadFile(filepath.Join(ws, "app.go"))
	if !strings.Contains(string(finalBytes), "practical_v2") {
		t.Fatalf("expected live workspace updated to practical_v2, got %q", string(finalBytes))
	}

	// 5. Already-promoted attempt cannot be cancelled (must use rollback).
	if _, cerr := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "cancel",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: execResp.Task.Revision,
	}); cerr == nil {
		t.Fatalf("expected cancelling PROMOTED execution to fail")
	}
}

func TestCancelTaskLeaseSafetyAndStagingPreservation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeCollaborative
	cfg.Autonomy.AllowWrites = true

	svc, _, sessionsDir, ws, auditID, task, _ := setupPhase4AuditAndTask(
		t, cfg, []string{"app.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly,
	)
	canonWS, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	origBytes, err := os.ReadFile(filepath.Join(ws, "app.go"))
	if err != nil {
		t.Fatalf("read app.go: %v", err)
	}

	// Plan an attempt and populate its isolated staging directory on disk.
	planned, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "plan",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "app.go",
			Action:  "modify",
			Content: "package app\nfunc Run() string { return \"planned_v2\" }\n",
		}},
	})
	if err != nil || planned.ExecutionPlan == nil {
		t.Fatalf("Tasks(plan): resp=%+v err=%v", planned, err)
	}
	attID := planned.ExecutionPlan.AttemptID
	curRev := planned.Task.Revision
	stagingRoot := filepath.Join(sessionsDir, "staging", attID)
	stagingMarker := filepath.Join(stagingRoot, "work", "marker.txt")
	if err := os.MkdirAll(filepath.Dir(stagingMarker), 0o700); err != nil {
		t.Fatalf("mkdir staging marker dir: %v", err)
	}
	if err := os.WriteFile(stagingMarker, []byte("keep-while-leased\n"), 0o600); err != nil {
		t.Fatalf("write staging marker: %v", err)
	}

	// 1. Cancel MUST be rejected while an active execution lease is held for the attempt,
	//    and the populated staging directory MUST be preserved intact.
	activeLease, err := svc.ExecutionLeaseStore().AcquireLease(wsHash, canonWS, auditID, task.ID, attID, 300)
	if err != nil {
		t.Fatalf("AcquireLease: %v", err)
	}
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "cancel",
		AuditID:          auditID,
		TaskID:           task.ID,
		AttemptID:        attID,
		ExpectedRevision: curRev,
	}); !errors.Is(err, session.ErrWorkspaceLeaseBusy) {
		t.Fatalf("expected ErrWorkspaceLeaseBusy on cancel while active lease held, got %v", err)
	}
	if _, statErr := os.Stat(stagingMarker); statErr != nil {
		t.Fatalf("populated staging directory must be preserved when cancel is rejected by active lease: %v", statErr)
	}
	if err := svc.ExecutionLeaseStore().ReleaseLease(wsHash, attID, activeLease.OwnerToken); err != nil {
		t.Fatalf("ReleaseLease: %v", err)
	}

	// 2. Cancel and pause MUST fail closed when lease lookup returns an unexpected/corrupt error,
	//    and the populated staging directory MUST be preserved intact.
	leasePath, err := svc.ExecutionLeaseStore().LeasePath(wsHash)
	if err != nil {
		t.Fatalf("LeasePath: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(leasePath), 0o700); err != nil {
		t.Fatalf("mkdir locks dir: %v", err)
	}
	if err := os.WriteFile(leasePath, []byte("{corrupt-lease-json"), 0o600); err != nil {
		t.Fatalf("write corrupt lease file: %v", err)
	}
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "cancel",
		AuditID:          auditID,
		TaskID:           task.ID,
		AttemptID:        attID,
		ExpectedRevision: curRev,
	}); err == nil {
		t.Fatal("expected cancel to fail closed on corrupt workspace lease file")
	}
	if _, statErr := os.Stat(stagingMarker); statErr != nil {
		t.Fatalf("populated staging directory must be preserved when cancel fails on corrupt lease: %v", statErr)
	}
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "pause",
		AuditID:          auditID,
		TaskID:           task.ID,
		AttemptID:        attID,
		ExpectedRevision: curRev,
	}); err == nil {
		t.Fatal("expected pause to fail closed on corrupt workspace lease file")
	}

	// 3. Remove corrupt lease file -> cancel succeeds, records CANCELLED in ExecutionHistory,
	//    and removes the populated isolated staging directory without touching live workspace.
	if err := os.Remove(leasePath); err != nil {
		t.Fatalf("remove corrupt lease file: %v", err)
	}
	cancelled, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "cancel",
		AuditID:          auditID,
		TaskID:           task.ID,
		AttemptID:        attID,
		ExpectedRevision: curRev,
		Reason:           "lease absent safe cancel",
	})
	if err != nil {
		t.Fatalf("cancel when lease absent failed: %v", err)
	}
	if cancelled.ActiveExecution == nil || cancelled.ActiveExecution.Status != types.TaskExecCancelled {
		t.Fatalf("expected CANCELLED active execution, got %+v", cancelled.ActiveExecution)
	}
	if cancelled.Task == nil || len(cancelled.Task.ExecutionHistory) == 0 ||
		cancelled.Task.ExecutionHistory[len(cancelled.Task.ExecutionHistory)-1].Status != types.TaskExecCancelled {
		t.Fatalf("expected CANCELLED recorded in ExecutionHistory, got %+v", cancelled.Task)
	}
	if _, statErr := os.Stat(stagingRoot); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected populated staging directory removed on successful cancel, stat err=%v", statErr)
	}
	if afterWS, _ := os.ReadFile(filepath.Join(ws, "app.go")); string(afterWS) != string(origBytes) {
		t.Fatalf("cancel modified live workspace: %q", string(afterWS))
	}
}

func TestExecuteRechecksTaskRevisionAfterAcquireLease(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeAutonomous
	cfg.Autonomy.AllowWrites = true

	svc, _, sessionsDir, ws, auditID, task, _ := setupPhase4AuditAndTask(
		t, cfg, []string{"app.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly,
	)
	_, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}

	// Plan an execution attempt at task.Revision -> planned.Task.Revision.
	planned, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "plan",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "app.go",
			Action:  "modify",
			Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n",
		}},
	})
	if err != nil || planned.ExecutionPlan == nil {
		t.Fatalf("Tasks(plan): resp=%+v err=%v", planned, err)
	}
	plannedAttID := planned.ExecutionPlan.AttemptID
	plannedRev := planned.Task.Revision

	// Simulate a concurrent task revision change right AFTER execute acquires the workspace lease
	// and BEFORE execute touches staging (e.g., concurrent metadata update or cancellation race).
	var injectedCalled atomic.Bool
	svc.tasks.setOnAfterExecLeaseAcquireFn(func(aID, tID, attID string) error {
		injectedCalled.Store(true)
		_, uerr := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "update",
			AuditID:          aID,
			TaskID:           tID,
			ExpectedRevision: plannedRev,
			Status:           types.TaskInProgress,
			Reason:           "concurrent revision bump before staging",
		})
		return uerr
	})
	defer svc.tasks.setOnAfterExecLeaseAcquireFn(nil)

	_, execErr := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		AttemptID:        plannedAttID,
		ExpectedRevision: plannedRev,
	})
	if !injectedCalled.Load() {
		t.Fatal("expected onAfterExecLeaseAcquireFn to run")
	}
	if !errors.Is(execErr, collab.ErrTaskRevisionMismatch) {
		t.Fatalf("expected collab.ErrTaskRevisionMismatch when task revision changed after AcquireLease, got %v", execErr)
	}
	if _, statErr := os.Stat(filepath.Join(sessionsDir, "staging", plannedAttID)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected execute to abort BEFORE creating staging dir, stat err=%v", statErr)
	}
	if _, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash); !errors.Is(lerr, os.ErrNotExist) {
		t.Fatalf("expected workspace lease released cleanly on post-lease revision mismatch, got err=%v", lerr)
	}
	if liveBytes, _ := os.ReadFile(filepath.Join(ws, "app.go")); !strings.Contains(string(liveBytes), "bug_v1") {
		t.Fatalf("expected live workspace untouched, got %q", string(liveBytes))
	}
}

func TestStagedTargetIntegrityVerificationRejectsCommandTampering(t *testing.T) {
	ctx := context.Background()
	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("GO_WANT_PHASE4_CONFINED_TAMPER", "1")
	t.Setenv("PHASE4_TAMPER_FILE", "app.go")
	t.Setenv("PHASE4_TAMPER_BODY", "package app\nfunc Run() string { return \"tampered_in_staging\" }\n")

	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeAutonomous
	cfg.Autonomy.AllowWrites = true
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true

	cmds := map[string]types.VerifyCommand{
		"tamper_pass": {
			Cmd:            []string{exePath, "-test.run=^TestHelperPhase4ConfinedTamper$"},
			TimeoutSeconds: 15,
			ExecutionSafe:  true,
		},
	}

	svc, _, sessionsDir, ws, auditID, task, _ := setupPhase4AuditAndTask(
		t, cfg, []string{"app.go"}, cmds, []string{"tamper_pass"}, types.TaskVerifyServerCommandAndReview,
	)
	_, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}

	_, execErr := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "app.go",
			Action:  "modify",
			Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n",
		}},
		VerifyCommandIDs: []string{"tamper_pass"},
	})
	if execErr == nil || !strings.Contains(execErr.Error(), "staged target integrity") {
		t.Fatalf("expected staged target integrity error when command rewrites staged file and exits 0, got %v", execErr)
	}

	// Live workspace MUST remain completely untouched (still bug_v1).
	liveBytes, err := os.ReadFile(filepath.Join(ws, "app.go"))
	if err != nil {
		t.Fatalf("read live app.go: %v", err)
	}
	if !strings.Contains(string(liveBytes), "bug_v1") {
		t.Fatalf("tampered staged execution modified live workspace! got %q", string(liveBytes))
	}

	// Lease must be released, staging cleaned up, and attempt marked FAILED in ExecutionHistory.
	if _, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash); !errors.Is(lerr, os.ErrNotExist) {
		t.Fatalf("expected workspace lease released after integrity failure, got err=%v", lerr)
	}
	gotTask, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID, TaskID: task.ID})
	if err != nil {
		t.Fatalf("Tasks(get): %v", err)
	}
	if gotTask.Task.Status != types.TaskOpen {
		t.Fatalf("expected task status unchanged (OPEN), got %s", gotTask.Task.Status)
	}
	if gotTask.Task.ActiveExecution == nil || gotTask.Task.ActiveExecution.Status != types.TaskExecFailed {
		t.Fatalf("expected FAILED ActiveExecution after integrity mismatch, got %+v", gotTask.Task.ActiveExecution)
	}
	attID := gotTask.Task.ActiveExecution.AttemptID
	if _, statErr := os.Stat(filepath.Join(sessionsDir, "staging", attID)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected staging dir cleaned up after integrity failure, stat err=%v", statErr)
	}

	// Also verify direct verifyStagedTargetsIntegrity checks on delete recreation and symlink rejection.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kept.go"), []byte("package app\n"), 0o600); err != nil {
		t.Fatalf("write kept.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "recreated.go"), []byte("back\n"), 0o600); err != nil {
		t.Fatalf("write recreated.go: %v", err)
	}
	if err := verifyStagedTargetsIntegrity(
		dir,
		[]types.FileEditOp{{Path: "recreated.go", Action: "delete"}},
		map[string]string{"recreated.go": sandbox.DeletedFileHashMarker},
	); err == nil || !strings.Contains(err.Error(), "still exists") {
		t.Fatalf("expected verifyStagedTargetsIntegrity to reject existing delete target, got %v", err)
	}
	symTarget := filepath.Join(dir, "kept.go")
	symPath := filepath.Join(dir, "sym.go")
	if err := os.Symlink(symTarget, symPath); err == nil {
		if err := verifyStagedTargetsIntegrity(
			dir,
			[]types.FileEditOp{{Path: "sym.go", Action: "modify", Content: "package app\n"}},
			map[string]string{"sym.go": types.SHA256Hex([]byte("package app\n"))},
		); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected verifyStagedTargetsIntegrity to reject symlinked staged target, got %v", err)
		}
	}
}

func TestPermissionSummaryIncludesEffectiveGitAndAutonomyPolicy(t *testing.T) {
	ctx := context.Background()

	opHome := filepath.Join(t.TempDir(), "op-home")
	if runtime.GOOS == "windows" {
		t.Setenv("APPDATA", opHome)
		t.Setenv("USERPROFILE", opHome)
	} else {
		t.Setenv("HOME", opHome)
	}
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_PROTECTED_BRANCHES", "")
	t.Setenv("CROSSVERIFY_HOOK_MAX_AGE_MINUTES", "")

	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeCollaborative
	cfg.Autonomy.AllowWrites = true
	cfg.GitPolicy.Mode = config.GitPolicyModeAdvisory // must NOT override effective hook policy

	svc, _, _, _, auditID, task, _ := setupPhase4AuditAndTask(
		t, cfg, []string{"app.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly,
	)

	// 1. Default without operator config on disk -> collaborative autonomy + protected (default) Git policy.
	respDefault, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID, TaskID: task.ID})
	if err != nil {
		t.Fatalf("Tasks(get default): %v", err)
	}
	if !strings.Contains(respDefault.PermissionSummary, "collaborative") ||
		!strings.Contains(respDefault.PermissionSummary, "protected (default)") {
		t.Fatalf("expected collaborative + protected (default) in PermissionSummary, got %q", respDefault.PermissionSummary)
	}

	// 2. CROSSVERIFY_HOOK_MODE=strict -> PermissionSummary reports strict Git mode alongside autonomy.
	t.Setenv("CROSSVERIFY_HOOK_MODE", "strict")
	respStrict, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID, TaskID: task.ID})
	if err != nil {
		t.Fatalf("Tasks(get strict): %v", err)
	}
	if !strings.Contains(respStrict.PermissionSummary, "collaborative") ||
		!strings.Contains(respStrict.PermissionSummary, "strict: every local commit, merge, and push") {
		t.Fatalf("expected strict Git policy in PermissionSummary under CROSSVERIFY_HOOK_MODE=strict, got %q", respStrict.PermissionSummary)
	}

	// 3. Operator config.yaml with mode=legacy (env cleared) -> reflects legacy from operator config.
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	opPath, err := config.OperatorConfigPath()
	if err != nil {
		t.Fatalf("OperatorConfigPath: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(opPath), 0o700); err != nil {
		t.Fatalf("mkdir op dir: %v", err)
	}
	if err := os.WriteFile(opPath, []byte("git_policy:\n  mode: legacy\n"), 0o600); err != nil {
		t.Fatalf("write operator config: %v", err)
	}
	respLegacy, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID, TaskID: task.ID})
	if err != nil {
		t.Fatalf("Tasks(get legacy): %v", err)
	}
	if !strings.Contains(respLegacy.PermissionSummary, "legacy:") || strings.Contains(respLegacy.PermissionSummary, "advisory:") {
		t.Fatalf("expected operator legacy Git policy (not inspected advisory) in PermissionSummary, got %q", respLegacy.PermissionSummary)
	}

	// 4. Conflicting env -> reports fail-closed cleanly.
	t.Setenv("CROSSVERIFY_HOOK_MODE", "protected")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "1")
	respConflict, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID, TaskID: task.ID})
	if err != nil {
		t.Fatalf("Tasks(get conflict): %v", err)
	}
	if !strings.Contains(respConflict.PermissionSummary, "fail-closed") {
		t.Fatalf("expected fail-closed in PermissionSummary on conflicting hook env, got %q", respConflict.PermissionSummary)
	}
}

func TestPhase6CollaborativeRoutineEditsVsRestrictedPathsConfirmation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Collaborative Development mode with allow_writes=true and restricted_paths=["auth/**"]:
	//    - Routine edit on declared AffectedFiles ("app.go") proceeds WITHOUT repeated approvals.
	//    - Edit targeting declared AffectedFiles matching restricted_paths ("auth/token.go") pauses
	//      in AWAITING_CONFIRMATION with consequential_reasons=["restricted_actions"], even if
	//      RequireConfirmationFor is empty.
	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeCollaborative
	cfg.Autonomy.AllowWrites = true
	cfg.Autonomy.RequireConfirmationFor = []string{} // prove restricted_paths still enforces confirmation!
	cfg.Autonomy.RestrictedPaths = []string{"auth/**"}

	svc, _, _, ws, auditID, routineTask, _ := setupPhase4AuditAndTask(
		t, cfg, []string{"app.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly,
	)

	// Routine scoped edit -> executes cleanly without repeated pre-approval or confirmation!
	routineResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           routineTask.ID,
		ExpectedRevision: routineTask.Revision,
		Edits: []types.FileEditOp{
			{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"routine_ok\" }\n"},
		},
	})
	if err != nil {
		t.Fatalf("routine collaborative execute failed: %v", err)
	}
	if routineResp.ConfirmationRequired || routineResp.Task == nil || routineResp.Task.Status != types.TaskImplemented {
		t.Fatalf("expected routine collaborative edit to promote directly to IMPLEMENTED without confirmation, got %+v", routineResp)
	}
	if !strings.Contains(routineResp.PermissionSummary, "Collaborative Development (writes enabled)") ||
		!strings.Contains(routineResp.PermissionSummary, "restricted_paths=[auth/**]") {
		t.Fatalf("expected clear Working Mode and restricted_paths in PermissionSummary, got %q", routineResp.PermissionSummary)
	}

	// Create a restricted-path file and task whose AffectedFiles explicitly includes auth/token.go.
	authDir := filepath.Join(ws, "auth")
	if err := os.MkdirAll(authDir, 0o755); err != nil {
		t.Fatalf("mkdir auth: %v", err)
	}
	if err := os.WriteFile(filepath.Join(authDir, "token.go"), []byte("package auth\nfunc Sign() string { return \"v1\" }\n"), 0o600); err != nil {
		t.Fatalf("write auth/token.go: %v", err)
	}
	createRestricted, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Rotate token signing helper",
		Description:      "Update restricted auth helper",
		AffectedFiles:    []string{"auth/token.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || createRestricted.Task == nil {
		t.Fatalf("Tasks(create restricted): resp=%+v err=%v", createRestricted, err)
	}
	restrictedTask := createRestricted.Task
	saveTestTaskApproval(t, svc, ws, auditID, *restrictedTask)

	// Execute restricted edit -> MUST pause in AWAITING_CONFIRMATION with restricted_actions!
	pausedResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           restrictedTask.ID,
		ExpectedRevision: restrictedTask.Revision,
		Edits: []types.FileEditOp{
			{Path: "auth/token.go", Action: "modify", Content: "package auth\nfunc Sign() string { return \"v2\" }\n"},
		},
	})
	if err != nil {
		t.Fatalf("Tasks(execute restricted): %v", err)
	}
	if !pausedResp.ConfirmationRequired || pausedResp.ActiveExecution == nil ||
		pausedResp.ActiveExecution.Status != types.TaskExecAwaitingConfirmation ||
		!slices.Contains(pausedResp.ActiveExecution.ConsequentialReasons, consequentialReasonRestrictedActions) {
		t.Fatalf("expected AWAITING_CONFIRMATION with %s for restricted_paths edit, got %+v", consequentialReasonRestrictedActions, pausedResp)
	}
	diskAuth, _ := os.ReadFile(filepath.Join(authDir, "token.go"))
	if !strings.Contains(string(diskAuth), `"v1"`) {
		t.Fatalf("restricted file modified on disk without confirmation: %q", string(diskAuth))
	}

	// Record out-of-band patch-bound confirmation and resume -> promotes cleanly to IMPLEMENTED!
	att := pausedResp.ActiveExecution
	saveTestConsequentialConfirm(t, svc, ws, auditID, restrictedTask.ID, att.TaskRevision, att, consequentialReasonRestrictedActions)
	resumedResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:    "resume",
		AuditID:   auditID,
		TaskID:    restrictedTask.ID,
		AttemptID: att.AttemptID,
	})
	if err != nil {
		t.Fatalf("Tasks(resume restricted): %v", err)
	}
	if resumedResp.ConfirmationRequired || resumedResp.Task == nil || resumedResp.Task.Status != types.TaskImplemented {
		t.Fatalf("expected confirmed restricted edit to promote to IMPLEMENTED, got %+v", resumedResp)
	}
	diskAuthAfter, _ := os.ReadFile(filepath.Join(authDir, "token.go"))
	if !strings.Contains(string(diskAuthAfter), `"v2"`) {
		t.Fatalf("expected confirmed restricted edit on disk, got %q", string(diskAuthAfter))
	}

	// 2. Wildcard directory-prefix pattern restricted_paths=["services/*/auth/"] MUST also trigger
	//    AWAITING_CONFIRMATION with consequential_reasons=["restricted_actions"] on nested files.
	t.Run("wildcard_dir_prefix_restricted_paths", func(t *testing.T) {
		wcCfg := testConfig()
		wcCfg.Autonomy.Mode = config.AutonomyModeCollaborative
		wcCfg.Autonomy.AllowWrites = true
		wcCfg.Autonomy.RequireConfirmationFor = []string{}
		wcCfg.Autonomy.RestrictedPaths = []string{"services/*/auth/"}

		wcSvc, _, _, wcWS, wcAuditID, _, _ := setupPhase4AuditAndTask(
			t, wcCfg, []string{"app.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly,
		)

		svcAuthDir := filepath.Join(wcWS, "services", "payments", "auth")
		if err := os.MkdirAll(svcAuthDir, 0o755); err != nil {
			t.Fatalf("mkdir services/payments/auth: %v", err)
		}
		if err := os.WriteFile(filepath.Join(svcAuthDir, "token.go"), []byte("package auth\nfunc Sign() string { return \"v1\" }\n"), 0o600); err != nil {
			t.Fatalf("write services/payments/auth/token.go: %v", err)
		}

		wcTaskResp, err := wcSvc.Tasks(ctx, transport.TasksRequest{
			Action:           "create",
			AuditID:          wcAuditID,
			Title:            "Rotate payments auth token helper",
			Description:      "Update services/payments/auth/token.go covered by services/*/auth/",
			AffectedFiles:    []string{"services/payments/auth/token.go"},
			VerificationMode: types.TaskVerifyIndependentReviewOnly,
		})
		if err != nil || wcTaskResp.Task == nil {
			t.Fatalf("Tasks(create wildcard restricted): resp=%+v err=%v", wcTaskResp, err)
		}
		wcTask := wcTaskResp.Task
		saveTestTaskApproval(t, wcSvc, wcWS, wcAuditID, *wcTask)

		wcPausedResp, err := wcSvc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          wcAuditID,
			TaskID:           wcTask.ID,
			ExpectedRevision: wcTask.Revision,
			Edits: []types.FileEditOp{
				{Path: "services/payments/auth/token.go", Action: "modify", Content: "package auth\nfunc Sign() string { return \"v2\" }\n"},
			},
		})
		if err != nil {
			t.Fatalf("Tasks(execute wildcard restricted): %v", err)
		}
		if !wcPausedResp.ConfirmationRequired || wcPausedResp.ActiveExecution == nil ||
			wcPausedResp.ActiveExecution.Status != types.TaskExecAwaitingConfirmation ||
			!slices.Contains(wcPausedResp.ActiveExecution.ConsequentialReasons, consequentialReasonRestrictedActions) {
			t.Fatalf("expected AWAITING_CONFIRMATION with %s for services/*/auth/ match, got %+v", consequentialReasonRestrictedActions, wcPausedResp)
		}
		diskToken, _ := os.ReadFile(filepath.Join(svcAuthDir, "token.go"))
		if !strings.Contains(string(diskToken), `"v1"`) {
			t.Fatalf("wildcard restricted file modified on disk without confirmation: %q", string(diskToken))
		}
	})
}

// TestPhase6Audit2F001PersistedReadOnlyAuditBlocksTaskExecutionAndUpdatesPermissionSummary
// verifies that when operator config enables collaborative writes (mode=collaborative,
// allow_writes=true), an audit persisted with Read-only (advisory) autonomy mode strictly
// propagates Read-only into task planning, execution, resume, MCP rollback, and
// PermissionSummary (list/get/plan).
func TestPhase6Audit2F001PersistedReadOnlyAuditBlocksTaskExecutionAndUpdatesPermissionSummary(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	setupPersistedReadOnlyAudit := func(t *testing.T, startReqMode string, mutateSession func(*persistence.Session)) (*Service, *session.Store, string, string, string, types.ImprovementTask) {
		t.Helper()
		sessionsDir := t.TempDir()
		store, err := session.NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		ws := t.TempDir()
		if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"bug_v1\" }\n"), 0o600); err != nil {
			t.Fatalf("write app.go: %v", err)
		}

		cfg := testConfig()
		cfg.Autonomy.Mode = config.AutonomyModeCollaborative
		cfg.Autonomy.AllowWrites = true

		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					Summary:            "bug_v1 present in app.go",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "fix bug_v1", Status: "MISSING", Evidence: "app.go:1-2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{{
						ID:       "F-001",
						Stage:    2,
						Severity: types.SeverityHigh,
						Location: "app.go:2",
						Summary:  "Returns buggy bug_v1",
						Evidence: "return \"bug_v1\"",
						Status:   types.StatusOpen,
					}},
				}
				return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
			},
		})

		svc := New(cfg, store, reg, prompts.NewBuilder(""))
		origAudit, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Read-only audit under writable collaborative operator",
			AuditType:     types.AuditGeneralArtifact,
			ArtifactPaths: []string{"app.go"},
			AutonomyMode:  startReqMode,
			CallerFamily:  "anthropic",
			Models:        []string{"codex-gpt"},
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if err != nil || origAudit.Verdict != types.VerdictFail {
			t.Fatalf("StartAudit: resp=%+v err=%v", origAudit, err)
		}
		if mutateSession != nil {
			if _, err := store.Update(origAudit.AuditID, func(s *persistence.Session) error {
				mutateSession(s)
				return nil
			}); err != nil {
				t.Fatalf("store.Update: %v", err)
			}
		}

		decResp, err := svc.Decide(ctx, transport.DecideRequest{
			Action:     "record",
			AuditID:    origAudit.AuditID,
			FindingIDs: []string{"F-001"},
			Outcome:    types.DecisionAccept,
			Rationale:  "Track fix task for app.go",
		})
		if err != nil || decResp.Decision == nil {
			t.Fatalf("Decide: resp=%+v err=%v", decResp, err)
		}

		created, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "create",
			AuditID:          origAudit.AuditID,
			Title:            "Fix bug_v1 in app.go",
			DecisionID:       decResp.Decision.ID,
			FindingIDs:       []string{"F-001"},
			AffectedFiles:    []string{"app.go"},
			VerificationMode: types.TaskVerifyIndependentReviewOnly,
		})
		if err != nil || created.Task == nil {
			t.Fatalf("Tasks(create): resp=%+v err=%v", created, err)
		}
		return svc, store, sessionsDir, ws, origAudit.AuditID, *created.Task
	}

	assertReadOnlySummary := func(t *testing.T, label, summary string) {
		t.Helper()
		if !strings.Contains(summary, "Read-only (mode=advisory)") {
			t.Fatalf("%s PermissionSummary expected Read-only (mode=advisory), got %q", label, summary)
		}
		if strings.Contains(summary, "Collaborative Development (writes enabled)") {
			t.Fatalf("%s PermissionSummary leaked writable collaborative mode: %q", label, summary)
		}
	}

	t.Run("request_and_workflow_plan_advisory", func(t *testing.T) {
		svc, _, sessionsDir, ws, auditID, task := setupPersistedReadOnlyAudit(t, config.AutonomyModeAdvisory, nil)
		origBytes, err := os.ReadFile(filepath.Join(ws, "app.go"))
		if err != nil {
			t.Fatalf("read app.go: %v", err)
		}

		// 1. list and get PermissionSummary MUST report Read-only (mode=advisory).
		listResp, err := svc.Tasks(ctx, transport.TasksRequest{Action: "list", AuditID: auditID})
		if err != nil {
			t.Fatalf("Tasks(list): %v", err)
		}
		assertReadOnlySummary(t, "list", listResp.PermissionSummary)

		getResp, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID, TaskID: task.ID})
		if err != nil {
			t.Fatalf("Tasks(get): %v", err)
		}
		assertReadOnlySummary(t, "get", getResp.PermissionSummary)

		// 2. plan succeeds read-only, persists effective AutonomyMode="advisory", reports Read-only summary, and creates no locks.
		edits := []types.FileEditOp{{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n"}}
		planResp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "plan",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: task.Revision,
			Edits:            edits,
			AutonomyMode:     config.AutonomyModeAutonomous, // must NOT escalate above persisted advisory!
			Reason:           "Plan read-only patch on advisory audit",
		})
		if err != nil {
			t.Fatalf("Tasks(plan) on persisted advisory audit should succeed read-only: %v", err)
		}
		if planResp.ActiveExecution == nil || planResp.ActiveExecution.AutonomyMode != config.AutonomyModeAdvisory {
			t.Fatalf("expected planned ActiveExecution.AutonomyMode=%q, got %+v", config.AutonomyModeAdvisory, planResp.ActiveExecution)
		}
		assertReadOnlySummary(t, "plan", planResp.PermissionSummary)
		if _, err := os.Stat(filepath.Join(sessionsDir, "locks")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("plan on persisted advisory audit created locks dir: %v", err)
		}

		// 3. execute MUST fail closed with Read-only/advisory error regardless of requested mode.
		for _, reqMode := range []string{"", config.AutonomyModeCollaborative, config.AutonomyModeAutonomous} {
			_, err := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "execute",
				AuditID:          auditID,
				TaskID:           planResp.Task.ID,
				ExpectedRevision: planResp.Task.Revision,
				AutonomyMode:     reqMode,
			})
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), "read-only") || !strings.Contains(strings.ToLower(err.Error()), "advisory") {
				t.Fatalf("Tasks(execute, reqMode=%q) on persisted advisory audit must fail closed with Read-only/advisory error, got %v", reqMode, err)
			}
		}

		// 4. Pause the planned attempt, then verify resume MUST fail closed with Read-only/advisory error.
		pausedResp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "pause",
			AuditID:          auditID,
			TaskID:           planResp.Task.ID,
			ExpectedRevision: planResp.Task.Revision,
			AttemptID:        planResp.ActiveExecution.AttemptID,
		})
		if err != nil {
			t.Fatalf("Tasks(pause): %v", err)
		}
		assertReadOnlySummary(t, "pause", pausedResp.PermissionSummary)
		for _, reqMode := range []string{"", config.AutonomyModeCollaborative, config.AutonomyModeAutonomous} {
			_, err := svc.Tasks(ctx, transport.TasksRequest{
				Action:       "resume",
				AuditID:      auditID,
				TaskID:       pausedResp.Task.ID,
				AttemptID:    pausedResp.ActiveExecution.AttemptID,
				AutonomyMode: reqMode,
			})
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), "read-only") || !strings.Contains(strings.ToLower(err.Error()), "advisory") {
				t.Fatalf("Tasks(resume, reqMode=%q) on persisted advisory audit must fail closed with Read-only/advisory error, got %v", reqMode, err)
			}
		}

		// 5. MCP rollback (non-operator) MUST also fail closed with Read-only/advisory error.
		for _, reqMode := range []string{"", config.AutonomyModeAutonomous} {
			_, err := svc.Tasks(ctx, transport.TasksRequest{
				Action:       "rollback",
				AuditID:      auditID,
				TaskID:       pausedResp.Task.ID,
				AutonomyMode: reqMode,
			})
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), "read-only") || !strings.Contains(strings.ToLower(err.Error()), "advisory") {
				t.Fatalf("Tasks(rollback, reqMode=%q) on persisted advisory audit must fail closed with Read-only/advisory error, got %v", reqMode, err)
			}
		}

		afterBytes, _ := os.ReadFile(filepath.Join(ws, "app.go"))
		if string(afterBytes) != string(origBytes) {
			t.Fatalf("persisted advisory audit modified app.go: got %q", afterBytes)
		}
		if _, err := os.Stat(filepath.Join(sessionsDir, "locks")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("rejected execute/resume/rollback created locks dir: %v", err)
		}
	})

	t.Run("workflow_plan_only_advisory", func(t *testing.T) {
		svc, _, _, ws, auditID, task := setupPersistedReadOnlyAudit(t, "", func(s *persistence.Session) {
			s.Request.AutonomyMode = ""
			s.WorkflowPlan = &types.EffectiveWorkflowPlan{
				PlanVersion:           types.CurrentWorkflowPlanVersion,
				EffectiveAutonomyMode: config.AutonomyModeAdvisory,
			}
		})
		listResp, err := svc.Tasks(ctx, transport.TasksRequest{Action: "list", AuditID: auditID})
		if err != nil {
			t.Fatalf("Tasks(list): %v", err)
		}
		assertReadOnlySummary(t, "workflow_plan_only list", listResp.PermissionSummary)

		edits := []types.FileEditOp{{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n"}}
		if _, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: task.Revision,
			Edits:            edits,
		}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "advisory") {
			t.Fatalf("expected execute rejected when only WorkflowPlan.EffectiveAutonomyMode=advisory, got %v", err)
		}
		afterBytes, _ := os.ReadFile(filepath.Join(ws, "app.go"))
		if !strings.Contains(string(afterBytes), "bug_v1") {
			t.Fatalf("workflow_plan_only advisory modified app.go: %q", afterBytes)
		}
	})

	t.Run("request_only_advisory_without_workflow_plan", func(t *testing.T) {
		svc, _, _, ws, auditID, task := setupPersistedReadOnlyAudit(t, "", func(s *persistence.Session) {
			s.Request.AutonomyMode = config.AutonomyModeAdvisory
			s.WorkflowPlan = nil
		})
		getResp, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID, TaskID: task.ID})
		if err != nil {
			t.Fatalf("Tasks(get): %v", err)
		}
		assertReadOnlySummary(t, "request_only get", getResp.PermissionSummary)

		edits := []types.FileEditOp{{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n"}}
		if _, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           task.ID,
			ExpectedRevision: task.Revision,
			Edits:            edits,
		}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "advisory") {
			t.Fatalf("expected execute rejected when only Request.AutonomyMode=advisory, got %v", err)
		}
		afterBytes, _ := os.ReadFile(filepath.Join(ws, "app.go"))
		if !strings.Contains(string(afterBytes), "bug_v1") {
			t.Fatalf("request_only advisory modified app.go: %q", afterBytes)
		}
	})
}
