package orchestrator

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/persistence"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

// TestPhase10ObjectiveGrantHelperProbe acts as an isolated subprocess verify command that records
// a side-effect marker file ONLY if staged command execution is reached.
func TestPhase10ObjectiveGrantHelperProbe(t *testing.T) {
	if os.Getenv("GO_WANT_PHASE10_PROBE_HELPER") != "1" {
		return
	}
	if marker := strings.TrimSpace(os.Getenv("PHASE10_PROBE_MARKER_FILE")); marker != "" {
		_ = os.WriteFile(marker, []byte("executed"), 0o600)
	}
	os.Exit(0)
}

func savePhase10ObjectiveGrant(
	t *testing.T,
	svc *Service,
	ws string,
	defaultAuditID string,
	allowedAuditIDs []string,
	hostSessionID string,
	summary string,
	scopePaths []string,
	selectedOppIDs []string,
	ttl time.Duration,
) *types.ObjectiveGrantRecord {
	t.Helper()
	canonWS, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	now := time.Now().UTC()
	if ttl == 0 {
		ttl = 2 * time.Hour
	}
	expiresAt := now.Add(ttl)
	issuedAt := now
	if ttl < 0 {
		// Expired grant with a valid ExpiresAt > IssuedAt window in the past.
		issuedAt = now.Add(ttl - time.Hour)
		expiresAt = now.Add(ttl)
	}
	rec, err := svc.ExecutionLeaseStore().SaveObjectiveGrant(&types.ObjectiveGrantRecord{
		DefaultAuditID:         defaultAuditID,
		AllowedAuditIDs:        allowedAuditIDs,
		HostSessionID:          hostSessionID,
		WorkspaceHash:          wsHash,
		WorkspacePath:          canonWS,
		ObjectiveSummary:       summary,
		PromptDigest:           types.SHA256Hex([]byte(summary)),
		AllowedScopePaths:      scopePaths,
		SelectedOpportunityIDs: selectedOppIDs,
		IssuedBy:               "host_authenticated_launcher",
		HostFormat:             "codex",
		IssuedAt:               issuedAt,
		ExpiresAt:              expiresAt,
	})
	if err != nil {
		t.Fatalf("SaveObjectiveGrant: %v", err)
	}
	return rec
}

func seedPhase10GrantContainerAudit(t *testing.T, svc *Service, ws, auditID string) {
	t.Helper()
	now := time.Now().UTC()
	if err := svc.store.Save(&persistence.Session{
		AuditID:       auditID,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: ws,
		Status:        types.JobCompleted,
		LatestVerdict: types.VerdictFail,
		TotalRounds:   1,
		CreatedAt:     now,
		UpdatedAt:     now,
	}); err != nil {
		t.Fatalf("save container audit %s: %v", auditID, err)
	}
}

func writePhase10GrantTestFile(t *testing.T, ws, rel, content string) string {
	t.Helper()
	full := filepath.Join(ws, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", rel, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
	return full
}

func TestPhase10ObjectiveGrantMultiTaskExecuteAndResumeZeroApproval(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	for _, mode := range []string{config.AutonomyModeCollaborative, config.AutonomyModeAutonomous} {
		t.Run("mode_"+mode, func(t *testing.T) {
			cfg := testConfig()
			cfg.Autonomy.Mode = mode
			cfg.Autonomy.AllowWrites = true

			svc, _, _, ws, auditID, _, _ := setupPhase9TaskWorkspaceAndAudit(t, cfg, nil)
			svc.SetCallerSessionID("sess_owner_" + mode)

			writePhase10GrantTestFile(t, ws, "internal/auth/login.go", "package auth\nfunc Login() string { return \"v1\" }\n")
			writePhase10GrantTestFile(t, ws, "internal/auth/session.go", "package auth\nfunc Session() string { return \"v1\" }\n")

			grant := savePhase10ObjectiveGrant(
				t, svc, ws,
				auditID, nil,
				"sess_owner_"+mode,
				"Refactor login and session timeout handling in internal/auth",
				[]string{"internal/auth/**"},
				nil,
				2*time.Hour,
			)

			// Task 1: implicit container/audit binding (omitting ObjectiveGrantID).
			t1Resp, err := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "create",
				AuditID:          auditID,
				Title:            "Update login timeout logic",
				AffectedFiles:    []string{"internal/auth/login.go"},
				VerificationMode: types.TaskVerifyIndependentReviewOnly,
			})
			if err != nil || t1Resp.Task == nil {
				t.Fatalf("create task 1: resp=%+v err=%v", t1Resp, err)
			}
			if t1Resp.Task.TaskOriginClass != types.TaskOriginUserAuthorizedRequest ||
				t1Resp.Task.ObjectiveGrantID != grant.GrantID ||
				t1Resp.Task.ObjectiveSummary != grant.ObjectiveSummary ||
				!slices.Equal(t1Resp.Task.OriginScopeFiles, []string{"internal/auth/**"}) {
				t.Fatalf("unexpected task 1 lineage: %+v", t1Resp.Task)
			}

			// Task 2: explicit ObjectiveGrantID under the SAME grant, executed via plan -> pause -> resume.
			t2Resp, err := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "create",
				AuditID:          auditID,
				Title:            "Update session timeout logic",
				ObjectiveGrantID: grant.GrantID,
				AffectedFiles:    []string{"internal/auth/session.go"},
				VerificationMode: types.TaskVerifyIndependentReviewOnly,
			})
			if err != nil || t2Resp.Task == nil {
				t.Fatalf("create task 2: resp=%+v err=%v", t2Resp, err)
			}
			if t2Resp.Task.TaskOriginClass != types.TaskOriginUserAuthorizedRequest ||
				t2Resp.Task.ObjectiveGrantID != grant.GrantID {
				t.Fatalf("unexpected task 2 lineage: %+v", t2Resp.Task)
			}

			// Execute Task 1 directly with ZERO AWAITING_APPROVAL.
			exec1, err := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "execute",
				AuditID:          auditID,
				TaskID:           t1Resp.Task.ID,
				ExpectedRevision: t1Resp.Task.Revision,
				Edits: []types.FileEditOp{{
					Path:    "internal/auth/login.go",
					Action:  "modify",
					Content: "package auth\nfunc Login() string { return \"v2_timeout\" }\n",
				}},
			})
			if err != nil || exec1.Task == nil || exec1.Task.Status != types.TaskImplemented {
				t.Fatalf("expected task 1 to execute and promote to IMPLEMENTED with zero approval, got resp=%+v err=%v", exec1, err)
			}

			// Plan -> Pause -> Resume Task 2 with ZERO AWAITING_APPROVAL.
			plan2, err := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "plan",
				AuditID:          auditID,
				TaskID:           t2Resp.Task.ID,
				ExpectedRevision: t2Resp.Task.Revision,
				Edits: []types.FileEditOp{{
					Path:    "internal/auth/session.go",
					Action:  "modify",
					Content: "package auth\nfunc Session() string { return \"v2_timeout\" }\n",
				}},
				Reason: "stage session timeout update",
			})
			if err != nil || plan2.ActiveExecution == nil {
				t.Fatalf("plan task 2: resp=%+v err=%v", plan2, err)
			}
			pause2, err := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "pause",
				AuditID:          auditID,
				TaskID:           plan2.Task.ID,
				ExpectedRevision: plan2.Task.Revision,
				AttemptID:        plan2.ActiveExecution.AttemptID,
				Reason:           "pause before resume",
			})
			if err != nil || pause2.Task == nil {
				t.Fatalf("pause task 2: resp=%+v err=%v", pause2, err)
			}
			resume2, err := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "resume",
				AuditID:          auditID,
				TaskID:           pause2.Task.ID,
				ExpectedRevision: pause2.Task.Revision,
				AttemptID:        plan2.ActiveExecution.AttemptID,
			})
			if err != nil || resume2.Task == nil || resume2.Task.Status != types.TaskImplemented {
				t.Fatalf("expected task 2 resume to promote to IMPLEMENTED with zero approval, got resp=%+v err=%v", resume2, err)
			}
		})
	}
}

func TestPhase10ObjectiveGrantCrossSessionAndCrossAuditIsolation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeAutonomous
	cfg.Autonomy.AllowWrites = true

	svc, _, _, ws, auditA, _, _ := setupPhase9TaskWorkspaceAndAudit(t, cfg, nil)
	auditB := "aud_unrelated_phase10_b"
	seedPhase10GrantContainerAudit(t, svc, ws, auditB)

	grant := savePhase10ObjectiveGrant(
		t, svc, ws,
		auditA, nil,
		"sess_alpha",
		"Authorized only for auditA in sess_alpha",
		[]string{"app.go"},
		nil,
		2*time.Hour,
	)

	// 1. Mismatched caller session on auditA:
	//    - Implicit lookup MUST NOT auto-bind sess_alpha's grant (falls back to unclassified_agent -> AWAITING_APPROVAL).
	//    - Explicit ObjectiveGrantID MUST fail closed on create!
	svc.SetCallerSessionID("sess_beta")

	implicitOtherSess, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditA,
		Title:            "Cross-session implicit create attempt",
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || implicitOtherSess.Task == nil {
		t.Fatalf("implicit cross-session create should succeed as unclassified_agent, got resp=%+v err=%v", implicitOtherSess, err)
	}
	if implicitOtherSess.Task.TaskOriginClass != types.TaskOriginUnclassifiedAgent || implicitOtherSess.Task.ObjectiveGrantID != "" {
		t.Fatalf("F-001 violation: cross-session caller auto-bound grant! got %+v", implicitOtherSess.Task)
	}
	_, execErr := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditA,
		TaskID:           implicitOtherSess.Task.ID,
		ExpectedRevision: implicitOtherSess.Task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "app.go",
			Action:  "modify",
			Content: "package app\nfunc Run() string { return \"hijack_sess\" }\n",
		}},
	})
	if execErr == nil || !strings.Contains(execErr.Error(), "AWAITING_APPROVAL") {
		t.Fatalf("expected AWAITING_APPROVAL for cross-session unclassified task, got %v", execErr)
	}

	if _, explicitErr := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditA,
		Title:            "Cross-session explicit grant steal attempt",
		ObjectiveGrantID: grant.GrantID,
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	}); explicitErr == nil || !errors.Is(explicitErr, session.ErrInvalidObjectiveGrant) {
		t.Fatalf("expected ErrInvalidObjectiveGrant on explicit cross-session create, got %v", explicitErr)
	}

	// 2. Owner session creates a valid task under grant, then a DIFFERENT session tries to execute it -> AWAITING_APPROVAL!
	svc.SetCallerSessionID("sess_alpha")
	ownerTask, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditA,
		Title:            "Owner task in sess_alpha",
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || ownerTask.Task == nil || ownerTask.Task.TaskOriginClass != types.TaskOriginUserAuthorizedRequest {
		t.Fatalf("owner task create: resp=%+v err=%v", ownerTask, err)
	}
	svc.SetCallerSessionID("sess_beta")
	_, stealExecErr := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditA,
		TaskID:           ownerTask.Task.ID,
		ExpectedRevision: ownerTask.Task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "app.go",
			Action:  "modify",
			Content: "package app\nfunc Run() string { return \"hijack_owner_task\" }\n",
		}},
	})
	if stealExecErr == nil || !strings.Contains(stealExecErr.Error(), "AWAITING_APPROVAL") || !strings.Contains(stealExecErr.Error(), "host session") {
		t.Fatalf("expected AWAITING_APPROVAL citing host session mismatch, got %v", stealExecErr)
	}

	// 3. Same owner session (sess_alpha), UNRELATED audit_id (auditB) on same workspace:
	//    - Implicit create MUST NOT auto-bind auditA's grant!
	//    - Explicit ObjectiveGrantID targeting auditB MUST fail closed!
	svc.SetCallerSessionID("sess_alpha")
	unrelatedImplicit, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditB,
		Title:            "Unrelated audit implicit create",
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || unrelatedImplicit.Task == nil {
		t.Fatalf("unrelated audit create: resp=%+v err=%v", unrelatedImplicit, err)
	}
	if unrelatedImplicit.Task.TaskOriginClass != types.TaskOriginUnclassifiedAgent || unrelatedImplicit.Task.ObjectiveGrantID != "" {
		t.Fatalf("F-001 violation: unrelated audit auto-bound workspace grant! got %+v", unrelatedImplicit.Task)
	}
	if _, unrelatedExecErr := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditB,
		TaskID:           unrelatedImplicit.Task.ID,
		ExpectedRevision: unrelatedImplicit.Task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "app.go",
			Action:  "modify",
			Content: "package app\nfunc Run() string { return \"hijack_audit\" }\n",
		}},
	}); unrelatedExecErr == nil || !strings.Contains(unrelatedExecErr.Error(), "AWAITING_APPROVAL") {
		t.Fatalf("expected AWAITING_APPROVAL for unrelated audit task, got %v", unrelatedExecErr)
	}

	if _, unrelatedExplicitErr := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditB,
		Title:            "Unrelated audit explicit grant attempt",
		ObjectiveGrantID: grant.GrantID,
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	}); unrelatedExplicitErr == nil || !errors.Is(unrelatedExplicitErr, session.ErrInvalidObjectiveGrant) {
		t.Fatalf("expected ErrInvalidObjectiveGrant when passing grant to unauthorized audit_id, got %v", unrelatedExplicitErr)
	}
}

func TestPhase10ObjectiveGrantSingleStepUserSelectedOpportunityVsUnselected(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeCollaborative
	cfg.Autonomy.AllowWrites = true

	svc, _, _, ws, auditID, _, _ := setupPhase9TaskWorkspaceAndAudit(t, cfg, nil)
	svc.SetCallerSessionID("sess_opp")

	const selectedOppID = "disc:product_opportunities:surface:pkg/billing"
	grant := savePhase10ObjectiveGrant(
		t, svc, ws,
		auditID, nil,
		"sess_opp",
		"Implement user-selected billing surface opportunity",
		[]string{"pkg/billing/**"},
		[]string{selectedOppID},
		2*time.Hour,
	)

	// 1. User-selected optional opportunity (tested with improve:-prefixed canonical form too)
	//    upgrades in ONE step to user_authorized_request with ZERO redundant second approval!
	selResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:                     "create",
		AuditID:                    auditID,
		Title:                      "Implement selected billing surface",
		SourceOpportunityID:        "improve:" + selectedOppID,
		OptionalProductOpportunity: true, // even if caller sets true, explicit user selection upgrades cleanly
		AffectedFiles:              []string{"pkg/billing/invoice.go"},
		VerificationMode:           types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || selResp.Task == nil {
		t.Fatalf("create selected opportunity task: resp=%+v err=%v", selResp, err)
	}
	if selResp.Task.TaskOriginClass != types.TaskOriginUserAuthorizedRequest ||
		selResp.Task.ObjectiveGrantID != grant.GrantID ||
		selResp.Task.ObjectiveSummary != grant.ObjectiveSummary ||
		!selResp.Task.UserSelectedOpportunity ||
		selResp.Task.OptionalProductOpportunity ||
		selResp.Task.SourceOpportunityID != "improve:"+selectedOppID ||
		selResp.Task.RecommendationBucket != types.BucketProductOpportunity {
		t.Fatalf("unexpected single-step selected opportunity task fields: %+v", selResp.Task)
	}

	execSel, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           selResp.Task.ID,
		ExpectedRevision: selResp.Task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "pkg/billing/invoice.go",
			Action:  "modify",
			Content: "package billing\n\nfunc FormatInvoice() string { return \"selected_v2\" }\n",
		}},
	})
	if err != nil || execSel.Task == nil || execSel.Task.Status != types.TaskImplemented {
		t.Fatalf("expected user-selected opportunity to execute with zero second approval, got resp=%+v err=%v", execSel, err)
	}

	// 2. Unselected optional opportunity (different ID or OptionalProductOpportunity without matching SelectedOpportunityIDs)
	//    MUST stay optional_product_opportunity and require --opt-in-optional AWAITING_APPROVAL even under the same active grant!
	unselResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:                     "create",
		AuditID:                    auditID,
		Title:                      "Unselected optional UX idea",
		SourceOpportunityID:        "disc:product_opportunities:unselected_feature",
		OptionalProductOpportunity: true,
		AffectedFiles:              []string{"pkg/billing/extra.go"},
		VerificationMode:           types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || unselResp.Task == nil {
		t.Fatalf("create unselected opportunity task: resp=%+v err=%v", unselResp, err)
	}
	if unselResp.Task.TaskOriginClass != types.TaskOriginOptionalProductOpportunity ||
		!unselResp.Task.OptionalProductOpportunity ||
		unselResp.Task.UserSelectedOpportunity ||
		unselResp.Task.ObjectiveGrantID != "" {
		t.Fatalf("expected unselected optional opportunity to stay optional_product_opportunity, got %+v", unselResp.Task)
	}
	_, unselExecErr := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           unselResp.Task.ID,
		ExpectedRevision: unselResp.Task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "pkg/billing/extra.go",
			Action:  "modify",
			Content: "package billing\n\nfunc Extra() string { return \"unselected_hijack\" }\n",
		}},
	})
	if unselExecErr == nil || !strings.Contains(unselExecErr.Error(), "AWAITING_APPROVAL") || !strings.Contains(unselExecErr.Error(), "--opt-in-optional") {
		t.Fatalf("expected AWAITING_APPROVAL (--opt-in-optional) for unselected optional opportunity, got %v", unselExecErr)
	}
}

func TestPhase10ObjectiveGrantUnclassifiedAndScopeExpansionAndF016(t *testing.T) {
	ctx := context.Background()
	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	markerDir := t.TempDir()
	markerFile := filepath.Join(markerDir, "p10_scope_probe.txt")
	t.Setenv("GO_WANT_PHASE10_PROBE_HELPER", "1")
	t.Setenv("PHASE10_PROBE_MARKER_FILE", markerFile)

	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeAutonomous
	cfg.Autonomy.AllowWrites = true
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true

	trustedCmds := map[string]types.VerifyCommand{
		"probe_cmd": {
			Cmd:            []string{exePath, "-test.run=^TestPhase10ObjectiveGrantHelperProbe$"},
			TimeoutSeconds: 15,
			ExecutionSafe:  true,
		},
	}

	svc, _, _, ws, auditID, _, _ := setupPhase9TaskWorkspaceAndAudit(t, cfg, trustedCmds)
	writePhase10GrantTestFile(t, ws, "internal/auth/a.go", "package auth\nfunc A() string { return \"a1\" }\n")
	writePhase10GrantTestFile(t, ws, "internal/auth/b.go", "package auth\nfunc B() string { return \"b1\" }\n")
	writePhase10GrantTestFile(t, ws, "internal/billing/c.go", "package billing\nfunc C() string { return \"c1\" }\n")

	assertMarkerAbsent := func(label string) {
		t.Helper()
		if _, serr := os.Stat(markerFile); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("%s: staged probe_cmd ran before approval gate! stat=%v", label, serr)
		}
	}

	// 1. Genuinely unclassified_agent (no grant) -> AWAITING_APPROVAL before staged command.
	unclassResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Unclassified task with no grant",
		AffectedFiles:    []string{"internal/auth/a.go"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"probe_cmd"},
	})
	if err != nil || unclassResp.Task == nil || unclassResp.Task.TaskOriginClass != types.TaskOriginUnclassifiedAgent {
		t.Fatalf("expected unclassified_agent with no grant, got resp=%+v err=%v", unclassResp, err)
	}
	_, err = svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           unclassResp.Task.ID,
		ExpectedRevision: unclassResp.Task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "internal/auth/a.go",
			Action:  "modify",
			Content: "package auth\nfunc A() string { return \"unclass_v2\" }\n",
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") {
		t.Fatalf("expected AWAITING_APPROVAL for genuinely unclassified task, got %v", err)
	}
	assertMarkerAbsent("unclassified_no_grant")

	// 2. Grant scoped to internal/auth/**.
	svc.SetCallerSessionID("sess_scope")
	grant := savePhase10ObjectiveGrant(
		t, svc, ws,
		auditID, nil,
		"sess_scope",
		"Work scoped to internal/auth/**",
		[]string{"internal/auth/**"},
		nil,
		2*time.Hour,
	)

	// Creating a task declaring AffectedFiles outside grant.AllowedScopePaths -> unclassified_agent.
	oobCreate, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Out of grant scope task",
		AffectedFiles:    []string{"internal/billing/c.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || oobCreate.Task == nil || oobCreate.Task.TaskOriginClass != types.TaskOriginUnclassifiedAgent {
		t.Fatalf("expected out-of-grant-scope create -> unclassified_agent, got resp=%+v err=%v", oobCreate, err)
	}

	// Task created within grant scope for internal/auth/a.go -> user_authorized_request.
	scopedTaskResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Scoped auth task",
		AffectedFiles:    []string{"internal/auth/a.go"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"probe_cmd"},
	})
	if err != nil || scopedTaskResp.Task == nil || scopedTaskResp.Task.TaskOriginClass != types.TaskOriginUserAuthorizedRequest {
		t.Fatalf("expected user_authorized_request, got resp=%+v err=%v", scopedTaskResp, err)
	}
	scopedTask := scopedTaskResp.Task

	// 3. updateTask immutability & out-of-scope AffectedFiles rejection:
	//    - Swapping ObjectiveGrantID fails closed.
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           scopedTask.ID,
		ExpectedRevision: scopedTask.Revision,
		Status:           types.TaskInProgress,
		ObjectiveGrantID: "objg_deadbeef1234",
	}); err == nil || !strings.Contains(err.Error(), "immutable") {
		t.Fatalf("expected immutable objective_grant_id rejection on update, got %v", err)
	}
	//    - Mutating AffectedFiles outside grant.AllowedScopePaths fails closed with AWAITING_APPROVAL.
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           scopedTask.ID,
		ExpectedRevision: scopedTask.Revision,
		Status:           types.TaskInProgress,
		AffectedFiles:    []string{"internal/billing/c.go"},
	}); err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") {
		t.Fatalf("expected AWAITING_APPROVAL rejecting AffectedFiles expansion outside grant scope, got %v", err)
	}

	// 4. Silent edit beyond declared AffectedFiles (internal/auth/b.go) -> AWAITING_APPROVAL BEFORE staged commands!
	_, err = svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           scopedTask.ID,
		ExpectedRevision: scopedTask.Revision,
		Edits: []types.FileEditOp{{
			Path:    "internal/auth/b.go",
			Action:  "modify",
			Content: "package auth\nfunc B() string { return \"silent_expand\" }\n",
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") {
		t.Fatalf("expected AWAITING_APPROVAL for silent edit beyond AffectedFiles, got %v", err)
	}
	assertMarkerAbsent("silent_beyond_affected")

	// 5. Silent edit beyond grant.AllowedScopePaths (internal/billing/c.go) -> AWAITING_APPROVAL BEFORE staged commands!
	//    Even on a task with empty AffectedFiles under the scoped grant!
	emptyAffResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Grant-scoped task without explicit affected_files",
		ObjectiveGrantID: grant.GrantID,
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"probe_cmd"},
	})
	if err != nil || emptyAffResp.Task == nil || emptyAffResp.Task.TaskOriginClass != types.TaskOriginUserAuthorizedRequest {
		t.Fatalf("create grant-scoped empty-affected task: resp=%+v err=%v", emptyAffResp, err)
	}
	_, err = svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           emptyAffResp.Task.ID,
		ExpectedRevision: emptyAffResp.Task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "internal/billing/c.go",
			Action:  "modify",
			Content: "package billing\nfunc C() string { return \"beyond_grant_scope\" }\n",
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") || !strings.Contains(err.Error(), "allowed_scope_paths") {
		t.Fatalf("expected AWAITING_APPROVAL citing allowed_scope_paths for edit beyond grant scope, got %v", err)
	}
	assertMarkerAbsent("silent_beyond_grant_scope")

	// 6. Explicitly approved Step 5 scope expansion (F-016) via TaskApprovalRecord covering internal/billing/c.go -> SUCCEEDS!
	savePhase9TaskApproval(t, svc, ws, auditID, emptyAffResp.Task, types.TaskOriginUserAuthorizedRequest, false, []string{"internal/billing/c.go"})
	expExec, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           emptyAffResp.Task.ID,
		ExpectedRevision: emptyAffResp.Task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "internal/billing/c.go",
			Action:  "modify",
			Content: "package billing\nfunc C() string { return \"approved_expansion_v2\" }\n",
		}},
	})
	if err != nil || expExec.Task == nil || expExec.Task.Status != types.TaskImplemented {
		t.Fatalf("F-016: expected explicitly approved Step 5 scope expansion to succeed, got resp=%+v err=%v", expExec, err)
	}
	if _, serr := os.Stat(markerFile); serr != nil {
		t.Fatalf("expected probe_cmd to run after F-016 expanded-scope approval, stat=%v", serr)
	}
	if gotBytes, _ := os.ReadFile(filepath.Join(ws, "internal", "billing", "c.go")); !strings.Contains(string(gotBytes), "approved_expansion_v2") {
		t.Fatalf("expected expanded-scope edit promoted to disk, got %q", string(gotBytes))
	}
}

func TestPhase10ObjectiveGrantWorkspaceWriteScopeCeilingAndRollbackF003(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Step A: Build workspace with allow_writes=true initially so we can promote an edit to app.go
	//         (creating a real PromotionIntent outside docs/**), then switch config to a path-restricted
	//         WorkspaceWriteGrant (allow_writes=false, authorized_workspaces=[{ws, AllowedScopePaths: ["docs/**"]}]).
	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeAutonomous
	cfg.Autonomy.AllowWrites = true

	svc, _, _, ws, auditID, decAcceptID, _ := setupPhase9TaskWorkspaceAndAudit(t, cfg, nil)
	writePhase10GrantTestFile(t, ws, "docs/guide.md", "# Guide v1\n")

	// Promote a verified_finding task on app.go BEFORE restricting workspace scope, so it has a real PromotionIntent on app.go.
	promotedAppTaskResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Fix app.go before scope restriction",
		FindingIDs:       []string{"F-001"},
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || promotedAppTaskResp.Task == nil {
		t.Fatalf("create app.go task: resp=%+v err=%v", promotedAppTaskResp, err)
	}
	promotedExec, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           promotedAppTaskResp.Task.ID,
		ExpectedRevision: promotedAppTaskResp.Task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "app.go",
			Action:  "modify",
			Content: "package app\nfunc Run() string { return \"promoted_v2\" }\n",
		}},
	})
	if err != nil || promotedExec.Task == nil || promotedExec.Task.Status != types.TaskImplemented {
		t.Fatalf("promote app.go task: resp=%+v err=%v", promotedExec, err)
	}

	// Now switch operator config to path-restricted WorkspaceWriteGrant: allow_writes=false, ONLY docs/** allowed!
	canonWS, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	cfg.Autonomy.AllowWrites = false
	cfg.Autonomy.AuthorizedWorkspaces = []config.WorkspaceWriteGrant{{
		WorkspacePath:     canonWS,
		WorkspaceHash:     wsHash,
		AllowedScopePaths: []string{"docs/**"},
		Note:              "docs-only scoped write grant",
	}}

	// Verify PermissionSummary reports workspace_grant + scope_paths=[docs/**]!
	getResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:  "get",
		AuditID: auditID,
		TaskID:  promotedExec.Task.ID,
	})
	if err != nil {
		t.Fatalf("Tasks(get): %v", err)
	}
	if !strings.Contains(getResp.PermissionSummary, "workspace_grant (scope_paths=[docs/**])") {
		t.Fatalf("expected PermissionSummary to reflect workspace_grant scope_paths=[docs/**], got %q", getResp.PermissionSummary)
	}

	// Verify ALL 3 authorized origins (verified_finding, accepted_decision, user_authorized_request) are BLOCKED outside docs/**,
	// EVEN WITH an explicit per-task TaskApprovalRecord!
	svc.SetCallerSessionID("sess_f003")
	savePhase10ObjectiveGrant(
		t, svc, ws,
		auditID, nil,
		"sess_f003",
		"Broad objective grant across whole workspace",
		nil,
		nil,
		2*time.Hour,
	)

	blockedCases := []struct {
		name       string
		wantOrigin string
		findingIDs []string
		decisionID string
	}{
		{"verified_finding", types.TaskOriginVerifiedFinding, []string{"F-001"}, ""},
		{"accepted_decision", types.TaskOriginAcceptedDecision, nil, decAcceptID},
		{"user_authorized_request", types.TaskOriginUserAuthorizedRequest, nil, ""},
	}
	for _, tc := range blockedCases {
		t.Run("blocks_"+tc.name+"_outside_docs", func(t *testing.T) {
			created, cerr := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "create",
				AuditID:          auditID,
				Title:            "Attempt write outside docs/** (" + tc.name + ")",
				FindingIDs:       tc.findingIDs,
				DecisionID:       tc.decisionID,
				AffectedFiles:    []string{"app.go"},
				VerificationMode: types.TaskVerifyIndependentReviewOnly,
			})
			if cerr != nil || created.Task == nil {
				t.Fatalf("create %s: resp=%+v err=%v", tc.name, created, cerr)
			}
			if created.Task.TaskOriginClass != tc.wantOrigin {
				t.Fatalf("expected origin=%q, got %q", tc.wantOrigin, created.Task.TaskOriginClass)
			}
			// Even with an explicit per-task TaskApprovalRecord covering app.go, workspace write scope is a hard ceiling!
			savePhase9TaskApproval(t, svc, ws, auditID, created.Task, tc.wantOrigin, false, []string{"app.go"})
			_, execErr := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "execute",
				AuditID:          auditID,
				TaskID:           created.Task.ID,
				ExpectedRevision: created.Task.Revision,
				Edits: []types.FileEditOp{{
					Path:    "app.go",
					Action:  "modify",
					Content: "package app\nfunc Run() string { return \"escape_docs\" }\n",
				}},
			})
			if execErr == nil || !strings.Contains(execErr.Error(), "workspace write scope denied") {
				t.Fatalf("F-003 violation: expected workspace write scope denied for %s, got %v", tc.name, execErr)
			}
		})
	}

	// Verify edits INSIDE docs/** SUCCEED under the WorkspaceWriteGrant (allow_writes=false) AND agent rollback inside docs/** succeeds!
	docsTaskResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Update docs/guide.md inside workspace grant",
		AffectedFiles:    []string{"docs/guide.md"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || docsTaskResp.Task == nil || docsTaskResp.Task.TaskOriginClass != types.TaskOriginUserAuthorizedRequest {
		t.Fatalf("create docs task: resp=%+v err=%v", docsTaskResp, err)
	}
	docsExec, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           docsTaskResp.Task.ID,
		ExpectedRevision: docsTaskResp.Task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "docs/guide.md",
			Action:  "modify",
			Content: "# Guide v2\n",
		}},
	})
	if err != nil || docsExec.Task == nil || docsExec.Task.Status != types.TaskImplemented {
		t.Fatalf("expected docs/guide.md edit to succeed under docs/** workspace grant, got resp=%+v err=%v", docsExec, err)
	}
	docsRB, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "rollback",
		AuditID:          auditID,
		TaskID:           docsExec.Task.ID,
		ExpectedRevision: docsExec.Task.Revision,
	})
	if err != nil || docsRB.ActiveExecution == nil || docsRB.ActiveExecution.Status != types.TaskExecRolledBack {
		t.Fatalf("expected agent rollback inside docs/** to succeed, got resp=%+v err=%v", docsRB, err)
	}
	if gotDocs, _ := os.ReadFile(filepath.Join(ws, "docs", "guide.md")); string(gotDocs) != "# Guide v1\n" {
		t.Fatalf("expected docs/guide.md restored to v1, got %q", string(gotDocs))
	}

	// Verify agent rollback on app.go (OUTSIDE docs/**) FAILS CLOSED before touching disk,
	// while interactive operator TTY rollback (TasksOperatorRollback) SUCCEEDS!
	_, agentRBErr := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "rollback",
		AuditID:          auditID,
		TaskID:           promotedExec.Task.ID,
		ExpectedRevision: promotedExec.Task.Revision,
	})
	if agentRBErr == nil || !strings.Contains(agentRBErr.Error(), "outside authorized workspace scope_paths") || !strings.Contains(agentRBErr.Error(), "crossverify tasks rollback") {
		t.Fatalf("F-003 violation: expected agent rollback outside docs/** denied with interactive TTY guidance, got %v", agentRBErr)
	}
	if appBytes, _ := os.ReadFile(filepath.Join(ws, "app.go")); !strings.Contains(string(appBytes), "promoted_v2") {
		t.Fatalf("agent rollback mutated app.go despite workspace scope denial: %q", string(appBytes))
	}

	opRB, err := svc.TasksOperatorRollback(ctx, transport.TasksRequest{
		Action:           "rollback",
		AuditID:          auditID,
		TaskID:           promotedExec.Task.ID,
		ExpectedRevision: promotedExec.Task.Revision,
	})
	if err != nil || opRB.ActiveExecution == nil || opRB.ActiveExecution.Status != types.TaskExecRolledBack {
		t.Fatalf("expected interactive operator TTY rollback to succeed outside docs/**, got resp=%+v err=%v", opRB, err)
	}
	if appBytes, _ := os.ReadFile(filepath.Join(ws, "app.go")); !strings.Contains(string(appBytes), "bug_v1") {
		t.Fatalf("expected operator rollback to restore app.go to bug_v1, got %q", string(appBytes))
	}

	// Also verify denied workspace write auth reports "Writes: denied" in PermissionSummary and fails closed on execute.
	cfg.Autonomy.AuthorizedWorkspaces = nil
	deniedGet, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID, TaskID: docsTaskResp.Task.ID})
	if err != nil {
		t.Fatalf("Tasks(get denied): %v", err)
	}
	if !strings.Contains(deniedGet.PermissionSummary, "Writes: denied") {
		t.Fatalf("expected Writes: denied in PermissionSummary, got %q", deniedGet.PermissionSummary)
	}
	_, deniedExecErr := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           docsRB.Task.ID,
		ExpectedRevision: docsRB.Task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "docs/guide.md",
			Action:  "modify",
			Content: "# Guide v3\n",
		}},
	})
	if deniedExecErr == nil || !strings.Contains(deniedExecErr.Error(), "allow_writes") || !strings.Contains(deniedExecErr.Error(), "crossverify init --workspace") {
		t.Fatalf("expected workspace write denial citing allow_writes and crossverify init --workspace, got %v", deniedExecErr)
	}
}

func TestPhase10ObjectiveGrantMidFlightRevocationHaltsStep9AndDestructiveStep8(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeAutonomous
	cfg.Autonomy.AllowWrites = true

	svc, _, _, ws, auditID, _, _ := setupPhase9TaskWorkspaceAndAudit(t, cfg, nil)
	svc.SetCallerSessionID("sess_midflight")

	_, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	grant := savePhase10ObjectiveGrant(
		t, svc, ws,
		auditID, nil,
		"sess_midflight",
		"Mid-flight revocation and Step 8 destructive confirmation test",
		nil,
		nil,
		2*time.Hour,
	)

	// 1. Destructive file delete on a user_authorized_request task STILL triggers Step 8 AWAITING_CONFIRMATION!
	delTaskResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Delete obsolete.go under user objective grant",
		AffectedFiles:    []string{"obsolete.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || delTaskResp.Task == nil || delTaskResp.Task.TaskOriginClass != types.TaskOriginUserAuthorizedRequest {
		t.Fatalf("create destructive task: resp=%+v err=%v", delTaskResp, err)
	}
	delExec, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           delTaskResp.Task.ID,
		ExpectedRevision: delTaskResp.Task.Revision,
		Edits: []types.FileEditOp{{
			Path:   "obsolete.go",
			Action: "delete",
		}},
	})
	if err != nil {
		t.Fatalf("expected AWAITING_CONFIRMATION (nil err) for destructive delete under objective grant, got err=%v", err)
	}
	if !delExec.ConfirmationRequired || delExec.ActiveExecution == nil ||
		delExec.ActiveExecution.Status != types.TaskExecAwaitingConfirmation ||
		!slices.Contains(delExec.ActiveExecution.ConsequentialReasons, consequentialReasonDestructiveOps) {
		t.Fatalf("expected Step 8 AWAITING_CONFIRMATION (%s), got %+v", consequentialReasonDestructiveOps, delExec)
	}
	if _, serr := os.Stat(filepath.Join(ws, "obsolete.go")); serr != nil {
		t.Fatalf("obsolete.go was deleted before Step 8 confirmation! stat=%v", serr)
	}

	// 2. Mid-flight revocation between staging (Step 7) and promotion (Step 9) halts Step 9 with AWAITING_APPROVAL
	//    and writes ZERO live bytes!
	revTaskResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Modify app.go with mid-flight grant revocation",
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || revTaskResp.Task == nil || revTaskResp.Task.TaskOriginClass != types.TaskOriginUserAuthorizedRequest {
		t.Fatalf("create revocable task: resp=%+v err=%v", revTaskResp, err)
	}
	origAppBytes, err := os.ReadFile(filepath.Join(ws, "app.go"))
	if err != nil {
		t.Fatalf("read app.go: %v", err)
	}

	revokedInHook := false
	svc.tasks.setOnAfterTaskExecCheckpointFn(func(aID, tID, attID string, status types.TaskExecutionStatus) error {
		if status == types.TaskExecStaged && tID == revTaskResp.Task.ID && !revokedInHook {
			revokedInHook = true
			if _, rerr := svc.ExecutionLeaseStore().RevokeObjectiveGrant(wsHash, grant.GrantID, "user revoked mid-flight", time.Now().UTC()); rerr != nil {
				return rerr
			}
		}
		return nil
	})
	defer svc.tasks.setOnAfterTaskExecCheckpointFn(nil)

	_, midErr := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           revTaskResp.Task.ID,
		ExpectedRevision: revTaskResp.Task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "app.go",
			Action:  "modify",
			Content: "package app\nfunc Run() string { return \"should_never_promote\" }\n",
		}},
	})
	if !revokedInHook {
		t.Fatalf("expected staging checkpoint hook to fire and revoke grant mid-flight")
	}
	if midErr == nil || !strings.Contains(midErr.Error(), "AWAITING_APPROVAL") || !strings.Contains(midErr.Error(), "revoked") {
		t.Fatalf("F-001 violation: expected Step 9 AWAITING_APPROVAL citing revocation, got %v", midErr)
	}
	if afterBytes, _ := os.ReadFile(filepath.Join(ws, "app.go")); string(afterBytes) != string(origAppBytes) {
		t.Fatalf("Step 9 wrote live bytes after mid-flight revocation! got %q, want %q", string(afterBytes), string(origAppBytes))
	}
	// Verify workspace execution lease was released cleanly (not left stuck or quarantined).
	if lease, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash); !errors.Is(lerr, os.ErrNotExist) {
		t.Fatalf("expected execution lease released cleanly after Step 9 revocation halt, got lease=%+v err=%v", lease, lerr)
	}

	// 3. Direct ResolveEffectiveTaskOriginClassWithGrant expiry check (fail-closed with ErrObjectiveGrantExpired).
	expGrant := savePhase10ObjectiveGrant(
		t, svc, ws,
		auditID, nil,
		"sess_midflight",
		"Short-lived grant for expiry check",
		[]string{"app.go"},
		nil,
		10*time.Minute,
	)
	expTask := &types.ImprovementTask{
		ID:               "task_exp_check",
		AuditID:          auditID,
		TaskOriginClass:  types.TaskOriginUserAuthorizedRequest,
		ObjectiveGrantID: expGrant.GrantID,
		AffectedFiles:    []string{"app.go"},
	}
	originValid, gotGrant, gerr := ResolveEffectiveTaskOriginClassWithGrant(
		expTask, nil, svc.ExecutionLeaseStore(), wsHash, auditID, "sess_midflight", time.Now().UTC(),
	)
	if gerr != nil || originValid != types.TaskOriginUserAuthorizedRequest || gotGrant == nil {
		t.Fatalf("expected valid grant before expiry, got origin=%q grant=%v err=%v", originValid, gotGrant, gerr)
	}
	originExpired, gotExpGrant, expErr := ResolveEffectiveTaskOriginClassWithGrant(
		expTask, nil, svc.ExecutionLeaseStore(), wsHash, auditID, "sess_midflight", time.Now().UTC().Add(30*time.Minute),
	)
	if expErr == nil || !errors.Is(expErr, session.ErrObjectiveGrantExpired) || originExpired != types.TaskOriginUnclassifiedAgent || gotExpGrant != nil {
		t.Fatalf("expected ErrObjectiveGrantExpired + unclassified_agent after expiry, got origin=%q grant=%v err=%v", originExpired, gotExpGrant, expErr)
	}
}

func TestPhase10F002BlockSilentScopeExpansionViaUpdate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeAutonomous
	cfg.Autonomy.AllowWrites = false

	svc, _, _, ws, auditID, _, _ := setupPhase9TaskWorkspaceAndAudit(t, cfg, nil)
	writePhase10GrantTestFile(t, ws, "internal/auth/a.go", "package auth\nfunc A() string { return \"a1\" }\n")
	writePhase10GrantTestFile(t, ws, "internal/auth/b.go", "package auth\nfunc B() string { return \"b1\" }\n")
	writePhase10GrantTestFile(t, ws, "internal/billing/c.go", "package billing\nfunc C() string { return \"c1\" }\n")

	canonWS, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	cfg.Autonomy.AuthorizedWorkspaces = []config.WorkspaceWriteGrant{{
		WorkspacePath:     canonWS,
		WorkspaceHash:     wsHash,
		AllowedScopePaths: []string{"internal/auth/**"},
		Note:              "F-002 scoped workspace write grant for internal/auth/**",
	}}

	svc.SetCallerSessionID("sess_f002")
	grant := savePhase10ObjectiveGrant(
		t, svc, ws,
		auditID, nil,
		"sess_f002",
		"Scoped auth improvements under F-002",
		[]string{"internal/auth/**"},
		nil,
		2*time.Hour,
	)

	// (a) verify_tasks(action="update") MUST REJECT adding any new path to AffectedFiles
	//     (even paths inside the active objective grant's AllowedScopePaths!).
	singleTaskResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Tightly scoped auth a.go task",
		AffectedFiles:    []string{"internal/auth/a.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || singleTaskResp.Task == nil || singleTaskResp.Task.TaskOriginClass != types.TaskOriginUserAuthorizedRequest {
		t.Fatalf("create single-file auth task: resp=%+v err=%v", singleTaskResp, err)
	}
	singleTask := singleTaskResp.Task

	// (a1) Expanding with an undeclared sibling INSIDE grant.AllowedScopePaths (internal/auth/b.go) -> REJECTED!
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           singleTask.ID,
		ExpectedRevision: singleTask.Revision,
		Status:           types.TaskInProgress,
		AffectedFiles:    []string{"internal/auth/a.go", "internal/auth/b.go"},
	}); err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") || !strings.Contains(err.Error(), "cannot expand affected_files") {
		t.Fatalf("F-002 violation: expected update to reject adding internal/auth/b.go inside grant scope, got %v", err)
	}

	// Confirm task remained unmodified at rev 1 and Step 5 STILL rejects editing internal/auth/b.go without approval.
	getAfterReject, err := svc.Tasks(ctx, transport.TasksRequest{Action: "get", AuditID: auditID, TaskID: singleTask.ID})
	if err != nil || getAfterReject.Task == nil || getAfterReject.Task.Revision != singleTask.Revision || !slices.Equal(getAfterReject.Task.AffectedFiles, []string{"internal/auth/a.go"}) {
		t.Fatalf("expected task unchanged after rejected update, got resp=%+v err=%v", getAfterReject, err)
	}
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           singleTask.ID,
		ExpectedRevision: singleTask.Revision,
		Edits: []types.FileEditOp{{
			Path:    "internal/auth/b.go",
			Action:  "modify",
			Content: "package auth\nfunc B() string { return \"silent_bypass\" }\n",
		}},
	}); err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") {
		t.Fatalf("expected Step 5 AWAITING_APPROVAL on undeclared internal/auth/b.go, got %v", err)
	}

	// (a2) Expanding with a path outside grant scope -> REJECTED!
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           singleTask.ID,
		ExpectedRevision: singleTask.Revision,
		Status:           types.TaskInProgress,
		AffectedFiles:    []string{"internal/billing/c.go"},
	}); err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") {
		t.Fatalf("expected update to reject adding out-of-grant path internal/billing/c.go, got %v", err)
	}

	// (a3) Clearing non-empty declared AffectedFiles via explicit empty [] -> REJECTED!
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           singleTask.ID,
		ExpectedRevision: singleTask.Revision,
		Status:           types.TaskInProgress,
		AffectedFiles:    []string{},
	}); err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") || !strings.Contains(err.Error(), "cannot clear declared affected_files") {
		t.Fatalf("expected update to reject clearing declared affected_files to empty, got %v", err)
	}

	// (a4) Adding paths via update onto an existing user_authorized_request task with empty initial AffectedFiles -> REJECTED!
	emptyAffResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Grant-scoped task without initial affected_files",
		ObjectiveGrantID: grant.GrantID,
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || emptyAffResp.Task == nil || emptyAffResp.Task.TaskOriginClass != types.TaskOriginUserAuthorizedRequest {
		t.Fatalf("create empty-affected grant task: resp=%+v err=%v", emptyAffResp, err)
	}
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           emptyAffResp.Task.ID,
		ExpectedRevision: emptyAffResp.Task.Revision,
		Status:           types.TaskInProgress,
		AffectedFiles:    []string{"internal/auth/a.go"},
	}); err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") || !strings.Contains(err.Error(), "cannot expand affected_files") {
		t.Fatalf("expected update to reject injecting affected_files onto empty-scope task, got %v", err)
	}

	// (a5) Adding a path via update onto a verified_finding task -> REJECTED!
	findingTaskResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Fix finding F-001 in app.go",
		FindingIDs:       []string{"F-001"},
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || findingTaskResp.Task == nil || findingTaskResp.Task.TaskOriginClass != types.TaskOriginVerifiedFinding {
		t.Fatalf("create verified_finding task: resp=%+v err=%v", findingTaskResp, err)
	}
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           findingTaskResp.Task.ID,
		ExpectedRevision: findingTaskResp.Task.Revision,
		Status:           types.TaskInProgress,
		AffectedFiles:    []string{"app.go", "internal/auth/a.go"},
	}); err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") || !strings.Contains(err.Error(), "cannot expand affected_files") {
		t.Fatalf("expected update to reject expanding affected_files on verified_finding task, got %v", err)
	}

	// (b) verify_tasks(action="update") ALLOWS reordering, shrinking, and non-scope metadata updates.
	multiTaskResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Multi-file auth task for shrink and reorder checks",
		AffectedFiles:    []string{"internal/auth/a.go", "internal/auth/b.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || multiTaskResp.Task == nil || multiTaskResp.Task.TaskOriginClass != types.TaskOriginUserAuthorizedRequest {
		t.Fatalf("create multi-file auth task: resp=%+v err=%v", multiTaskResp, err)
	}

	// (b1) Reorder AffectedFiles -> ALLOWED!
	reordered, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           multiTaskResp.Task.ID,
		ExpectedRevision: multiTaskResp.Task.Revision,
		Status:           types.TaskInProgress,
		AffectedFiles:    []string{"internal/auth/b.go", "internal/auth/a.go"},
		Reason:           "reorder affected files",
	})
	if err != nil || reordered.Task == nil || !slices.Equal(reordered.Task.AffectedFiles, []string{"internal/auth/b.go", "internal/auth/a.go"}) {
		t.Fatalf("expected reordering affected_files to succeed, got resp=%+v err=%v", reordered, err)
	}

	// (b2) Non-scope metadata updates (title/description/notes/status/re-review metadata without expanding scope) -> ALLOWED!
	metaUpdated, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           reordered.Task.ID,
		ExpectedRevision: reordered.Task.Revision,
		Status:           types.TaskInProgress,
		Title:            "Clarified title note",
		Description:      "Clarified acceptance note",
		Reason:           "recorded progress notes without touching scope",
		ReReviewAuditID:  auditID,
		ReReviewRound:    1,
	})
	if err != nil || metaUpdated.Task == nil ||
		metaUpdated.Task.ReReviewAuditID != auditID ||
		metaUpdated.Task.ReReviewRound != 1 ||
		len(metaUpdated.Task.History) == 0 ||
		metaUpdated.Task.History[len(metaUpdated.Task.History)-1].Reason != "recorded progress notes without touching scope" ||
		!slices.Equal(metaUpdated.Task.AffectedFiles, []string{"internal/auth/b.go", "internal/auth/a.go"}) {
		t.Fatalf("expected non-scope metadata update to succeed cleanly, got resp=%+v err=%v", metaUpdated, err)
	}

	// (b3) Shrink AffectedFiles to a strict non-empty subset -> ALLOWED!
	shrunk, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           metaUpdated.Task.ID,
		ExpectedRevision: metaUpdated.Task.Revision,
		Status:           types.TaskInProgress,
		AffectedFiles:    []string{"internal/auth/a.go"},
		Reason:           "narrow scope to a.go only",
	})
	if err != nil || shrunk.Task == nil || !slices.Equal(shrunk.Task.AffectedFiles, []string{"internal/auth/a.go"}) {
		t.Fatalf("expected shrinking affected_files to succeed, got resp=%+v err=%v", shrunk, err)
	}

	// Shrinking must be monotonic: re-adding internal/auth/b.go afterwards MUST fail!
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           shrunk.Task.ID,
		ExpectedRevision: shrunk.Task.Revision,
		Status:           types.TaskInProgress,
		AffectedFiles:    []string{"internal/auth/a.go", "internal/auth/b.go"},
	}); err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") {
		t.Fatalf("expected re-adding previously removed path internal/auth/b.go to fail, got %v", err)
	}

	// Shrinking must NOT fabricate a Proof 1 baseline delta when internal/auth/a.go is unchanged on disk.
	unmodifiedImpl, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           shrunk.Task.ID,
		ExpectedRevision: shrunk.Task.Revision,
		Status:           types.TaskImplemented,
		Reason:           "check unmodified baseline after shrink",
	})
	if err != nil || unmodifiedImpl.Task == nil {
		t.Fatalf("update IMPLEMENTED after shrink: resp=%+v err=%v", unmodifiedImpl, err)
	}
	if unmodifiedImpl.Task.Milestones != nil && unmodifiedImpl.Task.Milestones.CodeModified {
		t.Fatalf("shrinking affected_files must not fabricate CodeModified=true without actual file edits: %+v", unmodifiedImpl.Task.Milestones)
	}

	// (c) Explicitly approved Step 5 scope expansion (revision-bound TaskApprovalRecord.ScopeFiles)
	//     within workspace write scope (internal/auth/**) passes Step 5, stages cleanly, pauses at
	//     Step 8 patch-bound confirmation (scope_expansion_beyond_affected_files), and promotes on resume!
	savePhase9TaskApproval(
		t, svc, ws, auditID, singleTask,
		types.TaskOriginUserAuthorizedRequest,
		false,
		[]string{"internal/auth/a.go", "internal/auth/b.go"},
	)
	stagedExpand, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           singleTask.ID,
		ExpectedRevision: singleTask.Revision,
		Edits: []types.FileEditOp{{
			Path:    "internal/auth/b.go",
			Action:  "modify",
			Content: "package auth\nfunc B() string { return \"step5_approved_expansion\" }\n",
		}},
	})
	if err != nil || stagedExpand.ActiveExecution == nil || !stagedExpand.ConfirmationRequired ||
		stagedExpand.ActiveExecution.Status != types.TaskExecAwaitingConfirmation ||
		!slices.Contains(stagedExpand.ActiveExecution.ConsequentialReasons, consequentialReasonScopeExpansion) {
		t.Fatalf("expected Step 5 approved scope expansion to stage and request Step 8 confirmation (%s), got resp=%+v err=%v",
			consequentialReasonScopeExpansion, stagedExpand, err)
	}
	saveTestConsequentialConfirm(
		t, svc, ws, auditID, singleTask.ID,
		int(stagedExpand.Task.Revision),
		stagedExpand.ActiveExecution,
		consequentialReasonScopeExpansion,
	)
	approvedExec, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "resume",
		AuditID:          auditID,
		TaskID:           singleTask.ID,
		ExpectedRevision: stagedExpand.Task.Revision,
		AttemptID:        stagedExpand.ActiveExecution.AttemptID,
	})
	if err != nil || approvedExec.Task == nil || approvedExec.Task.Status != types.TaskImplemented {
		t.Fatalf("expected explicitly approved + confirmed Step 5 scope expansion within workspace write scope to succeed, got resp=%+v err=%v", approvedExec, err)
	}
	if gotBytes, _ := os.ReadFile(filepath.Join(ws, "internal", "auth", "b.go")); !strings.Contains(string(gotBytes), "step5_approved_expansion") {
		t.Fatalf("expected Step 5 approved edit promoted to internal/auth/b.go, got %q", string(gotBytes))
	}

	// Workspace write scope ceiling (internal/auth/**) still blocks expansion outside authorized workspace scope
	// even with an explicit TaskApprovalRecord covering internal/billing/c.go!
	savePhase9TaskApproval(
		t, svc, ws, auditID, approvedExec.Task,
		types.TaskOriginUserAuthorizedRequest,
		false,
		[]string{"internal/auth/a.go", "internal/billing/c.go"},
	)
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           approvedExec.Task.ID,
		ExpectedRevision: approvedExec.Task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "internal/billing/c.go",
			Action:  "modify",
			Content: "package billing\nfunc C() string { return \"outside_ws_ceiling\" }\n",
		}},
	}); err == nil || !strings.Contains(err.Error(), "workspace write scope denied") {
		t.Fatalf("expected workspace write scope ceiling to block internal/billing/c.go even with Step 5 approval, got %v", err)
	}
}
