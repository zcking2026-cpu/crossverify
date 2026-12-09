package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"crossverify/internal/collab"
	"crossverify/internal/config"
	"crossverify/internal/pathutil"
	"crossverify/internal/persistence"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func (tc *tasksCoordinator) executeTaskAttempt(
	ctx context.Context,
	auditID string,
	sess *persistence.Session,
	req transport.TasksRequest,
	detailMode string,
	opKey string,
	idempFP string,
	isResume bool,
) (*transport.TasksResponse, error) {
	taskID := strings.TrimSpace(req.TaskID)

	preCS, err := tc.loadAndLazyIngest(auditID, sess)
	if err != nil {
		return nil, err
	}
	if replayedTask, ok, rerr := checkTasksReplayOp(preCS, opKey, idempFP, req.IdempotencyKey); rerr != nil {
		return nil, rerr
	} else if ok {
		var activeOut *types.TaskExecutionAttempt
		var confReq bool
		if replayedTask.ActiveExecution != nil {
			cp := types.CloneTaskExecutionAttempt(*replayedTask.ActiveExecution)
			activeOut = &cp
			confReq = cp.Status == types.TaskExecAwaitingConfirmation && cp.ConfirmationRequired
		}
		return buildExecTasksResponse(auditID, preCS, replayedTask, detailMode, true, nil, nil, activeOut, confReq, nil), nil
	}

	// 1. Operator & Audit Autonomy Ceiling (F-011): fail closed BEFORE touching workspace, leases, or store dirs.
	effectiveMode, err := resolveEffectiveTaskAutonomyMode(tc.cfg, sess, req.AutonomyMode)
	if err != nil {
		return nil, err
	}
	if effectiveMode == config.AutonomyModeAdvisory {
		return nil, fmt.Errorf("task execution denied in Read-only (%q) autonomy mode: workspace writes require collaborative or autonomous mode", effectiveMode)
	}

	// 2. Policy & Sandbox.
	ws := session.ResolveSessionWorkspace(sess)
	if ws == "" {
		return nil, fmt.Errorf("audit %s has no workspace_path for task execution", auditID)
	}
	sessionsDir := tc.effectiveSessionsDir()
	if err := config.ValidateNoWorkspaceStoreOverlap(ws, sessionsDir); err != nil {
		return nil, err
	}
	sb, pol, trustedCmds, warnings, err := buildStrictWorkspaceSandboxForTasks(ws, tc.cfg)
	if err != nil {
		return nil, err
	}
	wsHash := pol.WorkspaceHash

	wsWriteAuth := config.ResolveWorkspaceWriteAuthorization(tc.cfg, pol.CanonicalWorkspace)
	if !wsWriteAuth.Authorized {
		return nil, fmt.Errorf("task execution denied: workspace %q is not authorized for writes (set autonomy.allow_writes: true in operator global config or run one-time scoped `crossverify init --workspace %q`)", pol.CanonicalWorkspace, pol.CanonicalWorkspace)
	}

	// 3. Load Task & Check DAG + CAS.
	if preCS.ActiveAttempt != nil {
		return nil, fmt.Errorf("%w: audit %s has active collaboration attempt %s (%s)", session.ErrCollabAttemptActive, auditID, preCS.ActiveAttempt.AttemptID, preCS.ActiveAttempt.Kind)
	}
	idx := findTaskIdxByID(preCS.Tasks, taskID)
	if idx < 0 {
		return nil, fmt.Errorf("improvement task %q not found in audit %s", taskID, auditID)
	}
	targetTask := preCS.Tasks[idx]

	if isResume {
		if targetTask.ActiveExecution == nil {
			return nil, fmt.Errorf("task %s has no active execution attempt to resume", targetTask.ID)
		}
		st := targetTask.ActiveExecution.Status
		if st != types.TaskExecPaused && st != types.TaskExecAwaitingConfirmation {
			return nil, fmt.Errorf("task %s active execution %s has status %s and cannot be resumed (expected PAUSED or AWAITING_CONFIRMATION)",
				targetTask.ID, targetTask.ActiveExecution.AttemptID, st)
		}
		if reqAtt := strings.TrimSpace(req.AttemptID); reqAtt != "" && targetTask.ActiveExecution.AttemptID != reqAtt {
			return nil, fmt.Errorf("task %s active execution attempt_id %q does not match requested %q",
				targetTask.ID, targetTask.ActiveExecution.AttemptID, reqAtt)
		}
		if req.ExpectedRevision > 0 && targetTask.Revision != req.ExpectedRevision {
			return nil, fmt.Errorf("%w: task %s has revision %d, expected %d", collab.ErrTaskRevisionMismatch, targetTask.ID, targetTask.Revision, req.ExpectedRevision)
		}
	} else {
		if req.ExpectedRevision == 0 || targetTask.Revision != req.ExpectedRevision {
			return nil, fmt.Errorf("%w: task %s has revision %d, expected %d", collab.ErrTaskRevisionMismatch, targetTask.ID, targetTask.Revision, req.ExpectedRevision)
		}
		if targetTask.ActiveExecution != nil {
			switch targetTask.ActiveExecution.Status {
			case types.TaskExecPromotionInterrupted:
				return nil, fmt.Errorf("%w: task %s has interrupted promotion (%s); rollback or reconcile before executing", session.ErrWorkspaceLeaseQuarantined, targetTask.ID, targetTask.ActiveExecution.Status)
			case types.TaskExecPromoting:
				return nil, fmt.Errorf("%w: task %s has active promotion in progress (%s); rollback or reconcile before executing", session.ErrWorkspaceLeaseBusy, targetTask.ID, targetTask.ActiveExecution.Status)
			}
		}
	}

	if !isExecutableTaskStatus(targetTask.Status) {
		return nil, fmt.Errorf("task %s status %s does not permit execution", targetTask.ID, targetTask.Status)
	}
	if err := validateTaskDependenciesVerified(preCS.Tasks, targetTask); err != nil {
		return nil, err
	}
	expectedTaskRev := targetTask.Revision

	// Fail closed immediately if this workspace has an active QUARANTINED execution lease.
	execLease := tc.effectiveExecLeaseStore()
	if execLease != nil {
		if lease, lerr := execLease.LoadLeaseArtifactFree(wsHash); lerr == nil && lease != nil && lease.Status == types.WorkspaceLeaseQuarantined {
			return nil, fmt.Errorf("%w: workspace %s (%s)", session.ErrWorkspaceLeaseQuarantined, wsHash, lease.QuarantinedReason)
		}
	}

	// 4. Authoritative Task Origin Pre-Execution Gate (Phase 9 F-001, Phase 10 F-001) & Collaborative Pre-Approval (F-011).
	// Runs BEFORE lease acquisition, staging, or ANY staged verify command on BOTH execute and resume,
	// INCLUDING in autonomous mode! Patch-bound consequential confirmation at Step 8 stays independent.
	callerSessionID := tc.getCallerSessionID()
	effectiveOriginClass, activeGrant, grantErr := ResolveEffectiveTaskOriginClassWithGrant(
		&targetTask,
		preCS,
		execLease,
		wsHash,
		auditID,
		callerSessionID,
		time.Now().UTC(),
	)
	isOptionalOpp := effectiveOriginClass == types.TaskOriginOptionalProductOpportunity
	approvalRequiredByOrigin := isOptionalOpp || effectiveOriginClass == types.TaskOriginUnclassifiedAgent
	approvalRequiredByScopeExpansion := false
	effectiveOriginScope := resolveEffectiveTaskOriginScopeFiles(targetTask, preCS)
	requireCollabPreApproval := effectiveMode == config.AutonomyModeCollaborative &&
		tc.cfg != nil && tc.cfg.Autonomy.RequireTaskApproval != nil && *tc.cfg.Autonomy.RequireTaskApproval

	affDigest := session.ComputeAffectedFilesDigest(targetTask.AffectedFiles)
	var (
		approvalID          string
		validApprovalRecord *types.TaskApprovalRecord
		optInVerified       bool
		optInDigest         string
		optInAt             string
	)
	if approvalRequiredByOrigin || effectiveMode == config.AutonomyModeCollaborative {
		approval, aerr := execLease.FindValidTaskApproval(wsHash, auditID, targetTask.ID, int(expectedTaskRev), affDigest, time.Time{})
		if aerr != nil {
			if approvalRequiredByOrigin || requireCollabPreApproval {
				return nil, fmt.Errorf("lookup task approval: %w", aerr)
			}
		} else if approval != nil {
			validApprovalRecord = approval
			approvalID = approval.ApprovalID
		}
		if isOptionalOpp {
			if validApprovalRecord == nil || !validApprovalRecord.OptInOptional {
				if grantErr != nil {
					return nil, fmt.Errorf("AWAITING_APPROVAL: optional product opportunity task %s (rev %d, origin=%s) requires explicit operator opt-in before execution (objective grant unavailable: %v; even in %s mode): run `crossverify tasks approve --audit %s --task %s --opt-in-optional --reason \"...\"`",
						targetTask.ID, expectedTaskRev, effectiveOriginClass, grantErr, effectiveMode, auditID, targetTask.ID)
				}
				return nil, fmt.Errorf("AWAITING_APPROVAL: optional product opportunity task %s (rev %d, origin=%s) requires explicit operator opt-in before execution (even in %s mode): run `crossverify tasks approve --audit %s --task %s --opt-in-optional --reason \"...\"`",
					targetTask.ID, expectedTaskRev, effectiveOriginClass, effectiveMode, auditID, targetTask.ID)
			}
			if verr := validateTaskApprovalRecordWithGrantFallback(validApprovalRecord, effectiveOriginClass, targetTask.TaskOriginClass, grantErr != nil, targetTask.AffectedFiles, targetTask.OriginScopeFiles, nil, true); verr != nil {
				return nil, fmt.Errorf("AWAITING_APPROVAL: optional product opportunity task %s (rev %d): %w; run `crossverify tasks approve --audit %s --task %s --opt-in-optional --reason \"...\"`",
					targetTask.ID, expectedTaskRev, verr, auditID, targetTask.ID)
			}
			optInVerified = true
			optInDigest = validApprovalRecord.RecordDigest
			optInAt = validApprovalRecord.ApprovedAt.UTC().Format(time.RFC3339)
		} else if effectiveOriginClass == types.TaskOriginUnclassifiedAgent {
			if validApprovalRecord == nil {
				if grantErr != nil {
					return nil, fmt.Errorf("AWAITING_APPROVAL: task %s (rev %d, origin=%s) objective grant authorization failed (%v) and requires operator approval before execution (even in %s mode): run `crossverify tasks approve --audit %s --task %s --reason \"...\"`",
						targetTask.ID, expectedTaskRev, effectiveOriginClass, grantErr, effectiveMode, auditID, targetTask.ID)
				}
				return nil, fmt.Errorf("AWAITING_APPROVAL: unclassified task %s (rev %d, origin=%s) without verified finding, accepted decision, or active objective grant lineage requires operator approval before execution (even in %s mode): run `crossverify tasks approve --audit %s --task %s --reason \"...\"`",
					targetTask.ID, expectedTaskRev, effectiveOriginClass, effectiveMode, auditID, targetTask.ID)
			}
			if verr := validateTaskApprovalRecordWithGrantFallback(validApprovalRecord, effectiveOriginClass, targetTask.TaskOriginClass, grantErr != nil, targetTask.AffectedFiles, targetTask.OriginScopeFiles, nil, false); verr != nil {
				return nil, fmt.Errorf("AWAITING_APPROVAL: unclassified task %s (rev %d): %w; run `crossverify tasks approve --audit %s --task %s --reason \"...\"`",
					targetTask.ID, expectedTaskRev, verr, auditID, targetTask.ID)
			}
		} else if requireCollabPreApproval && validApprovalRecord == nil {
			return nil, fmt.Errorf("collaborative task approval required before executing task %s (rev %d): run `crossverify tasks approve --audit %s --task %s --reason \"...\"`",
				targetTask.ID, expectedTaskRev, auditID, targetTask.ID)
		}
	}

	// 5. Validate Edits & Compute Manifest/Patch SHA (strictly read-only; no workspace writes or commands).
	rawEdits := req.Edits
	if len(rawEdits) == 0 && canReuseTaskAttemptID(targetTask.ActiveExecution) {
		rawEdits = targetTask.ActiveExecution.Edits
	}
	normEdits, targetPaths, err := sandbox.ValidateAndNormalizeFileEdits(sb, rawEdits)
	if err != nil {
		return nil, err
	}
	// FIRST (Hard Workspace Write Grant Scope - Phase 10 F-003):
	// Operator workspace write scope is a hard ceiling across ALL task origins and per-task approvals.
	if len(wsWriteAuth.ScopePaths) > 0 {
		for _, tp := range targetPaths {
			if !config.MatchAllowedScopePaths(tp, wsWriteAuth.ScopePaths) {
				return nil, fmt.Errorf("workspace write scope denied: staged target path %q is outside authorized workspace scope_paths %v for workspace %q",
					tp, wsWriteAuth.ScopePaths, pol.CanonicalWorkspace)
			}
		}
	}
	verifyCmdIDs := normalizeCommandIDList(req.VerifyCommandIDs)
	if len(verifyCmdIDs) == 0 && canReuseTaskAttemptID(targetTask.ActiveExecution) {
		verifyCmdIDs = normalizeCommandIDList(targetTask.ActiveExecution.VerifyCommandIDs)
	}
	if len(verifyCmdIDs) == 0 {
		verifyCmdIDs = normalizeCommandIDList(targetTask.VerifyCommandIDs)
	}
	// SECOND (Grant & Declared Scope - Phase 9 F-002, Phase 10 F-001 & F-016):
	// Enforce staged target scope against operator approval / verified origin / objective grant scope
	// BEFORE staging or commands on BOTH execute and resume.
	if approvalRequiredByOrigin {
		if verr := validateTaskApprovalRecordWithGrantFallback(validApprovalRecord, effectiveOriginClass, targetTask.TaskOriginClass, grantErr != nil, targetTask.AffectedFiles, effectiveOriginScope, targetPaths, isOptionalOpp); verr != nil {
			scopeCSV := strings.Join(targetPaths, ",")
			if isOptionalOpp {
				return nil, fmt.Errorf("AWAITING_APPROVAL: optional product opportunity task %s (rev %d): %w; update task scope or re-run `crossverify tasks approve --audit %s --task %s --opt-in-optional --scope-files %q --reason \"...\"`",
					targetTask.ID, expectedTaskRev, verr, auditID, targetTask.ID, scopeCSV)
			}
			return nil, fmt.Errorf("AWAITING_APPROVAL: unclassified task %s (rev %d): %w; update task scope or re-run `crossverify tasks approve --audit %s --task %s --scope-files %q --reason \"...\"`",
				targetTask.ID, expectedTaskRev, verr, auditID, targetTask.ID, scopeCSV)
		}
	} else {
		var exceedsOriginScope bool
		var exceedsGrantScope bool
		if effectiveOriginClass == types.TaskOriginUserAuthorizedRequest {
			exceedsGrantScope = activeGrant != nil && len(activeGrant.AllowedScopePaths) > 0 && !affectedFilesWithinGrantScope(targetPaths, activeGrant.AllowedScopePaths)
		} else {
			exceedsOriginScope = len(effectiveOriginScope) > 0 && !affectedFilesWithinOriginScope(targetPaths, effectiveOriginScope)
		}
		exceedsDeclaredScope := len(targetTask.AffectedFiles) > 0 && !targetPathsWithinDeclaredAffectedFiles(targetPaths, targetTask.AffectedFiles)
		if exceedsOriginScope || exceedsDeclaredScope || exceedsGrantScope {
			approvalRequiredByScopeExpansion = true
			if validApprovalRecord == nil && execLease != nil {
				approval, aerr := execLease.FindValidTaskApproval(wsHash, auditID, targetTask.ID, int(expectedTaskRev), affDigest, time.Time{})
				if aerr != nil {
					return nil, fmt.Errorf("lookup task approval for expanded staged scope: %w", aerr)
				}
				if approval != nil {
					validApprovalRecord = approval
					approvalID = approval.ApprovalID
				}
			}
			if verr := validateExpandedScopeApproval(validApprovalRecord, effectiveOriginClass, targetPaths); verr != nil {
				scopeCSV := strings.Join(targetPaths, ",")
				if exceedsGrantScope && activeGrant != nil {
					return nil, fmt.Errorf("AWAITING_APPROVAL: staged target paths %v exceed objective grant %s allowed_scope_paths %v (affected_files=%v) for task %s (rev %d, origin=%s): %w; obtain operator approval covering those paths via `crossverify tasks approve --audit %s --task %s --scope-files %q --reason \"...\"`",
						targetPaths, activeGrant.GrantID, activeGrant.AllowedScopePaths, targetTask.AffectedFiles, targetTask.ID, expectedTaskRev, effectiveOriginClass, verr, auditID, targetTask.ID, scopeCSV)
				}
				return nil, fmt.Errorf("AWAITING_APPROVAL: staged target paths %v exceed authorized lineage scope (origin_scope=%v, affected_files=%v) for task %s (rev %d, origin=%s): %w; obtain operator approval covering those paths via `crossverify tasks approve --audit %s --task %s --scope-files %q --reason \"...\"`",
					targetPaths, effectiveOriginScope, targetTask.AffectedFiles, targetTask.ID, expectedTaskRev, effectiveOriginClass, verr, auditID, targetTask.ID, scopeCSV)
			}
		}
	}
	baseManifestSHA, stagedPatchSHA, preWriteHashes, expectedPostHashes, err := sandbox.ComputeBaseManifestAndStagedPatchSHA(sb, normEdits)
	if err != nil {
		return nil, err
	}

	if err := validateRequestedCommandIDs(verifyCmdIDs, trustedCmds); err != nil {
		return nil, err
	}

	if req.MaxDiagnosisIterations < 0 {
		return nil, errors.New("max_diagnosis_iterations must be >= 0")
	}
	maxDiag := resolveTaskMaxDiagnosisIterations(req.MaxDiagnosisIterations, targetTask)
	prevDiag := currentTaskDiagnosisIterations(targetTask)
	if !isResume && maxDiag > 0 && prevDiag >= maxDiag {
		return nil, fmt.Errorf("diagnosis iteration budget exhausted for task %s (%d/%d iterations used)", targetTask.ID, prevDiag, maxDiag)
	}
	startedAt := time.Now().UTC()
	consequentialReasons := detectConsequentialOperationsWithRestricted(normEdits, targetPaths, targetTask.AffectedFiles, tc.cfg.Autonomy.RequireConfirmationFor, tc.cfg.Autonomy.RestrictedPaths)

	// 6. Acquire Workspace Execution Lease (F-013).
	var attemptID string
	if canReuseTaskAttemptID(targetTask.ActiveExecution) {
		attemptID = strings.TrimSpace(targetTask.ActiveExecution.AttemptID)
		if !targetTask.ActiveExecution.StartedAt.IsZero() {
			startedAt = targetTask.ActiveExecution.StartedAt
		}
	}
	if reqAtt := strings.TrimSpace(req.AttemptID); reqAtt != "" && attemptID != "" && attemptID != reqAtt {
		return nil, fmt.Errorf("attempt_id %q does not match active execution %q", reqAtt, attemptID)
	}
	if attemptID == "" {
		attemptID, err = newExecutionAttemptID()
		if err != nil {
			return nil, err
		}
	}

	acquiredLease, err := execLease.AcquireLease(wsHash, pol.CanonicalWorkspace, auditID, targetTask.ID, attemptID, defaultExecutionLeaseTTLSeconds)
	if err != nil {
		return nil, err
	}
	ownerToken := acquiredLease.OwnerToken
	leaseReleased := false
	leaseKeepHeld := false
	var leaseLost atomic.Bool
	var leaseLostMu sync.Mutex
	var leaseLostErr error
	// Register lease release defer FIRST so LIFO executes staging cleanup BEFORE releasing the lease.
	defer func() {
		if leaseReleased || leaseKeepHeld || leaseLost.Load() {
			return
		}
		_ = execLease.ReleaseLease(wsHash, attemptID, ownerToken)
	}()

	if hookErr := tc.runOnAfterExecLeaseAcquire(auditID, targetTask.ID, attemptID); hookErr != nil {
		return nil, hookErr
	}

	// Re-verify task revision and active execution state under collab lock after acquiring
	// the workspace execution lease so a concurrent cancel/pause cannot race into staging.
	recheckCS, lerr := tc.collab.Load(auditID)
	if lerr != nil {
		return nil, fmt.Errorf("recheck task state after acquiring workspace lease: %w", lerr)
	}
	if recheckCS.ActiveAttempt != nil {
		return nil, fmt.Errorf("%w: audit %s has active collaboration attempt %s (%s)", session.ErrCollabAttemptActive, auditID, recheckCS.ActiveAttempt.AttemptID, recheckCS.ActiveAttempt.Kind)
	}
	recheckIdx := findTaskIdxByID(recheckCS.Tasks, taskID)
	if recheckIdx < 0 {
		return nil, fmt.Errorf("improvement task %q not found in audit %s", taskID, auditID)
	}
	recheckTask := recheckCS.Tasks[recheckIdx]
	if recheckTask.Revision != expectedTaskRev {
		return nil, fmt.Errorf("%w: task %s revision changed from %d to %d before staging", collab.ErrTaskRevisionMismatch, recheckTask.ID, expectedTaskRev, recheckTask.Revision)
	}
	if !isExecutableTaskStatus(recheckTask.Status) {
		return nil, fmt.Errorf("task %s status %s does not permit execution", recheckTask.ID, recheckTask.Status)
	}
	if isResume {
		if recheckTask.ActiveExecution == nil || recheckTask.ActiveExecution.AttemptID != attemptID ||
			(recheckTask.ActiveExecution.Status != types.TaskExecPaused && recheckTask.ActiveExecution.Status != types.TaskExecAwaitingConfirmation) {
			statusDesc := "<nil>"
			if recheckTask.ActiveExecution != nil {
				statusDesc = string(recheckTask.ActiveExecution.Status)
			}
			return nil, fmt.Errorf("%w: task %s active execution changed (status=%s) before staging", collab.ErrTaskRevisionMismatch, recheckTask.ID, statusDesc)
		}
	} else {
		if recheckTask.ActiveExecution != nil {
			switch recheckTask.ActiveExecution.Status {
			case types.TaskExecPromotionInterrupted:
				return nil, fmt.Errorf("%w: task %s has interrupted promotion (%s); rollback or reconcile before executing", session.ErrWorkspaceLeaseQuarantined, recheckTask.ID, recheckTask.ActiveExecution.Status)
			case types.TaskExecPromoting:
				return nil, fmt.Errorf("%w: task %s has active promotion in progress (%s); rollback or reconcile before executing", session.ErrWorkspaceLeaseBusy, recheckTask.ID, recheckTask.ActiveExecution.Status)
			}
		}
		if canReuseTaskAttemptID(targetTask.ActiveExecution) &&
			(recheckTask.ActiveExecution == nil || recheckTask.ActiveExecution.AttemptID != attemptID || !canReuseTaskAttemptID(recheckTask.ActiveExecution)) {
			statusDesc := "<nil>"
			if recheckTask.ActiveExecution != nil {
				statusDesc = string(recheckTask.ActiveExecution.Status)
			}
			return nil, fmt.Errorf("%w: task %s active execution changed to %s before staging", collab.ErrTaskRevisionMismatch, recheckTask.ID, statusDesc)
		}
	}

	// 7. Stage & Run Uniform Confined Tests (F-012).
	stagingRoot := filepath.Join(sessionsDir, "staging", attemptID)
	if pathutil.IsWithinCanonicalRoot(sb.Root(), stagingRoot) || pathutil.IsWithinCanonicalRoot(stagingRoot, sb.Root()) {
		return nil, fmt.Errorf("staging root %q overlaps workspace root %q", stagingRoot, sb.Root())
	}
	stagingCleaned := false
	cleanupStaging := func() {
		if stagingCleaned || leaseLost.Load() {
			return
		}
		stagingCleaned = true
		_ = os.RemoveAll(stagingRoot)
	}
	_ = os.RemoveAll(stagingRoot)
	defer cleanupStaging()

	stagingDir, stagingTmpDir, err := sandbox.StageWorkspaceForExecution(sb, stagingRoot, normEdits)
	if err != nil {
		return nil, fmt.Errorf("stage workspace for execution: %w", err)
	}

	persistExecCheckpoint := func(status types.TaskExecutionStatus, cmdRes []types.ExecutedCommandResult) error {
		cpAt := time.Now().UTC()
		ckpt := types.TaskExecutionAttempt{
			AttemptID:              attemptID,
			TaskID:                 targetTask.ID,
			TaskRevision:           int(expectedTaskRev),
			AutonomyMode:           effectiveMode,
			Status:                 status,
			StagingDir:             stagingDir,
			BaseManifestSHA256:     baseManifestSHA,
			StagedPatchSHA256:      stagedPatchSHA,
			TargetFiles:            slices.Clone(targetPaths),
			Edits:                  types.CloneFileEditOps(normEdits),
			VerifyCommandIDs:       slices.Clone(verifyCmdIDs),
			CommandResults:         redactCommandResults(cmdRes),
			DiagnosisIterations:    prevDiag,
			MaxDiagnosisIterations: maxDiag,
			ConsequentialReasons:   slices.Clone(consequentialReasons),
			ConfirmationRequired:   len(consequentialReasons) > 0,
			ApprovalID:             approvalID,
			Warnings:               types.CloneStringSlice(warnings),
			StartedAt:              startedAt,
			UpdatedAt:              cpAt,
		}
		if _, uerr := tc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
			if err := ensureLiveSessionInStore(tc.store, auditID); err != nil {
				return err
			}
			if st.ActiveAttempt != nil {
				return fmt.Errorf("%w: audit %s has active collaboration attempt %s (%s)", session.ErrCollabAttemptActive, auditID, st.ActiveAttempt.AttemptID, st.ActiveAttempt.Kind)
			}
			cIdx := findTaskIdxByID(st.Tasks, taskID)
			if cIdx < 0 {
				return fmt.Errorf("improvement task %q not found in audit %s", taskID, auditID)
			}
			t := &st.Tasks[cIdx]
			if t.Revision != expectedTaskRev {
				return fmt.Errorf("%w: task %s revision changed from %d to %d during %s checkpoint", collab.ErrTaskRevisionMismatch, t.ID, expectedTaskRev, t.Revision, status)
			}
			cp := types.CloneTaskExecutionAttempt(ckpt)
			t.ActiveExecution = &cp
			if strings.TrimSpace(t.TaskOriginClass) == "" {
				t.TaskOriginClass = effectiveOriginClass
			}
			if optInVerified {
				t.OptionalProductOpportunity = true
				t.OptionalOpportunityOptInVerified = true
				t.OptionalOpportunityOptInDigest = optInDigest
				t.OptionalOpportunityOptInAt = optInAt
			}
			t.UpdatedAt = cpAt
			return nil
		}); uerr != nil {
			return uerr
		}
		return tc.runOnAfterTaskExecCheckpoint(auditID, targetTask.ID, attemptID, status)
	}

	if cerr := persistExecCheckpoint(types.TaskExecStaged, nil); cerr != nil {
		return nil, cerr
	}

	hbCtx, hbCancel := context.WithCancel(ctx)
	cmdCtx, cmdCancel := context.WithCancel(ctx)
	hbDone := make(chan struct{})
	if len(verifyCmdIDs) > 0 {
		hbInterval := tc.effectiveLeaseHeartbeatInterval()
		go func() {
			defer close(hbDone)
			ticker := time.NewTicker(hbInterval)
			defer ticker.Stop()
			for {
				select {
				case <-hbCtx.Done():
					return
				case <-ticker.C:
					if _, herr := execLease.HeartbeatLease(wsHash, attemptID, ownerToken); herr != nil {
						if errors.Is(herr, session.ErrWorkspaceLeaseMismatch) ||
							errors.Is(herr, session.ErrLeaseOwnerMismatch) ||
							errors.Is(herr, session.ErrWorkspaceLeaseQuarantined) ||
							errors.Is(herr, session.ErrWorkspaceLeaseNotFound) {
							leaseLostMu.Lock()
							leaseLostErr = fmt.Errorf("workspace execution lease lost during verification: %w", herr)
							leaseLostMu.Unlock()
							leaseLost.Store(true)
							cmdCancel()
							return
						}
					}
				}
			}
		}()
	} else {
		close(hbDone)
	}
	stopHeartbeat := func() {
		hbCancel()
		<-hbDone
		cmdCancel()
	}
	defer stopHeartbeat()

	var cmdResults []types.ExecutedCommandResult
	var execFailureErr error
	for _, cmdID := range verifyCmdIDs {
		execRes, cmdWarnings, rerr := sb.RunVerifyCommandConfined(cmdCtx, cmdID, sandbox.ConfinedExecOptions{
			StagingDir:           stagingDir,
			StagingTmpDir:        stagingTmpDir,
			Wrapper:              tc.cfg.Autonomy.ExecSandboxWrapper,
			AllowUnconfined:      tc.cfg.Autonomy.AllowUnconfinedTestSubprocesses,
			RequireExecutionSafe: true,
		})
		warnings = appendUniqueWarnings(warnings, cmdWarnings...)
		if rerr != nil {
			execFailureErr = fmt.Errorf("run confined verify command %q: %w", cmdID, rerr)
			break
		}
		cmdResults = append(cmdResults, types.ExecutedCommandResult{
			CommandID: execRes.CommandID,
			Command:   slices.Clone(execRes.Command),
			Status:    execRes.Status,
			ExitCode:  execRes.ExitCode,
			Output:    execRes.Output,
			Reason:    execRes.Reason,
		})
		if execRes.Status != "executed" || execRes.ExitCode != 0 {
			execFailureErr = fmt.Errorf("confined verify command %q failed (status=%s, exit_code=%d): %s",
				cmdID, execRes.Status, execRes.ExitCode, redactSecretString(strings.TrimSpace(execRes.Reason)))
			break
		}
		if ierr := verifyStagedTargetsIntegrity(stagingDir, normEdits, expectedPostHashes); ierr != nil {
			execFailureErr = fmt.Errorf("staged target integrity verification failed after command %q: %w", cmdID, ierr)
			break
		}
	}
	stopHeartbeat()
	if leaseLost.Load() {
		leaseLostMu.Lock()
		lerr := leaseLostErr
		leaseLostMu.Unlock()
		if lerr == nil {
			lerr = session.ErrLeaseOwnerMismatch
		}
		return nil, lerr
	}

	redactedCmdResults := redactCommandResults(cmdResults)

	failStagedAttempt := func(cause error) (*transport.TasksResponse, error) {
		failAt := time.Now().UTC()
		nextDiag := prevDiag + 1
		redactedErrMsg := redactSecretString(cause.Error())
		failedAttempt := types.TaskExecutionAttempt{
			AttemptID:              attemptID,
			TaskID:                 targetTask.ID,
			TaskRevision:           int(expectedTaskRev),
			AutonomyMode:           effectiveMode,
			Status:                 types.TaskExecFailed,
			StagingDir:             stagingDir,
			BaseManifestSHA256:     baseManifestSHA,
			StagedPatchSHA256:      stagedPatchSHA,
			TargetFiles:            slices.Clone(targetPaths),
			Edits:                  types.CloneFileEditOps(normEdits),
			VerifyCommandIDs:       slices.Clone(verifyCmdIDs),
			CommandResults:         redactedCmdResults,
			DiagnosisIterations:    nextDiag,
			MaxDiagnosisIterations: maxDiag,
			ConsequentialReasons:   slices.Clone(consequentialReasons),
			ConfirmationRequired:   len(consequentialReasons) > 0,
			ApprovalID:             approvalID,
			Warnings:               types.CloneStringSlice(warnings),
			LastError:              redactedErrMsg,
			StartedAt:              startedAt,
			UpdatedAt:              failAt,
			CompletedAt:            &failAt,
		}
		var failedTask *types.ImprovementTask
		failedCS, uerr := tc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
			if err := ensureLiveSessionInStore(tc.store, auditID); err != nil {
				return err
			}
			cIdx := findTaskIdxByID(st.Tasks, taskID)
			if cIdx < 0 {
				return fmt.Errorf("improvement task %q not found in audit %s", taskID, auditID)
			}
			t := &st.Tasks[cIdx]
			if t.Revision != expectedTaskRev {
				return fmt.Errorf("%w: task %s revision changed from %d to %d", collab.ErrTaskRevisionMismatch, t.ID, expectedTaskRev, t.Revision)
			}
			cp := types.CloneTaskExecutionAttempt(failedAttempt)
			t.ActiveExecution = &cp
			t.ExecutionHistory = append(t.ExecutionHistory, types.CloneTaskExecutionAttempt(failedAttempt))
			t.UpdatedAt = failAt
			cpTask := types.CloneImprovementTask(*t)
			failedTask = &cpTask
			return nil
		})
		if uerr != nil {
			return nil, fmt.Errorf("%w (also failed persisting failed attempt: %v)", cause, uerr)
		}
		cleanupStaging()
		if rerr := execLease.ReleaseLease(wsHash, attemptID, ownerToken); rerr == nil {
			leaseReleased = true
		}
		cpAttempt := types.CloneTaskExecutionAttempt(failedAttempt)
		resp := buildExecTasksResponse(auditID, failedCS, failedTask, detailMode, false, warnings, nil, &cpAttempt, false, nil)
		resp.CommandResults = redactCommandResults(redactedCmdResults)
		resp.DiagnosisSummary = buildTaskFailureDiagnosisSummary(targetTask.ID, attemptID, nextDiag, maxDiag, resp.CommandResults, cause)
		if maxDiag > 0 {
			resp.NextAction = fmt.Sprintf("Inspect command_results and diagnosis_summary (%d/%d diagnosis iterations used), adjust edits, and retry execute or implement manually.", nextDiag, maxDiag)
		} else {
			resp.NextAction = fmt.Sprintf("Inspect command_results and diagnosis_summary (diagnosis iteration %d), adjust edits, and retry execute or implement manually.", nextDiag)
		}
		return resp, cause
	}

	if execFailureErr != nil {
		return failStagedAttempt(execFailureErr)
	}
	if len(verifyCmdIDs) > 0 {
		if cerr := persistExecCheckpoint(types.TaskExecTested, redactedCmdResults); cerr != nil {
			return nil, cerr
		}
	}

	// 8. Immutable Patch-Bound Consequential Confirmation (F-011).
	targetPathsDigest := session.ComputeAffectedFilesDigest(targetPaths)
	var confirmationID string
	if len(consequentialReasons) > 0 {
		conf, cerr := execLease.FindValidConsequentialConfirmation(
			wsHash,
			auditID,
			targetTask.ID,
			int(expectedTaskRev),
			attemptID,
			baseManifestSHA,
			stagedPatchSHA,
			targetPathsDigest,
			time.Time{},
		)
		if cerr != nil {
			return nil, fmt.Errorf("lookup consequential confirmation: %w", cerr)
		}
		if conf == nil {
			now := time.Now().UTC()
			confirmWarn := fmt.Sprintf(
				"consequential operation confirmation required (%s): run `crossverify tasks confirm --audit %s --task %s --attempt %s --patch-sha %s --base-sha %s --reason \"...\"`",
				strings.Join(consequentialReasons, ", "),
				auditID,
				targetTask.ID,
				attemptID,
				stagedPatchSHA,
				baseManifestSHA,
			)
			warnings = appendUniqueWarnings(warnings, confirmWarn)
			awaitingAttempt := types.TaskExecutionAttempt{
				AttemptID:              attemptID,
				TaskID:                 targetTask.ID,
				TaskRevision:           int(expectedTaskRev),
				AutonomyMode:           effectiveMode,
				Status:                 types.TaskExecAwaitingConfirmation,
				StagingDir:             stagingDir,
				BaseManifestSHA256:     baseManifestSHA,
				StagedPatchSHA256:      stagedPatchSHA,
				TargetFiles:            slices.Clone(targetPaths),
				Edits:                  types.CloneFileEditOps(normEdits),
				VerifyCommandIDs:       slices.Clone(verifyCmdIDs),
				CommandResults:         redactedCmdResults,
				DiagnosisIterations:    prevDiag,
				MaxDiagnosisIterations: maxDiag,
				ConsequentialReasons:   slices.Clone(consequentialReasons),
				ConfirmationRequired:   true,
				ApprovalID:             approvalID,
				Warnings:               types.CloneStringSlice(warnings),
				StartedAt:              startedAt,
				UpdatedAt:              now,
			}
			var updatedTask *types.ImprovementTask
			var replayed bool
			updatedCS, uerr := tc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
				if err := ensureLiveSessionInStore(tc.store, auditID); err != nil {
					return err
				}
				if replayT, ok, rerr := checkTasksReplayOp(st, opKey, idempFP, req.IdempotencyKey); rerr != nil {
					return rerr
				} else if ok {
					updatedTask = replayT
					replayed = true
					return nil
				}
				cIdx := findTaskIdxByID(st.Tasks, taskID)
				if cIdx < 0 {
					return fmt.Errorf("improvement task %q not found in audit %s", taskID, auditID)
				}
				t := &st.Tasks[cIdx]
				if t.Revision != expectedTaskRev {
					return fmt.Errorf("%w: task %s revision changed from %d to %d", collab.ErrTaskRevisionMismatch, t.ID, expectedTaskRev, t.Revision)
				}
				cp := types.CloneTaskExecutionAttempt(awaitingAttempt)
				t.ActiveExecution = &cp
				if strings.TrimSpace(t.TaskOriginClass) == "" {
					t.TaskOriginClass = effectiveOriginClass
				}
				if optInVerified {
					t.OptionalProductOpportunity = true
					t.OptionalOpportunityOptInVerified = true
					t.OptionalOpportunityOptInDigest = optInDigest
					t.OptionalOpportunityOptInAt = optInAt
				}
				t.UpdatedAt = now
				if opKey != "" {
					if st.AppliedOpIDs == nil {
						st.AppliedOpIDs = map[string]types.OpReceipt{}
					}
					st.AppliedOpIDs[opKey] = types.OpReceipt{
						Key:                opKey,
						RequestFingerprint: idempFP,
						ResourceID:         t.ID,
						Status:             "applied",
						RecordedAt:         now,
					}
				}
				cpT := types.CloneImprovementTask(*t)
				updatedTask = &cpT
				return nil
			})
			if uerr != nil {
				return nil, uerr
			}
			cleanupStaging()
			if rerr := execLease.ReleaseLease(wsHash, attemptID, ownerToken); rerr != nil {
				return nil, fmt.Errorf("release execution lease while awaiting confirmation: %w", rerr)
			}
			leaseReleased = true
			activeOut := awaitingAttempt
			if updatedTask != nil && updatedTask.ActiveExecution != nil {
				activeOut = types.CloneTaskExecutionAttempt(*updatedTask.ActiveExecution)
			}
			return buildExecTasksResponse(auditID, updatedCS, updatedTask, detailMode, replayed, warnings, nil, &activeOut, true, nil), nil
		}
		confirmationID = conf.ConfirmationID
	}

	// 9. Revalidate workspace write authorization, objective grant, approvals + Pre-Promotion Durable Intent + Verified Backup Bundle + Atomic Promotion (F-001, F-003, F-013).
	reWSWriteAuth := config.ResolveWorkspaceWriteAuthorization(tc.cfg, pol.CanonicalWorkspace)
	if !reWSWriteAuth.Authorized {
		return nil, fmt.Errorf("task promotion denied: workspace %q is no longer authorized for writes (set autonomy.allow_writes: true or run `crossverify init --workspace %q`)", pol.CanonicalWorkspace, pol.CanonicalWorkspace)
	}
	if len(reWSWriteAuth.ScopePaths) > 0 {
		for _, tp := range targetPaths {
			if !config.MatchAllowedScopePaths(tp, reWSWriteAuth.ScopePaths) {
				return nil, fmt.Errorf("workspace write scope denied before promotion: target path %q is outside authorized workspace scope_paths %v for workspace %q",
					tp, reWSWriteAuth.ScopePaths, pol.CanonicalWorkspace)
			}
		}
	}
	if effectiveOriginClass == types.TaskOriginUserAuthorizedRequest {
		reOrigin, reGrant, reGrantErr := ResolveEffectiveTaskOriginClassWithGrant(
			&targetTask,
			preCS,
			execLease,
			wsHash,
			auditID,
			callerSessionID,
			time.Now().UTC(),
		)
		if reGrantErr != nil || reOrigin != types.TaskOriginUserAuthorizedRequest || reGrant == nil {
			return nil, fmt.Errorf("AWAITING_APPROVAL: objective grant %s invalidated before promotion for task %s (rev %d): %v",
				targetTask.ObjectiveGrantID, targetTask.ID, expectedTaskRev, reGrantErr)
		}
		if !approvalRequiredByScopeExpansion && len(reGrant.AllowedScopePaths) > 0 && !affectedFilesWithinGrantScope(targetPaths, reGrant.AllowedScopePaths) {
			return nil, fmt.Errorf("AWAITING_APPROVAL: staged target paths %v exceed revalidated objective grant %s allowed_scope_paths %v before promotion for task %s (rev %d)",
				targetPaths, reGrant.GrantID, reGrant.AllowedScopePaths, targetTask.ID, expectedTaskRev)
		}
	}
	requirePreApproval := tc.cfg != nil && tc.cfg.Autonomy.RequireTaskApproval != nil && *tc.cfg.Autonomy.RequireTaskApproval
	if approvalRequiredByOrigin || approvalRequiredByScopeExpansion || (effectiveMode == config.AutonomyModeCollaborative && (requirePreApproval || approvalID != "")) {
		reApp, rerr := execLease.FindValidTaskApproval(wsHash, auditID, targetTask.ID, int(expectedTaskRev), affDigest, time.Time{})
		if rerr != nil {
			return nil, fmt.Errorf("revalidate task approval: %w", rerr)
		}
		if reApp == nil {
			if approvalRequiredByOrigin || approvalRequiredByScopeExpansion {
				return nil, fmt.Errorf("AWAITING_APPROVAL: operator task approval expired or invalidated before promotion for task %s (rev %d, origin=%s)", targetTask.ID, expectedTaskRev, effectiveOriginClass)
			}
			return nil, fmt.Errorf("collaborative task approval expired or invalidated before promotion for task %s (rev %d)", targetTask.ID, expectedTaskRev)
		}
		if approvalRequiredByOrigin {
			if verr := validateTaskApprovalRecordWithGrantFallback(reApp, effectiveOriginClass, targetTask.TaskOriginClass, grantErr != nil, targetTask.AffectedFiles, effectiveOriginScope, targetPaths, isOptionalOpp); verr != nil {
				return nil, fmt.Errorf("AWAITING_APPROVAL: task approval invalid before promotion for task %s (rev %d): %w", targetTask.ID, expectedTaskRev, verr)
			}
			if isOptionalOpp {
				optInVerified = true
				optInDigest = reApp.RecordDigest
				optInAt = reApp.ApprovedAt.UTC().Format(time.RFC3339)
			}
		} else if approvalRequiredByScopeExpansion {
			if verr := validateExpandedScopeApproval(reApp, effectiveOriginClass, targetPaths); verr != nil {
				return nil, fmt.Errorf("AWAITING_APPROVAL: expanded-scope task approval invalid before promotion for task %s (rev %d): %w", targetTask.ID, expectedTaskRev, verr)
			}
		}
		approvalID = reApp.ApprovalID
	}
	if len(consequentialReasons) > 0 {
		reConf, rerr := execLease.FindValidConsequentialConfirmation(
			wsHash,
			auditID,
			targetTask.ID,
			int(expectedTaskRev),
			attemptID,
			baseManifestSHA,
			stagedPatchSHA,
			targetPathsDigest,
			time.Time{},
		)
		if rerr != nil {
			return nil, fmt.Errorf("revalidate consequential confirmation: %w", rerr)
		}
		if reConf == nil {
			return nil, fmt.Errorf("consequential confirmation expired or invalidated before promotion for task %s attempt %s", targetTask.ID, attemptID)
		}
		confirmationID = reConf.ConfirmationID
	}

	if ierr := verifyStagedTargetsIntegrity(stagingDir, normEdits, expectedPostHashes); ierr != nil {
		return failStagedAttempt(fmt.Errorf("staged target integrity verification failed before promotion: %w", ierr))
	}

	bundlePath := filepath.Join(sessionsDir, "backups", attemptID+".bundle.json")
	bundlePreHashes, bundleSHA256, err := sandbox.CreateVerifiedBackupBundle(sb, targetPaths, bundlePath)
	if err != nil {
		return nil, fmt.Errorf("create verified backup bundle: %w", err)
	}
	if !fileHashMapsEqual(bundlePreHashes, preWriteHashes) {
		return nil, errors.New("live workspace files drifted between staging validation and backup bundle creation; aborting before promotion")
	}
	expectedPostModes, err := sandbox.ComputeExpectedPostWriteModes(sb, normEdits)
	if err != nil {
		return nil, fmt.Errorf("compute expected post-write modes: %w", err)
	}

	promNow := time.Now().UTC()
	intent := types.PromotionIntent{
		AttemptID:               attemptID,
		WorkspaceHash:           wsHash,
		AuditID:                 auditID,
		TaskID:                  targetTask.ID,
		TaskRevision:            int(expectedTaskRev),
		OwnerPID:                os.Getpid(),
		Status:                  types.PromotionIntentPromoting,
		TargetFiles:             slices.Clone(targetPaths),
		PreWriteHashes:          types.CloneStringMap(bundlePreHashes),
		ExpectedPostWriteHashes: types.CloneStringMap(expectedPostHashes),
		ExpectedPostWriteModes:  expectedPostModes,
		BackupBundlePath:        bundlePath,
		BackupBundleSHA256:      bundleSHA256,
		StartedAt:               promNow,
		UpdatedAt:               promNow,
	}

	leaseWithIntent, err := execLease.BeginPromotionIntent(wsHash, attemptID, ownerToken, intent)
	if err != nil {
		return nil, fmt.Errorf("begin durable promotion intent: %w", err)
	}
	leaseKeepHeld = true

	promotingAttempt := types.TaskExecutionAttempt{
		AttemptID:              attemptID,
		TaskID:                 targetTask.ID,
		TaskRevision:           int(expectedTaskRev),
		AutonomyMode:           effectiveMode,
		Status:                 types.TaskExecPromoting,
		StagingDir:             stagingDir,
		BaseManifestSHA256:     baseManifestSHA,
		StagedPatchSHA256:      stagedPatchSHA,
		TargetFiles:            slices.Clone(targetPaths),
		Edits:                  types.CloneFileEditOps(normEdits),
		VerifyCommandIDs:       slices.Clone(verifyCmdIDs),
		CommandResults:         redactedCmdResults,
		DiagnosisIterations:    prevDiag,
		MaxDiagnosisIterations: maxDiag,
		ConsequentialReasons:   slices.Clone(consequentialReasons),
		ConfirmationRequired:   len(consequentialReasons) > 0,
		ConfirmationID:         confirmationID,
		ApprovalID:             approvalID,
		PromotionIntent:        types.ClonePromotionIntent(leaseWithIntent.PromotionIntent),
		Warnings:               types.CloneStringSlice(warnings),
		StartedAt:              startedAt,
		UpdatedAt:              promNow,
	}

	markPromotionInterruptedInCollab := func(reason string) {
		_, _ = tc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
			if err := ensureLiveSessionInStore(tc.store, auditID); err != nil {
				return err
			}
			cIdx := findTaskIdxByID(st.Tasks, taskID)
			if cIdx < 0 {
				return nil
			}
			t := &st.Tasks[cIdx]
			if t.ActiveExecution != nil && t.ActiveExecution.AttemptID == attemptID {
				intNow := time.Now().UTC()
				t.ActiveExecution.Status = types.TaskExecPromotionInterrupted
				t.ActiveExecution.LastError = reason
				t.ActiveExecution.UpdatedAt = intNow
				if t.ActiveExecution.PromotionIntent != nil {
					t.ActiveExecution.PromotionIntent.Status = types.PromotionIntentInterrupted
					t.ActiveExecution.PromotionIntent.UpdatedAt = intNow
				}
				t.UpdatedAt = intNow
			}
			return nil
		})
	}

	if _, uerr := tc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
		if err := ensureLiveSessionInStore(tc.store, auditID); err != nil {
			return err
		}
		if st.ActiveAttempt != nil {
			return fmt.Errorf("%w: audit %s has active collaboration attempt %s (%s)", session.ErrCollabAttemptActive, auditID, st.ActiveAttempt.AttemptID, st.ActiveAttempt.Kind)
		}
		cIdx := findTaskIdxByID(st.Tasks, taskID)
		if cIdx < 0 {
			return fmt.Errorf("improvement task %q not found in audit %s", taskID, auditID)
		}
		t := &st.Tasks[cIdx]
		if t.Revision != expectedTaskRev {
			return fmt.Errorf("%w: task %s revision changed from %d to %d before promotion", collab.ErrTaskRevisionMismatch, t.ID, expectedTaskRev, t.Revision)
		}
		cp := types.CloneTaskExecutionAttempt(promotingAttempt)
		t.ActiveExecution = &cp
		t.UpdatedAt = promNow
		return nil
	}); uerr != nil {
		// Zero live workspace bytes were touched yet: release unused intent cleanly.
		cleanupStaging()
		if _, cerr := execLease.CommitPromotionIntent(wsHash, attemptID, ownerToken); cerr == nil {
			if rerr := execLease.ReleaseLease(wsHash, attemptID, ownerToken); rerr == nil {
				leaseReleased = true
				leaseKeepHeld = false
			}
		}
		return nil, uerr
	}

	// Apply edits atomically to the live workspace.
	if applyErr := sandbox.ApplyEditsToWorkspaceAtomic(sb, normEdits, bundlePreHashes); applyErr != nil {
		redactedApplyErr := redactSecretString(applyErr.Error())
		_, _ = execLease.QuarantineLease(wsHash, attemptID, ownerToken, redactedApplyErr, types.PromotionIntentInterrupted)
		markPromotionInterruptedInCollab(redactedApplyErr)
		return nil, fmt.Errorf("atomic workspace promotion failed (workspace quarantined): %w", applyErr)
	}

	// Keep PROMOTING intent recoverable until TaskImplemented + post-write snapshot are durably saved in CollabStore.
	implSnap, snapErr := captureWorkspaceSnapshot(sb, targetTask.AffectedFiles)
	if snapErr != nil {
		redactedSnapErr := redactSecretString(snapErr.Error())
		_, _ = execLease.QuarantineLease(wsHash, attemptID, ownerToken, redactedSnapErr, types.PromotionIntentInterrupted)
		markPromotionInterruptedInCollab(redactedSnapErr)
		return nil, fmt.Errorf("capture post-promotion workspace snapshot (workspace quarantined): %w", snapErr)
	}
	_, implHasBaselineDelta, deltaErr := compareTaskSnapshotAgainstBaseline(sb, targetTask, implSnap)
	if deltaErr != nil {
		implHasBaselineDelta = false
	}
	if len(targetTask.AffectedFiles) == 0 && (len(targetTask.BaselineFileHashes) > 0 || len(targetTask.ImplementedFileHashes) > 0) {
		augmentFullHashesWithRecordedDiskPaths(sb, implSnap.fullFileHashes, collectRecordedMapPaths(targetTask.BaselineFileHashes, targetTask.ImplementedFileHashes))
	}
	implSnapSHA := computeEffectiveTaskSnapshotSHA(targetTask.AffectedFiles, implSnap.fullSnapshotSHA, implSnap.fullFileHashes)
	implFileHashes := extractTrackedFileHashes(targetTask.AffectedFiles, implSnap.fullFileHashes)
	implMetaHashes := extractTrackedMetadataHashes(targetTask.AffectedFiles, implSnap.metadataHashes)

	var updatedTask *types.ImprovementTask
	updatedCS, err := tc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
		if err := ensureLiveSessionInStore(tc.store, auditID); err != nil {
			return err
		}
		cIdx := findTaskIdxByID(st.Tasks, taskID)
		if cIdx < 0 {
			return fmt.Errorf("improvement task %q disappeared after promotion", taskID)
		}
		t := &st.Tasks[cIdx]
		if t.Revision != expectedTaskRev {
			return fmt.Errorf("%w: task %s revision changed from %d to %d during promotion", collab.ErrTaskRevisionMismatch, t.ID, expectedTaskRev, t.Revision)
		}

		doneAt := time.Now().UTC()
		promotedAttempt := types.CloneTaskExecutionAttempt(promotingAttempt)
		promotedAttempt.Status = types.TaskExecPromoted
		promotedAttempt.UpdatedAt = doneAt
		promotedAttempt.CompletedAt = &doneAt
		if promotedAttempt.PromotionIntent != nil {
			promotedAttempt.PromotionIntent.Status = types.PromotionIntentCommitted
			promotedAttempt.PromotionIntent.UpdatedAt = doneAt
		}

		cpActive := types.CloneTaskExecutionAttempt(promotedAttempt)
		t.ActiveExecution = &cpActive
		t.ExecutionHistory = append(t.ExecutionHistory, types.CloneTaskExecutionAttempt(promotedAttempt))

		prevStatus := t.Status
		// INV-4: Execution promotion ALWAYS transitions task to IMPLEMENTED, NEVER VERIFIED.
		t.Status = types.TaskImplemented
		if strings.TrimSpace(t.TaskOriginClass) == "" {
			t.TaskOriginClass = effectiveOriginClass
		}
		if optInVerified {
			t.OptionalProductOpportunity = true
			t.OptionalOpportunityOptInVerified = true
			t.OptionalOpportunityOptInDigest = optInDigest
			t.OptionalOpportunityOptInAt = optInAt
		}
		t.ImplementedSnapshotSHA = implSnapSHA
		t.ImplementedSnapshotFormat = taskSnapshotFormatV2Native
		t.ImplementedFileHashes = implFileHashes
		t.ImplementedMetadataHashes = types.CloneStringMap(implMetaHashes)
		t.DriftDetected = false
		t.DriftReason = ""
		t.Revision++
		t.UpdatedAt = doneAt
		applyImplementationMilestones(t, implSnapSHA, t.Revision, doneAt, implHasBaselineDelta, len(verifyCmdIDs) > 0 && len(redactedCmdResults) > 0, verifyCmdIDs)
		t.History = append(t.History, types.TaskTransition{
			FromStatus:   prevStatus,
			ToStatus:     types.TaskImplemented,
			TaskRevision: t.Revision,
			Actor:        "primary",
			Reason:       fmt.Sprintf("executed and promoted attempt %s", attemptID),
			SnapshotSHA:  implSnapSHA,
			RecordedAt:   doneAt,
		})

		if err := validateCollabTransitionPath(st.CollaborationState, types.CollabImplementationRunning); err == nil {
			st.CollaborationState = types.CollabImplementationRunning
		}

		if opKey != "" {
			if st.AppliedOpIDs == nil {
				st.AppliedOpIDs = map[string]types.OpReceipt{}
			}
			st.AppliedOpIDs[opKey] = types.OpReceipt{
				Key:                opKey,
				RequestFingerprint: idempFP,
				ResourceID:         t.ID,
				Status:             "applied",
				RecordedAt:         doneAt,
			}
		}

		cpTask := types.CloneImprovementTask(*t)
		updatedTask = &cpTask
		return nil
	})
	if err != nil {
		redactedSaveErr := redactSecretString(err.Error())
		_, _ = execLease.QuarantineLease(wsHash, attemptID, ownerToken, redactedSaveErr, types.PromotionIntentInterrupted)
		markPromotionInterruptedInCollab(redactedSaveErr)
		return nil, fmt.Errorf("persist implemented task after workspace promotion (workspace quarantined): %w", err)
	}

	if cerr := tc.runOnBeforeCommitPromotion(auditID, targetTask.ID, attemptID); cerr != nil {
		return nil, cerr
	}

	if _, cerr := execLease.CommitPromotionIntent(wsHash, attemptID, ownerToken); cerr != nil {
		_, _ = execLease.QuarantineLease(wsHash, attemptID, ownerToken, redactSecretString(cerr.Error()), types.PromotionIntentInterrupted)
		return nil, fmt.Errorf("commit promotion intent: %w", cerr)
	}

	cleanupStaging()
	if rerr := execLease.ReleaseLease(wsHash, attemptID, ownerToken); rerr != nil {
		return nil, fmt.Errorf("release workspace execution lease after promotion: %w", rerr)
	}
	leaseReleased = true
	leaseKeepHeld = false

	// Strictly AFTER releasing collab.lock and workspace lease: best-effort Knowledge Graph refresh.
	tc.refreshKnowledgeGraphAfterTaskMutation(ctx, pol, targetPaths, &taskMutationGraphMeta{
		auditID:    auditID,
		task:       updatedTask,
		attemptID:  attemptID,
		changeKind: "task_promotion",
		patchSHA:   stagedPatchSHA,
	})

	var activeOut *types.TaskExecutionAttempt
	if updatedTask != nil && updatedTask.ActiveExecution != nil {
		cp := types.CloneTaskExecutionAttempt(*updatedTask.ActiveExecution)
		activeOut = &cp
	}
	return buildExecTasksResponse(auditID, updatedCS, updatedTask, detailMode, false, warnings, nil, activeOut, false, nil), nil
}

func verifyStagedTargetsIntegrity(stagingDir string, normEdits []types.FileEditOp, expectedPostHashes map[string]string) error {
	if strings.TrimSpace(stagingDir) == "" {
		return errors.New("staging directory is empty")
	}
	stageInfo, err := os.Lstat(stagingDir)
	if err != nil {
		return fmt.Errorf("stat staging directory %q: %w", stagingDir, err)
	}
	if stageInfo.Mode()&os.ModeSymlink != 0 || !stageInfo.IsDir() {
		return fmt.Errorf("staging directory %q is a symlink or not a directory", stagingDir)
	}
	canonStaging, err := pathutil.CanonicalizeRoot(stagingDir)
	if err != nil {
		return fmt.Errorf("canonicalize staging directory %q: %w", stagingDir, err)
	}

	for _, edit := range normEdits {
		rel := strings.TrimSpace(edit.Path)
		if rel == "" {
			return errors.New("staged edit has empty path")
		}
		expectedPost, ok := expectedPostHashes[rel]
		if !ok || expectedPost == "" {
			return fmt.Errorf("missing expected post-write hash for staged target %q", rel)
		}

		resolvedAbs, relSlash, missingOnDisk, err := pathutil.ResolveWorkspacePath(rel, canonStaging, false)
		if err != nil {
			return fmt.Errorf("resolve staged target %q: %w", rel, err)
		}

		segs := strings.Split(rel, "/")
		cur := canonStaging
		var finalLstat os.FileInfo
		for i, seg := range segs {
			if seg == "" || seg == "." || seg == ".." {
				return fmt.Errorf("invalid staged target segment %q in %q", seg, rel)
			}
			cur = filepath.Join(cur, seg)
			linfo, lerr := os.Lstat(cur)
			isLast := i == len(segs)-1

			if edit.Action == "delete" {
				if errors.Is(lerr, os.ErrNotExist) {
					break
				}
				if lerr != nil {
					return fmt.Errorf("stat staged delete target %q: %w", rel, lerr)
				}
				if linfo.Mode()&os.ModeSymlink != 0 {
					return fmt.Errorf("access denied: staged delete target %q is or traverses a symlink", rel)
				}
				if isLast {
					return fmt.Errorf("staged delete target %q still exists (expected %s)", rel, expectedPost)
				}
				if !linfo.IsDir() {
					return fmt.Errorf("access denied: staged delete target %q traverses non-directory %q", rel, cur)
				}
				continue
			}

			if lerr != nil {
				return fmt.Errorf("stat staged target %q: %w", rel, lerr)
			}
			if linfo.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("access denied: staged target %q is or traverses a symlink", rel)
			}
			if !isLast {
				if !linfo.IsDir() {
					return fmt.Errorf("access denied: staged target %q traverses non-directory %q", rel, cur)
				}
				continue
			}
			if !linfo.Mode().IsRegular() {
				return fmt.Errorf("access denied: staged target %q is not a regular file", rel)
			}
			finalLstat = linfo
		}

		if runtime.GOOS == "windows" {
			if !strings.EqualFold(relSlash, rel) {
				return fmt.Errorf("staged target %q resolved to unexpected relative path %q", rel, relSlash)
			}
		} else if relSlash != rel {
			return fmt.Errorf("staged target %q resolved to unexpected relative path %q", rel, relSlash)
		}

		if edit.Action == "delete" {
			if !missingOnDisk {
				return fmt.Errorf("staged delete target %q still exists", rel)
			}
			if expectedPost != sandbox.DeletedFileHashMarker {
				return fmt.Errorf("staged delete target %q has unexpected post-write marker %q", rel, expectedPost)
			}
			continue
		}

		if missingOnDisk {
			return fmt.Errorf("staged target %q is missing on disk", rel)
		}
		if finalLstat == nil {
			return fmt.Errorf("staged target %q stat info missing", rel)
		}
		if finalLstat.Size() > sandbox.MaxReadFileBytes {
			return fmt.Errorf("staged target %q exceeds maximum readable size (%d bytes)", rel, sandbox.MaxReadFileBytes)
		}
		f, oerr := os.Open(resolvedAbs)
		if oerr != nil {
			return fmt.Errorf("open staged target %q: %w", rel, oerr)
		}
		fdInfo, serr := f.Stat()
		if serr != nil {
			_ = f.Close()
			return fmt.Errorf("stat open staged target %q: %w", rel, serr)
		}
		if !fdInfo.Mode().IsRegular() || !os.SameFile(finalLstat, fdInfo) {
			_ = f.Close()
			return fmt.Errorf("access denied: staged target %q changed concurrently or is not a regular file", rel)
		}
		data, rerr := io.ReadAll(io.LimitReader(f, sandbox.MaxReadFileBytes+1))
		_ = f.Close()
		if rerr != nil {
			return fmt.Errorf("read staged target %q: %w", rel, rerr)
		}
		if int64(len(data)) > sandbox.MaxReadFileBytes {
			return fmt.Errorf("staged target %q exceeds maximum readable size (%d bytes)", rel, sandbox.MaxReadFileBytes)
		}
		postLstat, perr := os.Lstat(cur)
		if perr != nil {
			return fmt.Errorf("re-stat staged target %q: %w", rel, perr)
		}
		if postLstat.Mode()&os.ModeSymlink != 0 || !postLstat.Mode().IsRegular() || !os.SameFile(postLstat, fdInfo) {
			return fmt.Errorf("access denied: staged target %q changed concurrently during integrity check", rel)
		}
		actualSHA := types.SHA256Hex(data)
		if actualSHA != expectedPost {
			return fmt.Errorf("staged target %q integrity mismatch (got %s, expected %s)", rel, actualSHA, expectedPost)
		}
	}
	return nil
}
