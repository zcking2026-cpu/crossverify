package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"crossverify/internal/collab"
	"crossverify/internal/config"
	"crossverify/internal/intel"
	"crossverify/internal/persistence"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func resolveTaskWorkspaceHashStrict(sess *persistence.Session, action string) (string, error) {
	ws := session.ResolveSessionWorkspace(sess)
	if ws == "" {
		return "", nil
	}
	_, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		return "", fmt.Errorf("resolve workspace identity for task %s: %w", action, err)
	}
	return wsHash, nil
}

func ensureAttemptLeaseSafeForStateChange(
	execLease *session.ExecutionLeaseStore,
	wsHash, taskID, attemptID, action string,
) error {
	if wsHash == "" || execLease == nil {
		return nil
	}
	lease, lerr := execLease.LoadLeaseArtifactFree(wsHash)
	if lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("inspect workspace execution lease before %s: %w", action, lerr)
	}
	if lease != nil && lease.AttemptID == attemptID {
		if lease.Status == types.WorkspaceLeaseQuarantined ||
			(lease.PromotionIntent != nil && lease.PromotionIntent.Status == types.PromotionIntentPromoting) {
			return fmt.Errorf("cannot %s task %s while workspace execution lease is %s or PROMOTING", action, taskID, lease.Status)
		}
		if lease.Status == types.WorkspaceLeaseActive {
			return fmt.Errorf("%w: cannot %s task %s while active execution holds workspace lease (%s)", session.ErrWorkspaceLeaseBusy, action, taskID, attemptID)
		}
	}
	return nil
}

// ensureTaskLeaseSafeForMetadataChange verifies that no live or quarantined execution lease
// currently owns (auditID, taskID) before applying metadata-only host lifecycle changes.
// Uses LoadLeaseArtifactFree so missing locks/ directories are never created.
func ensureTaskLeaseSafeForMetadataChange(
	execLease *session.ExecutionLeaseStore,
	sess *persistence.Session,
	auditID, taskID, action string,
) error {
	if execLease == nil {
		return nil
	}
	wsHash, werr := resolveTaskWorkspaceHashStrict(sess, action)
	if werr != nil {
		return werr
	}
	if wsHash == "" {
		return nil
	}
	lease, lerr := execLease.LoadLeaseArtifactFree(wsHash)
	if lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("inspect workspace execution lease before %s: %w", action, lerr)
	}
	if lease != nil && lease.AuditID == auditID && lease.TaskID == taskID {
		if lease.Status == types.WorkspaceLeaseQuarantined ||
			(lease.PromotionIntent != nil && (lease.PromotionIntent.Status == types.PromotionIntentPromoting ||
				lease.PromotionIntent.Status == types.PromotionIntentInterrupted)) {
			return fmt.Errorf("%w: cannot %s task %s while workspace execution lease is %s or PROMOTING", session.ErrWorkspaceLeaseQuarantined, action, taskID, lease.Status)
		}
		if lease.Status == types.WorkspaceLeaseActive {
			return fmt.Errorf("%w: cannot %s task %s while active execution holds workspace lease (%s)", session.ErrWorkspaceLeaseBusy, action, taskID, lease.AttemptID)
		}
	}
	return nil
}

func (tc *tasksCoordinator) rollbackTask(
	ctx context.Context,
	auditID string,
	sess *persistence.Session,
	req transport.TasksRequest,
	detailMode string,
	operatorAuthorized bool,
) (*transport.TasksResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	taskID := strings.TrimSpace(req.TaskID)
	if taskID == "" {
		return nil, errors.New("task_id is required for action=rollback")
	}

	return tc.withIdempotencyInFlight(ctx, auditID, req, func(opKey, idempFP string) (*transport.TasksResponse, error) {
		preCS, err := tc.loadAndLazyIngest(auditID, sess)
		if err != nil {
			return nil, err
		}
		if replayedTask, ok, rerr := checkTasksReplayOp(preCS, opKey, idempFP, req.IdempotencyKey); rerr != nil {
			return nil, rerr
		} else if ok {
			var activeOut *types.TaskExecutionAttempt
			var entries []types.PromotionRecoveryEntry
			reqAtt := strings.TrimSpace(req.AttemptID)
			if replayedTask.ActiveExecution != nil && (reqAtt == "" || replayedTask.ActiveExecution.AttemptID == reqAtt) {
				cp := types.CloneTaskExecutionAttempt(*replayedTask.ActiveExecution)
				activeOut = &cp
				entries = types.ClonePromotionRecoveryEntries(cp.RecoveryEntries)
			} else {
				for i := len(replayedTask.ExecutionHistory) - 1; i >= 0; i-- {
					if reqAtt == "" || replayedTask.ExecutionHistory[i].AttemptID == reqAtt {
						cp := types.CloneTaskExecutionAttempt(replayedTask.ExecutionHistory[i])
						activeOut = &cp
						entries = types.ClonePromotionRecoveryEntries(cp.RecoveryEntries)
						break
					}
				}
			}
			return buildExecTasksResponse(auditID, preCS, replayedTask, detailMode, true, nil, nil, activeOut, false, entries), nil
		}

		// Operator Autonomy Ceiling (F-011, Phase 10 F-003): MCP verify_tasks(rollback) cannot mutate
		// workspace files when effective autonomy is advisory or workspace writes are unauthorized;
		// only Go-internal interactive CLI operator rollback bypasses this agent write ceiling.
		if !operatorAuthorized {
			effectiveMode, err := resolveEffectiveTaskAutonomyMode(tc.cfg, sess, req.AutonomyMode)
			if err != nil {
				return nil, err
			}
			if effectiveMode == config.AutonomyModeAdvisory {
				return nil, fmt.Errorf("task rollback denied in Read-only (%q) autonomy mode: workspace writes require collaborative or autonomous mode (run `crossverify tasks rollback --audit %s --task %s` in an interactive terminal)",
					effectiveMode, auditID, taskID)
			}
		}

		ws := session.ResolveSessionWorkspace(sess)
		if ws == "" {
			return nil, fmt.Errorf("audit %s has no workspace_path for task rollback", auditID)
		}
		sessionsDir := tc.effectiveSessionsDir()
		if err := config.ValidateNoWorkspaceStoreOverlap(ws, sessionsDir); err != nil {
			return nil, err
		}
		sb, pol, _, warnings, err := buildStrictWorkspaceSandboxForTasks(ws, tc.cfg)
		if err != nil {
			return nil, err
		}
		var wsWriteAuth config.WorkspaceWriteAuth
		if !operatorAuthorized {
			wsWriteAuth = config.ResolveWorkspaceWriteAuthorization(tc.cfg, pol.CanonicalWorkspace)
			if !wsWriteAuth.Authorized {
				return nil, fmt.Errorf("task rollback denied: workspace %q is not authorized for writes (set autonomy.allow_writes: true in operator global config, run one-time scoped `crossverify init --workspace %q`, or run `crossverify tasks rollback --audit %s --task %s` in an interactive terminal)",
					pol.CanonicalWorkspace, pol.CanonicalWorkspace, auditID, taskID)
			}
		}

		if preCS.ActiveAttempt != nil {
			return nil, fmt.Errorf("%w: audit %s has active collaboration attempt %s (%s)", session.ErrCollabAttemptActive, auditID, preCS.ActiveAttempt.AttemptID, preCS.ActiveAttempt.Kind)
		}
		idx := findTaskIdxByID(preCS.Tasks, taskID)
		if idx < 0 {
			return nil, fmt.Errorf("improvement task %q not found in audit %s", taskID, auditID)
		}
		targetTask := preCS.Tasks[idx]
		if req.ExpectedRevision > 0 && targetTask.Revision != req.ExpectedRevision {
			return nil, fmt.Errorf("%w: task %s has revision %d, expected %d", collab.ErrTaskRevisionMismatch, targetTask.ID, targetTask.Revision, req.ExpectedRevision)
		}

		wsHash := pol.WorkspaceHash
		execLease := tc.effectiveExecLeaseStore()

		reqAtt := strings.TrimSpace(req.AttemptID)
		resolveAttemptIntent := func(t types.ImprovementTask) (string, *types.PromotionIntent) {
			if t.ActiveExecution != nil &&
				(reqAtt == "" || t.ActiveExecution.AttemptID == reqAtt) &&
				t.ActiveExecution.PromotionIntent != nil {
				return t.ActiveExecution.AttemptID, types.ClonePromotionIntent(t.ActiveExecution.PromotionIntent)
			}
			for i := len(t.ExecutionHistory) - 1; i >= 0; i-- {
				h := &t.ExecutionHistory[i]
				if h.PromotionIntent == nil {
					continue
				}
				if reqAtt != "" && h.AttemptID != reqAtt {
					continue
				}
				return h.AttemptID, types.ClonePromotionIntent(h.PromotionIntent)
			}
			return "", nil
		}
		_, intent := resolveAttemptIntent(targetTask)
		if intent == nil && execLease != nil {
			if lease, lerr := execLease.LoadLeaseArtifactFree(wsHash); lerr == nil && lease != nil && lease.PromotionIntent != nil {
				if lease.AuditID == auditID && lease.TaskID == targetTask.ID && (reqAtt == "" || lease.AttemptID == reqAtt) {
					intent = types.ClonePromotionIntent(lease.PromotionIntent)
				}
			}
		}
		if intent == nil {
			return nil, fmt.Errorf("no promotion intent found to roll back for task %s", targetTask.ID)
		}
		if !operatorAuthorized && len(wsWriteAuth.ScopePaths) > 0 {
			if serr := validateRollbackPathsWithinWorkspaceScope(intent, wsWriteAuth.ScopePaths); serr != nil {
				return nil, fmt.Errorf("task rollback denied: %w for workspace %q (run `crossverify tasks rollback --audit %s --task %s` in an interactive terminal)",
					serr, pol.CanonicalWorkspace, auditID, taskID)
			}
		}
		targetAttemptID := intent.AttemptID
		if execLease == nil {
			return nil, errors.New("execution lease store is not initialized for rollback")
		}
		if herr := tc.runOnAfterRollbackPrecheck(auditID, targetTask.ID, targetAttemptID); herr != nil {
			return nil, herr
		}
		recoveryToken, preClaimLease, cerr := execLease.ClaimRecoveryLease(wsHash, auditID, targetTask.ID, targetAttemptID, os.Getpid())
		if cerr != nil {
			return nil, fmt.Errorf("claim recovery lease for task %s attempt %s: %w", targetTask.ID, targetAttemptID, cerr)
		}
		hadPreExistingQuarantine := preClaimLease != nil
		preExistingQuarantineReason := ""
		if preClaimLease != nil {
			preExistingQuarantineReason = preClaimLease.QuarantinedReason
		}
		restoreStarted := false
		recoveryFinalized := false
		defer func() {
			if !recoveryFinalized {
				clearQ := !restoreStarted && !hadPreExistingQuarantine
				reason := "rollback aborted before completion"
				if clearQ {
					reason = ""
				} else if !restoreStarted && hadPreExistingQuarantine {
					reason = preExistingQuarantineReason
				}
				_ = execLease.CompleteRecoveryLease(wsHash, auditID, targetTask.ID, targetAttemptID, recoveryToken, clearQ, reason)
			}
		}()

		expectedTaskRev := targetTask.Revision
		if req.ExpectedRevision > 0 {
			expectedTaskRev = req.ExpectedRevision
		}
		baseWarnings := slices.Clone(warnings)
		var (
			entries      []types.PromotionRecoveryEntry
			hasConflicts bool
			updatedTask  *types.ImprovementTask
			attemptOut   *types.TaskExecutionAttempt
			replayed     bool
		)
		updatedCS, err := tc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
			if err := ensureLiveSessionInStore(tc.store, auditID); err != nil {
				return err
			}
			if replayT, ok, rerr := checkTasksReplayOp(st, opKey, idempFP, req.IdempotencyKey); rerr != nil {
				return rerr
			} else if ok {
				updatedTask = replayT
				if replayT.ActiveExecution != nil && replayT.ActiveExecution.AttemptID == targetAttemptID {
					cp := types.CloneTaskExecutionAttempt(*replayT.ActiveExecution)
					attemptOut = &cp
					entries = types.ClonePromotionRecoveryEntries(cp.RecoveryEntries)
				} else {
					for i := len(replayT.ExecutionHistory) - 1; i >= 0; i-- {
						if replayT.ExecutionHistory[i].AttemptID == targetAttemptID {
							cp := types.CloneTaskExecutionAttempt(replayT.ExecutionHistory[i])
							attemptOut = &cp
							entries = types.ClonePromotionRecoveryEntries(cp.RecoveryEntries)
							break
						}
					}
				}
				replayed = true
				return nil
			}
			if st.ActiveAttempt != nil {
				return fmt.Errorf("%w: audit %s has active collaboration attempt %s (%s)", session.ErrCollabAttemptActive, auditID, st.ActiveAttempt.AttemptID, st.ActiveAttempt.Kind)
			}
			cIdx := findTaskIdxByID(st.Tasks, taskID)
			if cIdx < 0 {
				return fmt.Errorf("improvement task %q not found in audit %s", taskID, auditID)
			}
			t := &st.Tasks[cIdx]
			if req.ExpectedRevision > 0 && t.Revision != req.ExpectedRevision {
				return fmt.Errorf("%w: task %s has revision %d, expected %d", collab.ErrTaskRevisionMismatch, t.ID, t.Revision, req.ExpectedRevision)
			}
			if t.Revision != expectedTaskRev {
				return fmt.Errorf("%w: task %s revision changed from %d to %d before rollback", collab.ErrTaskRevisionMismatch, t.ID, expectedTaskRev, t.Revision)
			}

			lockedAttID, lockedIntent := resolveAttemptIntent(*t)
			if lockedIntent != nil {
				if lockedAttID != targetAttemptID || lockedIntent.AttemptID != targetAttemptID ||
					lockedIntent.BackupBundleSHA256 != intent.BackupBundleSHA256 ||
					lockedIntent.BackupBundlePath != intent.BackupBundlePath {
					return fmt.Errorf("promotion intent for task %s changed concurrently before rollback (expected attempt %s, found %s)", t.ID, targetAttemptID, lockedAttID)
				}
			}
			if preClaimLease != nil && preClaimLease.PromotionIntent != nil {
				if preClaimLease.AttemptID != targetAttemptID ||
					(preClaimLease.PromotionIntent.BackupBundleSHA256 != "" && preClaimLease.PromotionIntent.BackupBundleSHA256 != intent.BackupBundleSHA256) {
					return fmt.Errorf("claimed recovery lease for task %s attempt %s does not match promotion intent", t.ID, targetAttemptID)
				}
			}
			if t.ActiveExecution != nil && t.ActiveExecution.AttemptID == targetAttemptID && t.ActiveExecution.Status == types.TaskExecRolledBack {
				return fmt.Errorf("attempt %s for task %s is already rolled back", targetAttemptID, t.ID)
			}
			for i := range t.ExecutionHistory {
				if t.ExecutionHistory[i].AttemptID == targetAttemptID && t.ExecutionHistory[i].Status == types.TaskExecRolledBack {
					return fmt.Errorf("attempt %s for task %s is already rolled back", targetAttemptID, t.ID)
				}
			}

			if !operatorAuthorized {
				reWSWriteAuth := config.ResolveWorkspaceWriteAuthorization(tc.cfg, pol.CanonicalWorkspace)
				if !reWSWriteAuth.Authorized {
					return fmt.Errorf("task rollback denied: workspace %q is no longer authorized for writes (run `crossverify tasks rollback --audit %s --task %s` in an interactive terminal)",
						pol.CanonicalWorkspace, auditID, taskID)
				}
				if len(reWSWriteAuth.ScopePaths) > 0 {
					if serr := validateRollbackPathsWithinWorkspaceScope(intent, reWSWriteAuth.ScopePaths); serr != nil {
						return fmt.Errorf("task rollback denied: %w for workspace %q (run `crossverify tasks rollback --audit %s --task %s` in an interactive terminal)",
							serr, pol.CanonicalWorkspace, auditID, taskID)
					}
				}
			}

			// Locked CAS and attempt-binding checks passed: now restore workspace files safely inside UpdateTx.
			restoreStarted = true
			var rerr error
			entries, hasConflicts, rerr = sandbox.RollbackFromVerifiedBackupBundle(sb, *intent)
			if rerr != nil {
				return fmt.Errorf("rollback from verified backup bundle: %w", rerr)
			}

			txWarnings := slices.Clone(baseWarnings)
			if hasConflicts && !req.Reconcile {
				txWarnings = appendUniqueWarnings(txWarnings, "rollback conflict detected: externally modified files were preserved untouched; inspect recovery_entries and re-run with reconcile=true to clear workspace quarantine")
			} else if hasConflicts && req.Reconcile {
				txWarnings = appendUniqueWarnings(txWarnings, "rollback conflict reconciled: quarantined workspace lease cleared while preserving conflicted files untouched")
			}
			warnings = txWarnings

			if serr := tc.runOnBeforeRollbackSave(auditID, targetTask.ID, targetAttemptID); serr != nil {
				return serr
			}

			now := time.Now().UTC()
			targetExecStatus := types.TaskExecRolledBack
			targetIntentStatus := types.PromotionIntentRolledBack
			if hasConflicts {
				targetExecStatus = types.TaskExecRollbackConflict
				targetIntentStatus = types.PromotionIntentRollbackConflict
			}

			updateAttempt := func(att *types.TaskExecutionAttempt) {
				if att == nil {
					return
				}
				att.Status = targetExecStatus
				att.RecoveryEntries = types.ClonePromotionRecoveryEntries(entries)
				att.UpdatedAt = now
				if !hasConflicts || req.Reconcile {
					att.LastError = ""
					att.CompletedAt = &now
				}
				if att.PromotionIntent == nil {
					att.PromotionIntent = types.ClonePromotionIntent(intent)
				}
				if att.PromotionIntent != nil {
					att.PromotionIntent.Status = targetIntentStatus
					att.PromotionIntent.UpdatedAt = now
				}
				if len(txWarnings) > 0 {
					att.Warnings = appendUniqueWarnings(att.Warnings, txWarnings...)
				}
			}

			if t.ActiveExecution != nil && t.ActiveExecution.AttemptID == targetAttemptID {
				updateAttempt(t.ActiveExecution)
				cp := types.CloneTaskExecutionAttempt(*t.ActiveExecution)
				attemptOut = &cp
			}
			foundInHistory := false
			for i := range t.ExecutionHistory {
				if t.ExecutionHistory[i].AttemptID == targetAttemptID {
					updateAttempt(&t.ExecutionHistory[i])
					foundInHistory = true
					if attemptOut == nil {
						cp := types.CloneTaskExecutionAttempt(t.ExecutionHistory[i])
						attemptOut = &cp
					}
				}
			}
			if attemptOut == nil {
				synth := types.TaskExecutionAttempt{
					AttemptID:       targetAttemptID,
					TaskID:          t.ID,
					TaskRevision:    int(t.Revision),
					TargetFiles:     slices.Clone(intent.TargetFiles),
					PromotionIntent: types.ClonePromotionIntent(intent),
					StartedAt:       intent.StartedAt,
				}
				updateAttempt(&synth)
				t.ActiveExecution = &synth
				cp := types.CloneTaskExecutionAttempt(synth)
				attemptOut = &cp
			}
			if !foundInHistory && (!hasConflicts || req.Reconcile) {
				t.ExecutionHistory = append(t.ExecutionHistory, types.CloneTaskExecutionAttempt(*attemptOut))
			}

			rollbackReason := fmt.Sprintf("rolled back attempt %s", targetAttemptID)
			if hasConflicts && req.Reconcile {
				rollbackReason = fmt.Sprintf("reconciled rollback conflict for attempt %s", targetAttemptID)
			} else if hasConflicts {
				rollbackReason = fmt.Sprintf("rolled back attempt %s with conflicts", targetAttemptID)
			}

			if t.Status == types.TaskVerified {
				prevStatus := t.Status
				t.Status = types.TaskReReviewPending
				t.ImplementedSnapshotSHA = ""
				t.ImplementedSnapshotFormat = ""
				t.ImplementedFileHashes = nil
				t.ImplementedMetadataHashes = nil
				t.DriftDetected = true
				t.DriftReason = rollbackReason
				invalidateTaskMilestones(t, true, rollbackReason)
				t.History = append(t.History, types.TaskTransition{
					FromStatus:   prevStatus,
					ToStatus:     types.TaskReReviewPending,
					TaskRevision: t.Revision + 1,
					Actor:        "server",
					Reason:       rollbackReason,
					RecordedAt:   now,
				})
				if st.CollaborationState == types.CollabVerified {
					if cerr := collab.ValidateTransition(st.CollaborationState, types.CollabReReviewPending); cerr == nil {
						st.CollaborationState = types.CollabReReviewPending
					}
				}
			} else if t.Status == types.TaskImplemented || t.Status == types.TaskReReviewPending || t.Status == types.TaskRegressed {
				prevStatus := t.Status
				t.Status = types.TaskInProgress
				t.ImplementedSnapshotSHA = ""
				t.ImplementedSnapshotFormat = ""
				t.ImplementedFileHashes = nil
				t.ImplementedMetadataHashes = nil
				t.DriftDetected = false
				t.DriftReason = ""
				invalidateTaskMilestones(t, true, rollbackReason)
				t.History = append(t.History, types.TaskTransition{
					FromStatus:   prevStatus,
					ToStatus:     types.TaskInProgress,
					TaskRevision: t.Revision + 1,
					Actor:        "primary",
					Reason:       rollbackReason,
					RecordedAt:   now,
				})
				if st.CollaborationState == types.CollabVerified {
					if cerr := collab.ValidateTransition(st.CollaborationState, types.CollabReReviewPending); cerr == nil {
						st.CollaborationState = types.CollabReReviewPending
					}
				} else if st.CollaborationState == types.CollabReReviewPending {
					if cerr := validateCollabTransitionPath(st.CollaborationState, types.CollabImplementationRunning); cerr == nil {
						st.CollaborationState = types.CollabImplementationRunning
					}
				}
			} else if t.Milestones != nil {
				invalidateTaskMilestones(t, true, rollbackReason)
			}

			t.Revision++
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

			cpTask := types.CloneImprovementTask(*t)
			updatedTask = &cpTask
			return nil
		})
		if err != nil {
			clearOnAbort := !restoreStarted && !hadPreExistingQuarantine
			abortReason := redactSecretString(err.Error())
			if clearOnAbort {
				abortReason = ""
			} else if !restoreStarted && hadPreExistingQuarantine {
				abortReason = preExistingQuarantineReason
			}
			if compErr := execLease.CompleteRecoveryLease(wsHash, auditID, targetTask.ID, targetAttemptID, recoveryToken, clearOnAbort, abortReason); compErr == nil {
				recoveryFinalized = true
			}
			return nil, err
		}

		if replayed {
			clearOnReplay := !hadPreExistingQuarantine
			replayReason := ""
			if hadPreExistingQuarantine {
				replayReason = preExistingQuarantineReason
			}
			if compErr := execLease.CompleteRecoveryLease(wsHash, auditID, targetTask.ID, targetAttemptID, recoveryToken, clearOnReplay, replayReason); compErr != nil {
				return nil, fmt.Errorf("complete recovery lease after replayed rollback: %w", compErr)
			}
			recoveryFinalized = true
			return buildExecTasksResponse(auditID, updatedCS, updatedTask, detailMode, replayed, warnings, nil, attemptOut, false, entries), nil
		}

		clearQuarantine := !hasConflicts || req.Reconcile
		updatedReason := ""
		if !clearQuarantine {
			updatedReason = "rollback conflict detected"
		}
		if compErr := execLease.CompleteRecoveryLease(wsHash, auditID, targetTask.ID, targetAttemptID, recoveryToken, clearQuarantine, updatedReason); compErr != nil {
			return nil, fmt.Errorf("complete recovery lease after rollback: %w", compErr)
		}
		recoveryFinalized = true

		// Best-effort Knowledge Graph refresh after lock release when files changed on disk.
		if !replayed {
			var restoredPaths []string
			for _, e := range entries {
				if e.Classification == "APPLIED" {
					restoredPaths = append(restoredPaths, e.Path)
				}
			}
			if len(restoredPaths) > 0 {
				tc.refreshKnowledgeGraphAfterTaskMutation(ctx, pol, restoredPaths, &taskMutationGraphMeta{
					auditID:    auditID,
					task:       updatedTask,
					attemptID:  targetAttemptID,
					changeKind: "task_rollback",
				})
			}
		}

		return buildExecTasksResponse(auditID, updatedCS, updatedTask, detailMode, replayed, warnings, nil, attemptOut, false, entries), nil
	})
}

type taskMutationGraphMeta struct {
	auditID    string
	task       *types.ImprovementTask
	attemptID  string
	changeKind string
	patchSHA   string
}

func validateRollbackPathsWithinWorkspaceScope(intent *types.PromotionIntent, scopePaths []string) error {
	if intent == nil || len(scopePaths) == 0 {
		return nil
	}
	check := func(raw string) error {
		if !config.MatchAllowedScopePaths(raw, scopePaths) {
			return fmt.Errorf("rollback target path %q is outside authorized workspace scope_paths %v", raw, scopePaths)
		}
		return nil
	}
	for _, tp := range intent.TargetFiles {
		if err := check(tp); err != nil {
			return err
		}
	}
	for tp := range intent.PreWriteHashes {
		if err := check(tp); err != nil {
			return err
		}
	}
	for tp := range intent.ExpectedPostWriteHashes {
		if err := check(tp); err != nil {
			return err
		}
	}
	return nil
}

func (tc *tasksCoordinator) refreshKnowledgeGraphAfterTaskMutation(
	ctx context.Context,
	pol *config.ResolvedWorkspacePolicy,
	modifiedPaths []string,
	meta *taskMutationGraphMeta,
) {
	if tc == nil || pol == nil || len(modifiedPaths) == 0 {
		return
	}
	knowledge := tc.knowledge
	if knowledge == nil && tc.intel != nil {
		knowledge = tc.intel.knowledge
	}
	if knowledge == nil {
		return
	}
	// Only refresh when a knowledge graph already exists for this workspace (never materialize an unrequested graph).
	rec, lerr := knowledge.Load(pol.WorkspaceHash)
	if lerr != nil || rec == nil || rec.Graph == nil {
		return
	}

	readOnlySB, err := sandbox.New(filepath.FromSlash(pol.CanonicalWorkspace), nil, pol.DenyGlobs)
	if err != nil {
		return
	}

	for attempt := 0; attempt < maxKnowledgeRefreshCASRetries; attempt++ {
		if attempt > 0 {
			rec, lerr = knowledge.Load(pol.WorkspaceHash)
			if lerr != nil || rec == nil || rec.Graph == nil {
				return
			}
		}
		synced, serr := intel.SyncGraph(ctx, readOnlySB, rec.Graph, intel.SyncOptions{
			WorkspaceHash: pol.WorkspaceHash,
			WorkspacePath: pol.CanonicalWorkspace,
			VerifyContent: true,
			MaxFiles:      transport.DefaultProjectMaxFiles,
		})
		if serr != nil {
			_, _ = knowledge.InvalidateGraph(pol.WorkspaceHash, pol.CanonicalWorkspace, modifiedPaths, func(g *types.ProjectKnowledgeGraph) {
				intel.InvalidatePathsInGraph(g, modifiedPaths)
			})
			return
		}
		if meta != nil {
			now := time.Now().UTC()
			if meta.task != nil {
				taskPaths := append([]string(nil), meta.task.AffectedFiles...)
				taskPaths = append(taskPaths, modifiedPaths...)
				intel.UpsertTaskInGraph(synced, readOnlySB, meta.auditID, *meta.task, taskPaths, now)
			}
			if strings.TrimSpace(meta.attemptID) != "" {
				changeKind := strings.TrimSpace(meta.changeKind)
				if changeKind == "" {
					changeKind = "task_mutation"
				}
				label := fmt.Sprintf("Task %s (%s)", changeKind, meta.attemptID)
				if meta.task != nil && strings.TrimSpace(meta.task.ID) != "" {
					label = fmt.Sprintf("Task %s %s (%s)", meta.task.ID, changeKind, meta.attemptID)
				}
				intel.UpsertCodeChangeInGraph(synced, readOnlySB, changeKind+":"+meta.attemptID, changeKind, label, modifiedPaths, meta.patchSHA, now)
			}
			intel.ReconcileHistoricalNodesAgainstLiveGraph(synced, readOnlySB)
			intel.PurgeDeniedPaths(synced, readOnlySB)
		}
		_, cerr := knowledge.CommitGraphCAS(pol.WorkspaceHash, pol.CanonicalWorkspace, rec.Generation, synced)
		if cerr == nil {
			return
		}
		if errors.Is(cerr, session.ErrKnowledgeGenerationMismatch) {
			continue
		}
		return
	}

	_, _ = knowledge.InvalidateGraph(pol.WorkspaceHash, pol.CanonicalWorkspace, modifiedPaths, func(g *types.ProjectKnowledgeGraph) {
		intel.InvalidatePathsInGraph(g, modifiedPaths)
	})
}
