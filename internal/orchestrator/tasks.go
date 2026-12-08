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
	"hash"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"crossverify/internal/collab"
	"crossverify/internal/config"
	"crossverify/internal/intel"
	"crossverify/internal/pathutil"
	"crossverify/internal/persistence"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

const (
	// taskSnapshotFormatV2NativeLegacy identifies pre-metadata v2_native snapshots written
	// before BaselineMetadataHashes/ImplementedMetadataHashes were persisted on ImprovementTask.
	taskSnapshotFormatV2NativeLegacy = "v2_native"
	// taskSnapshotFormatV2Native identifies current native v2 snapshots that persist both
	// regular file hashes and separated Git/tree metadata hashes.
	taskSnapshotFormatV2Native = "v2_native_meta"
)

func isNativeV2SnapshotFormat(snapFormat string) bool {
	trimmed := strings.TrimSpace(snapFormat)
	return trimmed == taskSnapshotFormatV2Native || trimmed == taskSnapshotFormatV2NativeLegacy
}

type tasksCoordinator struct {
	cfg         *config.Config
	store       *session.Store
	collab      *session.CollabStore
	execLease   *session.ExecutionLeaseStore
	knowledge   *session.KnowledgeStore
	intel       *intelCoordinator
	sessionsDir string

	mu                        sync.RWMutex
	onBeforeCommitPromotionFn func(auditID, taskID, attemptID string) error
	onAfterRollbackPrecheckFn func(auditID, taskID, attemptID string) error
	onBeforeRollbackSaveFn    func(auditID, taskID, attemptID string) error
	onAfterExecLeaseAcquireFn func(auditID, taskID, attemptID string) error
	leaseHeartbeatInterval    time.Duration

	inFlight inFlightTracker[*transport.TasksResponse]
}

func (tc *tasksCoordinator) setLeaseHeartbeatInterval(d time.Duration) {
	if tc == nil {
		return
	}
	tc.mu.Lock()
	tc.leaseHeartbeatInterval = d
	tc.mu.Unlock()
}

func (tc *tasksCoordinator) effectiveLeaseHeartbeatInterval() time.Duration {
	if tc != nil {
		tc.mu.RLock()
		d := tc.leaseHeartbeatInterval
		tc.mu.RUnlock()
		if d > 0 {
			return d
		}
	}
	d := time.Duration(defaultExecutionLeaseTTLSeconds) * time.Second / 3
	if d > 60*time.Second {
		d = 60 * time.Second
	}
	if d <= 0 {
		d = 30 * time.Second
	}
	return d
}

func (tc *tasksCoordinator) setOnBeforeCommitPromotionFn(fn func(auditID, taskID, attemptID string) error) {
	if tc == nil {
		return
	}
	tc.mu.Lock()
	tc.onBeforeCommitPromotionFn = fn
	tc.mu.Unlock()
}

func (tc *tasksCoordinator) runOnBeforeCommitPromotion(auditID, taskID, attemptID string) error {
	if tc == nil {
		return nil
	}
	tc.mu.RLock()
	fn := tc.onBeforeCommitPromotionFn
	tc.mu.RUnlock()
	if fn == nil {
		return nil
	}
	return fn(auditID, taskID, attemptID)
}

func (tc *tasksCoordinator) setOnAfterRollbackPrecheckFn(fn func(auditID, taskID, attemptID string) error) {
	if tc == nil {
		return
	}
	tc.mu.Lock()
	tc.onAfterRollbackPrecheckFn = fn
	tc.mu.Unlock()
}

func (tc *tasksCoordinator) runOnAfterRollbackPrecheck(auditID, taskID, attemptID string) error {
	if tc == nil {
		return nil
	}
	tc.mu.RLock()
	fn := tc.onAfterRollbackPrecheckFn
	tc.mu.RUnlock()
	if fn == nil {
		return nil
	}
	return fn(auditID, taskID, attemptID)
}

func (tc *tasksCoordinator) setOnBeforeRollbackSaveFn(fn func(auditID, taskID, attemptID string) error) {
	if tc == nil {
		return
	}
	tc.mu.Lock()
	tc.onBeforeRollbackSaveFn = fn
	tc.mu.Unlock()
}

func (tc *tasksCoordinator) runOnBeforeRollbackSave(auditID, taskID, attemptID string) error {
	if tc == nil {
		return nil
	}
	tc.mu.RLock()
	fn := tc.onBeforeRollbackSaveFn
	tc.mu.RUnlock()
	if fn == nil {
		return nil
	}
	return fn(auditID, taskID, attemptID)
}

func (tc *tasksCoordinator) setOnAfterExecLeaseAcquireFn(fn func(auditID, taskID, attemptID string) error) {
	if tc == nil {
		return
	}
	tc.mu.Lock()
	tc.onAfterExecLeaseAcquireFn = fn
	tc.mu.Unlock()
}

func (tc *tasksCoordinator) runOnAfterExecLeaseAcquire(auditID, taskID, attemptID string) error {
	if tc == nil {
		return nil
	}
	tc.mu.RLock()
	fn := tc.onAfterExecLeaseAcquireFn
	tc.mu.RUnlock()
	if fn == nil {
		return nil
	}
	return fn(auditID, taskID, attemptID)
}

func newTasksCoordinator(cfg *config.Config, store *session.Store, collabStore *session.CollabStore) *tasksCoordinator {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	sessionsDir := ""
	if store != nil {
		sessionsDir = filepath.Dir(store.SessionPath("probe"))
		if collabStore == nil {
			collabStore = session.NewCollabStore(sessionsDir)
		}
	}
	var execLease *session.ExecutionLeaseStore
	if sessionsDir != "" {
		execLease = session.NewExecutionLeaseStore(sessionsDir)
	}
	return &tasksCoordinator{
		cfg:         cfg,
		store:       store,
		collab:      collabStore,
		execLease:   execLease,
		sessionsDir: sessionsDir,
	}
}

func (tc *tasksCoordinator) setExecutionIntegration(
	execLease *session.ExecutionLeaseStore,
	knowledge *session.KnowledgeStore,
	intelCoord *intelCoordinator,
	sessionsDir string,
) {
	if tc == nil {
		return
	}
	tc.execLease = execLease
	tc.knowledge = knowledge
	tc.intel = intelCoord
	if strings.TrimSpace(sessionsDir) != "" {
		tc.sessionsDir = strings.TrimSpace(sessionsDir)
	}
}

func (tc *tasksCoordinator) effectiveSessionsDir() string {
	if tc != nil && strings.TrimSpace(tc.sessionsDir) != "" {
		return tc.sessionsDir
	}
	if tc != nil && tc.store != nil {
		return filepath.Dir(tc.store.SessionPath("probe"))
	}
	return session.DefaultSessionsDir()
}

func (tc *tasksCoordinator) effectiveExecLeaseStore() *session.ExecutionLeaseStore {
	if tc != nil && tc.execLease != nil {
		return tc.execLease
	}
	return session.NewExecutionLeaseStore(tc.effectiveSessionsDir())
}

func (tc *tasksCoordinator) Tasks(ctx context.Context, req transport.TasksRequest) (*transport.TasksResponse, error) {
	return tc.tasksWithMode(ctx, req, false)
}

// RollbackOperator executes an operator-authorized interactive CLI rollback that may
// recover workspaces even when agent writes are disabled in config.
func (tc *tasksCoordinator) RollbackOperator(ctx context.Context, req transport.TasksRequest) (*transport.TasksResponse, error) {
	req.Action = "rollback"
	return tc.tasksWithMode(ctx, req, true)
}

func (tc *tasksCoordinator) tasksWithMode(ctx context.Context, req transport.TasksRequest, operatorRollback bool) (*transport.TasksResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if tc == nil || tc.store == nil || tc.collab == nil {
		return nil, errors.New("tasks coordinator is not initialized")
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		return nil, errors.New("action is required (create|list|get|update|verify|plan|execute|pause|resume|cancel|rollback)")
	}
	detailMode, err := normalizeDetailMode(req.Detail, "full")
	if err != nil {
		return nil, err
	}
	auditID := strings.TrimSpace(req.AuditID)
	if auditID == "" {
		return nil, errors.New("audit_id is required")
	}

	sess, err := tc.store.Load(auditID)
	if err != nil {
		return nil, fmt.Errorf("load audit %s: %w", auditID, err)
	}

	if _, _, rerr := tc.collab.FinalizeInterruptedCollab(auditID, false); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		return nil, fmt.Errorf("finalize interrupted collaboration %s: %w", auditID, rerr)
	}

	var (
		resp *transport.TasksResponse
		rerr error
	)
	switch action {
	case "create":
		resp, rerr = tc.createTask(ctx, auditID, sess, req, detailMode)

	case "list":
		cs, lerr := tc.loadWithLiveDrift(auditID, sess)
		if lerr != nil {
			return nil, lerr
		}
		resp = buildTasksResponse(auditID, cs, nil, cs.Tasks, detailMode, false, nil)

	case "get":
		taskID := strings.TrimSpace(req.TaskID)
		if taskID == "" {
			return nil, errors.New("task_id is required for action=get")
		}
		cs, lerr := tc.loadWithLiveDrift(auditID, sess)
		if lerr != nil {
			return nil, lerr
		}
		idx := findTaskIdxByID(cs.Tasks, taskID)
		if idx < 0 {
			return nil, fmt.Errorf("improvement task %q not found in audit %s", taskID, auditID)
		}
		cp := types.CloneImprovementTask(cs.Tasks[idx])
		resp = buildTasksResponse(auditID, cs, &cp, nil, detailMode, false, nil)

	case "update":
		resp, rerr = tc.updateTask(ctx, auditID, sess, req, detailMode)

	case "verify":
		resp, rerr = tc.verifyTask(ctx, auditID, sess, req, detailMode)

	case "plan":
		resp, rerr = tc.planTask(ctx, auditID, sess, req, detailMode)

	case "execute":
		resp, rerr = tc.executeTask(ctx, auditID, sess, req, detailMode)

	case "pause":
		resp, rerr = tc.pauseTask(ctx, auditID, sess, req, detailMode)

	case "resume":
		resp, rerr = tc.resumeTask(ctx, auditID, sess, req, detailMode)

	case "cancel":
		resp, rerr = tc.cancelTask(ctx, auditID, sess, req, detailMode)

	case "rollback":
		resp, rerr = tc.rollbackTask(ctx, auditID, sess, req, detailMode, operatorRollback)

	default:
		return nil, fmt.Errorf("unsupported verify_tasks action %q (expected create|list|get|update|verify|plan|execute|pause|resume|cancel|rollback)", req.Action)
	}
	if rerr != nil {
		return nil, rerr
	}
	if resp != nil && tc.cfg != nil && resp.PermissionSummary == "" {
		resp.PermissionSummary = buildEffectiveTaskPermissionSummary(tc.cfg, sess, req.AutonomyMode)
	}
	return resp, nil
}

// CheckLiveWorkspaceDrift inspects all VERIFIED tasks against the live workspace snapshot and
// atomically records drift transitions (VERIFIED -> RE_REVIEW_PENDING) when affected files diverge.
func (tc *tasksCoordinator) CheckLiveWorkspaceDrift(auditID string, sess *persistence.Session, cs *persistence.CollabState) (*persistence.CollabState, error) {
	if tc == nil || tc.collab == nil || cs == nil || len(cs.Tasks) == 0 {
		return cs, nil
	}
	hasVerified := false
	for _, t := range cs.Tasks {
		if t.Status == types.TaskVerified {
			hasVerified = true
			break
		}
	}
	if !hasVerified {
		return cs, nil
	}

	ws := ""
	if sess != nil {
		ws = session.ResolveSessionWorkspace(sess)
	}
	if strings.TrimSpace(ws) == "" {
		return cs, nil
	}
	normWS, err := config.NormalizeWorkspacePath(ws)
	if err != nil {
		return cs, nil
	}
	sb, _, _, err := buildWorkspaceSandbox(normWS, "", tc.cfg)
	if err != nil {
		return cs, nil
	}

	snap, snapErr := captureWorkspaceSnapshot(sb, nil)
	if snapErr != nil {
		return cs, nil
	}

	var (
		liveV1SHA    string
		liveV1Hashes map[string]string
		liveV1Err    error
		liveV1Loaded bool
	)
	resolveDriftInputs := func(t types.ImprovementTask) (string, map[string]string, error) {
		expected := strings.TrimSpace(t.ImplementedSnapshotSHA)
		if expected != "" && !sandbox.IsV2WorkspaceFingerprint(expected) {
			if len(t.AffectedFiles) > 0 {
				rawAffected, rerr := resolveTaskAffectedFileHashes(sb, snap.fullFileHashes, t.AffectedFiles)
				if rerr != nil {
					return "", nil, rerr
				}
				return computeLegacyEffectiveTaskSnapshotSHA(t.AffectedFiles, rawAffected), rawAffected, nil
			}
			if !liveV1Loaded {
				liveV1SHA, liveV1Hashes, liveV1Err = captureLegacyV1WorkspaceSnapshot(sb)
				liveV1Loaded = true
			}
			return liveV1SHA, liveV1Hashes, liveV1Err
		}
		if len(t.AffectedFiles) > 0 {
			rawAffected, rerr := resolveTaskAffectedFileHashes(sb, snap.fullFileHashes, t.AffectedFiles)
			if rerr != nil {
				return "", nil, rerr
			}
			return snap.fullSnapshotSHA, rawAffected, nil
		}
		return snap.fullSnapshotSHA, snap.fullFileHashes, nil
	}
	checkTaskDrift := func(t types.ImprovementTask, matchSnapSHA string, fileHashes map[string]string) (bool, string) {
		expected := strings.TrimSpace(t.ImplementedSnapshotSHA)
		if len(t.AffectedFiles) == 0 && (len(t.ImplementedFileHashes) > 0 || len(t.ImplementedMetadataHashes) > 0) && sandbox.IsV2WorkspaceFingerprint(expected) {
			if !isPriorFormatV2TaskRecord(sb, t, snap) && !snapshotFingerprintMatchesForFormat(snap, expected, t.ImplementedSnapshotFormat) {
				return true, "workspace snapshot diverged from verified snapshot"
			}
			return checkRecordedWorkspaceFilesDrift(
				sb,
				fileHashes,
				snap.metadataHashes,
				t.ImplementedFileHashes,
				t.ImplementedMetadataHashes,
				t.ImplementedSnapshotFormat,
				allowUnrecordedLiveMetadata(snap, expected, t.ImplementedSnapshotFormat, t.ImplementedMetadataHashes),
			)
		}
		if drifted, reason := collab.CheckTaskSnapshotDrift(t, matchSnapSHA, fileHashes); drifted {
			return true, reason
		}
		return false, ""
	}

	needUpdate := false
	for _, t := range cs.Tasks {
		if t.Status != types.TaskVerified {
			continue
		}
		matchSnapSHA, fileHashes, matchErr := resolveDriftInputs(t)
		if matchErr != nil {
			continue
		}
		if drifted, _ := checkTaskDrift(t, matchSnapSHA, fileHashes); drifted {
			needUpdate = true
			break
		}
	}
	if !needUpdate {
		return cs, nil
	}

	updated, uerr := tc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
		if err := ensureLiveSessionInStore(tc.store, auditID); err != nil {
			return err
		}
		now := time.Now().UTC()
		changed := false
		for i := range st.Tasks {
			t := &st.Tasks[i]
			if t.Status != types.TaskVerified {
				continue
			}
			matchSnapSHA, fileHashes, matchErr := resolveDriftInputs(*t)
			if matchErr != nil {
				continue
			}
			drifted, reason := checkTaskDrift(*t, matchSnapSHA, fileHashes)
			if !drifted {
				continue
			}
			prevStatus := t.Status
			t.Status = types.TaskReReviewPending
			t.DriftDetected = true
			t.DriftReason = reason
			t.Revision++
			t.UpdatedAt = now
			effSnap := matchSnapSHA
			if len(t.AffectedFiles) > 0 {
				if expected := strings.TrimSpace(t.ImplementedSnapshotSHA); expected != "" && !sandbox.IsV2WorkspaceFingerprint(expected) {
					effSnap = matchSnapSHA
				} else {
					effSnap = computeEffectiveTaskSnapshotSHA(t.AffectedFiles, matchSnapSHA, fileHashes)
				}
			}
			t.History = append(t.History, types.TaskTransition{
				FromStatus:   prevStatus,
				ToStatus:     types.TaskReReviewPending,
				TaskRevision: t.Revision,
				Actor:        "server",
				Reason:       reason,
				SnapshotSHA:  effSnap,
				RecordedAt:   now,
			})
			changed = true
		}
		if !changed {
			return errTxNoChange
		}
		if st.CollaborationState == types.CollabVerified {
			if err := collab.ValidateTransition(st.CollaborationState, types.CollabReReviewPending); err != nil {
				return err
			}
			st.CollaborationState = types.CollabReReviewPending
		}
		return nil
	})
	if errors.Is(uerr, errTxNoChange) {
		return cs, nil
	}
	if uerr != nil {
		return cs, uerr
	}
	return updated, nil
}

func (tc *tasksCoordinator) loadWithLiveDrift(auditID string, sess *persistence.Session) (*persistence.CollabState, error) {
	cs, err := tc.loadAndLazyIngest(auditID, sess)
	if err != nil {
		return nil, err
	}
	return tc.CheckLiveWorkspaceDrift(auditID, sess, cs)
}

func (tc *tasksCoordinator) loadAndLazyIngest(auditID string, sess *persistence.Session) (*persistence.CollabState, error) {
	cs, err := tc.collab.Load(auditID)
	if err == nil && cs != nil {
		_, _, _, hasFindings, _ := extractSessionRoundOutputs(sess)
		if hasFindings && !hasReviewerEnrichments(cs.Enrichments) {
			updated, uerr := tc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
				if err := ensureLiveSessionInStore(tc.store, auditID); err != nil {
					return err
				}
				if !ensureCollabInitializedWithSession(st, sess, time.Now().UTC()) {
					return errTxNoChange
				}
				return nil
			})
			if uerr == nil && updated != nil {
				return updated, nil
			}
			if uerr != nil && !errors.Is(uerr, errTxNoChange) {
				return nil, uerr
			}
		}
		if cs.CollaborationState == "" && sess != nil {
			cp := *cs
			cp.CollaborationState = collab.DeriveInitialState(sess.Status, sess.LatestVerdict, countOpenFindingsOnSession(sess))
			return &cp, nil
		}
		return cs, nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("load collaboration state %s: %w", auditID, err)
	}

	_, _, _, hasFindings, _ := extractSessionRoundOutputs(sess)
	if hasFindings {
		updated, uerr := tc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
			if err := ensureLiveSessionInStore(tc.store, auditID); err != nil {
				return err
			}
			if !ensureCollabInitializedWithSession(st, sess, time.Now().UTC()) {
				return errTxNoChange
			}
			return nil
		})
		if uerr == nil && updated != nil {
			return updated, nil
		}
		if uerr != nil && !errors.Is(uerr, errTxNoChange) {
			return nil, uerr
		}
	}

	return &persistence.CollabState{
		AuditID:            auditID,
		CollaborationState: collab.DeriveInitialState(sess.Status, sess.LatestVerdict, countOpenFindingsOnSession(sess)),
	}, nil
}

func (tc *tasksCoordinator) createTask(
	ctx context.Context,
	auditID string,
	sess *persistence.Session,
	req transport.TasksRequest,
	detailMode string,
) (*transport.TasksResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	title := strings.TrimSpace(req.Title)
	if title == "" {
		return nil, errors.New("title is required for action=create")
	}
	mode := req.VerificationMode
	if strings.TrimSpace(string(mode)) == "" {
		mode = types.TaskVerifyServerCommandAndReview
	} else {
		mode = types.TaskVerificationMode(strings.ToLower(strings.TrimSpace(string(mode))))
		if !mode.IsValid() {
			return nil, fmt.Errorf("invalid verification_mode %q (expected server_command_and_review|independent_review_only)", req.VerificationMode)
		}
	}

	ws := session.ResolveSessionWorkspace(sess)
	if ws == "" {
		return nil, fmt.Errorf("audit %s has no workspace_path", auditID)
	}
	normWS, err := config.NormalizeWorkspacePath(ws)
	if err != nil {
		return nil, err
	}
	normAffected, err := normalizeTaskAffectedFiles(req.AffectedFiles, normWS)
	if err != nil {
		return nil, err
	}
	verifyCmdIDs := normalizeCommandIDList(req.VerifyCommandIDs)
	deps := normalizeCommandIDList(req.DependsOnTaskIDs)
	normSolutionKeys := types.NormalizeStringSliceTrimmedUnique(req.AcceptedSolutionKeys)
	if len(normSolutionKeys) > 0 && strings.TrimSpace(req.DecisionID) == "" {
		return nil, errors.New("decision_id is required when accepted_solution_keys are specified")
	}

	sb, _, trustedCmds, warnings, err := buildStrictWorkspaceSandboxForTasks(normWS, tc.cfg)
	if err != nil {
		return nil, err
	}
	if len(verifyCmdIDs) > 0 {
		for _, cid := range verifyCmdIDs {
			cmd, ok := trustedCmds[cid]
			if !ok || len(cmd.Cmd) == 0 {
				return nil, fmt.Errorf("verify_command_id %q is not registered in trusted workspace commands", cid)
			}
		}
	}

	return tc.withIdempotencyInFlight(ctx, auditID, req, func(opKey, idempFP string) (*transport.TasksResponse, error) {
		snap, snapErr := captureWorkspaceSnapshot(sb, normAffected)
		var baselineSnapSHA string
		var baselineSnapFormat string
		var baselineFileHashes map[string]string
		var baselineMetaHashes map[string]string
		if snapErr == nil {
			baselineSnapSHA = snap.effectiveSHA
			baselineSnapFormat = taskSnapshotFormatV2Native
			baselineFileHashes = types.CloneStringMap(snap.fullFileHashes)
			baselineMetaHashes = extractTrackedMetadataHashes(normAffected, snap.metadataHashes)
		} else {
			baselineSnapSHA = strings.TrimSpace(sess.VerifiedHeadSHA)
			warnings = appendUniqueWarnings(warnings, fmt.Sprintf("workspace snapshot capture fell back cleanly: %v", snapErr))
		}

		var (
			created  *types.ImprovementTask
			replayed bool
		)

		updatedCS, err := tc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
			if err := ensureLiveSessionInStore(tc.store, auditID); err != nil {
				return err
			}
			if opKey != "" {
				if prev, exists := st.AppliedOpIDs[opKey]; exists {
					if prev.RequestFingerprint != idempFP {
						return fmt.Errorf("IDEMPOTENCY_CONFLICT: %w: key %q reused with different parameters", session.ErrIdempotencyConflict, strings.TrimSpace(req.IdempotencyKey))
					}
					idx := findTaskIdxByID(st.Tasks, prev.ResourceID)
					if idx < 0 {
						return fmt.Errorf("IDEMPOTENCY_CONFLICT: %w: task %q missing for key %q", session.ErrIdempotencyConflict, prev.ResourceID, strings.TrimSpace(req.IdempotencyKey))
					}
					cp := types.CloneImprovementTask(st.Tasks[idx])
					created = &cp
					replayed = true
					return nil
				}
			}

			now := time.Now().UTC()
			ensureCollabInitializedWithSession(st, sess, now)

			if st.ActiveAttempt != nil {
				return fmt.Errorf("%w: audit %s has active collaboration attempt %s (%s)", session.ErrCollabAttemptActive, auditID, st.ActiveAttempt.AttemptID, st.ActiveAttempt.Kind)
			}

			decID := strings.TrimSpace(req.DecisionID)
			var taskSolutionKeys []string
			if decID != "" {
				var linkedDec *types.DecisionRecord
				for i := range st.Decisions {
					if st.Decisions[i].ID == decID {
						linkedDec = &st.Decisions[i]
						break
					}
				}
				if linkedDec == nil {
					return fmt.Errorf("decision_id %q not found in audit %s", decID, auditID)
				}
				if len(normSolutionKeys) > 0 {
					if verr := types.VerifyDecisionRecordDigest(*linkedDec); verr != nil {
						return fmt.Errorf("decision_id %q failed digest verification and cannot bind accepted_solution_keys: %w", decID, verr)
					}
					acceptedRecs := types.NormalizeStringSliceTrimmedUnique(linkedDec.AcceptedRecommendations)
					if len(acceptedRecs) == 0 {
						return fmt.Errorf("decision_id %q has no accepted_recommendations to bind accepted_solution_keys", decID)
					}
					matched := make([]string, 0, len(normSolutionKeys))
					for _, k := range normSolutionKeys {
						canonicalMatch := ""
						for _, recKey := range acceptedRecs {
							if recKey == k {
								canonicalMatch = recKey
								break
							}
						}
						if canonicalMatch == "" {
							var foldMatches []string
							for _, recKey := range acceptedRecs {
								if strings.EqualFold(recKey, k) {
									foldMatches = append(foldMatches, recKey)
								}
							}
							if len(foldMatches) > 1 {
								return fmt.Errorf("ambiguous case-insensitive accepted_solution_keys match for %q in decision %q accepted_recommendations: %v", k, decID, foldMatches)
							}
							if len(foldMatches) == 1 {
								canonicalMatch = foldMatches[0]
							}
						}
						if canonicalMatch == "" {
							return fmt.Errorf("accepted_solution_keys contains %q which is not in decision %q accepted_recommendations", k, decID)
						}
						matched = append(matched, canonicalMatch)
					}
					taskSolutionKeys = types.NormalizeStringSliceTrimmedUnique(matched)
				} else if types.VerifyDecisionRecordDigest(*linkedDec) == nil {
					acceptedRecs := types.NormalizeStringSliceTrimmedUnique(linkedDec.AcceptedRecommendations)
					if len(acceptedRecs) == 1 {
						taskSolutionKeys = []string{acceptedRecs[0]}
					}
				}
			} else if len(normSolutionKeys) > 0 {
				return errors.New("decision_id is required when accepted_solution_keys are specified")
			}

			resolvedFindingIDs, ferr := resolveAndValidateFindingIDs(req.FindingIDs, st.Enrichments)
			if ferr != nil {
				return ferr
			}

			taskID := collab.NewTaskID()
			for findTaskIdxByID(st.Tasks, taskID) >= 0 {
				taskID = collab.NewTaskID()
			}

			candidate := types.ImprovementTask{
				ID:                     taskID,
				AuditID:                auditID,
				Revision:               1,
				Title:                  title,
				Description:            strings.TrimSpace(req.Description),
				DecisionID:             decID,
				FindingIDs:             resolvedFindingIDs,
				DependsOnTaskIDs:       deps,
				AffectedFiles:          slices.Clone(normAffected),
				AcceptedSolutionKeys:   slices.Clone(taskSolutionKeys),
				VerificationMode:       mode,
				VerifyCommandIDs:       slices.Clone(verifyCmdIDs),
				BaselineSnapshotSHA:    baselineSnapSHA,
				BaselineSnapshotFormat: baselineSnapFormat,
				BaselineFileHashes:     baselineFileHashes,
				BaselineMetadataHashes: baselineMetaHashes,
				Status:                 types.TaskOpen,
				History: []types.TaskTransition{
					{
						ToStatus:     types.TaskOpen,
						TaskRevision: 1,
						Actor:        "primary",
						Reason:       "improvement task created",
						SnapshotSHA:  baselineSnapSHA,
						RecordedAt:   now,
					},
				},
				CreatedAt: now,
				UpdatedAt: now,
			}

			if err := collab.ValidateTaskDAG(st.Tasks, candidate); err != nil {
				return err
			}

			nextCollabState := st.CollaborationState
			switch st.CollaborationState {
			case types.CollabImprovementPending, types.CollabImplementationRunning, types.CollabReReviewPending:
				// Preserve active implementation lifecycle state cleanly.
			default:
				if err := validateCollabTransitionPath(st.CollaborationState, types.CollabImprovementPending); err != nil {
					return err
				}
				nextCollabState = types.CollabImprovementPending
			}

			st.Tasks = append(st.Tasks, candidate)
			st.CollaborationState = nextCollabState
			st.UnresolvedReason = ""

			if opKey != "" {
				if st.AppliedOpIDs == nil {
					st.AppliedOpIDs = map[string]types.OpReceipt{}
				}
				st.AppliedOpIDs[opKey] = types.OpReceipt{
					Key:                opKey,
					RequestFingerprint: idempFP,
					ResourceID:         candidate.ID,
					Status:             "applied",
					RecordedAt:         now,
				}
			}

			cp := types.CloneImprovementTask(candidate)
			created = &cp
			return nil
		})
		if err != nil {
			return nil, err
		}

		var listOut []types.ImprovementTask
		if detailMode == "full" && updatedCS != nil {
			listOut = updatedCS.Tasks
		}
		return buildTasksResponse(auditID, updatedCS, created, listOut, detailMode, replayed, warnings), nil
	})
}

func (tc *tasksCoordinator) updateTask(
	ctx context.Context,
	auditID string,
	sess *persistence.Session,
	req transport.TasksRequest,
	detailMode string,
) (*transport.TasksResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	taskID := strings.TrimSpace(req.TaskID)
	if taskID == "" {
		return nil, errors.New("task_id is required for action=update")
	}
	if req.ExpectedRevision == 0 {
		return nil, fmt.Errorf("%w: expected_revision (> 0) is required for optimistic CAS task update", collab.ErrTaskRevisionMismatch)
	}
	targetStatus := types.ImprovementTaskStatus(strings.ToUpper(strings.TrimSpace(string(req.Status))))
	if !targetStatus.IsValid() {
		return nil, fmt.Errorf("invalid task status %q", req.Status)
	}
	if !collab.IsCallerAllowedTaskStatus(targetStatus) {
		return nil, fmt.Errorf("%w: %s", collab.ErrCallerCannotVerifyTask, targetStatus)
	}

	return tc.withIdempotencyInFlight(ctx, auditID, req, func(opKey, idempFP string) (*transport.TasksResponse, error) {
		// Capture live implementation snapshot before taking collab.lock when needed (F-006: never swallow capture failures).
		var liveSnap *workspaceSnapshot
		var liveSnapErr error
		if targetStatus == types.TaskImplemented || targetStatus == types.TaskReReviewPending {
			ws := session.ResolveSessionWorkspace(sess)
			if strings.TrimSpace(ws) == "" {
				liveSnapErr = fmt.Errorf("audit %s has no workspace_path for implementation snapshot", auditID)
			} else if normWS, nerr := config.NormalizeWorkspacePath(ws); nerr != nil {
				liveSnapErr = fmt.Errorf("normalize workspace path: %w", nerr)
			} else if sb, _, _, serr := buildWorkspaceSandbox(normWS, sess.AuditType, tc.cfg); serr != nil {
				liveSnapErr = fmt.Errorf("build workspace sandbox: %w", serr)
			} else {
				var targetAffected []string
				var recordedExtraPaths []string
				if existingCS, lerr := tc.collab.LoadArtifactFree(auditID); lerr == nil && existingCS != nil {
					if tidx := findTaskIdxByID(existingCS.Tasks, taskID); tidx >= 0 {
						tExisting := existingCS.Tasks[tidx]
						targetAffected = slices.Clone(tExisting.AffectedFiles)
						if len(targetAffected) == 0 {
							recordedExtraPaths = collectRecordedMapPaths(tExisting.BaselineFileHashes, tExisting.ImplementedFileHashes)
						}
					}
				}
				if snap, cerr := captureWorkspaceSnapshot(sb, targetAffected); cerr != nil {
					liveSnapErr = fmt.Errorf("capture workspace snapshot: %w", cerr)
				} else {
					if len(targetAffected) == 0 && len(recordedExtraPaths) > 0 {
						augmentFullHashesWithRecordedDiskPaths(sb, snap.fullFileHashes, recordedExtraPaths)
					}
					liveSnap = &snap
				}
			}
		}

		var (
			updatedTask *types.ImprovementTask
			replayed    bool
		)

		updatedCS, err := tc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
			if err := ensureLiveSessionInStore(tc.store, auditID); err != nil {
				return err
			}
			if opKey != "" {
				if prev, exists := st.AppliedOpIDs[opKey]; exists {
					if prev.RequestFingerprint != idempFP {
						return fmt.Errorf("IDEMPOTENCY_CONFLICT: %w: key %q reused with different parameters", session.ErrIdempotencyConflict, strings.TrimSpace(req.IdempotencyKey))
					}
					idx := findTaskIdxByID(st.Tasks, prev.ResourceID)
					if idx < 0 {
						return fmt.Errorf("IDEMPOTENCY_CONFLICT: %w: task %q missing for key %q", session.ErrIdempotencyConflict, prev.ResourceID, strings.TrimSpace(req.IdempotencyKey))
					}
					cp := types.CloneImprovementTask(st.Tasks[idx])
					updatedTask = &cp
					replayed = true
					return nil
				}
			}

			now := time.Now().UTC()
			ensureCollabInitializedWithSession(st, sess, now)

			if st.ActiveAttempt != nil {
				return fmt.Errorf("%w: audit %s has active collaboration attempt %s (%s)", session.ErrCollabAttemptActive, auditID, st.ActiveAttempt.AttemptID, st.ActiveAttempt.Kind)
			}

			idx := findTaskIdxByID(st.Tasks, taskID)
			if idx < 0 {
				return fmt.Errorf("improvement task %q not found in audit %s", taskID, auditID)
			}
			t := &st.Tasks[idx]
			if t.Revision != req.ExpectedRevision {
				return fmt.Errorf("%w: task %s has revision %d, expected %d", collab.ErrTaskRevisionMismatch, t.ID, t.Revision, req.ExpectedRevision)
			}
			if !isLegalCallerTaskTransition(t.Status, targetStatus) {
				return fmt.Errorf("illegal task status transition from %s to %s", t.Status, targetStatus)
			}

			prevStatus := t.Status
			snapSHA := ""
			if targetStatus == types.TaskImplemented || targetStatus == types.TaskReReviewPending {
				if liveSnapErr != nil || liveSnap == nil {
					if liveSnapErr == nil {
						liveSnapErr = errors.New("workspace snapshot unavailable")
					}
					return fmt.Errorf("failed to record implementation snapshot for task %s: %w", t.ID, liveSnapErr)
				}
				snapSHA = computeEffectiveTaskSnapshotSHA(t.AffectedFiles, liveSnap.fullSnapshotSHA, liveSnap.fullFileHashes)
				if strings.TrimSpace(snapSHA) == "" {
					return fmt.Errorf("failed to compute implementation snapshot SHA for task %s", t.ID)
				}
				t.ImplementedSnapshotSHA = snapSHA
				t.ImplementedSnapshotFormat = taskSnapshotFormatV2Native
				t.ImplementedFileHashes = extractTrackedFileHashes(t.AffectedFiles, liveSnap.fullFileHashes)
				t.ImplementedMetadataHashes = extractTrackedMetadataHashes(t.AffectedFiles, liveSnap.metadataHashes)
				t.DriftDetected = false
				t.DriftReason = ""
			}
			if strings.TrimSpace(req.ReReviewAuditID) != "" {
				t.ReReviewAuditID = strings.TrimSpace(req.ReReviewAuditID)
			}
			if req.ReReviewRound > 0 {
				t.ReReviewRound = req.ReReviewRound
			}

			t.Status = targetStatus
			t.Revision++
			t.UpdatedAt = now
			reason := strings.TrimSpace(req.Reason)
			if reason == "" {
				reason = fmt.Sprintf("caller updated task status to %s", targetStatus)
			}
			t.History = append(t.History, types.TaskTransition{
				FromStatus:   prevStatus,
				ToStatus:     targetStatus,
				TaskRevision: t.Revision,
				Actor:        "primary",
				Reason:       reason,
				SnapshotSHA:  snapSHA,
				RecordedAt:   now,
			})

			nextCollabState := st.CollaborationState
			switch targetStatus {
			case types.TaskInProgress, types.TaskImplemented:
				if err := validateCollabTransitionPath(st.CollaborationState, types.CollabImplementationRunning); err == nil {
					nextCollabState = types.CollabImplementationRunning
				}
			case types.TaskReReviewPending:
				if err := validateCollabTransitionPath(st.CollaborationState, types.CollabReReviewPending); err == nil {
					nextCollabState = types.CollabReReviewPending
				}
			case types.TaskDeferred:
				if countOpenTasks(st.Tasks) == 0 {
					if err := validateCollabTransitionPath(st.CollaborationState, types.CollabUnresolved); err == nil {
						nextCollabState = types.CollabUnresolved
						st.UnresolvedReason = fmt.Sprintf("task %s deferred: %s", t.ID, reason)
					}
				}
			}
			st.CollaborationState = nextCollabState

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

			cp := types.CloneImprovementTask(*t)
			updatedTask = &cp
			return nil
		})
		if err != nil {
			return nil, err
		}

		return buildTasksResponse(auditID, updatedCS, updatedTask, nil, detailMode, replayed, nil), nil
	})
}

func (tc *tasksCoordinator) withIdempotencyInFlight(
	ctx context.Context,
	auditID string,
	req transport.TasksRequest,
	fn func(opKey, idempFP string) (*transport.TasksResponse, error),
) (*transport.TasksResponse, error) {
	idempKey := strings.TrimSpace(req.IdempotencyKey)
	if idempKey == "" {
		return fn("", "")
	}
	opKey := "tasks:" + idempKey
	idempFP := computeTasksRequestFingerprint(req)
	inFlightKey := auditID + "\x00" + opKey

	entry, owner, cerr := tc.inFlight.acquire(inFlightKey, idempFP)
	if cerr != nil {
		return nil, cerr
	}
	if !owner {
		select {
		case <-entry.done:
			if entry.err != nil {
				return nil, entry.err
			}
			if entry.resp != nil {
				cp := cloneTasksResponse(entry.resp)
				cp.Replayed = true
				return cp, nil
			}
			return nil, errors.New("in-flight tasks request completed without response")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	var outResp *transport.TasksResponse
	var outErr error
	defer func() {
		tc.inFlight.release(inFlightKey, entry, cloneTasksResponse(outResp), outErr)
	}()

	resp, rerr := fn(opKey, idempFP)
	outResp = resp
	outErr = rerr
	return resp, rerr
}

func (tc *tasksCoordinator) verifyTask(
	ctx context.Context,
	auditID string,
	sess *persistence.Session,
	req transport.TasksRequest,
	detailMode string,
) (*transport.TasksResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	taskID := strings.TrimSpace(req.TaskID)
	if taskID == "" {
		return nil, errors.New("task_id is required for action=verify")
	}
	if req.ExpectedRevision == 0 {
		return nil, fmt.Errorf("%w: expected_revision (> 0) is required for optimistic CAS task verify", collab.ErrTaskRevisionMismatch)
	}

	return tc.withIdempotencyInFlight(ctx, auditID, req, func(opKey, idempFP string) (*transport.TasksResponse, error) {
		return tc.verifyTaskInner(ctx, auditID, sess, req, detailMode, opKey, idempFP)
	})
}

func (tc *tasksCoordinator) verifyTaskInner(
	ctx context.Context,
	auditID string,
	sess *persistence.Session,
	req transport.TasksRequest,
	detailMode string,
	opKey string,
	idempFP string,
) (*transport.TasksResponse, error) {
	taskID := strings.TrimSpace(req.TaskID)

	preCS, err := tc.loadAndLazyIngest(auditID, sess)
	if err != nil {
		return nil, err
	}

	if opKey != "" {
		if prev, exists := preCS.AppliedOpIDs[opKey]; exists {
			if prev.RequestFingerprint != idempFP {
				return nil, fmt.Errorf("IDEMPOTENCY_CONFLICT: %w: key %q reused with different parameters", session.ErrIdempotencyConflict, strings.TrimSpace(req.IdempotencyKey))
			}
			idx := findTaskIdxByID(preCS.Tasks, prev.ResourceID)
			if idx < 0 {
				return nil, fmt.Errorf("IDEMPOTENCY_CONFLICT: %w: task %q missing for key %q", session.ErrIdempotencyConflict, prev.ResourceID, strings.TrimSpace(req.IdempotencyKey))
			}
			cp := types.CloneImprovementTask(preCS.Tasks[idx])
			return buildTasksResponse(auditID, preCS, &cp, nil, detailMode, true, nil), nil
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
	if req.ExpectedRevision == 0 || targetTask.Revision != req.ExpectedRevision {
		return nil, fmt.Errorf("%w: task %s has revision %d, expected %d", collab.ErrTaskRevisionMismatch, targetTask.ID, targetTask.Revision, req.ExpectedRevision)
	}
	if targetTask.Status != types.TaskImplemented && targetTask.Status != types.TaskReReviewPending {
		return nil, fmt.Errorf("task %s must be in IMPLEMENTED or RE_REVIEW_PENDING state before server verification (current=%s)", targetTask.ID, targetTask.Status)
	}
	for _, depID := range targetTask.DependsOnTaskIDs {
		dIdx := findTaskIdxByID(preCS.Tasks, depID)
		if dIdx < 0 {
			return nil, fmt.Errorf("task %s depends on missing task %q", targetTask.ID, depID)
		}
		if preCS.Tasks[dIdx].Status != types.TaskVerified {
			return nil, fmt.Errorf("task %s dependency %q is not yet VERIFIED (status=%s)", targetTask.ID, depID, preCS.Tasks[dIdx].Status)
		}
	}

	preState := preCS.CollaborationState
	if err := validateCollabTransitionPath(preState, types.CollabReReviewPending); err != nil {
		return nil, err
	}

	ws := session.ResolveSessionWorkspace(sess)
	if ws == "" {
		return nil, fmt.Errorf("audit %s has no workspace_path for task verification", auditID)
	}
	normWS, err := config.NormalizeWorkspacePath(ws)
	if err != nil {
		return nil, err
	}
	if oerr := config.ValidateNoWorkspaceStoreOverlap(normWS, tc.effectiveSessionsDir()); oerr != nil {
		return nil, oerr
	}
	sb, pol, trustedCmds, warnings, err := buildStrictWorkspaceSandboxForTasks(normWS, tc.cfg)
	if err != nil {
		return nil, err
	}

	// Capture live snapshot S_verify BEFORE claiming attempt or running proofs.
	liveSnap, err := captureWorkspaceSnapshot(sb, targetTask.AffectedFiles)
	if err != nil {
		return nil, fmt.Errorf("capture live workspace snapshot: %w", err)
	}

	now := time.Now().UTC()
	var proofs []types.TaskVerificationProof
	var newEvidence []types.EvidenceReference

	// PROOF 1: snapshot_delta — live workspace snapshot MUST differ from BaselineSnapshotSHA.
	baselineRecorded := strings.TrimSpace(targetTask.BaselineSnapshotSHA)
	liveBaselineSHA, _, berr := matchTaskSnapshotAndHashes(sb, liveSnap, targetTask.AffectedFiles, baselineRecorded)
	if berr != nil {
		return nil, fmt.Errorf("capture matching baseline workspace snapshot: %w", berr)
	}
	if len(targetTask.AffectedFiles) == 0 && snapshotFingerprintMatchesForFormat(liveSnap, baselineRecorded, targetTask.BaselineSnapshotFormat) {
		liveBaselineSHA = baselineRecorded
	}
	if baselineRecorded != "" && liveBaselineSHA == baselineRecorded && len(targetTask.AffectedFiles) == 0 && (len(targetTask.BaselineFileHashes) > 0 || len(targetTask.BaselineMetadataHashes) > 0) {
		deltaSHA, hasDelta, derr := detectWorkspaceWideBaselineDelta(sb, liveSnap, baselineRecorded, targetTask.BaselineSnapshotFormat, targetTask.BaselineFileHashes, targetTask.BaselineMetadataHashes)
		if derr != nil {
			return nil, fmt.Errorf("compare live workspace against baseline recorded files: %w", derr)
		}
		if hasDelta {
			liveBaselineSHA = deltaSHA
		}
	}
	if baselineRecorded == "" || liveBaselineSHA == baselineRecorded {
		return nil, fmt.Errorf("%w: task %s snapshot %s is unchanged from baseline %s", collab.ErrSnapshotUnchanged, targetTask.ID, liveBaselineSHA, targetTask.BaselineSnapshotSHA)
	}
	proofs = append(proofs, types.TaskVerificationProof{
		Kind:           "snapshot_delta",
		SnapshotSHA:    liveBaselineSHA,
		TaskRevision:   targetTask.Revision,
		ServerObserved: true,
		Summary:        fmt.Sprintf("live snapshot %s differs from baseline %s", truncateHex(liveBaselineSHA), truncateHex(targetTask.BaselineSnapshotSHA)),
		RecordedAt:     now,
	})

	// Determine files that Proof 4 must preserve byte-for-byte, and verify against recorded ImplementedSnapshotSHA (F-006).
	recordedImplSHA := strings.TrimSpace(targetTask.ImplementedSnapshotSHA)
	if recordedImplSHA == "" {
		return nil, fmt.Errorf("%w: task %s has no recorded implemented_snapshot_sha; record the implementation snapshot via an explicit revisioned update(status=IMPLEMENTED) before verify",
			collab.ErrSnapshotMaterializationMismatch, targetTask.ID)
	}
	liveImplSHA, liveImplFullHashes, ierr := matchTaskSnapshotAndHashes(sb, liveSnap, targetTask.AffectedFiles, recordedImplSHA)
	if ierr != nil {
		return nil, fmt.Errorf("capture matching implemented workspace snapshot: %w", ierr)
	}
	trackedVerifyHashes := extractTrackedFileHashes(targetTask.AffectedFiles, liveImplFullHashes)
	trackedVerifyMeta := extractTrackedMetadataHashes(targetTask.AffectedFiles, liveSnap.metadataHashes)
	preVerifyExtraHashes, implOK := recordedWorkspaceMatchesSnapshot(
		sb,
		targetTask.AffectedFiles,
		recordedImplSHA,
		targetTask.ImplementedSnapshotFormat,
		targetTask.ImplementedFileHashes,
		targetTask.ImplementedMetadataHashes,
		liveSnap,
		liveImplSHA,
		trackedVerifyHashes,
		trackedVerifyMeta,
	)
	if !implOK {
		return nil, fmt.Errorf("%w: task %s live workspace snapshot %s diverged from recorded implemented_snapshot_sha %s; record the replacement snapshot via an explicit revisioned update(status=IMPLEMENTED) before verify",
			collab.ErrSnapshotMaterializationMismatch, targetTask.ID, truncateHex(liveImplSHA), truncateHex(recordedImplSHA))
	}

	// PROOF 2: materialized_command (for TaskVerifyServerCommandAndReview).
	mode := targetTask.VerificationMode
	if strings.TrimSpace(string(mode)) == "" {
		mode = types.TaskVerifyServerCommandAndReview
	}
	if mode == types.TaskVerifyServerCommandAndReview {
		cmdIDs := mergeCommandIDs(targetTask.VerifyCommandIDs, req.VerifyCommandIDs)
		if len(cmdIDs) == 0 {
			return nil, fmt.Errorf("task %s uses verification_mode=%s and requires at least one trusted verify_command_id", targetTask.ID, mode)
		}
		for _, cid := range cmdIDs {
			cmd, ok := trustedCmds[cid]
			if !ok || len(cmd.Cmd) == 0 {
				return nil, fmt.Errorf("verify_command_id %q is not in trusted workspace commands", cid)
			}
			if !cmd.ExecutionSafe {
				return nil, fmt.Errorf("%w: %s", sandbox.ErrCommandNotExecutionSafe, cid)
			}
		}

		denyGlobs := config.ResolveProjectDenyGlobs(tc.cfg, normWS)
		if pol != nil {
			denyGlobs = pol.DenyGlobs
		}
		var matFilesToCopy []string
		matExpectedHashes := types.CloneStringMap(liveSnap.fullFileHashes)
		if matExpectedHashes == nil {
			matExpectedHashes = map[string]string{}
		}
		if len(targetTask.AffectedFiles) > 0 {
			affectedExpected, aerr := resolveTaskAffectedFileHashes(sb, matExpectedHashes, targetTask.AffectedFiles)
			if aerr != nil {
				return nil, fmt.Errorf("resolve affected file hashes for snapshot materialization: %w", aerr)
			}
			for p, h := range affectedExpected {
				if norm, ok := isEligibleRecordedWorkspacePath(sb, p); ok && strings.TrimSpace(h) != "" {
					if _, exists := matExpectedHashes[norm]; !exists {
						matExpectedHashes[norm] = h
					}
				}
			}
		}
		for p, h := range preVerifyExtraHashes {
			if norm, ok := isEligibleRecordedWorkspacePath(sb, p); ok && strings.TrimSpace(h) != "" {
				if _, exists := matExpectedHashes[norm]; !exists {
					matExpectedHashes[norm] = h
				}
			}
		}
		needExplicitFiles := liveSnap.usedGitFastPath
		if !needExplicitFiles {
			for p := range matExpectedHashes {
				if pathHasSkippedAncestorDir(sb, p) {
					needExplicitFiles = true
					break
				}
			}
		}
		if needExplicitFiles && len(matExpectedHashes) > 0 {
			matFilesToCopy = sortedStringMapKeys(matExpectedHashes)
		}
		mat, merr := collab.MaterializeSnapshotDir(normWS, matFilesToCopy, matExpectedHashes, denyGlobs...)
		if merr != nil {
			return nil, merr
		}
		defer mat.Cleanup()

		matSB, serr := sandbox.New(mat.Dir, trustedCmds, denyGlobs)
		if serr != nil {
			return nil, fmt.Errorf("build materialized verification sandbox: %w", serr)
		}

		tmpRoot, terr := os.MkdirTemp("", "cv-task-verify-tmp-*")
		if terr != nil {
			return nil, fmt.Errorf("create materialized verify tmp dir: %w", terr)
		}
		if evalTmp, eerr := filepath.EvalSymlinks(tmpRoot); eerr == nil {
			tmpRoot = filepath.Clean(evalTmp)
		}
		matTmpDir := tmpRoot
		defer func() {
			_ = os.RemoveAll(matTmpDir)
		}()

		for _, cid := range cmdIDs {
			execRes, cmdWarnings, rerr := matSB.RunVerifyCommandConfined(ctx, cid, sandbox.ConfinedExecOptions{
				StagingDir:           mat.Dir,
				StagingTmpDir:        matTmpDir,
				Wrapper:              tc.cfg.Autonomy.ExecSandboxWrapper,
				AllowUnconfined:      tc.cfg.Autonomy.AllowUnconfinedTestSubprocesses,
				RequireExecutionSafe: true,
			})
			warnings = appendUniqueWarnings(warnings, cmdWarnings...)
			if rerr != nil {
				return nil, fmt.Errorf("run materialized verify command %q: %w", cid, rerr)
			}
			if execRes.Status != "executed" || execRes.ExitCode != 0 {
				return nil, fmt.Errorf("materialized verify command %q failed (status=%s, exit_code=%d): %s", cid, execRes.Status, execRes.ExitCode, strings.TrimSpace(execRes.Reason))
			}

			exitCode := execRes.ExitCode
			outDigest := types.SHA256Hex([]byte(execRes.Output))
			ev := types.EvidenceReference{
				ID:             collab.NewEvidenceID(),
				Kind:           types.EvidenceVerifyCommand,
				FindingIDs:     slices.Clone(targetTask.FindingIDs),
				SnapshotSHA:    mat.SnapshotSHA,
				CommandID:      cid,
				Command:        slices.Clone(execRes.Command),
				ExitCode:       &exitCode,
				OutputDigest:   outDigest,
				Summary:        fmt.Sprintf("materialized command %s passed (exit_code=0)", cid),
				ServerObserved: true,
				CreatedBy:      "internal-verifier",
				CreatedAt:      now,
			}
			newEvidence = append(newEvidence, ev)
			proofs = append(proofs, types.TaskVerificationProof{
				Kind:           "materialized_command",
				SnapshotSHA:    mat.SnapshotSHA,
				TaskRevision:   targetTask.Revision,
				EvidenceRefID:  ev.ID,
				CommandID:      cid,
				Command:        slices.Clone(execRes.Command),
				ExitCode:       &exitCode,
				OutputDigest:   outDigest,
				ServerObserved: true,
				Summary:        ev.Summary,
				RecordedAt:     now,
			})
		}
	}

	// PROOF 3: independent_rereview (distinct effective model & snapshot binding to live workspace).
	reReviewAuditID := strings.TrimSpace(req.ReReviewAuditID)
	if reReviewAuditID == "" {
		reReviewAuditID = strings.TrimSpace(targetTask.ReReviewAuditID)
	}
	if reReviewAuditID == "" {
		return nil, errors.New("re_review_audit_id is required for server-side task verification")
	}
	rrSess, _, _, rerr := tc.store.LoadSessionAndCollabWithArchiveFallback(tc.collab, reReviewAuditID)
	if rerr != nil {
		return nil, fmt.Errorf("load re_review_audit_id %q: %w", reReviewAuditID, rerr)
	}
	rrRound := req.ReReviewRound
	if rrRound <= 0 {
		rrRound = targetTask.ReReviewRound
	}
	primaryAuthor := decisionAuthorForTask(preCS.Decisions, targetTask.DecisionID)
	rrEvidence, rrProof, perr := verifyIndependentReReviewProof(
		ctx,
		sess,
		rrSess,
		rrRound,
		normWS,
		sb,
		targetTask,
		preCS.Enrichments,
		liveSnap,
		primaryAuthor,
		now,
	)
	if perr != nil {
		return nil, perr
	}
	newEvidence = append(newEvidence, rrEvidence)
	proofs = append(proofs, rrProof)

	// Claim attempt for Proof 4 & atomic VERIFIED commit under canonical audit.lock -> collab.lock order.
	var attemptID string
	if lerr := tc.store.WithAuditLock(auditID, func() error {
		if _, uerr := tc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
			if err := ensureLiveSessionInStore(tc.store, auditID); err != nil {
				return err
			}
			ensureCollabInitializedWithSession(st, sess, time.Now().UTC())
			return nil
		}); uerr != nil {
			return uerr
		}
		var cerr error
		_, attemptID, cerr = tc.collab.ClaimCollabAttempt(auditID, types.CollabAttemptTaskVerify, "", targetTask.ID, types.CollabReReviewPending)
		return cerr
	}); lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return nil, fmt.Errorf("audit %s is no longer active in live store (archived or deleted): %w", auditID, lerr)
		}
		return nil, lerr
	}

	released := false
	failMsg := "task verification aborted"
	restoreState := preState
	if restoreState == "" || !restoreState.IsValid() || collab.ValidateTransition(types.CollabReReviewPending, restoreState) != nil {
		restoreState = types.CollabImplementationRunning
	}
	defer func() {
		if released {
			return
		}
		_, _ = tc.collab.ReleaseCollabAttempt(auditID, attemptID, "failed", failMsg, func(st *persistence.CollabState) error {
			if st.CollaborationState == types.CollabReReviewPending {
				st.CollaborationState = restoreState
			}
			return nil
		})
	}()

	// PROOF 4: commit_live_recheck inside ReleaseCollabAttempt right before flipping Status -> VERIFIED.
	var verifiedTask *types.ImprovementTask
	var commitRejectErr error
	finalCS, relErr := tc.collab.ReleaseCollabAttempt(auditID, attemptID, "completed", "", func(st *persistence.CollabState) error {
		failCommit := func(cause error) error {
			commitRejectErr = cause
			if n := len(st.AttemptLog); n > 0 {
				st.AttemptLog[n-1].Status = "failed"
				st.AttemptLog[n-1].Error = cause.Error()
			}
			if st.CollaborationState == types.CollabReReviewPending {
				targetRestore := restoreState
				if collab.ValidateTransition(types.CollabReReviewPending, targetRestore) != nil {
					targetRestore = types.CollabImplementationRunning
				}
				st.CollaborationState = targetRestore
			}
			return nil
		}

		commitNow := time.Now().UTC()
		curIdx := findTaskIdxByID(st.Tasks, taskID)
		if curIdx < 0 {
			return failCommit(fmt.Errorf("task %q disappeared before verification commit", taskID))
		}
		curTask := &st.Tasks[curIdx]
		if curTask.Revision != targetTask.Revision {
			return failCommit(fmt.Errorf("%w: task %s revision changed from %d to %d during verification", collab.ErrTaskRevisionMismatch, curTask.ID, targetTask.Revision, curTask.Revision))
		}

		// Re-capture live workspace state under commit gate to defeat concurrent edits (F-006: must match recorded ImplementedSnapshotSHA verbatim).
		commitSnap, snapErr := captureWorkspaceSnapshot(sb, curTask.AffectedFiles)
		if snapErr != nil {
			return failCommit(fmt.Errorf("commit live snapshot recheck failed: %w", snapErr))
		}
		commitImplSHA, commitImplFullHashes, cSnapErr := matchTaskSnapshotAndHashes(sb, commitSnap, curTask.AffectedFiles, strings.TrimSpace(curTask.ImplementedSnapshotSHA))
		if cSnapErr != nil {
			return failCommit(fmt.Errorf("commit live matching snapshot recheck failed: %w", cSnapErr))
		}
		commitTrackedHashes := extractTrackedFileHashes(curTask.AffectedFiles, commitImplFullHashes)
		commitTrackedMeta := extractTrackedMetadataHashes(curTask.AffectedFiles, commitSnap.metadataHashes)
		commitExtraHashes, commitImplOK := recordedWorkspaceMatchesSnapshot(
			sb,
			curTask.AffectedFiles,
			curTask.ImplementedSnapshotSHA,
			curTask.ImplementedSnapshotFormat,
			curTask.ImplementedFileHashes,
			curTask.ImplementedMetadataHashes,
			commitSnap,
			commitImplSHA,
			commitTrackedHashes,
			commitTrackedMeta,
		)
		if commitImplSHA != liveImplSHA ||
			commitSnap.fullSnapshotSHA != liveSnap.fullSnapshotSHA ||
			!fileHashMapsEqual(trackedVerifyHashes, commitTrackedHashes) ||
			!fileHashMapsEqual(trackedVerifyMeta, commitTrackedMeta) ||
			!fileHashMapsEqual(preVerifyExtraHashes, commitExtraHashes) ||
			!commitImplOK {
			driftedAt := commitNow
			curTask.Status = types.TaskRegressed
			curTask.DriftDetected = true
			curTask.DriftReason = "workspace modified between verification execution and commit recheck"
			curTask.Revision++
			curTask.UpdatedAt = driftedAt
			curTask.History = append(curTask.History, types.TaskTransition{
				FromStatus:   targetTask.Status,
				ToStatus:     types.TaskRegressed,
				TaskRevision: curTask.Revision,
				Actor:        "server",
				Reason:       curTask.DriftReason,
				SnapshotSHA:  commitImplSHA,
				RecordedAt:   driftedAt,
			})
			return failCommit(fmt.Errorf("%w: %s", collab.ErrSnapshotMaterializationMismatch, curTask.DriftReason))
		}

		nextCollabState := types.CollabImplementationRunning
		openAfterCommit := 0
		for i, t := range st.Tasks {
			if i == curIdx {
				continue
			}
			if t.Status != types.TaskVerified && t.Status != types.TaskDeferred {
				openAfterCommit++
			}
		}
		if openAfterCommit == 0 {
			openThreads := len(st.PendingDecisionThreadIDs)
			for _, th := range st.Threads {
				if th.Status == types.ThreadOpen || th.Status == types.ThreadStalled {
					openThreads++
				}
			}
			if openThreads == 0 {
				nextCollabState = types.CollabVerified
			} else {
				nextCollabState = types.CollabDiscussionActive
			}
		}
		if err := collab.ValidateTransition(st.CollaborationState, nextCollabState); err != nil {
			return failCommit(err)
		}

		if len(newEvidence) > 0 {
			seenEv := make(map[string]bool, len(st.Evidence))
			for _, ev := range st.Evidence {
				seenEv[ev.ID] = true
			}
			for _, ev := range newEvidence {
				if !seenEv[ev.ID] {
					st.Evidence = append(st.Evidence, ev)
					seenEv[ev.ID] = true
				}
			}
		}

		prevStatus := curTask.Status
		curTask.Revision++
		curTask.Status = types.TaskVerified
		curTask.DriftDetected = false
		curTask.DriftReason = ""
		curTask.ReReviewAuditID = reReviewAuditID
		curTask.ReReviewRound = rrProof.ReReviewRound
		curTask.ReReviewEffectiveModel = rrProof.ReReviewEffectiveModel

		commitProof := types.TaskVerificationProof{
			Kind:           "commit_live_recheck",
			SnapshotSHA:    commitImplSHA,
			TaskRevision:   curTask.Revision,
			ServerObserved: true,
			Summary:        fmt.Sprintf("live commit snapshot %s matches verified snapshot verbatim", truncateHex(commitImplSHA)),
			RecordedAt:     commitNow,
		}
		curTask.VerificationProofs = append(curTask.VerificationProofs, proofs...)
		curTask.VerificationProofs = append(curTask.VerificationProofs, commitProof)
		if sandbox.IsV2WorkspaceFingerprint(commitSnap.fullSnapshotSHA) && commitSnap.fullSnapshotSHA != commitImplSHA {
			curTask.VerificationProofs = append(curTask.VerificationProofs, types.TaskVerificationProof{
				Kind:           "workspace_live_recheck",
				SnapshotSHA:    commitSnap.fullSnapshotSHA,
				TaskRevision:   curTask.Revision,
				ServerObserved: true,
				Summary:        fmt.Sprintf("live workspace snapshot %s matches verified commit state", truncateHex(commitSnap.fullSnapshotSHA)),
				RecordedAt:     commitNow,
			})
		}
		if codeInvSHA, complete, cerr := intel.ComputeCodeInventorySHA256(sb, transport.DefaultProjectMaxFiles); cerr == nil && complete && strings.TrimSpace(codeInvSHA) != "" {
			codeInvSHA = strings.TrimSpace(codeInvSHA)
			curTask.VerificationProofs = append(curTask.VerificationProofs, types.TaskVerificationProof{
				Kind:           "code_inventory_recheck",
				SnapshotSHA:    codeInvSHA,
				TaskRevision:   curTask.Revision,
				ServerObserved: true,
				Summary:        fmt.Sprintf("live code inventory %s verified at commit gate", truncateHex(codeInvSHA)),
				RecordedAt:     commitNow,
			})
		}
		if linkedDec := findDecisionByID(st.Decisions, curTask.DecisionID); linkedDec != nil && len(linkedDec.ContractBaseline) > 0 {
			if citedDigest, ok := computeCitedEvidenceDigest(sb, linkedDec.ContractBaseline); ok && citedDigest != "" {
				curTask.VerificationProofs = append(curTask.VerificationProofs, types.TaskVerificationProof{
					Kind:           "cited_evidence_recheck",
					SnapshotSHA:    citedDigest,
					TaskRevision:   curTask.Revision,
					ServerObserved: true,
					Summary:        fmt.Sprintf("live cited contract/evidence digest %s verified at commit gate", truncateHex(citedDigest)),
					RecordedAt:     commitNow,
				})
			}
		}
		curTask.History = append(curTask.History, types.TaskTransition{
			FromStatus:   prevStatus,
			ToStatus:     types.TaskVerified,
			TaskRevision: curTask.Revision,
			Actor:        "server",
			Reason:       fmt.Sprintf("server verified closure via 4 proofs (re-review=%s round=%d model=%s)", reReviewAuditID, rrProof.ReReviewRound, rrProof.ReReviewEffectiveModel),
			SnapshotSHA:  commitImplSHA,
			RecordedAt:   commitNow,
		})
		curTask.UpdatedAt = commitNow
		st.CollaborationState = nextCollabState
		st.UnresolvedReason = ""

		if opKey != "" {
			if st.AppliedOpIDs == nil {
				st.AppliedOpIDs = map[string]types.OpReceipt{}
			}
			st.AppliedOpIDs[opKey] = types.OpReceipt{
				Key:                opKey,
				RequestFingerprint: idempFP,
				ResourceID:         curTask.ID,
				Round:              rrProof.ReReviewRound,
				Status:             "applied",
				RecordedAt:         commitNow,
			}
		}

		cp := types.CloneImprovementTask(*curTask)
		verifiedTask = &cp
		return nil
	})
	if relErr != nil {
		failMsg = relErr.Error()
		return nil, relErr
	}
	released = true
	if commitRejectErr != nil {
		return nil, commitRejectErr
	}

	return buildTasksResponse(auditID, finalCS, verifiedTask, nil, detailMode, false, warnings), nil
}

type workspaceSnapshot struct {
	fullSnapshotSHA         string
	legacySparseFingerprint string
	effectiveSHA            string
	fullFileHashes          map[string]string
	metadataHashes          map[string]string
	usedGitFastPath         bool
}

func captureWorkspaceSnapshot(sb *sandbox.Sandbox, affectedFiles []string) (workspaceSnapshot, error) {
	if sb == nil {
		return workspaceSnapshot{}, errors.New("sandbox is not initialized")
	}
	v2Snap, err := sb.ComputeWorkspaceFileSnapshotV2(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if err != nil {
		return workspaceSnapshot{}, err
	}
	fullHashes := types.CloneStringMap(v2Snap.FileHashes)
	if fullHashes == nil {
		fullHashes = map[string]string{}
	}
	metaHashes := types.CloneStringMap(v2Snap.MetadataHashes)
	if len(affectedFiles) > 0 {
		if herr := populateRawHashesForAffectedFiles(sb, fullHashes, affectedFiles); herr != nil {
			return workspaceSnapshot{}, herr
		}
	}
	effSHA := computeEffectiveTaskSnapshotSHA(affectedFiles, v2Snap.Fingerprint, fullHashes)
	return workspaceSnapshot{
		fullSnapshotSHA:         v2Snap.Fingerprint,
		legacySparseFingerprint: v2Snap.LegacySparseFingerprint,
		effectiveSHA:            effSHA,
		fullFileHashes:          fullHashes,
		metadataHashes:          metaHashes,
		usedGitFastPath:         v2Snap.UsedGitFastPath,
	}, nil
}

func populateRawHashesForAffectedFiles(sb *sandbox.Sandbox, targetHashes map[string]string, affectedFiles []string) error {
	for _, rawF := range affectedFiles {
		normF := normalizeRelSlash(rawF)
		if normF == "" || normF == "." {
			continue
		}
		if sb.IsSensitivePath(normF) {
			delete(targetHashes, normF)
			continue
		}
		h, herr := sb.HashWorkspaceFile(normF)
		if herr != nil {
			if os.IsNotExist(herr) {
				delete(targetHashes, normF)
				continue
			}
			return herr
		}
		targetHashes[normF] = strings.ToLower(strings.TrimSpace(h))
	}
	return nil
}

func resolveTaskAffectedFileHashes(sb *sandbox.Sandbox, baseHashes map[string]string, affectedFiles []string) (map[string]string, error) {
	out := make(map[string]string, len(affectedFiles))
	for _, rawF := range affectedFiles {
		normF := normalizeRelSlash(rawF)
		if normF == "" || normF == "." {
			continue
		}
		if sb != nil && sb.IsSensitivePath(normF) {
			continue
		}
		if h, ok := lookupNormalizedFileHash(baseHashes, normF); ok {
			trimmed := strings.ToLower(strings.TrimSpace(h))
			if trimmed != "" && !strings.HasPrefix(trimmed, "git:") {
				out[normF] = trimmed
				continue
			}
		}
		if sb == nil {
			continue
		}
		h, herr := sb.HashWorkspaceFile(normF)
		if herr != nil {
			if os.IsNotExist(herr) {
				continue
			}
			return nil, herr
		}
		out[normF] = strings.ToLower(strings.TrimSpace(h))
	}
	return out, nil
}

func captureLegacyV1WorkspaceSnapshot(sb *sandbox.Sandbox) (string, map[string]string, error) {
	if sb == nil {
		return "", nil, errors.New("sandbox is not initialized")
	}
	root := sb.Root()
	evalRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", nil, err
	}

	fullHashes := map[string]string{}
	const maxFiles = 5000
	walkErr := filepath.WalkDir(evalRoot, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if p == evalRoot {
			return nil
		}
		rel, rerr := filepath.Rel(evalRoot, p)
		if rerr != nil {
			return rerr
		}
		relSlash := filepath.ToSlash(rel)
		if relSlash == ".git" || strings.HasPrefix(relSlash, ".git/") || d.Name() == ".git" {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if sb.IsSensitivePath(relSlash) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		linfo, lerr := os.Lstat(p)
		if lerr != nil {
			return lerr
		}
		if linfo.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if !linfo.Mode().IsRegular() {
			return nil
		}
		if len(fullHashes) >= maxFiles {
			return fmt.Errorf("workspace exceeds %d files for legacy v1 task snapshot hashing", maxFiles)
		}
		h, herr := sb.HashWorkspaceFile(relSlash)
		if herr != nil {
			return herr
		}
		fullHashes[relSlash] = h
		return nil
	})
	if walkErr != nil {
		return "", nil, walkErr
	}
	return computeMapSnapshotSHA(fullHashes), fullHashes, nil
}

func computeMapSnapshotSHA(hashes map[string]string) string {
	paths := make([]string, 0, len(hashes))
	for p := range hashes {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	comp := sha256.New()
	for _, p := range paths {
		_, _ = comp.Write([]byte(p))
		_, _ = comp.Write([]byte(":"))
		_, _ = comp.Write([]byte(hashes[p]))
		_, _ = comp.Write([]byte("\n"))
	}
	return hex.EncodeToString(comp.Sum(nil))
}

func computeLegacyEffectiveTaskSnapshotSHA(affectedFiles []string, fullFileHashes map[string]string) string {
	sorted := slices.Clone(affectedFiles)
	sort.Strings(sorted)
	comp := sha256.New()
	for _, f := range sorted {
		h, ok := fullFileHashes[f]
		if !ok || strings.TrimSpace(h) == "" {
			h = "<missing>"
		}
		_, _ = comp.Write([]byte(f))
		_, _ = comp.Write([]byte(":"))
		_, _ = comp.Write([]byte(h))
		_, _ = comp.Write([]byte("\n"))
	}
	return hex.EncodeToString(comp.Sum(nil))
}

func matchTaskSnapshotAndHashes(sb *sandbox.Sandbox, snap workspaceSnapshot, affectedFiles []string, expectedSHA string) (string, map[string]string, error) {
	expected := strings.TrimSpace(expectedSHA)
	if expected != "" && !sandbox.IsV2WorkspaceFingerprint(expected) {
		if len(affectedFiles) > 0 {
			rawAffected, err := resolveTaskAffectedFileHashes(sb, snap.fullFileHashes, affectedFiles)
			if err != nil {
				return "", nil, err
			}
			return computeLegacyEffectiveTaskSnapshotSHA(affectedFiles, rawAffected), rawAffected, nil
		}
		v1SHA, v1Hashes, err := captureLegacyV1WorkspaceSnapshot(sb)
		if err != nil {
			return "", nil, err
		}
		return v1SHA, v1Hashes, nil
	}
	if len(affectedFiles) == 0 {
		return snap.fullSnapshotSHA, snap.fullFileHashes, nil
	}
	return snap.effectiveSHA, snap.fullFileHashes, nil
}

func hashFileMatchingExpectedDigest(sb *sandbox.Sandbox, relPath, expectedDigest string) (string, bool, error) {
	if sb == nil {
		return "", false, errors.New("sandbox is not initialized")
	}
	norm := normalizeRelSlash(relPath)
	if norm == "" || norm == "." || sb.IsSensitivePath(norm) {
		return "", false, nil
	}
	want := strings.ToLower(strings.TrimSpace(expectedDigest))
	if strings.HasPrefix(want, "git:") {
		oid := strings.TrimPrefix(want, "git:")
		data, _, _, _, err := sb.ReadWorkspaceBytes(norm)
		if err != nil {
			if os.IsNotExist(err) {
				return "", false, nil
			}
			return "", false, err
		}
		var h hash.Hash
		switch len(oid) {
		case 40:
			h = sha1.New()
		case 64:
			h = sha256.New()
		default:
			return "", true, fmt.Errorf("invalid recorded git blob digest %q", expectedDigest)
		}
		_, _ = h.Write([]byte("blob "))
		_, _ = h.Write([]byte(strconv.Itoa(len(data))))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write(data)
		got := "git:" + hex.EncodeToString(h.Sum(nil))
		if got != want && !bytes.Contains(data, []byte{0}) && bytes.Contains(data, []byte("\r\n")) {
			lfData := bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
			var lfh hash.Hash
			if len(oid) == 64 {
				lfh = sha256.New()
			} else {
				lfh = sha1.New()
			}
			_, _ = lfh.Write([]byte("blob "))
			_, _ = lfh.Write([]byte(strconv.Itoa(len(lfData))))
			_, _ = lfh.Write([]byte{0})
			_, _ = lfh.Write(lfData)
			if lfGot := "git:" + hex.EncodeToString(lfh.Sum(nil)); lfGot == want {
				return lfGot, true, nil
			}
		}
		return got, true, nil
	}
	rawHex, err := sb.HashWorkspaceFile(norm)
	if err != nil {
		if os.IsNotExist(err) {
			return "", false, nil
		}
		return "", false, err
	}
	return strings.ToLower(strings.TrimSpace(rawHex)), true, nil
}

func collectRecordedMapPaths(maps ...map[string]string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, m := range maps {
		for p := range m {
			norm := normalizeRelSlash(p)
			if norm == "" || norm == "." || seen[norm] {
				continue
			}
			seen[norm] = true
			out = append(out, norm)
		}
	}
	sort.Strings(out)
	return out
}

func isGitInternalRelPath(norm string) bool {
	return norm == ".git" || strings.HasPrefix(norm, ".git/") || strings.Contains(norm, "/.git/")
}

func augmentFullHashesWithRecordedDiskPaths(sb *sandbox.Sandbox, targetHashes map[string]string, recordedPaths []string) map[string]bool {
	if sb == nil || targetHashes == nil || len(recordedPaths) == 0 {
		return nil
	}
	added := make(map[string]bool)
	for _, rawP := range recordedPaths {
		norm := normalizeRelSlash(rawP)
		if norm == "" || norm == "." || isGitInternalRelPath(norm) || sb.IsSensitivePath(norm) {
			continue
		}
		if _, exists := lookupNormalizedFileHash(targetHashes, norm); exists {
			continue
		}
		rawHex, err := sb.HashWorkspaceFile(norm)
		if err != nil || strings.TrimSpace(rawHex) == "" {
			continue
		}
		targetHashes[norm] = strings.ToLower(strings.TrimSpace(rawHex))
		added[norm] = true
	}
	if len(added) == 0 {
		return nil
	}
	return added
}

func snapshotFingerprintMatchesForFormat(snap workspaceSnapshot, expectedSHA, snapFormat string) bool {
	expected := strings.TrimSpace(expectedSHA)
	if expected == "" {
		return false
	}
	if snap.fullSnapshotSHA == expected {
		return true
	}
	if !isNativeV2SnapshotFormat(snapFormat) &&
		snap.legacySparseFingerprint != "" &&
		snap.legacySparseFingerprint == expected {
		return true
	}
	return false
}

// allowUnrecordedLiveMetadata reports whether live Git/tree metadata entries (160000 gitlinks,
// 120000 symlinks, sparse skip-worktree entries) may be absent from recordedMetaHashes without
// indicating drift or a fabricated baseline delta:
//   - Pre-Phase-5 v1 records (unprefixed SHA, empty recordedMetaHashes) never tracked Git metadata.
//   - Pre-metadata v2_native records (written before Baseline/ImplementedMetadataHashes existed)
//     have recordedSnapFormat == "v2_native", empty recordedMetaHashes, and an exact match against
//     liveSnap.fullSnapshotSHA, which already cryptographically binds every live metadata entry.
func allowUnrecordedLiveMetadata(
	liveSnap workspaceSnapshot,
	recordedSnapSHA string,
	recordedSnapFormat string,
	recordedMetaHashes map[string]string,
) bool {
	if len(recordedMetaHashes) > 0 {
		return false
	}
	expected := strings.TrimSpace(recordedSnapSHA)
	if expected == "" {
		return false
	}
	if !sandbox.IsV2WorkspaceFingerprint(expected) {
		return true
	}
	return strings.TrimSpace(recordedSnapFormat) == taskSnapshotFormatV2NativeLegacy &&
		liveSnap.fullSnapshotSHA == expected
}

func checkRecordedWorkspaceFilesDrift(
	sb *sandbox.Sandbox,
	liveV2Hashes, liveMetaHashes, recordedFileHashes, recordedMetaHashes map[string]string,
	snapFormat string,
	skipUnrecordedLiveMeta bool,
) (bool, string) {
	isNative := isNativeV2SnapshotFormat(snapFormat)
	if len(recordedFileHashes) > 0 {
		rawCache := make(map[string]string)
		gitBlobCache := make(map[string]string)
		for _, recPath := range sortedStringMapKeys(recordedFileHashes) {
			recHash := strings.ToLower(strings.TrimSpace(recordedFileHashes[recPath]))
			if recHash == "" {
				return true, fmt.Sprintf("recorded workspace file %s has empty digest since verified snapshot", recPath)
			}
			norm := normalizeRelSlash(recPath)
			if liveHash, inV2 := lookupNormalizedFileHash(liveV2Hashes, norm); inV2 {
				if !hashesEquivalentAcrossRawAndGit(sb, rawCache, gitBlobCache, liveV2Hashes, norm, recHash, liveHash) {
					return true, fmt.Sprintf("recorded workspace file %s drifted since verified snapshot", recPath)
				}
				continue
			}
			if !isNative {
				if liveMetaHash, inMeta := lookupNormalizedFileHash(liveMetaHashes, norm); inMeta {
					if !strings.EqualFold(strings.TrimSpace(liveMetaHash), recHash) {
						return true, fmt.Sprintf("recorded workspace metadata entry %s drifted since verified snapshot", recPath)
					}
					continue
				}
			}
			diskHash, exists, err := hashFileMatchingExpectedDigest(sb, norm, recHash)
			if err != nil || !exists || !strings.EqualFold(diskHash, recHash) {
				return true, fmt.Sprintf("recorded workspace file %s drifted or missing since verified snapshot", recPath)
			}
		}
		for _, livePath := range sortedStringMapKeys(liveV2Hashes) {
			normLive := normalizeRelSlash(livePath)
			if _, inRecorded := lookupNormalizedFileHash(recordedFileHashes, normLive); !inRecorded {
				return true, fmt.Sprintf("workspace file %s added since verified snapshot", livePath)
			}
		}
	} else if len(liveV2Hashes) > 0 {
		for _, livePath := range sortedStringMapKeys(liveV2Hashes) {
			return true, fmt.Sprintf("workspace file %s added since verified snapshot", livePath)
		}
	}

	for _, recMetaPath := range sortedStringMapKeys(recordedMetaHashes) {
		recMetaHash := strings.ToLower(strings.TrimSpace(recordedMetaHashes[recMetaPath]))
		if recMetaHash == "" {
			return true, fmt.Sprintf("recorded workspace metadata entry %s has empty digest since verified snapshot", recMetaPath)
		}
		norm := normalizeRelSlash(recMetaPath)
		liveMetaHash, inMeta := lookupNormalizedFileHash(liveMetaHashes, norm)
		if !inMeta || !strings.EqualFold(strings.TrimSpace(liveMetaHash), recMetaHash) {
			return true, fmt.Sprintf("recorded workspace metadata entry %s drifted or missing since verified snapshot", recMetaPath)
		}
	}
	if !skipUnrecordedLiveMeta {
		for _, liveMetaPath := range sortedStringMapKeys(liveMetaHashes) {
			normLive := normalizeRelSlash(liveMetaPath)
			if _, inRecordedMeta := lookupNormalizedFileHash(recordedMetaHashes, normLive); inRecordedMeta {
				continue
			}
			if !isNative {
				if _, inRecordedLegacy := lookupNormalizedFileHash(recordedFileHashes, normLive); inRecordedLegacy {
					continue
				}
			}
			return true, fmt.Sprintf("workspace metadata entry %s added since verified snapshot", liveMetaPath)
		}
	}
	return false, ""
}

func isEligibleRecordedWorkspacePath(sb *sandbox.Sandbox, rawPath string) (string, bool) {
	norm := normalizeRelSlash(rawPath)
	if norm == "" || norm == "." || isGitInternalRelPath(norm) {
		return "", false
	}
	if sb != nil && sb.IsSensitivePath(norm) {
		return "", false
	}
	return norm, true
}

func isRawSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isPriorFormatV2WorkspaceRecord(
	sb *sandbox.Sandbox,
	affectedFiles []string,
	implSnapSHA string,
	implSnapFormat string,
	implFileHashes map[string]string,
	liveSnap workspaceSnapshot,
	liveTrackedHashes map[string]string,
) bool {
	if isNativeV2SnapshotFormat(implSnapFormat) {
		return false
	}
	if len(affectedFiles) != 0 || !sandbox.IsV2WorkspaceFingerprint(implSnapSHA) || len(implFileHashes) == 0 {
		return false
	}
	if liveSnap.legacySparseFingerprint != "" && strings.TrimSpace(implSnapSHA) == liveSnap.legacySparseFingerprint {
		return true
	}
	for rawPath, recDigest := range implFileHashes {
		norm, ok := isEligibleRecordedWorkspacePath(sb, rawPath)
		if !ok {
			continue
		}
		recLow := strings.ToLower(strings.TrimSpace(recDigest))
		liveHash, inLive := lookupNormalizedFileHash(liveTrackedHashes, norm)
		if !inLive {
			return true
		}
		liveLow := strings.ToLower(strings.TrimSpace(liveHash))
		if strings.HasPrefix(liveLow, "git:") && isRawSHA256Hex(recLow) {
			return true
		}
	}
	return false
}

func isPriorFormatV2TaskRecord(sb *sandbox.Sandbox, t types.ImprovementTask, liveSnap workspaceSnapshot) bool {
	return isPriorFormatV2WorkspaceRecord(sb, t.AffectedFiles, t.ImplementedSnapshotSHA, t.ImplementedSnapshotFormat, t.ImplementedFileHashes, liveSnap, liveSnap.fullFileHashes)
}

func pathHasSkippedAncestorDir(sb *sandbox.Sandbox, relPath string) bool {
	if sb == nil {
		return false
	}
	norm := normalizeRelSlash(relPath)
	if norm == "" || norm == "." {
		return false
	}
	parts := strings.Split(norm, "/")
	if len(parts) <= 1 {
		return false
	}
	ancRel := ""
	for i := 0; i < len(parts)-1; i++ {
		seg := parts[i]
		if seg == "" || seg == "." {
			continue
		}
		if ancRel == "" {
			ancRel = seg
		} else {
			ancRel += "/" + seg
		}
		if sb.ShouldSkipDir(ancRel, seg) {
			return true
		}
	}
	return false
}

func detectWorkspaceWideBaselineDelta(
	sb *sandbox.Sandbox,
	liveSnap workspaceSnapshot,
	baselineSnapSHA string,
	baselineSnapFormat string,
	baselineFileHashes map[string]string,
	baselineMetaHashes map[string]string,
) (string, bool, error) {
	if sb == nil || (len(baselineFileHashes) == 0 && len(baselineMetaHashes) == 0) {
		return "", false, nil
	}
	isNative := isNativeV2SnapshotFormat(baselineSnapFormat)
	skipUnrecordedLiveMeta := allowUnrecordedLiveMetadata(liveSnap, baselineSnapSHA, baselineSnapFormat, baselineMetaHashes)
	rawCache := make(map[string]string)
	gitBlobCache := make(map[string]string)
	changed := make(map[string]string)

	for _, rawPath := range sortedStringMapKeys(baselineFileHashes) {
		norm, ok := isEligibleRecordedWorkspacePath(sb, rawPath)
		if !ok {
			continue
		}
		baseHash := strings.ToLower(strings.TrimSpace(baselineFileHashes[rawPath]))
		if liveHash, inV2 := lookupNormalizedFileHash(liveSnap.fullFileHashes, norm); inV2 {
			if baseHash == "" || !hashesEquivalentAcrossRawAndGit(sb, rawCache, gitBlobCache, liveSnap.fullFileHashes, norm, baseHash, liveHash) {
				changed[norm] = strings.ToLower(strings.TrimSpace(liveHash))
			}
			continue
		}
		if !isNative {
			if liveMetaHash, inMeta := lookupNormalizedFileHash(liveSnap.metadataHashes, norm); inMeta {
				if baseHash == "" || !strings.EqualFold(strings.TrimSpace(liveMetaHash), baseHash) {
					changed[norm] = strings.ToLower(strings.TrimSpace(liveMetaHash))
				}
				continue
			}
		}
		diskHash, exists, err := hashFileMatchingExpectedDigest(sb, norm, baseHash)
		if err != nil {
			return "", false, err
		}
		if !exists {
			changed[norm] = "<deleted>"
			continue
		}
		if baseHash == "" || !strings.EqualFold(diskHash, baseHash) {
			changed[norm] = strings.ToLower(strings.TrimSpace(diskHash))
		}
	}

	for _, livePath := range sortedStringMapKeys(liveSnap.fullFileHashes) {
		normLive, ok := isEligibleRecordedWorkspacePath(sb, livePath)
		if !ok {
			continue
		}
		if _, inBase := lookupNormalizedFileHash(baselineFileHashes, normLive); !inBase {
			changed[normLive] = strings.ToLower(strings.TrimSpace(liveSnap.fullFileHashes[livePath]))
		}
	}

	for _, rawMetaPath := range sortedStringMapKeys(baselineMetaHashes) {
		norm, ok := isEligibleRecordedWorkspacePath(sb, rawMetaPath)
		if !ok {
			continue
		}
		baseMeta := strings.ToLower(strings.TrimSpace(baselineMetaHashes[rawMetaPath]))
		if liveMeta, inMeta := lookupNormalizedFileHash(liveSnap.metadataHashes, norm); inMeta {
			if baseMeta == "" || !strings.EqualFold(strings.TrimSpace(liveMeta), baseMeta) {
				changed[norm] = strings.ToLower(strings.TrimSpace(liveMeta))
			}
			continue
		}
		changed[norm] = "<deleted>"
	}

	if !skipUnrecordedLiveMeta {
		for _, liveMetaPath := range sortedStringMapKeys(liveSnap.metadataHashes) {
			normLive, ok := isEligibleRecordedWorkspacePath(sb, liveMetaPath)
			if !ok {
				continue
			}
			if _, inBaseMeta := lookupNormalizedFileHash(baselineMetaHashes, normLive); inBaseMeta {
				continue
			}
			if !isNative {
				if _, inBaseLegacy := lookupNormalizedFileHash(baselineFileHashes, normLive); inBaseLegacy {
					continue
				}
			}
			changed[normLive] = strings.ToLower(strings.TrimSpace(liveSnap.metadataHashes[liveMetaPath]))
		}
	}

	if len(changed) == 0 {
		return "", false, nil
	}

	comp := sha256.New()
	_, _ = comp.Write([]byte("baseline:" + liveSnap.fullSnapshotSHA + "\n"))
	for _, p := range sortedStringMapKeys(changed) {
		_, _ = comp.Write([]byte("delta:" + p + ":" + changed[p] + "\n"))
	}
	return sandbox.WorkspaceFingerprintV2Prefix + hex.EncodeToString(comp.Sum(nil)), true, nil
}

func recordedWorkspaceMatchesSnapshot(
	sb *sandbox.Sandbox,
	affectedFiles []string,
	recordedSnapSHA string,
	recordedSnapFormat string,
	recordedFileHashes map[string]string,
	recordedMetaHashes map[string]string,
	liveSnap workspaceSnapshot,
	liveImplSHA string,
	liveTrackedHashes map[string]string,
	liveTrackedMeta map[string]string,
) (map[string]string, bool) {
	recordedSnapSHA = strings.TrimSpace(recordedSnapSHA)
	isV2 := sandbox.IsV2WorkspaceFingerprint(recordedSnapSHA)
	isNative := isNativeV2SnapshotFormat(recordedSnapFormat)
	skipUnrecordedLiveMeta := allowUnrecordedLiveMetadata(liveSnap, recordedSnapSHA, recordedSnapFormat, recordedMetaHashes)
	implFileCheckRequired := isV2 || len(recordedFileHashes) > 0 || len(recordedMetaHashes) > 0
	if !implFileCheckRequired {
		return nil, liveImplSHA == recordedSnapSHA
	}
	if len(recordedFileHashes) == 0 && len(recordedMetaHashes) == 0 {
		return nil, liveImplSHA == recordedSnapSHA && len(liveTrackedHashes) == 0 && (len(liveTrackedMeta) == 0 || skipUnrecordedLiveMeta)
	}
	priorFormatV2 := isPriorFormatV2WorkspaceRecord(sb, affectedFiles, recordedSnapSHA, recordedSnapFormat, recordedFileHashes, liveSnap, liveTrackedHashes)
	if len(affectedFiles) > 0 || !isV2 {
		if liveImplSHA != recordedSnapSHA {
			return nil, false
		}
	} else if !priorFormatV2 {
		if !snapshotFingerprintMatchesForFormat(liveSnap, recordedSnapSHA, recordedSnapFormat) {
			return nil, false
		}
	}

	rawCache := make(map[string]string)
	gitBlobCache := make(map[string]string)
	extraDiskHashes := make(map[string]string)

	for _, recPath := range sortedStringMapKeys(recordedFileHashes) {
		recHash := strings.ToLower(strings.TrimSpace(recordedFileHashes[recPath]))
		if recHash == "" {
			return nil, false
		}
		norm := normalizeRelSlash(recPath)
		if liveHash, inLive := lookupNormalizedFileHash(liveTrackedHashes, norm); inLive {
			if !hashesEquivalentAcrossRawAndGit(sb, rawCache, gitBlobCache, liveTrackedHashes, norm, recHash, liveHash) {
				return nil, false
			}
			continue
		}
		if len(affectedFiles) > 0 {
			return nil, false
		}
		if !isNative {
			if liveMetaHash, inMeta := lookupNormalizedFileHash(liveTrackedMeta, norm); inMeta {
				if !strings.EqualFold(strings.TrimSpace(liveMetaHash), recHash) {
					return nil, false
				}
				continue
			}
		}
		diskHash, exists, err := hashFileMatchingExpectedDigest(sb, norm, recHash)
		if err != nil || !exists || !strings.EqualFold(diskHash, recHash) {
			return nil, false
		}
		extraDiskHashes[norm] = diskHash
	}

	for _, livePath := range sortedStringMapKeys(liveTrackedHashes) {
		normLive := normalizeRelSlash(livePath)
		if _, inRecorded := lookupNormalizedFileHash(recordedFileHashes, normLive); !inRecorded {
			return nil, false
		}
	}

	for _, recMetaPath := range sortedStringMapKeys(recordedMetaHashes) {
		recMetaHash := strings.ToLower(strings.TrimSpace(recordedMetaHashes[recMetaPath]))
		if recMetaHash == "" {
			return nil, false
		}
		norm := normalizeRelSlash(recMetaPath)
		liveMetaHash, inMeta := lookupNormalizedFileHash(liveTrackedMeta, norm)
		if !inMeta || !strings.EqualFold(strings.TrimSpace(liveMetaHash), recMetaHash) {
			return nil, false
		}
	}
	if !skipUnrecordedLiveMeta {
		for _, liveMetaPath := range sortedStringMapKeys(liveTrackedMeta) {
			normLive := normalizeRelSlash(liveMetaPath)
			if _, inRecordedMeta := lookupNormalizedFileHash(recordedMetaHashes, normLive); inRecordedMeta {
				continue
			}
			if !isNative {
				if _, inRecordedLegacy := lookupNormalizedFileHash(recordedFileHashes, normLive); inRecordedLegacy {
					continue
				}
			}
			return nil, false
		}
	}
	return extraDiskHashes, true
}

func sortedStringMapKeys(m map[string]string) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func resolveLiveRawSHA256(sb *sandbox.Sandbox, cache, fileHashes map[string]string, relPath string) (string, bool) {
	norm := normalizeRelSlash(relPath)
	if norm == "" || norm == "." {
		return "", false
	}
	h, ok := lookupNormalizedFileHash(fileHashes, norm)
	if !ok {
		return "", false
	}
	trimmed := strings.ToLower(strings.TrimSpace(h))
	if !strings.HasPrefix(trimmed, "git:") {
		return trimmed, true
	}
	if cached, hit := cache[norm]; hit {
		return cached, true
	}
	if sb == nil {
		return trimmed, true
	}
	rawHex, err := sb.HashWorkspaceFile(norm)
	if err == nil && strings.TrimSpace(rawHex) != "" {
		low := strings.ToLower(strings.TrimSpace(rawHex))
		cache[norm] = low
		return low, true
	}
	return trimmed, true
}

func hashesEquivalentAcrossRawAndGit(sb *sandbox.Sandbox, rawCache, gitBlobCache, liveHashes map[string]string, relPath, baseHash, liveHash string) bool {
	a := strings.ToLower(strings.TrimSpace(baseHash))
	b := strings.ToLower(strings.TrimSpace(liveHash))
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	aGit := strings.HasPrefix(a, "git:")
	bGit := strings.HasPrefix(b, "git:")
	if aGit == bGit {
		return false
	}
	norm := normalizeRelSlash(relPath)
	if !aGit && bGit {
		liveRaw, ok := resolveLiveRawSHA256(sb, rawCache, liveHashes, norm)
		return ok && liveRaw == a
	}
	// Baseline was git:<oid> while live is raw SHA-256 (dirty): verify git blob digest of live bytes.
	if cached, hit := gitBlobCache[norm+"|"+a]; hit {
		return cached == a
	}
	diskGit, exists, err := hashFileMatchingExpectedDigest(sb, norm, a)
	if err != nil || !exists {
		return false
	}
	gitBlobCache[norm+"|"+a] = diskGit
	return diskGit == a
}

func computeEffectiveTaskSnapshotSHA(affectedFiles []string, fullSnapshotSHA string, fullFileHashes map[string]string) string {
	if len(affectedFiles) == 0 {
		return fullSnapshotSHA
	}
	sorted := slices.Clone(affectedFiles)
	sort.Strings(sorted)
	comp := sha256.New()
	for _, f := range sorted {
		h, ok := fullFileHashes[f]
		if !ok || strings.TrimSpace(h) == "" {
			h = "<missing>"
		}
		_, _ = comp.Write([]byte(f))
		_, _ = comp.Write([]byte(":"))
		_, _ = comp.Write([]byte(h))
		_, _ = comp.Write([]byte("\n"))
	}
	return sandbox.WorkspaceFingerprintV2Prefix + hex.EncodeToString(comp.Sum(nil))
}

func extractTrackedFileHashes(affectedFiles []string, fullFileHashes map[string]string) map[string]string {
	if len(affectedFiles) == 0 {
		return types.CloneStringMap(fullFileHashes)
	}
	out := make(map[string]string, len(affectedFiles))
	for _, f := range affectedFiles {
		if h, ok := fullFileHashes[f]; ok && strings.TrimSpace(h) != "" {
			out[f] = h
		}
	}
	return out
}

func extractTrackedMetadataHashes(affectedFiles []string, metaHashes map[string]string) map[string]string {
	if len(affectedFiles) > 0 || len(metaHashes) == 0 {
		return nil
	}
	return types.CloneStringMap(metaHashes)
}

func normalizeTaskAffectedFiles(raw []string, normWS string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		if normWS != "" {
			if _, rel, _, err := pathutil.ResolveWorkspacePath(trimmed, normWS, true); err == nil {
				rel = strings.TrimPrefix(filepath.ToSlash(rel), "./")
				if rel != "" && rel != "." && !seen[rel] {
					seen[rel] = true
					out = append(out, rel)
				}
				continue
			}
		}
		slashed := strings.ReplaceAll(trimmed, "\\", "/")
		if strings.HasPrefix(slashed, "/") || (len(slashed) >= 2 && slashed[1] == ':') {
			return nil, fmt.Errorf("affected_files path %q must be workspace-relative", entry)
		}
		cleaned := strings.TrimPrefix(path.Clean(slashed), "./")
		if cleaned == "" || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
			return nil, fmt.Errorf("affected_files path %q escapes workspace", entry)
		}
		if !seen[cleaned] {
			seen[cleaned] = true
			out = append(out, cleaned)
		}
	}
	return out, nil
}

func normalizeCommandIDList(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, item := range raw {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" || seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	return out
}

func mergeCommandIDs(primary, extra []string) []string {
	merged := append([]string{}, primary...)
	merged = append(merged, extra...)
	return normalizeCommandIDList(merged)
}

func findDecisionByID(decisions []types.DecisionRecord, decisionID string) *types.DecisionRecord {
	targetID := strings.TrimSpace(decisionID)
	if targetID == "" {
		return nil
	}
	for i := range decisions {
		if decisions[i].ID == targetID {
			return &decisions[i]
		}
	}
	return nil
}

func decisionAuthorForTask(decisions []types.DecisionRecord, decisionID string) string {
	if strings.TrimSpace(decisionID) == "" {
		return ""
	}
	for _, dec := range decisions {
		if dec.ID == decisionID {
			a := strings.TrimSpace(dec.Author)
			switch strings.ToLower(a) {
			case "", "primary", "caller", "human", "user", "system":
				return ""
			default:
				return a
			}
		}
	}
	return ""
}

func verifyIndependentReReviewProof(
	ctx context.Context,
	origSess *persistence.Session,
	rrSess *persistence.Session,
	requestedRound int,
	normWS string,
	sb *sandbox.Sandbox,
	task types.ImprovementTask,
	origEnrichments map[string]types.FindingEnrichment,
	liveSnap workspaceSnapshot,
	primaryAuthorModel string,
	now time.Time,
) (types.EvidenceReference, types.TaskVerificationProof, error) {
	if rrSess == nil {
		return types.EvidenceReference{}, types.TaskVerificationProof{}, errors.New("re-review session is nil")
	}

	rrWS := session.ResolveSessionWorkspace(rrSess)
	if rrWS == "" {
		return types.EvidenceReference{}, types.TaskVerificationProof{}, fmt.Errorf("re-review audit %s has empty workspace", rrSess.AuditID)
	}
	normRRWS, err := config.NormalizeWorkspacePath(rrWS)
	if err != nil {
		return types.EvidenceReference{}, types.TaskVerificationProof{}, fmt.Errorf("normalize re-review workspace: %w", err)
	}
	if normRRWS != normWS {
		return types.EvidenceReference{}, types.TaskVerificationProof{}, fmt.Errorf("re-review audit %s workspace %q does not match task workspace %q", rrSess.AuditID, normRRWS, normWS)
	}
	if rrSess.Status != types.JobCompleted {
		return types.EvidenceReference{}, types.TaskVerificationProof{}, fmt.Errorf("re-review audit %s is not completed (status=%s)", rrSess.AuditID, rrSess.Status)
	}
	if rrSess.LastRoundTriageOnly {
		return types.EvidenceReference{}, types.TaskVerificationProof{}, fmt.Errorf("re-review audit %s latest round was triage_only and cannot verify closure", rrSess.AuditID)
	}
	if rrSess.LatestVerdict != types.VerdictPass {
		return types.EvidenceReference{}, types.TaskVerificationProof{}, fmt.Errorf("re-review audit %s latest verdict is %q (expected PASS)", rrSess.AuditID, rrSess.LatestVerdict)
	}

	latestRoundNum := 0
	for i := range rrSess.History {
		if rrSess.History[i].RoundNumber > latestRoundNum {
			latestRoundNum = rrSess.History[i].RoundNumber
		}
	}

	rrRound := requestedRound
	if rrRound <= 0 {
		if len(rrSess.History) > 0 {
			rrRound = latestRoundNum
		} else {
			rrRound = rrSess.TotalRounds
		}
	}
	if rrRound <= 0 {
		return types.EvidenceReference{}, types.TaskVerificationProof{}, fmt.Errorf("re-review audit %s has no completed rounds", rrSess.AuditID)
	}

	var roundEntry *persistence.RoundHistoryEntry
	for i := range rrSess.History {
		if rrSess.History[i].RoundNumber == rrRound {
			roundEntry = &rrSess.History[i]
			break
		}
	}
	if len(rrSess.History) > 0 {
		if roundEntry == nil {
			return types.EvidenceReference{}, types.TaskVerificationProof{}, fmt.Errorf("re-review audit %s has no round %d in history", rrSess.AuditID, rrRound)
		}
		if roundEntry.TriageOnly {
			return types.EvidenceReference{}, types.TaskVerificationProof{}, fmt.Errorf("re-review round %d in audit %s was triage_only and cannot verify closure", rrRound, rrSess.AuditID)
		}
		if roundEntry.Verdict != types.VerdictPass {
			return types.EvidenceReference{}, types.TaskVerificationProof{}, fmt.Errorf("re-review audit %s round %d verdict is %q (expected PASS)", rrSess.AuditID, rrRound, roundEntry.Verdict)
		}
		if roundEntry.RoundNumber != latestRoundNum || rrSess.TotalRounds > roundEntry.RoundNumber {
			return types.EvidenceReference{}, types.TaskVerificationProof{}, fmt.Errorf("re-review audit %s round %d was displaced by a later round (latest_history=%d total_rounds=%d), invalidating current reviewer evidence and snapshot binding", rrSess.AuditID, roundEntry.RoundNumber, latestRoundNum, rrSess.TotalRounds)
		}
	} else if rrSess.TotalRounds > rrRound {
		return types.EvidenceReference{}, types.TaskVerificationProof{}, fmt.Errorf("re-review audit %s round %d was displaced by a later round (total_rounds=%d), invalidating current reviewer evidence and snapshot binding", rrSess.AuditID, rrRound, rrSess.TotalRounds)
	}

	roundVerdict := rrSess.LatestVerdict
	if roundEntry != nil {
		roundVerdict = roundEntry.Verdict
	}

	// Collect participating reviewers for independence & evaluated-hash verification.
	var contributingAliases []string
	if roundEntry != nil && roundEntry.Report != nil && len(roundEntry.Report.PerModelResults) > 0 {
		for _, alias := range rrSess.ReviewerOrder {
			if roundEntry.Report.PerModelResults[alias] != nil {
				contributingAliases = append(contributingAliases, alias)
			}
		}
		for alias, mr := range roundEntry.Report.PerModelResults {
			if mr != nil && !slices.Contains(contributingAliases, alias) {
				contributingAliases = append(contributingAliases, alias)
			}
		}
	} else {
		contributingAliases = append(contributingAliases, rrSess.ReviewerOrder...)
		for alias := range rrSess.Reviewers {
			if !slices.Contains(contributingAliases, alias) {
				contributingAliases = append(contributingAliases, alias)
			}
		}
	}

	hostFamilyA := strings.TrimSpace(rrSess.HostFamily)
	if hostFamilyA == "" {
		hostFamilyA = strings.TrimSpace(rrSess.Request.CallerFamily)
	}
	hostFamilyB := ""
	if origSess != nil {
		hostFamilyB = strings.TrimSpace(origSess.HostFamily)
		if hostFamilyB == "" {
			hostFamilyB = strings.TrimSpace(origSess.Request.CallerFamily)
		}
	}

	evaluatedSHA256 := map[string]string{}
	evaluatedMetaHashes := map[string]string{}
	evaluatedDeletions := map[string]bool{}
	inspectedGitDiffPaths := map[string]bool{}
	var effectiveModels []string
	for _, alias := range contributingAliases {
		rs := rrSess.Reviewers[alias]
		var revFam, revProv, revModel string
		if rs != nil {
			revFam = strings.TrimSpace(rs.Model.Family)
			revProv = strings.TrimSpace(rs.Model.Provider)
			revModel = strings.TrimSpace(rs.Model.Model)
			for rel, h := range rs.EvaluatedCitedHashes {
				lowH := strings.ToLower(strings.TrimSpace(h))
				if lowH == "" {
					continue
				}
				normRel := normalizeRelSlash(rel)
				if lowH == "<missing>" {
					evaluatedDeletions[normRel] = true
					continue
				}
				if isMetadataDigest(lowH) {
					if prev, conflict := evaluatedMetaHashes[normRel]; conflict && !metadataDigestsMatch(prev, lowH) {
						return types.EvidenceReference{}, types.TaskVerificationProof{}, fmt.Errorf("%w: re-review recorded conflicting metadata digests for %q", collab.ErrSnapshotMaterializationMismatch, normRel)
					}
					evaluatedMetaHashes[normRel] = lowH
					continue
				}
				evaluatedSHA256[rel] = lowH
			}
			for rel, h := range rs.EvaluatedArtifactHashes {
				if strings.TrimSpace(h) != "" {
					evaluatedSHA256[rel] = strings.ToLower(strings.TrimSpace(h))
				}
			}
			for _, vc := range rs.VerifiedStage1Citations {
				if strings.TrimSpace(vc.Path) != "" && strings.TrimSpace(vc.ContentSHA256) != "" {
					evaluatedSHA256[vc.Path] = strings.ToLower(strings.TrimSpace(vc.ContentSHA256))
				}
			}
			for _, tc := range rs.ToolCalls {
				if strings.EqualFold(strings.TrimSpace(tc.Tool), "git_diff") && strings.TrimSpace(tc.Error) == "" {
					for _, p := range tc.PathsInspected {
						if norm := normalizeRelSlash(p); norm != "" && norm != "." {
							inspectedGitDiffPaths[norm] = true
						}
					}
				}
			}
		}
		if revModel == "" {
			revModel = strings.TrimSpace(alias)
		}
		if !collab.DistinctEffectiveModel(hostFamilyA, primaryAuthorModel, revFam, revProv, revModel) {
			return types.EvidenceReference{}, types.TaskVerificationProof{}, fmt.Errorf("%w: reviewer %q model %q (family=%q provider=%q) conflicts with host family %q / primary %q",
				collab.ErrNotIndependentReviewer, alias, revModel, revFam, revProv, hostFamilyA, primaryAuthorModel)
		}
		if hostFamilyB != "" && hostFamilyB != hostFamilyA &&
			!collab.DistinctEffectiveModel(hostFamilyB, primaryAuthorModel, revFam, revProv, revModel) {
			return types.EvidenceReference{}, types.TaskVerificationProof{}, fmt.Errorf("%w: reviewer %q model %q conflicts with audit host family %q",
				collab.ErrNotIndependentReviewer, alias, revModel, hostFamilyB)
		}
		effectiveModels = append(effectiveModels, revModel)
	}
	if len(effectiveModels) == 0 {
		return types.EvidenceReference{}, types.TaskVerificationProof{}, fmt.Errorf("%w: re-review audit %s has zero participating reviewers", collab.ErrNotIndependentReviewer, rrSess.AuditID)
	}

	// F-005: Verify re-review audit explicitly evaluates and accepts this task's scope and criteria.
	if err := verifyReReviewTaskScopeBinding(rrSess, roundEntry, rrRound, contributingAliases, task, origEnrichments); err != nil {
		return types.EvidenceReference{}, types.TaskVerificationProof{}, err
	}

	// Verify snapshot binding of rrSess against current live snapshot S_verify (F-005: full affected/changed coverage).
	if err := verifyReReviewSnapshotBinding(ctx, sb, rrSess, task, liveSnap, reReviewInspectedEvidence{
		evaluatedSHA256:       evaluatedSHA256,
		evaluatedMetaHashes:   evaluatedMetaHashes,
		evaluatedDeletions:    evaluatedDeletions,
		inspectedGitDiffPaths: inspectedGitDiffPaths,
	}); err != nil {
		return types.EvidenceReference{}, types.TaskVerificationProof{}, err
	}

	primaryRevModel := strings.Join(effectiveModels, ",")
	ev := types.EvidenceReference{
		ID:             collab.NewEvidenceID(),
		Kind:           types.EvidenceReviewRound,
		FindingIDs:     slices.Clone(task.FindingIDs),
		SnapshotSHA:    liveSnap.effectiveSHA,
		Summary:        fmt.Sprintf("independent re-review audit=%s round=%d verdict=PASS model=%s", rrSess.AuditID, rrRound, primaryRevModel),
		ServerObserved: true,
		CreatedBy:      "internal-verifier",
		CreatedAt:      now,
	}
	proof := types.TaskVerificationProof{
		Kind:                   "independent_rereview",
		SnapshotSHA:            liveSnap.effectiveSHA,
		TaskRevision:           task.Revision,
		EvidenceRefID:          ev.ID,
		ReReviewAuditID:        rrSess.AuditID,
		ReReviewRound:          rrRound,
		ReReviewVerdict:        roundVerdict,
		ReReviewEffectiveModel: primaryRevModel,
		ServerObserved:         true,
		Summary:                ev.Summary,
		RecordedAt:             now,
	}
	return ev, proof, nil
}

func collectPassingRoundResults(
	rrSess *persistence.Session,
	roundEntry *persistence.RoundHistoryEntry,
	contributingAliases []string,
) []*types.RoundResult {
	var out []*types.RoundResult
	addUnique := func(r *types.RoundResult) {
		if r == nil {
			return
		}
		for _, existing := range out {
			if existing == r {
				return
			}
		}
		out = append(out, r)
	}
	if roundEntry != nil {
		if roundEntry.Report != nil && len(roundEntry.Report.PerModelResults) > 0 {
			for _, alias := range contributingAliases {
				addUnique(roundEntry.Report.PerModelResults[alias])
			}
		}
		if len(out) == 0 && roundEntry.SingleResult != nil {
			addUnique(roundEntry.SingleResult)
		}
		return out
	}
	if rrSess == nil {
		return nil
	}
	if rrSess.LatestReport != nil && len(rrSess.LatestReport.PerModelResults) > 0 {
		for _, alias := range contributingAliases {
			addUnique(rrSess.LatestReport.PerModelResults[alias])
		}
	}
	if len(out) == 0 && rrSess.LatestSingle != nil {
		addUnique(rrSess.LatestSingle)
	}
	if len(out) == 0 {
		for _, alias := range contributingAliases {
			if rs := rrSess.Reviewers[alias]; rs != nil && rs.LatestResult != nil {
				addUnique(rs.LatestResult)
			}
		}
	}
	return out
}

func verifyReReviewTaskScopeBinding(
	rrSess *persistence.Session,
	roundEntry *persistence.RoundHistoryEntry,
	rrRound int,
	contributingAliases []string,
	task types.ImprovementTask,
	origEnrichments map[string]types.FindingEnrichment,
) error {
	roundResults := collectPassingRoundResults(rrSess, roundEntry, contributingAliases)
	if len(roundResults) == 0 {
		return fmt.Errorf("re-review audit %s round %d has no reviewer round results to verify task %s scope and acceptance", rrSess.AuditID, rrRound, task.ID)
	}

	var roundScopeBuf strings.Builder
	for _, res := range roundResults {
		if res.Verdict != types.VerdictPass {
			return fmt.Errorf("re-review audit %s round %d contains non-PASS reviewer result (verdict=%q) for task %s", rrSess.AuditID, rrRound, res.Verdict, task.ID)
		}
		if s := strings.TrimSpace(res.Summary); s != "" {
			roundScopeBuf.WriteString(s)
			roundScopeBuf.WriteByte('\n')
		}
		for _, chk := range res.Stage1PlanChecks {
			if r := strings.TrimSpace(chk.Requirement); r != "" {
				roundScopeBuf.WriteString(r)
				roundScopeBuf.WriteByte('\n')
			}
			if e := strings.TrimSpace(chk.Evidence); e != "" {
				roundScopeBuf.WriteString(e)
				roundScopeBuf.WriteByte('\n')
			}
		}
	}

	// F-005: Require every qualifying passing Stage1PlanChecks entry to explicitly name
	// the stable task ID or an unambiguous linked finding ID AND record the task's evaluated criterion.
	combinedScope := rrSess.Request.Objective + "\n" + rrSess.Request.PlanText + "\n" + roundScopeBuf.String()
	hasAuditOrTaskContext := (strings.TrimSpace(task.ID) != "" && containsExactIdentifier(combinedScope, task.ID)) ||
		(strings.TrimSpace(task.AuditID) != "" && containsExactIdentifier(combinedScope, task.AuditID))

	taskFindingSet := make(map[string]bool, len(task.FindingIDs))
	for _, fid := range task.FindingIDs {
		if cleanFID := strings.TrimSpace(fid); cleanFID != "" {
			taskFindingSet[cleanFID] = true
		}
	}

	criterionTokens := extractTaskCriterionTokens(task, origEnrichments)
	acceptedCount := 0
	var nonPassingChecks []string
	for _, res := range roundResults {
		for _, chk := range res.Stage1PlanChecks {
			checkText := chk.Requirement + " " + chk.Evidence
			hasDirectAnchor := stage1CheckHasStableAnchor(checkText, task, origEnrichments, taskFindingSet, hasAuditOrTaskContext)
			status := strings.ToUpper(strings.TrimSpace(chk.Status))
			switch status {
			case "IMPLEMENTED", "ACCEPTED", "VERIFIED":
				if strings.TrimSpace(chk.Requirement) != "" &&
					hasDirectAnchor &&
					stage1CheckMatchesCriterion(checkText, chk.Requirement, task, origEnrichments, criterionTokens) {
					acceptedCount++
				}
			default:
				matchesCriterion := len(criterionTokens) > 0 && stage1CheckMatchesCriterionTokensWithThreshold(checkText, criterionTokens, nonPassingCriterionMatchThreshold(len(criterionTokens)))
				if hasDirectAnchor || matchesCriterion {
					nonPassingChecks = append(nonPassingChecks, fmt.Sprintf("%q (status=%s)", strings.TrimSpace(chk.Requirement), status))
				}
			}
		}
	}
	if len(nonPassingChecks) > 0 {
		return fmt.Errorf("re-review audit %s round %d recorded non-passing stage1_plan_checks for task %s: %s",
			rrSess.AuditID, rrRound, task.ID, strings.Join(nonPassingChecks, "; "))
	}
	if acceptedCount == 0 {
		return fmt.Errorf("re-review audit %s round %d recorded no passing (IMPLEMENTED/ACCEPTED/VERIFIED) stage1_plan_checks explicitly naming task %s (or an unambiguous linked finding) and evaluating its acceptance criterion",
			rrSess.AuditID, rrRound, task.ID)
	}
	return nil
}

func stage1CheckHasStableAnchor(
	checkText string,
	task types.ImprovementTask,
	origEnrichments map[string]types.FindingEnrichment,
	taskFindingSet map[string]bool,
	hasAuditOrTaskContext bool,
) bool {
	if strings.TrimSpace(task.ID) != "" && containsExactIdentifier(checkText, task.ID) {
		return true
	}
	for _, fid := range task.FindingIDs {
		cleanFID := strings.TrimSpace(fid)
		if cleanFID == "" {
			continue
		}
		if strings.HasPrefix(cleanFID, "fnd:") && containsExactIdentifier(checkText, cleanFID) {
			return true
		}
		if hasAuditOrTaskContext {
			rawID := resolveTaskFindingRawID(cleanFID, origEnrichments)
			if len(rawID) >= 3 &&
				isUnambiguousRawFindingID(rawID, taskFindingSet, origEnrichments) &&
				containsExactIdentifier(checkText, rawID) {
				return true
			}
		}
	}
	return false
}

func isUnambiguousRawFindingID(
	rawID string,
	taskFindingSet map[string]bool,
	origEnrichments map[string]types.FindingEnrichment,
) bool {
	needle := strings.ToLower(strings.TrimSpace(rawID))
	if len(needle) < 3 {
		return false
	}
	if len(origEnrichments) == 0 {
		return true
	}
	matchedAny := false
	for cid, enr := range origEnrichments {
		r := strings.ToLower(strings.TrimSpace(enr.Lineage.RawID))
		if r == "" {
			r = strings.ToLower(resolveTaskFindingRawID(cid, nil))
		}
		if r != needle {
			continue
		}
		matchedAny = true
		cleanCID := strings.TrimSpace(cid)
		if !taskFindingSet[cleanCID] && !taskFindingSet[strings.TrimSpace(enr.Lineage.RawID)] {
			return false
		}
	}
	return matchedAny
}

func stage1CheckMatchesCriterion(
	checkText string,
	requirement string,
	task types.ImprovementTask,
	origEnrichments map[string]types.FindingEnrichment,
	criterionTokens []string,
) bool {
	if len(criterionTokens) == 0 {
		return stage1CheckHasNonAnchorDescription(requirement, task, origEnrichments)
	}
	return stage1CheckMatchesCriterionTokens(checkText, criterionTokens)
}

func stage1CheckMatchesCriterionTokens(checkText string, criterionTokens []string) bool {
	return stage1CheckMatchesCriterionTokensWithThreshold(checkText, criterionTokens, criterionMatchThreshold(len(criterionTokens)))
}

func stage1CheckMatchesCriterionTokensWithThreshold(checkText string, criterionTokens []string, threshold int) bool {
	if len(criterionTokens) == 0 || threshold <= 0 {
		return false
	}
	checkTokens := extractTokenSet(checkText)
	matched := 0
	for _, tok := range criterionTokens {
		if tokenMatchesSet(tok, checkTokens) {
			matched++
		}
	}
	return matched >= threshold
}

func nonPassingCriterionMatchThreshold(n int) int {
	if n <= 0 {
		return 0
	}
	if n == 1 {
		return 1
	}
	return 2
}

func criterionMatchThreshold(n int) int {
	switch {
	case n <= 0:
		return 0
	case n <= 3:
		return n
	default:
		need := (n + 1) / 2
		if need < 3 {
			need = 3
		}
		if need > 4 {
			need = 4
		}
		return need
	}
}

func stage1CheckHasNonAnchorDescription(
	requirement string,
	task types.ImprovementTask,
	origEnrichments map[string]types.FindingEnrichment,
) bool {
	trimmed := strings.TrimSpace(requirement)
	if trimmed == "" {
		return false
	}
	anchorTokens := extractTokenSet(task.ID)
	for _, fid := range task.FindingIDs {
		for tok := range extractTokenSet(fid) {
			anchorTokens[tok] = true
		}
		if rawID := resolveTaskFindingRawID(fid, origEnrichments); rawID != "" {
			for tok := range extractTokenSet(rawID) {
				anchorTokens[tok] = true
			}
		}
	}
	for tok := range extractTokenSet(trimmed) {
		if !anchorTokens[tok] {
			return true
		}
	}
	return false
}

func resolveTaskFindingRawID(fid string, enrichments map[string]types.FindingEnrichment) string {
	trimmed := strings.TrimSpace(fid)
	if trimmed == "" {
		return ""
	}
	if enr, ok := enrichments[trimmed]; ok {
		if raw := strings.TrimSpace(enr.Lineage.RawID); raw != "" {
			return raw
		}
	}
	if !strings.HasPrefix(trimmed, "fnd:") {
		return trimmed
	}
	body := trimmed
	if hashIdx := strings.LastIndex(body, "#"); hashIdx > 0 {
		body = body[:hashIdx]
	}
	if colonIdx := strings.LastIndex(body, ":"); colonIdx >= 0 && colonIdx+1 < len(body) {
		return strings.TrimSpace(body[colonIdx+1:])
	}
	return ""
}

func isASCIIIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}

func containsExactIdentifier(haystack, needle string) bool {
	ln := strings.ToLower(strings.TrimSpace(needle))
	if ln == "" {
		return false
	}
	isRawNeedle := !strings.Contains(ln, ":") && !strings.Contains(ln, "#")
	lh := strings.ToLower(haystack)
	offset := 0
	for offset <= len(lh)-len(ln) {
		idx := strings.Index(lh[offset:], ln)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(ln)
		leftOK := start == 0 || !isASCIIIdentByte(lh[start-1])
		rightOK := end == len(lh) || !isASCIIIdentByte(lh[end])
		// Do not match a raw finding ID embedded inside a canonical fnd:...:<raw>#<seq> identifier.
		embeddedInCanonical := isRawNeedle && start > 0 && lh[start-1] == ':' && end < len(lh) && lh[end] == '#'
		if leftOK && rightOK && !embeddedInCanonical {
			return true
		}
		offset = start + 1
	}
	return false
}

var taskScopeStopwords = map[string]bool{
	"the": true, "and": true, "for": true, "with": true, "from": true,
	"that": true, "this": true, "into": true, "onto": true, "over": true,
	"under": true, "when": true, "where": true, "what": true, "which": true,
	"while": true, "must": true, "should": true, "shall": true, "will": true,
	"can": true, "may": true, "not": true, "are": true, "was": true,
	"were": true, "been": true, "being": true, "have": true, "has": true,
	"had": true, "all": true, "any": true, "per": true, "via": true,
	"fix": true, "fixed": true, "bug": true, "issue": true, "issues": true,
	"check": true, "checks": true, "verify": true, "verified": true,
	"test": true, "tests": true, "update": true, "updated": true,
	"add": true, "added": true, "change": true, "changes": true,
	"code": true, "file": true, "files": true, "task": true, "review": true,
	"pass": true, "passed": true, "clean": true, "cleanly": true,
	"implement": true, "implemented": true, "implementation": true,
	"missing": true, "ensure": true,
	"require": true, "required": true, "requiring": true,
	"handle": true, "make": true,
	"use": true, "using": true, "new": true, "old": true, "app": true, "run": true,
}

func extractTokenSet(text string) map[string]bool {
	out := map[string]bool{}
	fields := strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_'
	})
	for _, f := range fields {
		if len(f) < 3 && !strings.ContainsAny(f, "0123456789_") {
			continue
		}
		out[f] = true
	}
	return out
}

func tokenMatchesSet(tok string, set map[string]bool) bool {
	if set[tok] {
		return true
	}
	if len(tok) >= 4 {
		if set[tok+"s"] || set[tok+"es"] || set[tok+"d"] || set[tok+"ed"] || set[tok+"ing"] {
			return true
		}
		if strings.HasSuffix(tok, "e") && (set[tok[:len(tok)-1]+"ing"] || set[tok[:len(tok)-1]+"ed"]) {
			return true
		}
		if strings.HasSuffix(tok, "ed") && len(tok) >= 5 && (set[tok[:len(tok)-2]] || set[tok[:len(tok)-1]]) {
			return true
		}
		if strings.HasSuffix(tok, "ing") && len(tok) >= 6 && (set[tok[:len(tok)-3]] || set[tok[:len(tok)-3]+"e"]) {
			return true
		}
		if strings.HasSuffix(tok, "y") && set[tok[:len(tok)-1]+"ies"] {
			return true
		}
		if strings.HasSuffix(tok, "ies") && len(tok) >= 5 && set[tok[:len(tok)-3]+"y"] {
			return true
		}
		if strings.HasSuffix(tok, "es") && len(tok) >= 5 && set[tok[:len(tok)-2]] {
			return true
		}
		if strings.HasSuffix(tok, "s") && !strings.HasSuffix(tok, "ss") && set[tok[:len(tok)-1]] {
			return true
		}
	}
	return false
}

func extractTaskCriterionTokens(task types.ImprovementTask, origEnrichments map[string]types.FindingEnrichment) []string {
	excluded := map[string]bool{}
	for _, f := range task.AffectedFiles {
		norm := normalizeRelSlash(f)
		base := path.Base(norm)
		for tok := range extractTokenSet(base) {
			excluded[tok] = true
		}
	}

	filterTokens := func(text string) []string {
		raw := extractTokenSet(text)
		filtered := make(map[string]bool, len(raw))
		for tok := range raw {
			if taskScopeStopwords[tok] || tokenMatchesSet(tok, excluded) {
				continue
			}
			filtered[tok] = true
		}
		out := make([]string, 0, len(filtered))
		for tok := range filtered {
			if len(tok) >= 5 && strings.HasSuffix(tok, "ies") && filtered[tok[:len(tok)-3]+"y"] {
				continue
			}
			if len(tok) >= 5 && strings.HasSuffix(tok, "es") && filtered[tok[:len(tok)-2]] {
				continue
			}
			if len(tok) >= 5 && strings.HasSuffix(tok, "s") && !strings.HasSuffix(tok, "ss") && filtered[tok[:len(tok)-1]] {
				continue
			}
			out = append(out, tok)
		}
		sort.Strings(out)
		return out
	}

	// Primary criterion tokens come from task.Title so verbose descriptions do not dilute the core criterion.
	titleTokens := filterTokens(task.Title)
	if len(titleTokens) >= 2 {
		return titleTokens
	}

	// Fall back to task.Description when task.Title has fewer than 2 substantive tokens.
	combined := task.Title
	if desc := strings.TrimSpace(task.Description); desc != "" {
		combined += " " + desc
	}
	descTokens := filterTokens(combined)
	if len(descTokens) >= 2 {
		return descTokens
	}

	// Fall back to linked finding summaries if title + description still lack substantive criterion tokens.
	if len(origEnrichments) > 0 && len(task.FindingIDs) > 0 {
		var sb strings.Builder
		sb.WriteString(combined)
		for _, fid := range task.FindingIDs {
			if enr, ok := origEnrichments[strings.TrimSpace(fid)]; ok {
				if s := strings.TrimSpace(enr.Summary); s != "" {
					sb.WriteByte(' ')
					sb.WriteString(s)
				}
			}
		}
		findingTokens := filterTokens(sb.String())
		if len(findingTokens) > len(descTokens) {
			return findingTokens
		}
	}

	return descTokens
}

type gitReReviewBinding struct {
	available       bool
	headMatches     bool
	treeMatches     bool
	fullMatch       bool
	deletedTracked  bool
	gc              types.TrustedGitContext
	expectedHashes  map[string]string
	expectedDeleted map[string]bool
	liveDeleted     map[string]bool
	ignoredSet      map[string]bool
}

func inspectGitReReviewBinding(
	ctx context.Context,
	sb *sandbox.Sandbox,
	rrSess *persistence.Session,
	liveFileHashes map[string]string,
) gitReReviewBinding {
	if sb == nil || rrSess == nil {
		return gitReReviewBinding{}
	}
	hasTracked := rrSess.VerifiedFileHashesTracked || (rrSess.PassBinding != nil && rrSess.PassBinding.FileHashesTracked)
	if !hasTracked {
		return gitReReviewBinding{}
	}
	gc := sb.CollectTrustedGitContext(ctx, rrSess.Request.DiffBase, rrSess.DeliveryMode)
	if !gc.Available {
		return gitReReviewBinding{}
	}

	expectedHead := strings.TrimSpace(rrSess.VerifiedHeadSHA)
	if rrSess.PassBinding != nil && strings.TrimSpace(rrSess.PassBinding.HeadSHA) != "" {
		expectedHead = strings.TrimSpace(rrSess.PassBinding.HeadSHA)
	}
	expectedTree := strings.TrimSpace(rrSess.VerifiedTreeSHA)
	if rrSess.PassBinding != nil && strings.TrimSpace(rrSess.PassBinding.TreeSHA) != "" {
		expectedTree = strings.TrimSpace(rrSess.PassBinding.TreeSHA)
	}
	expectedHashes := rrSess.VerifiedFileHashes
	if rrSess.PassBinding != nil && rrSess.PassBinding.FileHashesTracked {
		expectedHashes = rrSess.PassBinding.FileHashes
	}
	deletedTracked := rrSess.VerifiedDeletedFilesTracked || (rrSess.PassBinding != nil && rrSess.PassBinding.DeletedFilesTracked)
	expectedDeletedSlice := rrSess.VerifiedDeletedFiles
	if rrSess.PassBinding != nil && rrSess.PassBinding.DeletedFilesTracked {
		expectedDeletedSlice = rrSess.PassBinding.DeletedFiles
	}

	expectedDeleted := make(map[string]bool, len(expectedDeletedSlice))
	for _, p := range expectedDeletedSlice {
		if norm := normalizeRelSlash(p); norm != "" && norm != "." {
			expectedDeleted[norm] = true
		}
	}
	liveDeleted := make(map[string]bool, len(gc.DeletedFiles))
	for _, p := range gc.DeletedFiles {
		if norm := normalizeRelSlash(p); norm != "" && norm != "." {
			liveDeleted[norm] = true
		}
	}
	ignoredSet := make(map[string]bool, len(gc.IgnoredFileSHAs))
	for p := range gc.IgnoredFileSHAs {
		if norm := normalizeRelSlash(p); norm != "" && norm != "." {
			ignoredSet[norm] = true
		}
	}

	headMatches := expectedHead != "" && gc.HeadFullSHA == expectedHead
	treeMatches := expectedTree != "" && gc.HeadTreeSHA == expectedTree

	dirtyAndHashesMatch := fileHashMapsEqual(expectedHashes, gc.FileHashes)
	if dirtyAndHashesMatch {
		for _, df := range gc.DirtyFiles {
			normDF := normalizeRelSlash(df)
			if liveDeleted[normDF] {
				continue
			}
			expVal, hasExp := lookupNormalizedFileHash(expectedHashes, normDF)
			curOID, hasCur := lookupNormalizedFileHash(gc.FileHashes, normDF)
			if !hasExp || !hasCur || expVal != curOID {
				dirtyAndHashesMatch = false
				break
			}
			if curSHA, ok := lookupNormalizedFileHash(gc.FileContentSHAs, normDF); ok {
				if liveRaw, hasLive := resolveLiveRawSHA256(sb, map[string]string{}, liveFileHashes, normDF); !hasLive || !strings.EqualFold(curSHA, liveRaw) {
					dirtyAndHashesMatch = false
					break
				}
			}
		}
	}
	deletedMatches := len(liveDeleted) == 0 && len(expectedDeleted) == 0
	if !deletedMatches {
		deletedMatches = deletedTracked && stringBoolSetsEqual(expectedDeleted, liveDeleted)
	}

	return gitReReviewBinding{
		available:       true,
		headMatches:     headMatches,
		treeMatches:     treeMatches,
		fullMatch:       headMatches && treeMatches && gc.InventoryComplete && dirtyAndHashesMatch && deletedMatches,
		deletedTracked:  deletedTracked,
		gc:              gc,
		expectedHashes:  expectedHashes,
		expectedDeleted: expectedDeleted,
		liveDeleted:     liveDeleted,
		ignoredSet:      ignoredSet,
	}
}

func (g gitReReviewBinding) coversAffectedLiveFile(sb *sandbox.Sandbox, rawCache, liveHashes map[string]string, normF string) bool {
	if !g.available || !g.headMatches || !g.treeMatches || g.ignoredSet[normF] {
		return false
	}
	expVal, hasExp := lookupNormalizedFileHash(g.expectedHashes, normF)
	curOID, hasCur := lookupNormalizedFileHash(g.gc.FileHashes, normF)
	if !hasExp || !hasCur || expVal != curOID {
		return false
	}
	if curSHA, ok := lookupNormalizedFileHash(g.gc.FileContentSHAs, normF); ok {
		liveRaw, hasLive := resolveLiveRawSHA256(sb, rawCache, liveHashes, normF)
		if !hasLive || !strings.EqualFold(curSHA, liveRaw) {
			return false
		}
	}
	return true
}

func (g gitReReviewBinding) coversDeletedAffectedFile(normF string, rrSess *persistence.Session) bool {
	if !g.fullMatch || g.ignoredSet[normF] {
		return false
	}
	if g.deletedTracked && g.expectedDeleted[normF] {
		return true
	}
	return len(g.gc.DirtyFiles) == 0 && rrSess != nil && rrSess.AuditType == types.AuditCodeDelivery
}

func stringBoolSetsEqual(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		if vb, ok := b[k]; !ok || va != vb {
			return false
		}
	}
	return true
}

type reReviewInspectedEvidence struct {
	evaluatedSHA256       map[string]string
	evaluatedMetaHashes   map[string]string
	evaluatedDeletions    map[string]bool
	inspectedGitDiffPaths map[string]bool
}

func isMetadataDigest(digest string) bool {
	low := strings.ToLower(strings.TrimSpace(digest))
	return strings.HasPrefix(low, "git:") ||
		strings.HasPrefix(low, "160000:") ||
		strings.HasPrefix(low, "sym:") ||
		strings.HasPrefix(low, "gitlink:")
}

func normalizeMetadataDigestForCompare(digest string) string {
	low := strings.ToLower(strings.TrimSpace(digest))
	if strings.HasPrefix(low, "160000:") {
		return "git:" + strings.TrimPrefix(low, "160000:")
	}
	return low
}

func metadataDigestsMatch(a, b string) bool {
	na := normalizeMetadataDigestForCompare(a)
	nb := normalizeMetadataDigestForCompare(b)
	return na != "" && na == nb
}

func verifyReReviewSnapshotBinding(
	ctx context.Context,
	sb *sandbox.Sandbox,
	rrSess *persistence.Session,
	task types.ImprovementTask,
	liveSnap workspaceSnapshot,
	ev reReviewInspectedEvidence,
) error {
	evaluatedSHA256 := ev.evaluatedSHA256
	evaluatedMetaHashes := ev.evaluatedMetaHashes
	evaluatedDeletions := ev.evaluatedDeletions
	inspectedGitDiffPaths := ev.inspectedGitDiffPaths

	effectiveLiveHashes := types.CloneStringMap(liveSnap.fullFileHashes)
	if effectiveLiveHashes == nil {
		effectiveLiveHashes = map[string]string{}
	}
	var extraDiskSet map[string]bool
	if len(task.AffectedFiles) == 0 {
		recordedExtra := collectRecordedMapPaths(task.BaselineFileHashes, task.ImplementedFileHashes)
		extraDiskSet = augmentFullHashesWithRecordedDiskPaths(sb, effectiveLiveHashes, recordedExtra)
	}

	liveRawCache := map[string]string{}
	gitBlobCache := map[string]string{}

	// 1. Any explicit SHA-256 or metadata evaluated hashes on rrSess must NOT disagree with live workspace.
	for rel, evalHash := range evaluatedSHA256 {
		if liveRaw, ok := resolveLiveRawSHA256(sb, liveRawCache, effectiveLiveHashes, rel); ok {
			if !strings.EqualFold(liveRaw, evalHash) {
				return fmt.Errorf("%w: re-review evaluated outdated file %q (rereview=%s, live=%s)", collab.ErrSnapshotMaterializationMismatch, rel, truncateHex(evalHash), truncateHex(liveRaw))
			}
		} else if len(task.AffectedFiles) == 0 || slices.Contains(task.AffectedFiles, normalizeRelSlash(rel)) {
			return fmt.Errorf("%w: re-review evaluated file %q which is missing from live workspace", collab.ErrSnapshotMaterializationMismatch, rel)
		}
	}
	for rel, evalMeta := range evaluatedMetaHashes {
		if liveMeta, ok := lookupNormalizedFileHash(liveSnap.metadataHashes, rel); ok {
			if !metadataDigestsMatch(evalMeta, liveMeta) {
				return fmt.Errorf("%w: re-review evaluated outdated metadata %q (rereview=%s, live=%s)", collab.ErrSnapshotMaterializationMismatch, rel, truncateHex(evalMeta), truncateHex(liveMeta))
			}
		} else if len(task.AffectedFiles) == 0 || slices.Contains(task.AffectedFiles, normalizeRelSlash(rel)) {
			return fmt.Errorf("%w: re-review evaluated metadata %q which is missing from live workspace", collab.ErrSnapshotMaterializationMismatch, rel)
		}
	}
	for rel := range evaluatedDeletions {
		if len(task.AffectedFiles) == 0 || slices.Contains(task.AffectedFiles, normalizeRelSlash(rel)) {
			_, inLiveFiles := lookupNormalizedFileHash(effectiveLiveHashes, rel)
			_, inLiveMeta := lookupNormalizedFileHash(liveSnap.metadataHashes, rel)
			if inLiveFiles || inLiveMeta {
				return fmt.Errorf("%w: re-review evaluated deleted path %q which exists in live workspace", collab.ErrSnapshotMaterializationMismatch, rel)
			}
		}
	}

	gitState := inspectGitReReviewBinding(ctx, sb, rrSess, effectiveLiveHashes)

	// 2. Explicit AffectedFiles: EVERY affected file MUST be covered (matching live hash or verified deleted).
	if len(task.AffectedFiles) > 0 {
		var uncovered []string
		for _, f := range task.AffectedFiles {
			normF := normalizeRelSlash(f)
			if liveRaw, hasLive := resolveLiveRawSHA256(sb, liveRawCache, effectiveLiveHashes, normF); hasLive {
				if evalHash, hasEval := lookupNormalizedFileHash(evaluatedSHA256, normF); hasEval && strings.EqualFold(liveRaw, evalHash) {
					continue
				}
				if gitState.coversAffectedLiveFile(sb, liveRawCache, effectiveLiveHashes, normF) {
					continue
				}
				uncovered = append(uncovered, normF)
				continue
			}
			// Affected file is absent/deleted in live workspace: require Git-tracked PassBinding proof.
			if gitState.coversDeletedAffectedFile(normF, rrSess) {
				continue
			}
			uncovered = append(uncovered, normF+" (deleted)")
		}
		if len(uncovered) > 0 {
			return fmt.Errorf("%w: re-review audit %s does not cover affected files: %s",
				collab.ErrSnapshotMaterializationMismatch, rrSess.AuditID, strings.Join(uncovered, ", "))
		}
		return nil
	}

	isMetadataCoveredByReReview := func(normP, liveMeta string) bool {
		if !gitState.fullMatch {
			return false
		}
		if evalMeta, hasEval := lookupNormalizedFileHash(evaluatedMetaHashes, normP); hasEval && metadataDigestsMatch(evalMeta, liveMeta) {
			return true
		}
		return inspectedGitDiffPaths[normP]
	}

	// 3. Unspecified AffectedFiles (F-005): NO single-file shortcut; cover exact baseline->live delta (or full live state on legacy task).
	if len(task.BaselineFileHashes) == 0 && len(task.BaselineMetadataHashes) == 0 {
		// Legacy task without BaselineFileHashes/BaselineMetadataHashes (or empty baseline): require every live file covered in evaluatedSHA256
		// OR full Git-tracked PassBinding covering live HEAD + Tree + dirty files + any ignored/extra live files + live metadata.
		allMetaCovered := true
		for p, liveMeta := range liveSnap.metadataHashes {
			if !isMetadataCoveredByReReview(normalizeRelSlash(p), liveMeta) {
				allMetaCovered = false
				break
			}
		}
		if allMetaCovered && len(effectiveLiveHashes) > 0 {
			allLiveCovered := true
			for p := range effectiveLiveHashes {
				liveRaw, hasLive := resolveLiveRawSHA256(sb, liveRawCache, effectiveLiveHashes, p)
				if evalHash, ok := lookupNormalizedFileHash(evaluatedSHA256, p); !ok || !hasLive || !strings.EqualFold(liveRaw, evalHash) {
					allLiveCovered = false
					break
				}
			}
			if allLiveCovered {
				return nil
			}
		}
		if allMetaCovered && gitState.fullMatch {
			allIgnoredCovered := true
			for p := range effectiveLiveHashes {
				normP := normalizeRelSlash(p)
				if gitState.ignoredSet[normP] || extraDiskSet[normP] {
					liveRaw, hasLive := resolveLiveRawSHA256(sb, liveRawCache, effectiveLiveHashes, normP)
					if evalHash, ok := lookupNormalizedFileHash(evaluatedSHA256, normP); !ok || !hasLive || !strings.EqualFold(liveRaw, evalHash) {
						allIgnoredCovered = false
						break
					}
				}
			}
			if allIgnoredCovered {
				return nil
			}
		}
		return fmt.Errorf("%w: re-review audit %s does not cover full live workspace snapshot %s for task without affected_files or baseline_file_hashes",
			collab.ErrSnapshotMaterializationMismatch, rrSess.AuditID, truncateHex(liveSnap.effectiveSHA))
	}

	isNativeBaseline := isNativeV2SnapshotFormat(task.BaselineSnapshotFormat)
	effectiveBaselineMeta := types.CloneStringMap(task.BaselineMetadataHashes)
	if !isNativeBaseline {
		for p, h := range task.BaselineFileHashes {
			if _, inLiveFiles := lookupNormalizedFileHash(effectiveLiveHashes, p); !inLiveFiles {
				if _, inLiveMeta := lookupNormalizedFileHash(liveSnap.metadataHashes, p); inLiveMeta {
					if effectiveBaselineMeta == nil {
						effectiveBaselineMeta = map[string]string{}
					}
					if _, exists := lookupNormalizedFileHash(effectiveBaselineMeta, p); !exists {
						effectiveBaselineMeta[p] = h
					}
				}
			}
		}
	}

	var addedOrModified []string
	for p, liveHash := range effectiveLiveHashes {
		baseHash, existed := lookupNormalizedFileHash(task.BaselineFileHashes, p)
		if !existed || !hashesEquivalentAcrossRawAndGit(sb, liveRawCache, gitBlobCache, effectiveLiveHashes, p, baseHash, liveHash) {
			addedOrModified = append(addedOrModified, p)
		}
	}
	var deleted []string
	for p := range task.BaselineFileHashes {
		if _, existsNow := lookupNormalizedFileHash(effectiveLiveHashes, p); !existsNow {
			if !isNativeBaseline {
				if _, inMetaNow := lookupNormalizedFileHash(liveSnap.metadataHashes, p); inMetaNow {
					continue
				}
			}
			deleted = append(deleted, p)
		}
	}

	baselineTrimmed := strings.TrimSpace(task.BaselineSnapshotSHA)
	isLegacyNoBaselineMeta := len(task.BaselineMetadataHashes) == 0 &&
		((baselineTrimmed != "" && !sandbox.IsV2WorkspaceFingerprint(baselineTrimmed)) ||
			strings.TrimSpace(task.BaselineSnapshotFormat) == taskSnapshotFormatV2NativeLegacy)
	// Pre-Phase-5 v1 and pre-metadata ccbc233 v2_native baselines never persisted
	// BaselineMetadataHashes; avoid false-failing unchanged submodules when regular files
	// changed, while still requiring metadata coverage for metadata-only updates.
	skipUnrecordedBaselineMeta := isLegacyNoBaselineMeta && (len(addedOrModified) > 0 || len(deleted) > 0)
	var addedOrModifiedMeta []string
	if !skipUnrecordedBaselineMeta {
		for p, liveMeta := range liveSnap.metadataHashes {
			baseMeta, existed := lookupNormalizedFileHash(effectiveBaselineMeta, p)
			if !existed || !strings.EqualFold(strings.TrimSpace(baseMeta), strings.TrimSpace(liveMeta)) {
				addedOrModifiedMeta = append(addedOrModifiedMeta, p)
			}
		}
	}
	var deletedMeta []string
	for p := range effectiveBaselineMeta {
		if _, existsNow := lookupNormalizedFileHash(liveSnap.metadataHashes, p); !existsNow {
			deletedMeta = append(deletedMeta, p)
		}
	}

	sort.Strings(addedOrModified)
	sort.Strings(deleted)
	sort.Strings(addedOrModifiedMeta)
	sort.Strings(deletedMeta)

	if len(addedOrModified) == 0 && len(deleted) == 0 && len(addedOrModifiedMeta) == 0 && len(deletedMeta) == 0 {
		return fmt.Errorf("%w: no baseline-to-live file changes detected for task %s", collab.ErrSnapshotMaterializationMismatch, task.ID)
	}
	if len(deleted) > 0 && !gitState.fullMatch {
		return fmt.Errorf("%w: re-review audit %s cannot prove deleted workspace files (%s) without Git-tracked PassBinding matching exact live HEAD/Tree/dirty state",
			collab.ErrSnapshotMaterializationMismatch, rrSess.AuditID, strings.Join(deleted, ", "))
	}
	if len(deletedMeta) > 0 && !gitState.fullMatch {
		return fmt.Errorf("%w: re-review audit %s cannot prove deleted workspace metadata/gitlink paths (%s) without Git-tracked PassBinding matching exact live HEAD/Tree/dirty state",
			collab.ErrSnapshotMaterializationMismatch, rrSess.AuditID, strings.Join(deletedMeta, ", "))
	}

	var uncovered []string
	for _, p := range addedOrModified {
		normP := normalizeRelSlash(p)
		liveRaw, hasLive := resolveLiveRawSHA256(sb, liveRawCache, effectiveLiveHashes, normP)
		if evalHash, hasEval := lookupNormalizedFileHash(evaluatedSHA256, normP); hasEval && hasLive && strings.EqualFold(liveRaw, evalHash) {
			continue
		}
		if gitState.fullMatch && !gitState.ignoredSet[normP] && !extraDiskSet[normP] {
			continue
		}
		uncovered = append(uncovered, p)
	}
	if len(uncovered) > 0 {
		return fmt.Errorf("%w: re-review audit %s does not cover all changed files since baseline: %s",
			collab.ErrSnapshotMaterializationMismatch, rrSess.AuditID, strings.Join(uncovered, ", "))
	}

	var uncoveredMeta []string
	for _, p := range addedOrModifiedMeta {
		normP := normalizeRelSlash(p)
		liveMeta, hasLiveMeta := lookupNormalizedFileHash(liveSnap.metadataHashes, normP)
		if !hasLiveMeta || !isMetadataCoveredByReReview(normP, liveMeta) {
			uncoveredMeta = append(uncoveredMeta, p)
		}
	}
	for _, p := range deletedMeta {
		normP := normalizeRelSlash(p)
		if !gitState.fullMatch || (!evaluatedDeletions[normP] && !inspectedGitDiffPaths[normP]) {
			uncoveredMeta = append(uncoveredMeta, p+" (deleted)")
		}
	}
	if len(uncoveredMeta) > 0 {
		return fmt.Errorf("%w: re-review audit %s does not cover all changed metadata/gitlink paths since baseline: %s",
			collab.ErrSnapshotMaterializationMismatch, rrSess.AuditID, strings.Join(uncoveredMeta, ", "))
	}
	return nil
}

func normalizeRelSlash(raw string) string {
	slashed := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	cleaned := strings.TrimPrefix(path.Clean(slashed), "./")
	return cleaned
}

func lookupNormalizedFileHash(hashes map[string]string, filePath string) (string, bool) {
	if len(hashes) == 0 {
		return "", false
	}
	if v, ok := hashes[filePath]; ok {
		return v, true
	}
	norm := normalizeRelSlash(filePath)
	if v, ok := hashes[norm]; ok {
		return v, true
	}
	for k, v := range hashes {
		if normalizeRelSlash(k) == norm {
			return v, true
		}
	}
	return "", false
}

func findTaskIdxByID(tasks []types.ImprovementTask, taskID string) int {
	for i := range tasks {
		if tasks[i].ID == taskID {
			return i
		}
	}
	return -1
}

func isLegalCallerTaskTransition(from, to types.ImprovementTaskStatus) bool {
	if from == to {
		return from != types.TaskVerified && from != types.TaskRegressed
	}
	switch from {
	case types.TaskOpen:
		return to == types.TaskInProgress || to == types.TaskImplemented || to == types.TaskDeferred
	case types.TaskInProgress:
		return to == types.TaskImplemented || to == types.TaskReReviewPending || to == types.TaskDeferred || to == types.TaskOpen
	case types.TaskImplemented:
		return to == types.TaskInProgress || to == types.TaskReReviewPending || to == types.TaskDeferred
	case types.TaskReReviewPending:
		return to == types.TaskInProgress || to == types.TaskImplemented || to == types.TaskDeferred
	case types.TaskRegressed:
		return to == types.TaskOpen || to == types.TaskInProgress || to == types.TaskImplemented || to == types.TaskDeferred
	case types.TaskDeferred:
		return to == types.TaskOpen || to == types.TaskInProgress
	default:
		return false
	}
}

func cloneImprovementTasks(in []types.ImprovementTask) []types.ImprovementTask {
	if in == nil {
		return []types.ImprovementTask{}
	}
	out := make([]types.ImprovementTask, len(in))
	for i, t := range in {
		out[i] = types.CloneImprovementTask(t)
	}
	return out
}

func cloneTasksResponse(src *transport.TasksResponse) *transport.TasksResponse {
	if src == nil {
		return nil
	}
	dst := *src
	if src.Task != nil {
		tCopy := types.CloneImprovementTask(*src.Task)
		dst.Task = &tCopy
	}
	if src.Tasks != nil {
		dst.Tasks = cloneImprovementTasks(src.Tasks)
	}
	if src.ExecutionPlan != nil {
		pCopy := types.CloneTaskExecutionPlan(*src.ExecutionPlan)
		dst.ExecutionPlan = &pCopy
	}
	if src.ActiveExecution != nil {
		aCopy := types.CloneTaskExecutionAttempt(*src.ActiveExecution)
		dst.ActiveExecution = &aCopy
	}
	if src.RecoveryEntries != nil {
		dst.RecoveryEntries = types.ClonePromotionRecoveryEntries(src.RecoveryEntries)
	}
	dst.Warnings = types.CloneStringSlice(src.Warnings)
	return &dst
}

func fileHashMapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		if vb, ok := b[k]; !ok || !strings.EqualFold(strings.TrimSpace(va), strings.TrimSpace(vb)) {
			return false
		}
	}
	return true
}

func truncateHex(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func buildTasksResponse(
	auditID string,
	cs *persistence.CollabState,
	task *types.ImprovementTask,
	tasks []types.ImprovementTask,
	detailMode string,
	replayed bool,
	warnings []string,
) *transport.TasksResponse {
	var state types.CollaborationState
	if cs != nil {
		state = cs.CollaborationState
	}
	var outTask *types.ImprovementTask
	if task != nil {
		cp := types.CloneImprovementTask(*task)
		outTask = &cp
	}
	var outTasks []types.ImprovementTask
	if tasks != nil {
		outTasks = cloneImprovementTasks(tasks)
	}
	if detailMode == "compact" && outTask != nil && len(outTasks) > 0 {
		outTasks = nil
	}
	nextAction := ""
	switch state {
	case types.CollabImprovementPending, types.CollabImplementationRunning:
		nextAction = "Implement changes, update task status to IMPLEMENTED, execute an independent re-review audit, and run verify_tasks(action=verify)."
	case types.CollabReReviewPending:
		nextAction = "Complete independent re-review audit and call verify_tasks(action=verify) to promote task to server-owned VERIFIED."
	case types.CollabVerified:
		nextAction = "All improvement tasks are server-verified cleanly."
	case types.CollabUnresolved:
		nextAction = "Resume deferred tasks or settle unresolved items before completion."
	}
	return &transport.TasksResponse{
		AuditID:            auditID,
		CollaborationState: state,
		Task:               outTask,
		Tasks:              outTasks,
		Replayed:           replayed,
		NextAction:         nextAction,
		Warnings:           types.CloneStringSlice(warnings),
	}
}

func computeTasksRequestFingerprint(req transport.TasksRequest) string {
	var edits []types.FileEditOp
	if len(req.Edits) > 0 {
		edits = types.CloneFileEditOps(req.Edits)
	}
	canonical := transport.TasksRequest{
		Action:                 strings.ToLower(strings.TrimSpace(req.Action)),
		AuditID:                strings.TrimSpace(req.AuditID),
		TaskID:                 strings.TrimSpace(req.TaskID),
		ExpectedRevision:       req.ExpectedRevision,
		Title:                  strings.TrimSpace(req.Title),
		Description:            strings.TrimSpace(req.Description),
		DecisionID:             strings.TrimSpace(req.DecisionID),
		FindingIDs:             emptyToNil(req.FindingIDs),
		DependsOnTaskIDs:       emptyToNil(req.DependsOnTaskIDs),
		AffectedFiles:          emptyToNil(req.AffectedFiles),
		AcceptedSolutionKeys:   types.NormalizeStringSliceTrimmedUnique(req.AcceptedSolutionKeys),
		VerificationMode:       types.TaskVerificationMode(strings.ToLower(strings.TrimSpace(string(req.VerificationMode)))),
		VerifyCommandIDs:       emptyToNil(req.VerifyCommandIDs),
		Status:                 types.ImprovementTaskStatus(strings.ToUpper(strings.TrimSpace(string(req.Status)))),
		Reason:                 strings.TrimSpace(req.Reason),
		ReReviewAuditID:        strings.TrimSpace(req.ReReviewAuditID),
		ReReviewRound:          req.ReReviewRound,
		Edits:                  edits,
		AttemptID:              strings.TrimSpace(req.AttemptID),
		Reconcile:              req.Reconcile,
		MaxDiagnosisIterations: req.MaxDiagnosisIterations,
		AutonomyMode:           strings.ToLower(strings.TrimSpace(req.AutonomyMode)),
		// Detail and IdempotencyKey excluded.
	}
	raw, _ := json.Marshal(canonical)
	return types.SHA256Hex(raw)
}
