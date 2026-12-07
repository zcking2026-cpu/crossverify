package orchestrator

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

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
	consequentialReasonDestructiveOps    = "destructive_operations"
	consequentialReasonIrreversibleMigr  = "irreversible_migrations"
	consequentialReasonMajorArchitecture = "major_architectural_changes"
	consequentialReasonExternalDeploy    = "external_publication_or_deployment"
	consequentialReasonScopeExpansion    = "scope_expansion_beyond_affected_files"
	consequentialReasonRestrictedActions = "restricted_actions"
	defaultExecutionLeaseTTLSeconds      = 300
	maxKnowledgeRefreshCASRetries        = 3
)

func newExecutionAttemptID() (string, error) {
	var buf [6]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("generate execution attempt_id: %w", err)
	}
	return "exec_" + hex.EncodeToString(buf[:]), nil
}

func normalizeConfirmationCategory(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "destructive_ops", consequentialReasonDestructiveOps:
		return consequentialReasonDestructiveOps
	case consequentialReasonIrreversibleMigr:
		return consequentialReasonIrreversibleMigr
	case "major_architecture_changes", consequentialReasonMajorArchitecture:
		return consequentialReasonMajorArchitecture
	case "external_publish_or_deploy", consequentialReasonExternalDeploy:
		return consequentialReasonExternalDeploy
	case consequentialReasonScopeExpansion:
		return consequentialReasonScopeExpansion
	case consequentialReasonRestrictedActions, "restricted_paths":
		return consequentialReasonRestrictedActions
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func isMigrationOrSchemaPath(relSlash string) bool {
	low := strings.ToLower(normalizeRelSlash(relSlash))
	return strings.HasPrefix(low, "migrations/") ||
		strings.Contains(low, "/migrations/") ||
		strings.HasSuffix(low, ".sql") ||
		strings.Contains(low, "schema") ||
		strings.HasPrefix(low, "persistence/") ||
		strings.Contains(low, "/persistence/")
}

func isCoreArchitecturePath(relSlash string) bool {
	low := strings.ToLower(normalizeRelSlash(relSlash))
	return low == "go.mod" ||
		strings.HasSuffix(low, "/go.mod") ||
		low == "internal/types" ||
		strings.HasPrefix(low, "internal/types/") ||
		low == "internal/transport" ||
		strings.HasPrefix(low, "internal/transport/")
}

func topLevelModuleKey(relSlash string) string {
	norm := normalizeRelSlash(relSlash)
	if norm == "" || norm == "." {
		return "."
	}
	dir := path.Dir(norm)
	if dir == "" || dir == "." {
		return "."
	}
	parts := strings.Split(dir, "/")
	if len(parts) >= 2 && (parts[0] == "internal" || parts[0] == "pkg" || parts[0] == "cmd" || parts[0] == "src") {
		return parts[0] + "/" + parts[1]
	}
	return parts[0]
}

func isExternalDeployOrPublishPath(relSlash string) bool {
	low := strings.ToLower(normalizeRelSlash(relSlash))
	base := path.Base(low)
	if strings.HasPrefix(low, ".github/workflows/") || strings.Contains(low, "/.github/workflows/") {
		return true
	}
	if base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || strings.HasSuffix(base, ".dockerfile") {
		return true
	}
	if strings.HasPrefix(low, "deploy/") || strings.Contains(low, "/deploy/") ||
		strings.HasPrefix(low, "deployments/") || strings.Contains(low, "/deployments/") ||
		strings.HasPrefix(low, "release/") || strings.Contains(low, "/release/") ||
		strings.HasPrefix(low, "releases/") || strings.Contains(low, "/releases/") {
		return true
	}
	switch base {
	case "goreleaser.yml", "goreleaser.yaml", ".goreleaser.yml", ".goreleaser.yaml",
		"helmfile.yaml", "helmfile.yml", "chart.yaml", "chart.yml",
		"vercel.json", "fly.toml", "netlify.toml":
		return true
	}
	if strings.HasPrefix(base, "docker-compose") && (strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")) {
		return true
	}
	if strings.Contains(base, "deploy") || strings.Contains(base, "release") {
		switch path.Ext(base) {
		case ".yml", ".yaml", ".json", ".toml", ".sh", ".ps1", ".hcl", ".tf", ".tfvars", ".conf", ".ini", ".env":
			return true
		}
	}
	return false
}

// detectConsequentialOperations inspects normalized edits and target paths against operator
// confirmation policy and task-declared affected files, returning deterministic confirmation reasons.
func detectConsequentialOperations(
	normEdits []types.FileEditOp,
	targetPaths []string,
	declaredAffectedFiles []string,
	requireConfirmationFor []string,
) []string {
	return detectConsequentialOperationsWithRestricted(normEdits, targetPaths, declaredAffectedFiles, requireConfirmationFor, nil)
}

// detectConsequentialOperationsWithRestricted extends consequential-operation detection with
// operator-configured autonomy.restricted_paths globs, which always require confirmation.
func detectConsequentialOperationsWithRestricted(
	normEdits []types.FileEditOp,
	targetPaths []string,
	declaredAffectedFiles []string,
	requireConfirmationFor []string,
	restrictedPaths []string,
) []string {
	if len(targetPaths) == 0 && len(normEdits) > 0 {
		targetPaths = make([]string, 0, len(normEdits))
		for _, e := range normEdits {
			targetPaths = append(targetPaths, e.Path)
		}
	}

	enabled := make(map[string]bool, len(requireConfirmationFor))
	for _, item := range requireConfirmationFor {
		if norm := normalizeConfirmationCategory(item); norm != "" {
			enabled[norm] = true
		}
	}

	var (
		hasDelete         bool
		hasMigration      bool
		hasCoreArchPath   bool
		hasDeployConfig   bool
		hasRestrictedPath bool
		modules           = make(map[string]bool, len(targetPaths))
	)
	for _, edit := range normEdits {
		if strings.EqualFold(strings.TrimSpace(edit.Action), "delete") {
			hasDelete = true
			break
		}
	}
	for _, p := range targetPaths {
		if isMigrationOrSchemaPath(p) {
			hasMigration = true
		}
		if isCoreArchitecturePath(p) {
			hasCoreArchPath = true
		}
		if isExternalDeployOrPublishPath(p) {
			hasDeployConfig = true
		}
		if config.MatchRestrictedPath(p, restrictedPaths) {
			hasRestrictedPath = true
		}
		modules[topLevelModuleKey(p)] = true
	}

	var reasons []string
	if enabled[consequentialReasonDestructiveOps] && hasDelete {
		reasons = append(reasons, consequentialReasonDestructiveOps)
	}
	if enabled[consequentialReasonIrreversibleMigr] && hasMigration {
		reasons = append(reasons, consequentialReasonIrreversibleMigr)
	}
	if enabled[consequentialReasonMajorArchitecture] && (hasCoreArchPath || len(modules) >= 4) {
		reasons = append(reasons, consequentialReasonMajorArchitecture)
	}
	if enabled[consequentialReasonExternalDeploy] && hasDeployConfig {
		reasons = append(reasons, consequentialReasonExternalDeploy)
	}
	if hasRestrictedPath {
		reasons = append(reasons, consequentialReasonRestrictedActions)
	}

	if len(targetPaths) > 0 {
		allowed := make(map[string]bool, len(declaredAffectedFiles))
		for _, af := range declaredAffectedFiles {
			norm := normalizeRelSlash(af)
			if norm == "" || norm == "." {
				continue
			}
			if runtime.GOOS == "windows" {
				norm = strings.ToLower(norm)
			}
			allowed[norm] = true
		}
		for _, p := range targetPaths {
			key := normalizeRelSlash(p)
			if runtime.GOOS == "windows" {
				key = strings.ToLower(key)
			}
			if !allowed[key] {
				reasons = append(reasons, consequentialReasonScopeExpansion)
				break
			}
		}
	}

	return reasons
}

func isExecutableTaskStatus(status types.ImprovementTaskStatus) bool {
	switch status {
	case types.TaskOpen,
		types.TaskInProgress,
		types.TaskRegressed,
		types.TaskImplemented,
		types.TaskReReviewPending:
		return true
	default:
		return false
	}
}

func canReuseTaskAttemptID(ae *types.TaskExecutionAttempt) bool {
	if ae == nil || strings.TrimSpace(ae.AttemptID) == "" {
		return false
	}
	switch ae.Status {
	case types.TaskExecPlanned, types.TaskExecPaused, types.TaskExecAwaitingConfirmation:
		return true
	default:
		return false
	}
}

func validateTaskDependenciesVerified(tasks []types.ImprovementTask, task types.ImprovementTask) error {
	for _, depID := range task.DependsOnTaskIDs {
		dIdx := findTaskIdxByID(tasks, depID)
		if dIdx < 0 {
			return fmt.Errorf("task %s depends on missing task %q", task.ID, depID)
		}
		if tasks[dIdx].Status != types.TaskVerified {
			return fmt.Errorf("task %s dependency %q is not yet VERIFIED (status=%s)", task.ID, depID, tasks[dIdx].Status)
		}
	}
	return nil
}

func validateRequestedCommandIDs(cmdIDs []string, trustedCmds map[string]types.VerifyCommand) error {
	for _, cid := range cmdIDs {
		cmd, ok := trustedCmds[cid]
		if !ok || len(cmd.Cmd) == 0 {
			return fmt.Errorf("verify_command_id %q is not registered in trusted workspace commands", cid)
		}
	}
	return nil
}

func redactCommandResults(in []types.ExecutedCommandResult) []types.ExecutedCommandResult {
	if in == nil {
		return nil
	}
	out := make([]types.ExecutedCommandResult, len(in))
	for i, res := range in {
		cp := res
		cp.Command = types.CloneStringSlice(res.Command)
		cp.Output, _ = sandbox.RedactSecrets(res.Output)
		cp.Reason, _ = sandbox.RedactSecrets(res.Reason)
		out[i] = cp
	}
	return out
}

func redactSecretString(s string) string {
	if s == "" {
		return ""
	}
	redacted, _ := sandbox.RedactSecrets(s)
	return redacted
}

func checkTasksReplayOp(st *persistence.CollabState, opKey, idempFP, rawKey string) (*types.ImprovementTask, bool, error) {
	if opKey == "" || st == nil {
		return nil, false, nil
	}
	prev, exists := st.AppliedOpIDs[opKey]
	if !exists {
		return nil, false, nil
	}
	if prev.RequestFingerprint != idempFP {
		return nil, false, fmt.Errorf("IDEMPOTENCY_CONFLICT: %w: key %q reused with different parameters", session.ErrIdempotencyConflict, strings.TrimSpace(rawKey))
	}
	idx := findTaskIdxByID(st.Tasks, prev.ResourceID)
	if idx < 0 {
		return nil, false, fmt.Errorf("IDEMPOTENCY_CONFLICT: %w: task %q missing for key %q", session.ErrIdempotencyConflict, prev.ResourceID, strings.TrimSpace(rawKey))
	}
	cp := types.CloneImprovementTask(st.Tasks[idx])
	return &cp, true, nil
}

func buildExecTasksResponse(
	auditID string,
	cs *persistence.CollabState,
	task *types.ImprovementTask,
	detailMode string,
	replayed bool,
	warnings []string,
	plan *types.TaskExecutionPlan,
	activeExec *types.TaskExecutionAttempt,
	confirmationRequired bool,
	recoveryEntries []types.PromotionRecoveryEntry,
) *transport.TasksResponse {
	resp := buildTasksResponse(auditID, cs, task, nil, detailMode, replayed, warnings)
	if plan != nil {
		cp := types.CloneTaskExecutionPlan(*plan)
		resp.ExecutionPlan = &cp
	}
	if activeExec != nil {
		cp := types.CloneTaskExecutionAttempt(*activeExec)
		resp.ActiveExecution = &cp
	}
	resp.ConfirmationRequired = confirmationRequired
	if len(recoveryEntries) > 0 {
		resp.RecoveryEntries = types.ClonePromotionRecoveryEntries(recoveryEntries)
	}
	if confirmationRequired {
		resp.NextAction = "Confirm consequential operation out-of-band via `crossverify tasks confirm` and resume execution."
	}
	return resp
}

// resolveEffectiveTaskAutonomyMode computes the monotonically tightened effective
// autonomy mode across operator config, persisted audit session settings
// (sess.Request.AutonomyMode and sess.WorkflowPlan.EffectiveAutonomyMode), and
// the incoming task request mode. It never escalates beyond the tightest bound.
func resolveEffectiveTaskAutonomyMode(cfg *config.Config, sess *persistence.Session, reqMode string) (string, error) {
	operatorMode := ""
	if cfg != nil {
		operatorMode = cfg.Autonomy.Mode
	}
	effectiveMode, err := intel.TightenAutonomyMode(operatorMode, "")
	if err != nil {
		return "", err
	}
	if sess != nil {
		if reqAutonomy := strings.TrimSpace(sess.Request.AutonomyMode); reqAutonomy != "" {
			effectiveMode, err = intel.TightenAutonomyMode(effectiveMode, reqAutonomy)
			if err != nil {
				return "", err
			}
		}
		if sess.WorkflowPlan != nil {
			if planAutonomy := strings.TrimSpace(sess.WorkflowPlan.EffectiveAutonomyMode); planAutonomy != "" {
				effectiveMode, err = intel.TightenAutonomyMode(effectiveMode, planAutonomy)
				if err != nil {
					return "", err
				}
			}
		}
	}
	return intel.TightenAutonomyMode(effectiveMode, reqMode)
}

func buildEffectiveTaskPermissionSummary(cfg *config.Config, sess *persistence.Session, reqMode string) string {
	if cfg == nil {
		return ""
	}
	effAutonomy := cfg.Autonomy
	if effMode, err := resolveEffectiveTaskAutonomyMode(cfg, sess, reqMode); err == nil {
		effAutonomy.Mode = effMode
		if effMode == config.AutonomyModeAdvisory {
			effAutonomy.AllowWrites = false
		}
	} else {
		// Fail closed as Read-only when persisted or requested autonomy metadata is invalid.
		effAutonomy.Mode = config.AutonomyModeAdvisory
		effAutonomy.AllowWrites = false
	}
	return config.ExplainAutonomyPolicy(effAutonomy) + " | Git: " + config.ExplainEffectiveGitPolicy()
}

func (tc *tasksCoordinator) planTask(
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
		return nil, errors.New("task_id is required for action=plan")
	}
	if req.ExpectedRevision == 0 {
		return nil, fmt.Errorf("%w: expected_revision (> 0) is required for optimistic CAS task plan", collab.ErrTaskRevisionMismatch)
	}

	effectiveMode, err := resolveEffectiveTaskAutonomyMode(tc.cfg, sess, req.AutonomyMode)
	if err != nil {
		return nil, err
	}

	return tc.withIdempotencyInFlight(ctx, auditID, req, func(opKey, idempFP string) (*transport.TasksResponse, error) {
		preCS, err := tc.loadAndLazyIngest(auditID, sess)
		if err != nil {
			return nil, err
		}
		if replayedTask, ok, rerr := checkTasksReplayOp(preCS, opKey, idempFP, req.IdempotencyKey); rerr != nil {
			return nil, rerr
		} else if ok {
			var planOut *types.TaskExecutionPlan
			var activeOut *types.TaskExecutionAttempt
			var confReq bool
			if replayedTask.ActiveExecution != nil {
				cp := types.CloneTaskExecutionAttempt(*replayedTask.ActiveExecution)
				activeOut = &cp
				confReq = cp.ConfirmationRequired
				planOut = &types.TaskExecutionPlan{
					AttemptID:            cp.AttemptID,
					TaskID:               cp.TaskID,
					TaskRevision:         cp.TaskRevision,
					Summary:              strings.TrimSpace(req.Reason),
					TargetPaths:          types.CloneStringSlice(cp.TargetFiles),
					Edits:                types.CloneFileEditOps(cp.Edits),
					VerifyCommandIDs:     types.CloneStringSlice(cp.VerifyCommandIDs),
					ConsequentialReasons: types.CloneStringSlice(cp.ConsequentialReasons),
					RequiresConfirmation: cp.ConfirmationRequired,
					CreatedAt:            cp.StartedAt,
				}
			}
			return buildExecTasksResponse(auditID, preCS, replayedTask, detailMode, true, nil, planOut, activeOut, confReq, nil), nil
		}

		if preCS.ActiveAttempt != nil {
			return nil, fmt.Errorf("%w: audit %s has active collaboration attempt %s (%s)", session.ErrCollabAttemptActive, auditID, preCS.ActiveAttempt.AttemptID, preCS.ActiveAttempt.Kind)
		}
		preIdx := findTaskIdxByID(preCS.Tasks, taskID)
		if preIdx < 0 {
			return nil, fmt.Errorf("improvement task %q not found in audit %s", taskID, auditID)
		}
		preTask := preCS.Tasks[preIdx]
		if preTask.Revision != req.ExpectedRevision {
			return nil, fmt.Errorf("%w: task %s has revision %d, expected %d", collab.ErrTaskRevisionMismatch, preTask.ID, preTask.Revision, req.ExpectedRevision)
		}
		if !isExecutableTaskStatus(preTask.Status) {
			return nil, fmt.Errorf("task %s status %s does not permit execution planning", preTask.ID, preTask.Status)
		}
		if preTask.ActiveExecution != nil {
			switch preTask.ActiveExecution.Status {
			case types.TaskExecPromotionInterrupted:
				return nil, fmt.Errorf("%w: task %s has interrupted promotion (%s); rollback or reconcile before planning", session.ErrWorkspaceLeaseQuarantined, preTask.ID, preTask.ActiveExecution.Status)
			case types.TaskExecPromoting:
				return nil, fmt.Errorf("%w: task %s has active promotion in progress (%s); rollback or reconcile before planning", session.ErrWorkspaceLeaseBusy, preTask.ID, preTask.ActiveExecution.Status)
			}
		}

		ws := session.ResolveSessionWorkspace(sess)
		if ws == "" {
			return nil, fmt.Errorf("audit %s has no workspace_path for task planning", auditID)
		}
		sessionsDir := tc.effectiveSessionsDir()
		if err := config.ValidateNoWorkspaceStoreOverlap(ws, sessionsDir); err != nil {
			return nil, err
		}
		sb, _, trustedCmds, warnings, err := buildStrictWorkspaceSandboxForTasks(ws, tc.cfg)
		if err != nil {
			return nil, err
		}

		normEdits, targetPaths, err := sandbox.ValidateAndNormalizeFileEdits(sb, req.Edits)
		if err != nil {
			return nil, err
		}
		baseManifestSHA, stagedPatchSHA, _, _, err := sandbox.ComputeBaseManifestAndStagedPatchSHA(sb, normEdits)
		if err != nil {
			return nil, err
		}

		verifyCmdIDs := normalizeCommandIDList(req.VerifyCommandIDs)
		if len(verifyCmdIDs) == 0 {
			verifyCmdIDs = normalizeCommandIDList(preTask.VerifyCommandIDs)
		}
		if err := validateRequestedCommandIDs(verifyCmdIDs, trustedCmds); err != nil {
			return nil, err
		}

		consequentialReasons := detectConsequentialOperationsWithRestricted(normEdits, targetPaths, preTask.AffectedFiles, tc.cfg.Autonomy.RequireConfirmationFor, tc.cfg.Autonomy.RestrictedPaths)
		attemptID, err := newExecutionAttemptID()
		if err != nil {
			return nil, err
		}

		var (
			updatedTask *types.ImprovementTask
			planOut     *types.TaskExecutionPlan
			attemptOut  *types.TaskExecutionAttempt
			replayed    bool
		)
		updatedCS, err := tc.collab.UpdateTxCAS(auditID, preCS.Revision, func(st *persistence.CollabState) error {
			if err := ensureLiveSessionInStore(tc.store, auditID); err != nil {
				return err
			}
			if replayT, ok, rerr := checkTasksReplayOp(st, opKey, idempFP, req.IdempotencyKey); rerr != nil {
				return rerr
			} else if ok {
				updatedTask = replayT
				if replayT.ActiveExecution != nil {
					cp := types.CloneTaskExecutionAttempt(*replayT.ActiveExecution)
					attemptOut = &cp
					planOut = &types.TaskExecutionPlan{
						AttemptID:            cp.AttemptID,
						TaskID:               cp.TaskID,
						TaskRevision:         cp.TaskRevision,
						Summary:              strings.TrimSpace(req.Reason),
						TargetPaths:          types.CloneStringSlice(cp.TargetFiles),
						Edits:                types.CloneFileEditOps(cp.Edits),
						VerifyCommandIDs:     types.CloneStringSlice(cp.VerifyCommandIDs),
						ConsequentialReasons: types.CloneStringSlice(cp.ConsequentialReasons),
						RequiresConfirmation: cp.ConfirmationRequired,
						CreatedAt:            cp.StartedAt,
					}
				}
				replayed = true
				return nil
			}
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
			if !isExecutableTaskStatus(t.Status) {
				return fmt.Errorf("task %s status %s does not permit execution planning", t.ID, t.Status)
			}
			if t.ActiveExecution != nil {
				switch t.ActiveExecution.Status {
				case types.TaskExecPromotionInterrupted:
					return fmt.Errorf("%w: task %s has interrupted promotion (%s); rollback or reconcile before planning", session.ErrWorkspaceLeaseQuarantined, t.ID, t.ActiveExecution.Status)
				case types.TaskExecPromoting:
					return fmt.Errorf("%w: task %s has active promotion in progress (%s); rollback or reconcile before planning", session.ErrWorkspaceLeaseBusy, t.ID, t.ActiveExecution.Status)
				}
			}

			now := time.Now().UTC()
			t.Revision++
			t.UpdatedAt = now
			confRequired := len(consequentialReasons) > 0
			attempt := types.TaskExecutionAttempt{
				AttemptID:              attemptID,
				TaskID:                 t.ID,
				TaskRevision:           int(t.Revision),
				AutonomyMode:           effectiveMode,
				Status:                 types.TaskExecPlanned,
				BaseManifestSHA256:     baseManifestSHA,
				StagedPatchSHA256:      stagedPatchSHA,
				TargetFiles:            slices.Clone(targetPaths),
				Edits:                  types.CloneFileEditOps(normEdits),
				VerifyCommandIDs:       slices.Clone(verifyCmdIDs),
				MaxDiagnosisIterations: req.MaxDiagnosisIterations,
				ConsequentialReasons:   slices.Clone(consequentialReasons),
				ConfirmationRequired:   confRequired,
				StartedAt:              now,
				UpdatedAt:              now,
			}
			t.ActiveExecution = &attempt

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
			cpAttempt := types.CloneTaskExecutionAttempt(attempt)
			attemptOut = &cpAttempt
			planOut = &types.TaskExecutionPlan{
				AttemptID:            attemptID,
				TaskID:               t.ID,
				TaskRevision:         int(t.Revision),
				Summary:              strings.TrimSpace(req.Reason),
				TargetPaths:          slices.Clone(targetPaths),
				Edits:                types.CloneFileEditOps(normEdits),
				VerifyCommandIDs:     slices.Clone(verifyCmdIDs),
				ConsequentialReasons: slices.Clone(consequentialReasons),
				RequiresConfirmation: confRequired,
				CreatedAt:            now,
			}
			return nil
		})
		if err != nil {
			return nil, err
		}

		confReq := attemptOut != nil && attemptOut.ConfirmationRequired
		return buildExecTasksResponse(auditID, updatedCS, updatedTask, detailMode, replayed, warnings, planOut, attemptOut, confReq, nil), nil
	})
}

func (tc *tasksCoordinator) executeTask(
	ctx context.Context,
	auditID string,
	sess *persistence.Session,
	req transport.TasksRequest,
	detailMode string,
) (*transport.TasksResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.TaskID) == "" {
		return nil, errors.New("task_id is required for action=execute")
	}
	if req.ExpectedRevision == 0 {
		return nil, fmt.Errorf("%w: expected_revision (> 0) is required for optimistic CAS task execute", collab.ErrTaskRevisionMismatch)
	}
	return tc.withIdempotencyInFlight(ctx, auditID, req, func(opKey, idempFP string) (*transport.TasksResponse, error) {
		return tc.executeTaskAttempt(ctx, auditID, sess, req, detailMode, opKey, idempFP, false)
	})
}

func (tc *tasksCoordinator) resumeTask(
	ctx context.Context,
	auditID string,
	sess *persistence.Session,
	req transport.TasksRequest,
	detailMode string,
) (*transport.TasksResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.TaskID) == "" {
		return nil, errors.New("task_id is required for action=resume")
	}
	return tc.withIdempotencyInFlight(ctx, auditID, req, func(opKey, idempFP string) (*transport.TasksResponse, error) {
		return tc.executeTaskAttempt(ctx, auditID, sess, req, detailMode, opKey, idempFP, true)
	})
}

func (tc *tasksCoordinator) pauseTask(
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
		return nil, errors.New("task_id is required for action=pause")
	}
	if req.ExpectedRevision == 0 {
		return nil, fmt.Errorf("%w: expected_revision (> 0) is required for optimistic CAS task pause", collab.ErrTaskRevisionMismatch)
	}

	return tc.withIdempotencyInFlight(ctx, auditID, req, func(opKey, idempFP string) (*transport.TasksResponse, error) {
		wsHash, werr := resolveTaskWorkspaceHashStrict(sess, "pause")
		if werr != nil {
			return nil, werr
		}
		execLease := tc.effectiveExecLeaseStore()

		var (
			updatedTask   *types.ImprovementTask
			pausedAttempt *types.TaskExecutionAttempt
			replayed      bool
		)
		updatedCS, err := tc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
			if err := ensureLiveSessionInStore(tc.store, auditID); err != nil {
				return err
			}
			if replayT, ok, rerr := checkTasksReplayOp(st, opKey, idempFP, req.IdempotencyKey); rerr != nil {
				return rerr
			} else if ok {
				updatedTask = replayT
				if replayT.ActiveExecution != nil {
					cp := types.CloneTaskExecutionAttempt(*replayT.ActiveExecution)
					pausedAttempt = &cp
				}
				replayed = true
				return nil
			}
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
			if t.ActiveExecution == nil {
				return fmt.Errorf("task %s has no active execution attempt to pause", t.ID)
			}
			ae := t.ActiveExecution
			if reqAtt := strings.TrimSpace(req.AttemptID); reqAtt != "" && ae.AttemptID != reqAtt {
				return fmt.Errorf("task %s active execution attempt_id %q does not match requested %q", t.ID, ae.AttemptID, reqAtt)
			}
			if ae.Status == types.TaskExecPromoting || ae.Status == types.TaskExecPromotionInterrupted ||
				(ae.PromotionIntent != nil && ae.PromotionIntent.Status == types.PromotionIntentPromoting) {
				return fmt.Errorf("cannot pause task %s while promotion is in progress or interrupted (status=%s)", t.ID, ae.Status)
			}
			switch ae.Status {
			case types.TaskExecPlanned, types.TaskExecStaged, types.TaskExecTested, types.TaskExecAwaitingConfirmation:
			default:
				return fmt.Errorf("task %s active execution status %s cannot be paused", t.ID, ae.Status)
			}

			if err := ensureAttemptLeaseSafeForStateChange(execLease, wsHash, t.ID, ae.AttemptID, "pause"); err != nil {
				return err
			}

			now := time.Now().UTC()
			t.Revision++
			t.UpdatedAt = now
			ae.Status = types.TaskExecPaused
			ae.TaskRevision = int(t.Revision)
			ae.UpdatedAt = now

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
			cpAttempt := types.CloneTaskExecutionAttempt(*ae)
			pausedAttempt = &cpAttempt
			return nil
		})
		if err != nil {
			return nil, err
		}

		return buildExecTasksResponse(auditID, updatedCS, updatedTask, detailMode, replayed, nil, nil, pausedAttempt, false, nil), nil
	})
}

func (tc *tasksCoordinator) cancelTask(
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
		return nil, errors.New("task_id is required for action=cancel")
	}
	if req.ExpectedRevision == 0 {
		return nil, fmt.Errorf("%w: expected_revision (> 0) is required for optimistic CAS task cancel", collab.ErrTaskRevisionMismatch)
	}

	return tc.withIdempotencyInFlight(ctx, auditID, req, func(opKey, idempFP string) (*transport.TasksResponse, error) {
		wsHash, werr := resolveTaskWorkspaceHashStrict(sess, "cancel")
		if werr != nil {
			return nil, werr
		}
		execLease := tc.effectiveExecLeaseStore()

		var (
			updatedTask      *types.ImprovementTask
			cancelledAttempt *types.TaskExecutionAttempt
			cancelledAttID   string
			replayed         bool
		)
		updatedCS, err := tc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
			if err := ensureLiveSessionInStore(tc.store, auditID); err != nil {
				return err
			}
			if replayT, ok, rerr := checkTasksReplayOp(st, opKey, idempFP, req.IdempotencyKey); rerr != nil {
				return rerr
			} else if ok {
				updatedTask = replayT
				if replayT.ActiveExecution != nil {
					cp := types.CloneTaskExecutionAttempt(*replayT.ActiveExecution)
					cancelledAttempt = &cp
				}
				replayed = true
				return nil
			}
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
			if t.ActiveExecution == nil {
				return fmt.Errorf("task %s has no active execution attempt to cancel", t.ID)
			}
			ae := t.ActiveExecution
			if reqAtt := strings.TrimSpace(req.AttemptID); reqAtt != "" && ae.AttemptID != reqAtt {
				return fmt.Errorf("task %s active execution attempt_id %q does not match requested %q", t.ID, ae.AttemptID, reqAtt)
			}
			if ae.Status == types.TaskExecPromoting || ae.Status == types.TaskExecPromotionInterrupted ||
				(ae.PromotionIntent != nil && ae.PromotionIntent.Status == types.PromotionIntentPromoting) {
				return fmt.Errorf("cannot cancel task %s while promotion is in progress or interrupted (status=%s); use action=rollback instead", t.ID, ae.Status)
			}
			switch ae.Status {
			case types.TaskExecPlanned, types.TaskExecStaged, types.TaskExecTested, types.TaskExecAwaitingConfirmation, types.TaskExecPaused:
			default:
				return fmt.Errorf("task %s active execution status %s cannot be cancelled", t.ID, ae.Status)
			}

			if err := ensureAttemptLeaseSafeForStateChange(execLease, wsHash, t.ID, ae.AttemptID, "cancel"); err != nil {
				return err
			}

			now := time.Now().UTC()
			t.Revision++
			t.UpdatedAt = now
			ae.Status = types.TaskExecCancelled
			ae.TaskRevision = int(t.Revision)
			ae.UpdatedAt = now
			ae.CompletedAt = &now
			if reason := strings.TrimSpace(req.Reason); reason != "" {
				ae.LastError = redactSecretString(reason)
			} else {
				ae.LastError = "cancelled by user"
			}
			t.ExecutionHistory = append(t.ExecutionHistory, types.CloneTaskExecutionAttempt(*ae))
			cancelledAttID = ae.AttemptID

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
			cpAttempt := types.CloneTaskExecutionAttempt(*ae)
			cancelledAttempt = &cpAttempt
			return nil
		})
		if err != nil {
			return nil, err
		}

		// Best-effort cleanup of any leftover isolated staging directory (never touches live workspace).
		if !replayed && cancelledAttID != "" {
			if sessionsDir := tc.effectiveSessionsDir(); sessionsDir != "" {
				stagingRoot := filepath.Join(sessionsDir, "staging", cancelledAttID)
				ws := session.ResolveSessionWorkspace(sess)
				if ws == "" || (!pathutil.IsWithinCanonicalRoot(ws, stagingRoot) && !pathutil.IsWithinCanonicalRoot(stagingRoot, ws)) {
					_ = os.RemoveAll(stagingRoot)
				}
			}
		}

		return buildExecTasksResponse(auditID, updatedCS, updatedTask, detailMode, replayed, nil, nil, cancelledAttempt, false, nil), nil
	})
}
