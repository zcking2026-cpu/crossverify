package orchestrator

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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
	consequentialReasonDestructiveOps       = "destructive_operations"
	consequentialReasonIrreversibleMigr     = "irreversible_migrations"
	consequentialReasonMajorArchitecture    = "major_architectural_changes"
	consequentialReasonExternalDeploy       = "external_publication_or_deployment"
	consequentialReasonScopeExpansion       = "scope_expansion_beyond_affected_files"
	consequentialReasonRestrictedActions    = "restricted_actions"
	defaultExecutionLeaseTTLSeconds         = 300
	maxKnowledgeRefreshCASRetries           = 3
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
	if !tc.cfg.Autonomy.AllowWrites {
		return nil, errors.New("task execution denied: autonomy.allow_writes must be true in operator global config")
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

	// 4. Optional Out-of-Band Collaborative Task Pre-Approval (F-011).
	// By default in collaborative mode (once operator enables allow_writes=true), ordinary
	// scoped source edits and local tests proceed without repeated manual pre-approval prompts,
	// while consequential operations (destructive deletes, irreversible migrations, major
	// architecture changes, external publish/deploy, or scope expansion) still require
	// patch-bound `crossverify tasks confirm`. Operators who want mandatory per-task
	// pre-approval even for routine edits set `autonomy.require_task_approval: true`.
	affDigest := session.ComputeAffectedFilesDigest(targetTask.AffectedFiles)
	var approvalID string
	if effectiveMode == config.AutonomyModeCollaborative {
		requirePreApproval := tc.cfg != nil && tc.cfg.Autonomy.RequireTaskApproval != nil && *tc.cfg.Autonomy.RequireTaskApproval
		approval, aerr := execLease.FindValidTaskApproval(wsHash, auditID, targetTask.ID, int(expectedTaskRev), affDigest, time.Time{})
		if aerr != nil {
			if requirePreApproval {
				return nil, fmt.Errorf("lookup task approval: %w", aerr)
			}
		} else if approval != nil {
			approvalID = approval.ApprovalID
		}
		if requirePreApproval && approval == nil {
			return nil, fmt.Errorf("collaborative task approval required before executing task %s (rev %d): run `crossverify tasks approve --audit %s --task %s --reason \"...\"`",
				targetTask.ID, expectedTaskRev, auditID, targetTask.ID)
		}
	}

	// 5. Validate Edits & Compute Manifest/Patch SHA.
	rawEdits := req.Edits
	if len(rawEdits) == 0 && canReuseTaskAttemptID(targetTask.ActiveExecution) {
		rawEdits = targetTask.ActiveExecution.Edits
	}
	normEdits, targetPaths, err := sandbox.ValidateAndNormalizeFileEdits(sb, rawEdits)
	if err != nil {
		return nil, err
	}
	baseManifestSHA, stagedPatchSHA, preWriteHashes, expectedPostHashes, err := sandbox.ComputeBaseManifestAndStagedPatchSHA(sb, normEdits)
	if err != nil {
		return nil, err
	}

	verifyCmdIDs := normalizeCommandIDList(req.VerifyCommandIDs)
	if len(verifyCmdIDs) == 0 && canReuseTaskAttemptID(targetTask.ActiveExecution) {
		verifyCmdIDs = normalizeCommandIDList(targetTask.ActiveExecution.VerifyCommandIDs)
	}
	if len(verifyCmdIDs) == 0 {
		verifyCmdIDs = normalizeCommandIDList(targetTask.VerifyCommandIDs)
	}
	if err := validateRequestedCommandIDs(verifyCmdIDs, trustedCmds); err != nil {
		return nil, err
	}

	maxDiag := req.MaxDiagnosisIterations
	if maxDiag == 0 && targetTask.ActiveExecution != nil {
		maxDiag = targetTask.ActiveExecution.MaxDiagnosisIterations
	}
	startedAt := time.Now().UTC()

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
				cmdID, execRes.Status, execRes.ExitCode, strings.TrimSpace(execRes.Reason))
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
	consequentialReasons := detectConsequentialOperationsWithRestricted(normEdits, targetPaths, targetTask.AffectedFiles, tc.cfg.Autonomy.RequireConfirmationFor, tc.cfg.Autonomy.RestrictedPaths)

	failStagedAttempt := func(cause error) (*transport.TasksResponse, error) {
		failAt := time.Now().UTC()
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
		if _, uerr := tc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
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
			return nil
		}); uerr != nil {
			return nil, fmt.Errorf("%w (also failed persisting failed attempt: %v)", cause, uerr)
		}
		cleanupStaging()
		if rerr := execLease.ReleaseLease(wsHash, attemptID, ownerToken); rerr == nil {
			leaseReleased = true
		}
		return nil, cause
	}

	if execFailureErr != nil {
		return failStagedAttempt(execFailureErr)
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

	// 9. Revalidate approvals + Pre-Promotion Durable Intent + Verified Backup Bundle + Atomic Promotion (F-013).
	requirePreApproval := tc.cfg != nil && tc.cfg.Autonomy.RequireTaskApproval != nil && *tc.cfg.Autonomy.RequireTaskApproval
	if effectiveMode == config.AutonomyModeCollaborative && (requirePreApproval || approvalID != "") {
		reApp, rerr := execLease.FindValidTaskApproval(wsHash, auditID, targetTask.ID, int(expectedTaskRev), affDigest, time.Time{})
		if rerr != nil {
			return nil, fmt.Errorf("revalidate task approval: %w", rerr)
		}
		if reApp == nil {
			return nil, fmt.Errorf("collaborative task approval expired or invalidated before promotion for task %s (rev %d)", targetTask.ID, expectedTaskRev)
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
		t.ImplementedSnapshotSHA = implSnapSHA
		t.ImplementedSnapshotFormat = taskSnapshotFormatV2Native
		t.ImplementedFileHashes = implFileHashes
		t.ImplementedMetadataHashes = types.CloneStringMap(implMetaHashes)
		t.DriftDetected = false
		t.DriftReason = ""
		t.Revision++
		t.UpdatedAt = doneAt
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

		// Operator Autonomy Ceiling (F-011): MCP verify_tasks(rollback) cannot mutate workspace files
		// when effective autonomy is advisory or allow_writes is false; only Go-internal interactive CLI
		// operator rollback bypasses this agent write ceiling.
		if !operatorAuthorized {
			effectiveMode, err := resolveEffectiveTaskAutonomyMode(tc.cfg, sess, req.AutonomyMode)
			if err != nil {
				return nil, err
			}
			if effectiveMode == config.AutonomyModeAdvisory {
				return nil, fmt.Errorf("task rollback denied in Read-only (%q) autonomy mode: workspace writes require collaborative or autonomous mode (run `crossverify tasks rollback --audit %s --task %s` in an interactive terminal)",
					effectiveMode, auditID, taskID)
			}
			if !tc.cfg.Autonomy.AllowWrites {
				return nil, fmt.Errorf("task rollback denied: autonomy.allow_writes must be true in operator global config (run `crossverify tasks rollback --audit %s --task %s` in an interactive terminal)",
					auditID, taskID)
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
