package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"crossverify/internal/collab"
	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/intel"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/roles"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

type roundCoordinator struct {
	cfg            *config.Config
	store          *session.Store
	idemp          *session.IdempotencyStore
	collabStore    *session.CollabStore
	baselineStore  *session.BaselineStore
	intel          *intelCoordinator
	prompts        *prompts.Builder
	locks          *session.KeyedMutex
	jobs           *jobManager
	dispatcher     *roundDispatcher
	onReverifyPrep func(auditID string)
}

func (rc *roundCoordinator) setIntelCoordinator(ic *intelCoordinator) {
	if rc != nil {
		rc.intel = ic
	}
}

func (rc *roundCoordinator) effectiveIntelCoordinator() *intelCoordinator {
	if rc != nil && rc.intel != nil {
		return rc.intel
	}
	sessionsDir := session.DefaultSessionsDir()
	if rc != nil && rc.store != nil {
		sessionsDir = filepath.Dir(rc.store.SessionPath("probe"))
	}
	var cfg *config.Config
	var store *session.Store
	var collabStore *session.CollabStore
	if rc != nil {
		cfg = rc.cfg
		store = rc.store
		collabStore = rc.collabStore
	}
	return newIntelCoordinator(cfg, store, collabStore, nil, nil, sessionsDir)
}

func newRoundCoordinator(
	cfg *config.Config,
	store *session.Store,
	idemp *session.IdempotencyStore,
	collabStore *session.CollabStore,
	baselineStore *session.BaselineStore,
	promptBuilder *prompts.Builder,
	locks *session.KeyedMutex,
	jobs *jobManager,
	dispatcher *roundDispatcher,
	onReverifyPrep func(auditID string),
) *roundCoordinator {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	if store != nil {
		sessionsDir := filepath.Dir(store.SessionPath("probe"))
		if idemp == nil {
			idemp = session.NewIdempotencyStore(sessionsDir)
		}
		if collabStore == nil {
			collabStore = session.NewCollabStore(sessionsDir)
		}
		if baselineStore == nil {
			baselineStore = session.NewBaselineStore(sessionsDir)
		}
	}
	if promptBuilder == nil {
		promptBuilder = prompts.NewBuilder(cfg.PromptsDir)
	}
	if locks == nil {
		locks = session.NewKeyedMutex()
	}
	if jobs == nil {
		jobs = newJobManagerWithStore(store)
	}
	return &roundCoordinator{
		cfg:            cfg,
		store:          store,
		idemp:          idemp,
		collabStore:    collabStore,
		baselineStore:  baselineStore,
		prompts:        promptBuilder,
		locks:          locks,
		jobs:           jobs,
		dispatcher:     dispatcher,
		onReverifyPrep: onReverifyPrep,
	}
}

func adoptBaselineIntoCollab(collabStore *session.CollabStore, auditID string, adopted *types.AnalysisBaseline, initialState types.CollaborationState) error {
	return adoptBaselineIntoCollabIfLive(nil, collabStore, auditID, adopted, initialState)
}

func adoptBaselineIntoCollabIfLive(store *session.Store, collabStore *session.CollabStore, auditID string, adopted *types.AnalysisBaseline, initialState types.CollaborationState) error {
	if collabStore == nil || adopted == nil {
		return nil
	}
	_, err := collabStore.UpdateTx(auditID, func(cs *persistence.CollabState) error {
		if store != nil {
			if err := ensureLiveSessionInStore(store, auditID); err != nil {
				return err
			}
		}
		if strings.TrimSpace(cs.ActiveBaselineID) == "" {
			cs.ActiveBaselineID = adopted.ID
		}
		found := false
		for _, existing := range cs.Baselines {
			if existing.ID == adopted.ID {
				found = true
				break
			}
		}
		if !found {
			cs.Baselines = append(cs.Baselines, types.CloneAnalysisBaseline(*adopted))
		}
		if cs.CollaborationState == "" && initialState != "" {
			cs.CollaborationState = initialState
		}
		return nil
	})
	return err
}

type roundLaunchOptions struct {
	maxTurns                 int
	reqEffort                string
	isSubstRev               bool
	triageOnly               bool
	operationBudgetUSD       float64
	trustedCmds              map[string]types.VerifyCommand
	sysPromptsBy             map[string]string
	requiredPathsBy          map[string][]string
	unchangedPriorBy         map[string][]string
	unchangedKnownBy         map[string]bool
	verifiedStage1By         map[string][]types.VerifiedStage1Citation
	verifiedStage1KnownBy    map[string]bool
	codeRevChangedBy         map[string]bool
	artifactHashes           map[string]string
	gitCtx                   *types.TrustedGitContext
	submittedOpts            []string
	candidateHash            string
	codeRevHash              string
	priorFindingsBy          map[string][]types.Finding
	pendingArchivedBy        map[string][]types.Finding
	expectedDenyPolicyDigest string
	egressPolicyOverride     *config.EgressPolicy
	coldStartBy              map[string]bool
	suiteCostLedger          *engine.CostLedger
	disableReviewerCommands  bool
	attemptID                string
	attemptStart             time.Time
}

func buildStrictWorkspaceSandbox(ws string, auditType types.AuditType, cfg *config.Config) (*sandbox.Sandbox, *config.ResolvedWorkspacePolicy, map[string]types.VerifyCommand, []string, error) {
	return buildStrictWorkspaceSandboxWithOptions(ws, auditType, cfg, false)
}

func buildStrictWorkspaceSandboxWithOptions(ws string, auditType types.AuditType, cfg *config.Config, disableCommands bool) (*sandbox.Sandbox, *config.ResolvedWorkspacePolicy, map[string]types.VerifyCommand, []string, error) {
	pol, err := config.ResolveWorkspacePolicyStrict(cfg, ws)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	var trustedCmds map[string]types.VerifyCommand
	var trustWarnings []string
	if auditType != types.AuditOptionSelection && !disableCommands {
		trustedCmds = pol.TrustedVerifyCommands
		_, trustWarnings = config.ResolveTrustedCommands(cfg, filepath.FromSlash(pol.CanonicalWorkspace))
	}
	sb, err := sandbox.New(filepath.FromSlash(pol.CanonicalWorkspace), trustedCmds, pol.DenyGlobs)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return sb, pol, trustedCmds, trustWarnings, nil
}

// buildStrictWorkspaceSandboxForTasks resolves strict workspace policy and trusted
// verification commands for improvement task creation, planning, execution, rollback,
// and server-owned verification. Unlike option_selection review rounds (where reviewer
// models must not run shell commands), tasks created from an option_selection or design
// decision implement real code and must be able to execute operator-trusted verify_commands.
func buildStrictWorkspaceSandboxForTasks(ws string, cfg *config.Config) (*sandbox.Sandbox, *config.ResolvedWorkspacePolicy, map[string]types.VerifyCommand, []string, error) {
	return buildStrictWorkspaceSandbox(ws, types.AuditCodeDelivery, cfg)
}

func selectAuditRoles(
	auditType types.AuditType,
	changedPaths []string,
	objective string,
	explicitRoles []string,
	reviewerCount int,
	wfPlan types.EffectiveWorkflowPlan,
	applyHints bool,
) ([]types.ReviewerRoleSpec, error) {
	baseSelected, err := roles.SelectRoles(roles.SelectionInput{
		AuditType:     auditType,
		ChangedPaths:  changedPaths,
		Objective:     objective,
		ExplicitRoles: explicitRoles,
		ReviewerCount: reviewerCount,
	})
	if err != nil {
		return nil, err
	}
	if len(explicitRoles) > 0 || !applyHints || len(wfPlan.RecommendedRoles) == 0 {
		return baseSelected, nil
	}
	hintSpecs, herr := roles.ValidateRoleIDs(wfPlan.RecommendedRoles)
	if herr != nil || len(hintSpecs) == 0 {
		return baseSelected, nil
	}
	targetCount := reviewerCount
	if targetCount < 1 {
		targetCount = 1
	}
	merged := make([]types.ReviewerRoleSpec, 0, targetCount)
	seen := make(map[types.ReviewerRoleID]bool, targetCount)
	for _, spec := range hintSpecs {
		if len(merged) >= targetCount {
			break
		}
		if seen[spec.ID] {
			continue
		}
		seen[spec.ID] = true
		merged = append(merged, spec)
	}
	for _, spec := range baseSelected {
		if len(merged) >= targetCount {
			break
		}
		if seen[spec.ID] {
			continue
		}
		seen[spec.ID] = true
		merged = append(merged, spec)
	}
	return merged, nil
}

func buildAdvisoryWorkflowGuidance(wfPlan types.EffectiveWorkflowPlan, hasExplicitWorkflowInput bool) string {
	if !hasExplicitWorkflowInput || (!wfPlan.EnableDiscovery && !wfPlan.EnableImpactAnalysis && !wfPlan.RecommendMultiModelDiscussion) {
		return ""
	}
	var bullets []string
	if wfPlan.ReasoningDepth != "" {
		bullets = append(bullets, fmt.Sprintf("- **Adaptive Reasoning Depth (%s / %s)**: Match investigation breadth to task_type=%s without expanding unrelated scope.",
			wfPlan.ReasoningDepth, wfPlan.Depth, wfPlan.TaskType))
	}
	if wfPlan.EnableDiscovery {
		mode := wfPlan.DiscoveryMode
		if mode == "" {
			mode = intel.DiscoveryModeLightweight
		}
		if !wfPlan.UseKnowledgeGraph {
			bullets = append(bullets, fmt.Sprintf("- **Proactive Discovery (%s, Advisory; static discovery scan skipped because use_knowledge_graph=false)**: Separate required omissions and confirmed defects from strongly supported, inferred, and speculative opportunities; surface non-blocking opportunities without auto-implementing.", mode))
		} else {
			bullets = append(bullets, fmt.Sprintf("- **Proactive Discovery (%s, Advisory)**: Separate required omissions and confirmed defects from strongly supported, inferred, and speculative opportunities; surface non-blocking opportunities without auto-implementing.", mode))
		}
	}
	if wfPlan.EnableImpactAnalysis {
		bullets = append(bullets, "- **System Impact Analysis (Advisory)**: Evaluate cross-module consumers, public interface contracts, test coverage gaps, requirement conflicts, and backward-compatibility risks touched by this change.")
	}
	if wfPlan.RecommendMultiModelDiscussion {
		bullets = append(bullets, "- **Multi-Model Architecture Discussion Recommended**: Use `verify_discuss` to compare competing proposals and surface trade-offs before committing to irreversible design decisions.")
	}
	return "### Advisory Workflow Guidance\n" +
		"Existing `audit_type` Gate v2.0 verification rules remain 100% authoritative; optional discovery or impact notes must never block `PASS` on their own.\n" +
		strings.Join(bullets, "\n")
}

func isEffectiveReadOnlyAutonomy(cfg *config.Config, sess *persistence.Session) bool {
	operatorMode := ""
	if cfg != nil {
		operatorMode = cfg.Autonomy.Mode
	}
	persistedMode := ""
	if sess != nil && sess.WorkflowPlan != nil {
		persistedMode = sess.WorkflowPlan.EffectiveAutonomyMode
	}
	effMode, err := intel.TightenAutonomyMode(operatorMode, persistedMode)
	if err != nil {
		// Fail closed as read-only if autonomy metadata is invalid.
		return true
	}
	return effMode == config.AutonomyModeAdvisory
}

func buildWorkspaceSandbox(ws string, auditType types.AuditType, cfg *config.Config) (*sandbox.Sandbox, map[string]types.VerifyCommand, []string, error) {
	return buildWorkspaceSandboxWithOptions(ws, auditType, cfg, false)
}

func buildWorkspaceSandboxWithOptions(ws string, auditType types.AuditType, cfg *config.Config, disableCommands bool) (*sandbox.Sandbox, map[string]types.VerifyCommand, []string, error) {
	var trustedCmds map[string]types.VerifyCommand
	var trustWarnings []string
	if auditType != types.AuditOptionSelection && !disableCommands {
		trustedCmds, trustWarnings = config.ResolveTrustedCommands(cfg, ws)
	}
	denyGlobs := config.ResolveProjectDenyGlobs(cfg, ws)
	sb, err := sandbox.New(ws, trustedCmds, denyGlobs)
	if err != nil {
		return nil, nil, nil, err
	}
	return sb, trustedCmds, trustWarnings, nil
}

func (rc *roundCoordinator) StartAudit(ctx context.Context, req transport.StartAuditRequest, hostClientName string, progressSub *progressSubscription) (string, *activeJob, error) {
	if strings.TrimSpace(req.WorkspacePath) == "" {
		return "", nil, errors.New("workspace_path is required")
	}
	if strings.TrimSpace(req.Objective) == "" {
		return "", nil, errors.New("objective is required")
	}
	if req.AuditType == "" {
		req.AuditType = types.AuditCodeDelivery
	}
	switch req.AuditType {
	case types.AuditCodeDelivery, types.AuditDesignOrPlan, types.AuditGeneralArtifact, types.AuditOptionSelection:
	default:
		return "", nil, fmt.Errorf("invalid audit_type %q", req.AuditType)
	}
	if req.DeliveryMode != "" {
		req.DeliveryMode = types.DeliveryMode(strings.ToLower(strings.TrimSpace(string(req.DeliveryMode))))
		switch req.DeliveryMode {
		case types.DeliveryPreCommit, types.DeliveryCommitted:
		default:
			return "", nil, fmt.Errorf("invalid delivery_mode %q (allowed: pre_commit, committed)", req.DeliveryMode)
		}
	} else if req.AuditType == types.AuditCodeDelivery {
		req.DeliveryMode = types.DeliveryPreCommit
	}
	if (req.AuditType == types.AuditDesignOrPlan || req.AuditType == types.AuditGeneralArtifact) &&
		len(req.ArtifactPaths) == 0 && strings.TrimSpace(req.ArtifactText) == "" {
		return "", nil, fmt.Errorf("audit_type %q requires artifact_paths or artifact_text", req.AuditType)
	}
	if req.AuditType == types.AuditOptionSelection {
		cleanOpts, err := normalizeAndValidateOptions(req.Options)
		if err != nil {
			return "", nil, err
		}
		req.Options = cleanOpts
	}

	effOverride, err := config.ValidateReasoningEffort(req.ReasoningEffort)
	if err != nil {
		return "", nil, err
	}
	if err := config.ValidateOverrideMaxTurns(req.MaxTurns); err != nil {
		return "", nil, err
	}
	if req.CostBudgetUSD < 0 || math.IsNaN(req.CostBudgetUSD) || math.IsInf(req.CostBudgetUSD, 0) {
		return "", nil, errors.New("cost_budget_usd must be a non-negative finite number")
	}
	if _, err := normalizeDetailMode(req.Detail, "full"); err != nil {
		return "", nil, err
	}
	if len(req.Roles) > 0 {
		if _, err := roles.ValidateRoleIDs(req.Roles); err != nil {
			return "", nil, err
		}
	}

	req.TaskType = types.TaskType(strings.ToUpper(strings.TrimSpace(string(req.TaskType))))
	if err := intel.ValidateTaskType(req.TaskType); err != nil {
		return "", nil, err
	}
	req.WorkflowDepth = types.WorkflowDepth(strings.ToLower(strings.TrimSpace(string(req.WorkflowDepth))))
	if err := intel.ValidateWorkflowDepth(req.WorkflowDepth); err != nil {
		return "", nil, err
	}
	req.AutonomyMode = strings.ToLower(strings.TrimSpace(req.AutonomyMode))
	if _, err := intel.TightenAutonomyMode(rc.cfg.Autonomy.Mode, req.AutonomyMode); err != nil {
		return "", nil, err
	}
	wfPlan, err := intel.PlanWorkflow(intel.WorkflowPlanInput{
		AuditType:             req.AuditType,
		Objective:             req.Objective,
		FocusPaths:            req.FocusPaths,
		TaskType:              req.TaskType,
		WorkflowDepth:         req.WorkflowDepth,
		IncludeDiscovery:      req.IncludeDiscovery,
		IncludeImpactAnalysis: req.IncludeImpactAnalysis,
		UseKnowledgeGraph:     req.UseKnowledgeGraph,
		AutonomyMode:          req.AutonomyMode,
		OperatorAutonomyMode:  rc.cfg.Autonomy.Mode,
	})
	if err != nil {
		return "", nil, err
	}
	hasExplicitWorkflowInput := req.TaskType != "" ||
		req.WorkflowDepth != "" ||
		req.IncludeDiscovery != nil ||
		req.IncludeImpactAnalysis != nil ||
		req.AutonomyMode != "" ||
		req.UseKnowledgeGraph != nil
	useRoleHints := len(req.Roles) == 0 && (req.TaskType != "" || req.WorkflowDepth != "")
	useGraph := req.UseKnowledgeGraph != nil && *req.UseKnowledgeGraph
	wfPlan.UseKnowledgeGraph = useGraph
	var workflowSkipWarning string
	if wfPlan.EnableDiscovery && !useGraph {
		const skipNote = "static discovery scan skipped because use_knowledge_graph=false (set use_knowledge_graph=true to run static project discovery)"
		if strings.TrimSpace(wfPlan.Rationale) != "" {
			wfPlan.Rationale += "; " + skipNote
		} else {
			wfPlan.Rationale = skipNote
		}
		workflowSkipWarning = skipNote
	}

	normWS, err := config.NormalizeWorkspacePath(req.WorkspacePath)
	if err != nil {
		return "", nil, err
	}
	var adoptedBaseline *types.AnalysisBaseline
	if baselineID := strings.TrimSpace(req.BaselineID); baselineID != "" {
		if rc.baselineStore == nil || rc.collabStore == nil {
			return "", nil, errors.New("baseline adoption stores unavailable")
		}
		rec, berr := rc.baselineStore.Load(baselineID)
		if berr != nil {
			return "", nil, fmt.Errorf("load baseline %q: %w", baselineID, berr)
		}
		if rec == nil {
			return "", nil, fmt.Errorf("baseline %q not found", baselineID)
		}
		if strings.TrimSpace(rec.Baseline.NormalizedWorkspacePath) != normWS {
			return "", nil, fmt.Errorf("baseline %q workspace %q does not match audit workspace %q", baselineID, rec.Baseline.NormalizedWorkspacePath, normWS)
		}
		if verr := collab.VerifyBaselineDigest(rec.Baseline); verr != nil {
			return "", nil, fmt.Errorf("verify baseline %q integrity: %w", baselineID, verr)
		}
		cp := types.CloneAnalysisBaseline(rec.Baseline)
		adoptedBaseline = &cp
	}
	hostFamily := config.DetectHostFamily(req.CallerFamily, os.Getenv("CROSSVERIFY_HOST_FAMILY"), hostClientName)
	reviewers, err := config.SelectReviewers(rc.cfg, config.SelectionRequest{
		HostFamily:      hostFamily,
		Models:          req.Models,
		ReviewerCount:   req.ReviewerCount,
		TargetFamilies:  req.TargetFamilies,
		AllowSameFamily: req.AllowSameFamily,
	})
	if err != nil {
		return "", nil, err
	}

	var (
		sb              *sandbox.Sandbox
		strictPol       *config.ResolvedWorkspacePolicy
		trustedCmds     map[string]types.VerifyCommand
		trustWarnings   []string
		egressOverride  *config.EgressPolicy
		graphDenyDigest string
	)
	disableSuiteCmds := suiteDisableReviewerCommandsFromContext(ctx)
	suiteCostLedger := suiteCostLedgerFromContext(ctx)
	disableCommands := wfPlan.EffectiveAutonomyMode == config.AutonomyModeAdvisory || disableSuiteCmds
	if useGraph {
		sb, strictPol, trustedCmds, trustWarnings, err = buildStrictWorkspaceSandboxWithOptions(normWS, req.AuditType, rc.cfg, disableCommands)
		if err != nil {
			return "", nil, err
		}
		if err := config.ValidateNoWorkspaceStoreOverlap(strictPol.CanonicalWorkspace, rc.effectiveIntelCoordinator().effectiveSessionsDir()); err != nil {
			return "", nil, err
		}
		epCopy := strictPol.EgressPolicy
		egressOverride = &epCopy
		graphDenyDigest = sb.DenyPolicyDigest()
	} else {
		sb, trustedCmds, trustWarnings, err = buildWorkspaceSandboxWithOptions(normWS, req.AuditType, rc.cfg, disableCommands)
		if err != nil {
			return "", nil, err
		}
	}

	var pendingInline *types.InlineArtifactRev
	if strings.TrimSpace(req.ArtifactText) != "" {
		rev := session.ComputeInlineRev(1, "", req.ArtifactText)
		pendingInline = &rev
	}

	initialRoles, rerr := selectAuditRoles(req.AuditType, req.FocusPaths, req.Objective, req.Roles, len(reviewers), wfPlan, useRoleHints)
	if rerr != nil {
		return "", nil, rerr
	}
	initialRoleIDs := make([]string, 0, len(initialRoles))
	for _, r := range initialRoles {
		initialRoleIDs = append(initialRoleIDs, string(r.ID))
	}

	baseSpec := startRequestToPersistedSpec(req)
	allScopePaths, artifactHashes, unhashableArtifacts := hashScopeDiskArtifacts(sb, baseSpec)

	candHash := ""
	candHashWarning := ""
	if req.AuditType == types.AuditOptionSelection {
		if h, herr := computeCandidateHash(req.Options, req.ArtifactPaths, artifactHashes, unhashableArtifacts, pendingInline); herr == nil {
			candHash = h
		} else {
			candHashWarning = "option_selection artifact hashing unavailable (caching disabled): " + herr.Error()
		}
	}

	// Pre-claim RPC context cancellation aborts cleanly BEFORE creating any session or ledger claim.
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}

	buildSession := func(auditID, attemptID string, now time.Time) (*persistence.Session, persistence.PersistedAuditSpec) {
		persistedSpec := startRequestToPersistedSpec(req)
		if len(initialRoleIDs) > 0 {
			persistedSpec.Roles = slices.Clone(initialRoleIDs)
		}
		wfPlanCopy := types.CloneEffectiveWorkflowPlan(wfPlan)
		sess := &persistence.Session{
			SchemaVersion:                persistence.CurrentSessionSchemaVersion,
			AuditID:                      auditID,
			Status:                       types.JobRunning,
			OwnerPID:                     os.Getpid(),
			HostFamily:                   hostFamily,
			AuditType:                    req.AuditType,
			DeliveryMode:                 req.DeliveryMode,
			WorkspacePath:                normWS,
			Request:                      persistedSpec,
			ExplicitTargets:              len(req.Models) > 0 || len(req.TargetFamilies) > 0,
			MaxRounds:                    rc.cfg.Defaults.MaxRounds,
			ActiveAttempt:                &persistence.ActiveAttempt{AttemptID: attemptID, StartedAt: now},
			Reviewers:                    map[string]*persistence.ReviewerState{},
			ReviewerOrder:                make([]string, 0, len(reviewers)),
			Warnings:                     slices.Clone(trustWarnings),
			WorkflowPlan:                 &wfPlanCopy,
			WorkflowPlanVersion:          wfPlanCopy.PlanVersion,
			GraphContextDenyPolicyDigest: graphDenyDigest,
			Progress: types.ProgressSnapshot{
				AuditID:   auditID,
				Status:    types.JobRunning,
				Round:     1,
				Activity:  "starting verification audit",
				UpdatedAt: now,
			},
			CreatedAt: now,
			UpdatedAt: now,
		}
		for _, m := range reviewers {
			sess.ReviewerOrder = append(sess.ReviewerOrder, m.Alias)
			sess.Reviewers[m.Alias] = &persistence.ReviewerState{
				Model:                     m,
				EvaluatedDenyPolicyDigest: graphDenyDigest,
			}
		}
		if candHashWarning != "" {
			sess.Warnings = appendUniqueWarnings(sess.Warnings, candHashWarning)
		}
		if workflowSkipWarning != "" {
			sess.Warnings = appendUniqueWarnings(sess.Warnings, workflowSkipWarning)
		}
		return sess, persistedSpec
	}

	var (
		auditID       string
		attemptID     string
		now           time.Time
		sess          *persistence.Session
		persistedSpec persistence.PersistedAuditSpec
		placeholder   *activeJob
		prepCtx       context.Context
		prepCancel    context.CancelFunc
		adoptErr      error
	)

	idempKey := strings.TrimSpace(req.IdempotencyKey)
	if idempKey != "" {
		if rc.idemp == nil {
			return "", nil, errors.New("idempotency store is not initialized")
		}
		scopeKey := normWS + "\x00verify_start\x00" + idempKey
		fp := computeStartRequestFingerprint(normWS, req)
		outcome, ierr := rc.idemp.ExecuteStartIntent(session.StartIntentParams{
			ScopeKey:      scopeKey,
			Fingerprint:   fp,
			LeaseTTL:      session.DefaultStartLeaseTTL,
			PreClaimCheck: ctx.Err,
			Alloc: func() (string, string, error) {
				aid, aerr := session.NewAuditID()
				if aerr != nil {
					return "", "", aerr
				}
				attID, ater := session.NewAttemptID()
				if ater != nil {
					return "", "", ater
				}
				return aid, attID, nil
			},
			SessionExists: rc.store.SessionExists,
			CreateSession: func(claimedAuditID, claimedAttemptID string) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				claimNow := time.Now().UTC()
				candidateSess, candidateSpec := buildSession(claimedAuditID, claimedAttemptID, claimNow)

				// Exact Claim-Commit Context Detachment (F-009, INV-8): post-claim prep is owned by
				// a background context cancellable ONLY via attempt-scoped placeholder/verify_cancel.
				pCtx, pCancel := context.WithCancel(context.Background())
				ph := newPlaceholderJob(claimedAuditID, claimedAttemptID, "starting verification audit", pCancel)
				if _, _, rerr := rc.jobs.Reserve(claimedAuditID, ph); rerr != nil {
					pCancel()
					return rerr
				}
				cleanPh := true
				defer func() {
					if cleanPh {
						pCancel()
						rc.jobs.Complete(claimedAuditID, ph)
						close(ph.done)
					}
				}()

				if err := rc.store.ClearCancelMarker(claimedAuditID); err != nil {
					return err
				}
				if err := rc.store.SaveNew(candidateSess); err != nil {
					return err
				}
				rc.jobs.ClearFailedSave(claimedAuditID)

				// Lock order: idempotency.lock -> (audit.lock released by SaveNew) -> collab.lock.
				if adoptedBaseline != nil {
					if berr := adoptBaselineIntoCollabIfLive(rc.store, rc.collabStore, claimedAuditID, adoptedBaseline, types.CollabReviewRunning); berr != nil {
						adoptErr = fmt.Errorf("adopt baseline %q into audit %s: %w", adoptedBaseline.ID, claimedAuditID, berr)
					}
				}

				cleanPh = false
				auditID = claimedAuditID
				attemptID = claimedAttemptID
				now = claimNow
				sess = candidateSess
				persistedSpec = candidateSpec
				placeholder = ph
				prepCtx = pCtx
				prepCancel = pCancel
				return nil
			},
		})
		if ierr != nil {
			if errors.Is(ierr, session.ErrIdempotencyConflict) {
				return "", nil, fmt.Errorf("IDEMPOTENCY_CONFLICT: %w", ierr)
			}
			return "", nil, ierr
		}
		if outcome.Action == session.StartActionReplay {
			active, _ := rc.jobs.GetActive(outcome.AuditID)
			progressSub.attach(active, true)
			return outcome.AuditID, active, nil
		}
	} else {
		auditID, err = session.NewAuditID()
		if err != nil {
			return "", nil, err
		}
		attemptID, err = session.NewAttemptID()
		if err != nil {
			return "", nil, err
		}
		if err := ctx.Err(); err != nil {
			return "", nil, err
		}
		now = time.Now().UTC()
		sess, persistedSpec = buildSession(auditID, attemptID, now)

		// Exact Claim-Commit Context Detachment (F-009, INV-8): post-claim prep uses background context
		// wired onto placeholder so RPC notifications/cancelled cannot abort a durable claimed attempt.
		prepCtx, prepCancel = context.WithCancel(context.Background())
		placeholder = newPlaceholderJob(auditID, attemptID, "starting verification audit", prepCancel)
		if _, _, rerr := rc.jobs.Reserve(auditID, placeholder); rerr != nil {
			prepCancel()
			return "", nil, rerr
		}
		saved := false
		defer func() {
			if !saved {
				prepCancel()
				rc.jobs.Complete(auditID, placeholder)
				close(placeholder.done)
			}
		}()

		if err := rc.store.ClearCancelMarker(auditID); err != nil {
			return "", nil, err
		}
		if err := rc.store.Save(sess); err != nil {
			return "", nil, err
		}
		rc.jobs.ClearFailedSave(auditID)
		if adoptedBaseline != nil {
			if berr := adoptBaselineIntoCollabIfLive(rc.store, rc.collabStore, auditID, adoptedBaseline, types.CollabReviewRunning); berr != nil {
				adoptErr = fmt.Errorf("adopt baseline %q into audit %s: %w", adoptedBaseline.ID, auditID, berr)
			}
		}
		saved = true
	}

	launched := false
	defer func() {
		prepCancel()
		if !launched {
			rc.jobs.Complete(auditID, placeholder)
			close(placeholder.done)
		}
	}()

	reqPathsBy := map[string][]string{}
	for _, alias := range sess.ReviewerOrder {
		reqPathsBy[alias] = append([]string{}, allScopePaths...)
	}

	abortSavedStart := func(cause error) (string, *activeJob, error) {
		if cause == nil {
			cause = context.Canceled
		}
		unlock := rc.locks.Lock(auditID)
		defer unlock()

		_, txErr := rc.store.UpdateTx(auditID, func(clean *persistence.Session, tx *session.StoreTx) error {
			if clean.ActiveAttempt == nil || clean.ActiveAttempt.AttemptID != attemptID || hasAttemptRecord(clean, attemptID) {
				return errTxNoChange
			}
			nowC := time.Now().UTC()
			if placeholder.isCancelled() || tx.IsCancelRequested(attemptID) || errors.Is(cause, context.Canceled) {
				setCancelledSessionFields(clean, attemptID, "cancelled by user", nowC)
				return nil
			}
			errMsg := cause.Error()
			finalizeAttempt(clean, attemptID, now, nowC, string(types.JobFailed), 0, errMsg, types.RoundTelemetry{
				DurationMs: nowC.Sub(now).Milliseconds(),
			})
			clean.Status = types.JobFailed
			clean.LastError = errMsg
			clean.UpdatedAt = nowC
			clean.Progress = types.ProgressSnapshot{
				AuditID:   clean.AuditID,
				Status:    types.JobFailed,
				Round:     clean.TotalRounds,
				Activity:  "failed: " + errMsg,
				UpdatedAt: nowC,
			}
			return nil
		})
		if txErr != nil && !errors.Is(txErr, errTxNoChange) {
			rc.jobs.RecordSaveErr(placeholder, auditID, attemptID, txErr)
		}
		return "", nil, cause
	}

	if adoptErr != nil {
		return abortSavedStart(adoptErr)
	}

	var gitCtx *types.TrustedGitContext
	codeRevHash := ""
	if req.AuditType == types.AuditCodeDelivery {
		gc := sb.CollectTrustedGitContext(prepCtx, req.DiffBase, req.DeliveryMode)
		if err := prepCtx.Err(); err != nil {
			return abortSavedStart(err)
		}
		gitCtx = &gc
		if h, herr := computeCodeRevHash(sb, gitCtx, req.DeliveryMode, artifactHashes, unhashableArtifacts, pendingInline); herr == nil {
			codeRevHash = h
		}
	}
	if err := prepCtx.Err(); err != nil {
		return abortSavedStart(err)
	}
	if placeholder.isCancelled() || rc.store.IsCancelRequestedForAttempt(auditID, attemptID) {
		return abortSavedStart(context.Canceled)
	}

	selectedRoles := initialRoles
	resolvedRoleIDs := initialRoleIDs
	if len(req.Roles) == 0 && gitCtx != nil && len(gitCtx.ChangedFiles) > 0 {
		nextRoles, rerr := selectAuditRoles(req.AuditType, gitCtx.ChangedFiles, req.Objective, req.Roles, len(sess.ReviewerOrder), wfPlan, useRoleHints)
		if rerr != nil {
			return abortSavedStart(rerr)
		}
		nextRoleIDs := make([]string, 0, len(nextRoles))
		for _, r := range nextRoles {
			nextRoleIDs = append(nextRoleIDs, string(r.ID))
		}
		selectedRoles = nextRoles
		resolvedRoleIDs = nextRoleIDs
	}
	if len(resolvedRoleIDs) > 0 && !slices.Equal(sess.Request.Roles, resolvedRoleIDs) {
		unlock := rc.locks.Lock(auditID)
		_, rtxErr := rc.store.UpdateTx(auditID, func(clean *persistence.Session, tx *session.StoreTx) error {
			if placeholder.isCancelled() || prepCtx.Err() != nil || tx.IsCancelRequested(attemptID) ||
				clean.ActiveAttempt == nil || clean.ActiveAttempt.AttemptID != attemptID || hasAttemptRecord(clean, attemptID) {
				return context.Canceled
			}
			clean.Request.Roles = slices.Clone(resolvedRoleIDs)
			return nil
		})
		unlock()
		if rtxErr != nil {
			if errors.Is(rtxErr, context.Canceled) {
				return abortSavedStart(context.Canceled)
			}
			rc.jobs.RecordSaveErr(placeholder, auditID, attemptID, rtxErr)
			return "", nil, rtxErr
		}
		sess.Request.Roles = slices.Clone(resolvedRoleIDs)
		persistedSpec.Roles = slices.Clone(resolvedRoleIDs)
	}

	var graphContext string
	var workflowDiscoveryContext string
	var workflowImpactContext string
	if useGraph && strictPol != nil {
		g, gWarns, gErr := rc.effectiveIntelCoordinator().loadOrSyncStaticGraphForAudit(prepCtx, strictPol, sb)
		if gErr != nil {
			return abortSavedStart(gErr)
		}
		graphContext = intel.BuildCompactGraphContext(sb, g, req.FocusPaths, defaultGraphContextMaxChars)
		if len(gWarns) > 0 {
			sess.Warnings = appendUniqueWarnings(sess.Warnings, gWarns...)
		}
		// Run adaptive lightweight static discovery & impact analysis directly inside
		// the audit workflow when enabled by EffectiveWorkflowPlan ($0 deterministic foundation).
		scopePaths := append([]string(nil), req.FocusPaths...)
		if len(scopePaths) == 0 && gitCtx != nil && len(gitCtx.ChangedFiles) > 0 {
			for _, cf := range gitCtx.ChangedFiles {
				if !sb.IsSensitivePath(cf) {
					scopePaths = append(scopePaths, cf)
				}
			}
		}
		if wfPlan.EnableDiscovery && g != nil {
			persps := make([]types.DiscoveryPerspective, 0, len(wfPlan.DiscoveryPerspectives))
			for _, p := range wfPlan.DiscoveryPerspectives {
				if dp := types.DiscoveryPerspective(p); dp.IsValid() {
					persps = append(persps, dp)
				}
			}
			maxItems := wfPlan.DiscoveryMaxItems
			if maxItems <= 0 {
				maxItems = 8
			}
			includeEvo := wfPlan.DiscoveryMode == intel.DiscoveryModeDeep || wfPlan.DiscoveryMode == intel.DiscoveryModeComprehensive
			if dRes, derr := intel.RunDiscovery(sb, g, intel.DiscoverOptions{
				Perspectives:          persps,
				FocusPaths:            scopePaths,
				IncludeEvolutionRisks: includeEvo,
				MaxOpportunities:      maxItems,
			}); derr == nil {
				workflowDiscoveryContext = intel.BuildCompactWorkflowDiscoveryContext(sb, dRes, 1600)
			}
		}
		if wfPlan.EnableImpactAnalysis && g != nil && (len(scopePaths) > 0 || strings.TrimSpace(req.Objective) != "") {
			impactDepth := wfPlan.ImpactMaxDepth
			if impactDepth <= 0 {
				impactDepth = 2
			}
			if impRep, ierr := intel.AnalyzeImpact(sb, g, intel.ImpactOptions{
				TargetPaths:    scopePaths,
				ProposedChange: req.Objective,
				MaxDepth:       impactDepth,
			}); ierr == nil {
				workflowImpactContext = intel.BuildCompactWorkflowImpactContext(sb, impRep, 1200)
			}
		}
	}

	sysPrompt := rc.prompts.SystemPrompt(req.AuditType, sb.TrustedCommandIDs())
	var sysPromptsBy map[string]string
	if len(selectedRoles) > 0 {
		assigned := roles.AssignRolesToReviewers(sess.ReviewerOrder, selectedRoles)
		sysPromptsBy = make(map[string]string, len(sess.ReviewerOrder))
		for _, alias := range sess.ReviewerOrder {
			if roleSpec, ok := assigned[alias]; ok {
				sysPromptsBy[alias] = rc.prompts.SystemPromptWithRole(req.AuditType, sb.TrustedCommandIDs(), roles.RenderRolePromptSection(roleSpec))
			}
		}
	}
	userPrompt := rc.prompts.InitialUserPromptWithContext(persistedSpecToPromptInput(persistedSpec), gitCtx)
	if graphContext != "" {
		userPrompt += "\n\n" + graphContext
	}
	if workflowDiscoveryContext != "" {
		userPrompt += "\n\n" + workflowDiscoveryContext
	}
	if workflowImpactContext != "" {
		userPrompt += "\n\n" + workflowImpactContext
	}
	if guidance := buildAdvisoryWorkflowGuidance(wfPlan, hasExplicitWorkflowInput); guidance != "" {
		userPrompt += "\n\n" + guidance
	}

	opts := roundLaunchOptions{
		maxTurns:                 resolveEffectiveMaxTurns(rc.cfg, req.AuditType, false, req.MaxTurns),
		reqEffort:                effOverride,
		isSubstRev:               false,
		trustedCmds:              trustedCmds,
		sysPromptsBy:             sysPromptsBy,
		requiredPathsBy:          reqPathsBy,
		artifactHashes:           artifactHashes,
		gitCtx:                   gitCtx,
		submittedOpts:            optionIDs(req.Options),
		candidateHash:            candHash,
		codeRevHash:              codeRevHash,
		expectedDenyPolicyDigest: graphDenyDigest,
		egressPolicyOverride:     egressOverride,
		suiteCostLedger:          suiteCostLedger,
		disableReviewerCommands:  disableSuiteCmds,
		attemptID:                attemptID,
		attemptStart:             now,
	}

	// Subscribe caller progress callback BEFORE spawning reviewer goroutines so fast
	// early progress notifications are never dropped between LaunchRound and waitForJob.
	progressSub.attach(placeholder, false)
	job := rc.dispatcher.LaunchRound(sess, sb, sess.ReviewerOrder, sysPrompt, func(alias string, st *persistence.ReviewerState, priorF []types.Finding, priorFailed []types.ExecutedCommandResult) string {
		return userPrompt
	}, req.HostCommandOutputs, pendingInline, true, false, "", placeholder, opts)
	launched = true

	return auditID, job, nil
}
