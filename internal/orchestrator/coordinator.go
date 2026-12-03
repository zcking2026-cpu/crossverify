package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

type roundCoordinator struct {
	cfg            *config.Config
	store          *session.Store
	prompts        *prompts.Builder
	locks          *session.KeyedMutex
	jobs           *jobManager
	dispatcher     *roundDispatcher
	onReverifyPrep func(auditID string)
}

func newRoundCoordinator(
	cfg *config.Config,
	store *session.Store,
	promptBuilder *prompts.Builder,
	locks *session.KeyedMutex,
	jobs *jobManager,
	dispatcher *roundDispatcher,
	onReverifyPrep func(auditID string),
) *roundCoordinator {
	if cfg == nil {
		cfg = config.DefaultConfig()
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
		prompts:        promptBuilder,
		locks:          locks,
		jobs:           jobs,
		dispatcher:     dispatcher,
		onReverifyPrep: onReverifyPrep,
	}
}

type roundLaunchOptions struct {
	maxTurns              int
	reqEffort             string
	isSubstRev            bool
	triageOnly            bool
	trustedCmds           map[string]types.VerifyCommand
	requiredPathsBy       map[string][]string
	unchangedPriorBy      map[string][]string
	unchangedKnownBy      map[string]bool
	verifiedStage1By      map[string][]types.VerifiedStage1Citation
	verifiedStage1KnownBy map[string]bool
	codeRevChangedBy      map[string]bool
	artifactHashes        map[string]string
	gitCtx                *types.TrustedGitContext
	submittedOpts         []string
	candidateHash         string
	codeRevHash           string
	priorFindingsBy       map[string][]types.Finding
	pendingArchivedBy     map[string][]types.Finding
	attemptID             string
	attemptStart          time.Time
}

func buildWorkspaceSandbox(ws string, auditType types.AuditType, cfg *config.Config) (*sandbox.Sandbox, map[string]types.VerifyCommand, []string, error) {
	var trustedCmds map[string]types.VerifyCommand
	var trustWarnings []string
	if auditType != types.AuditOptionSelection {
		trustedCmds, trustWarnings = config.ResolveTrustedCommands(cfg, ws)
	}
	denyGlobs := config.ResolveProjectDenyGlobs(cfg, ws)
	sb, err := sandbox.New(ws, trustedCmds, denyGlobs)
	if err != nil {
		return nil, nil, nil, err
	}
	return sb, trustedCmds, trustWarnings, nil
}

func (rc *roundCoordinator) StartAudit(ctx context.Context, req transport.StartAuditRequest, hostClientName string) (string, *activeJob, error) {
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

	normWS, err := config.NormalizeWorkspacePath(req.WorkspacePath)
	if err != nil {
		return "", nil, err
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

	sb, trustedCmds, trustWarnings, err := buildWorkspaceSandbox(normWS, req.AuditType, rc.cfg)
	if err != nil {
		return "", nil, err
	}

	auditID, err := session.NewAuditID()
	if err != nil {
		return "", nil, err
	}
	attemptID, err := session.NewAttemptID()
	if err != nil {
		return "", nil, err
	}
	now := time.Now().UTC()
	persistedSpec := startRequestToPersistedSpec(req)
	sess := &persistence.Session{
		SchemaVersion:   persistence.CurrentSessionSchemaVersion,
		AuditID:         auditID,
		Status:          types.JobRunning,
		OwnerPID:        os.Getpid(),
		HostFamily:      hostFamily,
		AuditType:       req.AuditType,
		DeliveryMode:    req.DeliveryMode,
		WorkspacePath:   normWS,
		Request:         persistedSpec,
		ExplicitTargets: len(req.Models) > 0 || len(req.TargetFamilies) > 0,
		MaxRounds:       rc.cfg.Defaults.MaxRounds,
		ActiveAttempt:   &persistence.ActiveAttempt{AttemptID: attemptID, StartedAt: now},
		Reviewers:       map[string]*persistence.ReviewerState{},
		ReviewerOrder:   make([]string, 0, len(reviewers)),
		Warnings:        trustWarnings,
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
		sess.Reviewers[m.Alias] = &persistence.ReviewerState{Model: m}
	}
	var pendingInline *types.InlineArtifactRev
	if strings.TrimSpace(req.ArtifactText) != "" {
		rev := session.ComputeInlineRev(1, "", req.ArtifactText)
		pendingInline = &rev
	}

	allScopePaths, artifactHashes, unhashableArtifacts := hashScopeDiskArtifacts(sb, persistedSpec)
	reqPathsBy := map[string][]string{}
	for _, alias := range sess.ReviewerOrder {
		reqPathsBy[alias] = append([]string{}, allScopePaths...)
	}

	candHash := ""
	if req.AuditType == types.AuditOptionSelection {
		if h, herr := computeCandidateHash(req.Options, req.ArtifactPaths, artifactHashes, unhashableArtifacts, pendingInline); herr == nil {
			candHash = h
		} else {
			sess.Warnings = appendUniqueWarnings(sess.Warnings, "option_selection artifact hashing unavailable (caching disabled): "+herr.Error())
		}
	}

	if err := ctx.Err(); err != nil {
		return "", nil, err
	}

	// Reserve cancellable placeholder BEFORE saving JobRunning on disk so Cancel() or early
	// context cancellation can abort prep cleanly without stranding JobRunning owned by os.Getpid().
	prepCtx, prepCancel := context.WithCancel(ctx)
	placeholder := newPlaceholderJob(auditID, attemptID, "starting verification audit", prepCancel)
	if _, _, rerr := rc.jobs.Reserve(auditID, placeholder); rerr != nil {
		prepCancel()
		return "", nil, rerr
	}
	launched := false
	defer func() {
		prepCancel()
		if !launched {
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

	sysPrompt := rc.prompts.SystemPrompt(req.AuditType, sb.TrustedCommandIDs())
	userPrompt := rc.prompts.InitialUserPromptWithContext(persistedSpecToPromptInput(persistedSpec), gitCtx)

	opts := roundLaunchOptions{
		maxTurns:        resolveEffectiveMaxTurns(rc.cfg, req.AuditType, false, req.MaxTurns),
		reqEffort:       effOverride,
		isSubstRev:      false,
		trustedCmds:     trustedCmds,
		requiredPathsBy: reqPathsBy,
		artifactHashes:  artifactHashes,
		gitCtx:          gitCtx,
		submittedOpts:   optionIDs(req.Options),
		candidateHash:   candHash,
		codeRevHash:     codeRevHash,
		attemptID:       attemptID,
		attemptStart:    now,
	}

	job := rc.dispatcher.LaunchRound(sess, sb, sess.ReviewerOrder, sysPrompt, func(alias string, st *persistence.ReviewerState, priorF []types.Finding, priorFailed []types.ExecutedCommandResult) string {
		return userPrompt
	}, req.HostCommandOutputs, pendingInline, true, false, "", placeholder, opts)
	launched = true

	return auditID, job, nil
}
