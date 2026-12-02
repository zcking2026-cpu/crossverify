package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

type failedSaveState struct {
	attemptID string
	err       error
}

type Service struct {
	cfg     *config.Config
	store   *session.Store
	engines *engine.Registry
	prompts *prompts.Builder

	cancelWaitTimeout     time.Duration
	onPostRoundValidation func(auditID string)
	onReverifyPrep        func(auditID string)
	onCancelBeforeReload  func(auditID string)

	mu          sync.Mutex
	auditLocks  map[string]*sync.Mutex
	active      map[string]*activeJob
	failedSaves map[string]failedSaveState
}

func New(cfg *config.Config, store *session.Store, engines *engine.Registry, promptBuilder *prompts.Builder) *Service {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	if promptBuilder == nil {
		promptBuilder = prompts.NewBuilder(cfg.PromptsDir)
	}
	return &Service{
		cfg:         cfg,
		store:       store,
		engines:     engines,
		prompts:     promptBuilder,
		auditLocks:  map[string]*sync.Mutex{},
		active:      map[string]*activeJob{},
		failedSaves: map[string]failedSaveState{},
	}
}

func (s *Service) auditLockFor(auditID string) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.auditLocks == nil {
		s.auditLocks = map[string]*sync.Mutex{}
	}
	l, ok := s.auditLocks[auditID]
	if !ok {
		l = &sync.Mutex{}
		s.auditLocks[auditID] = l
	}
	return l
}

func (s *Service) StartAudit(ctx context.Context, req types.StartAuditRequest, hostClientName string, onProgress engine.ProgressCallback) (*types.AuditResponse, error) {
	if strings.TrimSpace(req.WorkspacePath) == "" {
		return nil, errors.New("workspace_path is required")
	}
	if strings.TrimSpace(req.Objective) == "" {
		return nil, errors.New("objective is required")
	}
	if req.AuditType == "" {
		req.AuditType = types.AuditCodeDelivery
	}
	switch req.AuditType {
	case types.AuditCodeDelivery, types.AuditDesignOrPlan, types.AuditGeneralArtifact, types.AuditOptionSelection:
	default:
		return nil, fmt.Errorf("invalid audit_type %q", req.AuditType)
	}
	if req.DeliveryMode != "" {
		req.DeliveryMode = types.DeliveryMode(strings.ToLower(strings.TrimSpace(string(req.DeliveryMode))))
		switch req.DeliveryMode {
		case types.DeliveryPreCommit, types.DeliveryCommitted:
		default:
			return nil, fmt.Errorf("invalid delivery_mode %q (allowed: pre_commit, committed)", req.DeliveryMode)
		}
	} else if req.AuditType == types.AuditCodeDelivery {
		req.DeliveryMode = types.DeliveryPreCommit
	}
	if (req.AuditType == types.AuditDesignOrPlan || req.AuditType == types.AuditGeneralArtifact) &&
		len(req.ArtifactPaths) == 0 && strings.TrimSpace(req.ArtifactText) == "" {
		return nil, fmt.Errorf("audit_type %q requires artifact_paths or artifact_text", req.AuditType)
	}
	if req.AuditType == types.AuditOptionSelection {
		cleanOpts, err := normalizeAndValidateOptions(req.Options)
		if err != nil {
			return nil, err
		}
		req.Options = cleanOpts
	}

	effOverride, err := config.ValidateReasoningEffort(req.ReasoningEffort)
	if err != nil {
		return nil, err
	}
	if err := config.ValidateOverrideMaxTurns(req.MaxTurns); err != nil {
		return nil, err
	}

	normWS, err := config.NormalizeWorkspacePath(req.WorkspacePath)
	if err != nil {
		return nil, err
	}
	hostFamily := config.DetectHostFamily(req.CallerFamily, os.Getenv("CROSSVERIFY_HOST_FAMILY"), hostClientName)
	reviewers, err := config.SelectReviewers(s.cfg, config.SelectionRequest{
		HostFamily:      hostFamily,
		Models:          req.Models,
		ReviewerCount:   req.ReviewerCount,
		TargetFamilies:  req.TargetFamilies,
		AllowSameFamily: req.AllowSameFamily,
	})
	if err != nil {
		return nil, err
	}

	var trustedCmds map[string]types.VerifyCommand
	var trustWarnings []string
	if req.AuditType != types.AuditOptionSelection {
		trustedCmds, trustWarnings = config.ResolveTrustedCommands(s.cfg, normWS)
	}
	denyGlobs := config.ResolveProjectDenyGlobs(s.cfg, normWS)
	sb, err := sandbox.New(req.WorkspacePath, trustedCmds, denyGlobs)
	if err != nil {
		return nil, err
	}

	auditID := session.NewAuditID()
	attemptID := session.NewAttemptID()
	now := time.Now().UTC()
	sess := &types.Session{
		SchemaVersion:   types.CurrentSessionSchemaVersion,
		AuditID:         auditID,
		Status:          types.JobRunning,
		OwnerPID:        os.Getpid(),
		HostFamily:      hostFamily,
		AuditType:       req.AuditType,
		DeliveryMode:    req.DeliveryMode,
		WorkspacePath:   normWS,
		Request:         req,
		ExplicitTargets: len(req.Models) > 0 || len(req.TargetFamilies) > 0,
		MaxRounds:       s.cfg.Defaults.MaxRounds,
		ActiveAttempt:   &types.ActiveAttempt{AttemptID: attemptID, StartedAt: now},
		Reviewers:       map[string]*types.ReviewerState{},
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
		sess.Reviewers[m.Alias] = &types.ReviewerState{Model: m}
	}
	var pendingInline *types.InlineArtifactRev
	if strings.TrimSpace(req.ArtifactText) != "" {
		rev := session.ComputeInlineRev(1, "", req.ArtifactText)
		pendingInline = &rev
	}

	allScopePaths, artifactHashes, unhashableArtifacts := hashScopeDiskArtifacts(sb, req)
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

	if err := s.store.ClearCancelMarker(auditID); err != nil {
		return nil, err
	}
	if err := s.store.Save(sess); err != nil {
		return nil, err
	}
	s.clearFailedSave(auditID)

	var gitCtx *types.TrustedGitContext
	codeRevHash := ""
	if req.AuditType == types.AuditCodeDelivery {
		gc := sb.CollectTrustedGitContext(ctx, req.DiffBase, req.DeliveryMode)
		gitCtx = &gc
		if h, herr := computeCodeRevHash(sb, gitCtx, req.DeliveryMode, artifactHashes, unhashableArtifacts, pendingInline); herr == nil {
			codeRevHash = h
		}
	}

	sysPrompt := s.prompts.SystemPrompt(req.AuditType, sb.TrustedCommandIDs())
	userPrompt := s.prompts.InitialUserPromptWithContext(req, gitCtx)

	opts := roundLaunchOptions{
		maxTurns:        s.resolveEffectiveMaxTurns(req.AuditType, false, req.MaxTurns),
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

	job := s.launchRound(sess, sb, sess.ReviewerOrder, sysPrompt, func(alias string, st *types.ReviewerState, priorF []types.Finding, priorFailed []types.ExecutedCommandResult) string {
		return userPrompt
	}, req.HostCommandOutputs, pendingInline, true, false, "", nil, opts)

	return s.waitForJob(ctx, auditID, job, s.clampWait(req.WaitSeconds), onProgress)
}

var errPreLaunchCancelled = errors.New("orchestrator: reverify cancelled before launch")

func (s *Service) Reverify(ctx context.Context, req types.ReverifyRequest, onProgress engine.ProgressCallback) (*types.AuditResponse, error) {
	if strings.TrimSpace(req.AuditID) == "" {
		return nil, errors.New("audit_id is required")
	}
	effOverride, err := config.ValidateReasoningEffort(req.ReasoningEffort)
	if err != nil {
		return nil, err
	}
	if err := config.ValidateOverrideMaxTurns(req.MaxTurns); err != nil {
		return nil, err
	}

	// Atomically reserve req.AuditID in s.active BEFORE loading/mutating session to prevent TOCTOU races.
	// F-012: Wire a real cancellable prepCtx into the placeholder so Cancel() during snapshot preparation
	// immediately interrupts Git/artifact prep and prevents launching the provider round.
	prepCtx, prepCancel := context.WithCancel(ctx)
	placeholder := &activeJob{
		done: make(chan struct{}),
		progress: types.ProgressSnapshot{
			AuditID:   req.AuditID,
			Status:    types.JobRunning,
			Activity:  "preparing re-verification round",
			UpdatedAt: time.Now().UTC(),
		},
	}
	placeholder.cancel = func() {
		placeholder.mu.Lock()
		placeholder.cancelled = true
		placeholder.mu.Unlock()
		prepCancel()
	}
	s.mu.Lock()
	if _, running := s.active[req.AuditID]; running {
		s.mu.Unlock()
		prepCancel()
		return nil, fmt.Errorf("audit %s is currently running; wait for completion or cancel before reverifying", req.AuditID)
	}
	failedSave, hasFailedSave := s.failedSaves[req.AuditID]
	s.active[req.AuditID] = placeholder
	s.mu.Unlock()

	launched := false
	defer func() {
		prepCancel()
		if !launched {
			s.mu.Lock()
			if s.active[req.AuditID] == placeholder {
				delete(s.active, req.AuditID)
			}
			s.mu.Unlock()
			close(placeholder.done)
		}
	}()

	abortPreLaunchCancel := func(attemptID string, attemptStart time.Time) (*types.AuditResponse, error) {
		auditLock := s.auditLockFor(req.AuditID)
		auditLock.Lock()
		defer auditLock.Unlock()

		var snapshot *types.Session
		updated, txErr := s.store.UpdateTx(req.AuditID, func(clean *types.Session, _ *session.StoreTx) error {
			nowC := time.Now().UTC()
			if attemptID != "" {
				if clean.ActiveAttempt != nil && clean.ActiveAttempt.AttemptID == attemptID && !hasAttemptRecord(clean, attemptID) {
					finalizeAttempt(clean, attemptID, attemptStart, nowC, string(types.JobCancelled), 0, "cancelled by user", types.RoundTelemetry{
						DurationMs: nowC.Sub(attemptStart).Milliseconds(),
					})
					clean.Status = types.JobCancelled
					clean.LastError = "cancelled by user"
					clean.UpdatedAt = nowC
					clean.Progress = types.ProgressSnapshot{
						AuditID:   clean.AuditID,
						Status:    types.JobCancelled,
						Round:     clean.TotalRounds,
						Activity:  "cancelled",
						UpdatedAt: nowC,
					}
					return nil
				}
				snapshot = clean
				return errTxNoChange
			}
			// Cancelled before Step A claimed an attemptID: never clobber another process's active run.
			if clean.Status == types.JobRunning {
				return fmt.Errorf("audit %s is currently running in another process (pid %d)", req.AuditID, clean.OwnerPID)
			}
			if clean.Status != types.JobCancelled {
				clean.Status = types.JobCancelled
				clean.LastError = "cancelled by user"
				clean.UpdatedAt = nowC
				clean.Progress = types.ProgressSnapshot{
					AuditID:   clean.AuditID,
					Status:    types.JobCancelled,
					Round:     clean.TotalRounds,
					Activity:  "cancelled",
					UpdatedAt: nowC,
				}
				return nil
			}
			snapshot = clean
			return errTxNoChange
		})
		if txErr != nil {
			if errors.Is(txErr, errTxNoChange) && snapshot != nil {
				if snapshot.Status != types.JobCancelled && attemptID != "" && hasAttemptRecord(snapshot, attemptID) {
					// Attempt was cancelled earlier, then superseded by a newer attempt; return cancelled view.
					resp := buildAuditResponse(snapshot)
					resp.Status = types.JobCancelled
					resp.Error = "cancelled by user"
					return resp, nil
				}
				return buildAuditResponse(snapshot), nil
			}
			return nil, fmt.Errorf("save cancelled audit %s: %w", req.AuditID, txErr)
		}
		return buildAuditResponse(updated), nil
	}

	sess, err := s.store.Load(req.AuditID)
	if err != nil {
		return nil, fmt.Errorf("load audit %s: %w", req.AuditID, err)
	}
	if sess.Status == types.JobRunning {
		if !matchesFailedSave(failedSave, hasFailedSave, sess) {
			return nil, fmt.Errorf("audit %s is currently running in another process (pid %d)", req.AuditID, sess.OwnerPID)
		}
	}

	// Validate request options and sandbox BEFORE transitioning session to JobRunning on disk.
	var validatedOpts []types.CandidateOption
	if sess.AuditType == types.AuditOptionSelection && len(req.Options) > 0 {
		cleanOpts, oerr := normalizeAndValidateOptions(req.Options)
		if oerr != nil {
			return nil, oerr
		}
		validatedOpts = cleanOpts
		req.Options = cleanOpts
	}
	var trustedCmds map[string]types.VerifyCommand
	var trustWarnings []string
	if sess.AuditType != types.AuditOptionSelection {
		trustedCmds, trustWarnings = config.ResolveTrustedCommands(s.cfg, sess.WorkspacePath)
	}
	denyGlobs := config.ResolveProjectDenyGlobs(s.cfg, sess.WorkspacePath)
	sb, err := sandbox.New(sess.Request.WorkspacePath, trustedCmds, denyGlobs)
	if err != nil {
		return nil, err
	}

	// Step A (Attempt Claim): Atomically finalize any dangling interrupted attempt, clear any stale
	// cancel marker, and persist JobRunning + ActiveAttempt inside cross-process Store.UpdateTx
	// BEFORE slow Git/artifact preparation.
	attemptID := session.NewAttemptID()
	attemptStart := time.Now().UTC()
	var priorStatus types.JobStatus

	claimSess, claimErr := func() (*types.Session, error) {
		auditLock := s.auditLockFor(req.AuditID)
		auditLock.Lock()
		defer auditLock.Unlock()

		claimed, txErr := s.store.UpdateTx(req.AuditID, func(diskSess *types.Session, tx *session.StoreTx) error {
			if placeholder.isCancelled() || prepCtx.Err() != nil {
				return errPreLaunchCancelled
			}
			if diskSess.Status == types.JobRunning && !matchesFailedSave(failedSave, hasFailedSave, diskSess) {
				return fmt.Errorf("audit %s is currently running in another process (pid %d)", req.AuditID, diskSess.OwnerPID)
			}
			priorStatus = diskSess.Status
			if matchesFailedSave(failedSave, hasFailedSave, diskSess) {
				priorStatus = types.JobInterrupted
			}
			if diskSess.ActiveAttempt != nil {
				finalizeAttempt(diskSess, diskSess.ActiveAttempt.AttemptID, diskSess.ActiveAttempt.StartedAt, attemptStart, string(types.JobInterrupted), 0, diskSess.LastError, types.RoundTelemetry{})
			}
			if err := tx.ClearCancelMarker(); err != nil {
				return err
			}
			diskSess.Status = types.JobRunning
			diskSess.OwnerPID = os.Getpid()
			diskSess.LastError = ""
			diskSess.UpdatedAt = attemptStart
			diskSess.ActiveAttempt = &types.ActiveAttempt{AttemptID: attemptID, StartedAt: attemptStart}
			diskSess.Progress = types.ProgressSnapshot{
				AuditID:   diskSess.AuditID,
				Status:    types.JobRunning,
				Round:     diskSess.TotalRounds + 1,
				Activity:  "preparing re-verification round",
				UpdatedAt: attemptStart,
			}
			return nil
		})
		if txErr != nil {
			return nil, txErr
		}
		placeholder.mu.Lock()
		placeholder.attemptID = attemptID
		placeholder.mu.Unlock()
		return claimed, nil
	}()
	if claimErr != nil {
		if errors.Is(claimErr, errPreLaunchCancelled) {
			return abortPreLaunchCancel("", attemptStart)
		}
		return nil, claimErr
	}
	s.clearFailedSave(req.AuditID)

	// Run preparation + test prep hook STRICTLY OUTSIDE locks.
	prepRes := s.prepareReverifyRound(prepCtx, claimSess, priorStatus, req, validatedOpts, sb, trustWarnings)
	if s.onReverifyPrep != nil {
		s.onReverifyPrep(claimSess.AuditID)
	}

	// Step B (Pre-Launch Commit): Atomically verify neither same-process nor cross-process
	// cancellation arrived during preparation before persisting updated Request and launching work.
	launchSess, preLaunchErr := func() (*types.Session, error) {
		auditLock := s.auditLockFor(claimSess.AuditID)
		auditLock.Lock()
		defer auditLock.Unlock()

		now := time.Now().UTC()
		return s.store.UpdateTx(claimSess.AuditID, func(freshSess *types.Session, tx *session.StoreTx) error {
			if placeholder.isCancelled() || prepCtx.Err() != nil || tx.IsCancelRequested(attemptID) ||
				freshSess.ActiveAttempt == nil || freshSess.ActiveAttempt.AttemptID != attemptID || hasAttemptRecord(freshSess, attemptID) {
				return errPreLaunchCancelled
			}
			freshSess.Status = types.JobRunning
			freshSess.OwnerPID = os.Getpid()
			freshSess.LastError = ""
			freshSess.UpdatedAt = now
			freshSess.Request = prepRes.updatedRequest
			freshSess.Warnings = prepRes.warnings
			activityMsg := fmt.Sprintf("starting re-verification round (%d reviewer(s))", len(prepRes.toRun))
			if req.TriageOnly {
				activityMsg = fmt.Sprintf("starting pre-code triage alignment round (%d reviewer(s))", len(prepRes.toRun))
			}
			freshSess.Progress = types.ProgressSnapshot{
				AuditID:   freshSess.AuditID,
				Status:    types.JobRunning,
				Round:     freshSess.TotalRounds + 1,
				Activity:  activityMsg,
				UpdatedAt: now,
			}
			return nil
		})
	}()
	if preLaunchErr != nil {
		if errors.Is(preLaunchErr, errPreLaunchCancelled) {
			return abortPreLaunchCancel(attemptID, attemptStart)
		}
		s.recordSaveErr(placeholder, claimSess.AuditID, attemptID, preLaunchErr)
		return nil, preLaunchErr
	}
	s.clearFailedSave(launchSess.AuditID)

	isSubstRev := launchSess.SubstantiveRound > 0
	sysPrompt := s.prompts.SystemPrompt(launchSess.AuditType, sb.TrustedCommandIDs())
	opts := roundLaunchOptions{
		maxTurns:              s.resolveEffectiveMaxTurns(launchSess.AuditType, isSubstRev, req.MaxTurns),
		reqEffort:             effOverride,
		isSubstRev:            isSubstRev,
		triageOnly:            req.TriageOnly,
		trustedCmds:           trustedCmds,
		requiredPathsBy:       prepRes.reqPathsBy,
		unchangedPriorBy:      prepRes.unchangedPriorBy,
		unchangedKnownBy:      prepRes.unchangedKnownBy,
		verifiedStage1By:      prepRes.verifiedStage1By,
		verifiedStage1KnownBy: prepRes.verifiedStage1KnownBy,
		codeRevChangedBy:      prepRes.codeRevChangedBy,
		artifactHashes:        prepRes.artifactHashes,
		gitCtx:                prepRes.gitCtx,
		submittedOpts:         prepRes.submittedOpts,
		candidateHash:         prepRes.candHash,
		codeRevHash:           prepRes.codeRevHash,
		priorFindingsBy:       prepRes.priorFindingsBy,
		pendingArchivedBy:     prepRes.pendingArchivedBy,
		attemptID:             attemptID,
		attemptStart:          attemptStart,
	}

	job := s.launchRound(launchSess, sb, prepRes.toRun, sysPrompt, func(alias string, st *types.ReviewerState, priorF []types.Finding, priorFailed []types.ExecutedCommandResult) string {
		allArch := append([]types.Finding{}, st.ArchivedFindings...)
		allArch = append(allArch, prepRes.pendingArchivedBy[alias]...)
		return s.prompts.ReverifyUserPromptWithDeltaHints(launchSess.Request, req, priorF, allArch, priorFailed, prepRes.inlineRev, req.ColdStart, prepRes.gitCtx, prepRes.deltaHintsBy[alias])
	}, req.HostCommandOutputs, prepRes.inlineRev, prepRes.commitInlineRev, req.ColdStart, req.AuthorResponse, placeholder, opts)
	launched = true

	return s.waitForJob(ctx, launchSess.AuditID, job, s.clampWait(req.WaitSeconds), onProgress)
}

func (s *Service) Cancel(auditID string) (*types.AuditResponse, error) {
	if strings.TrimSpace(auditID) == "" {
		return nil, errors.New("audit_id is required")
	}

	// F-003: Capture the active in-process job FIRST under s.mu BEFORE writing any cancel marker!
	s.mu.Lock()
	job, running := s.active[auditID]
	s.mu.Unlock()

	var targetAttemptID string
	if running && job != nil {
		job.mu.Lock()
		job.cancelled = true
		cancelFn := job.cancel
		targetAttemptID = job.attemptID
		job.mu.Unlock()
		if targetAttemptID != "" {
			if err := s.store.WriteCancelMarkerForAttempt(auditID, targetAttemptID); err != nil {
				return nil, err
			}
		}
		if cancelFn != nil {
			cancelFn()
		}
		waitDur := s.cancelWaitTimeout
		if waitDur <= 0 {
			waitDur = 2 * time.Second
		}
		select {
		case <-job.done:
		case <-time.After(waitDur):
		}
	}
	if s.onCancelBeforeReload != nil {
		s.onCancelBeforeReload(auditID)
	}

	auditLock := s.auditLockFor(auditID)
	auditLock.Lock()
	defer auditLock.Unlock()

	if job != nil {
		job.mu.Lock()
		saveErr := job.saveErr
		if job.attemptID != "" {
			targetAttemptID = job.attemptID
		}
		job.mu.Unlock()
		if saveErr != nil {
			return nil, fmt.Errorf("persist cancelled audit %s: %w", auditID, saveErr)
		}
	}

	s.mu.Lock()
	curActive := s.active[auditID]
	nowLocalRunning := curActive != nil
	s.mu.Unlock()

	var snapshot *types.Session
	var finalized bool
	var finalizedAttemptID string
	updated, txErr := s.store.UpdateTx(auditID, func(sess *types.Session, tx *session.StoreTx) error {
		shouldFinalize := false
		if running && job != nil {
			// Unclaimed local placeholder affects only local prep; claimed local attempts may finalize
			// on disk ONLY when disk still holds that exact targetAttemptID as JobRunning.
			if targetAttemptID != "" && sess.Status == types.JobRunning && sess.ActiveAttempt != nil && sess.ActiveAttempt.AttemptID == targetAttemptID {
				shouldFinalize = true
			}
		} else if !nowLocalRunning && (sess.Status == types.JobRunning || sess.Status == types.JobInterrupted) {
			shouldFinalize = true
		}

		if !shouldFinalize {
			snapshot = sess
			return errTxNoChange
		}

		markerAttemptID := targetAttemptID
		if markerAttemptID == "" && sess.ActiveAttempt != nil {
			markerAttemptID = sess.ActiveAttempt.AttemptID
		}
		if !nowLocalRunning || markerAttemptID != "" {
			if err := tx.WriteCancelMarker(markerAttemptID); err != nil {
				return err
			}
		}

		now := time.Now().UTC()
		sess.Status = types.JobCancelled
		sess.LastError = "cancelled by user"
		sess.UpdatedAt = now
		if sess.ActiveAttempt != nil {
			finalizedAttemptID = sess.ActiveAttempt.AttemptID
			finalizeAttempt(sess, sess.ActiveAttempt.AttemptID, sess.ActiveAttempt.StartedAt, now, string(types.JobCancelled), 0, sess.LastError, types.RoundTelemetry{
				DurationMs: now.Sub(sess.ActiveAttempt.StartedAt).Milliseconds(),
			})
		}
		sess.Progress = types.ProgressSnapshot{
			AuditID:   sess.AuditID,
			Status:    types.JobCancelled,
			Round:     sess.TotalRounds,
			Activity:  "cancelled",
			UpdatedAt: now,
		}
		finalized = true
		return nil
	})
	if txErr != nil {
		if errors.Is(txErr, errTxNoChange) && snapshot != nil {
			return buildAuditResponse(snapshot), nil
		}
		return nil, fmt.Errorf("cancel audit %s: %w", auditID, txErr)
	}
	if finalized {
		s.clearFailedSaveIfAttempt(auditID, finalizedAttemptID)
	}
	return buildAuditResponse(updated), nil
}

func (s *Service) ListModels(ctx context.Context, explicitCaller, hostClientName string) (*types.ModelsResponse, error) {
	hostFamily := config.DetectHostFamily(explicitCaller, os.Getenv("CROSSVERIFY_HOST_FAMILY"), hostClientName)

	var health engine.EngineHealth
	if eng, err := s.engines.Get("magpie-api"); err == nil {
		health = eng.Health(ctx)
	} else {
		health = engine.EngineHealth{Reachable: false, Error: err.Error()}
	}
	availSet := map[string]bool{}
	for _, id := range health.AvailableModels {
		availSet[strings.ToLower(id)] = true
	}

	out := &types.ModelsResponse{
		HostFamily:      hostFamily,
		DefaultCount:    s.cfg.Defaults.ReviewerCount,
		DefaultReverify: s.cfg.Defaults.ReverifyScope,
		MagpieReachable: health.Reachable,
		MagpieError:     health.Error,
		Models:          make([]types.ModelStatusInfo, 0, len(s.cfg.Models)),
	}
	for _, m := range s.cfg.Models {
		same := hostFamily != "" && strings.EqualFold(m.Family, hostFamily)
		eligible := s.cfg.Defaults.AllowSameFamily || (hostFamily != "" && !same)
		out.Models = append(out.Models, types.ModelStatusInfo{
			Alias:              m.Alias,
			Family:             m.Family,
			Engine:             m.Engine,
			Model:              m.Model,
			APIFormat:          m.APIFormat,
			Eligible:           eligible,
			ExcludedSameFamily: same,
			PresentInMagpie:    availSet[strings.ToLower(m.Model)],
		})
	}
	return out, nil
}
