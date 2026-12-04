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

	"crossverify/internal/config"
	"crossverify/internal/gate"
	"crossverify/internal/pathutil"
	"crossverify/internal/persistence"
	"crossverify/internal/roles"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

var (
	errPreLaunchCancelled       = errors.New("orchestrator: reverify cancelled before launch")
	errReverifyIdempotentReplay = errors.New("orchestrator: reverify idempotency replay")
)

type reverifyPrepResult struct {
	updatedRequest        persistence.PersistedAuditSpec
	warnings              []string
	inlineRev             *types.InlineArtifactRev
	commitInlineRev       bool
	artifactHashes        map[string]string
	gitCtx                *types.TrustedGitContext
	submittedOpts         []string
	candHash              string
	codeRevHash           string
	toRun                 []string
	reqPathsBy            map[string][]string
	deltaHintsBy          map[string][]string
	codeRevChangedBy      map[string]bool
	unchangedPriorBy      map[string][]string
	unchangedKnownBy      map[string]bool
	verifiedStage1By      map[string][]types.VerifiedStage1Citation
	verifiedStage1KnownBy map[string]bool
	priorFindingsBy       map[string][]types.Finding
	pendingArchivedBy     map[string][]types.Finding
}

func (rc *roundCoordinator) Reverify(ctx context.Context, req transport.ReverifyRequest) (string, *activeJob, *transport.AuditResponse, error) {
	if strings.TrimSpace(req.AuditID) == "" {
		return "", nil, nil, errors.New("audit_id is required")
	}
	effOverride, err := config.ValidateReasoningEffort(req.ReasoningEffort)
	if err != nil {
		return "", nil, nil, err
	}
	if err := config.ValidateOverrideMaxTurns(req.MaxTurns); err != nil {
		return "", nil, nil, err
	}
	if req.CostBudgetUSD < 0 || math.IsNaN(req.CostBudgetUSD) || math.IsInf(req.CostBudgetUSD, 0) {
		return "", nil, nil, errors.New("cost_budget_usd must be a non-negative finite number")
	}
	if _, err := normalizeDetailMode(req.Detail, "full"); err != nil {
		return "", nil, nil, err
	}

	idempKey := strings.TrimSpace(req.IdempotencyKey)
	var idempFP string
	if idempKey != "" {
		idempFP = computeReverifyRequestFingerprint(req)
	}

	// Atomically reserve req.AuditID in jobs BEFORE loading/mutating session to prevent TOCTOU races.
	// Pre-claim context tracks caller ctx ONLY until Step A claims ActiveAttempt on disk; upon claim commit
	// prep is detached onto a background context cancellable ONLY via placeholder/verify_cancel (F-009, INV-8).
	preCtx, preCancel := context.WithCancel(ctx)
	activeCancel := preCancel
	placeholder := newPlaceholderJob(req.AuditID, "", "preparing re-verification round", preCancel)
	existingJob, inFlightReplay, failedSave, hasFailedSave, err := rc.jobs.ReserveOrReplay(req.AuditID, placeholder, idempKey, idempFP)
	if err != nil {
		preCancel()
		if idempKey != "" {
			if preSess, lerr := rc.store.Load(req.AuditID); lerr == nil && preSess != nil {
				if rec, ok := preSess.ReverifyReceipts[idempKey]; ok {
					if rec.RequestFingerprint != idempFP {
						return "", nil, nil, fmt.Errorf("IDEMPOTENCY_CONFLICT: reverify idempotency_key %q already committed with different parameters", idempKey)
					}
					if curActive, okActive := rc.jobs.GetActive(req.AuditID); okActive && curActive != nil && curActive.attempt() == rec.AttemptID {
						return req.AuditID, curActive, nil, nil
					}
					return req.AuditID, nil, buildAuditResponse(preSess), nil
				}
			}
		}
		return "", nil, nil, err
	}
	if inFlightReplay && existingJob != nil {
		preCancel()
		return req.AuditID, existingJob, nil, nil
	}

	launched := false
	defer func() {
		activeCancel()
		if !launched {
			rc.jobs.Complete(req.AuditID, placeholder)
			close(placeholder.done)
		}
	}()

	abortPreLaunchCancel := func(attemptID string, attemptStart time.Time) (*transport.AuditResponse, error) {
		if attemptID == "" {
			// Cancelled before Step A claimed an attempt on disk: return a read-only cancelled view
			// without opening UpdateTx or mutating persisted disk state.
			clean, lerr := rc.store.Load(req.AuditID)
			if lerr != nil {
				return nil, fmt.Errorf("load audit %s during cancellation: %w", req.AuditID, lerr)
			}
			resp := buildAuditResponse(clean)
			resp.Status = types.JobCancelled
			resp.Error = "cancelled by user"
			return resp, nil
		}

		unlock := rc.locks.Lock(req.AuditID)
		defer unlock()

		var snapshot *persistence.Session
		updated, txErr := rc.store.UpdateTx(req.AuditID, func(clean *persistence.Session, _ *session.StoreTx) error {
			nowC := time.Now().UTC()
			if clean.ActiveAttempt != nil && clean.ActiveAttempt.AttemptID == attemptID && !hasAttemptRecord(clean, attemptID) {
				setCancelledSessionFields(clean, attemptID, "cancelled by user", nowC)
				return nil
			}
			snapshot = clean
			return errTxNoChange
		})
		if txErr != nil {
			if errors.Is(txErr, errTxNoChange) && snapshot != nil {
				if snapshot.Status != types.JobCancelled && hasAttemptRecord(snapshot, attemptID) {
					// Attempt was cancelled earlier, then superseded by a newer attempt; return cancelled view.
					resp := buildAuditResponse(snapshot)
					resp.Status = types.JobCancelled
					resp.Error = "cancelled by user"
					return resp, nil
				}
				return buildAuditResponse(snapshot), nil
			}
			rc.jobs.RecordSaveErr(placeholder, req.AuditID, attemptID, txErr)
			return nil, fmt.Errorf("save cancelled audit %s: %w", req.AuditID, txErr)
		}
		rc.jobs.ClearFailedSaveIfAttempt(req.AuditID, attemptID)
		return buildAuditResponse(updated), nil
	}

	sess, err := rc.store.Load(req.AuditID)
	if err != nil {
		return "", nil, nil, fmt.Errorf("load audit %s: %w", req.AuditID, err)
	}
	if sess.Status == types.JobRunning {
		if !matchesFailedSave(failedSave, hasFailedSave, sess) {
			return "", nil, nil, fmt.Errorf("audit %s is currently running in another process (pid %d)", req.AuditID, sess.OwnerPID)
		}
	}

	// Validate request options and sandbox BEFORE transitioning session to JobRunning on disk.
	var validatedOpts []types.CandidateOption
	if sess.AuditType == types.AuditOptionSelection && len(req.Options) > 0 {
		cleanOpts, oerr := normalizeAndValidateOptions(req.Options)
		if oerr != nil {
			return "", nil, nil, oerr
		}
		validatedOpts = cleanOpts
		req.Options = cleanOpts
	}
	ws := session.ResolveSessionWorkspace(sess)
	sb, trustedCmds, trustWarnings, err := buildWorkspaceSandbox(ws, sess.AuditType, rc.cfg)
	if err != nil {
		return "", nil, nil, err
	}

	// Step A (Attempt Claim): Atomically finalize any dangling interrupted attempt, clear any stale
	// cancel marker, and persist JobRunning + ActiveAttempt inside cross-process Store.UpdateTx
	// BEFORE slow Git/artifact preparation.
	attemptID, err := session.NewAttemptID()
	if err != nil {
		return "", nil, nil, err
	}
	attemptStart := time.Now().UTC()
	var priorStatus types.JobStatus
	var interruptedAttemptID string

	claimSess, claimErr := func() (*persistence.Session, error) {
		unlock := rc.locks.Lock(req.AuditID)
		defer unlock()

		claimed, txErr := rc.store.UpdateTx(req.AuditID, func(diskSess *persistence.Session, tx *session.StoreTx) error {
			if idempKey != "" {
				if existing, ok := diskSess.ReverifyReceipts[idempKey]; ok {
					if existing.RequestFingerprint != idempFP {
						return fmt.Errorf("IDEMPOTENCY_CONFLICT: reverify idempotency_key %q already committed with different parameters", idempKey)
					}
					return errReverifyIdempotentReplay
				}
			}
			if placeholder.isCancelled() || preCtx.Err() != nil {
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
				interruptedAttemptID = diskSess.ActiveAttempt.AttemptID
				finalizeAttempt(diskSess, interruptedAttemptID, diskSess.ActiveAttempt.StartedAt, attemptStart, string(types.JobInterrupted), 0, diskSess.LastError, types.RoundTelemetry{})
			}
			if err := tx.ClearCancelMarker(); err != nil {
				return err
			}
			diskSess.Status = types.JobRunning
			diskSess.OwnerPID = os.Getpid()
			diskSess.LastError = ""
			diskSess.UpdatedAt = attemptStart
			diskSess.ActiveAttempt = &persistence.ActiveAttempt{AttemptID: attemptID, StartedAt: attemptStart}
			if idempKey != "" {
				if diskSess.ReverifyReceipts == nil {
					diskSess.ReverifyReceipts = map[string]types.OpReceipt{}
				}
				diskSess.ReverifyReceipts[idempKey] = types.OpReceipt{
					Key:                idempKey,
					RequestFingerprint: idempFP,
					ResourceID:         req.AuditID,
					AttemptID:          attemptID,
					Round:              diskSess.TotalRounds + 1,
					Status:             "claimed",
					RecordedAt:         attemptStart,
				}
				diskSess.ReverifyReceipts = pruneOpReceipts(diskSess.ReverifyReceipts, attemptStart)
			}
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
		placeholder.setAttemptID(attemptID)
		return claimed, nil
	}()
	if claimErr != nil {
		if errors.Is(claimErr, errReverifyIdempotentReplay) {
			return req.AuditID, nil, nil, nil
		}
		if errors.Is(claimErr, errPreLaunchCancelled) {
			resp, cerr := abortPreLaunchCancel("", attemptStart)
			return req.AuditID, nil, resp, cerr
		}
		return "", nil, nil, claimErr
	}
	rc.jobs.ClearFailedSave(req.AuditID)

	// Recover any orphaned cost reservations for the inline-interrupted attempt strictly
	// OUTSIDE rc.locks and store.UpdateTx so lock ordering never nests.
	if rc.collabStore != nil && interruptedAttemptID != "" {
		if _, _, rerr := rc.collabStore.RecoverInterruptedBudget(req.AuditID, false, interruptedAttemptID); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			unlock := rc.locks.Lock(req.AuditID)
			_, _ = rc.store.UpdateTx(req.AuditID, func(clean *persistence.Session, _ *session.StoreTx) error {
				if clean.ActiveAttempt == nil || clean.ActiveAttempt.AttemptID != attemptID || hasAttemptRecord(clean, attemptID) {
					return errTxNoChange
				}
				nowF := time.Now().UTC()
				finalizeAttempt(clean, attemptID, attemptStart, nowF, string(types.JobFailed), 0, rerr.Error(), types.RoundTelemetry{})
				clean.Status = types.JobFailed
				clean.LastError = rerr.Error()
				clean.UpdatedAt = nowF
				return nil
			})
			unlock()
			return "", nil, nil, fmt.Errorf("recover interrupted budget %s: %w", req.AuditID, rerr)
		}
	}

	// Exact Claim-Commit Context Detachment (F-009, INV-8): Step A committed the durable claim; detach
	// preparation and Step B from RPC ctx onto a background context owned by placeholder/attemptID.
	prepCtx, prepCancel := context.WithCancel(context.Background())
	if placeholder.attachPrepCancel(attemptID, prepCancel) {
		prepCancel()
	}
	preCancel()
	activeCancel = prepCancel

	// Run preparation + test prep hook STRICTLY OUTSIDE locks.
	prepRes := rc.prepareReverifyRound(prepCtx, claimSess, priorStatus, req, validatedOpts, sb, trustWarnings)
	if rc.onReverifyPrep != nil {
		rc.onReverifyPrep(claimSess.AuditID)
	}

	// Step B (Pre-Launch Commit): Atomically verify neither same-process nor cross-process
	// cancellation arrived during preparation before persisting updated Request and launching work.
	launchSess, preLaunchErr := func() (*persistence.Session, error) {
		unlock := rc.locks.Lock(claimSess.AuditID)
		defer unlock()

		now := time.Now().UTC()
		return rc.store.UpdateTx(claimSess.AuditID, func(freshSess *persistence.Session, tx *session.StoreTx) error {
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
			resp, cerr := abortPreLaunchCancel(attemptID, attemptStart)
			return req.AuditID, nil, resp, cerr
		}
		rc.jobs.RecordSaveErr(placeholder, claimSess.AuditID, attemptID, preLaunchErr)
		return "", nil, nil, preLaunchErr
	}
	rc.jobs.ClearFailedSave(launchSess.AuditID)

	isSubstRev := launchSess.SubstantiveRound > 0
	sysPrompt := rc.prompts.SystemPrompt(launchSess.AuditType, sb.TrustedCommandIDs())
	var sysPromptsBy map[string]string
	if len(launchSess.Request.Roles) > 0 {
		if roleSpecs, rerr := roles.ValidateRoleIDs(launchSess.Request.Roles); rerr == nil && len(roleSpecs) > 0 {
			assigned := roles.AssignRolesToReviewers(launchSess.ReviewerOrder, roleSpecs)
			sysPromptsBy = make(map[string]string, len(launchSess.ReviewerOrder))
			for _, alias := range launchSess.ReviewerOrder {
				if spec, ok := assigned[alias]; ok {
					sysPromptsBy[alias] = rc.prompts.SystemPromptWithRole(launchSess.AuditType, sb.TrustedCommandIDs(), roles.RenderRolePromptSection(spec))
				}
			}
		}
	}
	opts := roundLaunchOptions{
		maxTurns:              resolveEffectiveMaxTurns(rc.cfg, launchSess.AuditType, isSubstRev, req.MaxTurns),
		reqEffort:             effOverride,
		isSubstRev:            isSubstRev,
		triageOnly:            req.TriageOnly,
		operationBudgetUSD:    req.CostBudgetUSD,
		trustedCmds:           trustedCmds,
		sysPromptsBy:          sysPromptsBy,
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

	job := rc.dispatcher.LaunchRound(launchSess, sb, prepRes.toRun, sysPrompt, func(alias string, st *persistence.ReviewerState, priorF []types.Finding, priorFailed []types.ExecutedCommandResult) string {
		allArch := append([]types.Finding{}, st.ArchivedFindings...)
		allArch = append(allArch, prepRes.pendingArchivedBy[alias]...)
		return rc.prompts.ReverifyUserPromptWithDeltaHints(persistedSpecToPromptInput(launchSess.Request), reverifyRequestToPromptInput(req), priorF, allArch, priorFailed, prepRes.inlineRev, req.ColdStart, prepRes.gitCtx, prepRes.deltaHintsBy[alias])
	}, req.HostCommandOutputs, prepRes.inlineRev, prepRes.commitInlineRev, req.ColdStart, req.AuthorResponse, placeholder, opts)
	launched = true

	return launchSess.AuditID, job, nil, nil
}

func (rc *roundCoordinator) prepareReverifyRound(
	prepCtx context.Context,
	sess *persistence.Session,
	priorStatus types.JobStatus,
	req transport.ReverifyRequest,
	validatedOpts []types.CandidateOption,
	sb *sandbox.Sandbox,
	trustWarnings []string,
) *reverifyPrepResult {
	updatedReq := sess.Request
	warnings := append([]string{}, trustWarnings...)

	// Compare inline artifact against the last COMPLETED round's revision; only persist into sess.InlineRevs upon completion.
	var inlineRev *types.InlineArtifactRev
	commitInlineRev := false
	if strings.TrimSpace(req.ArtifactText) != "" {
		prevText := ""
		if len(sess.InlineRevs) > 0 {
			prevText = sess.InlineRevs[len(sess.InlineRevs)-1].Text
		}
		rev := session.ComputeInlineRev(sess.TotalRounds+1, prevText, req.ArtifactText)
		inlineRev = &rev
		commitInlineRev = true
	} else if len(sess.InlineRevs) > 0 {
		prev := sess.InlineRevs[len(sess.InlineRevs)-1]
		rev := types.InlineArtifactRev{
			Round:   sess.TotalRounds + 1,
			SHA256:  prev.SHA256,
			Changed: false,
			Text:    prev.Text,
		}
		inlineRev = &rev
	} else if strings.TrimSpace(updatedReq.ArtifactText) != "" {
		// Interrupted Round 1 retry where initial inline text was never committed yet.
		rev := session.ComputeInlineRev(1, "", updatedReq.ArtifactText)
		inlineRev = &rev
		commitInlineRev = true
	}
	if len(req.ArtifactPaths) > 0 {
		updatedReq.ArtifactPaths = req.ArtifactPaths
	}
	if len(validatedOpts) > 0 {
		updatedReq.Options = validatedOpts
	}
	if req.CostBudgetUSD > 0 && updatedReq.CostBudgetUSD <= 0 {
		updatedReq.CostBudgetUSD = req.CostBudgetUSD
	}

	allScopePaths, artifactHashes, unhashableArtifacts := hashScopeDiskArtifacts(sb, updatedReq)
	activeOpts := updatedReq.Options
	candHash := ""
	candHashUncacheable := false
	if sess.AuditType == types.AuditOptionSelection {
		if h, herr := computeCandidateHash(activeOpts, updatedReq.ArtifactPaths, artifactHashes, unhashableArtifacts, inlineRev); herr == nil {
			candHash = h
		} else {
			candHashUncacheable = true
			warnings = appendUniqueWarnings(warnings, "option_selection artifact hashing unavailable (forcing full re-evaluation): "+herr.Error())
		}
	}

	// Partition removed-option findings into pendingArchivedBy (committed ONLY upon successful
	// round completion so failed/cancelled retries never duplicate archived entries).
	priorFindingsBy := map[string][]types.Finding{}
	pendingArchivedBy := map[string][]types.Finding{}
	activeOptSet := map[string]bool{}
	for _, id := range optionIDs(activeOpts) {
		activeOptSet[id] = true
	}
	for _, alias := range sess.ReviewerOrder {
		st := sess.Reviewers[alias]
		if st == nil || st.LatestResult == nil {
			continue
		}
		if sess.AuditType == types.AuditOptionSelection && len(activeOptSet) > 0 {
			var kept []types.Finding
			for _, f := range st.LatestResult.Findings {
				oid := strings.TrimSpace(f.OptionID)
				if oid != "" && !activeOptSet[oid] {
					archived := f
					archived.Status = types.StatusWithdrawn
					if archived.Summary != "" {
						archived.Summary += " [archived: candidate option removed]"
					} else {
						archived.Summary = "[archived: candidate option removed]"
					}
					pendingArchivedBy[alias] = append(pendingArchivedBy[alias], archived)
					continue
				}
				kept = append(kept, f)
			}
			priorFindingsBy[alias] = kept
		} else {
			priorFindingsBy[alias] = append([]types.Finding{}, st.LatestResult.Findings...)
		}
	}

	var gitCtx *types.TrustedGitContext
	codeRevHash := ""
	codeRevUncacheable := false
	if sess.AuditType == types.AuditCodeDelivery {
		gc := sb.CollectTrustedGitContext(prepCtx, updatedReq.DiffBase, sess.DeliveryMode)
		gitCtx = &gc
		if h, herr := computeCodeRevHash(sb, gitCtx, sess.DeliveryMode, artifactHashes, unhashableArtifacts, inlineRev); herr == nil {
			codeRevHash = h
		} else {
			codeRevUncacheable = true
			warnings = appendUniqueWarnings(warnings, "code_delivery revision hashing unavailable (forcing full re-evaluation): "+herr.Error())
		}
	}
	curWT := buildWorktreeStateMap(gitCtx)

	// Share a single workspace file-hash cache across all EvaluatedCitedHashes and VerifiedStage1Citations checks.
	citedHashCache := map[string]string{}
	getCitedHash := func(rel string) string {
		if h, ok := citedHashCache[rel]; ok {
			return h
		}
		h := hashWorkspaceFileOrMissing(sb, rel)
		citedHashCache[rel] = h
		return h
	}

	// Determine which reviewers to run based on reverify_scope, option_selection candidate binding,
	// F-015 code_delivery workspace revision binding, and F-006 v2 provenance gating.
	scope := req.ReverifyScope
	if scope == "" {
		scope = rc.cfg.Defaults.ReverifyScope
	}
	if scope == "" {
		scope = types.ScopeFailingOnly
	}
	forceAllForRevChange := false
	if sess.AuditType == types.AuditOptionSelection {
		if candHashUncacheable || candHash == "" {
			forceAllForRevChange = true
		} else {
			for _, alias := range sess.ReviewerOrder {
				if st := sess.Reviewers[alias]; st != nil && st.EvaluatedCandidateHash != candHash {
					forceAllForRevChange = true
					break
				}
			}
		}
	} else if sess.AuditType == types.AuditCodeDelivery {
		if codeRevUncacheable || codeRevHash == "" {
			forceAllForRevChange = true
		} else {
			for _, alias := range sess.ReviewerOrder {
				st := sess.Reviewers[alias]
				if st == nil || st.LatestVerdict != types.VerdictPass {
					continue
				}
				if st.EvaluatedCodeRevHash != codeRevHash {
					forceAllForRevChange = true
					break
				}
				// F-015: Also verify every file cited/inspected by a cached passing reviewer
				// (covers .gitignored generated files that Git status/diff omits).
				for rel, prevH := range st.EvaluatedCitedHashes {
					curH := getCitedHash(rel)
					if prevH == "" || curH == "" || curH != prevH {
						forceAllForRevChange = true
						break
					}
				}
				if forceAllForRevChange {
					break
				}
			}
		}
	}

	var toRun []string
	for _, alias := range sess.ReviewerOrder {
		st := sess.Reviewers[alias]
		if st == nil {
			continue
		}
		// F-002 & F-006: Never reuse a cached PASS when the reviewer lacks v2.0 provenance,
		// subsequently recorded a provider error, has an uncleared failed-command obligation,
		// or still owes required path inspections.
		hasValidProvenance := gate.IsSupportedPolicyVersion(st.EvaluatedPolicyVersion) && strings.TrimSpace(st.EvaluatedEvidenceDigest) != ""
		hasPendingFailedCmds := len(recoverFailedVerifyCmds(sess, alias, st)) > 0
		if forceAllForRevChange || scope == types.ScopeAll || st.LatestVerdict != types.VerdictPass ||
			!hasValidProvenance ||
			strings.TrimSpace(st.LastError) != "" || hasPendingFailedCmds || len(st.PendingInspectPaths) > 0 ||
			priorStatus == types.JobInterrupted || priorStatus == types.JobFailed {
			toRun = append(toRun, alias)
		}
	}
	if len(toRun) == 0 {
		toRun = append(toRun, sess.ReviewerOrder...)
	}

	reqPathsBy := map[string][]string{}
	deltaHintsBy := map[string][]string{}
	codeRevChangedBy := map[string]bool{}
	for _, alias := range toRun {
		st := sess.Reviewers[alias]
		seenReq := map[string]bool{}
		var rpaths []string
		addReq := func(p string) {
			if p != "" && !seenReq[p] {
				seenReq[p] = true
				rpaths = append(rpaths, p)
			}
		}
		for _, p := range allScopePaths {
			mustInspect := req.ColdStart || len(req.ArtifactPaths) > 0 || sess.SubstantiveRound == 0 || unhashableArtifacts[p]
			if !mustInspect {
				if st == nil || st.EvaluatedArtifactHashes == nil || st.EvaluatedArtifactHashes[p] == "" || st.EvaluatedArtifactHashes[p] != artifactHashes[p] {
					mustInspect = true
				}
			}
			if mustInspect {
				addReq(p)
			}
		}
		if st != nil && sess.AuditType == types.AuditCodeDelivery && curWT != nil {
			prevHead := st.EvaluatedWorktreeHashes["<HEAD>"]
			curHead := curWT["<HEAD>"]
			if prevHead != "" && curHead != "" && prevHead != curHead {
				codeRevChangedBy[alias] = true
				if diffNames, ok := sb.DiffNamesBetween(prepCtx, prevHead, curHead); ok {
					seenDelta := map[string]bool{}
					var hints []string
					for _, p := range diffNames {
						if sb.IsSensitivePath(p) || isCommonLockfilePath(p) || seenDelta[p] {
							continue
						}
						seenDelta[p] = true
						hints = append(hints, p)
					}
					if len(hints) > 0 {
						slices.Sort(hints)
						deltaHintsBy[alias] = hints
					}
				}
			}
		}
		if st != nil && st.LatestVerdict == types.VerdictNeedsHostEvidence {
			if sess.AuditType == types.AuditCodeDelivery &&
				(codeRevUncacheable || codeRevHash == "" || st.EvaluatedCodeRevHash == "" || st.EvaluatedCodeRevHash != codeRevHash) {
				codeRevChangedBy[alias] = true
			}
			for rel, prevH := range st.EvaluatedCitedHashes {
				curH := getCitedHash(rel)
				if prevH == "" || curH == "" || curH != prevH {
					codeRevChangedBy[alias] = true
				}
			}
			if curWT != nil {
				if st.EvaluatedWorktreeHashes["<HEAD>"] != curWT["<HEAD>"] {
					codeRevChangedBy[alias] = true
				}
				for rel, curVal := range curWT {
					if rel == "<HEAD>" {
						continue
					}
					if st.EvaluatedWorktreeHashes[rel] != curVal {
						codeRevChangedBy[alias] = true
					}
				}
				for rel := range st.EvaluatedWorktreeHashes {
					if rel == "<HEAD>" {
						continue
					}
					if _, stillPresent := curWT[rel]; !stillPresent {
						codeRevChangedBy[alias] = true
					}
				}
			}
		}
		reqPathsBy[alias] = rpaths
	}

	unchangedPriorBy := map[string][]string{}
	unchangedKnownBy := map[string]bool{}
	verifiedStage1By := map[string][]types.VerifiedStage1Citation{}
	verifiedStage1KnownBy := map[string]bool{}
	if !req.ColdStart && sess.SubstantiveRound > 0 {
		for _, alias := range toRun {
			verifiedStage1KnownBy[alias] = true
			st := sess.Reviewers[alias]
			if st == nil {
				continue
			}
			reqSet := map[string]bool{}
			for _, rp := range reqPathsBy[alias] {
				if _, rel, _, rerr := pathutil.ResolveWorkspacePath(rp, sb.Root(), false); rerr == nil {
					reqSet[rel] = true
				} else {
					reqSet[filepath.ToSlash(rp)] = true
				}
			}
			if len(st.EvaluatedCitedHashes) > 0 {
				unchangedKnownBy[alias] = true
				var unchanged []string
				for rel, prevH := range st.EvaluatedCitedHashes {
					if prevH == "" || reqSet[rel] {
						continue
					}
					if getCitedHash(rel) == prevH {
						unchanged = append(unchanged, rel)
					}
				}
				if len(unchanged) > 0 {
					slices.Sort(unchanged)
					unchangedPriorBy[alias] = unchanged
				}
			}
			if len(st.VerifiedStage1Citations) > 0 {
				var verified []types.VerifiedStage1Citation
				for _, vc := range st.VerifiedStage1Citations {
					if vc.Path == "" || vc.ContentSHA256 == "" || reqSet[vc.Path] {
						continue
					}
					if getCitedHash(vc.Path) == vc.ContentSHA256 {
						verified = append(verified, vc)
					}
				}
				if len(verified) > 0 {
					verifiedStage1By[alias] = verified
				}
			}
		}
	}

	return &reverifyPrepResult{
		updatedRequest:        updatedReq,
		warnings:              warnings,
		inlineRev:             inlineRev,
		commitInlineRev:       commitInlineRev,
		artifactHashes:        artifactHashes,
		gitCtx:                gitCtx,
		submittedOpts:         optionIDs(activeOpts),
		candHash:              candHash,
		codeRevHash:           codeRevHash,
		toRun:                 toRun,
		reqPathsBy:            reqPathsBy,
		deltaHintsBy:          deltaHintsBy,
		codeRevChangedBy:      codeRevChangedBy,
		unchangedPriorBy:      unchangedPriorBy,
		unchangedKnownBy:      unchangedKnownBy,
		verifiedStage1By:      verifiedStage1By,
		verifiedStage1KnownBy: verifiedStage1KnownBy,
		priorFindingsBy:       priorFindingsBy,
		pendingArchivedBy:     pendingArchivedBy,
	}
}
