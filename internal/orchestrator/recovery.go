package orchestrator

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"crossverify/internal/gate"
	"crossverify/internal/persistence"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

var errTxNoChange = errors.New("orchestrator: no session mutation required")

type recoveryCoordinator struct {
	store                *session.Store
	collabStore          *session.CollabStore
	locks                *session.KeyedMutex
	jobs                 *jobManager
	cancelWaitTimeout    func() time.Duration
	onCancelBeforeReload func(auditID string)
}

func (rc *recoveryCoordinator) setCollabStore(cs *session.CollabStore) {
	if rc != nil {
		rc.collabStore = cs
	}
}

func newRecoveryCoordinator(
	store *session.Store,
	locks *session.KeyedMutex,
	jobs *jobManager,
	cancelWaitTimeout func() time.Duration,
	onCancelBeforeReload func(auditID string),
) *recoveryCoordinator {
	var collabStore *session.CollabStore
	if store != nil {
		collabStore = session.NewCollabStore(filepath.Dir(store.SessionPath("probe")))
	}
	if locks == nil {
		locks = session.NewKeyedMutex()
	}
	if jobs == nil {
		jobs = newJobManagerWithStore(store)
	}
	return &recoveryCoordinator{
		store:                store,
		collabStore:          collabStore,
		locks:                locks,
		jobs:                 jobs,
		cancelWaitTimeout:    cancelWaitTimeout,
		onCancelBeforeReload: onCancelBeforeReload,
	}
}

func setCancelledSessionFields(sess *persistence.Session, attemptID, reason string, now time.Time) {
	if sess == nil {
		return
	}
	if reason == "" {
		reason = "cancelled by user"
	}
	sess.Status = types.JobCancelled
	sess.LastError = reason
	sess.UpdatedAt = now
	if attemptID != "" && sess.ActiveAttempt != nil && sess.ActiveAttempt.AttemptID == attemptID {
		finalizeAttempt(sess, attemptID, sess.ActiveAttempt.StartedAt, now, string(types.JobCancelled), 0, reason, types.RoundTelemetry{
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
}

// rollbackRejectedSnapshot resets cached revision state and restores unresolved prior findings
// when post-round Git snapshot checks reject a round, returning true if round consumption flipped.
func rollbackRejectedSnapshot(res *types.RoundResult, verdict *types.Verdict, priorFindings []types.Finding, substantiveRound, maxRounds int, reason string) bool {
	if res != nil {
		restored, restoreNotes := gate.RestoreUnresolvedPriorFindings(res.Findings, priorFindings)
		res.Findings = restored
		for _, n := range restoreNotes {
			if n != "" && !slices.Contains(res.GateNotes, n) {
				res.GateNotes = append(res.GateNotes, n)
			}
		}
		if res.Verdict == "" && verdict != nil {
			res.Verdict = *verdict
		}
		flipped := gate.ApplyPostRoundDowngrade(res, substantiveRound, maxRounds, reason)
		if verdict != nil {
			if flipped {
				*verdict = res.Verdict
			} else if *verdict == types.VerdictPass || *verdict == types.VerdictNeedsHostEvidence {
				tmp := &types.RoundResult{Verdict: *verdict}
				if gate.ApplyPostRoundDowngrade(tmp, substantiveRound, maxRounds, "") {
					*verdict = tmp.Verdict
					flipped = true
				}
			}
		}
		return flipped
	}
	if verdict != nil {
		tmp := &types.RoundResult{Verdict: *verdict}
		if gate.ApplyPostRoundDowngrade(tmp, substantiveRound, maxRounds, "") {
			*verdict = tmp.Verdict
			return true
		}
	}
	return false
}

func matchesFailedSave(fs failedSaveState, hasFS bool, sess *persistence.Session) bool {
	if !hasFS || fs.err == nil || sess == nil {
		return false
	}
	if sess.Status != types.JobRunning || sess.OwnerPID != os.Getpid() {
		return false
	}
	return fs.attemptID == "" || (sess.ActiveAttempt != nil && sess.ActiveAttempt.AttemptID == fs.attemptID)
}

func (rc *recoveryCoordinator) FinalizeInterruptedAudit(auditID string) (*persistence.Session, error) {
	var (
		interruptedAttemptID   string
		needDeadBudgetRecovery bool
		resultSess             *persistence.Session
	)
	err := func() error {
		unlock := rc.locks.Lock(auditID)
		defer unlock()

		var snapshot *persistence.Session
		updated, txErr := rc.store.UpdateTx(auditID, func(fresh *persistence.Session, _ *session.StoreTx) error {
			if fresh.Status == types.JobInterrupted && fresh.ActiveAttempt != nil {
				interruptedAttemptID = fresh.ActiveAttempt.AttemptID
				needDeadBudgetRecovery = true
				now := time.Now().UTC()
				finalizeAttempt(fresh, interruptedAttemptID, fresh.ActiveAttempt.StartedAt, now, string(types.JobInterrupted), 0, fresh.LastError, types.RoundTelemetry{
					DurationMs: now.Sub(fresh.ActiveAttempt.StartedAt).Milliseconds(),
				})
				fresh.Progress = types.ProgressSnapshot{
					AuditID:   fresh.AuditID,
					Status:    types.JobInterrupted,
					Round:     fresh.TotalRounds,
					Activity:  "interrupted",
					UpdatedAt: now,
				}
				fresh.UpdatedAt = now
				return nil
			}
			if fresh.Status == types.JobInterrupted {
				needDeadBudgetRecovery = true
			}
			snapshot = fresh
			return errTxNoChange
		})
		if txErr != nil {
			if errors.Is(txErr, errTxNoChange) && snapshot != nil {
				resultSess = snapshot
				return nil
			}
			return fmt.Errorf("persist interrupted audit %s: %w", auditID, txErr)
		}
		resultSess = updated
		return nil
	}()
	if err != nil {
		return nil, err
	}
	if rc.collabStore != nil && (interruptedAttemptID != "" || needDeadBudgetRecovery) {
		if _, _, rerr := rc.collabStore.RecoverInterruptedBudget(auditID, false, interruptedAttemptID); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return nil, fmt.Errorf("recover interrupted budget %s: %w", auditID, rerr)
		}
	}
	return resultSess, nil
}

func (rc *recoveryCoordinator) Cancel(auditID string) (*transport.AuditResponse, error) {
	return rc.CancelWithRequest(transport.CancelRequest{AuditID: auditID})
}

func (rc *recoveryCoordinator) CancelWithRequest(req transport.CancelRequest) (*transport.AuditResponse, error) {
	auditID := strings.TrimSpace(req.AuditID)
	if auditID == "" {
		return nil, errors.New("audit_id is required")
	}
	idempKey := strings.TrimSpace(req.IdempotencyKey)
	reqAttemptID := strings.TrimSpace(req.AttemptID)
	var idempFP string
	if idempKey != "" {
		idempFP = computeCancelRequestFingerprint(req)
	}

	// Pre-flight persisted CancelReceipts check BEFORE touching any in-process active job so a
	// replay or IDEMPOTENCY_CONFLICT can never cancel a newer unrelated attempt.
	expectedAttemptID := reqAttemptID
	skipLocalCancel := false
	if idempKey != "" {
		if preSess, err := rc.store.Load(auditID); err == nil && preSess != nil {
			if existing, ok := preSess.CancelReceipts[idempKey]; ok {
				if existing.RequestFingerprint != idempFP {
					return nil, fmt.Errorf("IDEMPOTENCY_CONFLICT: cancel idempotency_key %q already committed with different parameters", idempKey)
				}
				if existing.AttemptID == "" {
					skipLocalCancel = true
				} else {
					expectedAttemptID = existing.AttemptID
				}
			}
		}
	}

	// F-003: Capture the active in-process job FIRST under jobs mutex BEFORE writing any cancel marker!
	job, running := rc.jobs.GetActive(auditID)

	var targetAttemptID string
	var preSaveNotFound bool
	var cancelledLocalJob bool
	if !skipLocalCancel && running && job != nil {
		var cancelFn func()
		var matched bool
		targetAttemptID, cancelFn, matched = job.markCancelledIfAttempt(expectedAttemptID)
		if matched {
			cancelledLocalJob = true
			var markerErr error
			if targetAttemptID != "" {
				markerErr = rc.store.WriteCancelMarkerForAttempt(auditID, targetAttemptID)
			}
			if cancelFn != nil {
				cancelFn()
			}
			if markerErr != nil {
				if errors.Is(markerErr, os.ErrNotExist) {
					// Pre-save in-memory reservation without a persisted session JSON yet:
					// cancellation stays in memory without creating orphan .lock/.cancel files.
					preSaveNotFound = true
				} else {
					rc.jobs.RecordSaveErr(nil, auditID, targetAttemptID, markerErr)
					return nil, fmt.Errorf("write cancel marker for audit %s: %w", auditID, markerErr)
				}
			}
			waitDur := 2 * time.Second
			if rc.cancelWaitTimeout != nil {
				if d := rc.cancelWaitTimeout(); d > 0 {
					waitDur = d
				}
			}
			timer := time.NewTimer(waitDur)
			defer timer.Stop()
			select {
			case <-job.done:
			case <-timer.C:
			}
		}
	}
	if rc.onCancelBeforeReload != nil {
		rc.onCancelBeforeReload(auditID)
	}

	var (
		nowLocalRunning    bool
		finalized          bool
		finalizedAttemptID string
		earlyResp          *transport.AuditResponse
		updated            *persistence.Session
	)
	lockErr := func() error {
		unlock := rc.locks.Lock(auditID)
		defer unlock()

		if cancelledLocalJob && job != nil {
			saveErr := job.saveError()
			if aid := job.attempt(); aid != "" {
				targetAttemptID = aid
			}
			if saveErr != nil {
				return fmt.Errorf("persist cancelled audit %s: %w", auditID, saveErr)
			}
		}

		curActive, activeOk := rc.jobs.GetActive(auditID)
		nowLocalRunning = activeOk && curActive != nil

		var snapshot *persistence.Session
		var txErr error
		updated, txErr = rc.store.UpdateTx(auditID, func(sess *persistence.Session, tx *session.StoreTx) error {
			now := time.Now().UTC()
			var receiptFound bool
			var receiptAttemptID string
			if idempKey != "" {
				if existing, ok := sess.CancelReceipts[idempKey]; ok {
					if existing.RequestFingerprint != idempFP {
						return fmt.Errorf("IDEMPOTENCY_CONFLICT: cancel idempotency_key %q already committed with different parameters", idempKey)
					}
					receiptFound = true
					receiptAttemptID = existing.AttemptID
				}
			}

			shouldFinalize := false
			if receiptFound {
				if receiptAttemptID != "" && sess.ActiveAttempt != nil && sess.ActiveAttempt.AttemptID == receiptAttemptID && (sess.Status == types.JobRunning || sess.Status == types.JobInterrupted) {
					shouldFinalize = true
				} else {
					snapshot = sess
					return errTxNoChange
				}
			} else if reqAttemptID != "" {
				// Attempt-scoped cancel only cancels if disk still holds that exact attempt running/interrupted.
				if sess.ActiveAttempt != nil && sess.ActiveAttempt.AttemptID == reqAttemptID && (sess.Status == types.JobRunning || sess.Status == types.JobInterrupted) {
					shouldFinalize = true
				}
			} else if cancelledLocalJob && job != nil {
				// Unclaimed local placeholder affects only local prep; claimed local attempts may finalize
				// on disk ONLY when disk still holds that exact targetAttemptID as JobRunning.
				if targetAttemptID != "" && sess.Status == types.JobRunning && sess.ActiveAttempt != nil && sess.ActiveAttempt.AttemptID == targetAttemptID {
					shouldFinalize = true
				}
			} else if !nowLocalRunning && (sess.Status == types.JobRunning || sess.Status == types.JobInterrupted) {
				shouldFinalize = true
			}

			if shouldFinalize {
				markerAttemptID := targetAttemptID
				if markerAttemptID == "" && sess.ActiveAttempt != nil {
					markerAttemptID = sess.ActiveAttempt.AttemptID
				}
				if !nowLocalRunning || markerAttemptID != "" {
					if err := tx.WriteCancelMarker(markerAttemptID); err != nil {
						return err
					}
				}
				if sess.ActiveAttempt != nil {
					finalizedAttemptID = sess.ActiveAttempt.AttemptID
				}
				setCancelledSessionFields(sess, finalizedAttemptID, "cancelled by user", now)
				finalized = true
			}

			if idempKey != "" && !receiptFound {
				recordedAttempt := finalizedAttemptID
				statusStr := "cancelled"
				if !shouldFinalize {
					statusStr = "noop"
					if reqAttemptID != "" {
						recordedAttempt = reqAttemptID
					}
				}
				if sess.CancelReceipts == nil {
					sess.CancelReceipts = map[string]types.OpReceipt{}
				}
				sess.CancelReceipts[idempKey] = types.OpReceipt{
					Key:                idempKey,
					RequestFingerprint: idempFP,
					ResourceID:         auditID,
					AttemptID:          recordedAttempt,
					Round:              sess.TotalRounds,
					Status:             statusStr,
					RecordedAt:         now,
				}
				sess.CancelReceipts = pruneOpReceipts(sess.CancelReceipts, now)
				if !shouldFinalize {
					snapshot = sess
				}
				return nil
			}

			if !shouldFinalize {
				snapshot = sess
				return errTxNoChange
			}
			return nil
		})
		if txErr != nil {
			if errors.Is(txErr, errTxNoChange) && snapshot != nil {
				earlyResp = buildAuditResponse(snapshot)
				return nil
			}
			if cancelledLocalJob && job != nil && errors.Is(txErr, os.ErrNotExist) && (preSaveNotFound || targetAttemptID == "") {
				earlyResp = &transport.AuditResponse{
					AuditID: auditID,
					Status:  types.JobCancelled,
					Error:   "cancelled by user",
				}
				return nil
			}
			if cancelledLocalJob && job != nil && targetAttemptID != "" {
				rc.jobs.RecordSaveErr(nil, auditID, targetAttemptID, txErr)
			}
			return fmt.Errorf("cancel audit %s: %w", auditID, txErr)
		}
		if finalized {
			rc.jobs.ClearFailedSaveIfAttempt(auditID, finalizedAttemptID)
		}
		return nil
	}()
	if lockErr != nil {
		return nil, lockErr
	}
	if earlyResp != nil {
		return earlyResp, nil
	}
	// Recover dead-owner cost reservations STRICTLY OUTSIDE rc.locks and store.UpdateTx,
	// preserving live in-process reservations when the local worker goroutine is still active.
	if finalized && finalizedAttemptID != "" && !nowLocalRunning && rc.collabStore != nil {
		if _, _, rerr := rc.collabStore.RecoverInterruptedBudget(auditID, false, ""); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return nil, fmt.Errorf("recover interrupted budget %s: %w", auditID, rerr)
		}
	}
	return buildAuditResponse(updated), nil
}

// backfillLateWorker reconciles a late worker whose attempt was already finalized on disk
// (e.g. Cancel timeout or interrupted recovery) by backfilling empty-usage cancelled telemetry once
// and merging any newly failed verifier commands without erasing newer failures. If a late failure
// lands on an already-completed PASS session, it invalidates automated PASS authorization so the
// replacement cannot remain authorizing over an uncleared failed verifier command.
func backfillLateWorker(persisted *persistence.Session, results []modelExecResult, roundTel types.RoundTelemetry, attemptID string, now time.Time) bool {
	updatedLate := false
	for i := range persisted.AttemptLog {
		rec := &persisted.AttemptLog[i]
		if rec.AttemptID == attemptID && rec.Status == string(types.JobCancelled) && rec.Telemetry.TotalUsage.Calls == 0 && roundTel.TotalUsage.Calls > 0 {
			rec.Telemetry = roundTel
			rec.CompletedAt = now
			persisted.CumulativeUsage.Add(roundTel.TotalUsage)
			if persisted.LatestTelemetry == nil {
				telCopy := roundTel
				persisted.LatestTelemetry = &telCopy
			}
			updatedLate = true
			break
		}
	}
	wasCompletedPass := persisted.Status == types.JobCompleted && (persisted.LatestVerdict == types.VerdictPass || persisted.PassBinding != nil)
	const gateNote = "Rule 2: a late attempt recorded an uncleared failed verifier command and invalidated automated PASS"
	for _, r := range results {
		st := persisted.Reviewers[r.alias]
		if st == nil || len(r.outcome.ExecutedCmds) == 0 {
			continue
		}
		merged, changed := mergeLateFailedVerifyCmds(recoverFailedVerifyCmds(persisted, r.alias, st), r.outcome.ExecutedCmds)
		if changed {
			st.FailedVerifyCmds = merged
			st.FailedVerifyCmdsTracked = true
			updatedLate = true
			if wasCompletedPass {
				effRound := persisted.SubstantiveRound
				if persisted.LastRoundTriageOnly {
					effRound = 0
				}
				if st.LatestResult != nil {
					if st.LatestResult.Verdict == "" {
						st.LatestResult.Verdict = st.LatestVerdict
					}
					gate.ApplyPostRoundDowngrade(st.LatestResult, effRound, persisted.MaxRounds, gateNote)
					st.LatestVerdict = st.LatestResult.Verdict
				} else {
					tmp := &types.RoundResult{Verdict: st.LatestVerdict}
					if gate.ApplyPostRoundDowngrade(tmp, effRound, persisted.MaxRounds, "") {
						st.LatestVerdict = tmp.Verdict
					}
				}
				if persisted.LatestSingle != nil {
					gate.ApplyPostRoundDowngrade(persisted.LatestSingle, effRound, persisted.MaxRounds, gateNote)
				}
				if persisted.LatestReport != nil {
					if mr := persisted.LatestReport.PerModelResults[r.alias]; mr != nil {
						gate.ApplyPostRoundDowngrade(mr, effRound, persisted.MaxRounds, gateNote)
					}
					if persisted.LatestReport.PerModelVerdicts == nil {
						persisted.LatestReport.PerModelVerdicts = map[string]types.Verdict{}
					}
					persisted.LatestReport.PerModelVerdicts[r.alias] = st.LatestVerdict
					if st.LatestVerdict == types.VerdictEscalate {
						persisted.LatestReport.AggregateVerdict = types.VerdictEscalate
					} else if persisted.LatestReport.AggregateVerdict == types.VerdictPass || persisted.LatestReport.AggregateVerdict == types.VerdictNeedsHostEvidence {
						persisted.LatestReport.AggregateVerdict = st.LatestVerdict
					}
					syncLateReportOverallVerdictDisagreement(persisted.LatestReport)
				}
				if persisted.LatestReport != nil {
					persisted.LatestVerdict = persisted.LatestReport.AggregateVerdict
				} else {
					persisted.LatestVerdict = st.LatestVerdict
				}
				persisted.PassBinding = nil
				syncLegacyVerifiedFieldsOnPassRevocation(persisted)
				persisted.Progress.Activity = fmt.Sprintf("completed with verdict %s (invalidated by late failed verifier command)", persisted.LatestVerdict)
				persisted.Progress.UpdatedAt = now
			}
		}
	}
	if updatedLate {
		persisted.UpdatedAt = now
	}
	return updatedLate
}

// syncLateReportOverallVerdictDisagreement keeps DirectDisagreements aligned with
// internal/gate/synth.go whenever a late verifier failure downgrades a model's verdict.
func syncLateReportOverallVerdictDisagreement(report *types.SynthesizedReport) {
	if report == nil {
		return
	}
	filtered := make([]types.Disagreement, 0, len(report.DirectDisagreements))
	for _, d := range report.DirectDisagreements {
		if d.Area != "overall_verdict" {
			filtered = append(filtered, d)
		}
	}
	var hasPass, hasFail, hasEscalate bool
	for _, v := range report.PerModelVerdicts {
		switch v {
		case types.VerdictPass:
			hasPass = true
		case types.VerdictFail:
			hasFail = true
		case types.VerdictEscalate:
			hasEscalate = true
		}
	}
	if hasPass && (hasFail || hasEscalate) {
		mv := make(map[string]types.Verdict, len(report.PerModelVerdicts))
		for k, v := range report.PerModelVerdicts {
			mv[k] = v
		}
		filtered = append(filtered, types.Disagreement{
			Area:          "overall_verdict",
			ModelVerdicts: mv,
			Note:          "Models disagreed on overall PASS vs FAIL/ESCALATE verdict; unanimous gate requires resolving all blocking findings.",
		})
	}
	report.DirectDisagreements = filtered
}

func syncLegacyVerifiedFieldsOnPassRevocation(persisted *persistence.Session) {
	if persisted == nil {
		return
	}
	clearLegacy := func() {
		persisted.VerifiedDeletedFiles = nil
		persisted.VerifiedDeletedFilesTracked = false
		persisted.VerifiedHeadSHA = ""
		persisted.VerifiedTreeSHA = ""
		persisted.VerifiedFileHashes = nil
		persisted.VerifiedStagedFileHashes = nil
		persisted.VerifiedFileHashesTracked = false
		persisted.VerifiedGitUnavailable = false
	}

	if persisted.HumanApproval == nil {
		clearLegacy()
		return
	}
	if persisted.HumanApproval.Binding == nil {
		// Preserve legacy snapshot compatibility fields when HumanApproval predates v2 Binding.
		return
	}
	b := persisted.HumanApproval.Binding
	clearLegacy()
	if b.GitUnavailable {
		persisted.VerifiedGitUnavailable = true
		return
	}
	if b.DeletedFiles != nil {
		persisted.VerifiedDeletedFiles = append([]string{}, b.DeletedFiles...)
	}
	persisted.VerifiedDeletedFilesTracked = b.DeletedFilesTracked
	persisted.VerifiedHeadSHA = b.HeadSHA
	persisted.VerifiedTreeSHA = b.TreeSHA
	if b.FileHashes != nil {
		persisted.VerifiedFileHashes = make(map[string]string, len(b.FileHashes))
		for k, v := range b.FileHashes {
			persisted.VerifiedFileHashes[k] = v
		}
	}
	if len(b.StagedFileHashes) > 0 {
		persisted.VerifiedStagedFileHashes = make(map[string]string, len(b.StagedFileHashes))
		for k, v := range b.StagedFileHashes {
			persisted.VerifiedStagedFileHashes[k] = v
		}
	}
	persisted.VerifiedFileHashesTracked = b.FileHashesTracked
}
