package orchestrator

import (
	"errors"
	"fmt"
	"os"
	"time"

	"crossverify/internal/session"
	"crossverify/internal/types"
)

var errTxNoChange = errors.New("orchestrator: no session mutation required")

// restoreUnresolvedPriorFindings atomically restores all unresolved prior findings onto res so a
// round rejected by post-round snapshot/artifact consistency checks can never permanently close,
// downgrade, relocate, or reassign an existing blocker (F-020).
func restoreUnresolvedPriorFindings(res *types.RoundResult, priorFindings []types.Finding) {
	if res == nil || len(priorFindings) == 0 {
		return
	}
	idxByID := make(map[string]int, len(res.Findings))
	for i, f := range res.Findings {
		if f.ID != "" {
			idxByID[f.ID] = i
		}
	}
	for _, prev := range priorFindings {
		if prev.Status == types.StatusFixed || prev.Status == types.StatusWithdrawn {
			continue
		}
		if idx, present := idxByID[prev.ID]; present {
			res.Findings[idx].Status = prev.Status
			res.Findings[idx].Severity = prev.Severity
			res.Findings[idx].Location = prev.Location
			res.Findings[idx].OptionID = prev.OptionID
		} else {
			res.Findings = append(res.Findings, prev)
			idxByID[prev.ID] = len(res.Findings) - 1
		}
	}
}

// rollbackRejectedSnapshot resets cached revision state and restores unresolved prior findings
// when post-round Git snapshot checks reject a round, returning true if round consumption flipped.
func rollbackRejectedSnapshot(res *types.RoundResult, verdict *types.Verdict, priorFindings []types.Finding, reason string, downgraded types.Verdict) bool {
	restoreUnresolvedPriorFindings(res, priorFindings)
	consumedFlip := false
	if verdict != nil && (*verdict == types.VerdictPass || *verdict == types.VerdictNeedsHostEvidence) {
		*verdict = downgraded
		if res != nil {
			res.Verdict = downgraded
		}
		consumedFlip = true
	}
	if res != nil {
		res.GateNotes = append(res.GateNotes, reason)
	}
	return consumedFlip
}

func (s *Service) recordSaveErr(job *activeJob, auditID, attemptID string, saveErr error) {
	if saveErr != nil {
		if job != nil {
			job.mu.Lock()
			job.saveErr = saveErr
			job.mu.Unlock()
		}
		s.mu.Lock()
		s.failedSaves[auditID] = failedSaveState{attemptID: attemptID, err: saveErr}
		s.mu.Unlock()
		return
	}
	s.clearFailedSave(auditID)
}

func (s *Service) clearFailedSave(auditID string) {
	s.mu.Lock()
	delete(s.failedSaves, auditID)
	s.mu.Unlock()
}

func (s *Service) clearFailedSaveIfAttempt(auditID, attemptID string) {
	s.mu.Lock()
	if fs, ok := s.failedSaves[auditID]; ok && (attemptID == "" || fs.attemptID == attemptID) {
		delete(s.failedSaves, auditID)
	}
	s.mu.Unlock()
}

func matchesFailedSave(fs failedSaveState, hasFS bool, sess *types.Session) bool {
	if !hasFS || fs.err == nil || sess == nil {
		return false
	}
	if sess.Status != types.JobRunning || sess.OwnerPID != os.Getpid() {
		return false
	}
	return fs.attemptID == "" || (sess.ActiveAttempt != nil && sess.ActiveAttempt.AttemptID == fs.attemptID)
}

func (s *Service) finalizeInterruptedAudit(auditID string) (*types.Session, error) {
	auditLock := s.auditLockFor(auditID)
	auditLock.Lock()
	defer auditLock.Unlock()

	var snapshot *types.Session
	updated, err := s.store.UpdateTx(auditID, func(fresh *types.Session, _ *session.StoreTx) error {
		if fresh.Status == types.JobInterrupted && fresh.ActiveAttempt != nil {
			now := time.Now().UTC()
			finalizeAttempt(fresh, fresh.ActiveAttempt.AttemptID, fresh.ActiveAttempt.StartedAt, now, string(types.JobInterrupted), 0, fresh.LastError, types.RoundTelemetry{
				DurationMs: now.Sub(fresh.ActiveAttempt.StartedAt).Milliseconds(),
			})
			fresh.UpdatedAt = now
			return nil
		}
		snapshot = fresh
		return errTxNoChange
	})
	if err != nil {
		if errors.Is(err, errTxNoChange) && snapshot != nil {
			return snapshot, nil
		}
		return nil, fmt.Errorf("persist interrupted audit %s: %w", auditID, err)
	}
	return updated, nil
}

// backfillLateWorker reconciles a late worker whose attempt was already finalized on disk
// (e.g. Cancel timeout or interrupted recovery) by backfilling empty-usage cancelled telemetry once
// and merging any newly failed verifier commands without erasing newer failures. If a late failure
// lands on an already-completed PASS session, it invalidates automated PASS authorization so the
// replacement cannot remain authorizing over an uncleared failed verifier command.
func backfillLateWorker(persisted *types.Session, results []modelExecResult, roundTel types.RoundTelemetry, attemptID string, now time.Time) bool {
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
				st.LatestVerdict = types.VerdictFail
				if st.LatestResult != nil {
					st.LatestResult.Verdict = types.VerdictFail
					st.LatestResult.GateNotes = append(st.LatestResult.GateNotes, gateNote)
				}
				if persisted.LatestSingle != nil {
					persisted.LatestSingle.Verdict = types.VerdictFail
					if persisted.LatestSingle != st.LatestResult {
						persisted.LatestSingle.GateNotes = append(persisted.LatestSingle.GateNotes, gateNote)
					}
				}
				if persisted.LatestReport != nil {
					persisted.LatestReport.AggregateVerdict = types.VerdictFail
					if persisted.LatestReport.PerModelVerdicts != nil {
						persisted.LatestReport.PerModelVerdicts[r.alias] = types.VerdictFail
					}
					if mr := persisted.LatestReport.PerModelResults[r.alias]; mr != nil && mr != st.LatestResult {
						mr.Verdict = types.VerdictFail
						mr.GateNotes = append(mr.GateNotes, gateNote)
					}
				}
				persisted.LatestVerdict = types.VerdictFail
				persisted.PassBinding = nil
				syncLegacyVerifiedFieldsOnPassRevocation(persisted)
				persisted.Progress.Activity = fmt.Sprintf("completed with verdict %s (invalidated by late failed verifier command)", types.VerdictFail)
				persisted.Progress.UpdatedAt = now
			}
		}
	}
	if updatedLate {
		persisted.UpdatedAt = now
	}
	return updatedLate
}

func syncLegacyVerifiedFieldsOnPassRevocation(persisted *types.Session) {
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
