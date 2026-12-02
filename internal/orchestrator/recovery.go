package orchestrator

import (
	"errors"
	"fmt"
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

func (s *Service) recordSaveErr(job *activeJob, auditID string, saveErr error) {
	if saveErr != nil {
		if job != nil {
			job.mu.Lock()
			job.saveErr = saveErr
			job.mu.Unlock()
		}
		s.mu.Lock()
		s.failedSaves[auditID] = saveErr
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
// and merging any newly failed verifier commands without erasing newer failures.
func backfillLateWorker(persisted *types.Session, results []modelExecResult, roundTel types.RoundTelemetry, attemptID string, now time.Time) bool {
	updatedLate := false
	for i := range persisted.AttemptLog {
		rec := &persisted.AttemptLog[i]
		if rec.AttemptID == attemptID && rec.Status == string(types.JobCancelled) && rec.Telemetry.TotalUsage.Calls == 0 && roundTel.TotalUsage.Calls > 0 {
			rec.Telemetry = roundTel
			rec.CompletedAt = now
			persisted.CumulativeUsage.Add(roundTel.TotalUsage)
			telCopy := roundTel
			persisted.LatestTelemetry = &telCopy
			updatedLate = true
			break
		}
	}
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
		}
	}
	if updatedLate {
		persisted.UpdatedAt = now
	}
	return updatedLate
}
