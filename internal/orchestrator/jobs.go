package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"crossverify/internal/engine"
	"crossverify/internal/types"
)

type activeJob struct {
	mu          sync.Mutex
	cancel      context.CancelFunc
	cancelled   bool
	attemptID   string
	done        chan struct{}
	progress    types.ProgressSnapshot
	saveErr     error
	subscribers map[int]engine.ProgressCallback
	nextSubID   int
}

func (j *activeJob) isCancelled() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.cancelled
}

func (j *activeJob) subscribe(cb engine.ProgressCallback) func() {
	if cb == nil {
		return func() {}
	}
	j.mu.Lock()
	id := j.nextSubID
	j.nextSubID++
	if j.subscribers == nil {
		j.subscribers = map[int]engine.ProgressCallback{}
	}
	j.subscribers[id] = cb
	j.mu.Unlock()
	return func() {
		j.mu.Lock()
		delete(j.subscribers, id)
		j.mu.Unlock()
	}
}

func (j *activeJob) publish(snap types.ProgressSnapshot) {
	j.mu.Lock()
	j.progress = snap
	cbs := make([]engine.ProgressCallback, 0, len(j.subscribers))
	for _, cb := range j.subscribers {
		cbs = append(cbs, cb)
	}
	j.mu.Unlock()
	for _, cb := range cbs {
		cb(snap)
	}
}

func (j *activeJob) snapshot() types.ProgressSnapshot {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.progress
}

func (s *Service) clampWait(explicit *int) int {
	w := s.cfg.Defaults.WaitSeconds
	if explicit != nil {
		w = *explicit
	}
	if w < 0 {
		w = 0
	}
	if w > 50 {
		w = 50
	}
	return w
}

func (s *Service) waitForJob(ctx context.Context, auditID string, job *activeJob, waitSeconds int, onProgress engine.ProgressCallback) (*types.AuditResponse, error) {
	unsub := job.subscribe(onProgress)
	defer unsub()

	if waitSeconds > 0 {
		timer := time.NewTimer(time.Duration(waitSeconds) * time.Second)
		defer timer.Stop()
		select {
		case <-job.done:
		case <-timer.C:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	job.mu.Lock()
	saveErr := job.saveErr
	job.mu.Unlock()
	if saveErr != nil {
		return nil, fmt.Errorf("persist audit %s: %w", auditID, saveErr)
	}
	return s.GetStatus(ctx, auditID, 0, nil)
}

func (s *Service) GetStatus(ctx context.Context, auditID string, waitSeconds int, onProgress engine.ProgressCallback) (*types.AuditResponse, error) {
	if strings.TrimSpace(auditID) == "" {
		return nil, errors.New("audit_id is required")
	}

	s.mu.Lock()
	job, running := s.active[auditID]
	s.mu.Unlock()

	if running && waitSeconds > 0 {
		if waitSeconds > 50 {
			waitSeconds = 50
		}
		unsub := job.subscribe(onProgress)
		timer := time.NewTimer(time.Duration(waitSeconds) * time.Second)
		select {
		case <-job.done:
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			unsub()
			return nil, ctx.Err()
		}
		timer.Stop()
		unsub()

		job.mu.Lock()
		saveErr := job.saveErr
		job.mu.Unlock()
		if saveErr != nil {
			return nil, fmt.Errorf("persist audit %s: %w", auditID, saveErr)
		}
	}

	s.mu.Lock()
	job, running = s.active[auditID]
	failedSave, hasFailedSave := s.failedSaves[auditID]
	s.mu.Unlock()

	sess, err := s.store.Load(auditID)
	if err != nil {
		return nil, fmt.Errorf("load audit %s: %w", auditID, err)
	}
	if !running && hasFailedSave && failedSave.err != nil {
		if matchesFailedSave(failedSave, hasFailedSave, sess) {
			return nil, fmt.Errorf("persist audit %s: %w", auditID, failedSave.err)
		}
		s.clearFailedSaveIfAttempt(auditID, failedSave.attemptID)
	}

	// Durably finalize any dead-owner interrupted attempt detected on load (surfacing save failures).
	if !running && sess.Status == types.JobInterrupted && sess.ActiveAttempt != nil {
		sess, err = s.finalizeInterruptedAudit(auditID)
		if err != nil {
			return nil, err
		}
	}

	resp := buildAuditResponse(sess)
	resp.SessionPath = s.store.SessionPath(auditID)
	if running && job != nil {
		snap := job.snapshot()
		resp.Status = types.JobRunning
		resp.Progress = &snap
		resp.NextAction = "call verify_status"
		resp.Verdict = ""
		resp.Report = nil
		resp.MultiModelReport = nil
	}
	return resp, nil
}

// GetStatusWithDetail returns either a compact status summary (default, protecting host context)
// or the full report when detail == "full".
func (s *Service) GetStatusWithDetail(ctx context.Context, auditID string, waitSeconds int, detail string, onProgress engine.ProgressCallback) (*types.AuditResponse, error) {
	mode := strings.ToLower(strings.TrimSpace(detail))
	if mode == "" {
		mode = "compact"
	}
	if mode != "compact" && mode != "full" {
		return nil, fmt.Errorf("invalid detail %q (allowed: compact, full)", detail)
	}
	resp, err := s.GetStatus(ctx, auditID, waitSeconds, onProgress)
	if err != nil {
		return nil, err
	}
	if mode == "compact" && resp.Status != types.JobRunning {
		resp.CompactSummary = buildCompactAuditSummary(resp)
		resp.Report = nil
		resp.MultiModelReport = nil
	}
	return resp, nil
}

func hasAttemptRecord(sess *types.Session, attemptID string) bool {
	if sess == nil || attemptID == "" {
		return false
	}
	for _, rec := range sess.AttemptLog {
		if rec.AttemptID == attemptID {
			return true
		}
	}
	return false
}

func appendUniqueWarnings(existing []string, extra ...string) []string {
	seen := map[string]bool{}
	for _, w := range existing {
		seen[w] = true
	}
	for _, w := range extra {
		w = strings.TrimSpace(w)
		if w != "" && !seen[w] {
			seen[w] = true
			existing = append(existing, w)
		}
	}
	return existing
}

func finalizeAttempt(sess *types.Session, attemptID string, startedAt, completedAt time.Time, status string, roundNumber int, errMsg string, tel types.RoundTelemetry) {
	if attemptID == "" {
		return
	}
	for _, rec := range sess.AttemptLog {
		if rec.AttemptID == attemptID {
			sess.ActiveAttempt = nil
			return
		}
	}
	sess.AttemptLog = append(sess.AttemptLog, types.AttemptRecord{
		AttemptID:   attemptID,
		RoundNumber: roundNumber,
		Status:      status,
		Error:       errMsg,
		StartedAt:   startedAt,
		CompletedAt: completedAt,
		Telemetry:   tel,
	})
	sess.CumulativeUsage.Add(tel.TotalUsage)
	sess.LatestTelemetry = &tel
	sess.ActiveAttempt = nil
}
