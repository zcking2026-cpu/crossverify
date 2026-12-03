package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"crossverify/internal/engine"
	"crossverify/internal/persistence"
	"crossverify/internal/types"
)

type failedSaveState struct {
	attemptID string
	err       error
}

// jobManager is the sole mutex owner of in-process active jobs and deferred save errors.
type jobManager struct {
	mu          sync.Mutex
	active      map[string]*activeJob
	failedSaves map[string]failedSaveState
}

func newJobManager() *jobManager {
	return &jobManager{
		active:      map[string]*activeJob{},
		failedSaves: map[string]failedSaveState{},
	}
}

func (jm *jobManager) GetActive(auditID string) (*activeJob, bool) {
	jm.mu.Lock()
	defer jm.mu.Unlock()
	job, ok := jm.active[auditID]
	return job, ok
}

func (jm *jobManager) ActiveCount() int {
	jm.mu.Lock()
	defer jm.mu.Unlock()
	return len(jm.active)
}

func (jm *jobManager) SnapshotState(auditID string) (job *activeJob, running bool, failedSave failedSaveState, hasFailedSave bool) {
	jm.mu.Lock()
	defer jm.mu.Unlock()
	job, running = jm.active[auditID]
	failedSave, hasFailedSave = jm.failedSaves[auditID]
	return job, running, failedSave, hasFailedSave
}

func (jm *jobManager) Reserve(auditID string, placeholder *activeJob) (failedSave failedSaveState, hasFailedSave bool, err error) {
	if placeholder == nil {
		return failedSaveState{}, false, errors.New("placeholder job is required")
	}
	jm.mu.Lock()
	defer jm.mu.Unlock()
	if jm.active == nil {
		jm.active = map[string]*activeJob{}
	}
	if _, running := jm.active[auditID]; running {
		return failedSaveState{}, false, fmt.Errorf("audit %s is currently running; wait for completion or cancel before reverifying", auditID)
	}
	failedSave, hasFailedSave = jm.failedSaves[auditID]
	jm.active[auditID] = placeholder
	return failedSave, hasFailedSave, nil
}

func (jm *jobManager) Register(auditID string, job *activeJob) {
	if job == nil {
		return
	}
	jm.mu.Lock()
	if jm.active == nil {
		jm.active = map[string]*activeJob{}
	}
	jm.active[auditID] = job
	jm.mu.Unlock()
}

func (jm *jobManager) Complete(auditID string, job *activeJob) {
	jm.mu.Lock()
	if cur, ok := jm.active[auditID]; ok && cur == job {
		delete(jm.active, auditID)
	}
	jm.mu.Unlock()
}

func (jm *jobManager) RecordSaveErr(job *activeJob, auditID, attemptID string, saveErr error) {
	if saveErr != nil {
		if job != nil {
			job.mu.Lock()
			job.saveErr = saveErr
			job.mu.Unlock()
		}
		jm.mu.Lock()
		if jm.failedSaves == nil {
			jm.failedSaves = map[string]failedSaveState{}
		}
		jm.failedSaves[auditID] = failedSaveState{attemptID: attemptID, err: saveErr}
		jm.mu.Unlock()
		return
	}
	jm.ClearFailedSave(auditID)
}

func (jm *jobManager) ClearFailedSave(auditID string) {
	jm.mu.Lock()
	delete(jm.failedSaves, auditID)
	jm.mu.Unlock()
}

func (jm *jobManager) ClearFailedSaveIfAttempt(auditID, attemptID string) {
	jm.mu.Lock()
	if fs, ok := jm.failedSaves[auditID]; ok && (attemptID == "" || fs.attemptID == attemptID) {
		delete(jm.failedSaves, auditID)
	}
	jm.mu.Unlock()
}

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

func hasAttemptRecord(sess *persistence.Session, attemptID string) bool {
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

func finalizeAttempt(sess *persistence.Session, attemptID string, startedAt, completedAt time.Time, status string, roundNumber int, errMsg string, tel types.RoundTelemetry) {
	if attemptID == "" {
		return
	}
	for _, rec := range sess.AttemptLog {
		if rec.AttemptID == attemptID {
			sess.ActiveAttempt = nil
			return
		}
	}
	sess.AttemptLog = append(sess.AttemptLog, persistence.AttemptRecord{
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
