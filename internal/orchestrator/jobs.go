package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"crossverify/internal/engine"
	"crossverify/internal/persistence"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

const (
	maxFailedSaves   = 1024
	failedSaveTTL    = 60 * time.Minute
	reclaimThreshold = 1024
)

type failedSaveState struct {
	attemptID  string
	err        error
	recordedAt time.Time
}

// jobManager is the sole mutex owner of in-process active jobs and deferred save errors.
type jobManager struct {
	mu              sync.Mutex
	store           *session.Store
	now             func() time.Time
	active          map[string]*activeJob
	activePeak      int
	failedSaves     map[string]failedSaveState
	failedSavesPeak int
	reclaimCount    int
}

func newJobManager() *jobManager {
	return newJobManagerWithStore(nil)
}

func newJobManagerWithStore(store *session.Store) *jobManager {
	return &jobManager{
		store:       store,
		active:      map[string]*activeJob{},
		failedSaves: map[string]failedSaveState{},
	}
}

func (jm *jobManager) nowTime() time.Time {
	if jm != nil && jm.now != nil {
		return jm.now()
	}
	return time.Now().UTC()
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

func (jm *jobManager) FailedSaveCount() int {
	jm.mu.Lock()
	defer jm.mu.Unlock()
	return len(jm.failedSaves)
}

func (jm *jobManager) ReclaimCount() int {
	jm.mu.Lock()
	defer jm.mu.Unlock()
	return jm.reclaimCount
}

func (jm *jobManager) SnapshotState(auditID string) (job *activeJob, running bool, failedSave failedSaveState, hasFailedSave bool) {
	jm.mu.Lock()
	defer jm.mu.Unlock()
	job, running = jm.active[auditID]
	failedSave, hasFailedSave = jm.failedSaves[auditID]
	return job, running, failedSave, hasFailedSave
}

func (jm *jobManager) Reserve(auditID string, placeholder *activeJob) (failedSave failedSaveState, hasFailedSave bool, err error) {
	_, _, failedSave, hasFailedSave, err = jm.ReserveOrReplay(auditID, placeholder, "", "")
	return failedSave, hasFailedSave, err
}

func (jm *jobManager) ReserveOrReplay(auditID string, placeholder *activeJob, idempKey, idempFP string) (existing *activeJob, replay bool, failedSave failedSaveState, hasFailedSave bool, err error) {
	if placeholder == nil {
		return nil, false, failedSaveState{}, false, errors.New("placeholder job is required")
	}
	jm.mu.Lock()
	defer jm.mu.Unlock()
	if jm.active == nil {
		jm.active = map[string]*activeJob{}
	}
	if cur, running := jm.active[auditID]; running && cur != nil {
		if idempKey != "" {
			sameKey, sameFP := cur.matchesIdempotency(idempKey, idempFP)
			if sameKey && sameFP {
				return cur, true, failedSaveState{}, false, nil
			}
			if sameKey && !sameFP {
				return nil, false, failedSaveState{}, false, fmt.Errorf("IDEMPOTENCY_CONFLICT: idempotency_key %q is already in use for a different request", idempKey)
			}
		}
		return nil, false, failedSaveState{}, false, fmt.Errorf("audit %s is currently running; wait for completion or cancel before reverifying", auditID)
	}
	if idempKey != "" {
		placeholder.setIdempotency(idempKey, idempFP)
	}
	failedSave, hasFailedSave = jm.failedSaves[auditID]
	jm.active[auditID] = placeholder
	if len(jm.active) > jm.activePeak {
		jm.activePeak = len(jm.active)
	}
	return nil, false, failedSave, hasFailedSave, nil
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
	if len(jm.active) > jm.activePeak {
		jm.activePeak = len(jm.active)
	}
	jm.mu.Unlock()
}

func (jm *jobManager) Complete(auditID string, job *activeJob) {
	jm.mu.Lock()
	if cur, ok := jm.active[auditID]; ok && cur == job {
		delete(jm.active, auditID)
		if len(jm.active) == 0 && jm.activePeak >= reclaimThreshold {
			jm.active = make(map[string]*activeJob)
			jm.activePeak = 0
			jm.reclaimCount++
		}
	}
	jm.mu.Unlock()
}

func (jm *jobManager) maybeReclaimFailedSavesLocked() {
	if len(jm.failedSaves) == 0 && jm.failedSavesPeak >= reclaimThreshold {
		jm.failedSaves = make(map[string]failedSaveState)
		jm.failedSavesPeak = 0
		jm.reclaimCount++
	}
}

func shouldEvictFailedSave(fs failedSaveState, sess *persistence.Session, loadErr error) bool {
	if errors.Is(loadErr, os.ErrNotExist) {
		return true
	}
	if loadErr != nil || sess == nil {
		return false
	}
	if sess.Status != types.JobRunning || sess.OwnerPID != os.Getpid() {
		return true
	}
	curAttemptID := ""
	if sess.ActiveAttempt != nil {
		curAttemptID = sess.ActiveAttempt.AttemptID
	}
	return fs.attemptID != curAttemptID
}

// sweepFailedSaves checks expired or over-cap failedSaves entries against on-disk session state
// strictly outside jm.mu so disk/lock I/O never runs under the jobManager mutex.
func (jm *jobManager) sweepFailedSaves(skipAuditID string) {
	if jm.store == nil {
		return
	}
	now := jm.nowTime()

	type candidate struct {
		auditID string
		state   failedSaveState
	}

	jm.mu.Lock()
	overCap := len(jm.failedSaves) > maxFailedSaves
	var candidates []candidate
	for id, fs := range jm.failedSaves {
		if id == skipAuditID {
			continue
		}
		if overCap || !now.Before(fs.recordedAt.Add(failedSaveTTL)) {
			candidates = append(candidates, candidate{auditID: id, state: fs})
		}
	}
	jm.mu.Unlock()

	if len(candidates) == 0 {
		return
	}

	type sweepVerdict struct {
		auditID string
		state   failedSaveState
		evict   bool
	}
	verdicts := make([]sweepVerdict, 0, len(candidates))
	for _, c := range candidates {
		sess, err := jm.store.Load(c.auditID)
		verdicts = append(verdicts, sweepVerdict{
			auditID: c.auditID,
			state:   c.state,
			evict:   shouldEvictFailedSave(c.state, sess, err),
		})
	}

	jm.mu.Lock()
	for _, v := range verdicts {
		cur, ok := jm.failedSaves[v.auditID]
		if !ok || cur.attemptID != v.state.attemptID || !cur.recordedAt.Equal(v.state.recordedAt) {
			continue
		}
		if v.evict {
			delete(jm.failedSaves, v.auditID)
		} else if !now.Before(cur.recordedAt.Add(failedSaveTTL)) {
			// Still genuinely stuck same-PID active attempt: refresh TTL checkpoint to keep pinned.
			cur.recordedAt = now
			jm.failedSaves[v.auditID] = cur
		}
	}
	jm.maybeReclaimFailedSavesLocked()
	jm.mu.Unlock()
}

func (jm *jobManager) RecordSaveErr(job *activeJob, auditID, attemptID string, saveErr error) {
	if saveErr != nil {
		if job != nil {
			job.setSaveErr(saveErr)
		}
		now := jm.nowTime()
		var needSweep bool
		jm.mu.Lock()
		if jm.failedSaves == nil {
			jm.failedSaves = map[string]failedSaveState{}
		}
		jm.failedSaves[auditID] = failedSaveState{
			attemptID:  attemptID,
			err:        saveErr,
			recordedAt: now,
		}
		if len(jm.failedSaves) > jm.failedSavesPeak {
			jm.failedSavesPeak = len(jm.failedSaves)
		}
		if jm.store != nil {
			if len(jm.failedSaves) > maxFailedSaves {
				needSweep = true
			} else {
				for id, fs := range jm.failedSaves {
					if id != auditID && !now.Before(fs.recordedAt.Add(failedSaveTTL)) {
						needSweep = true
						break
					}
				}
			}
		}
		jm.mu.Unlock()
		if needSweep {
			jm.sweepFailedSaves(auditID)
		}
		return
	}
	if job != nil {
		job.setSaveErr(nil)
	}
	jm.ClearFailedSave(auditID)
}

func (jm *jobManager) ClearFailedSave(auditID string) {
	jm.mu.Lock()
	if _, ok := jm.failedSaves[auditID]; ok {
		delete(jm.failedSaves, auditID)
		jm.maybeReclaimFailedSavesLocked()
	}
	jm.mu.Unlock()
}

func (jm *jobManager) ClearFailedSaveIfAttempt(auditID, attemptID string) {
	jm.mu.Lock()
	if fs, ok := jm.failedSaves[auditID]; ok && (attemptID == "" || fs.attemptID == attemptID) {
		delete(jm.failedSaves, auditID)
		jm.maybeReclaimFailedSavesLocked()
	}
	jm.mu.Unlock()
}

type progressSubscriber struct {
	mu      sync.Mutex
	fn      engine.ProgressCallback
	lastSeq uint64
}

type activeJob struct {
	mu          sync.Mutex
	cancel      context.CancelFunc
	cancelled   bool
	attemptID   string
	idempKey    string
	idempFP     string
	done        chan struct{}
	progress    types.ProgressSnapshot
	progressSeq uint64
	saveErr     error
	subscribers map[int]*progressSubscriber
	nextSubID   int
}

func newPlaceholderJob(auditID, attemptID, activity string, cancelFn context.CancelFunc) *activeJob {
	var initSeq uint64
	if strings.TrimSpace(activity) != "" {
		initSeq = 1
	}
	j := &activeJob{
		attemptID:   attemptID,
		done:        make(chan struct{}),
		progressSeq: initSeq,
		progress: types.ProgressSnapshot{
			AuditID:   auditID,
			Status:    types.JobRunning,
			Activity:  activity,
			UpdatedAt: time.Now().UTC(),
		},
	}
	if cancelFn != nil {
		j.cancel = func() {
			j.markCancelled()
			cancelFn()
		}
	}
	return j
}

func (j *activeJob) markCancelled() (string, context.CancelFunc) {
	attemptID, cancelFn, _ := j.markCancelledIfAttempt("")
	return attemptID, cancelFn
}

func (j *activeJob) markCancelledIfAttempt(expectedAttemptID string) (string, context.CancelFunc, bool) {
	j.mu.Lock()
	if expectedAttemptID != "" && j.attemptID != expectedAttemptID {
		attemptID := j.attemptID
		j.mu.Unlock()
		return attemptID, nil, false
	}
	j.cancelled = true
	attemptID := j.attemptID
	cancelFn := j.cancel
	j.mu.Unlock()
	return attemptID, cancelFn, true
}

func (j *activeJob) setIdempotency(key, fp string) {
	j.mu.Lock()
	j.idempKey = key
	j.idempFP = fp
	j.mu.Unlock()
}

func (j *activeJob) matchesIdempotency(key, fp string) (sameKey, sameFP bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if key == "" || j.idempKey != key {
		return false, false
	}
	return true, j.idempFP == fp
}

func (j *activeJob) attachPrepCancel(attemptID string, cancelFn context.CancelFunc) bool {
	j.mu.Lock()
	alreadyCancelled := j.cancelled
	if attemptID != "" {
		j.attemptID = attemptID
	}
	j.cancel = func() {
		j.markCancelled()
		if cancelFn != nil {
			cancelFn()
		}
	}
	j.mu.Unlock()
	return alreadyCancelled
}

func (j *activeJob) isCancelled() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.cancelled
}

func (j *activeJob) setAttemptID(attemptID string) {
	j.mu.Lock()
	j.attemptID = attemptID
	j.mu.Unlock()
}

func (j *activeJob) attempt() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.attemptID
}

func (j *activeJob) setSaveErr(err error) {
	j.mu.Lock()
	j.saveErr = err
	j.mu.Unlock()
}

func (j *activeJob) saveError() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.saveErr
}

func (j *activeJob) attachLaunch(attemptID string, progress types.ProgressSnapshot, cancelFn context.CancelFunc) bool {
	j.mu.Lock()
	alreadyCancelled := j.cancelled
	if attemptID != "" {
		j.attemptID = attemptID
	}
	j.progress = progress
	j.progressSeq++
	j.cancel = func() {
		j.markCancelled()
		if cancelFn != nil {
			cancelFn()
		}
	}
	j.mu.Unlock()
	return alreadyCancelled
}

func (j *activeJob) subscribe(cb engine.ProgressCallback) func() {
	return j.subscribeMode(cb, false)
}

func (j *activeJob) subscribeWithReplay(cb engine.ProgressCallback) func() {
	return j.subscribeMode(cb, true)
}

func (j *activeJob) subscribeMode(cb engine.ProgressCallback, replayCurrent bool) func() {
	if cb == nil {
		return func() {}
	}
	sub := &progressSubscriber{fn: cb}
	j.mu.Lock()
	id := j.nextSubID
	j.nextSubID++
	if j.subscribers == nil {
		j.subscribers = map[int]*progressSubscriber{}
	}
	snap := j.progress
	replaySeq := j.progressSeq
	done := false
	select {
	case <-j.done:
		done = true
	default:
	}
	shouldReplay := replayCurrent && !done && strings.TrimSpace(snap.Activity) != ""
	if shouldReplay {
		// Hold sub.mu before registering sub in j.subscribers so concurrent publish()
		// cannot invoke cb with a newer snapshot ahead of the replay snapshot.
		sub.mu.Lock()
	}
	j.subscribers[id] = sub
	j.mu.Unlock()
	if shouldReplay {
		func() {
			defer sub.mu.Unlock()
			sub.lastSeq = replaySeq
			sub.fn(snap)
		}()
	}
	return func() {
		j.mu.Lock()
		delete(j.subscribers, id)
		j.mu.Unlock()
	}
}

// progressSubscription allows StartAudit and Reverify callers to attach a progress callback
// to the activeJob BEFORE LaunchRound starts background reviewer goroutines, eliminating
// dropped early progress notifications without risking subscriber leaks.
type progressSubscription struct {
	mu       sync.Mutex
	cb       engine.ProgressCallback
	attached bool
	closed   bool
	unsub    func()
}

func newProgressSubscription(cb engine.ProgressCallback) *progressSubscription {
	if cb == nil {
		return nil
	}
	return &progressSubscription{cb: cb}
}

func (p *progressSubscription) attach(job *activeJob, replayCurrent bool) {
	if p == nil || job == nil {
		return
	}
	p.mu.Lock()
	if p.closed || p.attached || p.cb == nil {
		p.mu.Unlock()
		return
	}
	p.attached = true
	cb := p.cb
	p.mu.Unlock()

	var unsub func()
	if replayCurrent {
		unsub = job.subscribeWithReplay(cb)
	} else {
		unsub = job.subscribe(cb)
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		unsub()
		return
	}
	p.unsub = unsub
	p.mu.Unlock()
}

func (p *progressSubscription) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.closed = true
	unsub := p.unsub
	p.unsub = nil
	p.mu.Unlock()
	if unsub != nil {
		unsub()
	}
}

func (j *activeJob) publish(snap types.ProgressSnapshot) {
	j.mu.Lock()
	j.progressSeq++
	seq := j.progressSeq
	j.progress = snap
	subs := make([]*progressSubscriber, 0, len(j.subscribers))
	for _, sub := range j.subscribers {
		if sub != nil {
			subs = append(subs, sub)
		}
	}
	j.mu.Unlock()
	for _, sub := range subs {
		func() {
			sub.mu.Lock()
			defer sub.mu.Unlock()
			if seq > sub.lastSeq {
				sub.lastSeq = seq
				sub.fn(snap)
			}
		}()
	}
}

func (j *activeJob) snapshotProgress() types.ProgressSnapshot {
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
