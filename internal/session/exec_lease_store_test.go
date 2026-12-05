package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/types"
)

func testExecWorkspaceHash(seed string) string {
	return types.SHA256Hex([]byte(seed))
}

func makeValidTaskApproval(wsHash string, now time.Time) types.TaskApprovalRecord {
	return types.TaskApprovalRecord{
		WorkspaceHash:       wsHash,
		CanonicalWorkspace:  "/repo/demo",
		AuditID:             "aud_exec_1",
		TaskID:              "task_1",
		TaskRevision:        2,
		AffectedFilesDigest: ComputeAffectedFilesDigest([]string{"internal/a.go", "internal/b.go"}),
		ApprovedBy:          "operator",
		Reason:              "approved scoped task execution",
		ApprovedAt:          now,
		ExpiresAt:           now.Add(time.Hour),
	}
}

func makeValidConsequentialConfirmation(wsHash string, now time.Time) types.ConsequentialConfirmationRecord {
	return types.ConsequentialConfirmationRecord{
		WorkspaceHash:              wsHash,
		CanonicalWorkspace:         "/repo/demo",
		AuditID:                    "aud_exec_1",
		TaskID:                     "task_1",
		TaskRevision:               2,
		ExecutionAttemptID:         "att_001",
		PreWriteBaseManifestSHA256: types.SHA256Hex([]byte("base-manifest-v1")),
		ImmutableStagedPatchSHA256: types.SHA256Hex([]byte("patch-bytes-v1")),
		OperationKind:              "promote",
		TargetPathsDigest:          ComputeAffectedFilesDigest([]string{"internal/a.go"}),
		ApprovedBy:                 "operator",
		Reason:                     "verified exact staged patch",
		ConfirmedAt:                now,
		ExpiresAt:                  now.Add(30 * time.Minute),
	}
}

func TestExecutionLeaseStoreNilZeroLazyAndReadOnlyNoArtifacts(t *testing.T) {
	if got := (*ExecutionLeaseStore)(nil).ActiveLockCount(); got != 0 {
		t.Fatalf("(*ExecutionLeaseStore)(nil).ActiveLockCount() = %d, want 0", got)
	}
	if got := (&ExecutionLeaseStore{}).ActiveLockCount(); got != 0 {
		t.Fatalf("(&ExecutionLeaseStore{}).ActiveLockCount() = %d, want 0", got)
	}
	// Nil receiver setters must be no-ops.
	(*ExecutionLeaseStore)(nil).SetClock(nil)
	(*ExecutionLeaseStore)(nil).SetPIDAlive(nil)
	(*ExecutionLeaseStore)(nil).SetCurrentPID(nil)

	wsHash := testExecWorkspaceHash("ws-nil-check")
	t0 := time.Date(2026, 12, 5, 19, 0, 0, 0, time.UTC)

	for name, err := range map[string]error{
		"nil LeasePath":           func() error { _, e := (*ExecutionLeaseStore)(nil).LeasePath(wsHash); return e }(),
		"zero LeasePath":          func() error { _, e := (&ExecutionLeaseStore{}).LeasePath(wsHash); return e }(),
		"nil AcquireLease":        func() error { _, e := (*ExecutionLeaseStore)(nil).AcquireLease(wsHash, "/ws", "aud", "t1", "att", 60); return e }(),
		"zero HeartbeatLease":     func() error { _, e := (&ExecutionLeaseStore{}).HeartbeatLease(wsHash, "att"); return e }(),
		"nil BeginPromotion":      func() error { _, e := (*ExecutionLeaseStore)(nil).BeginPromotionIntent(wsHash, "att", types.PromotionIntent{}); return e }(),
		"nil CommitPromotion":     func() error { _, e := (*ExecutionLeaseStore)(nil).CommitPromotionIntent(wsHash, "att"); return e }(),
		"nil QuarantineLease":     func() error { _, e := (*ExecutionLeaseStore)(nil).QuarantineLease(wsHash, "att", "r", ""); return e }(),
		"nil ReconcileQuarantine": (*ExecutionLeaseStore)(nil).ReconcileQuarantine(wsHash),
		"nil ReleaseLease":        (*ExecutionLeaseStore)(nil).ReleaseLease(wsHash, "att"),
		"nil LoadArtifactFree":    func() error { _, e := (*ExecutionLeaseStore)(nil).LoadLeaseArtifactFree(wsHash); return e }(),
		"nil RecoverAllLeases":    func() error { _, _, e := (*ExecutionLeaseStore)(nil).RecoverAllLeases(); return e }(),
		"nil SaveTaskApproval":    func() error { _, e := (*ExecutionLeaseStore)(nil).SaveTaskApproval(makeValidTaskApproval(wsHash, t0)); return e }(),
		"nil FindTaskApproval":    func() error { _, e := (*ExecutionLeaseStore)(nil).FindValidTaskApproval(wsHash, "a", "t", 1, "d", t0); return e }(),
		"nil SaveConfirm":         func() error { _, e := (*ExecutionLeaseStore)(nil).SaveConsequentialConfirmation(makeValidConsequentialConfirmation(wsHash, t0)); return e }(),
		"nil FindConfirm":         func() error { _, e := (*ExecutionLeaseStore)(nil).FindValidConsequentialConfirmation(wsHash, "a", "t", 1, "att", "b", "p", "d", t0); return e }(),
	} {
		if err == nil || !strings.Contains(err.Error(), "not initialized") {
			t.Fatalf("%s error = %v, want initialized error", name, err)
		}
	}

	// Lazy construction and read-only lookups on nonexistent directory must create ZERO dirs or files.
	root := t.TempDir()
	sessionsDir := filepath.Join(root, "nonexistent_sessions")
	store := NewExecutionLeaseStore(sessionsDir)

	if _, err := os.Stat(sessionsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("NewExecutionLeaseStore created sessionsDir unexpectedly: %v", err)
	}

	// Path validation rejects traversal and bad IDs without touching disk.
	for _, bad := range []string{"", "../evil", "..\\evil", "a/b", "a.b", "ws id"} {
		if _, err := store.LeasePath(bad); err == nil {
			t.Fatalf("LeasePath(%q) expected validation error", bad)
		}
		if _, err := store.AcquireLease(bad, "/ws", "aud", "t1", "att", 60); err == nil {
			t.Fatalf("AcquireLease(%q) expected validation error", bad)
		}
	}

	if got, err := store.LoadLeaseArtifactFree(wsHash); !errors.Is(err, os.ErrNotExist) || got != nil {
		t.Fatalf("LoadLeaseArtifactFree(absent) = (%+v, %v), want (nil, os.ErrNotExist)", got, err)
	}
	if app, err := store.FindValidTaskApproval(wsHash, "aud_exec_1", "task_1", 2, "dig", t0); err != nil || app != nil {
		t.Fatalf("FindValidTaskApproval(absent) = (%+v, %v), want (nil, nil)", app, err)
	}
	if conf, err := store.FindValidConsequentialConfirmation(wsHash, "aud_exec_1", "task_1", 2, "att_001", "b", "p", "d", t0); err != nil || conf != nil {
		t.Fatalf("FindValidConsequentialConfirmation(absent) = (%+v, %v), want (nil, nil)", conf, err)
	}
	if q, r, err := store.RecoverAllLeases(); err != nil || q != nil || r != nil {
		t.Fatalf("RecoverAllLeases(absent) = (%v, %v, %v), want (nil, nil, nil)", q, r, err)
	}

	// Mutating operations on absent lease must also fail with ErrWorkspaceLeaseNotFound without creating dirs.
	if _, err := store.HeartbeatLease(wsHash, "att_1"); !errors.Is(err, ErrWorkspaceLeaseNotFound) || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("HeartbeatLease(absent) = %v, want ErrWorkspaceLeaseNotFound + os.ErrNotExist", err)
	}
	if err := store.ReleaseLease(wsHash, "att_1"); !errors.Is(err, ErrWorkspaceLeaseNotFound) {
		t.Fatalf("ReleaseLease(absent) = %v, want ErrWorkspaceLeaseNotFound", err)
	}
	if err := store.ReconcileQuarantine(wsHash); !errors.Is(err, ErrWorkspaceLeaseNotFound) {
		t.Fatalf("ReconcileQuarantine(absent) = %v, want ErrWorkspaceLeaseNotFound", err)
	}

	if _, err := os.Stat(sessionsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("absent lookups created sessionsDir unexpectedly: %v", err)
	}
	if store.ActiveLockCount() != 0 {
		t.Fatalf("ActiveLockCount() = %d, want 0", store.ActiveLockCount())
	}
}

func TestExecutionLeaseStoreAcquireMutualExclusionConcurrentRace(t *testing.T) {
	sessionsDir := t.TempDir()
	wsHash := testExecWorkspaceHash("ws-race")

	// Use two distinct store instances pointing to the same sessionsDir so both
	// in-process KeyedMutex and OS file locking are exercised under -race.
	s1 := NewExecutionLeaseStore(sessionsDir)
	s2 := NewExecutionLeaseStore(sessionsDir)
	t0 := time.Date(2026, 12, 5, 19, 10, 0, 0, time.UTC)
	for _, s := range []*ExecutionLeaseStore{s1, s2} {
		s.SetClock(func() time.Time { return t0 })
		s.SetPIDAlive(func(pid int) bool { return pid > 0 })
	}
	s1.SetCurrentPID(func() int { return 1001 })
	s2.SetCurrentPID(func() int { return 1002 })

	const workers = 16
	var (
		wg        sync.WaitGroup
		succeeded int32
		busyCount int32
		otherErr  atomic.Value
		winnerAtt atomic.Value
	)

	startGate := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		idx := i
		st := s1
		if idx%2 == 1 {
			st = s2
		}
		go func(store *ExecutionLeaseStore, id int) {
			defer wg.Done()
			<-startGate
			attID := fmt.Sprintf("att_%02d", id)
			lease, err := store.AcquireLease(wsHash, "/repo/race", "aud_race", "task_race", attID, 60)
			if err == nil {
				if lease == nil || lease.Status != types.WorkspaceLeaseActive || lease.AttemptID != attID {
					otherErr.Store(fmt.Sprintf("unexpected lease payload: %+v", lease))
					return
				}
				atomic.AddInt32(&succeeded, 1)
				winnerAtt.Store(attID)
				return
			}
			if errors.Is(err, ErrWorkspaceLeaseBusy) {
				atomic.AddInt32(&busyCount, 1)
				return
			}
			otherErr.Store(fmt.Sprintf("unexpected error for %s: %v", attID, err))
		}(st, idx)
	}
	close(startGate)
	wg.Wait()

	if v := otherErr.Load(); v != nil {
		t.Fatalf("concurrent AcquireLease unexpected error: %v", v)
	}
	if succeeded != 1 {
		t.Fatalf("concurrent AcquireLease succeeded=%d, want exactly 1 (busy=%d)", succeeded, busyCount)
	}
	if busyCount != workers-1 {
		t.Fatalf("concurrent AcquireLease busyCount=%d, want %d", busyCount, workers-1)
	}

	// Verify LoadLeaseArtifactFree works without creating extra .lock files.
	lockFile := filepath.Join(sessionsDir, "locks", "exec_"+wsHash+".lock")
	_ = os.Remove(lockFile)
	loaded, err := s1.LoadLeaseArtifactFree(wsHash)
	if err != nil {
		t.Fatalf("LoadLeaseArtifactFree: %v", err)
	}
	if loaded.AttemptID != winnerAtt.Load().(string) {
		t.Fatalf("loaded AttemptID = %q, want %q", loaded.AttemptID, winnerAtt.Load().(string))
	}
	assertNoLockFilesUnder(t, sessionsDir)

	if s1.ActiveLockCount() != 0 || s2.ActiveLockCount() != 0 {
		t.Fatalf("non-zero ActiveLockCount after completion: s1=%d s2=%d", s1.ActiveLockCount(), s2.ActiveLockCount())
	}
}

func TestExecutionLeaseStoreLifecycleHeartbeatTTLAndReentrantRefresh(t *testing.T) {
	sessionsDir := t.TempDir()
	store := NewExecutionLeaseStore(sessionsDir)
	now := time.Date(2026, 12, 5, 20, 0, 0, 0, time.UTC)
	curPID := 4001
	alive := map[int]bool{4001: true, 4002: true}
	store.SetClock(func() time.Time { return now })
	store.SetPIDAlive(func(pid int) bool { return alive[pid] })
	store.SetCurrentPID(func() int { return curPID })

	wsHash := testExecWorkspaceHash("ws-lifecycle")

	// Acquire initial lease with 30s TTL.
	l1, err := store.AcquireLease(wsHash, "/repo/life", "aud_1", "task_1", "att_1", 30)
	if err != nil {
		t.Fatalf("AcquireLease initial: %v", err)
	}
	if l1.OwnerPID != 4001 || l1.Status != types.WorkspaceLeaseActive || !l1.AcquiredAt.Equal(now) || !l1.HeartbeatAt.Equal(now) {
		t.Fatalf("unexpected initial lease: %+v", l1)
	}

	// Verify lease path layout.
	wantPath := filepath.Join(sessionsDir, "locks", "exec_"+wsHash+".json")
	gotPath, err := store.LeasePath(wsHash)
	if err != nil || gotPath != wantPath {
		t.Fatalf("LeasePath = (%q, %v), want %q", gotPath, err, wantPath)
	}

	// Different attempt even from same PID fails with ErrWorkspaceLeaseBusy while unexpired.
	if _, err := store.AcquireLease(wsHash, "/repo/life", "aud_1", "task_1", "att_other", 30); !errors.Is(err, ErrWorkspaceLeaseBusy) {
		t.Fatalf("AcquireLease(different attempt, same live PID) = %v, want ErrWorkspaceLeaseBusy", err)
	}

	// Heartbeat fails on wrong attemptID or wrong OwnerPID.
	if _, err := store.HeartbeatLease(wsHash, "att_wrong"); !errors.Is(err, ErrWorkspaceLeaseMismatch) {
		t.Fatalf("HeartbeatLease(wrong attempt) = %v, want ErrWorkspaceLeaseMismatch", err)
	}
	curPID = 4002
	if _, err := store.HeartbeatLease(wsHash, "att_1"); !errors.Is(err, ErrWorkspaceLeaseMismatch) {
		t.Fatalf("HeartbeatLease(wrong pid) = %v, want ErrWorkspaceLeaseMismatch", err)
	}

	// Re-entrant AcquireLease by same attemptID & OwnerPID refreshes HeartbeatAt.
	curPID = 4001
	now = now.Add(15 * time.Second)
	refreshed, err := store.AcquireLease(wsHash, "/repo/life", "aud_1", "task_1", "att_1", 30)
	if err != nil {
		t.Fatalf("AcquireLease(re-entrant): %v", err)
	}
	if !refreshed.AcquiredAt.Equal(l1.AcquiredAt) || !refreshed.HeartbeatAt.Equal(now) {
		t.Fatalf("re-entrant AcquireLease did not refresh HeartbeatAt properly: %+v", refreshed)
	}

	// HeartbeatLease advances HeartbeatAt.
	now = now.Add(10 * time.Second)
	hb, err := store.HeartbeatLease(wsHash, "att_1")
	if err != nil {
		t.Fatalf("HeartbeatLease: %v", err)
	}
	if !hb.HeartbeatAt.Equal(now) {
		t.Fatalf("HeartbeatLease HeartbeatAt = %v, want %v", hb.HeartbeatAt, now)
	}

	// Just before TTL expiration (29s after last heartbeat), another live PID gets ErrWorkspaceLeaseBusy.
	curPID = 4002
	now = hb.HeartbeatAt.Add(29 * time.Second)
	if _, err := store.AcquireLease(wsHash, "/repo/life", "aud_1", "task_1", "att_2", 30); !errors.Is(err, ErrWorkspaceLeaseBusy) {
		t.Fatalf("AcquireLease(unexpired) = %v, want ErrWorkspaceLeaseBusy", err)
	}

	// At exact TTL expiration (now == HeartbeatAt + 30s) for non-promoting lease, pid 4002 replaces it cleanly.
	now = hb.HeartbeatAt.Add(30 * time.Second)
	l2, err := store.AcquireLease(wsHash, "/repo/life", "aud_1", "task_1", "att_2", 0)
	if err != nil {
		t.Fatalf("AcquireLease(expired non-promoting): %v", err)
	}
	if l2.AttemptID != "att_2" || l2.OwnerPID != 4002 || l2.LeaseTTLSeconds != 0 {
		t.Fatalf("unexpected replaced lease: %+v", l2)
	}

	// TTL <= 0 never expires while owner is alive.
	curPID = 4001
	now = now.Add(24 * time.Hour)
	if _, err := store.AcquireLease(wsHash, "/repo/life", "aud_1", "task_1", "att_3", 60); !errors.Is(err, ErrWorkspaceLeaseBusy) {
		t.Fatalf("AcquireLease(ttl<=0 alive) = %v, want ErrWorkspaceLeaseBusy", err)
	}

	// ReleaseLease rejects wrong attemptID, succeeds on matching attemptID.
	if err := store.ReleaseLease(wsHash, "att_wrong"); !errors.Is(err, ErrWorkspaceLeaseMismatch) {
		t.Fatalf("ReleaseLease(wrong attempt) = %v, want ErrWorkspaceLeaseMismatch", err)
	}
	if err := store.ReleaseLease(wsHash, "att_2"); err != nil {
		t.Fatalf("ReleaseLease(att_2): %v", err)
	}
	if _, err := store.LoadLeaseArtifactFree(wsHash); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadLeaseArtifactFree after release = %v, want os.ErrNotExist", err)
	}
}

func TestExecutionLeaseStoreDeadPromotingQuarantineAndRecovery(t *testing.T) {
	sessionsDir := t.TempDir()
	store := NewExecutionLeaseStore(sessionsDir)
	now := time.Date(2026, 12, 5, 20, 30, 0, 0, time.UTC)
	curPID := 5001
	alive := map[int]bool{5001: true, 5002: true}
	store.SetClock(func() time.Time { return now })
	store.SetPIDAlive(func(pid int) bool { return alive[pid] })
	store.SetCurrentPID(func() int { return curPID })

	wsPromDeadRec := testExecWorkspaceHash("ws-promoting-dead-recover")
	wsPromDeadAcq := testExecWorkspaceHash("ws-promoting-dead-acquire")
	wsDeadNonProm := testExecWorkspaceHash("ws-dead-non-promoting")
	wsLiveActive := testExecWorkspaceHash("ws-live-active")

	// 1. Setup dead-PID PROMOTING lease for RecoverAllLeases test.
	if _, err := store.AcquireLease(wsPromDeadRec, "/repo/1", "aud_1", "task_1", "att_p1", 60); err != nil {
		t.Fatalf("AcquireLease wsPromDeadRec: %v", err)
	}
	intent := types.PromotionIntent{
		TaskRevision:            2,
		TargetFiles:             []string{"a.go"},
		PreWriteHashes:          map[string]string{"a.go": "pre"},
		ExpectedPostWriteHashes: map[string]string{"a.go": "post"},
	}
	withIntent, err := store.BeginPromotionIntent(wsPromDeadRec, "att_p1", intent)
	if err != nil {
		t.Fatalf("BeginPromotionIntent: %v", err)
	}
	// Mutating caller's intent map/slice after BeginPromotionIntent must not affect stored state.
	intent.TargetFiles[0] = "mutated.go"
	intent.PreWriteHashes["a.go"] = "mutated"
	if withIntent.PromotionIntent == nil ||
		withIntent.PromotionIntent.Status != types.PromotionIntentPromoting ||
		withIntent.PromotionIntent.OwnerPID != 5001 ||
		withIntent.PromotionIntent.TargetFiles[0] != "a.go" ||
		withIntent.PromotionIntent.PreWriteHashes["a.go"] != "pre" {
		t.Fatalf("unexpected BeginPromotionIntent result: %+v", withIntent.PromotionIntent)
	}

	// While ACTIVE + PROMOTING (even with live owner), ReleaseLease MUST refuse with ErrWorkspaceLeaseQuarantined!
	if err := store.ReleaseLease(wsPromDeadRec, "att_p1"); !errors.Is(err, ErrWorkspaceLeaseQuarantined) {
		t.Fatalf("ReleaseLease(PROMOTING) = %v, want ErrWorkspaceLeaseQuarantined", err)
	}
	// ReconcileQuarantine MUST refuse while ACTIVE with live owner!
	if err := store.ReconcileQuarantine(wsPromDeadRec); !errors.Is(err, ErrWorkspaceLeaseBusy) {
		t.Fatalf("ReconcileQuarantine(ACTIVE live) = %v, want ErrWorkspaceLeaseBusy", err)
	}

	// 2. Setup dead-PID non-promoting lease and live-PID active lease.
	if _, err := store.AcquireLease(wsDeadNonProm, "/repo/2", "aud_2", "task_2", "att_dead_np", 60); err != nil {
		t.Fatalf("AcquireLease wsDeadNonProm: %v", err)
	}
	curPID = 5002
	if _, err := store.AcquireLease(wsLiveActive, "/repo/3", "aud_3", "task_3", "att_live", 60); err != nil {
		t.Fatalf("AcquireLease wsLiveActive: %v", err)
	}

	// Simulate PID 5001 dying; PID 5002 stays alive.
	alive[5001] = false
	now = now.Add(5 * time.Minute)

	// ReconcileQuarantine refuses an ACTIVE dead non-promoting lease because it is not QUARANTINED.
	if err := store.ReconcileQuarantine(wsDeadNonProm); !errors.Is(err, ErrWorkspaceLeaseMismatch) {
		t.Fatalf("ReconcileQuarantine(ACTIVE dead) = %v, want ErrWorkspaceLeaseMismatch", err)
	}

	// Run RecoverAllLeases.
	quarantined, releasedDead, err := store.RecoverAllLeases()
	if err != nil {
		t.Fatalf("RecoverAllLeases: %v", err)
	}
	if len(quarantined) != 1 || quarantined[0].WorkspaceHash != wsPromDeadRec {
		t.Fatalf("RecoverAllLeases quarantined = %+v, want [%s]", quarantined, wsPromDeadRec)
	}
	if quarantined[0].Status != types.WorkspaceLeaseQuarantined ||
		quarantined[0].QuarantinedReason != quarantinedDeadPromotingReason ||
		quarantined[0].PromotionIntent == nil ||
		quarantined[0].PromotionIntent.Status != types.PromotionIntentInterrupted {
		t.Fatalf("unexpected quarantined lease record: %+v", quarantined[0])
	}
	if len(releasedDead) != 1 || releasedDead[0].WorkspaceHash != wsDeadNonProm || releasedDead[0].AttemptID != "att_dead_np" {
		t.Fatalf("RecoverAllLeases releasedDead = %+v, want [%s/att_dead_np]", releasedDead, wsDeadNonProm)
	}

	// Verify dead non-promoting lease file was removed, live-PID lease untouched, quarantined persisted.
	if _, err := store.LoadLeaseArtifactFree(wsDeadNonProm); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadLeaseArtifactFree(wsDeadNonProm) after recover = %v, want os.ErrNotExist", err)
	}
	liveLoaded, err := store.LoadLeaseArtifactFree(wsLiveActive)
	if err != nil || liveLoaded.AttemptID != "att_live" || liveLoaded.Status != types.WorkspaceLeaseActive {
		t.Fatalf("live lease unexpectedly altered: (%+v, %v)", liveLoaded, err)
	}
	qLoaded, err := store.LoadLeaseArtifactFree(wsPromDeadRec)
	if err != nil || qLoaded.Status != types.WorkspaceLeaseQuarantined || qLoaded.PromotionIntent.Status != types.PromotionIntentInterrupted {
		t.Fatalf("quarantined lease load mismatch: (%+v, %v)", qLoaded, err)
	}

	// AcquireLease and ReleaseLease MUST refuse quarantined lease!
	if _, err := store.AcquireLease(wsPromDeadRec, "/repo/1", "aud_1", "task_new", "att_new", 60); !errors.Is(err, ErrWorkspaceLeaseQuarantined) {
		t.Fatalf("AcquireLease(QUARANTINED) = %v, want ErrWorkspaceLeaseQuarantined", err)
	}
	if err := store.ReleaseLease(wsPromDeadRec, "att_p1"); !errors.Is(err, ErrWorkspaceLeaseQuarantined) {
		t.Fatalf("ReleaseLease(QUARANTINED) = %v, want ErrWorkspaceLeaseQuarantined", err)
	}

	// RecoverAllLeases called again reports already-quarantined lease without disturbing live lease.
	q2, r2, err := store.RecoverAllLeases()
	if err != nil || len(q2) != 1 || q2[0].WorkspaceHash != wsPromDeadRec || len(r2) != 0 {
		t.Fatalf("second RecoverAllLeases = (%+v, %+v, %v)", q2, r2, err)
	}

	// ReconcileQuarantine clears the quarantined lease, allowing a new AcquireLease.
	if err := store.ReconcileQuarantine(wsPromDeadRec); err != nil {
		t.Fatalf("ReconcileQuarantine: %v", err)
	}
	if _, err := store.LoadLeaseArtifactFree(wsPromDeadRec); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadLeaseArtifactFree after ReconcileQuarantine = %v, want os.ErrNotExist", err)
	}
	reacquired, err := store.AcquireLease(wsPromDeadRec, "/repo/1", "aud_1", "task_new", "att_new", 60)
	if err != nil || reacquired.AttemptID != "att_new" {
		t.Fatalf("AcquireLease after ReconcileQuarantine = (%+v, %v)", reacquired, err)
	}

	// 3. Test AcquireLease encountering a dead-PID PROMOTING lease directly (without prior RecoverAllLeases).
	alive[5003] = true
	curPID = 5003
	if _, err := store.AcquireLease(wsPromDeadAcq, "/repo/4", "aud_4", "task_4", "att_p4", 60); err != nil {
		t.Fatalf("AcquireLease wsPromDeadAcq: %v", err)
	}
	if _, err := store.BeginPromotionIntent(wsPromDeadAcq, "att_p4", types.PromotionIntent{TaskRevision: 1}); err != nil {
		t.Fatalf("BeginPromotionIntent wsPromDeadAcq: %v", err)
	}
	alive[5003] = false
	curPID = 5002
	if _, err := store.AcquireLease(wsPromDeadAcq, "/repo/4", "aud_4", "task_5", "att_p5", 60); !errors.Is(err, ErrWorkspaceLeaseQuarantined) {
		t.Fatalf("AcquireLease(dead PROMOTING) = %v, want ErrWorkspaceLeaseQuarantined", err)
	}
	persistedQ, err := store.LoadLeaseArtifactFree(wsPromDeadAcq)
	if err != nil || persistedQ.Status != types.WorkspaceLeaseQuarantined ||
		persistedQ.QuarantinedReason != quarantinedDeadPromotingReason ||
		persistedQ.PromotionIntent == nil ||
		persistedQ.PromotionIntent.Status != types.PromotionIntentInterrupted {
		t.Fatalf("AcquireLease did not persist quarantine on dead PROMOTING lease: (%+v, %v)", persistedQ, err)
	}

	// 4. Test AcquireLease replacing a dead-PID non-promoting (and dead COMMITTED) lease cleanly.
	wsDeadCommitted := testExecWorkspaceHash("ws-dead-committed")
	alive[5004] = true
	curPID = 5004
	if _, err := store.AcquireLease(wsDeadCommitted, "/repo/5", "aud_5", "task_5", "att_c1", 60); err != nil {
		t.Fatalf("AcquireLease wsDeadCommitted: %v", err)
	}
	if _, err := store.BeginPromotionIntent(wsDeadCommitted, "att_c1", types.PromotionIntent{TaskRevision: 1}); err != nil {
		t.Fatalf("BeginPromotionIntent wsDeadCommitted: %v", err)
	}
	committed, err := store.CommitPromotionIntent(wsDeadCommitted, "att_c1")
	if err != nil || committed.PromotionIntent.Status != types.PromotionIntentCommitted {
		t.Fatalf("CommitPromotionIntent = (%+v, %v)", committed, err)
	}
	alive[5004] = false
	curPID = 5002
	replaced, err := store.AcquireLease(wsDeadCommitted, "/repo/5", "aud_5", "task_6", "att_c2", 60)
	if err != nil || replaced.AttemptID != "att_c2" || replaced.OwnerPID != 5002 || replaced.PromotionIntent != nil {
		t.Fatalf("AcquireLease(dead COMMITTED) = (%+v, %v)", replaced, err)
	}

	// 5. Test explicit QuarantineLease transition.
	qExplicit, err := store.QuarantineLease(wsDeadCommitted, "att_c2", "rollback conflict on a.go", types.PromotionIntentRollbackConflict)
	if err != nil {
		t.Fatalf("QuarantineLease: %v", err)
	}
	if qExplicit.Status != types.WorkspaceLeaseQuarantined ||
		qExplicit.QuarantinedReason != "rollback conflict on a.go" ||
		qExplicit.PromotionIntent == nil ||
		qExplicit.PromotionIntent.Status != types.PromotionIntentRollbackConflict {
		t.Fatalf("unexpected QuarantineLease result: %+v", qExplicit)
	}
}

func TestExecutionLeaseStoreTaskApprovalBindingTamperAndExpiry(t *testing.T) {
	sessionsDir := t.TempDir()
	store := NewExecutionLeaseStore(sessionsDir)
	t0 := time.Date(2026, 12, 5, 21, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return t0 })

	// Verify ComputeAffectedFilesDigest normalization & non-mutation.
	pathsA := []string{" ./pkg\\b.go ", "pkg/a.go", "pkg/b.go", "", "  ", "."}
	pathsACopy := append([]string(nil), pathsA...)
	digA := ComputeAffectedFilesDigest(pathsA)
	if !reflect.DeepEqual(pathsA, pathsACopy) {
		t.Fatalf("ComputeAffectedFilesDigest mutated caller slice: got %v want %v", pathsA, pathsACopy)
	}
	digB := ComputeAffectedFilesDigest([]string{"pkg/a.go", "pkg/b.go"})
	if digA != digB || len(digA) != 64 {
		t.Fatalf("ComputeAffectedFilesDigest canonical mismatch: %q vs %q", digA, digB)
	}
	if digDiff := ComputeAffectedFilesDigest([]string{"pkg/a.go", "pkg/c.go"}); digDiff == digA {
		t.Fatalf("distinct file sets produced identical digest")
	}

	wsHash := testExecWorkspaceHash("ws-approval")

	// Validation rejects missing required fields and invalid expiry window.
	badCases := []struct {
		name   string
		mutate func(*types.TaskApprovalRecord)
	}{
		{"empty workspace_hash", func(r *types.TaskApprovalRecord) { r.WorkspaceHash = "" }},
		{"traversal workspace_hash", func(r *types.TaskApprovalRecord) { r.WorkspaceHash = "../evil" }},
		{"empty canonical_workspace", func(r *types.TaskApprovalRecord) { r.CanonicalWorkspace = " " }},
		{"empty audit_id", func(r *types.TaskApprovalRecord) { r.AuditID = "" }},
		{"empty task_id", func(r *types.TaskApprovalRecord) { r.TaskID = "" }},
		{"zero task_revision", func(r *types.TaskApprovalRecord) { r.TaskRevision = 0 }},
		{"empty approved_by", func(r *types.TaskApprovalRecord) { r.ApprovedBy = "" }},
		{"empty reason", func(r *types.TaskApprovalRecord) { r.Reason = "" }},
		{"expires equal approved", func(r *types.TaskApprovalRecord) { r.ExpiresAt = r.ApprovedAt }},
		{"expires before approved", func(r *types.TaskApprovalRecord) { r.ExpiresAt = r.ApprovedAt.Add(-time.Second) }},
		{"invalid approval_id", func(r *types.TaskApprovalRecord) { r.ApprovalID = "../bad" }},
	}
	for _, tc := range badCases {
		rec := makeValidTaskApproval(wsHash, t0)
		tc.mutate(&rec)
		if _, err := store.SaveTaskApproval(rec); !errors.Is(err, ErrInvalidApprovalRecord) {
			t.Fatalf("SaveTaskApproval(%s) = %v, want ErrInvalidApprovalRecord", tc.name, err)
		}
	}

	// Save older and newer valid approvals; FindValidTaskApproval returns newest and creates zero .lock files on scan.
	rec1 := makeValidTaskApproval(wsHash, t0)
	rec1.AffectedFilesDigest = digA
	saved1, err := store.SaveTaskApproval(rec1)
	if err != nil {
		t.Fatalf("SaveTaskApproval(1): %v", err)
	}
	if !strings.HasPrefix(saved1.ApprovalID, "tapr_") || len(saved1.ApprovalID) != len("tapr_")+12 {
		t.Fatalf("unexpected minted ApprovalID %q", saved1.ApprovalID)
	}
	if !VerifyTaskApprovalDigest(saved1) {
		t.Fatalf("VerifyTaskApprovalDigest(saved1) = false")
	}

	// Verify file lives strictly under <sessionsDir>/approvals/task_<id>.json (never collab/ or locks/).
	expectedFile := filepath.Join(sessionsDir, "approvals", "task_"+saved1.ApprovalID+".json")
	if _, err := os.Stat(expectedFile); err != nil {
		t.Fatalf("expected approval file at %s: %v", expectedFile, err)
	}
	if _, err := os.Stat(filepath.Join(sessionsDir, "collab")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("SaveTaskApproval unexpectedly touched collab dir: %v", err)
	}

	// Digest must be timezone/monotonic-clock invariant.
	tzLoc := time.FixedZone("UTC+8", 8*3600)
	saved1NonUTC := saved1
	saved1NonUTC.ApprovedAt = saved1.ApprovedAt.In(tzLoc)
	saved1NonUTC.ExpiresAt = saved1.ExpiresAt.In(tzLoc)
	if !VerifyTaskApprovalDigest(saved1NonUTC) {
		t.Fatalf("VerifyTaskApprovalDigest failed across timezone conversion")
	}

	// Save a newer approval for the same binding.
	rec2 := makeValidTaskApproval(wsHash, t0.Add(5*time.Minute))
	rec2.AffectedFilesDigest = digA
	saved2, err := store.SaveTaskApproval(rec2)
	if err != nil {
		t.Fatalf("SaveTaskApproval(2): %v", err)
	}

	// Remove .lock files and verify FindValidTaskApproval does NOT create any lock files.
	_ = os.Remove(filepath.Join(sessionsDir, "approvals", "task_"+saved1.ApprovalID+".lock"))
	_ = os.Remove(filepath.Join(sessionsDir, "approvals", "task_"+saved2.ApprovalID+".lock"))

	found, err := store.FindValidTaskApproval(wsHash, "aud_exec_1", "task_1", 2, digA, t0.Add(10*time.Minute))
	if err != nil || found == nil || found.ApprovalID != saved2.ApprovalID {
		t.Fatalf("FindValidTaskApproval = (%+v, %v), want %s", found, err, saved2.ApprovalID)
	}
	assertNoLockFilesUnder(t, sessionsDir)

	// Exact boundary: now == ExpiresAt is still valid, 1ns after is expired.
	if atExp, err := store.FindValidTaskApproval(wsHash, "aud_exec_1", "task_1", 2, digA, saved2.ExpiresAt); err != nil || atExp == nil {
		t.Fatalf("FindValidTaskApproval at exact ExpiresAt = (%+v, %v), want valid", atExp, err)
	}
	if afterExp, err := store.FindValidTaskApproval(wsHash, "aud_exec_1", "task_1", 2, digA, saved2.ExpiresAt.Add(time.Nanosecond)); err != nil || afterExp != nil {
		t.Fatalf("FindValidTaskApproval after ExpiresAt = (%+v, %v), want (nil, nil)", afterExp, err)
	}

	// Mismatched revision, affectedFilesDigest, taskID, auditID, wsHash -> nil, nil.
	for label, call := range map[string]func() (*types.TaskApprovalRecord, error){
		"wrong wsHash":   func() (*types.TaskApprovalRecord, error) { return store.FindValidTaskApproval(testExecWorkspaceHash("other"), "aud_exec_1", "task_1", 2, digA, t0.Add(10*time.Minute)) },
		"wrong auditID":  func() (*types.TaskApprovalRecord, error) { return store.FindValidTaskApproval(wsHash, "aud_other", "task_1", 2, digA, t0.Add(10*time.Minute)) },
		"wrong taskID":   func() (*types.TaskApprovalRecord, error) { return store.FindValidTaskApproval(wsHash, "aud_exec_1", "task_other", 2, digA, t0.Add(10*time.Minute)) },
		"wrong revision": func() (*types.TaskApprovalRecord, error) { return store.FindValidTaskApproval(wsHash, "aud_exec_1", "task_1", 3, digA, t0.Add(10*time.Minute)) },
		"wrong digest":   func() (*types.TaskApprovalRecord, error) { return store.FindValidTaskApproval(wsHash, "aud_exec_1", "task_1", 2, ComputeAffectedFilesDigest([]string{"other.go"}), t0.Add(10*time.Minute)) },
	} {
		got, err := call()
		if err != nil || got != nil {
			t.Fatalf("FindValidTaskApproval(%s) = (%+v, %v), want (nil, nil)", label, got, err)
		}
	}

	// Tamper with saved1 and saved2 on disk: tampered digest OR tampered payload must be rejected!
	tamperFile := func(path string, mutate func(map[string]any)) {
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			t.Fatalf("read %s: %v", path, rerr)
		}
		var m map[string]any
		if uerr := json.Unmarshal(raw, &m); uerr != nil {
			t.Fatalf("unmarshal %s: %v", path, uerr)
		}
		mutate(m)
		out, _ := json.MarshalIndent(m, "", "  ")
		if werr := os.WriteFile(path, out, 0o600); werr != nil {
			t.Fatalf("write %s: %v", path, werr)
		}
	}
	tamperFile(filepath.Join(sessionsDir, "approvals", "task_"+saved1.ApprovalID+".json"), func(m map[string]any) {
		m["reason"] = "tampered reason"
	})
	tamperFile(filepath.Join(sessionsDir, "approvals", "task_"+saved2.ApprovalID+".json"), func(m map[string]any) {
		m["record_digest"] = strings.Repeat("0", 64)
	})

	if got, err := store.FindValidTaskApproval(wsHash, "aud_exec_1", "task_1", 2, digA, t0.Add(10*time.Minute)); err != nil || got != nil {
		t.Fatalf("FindValidTaskApproval after tampering = (%+v, %v), want (nil, nil)", got, err)
	}
}

func TestExecutionLeaseStoreConsequentialConfirmationPatchBindingAndTamper(t *testing.T) {
	sessionsDir := t.TempDir()
	store := NewExecutionLeaseStore(sessionsDir)
	t0 := time.Date(2026, 12, 5, 22, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return t0 })

	wsHash := testExecWorkspaceHash("ws-confirm")

	// Validation rejects missing required fields and invalid expiry window.
	badCases := []struct {
		name   string
		mutate func(*types.ConsequentialConfirmationRecord)
	}{
		{"empty workspace_hash", func(r *types.ConsequentialConfirmationRecord) { r.WorkspaceHash = "" }},
		{"empty canonical_workspace", func(r *types.ConsequentialConfirmationRecord) { r.CanonicalWorkspace = "" }},
		{"empty audit_id", func(r *types.ConsequentialConfirmationRecord) { r.AuditID = "" }},
		{"empty task_id", func(r *types.ConsequentialConfirmationRecord) { r.TaskID = "" }},
		{"zero task_revision", func(r *types.ConsequentialConfirmationRecord) { r.TaskRevision = 0 }},
		{"empty attempt_id", func(r *types.ConsequentialConfirmationRecord) { r.ExecutionAttemptID = "" }},
		{"empty base_manifest_sha", func(r *types.ConsequentialConfirmationRecord) { r.PreWriteBaseManifestSHA256 = "" }},
		{"empty staged_patch_sha", func(r *types.ConsequentialConfirmationRecord) { r.ImmutableStagedPatchSHA256 = "" }},
		{"empty operation_kind", func(r *types.ConsequentialConfirmationRecord) { r.OperationKind = "" }},
		{"empty target_paths_digest", func(r *types.ConsequentialConfirmationRecord) { r.TargetPathsDigest = "" }},
		{"empty approved_by", func(r *types.ConsequentialConfirmationRecord) { r.ApprovedBy = "" }},
		{"empty reason", func(r *types.ConsequentialConfirmationRecord) { r.Reason = "" }},
		{"expires equal confirmed", func(r *types.ConsequentialConfirmationRecord) { r.ExpiresAt = r.ConfirmedAt }},
		{"expires before confirmed", func(r *types.ConsequentialConfirmationRecord) { r.ExpiresAt = r.ConfirmedAt.Add(-time.Second) }},
		{"invalid confirmation_id", func(r *types.ConsequentialConfirmationRecord) { r.ConfirmationID = "../bad" }},
	}
	for _, tc := range badCases {
		rec := makeValidConsequentialConfirmation(wsHash, t0)
		tc.mutate(&rec)
		if _, err := store.SaveConsequentialConfirmation(rec); !errors.Is(err, ErrInvalidConfirmationRecord) {
			t.Fatalf("SaveConsequentialConfirmation(%s) = %v, want ErrInvalidConfirmationRecord", tc.name, err)
		}
	}

	c1, err := store.SaveConsequentialConfirmation(makeValidConsequentialConfirmation(wsHash, t0))
	if err != nil {
		t.Fatalf("SaveConsequentialConfirmation(1): %v", err)
	}
	if !strings.HasPrefix(c1.ConfirmationID, "tcnf_") || len(c1.ConfirmationID) != len("tcnf_")+12 {
		t.Fatalf("unexpected minted ConfirmationID %q", c1.ConfirmationID)
	}
	if !VerifyConsequentialConfirmationDigest(c1) {
		t.Fatalf("VerifyConsequentialConfirmationDigest(c1) = false")
	}

	// Remove .lock and verify FindValidConsequentialConfirmation creates zero .lock files.
	_ = os.Remove(filepath.Join(sessionsDir, "approvals", "confirm_"+c1.ConfirmationID+".lock"))
	found, err := store.FindValidConsequentialConfirmation(
		wsHash,
		c1.AuditID,
		c1.TaskID,
		c1.TaskRevision,
		c1.ExecutionAttemptID,
		c1.PreWriteBaseManifestSHA256,
		c1.ImmutableStagedPatchSHA256,
		c1.TargetPathsDigest,
		t0.Add(5*time.Minute),
	)
	if err != nil || found == nil || found.ConfirmationID != c1.ConfirmationID {
		t.Fatalf("FindValidConsequentialConfirmation = (%+v, %v), want %s", found, err, c1.ConfirmationID)
	}
	assertNoLockFilesUnder(t, sessionsDir)

	// 1-byte mutation in ImmutableStagedPatchSHA256, PreWriteBaseManifestSHA256, TargetPathsDigest,
	// or different ExecutionAttemptID / TaskRevision / TaskID / AuditID / WorkspaceHash -> nil, nil!
	flipLastHex := func(h string) string {
		if strings.HasSuffix(h, "0") {
			return h[:len(h)-1] + "1"
		}
		return h[:len(h)-1] + "0"
	}
	for label, call := range map[string]func() (*types.ConsequentialConfirmationRecord, error){
		"1-byte patch mutation": func() (*types.ConsequentialConfirmationRecord, error) {
			return store.FindValidConsequentialConfirmation(wsHash, c1.AuditID, c1.TaskID, c1.TaskRevision, c1.ExecutionAttemptID, c1.PreWriteBaseManifestSHA256, flipLastHex(c1.ImmutableStagedPatchSHA256), c1.TargetPathsDigest, t0.Add(time.Minute))
		},
		"1-byte base manifest drift": func() (*types.ConsequentialConfirmationRecord, error) {
			return store.FindValidConsequentialConfirmation(wsHash, c1.AuditID, c1.TaskID, c1.TaskRevision, c1.ExecutionAttemptID, flipLastHex(c1.PreWriteBaseManifestSHA256), c1.ImmutableStagedPatchSHA256, c1.TargetPathsDigest, t0.Add(time.Minute))
		},
		"1-byte target paths drift": func() (*types.ConsequentialConfirmationRecord, error) {
			return store.FindValidConsequentialConfirmation(wsHash, c1.AuditID, c1.TaskID, c1.TaskRevision, c1.ExecutionAttemptID, c1.PreWriteBaseManifestSHA256, c1.ImmutableStagedPatchSHA256, flipLastHex(c1.TargetPathsDigest), t0.Add(time.Minute))
		},
		"wrong attempt_id": func() (*types.ConsequentialConfirmationRecord, error) {
			return store.FindValidConsequentialConfirmation(wsHash, c1.AuditID, c1.TaskID, c1.TaskRevision, "att_002", c1.PreWriteBaseManifestSHA256, c1.ImmutableStagedPatchSHA256, c1.TargetPathsDigest, t0.Add(time.Minute))
		},
		"wrong task_revision": func() (*types.ConsequentialConfirmationRecord, error) {
			return store.FindValidConsequentialConfirmation(wsHash, c1.AuditID, c1.TaskID, c1.TaskRevision+1, c1.ExecutionAttemptID, c1.PreWriteBaseManifestSHA256, c1.ImmutableStagedPatchSHA256, c1.TargetPathsDigest, t0.Add(time.Minute))
		},
		"wrong task_id": func() (*types.ConsequentialConfirmationRecord, error) {
			return store.FindValidConsequentialConfirmation(wsHash, c1.AuditID, "task_2", c1.TaskRevision, c1.ExecutionAttemptID, c1.PreWriteBaseManifestSHA256, c1.ImmutableStagedPatchSHA256, c1.TargetPathsDigest, t0.Add(time.Minute))
		},
		"wrong audit_id": func() (*types.ConsequentialConfirmationRecord, error) {
			return store.FindValidConsequentialConfirmation(wsHash, "aud_2", c1.TaskID, c1.TaskRevision, c1.ExecutionAttemptID, c1.PreWriteBaseManifestSHA256, c1.ImmutableStagedPatchSHA256, c1.TargetPathsDigest, t0.Add(time.Minute))
		},
		"wrong wsHash": func() (*types.ConsequentialConfirmationRecord, error) {
			return store.FindValidConsequentialConfirmation(testExecWorkspaceHash("other"), c1.AuditID, c1.TaskID, c1.TaskRevision, c1.ExecutionAttemptID, c1.PreWriteBaseManifestSHA256, c1.ImmutableStagedPatchSHA256, c1.TargetPathsDigest, t0.Add(time.Minute))
		},
		"expired": func() (*types.ConsequentialConfirmationRecord, error) {
			return store.FindValidConsequentialConfirmation(wsHash, c1.AuditID, c1.TaskID, c1.TaskRevision, c1.ExecutionAttemptID, c1.PreWriteBaseManifestSHA256, c1.ImmutableStagedPatchSHA256, c1.TargetPathsDigest, c1.ExpiresAt.Add(time.Second))
		},
	} {
		got, err := call()
		if err != nil || got != nil {
			t.Fatalf("FindValidConsequentialConfirmation(%s) = (%+v, %v), want (nil, nil)", label, got, err)
		}
	}

	// Tampered record on disk -> rejected.
	confirmPath := filepath.Join(sessionsDir, "approvals", "confirm_"+c1.ConfirmationID+".json")
	raw, err := os.ReadFile(confirmPath)
	if err != nil {
		t.Fatalf("read confirm file: %v", err)
	}
	var tampered types.ConsequentialConfirmationRecord
	if err := json.Unmarshal(raw, &tampered); err != nil {
		t.Fatalf("unmarshal confirm file: %v", err)
	}
	tampered.ApprovedBy = "spoofed"
	out, _ := json.MarshalIndent(tampered, "", "  ")
	if err := os.WriteFile(confirmPath, out, 0o600); err != nil {
		t.Fatalf("write tampered confirm file: %v", err)
	}
	if got, err := store.FindValidConsequentialConfirmation(
		wsHash, c1.AuditID, c1.TaskID, c1.TaskRevision, c1.ExecutionAttemptID,
		c1.PreWriteBaseManifestSHA256, c1.ImmutableStagedPatchSHA256, c1.TargetPathsDigest,
		t0.Add(time.Minute),
	); err != nil || got != nil {
		t.Fatalf("FindValidConsequentialConfirmation(tampered) = (%+v, %v), want (nil, nil)", got, err)
	}
}

func TestExecutionLeaseStoreSymlinkRefusal(t *testing.T) {
	sessionsDir := t.TempDir()
	locksDir := filepath.Join(sessionsDir, "locks")
	approvalsDir := filepath.Join(sessionsDir, "approvals")
	if err := os.MkdirAll(locksDir, 0o700); err != nil {
		t.Fatalf("mkdir locks: %v", err)
	}
	if err := os.MkdirAll(approvalsDir, 0o700); err != nil {
		t.Fatalf("mkdir approvals: %v", err)
	}

	wsHash := testExecWorkspaceHash("ws-symlink")
	realTarget := filepath.Join(t.TempDir(), "real.json")
	if err := os.WriteFile(realTarget, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("write real target: %v", err)
	}
	leaseSym := filepath.Join(locksDir, "exec_"+wsHash+".json")
	if err := os.Symlink(realTarget, leaseSym); err != nil {
		t.Skipf("symlink creation unsupported in this environment: %v", err)
	}

	store := NewExecutionLeaseStore(sessionsDir)
	if _, err := store.LoadLeaseArtifactFree(wsHash); err == nil {
		t.Fatalf("LoadLeaseArtifactFree(symlink) expected error, got nil")
	}
	if _, err := store.AcquireLease(wsHash, "/ws", "aud", "t1", "att", 60); err == nil {
		t.Fatalf("AcquireLease(symlink) expected error, got nil")
	}
	if _, _, err := store.RecoverAllLeases(); err == nil {
		t.Fatalf("RecoverAllLeases(symlink) expected error, got nil")
	}

	taskSym := filepath.Join(approvalsDir, "task_tapr_0123456789ab.json")
	if err := os.Symlink(realTarget, taskSym); err == nil {
		if _, err := store.FindValidTaskApproval(wsHash, "aud", "t1", 1, "dig", time.Now().UTC()); err == nil {
			t.Fatalf("FindValidTaskApproval(symlink) expected error, got nil")
		}
	}
}
