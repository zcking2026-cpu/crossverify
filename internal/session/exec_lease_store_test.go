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

	"crossverify/internal/persistence"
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
	t.Parallel()
	if got := (*ExecutionLeaseStore)(nil).ActiveLockCount(); got != 0 {
		t.Fatalf("(*ExecutionLeaseStore)(nil).ActiveLockCount() = %d, want 0", got)
	}
	if got := (&ExecutionLeaseStore{}).ActiveLockCount(); got != 0 {
		t.Fatalf("(&ExecutionLeaseStore{}).ActiveLockCount() = %d, want 0", got)
	}
	// Nil receiver setters must be no-ops.
	(*ExecutionLeaseStore)(nil).SetClock(nil)
	(*ExecutionLeaseStore)(nil).SetNowFunc(nil)
	(*ExecutionLeaseStore)(nil).SetPIDAlive(nil)
	(*ExecutionLeaseStore)(nil).SetCurrentPID(nil)

	wsHash := testExecWorkspaceHash("ws-nil-check")
	t0 := time.Date(2026, 12, 5, 19, 0, 0, 0, time.UTC)

	for name, err := range map[string]error{
		"nil LeasePath":  func() error { _, e := (*ExecutionLeaseStore)(nil).LeasePath(wsHash); return e }(),
		"zero LeasePath": func() error { _, e := (&ExecutionLeaseStore{}).LeasePath(wsHash); return e }(),
		"nil AcquireLease": func() error {
			_, e := (*ExecutionLeaseStore)(nil).AcquireLease(wsHash, "/ws", "aud", "t1", "att", 60)
			return e
		}(),
		"zero HeartbeatLease": func() error { _, e := (&ExecutionLeaseStore{}).HeartbeatLease(wsHash, "att", "own_x"); return e }(),
		"nil BeginPromotion": func() error {
			_, e := (*ExecutionLeaseStore)(nil).BeginPromotionIntent(wsHash, "att", "own_x", types.PromotionIntent{})
			return e
		}(),
		"nil CommitPromotion": func() error {
			_, e := (*ExecutionLeaseStore)(nil).CommitPromotionIntent(wsHash, "att", "own_x")
			return e
		}(),
		"nil QuarantineLease": func() error {
			_, e := (*ExecutionLeaseStore)(nil).QuarantineLease(wsHash, "att", "own_x", "r", "")
			return e
		}(),
		"nil ClaimRecoveryLease": func() error {
			_, _, e := (*ExecutionLeaseStore)(nil).ClaimRecoveryLease(wsHash, "aud", "t1", "att", 1)
			return e
		}(),
		"nil CompleteRecoveryLease":         (*ExecutionLeaseStore)(nil).CompleteRecoveryLease(wsHash, "aud", "t1", "att", "rec_x", true, ""),
		"nil ReconcileQuarantineForAttempt": (*ExecutionLeaseStore)(nil).ReconcileQuarantineForAttempt(wsHash, "aud", "t1", "att", "rec_x"),
		"nil FinalizePromotedLeaseIfUnchanged": func() error {
			_, e := (*ExecutionLeaseStore)(nil).FinalizePromotedLeaseIfUnchanged(wsHash, "aud", "t1", "att", t0, "r")
			return e
		}(),
		"nil ReleaseLease":     (*ExecutionLeaseStore)(nil).ReleaseLease(wsHash, "att", "own_x"),
		"nil LoadArtifactFree": func() error { _, e := (*ExecutionLeaseStore)(nil).LoadLeaseArtifactFree(wsHash); return e }(),
		"nil RecoverAllLeases": func() error { _, _, e := (*ExecutionLeaseStore)(nil).RecoverAllLeases(); return e }(),
		"nil SaveTaskApproval": func() error {
			_, e := (*ExecutionLeaseStore)(nil).SaveTaskApproval(makeValidTaskApproval(wsHash, t0))
			return e
		}(),
		"nil FindTaskApproval": func() error {
			_, e := (*ExecutionLeaseStore)(nil).FindValidTaskApproval(wsHash, "a", "t", 1, "d", t0)
			return e
		}(),
		"nil SaveConfirm": func() error {
			_, e := (*ExecutionLeaseStore)(nil).SaveConsequentialConfirmation(makeValidConsequentialConfirmation(wsHash, t0))
			return e
		}(),
		"nil FindConfirm": func() error {
			_, e := (*ExecutionLeaseStore)(nil).FindValidConsequentialConfirmation(wsHash, "a", "t", 1, "att", "b", "p", "d", t0)
			return e
		}(),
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
	if _, err := store.HeartbeatLease(wsHash, "att_1", "own_absent"); !errors.Is(err, ErrWorkspaceLeaseNotFound) || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("HeartbeatLease(absent) = %v, want ErrWorkspaceLeaseNotFound + os.ErrNotExist", err)
	}
	if err := store.ReleaseLease(wsHash, "att_1", "own_absent"); !errors.Is(err, ErrWorkspaceLeaseNotFound) {
		t.Fatalf("ReleaseLease(absent) = %v, want ErrWorkspaceLeaseNotFound", err)
	}
	if err := store.ReconcileQuarantineForAttempt(wsHash, "aud_1", "task_1", "att_1", "rec_absent"); !errors.Is(err, ErrWorkspaceLeaseNotFound) {
		t.Fatalf("ReconcileQuarantineForAttempt(absent) = %v, want ErrWorkspaceLeaseNotFound", err)
	}
	if err := store.CompleteRecoveryLease(wsHash, "aud_1", "task_1", "att_1", "rec_absent", true, ""); !errors.Is(err, ErrWorkspaceLeaseNotFound) {
		t.Fatalf("CompleteRecoveryLease(absent) = %v, want ErrWorkspaceLeaseNotFound", err)
	}
	if cleared, err := store.FinalizePromotedLeaseIfUnchanged(wsHash, "aud_1", "task_1", "att_1", t0, quarantinedDeadPromotingReason); err != nil || cleared {
		t.Fatalf("FinalizePromotedLeaseIfUnchanged(absent) = (%v, %v), want (false, nil)", cleared, err)
	}

	if _, err := os.Stat(sessionsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("absent lookups created sessionsDir unexpectedly: %v", err)
	}
	if store.ActiveLockCount() != 0 {
		t.Fatalf("ActiveLockCount() = %d, want 0", store.ActiveLockCount())
	}
}

func TestExecutionLeaseStoreAcquireMutualExclusionConcurrentRace(t *testing.T) {
	t.Parallel()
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

func TestExecutionLeaseStoreLifecycleHeartbeatTTLAndOwnerToken(t *testing.T) {
	t.Parallel()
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
	if l1.OwnerPID != 4001 || l1.Status != types.WorkspaceLeaseActive || !l1.AcquiredAt.Equal(now) || !l1.HeartbeatAt.Equal(now) || !strings.HasPrefix(l1.OwnerToken, "own_") {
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

	// Same PID + SAME attemptID MUST ALSO FAIL CLOSED with ErrWorkspaceLeaseBusy while live and non-expired (F-003).
	if _, err := store.AcquireLease(wsHash, "/repo/life", "aud_1", "task_1", "att_1", 30); !errors.Is(err, ErrWorkspaceLeaseBusy) {
		t.Fatalf("AcquireLease(same attempt, same live PID) = %v, want ErrWorkspaceLeaseBusy", err)
	}

	// Heartbeat fails on wrong attemptID, wrong OwnerToken, empty OwnerToken, or wrong OwnerPID.
	if _, err := store.HeartbeatLease(wsHash, "att_wrong", l1.OwnerToken); !errors.Is(err, ErrWorkspaceLeaseMismatch) {
		t.Fatalf("HeartbeatLease(wrong attempt) = %v, want ErrWorkspaceLeaseMismatch", err)
	}
	if _, err := store.HeartbeatLease(wsHash, "att_1", "own_wrong"); !errors.Is(err, ErrLeaseOwnerMismatch) {
		t.Fatalf("HeartbeatLease(wrong ownerToken) = %v, want ErrLeaseOwnerMismatch", err)
	}
	if _, err := store.HeartbeatLease(wsHash, "att_1", ""); !errors.Is(err, ErrLeaseOwnerMismatch) {
		t.Fatalf("HeartbeatLease(empty ownerToken) = %v, want ErrLeaseOwnerMismatch", err)
	}
	curPID = 4002
	if _, err := store.HeartbeatLease(wsHash, "att_1", l1.OwnerToken); !errors.Is(err, ErrLeaseOwnerMismatch) {
		t.Fatalf("HeartbeatLease(wrong pid) = %v, want ErrLeaseOwnerMismatch", err)
	}

	// HeartbeatLease with matching attemptID, OwnerPID, and OwnerToken advances HeartbeatAt.
	curPID = 4001
	now = now.Add(15 * time.Second)
	hb, err := store.HeartbeatLease(wsHash, "att_1", l1.OwnerToken)
	if err != nil {
		t.Fatalf("HeartbeatLease: %v", err)
	}
	if !hb.AcquiredAt.Equal(l1.AcquiredAt) || !hb.HeartbeatAt.Equal(now) || hb.OwnerToken != l1.OwnerToken {
		t.Fatalf("HeartbeatLease did not refresh HeartbeatAt properly: %+v", hb)
	}

	// Just before TTL expiration (29s after last heartbeat), another live PID gets ErrWorkspaceLeaseBusy.
	curPID = 4002
	now = hb.HeartbeatAt.Add(29 * time.Second)
	if _, err := store.AcquireLease(wsHash, "/repo/life", "aud_1", "task_1", "att_2", 30); !errors.Is(err, ErrWorkspaceLeaseBusy) {
		t.Fatalf("AcquireLease(unexpired) = %v, want ErrWorkspaceLeaseBusy", err)
	}

	// At exact TTL expiration (now == HeartbeatAt + 30s) and even +10m past TTL, a LIVE owner PID 4001
	// MUST retain exclusive lease ownership (both another PID and same PID fail with ErrWorkspaceLeaseBusy).
	now = hb.HeartbeatAt.Add(30 * time.Second)
	if _, err := store.AcquireLease(wsHash, "/repo/life", "aud_1", "task_1", "att_2", 0); !errors.Is(err, ErrWorkspaceLeaseBusy) {
		t.Fatalf("AcquireLease(expired TTL, live owner, other pid) = %v, want ErrWorkspaceLeaseBusy", err)
	}
	now = hb.HeartbeatAt.Add(10 * time.Minute)
	curPID = 4001
	if _, err := store.AcquireLease(wsHash, "/repo/life", "aud_1", "task_1", "att_1", 30); !errors.Is(err, ErrWorkspaceLeaseBusy) {
		t.Fatalf("AcquireLease(+10m past TTL, live owner, same pid) = %v, want ErrWorkspaceLeaseBusy", err)
	}

	// Only once owner PID 4001 dies can pid 4002 reclaim the dead non-promoting lease cleanly with a new OwnerToken.
	alive[4001] = false
	curPID = 4002
	l2, err := store.AcquireLease(wsHash, "/repo/life", "aud_1", "task_1", "att_2", 0)
	if err != nil {
		t.Fatalf("AcquireLease(dead non-promoting): %v", err)
	}
	if l2.AttemptID != "att_2" || l2.OwnerPID != 4002 || l2.LeaseTTLSeconds != 0 || l2.OwnerToken == "" || l2.OwnerToken == l1.OwnerToken {
		t.Fatalf("unexpected replaced lease: %+v", l2)
	}
	// Old ownerToken cannot touch replaced lease.
	if _, err := store.HeartbeatLease(wsHash, "att_2", l1.OwnerToken); !errors.Is(err, ErrLeaseOwnerMismatch) {
		t.Fatalf("HeartbeatLease(stale ownerToken) = %v, want ErrLeaseOwnerMismatch", err)
	}

	// TTL <= 0 never expires while owner is alive.
	alive[4001] = true
	curPID = 4001
	now = now.Add(24 * time.Hour)
	if _, err := store.AcquireLease(wsHash, "/repo/life", "aud_1", "task_1", "att_3", 60); !errors.Is(err, ErrWorkspaceLeaseBusy) {
		t.Fatalf("AcquireLease(ttl<=0 alive) = %v, want ErrWorkspaceLeaseBusy", err)
	}

	// ReleaseLease rejects wrong attemptID and wrong ownerToken, succeeds on matching owner.
	curPID = 4002
	if err := store.ReleaseLease(wsHash, "att_wrong", l2.OwnerToken); !errors.Is(err, ErrWorkspaceLeaseMismatch) {
		t.Fatalf("ReleaseLease(wrong attempt) = %v, want ErrWorkspaceLeaseMismatch", err)
	}
	if err := store.ReleaseLease(wsHash, "att_2", l1.OwnerToken); !errors.Is(err, ErrLeaseOwnerMismatch) {
		t.Fatalf("ReleaseLease(wrong ownerToken) = %v, want ErrLeaseOwnerMismatch", err)
	}
	if err := store.ReleaseLease(wsHash, "att_2", l2.OwnerToken); err != nil {
		t.Fatalf("ReleaseLease(att_2): %v", err)
	}
	if _, err := store.LoadLeaseArtifactFree(wsHash); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadLeaseArtifactFree after release = %v, want os.ErrNotExist", err)
	}
}

func TestExecutionLeaseStoreDeadPromotingQuarantineAndRecovery(t *testing.T) {
	t.Parallel()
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
	lProm1, err := store.AcquireLease(wsPromDeadRec, "/repo/1", "aud_1", "task_1", "att_p1", 60)
	if err != nil {
		t.Fatalf("AcquireLease wsPromDeadRec: %v", err)
	}
	intent := types.PromotionIntent{
		TaskRevision:            2,
		TargetFiles:             []string{"a.go"},
		PreWriteHashes:          map[string]string{"a.go": "pre"},
		ExpectedPostWriteHashes: map[string]string{"a.go": "post"},
	}
	withIntent, err := store.BeginPromotionIntent(wsPromDeadRec, "att_p1", lProm1.OwnerToken, intent)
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
	if err := store.ReleaseLease(wsPromDeadRec, "att_p1", lProm1.OwnerToken); !errors.Is(err, ErrWorkspaceLeaseQuarantined) {
		t.Fatalf("ReleaseLease(PROMOTING) = %v, want ErrWorkspaceLeaseQuarantined", err)
	}
	// ClaimRecoveryLease and ReconcileQuarantineForAttempt MUST refuse while ACTIVE with live owner!
	if _, _, err := store.ClaimRecoveryLease(wsPromDeadRec, "aud_1", "task_1", "att_p1", 5002); !errors.Is(err, ErrWorkspaceLeaseBusy) {
		t.Fatalf("ClaimRecoveryLease(ACTIVE live) = %v, want ErrWorkspaceLeaseBusy", err)
	}
	if err := store.ReconcileQuarantineForAttempt(wsPromDeadRec, "aud_1", "task_1", "att_p1", "rec_x"); !errors.Is(err, ErrWorkspaceLeaseBusy) {
		t.Fatalf("ReconcileQuarantineForAttempt(ACTIVE live) = %v, want ErrWorkspaceLeaseBusy", err)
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

	// ReconcileQuarantineForAttempt refuses an ACTIVE dead non-promoting lease because it is not QUARANTINED.
	if err := store.ReconcileQuarantineForAttempt(wsDeadNonProm, "aud_2", "task_2", "att_dead_np", "rec_x"); !errors.Is(err, ErrWorkspaceLeaseMismatch) {
		t.Fatalf("ReconcileQuarantineForAttempt(ACTIVE dead) = %v, want ErrWorkspaceLeaseMismatch", err)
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
		quarantined[0].PromotionIntent.Status != types.PromotionIntentInterrupted ||
		quarantined[0].PromotionIntent.TargetFiles[0] != "a.go" {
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
	if err := store.ReleaseLease(wsPromDeadRec, "att_p1", lProm1.OwnerToken); !errors.Is(err, ErrWorkspaceLeaseQuarantined) {
		t.Fatalf("ReleaseLease(QUARANTINED) = %v, want ErrWorkspaceLeaseQuarantined", err)
	}

	// RecoverAllLeases called again reports already-quarantined lease without disturbing live lease.
	q2, r2, err := store.RecoverAllLeases()
	if err != nil || len(q2) != 1 || q2[0].WorkspaceHash != wsPromDeadRec || len(r2) != 0 {
		t.Fatalf("second RecoverAllLeases = (%+v, %+v, %v)", q2, r2, err)
	}

	// ClaimRecoveryLease + ReconcileQuarantineForAttempt clears the quarantined lease, allowing a new AcquireLease.
	recTok, claimed, err := store.ClaimRecoveryLease(wsPromDeadRec, "aud_1", "task_1", "att_p1", 5002)
	if err != nil || !strings.HasPrefix(recTok, "rec_") || claimed == nil || claimed.PromotionIntent == nil {
		t.Fatalf("ClaimRecoveryLease = (%q, %+v, %v)", recTok, claimed, err)
	}
	if err := store.ReconcileQuarantineForAttempt(wsPromDeadRec, "aud_1", "task_1", "att_p1", recTok); err != nil {
		t.Fatalf("ReconcileQuarantineForAttempt: %v", err)
	}
	if _, err := store.LoadLeaseArtifactFree(wsPromDeadRec); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadLeaseArtifactFree after ReconcileQuarantineForAttempt = %v, want os.ErrNotExist", err)
	}
	reacquired, err := store.AcquireLease(wsPromDeadRec, "/repo/1", "aud_1", "task_new", "att_new", 60)
	if err != nil || reacquired.AttemptID != "att_new" {
		t.Fatalf("AcquireLease after ReconcileQuarantineForAttempt = (%+v, %v)", reacquired, err)
	}

	// 3. Test AcquireLease encountering a dead-PID PROMOTING lease directly (without prior RecoverAllLeases).
	alive[5003] = true
	curPID = 5003
	lProm4, err := store.AcquireLease(wsPromDeadAcq, "/repo/4", "aud_4", "task_4", "att_p4", 60)
	if err != nil {
		t.Fatalf("AcquireLease wsPromDeadAcq: %v", err)
	}
	if _, err := store.BeginPromotionIntent(wsPromDeadAcq, "att_p4", lProm4.OwnerToken, types.PromotionIntent{TaskRevision: 1}); err != nil {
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
	lDeadC, err := store.AcquireLease(wsDeadCommitted, "/repo/5", "aud_5", "task_5", "att_c1", 60)
	if err != nil {
		t.Fatalf("AcquireLease wsDeadCommitted: %v", err)
	}
	if _, err := store.BeginPromotionIntent(wsDeadCommitted, "att_c1", lDeadC.OwnerToken, types.PromotionIntent{TaskRevision: 1}); err != nil {
		t.Fatalf("BeginPromotionIntent wsDeadCommitted: %v", err)
	}
	committed, err := store.CommitPromotionIntent(wsDeadCommitted, "att_c1", lDeadC.OwnerToken)
	if err != nil || committed.PromotionIntent.Status != types.PromotionIntentCommitted {
		t.Fatalf("CommitPromotionIntent = (%+v, %v)", committed, err)
	}
	alive[5004] = false
	curPID = 5002
	replaced, err := store.AcquireLease(wsDeadCommitted, "/repo/5", "aud_5", "task_6", "att_c2", 60)
	if err != nil || replaced.AttemptID != "att_c2" || replaced.OwnerPID != 5002 || replaced.PromotionIntent != nil {
		t.Fatalf("AcquireLease(dead COMMITTED) = (%+v, %v)", replaced, err)
	}

	// 5. Test explicit owner-bound QuarantineLease transition.
	qExplicit, err := store.QuarantineLease(wsDeadCommitted, "att_c2", replaced.OwnerToken, "rollback conflict on a.go", types.PromotionIntentRollbackConflict)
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
	t.Parallel()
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
		"wrong wsHash": func() (*types.TaskApprovalRecord, error) {
			return store.FindValidTaskApproval(testExecWorkspaceHash("other"), "aud_exec_1", "task_1", 2, digA, t0.Add(10*time.Minute))
		},
		"wrong auditID": func() (*types.TaskApprovalRecord, error) {
			return store.FindValidTaskApproval(wsHash, "aud_other", "task_1", 2, digA, t0.Add(10*time.Minute))
		},
		"wrong taskID": func() (*types.TaskApprovalRecord, error) {
			return store.FindValidTaskApproval(wsHash, "aud_exec_1", "task_other", 2, digA, t0.Add(10*time.Minute))
		},
		"wrong revision": func() (*types.TaskApprovalRecord, error) {
			return store.FindValidTaskApproval(wsHash, "aud_exec_1", "task_1", 3, digA, t0.Add(10*time.Minute))
		},
		"wrong digest": func() (*types.TaskApprovalRecord, error) {
			return store.FindValidTaskApproval(wsHash, "aud_exec_1", "task_1", 2, ComputeAffectedFilesDigest([]string{"other.go"}), t0.Add(10*time.Minute))
		},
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
	t.Parallel()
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
	t.Parallel()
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
	if _, err := store.FinalizePromotedLeaseIfUnchanged(wsHash, "aud", "t1", "att", time.Now().UTC(), "r"); err == nil {
		t.Fatalf("FinalizePromotedLeaseIfUnchanged(symlink) expected error, got nil")
	}

	taskSym := filepath.Join(approvalsDir, "task_tapr_0123456789ab.json")
	if err := os.Symlink(realTarget, taskSym); err == nil {
		if _, err := store.FindValidTaskApproval(wsHash, "aud", "t1", 1, "dig", time.Now().UTC()); err == nil {
			t.Fatalf("FindValidTaskApproval(symlink) expected error, got nil")
		}
	}
}

func TestExecutionLeaseStoreSamePIDSameAttemptConcurrentAcquireAndOwnerTokenEnforcement(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store := NewExecutionLeaseStore(sessionsDir)
	t0 := time.Date(2026, 12, 5, 22, 30, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return t0 })
	store.SetPIDAlive(func(pid int) bool { return pid == 6100 })
	store.SetCurrentPID(func() int { return 6100 })

	wsHash := testExecWorkspaceHash("ws-same-pid-same-att")
	const sameAttemptID = "att_shared_001"

	var (
		wg        sync.WaitGroup
		succeeded int32
		busyCount int32
		otherErr  atomic.Value
		winner    atomic.Value
	)

	startGate := make(chan struct{})
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startGate
			lease, err := store.AcquireLease(wsHash, "/repo/same", "aud_same", "task_same", sameAttemptID, 120)
			if err == nil {
				if lease == nil || lease.OwnerToken == "" || !strings.HasPrefix(lease.OwnerToken, "own_") {
					otherErr.Store(fmt.Sprintf("winner lease missing OwnerToken: %+v", lease))
					return
				}
				atomic.AddInt32(&succeeded, 1)
				winner.Store(lease)
				return
			}
			if errors.Is(err, ErrWorkspaceLeaseBusy) {
				atomic.AddInt32(&busyCount, 1)
				return
			}
			otherErr.Store(fmt.Sprintf("unexpected AcquireLease err: %v", err))
		}()
	}
	close(startGate)
	wg.Wait()

	if v := otherErr.Load(); v != nil {
		t.Fatalf("same-PID concurrent AcquireLease unexpected error: %v", v)
	}
	if succeeded != 1 || busyCount != 1 {
		t.Fatalf("same-PID same-AttemptID race got succeeded=%d busy=%d, want 1 and 1", succeeded, busyCount)
	}

	winLease := winner.Load().(*types.WorkspaceExecutionLease)
	wrongTokens := []string{"", "own_forged_loser_token", winLease.OwnerToken + "0"}
	for _, badTok := range wrongTokens {
		if _, err := store.HeartbeatLease(wsHash, sameAttemptID, badTok); !errors.Is(err, ErrLeaseOwnerMismatch) {
			t.Fatalf("loser HeartbeatLease(%q) = %v, want ErrLeaseOwnerMismatch", badTok, err)
		}
		if _, err := store.BeginPromotionIntent(wsHash, sameAttemptID, badTok, types.PromotionIntent{TaskRevision: 1}); !errors.Is(err, ErrLeaseOwnerMismatch) {
			t.Fatalf("loser BeginPromotionIntent(%q) = %v, want ErrLeaseOwnerMismatch", badTok, err)
		}
		if _, err := store.CommitPromotionIntent(wsHash, sameAttemptID, badTok); !errors.Is(err, ErrLeaseOwnerMismatch) {
			t.Fatalf("loser CommitPromotionIntent(%q) = %v, want ErrLeaseOwnerMismatch", badTok, err)
		}
		if _, err := store.QuarantineLease(wsHash, sameAttemptID, badTok, "hijack", types.PromotionIntentInterrupted); !errors.Is(err, ErrLeaseOwnerMismatch) {
			t.Fatalf("loser QuarantineLease(%q) = %v, want ErrLeaseOwnerMismatch", badTok, err)
		}
		if err := store.ReleaseLease(wsHash, sameAttemptID, badTok); !errors.Is(err, ErrLeaseOwnerMismatch) {
			t.Fatalf("loser ReleaseLease(%q) = %v, want ErrLeaseOwnerMismatch", badTok, err)
		}
	}

	// Winner can drive full lifecycle with its OwnerToken.
	if _, err := store.HeartbeatLease(wsHash, sameAttemptID, winLease.OwnerToken); err != nil {
		t.Fatalf("winner HeartbeatLease: %v", err)
	}
	if _, err := store.BeginPromotionIntent(wsHash, sameAttemptID, winLease.OwnerToken, types.PromotionIntent{TaskRevision: 1}); err != nil {
		t.Fatalf("winner BeginPromotionIntent: %v", err)
	}
	// Loser still cannot commit or release while PROMOTING.
	if _, err := store.CommitPromotionIntent(wsHash, sameAttemptID, "own_loser"); !errors.Is(err, ErrLeaseOwnerMismatch) {
		t.Fatalf("loser CommitPromotionIntent during PROMOTING = %v, want ErrLeaseOwnerMismatch", err)
	}
	if err := store.ReleaseLease(wsHash, sameAttemptID, "own_loser"); !errors.Is(err, ErrLeaseOwnerMismatch) {
		t.Fatalf("loser ReleaseLease during PROMOTING = %v, want ErrLeaseOwnerMismatch", err)
	}
	if _, err := store.CommitPromotionIntent(wsHash, sameAttemptID, winLease.OwnerToken); err != nil {
		t.Fatalf("winner CommitPromotionIntent: %v", err)
	}
	if err := store.ReleaseLease(wsHash, sameAttemptID, winLease.OwnerToken); err != nil {
		t.Fatalf("winner ReleaseLease: %v", err)
	}
}

func TestExecutionLeaseStoreClaimAndCompleteRecoveryLease(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store := NewExecutionLeaseStore(sessionsDir)
	now := time.Date(2026, 12, 5, 23, 0, 0, 0, time.UTC)
	curPID := 7001
	alive := map[int]bool{7001: true, 7002: true, 7003: true}
	store.SetClock(func() time.Time { return now })
	store.SetPIDAlive(func(pid int) bool { return alive[pid] })
	store.SetCurrentPID(func() int { return curPID })

	// 1. No lease on disk: ClaimRecoveryLease creates recovery-claimed record blocking AcquireLease,
	//    refuses concurrent recovery claim, and CompleteRecoveryLease(clear=true) removes it cleanly.
	wsAbsent := testExecWorkspaceHash("ws-rec-absent")
	recTok1, preLease1, err := store.ClaimRecoveryLease(wsAbsent, "aud_r1", "task_r1", "att_r1", 7001)
	if err != nil {
		t.Fatalf("ClaimRecoveryLease(absent): %v", err)
	}
	if !strings.HasPrefix(recTok1, "rec_") || preLease1 != nil {
		t.Fatalf("ClaimRecoveryLease(absent) = (%q, %+v), want (rec_*, nil)", recTok1, preLease1)
	}
	absentLoaded, err := store.LoadLeaseArtifactFree(wsAbsent)
	if err != nil {
		t.Fatalf("LoadLeaseArtifactFree(wsAbsent): %v", err)
	}
	if absentLoaded.Status != types.WorkspaceLeaseQuarantined || !absentLoaded.RollbackStarted || absentLoaded.RecoveryToken != recTok1 {
		t.Fatalf("ClaimRecoveryLease(absent) must persist RollbackStarted=true and QUARANTINED on disk: %+v", absentLoaded)
	}
	if _, err := store.AcquireLease(wsAbsent, "/repo/r", "aud_r1", "task_r2", "att_r2", 60); !errors.Is(err, ErrWorkspaceLeaseQuarantined) {
		t.Fatalf("AcquireLease during active recovery claim = %v, want ErrWorkspaceLeaseQuarantined", err)
	}
	if _, _, err := store.ClaimRecoveryLease(wsAbsent, "aud_r1", "task_r1", "att_r1", 7002); !errors.Is(err, ErrWorkspaceLeaseBusy) {
		t.Fatalf("concurrent ClaimRecoveryLease = %v, want ErrWorkspaceLeaseBusy", err)
	}
	if err := store.CompleteRecoveryLease(wsAbsent, "aud_r1", "task_r1", "att_r1", "rec_wrong", true, ""); !errors.Is(err, ErrLeaseOwnerMismatch) {
		t.Fatalf("CompleteRecoveryLease(wrong token) = %v, want ErrLeaseOwnerMismatch", err)
	}
	if err := store.CompleteRecoveryLease(wsAbsent, "aud_r1", "task_r1", "att_other", recTok1, true, ""); !errors.Is(err, ErrWorkspaceLeaseMismatch) {
		t.Fatalf("CompleteRecoveryLease(wrong attempt) = %v, want ErrWorkspaceLeaseMismatch", err)
	}
	if err := store.CompleteRecoveryLease(wsAbsent, "aud_r1", "task_r1", "att_r1", recTok1, true, ""); err != nil {
		t.Fatalf("CompleteRecoveryLease(clear=true): %v", err)
	}
	if _, err := store.LoadLeaseArtifactFree(wsAbsent); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadLeaseArtifactFree after CompleteRecoveryLease(clear=true) = %v, want os.ErrNotExist", err)
	}

	// 2. Live ACTIVE lease (including live expired PROMOTING lease): ClaimRecoveryLease MUST refuse!
	wsLive := testExecWorkspaceHash("ws-rec-live-writer")
	lLive, err := store.AcquireLease(wsLive, "/repo/live", "aud_l1", "task_l1", "att_l1", 30)
	if err != nil {
		t.Fatalf("AcquireLease wsLive: %v", err)
	}
	if _, _, err := store.ClaimRecoveryLease(wsLive, "aud_l1", "task_l1", "att_l1", 7002); !errors.Is(err, ErrWorkspaceLeaseBusy) {
		t.Fatalf("ClaimRecoveryLease(ACTIVE live) = %v, want ErrWorkspaceLeaseBusy", err)
	}
	if _, err := store.BeginPromotionIntent(wsLive, "att_l1", lLive.OwnerToken, types.PromotionIntent{TaskRevision: 1}); err != nil {
		t.Fatalf("BeginPromotionIntent wsLive: %v", err)
	}
	now = now.Add(2 * time.Minute) // expired TTL, but OwnerPID 7001 is STILL ALIVE and PROMOTING!
	if _, _, err := store.ClaimRecoveryLease(wsLive, "aud_l1", "task_l1", "att_l1", 7002); !errors.Is(err, ErrWorkspaceLeaseBusy) {
		t.Fatalf("ClaimRecoveryLease(live expired PROMOTING) = %v, want ErrWorkspaceLeaseBusy", err)
	}

	// Dead non-promoting lease for another attempt replaced by ClaimRecoveryLease persists RollbackStarted = true.
	wsDeadOther := testExecWorkspaceHash("ws-rec-dead-other")
	alive[7005] = true
	curPID = 7005
	if _, err := store.AcquireLease(wsDeadOther, "/repo/do", "aud_do", "task_do", "att_dead_other", 60); err != nil {
		t.Fatalf("AcquireLease(wsDeadOther): %v", err)
	}
	alive[7005] = false
	curPID = 7001
	recTokDeadOther, prevDeadOther, err := store.ClaimRecoveryLease(wsDeadOther, "aud_do", "task_do", "att_target", 7001)
	if err != nil || !strings.HasPrefix(recTokDeadOther, "rec_") || prevDeadOther != nil {
		t.Fatalf("ClaimRecoveryLease(dead non-promoting other) = (%q, %+v, %v)", recTokDeadOther, prevDeadOther, err)
	}
	deadOtherLoaded, err := store.LoadLeaseArtifactFree(wsDeadOther)
	if err != nil {
		t.Fatalf("LoadLeaseArtifactFree(wsDeadOther): %v", err)
	}
	if deadOtherLoaded.Status != types.WorkspaceLeaseQuarantined || !deadOtherLoaded.RollbackStarted || deadOtherLoaded.AttemptID != "att_target" {
		t.Fatalf("ClaimRecoveryLease(dead other) must persist RollbackStarted=true: %+v", deadOtherLoaded)
	}
	if err := store.CompleteRecoveryLease(wsDeadOther, "aud_do", "task_do", "att_target", recTokDeadOther, true, ""); err != nil {
		t.Fatalf("CompleteRecoveryLease(wsDeadOther): %v", err)
	}

	// 3. Quarantined lease: refuses unrelated attempt, refuses concurrent live recovery,
	//    persists RollbackStarted=true on claim, preserves RollbackStarted+quarantine on
	//    CompleteRecoveryLease(clear=false) and RecoverAllLeases, and allows re-claim after failure or dead recovery PID!
	wsQuar := testExecWorkspaceHash("ws-rec-quarantined")
	lQ, err := store.AcquireLease(wsQuar, "/repo/q", "aud_q1", "task_q1", "att_q1", 60)
	if err != nil {
		t.Fatalf("AcquireLease wsQuar: %v", err)
	}
	if _, err := store.BeginPromotionIntent(wsQuar, "att_q1", lQ.OwnerToken, types.PromotionIntent{
		TaskRevision: 2,
		TargetFiles:  []string{"x.go"},
	}); err != nil {
		t.Fatalf("BeginPromotionIntent wsQuar: %v", err)
	}
	if _, err := store.QuarantineLease(wsQuar, "att_q1", lQ.OwnerToken, "partial write interrupted", types.PromotionIntentInterrupted); err != nil {
		t.Fatalf("QuarantineLease wsQuar: %v", err)
	}
	beforeClaimQ, err := store.LoadLeaseArtifactFree(wsQuar)
	if err != nil || beforeClaimQ.RollbackStarted {
		t.Fatalf("expected RollbackStarted=false before ClaimRecoveryLease: (%+v, %v)", beforeClaimQ, err)
	}

	// Unrelated (auditID, taskID, attemptID) MUST be refused!
	for _, tc := range []struct {
		aud, task, att string
	}{
		{"aud_other", "task_q1", "att_q1"},
		{"aud_q1", "task_other", "att_q1"},
		{"aud_q1", "task_q1", "att_other"},
	} {
		if _, _, err := store.ClaimRecoveryLease(wsQuar, tc.aud, tc.task, tc.att, 7002); !errors.Is(err, ErrWorkspaceLeaseMismatch) {
			t.Fatalf("ClaimRecoveryLease(unrelated %+v) = %v, want ErrWorkspaceLeaseMismatch", tc, err)
		}
	}

	// Matching attempt claims recovery exclusively and persists RollbackStarted=true on disk.
	recTokQ1, qSnapshot1, err := store.ClaimRecoveryLease(wsQuar, "aud_q1", "task_q1", "att_q1", 7002)
	if err != nil {
		t.Fatalf("ClaimRecoveryLease(wsQuar): %v", err)
	}
	if qSnapshot1 == nil || !qSnapshot1.RollbackStarted || qSnapshot1.RecoveryToken != recTokQ1 || qSnapshot1.RecoveryPID != 7002 || qSnapshot1.RecoveryAttemptID != "att_q1" || qSnapshot1.RecoveryAcquiredAt == nil {
		t.Fatalf("unexpected claimed quarantine snapshot: %+v", qSnapshot1)
	}
	qDiskAfterClaim, err := store.LoadLeaseArtifactFree(wsQuar)
	if err != nil || !qDiskAfterClaim.RollbackStarted || qDiskAfterClaim.RecoveryToken != recTokQ1 {
		t.Fatalf("ClaimRecoveryLease did not persist RollbackStarted=true on disk: (%+v, %v)", qDiskAfterClaim, err)
	}

	// Concurrent recovery claim by pid 7003 MUST be refused while pid 7002 is alive and not stale!
	if _, _, err := store.ClaimRecoveryLease(wsQuar, "aud_q1", "task_q1", "att_q1", 7003); !errors.Is(err, ErrWorkspaceLeaseBusy) {
		t.Fatalf("concurrent ClaimRecoveryLease(wsQuar) = %v, want ErrWorkspaceLeaseBusy", err)
	}

	// CompleteRecoveryLease(clearQuarantine=false) preserves WorkspaceLeaseQuarantined + RollbackStarted=true and updates reason!
	if err := store.CompleteRecoveryLease(wsQuar, "aud_q1", "task_q1", "att_q1", recTokQ1, false, "rollback conflict detected on x.go"); err != nil {
		t.Fatalf("CompleteRecoveryLease(clear=false): %v", err)
	}
	afterFail, err := store.LoadLeaseArtifactFree(wsQuar)
	if err != nil {
		t.Fatalf("LoadLeaseArtifactFree(wsQuar after clear=false): %v", err)
	}
	if afterFail.Status != types.WorkspaceLeaseQuarantined ||
		!afterFail.RollbackStarted ||
		afterFail.QuarantinedReason != "rollback conflict detected on x.go" ||
		afterFail.RecoveryToken != "" ||
		afterFail.RecoveryPID != 0 ||
		afterFail.RecoveryAttemptID != "" ||
		afterFail.RecoveryAcquiredAt != nil ||
		afterFail.PromotionIntent == nil ||
		afterFail.PromotionIntent.TargetFiles[0] != "x.go" {
		t.Fatalf("unexpected lease state after CompleteRecoveryLease(clear=false): %+v", afterFail)
	}

	// AcquireLease still refuses the preserved quarantine; old recovery token can no longer reconcile.
	if _, err := store.AcquireLease(wsQuar, "/repo/q", "aud_q1", "task_new", "att_new", 60); !errors.Is(err, ErrWorkspaceLeaseQuarantined) {
		t.Fatalf("AcquireLease(preserved quarantine) = %v, want ErrWorkspaceLeaseQuarantined", err)
	}
	if err := store.ReconcileQuarantineForAttempt(wsQuar, "aud_q1", "task_q1", "att_q1", recTokQ1); !errors.Is(err, ErrLeaseOwnerMismatch) {
		t.Fatalf("ReconcileQuarantineForAttempt(cleared token) = %v, want ErrLeaseOwnerMismatch", err)
	}

	// Re-claim recovery by pid 7003, simulate pid 7003 dying, verify RecoverAllLeases clears dead recovery claim while preserving quarantine + RollbackStarted=true!
	recTokQ2, _, err := store.ClaimRecoveryLease(wsQuar, "aud_q1", "task_q1", "att_q1", 7003)
	if err != nil || recTokQ2 == recTokQ1 {
		t.Fatalf("re-ClaimRecoveryLease = (%q, %v)", recTokQ2, err)
	}
	alive[7003] = false
	qRec, _, err := store.RecoverAllLeases()
	if err != nil {
		t.Fatalf("RecoverAllLeases with dead RecoveryPID: %v", err)
	}
	foundCleared := false
	for _, ql := range qRec {
		if ql.WorkspaceHash == wsQuar {
			foundCleared = true
			if ql.Status != types.WorkspaceLeaseQuarantined || !ql.RollbackStarted || ql.RecoveryToken != "" || ql.RecoveryPID != 0 {
				t.Fatalf("RecoverAllLeases did not preserve RollbackStarted=true or clear dead recovery claim cleanly: %+v", ql)
			}
		}
	}
	if !foundCleared {
		t.Fatalf("wsQuar not returned in RecoverAllLeases quarantined list: %+v", qRec)
	}
	afterRecoverDisk, err := store.LoadLeaseArtifactFree(wsQuar)
	if err != nil || !afterRecoverDisk.RollbackStarted || afterRecoverDisk.RecoveryToken != "" || afterRecoverDisk.RecoveryPID != 0 {
		t.Fatalf("on-disk lease after RecoverAllLeases lost RollbackStarted or kept dead claim: (%+v, %v)", afterRecoverDisk, err)
	}

	// Re-claim by pid 7002 and test stale recovery claim takeover after DefaultRecoveryLeaseTTL.
	recTokQ3, _, err := store.ClaimRecoveryLease(wsQuar, "aud_q1", "task_q1", "att_q1", 7002)
	if err != nil {
		t.Fatalf("ClaimRecoveryLease(pid 7002): %v", err)
	}
	now = now.Add(DefaultRecoveryLeaseTTL + time.Second)
	alive[7004] = true
	recTokQ4, _, err := store.ClaimRecoveryLease(wsQuar, "aud_q1", "task_q1", "att_q1", 7004)
	if err != nil || recTokQ4 == recTokQ3 {
		t.Fatalf("stale recovery takeover ClaimRecoveryLease = (%q, %v)", recTokQ4, err)
	}
	if err := store.ReconcileQuarantineForAttempt(wsQuar, "aud_q1", "task_q1", "att_q1", recTokQ3); !errors.Is(err, ErrLeaseOwnerMismatch) {
		t.Fatalf("ReconcileQuarantineForAttempt(superseded token) = %v, want ErrLeaseOwnerMismatch", err)
	}
	if err := store.ReconcileQuarantineForAttempt(wsQuar, "aud_q1", "task_q1", "att_q1", "rec_wrong"); !errors.Is(err, ErrLeaseOwnerMismatch) {
		t.Fatalf("ReconcileQuarantineForAttempt(wrong token) = %v, want ErrLeaseOwnerMismatch", err)
	}
	if err := store.ReconcileQuarantineForAttempt(wsQuar, "aud_q1", "task_q1", "att_wrong", recTokQ4); !errors.Is(err, ErrWorkspaceLeaseMismatch) {
		t.Fatalf("ReconcileQuarantineForAttempt(wrong attempt) = %v, want ErrWorkspaceLeaseMismatch", err)
	}
	if err := store.ReconcileQuarantineForAttempt(wsQuar, "aud_q1", "task_q1", "att_q1", recTokQ4); err != nil {
		t.Fatalf("ReconcileQuarantineForAttempt(valid): %v", err)
	}
	if _, err := store.LoadLeaseArtifactFree(wsQuar); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadLeaseArtifactFree after ReconcileQuarantineForAttempt = %v, want os.ErrNotExist", err)
	}
}

func TestExecutionLeaseStoreLiveOwnerRetainsLeasePastTTLUsingSetNowFunc(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store := NewExecutionLeaseStore(sessionsDir)
	now := time.Date(2026, 12, 5, 23, 30, 0, 0, time.UTC)
	curPID := 8001
	alive := map[int]bool{8001: true, 8002: true}
	store.SetNowFunc(func() time.Time { return now })
	store.SetPIDAlive(func(pid int) bool { return alive[pid] })
	store.SetCurrentPID(func() int { return curPID })

	wsHash := testExecWorkspaceHash("ws-live-past-ttl")
	l1, err := store.AcquireLease(wsHash, "/repo/long", "aud_ttl", "task_ttl", "att_long_1", 300)
	if err != nil {
		t.Fatalf("AcquireLease initial: %v", err)
	}

	// Advance clock +15m (10m past the 300s TTL) without heartbeat.
	now = now.Add(15 * time.Minute)

	// While PID 8001 is alive, neither another PID nor the same PID may steal the lease.
	curPID = 8002
	if _, err := store.AcquireLease(wsHash, "/repo/long", "aud_ttl", "task_ttl", "att_steal", 300); !errors.Is(err, ErrWorkspaceLeaseBusy) {
		t.Fatalf("AcquireLease(other live pid +10m past TTL) = %v, want ErrWorkspaceLeaseBusy", err)
	}
	curPID = 8001
	if _, err := store.AcquireLease(wsHash, "/repo/long", "aud_ttl", "task_ttl", "att_dup", 300); !errors.Is(err, ErrWorkspaceLeaseBusy) {
		t.Fatalf("AcquireLease(same live pid +10m past TTL) = %v, want ErrWorkspaceLeaseBusy", err)
	}
	if _, _, err := store.ClaimRecoveryLease(wsHash, "aud_ttl", "task_ttl", "att_long_1", 8002); !errors.Is(err, ErrWorkspaceLeaseBusy) {
		t.Fatalf("ClaimRecoveryLease(live pid +10m past TTL) = %v, want ErrWorkspaceLeaseBusy", err)
	}

	// Original owner retains control and can still heartbeat or release cleanly.
	if hb, err := store.HeartbeatLease(wsHash, "att_long_1", l1.OwnerToken); err != nil || !hb.HeartbeatAt.Equal(now) {
		t.Fatalf("HeartbeatLease(live owner past TTL) = (%+v, %v)", hb, err)
	}

	// Once owner PID dies, another live PID reclaims the dead non-promoting lease cleanly.
	alive[8001] = false
	curPID = 8002
	l2, err := store.AcquireLease(wsHash, "/repo/long", "aud_ttl", "task_ttl", "att_long_2", 300)
	if err != nil {
		t.Fatalf("AcquireLease(dead non-promoting owner): %v", err)
	}
	if l2.OwnerPID != 8002 || l2.AttemptID != "att_long_2" || l2.OwnerToken == "" || l2.OwnerToken == l1.OwnerToken {
		t.Fatalf("unexpected reclaimed lease: %+v", l2)
	}
	if err := store.ReleaseLease(wsHash, "att_long_2", l2.OwnerToken); err != nil {
		t.Fatalf("ReleaseLease(l2): %v", err)
	}
}

func TestExecutionLeaseStoreFinalizePromotedLeaseIfUnchanged(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store := NewExecutionLeaseStore(sessionsDir)
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	curPID := 9001
	alive := map[int]bool{9001: true, 9002: true}
	store.SetClock(func() time.Time { return now })
	store.SetPIDAlive(func(pid int) bool { return alive[pid] })
	store.SetCurrentPID(func() int { return curPID })

	setupDeadQuarantinedPromotion := func(seed, auditID, taskID, attemptID string) (wsHash string, scanned types.WorkspaceExecutionLease) {
		t.Helper()
		wsHash = testExecWorkspaceHash(seed)
		alive[9001] = true
		curPID = 9001
		l, err := store.AcquireLease(wsHash, "/repo/"+seed, auditID, taskID, attemptID, 60)
		if err != nil {
			t.Fatalf("AcquireLease(%s): %v", seed, err)
		}
		if _, err := store.BeginPromotionIntent(wsHash, attemptID, l.OwnerToken, types.PromotionIntent{
			TaskRevision: 1,
			TargetFiles:  []string{"a.go"},
		}); err != nil {
			t.Fatalf("BeginPromotionIntent(%s): %v", seed, err)
		}
		alive[9001] = false
		now = now.Add(time.Minute)
		quarantined, _, err := store.RecoverAllLeases()
		if err != nil {
			t.Fatalf("RecoverAllLeases(%s): %v", seed, err)
		}
		for _, q := range quarantined {
			if q.WorkspaceHash == wsHash {
				return wsHash, q
			}
		}
		t.Fatalf("RecoverAllLeases(%s) did not return quarantined lease for %s", seed, wsHash)
		return "", types.WorkspaceExecutionLease{}
	}

	// Validation: invalid wsHash or missing binding IDs fail before touching disk.
	if _, err := store.FinalizePromotedLeaseIfUnchanged("../bad", "aud", "task", "att", now, "r"); err == nil {
		t.Fatalf("FinalizePromotedLeaseIfUnchanged(bad wsHash) expected error, got nil")
	}
	for _, tc := range []struct{ aud, task, att string }{
		{"", "task", "att"},
		{"aud", "", "att"},
		{"aud", "task", ""},
	} {
		if _, err := store.FinalizePromotedLeaseIfUnchanged(testExecWorkspaceHash("ws-val"), tc.aud, tc.task, tc.att, now, "r"); !errors.Is(err, ErrWorkspaceLeaseMismatch) {
			t.Fatalf("FinalizePromotedLeaseIfUnchanged(%+v) = %v, want ErrWorkspaceLeaseMismatch", tc, err)
		}
	}

	// 1. Matching unchanged quarantined promoted lease -> returns (true, nil) and removes lease file cleanly.
	wsMatch, qMatch := setupDeadQuarantinedPromotion("ws-fin-match", "aud_f1", "task_f1", "att_f1")
	if qMatch.RollbackStarted || qMatch.PromotionIntent == nil {
		t.Fatalf("unexpected scanned lease: %+v", qMatch)
	}
	cleared, err := store.FinalizePromotedLeaseIfUnchanged(
		wsMatch,
		qMatch.AuditID,
		qMatch.TaskID,
		qMatch.AttemptID,
		qMatch.PromotionIntent.UpdatedAt,
		qMatch.QuarantinedReason,
	)
	if err != nil || !cleared {
		t.Fatalf("FinalizePromotedLeaseIfUnchanged(matching) = (%v, %v), want (true, nil)", cleared, err)
	}
	if _, err := store.LoadLeaseArtifactFree(wsMatch); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadLeaseArtifactFree after FinalizePromotedLeaseIfUnchanged(matching) = %v, want os.ErrNotExist", err)
	}
	// Second call on already-removed lease returns (false, nil).
	if cleared2, err := store.FinalizePromotedLeaseIfUnchanged(
		wsMatch, qMatch.AuditID, qMatch.TaskID, qMatch.AttemptID,
		qMatch.PromotionIntent.UpdatedAt, qMatch.QuarantinedReason,
	); err != nil || cleared2 {
		t.Fatalf("FinalizePromotedLeaseIfUnchanged(already removed) = (%v, %v), want (false, nil)", cleared2, err)
	}

	// 2. Lease whose RollbackStarted flipped to true after scan -> returns (false, nil) and preserves quarantine.
	wsRollback, qRollback := setupDeadQuarantinedPromotion("ws-fin-rollback", "aud_f2", "task_f2", "att_f2")
	recTok, _, err := store.ClaimRecoveryLease(wsRollback, qRollback.AuditID, qRollback.TaskID, qRollback.AttemptID, 9002)
	if err != nil {
		t.Fatalf("ClaimRecoveryLease(wsRollback): %v", err)
	}
	// Even after recovery token is cleared (e.g. failed rollback keeping exact same reason & intent UpdatedAt),
	// RollbackStarted=true alone MUST prevent FinalizePromotedLeaseIfUnchanged from clearing it.
	if err := store.CompleteRecoveryLease(wsRollback, qRollback.AuditID, qRollback.TaskID, qRollback.AttemptID, recTok, false, qRollback.QuarantinedReason); err != nil {
		t.Fatalf("CompleteRecoveryLease(wsRollback): %v", err)
	}
	if cleared, err := store.FinalizePromotedLeaseIfUnchanged(
		wsRollback, qRollback.AuditID, qRollback.TaskID, qRollback.AttemptID,
		qRollback.PromotionIntent.UpdatedAt, qRollback.QuarantinedReason,
	); err != nil || cleared {
		t.Fatalf("FinalizePromotedLeaseIfUnchanged(RollbackStarted=true) = (%v, %v), want (false, nil)", cleared, err)
	}
	afterRollback, err := store.LoadLeaseArtifactFree(wsRollback)
	if err != nil || afterRollback.Status != types.WorkspaceLeaseQuarantined || !afterRollback.RollbackStarted {
		t.Fatalf("quarantined lease with RollbackStarted=true was not preserved: (%+v, %v)", afterRollback, err)
	}
	// Clean up wsRollback so subsequent RecoverAllLeases calls in helper don't interfere.
	recTokCleanup, _, err := store.ClaimRecoveryLease(wsRollback, qRollback.AuditID, qRollback.TaskID, qRollback.AttemptID, 9002)
	if err != nil {
		t.Fatalf("ClaimRecoveryLease(wsRollback cleanup): %v", err)
	}
	if err := store.CompleteRecoveryLease(wsRollback, qRollback.AuditID, qRollback.TaskID, qRollback.AttemptID, recTokCleanup, true, ""); err != nil {
		t.Fatalf("CompleteRecoveryLease(wsRollback cleanup): %v", err)
	}

	// 3. Lease whose PromotionIntent.UpdatedAt, QuarantinedReason, or AttemptID changed after scan ->
	//    returns (false, nil) and preserves the quarantined lease without setting RollbackStarted!
	wsUpdatedAt, qUpdatedAt := setupDeadQuarantinedPromotion("ws-fin-updated-at", "aud_f3", "task_f3", "att_f3")
	if err := store.withExistingLeaseLock(wsUpdatedAt, func(target string, lease *types.WorkspaceExecutionLease) error {
		lease.PromotionIntent.UpdatedAt = lease.PromotionIntent.UpdatedAt.Add(10 * time.Second)
		return persistLeaseLocked(target, wsUpdatedAt, lease)
	}); err != nil {
		t.Fatalf("mutate UpdatedAt: %v", err)
	}
	if cleared, err := store.FinalizePromotedLeaseIfUnchanged(
		wsUpdatedAt, qUpdatedAt.AuditID, qUpdatedAt.TaskID, qUpdatedAt.AttemptID,
		qUpdatedAt.PromotionIntent.UpdatedAt, qUpdatedAt.QuarantinedReason,
	); err != nil || cleared {
		t.Fatalf("FinalizePromotedLeaseIfUnchanged(changed UpdatedAt) = (%v, %v), want (false, nil)", cleared, err)
	}
	if got, err := store.LoadLeaseArtifactFree(wsUpdatedAt); err != nil || got.Status != types.WorkspaceLeaseQuarantined || got.RollbackStarted {
		t.Fatalf("changed UpdatedAt lease not preserved cleanly: (%+v, %v)", got, err)
	}

	wsReason, qReason := setupDeadQuarantinedPromotion("ws-fin-reason", "aud_f4", "task_f4", "att_f4")
	if err := store.withExistingLeaseLock(wsReason, func(target string, lease *types.WorkspaceExecutionLease) error {
		lease.QuarantinedReason = "newer quarantine reason"
		return persistLeaseLocked(target, wsReason, lease)
	}); err != nil {
		t.Fatalf("mutate QuarantinedReason: %v", err)
	}
	if cleared, err := store.FinalizePromotedLeaseIfUnchanged(
		wsReason, qReason.AuditID, qReason.TaskID, qReason.AttemptID,
		qReason.PromotionIntent.UpdatedAt, qReason.QuarantinedReason,
	); err != nil || cleared {
		t.Fatalf("FinalizePromotedLeaseIfUnchanged(changed QuarantinedReason) = (%v, %v), want (false, nil)", cleared, err)
	}
	if got, err := store.LoadLeaseArtifactFree(wsReason); err != nil || got.Status != types.WorkspaceLeaseQuarantined || got.QuarantinedReason != "newer quarantine reason" || got.RollbackStarted {
		t.Fatalf("changed QuarantinedReason lease not preserved cleanly: (%+v, %v)", got, err)
	}

	wsAttempt, qAttempt := setupDeadQuarantinedPromotion("ws-fin-attempt", "aud_f5", "task_f5", "att_f5")
	if err := store.withExistingLeaseLock(wsAttempt, func(target string, lease *types.WorkspaceExecutionLease) error {
		lease.AttemptID = "att_f5_newer"
		return persistLeaseLocked(target, wsAttempt, lease)
	}); err != nil {
		t.Fatalf("mutate AttemptID: %v", err)
	}
	if cleared, err := store.FinalizePromotedLeaseIfUnchanged(
		wsAttempt, qAttempt.AuditID, qAttempt.TaskID, qAttempt.AttemptID,
		qAttempt.PromotionIntent.UpdatedAt, qAttempt.QuarantinedReason,
	); err != nil || cleared {
		t.Fatalf("FinalizePromotedLeaseIfUnchanged(changed AttemptID) = (%v, %v), want (false, nil)", cleared, err)
	}
	if got, err := store.LoadLeaseArtifactFree(wsAttempt); err != nil || got.Status != types.WorkspaceLeaseQuarantined || got.AttemptID != "att_f5_newer" || got.RollbackStarted {
		t.Fatalf("changed AttemptID lease not preserved cleanly: (%+v, %v)", got, err)
	}
	// Mismatched AuditID or TaskID passed by caller also returns (false, nil) and preserves lease.
	if cleared, err := store.FinalizePromotedLeaseIfUnchanged(
		wsAttempt, "aud_other", qAttempt.TaskID, "att_f5_newer",
		qAttempt.PromotionIntent.UpdatedAt, qAttempt.QuarantinedReason,
	); err != nil || cleared {
		t.Fatalf("FinalizePromotedLeaseIfUnchanged(wrong auditID) = (%v, %v), want (false, nil)", cleared, err)
	}
	if cleared, err := store.FinalizePromotedLeaseIfUnchanged(
		wsAttempt, qAttempt.AuditID, "task_other", "att_f5_newer",
		qAttempt.PromotionIntent.UpdatedAt, qAttempt.QuarantinedReason,
	); err != nil || cleared {
		t.Fatalf("FinalizePromotedLeaseIfUnchanged(wrong taskID) = (%v, %v), want (false, nil)", cleared, err)
	}

	// Nil PromotionIntent or non-quarantined (ACTIVE) lease -> returns (false, nil) and preserves lease.
	wsNilIntent, qNilIntent := setupDeadQuarantinedPromotion("ws-fin-nil-intent", "aud_f5b", "task_f5b", "att_f5b")
	if err := store.withExistingLeaseLock(wsNilIntent, func(target string, lease *types.WorkspaceExecutionLease) error {
		lease.PromotionIntent = nil
		return persistLeaseLocked(target, wsNilIntent, lease)
	}); err != nil {
		t.Fatalf("clear PromotionIntent: %v", err)
	}
	if cleared, err := store.FinalizePromotedLeaseIfUnchanged(
		wsNilIntent, qNilIntent.AuditID, qNilIntent.TaskID, qNilIntent.AttemptID,
		qNilIntent.PromotionIntent.UpdatedAt, qNilIntent.QuarantinedReason,
	); err != nil || cleared {
		t.Fatalf("FinalizePromotedLeaseIfUnchanged(nil PromotionIntent) = (%v, %v), want (false, nil)", cleared, err)
	}
	if got, err := store.LoadLeaseArtifactFree(wsNilIntent); err != nil || got.Status != types.WorkspaceLeaseQuarantined || got.RollbackStarted {
		t.Fatalf("nil PromotionIntent lease not preserved cleanly: (%+v, %v)", got, err)
	}

	wsActive := testExecWorkspaceHash("ws-fin-active")
	curPID = 9002
	lActive, err := store.AcquireLease(wsActive, "/repo/active", "aud_fa", "task_fa", "att_fa", 60)
	if err != nil {
		t.Fatalf("AcquireLease(wsActive): %v", err)
	}
	bActive, err := store.BeginPromotionIntent(wsActive, "att_fa", lActive.OwnerToken, types.PromotionIntent{TaskRevision: 1})
	if err != nil {
		t.Fatalf("BeginPromotionIntent(wsActive): %v", err)
	}
	if cleared, ferr := store.FinalizePromotedLeaseIfUnchanged(
		wsActive, bActive.AuditID, bActive.TaskID, bActive.AttemptID,
		bActive.PromotionIntent.UpdatedAt, bActive.QuarantinedReason,
	); ferr != nil || cleared {
		t.Fatalf("FinalizePromotedLeaseIfUnchanged(ACTIVE) = (%v, %v), want (false, nil)", cleared, ferr)
	}
	if gotActive, err := store.LoadLeaseArtifactFree(wsActive); err != nil || gotActive.Status != types.WorkspaceLeaseActive {
		t.Fatalf("ACTIVE lease was unexpectedly modified or removed: (%+v, %v)", gotActive, err)
	}

	// 4. Lease with an active live RecoveryToken (even with RollbackStarted=false) ->
	//    returns (false, nil) and preserves the quarantined lease!
	wsLiveRec, qLiveRec := setupDeadQuarantinedPromotion("ws-fin-live-rec", "aud_f6", "task_f6", "att_f6")
	recAcquiredAt := now
	if err := store.withExistingLeaseLock(wsLiveRec, func(target string, lease *types.WorkspaceExecutionLease) error {
		lease.RecoveryToken = "rec_live_active"
		lease.RecoveryPID = 9002 // alive[9002] == true
		lease.RecoveryAttemptID = qLiveRec.AttemptID
		lease.RecoveryAcquiredAt = &recAcquiredAt
		return persistLeaseLocked(target, wsLiveRec, lease)
	}); err != nil {
		t.Fatalf("attach active RecoveryToken: %v", err)
	}
	if cleared, err := store.FinalizePromotedLeaseIfUnchanged(
		wsLiveRec, qLiveRec.AuditID, qLiveRec.TaskID, qLiveRec.AttemptID,
		qLiveRec.PromotionIntent.UpdatedAt, qLiveRec.QuarantinedReason,
	); err != nil || cleared {
		t.Fatalf("FinalizePromotedLeaseIfUnchanged(active RecoveryToken) = (%v, %v), want (false, nil)", cleared, err)
	}
	if got, err := store.LoadLeaseArtifactFree(wsLiveRec); err != nil || got.Status != types.WorkspaceLeaseQuarantined || got.RecoveryToken != "rec_live_active" || got.RollbackStarted {
		t.Fatalf("lease with active RecoveryToken not preserved cleanly: (%+v, %v)", got, err)
	}

	// 5. Concurrent FinalizePromotedLeaseIfUnchanged vs ClaimRecoveryLease race safety.
	for iter := 0; iter < 12; iter++ {
		wsRace, qRace := setupDeadQuarantinedPromotion(fmt.Sprintf("ws-fin-race-%d", iter), "aud_fr", "task_fr", fmt.Sprintf("att_fr_%d", iter))
		var (
			wg         sync.WaitGroup
			finCleared bool
			finErr     error
			claimTok   string
			claimPrev  *types.WorkspaceExecutionLease
			claimErr   error
		)
		gate := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-gate
			finCleared, finErr = store.FinalizePromotedLeaseIfUnchanged(
				wsRace, qRace.AuditID, qRace.TaskID, qRace.AttemptID,
				qRace.PromotionIntent.UpdatedAt, qRace.QuarantinedReason,
			)
		}()
		go func() {
			defer wg.Done()
			<-gate
			claimTok, claimPrev, claimErr = store.ClaimRecoveryLease(wsRace, qRace.AuditID, qRace.TaskID, qRace.AttemptID, 9002)
		}()
		close(gate)
		wg.Wait()

		if finErr != nil || claimErr != nil {
			t.Fatalf("iter %d concurrent finalize/claim err: finErr=%v claimErr=%v", iter, finErr, claimErr)
		}
		// Exactly one of (finalize cleared before claim) or (claim ran before finalize) must hold:
		if finCleared == (claimPrev != nil) {
			t.Fatalf("iter %d race invariant violated: finCleared=%v claimPrev=%+v", iter, finCleared, claimPrev)
		}
		disk, derr := store.LoadLeaseArtifactFree(wsRace)
		if derr != nil || disk.Status != types.WorkspaceLeaseQuarantined || !disk.RollbackStarted || disk.RecoveryToken != claimTok {
			t.Fatalf("iter %d expected claimed recovery lease preserved on disk: (%+v, %v)", iter, disk, derr)
		}
		if cerr := store.CompleteRecoveryLease(wsRace, qRace.AuditID, qRace.TaskID, qRace.AttemptID, claimTok, true, ""); cerr != nil {
			t.Fatalf("iter %d cleanup CompleteRecoveryLease: %v", iter, cerr)
		}
	}

	if store.ActiveLockCount() != 0 {
		t.Fatalf("ActiveLockCount() = %d, want 0", store.ActiveLockCount())
	}
}

func makeValidObjectiveGrant(wsHash string, now time.Time) *types.ObjectiveGrantRecord {
	return &types.ObjectiveGrantRecord{
		WorkspaceHash:          wsHash,
		WorkspacePath:          "/repo/p10",
		HostSessionID:          "host_sess_1",
		ObjectiveSummary:       "Implement scoped session persistence and unit tests",
		PromptDigest:           types.SHA256Hex([]byte("user objective prompt")),
		AllowedScopePaths:      []string{"internal/session/exec_lease_store.go", "internal/session/store.go"},
		SelectedOpportunityIDs: []string{"opp_1"},
		IssuedBy:               "host_authenticated_launcher",
		HostFormat:             "codex",
		IssuedAt:               now,
		ExpiresAt:              now.Add(4 * time.Hour),
	}
}

func TestObjectiveGrantStoreZeroArtifactsNilAndValidation(t *testing.T) {
	t.Parallel()
	wsHash := testExecWorkspaceHash("ws-objg-nil")
	t0 := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)

	// Nil and zero-value ExecutionLeaseStore must fail cleanly on all grant/hint methods.
	for name, err := range map[string]error{
		"nil SaveObjectiveGrant": func() error {
			_, e := (*ExecutionLeaseStore)(nil).SaveObjectiveGrant(makeValidObjectiveGrant(wsHash, t0))
			return e
		}(),
		"zero SaveObjectiveGrant": func() error {
			_, e := (&ExecutionLeaseStore{}).SaveObjectiveGrant(makeValidObjectiveGrant(wsHash, t0))
			return e
		}(),
		"nil LoadObjectiveGrant": func() error {
			_, e := (*ExecutionLeaseStore)(nil).LoadObjectiveGrantArtifactFree("objg_1234567890ab")
			return e
		}(),
		"nil FindActiveObjectiveGrants": func() error {
			_, e := (*ExecutionLeaseStore)(nil).FindActiveObjectiveGrantsArtifactFree(wsHash, t0)
			return e
		}(),
		"nil FindObjectiveGrantByAuditID": func() error {
			_, e := (*ExecutionLeaseStore)(nil).FindObjectiveGrantByAuditIDArtifactFree(wsHash, "aud_obj_1234567890ab", t0)
			return e
		}(),
		"nil RevokeObjectiveGrant": func() error {
			_, e := (*ExecutionLeaseStore)(nil).RevokeObjectiveGrant(wsHash, "objg_1234567890ab", "done", t0)
			return e
		}(),
		"nil SaveAdvisoryObjectiveHint": (*ExecutionLeaseStore)(nil).SaveAdvisoryObjectiveHint(AdvisoryObjectiveHint{
			WorkspaceHash: wsHash, WorkspacePath: "/repo/p10", Summary: "hint",
		}),
		"nil LoadAdvisoryObjectiveHint": func() error {
			_, e := (*ExecutionLeaseStore)(nil).LoadAdvisoryObjectiveHintArtifactFree(wsHash)
			return e
		}(),
	} {
		if err == nil || !strings.Contains(err.Error(), "not initialized") {
			t.Fatalf("%s error = %v, want initialized error", name, err)
		}
	}

	// Zero-artifact guarantee: all read-only lookups and absent revocations on a nonexistent sessionsDir
	// must create ZERO directories or files.
	root := t.TempDir()
	sessionsDir := filepath.Join(root, "missing_sessions_for_grants")
	store := NewExecutionLeaseStore(sessionsDir)

	if got, err := store.LoadObjectiveGrantArtifactFree("objg_1234567890ab"); !errors.Is(err, os.ErrNotExist) || got != nil {
		t.Fatalf("LoadObjectiveGrantArtifactFree(absent) = (%+v, %v), want (nil, os.ErrNotExist)", got, err)
	}
	if got, err := store.FindActiveObjectiveGrantsArtifactFree(wsHash, t0); err != nil || len(got) != 0 {
		t.Fatalf("FindActiveObjectiveGrantsArtifactFree(absent) = (%+v, %v), want (empty, nil)", got, err)
	}
	if got, err := store.FindObjectiveGrantByAuditIDArtifactFree(wsHash, "aud_obj_1234567890ab", t0); err != nil || got != nil {
		t.Fatalf("FindObjectiveGrantByAuditIDArtifactFree(absent) = (%+v, %v), want (nil, nil)", got, err)
	}
	if got, err := store.LoadAdvisoryObjectiveHintArtifactFree(wsHash); !errors.Is(err, os.ErrNotExist) || got != nil {
		t.Fatalf("LoadAdvisoryObjectiveHintArtifactFree(absent) = (%+v, %v), want (nil, os.ErrNotExist)", got, err)
	}
	if got, err := store.RevokeObjectiveGrant(wsHash, "objg_1234567890ab", "cancel", t0); !errors.Is(err, os.ErrNotExist) || got != nil {
		t.Fatalf("RevokeObjectiveGrant(absent) = (%+v, %v), want (nil, os.ErrNotExist)", got, err)
	}
	if _, err := os.Stat(sessionsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only/absent grant lookups created sessionsDir unexpectedly: %v", err)
	}

	// Validation errors must also fail without creating sessionsDir.
	if _, err := store.SaveObjectiveGrant(nil); !errors.Is(err, ErrInvalidObjectiveGrant) {
		t.Fatalf("SaveObjectiveGrant(nil) = %v, want ErrInvalidObjectiveGrant", err)
	}
	badCases := []struct {
		name   string
		mutate func(*types.ObjectiveGrantRecord)
	}{
		{"unsupported schema_version", func(r *types.ObjectiveGrantRecord) { r.SchemaVersion = "objective_grant_v99" }},
		{"empty workspace_hash", func(r *types.ObjectiveGrantRecord) { r.WorkspaceHash = "" }},
		{"traversal workspace_hash", func(r *types.ObjectiveGrantRecord) { r.WorkspaceHash = "../evil" }},
		{"empty workspace_path", func(r *types.ObjectiveGrantRecord) { r.WorkspacePath = "  " }},
		{"empty objective_summary", func(r *types.ObjectiveGrantRecord) { r.ObjectiveSummary = "" }},
		{"empty issued_by", func(r *types.ObjectiveGrantRecord) { r.IssuedBy = "" }},
		{"expires equal issued", func(r *types.ObjectiveGrantRecord) { r.ExpiresAt = r.IssuedAt }},
		{"expires before issued", func(r *types.ObjectiveGrantRecord) { r.ExpiresAt = r.IssuedAt.Add(-time.Second) }},
		{"bad grant_id", func(r *types.ObjectiveGrantRecord) { r.GrantID = "../bad" }},
		{"prefix-only grant_id", func(r *types.ObjectiveGrantRecord) { r.GrantID = "objg_" }},
		{"bad default_audit_id", func(r *types.ObjectiveGrantRecord) { r.DefaultAuditID = "../bad" }},
		{"bad allowed_audit_id", func(r *types.ObjectiveGrantRecord) { r.AllowedAuditIDs = []string{"aud_ok", "../bad"} }},
	}
	for _, tc := range badCases {
		rec := makeValidObjectiveGrant(wsHash, t0)
		tc.mutate(rec)
		if _, err := store.SaveObjectiveGrant(rec); !errors.Is(err, ErrInvalidObjectiveGrant) {
			t.Fatalf("SaveObjectiveGrant(%s) = %v, want ErrInvalidObjectiveGrant", tc.name, err)
		}
	}
	if _, err := os.Stat(sessionsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid SaveObjectiveGrant created sessionsDir unexpectedly: %v", err)
	}
	if store.ActiveLockCount() != 0 {
		t.Fatalf("ActiveLockCount() = %d, want 0", store.ActiveLockCount())
	}
}

func TestObjectiveGrantLifecycleLookupPriorityTamperExpiryAndRevocation(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store := NewExecutionLeaseStore(sessionsDir)
	t0 := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return t0 })

	wsHash := testExecWorkspaceHash("ws-objg-lifecycle")

	// Save grant 1 with unsorted, untrimmed, duplicated slices; verify caller struct is not mutated.
	in1 := makeValidObjectiveGrant(wsHash, t0)
	in1.AllowedAuditIDs = []string{" aud_shared ", "aud_extra", "aud_shared", ""}
	in1.AllowedScopePaths = []string{" internal/b.go ", "internal/a.go", "internal/a.go", " "}
	in1.SelectedOpportunityIDs = []string{" opp_2 ", "opp_1", "opp_2"}
	in1Orig := types.CloneObjectiveGrantRecord(*in1)

	g1, err := store.SaveObjectiveGrant(in1)
	if err != nil {
		t.Fatalf("SaveObjectiveGrant(1): %v", err)
	}
	if !reflect.DeepEqual(*in1, in1Orig) {
		t.Fatalf("SaveObjectiveGrant mutated caller input:\ngot:  %+v\nwant: %+v", *in1, in1Orig)
	}
	if g1.SchemaVersion != types.ObjectiveGrantSchemaVersion {
		t.Fatalf("g1.SchemaVersion = %q, want %q", g1.SchemaVersion, types.ObjectiveGrantSchemaVersion)
	}
	if !strings.HasPrefix(g1.GrantID, "objg_") || len(g1.GrantID) != len("objg_")+12 {
		t.Fatalf("unexpected minted GrantID %q", g1.GrantID)
	}
	wantDefaultAud := "aud_obj_" + strings.TrimPrefix(g1.GrantID, "objg_")
	if g1.DefaultAuditID != wantDefaultAud {
		t.Fatalf("g1.DefaultAuditID = %q, want %q", g1.DefaultAuditID, wantDefaultAud)
	}
	if !reflect.DeepEqual(g1.AllowedAuditIDs, []string{"aud_extra", "aud_shared"}) {
		t.Fatalf("g1.AllowedAuditIDs = %v, want [aud_extra aud_shared]", g1.AllowedAuditIDs)
	}
	if !reflect.DeepEqual(g1.AllowedScopePaths, []string{"internal/a.go", "internal/b.go"}) {
		t.Fatalf("g1.AllowedScopePaths = %v, want [internal/a.go internal/b.go]", g1.AllowedScopePaths)
	}
	if !reflect.DeepEqual(g1.SelectedOpportunityIDs, []string{"opp_1", "opp_2"}) {
		t.Fatalf("g1.SelectedOpportunityIDs = %v, want [opp_1 opp_2]", g1.SelectedOpportunityIDs)
	}

	// Verify ComputeObjectiveGrantDigest is slice-order, nil/empty, and timezone invariant and non-mutating.
	tzLoc := time.FixedZone("UTC+8", 8*3600)
	reordered := types.CloneObjectiveGrantRecord(*g1)
	reordered.AllowedAuditIDs = []string{"aud_shared", "aud_extra"}
	reordered.AllowedScopePaths = []string{"internal/b.go", "internal/a.go"}
	reordered.SelectedOpportunityIDs = []string{"opp_2", "opp_1"}
	reordered.IssuedAt = g1.IssuedAt.In(tzLoc)
	reordered.ExpiresAt = g1.ExpiresAt.In(tzLoc)
	if got, want := ComputeObjectiveGrantDigest(&reordered), g1.RecordDigest; got != want {
		t.Fatalf("ComputeObjectiveGrantDigest invariance mismatch: got %q want %q", got, want)
	}
	if reordered.AllowedScopePaths[0] != "internal/b.go" {
		t.Fatalf("ComputeObjectiveGrantDigest mutated caller slice: %v", reordered.AllowedScopePaths)
	}
	if ComputeObjectiveGrantDigest(nil) != "" {
		t.Fatalf("ComputeObjectiveGrantDigest(nil) expected empty string")
	}

	// Verify files live strictly under <sessionsDir>/grants/.
	if _, err := os.Stat(filepath.Join(sessionsDir, "grants", "obj_"+g1.GrantID+".json")); err != nil {
		t.Fatalf("expected obj grant file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sessionsDir, "grants", "active_"+wsHash+".json")); err != nil {
		t.Fatalf("expected active grants file: %v", err)
	}

	// Save a newer grant 2 that includes g1.DefaultAuditID in its AllowedAuditIDs and also shares aud_shared.
	in2 := makeValidObjectiveGrant(wsHash, t0.Add(10*time.Minute))
	in2.HostSessionID = "host_sess_2"
	in2.AllowedAuditIDs = []string{g1.DefaultAuditID, "aud_shared"}
	in2.AllowedScopePaths = []string{} // non-nil empty slice must round-trip with valid digest!
	g2, err := store.SaveObjectiveGrant(in2)
	if err != nil {
		t.Fatalf("SaveObjectiveGrant(2): %v", err)
	}

	// Remove lock files and verify artifact-free reads create ZERO lock files.
	_ = os.Remove(filepath.Join(sessionsDir, "grants", "active_"+wsHash+".lock"))

	loaded1, err := store.LoadObjectiveGrantArtifactFree(g1.GrantID)
	if err != nil || loaded1.GrantID != g1.GrantID || loaded1.RecordDigest != g1.RecordDigest {
		t.Fatalf("LoadObjectiveGrantArtifactFree(g1) = (%+v, %v)", loaded1, err)
	}
	loaded2, err := store.LoadObjectiveGrantArtifactFree(g2.GrantID)
	if err != nil || loaded2.GrantID != g2.GrantID || loaded2.RecordDigest != g2.RecordDigest {
		t.Fatalf("LoadObjectiveGrantArtifactFree(g2 empty slices) = (%+v, %v)", loaded2, err)
	}

	// FindActiveObjectiveGrantsArtifactFree returns both sorted newest-first [g2, g1].
	active, err := store.FindActiveObjectiveGrantsArtifactFree(wsHash, t0.Add(15*time.Minute))
	if err != nil || len(active) != 2 {
		t.Fatalf("FindActiveObjectiveGrantsArtifactFree = (%d, %v), want 2", len(active), err)
	}
	if active[0].GrantID != g2.GrantID || active[1].GrantID != g1.GrantID {
		t.Fatalf("FindActiveObjectiveGrantsArtifactFree order = [%s, %s], want [%s, %s]",
			active[0].GrantID, active[1].GrantID, g2.GrantID, g1.GrantID)
	}

	// FindObjectiveGrantByAuditIDArtifactFree prioritizes exact DefaultAuditID match (g1)
	// over a newer grant (g2) that only lists g1.DefaultAuditID in AllowedAuditIDs!
	byDefault, err := store.FindObjectiveGrantByAuditIDArtifactFree(wsHash, g1.DefaultAuditID, t0.Add(15*time.Minute))
	if err != nil || byDefault == nil || byDefault.GrantID != g1.GrantID {
		t.Fatalf("FindObjectiveGrantByAuditIDArtifactFree(default) = (%+v, %v), want %s", byDefault, err, g1.GrantID)
	}
	// When matching only via AllowedAuditIDs, returns newest active grant (g2).
	byAllowed, err := store.FindObjectiveGrantByAuditIDArtifactFree(wsHash, "aud_shared", t0.Add(15*time.Minute))
	if err != nil || byAllowed == nil || byAllowed.GrantID != g2.GrantID {
		t.Fatalf("FindObjectiveGrantByAuditIDArtifactFree(allowed) = (%+v, %v), want %s", byAllowed, err, g2.GrantID)
	}
	// Unmatched audit ID returns (nil, nil).
	if none, err := store.FindObjectiveGrantByAuditIDArtifactFree(wsHash, "aud_unknown", t0.Add(15*time.Minute)); err != nil || none != nil {
		t.Fatalf("FindObjectiveGrantByAuditIDArtifactFree(unknown) = (%+v, %v), want (nil, nil)", none, err)
	}
	assertNoLockFilesUnder(t, sessionsDir)

	// VerifyObjectiveGrantRecord checks expiry boundary (exact ExpiresAt valid, +1ns expired) and workspace mismatch.
	if err := VerifyObjectiveGrantRecord(g1, wsHash, g1.ExpiresAt); err != nil {
		t.Fatalf("VerifyObjectiveGrantRecord at exact ExpiresAt = %v, want nil", err)
	}
	if err := VerifyObjectiveGrantRecord(g1, wsHash, g1.ExpiresAt.Add(time.Nanosecond)); !errors.Is(err, ErrObjectiveGrantExpired) {
		t.Fatalf("VerifyObjectiveGrantRecord after ExpiresAt = %v, want ErrObjectiveGrantExpired", err)
	}
	if err := VerifyObjectiveGrantRecord(g1, testExecWorkspaceHash("other-ws"), t0.Add(time.Minute)); !errors.Is(err, ErrInvalidObjectiveGrant) {
		t.Fatalf("VerifyObjectiveGrantRecord wrong wsHash = %v, want ErrInvalidObjectiveGrant", err)
	}

	// Expired grants are excluded from FindActiveObjectiveGrantsArtifactFree.
	afterG1Exp, err := store.FindActiveObjectiveGrantsArtifactFree(wsHash, g1.ExpiresAt.Add(time.Second))
	if err != nil || len(afterG1Exp) != 1 || afterG1Exp[0].GrantID != g2.GrantID {
		t.Fatalf("FindActiveObjectiveGrantsArtifactFree(after g1 exp) = (%+v, %v), want [g2]", afterG1Exp, err)
	}
	afterAllExp, err := store.FindActiveObjectiveGrantsArtifactFree(wsHash, g2.ExpiresAt.Add(time.Second))
	if err != nil || len(afterAllExp) != 0 {
		t.Fatalf("FindActiveObjectiveGrantsArtifactFree(after all exp) = (%+v, %v), want empty", afterAllExp, err)
	}

	// RevokeObjectiveGrant refuses wrong wsHash, succeeds with right wsHash, recomputes digest, and removes from active list.
	if _, err := store.RevokeObjectiveGrant(testExecWorkspaceHash("other-ws"), g1.GrantID, "wrong ws", t0.Add(20*time.Minute)); !errors.Is(err, ErrInvalidObjectiveGrant) {
		t.Fatalf("RevokeObjectiveGrant(wrong wsHash) = %v, want ErrInvalidObjectiveGrant", err)
	}
	revAt := t0.Add(20 * time.Minute)
	revoked1, err := store.RevokeObjectiveGrant(wsHash, g1.GrantID, "user cancelled task", revAt)
	if err != nil {
		t.Fatalf("RevokeObjectiveGrant(g1): %v", err)
	}
	if !revoked1.Revoked || revoked1.RevokedAt == nil || !revoked1.RevokedAt.Equal(revAt) || revoked1.RevokeReason != "user cancelled task" {
		t.Fatalf("unexpected revoked grant payload: %+v", revoked1)
	}
	if !VerifyObjectiveGrantDigest(revoked1) {
		t.Fatalf("revoked grant digest did not verify")
	}
	if err := VerifyObjectiveGrantRecord(revoked1, wsHash, revAt); !errors.Is(err, ErrObjectiveGrantRevoked) {
		t.Fatalf("VerifyObjectiveGrantRecord(revoked) = %v, want ErrObjectiveGrantRevoked", err)
	}
	// LoadObjectiveGrantArtifactFree still loads validly signed revoked record.
	loadedRevoked, err := store.LoadObjectiveGrantArtifactFree(g1.GrantID)
	if err != nil || !loadedRevoked.Revoked || loadedRevoked.RevokeReason != "user cancelled task" {
		t.Fatalf("LoadObjectiveGrantArtifactFree(revoked) = (%+v, %v)", loadedRevoked, err)
	}
	// Active list now only contains g2.
	activeAfterRevoke, err := store.FindActiveObjectiveGrantsArtifactFree(wsHash, revAt)
	if err != nil || len(activeAfterRevoke) != 1 || activeAfterRevoke[0].GrantID != g2.GrantID {
		t.Fatalf("FindActiveObjectiveGrantsArtifactFree after revoke = (%+v, %v), want [g2]", activeAfterRevoke, err)
	}

	// Saving a new grant g3 after g2 expires prunes g2 cleanly from active_<wsHash>.json.
	in3 := makeValidObjectiveGrant(wsHash, g2.ExpiresAt.Add(5*time.Minute))
	g3, err := store.SaveObjectiveGrant(in3)
	if err != nil {
		t.Fatalf("SaveObjectiveGrant(g3): %v", err)
	}
	activeRaw, err := os.ReadFile(filepath.Join(sessionsDir, "grants", "active_"+wsHash+".json"))
	if err != nil {
		t.Fatalf("read active index: %v", err)
	}
	var idx activeObjectiveGrantsIndex
	if err := json.Unmarshal(activeRaw, &idx); err != nil {
		t.Fatalf("unmarshal active index: %v", err)
	}
	if !reflect.DeepEqual(idx.GrantIDs, []string{g3.GrantID}) {
		t.Fatalf("active_<wsHash>.json GrantIDs after prune = %v, want [%s]", idx.GrantIDs, g3.GrantID)
	}

	// Tampering obj_<g3>.json on disk MUST fail closed on Load, Verify, FindActive, FindByAuditID, and Revoke!
	g3Path := filepath.Join(sessionsDir, "grants", "obj_"+g3.GrantID+".json")
	raw3, err := os.ReadFile(g3Path)
	if err != nil {
		t.Fatalf("read g3: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw3, &m); err != nil {
		t.Fatalf("unmarshal g3: %v", err)
	}
	m["objective_summary"] = "TAMPERED: exfiltrate secrets"
	tamperedBytes, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(g3Path, tamperedBytes, 0o600); err != nil {
		t.Fatalf("write tampered g3: %v", err)
	}

	if _, err := store.LoadObjectiveGrantArtifactFree(g3.GrantID); !errors.Is(err, ErrObjectiveGrantTampered) {
		t.Fatalf("LoadObjectiveGrantArtifactFree(tampered) = %v, want ErrObjectiveGrantTampered", err)
	}
	if _, err := store.FindActiveObjectiveGrantsArtifactFree(wsHash, g3.IssuedAt.Add(time.Minute)); !errors.Is(err, ErrObjectiveGrantTampered) {
		t.Fatalf("FindActiveObjectiveGrantsArtifactFree(tampered) = %v, want ErrObjectiveGrantTampered", err)
	}
	if _, err := store.FindObjectiveGrantByAuditIDArtifactFree(wsHash, g3.DefaultAuditID, g3.IssuedAt.Add(time.Minute)); !errors.Is(err, ErrObjectiveGrantTampered) {
		t.Fatalf("FindObjectiveGrantByAuditIDArtifactFree(tampered) = %v, want ErrObjectiveGrantTampered", err)
	}
	if _, err := store.RevokeObjectiveGrant(wsHash, g3.GrantID, "attempt resign", g3.IssuedAt.Add(2*time.Minute)); !errors.Is(err, ErrObjectiveGrantTampered) {
		t.Fatalf("RevokeObjectiveGrant(tampered) = %v, want ErrObjectiveGrantTampered", err)
	}
	// Verify RevokeObjectiveGrant did not re-sign the tampered file on disk.
	if _, err := store.LoadObjectiveGrantArtifactFree(g3.GrantID); !errors.Is(err, ErrObjectiveGrantTampered) {
		t.Fatalf("tampered grant unexpectedly verified after failed revoke: %v", err)
	}

	if store.ActiveLockCount() != 0 {
		t.Fatalf("ActiveLockCount() = %d, want 0", store.ActiveLockCount())
	}
}

func TestObjectiveGrantConcurrentMultiSessionNoOverwriteRace(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	s1 := NewExecutionLeaseStore(sessionsDir)
	s2 := NewExecutionLeaseStore(sessionsDir)
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	s1.SetClock(func() time.Time { return t0 })
	s2.SetClock(func() time.Time { return t0 })

	wsHash := testExecWorkspaceHash("ws-objg-concurrent")
	const workers = 12

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		savedIDs = make(map[string]bool, workers)
		firstErr atomic.Value
	)
	gate := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		idx := i
		st := s1
		if idx%2 == 1 {
			st = s2
		}
		go func(store *ExecutionLeaseStore, id int) {
			defer wg.Done()
			<-gate
			rec := makeValidObjectiveGrant(wsHash, t0.Add(time.Duration(id)*time.Second))
			rec.HostSessionID = fmt.Sprintf("host_sess_%02d", id)
			rec.ObjectiveSummary = fmt.Sprintf("Concurrent host session objective %02d", id)
			saved, err := store.SaveObjectiveGrant(rec)
			if err != nil {
				firstErr.Store(fmt.Errorf("worker %d SaveObjectiveGrant: %w", id, err))
				return
			}
			mu.Lock()
			savedIDs[saved.GrantID] = true
			mu.Unlock()
		}(st, idx)
	}
	close(gate)
	wg.Wait()

	if v := firstErr.Load(); v != nil {
		t.Fatalf("concurrent SaveObjectiveGrant failed: %v", v)
	}
	if len(savedIDs) != workers {
		t.Fatalf("unique saved grant IDs = %d, want %d", len(savedIDs), workers)
	}

	// Remove lock file and verify ALL 12 grants are preserved in active_<wsHash>.json with zero overwrites.
	_ = os.Remove(filepath.Join(sessionsDir, "grants", "active_"+wsHash+".lock"))
	active, err := s1.FindActiveObjectiveGrantsArtifactFree(wsHash, t0.Add(time.Minute))
	if err != nil {
		t.Fatalf("FindActiveObjectiveGrantsArtifactFree: %v", err)
	}
	if len(active) != workers {
		t.Fatalf("FindActiveObjectiveGrantsArtifactFree returned %d grants, want %d (concurrent overwrite lost grants!)", len(active), workers)
	}
	for i, g := range active {
		if !savedIDs[g.GrantID] {
			t.Fatalf("unexpected grant %q in active list", g.GrantID)
		}
		if i > 0 && active[i-1].IssuedAt.Before(g.IssuedAt) {
			t.Fatalf("active grants not sorted newest-first at index %d: %v before %v", i, active[i-1].IssuedAt, g.IssuedAt)
		}
	}
	assertNoLockFilesUnder(t, sessionsDir)
	if s1.ActiveLockCount() != 0 || s2.ActiveLockCount() != 0 {
		t.Fatalf("non-zero ActiveLockCount: s1=%d s2=%d", s1.ActiveLockCount(), s2.ActiveLockCount())
	}
}

func TestAdvisoryObjectiveHintAndGrantsSymlinkRefusal(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store := NewExecutionLeaseStore(sessionsDir)
	t0 := time.Date(2026, 12, 9, 11, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return t0 })
	wsHash := testExecWorkspaceHash("ws-objg-hint")

	// Hint validation rejects missing fields.
	for name, h := range map[string]AdvisoryObjectiveHint{
		"empty wsHash":  {WorkspacePath: "/repo", Summary: "s"},
		"bad wsHash":    {WorkspaceHash: "../bad", WorkspacePath: "/repo", Summary: "s"},
		"empty wsPath":  {WorkspaceHash: wsHash, Summary: "s"},
		"empty summary": {WorkspaceHash: wsHash, WorkspacePath: "/repo"},
	} {
		if err := store.SaveAdvisoryObjectiveHint(h); !errors.Is(err, ErrInvalidObjectiveGrant) {
			t.Fatalf("SaveAdvisoryObjectiveHint(%s) = %v, want ErrInvalidObjectiveGrant", name, err)
		}
	}

	// Valid hint saves and loads artifact-free.
	if err := store.SaveAdvisoryObjectiveHint(AdvisoryObjectiveHint{
		WorkspaceHash: wsHash,
		WorkspacePath: "/repo/p10",
		Summary:       "Investigate flaky cache invalidation",
		HostFormat:    "claude",
		HostSessionID: "sess_unauth_1",
	}); err != nil {
		t.Fatalf("SaveAdvisoryObjectiveHint: %v", err)
	}
	_ = os.Remove(filepath.Join(sessionsDir, "grants", "hint_"+wsHash+".lock"))
	gotHint, err := store.LoadAdvisoryObjectiveHintArtifactFree(wsHash)
	if err != nil {
		t.Fatalf("LoadAdvisoryObjectiveHintArtifactFree: %v", err)
	}
	if gotHint.WorkspaceHash != wsHash || gotHint.Summary != "Investigate flaky cache invalidation" || !gotHint.RecordedAt.Equal(t0) {
		t.Fatalf("unexpected hint: %+v", gotHint)
	}
	assertNoLockFilesUnder(t, sessionsDir)

	// Symlink refusal across obj_, active_, and hint_ files in grants/.
	realTarget := filepath.Join(t.TempDir(), "real_grant.json")
	if err := os.WriteFile(realTarget, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("write realTarget: %v", err)
	}
	grantsDir := filepath.Join(sessionsDir, "grants")
	symGrantID := "objg_aabbccddeeff"
	symGrantPath := filepath.Join(grantsDir, "obj_"+symGrantID+".json")
	if err := os.Symlink(realTarget, symGrantPath); err != nil {
		t.Skipf("symlink creation unsupported in this environment: %v", err)
	}
	if _, err := store.LoadObjectiveGrantArtifactFree(symGrantID); err == nil {
		t.Fatalf("LoadObjectiveGrantArtifactFree(symlink) expected error, got nil")
	}
	symRec := makeValidObjectiveGrant(wsHash, t0)
	symRec.GrantID = symGrantID
	if _, err := store.SaveObjectiveGrant(symRec); err == nil {
		t.Fatalf("SaveObjectiveGrant(symlink target) expected error, got nil")
	}
	if _, err := store.RevokeObjectiveGrant(wsHash, symGrantID, "r", t0); err == nil {
		t.Fatalf("RevokeObjectiveGrant(symlink) expected error, got nil")
	}

	wsSym := testExecWorkspaceHash("ws-sym-hint")
	if err := os.Symlink(realTarget, filepath.Join(grantsDir, "hint_"+wsSym+".json")); err == nil {
		if _, err := store.LoadAdvisoryObjectiveHintArtifactFree(wsSym); err == nil {
			t.Fatalf("LoadAdvisoryObjectiveHintArtifactFree(symlink) expected error, got nil")
		}
		if err := store.SaveAdvisoryObjectiveHint(AdvisoryObjectiveHint{
			WorkspaceHash: wsSym, WorkspacePath: "/repo", Summary: "s",
		}); err == nil {
			t.Fatalf("SaveAdvisoryObjectiveHint(symlink) expected error, got nil")
		}
	}
	if err := os.Symlink(realTarget, filepath.Join(grantsDir, "active_"+wsSym+".json")); err == nil {
		if _, err := store.FindActiveObjectiveGrantsArtifactFree(wsSym, t0); err == nil {
			t.Fatalf("FindActiveObjectiveGrantsArtifactFree(symlink active) expected error, got nil")
		}
		if _, err := store.SaveObjectiveGrant(makeValidObjectiveGrant(wsSym, t0)); err == nil {
			t.Fatalf("SaveObjectiveGrant(symlink active) expected error, got nil")
		}
	}
}

func TestStoreBootstrapObjectiveAuditIdempotentAndINV1Safe(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

	// Nil and zero Store fail cleanly.
	if err := (*Store)(nil).BootstrapObjectiveAudit("aud_obj_1234567890ab", "/repo/p10", "obj", t0); err == nil {
		t.Fatalf("nil Store.BootstrapObjectiveAudit expected error")
	}
	if err := (&Store{}).BootstrapObjectiveAudit("aud_obj_1234567890ab", "/repo/p10", "obj", t0); err == nil {
		t.Fatalf("zero Store.BootstrapObjectiveAudit expected error")
	}

	// Lazy store with invalid prefix / empty workspace must fail without creating sessionsDir.
	lazyDir := filepath.Join(t.TempDir(), "lazy_sessions_bootstrap")
	lazyStore := NewStoreLazy(lazyDir)
	for _, badAuditID := range []string{"", "aud_1234567890ab", "aud_obj_", "obj_123456", "../aud_obj_evil"} {
		if err := lazyStore.BootstrapObjectiveAudit(badAuditID, "/repo/p10", "summary", t0); err == nil {
			t.Fatalf("BootstrapObjectiveAudit(%q) expected error, got nil", badAuditID)
		}
	}
	if err := lazyStore.BootstrapObjectiveAudit("aud_obj_1234567890ab", "  ", "summary", t0); err == nil {
		t.Fatalf("BootstrapObjectiveAudit(empty workspace) expected error, got nil")
	}
	if _, err := os.Stat(lazyDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid BootstrapObjectiveAudit created lazyDir unexpectedly: %v", err)
	}

	// Bootstrap creates a strictly non-passing INV-1-safe container session.
	wsDir := t.TempDir()
	otherWSDir := t.TempDir()
	auditID := "aud_obj_1234567890ab"
	if err := lazyStore.BootstrapObjectiveAudit(auditID, wsDir, "Refactor auth session handling", t0); err != nil {
		t.Fatalf("BootstrapObjectiveAudit(create): %v", err)
	}

	sess, err := lazyStore.Load(auditID)
	if err != nil {
		t.Fatalf("Load bootstrapped session: %v", err)
	}
	if sess.AuditID != auditID ||
		sess.SchemaVersion != persistence.CurrentSessionSchemaVersion ||
		sess.AuditType != types.AuditCodeDelivery ||
		sess.WorkspacePath != wsDir ||
		sess.Status != types.JobCompleted ||
		sess.LatestVerdict != types.VerdictFail ||
		sess.PassBinding != nil ||
		sess.HumanApproval != nil ||
		sess.Request.WorkspacePath != wsDir ||
		sess.Request.Objective != "Refactor auth session handling" ||
		sess.Request.AuditType != types.AuditCodeDelivery ||
		!sess.CreatedAt.Equal(t0) ||
		!sess.UpdatedAt.Equal(t0) {
		t.Fatalf("unexpected bootstrapped objective audit session: %+v", sess)
	}

	// Idempotent re-call with same canonical workspace (including trailing slash) succeeds WITHOUT mutating session!
	t1 := t0.Add(30 * time.Minute)
	if err := lazyStore.BootstrapObjectiveAudit(auditID, wsDir+string(os.PathSeparator), "DIFFERENT SUMMARY SHOULD NOT OVERWRITE", t1); err != nil {
		t.Fatalf("BootstrapObjectiveAudit(idempotent): %v", err)
	}
	afterIdem, err := lazyStore.Load(auditID)
	if err != nil {
		t.Fatalf("Load after idempotent call: %v", err)
	}
	if afterIdem.Request.Objective != "Refactor auth session handling" || !afterIdem.UpdatedAt.Equal(t0) || !afterIdem.CreatedAt.Equal(t0) {
		t.Fatalf("idempotent BootstrapObjectiveAudit mutated existing session: %+v", afterIdem)
	}

	// Re-call with a DIFFERENT workspace fails closed and preserves existing session!
	if err := lazyStore.BootstrapObjectiveAudit(auditID, otherWSDir, "hijack", t1); err == nil {
		t.Fatalf("BootstrapObjectiveAudit(mismatched workspace) expected error, got nil")
	}
	afterMismatch, err := lazyStore.Load(auditID)
	if err != nil || afterMismatch.WorkspacePath != wsDir || afterMismatch.LatestVerdict != types.VerdictFail || afterMismatch.PassBinding != nil {
		t.Fatalf("mismatched BootstrapObjectiveAudit corrupted existing session: (%+v, %v)", afterMismatch, err)
	}

	// Concurrent BootstrapObjectiveAudit calls for the same auditID under -race all succeed cleanly.
	concAuditID := "aud_obj_concurrent99"
	var (
		wg       sync.WaitGroup
		firstErr atomic.Value
	)
	gate := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		idx := i
		go func(id int) {
			defer wg.Done()
			<-gate
			if err := lazyStore.BootstrapObjectiveAudit(concAuditID, wsDir, fmt.Sprintf("summary-%d", id), t0.Add(time.Duration(id)*time.Second)); err != nil {
				firstErr.Store(err)
			}
		}(idx)
	}
	close(gate)
	wg.Wait()
	if v := firstErr.Load(); v != nil {
		t.Fatalf("concurrent BootstrapObjectiveAudit failed: %v", v)
	}
	concSess, err := lazyStore.Load(concAuditID)
	if err != nil || concSess.LatestVerdict != types.VerdictFail || concSess.PassBinding != nil || concSess.HumanApproval != nil {
		t.Fatalf("unexpected concurrent bootstrapped session: (%+v, %v)", concSess, err)
	}
	if lazyStore.ActiveLockCount() != 0 {
		t.Fatalf("lazyStore.ActiveLockCount() = %d, want 0", lazyStore.ActiveLockCount())
	}
}
