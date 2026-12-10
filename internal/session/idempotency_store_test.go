package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/persistence"
	"crossverify/internal/types"
)

func TestIdempotencyStoreCommittedReplayAndConflict(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	is := NewIdempotencyStore(sessionsDir)
	t0 := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	is.now = func() time.Time { return t0 }

	if _, err := is.Load(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load absent expected os.ErrNotExist, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(sessionsDir, "idempotency")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load absent must not create idempotency dir, stat err=%v", err)
	}

	allocCalls := 0
	alloc := func() (string, string, error) {
		allocCalls++
		return fmt.Sprintf("aud_idem_%d", allocCalls), fmt.Sprintf("att_idem_%d", allocCalls), nil
	}
	neverExists := func(string) bool { return false }

	claim, err := is.ClaimOrReplayStart("scope_1", "fp_aaa", 30*time.Second, alloc, neverExists)
	if err != nil {
		t.Fatalf("first ClaimOrReplayStart: %v", err)
	}
	if claim.Action != StartActionCreate || claim.AuditID != "aud_idem_1" || claim.AttemptID != "att_idem_1" ||
		claim.Entry.Status != persistence.IdempotencyPending || allocCalls != 1 {
		t.Fatalf("unexpected initial claim: %+v (allocCalls=%d)", claim, allocCalls)
	}

	// Conflicting fingerprint while PENDING returns ErrIdempotencyConflict.
	if _, err := is.ClaimOrReplayStart("scope_1", "fp_bbb", 30*time.Second, alloc, neverExists); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("conflict while PENDING expected ErrIdempotencyConflict, got %v", err)
	}

	// CommitStart transitions PENDING -> COMMITTED and is idempotent.
	if err := is.CommitStart("scope_1", "fp_aaa", "aud_idem_1"); err != nil {
		t.Fatalf("CommitStart: %v", err)
	}
	if err := is.CommitStart("scope_1", "fp_aaa", "aud_idem_1"); err != nil {
		t.Fatalf("idempotent second CommitStart: %v", err)
	}

	// Replay returns Action="replay" with identical AuditID/AttemptID without invoking alloc.
	replay, err := is.ClaimOrReplayStart("scope_1", "fp_aaa", 30*time.Second, alloc, neverExists)
	if err != nil {
		t.Fatalf("replay ClaimOrReplayStart: %v", err)
	}
	if replay.Action != StartActionReplay || replay.AuditID != "aud_idem_1" || replay.AttemptID != "att_idem_1" ||
		replay.Entry.Status != persistence.IdempotencyCommitted || allocCalls != 1 {
		t.Fatalf("unexpected replay outcome: %+v (allocCalls=%d)", replay, allocCalls)
	}

	// Conflicting fingerprint while COMMITTED returns ErrIdempotencyConflict.
	if _, err := is.ClaimOrReplayStart("scope_1", "fp_other", 30*time.Second, alloc, neverExists); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("conflict while COMMITTED expected ErrIdempotencyConflict, got %v", err)
	}
	if got := is.ActiveLockCount(); got != 0 {
		t.Fatalf("ActiveLockCount = %d, want 0", got)
	}
}

func TestIdempotencyStorePendingRecoveryWhenSessionExists(t *testing.T) {
	t.Parallel()
	is := NewIdempotencyStore(t.TempDir())
	t0 := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	now := t0
	is.now = func() time.Time { return now }

	allocCalls := 0
	alloc := func() (string, string, error) {
		allocCalls++
		return "aud_crash_after_save", "att_crash_1", nil
	}

	// Step 1: initial process claims PENDING and writes session, then crashes before CommitStart.
	claim, err := is.ClaimOrReplayStart("scope_crash_after", "fp_1", 30*time.Second, alloc, func(string) bool { return false })
	if err != nil || claim.Action != StartActionCreate {
		t.Fatalf("initial claim failed: claim=%+v err=%v", claim, err)
	}

	// Step 2: retry arrives; sessionExists reports TRUE -> must heal to COMMITTED and replay.
	now = t0.Add(2 * time.Second)
	healed, err := is.ClaimOrReplayStart("scope_crash_after", "fp_1", 30*time.Second, alloc, func(id string) bool {
		return id == "aud_crash_after_save"
	})
	if err != nil {
		t.Fatalf("healing ClaimOrReplayStart: %v", err)
	}
	if healed.Action != StartActionReplay || healed.AuditID != "aud_crash_after_save" ||
		healed.AttemptID != "att_crash_1" || healed.Entry.Status != persistence.IdempotencyCommitted {
		t.Fatalf("unexpected healed outcome: %+v", healed)
	}
	if allocCalls != 1 {
		t.Fatalf("allocCalls = %d, want 1 (must not allocate new ID when healing)", allocCalls)
	}

	// Verify healed COMMITTED state is durable on disk.
	ledger, err := is.Load()
	if err != nil {
		t.Fatalf("Load ledger: %v", err)
	}
	if ledger.Entries["scope_crash_after"].Status != persistence.IdempotencyCommitted {
		t.Fatalf("persisted status = %q, want COMMITTED", ledger.Entries["scope_crash_after"].Status)
	}
}

func TestIdempotencyStorePendingRecoveryDeadPIDAndExpiredLease(t *testing.T) {
	t.Parallel()
	t.Run("dead_pid_reclaims_same_audit_and_attempt_id", func(t *testing.T) {
		is := NewIdempotencyStore(t.TempDir())
		t0 := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
		now := t0
		ownerPID := 50001
		alivePIDs := map[int]bool{50001: true, 50002: true}
		is.now = func() time.Time { return now }
		is.currentPID = func() int { return ownerPID }
		is.pidAlive = func(pid int) bool { return alivePIDs[pid] }

		allocCalls := 0
		alloc := func() (string, string, error) {
			allocCalls++
			return fmt.Sprintf("aud_dead_%d", allocCalls), fmt.Sprintf("att_dead_%d", allocCalls), nil
		}
		absent := func(string) bool { return false }

		first, err := is.ClaimOrReplayStart("scope_dead", "fp_dead", 60*time.Second, alloc, absent)
		if err != nil || first.Action != StartActionCreate {
			t.Fatalf("first claim failed: %+v err=%v", first, err)
		}

		// While PID 50001 is alive and lease unexpired, PID 50002 gets ErrIdempotencyInProgress.
		ownerPID = 50002
		now = t0.Add(5 * time.Second)
		if _, err := is.ClaimOrReplayStart("scope_dead", "fp_dead", 60*time.Second, alloc, absent); !errors.Is(err, ErrIdempotencyInProgress) {
			t.Fatalf("expected ErrIdempotencyInProgress while owner alive, got %v", err)
		}

		// PID 50001 dies -> PID 50002 reclaims PENDING reusing EXACT SAME AuditID & AttemptID.
		alivePIDs[50001] = false
		now = t0.Add(10 * time.Second)
		reclaimed, err := is.ClaimOrReplayStart("scope_dead", "fp_dead", 45*time.Second, alloc, absent)
		if err != nil {
			t.Fatalf("reclaim after dead PID failed: %v", err)
		}
		if reclaimed.Action != StartActionCreate || reclaimed.AuditID != first.AuditID || reclaimed.AttemptID != first.AttemptID {
			t.Fatalf("reclaimed must reuse exact AuditID/AttemptID: got %+v, want audit=%s attempt=%s",
				reclaimed, first.AuditID, first.AttemptID)
		}
		if reclaimed.Entry.OwnerPID != 50002 || !reclaimed.Entry.LeaseExpiresAt.Equal(now.Add(45*time.Second)) {
			t.Fatalf("reclaimed lease/owner mismatch: %+v", reclaimed.Entry)
		}
		if allocCalls != 1 {
			t.Fatalf("allocCalls = %d, want 1", allocCalls)
		}
	})

	t.Run("expired_lease_reclaims_same_audit_and_attempt_id", func(t *testing.T) {
		is := NewIdempotencyStore(t.TempDir())
		t0 := time.Date(2026, 12, 4, 11, 0, 0, 0, time.UTC)
		now := t0
		ownerPID := 60001
		is.now = func() time.Time { return now }
		is.currentPID = func() int { return ownerPID }
		is.pidAlive = func(int) bool { return true }

		allocCalls := 0
		alloc := func() (string, string, error) {
			allocCalls++
			return fmt.Sprintf("aud_exp_%d", allocCalls), fmt.Sprintf("att_exp_%d", allocCalls), nil
		}
		absent := func(string) bool { return false }

		first, err := is.ClaimOrReplayStart("scope_exp", "fp_exp", 30*time.Second, alloc, absent)
		if err != nil || first.Action != StartActionCreate {
			t.Fatalf("first claim failed: %+v err=%v", first, err)
		}

		// Exactly at LeaseExpiresAt (not strictly After): still in progress.
		ownerPID = 60002
		now = t0.Add(30 * time.Second)
		if _, err := is.ClaimOrReplayStart("scope_exp", "fp_exp", 30*time.Second, alloc, absent); !errors.Is(err, ErrIdempotencyInProgress) {
			t.Fatalf("at exact lease boundary expected ErrIdempotencyInProgress, got %v", err)
		}

		// Strictly after LeaseExpiresAt: reclaims reusing EXACT SAME AuditID & AttemptID.
		now = t0.Add(31 * time.Second)
		reclaimed, err := is.ClaimOrReplayStart("scope_exp", "fp_exp", 20*time.Second, alloc, absent)
		if err != nil {
			t.Fatalf("reclaim after expired lease failed: %v", err)
		}
		if reclaimed.Action != StartActionCreate || reclaimed.AuditID != first.AuditID || reclaimed.AttemptID != first.AttemptID {
			t.Fatalf("reclaimed must reuse exact AuditID/AttemptID: got %+v, want audit=%s attempt=%s",
				reclaimed, first.AuditID, first.AttemptID)
		}
		if reclaimed.Entry.OwnerPID != 60002 || !reclaimed.Entry.LeaseExpiresAt.Equal(now.Add(20*time.Second)) {
			t.Fatalf("reclaimed lease/owner mismatch: %+v", reclaimed.Entry)
		}
		if allocCalls != 1 {
			t.Fatalf("allocCalls = %d, want 1", allocCalls)
		}
	})
}

func TestIdempotencyStoreLiveSaveNewFailureReconcileBothSides(t *testing.T) {
	t.Parallel()
	is := NewIdempotencyStore(t.TempDir())
	t0 := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	is.now = func() time.Time { return t0 }

	// Side A: SaveNew fails BEFORE creating session (sessionExists == false).
	// ReconcileStartWriteError deletes PENDING immediately so the VERY NEXT retry on the same live PID succeeds.
	allocN := 0
	alloc := func() (string, string, error) {
		allocN++
		return fmt.Sprintf("aud_rec_%d", allocN), fmt.Sprintf("att_rec_%d", allocN), nil
	}

	c1, err := is.ClaimOrReplayStart("scope_fail_before", "fp_before", 60*time.Second, alloc, func(string) bool { return false })
	if err != nil || c1.Action != StartActionCreate {
		t.Fatalf("claim before-publish failed: %+v err=%v", c1, err)
	}
	committed, err := is.ReconcileStartWriteError("scope_fail_before", c1.AuditID, func(string) bool { return false })
	if err != nil || committed {
		t.Fatalf("ReconcileStartWriteError(absent) = (%v, %v), want (false, nil)", committed, err)
	}
	// Immediate retry on the SAME live PID must succeed (NOT return ErrIdempotencyInProgress).
	c1Retry, err := is.ClaimOrReplayStart("scope_fail_before", "fp_before", 60*time.Second, alloc, func(string) bool { return false })
	if err != nil || c1Retry.Action != StartActionCreate {
		t.Fatalf("retry after rollback wedged or failed: %+v err=%v", c1Retry, err)
	}

	// Side B: SaveNew fails AFTER session already landed on disk (sessionExists == true).
	// ReconcileStartWriteError promotes PENDING -> COMMITTED and returns committed=true.
	c2, err := is.ClaimOrReplayStart("scope_fail_after", "fp_after", 60*time.Second, alloc, func(string) bool { return false })
	if err != nil || c2.Action != StartActionCreate {
		t.Fatalf("claim after-publish failed: %+v err=%v", c2, err)
	}
	committed, err = is.ReconcileStartWriteError("scope_fail_after", c2.AuditID, func(id string) bool {
		return id == c2.AuditID
	})
	if err != nil || !committed {
		t.Fatalf("ReconcileStartWriteError(exists) = (%v, %v), want (true, nil)", committed, err)
	}
	c2Replay, err := is.ClaimOrReplayStart("scope_fail_after", "fp_after", 60*time.Second, alloc, func(string) bool { return false })
	if err != nil || c2Replay.Action != StartActionReplay || c2Replay.AuditID != c2.AuditID || c2Replay.AttemptID != c2.AttemptID {
		t.Fatalf("expected replay after heal-on-reconcile, got %+v err=%v", c2Replay, err)
	}
}

func TestIdempotencyStoreExecuteStartIntentAndWithStartIntentLock(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store, err := NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	is := NewIdempotencyStore(sessionsDir)

	newSession := func(auditID string) *persistence.Session {
		return &persistence.Session{
			AuditID:       auditID,
			SchemaVersion: persistence.CurrentSessionSchemaVersion,
			Status:        types.JobRunning,
			OwnerPID:      os.Getpid(),
			AuditType:     types.AuditCodeDelivery,
			Reviewers:     map[string]*persistence.ReviewerState{},
		}
	}

	// 1. Happy path: create then replay.
	createCalls := 0
	out1, err := is.ExecuteStartIntent(StartIntentParams{
		ScopeKey:      "exec_happy",
		Fingerprint:   "fp_happy",
		LeaseTTL:      30 * time.Second,
		Alloc:         func() (string, string, error) { return "aud_exec_1", "att_exec_1", nil },
		SessionExists: store.SessionExists,
		CreateSession: func(auditID, attemptID string) error {
			createCalls++
			return store.SaveNew(newSession(auditID))
		},
	})
	if err != nil {
		t.Fatalf("ExecuteStartIntent create: %v", err)
	}
	if out1.Action != StartActionCreate || out1.AuditID != "aud_exec_1" || out1.Entry.Status != persistence.IdempotencyCommitted || createCalls != 1 {
		t.Fatalf("unexpected ExecuteStartIntent create result: %+v createCalls=%d", out1, createCalls)
	}
	if !store.SessionExists("aud_exec_1") {
		t.Fatalf("expected session aud_exec_1 to exist on disk")
	}

	out2, err := is.ExecuteStartIntent(StartIntentParams{
		ScopeKey:      "exec_happy",
		Fingerprint:   "fp_happy",
		LeaseTTL:      30 * time.Second,
		Alloc:         func() (string, string, error) { return "aud_never", "att_never", nil },
		SessionExists: store.SessionExists,
		CreateSession: func(auditID, attemptID string) error {
			createCalls++
			return store.SaveNew(newSession(auditID))
		},
	})
	if err != nil {
		t.Fatalf("ExecuteStartIntent replay: %v", err)
	}
	if out2.Action != StartActionReplay || out2.AuditID != "aud_exec_1" || out2.AttemptID != "att_exec_1" || createCalls != 1 {
		t.Fatalf("unexpected ExecuteStartIntent replay result: %+v createCalls=%d", out2, createCalls)
	}

	// 2. Failure before SaveNew publishes -> PENDING deleted -> immediate retry succeeds.
	simDiskErr := errors.New("simulated ENOSPC before publish")
	if _, err := is.ExecuteStartIntent(StartIntentParams{
		ScopeKey:      "exec_fail_before",
		Fingerprint:   "fp_fb",
		LeaseTTL:      30 * time.Second,
		Alloc:         func() (string, string, error) { return "aud_fb_1", "att_fb_1", nil },
		SessionExists: store.SessionExists,
		CreateSession: func(string, string) error { return simDiskErr },
	}); !errors.Is(err, simDiskErr) {
		t.Fatalf("expected simulated error, got %v", err)
	}
	outRetry, err := is.ExecuteStartIntent(StartIntentParams{
		ScopeKey:      "exec_fail_before",
		Fingerprint:   "fp_fb",
		LeaseTTL:      30 * time.Second,
		Alloc:         func() (string, string, error) { return "aud_fb_2", "att_fb_2", nil },
		SessionExists: store.SessionExists,
		CreateSession: func(auditID, _ string) error { return store.SaveNew(newSession(auditID)) },
	})
	if err != nil || outRetry.Action != StartActionCreate || outRetry.AuditID != "aud_fb_2" {
		t.Fatalf("immediate retry after before-publish failure failed: %+v err=%v", outRetry, err)
	}

	// 3. Failure AFTER SaveNew publishes -> reconciled to COMMITTED and returned as Action="replay".
	outHealed, err := is.ExecuteStartIntent(StartIntentParams{
		ScopeKey:      "exec_fail_after",
		Fingerprint:   "fp_fa",
		LeaseTTL:      30 * time.Second,
		Alloc:         func() (string, string, error) { return "aud_fa_1", "att_fa_1", nil },
		SessionExists: store.SessionExists,
		CreateSession: func(auditID, _ string) error {
			if err := store.SaveNew(newSession(auditID)); err != nil {
				return err
			}
			return errors.New("simulated post-publish fsync error")
		},
	})
	if err != nil {
		t.Fatalf("ExecuteStartIntent post-publish error should heal cleanly, got %v", err)
	}
	if outHealed.Action != StartActionReplay || outHealed.AuditID != "aud_fa_1" || outHealed.Entry.Status != persistence.IdempotencyCommitted {
		t.Fatalf("unexpected post-publish healed result: %+v", outHealed)
	}

	// 4. WithStartIntentLock guards against using escaped tx after callback exits.
	var escapedTx *StartIntentTx
	if err := is.WithStartIntentLock(func(tx *StartIntentTx) error {
		escapedTx = tx
		return nil
	}); err != nil {
		t.Fatalf("WithStartIntentLock: %v", err)
	}
	if err := escapedTx.CommitStart("exec_happy", "fp_happy", "aud_exec_1"); err == nil {
		t.Fatalf("expected error calling CommitStart on inactive StartIntentTx")
	}
}

func TestIdempotencyStoreSchemaFailClosedAndEviction(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	is := NewIdempotencyStore(sessionsDir)
	idemDir := filepath.Join(sessionsDir, "idempotency")
	if err := os.MkdirAll(idemDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	// 1. Unsupported schema versions (< 1 or > 1) fail closed.
	for _, raw := range []string{
		`{"schema_version":2,"entries":{}}`,
		`{"schema_version":0,"entries":{}}`,
		`{"schema_version":-1,"entries":{}}`,
	} {
		if err := os.WriteFile(is.Path(), []byte(raw), 0o600); err != nil {
			t.Fatalf("write invalid ledger: %v", err)
		}
		if _, err := is.Load(); err == nil || !strings.Contains(err.Error(), "unsupported idempotency ledger schema_version") {
			t.Fatalf("Load(%s) expected schema error, got %v", raw, err)
		}
		if _, err := is.ClaimOrReplayStart("k", "fp", 30*time.Second,
			func() (string, string, error) { return "aud_x", "att_x", nil },
			func(string) bool { return false },
		); err == nil || !strings.Contains(err.Error(), "unsupported idempotency ledger schema_version") {
			t.Fatalf("ClaimOrReplayStart(%s) expected schema error, got %v", raw, err)
		}
	}

	// 2. Eviction: > 7 days TTL and > 4096 FIFO while preserving active PENDING entries!
	baseTime := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	is.now = func() time.Time { return baseTime }
	is.currentPID = func() int { return 90001 }
	is.pidAlive = func(pid int) bool { return pid == 90001 }

	entries := make(map[string]persistence.IdempotencyEntry, MaxIdempotencyEntries+10)
	// Oldest active PENDING (even older than 7 days in CreatedAt, with live PID and future lease) -> MUST BE PRESERVED!
	entries["active_pending_oldest"] = persistence.IdempotencyEntry{
		ScopeKey:           "active_pending_oldest",
		RequestFingerprint: "fp_act",
		Status:             persistence.IdempotencyPending,
		AuditID:            "aud_act_pend",
		AttemptID:          "att_act_pend",
		OwnerPID:           90001,
		LeaseExpiresAt:     baseTime.Add(10 * time.Minute),
		CreatedAt:          baseTime.Add(-10 * 24 * time.Hour),
		UpdatedAt:          baseTime.Add(-10 * 24 * time.Hour),
	}
	// Expired > 7 days COMMITTED -> evicted by TTL.
	entries["expired_committed"] = persistence.IdempotencyEntry{
		ScopeKey:           "expired_committed",
		RequestFingerprint: "fp_exp_c",
		Status:             persistence.IdempotencyCommitted,
		AuditID:            "aud_exp_c",
		CreatedAt:          baseTime.Add(-8 * 24 * time.Hour),
		UpdatedAt:          baseTime.Add(-8 * 24 * time.Hour),
	}
	// Expired > 7 days dead PENDING -> evicted by TTL.
	entries["expired_dead_pending"] = persistence.IdempotencyEntry{
		ScopeKey:           "expired_dead_pending",
		RequestFingerprint: "fp_exp_p",
		Status:             persistence.IdempotencyPending,
		AuditID:            "aud_exp_p",
		OwnerPID:           99999, // dead
		LeaseExpiresAt:     baseTime.Add(-8 * 24 * time.Hour),
		CreatedAt:          baseTime.Add(-8 * 24 * time.Hour),
		UpdatedAt:          baseTime.Add(-8 * 24 * time.Hour),
	}
	// Seed 4100 recent COMMITTED entries (c_0000 oldest .. c_4099 newest).
	for i := 0; i < 4100; i++ {
		k := fmt.Sprintf("c_%04d", i)
		ts := baseTime.Add(-time.Duration(4100-i) * time.Second)
		entries[k] = persistence.IdempotencyEntry{
			ScopeKey:           k,
			RequestFingerprint: "fp_" + k,
			Status:             persistence.IdempotencyCommitted,
			AuditID:            fmt.Sprintf("aud_%04d", i),
			CreatedAt:          ts,
			UpdatedAt:          ts,
		}
	}

	rawSeed, err := json.MarshalIndent(persistence.IdempotencyLedger{
		SchemaVersion: persistence.CurrentIdempotencySchemaVersion,
		Entries:       entries,
		UpdatedAt:     baseTime,
	}, "", "  ")
	if err != nil {
		t.Fatalf("marshal seed ledger: %v", err)
	}
	if err := os.WriteFile(is.Path(), rawSeed, 0o600); err != nil {
		t.Fatalf("write seed ledger: %v", err)
	}

	// Claim a brand-new key -> triggers TTL + FIFO cap eviction while preserving active_pending_oldest and new_key.
	out, err := is.ClaimOrReplayStart("new_key", "fp_new", 30*time.Second,
		func() (string, string, error) { return "aud_new_1", "att_new_1", nil },
		func(string) bool { return false },
	)
	if err != nil || out.Action != StartActionCreate {
		t.Fatalf("ClaimOrReplayStart after seed failed: %+v err=%v", out, err)
	}

	loaded, err := is.Load()
	if err != nil {
		t.Fatalf("Load after eviction: %v", err)
	}
	if len(loaded.Entries) != MaxIdempotencyEntries {
		t.Fatalf("len(Entries) = %d, want %d", len(loaded.Entries), MaxIdempotencyEntries)
	}
	if _, ok := loaded.Entries["active_pending_oldest"]; !ok {
		t.Fatalf("active PENDING entry must be preserved during TTL/FIFO eviction")
	}
	if _, ok := loaded.Entries["new_key"]; !ok {
		t.Fatalf("newly claimed entry must be preserved")
	}
	for _, gone := range []string{"expired_committed", "expired_dead_pending", "c_0000", "c_0005"} {
		if _, ok := loaded.Entries[gone]; ok {
			t.Fatalf("expected old/expired key %q evicted", gone)
		}
	}
	if _, ok := loaded.Entries["c_4099"]; !ok {
		t.Fatalf("expected newest committed key c_4099 retained")
	}
}

func TestIdempotencyStoreConcurrentRace(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store, err := NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	is := NewIdempotencyStore(sessionsDir)

	// Part A: 16 goroutines racing ExecuteStartIntent on the SAME scopeKey.
	const sameRacers = 16
	var allocCounter atomic.Int64
	var createCounter atomic.Int64
	startA := make(chan struct{})
	outcomesA := make(chan StartClaimOutcome, sameRacers)
	errsA := make(chan error, sameRacers)
	var wgA sync.WaitGroup
	for i := 0; i < sameRacers; i++ {
		wgA.Add(1)
		go func() {
			defer wgA.Done()
			<-startA
			out, err := is.ExecuteStartIntent(StartIntentParams{
				ScopeKey:    "race_same_scope",
				Fingerprint: "fp_race_same",
				LeaseTTL:    30 * time.Second,
				Alloc: func() (string, string, error) {
					n := allocCounter.Add(1)
					return fmt.Sprintf("aud_same_%d", n), fmt.Sprintf("att_same_%d", n), nil
				},
				SessionExists: store.SessionExists,
				CreateSession: func(auditID, _ string) error {
					createCounter.Add(1)
					return store.SaveNew(&persistence.Session{
						AuditID:       auditID,
						SchemaVersion: persistence.CurrentSessionSchemaVersion,
						Status:        types.JobRunning,
						OwnerPID:      os.Getpid(),
						AuditType:     types.AuditCodeDelivery,
						Reviewers:     map[string]*persistence.ReviewerState{},
					})
				},
			})
			if err != nil {
				errsA <- err
				return
			}
			outcomesA <- out
		}()
	}
	close(startA)
	wgA.Wait()
	close(outcomesA)
	close(errsA)
	for err := range errsA {
		t.Fatalf("concurrent ExecuteStartIntent error: %v", err)
	}

	var creates, replays int
	var sharedAuditID, sharedAttemptID string
	for out := range outcomesA {
		if sharedAuditID == "" {
			sharedAuditID = out.AuditID
			sharedAttemptID = out.AttemptID
		}
		if out.AuditID != sharedAuditID || out.AttemptID != sharedAttemptID {
			t.Fatalf("divergent IDs across same scopeKey: got (%s,%s), want (%s,%s)",
				out.AuditID, out.AttemptID, sharedAuditID, sharedAttemptID)
		}
		switch out.Action {
		case StartActionCreate:
			creates++
		case StartActionReplay:
			replays++
		default:
			t.Fatalf("unexpected action %q", out.Action)
		}
	}
	if creates != 1 || replays != sameRacers-1 || allocCounter.Load() != 1 || createCounter.Load() != 1 {
		t.Fatalf("same-scope race stats: creates=%d replays=%d alloc=%d createCalls=%d (want 1,%d,1,1)",
			creates, replays, allocCounter.Load(), createCounter.Load(), sameRacers-1)
	}

	// Part B: 16 goroutines racing distinct scopeKeys concurrently.
	const distinctWorkers = 16
	var wgB sync.WaitGroup
	errsB := make(chan error, distinctWorkers)
	for i := 0; i < distinctWorkers; i++ {
		wgB.Add(1)
		go func(id int) {
			defer wgB.Done()
			scope := fmt.Sprintf("race_distinct_%02d", id)
			fp := fmt.Sprintf("fp_distinct_%02d", id)
			auditID := fmt.Sprintf("aud_dist_%02d", id)
			attemptID := fmt.Sprintf("att_dist_%02d", id)
			out, err := is.ClaimOrReplayStart(scope, fp, 30*time.Second,
				func() (string, string, error) { return auditID, attemptID, nil },
				func(string) bool { return false },
			)
			if err != nil {
				errsB <- fmt.Errorf("claim %s: %w", scope, err)
				return
			}
			if out.Action != StartActionCreate || out.AuditID != auditID {
				errsB <- fmt.Errorf("unexpected claim for %s: %+v", scope, out)
				return
			}
			if err := is.CommitStart(scope, fp, auditID); err != nil {
				errsB <- fmt.Errorf("commit %s: %w", scope, err)
				return
			}
		}(i)
	}
	wgB.Wait()
	close(errsB)
	for err := range errsB {
		t.Fatalf("distinct concurrent error: %v", err)
	}

	// Part C: 12 goroutines racing split ClaimOrReplayStart on SAME scopeKey (winner commits after brief work).
	const splitRacers = 12
	var splitCreates atomic.Int64
	var splitInProgress atomic.Int64
	var splitReplays atomic.Int64
	startC := make(chan struct{})
	errsC := make(chan error, splitRacers)
	var wgC sync.WaitGroup
	for i := 0; i < splitRacers; i++ {
		wgC.Add(1)
		go func(id int) {
			defer wgC.Done()
			<-startC
			out, err := is.ClaimOrReplayStart("race_split_same", "fp_split", 30*time.Second,
				func() (string, string, error) { return fmt.Sprintf("aud_split_%d", id), "att_split", nil },
				func(string) bool { return false },
			)
			if errors.Is(err, ErrIdempotencyInProgress) {
				splitInProgress.Add(1)
				return
			}
			if err != nil {
				errsC <- err
				return
			}
			if out.Action == StartActionCreate {
				splitCreates.Add(1)
				if err := is.CommitStart("race_split_same", "fp_split", out.AuditID); err != nil {
					errsC <- err
				}
				return
			}
			if out.Action == StartActionReplay {
				splitReplays.Add(1)
			}
		}(i)
	}
	close(startC)
	wgC.Wait()
	close(errsC)
	for err := range errsC {
		t.Fatalf("split race error: %v", err)
	}
	if splitCreates.Load() != 1 || splitCreates.Load()+splitInProgress.Load()+splitReplays.Load() != splitRacers {
		t.Fatalf("split race: creates=%d inProgress=%d replays=%d (want creates=1, sum=%d)",
			splitCreates.Load(), splitInProgress.Load(), splitReplays.Load(), splitRacers)
	}

	loaded, err := is.Load()
	if err != nil {
		t.Fatalf("final Load: %v", err)
	}
	wantTotal := 1 + distinctWorkers + 1
	if len(loaded.Entries) != wantTotal {
		t.Fatalf("final ledger entries = %d, want %d", len(loaded.Entries), wantTotal)
	}
	if got := is.ActiveLockCount(); got != 0 {
		t.Fatalf("ActiveLockCount = %d, want 0", got)
	}
	if got := store.ActiveLockCount(); got != 0 {
		t.Fatalf("store.ActiveLockCount = %d, want 0", got)
	}
}

func TestIdempotencyStoreExecuteStartIntentPreClaimCheck(t *testing.T) {
	t.Parallel()
	// 1. Already-canceled caller aborts before acquiring ledger.lock and creates zero dirs/files.
	t.Run("pre_lock_cancel_creates_no_idempotency_dir", func(t *testing.T) {
		sessionsDir := t.TempDir()
		store, err := NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		is := NewIdempotencyStore(sessionsDir)

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		allocCalled := false
		createCalled := false
		_, err = is.ExecuteStartIntent(StartIntentParams{
			ScopeKey:      "pre_lock_cancel_scope",
			Fingerprint:   "fp_pre_lock",
			LeaseTTL:      30 * time.Second,
			PreClaimCheck: ctx.Err,
			Alloc: func() (string, string, error) {
				allocCalled = true
				return "aud_never", "att_never", nil
			},
			SessionExists: store.SessionExists,
			CreateSession: func(string, string) error {
				createCalled = true
				return nil
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if allocCalled || createCalled {
			t.Fatalf("expected alloc/create not called, got alloc=%v create=%v", allocCalled, createCalled)
		}
		entries, rerr := os.ReadDir(sessionsDir)
		if rerr != nil {
			t.Fatalf("ReadDir: %v", rerr)
		}
		if len(entries) != 0 {
			t.Fatalf("pre-lock canceled ExecuteStartIntent created entries in sessionsDir: %v", entries)
		}
	})

	// 2. Caller canceled while contending on idempotency/ledger.lock aborts inside the lock
	// before ClaimOrReplayStart, leaving ledger.json untouched/absent.
	t.Run("contended_lock_cancel_avoids_ledger_claim", func(t *testing.T) {
		sessionsDir := t.TempDir()
		store, err := NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		is := NewIdempotencyStore(sessionsDir)

		lockHeld := make(chan struct{})
		releaseLock := make(chan struct{})
		holderDone := make(chan error, 1)
		go func() {
			holderDone <- is.WithStartIntentLock(func(*StartIntentTx) error {
				close(lockHeld)
				<-releaseLock
				return nil
			})
		}()
		<-lockHeld

		ctx, cancel := context.WithCancel(context.Background())
		var checkCalls atomic.Int32
		enteredPreCheck := make(chan struct{})
		var allocCalled, createCalled atomic.Bool
		errCh := make(chan error, 1)
		go func() {
			_, e := is.ExecuteStartIntent(StartIntentParams{
				ScopeKey:    "contended_cancel_scope",
				Fingerprint: "fp_contended",
				LeaseTTL:    30 * time.Second,
				PreClaimCheck: func() error {
					err := ctx.Err()
					if checkCalls.Add(1) == 1 {
						close(enteredPreCheck)
					}
					return err
				},
				Alloc: func() (string, string, error) {
					allocCalled.Store(true)
					return "aud_never_2", "att_never_2", nil
				},
				SessionExists: store.SessionExists,
				CreateSession: func(string, string) error {
					createCalled.Store(true)
					return nil
				},
			})
			errCh <- e
		}()

		<-enteredPreCheck
		cancel()
		close(releaseLock)

		if herr := <-holderDone; herr != nil {
			t.Fatalf("holder WithStartIntentLock: %v", herr)
		}
		if e := <-errCh; !errors.Is(e, context.Canceled) {
			t.Fatalf("expected context.Canceled after lock contention, got %v", e)
		}
		if got := checkCalls.Load(); got != 2 {
			t.Fatalf("expected PreClaimCheck invoked twice (pre-lock and in-lock), got %d", got)
		}
		if allocCalled.Load() || createCalled.Load() {
			t.Fatalf("expected alloc/create not called after contended cancel, got alloc=%v create=%v",
				allocCalled.Load(), createCalled.Load())
		}
		if _, statErr := os.Stat(is.Path()); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("contended pre-claim cancel must not create ledger.json, stat err=%v", statErr)
		}
	})
}
