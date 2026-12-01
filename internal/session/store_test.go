package session

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"crossverify/internal/types"
)

func TestAtomicSaveLoadAndConcurrentSafety(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	base := &types.Session{
		AuditID:       "audit_001",
		Status:        types.JobCompleted,
		OwnerPID:      1234,
		HostFamily:    "google",
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: "d:/project/demo",
		LatestVerdict: types.VerdictPass,
		Reviewers:     map[string]*types.ReviewerState{},
		CreatedAt:     time.Now().UTC(),
		UpdatedAt:     time.Now().UTC(),
	}
	if err := store.Save(base); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// Reject path-traversal audit IDs.
	bad := *base
	bad.AuditID = "../escape"
	if err := store.Save(&bad); err == nil {
		t.Fatalf("expected error for invalid auditID")
	}

	var wg sync.WaitGroup
	errs := make(chan error, 40)
	for i := 0; i < 10; i++ {
		wg.Add(2)
		go func(n int) {
			defer wg.Done()
			cp := *base
			cp.TotalRounds = n
			if err := store.Save(&cp); err != nil {
				errs <- fmt.Errorf("save %d: %w", n, err)
			}
		}(i)
		go func() {
			defer wg.Done()
			loaded, err := store.Load("audit_001")
			if err != nil {
				errs <- fmt.Errorf("load: %w", err)
				return
			}
			if loaded.AuditID != "audit_001" {
				errs <- fmt.Errorf("unexpected auditID %q", loaded.AuditID)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent store error: %v", err)
	}
}

func TestStalePIDMarksInFlightSessionInterrupted(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	sess := &types.Session{
		AuditID:          "audit_stale",
		Status:           types.JobRunning,
		OwnerPID:         999999999,
		TotalRounds:      1,
		SubstantiveRound: 1,
		LatestVerdict:    types.VerdictFail,
		History: []types.RoundHistoryEntry{
			{RoundNumber: 1, SubstantiveRound: 1, Verdict: types.VerdictFail},
		},
		Reviewers: map[string]*types.ReviewerState{},
	}
	if err := store.Save(sess); err != nil {
		t.Fatalf("Save: %v", err)
	}

	loaded, err := store.Load("audit_stale")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Status != types.JobInterrupted {
		t.Fatalf("Status = %q, want %q", loaded.Status, types.JobInterrupted)
	}
	if len(loaded.History) != 1 || loaded.History[0].Verdict != types.VerdictFail {
		t.Fatalf("expected completed Round 1 history preserved, got %+v", loaded.History)
	}
}

func TestCancelMarkerLifecycle(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if store.IsCancelRequested("audit_c1") {
		t.Fatalf("expected false before WriteCancelMarker")
	}
	if err := store.WriteCancelMarker("audit_c1"); err != nil {
		t.Fatalf("WriteCancelMarker: %v", err)
	}
	if !store.IsCancelRequested("audit_c1") {
		t.Fatalf("expected true after WriteCancelMarker")
	}
	if err := store.ClearCancelMarker("audit_c1"); err != nil {
		t.Fatalf("ClearCancelMarker: %v", err)
	}
	if store.IsCancelRequested("audit_c1") {
		t.Fatalf("expected false after ClearCancelMarker")
	}
}

func TestComputeInlineRevHashAndDiff(t *testing.T) {
	v1 := "# Design\nLine A\nLine B\n"
	rev1 := ComputeInlineRev(1, "", v1)
	if rev1.SHA256 == "" || !rev1.Changed {
		t.Fatalf("round 1 rev unexpected: %+v", rev1)
	}

	revSame := ComputeInlineRev(2, v1, v1)
	if revSame.Changed || revSame.SHA256 != rev1.SHA256 {
		t.Fatalf("identical text should have Changed=false and same SHA256: %+v", revSame)
	}

	v2 := "# Design\nLine A\nLine B updated\nLine C\n"
	revDiff := ComputeInlineRev(2, v1, v2)
	if !revDiff.Changed || revDiff.SHA256 == rev1.SHA256 {
		t.Fatalf("modified text should have Changed=true and new SHA256: %+v", revDiff)
	}
	if !strings.Contains(revDiff.Diff, "-Line B") || !strings.Contains(revDiff.Diff, "+Line B updated") || !strings.Contains(revDiff.Diff, "+Line C") {
		t.Fatalf("expected line diff markers in Diff, got:\n%s", revDiff.Diff)
	}
}
