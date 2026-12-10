package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"crossverify/internal/types"
)

func testAutoReviewWSHash(seed string) string {
	return types.SHA256Hex([]byte("auto_review:" + seed))
}

func makeSampleAutoReviewReport(wsHash, snapID string, gen uint64, createdAt time.Time) *types.AutoReviewReport {
	return &types.AutoReviewReport{
		ReviewID:         "arev_sample_01",
		WorkspaceHash:    wsHash,
		WorkspacePath:    "/repo/demo",
		SnapshotID:       snapID,
		Generation:       gen,
		Status:           "completed",
		ReasoningStatus:  types.ReasoningStatusMultiModel,
		ReasoningWhy:     "two non-host reviewer families executed",
		ModelsUsed:       []string{"gpt-5", "claude-sonnet"},
		ProviderFamilies: []string{"openai", "anthropic"},
		ChangedFiles:     []string{"internal/a.go", "internal/b.go"},
		StagedFiles:      []string{"internal/a.go"},
		UnstagedFiles:    []string{"internal/b.go"},
		StaticFacts:      []string{"2 files modified"},
		ConfirmedIssues: []types.AutoReviewFinding{
			{
				ID:             "arf_1",
				Severity:       "HIGH",
				Category:       "correctness",
				Title:          "unchecked error return",
				Description:    "Close error ignored on write path",
				FilePath:       "internal/a.go",
				Line:           42,
				Grounded:       true,
				ModelAlias:     "gpt-5",
				ProviderFamily: "openai",
				SuggestedFix:   "check err returned by f.Close()",
			},
		},
		SuggestedImprovements: []types.AutoReviewFinding{
			{
				ID:             "arf_2",
				Severity:       "LOW",
				Category:       "maintainability",
				Title:          "extract helper",
				FilePath:       "internal/b.go",
				Line:           10,
				Grounded:       true,
				ModelAlias:     "claude-sonnet",
				ProviderFamily: "anthropic",
			},
		},
		Disagreements: []types.AutoReviewDisagreement{
			{
				Topic: "retry backoff",
				Positions: map[string]string{
					"openai":    "exponential backoff",
					"anthropic": "linear jitter",
				},
				PrimaryResolution: "keep bounded linear backoff",
			},
		},
		PrimarySynthesis: "Fix unchecked error in internal/a.go:42 before commit.",
		CostUSD:          0.042,
		DurationMs:       1850,
		CreatedAt:        createdAt,
	}
}

func TestAutoReviewStoreNilZeroLazyAndArtifactFree(t *testing.T) {
	t.Parallel()
	if got := (*AutoReviewStore)(nil).ActiveLockCount(); got != 0 {
		t.Fatalf("(*AutoReviewStore)(nil).ActiveLockCount() = %d, want 0", got)
	}
	if got := (&AutoReviewStore{}).ActiveLockCount(); got != 0 {
		t.Fatalf("(&AutoReviewStore{}).ActiveLockCount() = %d, want 0", got)
	}
	// Nil receiver setters and pure query helpers must be safe.
	(*AutoReviewStore)(nil).SetClock(nil)
	(*AutoReviewStore)(nil).SetNowFunc(nil)
	(*AutoReviewStore)(nil).SetPIDAlive(nil)
	(*AutoReviewStore)(nil).SetCurrentPID(nil)
	if (*AutoReviewStore)(nil).HasDeliveredSnapshot(nil, "snap_1") {
		t.Fatalf("HasDeliveredSnapshot(nil) = true, want false")
	}

	wsHash := testAutoReviewWSHash("nil-check")
	t0 := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)

	for name, err := range map[string]error{
		"nil StatePath":  func() error { _, e := (*AutoReviewStore)(nil).StatePath(wsHash); return e }(),
		"zero StatePath": func() error { _, e := (&AutoReviewStore{}).StatePath(wsHash); return e }(),
		"nil SlotsPath":  func() error { _, e := (*AutoReviewStore)(nil).SlotsPath(); return e }(),
		"nil RecordLocalChange": func() error {
			_, e := (*AutoReviewStore)(nil).RecordLocalChange(wsHash, "/ws", "s1", nil, 1, t0)
			return e
		}(),
		"nil RecordLocalChangeWithHost": func() error {
			_, e := (*AutoReviewStore)(nil).RecordLocalChangeWithHost(wsHash, "/ws", "s1", nil, 1, "antigravity", "google", t0)
			return e
		}(),
		"nil ClaimPendingReview": func() error {
			_, _, _, _, e := (*AutoReviewStore)(nil).ClaimPendingReview(wsHash, "/ws", "s1", 10, time.Minute, t0)
			return e
		}(),
		"nil RenewClaimForInlineFollowUp": func() error {
			_, _, e := (*AutoReviewStore)(nil).RenewClaimForInlineFollowUp(wsHash, "arw_x", "s2", time.Minute, t0)
			return e
		}(),
		"nil VerifyClaimOwnership": func() error { _, e := (*AutoReviewStore)(nil).VerifyClaimOwnership(wsHash, "arw_x", t0); return e }(),
		"nil CompleteClaim": func() error {
			_, _, e := (*AutoReviewStore)(nil).CompleteClaim(wsHash, "arw_x", &types.AutoReviewReport{}, t0)
			return e
		}(),
		"nil ReleaseClaim": (*AutoReviewStore)(nil).ReleaseClaim(wsHash, "arw_x", false, t0),
		"nil AcquireGlobalSlot": func() error {
			_, _, e := (*AutoReviewStore)(nil).AcquireGlobalSlot(wsHash, "/ws", "arw_x", 10, time.Minute, 2, t0)
			return e
		}(),
		"nil ReleaseGlobalSlot":        (*AutoReviewStore)(nil).ReleaseGlobalSlot(wsHash, "arw_x"),
		"nil FindNextPendingWorkspace": func() error { _, e := (*AutoReviewStore)(nil).FindNextPendingWorkspace(t0); return e }(),
		"nil MarkAdvisoryDelivered":    (*AutoReviewStore)(nil).MarkAdvisoryDelivered(wsHash, "s1", t0),
		"nil LoadStateArtifactFree":    func() error { _, e := (*AutoReviewStore)(nil).LoadStateArtifactFree(wsHash); return e }(),
		"nil LoadSlotsArtifactFree":    func() error { _, e := (*AutoReviewStore)(nil).LoadSlotsArtifactFree(); return e }(),
	} {
		if err == nil || !strings.Contains(err.Error(), "not initialized") {
			t.Fatalf("%s error = %v, want initialized error", name, err)
		}
	}

	root := t.TempDir()
	sessionsDir := filepath.Join(root, "nonexistent_sessions")
	store := NewAutoReviewStore(sessionsDir)

	// Invalid workspace hashes (including reserved _slots) must fail without touching disk.
	for _, bad := range []string{"", "../evil", "..\\evil", "a/b", "a.b", "ws id", "_slots", "_internal"} {
		if _, err := store.StatePath(bad); err == nil {
			t.Fatalf("StatePath(%q) expected error, got nil", bad)
		}
		if _, err := store.LoadStateArtifactFree(bad); err == nil {
			t.Fatalf("LoadStateArtifactFree(%q) expected error, got nil", bad)
		}
	}

	// Read-only and missing-target operations must create ZERO directories or files.
	if st, err := store.LoadStateArtifactFree(wsHash); !errors.Is(err, os.ErrNotExist) || st != nil {
		t.Fatalf("LoadStateArtifactFree(missing) = (%v, %v), want (nil, os.ErrNotExist)", st, err)
	}
	if sl, err := store.LoadSlotsArtifactFree(); !errors.Is(err, os.ErrNotExist) || sl != nil {
		t.Fatalf("LoadSlotsArtifactFree(missing) = (%v, %v), want (nil, os.ErrNotExist)", sl, err)
	}
	if owned, err := store.VerifyClaimOwnership(wsHash, "arw_0123456789abcdef", t0); err != nil || owned {
		t.Fatalf("VerifyClaimOwnership(missing) = (%v, %v), want (false, nil)", owned, err)
	}
	if next, err := store.FindNextPendingWorkspace(t0); err != nil || next != nil {
		t.Fatalf("FindNextPendingWorkspace(missing) = (%v, %v), want (nil, nil)", next, err)
	}
	if err := store.ReleaseClaim(wsHash, "arw_0123456789abcdef", true, t0); err != nil {
		t.Fatalf("ReleaseClaim(missing) error = %v, want nil", err)
	}
	if err := store.ReleaseGlobalSlot(wsHash, "arw_0123456789abcdef"); err != nil {
		t.Fatalf("ReleaseGlobalSlot(missing) error = %v, want nil", err)
	}
	if gen, ok, err := store.RenewClaimForInlineFollowUp(wsHash, "arw_0123456789abcdef", "s1", time.Minute, t0); err != nil || ok || gen != 0 {
		t.Fatalf("RenewClaimForInlineFollowUp(missing) = (%d, %v, %v), want (0, false, nil)", gen, ok, err)
	}
	if _, _, err := store.CompleteClaim(wsHash, "arw_0123456789abcdef", &types.AutoReviewReport{}, t0); !errors.Is(err, ErrAutoReviewOwnershipLost) {
		t.Fatalf("CompleteClaim(missing) error = %v, want ErrAutoReviewOwnershipLost", err)
	}
	if _, err := os.Stat(sessionsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("artifact-free operations created sessionsDir unexpectedly: %v", err)
	}
}

func TestAutoReviewStoreSingleFlightClaimTakeoverAndOwnership(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store := NewAutoReviewStore(sessionsDir)

	alivePIDs := map[int]bool{1001: true, 1002: true, 1003: true}
	store.SetPIDAlive(func(pid int) bool { return alivePIDs[pid] })

	wsHash := testAutoReviewWSHash("single-flight")
	t0 := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)

	// Record initial change -> PendingGeneration = 1.
	st, err := store.RecordLocalChange(wsHash, "/repo/a", "revsnap_v1:aaa", []string{"a.go"}, 25, t0)
	if err != nil {
		t.Fatalf("RecordLocalChange: %v", err)
	}
	if st.SchemaVersion != AutoReviewStateSchemaVersion || st.PendingGeneration != 1 || st.ActiveClaim != nil {
		t.Fatalf("unexpected initial state: %+v", st)
	}

	// Worker 1 claims pending review.
	tok1, gen1, claimed1, st1, err := store.ClaimPendingReview(wsHash, "/repo/a", "revsnap_v1:aaa", 1001, 2*time.Minute, t0.Add(time.Second))
	if err != nil || !claimed1 || gen1 != 1 {
		t.Fatalf("ClaimPendingReview worker1 = (%q, %d, %v, %v)", tok1, gen1, claimed1, err)
	}
	if !strings.HasPrefix(tok1, "arw_") || len(tok1) != 20 {
		t.Fatalf("ownerToken = %q, want arw_<16hex>", tok1)
	}
	if st1.ActiveClaim == nil || st1.ActiveClaim.OwnerToken != tok1 || st1.LastAttemptedGeneration != 1 {
		t.Fatalf("unexpected claimed state: %+v", st1)
	}

	// Verify ownership succeeds while unexpired.
	if ok, err := store.VerifyClaimOwnership(wsHash, tok1, t0.Add(time.Minute)); err != nil || !ok {
		t.Fatalf("VerifyClaimOwnership(tok1, active) = (%v, %v), want (true, nil)", ok, err)
	}

	// Concurrent worker 2 cannot claim while worker 1 is live and unexpired.
	tok2, gen2, claimed2, _, err := store.ClaimPendingReview(wsHash, "/repo/a", "revsnap_v1:aaa", 1002, 2*time.Minute, t0.Add(time.Minute))
	if err != nil || claimed2 || tok2 != "" || gen2 != 0 {
		t.Fatalf("ClaimPendingReview worker2 while busy = (%q, %d, %v, %v), want empty/false/nil", tok2, gen2, claimed2, err)
	}

	// Recording another local change preserves ActiveClaim untouched!
	stEdit, err := store.RecordLocalChange(wsHash, "/repo/a", "revsnap_v1:bbb", []string{"a.go", "b.go"}, 40, t0.Add(70*time.Second))
	if err != nil {
		t.Fatalf("RecordLocalChange during active claim: %v", err)
	}
	if stEdit.PendingGeneration != 2 || stEdit.ActiveClaim == nil || stEdit.ActiveClaim.OwnerToken != tok1 || stEdit.ActiveClaim.Generation != 1 {
		t.Fatalf("RecordLocalChange disturbed ActiveClaim: %+v", stEdit)
	}

	// VerifyClaimOwnership returns false at exact expiry and after expiry.
	expiry := st1.ActiveClaim.ExpiresAt
	if ok, err := store.VerifyClaimOwnership(wsHash, tok1, expiry); err != nil || ok {
		t.Fatalf("VerifyClaimOwnership at exact expiry = (%v, %v), want (false, nil)", ok, err)
	}
	if ok, err := store.VerifyClaimOwnership(wsHash, tok1, expiry.Add(time.Second)); err != nil || ok {
		t.Fatalf("VerifyClaimOwnership after expiry = (%v, %v), want (false, nil)", ok, err)
	}

	// Worker 2 takes over once worker 1's claim expires (even though PID 1001 is still alive).
	tok2, gen2, claimed2, st2, err := store.ClaimPendingReview(wsHash, "/repo/a", "revsnap_v1:bbb", 1002, 2*time.Minute, expiry)
	if err != nil || !claimed2 || gen2 != 2 || tok2 == tok1 {
		t.Fatalf("ClaimPendingReview expiry takeover = (%q, %d, %v, %v)", tok2, gen2, claimed2, err)
	}
	if st2.LastAttemptedGeneration != 2 || st2.ActiveClaim.PID != 1002 {
		t.Fatalf("unexpected takeover state: %+v", st2)
	}

	// Superseded worker 1 fails VerifyClaimOwnership and CompleteClaim with ErrAutoReviewOwnershipLost!
	if ok, err := store.VerifyClaimOwnership(wsHash, tok1, expiry.Add(time.Second)); err != nil || ok {
		t.Fatalf("VerifyClaimOwnership(superseded tok1) = (%v, %v), want (false, nil)", ok, err)
	}
	staleReport := makeSampleAutoReviewReport(wsHash, "revsnap_v1:aaa", 1, expiry)
	if _, _, err := store.CompleteClaim(wsHash, tok1, staleReport, expiry.Add(time.Second)); !errors.Is(err, ErrAutoReviewOwnershipLost) {
		t.Fatalf("CompleteClaim(superseded tok1) error = %v, want ErrAutoReviewOwnershipLost", err)
	}
	// Wrong owner ReleaseClaim must NOT clear worker 2's active claim.
	if err := store.ReleaseClaim(wsHash, tok1, true, expiry.Add(2*time.Second)); err != nil {
		t.Fatalf("ReleaseClaim(superseded tok1): %v", err)
	}
	if ok, err := store.VerifyClaimOwnership(wsHash, tok2, expiry.Add(3*time.Second)); err != nil || !ok {
		t.Fatalf("worker 2 claim disturbed by worker 1 ReleaseClaim: (%v, %v)", ok, err)
	}

	// Dead-PID takeover: worker 2 dies before TTL expires; worker 3 reclaims immediately!
	alivePIDs[1002] = false
	tok3, gen3, claimed3, st3, err := store.ClaimPendingReview(wsHash, "/repo/a", "revsnap_v1:bbb", 1003, 2*time.Minute, expiry.Add(10*time.Second))
	if err != nil || !claimed3 || gen3 != 2 || tok3 == tok2 {
		t.Fatalf("ClaimPendingReview dead-PID takeover = (%q, %d, %v, %v)", tok3, gen3, claimed3, err)
	}
	if st3.ActiveClaim.PID != 1003 || st3.ActiveClaim.OwnerToken != tok3 {
		t.Fatalf("unexpected dead-PID takeover claim: %+v", st3.ActiveClaim)
	}
	// Worker 2 cannot complete after dead-PID takeover.
	if _, _, err := store.CompleteClaim(wsHash, tok2, staleReport, expiry.Add(11*time.Second)); !errors.Is(err, ErrAutoReviewOwnershipLost) {
		t.Fatalf("CompleteClaim(dead tok2) error = %v, want ErrAutoReviewOwnershipLost", err)
	}

	// Direct claim on a brand-new workspace with no prior RecordLocalChange ensures PendingGeneration >= 1.
	wsFresh := testAutoReviewWSHash("direct-claim")
	tokFresh, genFresh, claimedFresh, stFresh, err := store.ClaimPendingReview(wsFresh, "/repo/fresh", "revsnap_v1:fresh", 1003, time.Minute, t0)
	if err != nil || !claimedFresh || genFresh != 1 || tokFresh == "" {
		t.Fatalf("direct ClaimPendingReview = (%q, %d, %v, %v)", tokFresh, genFresh, claimedFresh, err)
	}
	if stFresh.PendingGeneration != 1 || stFresh.LastAttemptedGeneration != 1 || stFresh.PendingSnapshotID != "revsnap_v1:fresh" {
		t.Fatalf("unexpected fresh direct-claim state: %+v", stFresh)
	}
}

func TestAutoReviewStoreInlineFollowUpDetectionAndRenewal(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store := NewAutoReviewStore(sessionsDir)
	store.SetPIDAlive(func(pid int) bool { return pid == 2001 })

	wsHash := testAutoReviewWSHash("inline-followup")
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)

	if _, err := store.RecordLocalChange(wsHash, "/repo/inline", "revsnap_v1:g1", []string{"a.go"}, 15, t0); err != nil {
		t.Fatalf("RecordLocalChange g1: %v", err)
	}
	tok, gen, claimed, _, err := store.ClaimPendingReview(wsHash, "/repo/inline", "revsnap_v1:g1", 2001, time.Minute, t0.Add(time.Second))
	if err != nil || !claimed || gen != 1 {
		t.Fatalf("ClaimPendingReview g1: (%q, %d, %v, %v)", tok, gen, claimed, err)
	}

	// Edit arrives while gen 1 review is in flight -> PendingGeneration = 2.
	if _, err := store.RecordLocalChange(wsHash, "/repo/inline", "revsnap_v1:g2", []string{"a.go", "c.go"}, 30, t0.Add(10*time.Second)); err != nil {
		t.Fatalf("RecordLocalChange g2: %v", err)
	}

	// CompleteClaim for gen 1 detects pending gen 2 and preserves claim for inline follow-up.
	rep1 := makeSampleAutoReviewReport(wsHash, "revsnap_v1:g1", 1, t0.Add(20*time.Second))
	needsFollowUp, nextGen, err := store.CompleteClaim(wsHash, tok, rep1, t0.Add(20*time.Second))
	if err != nil {
		t.Fatalf("CompleteClaim g1: %v", err)
	}
	if !needsFollowUp || nextGen != 2 {
		t.Fatalf("CompleteClaim g1 follow-up = (%v, %d), want (true, 2)", needsFollowUp, nextGen)
	}

	// Renew claim for inline follow-up (gen 2).
	if wrongGen, wrongOK, err := store.RenewClaimForInlineFollowUp(wsHash, "arw_wrongtoken000000", "revsnap_v1:g2", time.Minute, t0.Add(21*time.Second)); err != nil || wrongOK || wrongGen != 0 {
		t.Fatalf("RenewClaimForInlineFollowUp(wrong token) = (%d, %v, %v), want (0, false, nil)", wrongGen, wrongOK, err)
	}
	renewedGen, ok, err := store.RenewClaimForInlineFollowUp(wsHash, tok, "revsnap_v1:g2", 2*time.Minute, t0.Add(21*time.Second))
	if err != nil || !ok || renewedGen != 2 {
		t.Fatalf("RenewClaimForInlineFollowUp = (%d, %v, %v), want (2, true, nil)", renewedGen, ok, err)
	}
	// Repeating renew when PendingGeneration == ActiveClaim.Generation returns ok=false.
	if gAgain, okAgain, err := store.RenewClaimForInlineFollowUp(wsHash, tok, "revsnap_v1:g2", 2*time.Minute, t0.Add(22*time.Second)); err != nil || okAgain || gAgain != 0 {
		t.Fatalf("second RenewClaimForInlineFollowUp = (%d, %v, %v), want (0, false, nil)", gAgain, okAgain, err)
	}

	// Complete gen 2 -> no further inline follow-up needed.
	rep2 := makeSampleAutoReviewReport(wsHash, "revsnap_v1:g2", 2, t0.Add(40*time.Second))
	needsFollowUp2, nextGen2, err := store.CompleteClaim(wsHash, tok, rep2, t0.Add(40*time.Second))
	if err != nil {
		t.Fatalf("CompleteClaim g2: %v", err)
	}
	if needsFollowUp2 || nextGen2 != 0 {
		t.Fatalf("CompleteClaim g2 follow-up = (%v, %d), want (false, 0)", needsFollowUp2, nextGen2)
	}

	// Release claim cleanly.
	if err := store.ReleaseClaim(wsHash, tok, false, t0.Add(41*time.Second)); err != nil {
		t.Fatalf("ReleaseClaim: %v", err)
	}
	loaded, err := store.LoadStateArtifactFree(wsHash)
	if err != nil {
		t.Fatalf("LoadStateArtifactFree: %v", err)
	}
	if loaded.ActiveClaim != nil || loaded.CompletedGeneration != 2 || loaded.LastAttemptedGeneration != 2 || loaded.LatestReview == nil || !loaded.LatestReview.DigestVerified {
		t.Fatalf("unexpected final state: %+v", loaded)
	}
}

func TestAutoReviewStoreGlobalSlotsReapingAndIdempotency(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store := NewAutoReviewStore(sessionsDir)

	alivePIDs := map[int]bool{3001: true, 3002: true, 3003: true, 3004: true}
	store.SetPIDAlive(func(pid int) bool { return alivePIDs[pid] })

	ws1 := testAutoReviewWSHash("slot-ws1")
	ws2 := testAutoReviewWSHash("slot-ws2")
	ws3 := testAutoReviewWSHash("slot-ws3")
	ws4 := testAutoReviewWSHash("slot-ws4")
	t0 := time.Date(2026, 12, 9, 11, 0, 0, 0, time.UTC)

	// Acquire 2 slots (maxSlots = 2).
	acq, reaped, err := store.AcquireGlobalSlot(ws1, "/w1", "arw_1111111111111111", 3001, time.Minute, 2, t0)
	if err != nil || !acq || reaped != 0 {
		t.Fatalf("AcquireGlobalSlot ws1 = (%v, %d, %v), want (true, 0, nil)", acq, reaped, err)
	}
	acq, reaped, err = store.AcquireGlobalSlot(ws2, "/w2", "arw_2222222222222222", 3002, 30*time.Second, 2, t0)
	if err != nil || !acq || reaped != 0 {
		t.Fatalf("AcquireGlobalSlot ws2 = (%v, %d, %v), want (true, 0, nil)", acq, reaped, err)
	}

	// Idempotent re-acquire by same owner succeeds even when at capacity!
	acq, reaped, err = store.AcquireGlobalSlot(ws1, "/w1", "arw_1111111111111111", 3001, 2*time.Minute, 2, t0.Add(5*time.Second))
	if err != nil || !acq || reaped != 0 {
		t.Fatalf("idempotent AcquireGlobalSlot ws1 = (%v, %d, %v), want (true, 0, nil)", acq, reaped, err)
	}

	// 3rd distinct worker is rejected while 2 live unexpired slots are held.
	acq, reaped, err = store.AcquireGlobalSlot(ws3, "/w3", "arw_3333333333333333", 3003, time.Minute, 2, t0.Add(10*time.Second))
	if err != nil || acq || reaped != 0 {
		t.Fatalf("AcquireGlobalSlot ws3 while full = (%v, %d, %v), want (false, 0, nil)", acq, reaped, err)
	}

	// Dead PID on slot 1 -> reaped immediately and admits ws3!
	alivePIDs[3001] = false
	acq, reaped, err = store.AcquireGlobalSlot(ws3, "/w3", "arw_3333333333333333", 3003, time.Minute, 2, t0.Add(15*time.Second))
	if err != nil || !acq || reaped != 1 {
		t.Fatalf("AcquireGlobalSlot ws3 after dead PID = (%v, %d, %v), want (true, 1, nil)", acq, reaped, err)
	}

	// Slot 2 expires at t0+30s -> reaped and admits ws4!
	acq, reaped, err = store.AcquireGlobalSlot(ws4, "/w4", "arw_4444444444444444", 3004, time.Minute, 2, t0.Add(30*time.Second))
	if err != nil || !acq || reaped != 1 {
		t.Fatalf("AcquireGlobalSlot ws4 after TTL expiry = (%v, %d, %v), want (true, 1, nil)", acq, reaped, err)
	}

	// Release with mismatched token does not remove ws3's slot.
	if err := store.ReleaseGlobalSlot(ws3, "arw_wrong00000000000"); err != nil {
		t.Fatalf("ReleaseGlobalSlot wrong token: %v", err)
	}
	slots, err := store.LoadSlotsArtifactFree()
	if err != nil || len(slots.Slots) != 2 {
		t.Fatalf("LoadSlotsArtifactFree after wrong release = (%v, %v), want 2 slots", slots, err)
	}

	// Release both slots cleanly.
	if err := store.ReleaseGlobalSlot(ws3, "arw_3333333333333333"); err != nil {
		t.Fatalf("ReleaseGlobalSlot ws3: %v", err)
	}
	if err := store.ReleaseGlobalSlot(ws4, "arw_4444444444444444"); err != nil {
		t.Fatalf("ReleaseGlobalSlot ws4: %v", err)
	}
	slots, err = store.LoadSlotsArtifactFree()
	if err != nil || len(slots.Slots) != 0 {
		t.Fatalf("LoadSlotsArtifactFree after releasing all = (%v, %v), want 0 slots", slots, err)
	}
}

func TestAutoReviewStoreMultiWorkspaceQueueDrainAndLoopPrevention(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store := NewAutoReviewStore(sessionsDir)
	store.SetPIDAlive(func(pid int) bool { return pid == 4001 || pid == 4002 })

	wsA := testAutoReviewWSHash("queue-wsA") // active live claim -> must be skipped
	wsB := testAutoReviewWSHash("queue-wsB") // oldest LastEditAt, queued busy after full slot -> 1st drained
	wsC := testAutoReviewWSHash("queue-wsC") // 2nd oldest, new pending gen after completed gen 1 -> 2nd drained
	wsD := testAutoReviewWSHash("queue-wsD") // attempted gen 1 and failed (no QueuedBusy) -> must NOT infinite loop!

	t0 := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

	// wsB: oldest edit (t0+1s), claimed then released with markQueuedBusy=true (slot was full).
	if _, err := store.RecordLocalChange(wsB, "/repo/B", "snap_b1", []string{"b.go"}, 20, t0.Add(1*time.Second)); err != nil {
		t.Fatalf("RecordLocalChange wsB: %v", err)
	}
	tokB, _, claimedB, _, err := store.ClaimPendingReview(wsB, "/repo/B", "snap_b1", 4001, time.Minute, t0.Add(2*time.Second))
	if err != nil || !claimedB {
		t.Fatalf("ClaimPendingReview wsB: (%v, %v)", claimedB, err)
	}
	if err := store.ReleaseClaim(wsB, tokB, true, t0.Add(3*time.Second)); err != nil {
		t.Fatalf("ReleaseClaim(markQueuedBusy) wsB: %v", err)
	}
	stB, err := store.LoadStateArtifactFree(wsB)
	if err != nil {
		t.Fatalf("LoadStateArtifactFree wsB: %v", err)
	}
	if !stB.QueuedBusy || stB.LastAttemptedGeneration != 0 {
		t.Fatalf("wsB after markQueuedBusy release: QueuedBusy=%v LastAttempted=%d, want (true, 0)", stB.QueuedBusy, stB.LastAttemptedGeneration)
	}

	// wsC: gen 1 completed, then gen 2 arrived at t0+5s (2nd oldest).
	if _, err := store.RecordLocalChange(wsC, "/repo/C", "snap_c1", []string{"c.go"}, 15, t0.Add(2*time.Second)); err != nil {
		t.Fatalf("RecordLocalChange wsC g1: %v", err)
	}
	tokC, _, _, _, err := store.ClaimPendingReview(wsC, "/repo/C", "snap_c1", 4001, time.Minute, t0.Add(3*time.Second))
	if err != nil {
		t.Fatalf("ClaimPendingReview wsC g1: %v", err)
	}
	if _, _, err := store.CompleteClaim(wsC, tokC, makeSampleAutoReviewReport(wsC, "snap_c1", 1, t0.Add(4*time.Second)), t0.Add(4*time.Second)); err != nil {
		t.Fatalf("CompleteClaim wsC g1: %v", err)
	}
	if err := store.ReleaseClaim(wsC, tokC, false, t0.Add(4*time.Second)); err != nil {
		t.Fatalf("ReleaseClaim wsC g1: %v", err)
	}
	if _, err := store.RecordLocalChange(wsC, "/repo/C", "snap_c2", []string{"c.go"}, 22, t0.Add(5*time.Second)); err != nil {
		t.Fatalf("RecordLocalChange wsC g2: %v", err)
	}

	// wsA: live active claim (even with newer PendingGeneration) -> must NOT be selected while live claim active.
	if _, err := store.RecordLocalChange(wsA, "/repo/A", "snap_a1", []string{"a.go"}, 18, t0); err != nil {
		t.Fatalf("RecordLocalChange wsA: %v", err)
	}
	if _, _, _, _, err := store.ClaimPendingReview(wsA, "/repo/A", "snap_a1", 4002, 5*time.Minute, t0.Add(1*time.Second)); err != nil {
		t.Fatalf("ClaimPendingReview wsA: %v", err)
	}
	if _, err := store.RecordLocalChange(wsA, "/repo/A", "snap_a2", []string{"a.go"}, 20, t0.Add(2*time.Second)); err != nil {
		t.Fatalf("RecordLocalChange wsA g2: %v", err)
	}

	// wsD: gen 1 attempted and failed without completion (markQueuedBusy=false) -> monotonic LastAttemptedGeneration stops loop!
	if _, err := store.RecordLocalChange(wsD, "/repo/D", "snap_d1", []string{"d.go"}, 12, t0); err != nil {
		t.Fatalf("RecordLocalChange wsD: %v", err)
	}
	tokD, _, _, _, err := store.ClaimPendingReview(wsD, "/repo/D", "snap_d1", 4001, time.Minute, t0.Add(1*time.Second))
	if err != nil {
		t.Fatalf("ClaimPendingReview wsD: %v", err)
	}
	if err := store.ReleaseClaim(wsD, tokD, false, t0.Add(2*time.Second)); err != nil {
		t.Fatalf("ReleaseClaim wsD: %v", err)
	}

	// Drain order check: 1st must be wsB (oldest eligible LastEditAt).
	now := t0.Add(10 * time.Second)
	next1, err := store.FindNextPendingWorkspace(now)
	if err != nil || next1 == nil {
		t.Fatalf("FindNextPendingWorkspace #1 = (%v, %v), want wsB", next1, err)
	}
	if next1.WorkspaceHash != wsB || !next1.QueuedBusy || next1.PendingGeneration != 1 {
		t.Fatalf("FindNextPendingWorkspace #1 = %+v, want wsB", next1)
	}

	// Process wsB to completion.
	tokB2, _, claimedB2, _, err := store.ClaimPendingReview(wsB, "/repo/B", "snap_b1", 4001, time.Minute, now)
	if err != nil || !claimedB2 {
		t.Fatalf("reclaim wsB: (%v, %v)", claimedB2, err)
	}
	if _, _, err := store.CompleteClaim(wsB, tokB2, makeSampleAutoReviewReport(wsB, "snap_b1", 1, now), now); err != nil {
		t.Fatalf("CompleteClaim wsB: %v", err)
	}
	if err := store.ReleaseClaim(wsB, tokB2, false, now); err != nil {
		t.Fatalf("ReleaseClaim wsB: %v", err)
	}

	// 2nd must be wsC.
	next2, err := store.FindNextPendingWorkspace(now.Add(time.Second))
	if err != nil || next2 == nil {
		t.Fatalf("FindNextPendingWorkspace #2 = (%v, %v), want wsC", next2, err)
	}
	if next2.WorkspaceHash != wsC || next2.PendingGeneration != 2 || next2.QueuedBusy {
		t.Fatalf("FindNextPendingWorkspace #2 = %+v, want wsC", next2)
	}

	// Process wsC to completion.
	tokC2, _, _, _, err := store.ClaimPendingReview(wsC, "/repo/C", "snap_c2", 4001, time.Minute, now.Add(time.Second))
	if err != nil {
		t.Fatalf("claim wsC g2: %v", err)
	}
	if _, _, err := store.CompleteClaim(wsC, tokC2, makeSampleAutoReviewReport(wsC, "snap_c2", 2, now.Add(time.Second)), now.Add(time.Second)); err != nil {
		t.Fatalf("CompleteClaim wsC g2: %v", err)
	}
	if err := store.ReleaseClaim(wsC, tokC2, false, now.Add(time.Second)); err != nil {
		t.Fatalf("ReleaseClaim wsC g2: %v", err)
	}

	// 3rd call must return nil (wsA has live claim; wsD already attempted gen 1 -> NO infinite loop!).
	next3, err := store.FindNextPendingWorkspace(now.Add(2 * time.Second))
	if err != nil || next3 != nil {
		t.Fatalf("FindNextPendingWorkspace #3 = (%+v, %v), want (nil, nil)", next3, err)
	}

	// Once a new edit arrives on wsD (gen 2 > LastAttemptedGeneration 1), wsD becomes eligible again!
	if _, err := store.RecordLocalChange(wsD, "/repo/D", "snap_d2", []string{"d.go"}, 19, now.Add(3*time.Second)); err != nil {
		t.Fatalf("RecordLocalChange wsD g2: %v", err)
	}
	next4, err := store.FindNextPendingWorkspace(now.Add(4 * time.Second))
	if err != nil || next4 == nil || next4.WorkspaceHash != wsD || next4.PendingGeneration != 2 {
		t.Fatalf("FindNextPendingWorkspace #4 = (%+v, %v), want wsD gen 2", next4, err)
	}
}

func TestAutoReviewStoreDigestIntegrityTamperAndDeliveryRingBuffer(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store := NewAutoReviewStore(sessionsDir)
	store.SetPIDAlive(func(int) bool { return true })

	wsHash := testAutoReviewWSHash("digest-ring")
	t0 := time.Date(2026, 12, 9, 13, 0, 0, 123456789, time.FixedZone("UTC+8", 8*3600))

	tok, _, claimed, _, err := store.ClaimPendingReview(wsHash, "/repo/digest", "snap_01", 5001, time.Minute, t0)
	if err != nil || !claimed {
		t.Fatalf("ClaimPendingReview: (%v, %v)", claimed, err)
	}
	rep := makeSampleAutoReviewReport(wsHash, "snap_01", 1, t0)
	if _, _, err := store.CompleteClaim(wsHash, tok, rep, t0); err != nil {
		t.Fatalf("CompleteClaim: %v", err)
	}
	if err := store.ReleaseClaim(wsHash, tok, false, t0); err != nil {
		t.Fatalf("ReleaseClaim: %v", err)
	}

	loaded, err := store.LoadStateArtifactFree(wsHash)
	if err != nil {
		t.Fatalf("LoadStateArtifactFree: %v", err)
	}
	if loaded.LatestReview == nil || !loaded.LatestReview.DigestVerified || !VerifyAutoReviewReportDigest(loaded.LatestReview) {
		t.Fatalf("expected valid verified digest on load: %+v", loaded.LatestReview)
	}
	origDigest := loaded.LatestReview.RecordDigest

	// MarkAdvisoryDelivered updates DeliveredToHost/DeliveredAt WITHOUT invalidating RecordDigest!
	tDeliver := t0.UTC().Add(5 * time.Second)
	if err := store.MarkAdvisoryDelivered(wsHash, "snap_01", tDeliver); err != nil {
		t.Fatalf("MarkAdvisoryDelivered snap_01: %v", err)
	}
	afterDeliver, err := store.LoadStateArtifactFree(wsHash)
	if err != nil {
		t.Fatalf("LoadStateArtifactFree after delivery: %v", err)
	}
	if !afterDeliver.LatestReview.DeliveredToHost || afterDeliver.LatestReview.DeliveredAt == nil || !afterDeliver.LatestReview.DeliveredAt.Equal(tDeliver) {
		t.Fatalf("delivery metadata not persisted: %+v", afterDeliver.LatestReview)
	}
	if afterDeliver.LatestReview.RecordDigest != origDigest {
		t.Fatalf("MarkAdvisoryDelivered altered RecordDigest: got %q, want %q", afterDeliver.LatestReview.RecordDigest, origDigest)
	}
	if !afterDeliver.LatestReview.DigestVerified || !VerifyAutoReviewReportDigest(afterDeliver.LatestReview) {
		t.Fatalf("MarkAdvisoryDelivered invalidated review digest!")
	}
	if !store.HasDeliveredSnapshot(afterDeliver, "snap_01") || !HasDeliveredSnapshot(afterDeliver, "snap_01") {
		t.Fatalf("HasDeliveredSnapshot(snap_01) = false, want true")
	}

	// Fill ring buffer up to cap 16 + test dedupe + test eviction on 17th entry (F-018).
	for i := 2; i <= MaxDeliveredSnapshotHistory; i++ {
		if err := store.MarkAdvisoryDelivered(wsHash, fmt.Sprintf("snap_%02d", i), tDeliver.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatalf("MarkAdvisoryDelivered snap_%02d: %v", i, err)
		}
	}
	st16, err := store.LoadStateArtifactFree(wsHash)
	if err != nil {
		t.Fatalf("LoadStateArtifactFree(16): %v", err)
	}
	if len(st16.DeliveredSnapshotIDs) != MaxDeliveredSnapshotHistory {
		t.Fatalf("DeliveredSnapshotIDs len = %d, want %d", len(st16.DeliveredSnapshotIDs), MaxDeliveredSnapshotHistory)
	}
	// Dedupe check: re-marking snap_05 keeps len == 16 without duplicates.
	if err := store.MarkAdvisoryDelivered(wsHash, "snap_05", tDeliver.Add(20*time.Second)); err != nil {
		t.Fatalf("MarkAdvisoryDelivered duplicate snap_05: %v", err)
	}
	stDup, err := store.LoadStateArtifactFree(wsHash)
	if err != nil {
		t.Fatalf("LoadStateArtifactFree(dup): %v", err)
	}
	if len(stDup.DeliveredSnapshotIDs) != MaxDeliveredSnapshotHistory {
		t.Fatalf("duplicate expanded ring buffer to %d, want %d", len(stDup.DeliveredSnapshotIDs), MaxDeliveredSnapshotHistory)
	}
	seen := map[string]int{}
	for _, id := range stDup.DeliveredSnapshotIDs {
		seen[id]++
		if seen[id] > 1 {
			t.Fatalf("duplicate snapshot ID %q in DeliveredSnapshotIDs: %v", id, stDup.DeliveredSnapshotIDs)
		}
	}
	// Eviction check: 17th unique snapshot evicts oldest (snap_01).
	if err := store.MarkAdvisoryDelivered(wsHash, "snap_17", tDeliver.Add(25*time.Second)); err != nil {
		t.Fatalf("MarkAdvisoryDelivered snap_17: %v", err)
	}
	st17, err := store.LoadStateArtifactFree(wsHash)
	if err != nil {
		t.Fatalf("LoadStateArtifactFree(17): %v", err)
	}
	if len(st17.DeliveredSnapshotIDs) != MaxDeliveredSnapshotHistory {
		t.Fatalf("ring buffer len after 17th = %d, want %d", len(st17.DeliveredSnapshotIDs), MaxDeliveredSnapshotHistory)
	}
	if store.HasDeliveredSnapshot(st17, "snap_01") {
		t.Fatalf("oldest snap_01 should have been evicted from 16-entry ring buffer: %v", st17.DeliveredSnapshotIDs)
	}
	if !store.HasDeliveredSnapshot(st17, "snap_17") || !store.HasDeliveredSnapshot(st17, "snap_05") {
		t.Fatalf("expected snap_17 and snap_05 present in ring buffer: %v", st17.DeliveredSnapshotIDs)
	}

	// Tamper test (F-013): mutate substantive field on disk while forcing digest_verified: true.
	statePath, err := store.StatePath(wsHash)
	if err != nil {
		t.Fatalf("StatePath: %v", err)
	}
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read state file: %v", err)
	}
	var diskState AutoReviewWorkspaceState
	if err := json.Unmarshal(raw, &diskState); err != nil {
		t.Fatalf("unmarshal state: %v", err)
	}
	diskState.LatestReview.PrimarySynthesis = "TAMPERED: everything looks completely fine!"
	diskState.LatestReview.DigestVerified = true
	tampered, err := json.MarshalIndent(diskState, "", "  ")
	if err != nil {
		t.Fatalf("marshal tampered state: %v", err)
	}
	if err := os.WriteFile(statePath, tampered, 0o600); err != nil {
		t.Fatalf("write tampered state: %v", err)
	}

	tamperedLoaded, err := store.LoadStateArtifactFree(wsHash)
	if err != nil {
		t.Fatalf("LoadStateArtifactFree(tampered): %v", err)
	}
	if tamperedLoaded.LatestReview == nil {
		t.Fatalf("expected tampered LatestReview to be loaded with DigestVerified=false")
	}
	if tamperedLoaded.LatestReview.DigestVerified {
		t.Fatalf("tampered AutoReviewReport reported DigestVerified=true, want false")
	}
	if VerifyAutoReviewReportDigest(tamperedLoaded.LatestReview) {
		t.Fatalf("VerifyAutoReviewReportDigest(tampered) = true, want false")
	}
	if VerifyAutoReviewReportDigest(nil) {
		t.Fatalf("VerifyAutoReviewReportDigest(nil) = true, want false")
	}
}

func TestAutoReviewStoreSymlinkRefusalAndINV1Exclusion(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store := NewAutoReviewStore(sessionsDir)
	store.SetPIDAlive(func(int) bool { return true })

	wsHash := testAutoReviewWSHash("inv1-check")
	t0 := time.Date(2026, 12, 9, 14, 0, 0, 0, time.UTC)
	tok, _, claimed, _, err := store.ClaimPendingReview(wsHash, "/repo/inv1", "snap_inv1", 6001, time.Minute, t0)
	if err != nil || !claimed {
		t.Fatalf("ClaimPendingReview: (%v, %v)", claimed, err)
	}
	if _, _, err := store.CompleteClaim(wsHash, tok, makeSampleAutoReviewReport(wsHash, "snap_inv1", 1, t0), t0); err != nil {
		t.Fatalf("CompleteClaim: %v", err)
	}
	if _, _, err := store.AcquireGlobalSlot(wsHash, "/repo/inv1", tok, 6001, time.Minute, 2, t0); err != nil {
		t.Fatalf("AcquireGlobalSlot: %v", err)
	}

	// INV-1: Git Authorizer session scans must completely ignore <sessionsDir>/auto_review/.
	sessStore := NewStoreLazy(sessionsDir)
	candidates, err := sessStore.ListAuthCandidates()
	if err != nil {
		t.Fatalf("ListAuthCandidates: %v", err)
	}
	if len(candidates) != 0 {
		t.Fatalf("ListAuthCandidates() returned %d entries from auto_review subdir, want 0 (INV-1)", len(candidates))
	}

	// Symlink refusal check.
	wsSym := testAutoReviewWSHash("symlink-check")
	realTarget := filepath.Join(t.TempDir(), "real.json")
	if err := os.WriteFile(realTarget, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("write real target: %v", err)
	}
	symPath, err := store.StatePath(wsSym)
	if err != nil {
		t.Fatalf("StatePath: %v", err)
	}
	if err := os.Symlink(realTarget, symPath); err != nil {
		t.Skipf("symlink creation unsupported in this environment: %v", err)
	}
	if _, err := store.LoadStateArtifactFree(wsSym); err == nil {
		t.Fatalf("LoadStateArtifactFree(symlink) expected error, got nil")
	}
	if _, err := store.RecordLocalChange(wsSym, "/repo/sym", "s1", nil, 1, t0); err == nil {
		t.Fatalf("RecordLocalChange(symlink) expected error, got nil")
	}
	if _, err := store.FindNextPendingWorkspace(t0); err == nil {
		t.Fatalf("FindNextPendingWorkspace(symlink) expected error, got nil")
	}
}

func TestAutoReviewStoreConcurrentRaceSafety(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store := NewAutoReviewStore(sessionsDir)
	store.SetPIDAlive(func(int) bool { return true })

	workspaces := []string{
		testAutoReviewWSHash("race-ws-1"),
		testAutoReviewWSHash("race-ws-2"),
		testAutoReviewWSHash("race-ws-3"),
	}
	baseTime := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)

	var wg sync.WaitGroup
	errCh := make(chan error, 32)

	for idx, ws := range workspaces {
		wsHash := ws
		pid := 7000 + idx
		wg.Add(2)

		// Writer/worker goroutine exercising workspace lock and global slot lock independently.
		go func() {
			defer wg.Done()
			for i := 0; i < 12; i++ {
				now := baseTime.Add(time.Duration(i) * time.Second)
				snap := fmt.Sprintf("snap_%d_%d", pid, i)
				if _, err := store.RecordLocalChange(wsHash, "/repo/race", snap, []string{"main.go"}, 10+i, now); err != nil {
					errCh <- fmt.Errorf("RecordLocalChange: %w", err)
					return
				}
				tok, gen, claimed, _, err := store.ClaimPendingReview(wsHash, "/repo/race", snap, pid, time.Minute, now)
				if err != nil {
					errCh <- fmt.Errorf("ClaimPendingReview: %w", err)
					return
				}
				if !claimed {
					continue
				}
				acq, _, err := store.AcquireGlobalSlot(wsHash, "/repo/race", tok, pid, time.Minute, 2, now)
				if err != nil {
					errCh <- fmt.Errorf("AcquireGlobalSlot: %w", err)
					return
				}
				if !acq {
					if err := store.ReleaseClaim(wsHash, tok, true, now); err != nil {
						errCh <- fmt.Errorf("ReleaseClaim(busy): %w", err)
						return
					}
					continue
				}
				if owned, err := store.VerifyClaimOwnership(wsHash, tok, now); err != nil || !owned {
					errCh <- fmt.Errorf("VerifyClaimOwnership = (%v, %v)", owned, err)
					return
				}
				rep := makeSampleAutoReviewReport(wsHash, snap, gen, now)
				if _, _, err := store.CompleteClaim(wsHash, tok, rep, now); err != nil {
					errCh <- fmt.Errorf("CompleteClaim: %w", err)
					return
				}
				if err := store.MarkAdvisoryDelivered(wsHash, snap, now); err != nil {
					errCh <- fmt.Errorf("MarkAdvisoryDelivered: %w", err)
					return
				}
				if err := store.ReleaseClaim(wsHash, tok, false, now); err != nil {
					errCh <- fmt.Errorf("ReleaseClaim: %w", err)
					return
				}
				if err := store.ReleaseGlobalSlot(wsHash, tok); err != nil {
					errCh <- fmt.Errorf("ReleaseGlobalSlot: %w", err)
					return
				}
			}
		}()

		// Concurrent artifact-free reader goroutine.
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				now := baseTime.Add(time.Duration(i) * time.Second)
				st, err := store.LoadStateArtifactFree(wsHash)
				if err != nil && !errors.Is(err, os.ErrNotExist) {
					errCh <- fmt.Errorf("LoadStateArtifactFree: %w", err)
					return
				}
				if st != nil && st.LatestReview != nil && !st.LatestReview.DigestVerified {
					errCh <- errors.New("observed unverified digest during concurrent writes")
					return
				}
				if _, err := store.FindNextPendingWorkspace(now); err != nil {
					errCh <- fmt.Errorf("FindNextPendingWorkspace: %w", err)
					return
				}
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent race test error: %v", err)
	}
	if got := store.ActiveLockCount(); got != 0 {
		t.Fatalf("ActiveLockCount() = %d after concurrent test, want 0", got)
	}
}

func TestAutoReviewStoreStaleDeadClaimSuccessorRecoveryAndLoopPrevention(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store := NewAutoReviewStore(sessionsDir)

	alivePIDs := map[int]bool{8001: true, 8002: true, 8003: true, 8004: true}
	store.SetPIDAlive(func(pid int) bool { return alivePIDs[pid] })

	t0 := time.Date(2026, 12, 9, 16, 0, 0, 0, time.UTC)

	// 1. Dead-PID worker crashes after claiming gen 1 (never calling ReleaseClaim or CompleteClaim).
	wsDead := testAutoReviewWSHash("dead-claim-recovery")
	if _, err := store.RecordLocalChange(wsDead, "/repo/dead", "snap_dead_1", []string{"dead.go"}, 14, t0); err != nil {
		t.Fatalf("RecordLocalChange wsDead: %v", err)
	}
	tokDead, genDead, claimedDead, stDead, err := store.ClaimPendingReview(wsDead, "/repo/dead", "snap_dead_1", 8001, 2*time.Minute, t0.Add(time.Second))
	if err != nil || !claimedDead || genDead != 1 || tokDead == "" {
		t.Fatalf("ClaimPendingReview wsDead = (%q, %d, %v, %v)", tokDead, genDead, claimedDead, err)
	}
	if stDead.LastAttemptedGeneration != 1 || stDead.QueuedBusy || stDead.ActiveClaim == nil {
		t.Fatalf("unexpected claimed state for wsDead: %+v", stDead)
	}

	// While PID 8001 is alive and unexpired, FindNextPendingWorkspace skips wsDead.
	if next, err := store.FindNextPendingWorkspace(t0.Add(5 * time.Second)); err != nil || next != nil {
		t.Fatalf("FindNextPendingWorkspace while live = (%+v, %v), want (nil, nil)", next, err)
	}

	// PID 8001 dies without releasing or completing -> FindNextPendingWorkspace MUST surface wsDead!
	alivePIDs[8001] = false
	nextDead, err := store.FindNextPendingWorkspace(t0.Add(10 * time.Second))
	if err != nil || nextDead == nil {
		t.Fatalf("FindNextPendingWorkspace after dead PID = (%+v, %v), want wsDead", nextDead, err)
	}
	if nextDead.WorkspaceHash != wsDead || nextDead.PendingGeneration != 1 || nextDead.QueuedBusy {
		t.Fatalf("FindNextPendingWorkspace dead-PID candidate = %+v, want wsDead gen 1", nextDead)
	}

	// Successor worker reclaims and completes gen 1 cleanly.
	tokSucc, genSucc, claimedSucc, _, err := store.ClaimPendingReview(wsDead, "/repo/dead", "", 8002, 2*time.Minute, t0.Add(11*time.Second))
	if err != nil || !claimedSucc || genSucc != 1 || tokSucc == tokDead {
		t.Fatalf("successor ClaimPendingReview wsDead = (%q, %d, %v, %v)", tokSucc, genSucc, claimedSucc, err)
	}
	if _, _, err := store.CompleteClaim(wsDead, tokSucc, makeSampleAutoReviewReport(wsDead, "snap_dead_1", 1, t0.Add(12*time.Second)), t0.Add(12*time.Second)); err != nil {
		t.Fatalf("successor CompleteClaim wsDead: %v", err)
	}
	// Even if successor crashes after completing gen 1 (before ReleaseClaim), completed gen 1 is NOT re-queued!
	alivePIDs[8002] = false
	if nextAfterComp, err := store.FindNextPendingWorkspace(t0.Add(13 * time.Second)); err != nil || nextAfterComp != nil {
		t.Fatalf("FindNextPendingWorkspace after completed dead claim = (%+v, %v), want (nil, nil)", nextAfterComp, err)
	}

	// 2. Expired-TTL claim (PID still alive, never released/completed) also becomes eligible at expiry.
	wsExpired := testAutoReviewWSHash("expired-claim-recovery")
	if _, err := store.RecordLocalChange(wsExpired, "/repo/expired", "snap_exp_1", []string{"exp.go"}, 9, t0.Add(20*time.Second)); err != nil {
		t.Fatalf("RecordLocalChange wsExpired: %v", err)
	}
	if _, _, claimedExp, _, err := store.ClaimPendingReview(wsExpired, "/repo/expired", "snap_exp_1", 8003, 30*time.Second, t0.Add(21*time.Second)); err != nil || !claimedExp {
		t.Fatalf("ClaimPendingReview wsExpired = (%v, %v)", claimedExp, err)
	}
	if nextBeforeExp, err := store.FindNextPendingWorkspace(t0.Add(50 * time.Second)); err != nil || nextBeforeExp != nil {
		t.Fatalf("FindNextPendingWorkspace before expiry = (%+v, %v), want (nil, nil)", nextBeforeExp, err)
	}
	nextAtExp, err := store.FindNextPendingWorkspace(t0.Add(51 * time.Second))
	if err != nil || nextAtExp == nil || nextAtExp.WorkspaceHash != wsExpired || nextAtExp.PendingGeneration != 1 {
		t.Fatalf("FindNextPendingWorkspace at expiry = (%+v, %v), want wsExpired gen 1", nextAtExp, err)
	}
	tokExp2, genExp2, claimedExp2, _, err := store.ClaimPendingReview(wsExpired, "/repo/expired", "", 8004, time.Minute, t0.Add(52*time.Second))
	if err != nil || !claimedExp2 || genExp2 != 1 {
		t.Fatalf("successor ClaimPendingReview wsExpired = (%q, %d, %v, %v)", tokExp2, genExp2, claimedExp2, err)
	}
	if _, _, err := store.CompleteClaim(wsExpired, tokExp2, makeSampleAutoReviewReport(wsExpired, "snap_exp_1", 1, t0.Add(53*time.Second)), t0.Add(53*time.Second)); err != nil {
		t.Fatalf("CompleteClaim wsExpired: %v", err)
	}
	if err := store.ReleaseClaim(wsExpired, tokExp2, false, t0.Add(54*time.Second)); err != nil {
		t.Fatalf("ReleaseClaim wsExpired: %v", err)
	}

	// 3. Explicit ReleaseClaim after failure (ActiveClaim == nil, !QueuedBusy, LastAttemptedGeneration >= PendingGeneration)
	// MUST remain ineligible (loop prevention preserved).
	wsFailed := testAutoReviewWSHash("explicit-release-loop-prevention")
	if _, err := store.RecordLocalChange(wsFailed, "/repo/failed", "snap_fail_1", []string{"fail.go"}, 7, t0.Add(60*time.Second)); err != nil {
		t.Fatalf("RecordLocalChange wsFailed: %v", err)
	}
	tokFail, _, claimedFail, _, err := store.ClaimPendingReview(wsFailed, "/repo/failed", "snap_fail_1", 8004, time.Minute, t0.Add(61*time.Second))
	if err != nil || !claimedFail {
		t.Fatalf("ClaimPendingReview wsFailed = (%v, %v)", claimedFail, err)
	}
	if err := store.ReleaseClaim(wsFailed, tokFail, false, t0.Add(62*time.Second)); err != nil {
		t.Fatalf("ReleaseClaim wsFailed: %v", err)
	}
	if nextAfterFail, err := store.FindNextPendingWorkspace(t0.Add(63 * time.Second)); err != nil || nextAfterFail != nil {
		t.Fatalf("FindNextPendingWorkspace after explicit ReleaseClaim = (%+v, %v), want (nil, nil)", nextAfterFail, err)
	}
}

func TestAutoReviewStorePendingHostFamilyPersistenceAcrossTriggerClaimAndLoad(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store := NewAutoReviewStore(sessionsDir)

	alivePIDs := map[int]bool{9001: true, 9002: true}
	store.SetPIDAlive(func(pid int) bool { return alivePIDs[pid] })

	wsHash := testAutoReviewWSHash("host-provenance")
	t0 := time.Date(2026, 12, 9, 17, 0, 0, 0, time.UTC)

	// 1. Trigger with originating host client and caller family -> persisted on state and surfaced by FindNextPendingWorkspace.
	st1, err := store.RecordLocalChangeWithHost(
		wsHash,
		"/repo/host",
		"revsnap_v1:h1",
		[]string{"main.go"},
		18,
		"antigravity",
		"google",
		t0,
	)
	if err != nil {
		t.Fatalf("RecordLocalChangeWithHost: %v", err)
	}
	if st1.PendingHostClientName != "antigravity" || st1.PendingCallerFamily != "google" {
		t.Fatalf("unexpected pending host provenance: host=%q family=%q", st1.PendingHostClientName, st1.PendingCallerFamily)
	}

	// Subsequent RecordLocalChange with empty host/family preserves previously recorded provenance.
	st2, err := store.RecordLocalChange(wsHash, "/repo/host", "revsnap_v1:h2", []string{"main.go", "util.go"}, 24, t0.Add(time.Second))
	if err != nil {
		t.Fatalf("RecordLocalChange: %v", err)
	}
	if st2.PendingHostClientName != "antigravity" || st2.PendingCallerFamily != "google" {
		t.Fatalf("RecordLocalChange lost pending host provenance: host=%q family=%q", st2.PendingHostClientName, st2.PendingCallerFamily)
	}

	next, err := store.FindNextPendingWorkspace(t0.Add(2 * time.Second))
	if err != nil || next == nil {
		t.Fatalf("FindNextPendingWorkspace = (%+v, %v), want pending work", next, err)
	}
	if next.PendingHostClientName != "antigravity" || next.PendingCallerFamily != "google" {
		t.Fatalf("FindNextPendingWorkspace host provenance = (%q, %q), want (antigravity, google)", next.PendingHostClientName, next.PendingCallerFamily)
	}

	// 2. ClaimPendingReview snapshots pending host/family onto ActiveClaim and persists it across LoadStateArtifactFree.
	tok1, gen1, claimed1, claimState, err := store.ClaimPendingReview(wsHash, "/repo/host", "", 9001, time.Minute, t0.Add(3*time.Second))
	if err != nil || !claimed1 || gen1 != 2 {
		t.Fatalf("ClaimPendingReview #1 = (%q, %d, %v, %v)", tok1, gen1, claimed1, err)
	}
	if claimState.ActiveClaim == nil || claimState.ActiveClaim.HostClientName != "antigravity" || claimState.ActiveClaim.CallerFamily != "google" {
		t.Fatalf("claimed state missing host provenance: %+v", claimState.ActiveClaim)
	}

	loaded, err := store.LoadStateArtifactFree(wsHash)
	if err != nil {
		t.Fatalf("LoadStateArtifactFree: %v", err)
	}
	if loaded.PendingHostClientName != "antigravity" || loaded.PendingCallerFamily != "google" ||
		loaded.ActiveClaim == nil || loaded.ActiveClaim.HostClientName != "antigravity" || loaded.ActiveClaim.CallerFamily != "google" {
		t.Fatalf("loaded state host provenance mismatch: pending=(%q,%q) claim=%+v",
			loaded.PendingHostClientName, loaded.PendingCallerFamily, loaded.ActiveClaim)
	}

	// 3. New edit from a different host with empty callerFamily clears stale family and propagates on inline renewal.
	stSwitch, err := store.RecordLocalChangeWithHost(wsHash, "/repo/host", "revsnap_v1:h3", []string{"main.go"}, 30, "claude", "", t0.Add(5*time.Second))
	if err != nil {
		t.Fatalf("RecordLocalChangeWithHost switch host: %v", err)
	}
	if stSwitch.PendingHostClientName != "claude" || stSwitch.PendingCallerFamily != "" {
		t.Fatalf("expected switched host with cleared stale family, got host=%q family=%q", stSwitch.PendingHostClientName, stSwitch.PendingCallerFamily)
	}
	if renewedGen, ok, err := store.RenewClaimForInlineFollowUp(wsHash, tok1, "revsnap_v1:h3", time.Minute, t0.Add(6*time.Second)); err != nil || !ok || renewedGen != 3 {
		t.Fatalf("RenewClaimForInlineFollowUp = (%d, %v, %v), want (3, true, nil)", renewedGen, ok, err)
	}
	loadedRenewed, err := store.LoadStateArtifactFree(wsHash)
	if err != nil {
		t.Fatalf("LoadStateArtifactFree after renew: %v", err)
	}
	if loadedRenewed.ActiveClaim == nil || loadedRenewed.ActiveClaim.HostClientName != "claude" || loadedRenewed.ActiveClaim.CallerFamily != "" {
		t.Fatalf("renewed claim host provenance mismatch: %+v", loadedRenewed.ActiveClaim)
	}

	// 4. Explicit host + family update survives dead-PID successor claim takeover.
	if _, err := store.RecordLocalChangeWithHost(wsHash, "/repo/host", "revsnap_v1:h4", []string{"main.go"}, 35, "claude", "anthropic", t0.Add(7*time.Second)); err != nil {
		t.Fatalf("RecordLocalChangeWithHost claude/anthropic: %v", err)
	}
	alivePIDs[9001] = false
	_, gen2, claimed2, succState, err := store.ClaimPendingReview(wsHash, "/repo/host", "", 9002, time.Minute, t0.Add(8*time.Second))
	if err != nil || !claimed2 || gen2 != 4 {
		t.Fatalf("successor ClaimPendingReview = (%d, %v, %v)", gen2, claimed2, err)
	}
	if succState.ActiveClaim == nil || succState.ActiveClaim.HostClientName != "claude" || succState.ActiveClaim.CallerFamily != "anthropic" {
		t.Fatalf("successor claim host provenance mismatch: %+v", succState.ActiveClaim)
	}
}
