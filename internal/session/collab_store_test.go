package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"crossverify/internal/persistence"
	"crossverify/internal/types"
)

func TestCollabStorePathValidationAndLoadAbsent(t *testing.T) {
	sessionsDir := t.TempDir()
	cs := NewCollabStore(sessionsDir)

	for _, badID := range []string{
		"",
		"../escape",
		"..\\escape",
		"sub/audit",
		"sub\\audit",
		"aud.json",
		"aud..id",
		"aud id",
		strings.Repeat("a", 129),
	} {
		if p, err := cs.Path(badID); err == nil {
			t.Fatalf("Path(%q) = %q, want validation error", badID, p)
		}
		if _, err := cs.Load(badID); err == nil {
			t.Fatalf("Load(%q) expected validation error, got nil", badID)
		}
		if _, err := cs.UpdateTx(badID, func(*persistence.CollabState) error { return nil }); err == nil {
			t.Fatalf("UpdateTx(%q) expected validation error, got nil", badID)
		}
	}

	gotPath, err := cs.Path("aud_valid-123")
	if err != nil {
		t.Fatalf("Path valid: %v", err)
	}
	wantPath := filepath.Join(sessionsDir, "collab", "aud_valid-123.json")
	if gotPath != wantPath {
		t.Fatalf("Path = %q, want %q", gotPath, wantPath)
	}

	if _, err := cs.Load("aud_valid-123"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load absent expected os.ErrNotExist, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(sessionsDir, "collab")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load absent must not create collab dir or lock files, stat err=%v", err)
	}
	if got := cs.ActiveLockCount(); got != 0 {
		t.Fatalf("ActiveLockCount = %d, want 0", got)
	}
}

func TestCollabStoreUpdateTxDeepCloneAndMonotonicRevision(t *testing.T) {
	cs := NewCollabStore(t.TempDir())
	t0 := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	now := t0
	cs.now = func() time.Time { return now }

	var captured *persistence.CollabState
	st1, err := cs.UpdateTx("aud_collab_1", func(st *persistence.CollabState) error {
		if st.CollabSchemaVersion != persistence.CurrentCollabSchemaVersion || st.AuditID != "aud_collab_1" || st.Revision != 0 {
			return fmt.Errorf("unexpected initial state: %+v", st)
		}
		captured = st
		st.CostLedger.BudgetUSD = 12.5
		st.CostLedger.Entries = []types.CostEntry{{ReservationID: "res_1", Provider: "openai", Model: "gpt-5", ReservedUSD: 1.0, Status: "reserved"}}
		st.Revision = 999 // must be ignored in favor of monotonic base.Revision+1
		return nil
	})
	if err != nil {
		t.Fatalf("first UpdateTx: %v", err)
	}
	if st1.Revision != 1 || !st1.CreatedAt.Equal(t0) || !st1.UpdatedAt.Equal(t0) {
		t.Fatalf("unexpected st1 metadata: rev=%d created=%v updated=%v", st1.Revision, st1.CreatedAt, st1.UpdatedAt)
	}

	// Mutating both captured callback pointer and returned clone must not corrupt stored state.
	captured.CostLedger.Entries[0].Provider = "tampered_cb"
	st1.CostLedger.Entries[0].Provider = "tampered_ret"

	loaded1, err := cs.Load("aud_collab_1")
	if err != nil {
		t.Fatalf("Load after first UpdateTx: %v", err)
	}
	if loaded1.CostLedger.Entries[0].Provider != "openai" || loaded1.Revision != 1 {
		t.Fatalf("stored state corrupted by caller mutation: %+v", loaded1)
	}

	// Callback error must abort without writing or incrementing Revision.
	now = t0.Add(time.Minute)
	if _, err := cs.UpdateTx("aud_collab_1", func(st *persistence.CollabState) error {
		st.CostLedger.BudgetUSD = 999
		return errors.New("abort tx")
	}); err == nil {
		t.Fatalf("expected UpdateTx error on callback abort")
	}
	loadedAfterAbort, err := cs.Load("aud_collab_1")
	if err != nil {
		t.Fatalf("Load after abort: %v", err)
	}
	if loadedAfterAbort.Revision != 1 || loadedAfterAbort.CostLedger.BudgetUSD != 12.5 {
		t.Fatalf("aborted UpdateTx mutated persisted state: %+v", loadedAfterAbort)
	}

	// Tampering with AuditID or CollabSchemaVersion inside callback must fail closed.
	if _, err := cs.UpdateTx("aud_collab_1", func(st *persistence.CollabState) error {
		st.AuditID = "aud_other"
		return nil
	}); err == nil {
		t.Fatalf("expected error on AuditID mismatch")
	}
	if _, err := cs.UpdateTx("aud_collab_1", func(st *persistence.CollabState) error {
		st.CollabSchemaVersion = 2
		return nil
	}); err == nil {
		t.Fatalf("expected error on future CollabSchemaVersion inside callback")
	}

	// Second committed UpdateTx preserves CreatedAt, advances UpdatedAt, bumps Revision to 2.
	now = t0.Add(2 * time.Minute)
	st2, err := cs.UpdateTx("aud_collab_1", func(st *persistence.CollabState) error {
		st.CostLedger.SpentUSD = 0.75
		return nil
	})
	if err != nil {
		t.Fatalf("second UpdateTx: %v", err)
	}
	if st2.Revision != 2 || !st2.CreatedAt.Equal(t0) || !st2.UpdatedAt.Equal(now) {
		t.Fatalf("unexpected st2 metadata: rev=%d created=%v updated=%v", st2.Revision, st2.CreatedAt, st2.UpdatedAt)
	}
}

func TestCollabStoreUpdateTxCASConflictAndRace(t *testing.T) {
	cs := NewCollabStore(t.TempDir())

	// On absent file (revision 0), expecting 1 must fail with ErrRevisionMismatch without calling fn.
	called := false
	_, err := cs.UpdateTxCAS("aud_cas_1", 1, func(*persistence.CollabState) error {
		called = true
		return nil
	})
	if !errors.Is(err, ErrRevisionMismatch) {
		t.Fatalf("UpdateTxCAS(absent, 1) err = %v, want ErrRevisionMismatch", err)
	}
	if called {
		t.Fatalf("CAS mismatch must not invoke callback")
	}

	// Creating with expectedRevision 0 succeeds -> revision 1.
	st1, err := cs.UpdateTxCAS("aud_cas_1", 0, func(st *persistence.CollabState) error {
		st.CostLedger.BudgetUSD = 5.0
		return nil
	})
	if err != nil || st1.Revision != 1 {
		t.Fatalf("UpdateTxCAS(0) failed: st=%+v err=%v", st1, err)
	}

	// Stale writer with expectedRevision 0 fails with ErrRevisionMismatch without calling fn.
	called = false
	_, err = cs.UpdateTxCAS("aud_cas_1", 0, func(st *persistence.CollabState) error {
		called = true
		st.CostLedger.BudgetUSD = 99.0
		return nil
	})
	if !errors.Is(err, ErrRevisionMismatch) {
		t.Fatalf("stale UpdateTxCAS(0) err = %v, want ErrRevisionMismatch", err)
	}
	if called {
		t.Fatalf("stale CAS writer must not invoke callback")
	}

	// Concurrent CAS race at expectedRevision 1: exactly 1 succeeds, rest fail with ErrRevisionMismatch.
	const racers = 12
	start := make(chan struct{})
	results := make(chan error, racers)
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start
			_, cerr := cs.UpdateTxCAS("aud_cas_1", 1, func(st *persistence.CollabState) error {
				st.CostLedger.SpentUSD = float64(id + 1)
				return nil
			})
			results <- cerr
		}(i)
	}
	close(start)
	wg.Wait()
	close(results)

	var okCount, mismatchCount int
	for rerr := range results {
		switch {
		case rerr == nil:
			okCount++
		case errors.Is(rerr, ErrRevisionMismatch):
			mismatchCount++
		default:
			t.Fatalf("unexpected concurrent UpdateTxCAS error: %v", rerr)
		}
	}
	if okCount != 1 || mismatchCount != racers-1 {
		t.Fatalf("concurrent CAS: ok=%d mismatch=%d, want 1 and %d", okCount, mismatchCount, racers-1)
	}
	final, err := cs.Load("aud_cas_1")
	if err != nil || final.Revision != 2 {
		t.Fatalf("final CAS state: st=%+v err=%v", final, err)
	}
	if got := cs.ActiveLockCount(); got != 0 {
		t.Fatalf("ActiveLockCount = %d, want 0", got)
	}
}

func TestCollabStoreConcurrentUpdateTxRace(t *testing.T) {
	cs := NewCollabStore(t.TempDir())
	const auditID = "aud_collab_race"
	const workers = 16
	const iters = 5

	var wg sync.WaitGroup
	errs := make(chan error, workers*2)
	doneWriters := make(chan struct{})

	// Concurrent readers while writers hammer UpdateTx.
	var readerWG sync.WaitGroup
	for r := 0; r < 4; r++ {
		readerWG.Add(1)
		go func() {
			defer readerWG.Done()
			var prevRev uint64
			for {
				select {
				case <-doneWriters:
					return
				default:
				}
				st, err := cs.Load(auditID)
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				if err != nil {
					errs <- fmt.Errorf("concurrent Load: %w", err)
					return
				}
				if st.Revision < prevRev {
					errs <- fmt.Errorf("revision regressed: %d -> %d", prevRev, st.Revision)
					return
				}
				prevRev = st.Revision
			}
		}()
	}

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				opKey := fmt.Sprintf("op_%02d_%02d", worker, i)
				_, err := cs.UpdateTx(auditID, func(st *persistence.CollabState) error {
					if st.AppliedOpIDs == nil {
						st.AppliedOpIDs = map[string]types.OpReceipt{}
					}
					st.AppliedOpIDs[opKey] = types.OpReceipt{
						Key:                opKey,
						RequestFingerprint: "fp_" + opKey,
						Status:             "applied",
						RecordedAt:         time.Now().UTC(),
					}
					st.CostLedger.SpentUSD += 1.0
					return nil
				})
				if err != nil {
					errs <- fmt.Errorf("worker %d iter %d: %w", worker, i, err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(doneWriters)
	readerWG.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	final, err := cs.Load(auditID)
	if err != nil {
		t.Fatalf("final Load: %v", err)
	}
	wantTotal := uint64(workers * iters)
	if final.Revision != wantTotal {
		t.Fatalf("final Revision = %d, want %d (lost update)", final.Revision, wantTotal)
	}
	if len(final.AppliedOpIDs) != int(wantTotal) {
		t.Fatalf("len(AppliedOpIDs) = %d, want %d", len(final.AppliedOpIDs), wantTotal)
	}
	if final.CostLedger.SpentUSD != float64(wantTotal) {
		t.Fatalf("SpentUSD = %v, want %v", final.CostLedger.SpentUSD, float64(wantTotal))
	}
	if got := cs.ActiveLockCount(); got != 0 {
		t.Fatalf("ActiveLockCount = %d, want 0", got)
	}
}

func TestCollabStoreSchemaVersionFailClosed(t *testing.T) {
	sessionsDir := t.TempDir()
	cs := NewCollabStore(sessionsDir)
	collabDir := filepath.Join(sessionsDir, "collab")
	if err := os.MkdirAll(collabDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	cases := []struct {
		id  string
		raw string
	}{
		{id: "aud_v2_future", raw: `{"collab_schema_version":2,"audit_id":"aud_v2_future","revision":1}`},
		{id: "aud_v0_zero", raw: `{"collab_schema_version":0,"audit_id":"aud_v0_zero","revision":1}`},
		{id: "aud_vneg", raw: `{"collab_schema_version":-1,"audit_id":"aud_vneg","revision":1}`},
	}
	for _, tc := range cases {
		p := filepath.Join(collabDir, tc.id+".json")
		if err := os.WriteFile(p, []byte(tc.raw), 0o600); err != nil {
			t.Fatalf("write fixture %s: %v", tc.id, err)
		}
		if _, err := cs.Load(tc.id); err == nil || !strings.Contains(err.Error(), "unsupported collab_schema_version") {
			t.Fatalf("Load(%s) expected unsupported collab_schema_version error, got %v", tc.id, err)
		}
		if _, err := cs.UpdateTx(tc.id, func(*persistence.CollabState) error {
			t.Fatalf("UpdateTx callback must not run for invalid schema %s", tc.id)
			return nil
		}); err == nil || !strings.Contains(err.Error(), "unsupported collab_schema_version") {
			t.Fatalf("UpdateTx(%s) expected unsupported collab_schema_version error, got %v", tc.id, err)
		}
	}
}

func TestCollabStoreBoundedAppliedOpIDsEviction(t *testing.T) {
	cs := NewCollabStore(t.TempDir())
	baseTime := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	cs.now = func() time.Time { return baseTime }

	// 1. 7-day TTL eviction: entries strictly older than 7 days are dropped; <= 7 days kept.
	stTTL, err := cs.UpdateTx("aud_evict_ttl", func(st *persistence.CollabState) error {
		st.AppliedOpIDs = map[string]types.OpReceipt{
			"expired_8d": {Key: "expired_8d", RecordedAt: baseTime.Add(-8 * 24 * time.Hour)},
			"expired_1s": {Key: "expired_1s", RecordedAt: baseTime.Add(-CollabAppliedOpTTL - time.Second)},
			"boundary":   {Key: "boundary", RecordedAt: baseTime.Add(-CollabAppliedOpTTL)},
			"recent_1h":  {Key: "recent_1h", RecordedAt: baseTime.Add(-time.Hour)},
			"fresh_zero": {Key: "fresh_zero"}, // zero RecordedAt stamped with now
		}
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateTx TTL: %v", err)
	}
	if len(stTTL.AppliedOpIDs) != 3 {
		t.Fatalf("TTL evicted map len = %d, want 3: %+v", len(stTTL.AppliedOpIDs), stTTL.AppliedOpIDs)
	}
	for _, gone := range []string{"expired_8d", "expired_1s"} {
		if _, exists := stTTL.AppliedOpIDs[gone]; exists {
			t.Fatalf("expected expired key %q evicted", gone)
		}
	}
	for _, kept := range []string{"boundary", "recent_1h", "fresh_zero"} {
		if _, exists := stTTL.AppliedOpIDs[kept]; !exists {
			t.Fatalf("expected key %q preserved", kept)
		}
	}

	// 2. Max 256 entry cap: inserting 300 ops retains only the 256 newest.
	stCap, err := cs.UpdateTx("aud_evict_cap", func(st *persistence.CollabState) error {
		st.AppliedOpIDs = make(map[string]types.OpReceipt, 300)
		for i := 0; i < 300; i++ {
			k := fmt.Sprintf("op_%03d", i)
			st.AppliedOpIDs[k] = types.OpReceipt{
				Key:        k,
				Status:     "ok",
				RecordedAt: baseTime.Add(-time.Duration(300-i) * time.Second),
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateTx cap: %v", err)
	}
	if len(stCap.AppliedOpIDs) != MaxCollabAppliedOpIDs {
		t.Fatalf("len(AppliedOpIDs) = %d, want %d", len(stCap.AppliedOpIDs), MaxCollabAppliedOpIDs)
	}
	for i := 0; i < 44; i++ {
		k := fmt.Sprintf("op_%03d", i)
		if _, exists := stCap.AppliedOpIDs[k]; exists {
			t.Fatalf("expected oldest key %q evicted", k)
		}
	}
	for i := 44; i < 300; i++ {
		k := fmt.Sprintf("op_%03d", i)
		if _, exists := stCap.AppliedOpIDs[k]; !exists {
			t.Fatalf("expected newest key %q retained", k)
		}
	}

	// Verify persisted disk JSON matches evicted count.
	loaded, err := cs.Load("aud_evict_cap")
	if err != nil {
		t.Fatalf("Load evicted cap: %v", err)
	}
	if len(loaded.AppliedOpIDs) != MaxCollabAppliedOpIDs {
		t.Fatalf("reloaded len(AppliedOpIDs) = %d, want %d", len(loaded.AppliedOpIDs), MaxCollabAppliedOpIDs)
	}
}

func TestCollabStoreConvenienceHelpersUpsertBindingAndCostLedger(t *testing.T) {
	cs := NewCollabStore(t.TempDir())
	boundAt := time.Date(2026, 12, 4, 11, 0, 0, 0, time.UTC)

	if err := cs.UpsertRecipientBinding("aud_helpers", "   ", types.TranscriptRecipientBinding{}); err == nil {
		t.Fatalf("expected error on blank reviewer_alias")
	}

	b1 := types.TranscriptRecipientBinding{
		Identity: types.RecipientIdentity{
			ProviderName:       "openai",
			NormalizedEndpoint: "https://api.openai.com:443/v1",
			RoutingIdentity:    "default",
			CanonicalModelID:   "gpt-5.4",
			Dialect:            "responses",
		},
		TranscriptSHA256:     types.SHA256Hex([]byte("wire-1")),
		TranscriptGeneration: 1,
		BoundAt:              boundAt,
	}
	if err := cs.UpsertRecipientBinding("aud_helpers", "codex-gpt", b1); err != nil {
		t.Fatalf("UpsertRecipientBinding: %v", err)
	}

	snap := types.CostLedgerSnapshot{
		BudgetUSD:    10.0,
		SpentUSD:     2.25,
		ReservedUSD:  0.5,
		UncertainUSD: 0.1,
		Entries: []types.CostEntry{
			{
				ReservationID: "r1",
				AuditID:       "aud_helpers",
				AttemptID:     "att_1",
				ReviewerAlias: "codex-gpt",
				Provider:      "openai",
				Model:         "gpt-5.4",
				Phase:         "round_1",
				ReservedUSD:   1.0,
				ActualUSD:     0.75,
				UsageComplete: true,
				Status:        "settled",
				RecordedAt:    boundAt,
			},
		},
	}
	if err := cs.SaveCostLedger("aud_helpers", snap); err != nil {
		t.Fatalf("SaveCostLedger: %v", err)
	}
	// Mutating caller slice must not affect persisted data.
	snap.Entries[0].Status = "mutated"

	loaded, err := cs.Load("aud_helpers")
	if err != nil {
		t.Fatalf("Load aud_helpers: %v", err)
	}
	if loaded.Revision != 2 {
		t.Fatalf("Revision = %d, want 2", loaded.Revision)
	}
	if !reflect.DeepEqual(loaded.RecipientBindings["codex-gpt"], b1) {
		t.Fatalf("RecipientBindings mismatch:\n got:  %+v\n want: %+v", loaded.RecipientBindings["codex-gpt"], b1)
	}
	if loaded.CostLedger.BudgetUSD != 10.0 || len(loaded.CostLedger.Entries) != 1 || loaded.CostLedger.Entries[0].Status != "settled" {
		t.Fatalf("CostLedger mismatch: %+v", loaded.CostLedger)
	}
}

func TestCollabStoreSymlinkRefusal(t *testing.T) {
	base := t.TempDir()
	sessionsDir := filepath.Join(base, "sessions")
	cs := NewCollabStore(sessionsDir)
	collabDir := filepath.Join(sessionsDir, "collab")
	if err := os.MkdirAll(collabDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	victim := filepath.Join(base, "victim.json")
	rawValid, _ := json.Marshal(persistence.CollabState{
		CollabSchemaVersion: 1,
		AuditID:             "aud_sym",
		Revision:            1,
	})
	if err := os.WriteFile(victim, rawValid, 0o600); err != nil {
		t.Fatalf("write victim: %v", err)
	}

	if err := os.Symlink(victim, filepath.Join(collabDir, "aud_sym.json")); err != nil {
		if runtime.GOOS == "windows" {
			t.Logf("skipping symlink refusal check on Windows without symlink privilege: %v", err)
			return
		}
		t.Fatalf("os.Symlink: %v", err)
	}
	if _, err := cs.Load("aud_sym"); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("Load symlink expected symlink error, got %v", err)
	}
	if _, err := cs.UpdateTx("aud_sym", func(*persistence.CollabState) error { return nil }); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("UpdateTx symlink expected symlink error, got %v", err)
	}
}
