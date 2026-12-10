package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	if _, _, err := cs.FinalizeInterruptedCollab("aud_sym", true); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("FinalizeInterruptedCollab symlink expected symlink error, got %v", err)
	}
}

func TestCollabStorePhase2DeepCloneIsolation(t *testing.T) {
	t.Parallel()
	if cloneCollabState(nil) != nil {
		t.Fatalf("cloneCollabState(nil) must return nil")
	}

	cs := NewCollabStore(t.TempDir())
	t0 := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	cs.now = func() time.Time { return t0 }

	exitZero := 0
	var captured *persistence.CollabState
	st1, err := cs.UpdateTx("aud_phase2_clone", func(st *persistence.CollabState) error {
		captured = st
		st.CollaborationState = types.CollabDiscussionActive
		st.PendingDecisionThreadIDs = []string{"thr_1", "thr_2"}
		st.UnresolvedReason = "awaiting benchmark"
		st.ActiveAttempt = &types.CollabActiveAttempt{
			AttemptID: "att_live_1",
			OwnerPID:  os.Getpid(),
			Kind:      types.CollabAttemptDiscuss,
			ThreadID:  "thr_1",
			TaskID:    "tsk_1",
			StartedAt: t0,
		}
		st.AttemptLog = []types.CollabAttemptRecord{
			{
				AttemptID:   "att_prev",
				Kind:        types.CollabAttemptBaseline,
				Status:      "completed",
				StartedAt:   t0.Add(-time.Minute),
				CompletedAt: t0,
			},
		}
		st.Enrichments = map[string]types.FindingEnrichment{
			"fnd:r1:codex:F-001#1": {
				FindingID: "fnd:r1:codex:F-001#1",
				Lineage: types.FindingLineage{
					CanonicalID:   "fnd:r1:codex:F-001#1",
					RawID:         "F-001",
					DisplayID:     "F-001",
					OriginType:    "reviewer",
					ReviewerAlias: "codex",
					SourceRound:   1,
				},
				Severity:          types.SeverityHigh,
				Category:          types.CategoryReliability,
				RequirementClass:  types.ReqExplicit,
				EvidenceRefs:      []string{"ev_1", "ev_2"},
				AffectedFiles:     []string{"internal/session/collab_store.go"},
				ReproductionSteps: []string{"step 1", "step 2"},
				ValidationState:   types.ValidationConfirmed,
			},
		}
		st.Evidence = []types.EvidenceReference{
			{
				ID:             "ev_1",
				Kind:           types.EvidenceVerifyCommand,
				FindingIDs:     []string{"fnd:r1:codex:F-001#1"},
				Command:        []string{"go", "test", "./..."},
				ExitCode:       &exitZero,
				ServerObserved: true,
				CreatedAt:      t0,
			},
			{
				ID:        "ev_nil_exit",
				Kind:      types.EvidenceFileSpan,
				Path:      "internal/session/collab_store.go",
				CreatedAt: t0,
			},
		}
		st.Threads = []types.DiscussionThread{
			{
				ID:           "thr_1",
				AuditID:      "aud_phase2_clone",
				Topic:        "Crash recovery ownership",
				FindingIDs:   []string{"fnd:r1:codex:F-001#1"},
				Participants: []string{"primary", "codex"},
				Status:       types.ThreadOpen,
				CurrentRound: 1,
				MaxRounds:    4,
				Messages: []types.DiscussionMessage{
					{
						ID:           "msg_1",
						ThreadID:     "thr_1",
						Sequence:     1,
						Round:        1,
						Author:       "codex",
						AuthorType:   "reviewer",
						Stance:       types.StanceClaim,
						Content:      "Need PID check",
						EvidenceRefs: []string{"ev_1"},
						ProposalIDs:  []string{"prop_1"},
						CreatedAt:    t0,
					},
				},
				Summary: &types.ThreadSummary{
					OriginalClaim:        "Need PID check",
					CompetingProposals:   []string{"prop_1"},
					KeyCounterarguments:  []string{"counter_1"},
					VerifiedEvidenceRefs: []string{"ev_1"},
					UnresolvedQuestions:  []string{"q_1"},
					GeneratedAt:          t0,
				},
				CreatedAt: t0,
				UpdatedAt: t0,
			},
		}
		st.Proposals = []types.TechnicalProposal{
			{
				ID:            "prop_1",
				ThreadID:      "thr_1",
				Author:        "primary",
				AuthorType:    "primary",
				Title:         "Atomic PID check",
				Summary:       "Use UpdateTx",
				AffectedFiles: []string{"internal/session/collab_store.go"},
				EvidenceRefs:  []string{"ev_1"},
				Status:        "PROPOSED",
				Revision:      1,
				CreatedAt:     t0,
			},
		}
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateTx phase2 seed: %v", err)
	}

	// Snapshot expected pristine state from direct clone before mutating everything.
	expected := cloneCollabState(st1)

	// Mutate EVERY nested reference field on BOTH returned st1 and captured callback pointer.
	mutateAll := func(s *persistence.CollabState, tag string) {
		s.PendingDecisionThreadIDs[0] = "tampered_" + tag
		s.ActiveAttempt.AttemptID = "tampered_" + tag
		s.ActiveAttempt.OwnerPID = -99
		s.AttemptLog[0].Status = "tampered_" + tag

		enr := s.Enrichments["fnd:r1:codex:F-001#1"]
		enr.EvidenceRefs[0] = "tampered_" + tag
		enr.AffectedFiles[0] = "tampered_" + tag
		enr.ReproductionSteps[0] = "tampered_" + tag
		s.Enrichments["fnd:r1:codex:F-001#1"] = enr
		s.Enrichments["injected_"+tag] = types.FindingEnrichment{FindingID: "injected"}

		s.Evidence[0].FindingIDs[0] = "tampered_" + tag
		s.Evidence[0].Command[0] = "tampered_" + tag
		*s.Evidence[0].ExitCode = 77

		s.Threads[0].FindingIDs[0] = "tampered_" + tag
		s.Threads[0].Participants[0] = "tampered_" + tag
		s.Threads[0].Messages[0].EvidenceRefs[0] = "tampered_" + tag
		s.Threads[0].Messages[0].ProposalIDs[0] = "tampered_" + tag
		s.Threads[0].Summary.OriginalClaim = "tampered_" + tag
		s.Threads[0].Summary.CompetingProposals[0] = "tampered_" + tag
		s.Threads[0].Summary.KeyCounterarguments[0] = "tampered_" + tag
		s.Threads[0].Summary.VerifiedEvidenceRefs[0] = "tampered_" + tag
		s.Threads[0].Summary.UnresolvedQuestions[0] = "tampered_" + tag

		s.Proposals[0].AffectedFiles[0] = "tampered_" + tag
		s.Proposals[0].EvidenceRefs[0] = "tampered_" + tag
	}

	mutateAll(st1, "returned")
	mutateAll(captured, "callback")
	exitZero = 999

	// Both the direct clone (expected) and disk Load must remain completely unaffected.
	loaded, err := cs.Load("aud_phase2_clone")
	if err != nil {
		t.Fatalf("Load aud_phase2_clone: %v", err)
	}
	if !reflect.DeepEqual(loaded, expected) {
		t.Fatalf("deep-clone isolation failed:\n loaded:   %+v\n expected: %+v", loaded, expected)
	}
	if loaded.ActiveAttempt.AttemptID != "att_live_1" ||
		*loaded.Evidence[0].ExitCode != 0 ||
		loaded.Enrichments["fnd:r1:codex:F-001#1"].EvidenceRefs[0] != "ev_1" ||
		loaded.Enrichments["fnd:r1:codex:F-001#1"].AffectedFiles[0] != "internal/session/collab_store.go" ||
		loaded.Enrichments["fnd:r1:codex:F-001#1"].ReproductionSteps[0] != "step 1" ||
		loaded.Threads[0].Messages[0].EvidenceRefs[0] != "ev_1" ||
		loaded.Threads[0].Messages[0].ProposalIDs[0] != "prop_1" ||
		loaded.Threads[0].Summary.CompetingProposals[0] != "prop_1" ||
		loaded.Threads[0].Summary.KeyCounterarguments[0] != "counter_1" ||
		loaded.Threads[0].Summary.VerifiedEvidenceRefs[0] != "ev_1" ||
		loaded.Threads[0].Summary.UnresolvedQuestions[0] != "q_1" ||
		loaded.Proposals[0].AffectedFiles[0] != "internal/session/collab_store.go" ||
		loaded.Proposals[0].EvidenceRefs[0] != "ev_1" {
		t.Fatalf("unexpected mutated field in loaded state: %+v", loaded)
	}
}

func TestCollabStoreFinalizeInterruptedCollabIndependentOfCompletedSession(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	coreStore, err := NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cs := NewCollabStore(sessionsDir)

	t0 := time.Date(2026, 12, 4, 13, 0, 0, 0, time.UTC)
	now := t0
	cs.now = func() time.Time { return now }

	const auditID = "aud_completed_core"

	// Core session is ALREADY JobCompleted; collab recovery must be completely independent.
	if err := coreStore.Save(&persistence.Session{
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		AuditID:       auditID,
		Status:        types.JobCompleted,
		CreatedAt:     t0,
		UpdatedAt:     t0,
	}); err != nil {
		t.Fatalf("coreStore.Save: %v", err)
	}

	// 1. Absent collab dir/file returns (nil, false, os.ErrNotExist) without creating dir or lock.
	if st, changed, err := cs.FinalizeInterruptedCollab(auditID, false); !errors.Is(err, os.ErrNotExist) || st != nil || changed {
		t.Fatalf("FinalizeInterruptedCollab(absent) = (%+v, %v, %v), want (nil, false, os.ErrNotExist)", st, changed, err)
	}
	if _, err := os.Stat(filepath.Join(sessionsDir, "collab")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("FinalizeInterruptedCollab(absent) created collab dir, stat err=%v", err)
	}

	// Ensure dead PID assumption holds on current OS.
	const deadPID = 99999999
	if isProcessAlive(deadPID) {
		t.Fatalf("expected PID %d to be dead on test host", deadPID)
	}

	// 2. Seed collab state with dead-PID discuss attempt + existing thread history.
	seeded, err := cs.UpdateTx(auditID, func(st *persistence.CollabState) error {
		st.CollaborationState = types.CollabDiscussionActive
		st.ActiveAttempt = &types.CollabActiveAttempt{
			AttemptID: "att_dead_discuss",
			OwnerPID:  deadPID,
			Kind:      types.CollabAttemptDiscuss,
			ThreadID:  "thr_main",
			TaskID:    "tsk_7",
			StartedAt: t0,
		}
		st.Threads = []types.DiscussionThread{
			{
				ID:           "thr_main",
				AuditID:      auditID,
				Topic:        "Auth invariant",
				Status:       types.ThreadOpen,
				CurrentRound: 2,
				MaxRounds:    4,
				Messages: []types.DiscussionMessage{
					{
						ID:         "msg_1",
						ThreadID:   "thr_main",
						Sequence:   1,
						Round:      1,
						Author:     "codex",
						AuthorType: "reviewer",
						Stance:     types.StanceClaim,
						Content:    "First committed claim",
						CreatedAt:  t0,
					},
					{
						ID:         "msg_2",
						ThreadID:   "thr_main",
						Sequence:   2,
						Round:      2,
						Author:     "primary",
						AuthorType: "primary",
						Stance:     types.StanceDefend,
						Content:    "Second committed reply",
						CreatedAt:  t0.Add(10 * time.Second),
					},
				},
				CreatedAt: t0,
				UpdatedAt: t0.Add(10 * time.Second),
			},
			{
				ID:           "thr_unrelated",
				AuditID:      auditID,
				Topic:        "Other thread",
				Status:       types.ThreadOpen,
				CurrentRound: 1,
				MaxRounds:    4,
				CreatedAt:    t0,
				UpdatedAt:    t0,
			},
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed collab state: %v", err)
	}
	if seeded.Revision != 1 {
		t.Fatalf("seeded Revision = %d, want 1", seeded.Revision)
	}

	// Absent sibling audit when collab dir ALREADY exists must still not create file or lock.
	if st, changed, err := cs.FinalizeInterruptedCollab("aud_never_created", false); !errors.Is(err, os.ErrNotExist) || st != nil || changed {
		t.Fatalf("FinalizeInterruptedCollab(missing sibling) = (%+v, %v, %v), want (nil, false, os.ErrNotExist)", st, changed, err)
	}
	if _, err := os.Stat(filepath.Join(sessionsDir, "collab", "aud_never_created.lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("FinalizeInterruptedCollab(missing sibling) created lock file, stat err=%v", err)
	}

	// 3. Recover dead-PID attempt cleanly.
	now = t0.Add(2 * time.Minute)
	recovered, changed, err := cs.FinalizeInterruptedCollab(auditID, false)
	if err != nil || !changed || recovered == nil {
		t.Fatalf("FinalizeInterruptedCollab(dead) = (%+v, %v, %v), want changed=true, err=nil", recovered, changed, err)
	}
	if recovered.Revision != 2 {
		t.Fatalf("recovered Revision = %d, want 2", recovered.Revision)
	}
	if recovered.ActiveAttempt != nil {
		t.Fatalf("expected ActiveAttempt cleared, got %+v", recovered.ActiveAttempt)
	}
	if recovered.CollaborationState != types.CollabFailed {
		t.Fatalf("CollaborationState = %q, want %q", recovered.CollaborationState, types.CollabFailed)
	}
	if len(recovered.AttemptLog) != 1 {
		t.Fatalf("len(AttemptLog) = %d, want 1", len(recovered.AttemptLog))
	}
	rec := recovered.AttemptLog[0]
	if rec.AttemptID != "att_dead_discuss" ||
		rec.Kind != types.CollabAttemptDiscuss ||
		rec.ThreadID != "thr_main" ||
		rec.TaskID != "tsk_7" ||
		rec.Status != "interrupted" ||
		rec.Error != "collaboration attempt interrupted: owner process exited unexpectedly" ||
		!rec.StartedAt.Equal(t0) ||
		!rec.CompletedAt.Equal(now) {
		t.Fatalf("unexpected interrupted AttemptLog record: %+v", rec)
	}

	// Verify thread preserved ALL prior messages and appended the interrupted marker.
	thMain := recovered.Threads[0]
	if len(thMain.Messages) != 3 {
		t.Fatalf("len(thr_main.Messages) = %d, want 3", len(thMain.Messages))
	}
	if thMain.Messages[0].ID != "msg_1" || thMain.Messages[0].Content != "First committed claim" ||
		thMain.Messages[1].ID != "msg_2" || thMain.Messages[1].Content != "Second committed reply" {
		t.Fatalf("prior committed messages corrupted: %+v", thMain.Messages[:2])
	}
	marker := thMain.Messages[2]
	if marker.ID != "msg_int_att_dead_discuss" ||
		marker.ThreadID != "thr_main" ||
		marker.Sequence != 3 ||
		marker.Round != 2 ||
		marker.Author != "system" ||
		marker.AuthorType != "system" ||
		marker.Stance != types.StanceSummarize ||
		marker.Content != "previous debate turn interrupted before completion; prior history preserved" ||
		!marker.Interrupted ||
		!marker.CreatedAt.Equal(now) {
		t.Fatalf("unexpected interrupted DiscussionMessage: %+v", marker)
	}
	if len(recovered.Threads[1].Messages) != 0 {
		t.Fatalf("unrelated thread was modified: %+v", recovered.Threads[1])
	}

	// Verify core Session remained JobCompleted untouched.
	coreSess, err := coreStore.Load(auditID)
	if err != nil || coreSess.Status != types.JobCompleted {
		t.Fatalf("core Session changed unexpectedly: sess=%+v err=%v", coreSess, err)
	}

	// 4. Calling FinalizeInterruptedCollab when ActiveAttempt == nil is a clean no-op (no revision bump).
	now = t0.Add(3 * time.Minute)
	noopSt, changed, err := cs.FinalizeInterruptedCollab(auditID, false)
	if err != nil || changed || noopSt == nil {
		t.Fatalf("FinalizeInterruptedCollab(nil active) = (%+v, %v, %v), want changed=false, err=nil", noopSt, changed, err)
	}
	if noopSt.Revision != 2 || !noopSt.UpdatedAt.Equal(t0.Add(2*time.Minute)) || len(noopSt.AttemptLog) != 1 {
		t.Fatalf("no-op FinalizeInterruptedCollab mutated state: rev=%d updated=%v logLen=%d",
			noopSt.Revision, noopSt.UpdatedAt, len(noopSt.AttemptLog))
	}

	// 5. Live PID must remain untouched when force == false, and finalize when force == true.
	now = t0.Add(4 * time.Minute)
	liveClaimed, liveAttemptID, err := cs.ClaimCollabAttempt(auditID, types.CollabAttemptValidate, "", "tsk_val", types.CollabVerificationRunning)
	if err != nil || liveClaimed.Revision != 3 {
		t.Fatalf("ClaimCollabAttempt live: st=%+v err=%v", liveClaimed, err)
	}
	now = t0.Add(5 * time.Minute)
	untouched, changed, err := cs.FinalizeInterruptedCollab(auditID, false)
	if err != nil || changed || untouched == nil {
		t.Fatalf("FinalizeInterruptedCollab(live, force=false) = (%+v, %v, %v), want changed=false, err=nil", untouched, changed, err)
	}
	if untouched.Revision != 3 || untouched.ActiveAttempt == nil || untouched.ActiveAttempt.AttemptID != liveAttemptID || untouched.CollaborationState != types.CollabVerificationRunning {
		t.Fatalf("live attempt was unexpectedly modified: %+v", untouched)
	}

	forced, changed, err := cs.FinalizeInterruptedCollab(auditID, true)
	if err != nil || !changed || forced == nil {
		t.Fatalf("FinalizeInterruptedCollab(live, force=true) = (%+v, %v, %v), want changed=true, err=nil", forced, changed, err)
	}
	if forced.Revision != 4 || forced.ActiveAttempt != nil || forced.CollaborationState != types.CollabFailed {
		t.Fatalf("forced finalization state mismatch: %+v", forced)
	}
	if len(forced.AttemptLog) != 2 || forced.AttemptLog[1].AttemptID != liveAttemptID || forced.AttemptLog[1].Status != "interrupted" {
		t.Fatalf("forced AttemptLog mismatch: %+v", forced.AttemptLog)
	}
	// Non-discuss attempt must NOT add messages to thr_main.
	if len(forced.Threads[0].Messages) != 3 {
		t.Fatalf("non-discuss finalize unexpectedly appended thread message: %+v", forced.Threads[0].Messages)
	}

	// 6. OwnerPID <= 0 is treated as orphaned and recovered even when force == false.
	now = t0.Add(6 * time.Minute)
	_, err = cs.UpdateTx(auditID, func(st *persistence.CollabState) error {
		st.CollaborationState = types.CollabReviewRunning
		st.ActiveAttempt = &types.CollabActiveAttempt{
			AttemptID: "att_zero_pid",
			OwnerPID:  0,
			Kind:      types.CollabAttemptBaseline,
			StartedAt: now,
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed zero PID attempt: %v", err)
	}
	now = t0.Add(7 * time.Minute)
	zeroRec, changed, err := cs.FinalizeInterruptedCollab(auditID, false)
	if err != nil || !changed || zeroRec.ActiveAttempt != nil || zeroRec.CollaborationState != types.CollabFailed {
		t.Fatalf("FinalizeInterruptedCollab(OwnerPID=0) failed: st=%+v changed=%v err=%v", zeroRec, changed, err)
	}
	if got := cs.ActiveLockCount(); got != 0 {
		t.Fatalf("ActiveLockCount = %d, want 0", got)
	}
}

func TestCollabStoreClaimAndReleaseAttemptOwnershipAndRace(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	cs := NewCollabStore(sessionsDir)
	t0 := time.Date(2026, 12, 4, 14, 0, 0, 0, time.UTC)
	now := t0
	cs.now = func() time.Time { return now }

	// Absent audit ReleaseCollabAttempt fails with ErrCollabAttemptMismatch without creating collab dir.
	mutateRan := false
	if _, err := cs.ReleaseCollabAttempt("aud_missing", "att_1", "completed", "", func(*persistence.CollabState) error {
		mutateRan = true
		return nil
	}); !errors.Is(err, ErrCollabAttemptMismatch) {
		t.Fatalf("ReleaseCollabAttempt(absent) err = %v, want ErrCollabAttemptMismatch", err)
	}
	if mutateRan {
		t.Fatalf("ReleaseCollabAttempt(absent) must not invoke mutate")
	}
	if _, err := os.Stat(filepath.Join(sessionsDir, "collab")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ReleaseCollabAttempt(absent) created collab dir, stat err=%v", err)
	}

	const auditID = "aud_attempt_owner"

	// 1. Claim on fresh audit succeeds.
	claimed, attempt1, err := cs.ClaimCollabAttempt(auditID, types.CollabAttemptDiscuss, "thr_1", "", types.CollabDiscussionActive)
	if err != nil {
		t.Fatalf("ClaimCollabAttempt #1: %v", err)
	}
	if !strings.HasPrefix(attempt1, "att_") || claimed.Revision != 1 {
		t.Fatalf("unexpected claim #1: attempt=%q rev=%d", attempt1, claimed.Revision)
	}
	if claimed.ActiveAttempt == nil ||
		claimed.ActiveAttempt.AttemptID != attempt1 ||
		claimed.ActiveAttempt.OwnerPID != os.Getpid() ||
		claimed.ActiveAttempt.Kind != types.CollabAttemptDiscuss ||
		claimed.ActiveAttempt.ThreadID != "thr_1" ||
		claimed.CollaborationState != types.CollabDiscussionActive {
		t.Fatalf("unexpected ActiveAttempt after claim #1: %+v", claimed)
	}

	// 2. Concurrent live ClaimCollabAttempt rejected with ErrCollabAttemptActive.
	if _, _, err := cs.ClaimCollabAttempt(auditID, types.CollabAttemptValidate, "", "", types.CollabVerificationRunning); !errors.Is(err, ErrCollabAttemptActive) {
		t.Fatalf("ClaimCollabAttempt while live err = %v, want ErrCollabAttemptActive", err)
	}

	// 3. ReleaseCollabAttempt with mismatched or empty attemptID rejected with ErrCollabAttemptMismatch (INV-7).
	for _, badAttempt := range []string{"", "   ", "att_wrong_owner"} {
		mutateRan = false
		if _, err := cs.ReleaseCollabAttempt(auditID, badAttempt, "completed", "", func(*persistence.CollabState) error {
			mutateRan = true
			return nil
		}); !errors.Is(err, ErrCollabAttemptMismatch) {
			t.Fatalf("ReleaseCollabAttempt(%q) err = %v, want ErrCollabAttemptMismatch", badAttempt, err)
		}
		if mutateRan {
			t.Fatalf("ReleaseCollabAttempt(%q) must not invoke mutate on mismatch", badAttempt)
		}
	}

	// 4. ReleaseCollabAttempt aborts cleanly if mutate returns an error (including os.ErrNotExist).
	if _, err := cs.ReleaseCollabAttempt(auditID, attempt1, "completed", "", func(*persistence.CollabState) error {
		return os.ErrNotExist
	}); !errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrCollabAttemptMismatch) {
		t.Fatalf("ReleaseCollabAttempt mutate os.ErrNotExist = %v, want os.ErrNotExist without ErrCollabAttemptMismatch", err)
	}
	stillHeld, err := cs.Load(auditID)
	if err != nil || stillHeld.ActiveAttempt == nil || stillHeld.ActiveAttempt.AttemptID != attempt1 || stillHeld.Revision != 1 {
		t.Fatalf("aborted ReleaseCollabAttempt mutated persisted state: st=%+v err=%v", stillHeld, err)
	}

	// 5. Valid ReleaseCollabAttempt atomically appends AttemptLog, clears ActiveAttempt, and applies mutate.
	now = t0.Add(time.Minute)
	released, err := cs.ReleaseCollabAttempt(auditID, attempt1, "completed", "", func(st *persistence.CollabState) error {
		st.CollaborationState = types.CollabFindingsAvailable
		st.Threads = append(st.Threads, types.DiscussionThread{
			ID:           "thr_1",
			AuditID:      auditID,
			Topic:        "Debate topic",
			Status:       types.ThreadOpen,
			CurrentRound: 1,
			MaxRounds:    4,
			Messages: []types.DiscussionMessage{
				{
					ID:         "msg_1",
					ThreadID:   "thr_1",
					Sequence:   1,
					Round:      1,
					Author:     "primary",
					AuthorType: "primary",
					Stance:     types.StancePropose,
					Content:    "Committed turn 1",
					CreatedAt:  now,
				},
			},
			CreatedAt: now,
			UpdatedAt: now,
		})
		return nil
	})
	if err != nil {
		t.Fatalf("ReleaseCollabAttempt valid: %v", err)
	}
	if released.Revision != 2 || released.ActiveAttempt != nil || released.CollaborationState != types.CollabFindingsAvailable {
		t.Fatalf("unexpected state after release: %+v", released)
	}
	if len(released.AttemptLog) != 1 || released.AttemptLog[0].AttemptID != attempt1 || released.AttemptLog[0].Status != "completed" {
		t.Fatalf("unexpected AttemptLog after release: %+v", released.AttemptLog)
	}
	if len(released.Threads) != 1 || len(released.Threads[0].Messages) != 1 {
		t.Fatalf("mutate changes missing after release: %+v", released.Threads)
	}

	// Releasing again when ActiveAttempt == nil must fail with ErrCollabAttemptMismatch.
	if _, err := cs.ReleaseCollabAttempt(auditID, attempt1, "completed", "", nil); !errors.Is(err, ErrCollabAttemptMismatch) {
		t.Fatalf("double ReleaseCollabAttempt err = %v, want ErrCollabAttemptMismatch", err)
	}

	// 6. ClaimCollabAttempt auto-recovers a dead-PID attempt inline before claiming the new attempt!
	const deadPID = 99999999
	if isProcessAlive(deadPID) {
		t.Fatalf("expected PID %d to be dead", deadPID)
	}
	now = t0.Add(2 * time.Minute)
	_, err = cs.UpdateTx(auditID, func(st *persistence.CollabState) error {
		st.CollaborationState = types.CollabDiscussionActive
		st.ActiveAttempt = &types.CollabActiveAttempt{
			AttemptID: "att_stale_dead",
			OwnerPID:  deadPID,
			Kind:      types.CollabAttemptDiscuss,
			ThreadID:  "thr_1",
			StartedAt: now,
		}
		return nil
	})
	if err != nil {
		t.Fatalf("inject dead attempt: %v", err)
	}

	now = t0.Add(3 * time.Minute)
	reclaimed, attempt2, err := cs.ClaimCollabAttempt(auditID, types.CollabAttemptValidate, "", "tsk_verify", types.CollabVerificationRunning)
	if err != nil {
		t.Fatalf("ClaimCollabAttempt auto-recover dead PID: %v", err)
	}
	if reclaimed.Revision != 4 {
		t.Fatalf("auto-recover claim Revision = %d, want 4 (single atomic publish)", reclaimed.Revision)
	}
	if reclaimed.ActiveAttempt == nil || reclaimed.ActiveAttempt.AttemptID != attempt2 || reclaimed.ActiveAttempt.OwnerPID != os.Getpid() {
		t.Fatalf("unexpected ActiveAttempt after auto-recover: %+v", reclaimed.ActiveAttempt)
	}
	if reclaimed.CollaborationState != types.CollabVerificationRunning {
		t.Fatalf("CollaborationState = %q, want %q", reclaimed.CollaborationState, types.CollabVerificationRunning)
	}
	if len(reclaimed.AttemptLog) != 2 ||
		reclaimed.AttemptLog[1].AttemptID != "att_stale_dead" ||
		reclaimed.AttemptLog[1].Status != "interrupted" {
		t.Fatalf("expected inline interrupted log entry for dead attempt, got %+v", reclaimed.AttemptLog)
	}
	if len(reclaimed.Threads[0].Messages) != 2 ||
		reclaimed.Threads[0].Messages[0].ID != "msg_1" ||
		reclaimed.Threads[0].Messages[1].ID != "msg_int_att_stale_dead" ||
		!reclaimed.Threads[0].Messages[1].Interrupted {
		t.Fatalf("expected interrupted marker preserving prior messages, got %+v", reclaimed.Threads[0].Messages)
	}

	// INV-7: Stale worker attempting to release old attempt ID must be rejected without touching attempt2!
	mutateRan = false
	if _, err := cs.ReleaseCollabAttempt(auditID, "att_stale_dead", "completed", "", func(st *persistence.CollabState) error {
		mutateRan = true
		st.CollaborationState = types.CollabVerified
		return nil
	}); !errors.Is(err, ErrCollabAttemptMismatch) {
		t.Fatalf("stale worker ReleaseCollabAttempt err = %v, want ErrCollabAttemptMismatch", err)
	}
	if mutateRan {
		t.Fatalf("stale worker release must never invoke mutate")
	}

	// 7. Concurrent -race stress: release attempt2 with 1 real owner + 8 stale/mismatched workers.
	const staleWorkers = 8
	startRel := make(chan struct{})
	relErrs := make(chan error, staleWorkers+1)
	var relWG sync.WaitGroup
	for i := 0; i < staleWorkers; i++ {
		relWG.Add(1)
		go func(id int) {
			defer relWG.Done()
			<-startRel
			_, rerr := cs.ReleaseCollabAttempt(auditID, fmt.Sprintf("att_wrong_%d", id), "failed", "stale", nil)
			relErrs <- rerr
		}(i)
	}
	relWG.Add(1)
	go func() {
		defer relWG.Done()
		<-startRel
		_, rerr := cs.ReleaseCollabAttempt(auditID, attempt2, "completed", "", func(st *persistence.CollabState) error {
			st.CollaborationState = types.CollabVerified
			return nil
		})
		relErrs <- rerr
	}()
	close(startRel)
	relWG.Wait()
	close(relErrs)

	var relOK, relMismatch int
	for rerr := range relErrs {
		switch {
		case rerr == nil:
			relOK++
		case errors.Is(rerr, ErrCollabAttemptMismatch):
			relMismatch++
		default:
			t.Fatalf("unexpected concurrent ReleaseCollabAttempt error: %v", rerr)
		}
	}
	if relOK != 1 || relMismatch != staleWorkers {
		t.Fatalf("concurrent release: ok=%d mismatch=%d, want 1 and %d", relOK, relMismatch, staleWorkers)
	}

	// 8. Concurrent -race stress: 16 goroutines race ClaimCollabAttempt -> exactly 1 wins, 15 get ErrCollabAttemptActive.
	csRace := NewCollabStore(t.TempDir())
	const claimRacers = 16
	startClaim := make(chan struct{})
	claimErrs := make(chan error, claimRacers)
	var claimWG sync.WaitGroup
	for i := 0; i < claimRacers; i++ {
		claimWG.Add(1)
		go func(id int) {
			defer claimWG.Done()
			<-startClaim
			_, _, cerr := csRace.ClaimCollabAttempt("aud_claim_race", types.CollabAttemptDiscuss, fmt.Sprintf("thr_%d", id), "", types.CollabDiscussionActive)
			claimErrs <- cerr
		}(i)
	}
	close(startClaim)
	claimWG.Wait()
	close(claimErrs)

	var claimOK, claimActive int
	for cerr := range claimErrs {
		switch {
		case cerr == nil:
			claimOK++
		case errors.Is(cerr, ErrCollabAttemptActive):
			claimActive++
		default:
			t.Fatalf("unexpected concurrent ClaimCollabAttempt error: %v", cerr)
		}
	}
	if claimOK != 1 || claimActive != claimRacers-1 {
		t.Fatalf("concurrent claim: ok=%d active=%d, want 1 and %d", claimOK, claimActive, claimRacers-1)
	}
	if got := cs.ActiveLockCount(); got != 0 {
		t.Fatalf("cs.ActiveLockCount = %d, want 0", got)
	}
	if got := csRace.ActiveLockCount(); got != 0 {
		t.Fatalf("csRace.ActiveLockCount = %d, want 0", got)
	}
}

func TestCollabStorePhases3To6DeepCloneIsolation(t *testing.T) {
	t.Parallel()
	cs := NewCollabStore(t.TempDir())
	t0 := time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)
	cs.now = func() time.Time { return t0 }

	exitCode := 0
	var captured *persistence.CollabState
	st1, err := cs.UpdateTx("aud_phases3_6_clone", func(st *persistence.CollabState) error {
		captured = st
		st.ActiveBaselineID = "base_001"
		st.Baselines = []types.AnalysisBaseline{
			{
				ID:                      "base_001",
				NormalizedWorkspacePath: "/repo/app",
				AuditID:                 "aud_phases3_6_clone",
				RequirementsSHA256:      types.SHA256Hex([]byte("req-v1")),
				RequirementsSource:      "PLAN.md",
				WorkspaceSnapshotSHA:    "snap_aaa",
				BaselineDigest:          types.SHA256Hex([]byte("base-v1")),
				Summary:                 "Pre-rationale functional baseline",
				Items: []types.BaselineRequirementItem{
					{
						ID:                  "REQ-1",
						Title:               "Atomic persistence",
						Description:         "All writes are atomic",
						Class:               types.ReqExplicit,
						DerivationRationale: "From spec section 1",
						AcceptanceCriteria:  []string{"AC-1", "AC-2"},
					},
				},
				BusinessRules:        []string{"BR-1", "BR-2"},
				UserJourneys:         []string{"UJ-1"},
				EdgeCases:            []string{"EC-1"},
				FailureScenarios:     []string{"FS-1"},
				ProductOpportunities: []string{"PO-1"},
				CreatedByModel:       "gpt-5.4",
				CreatedByProvider:    "openai",
				CreatedAt:            t0,
			},
		}
		st.Decisions = []types.DecisionRecord{
			{
				ID:                   "dec_001",
				AuditID:              "aud_phases3_6_clone",
				ThreadID:             "thr_1",
				FindingIDs:           []string{"fnd:r1:codex:F-001#1"},
				ProposalIDs:          []string{"prop_1"},
				Outcome:              types.DecisionPartialAccept,
				Rationale:            "Adopt atomic create-if-absent",
				AcceptedRisks:        []string{"risk-1"},
				RejectedAlternatives: []string{"alt-1"},
				SnapshotSHA:          "snap_aaa",
				SupersedesDecisionID: "dec_000",
				Author:               "primary",
				RecordDigest:         types.SHA256Hex([]byte("dec-v1")),
				CreatedAt:            t0,
			},
		}
		st.Tasks = []types.ImprovementTask{
			{
				ID:                     "tsk_001",
				AuditID:                "aud_phases3_6_clone",
				Revision:               2,
				Title:                  "Add standalone baseline store",
				Description:            "Implement F-016",
				DecisionID:             "dec_001",
				FindingIDs:             []string{"fnd:r1:codex:F-001#1"},
				DependsOnTaskIDs:       []string{"tsk_000"},
				AffectedFiles:          []string{"internal/session/baseline_store.go"},
				VerificationMode:       types.TaskVerifyServerCommandAndReview,
				VerifyCommandIDs:       []string{"cmd_go_test"},
				BaselineSnapshotSHA:    "snap_aaa",
				ImplementedSnapshotSHA: "snap_bbb",
				ImplementedFileHashes: map[string]string{
					"internal/session/baseline_store.go": "sha_file_1",
				},
				ReReviewAuditID:        "aud_rereview_1",
				ReReviewRound:          2,
				ReReviewEffectiveModel: "codex-gpt",
				Status:                 types.TaskVerified,
				DriftDetected:          false,
				VerificationProofs: []types.TaskVerificationProof{
					{
						Kind:                   "materialized_command",
						SnapshotSHA:            "snap_bbb",
						TaskRevision:           2,
						EvidenceRefID:          "ev_1",
						CommandID:              "cmd_go_test",
						Command:                []string{"go", "test", "-race", "./internal/session"},
						ExitCode:               &exitCode,
						OutputDigest:           types.SHA256Hex([]byte("ok")),
						ReReviewAuditID:        "aud_rereview_1",
						ReReviewRound:          2,
						ReReviewVerdict:        types.VerdictPass,
						ReReviewEffectiveModel: "codex-gpt",
						ServerObserved:         true,
						Summary:                "all tests passed",
						RecordedAt:             t0,
					},
					{
						Kind:           "snapshot_delta",
						SnapshotSHA:    "snap_bbb",
						TaskRevision:   2,
						ServerObserved: true,
						RecordedAt:     t0,
					},
				},
				History: []types.TaskTransition{
					{
						FromStatus:   types.TaskOpen,
						ToStatus:     types.TaskImplemented,
						TaskRevision: 1,
						Actor:        "primary",
						Reason:       "implemented",
						SnapshotSHA:  "snap_bbb",
						RecordedAt:   t0,
					},
					{
						FromStatus:   types.TaskImplemented,
						ToStatus:     types.TaskVerified,
						TaskRevision: 2,
						Actor:        "server",
						Reason:       "verified",
						SnapshotSHA:  "snap_bbb",
						RecordedAt:   t0,
					},
				},
				CreatedAt: t0,
				UpdatedAt: t0,
			},
		}
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateTx phases 3-6 seed: %v", err)
	}

	expected := cloneCollabState(st1)

	mutatePhases3To6 := func(s *persistence.CollabState, tag string) {
		s.ActiveBaselineID = "tampered_" + tag

		s.Baselines[0].Summary = "tampered_" + tag
		s.Baselines[0].Items[0].Title = "tampered_" + tag
		s.Baselines[0].Items[0].AcceptanceCriteria[0] = "tampered_" + tag
		s.Baselines[0].BusinessRules[0] = "tampered_" + tag
		s.Baselines[0].UserJourneys[0] = "tampered_" + tag
		s.Baselines[0].EdgeCases[0] = "tampered_" + tag
		s.Baselines[0].FailureScenarios[0] = "tampered_" + tag
		s.Baselines[0].ProductOpportunities[0] = "tampered_" + tag

		s.Decisions[0].Rationale = "tampered_" + tag
		s.Decisions[0].FindingIDs[0] = "tampered_" + tag
		s.Decisions[0].ProposalIDs[0] = "tampered_" + tag
		s.Decisions[0].AcceptedRisks[0] = "tampered_" + tag
		s.Decisions[0].RejectedAlternatives[0] = "tampered_" + tag

		s.Tasks[0].Title = "tampered_" + tag
		s.Tasks[0].FindingIDs[0] = "tampered_" + tag
		s.Tasks[0].DependsOnTaskIDs[0] = "tampered_" + tag
		s.Tasks[0].AffectedFiles[0] = "tampered_" + tag
		s.Tasks[0].VerifyCommandIDs[0] = "tampered_" + tag
		s.Tasks[0].ImplementedFileHashes["internal/session/baseline_store.go"] = "tampered_" + tag
		s.Tasks[0].ImplementedFileHashes["injected_"+tag] = "bad"
		s.Tasks[0].VerificationProofs[0].Command[0] = "tampered_" + tag
		*s.Tasks[0].VerificationProofs[0].ExitCode = 42
		s.Tasks[0].History[0].Reason = "tampered_" + tag
	}

	mutatePhases3To6(st1, "returned")
	mutatePhases3To6(captured, "callback")
	exitCode = 999

	loaded, err := cs.Load("aud_phases3_6_clone")
	if err != nil {
		t.Fatalf("Load aud_phases3_6_clone: %v", err)
	}
	if !reflect.DeepEqual(loaded, expected) {
		t.Fatalf("phases 3-6 deep-clone isolation failed:\n loaded:   %+v\n expected: %+v", loaded, expected)
	}

	if loaded.ActiveBaselineID != "base_001" ||
		loaded.Baselines[0].Items[0].AcceptanceCriteria[0] != "AC-1" ||
		loaded.Baselines[0].BusinessRules[0] != "BR-1" ||
		loaded.Baselines[0].UserJourneys[0] != "UJ-1" ||
		loaded.Baselines[0].EdgeCases[0] != "EC-1" ||
		loaded.Baselines[0].FailureScenarios[0] != "FS-1" ||
		loaded.Baselines[0].ProductOpportunities[0] != "PO-1" ||
		loaded.Decisions[0].FindingIDs[0] != "fnd:r1:codex:F-001#1" ||
		loaded.Decisions[0].ProposalIDs[0] != "prop_1" ||
		loaded.Decisions[0].AcceptedRisks[0] != "risk-1" ||
		loaded.Decisions[0].RejectedAlternatives[0] != "alt-1" ||
		loaded.Tasks[0].FindingIDs[0] != "fnd:r1:codex:F-001#1" ||
		loaded.Tasks[0].DependsOnTaskIDs[0] != "tsk_000" ||
		loaded.Tasks[0].AffectedFiles[0] != "internal/session/baseline_store.go" ||
		loaded.Tasks[0].VerifyCommandIDs[0] != "cmd_go_test" ||
		loaded.Tasks[0].ImplementedFileHashes["internal/session/baseline_store.go"] != "sha_file_1" ||
		len(loaded.Tasks[0].ImplementedFileHashes) != 1 ||
		loaded.Tasks[0].VerificationProofs[0].Command[0] != "go" ||
		loaded.Tasks[0].VerificationProofs[0].ExitCode == nil ||
		*loaded.Tasks[0].VerificationProofs[0].ExitCode != 0 ||
		loaded.Tasks[0].VerificationProofs[1].ExitCode != nil ||
		loaded.Tasks[0].History[0].Reason != "implemented" {
		t.Fatalf("unexpected mutated Phases 3-6 field in loaded state: %+v", loaded)
	}

	// Verify cloning preserves empty non-nil slices vs nil cleanly.
	emptySrc := &persistence.CollabState{
		CollabSchemaVersion: persistence.CurrentCollabSchemaVersion,
		AuditID:             "aud_empty_slices",
		Baselines:           []types.AnalysisBaseline{},
		Decisions:           []types.DecisionRecord{},
		Tasks:               []types.ImprovementTask{},
	}
	emptyClone := cloneCollabState(emptySrc)
	if !reflect.DeepEqual(emptyClone, emptySrc) {
		t.Fatalf("empty slice preservation mismatch:\n got:  %+v\n want: %+v", emptyClone, emptySrc)
	}
}

func TestCollabStoreBudgetCeilingAndOperationCaps(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	cs := NewCollabStore(sessionsDir)
	t0 := time.Date(2026, 12, 4, 18, 0, 0, 0, time.UTC)
	cs.now = func() time.Time { return t0 }

	const auditID = "aud_budget_caps"

	// Non-positive and non-finite EnsureBudgetCeiling must be no-ops without creating collab dir.
	for _, bad := range []float64{0, -1.5, math.NaN(), math.Inf(1), math.Inf(-1)} {
		if err := cs.EnsureBudgetCeiling(auditID, bad); err != nil {
			t.Fatalf("EnsureBudgetCeiling(%v) unexpected err: %v", bad, err)
		}
	}
	if _, err := os.Stat(filepath.Join(sessionsDir, "collab")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no-op EnsureBudgetCeiling must not create collab dir, stat err=%v", err)
	}

	// Initialize positive ceiling.
	if err := cs.EnsureBudgetCeiling(auditID, 10.0); err != nil {
		t.Fatalf("EnsureBudgetCeiling(10.0): %v", err)
	}
	st1, err := cs.Load(auditID)
	if err != nil {
		t.Fatalf("Load after EnsureBudgetCeiling: %v", err)
	}
	if st1.CostLedger.BudgetUSD != 10.0 || st1.Revision != 1 {
		t.Fatalf("unexpected initial ceiling: budget=%v rev=%d", st1.CostLedger.BudgetUSD, st1.Revision)
	}

	// Higher or lower EnsureBudgetCeiling must neither raise nor lower stored positive ceiling (no-op).
	if err := cs.EnsureBudgetCeiling(auditID, 25.0); err != nil {
		t.Fatalf("EnsureBudgetCeiling(25.0): %v", err)
	}
	if err := cs.EnsureBudgetCeiling(auditID, 4.0); err != nil {
		t.Fatalf("EnsureBudgetCeiling(4.0): %v", err)
	}
	st2, err := cs.Load(auditID)
	if err != nil {
		t.Fatalf("Load after subsequent EnsureBudgetCeiling: %v", err)
	}
	if st2.CostLedger.BudgetUSD != 10.0 || st2.Revision != 1 {
		t.Fatalf("EnsureBudgetCeiling modified existing ceiling or rev: budget=%v rev=%d", st2.CostLedger.BudgetUSD, st2.Revision)
	}

	// Validation errors on ReserveBudget.
	for _, bad := range []float64{-0.01, math.NaN(), math.Inf(1), math.Inf(-1)} {
		if _, _, err := cs.ReserveBudget(auditID, 0, false, types.CostEntry{Provider: "openai", Model: "gpt-5", ReservedUSD: bad}); err == nil {
			t.Fatalf("ReserveBudget(ReservedUSD=%v) expected error", bad)
		}
	}
	for _, badOp := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if _, _, err := cs.ReserveBudget(auditID, badOp, false, types.CostEntry{Provider: "openai", Model: "gpt-5", ReservedUSD: 1.0}); err == nil {
			t.Fatalf("ReserveBudget(operationBudgetUSD=%v) expected error", badOp)
		}
	}

	// Reserve 6.0 USD with a HIGHER operation cap (50.0): stored ceiling must stay 10.0.
	res1, snap1, err := cs.ReserveBudget(auditID, 50.0, false, types.CostEntry{
		Provider:    "openai",
		Model:       "gpt-5",
		ReservedUSD: 6.0,
	})
	if err != nil {
		t.Fatalf("ReserveBudget #1: %v", err)
	}
	if !strings.HasPrefix(res1.ReservationID, "res_") || len(res1.ReservationID) != 16 {
		t.Fatalf("generated ReservationID = %q, want res_<12hex>", res1.ReservationID)
	}
	if res1.AuditID != auditID || res1.OwnerPID != os.Getpid() || res1.Status != "reserved" || !res1.RecordedAt.Equal(t0) {
		t.Fatalf("unexpected reserved entry #1: %+v", res1)
	}
	if snap1.BudgetUSD != 10.0 || snap1.ReservedUSD != 6.0 {
		t.Fatalf("unexpected snap1: %+v", snap1)
	}

	// Higher operation cap (50.0) cannot bypass stored ceiling (10.0): 6.0 + 5.0 = 11.0 > 10.0.
	if _, _, err := cs.ReserveBudget(auditID, 50.0, false, types.CostEntry{
		Provider:    "openai",
		Model:       "gpt-5",
		ReservedUSD: 5.0,
	}); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("ReserveBudget exceeding stored ceiling with higher op cap err = %v, want ErrBudgetExceeded", err)
	}

	// Lower operation cap (7.0) restricts this operation (6.0 + 2.0 = 8.0 > 7.0) WITHOUT lowering stored ceiling (10.0).
	if _, _, err := cs.ReserveBudget(auditID, 7.0, false, types.CostEntry{
		Provider:    "openai",
		Model:       "gpt-5",
		ReservedUSD: 2.0,
	}); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("ReserveBudget exceeding lower op cap err = %v, want ErrBudgetExceeded", err)
	}

	// Subsequent operation without lower cap still sees full stored ceiling (10.0): 6.0 + 3.5 = 9.5 <= 10.0.
	// Also verify colliding explicit ReservationID is replaced with a unique generated ID.
	res2, snap2, err := cs.ReserveBudget(auditID, 0, false, types.CostEntry{
		ReservationID: res1.ReservationID,
		Provider:      "anthropic",
		Model:         "claude",
		ReservedUSD:   3.5,
	})
	if err != nil {
		t.Fatalf("ReserveBudget #2: %v", err)
	}
	if res2.ReservationID == res1.ReservationID || !strings.HasPrefix(res2.ReservationID, "res_") {
		t.Fatalf("colliding ReservationID not regenerated uniquely: got=%q existing=%q", res2.ReservationID, res1.ReservationID)
	}
	if snap2.BudgetUSD != 10.0 || math.Abs(snap2.ReservedUSD-9.5) > 1e-9 {
		t.Fatalf("unexpected snap2: %+v", snap2)
	}

	// When stored ceiling is initially 0, ReserveBudget initializes it from operationBudgetUSD.
	const unseededAudit = "aud_unseeded_budget"
	_, snapUnseeded, err := cs.ReserveBudget(unseededAudit, 4.25, false, types.CostEntry{
		Provider:    "openai",
		Model:       "gpt-5",
		ReservedUSD: 1.25,
	})
	if err != nil {
		t.Fatalf("ReserveBudget unseeded: %v", err)
	}
	if snapUnseeded.BudgetUSD != 4.25 || snapUnseeded.ReservedUSD != 1.25 {
		t.Fatalf("unexpected unseeded snap: %+v", snapUnseeded)
	}
	if got := cs.ActiveLockCount(); got != 0 {
		t.Fatalf("ActiveLockCount = %d, want 0", got)
	}
}

func TestCollabStoreConcurrentReserveBudgetContention(t *testing.T) {
	t.Parallel()
	cs := NewCollabStore(t.TempDir())
	const auditID = "aud_budget_race"
	const ceiling = 1.0
	const perReserve = 0.15 // max 6 reservations = 0.90 <= 1.00; 7th = 1.05 > 1.00
	const workers = 20

	if err := cs.EnsureBudgetCeiling(auditID, ceiling); err != nil {
		t.Fatalf("EnsureBudgetCeiling: %v", err)
	}

	start := make(chan struct{})
	type reserveOutcome struct {
		entry types.CostEntry
		err   error
	}
	results := make(chan reserveOutcome, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start
			ent, _, err := cs.ReserveBudget(auditID, ceiling, false, types.CostEntry{
				ReviewerAlias: fmt.Sprintf("rev_%02d", id),
				Provider:      "openai",
				Model:         "gpt-5",
				ReservedUSD:   perReserve,
			})
			results <- reserveOutcome{entry: ent, err: err}
		}(i)
	}
	close(start)
	wg.Wait()
	close(results)

	var okCount, exceededCount int
	seenIDs := map[string]struct{}{}
	for res := range results {
		switch {
		case res.err == nil:
			okCount++
			if _, dup := seenIDs[res.entry.ReservationID]; dup {
				t.Fatalf("duplicate ReservationID %q under concurrent ReserveBudget", res.entry.ReservationID)
			}
			seenIDs[res.entry.ReservationID] = struct{}{}
		case errors.Is(res.err, ErrBudgetExceeded):
			exceededCount++
		default:
			t.Fatalf("unexpected concurrent ReserveBudget error: %v", res.err)
		}
	}
	if okCount != 6 || exceededCount != workers-6 {
		t.Fatalf("concurrent ReserveBudget: ok=%d exceeded=%d, want 6 and %d", okCount, exceededCount, workers-6)
	}

	snap, err := cs.LoadCostLedger(auditID)
	if err != nil {
		t.Fatalf("LoadCostLedger: %v", err)
	}
	if len(snap.Entries) != 6 {
		t.Fatalf("len(Entries) = %d, want 6", len(snap.Entries))
	}
	if snap.ReservedUSD > ceiling+1e-12 || math.Abs(snap.ReservedUSD-0.90) > 1e-9 {
		t.Fatalf("ReservedUSD = %v, want 0.90 (never > ceiling %v)", snap.ReservedUSD, ceiling)
	}
	if got := cs.ActiveLockCount(); got != 0 {
		t.Fatalf("ActiveLockCount = %d, want 0", got)
	}
}

func TestCollabStoreSettleMarkUncertainAndReleaseBudget(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	cs := NewCollabStore(sessionsDir)
	const auditID = "aud_budget_lifecycle"

	// Absent LoadCostLedger, SettleBudget, MarkBudgetUncertain, ReleaseBudget must not create orphan dir.
	emptySnap, err := cs.LoadCostLedger(auditID)
	if err != nil || emptySnap.BudgetUSD != 0 || len(emptySnap.Entries) != 0 {
		t.Fatalf("LoadCostLedger(absent) = (%+v, %v), want zero nil", emptySnap, err)
	}
	if _, _, err := cs.SettleBudget(auditID, "res_missing", 0.5, true, false); !errors.Is(err, ErrBudgetReservationNotFound) {
		t.Fatalf("SettleBudget(absent) err = %v, want ErrBudgetReservationNotFound", err)
	}
	if snap, err := cs.MarkBudgetUncertain(auditID, "res_missing"); err != nil || snap.UncertainUSD != 0 {
		t.Fatalf("MarkBudgetUncertain(absent) = (%+v, %v), want zero nil", snap, err)
	}
	if snap, err := cs.ReleaseBudget(auditID, "res_missing"); err != nil || snap.ReservedUSD != 0 {
		t.Fatalf("ReleaseBudget(absent) = (%+v, %v), want zero nil", snap, err)
	}
	if _, err := os.Stat(filepath.Join(sessionsDir, "collab")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("absent budget calls must not create collab dir, stat err=%v", err)
	}

	// Uncapped audit with enforceBound=false allows settling above reserved without bound violation.
	rUncapped, _, err := cs.ReserveBudget(auditID, 0, false, types.CostEntry{
		Provider:    "openai",
		Model:       "gpt-5",
		ReservedUSD: 0.30,
	})
	if err != nil {
		t.Fatalf("ReserveBudget uncapped: %v", err)
	}
	snapSettled, violated, err := cs.SettleBudget(auditID, rUncapped.ReservationID, 0.45, true, false)
	if err != nil || violated {
		t.Fatalf("SettleBudget(enforceBound=false) = (%+v, %v, %v), want violated=false err=nil", snapSettled, violated, err)
	}
	if snapSettled.BoundViolated || snapSettled.ReservedUSD != 0 || math.Abs(snapSettled.SpentUSD-0.45) > 1e-9 {
		t.Fatalf("unexpected uncapped settled snap: %+v", snapSettled)
	}
	// Settling already-settled reservation fails closed; Mark/Release are idempotent no-ops.
	if _, _, err := cs.SettleBudget(auditID, rUncapped.ReservationID, 0.1, true, false); err == nil {
		t.Fatalf("double SettleBudget expected error")
	}
	if snapNoop, err := cs.MarkBudgetUncertain(auditID, rUncapped.ReservationID); err != nil || snapNoop.UncertainUSD != 0 {
		t.Fatalf("MarkBudgetUncertain on settled = (%+v, %v)", snapNoop, err)
	}
	if snapNoop, err := cs.ReleaseBudget(auditID, rUncapped.ReservationID); err != nil || snapNoop.SpentUSD != 0.45 {
		t.Fatalf("ReleaseBudget on settled = (%+v, %v)", snapNoop, err)
	}

	// ReleaseBudget frees reserved headroom cleanly and is idempotent.
	rRel, _, err := cs.ReserveBudget(auditID, 0, false, types.CostEntry{Provider: "openai", Model: "gpt-5", ReservedUSD: 1.10})
	if err != nil {
		t.Fatalf("ReserveBudget for release: %v", err)
	}
	snapRel, err := cs.ReleaseBudget(auditID, rRel.ReservationID)
	if err != nil || snapRel.ReservedUSD != 0 || snapRel.Entries[1].Status != "released" {
		t.Fatalf("ReleaseBudget = (%+v, %v)", snapRel, err)
	}
	if snapRel2, err := cs.ReleaseBudget(auditID, rRel.ReservationID); err != nil || snapRel2.ReservedUSD != 0 {
		t.Fatalf("idempotent ReleaseBudget = (%+v, %v)", snapRel2, err)
	}

	// MarkBudgetUncertain transitions reserved -> uncertain cleanly and is idempotent.
	rUnc, _, err := cs.ReserveBudget(auditID, 0, false, types.CostEntry{Provider: "anthropic", Model: "claude", ReservedUSD: 0.75})
	if err != nil {
		t.Fatalf("ReserveBudget for uncertain: %v", err)
	}
	snapUnc, err := cs.MarkBudgetUncertain(auditID, rUnc.ReservationID)
	if err != nil || snapUnc.ReservedUSD != 0 || math.Abs(snapUnc.UncertainUSD-0.75) > 1e-9 || snapUnc.Entries[2].UncertainUSD != 0.75 {
		t.Fatalf("MarkBudgetUncertain = (%+v, %v)", snapUnc, err)
	}
	if snapUnc2, err := cs.MarkBudgetUncertain(auditID, rUnc.ReservationID); err != nil || math.Abs(snapUnc2.UncertainUSD-0.75) > 1e-9 {
		t.Fatalf("idempotent MarkBudgetUncertain = (%+v, %v)", snapUnc2, err)
	}

	// Bound violation on SettleBudget durably persists BoundViolated=true and blocks subsequent ReserveBudget.
	if err := cs.EnsureBudgetCeiling(auditID, 10.0); err != nil {
		t.Fatalf("EnsureBudgetCeiling: %v", err)
	}
	rBound, _, err := cs.ReserveBudget(auditID, 10.0, false, types.CostEntry{Provider: "openai", Model: "gpt-5", ReservedUSD: 1.0})
	if err != nil {
		t.Fatalf("ReserveBudget for bound test: %v", err)
	}
	snapViolated, violated, err := cs.SettleBudget(auditID, rBound.ReservationID, 1.50, true, false)
	if err != nil || !violated {
		t.Fatalf("SettleBudget bound violation = (%+v, %v, %v), want violated=true err=nil", snapViolated, violated, err)
	}
	if !snapViolated.BoundViolated || snapViolated.BoundViolationReason == "" || snapViolated.Entries[3].Status != "bound_violated" || !snapViolated.Entries[3].BoundViolated {
		t.Fatalf("bound violation metadata missing: %+v", snapViolated)
	}
	// Reload from disk to verify durable persistence.
	reloaded, err := cs.LoadCostLedger(auditID)
	if err != nil || !reloaded.BoundViolated || reloaded.Entries[3].Status != "bound_violated" {
		t.Fatalf("reloaded BoundViolated mismatch: %+v err=%v", reloaded, err)
	}
	// Subsequent ReserveBudget must fail closed with ErrBudgetBoundViolated.
	if _, _, err := cs.ReserveBudget(auditID, 10.0, false, types.CostEntry{Provider: "openai", Model: "gpt-5", ReservedUSD: 0.10}); !errors.Is(err, ErrBudgetBoundViolated) {
		t.Fatalf("ReserveBudget after bound violation err = %v, want ErrBudgetBoundViolated", err)
	}
	// Also verify enforceBound=true triggers bound violation even when BudgetUSD == 0.
	const uncappedEnforced = "aud_budget_enforce_uncapped"
	rEnf, _, err := cs.ReserveBudget(uncappedEnforced, 0, false, types.CostEntry{Provider: "openai", Model: "gpt-5", ReservedUSD: 0.50})
	if err != nil {
		t.Fatalf("ReserveBudget uncapped enforced: %v", err)
	}
	snapEnf, violated, err := cs.SettleBudget(uncappedEnforced, rEnf.ReservationID, 0.75, true, true)
	if err != nil || !violated || !snapEnf.BoundViolated {
		t.Fatalf("SettleBudget(enforceBound=true, BudgetUSD=0) = (%+v, %v, %v)", snapEnf, violated, err)
	}
	if _, _, err := cs.ReserveBudget(uncappedEnforced, 0, false, types.CostEntry{Provider: "openai", Model: "gpt-5", ReservedUSD: 0.10}); !errors.Is(err, ErrBudgetBoundViolated) {
		t.Fatalf("ReserveBudget after uncapped enforceBound violation err = %v, want ErrBudgetBoundViolated", err)
	}
	if got := cs.ActiveLockCount(); got != 0 {
		t.Fatalf("ActiveLockCount = %d, want 0", got)
	}
}

func TestCollabStoreRecoverInterruptedBudgetAndAttemptIntegration(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	cs := NewCollabStore(sessionsDir)
	t0 := time.Date(2026, 12, 4, 19, 0, 0, 0, time.UTC)
	cs.now = func() time.Time { return t0 }

	const livePID = 4242
	const deadPID = 9999
	aliveSet := map[int]bool{livePID: true}
	cs.pidAlive = func(pid int) bool { return aliveSet[pid] }
	cs.currentPID = func() int { return livePID }

	// 1. Absent audit RecoverInterruptedBudget returns (nil, false, os.ErrNotExist) without creating dir/lock.
	if st, changed, err := cs.RecoverInterruptedBudget("aud_budget_missing", false, ""); !errors.Is(err, os.ErrNotExist) || st != nil || changed {
		t.Fatalf("RecoverInterruptedBudget(absent) = (%+v, %v, %v), want (nil, false, os.ErrNotExist)", st, changed, err)
	}
	if _, err := os.Stat(filepath.Join(sessionsDir, "collab")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("RecoverInterruptedBudget(absent) created collab dir, stat err=%v", err)
	}

	// 2. Core reviewer rounds with ActiveAttempt == nil: live-PID vs dead-PID vs zero-PID reservations.
	const auditCore = "aud_recover_core"
	if err := cs.EnsureBudgetCeiling(auditCore, 10.0); err != nil {
		t.Fatalf("EnsureBudgetCeiling: %v", err)
	}
	resLive, _, err := cs.ReserveBudget(auditCore, 10.0, false, types.CostEntry{
		AttemptID:   "att_live_core",
		OwnerPID:    livePID,
		Provider:    "openai",
		Model:       "gpt-5",
		ReservedUSD: 2.0,
	})
	if err != nil {
		t.Fatalf("ReserveBudget live: %v", err)
	}
	resDead, _, err := cs.ReserveBudget(auditCore, 10.0, false, types.CostEntry{
		AttemptID:   "att_dead_core",
		OwnerPID:    deadPID,
		Provider:    "anthropic",
		Model:       "claude",
		ReservedUSD: 1.5,
	})
	if err != nil {
		t.Fatalf("ReserveBudget dead: %v", err)
	}
	// Inject a legacy/zero OwnerPID reservation directly to verify OwnerPID <= 0 is also recovered.
	_, err = cs.UpdateTx(auditCore, func(st *persistence.CollabState) error {
		st.CostLedger.ReservedUSD += 0.5
		st.CostLedger.Entries = append(st.CostLedger.Entries, types.CostEntry{
			ReservationID: "res_zero_pid",
			AuditID:       auditCore,
			AttemptID:     "att_zero_core",
			OwnerPID:      0,
			Provider:      "google",
			Model:         "gemini",
			ReservedUSD:   0.5,
			Status:        "reserved",
			RecordedAt:    t0,
		})
		return nil
	})
	if err != nil {
		t.Fatalf("inject zero PID reservation: %v", err)
	}

	// FinalizeInterruptedCollab with ActiveAttempt == nil must recover dead/zero PID reservations
	// while keeping live-PID reservation intact and leaving CollaborationState unchanged.
	stFinCore, changed, err := cs.FinalizeInterruptedCollab(auditCore, false)
	if err != nil || !changed || stFinCore == nil {
		t.Fatalf("FinalizeInterruptedCollab(nil active, dead budget) = (%+v, %v, %v), want changed=true", stFinCore, changed, err)
	}
	if stFinCore.CollaborationState != "" {
		t.Fatalf("CollaborationState unexpectedly mutated when ActiveAttempt==nil: %q", stFinCore.CollaborationState)
	}
	if math.Abs(stFinCore.CostLedger.ReservedUSD-2.0) > 1e-9 || math.Abs(stFinCore.CostLedger.UncertainUSD-2.0) > 1e-9 {
		t.Fatalf("unexpected ledger totals after dead recovery: %+v", stFinCore.CostLedger)
	}
	if stFinCore.CostLedger.Entries[0].Status != "reserved" ||
		stFinCore.CostLedger.Entries[1].Status != "uncertain" || stFinCore.CostLedger.Entries[1].UncertainUSD != 1.5 ||
		stFinCore.CostLedger.Entries[2].Status != "uncertain" || stFinCore.CostLedger.Entries[2].UncertainUSD != 0.5 {
		t.Fatalf("unexpected entry statuses after FinalizeInterruptedCollab: %+v", stFinCore.CostLedger.Entries)
	}

	// Repeating RecoverInterruptedBudget with no matching dead/target reservations must be a clean no-op (no rev bump).
	revBefore := stFinCore.Revision
	stNoop, changed, err := cs.RecoverInterruptedBudget(auditCore, false, "att_unrelated")
	if err != nil || changed || stNoop.Revision != revBefore {
		t.Fatalf("RecoverInterruptedBudget no-op = (rev=%d, changed=%v, err=%v), want rev=%d changed=false",
			stNoop.Revision, changed, err, revBefore)
	}

	// Live-PID reservation must still settle cleanly!
	settledLive, violated, err := cs.SettleBudget(auditCore, resLive.ReservationID, 1.25, true, true)
	if err != nil || violated || settledLive.ReservedUSD != 0 || math.Abs(settledLive.SpentUSD-1.25) > 1e-9 {
		t.Fatalf("SettleBudget live after dead recovery = (%+v, %v, %v)", settledLive, violated, err)
	}
	_ = resDead

	// Verify targetAttemptID and force=true on RecoverInterruptedBudget.
	resTarget, _, err := cs.ReserveBudget(auditCore, 10.0, false, types.CostEntry{
		AttemptID:   "att_target_match",
		OwnerPID:    livePID,
		Provider:    "openai",
		Model:       "gpt-5",
		ReservedUSD: 0.8,
	})
	if err != nil {
		t.Fatalf("ReserveBudget target: %v", err)
	}
	resKeep, _, err := cs.ReserveBudget(auditCore, 10.0, false, types.CostEntry{
		AttemptID:   "att_keep_live",
		OwnerPID:    livePID,
		Provider:    "openai",
		Model:       "gpt-5",
		ReservedUSD: 0.6,
	})
	if err != nil {
		t.Fatalf("ReserveBudget keep: %v", err)
	}
	stTarget, changed, err := cs.RecoverInterruptedBudget(auditCore, false, "att_target_match")
	if err != nil || !changed {
		t.Fatalf("RecoverInterruptedBudget(target) = (%+v, %v, %v)", stTarget, changed, err)
	}
	for _, e := range stTarget.CostLedger.Entries {
		if e.ReservationID == resTarget.ReservationID && e.Status != "uncertain" {
			t.Fatalf("target attempt reservation was not recovered: %+v", e)
		}
		if e.ReservationID == resKeep.ReservationID && e.Status != "reserved" {
			t.Fatalf("unrelated live reservation was wrongly recovered: %+v", e)
		}
	}
	stForce, changed, err := cs.RecoverInterruptedBudget(auditCore, true, "")
	if err != nil || !changed || stForce.CostLedger.ReservedUSD != 0 {
		t.Fatalf("RecoverInterruptedBudget(force=true) = (%+v, %v, %v)", stForce, changed, err)
	}

	// 3. FinalizeInterruptedCollab with dead ActiveAttempt recovers matching attempt reservation
	// in the SAME atomic transaction while preserving unrelated live-PID reservation.
	const auditCollab = "aud_recover_collab"
	_, err = cs.UpdateTx(auditCollab, func(st *persistence.CollabState) error {
		st.CollaborationState = types.CollabDiscussionActive
		st.ActiveAttempt = &types.CollabActiveAttempt{
			AttemptID: "att_collab_dead",
			OwnerPID:  deadPID,
			Kind:      types.CollabAttemptDiscuss,
			StartedAt: t0,
		}
		st.CostLedger = types.CostLedgerSnapshot{
			BudgetUSD:   10.0,
			ReservedUSD: 3.0,
			Entries: []types.CostEntry{
				{
					ReservationID: "res_match_attempt",
					AuditID:       auditCollab,
					AttemptID:     "att_collab_dead",
					OwnerPID:      livePID, // matched via AttemptID even if PID differs
					Provider:      "openai",
					Model:         "gpt-5",
					ReservedUSD:   1.2,
					Status:        "reserved",
					RecordedAt:    t0,
				},
				{
					ReservationID: "res_other_live",
					AuditID:       auditCollab,
					AttemptID:     "att_other_live",
					OwnerPID:      livePID,
					Provider:      "anthropic",
					Model:         "claude",
					ReservedUSD:   1.8,
					Status:        "reserved",
					RecordedAt:    t0,
				},
			},
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed auditCollab: %v", err)
	}
	finCollab, changed, err := cs.FinalizeInterruptedCollab(auditCollab, false)
	if err != nil || !changed || finCollab.Revision != 2 || finCollab.ActiveAttempt != nil || finCollab.CollaborationState != types.CollabFailed {
		t.Fatalf("FinalizeInterruptedCollab atomic mismatch: st=%+v changed=%v err=%v", finCollab, changed, err)
	}
	if math.Abs(finCollab.CostLedger.ReservedUSD-1.8) > 1e-9 || math.Abs(finCollab.CostLedger.UncertainUSD-1.2) > 1e-9 {
		t.Fatalf("unexpected ledger after FinalizeInterruptedCollab: %+v", finCollab.CostLedger)
	}
	if finCollab.CostLedger.Entries[0].Status != "uncertain" || finCollab.CostLedger.Entries[1].Status != "reserved" {
		t.Fatalf("unexpected entries after FinalizeInterruptedCollab: %+v", finCollab.CostLedger.Entries)
	}

	// 4. ClaimCollabAttempt finalizing a dead prior ActiveAttempt inline ALSO recovers its reservations atomically.
	const auditClaim = "aud_claim_recover_budget"
	_, err = cs.UpdateTx(auditClaim, func(st *persistence.CollabState) error {
		st.CollaborationState = types.CollabVerificationRunning
		st.ActiveAttempt = &types.CollabActiveAttempt{
			AttemptID: "att_prior_dead",
			OwnerPID:  deadPID,
			Kind:      types.CollabAttemptValidate,
			StartedAt: t0,
		}
		st.CostLedger = types.CostLedgerSnapshot{
			BudgetUSD:   10.0,
			ReservedUSD: 2.5,
			Entries: []types.CostEntry{
				{
					ReservationID: "res_prior_dead",
					AuditID:       auditClaim,
					AttemptID:     "att_prior_dead",
					OwnerPID:      deadPID,
					Provider:      "openai",
					Model:         "gpt-5",
					ReservedUSD:   2.5,
					Status:        "reserved",
					RecordedAt:    t0,
				},
			},
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed auditClaim: %v", err)
	}
	claimed, newAttemptID, err := cs.ClaimCollabAttempt(auditClaim, types.CollabAttemptDiscuss, "thr_1", "", types.CollabDiscussionActive)
	if err != nil {
		t.Fatalf("ClaimCollabAttempt inline recovery: %v", err)
	}
	if claimed.Revision != 2 || claimed.ActiveAttempt == nil || claimed.ActiveAttempt.AttemptID != newAttemptID {
		t.Fatalf("unexpected ClaimCollabAttempt state: %+v", claimed)
	}
	if claimed.CostLedger.ReservedUSD != 0 || math.Abs(claimed.CostLedger.UncertainUSD-2.5) > 1e-9 || claimed.CostLedger.Entries[0].Status != "uncertain" {
		t.Fatalf("ClaimCollabAttempt did not recover prior dead attempt budget atomically: %+v", claimed.CostLedger)
	}
	if got := cs.ActiveLockCount(); got != 0 {
		t.Fatalf("ActiveLockCount = %d, want 0", got)
	}
}

func TestCollabStoreReserveBudgetCeilingActivatedGuardAndCheckClone(t *testing.T) {
	t.Parallel()
	cs := NewCollabStore(t.TempDir())
	const auditID = "aud_ceiling_activation_guard"

	// 1. Before any positive ceiling exists, an unenforced (zero-budget) reservation succeeds and persists.
	res1, snap1, err := cs.ReserveBudget(auditID, 0, true, types.CostEntry{
		Provider:    "openai",
		Model:       "gpt-5",
		ReservedUSD: 0.20,
	})
	if err != nil {
		t.Fatalf("ReserveBudget(zero-budget, unenforced=true): %v", err)
	}
	if snap1.BudgetUSD != 0 || math.Abs(snap1.ReservedUSD-0.20) > 1e-9 || len(snap1.Entries) != 1 {
		t.Fatalf("unexpected snap1: %+v", snap1)
	}
	if _, violated, err := cs.SettleBudget(auditID, res1.ReservationID, 0.20, true, false); err != nil || violated {
		t.Fatalf("SettleBudget(res1): violated=%v err=%v", violated, err)
	}

	// 2. Concurrent operation activates a positive ceiling of 0.50 USD on the audit.
	if err := cs.EnsureBudgetCeiling(auditID, 0.50); err != nil {
		t.Fatalf("EnsureBudgetCeiling: %v", err)
	}

	// 3. In-flight core round attempting to reserve with boundUnenforced=true MUST be rejected
	// atomically with ErrBudgetCeilingActivated without mutating st.CostLedger.
	if _, _, err := cs.ReserveBudget(auditID, 0, true, types.CostEntry{
		Provider:    "openai",
		Model:       "gpt-5",
		ReservedUSD: 0.10,
	}); !errors.Is(err, ErrBudgetCeilingActivated) {
		t.Fatalf("ReserveBudget(boundUnenforced=true after ceiling active) err = %v, want ErrBudgetCeilingActivated", err)
	}
	afterReject, err := cs.LoadCostLedger(auditID)
	if err != nil || len(afterReject.Entries) != 1 || afterReject.ReservedUSD != 0 {
		t.Fatalf("rejected unenforced reserve mutated ledger: %+v err=%v", afterReject, err)
	}

	// 4. After re-estimation (boundUnenforced=false), budget ceiling enforces prior spent 0.20 + new <= 0.50.
	if _, _, err := cs.ReserveBudget(auditID, 0, false, types.CostEntry{
		Provider:    "openai",
		Model:       "gpt-5",
		ReservedUSD: 0.35, // 0.20 + 0.35 = 0.55 > 0.50
	}); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("ReserveBudget over activated ceiling err = %v, want ErrBudgetExceeded", err)
	}
	res2, snap2, err := cs.ReserveBudget(auditID, 0, false, types.CostEntry{
		Provider:    "openai",
		Model:       "gpt-5",
		ReservedUSD: 0.25, // 0.20 + 0.25 = 0.45 <= 0.50
	})
	if err != nil || res2.ReservationID == "" || math.Abs(snap2.ReservedUSD-0.25) > 1e-9 {
		t.Fatalf("ReserveBudget re-estimated within ceiling = (%+v, %+v, %v)", res2, snap2, err)
	}

	// 5. Verify deep-cloning of VerificationCheck (including ExpectedExitCode) on FindingEnrichment & BaselineRequirementItem.
	exitCode := 1
	origEnr := types.FindingEnrichment{
		FindingID: "fnd:r1:rA:F-001#1",
		VerificationCheck: &types.FindingValidationCheck{
			FindingID:        "fnd:r1:rA:F-001#1",
			CommandID:        "repro",
			ExpectedExitCode: &exitCode,
			ExpectedOutput:   "FAIL: TestBug",
		},
	}
	clonedEnr := types.CloneFindingEnrichment(origEnr)
	*clonedEnr.VerificationCheck.ExpectedExitCode = 0
	clonedEnr.VerificationCheck.ExpectedOutput = "mutated"
	if *origEnr.VerificationCheck.ExpectedExitCode != 1 || origEnr.VerificationCheck.ExpectedOutput != "FAIL: TestBug" {
		t.Fatalf("cloneFindingEnrichment aliased VerificationCheck: %+v", origEnr.VerificationCheck)
	}

	itemExit := 1
	origItem := types.BaselineRequirementItem{
		ID:    "GAP-01",
		Title: "Gap",
		VerificationCheck: &types.FindingValidationCheck{
			CommandID:        "grep_gap",
			ExpectedExitCode: &itemExit,
		},
	}
	clonedItem := types.CloneBaselineRequirementItem(origItem)
	*clonedItem.VerificationCheck.ExpectedExitCode = 2
	if *origItem.VerificationCheck.ExpectedExitCode != 1 {
		t.Fatalf("cloneBaselineRequirementItem aliased VerificationCheck: %+v", origItem.VerificationCheck)
	}
}
