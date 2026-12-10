package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"crossverify/internal/persistence"
	"crossverify/internal/types"
)

func almostEqualFloat(a, b, tol float64) bool {
	return math.Abs(a-b) <= tol
}

func TestProfileStoreAbsentReadZeroOrphans(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	ps := NewProfileStore(sessionsDir)

	wantPath := filepath.Join(sessionsDir, "profiles", "reviewers.json")
	if got := ps.Path(); got != wantPath {
		t.Fatalf("Path() = %q, want %q", got, wantPath)
	}

	if _, err := ps.Load(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load() when absent = %v, want os.ErrNotExist", err)
	}

	listed, err := ps.ListProfiles()
	if err != nil {
		t.Fatalf("ListProfiles() when absent: %v", err)
	}
	if len(listed) != 0 {
		t.Fatalf("ListProfiles() when absent returned %d items, want 0", len(listed))
	}

	if _, err := os.Stat(filepath.Join(sessionsDir, "profiles")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("absent Load/ListProfiles must not create profiles dir or lock files, stat err=%v", err)
	}
	if got := ps.ActiveLockCount(); got != 0 {
		t.Fatalf("ActiveLockCount() = %d, want 0", got)
	}
}

func TestProfileStoreRecordOutcomeAndWilsonMath(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	ps := NewProfileStore(sessionsDir)
	t0 := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	now := t0
	ps.now = func() time.Time { return now }

	// Invalid inputs fail closed without creating files.
	if _, err := ps.RecordOutcome(ProfileDelta{ModelAlias: "   ", ReviewsDelta: 1}); err == nil {
		t.Fatal("expected error for blank ModelAlias")
	}
	if _, err := ps.RecordOutcome(ProfileDelta{ModelAlias: "codex-gpt", CostUSDDelta: math.NaN()}); err == nil {
		t.Fatal("expected error for NaN CostUSDDelta")
	}
	if _, err := ps.RecordOutcome(ProfileDelta{ModelAlias: "codex-gpt", CostUSDDelta: math.Inf(1)}); err == nil {
		t.Fatal("expected error for +Inf CostUSDDelta")
	}
	if _, err := os.Stat(filepath.Join(sessionsDir, "profiles")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected RecordOutcome must not create profiles dir, stat err=%v", err)
	}

	// Insert codex-gpt first, then claude-opus, to verify deterministic sorting in ListProfiles.
	p1, err := ps.RecordOutcome(ProfileDelta{
		ModelAlias:          "codex-gpt",
		Provider:            "openai",
		CanonicalModelID:    "gpt-5.4",
		Family:              "openai",
		ReviewsDelta:        1,
		FindingsDelta:       4,
		ConfirmedDelta:      3,
		FalsePositivesDelta: 1,
		UniqueGapsDelta:     2,
		ValidRebuttalsDelta: 1,
		CostUSDDelta:        0.125,
		DurationMsDelta:     1200,
	})
	if err != nil {
		t.Fatalf("RecordOutcome(codex-gpt #1): %v", err)
	}

	wantWilson1 := types.WilsonScoreLowerBound(3, 4, 1.96)
	if p1.ModelAlias != "codex-gpt" || p1.Provider != "openai" || p1.CanonicalModelID != "gpt-5.4" || p1.Family != "openai" {
		t.Fatalf("unexpected profile identity: %+v", p1)
	}
	if p1.TotalReviews != 1 || p1.TotalFindings != 4 || p1.ConfirmedFindings != 3 || p1.FalsePositives != 1 {
		t.Fatalf("unexpected counters: %+v", p1)
	}
	if p1.UniqueFunctionalGaps != 2 || p1.ValidRebuttals != 1 {
		t.Fatalf("unexpected gap/rebuttal counters: %+v", p1)
	}
	if !almostEqualFloat(p1.TotalCostUSD, 0.125, 1e-12) || p1.TotalDurationMs != 1200 || p1.AvgDurationMs != 1200 {
		t.Fatalf("unexpected cost/duration: %+v", p1)
	}
	if !almostEqualFloat(p1.ConfirmedRate, 0.75, 1e-12) || !almostEqualFloat(p1.FalsePositiveRate, 0.25, 1e-12) {
		t.Fatalf("unexpected rates: confirmed=%v fp=%v", p1.ConfirmedRate, p1.FalsePositiveRate)
	}
	if !almostEqualFloat(p1.WilsonLowerBound, wantWilson1, 1e-12) {
		t.Fatalf("WilsonLowerBound = %.12f, want %.12f", p1.WilsonLowerBound, wantWilson1)
	}
	if !p1.ColdStartExploration {
		t.Fatalf("expected ColdStartExploration=true at 1 review (< %d)", ColdStartMinReviews)
	}
	if !p1.UpdatedAt.Equal(t0) {
		t.Fatalf("UpdatedAt = %v, want %v", p1.UpdatedAt, t0)
	}

	// Supplemental validation-only delta (ReviewsDelta=0) must NOT clobber authoritative Provider/CanonicalModelID.
	now = t0.Add(time.Minute)
	pSupp, err := ps.RecordOutcome(ProfileDelta{
		ModelAlias:       "codex-gpt",
		Provider:         "fallback-provider",
		CanonicalModelID: "fallback-model",
		ConfirmedDelta:   1,
	})
	if err != nil {
		t.Fatalf("RecordOutcome(supplemental): %v", err)
	}
	if pSupp.Provider != "openai" || pSupp.CanonicalModelID != "gpt-5.4" {
		t.Fatalf("supplemental delta clobbered authoritative identity: %+v", pSupp)
	}
	if pSupp.ConfirmedFindings != 4 || pSupp.FalsePositives != 1 || !almostEqualFloat(pSupp.ConfirmedRate, 0.8, 1e-12) {
		t.Fatalf("unexpected supplemental counters: %+v", pSupp)
	}

	// Advance codex-gpt to ColdStartMinReviews (5 total reviews) to verify graduation out of cold start.
	for i := 2; i <= ColdStartMinReviews; i++ {
		now = t0.Add(time.Duration(i) * time.Minute)
		p1, err = ps.RecordOutcome(ProfileDelta{
			ModelAlias:      "codex-gpt",
			ReviewsDelta:    1,
			FindingsDelta:   2,
			ConfirmedDelta:  2,
			CostUSDDelta:    0.10,
			DurationMsDelta: 1000,
		})
		if err != nil {
			t.Fatalf("RecordOutcome(codex-gpt #%d): %v", i, err)
		}
		wantCold := i < ColdStartMinReviews
		if p1.ColdStartExploration != wantCold {
			t.Fatalf("review #%d ColdStartExploration = %v, want %v", i, p1.ColdStartExploration, wantCold)
		}
	}

	// Total reviews = 5, duration = 1200 + 4*1000 = 5200 -> AvgDurationMs = 1040.
	// Confirmed = 3 + 1 + 4*2 = 12, FP = 1 -> validated = 13.
	if p1.TotalReviews != 5 || p1.TotalDurationMs != 5200 || p1.AvgDurationMs != 1040 {
		t.Fatalf("unexpected mature totals: %+v", p1)
	}
	wantWilsonMature := types.WilsonScoreLowerBound(12, 13, 1.96)
	if !almostEqualFloat(p1.WilsonLowerBound, wantWilsonMature, 1e-12) {
		t.Fatalf("mature WilsonLowerBound = %.12f, want %.12f", p1.WilsonLowerBound, wantWilsonMature)
	}
	if !almostEqualFloat(p1.ConfirmedRate, 12.0/13.0, 1e-12) || !almostEqualFloat(p1.FalsePositiveRate, 1.0/13.0, 1e-12) {
		t.Fatalf("unexpected mature rates: confirmed=%v fp=%v", p1.ConfirmedRate, p1.FalsePositiveRate)
	}
	if p1.ColdStartExploration {
		t.Fatalf("expected ColdStartExploration=false at %d reviews", ColdStartMinReviews)
	}

	// Add claude-opus second and verify ListProfiles sorts lexicographically.
	if _, err := ps.RecordOutcome(ProfileDelta{
		ModelAlias:       "claude-opus",
		Provider:         "anthropic",
		CanonicalModelID: "claude-opus-4-6",
		Family:           "anthropic",
		ReviewsDelta:     1,
		DurationMsDelta:  800,
	}); err != nil {
		t.Fatalf("RecordOutcome(claude-opus): %v", err)
	}

	ledger, err := ps.Load()
	if err != nil {
		t.Fatalf("Load(): %v", err)
	}
	if ledger.ProfileSchemaVersion != persistence.CurrentProfileSchemaVersion {
		t.Fatalf("ProfileSchemaVersion = %d, want %d", ledger.ProfileSchemaVersion, persistence.CurrentProfileSchemaVersion)
	}
	if len(ledger.Profiles) != 2 {
		t.Fatalf("len(ledger.Profiles) = %d, want 2", len(ledger.Profiles))
	}

	listed, err := ps.ListProfiles()
	if err != nil {
		t.Fatalf("ListProfiles(): %v", err)
	}
	if len(listed) != 2 || listed[0].ModelAlias != "claude-opus" || listed[1].ModelAlias != "codex-gpt" {
		t.Fatalf("unexpected deterministic profile ordering: %+v", listed)
	}
	if got := ps.ActiveLockCount(); got != 0 {
		t.Fatalf("ActiveLockCount() = %d, want 0", got)
	}
}

func TestProfileStoreScoreCandidateColdStartFair(t *testing.T) {
	t.Parallel()
	nilScore := ScoreCandidateColdStartFair(nil)
	zeroScore := ScoreCandidateColdStartFair(&types.ReviewerPerformanceProfile{ModelAlias: "brand-new"})
	if nilScore <= 0 || nilScore >= 0.6 {
		t.Fatalf("ScoreCandidateColdStartFair(nil) = %.4f, want bounded positive bonus in (0, 0.6)", nilScore)
	}
	if !almostEqualFloat(nilScore, zeroScore, 1e-12) {
		t.Fatalf("nil score %.4f != zero-review score %.4f", nilScore, zeroScore)
	}

	// Proven high-precision reviewers must NOT be starved by cold-start models.
	provenElite := &types.ReviewerPerformanceProfile{
		ModelAlias:        "proven-elite",
		TotalReviews:      20,
		ConfirmedFindings: 19,
		FalsePositives:    1,
		WilsonLowerBound:  types.WilsonScoreLowerBound(19, 20, 1.96),
		ConfirmedRate:     0.95,
		FalsePositiveRate: 0.05,
	}
	provenStrong := &types.ReviewerPerformanceProfile{
		ModelAlias:        "proven-strong",
		TotalReviews:      10,
		ConfirmedFindings: 9,
		FalsePositives:    1,
		// Deliberately leave WilsonLowerBound/FalsePositiveRate unset to verify fallback computation.
	}
	noisyMature := &types.ReviewerPerformanceProfile{
		ModelAlias:        "noisy-mature",
		TotalReviews:      20,
		ConfirmedFindings: 6,
		FalsePositives:    14,
		WilsonLowerBound:  types.WilsonScoreLowerBound(6, 20, 1.96),
		ConfirmedRate:     0.30,
		FalsePositiveRate: 0.70,
	}
	veryNoisyMature := &types.ReviewerPerformanceProfile{
		ModelAlias:        "very-noisy-mature",
		TotalReviews:      20,
		ConfirmedFindings: 3,
		FalsePositives:    17,
		WilsonLowerBound:  types.WilsonScoreLowerBound(3, 20, 1.96),
		ConfirmedRate:     0.15,
		FalsePositiveRate: 0.85,
	}

	sElite := ScoreCandidateColdStartFair(provenElite)
	sStrong := ScoreCandidateColdStartFair(provenStrong)
	sNoisy := ScoreCandidateColdStartFair(noisyMature)
	sVeryNoisy := ScoreCandidateColdStartFair(veryNoisyMature)

	if !(sElite > sStrong && sStrong > nilScore) {
		t.Fatalf("proven high-precision reviewers should beat cold-start: elite=%.4f strong=%.4f new=%.4f", sElite, sStrong, nilScore)
	}
	if !(nilScore > sNoisy && sNoisy > sVeryNoisy) {
		t.Fatalf("cold-start model should beat noisy mature reviewers and high FP should decrease score: new=%.4f noisy=%.4f veryNoisy=%.4f", nilScore, sNoisy, sVeryNoisy)
	}

	// Cold-start exploration bonus decays monotonically across reviews 0..ColdStartMinReviews.
	prev := 2.0
	for r := 0; r <= ColdStartMinReviews; r++ {
		s := ScoreCandidateColdStartFair(&types.ReviewerPerformanceProfile{
			ModelAlias:   "cold",
			TotalReviews: r,
		})
		if s < 0 || s > 1 {
			t.Fatalf("score at review %d out of [0,1]: %.4f", r, s)
		}
		if s >= prev {
			t.Fatalf("expected strictly decreasing cold-start bonus at review %d: cur=%.4f prev=%.4f", r, s, prev)
		}
		prev = s
	}

	// High false-positive rate penalizes even cold-start models.
	coldClean := ScoreCandidateColdStartFair(&types.ReviewerPerformanceProfile{
		ModelAlias:   "cold-clean",
		TotalReviews: 2,
	})
	coldSpammy := ScoreCandidateColdStartFair(&types.ReviewerPerformanceProfile{
		ModelAlias:        "cold-spammy",
		TotalReviews:      2,
		ConfirmedFindings: 0,
		FalsePositives:    5,
		FalsePositiveRate: 1.0,
	})
	if !(coldClean > coldSpammy) {
		t.Fatalf("expected cold-start spammy model penalized: clean=%.4f spammy=%.4f", coldClean, coldSpammy)
	}

	// NaN / Inf / out-of-range inputs are sanitized cleanly into [0, 1].
	sanitized := ScoreCandidateColdStartFair(&types.ReviewerPerformanceProfile{
		ModelAlias:        "bad-floats",
		TotalReviews:      -3,
		WilsonLowerBound:  math.NaN(),
		FalsePositiveRate: math.Inf(1),
	})
	if math.IsNaN(sanitized) || math.IsInf(sanitized, 0) || sanitized < 0 || sanitized > 1 {
		t.Fatalf("sanitized score out of [0,1]: %v", sanitized)
	}
}

func TestProfileStoreSchemaVersionFailClosed(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		raw  string
	}{
		{name: "version_zero_missing", raw: `{"profiles":{}}`},
		{name: "version_negative", raw: `{"profile_schema_version":-1,"profiles":{}}`},
		{name: "version_future", raw: `{"profile_schema_version":2,"profiles":{}}`},
		{name: "corrupt_json", raw: `{"profile_schema_version":1, broken`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sessionsDir := t.TempDir()
			ps := NewProfileStore(sessionsDir)
			if err := os.MkdirAll(filepath.Dir(ps.Path()), 0o700); err != nil {
				t.Fatalf("MkdirAll: %v", err)
			}
			if err := os.WriteFile(ps.Path(), []byte(tc.raw), 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}

			if _, err := ps.Load(); err == nil {
				t.Fatalf("Load() expected error for %s, got nil", tc.name)
			}
			if _, err := ps.ListProfiles(); err == nil {
				t.Fatalf("ListProfiles() expected error for %s, got nil", tc.name)
			}
			if _, err := ps.RecordOutcome(ProfileDelta{ModelAlias: "codex-gpt", ReviewsDelta: 1}); err == nil {
				t.Fatalf("RecordOutcome() expected fail-closed error for %s, got nil", tc.name)
			}

			// Verify original file contents were NOT overwritten.
			after, err := os.ReadFile(ps.Path())
			if err != nil {
				t.Fatalf("ReadFile after fail-closed check: %v", err)
			}
			if string(after) != tc.raw {
				t.Fatalf("fail-closed error mutated file: got %q, want %q", string(after), tc.raw)
			}
		})
	}
}

func TestProfileStoreSymlinkRefusal(t *testing.T) {
	t.Parallel()
	t.Run("non_dir_profiles_path_refused", func(t *testing.T) {
		sessionsDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(sessionsDir, "profiles"), []byte("not-a-dir"), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		ps := NewProfileStore(sessionsDir)
		if _, err := ps.Load(); err == nil {
			t.Fatal("Load() expected error when profiles path is a regular file")
		}
		if _, err := ps.ListProfiles(); err == nil {
			t.Fatal("ListProfiles() expected error when profiles path is a regular file")
		}
		if _, err := ps.RecordOutcome(ProfileDelta{ModelAlias: "codex-gpt", ReviewsDelta: 1}); err == nil {
			t.Fatal("RecordOutcome() expected error when profiles path is a regular file")
		}
	})

	t.Run("symlink_file_and_dir_refused", func(t *testing.T) {
		base := t.TempDir()
		victim := filepath.Join(base, "victim.json")
		validLedger, _ := json.Marshal(persistence.ReviewerProfileLedger{
			ProfileSchemaVersion: persistence.CurrentProfileSchemaVersion,
			Profiles:             map[string]types.ReviewerPerformanceProfile{},
		})
		if err := os.WriteFile(victim, validLedger, 0o600); err != nil {
			t.Fatalf("write victim: %v", err)
		}

		// 1. Symlinked reviewers.json
		sess1 := filepath.Join(base, "sess1")
		ps1 := NewProfileStore(sess1)
		if err := os.MkdirAll(filepath.Dir(ps1.Path()), 0o700); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.Symlink(victim, ps1.Path()); err != nil {
			if runtime.GOOS == "windows" {
				t.Logf("skipping symlink refusal check on Windows without symlink privilege: %v", err)
				return
			}
			t.Fatalf("os.Symlink(file): %v", err)
		}
		if _, err := ps1.Load(); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Fatalf("Load() symlink file expected symlink error, got %v", err)
		}
		if _, err := ps1.ListProfiles(); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Fatalf("ListProfiles() symlink file expected symlink error, got %v", err)
		}
		if _, err := ps1.RecordOutcome(ProfileDelta{ModelAlias: "codex-gpt", ReviewsDelta: 1}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Fatalf("RecordOutcome() symlink file expected symlink error, got %v", err)
		}

		// 2. Symlinked profiles directory
		sess2 := filepath.Join(base, "sess2")
		realDir := filepath.Join(base, "real_profiles")
		if err := os.MkdirAll(sess2, 0o700); err != nil {
			t.Fatalf("MkdirAll sess2: %v", err)
		}
		if err := os.MkdirAll(realDir, 0o700); err != nil {
			t.Fatalf("MkdirAll realDir: %v", err)
		}
		if err := os.Symlink(realDir, filepath.Join(sess2, "profiles")); err != nil {
			t.Fatalf("os.Symlink(dir): %v", err)
		}
		ps2 := NewProfileStore(sess2)
		if _, err := ps2.Load(); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Fatalf("Load() symlink dir expected symlink error, got %v", err)
		}
		if _, err := ps2.RecordOutcome(ProfileDelta{ModelAlias: "codex-gpt", ReviewsDelta: 1}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Fatalf("RecordOutcome() symlink dir expected symlink error, got %v", err)
		}

		// 3. Symlinked reviewers.lock
		sess3 := filepath.Join(base, "sess3")
		ps3 := NewProfileStore(sess3)
		if err := os.MkdirAll(filepath.Dir(ps3.Path()), 0o700); err != nil {
			t.Fatalf("MkdirAll sess3: %v", err)
		}
		if err := os.WriteFile(ps3.Path(), validLedger, 0o600); err != nil {
			t.Fatalf("write reviewers.json: %v", err)
		}
		if err := os.Symlink(victim, ps3.lockPath()); err != nil {
			t.Fatalf("os.Symlink(lock): %v", err)
		}
		if _, err := ps3.Load(); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Fatalf("Load() symlink lock expected symlink error, got %v", err)
		}
		if _, err := ps3.RecordOutcome(ProfileDelta{ModelAlias: "codex-gpt", ReviewsDelta: 1}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Fatalf("RecordOutcome() symlink lock expected symlink error, got %v", err)
		}
	})
}

func TestProfileStoreConcurrentRecordOutcomeRace(t *testing.T) {
	t.Parallel()
	ps := NewProfileStore(t.TempDir())
	aliases := []string{"claude-opus", "codex-gpt", "gemini-pro"}
	const workers = 12
	const itersPerWorker = 10

	var wg sync.WaitGroup
	errCh := make(chan error, workers*itersPerWorker+4)
	stopReaders := make(chan struct{})

	// Concurrent readers under -race.
	var readerWG sync.WaitGroup
	for r := 0; r < 3; r++ {
		readerWG.Add(1)
		go func() {
			defer readerWG.Done()
			for {
				select {
				case <-stopReaders:
					return
				default:
				}
				if _, err := ps.ListProfiles(); err != nil {
					errCh <- fmt.Errorf("concurrent ListProfiles: %w", err)
					return
				}
			}
		}()
	}

	// Concurrent writers hammering RecordOutcome.
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			alias := aliases[id%len(aliases)]
			for i := 0; i < itersPerWorker; i++ {
				if _, err := ps.RecordOutcome(ProfileDelta{
					ModelAlias:          alias,
					Provider:            "prov-" + alias,
					CanonicalModelID:    "model-" + alias,
					Family:              "fam-" + alias,
					ReviewsDelta:        1,
					FindingsDelta:       3,
					ConfirmedDelta:      2,
					FalsePositivesDelta: 1,
					UniqueGapsDelta:     1,
					ValidRebuttalsDelta: 1,
					CostUSDDelta:        0.05,
					DurationMsDelta:     250,
				}); err != nil {
					errCh <- fmt.Errorf("worker %d iter %d: %w", id, i, err)
					return
				}
			}
		}(w)
	}

	wg.Wait()
	close(stopReaders)
	readerWG.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	listed, err := ps.ListProfiles()
	if err != nil {
		t.Fatalf("final ListProfiles(): %v", err)
	}
	if len(listed) != len(aliases) {
		t.Fatalf("len(listed) = %d, want %d", len(listed), len(aliases))
	}
	wantPerAlias := (workers / len(aliases)) * itersPerWorker // 4 * 10 = 40
	wantWilson := types.WilsonScoreLowerBound(wantPerAlias*2, wantPerAlias*3, 1.96)
	for i, wantAlias := range aliases {
		p := listed[i]
		if p.ModelAlias != wantAlias {
			t.Fatalf("listed[%d].ModelAlias = %q, want %q", i, p.ModelAlias, wantAlias)
		}
		if p.TotalReviews != wantPerAlias {
			t.Fatalf("%s TotalReviews = %d, want %d", wantAlias, p.TotalReviews, wantPerAlias)
		}
		if p.TotalFindings != wantPerAlias*3 || p.ConfirmedFindings != wantPerAlias*2 || p.FalsePositives != wantPerAlias {
			t.Fatalf("%s counters mismatch: %+v", wantAlias, p)
		}
		if p.UniqueFunctionalGaps != wantPerAlias || p.ValidRebuttals != wantPerAlias {
			t.Fatalf("%s gap/rebuttal mismatch: %+v", wantAlias, p)
		}
		if p.TotalDurationMs != int64(wantPerAlias*250) || p.AvgDurationMs != 250 {
			t.Fatalf("%s duration mismatch: %+v", wantAlias, p)
		}
		if !almostEqualFloat(p.TotalCostUSD, float64(wantPerAlias)*0.05, 1e-9) {
			t.Fatalf("%s TotalCostUSD = %.6f, want %.6f", wantAlias, p.TotalCostUSD, float64(wantPerAlias)*0.05)
		}
		if !almostEqualFloat(p.ConfirmedRate, 2.0/3.0, 1e-12) || !almostEqualFloat(p.FalsePositiveRate, 1.0/3.0, 1e-12) {
			t.Fatalf("%s rate mismatch: confirmed=%v fp=%v", wantAlias, p.ConfirmedRate, p.FalsePositiveRate)
		}
		if !almostEqualFloat(p.WilsonLowerBound, wantWilson, 1e-12) {
			t.Fatalf("%s WilsonLowerBound = %.12f, want %.12f", wantAlias, p.WilsonLowerBound, wantWilson)
		}
		if p.ColdStartExploration {
			t.Fatalf("%s expected ColdStartExploration=false at %d reviews", wantAlias, wantPerAlias)
		}
	}
	if got := ps.ActiveLockCount(); got != 0 {
		t.Fatalf("ActiveLockCount() = %d, want 0", got)
	}
}
