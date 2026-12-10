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

func makeTestBaselineRecord(id, normWS string, createdAt time.Time) *persistence.StandaloneBaselineRecord {
	return &persistence.StandaloneBaselineRecord{
		BaselineSchemaVersion: persistence.CurrentBaselineSchemaVersion,
		Baseline: types.AnalysisBaseline{
			ID:                      id,
			NormalizedWorkspacePath: normWS,
			RequirementsSHA256:      types.SHA256Hex([]byte("req-" + id)),
			RequirementsSource:      "PLAN.md",
			WorkspaceSnapshotSHA:    "snap_" + id,
			BaselineDigest:          types.SHA256Hex([]byte("digest-" + id)),
			Summary:                 "Summary for " + id,
			Items: []types.BaselineRequirementItem{
				{
					ID:                  "REQ-1",
					Title:               "Requirement 1",
					Description:         "Description 1",
					Class:               types.ReqExplicit,
					DerivationRationale: "Direct from spec",
					AcceptanceCriteria:  []string{"AC-1", "AC-2"},
				},
			},
			BusinessRules:        []string{"BR-1"},
			UserJourneys:         []string{"UJ-1"},
			EdgeCases:            []string{"EC-1"},
			FailureScenarios:     []string{"FS-1"},
			ProductOpportunities: []string{"PO-1"},
			CreatedByModel:       "gpt-5.4",
			CreatedByProvider:    "openai",
			CreatedAt:            createdAt,
		},
		AppliedOpIDs: map[string]types.OpReceipt{
			"op_" + id: {
				Key:                "op_" + id,
				RequestFingerprint: "fp_" + id,
				ResourceID:         id,
				Status:             "recorded",
				RecordedAt:         createdAt,
			},
		},
		CreatedAt: createdAt,
		UpdatedAt: createdAt,
	}
}

func TestBaselineStorePathValidationAndLoadAbsent(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	bs := NewBaselineStore(sessionsDir)

	for _, badID := range []string{
		"",
		"../escape",
		"..\\escape",
		"sub/base",
		"sub\\base",
		"base.json",
		"base..id",
		"base id",
		strings.Repeat("b", 129),
		"idempotency",
		"IDEMPOTENCY",
	} {
		if p, err := bs.Path(badID); err == nil {
			t.Fatalf("Path(%q) = %q, want validation error", badID, p)
		}
		if _, err := bs.Load(badID); err == nil {
			t.Fatalf("Load(%q) expected validation error, got nil", badID)
		}
		rec := makeTestBaselineRecord(badID, "/repo/app", time.Now().UTC())
		if err := bs.SaveNew(rec); err == nil {
			t.Fatalf("SaveNew(%q) expected validation error, got nil", badID)
		}
		if _, _, err := bs.LookupOrRecordIdempotency("/repo/app\x00verify_baseline\x00k1", "fp_1", badID, true); err == nil {
			t.Fatalf("LookupOrRecordIdempotency(record=true, badID=%q) expected validation error, got nil", badID)
		}
	}

	gotPath, err := bs.Path("base_valid-123")
	if err != nil {
		t.Fatalf("Path valid: %v", err)
	}
	wantPath := filepath.Join(sessionsDir, "baselines", "base_valid-123.json")
	if gotPath != wantPath {
		t.Fatalf("Path = %q, want %q", gotPath, wantPath)
	}

	// Absent store: Load, ListForWorkspace, and LookupOrRecordIdempotency(record=false)
	// must NOT create orphan baselines/ dir or lock files.
	if _, err := bs.Load("base_valid-123"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load absent expected os.ErrNotExist, got %v", err)
	}
	list, err := bs.ListForWorkspace("/repo/app")
	if err != nil || len(list) != 0 {
		t.Fatalf("ListForWorkspace absent = (%+v, %v), want empty nil", list, err)
	}
	existingID, replayed, err := bs.LookupOrRecordIdempotency("/repo/app\x00verify_baseline\x00k1", "fp_1", "", false)
	if err != nil || replayed || existingID != "" {
		t.Fatalf("LookupOrRecordIdempotency(absent, record=false) = (%q, %v, %v), want (\"\", false, nil)", existingID, replayed, err)
	}
	if _, err := os.Stat(filepath.Join(sessionsDir, "baselines")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("absent reads must not create baselines dir, stat err=%v", err)
	}

	// Once baselines dir exists, Load of an absent sibling ID must still not create an orphan .lock file.
	t0 := time.Date(2026, 12, 4, 16, 0, 0, 0, time.UTC)
	if err := bs.SaveNew(makeTestBaselineRecord("base_present", "/repo/app", t0)); err != nil {
		t.Fatalf("SaveNew base_present: %v", err)
	}
	if _, err := bs.Load("base_never_created"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load missing sibling expected os.ErrNotExist, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(sessionsDir, "baselines", "base_never_created.lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load missing sibling created orphan lock file, stat err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(sessionsDir, "baselines", "idempotency.lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("absent idempotency lookup created orphan lock file, stat err=%v", err)
	}
	if got := bs.ActiveLockCount(); got != 0 {
		t.Fatalf("ActiveLockCount = %d, want 0", got)
	}
}

func TestBaselineStoreSaveNewCreateIfAbsentAndLoad(t *testing.T) {
	t.Parallel()
	bs := NewBaselineStore(t.TempDir())
	t0 := time.Date(2026, 12, 4, 16, 10, 0, 0, time.UTC)
	bs.now = func() time.Time { return t0 }

	if err := bs.SaveNew(nil); err == nil {
		t.Fatalf("SaveNew(nil) expected error")
	}

	rec := makeTestBaselineRecord("base_001", "/repo/app", t0)
	rec.CreatedAt = time.Time{}
	rec.UpdatedAt = time.Time{}

	if err := bs.SaveNew(rec); err != nil {
		t.Fatalf("SaveNew first: %v", err)
	}
	// SaveNew must not mutate caller's struct.
	if !rec.CreatedAt.IsZero() || !rec.UpdatedAt.IsZero() {
		t.Fatalf("SaveNew mutated caller timestamps: created=%v updated=%v", rec.CreatedAt, rec.UpdatedAt)
	}

	// Mutating caller's slices/maps after SaveNew must not affect stored JSON.
	rec.Baseline.Items[0].AcceptanceCriteria[0] = "tampered"
	rec.Baseline.BusinessRules[0] = "tampered"
	rec.AppliedOpIDs["op_base_001"] = types.OpReceipt{Key: "tampered"}

	// Create-if-absent collision must fail with os.ErrExist without overwriting disk.
	colliding := makeTestBaselineRecord("base_001", "/repo/other", t0.Add(time.Minute))
	colliding.Baseline.Summary = "OVERWRITE ATTEMPT"
	if err := bs.SaveNew(colliding); !errors.Is(err, os.ErrExist) {
		t.Fatalf("SaveNew collision err = %v, want os.ErrExist", err)
	}

	loaded, err := bs.Load("base_001")
	if err != nil {
		t.Fatalf("Load base_001: %v", err)
	}
	if !loaded.CreatedAt.Equal(t0) || !loaded.UpdatedAt.Equal(t0) {
		t.Fatalf("stamped timestamps mismatch: created=%v updated=%v", loaded.CreatedAt, loaded.UpdatedAt)
	}
	want := makeTestBaselineRecord("base_001", "/repo/app", t0)
	if !reflect.DeepEqual(loaded, want) {
		t.Fatalf("loaded baseline mismatch:\n got:  %+v\n want: %+v", loaded, want)
	}
	if got := bs.ActiveLockCount(); got != 0 {
		t.Fatalf("ActiveLockCount = %d, want 0", got)
	}
}

func TestBaselineStoreSchemaVersionAndIDFailClosed(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	bs := NewBaselineStore(sessionsDir)
	baselinesDir := filepath.Join(sessionsDir, "baselines")
	if err := os.MkdirAll(baselinesDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	// SaveNew must fail closed on schema version < 1 or > 1.
	for _, badVer := range []int{-1, 0, 2, 99} {
		rec := makeTestBaselineRecord(fmt.Sprintf("base_ver_%d", badVer+100), "/repo/app", time.Now().UTC())
		rec.BaselineSchemaVersion = badVer
		if err := bs.SaveNew(rec); err == nil || !strings.Contains(err.Error(), "unsupported baseline_schema_version") {
			t.Fatalf("SaveNew(schema=%d) err = %v, want unsupported baseline_schema_version", badVer, err)
		}
	}

	// Load must fail closed on schema version != 1 or ID mismatch.
	schemaCases := []struct {
		id      string
		raw     string
		wantSub string
	}{
		{
			id:      "base_v2",
			raw:     `{"baseline_schema_version":2,"baseline":{"id":"base_v2","normalized_workspace_path":"/repo/app"}}`,
			wantSub: "unsupported baseline_schema_version",
		},
		{
			id:      "base_v0",
			raw:     `{"baseline_schema_version":0,"baseline":{"id":"base_v0","normalized_workspace_path":"/repo/app"}}`,
			wantSub: "unsupported baseline_schema_version",
		},
		{
			id:      "base_vneg",
			raw:     `{"baseline_schema_version":-1,"baseline":{"id":"base_vneg","normalized_workspace_path":"/repo/app"}}`,
			wantSub: "unsupported baseline_schema_version",
		},
		{
			id:      "base_id_mismatch",
			raw:     `{"baseline_schema_version":1,"baseline":{"id":"base_other","normalized_workspace_path":"/repo/app"}}`,
			wantSub: "baseline id mismatch",
		},
		{
			id:      "base_id_empty",
			raw:     `{"baseline_schema_version":1,"baseline":{"id":"","normalized_workspace_path":"/repo/app"}}`,
			wantSub: "baseline id mismatch",
		},
	}
	for _, tc := range schemaCases {
		p := filepath.Join(baselinesDir, tc.id+".json")
		if err := os.WriteFile(p, []byte(tc.raw), 0o600); err != nil {
			t.Fatalf("write fixture %s: %v", tc.id, err)
		}
		if _, err := bs.Load(tc.id); err == nil || !strings.Contains(err.Error(), tc.wantSub) {
			t.Fatalf("Load(%s) err = %v, want substring %q", tc.id, err, tc.wantSub)
		}
	}

	// idempotency.json with schema_version != 1 must fail closed on both lookup and record.
	for _, badVer := range []int{-1, 0, 2} {
		raw := fmt.Sprintf(`{"schema_version":%d,"entries":{}}`, badVer)
		if err := os.WriteFile(filepath.Join(baselinesDir, "idempotency.json"), []byte(raw), 0o600); err != nil {
			t.Fatalf("write bad idempotency.json: %v", err)
		}
		if _, _, err := bs.LookupOrRecordIdempotency("/repo/app\x00verify_baseline\x00k", "fp_1", "", false); err == nil || !strings.Contains(err.Error(), "unsupported baseline idempotency schema_version") {
			t.Fatalf("Lookup(schema=%d) err = %v, want unsupported schema error", badVer, err)
		}
		if _, _, err := bs.LookupOrRecordIdempotency("/repo/app\x00verify_baseline\x00k", "fp_1", "base_ok", true); err == nil || !strings.Contains(err.Error(), "unsupported baseline idempotency schema_version") {
			t.Fatalf("Record(schema=%d) err = %v, want unsupported schema error", badVer, err)
		}
	}
}

func TestBaselineStoreListForWorkspaceFilteringAndOrder(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	bs := NewBaselineStore(sessionsDir)
	t0 := time.Date(2026, 12, 4, 16, 0, 0, 0, time.UTC)

	records := []*persistence.StandaloneBaselineRecord{
		makeTestBaselineRecord("base_alpha_old", "/ws/alpha", t0),
		makeTestBaselineRecord("base_beta_1", "/ws/beta", t0.Add(5*time.Minute)),
		makeTestBaselineRecord("base_alpha_newest", "/ws/alpha", t0.Add(10*time.Minute)),
		makeTestBaselineRecord("base_alpha_tie_a", "/ws/alpha", t0.Add(3*time.Minute)),
		makeTestBaselineRecord("base_alpha_tie_b", "/ws/alpha", t0.Add(3*time.Minute)),
	}
	// Also test fallback to record CreatedAt when Baseline.CreatedAt is zero.
	zeroBaselineTS := makeTestBaselineRecord("base_alpha_fallback", "/ws/alpha", t0.Add(7*time.Minute))
	zeroBaselineTS.Baseline.CreatedAt = time.Time{}
	records = append(records, zeroBaselineTS)

	for _, r := range records {
		if err := bs.SaveNew(r); err != nil {
			t.Fatalf("SaveNew(%s): %v", r.Baseline.ID, err)
		}
	}

	// Write idempotency.json, corrupt JSON, future schema JSON, non-JSON file, and a subdir
	// to verify ListForWorkspace ignores all of them cleanly.
	if _, _, err := bs.LookupOrRecordIdempotency("/ws/alpha\x00verify_baseline\x00k1", "fp_1", "base_alpha_newest", true); err != nil {
		t.Fatalf("LookupOrRecordIdempotency seed: %v", err)
	}
	baselinesDir := filepath.Join(sessionsDir, "baselines")
	if err := os.WriteFile(filepath.Join(baselinesDir, "base_corrupt.json"), []byte("{not valid json"), 0o600); err != nil {
		t.Fatalf("write corrupt json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(baselinesDir, "base_future.json"), []byte(`{"baseline_schema_version":2,"baseline":{"id":"base_future","normalized_workspace_path":"/ws/alpha"}}`), 0o600); err != nil {
		t.Fatalf("write future json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(baselinesDir, "notes.txt"), []byte("ignore"), 0o600); err != nil {
		t.Fatalf("write txt: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(baselinesDir, "nested.json"), 0o700); err != nil {
		t.Fatalf("mkdir nested.json: %v", err)
	}

	alphaList, err := bs.ListForWorkspace("/ws/alpha")
	if err != nil {
		t.Fatalf("ListForWorkspace(/ws/alpha): %v", err)
	}
	wantAlphaIDs := []string{
		"base_alpha_newest",
		"base_alpha_fallback",
		"base_alpha_tie_b",
		"base_alpha_tie_a",
		"base_alpha_old",
	}
	if len(alphaList) != len(wantAlphaIDs) {
		t.Fatalf("len(alphaList) = %d, want %d (%+v)", len(alphaList), len(wantAlphaIDs), alphaList)
	}
	for i, wantID := range wantAlphaIDs {
		if alphaList[i].ID != wantID {
			t.Fatalf("alphaList[%d].ID = %q, want %q", i, alphaList[i].ID, wantID)
		}
		if alphaList[i].NormalizedWorkspacePath != "/ws/alpha" {
			t.Fatalf("alphaList[%d].NormalizedWorkspacePath = %q, want /ws/alpha", i, alphaList[i].NormalizedWorkspacePath)
		}
	}

	betaList, err := bs.ListForWorkspace("/ws/beta")
	if err != nil {
		t.Fatalf("ListForWorkspace(/ws/beta): %v", err)
	}
	if len(betaList) != 1 || betaList[0].ID != "base_beta_1" {
		t.Fatalf("betaList = %+v, want [base_beta_1]", betaList)
	}

	noneList, err := bs.ListForWorkspace("/ws/unknown")
	if err != nil || len(noneList) != 0 {
		t.Fatalf("ListForWorkspace(/ws/unknown) = (%+v, %v), want empty nil", noneList, err)
	}
	blankList, err := bs.ListForWorkspace("   ")
	if err != nil || len(blankList) != 0 {
		t.Fatalf("ListForWorkspace(blank) = (%+v, %v), want empty nil", blankList, err)
	}
	if got := bs.ActiveLockCount(); got != 0 {
		t.Fatalf("ActiveLockCount = %d, want 0", got)
	}
}

func TestBaselineStoreSymlinkRefusal(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	sessionsDir := filepath.Join(base, "sessions")
	bs := NewBaselineStore(sessionsDir)
	baselinesDir := filepath.Join(sessionsDir, "baselines")
	if err := os.MkdirAll(baselinesDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	t0 := time.Date(2026, 12, 4, 16, 0, 0, 0, time.UTC)
	victimBaseline := filepath.Join(base, "victim_baseline.json")
	rawBaseline, _ := json.Marshal(makeTestBaselineRecord("base_sym", "/ws/alpha", t0))
	if err := os.WriteFile(victimBaseline, rawBaseline, 0o600); err != nil {
		t.Fatalf("write victim baseline: %v", err)
	}

	if err := os.Symlink(victimBaseline, filepath.Join(baselinesDir, "base_sym.json")); err != nil {
		if runtime.GOOS == "windows" {
			t.Logf("skipping symlink refusal check on Windows without symlink privilege: %v", err)
			return
		}
		t.Fatalf("os.Symlink baseline: %v", err)
	}

	// 1. Symlinked baseline file refused by Load, SaveNew, and never returned by ListForWorkspace.
	if _, err := bs.Load("base_sym"); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("Load symlink expected symlink error, got %v", err)
	}
	if err := bs.SaveNew(makeTestBaselineRecord("base_sym", "/ws/alpha", t0)); !errors.Is(err, os.ErrExist) || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("SaveNew symlink expected os.ErrExist+symlink error, got %v", err)
	}
	listed, err := bs.ListForWorkspace("/ws/alpha")
	if err != nil {
		t.Fatalf("ListForWorkspace with symlinked entry: %v", err)
	}
	if len(listed) != 0 {
		t.Fatalf("ListForWorkspace must not include symlinked baseline, got %+v", listed)
	}

	// 2. Symlinked idempotency.json refused by LookupOrRecordIdempotency (both lookup & record).
	victimIdem := filepath.Join(base, "victim_idem.json")
	rawIdem := `{"schema_version":1,"entries":{"k":{"key":"k","request_fingerprint":"fp","resource_id":"base_1"}}}`
	if err := os.WriteFile(victimIdem, []byte(rawIdem), 0o600); err != nil {
		t.Fatalf("write victim idem: %v", err)
	}
	if err := os.Symlink(victimIdem, filepath.Join(baselinesDir, "idempotency.json")); err != nil {
		t.Fatalf("os.Symlink idempotency.json: %v", err)
	}
	if _, _, err := bs.LookupOrRecordIdempotency("k", "fp", "", false); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("Lookup symlink idempotency expected symlink error, got %v", err)
	}
	if _, _, err := bs.LookupOrRecordIdempotency("k2", "fp2", "base_2", true); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("Record symlink idempotency expected symlink error, got %v", err)
	}

	// 3. Symlinked baselines/ directory refused by all operations.
	symSessions := filepath.Join(base, "sym_sessions")
	if err := os.MkdirAll(symSessions, 0o700); err != nil {
		t.Fatalf("MkdirAll sym_sessions: %v", err)
	}
	victimDir := filepath.Join(base, "victim_dir")
	if err := os.MkdirAll(victimDir, 0o700); err != nil {
		t.Fatalf("MkdirAll victim_dir: %v", err)
	}
	if err := os.Symlink(victimDir, filepath.Join(symSessions, "baselines")); err != nil {
		t.Fatalf("os.Symlink baselines dir: %v", err)
	}
	bsSymDir := NewBaselineStore(symSessions)
	if _, err := bsSymDir.Load("base_any"); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("Load under symlink dir expected symlink error, got %v", err)
	}
	if err := bsSymDir.SaveNew(makeTestBaselineRecord("base_any", "/ws/alpha", t0)); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("SaveNew under symlink dir expected symlink error, got %v", err)
	}
	if _, err := bsSymDir.ListForWorkspace("/ws/alpha"); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("ListForWorkspace under symlink dir expected symlink error, got %v", err)
	}
	if _, _, err := bsSymDir.LookupOrRecordIdempotency("k", "fp", "", false); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("Lookup under symlink dir expected symlink error, got %v", err)
	}
	if _, _, err := bsSymDir.LookupOrRecordIdempotency("k", "fp", "base_any", true); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("Record under symlink dir expected symlink error, got %v", err)
	}
}

func TestBaselineStoreIdempotencyReplayConflictAndBoundedEviction(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	bs := NewBaselineStore(sessionsDir)
	t0 := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	now := t0
	bs.now = func() time.Time { return now }

	scopeKey := "/repo/app\x00verify_baseline\x00req-key-1"

	// Validation errors.
	if _, _, err := bs.LookupOrRecordIdempotency("   ", "fp_1", "base_1", true); err == nil {
		t.Fatalf("expected error on blank scopeKey")
	}
	if _, _, err := bs.LookupOrRecordIdempotency(scopeKey, "   ", "base_1", true); err == nil {
		t.Fatalf("expected error on blank fingerprint")
	}

	// 1. Initial lookup (record=false) returns absent without creating idempotency.json.
	id, replayed, err := bs.LookupOrRecordIdempotency(scopeKey, "fp_aaa", "", false)
	if err != nil || replayed || id != "" {
		t.Fatalf("initial lookup = (%q, %v, %v), want (\"\", false, nil)", id, replayed, err)
	}

	// 2. First record (record=true) writes receipt and returns (baselineID, false, nil).
	id, replayed, err = bs.LookupOrRecordIdempotency(scopeKey, "fp_aaa", "base_001", true)
	if err != nil || replayed || id != "base_001" {
		t.Fatalf("first record = (%q, %v, %v), want (\"base_001\", false, nil)", id, replayed, err)
	}

	// 3. Same fingerprint replay returns (base_001, true, nil) for both record=false and record=true.
	id, replayed, err = bs.LookupOrRecordIdempotency(scopeKey, "fp_aaa", "", false)
	if err != nil || !replayed || id != "base_001" {
		t.Fatalf("lookup replay = (%q, %v, %v), want (\"base_001\", true, nil)", id, replayed, err)
	}
	id, replayed, err = bs.LookupOrRecordIdempotency(scopeKey, "fp_aaa", "base_002", true)
	if err != nil || !replayed || id != "base_001" {
		t.Fatalf("record replay = (%q, %v, %v), want (\"base_001\", true, nil)", id, replayed, err)
	}

	// 4. Different fingerprint returns ErrIdempotencyConflict for both record=false and record=true.
	if _, _, err := bs.LookupOrRecordIdempotency(scopeKey, "fp_different", "", false); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("lookup conflict err = %v, want ErrIdempotencyConflict", err)
	}
	if _, _, err := bs.LookupOrRecordIdempotency(scopeKey, "fp_different", "base_003", true); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("record conflict err = %v, want ErrIdempotencyConflict", err)
	}

	// 5. Exact 7-day TTL boundary is still retained; 7d + 1s expires and allows fresh reuse.
	now = t0.Add(BaselineIdempotencyTTL)
	id, replayed, err = bs.LookupOrRecordIdempotency(scopeKey, "fp_aaa", "", false)
	if err != nil || !replayed || id != "base_001" {
		t.Fatalf("at exact 7d TTL boundary = (%q, %v, %v), want (\"base_001\", true, nil)", id, replayed, err)
	}

	now = t0.Add(BaselineIdempotencyTTL + time.Second)
	id, replayed, err = bs.LookupOrRecordIdempotency(scopeKey, "fp_new_after_ttl", "", false)
	if err != nil || replayed || id != "" {
		t.Fatalf("after 7d TTL lookup = (%q, %v, %v), want (\"\", false, nil)", id, replayed, err)
	}
	id, replayed, err = bs.LookupOrRecordIdempotency(scopeKey, "fp_new_after_ttl", "base_004", true)
	if err != nil || replayed || id != "base_004" {
		t.Fatalf("after 7d TTL record = (%q, %v, %v), want (\"base_004\", false, nil)", id, replayed, err)
	}

	// 6. Bounded 512-entry cap: inserting 530 entries retains strictly the newest 512.
	bsCap := NewBaselineStore(t.TempDir())
	capBase := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	capNow := capBase
	bsCap.now = func() time.Time { return capNow }

	const totalEntries = MaxBaselineIdempotencyEntries + 18
	for i := 0; i < totalEntries; i++ {
		capNow = capBase.Add(time.Duration(i) * time.Second)
		k := fmt.Sprintf("/repo/cap\x00verify_baseline\x00k_%04d", i)
		bid := fmt.Sprintf("base_%04d", i)
		gotID, gotReplay, err := bsCap.LookupOrRecordIdempotency(k, "fp_"+bid, bid, true)
		if err != nil || gotReplay || gotID != bid {
			t.Fatalf("insert %d = (%q, %v, %v), want (%q, false, nil)", i, gotID, gotReplay, err, bid)
		}
	}

	raw, err := os.ReadFile(bsCap.idempotencyPath())
	if err != nil {
		t.Fatalf("read idempotency.json: %v", err)
	}
	var ledger baselineIdempotencyLedger
	if err := json.Unmarshal(raw, &ledger); err != nil {
		t.Fatalf("unmarshal idempotency.json: %v", err)
	}
	if len(ledger.Entries) != MaxBaselineIdempotencyEntries {
		t.Fatalf("len(ledger.Entries) = %d, want %d", len(ledger.Entries), MaxBaselineIdempotencyEntries)
	}
	for i := 0; i < 18; i++ {
		k := fmt.Sprintf("/repo/cap\x00verify_baseline\x00k_%04d", i)
		if _, exists := ledger.Entries[k]; exists {
			t.Fatalf("expected oldest key %q evicted", k)
		}
	}
	for i := 18; i < totalEntries; i++ {
		k := fmt.Sprintf("/repo/cap\x00verify_baseline\x00k_%04d", i)
		if _, exists := ledger.Entries[k]; !exists {
			t.Fatalf("expected newest key %q retained", k)
		}
	}
	if got := bs.ActiveLockCount(); got != 0 {
		t.Fatalf("bs.ActiveLockCount = %d, want 0", got)
	}
	if got := bsCap.ActiveLockCount(); got != 0 {
		t.Fatalf("bsCap.ActiveLockCount = %d, want 0", got)
	}
}

func TestBaselineStoreConcurrentRace(t *testing.T) {
	t.Parallel()
	bs := NewBaselineStore(t.TempDir())
	t0 := time.Date(2026, 12, 4, 17, 0, 0, 0, time.UTC)

	// 1. Concurrent SaveNew race on the SAME baselineID: strictly 1 succeeds, rest get os.ErrExist,
	// while concurrent Load readers never see partial/corrupt JSON.
	const saveRacers = 16
	startSave := make(chan struct{})
	doneSave := make(chan struct{})
	saveErrs := make(chan error, saveRacers)
	readErrs := make(chan error, 8)

	var readerWG sync.WaitGroup
	for r := 0; r < 4; r++ {
		readerWG.Add(1)
		go func() {
			defer readerWG.Done()
			for {
				select {
				case <-doneSave:
					return
				default:
				}
				rec, err := bs.Load("base_race_single")
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				if err != nil {
					readErrs <- fmt.Errorf("concurrent Load: %w", err)
					return
				}
				if rec.Baseline.ID != "base_race_single" || rec.BaselineSchemaVersion != persistence.CurrentBaselineSchemaVersion {
					readErrs <- fmt.Errorf("corrupt loaded record: %+v", rec)
					return
				}
			}
		}()
	}

	var saveWG sync.WaitGroup
	for i := 0; i < saveRacers; i++ {
		saveWG.Add(1)
		go func(worker int) {
			defer saveWG.Done()
			<-startSave
			rec := makeTestBaselineRecord("base_race_single", "/ws/race", t0.Add(time.Duration(worker)*time.Second))
			rec.Baseline.Summary = fmt.Sprintf("winner_%d", worker)
			saveErrs <- bs.SaveNew(rec)
		}(i)
	}
	close(startSave)
	saveWG.Wait()
	close(doneSave)
	readerWG.Wait()
	close(saveErrs)
	close(readErrs)

	for rerr := range readErrs {
		t.Fatal(rerr)
	}
	var saveOK, saveExist int
	for serr := range saveErrs {
		switch {
		case serr == nil:
			saveOK++
		case errors.Is(serr, os.ErrExist):
			saveExist++
		default:
			t.Fatalf("unexpected concurrent SaveNew error: %v", serr)
		}
	}
	if saveOK != 1 || saveExist != saveRacers-1 {
		t.Fatalf("concurrent SaveNew: ok=%d exist=%d, want 1 and %d", saveOK, saveExist, saveRacers-1)
	}

	// 2. Concurrent LookupOrRecordIdempotency race on the SAME scopeKey:
	// strictly 1 records (replayed=false), all other same-fingerprint racers replay the winner's ID,
	// and concurrent conflicting-fingerprint lookups either see absent or ErrIdempotencyConflict.
	const idemRacers = 16
	const scopeKey = "/ws/race\x00verify_baseline\x00same-key"
	type idemResult struct {
		id       string
		replayed bool
		err      error
	}
	startIdem := make(chan struct{})
	idemResults := make(chan idemResult, idemRacers)
	conflictErrs := make(chan error, 8)
	var idemWG sync.WaitGroup

	for i := 0; i < idemRacers; i++ {
		idemWG.Add(1)
		go func(worker int) {
			defer idemWG.Done()
			<-startIdem
			bid := fmt.Sprintf("base_idem_%02d", worker)
			id, rep, err := bs.LookupOrRecordIdempotency(scopeKey, "fp_shared", bid, true)
			idemResults <- idemResult{id: id, replayed: rep, err: err}
		}(i)
	}
	for i := 0; i < 4; i++ {
		idemWG.Add(1)
		go func() {
			defer idemWG.Done()
			<-startIdem
			id, rep, err := bs.LookupOrRecordIdempotency(scopeKey, "fp_conflict", "", false)
			if err != nil && !errors.Is(err, ErrIdempotencyConflict) {
				conflictErrs <- fmt.Errorf("unexpected conflict lookup error: %w", err)
				return
			}
			if err == nil && (rep || id != "") {
				conflictErrs <- fmt.Errorf("conflicting fingerprint unexpectedly replayed: id=%q rep=%v", id, rep)
			}
		}()
	}
	close(startIdem)
	idemWG.Wait()
	close(idemResults)
	close(conflictErrs)

	for cerr := range conflictErrs {
		t.Fatal(cerr)
	}

	var winnerID string
	var freshCount, replayCount int
	allIdem := make([]idemResult, 0, idemRacers)
	for res := range idemResults {
		if res.err != nil {
			t.Fatalf("concurrent LookupOrRecordIdempotency error: %v", res.err)
		}
		allIdem = append(allIdem, res)
		if !res.replayed {
			freshCount++
			winnerID = res.id
		} else {
			replayCount++
		}
	}
	if freshCount != 1 || replayCount != idemRacers-1 || winnerID == "" {
		t.Fatalf("concurrent idempotency: fresh=%d replay=%d winner=%q, want 1, %d, non-empty", freshCount, replayCount, winnerID, idemRacers-1)
	}
	for _, res := range allIdem {
		if res.id != winnerID {
			t.Fatalf("concurrent idempotency diverged: got id=%q (replayed=%v), want winner %q", res.id, res.replayed, winnerID)
		}
	}
	// Verify final replay matches winnerID.
	finalID, finalRep, err := bs.LookupOrRecordIdempotency(scopeKey, "fp_shared", "", false)
	if err != nil || !finalRep || finalID != winnerID {
		t.Fatalf("final idempotency lookup = (%q, %v, %v), want (%q, true, nil)", finalID, finalRep, err, winnerID)
	}

	// 3. Concurrent distinct SaveNew + ListForWorkspace under -race.
	const distinctWorkers = 8
	var listWG sync.WaitGroup
	listErrs := make(chan error, distinctWorkers*2)
	for i := 0; i < distinctWorkers; i++ {
		listWG.Add(2)
		go func(worker int) {
			defer listWG.Done()
			rec := makeTestBaselineRecord(fmt.Sprintf("base_multi_%02d", worker), "/ws/multi", t0.Add(time.Duration(worker)*time.Minute))
			if err := bs.SaveNew(rec); err != nil {
				listErrs <- fmt.Errorf("SaveNew distinct %d: %w", worker, err)
			}
		}(i)
		go func() {
			defer listWG.Done()
			if _, err := bs.ListForWorkspace("/ws/multi"); err != nil {
				listErrs <- fmt.Errorf("ListForWorkspace concurrent: %w", err)
			}
		}()
	}
	listWG.Wait()
	close(listErrs)
	for lerr := range listErrs {
		t.Fatal(lerr)
	}

	finalMulti, err := bs.ListForWorkspace("/ws/multi")
	if err != nil {
		t.Fatalf("final ListForWorkspace(/ws/multi): %v", err)
	}
	if len(finalMulti) != distinctWorkers {
		t.Fatalf("len(finalMulti) = %d, want %d", len(finalMulti), distinctWorkers)
	}
	if finalMulti[0].ID != fmt.Sprintf("base_multi_%02d", distinctWorkers-1) || finalMulti[distinctWorkers-1].ID != "base_multi_00" {
		t.Fatalf("finalMulti not sorted newest-first: first=%q last=%q", finalMulti[0].ID, finalMulti[distinctWorkers-1].ID)
	}

	if got := bs.ActiveLockCount(); got != 0 {
		t.Fatalf("ActiveLockCount = %d, want 0", got)
	}
}

func TestBaselineStoreIdempotencyIntentProtocol(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	bs := NewBaselineStore(sessionsDir)
	t0 := time.Date(2026, 12, 4, 20, 0, 0, 0, time.UTC)
	now := t0
	bs.now = func() time.Time { return now }

	const pid1 = 1001
	const pid2 = 1002
	const deadPID = 9999
	alive := map[int]bool{pid1: true, pid2: true}
	currentPID := pid1
	bs.pidAlive = func(pid int) bool { return alive[pid] }
	bs.currentPID = func() int { return currentPID }

	const scopeKey = "/repo/app\x00verify_baseline\x00intent-1"

	// 1. Validation checks and absent ReleaseIdempotencyIntent no-op (no orphan dir/lock).
	if _, err := bs.ClaimIdempotencyIntent("   ", "fp_1", "base_1", time.Minute); err == nil {
		t.Fatalf("expected error on blank scopeKey")
	}
	if _, err := bs.ClaimIdempotencyIntent(scopeKey, "   ", "base_1", time.Minute); err == nil {
		t.Fatalf("expected error on blank fingerprint")
	}
	if _, err := bs.ClaimIdempotencyIntent(scopeKey, "fp_1", "../bad", time.Minute); err == nil {
		t.Fatalf("expected error on invalid proposedBaselineID")
	}
	if _, err := bs.ClaimIdempotencyIntent(scopeKey, "fp_1", "", time.Minute); err == nil {
		t.Fatalf("expected error on empty proposedBaselineID when scope absent")
	}
	if err := bs.CommitIdempotencyIntent("   ", "fp_1", "base_1"); err == nil {
		t.Fatalf("CommitIdempotencyIntent expected error on blank scopeKey")
	}
	if err := bs.CommitIdempotencyIntent(scopeKey, "   ", "base_1"); err == nil {
		t.Fatalf("CommitIdempotencyIntent expected error on blank fingerprint")
	}
	if err := bs.CommitIdempotencyIntent(scopeKey, "fp_1", "idempotency"); err == nil {
		t.Fatalf("CommitIdempotencyIntent expected error on reserved baselineID")
	}
	if err := bs.ReleaseIdempotencyIntent(scopeKey, "fp_1", "base_1"); err != nil {
		t.Fatalf("ReleaseIdempotencyIntent(absent) err = %v, want nil", err)
	}
	if _, err := os.Stat(filepath.Join(sessionsDir, "baselines")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ReleaseIdempotencyIntent(absent) must not create baselines dir, stat err=%v", err)
	}

	// 2. Claim PENDING -> live PENDING blocks concurrent caller with ErrIdempotencyInProgress
	//    and rejects mismatched fingerprint with ErrIdempotencyConflict.
	claim1, err := bs.ClaimIdempotencyIntent(scopeKey, "fp_v1", "base_stable_1", 5*time.Minute)
	if err != nil {
		t.Fatalf("ClaimIdempotencyIntent #1: %v", err)
	}
	if claim1.Action != BaselineClaimProceed || claim1.BaselineID != "base_stable_1" {
		t.Fatalf("unexpected claim1: %+v", claim1)
	}

	currentPID = pid2
	if _, err := bs.ClaimIdempotencyIntent(scopeKey, "fp_v1", "base_other_2", 5*time.Minute); !errors.Is(err, ErrIdempotencyInProgress) {
		t.Fatalf("live PENDING ClaimIdempotencyIntent err = %v, want ErrIdempotencyInProgress", err)
	}
	if _, _, err := bs.LookupOrRecordIdempotency(scopeKey, "fp_v1", "", false); !errors.Is(err, ErrIdempotencyInProgress) {
		t.Fatalf("live PENDING Lookup(false) err = %v, want ErrIdempotencyInProgress", err)
	}
	if _, _, err := bs.LookupOrRecordIdempotency(scopeKey, "fp_v1", "base_other_2", true); !errors.Is(err, ErrIdempotencyInProgress) {
		t.Fatalf("live PENDING Lookup(true) err = %v, want ErrIdempotencyInProgress", err)
	}
	if _, err := bs.ClaimIdempotencyIntent(scopeKey, "fp_conflict", "base_other_2", 5*time.Minute); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("live PENDING mismatched fp Claim err = %v, want ErrIdempotencyConflict", err)
	}
	if _, _, err := bs.LookupOrRecordIdempotency(scopeKey, "fp_conflict", "", false); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("live PENDING mismatched fp Lookup err = %v, want ErrIdempotencyConflict", err)
	}
	if err := bs.CommitIdempotencyIntent(scopeKey, "fp_conflict", "base_stable_1"); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("CommitIdempotencyIntent mismatched fp err = %v, want ErrIdempotencyConflict", err)
	}
	if err := bs.CommitIdempotencyIntent(scopeKey, "fp_v1", "base_wrong_id"); err == nil {
		t.Fatalf("CommitIdempotencyIntent mismatched baselineID expected error")
	}

	// ReleaseIdempotencyIntent with mismatched fingerprint/ID must NOT delete active PENDING.
	if err := bs.ReleaseIdempotencyIntent(scopeKey, "fp_conflict", "base_stable_1"); err != nil {
		t.Fatalf("ReleaseIdempotencyIntent mismatch unexpected err: %v", err)
	}
	if _, err := bs.ClaimIdempotencyIntent(scopeKey, "fp_v1", "base_other_2", 5*time.Minute); !errors.Is(err, ErrIdempotencyInProgress) {
		t.Fatalf("mismatched ReleaseIdempotencyIntent removed active PENDING, err=%v", err)
	}

	// 3. Crash before SaveNew (dead PID) -> next ClaimIdempotencyIntent reuses the stable BaselineID and proceeds.
	alive[pid1] = false
	if id, rep, err := bs.LookupOrRecordIdempotency(scopeKey, "fp_v1", "", false); err != nil || rep || id != "" {
		t.Fatalf("dead PENDING Lookup(false) = (%q, %v, %v), want (\"\", false, nil)", id, rep, err)
	}
	claimReclaimed, err := bs.ClaimIdempotencyIntent(scopeKey, "fp_v1", "base_new_ignored", 5*time.Minute)
	if err != nil {
		t.Fatalf("ClaimIdempotencyIntent dead PID reclaim: %v", err)
	}
	if claimReclaimed.Action != BaselineClaimProceed || claimReclaimed.BaselineID != "base_stable_1" {
		t.Fatalf("dead PID reclaim did not reuse stable BaselineID: %+v", claimReclaimed)
	}

	// 4. Expired lease while PID is still alive -> next ClaimIdempotencyIntent also reuses stable BaselineID.
	now = t0.Add(6 * time.Minute)
	currentPID = pid1
	alive[pid1] = true
	claimExpired, err := bs.ClaimIdempotencyIntent(scopeKey, "fp_v1", "base_ignored_2", 5*time.Minute)
	if err != nil {
		t.Fatalf("ClaimIdempotencyIntent expired lease reclaim: %v", err)
	}
	if claimExpired.Action != BaselineClaimProceed || claimExpired.BaselineID != "base_stable_1" {
		t.Fatalf("expired lease reclaim mismatch: %+v", claimExpired)
	}

	// 5. ReleaseIdempotencyIntent when baseline file is absent deletes PENDING so a fresh ID can be claimed.
	if err := bs.ReleaseIdempotencyIntent(scopeKey, "fp_v1", "base_stable_1"); err != nil {
		t.Fatalf("ReleaseIdempotencyIntent absent file: %v", err)
	}
	claimFresh, err := bs.ClaimIdempotencyIntent(scopeKey, "fp_v1", "base_fresh_2", 0) // defaults to DefaultBaselineIntentLease
	if err != nil {
		t.Fatalf("ClaimIdempotencyIntent after release: %v", err)
	}
	if claimFresh.Action != BaselineClaimProceed || claimFresh.BaselineID != "base_fresh_2" {
		t.Fatalf("unexpected claimFresh after release: %+v", claimFresh)
	}

	// 6. Crash after SaveNew before CommitIdempotencyIntent -> next ClaimIdempotencyIntent auto-promotes & replays!
	if err := bs.SaveNew(makeTestBaselineRecord("base_fresh_2", "/repo/app", now)); err != nil {
		t.Fatalf("SaveNew base_fresh_2: %v", err)
	}
	// ReleaseIdempotencyIntent when file ALREADY exists must promote to COMMITTED instead of deleting!
	if err := bs.ReleaseIdempotencyIntent(scopeKey, "fp_v1", "base_fresh_2"); err != nil {
		t.Fatalf("ReleaseIdempotencyIntent existing file: %v", err)
	}
	rawLedger, err := os.ReadFile(bs.idempotencyPath())
	if err != nil {
		t.Fatalf("read ledger after release promote: %v", err)
	}
	var promotedLedger baselineIdempotencyLedger
	if err := json.Unmarshal(rawLedger, &promotedLedger); err != nil {
		t.Fatalf("unmarshal promotedLedger: %v", err)
	}
	if promotedLedger.Entries[scopeKey].Status != baselineIntentCommitted || !promotedLedger.Entries[scopeKey].LeaseExpiresAt.IsZero() {
		t.Fatalf("ReleaseIdempotencyIntent did not promote existing baseline to COMMITTED: %+v", promotedLedger.Entries[scopeKey])
	}

	// Also test ClaimIdempotencyIntent auto-promoting a PENDING entry when file already exists on disk.
	const scopeCrashAfterSave = "/repo/app\x00verify_baseline\x00crash-after-save"
	claimCrash, err := bs.ClaimIdempotencyIntent(scopeCrashAfterSave, "fp_crash", "base_crash_saved", 5*time.Minute)
	if err != nil || claimCrash.Action != BaselineClaimProceed {
		t.Fatalf("ClaimIdempotencyIntent crash case = (%+v, %v)", claimCrash, err)
	}
	if err := bs.SaveNew(makeTestBaselineRecord("base_crash_saved", "/repo/app", now)); err != nil {
		t.Fatalf("SaveNew base_crash_saved: %v", err)
	}
	// Lookup(false) must replay even before promotion.
	if gotID, rep, err := bs.LookupOrRecordIdempotency(scopeCrashAfterSave, "fp_crash", "", false); err != nil || !rep || gotID != "base_crash_saved" {
		t.Fatalf("Lookup(false) crash-after-save = (%q, %v, %v), want (\"base_crash_saved\", true, nil)", gotID, rep, err)
	}
	// Next ClaimIdempotencyIntent auto-promotes to COMMITTED and replays!
	claimAutoPromote, err := bs.ClaimIdempotencyIntent(scopeCrashAfterSave, "fp_crash", "base_ignored_3", 5*time.Minute)
	if err != nil || claimAutoPromote.Action != BaselineClaimReplay || claimAutoPromote.BaselineID != "base_crash_saved" {
		t.Fatalf("auto-promote ClaimIdempotencyIntent = (%+v, %v), want Replay base_crash_saved", claimAutoPromote, err)
	}
	// Verify disk status is COMMITTED.
	rawCrash, err := os.ReadFile(bs.idempotencyPath())
	if err != nil {
		t.Fatalf("read ledger after auto-promote: %v", err)
	}
	var crashLedger baselineIdempotencyLedger
	if err := json.Unmarshal(rawCrash, &crashLedger); err != nil {
		t.Fatalf("unmarshal crashLedger: %v", err)
	}
	if crashLedger.Entries[scopeCrashAfterSave].Status != baselineIntentCommitted {
		t.Fatalf("expected COMMITTED status after auto-promote, got %+v", crashLedger.Entries[scopeCrashAfterSave])
	}

	// 7. Standard Claim -> SaveNew -> Commit -> Replay -> idempotent Release flow.
	const scopeNormal = "/repo/app\x00verify_baseline\x00normal-flow"
	cNorm, err := bs.ClaimIdempotencyIntent(scopeNormal, "fp_norm", "base_norm_1", 5*time.Minute)
	if err != nil || cNorm.Action != BaselineClaimProceed || cNorm.BaselineID != "base_norm_1" {
		t.Fatalf("normal Claim = (%+v, %v)", cNorm, err)
	}
	if err := bs.SaveNew(makeTestBaselineRecord("base_norm_1", "/repo/app", now)); err != nil {
		t.Fatalf("SaveNew normal: %v", err)
	}
	if err := bs.CommitIdempotencyIntent(scopeNormal, "fp_norm", "base_norm_1"); err != nil {
		t.Fatalf("CommitIdempotencyIntent normal: %v", err)
	}
	// Re-committing and releasing after commit must be safe no-ops.
	if err := bs.CommitIdempotencyIntent(scopeNormal, "fp_norm", "base_norm_1"); err != nil {
		t.Fatalf("idempotent CommitIdempotencyIntent: %v", err)
	}
	if err := bs.ReleaseIdempotencyIntent(scopeNormal, "fp_norm", "base_norm_1"); err != nil {
		t.Fatalf("ReleaseIdempotencyIntent on COMMITTED: %v", err)
	}
	cReplay, err := bs.ClaimIdempotencyIntent(scopeNormal, "fp_norm", "base_norm_other", 5*time.Minute)
	if err != nil || cReplay.Action != BaselineClaimReplay || cReplay.BaselineID != "base_norm_1" {
		t.Fatalf("normal Replay = (%+v, %v)", cReplay, err)
	}
	cReplayEmptyID, err := bs.ClaimIdempotencyIntent(scopeNormal, "fp_norm", "", 5*time.Minute)
	if err != nil || cReplayEmptyID.Action != BaselineClaimReplay || cReplayEmptyID.BaselineID != "base_norm_1" {
		t.Fatalf("normal Replay with empty proposedID = (%+v, %v)", cReplayEmptyID, err)
	}

	// 8. Legacy "recorded" entries remain replayable under ClaimIdempotencyIntent.
	if id, rep, err := bs.LookupOrRecordIdempotency("/repo/app\x00legacy", "fp_legacy", "base_legacy_1", true); err != nil || rep || id != "base_legacy_1" {
		t.Fatalf("seed legacy entry = (%q, %v, %v)", id, rep, err)
	}
	cLeg, err := bs.ClaimIdempotencyIntent("/repo/app\x00legacy", "fp_legacy", "base_legacy_new", time.Minute)
	if err != nil || cLeg.Action != BaselineClaimReplay || cLeg.BaselineID != "base_legacy_1" {
		t.Fatalf("ClaimIdempotencyIntent legacy replay = (%+v, %v)", cLeg, err)
	}

	// 9. Live PENDING entry is protected from both 7-day TTL and MaxBaselineIdempotencyEntries FIFO eviction.
	bsEvict := NewBaselineStore(t.TempDir())
	evBase := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	evNow := evBase
	bsEvict.now = func() time.Time { return evNow }
	bsEvict.pidAlive = func(pid int) bool { return pid == pid1 }
	bsEvict.currentPID = func() int { return pid1 }

	const livePendingKey = "/repo/evict\x00live-pending"
	if _, err := bsEvict.ClaimIdempotencyIntent(livePendingKey, "fp_live", "base_live_pending", 30*24*time.Hour); err != nil {
		t.Fatalf("ClaimIdempotencyIntent livePending: %v", err)
	}
	for i := 0; i < MaxBaselineIdempotencyEntries+20; i++ {
		evNow = evBase.Add(8*24*time.Hour + time.Duration(i)*time.Second)
		k := fmt.Sprintf("/repo/evict\x00committed_%04d", i)
		bid := fmt.Sprintf("base_ev_%04d", i)
		if err := bsEvict.CommitIdempotencyIntent(k, "fp_"+bid, bid); err != nil {
			t.Fatalf("CommitIdempotencyIntent %d: %v", i, err)
		}
	}
	// Live PENDING key must STILL exist and reject concurrent claim with ErrIdempotencyInProgress!
	if _, err := bsEvict.ClaimIdempotencyIntent(livePendingKey, "fp_live", "base_other", time.Minute); !errors.Is(err, ErrIdempotencyInProgress) {
		t.Fatalf("live PENDING entry was wrongly evicted, err=%v", err)
	}
	_ = deadPID
	if got := bs.ActiveLockCount(); got != 0 {
		t.Fatalf("bs.ActiveLockCount = %d, want 0", got)
	}
	if got := bsEvict.ActiveLockCount(); got != 0 {
		t.Fatalf("bsEvict.ActiveLockCount = %d, want 0", got)
	}
}

func TestBaselineStoreIntentProtocolConcurrentRace(t *testing.T) {
	t.Parallel()
	bs := NewBaselineStore(t.TempDir())
	t0 := time.Date(2026, 12, 4, 21, 0, 0, 0, time.UTC)
	bs.now = func() time.Time { return t0 }

	const scopeKey = "/ws/intent-race\x00verify_baseline\x00same-key"
	const workers = 16

	start := make(chan struct{})
	type outcome struct {
		action BaselineClaimAction
		id     string
		err    error
	}
	outcomes := make(chan outcome, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			<-start
			proposed := fmt.Sprintf("base_intent_race_%02d", worker)
			claim, err := bs.ClaimIdempotencyIntent(scopeKey, "fp_race", proposed, DefaultBaselineIntentLease)
			if err != nil {
				outcomes <- outcome{err: err}
				return
			}
			if claim.Action == BaselineClaimProceed {
				rec := makeTestBaselineRecord(claim.BaselineID, "/ws/intent-race", t0)
				if serr := bs.SaveNew(rec); serr != nil {
					_ = bs.ReleaseIdempotencyIntent(scopeKey, "fp_race", claim.BaselineID)
					outcomes <- outcome{err: serr}
					return
				}
				if cerr := bs.CommitIdempotencyIntent(scopeKey, "fp_race", claim.BaselineID); cerr != nil {
					outcomes <- outcome{err: cerr}
					return
				}
			}
			outcomes <- outcome{action: claim.Action, id: claim.BaselineID}
		}(i)
	}
	close(start)
	wg.Wait()
	close(outcomes)

	var proceedCount, replayCount, inProgressCount int
	var winnerID string
	for out := range outcomes {
		switch {
		case errors.Is(out.err, ErrIdempotencyInProgress):
			inProgressCount++
		case out.err != nil:
			t.Fatalf("unexpected concurrent intent error: %v", out.err)
		case out.action == BaselineClaimProceed:
			proceedCount++
			winnerID = out.id
		case out.action == BaselineClaimReplay:
			replayCount++
			if winnerID != "" && out.id != winnerID {
				t.Fatalf("replay ID diverged: got %q, want %q", out.id, winnerID)
			}
		default:
			t.Fatalf("unexpected outcome: %+v", out)
		}
	}
	if proceedCount != 1 || winnerID == "" || proceedCount+replayCount+inProgressCount != workers {
		t.Fatalf("unexpected concurrent counts: proceed=%d replay=%d inProgress=%d winner=%q",
			proceedCount, replayCount, inProgressCount, winnerID)
	}

	// After winner committed, subsequent ClaimIdempotencyIntent always replays winnerID.
	finalClaim, err := bs.ClaimIdempotencyIntent(scopeKey, "fp_race", "base_should_not_create", DefaultBaselineIntentLease)
	if err != nil || finalClaim.Action != BaselineClaimReplay || finalClaim.BaselineID != winnerID {
		t.Fatalf("post-race ClaimIdempotencyIntent = (%+v, %v), want Replay %q", finalClaim, err, winnerID)
	}
	listed, err := bs.ListForWorkspace("/ws/intent-race")
	if err != nil || len(listed) != 1 || listed[0].ID != winnerID {
		t.Fatalf("expected exactly 1 saved baseline %q, got (%+v, %v)", winnerID, listed, err)
	}
	if got := bs.ActiveLockCount(); got != 0 {
		t.Fatalf("ActiveLockCount = %d, want 0", got)
	}
}

func TestBaselineStoreListReadOnlyArtifactFreeNoLocksOrSidecars(t *testing.T) {
	t.Parallel()
	// 1. Completely absent baselines directory -> returns nil without creating directory or files.
	absentSessionsDir := t.TempDir()
	absentBS := NewBaselineStore(absentSessionsDir)
	recs, err := absentBS.ListReadOnlyArtifactFree()
	if err != nil || len(recs) != 0 {
		t.Fatalf("ListReadOnlyArtifactFree(absent) = (%+v, %v), want (nil, nil)", recs, err)
	}
	if _, err := absentBS.LoadReadOnlyArtifactFree("base_absent"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadReadOnlyArtifactFree(absent) = %v, want os.ErrNotExist", err)
	}
	if _, err := os.Stat(filepath.Join(absentSessionsDir, "baselines")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("artifact-free baseline reads must not create baselines dir, stat err=%v", err)
	}

	// 2. Persisted baselines with ALL .lock sidecars explicitly removed -> ListReadOnlyArtifactFree and
	// LoadReadOnlyArtifactFree return the exact sorted records while creating ZERO .lock or new files.
	sessionsDir := t.TempDir()
	bs := NewBaselineStore(sessionsDir)
	t0 := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	recOld := makeTestBaselineRecord("base_af_001", "/repo/ws1", t0)
	recNew := makeTestBaselineRecord("base_af_002", "/repo/ws2", t0.Add(time.Minute))
	if err := bs.SaveNew(recOld); err != nil {
		t.Fatalf("SaveNew recOld: %v", err)
	}
	if err := bs.SaveNew(recNew); err != nil {
		t.Fatalf("SaveNew recNew: %v", err)
	}
	// SaveNew does not retain locks; explicitly remove any .lock sidecars if present to prove none get created.
	baselinesDir := filepath.Join(sessionsDir, "baselines")
	entries, err := os.ReadDir(baselinesDir)
	if err != nil {
		t.Fatalf("ReadDir baselinesDir: %v", err)
	}
	for _, ent := range entries {
		if strings.HasSuffix(ent.Name(), ".lock") {
			if err := os.Remove(filepath.Join(baselinesDir, ent.Name())); err != nil {
				t.Fatalf("Remove lock %s: %v", ent.Name(), err)
			}
		}
	}
	beforeEntries, err := os.ReadDir(baselinesDir)
	if err != nil {
		t.Fatalf("ReadDir before: %v", err)
	}
	beforeNames := make([]string, 0, len(beforeEntries))
	for _, ent := range beforeEntries {
		if strings.HasSuffix(ent.Name(), ".lock") {
			t.Fatalf("unexpected .lock file present before test: %s", ent.Name())
		}
		beforeNames = append(beforeNames, ent.Name())
	}

	listed, err := bs.ListReadOnlyArtifactFree()
	if err != nil {
		t.Fatalf("ListReadOnlyArtifactFree: %v", err)
	}
	if len(listed) != 2 || listed[0].Baseline.ID != "base_af_002" || listed[1].Baseline.ID != "base_af_001" {
		t.Fatalf("unexpected ListReadOnlyArtifactFree order/results: %+v", listed)
	}
	if !reflect.DeepEqual(listed[0], recNew) || !reflect.DeepEqual(listed[1], recOld) {
		t.Fatalf("listed baseline mismatch:\n got[0]=%+v\n want[0]=%+v\n got[1]=%+v\n want[1]=%+v", listed[0], recNew, listed[1], recOld)
	}
	loadedOne, err := bs.LoadReadOnlyArtifactFree("base_af_001")
	if err != nil || !reflect.DeepEqual(loadedOne, recOld) {
		t.Fatalf("LoadReadOnlyArtifactFree(base_af_001) = (%+v, %v), want %+v", loadedOne, err, recOld)
	}

	afterEntries, err := os.ReadDir(baselinesDir)
	if err != nil {
		t.Fatalf("ReadDir after: %v", err)
	}
	afterNames := make([]string, 0, len(afterEntries))
	for _, ent := range afterEntries {
		if strings.HasSuffix(ent.Name(), ".lock") {
			t.Fatalf("artifact-free baseline read created .lock sidecar: %s", ent.Name())
		}
		afterNames = append(afterNames, ent.Name())
	}
	if !reflect.DeepEqual(afterNames, beforeNames) {
		t.Fatalf("baselines directory entries mutated by artifact-free reads: before=%v after=%v", beforeNames, afterNames)
	}
	if got := bs.ActiveLockCount(); got != 0 {
		t.Fatalf("ActiveLockCount = %d, want 0", got)
	}
}
