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
