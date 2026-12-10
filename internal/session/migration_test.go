package session

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"crossverify/internal/persistence"
	"crossverify/internal/types"
)

func TestMigrateLegacyV1SnapshotPreservesSchemaAcrossOrdinaryUpdate(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	updatedAt := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	legacyV0 := map[string]any{
		"audit_id":                       "aud_legacy_v0",
		"status":                         "completed",
		"owner_pid":                      os.Getpid(),
		"host_family":                    "anthropic",
		"workspace_path":                 "d:/repo/demo",
		"latest_verdict":                 "PASS",
		"verified_head_sha":              "1111222233334444",
		"verified_file_hashes":           map[string]string{"app.go": "100644:aaaa"},
		"verified_staged_file_hashes":    map[string]string{"app.go": "100644:bbbb"},
		"verified_deleted_files":         []string{"old.go"},
		"verified_file_hashes_tracked":   true,
		"verified_deleted_files_tracked": true,
		"reviewers":                      map[string]any{},
		"updated_at":                     updatedAt.Format(time.RFC3339),
	}
	rawBytes, err := json.MarshalIndent(legacyV0, "", "  ")
	if err != nil {
		t.Fatalf("marshal legacy json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "aud_legacy_v0.json"), rawBytes, 0o600); err != nil {
		t.Fatalf("write legacy file: %v", err)
	}

	loaded, err := store.Load("aud_legacy_v0")
	if err != nil {
		t.Fatalf("Load legacy v0: %v", err)
	}
	if !loaded.MigratedFromLegacy {
		t.Fatalf("expected MigratedFromLegacy == true")
	}
	if loaded.SchemaVersion != 0 {
		t.Fatalf("expected original SchemaVersion == 0 preserved, got %d", loaded.SchemaVersion)
	}
	if loaded.AuditType != types.AuditCodeDelivery {
		t.Fatalf("expected empty audit_type defaulted to %q, got %q", types.AuditCodeDelivery, loaded.AuditType)
	}
	if loaded.PassBinding == nil {
		t.Fatalf("expected synthesized PassBinding for complete legacy PASS")
	}
	if loaded.PassBinding.PolicyVersion != LegacyPolicyVersion {
		t.Fatalf("PassBinding.PolicyVersion = %q, want %q", loaded.PassBinding.PolicyVersion, LegacyPolicyVersion)
	}
	if !loaded.PassBinding.BoundAt.Equal(updatedAt) {
		t.Fatalf("PassBinding.BoundAt = %v, want %v", loaded.PassBinding.BoundAt, updatedAt)
	}
	if loaded.PassBinding.FileHashes["app.go"] != "100644:aaaa" || loaded.PassBinding.StagedFileHashes["app.go"] != "100644:bbbb" {
		t.Fatalf("unexpected PassBinding hashes: %+v", loaded.PassBinding)
	}

	// Ordinary Store.Update without installing a v2 binding must preserve SchemaVersion < 2 on disk
	// and keep synthesized PassBinding on returned Session without writing pass_binding to disk.
	updated, err := store.Update("aud_legacy_v0", func(s *persistence.Session) error {
		s.Warnings = append(s.Warnings, "ordinary status update")
		return nil
	})
	if err != nil {
		t.Fatalf("Store.Update: %v", err)
	}
	if !updated.MigratedFromLegacy || updated.SchemaVersion != 0 || updated.PassBinding == nil {
		t.Fatalf("unexpected returned session after ordinary Update: migrated=%v schema=%d binding=%v",
			updated.MigratedFromLegacy, updated.SchemaVersion, updated.PassBinding)
	}

	diskRaw, err := os.ReadFile(filepath.Join(dir, "aud_legacy_v0.json"))
	if err != nil {
		t.Fatalf("read updated disk file: %v", err)
	}
	var diskMap map[string]any
	if err := json.Unmarshal(diskRaw, &diskMap); err != nil {
		t.Fatalf("unmarshal disk raw: %v", err)
	}
	if sv, ok := diskMap["schema_version"]; ok && sv.(float64) >= 2 {
		t.Fatalf("ordinary update promoted on-disk schema_version to %v", sv)
	}
	if _, hasBinding := diskMap["pass_binding"]; hasBinding {
		t.Fatalf("ordinary update of legacy record must not write native pass_binding to disk")
	}

	reloaded, err := store.Load("aud_legacy_v0")
	if err != nil {
		t.Fatalf("reload after ordinary Update: %v", err)
	}
	if !reloaded.MigratedFromLegacy || reloaded.SchemaVersion != 0 {
		t.Fatalf("reloaded legacy flags wrong: migrated=%v schema=%d", reloaded.MigratedFromLegacy, reloaded.SchemaVersion)
	}
	if reloaded.PassBinding == nil || reloaded.PassBinding.PolicyVersion != LegacyPolicyVersion {
		t.Fatalf("reloaded PassBinding lost after ordinary Update: %+v", reloaded.PassBinding)
	}

	// Also verify schema_version: 1 stays 1 across Save (and Save does not mutate caller's struct).
	rawV1 := []byte(`{
		"audit_id": "aud_legacy_v1",
		"schema_version": 1,
		"status": "completed",
		"audit_type": "code_delivery",
		"latest_verdict": "PASS",
		"verified_tree_sha": "tree123",
		"updated_at": "2026-12-01T11:00:00Z"
	}`)
	sV1, migrated, err := MigrateSessionRaw(rawV1)
	if err != nil || !migrated || sV1.SchemaVersion != 1 || sV1.PassBinding == nil || sV1.PassBinding.TreeSHA != "tree123" {
		t.Fatalf("MigrateSessionRaw v1 failed: sess=%+v migrated=%v err=%v", sV1, migrated, err)
	}
	if err := store.Save(sV1); err != nil {
		t.Fatalf("Save sV1: %v", err)
	}
	if sV1.PassBinding == nil {
		t.Fatalf("Store.Save mutated caller's in-memory PassBinding to nil")
	}
	reloadedV1, err := store.Load("aud_legacy_v1")
	if err != nil {
		t.Fatalf("Load v1: %v", err)
	}
	if reloadedV1.SchemaVersion != 1 || !reloadedV1.MigratedFromLegacy || reloadedV1.PassBinding == nil {
		t.Fatalf("unexpected reloadedV1: %+v", reloadedV1)
	}
}

func TestMigrateLegacyHumanApprovalWithCompleteSnapshotAndAmbiguousFallback(t *testing.T) {
	t.Parallel()
	approvedAt := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	// 1. Complete v1.1 ESCALATE approval -> migrated with BoundAt == ApprovedAt.
	completeRaw, _ := json.Marshal(map[string]any{
		"audit_id":                       "aud_ha_ok",
		"schema_version":                 1,
		"status":                         "completed",
		"audit_type":                     "code_delivery",
		"latest_verdict":                 "ESCALATE",
		"verified_head_sha":              "head_ok",
		"verified_file_hashes":           map[string]string{"main.go": "100644:dead"},
		"verified_deleted_files":         []string{"gone.go"},
		"verified_file_hashes_tracked":   true,
		"verified_deleted_files_tracked": true,
		"human_approval": map[string]any{
			"approved_at":      approvedAt.Format(time.RFC3339),
			"reason":           "risk accepted",
			"approved_by_tty":  true,
			"original_verdict": "ESCALATE",
		},
		"updated_at": approvedAt.Add(time.Minute).Format(time.RFC3339),
	})
	sessOK, migrated, err := MigrateSessionRaw(completeRaw)
	if err != nil || !migrated {
		t.Fatalf("MigrateSessionRaw complete HA failed: migrated=%v err=%v", migrated, err)
	}
	if sessOK.HumanApproval == nil || sessOK.HumanApproval.Binding == nil {
		t.Fatalf("expected HumanApproval.Binding synthesized, got %+v", sessOK.HumanApproval)
	}
	if sessOK.HumanApproval.Binding.PolicyVersion != LegacyPolicyVersion {
		t.Fatalf("Binding.PolicyVersion = %q, want %q", sessOK.HumanApproval.Binding.PolicyVersion, LegacyPolicyVersion)
	}
	if !sessOK.HumanApproval.Binding.BoundAt.Equal(approvedAt) {
		t.Fatalf("Binding.BoundAt = %v, want %v", sessOK.HumanApproval.Binding.BoundAt, approvedAt)
	}

	// Verify Store.Save on legacy HumanApproval does not mutate caller's in-memory Binding and does not write binding to disk.
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if err := store.Save(sessOK); err != nil {
		t.Fatalf("Save sessOK: %v", err)
	}
	if sessOK.HumanApproval.Binding == nil {
		t.Fatalf("Store.Save mutated caller's HumanApproval.Binding")
	}
	rawSaved, _ := os.ReadFile(store.SessionPath("aud_ha_ok"))
	var savedMap map[string]any
	_ = json.Unmarshal(rawSaved, &savedMap)
	if haMap, ok := savedMap["human_approval"].(map[string]any); ok {
		if _, hasB := haMap["binding"]; hasB {
			t.Fatalf("legacy Save must not serialize human_approval.binding onto disk")
		}
	}

	// 2. Partial snapshot (missing verified_deleted_files_tracked) -> Binding == nil.
	partialRaw, _ := json.Marshal(map[string]any{
		"audit_id":                     "aud_ha_partial",
		"schema_version":               1,
		"status":                       "completed",
		"latest_verdict":               "ESCALATE",
		"verified_file_hashes":         map[string]string{"main.go": "100644:dead"},
		"verified_file_hashes_tracked": true,
		"human_approval": map[string]any{
			"approved_at":     approvedAt.Format(time.RFC3339),
			"reason":          "risk accepted",
			"approved_by_tty": true,
		},
	})
	sessPartial, _, err := MigrateSessionRaw(partialRaw)
	if err != nil {
		t.Fatalf("MigrateSessionRaw partial: %v", err)
	}
	if sessPartial.HumanApproval.Binding != nil {
		t.Fatalf("partial snapshot must leave HumanApproval.Binding == nil, got %+v", sessPartial.HumanApproval.Binding)
	}

	// 3. LatestVerdict == VerdictPass + HumanApproval with empty History -> ambiguous, BOTH nil.
	sharedPassRaw, _ := json.Marshal(map[string]any{
		"audit_id":                       "aud_ha_shared_pass",
		"schema_version":                 1,
		"status":                         "completed",
		"latest_verdict":                 "PASS",
		"verified_file_hashes":           map[string]string{"main.go": "100644:dead"},
		"verified_file_hashes_tracked":   true,
		"verified_deleted_files_tracked": true,
		"human_approval": map[string]any{
			"approved_at":     approvedAt.Format(time.RFC3339),
			"reason":          "risk accepted",
			"approved_by_tty": true,
		},
	})
	sessShared, _, err := MigrateSessionRaw(sharedPassRaw)
	if err != nil {
		t.Fatalf("MigrateSessionRaw shared pass: %v", err)
	}
	if sessShared.HumanApproval.Binding != nil || sessShared.PassBinding != nil {
		t.Fatalf("LatestVerdict==PASS + HumanApproval with empty History must leave both bindings nil, got pass=%+v ha=%+v",
			sessShared.PassBinding, sessShared.HumanApproval.Binding)
	}

	// 4. Approve -> PASS in History after ApprovedAt -> subsequent FAIL overwriting nothing -> Binding == nil.
	approveThenPassThenFailRaw, _ := json.Marshal(map[string]any{
		"audit_id":                       "aud_ha_ambig_hist",
		"schema_version":                 1,
		"status":                         "completed",
		"latest_verdict":                 "FAIL",
		"verified_file_hashes":           map[string]string{"main.go": "100644:later_pass"},
		"verified_file_hashes_tracked":   true,
		"verified_deleted_files_tracked": true,
		"human_approval": map[string]any{
			"approved_at":     approvedAt.Format(time.RFC3339),
			"reason":          "early override",
			"approved_by_tty": true,
		},
		"history": []map[string]any{
			{
				"round_number": 1,
				"verdict":      "FAIL",
				"completed_at": approvedAt.Add(-time.Minute).Format(time.RFC3339),
			},
			{
				"round_number": 2,
				"verdict":      "PASS",
				"completed_at": approvedAt.Add(time.Minute).Format(time.RFC3339),
			},
			{
				"round_number": 3,
				"verdict":      "FAIL",
				"completed_at": approvedAt.Add(2 * time.Minute).Format(time.RFC3339),
			},
		},
	})
	sessHist, _, err := MigrateSessionRaw(approveThenPassThenFailRaw)
	if err != nil {
		t.Fatalf("MigrateSessionRaw approve->PASS->FAIL: %v", err)
	}
	if sessHist.HumanApproval.Binding != nil {
		t.Fatalf("approve -> PASS -> FAIL must leave HumanApproval.Binding == nil, got %+v", sessHist.HumanApproval.Binding)
	}
}

func TestMigrateNativeV2CannotSpoofLegacyFlag(t *testing.T) {
	t.Parallel()
	raw := []byte(`{
		"audit_id": "aud_v2_spoof",
		"schema_version": 2,
		"migrated_from_legacy": true,
		"audit_type": "code_delivery",
		"status": "completed",
		"latest_verdict": "PASS",
		"pass_binding": {
			"policy_version": "v1-legacy",
			"file_hashes_tracked": true,
			"deleted_files_tracked": true
		}
	}`)
	sess, migrated, err := MigrateSessionRaw(raw)
	if err != nil {
		t.Fatalf("MigrateSessionRaw v2: %v", err)
	}
	if migrated || sess.MigratedFromLegacy {
		t.Fatalf("native v2 must never set MigratedFromLegacy: migrated=%v flag=%v", migrated, sess.MigratedFromLegacy)
	}
	if sess.SchemaVersion != 2 {
		t.Fatalf("SchemaVersion = %d, want 2", sess.SchemaVersion)
	}
}

func TestMigrateLegacyTimestampOnlySessionReadable(t *testing.T) {
	t.Parallel()
	raw := []byte(`{
		"audit_id": "aud_ts_only",
		"status": "completed",
		"latest_verdict": "PASS",
		"total_rounds": 1,
		"history": [{"round_number": 1, "verdict": "PASS"}],
		"updated_at": "2026-12-01T08:00:00Z"
	}`)
	sess, migrated, err := MigrateSessionRaw(raw)
	if err != nil {
		t.Fatalf("MigrateSessionRaw timestamp-only: %v", err)
	}
	if !migrated || !sess.MigratedFromLegacy {
		t.Fatalf("expected migrated legacy flag true")
	}
	if sess.PassBinding != nil {
		t.Fatalf("timestamp-only session without snapshot tracking must have PassBinding == nil, got %+v", sess.PassBinding)
	}
	if len(sess.History) != 1 || sess.TotalRounds != 1 {
		t.Fatalf("expected history/status preserved, got rounds=%d history=%d", sess.TotalRounds, len(sess.History))
	}
}

func TestMigrateRejectsFutureSchemaVersion(t *testing.T) {
	t.Parallel()
	if _, _, err := MigrateSessionRaw([]byte(`{"audit_id":"aud_future","schema_version":999}`)); err == nil {
		t.Fatalf("expected error for future schema_version 999")
	}
	if _, _, err := MigrateSessionRaw([]byte(`{"audit_id":"aud_neg","schema_version":-1}`)); err == nil {
		t.Fatalf("expected error for negative schema_version -1")
	}
}

func TestListSessionsSkipsCorruptAndNonSessionFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// 1. Valid v1 session on disk.
	v1Raw := []byte(`{"audit_id":"aud_list_v1","status":"completed","latest_verdict":"FAIL"}`)
	if err := os.WriteFile(filepath.Join(dir, "aud_list_v1.json"), v1Raw, 0o600); err != nil {
		t.Fatalf("write v1: %v", err)
	}
	// 2. Valid v2 session on disk.
	v2Sess := &persistence.Session{
		AuditID:       "aud_list_v2",
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		Reviewers:     map[string]*persistence.ReviewerState{},
	}
	if err := store.Save(v2Sess); err != nil {
		t.Fatalf("Save v2: %v", err)
	}
	// 3. Corrupt/truncated JSON, .cancel, .lock, .tmp, non-session files, unrelated JSON, mismatched audit_id.
	_ = os.WriteFile(filepath.Join(dir, "aud_corrupt.json"), []byte(`{"audit_id":"aud_corrupt"`), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "aud_future.json"), []byte(`{"audit_id":"aud_future","schema_version":99}`), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "settings.json"), []byte(`{}`), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "aud_copy.json"), []byte(`{"audit_id":"aud_real","status":"completed"}`), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "aud_list_v1.cancel"), []byte("cancel\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "aud_list_v1.lock"), []byte(""), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "aud_list_v1.json.tmp.abcd"), []byte("{}"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "not_a_session.txt"), []byte("hello"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "bad.name.json"), []byte(`{"audit_id":"bad.name"}`), 0o600)
	_ = os.MkdirAll(filepath.Join(dir, "subdir.json"), 0o755)

	sessions, err := store.ListSessions()
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(sessions) != 2 {
		t.Fatalf("len(ListSessions) = %d, want 2: %+v", len(sessions), sessions)
	}
	got := map[string]*persistence.Session{}
	for _, s := range sessions {
		got[s.AuditID] = s
	}
	if got["aud_list_v1"] == nil || !got["aud_list_v1"].MigratedFromLegacy {
		t.Fatalf("expected aud_list_v1 with MigratedFromLegacy=true, got %+v", got["aud_list_v1"])
	}
	if got["aud_list_v2"] == nil || got["aud_list_v2"].MigratedFromLegacy {
		t.Fatalf("expected aud_list_v2 with MigratedFromLegacy=false, got %+v", got["aud_list_v2"])
	}
}

func TestHumanApprovalDigestDistinctForReasonAndSnapshot(t *testing.T) {
	t.Parallel()
	b1 := &types.PassBinding{
		PolicyVersion:       "v2.0",
		HeadSHA:             "head1",
		FileHashes:          map[string]string{"b.go": "100644:222", "a.go": "100644:111"},
		StagedFileHashes:    map[string]string{"s.go": "100644:333"},
		DeletedFiles:        []string{"del2.go", "del1.go"},
		FileHashesTracked:   true,
		DeletedFilesTracked: true,
	}
	ack := []string{"F-2", "F-1"}
	ackCopy := append([]string(nil), ack...)

	d1 := ComputeHumanApprovalDigest("aud_1", 2, types.VerdictEscalate, "reason A", ack, b1)
	if len(d1) != 64 {
		t.Fatalf("expected 64-char hex SHA-256, got %q", d1)
	}
	// Caller slice must not be mutated.
	if !reflect.DeepEqual(ack, ackCopy) {
		t.Fatalf("ComputeHumanApprovalDigest mutated caller ackIDs: got %v want %v", ack, ackCopy)
	}

	// Reordered ackIDs and reordered DeletedFiles produce identical digest.
	b1Reordered := &types.PassBinding{
		PolicyVersion:       "v2.0",
		HeadSHA:             "head1",
		FileHashes:          map[string]string{"a.go": "100644:111", "b.go": "100644:222"},
		StagedFileHashes:    map[string]string{"s.go": "100644:333"},
		DeletedFiles:        []string{"del1.go", "del2.go"},
		FileHashesTracked:   true,
		DeletedFilesTracked: true,
	}
	dSame := ComputeHumanApprovalDigest("aud_1", 2, types.VerdictEscalate, "reason A", []string{"F-1", "F-2"}, b1Reordered)
	if dSame != d1 {
		t.Fatalf("expected order-independent digest equality: %s vs %s", dSame, d1)
	}

	// Differing reason, ackIDs, round, verdict, auditID, or snapshot hashes yield distinct digests.
	if dReason := ComputeHumanApprovalDigest("aud_1", 2, types.VerdictEscalate, "reason B", ack, b1); dReason == d1 {
		t.Fatalf("differing reason yielded same digest")
	}
	if dAck := ComputeHumanApprovalDigest("aud_1", 2, types.VerdictEscalate, "reason A", []string{"F-1"}, b1); dAck == d1 {
		t.Fatalf("differing ackIDs yielded same digest")
	}
	if dRound := ComputeHumanApprovalDigest("aud_1", 3, types.VerdictEscalate, "reason A", ack, b1); dRound == d1 {
		t.Fatalf("differing round yielded same digest")
	}
	b2 := *b1
	b2.FileHashes = map[string]string{"a.go": "100644:999", "b.go": "100644:222"}
	if dSnap := ComputeHumanApprovalDigest("aud_1", 2, types.VerdictEscalate, "reason A", ack, &b2); dSnap == d1 {
		t.Fatalf("differing FileHashes yielded same digest")
	}
	b3 := *b1
	b3.HeadSHA = "head2"
	if dHead := ComputeHumanApprovalDigest("aud_1", 2, types.VerdictEscalate, "reason A", ack, &b3); dHead == d1 {
		t.Fatalf("differing HeadSHA yielded same digest")
	}
}

func TestBindPassSnapshotAndNonGitUnavailable(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	sess := &persistence.Session{
		AuditID:            "aud_bind_1",
		SchemaVersion:      1,
		MigratedFromLegacy: true,
		TotalRounds:        2,
		LatestVerdict:      types.VerdictPass,
		Reviewers:          map[string]*persistence.ReviewerState{},
	}
	gc := &types.TrustedGitContext{
		Available:        true,
		HeadFullSHA:      "head_full_1",
		HeadTreeSHA:      "tree_1",
		FileHashes:       map[string]string{"z.go": "100644:111"},
		StagedFileHashes: map[string]string{"s.go": "100644:222"},
		DeletedFiles:     []string{"b.go", "a.go"},
	}

	BindPassSnapshot(sess, gc, "v2.0", "ev_digest_1", now)

	if sess.SchemaVersion != persistence.CurrentSessionSchemaVersion || sess.MigratedFromLegacy {
		t.Fatalf("BindPassSnapshot must promote to v2 and clear MigratedFromLegacy: schema=%d migrated=%v",
			sess.SchemaVersion, sess.MigratedFromLegacy)
	}
	if sess.PassBinding == nil || sess.PassBinding.PolicyVersion != "v2.0" || sess.PassBinding.EvidenceDigest != "ev_digest_1" {
		t.Fatalf("unexpected PassBinding: %+v", sess.PassBinding)
	}
	if !reflect.DeepEqual(sess.PassBinding.DeletedFiles, []string{"a.go", "b.go"}) {
		t.Fatalf("DeletedFiles not sorted: %v", sess.PassBinding.DeletedFiles)
	}
	if sess.PassBinding.TreeSHA != "" {
		t.Fatalf("non-empty changes should leave TreeSHA empty, got %q", sess.PassBinding.TreeSHA)
	}
	// Dual-write parity.
	if !sess.VerifiedFileHashesTracked || !sess.VerifiedDeletedFilesTracked || sess.VerifiedGitUnavailable ||
		sess.VerifiedHeadSHA != "head_full_1" || sess.VerifiedFileHashes["z.go"] != "100644:111" ||
		sess.VerifiedStagedFileHashes["s.go"] != "100644:222" || !reflect.DeepEqual(sess.VerifiedDeletedFiles, []string{"a.go", "b.go"}) {
		t.Fatalf("dual-write Verified* mismatch: %+v", sess)
	}

	// Mutating VerifiedFileHashes must not alias PassBinding.FileHashes.
	sess.VerifiedFileHashes["z.go"] = "mutated"
	if sess.PassBinding.FileHashes["z.go"] != "100644:111" {
		t.Fatalf("VerifiedFileHashes aliased PassBinding.FileHashes")
	}

	// Non-Git / unavailable clears all snapshot hashes & sets GitUnavailable = true.
	BindPassSnapshot(sess, &types.TrustedGitContext{Available: false}, "v2.0", "ev_digest_ng", now.Add(time.Minute))
	if sess.PassBinding == nil || !sess.PassBinding.GitUnavailable || sess.PassBinding.FileHashesTracked || sess.PassBinding.DeletedFilesTracked ||
		len(sess.PassBinding.FileHashes) != 0 || len(sess.PassBinding.StagedFileHashes) != 0 || len(sess.PassBinding.DeletedFiles) != 0 ||
		sess.PassBinding.HeadSHA != "" || sess.PassBinding.TreeSHA != "" {
		t.Fatalf("unavailable git PassBinding not cleared: %+v", sess.PassBinding)
	}
	if !sess.VerifiedGitUnavailable || sess.VerifiedFileHashesTracked || sess.VerifiedDeletedFilesTracked ||
		len(sess.VerifiedFileHashes) != 0 || len(sess.VerifiedStagedFileHashes) != 0 || len(sess.VerifiedDeletedFiles) != 0 ||
		sess.VerifiedHeadSHA != "" || sess.VerifiedTreeSHA != "" {
		t.Fatalf("unavailable git Verified* not cleared: %+v", sess)
	}

	// Test BindHumanApproval keeps PassBinding separate.
	sess.LatestVerdict = types.VerdictEscalate
	priorPassBinding := sess.PassBinding
	BindHumanApproval(sess, &types.TrustedGitContext{
		Available:   true,
		HeadFullSHA: "head_ha",
		HeadTreeSHA: "tree_ha",
	}, "v2.0", "approved after review", []string{"F-1"}, now.Add(2*time.Minute))

	if sess.PassBinding != priorPassBinding {
		t.Fatalf("BindHumanApproval must keep PassBinding separate")
	}
	if sess.HumanApproval == nil || !sess.HumanApproval.ApprovedByTTY || sess.HumanApproval.OriginalVerdict != types.VerdictEscalate ||
		sess.HumanApproval.Binding == nil || sess.HumanApproval.Binding.TreeSHA != "tree_ha" || sess.HumanApproval.Binding.EvidenceDigest == "" {
		t.Fatalf("unexpected HumanApproval after BindHumanApproval: %+v", sess.HumanApproval)
	}
	if sess.VerifiedTreeSHA != "tree_ha" || sess.VerifiedHeadSHA != "head_ha" || sess.VerifiedGitUnavailable {
		t.Fatalf("BindHumanApproval did not dual-write Verified* fields: %+v", sess)
	}
}

func TestMigrateLegacyPassAndHumanApprovalOrdering(t *testing.T) {
	t.Parallel()
	t1 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 1, 10, 5, 0, 0, time.UTC)
	t3 := time.Date(2026, 12, 1, 10, 10, 0, 0, time.UTC)

	makeLegacy := func(approvedAt time.Time, history []map[string]any) []byte {
		raw, _ := json.Marshal(map[string]any{
			"audit_id":                       "aud_pass_ha_order",
			"schema_version":                 1,
			"status":                         "completed",
			"audit_type":                     "code_delivery",
			"latest_verdict":                 "PASS",
			"verified_head_sha":              "head_1",
			"verified_file_hashes":           map[string]string{"main.go": "100644:cafe"},
			"verified_file_hashes_tracked":   true,
			"verified_deleted_files_tracked": true,
			"human_approval": map[string]any{
				"approved_at":      approvedAt.Format(time.RFC3339),
				"reason":           "manual sign-off",
				"approved_by_tty":  true,
				"original_verdict": "PASS",
			},
			"history":    history,
			"updated_at": t3.Format(time.RFC3339),
		})
		return raw
	}

	// (a) PASS at T1 followed by HumanApproval at T2 -> HumanApproval overwrote shared Verified* on a VerdictPass record;
	// Task 1 spec requires LatestVerdict != VerdictPass to migrate HumanApproval.Binding, so BOTH bindings stay nil.
	sApproveLater, migrated, err := MigrateSessionRaw(makeLegacy(t2, []map[string]any{
		{"round_number": 1, "verdict": "PASS", "completed_at": t1.Format(time.RFC3339)},
	}))
	if err != nil || !migrated {
		t.Fatalf("PASS@T1 + HA@T2 MigrateSessionRaw failed: migrated=%v err=%v", migrated, err)
	}
	if sApproveLater.PassBinding != nil || sApproveLater.HumanApproval == nil || sApproveLater.HumanApproval.Binding != nil {
		t.Fatalf("PASS@T1 + HA@T2 must leave BOTH PassBinding and HumanApproval.Binding nil, got pass=%+v ha=%+v",
			sApproveLater.PassBinding, sApproveLater.HumanApproval)
	}

	// (b) HumanApproval at T1 followed by PASS at T2 -> attributes snapshot to PassBinding, HumanApproval.Binding == nil.
	sPassLater, migrated, err := MigrateSessionRaw(makeLegacy(t1, []map[string]any{
		{"round_number": 1, "verdict": "FAIL", "completed_at": t1.Add(-time.Minute).Format(time.RFC3339)},
		{"round_number": 2, "verdict": "PASS", "completed_at": t2.Format(time.RFC3339)},
	}))
	if err != nil || !migrated {
		t.Fatalf("HA@T1 + PASS@T2 MigrateSessionRaw failed: migrated=%v err=%v", migrated, err)
	}
	if sPassLater.HumanApproval.Binding != nil {
		t.Fatalf("HA@T1 + PASS@T2 must leave HumanApproval.Binding == nil, got %+v", sPassLater.HumanApproval.Binding)
	}
	if sPassLater.PassBinding == nil || !sPassLater.PassBinding.BoundAt.Equal(t2) ||
		sPassLater.PassBinding.PolicyVersion != LegacyPolicyVersion {
		t.Fatalf("HA@T1 + PASS@T2 must synthesize PassBinding with BoundAt=lastPass.CompletedAt (%v), not UpdatedAt (%v): %+v",
			t2, t3, sPassLater.PassBinding)
	}

	// (c) PASS + HumanApproval with empty History or equal timestamps -> both nil (fail-closed).
	sEmptyHist, _, err := MigrateSessionRaw(makeLegacy(t2, nil))
	if err != nil {
		t.Fatalf("empty History failed: %v", err)
	}
	if sEmptyHist.PassBinding != nil || sEmptyHist.HumanApproval.Binding != nil {
		t.Fatalf("empty History must leave both bindings nil, got pass=%+v ha=%+v",
			sEmptyHist.PassBinding, sEmptyHist.HumanApproval.Binding)
	}

	sEqualTS, _, err := MigrateSessionRaw(makeLegacy(t2, []map[string]any{
		{"round_number": 1, "verdict": "PASS", "completed_at": t2.Format(time.RFC3339)},
	}))
	if err != nil {
		t.Fatalf("equal timestamp failed: %v", err)
	}
	if sEqualTS.PassBinding != nil || sEqualTS.HumanApproval.Binding != nil {
		t.Fatalf("equal timestamps must leave both bindings nil, got pass=%+v ha=%+v",
			sEqualTS.PassBinding, sEqualTS.HumanApproval.Binding)
	}
}

func TestMigratePreV2StripsForgedBindings(t *testing.T) {
	t.Parallel()
	raw := []byte(`{
		"audit_id": "aud_forged_v1",
		"schema_version": 1,
		"status": "completed",
		"latest_verdict": "FAIL",
		"pass_binding": {
			"policy_version": "v2.0",
			"evidence_digest": "forged_digest",
			"file_hashes_tracked": true,
			"deleted_files_tracked": true
		},
		"human_approval": {
			"approved_at": "2026-12-01T10:00:00Z",
			"reason": "spoof",
			"approved_by_tty": true,
			"binding": {
				"policy_version": "v2.0",
				"evidence_digest": "forged_ha_digest",
				"file_hashes_tracked": true,
				"deleted_files_tracked": true
			}
		}
	}`)
	sess, migrated, err := MigrateSessionRaw(raw)
	if err != nil || !migrated {
		t.Fatalf("MigrateSessionRaw forged v1 failed: migrated=%v err=%v", migrated, err)
	}
	if sess.PassBinding != nil {
		t.Fatalf("forged pre-v2 pass_binding must be stripped, got %+v", sess.PassBinding)
	}
	if sess.HumanApproval == nil || sess.HumanApproval.Binding != nil {
		t.Fatalf("forged pre-v2 human_approval.binding must be stripped, got %+v", sess.HumanApproval)
	}
}

func TestMigrateLegacyHasPassAfterFailsClosedOnZeroCompletedAt(t *testing.T) {
	t.Parallel()
	approvedAt := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	// 1. Single PASS history entry with missing (zero) CompletedAt -> hasPassAfter must fail closed (true)
	//    so HumanApproval.Binding stays nil.
	rawZeroPass, _ := json.Marshal(map[string]any{
		"audit_id":                       "aud_zero_pass_ts",
		"schema_version":                 1,
		"status":                         "completed",
		"audit_type":                     "code_delivery",
		"latest_verdict":                 "FAIL",
		"verified_head_sha":              "head_1",
		"verified_file_hashes":           map[string]string{"main.go": "100644:cafe"},
		"verified_file_hashes_tracked":   true,
		"verified_deleted_files_tracked": true,
		"human_approval": map[string]any{
			"approved_at":      approvedAt.Format(time.RFC3339),
			"reason":           "risk accepted",
			"approved_by_tty":  true,
			"original_verdict": "FAIL",
		},
		"history": []map[string]any{
			{"round_number": 1, "verdict": "PASS"},
			{"round_number": 2, "verdict": "FAIL", "completed_at": approvedAt.Add(-time.Minute).Format(time.RFC3339)},
		},
		"updated_at": approvedAt.Add(time.Minute).Format(time.RFC3339),
	})
	sessZero, migrated, err := MigrateSessionRaw(rawZeroPass)
	if err != nil || !migrated {
		t.Fatalf("MigrateSessionRaw zero pass ts failed: migrated=%v err=%v", migrated, err)
	}
	if sessZero.HumanApproval == nil || sessZero.HumanApproval.Binding != nil {
		t.Fatalf("zero CompletedAt on VerdictPass history entry must fail closed and leave HumanApproval.Binding == nil, got %+v", sessZero.HumanApproval)
	}

	// 2. Earlier timestamped PASS plus another PASS entry with zero CompletedAt -> still ambiguous, fail closed.
	rawMixedPass, _ := json.Marshal(map[string]any{
		"audit_id":                       "aud_mixed_pass_ts",
		"schema_version":                 1,
		"status":                         "completed",
		"audit_type":                     "code_delivery",
		"latest_verdict":                 "ESCALATE",
		"verified_head_sha":              "head_1",
		"verified_file_hashes":           map[string]string{"main.go": "100644:cafe"},
		"verified_file_hashes_tracked":   true,
		"verified_deleted_files_tracked": true,
		"human_approval": map[string]any{
			"approved_at":      approvedAt.Format(time.RFC3339),
			"reason":           "risk accepted",
			"approved_by_tty":  true,
			"original_verdict": "ESCALATE",
		},
		"history": []map[string]any{
			{"round_number": 1, "verdict": "PASS", "completed_at": approvedAt.Add(-10 * time.Minute).Format(time.RFC3339)},
			{"round_number": 2, "verdict": "PASS"},
		},
	})
	sessMixed, _, err := MigrateSessionRaw(rawMixedPass)
	if err != nil {
		t.Fatalf("MigrateSessionRaw mixed pass ts failed: %v", err)
	}
	if sessMixed.HumanApproval == nil || sessMixed.HumanApproval.Binding != nil {
		t.Fatalf("mixed VerdictPass history with zero CompletedAt must leave HumanApproval.Binding == nil, got %+v", sessMixed.HumanApproval)
	}

	// 3. Direct unit check on hasPassAfter helper.
	if !hasPassAfter([]persistence.RoundHistoryEntry{{RoundNumber: 1, Verdict: types.VerdictPass}}, approvedAt) {
		t.Fatalf("hasPassAfter expected true on zero CompletedAt")
	}
	if hasPassAfter([]persistence.RoundHistoryEntry{{RoundNumber: 1, Verdict: types.VerdictPass, CompletedAt: approvedAt.Add(-time.Second)}}, approvedAt) {
		t.Fatalf("hasPassAfter expected false when PASS completed strictly before approvedAt")
	}
}

func TestMigrateLegacyPassBindingAnchoredToLastPassCompletedAt(t *testing.T) {
	t.Parallel()
	passCompletedAt := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	bumpedUpdatedAt := passCompletedAt.Add(3 * time.Hour)

	// Legacy PASS without HumanApproval where UpdatedAt was bumped hours later (e.g., late telemetry backfill):
	// PassBinding.BoundAt MUST stay anchored to lastPass.CompletedAt, NOT UpdatedAt.
	raw, _ := json.Marshal(map[string]any{
		"audit_id":                       "aud_pass_anchored",
		"schema_version":                 1,
		"status":                         "completed",
		"audit_type":                     "code_delivery",
		"latest_verdict":                 "PASS",
		"verified_head_sha":              "head_1",
		"verified_file_hashes":           map[string]string{"main.go": "100644:cafe"},
		"verified_file_hashes_tracked":   true,
		"verified_deleted_files_tracked": true,
		"history": []map[string]any{
			{"round_number": 1, "verdict": "FAIL", "completed_at": passCompletedAt.Add(-5 * time.Minute).Format(time.RFC3339)},
			{"round_number": 2, "verdict": "PASS", "completed_at": passCompletedAt.Format(time.RFC3339)},
		},
		"updated_at": bumpedUpdatedAt.Format(time.RFC3339),
	})
	sess, migrated, err := MigrateSessionRaw(raw)
	if err != nil || !migrated {
		t.Fatalf("MigrateSessionRaw pass anchored failed: migrated=%v err=%v", migrated, err)
	}
	if sess.PassBinding == nil {
		t.Fatalf("expected synthesized PassBinding, got nil")
	}
	if !sess.PassBinding.BoundAt.Equal(passCompletedAt) {
		t.Fatalf("PassBinding.BoundAt = %v, want lastPass.CompletedAt (%v), must NOT use bumped UpdatedAt (%v)",
			sess.PassBinding.BoundAt, passCompletedAt, bumpedUpdatedAt)
	}
}

func TestMigrateLegacyMixedTimestampedAndUndatedPassHistoryWithholdsPassBinding(t *testing.T) {
	t.Parallel()
	expiredPassAt := time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC)
	freshUpdatedAt := time.Date(2026, 12, 3, 18, 0, 0, 0, time.UTC)

	// 1. Mixed legacy PASS history: one expired timestamped PASS + one zero-CompletedAt PASS + fresh UpdatedAt.
	// Must classify as passHistoryAmbiguous and WITHHOLD PassBinding (nil), NEVER falling back to fresh UpdatedAt!
	for _, tc := range []struct {
		name    string
		history []map[string]any
	}{
		{
			name: "timestamped_then_undated",
			history: []map[string]any{
				{"round_number": 1, "verdict": "PASS", "completed_at": expiredPassAt.Format(time.RFC3339)},
				{"round_number": 2, "verdict": "PASS"},
			},
		},
		{
			name: "undated_then_timestamped",
			history: []map[string]any{
				{"round_number": 1, "verdict": "PASS"},
				{"round_number": 2, "verdict": "PASS", "completed_at": expiredPassAt.Format(time.RFC3339)},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(map[string]any{
				"audit_id":                       "aud_mixed_ambig_" + tc.name,
				"schema_version":                 1,
				"status":                         "completed",
				"audit_type":                     "code_delivery",
				"latest_verdict":                 "PASS",
				"verified_head_sha":              "head_1",
				"verified_file_hashes":           map[string]string{"main.go": "100644:cafe"},
				"verified_file_hashes_tracked":   true,
				"verified_deleted_files_tracked": true,
				"history":                        tc.history,
				"updated_at":                     freshUpdatedAt.Format(time.RFC3339),
			})
			sess, migrated, err := MigrateSessionRaw(raw)
			if err != nil || !migrated {
				t.Fatalf("MigrateSessionRaw failed: migrated=%v err=%v", migrated, err)
			}
			if sess.PassBinding != nil {
				t.Fatalf("mixed timestamped + undated PASS history must withhold PassBinding (got %+v)", sess.PassBinding)
			}
		})
	}

	// 2. Mixed legacy PASS history WITH HumanApproval (ApprovedByTTY) -> still ambiguous, both nil.
	approvedAt := expiredPassAt.Add(time.Hour)
	rawMixedWithHA, _ := json.Marshal(map[string]any{
		"audit_id":                       "aud_mixed_ambig_ha",
		"schema_version":                 1,
		"status":                         "completed",
		"audit_type":                     "code_delivery",
		"latest_verdict":                 "PASS",
		"verified_head_sha":              "head_1",
		"verified_file_hashes":           map[string]string{"main.go": "100644:cafe"},
		"verified_file_hashes_tracked":   true,
		"verified_deleted_files_tracked": true,
		"human_approval": map[string]any{
			"approved_at":      approvedAt.Format(time.RFC3339),
			"reason":           "old override",
			"approved_by_tty":  true,
			"original_verdict": "FAIL",
		},
		"history": []map[string]any{
			{"round_number": 1, "verdict": "PASS"},
			{"round_number": 2, "verdict": "PASS", "completed_at": approvedAt.Add(time.Minute).Format(time.RFC3339)},
		},
		"updated_at": freshUpdatedAt.Format(time.RFC3339),
	})
	sessMixedHA, _, err := MigrateSessionRaw(rawMixedWithHA)
	if err != nil {
		t.Fatalf("MigrateSessionRaw mixed with HA: %v", err)
	}
	if sessMixedHA.PassBinding != nil || sessMixedHA.HumanApproval.Binding != nil {
		t.Fatalf("mixed PASS history with HumanApproval must leave both bindings nil, got pass=%+v ha=%+v",
			sessMixedHA.PassBinding, sessMixedHA.HumanApproval.Binding)
	}

	// 3. passHistoryAbsent (no VerdictPass entries in History, only FAIL) -> preserves legacy compatibility fallback anchored to UpdatedAt.
	rawAbsentPass, _ := json.Marshal(map[string]any{
		"audit_id":                       "aud_pass_absent_compat",
		"schema_version":                 1,
		"status":                         "completed",
		"audit_type":                     "code_delivery",
		"latest_verdict":                 "PASS",
		"verified_head_sha":              "head_1",
		"verified_file_hashes":           map[string]string{"main.go": "100644:cafe"},
		"verified_file_hashes_tracked":   true,
		"verified_deleted_files_tracked": true,
		"history": []map[string]any{
			{"round_number": 1, "verdict": "FAIL", "completed_at": expiredPassAt.Format(time.RFC3339)},
		},
		"updated_at": freshUpdatedAt.Format(time.RFC3339),
	})
	sessAbsent, _, err := MigrateSessionRaw(rawAbsentPass)
	if err != nil {
		t.Fatalf("MigrateSessionRaw absent PASS: %v", err)
	}
	if sessAbsent.PassBinding == nil || !sessAbsent.PassBinding.BoundAt.Equal(freshUpdatedAt) {
		t.Fatalf("passHistoryAbsent compatibility fallback expected PassBinding anchored to UpdatedAt (%v), got %+v",
			freshUpdatedAt, sessAbsent.PassBinding)
	}
}

func TestMigrateLiteralFixturesV0V1V2ReceiptsOldReaderAndV3FailClosed(t *testing.T) {
	t.Parallel()
	if persistence.LegacyBindingMaxSchemaVersion != 1 || persistence.NativeBindingMinSchemaVersion != 2 || persistence.CurrentSessionSchemaVersion != 2 {
		t.Fatalf("unexpected schema constants: legacyMax=%d nativeMin=%d current=%d",
			persistence.LegacyBindingMaxSchemaVersion, persistence.NativeBindingMinSchemaVersion, persistence.CurrentSessionSchemaVersion)
	}

	// 1. Literal schema_version: 0 (omitted) fixture -> legacy binding synthesized, SchemaVersion stays 0.
	rawV0 := []byte(`{
		"audit_id": "aud_fix_v0",
		"status": "completed",
		"latest_verdict": "PASS",
		"verified_head_sha": "1111111111111111111111111111111111111111",
		"verified_file_hashes": {"main.go": "100644:aaaa"},
		"verified_file_hashes_tracked": true,
		"verified_deleted_files_tracked": true,
		"updated_at": "2026-12-01T10:00:00Z"
	}`)
	s0, m0, err := MigrateSessionRaw(rawV0)
	if err != nil || !m0 || !s0.MigratedFromLegacy || s0.SchemaVersion != 0 {
		t.Fatalf("v0 fixture mismatch: sess=%+v migrated=%v err=%v", s0, m0, err)
	}
	if s0.PassBinding == nil || s0.PassBinding.PolicyVersion != LegacyPolicyVersion || s0.PassBinding.FileHashes["main.go"] != "100644:aaaa" {
		t.Fatalf("v0 synthesized PassBinding mismatch: %+v", s0.PassBinding)
	}

	// 2. Literal schema_version: 1 fixture -> legacy binding synthesized, SchemaVersion stays 1.
	rawV1 := []byte(`{
		"schema_version": 1,
		"audit_id": "aud_fix_v1",
		"status": "completed",
		"audit_type": "code_delivery",
		"latest_verdict": "PASS",
		"verified_tree_sha": "2222222222222222222222222222222222222222",
		"updated_at": "2026-12-01T11:00:00Z"
	}`)
	s1, m1, err := MigrateSessionRaw(rawV1)
	if err != nil || !m1 || !s1.MigratedFromLegacy || s1.SchemaVersion != 1 {
		t.Fatalf("v1 fixture mismatch: sess=%+v migrated=%v err=%v", s1, m1, err)
	}
	if s1.PassBinding == nil || s1.PassBinding.PolicyVersion != LegacyPolicyVersion || s1.PassBinding.TreeSHA != "2222222222222222222222222222222222222222" {
		t.Fatalf("v1 synthesized PassBinding mismatch: %+v", s1.PassBinding)
	}

	// 3. Literal schema_version: 2 fixture (without receipts) -> native bindings preserved verbatim.
	boundAt := time.Date(2026, 12, 3, 14, 30, 0, 0, time.UTC)
	haBoundAt := time.Date(2026, 12, 3, 15, 0, 0, 0, time.UTC)
	rawV2 := []byte(`{
		"schema_version": 2,
		"audit_id": "aud_fix_v2",
		"status": "completed",
		"audit_type": "code_delivery",
		"latest_verdict": "PASS",
		"pass_binding": {
			"policy_version": "v2.0",
			"evidence_digest": "ev_pass_digest_v2",
			"head_sha": "3333333333333333333333333333333333333333",
			"file_hashes": {"app.go": "100644:bbbb"},
			"file_hashes_tracked": true,
			"deleted_files_tracked": true,
			"bound_at": "2026-12-03T14:30:00Z"
		},
		"human_approval": {
			"approved_at": "2026-12-03T15:00:00Z",
			"reason": "human sign-off",
			"approved_by_tty": true,
			"original_verdict": "ESCALATE",
			"binding": {
				"policy_version": "v2.0",
				"evidence_digest": "ev_ha_digest_v2",
				"tree_sha": "4444444444444444444444444444444444444444",
				"file_hashes_tracked": true,
				"deleted_files_tracked": true,
				"bound_at": "2026-12-03T15:00:00Z"
			}
		}
	}`)
	s2, m2, err := MigrateSessionRaw(rawV2)
	if err != nil || m2 || s2.MigratedFromLegacy || s2.SchemaVersion != 2 {
		t.Fatalf("v2 fixture mismatch: sess=%+v migrated=%v err=%v", s2, m2, err)
	}
	if s2.PassBinding == nil || s2.PassBinding.PolicyVersion != "v2.0" ||
		s2.PassBinding.EvidenceDigest != "ev_pass_digest_v2" || !s2.PassBinding.BoundAt.Equal(boundAt) {
		t.Fatalf("v2 PassBinding not preserved verbatim: %+v", s2.PassBinding)
	}
	if s2.HumanApproval == nil || s2.HumanApproval.Binding == nil ||
		s2.HumanApproval.Binding.PolicyVersion != "v2.0" ||
		s2.HumanApproval.Binding.EvidenceDigest != "ev_ha_digest_v2" ||
		!s2.HumanApproval.Binding.BoundAt.Equal(haBoundAt) {
		t.Fatalf("v2 HumanApproval.Binding not preserved verbatim: %+v", s2.HumanApproval)
	}

	// 4. Literal schema_version: 2 WITH reverify_receipts & cancel_receipts -> round-trips cleanly on Store
	//    without altering SchemaVersion == 2, AND remains 100% readable by a simulated old-v2 struct reader!
	recAt := time.Date(2026, 12, 4, 9, 15, 0, 0, time.UTC)
	cancelAt := time.Date(2026, 12, 4, 9, 20, 0, 0, time.UTC)
	rawV2Receipts := []byte(`{
		"schema_version": 2,
		"audit_id": "aud_fix_v2_receipts",
		"status": "completed",
		"audit_type": "code_delivery",
		"latest_verdict": "PASS",
		"request": {
			"workspace_path": "/repo/demo",
			"objective": "verify receipts compat",
			"roles": ["security", "concurrency"],
			"baseline_id": "base_01",
			"cost_budget_usd": 4.5
		},
		"pass_binding": {
			"policy_version": "v2.1",
			"evidence_digest": "ev_pass_receipts_digest",
			"head_sha": "5555555555555555555555555555555555555555",
			"file_hashes": {"store.go": "100644:cccc"},
			"file_hashes_tracked": true,
			"deleted_files_tracked": true,
			"bound_at": "2026-12-03T14:30:00Z"
		},
		"human_approval": {
			"approved_at": "2026-12-03T15:00:00Z",
			"reason": "verified compat",
			"approved_by_tty": true,
			"original_verdict": "ESCALATE",
			"binding": {
				"policy_version": "v2.1",
				"evidence_digest": "ev_ha_receipts_digest",
				"head_sha": "5555555555555555555555555555555555555555",
				"tree_sha": "6666666666666666666666666666666666666666",
				"file_hashes_tracked": true,
				"deleted_files_tracked": true,
				"bound_at": "2026-12-03T15:00:00Z"
			}
		},
		"reverify_receipts": {
			"op_rev_1": {
				"key": "op_rev_1",
				"request_fingerprint": "fp_rev_1",
				"resource_id": "aud_fix_v2_receipts",
				"attempt_id": "att_rev_1",
				"round": 2,
				"status": "completed",
				"recorded_at": "2026-12-04T09:15:00Z"
			}
		},
		"cancel_receipts": {
			"op_can_1": {
				"key": "op_can_1",
				"request_fingerprint": "fp_can_1",
				"resource_id": "aud_fix_v2_receipts",
				"attempt_id": "att_can_1",
				"status": "cancelled",
				"recorded_at": "2026-12-04T09:20:00Z"
			}
		}
	}`)
	s2r, m2r, err := MigrateSessionRaw(rawV2Receipts)
	if err != nil || m2r || s2r.MigratedFromLegacy || s2r.SchemaVersion != 2 {
		t.Fatalf("v2+receipts MigrateSessionRaw failed: sess=%+v migrated=%v err=%v", s2r, m2r, err)
	}
	wantRev := types.OpReceipt{
		Key:                "op_rev_1",
		RequestFingerprint: "fp_rev_1",
		ResourceID:         "aud_fix_v2_receipts",
		AttemptID:          "att_rev_1",
		Round:              2,
		Status:             "completed",
		RecordedAt:         recAt,
	}
	wantCan := types.OpReceipt{
		Key:                "op_can_1",
		RequestFingerprint: "fp_can_1",
		ResourceID:         "aud_fix_v2_receipts",
		AttemptID:          "att_can_1",
		Status:             "cancelled",
		RecordedAt:         cancelAt,
	}
	if !reflect.DeepEqual(s2r.ReverifyReceipts["op_rev_1"], wantRev) {
		t.Fatalf("ReverifyReceipts mismatch:\n got:  %+v\n want: %+v", s2r.ReverifyReceipts["op_rev_1"], wantRev)
	}
	if !reflect.DeepEqual(s2r.CancelReceipts["op_can_1"], wantCan) {
		t.Fatalf("CancelReceipts mismatch:\n got:  %+v\n want: %+v", s2r.CancelReceipts["op_can_1"], wantCan)
	}

	// Round-trip through Store.Save + Store.Update + Store.Load preserving SchemaVersion == 2 & receipts.
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if err := store.Save(s2r); err != nil {
		t.Fatalf("Save v2+receipts: %v", err)
	}
	updated, err := store.Update("aud_fix_v2_receipts", func(s *persistence.Session) error {
		s.Warnings = append(s.Warnings, "round-trip check")
		return nil
	})
	if err != nil {
		t.Fatalf("Update v2+receipts: %v", err)
	}
	if updated.SchemaVersion != 2 || !reflect.DeepEqual(updated.ReverifyReceipts["op_rev_1"], wantRev) ||
		!reflect.DeepEqual(updated.CancelReceipts["op_can_1"], wantCan) {
		t.Fatalf("Update altered SchemaVersion or receipts: schema=%d rev=%+v can=%+v",
			updated.SchemaVersion, updated.ReverifyReceipts, updated.CancelReceipts)
	}
	reloaded, err := store.Load("aud_fix_v2_receipts")
	if err != nil {
		t.Fatalf("Load v2+receipts: %v", err)
	}
	if reloaded.SchemaVersion != 2 || reloaded.MigratedFromLegacy ||
		!reflect.DeepEqual(reloaded.ReverifyReceipts["op_rev_1"], wantRev) ||
		!reflect.DeepEqual(reloaded.CancelReceipts["op_can_1"], wantCan) {
		t.Fatalf("reloaded v2+receipts mismatch: %+v", reloaded)
	}

	// 5. Simulated old-v2 reader struct (lacking additive ReverifyReceipts, CancelReceipts, Roles, BaselineID, CostBudgetUSD)
	//    decoding the persisted v2 JSON file preserves PassBinding & HumanApproval.Binding provenance verbatim!
	type oldV2HumanApproval struct {
		ApprovedAt      time.Time          `json:"approved_at"`
		Reason          string             `json:"reason"`
		ApprovedByTTY   bool               `json:"approved_by_tty"`
		OriginalVerdict types.Verdict      `json:"original_verdict,omitempty"`
		Binding         *types.PassBinding `json:"binding,omitempty"`
	}
	type oldV2Session struct {
		SchemaVersion int                 `json:"schema_version,omitempty"`
		AuditID       string              `json:"audit_id"`
		Status        types.JobStatus     `json:"status"`
		AuditType     types.AuditType     `json:"audit_type"`
		LatestVerdict types.Verdict       `json:"latest_verdict,omitempty"`
		PassBinding   *types.PassBinding  `json:"pass_binding,omitempty"`
		HumanApproval *oldV2HumanApproval `json:"human_approval,omitempty"`
	}
	diskBytes, err := os.ReadFile(store.SessionPath("aud_fix_v2_receipts"))
	if err != nil {
		t.Fatalf("read persisted v2+receipts JSON: %v", err)
	}
	var oldDecoded oldV2Session
	if err := json.Unmarshal(diskBytes, &oldDecoded); err != nil {
		t.Fatalf("old-v2 reader unmarshal failed: %v", err)
	}
	if oldDecoded.SchemaVersion != 2 || oldDecoded.AuditID != "aud_fix_v2_receipts" {
		t.Fatalf("old-v2 decoded header mismatch: %+v", oldDecoded)
	}
	if oldDecoded.PassBinding == nil ||
		oldDecoded.PassBinding.PolicyVersion != "v2.1" ||
		oldDecoded.PassBinding.EvidenceDigest != "ev_pass_receipts_digest" ||
		!oldDecoded.PassBinding.BoundAt.Equal(boundAt) {
		t.Fatalf("old-v2 reader lost PassBinding provenance: %+v", oldDecoded.PassBinding)
	}
	if oldDecoded.HumanApproval == nil || oldDecoded.HumanApproval.Binding == nil ||
		oldDecoded.HumanApproval.Binding.PolicyVersion != "v2.1" ||
		oldDecoded.HumanApproval.Binding.EvidenceDigest != "ev_ha_receipts_digest" ||
		!oldDecoded.HumanApproval.Binding.BoundAt.Equal(haBoundAt) {
		t.Fatalf("old-v2 reader lost HumanApproval.Binding provenance: %+v", oldDecoded.HumanApproval)
	}

	// 6. Literal schema_version: 3 fixture -> fails closed on MigrateSessionRaw AND Store.Load!
	rawV3 := []byte(`{"schema_version":3,"audit_id":"aud_fix_v3","status":"completed"}`)
	if _, _, err := MigrateSessionRaw(rawV3); err == nil {
		t.Fatalf("MigrateSessionRaw expected fail-closed error for schema_version: 3")
	}
	if err := os.WriteFile(filepath.Join(store.dir, "aud_fix_v3.json"), rawV3, 0o600); err != nil {
		t.Fatalf("write v3 fixture: %v", err)
	}
	if _, err := store.Load("aud_fix_v3"); err == nil {
		t.Fatalf("Store.Load expected fail-closed error for schema_version: 3")
	}
}
