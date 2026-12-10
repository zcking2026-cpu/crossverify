package session

import (
	"encoding/json"
	"errors"
	"fmt"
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

func TestAtomicSaveLoadAndConcurrentSafety(t *testing.T) {
	t.Parallel()
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	base := &persistence.Session{
		AuditID:       "audit_001",
		Status:        types.JobCompleted,
		OwnerPID:      1234,
		HostFamily:    "google",
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: "d:/project/demo",
		LatestVerdict: types.VerdictPass,
		Reviewers:     map[string]*persistence.ReviewerState{},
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
	t.Parallel()
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	sess := &persistence.Session{
		AuditID:          "audit_stale",
		Status:           types.JobRunning,
		OwnerPID:         999999999,
		TotalRounds:      1,
		SubstantiveRound: 1,
		LatestVerdict:    types.VerdictFail,
		History: []persistence.RoundHistoryEntry{
			{RoundNumber: 1, SubstantiveRound: 1, Verdict: types.VerdictFail},
		},
		Reviewers: map[string]*persistence.ReviewerState{},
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
	t.Parallel()
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if err := store.Save(&persistence.Session{
		AuditID:       "audit_c1",
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		Status:        types.JobRunning,
		AuditType:     types.AuditCodeDelivery,
		Reviewers:     map[string]*persistence.ReviewerState{},
	}); err != nil {
		t.Fatalf("Save: %v", err)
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
	t.Parallel()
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

func TestStoreLoadNonexistentLeavesNoLockAndClearCancelMarkerValidatesID(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// Nonexistent Load MUST return os.ErrNotExist and leave ZERO .lock files on disk.
	_, err = store.Load("aud_nonexistent_123")
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load nonexistent expected os.ErrNotExist, got %v", err)
	}
	entries, rerr := os.ReadDir(dir)
	if rerr != nil {
		t.Fatalf("ReadDir: %v", rerr)
	}
	if len(entries) != 0 {
		t.Fatalf("nonexistent Load created orphaned files: %+v", entries)
	}
	if got := store.ActiveLockCount(); got != 0 {
		t.Fatalf("ActiveLockCount = %d, want 0", got)
	}

	// ClearCancelMarker MUST reject invalid IDs instead of returning nil.
	for _, badID := range []string{"", "../escape", "bad.id", "aud/slash"} {
		if err := store.ClearCancelMarker(badID); err == nil {
			t.Fatalf("ClearCancelMarker(%q) expected validation error, got nil", badID)
		}
	}
}

func TestStoreReadOnlySessionsDirLoadAndListSessions(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	dir := filepath.Join(base, "sessions")
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// Seed 2 valid sessions (1 v2 + 1 legacy v1) and 1 corrupt/1 future JSON file.
	v2Sess := &persistence.Session{
		AuditID:       "aud_ro_v2",
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: "/tmp/repo",
		LatestVerdict: types.VerdictPass,
		PassBinding: &types.PassBinding{
			PolicyVersion:       "v2.0",
			EvidenceDigest:      "dig",
			TreeSHA:             strings.Repeat("a", 40),
			FileHashesTracked:   true,
			DeletedFilesTracked: true,
			BoundAt:             time.Now().UTC(),
		},
		Reviewers: map[string]*persistence.ReviewerState{},
	}
	if err := store.Save(v2Sess); err != nil {
		t.Fatalf("Save v2Sess: %v", err)
	}
	// Save a second session with its .lock removed before locking dir read-only.
	if err := os.WriteFile(filepath.Join(dir, "aud_ro_v1.json"), []byte(`{"audit_id":"aud_ro_v1","schema_version":1,"status":"completed","audit_type":"code_delivery","latest_verdict":"PASS","verified_tree_sha":"`+strings.Repeat("b", 40)+`"}`), 0o600); err != nil {
		t.Fatalf("write v1: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "aud_ro_corrupt.json"), []byte(`{"audit_id":"aud_ro_corrupt"`), 0o600); err != nil {
		t.Fatalf("write corrupt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "aud_ro_future.json"), []byte(`{"audit_id":"aud_ro_future","schema_version":99}`), 0o600); err != nil {
		t.Fatalf("write future: %v", err)
	}

	if runtime.GOOS != "windows" {
		// Remove aud_ro_v2.lock so neither session has a pre-existing .lock, and also seed a third
		// session WITH an existing read-only .lock to exercise LOCK_SH on O_RDONLY.
		_ = os.Remove(filepath.Join(dir, "aud_ro_v2.lock"))
		if err := os.WriteFile(filepath.Join(dir, "aud_ro_withlock.json"), []byte(`{"audit_id":"aud_ro_withlock","schema_version":2,"status":"completed","audit_type":"code_delivery","latest_verdict":"FAIL"}`), 0o400); err != nil {
			t.Fatalf("write withlock: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "aud_ro_withlock.lock"), []byte{}, 0o400); err != nil {
			t.Fatalf("write withlock.lock: %v", err)
		}
		if err := os.Chmod(filepath.Join(dir, "aud_ro_v2.json"), 0o400); err != nil {
			t.Fatalf("chmod v2 json: %v", err)
		}
		if err := os.Chmod(filepath.Join(dir, "aud_ro_v1.json"), 0o400); err != nil {
			t.Fatalf("chmod v1 json: %v", err)
		}
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatalf("chmod dir 0500: %v", err)
		}
		t.Cleanup(func() {
			_ = os.Chmod(dir, 0o700)
			_ = os.Chmod(filepath.Join(dir, "aud_ro_v2.json"), 0o600)
			_ = os.Chmod(filepath.Join(dir, "aud_ro_v1.json"), 0o600)
			_ = os.Chmod(filepath.Join(dir, "aud_ro_withlock.json"), 0o600)
			_ = os.Chmod(filepath.Join(dir, "aud_ro_withlock.lock"), 0o600)
		})

		roStore, err := NewStore(dir)
		if err != nil {
			t.Fatalf("NewStore on read-only dir: %v", err)
		}
		if loaded, err := roStore.Load("aud_ro_v2"); err != nil || loaded.AuditID != "aud_ro_v2" {
			t.Fatalf("Load(aud_ro_v2) on 0500 dir failed: loaded=%+v err=%v", loaded, err)
		}
		if loaded, err := roStore.Load("aud_ro_withlock"); err != nil || loaded.AuditID != "aud_ro_withlock" {
			t.Fatalf("Load(aud_ro_withlock) on 0500 dir failed: loaded=%+v err=%v", loaded, err)
		}
		if _, err := roStore.Load("aud_ro_missing"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Load(missing) on 0500 dir expected os.ErrNotExist, got %v", err)
		}

		sessions, err := roStore.ListSessions()
		if err != nil {
			t.Fatalf("ListSessions on 0500 dir: %v", err)
		}
		if len(sessions) != 3 {
			t.Fatalf("ListSessions on 0500 dir got %d sessions, want 3 (all valid sessions, skipping corrupt/future)", len(sessions))
		}
	} else {
		// On Windows, mark an existing .lock file read-only (0o444) so exclusive O_CREATE|O_RDWR fails
		// with os.ErrPermission and verify Load & ListSessions succeed via shared read-only lock.
		if err := os.Chmod(filepath.Join(dir, "aud_ro_v2.lock"), 0o444); err != nil {
			t.Fatalf("chmod lock read-only: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(filepath.Join(dir, "aud_ro_v2.lock"), 0o600) })

		if loaded, err := store.Load("aud_ro_v2"); err != nil || loaded.AuditID != "aud_ro_v2" {
			t.Fatalf("Load with read-only .lock failed: loaded=%+v err=%v", loaded, err)
		}
		sessions, err := store.ListSessions()
		if err != nil {
			t.Fatalf("ListSessions with read-only .lock failed: %v", err)
		}
		if len(sessions) != 2 {
			t.Fatalf("ListSessions got %d sessions, want 2", len(sessions))
		}
	}

	// Symlink lock file MUST still be refused in Load even when using read-lock path.
	symDir := filepath.Join(base, "symlock_sessions")
	symStore, err := NewStore(symDir)
	if err != nil {
		t.Fatalf("NewStore symDir: %v", err)
	}
	rawValid, _ := json.Marshal(v2Sess)
	if err := os.WriteFile(filepath.Join(symDir, "aud_ro_v2.json"), rawValid, 0o600); err != nil {
		t.Fatalf("write symDir json: %v", err)
	}
	targetFile := filepath.Join(base, "victim.txt")
	_ = os.WriteFile(targetFile, []byte("keep"), 0o600)
	if err := os.Symlink(targetFile, filepath.Join(symDir, "aud_ro_v2.lock")); err != nil {
		if runtime.GOOS == "windows" {
			t.Logf("skipping symlink lock refusal check on Windows without symlink privilege: %v", err)
			return
		}
		t.Fatalf("os.Symlink: %v", err)
	}
	if _, err := symStore.Load("aud_ro_v2"); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("Load with symlinked .lock MUST fail closed, got %v", err)
	}
}

func TestStoreListAuthCandidatesProjection(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

	v2Sess := &persistence.Session{
		AuditID:       "aud_proj_v2",
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryCommitted,
		WorkspacePath: "/repo/proj",
		LatestVerdict: types.VerdictPass,
		UpdatedAt:     now,
		PassBinding: &types.PassBinding{
			PolicyVersion:       "v2.0",
			EvidenceDigest:      "dig_v2",
			HeadSHA:             strings.Repeat("a", 40),
			TreeSHA:             strings.Repeat("b", 40),
			FileHashesTracked:   true,
			DeletedFilesTracked: true,
			BoundAt:             now,
		},
		Reviewers: map[string]*persistence.ReviewerState{},
	}
	if err := store.Save(v2Sess); err != nil {
		t.Fatalf("Save v2: %v", err)
	}

	// Legacy v1 record with VerifiedGitUnavailable=true.
	if err := os.WriteFile(filepath.Join(dir, "aud_proj_v1_nogit.json"), []byte(`{
		"audit_id": "aud_proj_v1_nogit",
		"schema_version": 1,
		"status": "completed",
		"audit_type": "code_delivery",
		"workspace_path": "/repo/proj",
		"latest_verdict": "PASS",
		"verified_git_unavailable": true,
		"updated_at": "2026-12-03T12:00:00Z"
	}`), 0o600); err != nil {
		t.Fatalf("write legacy v1: %v", err)
	}
	// Corrupt record skipped cleanly.
	_ = os.WriteFile(filepath.Join(dir, "aud_corrupt.json"), []byte(`{bad`), 0o600)

	cands, err := store.ListAuthCandidates()
	if err != nil {
		t.Fatalf("ListAuthCandidates: %v", err)
	}
	if len(cands) != 2 {
		t.Fatalf("len(ListAuthCandidates) = %d, want 2", len(cands))
	}
	byID := map[string]PassAuthCandidate{}
	for _, c := range cands {
		byID[c.AuditID] = c
	}

	c2, ok := byID["aud_proj_v2"]
	if !ok || c2.MigratedFromLegacy || c2.DeliveryMode != types.DeliveryCommitted || c2.PassBinding == nil || c2.PassBinding.EvidenceDigest != "dig_v2" {
		t.Fatalf("unexpected v2 PassAuthCandidate: %+v (ok=%v)", c2, ok)
	}
	c1, ok := byID["aud_proj_v1_nogit"]
	if !ok || !c1.MigratedFromLegacy || !c1.VerifiedGitUnavailable || c1.PassBinding != nil {
		t.Fatalf("unexpected v1 PassAuthCandidate: %+v (ok=%v)", c1, ok)
	}
}

func TestStoreApproveAuditAndCollectUnresolvedFindings(t *testing.T) {
	t.Parallel()
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t0 := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

	sess := &persistence.Session{
		AuditID:       "aud_approve_helper",
		SchemaVersion: 1,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: "", // intentionally empty to test Request.WorkspacePath fallback
		Request:       persistence.PersistedAuditSpec{WorkspacePath: "/repo/fallback"},
		TotalRounds:   2,
		LatestVerdict: types.VerdictFail,
		LatestSingle: &types.RoundResult{
			Verdict: types.VerdictFail,
			Findings: []types.Finding{
				{ID: "F-002", Status: types.StatusRegressed},
				{ID: "F-001", Status: types.StatusOpen},
				{ID: "F-009", Status: types.StatusFixed},
			},
		},
		Reviewers: map[string]*persistence.ReviewerState{
			"r1": {
				LatestResult: &types.RoundResult{
					Verdict: types.VerdictFail,
					Findings: []types.Finding{
						{ID: "F-002", Status: types.StatusRegressed}, // duplicate ID deduped
						{ID: "F-003", Status: types.StatusDisputed},
						{ID: "F-010", Status: types.StatusWithdrawn},
					},
				},
			},
		},
		UpdatedAt: t0,
	}
	if err := store.Save(sess); err != nil {
		t.Fatalf("Save: %v", err)
	}

	preview, err := store.LoadApprovalPreview("aud_approve_helper")
	if err != nil {
		t.Fatalf("LoadApprovalPreview: %v", err)
	}
	if preview.WorkspacePath != "/repo/fallback" {
		t.Fatalf("WorkspacePath fallback = %q, want /repo/fallback", preview.WorkspacePath)
	}
	wantIDs := []string{"F-001", "F-002", "F-003"}
	gotIDs := CollectUnresolvedFindingIDs(sess)
	if fmt.Sprint(gotIDs) != fmt.Sprint(wantIDs) || fmt.Sprint(preview.OpenFindingIDs) != fmt.Sprint(wantIDs) {
		t.Fatalf("unresolved IDs = %v / preview=%v, want %v", gotIDs, preview.OpenFindingIDs, wantIDs)
	}

	// Staleness mismatch must abort ApproveAudit without writing HumanApproval.
	if _, _, err := store.ApproveAudit(ApproveAuditRequest{
		AuditID:         "aud_approve_helper",
		CheckStaleness:  true,
		OrigTotalRounds: 1, // stale round
		OrigUpdatedAt:   t0,
		Reason:          "stale check",
		PolicyVersion:   "v2.0",
		GitContext:      &types.TrustedGitContext{Available: true, HeadFullSHA: strings.Repeat("a", 40), HeadTreeSHA: strings.Repeat("b", 40)},
	}); err == nil || !strings.Contains(err.Error(), "changed while awaiting confirmation") {
		t.Fatalf("expected staleness error, got %v", err)
	}

	// Unavailable Git context must fail closed.
	if _, _, err := store.ApproveAudit(ApproveAuditRequest{
		AuditID:       "aud_approve_helper",
		Reason:        "git unavail",
		PolicyVersion: "v2.0",
		CollectGit: func(ws string) (*types.TrustedGitContext, error) {
			if ws != "/repo/fallback" {
				t.Fatalf("CollectGit received %q, want /repo/fallback", ws)
			}
			return &types.TrustedGitContext{Available: false}, nil
		},
	}); err == nil || !strings.Contains(err.Error(), "Git workspace snapshot is unavailable") {
		t.Fatalf("expected unavailable git error, got %v", err)
	}

	// Valid ApproveAudit promotes to v2 and records F-001, F-002 (REGRESSED), F-003.
	approveTime := t0.Add(time.Minute)
	updated, gotAt, err := store.ApproveAudit(ApproveAuditRequest{
		AuditID:         "aud_approve_helper",
		CheckStaleness:  true,
		OrigTotalRounds: preview.TotalRounds,
		OrigUpdatedAt:   preview.UpdatedAt,
		Reason:          "risk accepted",
		AcknowledgedIDs: preview.OpenFindingIDs,
		PolicyVersion:   "v2.0",
		Now:             approveTime,
		CollectGit: func(ws string) (*types.TrustedGitContext, error) {
			return &types.TrustedGitContext{
				Available:   true,
				HeadFullSHA: strings.Repeat("a", 40),
				HeadTreeSHA: strings.Repeat("b", 40),
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("ApproveAudit valid failed: %v", err)
	}
	if !gotAt.Equal(approveTime) || updated.SchemaVersion != persistence.CurrentSessionSchemaVersion || updated.HumanApproval == nil {
		t.Fatalf("unexpected ApproveAudit result: gotAt=%v updated=%+v", gotAt, updated)
	}
	if fmt.Sprint(updated.HumanApproval.AcknowledgedIDs) != fmt.Sprint(wantIDs) {
		t.Fatalf("AcknowledgedIDs = %v, want %v", updated.HumanApproval.AcknowledgedIDs, wantIDs)
	}
}

func TestStoreNonexistentSessionAndCancelMarkerLeaveNoOrphanLocks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	assertEmptyDirAndNoLocks := func(op string) {
		t.Helper()
		entries, rerr := os.ReadDir(dir)
		if rerr != nil {
			t.Fatalf("%s ReadDir: %v", op, rerr)
		}
		if len(entries) != 0 {
			names := make([]string, 0, len(entries))
			for _, ent := range entries {
				names = append(names, ent.Name())
			}
			t.Fatalf("%s left orphaned files in sessions dir: %v", op, names)
		}
		if got := store.ActiveLockCount(); got != 0 {
			t.Fatalf("%s ActiveLockCount = %d, want 0", op, got)
		}
	}

	if _, err := store.Update("aud_missing_update", func(s *persistence.Session) error {
		t.Fatalf("Update callback must not be invoked for nonexistent session")
		return nil
	}); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Update(missing) expected os.ErrNotExist, got %v", err)
	}
	assertEmptyDirAndNoLocks("Update(missing)")

	if _, err := store.UpdateTx("aud_missing_updatetx", func(s *persistence.Session, tx *StoreTx) error {
		t.Fatalf("UpdateTx callback must not be invoked for nonexistent session")
		return nil
	}); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("UpdateTx(missing) expected os.ErrNotExist, got %v", err)
	}
	assertEmptyDirAndNoLocks("UpdateTx(missing)")

	if store.IsCancelRequested("aud_missing_iscancel") {
		t.Fatalf("IsCancelRequested(missing) = true, want false")
	}
	assertEmptyDirAndNoLocks("IsCancelRequested(missing)")

	if store.IsCancelRequestedForAttempt("aud_missing_iscancel_att", "att_1") {
		t.Fatalf("IsCancelRequestedForAttempt(missing) = true, want false")
	}
	assertEmptyDirAndNoLocks("IsCancelRequestedForAttempt(missing)")

	if err := store.ClearCancelMarker("aud_missing_clear"); err != nil {
		t.Fatalf("ClearCancelMarker(missing) expected nil, got %v", err)
	}
	assertEmptyDirAndNoLocks("ClearCancelMarker(missing)")

	// Save must still create a brand-new session cleanly, and querying/clearing absent cancel
	// markers on an existing session without a .lock file must not recreate .lock.
	const newID = "aud_brand_new_session"
	if err := store.Save(&persistence.Session{
		AuditID:       newID,
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		Reviewers:     map[string]*persistence.ReviewerState{},
	}); err != nil {
		t.Fatalf("Save(brand new): %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, newID+".json")); err != nil {
		t.Fatalf("expected brand-new session JSON on disk: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, newID+".lock")); err != nil {
		t.Fatalf("remove initial .lock for clean check: %v", err)
	}
	if store.IsCancelRequested(newID) {
		t.Fatalf("IsCancelRequested(%s) = true before marker written", newID)
	}
	if err := store.ClearCancelMarker(newID); err != nil {
		t.Fatalf("ClearCancelMarker(%s) without marker: %v", newID, err)
	}
	if _, err := os.Stat(filepath.Join(dir, newID+".lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("absent cancel-marker check/clear recreated .lock: stat err=%v", err)
	}
	if _, err := store.UpdateTx(newID, func(s *persistence.Session, tx *StoreTx) error {
		s.TotalRounds++
		return tx.WriteCancelMarker("att_new_1")
	}); err != nil {
		t.Fatalf("UpdateTx(%s): %v", newID, err)
	}
	if !store.IsCancelRequestedForAttempt(newID, "att_new_1") {
		t.Fatalf("expected cancel marker for att_new_1 after UpdateTx")
	}
	if err := store.ClearCancelMarker(newID); err != nil {
		t.Fatalf("ClearCancelMarker(%s) existing marker: %v", newID, err)
	}
	if store.IsCancelRequested(newID) {
		t.Fatalf("expected false after ClearCancelMarker on existing marker")
	}
	if got := store.ActiveLockCount(); got != 0 {
		t.Fatalf("ActiveLockCount = %d, want 0", got)
	}
}

func TestStoreSymlinkSessionAndCancelMarkerRefusedWithoutCreatingLock(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	dir := filepath.Join(base, "sessions")
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	target := filepath.Join(base, "victim.txt")
	if err := os.WriteFile(target, []byte("preserve"), 0o600); err != nil {
		t.Fatalf("write victim: %v", err)
	}

	sessSymID := "aud_sym_sess"
	if err := os.Symlink(target, filepath.Join(dir, sessSymID+".json")); err != nil {
		if runtime.GOOS == "windows" {
			t.Logf("skipping symlink refusal check on Windows without symlink privilege: %v", err)
			return
		}
		t.Fatalf("os.Symlink session: %v", err)
	}
	if _, err := store.UpdateTx(sessSymID, func(s *persistence.Session, tx *StoreTx) error {
		t.Fatalf("UpdateTx callback must not run on symlink session")
		return nil
	}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("UpdateTx on symlink session expected symlink error, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, sessSymID+".lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("UpdateTx on symlink session must not create .lock, stat err=%v", err)
	}

	cancelSymID := "aud_sym_cancel"
	if err := os.Symlink(target, filepath.Join(dir, cancelSymID+".cancel")); err != nil {
		t.Fatalf("os.Symlink cancel: %v", err)
	}
	if store.IsCancelRequestedForAttempt(cancelSymID, "") {
		t.Fatalf("IsCancelRequestedForAttempt on symlink cancel marker must return false")
	}
	if _, err := os.Stat(filepath.Join(dir, cancelSymID+".lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("IsCancelRequestedForAttempt on symlink cancel marker must not create .lock, stat err=%v", err)
	}
	if err := store.ClearCancelMarker(cancelSymID); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("ClearCancelMarker on symlink cancel marker expected symlink error, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, cancelSymID+".lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ClearCancelMarker on symlink cancel marker must not create .lock, stat err=%v", err)
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "preserve" {
		t.Fatalf("symlink victim was modified or deleted: data=%q err=%v", string(data), err)
	}
}

func TestStoreMarkerOnlyAuditLeavesNoOrphanLock(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	assertDirEntries := func(op string, wantNames []string) {
		t.Helper()
		entries, rerr := os.ReadDir(dir)
		if rerr != nil {
			t.Fatalf("%s ReadDir: %v", op, rerr)
		}
		gotNames := make([]string, 0, len(entries))
		for _, ent := range entries {
			gotNames = append(gotNames, ent.Name())
		}
		if fmt.Sprint(gotNames) != fmt.Sprint(wantNames) {
			t.Fatalf("%s dir entries = %v, want %v", op, gotNames, wantNames)
		}
		if got := store.ActiveLockCount(); got != 0 {
			t.Fatalf("%s ActiveLockCount = %d, want 0", op, got)
		}
	}

	// 1. WriteCancelMarker & WriteCancelMarkerForAttempt on nonexistent session MUST return os.ErrNotExist
	// and leave ZERO files (.lock or .cancel) in the sessions dir.
	if err := store.WriteCancelMarker("aud_missing_write"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("WriteCancelMarker(missing) expected os.ErrNotExist, got %v", err)
	}
	assertDirEntries("WriteCancelMarker(missing)", nil)

	if err := store.WriteCancelMarkerForAttempt("aud_missing_write_att", "att_1"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("WriteCancelMarkerForAttempt(missing) expected os.ErrNotExist, got %v", err)
	}
	assertDirEntries("WriteCancelMarkerForAttempt(missing)", nil)

	// 2. Seed directory with ONLY <id>.cancel (no .json, no .lock):
	// IsCancelRequestedForAttempt and ClearCancelMarker MUST leave ZERO .lock files.
	const markerOnlyID = "aud_marker_only"
	markerPath := filepath.Join(dir, markerOnlyID+".cancel")
	if err := os.WriteFile(markerPath, []byte("att_stray\n"), 0o600); err != nil {
		t.Fatalf("seed marker-only file: %v", err)
	}

	if store.IsCancelRequestedForAttempt(markerOnlyID, "att_stray") {
		t.Fatalf("IsCancelRequestedForAttempt on marker-only audit must return false without session")
	}
	if _, err := os.Stat(filepath.Join(dir, markerOnlyID+".lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("IsCancelRequestedForAttempt on marker-only audit created .lock: stat err=%v", err)
	}
	assertDirEntries("IsCancelRequestedForAttempt(marker-only)", []string{markerOnlyID + ".cancel"})

	if err := store.ClearCancelMarker(markerOnlyID); err != nil {
		t.Fatalf("ClearCancelMarker(marker-only): %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, markerOnlyID+".lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ClearCancelMarker on marker-only audit created .lock: stat err=%v", err)
	}
	assertDirEntries("ClearCancelMarker(marker-only)", nil)
}

func TestStoreSaveNewCreateIfAbsentAndConcurrentRace(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	if store.SessionExists("aud_savenew_1") {
		t.Fatalf("SessionExists expected false before SaveNew")
	}
	// SessionExists on absent audit must leave zero orphan lock files.
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("SessionExists(absent) created orphan files: entries=%+v err=%v", entries, err)
	}

	first := &persistence.Session{
		AuditID:       "aud_savenew_1",
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		Status:        types.JobRunning,
		OwnerPID:      os.Getpid(),
		AuditType:     types.AuditCodeDelivery,
		TotalRounds:   1,
		Reviewers:     map[string]*persistence.ReviewerState{},
	}
	if err := store.SaveNew(first); err != nil {
		t.Fatalf("first SaveNew: %v", err)
	}
	if !store.SessionExists("aud_savenew_1") {
		t.Fatalf("SessionExists expected true after SaveNew")
	}

	// Duplicate SaveNew must fail with wrapped os.ErrExist and leave original session untouched.
	dup := *first
	dup.TotalRounds = 99
	if err := store.SaveNew(&dup); !errors.Is(err, os.ErrExist) {
		t.Fatalf("duplicate SaveNew expected os.ErrExist, got %v", err)
	}
	loaded, err := store.Load("aud_savenew_1")
	if err != nil || loaded.TotalRounds != 1 {
		t.Fatalf("duplicate SaveNew altered existing session: loaded=%+v err=%v", loaded, err)
	}

	// Invalid IDs and invalid schema versions fail closed.
	if err := store.SaveNew(&persistence.Session{AuditID: "../escape", SchemaVersion: 2}); err == nil {
		t.Fatalf("SaveNew invalid AuditID expected error")
	}
	if err := store.SaveNew(&persistence.Session{AuditID: "aud_bad_ver", SchemaVersion: 3}); err == nil {
		t.Fatalf("SaveNew invalid SchemaVersion expected error")
	}

	// Concurrent SaveNew race on same auditID: exactly 1 succeeds, others get os.ErrExist.
	const racers = 12
	start := make(chan struct{})
	errCh := make(chan error, racers)
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(round int) {
			defer wg.Done()
			<-start
			errCh <- store.SaveNew(&persistence.Session{
				AuditID:       "aud_savenew_race",
				SchemaVersion: persistence.CurrentSessionSchemaVersion,
				Status:        types.JobRunning,
				OwnerPID:      os.Getpid(),
				AuditType:     types.AuditCodeDelivery,
				TotalRounds:   round,
				Reviewers:     map[string]*persistence.ReviewerState{},
			})
		}(i)
	}
	close(start)
	wg.Wait()
	close(errCh)

	var okCount, existCount int
	for rerr := range errCh {
		switch {
		case rerr == nil:
			okCount++
		case errors.Is(rerr, os.ErrExist):
			existCount++
		default:
			t.Fatalf("unexpected concurrent SaveNew error: %v", rerr)
		}
	}
	if okCount != 1 || existCount != racers-1 {
		t.Fatalf("concurrent SaveNew: ok=%d exist=%d, want 1 and %d", okCount, existCount, racers-1)
	}
	if got := store.ActiveLockCount(); got != 0 {
		t.Fatalf("ActiveLockCount = %d, want 0", got)
	}
}
