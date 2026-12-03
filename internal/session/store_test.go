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

func TestStoreLoadNonexistentLeavesNoLockAndClearCancelMarkerValidatesID(t *testing.T) {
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
