package session

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/persistence"
	"crossverify/internal/types"
)

func saveGCSessionFixture(
	t *testing.T,
	store *Store,
	auditID string,
	status types.JobStatus,
	verdict types.Verdict,
	updatedAt time.Time,
) *persistence.Session {
	t.Helper()
	sess := &persistence.Session{
		AuditID:       auditID,
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		Status:        status,
		OwnerPID:      os.Getpid(),
		HostFamily:    "google",
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: "/repo/gc_demo",
		LatestVerdict: verdict,
		Reviewers:     map[string]*persistence.ReviewerState{},
		CreatedAt:     updatedAt,
		UpdatedAt:     updatedAt,
	}
	if err := store.Save(sess); err != nil {
		t.Fatalf("Save(%s): %v", auditID, err)
	}
	return sess
}

func snapshotDirTree(t *testing.T, root string) map[string][]byte {
	t.Helper()
	snap := map[string][]byte{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if d.IsDir() {
			snap["dir:"+filepath.ToSlash(rel)] = nil
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		snap["file:"+filepath.ToSlash(rel)] = raw
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir(%s): %v", root, err)
	}
	return snap
}

func assertPinnedHasReasonPrefix(t *testing.T, report *GCReport, auditID, prefix string) {
	t.Helper()
	for _, p := range report.Pinned {
		if p.AuditID == auditID {
			for _, r := range p.Reasons {
				if strings.HasPrefix(r, prefix) {
					return
				}
			}
			t.Fatalf("audit %s pinned with reasons %v, want prefix %q", auditID, p.Reasons, prefix)
		}
	}
	t.Fatalf("expected audit %s in Pinned with prefix %q; pinned=%+v", auditID, prefix, report.Pinned)
}

func TestSessionGCLazyZeroArtifactsAndInvalidIDs(t *testing.T) {
	isolateGCOperatorConfigEnv(t)
	base := t.TempDir()
	missingDir := filepath.Join(base, "nonexistent_sessions")

	report, err := RunSessionGC(missingDir, DefaultGCOptions())
	if err != nil {
		t.Fatalf("RunSessionGC(missingDir): %v", err)
	}
	if report.Scanned != 0 || len(report.Pinned) != 0 || len(report.Archived) != 0 || len(report.Deleted) != 0 {
		t.Fatalf("unexpected report on missing dir: %+v", report)
	}
	if _, err := os.Stat(missingDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("RunSessionGC created missing sessionsDir: stat err=%v", err)
	}

	emptyDir := filepath.Join(base, "empty_sessions")
	if err := os.MkdirAll(emptyDir, 0o700); err != nil {
		t.Fatalf("MkdirAll emptyDir: %v", err)
	}
	reportEmpty, err := RunSessionGC(emptyDir, DefaultGCOptions())
	if err != nil {
		t.Fatalf("RunSessionGC(emptyDir): %v", err)
	}
	if reportEmpty.Scanned != 0 {
		t.Fatalf("Scanned = %d, want 0", reportEmpty.Scanned)
	}
	entries, err := os.ReadDir(emptyDir)
	if err != nil {
		t.Fatalf("ReadDir emptyDir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("RunSessionGC(emptyDir) created artifacts: %+v", entries)
	}

	// Path traversal and invalid audit IDs fail closed without touching disk.
	store := NewStoreLazy(missingDir)
	collab := NewCollabStore(missingDir)
	for _, badID := range []string{"", "../escape", "..\\escape", "a/b", "aud.json", "aud id"} {
		if _, err := LoadArchivedAuditBundle(missingDir, badID); err == nil {
			t.Fatalf("LoadArchivedAuditBundle(%q) expected error", badID)
		}
		if _, err := ArchiveAuditSession(missingDir, badID, time.Now().UTC()); err == nil {
			t.Fatalf("ArchiveAuditSession(%q) expected error", badID)
		}
		if _, err := store.LoadWithArchiveFallback(badID); err == nil {
			t.Fatalf("Store.LoadWithArchiveFallback(%q) expected error", badID)
		}
		if _, err := collab.LoadWithArchiveFallback(badID); err == nil {
			t.Fatalf("CollabStore.LoadWithArchiveFallback(%q) expected error", badID)
		}
	}
	if _, err := os.Stat(missingDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid ID lookups created missingDir: stat err=%v", err)
	}
}

func TestSessionGCRoot1ActiveInterruptedLeasesAndTasksPinned(t *testing.T) {
	isolateGCOperatorConfigEnv(t)
	sessionsDir := t.TempDir()
	store, err := NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	collab := NewCollabStore(sessionsDir)
	leases := NewExecutionLeaseStore(sessionsDir)

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	old := now.Add(-45 * 24 * time.Hour)
	collab.now = func() time.Time { return old }
	leases.SetClock(func() time.Time { return old })
	leases.SetPIDAlive(func(pid int) bool { return pid == os.Getpid() })

	// 1. JobRunning (alive owner PID) and JobInterrupted sessions older than MaxAge.
	saveGCSessionFixture(t, store, "aud_r1_running", types.JobRunning, "", old)
	saveGCSessionFixture(t, store, "aud_r1_interrupted", types.JobInterrupted, types.VerdictFail, old)

	// Stale JobRunning with dead PID (LoadArtifactFree detects JobInterrupted).
	deadSess := saveGCSessionFixture(t, store, "aud_r1_dead_pid", types.JobRunning, "", old)
	deadSess.OwnerPID = 999999999
	if err := store.Save(deadSess); err != nil {
		t.Fatalf("Save deadSess: %v", err)
	}

	// 2. Collab ActiveAttempt != nil.
	saveGCSessionFixture(t, store, "aud_r1_collab_active", types.JobCompleted, types.VerdictFail, old)
	if _, _, err := collab.ClaimCollabAttempt("aud_r1_collab_active", types.CollabAttemptDiscuss, "th_1", "", types.CollabDiscussionActive); err != nil {
		t.Fatalf("ClaimCollabAttempt: %v", err)
	}

	// 3. ExecutionLeaseStore ACTIVE and QUARANTINED leases.
	saveGCSessionFixture(t, store, "aud_r1_lease_active", types.JobCompleted, types.VerdictFail, old)
	saveGCSessionFixture(t, store, "aud_r1_lease_quarantined", types.JobCompleted, types.VerdictFail, old)
	wsActive := types.SHA256Hex([]byte("ws-active"))
	wsQuar := types.SHA256Hex([]byte("ws-quar"))
	if _, err := leases.AcquireLease(wsActive, "/repo/a", "aud_r1_lease_active", "task_a", "att_a", 60); err != nil {
		t.Fatalf("AcquireLease active: %v", err)
	}
	qLease, err := leases.AcquireLease(wsQuar, "/repo/q", "aud_r1_lease_quarantined", "task_q", "att_q", 60)
	if err != nil {
		t.Fatalf("AcquireLease quar: %v", err)
	}
	if _, err := leases.QuarantineLease(wsQuar, "att_q", qLease.OwnerToken, "simulated promotion conflict", types.PromotionIntentInterrupted); err != nil {
		t.Fatalf("QuarantineLease: %v", err)
	}

	// 4. All 8 non-terminal TaskExecutionStatuses must stay pinned; terminal statuses may be archived.
	nonTerminal := []types.TaskExecutionStatus{
		types.TaskExecPlanned,
		types.TaskExecStaged,
		types.TaskExecTested,
		types.TaskExecAwaitingConfirmation,
		types.TaskExecPromoting,
		types.TaskExecPaused,
		types.TaskExecPromotionInterrupted,
		types.TaskExecRollbackConflict,
	}
	for i, st := range nonTerminal {
		aid := fmt.Sprintf("aud_r1_exec_nonterm_%d", i)
		saveGCSessionFixture(t, store, aid, types.JobCompleted, types.VerdictFail, old)
		if _, err := collab.UpdateTx(aid, func(cs *persistence.CollabState) error {
			cs.Tasks = []types.ImprovementTask{{
				ID:               "task_1",
				AuditID:          aid,
				Revision:         1,
				Title:            "Active task",
				VerificationMode: types.TaskVerifyIndependentReviewOnly,
				Status:           types.TaskInProgress,
				ActiveExecution: &types.TaskExecutionAttempt{
					AttemptID: "att_exec",
					TaskID:    "task_1",
					Status:    st,
					StartedAt: old,
					UpdatedAt: old,
				},
				CreatedAt: old,
				UpdatedAt: old,
			}}
			return nil
		}); err != nil {
			t.Fatalf("UpdateTx(%s): %v", aid, err)
		}
	}

	terminal := []types.TaskExecutionStatus{
		types.TaskExecPromoted,
		types.TaskExecRolledBack,
		types.TaskExecInterrupted,
		types.TaskExecFailed,
	}
	for i, st := range terminal {
		aid := fmt.Sprintf("aud_r1_exec_term_%d", i)
		saveGCSessionFixture(t, store, aid, types.JobCompleted, types.VerdictFail, old)
		if _, err := collab.UpdateTx(aid, func(cs *persistence.CollabState) error {
			cs.Tasks = []types.ImprovementTask{{
				ID:               "task_1",
				AuditID:          aid,
				Revision:         1,
				Title:            "Finished task",
				VerificationMode: types.TaskVerifyIndependentReviewOnly,
				Status:           types.TaskVerified,
				ActiveExecution: &types.TaskExecutionAttempt{
					AttemptID: "att_done",
					TaskID:    "task_1",
					Status:    st,
					StartedAt: old,
					UpdatedAt: old,
				},
				CreatedAt: old,
				UpdatedAt: old,
			}}
			return nil
		}); err != nil {
			t.Fatalf("UpdateTx(%s): %v", aid, err)
		}
	}

	report, err := RunSessionGC(sessionsDir, GCOptions{
		MaxAge:  30 * 24 * time.Hour,
		Archive: true,
		Now:     now,
	})
	if err != nil {
		t.Fatalf("RunSessionGC: %v", err)
	}

	wantPinned := []string{
		"aud_r1_running",
		"aud_r1_interrupted",
		"aud_r1_dead_pid",
		"aud_r1_collab_active",
		"aud_r1_lease_active",
		"aud_r1_lease_quarantined",
	}
	for i := range nonTerminal {
		wantPinned = append(wantPinned, fmt.Sprintf("aud_r1_exec_nonterm_%d", i))
	}
	for _, aid := range wantPinned {
		if !store.SessionExists(aid) {
			t.Fatalf("expected Root 1 pinned session %s to stay live", aid)
		}
		if slices.Contains(report.Archived, aid) {
			t.Fatalf("pinned session %s must not be in report.Archived", aid)
		}
		assertPinnedHasReasonPrefix(t, report, aid, "root1:")
	}

	for i := range terminal {
		aid := fmt.Sprintf("aud_r1_exec_term_%d", i)
		if store.SessionExists(aid) {
			t.Fatalf("terminal task session %s should have been archived", aid)
		}
		if !slices.Contains(report.Archived, aid) {
			t.Fatalf("expected %s in report.Archived, got %v", aid, report.Archived)
		}
	}
}

func TestSessionGCRoot2UnexpiredAuthPinnedAndExpiredArchived(t *testing.T) {
	isolateGCOperatorConfigEnv(t)
	sessionsDir := t.TempDir()
	store, err := NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	maxAge := 2 * time.Hour
	withinAuthTTL := now.Add(-4 * time.Hour) // >= 2h MaxAge, <= 480m (8h) auth TTL
	beyondAuthTTL := now.Add(-9 * time.Hour) // >= 2h MaxAge, > 480m auth TTL

	gc := &types.TrustedGitContext{
		Available:         true,
		InventoryComplete: true,
		HeadFullSHA:       strings.Repeat("a", 40),
		HeadTreeSHA:       strings.Repeat("b", 40),
	}

	// 1. Unexpired PassBinding (4h <= 480m) stays pinned.
	sPassValid := saveGCSessionFixture(t, store, "aud_r2_pass_valid", types.JobCompleted, types.VerdictPass, withinAuthTTL)
	BindPassSnapshot(sPassValid, gc, "v2.0", "ev_pass", withinAuthTTL)
	if err := store.Save(sPassValid); err != nil {
		t.Fatalf("Save sPassValid: %v", err)
	}

	// 2. Expired PassBinding (9h > 480m) is archived.
	sPassExp := saveGCSessionFixture(t, store, "aud_r2_pass_expired", types.JobCompleted, types.VerdictPass, beyondAuthTTL)
	BindPassSnapshot(sPassExp, gc, "v2.0", "ev_pass_exp", beyondAuthTTL)
	if err := store.Save(sPassExp); err != nil {
		t.Fatalf("Save sPassExp: %v", err)
	}

	// 3. Unexpired HumanApproval (4h <= 480m) stays pinned.
	sHAValid := saveGCSessionFixture(t, store, "aud_r2_ha_valid", types.JobCompleted, types.VerdictFail, withinAuthTTL)
	BindHumanApproval(sHAValid, gc, "v2.0", "operator approved", []string{"F-1"}, withinAuthTTL)
	if err := store.Save(sHAValid); err != nil {
		t.Fatalf("Save sHAValid: %v", err)
	}

	// 4. Expired HumanApproval (9h > 480m) is archived.
	sHAExp := saveGCSessionFixture(t, store, "aud_r2_ha_expired", types.JobCompleted, types.VerdictFail, beyondAuthTTL)
	BindHumanApproval(sHAExp, gc, "v2.0", "old operator approval", []string{"F-1"}, beyondAuthTTL)
	if err := store.Save(sHAExp); err != nil {
		t.Fatalf("Save sHAExp: %v", err)
	}

	// 5. Ineligible HumanApproval (missing Binding) is NOT protected.
	sHAIneligible := saveGCSessionFixture(t, store, "aud_r2_ha_ineligible", types.JobCompleted, types.VerdictFail, withinAuthTTL)
	sHAIneligible.HumanApproval = &persistence.HumanApproval{
		ApprovedAt:    withinAuthTTL,
		Reason:        "missing binding",
		ApprovedByTTY: true,
		Binding:       nil,
	}
	if err := store.Save(sHAIneligible); err != nil {
		t.Fatalf("Save sHAIneligible: %v", err)
	}

	report, err := RunSessionGC(sessionsDir, GCOptions{
		MaxAge:  maxAge,
		Archive: true,
		Now:     now,
	})
	if err != nil {
		t.Fatalf("RunSessionGC: %v", err)
	}

	for _, id := range []string{"aud_r2_pass_valid", "aud_r2_ha_valid"} {
		if !store.SessionExists(id) {
			t.Fatalf("expected Root 2 session %s to remain live", id)
		}
		assertPinnedHasReasonPrefix(t, report, id, "root2:")
	}

	for _, id := range []string{"aud_r2_pass_expired", "aud_r2_ha_expired", "aud_r2_ha_ineligible"} {
		if store.SessionExists(id) {
			t.Fatalf("expected expired/ineligible session %s to be archived", id)
		}
		if !slices.Contains(report.Archived, id) {
			t.Fatalf("expected %s in report.Archived, got %v", id, report.Archived)
		}
	}

	// Only unexpired live sessions remain visible to ListAuthCandidates.
	cands, err := store.ListAuthCandidates()
	if err != nil {
		t.Fatalf("ListAuthCandidates: %v", err)
	}
	if len(cands) != 2 {
		t.Fatalf("len(ListAuthCandidates) = %d, want 2 (live only)", len(cands))
	}
}

func TestSessionGCRoot3ProvenanceTransitiveClosureAndKnowledgeGraph(t *testing.T) {
	isolateGCOperatorConfigEnv(t)
	sessionsDir := t.TempDir()
	store, err := NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	collab := NewCollabStore(sessionsDir)
	baselines := NewBaselineStore(sessionsDir)
	knowledge := NewKnowledgeStore(sessionsDir)

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	old := now.Add(-60 * 24 * time.Hour)
	recent := now.Add(-2 * 24 * time.Hour)
	collab.now = func() time.Time { return old }
	baselines.now = func() time.Time { return old }
	knowledge.now = func() time.Time { return old }

	// Chain A: young session -> task ReReviewAuditID -> old_hop1 -> proof ReReviewAuditID -> old_hop2 -> baseline bsl_old -> old_bsl_src.
	saveGCSessionFixture(t, store, "aud_r3_young_root", types.JobCompleted, types.VerdictFail, recent)
	saveGCSessionFixture(t, store, "aud_r3_hop1", types.JobCompleted, types.VerdictFail, old)
	saveGCSessionFixture(t, store, "aud_r3_hop2", types.JobCompleted, types.VerdictPass, old)
	saveGCSessionFixture(t, store, "aud_r3_bsl_src", types.JobCompleted, types.VerdictFail, old)

	if _, err := collab.UpdateTx("aud_r3_young_root", func(cs *persistence.CollabState) error {
		cs.Tasks = []types.ImprovementTask{{
			ID:               "task_rr1",
			AuditID:          "aud_r3_young_root",
			Revision:         1,
			Title:            "Fix hop1",
			VerificationMode: types.TaskVerifyIndependentReviewOnly,
			ReReviewAuditID:  "aud_r3_hop1",
			Status:           types.TaskVerified,
		}}
		return nil
	}); err != nil {
		t.Fatalf("UpdateTx young_root: %v", err)
	}
	if _, err := collab.UpdateTx("aud_r3_hop1", func(cs *persistence.CollabState) error {
		cs.Tasks = []types.ImprovementTask{{
			ID:               "task_rr2",
			AuditID:          "aud_r3_hop1",
			Revision:         1,
			Title:            "Fix hop2",
			VerificationMode: types.TaskVerifyIndependentReviewOnly,
			Status:           types.TaskVerified,
			VerificationProofs: []types.TaskVerificationProof{{
				Kind:            "independent_rereview",
				ReReviewAuditID: "aud_r3_hop2",
				ServerObserved:  true,
			}},
		}}
		return nil
	}); err != nil {
		t.Fatalf("UpdateTx hop1: %v", err)
	}

	// Retain bsl_old via aud_r3_hop2.Request.BaselineID (even though bsl_old itself was created at `old`).
	hop2Sess, err := store.Load("aud_r3_hop2")
	if err != nil {
		t.Fatalf("Load hop2: %v", err)
	}
	hop2Sess.Request.BaselineID = "bsl_r3_linked"
	if err := store.Save(hop2Sess); err != nil {
		t.Fatalf("Save hop2 with BaselineID: %v", err)
	}
	if err := baselines.SaveNew(&persistence.StandaloneBaselineRecord{
		BaselineSchemaVersion: persistence.CurrentBaselineSchemaVersion,
		Baseline: types.AnalysisBaseline{
			ID:                      "bsl_r3_linked",
			NormalizedWorkspacePath: "/repo/gc_demo",
			AuditID:                 "aud_r3_bsl_src",
			RequirementsSHA256:      types.SHA256Hex([]byte("req")),
			BaselineDigest:          types.SHA256Hex([]byte("dig")),
			Items:                   []types.BaselineRequirementItem{},
			CreatedAt:               old,
		},
		CreatedAt: old,
		UpdatedAt: old,
	}); err != nil {
		t.Fatalf("SaveNew bsl_r3_linked: %v", err)
	}

	// Also test a retained fresh baseline directly pinning its source audit (without any session referencing it).
	saveGCSessionFixture(t, store, "aud_r3_fresh_bsl_src", types.JobCompleted, types.VerdictFail, old)
	baselines.now = func() time.Time { return recent }
	if err := baselines.SaveNew(&persistence.StandaloneBaselineRecord{
		BaselineSchemaVersion: persistence.CurrentBaselineSchemaVersion,
		Baseline: types.AnalysisBaseline{
			ID:                      "bsl_r3_fresh",
			NormalizedWorkspacePath: "/repo/gc_demo",
			AuditID:                 "aud_r3_fresh_bsl_src",
			RequirementsSHA256:      types.SHA256Hex([]byte("req2")),
			BaselineDigest:          types.SHA256Hex([]byte("dig2")),
			Items:                   []types.BaselineRequirementItem{},
			CreatedAt:               recent,
		},
		CreatedAt: recent,
		UpdatedAt: recent,
	}); err != nil {
		t.Fatalf("SaveNew bsl_r3_fresh: %v", err)
	}

	// Unreferenced old baseline owned by aud_r3_unretained_bsl_owner must NOT pin aud_r3_unretained_bsl_owner forever.
	saveGCSessionFixture(t, store, "aud_r3_unretained_bsl_owner", types.JobCompleted, types.VerdictFail, old)
	baselines.now = func() time.Time { return old }
	if err := baselines.SaveNew(&persistence.StandaloneBaselineRecord{
		BaselineSchemaVersion: persistence.CurrentBaselineSchemaVersion,
		Baseline: types.AnalysisBaseline{
			ID:                      "bsl_r3_stale_self",
			NormalizedWorkspacePath: "/repo/gc_demo",
			AuditID:                 "aud_r3_unretained_bsl_owner",
			RequirementsSHA256:      types.SHA256Hex([]byte("req3")),
			BaselineDigest:          types.SHA256Hex([]byte("dig3")),
			Items:                   []types.BaselineRequirementItem{},
			CreatedAt:               old,
		},
		CreatedAt: old,
		UpdatedAt: old,
	}); err != nil {
		t.Fatalf("SaveNew bsl_r3_stale_self: %v", err)
	}

	// Knowledge Graph NodeDecision and NodeFinding source_audit_id must pin old sessions artifact-free.
	saveGCSessionFixture(t, store, "aud_r3_kg_decision", types.JobCompleted, types.VerdictFail, old)
	saveGCSessionFixture(t, store, "aud_r3_kg_finding", types.JobCompleted, types.VerdictFail, old)
	sum := sha256.Sum256([]byte("ws-gc-kg"))
	wsHash := hex.EncodeToString(sum[:])
	graph := &types.ProjectKnowledgeGraph{
		WorkspaceHash: wsHash,
		WorkspacePath: "/repo/gc_demo",
		Nodes: map[string]types.KnowledgeNode{
			"decision:aud_r3_kg_decision:dec_1": {
				ID:       "decision:aud_r3_kg_decision:dec_1",
				Kind:     types.NodeDecision,
				Name:     "Decision dec_1",
				Metadata: map[string]string{"source_audit_id": "aud_r3_kg_decision"},
			},
			"finding:aud_r3_kg_finding:f_1": {
				ID:       "finding:aud_r3_kg_finding:f_1",
				Kind:     types.NodeFinding,
				Name:     "Finding f_1",
				Metadata: map[string]string{"source_audit_id": "aud_r3_kg_finding"},
			},
		},
	}
	if _, err := knowledge.CommitGraphCAS(wsHash, "/repo/gc_demo", 0, graph); err != nil {
		t.Fatalf("CommitGraphCAS: %v", err)
	}
	// Remove knowledge .lock so we verify GC reads knowledge/*.json strictly artifact-free.
	_ = os.Remove(filepath.Join(sessionsDir, "knowledge", wsHash+".lock"))

	report, err := RunSessionGC(sessionsDir, GCOptions{
		MaxAge:  30 * 24 * time.Hour,
		Archive: true,
		Now:     now,
	})
	if err != nil {
		t.Fatalf("RunSessionGC: %v", err)
	}

	// Verify knowledge/*.json was read without creating any .lock file.
	if _, err := os.Stat(filepath.Join(sessionsDir, "knowledge", wsHash+".lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("GC created knowledge .lock file during artifact-free read: stat err=%v", err)
	}

	if !store.SessionExists("aud_r3_young_root") {
		t.Fatalf("young root session must remain live")
	}
	for _, id := range []string{
		"aud_r3_hop1",
		"aud_r3_hop2",
		"aud_r3_bsl_src",
		"aud_r3_fresh_bsl_src",
		"aud_r3_kg_decision",
		"aud_r3_kg_finding",
	} {
		if !store.SessionExists(id) {
			t.Fatalf("expected Root 3 session %s to stay pinned and live", id)
		}
		assertPinnedHasReasonPrefix(t, report, id, "root3:")
	}

	if store.SessionExists("aud_r3_unretained_bsl_owner") {
		t.Fatalf("aud_r3_unretained_bsl_owner should have been archived once its baseline expired and became unreferenced")
	}
	if !slices.Contains(report.Archived, "aud_r3_unretained_bsl_owner") {
		t.Fatalf("expected aud_r3_unretained_bsl_owner in Archived, got %v", report.Archived)
	}
}

func TestSessionGCRoot4IdempotencyReceiptsPinnedAndExpiredRetired(t *testing.T) {
	isolateGCOperatorConfigEnv(t)
	sessionsDir := t.TempDir()
	store, err := NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	is := NewIdempotencyStore(sessionsDir)
	bs := NewBaselineStore(sessionsDir)

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	maxAge := 1 * time.Hour
	recentOld := now.Add(-2 * time.Hour)     // >= 1h MaxAge, < 7d IdempotencyEntryTTL
	veryOld := now.Add(-10 * 24 * time.Hour) // >= 1h MaxAge, > 7d IdempotencyEntryTTL

	// 1. Unexpired COMMITTED receipt in IdempotencyStore pins aud_r4_committed.
	saveGCSessionFixture(t, store, "aud_r4_committed", types.JobCompleted, types.VerdictFail, recentOld)
	// 2. Active PENDING receipt in IdempotencyStore pins aud_r4_pending_active.
	saveGCSessionFixture(t, store, "aud_r4_pending_active", types.JobCompleted, types.VerdictFail, recentOld)
	// 3. Expired COMMITTED receipt (>7d) is retired and aud_r4_expired_receipt is archived.
	saveGCSessionFixture(t, store, "aud_r4_expired_receipt", types.JobCompleted, types.VerdictFail, veryOld)
	// 4. Stale PENDING receipt (>7d, dead PID) is retired and aud_r4_expired_pending is archived.
	saveGCSessionFixture(t, store, "aud_r4_expired_pending", types.JobCompleted, types.VerdictFail, veryOld)

	is.now = func() time.Time { return recentOld }
	if _, err := is.ClaimOrReplayStart("scope_committed", "fp_c", 30*time.Second, func() (string, string, error) {
		return "aud_r4_committed", "att_c", nil
	}, func(string) bool { return false }); err != nil {
		t.Fatalf("Claim committed: %v", err)
	}
	if err := is.CommitStart("scope_committed", "fp_c", "aud_r4_committed"); err != nil {
		t.Fatalf("CommitStart: %v", err)
	}

	is.now = func() time.Time { return now }
	if _, err := is.ClaimOrReplayStart("scope_pending_active", "fp_p", 10*time.Minute, func() (string, string, error) {
		return "aud_r4_pending_active", "att_p", nil
	}, func(string) bool { return false }); err != nil {
		t.Fatalf("Claim pending active: %v", err)
	}

	is.now = func() time.Time { return veryOld }
	if _, err := is.ClaimOrReplayStart("scope_expired_c", "fp_ec", 30*time.Second, func() (string, string, error) {
		return "aud_r4_expired_receipt", "att_ec", nil
	}, func(string) bool { return false }); err != nil {
		t.Fatalf("Claim expired c: %v", err)
	}
	if err := is.CommitStart("scope_expired_c", "fp_ec", "aud_r4_expired_receipt"); err != nil {
		t.Fatalf("CommitStart expired c: %v", err)
	}
	is.pidAlive = func(int) bool { return false }
	if _, err := is.ClaimOrReplayStart("scope_expired_p", "fp_ep", 30*time.Second, func() (string, string, error) {
		return "aud_r4_expired_pending", "att_ep", nil
	}, func(string) bool { return false }); err != nil {
		t.Fatalf("Claim expired p: %v", err)
	}

	// 5. Unexpired BaselineStore receipt keeps baseline retained -> pins its SourceAuditID even when baseline itself is > MaxAge.
	saveGCSessionFixture(t, store, "aud_r4_bsl_receipt_src", types.JobCompleted, types.VerdictFail, recentOld)
	bs.now = func() time.Time { return recentOld }
	if err := bs.SaveNew(&persistence.StandaloneBaselineRecord{
		BaselineSchemaVersion: persistence.CurrentBaselineSchemaVersion,
		Baseline: types.AnalysisBaseline{
			ID:                      "bsl_r4_receipt",
			NormalizedWorkspacePath: "/repo/gc_demo",
			AuditID:                 "aud_r4_bsl_receipt_src",
			RequirementsSHA256:      types.SHA256Hex([]byte("req-r4")),
			BaselineDigest:          types.SHA256Hex([]byte("dig-r4")),
			Items:                   []types.BaselineRequirementItem{},
			CreatedAt:               recentOld,
		},
		CreatedAt: recentOld,
		UpdatedAt: recentOld,
	}); err != nil {
		t.Fatalf("SaveNew bsl_r4_receipt: %v", err)
	}
	if _, _, err := bs.LookupOrRecordIdempotency("/repo/gc_demo\x00verify_baseline\x00unexpired", "fp_bsl_ok", "bsl_r4_receipt", true); err != nil {
		t.Fatalf("LookupOrRecordIdempotency unexpired: %v", err)
	}
	bs.now = func() time.Time { return veryOld }
	if _, _, err := bs.LookupOrRecordIdempotency("/repo/gc_demo\x00verify_baseline\x00expired", "fp_bsl_exp", "bsl_r4_expired", true); err != nil {
		t.Fatalf("LookupOrRecordIdempotency expired: %v", err)
	}

	report, err := RunSessionGC(sessionsDir, GCOptions{
		MaxAge:  maxAge,
		Archive: true,
		Now:     now,
	})
	if err != nil {
		t.Fatalf("RunSessionGC: %v", err)
	}

	if report.RetiredReceipts != 3 {
		t.Fatalf("RetiredReceipts = %d, want 3 (2 start receipts + 1 baseline receipt)", report.RetiredReceipts)
	}

	for _, id := range []string{"aud_r4_committed", "aud_r4_pending_active"} {
		if !store.SessionExists(id) {
			t.Fatalf("expected Root 4 pinned session %s to stay live", id)
		}
		assertPinnedHasReasonPrefix(t, report, id, "root4:")
	}
	if !store.SessionExists("aud_r4_bsl_receipt_src") {
		t.Fatalf("expected baseline receipt source session aud_r4_bsl_receipt_src to stay live")
	}

	for _, id := range []string{"aud_r4_expired_receipt", "aud_r4_expired_pending"} {
		if store.SessionExists(id) {
			t.Fatalf("expired receipt session %s should have been archived", id)
		}
		if !slices.Contains(report.Archived, id) {
			t.Fatalf("expected %s in report.Archived, got %v", id, report.Archived)
		}
	}

	// Verify expired entries were actually removed from ledgers while unexpired remain.
	ledger, err := is.Load()
	if err != nil {
		t.Fatalf("is.Load: %v", err)
	}
	if len(ledger.Entries) != 2 {
		t.Fatalf("idempotency ledger len = %d, want 2: %+v", len(ledger.Entries), ledger.Entries)
	}
	if _, ok := ledger.Entries["scope_committed"]; !ok {
		t.Fatalf("unexpired scope_committed was wrongly retired")
	}
	if _, ok := ledger.Entries["scope_pending_active"]; !ok {
		t.Fatalf("active scope_pending_active was wrongly retired")
	}
}

func TestSessionGCArchiveFallbackIsolationAndDeleteMode(t *testing.T) {
	isolateGCOperatorConfigEnv(t)
	sessionsDir := t.TempDir()
	store, err := NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	collab := NewCollabStore(sessionsDir)

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	old := now.Add(-45 * 24 * time.Hour)
	collab.now = func() time.Time { return old }

	// Old PASS session with expired PassBinding (>480m), cancel marker, and collab sidecar.
	gcCtx := &types.TrustedGitContext{
		Available:         true,
		InventoryComplete: true,
		HeadFullSHA:       strings.Repeat("c", 40),
		HeadTreeSHA:       strings.Repeat("d", 40),
	}
	sessWithCollab := saveGCSessionFixture(t, store, "aud_arch_with_collab", types.JobCompleted, types.VerdictPass, old)
	sessWithCollab.Request.Objective = "Verify archival round-trip <ok> & preserve fields"
	BindPassSnapshot(sessWithCollab, gcCtx, "v2.0", "ev_arch_1", old)
	if err := store.Save(sessWithCollab); err != nil {
		t.Fatalf("Save sessWithCollab: %v", err)
	}
	if err := store.WriteCancelMarker("aud_arch_with_collab"); err != nil {
		t.Fatalf("WriteCancelMarker: %v", err)
	}
	if _, err := collab.UpdateTx("aud_arch_with_collab", func(cs *persistence.CollabState) error {
		cs.CollaborationState = types.CollabVerified
		cs.Tasks = []types.ImprovementTask{{
			ID:               "task_done",
			AuditID:          "aud_arch_with_collab",
			Revision:         1,
			Title:            "Done task",
			VerificationMode: types.TaskVerifyIndependentReviewOnly,
			Status:           types.TaskVerified,
		}}
		return nil
	}); err != nil {
		t.Fatalf("UpdateTx collab: %v", err)
	}

	// Old session WITHOUT collab sidecar.
	saveGCSessionFixture(t, store, "aud_arch_no_collab", types.JobCompleted, types.VerdictFail, old)

	// Fresh session stays live.
	saveGCSessionFixture(t, store, "aud_arch_live_fresh", types.JobCompleted, types.VerdictPass, now.Add(-1*time.Hour))

	report, err := RunSessionGC(sessionsDir, GCOptions{
		MaxAge:  30 * 24 * time.Hour,
		Archive: true,
		Now:     now,
	})
	if err != nil {
		t.Fatalf("RunSessionGC: %v", err)
	}

	if report.Scanned != 3 {
		t.Fatalf("Scanned = %d, want 3", report.Scanned)
	}
	wantArchived := []string{"aud_arch_no_collab", "aud_arch_with_collab"}
	if !reflect.DeepEqual(report.Archived, wantArchived) {
		t.Fatalf("Archived = %v, want %v", report.Archived, wantArchived)
	}

	// Live files and cancel markers must be gone for archived audits.
	for _, id := range wantArchived {
		if _, err := store.Load(id); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("live Store.Load(%s) expected os.ErrNotExist, got %v", id, err)
		}
		if _, err := collab.Load(id); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("live CollabStore.Load(%s) expected os.ErrNotExist, got %v", id, err)
		}
		if _, err := os.Stat(store.cancelPath(id)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("cancel marker %s should be removed, stat err=%v", id, err)
		}
	}

	// Verified bundle exists and loads via LoadArchivedAuditBundle & fallback methods.
	bundle, err := LoadArchivedAuditBundle(sessionsDir, "aud_arch_with_collab")
	if err != nil {
		t.Fatalf("LoadArchivedAuditBundle: %v", err)
	}
	if bundle.SchemaVersion != CurrentArchiveBundleSchemaVersion || bundle.AuditID != "aud_arch_with_collab" {
		t.Fatalf("unexpected bundle metadata: %+v", bundle)
	}

	gotSess, err := store.LoadWithArchiveFallback("aud_arch_with_collab")
	if err != nil {
		t.Fatalf("Store.LoadWithArchiveFallback: %v", err)
	}
	if gotSess.AuditID != "aud_arch_with_collab" || gotSess.Request.Objective != sessWithCollab.Request.Objective ||
		gotSess.PassBinding == nil || gotSess.PassBinding.EvidenceDigest != "ev_arch_1" {
		t.Fatalf("fallback session mismatch: %+v", gotSess)
	}

	gotCollab, err := collab.LoadWithArchiveFallback("aud_arch_with_collab")
	if err != nil {
		t.Fatalf("CollabStore.LoadWithArchiveFallback: %v", err)
	}
	if gotCollab.AuditID != "aud_arch_with_collab" || len(gotCollab.Tasks) != 1 || gotCollab.Tasks[0].ID != "task_done" {
		t.Fatalf("fallback collab mismatch: %+v", gotCollab)
	}

	// Bundle without CollabJSON: Store fallback succeeds, CollabStore fallback returns os.ErrNotExist.
	if gotNoCollabSess, err := store.LoadWithArchiveFallback("aud_arch_no_collab"); err != nil || gotNoCollabSess.AuditID != "aud_arch_no_collab" {
		t.Fatalf("Store.LoadWithArchiveFallback(no_collab) = (%+v, %v)", gotNoCollabSess, err)
	}
	if _, err := collab.LoadWithArchiveFallback("aud_arch_no_collab"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("CollabStore.LoadWithArchiveFallback(no_collab) = %v, want os.ErrNotExist", err)
	}

	// CRITICAL INVARIANT: archived bundles MUST NEVER appear in ListAuthCandidates() or ListSessions()!
	cands, err := store.ListAuthCandidates()
	if err != nil {
		t.Fatalf("ListAuthCandidates: %v", err)
	}
	if len(cands) != 1 || cands[0].AuditID != "aud_arch_live_fresh" {
		t.Fatalf("ListAuthCandidates must return live sessions ONLY; got %+v", cands)
	}

	// Even if a PASS session with a fresh PassBinding is explicitly archived via ArchiveAuditSession,
	// ListAuthCandidates MUST NOT surface it!
	freshPass := saveGCSessionFixture(t, store, "aud_manual_archive_pass", types.JobCompleted, types.VerdictPass, now)
	BindPassSnapshot(freshPass, gcCtx, "v2.0", "ev_manual", now)
	if err := store.Save(freshPass); err != nil {
		t.Fatalf("Save freshPass: %v", err)
	}
	if _, err := ArchiveAuditSession(sessionsDir, "aud_manual_archive_pass", now); err != nil {
		t.Fatalf("ArchiveAuditSession: %v", err)
	}
	candsAfterManual, err := store.ListAuthCandidates()
	if err != nil {
		t.Fatalf("ListAuthCandidates after manual archive: %v", err)
	}
	for _, c := range candsAfterManual {
		if c.AuditID == "aud_manual_archive_pass" {
			t.Fatalf("archived PASS session leaked into ListAuthCandidates: %+v", c)
		}
	}

	// Test !opts.Archive delete-only mode on a separate sessionsDir (creates zero archive/ dir).
	delDir := t.TempDir()
	delStore, _ := NewStore(delDir)
	delCollab := NewCollabStore(delDir)
	saveGCSessionFixture(t, delStore, "aud_del_1", types.JobCompleted, types.VerdictFail, old)
	_, _ = delCollab.UpdateTx("aud_del_1", func(cs *persistence.CollabState) error {
		cs.CollaborationState = types.CollabFailed
		return nil
	})
	delReport, err := RunSessionGC(delDir, GCOptions{
		MaxAge:  30 * 24 * time.Hour,
		Archive: false,
		Now:     now,
	})
	if err != nil {
		t.Fatalf("RunSessionGC(Archive=false): %v", err)
	}
	if !reflect.DeepEqual(delReport.Deleted, []string{"aud_del_1"}) || len(delReport.Archived) != 0 {
		t.Fatalf("unexpected delete-mode report: %+v", delReport)
	}
	if _, err := os.Stat(filepath.Join(delDir, "archive")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Archive=false must not create archive directory, stat err=%v", err)
	}
	if _, err := delStore.LoadWithArchiveFallback("aud_del_1"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist after non-archived delete, got %v", err)
	}
}

func TestSessionGCCrashTmpCleanupAndTamperedBundleFailClosed(t *testing.T) {
	isolateGCOperatorConfigEnv(t)
	sessionsDir := t.TempDir()
	store, err := NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	collab := NewCollabStore(sessionsDir)

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	old := now.Add(-40 * 24 * time.Hour)
	collab.now = func() time.Time { return old }

	// 1. Mid-archive crash simulation: orphaned .bundle.tmp alongside live session (pinned and unpinned).
	saveGCSessionFixture(t, store, "aud_crash_pinned", types.JobRunning, "", old)
	saveGCSessionFixture(t, store, "aud_crash_eligible", types.JobCompleted, types.VerdictFail, old)
	_, _ = collab.UpdateTx("aud_crash_eligible", func(cs *persistence.CollabState) error {
		cs.CollaborationState = types.CollabVerified
		return nil
	})

	archiveDir := filepath.Join(sessionsDir, "archive")
	if err := os.MkdirAll(archiveDir, 0o700); err != nil {
		t.Fatalf("MkdirAll archive: %v", err)
	}
	if err := os.WriteFile(filepath.Join(archiveDir, "aud_crash_pinned.bundle.tmp"), []byte(`{"partial":`), 0o600); err != nil {
		t.Fatalf("write pinned tmp: %v", err)
	}
	if err := os.WriteFile(filepath.Join(archiveDir, "aud_crash_eligible.bundle.tmp"), []byte(`{"partial":`), 0o600); err != nil {
		t.Fatalf("write eligible tmp: %v", err)
	}

	report, err := RunSessionGC(sessionsDir, GCOptions{
		MaxAge:  30 * 24 * time.Hour,
		Archive: true,
		Now:     now,
	})
	if err != nil {
		t.Fatalf("RunSessionGC: %v", err)
	}
	if report.CleanedTmpFiles != 2 {
		t.Fatalf("CleanedTmpFiles = %d, want 2", report.CleanedTmpFiles)
	}
	if !store.SessionExists("aud_crash_pinned") {
		t.Fatalf("pinned live session must remain untouched after tmp cleanup")
	}
	if _, err := os.Stat(filepath.Join(archiveDir, "aud_crash_pinned.bundle.tmp")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("orphaned pinned tmp not cleaned: %v", err)
	}
	if _, err := os.Stat(filepath.Join(archiveDir, "aud_crash_eligible.bundle.tmp")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("orphaned eligible tmp not cleaned: %v", err)
	}

	// 2. Tamper detection: EVERY tampering mutation on .bundle.json MUST fail closed!
	bundlePath := archiveBundlePath(sessionsDir, "aud_crash_eligible")
	origBytes, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatalf("ReadFile bundle: %v", err)
	}

	var baseBundle ArchivedAuditBundle
	if err := json.Unmarshal(origBytes, &baseBundle); err != nil {
		t.Fatalf("Unmarshal bundle: %v", err)
	}

	assertTamperFailsClosed := func(name string, mutated []byte) {
		t.Helper()
		if err := os.WriteFile(bundlePath, mutated, 0o600); err != nil {
			t.Fatalf("%s: write mutated bundle: %v", name, err)
		}
		if _, err := LoadArchivedAuditBundle(sessionsDir, "aud_crash_eligible"); err == nil {
			t.Fatalf("%s: LoadArchivedAuditBundle succeeded on tampered bundle, want fail-closed error", name)
		}
		if _, err := store.LoadWithArchiveFallback("aud_crash_eligible"); err == nil {
			t.Fatalf("%s: Store.LoadWithArchiveFallback succeeded on tampered bundle, want fail-closed error", name)
		}
		if _, err := collab.LoadWithArchiveFallback("aud_crash_eligible"); err == nil {
			t.Fatalf("%s: CollabStore.LoadWithArchiveFallback succeeded on tampered bundle, want fail-closed error", name)
		}
	}

	// Mutation A: Corrupt JSON syntax.
	assertTamperFailsClosed("corrupt_json", []byte(`{"schema_version":1`))

	// Mutation B: Trailing garbage after valid JSON.
	assertTamperFailsClosed("trailing_data", append(append([]byte{}, origBytes...), []byte(`{"extra":1}`)...))

	// Mutation C: Unsupported SchemaVersion (even if BundleDigest recomputed).
	badVer := baseBundle
	badVer.SchemaVersion = 2
	badVer.BundleDigest, _ = computeArchivedBundleDigest(badVer)
	rawBadVer, _ := json.Marshal(badVer)
	assertTamperFailsClosed("schema_version_2", rawBadVer)

	// Mutation D: AuditID mismatch (even if BundleDigest recomputed).
	badID := baseBundle
	badID.AuditID = "aud_other"
	badID.BundleDigest, _ = computeArchivedBundleDigest(badID)
	rawBadID, _ := json.Marshal(badID)
	assertTamperFailsClosed("audit_id_mismatch", rawBadID)

	// Mutation E: SessionJSON altered with stale SessionSHA256 (even if BundleDigest recomputed!).
	tamperedSess := strings.ReplaceAll(string(baseBundle.SessionJSON), `"FAIL"`, `"PASS"`)
	badSessSHA := baseBundle
	badSessSHA.SessionJSON = json.RawMessage(tamperedSess)
	badSessSHA.BundleDigest, _ = computeArchivedBundleDigest(badSessSHA)
	rawBadSessSHA, _ := json.Marshal(badSessSHA)
	assertTamperFailsClosed("session_json_stale_sha256", rawBadSessSHA)

	// Mutation F: SessionJSON altered with updated SessionSHA256 (stale BundleDigest!).
	badDigest := baseBundle
	badDigest.SessionJSON = json.RawMessage(tamperedSess)
	badDigest.SessionSHA256 = types.SHA256Hex([]byte(tamperedSess))
	rawBadDigest, _ := json.Marshal(badDigest)
	assertTamperFailsClosed("session_json_stale_bundle_digest", rawBadDigest)

	// Mutation G: CollabJSON altered with stale CollabSHA256 (even if BundleDigest recomputed!).
	tamperedCollab := strings.ReplaceAll(string(baseBundle.CollabJSON), `"VERIFIED"`, `"FAILED"`)
	badCollabSHA := baseBundle
	badCollabSHA.CollabJSON = json.RawMessage(tamperedCollab)
	badCollabSHA.BundleDigest, _ = computeArchivedBundleDigest(badCollabSHA)
	rawBadCollabSHA, _ := json.Marshal(badCollabSHA)
	assertTamperFailsClosed("collab_json_stale_sha256", rawBadCollabSHA)

	// Mutation H: Unknown field smuggled into bundle JSON.
	assertTamperFailsClosed("unknown_field", []byte(strings.TrimSuffix(string(origBytes), "}")+`,"evil":true}`))

	// Restore original valid bundle and verify recovery succeeds.
	if err := os.WriteFile(bundlePath, origBytes, 0o600); err != nil {
		t.Fatalf("restore origBytes: %v", err)
	}
	if _, err := store.LoadWithArchiveFallback("aud_crash_eligible"); err != nil {
		t.Fatalf("restored bundle LoadWithArchiveFallback failed: %v", err)
	}
}

func TestSessionGCDryRunMakesZeroDiskModifications(t *testing.T) {
	isolateGCOperatorConfigEnv(t)
	sessionsDir := t.TempDir()
	store, err := NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	collab := NewCollabStore(sessionsDir)
	is := NewIdempotencyStore(sessionsDir)

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	old := now.Add(-40 * 24 * time.Hour)
	collab.now = func() time.Time { return old }

	// Seed old session WITHOUT pre-creating .lock files (also remove store lock files to test lock-free DryRun).
	saveGCSessionFixture(t, store, "aud_dry_old", types.JobCompleted, types.VerdictFail, old)
	if err := store.WriteCancelMarker("aud_dry_old"); err != nil {
		t.Fatalf("WriteCancelMarker: %v", err)
	}
	_, _ = collab.UpdateTx("aud_dry_old", func(cs *persistence.CollabState) error {
		cs.CollaborationState = types.CollabFailed
		return nil
	})
	_ = os.Remove(filepath.Join(sessionsDir, "aud_dry_old.lock"))
	_ = os.Remove(filepath.Join(sessionsDir, "collab", "aud_dry_old.lock"))

	// Seed pinned running session, orphaned .bundle.tmp, and expired idempotency receipt.
	saveGCSessionFixture(t, store, "aud_dry_running", types.JobRunning, "", old)
	_ = os.Remove(filepath.Join(sessionsDir, "aud_dry_running.lock"))

	archiveDir := filepath.Join(sessionsDir, "archive")
	if err := os.MkdirAll(archiveDir, 0o700); err != nil {
		t.Fatalf("MkdirAll archive: %v", err)
	}
	if err := os.WriteFile(filepath.Join(archiveDir, "orphan.bundle.tmp"), []byte("tmp"), 0o600); err != nil {
		t.Fatalf("write orphan tmp: %v", err)
	}

	is.now = func() time.Time { return old }
	if _, err := is.ClaimOrReplayStart("scope_dry_exp", "fp_dry", 30*time.Second, func() (string, string, error) {
		return "aud_dry_receipt_exp", "att_dry", nil
	}, func(string) bool { return false }); err != nil {
		t.Fatalf("Claim expired: %v", err)
	}
	if err := is.CommitStart("scope_dry_exp", "fp_dry", "aud_dry_receipt_exp"); err != nil {
		t.Fatalf("CommitStart expired: %v", err)
	}
	_ = os.Remove(filepath.Join(sessionsDir, "idempotency", "ledger.lock"))

	before := snapshotDirTree(t, sessionsDir)

	dryArch, err := RunSessionGC(sessionsDir, GCOptions{
		MaxAge:  30 * 24 * time.Hour,
		DryRun:  true,
		Archive: true,
		Now:     now,
	})
	if err != nil {
		t.Fatalf("RunSessionGC(DryRun, Archive=true): %v", err)
	}
	if !dryArch.DryRun || dryArch.Scanned != 2 ||
		!reflect.DeepEqual(dryArch.Archived, []string{"aud_dry_old"}) ||
		len(dryArch.Deleted) != 0 ||
		dryArch.RetiredReceipts != 0 ||
		dryArch.CleanedTmpFiles != 0 {
		t.Fatalf("unexpected dry-run archive report: %+v", dryArch)
	}

	dryDel, err := RunSessionGC(sessionsDir, GCOptions{
		MaxAge:  30 * 24 * time.Hour,
		DryRun:  true,
		Archive: false,
		Now:     now,
	})
	if err != nil {
		t.Fatalf("RunSessionGC(DryRun, Archive=false): %v", err)
	}
	if !dryDel.DryRun || !reflect.DeepEqual(dryDel.Deleted, []string{"aud_dry_old"}) || len(dryDel.Archived) != 0 {
		t.Fatalf("unexpected dry-run delete report: %+v", dryDel)
	}

	after := snapshotDirTree(t, sessionsDir)
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("DryRun modified disk state!\nbefore keys=%d\nafter keys=%d", len(before), len(after))
	}
}

func TestSessionGCConcurrentRaceSafetyAndSymlinkRefusal(t *testing.T) {
	isolateGCOperatorConfigEnv(t)
	sessionsDir := t.TempDir()
	store, err := NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	collab := NewCollabStore(sessionsDir)

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	old := now.Add(-45 * 24 * time.Hour)
	collab.now = func() time.Time { return old }

	const count = 8
	for i := 0; i < count; i++ {
		id := fmt.Sprintf("aud_conc_%02d", i)
		saveGCSessionFixture(t, store, id, types.JobCompleted, types.VerdictFail, old)
		if _, err := collab.UpdateTx(id, func(cs *persistence.CollabState) error {
			cs.CollaborationState = types.CollabVerified
			return nil
		}); err != nil {
			t.Fatalf("UpdateTx(%s): %v", id, err)
		}
	}
	// Seed orphaned tmp files alongside concurrent GC to verify lock-safe tmp sweeping.
	if err := os.MkdirAll(filepath.Join(sessionsDir, "archive"), 0o700); err != nil {
		t.Fatalf("MkdirAll archive: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sessionsDir, "archive", "aud_conc_00.bundle.tmp"), []byte("stale"), 0o600); err != nil {
		t.Fatalf("write stale tmp: %v", err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 128)
	start := make(chan struct{})

	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if _, gerr := RunSessionGC(sessionsDir, GCOptions{
				MaxAge:  30 * 24 * time.Hour,
				Archive: true,
				Now:     now,
			}); gerr != nil {
				errs <- fmt.Errorf("RunSessionGC: %w", gerr)
			}
		}()
	}

	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for round := 0; round < 3; round++ {
				for i := 0; i < count; i++ {
					id := fmt.Sprintf("aud_conc_%02d", i)
					s, serr := store.LoadWithArchiveFallback(id)
					if serr != nil {
						errs <- fmt.Errorf("LoadWithArchiveFallback(%s): %w", id, serr)
						return
					}
					if s.AuditID != id {
						errs <- fmt.Errorf("session mismatch: got %q want %q", s.AuditID, id)
						return
					}
					cs, cerr := collab.LoadWithArchiveFallback(id)
					if cerr != nil {
						errs <- fmt.Errorf("Collab.LoadWithArchiveFallback(%s): %w", id, cerr)
						return
					}
					if cs.AuditID != id {
						errs <- fmt.Errorf("collab mismatch: got %q want %q", cs.AuditID, id)
						return
					}
				}
			}
		}()
	}

	close(start)
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("concurrent GC/fallback error: %v", e)
	}
	for i := 0; i < count; i++ {
		id := fmt.Sprintf("aud_conc_%02d", i)
		if _, err := LoadArchivedAuditBundle(sessionsDir, id); err != nil {
			t.Fatalf("post-concurrent LoadArchivedAuditBundle(%s): %v", id, err)
		}
	}

	// Verify exact boundary conditions for MaxAge (>=) and 480m auth TTL (<=).
	bDir := t.TempDir()
	bStore, err := NewStore(bDir)
	if err != nil {
		t.Fatalf("NewStore bDir: %v", err)
	}
	bMaxAge := 2 * time.Hour
	gcCtx := &types.TrustedGitContext{
		Available:         true,
		InventoryComplete: true,
		HeadFullSHA:       strings.Repeat("e", 40),
		HeadTreeSHA:       strings.Repeat("f", 40),
	}
	saveGCSessionFixture(t, bStore, "aud_age_exact", types.JobCompleted, types.VerdictFail, now.Add(-bMaxAge))
	saveGCSessionFixture(t, bStore, "aud_age_under", types.JobCompleted, types.VerdictFail, now.Add(-bMaxAge+time.Second))
	exactAuth := saveGCSessionFixture(t, bStore, "aud_auth_480m_exact", types.JobCompleted, types.VerdictPass, now.Add(-480*time.Minute))
	BindPassSnapshot(exactAuth, gcCtx, "v2.0", "ev_480", now.Add(-480*time.Minute))
	if err := bStore.Save(exactAuth); err != nil {
		t.Fatalf("Save exactAuth: %v", err)
	}
	expiredAuth := saveGCSessionFixture(t, bStore, "aud_auth_480m_plus1s", types.JobCompleted, types.VerdictPass, now.Add(-480*time.Minute-time.Second))
	BindPassSnapshot(expiredAuth, gcCtx, "v2.0", "ev_481", now.Add(-480*time.Minute-time.Second))
	if err := bStore.Save(expiredAuth); err != nil {
		t.Fatalf("Save expiredAuth: %v", err)
	}

	bReport, err := RunSessionGC(bDir, GCOptions{
		MaxAge:  bMaxAge,
		Archive: true,
		Now:     now,
	})
	if err != nil {
		t.Fatalf("boundary RunSessionGC: %v", err)
	}
	if !reflect.DeepEqual(bReport.Archived, []string{"aud_age_exact", "aud_auth_480m_plus1s"}) {
		t.Fatalf("boundary Archived = %v, want [aud_age_exact aud_auth_480m_plus1s]", bReport.Archived)
	}
	if !bStore.SessionExists("aud_age_under") || !bStore.SessionExists("aud_auth_480m_exact") {
		t.Fatalf("expected aud_age_under and aud_auth_480m_exact to stay live")
	}

	// Symlink refusal check for archive bundle and archive dir.
	symBase := t.TempDir()
	symSessions := filepath.Join(symBase, "sessions")
	symStore, err := NewStore(symSessions)
	if err != nil {
		t.Fatalf("NewStore symSessions: %v", err)
	}
	victim := filepath.Join(symBase, "victim.json")
	if err := os.WriteFile(victim, []byte(`{"keep":true}`), 0o600); err != nil {
		t.Fatalf("write victim: %v", err)
	}
	symArchive := filepath.Join(symSessions, "archive")
	if err := os.MkdirAll(symArchive, 0o700); err != nil {
		t.Fatalf("MkdirAll symArchive: %v", err)
	}
	saveGCSessionFixture(t, symStore, "aud_sym_1", types.JobCompleted, types.VerdictFail, old)
	if err := os.Symlink(victim, filepath.Join(symArchive, "aud_sym_1.bundle.json")); err != nil {
		if runtime.GOOS == "windows" {
			t.Logf("skipping symlink refusal check on Windows without symlink privilege: %v", err)
			return
		}
		t.Fatalf("os.Symlink: %v", err)
	}
	if _, err := RunSessionGC(symSessions, GCOptions{
		MaxAge:  30 * 24 * time.Hour,
		Archive: true,
		Now:     now,
	}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("expected symlink refusal error, got %v", err)
	}
	if !symStore.SessionExists("aud_sym_1") {
		t.Fatalf("live session must remain intact when archive bundle target is a symlink")
	}
}

func clearGCPolicyTestEnv(t *testing.T) {
	t.Helper()
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_HOOK_MAX_AGE_MINUTES", "")
	t.Setenv("CROSSVERIFY_CONFIG", "")
}

func isolateGCOperatorConfigEnv(t *testing.T) string {
	t.Helper()
	clearGCPolicyTestEnv(t)
	opHome := t.TempDir()
	t.Setenv("APPDATA", opHome)
	t.Setenv("USERPROFILE", opHome)
	t.Setenv("XDG_CONFIG_HOME", opHome)
	t.Setenv("HOME", opHome)
	return opHome
}

func TestSessionGCRoot2EffectiveOperatorPolicyTTLsAndFailSafe(t *testing.T) {
	clearGCPolicyTestEnv(t)

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	nineHoursAgo := now.Add(-9 * time.Hour)
	twentyFiveHoursAgo := now.Add(-25 * time.Hour)

	gcCtx := &types.TrustedGitContext{
		Available:         true,
		InventoryComplete: true,
		HeadFullSHA:       strings.Repeat("a", 40),
		HeadTreeSHA:       strings.Repeat("b", 40),
	}

	seedAuthSessions := func(t *testing.T, store *Store) {
		t.Helper()
		pass9h := saveGCSessionFixture(t, store, "aud_ttl_pass_9h", types.JobCompleted, types.VerdictPass, nineHoursAgo)
		BindPassSnapshot(pass9h, gcCtx, "v2.0", "ev_pass_9h", nineHoursAgo)
		if err := store.Save(pass9h); err != nil {
			t.Fatalf("Save pass9h: %v", err)
		}

		ha9h := saveGCSessionFixture(t, store, "aud_ttl_ha_9h", types.JobCompleted, types.VerdictFail, nineHoursAgo)
		BindHumanApproval(ha9h, gcCtx, "v2.0", "operator approved 9h", []string{"F-1"}, nineHoursAgo)
		if err := store.Save(ha9h); err != nil {
			t.Fatalf("Save ha9h: %v", err)
		}

		pass25h := saveGCSessionFixture(t, store, "aud_ttl_pass_25h", types.JobCompleted, types.VerdictPass, twentyFiveHoursAgo)
		BindPassSnapshot(pass25h, gcCtx, "v2.0", "ev_pass_25h", twentyFiveHoursAgo)
		if err := store.Save(pass25h); err != nil {
			t.Fatalf("Save pass25h: %v", err)
		}

		ha25h := saveGCSessionFixture(t, store, "aud_ttl_ha_25h", types.JobCompleted, types.VerdictFail, twentyFiveHoursAgo)
		BindHumanApproval(ha25h, gcCtx, "v2.0", "operator approved 25h", []string{"F-1"}, twentyFiveHoursAgo)
		if err := store.Save(ha25h); err != nil {
			t.Fatalf("Save ha25h: %v", err)
		}

		saveGCSessionFixture(t, store, "aud_ttl_fail_9h", types.JobCompleted, types.VerdictFail, nineHoursAgo)
	}

	// 1. Explicit operator config with pass_ttl_minutes: 1440 (24h) and human_approval_ttl_minutes: 1440 (24h)
	//    with MaxAge: 1h retains BOTH 9h-old PASS and 9h-old HumanApproval sessions, while archiving 25h-old and non-auth FAIL sessions.
	t.Run("operator_config_24h_ttls_retain_9h_pass_and_approval", func(t *testing.T) {
		isolateGCOperatorConfigEnv(t)
		sessionsDir := t.TempDir()
		store, err := NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		seedAuthSessions(t, store)

		cfgPath := filepath.Join(t.TempDir(), "config.yaml")
		cfgYAML := `git_policy:
  mode: protected
  pass_ttl_minutes: 1440
  human_approval_ttl_minutes: 1440
`
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write config.yaml: %v", err)
		}

		report, err := RunSessionGC(sessionsDir, GCOptions{
			MaxAge:           1 * time.Hour,
			PolicyConfigPath: cfgPath,
			Archive:          true,
			Now:              now,
		})
		if err != nil {
			t.Fatalf("RunSessionGC: %v", err)
		}

		if !store.SessionExists("aud_ttl_pass_9h") || !store.SessionExists("aud_ttl_ha_9h") {
			t.Fatalf("expected 9h PASS and HumanApproval sessions retained under 1440m policy")
		}
		assertPinnedHasReasonPrefix(t, report, "aud_ttl_pass_9h", "root2:unexpired_pass_binding")
		assertPinnedHasReasonPrefix(t, report, "aud_ttl_ha_9h", "root2:unexpired_human_approval")

		wantArchived := []string{"aud_ttl_fail_9h", "aud_ttl_ha_25h", "aud_ttl_pass_25h"}
		if !reflect.DeepEqual(report.Archived, wantArchived) {
			t.Fatalf("Archived = %v, want %v", report.Archived, wantArchived)
		}
	})

	// 2. Default sessionsDir automatically resolves OperatorConfigPath() when PolicyConfigPath is omitted.
	t.Run("default_sessions_dir_uses_operator_config_path", func(t *testing.T) {
		isolateGCOperatorConfigEnv(t)
		opPath, err := config.OperatorConfigPath()
		if err != nil {
			t.Fatalf("OperatorConfigPath: %v", err)
		}
		opCfgDir := filepath.Dir(opPath)
		if err := os.MkdirAll(opCfgDir, 0o700); err != nil {
			t.Fatalf("MkdirAll opCfgDir: %v", err)
		}
		cfgYAML := `git_policy:
  mode: protected
  pass_ttl_minutes: 1440
  human_approval_ttl_minutes: 1440
`
		if err := os.WriteFile(opPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write operator config.yaml: %v", err)
		}

		store, err := NewStore("")
		if err != nil {
			t.Fatalf("NewStore default: %v", err)
		}
		seedAuthSessions(t, store)

		report, err := RunSessionGC("", GCOptions{
			MaxAge:  1 * time.Hour,
			Archive: true,
			Now:     now,
		})
		if err != nil {
			t.Fatalf("RunSessionGC default: %v", err)
		}
		if !store.SessionExists("aud_ttl_pass_9h") || !store.SessionExists("aud_ttl_ha_9h") {
			t.Fatalf("expected 9h PASS and HumanApproval retained via OperatorConfigPath()")
		}
		wantArchived := []string{"aud_ttl_fail_9h", "aud_ttl_ha_25h", "aud_ttl_pass_25h"}
		if !reflect.DeepEqual(report.Archived, wantArchived) {
			t.Fatalf("Archived = %v, want %v", report.Archived, wantArchived)
		}
	})

	// 2b. Custom sessionsDir (e.g. CROSSVERIFY_SESSIONS_DIR / --sessions-dir) ALSO resolves
	//     OperatorConfigPath() when PolicyConfigPath is omitted (Batch 3 F-003).
	t.Run("custom_sessions_dir_uses_operator_config_path", func(t *testing.T) {
		isolateGCOperatorConfigEnv(t)
		opPath, err := config.OperatorConfigPath()
		if err != nil {
			t.Fatalf("OperatorConfigPath: %v", err)
		}
		if err := os.MkdirAll(filepath.Dir(opPath), 0o700); err != nil {
			t.Fatalf("MkdirAll opCfgDir: %v", err)
		}
		cfgYAML := `git_policy:
  mode: protected
  pass_ttl_minutes: 1440
  human_approval_ttl_minutes: 1440
`
		if err := os.WriteFile(opPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write operator config.yaml: %v", err)
		}

		customSessionsDir := filepath.Join(t.TempDir(), "custom_sessions")
		if filepath.Clean(customSessionsDir) == filepath.Clean(DefaultSessionsDir()) {
			t.Fatalf("expected custom sessions dir distinct from DefaultSessionsDir()")
		}
		store, err := NewStore(customSessionsDir)
		if err != nil {
			t.Fatalf("NewStore custom: %v", err)
		}
		seedAuthSessions(t, store)

		report, err := RunSessionGC(customSessionsDir, GCOptions{
			MaxAge:  1 * time.Hour,
			Archive: true,
			Now:     now,
		})
		if err != nil {
			t.Fatalf("RunSessionGC custom: %v", err)
		}
		if !store.SessionExists("aud_ttl_pass_9h") || !store.SessionExists("aud_ttl_ha_9h") {
			t.Fatalf("expected 9h PASS and HumanApproval in custom sessionsDir retained via OperatorConfigPath()")
		}
		assertPinnedHasReasonPrefix(t, report, "aud_ttl_pass_9h", "root2:unexpired_pass_binding")
		assertPinnedHasReasonPrefix(t, report, "aud_ttl_ha_9h", "root2:unexpired_human_approval")

		wantArchived := []string{"aud_ttl_fail_9h", "aud_ttl_ha_25h", "aud_ttl_pass_25h"}
		if !reflect.DeepEqual(report.Archived, wantArchived) {
			t.Fatalf("Archived = %v, want %v", report.Archived, wantArchived)
		}
	})

	// 2c. Custom sessionsDir with no operator config file on disk (os.ErrNotExist) uses default 480m TTL cleanly.
	t.Run("custom_sessions_dir_absent_operator_config_uses_defaults", func(t *testing.T) {
		isolateGCOperatorConfigEnv(t)
		customSessionsDir := filepath.Join(t.TempDir(), "custom_sessions_no_cfg")
		store, err := NewStore(customSessionsDir)
		if err != nil {
			t.Fatalf("NewStore custom: %v", err)
		}
		fourHoursAgo := now.Add(-4 * time.Hour)
		pass4h := saveGCSessionFixture(t, store, "aud_ttl_pass_4h", types.JobCompleted, types.VerdictPass, fourHoursAgo)
		BindPassSnapshot(pass4h, gcCtx, "v2.0", "ev_pass_4h", fourHoursAgo)
		if err := store.Save(pass4h); err != nil {
			t.Fatalf("Save pass4h: %v", err)
		}
		seedAuthSessions(t, store)

		report, err := RunSessionGC(customSessionsDir, GCOptions{
			MaxAge:  1 * time.Hour,
			Archive: true,
			Now:     now,
		})
		if err != nil {
			t.Fatalf("RunSessionGC custom without operator config: %v", err)
		}
		if len(report.Warnings) != 0 {
			t.Fatalf("expected zero warnings when operator config does not exist, got %v", report.Warnings)
		}
		if !store.SessionExists("aud_ttl_pass_4h") {
			t.Fatalf("expected 4h PASS retained under 480m default")
		}
		assertPinnedHasReasonPrefix(t, report, "aud_ttl_pass_4h", "root2:unexpired_pass_binding")
		if store.SessionExists("aud_ttl_pass_9h") || store.SessionExists("aud_ttl_ha_9h") {
			t.Fatalf("expected 9h PASS/HA archived under 480m default when operator config absent")
		}
	})

	// 3. CROSSVERIFY_HOOK_MAX_AGE_MINUTES and explicit opts.AuthMaxTTL both extend retention floor.
	t.Run("env_override_and_opts_auth_max_ttl_floor", func(t *testing.T) {
		isolateGCOperatorConfigEnv(t)
		sessionsDir := t.TempDir()
		store, err := NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		seedAuthSessions(t, store)

		t.Setenv("CROSSVERIFY_HOOK_MAX_AGE_MINUTES", "1440")
		dryRep, err := RunSessionGC(sessionsDir, GCOptions{
			MaxAge:  1 * time.Hour,
			DryRun:  true,
			Archive: true,
			Now:     now,
		})
		if err != nil {
			t.Fatalf("RunSessionGC(env dry-run): %v", err)
		}
		assertPinnedHasReasonPrefix(t, dryRep, "aud_ttl_pass_9h", "root2:unexpired_pass_binding")
		assertPinnedHasReasonPrefix(t, dryRep, "aud_ttl_ha_9h", "root2:unexpired_human_approval")

		t.Setenv("CROSSVERIFY_HOOK_MAX_AGE_MINUTES", "")
		floorRep, err := RunSessionGC(sessionsDir, GCOptions{
			MaxAge:     1 * time.Hour,
			AuthMaxTTL: 48 * time.Hour,
			Archive:    true,
			Now:        now,
		})
		if err != nil {
			t.Fatalf("RunSessionGC(AuthMaxTTL floor): %v", err)
		}
		for _, id := range []string{"aud_ttl_pass_9h", "aud_ttl_ha_9h", "aud_ttl_pass_25h", "aud_ttl_ha_25h"} {
			if !store.SessionExists(id) {
				t.Fatalf("expected %s retained under AuthMaxTTL=48h floor", id)
			}
		}
		if !reflect.DeepEqual(floorRep.Archived, []string{"aud_ttl_fail_9h"}) {
			t.Fatalf("Archived = %v, want [aud_ttl_fail_9h]", floorRep.Archived)
		}
	})

	// 4. Unreadable or invalid policy FAILS SAFE by retaining all auth-candidate sessions
	//    (and also rejects archival in locked recheck) while still archiving non-auth sessions.
	t.Run("unreadable_or_invalid_policy_fails_safe_retaining_auth_candidates", func(t *testing.T) {
		badDirCfg := t.TempDir()
		badYAML := filepath.Join(t.TempDir(), "bad.yaml")
		if err := os.WriteFile(badYAML, []byte("git_policy:\n  unknown_key_typo: 123\n"), 0o600); err != nil {
			t.Fatalf("write bad.yaml: %v", err)
		}

		cases := []struct {
			name string
			env  map[string]string
			opts GCOptions
		}{
			{
				name: "invalid_yaml_unknown_key",
				opts: GCOptions{MaxAge: 1 * time.Hour, PolicyConfigPath: badYAML, Archive: true, Now: now},
			},
			{
				name: "relative_policy_path",
				opts: GCOptions{MaxAge: 1 * time.Hour, PolicyConfigPath: "relative/config.yaml", Archive: true, Now: now},
			},
			{
				name: "unreadable_directory_as_config_path",
				opts: GCOptions{MaxAge: 1 * time.Hour, PolicyConfigPath: badDirCfg, Archive: true, Now: now},
			},
			{
				name: "conflicting_hook_env_vars",
				env: map[string]string{
					"CROSSVERIFY_HOOK_MODE":          "protected",
					"CROSSVERIFY_STRICT_COMMIT_GATE": "1",
				},
				opts: GCOptions{MaxAge: 1 * time.Hour, Archive: true, Now: now},
			},
			{
				name: "invalid_hook_max_age_env",
				env: map[string]string{
					"CROSSVERIFY_HOOK_MAX_AGE_MINUTES": "not-an-int",
				},
				opts: GCOptions{MaxAge: 1 * time.Hour, Archive: true, Now: now},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				isolateGCOperatorConfigEnv(t)
				for k, v := range tc.env {
					t.Setenv(k, v)
				}
				sessionsDir := t.TempDir()
				store, err := NewStore(sessionsDir)
				if err != nil {
					t.Fatalf("NewStore: %v", err)
				}
				seedAuthSessions(t, store)

				report, err := RunSessionGC(sessionsDir, tc.opts)
				if err != nil {
					t.Fatalf("RunSessionGC(%s): %v", tc.name, err)
				}
				for _, id := range []string{"aud_ttl_pass_9h", "aud_ttl_ha_9h", "aud_ttl_pass_25h", "aud_ttl_ha_25h"} {
					if !store.SessionExists(id) {
						t.Fatalf("%s: expected auth candidate %s to be retained fail-safe", tc.name, id)
					}
					assertPinnedHasReasonPrefix(t, report, id, "root2:unverified_auth_policy")
				}
				if !reflect.DeepEqual(report.Archived, []string{"aud_ttl_fail_9h"}) {
					t.Fatalf("%s: Archived = %v, want [aud_ttl_fail_9h]", tc.name, report.Archived)
				}
				if len(report.Warnings) == 0 {
					t.Fatalf("%s: expected warning when auth policy cannot be verified", tc.name)
				}
			})
		}

		// Custom sessionsDir with empty PolicyConfigPath must ALSO fail safe when OperatorConfigPath() is invalid YAML.
		t.Run("custom_sessions_dir_invalid_operator_config_fails_safe", func(t *testing.T) {
			isolateGCOperatorConfigEnv(t)
			opPath, err := config.OperatorConfigPath()
			if err != nil {
				t.Fatalf("OperatorConfigPath: %v", err)
			}
			if err := os.MkdirAll(filepath.Dir(opPath), 0o700); err != nil {
				t.Fatalf("MkdirAll opCfgDir: %v", err)
			}
			if err := os.WriteFile(opPath, []byte("git_policy:\n  mode: invalid_mode\n"), 0o600); err != nil {
				t.Fatalf("write invalid operator config: %v", err)
			}

			sessionsDir := filepath.Join(t.TempDir(), "custom_bad_cfg")
			store, err := NewStore(sessionsDir)
			if err != nil {
				t.Fatalf("NewStore: %v", err)
			}
			seedAuthSessions(t, store)

			report, err := RunSessionGC(sessionsDir, GCOptions{MaxAge: 1 * time.Hour, Archive: true, Now: now})
			if err != nil {
				t.Fatalf("RunSessionGC: %v", err)
			}
			for _, id := range []string{"aud_ttl_pass_9h", "aud_ttl_ha_9h", "aud_ttl_pass_25h", "aud_ttl_ha_25h"} {
				if !store.SessionExists(id) {
					t.Fatalf("expected auth candidate %s retained fail-safe", id)
				}
				assertPinnedHasReasonPrefix(t, report, id, "root2:unverified_auth_policy")
			}
			if !reflect.DeepEqual(report.Archived, []string{"aud_ttl_fail_9h"}) {
				t.Fatalf("Archived = %v, want [aud_ttl_fail_9h]", report.Archived)
			}
		})

		// Custom sessionsDir with empty PolicyConfigPath must fail safe when OperatorConfigPath() is a symlink.
		t.Run("custom_sessions_dir_symlinked_operator_config_fails_safe", func(t *testing.T) {
			isolateGCOperatorConfigEnv(t)
			opPath, err := config.OperatorConfigPath()
			if err != nil {
				t.Fatalf("OperatorConfigPath: %v", err)
			}
			if err := os.MkdirAll(filepath.Dir(opPath), 0o700); err != nil {
				t.Fatalf("MkdirAll opCfgDir: %v", err)
			}
			realCfg := filepath.Join(t.TempDir(), "real_config.yaml")
			if err := os.WriteFile(realCfg, []byte("git_policy:\n  mode: protected\n  pass_ttl_minutes: 1440\n"), 0o600); err != nil {
				t.Fatalf("write real_config.yaml: %v", err)
			}
			if err := os.Symlink(realCfg, opPath); err != nil {
				t.Skipf("symlink creation unsupported in this environment: %v", err)
			}

			sessionsDir := filepath.Join(t.TempDir(), "custom_sym_cfg")
			store, err := NewStore(sessionsDir)
			if err != nil {
				t.Fatalf("NewStore: %v", err)
			}
			seedAuthSessions(t, store)

			report, err := RunSessionGC(sessionsDir, GCOptions{MaxAge: 1 * time.Hour, Archive: true, Now: now})
			if err != nil {
				t.Fatalf("RunSessionGC: %v", err)
			}
			for _, id := range []string{"aud_ttl_pass_9h", "aud_ttl_ha_9h", "aud_ttl_pass_25h", "aud_ttl_ha_25h"} {
				if !store.SessionExists(id) {
					t.Fatalf("expected auth candidate %s retained fail-safe on symlinked config", id)
				}
				assertPinnedHasReasonPrefix(t, report, id, "root2:unverified_auth_policy")
			}
			if !reflect.DeepEqual(report.Archived, []string{"aud_ttl_fail_9h"}) {
				t.Fatalf("Archived = %v, want [aud_ttl_fail_9h]", report.Archived)
			}
		})

		// Also verify locked recheck (reverifyUnderLock) catches policy invalidation directly.
		isolateGCOperatorConfigEnv(t)
		sessionsDir := t.TempDir()
		store, err := NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		seedAuthSessions(t, store)
		collabStore := NewCollabStore(sessionsDir)
		recheckOpts := GCOptions{MaxAge: 1 * time.Hour, PolicyConfigPath: badYAML, Archive: true, Now: now}
		if _, aerr := archiveSessionWithStores(store, collabStore, "aud_ttl_pass_25h", now, func(sessRaw, _ []byte, _ bool) error {
			freshSess, _, serr := MigrateSessionRaw(sessRaw)
			if serr != nil {
				return serr
			}
			cand := projectAuthCandidateFromSession(freshSess)
			if pin, _ := hasEligibleUnexpiredPassBindingWithTTL(cand, now, resolveGCAuthTTLPolicy(recheckOpts)); pin {
				return errSessionBecamePinned
			}
			return nil
		}); !errors.Is(aerr, errSessionBecamePinned) {
			t.Fatalf("locked recheck with invalid policy = %v, want errSessionBecamePinned", aerr)
		}
		if !store.SessionExists("aud_ttl_pass_25h") {
			t.Fatalf("locked recheck failure must preserve live session aud_ttl_pass_25h")
		}
	})
}

func TestSessionGCWithAuditLockSerializationAndVerifiedBundlePairReads(t *testing.T) {
	now := time.Date(2026, 12, 6, 14, 0, 0, 0, time.UTC)

	// 1. WithAuditLock held first serializes ArchiveAuditSession until collab init + attempt claim complete.
	t.Run("with_audit_lock_serializes_before_archive", func(t *testing.T) {
		sessionsDir := t.TempDir()
		store, err := NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		collab := NewCollabStore(sessionsDir)
		collab.now = func() time.Time { return now }

		const auditID = "aud_lock_order_1"
		saveGCSessionFixture(t, store, auditID, types.JobCompleted, types.VerdictFail, now)

		lockAcquired := make(chan struct{})
		allowRelease := make(chan struct{})
		lockErrCh := make(chan error, 1)
		archErrCh := make(chan error, 1)

		go func() {
			lockErrCh <- store.WithAuditLock(auditID, func() error {
				close(lockAcquired)
				<-allowRelease

				if _, lerr := store.LoadArtifactFree(auditID); lerr != nil {
					return fmt.Errorf("LoadArtifactFree under lock: %w", lerr)
				}
				if _, uerr := collab.UpdateTx(auditID, func(cs *persistence.CollabState) error {
					cs.CollaborationState = types.CollabFindingsAvailable
					return nil
				}); uerr != nil {
					return fmt.Errorf("collab.UpdateTx under lock: %w", uerr)
				}
				if _, _, cerr := collab.ClaimCollabAttempt(auditID, types.CollabAttemptValidate, "", "", types.CollabVerificationRunning); cerr != nil {
					return fmt.Errorf("ClaimCollabAttempt under lock: %w", cerr)
				}
				return nil
			})
		}()

		<-lockAcquired
		go func() {
			_, aerr := ArchiveAuditSession(sessionsDir, auditID, now)
			archErrCh <- aerr
		}()

		// Give ArchiveAuditSession a moment to block on audit.lock and verify bundle is NOT created yet.
		time.Sleep(40 * time.Millisecond)
		if _, serr := os.Stat(archiveBundlePath(sessionsDir, auditID)); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("ArchiveAuditSession wrote bundle before WithAuditLock released: stat=%v", serr)
		}

		close(allowRelease)
		if lerr := <-lockErrCh; lerr != nil {
			t.Fatalf("WithAuditLock failed: %v", lerr)
		}
		if aerr := <-archErrCh; aerr != nil {
			t.Fatalf("ArchiveAuditSession failed: %v", aerr)
		}

		// Verified bundle must capture the collab state committed before archival, with zero stray live collab!
		if _, cerr := collab.LoadArtifactFree(auditID); !errors.Is(cerr, os.ErrNotExist) {
			t.Fatalf("live collab should be removed after archive, got %v", cerr)
		}
		archSess, archCS, err := LoadArchivedSessionAndCollab(sessionsDir, auditID)
		if err != nil {
			t.Fatalf("LoadArchivedSessionAndCollab: %v", err)
		}
		if archSess == nil || archSess.AuditID != auditID || archCS == nil ||
			archCS.CollaborationState != types.CollabVerificationRunning || archCS.ActiveAttempt == nil {
			t.Fatalf("archived bundle missing pre-archive collab mutation: sess=%+v cs=%+v", archSess, archCS)
		}
	})

	// 2. ArchiveAuditSession winning audit.lock first causes WithAuditLock to return os.ErrNotExist
	//    without invoking fn or writing a stray collab sidecar.
	t.Run("archive_wins_lock_prevents_stray_sidecar", func(t *testing.T) {
		sessionsDir := t.TempDir()
		store, err := NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		collab := NewCollabStore(sessionsDir)
		const auditID = "aud_archive_wins_1"
		saveGCSessionFixture(t, store, auditID, types.JobCompleted, types.VerdictFail, now)

		if _, err := ArchiveAuditSession(sessionsDir, auditID, now); err != nil {
			t.Fatalf("ArchiveAuditSession: %v", err)
		}

		callbackRan := false
		err = store.WithAuditLock(auditID, func() error {
			callbackRan = true
			_, uerr := collab.UpdateTx(auditID, func(cs *persistence.CollabState) error {
				cs.CollaborationState = types.CollabVerificationRunning
				return nil
			})
			return uerr
		})
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("WithAuditLock after archive = %v, want os.ErrNotExist", err)
		}
		if callbackRan {
			t.Fatalf("WithAuditLock callback must not run once session is archived")
		}
		if _, cerr := os.Stat(filepath.Join(sessionsDir, "collab")); !errors.Is(cerr, os.ErrNotExist) {
			t.Fatalf("collab dir should not exist, stat=%v", cerr)
		}
	})

	// 3. Verified-bundle pair reads ignore any stray live collab/<auditID>.json when the session came from archive.
	t.Run("verified_bundle_pair_reads_ignore_stray_live_sidecar", func(t *testing.T) {
		sessionsDir := t.TempDir()
		store, err := NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		collab := NewCollabStore(sessionsDir)
		collab.now = func() time.Time { return now }

		// Case A: Archived with collab in bundle, then stray live collab/<id>.json planted on disk.
		const idWithCollab = "aud_pair_with_collab"
		saveGCSessionFixture(t, store, idWithCollab, types.JobCompleted, types.VerdictFail, now)
		if _, err := collab.UpdateTx(idWithCollab, func(cs *persistence.CollabState) error {
			cs.CollaborationState = types.CollabVerified
			cs.Tasks = []types.ImprovementTask{{
				ID:               "task_verified_bundle",
				AuditID:          idWithCollab,
				Revision:         1,
				Title:            "Verified Bundle Task",
				VerificationMode: types.TaskVerifyIndependentReviewOnly,
				Status:           types.TaskVerified,
			}}
			return nil
		}); err != nil {
			t.Fatalf("UpdateTx idWithCollab: %v", err)
		}
		if _, err := ArchiveAuditSession(sessionsDir, idWithCollab, now); err != nil {
			t.Fatalf("ArchiveAuditSession(idWithCollab): %v", err)
		}

		// Plant stray poisoned live sidecar AFTER archival.
		if _, err := collab.UpdateTx(idWithCollab, func(cs *persistence.CollabState) error {
			cs.CollaborationState = types.CollabFailed
			cs.Tasks = []types.ImprovementTask{{
				ID:               "task_stray_poison",
				AuditID:          idWithCollab,
				Revision:         99,
				Title:            "STRAY_POISON",
				VerificationMode: types.TaskVerifyIndependentReviewOnly,
				Status:           types.TaskOpen,
			}}
			return nil
		}); err != nil {
			t.Fatalf("plant stray collab(idWithCollab): %v", err)
		}

		// Case B: Archived WITHOUT collab in bundle, then stray live collab/<id>.json planted on disk.
		const idNoCollab = "aud_pair_no_collab"
		saveGCSessionFixture(t, store, idNoCollab, types.JobCompleted, types.VerdictFail, now)
		if _, err := ArchiveAuditSession(sessionsDir, idNoCollab, now); err != nil {
			t.Fatalf("ArchiveAuditSession(idNoCollab): %v", err)
		}
		if _, err := collab.UpdateTx(idNoCollab, func(cs *persistence.CollabState) error {
			cs.CollaborationState = types.CollabFailed
			cs.Tasks = []types.ImprovementTask{{
				ID:               "task_stray_ghost",
				AuditID:          idNoCollab,
				Revision:         1,
				Title:            "STRAY_GHOST",
				VerificationMode: types.TaskVerifyIndependentReviewOnly,
				Status:           types.TaskOpen,
			}}
			return nil
		}); err != nil {
			t.Fatalf("plant stray collab(idNoCollab): %v", err)
		}

		// All archive-aware pair readers MUST ignore the stray live sidecars!
		sA, csA, fromArchA, err := store.LoadSessionAndCollabWithArchiveFallback(collab, idWithCollab)
		if err != nil || !fromArchA || sA == nil || csA == nil ||
			csA.CollaborationState != types.CollabVerified || len(csA.Tasks) != 1 || csA.Tasks[0].ID != "task_verified_bundle" {
			t.Fatalf("LoadSessionAndCollabWithArchiveFallback(idWithCollab) = (sess=%+v, cs=%+v, fromArch=%v, err=%v)", sA, csA, fromArchA, err)
		}
		if directCS, err := collab.LoadWithArchiveFallback(idWithCollab); err != nil ||
			len(directCS.Tasks) != 1 || directCS.Tasks[0].ID != "task_verified_bundle" {
			t.Fatalf("CollabStore.LoadWithArchiveFallback(idWithCollab) leaked stray sidecar: (%+v, %v)", directCS, err)
		}

		sB, csB, fromArchB, err := store.LoadSessionAndCollabWithArchiveFallback(collab, idNoCollab)
		if err != nil || !fromArchB || sB == nil || csB != nil {
			t.Fatalf("LoadSessionAndCollabWithArchiveFallback(idNoCollab) = (sess=%+v, cs=%+v, fromArch=%v, err=%v), want (sess, nil, true, nil)", sB, csB, fromArchB, err)
		}
		if _, err := collab.LoadWithArchiveFallback(idNoCollab); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("CollabStore.LoadWithArchiveFallback(idNoCollab) = %v, want os.ErrNotExist (must ignore stray sidecar)", err)
		}

		// Live session returns fromArchive=false and its live collab state.
		const idLive = "aud_pair_live"
		saveGCSessionFixture(t, store, idLive, types.JobCompleted, types.VerdictFail, now)
		if _, err := collab.UpdateTx(idLive, func(cs *persistence.CollabState) error {
			cs.CollaborationState = types.CollabFindingsAvailable
			return nil
		}); err != nil {
			t.Fatalf("UpdateTx idLive: %v", err)
		}
		sLive, csLive, fromArchLive, err := store.LoadSessionAndCollabWithArchiveFallback(collab, idLive)
		if err != nil || fromArchLive || sLive == nil || csLive == nil || csLive.CollaborationState != types.CollabFindingsAvailable {
			t.Fatalf("LoadSessionAndCollabWithArchiveFallback(idLive) = (sess=%+v, cs=%+v, fromArch=%v, err=%v)", sLive, csLive, fromArchLive, err)
		}
	})

	// 4. Concurrent -race stress test: WithAuditLock writers vs ArchiveAuditSession vs LoadSessionAndCollabWithArchiveFallback.
	t.Run("concurrent_race_with_audit_lock_archive_and_pair_reads", func(t *testing.T) {
		sessionsDir := t.TempDir()
		store, err := NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		collab := NewCollabStore(sessionsDir)
		collab.now = func() time.Time { return now }

		const count = 8
		for i := 0; i < count; i++ {
			id := fmt.Sprintf("aud_pair_race_%02d", i)
			saveGCSessionFixture(t, store, id, types.JobCompleted, types.VerdictFail, now)
		}

		var wg sync.WaitGroup
		errs := make(chan error, 128)
		start := make(chan struct{})

		for i := 0; i < count; i++ {
			id := fmt.Sprintf("aud_pair_race_%02d", i)
			wg.Add(3)
			go func(auditID string) {
				defer wg.Done()
				<-start
				lerr := store.WithAuditLock(auditID, func() error {
					if _, serr := store.LoadArtifactFree(auditID); serr != nil {
						return serr
					}
					_, uerr := collab.UpdateTx(auditID, func(cs *persistence.CollabState) error {
						cs.CollaborationState = types.CollabFindingsAvailable
						return nil
					})
					return uerr
				})
				if lerr != nil && !errors.Is(lerr, os.ErrNotExist) {
					errs <- fmt.Errorf("WithAuditLock(%s): %w", auditID, lerr)
				}
			}(id)

			go func(auditID string) {
				defer wg.Done()
				<-start
				if _, aerr := ArchiveAuditSession(sessionsDir, auditID, now); aerr != nil && !errors.Is(aerr, os.ErrNotExist) {
					errs <- fmt.Errorf("ArchiveAuditSession(%s): %w", auditID, aerr)
				}
			}(id)

			go func(auditID string) {
				defer wg.Done()
				<-start
				for r := 0; r < 5; r++ {
					s, _, _, lerr := store.LoadSessionAndCollabWithArchiveFallback(collab, auditID)
					if lerr != nil {
						errs <- fmt.Errorf("LoadSessionAndCollabWithArchiveFallback(%s): %w", auditID, lerr)
						return
					}
					if s == nil || s.AuditID != auditID {
						errs <- fmt.Errorf("LoadSessionAndCollabWithArchiveFallback(%s) returned bad session %+v", auditID, s)
						return
					}
				}
			}(id)
		}

		close(start)
		wg.Wait()
		close(errs)
		for e := range errs {
			t.Fatalf("concurrent lock/archive/pair-read error: %v", e)
		}
		for i := 0; i < count; i++ {
			id := fmt.Sprintf("aud_pair_race_%02d", i)
			if _, cerr := collab.LoadArtifactFree(id); !errors.Is(cerr, os.ErrNotExist) {
				t.Fatalf("orphan live collab %s left after archive: err=%v", id, cerr)
			}
		}
	})
}

func TestArchiveAuditSessionSyncsParentDirOnFirstArchiveDirCreation(t *testing.T) {
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)

	t.Run("syncs_sessions_dir_after_creating_archive_dir_and_before_deleting_live_session", func(t *testing.T) {
		sessionsDir := t.TempDir()
		store, err := NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}

		const firstID = "aud_first_archive"
		const secondID = "aud_second_archive"
		saveGCSessionFixture(t, store, firstID, types.JobCompleted, types.VerdictFail, now)
		saveGCSessionFixture(t, store, secondID, types.JobCompleted, types.VerdictFail, now)

		archiveDir := archiveDirPath(sessionsDir)
		if _, err := os.Stat(archiveDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("archiveDir %s unexpectedly exists before first archive: err=%v", archiveDir, err)
		}

		type syncCall struct {
			dir                string
			archiveDirExisted  bool
			firstLiveExists    bool
			secondLiveExists   bool
		}
		var calls []syncCall
		origSyncDirFn := syncDirFn
		syncDirFn = func(dirPath string) error {
			archiveInfo, aerr := os.Stat(archiveDir)
			_, lerr1 := os.Stat(store.sessionPath(firstID))
			_, lerr2 := os.Stat(store.sessionPath(secondID))
			calls = append(calls, syncCall{
				dir:               dirPath,
				archiveDirExisted: aerr == nil && archiveInfo.IsDir(),
				firstLiveExists:   lerr1 == nil,
				secondLiveExists:  lerr2 == nil,
			})
			return origSyncDirFn(dirPath)
		}
		t.Cleanup(func() { syncDirFn = origSyncDirFn })

		bundle1, err := ArchiveAuditSession(sessionsDir, firstID, now)
		if err != nil {
			t.Fatalf("ArchiveAuditSession(%s): %v", firstID, err)
		}
		if bundle1 == nil || bundle1.AuditID != firstID {
			t.Fatalf("ArchiveAuditSession(%s) returned unexpected bundle: %+v", firstID, bundle1)
		}
		if len(calls) != 1 {
			t.Fatalf("syncDirFn call count after first archive = %d, want 1 (%+v)", len(calls), calls)
		}
		if calls[0].dir != sessionsDir {
			t.Fatalf("syncDirFn dir = %q, want %q", calls[0].dir, sessionsDir)
		}
		if !calls[0].archiveDirExisted {
			t.Fatalf("syncDirFn called before archiveDir %s existed", archiveDir)
		}
		if !calls[0].firstLiveExists {
			t.Fatalf("syncDirFn called after live session %s was already deleted", firstID)
		}
		if _, err := os.Stat(store.sessionPath(firstID)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("live session %s still exists after archive: err=%v", firstID, err)
		}

		// Second archive also syncs sessionsDir even though archiveDir already exists.
		bundle2, err := ArchiveAuditSession(sessionsDir, secondID, now)
		if err != nil {
			t.Fatalf("ArchiveAuditSession(%s): %v", secondID, err)
		}
		if bundle2 == nil || bundle2.AuditID != secondID {
			t.Fatalf("ArchiveAuditSession(%s) returned unexpected bundle: %+v", secondID, bundle2)
		}
		if len(calls) != 2 {
			t.Fatalf("syncDirFn call count after second archive = %d, want 2 (%+v)", len(calls), calls)
		}
		if calls[1].dir != sessionsDir {
			t.Fatalf("second syncDirFn dir = %q, want %q", calls[1].dir, sessionsDir)
		}
		if !calls[1].archiveDirExisted {
			t.Fatalf("second syncDirFn called before archiveDir %s existed", archiveDir)
		}
		if !calls[1].secondLiveExists {
			t.Fatalf("second syncDirFn called after live session %s was already deleted", secondID)
		}
		if _, err := os.Stat(store.sessionPath(secondID)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("live session %s still exists after archive: err=%v", secondID, err)
		}
	})

	t.Run("sync_failure_aborts_before_deleting_live_session_and_retry_still_syncs", func(t *testing.T) {
		sessionsDir := t.TempDir()
		store, err := NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}

		const auditID = "aud_sync_fail_retry"
		saveGCSessionFixture(t, store, auditID, types.JobCompleted, types.VerdictFail, now)

		archiveDir := archiveDirPath(sessionsDir)
		injectedErr := errors.New("injected parent dir sync failure")
		origSyncDirFn := syncDirFn
		var attemptDirs []string
		syncDirFn = func(dirPath string) error {
			attemptDirs = append(attemptDirs, dirPath)
			if dirPath != sessionsDir {
				return fmt.Errorf("unexpected dir %q, want %q", dirPath, sessionsDir)
			}
			if len(attemptDirs) == 1 {
				return injectedErr
			}
			return origSyncDirFn(dirPath)
		}
		t.Cleanup(func() { syncDirFn = origSyncDirFn })

		if _, err := ArchiveAuditSession(sessionsDir, auditID, now); !errors.Is(err, injectedErr) {
			t.Fatalf("ArchiveAuditSession(%s) attempt 1 err = %v, want %v", auditID, err, injectedErr)
		}
		if len(attemptDirs) != 1 || attemptDirs[0] != sessionsDir {
			t.Fatalf("attempt 1 syncDirFn calls = %v, want [%q]", attemptDirs, sessionsDir)
		}
		if info, err := os.Stat(archiveDir); err != nil || !info.IsDir() {
			t.Fatalf("archiveDir %s should exist after MkdirAll on attempt 1: info=%v err=%v", archiveDir, info, err)
		}
		if _, err := os.Stat(store.sessionPath(auditID)); err != nil {
			t.Fatalf("live session %s should remain intact on sync failure: stat err=%v", auditID, err)
		}
		if _, err := os.Stat(archiveBundlePath(sessionsDir, auditID)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("archive bundle should not exist on sync failure: stat err=%v", err)
		}

		// Retry with archiveDir already present on disk must still sync sessionsDir before publishing/deleting.
		bundle, err := ArchiveAuditSession(sessionsDir, auditID, now)
		if err != nil {
			t.Fatalf("ArchiveAuditSession(%s) attempt 2: %v", auditID, err)
		}
		if bundle == nil || bundle.AuditID != auditID {
			t.Fatalf("ArchiveAuditSession(%s) attempt 2 returned unexpected bundle: %+v", auditID, bundle)
		}
		if len(attemptDirs) != 2 || attemptDirs[1] != sessionsDir {
			t.Fatalf("syncDirFn calls after retry = %v, want 2 calls to %q", attemptDirs, sessionsDir)
		}
		if _, err := os.Stat(archiveBundlePath(sessionsDir, auditID)); err != nil {
			t.Fatalf("archive bundle should exist after retry succeeds: stat err=%v", err)
		}
		if _, err := os.Stat(store.sessionPath(auditID)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("live session %s still exists after retry succeeded: err=%v", auditID, err)
		}
	})

	t.Run("syncDirBestEffort_succeeds_on_existing_dir", func(t *testing.T) {
		dir := t.TempDir()
		if err := syncDirBestEffort(dir); err != nil {
			t.Fatalf("syncDirBestEffort(%s): %v", dir, err)
		}
	})
}

func TestSessionGCReverifyProtectsConcurrentDecisionWrite(t *testing.T) {
	isolateGCOperatorConfigEnv(t)
	sessionsDir := t.TempDir()
	store, err := NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	collab := NewCollabStore(sessionsDir)

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	old := now.Add(-45 * 24 * time.Hour)
	collab.now = func() time.Time { return old }

	const auditID = "aud_gc_toctou_dec"
	saveGCSessionFixture(t, store, auditID, types.JobCompleted, types.VerdictFail, old)
	if _, err := collab.UpdateTx(auditID, func(cs *persistence.CollabState) error {
		cs.CollaborationState = types.CollabFindingsAvailable
		return nil
	}); err != nil {
		t.Fatalf("seed collab: %v", err)
	}

	// Simulate a concurrent writer appending a fresh DecisionRecord while holding the collab lock
	// just before archival runs: RunSessionGC's reverifyUnderLock must detect the new decision and abort archival.
	collab.now = func() time.Time { return now }
	fl, err := acquireFileLock(collab.lockPath(auditID))
	if err != nil {
		t.Fatalf("acquire collab lock: %v", err)
	}
	gcDone := make(chan *GCReport, 1)
	gcErr := make(chan error, 1)
	go func() {
		rep, rerr := RunSessionGC(sessionsDir, GCOptions{
			MaxAge:  30 * 24 * time.Hour,
			Archive: true,
			Now:     now,
		})
		if rerr != nil {
			gcErr <- rerr
			return
		}
		gcDone <- rep
	}()

	// Wait briefly so GC completes Step 3 scan (seeing 0 decisions) and blocks on Step 4 collab lock.
	time.Sleep(80 * time.Millisecond)
	cs, lerr := collab.LoadArtifactFree(auditID)
	if lerr != nil {
		_ = fl.Unlock()
		t.Fatalf("LoadArtifactFree: %v", lerr)
	}
	cs.Decisions = append(cs.Decisions, types.DecisionRecord{
		ID:        "dec_concurrent_1",
		AuditID:   auditID,
		Outcome:   types.DecisionAccept,
		Rationale: "Concurrent decision recorded before GC archive lock",
		CreatedAt: now,
	})
	cs.UpdatedAt = now
	raw, merr := json.MarshalIndent(cs, "", "  ")
	if merr != nil {
		_ = fl.Unlock()
		t.Fatalf("marshal collab: %v", merr)
	}
	if werr := os.WriteFile(filepath.Join(sessionsDir, "collab", auditID+".json"), raw, 0o600); werr != nil {
		_ = fl.Unlock()
		t.Fatalf("write updated collab: %v", werr)
	}
	_ = fl.Unlock()

	select {
	case rerr := <-gcErr:
		t.Fatalf("RunSessionGC: %v", rerr)
	case rep := <-gcDone:
		if slices.Contains(rep.Archived, auditID) {
			t.Fatalf("audit %s with concurrently recorded decision must NOT be archived: %+v", auditID, rep)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for RunSessionGC")
	}
	if _, err := store.Load(auditID); err != nil {
		t.Fatalf("expected audit %s to remain live after concurrent decision write, got %v", auditID, err)
	}
}
