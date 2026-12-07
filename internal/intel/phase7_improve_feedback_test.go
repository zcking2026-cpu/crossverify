package intel

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

func TestPhase7DecisionFreshnessAndRejectionFeedback(t *testing.T) {
	ws := t.TempDir()
	mustWriteFile := func(rel, body string) {
		t.Helper()
		full := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	origCode := "package billing\n\nfunc Charge(amount int) error { return nil }\n"
	mustWriteFile("go.mod", "module example.com/billing\n\ngo 1.22\n")
	mustWriteFile("billing/charge.go", origCode)

	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	liveFP, err := sb.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFingerprint: %v", err)
	}
	sig := ComputeFileContractSignatureFromBytes("billing/charge.go", []byte(origCode))
	if sig.FileSHA256 == "" || sig.ExportedSignatureDigest == "" {
		t.Fatalf("expected non-empty FileSHA256 and ExportedSignatureDigest, got %+v", sig)
	}

	// 1. Fresh workspace_fingerprint_v2 + unchanged ContractBaseline -> FreshnessVerified=true.
	freshRec := types.DecisionRecord{
		ID:                   "dec_fresh",
		Outcome:              types.DecisionReject,
		SnapshotSHA:          liveFP,
		SnapshotFormat:       "workspace_fingerprint_v2",
		ContractBaseline:     []types.DecisionContractSignature{sig},
		RejectedAlternatives: []string{"add retry wrapper to billing charge"},
	}
	stFresh := EvaluateDecisionFreshnessAgainstSandbox(sb, freshRec, []types.DecisionRecord{freshRec}, liveFP)
	if stFresh.Stale || !stFresh.FreshnessVerified || stFresh.SnapshotComparison != "fresh" || stFresh.ContractComparison != "unchanged" {
		t.Fatalf("expected fresh verified decision, got %+v", stFresh)
	}

	// 2. git_head_sha fallback without ContractBaseline -> commit_provenance_only, FreshnessVerified=false (NEVER suppresses!).
	gitOnlyRec := types.DecisionRecord{
		ID:                   "dec_git_only",
		Outcome:              types.DecisionReject,
		SnapshotSHA:          "0123456789abcdef0123456789abcdef01234567",
		SnapshotFormat:       "git_head_sha",
		RejectedAlternatives: []string{"add retry wrapper to billing charge"},
	}
	stGit := EvaluateDecisionFreshnessAgainstSandbox(sb, gitOnlyRec, []types.DecisionRecord{gitOnlyRec}, liveFP)
	if stGit.SnapshotComparison != "commit_provenance_only" || stGit.FreshnessVerified {
		t.Fatalf("expected git_head_sha to be commit_provenance_only and FreshnessVerified=false, got %+v", stGit)
	}

	// 3. ApplyRejectionFeedback suppresses matched candidate ONLY for verified fresh rejection.
	cand := types.DiscoveryOpportunity{
		ID:                  "disc-retry",
		Title:               "Add retry wrapper to billing charge",
		WhatIsMissing:       "billing charge has no retry wrapper",
		RecommendedSolution: "add retry wrapper to billing charge path",
		EvidenceRefs:        []string{"billing/charge.go"},
	}
	kept, suppressed := ApplyRejectionFeedback([]types.DiscoveryOpportunity{cand}, []types.RejectionMemoryEntry{
		{
			DecisionID:           freshRec.ID,
			Outcome:              string(freshRec.Outcome),
			SafePaths:            []string{"billing/charge.go"},
			RejectedAlternatives: freshRec.RejectedAlternatives,
			FreshnessVerified:    stFresh.FreshnessVerified,
			Stale:                stFresh.Stale,
			ContractChanged:      stFresh.ContractChanged,
		},
	})
	if len(kept) != 0 || len(suppressed) != 1 || suppressed[0].SuppressedByDecisionID != "dec_fresh" {
		t.Fatalf("expected fresh verified rejection to suppress candidate, kept=%d suppressed=%+v", len(kept), suppressed)
	}

	// git_head_sha unverified rejection MUST NOT suppress, and should mark reconsideration allowed.
	keptGit, supGit := ApplyRejectionFeedback([]types.DiscoveryOpportunity{cand}, []types.RejectionMemoryEntry{
		{
			DecisionID:           gitOnlyRec.ID,
			Outcome:              string(gitOnlyRec.Outcome),
			SafePaths:            []string{"billing/charge.go"},
			RejectedAlternatives: gitOnlyRec.RejectedAlternatives,
			FreshnessVerified:    stGit.FreshnessVerified,
			Stale:                stGit.Stale,
		},
	})
	if len(supGit) != 0 || len(keptGit) != 1 || !keptGit[0].ReconsiderationJustified {
		t.Fatalf("expected git_head_sha rejection NOT to suppress and mark ReconsiderationJustified, kept=%+v sup=%+v", keptGit, supGit)
	}

	// 4. Mutate governed file -> ContractChanged=true, Stale=true, FreshnessVerified=false -> reconsideration justified!
	mustWriteFile("billing/charge.go", "package billing\n\nfunc Charge(amount int, currency string) error { return nil }\n")
	liveFP2, err := sb.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFingerprint after edit: %v", err)
	}
	stDrifted := EvaluateDecisionFreshnessAgainstSandbox(sb, freshRec, []types.DecisionRecord{freshRec}, liveFP2)
	if !stDrifted.Stale || !stDrifted.ContractChanged || stDrifted.FreshnessVerified || len(stDrifted.ChangedPaths) != 1 {
		t.Fatalf("expected drifted contract after live edit, got %+v", stDrifted)
	}
	keptAfterEdit, supAfterEdit := ApplyRejectionFeedback([]types.DiscoveryOpportunity{cand}, []types.RejectionMemoryEntry{
		{
			DecisionID:           freshRec.ID,
			Outcome:              string(freshRec.Outcome),
			SafePaths:            []string{"billing/charge.go"},
			RejectedAlternatives: freshRec.RejectedAlternatives,
			FreshnessVerified:    stDrifted.FreshnessVerified,
			Stale:                stDrifted.Stale,
			StaleReason:          stDrifted.StaleReason,
			ContractChanged:      stDrifted.ContractChanged,
		},
	})
	if len(supAfterEdit) != 0 || len(keptAfterEdit) != 1 || !keptAfterEdit[0].ReconsiderationJustified || !strings.Contains(keptAfterEdit[0].ReconsiderationReason, "contract/evidence changed") {
		t.Fatalf("expected reconsideration justified after contract edit, kept=%+v sup=%+v", keptAfterEdit, supAfterEdit)
	}

	// 5. Supersession chain check.
	supRec := types.DecisionRecord{
		ID:                   "dec_new",
		Outcome:              types.DecisionAccept,
		SupersedesDecisionID: freshRec.ID,
	}
	stSup := EvaluateDecisionFreshnessAgainstSandbox(sb, freshRec, []types.DecisionRecord{freshRec, supRec}, liveFP2)
	if !stSup.Stale || stSup.SupersededBy != "dec_new" || stSup.StaleReason != "superseded_by_decision" {
		t.Fatalf("expected superseded_by_decision, got %+v", stSup)
	}
}

func TestPhase7RunImprovementScanAggregatesSignalsReadOnly(t *testing.T) {
	ws := t.TempDir()
	mustWrite := func(rel, body string) {
		t.Helper()
		full := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	mustWrite("go.mod", "module example.com/imp\n\ngo 1.22\n")
	mustWrite("core/engine.go", "package core\n\nfunc Run(x int) error { return nil }\n")

	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_imp_test",
		WorkspacePath: ws,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	now := time.Now().UTC()
	decRec := types.DecisionRecord{
		ID:        "dec_old",
		AuditID:   "aud_1",
		Outcome:   types.DecisionAccept,
		Rationale: "Initial decision on core engine",
		CreatedAt: now,
	}
	dig, err := types.ComputeDecisionRecordDigest(decRec)
	if err != nil {
		t.Fatalf("ComputeDecisionRecordDigest: %v", err)
	}
	decRec.RecordDigest = dig

	crossRefs := BuildCrossSessionRefs(sb, []RawCrossSessionRecord{
		{
			Kind:            "finding",
			SourceAuditID:   "aud_1",
			CanonicalID:     "F-1",
			StatusOrOutcome: "CONFIRMED",
			RawPaths:        []string{"core/engine.go"},
			RecordedAt:      now,
		},
		{
			Kind:            "finding",
			SourceAuditID:   "aud_2",
			CanonicalID:     "F-2",
			StatusOrOutcome: "CONFIRMED",
			RawPaths:        []string{"core/engine.go"},
			RecordedAt:      now,
		},
		{
			Kind:             "task",
			SourceAuditID:    "aud_2",
			CanonicalID:      "tsk_rb1",
			StatusOrOutcome:  string(types.TaskInProgress),
			ExecutionOutcome: "ROLLBACK_CONFLICT",
			RollbackCount:    1,
			LastAttemptID:    "exec_1",
			RawPaths:         []string{"core/engine.go"},
			RecordedAt:       now,
		},
		{
			Kind:               "decision",
			SourceAuditID:      "aud_1",
			CanonicalID:        "dec_old",
			StatusOrOutcome:    string(types.DecisionAccept),
			RecordDigest:       decRec.RecordDigest,
			Decision:           &decRec,
			Stale:              true,
			StaleReason:        "contract_or_evidence_changed",
			ContractChanged:    true,
			ContractComparison: "changed",
			RawPaths:           []string{"core/engine.go"},
			RecordedAt:         now,
		},
	})
	if len(crossRefs) != 4 {
		t.Fatalf("expected 4 verified cross-session refs, got %d", len(crossRefs))
	}

	rep, err := RunImprovementScan(sb, g, ImproveOptions{
		MaxItems:         20,
		CrossSessionRefs: crossRefs,
	})
	if err != nil {
		t.Fatalf("RunImprovementScan: %v", err)
	}
	if !rep.ReadOnly || !rep.AdvisoryOnly {
		t.Fatalf("expected ReadOnly=true and AdvisoryOnly=true, got %+v", rep)
	}
	if rep.KnowledgeQuality.RepeatedDefectClusterCount != 1 {
		t.Fatalf("expected 1 repeated defect cluster, got %+v", rep.KnowledgeQuality)
	}
	if rep.KnowledgeQuality.RollbackConflictCount != 1 || rep.KnowledgeQuality.RolledBackTaskCount != 1 {
		t.Fatalf("expected rollback conflict & rolled-back task count = 1, got %+v", rep.KnowledgeQuality)
	}
	if rep.KnowledgeQuality.StaleDecisionCount != 1 {
		t.Fatalf("expected stale decision count = 1, got %+v", rep.KnowledgeQuality)
	}

	cats := map[string]bool{}
	for _, it := range rep.Items {
		cats[it.Category] = true
	}
	for _, want := range []string{"repeated_defect", "regressed_or_rolled_back_task", "stale_decision"} {
		if !cats[want] {
			t.Fatalf("expected improvement category %q in items, got categories=%v", want, cats)
		}
	}
	if len(rep.SuggestedTasks) == 0 {
		t.Fatalf("expected non-empty SuggestedTasks for actionable improvement candidates")
	}
}
