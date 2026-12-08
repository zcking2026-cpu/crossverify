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

	cand := types.DiscoveryOpportunity{
		ID:                  "disc-retry",
		Title:               "Add retry wrapper to billing charge",
		WhatIsMissing:       "billing charge has no retry wrapper",
		RecommendedSolution: "add retry wrapper to billing charge path",
		EvidenceRefs:        []string{"billing/charge.go"},
	}
	candKey := RecommendationRejectionKey(cand)
	if !strings.HasPrefix(candKey, "disc-retry@sol:") {
		t.Fatalf("expected solution-bound rejection key with @sol: prefix, got %q", candKey)
	}

	// 1. Fresh workspace_fingerprint_v2 + unchanged ContractBaseline -> FreshnessVerified=true.
	freshRec := types.DecisionRecord{
		ID:                   "dec_fresh",
		Outcome:              types.DecisionReject,
		SnapshotSHA:          liveFP,
		SnapshotFormat:       "workspace_fingerprint_v2",
		ContractBaseline:     []types.DecisionContractSignature{sig},
		RejectedAlternatives: []string{candKey},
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
		RejectedAlternatives: []string{candKey},
	}
	stGit := EvaluateDecisionFreshnessAgainstSandbox(sb, gitOnlyRec, []types.DecisionRecord{gitOnlyRec}, liveFP)
	if stGit.SnapshotComparison != "commit_provenance_only" || stGit.FreshnessVerified {
		t.Fatalf("expected git_head_sha to be commit_provenance_only and FreshnessVerified=false, got %+v", stGit)
	}

	// 3. ApplyRejectionFeedback suppresses matched candidate ONLY for verified fresh rejection.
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

	// 6. F-006: git_head_sha WITH an unchanged ContractBaseline MUST stay FreshnessVerified=false
	//    while still reporting ContractComparison="unchanged" and SnapshotComparison="commit_provenance_only".
	sig2 := ComputeFileContractSignatureFromBytes("billing/charge.go", []byte("package billing\n\nfunc Charge(amount int, currency string) error { return nil }\n"))
	gitWithContract := types.DecisionRecord{
		ID:                   "dec_git_with_contract",
		Outcome:              types.DecisionReject,
		SnapshotSHA:          "0123456789abcdef0123456789abcdef01234567",
		SnapshotFormat:       "git_head_sha",
		ContractBaseline:     []types.DecisionContractSignature{sig2},
		RejectedAlternatives: []string{"add retry wrapper to billing charge"},
	}
	stGitContract := EvaluateDecisionFreshnessAgainstSandbox(sb, gitWithContract, []types.DecisionRecord{gitWithContract}, liveFP2)
	if stGitContract.SnapshotComparison != "commit_provenance_only" || stGitContract.ContractComparison != "unchanged" || stGitContract.FreshnessVerified {
		t.Fatalf("F-006 violation: git_head_sha with unchanged contract must keep FreshnessVerified=false, got %+v", stGitContract)
	}

	// 7. F-007: Whole-decision REJECT with empty RejectedAlternatives must NOT suppress an unrelated
	//    opportunity on the same file, while a solution-bound key DOES match (and bare ID only matches
	//    when RecommendedSolution is empty).
	unrelatedOpp := types.DiscoveryOpportunity{
		ID:                  "disc-timeout",
		Title:               "Add request timeout to billing charge",
		WhatIsMissing:       "billing charge lacks context timeout",
		RecommendedSolution: "propagate context.Context deadline",
		EvidenceRefs:        []string{"billing/charge.go"},
	}
	keptUnrelated, supUnrelated := ApplyRejectionFeedback([]types.DiscoveryOpportunity{unrelatedOpp}, []types.RejectionMemoryEntry{
		{
			DecisionID:        "dec_whole_reject_no_alts",
			Outcome:           string(types.DecisionReject),
			SafePaths:         []string{"billing/charge.go"},
			FreshnessVerified: true,
		},
	})
	if len(supUnrelated) != 0 || len(keptUnrelated) != 1 || keptUnrelated[0].ReconsiderationJustified {
		t.Fatalf("F-007 violation: empty RejectedAlternatives must NOT match unrelated opportunity on same file, kept=%+v sup=%+v", keptUnrelated, supUnrelated)
	}
	keptBareID, supBareID := ApplyRejectionFeedback([]types.DiscoveryOpportunity{unrelatedOpp}, []types.RejectionMemoryEntry{
		{
			DecisionID:           "dec_reject_bare_id",
			Outcome:              string(types.DecisionReject),
			SafePaths:            []string{"billing/charge.go"},
			RejectedAlternatives: []string{"disc-timeout"},
			FreshnessVerified:    true,
		},
	})
	if len(supBareID) != 0 || len(keptBareID) != 1 {
		t.Fatalf("Batch B F-007 violation: bare ID must NOT suppress opportunity with non-empty RecommendedSolution, kept=%+v sup=%+v", keptBareID, supBareID)
	}
	keptBySolKey, supBySolKey := ApplyRejectionFeedback([]types.DiscoveryOpportunity{unrelatedOpp}, []types.RejectionMemoryEntry{
		{
			DecisionID:           "dec_reject_by_sol_key",
			Outcome:              string(types.DecisionReject),
			SafePaths:            []string{"billing/charge.go"},
			RejectedAlternatives: []string{RecommendationRejectionKey(unrelatedOpp)},
			FreshnessVerified:    true,
		},
	})
	if len(keptBySolKey) != 0 || len(supBySolKey) != 1 || supBySolKey[0].SuppressedByDecisionID != "dec_reject_by_sol_key" {
		t.Fatalf("expected solution-bound rejection key in RejectedAlternatives to suppress, kept=%+v sup=%+v", keptBySolKey, supBySolKey)
	}

	// Empty RecommendedSolution fallback: bare ID and bare title still match.
	noSolutionOpp := types.DiscoveryOpportunity{
		ID:           "disc-no-sol",
		Title:        "Document billing error codes",
		EvidenceRefs: []string{"billing/charge.go"},
	}
	if RecommendationRejectionKey(noSolutionOpp) != "disc-no-sol" {
		t.Fatalf("expected empty RecommendedSolution key to equal trimmed ID, got %q", RecommendationRejectionKey(noSolutionOpp))
	}
	for _, tc := range []struct {
		name string
		alt  string
	}{
		{name: "empty_sol_bare_id", alt: "disc-no-sol"},
		{name: "empty_sol_bare_title", alt: "document billing error codes."},
	} {
		keptNoSol, supNoSol := ApplyRejectionFeedback([]types.DiscoveryOpportunity{noSolutionOpp}, []types.RejectionMemoryEntry{
			{
				DecisionID:           "dec_" + tc.name,
				Outcome:              string(types.DecisionReject),
				SafePaths:            []string{"billing/charge.go"},
				RejectedAlternatives: []string{tc.alt},
				FreshnessVerified:    true,
			},
		})
		if len(keptNoSol) != 0 || len(supNoSol) != 1 {
			t.Fatalf("%s: expected empty-solution fallback match to suppress, kept=%+v sup=%+v", tc.name, keptNoSol, supNoSol)
		}
	}

	// Batch B F-007: Rejecting "Add retry wrapper for billing charge" on billing/charge.go MUST NOT
	// suppress an unrelated recommendation "Add retry timeout for billing charge" on billing/charge.go
	// despite sharing 4+ tokens ("add", "retry", "billing", "charge") and the exact same file!
	retryWrapperRej := types.RejectionMemoryEntry{
		DecisionID:           "dec_retry_wrapper",
		Outcome:              string(types.DecisionReject),
		SafePaths:            []string{"billing/charge.go"},
		RejectedAlternatives: []string{"Add retry wrapper for billing charge"},
		FreshnessVerified:    true,
	}
	unrelatedSharedTokensOpp := types.DiscoveryOpportunity{
		ID:                  "disc-retry-timeout",
		Title:               "Add retry timeout for billing charge",
		WhatIsMissing:       "billing charge retry wrapper lacks deadline",
		RecommendedSolution: "apply per-attempt retry timeout on billing charge",
		EvidenceRefs:        []string{"billing/charge.go"},
	}
	keptShared, supShared := ApplyRejectionFeedback([]types.DiscoveryOpportunity{unrelatedSharedTokensOpp}, []types.RejectionMemoryEntry{retryWrapperRej})
	if len(supShared) != 0 || len(keptShared) != 1 || keptShared[0].ReconsiderationJustified {
		t.Fatalf("F-007 violation: shared-token unrelated recommendation must NOT be suppressed, kept=%+v sup=%+v", keptShared, supShared)
	}

	// Normalized exact match on RecommendedSolution, "title: recommendedSolution",
	// and solution-bound RecommendationRejectionKey DOES suppress when fresh!
	for _, tc := range []struct {
		name string
		alt  string
	}{
		{name: "normalized_solution", alt: "Apply per-attempt   retry timeout on billing charge:"},
		{name: "normalized_title_and_solution", alt: "add retry timeout for billing charge: apply per-attempt retry timeout on billing charge."},
		{name: "solution_bound_key_case_insensitive", alt: "  " + strings.ToUpper(RecommendationRejectionKey(unrelatedSharedTokensOpp)) + " "},
	} {
		keptMatch, supMatch := ApplyRejectionFeedback([]types.DiscoveryOpportunity{unrelatedSharedTokensOpp}, []types.RejectionMemoryEntry{
			{
				DecisionID:           "dec_" + tc.name,
				Outcome:              string(types.DecisionReject),
				SafePaths:            []string{"billing/charge.go"},
				RejectedAlternatives: []string{tc.alt},
				FreshnessVerified:    true,
			},
		})
		if len(keptMatch) != 0 || len(supMatch) != 1 || supMatch[0].SuppressedByDecisionID != "dec_"+tc.name {
			t.Fatalf("%s: expected fresh solution-bound candidate match to suppress, kept=%+v sup=%+v", tc.name, keptMatch, supMatch)
		}
	}

	// Batch B F-007 regression: Same title ("Add retry logic to billing charge"), same evidence path
	// (billing/charge.go), same category ID, but DISTINCT RecommendedSolution: rejecting the first
	// (by title, bare ID, solution, or solution-bound key) MUST NOT suppress the second, whereas
	// rejecting the exact second solution (or its solution-bound key or combined "title: solution")
	// DOES suppress the second!
	oppFirst := types.DiscoveryOpportunity{
		ID:                  "disc-billing-retry",
		Title:               "Add retry logic to billing charge",
		WhatIsMissing:       "billing charge lacks transient failure protection",
		RecommendedSolution: "Wrap gateway call with exponential backoff",
		EvidenceRefs:        []string{"billing/charge.go"},
	}
	oppSecond := types.DiscoveryOpportunity{
		ID:                  "disc-billing-retry",
		Title:               "Add retry logic to billing charge",
		WhatIsMissing:       "billing charge lacks transient failure protection",
		RecommendedSolution: "Configure context deadline timeout on gateway client",
		EvidenceRefs:        []string{"billing/charge.go"},
	}
	if RecommendationRejectionKey(oppFirst) == RecommendationRejectionKey(oppSecond) {
		t.Fatalf("expected distinct solution-bound keys for distinct RecommendedSolution, both got %q", RecommendationRejectionKey(oppFirst))
	}
	for _, tc := range []struct {
		name string
		alt  string
	}{
		{name: "first_bare_title", alt: oppFirst.Title},
		{name: "first_bare_id", alt: oppFirst.ID},
		{name: "first_solution", alt: oppFirst.RecommendedSolution},
		{name: "first_solution_bound_key", alt: RecommendationRejectionKey(oppFirst)},
		{name: "first_combined_title_solution", alt: oppFirst.Title + ": " + oppFirst.RecommendedSolution},
	} {
		keptSecond, supSecond := ApplyRejectionFeedback([]types.DiscoveryOpportunity{oppSecond}, []types.RejectionMemoryEntry{
			{
				DecisionID:           "dec_" + tc.name,
				Outcome:              string(types.DecisionReject),
				SafePaths:            []string{"billing/charge.go"},
				RejectedAlternatives: []string{tc.alt},
				FreshnessVerified:    true,
			},
		})
		if len(supSecond) != 0 || len(keptSecond) != 1 || keptSecond[0].ReconsiderationJustified {
			t.Fatalf("Batch B F-007 violation (%s): rejecting first solution must NOT suppress second recommendation, kept=%+v sup=%+v", tc.name, keptSecond, supSecond)
		}
	}
	for _, tc := range []struct {
		name string
		alt  string
	}{
		{name: "second_exact_solution", alt: "  configure   CONTEXT deadline timeout on gateway client. "},
		{name: "second_solution_bound_key", alt: RecommendationRejectionKey(oppSecond)},
		{name: "second_combined_title_solution", alt: oppSecond.Title + ": " + oppSecond.RecommendedSolution},
	} {
		keptBoth, supBoth := ApplyRejectionFeedback([]types.DiscoveryOpportunity{oppFirst, oppSecond}, []types.RejectionMemoryEntry{
			{
				DecisionID:           "dec_" + tc.name,
				Outcome:              string(types.DecisionReject),
				SafePaths:            []string{"billing/charge.go"},
				RejectedAlternatives: []string{tc.alt},
				FreshnessVerified:    true,
			},
		})
		if len(keptBoth) != 1 || keptBoth[0].RecommendedSolution != oppFirst.RecommendedSolution || len(supBoth) != 1 || supBoth[0].SuppressedByDecisionID != "dec_"+tc.name {
			t.Fatalf("%s: expected only second recommendation to be suppressed while keeping first, kept=%+v sup=%+v", tc.name, keptBoth, supBoth)
		}
	}

	// 8. F-008: Earlier stale/unverified rejection MUST NOT prevent a later eligible fresh rejection
	//    from suppressing the candidate.
	keptF008, supF008 := ApplyRejectionFeedback([]types.DiscoveryOpportunity{cand}, []types.RejectionMemoryEntry{
		{
			DecisionID:           "dec_earlier_stale",
			Outcome:              string(types.DecisionReject),
			SafePaths:            []string{"billing/charge.go"},
			RejectedAlternatives: []string{candKey},
			FreshnessVerified:    false,
			Stale:                true,
			StaleReason:          "contract_or_evidence_changed",
			ContractChanged:      true,
		},
		{
			DecisionID:           "dec_later_fresh",
			Outcome:              string(types.DecisionReject),
			SafePaths:            []string{"billing/charge.go"},
			RejectedAlternatives: []string{candKey},
			FreshnessVerified:    true,
			Stale:                false,
			ContractChanged:      false,
		},
	})
	if len(keptF008) != 0 || len(supF008) != 1 || supF008[0].SuppressedByDecisionID != "dec_later_fresh" {
		t.Fatalf("F-008 violation: later fresh rejection must suppress despite earlier stale match, kept=%+v sup=%+v", keptF008, supF008)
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

func TestPhase7RequirementBaselineCodeInventoryAndDecisionFreshnessOptions(t *testing.T) {
	ws := t.TempDir()
	mustWrite := func(rel, body string) {
		t.Helper()
		full := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	origCharge := "package billing\n\nfunc Charge(id string) error { return nil }\n"
	mustWrite("go.mod", "module example.com/b3\n\ngo 1.22\n")
	mustWrite("billing/charge.go", origCharge)
	mustWrite("billing/helper.go", "package billing\n\nfunc Helper() int { return 1 }\n")
	mustWrite("README.md", "# Service\n- Supports billing charges.\n")
	mustWrite("SPEC_v1.md", "# Spec\n- Must validate currency.\n")
	mustWrite("REQUIREMENTS.md", "- Must emit audit events.\n")
	mustWrite("PRD.md", "- Must stay idempotent.\n")
	mustWrite("DESIGN.md", "- Must use billing package.\n")
	mustWrite("docs/architecture/arch.md", "- Layered billing architecture.\n")
	mustWrite("docs/adr/001-billing.md", "# ADR 001\n- Idempotent charges.\n")
	mustWrite("docs/spec.md", "# Service Spec\n- Must track ledger.\n")
	mustWrite("docs/tutorial.md", "# Getting Started\n- Run go test ./...\n")
	mustWrite("docs/guide.md", "# User Guide\n- Quickstart notes.\n")
	mustWrite("docs/getting-started.md", "# Getting Started\n- Hello world.\n")
	mustWrite("CHANGELOG.md", "## v1.0\n- Initial release.\n")
	mustWrite("LICENSE", "MIT License\n")
	mustWrite("notes/scratch.md", "random scratch notes not in baseline allowlist\n")
	mustWrite("docs/secrets_notes.md", "sensitive doc skipped\n")
	mustWrite("requirements.txt", "requests==2.32.0\n")
	mustWrite(".env", "API_KEY=supersecret\n")

	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}

	reqBase, err := CollectRequirementBaseline(sb, 100)
	if err != nil {
		t.Fatalf("CollectRequirementBaseline: %v", err)
	}
	gotReqPaths := map[string]bool{}
	for _, r := range reqBase {
		gotReqPaths[r.Path] = true
		if r.FileSHA256 == "" {
			t.Fatalf("expected FileSHA256 for %q", r.Path)
		}
	}
	for _, want := range []string{"DESIGN.md", "PRD.md", "README.md", "REQUIREMENTS.md", "SPEC_v1.md", "docs/adr/001-billing.md", "docs/architecture/arch.md", "docs/spec.md"} {
		if !gotReqPaths[want] {
			t.Fatalf("expected requirement baseline to include %q, got %+v", want, gotReqPaths)
		}
	}
	for _, forbid := range []string{"CHANGELOG.md", "LICENSE", "notes/scratch.md", "docs/secrets_notes.md", "docs/tutorial.md", "docs/guide.md", "docs/getting-started.md", ".env", "requirements.txt"} {
		if gotReqPaths[forbid] {
			t.Fatalf("expected requirement baseline NOT to include %q, got %+v", forbid, gotReqPaths)
		}
	}

	codeSHA1, complete1, err := ComputeCodeInventorySHA256(sb, 100)
	if err != nil {
		t.Fatalf("ComputeCodeInventorySHA256: %v", err)
	}
	if !complete1 || codeSHA1 == "" {
		t.Fatalf("expected complete non-empty code inventory sha, got sha=%q complete=%v", codeSHA1, complete1)
	}

	// Truncated walk reports complete=false.
	_, completeSmall, err := ComputeCodeInventorySHA256(sb, 2)
	if err != nil {
		t.Fatalf("ComputeCodeInventorySHA256 truncated: %v", err)
	}
	if completeSmall {
		t.Fatalf("expected complete=false when maxFiles=2 truncates walk")
	}

	// Capture live baseline snapshots.
	liveFP1, err := sb.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFingerprint: %v", err)
	}
	sigCharge := ComputeFileContractSignatureFromBytes("billing/charge.go", []byte(origCharge))

	// 1. Legacy uncaptured record (RequirementBaselineCaptured=false) must NOT falsely report requirements drift.
	legacyRec := types.DecisionRecord{
		ID:                          "dec_legacy",
		Outcome:                     types.DecisionAccept,
		SnapshotSHA:                 liveFP1,
		SnapshotFormat:              "workspace_fingerprint_v2",
		ContractBaseline:            []types.DecisionContractSignature{sigCharge},
		RequirementBaselineCaptured: false,
		CodeInventorySHA256:         codeSHA1,
	}
	stLegacy := EvaluateDecisionFreshnessWithOptions(sb, legacyRec, []types.DecisionRecord{legacyRec}, liveFP1, reqBase, true, codeSHA1)
	if stLegacy.RequirementComparison != "unknown" || stLegacy.RequirementsChanged || stLegacy.Stale || !stLegacy.FreshnessVerified {
		t.Fatalf("legacy uncaptured decision must stay RequirementComparison=unknown & FreshnessVerified=true, got %+v", stLegacy)
	}

	// 2. Unrelated CHANGELOG.md edit drifts workspace_fingerprint_v2 ONLY while CodeInventorySHA256,
	//    RequirementBaseline, and ContractBaseline stay unchanged -> FreshnessVerified=true, Stale=false!
	fullRec := types.DecisionRecord{
		ID:                          "dec_full",
		Outcome:                     types.DecisionReject,
		SnapshotSHA:                 liveFP1,
		SnapshotFormat:              "workspace_fingerprint_v2",
		ContractBaseline:            []types.DecisionContractSignature{sigCharge},
		RequirementBaseline:         reqBase,
		RequirementBaselineCaptured: true,
		CodeInventorySHA256:         codeSHA1,
	}
	mustWrite("CHANGELOG.md", "## v1.0.1\n- Updated release notes.\n")
	reqBaseAfterChangelog, _ := CollectRequirementBaseline(sb, 100)
	codeSHAAfterChangelog, _, _ := ComputeCodeInventorySHA256(sb, 100)
	liveFPAfterChangelog, _ := sb.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if codeSHAAfterChangelog != codeSHA1 {
		t.Fatalf("editing CHANGELOG.md must NOT change CodeInventorySHA256")
	}
	stDocOnly := EvaluateDecisionFreshnessWithOptions(sb, fullRec, []types.DecisionRecord{fullRec}, liveFPAfterChangelog, reqBaseAfterChangelog, true, codeSHAAfterChangelog)
	if stDocOnly.Stale || !stDocOnly.FreshnessVerified || stDocOnly.CodeInventoryComparison != "unchanged" || stDocOnly.RequirementComparison != "unchanged" {
		t.Fatalf("unrelated CHANGELOG.md edit must keep Stale=false and FreshnessVerified=true, got %+v", stDocOnly)
	}

	// 3. Uncited code edit (helper.go, NOT in ContractBaseline) -> CodeInventoryComparison="changed", Stale=true!
	mustWrite("billing/helper.go", "package billing\n\nfunc Helper() int { return 42 }\n")
	codeSHAAfterCode, _, _ := ComputeCodeInventorySHA256(sb, 100)
	liveFPAfterCode, _ := sb.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	stCodeEdit := EvaluateDecisionFreshnessWithOptions(sb, fullRec, []types.DecisionRecord{fullRec}, liveFPAfterCode, reqBaseAfterChangelog, true, codeSHAAfterCode)
	if !stCodeEdit.Stale || stCodeEdit.FreshnessVerified || stCodeEdit.CodeInventoryComparison != "changed" || stCodeEdit.StaleReason != "code_inventory_changed" {
		t.Fatalf("uncited code edit must mark code_inventory_changed & Stale=true & FreshnessVerified=false, got %+v", stCodeEdit)
	}

	// 4. Captured empty RequirementBaseline -> newly added SPEC_v2.md triggers requirements_changed!
	emptyReqRec := types.DecisionRecord{
		ID:                          "dec_empty_req",
		Outcome:                     types.DecisionAccept,
		SnapshotSHA:                 liveFPAfterCode,
		SnapshotFormat:              "workspace_fingerprint_v2",
		RequirementBaseline:         nil,
		RequirementBaselineCaptured: true,
		CodeInventorySHA256:         codeSHAAfterCode,
	}
	mustWrite("SPEC_v2.md", "# New Phase Requirement\n- Enforce webhook backoff.\n")
	reqBaseWithNewSpec, _ := CollectRequirementBaseline(sb, 100)
	liveFPAfterSpec, _ := sb.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	stEmptyToNew := EvaluateDecisionFreshnessWithOptions(sb, emptyReqRec, []types.DecisionRecord{emptyReqRec}, liveFPAfterSpec, reqBaseWithNewSpec, true, codeSHAAfterCode)
	if !stEmptyToNew.Stale || !stEmptyToNew.RequirementsChanged || stEmptyToNew.RequirementComparison != "changed" || stEmptyToNew.StaleReason != "requirements_changed" || stEmptyToNew.FreshnessVerified {
		t.Fatalf("expected captured empty -> added SPEC_v2.md to report requirements_changed, got %+v", stEmptyToNew)
	}
	foundSpecV2 := false
	for _, cp := range stEmptyToNew.ChangedRequirementPaths {
		if cp == "SPEC_v2.md" {
			foundSpecV2 = true
		}
	}
	if !foundSpecV2 {
		t.Fatalf("expected SPEC_v2.md in ChangedRequirementPaths, got %v", stEmptyToNew.ChangedRequirementPaths)
	}

	// 5. git_head_sha stays commit_provenance_only and FreshnessVerified=false even with identical baselines.
	gitRec := types.DecisionRecord{
		ID:                          "dec_git_rev",
		Outcome:                     types.DecisionAccept,
		SnapshotSHA:                 "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
		SnapshotFormat:              "git_head_sha",
		ContractBaseline:            []types.DecisionContractSignature{sigCharge},
		RequirementBaseline:         reqBaseWithNewSpec,
		RequirementBaselineCaptured: true,
		CodeInventorySHA256:         codeSHAAfterCode,
	}
	stGit := EvaluateDecisionFreshnessWithOptions(sb, gitRec, []types.DecisionRecord{gitRec}, liveFPAfterSpec, reqBaseWithNewSpec, true, codeSHAAfterCode)
	if stGit.SnapshotComparison != "commit_provenance_only" || stGit.FreshnessVerified {
		t.Fatalf("expected git_head_sha FreshnessVerified=false, got %+v", stGit)
	}

	// 6. Batch 2 F-005: Editing an uncited docs/tutorial.md keeps decision fresh (even if docs/tutorial.md
	//    was present in an already-captured stored rec.RequirementBaseline!), while editing root SPEC.md
	//    or docs/spec.md / docs/requirements.md STILL triggers RequirementsChanged=true & Stale=true.
	storedTutorialRec := types.DecisionRecord{
		ID:                          "dec_legacy_docs_tutorial",
		Outcome:                     types.DecisionAccept,
		SnapshotSHA:                 liveFPAfterSpec,
		SnapshotFormat:              "workspace_fingerprint_v2",
		ContractBaseline:            []types.DecisionContractSignature{sigCharge},
		RequirementBaseline:         append(append([]types.DecisionContractSignature{}, reqBaseWithNewSpec...), types.DecisionContractSignature{Path: "docs/tutorial.md", FileSHA256: "old-tutorial-sha"}),
		RequirementBaselineCaptured: true,
		CodeInventorySHA256:         codeSHAAfterCode,
	}
	mustWrite("docs/tutorial.md", "# Getting Started\n- Updated tutorial step with examples.\n")
	reqBaseAfterTutorial, err := CollectRequirementBaseline(sb, 100)
	if err != nil {
		t.Fatalf("CollectRequirementBaseline after tutorial edit: %v", err)
	}
	codeSHAAfterTutorial, _, err := ComputeCodeInventorySHA256(sb, 100)
	if err != nil {
		t.Fatalf("ComputeCodeInventorySHA256 after tutorial edit: %v", err)
	}
	liveFPAfterTutorial, err := sb.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFingerprint after tutorial edit: %v", err)
	}
	stTutorialEdit := EvaluateDecisionFreshnessWithOptions(sb, storedTutorialRec, []types.DecisionRecord{storedTutorialRec}, liveFPAfterTutorial, reqBaseAfterTutorial, true, codeSHAAfterTutorial)
	if stTutorialEdit.RequirementsChanged || stTutorialEdit.Stale || !stTutorialEdit.FreshnessVerified || stTutorialEdit.RequirementComparison != "unchanged" {
		t.Fatalf("expected editing uncited docs/tutorial.md (even when present in stored baseline) to stay fresh, got %+v", stTutorialEdit)
	}

	// If docs/tutorial.md IS explicitly cited in ContractBaseline, editing it still invalidates ContractBaseline.
	citedTutorialSig := ComputeFileContractSignatureFromBytes("docs/tutorial.md", []byte("# Getting Started\n- Initial.\n"))
	citedTutorialRec := storedTutorialRec
	citedTutorialRec.ContractBaseline = []types.DecisionContractSignature{sigCharge, citedTutorialSig}
	stCitedTutorial := EvaluateDecisionFreshnessWithOptions(sb, citedTutorialRec, []types.DecisionRecord{citedTutorialRec}, liveFPAfterTutorial, reqBaseAfterTutorial, true, codeSHAAfterTutorial)
	if !stCitedTutorial.Stale || !stCitedTutorial.ContractChanged || stCitedTutorial.RequirementsChanged {
		t.Fatalf("expected cited docs/tutorial.md in ContractBaseline to mark ContractChanged=true without RequirementsChanged, got %+v", stCitedTutorial)
	}

	// Editing docs/spec.md STILL triggers RequirementsChanged=true & Stale=true.
	mustWrite("docs/spec.md", "# Service Spec\n- Updated requirement: enforce ledger reconciliation.\n")
	reqBaseAfterDocsSpec, _ := CollectRequirementBaseline(sb, 100)
	liveFPAfterDocsSpec, _ := sb.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	stDocsSpec := EvaluateDecisionFreshnessWithOptions(sb, storedTutorialRec, []types.DecisionRecord{storedTutorialRec}, liveFPAfterDocsSpec, reqBaseAfterDocsSpec, true, codeSHAAfterTutorial)
	if !stDocsSpec.RequirementsChanged || !stDocsSpec.Stale || stDocsSpec.FreshnessVerified || stDocsSpec.RequirementComparison != "changed" {
		t.Fatalf("expected editing docs/spec.md to trigger RequirementsChanged=true & Stale=true, got %+v", stDocsSpec)
	}
}

func TestPhase7ApplyDecisionFeedbackAcceptedMemoryAndImproveSignals(t *testing.T) {
	oppRej := types.DiscoveryOpportunity{
		ID:                  "disc-rej",
		Title:               "Add cache to endpoint",
		WhatIsMissing:       "endpoint lacks cache",
		RecommendedSolution: "wrap handler with Redis LRU cache",
		EvidenceRefs:        []string{"api/handler.go:10"},
	}
	oppAccFresh := types.DiscoveryOpportunity{
		ID:                  "disc-acc-fresh",
		Title:               "Add timeout to HTTP client",
		WhatIsMissing:       "client lacks timeout",
		RecommendedSolution: "use context.WithTimeout on outbound client",
		EvidenceRefs:        []string{"client/http.go:22"},
	}
	oppAccReverted := types.DiscoveryOpportunity{
		ID:                  "disc-acc-reverted",
		Title:               "Add batching to writer",
		WhatIsMissing:       "writer flushes per item",
		RecommendedSolution: "batch writer calls every 50ms",
		EvidenceRefs:        []string{"store/writer.go:15"},
	}
	oppReqDrifted := types.DiscoveryOpportunity{
		ID:                  "disc-req-drifted",
		Title:               "Support OAuth scopes",
		WhatIsMissing:       "token check ignores scopes",
		RecommendedSolution: "validate OAuth bearer scopes in middleware",
		EvidenceRefs:        []string{"auth/mw.go:8"},
	}

	rejMem := []types.RejectionMemoryEntry{
		{
			DecisionID:           "dec_rej_fresh",
			Outcome:              string(types.DecisionReject),
			SafePaths:            []string{"api/handler.go"},
			RejectedAlternatives: []string{RecommendationRejectionKey(oppRej)},
			RejectedAlternativeReasons: map[string]string{
				"  " + strings.ToUpper(RecommendationRejectionKey(oppRej)) + " ": "Considered out of scope; Redis adds operational complexity; token=ghp_1234567890abcdefghijklmnop",
			},
			FreshnessVerified: true,
		},
		{
			DecisionID:           "dec_rej_req_drift",
			Outcome:              string(types.DecisionReject),
			SafePaths:            []string{"auth/mw.go"},
			RejectedAlternatives: []string{RecommendationRejectionKey(oppReqDrifted)},
			RequirementsChanged:  true,
			Stale:                true,
			StaleReason:          "requirements_changed",
			FreshnessVerified:    false,
		},
	}

	accMem := []types.AcceptedMemoryEntry{
		{
			DecisionID:              "dec_acc_active",
			Outcome:                 string(types.DecisionAccept),
			SafePaths:               []string{"client/http.go"},
			AcceptedRecommendations: []string{RecommendationRejectionKey(oppAccFresh)},
			FreshnessVerified:       true,
		},
		{
			DecisionID:              "dec_acc_reverted",
			Outcome:                 string(types.DecisionAccept),
			SafePaths:               []string{"store/writer.go"},
			AcceptedRecommendations: []string{oppAccReverted.RecommendedSolution},
			Reverted:                true,
			RevertedReason:          "task tsk_batch rolled back after latency regression",
			FreshnessVerified:       true,
		},
	}

	kept, suppressed := ApplyDecisionFeedback(
		[]types.DiscoveryOpportunity{oppRej, oppAccFresh, oppAccReverted, oppReqDrifted},
		rejMem,
		accMem,
	)

	if len(suppressed) != 2 {
		t.Fatalf("expected 2 suppressed items (1 fresh rejection + 1 active acceptance), got %+v", suppressed)
	}
	supByID := map[string]types.SuppressedRecommendation{}
	for _, s := range suppressed {
		supByID[s.OpportunityID] = s
	}
	if sr, ok := supByID["disc-rej"]; !ok || sr.Reason != "suppressed_by_verified_unchanged_rejection" || sr.RejectionReason == "" || strings.Contains(sr.RejectionReason, "ghp_") {
		t.Fatalf("expected rejection suppression with redacted RejectionReason, got %+v", sr)
	}
	if sa, ok := supByID["disc-acc-fresh"]; !ok || sa.Reason != "suppressed_by_accepted_decision" || sa.SuppressedByDecisionID != "dec_acc_active" {
		t.Fatalf("expected accepted decision suppression, got %+v", sa)
	}

	if len(kept) != 2 {
		t.Fatalf("expected 2 reopened items (reverted acceptance + req-drifted rejection), got %+v", kept)
	}
	keptByID := map[string]types.DiscoveryOpportunity{}
	for _, k := range kept {
		keptByID[k.ID] = k
	}
	if kr := keptByID["disc-acc-reverted"]; !kr.ReconsiderationJustified || !strings.Contains(kr.ReconsiderationReason, "rolled back") {
		t.Fatalf("expected reverted acceptance reopened with ReconsiderationJustified, got %+v", kr)
	}
	if kd := keptByID["disc-req-drifted"]; !kd.ReconsiderationJustified || kd.ReconsiderationReason != "previous rejection dec_rej_req_drift is stale: requirements changed" {
		t.Fatalf("expected exact requirements drift reason, got %+v", kd)
	}

	// Verify RunImprovementScan populates 8-signal KnowledgeQuality fields and workflow gaps.
	ws := t.TempDir()
	mustWrite := func(rel, body string) {
		t.Helper()
		full := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	mustWrite("go.mod", "module example.com/scan\n\ngo 1.22\n")
	mustWrite("pay/svc.go", `package pay

type Store interface{ Save(id string) error }

func Charge(s Store, id string) {
	_ = s.Save(id)
}
`)
	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_b3_scan",
		WorkspacePath: ws,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	now := time.Now().UTC()
	decReq := types.DecisionRecord{
		ID:        "dec_req_1",
		AuditID:   "aud_1",
		Outcome:   types.DecisionAccept,
		Rationale: "Approved on initial requirements",
		CreatedAt: now,
	}
	decReqDigest, err := types.ComputeDecisionRecordDigest(decReq)
	if err != nil {
		t.Fatalf("ComputeDecisionRecordDigest: %v", err)
	}
	decReq.RecordDigest = decReqDigest

	crossRefs := BuildCrossSessionRefs(sb, []RawCrossSessionRecord{
		{
			Kind:            "finding",
			SourceAuditID:   "aud_1",
			CanonicalID:     "F-10",
			StatusOrOutcome: "CONFIRMED",
			RawPaths:        []string{"pay/svc.go"},
			RecordedAt:      now,
		},
		{
			Kind:            "finding",
			SourceAuditID:   "aud_2",
			CanonicalID:     "F-11",
			StatusOrOutcome: "CONFIRMED",
			RawPaths:        []string{"pay/svc.go"},
			RecordedAt:      now,
		},
		{
			Kind:            "task",
			SourceAuditID:   "aud_1",
			CanonicalID:     "tsk_reg_1",
			StatusOrOutcome: string(types.TaskRegressed),
			RawPaths:        []string{"pay/svc.go"},
			RecordedAt:      now,
		},
		{
			Kind:            "decision",
			SourceAuditID:   "aud_1",
			CanonicalID:     "dec_req_1",
			StatusOrOutcome: string(types.DecisionAccept),
			RecordDigest:    decReq.RecordDigest,
			Decision:        &decReq,
			Stale:           true,
			StaleReason:     "requirements_changed",
			RawPaths:        []string{"pay/svc.go"},
			RecordedAt:      now,
		},
	})

	rep, err := RunImprovementScan(sb, g, ImproveOptions{
		MaxItems:         25,
		CrossSessionRefs: crossRefs,
		HistoricalTradeoffs: []types.HistoricalTradeoffSummary{
			{
				DecisionID:          "dec_hist_2",
				Outcome:             string(types.DecisionAccept),
				SafePaths:           []string{"pay/svc.go"},
				RequirementsChanged: true,
				AcceptedRecommendations: []string{
					"Use sync writes initially",
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("RunImprovementScan: %v", err)
	}
	if rep.KnowledgeQuality.RegressedTaskCount != 1 {
		t.Fatalf("expected RegressedTaskCount=1, got %+v", rep.KnowledgeQuality)
	}
	if rep.KnowledgeQuality.RequirementsDriftedDecisionCount != 2 || len(rep.KnowledgeQuality.RequirementDriftWarnings) != 2 {
		t.Fatalf("expected RequirementsDriftedDecisionCount=2 and 2 RequirementDriftWarnings, got %+v", rep.KnowledgeQuality)
	}
	if len(rep.KnowledgeQuality.DefectHotspotModules) != 1 || rep.KnowledgeQuality.DefectHotspotModules[0] != "pay" {
		t.Fatalf("expected DefectHotspotModules=[pay], got %v", rep.KnowledgeQuality.DefectHotspotModules)
	}
	if len(rep.KnowledgeQuality.HistoricalTradeoffs) != 1 || rep.KnowledgeQuality.HistoricalTradeoffs[0].DecisionID != "dec_hist_2" {
		t.Fatalf("expected HistoricalTradeoffs propagated, got %+v", rep.KnowledgeQuality.HistoricalTradeoffs)
	}
	// Verify BusinessWorkflowMap gap (`incomplete_failure_handling`) surfaced in improvement scan items.
	sawWFItem := false
	for _, it := range rep.Items {
		if strings.Contains(it.ID, "incomplete_failure_handling") {
			sawWFItem = true
		}
	}
	if !sawWFItem {
		t.Fatalf("expected incomplete_failure_handling workflow gap surfaced in ImprovementReport.Items, got %+v", rep.Items)
	}
}

func TestPhase7DecisionFreshnessPolicyTighteningDeniesCitation(t *testing.T) {
	ws := t.TempDir()
	mustWrite := func(rel, body string) {
		t.Helper()
		full := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	chargeCode := "package billing\n\nfunc Charge(amount int) error { return nil }\n"
	privatePricingCode := "package billing\n\nfunc PrivateTierRate() int { return 42 }\n"
	secretPricingCode := "package billing\n\nfunc SecretTierRate() int { return 99 }\n"
	mustWrite("go.mod", "module example.com/policytighten\n\ngo 1.22\n")
	mustWrite("billing/charge.go", chargeCode)
	mustWrite("billing/private_pricing.go", privatePricingCode)
	mustWrite("billing/secret_pricing.go", secretPricingCode)
	mustWrite("docs/adr/001-pricing.md", "# ADR 001\n- Pricing rules.\n")

	// 1. Initial permissive policy: billing/private_pricing.go and docs/adr/001-pricing.md are allowed.
	sbInitial, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New initial: %v", err)
	}
	if sbInitial.IsSensitivePath("billing/private_pricing.go") {
		t.Fatalf("precondition: billing/private_pricing.go must initially be allowed")
	}
	liveFPInitial, err := sbInitial.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFingerprint initial: %v", err)
	}
	reqBaseInitial, err := CollectRequirementBaseline(sbInitial, 100)
	if err != nil {
		t.Fatalf("CollectRequirementBaseline initial: %v", err)
	}
	codeSHAInitial, completeInitial, err := ComputeCodeInventorySHA256(sbInitial, 100)
	if err != nil || !completeInitial {
		t.Fatalf("ComputeCodeInventorySHA256 initial: complete=%v err=%v", completeInitial, err)
	}

	sigCharge := ComputeFileContractSignatureFromBytes("billing/charge.go", []byte(chargeCode))
	sigPrivate := ComputeFileContractSignatureFromBytes("billing/private_pricing.go", []byte(privatePricingCode))
	sigSecret := ComputeFileContractSignatureFromBytes("billing/secret_pricing.go", []byte(secretPricingCode))

	cand := types.DiscoveryOpportunity{
		ID:                  "disc-pricing-cache",
		Title:               "Add pricing tier cache",
		WhatIsMissing:       "pricing lacks cache",
		RecommendedSolution: "cache billing private pricing lookup",
		EvidenceRefs:        []string{"billing/charge.go"},
	}
	candKey := RecommendationRejectionKey(cand)

	recInitial := types.DecisionRecord{
		ID:                          "dec_policy_priv",
		Outcome:                     types.DecisionReject,
		SnapshotSHA:                 liveFPInitial,
		SnapshotFormat:              "workspace_fingerprint_v2",
		ContractBaseline:            []types.DecisionContractSignature{sigCharge, sigPrivate},
		RequirementBaseline:         reqBaseInitial,
		RequirementBaselineCaptured: true,
		CodeInventorySHA256:         codeSHAInitial,
		RejectedAlternatives:        []string{candKey},
	}

	stInitial := EvaluateDecisionFreshnessWithOptions(
		sbInitial,
		recInitial,
		[]types.DecisionRecord{recInitial},
		liveFPInitial,
		reqBaseInitial,
		true,
		codeSHAInitial,
	)
	if stInitial.Stale || !stInitial.FreshnessVerified || stInitial.SnapshotComparison != "fresh" || stInitial.ContractComparison != "unchanged" {
		t.Fatalf("expected initial permissive policy decision to verify cleanly, got %+v", stInitial)
	}
	keptInit, supInit := ApplyDecisionFeedback([]types.DiscoveryOpportunity{cand}, []types.RejectionMemoryEntry{
		{
			DecisionID:           recInitial.ID,
			Outcome:              string(recInitial.Outcome),
			SafePaths:            []string{"billing/charge.go"},
			RejectedAlternatives: recInitial.RejectedAlternatives,
			FreshnessVerified:    stInitial.FreshnessVerified,
			Stale:                stInitial.Stale,
			ContractChanged:      stInitial.ContractChanged,
			RequirementsChanged:  stInitial.RequirementsChanged,
		},
	}, nil)
	if len(keptInit) != 0 || len(supInit) != 1 {
		t.Fatalf("expected initial verified rejection to suppress candidate, kept=%+v sup=%+v", keptInit, supInit)
	}

	// 2. Tighten deny_globs to deny billing/private_* WITHOUT modifying any files.
	sbTightPrivate, err := sandbox.New(ws, nil, []string{"billing/private_*"})
	if err != nil {
		t.Fatalf("sandbox.New tight private: %v", err)
	}
	if !sbTightPrivate.IsSensitivePath("billing/private_pricing.go") {
		t.Fatalf("precondition: tightened deny_globs must deny billing/private_pricing.go")
	}
	reqBaseTight, err := CollectRequirementBaseline(sbTightPrivate, 100)
	if err != nil {
		t.Fatalf("CollectRequirementBaseline tight: %v", err)
	}
	codeSHATight, _, err := ComputeCodeInventorySHA256(sbTightPrivate, 100)
	if err != nil {
		t.Fatalf("ComputeCodeInventorySHA256 tight: %v", err)
	}
	liveFPTight, err := sbTightPrivate.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFingerprint tight: %v", err)
	}

	assertNoDeniedLeak := func(t *testing.T, paths []string, forbidden string) {
		t.Helper()
		for _, p := range paths {
			if p == forbidden || strings.Contains(p, "private_pricing") || strings.Contains(p, "secret_pricing") {
				t.Fatalf("F-002 violation: denied path %q leaked into %v", p, paths)
			}
		}
	}

	// 2a. Exact snapshot match path (SnapshotComparison == "fresh") MUST still refuse FreshnessVerified=true!
	stExactMatch := EvaluateDecisionFreshnessWithOptions(
		sbTightPrivate,
		recInitial,
		[]types.DecisionRecord{recInitial},
		liveFPInitial, // exact SnapshotSHA match
		reqBaseTight,
		true,
		codeSHAInitial,
	)
	if stExactMatch.SnapshotComparison != "fresh" {
		t.Fatalf("expected SnapshotComparison=fresh, got %+v", stExactMatch)
	}
	if stExactMatch.ContractComparison != "unknown" {
		t.Fatalf("F-002 violation: expected ContractComparison=unknown when citation is denied, got %+v", stExactMatch)
	}
	if stExactMatch.FreshnessVerified {
		t.Fatalf("F-002 violation: FreshnessVerified MUST be false even on exact snapshot match when citation is denied, got %+v", stExactMatch)
	}
	assertNoDeniedLeak(t, stExactMatch.ChangedPaths, "billing/private_pricing.go")

	keptExact, supExact := ApplyDecisionFeedback([]types.DiscoveryOpportunity{cand}, []types.RejectionMemoryEntry{
		{
			DecisionID:           recInitial.ID,
			Outcome:              string(recInitial.Outcome),
			SafePaths:            []string{"billing/charge.go"},
			RejectedAlternatives: recInitial.RejectedAlternatives,
			FreshnessVerified:    stExactMatch.FreshnessVerified,
			Stale:                stExactMatch.Stale,
			StaleReason:          stExactMatch.StaleReason,
			ContractChanged:      stExactMatch.ContractChanged,
			RequirementsChanged:  stExactMatch.RequirementsChanged,
		},
	}, nil)
	if len(supExact) != 0 || len(keptExact) != 1 || !keptExact[0].ReconsiderationJustified {
		t.Fatalf("F-002 violation: tightened policy must NOT suppress candidate, kept=%+v sup=%+v", keptExact, supExact)
	}

	// 2b. Recomputed workspace_fingerprint_v2 under tightened policy (drifted) + empty snapshot (recovery)
	// MUST also report ContractComparison="unknown", FreshnessVerified=false, and omit denied path.
	for _, tc := range []struct {
		name string
		fp   string
	}{
		{name: "recomputed_tight_fingerprint", fp: liveFPTight},
		{name: "empty_snapshot_recovery_path", fp: ""},
	} {
		stTight := EvaluateDecisionFreshnessWithOptions(
			sbTightPrivate,
			recInitial,
			[]types.DecisionRecord{recInitial},
			tc.fp,
			reqBaseTight,
			true,
			codeSHATight,
		)
		if stTight.ContractComparison != "unknown" || stTight.FreshnessVerified {
			t.Fatalf("%s: expected ContractComparison=unknown & FreshnessVerified=false, got %+v", tc.name, stTight)
		}
		assertNoDeniedLeak(t, stTight.ChangedPaths, "billing/private_pricing.go")
	}

	// 2c. Single-citation ContractBaseline citing billing/secret_pricing.go under ["billing/secret_*"]
	// with exact matching workspace_fingerprint_v2 MUST report unknown, FreshnessVerified=false,
	// omit billing/secret_pricing.go from ChangedPaths, and refuse suppression.
	sbTightSecret, err := sandbox.New(ws, nil, []string{"billing/secret_*"})
	if err != nil {
		t.Fatalf("sandbox.New tight secret: %v", err)
	}
	liveFPSecret, err := sbTightSecret.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFingerprint secret: %v", err)
	}
	recSecret := types.DecisionRecord{
		ID:                   "dec_policy_secret",
		Outcome:              types.DecisionReject,
		SnapshotSHA:          liveFPSecret,
		SnapshotFormat:       "workspace_fingerprint_v2",
		ContractBaseline:     []types.DecisionContractSignature{sigSecret},
		RejectedAlternatives: []string{candKey},
	}
	stSecret := EvaluateDecisionFreshnessAgainstSandbox(sbTightSecret, recSecret, []types.DecisionRecord{recSecret}, liveFPSecret)
	if stSecret.SnapshotComparison != "fresh" || stSecret.ContractComparison != "unknown" || stSecret.FreshnessVerified {
		t.Fatalf("F-002 violation on billing/secret_pricing.go: expected fresh snapshot, ContractComparison=unknown, FreshnessVerified=false; got %+v", stSecret)
	}
	assertNoDeniedLeak(t, stSecret.ChangedPaths, "billing/secret_pricing.go")
	keptSecret, supSecret := ApplyDecisionFeedback([]types.DiscoveryOpportunity{cand}, []types.RejectionMemoryEntry{
		{
			DecisionID:           recSecret.ID,
			Outcome:              string(recSecret.Outcome),
			SafePaths:            []string{"billing/charge.go"},
			RejectedAlternatives: recSecret.RejectedAlternatives,
			FreshnessVerified:    stSecret.FreshnessVerified,
			Stale:                stSecret.Stale,
			ContractChanged:      stSecret.ContractChanged,
		},
	}, nil)
	if len(supSecret) != 0 || len(keptSecret) != 1 {
		t.Fatalf("expected denied billing/secret_pricing.go citation NOT to suppress, kept=%+v sup=%+v", keptSecret, supSecret)
	}

	// 3. RequirementBaseline policy tightening (docs/adr/*) with exact snapshot match MUST mark
	// RequirementComparison="unknown", FreshnessVerified=false, and never leak denied path.
	sbTightADR, err := sandbox.New(ws, nil, []string{"docs/adr/*"})
	if err != nil {
		t.Fatalf("sandbox.New tight ADR: %v", err)
	}
	reqBaseADR, err := CollectRequirementBaseline(sbTightADR, 100)
	if err != nil {
		t.Fatalf("CollectRequirementBaseline ADR: %v", err)
	}
	recContractAllowedOnly := recInitial
	recContractAllowedOnly.ContractBaseline = []types.DecisionContractSignature{sigCharge}
	stReqTight := EvaluateDecisionFreshnessWithOptions(
		sbTightADR,
		recContractAllowedOnly,
		[]types.DecisionRecord{recContractAllowedOnly},
		liveFPInitial,
		reqBaseADR,
		true,
		codeSHAInitial,
	)
	if stReqTight.SnapshotComparison != "fresh" || stReqTight.RequirementComparison != "unknown" || stReqTight.FreshnessVerified {
		t.Fatalf("F-002 violation on RequirementBaseline tightening: expected fresh snapshot, RequirementComparison=unknown, FreshnessVerified=false; got %+v", stReqTight)
	}
	for _, p := range stReqTight.ChangedRequirementPaths {
		if strings.Contains(p, "001-pricing.md") {
			t.Fatalf("denied requirement path %q leaked into ChangedRequirementPaths: %v", p, stReqTight.ChangedRequirementPaths)
		}
	}

	// 4. Real allowed contract change alongside a denied citation reports ONLY the allowed path.
	mustWrite("billing/charge.go", "package billing\n\nfunc Charge(amount int, currency string) error { return nil }\n")
	stMixed := EvaluateDecisionFreshnessWithOptions(
		sbTightPrivate,
		recInitial,
		[]types.DecisionRecord{recInitial},
		liveFPInitial,
		reqBaseTight,
		true,
		codeSHAInitial,
	)
	if stMixed.ContractComparison != "changed" || !stMixed.ContractChanged || !stMixed.Stale || stMixed.FreshnessVerified {
		t.Fatalf("expected allowed change alongside denied path to report changed & FreshnessVerified=false, got %+v", stMixed)
	}
	assertNoDeniedLeak(t, stMixed.ChangedPaths, "billing/private_pricing.go")
	if len(stMixed.ChangedPaths) != 1 || stMixed.ChangedPaths[0] != "billing/charge.go" {
		t.Fatalf("expected ChangedPaths=[billing/charge.go], got %v", stMixed.ChangedPaths)
	}
}
