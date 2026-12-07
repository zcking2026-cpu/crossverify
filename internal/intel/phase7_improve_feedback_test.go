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
