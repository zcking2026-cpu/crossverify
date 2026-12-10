package orchestrator

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"crossverify/internal/collab"
	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/intel"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func TestPhase8LongTermMemoryBaselineFourOutcomesAndLeaseCounterexample(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	mustWrite := func(rel, body string) {
		p := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	// CancelOrder implements status update ("CANCELLED") ONLY — omitting required lease release criterion!
	mustWrite("go.mod", "module example.com/f006\n\ngo 1.24\n")
	mustWrite("pkg/orders/cancel.go", strings.Join([]string{
		"package orders",
		"",
		"type Order struct {",
		"\tID     string",
		"\tStatus string",
		"}",
		"",
		"func CancelOrder(o *Order) error {",
		"\tif o == nil {",
		"\t\treturn nil",
		"\t}",
		"\to.Status = \"CANCELLED\"",
		"\treturn nil",
		"}",
	}, "\n")+"\n")
	// Stub comment-only and test files MUST NOT qualify as live implementation!
	mustWrite("pkg/orders/stub.go", strings.Join([]string{
		"package orders",
		"",
		"func ReleaseHeldLeaseStub(id string) error {",
		"\t// Release held execution lease when cancelled",
		"\treturn nil",
		"}",
	}, "\n")+"\n")
	mustWrite("pkg/orders/cancel_test.go", strings.Join([]string{
		"package orders",
		"import \"testing\"",
		"func TestCancel(t *testing.T) { _ = \"Release held execution lease Export audit parquet\" }",
	}, "\n")+"\n")
	mustWrite("PLAN.md", "PlanText mentions Release held execution lease and CancelOrder\n")

	reqCancel := types.BaselineRequirementItem{
		ID:                 "REQ-CANCEL",
		Title:              "Cancel order cleanly",
		Description:        "Cancel order status and release any held execution lease",
		Class:              types.ReqExplicit,
		AcceptanceCriteria: []string{"Update order status to CANCELLED", "Release held execution lease"},
	}
	reqMissing := types.BaselineRequirementItem{
		ID:                 "REQ-PARQUET",
		Title:              "Export audit parquet ledger",
		Description:        "Serialize verification ledger rows into parquet snapshots",
		Class:              types.ReqImplied,
		AcceptanceCriteria: []string{"Serialize verification ledger parquet snapshot"},
	}
	reqDocOnly := types.BaselineRequirementItem{
		ID:                 "REQ-DOCONLY",
		Title:              "Stub and plan mention",
		Description:        "Verify comment stubs and tests cannot pass as implemented",
		Class:              types.ReqExplicit,
		AcceptanceCriteria: []string{"Release held execution lease"},
	}

	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	scan := CollectBaselineCoverageScan(sb, "SPEC.md", 0, "PlanText extra mentions ReleaseHeldLease and parquet snapshot")

	// 1. Lease release counterexample: status update works, lease release omitted -> candidate_match_only (NOT implemented_in_live_code)!
	resCancel := EvaluateBaselineItemCoverage(reqCancel, scan)
	if resCancel.Outcome != BaselineCoverageCandidateMatchOnly {
		t.Fatalf("counterexample MUST return candidate_match_only when lease release criterion is missing, got %q (%+v)", resCancel.Outcome, resCancel)
	}
	if len(resCancel.MatchedCriteria) != 1 || len(resCancel.MissingCriteria) != 1 {
		t.Fatalf("expected 1 matched & 1 missing criterion, got matched=%v missing=%v", resCancel.MatchedCriteria, resCancel.MissingCriteria)
	}

	// 2. Stub/comment/test/PlanText-only -> candidate_match_only!
	resDocOnly := EvaluateBaselineItemCoverage(reqDocOnly, scan)
	if resDocOnly.Outcome != BaselineCoverageCandidateMatchOnly {
		t.Fatalf("stub/comment/plan match MUST return candidate_match_only, got %q (%+v)", resDocOnly.Outcome, resDocOnly)
	}

	// 3. Complete workspace scan with zero live/non-live match -> no_qualifying_match_advisory!
	// Use a clean workspace scan without test/PlanText hit on parquet.
	cleanScan := CollectBaselineCoverageScan(sb, "SPEC.md", 0)
	reqAbs := types.BaselineRequirementItem{
		ID:                 "REQ-ABSENT-1",
		Title:              "GraphQL federation gateway",
		Description:        "Federate billing schemas over Apollo federation",
		Class:              types.ReqImplied,
		AcceptanceCriteria: []string{"Federate billing subgraph Apollo gateway"},
	}
	resAbsent := EvaluateBaselineItemCoverage(reqAbs, cleanScan)
	if resAbsent.Outcome != BaselineCoverageNoQualifyingMatch {
		t.Fatalf("expected no_qualifying_match_advisory on complete clean scan, got %q (%+v)", resAbsent.Outcome, resAbsent)
	}

	// 4. Incomplete scan due to deny exclusions -> insufficient_coverage!
	mustWrite("secret/hidden.go", "package secret\nfunc BillingGateway() {}\n")
	denySB, err := sandbox.New(ws, nil, []string{"secret/**"})
	if err != nil {
		t.Fatalf("sandbox.New deny: %v", err)
	}
	denyScan := CollectBaselineCoverageScan(denySB, "SPEC.md", 0)
	resInsuff := EvaluateBaselineItemCoverage(reqAbs, denyScan)
	if resInsuff.Outcome != BaselineCoverageInsufficientCoverage {
		t.Fatalf("expected insufficient_coverage when deny exclusions skipped subtree, got %q (%+v)", resInsuff.Outcome, resInsuff)
	}
	// Remove secret/ directory before testing full implementation.
	_ = os.RemoveAll(filepath.Join(ws, "secret"))

	// 5. Wire actual non-stub lease release logic into CancelOrder -> upgrades strictly to implemented_in_live_code!
	mustWrite("pkg/orders/cancel.go", strings.Join([]string{
		"package orders",
		"",
		"type LeaseReleaser interface { Release(id string) error }",
		"",
		"type Order struct {",
		"\tID     string",
		"\tStatus string",
		"}",
		"",
		"func CancelOrder(o *Order, lease LeaseReleaser) error {",
		"\tif o == nil {",
		"\t\treturn nil",
		"\t}",
		"\to.Status = \"CANCELLED\"",
		"\tif lease != nil {",
		"\t\treturn lease.Release(o.ID)",
		"\t}",
		"\treturn nil",
		"}",
	}, "\n")+"\n")
	fullScan := CollectBaselineCoverageScan(sb, "SPEC.md", 0)
	resFull := EvaluateBaselineItemCoverage(reqCancel, fullScan)
	if resFull.Outcome != BaselineCoverageImplemented {
		t.Fatalf("expected implemented_in_live_code once status update AND lease release are implemented in live code, got %q (%+v)", resFull.Outcome, resFull)
	}
	_ = reqMissing
}

func TestPhase8LongTermMemoryReasonsFailuresBaselinesAndBackfill(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	mustWrite := func(rel, body string) {
		p := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	mustWrite("go.mod", "module example.com/phase8mem\n\ngo 1.24\n")
	mustWrite("pkg/orders/cancel.go", strings.Join([]string{
		"package orders",
		"",
		"type Order struct { Status string }",
		"",
		"func CancelOrder(o *Order) error {",
		"\to.Status = \"CANCELLED\"",
		"\treturn nil",
		"}",
	}, "\n")+"\n")

	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cfg := config.DefaultConfig()
	pb := prompts.NewBuilder("")
	eng := engine.NewMultiProviderEngine(cfg, pb)
	reg := engine.NewRegistry()
	eng.RegisterAliases(reg)
	svc := New(cfg, store, reg, pb)
	ctx := context.Background()

	canonWS, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}

	// 1. Seed a session with FindingEnrichment (RootCause + Category), Failed ImprovementTask (LastError + secret),
	// and commit DecisionRecord with AcceptedRecommendationReasons + RejectedAlternativeReasons + ContractBaseline.
	auditID := "aud_phase8_mem_1"
	now := time.Now().UTC().Round(0)
	sb, _ := sandbox.New(canonWS, nil, nil)
	snapSHA, _ := sb.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})

	sess := &persistence.Session{
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		AuditID:       auditID,
		Status:        types.JobCompleted,
		OwnerPID:      os.Getpid(),
		HostFamily:    "anthropic",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		WorkspacePath: canonWS,
		MaxRounds:     3,
		TotalRounds:   1,
		LatestVerdict: types.VerdictFail,
		ReviewerOrder: []string{"r1"},
		Reviewers: map[string]*persistence.ReviewerState{
			"r1": {
				LatestVerdict: types.VerdictFail,
				LatestResult: &types.RoundResult{
					Verdict: types.VerdictFail,
					Summary: "Order cancel missing lease cleanup",
					Findings: []types.Finding{{
						ID:       "F-001",
						Stage:    2,
						Severity: types.SeverityHigh,
						Status:   types.StatusOpen,
						Location: "pkg/orders/cancel.go:5-8",
						Summary:  "CancelOrder omits lease cleanup",
						Evidence: "pkg/orders/cancel.go:5-8",
					}},
				},
			},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := store.SaveNew(sess); err != nil {
		t.Fatalf("SaveNew session: %v", err)
	}

	// Build a standalone baseline with status criterion covered + lease release criterion MISSING, then REMOVE any .lock sidecar!
	bslStore := session.NewBaselineStore(sessionsDir)
	rawBsl := types.AnalysisBaseline{
		ID:                      "bsl_phase8_drift",
		NormalizedWorkspacePath: canonWS,
		RequirementsSHA256:      types.SHA256Hex([]byte("cancel spec")),
		RequirementsSource:      "SPEC.md",
		WorkspaceSnapshotSHA:    snapSHA,
		Summary:                 "Order cancellation spec",
		Items: []types.BaselineRequirementItem{{
			ID:                  "REQ-CANCEL-LEASE",
			Title:               "Cancel order and release held lease",
			Description:         "CancelOrder updates status to CANCELLED and releases held lease",
			Class:               types.ReqExplicit,
			DerivationRationale: "Explicit functional requirement",
			AcceptanceCriteria:  []string{"Update order status to CANCELLED", "Release held execution lease"},
		}},
		CreatedByModel:    "gpt-5.4",
		CreatedByProvider: "openai",
		CreatedAt:         now,
	}
	bDig, derr := collab.ComputeBaselineDigest(rawBsl)
	if derr != nil {
		t.Fatalf("ComputeBaselineDigest: %v", derr)
	}
	rawBsl.BaselineDigest = bDig
	if err := bslStore.SaveNew(&persistence.StandaloneBaselineRecord{
		BaselineSchemaVersion: persistence.CurrentBaselineSchemaVersion,
		Baseline:              rawBsl,
		CreatedAt:             now,
		UpdatedAt:             now,
	}); err != nil {
		t.Fatalf("SaveNew baseline: %v", err)
	}
	// Remove .lock files under baselines dir to verify read-only improve NEVER recreates .lock files!
	bslDir := filepath.Join(sessionsDir, "baselines")
	if bslEnts, rerr := os.ReadDir(bslDir); rerr == nil {
		for _, ent := range bslEnts {
			if strings.HasSuffix(ent.Name(), ".lock") {
				_ = os.Remove(filepath.Join(bslDir, ent.Name()))
			}
		}
	}

	// First discover candidate solution so we can record AcceptedRecommendationReasons & RejectedAlternativeReasons matching real candidates cleanly.
	discStatic, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("initial discover failed: %v", err)
	}
	if len(discStatic.Opportunities) == 0 && len(discStatic.EvolutionRisks) == 0 {
		t.Fatalf("expected >= 1 discovery candidate on phase8mem workspace")
	}
	candAccepted := discStatic.Opportunities[0]
	accSolKey := intel.RecommendationRejectionKey(candAccepted)

	// Record Decision via svc.Decide with AcceptedRecommendationReasons!
	decResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:                  "record",
		AuditID:                 auditID,
		FindingIDs:              []string{"F-001"},
		Outcome:                 types.DecisionPartialAccept,
		Rationale:               "Accept structured test addition while deferring global lock",
		AcceptedRecommendations: []string{accSolKey},
		AcceptedRecommendationReasons: map[string]string{
			accSolKey: "Addresses missing coverage on cancel.go cleanly without lock contention",
		},
		RejectedAlternatives: []string{"Global lock wrapper around CancelOrder"},
		RejectedAlternativeReasons: map[string]string{
			"Global lock wrapper around CancelOrder": "Causes high cross-module lock contention",
		},
	})
	if err != nil {
		t.Fatalf("Decide record failed: %v", err)
	}
	if decResp.Decision == nil || decResp.Decision.AcceptedRecommendationReasons[accSolKey] == "" {
		t.Fatalf("expected AcceptedRecommendationReasons persisted on DecisionRecord, got %+v", decResp.Decision)
	}
	if err := collab.VerifyDecisionDigest(*decResp.Decision); err != nil {
		t.Fatalf("VerifyDecisionDigest failed with AcceptedRecommendationReasons: %v", err)
	}

	// Enrich Finding RootCause + rolled-back Task LastFailureSummary directly in CollabStore.
	collabStore := session.NewCollabStore(sessionsDir)
	if _, uerr := collabStore.UpdateTx(auditID, func(st *persistence.CollabState) error {
		enr := st.Enrichments["fnd:r1:F-001#1"]
		if enr.FindingID == "" {
			for k, v := range st.Enrichments {
				enr = v
				enr.RootCause = "missing lease cleanup contract"
				enr.Category = types.CategoryReliability
				st.Enrichments[k] = enr
			}
		} else {
			enr.RootCause = "missing lease cleanup contract"
			enr.Category = types.CategoryReliability
			st.Enrichments["fnd:r1:F-001#1"] = enr
		}
		st.Tasks = append(st.Tasks, types.ImprovementTask{
			ID:            "tsk_fail_1",
			Title:         "Harden cancel lease release",
			Status:        types.TaskRegressed,
			Revision:      2,
			AffectedFiles: []string{"pkg/orders/cancel.go"},
			ExecutionHistory: []types.TaskExecutionAttempt{{
				AttemptID: "att_1",
				Status:    types.TaskExecRolledBack,
				LastError: "unit tests failed with token sk-proj-SecretFailSentinel1234567890 in test env",
				CommandResults: []types.ExecutedCommandResult{{
					CommandID: "unit",
					Status:    "executed",
					ExitCode:  1,
					Output:    "FAIL pkg/orders: nil lease deref",
				}},
				StartedAt: now,
				UpdatedAt: now,
			}},
			CreatedAt: now,
			UpdatedAt: now,
		})
		return nil
	}); uerr != nil {
		t.Fatalf("CollabStore.UpdateTx enrich: %v", uerr)
	}

	// Remove knowledge dir seeded during Decide (if any) to prove Improve runs strictly artifact-free on baselines/ & knowledge/!
	knowledgeDir := filepath.Join(sessionsDir, "knowledge")
	if ents, rerr := os.ReadDir(knowledgeDir); rerr == nil && len(ents) > 0 {
		// Delete any Graph node provenance metadata via Sync first -> mutate node metadata to simulate legacy node -> Sync backfills F-010 provenance!
	}

	// 2. Test F-010 provenance backfill: sync graph, strip provenance metadata on Decision node, re-sync -> must backfill provenance!
	if _, serr := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionSync,
		WorkspacePath: ws,
	}, "anthropic-host", nil); serr != nil {
		t.Fatalf("Project(sync) failed: %v", serr)
	}
	krecBefore, err := svc.intel.knowledge.Load(wsHash)
	if err != nil || krecBefore == nil || krecBefore.Graph == nil {
		t.Fatalf("expected synced KG on disk, err=%v", err)
	}
	decNodeID := "decision:" + auditID + ":" + decResp.Decision.ID
	dn, hasDN := krecBefore.Graph.Nodes[decNodeID]
	if !hasDN || dn.Metadata["source_files_provenance"] != "decision_contract_baseline" || dn.Metadata["source_files_digest"] == "" || dn.Metadata["source_files_digest_paths"] == "" {
		t.Fatalf("expected F-010 decision provenance after initial sync, got node=%+v", dn)
	}
	// Strip provenance on disk to simulate legacy node, commit CAS, and re-sync.
	strippedGraph := types.CloneProjectKnowledgeGraph(*krecBefore.Graph)
	dnStripped := strippedGraph.Nodes[decNodeID]
	delete(dnStripped.Metadata, "source_files_provenance")
	delete(dnStripped.Metadata, "source_files_digest")
	delete(dnStripped.Metadata, "source_files_digest_paths")
	strippedGraph.Nodes[decNodeID] = dnStripped
	if _, cerr := svc.intel.knowledge.CommitGraphCAS(wsHash, canonWS, krecBefore.Generation, &strippedGraph); cerr != nil {
		t.Fatalf("CommitGraphCAS strip provenance: %v", cerr)
	}
	if _, serr := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionSync,
		WorkspacePath: ws,
	}, "anthropic-host", nil); serr != nil {
		t.Fatalf("Project(sync) backfill failed: %v", serr)
	}
	krecAfter, err := svc.intel.knowledge.Load(wsHash)
	if err != nil || krecAfter == nil || krecAfter.Graph == nil {
		t.Fatalf("reload KG after backfill failed: %v", err)
	}
	dnAfter := krecAfter.Graph.Nodes[decNodeID]
	if dnAfter.Metadata["source_files_provenance"] != "decision_contract_baseline" || dnAfter.Metadata["source_files_digest"] == "" || dnAfter.Metadata["source_files_digest_paths"] == "" {
		t.Fatalf("expected missing/unprovenanced decision node to backfill F-010 provenance cleanly, got %+v", dnAfter)
	}

	// Snapshot baselines dir and KG file bytes BEFORE calling default Improve.
	beforeKGBytes, _ := os.ReadFile(filepath.Join(knowledgeDir, wsHash+".json"))
	beforeBslEnts, _ := os.ReadDir(bslDir)

	// 3. Call default $0 Improve -> inspect HistoricalTradeoffs, SuppressedRecommendations, CrossSessionRefs, BaselineDriftCount, AND strictly zero disk writes!
	impResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("Project(improve) failed: %v", err)
	}
	imp := impResp.Improvement
	if imp == nil || imp.DeepModeExecuted {
		t.Fatalf("expected static non-deep ImprovementReport, got %+v", imp)
	}

	// Zero disk mutations on KG or baselines/*.lock!
	afterKGBytes, _ := os.ReadFile(filepath.Join(knowledgeDir, wsHash+".json"))
	if string(beforeKGBytes) != string(afterKGBytes) {
		t.Fatalf("Project(improve) mutated KG file on disk!")
	}
	afterBslEnts, _ := os.ReadDir(bslDir)
	if len(beforeBslEnts) != len(afterBslEnts) {
		t.Fatalf("Project(improve) mutated baselines dir (created .lock/files?): before=%d after=%d", len(beforeBslEnts), len(afterBslEnts))
	}
	for _, ent := range afterBslEnts {
		if strings.HasSuffix(ent.Name(), ".lock") {
			t.Fatalf("Project(improve) created .lock file %s in baselines/", ent.Name())
		}
	}

	// HistoricalTradeoffs carries Rationale, AcceptanceReasons, RejectionReasons!
	if len(imp.KnowledgeQuality.HistoricalTradeoffs) != 1 {
		t.Fatalf("expected 1 HistoricalTradeoffSummary, got %+v", imp.KnowledgeQuality.HistoricalTradeoffs)
	}
	ht := imp.KnowledgeQuality.HistoricalTradeoffs[0]
	if ht.Rationale == "" || ht.AcceptanceReasons[accSolKey] == "" || ht.RejectionReasons["Global lock wrapper around CancelOrder"] == "" {
		t.Fatalf("expected populated Rationale/AcceptanceReasons/RejectionReasons on HistoricalTradeoffs, got %+v", ht)
	}

	// SuppressedRecommendations carries AcceptanceReason!
	foundSuppressedAcc := false
	for _, sup := range imp.SuppressedRecommendations {
		if sup.Reason == "suppressed_by_accepted_decision" && sup.AcceptanceReason != "" {
			foundSuppressedAcc = true
		}
	}
	if !foundSuppressedAcc {
		t.Fatalf("expected suppressed_by_accepted_decision with non-empty AcceptanceReason, got %+v", imp.SuppressedRecommendations)
	}

	// Baseline drift count + unimplemented requirement + emitted baseline_drift/missing_requirement item!
	if imp.KnowledgeQuality.BaselineDriftCount < 1 || len(imp.KnowledgeQuality.UnimplementedBaselineRequirements) == 0 {
		t.Fatalf("expected BaselineDriftCount >= 1 and UnimplementedBaselineRequirements populated, got %+v", imp.KnowledgeQuality)
	}
	if !strings.Contains(strings.Join(imp.KnowledgeQuality.UnimplementedBaselineRequirements, "\n"), "REQ-CANCEL-LEASE") ||
		!strings.Contains(strings.Join(imp.KnowledgeQuality.UnimplementedBaselineRequirements, "\n"), "candidate_match_only") {
		t.Fatalf("expected REQ-CANCEL-LEASE [candidate_match_only] in UnimplementedBaselineRequirements, got %+v", imp.KnowledgeQuality.UnimplementedBaselineRequirements)
	}
	foundDriftItem := false
	for _, it := range imp.Items {
		if it.Category == "baseline_drift" && strings.Contains(it.Title, "REQ-CANCEL-LEASE") {
			foundDriftItem = true
		}
	}
	if !foundDriftItem {
		t.Fatalf("expected baseline_drift item for REQ-CANCEL-LEASE in Items, got %+v", imp.Items)
	}

	// CrossSessionRefs carries RootCause, FindingCategory, and secret-redacted LastFailureSummary!
	qResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionQuery,
		QueryKind:     types.QueryPriorFindingsForScope,
		WorkspacePath: ws,
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("Project(query) failed: %v", err)
	}
	_ = qResp
	csi := svc.intel.loadCrossSessionIntelligenceArtifactFree(sb, canonWS)
	var sawFindingMeta, sawTaskFail bool
	for _, ref := range csi.refs {
		if ref.Kind == "finding" && ref.RootCause == "missing lease cleanup contract" && ref.FindingCategory == string(types.CategoryReliability) {
			sawFindingMeta = true
		}
		if ref.Kind == "task" && ref.CanonicalID == "tsk_fail_1" && ref.LastFailureSummary != "" {
			if strings.Contains(ref.LastFailureSummary, "sk-proj-SecretFailSentinel1234567890") {
				t.Fatalf("LastFailureSummary leaked raw secret: %q", ref.LastFailureSummary)
			}
			if !strings.Contains(ref.LastFailureSummary, "unit failed") {
				t.Fatalf("expected command failure summary in LastFailureSummary, got %q", ref.LastFailureSummary)
			}
			sawTaskFail = true
		}
	}
	if !sawFindingMeta || !sawTaskFail {
		t.Fatalf("expected finding RootCause/FindingCategory (%v) and redacted task LastFailureSummary (%v), refs=%+v", sawFindingMeta, sawTaskFail, csi.refs)
	}
}

func TestPhase8AlignedDeveloperSummaryAcrossActions(t *testing.T) {
	t.Parallel()
	uResp := &transport.ProjectResponse{
		Action: transport.ProjectActionUnderstand,
		Understanding: &types.ProjectUnderstanding{
			PurposeSummary: "Order service",
			ConfirmedFacts: []types.UnderstandingClaim{{ID: "f1", EpistemicTier: types.EpistemicConfirmed}},
			DocumentedRequirements: []types.UnderstandingClaim{
				{ID: "d1", EpistemicTier: types.EpistemicStronglySupported},
				{ID: "d2", EpistemicTier: types.EpistemicStronglySupported},
			},
			InferredRequirements:  []types.UnderstandingClaim{{ID: "i1", EpistemicTier: types.EpistemicInferred}},
			UnverifiedAssumptions: []types.UnderstandingClaim{{ID: "u1", EpistemicTier: types.EpistemicSpeculative}},
		},
	}
	uSum := buildProjectDeveloperSummary(uResp)
	if uSum.VerifiedCount != 1 || uSum.StronglySupportedCount != 2 || uSum.InferredCount != 1 || uSum.SpeculativeCount != 1 {
		t.Fatalf("understand DeveloperSummary counts misaligned: %+v", uSum)
	}

	dResp := &transport.ProjectResponse{
		Action: transport.ProjectActionDiscover,
		Opportunities: []types.DiscoveryOpportunity{
			{ID: "o1", Title: "Confirmed defect", ActionTier: types.ActionTierMandatoryCorrection, EpistemicTier: types.EpistemicConfirmed},
			{ID: "o2", Title: "Strongly supported", ActionTier: types.ActionTierOptionalImprovement, EpistemicTier: types.EpistemicStronglySupported},
			{ID: "o3", Title: "Inferred", ActionTier: types.ActionTierOptionalImprovement, EpistemicTier: types.EpistemicInferred},
		},
		EvolutionRisks: []types.DiscoveryOpportunity{
			{ID: "r1", Title: "Speculative risk", ActionTier: types.ActionTierSpeculativeIdea, EpistemicTier: types.EpistemicSpeculative},
		},
	}
	dSum := buildProjectDeveloperSummary(dResp)
	if dSum.VerifiedCount != 1 || dSum.StronglySupportedCount != 1 || dSum.InferredCount != 1 || dSum.SpeculativeCount != 1 {
		t.Fatalf("discover DeveloperSummary counts misaligned: %+v", dSum)
	}

	iResp := &transport.ProjectResponse{
		Action: transport.ProjectActionImpact,
		Impact: &types.SystemImpactReport{
			RelatedModules:        types.ImpactDimensionDetail{Dimension: "related_modules", EpistemicTier: types.EpistemicConfirmed},
			PublicInterfaces:      types.ImpactDimensionDetail{Dimension: "public_interfaces", EpistemicTier: types.EpistemicStronglySupported},
			ExistingBehavior:      types.ImpactDimensionDetail{Dimension: "existing_behavior", EpistemicTier: types.EpistemicInferred},
			DataStructures:        types.ImpactDimensionDetail{Dimension: "data_structures", EpistemicTier: types.EpistemicConfirmed},
			Dependencies:          types.ImpactDimensionDetail{Dimension: "dependencies", EpistemicTier: types.EpistemicConfirmed},
			AffectedTests:         types.ImpactDimensionDetail{Dimension: "affected_tests", EpistemicTier: types.EpistemicStronglySupported},
			Performance:           types.ImpactDimensionDetail{Dimension: "performance", EpistemicTier: types.EpistemicInferred},
			UserExperience:        types.ImpactDimensionDetail{Dimension: "user_experience", EpistemicTier: types.EpistemicSpeculative},
			BackwardCompatibility: types.ImpactDimensionDetail{Dimension: "backward_compatibility", EpistemicTier: types.EpistemicInferred},
		},
	}
	iSum := buildProjectDeveloperSummary(iResp)
	if iSum.VerifiedCount != 3 || iSum.StronglySupportedCount != 2 || iSum.InferredCount != 3 || iSum.SpeculativeCount != 1 {
		t.Fatalf("impact DeveloperSummary counts misaligned: %+v", iSum)
	}

	rawImp, _ := json.Marshal(&transport.ProjectResponse{
		Action: transport.ProjectActionImprove,
		Improvement: &types.ImprovementReport{
			DeepModeExecuted: true,
			Items: []types.ImprovementItem{
				{ID: "im1", EpistemicTier: types.EpistemicConfirmed},
				{ID: "im2", EpistemicTier: types.EpistemicStronglySupported},
				{ID: "im3", EpistemicTier: types.EpistemicInferred},
				{ID: "im4", EpistemicTier: types.EpistemicSpeculative},
			},
			ModelDisagreements:   []types.ModelDisagreement{{ID: "d1", Stance: "CHALLENGE", Topic: "Order cancel", EvidenceRefs: []string{"pkg/orders/cancel.go:1"}}},
			PrimaryAdjudications: []types.ProposalAdjudication{{ProposalID: "im3", Disposition: "accepted", EvidenceVerified: true, Rationale: "Verified lease check"}},
		},
	})
	var parsedImp transport.ProjectResponse
	_ = json.Unmarshal(rawImp, &parsedImp)
	mSum := buildProjectDeveloperSummary(&parsedImp)
	if mSum.VerifiedCount != 1 || mSum.StronglySupportedCount != 1 || mSum.InferredCount != 1 || mSum.SpeculativeCount != 1 ||
		len(mSum.DisagreementHighlights) != 1 || len(mSum.AdjudicationHighlights) != 1 {
		t.Fatalf("improve DeveloperSummary misaligned: %+v", mSum)
	}
}

func TestPhase8LongTermMemoryBaselineDeclarationOnlyStubsRejected(t *testing.T) {
	t.Parallel()
	reqRefund := types.BaselineRequirementItem{
		ID:                 "REQ-REFUND-1",
		Title:              "Process customer refund",
		Description:        "Process refund for cancelled order",
		Class:              types.ReqExplicit,
		AcceptanceCriteria: []string{"Process refund for order"},
	}

	mustWrite := func(t *testing.T, root, rel, body string) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	// (a) Python declaration-only stubs alongside unrelated executable code -> candidate_match_only.
	t.Run("python_declaration_only_stubs_not_live", func(t *testing.T) {
		cases := []struct {
			name string
			src  string
		}{
			{
				name: "inline_pass",
				src:  "def health_check():\n    return {\"status\": \"ok\"}\n\ndef process_refund(order_id): pass\n",
			},
			{
				name: "multiline_pass",
				src:  "def health_check():\n    return {\"status\": \"ok\"}\n\ndef process_refund(order_id: str) -> None:\n    pass\n",
			},
			{
				name: "ellipsis_stub",
				src:  "def health_check():\n    return {\"status\": \"ok\"}\n\ndef process_refund(order_id):\n    ...\n",
			},
			{
				name: "raise_not_implemented",
				src:  "def health_check():\n    return {\"status\": \"ok\"}\n\ndef process_refund(order_id):\n    raise NotImplementedError(\"pending\")\n",
			},
			{
				name: "bare_return_and_return_none",
				src:  "def health_check():\n    return {\"status\": \"ok\"}\n\ndef process_refund(order_id):\n    return None\n\ndef process_refund_bare(order_id):\n    return\n",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ws := t.TempDir()
				mustWrite(t, ws, "billing/refunds.py", tc.src)
				sb, err := sandbox.New(ws, nil, nil)
				if err != nil {
					t.Fatalf("sandbox.New: %v", err)
				}
				scan := CollectBaselineCoverageScan(sb, "SPEC.md", 0)
				res := EvaluateBaselineItemCoverage(reqRefund, scan)
				if res.Outcome != BaselineCoverageCandidateMatchOnly {
					t.Fatalf("F-001 [%s]: Python stub MUST return candidate_match_only (not implemented_in_live_code), got %q (%+v)", tc.name, res.Outcome, res)
				}
			})
		}
	})

	// (b) Go standalone interface/type declaration + stub bodies alongside unrelated executable code -> candidate_match_only.
	t.Run("go_interface_and_stub_bodies_not_live", func(t *testing.T) {
		ws := t.TempDir()
		mustWrite(t, ws, "go.mod", "module example.com/refunds\n\ngo 1.24\n")
		mustWrite(t, ws, "pkg/billing/refund.go", strings.Join([]string{
			"package billing",
			"",
			"import \"errors\"",
			"",
			"type RefundProcessor interface {",
			"\tProcessRefund(orderID string) error",
			"}",
			"",
			"func ProcessRefundTodo(orderID string) error {",
			"\treturn errors.New(\"todo: implement refund\")",
			"}",
			"",
			"func ProcessRefundPanic(orderID string) error {",
			"\tpanic(\"not implemented\")",
			"}",
			"",
			"func ProcessRefundNil(orderID string) error {",
			"\treturn nil",
			"}",
			"",
			"func HealthCheck() string {",
			"\treturn \"ok\"",
			"}",
		}, "\n")+"\n")
		sb, err := sandbox.New(ws, nil, nil)
		if err != nil {
			t.Fatalf("sandbox.New: %v", err)
		}
		scan := CollectBaselineCoverageScan(sb, "SPEC.md", 0)
		res := EvaluateBaselineItemCoverage(reqRefund, scan)
		if res.Outcome != BaselineCoverageCandidateMatchOnly {
			t.Fatalf("F-001 Go interface/stub MUST return candidate_match_only (not implemented_in_live_code), got %q (%+v)", res.Outcome, res)
		}
	})

	// (c) Genuine positive executable implementations (Go & Python) -> implemented_in_live_code.
	t.Run("genuine_go_implementation_passes", func(t *testing.T) {
		ws := t.TempDir()
		mustWrite(t, ws, "go.mod", "module example.com/refunds\n\ngo 1.24\n")
		mustWrite(t, ws, "pkg/billing/refund.go", strings.Join([]string{
			"package billing",
			"",
			"import \"errors\"",
			"",
			"type Ledger interface { CreditRefund(orderID string) error }",
			"",
			"func ProcessRefund(orderID string, ledger Ledger) error {",
			"\tif orderID == \"\" || ledger == nil {",
			"\t\treturn errors.New(\"invalid refund request\")",
			"\t}",
			"\treturn ledger.CreditRefund(orderID)",
			"}",
		}, "\n")+"\n")
		sb, err := sandbox.New(ws, nil, nil)
		if err != nil {
			t.Fatalf("sandbox.New: %v", err)
		}
		scan := CollectBaselineCoverageScan(sb, "SPEC.md", 0)
		res := EvaluateBaselineItemCoverage(reqRefund, scan)
		if res.Outcome != BaselineCoverageImplemented {
			t.Fatalf("genuine Go executable implementation MUST return implemented_in_live_code, got %q (%+v)", res.Outcome, res)
		}
	})

	t.Run("genuine_python_implementation_passes", func(t *testing.T) {
		ws := t.TempDir()
		mustWrite(t, ws, "billing/refunds.py", strings.Join([]string{
			"def process_refund(order_id, ledger):",
			"    if not order_id:",
			"        raise ValueError(\"missing order\")",
			"    return ledger.credit_refund(order_id)",
		}, "\n")+"\n")
		sb, err := sandbox.New(ws, nil, nil)
		if err != nil {
			t.Fatalf("sandbox.New: %v", err)
		}
		scan := CollectBaselineCoverageScan(sb, "SPEC.md", 0)
		res := EvaluateBaselineItemCoverage(reqRefund, scan)
		if res.Outcome != BaselineCoverageImplemented {
			t.Fatalf("genuine Python executable implementation MUST return implemented_in_live_code, got %q (%+v)", res.Outcome, res)
		}
	})

	// (d) TypeScript ambient declarations, type aliases, interfaces, abstract methods, and signature-only
	// overloads beside unrelated executable code -> candidate_match_only (NOT implemented_in_live_code).
	t.Run("typescript_ambient_and_signature_only_declarations_not_live", func(t *testing.T) {
		ws := t.TempDir()
		mustWrite(t, ws, "src/billing/refunds.ts", strings.Join([]string{
			"export declare function processRefund(orderId: string): Promise<void>;",
			"export declare const refundClient: { processRefund(orderId: string): Promise<void> };",
			"export declare let refundLedger: { creditRefund(orderId: string): void };",
			"export declare var refundGlobal: string;",
			"export declare class AmbientRefundService {",
			"  processRefund(orderId: string): Promise<void>;",
			"}",
			"export declare abstract class AmbientAbstractRefund {",
			"  abstract processRefund(orderId: string): Promise<void>;",
			"}",
			"export declare namespace BillingRefunds {",
			"  export function processRefund(orderId: string): Promise<void>;",
			"}",
			"export declare module \"billing-refunds\" {",
			"  export function processRefund(orderId: string): Promise<void>;",
			"}",
			"export declare enum RefundState {",
			"  Pending = \"PENDING\",",
			"}",
			"export type RefundReceipt = { orderId: string; status: string };",
			"export interface RefundProcessor {",
			"  processRefund(orderId: string): Promise<RefundReceipt>;",
			"}",
			"export abstract class BaseRefundProcessor {",
			"  abstract processRefund(orderId: string): Promise<RefundReceipt>;",
			"}",
			"export function processRefundOverload(orderId: string): Promise<RefundReceipt>;",
			"",
			"export function healthCheck(): { status: string } {",
			"  return { status: \"ok\" };",
			"}",
		}, "\n")+"\n")
		sb, err := sandbox.New(ws, nil, nil)
		if err != nil {
			t.Fatalf("sandbox.New: %v", err)
		}
		scan := CollectBaselineCoverageScan(sb, "SPEC.md", 0)
		res := EvaluateBaselineItemCoverage(reqRefund, scan)
		if res.Outcome != BaselineCoverageCandidateMatchOnly {
			t.Fatalf("F-001 TypeScript ambient/signature-only declarations MUST return candidate_match_only (not implemented_in_live_code), got %q (%+v)", res.Outcome, res)
		}
	})

	// (d2) TypeScript mixed-member single-line class with an abstract signature sharing a line
	// with an unrelated executable member -> candidate_match_only (NOT implemented_in_live_code).
	t.Run("typescript_mixed_single_line_class_abstract_signature_not_live", func(t *testing.T) {
		ws := t.TempDir()
		mustWrite(t, ws, "src/billing/mixed_refund.ts",
			"export abstract class MixedRefundProcessor { abstract processRefund(orderId: string): Promise<void>; healthCheck(): string { return \"ok\"; } }\n",
		)
		sb, err := sandbox.New(ws, nil, nil)
		if err != nil {
			t.Fatalf("sandbox.New: %v", err)
		}
		scan := CollectBaselineCoverageScan(sb, "SPEC.md", 0)
		res := EvaluateBaselineItemCoverage(reqRefund, scan)
		if res.Outcome != BaselineCoverageCandidateMatchOnly {
			t.Fatalf("F-001 TypeScript mixed single-line abstract signature MUST return candidate_match_only, got %q (%+v)", res.Outcome, res)
		}
	})

	// (e) Genuine positive TypeScript executable function implementation -> implemented_in_live_code.
	t.Run("genuine_typescript_implementation_passes", func(t *testing.T) {
		ws := t.TempDir()
		mustWrite(t, ws, "src/billing/refunds.ts", strings.Join([]string{
			"export type RefundReceipt = { orderId: string; status: string };",
			"",
			"export async function processRefund(orderId: string, ledger: { creditRefund(id: string): Promise<RefundReceipt> }): Promise<RefundReceipt> {",
			"  if (!orderId) {",
			"    throw new Error(\"missing order id\");",
			"  }",
			"  return await ledger.creditRefund(orderId);",
			"}",
		}, "\n")+"\n")
		sb, err := sandbox.New(ws, nil, nil)
		if err != nil {
			t.Fatalf("sandbox.New: %v", err)
		}
		scan := CollectBaselineCoverageScan(sb, "SPEC.md", 0)
		res := EvaluateBaselineItemCoverage(reqRefund, scan)
		if res.Outcome != BaselineCoverageImplemented {
			t.Fatalf("genuine TypeScript executable implementation MUST return implemented_in_live_code, got %q (%+v)", res.Outcome, res)
		}
	})
}

func TestPhase8LongTermMemoryUnderstandingSummaryNoStaticDoubleCount(t *testing.T) {
	// 1. Unit check: when every surviving inference is static, ModelInferredCount MUST be 0
	// and ModelReasoningSummary totals MUST match EngineeringSummary totals exactly.
	staticOnlyU := types.ProjectUnderstanding{
		PurposeSummary: "Order management service",
		ConfirmedFacts: []types.UnderstandingClaim{
			{ID: "f1", EpistemicTier: types.EpistemicConfirmed, SourceKind: "ast_code"},
			{ID: "f2", EpistemicTier: types.EpistemicConfirmed, SourceKind: "manifest"},
		},
		DocumentedRequirements: []types.UnderstandingClaim{
			{ID: "d1", EpistemicTier: types.EpistemicStronglySupported, SourceKind: "documentation"},
		},
		InferredRequirements: []types.UnderstandingClaim{
			{ID: "i1", EpistemicTier: types.EpistemicInferred, SourceKind: "heuristic"},
			{ID: "i2", EpistemicTier: types.EpistemicInferred, SourceKind: "documentation"},
		},
		UnverifiedAssumptions: []types.UnderstandingClaim{
			{ID: "a1", EpistemicTier: types.EpistemicSpeculative, SourceKind: "heuristic"},
		},
		KnownGaps: []types.UnderstandingClaim{
			{ID: "g1", EpistemicTier: types.EpistemicInferred, SourceKind: "heuristic"},
		},
	}

	req := transport.ProjectRequest{Action: transport.ProjectActionUnderstand, ReasoningDepth: types.WorkflowDepthStandard}
	analyses := []types.ModelIndependentAnalysis{{ModelAlias: "gpt-peer", ModelFamily: "openai", AddedItemCount: 0}}
	mrSum := buildUnderstandingSummary("anthropic", req, "nov_static_only", staticOnlyU, analyses, false)
	engSum := buildProjectDeveloperSummary(&transport.ProjectResponse{
		Action:         transport.ProjectActionUnderstand,
		Understanding:  &staticOnlyU,
		ModelReasoning: mrSum,
	})
	applyUnderstandingTallyToDeveloperSummary(engSum, tallyUnderstandingClaims(staticOnlyU))

	if mrSum.ModelInferredCount != 0 {
		t.Fatalf("F-004 violation: expected ModelInferredCount == 0 when all inferences are static, got %d (%+v)", mrSum.ModelInferredCount, mrSum)
	}
	if mrSum.StaticConfirmedCount != 2 || mrSum.StaticFactCount != 3 || mrSum.StaticInferredCount != 4 {
		t.Fatalf("unexpected static counts: confirmed=%d facts=%d inferred=%d", mrSum.StaticConfirmedCount, mrSum.StaticFactCount, mrSum.StaticInferredCount)
	}
	mrTotal := mrSum.StaticFactCount + mrSum.StaticInferredCount + mrSum.ModelInferredCount
	engTotal := engSum.VerifiedCount + engSum.StronglySupportedCount + engSum.InferredCount + engSum.SpeculativeCount
	if mrTotal != engTotal || mrTotal != 7 {
		t.Fatalf("F-004 summary mismatch: ModelReasoning total=%d vs EngineeringSummary total=%d (mr=%+v eng=%+v)", mrTotal, engTotal, mrSum, engSum)
	}

	// 2. When genuine model-sourced claims exist (SourceKind="model" from MergeModelUnderstanding),
	// ModelInferredCount counts ONLY those model claims and totals still match.
	mixedU := types.CloneProjectUnderstanding(staticOnlyU)
	mixedU.InferredRequirements = append(mixedU.InferredRequirements, types.UnderstandingClaim{
		ID:            "m1",
		EpistemicTier: types.EpistemicInferred,
		SourceKind:    "model",
	})
	mrMixed := buildUnderstandingSummary("anthropic", req, "nov_mixed", mixedU, analyses, false)
	engMixed := buildProjectDeveloperSummary(&transport.ProjectResponse{
		Action:         transport.ProjectActionUnderstand,
		Understanding:  &mixedU,
		ModelReasoning: mrMixed,
	})
	if mrMixed.ModelInferredCount != 1 || mrMixed.StaticFactCount != 3 || mrMixed.StaticInferredCount != 4 {
		t.Fatalf("mixed understanding counts wrong: %+v", mrMixed)
	}
	if mrMixed.StaticFactCount+mrMixed.StaticInferredCount+mrMixed.ModelInferredCount !=
		engMixed.VerifiedCount+engMixed.StronglySupportedCount+engMixed.InferredCount+engMixed.SpeculativeCount {
		t.Fatalf("mixed summary totals mismatch: mr=%+v eng=%+v", mrMixed, engMixed)
	}

	// 3. End-to-end ProjectWithHost(understand, UseModel=true) where model returns 0 added claims.
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/f004\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "README.md"), []byte("# Service\n\nProvides order cancellation workflow.\n"), 0o600); err != nil {
		t.Fatalf("write README.md: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"finish_reason": "stop",
				"message": map[string]any{
					"role":    "assistant",
					"content": `{"purpose_summary":"Static-verified service summary","inferred_requirements":[],"unverified_assumptions":[],"known_gaps":[]}`,
				},
			}},
			"usage": map[string]any{"prompt_tokens": 50, "completion_tokens": 20, "total_tokens": 70},
		})
	}))
	defer srv.Close()

	svc, _, _ := buildPhase8MockDeepService(t, srv.URL, true, false)
	resp, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionUnderstand,
		WorkspacePath: ws,
		UseModel:      true,
		MaxModelCalls: 1,
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("ProjectWithHost(understand) failed: %v", err)
	}
	if resp.ModelReasoning == nil || resp.DeveloperSummary == nil {
		t.Fatalf("expected ModelReasoning and DeveloperSummary, got mr=%+v ds=%+v", resp.ModelReasoning, resp.DeveloperSummary)
	}
	if resp.ModelReasoning.ModelInferredCount != 0 {
		t.Fatalf("F-004 e2e: expected ModelInferredCount == 0 when model added 0 claims, got %d (%+v)", resp.ModelReasoning.ModelInferredCount, resp.ModelReasoning)
	}
	e2eMRTotal := resp.ModelReasoning.StaticFactCount + resp.ModelReasoning.StaticInferredCount + resp.ModelReasoning.ModelInferredCount
	e2eDSTotal := resp.DeveloperSummary.VerifiedCount + resp.DeveloperSummary.StronglySupportedCount + resp.DeveloperSummary.InferredCount + resp.DeveloperSummary.SpeculativeCount
	if e2eMRTotal != e2eDSTotal {
		t.Fatalf("F-004 e2e totals diverged: ModelReasoning=%d vs DeveloperSummary=%d (mr=%+v ds=%+v)", e2eMRTotal, e2eDSTotal, resp.ModelReasoning, resp.DeveloperSummary)
	}
}
