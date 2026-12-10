package intel

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

func setupPhase9IntelWorkspace(t *testing.T) (*sandbox.Sandbox, *types.ProjectKnowledgeGraph) {
	t.Helper()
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

	mustWrite("go.mod", "module example.com/phase9intel\n\ngo 1.24\n")
	mustWrite("README.md", "# Phase 9 Intel Demo\n\n- Support idempotent invoice settlement with audit ledger verification.\n")
	mustWrite("pkg/reporting/export.go", strings.Join([]string{
		"package reporting",
		"",
		"import \"net/http\"",
		"",
		"type ExportRequest struct {",
		"\tFormat string",
		"\tLimit  int",
		"}",
		"",
		"func RegisterExportRoutes(mux *http.ServeMux) {",
		"\tmux.HandleFunc(\"/v1/orders/export\", HandleExportOrdersCSV)",
		"}",
		"",
		"func HandleExportOrdersCSV(w http.ResponseWriter, r *http.Request) {",
		"\t_, _ = w.Write([]byte(\"id,total\\n\"))",
		"}",
		"",
		"func ExportOrdersCSV(req ExportRequest) ([]byte, error) {",
		"\treturn []byte(\"id,total\\n\"), nil",
		"}",
	}, "\n")+"\n")
	mustWrite("pkg/orders/orders.go", strings.Join([]string{
		"package orders",
		"",
		"type Order struct {",
		"\tID     string",
		"\tAmount int",
		"}",
		"",
		"type LineItem struct {",
		"\tSKU   string",
		"\tPrice int",
		"}",
		"",
		"func CreateOrder(o Order) Order { return o }",
		"func CancelOrder(id string) error { return nil }",
		"func SummarizeOrder(o Order) int { return o.Amount }",
	}, "\n")+"\n")

	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "phase9intelws",
		WorkspacePath: ws,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}
	return sb, g
}

func assertOpportunityHasTenDimensions(t *testing.T, opp types.DiscoveryOpportunity) {
	t.Helper()
	if opp.UserValue < 1 || opp.UserValue > 5 {
		t.Errorf("%s: UserValue out of range [1,5]: %d", opp.ID, opp.UserValue)
	}
	if opp.FunctionalImpact < 1 || opp.FunctionalImpact > 5 {
		t.Errorf("%s: FunctionalImpact out of range [1,5]: %d", opp.ID, opp.FunctionalImpact)
	}
	switch opp.ExistingCapabilityOverlap {
	case "none", "partial", "duplicate":
	default:
		t.Errorf("%s: invalid ExistingCapabilityOverlap %q", opp.ID, opp.ExistingCapabilityOverlap)
	}
	if opp.ImplementationCost < 1 || opp.ImplementationCost > 5 {
		t.Errorf("%s: ImplementationCost out of range [1,5]: %d", opp.ID, opp.ImplementationCost)
	}
	if opp.MaintenanceCost < 1 || opp.MaintenanceCost > 5 {
		t.Errorf("%s: MaintenanceCost out of range [1,5]: %d", opp.ID, opp.MaintenanceCost)
	}
	if opp.TechnicalRisk < 1 || opp.TechnicalRisk > 5 {
		t.Errorf("%s: TechnicalRisk out of range [1,5]: %d", opp.ID, opp.TechnicalRisk)
	}
	if opp.DependencyImpact < 1 || opp.DependencyImpact > 5 {
		t.Errorf("%s: DependencyImpact out of range [1,5]: %d", opp.ID, opp.DependencyImpact)
	}
	if opp.Confidence < 0 || opp.Confidence > 1 {
		t.Errorf("%s: Confidence out of range [0,1]: %v", opp.ID, opp.Confidence)
	}
	switch opp.TimingUrgency {
	case "now", "next_milestone", "defer_until_needed":
	default:
		t.Errorf("%s: invalid TimingUrgency %q", opp.ID, opp.TimingUrgency)
	}
	if strings.TrimSpace(opp.UrgencyRationale) == "" {
		t.Errorf("%s: empty UrgencyRationale", opp.ID)
	}
	if strings.TrimSpace(opp.VerificationMethod) == "" {
		t.Errorf("%s: empty VerificationMethod", opp.ID)
	}
	if opp.Disposition != "recommended" && opp.Disposition != "deferred" && opp.Disposition != "rejected" {
		t.Errorf("%s: invalid Disposition %q", opp.ID, opp.Disposition)
	}
	if strings.TrimSpace(opp.DispositionReason) == "" {
		t.Errorf("%s: empty DispositionReason", opp.ID)
	}
}

func assertImprovementItemHasTenDimensions(t *testing.T, it types.ImprovementItem) {
	t.Helper()
	if it.UserValue < 1 || it.UserValue > 5 {
		t.Errorf("%s: UserValue out of range [1,5]: %d", it.ID, it.UserValue)
	}
	if it.FunctionalImpact < 1 || it.FunctionalImpact > 5 {
		t.Errorf("%s: FunctionalImpact out of range [1,5]: %d", it.ID, it.FunctionalImpact)
	}
	switch it.ExistingCapabilityOverlap {
	case "none", "partial", "duplicate":
	default:
		t.Errorf("%s: invalid ExistingCapabilityOverlap %q", it.ID, it.ExistingCapabilityOverlap)
	}
	if it.ImplementationCost < 1 || it.ImplementationCost > 5 {
		t.Errorf("%s: ImplementationCost out of range [1,5]: %d", it.ID, it.ImplementationCost)
	}
	if it.MaintenanceCost < 1 || it.MaintenanceCost > 5 {
		t.Errorf("%s: MaintenanceCost out of range [1,5]: %d", it.ID, it.MaintenanceCost)
	}
	if it.TechnicalRisk < 1 || it.TechnicalRisk > 5 {
		t.Errorf("%s: TechnicalRisk out of range [1,5]: %d", it.ID, it.TechnicalRisk)
	}
	if it.DependencyImpact < 1 || it.DependencyImpact > 5 {
		t.Errorf("%s: DependencyImpact out of range [1,5]: %d", it.ID, it.DependencyImpact)
	}
	if it.Confidence < 0 || it.Confidence > 1 {
		t.Errorf("%s: Confidence out of range [0,1]: %v", it.ID, it.Confidence)
	}
	switch it.TimingUrgency {
	case "now", "next_milestone", "defer_until_needed":
	default:
		t.Errorf("%s: invalid TimingUrgency %q", it.ID, it.TimingUrgency)
	}
	if strings.TrimSpace(it.UrgencyRationale) == "" {
		t.Errorf("%s: empty UrgencyRationale", it.ID)
	}
	if strings.TrimSpace(it.VerificationMethod) == "" {
		t.Errorf("%s: empty VerificationMethod", it.ID)
	}
	if it.Disposition != "recommended" && it.Disposition != "deferred" && it.Disposition != "rejected" {
		t.Errorf("%s: invalid Disposition %q", it.ID, it.Disposition)
	}
	if strings.TrimSpace(it.DispositionReason) == "" {
		t.Errorf("%s: empty DispositionReason", it.ID)
	}
}

func TestPhase9OpportunityTenDimensionsAndJudgmentFlags(t *testing.T) {
	_, g := setupPhase9IntelWorkspace(t)

	t.Run("duplicate_capability_detected_via_kg_cross_check", func(t *testing.T) {
		cand := types.DiscoveryOpportunity{
			ID:                  "cand:dup_export",
			Title:               "Add /v1/orders/export endpoint with ExportOrdersCSV handler",
			Perspective:         types.PerspectiveProductOpportunities,
			Bucket:              types.BucketProductOpportunity,
			EpistemicTier:       types.EpistemicInferred,
			WhatIsMissing:       "Orders package lacks an ExportOrdersCSV HTTP handler for /v1/orders/export.",
			WhyItMatters:        "Operators want CSV exports of orders via /v1/orders/export.",
			Problem:             "No CSV export route inside pkg/orders/orders.go.",
			ImpactScope:         "Module: pkg/orders | Workflow: order reporting export.",
			WhyWorthHandling:    "Allows CSV export directly from the orders module.",
			EvidenceRefs:        []string{"pkg/orders/orders.go:1"},
			RecommendedSolution: "Implement ExportOrdersCSV and expose /v1/orders/export in pkg/orders.",
			VerificationMethod:  "Run HTTP handler tests for /v1/orders/export.",
			UserValue:           4,
			FunctionalImpact:    4,
			ImplementationCost:  3,
			TechnicalRisk:       2,
			Confidence:          0.75,
		}
		got, filt := EvaluateOpportunityJudgment(g, cand)
		assertOpportunityHasTenDimensions(t, got)
		if got.ExistingCapabilityOverlap != "duplicate" {
			t.Fatalf("expected ExistingCapabilityOverlap=duplicate, got %q (refs=%v)", got.ExistingCapabilityOverlap, got.OverlappingCapabilityRefs)
		}
		if len(got.OverlappingCapabilityRefs) == 0 || !strings.Contains(strings.Join(got.OverlappingCapabilityRefs, ","), "pkg/reporting/export.go") {
			t.Fatalf("expected OverlappingCapabilityRefs to cite pkg/reporting/export.go, got %v", got.OverlappingCapabilityRefs)
		}
		if !slices.Contains(got.JudgmentFlags, "duplicate_capability") {
			t.Fatalf("expected duplicate_capability flag, got %v", got.JudgmentFlags)
		}
		if !slices.Contains(got.JudgmentFlags, "simpler_alternative_preferred") {
			t.Fatalf("expected simpler_alternative_preferred flag, got %v", got.JudgmentFlags)
		}
		if got.Disposition != "rejected" {
			t.Fatalf("expected Disposition=rejected for duplicate capability, got %q", got.Disposition)
		}
		if !strings.Contains(got.SimplerAlternative, "pkg/reporting/export.go") {
			t.Fatalf("expected concrete SimplerAlternative pointing to existing capability, got %q", got.SimplerAlternative)
		}
		if filt == nil || filt.Disposition != "rejected" || !slices.Contains(filt.ReasonCodes, "duplicate_capability") {
			t.Fatalf("expected FilteredOpportunityDecision recording duplicate rejection, got %+v", filt)
		}
	})

	t.Run("unnecessary_feature_expansion", func(t *testing.T) {
		cand := types.DiscoveryOpportunity{
			ID:                  "cand:unnecessary_expansion",
			Title:               "Build speculative multi-tenant GraphQL theme studio",
			Perspective:         types.PerspectiveProductOpportunities,
			Bucket:              types.BucketProductOpportunity,
			EpistemicTier:       types.EpistemicSpeculative,
			WhatIsMissing:       "No visual theme customization studio exists for internal CLI output.",
			WhyItMatters:        "Some users might enjoy custom theme palettes.",
			EvidenceRefs:        []string{"pkg/orders/orders.go:1"},
			RecommendedSolution: "Introduce a full plugin runtime and GraphQL theme customization service.",
			VerificationMethod:  "Verify theme studio endpoints with integration tests.",
			UserValue:           2,
			FunctionalImpact:    2,
			ImplementationCost:  4,
			MaintenanceCost:     4,
			TechnicalRisk:       3,
			DependencyImpact:    4,
			Confidence:          0.35,
		}
		got, filt := EvaluateOpportunityJudgment(g, cand)
		assertOpportunityHasTenDimensions(t, got)
		if !slices.Contains(got.JudgmentFlags, "unnecessary_feature_expansion") {
			t.Fatalf("expected unnecessary_feature_expansion flag, got %v", got.JudgmentFlags)
		}
		if !slices.Contains(got.JudgmentFlags, "insufficient_product_justification") {
			t.Fatalf("expected insufficient_product_justification flag, got %v", got.JudgmentFlags)
		}
		if got.Disposition != "rejected" {
			t.Fatalf("expected Disposition=rejected, got %q", got.Disposition)
		}
		if filt == nil || filt.ID != cand.ID || filt.Disposition != "rejected" {
			t.Fatalf("expected FilteredOpportunityDecision for rejected expansion, got %+v", filt)
		}
	})

	t.Run("overengineering_with_simpler_alternative", func(t *testing.T) {
		cand := types.DiscoveryOpportunity{
			ID:                  "cand:overengineered",
			Title:               "Replace simple order summary with distributed event mesh",
			Perspective:         types.PerspectiveArchitecture,
			Bucket:              types.BucketValuableImprovement,
			EpistemicTier:       types.EpistemicInferred,
			WhatIsMissing:       "SummarizeOrder computes totals synchronously in memory.",
			WhyItMatters:        "Future scale could someday benefit from event streaming.",
			EvidenceRefs:        []string{"pkg/orders/orders.go:14"},
			RecommendedSolution: "Introduce Kafka brokers, saga coordinators, and CQRS projections for order totals.",
			VerificationMethod:  "Run end-to-end distributed event replay tests.",
			UserValue:           2,
			FunctionalImpact:    2,
			ImplementationCost:  5,
			MaintenanceCost:     5,
			TechnicalRisk:       4,
			DependencyImpact:    4,
			Confidence:          0.60,
		}
		got, filt := EvaluateOpportunityJudgment(g, cand)
		assertOpportunityHasTenDimensions(t, got)
		if !slices.Contains(got.JudgmentFlags, "overengineering") {
			t.Fatalf("expected overengineering flag, got %v", got.JudgmentFlags)
		}
		if !slices.Contains(got.JudgmentFlags, "simpler_alternative_preferred") {
			t.Fatalf("expected simpler_alternative_preferred flag, got %v", got.JudgmentFlags)
		}
		if strings.TrimSpace(got.SimplerAlternative) == "" {
			t.Fatalf("expected non-empty concrete SimplerAlternative for overengineered proposal")
		}
		if got.Disposition != "rejected" && got.Disposition != "deferred" {
			t.Fatalf("expected rejected/deferred disposition, got %q", got.Disposition)
		}
		if filt == nil || !slices.Contains(filt.ReasonCodes, "overengineering") {
			t.Fatalf("expected FilteredOpportunityDecision with overengineering code, got %+v", filt)
		}
	})

	t.Run("insufficient_product_justification", func(t *testing.T) {
		cand := types.DiscoveryOpportunity{
			ID:                  "cand:weak_product",
			Title:               "Add decorative ASCII badge to order receipt",
			Perspective:         types.PerspectiveProductOpportunities,
			Bucket:              types.BucketProductOpportunity,
			EpistemicTier:       types.EpistemicInferred,
			WhatIsMissing:       "Order receipt text has no decorative ASCII badge.",
			WhyItMatters:        "Could look slightly nicer in terminal logs.",
			EvidenceRefs:        []string{"pkg/orders/orders.go:3"},
			RecommendedSolution: "Render an ASCII art header in SummarizeOrder.",
			VerificationMethod:  "Check receipt string output in unit tests.",
			UserValue:           2,
			FunctionalImpact:    2,
			ImplementationCost:  1,
			MaintenanceCost:     1,
			TechnicalRisk:       1,
			Confidence:          0.70,
		}
		got, filt := EvaluateOpportunityJudgment(g, cand)
		assertOpportunityHasTenDimensions(t, got)
		if !slices.Contains(got.JudgmentFlags, "insufficient_product_justification") {
			t.Fatalf("expected insufficient_product_justification flag, got %v", got.JudgmentFlags)
		}
		if got.Disposition != "rejected" {
			t.Fatalf("expected Disposition=rejected, got %q", got.Disposition)
		}
		if filt == nil || filt.Disposition != "rejected" {
			t.Fatalf("expected FilteredOpportunityDecision, got %+v", filt)
		}
	})

	t.Run("should_defer_with_rationale", func(t *testing.T) {
		cand := types.DiscoveryOpportunity{
			ID:                  "cand:defer_perf",
			Title:               "Pre-optimize batch allocation pool in pkg/orders",
			Perspective:         types.PerspectivePerformance,
			Bucket:              types.BucketValuableImprovement,
			EpistemicTier:       types.EpistemicInferred,
			WhatIsMissing:       "CreateOrder allocates structs on heap instead of sync.Pool.",
			WhyItMatters:        "High-throughput bursts may see minor GC overhead later.",
			EvidenceRefs:        []string{"pkg/orders/orders.go:12"},
			RecommendedSolution: "Introduce sync.Pool object pooling once profiling proves GC bottleneck.",
			VerificationMethod:  "Run `go test -bench=. -benchmem ./pkg/orders`.",
			UserValue:           3,
			FunctionalImpact:    3,
			ImplementationCost:  2,
			MaintenanceCost:     2,
			TechnicalRisk:       2,
			Confidence:          0.70,
			TimingUrgency:       "defer_until_needed",
		}
		got, filt := EvaluateOpportunityJudgment(g, cand)
		assertOpportunityHasTenDimensions(t, got)
		if !slices.Contains(got.JudgmentFlags, "should_defer") {
			t.Fatalf("expected should_defer flag, got %v", got.JudgmentFlags)
		}
		if got.Disposition != "deferred" {
			t.Fatalf("expected Disposition=deferred, got %q", got.Disposition)
		}
		if strings.TrimSpace(got.UrgencyRationale) == "" || strings.TrimSpace(got.DispositionReason) == "" {
			t.Fatalf("expected non-empty UrgencyRationale and DispositionReason")
		}
		if filt == nil || filt.Disposition != "deferred" || !slices.Contains(filt.ReasonCodes, "should_defer") {
			t.Fatalf("expected FilteredOpportunityDecision with deferred disposition, got %+v", filt)
		}
	})

	t.Run("genuine_mandatory_correction_recommended", func(t *testing.T) {
		cand := types.DiscoveryOpportunity{
			ID:                  "cand:real_fix",
			Title:               "Validate negative order amount in CreateOrder",
			Perspective:         types.PerspectiveReliability,
			Bucket:              types.BucketMandatoryCorrection,
			EpistemicTier:       types.EpistemicStronglySupported,
			WhatIsMissing:       "CreateOrder accepts negative amounts without validation.",
			WhyItMatters:        "Negative order amounts corrupt invoice settlement totals.",
			EvidenceRefs:        []string{"pkg/orders/orders.go:12"},
			RecommendedSolution: "Return an explicit validation error when Order.Amount <= 0.",
			VerificationMethod:  "Add unit tests in pkg/orders verifying negative amounts are rejected.",
			UserValue:           5,
			FunctionalImpact:    5,
			ImplementationCost:  1,
			MaintenanceCost:     1,
			TechnicalRisk:       1,
			DependencyImpact:    1,
			Confidence:          0.95,
		}
		got, filt := EvaluateOpportunityJudgment(g, cand)
		assertOpportunityHasTenDimensions(t, got)
		if got.Disposition != "recommended" {
			t.Fatalf("expected genuine mandatory fix to stay recommended, got %q (flags=%v reason=%q)", got.Disposition, got.JudgmentFlags, got.DispositionReason)
		}
		if filt != nil {
			t.Fatalf("expected nil FilteredOpportunityDecision for recommended fix, got %+v", filt)
		}
	})
}

func TestPhase9DiscoveryAndImproveFilteredLedgerEmptyFocusAndSuggestedTasks(t *testing.T) {
	sb, g := setupPhase9IntelWorkspace(t)

	// 1. Full discovery populates 10 dimensions and records deferred/filtered decisions on Summary.
	discRes, err := RunDiscovery(sb, g, DiscoverOptions{
		IncludeEvolutionRisks: true,
		MaxOpportunities:      25,
	})
	if err != nil {
		t.Fatalf("RunDiscovery: %v", err)
	}
	if len(discRes.Opportunities) == 0 {
		t.Fatalf("expected non-empty static discovery opportunities")
	}
	for _, opp := range discRes.Opportunities {
		assertOpportunityHasTenDimensions(t, opp)
	}
	for _, risk := range discRes.EvolutionRisks {
		assertOpportunityHasTenDimensions(t, risk)
	}
	if discRes.Summary == nil {
		t.Fatalf("expected non-nil DiscoveryRankingSummary")
	}

	// MergeModelDiscovery must record rejected duplicate/overengineered candidates in Summary.FilteredOpportunities
	// without silently dropping them and without polluting active Opportunities.
	rawModelJSON := `{"opportunities":[{
		"id":"model:dup_export",
		"title":"Add /v1/orders/export endpoint with ExportOrdersCSV handler",
		"perspective":"product_opportunities",
		"recommendation_bucket":"product_opportunity",
		"epistemic_tier":"INFERRED",
		"what_is_missing":"Orders package lacks an ExportOrdersCSV route.",
		"why_it_matters":"Operators want CSV export via /v1/orders/export.",
		"affected_workflow":"Order CSV export reporting workflow.",
		"consequence_if_unresolved":"Operators would lack a CSV export endpoint in pkg/orders.",
		"expected_benefit":"Enables CSV order export directly from orders module.",
		"estimated_cost":"Low-Medium (1 day to add handler and tests).",
		"alternatives":["Reuse reporting export handler from pkg/reporting/export.go","Expose dedicated /v1/orders/export handler in pkg/orders"],
		"potential_side_effects":["Duplicates existing CSV export logic across packages"],
		"evidence_refs":["pkg/orders/orders.go:1"],
		"recommended_solution":"Add ExportOrdersCSV handler in pkg/orders.",
		"verification_method":"Run HTTP handler tests for /v1/orders/export.",
		"user_value":4,
		"functional_impact":4,
		"engineering_impact":4,
		"implementation_cost":3,
		"technical_risk":2,
		"confidence":0.80
	}]}`
	merged, merr := MergeModelDiscovery(discRes, rawModelJSON, sb, g, DiscoverOptions{
		IncludeEvolutionRisks: true,
		MaxOpportunities:      25,
	})
	if merr != nil {
		t.Fatalf("MergeModelDiscovery: %v", merr)
	}
	for _, active := range merged.Opportunities {
		if active.ID == "model:dup_export" {
			t.Fatalf("expected duplicate model opportunity %s to be filtered out of active Opportunities", active.ID)
		}
	}
	foundDupFiltered := false
	if merged.Summary != nil {
		for _, fd := range merged.Summary.FilteredOpportunities {
			if fd.ID == "model:dup_export" && fd.Disposition == "rejected" && slices.Contains(fd.ReasonCodes, "duplicate_capability") {
				foundDupFiltered = true
				break
			}
		}
	}
	if !foundDupFiltered {
		t.Fatalf("expected model:dup_export recorded in Summary.FilteredOpportunities as rejected duplicate_capability, got %+v", merged.Summary)
	}

	// 2. RunImprovementScan populates 10 dimensions, carries FilteredOpportunities, and NEVER emits
	// BucketProductOpportunity or BucketSpeculativeIdea into SuggestedTasks!
	rep, err := RunImprovementScan(sb, g, ImproveOptions{MaxItems: 50})
	if err != nil {
		t.Fatalf("RunImprovementScan: %v", err)
	}
	if len(rep.Items) == 0 {
		t.Fatalf("expected non-empty ImprovementReport.Items")
	}
	sawProductOppInItems := false
	for _, it := range rep.Items {
		assertImprovementItemHasTenDimensions(t, it)
		if it.Bucket == types.BucketProductOpportunity {
			sawProductOppInItems = true
		}
	}
	if !sawProductOppInItems {
		t.Fatalf("expected at least one BucketProductOpportunity in ImprovementReport.Items (from pkg/orders rich internal domain), got %+v", rep.Items)
	}
	for _, st := range rep.SuggestedTasks {
		if st.Bucket == types.BucketProductOpportunity || st.Bucket == types.BucketSpeculativeIdea {
			t.Fatalf("F-001 violation: SuggestedTasks MUST NEVER include %s, got %+v", st.Bucket, st)
		}
	}
	if rep.RankingSummary == nil {
		t.Fatalf("expected non-nil RankingSummary on ImprovementReport")
	}
	if len(rep.FilteredOpportunities) != len(rep.RankingSummary.FilteredOpportunities) {
		t.Fatalf("expected ImprovementReport.FilteredOpportunities (%d) to match RankingSummary.FilteredOpportunities (%d)",
			len(rep.FilteredOpportunities), len(rep.RankingSummary.FilteredOpportunities))
	}

	// 3. Explicit empty FocusPaths ([]string{}) returns empty scoped results with warning (not full scan!).
	emptyDisc, err := RunDiscovery(sb, g, DiscoverOptions{
		FocusPaths:            []string{},
		IncludeEvolutionRisks: true,
	})
	if err != nil {
		t.Fatalf("RunDiscovery empty focus: %v", err)
	}
	if len(emptyDisc.Opportunities) != 0 || len(emptyDisc.EvolutionRisks) != 0 {
		t.Fatalf("expected empty opportunities/risks for explicit empty focus_paths, got opps=%d risks=%d",
			len(emptyDisc.Opportunities), len(emptyDisc.EvolutionRisks))
	}
	if !strings.Contains(strings.Join(emptyDisc.Warnings, " "), "empty focus_paths") {
		t.Fatalf("expected explicit empty focus_paths warning on discovery, got %v", emptyDisc.Warnings)
	}

	emptyRep, err := RunImprovementScan(sb, g, ImproveOptions{
		FocusPaths: []string{},
	})
	if err != nil {
		t.Fatalf("RunImprovementScan empty focus: %v", err)
	}
	if len(emptyRep.Items) != 0 || len(emptyRep.SuggestedTasks) != 0 {
		t.Fatalf("expected empty items/suggested_tasks for explicit empty focus_paths, got items=%d tasks=%d",
			len(emptyRep.Items), len(emptyRep.SuggestedTasks))
	}
	if !strings.Contains(strings.Join(emptyRep.Warnings, " "), "empty focus_paths") {
		t.Fatalf("expected explicit empty focus_paths warning on improve, got %v", emptyRep.Warnings)
	}
}

func TestPhase9DiscoveryProseFillerRejectionAcrossAllFields(t *testing.T) {
	sb, g := setupPhase9IntelWorkspace(t)

	baseValid := func() types.DiscoveryOpportunity {
		return types.DiscoveryOpportunity{
			ID:                      "cand:prose_check",
			Title:                   "Validate negative order amount in CreateOrder",
			Perspective:             types.PerspectiveReliability,
			Bucket:                  types.BucketMandatoryCorrection,
			EpistemicTier:           types.EpistemicInferred,
			WhatIsMissing:           "CreateOrder skips validation for non-positive Order.Amount values.",
			WhyItMatters:            "Negative amounts corrupt ledger balances and reconciliation reports.",
			Problem:                 "CreateOrder accepts zero or negative amounts without rejecting input.",
			ImpactScope:             "Module: pkg/orders | Workflow: order creation.",
			WhyWorthHandling:        "Prevents corrupted billing records at the domain boundary.",
			AffectedWorkflow:        "Order creation and settlement workflow.",
			ConsequenceIfUnresolved: "Invalid negative amounts persist into billing ledgers and corrupt invoices.",
			EvidenceRefs:            []string{"pkg/orders/orders.go:12"},
			RecommendedSolution:     "Validate Order.Amount > 0 and return an explicit error in CreateOrder.",
			Alternatives:            []string{"Reject invalid amounts at HTTP boundary and in CreateOrder"},
			EstimatedCost:           "Low (<0.5 day to add validation and tests).",
			ExpectedBenefit:         "Guarantees valid positive order amounts across all billing paths.",
			PotentialSideEffects:    []string{"Callers passing zero amounts will now receive an explicit error"},
			VerificationMethod:      "Run `go test -race ./pkg/orders` with negative amount test cases.",
			UserValue:               4,
			FunctionalImpact:        4,
			EngineeringImpact:       4,
			ImplementationCost:      1,
			TechnicalRisk:           1,
			Confidence:              0.85,
		}
	}

	// Verify baseline passes cleanly.
	if _, err := ValidateDiscoveryOpportunity(sb, g, baseValid()); err != nil {
		t.Fatalf("expected clean baseline opportunity to pass validation, got: %v", err)
	}

	fillerCases := []struct {
		name   string
		mutate func(*types.DiscoveryOpportunity)
	}{
		{"why_worth_handling_tbd", func(o *types.DiscoveryOpportunity) { o.WhyWorthHandling = "tbd" }},
		{"recommended_solution_just_fix_it", func(o *types.DiscoveryOpportunity) { o.RecommendedSolution = "just fix it" }},
		{"verification_method_na", func(o *types.DiscoveryOpportunity) { o.VerificationMethod = "n/a" }},
		{"alternatives_todo", func(o *types.DiscoveryOpportunity) { o.Alternatives = []string{"todo"} }},
		{"potential_side_effects_none", func(o *types.DiscoveryOpportunity) { o.PotentialSideEffects = []string{"none"} }},
		{"simpler_alternative_tbd", func(o *types.DiscoveryOpportunity) { o.SimplerAlternative = "tbd" }},
		{"disposition_reason_na", func(o *types.DiscoveryOpportunity) { o.DispositionReason = "n/a" }},
		{"urgency_rationale_do_it", func(o *types.DiscoveryOpportunity) { o.UrgencyRationale = "do it" }},
	}

	for _, tc := range fillerCases {
		t.Run(tc.name, func(t *testing.T) {
			cand := baseValid()
			tc.mutate(&cand)
			if _, err := ValidateDiscoveryOpportunity(sb, g, cand); err == nil {
				t.Fatalf("expected ValidateDiscoveryOpportunity to reject low-effort filler in %s", tc.name)
			}
		})
	}
}

func TestPhase9HTTPMethodAwareCapabilityOverlap(t *testing.T) {
	_, baseGraph := setupPhase9IntelWorkspace(t)

	// Build a graph copy containing an explicit GET /orders endpoint and its handler.
	cloned := types.CloneProjectKnowledgeGraph(*baseGraph)
	g := &cloned
	g.Nodes["api:pkg/reporting/export.go:http:GET:/orders"] = types.KnowledgeNode{
		ID:          "api:pkg/reporting/export.go:http:GET:/orders",
		Kind:        types.NodeAPI,
		Name:        "GET /orders",
		Module:      "pkg/reporting",
		Path:        "pkg/reporting/export.go",
		Line:        10,
		Signature:   "GET /orders -> ListOrders",
		Exported:    true,
		SourcePaths: []string{"pkg/reporting/export.go"},
		Metadata: map[string]string{
			"api_kind":       "http",
			"method":         "GET",
			"route":          "/orders",
			"handler_symbol": "ListOrders",
		},
	}
	g.Nodes["func:pkg/reporting/export.go:ListOrders"] = types.KnowledgeNode{
		ID:          "func:pkg/reporting/export.go:ListOrders",
		Kind:        types.NodeFunction,
		Name:        "ListOrders",
		Module:      "pkg/reporting",
		Path:        "pkg/reporting/export.go",
		Line:        12,
		Exported:    true,
		SourcePaths: []string{"pkg/reporting/export.go"},
	}
	g.Edges = append(g.Edges, types.KnowledgeEdge{
		FromID:      "api:pkg/reporting/export.go:http:GET:/orders",
		ToID:        "func:pkg/reporting/export.go:ListOrders",
		Kind:        types.EdgeCalls,
		SourcePaths: []string{"pkg/reporting/export.go"},
		Metadata:    map[string]string{"relation": "api_handler"},
	})

	t.Run("same_path_different_http_method_not_rejected_as_duplicate", func(t *testing.T) {
		cand := types.DiscoveryOpportunity{
			ID:                  "cand:post_orders",
			Title:               "Add POST /orders endpoint to create orders",
			Perspective:         types.PerspectiveProductOpportunities,
			Bucket:              types.BucketProductOpportunity,
			EpistemicTier:       types.EpistemicInferred,
			WhatIsMissing:       "Only GET /orders exists; clients cannot submit new orders via POST /orders.",
			WhyItMatters:        "API callers need a write route to create orders over HTTP.",
			Problem:             "No POST /orders handler exists even though GET /orders is exposed.",
			ImpactScope:         "Module: pkg/orders | Workflow: order submission API.",
			WhyWorthHandling:    "Completes CRUD write path for order creation.",
			EvidenceRefs:        []string{"pkg/orders/orders.go:1"},
			RecommendedSolution: "Expose POST /orders handler calling CreateOrder in pkg/orders.",
			VerificationMethod:  "Run HTTP integration tests issuing POST /orders.",
			UserValue:           4,
			FunctionalImpact:    4,
			ImplementationCost:  2,
			TechnicalRisk:       2,
			Confidence:          0.80,
		}
		got, filt := EvaluateOpportunityJudgment(g, cand)
		assertOpportunityHasTenDimensions(t, got)
		if got.ExistingCapabilityOverlap == OverlapDuplicate {
			t.Fatalf("GET /orders must NOT mark POST /orders as duplicate_capability, got overlap=%q refs=%v flags=%v",
				got.ExistingCapabilityOverlap, got.OverlappingCapabilityRefs, got.JudgmentFlags)
		}
		if slices.Contains(got.JudgmentFlags, JudgmentFlagDuplicateCapability) {
			t.Fatalf("POST /orders must NOT receive duplicate_capability flag, got %v", got.JudgmentFlags)
		}
		if got.Disposition == DispositionRejected {
			t.Fatalf("POST /orders must NOT be rejected as duplicate, got disposition=%q reason=%q", got.Disposition, got.DispositionReason)
		}
		if filt != nil {
			t.Fatalf("expected nil FilteredOpportunityDecision for distinct HTTP method POST /orders, got %+v", filt)
		}
	})

	t.Run("same_path_same_http_method_detected_as_duplicate", func(t *testing.T) {
		cand := types.DiscoveryOpportunity{
			ID:                  "cand:dup_get_orders",
			Title:               "Add GET /orders endpoint to fetch orders",
			Perspective:         types.PerspectiveProductOpportunities,
			Bucket:              types.BucketProductOpportunity,
			EpistemicTier:       types.EpistemicInferred,
			WhatIsMissing:       "Orders package lacks GET /orders.",
			WhyItMatters:        "Callers want to query orders via GET /orders.",
			EvidenceRefs:        []string{"pkg/orders/orders.go:1"},
			RecommendedSolution: "Expose GET /orders in pkg/orders.",
			VerificationMethod:  "Run HTTP handler tests for GET /orders.",
			UserValue:           4,
			FunctionalImpact:    4,
			ImplementationCost:  2,
			TechnicalRisk:       2,
			Confidence:          0.80,
		}
		got, filt := EvaluateOpportunityJudgment(g, cand)
		assertOpportunityHasTenDimensions(t, got)
		if got.ExistingCapabilityOverlap != OverlapDuplicate {
			t.Fatalf("expected GET /orders vs GET /orders to be duplicate, got %q (refs=%v)", got.ExistingCapabilityOverlap, got.OverlappingCapabilityRefs)
		}
		if !slices.Contains(got.JudgmentFlags, JudgmentFlagDuplicateCapability) || got.Disposition != DispositionRejected || filt == nil {
			t.Fatalf("expected duplicate_capability rejection for GET /orders, got flags=%v disp=%q filt=%+v", got.JudgmentFlags, got.Disposition, filt)
		}
	})

	t.Run("same_path_unknown_http_method_is_partial_not_duplicate", func(t *testing.T) {
		// (1) KG knows GET /orders, candidate omits HTTP method.
		candNoMethod := types.DiscoveryOpportunity{
			ID:                  "cand:orders_no_method",
			Title:               "Add /orders endpoint for billing sync",
			Perspective:         types.PerspectiveProductOpportunities,
			Bucket:              types.BucketProductOpportunity,
			EpistemicTier:       types.EpistemicInferred,
			WhatIsMissing:       "Billing sync lacks an /orders route.",
			WhyItMatters:        "Allows billing service to synchronize orders.",
			EvidenceRefs:        []string{"pkg/orders/orders.go:1"},
			RecommendedSolution: "Expose /orders route in pkg/orders.",
			VerificationMethod:  "Run HTTP route tests for /orders.",
			UserValue:           4,
			FunctionalImpact:    4,
			ImplementationCost:  2,
			TechnicalRisk:       2,
			Confidence:          0.80,
		}
		got1, _ := EvaluateOpportunityJudgment(g, candNoMethod)
		assertOpportunityHasTenDimensions(t, got1)
		if got1.ExistingCapabilityOverlap != OverlapPartial {
			t.Fatalf("expected unknown-method candidate vs GET /orders to be partial, got %q (refs=%v)", got1.ExistingCapabilityOverlap, got1.OverlappingCapabilityRefs)
		}
		if slices.Contains(got1.JudgmentFlags, JudgmentFlagDuplicateCapability) || got1.Disposition == DispositionRejected {
			t.Fatalf("unknown-method route overlap must NOT reject as duplicate_capability, got flags=%v disp=%q", got1.JudgmentFlags, got1.Disposition)
		}

		// (2) KG has untyped HandleFunc("/v1/orders/export", ...) without method; candidate proposes POST /v1/orders/export (no matching symbol).
		candPostUntyped := types.DiscoveryOpportunity{
			ID:                  "cand:post_export_untyped_kg",
			Title:               "Add POST /v1/orders/export job submission route",
			Perspective:         types.PerspectiveProductOpportunities,
			Bucket:              types.BucketProductOpportunity,
			EpistemicTier:       types.EpistemicInferred,
			WhatIsMissing:       "No asynchronous POST /v1/orders/export job creation route exists.",
			WhyItMatters:        "Large exports should be triggered asynchronously via POST.",
			EvidenceRefs:        []string{"pkg/orders/orders.go:1"},
			RecommendedSolution: "Expose POST /v1/orders/export to enqueue background export jobs.",
			VerificationMethod:  "Run HTTP integration tests for POST /v1/orders/export.",
			UserValue:           4,
			FunctionalImpact:    4,
			ImplementationCost:  2,
			TechnicalRisk:       2,
			Confidence:          0.80,
		}
		got2, _ := EvaluateOpportunityJudgment(g, candPostUntyped)
		assertOpportunityHasTenDimensions(t, got2)
		if got2.ExistingCapabilityOverlap != OverlapPartial {
			t.Fatalf("expected POST /v1/orders/export vs untyped HandleFunc /v1/orders/export to be partial, got %q (refs=%v)", got2.ExistingCapabilityOverlap, got2.OverlappingCapabilityRefs)
		}
		if slices.Contains(got2.JudgmentFlags, JudgmentFlagDuplicateCapability) || got2.Disposition == DispositionRejected {
			t.Fatalf("untyped KG route must NOT reject POST /v1/orders/export as duplicate_capability, got flags=%v disp=%q", got2.JudgmentFlags, got2.Disposition)
		}
	})

	t.Run("same_path_mentions_both_existing_and_new_http_method_is_partial_not_duplicate", func(t *testing.T) {
		cand := types.DiscoveryOpportunity{
			ID:                  "cand:post_alongside_get_orders",
			Title:               "Add POST /orders alongside existing GET /orders",
			Perspective:         types.PerspectiveProductOpportunities,
			Bucket:              types.BucketProductOpportunity,
			EpistemicTier:       types.EpistemicInferred,
			WhatIsMissing:       "Only GET /orders exists; clients cannot submit new orders via POST /orders.",
			WhyItMatters:        "API callers need a write route to create orders over HTTP.",
			Problem:             "No POST /orders handler exists alongside existing GET /orders.",
			ImpactScope:         "Module: pkg/orders | Workflow: order submission API.",
			WhyWorthHandling:    "Completes CRUD write path for order creation.",
			EvidenceRefs:        []string{"pkg/orders/orders.go:1"},
			RecommendedSolution: "Expose POST /orders alongside existing GET /orders calling CreateOrder in pkg/orders.",
			VerificationMethod:  "Run HTTP integration tests issuing POST /orders.",
			UserValue:           4,
			FunctionalImpact:    4,
			ImplementationCost:  2,
			TechnicalRisk:       2,
			Confidence:          0.80,
		}
		got, filt := EvaluateOpportunityJudgment(g, cand)
		assertOpportunityHasTenDimensions(t, got)
		if got.ExistingCapabilityOverlap != OverlapPartial {
			t.Fatalf("expected ExistingCapabilityOverlap=partial when candidate mentions both POST /orders and existing GET /orders, got %q (refs=%v flags=%v)",
				got.ExistingCapabilityOverlap, got.OverlappingCapabilityRefs, got.JudgmentFlags)
		}
		if slices.Contains(got.JudgmentFlags, JudgmentFlagDuplicateCapability) {
			t.Fatalf("candidate mentioning POST /orders alongside GET /orders must NOT receive duplicate_capability flag, got %v", got.JudgmentFlags)
		}
		if got.Disposition == DispositionRejected {
			t.Fatalf("candidate mentioning POST /orders alongside GET /orders must NOT be rejected, got disposition=%q reason=%q", got.Disposition, got.DispositionReason)
		}
		if filt != nil {
			t.Fatalf("expected nil FilteredOpportunityDecision for partial overlap with distinct new HTTP method, got %+v", filt)
		}
	})

	t.Run("mixed_path_mentions_existing_and_new_route_is_partial_not_duplicate", func(t *testing.T) {
		cand := types.DiscoveryOpportunity{
			ID:                  "cand:post_billing_alongside_get_orders",
			Title:               "Add POST /billing alongside existing GET /orders",
			Perspective:         types.PerspectiveProductOpportunities,
			Bucket:              types.BucketProductOpportunity,
			EpistemicTier:       types.EpistemicInferred,
			WhatIsMissing:       "Clients can query GET /orders but have no POST /billing endpoint to create invoices.",
			WhyItMatters:        "Billing requires its own POST /billing API route next to existing GET /orders.",
			Problem:             "No POST /billing route exists even though GET /orders is already served.",
			ImpactScope:         "Module: pkg/orders | Workflow: billing API.",
			WhyWorthHandling:    "Introduces new billing creation route without duplicating GET /orders.",
			EvidenceRefs:        []string{"pkg/orders/orders.go:1"},
			RecommendedSolution: "Add POST /billing handler referencing order lookup from GET /orders.",
			VerificationMethod:  "Run HTTP integration tests issuing POST /billing.",
			UserValue:           4,
			FunctionalImpact:    4,
			ImplementationCost:  2,
			TechnicalRisk:       2,
			Confidence:          0.80,
		}
		got, filt := EvaluateOpportunityJudgment(g, cand)
		assertOpportunityHasTenDimensions(t, got)
		if got.ExistingCapabilityOverlap != OverlapPartial {
			t.Fatalf("expected ExistingCapabilityOverlap=partial when candidate mentions new POST /billing alongside existing GET /orders, got %q (refs=%v flags=%v)",
				got.ExistingCapabilityOverlap, got.OverlappingCapabilityRefs, got.JudgmentFlags)
		}
		if slices.Contains(got.JudgmentFlags, JudgmentFlagDuplicateCapability) {
			t.Fatalf("mixed-path candidate mentioning POST /billing alongside GET /orders must NOT receive duplicate_capability flag, got %v", got.JudgmentFlags)
		}
		if got.Disposition == DispositionRejected {
			t.Fatalf("mixed-path candidate must NOT be rejected as duplicate, got disposition=%q reason=%q", got.Disposition, got.DispositionReason)
		}
		if filt != nil {
			t.Fatalf("expected nil FilteredOpportunityDecision for mixed-path partial overlap, got %+v", filt)
		}
	})
}

func TestPhase9EvolutionRiskAssumptionsFillerRejection(t *testing.T) {
	sb, g := setupPhase9IntelWorkspace(t)

	baseRisk := func(assumptions []string) types.DiscoveryOpportunity {
		return types.DiscoveryOpportunity{
			ID:                      "risk:assumption_check",
			Title:                   "Order ledger writes may bottleneck under high concurrency",
			Perspective:             types.PerspectivePerformance,
			Bucket:                  types.BucketSpeculativeIdea,
			EvolutionCategory:       types.RiskScalability,
			EpistemicTier:           types.EpistemicSpeculative,
			WhatIsMissing:           "CreateOrder processes each order synchronously without batching.",
			WhyItMatters:            "Order bursts could saturate downstream persistence connections.",
			Problem:                 "Synchronous single-item order persistence in pkg/orders/orders.go.",
			ImpactScope:             "Module: pkg/orders | Workflow: order creation throughput.",
			WhyWorthHandling:        "Provides a clear seam for batched writes once concurrency grows.",
			AffectedWorkflow:        "High-volume order creation workflow.",
			ConsequenceIfUnresolved: "Latency spikes and connection pool exhaustion during peak traffic.",
			EvidenceRefs:            []string{"pkg/orders/orders.go:12"},
			RecommendedSolution:     "Introduce a bounded batch writer interface when write concurrency exceeds baseline.",
			Alternatives:            []string{"Defer until profiling confirms contention", "Introduce an async batching queue"},
			EstimatedCost:           "Medium (2 days to benchmark and add batching seam).",
			ExpectedBenefit:         "Maintains predictable p99 write latency under 10x traffic bursts.",
			PotentialSideEffects:    []string{"Adds buffering complexity and partial-batch failure handling"},
			VerificationMethod:      "Run `go test -bench=. -race ./pkg/orders` under concurrent load.",
			Assumptions:             assumptions,
			UserValue:               3,
			FunctionalImpact:        3,
			EngineeringImpact:       4,
			ImplementationCost:      3,
			TechnicalRisk:           3,
			Confidence:              0.55,
		}
	}

	// Substantive assumption passes both ValidateOpportunity and ValidateDiscoveryOpportunity.
	clean := baseRisk([]string{"Order write throughput grows 10x during seasonal peak traffic."})
	if _, err := ValidateOpportunity(sb, g, clean); err != nil {
		t.Fatalf("expected valid evolution risk to pass ValidateOpportunity, got: %v", err)
	}
	if _, err := ValidateDiscoveryOpportunity(sb, g, clean); err != nil {
		t.Fatalf("expected valid evolution risk to pass ValidateDiscoveryOpportunity, got: %v", err)
	}

	// Placeholder / low-effort filler assumptions must be rejected by both validators.
	for _, tc := range []struct {
		name        string
		assumptions []string
	}{
		{"tbd", []string{"TBD"}},
		{"na", []string{"N/A"}},
		{"none", []string{"none"}},
		{"todo", []string{"todo"}},
		{"placeholder", []string{"placeholder"}},
		{"no_assumptions", []string{"no assumptions"}},
		{"punctuation_only", []string{"..."}},
		{"low_effort_prose", []string{"just fix it"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			risk := baseRisk(tc.assumptions)
			if _, err := ValidateOpportunity(sb, g, risk); err == nil {
				t.Fatalf("expected ValidateOpportunity to reject filler assumption %v", tc.assumptions)
			}
			if _, err := ValidateDiscoveryOpportunity(sb, g, risk); err == nil {
				t.Fatalf("expected ValidateDiscoveryOpportunity to reject filler assumption %v", tc.assumptions)
			}
		})
	}
}
