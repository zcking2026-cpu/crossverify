package eval

import (
	"context"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"

	"crossverify/internal/types"
)

var (
	sharedPhase5Once      sync.Once
	sharedPhase5CachedRep *Phase5BenchmarkReport
	sharedPhase5CachedErr error
)

// sharedPhase5Report caches the full Phase 5 report across read-only full-corpus
// tests guarded by testing.Short(). Fast component tests (such as
// TestPhase5SubBenchmarksFast) MUST NOT call this helper.
func sharedPhase5Report(t *testing.T) *Phase5BenchmarkReport {
	t.Helper()
	benchDir := benchmarksRoot(t)
	sharedPhase5Once.Do(func() {
		sharedPhase5CachedRep, sharedPhase5CachedErr = RunPhase5EngineeringQualityBenchmark(context.Background(), benchDir)
	})
	if sharedPhase5CachedErr != nil {
		t.Fatalf("RunPhase5EngineeringQualityBenchmark: %v", sharedPhase5CachedErr)
	}
	return sharedPhase5CachedRep
}

func TestPhase5EngineeringQualityBenchmarkAll12DimensionsPassGate(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping heavy full-corpus benchmark/E2E in -short mode; covered by linux-full & ci-full")
	}
	report := sharedPhase5Report(t)
	if report == nil {
		t.Fatal("expected non-nil Phase5BenchmarkReport")
	}
	if report.EvaluationMode != EvaluationModePhase5Quality {
		t.Fatalf("EvaluationMode = %q, want %q", report.EvaluationMode, EvaluationModePhase5Quality)
	}

	if !report.ReplayReport.ReleaseGate.Passed {
		t.Fatalf("7-archetype replay ReleaseGate failed: %v", report.ReplayReport.ReleaseGate.FailedCriteria)
	}
	if !report.Gate.Passed {
		t.Fatalf("Phase 5 ReleaseGate FAILED:\nFailures: %v\nCriteria: %+v", report.Gate.Failures, report.Gate.Criteria)
	}

	// Verify all 12 blueprint engineering dimensions are covered by live verified observations.
	wantDims := AllEngineeringDimensions()
	if len(wantDims) != 12 {
		t.Fatalf("AllEngineeringDimensions returned %d dimensions, want 12", len(wantDims))
	}
	if len(report.Metrics.DimensionsCovered) != 12 {
		t.Fatalf("DimensionsCovered count = %d, want 12 (%v)", len(report.Metrics.DimensionsCovered), report.Metrics.DimensionsCovered)
	}
	if len(report.DimensionCoverage) != 12 {
		t.Fatalf("DimensionCoverage count = %d, want 12", len(report.DimensionCoverage))
	}
	for _, entry := range report.DimensionCoverage {
		if !entry.Covered || entry.ObservedCount == 0 {
			t.Errorf("dimension %s not backed by live observed items: %+v", entry.Dimension, entry)
		}
	}

	// Verify concrete engine assertions beyond threshold checks.
	if report.Metrics.DuplicateFindingRate > 0.15 {
		t.Errorf("DuplicateFindingRate = %.4f, want <= 0.15", report.Metrics.DuplicateFindingRate)
	}
	if report.Discovery.RejectedCount < report.Discovery.DistractorsInjected {
		t.Errorf("Discovery RejectedCount = %d, want >= %d distractors rejected",
			report.Discovery.RejectedCount, report.Discovery.DistractorsInjected)
	}
	if report.Metrics.DiscoveryUngroundedCount != 0 {
		t.Errorf("DiscoveryUngroundedCount = %d, want 0", report.Metrics.DiscoveryUngroundedCount)
	}
	if report.Metrics.DiscoveryUsefulnessPrecision < 0.75 {
		t.Errorf("DiscoveryUsefulnessPrecision = %.4f, want >= 0.75", report.Metrics.DiscoveryUsefulnessPrecision)
	}
	if report.Metrics.ImpactBlastRadiusRecall < 0.85 {
		t.Errorf("ImpactBlastRadiusRecall = %.4f, want >= 0.85", report.Metrics.ImpactBlastRadiusRecall)
	}
	if report.Metrics.ImpactPrecision < 0.75 {
		t.Errorf("ImpactPrecision = %.4f, want >= 0.75", report.Metrics.ImpactPrecision)
	}
	if report.Metrics.ConflictDetectionRecall < 0.85 {
		t.Errorf("ConflictDetectionRecall = %.4f, want >= 0.85", report.Metrics.ConflictDetectionRecall)
	}
	if report.Conflicts.FalseConflictPairs != 0 {
		t.Errorf("FalseConflictPairs = %d, want 0", report.Conflicts.FalseConflictPairs)
	}
	if report.Metrics.StaleEvidenceRejectionRate != 1.0 {
		t.Errorf("StaleEvidenceRejectionRate = %.4f, want 1.00", report.Metrics.StaleEvidenceRejectionRate)
	}
	if !report.StaleEvidence.ReplayVerifiedFail {
		t.Errorf("expected ReplayAuditState to reject snapshot-mismatched stale evidence")
	}

	// Verify zero sensitive paths leaked into discovery or impact reports.
	for _, opp := range append(append([]types.DiscoveryOpportunity(nil), report.Discovery.Opportunities...), report.Discovery.EvolutionRisks...) {
		for _, ref := range opp.EvidenceRefs {
			if strings.Contains(ref, ".env") {
				t.Errorf("sensitive path leaked into discovery opportunity %s: %v", opp.ID, opp.EvidenceRefs)
			}
		}
	}
	for _, imp := range report.Impact.Reports {
		allItems := make([]string, 0, len(imp.RelatedModules.AffectedItems)+len(imp.AffectedTests.AffectedItems)+len(imp.PublicInterfaces.AffectedItems))
		allItems = append(allItems, imp.RelatedModules.AffectedItems...)
		allItems = append(allItems, imp.AffectedTests.AffectedItems...)
		allItems = append(allItems, imp.PublicInterfaces.AffectedItems...)
		for _, item := range allItems {
			if strings.Contains(item, ".env") {
				t.Errorf("sensitive path leaked into impact report: %s", item)
			}
		}
	}

	var sb strings.Builder
	sb.WriteString("\n### Phase 5D (F-017) 12-Dimension Engineering Quality Benchmark\n\n")
	fmt.Fprintf(&sb, "- Pooled Config A: DefectRecall=%.3f (%d/%d), GapRecall=%.3f (%d/%d)\n",
		report.PooledConfigA.UniqueKnownDefectRecall, report.PooledConfigA.TPUniqueDefects, report.PooledConfigA.KnownDefectsTotal,
		report.PooledConfigA.UniqueFunctionalGapRecall, report.PooledConfigA.TPUniqueBlindSpots, report.PooledConfigA.FunctionalGapsTotal)
	fmt.Fprintf(&sb, "- Pooled Config B: DefectRecall=%.3f (%d/%d), GapRecall=%.3f (%d/%d), Precision=%.3f, DupRate=%.3f (%d/%d)\n",
		report.PooledConfigB.UniqueKnownDefectRecall, report.PooledConfigB.TPUniqueDefects, report.PooledConfigB.KnownDefectsTotal,
		report.PooledConfigB.UniqueFunctionalGapRecall, report.PooledConfigB.TPUniqueBlindSpots, report.PooledConfigB.FunctionalGapsTotal,
		report.PooledConfigB.ConfirmedFindingPrecision, report.PooledConfigB.DuplicateFindingRate, report.PooledConfigB.DuplicateFindingCount, report.PooledConfigB.ActiveFindingsCount)
	fmt.Fprintf(&sb, "- Pooled Config C: DefectRecall=%.3f (%d/%d), GapRecall=%.3f (%d/%d), Precision=%.3f, DupRate=%.3f (%d/%d)\n",
		report.PooledConfigC.UniqueKnownDefectRecall, report.PooledConfigC.TPUniqueDefects, report.PooledConfigC.KnownDefectsTotal,
		report.PooledConfigC.UniqueFunctionalGapRecall, report.PooledConfigC.TPUniqueBlindSpots, report.PooledConfigC.FunctionalGapsTotal,
		report.PooledConfigC.ConfirmedFindingPrecision, report.PooledConfigC.DuplicateFindingRate, report.PooledConfigC.DuplicateFindingCount, report.PooledConfigC.ActiveFindingsCount)
	fmt.Fprintf(&sb, "- Discovery: useful=%d/%d (precision=%.3f), rejected=%d, ungrounded=%d\n",
		report.Discovery.UsefulMatchedCount, report.Discovery.EmittedValidCount, report.Discovery.Precision,
		report.Discovery.RejectedCount, report.Discovery.UngroundedCount)
	fmt.Fprintf(&sb, "- Impact: blast_matched=%d/%d (recall=%.3f), emitted=%d (precision=%.3f, fp=%d)\n",
		report.Impact.MatchedBlastItems, report.Impact.ExpectedBlastItems, report.Impact.BlastRadiusRecall,
		report.Impact.EmittedBlastItems, report.Impact.Precision, report.Impact.FalsePositiveItems)
	fmt.Fprintf(&sb, "- Conflicts: detected=%d/%d (recall=%.3f), false_conflicts=%d/%d\n",
		report.Conflicts.DetectedConflictPairs, report.Conflicts.LabeledConflictPairs, report.Conflicts.Recall,
		report.Conflicts.FalseConflictPairs, report.Conflicts.ControlPairsChecked)
	fmt.Fprintf(&sb, "- StaleEvidence: rejected=%d/%d (rate=%.3f, replay_rejected=%t)\n\n",
		report.StaleEvidence.RejectedStaleCases, report.StaleEvidence.TotalStaleCases, report.StaleEvidence.RejectionRate, report.StaleEvidence.ReplayVerifiedFail)

	sb.WriteString("Dimensions Covered:\n")
	for _, entry := range report.DimensionCoverage {
		fmt.Fprintf(&sb, "- [covered=%t] %-26s count=%2d source=%s samples=%v\n",
			entry.Covered, entry.Dimension, entry.ObservedCount, entry.Source, entry.SampleIDs)
	}
	sb.WriteString("\nRelease Gate Criteria:\n")
	for _, cr := range report.Gate.Criteria {
		fmt.Fprintf(&sb, "- [PASS=%t] %s | actual=%s | threshold=%s\n", cr.Passed, cr.Name, cr.Actual, cr.Threshold)
	}
	t.Log(sb.String())
}

func TestPhase5ReleaseGateRejectsEveryFloorViolation(t *testing.T) {
	passingBaseline := func() Phase5QualityMetrics {
		return Phase5QualityMetrics{
			DimensionsCovered:            AllEngineeringDimensions(),
			DuplicateFindingRate:         0.12,
			UniqueKnownDefectRecallA:     0.00,
			UniqueKnownDefectRecallC:     1.00,
			UniqueFunctionalGapRecallA:   0.00,
			UniqueFunctionalGapRecallC:   1.00,
			ConfirmedFindingPrecisionB:   0.70,
			ConfirmedFindingPrecisionC:   1.00,
			DiscoveryUsefulnessPrecision: 0.90,
			DiscoveryUngroundedCount:     0,
			ImpactBlastRadiusRecall:      0.95,
			ImpactPrecision:              0.90,
			ConflictDetectionRecall:      1.00,
			StaleEvidenceRejectionRate:   1.00,
		}
	}

	if dec := EvaluatePhase5ReleaseGate(passingBaseline()); !dec.Passed || len(dec.Failures) != 0 {
		t.Fatalf("expected passing baseline to pass Phase 5 release gate, got %+v", dec)
	}

	cases := []struct {
		name         string
		mutate       func(*Phase5QualityMetrics)
		wantFailName string
	}{
		{
			name: "duplicate_rate_exceeds_0_15",
			mutate: func(m *Phase5QualityMetrics) {
				m.DuplicateFindingRate = 0.16
			},
			wantFailName: "duplicate_finding_rate_joint_gate",
		},
		{
			name: "joint_defect_recall_gain_missing",
			mutate: func(m *Phase5QualityMetrics) {
				m.UniqueKnownDefectRecallA = 0.50
				m.UniqueKnownDefectRecallC = 0.55
			},
			wantFailName: "duplicate_finding_rate_joint_gate",
		},
		{
			name: "joint_gap_recall_gain_missing",
			mutate: func(m *Phase5QualityMetrics) {
				m.UniqueFunctionalGapRecallA = 0.30
				m.UniqueFunctionalGapRecallC = 0.40
			},
			wantFailName: "duplicate_finding_rate_joint_gate",
		},
		{
			name: "joint_precision_c_below_b",
			mutate: func(m *Phase5QualityMetrics) {
				m.ConfirmedFindingPrecisionB = 0.90
				m.ConfirmedFindingPrecisionC = 0.85
			},
			wantFailName: "duplicate_finding_rate_joint_gate",
		},
		{
			name: "joint_precision_c_below_0_80_floor",
			mutate: func(m *Phase5QualityMetrics) {
				m.ConfirmedFindingPrecisionB = 0.65
				m.ConfirmedFindingPrecisionC = 0.78
			},
			wantFailName: "duplicate_finding_rate_joint_gate",
		},
		{
			name: "discovery_ungrounded_nonzero",
			mutate: func(m *Phase5QualityMetrics) {
				m.DiscoveryUngroundedCount = 1
			},
			wantFailName: "discovery_usefulness_precision",
		},
		{
			name: "discovery_usefulness_below_0_75",
			mutate: func(m *Phase5QualityMetrics) {
				m.DiscoveryUsefulnessPrecision = 0.70
			},
			wantFailName: "discovery_usefulness_precision",
		},
		{
			name: "impact_blast_radius_recall_below_0_85",
			mutate: func(m *Phase5QualityMetrics) {
				m.ImpactBlastRadiusRecall = 0.80
			},
			wantFailName: "impact_blast_radius_recall",
		},
		{
			name: "impact_precision_below_0_75",
			mutate: func(m *Phase5QualityMetrics) {
				m.ImpactPrecision = 0.70
			},
			wantFailName: "impact_precision",
		},
		{
			name: "conflict_detection_recall_below_0_85",
			mutate: func(m *Phase5QualityMetrics) {
				m.ConflictDetectionRecall = 0.80
			},
			wantFailName: "conflict_detection_recall",
		},
		{
			name: "stale_evidence_rejection_below_1_00",
			mutate: func(m *Phase5QualityMetrics) {
				m.StaleEvidenceRejectionRate = 0.95
			},
			wantFailName: "stale_evidence_rejection_rate",
		},
		{
			name: "missing_one_dimension",
			mutate: func(m *Phase5QualityMetrics) {
				m.DimensionsCovered = AllEngineeringDimensions()[:11]
			},
			wantFailName: "all_12_dimensions_covered",
		},
		{
			name: "duplicate_dimension_cannot_pad_to_12",
			mutate: func(m *Phase5QualityMetrics) {
				dims := AllEngineeringDimensions()
				dims[11] = dims[0]
				m.DimensionsCovered = dims
			},
			wantFailName: "all_12_dimensions_covered",
		},
		{
			name: "unknown_dimension_fails_closed",
			mutate: func(m *Phase5QualityMetrics) {
				m.DimensionsCovered = append(AllEngineeringDimensions(), EngineeringDimension("unknown_dim"))
			},
			wantFailName: "all_12_dimensions_covered",
		},
		{
			name: "nan_duplicate_rate_fails_closed",
			mutate: func(m *Phase5QualityMetrics) {
				m.DuplicateFindingRate = math.NaN()
			},
			wantFailName: "duplicate_finding_rate_joint_gate",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := passingBaseline()
			tc.mutate(&m)
			dec := EvaluatePhase5ReleaseGate(m)
			if dec.Passed {
				t.Fatalf("expected EvaluatePhase5ReleaseGate to FAIL for %s", tc.name)
			}
			if len(dec.Failures) == 0 {
				t.Fatalf("expected non-empty Failures for %s", tc.name)
			}
			foundCriterionFail := false
			for _, cr := range dec.Criteria {
				if cr.Name == tc.wantFailName && !cr.Passed {
					foundCriterionFail = true
					break
				}
			}
			if !foundCriterionFail {
				t.Fatalf("expected criterion %q to report Passed=false, got criteria=%+v failures=%v",
					tc.wantFailName, dec.Criteria, dec.Failures)
			}
		})
	}
}

func TestDuplicateFindingRateScoringAndPooling(t *testing.T) {
	gt := GroundTruth{
		Archetype: "dup_rate_unit",
		KnownDefects: []GroundTruthItem{
			{ID: "DEF-01", Title: "Defect 1", Class: types.ReqExplicit},
			{ID: "DEF-02", Title: "Defect 2", Class: types.ReqExplicit},
		},
		FunctionalBlindSpots: []GroundTruthItem{
			{ID: "GAP-01", Title: "Gap 1", Class: types.ReqImplied},
		},
		OptionalOpportunities: []GroundTruthItem{
			{ID: "OPT-01", Title: "Opt 1", Class: types.ReqOptional},
		},
		FalsePositiveTraps: []GroundTruthItem{
			{ID: "TRAP-01", Title: "Trap 1", WhyNotABug: "Intentional guard"},
		},
	}

	// 1. Zero findings -> zero duplicate rate.
	empty := ScoreArchetypeRun(gt, ArchetypeRunInput{Archetype: gt.Archetype, ConfigName: "empty"})
	if empty.DuplicateFindingCount != 0 || empty.DuplicateFindingRate != 0 {
		t.Fatalf("empty run duplicate metrics = (%d, %f), want (0, 0)", empty.DuplicateFindingCount, empty.DuplicateFindingRate)
	}

	// 2. Traps + FPs + duplicate target emissions together must NOT double-count traps!
	// Emitted = 7:
	//   - DEF-01 x2 -> 1 unique defect + 1 duplicate
	//   - GAP-01 x1 -> 1 unique blind spot
	//   - OPT-01 x1 -> 1 unique optional
	//   - TRAP-01 x2 -> 1 unique trap triggered, 2 FP hits
	//   - FP-X x1 -> 1 FP hit
	// Expect: uniqueGT=3, fp=3, emitted=7 -> DuplicateFindingCount = 7 - 3 - 3 = 1, rate = 1/7.
	run1 := ScoreArchetypeRun(gt, ArchetypeRunInput{
		Archetype:  gt.Archetype,
		ConfigName: "mixed",
		Findings: []ObservedFinding{
			{CanonicalID: "d1-a", TargetID: "DEF-01", RequirementClass: types.ReqExplicit},
			{CanonicalID: "d1-b", TargetID: "DEF-01", RequirementClass: types.ReqExplicit},
			{CanonicalID: "g1", TargetID: "GAP-01", RequirementClass: types.ReqImplied},
			{CanonicalID: "o1", TargetID: "OPT-01", RequirementClass: types.ReqOptional},
			{CanonicalID: "t1-a", TargetID: "TRAP-01", IsFalsePositive: true, IsTrapTriggered: true},
			{CanonicalID: "t1-b", TargetID: "TRAP-01", IsFalsePositive: true, IsTrapTriggered: true},
			{CanonicalID: "fp1", TargetID: "UNKNOWN", IsFalsePositive: true},
		},
	})
	if run1.TPUniqueDefects != 1 || run1.TPUniqueBlindSpots != 1 || run1.TPUniqueOptional != 1 {
		t.Fatalf("unexpected unique GT counts: %+v", run1)
	}
	if run1.FalsePositives != 3 || run1.FalsePositiveTrapsTriggered != 1 {
		t.Fatalf("unexpected FP/trap counts: FP=%d Traps=%d", run1.FalsePositives, run1.FalsePositiveTrapsTriggered)
	}
	if run1.DuplicateFindingCount != 1 {
		t.Fatalf("DuplicateFindingCount = %d, want 1", run1.DuplicateFindingCount)
	}
	wantRate1 := 1.0 / 7.0
	if math.Abs(run1.DuplicateFindingRate-wantRate1) > 1e-9 {
		t.Fatalf("DuplicateFindingRate = %.6f, want %.6f", run1.DuplicateFindingRate, wantRate1)
	}

	// 3. AggregateMetrics pools duplicates cleanly across runs.
	// run2: 3 unique findings, 0 duplicates -> combined emitted=10, uniqueGT=6, fp=3 -> dup=1, rate=0.10.
	run2 := ScoreArchetypeRun(gt, ArchetypeRunInput{
		Archetype:  gt.Archetype,
		ConfigName: "clean",
		Findings: []ObservedFinding{
			{CanonicalID: "d1", TargetID: "DEF-01", RequirementClass: types.ReqExplicit},
			{CanonicalID: "d2", TargetID: "DEF-02", RequirementClass: types.ReqExplicit},
			{CanonicalID: "g1", TargetID: "GAP-01", RequirementClass: types.ReqImplied},
		},
	})
	agg := AggregateMetrics([]ConfigRunMetrics{run1, run2})
	if agg.DuplicateFindingCount != 1 || math.Abs(agg.DuplicateFindingRate-0.10) > 1e-9 {
		t.Fatalf("aggregated duplicate = (%d, %.6f), want (1, 0.100000)", agg.DuplicateFindingCount, agg.DuplicateFindingRate)
	}
}

func TestPhase5SubBenchmarksFast(t *testing.T) {
	ctx := context.Background()

	fix12D := buildPhase512DFixture()
	comp12D, observed12D, err := runPhase5Fixture12D(ctx, fix12D)
	if err != nil {
		t.Fatalf("runPhase5Fixture12D: %v", err)
	}
	if len(observed12D) != 12 {
		t.Fatalf("12D fixture observed %d targets, want 12 (%v)", len(observed12D), observed12D)
	}
	if comp12D.ConfigC.DuplicateFindingRate != 0 || comp12D.ConfigC.UniqueKnownDefectRecall != 1.0 || comp12D.ConfigC.UniqueFunctionalGapRecall != 1.0 {
		t.Fatalf("unexpected 12D ConfigC metrics: %+v", comp12D.ConfigC)
	}

	discDetails, _, err := runPhase5DiscoveryBenchmark(ctx)
	if err != nil {
		t.Fatalf("runPhase5DiscoveryBenchmark: %v", err)
	}
	if discDetails.UngroundedCount != 0 || discDetails.Precision < 0.75 || discDetails.RejectedCount < discDetails.DistractorsInjected {
		t.Fatalf("unexpected discovery details: %+v", discDetails)
	}

	impDetails, _, err := runPhase5ImpactBenchmark(ctx)
	if err != nil {
		t.Fatalf("runPhase5ImpactBenchmark: %v", err)
	}
	if impDetails.BlastRadiusRecall < 0.85 || impDetails.Precision < 0.75 {
		t.Fatalf("unexpected impact details: %+v", impDetails)
	}

	confDetails, err := runPhase5ConflictBenchmark(ctx)
	if err != nil {
		t.Fatalf("runPhase5ConflictBenchmark: %v", err)
	}
	if confDetails.Recall < 0.85 || confDetails.FalseConflictPairs != 0 {
		t.Fatalf("unexpected conflict details: %+v", confDetails)
	}

	staleDetails, err := runPhase5StaleEvidenceBenchmark(ctx)
	if err != nil {
		t.Fatalf("runPhase5StaleEvidenceBenchmark: %v", err)
	}
	if staleDetails.RejectionRate != 1.0 || !staleDetails.ReplayVerifiedFail {
		t.Fatalf("unexpected stale evidence details: %+v", staleDetails)
	}

	t.Logf("12D=%+.3f/%.3f Disc=%.3f(n=%d,rej=%d) Impact=%.3f/%.3f Conf=%d/%d Stale=%d/%d",
		comp12D.ConfigC.UniqueKnownDefectRecall, comp12D.ConfigC.UniqueFunctionalGapRecall,
		discDetails.Precision, discDetails.EmittedValidCount, discDetails.RejectedCount,
		impDetails.BlastRadiusRecall, impDetails.Precision,
		confDetails.DetectedConflictPairs, confDetails.LabeledConflictPairs,
		staleDetails.RejectedStaleCases, staleDetails.TotalStaleCases)
}

func TestScoreImpactReportPenalizesUnexpectedPublicInterfaces(t *testing.T) {
	tc := impactCase{
		targetPath:         "pkg/core/core.go",
		proposedChange:     "Modify SaveAccount compatibility",
		expectedModules:    []string{"pkg/core", "pkg/billing"},
		expectedTests:      []string{"TestSaveAccount (pkg/core/core_test.go)"},
		expectedInterfaces: []string{"pkg/core.SaveAccount", "api:/v1/accounts [pkg/core]", "pkg/billing.ChargeAccount"},
	}

	exactReport := types.SystemImpactReport{
		RelatedModules:   types.ImpactDimensionDetail{AffectedItems: []string{"pkg/core", "pkg/billing"}},
		AffectedTests:    types.ImpactDimensionDetail{AffectedItems: []string{"TestSaveAccount (pkg/core/core_test.go)"}},
		PublicInterfaces: types.ImpactDimensionDetail{AffectedItems: []string{"pkg/core.SaveAccount", "api:/v1/accounts [pkg/core]", "pkg/billing.ChargeAccount"}},
	}

	baseScore := scoreImpactReport(tc, exactReport)
	if baseScore.ExpectedItems != 6 || baseScore.MatchedItems != 6 || baseScore.EmittedItems != 6 || baseScore.FalsePositiveItems != 0 {
		t.Fatalf("unexpected exact impact score: %+v", baseScore)
	}
	if math.Abs(baseScore.BlastRadiusRecall-1.0) > 1e-9 || math.Abs(baseScore.Precision-1.0) > 1e-9 {
		t.Fatalf("expected 1.0/1.0 recall/precision for exact report, got %+v", baseScore)
	}

	// Inject extra unexpected in-scope public interfaces (both unrelated module and target module).
	noisyReport := exactReport
	noisyReport.PublicInterfaces.AffectedItems = append(
		append([]string(nil), exactReport.PublicInterfaces.AffectedItems...),
		"pkg/health.Ready",
		"pkg/core.UnexpectedExport",
	)
	noisyScore := scoreImpactReport(tc, noisyReport)
	if noisyScore.FalsePositiveItems != 2 {
		t.Fatalf("expected 2 false positive public interfaces, got %+v", noisyScore)
	}
	if noisyScore.EmittedItems != baseScore.EmittedItems+2 {
		t.Fatalf("expected EmittedItems=%d, got %d", baseScore.EmittedItems+2, noisyScore.EmittedItems)
	}
	if noisyScore.MatchedItems != baseScore.MatchedItems {
		t.Fatalf("expected MatchedItems=%d, got %d", baseScore.MatchedItems, noisyScore.MatchedItems)
	}
	wantNoisyPrec := float64(6) / float64(8)
	if math.Abs(noisyScore.Precision-wantNoisyPrec) > 1e-9 || noisyScore.Precision >= baseScore.Precision {
		t.Fatalf("expected unexpected public interfaces to lower Precision to %.6f (< %.6f), got %.6f",
			wantNoisyPrec, baseScore.Precision, noisyScore.Precision)
	}
	if math.Abs(noisyScore.BlastRadiusRecall-1.0) > 1e-9 {
		t.Fatalf("expected recall to remain 1.0 with extra FP interfaces, got %.6f", noisyScore.BlastRadiusRecall)
	}

	// Missing an expected public interface must lower recall.
	missingReport := exactReport
	missingReport.PublicInterfaces.AffectedItems = []string{"pkg/core.SaveAccount", "api:/v1/accounts [pkg/core]"}
	missingScore := scoreImpactReport(tc, missingReport)
	wantMissingRecall := float64(5) / float64(6)
	if missingScore.MatchedItems != 5 || math.Abs(missingScore.BlastRadiusRecall-wantMissingRecall) > 1e-9 {
		t.Fatalf("expected missing expected interface to lower recall to %.6f, got %+v", wantMissingRecall, missingScore)
	}

	// Verify the live Phase 5 impact benchmark reports exact 1.0/1.0 baseline, and injecting
	// unexpected public interfaces into the real report lowers pooled ImpactPrecision.
	impDetails, _, err := runPhase5ImpactBenchmark(context.Background())
	if err != nil {
		t.Fatalf("runPhase5ImpactBenchmark: %v", err)
	}
	cases := phase5ImpactBenchmarkCases()
	if len(impDetails.Reports) != len(cases) {
		t.Fatalf("expected %d impact reports, got %d", len(cases), len(impDetails.Reports))
	}
	if impDetails.FalsePositiveItems != 0 || math.Abs(impDetails.Precision-1.0) > 1e-9 || math.Abs(impDetails.BlastRadiusRecall-1.0) > 1e-9 {
		t.Fatalf("expected clean live impact benchmark baseline (0 FP, 1.0 recall, 1.0 precision), got %+v", impDetails)
	}

	mutReports := append([]types.SystemImpactReport(nil), impDetails.Reports...)
	mutReports[0].PublicInterfaces.AffectedItems = append(
		append([]string(nil), mutReports[0].PublicInterfaces.AffectedItems...),
		"pkg/health.Ready",
		"pkg/metrics.Inc",
		"pkg/core.SpuriousExport",
	)
	mutDetails, _ := scoreImpactCases(cases, mutReports)
	if mutDetails.FalsePositiveItems != 3 {
		t.Fatalf("expected 3 false positives after injecting unexpected interfaces into live report, got %+v", mutDetails)
	}
	if mutDetails.EmittedBlastItems != impDetails.EmittedBlastItems+3 {
		t.Fatalf("expected EmittedBlastItems=%d, got %d", impDetails.EmittedBlastItems+3, mutDetails.EmittedBlastItems)
	}
	wantMutPrec := float64(impDetails.MatchedBlastItems) / float64(impDetails.EmittedBlastItems+3)
	if math.Abs(mutDetails.Precision-wantMutPrec) > 1e-9 || mutDetails.Precision >= impDetails.Precision {
		t.Fatalf("expected mutated live impact Precision=%.6f (< %.6f), got %.6f",
			wantMutPrec, impDetails.Precision, mutDetails.Precision)
	}
}
