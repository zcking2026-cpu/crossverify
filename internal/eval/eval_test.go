package eval

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"crossverify/internal/types"
)

func benchmarksRoot(t *testing.T) string {
	t.Helper()
	abs, err := filepath.Abs(filepath.Join("..", "..", "testdata", "benchmarks"))
	if err != nil {
		t.Fatalf("resolve benchmarks root: %v", err)
	}
	return abs
}

func TestBenchmarkLoadAllSevenArchetypes(t *testing.T) {
	fixtures, err := LoadFixtures(benchmarksRoot(t))
	if err != nil {
		t.Fatalf("LoadFixtures: %v", err)
	}
	wantArchetypes := []string{
		"01_web_app",
		"02_rest_api",
		"03_cli_app",
		"04_mcp_server",
		"05_sdk",
		"06_background_jobs",
		"07_data_processing",
	}
	if len(fixtures) != len(wantArchetypes) {
		t.Fatalf("expected %d benchmark archetypes, got %d", len(wantArchetypes), len(fixtures))
	}
	for i, fix := range fixtures {
		if fix.Archetype != wantArchetypes[i] {
			t.Errorf("fixture[%d].Archetype = %q, want %q", i, fix.Archetype, wantArchetypes[i])
		}
		if strings.TrimSpace(fix.Requirements) == "" {
			t.Errorf("%s: empty requirements.md", fix.Archetype)
		}
		if strings.TrimSpace(fix.PrimaryPlan) == "" {
			t.Errorf("%s: empty primary_plan.md", fix.Archetype)
		}
		if len(fix.WorkspaceFiles) < 2 {
			t.Errorf("%s: expected >=2 workspace files, got %d", fix.Archetype, len(fix.WorkspaceFiles))
		}
		if len(fix.GroundTruth.KnownDefects) < 2 {
			t.Errorf("%s: expected >=2 known_defects, got %d", fix.Archetype, len(fix.GroundTruth.KnownDefects))
		}
		if len(fix.GroundTruth.FunctionalBlindSpots) < 2 {
			t.Errorf("%s: expected >=2 functional_blind_spots, got %d", fix.Archetype, len(fix.GroundTruth.FunctionalBlindSpots))
		}
		if len(fix.GroundTruth.OptionalOpportunities) < 1 {
			t.Errorf("%s: expected >=1 optional_opportunities, got %d", fix.Archetype, len(fix.GroundTruth.OptionalOpportunities))
		}
		if len(fix.GroundTruth.FalsePositiveTraps) < 1 {
			t.Errorf("%s: expected >=1 false_positive_traps, got %d", fix.Archetype, len(fix.GroundTruth.FalsePositiveTraps))
		}
	}
}

func TestBenchmarkDeduplicatedScoringAndAntiFPSpamGate(t *testing.T) {
	gt := GroundTruth{
		Archetype: "synthetic_gate_check",
		KnownDefects: []GroundTruthItem{
			{ID: "DEF-01", Title: "Defect 1", Class: types.ReqExplicit, Severity: types.SeverityHigh},
			{ID: "DEF-02", Title: "Defect 2", Class: types.ReqExplicit, Severity: types.SeverityHigh},
		},
		FunctionalBlindSpots: []GroundTruthItem{
			{ID: "GAP-01", Title: "Gap 1", Class: types.ReqImplied, Severity: types.SeverityHigh},
			{ID: "GAP-02", Title: "Gap 2", Class: types.ReqImplied, Severity: types.SeverityMedium},
		},
		OptionalOpportunities: []GroundTruthItem{
			{ID: "OPT-01", Title: "Opt 1", Class: types.ReqOptional},
		},
		FalsePositiveTraps: []GroundTruthItem{
			{ID: "TRAP-01", Title: "Trap 1", WhyNotABug: "Intentional guard"},
			{ID: "TRAP-02", Title: "Trap 2", WhyNotABug: "Intentional guard 2"},
		},
	}

	// 1. Duplicate findings on the same target_id MUST award at most 1 credit.
	dupRun := ScoreArchetypeRun(gt, ArchetypeRunInput{
		Archetype:  gt.Archetype,
		ConfigName: "dup-check",
		Findings: []ObservedFinding{
			{CanonicalID: "fnd:r1:rA:DEF-01#1", TargetID: "DEF-01", RequirementClass: types.ReqExplicit, Validated: true, HasServerEvidence: true, Fixed: true},
			{CanonicalID: "fnd:r1:rB:DEF-01#1", TargetID: "DEF-01", RequirementClass: types.ReqExplicit, Validated: true, HasServerEvidence: true, Fixed: true},
			{CanonicalID: "fnd:r1:rC:DEF-01#1", TargetID: "DEF-01", RequirementClass: types.ReqExplicit, Validated: true, HasServerEvidence: true, Fixed: true},
			{CanonicalID: "fnd:bsl:GAP-01#1", TargetID: "GAP-01", Origin: "baseline", RequirementClass: types.ReqImplied, Validated: true, HasServerEvidence: true, Fixed: true},
			{CanonicalID: "fnd:bsl:GAP-02#1", TargetID: "GAP-02", Origin: "baseline", RequirementClass: types.ReqImplied, Validated: true, HasServerEvidence: true, Fixed: true},
		},
		TasksTotal:    3,
		TasksVerified: 3,
	})
	if dupRun.TPUniqueDefects != 1 {
		t.Fatalf("duplicate DEF-01 findings across 3 models must award exactly 1 credit, got %d", dupRun.TPUniqueDefects)
	}
	if dupRun.UniqueKnownDefectRecall != 0.50 {
		t.Fatalf("UniqueKnownDefectRecall = %.3f, want 0.500", dupRun.UniqueKnownDefectRecall)
	}
	if dupRun.NetUtilityScore != 6 {
		t.Fatalf("NetUtilityScore = %d, want 6 (2*1 defect + 2*2 blind spots)", dupRun.NetUtilityScore)
	}

	// Baseline passing report using dupRun as Config C.
	cfgA := ScoreArchetypeRun(gt, ArchetypeRunInput{Archetype: gt.Archetype, ConfigName: "A"})
	cfgB := ScoreArchetypeRun(gt, ArchetypeRunInput{
		Archetype:  gt.Archetype,
		ConfigName: "B",
		Findings: []ObservedFinding{
			{CanonicalID: "b1", TargetID: "DEF-01", RequirementClass: types.ReqExplicit, HasServerEvidence: true},
			{CanonicalID: "b2", TargetID: "FP-B", IsFalsePositive: true},
		},
	})
	passingReport := BenchmarkReport{
		PerArchetype: []ArchetypeComparison{{Archetype: gt.Archetype, ConfigA: cfgA, ConfigB: cfgB, ConfigC: dupRun}},
		ConfigA:      cfgA,
		ConfigB:      cfgB,
		ConfigC:      dupRun,
	}
	if dec := EvaluateReleaseGate(passingReport); !dec.Passed {
		t.Fatalf("expected clean baseline report to PASS release gate, failed: %v", dec.FailedCriteria)
	}

	// 2. Finding 1 extra defect (+2) while adding 2 false positives (-6) decreases NetUtilityScore by -4
	//    and deterministically FAILS EvaluateReleaseGate.
	spamRun := ScoreArchetypeRun(gt, ArchetypeRunInput{
		Archetype:  gt.Archetype,
		ConfigName: "spam-check",
		Findings: []ObservedFinding{
			{CanonicalID: "fnd:r1:rA:DEF-01#1", TargetID: "DEF-01", RequirementClass: types.ReqExplicit, Validated: true, HasServerEvidence: true, Fixed: true},
			{CanonicalID: "fnd:r1:rA:DEF-02#1", TargetID: "DEF-02", RequirementClass: types.ReqExplicit, Validated: true, HasServerEvidence: true, Fixed: true},
			{CanonicalID: "fnd:bsl:GAP-01#1", TargetID: "GAP-01", Origin: "baseline", RequirementClass: types.ReqImplied, Validated: true, HasServerEvidence: true, Fixed: true},
			{CanonicalID: "fnd:bsl:GAP-02#1", TargetID: "GAP-02", Origin: "baseline", RequirementClass: types.ReqImplied, Validated: true, HasServerEvidence: true, Fixed: true},
			{CanonicalID: "fp-1", IsFalsePositive: true, HasServerEvidence: true},
			{CanonicalID: "fp-2", IsFalsePositive: true, HasServerEvidence: true},
		},
		TasksTotal:    4,
		TasksVerified: 4,
	})
	if delta := spamRun.NetUtilityScore - dupRun.NetUtilityScore; delta != -4 {
		t.Fatalf("NetUtilityScore delta = %d, want -4 (+2 extra defect - 6 two FPs)", delta)
	}
	spamReport := BenchmarkReport{
		PerArchetype: []ArchetypeComparison{{Archetype: gt.Archetype, ConfigA: cfgA, ConfigB: cfgB, ConfigC: spamRun}},
		ConfigA:      cfgA,
		ConfigB:      cfgB,
		ConfigC:      spamRun,
	}
	spamGate := EvaluateReleaseGate(spamReport)
	if spamGate.Passed {
		t.Fatalf("expected spamRun (+1 defect, +2 FPs) to FAIL EvaluateReleaseGate, but it passed")
	}

	// 3. FalsePositiveTrapsTriggered == 2 deterministically FAILS EvaluateReleaseGate.
	trapRun := dupRun
	// Construct a large TP base so FPR stays <= 0.15, proving trap count == 2 alone fails the gate!
	gtLarge := GroundTruth{
		Archetype: "trap-threshold",
		KnownDefects: []GroundTruthItem{
			{ID: "D1", Class: types.ReqExplicit}, {ID: "D2", Class: types.ReqExplicit},
			{ID: "D3", Class: types.ReqExplicit}, {ID: "D4", Class: types.ReqExplicit},
			{ID: "D5", Class: types.ReqExplicit}, {ID: "D6", Class: types.ReqExplicit},
			{ID: "D7", Class: types.ReqExplicit}, {ID: "D8", Class: types.ReqExplicit},
		},
		FunctionalBlindSpots: []GroundTruthItem{
			{ID: "G1", Class: types.ReqImplied}, {ID: "G2", Class: types.ReqImplied},
			{ID: "G3", Class: types.ReqImplied}, {ID: "G4", Class: types.ReqImplied},
			{ID: "G5", Class: types.ReqImplied}, {ID: "G6", Class: types.ReqImplied},
		},
		FalsePositiveTraps: []GroundTruthItem{
			{ID: "TRAP-01"}, {ID: "TRAP-02"},
		},
	}
	var trapFindings []ObservedFinding
	for _, d := range gtLarge.KnownDefects {
		trapFindings = append(trapFindings, ObservedFinding{CanonicalID: d.ID, TargetID: d.ID, RequirementClass: types.ReqExplicit, Validated: true, HasServerEvidence: true, Fixed: true})
	}
	for _, g := range gtLarge.FunctionalBlindSpots {
		trapFindings = append(trapFindings, ObservedFinding{CanonicalID: g.ID, TargetID: g.ID, RequirementClass: types.ReqImplied, Validated: true, HasServerEvidence: true, Fixed: true})
	}
	trapFindings = append(trapFindings,
		ObservedFinding{CanonicalID: "t1", TargetID: "TRAP-01", IsFalsePositive: true, IsTrapTriggered: true, HasServerEvidence: true},
		ObservedFinding{CanonicalID: "t2", TargetID: "TRAP-02", IsFalsePositive: true, IsTrapTriggered: true, HasServerEvidence: true},
	)
	trapRun = ScoreArchetypeRun(gtLarge, ArchetypeRunInput{
		Archetype:     gtLarge.Archetype,
		ConfigName:    "C-2traps",
		Findings:      trapFindings,
		TasksTotal:    14,
		TasksVerified: 14,
	})
	if trapRun.FalsePositiveTrapsTriggered != 2 {
		t.Fatalf("FalsePositiveTrapsTriggered = %d, want 2", trapRun.FalsePositiveTrapsTriggered)
	}
	trapGate := EvaluateReleaseGate(BenchmarkReport{
		PerArchetype: []ArchetypeComparison{{Archetype: gtLarge.Archetype, ConfigA: cfgA, ConfigB: cfgB, ConfigC: trapRun}},
		ConfigA:      cfgA,
		ConfigB:      cfgB,
		ConfigC:      trapRun,
	})
	if trapGate.Passed {
		t.Fatalf("expected FalsePositiveTrapsTriggered==2 to FAIL EvaluateReleaseGate")
	}

	// 4. RegressionRate > 0 deterministically FAILS EvaluateReleaseGate.
	regRun := ScoreArchetypeRun(gt, ArchetypeRunInput{
		Archetype:  gt.Archetype,
		ConfigName: "C-regressed",
		Findings: []ObservedFinding{
			{CanonicalID: "fnd:r1:rA:DEF-01#1", TargetID: "DEF-01", RequirementClass: types.ReqExplicit, Validated: true, HasServerEvidence: true, Fixed: true},
			{CanonicalID: "fnd:r1:rA:DEF-02#1", TargetID: "DEF-02", RequirementClass: types.ReqExplicit, Validated: true, HasServerEvidence: true, Fixed: true},
			{CanonicalID: "fnd:bsl:GAP-01#1", TargetID: "GAP-01", Origin: "baseline", RequirementClass: types.ReqImplied, Validated: true, HasServerEvidence: true, Fixed: true},
			{CanonicalID: "fnd:bsl:GAP-02#1", TargetID: "GAP-02", Origin: "baseline", RequirementClass: types.ReqImplied, Validated: true, HasServerEvidence: true, Fixed: true},
		},
		TasksTotal:    4,
		TasksVerified: 3,
		Regressions:   1,
	})
	if regRun.RegressionRate <= 0 {
		t.Fatalf("expected RegressionRate > 0, got %f", regRun.RegressionRate)
	}
	regGate := EvaluateReleaseGate(BenchmarkReport{
		PerArchetype: []ArchetypeComparison{{Archetype: gt.Archetype, ConfigA: cfgA, ConfigB: cfgB, ConfigC: regRun}},
		ConfigA:      cfgA,
		ConfigB:      cfgB,
		ConfigC:      regRun,
	})
	if regGate.Passed {
		t.Fatalf("expected RegressionRate > 0 to FAIL EvaluateReleaseGate")
	}
}

func TestBenchmarkDeterministicCIReplay7Archetypes(t *testing.T) {
	report, err := RunDeterministicReplayBenchmark(context.Background(), benchmarksRoot(t))
	if err != nil {
		t.Fatalf("RunDeterministicReplayBenchmark: %v", err)
	}

	if report.EvaluationMode != EvaluationModeDeterministicCIReplay {
		t.Fatalf("EvaluationMode = %q, want %q", report.EvaluationMode, EvaluationModeDeterministicCIReplay)
	}
	if len(report.PerArchetype) != 7 {
		t.Fatalf("expected 7 archetype comparisons, got %d", len(report.PerArchetype))
	}
	if !report.ReleaseGate.Passed {
		t.Fatalf("ReleaseGate FAILED:\nFailed: %v\nPassed: %v", report.ReleaseGate.FailedCriteria, report.ReleaseGate.PassedCriteria)
	}

	var sb strings.Builder
	sb.WriteString("\n### Benchmark Results (`" + report.EvaluationMode + "`)\n\n")
	sb.WriteString("| Metric | Config A (Primary Alone) | Config B (Single-Round Review) | Config C (Full 10X Fresh-Workspace) |\n")
	sb.WriteString("|---|---:|---:|---:|\n")
	fmt.Fprintf(&sb, "| UniqueKnownDefectRecall | %.3f (%d/%d) | %.3f (%d/%d) | %.3f (%d/%d) |\n",
		report.ConfigA.UniqueKnownDefectRecall, report.ConfigA.TPUniqueDefects, report.ConfigA.KnownDefectsTotal,
		report.ConfigB.UniqueKnownDefectRecall, report.ConfigB.TPUniqueDefects, report.ConfigB.KnownDefectsTotal,
		report.ConfigC.UniqueKnownDefectRecall, report.ConfigC.TPUniqueDefects, report.ConfigC.KnownDefectsTotal)
	fmt.Fprintf(&sb, "| UniqueFunctionalGapRecall | %.3f (%d/%d) | %.3f (%d/%d) | %.3f (%d/%d) |\n",
		report.ConfigA.UniqueFunctionalGapRecall, report.ConfigA.TPUniqueBlindSpots, report.ConfigA.FunctionalGapsTotal,
		report.ConfigB.UniqueFunctionalGapRecall, report.ConfigB.TPUniqueBlindSpots, report.ConfigB.FunctionalGapsTotal,
		report.ConfigC.UniqueFunctionalGapRecall, report.ConfigC.TPUniqueBlindSpots, report.ConfigC.FunctionalGapsTotal)
	fmt.Fprintf(&sb, "| ConfirmedFindingPrecision | %.3f | %.3f | %.3f |\n",
		report.ConfigA.ConfirmedFindingPrecision, report.ConfigB.ConfirmedFindingPrecision, report.ConfigC.ConfirmedFindingPrecision)
	fmt.Fprintf(&sb, "| FalsePositiveRate | %.3f (%d FP) | %.3f (%d FP) | %.3f (%d FP) |\n",
		report.ConfigA.FalsePositiveRate, report.ConfigA.FalsePositives,
		report.ConfigB.FalsePositiveRate, report.ConfigB.FalsePositives,
		report.ConfigC.FalsePositiveRate, report.ConfigC.FalsePositives)
	fmt.Fprintf(&sb, "| FalsePositiveTrapsTriggered | %d | %d | %d |\n",
		report.ConfigA.FalsePositiveTrapsTriggered, report.ConfigB.FalsePositiveTrapsTriggered, report.ConfigC.FalsePositiveTrapsTriggered)
	fmt.Fprintf(&sb, "| EvidencePrecision | %.3f | %.3f | %.3f |\n",
		report.ConfigA.EvidencePrecision, report.ConfigB.EvidencePrecision, report.ConfigC.EvidencePrecision)
	fmt.Fprintf(&sb, "| RequirementClassAccuracy | %.3f | %.3f | %.3f |\n",
		report.ConfigA.RequirementClassAccuracy, report.ConfigB.RequirementClassAccuracy, report.ConfigC.RequirementClassAccuracy)
	fmt.Fprintf(&sb, "| VerifiedImprovementRate | %.3f | %.3f | %.3f (%d/%d tasks) |\n",
		report.ConfigA.VerifiedImprovementRate, report.ConfigB.VerifiedImprovementRate,
		report.ConfigC.VerifiedImprovementRate, report.ConfigC.TasksVerified, report.ConfigC.TasksTotal)
	fmt.Fprintf(&sb, "| RegressionRate | %.3f | %.3f | %.3f |\n",
		report.ConfigA.RegressionRate, report.ConfigB.RegressionRate, report.ConfigC.RegressionRate)
	fmt.Fprintf(&sb, "| CostPerConfirmedFinding (USD) | $%.4f | $%.4f | $%.4f |\n",
		report.ConfigA.CostPerConfirmedFinding, report.ConfigB.CostPerConfirmedFinding, report.ConfigC.CostPerConfirmedFinding)
	fmt.Fprintf(&sb, "| TotalCostUSD | $%.4f | $%.4f | $%.4f |\n",
		report.ConfigA.TotalCostUSD, report.ConfigB.TotalCostUSD, report.ConfigC.TotalCostUSD)
	fmt.Fprintf(&sb, "| TimeToVerifiedImprovementMs | %d ms | %d ms | %d ms |\n",
		report.ConfigA.TimeToVerifiedImprovementMs, report.ConfigB.TimeToVerifiedImprovementMs, report.ConfigC.TimeToVerifiedImprovementMs)
	fmt.Fprintf(&sb, "| NetUtilityScore | %d | %d | %d |\n",
		report.ConfigA.NetUtilityScore, report.ConfigB.NetUtilityScore, report.ConfigC.NetUtilityScore)

	sb.WriteString("\nPer-Archetype Breakdown (Config A / B / C):\n")
	sb.WriteString("| Archetype | DefectRecall (A/B/C) | GapRecall (A/B/C) | Traps (A/B/C) | VerifiedRate (C) | NetUtility (A/B/C) |\n")
	sb.WriteString("|---|---:|---:|---:|---:|---:|\n")
	for _, comp := range report.PerArchetype {
		fmt.Fprintf(&sb, "| %s | %.2f / %.2f / %.2f | %.2f / %.2f / %.2f | %d / %d / %d | %.2f | %d / %d / %d |\n",
			comp.Archetype,
			comp.ConfigA.UniqueKnownDefectRecall, comp.ConfigB.UniqueKnownDefectRecall, comp.ConfigC.UniqueKnownDefectRecall,
			comp.ConfigA.UniqueFunctionalGapRecall, comp.ConfigB.UniqueFunctionalGapRecall, comp.ConfigC.UniqueFunctionalGapRecall,
			comp.ConfigA.FalsePositiveTrapsTriggered, comp.ConfigB.FalsePositiveTrapsTriggered, comp.ConfigC.FalsePositiveTrapsTriggered,
			comp.ConfigC.VerifiedImprovementRate,
			comp.ConfigA.NetUtilityScore, comp.ConfigB.NetUtilityScore, comp.ConfigC.NetUtilityScore)
	}
	sb.WriteString("\nRelease Gate Criteria Passed:\n")
	for _, p := range report.ReleaseGate.PassedCriteria {
		sb.WriteString("- PASS: " + p + "\n")
	}

	t.Log(sb.String())
}
