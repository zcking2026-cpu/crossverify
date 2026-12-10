package eval

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"crossverify/internal/collab"
	"crossverify/internal/config"
	"crossverify/internal/sandbox"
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
		for _, item := range append(slices.Clone(fix.GroundTruth.KnownDefects), fix.GroundTruth.FunctionalBlindSpots...) {
			chk := buildGroundTruthCheck(item)
			if chk == nil {
				t.Errorf("%s item %s missing VerificationCheck", fix.Archetype, item.ID)
				continue
			}
			if err := collab.ValidateClaimSpecificCheck(*chk); err != nil {
				t.Errorf("%s item %s failed ValidateClaimSpecificCheck: %v", fix.Archetype, item.ID, err)
			}
		}
		for _, opt := range fix.GroundTruth.OptionalOpportunities {
			if chk := buildGroundTruthCheck(opt); chk != nil {
				if err := collab.ValidateClaimSpecificCheck(*chk); err != nil {
					t.Errorf("%s optional item %s failed ValidateClaimSpecificCheck: %v", fix.Archetype, opt.ID, err)
				}
			}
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
	if testing.Short() {
		t.Skip("skipping heavy full-corpus benchmark/E2E in -short mode; covered by linux-full & ci-full")
	}
	report := sharedPhase5Report(t).ReplayReport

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

func TestNegativeClaimVerifiedAndRealBenchmarkPredicates(t *testing.T) {
	ctx := context.Background()
	fixtures, err := LoadFixtures(benchmarksRoot(t))
	if err != nil {
		t.Fatalf("LoadFixtures: %v", err)
	}
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

	// 1. Every KnownDefect predicate across all 7 archetypes MUST confirm on unfixed workspace
	//    and MUST NOT falsely confirm on the remediated workspace; every blind spot command check
	//    MUST confirm absence on unfixed workspace and fail to confirm once remediated.
	for _, fix := range fixtures {
		sbUnfixed, err := sandbox.New(fix.WorkspaceDir, nil, nil)
		if err != nil {
			t.Fatalf("%s sandbox unfixed: %v", fix.Archetype, err)
		}

		fixedDir := t.TempDir()
		if err := initIsolatedGitRepo(fixedDir, fix.WorkspaceFiles); err != nil {
			t.Fatalf("%s init fixed repo: %v", fix.Archetype, err)
		}
		if _, err := applyArchetypeRemediation(fix.Archetype, fixedDir); err != nil {
			t.Fatalf("%s applyArchetypeRemediation: %v", fix.Archetype, err)
		}
		sbFixed, err := sandbox.New(fixedDir, nil, nil)
		if err != nil {
			t.Fatalf("%s sandbox fixed: %v", fix.Archetype, err)
		}

		for _, def := range fix.GroundTruth.KnownDefects {
			loc := fmt.Sprintf("%s:%d", def.File, def.Line)
			if def.EndLine > def.Line {
				loc = fmt.Sprintf("%s:%d-%d", def.File, def.Line, def.EndLine)
			}
			cid := types.FormatCanonicalFindingID("reviewer", "r1", "rA", def.ID, 1)
			chk := types.FindingValidationCheck{
				FindingID:          cid,
				ExpectedSubstring:  def.CheckExpectedSubstring,
				ForbiddenSubstring: def.CheckForbiddenSubstring,
			}
			enr := map[string]types.FindingEnrichment{
				cid: {
					FindingID:         cid,
					Summary:           def.Title,
					ClaimEvidence:     def.ExpectedEvidence,
					Lineage:           types.FindingLineage{CanonicalID: cid, RawID: def.ID, ClaimLocation: loc},
					VerificationCheck: &chk,
					ValidationState:   types.ValidationPending,
				},
			}

			// Unfixed workspace -> CONFIRMED + ClaimVerified=true + ProofSource="finding_check" + Replay Verified.
			resUnfixed := collab.VerifyEvidenceRefs(ctx, collab.VerifyRequest{
				Sandbox:     sbUnfixed,
				SnapshotSHA: "unfixed",
				FindingIDs:  []string{cid},
				Enrichments: enr,
				Now:         now,
			})
			if st := resUnfixed.UpdatedEnrichments[cid].ValidationState; st != types.ValidationConfirmed {
				t.Fatalf("%s %s did not confirm on unfixed workspace: state=%s warnings=%v", fix.Archetype, def.ID, st, resUnfixed.Warnings)
			}
			if !collab.HasClaimVerifiedEvidence(cid, resUnfixed.UpdatedEnrichments, resUnfixed.NewEvidence) {
				t.Fatalf("%s %s missing ClaimVerified=true evidence", fix.Archetype, def.ID)
			}
			if !hasLinkedFindingCheckProof(resUnfixed.UpdatedEnrichments[cid], resUnfixed.NewEvidence) {
				t.Fatalf("%s %s missing ProofSource=finding_check evidence", fix.Archetype, def.ID)
			}
			rep := collab.ReplayAuditState(collab.ReplayInput{
				AuditID:     "aud_" + fix.Archetype + "_" + def.ID,
				Enrichments: resUnfixed.UpdatedEnrichments,
				Evidence:    resUnfixed.NewEvidence,
			})
			if !rep.Verified {
				t.Fatalf("%s %s replay failed: %+v", fix.Archetype, def.ID, rep)
			}

			// Remediated workspace -> defect check MUST NOT confirm.
			resFixed := collab.VerifyEvidenceRefs(ctx, collab.VerifyRequest{
				Sandbox:     sbFixed,
				SnapshotSHA: "fixed",
				FindingIDs:  []string{cid},
				Enrichments: enr,
				Now:         now,
			})
			if st := resFixed.UpdatedEnrichments[cid].ValidationState; st == types.ValidationConfirmed {
				t.Fatalf("%s %s unfixed defect predicate falsely CONFIRMED on remediated workspace!", fix.Archetype, def.ID)
			}
		}

		// Verify FunctionalBlindSpots command checks against isolated unfixed vs fixed repos.
		unfixedRepo := t.TempDir()
		if err := initIsolatedGitRepo(unfixedRepo, fix.WorkspaceFiles); err != nil {
			t.Fatalf("%s init unfixed repo: %v", fix.Archetype, err)
		}
		cfg, err := buildBenchmarkConfig(unfixedRepo, &fix.GroundTruth)
		if err != nil {
			t.Fatalf("%s buildBenchmarkConfig: %v", fix.Archetype, err)
		}
		normUnfixed, err := config.NormalizeWorkspacePath(unfixedRepo)
		if err != nil {
			t.Fatalf("%s NormalizeWorkspacePath: %v", fix.Archetype, err)
		}
		trusted := cfg.Projects[normUnfixed].VerifyCommands
		sbRepoUnfixed, err := sandbox.New(unfixedRepo, trusted, nil)
		if err != nil {
			t.Fatalf("%s sandbox unfixed repo: %v", fix.Archetype, err)
		}
		sbRepoFixed, err := sandbox.New(fixedDir, trusted, nil)
		if err != nil {
			t.Fatalf("%s sandbox fixed repo: %v", fix.Archetype, err)
		}

		for _, gap := range fix.GroundTruth.FunctionalBlindSpots {
			cid := types.FormatCanonicalFindingID("baseline", "bsl_1", gap.ID, gap.ID, 1)
			chk := types.FindingValidationCheck{
				FindingID:         cid,
				CommandID:         gap.CheckCommandID,
				ExpectedExitCode:  gap.CheckExpectedExitCode,
				ExpectNonZeroExit: gap.CheckExpectNonZeroExit,
				ExpectedOutput:    gap.CheckExpectedOutput,
			}
			enr := map[string]types.FindingEnrichment{
				cid: {
					FindingID:         cid,
					Summary:           fmt.Sprintf("Missing %s requirement %s: %s", gap.Class, gap.ID, gap.Title),
					ClaimEvidence:     gap.ExpectedEvidence,
					ExpectedBehavior:  gap.Title,
					RequirementClass:  gap.Class,
					Lineage:           types.FindingLineage{CanonicalID: cid, RawID: gap.ID, ClaimLocation: "inline:baseline:" + gap.ID},
					VerificationCheck: &chk,
					ValidationState:   types.ValidationPending,
				},
			}

			resGapUnfixed := collab.VerifyEvidenceRefs(ctx, collab.VerifyRequest{
				Sandbox:         sbRepoUnfixed,
				SnapshotSHA:     "repo-unfixed",
				FindingIDs:      []string{cid},
				Enrichments:     enr,
				TrustedCommands: trusted,
				Now:             now,
			})
			if st := resGapUnfixed.UpdatedEnrichments[cid].ValidationState; st != types.ValidationConfirmed {
				t.Fatalf("%s %s blind spot check did not confirm on unfixed repo: state=%s warnings=%v", fix.Archetype, gap.ID, st, resGapUnfixed.Warnings)
			}
			if !collab.HasClaimVerifiedEvidence(cid, resGapUnfixed.UpdatedEnrichments, resGapUnfixed.NewEvidence) {
				t.Fatalf("%s %s missing ClaimVerified=true evidence", fix.Archetype, gap.ID)
			}
			if !hasLinkedFindingCheckProof(resGapUnfixed.UpdatedEnrichments[cid], resGapUnfixed.NewEvidence) {
				t.Fatalf("%s %s missing ProofSource=finding_check evidence", fix.Archetype, gap.ID)
			}

			resGapFixed := collab.VerifyEvidenceRefs(ctx, collab.VerifyRequest{
				Sandbox:         sbRepoFixed,
				SnapshotSHA:     "repo-fixed",
				FindingIDs:      []string{cid},
				Enrichments:     enr,
				TrustedCommands: trusted,
				Now:             now,
			})
			if st := resGapFixed.UpdatedEnrichments[cid].ValidationState; st == types.ValidationConfirmed {
				t.Fatalf("%s %s blind spot check falsely CONFIRMED on remediated repo!", fix.Archetype, gap.ID)
			}
		}
	}

	// 2. Negative enforcement: span-only observation, package-name match, incidental quotes,
	//    and generic exit-0 commands NEVER earn CONFIRMED, ClaimVerified, or replay approval.
	webFix := fixtures[0]
	sbWeb, err := sandbox.New(webFix.WorkspaceDir, nil, nil)
	if err != nil {
		t.Fatalf("sandbox 01_web_app: %v", err)
	}
	trustedWeb := map[string]types.VerifyCommand{
		"test": {Cmd: []string{"go", "test", "-count=1", "./..."}, TimeoutSeconds: 30},
	}
	cidSpan := "fnd:r1:rA:DEF-QUOTE#1"
	cidInline := "fnd:baseline:bsl_1:GAP-GENERIC#1"
	negEnr := map[string]types.FindingEnrichment{
		cidSpan: {
			FindingID:       cidSpan,
			Summary:         `Incidental quote "HttpOnly" in package webapp`,
			Lineage:         types.FindingLineage{CanonicalID: cidSpan, ClaimLocation: "server.go:1-5"},
			ValidationState: types.ValidationPending,
		},
		cidInline: {
			FindingID:       cidInline,
			Summary:         "Inline claim referencing package webapp",
			Lineage:         types.FindingLineage{CanonicalID: cidInline, ClaimLocation: "inline:baseline:GAP-GENERIC"},
			ValidationState: types.ValidationPending,
		},
	}

	negRes := collab.VerifyEvidenceRefs(ctx, collab.VerifyRequest{
		Sandbox:         sbWeb,
		SnapshotSHA:     "snap-neg",
		FindingIDs:      []string{cidSpan, cidInline},
		Enrichments:     negEnr,
		TrustedCommands: trustedWeb,
		CommandIDs:      []string{"test"}, // Generic passing command MUST NOT promote any finding!
		FindingChecks: []types.FindingValidationCheck{
			// Command check lacking expected exit/output MUST NOT confirm!
			{FindingID: cidInline, CommandID: "test"},
		},
		Now: now,
	})
	if st := negRes.UpdatedEnrichments[cidSpan].ValidationState; st != types.ValidationPartiallyConfirmed {
		t.Fatalf("span + generic command without predicate got %s, want PARTIALLY_CONFIRMED", st)
	}
	if st := negRes.UpdatedEnrichments[cidInline].ValidationState; st != types.ValidationUnknown {
		t.Fatalf("inline + generic command without expected outcome got %s, want UNKNOWN", st)
	}
	if collab.HasClaimVerifiedEvidence(cidSpan, negRes.UpdatedEnrichments, negRes.NewEvidence) {
		t.Fatalf("span-only finding must NOT have HasClaimVerifiedEvidence == true")
	}
	if collab.HasClaimVerifiedEvidence(cidInline, negRes.UpdatedEnrichments, negRes.NewEvidence) {
		t.Fatalf("inline finding without verified check must NOT have HasClaimVerifiedEvidence == true")
	}

	// Spoofing ValidationConfirmed on span-only evidence (ClaimVerified=false) MUST fail replay & HasQualifyingServerEvidence!
	spoofedEnr := map[string]types.FindingEnrichment{
		cidSpan: negRes.UpdatedEnrichments[cidSpan],
	}
	sp := spoofedEnr[cidSpan]
	sp.ValidationState = types.ValidationConfirmed
	spoofedEnr[cidSpan] = sp
	if collab.HasQualifyingServerEvidence(cidSpan, spoofedEnr, negRes.NewEvidence) {
		t.Fatalf("spoofed CONFIRMED with ClaimVerified=false must FAIL HasQualifyingServerEvidence")
	}
	if rep := collab.ReplayAuditState(collab.ReplayInput{
		AuditID:     "aud_spoof",
		Enrichments: spoofedEnr,
		Evidence:    negRes.NewEvidence,
	}); rep.Verified || !strings.Contains(strings.Join(rep.Mismatches, "\n"), "claim_verified=true required") {
		t.Fatalf("expected ReplayAuditState to reject spoofed CONFIRMED without ClaimVerified=true, got %+v", rep)
	}

	// 3. LoadFixtures rejects a ground_truth missing explicit claim-specific checks.
	tmpBench := t.TempDir()
	archDir := filepath.Join(tmpBench, "01_missing_check")
	wsCopy := filepath.Join(archDir, "workspace")
	if err := os.MkdirAll(wsCopy, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(archDir, "requirements.md"), []byte("# req\n"), 0o600); err != nil {
		t.Fatalf("write req: %v", err)
	}
	if err := os.WriteFile(filepath.Join(archDir, "primary_plan.md"), []byte("# plan\n"), 0o600); err != nil {
		t.Fatalf("write plan: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsCopy, "a.go"), []byte("package a\nfunc F() bool { return unsafeBypass }\n"), 0o600); err != nil {
		t.Fatalf("write a.go: %v", err)
	}
	badGT := GroundTruth{
		Archetype: "01_missing_check",
		KnownDefects: []GroundTruthItem{
			{ID: "DEF-01", Title: "D1 unsafeBypass", File: "a.go", Line: 1}, // Missing check!
			{ID: "DEF-02", Title: "D2 returns unsafeBypass", File: "a.go", Line: 2, CheckExpectedSubstring: "return unsafeBypass"},
		},
		FunctionalBlindSpots: []GroundTruthItem{
			{ID: "GAP-01", Title: "G1 missing unsafeBypass guard", File: "a.go", Line: 1, CheckExpectedSubstring: "return unsafeBypass"},
			{ID: "GAP-02", Title: "G2 missing unsafeBypass guard", File: "a.go", Line: 2, CheckExpectedSubstring: "return unsafeBypass"},
		},
		OptionalOpportunities: []GroundTruthItem{{ID: "OPT-01", Title: "O1"}},
		FalsePositiveTraps:    []GroundTruthItem{{ID: "TRAP-01", Title: "T1", File: "a.go", Line: 1}},
	}
	gtBytes, _ := json.Marshal(badGT)
	if err := os.WriteFile(filepath.Join(archDir, "ground_truth.json"), gtBytes, 0o600); err != nil {
		t.Fatalf("write ground_truth.json: %v", err)
	}
	if _, err := LoadFixtures(tmpBench); err == nil || !strings.Contains(err.Error(), "missing explicit claim-specific validation check") {
		t.Fatalf("expected LoadFixtures to reject missing check, got %v", err)
	}

	// 4. LoadFixtures rejects boilerplate "package a", bare func declarations, and generic exit_code=0 / nonzero without expected_output.
	badBoilerplate := badGT
	badBoilerplate.KnownDefects = []GroundTruthItem{
		{ID: "DEF-01", Title: "D1 package a", File: "a.go", Line: 1, CheckExpectedSubstring: "package a"},
		{ID: "DEF-02", Title: "D2 returns unsafeBypass", File: "a.go", Line: 2, CheckExpectedSubstring: "return unsafeBypass"},
	}
	gtBoilerBytes, _ := json.Marshal(badBoilerplate)
	if err := os.WriteFile(filepath.Join(archDir, "ground_truth.json"), gtBoilerBytes, 0o600); err != nil {
		t.Fatalf("write ground_truth.json boilerplate: %v", err)
	}
	if _, err := LoadFixtures(tmpBench); err == nil || !strings.Contains(err.Error(), "boilerplate Go package declaration") {
		t.Fatalf("expected LoadFixtures to reject boilerplate package check, got %v", err)
	}

	badFuncDecl := badGT
	badFuncDecl.KnownDefects = []GroundTruthItem{
		{ID: "DEF-01", Title: "D1 func F() bool", File: "a.go", Line: 2, CheckExpectedSubstring: "func F() bool {"},
		{ID: "DEF-02", Title: "D2 returns unsafeBypass", File: "a.go", Line: 2, CheckExpectedSubstring: "return unsafeBypass"},
	}
	gtFuncBytes, _ := json.Marshal(badFuncDecl)
	if err := os.WriteFile(filepath.Join(archDir, "ground_truth.json"), gtFuncBytes, 0o600); err != nil {
		t.Fatalf("write ground_truth.json bare func: %v", err)
	}
	if _, err := LoadFixtures(tmpBench); err == nil || !strings.Contains(err.Error(), "bare function/method declaration header") {
		t.Fatalf("expected LoadFixtures to reject bare func declaration check, got %v", err)
	}

	zeroExit := 0
	badZeroExit := badGT
	badZeroExit.KnownDefects = []GroundTruthItem{
		{ID: "DEF-01", Title: "D1", File: "a.go", Line: 1, CheckCommandID: "test", CheckCommandArgs: []string{"go", "version"}, CheckExpectedExitCode: &zeroExit},
		{ID: "DEF-02", Title: "D2 returns unsafeBypass", File: "a.go", Line: 2, CheckExpectedSubstring: "return unsafeBypass"},
	}
	gtZeroBytes, _ := json.Marshal(badZeroExit)
	if err := os.WriteFile(filepath.Join(archDir, "ground_truth.json"), gtZeroBytes, 0o600); err != nil {
		t.Fatalf("write ground_truth.json exit0: %v", err)
	}
	if _, err := LoadFixtures(tmpBench); err == nil || !strings.Contains(err.Error(), "generic exit_code=0") {
		t.Fatalf("expected LoadFixtures to reject generic exit_code=0 without expected_output, got %v", err)
	}

	badNonZeroExit := badGT
	badNonZeroExit.KnownDefects = []GroundTruthItem{
		{ID: "DEF-01", Title: "D1", File: "a.go", Line: 1, CheckCommandID: "repro", CheckCommandArgs: []string{"go", "test", "./..."}, CheckExpectNonZeroExit: true},
		{ID: "DEF-02", Title: "D2 returns unsafeBypass", File: "a.go", Line: 2, CheckExpectedSubstring: "return unsafeBypass"},
	}
	gtNonZeroBytes, _ := json.Marshal(badNonZeroExit)
	if err := os.WriteFile(filepath.Join(archDir, "ground_truth.json"), gtNonZeroBytes, 0o600); err != nil {
		t.Fatalf("write ground_truth.json nonzero: %v", err)
	}
	if _, err := LoadFixtures(tmpBench); err == nil || !strings.Contains(err.Error(), "generic nonzero exit is insufficient") {
		t.Fatalf("expected LoadFixtures to reject generic nonzero command without expected_output, got %v", err)
	}
}

func TestNegativeBenchmarkCounterexamplesZeroCredit(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)

	ws := t.TempDir()
	var manyLines strings.Builder
	manyLines.WriteString("package demo\nfunc RealBug() bool {\n\tunrelatedPort := \":8080\"\n\treturn unrelatedPort == \"\"\n}\n")
	for i := 6; i <= 265; i++ {
		if i == 260 {
			manyLines.WriteString("// SECRET_FORBIDDEN_CHECK\n")
		} else {
			manyLines.WriteString(fmt.Sprintf("// line %d\n", i))
		}
	}
	if err := os.WriteFile(filepath.Join(ws, "many.go"), []byte(manyLines.String()), 0o600); err != nil {
		t.Fatalf("write many.go: %v", err)
	}
	var bigKB strings.Builder
	bigKB.WriteString("package demo\n")
	for i := 2; i <= 140; i++ {
		if i == 135 {
			bigKB.WriteString("// SECRET_FORBIDDEN_CHECK\n")
		} else {
			bigKB.WriteString("// " + strings.Repeat("p", 300) + "\n")
		}
	}
	if err := os.WriteFile(filepath.Join(ws, "big.go"), []byte(bigKB.String()), 0o600); err != nil {
		t.Fatalf("write big.go: %v", err)
	}
	longLine := "package demo\nvar x = \"" + strings.Repeat("q", sandbox.MaxLineBytes+30) + "SECRET_FORBIDDEN_CHECK\"\n"
	if err := os.WriteFile(filepath.Join(ws, "long.go"), []byte(longLine), 0o600); err != nil {
		t.Fatalf("write long.go: %v", err)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("GO_WANT_EVAL_OK_HELPER", "1")
	t.Setenv("GO_WANT_EVAL_FAIL_HELPER", "1")
	trusted := map[string]types.VerifyCommand{
		"ok_cmd":   {Cmd: []string{exe, "-test.run=^TestHelperEvalOKCommand$"}, TimeoutSeconds: 10},
		"fail_cmd": {Cmd: []string{exe, "-test.run=^TestHelperEvalFailCommand$"}, TimeoutSeconds: 10},
	}
	sb, err := sandbox.New(ws, trusted, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}

	// Duplicate bare raw IDs from one reviewer with bare FindingChecks["DEF-DUP"] must bind to NEITHER.
	dupMap, dupIDs := collab.IngestRoundFindings(1, nil, map[string]*types.RoundResult{
		"rA": {
			Verdict: types.VerdictFail,
			Findings: []types.Finding{
				{ID: "DEF-DUP", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "many.go:2-4", Summary: "Duplicate finding 1 citing unrelatedPort", Evidence: "many.go:3 sets unrelatedPort"},
				{ID: "DEF-DUP", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "many.go:2-4", Summary: "Duplicate finding 2 citing unrelatedPort", Evidence: "many.go:3 sets unrelatedPort"},
			},
			FindingChecks: map[string]types.FindingValidationCheck{
				"DEF-DUP": {ExpectedSubstring: `unrelatedPort := ":8080"`},
			},
		},
	}, nil, nil, now)
	if len(dupIDs) != 2 || dupMap[dupIDs[0]].VerificationCheck != nil || dupMap[dupIDs[1]].VerificationCheck != nil {
		t.Fatalf("duplicate bare raw ID must not bind bare FindingChecks, got %+v", dupMap)
	}

	zero := 0
	enrichments := map[string]types.FindingEnrichment{
		"fnd:r1:rA:DEF-01#1": {
			FindingID:       "fnd:r1:rA:DEF-01#1",
			Summary:         "Ad-hoc probe only",
			Lineage:         types.FindingLineage{CanonicalID: "fnd:r1:rA:DEF-01#1", RawID: "DEF-01", ClaimLocation: "many.go:1-4"},
			ValidationState: types.ValidationPending, // ad-hoc real code line probe only!
		},
		"fnd:r1:rA:DEF-02#1": {
			FindingID:         "fnd:r1:rA:DEF-02#1",
			Summary:           "Boilerplate package demo claim",
			Lineage:           types.FindingLineage{CanonicalID: "fnd:r1:rA:DEF-02#1", RawID: "DEF-02", ClaimLocation: "many.go:1-4"},
			VerificationCheck: &types.FindingValidationCheck{FindingID: "fnd:r1:rA:DEF-02#1", ExpectedSubstring: "package demo"},
			ValidationState:   types.ValidationPending,
		},
		"fnd:r1:rA:DEF-FUNCDECL#1": {
			FindingID:         "fnd:r1:rA:DEF-FUNCDECL#1",
			Summary:           "RealBug fails validation",
			ClaimEvidence:     "many.go:2 RealBug declaration",
			Lineage:           types.FindingLineage{CanonicalID: "fnd:r1:rA:DEF-FUNCDECL#1", RawID: "DEF-FUNCDECL", ClaimLocation: "many.go:2-4"},
			VerificationCheck: &types.FindingValidationCheck{FindingID: "fnd:r1:rA:DEF-FUNCDECL#1", ExpectedSubstring: "func RealBug() bool {"},
			ValidationState:   types.ValidationPending,
		},
		"fnd:r1:rA:DEF-UNGROUNDED#1": {
			FindingID:         "fnd:r1:rA:DEF-UNGROUNDED#1",
			Summary:           "CSRF token header check missing",
			ClaimEvidence:     "many.go:2-4 omits X-CSRF-Token verification",
			Lineage:           types.FindingLineage{CanonicalID: "fnd:r1:rA:DEF-UNGROUNDED#1", RawID: "DEF-UNGROUNDED", ClaimLocation: "many.go:2-4"},
			VerificationCheck: &types.FindingValidationCheck{FindingID: "fnd:r1:rA:DEF-UNGROUNDED#1", ExpectedSubstring: `unrelatedPort := ":8080"`},
			ValidationState:   types.ValidationPending,
		},
		"fnd:baseline:bsl_1:GAP-01#1": {
			FindingID:         "fnd:baseline:bsl_1:GAP-01#1",
			Summary:           "Generic exit-0 check",
			Lineage:           types.FindingLineage{CanonicalID: "fnd:baseline:bsl_1:GAP-01#1", RawID: "GAP-01", OriginType: "baseline", ClaimLocation: "inline:baseline:GAP-01"},
			VerificationCheck: &types.FindingValidationCheck{FindingID: "fnd:baseline:bsl_1:GAP-01#1", CommandID: "ok_cmd", ExpectedExitCode: &zero},
			ValidationState:   types.ValidationPending,
		},
		"fnd:baseline:bsl_1:GAP-NONZERO#1": {
			FindingID:         "fnd:baseline:bsl_1:GAP-NONZERO#1",
			Summary:           "Generic nonzero check without expected_output",
			Lineage:           types.FindingLineage{CanonicalID: "fnd:baseline:bsl_1:GAP-NONZERO#1", RawID: "GAP-NONZERO", OriginType: "baseline", ClaimLocation: "inline:baseline:GAP-NONZERO"},
			VerificationCheck: &types.FindingValidationCheck{FindingID: "fnd:baseline:bsl_1:GAP-NONZERO#1", CommandID: "fail_cmd", ExpectNonZeroExit: true},
			ValidationState:   types.ValidationPending,
		},
		"fnd:baseline:bsl_1:GAP-02#1": {
			FindingID:         "fnd:baseline:bsl_1:GAP-02#1",
			Summary:           "Missing SECRET_FORBIDDEN_CHECK past 250 lines",
			Lineage:           types.FindingLineage{CanonicalID: "fnd:baseline:bsl_1:GAP-02#1", RawID: "GAP-02", OriginType: "baseline", ClaimLocation: "many.go"},
			VerificationCheck: &types.FindingValidationCheck{FindingID: "fnd:baseline:bsl_1:GAP-02#1", ForbiddenSubstring: "SECRET_FORBIDDEN_CHECK"},
			ValidationState:   types.ValidationPending,
		},
		"fnd:r1:rA:DEF-32K#1": {
			FindingID:         "fnd:r1:rA:DEF-32K#1",
			Summary:           "Missing SECRET_FORBIDDEN_CHECK past 32KB",
			Lineage:           types.FindingLineage{CanonicalID: "fnd:r1:rA:DEF-32K#1", RawID: "DEF-32K", ClaimLocation: "big.go"},
			VerificationCheck: &types.FindingValidationCheck{FindingID: "fnd:r1:rA:DEF-32K#1", ForbiddenSubstring: "SECRET_FORBIDDEN_CHECK"},
			ValidationState:   types.ValidationPending,
		},
		"fnd:r1:rA:DEF-LONGLINE#1": {
			FindingID:         "fnd:r1:rA:DEF-LONGLINE#1",
			Summary:           "Missing SECRET_FORBIDDEN_CHECK on >4096-byte line",
			Lineage:           types.FindingLineage{CanonicalID: "fnd:r1:rA:DEF-LONGLINE#1", RawID: "DEF-LONGLINE", ClaimLocation: "long.go:1-2"},
			VerificationCheck: &types.FindingValidationCheck{FindingID: "fnd:r1:rA:DEF-LONGLINE#1", ForbiddenSubstring: "SECRET_FORBIDDEN_CHECK"},
			ValidationState:   types.ValidationPending,
		},
	}
	for _, did := range dupIDs {
		enrichments[did] = dupMap[did]
	}

	targetIDs := append([]string{
		"fnd:r1:rA:DEF-01#1",
		"fnd:r1:rA:DEF-02#1",
		"fnd:r1:rA:DEF-FUNCDECL#1",
		"fnd:r1:rA:DEF-UNGROUNDED#1",
		"fnd:baseline:bsl_1:GAP-01#1",
		"fnd:baseline:bsl_1:GAP-NONZERO#1",
		"fnd:baseline:bsl_1:GAP-02#1",
		"fnd:r1:rA:DEF-32K#1",
		"fnd:r1:rA:DEF-LONGLINE#1",
	}, dupIDs...)

	res := collab.VerifyEvidenceRefs(ctx, collab.VerifyRequest{
		Sandbox:         sb,
		SnapshotSHA:     "snap-bench-neg",
		FindingIDs:      targetIDs,
		Enrichments:     enrichments,
		TrustedCommands: trusted,
		FindingChecks: []types.FindingValidationCheck{
			{FindingID: "fnd:r1:rA:DEF-01#1", ExpectedSubstring: "func RealBug() bool"},
			{FindingID: "fnd:baseline:bsl_1:GAP-01#1", CommandID: "ok_cmd", ExpectedExitCode: &zero},
		},
		Now: now,
	})

	gt := GroundTruth{
		Archetype: "neg_counterexamples",
		KnownDefects: []GroundTruthItem{
			{ID: "DEF-01", Class: types.ReqExplicit},
			{ID: "DEF-02", Class: types.ReqExplicit},
		},
		FunctionalBlindSpots: []GroundTruthItem{
			{ID: "GAP-01", Class: types.ReqImplied},
			{ID: "GAP-02", Class: types.ReqImplied},
		},
	}

	var observed []ObservedFinding
	for _, cid := range targetIDs {
		enr := res.UpdatedEnrichments[cid]
		if enr.ValidationState == types.ValidationConfirmed {
			t.Fatalf("%s MUST NOT confirm, got %+v", cid, enr)
		}
		if collab.HasClaimVerifiedEvidence(cid, res.UpdatedEnrichments, res.NewEvidence) {
			t.Fatalf("%s MUST earn ZERO ClaimVerified credit", cid)
		}
		// Tampering ValidationState to CONFIRMED must fail ReplayAuditState.
		tampered := map[string]types.FindingEnrichment{cid: enr}
		tEnr := tampered[cid]
		tEnr.ValidationState = types.ValidationConfirmed
		tampered[cid] = tEnr
		if rep := collab.ReplayAuditState(collab.ReplayInput{AuditID: "aud_neg_bench", Enrichments: tampered, Evidence: res.NewEvidence}); rep.Verified {
			t.Fatalf("%s tampered CONFIRMED was not rejected by ReplayAuditState", cid)
		}

		// Score using Config C's exact confirmation gate.
		hasServerEv := enr.ValidationState == types.ValidationConfirmed &&
			collab.HasClaimVerifiedEvidence(cid, res.UpdatedEnrichments, res.NewEvidence) &&
			hasLinkedFindingCheckProof(enr, res.NewEvidence)
		if enr.Lineage.RawID == "DEF-01" || enr.Lineage.RawID == "DEF-02" || enr.Lineage.RawID == "GAP-01" || enr.Lineage.RawID == "GAP-02" {
			observed = append(observed, ObservedFinding{
				CanonicalID:       cid,
				TargetID:          enr.Lineage.RawID,
				Origin:            enr.Lineage.OriginType,
				RequirementClass:  gtClassFor(enr.Lineage.RawID),
				Validated:         hasServerEv,
				HasServerEvidence: hasServerEv,
				ValidationState:   enr.ValidationState,
			})
		}
	}

	metrics := ScoreArchetypeRun(gt, ArchetypeRunInput{
		Archetype:  gt.Archetype,
		ConfigName: "Config C (Negative Counterexamples)",
		Findings:   observed,
	})
	if metrics.ServerEvidenceFindings != 0 || metrics.EvidencePrecision != 0 {
		t.Fatalf("expected ZERO confirmation credit in benchmark scoring, got ServerEvidenceFindings=%d EvidencePrecision=%.3f",
			metrics.ServerEvidenceFindings, metrics.EvidencePrecision)
	}
	gate := EvaluateReleaseGate(BenchmarkReport{
		PerArchetype: []ArchetypeComparison{{Archetype: gt.Archetype, ConfigC: metrics}},
		ConfigC:      metrics,
	})
	if gate.Passed {
		t.Fatalf("expected counterexample run with 0 ClaimVerified evidence to FAIL EvaluateReleaseGate")
	}
}

func gtClassFor(rawID string) types.RequirementClass {
	if strings.HasPrefix(rawID, "DEF") {
		return types.ReqExplicit
	}
	return types.ReqImplied
}

func TestHelperEvalOKCommand(t *testing.T) {
	if os.Getenv("GO_WANT_EVAL_OK_HELPER") != "1" {
		return
	}
	fmt.Println("generic pass")
	os.Exit(0)
}

func TestHelperEvalFailCommand(t *testing.T) {
	if os.Getenv("GO_WANT_EVAL_FAIL_HELPER") != "1" {
		return
	}
	fmt.Println("generic non-zero failure")
	os.Exit(2)
}
