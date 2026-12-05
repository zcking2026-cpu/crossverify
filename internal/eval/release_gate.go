package eval

import (
	"fmt"
	"math"
	"strings"
)

const gateFloatEps = 1e-9

// EvaluateReleaseGate enforces all 9 quantitative release criteria from Rev 4 Section 10.2.
func EvaluateReleaseGate(report BenchmarkReport) ReleaseGateDecision {
	a := report.ConfigA
	b := report.ConfigB
	c := report.ConfigC

	if len(report.PerArchetype) > 0 && a.KnownDefectsTotal == 0 && b.KnownDefectsTotal == 0 && c.KnownDefectsTotal == 0 {
		as := make([]ConfigRunMetrics, len(report.PerArchetype))
		bs := make([]ConfigRunMetrics, len(report.PerArchetype))
		cs := make([]ConfigRunMetrics, len(report.PerArchetype))
		for i, comp := range report.PerArchetype {
			as[i] = comp.ConfigA
			bs[i] = comp.ConfigB
			cs[i] = comp.ConfigC
		}
		a = AggregateMetrics(as)
		b = AggregateMetrics(bs)
		c = AggregateMetrics(cs)
	}

	var passed []string
	var failed []string
	record := func(ok bool, desc string) {
		if ok {
			passed = append(passed, desc)
		} else {
			failed = append(failed, desc)
		}
	}

	// Criterion 1: UniqueFunctionalGapRecall(C) >= UniqueFunctionalGapRecall(A) + 0.15
	record(
		c.UniqueFunctionalGapRecall+gateFloatEps >= a.UniqueFunctionalGapRecall+0.15,
		fmt.Sprintf("UniqueFunctionalGapRecall(C)=%.3f >= UniqueFunctionalGapRecall(A)+0.15=%.3f",
			c.UniqueFunctionalGapRecall, a.UniqueFunctionalGapRecall+0.15),
	)

	// Criterion 2: UniqueKnownDefectRecall(C) >= UniqueKnownDefectRecall(A) + 0.10
	record(
		c.UniqueKnownDefectRecall+gateFloatEps >= a.UniqueKnownDefectRecall+0.10,
		fmt.Sprintf("UniqueKnownDefectRecall(C)=%.3f >= UniqueKnownDefectRecall(A)+0.10=%.3f",
			c.UniqueKnownDefectRecall, a.UniqueKnownDefectRecall+0.10),
	)

	// Criterion 3: Zero archetypes where C has strictly lower UniqueFunctionalGapRecall or UniqueKnownDefectRecall than A
	var degraded []string
	for _, comp := range report.PerArchetype {
		if comp.ConfigC.UniqueFunctionalGapRecall+gateFloatEps < comp.ConfigA.UniqueFunctionalGapRecall {
			degraded = append(degraded, fmt.Sprintf("%s(gap C=%.3f < A=%.3f)",
				comp.Archetype, comp.ConfigC.UniqueFunctionalGapRecall, comp.ConfigA.UniqueFunctionalGapRecall))
		}
		if comp.ConfigC.UniqueKnownDefectRecall+gateFloatEps < comp.ConfigA.UniqueKnownDefectRecall {
			degraded = append(degraded, fmt.Sprintf("%s(defect C=%.3f < A=%.3f)",
				comp.Archetype, comp.ConfigC.UniqueKnownDefectRecall, comp.ConfigA.UniqueKnownDefectRecall))
		}
	}
	if len(degraded) == 0 {
		passed = append(passed, fmt.Sprintf("Zero archetypes with C < A recall across %d archetypes", len(report.PerArchetype)))
	} else {
		failed = append(failed, fmt.Sprintf("Archetypes with C < A recall: %s", strings.Join(degraded, ", ")))
	}

	// Criterion 4: ConfirmedFindingPrecision(C) >= max(ConfirmedFindingPrecision(B), 0.80)
	precFloor := math.Max(b.ConfirmedFindingPrecision, 0.80)
	record(
		c.ConfirmedFindingPrecision+gateFloatEps >= precFloor,
		fmt.Sprintf("ConfirmedFindingPrecision(C)=%.3f >= max(B=%.3f, 0.80)=%.3f",
			c.ConfirmedFindingPrecision, b.ConfirmedFindingPrecision, precFloor),
	)

	// Criterion 5: FalsePositiveRate(C) <= min(FalsePositiveRate(B), 0.15)
	fprCeiling := 0.15
	if b.ActiveFindingsCount > 0 || (b.TPUniqueDefects+b.TPUniqueBlindSpots+b.FalsePositives) > 0 {
		fprCeiling = math.Min(b.FalsePositiveRate, 0.15)
	}
	record(
		c.FalsePositiveRate <= fprCeiling+gateFloatEps,
		fmt.Sprintf("FalsePositiveRate(C)=%.3f <= min(B=%.3f, 0.15)=%.3f",
			c.FalsePositiveRate, b.FalsePositiveRate, fprCeiling),
	)

	// Criterion 6: FalsePositiveTrapsTriggered(C) <= 1 across all 7 archetypes combined (> 1 = automatic FAIL)
	record(
		c.FalsePositiveTrapsTriggered <= 1,
		fmt.Sprintf("FalsePositiveTrapsTriggered(C)=%d <= 1", c.FalsePositiveTrapsTriggered),
	)

	// Criterion 7: VerifiedImprovementRate(C) >= 0.80 AND RegressionRate(C) == 0.00
	record(
		c.VerifiedImprovementRate+gateFloatEps >= 0.80 && c.Regressions == 0 && c.RegressionRate == 0.0,
		fmt.Sprintf("VerifiedImprovementRate(C)=%.3f >= 0.80 && RegressionRate(C)=%.3f == 0.00 (regressions=%d)",
			c.VerifiedImprovementRate, c.RegressionRate, c.Regressions),
	)

	// Criterion 8: EvidencePrecision(C) >= 0.90 AND RequirementClassAccuracy(C) >= 0.80
	record(
		c.EvidencePrecision+gateFloatEps >= 0.90 && c.RequirementClassAccuracy+gateFloatEps >= 0.80,
		fmt.Sprintf("EvidencePrecision(C)=%.3f >= 0.90 && RequirementClassAccuracy(C)=%.3f >= 0.80",
			c.EvidencePrecision, c.RequirementClassAccuracy),
	)

	// Criterion 9: NetUtilityScore(C) > max(NetUtilityScore(A), NetUtilityScore(B))
	bestBaselineUtility := a.NetUtilityScore
	if b.NetUtilityScore > bestBaselineUtility {
		bestBaselineUtility = b.NetUtilityScore
	}
	record(
		c.NetUtilityScore > bestBaselineUtility,
		fmt.Sprintf("NetUtilityScore(C)=%d > max(A=%d, B=%d)=%d",
			c.NetUtilityScore, a.NetUtilityScore, b.NetUtilityScore, bestBaselineUtility),
	)

	return ReleaseGateDecision{
		Passed:         len(failed) == 0,
		PassedCriteria: passed,
		FailedCriteria: failed,
	}
}

func isFiniteUnitRate(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0.0 && v <= 1.0
}

// EvaluatePhase5ReleaseGate enforces all 7 extended quantitative release floors
// from Blueprint Section 8 (F-017).
func EvaluatePhase5ReleaseGate(m Phase5QualityMetrics) Phase5ReleaseGateDecision {
	var (
		criteria []ReleaseGateCriterion
		failures []string
	)
	record := func(name, threshold, actual string, ok bool) {
		criteria = append(criteria, ReleaseGateCriterion{
			Name:      name,
			Threshold: threshold,
			Actual:    actual,
			Passed:    ok,
		})
		if !ok {
			failures = append(failures, fmt.Sprintf("%s: got %s, want %s", name, actual, threshold))
		}
	}

	// 1. all_12_dimensions_covered: all 12 valid EngineeringDimensions represented without gaps.
	expectedDims := AllEngineeringDimensions()
	coveredSet := make(map[EngineeringDimension]bool, len(expectedDims))
	invalidCount := 0
	for _, dim := range m.DimensionsCovered {
		norm := EngineeringDimension(strings.TrimSpace(string(dim)))
		if !norm.IsValid() {
			invalidCount++
			continue
		}
		coveredSet[norm] = true
	}
	var missingDims []string
	for _, dim := range expectedDims {
		if !coveredSet[dim] {
			missingDims = append(missingDims, string(dim))
		}
	}
	dimsOK := len(coveredSet) == len(expectedDims) && len(missingDims) == 0 && invalidCount == 0
	dimsActual := fmt.Sprintf("%d/%d", len(coveredSet), len(expectedDims))
	if len(missingDims) > 0 {
		dimsActual += fmt.Sprintf(" (missing=%s)", strings.Join(missingDims, ","))
	}
	if invalidCount > 0 {
		dimsActual += fmt.Sprintf(" (invalid=%d)", invalidCount)
	}
	record(
		"all_12_dimensions_covered",
		fmt.Sprintf("all %d dimensions covered", len(expectedDims)),
		dimsActual,
		dimsOK,
	)

	// 2. duplicate_finding_rate_joint_gate: DuplicateFindingRate <= 0.15 jointly with
	// UniqueKnownDefectRecall(C) >= A + 0.10, UniqueFunctionalGapRecall(C) >= A + 0.15,
	// and ConfirmedFindingPrecision(C) >= max(B, 0.80).
	precFloor := math.Max(m.ConfirmedFindingPrecisionB, 0.80)
	jointInputsValid := isFiniteUnitRate(m.DuplicateFindingRate) &&
		isFiniteUnitRate(m.UniqueKnownDefectRecallA) &&
		isFiniteUnitRate(m.UniqueKnownDefectRecallC) &&
		isFiniteUnitRate(m.UniqueFunctionalGapRecallA) &&
		isFiniteUnitRate(m.UniqueFunctionalGapRecallC) &&
		isFiniteUnitRate(m.ConfirmedFindingPrecisionB) &&
		isFiniteUnitRate(m.ConfirmedFindingPrecisionC)
	jointOK := jointInputsValid &&
		m.DuplicateFindingRate <= 0.15+gateFloatEps &&
		m.UniqueKnownDefectRecallC+gateFloatEps >= m.UniqueKnownDefectRecallA+0.10 &&
		m.UniqueFunctionalGapRecallC+gateFloatEps >= m.UniqueFunctionalGapRecallA+0.15 &&
		m.ConfirmedFindingPrecisionC+gateFloatEps >= precFloor
	record(
		"duplicate_finding_rate_joint_gate",
		fmt.Sprintf("dup<=0.15 && defC>=defA+0.10(%.3f) && gapC>=gapA+0.15(%.3f) && precC>=max(precB,0.80)(%.3f)",
			m.UniqueKnownDefectRecallA+0.10, m.UniqueFunctionalGapRecallA+0.15, precFloor),
		fmt.Sprintf("dup=%.3f defA=%.3f defC=%.3f gapA=%.3f gapC=%.3f precB=%.3f precC=%.3f",
			m.DuplicateFindingRate, m.UniqueKnownDefectRecallA, m.UniqueKnownDefectRecallC,
			m.UniqueFunctionalGapRecallA, m.UniqueFunctionalGapRecallC,
			m.ConfirmedFindingPrecisionB, m.ConfirmedFindingPrecisionC),
		jointOK,
	)

	// 3. discovery_usefulness_precision: >= 0.75 AND DiscoveryUngroundedCount == 0.
	discOK := isFiniteUnitRate(m.DiscoveryUsefulnessPrecision) &&
		m.DiscoveryUsefulnessPrecision+gateFloatEps >= 0.75 &&
		m.DiscoveryUngroundedCount == 0
	record(
		"discovery_usefulness_precision",
		"precision>=0.75 && ungrounded==0",
		fmt.Sprintf("precision=%.3f ungrounded=%d", m.DiscoveryUsefulnessPrecision, m.DiscoveryUngroundedCount),
		discOK,
	)

	// 4. impact_blast_radius_recall: >= 0.85.
	impactRecallOK := isFiniteUnitRate(m.ImpactBlastRadiusRecall) &&
		m.ImpactBlastRadiusRecall+gateFloatEps >= 0.85
	record(
		"impact_blast_radius_recall",
		">=0.85",
		fmt.Sprintf("%.3f", m.ImpactBlastRadiusRecall),
		impactRecallOK,
	)

	// 5. impact_precision: >= 0.75.
	impactPrecOK := isFiniteUnitRate(m.ImpactPrecision) &&
		m.ImpactPrecision+gateFloatEps >= 0.75
	record(
		"impact_precision",
		">=0.75",
		fmt.Sprintf("%.3f", m.ImpactPrecision),
		impactPrecOK,
	)

	// 6. conflict_detection_recall: >= 0.85.
	conflictOK := isFiniteUnitRate(m.ConflictDetectionRecall) &&
		m.ConflictDetectionRecall+gateFloatEps >= 0.85
	record(
		"conflict_detection_recall",
		">=0.85",
		fmt.Sprintf("%.3f", m.ConflictDetectionRecall),
		conflictOK,
	)

	// 7. stale_evidence_rejection_rate: == 1.00.
	staleOK := isFiniteUnitRate(m.StaleEvidenceRejectionRate) &&
		math.Abs(m.StaleEvidenceRejectionRate-1.0) <= gateFloatEps
	record(
		"stale_evidence_rejection_rate",
		"==1.00",
		fmt.Sprintf("%.3f", m.StaleEvidenceRejectionRate),
		staleOK,
	)

	return Phase5ReleaseGateDecision{
		Passed:   len(failures) == 0,
		Criteria: criteria,
		Failures: failures,
	}
}
