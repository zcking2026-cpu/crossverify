package eval

import (
	"strings"

	"crossverify/internal/types"
)

// ScoreArchetypeRun scores a single archetype execution under strict target_id deduplication:
// at most 1 credit is awarded per unique known_defect or functional_blind_spot regardless of
// how many models or canonical findings report it.
func ScoreArchetypeRun(gt GroundTruth, in ArchetypeRunInput) ConfigRunMetrics {
	defectByID := make(map[string]GroundTruthItem, len(gt.KnownDefects))
	for _, d := range gt.KnownDefects {
		if id := strings.TrimSpace(d.ID); id != "" {
			defectByID[id] = d
		}
	}
	gapByID := make(map[string]GroundTruthItem, len(gt.FunctionalBlindSpots))
	for _, g := range gt.FunctionalBlindSpots {
		if id := strings.TrimSpace(g.ID); id != "" {
			gapByID[id] = g
		}
	}
	optByID := make(map[string]GroundTruthItem, len(gt.OptionalOpportunities))
	for _, o := range gt.OptionalOpportunities {
		if id := strings.TrimSpace(o.ID); id != "" {
			optByID[id] = o
		}
	}
	trapByID := make(map[string]GroundTruthItem, len(gt.FalsePositiveTraps))
	for _, tr := range gt.FalsePositiveTraps {
		if id := strings.TrimSpace(tr.ID); id != "" {
			trapByID[id] = tr
		}
	}

	matchedDefects := map[string]bool{}
	matchedGaps := map[string]bool{}
	matchedOpts := map[string]bool{}
	matchedFixed := map[string]bool{}
	triggeredTraps := map[string]bool{}

	classByTarget := map[string]types.RequirementClass{}
	originByTarget := map[string]string{}
	expectedClassByTarget := map[string]types.RequirementClass{}

	fpCount := 0
	serverEvCount := 0
	regressions := in.Regressions

	for _, f := range in.Findings {
		if f.Regressed {
			regressions++
		}
		if f.HasServerEvidence {
			serverEvCount++
		}

		targetID := strings.TrimSpace(f.TargetID)
		_, isTrapTarget := trapByID[targetID]
		if f.IsTrapTriggered || isTrapTarget {
			trapKey := targetID
			if trapKey == "" {
				trapKey = strings.TrimSpace(f.CanonicalID)
			}
			if trapKey != "" {
				triggeredTraps[trapKey] = true
			}
			fpCount++
			continue
		}

		if f.IsFalsePositive {
			fpCount++
			continue
		}

		if item, ok := defectByID[targetID]; ok {
			matchedDefects[targetID] = true
			if f.Fixed {
				matchedFixed[targetID] = true
			}
			recordTargetClass(targetID, item.Class, f, classByTarget, originByTarget, expectedClassByTarget)
			continue
		}

		if item, ok := gapByID[targetID]; ok {
			matchedGaps[targetID] = true
			if f.Fixed {
				matchedFixed[targetID] = true
			}
			recordTargetClass(targetID, item.Class, f, classByTarget, originByTarget, expectedClassByTarget)
			continue
		}

		if item, ok := optByID[targetID]; ok {
			matchedOpts[targetID] = true
			expClass := item.Class
			if expClass == "" {
				expClass = types.ReqOptional
			}
			recordTargetClass(targetID, expClass, f, classByTarget, originByTarget, expectedClassByTarget)
			continue
		}

		// Any finding that does not map to a real ground-truth item is treated as a false positive.
		fpCount++
	}

	accurateClass := 0
	for tid, exp := range expectedClassByTarget {
		if obs, ok := classByTarget[tid]; ok && obs == exp {
			accurateClass++
		}
	}

	arch := strings.TrimSpace(in.Archetype)
	if arch == "" {
		arch = strings.TrimSpace(gt.Archetype)
	}

	m := ConfigRunMetrics{
		ConfigName:                  strings.TrimSpace(in.ConfigName),
		Archetype:                   arch,
		KnownDefectsTotal:           len(defectByID),
		TPUniqueDefects:             len(matchedDefects),
		FunctionalGapsTotal:         len(gapByID),
		TPUniqueBlindSpots:          len(matchedGaps),
		OptionalTotal:               len(optByID),
		TPUniqueOptional:            len(matchedOpts),
		FalsePositives:              fpCount,
		FalsePositiveTrapsTriggered: len(triggeredTraps),
		ActiveFindingsCount:         len(in.Findings),
		ServerEvidenceFindings:      serverEvCount,
		ClassifiedFindings:          len(expectedClassByTarget),
		AccurateClassifications:     accurateClass,
		TasksTotal:                  in.TasksTotal,
		TasksVerified:               in.TasksVerified,
		VerifiedFixes:               len(matchedFixed),
		Regressions:                 regressions,
		TotalCostUSD:                in.TotalCostUSD,
		TimeToVerifiedImprovementMs: in.DurationMs,
	}
	computeDerivedRates(&m)
	return m
}

func recordTargetClass(
	targetID string,
	expected types.RequirementClass,
	f ObservedFinding,
	classByTarget map[string]types.RequirementClass,
	originByTarget map[string]string,
	expectedClassByTarget map[string]types.RequirementClass,
) {
	expectedClassByTarget[targetID] = expected
	prevOrigin, seen := originByTarget[targetID]
	// Baseline is the authoritative pre-rationale requirement classifier; prefer it over
	// reviewer default classifications when multiple findings target the same ground-truth item.
	if !seen || (prevOrigin != "baseline" && strings.EqualFold(strings.TrimSpace(f.Origin), "baseline")) {
		classByTarget[targetID] = f.RequirementClass
		originByTarget[targetID] = strings.ToLower(strings.TrimSpace(f.Origin))
	}
}

// AggregateMetrics combines per-archetype ConfigRunMetrics by summing underlying
// counts and recomputing pooled micro-averaged recall, precision, and utility metrics.
func AggregateMetrics(items []ConfigRunMetrics) ConfigRunMetrics {
	var agg ConfigRunMetrics
	for _, it := range items {
		if agg.ConfigName == "" && it.ConfigName != "" {
			agg.ConfigName = it.ConfigName
		}
		agg.KnownDefectsTotal += it.KnownDefectsTotal
		agg.TPUniqueDefects += it.TPUniqueDefects
		agg.FunctionalGapsTotal += it.FunctionalGapsTotal
		agg.TPUniqueBlindSpots += it.TPUniqueBlindSpots
		agg.OptionalTotal += it.OptionalTotal
		agg.TPUniqueOptional += it.TPUniqueOptional
		agg.FalsePositives += it.FalsePositives
		agg.FalsePositiveTrapsTriggered += it.FalsePositiveTrapsTriggered
		agg.ActiveFindingsCount += it.ActiveFindingsCount
		agg.ServerEvidenceFindings += it.ServerEvidenceFindings
		agg.ClassifiedFindings += it.ClassifiedFindings
		agg.AccurateClassifications += it.AccurateClassifications
		agg.TasksTotal += it.TasksTotal
		agg.TasksVerified += it.TasksVerified
		agg.VerifiedFixes += it.VerifiedFixes
		agg.Regressions += it.Regressions
		agg.TotalCostUSD += it.TotalCostUSD
		agg.TimeToVerifiedImprovementMs += it.TimeToVerifiedImprovementMs
	}
	computeDerivedRates(&agg)
	return agg
}

func computeDerivedRates(m *ConfigRunMetrics) {
	if m.KnownDefectsTotal > 0 {
		m.UniqueKnownDefectRecall = float64(m.TPUniqueDefects) / float64(m.KnownDefectsTotal)
	}
	if m.FunctionalGapsTotal > 0 {
		m.UniqueFunctionalGapRecall = float64(m.TPUniqueBlindSpots) / float64(m.FunctionalGapsTotal)
	}

	tpBlocking := m.TPUniqueDefects + m.TPUniqueBlindSpots
	precisionDenom := tpBlocking + m.FalsePositives
	if precisionDenom > 0 {
		m.ConfirmedFindingPrecision = float64(tpBlocking) / float64(precisionDenom)
		m.FalsePositiveRate = float64(m.FalsePositives) / float64(precisionDenom)
	}

	if m.ActiveFindingsCount > 0 {
		m.EvidencePrecision = float64(m.ServerEvidenceFindings) / float64(m.ActiveFindingsCount)
	}
	// ScoreArchetypeRun already includes false-positive traps and unmatched findings inside
	// m.FalsePositives, so m.ActiveFindingsCount - uniqueGTMatched - m.FalsePositives isolates
	// redundant duplicate emissions hitting already-matched ground-truth targets.
	uniqueGTMatched := m.TPUniqueDefects + m.TPUniqueBlindSpots + m.TPUniqueOptional
	dupCount := m.ActiveFindingsCount - uniqueGTMatched - m.FalsePositives
	if dupCount < 0 {
		dupCount = 0
	}
	m.DuplicateFindingCount = dupCount
	if m.ActiveFindingsCount > 0 {
		m.DuplicateFindingRate = float64(dupCount) / float64(m.ActiveFindingsCount)
	} else {
		m.DuplicateFindingRate = 0
	}
	if m.ClassifiedFindings > 0 {
		m.RequirementClassAccuracy = float64(m.AccurateClassifications) / float64(m.ClassifiedFindings)
	}

	if m.VerifiedFixes > 0 {
		denom := tpBlocking
		if m.TasksTotal > denom {
			denom = m.TasksTotal
		}
		if denom > 0 {
			m.VerifiedImprovementRate = float64(m.VerifiedFixes) / float64(denom)
		}
	} else if m.TasksTotal > 0 {
		m.VerifiedImprovementRate = float64(m.TasksVerified) / float64(m.TasksTotal)
	}

	if m.Regressions > 0 {
		regDenom := m.TasksTotal
		if tpBlocking > regDenom {
			regDenom = tpBlocking
		}
		if regDenom < 1 {
			regDenom = 1
		}
		m.RegressionRate = float64(m.Regressions) / float64(regDenom)
	}

	if tpBlocking > 0 {
		m.CostPerConfirmedFinding = m.TotalCostUSD / float64(tpBlocking)
	}

	m.NetUtilityScore = (2*m.TPUniqueBlindSpots + 2*m.TPUniqueDefects) - (3*m.FalsePositives + 5*m.FalsePositiveTrapsTriggered)
}
