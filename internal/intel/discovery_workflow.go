package intel

import (
	"fmt"
	"strings"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

func workflowGapPerspective(kind types.BusinessWorkflowGapKind) types.DiscoveryPerspective {
	switch kind {
	case types.WorkflowGapMissingStateTransition, types.WorkflowGapInconsistentBusinessRule:
		return types.PerspectiveFunctionalCompleteness
	case types.WorkflowGapIncompleteFailureHandling,
		types.WorkflowGapMissingIdempotency,
		types.WorkflowGapPartialTransactionFailure,
		types.WorkflowGapRetryRecoveryGap,
		types.WorkflowGapOperationRaceCondition:
		return types.PerspectiveReliability
	default:
		return types.PerspectiveArchitecture
	}
}

func workflowGapClassification(gap types.BusinessWorkflowGap) types.DiscoveryClassification {
	switch gap.Kind {
	case types.WorkflowGapMissingStateTransition:
		return types.DiscoveryRequiredOmission
	case types.WorkflowGapIncompleteFailureHandling:
		if gap.EpistemicTier == types.EpistemicConfirmed {
			return types.DiscoveryConfirmedDefect
		}
		if gap.EpistemicTier == types.EpistemicStronglySupported {
			return types.DiscoveryStronglySupportedOpportunity
		}
		return types.DiscoveryInferredOpportunity
	default:
		if gap.EpistemicTier == types.EpistemicConfirmed || gap.EpistemicTier == types.EpistemicStronglySupported {
			return types.DiscoveryStronglySupportedOpportunity
		}
		return types.DiscoveryInferredOpportunity
	}
}

func workflowGapScores(gap types.BusinessWorkflowGap) (userVal, engImpact, implCost, techRisk int, conf float64) {
	switch gap.Kind {
	case types.WorkflowGapIncompleteFailureHandling, types.WorkflowGapPartialTransactionFailure, types.WorkflowGapOperationRaceCondition:
		userVal, engImpact, implCost, techRisk, conf = 4, 5, 2, 2, 0.88
	case types.WorkflowGapMissingIdempotency:
		userVal, engImpact, implCost, techRisk, conf = 4, 4, 2, 1, 0.85
	case types.WorkflowGapMissingStateTransition, types.WorkflowGapInconsistentBusinessRule:
		userVal, engImpact, implCost, techRisk, conf = 4, 4, 2, 1, 0.82
	case types.WorkflowGapRetryRecoveryGap:
		userVal, engImpact, implCost, techRisk, conf = 3, 4, 1, 1, 0.80
	default:
		userVal, engImpact, implCost, techRisk, conf = 3, 3, 2, 2, 0.70
	}
	if gap.EpistemicTier == types.EpistemicConfirmed {
		conf = 0.92
	} else if gap.EpistemicTier == types.EpistemicInferred && conf > 0.78 {
		conf = 0.75
	}
	return
}

func workflowGapsToDiscoveryOpportunities(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	wfMap *types.BusinessWorkflowMap,
	perspSet map[types.DiscoveryPerspective]bool,
) []types.DiscoveryOpportunity {
	if sb == nil || g == nil || wfMap == nil || len(wfMap.Gaps) == 0 {
		return nil
	}
	var out []types.DiscoveryOpportunity
	for _, gap := range wfMap.Gaps {
		persp := workflowGapPerspective(gap.Kind)
		if len(perspSet) > 0 && !perspSet[persp] {
			continue
		}
		var safeRefs []string
		for _, rawRef := range gap.EvidenceRefs {
			if norm, err := discNormalizeEvidenceRef(sb, g, rawRef); err == nil && norm != "" {
				safeRefs = append(safeRefs, norm)
			}
		}
		if len(safeRefs) == 0 {
			continue
		}

		// INV-13: preserve epistemic tier bounds on converted opportunities.
		tier := gap.EpistemicTier
		if !tier.IsValid() {
			tier = types.EpistemicInferred
		}

		cls := workflowGapClassification(gap)
		userVal, engImpact, implCost, techRisk, conf := workflowGapScores(gap)
		fix := strings.TrimSpace(gap.RecommendedFix)
		if fix == "" {
			fix = "Address the workflow gap and add regression tests covering the failure/transition path."
		}
		affectedWF := "Business workflow execution"
		if gap.Entity != "" {
			affectedWF = fmt.Sprintf("Business workflow lifecycle for entity %s", gap.Entity)
		}

		out = append(out, types.DiscoveryOpportunity{
			ID:                      fmt.Sprintf("disc:workflow:%s:%s", gap.Kind, types.SHA256Hex([]byte(gap.ID))[:10]),
			Title:                   gap.Title,
			Perspective:             persp,
			Classification:          cls,
			SourceKind:              "static_analysis",
			EpistemicTier:           tier,
			WhatIsMissing:           gap.Title,
			WhyItMatters:            fmt.Sprintf("Business workflow gap (%s) risks inconsistent domain state, lost operations, or partial failure.", gap.Kind),
			AffectedWorkflow:        affectedWF,
			EvidenceRefs:            safeRefs,
			ConsequenceIfUnresolved: "Concurrent requests, transient faults, or unguarded state changes can leave business entities in an inconsistent state.",
			RecommendedSolution:     fix,
			EstimatedCost:           "Low-Medium (0.5-1 day including failure-mode and state-transition tests).",
			ExpectedBenefit:         "Strengthens end-to-end business workflow correctness, failure recovery, and auditability.",
			UserValue:               userVal,
			EngineeringImpact:       engImpact,
			ImplementationCost:      implCost,
			TechnicalRisk:           techRisk,
			Confidence:              conf,
		})
	}
	return out
}

func discBusinessWorkflowOpportunities(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	opts DiscoverOptions,
	perspSet map[types.DiscoveryPerspective]bool,
	existingRaw []types.DiscoveryOpportunity,
) []types.DiscoveryOpportunity {
	if sb == nil || g == nil {
		return nil
	}
	needWF := len(perspSet) == 0 ||
		perspSet[types.PerspectiveFunctionalCompleteness] ||
		perspSet[types.PerspectiveReliability] ||
		perspSet[types.PerspectiveArchitecture] ||
		perspSet[types.PerspectiveUserExperience]
	if !needWF {
		return nil
	}

	wfMap := AnalyzeBusinessWorkflows(sb, g, opts.FocusPaths)
	candidates := workflowGapsToDiscoveryOpportunities(sb, g, wfMap, perspSet)
	if len(candidates) == 0 {
		return nil
	}

	// Avoid emitting duplicate reliability alerts on the exact same file:line already flagged
	// by discDeepCodeSignals (ignored_err / empty_catch).
	existingCitations := make(map[string]bool, len(existingRaw))
	for _, opp := range existingRaw {
		lowID := strings.ToLower(opp.ID)
		if strings.Contains(lowID, "ignored_err") || strings.Contains(lowID, "empty_catch") {
			for _, ref := range opp.EvidenceRefs {
				existingCitations[strings.TrimSpace(ref)] = true
			}
		}
	}

	out := make([]types.DiscoveryOpportunity, 0, len(candidates))
	for _, cand := range candidates {
		if strings.Contains(cand.ID, string(types.WorkflowGapIncompleteFailureHandling)) {
			dup := false
			for _, ref := range cand.EvidenceRefs {
				if existingCitations[strings.TrimSpace(ref)] {
					dup = true
					break
				}
			}
			if dup {
				continue
			}
		}
		out = append(out, cand)
	}
	return out
}
