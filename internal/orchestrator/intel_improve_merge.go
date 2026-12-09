package orchestrator

import (
	"math"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"crossverify/internal/intel"
	"crossverify/internal/pathutil"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

// mergeAndFinalizeImprovementItems merges base static ImprovementReport items with extra
// grounded items (such as baseline drift items or F-015 validated Deep Mode proposals),
// filters against FocusPaths and decision feedback memory, enforces 9 fields and canonical
// 4-bucket ordering, and recomputes RankingSummary and SuggestedTasks.
func mergeAndFinalizeImprovementItems(
	sb *sandbox.Sandbox,
	rep types.ImprovementReport,
	extra []types.ImprovementItem,
	opts intel.ImproveOptions,
) types.ImprovementReport {
	out := rep
	out.ReadOnly = true
	out.AdvisoryOnly = true

	maxItems := opts.MaxItems
	if maxItems <= 0 {
		maxItems = 20
	}
	if maxItems > 100 {
		maxItems = 100
	}

	if opts.FocusPaths != nil && len(opts.FocusPaths) == 0 {
		out.Items = []types.ImprovementItem{}
		out.SuggestedTasks = nil
		var baseFiltered []types.FilteredOpportunityDecision
		if out.RankingSummary != nil {
			baseFiltered = out.RankingSummary.FilteredOpportunities
		}
		mergedFiltered := intel.MergeFilteredOpportunityDecisions(out.FilteredOpportunities, baseFiltered)
		out.FilteredOpportunities = types.CloneFilteredOpportunityDecisions(mergedFiltered)
		prunedCount := 0
		if out.RankingSummary != nil {
			prunedCount = out.RankingSummary.PrunedLowValueCount
		}
		out.RankingSummary = buildDeepImprovementRankingSummaryWithFiltered(out.Items, prunedCount, mergedFiltered)
		const emptyFocusWarn = "explicit empty focus_paths specified; skipped full-repository scan and returned empty scoped items."
		hasWarn := false
		for _, w := range out.Warnings {
			if w == emptyFocusWarn {
				hasWarn = true
				break
			}
		}
		if !hasWarn {
			out.Warnings = append(out.Warnings, emptyFocusWarn)
		}
		return out
	}

	var baseSummaryFiltered []types.FilteredOpportunityDecision
	if out.RankingSummary != nil {
		baseSummaryFiltered = out.RankingSummary.FilteredOpportunities
	}
	filteredAll := intel.MergeFilteredOpportunityDecisions(out.FilteredOpportunities, baseSummaryFiltered)

	safeFocus := normalizeDeepFocusPaths(sb, opts.FocusPaths)
	filteredExtra := make([]types.ImprovementItem, 0, len(extra))
	var extraOppsForFeedback []types.DiscoveryOpportunity
	extraByOppID := make(map[string]types.ImprovementItem, len(extra))

	for _, it := range extra {
		if len(safeFocus) > 0 && !improvementItemMatchesFocus(it, safeFocus) {
			continue
		}
		intel.EnsureImprovementItemTenDimensions(nil, &it)
		opp := discoveryOppFromImprovementItem(it)
		if strings.TrimSpace(it.Disposition) == "" {
			evalOpp, filtDec := intel.EvaluateOpportunityJudgment(nil, opp)
			opp = evalOpp
			applyJudgmentFromOppToItem(&it, evalOpp)
			if filtDec != nil {
				filteredAll = append(filteredAll, *filtDec)
			}
		} else if strings.EqualFold(it.Disposition, "rejected") || strings.EqualFold(it.Disposition, "deferred") {
			reason := strings.TrimSpace(it.DispositionReason)
			if reason == "" {
				reason = "Filtered by opportunity judgment."
			}
			filteredAll = append(filteredAll, types.FilteredOpportunityDecision{
				ID:                 it.ID,
				Title:              it.Title,
				Bucket:             effectiveImprovementBucket(it),
				Disposition:        strings.ToLower(strings.TrimSpace(it.Disposition)),
				ReasonCodes:        types.CloneStringSlice(it.JudgmentFlags),
				Rationale:          reason,
				SimplerAlternative: strings.TrimSpace(it.SimplerAlternative),
				OverlappingRefs:    types.CloneStringSlice(it.OverlappingCapabilityRefs),
			})
		}
		if strings.EqualFold(it.Disposition, "rejected") || intel.ShouldFilterOpportunityFromActiveList(opp) {
			continue
		}
		filteredExtra = append(filteredExtra, it)
		extraOppsForFeedback = append(extraOppsForFeedback, opp)
		extraByOppID[opp.ID] = it
	}

	suppressedAll := append([]types.SuppressedRecommendation(nil), out.SuppressedRecommendations...)
	if len(extraOppsForFeedback) > 0 && (len(opts.RejectionMemory) > 0 || len(opts.AcceptedMemory) > 0) {
		keptOpps, newlySuppressed := intel.ApplyDecisionFeedback(extraOppsForFeedback, opts.RejectionMemory, opts.AcceptedMemory)
		if len(newlySuppressed) > 0 {
			suppressedAll = mergeDeepSuppressedRecommendations(suppressedAll, newlySuppressed)
		}
		keptMap := make(map[string]types.DiscoveryOpportunity, len(keptOpps))
		for _, k := range keptOpps {
			keptMap[k.ID] = k
		}
		filteredExtra = filteredExtra[:0]
		for _, it := range extra {
			if _, inActive := extraByOppID[it.ID]; !inActive {
				continue
			}
			ko, ok := keptMap[it.ID]
			if !ok {
				continue
			}
			base := extraByOppID[it.ID]
			base.ReconsiderationJustified = ko.ReconsiderationJustified
			base.ReconsiderationReason = ko.ReconsiderationReason
			filteredExtra = append(filteredExtra, base)
		}
	}
	out.SuppressedRecommendations = suppressedAll

	combined := make([]types.ImprovementItem, 0, len(out.Items)+len(filteredExtra))
	combined = append(combined, out.Items...)
	combined = append(combined, filteredExtra...)

	// Deterministic deduplication by ID and normalized title + evidence signature.
	dedup := make([]types.ImprovementItem, 0, len(combined))
	seenID := make(map[string]bool, len(combined))
	seenSig := make(map[string]bool, len(combined))
	for _, it := range combined {
		if strings.TrimSpace(it.ID) == "" {
			continue
		}
		if seenID[it.ID] {
			continue
		}
		sig := normalizeImprovementDedupSignature(it)
		if sig != "" && seenSig[sig] {
			continue
		}
		seenID[it.ID] = true
		if sig != "" {
			seenSig[sig] = true
		}
		intel.EnsureImprovementItemNineFields(&it)
		intel.EnsureImprovementItemTenDimensions(nil, &it)
		dedup = append(dedup, it)
	}

	sort.Slice(dedup, func(i, j int) bool {
		bA := improvementBucketRank(dedup[i])
		bB := improvementBucketRank(dedup[j])
		if bA != bB {
			return bA < bB
		}
		if dedup[i].PriorityScore != dedup[j].PriorityScore {
			return dedup[i].PriorityScore > dedup[j].PriorityScore
		}
		return dedup[i].ID < dedup[j].ID
	})
	if len(dedup) > maxItems {
		dedup = dedup[:maxItems]
	}

	out.Items = dedup
	mergedFiltered := intel.MergeFilteredOpportunityDecisions(filteredAll)
	out.FilteredOpportunities = types.CloneFilteredOpportunityDecisions(mergedFiltered)
	prunedCount := 0
	if out.RankingSummary != nil {
		prunedCount = out.RankingSummary.PrunedLowValueCount
	}
	out.RankingSummary = buildDeepImprovementRankingSummaryWithFiltered(dedup, prunedCount, mergedFiltered)

	var suggested []types.SuggestedImprovementTask
	for _, it := range dedup {
		if len(suggested) >= deepImproveMaxSuggestedTasks {
			break
		}
		bucket := effectiveImprovementBucket(it)
		if bucket == types.BucketSpeculativeIdea ||
			bucket == types.BucketProductOpportunity ||
			it.ActionTier == types.ActionTierSpeculativeIdea ||
			strings.EqualFold(it.Disposition, "rejected") ||
			strings.EqualFold(it.Disposition, "deferred") {
			continue
		}
		var findingIDs []string
		decID := ""
		for _, rid := range it.RelatedIDs {
			if strings.HasPrefix(rid, "dec_") {
				decID = rid
			} else if strings.HasPrefix(rid, "F-") || strings.HasPrefix(rid, "cf_") {
				findingIDs = append(findingIDs, rid)
			}
		}
		suggested = append(suggested, types.SuggestedImprovementTask{
			Title:              it.Title,
			Description:        it.Summary,
			AffectedFiles:      types.CloneStringSlice(it.EvidenceRefs),
			FindingIDs:         findingIDs,
			DecisionID:         decID,
			PriorityScore:      it.PriorityScore,
			ActionTier:         intel.ActionTierForRecommendationBucket(bucket),
			Bucket:             bucket,
			VerificationMethod: it.VerificationMethod,
		})
	}
	out.SuggestedTasks = suggested
	return out
}

func effectiveImprovementBucket(it types.ImprovementItem) types.RecommendationBucket {
	if norm := types.NormalizeRecommendationBucket(string(it.Bucket)); norm != "" {
		return norm
	}
	switch it.ActionTier {
	case types.ActionTierMandatoryCorrection:
		return types.BucketMandatoryCorrection
	case types.ActionTierSpeculativeIdea:
		return types.BucketSpeculativeIdea
	default:
		if it.Category == "repeated_defect" || it.Category == "regressed_or_rolled_back_task" {
			return types.BucketMandatoryCorrection
		}
		return types.BucketValuableImprovement
	}
}

func improvementBucketRank(it types.ImprovementItem) int {
	switch effectiveImprovementBucket(it) {
	case types.BucketMandatoryCorrection:
		return 0
	case types.BucketValuableImprovement:
		return 1
	case types.BucketProductOpportunity:
		return 2
	case types.BucketSpeculativeIdea:
		return 3
	default:
		return 4
	}
}

func buildDeepImprovementRankingSummary(items []types.ImprovementItem, prunedLowValue int) *types.DiscoveryRankingSummary {
	return buildDeepImprovementRankingSummaryWithFiltered(items, prunedLowValue, nil)
}

func buildDeepImprovementRankingSummaryWithFiltered(items []types.ImprovementItem, prunedLowValue int, filtered []types.FilteredOpportunityDecision) *types.DiscoveryRankingSummary {
	sum := &types.DiscoveryRankingSummary{
		PrunedLowValueCount:   prunedLowValue,
		FilteredOpportunities: types.CloneFilteredOpportunityDecisions(filtered),
	}
	for _, it := range items {
		switch effectiveImprovementBucket(it) {
		case types.BucketMandatoryCorrection:
			sum.MandatoryCorrections++
		case types.BucketValuableImprovement:
			sum.ValuableImprovements++
		case types.BucketProductOpportunity:
			sum.ProductOpportunities++
		case types.BucketSpeculativeIdea:
			sum.SpeculativeIdeas++
		default:
			sum.ValuableImprovements++
		}
	}
	sum.OptionalImprovements = sum.ValuableImprovements + sum.ProductOpportunities
	return sum
}

func applyJudgmentFromOppToItem(it *types.ImprovementItem, opp types.DiscoveryOpportunity) {
	if it == nil {
		return
	}
	it.UserValue = opp.UserValue
	it.FunctionalImpact = opp.FunctionalImpact
	it.ExistingCapabilityOverlap = opp.ExistingCapabilityOverlap
	it.OverlappingCapabilityRefs = types.CloneStringSlice(opp.OverlappingCapabilityRefs)
	it.ImplementationCost = opp.ImplementationCost
	it.MaintenanceCost = opp.MaintenanceCost
	it.TechnicalRisk = opp.TechnicalRisk
	it.DependencyImpact = opp.DependencyImpact
	it.Confidence = opp.Confidence
	it.TimingUrgency = opp.TimingUrgency
	it.UrgencyRationale = opp.UrgencyRationale
	it.JudgmentFlags = types.CloneStringSlice(opp.JudgmentFlags)
	it.SimplerAlternative = opp.SimplerAlternative
	it.Disposition = opp.Disposition
	it.DispositionReason = opp.DispositionReason
}

func mergeDeepSuppressedRecommendations(base, added []types.SuppressedRecommendation) []types.SuppressedRecommendation {
	if len(added) == 0 {
		return base
	}
	seen := make(map[string]bool, len(base)+len(added))
	out := make([]types.SuppressedRecommendation, 0, len(base)+len(added))
	for _, s := range base {
		key := s.OpportunityID + "|" + s.SuppressedByDecisionID + "|" + s.Reason
		seen[key] = true
		out = append(out, s)
	}
	for _, s := range added {
		key := s.OpportunityID + "|" + s.SuppressedByDecisionID + "|" + s.Reason
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, s)
	}
	return out
}

func normalizeImprovementDedupSignature(it types.ImprovementItem) string {
	titleFields := strings.Fields(strings.ToLower(strings.TrimSpace(it.Title)))
	if len(titleFields) == 0 {
		return ""
	}
	var refs []string
	for _, r := range it.EvidenceRefs {
		if p := intel.ParseCitationPath(r); p != "" {
			refs = append(refs, strings.ToLower(strings.TrimPrefix(path.Clean(filepath.ToSlash(p)), "./")))
		}
	}
	sort.Strings(refs)
	return strings.Join(titleFields, " ") + "\x00" + strings.Join(refs, ",")
}

func normalizeDeepFocusPaths(sb *sandbox.Sandbox, raw []string) []string {
	var out []string
	for _, p := range raw {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			continue
		}
		if sb != nil {
			_, rel, _, err := pathutil.ResolveWorkspacePath(trimmed, sb.Root(), true)
			if err == nil {
				norm := strings.TrimPrefix(path.Clean(filepath.ToSlash(rel)), "./")
				if norm != "" && norm != "." && !sb.IsSensitivePath(norm) {
					out = append(out, norm)
					continue
				}
			}
		}
		norm := strings.TrimPrefix(path.Clean(filepath.ToSlash(trimmed)), "./")
		if norm != "" && norm != "." && (sb == nil || !sb.IsSensitivePath(norm)) {
			out = append(out, norm)
		}
	}
	return out
}

func improvementItemMatchesFocus(it types.ImprovementItem, focusPaths []string) bool {
	if len(focusPaths) == 0 {
		return true
	}
	for _, r := range it.EvidenceRefs {
		p := strings.TrimPrefix(path.Clean(filepath.ToSlash(intel.ParseCitationPath(r))), "./")
		if p == "" {
			continue
		}
		for _, fp := range focusPaths {
			if p == fp || strings.HasPrefix(p, fp+"/") || strings.HasPrefix(fp, p+"/") {
				return true
			}
		}
	}
	return false
}

func discoveryOppFromImprovementItem(it types.ImprovementItem) types.DiscoveryOpportunity {
	tier := it.EpistemicTier
	if !tier.IsValid() {
		tier = types.EpistemicInferred
	}
	bucket := effectiveImprovementBucket(it)
	whatMissing := it.Problem
	if strings.TrimSpace(whatMissing) == "" {
		whatMissing = it.Summary
	}
	whyMatters := it.WhyWorthHandling
	if strings.TrimSpace(whyMatters) == "" {
		whyMatters = it.Summary
	}
	sol := it.RecommendedAction
	if strings.TrimSpace(sol) == "" {
		sol = it.Summary
	}
	return types.DiscoveryOpportunity{
		ID:                        it.ID,
		Title:                     it.Title,
		Perspective:               types.PerspectiveReliability,
		ActionTier:                intel.ActionTierForRecommendationBucket(bucket),
		Bucket:                    bucket,
		SourceKind:                it.SourceKind,
		EpistemicTier:             tier,
		WhatIsMissing:             whatMissing,
		WhyItMatters:              whyMatters,
		Problem:                   it.Problem,
		ImpactScope:               it.ImpactScope,
		WhyWorthHandling:          it.WhyWorthHandling,
		EvidenceRefs:              types.CloneStringSlice(it.EvidenceRefs),
		RecommendedSolution:       sol,
		Alternatives:              types.CloneStringSlice(it.Alternatives),
		EstimatedCost:             it.EstimatedCost,
		PotentialSideEffects:      types.CloneStringSlice(it.PotentialSideEffects),
		VerificationMethod:        it.VerificationMethod,
		UserValue:                 it.UserValue,
		FunctionalImpact:          it.FunctionalImpact,
		EngineeringImpact:         it.FunctionalImpact,
		ExistingCapabilityOverlap: it.ExistingCapabilityOverlap,
		OverlappingCapabilityRefs: types.CloneStringSlice(it.OverlappingCapabilityRefs),
		ImplementationCost:        it.ImplementationCost,
		MaintenanceCost:           it.MaintenanceCost,
		TechnicalRisk:             it.TechnicalRisk,
		DependencyImpact:          it.DependencyImpact,
		Confidence:                it.Confidence,
		TimingUrgency:             it.TimingUrgency,
		UrgencyRationale:          it.UrgencyRationale,
		JudgmentFlags:             types.CloneStringSlice(it.JudgmentFlags),
		SimplerAlternative:        it.SimplerAlternative,
		Disposition:               it.Disposition,
		DispositionReason:         it.DispositionReason,
		PriorityScore:             it.PriorityScore,
	}
}

func improvementItemFromDeepModelOpp(opp types.DiscoveryOpportunity) types.ImprovementItem {
	cp := types.CloneDiscoveryOpportunity(opp)
	intel.PopulateOpportunityTenDimensions(nil, &cp)
	if strings.TrimSpace(cp.Disposition) == "" {
		cp, _ = intel.EvaluateOpportunityJudgment(nil, cp)
	}
	intel.EnsureRecommendationNineFields(&cp)
	bucket := types.NormalizeRecommendationBucket(string(cp.Bucket))
	if bucket == "" {
		bucket = types.BucketValuableImprovement
	}
	cat := "simplification"
	switch cp.Perspective {
	case types.PerspectiveArchitecture, types.PerspectiveMaintainability, types.PerspectiveExtensibility:
		cat = "architectural_degradation"
	case types.PerspectiveReliability, types.PerspectiveCodeQuality:
		if strings.Contains(strings.ToLower(cp.Title), "test") {
			cat = "missing_tests"
		}
	case types.PerspectiveFunctionalCompleteness, types.PerspectiveCompatibility:
		cat = "recent_change_gap"
	}
	src := strings.TrimSpace(cp.SourceKind)
	if src == "" {
		src = "model_inference"
	}
	tier := cp.EpistemicTier
	if tier != types.EpistemicSpeculative {
		tier = types.EpistemicInferred
	}
	prio := normalizeDeepOppScoreTo100(cp.PriorityScore)
	if bucket == types.BucketMandatoryCorrection && prio < 85.0 {
		prio = 85.0
	}
	item := types.ImprovementItem{
		ID:                        cp.ID,
		Category:                  cat,
		Title:                     cp.Title,
		ActionTier:                intel.ActionTierForRecommendationBucket(bucket),
		Bucket:                    bucket,
		SourceKind:                src,
		EpistemicTier:             tier,
		Summary:                   cp.WhyItMatters,
		Problem:                   cp.Problem,
		ImpactScope:               cp.ImpactScope,
		WhyWorthHandling:          cp.WhyWorthHandling,
		EvidenceRefs:              types.CloneStringSlice(cp.EvidenceRefs),
		RecommendedAction:         cp.RecommendedSolution,
		Alternatives:              types.CloneStringSlice(cp.Alternatives),
		UserValue:                 cp.UserValue,
		FunctionalImpact:          cp.FunctionalImpact,
		ExistingCapabilityOverlap: cp.ExistingCapabilityOverlap,
		OverlappingCapabilityRefs: types.CloneStringSlice(cp.OverlappingCapabilityRefs),
		ImplementationCost:        cp.ImplementationCost,
		MaintenanceCost:           cp.MaintenanceCost,
		TechnicalRisk:             cp.TechnicalRisk,
		DependencyImpact:          cp.DependencyImpact,
		Confidence:                cp.Confidence,
		TimingUrgency:             cp.TimingUrgency,
		UrgencyRationale:          cp.UrgencyRationale,
		JudgmentFlags:             types.CloneStringSlice(cp.JudgmentFlags),
		SimplerAlternative:        cp.SimplerAlternative,
		Disposition:               cp.Disposition,
		DispositionReason:         cp.DispositionReason,
		EstimatedCost:             cp.EstimatedCost,
		PotentialSideEffects:      types.CloneStringSlice(cp.PotentialSideEffects),
		VerificationMethod:        cp.VerificationMethod,
		PriorityScore:             prio,
	}
	intel.EnsureImprovementItemNineFields(&item)
	intel.EnsureImprovementItemTenDimensions(nil, &item)
	return item
}

func normalizeDeepOppScoreTo100(score float64) float64 {
	if score <= 0 {
		return 0
	}
	norm := (score / 3.85) * 100.0
	if norm > 100.0 {
		norm = 100.0
	}
	return math.Round(norm*10) / 10
}

func countImproveSummaryTiers(items []types.ImprovementItem) (staticConfirmed, staticFacts, staticInferred, modelInferred int) {
	for _, it := range items {
		isModel := it.SourceKind == "model_inference" || it.SourceKind == "cross_model_synthesized"
		if isModel {
			modelInferred++
			continue
		}
		if it.EpistemicTier == types.EpistemicConfirmed {
			staticConfirmed++
			staticFacts++
		} else if it.EpistemicTier == types.EpistemicStronglySupported {
			staticFacts++
		} else {
			staticInferred++
		}
	}
	return staticConfirmed, staticFacts, staticInferred, modelInferred
}

func emptyImproveSummaryStats(items []types.ImprovementItem) *types.DiscoveryRankingSummary {
	return buildDeepImprovementRankingSummary(items, 0)
}
