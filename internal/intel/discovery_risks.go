package intel

import (
	"fmt"
	"math"
	"path"
	"strings"
	"unicode"

	"crossverify/internal/types"
)

// ComputePriorityScore computes the legacy 5-factor deterministic priority score rounded to 2 decimal places (F-011).
func ComputePriorityScore(userValue, engImpact, implCost, techRisk int, confidence float64) float64 {
	raw := (0.35*float64(userValue) + 0.35*float64(engImpact) + 0.30*(confidence*5.0)) /
		(1.0 + 0.15*float64(implCost) + 0.15*float64(techRisk))
	return math.Round(raw*100) / 100
}

// ComputeOpportunityPriorityScore computes the full 7-factor engineering opportunity priority score
// evaluating user value, engineering impact, dependency impact, long-term maintenance benefit,
// confidence, implementation cost, and technical risk, rounded to 2 decimal places.
func ComputeOpportunityPriorityScore(userValue, engImpact, implCost, techRisk, depImpact, maintBenefit int, confidence float64) float64 {
	raw := (0.25*float64(userValue) +
		0.25*float64(engImpact) +
		0.15*float64(depImpact) +
		0.15*float64(maintBenefit) +
		0.20*(confidence*5.0)) /
		(1.0 + 0.15*float64(implCost) + 0.15*float64(techRisk))
	return math.Round(raw*100) / 100
}

// ActionTierForRecommendationBucket maps a 4-bucket RecommendationBucket onto its
// legacy-compatible 3-tier DiscoveryActionTier (BucketValuableImprovement and
// BucketProductOpportunity both map to ActionTierOptionalImprovement).
func ActionTierForRecommendationBucket(b types.RecommendationBucket) types.DiscoveryActionTier {
	switch b {
	case types.BucketMandatoryCorrection:
		return types.ActionTierMandatoryCorrection
	case types.BucketSpeculativeIdea:
		return types.ActionTierSpeculativeIdea
	case types.BucketValuableImprovement, types.BucketProductOpportunity:
		return types.ActionTierOptionalImprovement
	default:
		return types.ActionTierOptionalImprovement
	}
}

// RecommendationBucketForOpportunity classifies a DiscoveryOpportunity into the 4-bucket
// proactive intelligence taxonomy while preserving 100% compatibility with DiscoveryActionTier:
//   - Required omissions & confirmed defects -> mandatory_correction
//   - Speculative ideas & evolution risks -> speculative_idea
//   - Product opportunities & UX feature extensions -> product_opportunity
//   - Engineering quality, reliability, arch, perf, extensibility, maintainability, compat -> valuable_improvement
func RecommendationBucketForOpportunity(o types.DiscoveryOpportunity) types.RecommendationBucket {
	cls := ClassifyDiscoveryOpportunity(o)
	switch cls {
	case types.DiscoveryRequiredOmission, types.DiscoveryConfirmedDefect:
		return types.BucketMandatoryCorrection
	case types.DiscoverySpeculativeFutureIdea:
		return types.BucketSpeculativeIdea
	}
	if norm := types.NormalizeRecommendationBucket(string(o.Bucket)); norm != "" {
		switch norm {
		case types.BucketProductOpportunity:
			return types.BucketProductOpportunity
		case types.BucketValuableImprovement:
			if o.Perspective == types.PerspectiveProductOpportunities {
				return types.BucketProductOpportunity
			}
			return types.BucketValuableImprovement
		case types.BucketSpeculativeIdea:
			return types.BucketSpeculativeIdea
		case types.BucketMandatoryCorrection:
			// Mandatory correction requires defect/omission grounding above.
		}
	}
	if o.Perspective == types.PerspectiveProductOpportunities || o.Perspective == types.PerspectiveUserExperience {
		return types.BucketProductOpportunity
	}
	return types.BucketValuableImprovement
}

func recommendationBucketRank(b types.RecommendationBucket) int {
	switch b {
	case types.BucketMandatoryCorrection:
		return 0
	case types.BucketValuableImprovement:
		return 1
	case types.BucketProductOpportunity:
		return 2
	case types.BucketSpeculativeIdea:
		return 3
	default:
		return 1
	}
}

// ActionTierForOpportunity maps a DiscoveryOpportunity to one of three explicit decision tiers:
// mandatory_correction, optional_improvement, or speculative_idea.
func ActionTierForOpportunity(opp types.DiscoveryOpportunity) types.DiscoveryActionTier {
	return ActionTierForRecommendationBucket(RecommendationBucketForOpportunity(opp))
}

func actionTierRank(t types.DiscoveryActionTier) int {
	switch t {
	case types.ActionTierMandatoryCorrection:
		return 0
	case types.ActionTierOptionalImprovement:
		return 1
	case types.ActionTierSpeculativeIdea:
		return 2
	default:
		return 1
	}
}

func deriveDependencyImpact(g *types.ProjectKnowledgeGraph, opp types.DiscoveryOpportunity) int {
	base := 2
	switch opp.Perspective {
	case types.PerspectiveArchitecture, types.PerspectiveCompatibility, types.PerspectiveExtensibility:
		base = 3
	case types.PerspectiveReliability, types.PerspectiveFunctionalCompleteness:
		base = 3
	case types.PerspectiveUserExperience, types.PerspectiveProductOpportunities:
		base = 2
	}
	if g == nil || len(opp.EvidenceRefs) == 0 {
		return base
	}
	refMods := make(map[string]bool)
	for _, ref := range opp.EvidenceRefs {
		p := normalizeSlashPath(ParseCitationPath(ref))
		if p == "" {
			continue
		}
		dir := path.Dir(p)
		if dir == "" || dir == "/" {
			dir = "."
		}
		refMods[dir] = true
	}
	if len(refMods) == 0 {
		return base
	}
	importers := make(map[string]bool)
	for _, e := range g.Edges {
		if e.Tombstoned || e.Kind == types.EdgeTombstoned {
			continue
		}
		if e.Kind != types.EdgeImports && e.Kind != types.EdgeDependsOn {
			continue
		}
		toMod := strings.TrimPrefix(e.ToID, "module:")
		if toMod == e.ToID && e.Metadata != nil {
			toMod = strings.TrimSpace(e.Metadata["target_module"])
		}
		if toMod == "" {
			continue
		}
		toMod = normalizeSlashPath(toMod)
		if refMods[toMod] {
			fromMod := strings.TrimPrefix(e.FromID, "module:")
			if fromMod != toMod && fromMod != "" {
				importers[fromMod] = true
			}
		}
	}
	score := base
	switch n := len(importers); {
	case n >= 4:
		score = 5
	case n >= 2:
		if score < 4 {
			score = 4
		}
	case n == 1:
		if score < 3 {
			score = 3
		}
	}
	if score < 1 {
		score = 1
	}
	if score > 5 {
		score = 5
	}
	return score
}

func deriveLongTermMaintenanceBenefit(opp types.DiscoveryOpportunity) int {
	score := 3
	switch opp.Perspective {
	case types.PerspectiveMaintainability, types.PerspectiveArchitecture, types.PerspectiveExtensibility, types.PerspectiveCodeQuality:
		score = 4
		if opp.EngineeringImpact >= 4 {
			score = 5
		}
	case types.PerspectiveReliability, types.PerspectiveCompatibility:
		score = 4
	case types.PerspectiveFunctionalCompleteness:
		if opp.Classification == types.DiscoveryRequiredOmission || opp.Classification == types.DiscoveryConfirmedDefect {
			score = 4
		} else {
			score = 3
		}
	case types.PerspectivePerformance:
		score = 3
	case types.PerspectiveUserExperience, types.PerspectiveProductOpportunities:
		score = 2
		if opp.EngineeringImpact >= 4 {
			score = 3
		}
	}
	if opp.EvolutionCategory != "" && opp.EngineeringImpact <= 2 && score > 2 {
		score = 2
	}
	if score < 1 {
		score = 1
	}
	if score > 5 {
		score = 5
	}
	return score
}

func isLowValueDiscoveryNoise(opp types.DiscoveryOpportunity) bool {
	return opp.PriorityScore < 1.15 && opp.UserValue <= 2 && opp.EngineeringImpact <= 2 && opp.Confidence < 0.45
}

// PruneLowValueOpportunities suppresses low-signal optional/speculative filler while NEVER
// pruning mandatory corrections, preventing large noisy recommendation lists.
func PruneLowValueOpportunities(items []types.DiscoveryOpportunity, maxItems int) ([]types.DiscoveryOpportunity, int) {
	kept, _, prunedKeys, _ := pruneLowValueOpportunitiesDetailed(items, maxItems)
	return kept, len(prunedKeys)
}

// PruneLowValueOpportunitiesDetailed performs PruneLowValueOpportunities and returns the
// namespaced canonical claim keys ("opp:<dedupKey>") of every pruned opportunity.
func PruneLowValueOpportunitiesDetailed(items []types.DiscoveryOpportunity, maxItems int) ([]types.DiscoveryOpportunity, []string) {
	kept, _, prunedKeys, _ := pruneLowValueOpportunitiesDetailed(items, maxItems)
	return kept, prunedKeys
}

// PruneLowValueOpportunitiesWithPreCap performs PruneLowValueOpportunitiesDetailed and also
// returns every validated non-low-value opportunity that survived pruning before the maxItems cap.
func PruneLowValueOpportunitiesWithPreCap(items []types.DiscoveryOpportunity, maxItems int) ([]types.DiscoveryOpportunity, []types.DiscoveryOpportunity, []string) {
	kept, preCapKept, prunedKeys, _ := pruneLowValueOpportunitiesDetailed(items, maxItems)
	return kept, preCapKept, prunedKeys
}

func pruneLowValueOpportunitiesDetailed(items []types.DiscoveryOpportunity, maxItems int) ([]types.DiscoveryOpportunity, []types.DiscoveryOpportunity, []string, []string) {
	kept, preCapKept, prunedKeys, modelPrunedKeys, _ := pruneLowValueOpportunitiesWithDecisions(items, maxItems)
	return kept, preCapKept, prunedKeys, modelPrunedKeys
}

func pruneLowValueOpportunitiesWithDecisions(items []types.DiscoveryOpportunity, maxItems int) ([]types.DiscoveryOpportunity, []types.DiscoveryOpportunity, []string, []string, []types.FilteredOpportunityDecision) {
	if len(items) == 0 {
		return nil, nil, nil, nil, nil
	}
	limit := discNormalizeMaxItems(maxItems)
	preCapKept := make([]types.DiscoveryOpportunity, 0, len(items))
	var prunedKeys []string
	var modelPrunedKeys []string
	var filteredDecisions []types.FilteredOpportunityDecision

	mandatoryOrOptionalCount := 0
	for _, it := range items {
		tier := it.ActionTier
		if !tier.IsValid() {
			tier = ActionTierForOpportunity(it)
		}
		if tier == types.ActionTierMandatoryCorrection || tier == types.ActionTierOptionalImprovement {
			mandatoryOrOptionalCount++
		}
	}

	specCap := limit / 4
	if specCap < 2 {
		specCap = 2
	}
	specKept := 0

	recordPruned := func(it types.DiscoveryOpportunity, reasonCode, rationale string) {
		filteredDecisions = append(filteredDecisions, types.FilteredOpportunityDecision{
			ID:                 it.ID,
			Title:              it.Title,
			Bucket:             it.Bucket,
			Disposition:        DispositionDeferred,
			ReasonCodes:        []string{reasonCode},
			Rationale:          rationale,
			SimplerAlternative: it.SimplerAlternative,
			OverlappingRefs:    types.CloneStringSlice(it.OverlappingCapabilityRefs),
		})
	}

	for _, it := range items {
		tier := it.ActionTier
		if !tier.IsValid() {
			tier = ActionTierForOpportunity(it)
		}
		switch tier {
		case types.ActionTierMandatoryCorrection:
			preCapKept = append(preCapKept, it)
		case types.ActionTierOptionalImprovement:
			if isLowValueDiscoveryNoise(it) {
				key := "opp:" + discDedupKey(it)
				prunedKeys = append(prunedKeys, key)
				if it.SourceKind == "model_inference" {
					modelPrunedKeys = append(modelPrunedKeys, key)
				}
				recordPruned(it, "low_value_noise", fmt.Sprintf("Deferred: low signal-to-cost priority score (%.2f) with low value (%d) and confidence (%.2f).", it.PriorityScore, it.UserValue, it.Confidence))
				continue
			}
			preCapKept = append(preCapKept, it)
		case types.ActionTierSpeculativeIdea:
			if isLowValueDiscoveryNoise(it) {
				key := "opp:" + discDedupKey(it)
				prunedKeys = append(prunedKeys, key)
				if it.SourceKind == "model_inference" {
					modelPrunedKeys = append(modelPrunedKeys, key)
				}
				recordPruned(it, "low_value_noise", fmt.Sprintf("Deferred: speculative low-value candidate (priority=%.2f, confidence=%.2f) pruned to prevent noise.", it.PriorityScore, it.Confidence))
				continue
			}
			if mandatoryOrOptionalCount > 0 && specKept >= specCap {
				key := "opp:" + discDedupKey(it)
				prunedKeys = append(prunedKeys, key)
				if it.SourceKind == "model_inference" {
					modelPrunedKeys = append(modelPrunedKeys, key)
				}
				recordPruned(it, "speculative_cap", fmt.Sprintf("Deferred: exceeded speculative recommendation budget (%d) while higher-priority mandatory/engineering items exist.", specCap))
				continue
			}
			specKept++
			preCapKept = append(preCapKept, it)
		default:
			preCapKept = append(preCapKept, it)
		}
	}
	kept := preCapKept
	if len(kept) > limit {
		kept = kept[:limit:limit]
	}
	return kept, preCapKept, prunedKeys, modelPrunedKeys, filteredDecisions
}

// PruneLowValueEvolutionRisks suppresses low-signal speculative evolution-risk filler
// while preserving valid evolution risks up to maxItems.
func PruneLowValueEvolutionRisks(items []types.DiscoveryOpportunity, maxItems int) ([]types.DiscoveryOpportunity, int) {
	kept, _, prunedKeys, _ := pruneLowValueEvolutionRisksDetailed(items, maxItems)
	return kept, len(prunedKeys)
}

// PruneLowValueEvolutionRisksDetailed performs PruneLowValueEvolutionRisks and returns the
// namespaced canonical claim keys ("risk:<dedupKey>") of every pruned evolution risk.
func PruneLowValueEvolutionRisksDetailed(items []types.DiscoveryOpportunity, maxItems int) ([]types.DiscoveryOpportunity, []string) {
	kept, _, prunedKeys, _ := pruneLowValueEvolutionRisksDetailed(items, maxItems)
	return kept, prunedKeys
}

// PruneLowValueEvolutionRisksWithPreCap performs PruneLowValueEvolutionRisksDetailed and also
// returns every validated non-low-value evolution risk that survived pruning before the maxItems cap.
func PruneLowValueEvolutionRisksWithPreCap(items []types.DiscoveryOpportunity, maxItems int) ([]types.DiscoveryOpportunity, []types.DiscoveryOpportunity, []string) {
	kept, preCapKept, prunedKeys, _ := pruneLowValueEvolutionRisksDetailed(items, maxItems)
	return kept, preCapKept, prunedKeys
}

func pruneLowValueEvolutionRisksDetailed(items []types.DiscoveryOpportunity, maxItems int) ([]types.DiscoveryOpportunity, []types.DiscoveryOpportunity, []string, []string) {
	kept, preCapKept, prunedKeys, modelPrunedKeys, _ := pruneLowValueEvolutionRisksWithDecisions(items, maxItems)
	return kept, preCapKept, prunedKeys, modelPrunedKeys
}

func pruneLowValueEvolutionRisksWithDecisions(items []types.DiscoveryOpportunity, maxItems int) ([]types.DiscoveryOpportunity, []types.DiscoveryOpportunity, []string, []string, []types.FilteredOpportunityDecision) {
	if len(items) == 0 {
		return nil, nil, nil, nil, nil
	}
	limit := discNormalizeMaxItems(maxItems)
	preCapKept := make([]types.DiscoveryOpportunity, 0, len(items))
	var prunedKeys []string
	var modelPrunedKeys []string
	var filteredDecisions []types.FilteredOpportunityDecision
	for _, it := range items {
		if isLowValueDiscoveryNoise(it) {
			key := "risk:" + discDedupKey(it)
			prunedKeys = append(prunedKeys, key)
			if it.SourceKind == "model_inference" {
				modelPrunedKeys = append(modelPrunedKeys, key)
			}
			filteredDecisions = append(filteredDecisions, types.FilteredOpportunityDecision{
				ID:                 it.ID,
				Title:              it.Title,
				Bucket:             it.Bucket,
				Disposition:        DispositionDeferred,
				ReasonCodes:        []string{"low_value_noise", JudgmentFlagShouldDefer},
				Rationale:          fmt.Sprintf("Deferred: speculative low-value evolution risk (priority=%.2f, confidence=%.2f) pruned to prevent noise.", it.PriorityScore, it.Confidence),
				SimplerAlternative: it.SimplerAlternative,
				OverlappingRefs:    types.CloneStringSlice(it.OverlappingCapabilityRefs),
			})
			continue
		}
		preCapKept = append(preCapKept, it)
	}
	kept := preCapKept
	if len(kept) > limit {
		kept = kept[:limit:limit]
	}
	return kept, preCapKept, prunedKeys, modelPrunedKeys, filteredDecisions
}

// BuildDiscoveryRankingSummary builds 4-bucket and legacy 3-tier counts (preserving
// OptionalImprovements == ValuableImprovements + ProductOpportunities) plus pruned noise diagnostics.
func BuildDiscoveryRankingSummary(opps, risks []types.DiscoveryOpportunity, prunedLowValue int) *types.DiscoveryRankingSummary {
	return BuildDiscoveryRankingSummaryWithFiltered(opps, risks, prunedLowValue, nil)
}

// BuildDiscoveryRankingSummaryWithFiltered builds 4-bucket and legacy 3-tier counts plus
// pruned noise diagnostics and the explicit FilteredOpportunities ledger.
func BuildDiscoveryRankingSummaryWithFiltered(
	opps, risks []types.DiscoveryOpportunity,
	prunedLowValue int,
	filtered []types.FilteredOpportunityDecision,
) *types.DiscoveryRankingSummary {
	sum := &types.DiscoveryRankingSummary{
		PrunedLowValueCount:   prunedLowValue,
		FilteredOpportunities: MergeFilteredOpportunityDecisions(filtered),
	}
	countBucket := func(it types.DiscoveryOpportunity, fallbackBucket types.RecommendationBucket) {
		bucket := types.NormalizeRecommendationBucket(string(it.Bucket))
		if !bucket.IsValid() {
			if fallbackBucket.IsValid() {
				bucket = fallbackBucket
			} else {
				bucket = RecommendationBucketForOpportunity(it)
			}
		}
		if it.ActionTier == types.ActionTierSpeculativeIdea && bucket != types.BucketSpeculativeIdea {
			bucket = types.BucketSpeculativeIdea
		} else if it.ActionTier == types.ActionTierMandatoryCorrection && bucket != types.BucketMandatoryCorrection {
			bucket = types.BucketMandatoryCorrection
		}
		switch bucket {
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
	for _, it := range opps {
		countBucket(it, "")
	}
	for _, rk := range risks {
		countBucket(rk, types.BucketSpeculativeIdea)
	}
	sum.OptionalImprovements = sum.ValuableImprovements + sum.ProductOpportunities
	return sum
}

func discDeterministicID(opp types.DiscoveryOpportunity) string {
	prefix := "disc"
	if opp.EvolutionCategory != "" {
		prefix = "risk"
	}
	sig := fmt.Sprintf("%s|%s|%s|%s",
		opp.Perspective,
		opp.EvolutionCategory,
		strings.ToLower(strings.TrimSpace(opp.Title)),
		strings.Join(opp.EvidenceRefs, ","),
	)
	digest := types.SHA256Hex([]byte(sig))
	return fmt.Sprintf("%s-%s", prefix, digest[:12])
}

// DiscoveryClaimKey returns the canonical deduplication key for a discovery opportunity
// or evolution risk, matching ValidateAndRankOpportunities.
func DiscoveryClaimKey(opp types.DiscoveryOpportunity) string {
	return discDedupKey(opp)
}

func discDedupKey(opp types.DiscoveryOpportunity) string {
	refs := sortedStringsCopy(opp.EvidenceRefs)
	return fmt.Sprintf("%s|%s|%s|%s",
		opp.Perspective,
		opp.EvolutionCategory,
		strings.ToLower(strings.TrimSpace(opp.Title)),
		strings.Join(refs, ","),
	)
}

func discOpportunityBefore(a, b types.DiscoveryOpportunity) bool {
	bucketA := recommendationBucketRank(RecommendationBucketForOpportunity(a))
	bucketB := recommendationBucketRank(RecommendationBucketForOpportunity(b))
	if bucketA != bucketB {
		return bucketA < bucketB
	}
	if a.PriorityScore != b.PriorityScore {
		return a.PriorityScore > b.PriorityScore
	}
	if a.UserValue != b.UserValue {
		return a.UserValue > b.UserValue
	}
	if a.EngineeringImpact != b.EngineeringImpact {
		return a.EngineeringImpact > b.EngineeringImpact
	}
	if a.DependencyImpact != b.DependencyImpact {
		return a.DependencyImpact > b.DependencyImpact
	}
	if a.LongTermMaintenanceBenefit != b.LongTermMaintenanceBenefit {
		return a.LongTermMaintenanceBenefit > b.LongTermMaintenanceBenefit
	}
	if a.ID != b.ID {
		return a.ID < b.ID
	}
	if a.Title != b.Title {
		return a.Title < b.Title
	}
	return a.Perspective < b.Perspective
}

// -----------------------------------------------------------------------------
// Tokenization & Semantic Matching Helpers
// -----------------------------------------------------------------------------

var discStopWords = map[string]bool{
	"about": true, "after": true, "allow": true, "allows": true, "also": true,
	"application": true, "been": true, "before": true, "between": true, "both": true,
	"build": true, "code": true, "component": true, "components": true, "could": true,
	"current": true, "data": true, "default": true, "does": true, "each": true,
	"enable": true, "enables": true, "ensure": true, "every": true, "feature": true,
	"features": true, "file": true, "files": true, "from": true, "have": true,
	"impl": true, "implement": true, "implemented": true, "implementation": true,
	"include": true, "includes": true, "into": true, "item": true, "items": true,
	"make": true, "makes": true, "module": true, "modules": true, "more": true,
	"must": true, "need": true, "needs": true, "only": true, "other": true,
	"over": true, "package": true, "packages": true, "planned": true, "project": true,
	"provide": true, "provides": true, "require": true, "required": true, "requirement": true,
	"requirements": true, "service": true, "services": true, "should": true, "some": true,
	"such": true, "support": true, "supports": true, "system": true, "than": true,
	"that": true, "their": true, "them": true, "then": true, "there": true,
	"these": true, "they": true, "this": true, "through": true, "under": true,
	"used": true, "user": true, "users": true, "using": true, "very": true,
	"when": true, "where": true, "which": true, "while": true, "will": true,
	"with": true, "within": true, "without": true, "work": true, "workflow": true,
}

var discGenericHeadings = map[string]bool{
	"overview": true, "introduction": true, "installation": true, "install": true,
	"usage": true, "quick start": true, "quickstart": true, "getting started": true,
	"features": true, "planned features": true, "requirements": true, "functional requirements": true,
	"architecture": true, "design": true, "api": true, "cli": true,
	"configuration": true, "config": true, "testing": true, "tests": true,
	"development": true, "contributing": true, "license": true, "changelog": true,
	"roadmap": true, "documentation": true, "docs": true, "security": true,
	"deployment": true, "troubleshooting": true, "faq": true, "references": true,
	"acknowledgments": true, "table of contents": true, "background": true,
	"goals": true, "non-goals": true, "summary": true, "status": true,
	"notes": true, "examples": true, "example": true, "limitations": true,
	"known issues": true, "support": true, "todo": true, "future work": true,
}

func discExtractTokens(s string) []string {
	if s == "" {
		return nil
	}
	runes := []rune(s)
	var rawWords []string
	var cur []rune

	flush := func() {
		if len(cur) == 0 {
			return
		}
		word := strings.ToLower(string(cur))
		rawWords = append(rawWords, word)
		cur = cur[:0]
	}

	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if len(cur) > 0 && unicode.IsUpper(r) {
			prev := cur[len(cur)-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower) {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()

	seen := make(map[string]struct{}, len(rawWords))
	out := make([]string, 0, len(rawWords))
	for _, w := range rawWords {
		if len(w) < 3 {
			continue
		}
		if _, dup := seen[w]; !dup {
			seen[w] = struct{}{}
			out = append(out, w)
		}
		if stem := discSimpleStem(w); stem != "" && stem != w {
			if _, dup := seen[stem]; !dup {
				seen[stem] = struct{}{}
				out = append(out, stem)
			}
		}
	}
	return out
}

func discSimpleStem(w string) string {
	if len(w) >= 6 && strings.HasSuffix(w, "ies") {
		return w[:len(w)-3] + "y"
	}
	if len(w) >= 5 && strings.HasSuffix(w, "ing") {
		return w[:len(w)-3]
	}
	if len(w) >= 5 && strings.HasSuffix(w, "ed") {
		return w[:len(w)-2]
	}
	if len(w) >= 5 && strings.HasSuffix(w, "es") {
		return w[:len(w)-2]
	}
	if len(w) >= 4 && strings.HasSuffix(w, "s") && !strings.HasSuffix(w, "ss") {
		return w[:len(w)-1]
	}
	return w
}

func discAddTokens(dst map[string]bool, s string) {
	for _, tok := range discExtractTokens(s) {
		dst[tok] = true
	}
}

func discSignificantReqTokens(s string) []string {
	tokens := discExtractTokens(s)
	out := make([]string, 0, len(tokens))
	seen := make(map[string]struct{}, len(tokens))
	for _, tok := range tokens {
		if len(tok) < 4 || discStopWords[tok] {
			continue
		}
		if _, dup := seen[tok]; dup {
			continue
		}
		seen[tok] = struct{}{}
		out = append(out, tok)
	}
	return out
}

// -----------------------------------------------------------------------------
// Nine-Field Recommendation Enrichment & Evolution Risk Feedback Helpers
// -----------------------------------------------------------------------------

func cleanRedactedUniqueSlice(items []string, maxLen int) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		clean := discRedactTrim(raw)
		if maxLen > 0 {
			clean = sanitizeText(clean, maxLen)
		}
		if clean == "" {
			continue
		}
		key := strings.ToLower(clean)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, clean)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func deriveModulesFromEvidenceRefs(refs []string) []string {
	if len(refs) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(refs))
	var mods []string
	for _, ref := range refs {
		p := normalizeSlashPath(ParseCitationPath(ref))
		if p == "" || discIsDefaultSensitivePath(p) {
			continue
		}
		mod := moduleDirForPath(p)
		if mod == "" {
			mod = "."
		}
		if _, dup := seen[mod]; dup {
			continue
		}
		seen[mod] = struct{}{}
		mods = append(mods, mod)
	}
	if len(mods) == 0 {
		return nil
	}
	return discCapStrings(mods, 4)
}

func deriveImpactScopeFromRefsAndWorkflow(refs []string, affectedWorkflow string) string {
	mods := deriveModulesFromEvidenceRefs(refs)
	wf := discRedactTrim(affectedWorkflow)
	switch {
	case len(mods) > 0 && wf != "":
		return fmt.Sprintf("Modules: %s | Workflow: %s", strings.Join(mods, ", "), wf)
	case wf != "":
		return wf
	case len(mods) > 0:
		return fmt.Sprintf("Modules: %s", strings.Join(mods, ", "))
	default:
		return "Cited repository files and dependent callers"
	}
}

func deriveWhyWorthHandling(whyItMatters, consequence, benefit string) string {
	var parts []string
	if w := discRedactTrim(whyItMatters); w != "" {
		parts = append(parts, w)
	}
	if c := discRedactTrim(consequence); c != "" && !strings.EqualFold(c, discRedactTrim(whyItMatters)) {
		parts = append(parts, "If unresolved: "+c)
	}
	if b := discRedactTrim(benefit); b != "" {
		parts = append(parts, "Benefit: "+b)
	}
	return strings.Join(parts, " ")
}

func deriveCostLabelFromScore(cost int) string {
	switch cost {
	case 1:
		return "Low (focused local change)"
	case 2:
		return "Low-Medium (scoped module change)"
	case 3:
		return "Medium (multi-component update and tests)"
	case 4:
		return "Medium-High (coordinated cross-module change)"
	case 5:
		return "High (broad architectural or migration effort)"
	default:
		return "Medium (scoped change with verification tests)"
	}
}

func deriveDefaultAlternatives(persp types.DiscoveryPerspective, evoCat types.EvolutionRiskCategory, bucket types.RecommendationBucket, refs []string) []string {
	if evoCat != "" {
		return []string{
			"Defer refactoring now and add targeted monitoring, benchmarks, or test invariants on cited files first",
			"Adopt the recommended decoupled boundary incrementally behind existing interfaces before scaling changes",
		}
	}
	switch {
	case bucket == types.BucketMandatoryCorrection:
		return []string{
			"Apply a minimal targeted guard or explicit error return at the cited line with a regression test",
			"Consolidate handling into a shared validation/error helper if multiple call sites share the pattern",
		}
	case persp == types.PerspectiveArchitecture || persp == types.PerspectiveMaintainability || persp == types.PerspectiveExtensibility:
		return []string{
			"Introduce narrow internal interfaces around existing package exports before splitting files or packages",
			"Decompose into separate sub-packages cleanly in staged commits with compatibility aliases if needed",
		}
	case persp == types.PerspectivePerformance:
		return []string{
			"Capture a repeatable benchmark baseline first and optimize only measured allocation or latency hotspots",
			"Introduce bounded buffering, pooling, or caching with explicit memory caps where contention is proven",
		}
	case persp == types.PerspectiveCompatibility:
		return []string{
			"Maintain additive-only wire/schema rules and document explicit deprecation timelines",
			"Add versioned adapters plus golden N-1 contract fixtures for existing persisted/wire payloads",
		}
	case persp == types.PerspectiveProductOpportunities || persp == types.PerspectiveUserExperience || bucket == types.BucketProductOpportunity:
		return []string{
			"Document the existing capability and common failure cases clearly without altering runtime interfaces",
			"Expose a scoped, versioned CLI/API surface with input validation and end-to-end tests",
		}
	default:
		scope := "the cited files"
		if len(refs) > 0 {
			scope = strings.Join(discCapStrings(refs, 2), ", ")
		}
		return []string{
			fmt.Sprintf("Apply a localized incremental improvement confined to %s with targeted unit tests", scope),
			fmt.Sprintf("Standardize the pattern across related callers after validating invariants on %s", scope),
		}
	}
}

func deriveDefaultSideEffects(persp types.DiscoveryPerspective, evoCat types.EvolutionRiskCategory, bucket types.RecommendationBucket) []string {
	if evoCat != "" {
		return []string{
			"Introducing preventive interfaces or fixtures adds modest upfront maintenance without changing immediate functional output",
			"Deferring mitigation leaves future refactor or incident-remediation costs concentrated on tightly coupled callers",
		}
	}
	switch {
	case bucket == types.BucketMandatoryCorrection:
		return []string{
			"Returning or enforcing previously silenced errors may surface latent caller failures in tests or edge flows",
			"Tighter input or bounds validation changes behavior for malformed/empty inputs that previously fell through",
		}
	case persp == types.PerspectiveArchitecture || persp == types.PerspectiveMaintainability || persp == types.PerspectiveExtensibility:
		return []string{
			"Splitting files or adding interfaces introduces extra type/package indirection and updates internal import paths",
			"Large structural moves increase temporary diff noise and merge coordination across active branches",
		}
	case persp == types.PerspectivePerformance:
		return []string{
			"Additional benchmarks increase CI test time slightly unless scoped under normal benchmark filters",
			"Caching or batching optimizations add state invalidation complexity and memory overhead tradeoffs",
		}
	case persp == types.PerspectiveCompatibility:
		return []string{
			"Preserving backward-compatible schemas increases fixture maintenance when adding new fields",
		}
	case persp == types.PerspectiveProductOpportunities || persp == types.PerspectiveUserExperience || bucket == types.BucketProductOpportunity:
		return []string{
			"Adding new public CLI flags, routes, or error formats creates a long-term backward-compatibility contract",
		}
	default:
		return []string{
			"Modest initial engineering and test maintenance overhead in exchange for lower long-term regression risk",
		}
	}
}

func deriveDefaultVerificationMethod(persp types.DiscoveryPerspective, evoCat types.EvolutionRiskCategory, refs []string) string {
	hasGo, hasJS, hasPy, hasDoc := false, false, false, false
	for _, ref := range refs {
		p := strings.ToLower(ParseCitationPath(ref))
		switch path.Ext(p) {
		case ".go":
			hasGo = true
		case ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs":
			hasJS = true
		case ".py":
			hasPy = true
		case ".md":
			hasDoc = true
		}
	}
	var checks []string
	switch {
	case hasGo:
		if persp == types.PerspectivePerformance || evoCat == types.RiskScalability || evoCat == types.RiskPerformanceBottlenecks {
			checks = append(checks, "Add Benchmark* tests and run `go test -bench=. -benchmem ./...` plus `go test -race ./...`")
		} else {
			checks = append(checks, "Run targeted unit/regression tests covering the cited path with `go test -race ./...` and `go vet ./...`")
		}
	case hasJS:
		checks = append(checks, "Run project typecheck and unit/integration test suite covering error and lifecycle paths in cited JS/TS files")
	case hasPy:
		checks = append(checks, "Run pytest unit and failure-path tests (including context/teardown checks) for cited Python modules")
	case hasDoc:
		checks = append(checks, "Verify documented requirements trace to implemented symbols/handlers and automated acceptance tests pass")
	default:
		checks = append(checks, "Run targeted regression tests and static checks covering the cited workspace files")
	}
	if persp == types.PerspectiveCompatibility || evoCat == types.RiskAPIEvolution || evoCat == types.RiskDataMigration || evoCat == types.RiskCompatibility {
		checks = append(checks, "assert golden serialization/wire compatibility against N-1 fixtures")
	}
	return strings.Join(checks, "; ")
}

// EnsureRecommendationNineFields cleanly populates any missing structured recommendation
// fields on a DiscoveryOpportunity using already-grounded fields without fabricating paths
// or unsupported claims, and ensures Bucket / Classification / ActionTier are synchronized.
func EnsureRecommendationNineFields(o *types.DiscoveryOpportunity) {
	if o == nil {
		return
	}
	o.ID = discRedactTrim(o.ID)
	o.Title = discRedactTrim(o.Title)
	o.WhatIsMissing = discRedactTrim(o.WhatIsMissing)
	o.WhyItMatters = discRedactTrim(o.WhyItMatters)
	o.AffectedWorkflow = discRedactTrim(o.AffectedWorkflow)
	o.ConsequenceIfUnresolved = discRedactTrim(o.ConsequenceIfUnresolved)
	o.RecommendedSolution = discRedactTrim(o.RecommendedSolution)
	o.EstimatedCost = discRedactTrim(o.EstimatedCost)
	o.ExpectedBenefit = discRedactTrim(o.ExpectedBenefit)

	o.Problem = discRedactTrim(o.Problem)
	if o.Problem == "" {
		o.Problem = o.WhatIsMissing
	}
	if o.Problem == "" {
		o.Problem = o.Title
	}
	if o.WhatIsMissing == "" && o.Problem != "" {
		o.WhatIsMissing = o.Problem
	}

	o.ImpactScope = discRedactTrim(o.ImpactScope)
	if o.ImpactScope == "" {
		o.ImpactScope = deriveImpactScopeFromRefsAndWorkflow(o.EvidenceRefs, o.AffectedWorkflow)
	}

	o.WhyWorthHandling = cleanOptionalJudgmentProse(o.WhyWorthHandling)
	if o.WhyWorthHandling == "" {
		o.WhyWorthHandling = deriveWhyWorthHandling(o.WhyItMatters, o.ConsequenceIfUnresolved, o.ExpectedBenefit)
	}
	if o.WhyWorthHandling == "" {
		o.WhyWorthHandling = o.Problem
	}

	if o.ImplementationCost < 1 || o.ImplementationCost > 5 {
		if o.ImplementationCost == 0 {
			o.ImplementationCost = 2
		}
	}
	if o.EstimatedCost == "" && o.ImplementationCost >= 1 && o.ImplementationCost <= 5 {
		o.EstimatedCost = deriveCostLabelFromScore(o.ImplementationCost)
	}

	o.Classification = ClassifyDiscoveryOpportunity(*o)
	o.Bucket = RecommendationBucketForOpportunity(*o)
	o.ActionTier = ActionTierForRecommendationBucket(o.Bucket)

	o.Alternatives = cleanSubstantiveProseSlice(o.Alternatives, 220)
	if len(o.Alternatives) == 0 {
		o.Alternatives = deriveDefaultAlternatives(o.Perspective, o.EvolutionCategory, o.Bucket, o.EvidenceRefs)
	}

	o.PotentialSideEffects = cleanSubstantiveProseSlice(o.PotentialSideEffects, 220)
	if len(o.PotentialSideEffects) == 0 {
		o.PotentialSideEffects = deriveDefaultSideEffects(o.Perspective, o.EvolutionCategory, o.Bucket)
	}

	o.VerificationMethod = cleanOptionalJudgmentProse(o.VerificationMethod)
	if o.VerificationMethod == "" {
		o.VerificationMethod = deriveDefaultVerificationMethod(o.Perspective, o.EvolutionCategory, o.EvidenceRefs)
	}

	o.UrgencyRationale = cleanOptionalJudgmentProse(o.UrgencyRationale)
	o.SimplerAlternative = cleanOptionalJudgmentProse(o.SimplerAlternative)
	o.DispositionReason = cleanOptionalJudgmentProse(o.DispositionReason)
}

func cleanSubstantiveProseSlice(items []string, maxLen int) []string {
	cleaned := cleanRedactedUniqueSlice(items, maxLen)
	if len(cleaned) == 0 {
		return nil
	}
	out := make([]string, 0, len(cleaned))
	for _, s := range cleaned {
		if discIsExplicitFillerToken(s) || discIsLowEffortProseFiller(s) {
			continue
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ApplyEvolutionRiskFeedback filters forward-looking evolution risks against verified
// historical rejection and acceptance decisions, matching either solution-bound keys or
// explicit `risk:<category>:...` identifiers on overlapping safe paths.
func ApplyEvolutionRiskFeedback(
	risks []types.DiscoveryOpportunity,
	rejections []types.RejectionMemoryEntry,
	acceptances []types.AcceptedMemoryEntry,
) ([]types.DiscoveryOpportunity, []types.SuppressedRecommendation) {
	if len(risks) == 0 || (len(rejections) == 0 && len(acceptances) == 0) {
		return risks, nil
	}
	kept, suppressed := ApplyDecisionFeedback(risks, rejections, acceptances)
	if len(kept) == 0 || (len(rejections) == 0 && len(acceptances) == 0) {
		return kept, suppressed
	}

	// Also allow explicit dismissal by canonical `risk:...` ID when decision safe_paths overlap.
	finalKept := make([]types.DiscoveryOpportunity, 0, len(kept))
	for _, risk := range kept {
		riskID := strings.TrimSpace(risk.ID)
		suppressedHere := false
		for _, mem := range rejections {
			if mem.SupersededBy != "" {
				continue
			}
			matchedAlt := ""
			for _, alt := range mem.RejectedAlternatives {
				tAlt := strings.TrimSpace(alt)
				if riskID != "" && strings.HasPrefix(strings.ToLower(tAlt), "risk:") && strings.EqualFold(tAlt, riskID) && pathsOverlapForDecision(mem.SafePaths, risk.EvidenceRefs) {
					matchedAlt = alt
					break
				}
			}
			if matchedAlt == "" {
				continue
			}
			if mem.FreshnessVerified && !mem.Stale && !mem.ContractChanged && !mem.RequirementsChanged {
				suppressed = append(suppressed, types.SuppressedRecommendation{
					OpportunityID:          risk.ID,
					Title:                  risk.Title,
					SuppressedByDecisionID: mem.DecisionID,
					Reason:                 "suppressed_by_verified_unchanged_rejection",
					RejectedAlternative:    matchedAlt,
					RejectionReason:        lookupRejectedAlternativeReason(mem.RejectedAlternativeReasons, matchedAlt, risk),
				})
				suppressedHere = true
				break
			}
			if !risk.ReconsiderationJustified {
				risk.ReconsiderationJustified = true
				if mem.RequirementsChanged {
					risk.ReconsiderationReason = fmt.Sprintf("previous risk rejection %s is stale: requirements changed", mem.DecisionID)
				} else if mem.ContractChanged {
					risk.ReconsiderationReason = fmt.Sprintf("previous risk rejection %s is stale: contract/evidence changed", mem.DecisionID)
				} else if mem.Stale {
					risk.ReconsiderationReason = fmt.Sprintf("previous risk rejection %s is stale (%s)", mem.DecisionID, mem.StaleReason)
				} else {
					risk.ReconsiderationReason = fmt.Sprintf("previous risk rejection %s lacks verified live baseline; reconsideration allowed", mem.DecisionID)
				}
			}
		}
		if !suppressedHere {
			for _, acc := range acceptances {
				if acc.SupersededBy != "" || acc.Reverted {
					continue
				}
				matched := false
				for _, ar := range acc.AcceptedRecommendations {
					tAcc := strings.TrimSpace(ar)
					if riskID != "" && strings.HasPrefix(strings.ToLower(tAcc), "risk:") && strings.EqualFold(tAcc, riskID) && pathsOverlapForDecision(acc.SafePaths, risk.EvidenceRefs) {
						matched = true
						break
					}
				}
				if !matched {
					continue
				}
				if acc.FreshnessVerified && !acc.Stale && !acc.ContractChanged && !acc.RequirementsChanged {
					accReason := strings.TrimSpace(acc.AcceptanceReason)
					if accReason == "" {
						accReason = strings.TrimSpace(acc.Rationale)
					}
					if accReason != "" {
						accReason = redactText(accReason)
					}
					suppressed = append(suppressed, types.SuppressedRecommendation{
						OpportunityID:          risk.ID,
						Title:                  risk.Title,
						SuppressedByDecisionID: acc.DecisionID,
						Reason:                 "suppressed_by_accepted_decision",
						AcceptanceReason:       accReason,
					})
					suppressedHere = true
					break
				}
			}
		}
		if !suppressedHere {
			finalKept = append(finalKept, risk)
		}
	}
	return finalKept, suppressed
}

func pathsOverlapForDecision(safePaths, refs []string) bool {
	if len(safePaths) == 0 {
		return true
	}
	if len(refs) == 0 {
		return false
	}
	refSet := make(map[string]bool, len(refs))
	for _, r := range refs {
		if norm := normalizeSlashPath(ParseCitationPath(r)); norm != "" {
			refSet[norm] = true
		}
	}
	for _, sp := range safePaths {
		if refSet[normalizeSlashPath(sp)] {
			return true
		}
	}
	return false
}

// -----------------------------------------------------------------------------
// Forward-Looking 11-Category Evolution Risk Engine (Strictly SPECULATIVE)
// -----------------------------------------------------------------------------

func discEvolutionRisks(
	idx *discWorkspaceIndex,
	g *types.ProjectKnowledgeGraph,
	perspSet map[types.DiscoveryPerspective]bool,
) []types.DiscoveryOpportunity {
	var out []types.DiscoveryOpportunity
	allow := func(p types.DiscoveryPerspective) bool {
		return len(perspSet) == 0 || perspSet[p]
	}

	// Pick top representative modules deterministically for each risk category so output stays crisp.
	inScopeMods := make([]*discModuleInfo, 0, len(idx.moduleOrder))
	for _, name := range idx.moduleOrder {
		m := idx.modules[name]
		if m.InScope && len(m.SourceFiles) > 0 {
			inScopeMods = append(inScopeMods, m)
		}
	}

	// 1. dependency_growth
	if allow(types.PerspectiveArchitecture) && len(idx.dependencies) > 0 {
		refs := discCapRefs(idx.manifestFiles, 2)
		if len(refs) == 0 {
			for _, d := range idx.dependencies {
				for _, sp := range d.SourcePaths {
					if _, ok := g.Files[sp]; ok {
						refs = append(refs, sp)
					}
				}
				if len(refs) >= 2 {
					break
				}
			}
			refs = discCapRefs(refs, 2)
		}
		if len(refs) > 0 {
			out = append(out, types.DiscoveryOpportunity{
				ID:                      "risk:dependency_growth:workspace",
				Title:                   fmt.Sprintf("Dependency growth and supply-chain drift across %d external dependency(ies)", len(idx.dependencies)),
				Perspective:             types.PerspectiveArchitecture,
				Bucket:                  types.BucketSpeculativeIdea,
				EvolutionCategory:       types.RiskDependencyGrowth,
				EpistemicTier:           types.EpistemicSpeculative,
				WhatIsMissing:           fmt.Sprintf("Workspace tracks %d external dependency(ies) via %s without automated dependency boundary isolation or upgrade guardrails.", len(idx.dependencies), strings.Join(refs, ", ")),
				Problem:                 fmt.Sprintf("External dependency growth across %s lacks thin internal isolation boundaries.", strings.Join(refs, ", ")),
				WhyItMatters:            "Unchecked third-party dependency expansion increases vulnerability exposure, upgrade friction, and build surface over time.",
				ImpactScope:             fmt.Sprintf("Manifests: %s | Workflow: Dependency upgrades, security patching, and release engineering.", strings.Join(refs, ", ")),
				WhyWorthHandling:        "Contains third-party upgrade blast radius and CVE remediation cost before dependency count expands.",
				AffectedWorkflow:        "Dependency upgrades, security patching, and release engineering.",
				EvidenceRefs:            refs,
				ConsequenceIfUnresolved: "Breaking upstream upgrades or CVE remediations require broad refactoring across application modules.",
				RecommendedSolution:     "Wrap external libraries behind narrow internal adapter packages and review new manifest additions against minimal-dependency budgets.",
				Alternatives: []string{
					"Keep direct external imports for now and enforce automated manifest/CVE review checks in CI",
					"Wrap high-churn third-party dependencies behind narrow internal adapter packages",
				},
				EstimatedCost:           "Low-Medium (0.5-1 day to establish adapter boundaries for key external packages).",
				ExpectedBenefit:         "Contains upstream breaking changes and streamlines future security updates.",
				PotentialSideEffects: []string{
					"Thin adapter wrappers add minor boilerplate around external library calls",
				},
				VerificationMethod:      "Audit direct external imports across packages and verify manifest/adapter boundary tests pass under CI checks",
				Assumptions: []string{
					"Third-party dependency count and transitive upgrade cadence will grow as new product capabilities are added.",
					"Upstream libraries will introduce breaking minor/major updates or security advisories over the next 6-12 months.",
				},
				UserValue:          2,
				EngineeringImpact:  4,
				ImplementationCost: 2,
				TechnicalRisk:      2,
				Confidence:         0.60,
			})
		}
	}

	// 2. architectural_constraints (high fan-in/fan-out hotspot)
	if allow(types.PerspectiveArchitecture) {
		var best *discModuleInfo
		for _, m := range inScopeMods {
			if len(m.InternalImporters) >= discHighCouplingThreshold || len(m.InternalImports) >= discHighCouplingThreshold {
				if best == nil || (len(m.InternalImporters)+len(m.InternalImports)) > (len(best.InternalImporters)+len(best.InternalImports)) {
					best = m
				}
			}
		}
		if best != nil {
			refs := discModulePrimaryRefs(best, 2)
			for _, peer := range best.InternalImporters {
				if pm, ok := idx.modules[peer]; ok && len(pm.SourceFiles) > 0 {
					refs = append(refs, pm.SourceFiles[0])
					break
				}
			}
			out = append(out, types.DiscoveryOpportunity{
				ID:                      fmt.Sprintf("risk:architectural_constraints:%s", best.Module),
				Title:                   fmt.Sprintf("Architectural rigidity risk around coupling hub %s", best.Module),
				Perspective:             types.PerspectiveArchitecture,
				Bucket:                  types.BucketSpeculativeIdea,
				EvolutionCategory:       types.RiskArchitecturalConstraints,
				EpistemicTier:           types.EpistemicSpeculative,
				WhatIsMissing:           fmt.Sprintf("Hub module %s (fan-in=%d, fan-out=%d) lacks decoupled sub-domain boundaries to absorb independent subsystem evolution.", best.Module, len(best.InternalImporters), len(best.InternalImports)),
				Problem:                 fmt.Sprintf("Coupling hub %s (fan-in=%d, fan-out=%d) concentrates cross-module dependencies without explicit subsystem seams.", best.Module, len(best.InternalImporters), len(best.InternalImports)),
				WhyItMatters:            "Centralized coupling hubs turn into architectural bottlenecks when teams need to split services, swap storage layers, or ship features independently.",
				ImpactScope:             fmt.Sprintf("Module: %s and %d importer(s) | Workflow: Multi-team feature scaling and subsystem extraction.", best.Module, len(best.InternalImporters)),
				WhyWorthHandling:        "Prevents repo-wide coordinated migrations as additional teams and services depend on this hub.",
				AffectedWorkflow:        fmt.Sprintf("Multi-team feature scaling and subsystem extraction involving %s.", best.Module),
				EvidenceRefs:            refs,
				ConsequenceIfUnresolved: "Future architectural changes require coordinated repo-wide migrations instead of localized iterations.",
				RecommendedSolution:     fmt.Sprintf("Define explicit domain boundaries and stable internal contracts around %s before more modules depend on it.", best.Module),
				Alternatives: []string{
					fmt.Sprintf("Freeze new public helpers on %s and document allowed dependency direction rules first", best.Module),
					fmt.Sprintf("Extract cohesive domain interfaces from %s before adding downstream consumers", best.Module),
				},
				EstimatedCost:           "Medium (2-3 days to formalize internal package boundaries).",
				ExpectedBenefit:         "Preserves architectural optionality for future scaling and modular deployment.",
				PotentialSideEffects: []string{
					"Boundary extraction requires updating import paths across dependent modules",
				},
				VerificationMethod:      fmt.Sprintf("Verify cross-module import tests and dependency checks around %s pass cleanly", best.Module),
				Assumptions: []string{
					"Additional modules and feature teams will build on top of this shared package over future milestones.",
					"Future requirements will demand independent evolution or extraction of subsystems currently coupled to this hub.",
				},
				UserValue:          2,
				EngineeringImpact:  5,
				ImplementationCost: 3,
				TechnicalRisk:      3,
				Confidence:         0.65,
			})
		}
	}

	// 3. scalability (large/central/API module without benchmarks)
	if allow(types.PerspectivePerformance) {
		var best *discModuleInfo
		for _, m := range inScopeMods {
			if len(m.Benchmarks) == 0 && (m.TotalBytes >= discPerfDenseBytes || len(m.Functions) >= 6 || len(m.InternalImporters) >= 2 || len(m.APIs) > 0) {
				if best == nil || m.TotalBytes > best.TotalBytes {
					best = m
				}
			}
		}
		if best != nil {
			out = append(out, types.DiscoveryOpportunity{
				ID:                      fmt.Sprintf("risk:scalability:%s", best.Module),
				Title:                   fmt.Sprintf("Scalability ceiling risk in unbenchmarked module %s", best.Module),
				Perspective:             types.PerspectivePerformance,
				Bucket:                  types.BucketSpeculativeIdea,
				EvolutionCategory:       types.RiskScalability,
				EpistemicTier:           types.EpistemicSpeculative,
				WhatIsMissing:           fmt.Sprintf("Module %s (%d KiB, %d function(s), %d API(s)) lacks scale benchmarks or load characterization tests.", best.Module, (best.TotalBytes+1023)/1024, len(best.Functions), len(best.APIs)),
				Problem:                 fmt.Sprintf("Module %s lacks scale benchmarks characterizing latency/memory behavior at 10x-100x growth.", best.Module),
				WhyItMatters:            "Algorithms and in-memory structures that perform well on small repositories/inputs can degrade super-linearly under 10x-100x growth.",
				ImpactScope:             fmt.Sprintf("Module: %s | Workflow: High-volume production workloads.", best.Module),
				WhyWorthHandling:        "Surfaces super-linear scaling bottlenecks before production input growth causes latency spikes or timeouts.",
				AffectedWorkflow:        fmt.Sprintf("High-volume production workloads routed through %s.", best.Module),
				EvidenceRefs:            discModulePrimaryRefs(best, 3),
				ConsequenceIfUnresolved: "Workload growth triggers memory pressure, tail-latency spikes, or timeout failures requiring emergency rewrites.",
				RecommendedSolution:     fmt.Sprintf("Add parameterized scale benchmarks across 1x/10x/100x input sizes for %s and enforce complexity/memory budgets.", best.Module),
				Alternatives: []string{
					fmt.Sprintf("Run ad-hoc scale load tests in staging before enabling high-volume workloads in %s", best.Module),
					fmt.Sprintf("Add parameterized Benchmark* tests across 1x/10x/100x inputs directly in %s", best.Module),
				},
				EstimatedCost:           "Low-Medium (0.5-1 day to write scale benchmarks and document capacity bounds).",
				ExpectedBenefit:         "Identifies nonlinear scaling limits well before production traffic reaches them.",
				PotentialSideEffects: []string{
					"Synthetic large-scale benchmarks increase CI runtime if run on every commit without `-short` guards",
				},
				VerificationMethod:      fmt.Sprintf("Run parameterized Benchmark* tests with `go test -bench=. -benchmem` on %s across 1x/10x/100x inputs", best.Module),
				Assumptions: []string{
					"Input dataset sizes, request throughput, or workspace scale will grow 10x beyond current development fixtures.",
					"Peak production workloads will stress allocation and algorithmic complexity in this module.",
				},
				UserValue:          3,
				EngineeringImpact:  4,
				ImplementationCost: 2,
				TechnicalRisk:      2,
				Confidence:         0.55,
			})
		}
	}

	// 4. performance_bottlenecks (oversized file or high-fan-in unbenchmarked module)
	if allow(types.PerspectivePerformance) {
		var bestFile string
		var bestSize int64
		for _, fp := range idx.inScopeFiles {
			fs := g.Files[fp]
			if !discIsCodeFile(fs) || isTestFocusPath(fp) {
				continue
			}
			if fs.Size >= 20*1024 && fs.Size > bestSize {
				bestFile = fp
				bestSize = fs.Size
			}
		}
		var refs []string
		targetLabel := ""
		if bestFile != "" {
			refs = []string{bestFile}
			targetLabel = bestFile
		} else {
			for _, m := range inScopeMods {
				if len(m.Benchmarks) == 0 && (len(m.InternalImporters) >= 2 || len(m.Functions) >= discPerfDenseFuncs) {
					refs = discModulePrimaryRefs(m, 2)
					targetLabel = m.Module
					break
				}
			}
		}
		if len(refs) > 0 {
			out = append(out, types.DiscoveryOpportunity{
				ID:                      fmt.Sprintf("risk:performance_bottlenecks:%s", targetLabel),
				Title:                   fmt.Sprintf("Latent performance bottleneck risk in %s", targetLabel),
				Perspective:             types.PerspectivePerformance,
				Bucket:                  types.BucketSpeculativeIdea,
				EvolutionCategory:       types.RiskPerformanceBottlenecks,
				EpistemicTier:           types.EpistemicSpeculative,
				WhatIsMissing:           fmt.Sprintf("High-volume code unit %s lacks automated allocation and latency regression benchmarks.", targetLabel),
				Problem:                 fmt.Sprintf("Hot-path unit %s lacks profiling baselines or allocation benchmarks.", targetLabel),
				WhyItMatters:            "Concentrated execution paths without profiling baselines frequently harbor hidden allocations, lock contention, or repeated work.",
				ImpactScope:             fmt.Sprintf("Unit: %s | Workflow: Repeated hot-path execution.", targetLabel),
				WhyWorthHandling:        "Prevents silent compounding allocations or contention regressions across releases.",
				AffectedWorkflow:        fmt.Sprintf("Repeated hot-path execution passing through %s.", targetLabel),
				EvidenceRefs:            refs,
				ConsequenceIfUnresolved: "Latency regresses silently across releases and degrades responsiveness under sustained traffic.",
				RecommendedSolution:     fmt.Sprintf("Profile critical routines in %s with pprof and add CI-ready benchmark suites for hot paths.", targetLabel),
				Alternatives: []string{
					fmt.Sprintf("Capture periodic CPU/heap pprof traces for %s during release qualification", targetLabel),
					fmt.Sprintf("Add allocation-reporting micro-benchmarks directly for hot routines in %s", targetLabel),
				},
				EstimatedCost:           "Low (0.5 day to profile and add hot-path benchmarks).",
				ExpectedBenefit:         "Prevents compounding latency regressions as call frequency increases.",
				PotentialSideEffects: []string{
					"Micro-benchmark thresholds need noise margins across different CI runner hardware",
				},
				VerificationMethod:      fmt.Sprintf("Run `go test -bench=. -benchmem` and pprof allocation checks targeting %s", targetLabel),
				Assumptions: []string{
					"Call frequency into this module/file will grow under sustained production usage.",
					"Future feature additions will layer extra work onto existing hot paths without continuous profiling.",
				},
				UserValue:          3,
				EngineeringImpact:  4,
				ImplementationCost: 2,
				TechnicalRisk:      2,
				Confidence:         0.55,
			})
		}
	}

	// 5. extensibility
	if allow(types.PerspectiveExtensibility) {
		var best *discModuleInfo
		for _, m := range inScopeMods {
			if len(m.ExportedStructs) >= 1 && (len(m.Interfaces) == 0 || len(m.ExportedStructs) >= 2*len(m.Interfaces)) {
				if best == nil || len(m.ExportedStructs) > len(best.ExportedStructs) {
					best = m
				}
			}
		}
		if best != nil {
			out = append(out, types.DiscoveryOpportunity{
				ID:                      fmt.Sprintf("risk:extensibility:%s", best.Module),
				Title:                   fmt.Sprintf("Extensibility friction risk from concrete-heavy types in %s", best.Module),
				Perspective:             types.PerspectiveExtensibility,
				Bucket:                  types.BucketSpeculativeIdea,
				EvolutionCategory:       types.RiskExtensibility,
				EpistemicTier:           types.EpistemicSpeculative,
				WhatIsMissing:           fmt.Sprintf("Module %s exports %d concrete struct(s) vs %d interface(s), leaving few extension seams.", best.Module, len(best.ExportedStructs), len(best.Interfaces)),
				Problem:                 fmt.Sprintf("Concrete-heavy exports in %s (%d concrete struct(s), %d interface(s)) limit future plugin/backend substitution.", best.Module, len(best.ExportedStructs), len(best.Interfaces)),
				WhyItMatters:            "Concrete-heavy contracts resist plugging in new providers, protocols, or storage engines cleanly.",
				ImpactScope:             fmt.Sprintf("Module: %s | Workflow: Adding new provider adapters or backend implementations.", best.Module),
				WhyWorthHandling:        "Keeps future integration variants cleanly isolated instead of branching conditionals inside core structs.",
				AffectedWorkflow:        fmt.Sprintf("Adding new provider implementations or adapters integrating with %s.", best.Module),
				EvidenceRefs:            discModulePrimaryRefs(best, 3),
				ConsequenceIfUnresolved: "New integration variants require branching conditionals inside core structs rather than clean extension points.",
				RecommendedSolution:     fmt.Sprintf("Define minimal extension interfaces in %s at natural variation points before adding second implementations.", best.Module),
				Alternatives: []string{
					fmt.Sprintf("Wait until a second backend implementation arrives before extracting interfaces in %s", best.Module),
					fmt.Sprintf("Define minimal behavior-focused interfaces in %s now for high-churn variation points", best.Module),
				},
				EstimatedCost:           "Low-Medium (0.5-1 day when introducing the next integration).",
				ExpectedBenefit:         "Reduces invasive edits when expanding supported providers or workflows.",
				PotentialSideEffects: []string{
					"Premature interfaces can over-constrain signatures before a second concrete implementation is known",
				},
				VerificationMethod:      fmt.Sprintf("Add interface compliance checks and mock-implementation tests in %s", best.Module),
				Assumptions: []string{
					"Future releases will require multiple backends, plugins, or alternative implementations behind this module.",
					"Callers will continue binding directly to exported concrete structs unless interfaces are introduced.",
				},
				UserValue:          2,
				EngineeringImpact:  4,
				ImplementationCost: 2,
				TechnicalRisk:      2,
				Confidence:         0.55,
			})
		}
	}

	// 6. api_evolution
	if allow(types.PerspectiveCompatibility) {
		var best *discModuleInfo
		for _, m := range inScopeMods {
			if len(m.APIs) > 0 || len(m.ExportedFuncs) >= 3 {
				if best == nil || len(m.APIs) > len(best.APIs) || (len(m.APIs) == len(best.APIs) && len(m.ExportedFuncs) > len(best.ExportedFuncs)) {
					best = m
				}
			}
		}
		if best != nil {
			out = append(out, types.DiscoveryOpportunity{
				ID:                      fmt.Sprintf("risk:api_evolution:%s", best.Module),
				Title:                   fmt.Sprintf("API evolution and versioning risk for %s", best.Module),
				Perspective:             types.PerspectiveCompatibility,
				Bucket:                  types.BucketSpeculativeIdea,
				EvolutionCategory:       types.RiskAPIEvolution,
				EpistemicTier:           types.EpistemicSpeculative,
				WhatIsMissing:           fmt.Sprintf("Public surface in %s (%d API endpoint(s)/command(s), %d exported function(s)) lacks explicit deprecation and version-evolution test coverage.", best.Module, len(best.APIs), len(best.ExportedFuncs)),
				Problem:                 fmt.Sprintf("Public contract surface in %s lacks explicit schema versioning and deprecation test coverage.", best.Module),
				WhyItMatters:            "As request/response payloads and CLI flags evolve, unversioned contracts force breaking updates on callers.",
				ImpactScope:             fmt.Sprintf("Module: %s | Workflow: Client upgrades and API lifecycle management.", best.Module),
				WhyWorthHandling:        "Protects automation scripts and external consumers from silent breaking API/CLI shifts across releases.",
				AffectedWorkflow:        fmt.Sprintf("Client upgrades and API lifecycle management for %s.", best.Module),
				EvidenceRefs:            discModulePrimaryRefs(best, 3),
				ConsequenceIfUnresolved: "Adding optional fields or changing parameter semantics breaks existing automation scripts and external consumers.",
				RecommendedSolution:     fmt.Sprintf("Adopt additive-only evolution rules, explicit schema versioning, and contract snapshot tests for %s.", best.Module),
				Alternatives: []string{
					fmt.Sprintf("Enforce additive-only contract review rules in PR checklists for %s", best.Module),
					fmt.Sprintf("Add versioned contract snapshot tests and explicit schema version fields in %s", best.Module),
				},
				EstimatedCost:           "Low-Medium (0.5-1 day to establish versioning conventions and contract fixtures).",
				ExpectedBenefit:         "Enables non-breaking iterative API improvements across releases.",
				PotentialSideEffects: []string{
					"Deprecated compatibility fields must be maintained across the supported release window",
				},
				VerificationMethod:      fmt.Sprintf("Run contract snapshot tests in %s asserting additive-only payload and CLI compatibility", best.Module),
				Assumptions: []string{
					"External clients, scripts, or downstream services will pin to current endpoints/flags across multiple release cycles.",
					"New parameters and response fields will be added iteratively without synchronized client/server upgrades.",
				},
				UserValue:          4,
				EngineeringImpact:  4,
				ImplementationCost: 2,
				TechnicalRisk:      2,
				Confidence:         0.60,
			})
		}
	}

	// 7. data_migration
	if allow(types.PerspectiveCompatibility) {
		var best *discModuleInfo
		var modelNames []string
		for _, m := range inScopeMods {
			var names []string
			for _, dm := range m.DataModels {
				if discIsPersistedModel(dm) {
					names = append(names, dm.Name)
				}
			}
			if len(names) == 0 && len(m.ExportedStructs) >= 2 {
				for _, dm := range m.ExportedStructs {
					names = append(names, dm.Name)
				}
			}
			if len(names) > 0 && (best == nil || len(names) > len(modelNames)) {
				best = m
				modelNames = names
			}
		}
		if best != nil {
			out = append(out, types.DiscoveryOpportunity{
				ID:                      fmt.Sprintf("risk:data_migration:%s", best.Module),
				Title:                   fmt.Sprintf("Schema evolution and data migration risk in %s", best.Module),
				Perspective:             types.PerspectiveCompatibility,
				Bucket:                  types.BucketSpeculativeIdea,
				EvolutionCategory:       types.RiskDataMigration,
				EpistemicTier:           types.EpistemicSpeculative,
				WhatIsMissing:           fmt.Sprintf("Data models in %s (%s) have no verified backward-compatibility migration or old-payload deserialization tests.", best.Module, strings.Join(discCapStrings(modelNames, 4), ", ")),
				Problem:                 fmt.Sprintf("Persisted data models in %s (%s) lack schema versioning and legacy deserialization tests.", best.Module, strings.Join(discCapStrings(modelNames, 4), ", ")),
				WhyItMatters:            "Persisted records, caches, or serialized configs outlive binary deployments and fail when field types or defaults change without migration logic.",
				ImpactScope:             fmt.Sprintf("Module: %s | Workflow: Upgrading stored user data and persisted workspace state.", best.Module),
				WhyWorthHandling:        "Prevents binary upgrades from corrupting or rejecting previously persisted user records.",
				AffectedWorkflow:        fmt.Sprintf("Upgrading existing workspaces/databases that persist %s data models.", best.Module),
				EvidenceRefs:            discModulePrimaryRefs(best, 3),
				ConsequenceIfUnresolved: "Upgrades corrupt or reject previously persisted state, requiring manual operator recovery.",
				RecommendedSolution:     fmt.Sprintf("Version persisted schemas in %s and add fixture tests loading legacy serialized records cleanly.", best.Module),
				Alternatives: []string{
					fmt.Sprintf("Ensure new fields in %s remain optional with zero-value defaults and document upgrade notes", best.Module),
					fmt.Sprintf("Add explicit schema_version fields and N-1 persisted payload round-trip tests in %s", best.Module),
				},
				EstimatedCost:           "Medium (1 day to add schema version fields and legacy fixture tests).",
				ExpectedBenefit:         "Guarantees safe forward upgrades across stored user data.",
				PotentialSideEffects: []string{
					"Schema migration hooks and legacy JSON fixtures must stay maintained across major releases",
				},
				VerificationMethod:      fmt.Sprintf("Add legacy fixture deserialization tests in %s validating forward upgrade defaults", best.Module),
				Assumptions: []string{
					"Serialized or persisted instances of these data models will survive across version upgrades.",
					"Future requirements will add, rename, or restructure fields on these data models.",
				},
				UserValue:          4,
				EngineeringImpact:  4,
				ImplementationCost: 2,
				TechnicalRisk:      3,
				Confidence:         0.60,
			})
		}
	}

	// 8. concurrency
	if allow(types.PerspectiveReliability) {
		var best *discModuleInfo
		for _, m := range inScopeMods {
			if len(m.Tests) == 0 && (len(m.APIs) > 0 || len(m.MutatingFuncs) > 0 || len(m.InternalImporters) >= 2) {
				if best == nil || (len(m.APIs)+len(m.MutatingFuncs)+len(m.InternalImporters)) > (len(best.APIs)+len(best.MutatingFuncs)+len(best.InternalImporters)) {
					best = m
				}
			}
		}
		if best != nil {
			out = append(out, types.DiscoveryOpportunity{
				ID:                      fmt.Sprintf("risk:concurrency:%s", best.Module),
				Title:                   fmt.Sprintf("Concurrency and race-condition risk in untested module %s", best.Module),
				Perspective:             types.PerspectiveReliability,
				Bucket:                  types.BucketSpeculativeIdea,
				EvolutionCategory:       types.RiskConcurrency,
				EpistemicTier:           types.EpistemicSpeculative,
				WhatIsMissing:           fmt.Sprintf("Shared/mutating module %s has zero automated tests, leaving concurrent access safety unverified under `-race`.", best.Module),
				Problem:                 fmt.Sprintf("Untested shared/mutating module %s lacks parallel race verification.", best.Module),
				WhyItMatters:            "Concurrent requests or background workers sharing unguarded state produce intermittent data races and panics that are costly to diagnose.",
				ImpactScope:             fmt.Sprintf("Module: %s | Workflow: Concurrent request handling and shared-state updates.", best.Module),
				WhyWorthHandling:        "Eliminates latent data races and concurrent-write panics before parallel load grows.",
				AffectedWorkflow:        fmt.Sprintf("Concurrent request handling and shared-state updates in %s.", best.Module),
				EvidenceRefs:            discModulePrimaryRefs(best, 3),
				ConsequenceIfUnresolved: "Under parallel load, map concurrent-write panics or torn state updates cause sporadic production failures.",
				RecommendedSolution:     fmt.Sprintf("Add parallel unit tests running under `go test -race` for shared state and API handlers in %s.", best.Module),
				Alternatives: []string{
					fmt.Sprintf("Isolate shared state into immutable copies or single-owner actors inside %s", best.Module),
					fmt.Sprintf("Audit mutex/CAS synchronization and add parallel `-race` stress tests in %s", best.Module),
				},
				EstimatedCost:           "Low-Medium (0.5-1 day to write parallel race tests and audit synchronization).",
				ExpectedBenefit:         "Eliminates latent data races before concurrency scales up.",
				PotentialSideEffects: []string{
					"Parallel race tests add synchronization or lock contention if locks are held too broadly",
				},
				VerificationMethod:      fmt.Sprintf("Run `go test -race -count=5 ./%s/...` covering concurrent callers", strings.TrimPrefix(best.Module, "./")),
				Assumptions: []string{
					"Multiple goroutines, parallel requests, or concurrent sessions will invoke this module simultaneously in production.",
					"Shared in-memory structures or workspace resources in this module will experience overlapping reads and writes.",
				},
				UserValue:          4,
				EngineeringImpact:  5,
				ImplementationCost: 2,
				TechnicalRisk:      3,
				Confidence:         0.60,
			})
		}
	}

	// 9. maintainability
	if allow(types.PerspectiveMaintainability) {
		var targetRefs []string
		targetName := ""
		for _, fp := range idx.inScopeFiles {
			fs := g.Files[fp]
			if discIsCodeFile(fs) && !isTestFocusPath(fp) && fs.Size > discOversizedFileBytes {
				targetRefs = []string{fp}
				targetName = fp
				break
			}
		}
		if len(targetRefs) == 0 {
			for _, m := range inScopeMods {
				if len(m.SourceFiles) >= 4 || len(m.Tests) == 0 {
					targetRefs = discModulePrimaryRefs(m, 3)
					targetName = m.Module
					break
				}
			}
		}
		if len(targetRefs) > 0 {
			out = append(out, types.DiscoveryOpportunity{
				ID:                      fmt.Sprintf("risk:maintainability:%s", targetName),
				Title:                   fmt.Sprintf("Long-term maintainability decay risk in %s", targetName),
				Perspective:             types.PerspectiveMaintainability,
				Bucket:                  types.BucketSpeculativeIdea,
				EvolutionCategory:       types.RiskMaintainability,
				EpistemicTier:           types.EpistemicSpeculative,
				WhatIsMissing:           fmt.Sprintf("Code unit %s exhibits elevated file/module size or missing test guardrails needed for safe multi-contributor maintenance.", targetName),
				Problem:                 fmt.Sprintf("Unit %s faces elevated size/complexity or missing test guardrails.", targetName),
				WhyItMatters:            "As team size and feature count grow, oversized or untested areas accumulate workarounds faster than engineers can safely refactor them.",
				ImpactScope:             fmt.Sprintf("Unit: %s | Workflow: Parallel contributor edits and bug fixing.", targetName),
				WhyWorthHandling:        "Prevents delivery slowdown, high cognitive overhead, and merge-conflict hotspots.",
				AffectedWorkflow:        fmt.Sprintf("Parallel contributor edits and bug fixing in %s.", targetName),
				EvidenceRefs:            targetRefs,
				ConsequenceIfUnresolved: "Delivery velocity slows and defect rates rise due to high cognitive overhead and frequent merge conflicts.",
				RecommendedSolution:     fmt.Sprintf("Break %s into smaller well-tested units and enforce module size/test expectations during code review.", targetName),
				Alternatives: []string{
					fmt.Sprintf("Add characterization tests around %s first before scheduling incremental splits", targetName),
					fmt.Sprintf("Split %s immediately by cohesive responsibility with dedicated unit tests", targetName),
				},
				EstimatedCost:           "Medium (1-2 days of incremental refactoring).",
				ExpectedBenefit:         "Sustains fast onboarding and low-risk feature iteration over time.",
				PotentialSideEffects: []string{
					"File splitting touches import graphs and temporarily increases branch rebase friction",
				},
				VerificationMethod:      fmt.Sprintf("Verify file/module test coverage and `go test -race ./...` remain green after refactoring %s", targetName),
				Assumptions: []string{
					"Multiple engineers will modify this area concurrently across upcoming release cycles.",
					"Additional feature flags, edge cases, and integrations will be added to this file/module.",
				},
				UserValue:          2,
				EngineeringImpact:  4,
				ImplementationCost: 2,
				TechnicalRisk:      2,
				Confidence:         0.60,
			})
		}
	}

	// 10. compatibility
	if allow(types.PerspectiveCompatibility) {
		var best *discModuleInfo
		for _, m := range inScopeMods {
			if len(m.CompatTestFiles) == 0 && (len(m.APIs) > 0 || len(m.ExportedStructs) > 0 || len(m.Interfaces) > 0) {
				if best == nil || (len(m.APIs)+len(m.ExportedStructs)) > (len(best.APIs)+len(best.ExportedStructs)) {
					best = m
				}
			}
		}
		if best != nil {
			out = append(out, types.DiscoveryOpportunity{
				ID:                      fmt.Sprintf("risk:compatibility:%s", best.Module),
				Title:                   fmt.Sprintf("Cross-version compatibility regression risk in %s", best.Module),
				Perspective:             types.PerspectiveCompatibility,
				Bucket:                  types.BucketSpeculativeIdea,
				EvolutionCategory:       types.RiskCompatibility,
				EpistemicTier:           types.EpistemicSpeculative,
				WhatIsMissing:           fmt.Sprintf("Exported contracts in %s (%d API(s), %d exported type(s)) lack automated compatibility regression suites.", best.Module, len(best.APIs), len(best.ExportedStructs)+len(best.Interfaces)),
				Problem:                 fmt.Sprintf("Exported contracts in %s lack N-1 compatibility regression tests.", best.Module),
				WhyItMatters:            "Without automated compatibility checks, subtle behavioral or wire-format shifts break older clients and mixed-version deployments.",
				ImpactScope:             fmt.Sprintf("Module: %s | Workflow: Rolling upgrades and multi-version consumer interoperability.", best.Module),
				WhyWorthHandling:        "Protects asynchronous client/server upgrades against accidental wire-format regressions.",
				AffectedWorkflow:        fmt.Sprintf("Rolling upgrades and multi-version interoperability for %s consumers.", best.Module),
				EvidenceRefs:            discModulePrimaryRefs(best, 3),
				ConsequenceIfUnresolved: "Consumers experience unexpected deserialization failures or incompatible responses during incremental rollouts.",
				RecommendedSolution:     fmt.Sprintf("Maintain versioned compatibility fixtures in %s testing both current and N-1 client payloads.", best.Module),
				Alternatives: []string{
					fmt.Sprintf("Add golden JSON round-trip assertions to existing tests in %s", best.Module),
					fmt.Sprintf("Maintain dedicated N-1 compatibility test fixtures and wire contract checks in %s", best.Module),
				},
				EstimatedCost:           "Low (0.5 day to add N-1 contract regression fixtures).",
				ExpectedBenefit:         "Protects backward compatibility across asynchronous client/server upgrades.",
				PotentialSideEffects: []string{
					"Golden fixtures must be regenerated explicitly on intentional major-version protocol bumps",
				},
				VerificationMethod:      fmt.Sprintf("Run N-1 contract fixture and JSON round-trip tests covering %s", best.Module),
				Assumptions: []string{
					"Downstream consumers will upgrade asynchronously rather than in lockstep with server releases.",
					"Exported structures and endpoints in this module will remain part of a supported compatibility window.",
				},
				UserValue:          4,
				EngineeringImpact:  4,
				ImplementationCost: 2,
				TechnicalRisk:      2,
				Confidence:         0.60,
			})
		}
	}

	// 11. failure_recovery
	if allow(types.PerspectiveReliability) {
		var best *discModuleInfo
		for _, m := range inScopeMods {
			if len(m.Tests) == 0 && (m.IsEntrypoint || len(m.APIs) > 0 || len(m.MutatingFuncs) > 0) {
				if best == nil || len(m.MutatingFuncs)+len(m.APIs) > len(best.MutatingFuncs)+len(best.APIs) {
					best = m
				}
			}
		}
		if best != nil {
			out = append(out, types.DiscoveryOpportunity{
				ID:                      fmt.Sprintf("risk:failure_recovery:%s", best.Module),
				Title:                   fmt.Sprintf("Failure-recovery and partial-fault resilience risk in %s", best.Module),
				Perspective:             types.PerspectiveReliability,
				Bucket:                  types.BucketSpeculativeIdea,
				EvolutionCategory:       types.RiskFailureRecovery,
				EpistemicTier:           types.EpistemicSpeculative,
				WhatIsMissing:           fmt.Sprintf("Entrypoint/mutating module %s has zero automated fault-injection or recovery tests.", best.Module),
				Problem:                 fmt.Sprintf("Entrypoint/mutating module %s lacks automated fault-injection and partial-failure recovery tests.", best.Module),
				WhyItMatters:            "Untested error and crash paths risk leaving partial writes, leaked resources, or unrecoverable state when I/O or downstream calls fail.",
				ImpactScope:             fmt.Sprintf("Module: %s | Workflow: Error recovery, retries, and restart behavior.", best.Module),
				WhyWorthHandling:        "Prevents transient faults or crashes from corrupting persisted state or triggering outages.",
				AffectedWorkflow:        fmt.Sprintf("Error recovery and restart behavior for workflows handled by %s.", best.Module),
				EvidenceRefs:            discModulePrimaryRefs(best, 3),
				ConsequenceIfUnresolved: "Transient storage, network, or process failures cause cascading outages or require manual state cleanup.",
				RecommendedSolution:     fmt.Sprintf("Add fault-injection tests in %s verifying atomic rollback, idempotent retries, and clean error propagation.", best.Module),
				Alternatives: []string{
					fmt.Sprintf("Add explicit error-propagation assertions for storage/I/O failures in %s", best.Module),
					fmt.Sprintf("Introduce atomic staging/rollback and fault-injection restart tests in %s", best.Module),
				},
				EstimatedCost:           "Medium (1 day to add fault-injection and restart recovery tests).",
				ExpectedBenefit:         "Improves operational resilience and reduces incident recovery time.",
				PotentialSideEffects: []string{
					"Atomic persistence and retry wrappers add slight write amplification on hot paths",
				},
				VerificationMethod:      fmt.Sprintf("Run fault-injection and restart-recovery unit tests targeting %s under `-race`", best.Module),
				Assumptions: []string{
					"Partial I/O errors, downstream timeouts, or mid-operation process crashes will occur in production.",
					"Operators expect safe restartability without manual data repair after transient failures.",
				},
				UserValue:          4,
				EngineeringImpact:  5,
				ImplementationCost: 2,
				TechnicalRisk:      3,
				Confidence:         0.60,
			})
		}
	}

	return out
}
