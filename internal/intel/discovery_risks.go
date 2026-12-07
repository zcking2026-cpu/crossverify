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

// ActionTierForOpportunity maps a DiscoveryOpportunity to one of three explicit decision tiers:
// mandatory_correction, optional_improvement, or speculative_idea.
func ActionTierForOpportunity(opp types.DiscoveryOpportunity) types.DiscoveryActionTier {
	cls := ClassifyDiscoveryOpportunity(opp)
	switch cls {
	case types.DiscoveryRequiredOmission, types.DiscoveryConfirmedDefect:
		return types.ActionTierMandatoryCorrection
	case types.DiscoverySpeculativeFutureIdea:
		return types.ActionTierSpeculativeIdea
	default:
		return types.ActionTierOptionalImprovement
	}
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
	if len(items) == 0 {
		return nil, nil, nil, nil
	}
	limit := discNormalizeMaxItems(maxItems)
	preCapKept := make([]types.DiscoveryOpportunity, 0, len(items))
	var prunedKeys []string
	var modelPrunedKeys []string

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
				continue
			}
			if mandatoryOrOptionalCount > 0 && specKept >= specCap {
				key := "opp:" + discDedupKey(it)
				prunedKeys = append(prunedKeys, key)
				if it.SourceKind == "model_inference" {
					modelPrunedKeys = append(modelPrunedKeys, key)
				}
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
	return kept, preCapKept, prunedKeys, modelPrunedKeys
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
	if len(items) == 0 {
		return nil, nil, nil, nil
	}
	limit := discNormalizeMaxItems(maxItems)
	preCapKept := make([]types.DiscoveryOpportunity, 0, len(items))
	var prunedKeys []string
	var modelPrunedKeys []string
	for _, it := range items {
		if isLowValueDiscoveryNoise(it) {
			key := "risk:" + discDedupKey(it)
			prunedKeys = append(prunedKeys, key)
			if it.SourceKind == "model_inference" {
				modelPrunedKeys = append(modelPrunedKeys, key)
			}
			continue
		}
		preCapKept = append(preCapKept, it)
	}
	kept := preCapKept
	if len(kept) > limit {
		kept = kept[:limit:limit]
	}
	return kept, preCapKept, prunedKeys, modelPrunedKeys
}

// BuildDiscoveryRankingSummary builds tier counts and pruned low-value diagnostics.
func BuildDiscoveryRankingSummary(opps, risks []types.DiscoveryOpportunity, prunedLowValue int) *types.DiscoveryRankingSummary {
	sum := &types.DiscoveryRankingSummary{
		PrunedLowValueCount: prunedLowValue,
	}
	for _, it := range opps {
		tier := it.ActionTier
		if !tier.IsValid() {
			tier = ActionTierForOpportunity(it)
		}
		switch tier {
		case types.ActionTierMandatoryCorrection:
			sum.MandatoryCorrections++
		case types.ActionTierOptionalImprovement:
			sum.OptionalImprovements++
		case types.ActionTierSpeculativeIdea:
			sum.SpeculativeIdeas++
		}
	}
	sum.SpeculativeIdeas += len(risks)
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
	tierA := actionTierRank(ActionTierForOpportunity(a))
	tierB := actionTierRank(ActionTierForOpportunity(b))
	if tierA != tierB {
		return tierA < tierB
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
				EvolutionCategory:       types.RiskDependencyGrowth,
				EpistemicTier:           types.EpistemicSpeculative,
				WhatIsMissing:           fmt.Sprintf("Workspace tracks %d external dependency(ies) via %s without automated dependency boundary isolation or upgrade guardrails.", len(idx.dependencies), strings.Join(refs, ", ")),
				WhyItMatters:            "Unchecked third-party dependency expansion increases vulnerability exposure, upgrade friction, and build surface over time.",
				AffectedWorkflow:        "Dependency upgrades, security patching, and release engineering.",
				EvidenceRefs:            refs,
				ConsequenceIfUnresolved: "Breaking upstream upgrades or CVE remediations require broad refactoring across application modules.",
				RecommendedSolution:     "Wrap external libraries behind narrow internal adapter packages and review new manifest additions against minimal-dependency budgets.",
				EstimatedCost:           "Low-Medium (0.5-1 day to establish adapter boundaries for key external packages).",
				ExpectedBenefit:         "Contains upstream breaking changes and streamlines future security updates.",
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
				EvolutionCategory:       types.RiskArchitecturalConstraints,
				EpistemicTier:           types.EpistemicSpeculative,
				WhatIsMissing:           fmt.Sprintf("Hub module %s (fan-in=%d, fan-out=%d) lacks decoupled sub-domain boundaries to absorb independent subsystem evolution.", best.Module, len(best.InternalImporters), len(best.InternalImports)),
				WhyItMatters:            "Centralized coupling hubs turn into architectural bottlenecks when teams need to split services, swap storage layers, or ship features independently.",
				AffectedWorkflow:        fmt.Sprintf("Multi-team feature scaling and subsystem extraction involving %s.", best.Module),
				EvidenceRefs:            refs,
				ConsequenceIfUnresolved: "Future architectural changes require coordinated repo-wide migrations instead of localized iterations.",
				RecommendedSolution:     fmt.Sprintf("Define explicit domain boundaries and stable internal contracts around %s before more modules depend on it.", best.Module),
				EstimatedCost:           "Medium (2-3 days to formalize internal package boundaries).",
				ExpectedBenefit:         "Preserves architectural optionality for future scaling and modular deployment.",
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
				EvolutionCategory:       types.RiskScalability,
				EpistemicTier:           types.EpistemicSpeculative,
				WhatIsMissing:           fmt.Sprintf("Module %s (%d KiB, %d function(s), %d API(s)) lacks scale benchmarks or load characterization tests.", best.Module, (best.TotalBytes+1023)/1024, len(best.Functions), len(best.APIs)),
				WhyItMatters:            "Algorithms and in-memory structures that perform well on small repositories/inputs can degrade super-linearly under 10x-100x growth.",
				AffectedWorkflow:        fmt.Sprintf("High-volume production workloads routed through %s.", best.Module),
				EvidenceRefs:            discModulePrimaryRefs(best, 3),
				ConsequenceIfUnresolved: "Workload growth triggers memory pressure, tail-latency spikes, or timeout failures requiring emergency rewrites.",
				RecommendedSolution:     fmt.Sprintf("Add parameterized scale benchmarks across 1x/10x/100x input sizes for %s and enforce complexity/memory budgets.", best.Module),
				EstimatedCost:           "Low-Medium (0.5-1 day to write scale benchmarks and document capacity bounds).",
				ExpectedBenefit:         "Identifies nonlinear scaling limits well before production traffic reaches them.",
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
				EvolutionCategory:       types.RiskPerformanceBottlenecks,
				EpistemicTier:           types.EpistemicSpeculative,
				WhatIsMissing:           fmt.Sprintf("High-volume code unit %s lacks automated allocation and latency regression benchmarks.", targetLabel),
				WhyItMatters:            "Concentrated execution paths without profiling baselines frequently harbor hidden allocations, lock contention, or repeated work.",
				AffectedWorkflow:        fmt.Sprintf("Repeated hot-path execution passing through %s.", targetLabel),
				EvidenceRefs:            refs,
				ConsequenceIfUnresolved: "Latency regresses silently across releases and degrades responsiveness under sustained traffic.",
				RecommendedSolution:     fmt.Sprintf("Profile critical routines in %s with pprof and add CI-ready benchmark suites for hot paths.", targetLabel),
				EstimatedCost:           "Low (0.5 day to profile and add hot-path benchmarks).",
				ExpectedBenefit:         "Prevents compounding latency regressions as call frequency increases.",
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
				EvolutionCategory:       types.RiskExtensibility,
				EpistemicTier:           types.EpistemicSpeculative,
				WhatIsMissing:           fmt.Sprintf("Module %s exports %d concrete struct(s) vs %d interface(s), leaving few extension seams.", best.Module, len(best.ExportedStructs), len(best.Interfaces)),
				WhyItMatters:            "Concrete-heavy contracts resist plugging in new providers, protocols, or storage engines cleanly.",
				AffectedWorkflow:        fmt.Sprintf("Adding new provider implementations or adapters integrating with %s.", best.Module),
				EvidenceRefs:            discModulePrimaryRefs(best, 3),
				ConsequenceIfUnresolved: "New integration variants require branching conditionals inside core structs rather than clean extension points.",
				RecommendedSolution:     fmt.Sprintf("Define minimal extension interfaces in %s at natural variation points before adding second implementations.", best.Module),
				EstimatedCost:           "Low-Medium (0.5-1 day when introducing the next integration).",
				ExpectedBenefit:         "Reduces invasive edits when expanding supported providers or workflows.",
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
				EvolutionCategory:       types.RiskAPIEvolution,
				EpistemicTier:           types.EpistemicSpeculative,
				WhatIsMissing:           fmt.Sprintf("Public surface in %s (%d API endpoint(s)/command(s), %d exported function(s)) lacks explicit deprecation and version-evolution test coverage.", best.Module, len(best.APIs), len(best.ExportedFuncs)),
				WhyItMatters:            "As request/response payloads and CLI flags evolve, unversioned contracts force breaking updates on callers.",
				AffectedWorkflow:        fmt.Sprintf("Client upgrades and API lifecycle management for %s.", best.Module),
				EvidenceRefs:            discModulePrimaryRefs(best, 3),
				ConsequenceIfUnresolved: "Adding optional fields or changing parameter semantics breaks existing automation scripts and external consumers.",
				RecommendedSolution:     fmt.Sprintf("Adopt additive-only evolution rules, explicit schema versioning, and contract snapshot tests for %s.", best.Module),
				EstimatedCost:           "Low-Medium (0.5-1 day to establish versioning conventions and contract fixtures).",
				ExpectedBenefit:         "Enables non-breaking iterative API improvements across releases.",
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
				EvolutionCategory:       types.RiskDataMigration,
				EpistemicTier:           types.EpistemicSpeculative,
				WhatIsMissing:           fmt.Sprintf("Data models in %s (%s) have no verified backward-compatibility migration or old-payload deserialization tests.", best.Module, strings.Join(discCapStrings(modelNames, 4), ", ")),
				WhyItMatters:            "Persisted records, caches, or serialized configs outlive binary deployments and fail when field types or defaults change without migration logic.",
				AffectedWorkflow:        fmt.Sprintf("Upgrading existing workspaces/databases that persist %s data models.", best.Module),
				EvidenceRefs:            discModulePrimaryRefs(best, 3),
				ConsequenceIfUnresolved: "Upgrades corrupt or reject previously persisted state, requiring manual operator recovery.",
				RecommendedSolution:     fmt.Sprintf("Version persisted schemas in %s and add fixture tests loading legacy serialized records cleanly.", best.Module),
				EstimatedCost:           "Medium (1 day to add schema version fields and legacy fixture tests).",
				ExpectedBenefit:         "Guarantees safe forward upgrades across stored user data.",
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
				EvolutionCategory:       types.RiskConcurrency,
				EpistemicTier:           types.EpistemicSpeculative,
				WhatIsMissing:           fmt.Sprintf("Shared/mutating module %s has zero automated tests, leaving concurrent access safety unverified under `-race`.", best.Module),
				WhyItMatters:            "Concurrent requests or background workers sharing unguarded state produce intermittent data races and panics that are costly to diagnose.",
				AffectedWorkflow:        fmt.Sprintf("Concurrent request handling and shared-state updates in %s.", best.Module),
				EvidenceRefs:            discModulePrimaryRefs(best, 3),
				ConsequenceIfUnresolved: "Under parallel load, map concurrent-write panics or torn state updates cause sporadic production failures.",
				RecommendedSolution:     fmt.Sprintf("Add parallel unit tests running under `go test -race` for shared state and API handlers in %s.", best.Module),
				EstimatedCost:           "Low-Medium (0.5-1 day to write parallel race tests and audit synchronization).",
				ExpectedBenefit:         "Eliminates latent data races before concurrency scales up.",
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
				EvolutionCategory:       types.RiskMaintainability,
				EpistemicTier:           types.EpistemicSpeculative,
				WhatIsMissing:           fmt.Sprintf("Code unit %s exhibits elevated file/module size or missing test guardrails needed for safe multi-contributor maintenance.", targetName),
				WhyItMatters:            "As team size and feature count grow, oversized or untested areas accumulate workarounds faster than engineers can safely refactor them.",
				AffectedWorkflow:        fmt.Sprintf("Parallel contributor edits and bug fixing in %s.", targetName),
				EvidenceRefs:            targetRefs,
				ConsequenceIfUnresolved: "Delivery velocity slows and defect rates rise due to high cognitive overhead and frequent merge conflicts.",
				RecommendedSolution:     fmt.Sprintf("Break %s into smaller well-tested units and enforce module size/test expectations during code review.", targetName),
				EstimatedCost:           "Medium (1-2 days of incremental refactoring).",
				ExpectedBenefit:         "Sustains fast onboarding and low-risk feature iteration over time.",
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
				EvolutionCategory:       types.RiskCompatibility,
				EpistemicTier:           types.EpistemicSpeculative,
				WhatIsMissing:           fmt.Sprintf("Exported contracts in %s (%d API(s), %d exported type(s)) lack automated compatibility regression suites.", best.Module, len(best.APIs), len(best.ExportedStructs)+len(best.Interfaces)),
				WhyItMatters:            "Without automated compatibility checks, subtle behavioral or wire-format shifts break older clients and mixed-version deployments.",
				AffectedWorkflow:        fmt.Sprintf("Rolling upgrades and multi-version interoperability for %s consumers.", best.Module),
				EvidenceRefs:            discModulePrimaryRefs(best, 3),
				ConsequenceIfUnresolved: "Consumers experience unexpected deserialization failures or incompatible responses during incremental rollouts.",
				RecommendedSolution:     fmt.Sprintf("Maintain versioned compatibility fixtures in %s testing both current and N-1 client payloads.", best.Module),
				EstimatedCost:           "Low (0.5 day to add N-1 contract regression fixtures).",
				ExpectedBenefit:         "Protects backward compatibility across asynchronous client/server upgrades.",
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
				EvolutionCategory:       types.RiskFailureRecovery,
				EpistemicTier:           types.EpistemicSpeculative,
				WhatIsMissing:           fmt.Sprintf("Entrypoint/mutating module %s has zero automated fault-injection or recovery tests.", best.Module),
				WhyItMatters:            "Untested error and crash paths risk leaving partial writes, leaked resources, or unrecoverable state when I/O or downstream calls fail.",
				AffectedWorkflow:        fmt.Sprintf("Error recovery and restart behavior for workflows handled by %s.", best.Module),
				EvidenceRefs:            discModulePrimaryRefs(best, 3),
				ConsequenceIfUnresolved: "Transient storage, network, or process failures cause cascading outages or require manual state cleanup.",
				RecommendedSolution:     fmt.Sprintf("Add fault-injection tests in %s verifying atomic rollback, idempotent retries, and clean error propagation.", best.Module),
				EstimatedCost:           "Medium (1 day to add fault-injection and restart recovery tests).",
				ExpectedBenefit:         "Improves operational resilience and reduces incident recovery time.",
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
