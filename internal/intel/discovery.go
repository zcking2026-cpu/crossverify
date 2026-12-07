package intel

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"path"
	"sort"
	"strings"
	"unicode"

	"crossverify/internal/pathutil"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

const (
	defaultDiscoveryMaxItems = 20
	maxDiscoveryMaxItems     = 100

	discOversizedFileBytes    = 25 * 1024
	discManyFuncsPerFile      = 15
	discMonolithicModuleBytes = 30 * 1024
	discMonolithicModuleFiles = 5
	discHighCouplingThreshold = 3
	discPerfDenseBytes        = 16 * 1024
	discPerfDenseFuncs        = 8
	discMaxReqsEmitted        = 5
	discMaxPromptModules      = 60
	discMaxPromptFiles        = 120
	discMaxPromptRequirements = 60
	discMaxPromptStaticItems  = 25
)

// DiscoverOptions configures deterministic static and model-assisted workspace discovery.
type DiscoverOptions struct {
	Perspectives          []types.DiscoveryPerspective
	FocusPaths            []string
	IncludeEvolutionRisks bool
	MaxOpportunities      int
	MaxFiles              int
	RejectionMemory       []types.RejectionMemoryEntry
}

// DiscoverResult holds validated, ranked discovery opportunities, forward-looking evolution
// risks, ranking/pruning summary, and live freshness/closure diagnostics.
type DiscoverResult struct {
	Opportunities             []types.DiscoveryOpportunity   `json:"opportunities,omitempty"`
	EvolutionRisks            []types.DiscoveryOpportunity   `json:"evolution_risks,omitempty"`
	Summary                   *types.DiscoveryRankingSummary `json:"summary,omitempty"`
	SuppressedRecommendations []types.SuppressedRecommendation `json:"suppressed_recommendations,omitempty"`
	ModelPrunedCount          int                            `json:"-"`
	ModelPrunedKeys           []string                       `json:"-"`
	PreCapOpportunities       []types.DiscoveryOpportunity   `json:"-"`
	PreCapEvolutionRisks      []types.DiscoveryOpportunity   `json:"-"`
	RejectedCount             int                            `json:"rejected_count,omitempty"`
	ClosureVerified           bool                           `json:"closure_verified"`
	InventoryDrifted          bool                           `json:"inventory_drifted"`
	StalePaths                []string                       `json:"stale_paths,omitempty"`
	Warnings                  []string                       `json:"warnings,omitempty"`
}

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

// ValidateOpportunity enforces all structural, epistemic, scoring, explanation, secret-redaction,
// deny-policy, and workspace-grounding invariants on a single DiscoveryOpportunity (F-011, F-017).
func ValidateOpportunity(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	opp types.DiscoveryOpportunity,
) (types.DiscoveryOpportunity, error) {
	if sb == nil {
		return types.DiscoveryOpportunity{}, errors.New("sandbox is nil")
	}
	if g == nil {
		return types.DiscoveryOpportunity{}, errors.New("knowledge graph is nil")
	}

	cp := types.CloneDiscoveryOpportunity(opp)

	if !cp.Perspective.IsValid() {
		return types.DiscoveryOpportunity{}, fmt.Errorf("invalid discovery perspective %q", cp.Perspective)
	}
	if !cp.EpistemicTier.IsValid() {
		return types.DiscoveryOpportunity{}, fmt.Errorf("invalid epistemic tier %q", cp.EpistemicTier)
	}

	// Sanitize and redact all scalar text fields before non-empty enforcement.
	cp.ID = discRedactTrim(cp.ID)
	cp.Title = discRedactTrim(cp.Title)
	cp.WhatIsMissing = discRedactTrim(cp.WhatIsMissing)
	cp.WhyItMatters = discRedactTrim(cp.WhyItMatters)
	cp.AffectedWorkflow = discRedactTrim(cp.AffectedWorkflow)
	cp.ConsequenceIfUnresolved = discRedactTrim(cp.ConsequenceIfUnresolved)
	cp.RecommendedSolution = discRedactTrim(cp.RecommendedSolution)
	cp.EstimatedCost = discRedactTrim(cp.EstimatedCost)
	cp.ExpectedBenefit = discRedactTrim(cp.ExpectedBenefit)

	if cp.Title == "" {
		return types.DiscoveryOpportunity{}, errors.New("missing mandatory field: title")
	}

	// Enforce all 8 mandatory explanation fields (7 prose fields + EvidenceRefs checked below).
	if cp.WhatIsMissing == "" {
		return types.DiscoveryOpportunity{}, errors.New("missing mandatory field: what_is_missing")
	}
	if cp.WhyItMatters == "" {
		return types.DiscoveryOpportunity{}, errors.New("missing mandatory field: why_it_matters")
	}
	if cp.AffectedWorkflow == "" {
		return types.DiscoveryOpportunity{}, errors.New("missing mandatory field: affected_workflow")
	}
	if cp.ConsequenceIfUnresolved == "" {
		return types.DiscoveryOpportunity{}, errors.New("missing mandatory field: consequence_if_unresolved")
	}
	if cp.RecommendedSolution == "" {
		return types.DiscoveryOpportunity{}, errors.New("missing mandatory field: recommended_solution")
	}
	if cp.EstimatedCost == "" {
		return types.DiscoveryOpportunity{}, errors.New("missing mandatory field: estimated_cost")
	}
	if cp.ExpectedBenefit == "" {
		return types.DiscoveryOpportunity{}, errors.New("missing mandatory field: expected_benefit")
	}

	// Sanitize/redact assumptions.
	if len(cp.Assumptions) > 0 {
		cleanedAssumptions := make([]string, 0, len(cp.Assumptions))
		seenA := make(map[string]struct{}, len(cp.Assumptions))
		for _, a := range cp.Assumptions {
			clean := discRedactTrim(a)
			if clean == "" {
				continue
			}
			if _, dup := seenA[clean]; dup {
				continue
			}
			seenA[clean] = struct{}{}
			cleanedAssumptions = append(cleanedAssumptions, clean)
		}
		cp.Assumptions = cleanedAssumptions
	} else {
		cp.Assumptions = nil
	}

	// Evolution risk specific invariants.
	if cp.EvolutionCategory != "" {
		if !cp.EvolutionCategory.IsValid() {
			return types.DiscoveryOpportunity{}, fmt.Errorf("invalid evolution category %q", cp.EvolutionCategory)
		}
		if cp.EpistemicTier != types.EpistemicSpeculative {
			return types.DiscoveryOpportunity{}, fmt.Errorf("evolution risk %q must use epistemic tier %q, got %q",
				cp.EvolutionCategory, types.EpistemicSpeculative, cp.EpistemicTier)
		}
		if len(cp.Assumptions) == 0 {
			return types.DiscoveryOpportunity{}, fmt.Errorf("evolution risk %q requires non-empty assumptions", cp.EvolutionCategory)
		}
	}

	// Enforce all 6 scoring bounds.
	if cp.UserValue < 1 || cp.UserValue > 5 {
		return types.DiscoveryOpportunity{}, fmt.Errorf("user_value %d out of range [1, 5]", cp.UserValue)
	}
	if cp.EngineeringImpact < 1 || cp.EngineeringImpact > 5 {
		return types.DiscoveryOpportunity{}, fmt.Errorf("engineering_impact %d out of range [1, 5]", cp.EngineeringImpact)
	}
	if cp.ImplementationCost < 1 || cp.ImplementationCost > 5 {
		return types.DiscoveryOpportunity{}, fmt.Errorf("implementation_cost %d out of range [1, 5]", cp.ImplementationCost)
	}
	if cp.TechnicalRisk < 1 || cp.TechnicalRisk > 5 {
		return types.DiscoveryOpportunity{}, fmt.Errorf("technical_risk %d out of range [1, 5]", cp.TechnicalRisk)
	}
	if math.IsNaN(cp.Confidence) || math.IsInf(cp.Confidence, 0) || cp.Confidence < 0.0 || cp.Confidence > 1.0 {
		return types.DiscoveryOpportunity{}, fmt.Errorf("confidence %v must be finite and in [0.0, 1.0]", cp.Confidence)
	}
	if cp.DependencyImpact < 0 || cp.DependencyImpact > 5 {
		return types.DiscoveryOpportunity{}, fmt.Errorf("dependency_impact %d out of range [1, 5]", cp.DependencyImpact)
	}
	if cp.LongTermMaintenanceBenefit < 0 || cp.LongTermMaintenanceBenefit > 5 {
		return types.DiscoveryOpportunity{}, fmt.Errorf("long_term_maintenance_benefit %d out of range [1, 5]", cp.LongTermMaintenanceBenefit)
	}

	// Enforce grounded, non-denied EvidenceRefs against sb and g.Files.
	if len(cp.EvidenceRefs) == 0 {
		return types.DiscoveryOpportunity{}, errors.New("missing mandatory field: evidence_refs")
	}
	normalizedRefs := make([]string, 0, len(cp.EvidenceRefs))
	seenRef := make(map[string]struct{}, len(cp.EvidenceRefs))
	for _, rawRef := range cp.EvidenceRefs {
		normRef, err := discNormalizeEvidenceRef(sb, g, rawRef)
		if err != nil {
			return types.DiscoveryOpportunity{}, fmt.Errorf("invalid evidence_ref %q: %w", discRedactTrim(rawRef), err)
		}
		if _, dup := seenRef[normRef]; dup {
			continue
		}
		seenRef[normRef] = struct{}{}
		normalizedRefs = append(normalizedRefs, normRef)
	}
	if len(normalizedRefs) == 0 {
		return types.DiscoveryOpportunity{}, errors.New("missing mandatory field: evidence_refs")
	}
	sort.Strings(normalizedRefs)
	cp.EvidenceRefs = normalizedRefs

	// Normalize canonical 5-bucket classification and 3-tier action tier honoring epistemic & model bounds.
	cp.Classification = ClassifyDiscoveryOpportunity(cp)
	cp.ActionTier = ActionTierForOpportunity(cp)

	// Derive missing dependency_impact and long_term_maintenance_benefit deterministically from KG + perspective.
	if cp.DependencyImpact == 0 {
		cp.DependencyImpact = deriveDependencyImpact(g, cp)
	}
	if cp.LongTermMaintenanceBenefit == 0 {
		cp.LongTermMaintenanceBenefit = deriveLongTermMaintenanceBenefit(cp)
	}

	// Deterministically recompute 7-factor priority score.
	cp.PriorityScore = ComputeOpportunityPriorityScore(
		cp.UserValue,
		cp.EngineeringImpact,
		cp.ImplementationCost,
		cp.TechnicalRisk,
		cp.DependencyImpact,
		cp.LongTermMaintenanceBenefit,
		cp.Confidence,
	)

	// Assign a stable deterministic ID if omitted.
	if cp.ID == "" {
		cp.ID = discDeterministicID(cp)
	}

	return cp, nil
}

// ValidateAndRankOpportunities validates every candidate via ValidateOpportunity, counts rejected
// invalid/ungrounded items, deduplicates by (Perspective, EvolutionCategory, Title, sorted EvidenceRefs),
// sorts deterministically by PriorityScore desc, UserValue desc, EngineeringImpact desc, ID asc,
// and truncates to maxItems (default 20, max 100).
func ValidateAndRankOpportunities(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	raw []types.DiscoveryOpportunity,
	maxItems int,
) (valid []types.DiscoveryOpportunity, rejectedCount int) {
	limit := discNormalizeMaxItems(maxItems)
	valid, rejectedCount = ValidateAndRankAllOpportunities(sb, g, raw)
	if len(valid) > limit {
		valid = valid[:limit]
	}
	return valid, rejectedCount
}

// ValidateAndRankAllOpportunities validates, deduplicates, and deterministically ranks all
// candidates without applying a result cap so multi-model synthesis can reconcile duplicates
// before applying low-value pruning and the final MaxOpportunities cap.
func ValidateAndRankAllOpportunities(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	raw []types.DiscoveryOpportunity,
) (valid []types.DiscoveryOpportunity, rejectedCount int) {
	if len(raw) == 0 {
		return nil, 0
	}

	byKey := make(map[string]types.DiscoveryOpportunity, len(raw))
	for _, item := range raw {
		v, err := ValidateOpportunity(sb, g, item)
		if err != nil {
			rejectedCount++
			continue
		}
		key := discDedupKey(v)
		if prev, exists := byKey[key]; !exists || discOpportunityBefore(v, prev) {
			byKey[key] = v
		}
	}

	if len(byKey) == 0 {
		return nil, rejectedCount
	}

	valid = make([]types.DiscoveryOpportunity, 0, len(byKey))
	for _, item := range byKey {
		valid = append(valid, item)
	}
	sort.Slice(valid, func(i, j int) bool {
		return discOpportunityBefore(valid[i], valid[j])
	})

	return valid, rejectedCount
}

// RunDiscovery executes deterministic, read-only, workspace-grounded static discovery across the
// requested perspectives (default all 10) and optionally forward-looking evolution risks (11 categories).
func RunDiscovery(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	opts DiscoverOptions,
) (DiscoverResult, error) {
	if sb == nil {
		return DiscoverResult{}, errors.New("sandbox is nil")
	}
	if g == nil {
		return DiscoverResult{}, errors.New("knowledge graph is nil")
	}

	perspectives, perspSet, err := discResolvePerspectives(opts.Perspectives)
	if err != nil {
		return DiscoverResult{}, err
	}

	var warnings []string
	safeFocus, hadSensitiveFocus := normalizeQueryTargetPaths(sb, opts.FocusPaths)
	if hadSensitiveFocus {
		warnings = appendUniqueWarning(warnings, "filtered sensitive focus path from discovery scope")
	}
	focusFilteredOut := len(opts.FocusPaths) > 0 && len(safeFocus) == 0
	if focusFilteredOut {
		warnings = appendUniqueWarning(warnings, "no valid non-sensitive focus paths matched discovery scope")
	}

	idx := discBuildWorkspaceIndex(sb, g, safeFocus, focusFilteredOut)

	// Separate code/manifest paths from markdown documentation paths when calling
	// RevalidateExhaustiveScope so legitimate README/spec files do not falsely suppress
	// exhaustive Go AST code verification, while markdown files are still checked both by
	// RevalidateExhaustiveScope's full live walk and by RevalidatePositivePaths.
	codeScopePaths := make([]string, 0, len(idx.inScopeFiles))
	mdScopePaths := make([]string, 0)
	for _, fp := range idx.inScopeFiles {
		fs := g.Files[fp]
		if fs.ExtractorKind == ExtractorMarkdown {
			mdScopePaths = append(mdScopePaths, fp)
			continue
		}
		codeScopePaths = append(codeScopePaths, fp)
	}
	for _, fp := range safeFocus {
		if fs, ok := g.Files[fp]; ok {
			if fs.ExtractorKind == ExtractorMarkdown {
				mdScopePaths = append(mdScopePaths, fp)
			} else {
				codeScopePaths = append(codeScopePaths, fp)
			}
			continue
		}
		hasChildren := false
		for indexed := range g.Files {
			if strings.HasPrefix(indexed, fp+"/") {
				hasChildren = true
				break
			}
		}
		if !hasChildren && !isDocFocusPath(fp) {
			codeScopePaths = append(codeScopePaths, fp)
		}
	}
	codeScopePaths = normalizeSourcePaths(codeScopePaths...)
	mdScopePaths = normalizeSourcePaths(mdScopePaths...)

	exhaustiveConfirmed, codeClosureValid, inventoryDrifted, stalePaths, revalWarnings :=
		RevalidateExhaustiveScope(sb, g, codeScopePaths, opts.MaxFiles)

	closureValid := codeClosureValid
	staleSet := make(map[string]bool, len(stalePaths))
	for _, sp := range stalePaths {
		staleSet[sp] = true
	}
	if len(mdScopePaths) > 0 {
		mdValid, mdStale := RevalidatePositivePaths(sb, g, mdScopePaths)
		if !mdValid {
			closureValid = false
			for _, sp := range mdStale {
				staleSet[sp] = true
			}
		}
	}
	stalePaths = discSortedSetKeys(staleSet)
	for _, w := range revalWarnings {
		warnings = appendUniqueWarning(warnings, w)
	}

	res := DiscoverResult{
		ClosureVerified:  closureValid,
		InventoryDrifted: inventoryDrifted,
		StalePaths:       stalePaths,
		Warnings:         warnings,
	}

	if focusFilteredOut || len(idx.inScopeFiles) == 0 {
		return res, nil
	}

	exhaustiveTier := types.EpistemicInferred
	if exhaustiveConfirmed {
		exhaustiveTier = types.EpistemicConfirmed
	}
	structuralTier := types.EpistemicInferred
	if closureValid && !inventoryDrifted && g.Complete && !g.HintOnly {
		structuralTier = types.EpistemicStronglySupported
	}

	rawOpps := make([]types.DiscoveryOpportunity, 0, 24)
	for _, persp := range perspectives {
		switch persp {
		case types.PerspectiveFunctionalCompleteness:
			rawOpps = append(rawOpps, discFunctionalCompleteness(idx)...)
		case types.PerspectiveUserExperience:
			rawOpps = append(rawOpps, discUserExperience(idx)...)
		case types.PerspectiveProductOpportunities:
			rawOpps = append(rawOpps, discProductOpportunities(idx)...)
		case types.PerspectiveArchitecture:
			rawOpps = append(rawOpps, discArchitecture(idx, structuralTier)...)
		case types.PerspectiveCodeQuality:
			rawOpps = append(rawOpps, discCodeQuality(idx, g, staleSet, structuralTier)...)
		case types.PerspectiveReliability:
			rawOpps = append(rawOpps, discReliability(idx, g, staleSet, exhaustiveTier)...)
		case types.PerspectivePerformance:
			rawOpps = append(rawOpps, discPerformance(idx, exhaustiveTier)...)
		case types.PerspectiveExtensibility:
			rawOpps = append(rawOpps, discExtensibility(idx, exhaustiveTier)...)
		case types.PerspectiveMaintainability:
			rawOpps = append(rawOpps, discMaintainability(idx, exhaustiveTier, structuralTier)...)
		case types.PerspectiveCompatibility:
			rawOpps = append(rawOpps, discCompatibility(idx, exhaustiveTier)...)
		}
	}
	rawOpps = append(rawOpps, discDeepCodeSignals(sb, idx, g, perspSet, structuralTier)...)
	for i := range rawOpps {
		if strings.TrimSpace(rawOpps[i].SourceKind) == "" {
			rawOpps[i].SourceKind = "static_analysis"
		}
	}

	validOpps, oppRejected := ValidateAndRankOpportunities(sb, g, rawOpps, maxDiscoveryMaxItems)
	filteredOpps, suppressed := ApplyRejectionFeedback(validOpps, opts.RejectionMemory)
	prunedOpps, preCapOpps, prunedOppKeys, _ := pruneLowValueOpportunitiesDetailed(filteredOpps, opts.MaxOpportunities)
	prunedCount := len(prunedOppKeys)
	res.Opportunities = prunedOpps
	res.PreCapOpportunities = preCapOpps
	res.SuppressedRecommendations = suppressed
	res.RejectedCount = oppRejected

	if opts.IncludeEvolutionRisks {
		rawRisks := discEvolutionRisks(idx, g, perspSet)
		for i := range rawRisks {
			if strings.TrimSpace(rawRisks[i].SourceKind) == "" {
				rawRisks[i].SourceKind = "static_analysis"
			}
		}
		validRisks, riskRejected := ValidateAndRankOpportunities(sb, g, rawRisks, maxDiscoveryMaxItems)
		prunedRisks, preCapRisks, prunedRiskKeys, _ := pruneLowValueEvolutionRisksDetailed(validRisks, opts.MaxOpportunities)
		res.EvolutionRisks = prunedRisks
		res.PreCapEvolutionRisks = preCapRisks
		res.RejectedCount += riskRejected
		prunedCount += len(prunedRiskKeys)
	}
	res.Summary = BuildDiscoveryRankingSummary(res.Opportunities, res.EvolutionRisks, prunedCount)

	return res, nil
}

// BuildDiscoveryModelPrompt builds a strictly redacted, deny-filtered, tool-free system/user prompt
// pair for optional LLM-assisted discovery augmentation (F-006, F-010).
func BuildDiscoveryModelPrompt(
	g *types.ProjectKnowledgeGraph,
	staticRes DiscoverResult,
	opts DiscoverOptions,
) (systemPrompt string, userPrompt string) {
	perspectives, _, err := discResolvePerspectives(opts.Perspectives)
	if err != nil || len(perspectives) == 0 {
		perspectives = types.AllDiscoveryPerspectives()
	}
	perspNames := make([]string, len(perspectives))
	for i, p := range perspectives {
		perspNames[i] = string(p)
	}

	allRiskCats := types.AllEvolutionRiskCategories()
	riskCatNames := make([]string, len(allRiskCats))
	for i, c := range allRiskCats {
		riskCatNames[i] = string(c)
	}

	var sys strings.Builder
	sys.WriteString("You are an independent, read-only software engineering intelligence advisor performing tool-free discovery.\n")
	sys.WriteString("You MUST NOT assume or propose executing tools or mutating workspace files. Output strictly valid JSON only.\n\n")
	sys.WriteString("STRICT GROUNDING AND EPISTEMIC RULES:\n")
	sys.WriteString("1. Cite ONLY exact workspace file paths listed in the Indexed Workspace Files section below (optional :line or #Lstart-Lend suffix).\n")
	sys.WriteString("2. NEVER fabricate paths, never cite sensitive/secret files (e.g. .env, *.key, *.pem), and never emit ungrounded boilerplate.\n")
	sys.WriteString("3. Model-generated opportunities MUST use epistemic_tier \"INFERRED\" (or \"SPECULATIVE\"); NEVER emit \"CONFIRMED\".\n")
	sys.WriteString("4. Classify each item explicitly via \"classification\" (\"required_omission\" | \"strongly_supported_opportunity\" | \"inferred_opportunity\" | \"speculative_future_idea\"; NEVER emit \"confirmed_defect\" from tool-free inference) and NEVER auto-implement proposals.\n")
	sys.WriteString("5. Every item in evolution_risks MUST set evolution_category, epistemic_tier \"SPECULATIVE\", classification \"speculative_future_idea\", and a non-empty assumptions array.\n")
	sys.WriteString("6. Every opportunity and evolution risk MUST populate ALL 8 mandatory explanation fields (non-empty):\n")
	sys.WriteString("   what_is_missing, why_it_matters, affected_workflow, evidence_refs (non-empty array), consequence_if_unresolved, recommended_solution, estimated_cost, expected_benefit.\n")
	sys.WriteString("7. Every item MUST include bounded scores: user_value (1-5), engineering_impact (1-5), implementation_cost (1-5), technical_risk (1-5), confidence (0.0-1.0), and optional dependency_impact (1-5) & long_term_maintenance_benefit (1-5).\n")
	sys.WriteString("   priority_score and action_tier (mandatory_correction|optional_improvement|speculative_idea) are recomputed deterministically server-side across all 7 criteria.\n\n")
	sys.WriteString("ALLOWED PERSPECTIVES: " + strings.Join(perspNames, ", ") + "\n")
	sys.WriteString("ALLOWED EVOLUTION CATEGORIES: " + strings.Join(riskCatNames, ", ") + "\n\n")
	sys.WriteString("REQUIRED JSON OUTPUT SCHEMA:\n")
	sys.WriteString("{\n")
	sys.WriteString("  \"opportunities\": [\n")
	sys.WriteString("    {\n")
	sys.WriteString("      \"id\": \"optional-unique-id\",\n")
	sys.WriteString("      \"title\": \"Concrete title naming the affected module/file\",\n")
	sys.WriteString("      \"perspective\": \"<allowed perspective>\",\n")
	sys.WriteString("      \"epistemic_tier\": \"INFERRED\",\n")
	sys.WriteString("      \"what_is_missing\": \"...\",\n")
	sys.WriteString("      \"why_it_matters\": \"...\",\n")
	sys.WriteString("      \"affected_workflow\": \"...\",\n")
	sys.WriteString("      \"evidence_refs\": [\"path/to/file.go:10\"],\n")
	sys.WriteString("      \"consequence_if_unresolved\": \"...\",\n")
	sys.WriteString("      \"recommended_solution\": \"...\",\n")
	sys.WriteString("      \"estimated_cost\": \"...\",\n")
	sys.WriteString("      \"expected_benefit\": \"...\",\n")
	sys.WriteString("      \"user_value\": 4,\n")
	sys.WriteString("      \"engineering_impact\": 4,\n")
	sys.WriteString("      \"implementation_cost\": 2,\n")
	sys.WriteString("      \"technical_risk\": 2,\n")
	sys.WriteString("      \"confidence\": 0.75\n")
	sys.WriteString("    }\n")
	sys.WriteString("  ],\n")
	sys.WriteString("  \"evolution_risks\": [\n")
	sys.WriteString("    {\n")
	sys.WriteString("      \"id\": \"optional-unique-id\",\n")
	sys.WriteString("      \"title\": \"Concrete forward-looking risk title\",\n")
	sys.WriteString("      \"perspective\": \"<allowed perspective>\",\n")
	sys.WriteString("      \"evolution_category\": \"<allowed evolution category>\",\n")
	sys.WriteString("      \"epistemic_tier\": \"SPECULATIVE\",\n")
	sys.WriteString("      \"what_is_missing\": \"...\",\n")
	sys.WriteString("      \"why_it_matters\": \"...\",\n")
	sys.WriteString("      \"affected_workflow\": \"...\",\n")
	sys.WriteString("      \"evidence_refs\": [\"path/to/file.go\"],\n")
	sys.WriteString("      \"consequence_if_unresolved\": \"...\",\n")
	sys.WriteString("      \"recommended_solution\": \"...\",\n")
	sys.WriteString("      \"estimated_cost\": \"...\",\n")
	sys.WriteString("      \"expected_benefit\": \"...\",\n")
	sys.WriteString("      \"assumptions\": [\"Explicit growth or evolution assumption\"],\n")
	sys.WriteString("      \"user_value\": 3,\n")
	sys.WriteString("      \"engineering_impact\": 4,\n")
	sys.WriteString("      \"implementation_cost\": 3,\n")
	sys.WriteString("      \"technical_risk\": 3,\n")
	sys.WriteString("      \"confidence\": 0.55\n")
	sys.WriteString("    }\n")
	sys.WriteString("  ]\n")
	sys.WriteString("}\n")

	var usr strings.Builder
	usr.WriteString("# Discovery Request\n")
	usr.WriteString("Perspectives: " + strings.Join(perspNames, ", ") + "\n")
	usr.WriteString(fmt.Sprintf("Include evolution_risks: %t\n", opts.IncludeEvolutionRisks))
	usr.WriteString(fmt.Sprintf("Max opportunities budget: %d\n", discNormalizeMaxItems(opts.MaxOpportunities)))
	if len(opts.FocusPaths) > 0 {
		safeFocus := make([]string, 0, len(opts.FocusPaths))
		for _, fp := range opts.FocusPaths {
			norm := normalizeSlashPath(ParseCitationPath(fp))
			if norm == "" || norm == "." || strings.HasPrefix(norm, "..") || discIsDefaultSensitivePath(norm) {
				continue
			}
			safeFocus = append(safeFocus, norm)
		}
		sort.Strings(safeFocus)
		if len(safeFocus) > 0 {
			usr.WriteString("Focus paths: " + strings.Join(safeFocus, ", ") + "\n")
		}
	}
	if !staticRes.ClosureVerified || staticRes.InventoryDrifted {
		usr.WriteString(fmt.Sprintf("Freshness note: closure_verified=%t inventory_drifted=%t (treat negative observations as INFERRED only).\n",
			staticRes.ClosureVerified, staticRes.InventoryDrifted))
	}

	if g != nil {
		// Indexed Modules
		modNodes := make([]types.KnowledgeNode, 0)
		reqNodes := make([]types.KnowledgeNode, 0)
		apiCountByMod := make(map[string]int)
		modelCountByMod := make(map[string]int)
		testCountByMod := make(map[string]int)
		funcCountByMod := make(map[string]int)

		for _, n := range g.Nodes {
			if discNodeHasDefaultSensitivePath(n) {
				continue
			}
			switch n.Kind {
			case types.NodeModule:
				modNodes = append(modNodes, n)
			case types.NodeRequirement:
				reqNodes = append(reqNodes, n)
			case types.NodeAPI:
				apiCountByMod[n.Module]++
			case types.NodeDataModel:
				modelCountByMod[n.Module]++
			case types.NodeTest:
				testCountByMod[n.Module]++
			case types.NodeFunction:
				funcCountByMod[n.Module]++
			}
		}
		sort.Slice(modNodes, func(i, j int) bool { return modNodes[i].Module < modNodes[j].Module })
		sort.Slice(reqNodes, func(i, j int) bool { return reqNodes[i].ID < reqNodes[j].ID })

		usr.WriteString("\n## Indexed Modules\n")
		if len(modNodes) == 0 {
			usr.WriteString("- (none)\n")
		} else {
			limit := len(modNodes)
			if limit > discMaxPromptModules {
				limit = discMaxPromptModules
			}
			for i := 0; i < limit; i++ {
				m := modNodes[i]
				lang := m.Metadata["language"]
				if lang == "" {
					lang = "unknown"
				}
				usr.WriteString(fmt.Sprintf("- %s (lang=%s, funcs=%d, apis=%d, models=%d, tests=%d)\n",
					m.Module, lang, funcCountByMod[m.Module], apiCountByMod[m.Module], modelCountByMod[m.Module], testCountByMod[m.Module]))
			}
			if len(modNodes) > limit {
				usr.WriteString(fmt.Sprintf("- ... (%d additional modules omitted)\n", len(modNodes)-limit))
			}
		}

		// Indexed Files (deny-filtered)
		filePaths := make([]string, 0, len(g.Files))
		for fp, fs := range g.Files {
			if discIsDefaultSensitivePath(fp) || (fs.Path != "" && discIsDefaultSensitivePath(fs.Path)) {
				continue
			}
			filePaths = append(filePaths, fp)
		}
		sort.Strings(filePaths)

		usr.WriteString("\n## Indexed Workspace Files\n")
		if len(filePaths) == 0 {
			usr.WriteString("- (none)\n")
		} else {
			limit := len(filePaths)
			if limit > discMaxPromptFiles {
				limit = discMaxPromptFiles
			}
			for i := 0; i < limit; i++ {
				fp := filePaths[i]
				fs := g.Files[fp]
				usr.WriteString(fmt.Sprintf("- %s (lang=%s, extractor=%s, bytes=%d)\n",
					fp, fs.Language, fs.ExtractorKind, fs.Size))
			}
			if len(filePaths) > limit {
				usr.WriteString(fmt.Sprintf("- ... (%d additional files omitted)\n", len(filePaths)-limit))
			}
		}

		// Indexed Requirements
		usr.WriteString("\n## Documented Requirements\n")
		if len(reqNodes) == 0 {
			usr.WriteString("- (none)\n")
		} else {
			limit := len(reqNodes)
			if limit > discMaxPromptRequirements {
				limit = discMaxPromptRequirements
			}
			for i := 0; i < limit; i++ {
				r := reqNodes[i]
				summary := sanitizeText(r.Summary, 200)
				if summary == "" {
					summary = sanitizeText(r.Name, 200)
				}
				usr.WriteString(fmt.Sprintf("- %s:%d — %s\n", r.Path, r.Line, summary))
			}
			if len(reqNodes) > limit {
				usr.WriteString(fmt.Sprintf("- ... (%d additional requirements omitted)\n", len(reqNodes)-limit))
			}
		}
	}

	// Existing static findings so the model complements rather than repeats.
	if len(staticRes.Opportunities) > 0 || len(staticRes.EvolutionRisks) > 0 {
		usr.WriteString("\n## Already Identified Static Discovery Items (do not duplicate)\n")
		shown := 0
		for _, opp := range staticRes.Opportunities {
			if shown >= discMaxPromptStaticItems {
				break
			}
			if discAnyDefaultSensitive(opp.EvidenceRefs) {
				continue
			}
			usr.WriteString(fmt.Sprintf("- [%s] %s (%s)\n", opp.Perspective, sanitizeText(opp.Title, 160), strings.Join(opp.EvidenceRefs, ", ")))
			shown++
		}
		for _, risk := range staticRes.EvolutionRisks {
			if shown >= discMaxPromptStaticItems {
				break
			}
			if discAnyDefaultSensitive(risk.EvidenceRefs) {
				continue
			}
			usr.WriteString(fmt.Sprintf("- [risk:%s] %s (%s)\n", risk.EvolutionCategory, sanitizeText(risk.Title, 160), strings.Join(risk.EvidenceRefs, ", ")))
			shown++
		}
	}

	if len(opts.RejectionMemory) > 0 {
		usr.WriteString("\n## Prior Rejected Alternatives (verified decisions; do not repeat unchanged rejections)\n")
		shownRej := 0
		for _, mem := range opts.RejectionMemory {
			if shownRej >= 15 {
				break
			}
			if mem.SupersededBy != "" {
				continue
			}
			var safePaths []string
			for _, p := range mem.SafePaths {
				norm := normalizeSlashPath(p)
				if norm == "" || discIsDefaultSensitivePath(norm) {
					continue
				}
				safePaths = append(safePaths, norm)
			}
			var safeAlts []string
			for _, alt := range mem.RejectedAlternatives {
				if s := sanitizeText(alt, 120); s != "" {
					safeAlts = append(safeAlts, s)
				}
			}
			if len(safePaths) == 0 && len(safeAlts) == 0 {
				continue
			}
			status := "active_verified"
			if mem.Stale || mem.ContractChanged || !mem.FreshnessVerified {
				status = "reconsideration_allowed"
			}
			usr.WriteString(fmt.Sprintf("- decision=%s [%s] paths=[%s] rejected=[%s]\n",
				sanitizeText(mem.DecisionID, 48), status, strings.Join(safePaths, ", "), strings.Join(safeAlts, "; ")))
			shownRej++
		}
	}

	if !opts.IncludeEvolutionRisks {
		usr.WriteString("\nReturn an empty array [] for \"evolution_risks\".\n")
	}

	return redactText(sys.String()), redactText(usr.String())
}

// MergeModelDiscovery parses strict model JSON (supporting markdown ```json fences), clamps model
// epistemic tiers (opportunities <= INFERRED, evolution risks == SPECULATIVE; NEVER CONFIRMED),
// validates every candidate via ValidateOpportunity, merges with base, and re-ranks deterministically.
func MergeModelDiscovery(
	base DiscoverResult,
	rawModelJSON string,
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	opts DiscoverOptions,
) (DiscoverResult, error) {
	if sb == nil {
		return DiscoverResult{}, errors.New("sandbox is nil")
	}
	if g == nil {
		return DiscoverResult{}, errors.New("knowledge graph is nil")
	}

	_, perspSet, err := discResolvePerspectives(opts.Perspectives)
	if err != nil {
		return DiscoverResult{}, err
	}

	modelOpps, modelRisks, err := discParseStrictModelJSON(rawModelJSON)
	if err != nil {
		return DiscoverResult{}, err
	}

	merged := DiscoverResult{
		RejectedCount:    base.RejectedCount,
		ClosureVerified:  base.ClosureVerified,
		InventoryDrifted: base.InventoryDrifted,
		StalePaths:       types.CloneStringSlice(base.StalePaths),
		Warnings:         types.CloneStringSlice(base.Warnings),
	}

	// Prepare combined opportunity and risk slices without mutating base.
	baseOpps := base.PreCapOpportunities
	if len(baseOpps) == 0 {
		baseOpps = base.Opportunities
	}
	combinedOpps := make([]types.DiscoveryOpportunity, 0, len(baseOpps)+len(modelOpps))
	for _, opp := range baseOpps {
		combinedOpps = append(combinedOpps, types.CloneDiscoveryOpportunity(opp))
	}
	var combinedRisks []types.DiscoveryOpportunity
	if opts.IncludeEvolutionRisks {
		baseRisks := base.PreCapEvolutionRisks
		if len(baseRisks) == 0 {
			baseRisks = base.EvolutionRisks
		}
		combinedRisks = make([]types.DiscoveryOpportunity, 0, len(baseRisks)+len(modelRisks))
		for _, risk := range baseRisks {
			combinedRisks = append(combinedRisks, types.CloneDiscoveryOpportunity(risk))
		}
	}

	extraRejected := 0
	filterPersp := len(opts.Perspectives) > 0

	for _, item := range modelOpps {
		cp := types.CloneDiscoveryOpportunity(item)
		cp.SourceKind = "model_inference"
		if filterPersp && !perspSet[cp.Perspective] {
			extraRejected++
			continue
		}
		if cp.EvolutionCategory != "" {
			if !opts.IncludeEvolutionRisks {
				extraRejected++
				continue
			}
			// Model emitted an evolution risk under opportunities: clamp to SPECULATIVE and route to risks.
			cp.EpistemicTier = discClampModelRiskTier(cp.EpistemicTier)
			cp.Classification = types.DiscoverySpeculativeFutureIdea
			combinedRisks = append(combinedRisks, cp)
			continue
		}
		cp.EpistemicTier = discClampModelOpportunityTier(cp.EpistemicTier)
		combinedOpps = append(combinedOpps, cp)
	}

	if !opts.IncludeEvolutionRisks {
		extraRejected += len(modelRisks)
	} else {
		for _, item := range modelRisks {
			cp := types.CloneDiscoveryOpportunity(item)
			cp.SourceKind = "model_inference"
			if filterPersp && !perspSet[cp.Perspective] {
				extraRejected++
				continue
			}
			if cp.EvolutionCategory == "" {
				// Entries in evolution_risks MUST specify a valid evolution category.
				extraRejected++
				continue
			}
			cp.EpistemicTier = discClampModelRiskTier(cp.EpistemicTier)
			cp.Classification = types.DiscoverySpeculativeFutureIdea
			combinedRisks = append(combinedRisks, cp)
		}
	}

	validOpps, oppRejected := ValidateAndRankOpportunities(sb, g, combinedOpps, maxDiscoveryMaxItems)
	filteredOpps, mergedSuppressed := ApplyRejectionFeedback(validOpps, opts.RejectionMemory)
	prunedOpps, preCapOpps, prunedOppKeys, modelPrunedOppKeys := pruneLowValueOpportunitiesDetailed(filteredOpps, opts.MaxOpportunities)
	var validRisks []types.DiscoveryOpportunity
	var preCapRisks []types.DiscoveryOpportunity
	riskRejected := 0
	var prunedRiskKeys []string
	var modelPrunedRiskKeys []string
	if opts.IncludeEvolutionRisks {
		validRisks, riskRejected = ValidateAndRankOpportunities(sb, g, combinedRisks, maxDiscoveryMaxItems)
		validRisks, preCapRisks, prunedRiskKeys, modelPrunedRiskKeys = pruneLowValueEvolutionRisksDetailed(validRisks, opts.MaxOpportunities)
	}

	basePruned := 0
	if base.Summary != nil && base.Summary.PrunedLowValueCount > 0 {
		basePruned = base.Summary.PrunedLowValueCount
	}
	modelPrunedKeys := make([]string, 0, len(modelPrunedOppKeys)+len(modelPrunedRiskKeys))
	modelPrunedKeys = append(modelPrunedKeys, modelPrunedOppKeys...)
	modelPrunedKeys = append(modelPrunedKeys, modelPrunedRiskKeys...)
	merged.Opportunities = prunedOpps
	merged.EvolutionRisks = validRisks
	merged.PreCapOpportunities = preCapOpps
	merged.PreCapEvolutionRisks = preCapRisks
	merged.SuppressedRecommendations = mergeSuppressedRecommendations(base.SuppressedRecommendations, mergedSuppressed)
	merged.ModelPrunedKeys = modelPrunedKeys
	merged.ModelPrunedCount = len(modelPrunedKeys)
	merged.Summary = BuildDiscoveryRankingSummary(merged.Opportunities, merged.EvolutionRisks, basePruned+len(prunedOppKeys)+len(prunedRiskKeys))
	merged.RejectedCount = base.RejectedCount + extraRejected + oppRejected + riskRejected
	return merged, nil
}

func mergeSuppressedRecommendations(base, added []types.SuppressedRecommendation) []types.SuppressedRecommendation {
	if len(base) == 0 && len(added) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(base)+len(added))
	out := make([]types.SuppressedRecommendation, 0, len(base)+len(added))
	for _, list := range [][]types.SuppressedRecommendation{base, added} {
		for _, item := range list {
			key := item.OpportunityID + "|" + item.SuppressedByDecisionID
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, item)
		}
	}
	return out
}

// -----------------------------------------------------------------------------
// Internal Validation, Parsing & Ranking Helpers
// -----------------------------------------------------------------------------

func discRedactTrim(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return ""
	}
	return strings.TrimSpace(redactText(trimmed))
}

func discNormalizeMaxItems(maxItems int) int {
	if maxItems <= 0 {
		return defaultDiscoveryMaxItems
	}
	if maxItems > maxDiscoveryMaxItems {
		return maxDiscoveryMaxItems
	}
	return maxItems
}

func discNormalizeEvidenceRef(sb *sandbox.Sandbox, g *types.ProjectKnowledgeGraph, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("empty evidence path")
	}

	clean := strings.TrimSpace(strings.Trim(trimmed, "`\"'"))
	suffix := ""
	if m := citeAnchorLineRe.FindStringIndex(clean); m != nil {
		suffix = clean[m[0]:]
	} else if m := citeColonLineRe.FindStringIndex(clean); m != nil && m[0] > 1 {
		suffix = clean[m[0]:]
	}

	parsedPath := ParseCitationPath(trimmed)
	if parsedPath == "" {
		return "", errors.New("citation does not reference a workspace file")
	}

	_, relSlash, _, err := pathutil.ResolveWorkspacePath(parsedPath, sb.Root(), true)
	if err != nil {
		return "", err
	}
	relNorm := normalizeSlashPath(relSlash)
	if relNorm == "" || relNorm == "." {
		return "", errors.New("citation resolved to empty or root path")
	}
	if sb.IsSensitivePath(relNorm) {
		return "", errors.New("evidence path matches sandbox deny policy")
	}

	fs, exists := g.Files[relNorm]
	if !exists {
		return "", fmt.Errorf("file %q does not exist in indexed knowledge graph", relNorm)
	}
	if fs.Path != "" && sb.IsSensitivePath(fs.Path) {
		return "", errors.New("indexed file path matches sandbox deny policy")
	}

	return redactText(relNorm + suffix), nil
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

func discResolvePerspectives(requested []types.DiscoveryPerspective) ([]types.DiscoveryPerspective, map[types.DiscoveryPerspective]bool, error) {
	if len(requested) == 0 {
		all := types.AllDiscoveryPerspectives()
		set := make(map[types.DiscoveryPerspective]bool, len(all))
		for _, p := range all {
			set[p] = true
		}
		return all, set, nil
	}
	set := make(map[types.DiscoveryPerspective]bool, len(requested))
	out := make([]types.DiscoveryPerspective, 0, len(requested))
	for _, p := range requested {
		if !p.IsValid() {
			return nil, nil, fmt.Errorf("invalid discovery perspective %q", p)
		}
		if !set[p] {
			set[p] = true
			out = append(out, p)
		}
	}
	return out, set, nil
}

func discClampModelOpportunityTier(tier types.EpistemicTier) types.EpistemicTier {
	switch tier {
	case "", types.EpistemicConfirmed, types.EpistemicStronglySupported:
		return types.EpistemicInferred
	case types.EpistemicInferred, types.EpistemicSpeculative:
		return tier
	default:
		// Preserve unrecognized tier so ValidateOpportunity rejects it cleanly.
		return tier
	}
}

func discClampModelRiskTier(tier types.EpistemicTier) types.EpistemicTier {
	switch tier {
	case "", types.EpistemicConfirmed, types.EpistemicStronglySupported, types.EpistemicInferred, types.EpistemicSpeculative:
		return types.EpistemicSpeculative
	default:
		// Preserve unrecognized tier so ValidateOpportunity rejects it cleanly.
		return tier
	}
}

func discStripJSONFences(raw string) string {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "```") {
		return s
	}
	nl := strings.IndexByte(s, '\n')
	if nl < 0 {
		return s
	}
	header := strings.TrimSpace(s[3:nl])
	if header != "" && !strings.EqualFold(header, "json") {
		return s
	}
	body := strings.TrimSpace(s[nl+1:])
	if strings.HasSuffix(body, "```") {
		body = strings.TrimSpace(body[:len(body)-3])
	}
	return body
}

func discParseStrictModelJSON(raw string) ([]types.DiscoveryOpportunity, []types.DiscoveryOpportunity, error) {
	cleaned := discStripJSONFences(raw)
	if cleaned == "" {
		return nil, nil, errors.New("empty model discovery JSON")
	}

	dec := json.NewDecoder(strings.NewReader(cleaned))
	var top map[string]json.RawMessage
	if err := dec.Decode(&top); err != nil {
		return nil, nil, fmt.Errorf("parse model discovery JSON: %w", err)
	}
	if top == nil {
		return nil, nil, errors.New("model discovery JSON must be a JSON object")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, nil, errors.New("model discovery JSON contains unexpected trailing content")
	}

	rawOpps, hasOpps := top["opportunities"]
	rawRisks, hasRisks := top["evolution_risks"]
	if !hasOpps && !hasRisks {
		return nil, nil, errors.New("model discovery JSON must include \"opportunities\" or \"evolution_risks\"")
	}

	var opps []types.DiscoveryOpportunity
	if hasOpps && strings.TrimSpace(string(rawOpps)) != "null" {
		if err := json.Unmarshal(rawOpps, &opps); err != nil {
			return nil, nil, fmt.Errorf("parse model opportunities: %w", err)
		}
	}

	var risks []types.DiscoveryOpportunity
	if hasRisks && strings.TrimSpace(string(rawRisks)) != "null" {
		if err := json.Unmarshal(rawRisks, &risks); err != nil {
			return nil, nil, fmt.Errorf("parse model evolution_risks: %w", err)
		}
	}

	return opps, risks, nil
}

// Defensive built-in sensitive path check used when no Sandbox is passed (BuildDiscoveryModelPrompt).
var discDefaultDenyPatterns = []string{
	".env",
	".env.*",
	"*.pem",
	"*.key",
	"*secret*",
	"*credentials*",
	"id_rsa*",
	"id_ed25519*",
	"id_ecdsa*",
	"*.p12",
	"*.pfx",
	"*.jks",
	".npmrc",
	".pypirc",
	".netrc",
	"*kubeconfig*",
	"*.tfstate*",
	"override_auth.json",
}

func discIsDefaultSensitivePath(p string) bool {
	norm := strings.ToLower(normalizeSlashPath(p))
	if norm == "" || norm == "." {
		return false
	}
	base := path.Base(norm)
	parts := strings.Split(norm, "/")
	for _, pat := range discDefaultDenyPatterns {
		if ok, _ := path.Match(pat, base); ok {
			return true
		}
		if ok, _ := path.Match(pat, norm); ok {
			return true
		}
		for _, seg := range parts {
			if ok, _ := path.Match(pat, seg); ok {
				return true
			}
		}
	}
	return false
}

func discNodeHasDefaultSensitivePath(n types.KnowledgeNode) bool {
	if n.Path != "" && discIsDefaultSensitivePath(n.Path) {
		return true
	}
	for _, sp := range n.SourcePaths {
		if discIsDefaultSensitivePath(sp) {
			return true
		}
	}
	return false
}

func discAnyDefaultSensitive(refs []string) bool {
	for _, r := range refs {
		if p := ParseCitationPath(r); p != "" && discIsDefaultSensitivePath(p) {
			return true
		}
	}
	return false
}

// -----------------------------------------------------------------------------
// Workspace Structural Index Builder
// -----------------------------------------------------------------------------

type discModuleInfo struct {
	Module            string
	Language          string
	Package           string
	SourceFiles       []string
	TestFiles         []string
	CompatTestFiles   []string
	TotalBytes        int64
	Functions         []types.KnowledgeNode
	ExportedFuncs     []types.KnowledgeNode
	MutatingFuncs     []types.KnowledgeNode
	APIs              []types.KnowledgeNode
	DataModels        []types.KnowledgeNode
	ExportedStructs   []types.KnowledgeNode
	Interfaces        []types.KnowledgeNode
	Tests             []types.KnowledgeNode
	UnitTests         []types.KnowledgeNode
	Benchmarks        []types.KnowledgeNode
	InternalImports   []string
	InternalImporters []string
	ExternalDeps      []string
	IsEntrypoint      bool
	HasParseErrors    bool
	Stale             bool
	InScope           bool
}

type discWorkspaceIndex struct {
	allSafeFiles  []string
	inScopeFiles  []string
	modules       map[string]*discModuleInfo
	moduleOrder   []string
	fileFuncs     map[string][]types.KnowledgeNode
	fileModels    map[string][]types.KnowledgeNode
	fileAPIs      map[string][]types.KnowledgeNode
	fileParseErrs map[string]bool
	requirements  []types.KnowledgeNode
	docFiles      []string
	manifestFiles []string
	dependencies  []types.KnowledgeNode
	codeTokens    map[string]bool
	docText       string
	docTokens     map[string]bool
	bulletSecs    map[string]bool
}

func discPathMatchesFocus(p string, focus []string) bool {
	if len(focus) == 0 {
		return true
	}
	norm := normalizeSlashPath(p)
	if norm == "" {
		return false
	}
	for _, fp := range focus {
		if norm == fp || strings.HasPrefix(norm, fp+"/") || path.Dir(norm) == fp {
			return true
		}
	}
	return false
}

func discIsCodeFile(fs types.KnowledgeFileState) bool {
	switch fs.ExtractorKind {
	case ExtractorGoAST, ExtractorTSJSParser, ExtractorPythonParser, ExtractorRegexHeuristic:
		return true
	case ExtractorMetadataOnly:
		return isGoFilePath(fs.Path)
	default:
		return false
	}
}

func discIsCompatTestFile(relPath string) bool {
	base := strings.ToLower(path.Base(relPath))
	for _, kw := range []string{"compat", "contract", "schema", "migration", "golden", "wire", "compat_test", "contract_test"} {
		if strings.Contains(base, kw) {
			return true
		}
	}
	return false
}

func discIsMutatingName(name string) bool {
	tokens := discExtractTokens(name)
	mutating := map[string]bool{
		"save": true, "write": true, "update": true, "delete": true, "remove": true,
		"create": true, "insert": true, "mutate": true, "set": true, "put": true,
		"post": true, "patch": true, "store": true, "commit": true, "apply": true,
		"sync": true, "exec": true, "execute": true, "close": true, "reset": true,
		"migrate": true, "register": true, "handle": true, "serve": true, "process": true,
		"publish": true, "purge": true, "invalidate": true, "persist": true, "lock": true,
		"cancel": true, "approve": true, "revoke": true, "enqueue": true, "dispatch": true,
	}
	for _, tok := range tokens {
		if mutating[tok] {
			return true
		}
	}
	return false
}

func discIsPersistedModel(n types.KnowledgeNode) bool {
	tk := strings.ToLower(n.Metadata["type_kind"])
	if tk == "table" || tk == "view" {
		return true
	}
	tokens := discExtractTokens(n.Name + " " + n.Summary)
	persisted := map[string]bool{
		"record": true, "state": true, "session": true, "schema": true, "config": true,
		"store": true, "storage": true, "account": true, "user": true, "order": true,
		"event": true, "snapshot": true, "graph": true, "manifest": true, "entry": true,
		"audit": true, "task": true, "decision": true, "finding": true, "model": true,
		"entity": true, "document": true, "table": true, "row": true, "ledger": true,
		"checkpoint": true, "cache": true, "index": true, "payload": true, "dto": true,
	}
	for _, tok := range tokens {
		if persisted[tok] {
			return true
		}
	}
	return false
}

func discBuildWorkspaceIndex(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	safeFocus []string,
	focusFilteredOut bool,
) *discWorkspaceIndex {
	idx := &discWorkspaceIndex{
		modules:       make(map[string]*discModuleInfo),
		fileFuncs:     make(map[string][]types.KnowledgeNode),
		fileModels:    make(map[string][]types.KnowledgeNode),
		fileAPIs:      make(map[string][]types.KnowledgeNode),
		fileParseErrs: make(map[string]bool),
		codeTokens:    make(map[string]bool),
		docTokens:     make(map[string]bool),
		bulletSecs:    make(map[string]bool),
	}
	if focusFilteredOut || g == nil {
		return idx
	}

	getMod := func(mod string) *discModuleInfo {
		if mod == "" {
			mod = "."
		}
		m, ok := idx.modules[mod]
		if !ok {
			m = &discModuleInfo{Module: mod}
			idx.modules[mod] = m
		}
		return m
	}

	// 1. Index safe files.
	safeFileSet := make(map[string]bool, len(g.Files))
	for fp, fs := range g.Files {
		if sb.IsSensitivePath(fp) || (fs.Path != "" && sb.IsSensitivePath(fs.Path)) {
			continue
		}
		safeFileSet[fp] = true
		idx.allSafeFiles = append(idx.allSafeFiles, fp)
		inScope := discPathMatchesFocus(fp, safeFocus)
		if inScope {
			idx.inScopeFiles = append(idx.inScopeFiles, fp)
		}

		switch fs.ExtractorKind {
		case ExtractorMarkdown:
			idx.docFiles = append(idx.docFiles, fp)
		case ExtractorManifest:
			if inScope {
				idx.manifestFiles = append(idx.manifestFiles, fp)
			}
		}

		if discIsCodeFile(fs) {
			modDir := moduleDirForPath(fp)
			m := getMod(modDir)
			if m.Language == "" && fs.Language != "" {
				m.Language = fs.Language
			}
			if inScope {
				m.InScope = true
			}
			if fs.Stale {
				m.Stale = true
			}
			if isGoFilePath(fp) && fs.ExtractorKind == ExtractorMetadataOnly {
				m.HasParseErrors = true
				idx.fileParseErrs[fp] = true
			}
			isTest := isTestFocusPath(fp)
			if isTest {
				m.TestFiles = append(m.TestFiles, fp)
				if discIsCompatTestFile(fp) {
					m.CompatTestFiles = append(m.CompatTestFiles, fp)
				}
			} else {
				m.SourceFiles = append(m.SourceFiles, fp)
				m.TotalBytes += fs.Size
				discAddTokens(idx.codeTokens, modDir)
				discAddTokens(idx.codeTokens, strings.TrimSuffix(path.Base(fp), path.Ext(fp)))
			}
		}
	}
	sort.Strings(idx.allSafeFiles)
	sort.Strings(idx.inScopeFiles)
	sort.Strings(idx.docFiles)
	sort.Strings(idx.manifestFiles)

	// 2. Index safe nodes.
	var docBuilder strings.Builder
	nodeIDs := make([]string, 0, len(g.Nodes))
	for id := range g.Nodes {
		nodeIDs = append(nodeIDs, id)
	}
	sort.Strings(nodeIDs)

	for _, id := range nodeIDs {
		n := g.Nodes[id]
		if !isSafeGraphNode(sb, n) {
			continue
		}
		switch n.Kind {
		case types.NodeModule:
			m := getMod(n.Module)
			if m.Language == "" && n.Metadata["language"] != "" {
				m.Language = n.Metadata["language"]
			}
			if m.Package == "" && n.Metadata["package"] != "" {
				m.Package = n.Metadata["package"]
			}
			if n.Stale {
				m.Stale = true
			}
			if strings.HasPrefix(m.Module, "cmd/") || m.Module == "cmd" || m.Package == "main" {
				m.IsEntrypoint = true
			}
			if discPathMatchesFocus(m.Module, safeFocus) {
				m.InScope = true
			}
			discAddTokens(idx.codeTokens, n.Name)

		case types.NodeFile:
			if n.Metadata["parse"] == "error" && safeFileSet[n.Path] {
				idx.fileParseErrs[n.Path] = true
				m := getMod(n.Module)
				m.HasParseErrors = true
			}

		case types.NodeFunction:
			if !safeFileSet[n.Path] {
				continue
			}
			m := getMod(n.Module)
			if !isTestFocusPath(n.Path) {
				m.Functions = append(m.Functions, n)
				idx.fileFuncs[n.Path] = append(idx.fileFuncs[n.Path], n)
				if n.Exported {
					m.ExportedFuncs = append(m.ExportedFuncs, n)
				}
				if discIsMutatingName(n.Name) {
					m.MutatingFuncs = append(m.MutatingFuncs, n)
				}
				if n.Name == "main" && n.Metadata["receiver"] == "" {
					m.IsEntrypoint = true
				}
				discAddTokens(idx.codeTokens, n.Name)
				discAddTokens(idx.codeTokens, n.Summary)
			}

		case types.NodeAPI:
			if !safeFileSet[n.Path] {
				continue
			}
			m := getMod(n.Module)
			m.APIs = append(m.APIs, n)
			m.IsEntrypoint = true
			idx.fileAPIs[n.Path] = append(idx.fileAPIs[n.Path], n)
			discAddTokens(idx.codeTokens, n.Name)
			discAddTokens(idx.codeTokens, n.Summary)

		case types.NodeDataModel:
			if !safeFileSet[n.Path] {
				continue
			}
			m := getMod(n.Module)
			m.DataModels = append(m.DataModels, n)
			idx.fileModels[n.Path] = append(idx.fileModels[n.Path], n)
			tk := strings.ToLower(n.Metadata["type_kind"])
			if tk == "interface" || tk == "trait" {
				m.Interfaces = append(m.Interfaces, n)
			} else if n.Exported {
				m.ExportedStructs = append(m.ExportedStructs, n)
			}
			discAddTokens(idx.codeTokens, n.Name)
			discAddTokens(idx.codeTokens, n.Summary)

		case types.NodeTest:
			if !safeFileSet[n.Path] {
				continue
			}
			m := getMod(n.Module)
			m.Tests = append(m.Tests, n)
			if strings.EqualFold(n.Metadata["test_kind"], "benchmark") || strings.HasPrefix(n.Name, "Benchmark") {
				m.Benchmarks = append(m.Benchmarks, n)
			} else {
				m.UnitTests = append(m.UnitTests, n)
			}

		case types.NodeRequirement:
			if !safeFileSet[n.Path] {
				continue
			}
			docBuilder.WriteByte(' ')
			docBuilder.WriteString(strings.ToLower(n.Name))
			docBuilder.WriteByte(' ')
			docBuilder.WriteString(strings.ToLower(n.Summary))
			discAddTokens(idx.docTokens, n.Name)
			discAddTokens(idx.docTokens, n.Summary)
			if n.Metadata["kind"] == "bullet" && n.Metadata["section"] != "" {
				idx.bulletSecs[strings.ToLower(strings.TrimSpace(n.Metadata["section"]))] = true
			}
			if discPathMatchesFocus(n.Path, safeFocus) {
				idx.requirements = append(idx.requirements, n)
			}

		case types.NodeDependency:
			idx.dependencies = append(idx.dependencies, n)
		}
	}
	idx.docText = docBuilder.String()

	// 3. Index internal module import edges and external dependencies.
	impOut := make(map[string]map[string]bool)
	impIn := make(map[string]map[string]bool)
	extByMod := make(map[string]map[string]bool)
	for _, e := range g.Edges {
		if !isSafeGraphEdge(sb, e) || e.Kind != types.EdgeImports {
			continue
		}
		if !strings.HasPrefix(e.FromID, "module:") {
			continue
		}
		fromMod := strings.TrimPrefix(e.FromID, "module:")
		resolvedToMod := ""
		if isPythonRelativeImportEdge(e) {
			if resolvedID, okRes := resolveProjectedModuleTargetID(sb, e, g.Nodes, g.Files); okRes && strings.HasPrefix(resolvedID, "module:") {
				resolvedToMod = strings.TrimPrefix(resolvedID, "module:")
			}
		} else if strings.HasPrefix(e.ToID, "module:") {
			candMod := strings.TrimPrefix(e.ToID, "module:")
			if _, ok := idx.modules[candMod]; ok {
				resolvedToMod = candMod
			} else if resolvedID, okRes := resolveProjectedModuleTargetID(sb, e, g.Nodes, g.Files); okRes && strings.HasPrefix(resolvedID, "module:") {
				resolvedToMod = strings.TrimPrefix(resolvedID, "module:")
			}
		} else if strings.HasPrefix(e.ToID, "dep:python:") {
			if resolvedID, okRes := resolveProjectedModuleTargetID(sb, e, g.Nodes, g.Files); okRes && strings.HasPrefix(resolvedID, "module:") {
				resolvedToMod = strings.TrimPrefix(resolvedID, "module:")
			}
		}
		if resolvedToMod != "" {
			toMod := resolvedToMod
			if fromMod == toMod {
				continue
			}
			if _, ok := idx.modules[fromMod]; !ok {
				continue
			}
			if _, ok := idx.modules[toMod]; !ok {
				continue
			}
			if impOut[fromMod] == nil {
				impOut[fromMod] = map[string]bool{}
			}
			impOut[fromMod][toMod] = true
			if impIn[toMod] == nil {
				impIn[toMod] = map[string]bool{}
			}
			impIn[toMod][fromMod] = true
			// Credit cross-directory test files (e.g. Python tests/test_*.py importing pipeline/*)
			// as covering the imported target module so multi-language projects aren't falsely flagged untested.
			for _, sp := range e.SourcePaths {
				if isTestFocusPath(sp) {
					targetMod := idx.modules[toMod]
					if !discSliceContains(targetMod.TestFiles, sp) {
						targetMod.TestFiles = append(targetMod.TestFiles, sp)
					}
				}
			}
		} else if strings.HasPrefix(e.ToID, "dep:") {
			if extByMod[fromMod] == nil {
				extByMod[fromMod] = map[string]bool{}
			}
			extByMod[fromMod][e.ToID] = true
		}
	}

	idx.moduleOrder = make([]string, 0, len(idx.modules))
	for modName, m := range idx.modules {
		sort.Strings(m.SourceFiles)
		sort.Strings(m.TestFiles)
		sort.Strings(m.CompatTestFiles)
		m.InternalImports = discSortedSetKeys(impOut[modName])
		m.InternalImporters = discSortedSetKeys(impIn[modName])
		m.ExternalDeps = discSortedSetKeys(extByMod[modName])
		idx.moduleOrder = append(idx.moduleOrder, modName)
	}
	sort.Strings(idx.moduleOrder)

	return idx
}

func discSortedSetKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func discCapRefs(paths []string, max int) []string {
	norm := normalizeSourcePaths(paths...)
	if max > 0 && len(norm) > max {
		return norm[:max]
	}
	return norm
}

func discModulePrimaryRefs(m *discModuleInfo, max int) []string {
	if len(m.SourceFiles) > 0 {
		return discCapRefs(m.SourceFiles, max)
	}
	return discCapRefs(m.TestFiles, max)
}

func discFormatCitation(p string, line int) string {
	if line > 0 {
		return fmt.Sprintf("%s:%d", p, line)
	}
	return p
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
// Static 10-Perspective Discovery Generators
// -----------------------------------------------------------------------------

// 1. functional_completeness
func discFunctionalCompleteness(idx *discWorkspaceIndex) []types.DiscoveryOpportunity {
	if len(idx.requirements) == 0 {
		return nil
	}
	var out []types.DiscoveryOpportunity
	for _, req := range idx.requirements {
		if len(out) >= discMaxReqsEmitted {
			break
		}
		kind := req.Metadata["kind"]
		if kind == "heading" {
			level := req.Metadata["level"]
			lowTitle := strings.ToLower(strings.TrimSpace(req.Name))
			if level == "1" || discGenericHeadings[lowTitle] || idx.bulletSecs[lowTitle] {
				continue
			}
		}

		text := req.Summary
		if text == "" {
			text = req.Name
		}
		sigTokens := discSignificantReqTokens(text)
		if len(sigTokens) == 0 {
			continue
		}

		matched := 0
		for _, tok := range sigTokens {
			if idx.codeTokens[tok] || idx.codeTokens[discSimpleStem(tok)] {
				matched++
			}
		}
		unmatched := matched == 0 || (len(sigTokens) >= 3 && float64(matched)/float64(len(sigTokens)) < 0.34)
		if !unmatched {
			continue
		}

		ref := discFormatCitation(req.Path, req.Line)
		shortTitle := sanitizeText(req.Name, 96)
		out = append(out, types.DiscoveryOpportunity{
			ID:                      fmt.Sprintf("disc:functional_completeness:%s", types.SHA256Hex([]byte(req.ID))[:10]),
			Title:                   fmt.Sprintf("Unmatched documented requirement: %s", shortTitle),
			Perspective:             types.PerspectiveFunctionalCompleteness,
			EpistemicTier:           types.EpistemicInferred,
			WhatIsMissing:           fmt.Sprintf("Documented requirement %q in %s has no matching indexed code module, function, API, or data model.", sanitizeText(text, 200), ref),
			WhyItMatters:            "When documented capabilities are absent from the codebase or named inconsistently, users and contributors encounter silent feature gaps or misleading documentation.",
			AffectedWorkflow:        fmt.Sprintf("Feature delivery and user onboarding guided by %s.", req.Path),
			EvidenceRefs:            []string{ref},
			ConsequenceIfUnresolved: "Expected product functionality remains unimplemented or undiscoverable, creating contract drift between documentation and runtime behavior.",
			RecommendedSolution:     fmt.Sprintf("Implement the capability described at %s with unit/integration tests, or update %s if the requirement is deferred or renamed.", ref, req.Path),
			EstimatedCost:           "Medium (1-3 days to implement and test, or <1 hour if documentation only needs alignment).",
			ExpectedBenefit:         "Closes the gap between documented requirements and verified implementation while keeping specs accurate.",
			UserValue:               4,
			EngineeringImpact:       3,
			ImplementationCost:      3,
			TechnicalRisk:           2,
			Confidence:              0.65,
		})
	}
	return out
}

// 2. user_experience
func discUserExperience(idx *discWorkspaceIndex) []types.DiscoveryOpportunity {
	var out []types.DiscoveryOpportunity
	for _, modName := range idx.moduleOrder {
		m := idx.modules[modName]
		if !m.InScope || len(m.SourceFiles) == 0 || !m.IsEntrypoint {
			continue
		}

		var undocAPIs []string
		var refs []string
		for _, api := range m.APIs {
			needle := strings.ToLower(strings.TrimSpace(api.Name))
			found := false
			if needle != "" && strings.Contains(idx.docText, needle) {
				found = true
			} else {
				for _, tok := range discSignificantReqTokens(api.Name) {
					if idx.docTokens[tok] {
						found = true
						break
					}
				}
			}
			if !found {
				undocAPIs = append(undocAPIs, api.Name)
				if len(refs) < 3 {
					refs = append(refs, discFormatCitation(api.Path, api.Line))
				}
			}
		}

		if len(undocAPIs) > 0 {
			if len(idx.docFiles) > 0 {
				refs = append(refs, idx.docFiles[0])
			}
			out = append(out, types.DiscoveryOpportunity{
				ID:                      fmt.Sprintf("disc:user_experience:undoc:%s", modName),
				Title:                   fmt.Sprintf("Undocumented user-facing entrypoints in %s", modName),
				Perspective:             types.PerspectiveUserExperience,
				EpistemicTier:           types.EpistemicInferred,
				WhatIsMissing:           fmt.Sprintf("Entrypoint module %s exposes %d API/CLI surface(s) (%s) with no matching reference in indexed markdown documentation.", modName, len(undocAPIs), strings.Join(discCapStrings(undocAPIs, 4), ", ")),
				WhyItMatters:            "Undocumented CLI commands, HTTP endpoints, or MCP tools increase user friction, misconfiguration errors, and support burden.",
				AffectedWorkflow:        fmt.Sprintf("End-user invocation and operator integration of %s endpoints/commands.", modName),
				EvidenceRefs:            refs,
				ConsequenceIfUnresolved: "Callers rely on source inspection or trial-and-error to discover flags, routes, and expected error responses.",
				RecommendedSolution:     fmt.Sprintf("Document usage examples, parameters, and error guidance for %s in README/API docs and keep examples synced with tests.", strings.Join(discCapStrings(undocAPIs, 3), ", ")),
				EstimatedCost:           "Low (<0.5 day to document endpoints/commands and error messages).",
				ExpectedBenefit:         "Improves onboarding speed, discoverability, and self-service troubleshooting for callers.",
				UserValue:               4,
				EngineeringImpact:       2,
				ImplementationCost:      1,
				TechnicalRisk:           1,
				Confidence:              0.70,
			})
		} else if len(m.Tests) == 0 {
			refs = discModulePrimaryRefs(m, 3)
			out = append(out, types.DiscoveryOpportunity{
				ID:                      fmt.Sprintf("disc:user_experience:untested_entry:%s", modName),
				Title:                   fmt.Sprintf("Entrypoint workflow in %s lacks error-feedback tests", modName),
				Perspective:             types.PerspectiveUserExperience,
				EpistemicTier:           types.EpistemicInferred,
				WhatIsMissing:           fmt.Sprintf("User-facing entrypoint module %s has no automated test files verifying command/request feedback and error handling paths.", modName),
				WhyItMatters:            "Without automated entrypoint tests, regressions in validation errors, exit codes, or response payloads reach users directly.",
				AffectedWorkflow:        fmt.Sprintf("CLI/API invocation and invalid-input error feedback through %s.", modName),
				EvidenceRefs:            refs,
				ConsequenceIfUnresolved: "Users encounter cryptic errors or silent failures when supplying malformed inputs or encountering runtime faults.",
				RecommendedSolution:     fmt.Sprintf("Add entrypoint tests in %s covering happy paths, invalid input messages, and actionable failure outputs.", modName),
				EstimatedCost:           "Low-Medium (0.5-1 day to add entrypoint workflow tests).",
				ExpectedBenefit:         "Guarantees clear, predictable user-facing responses and prevents UX regressions.",
				UserValue:               4,
				EngineeringImpact:       3,
				ImplementationCost:      2,
				TechnicalRisk:           1,
				Confidence:              0.75,
			})
		}
	}
	return out
}

// 3. product_opportunities
func discProductOpportunities(idx *discWorkspaceIndex) []types.DiscoveryOpportunity {
	var out []types.DiscoveryOpportunity
	for _, modName := range idx.moduleOrder {
		m := idx.modules[modName]
		if !m.InScope || m.IsEntrypoint || len(m.SourceFiles) == 0 || len(m.APIs) > 0 {
			continue
		}
		richDomain := (len(m.DataModels) >= 1 && len(m.ExportedFuncs) >= 2) ||
			len(m.ExportedFuncs) >= 3 ||
			len(m.DataModels) >= 2
		if !richDomain {
			continue
		}
		refs := discModulePrimaryRefs(m, 3)
		out = append(out, types.DiscoveryOpportunity{
			ID:                      fmt.Sprintf("disc:product_opportunities:surface:%s", modName),
			Title:                   fmt.Sprintf("Expose internal capabilities in %s via a public CLI/API surface", modName),
			Perspective:             types.PerspectiveProductOpportunities,
			EpistemicTier:           types.EpistemicInferred,
			WhatIsMissing:           fmt.Sprintf("Module %s defines %d exported function(s) and %d data model(s) but exposes no direct HTTP/CLI/tool entrypoint.", modName, len(m.ExportedFuncs), len(m.DataModels)),
			WhyItMatters:            "Valuable internal domain capabilities remain inaccessible to end users, automation pipelines, or external integrations until surfaced through a deliberate interface.",
			AffectedWorkflow:        fmt.Sprintf("External consumption and automation workflows targeting capabilities in %s.", modName),
			EvidenceRefs:            refs,
			ConsequenceIfUnresolved: "Users cannot leverage existing domain logic directly, leading to duplicate tooling or missed product adoption.",
			RecommendedSolution:     fmt.Sprintf("Evaluate exposing key read/action operations from %s through a versioned API route, CLI subcommand, or MCP tool with explicit input validation.", modName),
			EstimatedCost:           "Medium (1-2 days to design and expose a thin adapter with documentation and tests).",
			ExpectedBenefit:         "Unlocks user-facing value from already-built internal domain models and functions.",
			UserValue:               3,
			EngineeringImpact:       3,
			ImplementationCost:      2,
			TechnicalRisk:           2,
			Confidence:              0.60,
		})
	}
	return out
}

// 4. architecture
func discArchitecture(idx *discWorkspaceIndex, structuralTier types.EpistemicTier) []types.DiscoveryOpportunity {
	var out []types.DiscoveryOpportunity
	for _, modName := range idx.moduleOrder {
		m := idx.modules[modName]
		if !m.InScope || len(m.SourceFiles) == 0 {
			continue
		}
		fanIn := len(m.InternalImporters)
		fanOut := len(m.InternalImports)
		if fanIn < discHighCouplingThreshold && fanOut < discHighCouplingThreshold {
			continue
		}

		refs := discModulePrimaryRefs(m, 2)
		related := m.InternalImporters
		if fanOut > fanIn {
			related = m.InternalImports
		}
		for _, peer := range related {
			if len(refs) >= 4 {
				break
			}
			if pm, ok := idx.modules[peer]; ok && len(pm.SourceFiles) > 0 {
				refs = append(refs, pm.SourceFiles[0])
			}
		}

		couplingDesc := fmt.Sprintf("fan-in=%d (%s), fan-out=%d (%s)",
			fanIn, discJoinOrNone(m.InternalImporters, 4),
			fanOut, discJoinOrNone(m.InternalImports, 4))

		out = append(out, types.DiscoveryOpportunity{
			ID:                      fmt.Sprintf("disc:architecture:coupling:%s", modName),
			Title:                   fmt.Sprintf("High module coupling hotspot at %s", modName),
			Perspective:             types.PerspectiveArchitecture,
			EpistemicTier:           structuralTier,
			WhatIsMissing:           fmt.Sprintf("Module %s lacks clear boundary decoupling (%s), concentrating cross-module dependencies in a single hub.", modName, couplingDesc),
			WhyItMatters:            "High fan-in/fan-out hubs amplify blast radius on every change, slow build/test cycles, and hinder independent module evolution.",
			AffectedWorkflow:        fmt.Sprintf("Cross-module feature development and refactoring touching %s and its dependent packages.", modName),
			EvidenceRefs:            refs,
			ConsequenceIfUnresolved: "Small internal edits in the hotspot trigger cascading regressions across dependent modules and increase merge conflicts.",
			RecommendedSolution:     fmt.Sprintf("Split %s along cohesive responsibilities and introduce narrow consumer-owned interfaces to reduce direct import coupling.", modName),
			EstimatedCost:           "Medium-High (2-4 days to extract focused sub-packages/interfaces without breaking callers).",
			ExpectedBenefit:         "Reduces change blast radius, clarifies ownership boundaries, and speeds up isolated testing.",
			UserValue:               2,
			EngineeringImpact:       5,
			ImplementationCost:      3,
			TechnicalRisk:           3,
			Confidence:              0.85,
		})
	}
	return out
}

// 5. code_quality
func discCodeQuality(
	idx *discWorkspaceIndex,
	g *types.ProjectKnowledgeGraph,
	staleSet map[string]bool,
	structuralTier types.EpistemicTier,
) []types.DiscoveryOpportunity {
	var out []types.DiscoveryOpportunity
	for _, fp := range idx.inScopeFiles {
		fs := g.Files[fp]
		if !discIsCodeFile(fs) || isTestFocusPath(fp) {
			continue
		}

		// Signal A: Go parse failure downgraded to metadata_only.
		if idx.fileParseErrs[fp] || (isGoFilePath(fp) && fs.ExtractorKind == ExtractorMetadataOnly) {
			tier := types.EpistemicStronglySupported
			if staleSet[fp] || fs.Stale {
				tier = types.EpistemicInferred
			}
			out = append(out, types.DiscoveryOpportunity{
				ID:                      fmt.Sprintf("disc:code_quality:parse_error:%s", fp),
				Title:                   fmt.Sprintf("Go AST parse failure in %s", fp),
				Perspective:             types.PerspectiveCodeQuality,
				EpistemicTier:           tier,
				WhatIsMissing:           fmt.Sprintf("Source file %s failed Go AST parsing and was downgraded to metadata_only extraction.", fp),
				WhyItMatters:            "Unparseable Go source breaks compilation, prevents static analysis, and blocks authoritative graph verification across the workspace.",
				AffectedWorkflow:        fmt.Sprintf("Build, test execution, and automated code review for %s.", fp),
				EvidenceRefs:            []string{fp},
				ConsequenceIfUnresolved: "The package cannot compile cleanly and structural/impact analysis remains degraded across dependent modules.",
				RecommendedSolution:     fmt.Sprintf("Fix syntax errors in %s and verify with `go vet` and `go test`.", fp),
				EstimatedCost:           "Low (<0.5 day to repair syntax and verify compilation).",
				ExpectedBenefit:         "Restores buildability and authoritative AST-level static analysis.",
				UserValue:               3,
				EngineeringImpact:       5,
				ImplementationCost:      1,
				TechnicalRisk:           1,
				Confidence:              0.95,
			})
			continue
		}

		// Signal B: Oversized source file (> 25 KiB) or dense multi-responsibility file (>= 15 functions and >= 16 KiB).
		funcCount := len(idx.fileFuncs[fp])
		if fs.Size > discOversizedFileBytes || (funcCount >= discManyFuncsPerFile && fs.Size >= discPerfDenseBytes) {
			tier := structuralTier
			if staleSet[fp] || fs.Stale {
				tier = types.EpistemicInferred
			}
			out = append(out, types.DiscoveryOpportunity{
				ID:                      fmt.Sprintf("disc:code_quality:oversized:%s", fp),
				Title:                   fmt.Sprintf("Oversized source file %s (%d KiB, %d functions)", fp, (fs.Size+1023)/1024, funcCount),
				Perspective:             types.PerspectiveCodeQuality,
				EpistemicTier:           tier,
				WhatIsMissing:           fmt.Sprintf("Source file %s concentrates %d bytes and %d functions in a single file without modular decomposition.", fp, fs.Size, funcCount),
				WhyItMatters:            "Large multi-responsibility files increase cognitive load, slow code reviews, and make targeted unit testing harder.",
				AffectedWorkflow:        fmt.Sprintf("Code review, debugging, and incremental edits in %s.", fp),
				EvidenceRefs:            []string{fp},
				ConsequenceIfUnresolved: "File complexity continues to accumulate, raising defect density and merge conflict frequency.",
				RecommendedSolution:     fmt.Sprintf("Decompose %s into smaller cohesive files grouped by responsibility with focused unit tests per unit.", fp),
				EstimatedCost:           "Medium (1-2 days to split cleanly while preserving public symbols).",
				ExpectedBenefit:         "Improves readability, review speed, and localized testability.",
				UserValue:               2,
				EngineeringImpact:       4,
				ImplementationCost:      2,
				TechnicalRisk:           2,
				Confidence:              0.90,
			})
		}
	}
	return out
}

// 6. reliability
func discReliability(
	idx *discWorkspaceIndex,
	g *types.ProjectKnowledgeGraph,
	staleSet map[string]bool,
	exhaustiveTier types.EpistemicTier,
) []types.DiscoveryOpportunity {
	var out []types.DiscoveryOpportunity
	for _, modName := range idx.moduleOrder {
		m := idx.modules[modName]
		if !m.InScope || len(m.SourceFiles) == 0 || len(m.Tests) > 0 || len(m.TestFiles) > 0 {
			continue
		}
		if len(m.APIs) == 0 && len(m.MutatingFuncs) == 0 && len(m.ExportedFuncs) == 0 {
			continue
		}

		refs := discModulePrimaryRefs(m, 3)
		userVal := 3
		engImpact := 4
		detail := fmt.Sprintf("Module %s defines %d exported function(s) with zero unit tests.", modName, len(m.ExportedFuncs))
		if len(m.APIs) > 0 {
			userVal = 5
			engImpact = 5
			detail = fmt.Sprintf("Module %s exposes %d public API/CLI surface(s) and %d function(s) with zero automated tests.", modName, len(m.APIs), len(m.Functions))
		} else if len(m.MutatingFuncs) > 0 {
			userVal = 4
			engImpact = 5
			detail = fmt.Sprintf("Module %s implements %d state-mutating function(s) with zero automated tests.", modName, len(m.MutatingFuncs))
		}

		out = append(out, types.DiscoveryOpportunity{
			ID:                      fmt.Sprintf("disc:reliability:untested:%s", modName),
			Title:                   fmt.Sprintf("Untested module %s lacks reliability regression coverage", modName),
			Perspective:             types.PerspectiveReliability,
			EpistemicTier:           exhaustiveTier,
			WhatIsMissing:           detail,
			WhyItMatters:            "Without automated unit and failure-mode tests on API and state-mutating paths, runtime defects and regressions pass undetected into releases.",
			AffectedWorkflow:        fmt.Sprintf("Runtime execution and CI verification of %s.", modName),
			EvidenceRefs:            refs,
			ConsequenceIfUnresolved: "Edge-case panics, partial state corruption, or API regressions reach production without automated detection.",
			RecommendedSolution:     fmt.Sprintf("Add deterministic unit tests in %s covering nominal behavior, error paths, boundary inputs, and `-race` safety.", modName),
			EstimatedCost:           "Low-Medium (0.5-1.5 days to establish baseline unit test coverage).",
			ExpectedBenefit:         "Catches functional and concurrency regressions early during local development and CI.",
			UserValue:               userVal,
			EngineeringImpact:       engImpact,
			ImplementationCost:      2,
			TechnicalRisk:           1,
			Confidence:              0.90,
		})
	}

	// Signal B: Stale or incomplete graph sections (grounded strictly in existing g.Files).
	if !g.Complete || g.HintOnly || len(staleSet) > 0 {
		var indexedStale []string
		for sp := range staleSet {
			if _, ok := g.Files[sp]; ok {
				indexedStale = append(indexedStale, sp)
			}
		}
		sort.Strings(indexedStale)
		refs := discCapRefs(indexedStale, 3)
		if len(refs) == 0 && len(idx.inScopeFiles) > 0 {
			refs = discCapRefs(idx.inScopeFiles, 2)
		}
		if len(refs) > 0 {
			out = append(out, types.DiscoveryOpportunity{
				ID:                      "disc:reliability:graph_freshness",
				Title:                   "Incomplete or drifted knowledge graph reduces verification certainty",
				Perspective:             types.PerspectiveReliability,
				EpistemicTier:           types.EpistemicInferred,
				WhatIsMissing:           fmt.Sprintf("Knowledge graph state is incomplete or drifted (complete=%t, hint_only=%t, stale_files=%d).", g.Complete, g.HintOnly, len(staleSet)),
				WhyItMatters:            "Stale or hint-only structural indexes prevent exhaustive reliability and blast-radius verification from confirming negative claims.",
				AffectedWorkflow:        "Pre-commit verification, impact analysis, and automated discovery runs.",
				EvidenceRefs:            refs,
				ConsequenceIfUnresolved: "Uncovered modules or newly introduced dependencies can be missed during impact assessment.",
				RecommendedSolution:     "Run a full content-verified graph synchronization (VerifyContent=true) before finalizing high-risk changes.",
				EstimatedCost:           "Low (<5 minutes to re-sync verified workspace snapshot).",
				ExpectedBenefit:         "Restores verified closure and authoritative impact diagnostics.",
				UserValue:               2,
				EngineeringImpact:       3,
				ImplementationCost:      1,
				TechnicalRisk:           1,
				Confidence:              0.85,
			})
		}
	}

	return out
}

// 7. performance
func discPerformance(idx *discWorkspaceIndex, exhaustiveTier types.EpistemicTier) []types.DiscoveryOpportunity {
	var out []types.DiscoveryOpportunity
	for _, modName := range idx.moduleOrder {
		m := idx.modules[modName]
		if !m.InScope || len(m.SourceFiles) == 0 || len(m.Benchmarks) > 0 {
			continue
		}
		dense := m.TotalBytes >= discPerfDenseBytes ||
			len(m.Functions) >= discPerfDenseFuncs ||
			len(m.SourceFiles) >= 3 ||
			len(m.InternalImports) >= 2 ||
			len(m.InternalImporters) >= 2
		if !dense {
			continue
		}

		refs := discModulePrimaryRefs(m, 3)
		out = append(out, types.DiscoveryOpportunity{
			ID:                      fmt.Sprintf("disc:performance:no_bench:%s", modName),
			Title:                   fmt.Sprintf("High-density or hotspot module %s lacks benchmark coverage", modName),
			Perspective:             types.PerspectivePerformance,
			EpistemicTier:           exhaustiveTier,
			WhatIsMissing:           fmt.Sprintf("Module %s (%d source file(s), %d function(s), %d KiB, fan-in=%d, fan-out=%d) defines zero Benchmark* tests.", modName, len(m.SourceFiles), len(m.Functions), (m.TotalBytes+1023)/1024, len(m.InternalImporters), len(m.InternalImports)),
			WhyItMatters:            "Hot-path or high-fan-in modules drive end-to-end latency and memory allocations; without benchmarks, performance regressions slip in unnoticed.",
			AffectedWorkflow:        fmt.Sprintf("Latency-sensitive and high-throughput code paths executing through %s.", modName),
			EvidenceRefs:            refs,
			ConsequenceIfUnresolved: "Gradual algorithmic or allocation regressions accumulate until they cause production timeouts or excessive resource costs.",
			RecommendedSolution:     fmt.Sprintf("Add representative Benchmark* tests (with `b.ReportAllocs()`) for core operations in %s and track regression baselines.", modName),
			EstimatedCost:           "Low (0.5 day to add repeatable micro-benchmarks).",
			ExpectedBenefit:         "Establishes measurable latency and allocation baselines to catch performance regressions early.",
			UserValue:               3,
			EngineeringImpact:       4,
			ImplementationCost:      1,
			TechnicalRisk:           1,
			Confidence:              0.80,
		})
	}
	return out
}

// 8. extensibility
func discExtensibility(idx *discWorkspaceIndex, exhaustiveTier types.EpistemicTier) []types.DiscoveryOpportunity {
	var out []types.DiscoveryOpportunity
	for _, modName := range idx.moduleOrder {
		m := idx.modules[modName]
		if !m.InScope || len(m.SourceFiles) == 0 || len(m.Interfaces) > 0 {
			continue
		}
		concreteHeavy := len(m.ExportedStructs) >= 2 ||
			(len(m.ExportedStructs) >= 1 && len(m.InternalImporters) >= 2) ||
			len(m.InternalImports) >= discHighCouplingThreshold
		if !concreteHeavy {
			continue
		}

		refs := discModulePrimaryRefs(m, 3)
		out = append(out, types.DiscoveryOpportunity{
			ID:                      fmt.Sprintf("disc:extensibility:no_interfaces:%s", modName),
			Title:                   fmt.Sprintf("Concrete-only boundary in %s lacks interface abstractions", modName),
			Perspective:             types.PerspectiveExtensibility,
			EpistemicTier:           exhaustiveTier,
			WhatIsMissing:           fmt.Sprintf("Module %s defines %d exported concrete struct(s) and %d internal import(s) with zero interface abstractions.", modName, len(m.ExportedStructs), len(m.InternalImports)),
			WhyItMatters:            "Direct reliance on concrete types couples callers to one implementation, making alternative backends, plugins, and test doubles harder to introduce.",
			AffectedWorkflow:        fmt.Sprintf("Extending %s with new providers, adapters, or isolated unit-test mocks.", modName),
			EvidenceRefs:            refs,
			ConsequenceIfUnresolved: "Future integrations require invasive modifications across callers instead of clean plug-in implementations.",
			RecommendedSolution:     fmt.Sprintf("Introduce small, behavior-focused interfaces at the consumer boundary of %s to decouple callers from concrete structs.", modName),
			EstimatedCost:           "Low-Medium (0.5-1 day to define narrow interfaces and adapt constructors).",
			ExpectedBenefit:         "Improves pluggability, simplifies test mocking, and lowers future integration cost.",
			UserValue:               2,
			EngineeringImpact:       4,
			ImplementationCost:      2,
			TechnicalRisk:           2,
			Confidence:              0.80,
		})
	}
	return out
}

// 9. maintainability
func discMaintainability(
	idx *discWorkspaceIndex,
	exhaustiveTier types.EpistemicTier,
	structuralTier types.EpistemicTier,
) []types.DiscoveryOpportunity {
	var out []types.DiscoveryOpportunity
	for _, modName := range idx.moduleOrder {
		m := idx.modules[modName]
		if !m.InScope || len(m.SourceFiles) == 0 {
			continue
		}
		refs := discModulePrimaryRefs(m, 3)

		untested := len(m.TestFiles) == 0 && len(m.Tests) == 0
		monolithic := len(m.SourceFiles) >= discMonolithicModuleFiles ||
			m.TotalBytes >= discMonolithicModuleBytes ||
			(len(m.Functions) >= discManyFuncsPerFile && m.TotalBytes >= discPerfDenseBytes)

		if untested {
			out = append(out, types.DiscoveryOpportunity{
				ID:                      fmt.Sprintf("disc:maintainability:no_tests:%s", modName),
				Title:                   fmt.Sprintf("Module %s has zero test files to safeguard refactoring", modName),
				Perspective:             types.PerspectiveMaintainability,
				EpistemicTier:           exhaustiveTier,
				WhatIsMissing:           fmt.Sprintf("Module %s contains %d source file(s) (%d function(s)) without any accompanying *_test files.", modName, len(m.SourceFiles), len(m.Functions)),
				WhyItMatters:            "Maintaining or refactoring untested modules slows engineering velocity because every modification requires manual verification.",
				AffectedWorkflow:        fmt.Sprintf("Ongoing maintenance, dependency upgrades, and refactoring of %s.", modName),
				EvidenceRefs:            refs,
				ConsequenceIfUnresolved: "Engineers avoid cleaning up technical debt in the module due to high fear of regressions.",
				RecommendedSolution:     fmt.Sprintf("Add characterization and unit tests alongside %s source files before performing structural refactors.", modName),
				EstimatedCost:           "Low-Medium (0.5-1 day to add baseline module tests).",
				ExpectedBenefit:         "Enables confident, fast refactoring and lowers long-term maintenance overhead.",
				UserValue:               2,
				EngineeringImpact:       4,
				ImplementationCost:      2,
				TechnicalRisk:           1,
				Confidence:              0.90,
			})
		} else if monolithic {
			out = append(out, types.DiscoveryOpportunity{
				ID:                      fmt.Sprintf("disc:maintainability:monolith:%s", modName),
				Title:                   fmt.Sprintf("Monolithic module %s concentrates high code volume", modName),
				Perspective:             types.PerspectiveMaintainability,
				EpistemicTier:           structuralTier,
				WhatIsMissing:           fmt.Sprintf("Module %s aggregates %d source file(s), %d function(s), and %d KiB within a single package boundary.", modName, len(m.SourceFiles), len(m.Functions), (m.TotalBytes+1023)/1024),
				WhyItMatters:            "Oversized modules blur internal cohesion, lengthen onboarding, and complicate ownership boundaries.",
				AffectedWorkflow:        fmt.Sprintf("Day-to-day feature edits and code reviews inside %s.", modName),
				EvidenceRefs:            refs,
				ConsequenceIfUnresolved: "Module growth accelerates accidental coupling between unrelated helpers and domain logic.",
				RecommendedSolution:     fmt.Sprintf("Partition %s into smaller cohesive sub-packages with minimal exported surface area.", modName),
				EstimatedCost:           "Medium (1-3 days to split packages and update internal imports).",
				ExpectedBenefit:         "Reduces cognitive load and isolates maintenance changes.",
				UserValue:               2,
				EngineeringImpact:       4,
				ImplementationCost:      3,
				TechnicalRisk:           2,
				Confidence:              0.85,
			})
		}
	}
	return out
}

// 10. compatibility
func discCompatibility(idx *discWorkspaceIndex, exhaustiveTier types.EpistemicTier) []types.DiscoveryOpportunity {
	var out []types.DiscoveryOpportunity
	for _, modName := range idx.moduleOrder {
		m := idx.modules[modName]
		if !m.InScope || len(m.SourceFiles) == 0 || len(m.CompatTestFiles) > 0 {
			continue
		}
		if len(m.APIs) == 0 && len(m.ExportedStructs) == 0 && len(m.Interfaces) == 0 {
			continue
		}

		refs := discModulePrimaryRefs(m, 3)
		out = append(out, types.DiscoveryOpportunity{
			ID:                      fmt.Sprintf("disc:compatibility:contract_tests:%s", modName),
			Title:                   fmt.Sprintf("Public surface in %s lacks dedicated compatibility/contract tests", modName),
			Perspective:             types.PerspectiveCompatibility,
			EpistemicTier:           exhaustiveTier,
			WhatIsMissing:           fmt.Sprintf("Module %s exposes %d API(s) and %d exported data model(s) with no dedicated compatibility, contract, or golden schema test file.", modName, len(m.APIs), len(m.ExportedStructs)+len(m.Interfaces)),
			WhyItMatters:            "Accidental JSON tag renames, field removals, or route/CLI signature changes break downstream clients and persisted payloads.",
			AffectedWorkflow:        fmt.Sprintf("Release upgrades and cross-version contract stability for %s.", modName),
			EvidenceRefs:            refs,
			ConsequenceIfUnresolved: "Breaking wire or schema changes ship unnoticed and fail existing integrations or stored state reads.",
			RecommendedSolution:     fmt.Sprintf("Add golden JSON/wire contract tests (e.g., compat_test.go) in %s asserting backward-compatible serialization and API signatures.", modName),
			EstimatedCost:           "Low (0.5 day to lock down golden contract fixtures).",
			ExpectedBenefit:         "Prevents accidental breaking changes across releases and protects downstream consumers.",
			UserValue:               4,
			EngineeringImpact:       4,
			ImplementationCost:      1,
			TechnicalRisk:           1,
			Confidence:              0.85,
		})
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

func discCapStrings(items []string, max int) []string {
	if len(items) <= max {
		return items
	}
	out := make([]string, 0, max+1)
	out = append(out, items[:max]...)
	out = append(out, fmt.Sprintf("+%d more", len(items)-max))
	return out
}

func discJoinOrNone(items []string, max int) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(discCapStrings(items, max), ", ")
}
