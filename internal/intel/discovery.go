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
	AcceptedMemory        []types.AcceptedMemoryEntry
}

// DiscoverResult holds validated, ranked discovery opportunities, forward-looking evolution
// risks, ranking/pruning summary, and live freshness/closure diagnostics.
type DiscoverResult struct {
	Opportunities             []types.DiscoveryOpportunity     `json:"opportunities,omitempty"`
	EvolutionRisks            []types.DiscoveryOpportunity     `json:"evolution_risks,omitempty"`
	Summary                   *types.DiscoveryRankingSummary   `json:"summary,omitempty"`
	SuppressedRecommendations []types.SuppressedRecommendation `json:"suppressed_recommendations,omitempty"`
	ModelPrunedCount          int                              `json:"-"`
	ModelPrunedKeys           []string                         `json:"-"`
	PreCapOpportunities       []types.DiscoveryOpportunity     `json:"-"`
	PreCapEvolutionRisks      []types.DiscoveryOpportunity     `json:"-"`
	RejectedCount             int                              `json:"rejected_count,omitempty"`
	ClosureVerified           bool                             `json:"closure_verified"`
	InventoryDrifted          bool                             `json:"inventory_drifted"`
	StalePaths                []string                         `json:"stale_paths,omitempty"`
	Warnings                  []string                         `json:"warnings,omitempty"`
}

// ValidateDiscoveryOpportunity enforces strict Phase 8 validation on a DiscoveryOpportunity,
// enforcing all structural, epistemic, scoring, explanation, secret-redaction, deny-policy,
// workspace-grounding invariants, AND non-empty, non-filler Alternatives, PotentialSideEffects,
// and VerificationMethod for model-generated Mandatory/Valuable/Product proposals.
func ValidateDiscoveryOpportunity(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	opp types.DiscoveryOpportunity,
) (types.DiscoveryOpportunity, error) {
	cp, err := validateOpportunityCore(sb, g, opp, false)
	if err != nil {
		return types.DiscoveryOpportunity{}, err
	}
	if err := validateOpportunityPhase8Fields(&cp, true); err != nil {
		return types.DiscoveryOpportunity{}, err
	}
	EnsureRecommendationNineFields(&cp)
	PopulateOpportunityTenDimensions(g, &cp)
	return cp, nil
}

// ValidateOpportunity enforces all structural, epistemic, scoring, explanation, secret-redaction,
// deny-policy, and workspace-grounding invariants on a single DiscoveryOpportunity (F-011, F-017).
func ValidateOpportunity(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	opp types.DiscoveryOpportunity,
) (types.DiscoveryOpportunity, error) {
	return validateOpportunityCore(sb, g, opp, true)
}

func validateOpportunityCore(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	opp types.DiscoveryOpportunity,
	autofillNine bool,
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
	if rawBucket := strings.TrimSpace(string(cp.Bucket)); rawBucket != "" {
		if normBucket := types.NormalizeRecommendationBucket(rawBucket); normBucket == "" {
			return types.DiscoveryOpportunity{}, fmt.Errorf("invalid recommendation_bucket %q", rawBucket)
		} else {
			cp.Bucket = normBucket
		}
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
	cp.Problem = discRedactTrim(cp.Problem)
	cp.ImpactScope = discRedactTrim(cp.ImpactScope)
	cp.WhyWorthHandling = discRedactTrim(cp.WhyWorthHandling)
	cp.VerificationMethod = discRedactTrim(cp.VerificationMethod)
	cp.UrgencyRationale = discRedactTrim(cp.UrgencyRationale)
	cp.SimplerAlternative = discRedactTrim(cp.SimplerAlternative)
	cp.DispositionReason = discRedactTrim(cp.DispositionReason)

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

	// Reject explicit low-effort filler tokens when supplied on Phase 8 fields.
	if err := validateOptionalPhase8NonFiller(cp); err != nil {
		return types.DiscoveryOpportunity{}, err
	}

	// Sanitize/redact assumptions and reject low-effort filler entries before checking
	// that evolution risks carry non-empty substantive assumptions.
	if len(cp.Assumptions) > 0 {
		cleanedAssumptions := make([]string, 0, len(cp.Assumptions))
		seenA := make(map[string]struct{}, len(cp.Assumptions))
		for _, a := range cp.Assumptions {
			clean := discRedactTrim(a)
			if clean == "" {
				continue
			}
			if discIsExplicitFillerToken(clean) || discIsLowEffortProseFiller(clean) {
				return types.DiscoveryOpportunity{}, fmt.Errorf("low-effort filler rejected in assumptions: %q", clean)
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
	if cp.EngineeringImpact == 0 && cp.FunctionalImpact > 0 {
		cp.EngineeringImpact = cp.FunctionalImpact
	}
	if cp.FunctionalImpact == 0 && cp.EngineeringImpact > 0 {
		cp.FunctionalImpact = cp.EngineeringImpact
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
	if cp.FunctionalImpact < 0 || cp.FunctionalImpact > 5 {
		return types.DiscoveryOpportunity{}, fmt.Errorf("functional_impact %d out of range [1, 5]", cp.FunctionalImpact)
	}
	if cp.MaintenanceCost < 0 || cp.MaintenanceCost > 5 {
		return types.DiscoveryOpportunity{}, fmt.Errorf("maintenance_cost %d out of range [1, 5]", cp.MaintenanceCost)
	}
	if rawOv := strings.TrimSpace(cp.ExistingCapabilityOverlap); rawOv != "" {
		if normOv := NormalizeCapabilityOverlap(rawOv); normOv == "" {
			return types.DiscoveryOpportunity{}, fmt.Errorf("invalid existing_capability_overlap %q", rawOv)
		} else {
			cp.ExistingCapabilityOverlap = normOv
		}
	}
	if rawUrg := strings.TrimSpace(cp.TimingUrgency); rawUrg != "" {
		if normUrg := NormalizeTimingUrgency(rawUrg); normUrg == "" {
			return types.DiscoveryOpportunity{}, fmt.Errorf("invalid timing_urgency %q", rawUrg)
		} else {
			cp.TimingUrgency = normUrg
		}
	}
	if rawDisp := strings.TrimSpace(cp.Disposition); rawDisp != "" {
		if normDisp := NormalizeOpportunityDisposition(rawDisp); normDisp == "" {
			return types.DiscoveryOpportunity{}, fmt.Errorf("invalid disposition %q", rawDisp)
		} else {
			cp.Disposition = normDisp
		}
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

	// Normalize canonical 5-bucket classification, 4-bucket RecommendationBucket, and 3-tier ActionTier.
	cp.Classification = ClassifyDiscoveryOpportunity(cp)
	cp.Bucket = RecommendationBucketForOpportunity(cp)
	cp.ActionTier = ActionTierForRecommendationBucket(cp.Bucket)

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

	if autofillNine {
		EnsureRecommendationNineFields(&cp)
	} else {
		cp.Alternatives = cleanRedactedUniqueSlice(cp.Alternatives, 220)
		cp.PotentialSideEffects = cleanRedactedUniqueSlice(cp.PotentialSideEffects, 220)
	}
	if autofillNine {
		PopulateOpportunityTenDimensions(g, &cp)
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
	explicitEmptyFocus := opts.FocusPaths != nil && len(opts.FocusPaths) == 0
	safeFocus, hadSensitiveFocus := normalizeQueryTargetPaths(sb, opts.FocusPaths)
	if hadSensitiveFocus {
		warnings = appendUniqueWarning(warnings, "filtered sensitive focus path from discovery scope")
	}
	focusFilteredOut := explicitEmptyFocus || (len(opts.FocusPaths) > 0 && len(safeFocus) == 0)
	if explicitEmptyFocus {
		warnings = appendUniqueWarning(warnings, "explicit empty focus_paths provided; skipping full workspace discovery scan")
	} else if focusFilteredOut {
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
	rawOpps = append(rawOpps, discBusinessWorkflowOpportunities(sb, g, opts, perspSet, rawOpps)...)
	for i := range rawOpps {
		if strings.TrimSpace(rawOpps[i].SourceKind) == "" {
			rawOpps[i].SourceKind = "static_analysis"
		}
	}

	validOpps, oppRejected := ValidateAndRankOpportunities(sb, g, rawOpps, maxDiscoveryMaxItems)
	filteredOpps, suppressed := ApplyDecisionFeedback(validOpps, opts.RejectionMemory, opts.AcceptedMemory)
	judgedOpps := make([]types.DiscoveryOpportunity, 0, len(filteredOpps))
	var filteredDecisions []types.FilteredOpportunityDecision
	for _, opp := range filteredOpps {
		evalOpp, dec := EvaluateOpportunityJudgment(g, opp)
		if dec != nil {
			filteredDecisions = append(filteredDecisions, *dec)
		}
		if ShouldFilterOpportunityFromActiveList(evalOpp) {
			continue
		}
		judgedOpps = append(judgedOpps, evalOpp)
	}
	prunedOpps, preCapOpps, prunedOppKeys, _, prunedOppDecisions := pruneLowValueOpportunitiesWithDecisions(judgedOpps, opts.MaxOpportunities)
	filteredDecisions = append(filteredDecisions, prunedOppDecisions...)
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
		filteredRisks, suppressedRisks := ApplyEvolutionRiskFeedback(validRisks, opts.RejectionMemory, opts.AcceptedMemory)
		judgedRisks := make([]types.DiscoveryOpportunity, 0, len(filteredRisks))
		for _, risk := range filteredRisks {
			evalRisk, dec := EvaluateOpportunityJudgment(g, risk)
			if dec != nil {
				filteredDecisions = append(filteredDecisions, *dec)
			}
			if evalRisk.ExistingCapabilityOverlap == OverlapDuplicate {
				continue
			}
			judgedRisks = append(judgedRisks, evalRisk)
		}
		res.SuppressedRecommendations = mergeSuppressedRecommendations(res.SuppressedRecommendations, suppressedRisks)
		prunedRisks, preCapRisks, prunedRiskKeys, _, prunedRiskDecisions := pruneLowValueEvolutionRisksWithDecisions(judgedRisks, opts.MaxOpportunities)
		filteredDecisions = append(filteredDecisions, prunedRiskDecisions...)
		res.EvolutionRisks = prunedRisks
		res.PreCapEvolutionRisks = preCapRisks
		res.RejectedCount += riskRejected
		prunedCount += len(prunedRiskKeys)
	}
	res.Summary = BuildDiscoveryRankingSummaryWithFiltered(res.Opportunities, res.EvolutionRisks, prunedCount, filteredDecisions)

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
	sys.WriteString("4. Classify each item explicitly via \"classification\" (\"required_omission\" | \"strongly_supported_opportunity\" | \"inferred_opportunity\" | \"speculative_future_idea\"; NEVER emit \"confirmed_defect\" from tool-free inference) and \"recommendation_bucket\" (\"mandatory_correction\" | \"valuable_improvement\" | \"product_opportunity\" | \"speculative_idea\"), and NEVER auto-implement proposals.\n")
	sys.WriteString("5. Every item in evolution_risks MUST set evolution_category, epistemic_tier \"SPECULATIVE\", classification \"speculative_future_idea\", recommendation_bucket \"speculative_idea\", and a non-empty assumptions array.\n")
	sys.WriteString("6. Every opportunity and evolution risk MUST populate ALL 9 structured recommendation fields (non-empty):\n")
	sys.WriteString("   problem (plus what_is_missing), evidence_refs (non-empty array), impact_scope (plus affected_workflow), why_worth_handling (plus why_it_matters, consequence_if_unresolved, expected_benefit), recommended_solution, alternatives (non-empty concrete options array), implementation_cost (1-5) + estimated_cost, potential_side_effects (non-empty tradeoffs array), verification_method (concrete test/check command or invariant).\n")
	sys.WriteString("   Mandatory, Valuable Improvement, and Product Opportunity proposals MUST provide non-empty, substantive (no TODO/TBD/N/A/none filler) alternatives, potential_side_effects, and verification_method.\n")
	sys.WriteString("7. Every item MUST include bounded scores: user_value (1-5), engineering_impact (1-5), implementation_cost (1-5), technical_risk (1-5), confidence (0.0-1.0), and optional dependency_impact (1-5) & long_term_maintenance_benefit (1-5).\n")
	sys.WriteString("   priority_score, recommendation_bucket, and action_tier (mandatory_correction|optional_improvement|speculative_idea) are validated/recomputed deterministically server-side.\n\n")
	sys.WriteString("ALLOWED PERSPECTIVES: " + strings.Join(perspNames, ", ") + "\n")
	sys.WriteString("ALLOWED EVOLUTION CATEGORIES: " + strings.Join(riskCatNames, ", ") + "\n\n")
	sys.WriteString("REQUIRED JSON OUTPUT SCHEMA:\n")
	sys.WriteString("{\n")
	sys.WriteString("  \"opportunities\": [\n")
	sys.WriteString("    {\n")
	sys.WriteString("      \"id\": \"optional-unique-id\",\n")
	sys.WriteString("      \"title\": \"Concrete title naming the affected module/file\",\n")
	sys.WriteString("      \"perspective\": \"<allowed perspective>\",\n")
	sys.WriteString("      \"recommendation_bucket\": \"valuable_improvement\",\n")
	sys.WriteString("      \"epistemic_tier\": \"INFERRED\",\n")
	sys.WriteString("      \"problem\": \"Concise problem statement grounded in cited files\",\n")
	sys.WriteString("      \"what_is_missing\": \"...\",\n")
	sys.WriteString("      \"why_it_matters\": \"...\",\n")
	sys.WriteString("      \"impact_scope\": \"Modules/workflows affected\",\n")
	sys.WriteString("      \"affected_workflow\": \"...\",\n")
	sys.WriteString("      \"why_worth_handling\": \"Synthesized value, risk if deferred, and benefit\",\n")
	sys.WriteString("      \"evidence_refs\": [\"path/to/file.go:10\"],\n")
	sys.WriteString("      \"consequence_if_unresolved\": \"...\",\n")
	sys.WriteString("      \"recommended_solution\": \"...\",\n")
	sys.WriteString("      \"alternatives\": [\"Minimal targeted workaround\", \"Full structural solution\"],\n")
	sys.WriteString("      \"estimated_cost\": \"...\",\n")
	sys.WriteString("      \"expected_benefit\": \"...\",\n")
	sys.WriteString("      \"potential_side_effects\": [\"Concrete migration, compatibility, or performance tradeoff\"],\n")
	sys.WriteString("      \"verification_method\": \"go test -race ./... plus targeted failure-mode regression test\",\n")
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
	sys.WriteString("      \"recommendation_bucket\": \"speculative_idea\",\n")
	sys.WriteString("      \"evolution_category\": \"<allowed evolution category>\",\n")
	sys.WriteString("      \"epistemic_tier\": \"SPECULATIVE\",\n")
	sys.WriteString("      \"problem\": \"...\",\n")
	sys.WriteString("      \"what_is_missing\": \"...\",\n")
	sys.WriteString("      \"why_it_matters\": \"...\",\n")
	sys.WriteString("      \"impact_scope\": \"...\",\n")
	sys.WriteString("      \"affected_workflow\": \"...\",\n")
	sys.WriteString("      \"why_worth_handling\": \"...\",\n")
	sys.WriteString("      \"evidence_refs\": [\"path/to/file.go\"],\n")
	sys.WriteString("      \"consequence_if_unresolved\": \"...\",\n")
	sys.WriteString("      \"recommended_solution\": \"...\",\n")
	sys.WriteString("      \"alternatives\": [\"Defer and monitor metrics\", \"Introduce interface seam early\"],\n")
	sys.WriteString("      \"estimated_cost\": \"...\",\n")
	sys.WriteString("      \"expected_benefit\": \"...\",\n")
	sys.WriteString("      \"potential_side_effects\": [\"Modest abstraction or maintenance overhead\"],\n")
	sys.WriteString("      \"verification_method\": \"Run benchmark/compatibility checks covering cited modules\",\n")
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
		usr.WriteString("\n## Prior Rejected Alternatives (read-only historical advisory — live workspace code & latest requirements always take precedence; do not re-suggest unchanged rejections without new evidence)\n")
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
					if r := lookupRejectedAlternativeReason(mem.RejectedAlternativeReasons, alt, types.DiscoveryOpportunity{ID: alt}); r != "" {
						safeAlts = append(safeAlts, fmt.Sprintf("%s (reason: %s)", s, sanitizeText(r, 140)))
					} else {
						safeAlts = append(safeAlts, s)
					}
				}
			}
			// Include any standalone reasons if RejectedAlternatives was sparse.
			if len(safeAlts) == 0 && len(mem.RejectedAlternativeReasons) > 0 {
				keys := make([]string, 0, len(mem.RejectedAlternativeReasons))
				for k := range mem.RejectedAlternativeReasons {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					r := sanitizeText(mem.RejectedAlternativeReasons[k], 140)
					if r != "" {
						safeAlts = append(safeAlts, fmt.Sprintf("%s (reason: %s)", sanitizeText(k, 80), r))
					}
				}
			}
			if len(safePaths) == 0 && len(safeAlts) == 0 {
				continue
			}
			status := "active_verified"
			if mem.Stale || mem.RequirementsChanged || mem.ContractChanged || !mem.FreshnessVerified {
				status = "reconsideration_allowed"
			}
			usr.WriteString(fmt.Sprintf("- decision=%s [%s] paths=[%s] rejected=[%s]\n",
				sanitizeText(mem.DecisionID, 48), status, strings.Join(safePaths, ", "), strings.Join(safeAlts, "; ")))
			shownRej++
		}
	}

	if len(opts.AcceptedMemory) > 0 {
		usr.WriteString("\n## Prior Accepted Decisions & Outcomes (read-only historical advisory — live workspace code & latest requirements always take precedence; do not re-suggest unchanged accepted solutions)\n")
		shownAcc := 0
		for _, acc := range opts.AcceptedMemory {
			if shownAcc >= 15 {
				break
			}
			if acc.SupersededBy != "" {
				continue
			}
			var safePaths []string
			for _, p := range acc.SafePaths {
				norm := normalizeSlashPath(p)
				if norm == "" || discIsDefaultSensitivePath(norm) {
					continue
				}
				safePaths = append(safePaths, norm)
			}
			var safeRecs []string
			for _, rec := range acc.AcceptedRecommendations {
				if s := sanitizeText(rec, 120); s != "" {
					safeRecs = append(safeRecs, s)
				}
			}
			rationale := sanitizeText(acc.Rationale, 160)
			accReason := sanitizeText(acc.AcceptanceReason, 160)
			revReason := sanitizeText(acc.RevertedReason, 140)
			if len(safePaths) == 0 && len(safeRecs) == 0 && rationale == "" && accReason == "" {
				continue
			}
			status := "active_verified"
			if acc.Reverted {
				status = "reverted_reconsideration_allowed"
			} else if acc.Stale || acc.RequirementsChanged || acc.ContractChanged || !acc.FreshnessVerified {
				status = "reconsideration_allowed"
			}
			var extraParts []string
			if rationale != "" {
				extraParts = append(extraParts, "rationale="+rationale)
			}
			if accReason != "" {
				extraParts = append(extraParts, "acceptance_reason="+accReason)
			}
			if acc.LatestTaskStatus != "" {
				extraParts = append(extraParts, "task_status="+sanitizeText(acc.LatestTaskStatus, 40))
			}
			if acc.Reverted {
				if revReason != "" {
					extraParts = append(extraParts, "reverted_reason="+revReason)
				} else {
					extraParts = append(extraParts, "reverted=true")
				}
			}
			extraSuffix := ""
			if len(extraParts) > 0 {
				extraSuffix = " " + strings.Join(extraParts, " ")
			}
			usr.WriteString(fmt.Sprintf("- decision=%s [%s] paths=[%s] accepted=[%s]%s\n",
				sanitizeText(acc.DecisionID, 48), status, strings.Join(safePaths, ", "), strings.Join(safeRecs, "; "), extraSuffix))
			shownAcc++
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

	modelOppItems, modelRiskItems, err := discParseModelPayloadItems(rawModelJSON)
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
	combinedOpps := make([]types.DiscoveryOpportunity, 0, len(baseOpps)+len(modelOppItems))
	for _, opp := range baseOpps {
		combinedOpps = append(combinedOpps, types.CloneDiscoveryOpportunity(opp))
	}
	var combinedRisks []types.DiscoveryOpportunity
	if opts.IncludeEvolutionRisks {
		baseRisks := base.PreCapEvolutionRisks
		if len(baseRisks) == 0 {
			baseRisks = base.EvolutionRisks
		}
		combinedRisks = make([]types.DiscoveryOpportunity, 0, len(baseRisks)+len(modelRiskItems))
		for _, risk := range baseRisks {
			combinedRisks = append(combinedRisks, types.CloneDiscoveryOpportunity(risk))
		}
	}

	extraRejected := 0
	filterPersp := len(opts.Perspectives) > 0

	for _, parsedItem := range modelOppItems {
		if parsedItem.invalidBucket {
			extraRejected++
			continue
		}
		cp := types.CloneDiscoveryOpportunity(parsedItem.opp)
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
			discBridgePhase8ToLegacyFields(&cp)
			// Model emitted an evolution risk under opportunities: clamp to SPECULATIVE and route to risks.
			cp.EpistemicTier = discClampModelRiskTier(cp.EpistemicTier)
			cp.Classification = types.DiscoverySpeculativeFutureIdea
			cp.Bucket = types.BucketSpeculativeIdea
			if parsedItem.hasPhase8Fields {
				val, verr := ValidateDiscoveryOpportunity(sb, g, cp)
				if verr != nil {
					extraRejected++
					continue
				}
				cp = val
			}
			combinedRisks = append(combinedRisks, cp)
			continue
		}
		cp.EpistemicTier = discClampModelOpportunityTier(cp.EpistemicTier)
		if parsedItem.hasPhase8Fields {
			discBridgePhase8ToLegacyFields(&cp)
			val, verr := ValidateDiscoveryOpportunity(sb, g, cp)
			if verr != nil {
				extraRejected++
				continue
			}
			cp = val
		}
		combinedOpps = append(combinedOpps, cp)
	}

	if !opts.IncludeEvolutionRisks {
		extraRejected += len(modelRiskItems)
	} else {
		for _, parsedItem := range modelRiskItems {
			if parsedItem.invalidBucket {
				extraRejected++
				continue
			}
			cp := types.CloneDiscoveryOpportunity(parsedItem.opp)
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
			discBridgePhase8ToLegacyFields(&cp)
			cp.EpistemicTier = discClampModelRiskTier(cp.EpistemicTier)
			cp.Classification = types.DiscoverySpeculativeFutureIdea
			cp.Bucket = types.BucketSpeculativeIdea
			if parsedItem.hasPhase8Fields {
				val, verr := ValidateDiscoveryOpportunity(sb, g, cp)
				if verr != nil {
					extraRejected++
					continue
				}
				cp = val
			}
			combinedRisks = append(combinedRisks, cp)
		}
	}

	validOpps, oppRejected := ValidateAndRankOpportunities(sb, g, combinedOpps, maxDiscoveryMaxItems)
	filteredOpps, mergedSuppressed := ApplyDecisionFeedback(validOpps, opts.RejectionMemory, opts.AcceptedMemory)
	var filteredDecisions []types.FilteredOpportunityDecision
	if base.Summary != nil && len(base.Summary.FilteredOpportunities) > 0 {
		filteredDecisions = append(filteredDecisions, base.Summary.FilteredOpportunities...)
	}
	judgedOpps := make([]types.DiscoveryOpportunity, 0, len(filteredOpps))
	for _, opp := range filteredOpps {
		evalOpp, dec := EvaluateOpportunityJudgment(g, opp)
		if dec != nil {
			filteredDecisions = append(filteredDecisions, *dec)
		}
		if ShouldFilterOpportunityFromActiveList(evalOpp) {
			continue
		}
		judgedOpps = append(judgedOpps, evalOpp)
	}
	prunedOpps, preCapOpps, prunedOppKeys, modelPrunedOppKeys, prunedOppDecisions := pruneLowValueOpportunitiesWithDecisions(judgedOpps, opts.MaxOpportunities)
	filteredDecisions = append(filteredDecisions, prunedOppDecisions...)
	var validRisks []types.DiscoveryOpportunity
	var preCapRisks []types.DiscoveryOpportunity
	riskRejected := 0
	var prunedRiskKeys []string
	var modelPrunedRiskKeys []string
	var suppressedRisks []types.SuppressedRecommendation
	if opts.IncludeEvolutionRisks {
		validRisks, riskRejected = ValidateAndRankOpportunities(sb, g, combinedRisks, maxDiscoveryMaxItems)
		validRisks, suppressedRisks = ApplyEvolutionRiskFeedback(validRisks, opts.RejectionMemory, opts.AcceptedMemory)
		judgedRisks := make([]types.DiscoveryOpportunity, 0, len(validRisks))
		for _, risk := range validRisks {
			evalRisk, dec := EvaluateOpportunityJudgment(g, risk)
			if dec != nil {
				filteredDecisions = append(filteredDecisions, *dec)
			}
			if evalRisk.ExistingCapabilityOverlap == OverlapDuplicate {
				continue
			}
			judgedRisks = append(judgedRisks, evalRisk)
		}
		var prunedRiskDecisions []types.FilteredOpportunityDecision
		validRisks, preCapRisks, prunedRiskKeys, modelPrunedRiskKeys, prunedRiskDecisions = pruneLowValueEvolutionRisksWithDecisions(judgedRisks, opts.MaxOpportunities)
		filteredDecisions = append(filteredDecisions, prunedRiskDecisions...)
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
	mergedSuppressedAll := mergeSuppressedRecommendations(mergedSuppressed, suppressedRisks)
	merged.SuppressedRecommendations = mergeSuppressedRecommendations(base.SuppressedRecommendations, mergedSuppressedAll)
	merged.ModelPrunedKeys = modelPrunedKeys
	merged.ModelPrunedCount = len(modelPrunedKeys)
	merged.Summary = BuildDiscoveryRankingSummaryWithFiltered(merged.Opportunities, merged.EvolutionRisks, basePruned+len(prunedOppKeys)+len(prunedRiskKeys), filteredDecisions)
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
// Internal Validation, Parsing & Index Helpers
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

var discFillerPhrases = map[string]bool{
	"n/a":                   true,
	"na":                    true,
	"none":                  true,
	"nil":                   true,
	"null":                  true,
	"tbd":                   true,
	"todo":                  true,
	"fixme":                 true,
	"unknown":               true,
	"placeholder":           true,
	"unspecified":           true,
	"not applicable":        true,
	"no side effects":       true,
	"no side effect":        true,
	"no known side effects": true,
	"no alternatives":       true,
	"no alternative":        true,
	"no assumptions":        true,
	"no assumption":         true,
	"same as above":         true,
	"ditto":                 true,
	"...":                   true,
	"-":                     true,
	"--":                    true,
}

func discIsExplicitFillerToken(s string) bool {
	trimmed := strings.TrimSpace(redactText(s))
	if trimmed == "" {
		return true
	}
	low := strings.ToLower(strings.TrimRight(trimmed, ".:;!?"))
	if low == "" || discFillerPhrases[low] {
		return true
	}
	for _, tok := range strings.Fields(low) {
		cleanTok := strings.Trim(tok, ".,:;!?()[]{}\"'`")
		if cleanTok == "-" || cleanTok == "--" || cleanTok == "..." {
			continue
		}
		if discFillerPhrases[cleanTok] && len(strings.Fields(low)) <= 4 {
			return true
		}
	}
	hasAlphaNum := false
	for _, r := range low {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			hasAlphaNum = true
			break
		}
	}
	return !hasAlphaNum
}

func discIsLowEffortProseFiller(s string) bool {
	trimmed := strings.TrimSpace(redactText(s))
	if trimmed == "" {
		return true
	}
	low := strings.ToLower(strings.TrimRight(trimmed, ".:;!?"))
	switch low {
	case "run tests", "test it", "check it", "fix it", "just fix it", "do it", "verify", "tests pass", "looks good", "no impact",
		"improve it", "handle it", "update it", "address it", "resolve it", "refactor it", "clean it up", "make it better":
		return true
	}
	return false
}

func discIsSubstantivePhase8Text(s string) bool {
	trimmed := strings.TrimSpace(redactText(s))
	if discIsExplicitFillerToken(trimmed) || discIsLowEffortProseFiller(trimmed) {
		return false
	}
	if len([]rune(trimmed)) < 8 {
		return false
	}
	return true
}

func validateOptionalPhase8NonFiller(opp types.DiscoveryOpportunity) error {
	for _, pair := range []struct {
		name string
		val  string
	}{
		{"what_is_missing", opp.WhatIsMissing},
		{"why_it_matters", opp.WhyItMatters},
		{"affected_workflow", opp.AffectedWorkflow},
		{"consequence_if_unresolved", opp.ConsequenceIfUnresolved},
		{"problem", opp.Problem},
		{"impact_scope", opp.ImpactScope},
		{"why_worth_handling", opp.WhyWorthHandling},
		{"expected_benefit", opp.ExpectedBenefit},
		{"recommended_solution", opp.RecommendedSolution},
		{"estimated_cost", opp.EstimatedCost},
		{"verification_method", opp.VerificationMethod},
		{"urgency_rationale", opp.UrgencyRationale},
		{"simpler_alternative", opp.SimplerAlternative},
		{"disposition_reason", opp.DispositionReason},
	} {
		if strings.TrimSpace(pair.val) != "" && (discIsExplicitFillerToken(pair.val) || discIsLowEffortProseFiller(pair.val)) {
			return fmt.Errorf("low-effort filler rejected for field %s: %q", pair.name, pair.val)
		}
	}
	for _, arrPair := range []struct {
		name string
		vals []string
	}{
		{"alternatives", opp.Alternatives},
		{"potential_side_effects", opp.PotentialSideEffects},
		{"assumptions", opp.Assumptions},
	} {
		for _, v := range arrPair.vals {
			if strings.TrimSpace(v) != "" && (discIsExplicitFillerToken(v) || discIsLowEffortProseFiller(v)) {
				return fmt.Errorf("low-effort filler rejected in %s: %q", arrPair.name, v)
			}
		}
	}
	return nil
}

func validateOpportunityPhase8Fields(opp *types.DiscoveryOpportunity, requireStrictSubstantive bool) error {
	if opp == nil {
		return errors.New("opportunity is nil")
	}
	if err := validateOptionalPhase8NonFiller(*opp); err != nil {
		return err
	}
	if requireStrictSubstantive && strings.EqualFold(strings.TrimSpace(opp.SourceKind), "model_inference") {
		if rs := discRedactTrim(opp.RecommendedSolution); rs != "" && !discIsSubstantivePhase8Text(rs) {
			return fmt.Errorf("low-effort filler rejected in recommended_solution: %q", rs)
		}
	}
	bucket := opp.Bucket
	if !bucket.IsValid() {
		bucket = RecommendationBucketForOpportunity(*opp)
	}
	requireNine := strings.EqualFold(strings.TrimSpace(opp.SourceKind), "model_inference") &&
		(bucket == types.BucketMandatoryCorrection ||
			bucket == types.BucketValuableImprovement ||
			bucket == types.BucketProductOpportunity)
	if !requireNine {
		return nil
	}

	cleanAlts := make([]string, 0, len(opp.Alternatives))
	for _, a := range opp.Alternatives {
		t := discRedactTrim(a)
		if t == "" {
			return errors.New("low-effort empty entry rejected in alternatives")
		}
		if requireStrictSubstantive && !discIsSubstantivePhase8Text(t) {
			return fmt.Errorf("low-effort filler rejected in alternatives: %q", t)
		}
		cleanAlts = append(cleanAlts, t)
	}
	if len(cleanAlts) == 0 {
		return errors.New("missing mandatory field for model proposal: alternatives")
	}
	opp.Alternatives = cleanAlts

	cleanSideEffects := make([]string, 0, len(opp.PotentialSideEffects))
	for _, s := range opp.PotentialSideEffects {
		t := discRedactTrim(s)
		if t == "" {
			return errors.New("low-effort empty entry rejected in potential_side_effects")
		}
		if requireStrictSubstantive && !discIsSubstantivePhase8Text(t) {
			return fmt.Errorf("low-effort filler rejected in potential_side_effects: %q", t)
		}
		cleanSideEffects = append(cleanSideEffects, t)
	}
	if len(cleanSideEffects) == 0 {
		return errors.New("missing mandatory field for model proposal: potential_side_effects")
	}
	opp.PotentialSideEffects = cleanSideEffects

	vm := discRedactTrim(opp.VerificationMethod)
	if vm == "" {
		return errors.New("missing mandatory field for model proposal: verification_method")
	}
	if requireStrictSubstantive && !discIsSubstantivePhase8Text(vm) {
		return fmt.Errorf("low-effort filler rejected in verification_method: %q", vm)
	}
	opp.VerificationMethod = vm
	return nil
}

type discParsedModelItem struct {
	opp             types.DiscoveryOpportunity
	hasPhase8Fields bool
	invalidBucket   bool
	rawBucket       string
}

var discPhase8JSONKeys = []string{
	"recommendation_bucket",
	"problem",
	"impact_scope",
	"why_worth_handling",
	"alternatives",
	"potential_side_effects",
	"verification_method",
	"functional_impact",
	"maintenance_cost",
	"existing_capability_overlap",
	"timing_urgency",
	"simpler_alternative",
	"disposition",
	"disposition_reason",
}

func discParseModelArrayItems(rawArr json.RawMessage) ([]discParsedModelItem, error) {
	if len(rawArr) == 0 || strings.TrimSpace(string(rawArr)) == "null" {
		return nil, nil
	}
	var rawObjs []json.RawMessage
	if err := json.Unmarshal(rawArr, &rawObjs); err != nil {
		return nil, err
	}
	items := make([]discParsedModelItem, 0, len(rawObjs))
	for _, objRaw := range rawObjs {
		var opp types.DiscoveryOpportunity
		if err := json.Unmarshal(objRaw, &opp); err != nil {
			return nil, err
		}
		var rawMap map[string]json.RawMessage
		_ = json.Unmarshal(objRaw, &rawMap)
		hasPhase8 := false
		for _, k := range discPhase8JSONKeys {
			if _, ok := rawMap[k]; ok {
				hasPhase8 = true
				break
			}
		}
		rawBucket := strings.TrimSpace(string(opp.Bucket))
		invalidBucket := false
		if rawBucket != "" {
			if norm := types.NormalizeRecommendationBucket(rawBucket); norm == "" {
				invalidBucket = true
			} else {
				opp.Bucket = norm
			}
		}
		items = append(items, discParsedModelItem{
			opp:             opp,
			hasPhase8Fields: hasPhase8,
			invalidBucket:   invalidBucket,
			rawBucket:       rawBucket,
		})
	}
	return items, nil
}

func discParseModelPayloadItems(raw string) ([]discParsedModelItem, []discParsedModelItem, error) {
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

	opps, err := discParseModelArrayItems(rawOpps)
	if err != nil {
		return nil, nil, fmt.Errorf("parse model opportunities: %w", err)
	}
	risks, err := discParseModelArrayItems(rawRisks)
	if err != nil {
		return nil, nil, fmt.Errorf("parse model evolution_risks: %w", err)
	}
	return opps, risks, nil
}

func discBridgePhase8ToLegacyFields(cp *types.DiscoveryOpportunity) {
	if cp == nil {
		return
	}
	if strings.TrimSpace(cp.WhatIsMissing) == "" && strings.TrimSpace(cp.Problem) != "" {
		cp.WhatIsMissing = cp.Problem
	}
	if strings.TrimSpace(cp.AffectedWorkflow) == "" && strings.TrimSpace(cp.ImpactScope) != "" {
		cp.AffectedWorkflow = cp.ImpactScope
	}
	if strings.TrimSpace(cp.WhyItMatters) == "" && strings.TrimSpace(cp.WhyWorthHandling) != "" {
		cp.WhyItMatters = cp.WhyWorthHandling
	}
}

// ParseDiscoveryModelResponse strictly parses a model discovery JSON payload, validates
// recommendation_bucket values and Phase 8 mandatory recommendation fields (requiring
// non-empty, non-filler alternatives, potential_side_effects, and verification_method on
// Mandatory/Valuable/Product proposals), clamps model epistemic tiers, and populates all
// 9 structured fields.
func ParseDiscoveryModelResponse(raw string) ([]types.DiscoveryOpportunity, []types.DiscoveryOpportunity, error) {
	oppItems, riskItems, err := discParseModelPayloadItems(raw)
	if err != nil {
		return nil, nil, err
	}

	opps := make([]types.DiscoveryOpportunity, 0, len(oppItems))
	for i, item := range oppItems {
		if item.invalidBucket {
			return nil, nil, fmt.Errorf("opportunities[%d]: invalid recommendation_bucket %q", i, item.rawBucket)
		}
		cp := types.CloneDiscoveryOpportunity(item.opp)
		cp.SourceKind = "model_inference"
		discBridgePhase8ToLegacyFields(&cp)
		if cp.EvolutionCategory != "" {
			cp.EpistemicTier = discClampModelRiskTier(cp.EpistemicTier)
			cp.Classification = types.DiscoverySpeculativeFutureIdea
			cp.Bucket = types.BucketSpeculativeIdea
			if err := validateOpportunityPhase8Fields(&cp, true); err != nil {
				return nil, nil, fmt.Errorf("opportunities[%d]: %w", i, err)
			}
			EnsureRecommendationNineFields(&cp)
			riskItems = append(riskItems, discParsedModelItem{opp: cp, hasPhase8Fields: true})
			continue
		}
		cp.EpistemicTier = discClampModelOpportunityTier(cp.EpistemicTier)
		cp.Classification = ClassifyDiscoveryOpportunity(cp)
		cp.Bucket = RecommendationBucketForOpportunity(cp)
		cp.ActionTier = ActionTierForRecommendationBucket(cp.Bucket)
		if err := validateOpportunityPhase8Fields(&cp, true); err != nil {
			return nil, nil, fmt.Errorf("opportunities[%d]: %w", i, err)
		}
		EnsureRecommendationNineFields(&cp)
		opps = append(opps, cp)
	}

	risks := make([]types.DiscoveryOpportunity, 0, len(riskItems))
	for i, item := range riskItems {
		if item.invalidBucket {
			return nil, nil, fmt.Errorf("evolution_risks[%d]: invalid recommendation_bucket %q", i, item.rawBucket)
		}
		cp := types.CloneDiscoveryOpportunity(item.opp)
		cp.SourceKind = "model_inference"
		discBridgePhase8ToLegacyFields(&cp)
		cp.EpistemicTier = discClampModelRiskTier(cp.EpistemicTier)
		cp.Classification = types.DiscoverySpeculativeFutureIdea
		cp.Bucket = types.BucketSpeculativeIdea
		cp.ActionTier = types.ActionTierSpeculativeIdea
		if err := validateOpportunityPhase8Fields(&cp, true); err != nil {
			return nil, nil, fmt.Errorf("evolution_risks[%d]: %w", i, err)
		}
		EnsureRecommendationNineFields(&cp)
		risks = append(risks, cp)
	}
	return opps, risks, nil
}

func discParseStrictModelJSON(raw string) ([]types.DiscoveryOpportunity, []types.DiscoveryOpportunity, error) {
	oppItems, riskItems, err := discParseModelPayloadItems(raw)
	if err != nil {
		return nil, nil, err
	}
	opps := make([]types.DiscoveryOpportunity, len(oppItems))
	for i := range oppItems {
		opps[i] = oppItems[i].opp
	}
	risks := make([]types.DiscoveryOpportunity, len(riskItems))
	for i := range riskItems {
		risks[i] = riskItems[i].opp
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
			// Credit cross-directory test files (e.g. Python tests/test_*.py importing pipeline/*,
			// or dedicated tests/integration/e2e directories) as covering the imported target module,
			// while NOT crediting a Go subpackage's own unit test (e.g. middleware/request_id_test.go)
			// as unit test coverage for an imported parent/sibling package.
			isDedicatedTestMod := func(mod string) bool {
				low := strings.ToLower(strings.Trim(mod, "/"))
				if low == "" || low == "." {
					return false
				}
				for _, seg := range strings.Split(low, "/") {
					switch seg {
					case "test", "tests", "__tests__", "spec", "specs", "integration", "e2e":
						return true
					}
				}
				return false
			}
			for _, sp := range e.SourcePaths {
				if isTestFocusPath(sp) {
					if strings.HasSuffix(strings.ToLower(sp), "_test.go") && !isDedicatedTestMod(fromMod) {
						continue
					}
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
