package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/intel"
	"crossverify/internal/pathutil"
	"crossverify/internal/sandbox"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

const (
	deepImproveMaxModelSuggestions = 12
	deepImproveMaxDisagreements    = 12
	deepImproveMaxAdjudications    = 24
	deepImproveMaxSuggestedTasks   = 8
)

var (
	deepCiteColonRangeRe = regexp.MustCompile(`:(\d+)(?:-(\d+))?(?::\d+)?$`)
	deepCiteHashRangeRe  = regexp.MustCompile(`#[lL](\d+)(?:-[lL]?(\d+))?$`)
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

	safeFocus := normalizeDeepFocusPaths(sb, opts.FocusPaths)
	filteredExtra := make([]types.ImprovementItem, 0, len(extra))
	var extraOppsForFeedback []types.DiscoveryOpportunity
	extraByOppID := make(map[string]types.ImprovementItem, len(extra))

	for _, it := range extra {
		if len(safeFocus) > 0 && !improvementItemMatchesFocus(it, safeFocus) {
			continue
		}
		opp := discoveryOppFromImprovementItem(it)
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
			ko, ok := keptMap[it.ID]
			if !ok {
				continue
			}
			it.ReconsiderationJustified = ko.ReconsiderationJustified
			it.ReconsiderationReason = ko.ReconsiderationReason
			filteredExtra = append(filteredExtra, it)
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
	prunedCount := 0
	if out.RankingSummary != nil {
		prunedCount = out.RankingSummary.PrunedLowValueCount
	}
	out.RankingSummary = buildDeepImprovementRankingSummary(dedup, prunedCount)

	var suggested []types.SuggestedImprovementTask
	for _, it := range dedup {
		if len(suggested) >= deepImproveMaxSuggestedTasks {
			break
		}
		bucket := effectiveImprovementBucket(it)
		if bucket == types.BucketSpeculativeIdea || it.ActionTier == types.ActionTierSpeculativeIdea {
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
	sum := &types.DiscoveryRankingSummary{
		PrunedLowValueCount: prunedLowValue,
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
		_, rel, _, err := pathutil.ResolveWorkspacePath(trimmed, sb.Root(), true)
		if err == nil {
			norm := strings.TrimPrefix(path.Clean(filepath.ToSlash(rel)), "./")
			if norm != "" && norm != "." && (sb == nil || !sb.IsSensitivePath(norm)) {
				out = append(out, norm)
				continue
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
		ID:                  it.ID,
		Title:               it.Title,
		Perspective:         types.PerspectiveReliability,
		ActionTier:          intel.ActionTierForRecommendationBucket(bucket),
		Bucket:              bucket,
		SourceKind:          it.SourceKind,
		EpistemicTier:       tier,
		WhatIsMissing:       whatMissing,
		WhyItMatters:        whyMatters,
		Problem:             it.Problem,
		ImpactScope:         it.ImpactScope,
		WhyWorthHandling:    it.WhyWorthHandling,
		EvidenceRefs:        types.CloneStringSlice(it.EvidenceRefs),
		RecommendedSolution: sol,
		Alternatives:        types.CloneStringSlice(it.Alternatives),
		EstimatedCost:       it.EstimatedCost,
		PotentialSideEffects: types.CloneStringSlice(it.PotentialSideEffects),
		VerificationMethod:  it.VerificationMethod,
		ImplementationCost:  it.ImplementationCost,
		PriorityScore:       it.PriorityScore,
	}
}

// -----------------------------------------------------------------------------
// Opt-In Deep Improvement Mode Orchestration (F-011, F-015)
// -----------------------------------------------------------------------------

type deepModelProposalPayload struct {
	Proposals     []json.RawMessage `json:"proposals"`
	Opportunities []json.RawMessage `json:"opportunities"`
	Risks         []json.RawMessage `json:"evolution_risks"`
}

type rawDeepProposalItem struct {
	ID                         string   `json:"id"`
	Title                      string   `json:"title"`
	Perspective                string   `json:"perspective"`
	Classification             string   `json:"classification"`
	ActionTier                 string   `json:"action_tier"`
	Bucket                     string   `json:"recommendation_bucket"`
	EvolutionCategory          string   `json:"evolution_category"`
	EpistemicTier              string   `json:"epistemic_tier"`
	WhatIsMissing              string   `json:"what_is_missing"`
	WhyItMatters               string   `json:"why_it_matters"`
	Problem                    string   `json:"problem"`
	ImpactScope                string   `json:"impact_scope"`
	WhyWorthHandling           string   `json:"why_worth_handling"`
	AffectedWorkflow           string   `json:"affected_workflow"`
	EvidenceRefs               []string `json:"evidence_refs"`
	ConsequenceIfUnresolved    string   `json:"consequence_if_unresolved"`
	RecommendedSolution        string   `json:"recommended_solution"`
	RecommendedAction          string   `json:"recommended_action"`
	Alternatives               []string `json:"alternatives"`
	EstimatedCost              string   `json:"estimated_cost"`
	ExpectedBenefit            string   `json:"expected_benefit"`
	PotentialSideEffects       []string `json:"potential_side_effects"`
	VerificationMethod         string   `json:"verification_method"`
	Assumptions                []string `json:"assumptions"`
	UserValue                  int      `json:"user_value"`
	EngineeringImpact          int      `json:"engineering_impact"`
	ImplementationCost         int      `json:"implementation_cost"`
	TechnicalRisk              int      `json:"technical_risk"`
	DependencyImpact           int      `json:"dependency_impact"`
	LongTermMaintenanceBenefit int      `json:"long_term_maintenance_benefit"`
	Confidence                 float64  `json:"confidence"`
}

type rawDeepDiscussionResponse struct {
	Disagreements    []rawDeepDisagreement `json:"disagreements"`
	RefinedProposals []json.RawMessage     `json:"refined_proposals"`
	NoNovelty        bool                  `json:"no_novelty"`
}

type rawDeepDisagreement struct {
	ID              string   `json:"id"`
	Topic           string   `json:"topic"`
	TargetID        string   `json:"target_id"`
	Stance          string   `json:"stance"`
	PrimaryPosition string   `json:"primary_position"`
	PeerPosition    string   `json:"peer_position"`
	EvidenceRefs    []string `json:"evidence_refs"`
	Resolution      string   `json:"resolution"`
}

type rawDeepAdjudicationResponse struct {
	Adjudications []rawDeepAdjudication `json:"adjudications"`
}

type rawDeepAdjudication struct {
	ProposalID             string   `json:"proposal_id"`
	Title                  string   `json:"title"`
	ProposedBy             string   `json:"proposed_by"`
	Disposition            string   `json:"disposition"`
	Rationale              string   `json:"rationale"`
	EvidenceRefs           []string `json:"evidence_refs"`
	ResolvedDisagreementID string   `json:"resolved_disagreement_id"`
	Bucket                 string   `json:"recommendation_bucket"`
	ActionTier             string   `json:"action_tier"`
}

func (ic *intelCoordinator) runDeepImprovementMode(
	ctx context.Context,
	pol *config.ResolvedWorkspacePolicy,
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	csi crossSessionIntelligence,
	staticRep types.ImprovementReport,
	req transport.ProjectRequest,
	hostClientName string,
	staticDurMs int64,
	baseWarnings []string,
	onProgress engine.ProgressCallback,
) (*transport.ProjectResponse, error) {
	warnings := appendUniqueWarnings([]string(nil), baseWarnings...)

	// Re-verify live policy before outbound model calls.
	livePol, liveSB, liveDigest, err := ic.verifyPolicyFreshBeforeReasoning(pol, sb, graph)
	if err != nil {
		return nil, err
	}

	effDepth := req.ReasoningDepth
	if effDepth == "" {
		if req.DeepMode {
			effDepth = types.WorkflowDepthDeep
		} else {
			effDepth = types.WorkflowDepthStandard
		}
	}
	triggerMode := "explicit_model"
	if !req.DeepMode && !req.UseModel && req.AdaptiveReasoning != nil && *req.AdaptiveReasoning {
		triggerMode = "adaptive"
	}
	policy := intel.ProjectReasoningPolicy{
		ShouldUseModel:  true,
		TriggerMode:     triggerMode,
		EffectiveDepth:  effDepth,
		TargetCount:     2,
		AllowRebuttal:   true,
		MaxModelCalls:   req.MaxModelCalls,
		MaxTurnsPerCall: 2,
		AllowDegrade:    req.DeepMode || triggerMode == "adaptive",
	}

	resolvePolicy := policy
	resolvePolicy.MaxModelCalls = 0
	targets, fallbacks, hostFamily, rerr := ic.resolveReasoningModelsWithPolicy(req, hostClientName, resolvePolicy)
	if rerr != nil {
		if !policy.AllowDegrade {
			return nil, rerr
		}
		rep := staticRep
		rep.DeepModeExecuted = false
		rep.DeepModeStages = buildSkippedDeepStages("failed", rerr.Error(), "", "", false)
		return ic.finalizeDeepDegradedResponse(pol, req, rep, policy, staticDurMs, 0, types.CostLedgerSnapshot{}, warnings, rerr), nil
	}
	if len(targets) == 0 {
		noModelErr := errors.New("no eligible models configured for deep improvement mode")
		if !policy.AllowDegrade {
			return nil, noModelErr
		}
		rep := staticRep
		rep.DeepModeExecuted = false
		rep.DeepModeStages = buildSkippedDeepStages("failed", noModelErr.Error(), "", "", false)
		return ic.finalizeDeepDegradedResponse(pol, req, rep, policy, staticDurMs, 0, types.CostLedgerSnapshot{}, warnings, noModelErr), nil
	}

	ledgers := ic.newRequestCostLedgers(ctx, livePol, req)
	preSnap, _, perr := ic.verifyReasoningPreflight(ctx, livePol, ledgers, req, targets, fallbacks)
	if perr != nil {
		if errors.Is(perr, engine.ErrEgressPolicyDenied) && (req.DeepMode || req.UseModel) {
			return nil, perr
		}
		if errors.Is(perr, engine.ErrCostBudgetExceeded) || errors.Is(perr, engine.ErrProviderBillingBoundViolated) {
			rep := staticRep
			rep.DeepModeExecuted = false
			hasPeer := len(targets) >= 2 && distinctReasoningFamilies(targets[0], targets[1])
			peerAlias := ""
			peerFam := ""
			if hasPeer {
				peerAlias = targets[1].Alias
				peerFam = normalizeReasoningFamily(targets[1].Family)
			}
			rep.DeepModeStages = []types.DeepImproveStageStatus{
				{Stage: "primary_analysis", Status: "skipped_budget", ModelAlias: targets[0].Alias, ModelFamily: normalizeReasoningFamily(targets[0].Family), Reason: formatDeepBudgetReason(perr)},
				{Stage: "peer_analysis", Status: condPeerSkip(hasPeer, "skipped_budget"), ModelAlias: peerAlias, ModelFamily: peerFam, Reason: formatDeepBudgetReason(perr)},
				{Stage: "cross_model_discussion", Status: condPeerSkip(hasPeer, "skipped_budget"), Reason: formatDeepBudgetReason(perr)},
				{Stage: "primary_adjudication", Status: "skipped_budget", ModelAlias: targets[0].Alias, ModelFamily: normalizeReasoningFamily(targets[0].Family), Reason: formatDeepBudgetReason(perr)},
			}
			return ic.finalizeDeepDegradedResponse(pol, req, rep, policy, staticDurMs, 0, preSnap, warnings, perr), nil
		}
		if !policy.AllowDegrade || ctx.Err() != nil {
			return nil, perr
		}
		rep := staticRep
		rep.DeepModeExecuted = false
		rep.DeepModeStages = buildSkippedDeepStages("failed", perr.Error(), targets[0].Alias, normalizeReasoningFamily(targets[0].Family), false)
		return ic.finalizeDeepDegradedResponse(pol, req, rep, policy, staticDurMs, 0, preSnap, warnings, perr), nil
	}

	primaryTarget := targets[0]
	var peerTarget *types.ModelConfig
	hasScheduledDistinctPeer := false
	if len(targets) >= 2 && distinctReasoningFamilies(primaryTarget, targets[1]) {
		pt := targets[1]
		peerTarget = &pt
		hasScheduledDistinctPeer = true
	}

	limiter := newDeepImproveCallLimiter(req.MaxModelCalls, hasScheduledDistinctPeer)
	maxTurnsPerStage := 2
	if req.MaxModelCalls == 1 || (limiter.slotBounded && limiter.retryRem == 0) {
		// Allow Validator to inspect/request Turn 2 when retryRem>0, and still let BeforeSend fail closed on retryRem==0.
		maxTurnsPerStage = 2
	}

	lineCache := map[string]int{}
	importAdj := buildImportModuleAdjacency(graph)
	contextText := buildDeepImproveContext(liveSB, graph, staticRep, csi, req)

	var (
		stages            []types.DeepImproveStageStatus
		analyses          []types.ModelIndependentAnalysis
		primaryProposals  []types.DiscoveryOpportunity
		peerProposals     []types.DiscoveryOpportunity
		allModelProposals []types.DiscoveryOpportunity
		disagreements     []types.ModelDisagreement
		adjudications     []types.ProposalAdjudication
		executedStages    int
		modelLayers       []types.ReasoningLayerRecord
	)

	// Keep track of all valid known proposal/item IDs and metadata for strict F-015 claim-locality & ID validation.
	knownProposals := map[string]types.DiscoveryOpportunity{}
	for _, it := range staticRep.Items {
		opp := discoveryOppFromImprovementItem(it)
		knownProposals[it.ID] = opp
	}
	proposalAuthorByID := map[string]string{}

	// -------------------------------------------------------------------------
	// Stage 1: Primary Analysis (1 slot)
	// -------------------------------------------------------------------------
	pSys, pUsr := buildDeepImproveAnalysisPrompt("primary", primaryTarget.Alias, contextText, req)
	var pFallbacks []types.ModelConfig
	if len(targets) == 1 {
		pFallbacks = fallbacks
	}
	primaryStart := time.Now()
	var (
		pParsedOpps []types.DiscoveryOpportunity
		pRejected   int
		pParseMu    sync.Mutex
		pAccepted   = map[modelTurnKey][]types.DiscoveryOpportunity{}
	)
	pOut, pErr := ic.runSingleToolFreeTarget(
		ctx, livePol, liveSB, liveDigest, primaryTarget, pFallbacks,
		"improve-primary-"+primaryTarget.Alias, pSys, pUsr,
		ledgers, limiter, callKindPrimary, maxTurnsPerStage, onProgress,
		func(in engine.TurnValidationInput, sendSB *sandbox.Sandbox) engine.TurnValidationResult {
			opps, rej, parseErr := parseAndValidateDeepProposals(in.RawAssistantText, sendSB, graph, lineCache, importAdj, "model_inference", primaryTarget.Alias)
			if parseErr != nil {
				if in.Turn < in.MaxTurns {
					return engine.TurnValidationResult{
						Accepted:    false,
						RetryPrompt: fmt.Sprintf("Emit ONLY valid JSON matching {\"proposals\":[...]} (%v).", parseErr),
					}
				}
				return engine.TurnValidationResult{FatalErr: fmt.Errorf("parse primary deep improve output: %w", parseErr)}
			}
			pParseMu.Lock()
			pAccepted[modelTurnKey{candidate: in.CandidateIndex, turn: in.Turn}] = opps
			pRejected = rej
			pParseMu.Unlock()
			return engine.TurnValidationResult{Accepted: true}
		},
	)
	primaryDurMs := time.Since(primaryStart).Milliseconds()
	usedPrimary := primaryTarget
	if pErr == nil {
		usedPrimary = resolveContributorModel(primaryTarget, effectiveOutcomeModel(primaryTarget, pOut))
		pParseMu.Lock()
		if cached, ok := pAccepted[modelTurnKey{candidate: pOut.WinningCandidateIndex, turn: pOut.FinalTurn}]; ok {
			pParsedOpps = cached
		} else {
			pParsedOpps, pRejected, _ = parseAndValidateDeepProposals(pOut.RawAssistantText, liveSB, graph, lineCache, importAdj, "model_inference", usedPrimary.Alias)
		}
		pParseMu.Unlock()
		warnings = appendUniqueWarnings(warnings, pOut.Warnings...)
		if pRejected > 0 {
			warnings = appendUniqueWarnings(warnings, fmt.Sprintf("deep improve primary dropped %d ungrounded/invalid proposal(s) in pre-merge validation", pRejected))
		}
		for _, opp := range pParsedOpps {
			knownProposals[opp.ID] = opp
			proposalAuthorByID[opp.ID] = usedPrimary.Alias
		}
		primaryProposals = pParsedOpps
		allModelProposals = append(allModelProposals, pParsedOpps...)
		executedStages++
		stages = append(stages, types.DeepImproveStageStatus{
			Stage:         "primary_analysis",
			Status:        "executed",
			ModelAlias:    usedPrimary.Alias,
			ModelFamily:   normalizeReasoningFamily(usedPrimary.Family),
			ItemsProduced: len(pParsedOpps),
		})
		analyses = append(analyses, buildIndependentAnalysisRecord(usedPrimary, pParsedOpps, pRejected))
		modelLayers = append(modelLayers, types.ReasoningLayerRecord{
			Layer:      "primary_analysis",
			Status:     "executed",
			ModelsUsed: []string{usedPrimary.Alias},
			DurationMs: primaryDurMs,
		})
	} else {
		stStatus, stReason := classifyDeepStageError(pErr)
		stages = append(stages, types.DeepImproveStageStatus{
			Stage:       "primary_analysis",
			Status:      stStatus,
			ModelAlias:  primaryTarget.Alias,
			ModelFamily: normalizeReasoningFamily(primaryTarget.Family),
			Reason:      stReason,
		})
		warnings = appendUniqueWarnings(warnings, fmt.Sprintf("deep improve primary_analysis %s: %v", stStatus, pErr))
		modelLayers = append(modelLayers, types.ReasoningLayerRecord{
			Layer:      "primary_analysis",
			Status:     "degraded",
			Reason:     stReason,
			DurationMs: primaryDurMs,
		})
	}

	// -------------------------------------------------------------------------
	// Stage 2: Peer Analysis (1 slot, ONLY when distinct effective normalized model family)
	// -------------------------------------------------------------------------
	var (
		usedPeer          types.ModelConfig
		peerExecuted      bool
		peerDistinctValid bool
		peerStageStatus   string
		peerDurMs         int64
	)
	if !hasScheduledDistinctPeer || peerTarget == nil {
		peerStageStatus = "skipped_no_peer"
		stages = append(stages, types.DeepImproveStageStatus{
			Stage:  "peer_analysis",
			Status: "skipped_no_peer",
			Reason: "no distinct effective normalized model family configured for peer_analysis",
		})
	} else if !limiter.CanAcquirePeer() {
		peerStageStatus = "skipped_cap"
		stages = append(stages, types.DeepImproveStageStatus{
			Stage:       "peer_analysis",
			Status:      "skipped_cap",
			ModelAlias:  peerTarget.Alias,
			ModelFamily: normalizeReasoningFamily(peerTarget.Family),
			Reason:      "max_model_calls_cap",
		})
	} else if bErr := checkDeepStageBudget(ctx, livePol, ledgers, req, []types.ModelConfig{*peerTarget}); bErr != nil {
		peerStageStatus = "skipped_budget"
		stages = append(stages, types.DeepImproveStageStatus{
			Stage:       "peer_analysis",
			Status:      "skipped_budget",
			ModelAlias:  peerTarget.Alias,
			ModelFamily: normalizeReasoningFamily(peerTarget.Family),
			Reason:      formatDeepBudgetReason(bErr),
		})
		warnings = appendUniqueWarnings(warnings, fmt.Sprintf("deep improve peer_analysis skipped_budget: %v", bErr))
	} else {
		peerStart := time.Now()
		peerSys, peerUsr := buildDeepImproveAnalysisPrompt("peer", peerTarget.Alias, contextText, req)
		var (
			peerParsedOpps []types.DiscoveryOpportunity
			peerRejected   int
			peerMu         sync.Mutex
			peerAccepted   = map[modelTurnKey][]types.DiscoveryOpportunity{}
		)
		peerOut, peerErr := ic.runSingleToolFreeTarget(
			ctx, livePol, liveSB, liveDigest, *peerTarget, nil,
			"improve-peer-"+peerTarget.Alias, peerSys, peerUsr,
			ledgers, limiter, callKindPeer, maxTurnsPerStage, onProgress,
			func(in engine.TurnValidationInput, sendSB *sandbox.Sandbox) engine.TurnValidationResult {
				opps, rej, parseErr := parseAndValidateDeepProposals(in.RawAssistantText, sendSB, graph, lineCache, importAdj, "model_inference", peerTarget.Alias)
				if parseErr != nil {
					if in.Turn < in.MaxTurns {
						return engine.TurnValidationResult{
							Accepted:    false,
							RetryPrompt: fmt.Sprintf("Emit ONLY valid JSON matching {\"proposals\":[...]} (%v).", parseErr),
						}
					}
					return engine.TurnValidationResult{FatalErr: fmt.Errorf("parse peer deep improve output: %w", parseErr)}
				}
				peerMu.Lock()
				peerAccepted[modelTurnKey{candidate: in.CandidateIndex, turn: in.Turn}] = opps
				peerRejected = rej
				peerMu.Unlock()
				return engine.TurnValidationResult{Accepted: true}
			},
		)
		peerDurMs = time.Since(peerStart).Milliseconds()
		if peerErr == nil {
			usedPeer = resolveContributorModel(*peerTarget, effectiveOutcomeModel(*peerTarget, peerOut))
			peerMu.Lock()
			if cached, ok := peerAccepted[modelTurnKey{candidate: peerOut.WinningCandidateIndex, turn: peerOut.FinalTurn}]; ok {
				peerParsedOpps = cached
			} else {
				peerParsedOpps, peerRejected, _ = parseAndValidateDeepProposals(peerOut.RawAssistantText, liveSB, graph, lineCache, importAdj, "model_inference", usedPeer.Alias)
			}
			peerMu.Unlock()
			warnings = appendUniqueWarnings(warnings, peerOut.Warnings...)
			if peerRejected > 0 {
				warnings = appendUniqueWarnings(warnings, fmt.Sprintf("deep improve peer dropped %d ungrounded/invalid proposal(s) in pre-merge validation", peerRejected))
			}
			for _, opp := range peerParsedOpps {
				if _, exists := knownProposals[opp.ID]; !exists {
					knownProposals[opp.ID] = opp
					proposalAuthorByID[opp.ID] = usedPeer.Alias
				}
			}
			peerProposals = peerParsedOpps
			allModelProposals = append(allModelProposals, peerParsedOpps...)
			executedStages++
			peerExecuted = true
			peerDistinctValid = distinctReasoningFamilies(usedPrimary, usedPeer)
			peerStageStatus = "executed"
			stages = append(stages, types.DeepImproveStageStatus{
				Stage:         "peer_analysis",
				Status:        "executed",
				ModelAlias:    usedPeer.Alias,
				ModelFamily:   normalizeReasoningFamily(usedPeer.Family),
				ItemsProduced: len(peerParsedOpps),
			})
			analyses = append(analyses, buildIndependentAnalysisRecord(usedPeer, peerParsedOpps, peerRejected))
			modelLayers = append(modelLayers, types.ReasoningLayerRecord{
				Layer:      "peer_analysis",
				Status:     "executed",
				ModelsUsed: []string{usedPeer.Alias},
				DurationMs: peerDurMs,
			})
		} else {
			stStatus, stReason := classifyDeepStageError(peerErr)
			peerStageStatus = stStatus
			stages = append(stages, types.DeepImproveStageStatus{
				Stage:       "peer_analysis",
				Status:      stStatus,
				ModelAlias:  peerTarget.Alias,
				ModelFamily: normalizeReasoningFamily(peerTarget.Family),
				Reason:      stReason,
			})
			warnings = appendUniqueWarnings(warnings, fmt.Sprintf("deep improve peer_analysis %s: %v", stStatus, peerErr))
		}
	}

	// -------------------------------------------------------------------------
	// Stage 3: Cross-Model Discussion (1-2 slots, bounded bidirectional with novelty stopping)
	// -------------------------------------------------------------------------
	if !peerExecuted || !peerDistinctValid || pErr != nil {
		skipStatus := "skipped_no_peer"
		skipReason := "requires executed distinct normalized primary and peer models"
		if peerStageStatus == "skipped_cap" {
			skipStatus = "skipped_cap"
			skipReason = "max_model_calls_cap"
		} else if peerStageStatus == "skipped_budget" {
			skipStatus = "skipped_budget"
			skipReason = "cost_budget_exceeded"
		}
		stages = append(stages, types.DeepImproveStageStatus{
			Stage:  "cross_model_discussion",
			Status: skipStatus,
			Reason: skipReason,
		})
	} else if !limiter.CanAcquireDiscussion() {
		stages = append(stages, types.DeepImproveStageStatus{
			Stage:  "cross_model_discussion",
			Status: "skipped_cap",
			Reason: "max_model_calls_cap",
		})
	} else if len(primaryProposals) == 0 && len(peerProposals) == 0 {
		stages = append(stages, types.DeepImproveStageStatus{
			Stage:  "cross_model_discussion",
			Status: "skipped_no_novelty",
			Reason: "neither primary nor peer produced grounded proposals to debate",
		})
	} else if bErr := checkDeepStageBudget(ctx, livePol, ledgers, req, []types.ModelConfig{usedPeer, usedPrimary}); bErr != nil {
		stages = append(stages, types.DeepImproveStageStatus{
			Stage:  "cross_model_discussion",
			Status: "skipped_budget",
			Reason: formatDeepBudgetReason(bErr),
		})
		warnings = appendUniqueWarnings(warnings, fmt.Sprintf("deep improve cross_model_discussion skipped_budget: %v", bErr))
	} else {
		discResult := ic.runDeepCrossModelDiscussion(
			ctx, livePol, liveSB, liveDigest, graph, lineCache, importAdj,
			req, ledgers, limiter, onProgress,
			usedPrimary, usedPeer, primaryProposals, peerProposals, knownProposals, proposalAuthorByID,
		)
		warnings = appendUniqueWarnings(warnings, discResult.warnings...)
		for _, refOpp := range discResult.refined {
			knownProposals[refOpp.ID] = refOpp
			proposalAuthorByID[refOpp.ID] = usedPrimary.Alias
			allModelProposals = append(allModelProposals, refOpp)
		}
		disagreements = append(disagreements, discResult.disagreements...)
		stages = append(stages, discResult.stage)
		if discResult.stage.Status == "executed" {
			executedStages++
			modelLayers = append(modelLayers, types.ReasoningLayerRecord{
				Layer:      "cross_model_discussion",
				Status:     "executed",
				ModelsUsed: []string{usedPeer.Alias, usedPrimary.Alias},
				DurationMs: discResult.durMs,
			})
		}
	}

	// -------------------------------------------------------------------------
	// Stage 4: Primary Adjudication (1 slot, strictly F-015 evidence-bound & ProposalID-bound)
	// -------------------------------------------------------------------------
	if !limiter.CanAcquireAdjudication() {
		stages = append(stages, types.DeepImproveStageStatus{
			Stage:       "primary_adjudication",
			Status:      "skipped_cap",
			ModelAlias:  usedPrimary.Alias,
			ModelFamily: normalizeReasoningFamily(usedPrimary.Family),
			Reason:      "max_model_calls_cap",
		})
	} else if len(knownProposals) == 0 {
		stages = append(stages, types.DeepImproveStageStatus{
			Stage:       "primary_adjudication",
			Status:      "skipped_no_novelty",
			ModelAlias:  usedPrimary.Alias,
			ModelFamily: normalizeReasoningFamily(usedPrimary.Family),
			Reason:      "no candidate proposals available for adjudication",
		})
	} else if bErr := checkDeepStageBudget(ctx, livePol, ledgers, req, []types.ModelConfig{usedPrimary}); bErr != nil {
		stages = append(stages, types.DeepImproveStageStatus{
			Stage:       "primary_adjudication",
			Status:      "skipped_budget",
			ModelAlias:  usedPrimary.Alias,
			ModelFamily: normalizeReasoningFamily(usedPrimary.Family),
			Reason:      formatDeepBudgetReason(bErr),
		})
		warnings = appendUniqueWarnings(warnings, fmt.Sprintf("deep improve primary_adjudication skipped_budget: %v", bErr))
	} else {
		adjStart := time.Now()
		adjSys, adjUsr := buildDeepImproveAdjudicationPrompt(liveSB, graph, usedPrimary.Alias, knownProposals, disagreements)
		var (
			parsedAdj []types.ProposalAdjudication
			adjDrop   int
			adjMu     sync.Mutex
			adjMap    = map[modelTurnKey][]types.ProposalAdjudication{}
		)
		adjOut, adjErr := ic.runSingleToolFreeTarget(
			ctx, livePol, liveSB, liveDigest, usedPrimary, nil,
			"improve-adjudicate-"+usedPrimary.Alias, adjSys, adjUsr,
			ledgers, limiter, callKindAdjudication, maxTurnsPerStage, onProgress,
			func(in engine.TurnValidationInput, sendSB *sandbox.Sandbox) engine.TurnValidationResult {
				adjs, dropped, perr := parseAndValidateAdjudications(in.RawAssistantText, sendSB, graph, lineCache, importAdj, knownProposals, proposalAuthorByID, disagreements)
				if perr != nil {
					if in.Turn < in.MaxTurns {
						return engine.TurnValidationResult{
							Accepted:    false,
							RetryPrompt: fmt.Sprintf("Emit ONLY valid JSON matching {\"adjudications\":[...]} (%v).", perr),
						}
					}
					return engine.TurnValidationResult{FatalErr: fmt.Errorf("parse primary_adjudication output: %w", perr)}
				}
				adjMu.Lock()
				adjMap[modelTurnKey{candidate: in.CandidateIndex, turn: in.Turn}] = adjs
				adjDrop = dropped
				adjMu.Unlock()
				return engine.TurnValidationResult{Accepted: true}
			},
		)
		adjDurMs := time.Since(adjStart).Milliseconds()
		if adjErr == nil {
			usedAdjModel := resolveContributorModel(usedPrimary, effectiveOutcomeModel(usedPrimary, adjOut))
			adjMu.Lock()
			if cached, ok := adjMap[modelTurnKey{candidate: adjOut.WinningCandidateIndex, turn: adjOut.FinalTurn}]; ok {
				parsedAdj = cached
			} else {
				parsedAdj, adjDrop, _ = parseAndValidateAdjudications(adjOut.RawAssistantText, liveSB, graph, lineCache, importAdj, knownProposals, proposalAuthorByID, disagreements)
			}
			adjMu.Unlock()
			warnings = appendUniqueWarnings(warnings, adjOut.Warnings...)
			if adjDrop > 0 {
				warnings = appendUniqueWarnings(warnings, fmt.Sprintf("deep improve primary_adjudication rejected %d ungrounded/invalid adjudication(s) in pre-merge validation", adjDrop))
			}
			adjudications = parsedAdj
			executedStages++
			stages = append(stages, types.DeepImproveStageStatus{
				Stage:         "primary_adjudication",
				Status:        "executed",
				ModelAlias:    usedAdjModel.Alias,
				ModelFamily:   normalizeReasoningFamily(usedAdjModel.Family),
				ItemsProduced: len(adjudications),
			})
			modelLayers = append(modelLayers, types.ReasoningLayerRecord{
				Layer:      "primary_adjudication",
				Status:     "executed",
				ModelsUsed: []string{usedAdjModel.Alias},
				DurationMs: adjDurMs,
			})
		} else {
			stStatus, stReason := classifyDeepStageError(adjErr)
			stages = append(stages, types.DeepImproveStageStatus{
				Stage:       "primary_adjudication",
				Status:      stStatus,
				ModelAlias:  usedPrimary.Alias,
				ModelFamily: normalizeReasoningFamily(usedPrimary.Family),
				Reason:      stReason,
			})
			warnings = appendUniqueWarnings(warnings, fmt.Sprintf("deep improve primary_adjudication %s: %v", stStatus, adjErr))
		}
	}

	// -------------------------------------------------------------------------
	// Merge Validated Model Proposals + Disagreements + Adjudications into ImprovementReport
	// -------------------------------------------------------------------------
	rejectedModelProposalIDs := make(map[string]bool)
	adjudicationBucketOverride := make(map[string]types.RecommendationBucket)
	for _, adj := range adjudications {
		switch adj.Disposition {
		case "rejected":
			rejectedModelProposalIDs[adj.ProposalID] = true
		case "accepted", "refined":
			if normB := types.NormalizeRecommendationBucket(string(adj.Bucket)); normB != "" {
				adjudicationBucketOverride[adj.ProposalID] = normB
			}
		}
	}

	modelItems := make([]types.ImprovementItem, 0, len(allModelProposals))
	seenModelID := make(map[string]bool, len(allModelProposals))
	for _, opp := range allModelProposals {
		if rejectedModelProposalIDs[opp.ID] || seenModelID[opp.ID] {
			continue
		}
		seenModelID[opp.ID] = true
		if b, ok := adjudicationBucketOverride[opp.ID]; ok {
			opp.Bucket = b
			opp.ActionTier = intel.ActionTierForRecommendationBucket(b)
		}
		modelItems = append(modelItems, improvementItemFromDeepModelOpp(opp))
	}

	finalRep := mergeAndFinalizeImprovementItems(liveSB, staticRep, modelItems, intel.ImproveOptions{
		FocusPaths:          req.FocusPaths,
		MaxItems:            req.MaxOpportunities,
		MaxFiles:            req.MaxFiles,
		CrossSessionRefs:    csi.refs,
		RejectionMemory:     csi.rejectionMemory,
		AcceptedMemory:      csi.acceptedMemory,
		HistoricalTradeoffs: csi.historicalTradeoffs,
	})
	finalRep.DeepModeExecuted = executedStages >= 1
	finalRep.DeepModeStages = stages
	finalRep.ModelDisagreements = disagreements
	finalRep.PrimaryAdjudications = adjudications
	finalRep.Warnings = appendUniqueWarnings(finalRep.Warnings, warnings...)

	snap := preSnap
	if ledgers.workspace != nil {
		snap = ledgers.workspace.Snapshot()
	} else if ic != nil && ic.knowledge != nil {
		if ks, kerr := ic.knowledge.BudgetSnapshot(livePol.WorkspaceHash); kerr == nil {
			snap = ks
		}
	}
	if !finalRep.DeepModeExecuted {
		return ic.finalizeDeepDegradedResponse(pol, req, finalRep, policy, staticDurMs, limiter.Used(), snap, warnings, errors.New("all deep improvement stages failed or skipped")), nil
	}

	staticConfCount, staticFactCount, staticInfCount, modelInfCount := countImproveSummaryTiers(finalRep.Items)
	summary := intel.SummarizeGraph(graph)
	kq := finalRep.KnowledgeQuality
	mode := reasoningModeForAnalyses(analyses)
	allLayers := prependStaticReasoningLayer(staticDurMs, modelLayers)

	mr := &types.ModelReasoningSummary{
		Mode:                  mode,
		TriggerMode:           policy.TriggerMode,
		TaskType:              req.TaskType,
		HostFamily:            hostFamily,
		ReasoningDepth:        string(policy.EffectiveDepth),
		CallsUsed:             limiter.Used(),
		MaxModelCalls:         req.MaxModelCalls,
		StaticConfirmedCount:  staticConfCount,
		StaticFactCount:       staticFactCount,
		StaticInferredCount:   staticInfCount,
		ModelInferredCount:    modelInfCount,
		IndependentAnalyses:   analyses,
		Disagreements:         disagreements,
		Adjudications:         adjudications,
		ExecutedLayers:        types.CloneReasoningLayerRecords(allLayers),
		SynthesisGuidance: fmt.Sprintf(
			"Combined %d deterministic static fact(s) and %d static inferred signal(s) with %d F-015 evidence-grounded model proposal(s), %d disagreement(s), and %d verified adjudication(s).",
			staticFactCount, staticInfCount, modelInfCount, len(disagreements), len(adjudications),
		),
	}

	resp := &transport.ProjectResponse{
		Action:                    req.Action,
		WorkspaceHash:             pol.WorkspaceHash,
		GraphSummary:              &summary,
		Improvement:               &finalRep,
		KnowledgeQuality:          &kq,
		SuppressedRecommendations: finalRep.SuppressedRecommendations,
		ModelReasoning:            mr,
		ReasoningTrace:            types.CloneReasoningLayerRecords(allLayers),
		Warnings:                  warnings,
		NextAction:                "Review F-015 evidence-verified improvement items, cross-model disagreements, and adjudications; record decisions via verify_decide(action='record') or create scoped tasks via verify_tasks(action='create')",
	}
	attachKnowledgeCostLedger(resp, snap)
	return resp, nil
}

type deepDiscussionResult struct {
	disagreements []types.ModelDisagreement
	refined       []types.DiscoveryOpportunity
	stage         types.DeepImproveStageStatus
	warnings      []string
	durMs         int64
}

func (ic *intelCoordinator) runDeepCrossModelDiscussion(
	ctx context.Context,
	livePol *config.ResolvedWorkspacePolicy,
	liveSB *sandbox.Sandbox,
	liveDigest string,
	graph *types.ProjectKnowledgeGraph,
	lineCache map[string]int,
	importAdj map[string]map[string]bool,
	req transport.ProjectRequest,
	ledgers requestCostLedgers,
	limiter *requestCallLimiter,
	onProgress engine.ProgressCallback,
	primaryModel types.ModelConfig,
	peerModel types.ModelConfig,
	primaryProps []types.DiscoveryOpportunity,
	peerProps []types.DiscoveryOpportunity,
	knownProposals map[string]types.DiscoveryOpportunity,
	proposalAuthorByID map[string]string,
) deepDiscussionResult {
	start := time.Now()
	var out deepDiscussionResult
	slotsAvail := limiter.DiscussionSlotsRemaining()
	if slotsAvail <= 0 {
		out.stage = types.DeepImproveStageStatus{Stage: "cross_model_discussion", Status: "skipped_cap", Reason: "max_model_calls_cap"}
		return out
	}
	if slotsAvail > 2 {
		slotsAvail = 2
	}

	// Turn 1: Peer reviews & critiques Primary proposals + highlights differences vs Peer proposals.
	t1Sys, t1Usr := buildDeepDiscussionPrompt(peerModel.Alias, primaryModel.Alias, primaryProps, peerProps, nil, 1)
	var (
		t1Parsed rawDeepDiscussionResponse
		t1Mu     sync.Mutex
	)
	r1Out, r1Err := ic.runSingleToolFreeTarget(
		ctx, livePol, liveSB, liveDigest, peerModel, nil,
		"improve-discuss-r1-"+peerModel.Alias, t1Sys, t1Usr,
		ledgers, limiter, callKindDiscussion, 1, onProgress,
		func(in engine.TurnValidationInput, _ *sandbox.Sandbox) engine.TurnValidationResult {
			parsed, err := decodeStrictDeepDiscussionJSON(in.RawAssistantText)
			if err != nil {
				return engine.TurnValidationResult{FatalErr: err}
			}
			t1Mu.Lock()
			t1Parsed = parsed
			t1Mu.Unlock()
			return engine.TurnValidationResult{Accepted: true}
		},
	)
	if r1Err != nil {
		st, rs := classifyDeepStageError(r1Err)
		out.durMs = time.Since(start).Milliseconds()
		out.stage = types.DeepImproveStageStatus{
			Stage:       "cross_model_discussion",
			Status:      st,
			ModelAlias:  peerModel.Alias,
			ModelFamily: normalizeReasoningFamily(peerModel.Family),
			Reason:      rs,
		}
		out.warnings = appendUniqueWarnings(out.warnings, fmt.Sprintf("deep improve discussion round 1 %s: %v", st, r1Err))
		return out
	}
	out.warnings = appendUniqueWarnings(out.warnings, r1Out.Warnings...)
	t1Dis, t1Ref, t1Drop := validateDiscussionOutputs(t1Parsed, liveSB, graph, lineCache, importAdj, primaryModel.Alias, peerModel.Alias, knownProposals)
	if t1Drop > 0 {
		out.warnings = appendUniqueWarnings(out.warnings, fmt.Sprintf("deep improve discussion dropped %d ungrounded item(s) in pre-merge validation", t1Drop))
	}
	out.disagreements = append(out.disagreements, t1Dis...)
	for _, r := range t1Ref {
		knownProposals[r.ID] = r
		proposalAuthorByID[r.ID] = peerModel.Alias
		out.refined = append(out.refined, r)
	}

	// Deterministic novelty stopping: stop immediately if Turn 1 yielded no novel disagreements/refinements.
	hasTurn1Novelty := !t1Parsed.NoNovelty && (len(t1Dis) > 0 || len(t1Ref) > 0)
	if slotsAvail >= 2 && hasTurn1Novelty && limiter.CanAcquireDiscussion() {
		if bErr := checkDeepStageBudget(ctx, livePol, ledgers, req, []types.ModelConfig{primaryModel}); bErr == nil {
			t2Sys, t2Usr := buildDeepDiscussionPrompt(primaryModel.Alias, peerModel.Alias, peerProps, primaryProps, t1Dis, 2)
			var (
				t2Parsed rawDeepDiscussionResponse
				t2Mu     sync.Mutex
			)
			r2Out, r2Err := ic.runSingleToolFreeTarget(
				ctx, livePol, liveSB, liveDigest, primaryModel, nil,
				"improve-discuss-r2-"+primaryModel.Alias, t2Sys, t2Usr,
				ledgers, limiter, callKindDiscussion, 1, onProgress,
				func(in engine.TurnValidationInput, _ *sandbox.Sandbox) engine.TurnValidationResult {
					parsed, err := decodeStrictDeepDiscussionJSON(in.RawAssistantText)
					if err != nil {
						return engine.TurnValidationResult{FatalErr: err}
					}
					t2Mu.Lock()
					t2Parsed = parsed
					t2Mu.Unlock()
					return engine.TurnValidationResult{Accepted: true}
				},
			)
			if r2Err == nil {
				out.warnings = appendUniqueWarnings(out.warnings, r2Out.Warnings...)
				t2Dis, t2Ref, t2Drop := validateDiscussionOutputs(t2Parsed, liveSB, graph, lineCache, importAdj, primaryModel.Alias, peerModel.Alias, knownProposals)
				if t2Drop > 0 {
					out.warnings = appendUniqueWarnings(out.warnings, fmt.Sprintf("deep improve discussion round 2 dropped %d ungrounded item(s) in pre-merge validation", t2Drop))
				}
				out.disagreements = mergeDisagreementsDedup(out.disagreements, t2Dis)
				for _, r := range t2Ref {
					knownProposals[r.ID] = r
					proposalAuthorByID[r.ID] = primaryModel.Alias
					out.refined = append(out.refined, r)
				}
			} else {
				out.warnings = appendUniqueWarnings(out.warnings, fmt.Sprintf("deep improve discussion round 2 skipped: %v", r2Err))
			}
		}
	}

	out.durMs = time.Since(start).Milliseconds()
	reason := ""
	if !hasTurn1Novelty {
		reason = "stopped_no_novelty_after_round1"
	}
	out.stage = types.DeepImproveStageStatus{
		Stage:         "cross_model_discussion",
		Status:        "executed",
		ModelAlias:    peerModel.Alias + "+" + primaryModel.Alias,
		ModelFamily:   normalizeReasoningFamily(peerModel.Family) + "+" + normalizeReasoningFamily(primaryModel.Family),
		Reason:        reason,
		ItemsProduced: len(out.disagreements) + len(out.refined),
	}
	return out
}

// -----------------------------------------------------------------------------
// Deterministic F-015 Citation, Line-Range Anchor & Claim-Locality Validators
// -----------------------------------------------------------------------------

// validateCitationPathAndLineAnchors verifies that rawRef names an existing regular
// non-sensitive live file in sb and graph, AND validates any :line / :start-end / #Lstart-Lend
// line anchor strictly against actual file line bounds [1, lineCount].
func validateCitationPathAndLineAnchors(
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	rawRef string,
	lineCache map[string]int,
) (normCitation string, relPath string, err error) {
	if sb == nil {
		return "", "", errors.New("sandbox is nil")
	}
	clean := strings.TrimSpace(strings.Trim(strings.TrimSpace(rawRef), "`\"'"))
	if clean == "" {
		return "", "", errors.New("empty citation")
	}

	parsedPath, startLine, endLine, hasLine, anchorSuffix, perr := parseCitationWithLineAnchor(clean)
	if perr != nil {
		return "", "", perr
	}
	if parsedPath == "" {
		return "", "", errors.New("citation does not reference a workspace file path")
	}

	absPath, relSlash, missing, rerr := pathutil.ResolveWorkspacePath(parsedPath, sb.Root(), true)
	if rerr != nil || missing {
		return "", "", fmt.Errorf("citation path %q does not exist in workspace", parsedPath)
	}
	info, lerr := os.Lstat(absPath)
	if lerr != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", "", fmt.Errorf("citation path %q is not a regular non-symlink file", parsedPath)
	}
	relNorm := strings.TrimPrefix(path.Clean(filepath.ToSlash(relSlash)), "./")
	if relNorm == "" || relNorm == "." {
		return "", "", errors.New("citation resolved to empty or root path")
	}
	if sb.IsSensitivePath(relNorm) {
		return "", "", fmt.Errorf("citation path %q matches deny policy", relNorm)
	}
	if graph != nil && len(graph.Files) > 0 {
		fs, ok := graph.Files[relNorm]
		if !ok {
			return "", "", fmt.Errorf("citation path %q is not in indexed knowledge graph", relNorm)
		}
		if fs.Path != "" && sb.IsSensitivePath(fs.Path) {
			return "", "", fmt.Errorf("indexed citation path %q matches deny policy", relNorm)
		}
	}

	if hasLine {
		lineCount, ok := lineCache[relNorm]
		if !ok {
			data, _, _, _, readErr := sb.ReadWorkspaceBytes(relNorm)
			if readErr != nil {
				return "", "", fmt.Errorf("read cited file %q for line bounds check: %w", relNorm, readErr)
			}
			lineCount = countFileLines(data)
			lineCache[relNorm] = lineCount
		}
		if lineCount <= 0 || startLine < 1 || startLine > lineCount || endLine < startLine || endLine > lineCount {
			return "", "", fmt.Errorf("citation line range %d-%d out of bounds for %q (1..%d)", startLine, endLine, relNorm, lineCount)
		}
	}

	redactedCite, _ := sandbox.RedactSecrets(relNorm + anchorSuffix)
	return strings.TrimSpace(redactedCite), relNorm, nil
}

func countFileLines(data []byte) int {
	if len(data) == 0 {
		return 0
	}
	trimmed := bytes.TrimSuffix(data, []byte("\n"))
	trimmed = bytes.TrimSuffix(trimmed, []byte("\r"))
	if len(trimmed) == 0 {
		return 1
	}
	return bytes.Count(trimmed, []byte("\n")) + 1
}

func parseCitationWithLineAnchor(clean string) (rawPath string, startLine, endLine int, hasLine bool, suffix string, err error) {
	if m := deepCiteHashRangeRe.FindStringSubmatchIndex(clean); m != nil {
		suffix = clean[m[0]:m[1]]
		pathPart := strings.TrimSpace(clean[:m[0]])
		s, err1 := strconv.Atoi(clean[m[2]:m[3]])
		e := s
		if m[4] >= 0 && m[5] > m[4] {
			e, err1 = strconv.Atoi(clean[m[4]:m[5]])
		}
		if err1 != nil || s < 1 || e < s {
			return "", 0, 0, true, "", fmt.Errorf("invalid line anchor %q", suffix)
		}
		return pathPart, s, e, true, suffix, nil
	}
	if m := deepCiteColonRangeRe.FindStringSubmatchIndex(clean); m != nil && m[0] > 1 {
		suffix = clean[m[0]:m[1]]
		pathPart := strings.TrimSpace(clean[:m[0]])
		s, err1 := strconv.Atoi(clean[m[2]:m[3]])
		e := s
		if m[4] >= 0 && m[5] > m[4] {
			e, err1 = strconv.Atoi(clean[m[4]:m[5]])
		}
		if err1 != nil || s < 1 || e < s {
			return "", 0, 0, true, "", fmt.Errorf("invalid line anchor %q", suffix)
		}
		return pathPart, s, e, true, suffix, nil
	}
	// Reject malformed trailing anchors like "file.go:abc", "file.go:-5", "file.go:10-2".
	if idx := strings.LastIndex(clean, ":"); idx > 1 {
		// Ignore Windows drive letters like C:\... (idx==1 handled above).
		tail := strings.TrimSpace(clean[idx+1:])
		if tail != "" && !strings.ContainsAny(tail, "/\\") {
			return "", 0, 0, false, "", fmt.Errorf("malformed citation suffix %q", ":"+tail)
		}
	}
	if idx := strings.LastIndex(clean, "#"); idx > 0 {
		return "", 0, 0, false, "", fmt.Errorf("malformed hash anchor %q", clean[idx:])
	}
	return intel.ParseCitationPath(clean), 0, 0, false, "", nil
}

func isCitationClaimLocalToFiles(
	candRelPath string,
	targetRelFiles []string,
	importAdj map[string]map[string]bool,
) bool {
	if candRelPath == "" || len(targetRelFiles) == 0 {
		return false
	}
	candMod := reasoningModuleDir(candRelPath)
	for _, tf := range targetRelFiles {
		tfNorm := strings.TrimPrefix(path.Clean(filepath.ToSlash(tf)), "./")
		if tfNorm == "" {
			continue
		}
		if tfNorm == candRelPath {
			return true
		}
		tMod := reasoningModuleDir(tfNorm)
		if candMod != "" && tMod == candMod {
			return true
		}
		if tMod != "" && candMod != "" && importAdj[tMod][candMod] {
			return true
		}
	}
	return false
}

func resolveProposalFileAnchors(
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	lineCache map[string]int,
	opp types.DiscoveryOpportunity,
) []string {
	var paths []string
	seen := map[string]bool{}
	for _, r := range opp.EvidenceRefs {
		if sb != nil {
			_, relNorm, err := validateCitationPathAndLineAnchors(sb, graph, r, lineCache)
			if err != nil || relNorm == "" {
				continue
			}
			if !seen[relNorm] {
				seen[relNorm] = true
				paths = append(paths, relNorm)
			}
			continue
		}
		p := intel.ParseCitationPath(r)
		if p == "" {
			continue
		}
		norm := strings.TrimPrefix(path.Clean(filepath.ToSlash(p)), "./")
		if norm == "" || norm == "." || norm == ".." || strings.HasPrefix(norm, "../") {
			continue
		}
		if graph != nil && len(graph.Files) > 0 {
			if _, ok := graph.Files[norm]; !ok {
				continue
			}
		}
		if !seen[norm] {
			seen[norm] = true
			paths = append(paths, norm)
		}
	}
	return paths
}

func extractDiscoveryTargetPathsFromProposal(opp types.DiscoveryOpportunity) []string {
	var paths []string
	seen := map[string]bool{}
	for _, r := range opp.EvidenceRefs {
		p := intel.ParseCitationPath(r)
		if p == "" {
			continue
		}
		norm := strings.TrimPrefix(path.Clean(filepath.ToSlash(p)), "./")
		if norm != "" && !seen[norm] {
			seen[norm] = true
			paths = append(paths, norm)
		}
	}
	return paths
}

func parseAndValidateDeepProposals(
	raw string,
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	lineCache map[string]int,
	importAdj map[string]map[string]bool,
	sourceKind string,
	authorAlias string,
) ([]types.DiscoveryOpportunity, int, error) {
	cleaned := stripDeepJSONFence(raw)
	dec := json.NewDecoder(strings.NewReader(cleaned))
	var top map[string]json.RawMessage
	if err := dec.Decode(&top); err != nil {
		return nil, 0, fmt.Errorf("decode JSON object: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, 0, errors.New("trailing data after proposals JSON")
	}

	var payload deepModelProposalPayload
	if err := json.Unmarshal([]byte(cleaned), &payload); err != nil {
		return nil, 0, err
	}
	rawList := append([]json.RawMessage(nil), payload.Proposals...)
	rawList = append(rawList, payload.Opportunities...)
	rawList = append(rawList, payload.Risks...)
	if len(rawList) == 0 {
		// Require at least one recognized array key when JSON was empty of keys.
		hasKnownKey := false
		for k := range top {
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "proposals", "opportunities", "evolution_risks":
				hasKnownKey = true
			}
		}
		if !hasKnownKey {
			return nil, 0, errors.New("missing proposals/opportunities array in JSON response")
		}
		return nil, 0, nil
	}

	var valid []types.DiscoveryOpportunity
	rejected := 0
	for _, itemRaw := range rawList {
		if len(valid) >= deepImproveMaxModelSuggestions {
			break
		}
		var item rawDeepProposalItem
		if err := json.Unmarshal(itemRaw, &item); err != nil {
			rejected++
			continue
		}
		opp, ok := validateAndNormalizeDeepProposal(item, sb, graph, lineCache, importAdj, sourceKind, authorAlias)
		if !ok {
			rejected++
			continue
		}
		valid = append(valid, opp)
	}
	return valid, rejected, nil
}

func validateAndNormalizeDeepProposal(
	item rawDeepProposalItem,
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	lineCache map[string]int,
	importAdj map[string]map[string]bool,
	sourceKind string,
	authorAlias string,
) (types.DiscoveryOpportunity, bool) {
	persp := types.DiscoveryPerspective(strings.ToLower(strings.TrimSpace(item.Perspective)))
	if persp == "" {
		persp = types.PerspectiveReliability
	}
	if !persp.IsValid() {
		return types.DiscoveryOpportunity{}, false
	}

	tier := types.EpistemicTier(strings.ToUpper(strings.TrimSpace(item.EpistemicTier)))
	evoCat := types.EvolutionRiskCategory(strings.ToLower(strings.TrimSpace(item.EvolutionCategory)))
	// Never permit model proposals to assert CONFIRMED or STRONGLY_SUPPORTED; clamp strictly to INFERRED / SPECULATIVE.
	if evoCat != "" || tier == types.EpistemicSpeculative {
		tier = types.EpistemicSpeculative
	} else {
		tier = types.EpistemicInferred
	}

	if len(item.EvidenceRefs) == 0 {
		return types.DiscoveryOpportunity{}, false
	}
	var validRefs []string
	var citedRelFiles []string
	seenRef := map[string]bool{}
	for _, rawRef := range item.EvidenceRefs {
		normCite, relNorm, err := validateCitationPathAndLineAnchors(sb, graph, rawRef, lineCache)
		if err != nil {
			return types.DiscoveryOpportunity{}, false
		}
		if !seenRef[normCite] {
			seenRef[normCite] = true
			validRefs = append(validRefs, normCite)
			citedRelFiles = append(citedRelFiles, relNorm)
		}
	}
	if len(validRefs) == 0 {
		return types.DiscoveryOpportunity{}, false
	}

	// Verify claim-locality: if ImpactScope/AffectedWorkflow names specific indexed paths/modules,
	// ensure at least one cited file overlaps or lies within 1-hop EdgeImports adjacency.
	if !proposalScopeClaimLocal(item, citedRelFiles, graph, importAdj) {
		return types.DiscoveryOpportunity{}, false
	}

	sol := strings.TrimSpace(item.RecommendedSolution)
	if sol == "" {
		sol = strings.TrimSpace(item.RecommendedAction)
	}
	cand := types.DiscoveryOpportunity{
		ID:                         strings.TrimSpace(item.ID),
		Title:                      strings.TrimSpace(item.Title),
		Perspective:                persp,
		ActionTier:                 types.DiscoveryActionTier(strings.ToLower(strings.TrimSpace(item.ActionTier))),
		Bucket:                     types.NormalizeRecommendationBucket(item.Bucket),
		SourceKind:                 "model_inference",
		EvolutionCategory:          evoCat,
		EpistemicTier:              tier,
		WhatIsMissing:              strings.TrimSpace(item.WhatIsMissing),
		WhyItMatters:               strings.TrimSpace(item.WhyItMatters),
		Problem:                    strings.TrimSpace(item.Problem),
		ImpactScope:                strings.TrimSpace(item.ImpactScope),
		WhyWorthHandling:           strings.TrimSpace(item.WhyWorthHandling),
		AffectedWorkflow:           strings.TrimSpace(item.AffectedWorkflow),
		EvidenceRefs:               validRefs,
		ConsequenceIfUnresolved:    strings.TrimSpace(item.ConsequenceIfUnresolved),
		RecommendedSolution:        sol,
		Alternatives:               types.CloneStringSlice(item.Alternatives),
		EstimatedCost:              strings.TrimSpace(item.EstimatedCost),
		ExpectedBenefit:            strings.TrimSpace(item.ExpectedBenefit),
		PotentialSideEffects:       types.CloneStringSlice(item.PotentialSideEffects),
		VerificationMethod:         strings.TrimSpace(item.VerificationMethod),
		Assumptions:                types.CloneStringSlice(item.Assumptions),
		UserValue:                  item.UserValue,
		EngineeringImpact:          item.EngineeringImpact,
		ImplementationCost:         item.ImplementationCost,
		TechnicalRisk:              item.TechnicalRisk,
		DependencyImpact:           item.DependencyImpact,
		LongTermMaintenanceBenefit: item.LongTermMaintenanceBenefit,
		Confidence:                 item.Confidence,
	}

	validated, err := intel.ValidateDiscoveryOpportunity(sb, graph, cand)
	if err != nil {
		return types.DiscoveryOpportunity{}, false
	}
	// Preserve line-range anchors checked above (intel.ValidateDiscoveryOpportunity preserves :line and #L..).
	if validated.ID == "" {
		validated.ID = fmt.Sprintf("deep:%s:%s", authorAlias, types.SHA256Hex([]byte(validated.Title+"\x00"+strings.Join(validRefs, ",")))[:10])
	}
	validated.SourceKind = sourceKind
	validated.EpistemicTier = tier
	return validated, true
}

var explicitRepoPathTokenRe = regexp.MustCompile(`[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+(?:\.[A-Za-z0-9]+)?`)

func proposalScopeClaimLocal(
	item rawDeepProposalItem,
	citedRelFiles []string,
	graph *types.ProjectKnowledgeGraph,
	importAdj map[string]map[string]bool,
) bool {
	if graph == nil || len(graph.Files) == 0 {
		return true
	}
	scopeText := item.ImpactScope + "\n" + item.AffectedWorkflow
	matches := explicitRepoPathTokenRe.FindAllString(scopeText, -1)
	if len(matches) == 0 {
		return true
	}
	var indexedMentioned []string
	for _, m := range matches {
		norm := strings.TrimPrefix(path.Clean(filepath.ToSlash(m)), "./")
		if _, isFile := graph.Files[norm]; isFile {
			indexedMentioned = append(indexedMentioned, norm)
			continue
		}
		if _, isMod := graph.Nodes["module:"+norm]; isMod {
			indexedMentioned = append(indexedMentioned, norm+"/dummy")
		}
	}
	if len(indexedMentioned) == 0 {
		return true
	}
	for _, cited := range citedRelFiles {
		if isCitationClaimLocalToFiles(cited, indexedMentioned, importAdj) {
			return true
		}
	}
	return false
}

func decodeStrictDeepDiscussionJSON(raw string) (rawDeepDiscussionResponse, error) {
	cleaned := stripDeepJSONFence(raw)
	dec := json.NewDecoder(strings.NewReader(cleaned))
	var top map[string]json.RawMessage
	if err := dec.Decode(&top); err != nil {
		return rawDeepDiscussionResponse{}, fmt.Errorf("decode discussion JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return rawDeepDiscussionResponse{}, errors.New("trailing data after discussion JSON")
	}
	var parsed rawDeepDiscussionResponse
	if err := json.Unmarshal([]byte(cleaned), &parsed); err != nil {
		return rawDeepDiscussionResponse{}, err
	}
	return parsed, nil
}

func validateDiscussionOutputs(
	parsed rawDeepDiscussionResponse,
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	lineCache map[string]int,
	importAdj map[string]map[string]bool,
	primaryAlias string,
	peerAlias string,
	knownProposals map[string]types.DiscoveryOpportunity,
) ([]types.ModelDisagreement, []types.DiscoveryOpportunity, int) {
	var (
		validDis []types.ModelDisagreement
		validRef []types.DiscoveryOpportunity
		dropped  int
	)
	seenDis := map[string]bool{}
	for _, d := range parsed.Disagreements {
		if len(validDis) >= deepImproveMaxDisagreements {
			break
		}
		stance := strings.ToUpper(strings.TrimSpace(d.Stance))
		if stance != "CORROBORATE" && stance != "CHALLENGE" && stance != "REFINE" {
			dropped++
			continue
		}
		topic, _ := sandbox.RedactSecrets(strings.TrimSpace(d.Topic))
		pPos, _ := sandbox.RedactSecrets(strings.TrimSpace(d.PrimaryPosition))
		peerPos, _ := sandbox.RedactSecrets(strings.TrimSpace(d.PeerPosition))
		resText, _ := sandbox.RedactSecrets(strings.TrimSpace(d.Resolution))
		if topic == "" || pPos == "" || peerPos == "" || len(d.EvidenceRefs) == 0 {
			dropped++
			continue
		}
		if sb != nil && (textMentionsDeniedPath(sb, topic, nil) || textMentionsDeniedPath(sb, pPos, nil) || textMentionsDeniedPath(sb, peerPos, nil)) {
			dropped++
			continue
		}

		targetID := strings.TrimSpace(d.TargetID)
		if targetID == "" {
			dropped++
			continue
		}
		tProp, ok := knownProposals[targetID]
		if !ok {
			dropped++
			continue
		}
		targetFiles := resolveProposalFileAnchors(sb, graph, lineCache, tProp)
		if len(targetFiles) == 0 {
			dropped++
			continue
		}

		var safeRefs []string
		invalidCite := false
		for _, rawRef := range d.EvidenceRefs {
			normCite, relNorm, err := validateCitationPathAndLineAnchors(sb, graph, rawRef, lineCache)
			if err != nil {
				invalidCite = true
				break
			}
			if !isCitationClaimLocalToFiles(relNorm, targetFiles, importAdj) {
				invalidCite = true
				break
			}
			safeRefs = append(safeRefs, normCite)
		}
		if invalidCite || len(safeRefs) == 0 {
			dropped++
			continue
		}

		id := strings.TrimSpace(d.ID)
		if id == "" {
			id = "dis_" + types.SHA256Hex([]byte(topic+"\x00"+targetID+"\x00"+strings.Join(safeRefs, ",")))[:8]
		}
		if seenDis[id] {
			continue
		}
		seenDis[id] = true
		validDis = append(validDis, types.ModelDisagreement{
			ID:              id,
			Topic:           topic,
			TargetID:        targetID,
			Stance:          stance,
			PrimaryModel:    primaryAlias,
			PeerModel:       peerAlias,
			PrimaryPosition: pPos,
			PeerPosition:    peerPos,
			EvidenceRefs:    safeRefs,
			Resolution:      resText,
		})
	}

	for _, rawProp := range parsed.RefinedProposals {
		var item rawDeepProposalItem
		if err := json.Unmarshal(rawProp, &item); err != nil {
			dropped++
			continue
		}
		opp, ok := validateAndNormalizeDeepProposal(item, sb, graph, lineCache, importAdj, "cross_model_synthesized", peerAlias)
		if !ok {
			dropped++
			continue
		}
		validRef = append(validRef, opp)
	}
	return validDis, validRef, dropped
}

func mergeDisagreementsDedup(base, extra []types.ModelDisagreement) []types.ModelDisagreement {
	seen := make(map[string]bool, len(base)+len(extra))
	out := make([]types.ModelDisagreement, 0, len(base)+len(extra))
	for _, d := range base {
		seen[d.ID] = true
		out = append(out, d)
	}
	for _, d := range extra {
		if seen[d.ID] || len(out) >= deepImproveMaxDisagreements {
			continue
		}
		seen[d.ID] = true
		out = append(out, d)
	}
	return out
}

func parseAndValidateAdjudications(
	raw string,
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	lineCache map[string]int,
	importAdj map[string]map[string]bool,
	knownProposals map[string]types.DiscoveryOpportunity,
	proposalAuthorByID map[string]string,
	validDisagreements []types.ModelDisagreement,
) ([]types.ProposalAdjudication, int, error) {
	cleaned := stripDeepJSONFence(raw)
	dec := json.NewDecoder(strings.NewReader(cleaned))
	var top map[string]json.RawMessage
	if err := dec.Decode(&top); err != nil {
		return nil, 0, fmt.Errorf("decode adjudication JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, 0, errors.New("trailing data after adjudication JSON")
	}
	var parsed rawDeepAdjudicationResponse
	if err := json.Unmarshal([]byte(cleaned), &parsed); err != nil {
		return nil, 0, err
	}
	if _, hasKey := top["adjudications"]; !hasKey {
		return nil, 0, errors.New("missing adjudications array in JSON response")
	}

	knownDisSet := make(map[string]bool, len(validDisagreements))
	for _, d := range validDisagreements {
		knownDisSet[d.ID] = true
	}

	var valid []types.ProposalAdjudication
	dropped := 0
	seenProp := map[string]bool{}
	for _, adj := range parsed.Adjudications {
		if len(valid) >= deepImproveMaxAdjudications {
			break
		}
		propID := strings.TrimSpace(adj.ProposalID)
		targetProp, knownProp := knownProposals[propID]
		if propID == "" || !knownProp || seenProp[propID] {
			dropped++
			continue
		}
		disp := strings.ToLower(strings.TrimSpace(adj.Disposition))
		switch disp {
		case "accepted", "refined", "rejected", "deferred":
		default:
			dropped++
			continue
		}
		rationale, _ := sandbox.RedactSecrets(strings.TrimSpace(adj.Rationale))
		if rationale == "" || (sb != nil && textMentionsDeniedPath(sb, rationale, nil)) {
			dropped++
			continue
		}
		if len(adj.EvidenceRefs) == 0 {
			dropped++
			continue
		}

		targetFiles := extractDiscoveryTargetPathsFromProposal(targetProp)
		if len(targetFiles) == 0 {
			// Fallback to explicit repo file tokens inside target proposal's Problem/Summary/ImpactScope.
			scopeText := targetProp.ImpactScope + "\n" + targetProp.Problem + "\n" + targetProp.WhatIsMissing
			for _, m := range explicitRepoPathTokenRe.FindAllString(scopeText, -1) {
				norm := strings.TrimPrefix(path.Clean(filepath.ToSlash(m)), "./")
				if graph != nil {
					if _, exists := graph.Files[norm]; exists {
						targetFiles = append(targetFiles, norm)
					} else if _, existsMod := graph.Nodes["module:"+norm]; existsMod {
						targetFiles = append(targetFiles, norm+"/dummy")
					}
				}
			}
		}

		var safeRefs []string
		failedValidation := false
		for _, rawRef := range adj.EvidenceRefs {
			normCite, relNorm, err := validateCitationPathAndLineAnchors(sb, graph, rawRef, lineCache)
			if err != nil {
				failedValidation = true
				break
			}
			// F-015 Strict Target-Proposal Evidence Binding:
			// Every citation on an adjudication MUST overlap target proposal's cited files,
			// module, or 1-hop EdgeImports adjacency.
			if len(targetFiles) > 0 && !isCitationClaimLocalToFiles(relNorm, targetFiles, importAdj) {
				failedValidation = true
				break
			}
			safeRefs = append(safeRefs, normCite)
		}
		if failedValidation || len(safeRefs) == 0 {
			dropped++
			continue
		}

		resolvedDisID := strings.TrimSpace(adj.ResolvedDisagreementID)
		if resolvedDisID != "" && !knownDisSet[resolvedDisID] {
			resolvedDisID = ""
		}
		title := strings.TrimSpace(adj.Title)
		if title == "" {
			title = targetProp.Title
		}
		title, _ = sandbox.RedactSecrets(title)

		proposedBy := strings.TrimSpace(adj.ProposedBy)
		if proposedBy == "" {
			proposedBy = proposalAuthorByID[propID]
		}
		bucket := types.NormalizeRecommendationBucket(adj.Bucket)
		if bucket == "" {
			bucket = targetProp.Bucket
		}
		if bucket == "" {
			bucket = types.BucketValuableImprovement
		}
		actionTier := intel.ActionTierForRecommendationBucket(bucket)

		seenProp[propID] = true
		valid = append(valid, types.ProposalAdjudication{
			ProposalID:             propID,
			Title:                  title,
			ProposedBy:             proposedBy,
			Disposition:            disp,
			Rationale:              rationale,
			EvidenceVerified:       true,
			EvidenceRefs:           safeRefs,
			ResolvedDisagreementID: resolvedDisID,
			Bucket:                 bucket,
			ActionTier:             actionTier,
		})
	}
	return valid, dropped, nil
}

// -----------------------------------------------------------------------------
// Prompts, Helpers & Degraded Summary Construction
// -----------------------------------------------------------------------------

func buildDeepImproveContext(
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	staticRep types.ImprovementReport,
	csi crossSessionIntelligence,
	req transport.ProjectRequest,
) string {
	var b strings.Builder
	b.WriteString("# Workspace Continuous Improvement Context (Read-Only, Policy-Filtered)\n")
	if graph != nil {
		b.WriteString(fmt.Sprintf("Indexed files: %d, modules: %d\n", len(graph.Files), countModuleNodes(graph)))
		files := make([]string, 0, len(graph.Files))
		for fp := range graph.Files {
			if sb == nil || !sb.IsSensitivePath(fp) {
				files = append(files, fp)
			}
		}
		sort.Strings(files)
		if len(files) > 50 {
			files = files[:50]
		}
		b.WriteString("## Allowed Live Workspace Files\n")
		for _, fp := range files {
			b.WriteString("- " + fp + "\n")
		}
		// Include compact excerpts of up to 8 key code files (focus_paths prioritized).
		excerpts := selectKeyFileExcerptsForDeepImprove(sb, graph, files, req.FocusPaths, 8, 2400)
		if len(excerpts) > 0 {
			b.WriteString("\n## Live Source File Excerpts (With Line Numbers)\n")
			for _, ex := range excerpts {
				b.WriteString(ex)
			}
		}
	}

	if len(staticRep.Items) > 0 {
		b.WriteString("\n## Static Continuous Improvement Candidates\n")
		limit := len(staticRep.Items)
		if limit > 15 {
			limit = 15
		}
		for i := 0; i < limit; i++ {
			it := staticRep.Items[i]
			b.WriteString(fmt.Sprintf("- %s [%s|%s]: %s (refs=%s)\n", it.ID, it.Category, it.Bucket, it.Title, strings.Join(it.EvidenceRefs, ", ")))
		}
	}

	if staticRep.KnowledgeQuality.BaselineDriftCount > 0 {
		b.WriteString(fmt.Sprintf("\n## Unimplemented Baseline Requirements (%d)\n", staticRep.KnowledgeQuality.BaselineDriftCount))
		for _, u := range staticRep.KnowledgeQuality.UnimplementedBaselineRequirements {
			b.WriteString("- " + u + "\n")
		}
	}

	if len(csi.historicalTradeoffs) > 0 {
		b.WriteString("\n## Historical Decision Tradeoffs\n")
		limit := len(csi.historicalTradeoffs)
		if limit > 8 {
			limit = 8
		}
		for i := 0; i < limit; i++ {
			tr := csi.historicalTradeoffs[i]
			b.WriteString(fmt.Sprintf("- %s (%s): rationale=%s accepted=%v rejected=%v stale=%v\n",
				tr.DecisionID, tr.Outcome, tr.Rationale, tr.AcceptedRecommendations, tr.RejectedAlternatives, tr.Stale))
		}
	}
	return b.String()
}

func countModuleNodes(g *types.ProjectKnowledgeGraph) int {
	if g == nil {
		return 0
	}
	n := 0
	for _, node := range g.Nodes {
		if node.Kind == types.NodeModule {
			n++
		}
	}
	return n
}

func selectKeyFileExcerptsForDeepImprove(
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	sortedFiles []string,
	focusPaths []string,
	maxFiles int,
	maxBytesPerFile int,
) []string {
	if sb == nil || len(sortedFiles) == 0 || maxFiles <= 0 {
		return nil
	}
	normFocus := normalizeDeepFocusPaths(sb, focusPaths)
	var prioritized []string
	var rest []string
	for _, fp := range sortedFiles {
		if isBaselineNonLiveDocPath(fp) {
			continue
		}
		matchedFocus := false
		for _, foc := range normFocus {
			if fp == foc || strings.HasPrefix(fp, foc+"/") {
				matchedFocus = true
				break
			}
		}
		if matchedFocus {
			prioritized = append(prioritized, fp)
		} else {
			rest = append(rest, fp)
		}
	}
	ordered := append(prioritized, rest...)
	if len(ordered) > maxFiles {
		ordered = ordered[:maxFiles]
	}

	var excerpts []string
	for _, fp := range ordered {
		raw, _, normRel, tooLarge, err := sb.ReadWorkspaceBytesLimited(fp, int64(maxBytesPerFile))
		if err != nil || len(raw) == 0 {
			continue
		}
		_ = tooLarge
		text, _ := sandbox.RedactSecrets(string(raw))
		lines := strings.Split(strings.TrimRight(text, "\r\n"), "\n")
		var eb strings.Builder
		eb.WriteString(fmt.Sprintf("### %s (%d lines shown)\n", normRel, len(lines)))
		for i, line := range lines {
			if i >= 80 {
				break
			}
			eb.WriteString(fmt.Sprintf("%d: %s\n", i+1, line))
		}
		excerpts = append(excerpts, eb.String())
	}
	return excerpts
}

func buildDeepImproveAnalysisPrompt(roleLabel, alias, contextText string, req transport.ProjectRequest) (string, string) {
	sys := "You are an independent senior software engineering reviewer running a read-only, tool-free Deep Improvement Mode analysis.\n" +
		"Emit ONLY valid JSON: {\"proposals\":[{\"id\":\"...\",\"title\":\"...\",\"perspective\":\"reliability|architecture|functional_completeness|code_quality|maintainability|extensibility|performance|compatibility|product_opportunities|user_experience\"," +
		"\"recommendation_bucket\":\"mandatory_correction|valuable_improvement|product_opportunity|speculative_idea\"," +
		"\"epistemic_tier\":\"INFERRED|SPECULATIVE\",\"what_is_missing\":\"...\",\"why_it_matters\":\"...\",\"problem\":\"...\",\"impact_scope\":\"...\",\"why_worth_handling\":\"...\",\"affected_workflow\":\"...\"," +
		"\"evidence_refs\":[\"path/file.go:1-10\"],\"consequence_if_unresolved\":\"...\",\"recommended_solution\":\"...\"," +
		"\"alternatives\":[\"...\",\"...\"],\"estimated_cost\":\"...\",\"expected_benefit\":\"...\",\"potential_side_effects\":[\"...\"],\"verification_method\":\"...\"," +
		"\"user_value\":4,\"engineering_impact\":4,\"implementation_cost\":2,\"technical_risk\":2,\"confidence\":0.85}]}.\n" +
		"STRICT GROUNDING RULES:\n" +
		"1. Every evidence_refs path MUST exist in Allowed Live Workspace Files and line anchors MUST lie strictly within actual file lines.\n" +
		"2. Supply ALL 9 concrete explanation fields with substantive engineering detail (never filler like TBD/TODO/none).\n" +
		"3. Never claim CONFIRMED for model inferences; keep epistemic_tier strictly INFERRED or SPECULATIVE.\n"
	usr := appendTaskReasoningContext(fmt.Sprintf("Role: %s (%s)\n\n%s", roleLabel, alias, contextText), req)
	return sys, usr
}

func buildDeepDiscussionPrompt(
	speakerAlias string,
	otherAlias string,
	otherProps []types.DiscoveryOpportunity,
	speakerProps []types.DiscoveryOpportunity,
	priorDisagreements []types.ModelDisagreement,
	round int,
) (string, string) {
	sys := "You are participating in a bounded cross-model architectural discussion on continuous improvement proposals.\n" +
		"Emit ONLY valid JSON: {\"disagreements\":[{\"id\":\"dis_1\",\"topic\":\"...\",\"target_id\":\"<existing proposal id>\",\"stance\":\"CORROBORATE|CHALLENGE|REFINE\",\"primary_position\":\"...\",\"peer_position\":\"...\",\"evidence_refs\":[\"path/file.go:1-10\"],\"resolution\":\"...\"}],\"refined_proposals\":[],\"no_novelty\":false}.\n" +
		"RULES:\n" +
		"1. Every disagreement MUST include a non-empty target_id matching an existing proposal ID below and cite ONLY exact non-sensitive file paths with valid line anchors related to that target proposal's module or direct imports.\n" +
		"2. If no novel challenge/refinement exists, set \"no_novelty\":true and emit empty arrays.\n"
	var usr strings.Builder
	usr.WriteString(fmt.Sprintf("# Cross-Model Discussion Round %d (Speaker=%s, Counterpart=%s)\n", round, speakerAlias, otherAlias))
	usr.WriteString("\n## Proposals Under Review\n")
	for _, p := range otherProps {
		usr.WriteString(fmt.Sprintf("- %s [%s]: %s | %s (refs=%s)\n", p.ID, p.Bucket, p.Title, p.RecommendedSolution, strings.Join(p.EvidenceRefs, ", ")))
	}
	if len(speakerProps) > 0 {
		usr.WriteString("\n## Your Own Prior Proposals\n")
		for _, p := range speakerProps {
			usr.WriteString(fmt.Sprintf("- %s [%s]: %s (refs=%s)\n", p.ID, p.Bucket, p.Title, strings.Join(p.EvidenceRefs, ", ")))
		}
	}
	if len(priorDisagreements) > 0 {
		usr.WriteString("\n## Prior Round Disagreements\n")
		for _, d := range priorDisagreements {
			usr.WriteString(fmt.Sprintf("- %s [%s target=%s]: %s (%s)\n", d.ID, d.Stance, d.TargetID, d.Topic, strings.Join(d.EvidenceRefs, ", ")))
		}
	}
	return sys, usr.String()
}

func buildDeepImproveAdjudicationPrompt(
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	primaryAlias string,
	knownProposals map[string]types.DiscoveryOpportunity,
	disagreements []types.ModelDisagreement,
) (string, string) {
	sys := "You are the primary adjudicator verifying candidate improvement proposals and cross-model disagreements strictly against live code evidence.\n" +
		"Emit ONLY valid JSON: {\"adjudications\":[{\"proposal_id\":\"<exact ID below>\",\"disposition\":\"accepted|refined|rejected|deferred\",\"rationale\":\"...\",\"evidence_refs\":[\"path/file.go:1-10\"],\"resolved_disagreement_id\":\"\",\"recommendation_bucket\":\"mandatory_correction|valuable_improvement|product_opportunity|speculative_idea\"}]}.\n" +
		"STRICT ADJUDICATION RULES:\n" +
		"1. proposal_id MUST match an exact listed proposal ID.\n" +
		"2. evidence_refs MUST cite exact live file paths/line ranges directly bound to that proposal's target files, module, or 1-hop imports.\n"
	var usr strings.Builder
	usr.WriteString(fmt.Sprintf("# Primary Adjudication (Model=%s)\n\n## Known Candidate Proposals\n", primaryAlias))
	ids := make([]string, 0, len(knownProposals))
	for id := range knownProposals {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		p := knownProposals[id]
		usr.WriteString(fmt.Sprintf("- %s [%s]: %s (refs=%s)\n", p.ID, p.Bucket, p.Title, strings.Join(p.EvidenceRefs, ", ")))
	}
	if len(disagreements) > 0 {
		usr.WriteString("\n## Validated Disagreements\n")
		for _, d := range disagreements {
			usr.WriteString(fmt.Sprintf("- %s [%s target=%s]: %s | primary=%s | peer=%s (refs=%s)\n",
				d.ID, d.Stance, d.TargetID, d.Topic, d.PrimaryPosition, d.PeerPosition, strings.Join(d.EvidenceRefs, ", ")))
		}
	}
	return sys, usr.String()
}

func improvementItemFromDeepModelOpp(opp types.DiscoveryOpportunity) types.ImprovementItem {
	cp := types.CloneDiscoveryOpportunity(opp)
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
		ID:                   cp.ID,
		Category:             cat,
		Title:                cp.Title,
		ActionTier:           intel.ActionTierForRecommendationBucket(bucket),
		Bucket:               bucket,
		SourceKind:           src,
		EpistemicTier:        tier,
		Summary:              cp.WhyItMatters,
		Problem:              cp.Problem,
		ImpactScope:          cp.ImpactScope,
		WhyWorthHandling:     cp.WhyWorthHandling,
		EvidenceRefs:         types.CloneStringSlice(cp.EvidenceRefs),
		RecommendedAction:    cp.RecommendedSolution,
		Alternatives:         types.CloneStringSlice(cp.Alternatives),
		ImplementationCost:   cp.ImplementationCost,
		EstimatedCost:        cp.EstimatedCost,
		PotentialSideEffects: types.CloneStringSlice(cp.PotentialSideEffects),
		VerificationMethod:   cp.VerificationMethod,
		PriorityScore:        prio,
	}
	intel.EnsureImprovementItemNineFields(&item)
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

func buildIndependentAnalysisRecord(used types.ModelConfig, opps []types.DiscoveryOpportunity, rejected int) types.ModelIndependentAnalysis {
	ids := make([]string, 0, len(opps))
	refSeen := map[string]bool{}
	var refs []string
	for _, opp := range opps {
		ids = append(ids, opp.ID)
		for _, r := range opp.EvidenceRefs {
			p := intel.ParseCitationPath(r)
			if p != "" && !refSeen[p] {
				refSeen[p] = true
				refs = append(refs, p)
			}
		}
	}
	sort.Strings(ids)
	sort.Strings(refs)
	return types.ModelIndependentAnalysis{
		ModelAlias:       used.Alias,
		ModelFamily:      normalizeReasoningFamily(used.Family),
		AddedItemCount:   len(ids),
		AddedItemIDs:     ids,
		RejectedCount:    rejected,
		EvidenceRefsUsed: refs,
	}
}

func checkDeepStageBudget(
	ctx context.Context,
	livePol *config.ResolvedWorkspacePolicy,
	ledgers requestCostLedgers,
	req transport.ProjectRequest,
	candidates []types.ModelConfig,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	checkOne := func(label string, l *engine.CostLedger) error {
		if l == nil {
			return nil
		}
		tot := l.Totals()
		if tot.BoundViolated {
			return fmt.Errorf("%w: %s budget bound violated", engine.ErrProviderBillingBoundViolated, label)
		}
		if tot.BudgetUSD > 0 && (tot.SpentUSD+tot.ReservedUSD+tot.UncertainUSD) >= tot.BudgetUSD-1e-12 {
			return &engine.ScopedCostBudgetError{
				Scope: l.Scope(),
				Err:   fmt.Errorf("%w: %s budget exhausted", engine.ErrCostBudgetExceeded, label),
			}
		}
		return nil
	}
	if err := checkOne("suite", ledgers.suite); err != nil {
		return err
	}
	if err := checkOne("request", ledgers.request); err != nil {
		return err
	}
	if err := checkOne("workspace", ledgers.workspace); err != nil {
		return err
	}
	_ = livePol
	_ = req
	_ = candidates
	return nil
}

func classifyDeepStageError(err error) (string, string) {
	if err == nil {
		return "executed", ""
	}
	if errors.Is(err, engine.ErrCostBudgetExceeded) || errors.Is(err, engine.ErrProviderBillingBoundViolated) {
		return "skipped_budget", formatDeepBudgetReason(err)
	}
	if errors.Is(err, engine.ErrModelCallCapReached) {
		return "skipped_cap", "max_model_calls_cap"
	}
	return "failed", strings.TrimSpace(err.Error())
}

func formatDeepBudgetReason(err error) string {
	if err == nil {
		return "cost_budget_exceeded"
	}
	s := strings.TrimSpace(err.Error())
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

func condPeerSkip(hasPeer bool, whenPeerStatus string) string {
	if !hasPeer {
		return "skipped_no_peer"
	}
	return whenPeerStatus
}

func buildSkippedDeepStages(status, reason, primaryAlias, primaryFam string, hasPeer bool) []types.DeepImproveStageStatus {
	peerSt := condPeerSkip(hasPeer, status)
	return []types.DeepImproveStageStatus{
		{Stage: "primary_analysis", Status: status, ModelAlias: primaryAlias, ModelFamily: primaryFam, Reason: reason},
		{Stage: "peer_analysis", Status: peerSt, Reason: reason},
		{Stage: "cross_model_discussion", Status: peerSt, Reason: reason},
		{Stage: "primary_adjudication", Status: status, ModelAlias: primaryAlias, ModelFamily: primaryFam, Reason: reason},
	}
}

func (ic *intelCoordinator) finalizeDeepDegradedResponse(
	pol *config.ResolvedWorkspacePolicy,
	req transport.ProjectRequest,
	rep types.ImprovementReport,
	policy intel.ProjectReasoningPolicy,
	staticDurMs int64,
	callsUsed int,
	snap types.CostLedgerSnapshot,
	warnings []string,
	degradeErr error,
) *transport.ProjectResponse {
	staticConf, staticFacts, staticInf, _ := countImproveSummaryTiers(rep.Items)
	degSummary, degLayers, degWarn := buildAdaptiveDegradedSummary(req, policy, staticDurMs, staticConf, callsUsed, degradeErr)
	degSummary.StaticFactCount = staticFacts
	degSummary.StaticInferredCount = staticInf
	degSummary.Disagreements = rep.ModelDisagreements
	degSummary.Adjudications = rep.PrimaryAdjudications
	allWarns := appendUniqueWarnings([]string(nil), warnings...)
	allWarns = appendUniqueWarnings(allWarns, degWarn)
	kq := rep.KnowledgeQuality
	resp := &transport.ProjectResponse{
		Action:                    req.Action,
		WorkspaceHash:             pol.WorkspaceHash,
		Improvement:               &rep,
		KnowledgeQuality:          &kq,
		SuppressedRecommendations: rep.SuppressedRecommendations,
		ModelReasoning:            degSummary,
		ReasoningTrace:            degLayers,
		Warnings:                  allWarns,
		NextAction:                "Deep improvement model stages skipped or degraded; review static continuous improvement candidates or increase budget/cap.",
	}
	attachKnowledgeCostLedger(resp, snap)
	return resp
}

func stripDeepJSONFence(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "```") {
		if nl := strings.IndexByte(s, '\n'); nl >= 0 {
			s = strings.TrimSpace(s[nl+1:])
			s = strings.TrimSpace(strings.TrimSuffix(s, "```"))
		}
	}
	return s
}

func emptyImproveSummaryStats(items []types.ImprovementItem) *types.DiscoveryRankingSummary {
	return buildDeepImprovementRankingSummary(items, 0)
}
