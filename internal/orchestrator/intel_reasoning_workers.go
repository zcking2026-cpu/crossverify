package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/intel"
	"crossverify/internal/sandbox"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

type modelDiscOutcome struct {
	target               types.ModelConfig
	usedModel            types.ModelConfig
	hadTransientFailover bool
	rawText              string
	merged               intel.DiscoverResult
	addedIDs             []string
	claimRecords         []peerClaimRecord
	claimMap             map[string]peerClaimRecord
	refs                 []string
	outWarnings          []string
	warnings             []string
	err                  error
}

type modelUnderstandOutcome struct {
	target               types.ModelConfig
	usedModel            types.ModelConfig
	hadTransientFailover bool
	rawText              string
	merged               types.ProjectUnderstanding
	addedIDs             []string
	claimRecords         []peerClaimRecord
	claimMap             map[string]peerClaimRecord
	refs                 []string
	outWarnings          []string
	warnings             []string
	err                  error
}

type modelImpactOutcome struct {
	target               types.ModelConfig
	usedModel            types.ModelConfig
	hadTransientFailover bool
	rawText              string
	merged               types.SystemImpactReport
	addedIDs             []string
	claimRecords         []peerClaimRecord
	claimMap             map[string]peerClaimRecord
	refs                 []string
	outWarnings          []string
	warnings             []string
	err                  error
}

func runParallelToolFreeWorkers(
	targets []types.ModelConfig,
	fallbacks []types.ModelConfig,
	runWorker func(idx int, target types.ModelConfig, fbs []types.ModelConfig, candidatesForWorker []types.ModelConfig),
) int64 {
	start := time.Now()
	var wg sync.WaitGroup
	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, target types.ModelConfig) {
			defer wg.Done()
			var fbs []types.ModelConfig
			if len(targets) == 1 {
				fbs = fallbacks
			}
			candidates := append([]types.ModelConfig{target}, fbs...)
			runWorker(idx, target, fbs, candidates)
		}(i, tgt)
	}
	wg.Wait()
	return time.Since(start).Milliseconds()
}

func formatFailureReason(err error) string {
	if errors.Is(err, engine.ErrModelCallCapReached) {
		return "max_model_calls_reached"
	}
	return err.Error()
}

func executePrimaryDiscoveryWorkers(
	ctx context.Context,
	ic *intelCoordinator,
	livePol *config.ResolvedWorkspacePolicy,
	liveSB *sandbox.Sandbox,
	liveDigest string,
	graph *types.ProjectKnowledgeGraph,
	targets []types.ModelConfig,
	fallbacks []types.ModelConfig,
	aliasPrefix string,
	sysPrompt string,
	userPrompt string,
	ledgers requestCostLedgers,
	limiter *requestCallLimiter,
	maxTurns int,
	onProgress engine.ProgressCallback,
	dRes intel.DiscoverResult,
	dOpts intel.DiscoverOptions,
	staticIDs map[string]bool,
) ([]modelDiscOutcome, int64) {
	outcomes := make([]modelDiscOutcome, len(targets))
	durMs := runParallelToolFreeWorkers(targets, fallbacks, func(idx int, target types.ModelConfig, fbs, candidates []types.ModelConfig) {
		var valMu sync.Mutex
		accepted := map[modelTurnKey]intel.DiscoverResult{}
		out, rerr := ic.runSingleToolFreeTarget(ctx, livePol, liveSB, liveDigest, target, fbs, aliasPrefix+target.Alias, sysPrompt, userPrompt, ledgers, limiter, callKindPrimary, maxTurns, onProgress, func(in engine.TurnValidationInput, sendSB *sandbox.Sandbox) engine.TurnValidationResult {
			m, perr := intel.MergeModelDiscovery(dRes, in.RawAssistantText, sendSB, graph, dOpts)
			if perr != nil {
				if in.Turn < in.MaxTurns {
					return engine.TurnValidationResult{
						Accepted:    false,
						RetryPrompt: fmt.Sprintf("Your response could not be parsed as valid discovery JSON (%v). Emit ONLY a single valid JSON object matching the schema now.", perr),
					}
				}
				return engine.TurnValidationResult{FatalErr: fmt.Errorf("parse model discovery output: %w", perr)}
			}
			valMu.Lock()
			accepted[modelTurnKey{candidate: in.CandidateIndex, turn: in.Turn}] = m
			valMu.Unlock()
			return engine.TurnValidationResult{Accepted: true}
		})
		if rerr != nil {
			outcomes[idx] = modelDiscOutcome{target: target, err: rerr}
			return
		}
		valMu.Lock()
		m, ok := accepted[modelTurnKey{candidate: out.WinningCandidateIndex, turn: out.FinalTurn}]
		valMu.Unlock()
		if !ok {
			var perr error
			m, perr = intel.MergeModelDiscovery(dRes, out.RawAssistantText, liveSB, graph, dOpts)
			if perr != nil {
				outcomes[idx] = modelDiscOutcome{target: target, err: fmt.Errorf("merge final model discovery output: %w", perr)}
				return
			}
		}
		allItems := append(append([]types.DiscoveryOpportunity{}, m.Opportunities...), m.EvolutionRisks...)
		claimRecords, claimMap, addedIDs, refs := buildPeerClaimRecords(allItems, staticIDs)
		outcomes[idx] = modelDiscOutcome{
			target:               target,
			usedModel:            effectiveOutcomeModel(target, out),
			hadTransientFailover: hasTransientCandidateFailure(ic.cfg, livePol, target, candidates, out),
			rawText:              out.RawAssistantText,
			merged:               m,
			addedIDs:             addedIDs,
			claimRecords:         claimRecords,
			claimMap:             claimMap,
			refs:                 refs,
			outWarnings:          types.CloneStringSlice(out.Warnings),
			warnings:             appendUniqueWarnings(m.Warnings, out.Warnings...),
		}
	})
	return outcomes, durMs
}

func executePrimaryUnderstandingWorkers(
	ctx context.Context,
	ic *intelCoordinator,
	livePol *config.ResolvedWorkspacePolicy,
	liveSB *sandbox.Sandbox,
	liveDigest string,
	graph *types.ProjectKnowledgeGraph,
	targets []types.ModelConfig,
	fallbacks []types.ModelConfig,
	aliasPrefix string,
	sysPrompt string,
	userPrompt string,
	ledgers requestCostLedgers,
	limiter *requestCallLimiter,
	maxTurns int,
	onProgress engine.ProgressCallback,
	understanding types.ProjectUnderstanding,
	baseIDs map[string]bool,
) ([]modelUnderstandOutcome, int64) {
	outcomes := make([]modelUnderstandOutcome, len(targets))
	durMs := runParallelToolFreeWorkers(targets, fallbacks, func(idx int, target types.ModelConfig, fbs, candidates []types.ModelConfig) {
		baseCopy := types.CloneProjectUnderstanding(understanding)
		var valMu sync.Mutex
		accepted := map[modelTurnKey]types.ProjectUnderstanding{}
		out, rerr := ic.runSingleToolFreeTarget(ctx, livePol, liveSB, liveDigest, target, fbs, aliasPrefix+target.Alias, sysPrompt, userPrompt, ledgers, limiter, callKindPrimary, maxTurns, onProgress, func(in engine.TurnValidationInput, sendSB *sandbox.Sandbox) engine.TurnValidationResult {
			m, perr := intel.MergeModelUnderstanding(baseCopy, in.RawAssistantText, sendSB, graph)
			if perr != nil {
				if in.Turn < in.MaxTurns {
					return engine.TurnValidationResult{
						Accepted:    false,
						RetryPrompt: fmt.Sprintf("Your response could not be parsed as valid ProjectUnderstanding enrichment JSON (%v). Emit ONLY a single valid JSON object matching the schema now.", perr),
					}
				}
				return engine.TurnValidationResult{FatalErr: fmt.Errorf("parse model understanding output: %w", perr)}
			}
			valMu.Lock()
			accepted[modelTurnKey{candidate: in.CandidateIndex, turn: in.Turn}] = m
			valMu.Unlock()
			return engine.TurnValidationResult{Accepted: true}
		})
		if rerr != nil {
			outcomes[idx] = modelUnderstandOutcome{target: target, err: rerr}
			return
		}
		valMu.Lock()
		m, ok := accepted[modelTurnKey{candidate: out.WinningCandidateIndex, turn: out.FinalTurn}]
		valMu.Unlock()
		if !ok {
			var perr error
			m, perr = intel.MergeModelUnderstanding(baseCopy, out.RawAssistantText, liveSB, graph)
			if perr != nil {
				outcomes[idx] = modelUnderstandOutcome{target: target, err: fmt.Errorf("merge final model understanding output: %w", perr)}
				return
			}
		}
		claimRecords, claimMap, addedIDs, refs := buildUnderstandingPeerClaimRecords(m, baseIDs)
		outcomes[idx] = modelUnderstandOutcome{
			target:               target,
			usedModel:            effectiveOutcomeModel(target, out),
			hadTransientFailover: hasTransientCandidateFailure(ic.cfg, livePol, target, candidates, out),
			rawText:              out.RawAssistantText,
			merged:               m,
			addedIDs:             addedIDs,
			claimRecords:         claimRecords,
			claimMap:             claimMap,
			refs:                 refs,
			outWarnings:          types.CloneStringSlice(out.Warnings),
			warnings:             appendUniqueWarnings(m.Warnings, out.Warnings...),
		}
	})
	return outcomes, durMs
}

func executePrimaryImpactWorkers(
	ctx context.Context,
	ic *intelCoordinator,
	livePol *config.ResolvedWorkspacePolicy,
	liveSB *sandbox.Sandbox,
	liveDigest string,
	graph *types.ProjectKnowledgeGraph,
	targets []types.ModelConfig,
	fallbacks []types.ModelConfig,
	aliasPrefix string,
	sysPrompt string,
	userPrompt string,
	ledgers requestCostLedgers,
	limiter *requestCallLimiter,
	maxTurns int,
	onProgress engine.ProgressCallback,
	imp types.SystemImpactReport,
	baseIDs map[string]bool,
) ([]modelImpactOutcome, int64) {
	outcomes := make([]modelImpactOutcome, len(targets))
	durMs := runParallelToolFreeWorkers(targets, fallbacks, func(idx int, target types.ModelConfig, fbs, candidates []types.ModelConfig) {
		baseCopy := types.CloneSystemImpactReport(imp)
		var valMu sync.Mutex
		accepted := map[modelTurnKey]types.SystemImpactReport{}
		out, rerr := ic.runSingleToolFreeTarget(ctx, livePol, liveSB, liveDigest, target, fbs, aliasPrefix+target.Alias, sysPrompt, userPrompt, ledgers, limiter, callKindPrimary, maxTurns, onProgress, func(in engine.TurnValidationInput, sendSB *sandbox.Sandbox) engine.TurnValidationResult {
			m, perr := intel.MergeModelImpact(baseCopy, in.RawAssistantText, sendSB, graph)
			if perr != nil {
				if in.Turn < in.MaxTurns {
					return engine.TurnValidationResult{
						Accepted:    false,
						RetryPrompt: fmt.Sprintf("Your response could not be parsed as valid impact JSON (%v). Emit ONLY a single valid JSON object matching the schema now.", perr),
					}
				}
				return engine.TurnValidationResult{FatalErr: fmt.Errorf("parse model impact output: %w", perr)}
			}
			valMu.Lock()
			accepted[modelTurnKey{candidate: in.CandidateIndex, turn: in.Turn}] = m
			valMu.Unlock()
			return engine.TurnValidationResult{Accepted: true}
		})
		if rerr != nil {
			outcomes[idx] = modelImpactOutcome{target: target, err: rerr}
			return
		}
		valMu.Lock()
		m, ok := accepted[modelTurnKey{candidate: out.WinningCandidateIndex, turn: out.FinalTurn}]
		valMu.Unlock()
		if !ok {
			var perr error
			m, perr = intel.MergeModelImpact(baseCopy, out.RawAssistantText, liveSB, graph)
			if perr != nil {
				outcomes[idx] = modelImpactOutcome{target: target, err: fmt.Errorf("merge final model impact output: %w", perr)}
				return
			}
		}
		claimRecords, claimMap, addedIDs, refs := buildImpactPeerClaimRecords(m, baseIDs)
		outcomes[idx] = modelImpactOutcome{
			target:               target,
			usedModel:            effectiveOutcomeModel(target, out),
			hadTransientFailover: hasTransientCandidateFailure(ic.cfg, livePol, target, candidates, out),
			rawText:              out.RawAssistantText,
			merged:               m,
			addedIDs:             addedIDs,
			claimRecords:         claimRecords,
			claimMap:             claimMap,
			refs:                 refs,
			outWarnings:          types.CloneStringSlice(out.Warnings),
			warnings:             appendUniqueWarnings(m.Warnings, out.Warnings...),
		}
	})
	return outcomes, durMs
}

func buildDiscoveryReasoningMerge(
	liveSB *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	req transport.ProjectRequest,
	hostFamily string,
	noveltyKey string,
	dRes intel.DiscoverResult,
	dOpts intel.DiscoverOptions,
	staticIDs map[string]bool,
	outcomes []modelDiscOutcome,
) (intel.DiscoverResult, *types.ModelReasoningSummary, []string, []modelDiscOutcome) {
	var (
		combinedOpps  []types.DiscoveryOpportunity
		combinedRisks []types.DiscoveryOpportunity
		allWarnings   []string
		analyses      []types.ModelIndependentAnalysis
		succeeded     []modelDiscOutcome
	)
	baseOpps := dRes.PreCapOpportunities
	if len(baseOpps) == 0 {
		baseOpps = dRes.Opportunities
	}
	baseRisks := dRes.PreCapEvolutionRisks
	if len(baseRisks) == 0 {
		baseRisks = dRes.EvolutionRisks
	}
	combinedOpps = append(combinedOpps, baseOpps...)
	combinedRisks = append(combinedRisks, baseRisks...)

	baseStaticPruned := 0
	if dRes.Summary != nil && dRes.Summary.PrunedLowValueCount > 0 {
		baseStaticPruned = dRes.Summary.PrunedLowValueCount
	}
	for _, oc := range outcomes {
		if oc.err != nil {
			if len(outcomes) > 1 {
				allWarnings = appendUniqueWarnings(allWarnings, fmt.Sprintf("independent model %s failed: %v", oc.target.Alias, oc.err))
			}
			continue
		}
		succeeded = append(succeeded, oc)
		oppCandidates := oc.merged.PreCapOpportunities
		if len(oppCandidates) == 0 {
			oppCandidates = oc.merged.Opportunities
		}
		riskCandidates := oc.merged.PreCapEvolutionRisks
		if len(riskCandidates) == 0 {
			riskCandidates = oc.merged.EvolutionRisks
		}
		combinedOpps = append(combinedOpps, oppCandidates...)
		combinedRisks = append(combinedRisks, riskCandidates...)
		allWarnings = appendUniqueWarnings(allWarnings, oc.warnings...)
		used := resolveContributorModel(oc.target, oc.usedModel)
		analyses = append(analyses, types.ModelIndependentAnalysis{
			ModelAlias:       used.Alias,
			ModelFamily:      used.Family,
			AddedItemCount:   len(oc.addedIDs),
			AddedItemIDs:     oc.addedIDs,
			RejectedCount:    oc.merged.RejectedCount - dRes.RejectedCount,
			EvidenceRefsUsed: oc.refs,
		})
	}
	if len(succeeded) == 0 {
		return dRes, nil, allWarnings, nil
	}

	validOpps, _ := intel.ValidateAndRankAllOpportunities(liveSB, graph, combinedOpps)
	prunedOpps, finalPreCapOpps, finalPrunedOppKeys := intel.PruneLowValueOpportunitiesWithPreCap(validOpps, dOpts.MaxOpportunities)
	var validRisks []types.DiscoveryOpportunity
	var finalPreCapRisks []types.DiscoveryOpportunity
	var finalPrunedRiskKeys []string
	if dOpts.IncludeEvolutionRisks {
		validRisks, _ = intel.ValidateAndRankAllOpportunities(liveSB, graph, combinedRisks)
		validRisks, finalPreCapRisks, finalPrunedRiskKeys = intel.PruneLowValueEvolutionRisksWithPreCap(validRisks, dOpts.MaxOpportunities)
	}
	finalRes := dRes
	finalRes.Opportunities = prunedOpps
	finalRes.EvolutionRisks = validRisks
	finalRes.PreCapOpportunities = finalPreCapOpps
	finalRes.PreCapEvolutionRisks = finalPreCapRisks

	survivingKeys := make(map[string]bool, len(finalPreCapOpps)+len(finalPreCapRisks))
	for _, opp := range finalPreCapOpps {
		survivingKeys["opp:"+intel.DiscoveryClaimKey(opp)] = true
	}
	for _, risk := range finalPreCapRisks {
		survivingKeys["risk:"+intel.DiscoveryClaimKey(risk)] = true
	}

	uniquePrunedKeys := make(map[string]bool, len(finalPrunedOppKeys)+len(finalPrunedRiskKeys))
	for _, k := range finalPrunedOppKeys {
		if k != "" && !survivingKeys[k] {
			uniquePrunedKeys[k] = true
		}
	}
	for _, k := range finalPrunedRiskKeys {
		if k != "" && !survivingKeys[k] {
			uniquePrunedKeys[k] = true
		}
	}
	unkeyedModelPruned := 0
	for _, oc := range succeeded {
		if len(oc.merged.ModelPrunedKeys) > 0 {
			for _, k := range oc.merged.ModelPrunedKeys {
				if k != "" && !survivingKeys[k] {
					uniquePrunedKeys[k] = true
				}
			}
		} else if oc.merged.ModelPrunedCount > 0 {
			unkeyedModelPruned += oc.merged.ModelPrunedCount
		}
	}
	var filteredLists [][]types.FilteredOpportunityDecision
	if dRes.Summary != nil && len(dRes.Summary.FilteredOpportunities) > 0 {
		filteredLists = append(filteredLists, dRes.Summary.FilteredOpportunities)
	}
	for _, oc := range succeeded {
		if oc.merged.Summary != nil && len(oc.merged.Summary.FilteredOpportunities) > 0 {
			filteredLists = append(filteredLists, oc.merged.Summary.FilteredOpportunities)
		}
	}
	mergedFiltered := intel.MergeFilteredOpportunityDecisions(filteredLists...)
	finalRes.Summary = intel.BuildDiscoveryRankingSummaryWithFiltered(
		finalRes.Opportunities,
		finalRes.EvolutionRisks,
		baseStaticPruned+len(uniquePrunedKeys)+unkeyedModelPruned,
		mergedFiltered,
	)

	staticCount := 0
	staticFactCount := 0
	staticInferredCount := 0
	modelCount := 0
	for _, o := range append(append([]types.DiscoveryOpportunity{}, finalRes.Opportunities...), finalRes.EvolutionRisks...) {
		if o.SourceKind == "model_inference" || o.SourceKind == "cross_model_synthesized" {
			modelCount++
		} else {
			staticCount++
			if o.EpistemicTier == types.EpistemicConfirmed || o.EpistemicTier == types.EpistemicStronglySupported {
				staticFactCount++
			} else {
				staticInferredCount++
			}
		}
	}
	mode := reasoningModeForAnalyses(analyses)
	depthLabel := string(req.ReasoningDepth)
	if depthLabel == "" {
		depthLabel = string(types.WorkflowDepthStandard)
	}
	summary := &types.ModelReasoningSummary{
		Mode:                 mode,
		TaskType:             req.TaskType,
		HostFamily:           hostFamily,
		ReasoningDepth:       depthLabel,
		NoveltyKey:           noveltyKey,
		StaticConfirmedCount: staticCount,
		StaticFactCount:      staticFactCount,
		StaticInferredCount:  staticInferredCount,
		ModelInferredCount:   modelCount,
		IndependentAnalyses:  analyses,
	}
	return finalRes, summary, allWarnings, succeeded
}

func appendTaskReasoningContext(userPrompt string, req transport.ProjectRequest) string {
	guidance := intel.TaskReasoningFocusGuidance(req.TaskType, req.ReasoningDepth)
	var b strings.Builder
	b.WriteString(guidance)
	if obj := strings.TrimSpace(req.Objective); obj != "" {
		redactedObj, _ := sandbox.RedactSecrets(obj)
		b.WriteString("\nTASK OBJECTIVE: ")
		b.WriteString(redactedObj)
	}
	b.WriteString("\n\n")
	b.WriteString(userPrompt)
	return b.String()
}

func formatDiscoverySynthesisGuidance(staticCount, modelCount, modelNum, rebuttalCount int) string {
	return fmt.Sprintf(
		"Synthesize %d deterministic static signal(s) with %d model-inferred opportunity/risk item(s) across %d model(s) (%d evidence-backed rebuttal note(s)); verify all INFERRED/SPECULATIVE items against source code before creating tasks.",
		staticCount, modelCount, modelNum, rebuttalCount,
	)
}

type understandingClaimTally struct {
	verifiedCount          int
	stronglySupportedCount int
	inferredCount          int
	speculativeCount       int
	staticConfirmedCount   int
	staticFactCount        int
	staticInferredCount    int
	modelInferredCount     int
}

func isModelUnderstandingSourceKind(sourceKind string) bool {
	switch strings.TrimSpace(sourceKind) {
	case "model", "model_inference", "cross_model_synthesized":
		return true
	default:
		return false
	}
}

func tallyUnderstandingClaims(u types.ProjectUnderstanding) understandingClaimTally {
	var t understandingClaimTally
	tallyOne := func(c types.UnderstandingClaim, defaultTier types.EpistemicTier) {
		tier := c.EpistemicTier
		if !tier.IsValid() {
			tier = defaultTier
		}
		switch tier {
		case types.EpistemicConfirmed:
			t.verifiedCount++
		case types.EpistemicStronglySupported:
			t.stronglySupportedCount++
		case types.EpistemicSpeculative:
			t.speculativeCount++
		default:
			t.inferredCount++
		}
		if isModelUnderstandingSourceKind(c.SourceKind) {
			t.modelInferredCount++
			return
		}
		if tier == types.EpistemicConfirmed || tier == types.EpistemicStronglySupported {
			if tier == types.EpistemicConfirmed {
				t.staticConfirmedCount++
			}
			t.staticFactCount++
		} else {
			t.staticInferredCount++
		}
	}
	for _, c := range u.ConfirmedFacts {
		tallyOne(c, types.EpistemicConfirmed)
	}
	for _, c := range u.DocumentedRequirements {
		tallyOne(c, types.EpistemicStronglySupported)
	}
	for _, c := range u.InferredRequirements {
		tallyOne(c, types.EpistemicInferred)
	}
	for _, c := range u.UnverifiedAssumptions {
		tallyOne(c, types.EpistemicSpeculative)
	}
	for _, c := range u.KnownGaps {
		tallyOne(c, types.EpistemicInferred)
	}
	return t
}

func applyUnderstandingTallyToDeveloperSummary(sum *types.EngineeringSummary, t understandingClaimTally) {
	if sum == nil {
		return
	}
	sum.VerifiedCount = t.verifiedCount
	sum.StronglySupportedCount = t.stronglySupportedCount
	sum.InferredCount = t.inferredCount
	sum.SpeculativeCount = t.speculativeCount
}

func buildUnderstandingSummary(
	hostFamily string,
	req transport.ProjectRequest,
	noveltyKey string,
	merged types.ProjectUnderstanding,
	analyses []types.ModelIndependentAnalysis,
	reusedCache bool,
) *types.ModelReasoningSummary {
	mode := reasoningModeForAnalyses(analyses)
	depthLabel := string(req.ReasoningDepth)
	if depthLabel == "" {
		depthLabel = string(types.WorkflowDepthStandard)
	}
	tally := tallyUnderstandingClaims(merged)
	return &types.ModelReasoningSummary{
		Mode:                  mode,
		TaskType:              req.TaskType,
		HostFamily:            hostFamily,
		ReasoningDepth:        depthLabel,
		NoveltyKey:            noveltyKey,
		ReusedCachedSynthesis: reusedCache,
		StaticConfirmedCount:  tally.staticConfirmedCount,
		StaticFactCount:       tally.staticFactCount,
		StaticInferredCount:   tally.staticInferredCount,
		ModelInferredCount:    tally.modelInferredCount,
		IndependentAnalyses:   analyses,
		SynthesisGuidance: fmt.Sprintf(
			"Keep %d static fact(s) authoritative while evaluating %d model-inferred and %d static-inferred claim(s) from %d model(s).",
			tally.staticFactCount, tally.modelInferredCount, tally.staticInferredCount, len(analyses),
		),
	}
}

func buildImpactSummary(
	hostFamily string,
	req transport.ProjectRequest,
	noveltyKey string,
	merged types.SystemImpactReport,
	analyses []types.ModelIndependentAnalysis,
	reusedCache bool,
) *types.ModelReasoningSummary {
	mode := reasoningModeForAnalyses(analyses)
	depthLabel := string(req.ReasoningDepth)
	if depthLabel == "" {
		depthLabel = string(types.WorkflowDepthStandard)
	}
	staticFacts := 0
	staticInferred := 0
	for _, d := range []types.ImpactDimensionDetail{
		merged.RelatedModules, merged.PublicInterfaces, merged.ExistingBehavior,
		merged.DataStructures, merged.Dependencies, merged.AffectedTests,
		merged.Performance, merged.UserExperience, merged.BackwardCompatibility,
	} {
		if d.EpistemicTier == types.EpistemicConfirmed || d.EpistemicTier == types.EpistemicStronglySupported {
			staticFacts++
		} else {
			staticInferred++
		}
	}
	modelInferred := 0
	for _, c := range merged.RequirementConflicts {
		if c.SourceKind == "model_inference" || c.SourceKind == "cross_model_synthesized" {
			modelInferred++
		} else if c.EpistemicTier == types.EpistemicConfirmed || c.EpistemicTier == types.EpistemicStronglySupported {
			staticFacts++
		} else {
			staticInferred++
		}
	}
	for _, s := range merged.SimplificationOpportunities {
		if s.EpistemicTier == types.EpistemicInferred || s.EpistemicTier == types.EpistemicSpeculative {
			modelInferred++
		} else {
			staticFacts++
		}
	}
	return &types.ModelReasoningSummary{
		Mode:                  mode,
		TaskType:              req.TaskType,
		HostFamily:            hostFamily,
		ReasoningDepth:        depthLabel,
		NoveltyKey:            noveltyKey,
		ReusedCachedSynthesis: reusedCache,
		StaticConfirmedCount:  len(merged.TargetPaths),
		StaticFactCount:       staticFacts,
		StaticInferredCount:   staticInferred,
		ModelInferredCount:    modelInferred,
		IndependentAnalyses:   analyses,
		SynthesisGuidance: fmt.Sprintf(
			"Combine static 9-dimension blast-radius facts (%d target path(s), %d static fact(s)) with %d conflict/simplification insight(s) from %d model(s).",
			len(merged.TargetPaths), staticFacts, modelInferred, len(analyses),
		),
	}
}

func effectiveOutcomeModel(scheduled types.ModelConfig, out engine.RoundOutcome) types.ModelConfig {
	if strings.TrimSpace(out.UsedModel.Alias) != "" {
		used := out.UsedModel
		if strings.TrimSpace(used.Family) == "" && used.Alias == scheduled.Alias {
			used.Family = scheduled.Family
		}
		return used
	}
	return scheduled
}

func resolveContributorModel(scheduled, used types.ModelConfig) types.ModelConfig {
	if strings.TrimSpace(used.Alias) != "" {
		return used
	}
	return scheduled
}

func normalizeReasoningFamily(family string) string {
	return config.DetectHostFamily(family, "", "")
}

func reasoningModeForAnalyses(analyses []types.ModelIndependentAnalysis) string {
	if len(analyses) < 2 {
		return "single_model"
	}
	distinctFamilies := make(map[string]bool, len(analyses))
	for _, a := range analyses {
		if fam := normalizeReasoningFamily(a.ModelFamily); fam != "" {
			distinctFamilies[fam] = true
		}
	}
	if len(distinctFamilies) >= 2 {
		return "independent_multi_model"
	}
	return "same_family_multi_model"
}

func buildExecutedModelLayers(
	policy intel.ProjectReasoningPolicy,
	targets []types.ModelConfig,
	succeededAliases []string,
	failedReasons []string,
	primaryDurMs int64,
	rebuttalStatus string,
	rebuttalReason string,
	rebuttalAlias string,
	rebuttalDurMs int64,
	cached bool,
) []types.ReasoningLayerRecord {
	var layers []types.ReasoningLayerRecord
	status := "executed"
	if cached {
		status = "cached"
	}
	if len(succeededAliases) > 0 {
		layers = append(layers, types.ReasoningLayerRecord{
			Layer:      "primary_model",
			Status:     status,
			ModelsUsed: []string{succeededAliases[0]},
			DurationMs: primaryDurMs,
		})
	}
	if len(succeededAliases) >= 2 {
		layers = append(layers, types.ReasoningLayerRecord{
			Layer:      "secondary_model",
			Status:     status,
			ModelsUsed: []string{succeededAliases[1]},
			DurationMs: primaryDurMs,
		})
	} else if policy.MaxModelCalls == 1 && (policy.EffectiveDepth == types.WorkflowDepthDeep || len(targets) < 2) {
		layers = append(layers, types.ReasoningLayerRecord{
			Layer:  "secondary_model",
			Status: "skipped",
			Reason: "max_model_calls_cap",
		})
	} else if len(targets) >= 2 && len(failedReasons) > 0 {
		layers = append(layers, types.ReasoningLayerRecord{
			Layer:  "secondary_model",
			Status: "degraded",
			Reason: failedReasons[0],
		})
	}
	if rebuttalStatus != "" {
		rec := types.ReasoningLayerRecord{
			Layer:      "evidence_rebuttal",
			Status:     rebuttalStatus,
			Reason:     rebuttalReason,
			DurationMs: rebuttalDurMs,
		}
		if rebuttalAlias != "" {
			rec.ModelsUsed = []string{rebuttalAlias}
		}
		layers = append(layers, rec)
	}
	return layers
}
