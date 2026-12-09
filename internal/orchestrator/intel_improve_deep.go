package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"sort"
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

const (
	deepImproveMaxModelSuggestions = 12
	deepImproveMaxDisagreements    = 12
	deepImproveMaxAdjudications    = 24
	deepImproveMaxSuggestedTasks   = 8
)

// -----------------------------------------------------------------------------
// Opt-In Deep Improvement Mode Orchestration (F-011, F-015)
// -----------------------------------------------------------------------------

func (ic *intelCoordinator) runDeepImprovementMode(
	ctx context.Context,
	pol *config.ResolvedWorkspacePolicy,
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	csi crossSessionIntelligence,
	staticRep types.ImprovementReport,
	req transport.ProjectRequest,
	modeRes ImproveModeResolution,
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
		if req.DeepMode || modeRes.ExplicitDeep {
			effDepth = types.WorkflowDepthDeep
		} else {
			effDepth = types.WorkflowDepthStandard
		}
	}
	triggerMode := strings.TrimSpace(modeRes.TriggerMode)
	if triggerMode == "" {
		triggerMode = "explicit_model"
		if !req.DeepMode && !req.UseModel && req.AdaptiveReasoning != nil && *req.AdaptiveReasoning {
			triggerMode = "adaptive"
		}
	}
	policy := intel.ProjectReasoningPolicy{
		ShouldUseModel:  true,
		TriggerMode:     triggerMode,
		EffectiveDepth:  effDepth,
		TargetCount:     2,
		AllowRebuttal:   true,
		MaxModelCalls:   req.MaxModelCalls,
		MaxTurnsPerCall: 2,
		AllowDegrade:    req.DeepMode || modeRes.ExplicitDeep || triggerMode == "adaptive" || triggerMode == "operator_default",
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
		return ic.finalizeDeepDegradedResponse(pol, liveSB, req, rep, policy, staticDurMs, 0, types.CostLedgerSnapshot{}, warnings, rerr), nil
	}
	if len(targets) == 0 {
		noModelErr := errors.New("no eligible models configured for deep improvement mode")
		if !policy.AllowDegrade {
			return nil, noModelErr
		}
		rep := staticRep
		rep.DeepModeExecuted = false
		rep.DeepModeStages = buildSkippedDeepStages("failed", noModelErr.Error(), "", "", false)
		return ic.finalizeDeepDegradedResponse(pol, liveSB, req, rep, policy, staticDurMs, 0, types.CostLedgerSnapshot{}, warnings, noModelErr), nil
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
			return ic.finalizeDeepDegradedResponse(pol, liveSB, req, rep, policy, staticDurMs, 0, preSnap, warnings, perr), nil
		}
		if !policy.AllowDegrade || ctx.Err() != nil {
			return nil, perr
		}
		rep := staticRep
		rep.DeepModeExecuted = false
		rep.DeepModeStages = buildSkippedDeepStages("failed", perr.Error(), targets[0].Alias, normalizeReasoningFamily(targets[0].Family), false)
		return ic.finalizeDeepDegradedResponse(pol, liveSB, req, rep, policy, staticDurMs, 0, preSnap, warnings, perr), nil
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
		firstBudgetErr    error
		firstStageErr     error
	)

	// Keep track of all valid known proposal/item IDs and canonical content signatures for
	// strict F-015 claim-locality & collision-free ProposalID validation across Stages 1-4 & merge.
	knownProposals := map[string]types.DiscoveryOpportunity{}
	proposalSigToID := map[string]string{}
	for _, it := range staticRep.Items {
		opp := discoveryOppFromImprovementItem(it)
		knownProposals[it.ID] = opp
		if sig := canonicalDeepProposalSignature(opp); sig != "" {
			proposalSigToID[sig] = it.ID
		}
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
		registeredPrimary := make([]types.DiscoveryOpportunity, 0, len(pParsedOpps))
		for _, opp := range pParsedOpps {
			if canonOpp, added := registerCanonicalProposal(opp, usedPrimary.Alias, "primary", knownProposals, proposalAuthorByID, proposalSigToID); added {
				registeredPrimary = append(registeredPrimary, canonOpp)
			}
		}
		primaryProposals = registeredPrimary
		allModelProposals = append(allModelProposals, registeredPrimary...)
		executedStages++
		stages = append(stages, types.DeepImproveStageStatus{
			Stage:         "primary_analysis",
			Status:        "executed",
			ModelAlias:    usedPrimary.Alias,
			ModelFamily:   normalizeReasoningFamily(usedPrimary.Family),
			ItemsProduced: len(registeredPrimary),
		})
		analyses = append(analyses, buildIndependentAnalysisRecord(usedPrimary, registeredPrimary, pRejected))
		modelLayers = append(modelLayers, types.ReasoningLayerRecord{
			Layer:      "primary_analysis",
			Status:     "executed",
			ModelsUsed: []string{usedPrimary.Alias},
			DurationMs: primaryDurMs,
		})
	} else {
		stStatus, stReason := classifyDeepStageError(pErr)
		if (errors.Is(pErr, engine.ErrCostBudgetExceeded) || errors.Is(pErr, engine.ErrProviderBillingBoundViolated)) && firstBudgetErr == nil {
			firstBudgetErr = pErr
		}
		if firstStageErr == nil {
			firstStageErr = pErr
		}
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
			registeredPeer := make([]types.DiscoveryOpportunity, 0, len(peerParsedOpps))
			for _, opp := range peerParsedOpps {
				if canonOpp, added := registerCanonicalProposal(opp, usedPeer.Alias, "peer", knownProposals, proposalAuthorByID, proposalSigToID); added {
					registeredPeer = append(registeredPeer, canonOpp)
				}
			}
			peerProposals = registeredPeer
			allModelProposals = append(allModelProposals, registeredPeer...)
			executedStages++
			peerExecuted = true
			peerDistinctValid = distinctReasoningFamilies(usedPrimary, usedPeer)
			peerStageStatus = "executed"
			stages = append(stages, types.DeepImproveStageStatus{
				Stage:         "peer_analysis",
				Status:        "executed",
				ModelAlias:    usedPeer.Alias,
				ModelFamily:   normalizeReasoningFamily(usedPeer.Family),
				ItemsProduced: len(registeredPeer),
			})
			analyses = append(analyses, buildIndependentAnalysisRecord(usedPeer, registeredPeer, peerRejected))
			modelLayers = append(modelLayers, types.ReasoningLayerRecord{
				Layer:      "peer_analysis",
				Status:     "executed",
				ModelsUsed: []string{usedPeer.Alias},
				DurationMs: peerDurMs,
			})
		} else {
			stStatus, stReason := classifyDeepStageError(peerErr)
			if (errors.Is(peerErr, engine.ErrCostBudgetExceeded) || errors.Is(peerErr, engine.ErrProviderBillingBoundViolated)) && firstBudgetErr == nil {
				firstBudgetErr = peerErr
			}
			if firstStageErr == nil {
				firstStageErr = peerErr
			}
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
			usedPrimary, usedPeer, primaryProposals, peerProposals, knownProposals, proposalAuthorByID, proposalSigToID,
		)
		warnings = appendUniqueWarnings(warnings, discResult.warnings...)
		allModelProposals = append(allModelProposals, discResult.refined...)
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
			if (errors.Is(adjErr, engine.ErrCostBudgetExceeded) || errors.Is(adjErr, engine.ErrProviderBillingBoundViolated)) && firstBudgetErr == nil {
				firstBudgetErr = adjErr
			}
			if firstStageErr == nil {
				firstStageErr = adjErr
			}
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
	excludedModelProposalIDs := make(map[string]bool)
	adjudicationBucketOverride := make(map[string]types.RecommendationBucket)
	var adjudicatedFiltered []types.FilteredOpportunityDecision
	for _, adj := range adjudications {
		switch adj.Disposition {
		case "rejected", "deferred":
			excludedModelProposalIDs[adj.ProposalID] = true
			title := strings.TrimSpace(adj.Title)
			bucket := types.NormalizeRecommendationBucket(string(adj.Bucket))
			var simplerAlt string
			var overlapRefs []string
			if prop, ok := knownProposals[adj.ProposalID]; ok {
				if title == "" {
					title = strings.TrimSpace(prop.Title)
				}
				if bucket == "" {
					bucket = types.NormalizeRecommendationBucket(string(prop.Bucket))
				}
				simplerAlt = strings.TrimSpace(prop.SimplerAlternative)
				overlapRefs = types.CloneStringSlice(prop.OverlappingCapabilityRefs)
			}
			if title == "" {
				title = adj.ProposalID
			}
			adjudicatedFiltered = append(adjudicatedFiltered, types.FilteredOpportunityDecision{
				ID:                 adj.ProposalID,
				Title:              title,
				Bucket:             bucket,
				Disposition:        adj.Disposition,
				ReasonCodes:        []string{"primary_adjudication_" + adj.Disposition},
				Rationale:          strings.TrimSpace(adj.Rationale),
				SimplerAlternative: simplerAlt,
				OverlappingRefs:    overlapRefs,
			})
		case "accepted", "refined":
			if normB := types.NormalizeRecommendationBucket(string(adj.Bucket)); normB != "" {
				adjudicationBucketOverride[adj.ProposalID] = normB
			}
		}
	}

	modelItems := make([]types.ImprovementItem, 0, len(allModelProposals))
	seenModelID := make(map[string]bool, len(allModelProposals))
	for _, opp := range allModelProposals {
		if excludedModelProposalIDs[opp.ID] || seenModelID[opp.ID] {
			continue
		}
		seenModelID[opp.ID] = true
		if b, ok := adjudicationBucketOverride[opp.ID]; ok {
			opp.Bucket = b
			opp.ActionTier = intel.ActionTierForRecommendationBucket(b)
		}
		modelItems = append(modelItems, improvementItemFromDeepModelOpp(opp))
	}

	var baseFiltered []types.FilteredOpportunityDecision
	baseFiltered = mergeFilteredOpportunityDecisions(baseFiltered, staticRep.FilteredOpportunities)
	if staticRep.RankingSummary != nil {
		baseFiltered = mergeFilteredOpportunityDecisions(baseFiltered, staticRep.RankingSummary.FilteredOpportunities)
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
	mergedFiltered := mergeFilteredOpportunityDecisions(baseFiltered, finalRep.FilteredOpportunities)
	if finalRep.RankingSummary != nil {
		mergedFiltered = mergeFilteredOpportunityDecisions(mergedFiltered, finalRep.RankingSummary.FilteredOpportunities)
	}
	mergedFiltered = mergeFilteredOpportunityDecisions(mergedFiltered, adjudicatedFiltered)
	finalRep.FilteredOpportunities = mergedFiltered
	if finalRep.RankingSummary != nil && len(mergedFiltered) > 0 {
		finalRep.RankingSummary.FilteredOpportunities = mergeFilteredOpportunityDecisions(nil, mergedFiltered)
	}
	applyDecisionFeedbackToDirectImproveItems(&finalRep, csi.rejectionMemory, csi.acceptedMemory)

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
		degradeErr := deriveDeepDegradeError(stages, firstBudgetErr, firstStageErr)
		return ic.finalizeDeepDegradedResponse(pol, liveSB, req, finalRep, policy, staticDurMs, limiter.Used(), snap, warnings, degradeErr), nil
	}
	ic.persistImprovementOpportunityIndex(livePol, liveSB, finalRep, knownProposals)

	staticConfCount, staticFactCount, staticInfCount, modelInfCount := countImproveSummaryTiers(finalRep.Items)
	summary := intel.SummarizeGraph(graph)
	kq := finalRep.KnowledgeQuality
	mode := reasoningModeForAnalyses(analyses)
	allLayers := prependStaticReasoningLayer(staticDurMs, modelLayers)

	mr := &types.ModelReasoningSummary{
		Mode:                 mode,
		TriggerMode:          policy.TriggerMode,
		TaskType:             req.TaskType,
		HostFamily:           hostFamily,
		ReasoningDepth:       string(policy.EffectiveDepth),
		CallsUsed:            limiter.Used(),
		MaxModelCalls:        req.MaxModelCalls,
		StaticConfirmedCount: staticConfCount,
		StaticFactCount:      staticFactCount,
		StaticInferredCount:  staticInfCount,
		ModelInferredCount:   modelInfCount,
		IndependentAnalyses:  analyses,
		Disagreements:        disagreements,
		Adjudications:        adjudications,
		ExecutedLayers:       types.CloneReasoningLayerRecords(allLayers),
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
	proposalSigToID map[string]string,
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
		if canonOpp, added := registerCanonicalProposal(r, peerModel.Alias, "refined_r1", knownProposals, proposalAuthorByID, proposalSigToID); added {
			out.refined = append(out.refined, canonOpp)
		}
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
					if canonOpp, added := registerCanonicalProposal(r, primaryModel.Alias, "refined_r2", knownProposals, proposalAuthorByID, proposalSigToID); added {
						out.refined = append(out.refined, canonOpp)
					}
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
	sb *sandbox.Sandbox,
	req transport.ProjectRequest,
	rep types.ImprovementReport,
	policy intel.ProjectReasoningPolicy,
	staticDurMs int64,
	callsUsed int,
	snap types.CostLedgerSnapshot,
	warnings []string,
	degradeErr error,
) *transport.ProjectResponse {
	_ = sb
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

func canonicalDeepProposalSignature(opp types.DiscoveryOpportunity) string {
	title := strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(opp.Title))), " ")
	sol := strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(opp.RecommendedSolution))), " ")
	refs := make([]string, 0, len(opp.EvidenceRefs))
	for _, r := range opp.EvidenceRefs {
		if p := intel.ParseCitationPath(r); p != "" {
			refs = append(refs, strings.ToLower(strings.TrimPrefix(path.Clean(filepath.ToSlash(p)), "./")))
		}
	}
	sort.Strings(refs)
	if title == "" && sol == "" && len(refs) == 0 {
		return ""
	}
	return title + "\x00" + strings.Join(refs, ",") + "\x00" + sol
}

// registerCanonicalProposal enforces collision-free canonical ProposalIDs across Stages 1-4 & merge:
//   - Collapses exact content-signature duplicates cleanly (returns false).
//   - Preserves opp.ID verbatim when unused.
//   - Assigns a deterministic suffixed ID (<id>:<stageTag> or <id>:<stageTag>_N) when a distinct
//     proposal reuses an already registered ID so neither proposal is silently overwritten or dropped.
func registerCanonicalProposal(
	opp types.DiscoveryOpportunity,
	authorAlias string,
	stageTag string,
	knownProposals map[string]types.DiscoveryOpportunity,
	proposalAuthorByID map[string]string,
	sigToID map[string]string,
) (types.DiscoveryOpportunity, bool) {
	opp.ID = strings.TrimSpace(opp.ID)
	if opp.ID == "" {
		return opp, false
	}
	sig := canonicalDeepProposalSignature(opp)
	if sig != "" && sigToID != nil {
		if _, dup := sigToID[sig]; dup {
			return opp, false
		}
	}
	if _, exists := knownProposals[opp.ID]; exists {
		tag := strings.TrimSpace(stageTag)
		if tag == "" {
			tag = "alt"
		}
		base := opp.ID + ":" + tag
		cand := base
		for n := 2; ; n++ {
			if _, taken := knownProposals[cand]; !taken {
				break
			}
			cand = fmt.Sprintf("%s_%d", base, n)
		}
		opp.ID = cand
	}
	knownProposals[opp.ID] = opp
	if authorAlias != "" && proposalAuthorByID != nil {
		proposalAuthorByID[opp.ID] = authorAlias
	}
	if sig != "" && sigToID != nil {
		sigToID[sig] = opp.ID
	}
	return opp, true
}

func mergeFilteredOpportunityDecisions(base, added []types.FilteredOpportunityDecision) []types.FilteredOpportunityDecision {
	if len(base) == 0 && len(added) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(base)+len(added))
	out := make([]types.FilteredOpportunityDecision, 0, len(base)+len(added))
	appendOne := func(f types.FilteredOpportunityDecision) {
		f.ID = strings.TrimSpace(f.ID)
		f.Disposition = strings.ToLower(strings.TrimSpace(f.Disposition))
		if f.ID == "" && strings.TrimSpace(f.Title) == "" {
			return
		}
		key := f.ID + "|" + f.Disposition + "|" + strings.ToLower(strings.TrimSpace(f.Title))
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, types.CloneFilteredOpportunityDecision(f))
	}
	for _, f := range base {
		appendOne(f)
	}
	for _, f := range added {
		appendOne(f)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// applyDecisionFeedbackToDirectImproveItems applies verified historical rejection and acceptance
// memory across all ImprovementReport items (including direct cross-session items such as
// repeated_defect, regressed_or_rolled_back_task, unfinished_task, stale_decision, and trend
// items) so unchanged rejected recommendations remain suppressed until live code, contracts,
// or requirements actually change.
func applyDecisionFeedbackToDirectImproveItems(
	rep *types.ImprovementReport,
	rejections []types.RejectionMemoryEntry,
	acceptances []types.AcceptedMemoryEntry,
) {
	if rep == nil || len(rep.Items) == 0 || (len(rejections) == 0 && len(acceptances) == 0) {
		return
	}
	opps := make([]types.DiscoveryOpportunity, len(rep.Items))
	for i, it := range rep.Items {
		opps[i] = discoveryOppFromImprovementItem(it)
	}
	keptOpps, newlySuppressed := intel.ApplyDecisionFeedback(opps, rejections, acceptances)
	if len(newlySuppressed) > 0 {
		rep.SuppressedRecommendations = mergeDeepSuppressedRecommendations(rep.SuppressedRecommendations, newlySuppressed)
	}
	keptByID := make(map[string]types.DiscoveryOpportunity, len(keptOpps))
	for _, ko := range keptOpps {
		keptByID[ko.ID] = ko
	}
	filteredItems := make([]types.ImprovementItem, 0, len(keptOpps))
	for _, it := range rep.Items {
		ko, ok := keptByID[it.ID]
		if !ok {
			continue
		}
		if ko.ReconsiderationJustified && !it.ReconsiderationJustified {
			it.ReconsiderationJustified = true
			it.ReconsiderationReason = ko.ReconsiderationReason
		}
		filteredItems = append(filteredItems, it)
	}
	removed := len(filteredItems) != len(rep.Items)
	rep.Items = filteredItems
	if !removed {
		return
	}
	pruned := 0
	var existingFiltered []types.FilteredOpportunityDecision
	if rep.RankingSummary != nil {
		pruned = rep.RankingSummary.PrunedLowValueCount
		existingFiltered = rep.RankingSummary.FilteredOpportunities
	}
	mergedFiltered := mergeFilteredOpportunityDecisions(rep.FilteredOpportunities, existingFiltered)
	rep.RankingSummary = buildDirectImproveRankingSummary(filteredItems, pruned, mergedFiltered)
	rep.SuggestedTasks = rebuildSuggestedTasksFromImproveItems(filteredItems)
}

func buildDirectImproveRankingSummary(items []types.ImprovementItem, prunedLowValue int, filtered []types.FilteredOpportunityDecision) *types.DiscoveryRankingSummary {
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

func rebuildSuggestedTasksFromImproveItems(items []types.ImprovementItem) []types.SuggestedImprovementTask {
	var suggested []types.SuggestedImprovementTask
	for _, it := range items {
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
	return suggested
}

func deriveDeepDegradeError(stages []types.DeepImproveStageStatus, firstBudgetErr, firstStageErr error) error {
	if firstBudgetErr != nil {
		return firstBudgetErr
	}
	if firstStageErr != nil {
		return firstStageErr
	}
	for _, st := range stages {
		if st.Status == "skipped_budget" {
			if strings.TrimSpace(st.Reason) != "" {
				return fmt.Errorf("%w: %s", engine.ErrCostBudgetExceeded, st.Reason)
			}
			return engine.ErrCostBudgetExceeded
		}
	}
	for _, st := range stages {
		if st.Status == "failed" && strings.TrimSpace(st.Reason) != "" {
			return errors.New(st.Reason)
		}
	}
	return errors.New("all deep improvement stages failed or skipped")
}
