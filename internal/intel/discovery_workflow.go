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
	if gap.EpistemicTier == types.EpistemicSpeculative {
		return types.DiscoverySpeculativeFutureIdea
	}
	switch gap.Kind {
	case types.WorkflowGapMissingStateTransition:
		if gap.EpistemicTier == types.EpistemicStronglySupported {
			return types.DiscoveryRequiredOmission
		}
		return types.DiscoveryInferredOpportunity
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

func workflowGapBucket(gap types.BusinessWorkflowGap, cls types.DiscoveryClassification) types.RecommendationBucket {
	if gap.EpistemicTier == types.EpistemicSpeculative || cls == types.DiscoverySpeculativeFutureIdea {
		return types.BucketSpeculativeIdea
	}
	if cls == types.DiscoveryConfirmedDefect || cls == types.DiscoveryRequiredOmission {
		return types.BucketMandatoryCorrection
	}
	return types.BucketValuableImprovement
}

func workflowGapRichFields(gap types.BusinessWorkflowGap, safeRefs []string) (problem, impactScope, whyWorth, verification string, alternatives, sideEffects []string) {
	entityLabel := strings.TrimSpace(gap.Entity)
	scopeTargets := strings.Join(safeRefs, ", ")
	if entityLabel != "" {
		impactScope = fmt.Sprintf("Business workflow lifecycle for entity %s (%s)", entityLabel, scopeTargets)
	} else {
		impactScope = fmt.Sprintf("Business workflow execution at %s", scopeTargets)
	}
	if gap.WorkflowID != "" {
		impactScope += fmt.Sprintf(" [workflow=%s]", gap.WorkflowID)
	}

	problem = strings.TrimSpace(gap.Title)
	if len(gap.BoundaryCrossings) > 0 {
		problem += fmt.Sprintf(" (boundaries: %s)", strings.Join(gap.BoundaryCrossings, ", "))
	}

	switch gap.Kind {
	case types.WorkflowGapMissingStateTransition:
		whyWorth = "Declared recovery or terminal lifecycle states without reachable transition paths can strand workflows in non-recoverable states during cancellations or failures."
		alternatives = []string{
			"Add explicit guarded state-transition handlers for each declared recovery/terminal state",
			"Remove obsolete or unimplemented enum states if those lifecycle transitions are handled externally",
		}
		sideEffects = []string{
			"Requires audit of persisted records or downstream consumers expecting the added/removed state values",
			"Transition handlers may need concurrency or authorization checks before mutating terminal states",
		}
		verification = "Add unit tests exercising every valid and invalid state transition path and asserting the recovery state becomes reachable cleanly."

	case types.WorkflowGapIncompleteFailureHandling:
		whyWorth = "Silently ignoring errors or mutating domain state before unguarded fallible calls masks failures, corrupts workflow invariants, and complicates incident recovery."
		alternatives = []string{
			"Check and return/propagate errors cleanly with wrapped context or compensating rollback",
			"Defer persistent state updates until downstream fallible I/O completes, or emit durable outbox tasks",
		}
		sideEffects = []string{
			"Propagating errors alters caller control flow and requires callers to handle failure paths",
			"Compensating rollbacks introduce extra cleanup operations that must remain idempotent",
		}
		verification = "Add failure-injection tests forcing the underlying write/call to fail and asserting error propagation and clean state preservation."

	case types.WorkflowGapInconsistentBusinessRule:
		whyWorth = "Bypassing status preconditions in an unguarded mutator undermines domain invariants enforced elsewhere and enables invalid state jumps."
		alternatives = []string{
			"Extract a shared status-transition validator/guard called consistently by every mutating entrypoint",
			"Enforce the allowed state transitions at the repository/SQL update conditional WHERE clause",
		}
		sideEffects = []string{
			"Strict guards may reject legacy callers or admin flows that previously relied on forced state transitions",
			"Conditional persistence updates require callers to inspect affected-row counts cleanly",
		}
		verification = "Add negative transition tests invoking the unguarded entrypoint with invalid source states and confirming invariant rejection."

	case types.WorkflowGapMissingIdempotency:
		whyWorth = "Retried client or webhook requests against mutating checkout/payment workflows without deduplication can trigger duplicate charges, orders, or state writes."
		alternatives = []string{
			"Accept an Idempotency-Key / request_id persisted under a unique constraint before executing mutations",
			"Use conditional upserts keyed on a deterministic client-supplied operation identifier",
		}
		sideEffects = []string{
			"Requires storage schema updates, key retention/TTL policy, and payload-mismatch conflict handling",
			"Increases pre-write lookup overhead slightly on hot mutating endpoints",
		}
		verification = "Add replay tests issuing duplicate requests with identical keys under simulated retry/timeout conditions and asserting single execution."

	case types.WorkflowGapPartialTransactionFailure:
		whyWorth = "Performing multiple ungrouped writes or external calls leaves partial state committed if an intermediate step fails, causing split-brain inconsistencies."
		alternatives = []string{
			"Execute local storage writes inside a single atomic transaction (BeginTx/WithTx) with deferred rollback",
			"Move external calls outside the DB transaction using a transactional outbox and idempotent worker/saga compensation",
		}
		sideEffects = []string{
			"Holding DB transactions open across network I/O increases lock contention and tail latency",
			"Outbox/saga choreography adds eventual-consistency complexity and background worker monitoring",
		}
		verification = "Add integration tests injecting failure at step 2 and verifying step 1 is rolled back or compensated with zero partial artifacts."

	case types.WorkflowGapRetryRecoveryGap:
		whyWorth = "Outbound network/service calls lacking explicit timeouts and bounded retry/recovery policies can hang worker goroutines or fail transiently under brief upstream blips."
		alternatives = []string{
			"Configure explicit request/client timeouts (context.WithTimeout or http.Client{Timeout}) paired with bounded exponential backoff retries",
			"Route external dispatches through an asynchronous job queue with dead-letter recovery for non-idempotent endpoints",
		}
		sideEffects = []string{
			"Retries without idempotency keys or tight budgets can amplify load against degraded downstream services",
			"Strict client timeouts must exceed normal p99 upstream latency to avoid spurious cancellations",
		}
		verification = "Add httptest/mock-server tests simulating slow responses and transient 5xx failures, verifying bounded deadline cancellation and retry recovery."

	case types.WorkflowGapOperationRaceCondition:
		whyWorth = "Concurrent read-modify-write sequences without locks, optimistic version checks, or transactions risk lost updates on balances, counters, or quotas."
		alternatives = []string{
			"Guard updates with optimistic concurrency control (expected_version CAS check) or atomic SQL conditional increments",
			"Wrap the read-modify-write sequence in a row-locked transaction (SELECT ... FOR UPDATE) or scoped mutex",
		}
		sideEffects = []string{
			"Row locking reduces throughput under hot-key contention; CAS updates require conflict-retry handling in callers",
			"Adding version columns requires a schema migration across existing records",
		}
		verification = "Add concurrent go test -race stress tests running parallel updates on the same entity and asserting conservation of totals and zero lost updates."

	default:
		whyWorth = fmt.Sprintf("Business workflow gap (%s) risks inconsistent domain state, lost operations, or partial failure.", gap.Kind)
		alternatives = []string{
			"Enforce explicit boundary checks, error handling, and idempotent state transitions around the workflow step",
			"Document and test compensating recovery when external boundaries fail",
		}
		sideEffects = []string{
			"Additional guards or validation may require updating test fixtures and caller error handling",
		}
		verification = "Add targeted regression tests covering normal and failure paths across the workflow boundary."
	}
	return redactText(problem), redactText(impactScope), redactText(whyWorth), redactText(verification), alternatives, sideEffects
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

		// INV-13 & F-001: preserve epistemic tier bounds and never boost absence-derived gaps to CONFIRMED.
		tier := gap.EpistemicTier
		if !tier.IsValid() {
			tier = types.EpistemicInferred
		}
		isAbsenceDerived := gap.Kind != types.WorkflowGapIncompleteFailureHandling || strings.Contains(gap.ID, ":mut:")
		if isAbsenceDerived && tier == types.EpistemicConfirmed {
			tier = types.EpistemicStronglySupported
		}
		boundedGap := gap
		boundedGap.EpistemicTier = tier

		cls := workflowGapClassification(boundedGap)
		bucket := workflowGapBucket(boundedGap, cls)
		actionTier := ActionTierForRecommendationBucket(bucket)
		userVal, engImpact, implCost, techRisk, conf := workflowGapScores(boundedGap)
		fix := strings.TrimSpace(gap.RecommendedFix)
		if fix == "" {
			fix = "Address the workflow gap and add regression tests covering the failure/transition path."
		}
		affectedWF := "Business workflow execution"
		if gap.Entity != "" {
			affectedWF = fmt.Sprintf("Business workflow lifecycle for entity %s", gap.Entity)
		}
		problem, impactScope, whyWorth, verification, alternatives, sideEffects := workflowGapRichFields(boundedGap, safeRefs)

		out = append(out, types.DiscoveryOpportunity{
			ID:                      fmt.Sprintf("disc:workflow:%s:%s", gap.Kind, types.SHA256Hex([]byte(gap.ID))[:10]),
			Title:                   gap.Title,
			Perspective:             persp,
			Classification:          cls,
			ActionTier:              actionTier,
			Bucket:                  bucket,
			SourceKind:              "static_analysis",
			EpistemicTier:           tier,
			WhatIsMissing:           gap.Title,
			WhyItMatters:            whyWorth,
			Problem:                 problem,
			ImpactScope:             impactScope,
			WhyWorthHandling:        whyWorth,
			AffectedWorkflow:        affectedWF,
			EvidenceRefs:            safeRefs,
			ConsequenceIfUnresolved: "Concurrent requests, transient faults, or unguarded state changes can leave business entities in an inconsistent state.",
			RecommendedSolution:     fix,
			Alternatives:            alternatives,
			EstimatedCost:           "Low-Medium (0.5-1 day including failure-mode and state-transition tests).",
			ExpectedBenefit:         "Strengthens end-to-end business workflow correctness, failure recovery, and auditability.",
			PotentialSideEffects:    sideEffects,
			VerificationMethod:      verification,
			Assumptions:             types.CloneStringSlice(gap.Uncertainties),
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
