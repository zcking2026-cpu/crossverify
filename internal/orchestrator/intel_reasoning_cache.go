package orchestrator

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/intel"
	"crossverify/internal/sandbox"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

type cachedModelOutput struct {
	target   types.ModelConfig
	rawText  string
	warnings []string
}

type cachedReasoningEntry struct {
	createdAt     time.Time
	modelOutputs  []cachedModelOutput
	rebuttalAlias string
	rebuttalRaw   string
	rebuttalWarns []string
	extraWarnings []string
}

func cloneCachedReasoningEntry(src cachedReasoningEntry) cachedReasoningEntry {
	dst := cachedReasoningEntry{
		createdAt:     src.createdAt,
		rebuttalAlias: src.rebuttalAlias,
		rebuttalRaw:   src.rebuttalRaw,
		rebuttalWarns: types.CloneStringSlice(src.rebuttalWarns),
		extraWarnings: types.CloneStringSlice(src.extraWarnings),
	}
	if src.modelOutputs != nil {
		dst.modelOutputs = make([]cachedModelOutput, len(src.modelOutputs))
		for i, mo := range src.modelOutputs {
			dst.modelOutputs[i] = cachedModelOutput{
				target:   mo.target,
				rawText:  mo.rawText,
				warnings: types.CloneStringSlice(mo.warnings),
			}
		}
	}
	return dst
}

func validateCachedContributors(entry cachedReasoningEntry, allowed map[string]bool) bool {
	if len(entry.modelOutputs) == 0 || len(allowed) == 0 {
		return false
	}
	for _, mo := range entry.modelOutputs {
		alias := strings.ToLower(strings.TrimSpace(mo.target.Alias))
		if alias == "" || !allowed[alias] {
			return false
		}
	}
	rebAlias := strings.ToLower(strings.TrimSpace(entry.rebuttalAlias))
	if strings.TrimSpace(entry.rebuttalRaw) != "" || rebAlias != "" {
		if rebAlias == "" || !allowed[rebAlias] {
			return false
		}
	}
	return true
}

func (ic *intelCoordinator) getCachedReasoning(key string, allowedAliases map[string]bool) (cachedReasoningEntry, bool) {
	if ic == nil || key == "" {
		return cachedReasoningEntry{}, false
	}
	ic.cacheMu.Lock()
	defer ic.cacheMu.Unlock()
	if ic.reasoningCache == nil {
		return cachedReasoningEntry{}, false
	}
	ent, ok := ic.reasoningCache[key]
	if !ok {
		return cachedReasoningEntry{}, false
	}
	if !validateCachedContributors(ent, allowedAliases) {
		return cachedReasoningEntry{}, false
	}
	return cloneCachedReasoningEntry(ent), true
}

func (ic *intelCoordinator) putCachedReasoning(key string, entry cachedReasoningEntry) {
	if ic == nil || key == "" {
		return
	}
	ic.cacheMu.Lock()
	defer ic.cacheMu.Unlock()
	if ic.reasoningCache == nil {
		ic.reasoningCache = make(map[string]cachedReasoningEntry)
	}
	if len(ic.reasoningCache) >= maxReasoningCacheEntries {
		// Evict oldest entry deterministically.
		var oldestKey string
		var oldestTime time.Time
		for k, v := range ic.reasoningCache {
			if oldestKey == "" || v.createdAt.Before(oldestTime) || (v.createdAt.Equal(oldestTime) && k < oldestKey) {
				oldestKey = k
				oldestTime = v.createdAt
			}
		}
		if oldestKey != "" {
			delete(ic.reasoningCache, oldestKey)
		}
	}
	entry.createdAt = time.Now().UTC()
	ic.reasoningCache[key] = cloneCachedReasoningEntry(entry)
}

func computeGraphFilesDigest(g *types.ProjectKnowledgeGraph) string {
	if g == nil || len(g.Files) == 0 {
		return ""
	}
	paths := make([]string, 0, len(g.Files))
	for p := range g.Files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	h := sha256.New()
	for _, p := range paths {
		fs := g.Files[p]
		_, _ = fmt.Fprintf(h, "%d:%s|%s|%t|%t\n", len(p), p, fs.ContentSHA256, fs.ContentDigestVerified, fs.Stale)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func computeDiscoveryStaticDigest(dRes intel.DiscoverResult) string {
	raw, err := json.Marshal(dRes)
	if err != nil {
		return ""
	}
	return types.SHA256Hex(raw)
}

func computeUnderstandingStaticDigest(u types.ProjectUnderstanding) string {
	cp := types.CloneProjectUnderstanding(u)
	cp.GeneratedAt = time.Time{}
	raw, err := json.Marshal(cp)
	if err != nil {
		return ""
	}
	return types.SHA256Hex(raw)
}

func computeImpactStaticDigest(imp types.SystemImpactReport) string {
	cp := types.CloneSystemImpactReport(imp)
	cp.GeneratedAt = time.Time{}
	raw, err := json.Marshal(cp)
	if err != nil {
		return ""
	}
	return types.SHA256Hex(raw)
}

// detectLiveWorkspaceDrift verifies that graph matches live workspace contents on disk and is
// complete/non-hint-only so stale or drifted workspaces never read from or write to the novelty cache.
func detectLiveWorkspaceDrift(liveSB *sandbox.Sandbox, graph *types.ProjectKnowledgeGraph, maxFiles int) bool {
	if liveSB == nil || graph == nil {
		return true
	}
	if graph.DenyPolicyDigest != liveSB.DenyPolicyDigest() {
		return true
	}
	if graph.HintOnly || !graph.Complete || !graph.AuthoritativeEnumeration {
		return true
	}
	_, closureValid, inventoryDrifted, stalePaths, _ := intel.RevalidateExhaustiveScope(liveSB, graph, nil, maxFiles)
	return !closureValid || inventoryDrifted || len(stalePaths) > 0
}

func isCandidatePermittedByEgress(cfg *config.Config, livePol *config.ResolvedWorkspacePolicy, m types.ModelConfig) bool {
	if livePol == nil || cfg == nil {
		return true
	}
	prov, ok := cfg.Providers[m.Provider]
	if !ok {
		return true
	}
	return engine.CheckEgressPolicy(&livePol.EgressPolicy, m.Provider, prov.Type, prov.BaseURL) == nil
}

// workerPermittedFallbacks returns ordered failover candidates permitted by live
// egress policy when single-target reasoning is scheduled.
func workerPermittedFallbacks(cfg *config.Config, livePol *config.ResolvedWorkspacePolicy, targets, fallbacks []types.ModelConfig) []types.ModelConfig {
	if len(targets) != 1 || len(fallbacks) == 0 {
		return nil
	}
	out := make([]types.ModelConfig, 0, len(fallbacks))
	for _, fb := range fallbacks {
		if isCandidatePermittedByEgress(cfg, livePol, fb) {
			out = append(out, fb)
		}
	}
	return out
}

// buildRoleCandidateChains encodes each worker role's ordered scheduled primary
// alias followed by its ordered permitted fallback aliases.
func buildRoleCandidateChains(cfg *config.Config, livePol *config.ResolvedWorkspacePolicy, targets, fallbacks []types.ModelConfig) [][]string {
	permittedFBs := workerPermittedFallbacks(cfg, livePol, targets, fallbacks)
	chains := make([][]string, len(targets))
	for i, tgt := range targets {
		chain := []string{strings.TrimSpace(tgt.Alias)}
		if len(targets) == 1 {
			for _, fb := range permittedFBs {
				if alias := strings.TrimSpace(fb.Alias); alias != "" {
					chain = append(chain, alias)
				}
			}
		}
		chains[i] = chain
	}
	return chains
}

// allowedReasoningCandidateAliases returns the set of lowercased candidate aliases
// allowed for the current request (scheduled targets plus permitted worker fallbacks).
func allowedReasoningCandidateAliases(cfg *config.Config, livePol *config.ResolvedWorkspacePolicy, targets, fallbacks []types.ModelConfig) map[string]bool {
	allowed := make(map[string]bool, len(targets)+len(fallbacks))
	for _, tgt := range targets {
		if isCandidatePermittedByEgress(cfg, livePol, tgt) {
			if alias := strings.ToLower(strings.TrimSpace(tgt.Alias)); alias != "" {
				allowed[alias] = true
			}
		}
	}
	for _, fb := range workerPermittedFallbacks(cfg, livePol, targets, fallbacks) {
		if alias := strings.ToLower(strings.TrimSpace(fb.Alias)); alias != "" {
			allowed[alias] = true
		}
	}
	return allowed
}

func computeReasoningNoveltyKey(
	pol *config.ResolvedWorkspacePolicy,
	g *types.ProjectKnowledgeGraph,
	req transport.ProjectRequest,
	hostFamily string,
	roleCandidateChains [][]string,
	staticDigest string,
) string {
	focus := slices.Clone(req.FocusPaths)
	sort.Strings(focus)
	targets := slices.Clone(req.TargetPaths)
	sort.Strings(targets)
	persps := slices.Clone(req.Perspectives)
	sort.Strings(persps)
	chainsJSON, _ := json.Marshal(roleCandidateChains)

	includeEvo := req.IncludeEvolutionRisks == nil || *req.IncludeEvolutionRisks
	var gen int64
	var snapDigest, denyDigest, filesDigest string
	if g != nil {
		gen = g.Generation
		snapDigest = g.SourceSnapshotDigest
		denyDigest = g.DenyPolicyDigest
		filesDigest = computeGraphFilesDigest(g)
	}
	wsHash := ""
	egressKey := ""
	if pol != nil {
		wsHash = pol.WorkspaceHash
		ap := slices.Clone(pol.EgressPolicy.AllowedProviders)
		sort.Strings(ap)
		ah := slices.Clone(pol.EgressPolicy.AllowedHosts)
		sort.Strings(ah)
		egressKey = fmt.Sprintf("local=%t;prov=%s;host=%s", pol.EgressPolicy.LocalOnly, strings.Join(ap, ","), strings.Join(ah, ","))
	}
	payload := fmt.Sprintf(
		"v6|act=%s|ws=%s|gen=%d|snap=%s|files=%s|static=%s|deny=%s|egress=%s|host=%s|task=%s|obj=%s|depth=%s|models=%s|focus=%s|targets=%s|change=%s|persps=%s|evo=%t|maxOpp=%d|maxDepth=%d|maxCalls=%d",
		req.Action,
		wsHash,
		gen,
		snapDigest,
		filesDigest,
		staticDigest,
		denyDigest,
		egressKey,
		strings.ToLower(strings.TrimSpace(hostFamily)),
		string(req.TaskType),
		strings.TrimSpace(req.Objective),
		string(req.ReasoningDepth),
		string(chainsJSON),
		strings.Join(focus, ","),
		strings.Join(targets, ","),
		strings.TrimSpace(req.ProposedChange),
		strings.Join(persps, ","),
		includeEvo,
		req.MaxOpportunities,
		req.MaxDepth,
		req.MaxModelCalls,
	)
	return types.SHA256Hex([]byte(payload))[:24]
}

func isIntentionalReasoningSkipReason(reason string) bool {
	switch strings.TrimSpace(reason) {
	case "max_model_calls_cap",
		"no_novel_claims",
		"single_model_depth",
		"secondary_disabled",
		"local_only_no_secondary",
		"disabled_by_caller",
		"legacy_static_default",
		"no_task_context",
		"task_type_static_sufficient":
		return true
	default:
		return false
	}
}

func isDeterministicEgressAttemptFailure(
	cfg *config.Config,
	livePol *config.ResolvedWorkspacePolicy,
	candidates []types.ModelConfig,
	att types.AttemptTelemetry,
) bool {
	if !strings.Contains(att.Error, engine.ErrEgressPolicyDenied.Error()) {
		return false
	}
	alias := strings.TrimSpace(att.ModelAlias)
	if alias == "" {
		return false
	}
	for _, cand := range candidates {
		if strings.EqualFold(strings.TrimSpace(cand.Alias), alias) {
			return !isCandidatePermittedByEgress(cfg, livePol, cand)
		}
	}
	return false
}

// hasTransientCandidateFailure reports whether a successful round relied on failover
// after a non-egress (transient) candidate failure, so transient outages do not poison
// the novelty cache with fallback outputs.
func hasTransientCandidateFailure(
	cfg *config.Config,
	livePol *config.ResolvedWorkspacePolicy,
	scheduled types.ModelConfig,
	candidates []types.ModelConfig,
	out engine.RoundOutcome,
) bool {
	sawFailedAttempt := false
	for _, att := range out.Attempts {
		if !att.Succeeded {
			sawFailedAttempt = true
			if !isDeterministicEgressAttemptFailure(cfg, livePol, candidates, att) {
				return true
			}
		}
	}
	used := effectiveOutcomeModel(scheduled, out)
	failedOver := out.WinningCandidateIndex > 0 ||
		(strings.TrimSpace(used.Alias) != "" && !strings.EqualFold(strings.TrimSpace(used.Alias), strings.TrimSpace(scheduled.Alias)))
	if failedOver && !sawFailedAttempt && isCandidatePermittedByEgress(cfg, livePol, scheduled) {
		return true
	}
	return false
}

func shouldCacheReasoningSynthesis(workspaceDrifted bool, firstErr error, hadTransientFailover bool, summary *types.ModelReasoningSummary) bool {
	if workspaceDrifted || firstErr != nil || hadTransientFailover || summary == nil || summary.Degraded {
		return false
	}
	for _, layer := range summary.ExecutedLayers {
		switch layer.Status {
		case "degraded":
			return false
		case "skipped":
			if !isIntentionalReasoningSkipReason(layer.Reason) {
				return false
			}
		}
	}
	return true
}

func buildReplayedExecutedLayers(
	policy intel.ProjectReasoningPolicy,
	targets []types.ModelConfig,
	replayedSummary *types.ModelReasoningSummary,
	cached cachedReasoningEntry,
) []types.ReasoningLayerRecord {
	var aliases []string
	if replayedSummary != nil {
		aliases = make([]string, len(replayedSummary.IndependentAnalyses))
		for i, a := range replayedSummary.IndependentAnalyses {
			aliases[i] = a.ModelAlias
		}
	}
	rebStatus := ""
	rebReason := ""
	if cached.rebuttalRaw != "" {
		rebStatus = "cached"
		if replayedSummary != nil && len(replayedSummary.Rebuttals) == 0 {
			rebReason = "no_novel_rebuttals"
		}
	} else if !policy.AllowRebuttal && policy.MaxModelCalls > 0 && policy.MaxModelCalls <= 2 &&
		(policy.EffectiveDepth == types.WorkflowDepthDeep || len(aliases) >= 2 || policy.TargetCount >= 2) {
		rebStatus = "skipped"
		rebReason = "max_model_calls_cap"
	} else if replayedSummary != nil && replayedSummary.RebuttalStoppedNoNovel && len(aliases) >= 2 {
		rebStatus = "skipped"
		rebReason = "no_novel_claims"
	}
	return buildExecutedModelLayers(policy, targets, aliases, nil, 0, rebStatus, rebReason, cached.rebuttalAlias, 0, true)
}

func replayCachedDiscovery(
	liveSB *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	req transport.ProjectRequest,
	hostFamily string,
	noveltyKey string,
	dRes intel.DiscoverResult,
	dOpts intel.DiscoverOptions,
	staticIDs map[string]bool,
	cached cachedReasoningEntry,
) (intel.DiscoverResult, *types.ModelReasoningSummary, []string, bool) {
	if len(cached.modelOutputs) == 0 {
		return dRes, nil, nil, false
	}
	outcomes := make([]modelDiscOutcome, len(cached.modelOutputs))
	for i, mo := range cached.modelOutputs {
		m, perr := intel.MergeModelDiscovery(dRes, mo.rawText, liveSB, graph, dOpts)
		if perr != nil {
			return dRes, nil, nil, false
		}
		allItems := append(append([]types.DiscoveryOpportunity{}, m.Opportunities...), m.EvolutionRisks...)
		claimRecords, claimMap, addedIDs, refs := buildPeerClaimRecords(allItems, staticIDs)
		outcomes[i] = modelDiscOutcome{
			target:       mo.target,
			rawText:      mo.rawText,
			merged:       m,
			addedIDs:     addedIDs,
			claimRecords: claimRecords,
			claimMap:     claimMap,
			refs:         refs,
			warnings:     appendUniqueWarnings(m.Warnings, mo.warnings...),
		}
	}
	finalRes, summary, allWarnings, succeeded := buildDiscoveryReasoningMerge(liveSB, graph, req, hostFamily, noveltyKey, dRes, dOpts, staticIDs, outcomes)
	if summary == nil {
		return dRes, nil, nil, false
	}
	allWarnings = appendUniqueWarnings(allWarnings, cached.extraWarnings...)

	var rebuttals []types.ModelRebuttalNote
	stoppedNoNovelty := false
	if len(succeeded) >= 2 && distinctReasoningFamilies(resolveContributorModel(succeeded[0].target, succeeded[0].usedModel), resolveContributorModel(succeeded[1].target, succeeded[1].usedModel)) && len(succeeded[0].claimRecords) > 0 && !slices.Equal(succeeded[0].addedIDs, succeeded[1].addedIDs) {
		if strings.TrimSpace(cached.rebuttalRaw) != "" {
			rebuttals, _ = parseAndValidateRebuttals(cached.rebuttalRaw, cached.rebuttalAlias, liveSB, graph, succeeded[0].claimMap)
			allWarnings = appendUniqueWarnings(allWarnings, cached.rebuttalWarns...)
		}
		if len(rebuttals) == 0 {
			stoppedNoNovelty = true
		}
	} else if len(succeeded) >= 2 {
		stoppedNoNovelty = true
	}

	summary.ReusedCachedSynthesis = true
	summary.Rebuttals = rebuttals
	summary.RebuttalStoppedNoNovel = stoppedNoNovelty
	summary.SynthesisGuidance = formatDiscoverySynthesisGuidance(summary.StaticConfirmedCount, summary.ModelInferredCount, len(succeeded), len(rebuttals))
	return finalRes, summary, allWarnings, true
}

func replayCachedUnderstanding(
	liveSB *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	req transport.ProjectRequest,
	hostFamily string,
	noveltyKey string,
	understanding types.ProjectUnderstanding,
	cached cachedReasoningEntry,
) (types.ProjectUnderstanding, *types.ModelReasoningSummary, []string, bool) {
	if len(cached.modelOutputs) == 0 {
		return understanding, nil, nil, false
	}
	baseIDs := collectUnderstandingBaseIDs(understanding)
	merged := types.CloneProjectUnderstanding(understanding)
	var analyses []types.ModelIndependentAnalysis
	var allWarnings []string
	var firstClaimMap map[string]peerClaimRecord
	for i, mo := range cached.modelOutputs {
		nextMerged, perr := intel.MergeModelUnderstanding(merged, mo.rawText, liveSB, graph)
		if perr != nil {
			return understanding, nil, nil, false
		}
		_, claimMap, addedIDs, refs := buildUnderstandingPeerClaimRecords(nextMerged, baseIDs)
		if i == 0 {
			firstClaimMap = claimMap
		}
		addedCount := (len(nextMerged.InferredRequirements) - len(merged.InferredRequirements)) +
			(len(nextMerged.KnownGaps) - len(merged.KnownGaps)) +
			(len(nextMerged.UnverifiedAssumptions) - len(merged.UnverifiedAssumptions))
		merged = nextMerged
		allWarnings = appendUniqueWarnings(allWarnings, merged.Warnings...)
		allWarnings = appendUniqueWarnings(allWarnings, mo.warnings...)
		analyses = append(analyses, types.ModelIndependentAnalysis{
			ModelAlias:       mo.target.Alias,
			ModelFamily:      mo.target.Family,
			AddedItemCount:   addedCount,
			AddedItemIDs:     addedIDs,
			EvidenceRefsUsed: refs,
		})
	}
	allWarnings = appendUniqueWarnings(allWarnings, cached.extraWarnings...)
	summary := buildUnderstandingSummary(hostFamily, req, noveltyKey, merged, analyses, true)
	if cached.rebuttalRaw != "" && len(firstClaimMap) > 0 {
		rebuttals, _ := parseAndValidateRebuttals(cached.rebuttalRaw, cached.rebuttalAlias, liveSB, graph, firstClaimMap)
		summary.Rebuttals = rebuttals
		allWarnings = appendUniqueWarnings(allWarnings, cached.rebuttalWarns...)
		if len(rebuttals) == 0 {
			summary.RebuttalStoppedNoNovel = true
		}
	} else if len(analyses) >= 2 {
		summary.RebuttalStoppedNoNovel = true
	}
	return merged, summary, allWarnings, true
}

func replayCachedImpact(
	liveSB *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	req transport.ProjectRequest,
	hostFamily string,
	noveltyKey string,
	imp types.SystemImpactReport,
	cached cachedReasoningEntry,
) (types.SystemImpactReport, *types.ModelReasoningSummary, []string, bool) {
	if len(cached.modelOutputs) == 0 {
		return imp, nil, nil, false
	}
	baseIDs := collectImpactBaseIDs(imp)
	merged := types.CloneSystemImpactReport(imp)
	var analyses []types.ModelIndependentAnalysis
	var allWarnings []string
	var firstClaimMap map[string]peerClaimRecord
	for i, mo := range cached.modelOutputs {
		nextMerged, perr := intel.MergeModelImpact(merged, mo.rawText, liveSB, graph)
		if perr != nil {
			return imp, nil, nil, false
		}
		_, claimMap, addedIDs, refs := buildImpactPeerClaimRecords(nextMerged, baseIDs)
		if i == 0 {
			firstClaimMap = claimMap
		}
		addedCount := (len(nextMerged.RequirementConflicts) - len(merged.RequirementConflicts)) +
			(len(nextMerged.SimplificationOpportunities) - len(merged.SimplificationOpportunities))
		merged = nextMerged
		allWarnings = appendUniqueWarnings(allWarnings, merged.Warnings...)
		allWarnings = appendUniqueWarnings(allWarnings, mo.warnings...)
		analyses = append(analyses, types.ModelIndependentAnalysis{
			ModelAlias:       mo.target.Alias,
			ModelFamily:      mo.target.Family,
			AddedItemCount:   addedCount,
			AddedItemIDs:     addedIDs,
			EvidenceRefsUsed: refs,
		})
	}
	allWarnings = appendUniqueWarnings(allWarnings, cached.extraWarnings...)
	summary := buildImpactSummary(hostFamily, req, noveltyKey, merged, analyses, true)
	if cached.rebuttalRaw != "" && len(firstClaimMap) > 0 {
		rebuttals, _ := parseAndValidateRebuttals(cached.rebuttalRaw, cached.rebuttalAlias, liveSB, graph, firstClaimMap)
		summary.Rebuttals = rebuttals
		allWarnings = appendUniqueWarnings(allWarnings, cached.rebuttalWarns...)
		if len(rebuttals) == 0 {
			summary.RebuttalStoppedNoNovel = true
		}
	} else if len(analyses) >= 2 {
		summary.RebuttalStoppedNoNovel = true
	}
	return merged, summary, allWarnings, true
}
