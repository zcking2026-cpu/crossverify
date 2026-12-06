package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/intel"
	"crossverify/internal/pathutil"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

const (
	maxReasoningCacheEntries = 64
	maxIndependentModels     = 2
	maxRebuttalNotes         = 8
)

type cachedReasoningEntry struct {
	createdAt     time.Time
	understanding *types.ProjectUnderstanding
	opportunities []types.DiscoveryOpportunity
	evolutionRisk []types.DiscoveryOpportunity
	impact        *types.SystemImpactReport
	reasoning     *types.ModelReasoningSummary
	warnings      []string
}

func cloneCachedReasoningEntry(src cachedReasoningEntry) cachedReasoningEntry {
	dst := cachedReasoningEntry{
		createdAt: src.createdAt,
		reasoning: types.CloneModelReasoningSummary(src.reasoning),
		warnings:  types.CloneStringSlice(src.warnings),
	}
	if src.understanding != nil {
		cp := types.CloneProjectUnderstanding(*src.understanding)
		dst.understanding = &cp
	}
	if src.opportunities != nil {
		dst.opportunities = make([]types.DiscoveryOpportunity, len(src.opportunities))
		for i, o := range src.opportunities {
			dst.opportunities[i] = types.CloneDiscoveryOpportunity(o)
		}
	}
	if src.evolutionRisk != nil {
		dst.evolutionRisk = make([]types.DiscoveryOpportunity, len(src.evolutionRisk))
		for i, o := range src.evolutionRisk {
			dst.evolutionRisk[i] = types.CloneDiscoveryOpportunity(o)
		}
	}
	if src.impact != nil {
		cp := types.CloneSystemImpactReport(*src.impact)
		dst.impact = &cp
	}
	return dst
}

func (ic *intelCoordinator) getCachedReasoning(key string) (cachedReasoningEntry, bool) {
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

func computeReasoningNoveltyKey(
	pol *config.ResolvedWorkspacePolicy,
	g *types.ProjectKnowledgeGraph,
	req transport.ProjectRequest,
	hostFamily string,
	selectedAliases []string,
) string {
	focus := slices.Clone(req.FocusPaths)
	sort.Strings(focus)
	targets := slices.Clone(req.TargetPaths)
	sort.Strings(targets)
	persps := slices.Clone(req.Perspectives)
	sort.Strings(persps)
	aliases := slices.Clone(selectedAliases)
	sort.Strings(aliases)

	includeEvo := req.IncludeEvolutionRisks == nil || *req.IncludeEvolutionRisks
	var gen int64
	var snapDigest, denyDigest string
	if g != nil {
		gen = g.Generation
		snapDigest = g.SourceSnapshotDigest
		denyDigest = g.DenyPolicyDigest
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
		"v2|act=%s|ws=%s|gen=%d|snap=%s|deny=%s|egress=%s|host=%s|depth=%s|models=%s|focus=%s|targets=%s|change=%s|persps=%s|evo=%t|maxOpp=%d|maxDepth=%d",
		req.Action,
		wsHash,
		gen,
		snapDigest,
		denyDigest,
		egressKey,
		strings.ToLower(strings.TrimSpace(hostFamily)),
		string(req.ReasoningDepth),
		strings.Join(aliases, ","),
		strings.Join(focus, ","),
		strings.Join(targets, ","),
		strings.TrimSpace(req.ProposedChange),
		strings.Join(persps, ","),
		includeEvo,
		req.MaxOpportunities,
		req.MaxDepth,
	)
	return types.SHA256Hex([]byte(payload))[:24]
}

// verifyReasoningPreflight enforces context cancellation, live egress policy across candidate
// providers, and durable budget limits BEFORE consulting the novelty cache so policy/budget
// restrictions can NEVER be bypassed via cached model syntheses.
func (ic *intelCoordinator) verifyReasoningPreflight(
	ctx context.Context,
	livePol *config.ResolvedWorkspacePolicy,
	req transport.ProjectRequest,
	targets []types.ModelConfig,
	fallbacks []types.ModelConfig,
) (types.CostLedgerSnapshot, bool, error) {
	if err := ctx.Err(); err != nil {
		return types.CostLedgerSnapshot{}, false, err
	}
	// Verify at least one candidate model is allowed under the live EgressPolicy.
	if livePol != nil && ic.cfg != nil && len(targets) > 0 {
		candidates := append([]types.ModelConfig(nil), targets...)
		if len(targets) == 1 && len(fallbacks) > 0 {
			candidates = append(candidates, fallbacks...)
		}
		var firstEgressErr error
		allowedAny := false
		for _, m := range candidates {
			prov, ok := ic.cfg.Providers[m.Provider]
			if !ok {
				allowedAny = true
				break
			}
			if eerr := engine.CheckEgressPolicy(&livePol.EgressPolicy, m.Provider, prov.Type, prov.BaseURL); eerr != nil {
				if firstEgressErr == nil {
					firstEgressErr = eerr
				}
				continue
			}
			allowedAny = true
			break
		}
		if !allowedAny && firstEgressErr != nil {
			return types.CostLedgerSnapshot{}, false, firstEgressErr
		}
	}
	snap, serr := ic.knowledge.BudgetSnapshot(livePol.WorkspaceHash)
	if serr != nil {
		return types.CostLedgerSnapshot{}, false, nil
	}
	if snap.BoundViolated {
		return snap, false, nil
	}
	if req.CostBudgetUSD > 0 && (snap.SpentUSD+snap.ReservedUSD+snap.UncertainUSD) >= req.CostBudgetUSD {
		return snap, false, nil
	}
	return snap, true, nil
}

// resolveReasoningModels reuses config.SelectReviewers and DetectHostFamily to pick
// 1 cross-family model for standard reasoning, or up to 2 distinct independent models
// when multi-model deep reasoning or explicit multiple models are requested.
func (ic *intelCoordinator) resolveReasoningModels(
	req transport.ProjectRequest,
	hostClientName string,
) (targets []types.ModelConfig, fallbacks []types.ModelConfig, hostFamily string, err error) {
	if ic.cfg == nil || len(ic.cfg.Models) == 0 {
		return nil, nil, "", errors.New("no models configured in config.yaml for use_model=true")
	}
	hostFamily = config.DetectHostFamily(req.CallerFamily, os.Getenv("CROSSVERIFY_HOST_FAMILY"), hostClientName)
	wantMulti := req.ReasoningDepth == types.WorkflowDepthDeep || len(req.Models) >= 2

	if len(req.Models) > 0 {
		selected, serr := config.SelectReviewers(ic.cfg, config.SelectionRequest{
			Models:          req.Models,
			ReviewerCount:   len(req.Models),
			AllowSameFamily: true,
		})
		if serr != nil {
			return nil, nil, hostFamily, serr
		}
		if len(selected) == 0 {
			return nil, nil, hostFamily, errors.New("no matching model configured for use_model=true")
		}
		if wantMulti && len(selected) >= 2 {
			limit := len(selected)
			if limit > maxIndependentModels {
				limit = maxIndependentModels
			}
			return selected[:limit], selected[limit:], hostFamily, nil
		}
		return selected[:1], selected[1:], hostFamily, nil
	}

	if hostFamily != "" {
		wantCount := 1
		if wantMulti {
			wantCount = maxIndependentModels
		}
		selected, serr := config.SelectReviewers(ic.cfg, config.SelectionRequest{
			HostFamily:    hostFamily,
			ReviewerCount: wantCount,
		})
		if serr == nil && len(selected) > 0 {
			fbs := config.FallbackCandidates(ic.cfg, selected[0], hostFamily, nil, ic.cfg.Defaults.AllowSameFamily, nil)
			return selected, fbs, hostFamily, nil
		}
		if wantCount > 1 {
			// Gracefully degrade to 1 cross-family model when only 1 cross-family model is configured.
			selected1, serr1 := config.SelectReviewers(ic.cfg, config.SelectionRequest{
				HostFamily:    hostFamily,
				ReviewerCount: 1,
			})
			if serr1 == nil && len(selected1) > 0 {
				fbs := config.FallbackCandidates(ic.cfg, selected1[0], hostFamily, nil, ic.cfg.Defaults.AllowSameFamily, nil)
				return selected1, fbs, hostFamily, nil
			}
		}
	}

	if wantMulti && len(ic.cfg.Models) >= 2 {
		// Pick up to 2 models from distinct families if available.
		picked := []types.ModelConfig{ic.cfg.Models[0]}
		seenFam := map[string]bool{strings.ToLower(ic.cfg.Models[0].Family): true}
		for _, m := range ic.cfg.Models[1:] {
			fam := strings.ToLower(strings.TrimSpace(m.Family))
			if fam != "" && !seenFam[fam] {
				picked = append(picked, m)
				seenFam[fam] = true
				break
			}
		}
		if len(picked) < 2 {
			picked = append(picked, ic.cfg.Models[1])
		}
		return picked, nil, hostFamily, nil
	}

	primary := ic.cfg.Models[0]
	var fbs []types.ModelConfig
	if len(ic.cfg.Models) > 1 {
		fbs = append(fbs, ic.cfg.Models[1:]...)
	}
	return []types.ModelConfig{primary}, fbs, hostFamily, nil
}

func (ic *intelCoordinator) verifyPolicyFreshBeforeReasoning(
	pol *config.ResolvedWorkspacePolicy,
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
) (*config.ResolvedWorkspacePolicy, *sandbox.Sandbox, string, error) {
	livePol, err := config.ResolveWorkspacePolicyStrict(ic.cfg, pol.CanonicalWorkspace)
	if err != nil {
		return nil, nil, "", fmt.Errorf("re-verify workspace policy before model send: %w", err)
	}
	liveSB, err := sandbox.New(filepath.FromSlash(livePol.CanonicalWorkspace), nil, livePol.DenyGlobs)
	if err != nil {
		return nil, nil, "", fmt.Errorf("re-verify workspace sandbox before model send: %w", err)
	}
	liveDigest := liveSB.DenyPolicyDigest()
	if liveDigest != sb.DenyPolicyDigest() || (graph != nil && graph.DenyPolicyDigest != liveDigest) {
		return nil, nil, "", errors.New("workspace deny policy changed before outbound model send; re-sync required")
	}
	return livePol, liveSB, liveDigest, nil
}

func (ic *intelCoordinator) runSingleToolFreeTarget(
	ctx context.Context,
	livePol *config.ResolvedWorkspacePolicy,
	liveSB *sandbox.Sandbox,
	liveDigest string,
	req transport.ProjectRequest,
	target types.ModelConfig,
	fallbacks []types.ModelConfig,
	aliasLabel string,
	sysPrompt string,
	userPrompt string,
	costLedger *engine.CostLedger,
	onProgress engine.ProgressCallback,
	validate func(in engine.TurnValidationInput, sendSB *sandbox.Sandbox) engine.TurnValidationResult,
) (engine.RoundOutcome, error) {
	if err := ctx.Err(); err != nil {
		return engine.RoundOutcome{}, err
	}
	eng, err := resolveReviewerEngine(ic.cfg, ic.engines, target)
	if err != nil {
		return engine.RoundOutcome{}, err
	}
	attemptID, err := session.NewAttemptID()
	if err != nil {
		attemptID = fmt.Sprintf("prj_att_%d", time.Now().UTC().UnixNano())
	}
	egressCopy := livePol.EgressPolicy
	auditLabel := "project:" + livePol.WorkspaceHash
	if len(livePol.WorkspaceHash) > 12 {
		auditLabel = "project:" + livePol.WorkspaceHash[:12]
	}
	return eng.RunRound(ctx, engine.RoundRequest{
		AuditID:         auditLabel,
		AttemptID:       attemptID,
		Round:           1,
		ReviewerAlias:   aliasLabel,
		Target:          target,
		FallbackTargets: fallbacks,
		AllowFailover:   len(fallbacks) > 0,
		Sandbox:         nil,
		SystemPrompt:    sysPrompt,
		UserPrompt:      userPrompt,
		ColdStart:       true,
		DisableTools:    true,
		BeforeSend: func(_ context.Context) error {
			return verifyLiveWorkspacePolicyBeforeSend(ic.cfg, livePol.CanonicalWorkspace, liveDigest, &egressCopy, "")
		},
		MaxTurns:         2,
		SoftContextBytes: ic.cfg.Defaults.SoftContextBytes,
		HardContextBytes: ic.cfg.Defaults.HardContextBytes,
		EgressPolicy:     &egressCopy,
		CostLedger:       costLedger,
		Validator: func(in engine.TurnValidationInput) engine.TurnValidationResult {
			return validate(in, liveSB)
		},
	}, onProgress)
}

type rawRebuttalResponse struct {
	Rebuttals []types.ModelRebuttalNote `json:"rebuttals"`
}

func buildEvidenceRebuttalPrompt(
	action string,
	graph *types.ProjectKnowledgeGraph,
	peerAlias string,
	peerClaims []string,
) (string, string) {
	sys := "You are an independent peer engineering reviewer performing a bounded, tool-free evidence check.\n" +
		"Review the competing model inferences below strictly against the indexed workspace files.\n" +
		"Emit ONLY valid JSON: {\"rebuttals\":[{\"target_id\":\"...\",\"stance\":\"CORROBORATE|CHALLENGE|REFINE\",\"rationale\":\"...\",\"evidence_refs\":[\"path/file.go\"]}]}.\n" +
		"RULES:\n" +
		"1. Cite ONLY exact non-sensitive file paths from Indexed Workspace Files.\n" +
		"2. If you have no new grounded evidence to add, emit {\"rebuttals\":[]}.\n" +
		"3. Never fabricate file paths or claim CONFIRMED without direct workspace evidence.\n"

	var usr strings.Builder
	usr.WriteString(fmt.Sprintf("# Bounded Evidence Rebuttal (%s)\n", action))
	usr.WriteString(fmt.Sprintf("Peer model %s proposed these INFERRED items:\n", peerAlias))
	for _, claim := range peerClaims {
		usr.WriteString("- " + claim + "\n")
	}
	if graph != nil && len(graph.Files) > 0 {
		usr.WriteString("\n## Indexed Workspace Files\n")
		paths := make([]string, 0, len(graph.Files))
		for fp := range graph.Files {
			paths = append(paths, fp)
		}
		sort.Strings(paths)
		if len(paths) > 80 {
			paths = paths[:80]
		}
		for _, fp := range paths {
			usr.WriteString("- " + fp + "\n")
		}
	}
	return sys, usr.String()
}

func parseAndValidateRebuttals(
	raw string,
	reviewerAlias string,
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
) ([]types.ModelRebuttalNote, error) {
	cleaned := strings.TrimSpace(raw)
	if strings.HasPrefix(cleaned, "```") {
		if nl := strings.IndexByte(cleaned, '\n'); nl >= 0 {
			cleaned = strings.TrimSpace(cleaned[nl+1:])
			cleaned = strings.TrimSpace(strings.TrimSuffix(cleaned, "```"))
		}
	}
	dec := json.NewDecoder(strings.NewReader(cleaned))
	var parsed rawRebuttalResponse
	if err := dec.Decode(&parsed); err != nil {
		return nil, err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data after rebuttal JSON")
	}

	var valid []types.ModelRebuttalNote
	seen := map[string]bool{}
	for _, item := range parsed.Rebuttals {
		if len(valid) >= maxRebuttalNotes {
			break
		}
		stance := strings.ToUpper(strings.TrimSpace(item.Stance))
		if stance != "CORROBORATE" && stance != "CHALLENGE" && stance != "REFINE" {
			continue
		}
		targetID := strings.TrimSpace(item.TargetID)
		rationale, _ := sandbox.RedactSecrets(strings.TrimSpace(item.Rationale))
		if targetID == "" || rationale == "" {
			continue
		}
		var safeRefs []string
		for _, ref := range item.EvidenceRefs {
			p := intel.ParseCitationPath(ref)
			if p == "" {
				continue
			}
			_, relSlash, _, err := pathutil.ResolveWorkspacePath(p, sb.Root(), true)
			if err != nil {
				continue
			}
			relNorm := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(relSlash)), "./")
			if sb.IsSensitivePath(relNorm) {
				continue
			}
			if graph != nil {
				if _, exists := graph.Files[relNorm]; !exists {
					continue
				}
			}
			safeRefs = append(safeRefs, relNorm)
		}
		if len(safeRefs) == 0 {
			continue
		}
		sort.Strings(safeRefs)
		key := fmt.Sprintf("%s|%s|%s|%s", reviewerAlias, targetID, stance, strings.Join(safeRefs, ","))
		if seen[key] {
			continue
		}
		seen[key] = true
		valid = append(valid, types.ModelRebuttalNote{
			ReviewerAlias: reviewerAlias,
			TargetID:      targetID,
			Stance:        stance,
			Rationale:     rationale,
			EvidenceRefs:  safeRefs,
			EpistemicTier: types.EpistemicInferred,
		})
	}
	return valid, nil
}

func (ic *intelCoordinator) runDiscoveryModelReasoning(
	ctx context.Context,
	pol *config.ResolvedWorkspacePolicy,
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	req transport.ProjectRequest,
	hostClientName string,
	dRes intel.DiscoverResult,
	dOpts intel.DiscoverOptions,
	onProgress engine.ProgressCallback,
) (intel.DiscoverResult, *types.ModelReasoningSummary, types.CostLedgerSnapshot, []string, error) {
	livePol, liveSB, liveDigest, err := ic.verifyPolicyFreshBeforeReasoning(pol, sb, graph)
	if err != nil {
		return dRes, nil, types.CostLedgerSnapshot{}, nil, err
	}
	targets, fallbacks, hostFamily, err := ic.resolveReasoningModels(req, hostClientName)
	if err != nil {
		return dRes, nil, types.CostLedgerSnapshot{}, nil, err
	}
	selectedAliases := make([]string, len(targets))
	for i, t := range targets {
		selectedAliases[i] = t.Alias
	}
	noveltyKey := computeReasoningNoveltyKey(livePol, graph, req, hostFamily, selectedAliases)

	// Enforce live context, egress policy, and budget bounds BEFORE consulting novelty cache.
	preflightSnap, cacheEligible, preflightErr := ic.verifyReasoningPreflight(ctx, livePol, req, targets, fallbacks)
	if preflightErr != nil {
		return dRes, nil, preflightSnap, nil, preflightErr
	}
	if cacheEligible {
		if cached, ok := ic.getCachedReasoning(noveltyKey); ok && cached.reasoning != nil {
			res := dRes
			res.Opportunities = cached.opportunities
			res.EvolutionRisks = cached.evolutionRisk
			reasonCopy := types.CloneModelReasoningSummary(cached.reasoning)
			reasonCopy.ReusedCachedSynthesis = true
			return res, reasonCopy, preflightSnap, cached.warnings, nil
		}
	}

	costLedger := newWorkspaceCostLedger(ic.knowledge, livePol.WorkspaceHash, livePol.CanonicalWorkspace, req.CostBudgetUSD)
	sysPrompt, userPrompt := intel.BuildDiscoveryModelPrompt(graph, dRes, dOpts)

	staticIDs := map[string]bool{}
	for _, o := range dRes.Opportunities {
		staticIDs[o.ID] = true
	}
	for _, r := range dRes.EvolutionRisks {
		staticIDs[r.ID] = true
	}

	type modelDiscOutcome struct {
		target   types.ModelConfig
		merged   intel.DiscoverResult
		addedIDs []string
		claims   []string
		refs     []string
		warnings []string
		err      error
	}

	outcomes := make([]modelDiscOutcome, len(targets))
	var wg sync.WaitGroup
	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, target types.ModelConfig) {
			defer wg.Done()
			var fbs []types.ModelConfig
			if len(targets) == 1 {
				fbs = fallbacks
			}
			var valMu sync.Mutex
			accepted := map[modelTurnKey]intel.DiscoverResult{}
			out, rerr := ic.runSingleToolFreeTarget(ctx, livePol, liveSB, liveDigest, req, target, fbs, "project-discover-"+target.Alias, sysPrompt, userPrompt, costLedger, onProgress, func(in engine.TurnValidationInput, sendSB *sandbox.Sandbox) engine.TurnValidationResult {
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
			var addedIDs, claims, refs []string
			refSet := map[string]bool{}
			for _, o := range append(append([]types.DiscoveryOpportunity{}, m.Opportunities...), m.EvolutionRisks...) {
				if !staticIDs[o.ID] {
					addedIDs = append(addedIDs, o.ID)
					claims = append(claims, fmt.Sprintf("%s [%s]: %s (%s)", o.ID, o.Perspective, o.Title, strings.Join(o.EvidenceRefs, ", ")))
					for _, rf := range o.EvidenceRefs {
						if !refSet[rf] {
							refSet[rf] = true
							refs = append(refs, rf)
						}
					}
				}
			}
			sort.Strings(addedIDs)
			sort.Strings(refs)
			outcomes[idx] = modelDiscOutcome{
				target:   target,
				merged:   m,
				addedIDs: addedIDs,
				claims:   claims,
				refs:     refs,
				warnings: appendUniqueWarnings(m.Warnings, out.Warnings...),
			}
		}(i, tgt)
	}
	wg.Wait()

	var (
		combinedOpps  []types.DiscoveryOpportunity
		combinedRisks []types.DiscoveryOpportunity
		allWarnings   []string
		analyses      []types.ModelIndependentAnalysis
		succeeded     []modelDiscOutcome
		firstErr      error
	)
	combinedOpps = append(combinedOpps, dRes.Opportunities...)
	combinedRisks = append(combinedRisks, dRes.EvolutionRisks...)

	for _, oc := range outcomes {
		if oc.err != nil {
			if firstErr == nil {
				firstErr = oc.err
			}
			if len(targets) > 1 {
				allWarnings = appendUniqueWarnings(allWarnings, fmt.Sprintf("independent model %s failed: %v", oc.target.Alias, oc.err))
			}
			continue
		}
		succeeded = append(succeeded, oc)
		combinedOpps = append(combinedOpps, oc.merged.Opportunities...)
		combinedRisks = append(combinedRisks, oc.merged.EvolutionRisks...)
		allWarnings = appendUniqueWarnings(allWarnings, oc.warnings...)
		analyses = append(analyses, types.ModelIndependentAnalysis{
			ModelAlias:       oc.target.Alias,
			ModelFamily:      oc.target.Family,
			AddedItemCount:   len(oc.addedIDs),
			AddedItemIDs:     oc.addedIDs,
			RejectedCount:    oc.merged.RejectedCount - dRes.RejectedCount,
			EvidenceRefsUsed: oc.refs,
		})
	}
	if len(succeeded) == 0 {
		return dRes, nil, costLedger.Snapshot(), allWarnings, firstErr
	}

	validOpps, _ := intel.ValidateAndRankOpportunities(liveSB, graph, combinedOpps, dOpts.MaxOpportunities)
	var validRisks []types.DiscoveryOpportunity
	if dOpts.IncludeEvolutionRisks {
		validRisks, _ = intel.ValidateAndRankOpportunities(liveSB, graph, combinedRisks, dOpts.MaxOpportunities)
	}
	finalRes := dRes
	finalRes.Opportunities = validOpps
	finalRes.EvolutionRisks = validRisks

	// Pass 2: Bounded 1-round evidence-based rebuttal when 2 independent models succeeded
	// and produced novel non-identical items.
	var rebuttals []types.ModelRebuttalNote
	stoppedNoNovelty := false
	if len(succeeded) >= 2 && len(succeeded[0].claims) > 0 && !slices.Equal(succeeded[0].addedIDs, succeeded[1].addedIDs) {
		rebSys, rebUsr := buildEvidenceRebuttalPrompt(req.Action, graph, succeeded[0].target.Alias, succeeded[0].claims)
		var parsedReb []types.ModelRebuttalNote
		rebOut, rebErr := ic.runSingleToolFreeTarget(ctx, livePol, liveSB, liveDigest, req, succeeded[1].target, nil, "project-rebut-"+succeeded[1].target.Alias, rebSys, rebUsr, costLedger, onProgress, func(in engine.TurnValidationInput, sendSB *sandbox.Sandbox) engine.TurnValidationResult {
			notes, perr := parseAndValidateRebuttals(in.RawAssistantText, succeeded[1].target.Alias, sendSB, graph)
			if perr != nil {
				if in.Turn < in.MaxTurns {
					return engine.TurnValidationResult{Accepted: false, RetryPrompt: "Emit ONLY valid JSON matching {\"rebuttals\":[...]}."}
				}
				return engine.TurnValidationResult{FatalErr: perr}
			}
			parsedReb = notes
			return engine.TurnValidationResult{Accepted: true}
		})
		if rebErr != nil {
			allWarnings = appendUniqueWarnings(allWarnings, fmt.Sprintf("bounded evidence rebuttal skipped: %v", rebErr))
		} else {
			if len(parsedReb) == 0 {
				parsedReb, _ = parseAndValidateRebuttals(rebOut.RawAssistantText, succeeded[1].target.Alias, liveSB, graph)
			}
			rebuttals = parsedReb
			if len(rebuttals) == 0 {
				stoppedNoNovelty = true
			}
		}
	} else if len(succeeded) >= 2 {
		stoppedNoNovelty = true
	}

	staticCount := 0
	modelCount := 0
	for _, o := range append(append([]types.DiscoveryOpportunity{}, finalRes.Opportunities...), finalRes.EvolutionRisks...) {
		if o.SourceKind == "model_inference" {
			modelCount++
		} else {
			staticCount++
		}
	}
	mode := "single_model"
	if len(succeeded) >= 2 {
		mode = "independent_multi_model"
	}
	depthLabel := string(req.ReasoningDepth)
	if depthLabel == "" {
		depthLabel = string(types.WorkflowDepthStandard)
	}
	summary := &types.ModelReasoningSummary{
		Mode:                   mode,
		HostFamily:             hostFamily,
		ReasoningDepth:         depthLabel,
		NoveltyKey:             noveltyKey,
		StaticConfirmedCount:   staticCount,
		ModelInferredCount:     modelCount,
		IndependentAnalyses:    analyses,
		Rebuttals:              rebuttals,
		RebuttalStoppedNoNovel: stoppedNoNovelty,
		SynthesisGuidance: fmt.Sprintf(
			"Synthesize %d deterministic static signal(s) with %d model-inferred opportunity/risk item(s) across %d model(s) (%d evidence-backed rebuttal note(s)); verify all INFERRED/SPECULATIVE items against source code before creating tasks.",
			staticCount, modelCount, len(succeeded), len(rebuttals),
		),
	}

	ic.putCachedReasoning(noveltyKey, cachedReasoningEntry{
		opportunities: finalRes.Opportunities,
		evolutionRisk: finalRes.EvolutionRisks,
		reasoning:     summary,
		warnings:      allWarnings,
	})
	return finalRes, summary, costLedger.Snapshot(), allWarnings, nil
}

func (ic *intelCoordinator) runUnderstandingModelReasoning(
	ctx context.Context,
	pol *config.ResolvedWorkspacePolicy,
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	req transport.ProjectRequest,
	hostClientName string,
	understanding types.ProjectUnderstanding,
	onProgress engine.ProgressCallback,
) (types.ProjectUnderstanding, *types.ModelReasoningSummary, types.CostLedgerSnapshot, []string, error) {
	livePol, liveSB, liveDigest, err := ic.verifyPolicyFreshBeforeReasoning(pol, sb, graph)
	if err != nil {
		return understanding, nil, types.CostLedgerSnapshot{}, nil, err
	}
	targets, fallbacks, hostFamily, err := ic.resolveReasoningModels(req, hostClientName)
	if err != nil {
		return understanding, nil, types.CostLedgerSnapshot{}, nil, err
	}
	selectedAliases := make([]string, len(targets))
	for i, t := range targets {
		selectedAliases[i] = t.Alias
	}
	noveltyKey := computeReasoningNoveltyKey(livePol, graph, req, hostFamily, selectedAliases)

	preflightSnap, cacheEligible, preflightErr := ic.verifyReasoningPreflight(ctx, livePol, req, targets, fallbacks)
	if preflightErr != nil {
		return understanding, nil, preflightSnap, nil, preflightErr
	}
	if cacheEligible {
		if cached, ok := ic.getCachedReasoning(noveltyKey); ok && cached.understanding != nil && cached.reasoning != nil {
			reasonCopy := types.CloneModelReasoningSummary(cached.reasoning)
			reasonCopy.ReusedCachedSynthesis = true
			return *cached.understanding, reasonCopy, preflightSnap, cached.warnings, nil
		}
	}

	costLedger := newWorkspaceCostLedger(ic.knowledge, livePol.WorkspaceHash, livePol.CanonicalWorkspace, req.CostBudgetUSD)
	sysPrompt, userPrompt := intel.BuildUnderstandingModelPrompt(understanding, graph)

	merged := types.CloneProjectUnderstanding(understanding)
	var analyses []types.ModelIndependentAnalysis
	var allWarnings []string
	var firstErr error
	succeededCount := 0

	for _, tgt := range targets {
		var fbs []types.ModelConfig
		if len(targets) == 1 {
			fbs = fallbacks
		}
		var valMu sync.Mutex
		accepted := map[modelTurnKey]types.ProjectUnderstanding{}
		out, rerr := ic.runSingleToolFreeTarget(ctx, livePol, liveSB, liveDigest, req, tgt, fbs, "project-understand-"+tgt.Alias, sysPrompt, userPrompt, costLedger, onProgress, func(in engine.TurnValidationInput, sendSB *sandbox.Sandbox) engine.TurnValidationResult {
			m, perr := intel.MergeModelUnderstanding(merged, in.RawAssistantText, sendSB, graph)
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
			if firstErr == nil {
				firstErr = rerr
			}
			if len(targets) > 1 {
				allWarnings = appendUniqueWarnings(allWarnings, fmt.Sprintf("independent model %s failed: %v", tgt.Alias, rerr))
				continue
			}
			return understanding, nil, costLedger.Snapshot(), allWarnings, rerr
		}
		valMu.Lock()
		nextMerged, ok := accepted[modelTurnKey{candidate: out.WinningCandidateIndex, turn: out.FinalTurn}]
		valMu.Unlock()
		if !ok {
			var perr error
			nextMerged, perr = intel.MergeModelUnderstanding(merged, out.RawAssistantText, liveSB, graph)
			if perr != nil {
				if len(targets) > 1 {
					allWarnings = appendUniqueWarnings(allWarnings, fmt.Sprintf("merge model %s understanding failed: %v", tgt.Alias, perr))
					continue
				}
				return understanding, nil, costLedger.Snapshot(), allWarnings, fmt.Errorf("merge final model understanding output: %w", perr)
			}
		}
		addedCount := (len(nextMerged.InferredRequirements) - len(merged.InferredRequirements)) +
			(len(nextMerged.KnownGaps) - len(merged.KnownGaps)) +
			(len(nextMerged.UnverifiedAssumptions) - len(merged.UnverifiedAssumptions))
		merged = nextMerged
		allWarnings = appendUniqueWarnings(allWarnings, merged.Warnings...)
		allWarnings = appendUniqueWarnings(allWarnings, out.Warnings...)
		succeededCount++
		analyses = append(analyses, types.ModelIndependentAnalysis{
			ModelAlias:     tgt.Alias,
			ModelFamily:    tgt.Family,
			AddedItemCount: addedCount,
		})
	}
	if succeededCount == 0 {
		return understanding, nil, costLedger.Snapshot(), allWarnings, firstErr
	}

	mode := "single_model"
	if succeededCount >= 2 {
		mode = "independent_multi_model"
	}
	depthLabel := string(req.ReasoningDepth)
	if depthLabel == "" {
		depthLabel = string(types.WorkflowDepthStandard)
	}
	modelInferred := len(merged.InferredRequirements) + len(merged.UnverifiedAssumptions) + len(merged.KnownGaps)
	summary := &types.ModelReasoningSummary{
		Mode:                 mode,
		HostFamily:           hostFamily,
		ReasoningDepth:       depthLabel,
		NoveltyKey:           noveltyKey,
		StaticConfirmedCount: len(merged.ConfirmedFacts),
		ModelInferredCount:   modelInferred,
		IndependentAnalyses:  analyses,
		SynthesisGuidance: fmt.Sprintf(
			"Keep %d static confirmed fact(s) authoritative while evaluating %d inferred requirement/gap/assumption claim(s) from %d model(s).",
			len(merged.ConfirmedFacts), modelInferred, succeededCount,
		),
	}
	mergedCopy := types.CloneProjectUnderstanding(merged)
	ic.putCachedReasoning(noveltyKey, cachedReasoningEntry{
		understanding: &mergedCopy,
		reasoning:     summary,
		warnings:      allWarnings,
	})
	return merged, summary, costLedger.Snapshot(), allWarnings, nil
}

func (ic *intelCoordinator) runImpactModelReasoning(
	ctx context.Context,
	pol *config.ResolvedWorkspacePolicy,
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	req transport.ProjectRequest,
	hostClientName string,
	imp types.SystemImpactReport,
	onProgress engine.ProgressCallback,
) (types.SystemImpactReport, *types.ModelReasoningSummary, types.CostLedgerSnapshot, []string, error) {
	livePol, liveSB, liveDigest, err := ic.verifyPolicyFreshBeforeReasoning(pol, sb, graph)
	if err != nil {
		return imp, nil, types.CostLedgerSnapshot{}, nil, err
	}
	targets, fallbacks, hostFamily, err := ic.resolveReasoningModels(req, hostClientName)
	if err != nil {
		return imp, nil, types.CostLedgerSnapshot{}, nil, err
	}
	selectedAliases := make([]string, len(targets))
	for i, t := range targets {
		selectedAliases[i] = t.Alias
	}
	noveltyKey := computeReasoningNoveltyKey(livePol, graph, req, hostFamily, selectedAliases)

	preflightSnap, cacheEligible, preflightErr := ic.verifyReasoningPreflight(ctx, livePol, req, targets, fallbacks)
	if preflightErr != nil {
		return imp, nil, preflightSnap, nil, preflightErr
	}
	if cacheEligible {
		if cached, ok := ic.getCachedReasoning(noveltyKey); ok && cached.impact != nil && cached.reasoning != nil {
			reasonCopy := types.CloneModelReasoningSummary(cached.reasoning)
			reasonCopy.ReusedCachedSynthesis = true
			return *cached.impact, reasonCopy, preflightSnap, cached.warnings, nil
		}
	}

	costLedger := newWorkspaceCostLedger(ic.knowledge, livePol.WorkspaceHash, livePol.CanonicalWorkspace, req.CostBudgetUSD)
	sysPrompt, userPrompt := intel.BuildImpactModelPrompt(imp, graph)

	merged := types.CloneSystemImpactReport(imp)
	var analyses []types.ModelIndependentAnalysis
	var allWarnings []string
	var firstErr error
	succeededCount := 0

	for _, tgt := range targets {
		var fbs []types.ModelConfig
		if len(targets) == 1 {
			fbs = fallbacks
		}
		var valMu sync.Mutex
		accepted := map[modelTurnKey]types.SystemImpactReport{}
		out, rerr := ic.runSingleToolFreeTarget(ctx, livePol, liveSB, liveDigest, req, tgt, fbs, "project-impact-"+tgt.Alias, sysPrompt, userPrompt, costLedger, onProgress, func(in engine.TurnValidationInput, sendSB *sandbox.Sandbox) engine.TurnValidationResult {
			m, perr := intel.MergeModelImpact(merged, in.RawAssistantText, sendSB, graph)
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
			if firstErr == nil {
				firstErr = rerr
			}
			if len(targets) > 1 {
				allWarnings = appendUniqueWarnings(allWarnings, fmt.Sprintf("independent model %s failed: %v", tgt.Alias, rerr))
				continue
			}
			return imp, nil, costLedger.Snapshot(), allWarnings, rerr
		}
		valMu.Lock()
		nextMerged, ok := accepted[modelTurnKey{candidate: out.WinningCandidateIndex, turn: out.FinalTurn}]
		valMu.Unlock()
		if !ok {
			var perr error
			nextMerged, perr = intel.MergeModelImpact(merged, out.RawAssistantText, liveSB, graph)
			if perr != nil {
				if len(targets) > 1 {
					allWarnings = appendUniqueWarnings(allWarnings, fmt.Sprintf("merge model %s impact failed: %v", tgt.Alias, perr))
					continue
				}
				return imp, nil, costLedger.Snapshot(), allWarnings, fmt.Errorf("merge final model impact output: %w", perr)
			}
		}
		addedCount := (len(nextMerged.RequirementConflicts) - len(merged.RequirementConflicts)) +
			(len(nextMerged.SimplificationOpportunities) - len(merged.SimplificationOpportunities))
		merged = nextMerged
		allWarnings = appendUniqueWarnings(allWarnings, merged.Warnings...)
		allWarnings = appendUniqueWarnings(allWarnings, out.Warnings...)
		succeededCount++
		analyses = append(analyses, types.ModelIndependentAnalysis{
			ModelAlias:     tgt.Alias,
			ModelFamily:    tgt.Family,
			AddedItemCount: addedCount,
		})
	}
	if succeededCount == 0 {
		return imp, nil, costLedger.Snapshot(), allWarnings, firstErr
	}

	mode := "single_model"
	if succeededCount >= 2 {
		mode = "independent_multi_model"
	}
	depthLabel := string(req.ReasoningDepth)
	if depthLabel == "" {
		depthLabel = string(types.WorkflowDepthStandard)
	}
	modelInferred := len(merged.RequirementConflicts) + len(merged.SimplificationOpportunities)
	summary := &types.ModelReasoningSummary{
		Mode:                 mode,
		HostFamily:           hostFamily,
		ReasoningDepth:       depthLabel,
		NoveltyKey:           noveltyKey,
		StaticConfirmedCount: len(merged.TargetPaths),
		ModelInferredCount:   modelInferred,
		IndependentAnalyses:  analyses,
		SynthesisGuidance: fmt.Sprintf(
			"Combine static 9-dimension blast-radius facts (%d target path(s)) with %d conflict/simplification insight(s) from %d model(s).",
			len(merged.TargetPaths), modelInferred, succeededCount,
		),
	}
	mergedCopy := types.CloneSystemImpactReport(merged)
	ic.putCachedReasoning(noveltyKey, cachedReasoningEntry{
		impact:    &mergedCopy,
		reasoning: summary,
		warnings:  allWarnings,
	})
	return merged, summary, costLedger.Snapshot(), allWarnings, nil
}
