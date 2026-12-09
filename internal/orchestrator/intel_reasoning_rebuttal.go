package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/intel"
	"crossverify/internal/pathutil"
	"crossverify/internal/sandbox"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

type rawRebuttalResponse struct {
	Rebuttals []types.ModelRebuttalNote `json:"rebuttals"`
}

type peerClaimRecord struct {
	ID           string
	Perspective  string
	Title        string
	DisplayRefs  []string
	EvidenceRefs []string
	Modules      []string
}

func reasoningNormalizeRelPath(raw string) string {
	p := intel.ParseCitationPath(raw)
	if p == "" {
		p = strings.TrimSpace(raw)
	}
	clean := path.Clean(strings.ReplaceAll(p, "\\", "/"))
	clean = strings.TrimPrefix(clean, "./")
	if clean == "" || clean == "." {
		return ""
	}
	return clean
}

func reasoningModuleDir(relPath string) string {
	norm := reasoningNormalizeRelPath(relPath)
	if norm == "" {
		return "."
	}
	d := path.Dir(norm)
	if d == "" || d == "." || d == "/" {
		return "."
	}
	return d
}

type peerClaimBuilder struct {
	mergeDuplicates bool
	addedIDs        []string
	refs            []string
	records         []peerClaimRecord
	claimMap        map[string]peerClaimRecord
	refSet          map[string]bool
}

func newPeerClaimBuilder(mergeDuplicates bool) *peerClaimBuilder {
	return &peerClaimBuilder{
		mergeDuplicates: mergeDuplicates,
		claimMap:        make(map[string]peerClaimRecord),
		refSet:          make(map[string]bool),
	}
}

func (b *peerClaimBuilder) add(id, perspective, title string, rawRefs []string) {
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}
	b.addedIDs = append(b.addedIDs, id)
	normRefs := make([]string, 0, len(rawRefs))
	modSet := make(map[string]bool)
	var mods []string
	for _, rf := range rawRefs {
		if !b.refSet[rf] {
			b.refSet[rf] = true
			b.refs = append(b.refs, rf)
		}
		norm := reasoningNormalizeRelPath(rf)
		if norm == "" {
			continue
		}
		normRefs = append(normRefs, norm)
		mod := reasoningModuleDir(norm)
		if !modSet[mod] {
			modSet[mod] = true
			mods = append(mods, mod)
		}
	}
	sort.Strings(normRefs)
	sort.Strings(mods)
	rec := peerClaimRecord{
		ID:           id,
		Perspective:  perspective,
		Title:        title,
		DisplayRefs:  types.CloneStringSlice(rawRefs),
		EvidenceRefs: normRefs,
		Modules:      mods,
	}
	if existing, exists := b.claimMap[id]; exists {
		if !b.mergeDuplicates {
			return
		}
		mergedRefs := make(map[string]bool, len(existing.EvidenceRefs)+len(rec.EvidenceRefs))
		for _, er := range existing.EvidenceRefs {
			mergedRefs[er] = true
		}
		for _, nr := range rec.EvidenceRefs {
			if !mergedRefs[nr] {
				mergedRefs[nr] = true
				existing.EvidenceRefs = append(existing.EvidenceRefs, nr)
			}
		}
		sort.Strings(existing.EvidenceRefs)
		mergedMods := make(map[string]bool, len(existing.Modules)+len(rec.Modules))
		for _, em := range existing.Modules {
			mergedMods[em] = true
		}
		for _, nm := range rec.Modules {
			if !mergedMods[nm] {
				mergedMods[nm] = true
				existing.Modules = append(existing.Modules, nm)
			}
		}
		sort.Strings(existing.Modules)
		b.claimMap[id] = existing
		return
	}
	b.claimMap[id] = rec
	b.records = append(b.records, rec)
}

func (b *peerClaimBuilder) build() ([]peerClaimRecord, map[string]peerClaimRecord, []string, []string) {
	sort.Strings(b.addedIDs)
	sort.Strings(b.refs)
	return b.records, b.claimMap, b.addedIDs, b.refs
}

func buildPeerClaimRecords(items []types.DiscoveryOpportunity, staticIDs map[string]bool) ([]peerClaimRecord, map[string]peerClaimRecord, []string, []string) {
	b := newPeerClaimBuilder(true)
	for _, o := range items {
		if staticIDs[o.ID] {
			continue
		}
		b.add(o.ID, string(o.Perspective), o.Title, o.EvidenceRefs)
	}
	return b.build()
}

func buildUnderstandingPeerClaimRecords(u types.ProjectUnderstanding, baseIDs map[string]bool) ([]peerClaimRecord, map[string]peerClaimRecord, []string, []string) {
	b := newPeerClaimBuilder(false)
	addClaims := func(kind string, claims []types.UnderstandingClaim) {
		for _, c := range claims {
			id := strings.TrimSpace(c.ID)
			if id == "" || baseIDs[id] {
				continue
			}
			b.add(id, kind, c.Statement, c.EvidenceRefs)
		}
	}
	addClaims("inferred_requirement", u.InferredRequirements)
	addClaims("known_gap", u.KnownGaps)
	addClaims("unverified_assumption", u.UnverifiedAssumptions)
	return b.build()
}

func buildImpactPeerClaimRecords(imp types.SystemImpactReport, baseIDs map[string]bool) ([]peerClaimRecord, map[string]peerClaimRecord, []string, []string) {
	b := newPeerClaimBuilder(false)
	for _, c := range imp.RequirementConflicts {
		id := strings.TrimSpace(c.ID)
		if id == "" || baseIDs[id] {
			continue
		}
		b.add(id, "requirement_conflict", c.Summary, c.EvidenceRefs)
	}
	for _, s := range imp.SimplificationOpportunities {
		id := strings.TrimSpace(s.ID)
		if id == "" || baseIDs[id] {
			continue
		}
		b.add(id, "simplification_opportunity", s.Summary, s.AffectedPaths)
	}
	return b.build()
}

func collectUnderstandingBaseIDs(u types.ProjectUnderstanding) map[string]bool {
	ids := make(map[string]bool)
	for _, c := range u.ConfirmedFacts {
		ids[c.ID] = true
	}
	for _, c := range u.DocumentedRequirements {
		ids[c.ID] = true
	}
	for _, c := range u.InferredRequirements {
		ids[c.ID] = true
	}
	for _, c := range u.UnverifiedAssumptions {
		ids[c.ID] = true
	}
	for _, c := range u.KnownGaps {
		ids[c.ID] = true
	}
	return ids
}

func collectImpactBaseIDs(imp types.SystemImpactReport) map[string]bool {
	ids := make(map[string]bool)
	for _, c := range imp.RequirementConflicts {
		ids[c.ID] = true
	}
	for _, s := range imp.SimplificationOpportunities {
		ids[s.ID] = true
	}
	return ids
}

func distinctReasoningFamilies(a, b types.ModelConfig) bool {
	fa := normalizeReasoningFamily(a.Family)
	fb := normalizeReasoningFamily(b.Family)
	return fa != "" && fb != "" && fa != fb
}

func buildImportModuleAdjacency(graph *types.ProjectKnowledgeGraph) map[string]map[string]bool {
	adj := make(map[string]map[string]bool)
	if graph == nil || len(graph.Edges) == 0 {
		return adj
	}
	resolveModuleEndpoint := func(raw string) string {
		if strings.HasPrefix(raw, "module:") {
			cand := strings.TrimPrefix(path.Clean(strings.ReplaceAll(strings.TrimPrefix(raw, "module:"), "\\", "/")), "./")
			if cand == "" {
				return "."
			}
			if _, ok := graph.Nodes["module:"+cand]; ok {
				return cand
			}
			parent := path.Dir(cand)
			if parent == "" || parent == "/" {
				parent = "."
			}
			if _, ok := graph.Nodes["module:"+parent]; ok {
				for _, ext := range []string{".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".py"} {
					if _, exists := graph.Files[cand+ext]; exists {
						return parent
					}
				}
			}
			return cand
		}
		if strings.HasPrefix(raw, "dep:python:") {
			spec := strings.TrimPrefix(raw, "dep:python:")
			cand := strings.TrimPrefix(path.Clean(strings.ReplaceAll(strings.TrimSpace(spec), ".", "/")), "./")
			if cand != "" {
				if _, ok := graph.Nodes["module:"+cand]; ok {
					return cand
				}
				if _, ok := graph.Files[cand+".py"]; ok {
					parent := path.Dir(cand)
					if parent == "" || parent == "/" {
						parent = "."
					}
					if _, hasParent := graph.Nodes["module:"+parent]; hasParent {
						return parent
					}
				}
			}
		}
		return ""
	}
	addEdge := func(a, b string) {
		if a == "" || b == "" || a == b {
			return
		}
		if adj[a] == nil {
			adj[a] = make(map[string]bool)
		}
		if adj[b] == nil {
			adj[b] = make(map[string]bool)
		}
		adj[a][b] = true
		adj[b][a] = true
	}

	for _, e := range graph.Edges {
		if e.Tombstoned || e.Kind == types.EdgeTombstoned || e.Kind != types.EdgeImports {
			continue
		}
		fromMod := resolveModuleEndpoint(e.FromID)
		toMod := resolveModuleEndpoint(e.ToID)
		if toMod == "" && e.Metadata != nil {
			if tm := strings.TrimPrefix(path.Clean(strings.ReplaceAll(strings.TrimSpace(e.Metadata["target_module"]), "\\", "/")), "./"); tm != "" {
				toMod = tm
			}
		}
		addEdge(fromMod, toMod)
	}
	return adj
}

func buildEvidenceRebuttalPrompt(
	action string,
	graph *types.ProjectKnowledgeGraph,
	peerAlias string,
	peerClaims []peerClaimRecord,
) (string, string) {
	sys := "You are an independent peer engineering reviewer performing a bounded, tool-free evidence check.\n" +
		"Review the competing model inferences below strictly against the indexed workspace files.\n" +
		"Emit ONLY valid JSON: {\"rebuttals\":[{\"target_id\":\"...\",\"stance\":\"CORROBORATE|CHALLENGE|REFINE\",\"rationale\":\"...\",\"evidence_refs\":[\"path/file.go\"]}]}.\n" +
		"RULES:\n" +
		"1. Cite ONLY exact non-sensitive file paths from Indexed Workspace Files.\n" +
		"2. Every target_id MUST exactly match one of the peer item IDs listed below, and evidence_refs must ground the claim.\n" +
		"3. If you have no new grounded evidence to add, emit {\"rebuttals\":[]}.\n" +
		"4. Never fabricate file paths or claim CONFIRMED without direct workspace evidence.\n"

	var usr strings.Builder
	usr.WriteString(fmt.Sprintf("# Bounded Evidence Rebuttal (%s)\n", action))
	usr.WriteString(fmt.Sprintf("Peer model %s proposed these INFERRED items:\n", peerAlias))
	for _, claim := range peerClaims {
		refs := claim.DisplayRefs
		if len(refs) == 0 {
			refs = claim.EvidenceRefs
		}
		if claim.Perspective != "" {
			usr.WriteString(fmt.Sprintf("- %s [%s]: %s (%s)\n", claim.ID, claim.Perspective, claim.Title, strings.Join(refs, ", ")))
		} else {
			usr.WriteString(fmt.Sprintf("- %s: %s (%s)\n", claim.ID, claim.Title, strings.Join(refs, ", ")))
		}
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
	peerClaims map[string]peerClaimRecord,
) ([]types.ModelRebuttalNote, error) {
	if sb == nil {
		return nil, errors.New("sandbox is nil")
	}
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

	importAdj := buildImportModuleAdjacency(graph)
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
		claim, knownTarget := peerClaims[targetID]
		if !knownTarget {
			continue
		}

		claimRefSet := make(map[string]bool, len(claim.EvidenceRefs))
		for _, cr := range claim.EvidenceRefs {
			claimRefSet[cr] = true
		}
		claimModSet := make(map[string]bool, len(claim.Modules))
		for _, cm := range claim.Modules {
			claimModSet[cm] = true
		}

		var safeRefs []string
		safeRefSeen := make(map[string]bool, len(item.EvidenceRefs))
		tiedToClaim := false
		for _, ref := range item.EvidenceRefs {
			p := intel.ParseCitationPath(ref)
			if p == "" {
				continue
			}
			absPath, relSlash, missingOnDisk, err := pathutil.ResolveWorkspacePath(p, sb.Root(), true)
			if err != nil || missingOnDisk {
				continue
			}
			info, lerr := os.Lstat(absPath)
			if lerr != nil || !info.Mode().IsRegular() {
				continue
			}
			relNorm := strings.TrimPrefix(path.Clean(filepath.ToSlash(relSlash)), "./")
			if relNorm == "" || relNorm == "." || sb.IsSensitivePath(relNorm) {
				continue
			}
			if graph != nil {
				if _, exists := graph.Files[relNorm]; !exists {
					continue
				}
			}
			if !safeRefSeen[relNorm] {
				safeRefSeen[relNorm] = true
				safeRefs = append(safeRefs, relNorm)
			}
			if claimRefSet[relNorm] {
				tiedToClaim = true
				continue
			}
			refMod := reasoningModuleDir(relNorm)
			if claimModSet[refMod] {
				tiedToClaim = true
				continue
			}
			for cm := range claimModSet {
				if importAdj[cm][refMod] {
					tiedToClaim = true
					break
				}
			}
		}
		if len(safeRefs) == 0 || !tiedToClaim {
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

type rebuttalRunInput struct {
	policy        intel.ProjectReasoningPolicy
	livePol       *config.ResolvedWorkspacePolicy
	liveSB        *sandbox.Sandbox
	liveDigest    string
	graph         *types.ProjectKnowledgeGraph
	req           transport.ProjectRequest
	ledgers       requestCostLedgers
	limiter       *requestCallLimiter
	onProgress    engine.ProgressCallback
	succeededLen  int
	peerModel     types.ModelConfig
	rebTarget     types.ModelConfig
	peerClaims    []peerClaimRecord
	peerClaimMap  map[string]peerClaimRecord
	peerAddedIDs  []string
	otherAddedIDs []string
}

type rebuttalRunResult struct {
	rebuttals            []types.ModelRebuttalNote
	rebuttalRaw          string
	rebuttalAlias        string
	rebuttalWarns        []string
	allWarnings          []string
	stoppedNoNovelty     bool
	rebStatus            string
	rebReason            string
	rebDurMs             int64
	hadTransientFailover bool
}

func (ic *intelCoordinator) runBoundedEvidenceRebuttal(
	ctx context.Context,
	in rebuttalRunInput,
) rebuttalRunResult {
	var res rebuttalRunResult
	if !in.policy.AllowRebuttal {
		if in.policy.MaxModelCalls > 0 && in.policy.MaxModelCalls <= 2 && (in.policy.EffectiveDepth == types.WorkflowDepthDeep || in.succeededLen >= 2) {
			res.rebStatus = "skipped"
			res.rebReason = "max_model_calls_cap"
		}
		return res
	}
	if in.succeededLen < 2 {
		return res
	}
	if !distinctReasoningFamilies(in.peerModel, in.rebTarget) || len(in.peerClaims) == 0 || slices.Equal(in.peerAddedIDs, in.otherAddedIDs) {
		res.stoppedNoNovelty = true
		res.rebStatus = "skipped"
		res.rebReason = "no_novel_claims"
		return res
	}
	if !in.limiter.CanAcquireRebuttal() {
		res.rebStatus = "skipped"
		res.rebReason = "max_model_calls_reached"
		warn := "bounded evidence rebuttal skipped: request max_model_calls ceiling reached"
		res.allWarnings = appendUniqueWarnings(res.allWarnings, warn)
		res.rebuttalWarns = appendUniqueWarnings(res.rebuttalWarns, warn)
		return res
	}
	rebStart := time.Now()
	peerClaimsMap := in.peerClaimMap
	rebTarget := in.rebTarget
	rebSys, rebUsr := buildEvidenceRebuttalPrompt(in.req.Action, in.graph, in.peerModel.Alias, in.peerClaims)
	var parsedReb []types.ModelRebuttalNote
	rebOut, rebErr := ic.runSingleToolFreeTarget(ctx, in.livePol, in.liveSB, in.liveDigest, rebTarget, nil, "project-rebut-"+rebTarget.Alias, rebSys, rebUsr, in.ledgers, in.limiter, callKindRebuttal, 1, in.onProgress, func(tin engine.TurnValidationInput, sendSB *sandbox.Sandbox) engine.TurnValidationResult {
		notes, perr := parseAndValidateRebuttals(tin.RawAssistantText, rebTarget.Alias, sendSB, in.graph, peerClaimsMap)
		if perr != nil {
			if tin.Turn < tin.MaxTurns {
				return engine.TurnValidationResult{Accepted: false, RetryPrompt: "Emit ONLY valid JSON matching {\"rebuttals\":[...]}."}
			}
			return engine.TurnValidationResult{FatalErr: perr}
		}
		parsedReb = notes
		return engine.TurnValidationResult{Accepted: true}
	})
	res.rebDurMs = time.Since(rebStart).Milliseconds()
	if rebErr != nil {
		if errors.Is(rebErr, engine.ErrModelCallCapReached) {
			res.rebStatus = "skipped"
			res.rebReason = "max_model_calls_reached"
		} else {
			res.rebStatus = "degraded"
			res.rebReason = rebErr.Error()
		}
		warn := fmt.Sprintf("bounded evidence rebuttal skipped: %v", rebErr)
		res.allWarnings = appendUniqueWarnings(res.allWarnings, warn)
		res.rebuttalWarns = appendUniqueWarnings(res.rebuttalWarns, warn)
		return res
	}
	res.hadTransientFailover = hasTransientCandidateFailure(ic.cfg, in.livePol, rebTarget, []types.ModelConfig{rebTarget}, rebOut)
	rebUsed := effectiveOutcomeModel(rebTarget, rebOut)
	res.rebStatus = "executed"
	if len(parsedReb) == 0 {
		parsedReb, _ = parseAndValidateRebuttals(rebOut.RawAssistantText, rebUsed.Alias, in.liveSB, in.graph, peerClaimsMap)
	}
	res.rebuttals = parsedReb
	res.rebuttalAlias = rebUsed.Alias
	res.rebuttalRaw = rebOut.RawAssistantText
	res.rebuttalWarns = types.CloneStringSlice(rebOut.Warnings)
	res.allWarnings = appendUniqueWarnings(res.allWarnings, rebOut.Warnings...)
	if len(res.rebuttals) == 0 {
		res.stoppedNoNovelty = true
		res.rebReason = "no_novel_rebuttals"
	}
	return res
}

func tallyEngineeringSummaryTier(sum *types.EngineeringSummary, tier, defaultTier types.EpistemicTier) {
	if sum == nil {
		return
	}
	t := tier
	if !t.IsValid() {
		t = defaultTier
	}
	switch t {
	case types.EpistemicConfirmed:
		sum.VerifiedCount++
	case types.EpistemicStronglySupported:
		sum.StronglySupportedCount++
	case types.EpistemicSpeculative:
		sum.SpeculativeCount++
	default:
		sum.InferredCount++
	}
}

func buildProjectDeveloperSummary(resp *transport.ProjectResponse) *types.EngineeringSummary {
	if resp == nil {
		return nil
	}
	sum := &types.EngineeringSummary{}

	// Contributing models vs static_only.
	if resp.ModelReasoning != nil && !resp.ModelReasoning.Degraded && len(resp.ModelReasoning.IndependentAnalyses) > 0 {
		for _, a := range resp.ModelReasoning.IndependentAnalyses {
			label := a.ModelAlias
			if fam := strings.TrimSpace(a.ModelFamily); fam != "" {
				label = fmt.Sprintf("%s (%s)", a.ModelAlias, fam)
			}
			sum.ContributingModels = append(sum.ContributingModels, label)
		}
	} else {
		sum.ContributingModels = []string{"static_only"}
	}

	if resp.ModelReasoning != nil && resp.ModelReasoning.Degraded {
		sum.Uncertainties = append(sum.Uncertainties, "model reasoning degraded to static-only: "+resp.ModelReasoning.DegradedReason)
	}

	switch resp.Action {
	case transport.ProjectActionUnderstand:
		if u := resp.Understanding; u != nil {
			sum.Understood = strings.TrimSpace(u.PurposeSummary)
			if sum.Understood == "" {
				sum.Understood = fmt.Sprintf("Indexed %d module(s), %d entrypoint(s), %d API(s), and %d data model(s).", len(u.Modules), len(u.Entrypoints), len(u.APIs), len(u.DataModels))
			}
			for _, c := range u.ConfirmedFacts {
				tallyEngineeringSummaryTier(sum, c.EpistemicTier, types.EpistemicConfirmed)
			}
			for _, c := range u.DocumentedRequirements {
				tallyEngineeringSummaryTier(sum, c.EpistemicTier, types.EpistemicStronglySupported)
			}
			for _, c := range u.InferredRequirements {
				tallyEngineeringSummaryTier(sum, c.EpistemicTier, types.EpistemicInferred)
			}
			for _, c := range u.UnverifiedAssumptions {
				tallyEngineeringSummaryTier(sum, c.EpistemicTier, types.EpistemicSpeculative)
			}
			for i, g := range u.KnownGaps {
				tallyEngineeringSummaryTier(sum, g.EpistemicTier, types.EpistemicInferred)
				if i >= 5 {
					continue
				}
				sum.Discovered = append(sum.Discovered, g.Statement)
				sum.Recommendations = append(sum.Recommendations, types.ActionableRecommendation{
					ID:           g.ID,
					Title:        g.Statement,
					ActionTier:   types.ActionTierOptionalImprovement,
					Why:          "Identified project understanding gap",
					EvidenceRefs: types.CloneStringSlice(g.EvidenceRefs),
					SourceKind:   g.SourceKind,
				})
			}
			for i, ua := range u.UnverifiedAssumptions {
				if i >= 3 {
					break
				}
				sum.Uncertainties = append(sum.Uncertainties, ua.Statement)
			}
			if len(u.StalePaths) > 0 {
				sum.Uncertainties = append(sum.Uncertainties, fmt.Sprintf("%d workspace path(s) drifted since last graph sync", len(u.StalePaths)))
			}
			if len(u.TestingProfile.UntestedModules) > 0 {
				sum.NextExecutableTasks = append(sum.NextExecutableTasks, fmt.Sprintf("Inspect gaps in %d untested module(s) with verify_project(action='discover')", len(u.TestingProfile.UntestedModules)))
			}
			sum.NextExecutableTasks = append(sum.NextExecutableTasks, "Run verify_project(action='impact', target_paths=[...]) before editing high-impact modules")
		}

	case transport.ProjectActionDiscover:
		allItems := append(append([]types.DiscoveryOpportunity{}, resp.Opportunities...), resp.EvolutionRisks...)
		fileCount := 0
		if resp.GraphSummary != nil {
			fileCount = resp.GraphSummary.FileCount
		}
		sum.Understood = fmt.Sprintf("Analyzed %d indexed file(s) and prioritized %d opportunity(ies) plus %d evolution risk(s).", fileCount, len(resp.Opportunities), len(resp.EvolutionRisks))
		for _, item := range allItems {
			tallyEngineeringSummaryTier(sum, item.EpistemicTier, types.EpistemicInferred)
		}
		for i, item := range allItems {
			if i >= 5 {
				break
			}
			sum.Discovered = append(sum.Discovered, fmt.Sprintf("[%s] %s", item.ActionTier, item.Title))
			why := strings.TrimSpace(item.WhyItMatters)
			if why == "" {
				why = strings.TrimSpace(item.WhatIsMissing)
			}
			sum.Recommendations = append(sum.Recommendations, types.ActionableRecommendation{
				ID:           item.ID,
				Title:        item.Title,
				ActionTier:   item.ActionTier,
				Why:          why,
				EvidenceRefs: types.CloneStringSlice(item.EvidenceRefs),
				Confidence:   item.Confidence,
				SourceKind:   item.SourceKind,
			})
			if len(item.Assumptions) > 0 && len(sum.Uncertainties) < 4 {
				sum.Uncertainties = append(sum.Uncertainties, item.Assumptions[0])
			}
		}
		if len(resp.Opportunities) > 0 {
			sum.NextExecutableTasks = append(sum.NextExecutableTasks, "Record accept/reject/defer decision via verify_decide(action='record') or track work via verify_tasks(action='create')")
		}
		if resp.ModelReasoning != nil && len(resp.ModelReasoning.Rebuttals) > 0 {
			sum.NextExecutableTasks = append(sum.NextExecutableTasks, "Review cross-model evidence rebuttals or open bounded debate via verify_discuss(action='start')")
		}

	case transport.ProjectActionImpact:
		if imp := resp.Impact; imp != nil {
			sum.Understood = fmt.Sprintf("Evaluated 9-dimension change impact across %d target path(s); related_modules severity=%s, affected_tests severity=%s.",
				len(imp.TargetPaths), imp.RelatedModules.Severity, imp.AffectedTests.Severity)
			dims := []types.ImpactDimensionDetail{
				imp.RelatedModules, imp.PublicInterfaces, imp.ExistingBehavior,
				imp.DataStructures, imp.Dependencies, imp.AffectedTests,
				imp.Performance, imp.UserExperience, imp.BackwardCompatibility,
			}
			for _, d := range dims {
				tallyEngineeringSummaryTier(sum, d.EpistemicTier, types.EpistemicInferred)
				if d.Severity == "high" && len(sum.Discovered) < 5 {
					sum.Discovered = append(sum.Discovered, fmt.Sprintf("[%s:%s] %s", d.Dimension, d.Severity, d.Summary))
				}
			}
			for i, c := range imp.RequirementConflicts {
				tallyEngineeringSummaryTier(sum, c.EpistemicTier, types.EpistemicInferred)
				if i >= 3 {
					continue
				}
				sum.Discovered = append(sum.Discovered, "Conflict: "+c.Summary)
				sum.Recommendations = append(sum.Recommendations, types.ActionableRecommendation{
					ID:           c.ID,
					Title:        c.Summary,
					ActionTier:   types.ActionTierMandatoryCorrection,
					Why:          "Potential conflict with existing requirement or historical decision (" + c.SourceKind + ")",
					EvidenceRefs: types.CloneStringSlice(c.EvidenceRefs),
					SourceKind:   c.SourceKind,
				})
			}
			for i, s := range imp.SimplificationOpportunities {
				tallyEngineeringSummaryTier(sum, s.EpistemicTier, types.EpistemicInferred)
				if i >= 2 {
					continue
				}
				sum.Recommendations = append(sum.Recommendations, types.ActionableRecommendation{
					ID:           s.ID,
					Title:        s.Summary,
					ActionTier:   types.ActionTierOptionalImprovement,
					Why:          s.ExpectedBenefit,
					EvidenceRefs: types.CloneStringSlice(s.AffectedPaths),
					SourceKind:   string(s.EpistemicTier),
				})
			}
			if len(imp.StalePaths) > 0 {
				sum.Uncertainties = append(sum.Uncertainties, fmt.Sprintf("%d workspace path(s) stale during impact analysis", len(imp.StalePaths)))
			}
			if len(imp.AffectedTests.AffectedItems) > 0 {
				sum.NextExecutableTasks = append(sum.NextExecutableTasks, fmt.Sprintf("Run %d affected test target(s) before finalizing edits", len(imp.AffectedTests.AffectedItems)))
			}
			sum.NextExecutableTasks = append(sum.NextExecutableTasks, "Use verify_decide(action='record') to log accepted trade-offs or verify_tasks(action='create') for follow-up improvements")
		}

	case transport.ProjectActionImprove:
		if rep := resp.Improvement; rep != nil {
			modeDesc := "static continuous improvement scan"
			if rep.DeepModeExecuted {
				modeDesc = "Deep Improvement Mode continuous improvement scan"
			}
			sum.Understood = fmt.Sprintf("Completed read-only %s: %d prioritized candidate(s), %d suggested task(s), %d suppressed unchanged rejection(s).",
				modeDesc, len(rep.Items), len(rep.SuggestedTasks), len(rep.SuppressedRecommendations))
			for _, it := range rep.Items {
				tallyEngineeringSummaryTier(sum, it.EpistemicTier, types.EpistemicInferred)
			}
			for i, it := range rep.Items {
				if i >= 5 {
					break
				}
				sum.Discovered = append(sum.Discovered, fmt.Sprintf("[%s|%s] %s", it.Category, it.ActionTier, it.Title))
				sum.Recommendations = append(sum.Recommendations, types.ActionableRecommendation{
					ID:           it.ID,
					Title:        it.Title,
					ActionTier:   it.ActionTier,
					Why:          it.Summary,
					EvidenceRefs: types.CloneStringSlice(it.EvidenceRefs),
					SourceKind:   it.Category,
				})
			}
			if rep.KnowledgeQuality.BaselineDriftCount > 0 {
				sum.Uncertainties = append(sum.Uncertainties, fmt.Sprintf("%d baseline requirement(s) unimplemented or candidate-only in live code", rep.KnowledgeQuality.BaselineDriftCount))
			}
			if rep.KnowledgeQuality.StaleDecisionCount > 0 {
				sum.Uncertainties = append(sum.Uncertainties, fmt.Sprintf("%d historical decision(s) drifted against live code", rep.KnowledgeQuality.StaleDecisionCount))
			}
			if rep.KnowledgeQuality.RollbackConflictCount > 0 {
				sum.Uncertainties = append(sum.Uncertainties, fmt.Sprintf("%d task(s) have unresolved ROLLBACK_CONFLICT state", rep.KnowledgeQuality.RollbackConflictCount))
			}
			if len(rep.SuggestedTasks) > 0 {
				sum.NextExecutableTasks = append(sum.NextExecutableTasks, fmt.Sprintf("Create scoped task(s) via verify_tasks(action='create') from %d suggested candidate(s)", len(rep.SuggestedTasks)))
			}
			sum.NextExecutableTasks = append(sum.NextExecutableTasks, "Record accept/reject/supersede decisions via verify_decide(action='record')")
		}
	}

	var srcDisagreements []types.ModelDisagreement
	var srcAdjudications []types.ProposalAdjudication
	if resp.Improvement != nil {
		srcDisagreements = resp.Improvement.ModelDisagreements
		srcAdjudications = resp.Improvement.PrimaryAdjudications
	}
	if resp.ModelReasoning != nil {
		if len(srcDisagreements) == 0 {
			srcDisagreements = resp.ModelReasoning.Disagreements
		}
		if len(srcAdjudications) == 0 {
			srcAdjudications = resp.ModelReasoning.Adjudications
		}
		for _, reb := range resp.ModelReasoning.Rebuttals {
			if reb.Stance == "CHALLENGE" && len(sum.Uncertainties) < 5 {
				sum.Uncertainties = append(sum.Uncertainties, fmt.Sprintf("Challenge by %s on %s: %s", reb.ReviewerAlias, reb.TargetID, reb.Rationale))
			}
		}
	}
	for i, d := range srcDisagreements {
		if i >= 5 {
			break
		}
		sum.DisagreementHighlights = append(sum.DisagreementHighlights, fmt.Sprintf("[%s] %s (%s)", d.Stance, d.Topic, strings.Join(d.EvidenceRefs, ", ")))
	}
	for i, a := range srcAdjudications {
		if i >= 5 {
			break
		}
		rat := a.Rationale
		if len(rat) > 140 {
			rat = rat[:137] + "..."
		}
		sum.AdjudicationHighlights = append(sum.AdjudicationHighlights, fmt.Sprintf("%s [%s, verified=%t]: %s", a.ProposalID, a.Disposition, a.EvidenceVerified, rat))
	}

	return sum
}

type reasoningExecutionClassification struct {
	Status      types.ReasoningExecutionStatus
	Label       string
	Explanation string
	Hint        string
}

func isBudgetExhaustedReason(reason string) bool {
	low := strings.ToLower(strings.TrimSpace(reason))
	if low == "" {
		return false
	}
	return strings.Contains(low, "cost budget exceeded") ||
		strings.Contains(low, "cost_budget_exceeded") ||
		strings.Contains(low, "budget exhausted") ||
		strings.Contains(low, "budget bound violated") ||
		strings.Contains(low, "provider billing bound violated") ||
		strings.Contains(low, "skipped_budget")
}

func distinctReasoningModelAliases(analyses []types.ModelIndependentAnalysis) []string {
	if len(analyses) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(analyses))
	out := make([]string, 0, len(analyses))
	for _, a := range analyses {
		alias := strings.TrimSpace(a.ModelAlias)
		if alias == "" || seen[alias] {
			continue
		}
		seen[alias] = true
		out = append(out, alias)
	}
	return out
}

func collectDegradedReasoningLayers(mr *types.ModelReasoningSummary, trace []types.ReasoningLayerRecord) []types.ReasoningLayerRecord {
	seen := make(map[string]bool)
	var out []types.ReasoningLayerRecord
	scan := func(layers []types.ReasoningLayerRecord) {
		for _, l := range layers {
			if strings.ToLower(strings.TrimSpace(l.Status)) != "degraded" {
				continue
			}
			key := l.Layer + "|" + l.Reason
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, l)
		}
	}
	if mr != nil {
		scan(mr.ExecutedLayers)
	}
	scan(trace)
	return out
}

func findSkippedModelReasoningReason(trace []types.ReasoningLayerRecord) string {
	for _, l := range trace {
		if l.Layer == "model_reasoning" && strings.ToLower(strings.TrimSpace(l.Status)) == "skipped" {
			return strings.TrimSpace(l.Reason)
		}
	}
	for _, l := range trace {
		if strings.ToLower(strings.TrimSpace(l.Status)) == "skipped" && strings.TrimSpace(l.Reason) != "" {
			return strings.TrimSpace(l.Reason)
		}
	}
	return ""
}

func firstNonEmptyText(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

// classifyReasoningExecutionStatus deterministically classifies every verify_project response
// across all 7 actions into the exact 7 Phase 9 ReasoningExecutionStatus states:
//  1. Static-first default, explicit caller disable, invalid/empty focus, or static-only action -> Static Only
//  2. Model reasoning attempted, 0 stages/calls succeeded due to budget exhaustion -> Budget Exhausted
//  3. Model reasoning attempted, 0 stages/calls succeeded due to provider/egress unavailability -> Provider Unavailable
//  4. Model reasoning attempted, >=1 stage/call succeeded with partial failure/budget/cap/degradation -> Degraded
//  5. Deep Improvement completed all required/available stages without degradation -> Deep Improvement
//  6. Adaptive/non-deep reasoning completed with >=2 distinct models without degradation -> Multi-Model
//  7. Single model completed without degradation -> Single Model
func classifyReasoningExecutionStatus(
	resp *transport.ProjectResponse,
	req transport.ProjectRequest,
	focusInvalidOrEmpty bool,
) reasoningExecutionClassification {
	makeResult := func(st types.ReasoningExecutionStatus, explanation, hint string) reasoningExecutionClassification {
		return reasoningExecutionClassification{
			Status:      st,
			Label:       st.Label(),
			Explanation: strings.TrimSpace(explanation),
			Hint:        strings.TrimSpace(hint),
		}
	}

	action := req.Action
	if action == "" && resp != nil {
		action = resp.Action
	}

	// 1a. Explicit empty or all-filtered focus short-circuit.
	if focusInvalidOrEmpty {
		return makeResult(
			types.ReasoningStatusStaticOnly,
			"Focus scope was explicitly empty or filtered out by workspace/deny policy; skipped workspace broadening and model calls.",
			"Pass valid in-workspace, non-denied paths in focus_paths (or omit focus_paths for full-workspace analysis).",
		)
	}

	// 1b. Strictly static-only actions (sync, query, invalidate).
	if transport.IsStaticOnlyProjectAction(action) {
		var expl string
		switch action {
		case transport.ProjectActionSync:
			expl = `Action "sync" is strictly static ($0) and builds or updates the deterministic workspace knowledge graph without invoking models.`
		case transport.ProjectActionQuery:
			expl = `Action "query" is strictly static ($0) and queries the deterministic workspace knowledge graph without invoking models.`
		case transport.ProjectActionInvalidate:
			expl = `Action "invalidate" is strictly static ($0) and invalidates cached workspace knowledge graph entries without invoking models.`
		default:
			expl = "Strictly static ($0) knowledge graph action; model reasoning does not apply."
		}
		return makeResult(
			types.ReasoningStatusStaticOnly,
			expl,
			"Run understand, discover, impact, or improve (with use_model=true or deep_mode=true) for model-assisted reasoning.",
		)
	}

	if resp == nil {
		return makeResult(
			types.ReasoningStatusStaticOnly,
			"Static-first $0 read-only analysis (default).",
			"Set use_model=true or deep_mode=true for model-assisted reasoning.",
		)
	}

	// 1c. Analysis actions where model reasoning was not attempted.
	isDeepAttempted := action == transport.ProjectActionImprove && resp.Improvement != nil &&
		(len(resp.Improvement.DeepModeStages) > 0 || resp.Improvement.DeepModeExecuted)
	if resp.ModelReasoning == nil && !isDeepAttempted {
		skipReason := findSkippedModelReasoningReason(resp.ReasoningTrace)
		switch skipReason {
		case "focus_invalid_or_empty":
			return makeResult(
				types.ReasoningStatusStaticOnly,
				"Focus scope was explicitly empty or filtered out by workspace/deny policy; skipped workspace broadening and model calls.",
				"Pass valid in-workspace, non-denied paths in focus_paths (or omit focus_paths for full-workspace analysis).",
			)
		case "disabled_by_caller":
			hint := "Remove disable_model/use_model=false/adaptive_reasoning=false flags to allow model-assisted reasoning."
			if action == transport.ProjectActionImprove {
				hint = "Remove disable/false flags and set deep_mode=true (or defaults.deep_improve_default=true) to run Deep Improvement."
			}
			return makeResult(
				types.ReasoningStatusStaticOnly,
				"Explicitly disabled by caller flag (disable_model=true, use_model=false, or adaptive_reasoning=false); ran $0 static-only analysis.",
				hint,
			)
		case "deep_mode_disabled":
			return makeResult(
				types.ReasoningStatusStaticOnly,
				"Explicitly disabled by deep_mode=false (CLI: --deep=false / --deep-mode=false); ran $0 static continuous improvement scan.",
				"Set deep_mode=true (or omit deep_mode=false when defaults.deep_improve_default=true) to run Deep Improvement.",
			)
		case "static_continuous_improvement_scan":
			return makeResult(
				types.ReasoningStatusStaticOnly,
				"Static-first $0 read-only continuous improvement scan (default); set deep_mode=true or operator defaults.deep_improve_default=true for Deep Improvement.",
				"Set deep_mode=true (CLI: --deep / --deep-mode) or configure defaults.deep_improve_default=true for multi-stage Deep Improvement.",
			)
		default:
			if action == transport.ProjectActionImprove {
				return makeResult(
					types.ReasoningStatusStaticOnly,
					"Static-first $0 read-only continuous improvement scan (default); deeper cross-model reasoning did not run.",
					"Set deep_mode=true (CLI: --deep / --deep-mode) or configure defaults.deep_improve_default=true for Deep Improvement.",
				)
			}
			expl := "Static-first $0 read-only analysis (default); no model escalation criteria were triggered."
			if skipReason != "" {
				expl = fmt.Sprintf("Static-first $0 read-only analysis (default; %s); model reasoning did not execute.", skipReason)
			}
			return makeResult(
				types.ReasoningStatusStaticOnly,
				expl,
				"Set use_model=true, reasoning_depth=\"deep\", or adaptive_reasoning=true with task_type/objective for deeper model reasoning.",
			)
		}
	}

	boundViolated := resp.CostLedger != nil && resp.CostLedger.BoundViolated
	degradedReason := ""
	if resp.ModelReasoning != nil {
		degradedReason = strings.TrimSpace(resp.ModelReasoning.DegradedReason)
	}

	// Branch A: Deep Improvement Mode (action == "improve" with stage execution records).
	if isDeepAttempted {
		var (
			executedCount int
			peerExecuted  bool
			budgetStages  []string
			failedStages  []string
			capStages     []string
		)
		for _, st := range resp.Improvement.DeepModeStages {
			switch strings.ToLower(strings.TrimSpace(st.Status)) {
			case "executed":
				executedCount++
				if st.Stage == "peer_analysis" {
					peerExecuted = true
				}
			case "skipped_budget":
				detail := st.Stage
				if strings.TrimSpace(st.Reason) != "" {
					detail += " (" + strings.TrimSpace(st.Reason) + ")"
				}
				budgetStages = append(budgetStages, detail)
			case "failed":
				detail := st.Stage
				if strings.TrimSpace(st.Reason) != "" {
					detail += " (" + strings.TrimSpace(st.Reason) + ")"
				}
				failedStages = append(failedStages, detail)
			case "skipped_cap":
				detail := st.Stage
				if strings.TrimSpace(st.Reason) != "" {
					detail += " (" + strings.TrimSpace(st.Reason) + ")"
				}
				capStages = append(capStages, detail)
			}
		}

		// 2. 0 stages succeeded due to budget exhaustion.
		if executedCount == 0 && (len(budgetStages) > 0 || isBudgetExhaustedReason(degradedReason) || boundViolated) {
			cause := firstNonEmptyText(degradedReason, strings.Join(budgetStages, "; "), "cost_budget_exceeded")
			return makeResult(
				types.ReasoningStatusBudgetExhausted,
				fmt.Sprintf("Deep Improvement attempted model reasoning, but 0 stages succeeded because cost budget was exhausted (%s); fell back to static analysis.", cause),
				"Increase cost_budget_usd or workspace cost budget to run Deep Improvement stages.",
			)
		}
		// 3. 0 stages succeeded due to provider/egress unavailability or all-provider failure.
		if executedCount == 0 {
			cause := firstNonEmptyText(degradedReason, strings.Join(failedStages, "; "), "provider_unavailable")
			return makeResult(
				types.ReasoningStatusProviderUnavailable,
				fmt.Sprintf("Deep Improvement attempted model reasoning, but 0 stages succeeded due to provider or egress unavailability (%s); fell back to static analysis.", cause),
				"Verify configured provider credentials, model availability, and workspace egress policy.",
			)
		}

		// 4. Partial results (>=1 stage succeeded, plus budget/provider/cap degradation).
		degradedLayers := collectDegradedReasoningLayers(resp.ModelReasoning, resp.ReasoningTrace)
		if len(budgetStages) > 0 || len(failedStages) > 0 || len(capStages) > 0 ||
			(resp.ModelReasoning != nil && resp.ModelReasoning.Degraded) || len(degradedLayers) > 0 {
			var causes []string
			if len(budgetStages) > 0 {
				causes = append(causes, "cost budget exhausted on "+strings.Join(budgetStages, ", "))
			}
			if len(failedStages) > 0 {
				causes = append(causes, "provider/stage failure on "+strings.Join(failedStages, ", "))
			}
			if len(capStages) > 0 {
				causes = append(causes, "max_model_calls cap skipped "+strings.Join(capStages, ", "))
			}
			if len(causes) == 0 && degradedReason != "" {
				causes = append(causes, degradedReason)
			}
			if len(causes) == 0 && len(degradedLayers) > 0 {
				causes = append(causes, fmt.Sprintf("%s degraded (%s)", degradedLayers[0].Layer, firstNonEmptyText(degradedLayers[0].Reason, "partial_failure")))
			}
			hint := "Check provider availability or budget/call limits to run all Deep Improvement stages without degradation."
			if len(budgetStages) > 0 {
				hint = "Increase cost_budget_usd to complete the remaining Deep Improvement stages."
			} else if len(capStages) > 0 {
				hint = "Increase max_model_calls (recommended >= 5 for full 2-family Deep Improvement) to complete all stages."
			}
			return makeResult(
				types.ReasoningStatusDegraded,
				fmt.Sprintf("Deep Improvement produced partial results (%d stage(s) executed), degraded due to %s.", executedCount, strings.Join(causes, "; ")),
				hint,
			)
		}

		// 5. Full Deep Improvement without degradation.
		if peerExecuted {
			return makeResult(
				types.ReasoningStatusDeepImprovement,
				fmt.Sprintf("Deep Improvement completed all %d cross-model stages (primary, peer, discussion/adjudication) without degradation.", executedCount),
				"",
			)
		}
		return makeResult(
			types.ReasoningStatusDeepImprovement,
			fmt.Sprintf("Deep Improvement completed %d available stage(s) without degradation (single-family mode; no distinct peer family configured).", executedCount),
			"Configure a second distinct model family to enable independent peer analysis and cross-model discussion.",
		)
	}

	// Branch B: Non-deep analysis actions (understand, discover, impact) with ModelReasoning != nil.
	mr := resp.ModelReasoning
	distinctModels := distinctReasoningModelAliases(mr.IndependentAnalyses)
	degradedLayers := collectDegradedReasoningLayers(mr, resp.ReasoningTrace)
	if len(distinctModels) == 0 && !mr.Degraded {
		// Fallback when cached/synthesized layers ran without populating IndependentAnalyses aliases.
		seen := make(map[string]bool)
		for _, l := range mr.ExecutedLayers {
			if l.Layer == "static_graph" {
				continue
			}
			if l.Status == "executed" || l.Status == "cached" {
				for _, m := range l.ModelsUsed {
					if m = strings.TrimSpace(m); m != "" && !seen[m] {
						seen[m] = true
						distinctModels = append(distinctModels, m)
					}
				}
			}
		}
	}

	// 2. 0 model calls succeeded due to budget exhaustion.
	if len(distinctModels) == 0 {
		budgetTriggered := isBudgetExhaustedReason(degradedReason) || boundViolated
		if !budgetTriggered {
			for _, dl := range degradedLayers {
				if isBudgetExhaustedReason(dl.Reason) {
					budgetTriggered = true
					break
				}
			}
		}
		if budgetTriggered {
			cause := firstNonEmptyText(degradedReason, "cost_budget_exceeded")
			return makeResult(
				types.ReasoningStatusBudgetExhausted,
				fmt.Sprintf("Model reasoning attempted, but 0 model calls succeeded because cost budget was exhausted (%s); fell back to static analysis.", cause),
				"Increase cost_budget_usd or workspace cost budget to enable model-assisted reasoning.",
			)
		}
		// 3. 0 model calls succeeded due to provider/egress unavailability.
		cause := firstNonEmptyText(degradedReason, "provider_unavailable")
		return makeResult(
			types.ReasoningStatusProviderUnavailable,
			fmt.Sprintf("Model reasoning attempted, but 0 model calls succeeded due to provider or egress unavailability (%s); fell back to static analysis.", cause),
			"Check configured provider credentials, network/egress policy, and model availability.",
		)
	}

	// 4. >=1 model succeeded, plus partial degradation (budget exhausted, provider failure, degraded layer).
	if mr.Degraded || len(degradedLayers) > 0 {
		var causes []string
		hasBudgetCause := isBudgetExhaustedReason(degradedReason) || boundViolated
		for _, dl := range degradedLayers {
			r := strings.TrimSpace(dl.Reason)
			if isBudgetExhaustedReason(r) {
				hasBudgetCause = true
				causes = append(causes, fmt.Sprintf("%s skipped/degraded due to cost budget exhaustion (%s)", dl.Layer, r))
			} else if r != "" {
				causes = append(causes, fmt.Sprintf("%s degraded (%s)", dl.Layer, r))
			} else {
				causes = append(causes, fmt.Sprintf("%s degraded", dl.Layer))
			}
		}
		if len(causes) == 0 && degradedReason != "" {
			causes = append(causes, degradedReason)
		}
		hint := "Check secondary/rebuttal provider availability to restore full multi-model reasoning."
		if hasBudgetCause {
			hint = "Increase cost_budget_usd to allow all scheduled models and rebuttals to complete."
		}
		return makeResult(
			types.ReasoningStatusDegraded,
			fmt.Sprintf("Model reasoning produced partial results (%d model(s) succeeded: %s), degraded due to %s.", len(distinctModels), strings.Join(distinctModels, ", "), strings.Join(causes, "; ")),
			hint,
		)
	}

	// 6. Multi-Model clean completion (>=2 distinct models).
	if len(distinctModels) >= 2 {
		expl := fmt.Sprintf("Multi-model reasoning completed across %d distinct models (%s) without degradation.", len(distinctModels), strings.Join(distinctModels, ", "))
		if mr.ReusedCachedSynthesis {
			expl = fmt.Sprintf("Multi-model reasoning reused verified cached synthesis across %d distinct models (%s) without degradation.", len(distinctModels), strings.Join(distinctModels, ", "))
		}
		return makeResult(types.ReasoningStatusMultiModel, expl, "")
	}

	// 7. Single Model clean completion (1 model).
	expl := fmt.Sprintf("Single-model reasoning completed with %s without degradation.", distinctModels[0])
	if mr.ReusedCachedSynthesis {
		expl = fmt.Sprintf("Single-model reasoning reused verified cached synthesis from %s without degradation.", distinctModels[0])
	}
	return makeResult(
		types.ReasoningStatusSingleModel,
		expl,
		"Configure a second distinct model family and set reasoning_depth=\"deep\" for independent multi-model reasoning.",
	)
}

// applyReasoningExecutionStatus propagates the single deterministic 7-state classification
// across top-level ProjectResponse (all 7 actions), DeveloperSummary, ModelReasoning, and
// ImprovementReport so every surface stays 100% consistent.
func applyReasoningExecutionStatus(
	resp *transport.ProjectResponse,
	req transport.ProjectRequest,
	focusInvalidOrEmpty bool,
) {
	if resp == nil {
		return
	}
	cls := classifyReasoningExecutionStatus(resp, req, focusInvalidOrEmpty)
	resp.ReasoningStatus = cls.Status
	resp.ReasoningStatusLabel = cls.Label
	resp.ReasoningStatusExplanation = cls.Explanation
	resp.DeeperReasoningHint = cls.Hint
	if resp.DeveloperSummary != nil {
		resp.DeveloperSummary.ReasoningStatus = cls.Status
		resp.DeveloperSummary.ReasoningStatusLabel = cls.Label
		resp.DeveloperSummary.ReasoningStatusExplanation = cls.Explanation
		resp.DeveloperSummary.DeeperReasoningHint = cls.Hint
	}
	if resp.ModelReasoning != nil {
		resp.ModelReasoning.ReasoningStatus = cls.Status
		resp.ModelReasoning.ReasoningStatusLabel = cls.Label
		resp.ModelReasoning.ReasoningStatusExplanation = cls.Explanation
		resp.ModelReasoning.DeeperReasoningHint = cls.Hint
	}
	if resp.Improvement != nil {
		resp.Improvement.ReasoningStatus = cls.Status
		resp.Improvement.ReasoningStatusLabel = cls.Label
		resp.Improvement.ReasoningStatusExplanation = cls.Explanation
		resp.Improvement.DeeperReasoningHint = cls.Hint
	}
}
