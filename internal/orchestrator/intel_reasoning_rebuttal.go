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
