package intel

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"time"
	"unicode"

	"crossverify/internal/pathutil"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

const (
	defaultImpactMaxDepth     = 3
	maxImpactMaxDepth         = 10
	defaultImpactMaxFiles     = defaultGraphMaxFiles
	impactMonolithFileBytes   = 16 * 1024
	impactMonolithSymbolCount = 12
	impactHighFanOutCount     = 5
	impactWideExportCount     = 8
	impactMaxAutoTargets      = 12
	impactMaxReqConflicts     = 24
	impactMaxSimplifications  = 16
	impactMaxPromptNodes      = 40
	impactMaxPromptPaths      = 120
)

// ImpactOptions configures a 9-dimension deterministic system-level impact analysis.
type ImpactOptions struct {
	TargetPaths      []string
	ProposedChange   string
	MaxDepth         int // default 3, max 10
	MaxFiles         int // default 2000
	CrossSessionRefs []types.CrossSessionRef
}

type impactModuleTopology struct {
	targetModules                map[string]bool
	directImpactedModules        map[string]bool
	directAuthModules            map[string]bool // directImpactedModules reached via >=1 authoritative edge
	transitiveImpactedModules    map[string]bool
	blastModules                 map[string]bool // target + direct + transitive importers
	forwardDepModules            map[string]bool // internal modules imported by blastModules
	importerDepth                map[string]int  // module -> min reverse hops from targetModules
	moduleFanIn                  map[string]int  // module -> count of distinct importing modules in graph
	moduleFanOut                 map[string]int  // module -> count of distinct outgoing imports/deps in graph
	internalEdges                []types.KnowledgeEdge
	externalDeps                 map[string]types.KnowledgeNode
	externalDepEdges             []types.KnowledgeEdge
	symbolLinkedTests            map[string]types.KnowledgeNode // test node ID -> symbol-level EdgeTests hits
	usedNonAuthoritativeBlast    bool                           // true if any traversed blast edge is lexical/cross-language (INV-13)
	usedNonAuthoritativeTests    bool                           // true if any symbol-level test link is non-authoritative
	usedNonAuthoritativeCrossSvc bool                           // true if any cross-language service link contributed to blast radius
}

// AnalyzeImpact performs a deterministic 9-dimension system-level impact analysis over g,
// filtering every node, edge, path, and cross-session reference through live sb.IsSensitivePath,
// enforcing F-004/F-008 epistemic gates, and redacting all emitted text via sandbox.RedactSecrets.
func AnalyzeImpact(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	opts ImpactOptions,
) (types.SystemImpactReport, error) {
	if sb == nil {
		return types.SystemImpactReport{}, errors.New("sandbox is nil")
	}
	if g == nil {
		return types.SystemImpactReport{}, errors.New("knowledge graph is nil")
	}
	trimmedChange := strings.TrimSpace(opts.ProposedChange)
	if len(opts.TargetPaths) == 0 && trimmedChange == "" {
		return types.SystemImpactReport{}, errors.New("at least one of target_paths or proposed_change is required")
	}

	maxDepth := opts.MaxDepth
	if maxDepth <= 0 {
		maxDepth = defaultImpactMaxDepth
	}
	if maxDepth > maxImpactMaxDepth {
		maxDepth = maxImpactMaxDepth
	}
	maxFiles := opts.MaxFiles
	if maxFiles <= 0 {
		maxFiles = defaultImpactMaxFiles
	}

	var warnings []string
	var resolvedTargets []string
	if len(opts.TargetPaths) > 0 {
		var err error
		resolvedTargets, err = impactResolveTargetPaths(sb, opts.TargetPaths)
		if err != nil {
			return types.SystemImpactReport{}, err
		}
	} else {
		resolvedTargets = impactMatchTargetsFromProposal(sb, g, trimmedChange)
		if len(resolvedTargets) == 0 {
			warnings = appendUniqueWarning(warnings, "proposed_change did not match any indexed module or file in knowledge graph")
		}
	}

	safeCrossRefs := filterSafeCrossSessionRefsLive(sb, opts.CrossSessionRefs)
	safeNodes, fwd, rev := buildGraphAdjacency(sb, g)

	// Compute transitive blast radius via RunQuery when we have resolved targets.
	var blastQuery types.GraphQueryResult
	if len(resolvedTargets) > 0 {
		var err error
		blastQuery, err = RunQuery(sb, g, types.QueryBlastRadius, "", resolvedTargets, maxDepth, safeCrossRefs)
		if err != nil {
			return types.SystemImpactReport{}, fmt.Errorf("blast radius query: %w", err)
		}
		for _, w := range blastQuery.Warnings {
			warnings = appendUniqueWarning(warnings, w)
		}
	}

	topo := impactBuildTopology(sb, g, safeNodes, fwd, rev, resolvedTargets, blastQuery, maxDepth)

	// Build positive-closure paths (target + blast radius + forward internal dependencies)
	// and exhaustive blast scope paths (strictly sensitive-filtered; unrelated README.md is
	// excluded from blastPaths unless explicitly targeted or directly connected by graph edges).
	directAndBlastPaths, blastPaths := impactCollectScopePaths(sb, g, resolvedTargets, blastQuery, topo)

	// Run BOTH positive-path closure revalidation AND full-scope exhaustive revalidation (F-004, F-008).
	posValid, posStale := RevalidatePositivePaths(sb, g, directAndBlastPaths)
	exhaustiveConfirmed, exhClosureValid, inventoryDrifted, exhStale, exhWarnings := RevalidateExhaustiveScope(sb, g, blastPaths, maxFiles)
	for _, w := range exhWarnings {
		warnings = appendUniqueWarning(warnings, w)
	}
	if g.DenyPolicyDigest != sb.DenyPolicyDigest() {
		inventoryDrifted = true
		exhaustiveConfirmed = false
		warnings = appendUniqueWarning(warnings, "sandbox deny policy changed since graph sync")
	}

	closureVerified := posValid && exhClosureValid
	if !posValid {
		warnings = appendUniqueWarning(warnings, "one or more target or blast-radius files failed positive revalidation")
	}
	if !exhaustiveConfirmed && len(resolvedTargets) > 0 {
		warnings = appendUniqueWarning(warnings, "exhaustive impact dimensions (related_modules, affected_tests) downgraded to INFERRED because exhaustive scope verification failed")
	}

	// Merge and sanitize stale paths so sensitive paths never leak into the report.
	staleSet := make(map[string]struct{}, len(posStale)+len(exhStale))
	filteredSensitiveStale := false
	for _, sp := range append(append([]string{}, posStale...), exhStale...) {
		norm := normalizeSlashPath(sp)
		if norm == "" || norm == "." {
			continue
		}
		if sb.IsSensitivePath(norm) {
			filteredSensitiveStale = true
			continue
		}
		staleSet[norm] = struct{}{}
	}
	if filteredSensitiveStale {
		warnings = appendUniqueWarning(warnings, "omitted sensitive path from stale_paths")
	}
	var stalePaths []string
	if len(staleSet) > 0 {
		stalePaths = make([]string, 0, len(staleSet))
		for sp := range staleSet {
			stalePaths = append(stalePaths, sp)
		}
		sort.Strings(stalePaths)
	}

	scopedCrossRefs := impactFilterCrossSessionRefsForScope(safeCrossRefs, blastPaths, resolvedTargets, topo.blastModules)
	canConfirmExhaustive := exhaustiveConfirmed && len(resolvedTargets) > 0

	// Build all 9 impact dimensions.
	relatedModules := impactBuildRelatedModules(sb, safeNodes, topo, canConfirmExhaustive, closureVerified, inventoryDrifted)
	publicInterfaces := impactBuildPublicInterfaces(sb, g, safeNodes, resolvedTargets, topo, canConfirmExhaustive)
	existingBehavior := impactBuildExistingBehavior(sb, safeNodes, topo, scopedCrossRefs, closureVerified, inventoryDrifted)
	dataStructures := impactBuildDataStructures(sb, g, safeNodes, resolvedTargets, blastPaths, topo, canConfirmExhaustive)
	dependencies := impactBuildDependencies(sb, safeNodes, topo, canConfirmExhaustive, closureVerified, inventoryDrifted)
	affectedTests, testWarnings := impactBuildAffectedTests(sb, safeNodes, topo, canConfirmExhaustive, closureVerified, inventoryDrifted)
	for _, w := range testWarnings {
		warnings = appendUniqueWarning(warnings, w)
	}
	performance := impactBuildPerformance(sb, safeNodes, topo, closureVerified, inventoryDrifted)
	userExperience := impactBuildUserExperience(sb, g, safeNodes, resolvedTargets, blastPaths, topo, trimmedChange, closureVerified, inventoryDrifted)
	backwardCompat := impactBuildBackwardCompatibility(sb, safeNodes, resolvedTargets, topo, trimmedChange, closureVerified, inventoryDrifted)

	reqConflicts := impactDetectRequirementConflicts(sb, safeNodes, resolvedTargets, blastPaths, topo, trimmedChange, scopedCrossRefs)
	simplifications := impactDetectSimplifications(sb, g, safeNodes, resolvedTargets, topo)

	report := types.SystemImpactReport{
		WorkspaceHash:               g.WorkspaceHash,
		TargetPaths:                 resolvedTargets,
		ProposedChange:              redactText(trimmedChange),
		RelatedModules:              relatedModules,
		PublicInterfaces:            publicInterfaces,
		ExistingBehavior:            existingBehavior,
		DataStructures:              dataStructures,
		Dependencies:                dependencies,
		AffectedTests:               affectedTests,
		Performance:                 performance,
		UserExperience:              userExperience,
		BackwardCompatibility:       backwardCompat,
		RequirementConflicts:        reqConflicts,
		SimplificationOpportunities: simplifications,
		CrossSessionRefs:            scopedCrossRefs,
		ClosureVerified:             closureVerified,
		InventoryDrifted:            inventoryDrifted,
		StalePaths:                  stalePaths,
		Warnings:                    warnings,
		GeneratedAt:                 time.Now().UTC().Round(0),
	}

	impactRedactReport(&report)
	return report, nil
}

func impactResolveTargetPaths(sb *sandbox.Sandbox, rawPaths []string) ([]string, error) {
	root := sb.Root()
	seen := make(map[string]struct{}, len(rawPaths))
	resolved := make([]string, 0, len(rawPaths))

	for _, raw := range rawPaths {
		cand := ParseCitationPath(raw)
		if cand == "" {
			return nil, fmt.Errorf("invalid empty target path %q", redactText(raw))
		}
		_, relSlash, _, err := pathutil.ResolveWorkspacePath(cand, root, true)
		if err != nil {
			return nil, fmt.Errorf("invalid target path %q: %w", redactText(raw), err)
		}
		relNorm := normalizeSlashPath(relSlash)
		if relNorm == "" {
			return nil, fmt.Errorf("invalid target path %q", redactText(raw))
		}
		if sb.IsSensitivePath(relNorm) || sb.IsSensitivePath(cand) {
			return nil, fmt.Errorf("target path %q is blocked by sandbox deny policy", redactText(relNorm))
		}
		if _, dup := seen[relNorm]; dup {
			continue
		}
		seen[relNorm] = struct{}{}
		resolved = append(resolved, relNorm)
	}
	if len(resolved) == 0 {
		return nil, errors.New("no valid target paths provided")
	}
	sort.Strings(resolved)
	return resolved, nil
}

var impactStopWords = map[string]bool{
	"a": true, "an": true, "the": true, "and": true, "or": true, "but": true,
	"for": true, "from": true, "into": true, "onto": true, "with": true, "without": true,
	"to": true, "of": true, "in": true, "on": true, "at": true, "by": true, "as": true,
	"is": true, "are": true, "was": true, "were": true, "be": true, "been": true, "being": true,
	"it": true, "its": true, "this": true, "that": true, "these": true, "those": true,
	"we": true, "our": true, "you": true, "your": true, "they": true, "their": true,
	"do": true, "does": true, "did": true, "will": true, "would": true, "should": true,
	"could": true, "can": true, "may": true, "might": true, "must": true, "shall": true,
	"not": true, "no": true, "all": true, "any": true, "some": true, "each": true,
	"if": true, "then": true, "else": true, "when": true, "while": true, "where": true,
	"new": true, "old": true, "use": true, "using": true, "used": true, "make": true,
	"add": true, "update": true, "change": true, "modify": true, "fix": true, "code": true,
	"file": true, "files": true, "pkg": true, "package": true, "module": true, "modules": true,
}

func impactSplitIdentifier(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	runes := []rune(s)
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if i > 0 && unicode.IsUpper(r) && len(cur) > 0 {
			prev := runes[i-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower) {
				flush()
			}
		}
		cur = append(cur, unicode.ToLower(r))
	}
	flush()
	return out
}

func impactTokenize(text string) []string {
	rawTokens := impactSplitIdentifier(text)
	if len(rawTokens) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(rawTokens))
	out := make([]string, 0, len(rawTokens))
	for _, tok := range rawTokens {
		if len(tok) < 2 || impactStopWords[tok] {
			continue
		}
		if _, dup := seen[tok]; dup {
			continue
		}
		seen[tok] = struct{}{}
		out = append(out, tok)
	}
	sort.Strings(out)
	return out
}

func impactOverlapTokens(a, b []string) []string {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	setB := make(map[string]struct{}, len(b))
	for _, tok := range b {
		setB[tok] = struct{}{}
	}
	var overlap []string
	for _, tok := range a {
		if _, ok := setB[tok]; ok {
			overlap = append(overlap, tok)
		}
	}
	return overlap
}

func impactMatchTargetsFromProposal(sb *sandbox.Sandbox, g *types.ProjectKnowledgeGraph, proposal string) []string {
	propTokens := impactTokenize(proposal)
	lowProposal := strings.ToLower(proposal)
	if len(propTokens) == 0 && strings.TrimSpace(lowProposal) == "" {
		return nil
	}

	codeScores := make(map[string]int)
	docScores := make(map[string]int)
	addScore := func(relPath string, delta int) {
		if delta <= 0 {
			return
		}
		norm := normalizeSlashPath(relPath)
		if norm == "" || norm == "." || sb.IsSensitivePath(norm) {
			return
		}
		fs, ok := g.Files[norm]
		if !ok {
			return
		}
		if fs.ExtractorKind == ExtractorMarkdown || isDocFocusPath(norm) {
			docScores[norm] += delta
			return
		}
		codeScores[norm] += delta
	}

	// Score directly against indexed safe file paths.
	for fp := range g.Files {
		if sb.IsSensitivePath(fp) {
			continue
		}
		lowFP := strings.ToLower(fp)
		if strings.Contains(lowProposal, lowFP) {
			addScore(fp, 10)
			continue
		}
		baseNoExt := strings.TrimSuffix(path.Base(fp), path.Ext(fp))
		fpTokens := impactTokenize(fp + " " + baseNoExt)
		if ov := impactOverlapTokens(propTokens, fpTokens); len(ov) > 0 {
			addScore(fp, len(ov)*3)
		}
	}

	// Score against safe nodes (module names, symbol names, requirement titles).
	matchedReqTokens := make(map[string]bool)
	for _, n := range g.Nodes {
		if !isSafeGraphNode(sb, n) {
			continue
		}
		switch n.Kind {
		case types.NodeModule:
			if n.Module != "" && n.Module != "." && strings.Contains(lowProposal, strings.ToLower(n.Module)) {
				for _, sp := range n.SourcePaths {
					if !isTestFocusPath(sp) {
						addScore(sp, 8)
					}
				}
				continue
			}
			ov := impactOverlapTokens(propTokens, impactTokenize(n.Module+" "+n.Name))
			if len(ov) > 0 {
				for _, sp := range n.SourcePaths {
					if !isTestFocusPath(sp) {
						addScore(sp, len(ov)*3)
					}
				}
			}
		case types.NodeFunction, types.NodeAPI, types.NodeDataModel, types.NodeFeature:
			if n.Name != "" && len(n.Name) >= 3 && strings.Contains(lowProposal, strings.ToLower(n.Name)) {
				addScore(n.Path, 7)
				continue
			}
			ov := impactOverlapTokens(propTokens, impactTokenize(n.Name+" "+n.Module))
			if len(ov) > 0 {
				addScore(n.Path, len(ov)*4)
			}
		case types.NodeRequirement:
			ov := impactOverlapTokens(propTokens, impactTokenize(n.Name+" "+n.Summary))
			if len(ov) > 0 {
				addScore(n.Path, len(ov)*2)
				for _, tok := range impactTokenize(n.Name + " " + n.Summary) {
					matchedReqTokens[tok] = true
				}
			}
		}
	}

	// If requirements matched proposal, also gently boost code files whose module/symbol
	// tokens appear in both the proposal and the matched requirement text.
	if len(matchedReqTokens) > 0 {
		for _, n := range g.Nodes {
			if !isSafeGraphNode(sb, n) || n.Path == "" {
				continue
			}
			if n.Kind != types.NodeDataModel && n.Kind != types.NodeAPI && n.Kind != types.NodeFunction {
				continue
			}
			for _, tok := range impactTokenize(n.Name + " " + n.Module) {
				if matchedReqTokens[tok] {
					addScore(n.Path, 2)
				}
			}
		}
	}

	scores := codeScores
	if len(scores) == 0 {
		scores = docScores
	}
	if len(scores) == 0 {
		return nil
	}

	type scoredPath struct {
		path  string
		score int
	}
	ranked := make([]scoredPath, 0, len(scores))
	maxScore := 0
	for p, sc := range scores {
		ranked = append(ranked, scoredPath{path: p, score: sc})
		if sc > maxScore {
			maxScore = sc
		}
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].score != ranked[j].score {
			return ranked[i].score > ranked[j].score
		}
		return ranked[i].path < ranked[j].path
	})

	minScore := maxScore / 2
	if minScore < 2 {
		minScore = 2
	}
	if maxScore < minScore {
		minScore = maxScore
	}

	var matched []string
	for _, item := range ranked {
		if item.score < minScore {
			break
		}
		matched = append(matched, item.path)
		if len(matched) >= impactMaxAutoTargets {
			break
		}
	}
	sort.Strings(matched)
	return matched
}

func impactBuildTopology(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	safeNodes map[string]types.KnowledgeNode,
	fwd map[string][]types.KnowledgeEdge,
	rev map[string][]types.KnowledgeEdge,
	resolvedTargets []string,
	blastQuery types.GraphQueryResult,
	maxDepth int,
) impactModuleTopology {
	topo := impactModuleTopology{
		targetModules:             make(map[string]bool),
		directImpactedModules:     make(map[string]bool),
		directAuthModules:         make(map[string]bool),
		transitiveImpactedModules: make(map[string]bool),
		blastModules:              make(map[string]bool),
		forwardDepModules:         make(map[string]bool),
		importerDepth:             make(map[string]int),
		moduleFanIn:               make(map[string]int),
		moduleFanOut:              make(map[string]int),
		externalDeps:              make(map[string]types.KnowledgeNode),
		symbolLinkedTests:         make(map[string]types.KnowledgeNode),
	}

	// Compute whole-graph module fan-in / fan-out over safe nodes & edges.
	inSets := make(map[string]map[string]bool)
	outSets := make(map[string]map[string]bool)
	for fromID, edges := range fwd {
		fromNode, ok := safeNodes[fromID]
		if !ok || fromNode.Kind != types.NodeModule || fromNode.Module == "" {
			continue
		}
		for _, e := range edges {
			if e.Kind != types.EdgeImports && e.Kind != types.EdgeDependsOn {
				continue
			}
			toNode, ok := safeNodes[e.ToID]
			if !ok {
				continue
			}
			if outSets[fromNode.Module] == nil {
				outSets[fromNode.Module] = make(map[string]bool)
			}
			outSets[fromNode.Module][e.ToID] = true
			if toNode.Kind == types.NodeModule && toNode.Module != "" && toNode.Module != fromNode.Module {
				if inSets[toNode.Module] == nil {
					inSets[toNode.Module] = make(map[string]bool)
				}
				inSets[toNode.Module][fromNode.Module] = true
			}
		}
	}
	for mod, s := range inSets {
		topo.moduleFanIn[mod] = len(s)
	}
	for mod, s := range outSets {
		topo.moduleFanOut[mod] = len(s)
	}

	// Identify direct target modules from resolvedTargets.
	for _, n := range safeNodes {
		if !nodeMatchesTargetPaths(n, resolvedTargets) {
			continue
		}
		if n.Kind == types.NodeModule && n.Module != "" {
			topo.targetModules[n.Module] = true
		} else if n.Module != "" {
			if _, ok := safeNodes["module:"+n.Module]; ok {
				topo.targetModules[n.Module] = true
			}
		}
	}
	for _, tp := range resolvedTargets {
		if _, ok := safeNodes["module:"+tp]; ok {
			topo.targetModules[tp] = true
		} else if mod := moduleDirForPath(tp); mod != "" {
			if _, ok := safeNodes["module:"+mod]; ok {
				topo.targetModules[mod] = true
			}
		}
	}

	// Reverse BFS from target modules to classify direct (depth 1) vs transitive (depth >= 2) importers.
	type qItem struct {
		mod   string
		depth int
	}
	queue := make([]qItem, 0, len(topo.targetModules))
	for mod := range topo.targetModules {
		topo.blastModules[mod] = true
		topo.importerDepth[mod] = 0
		queue = append(queue, qItem{mod: mod, depth: 0})
	}
	sort.Slice(queue, func(i, j int) bool { return queue[i].mod < queue[j].mod })

	internalEdgeMap := make(map[string]types.KnowledgeEdge)
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur.depth >= maxDepth {
			continue
		}
		modID := "module:" + cur.mod
		for _, e := range rev[modID] {
			if !isDependencyEdgeKind(e.Kind) {
				continue
			}
			srcNode, ok := safeNodes[e.FromID]
			if !ok || srcNode.Kind != types.NodeModule || srcNode.Module == "" {
				continue
			}
			internalEdgeMap[e.ID] = e
			if !IsAuthoritativeSemanticEdge(e) {
				topo.usedNonAuthoritativeBlast = true
				if e.Metadata != nil && e.Metadata["cross_language_service"] == "true" {
					topo.usedNonAuthoritativeCrossSvc = true
				}
			}
			nextDepth := cur.depth + 1
			if nextDepth == 1 && !topo.targetModules[srcNode.Module] && IsAuthoritativeSemanticEdge(e) {
				topo.directAuthModules[srcNode.Module] = true
			}
			if prev, seen := topo.importerDepth[srcNode.Module]; !seen || nextDepth < prev {
				topo.importerDepth[srcNode.Module] = nextDepth
				topo.blastModules[srcNode.Module] = true
				if !topo.targetModules[srcNode.Module] {
					if nextDepth == 1 {
						topo.directImpactedModules[srcNode.Module] = true
						delete(topo.transitiveImpactedModules, srcNode.Module)
					} else if !topo.directImpactedModules[srcNode.Module] {
						topo.transitiveImpactedModules[srcNode.Module] = true
					}
				}
				queue = append(queue, qItem{mod: srcNode.Module, depth: nextDepth})
			}
		}
	}

	// Traverse symbol-level semantic edges (EdgeCalls, EdgeImplements, EdgeAffects, EdgeTests,
	// and cross-language service EdgeDependsOn) from target/blast symbols to elevate module & test recall
	// while tracking edge provenance so lexical/cross-language inferences NEVER mis-promote to CONFIRMED.
	targetSymIDs := make([]string, 0)
	for id, n := range safeNodes {
		if n.Kind != types.NodeFunction && n.Kind != types.NodeDataModel && n.Kind != types.NodeAPI {
			continue
		}
		if nodeMatchesTargetPaths(n, resolvedTargets) || topo.targetModules[n.Module] {
			targetSymIDs = append(targetSymIDs, id)
		}
	}
	sort.Strings(targetSymIDs)
	symVisited := make(map[string]bool, len(targetSymIDs))
	type symQItem struct {
		id    string
		depth int
	}
	symQueue := make([]symQItem, 0, len(targetSymIDs))
	for _, id := range targetSymIDs {
		symVisited[id] = true
		symQueue = append(symQueue, symQItem{id: id, depth: 0})
	}
	for len(symQueue) > 0 {
		cur := symQueue[0]
		symQueue = symQueue[1:]
		if cur.depth >= maxDepth {
			continue
		}
		for _, e := range rev[cur.id] {
			switch e.Kind {
			case types.EdgeCalls, types.EdgeImplements, types.EdgeAffects, types.EdgeDependsOn:
				srcNode, ok := safeNodes[e.FromID]
				if !ok {
					continue
				}
				internalEdgeMap[e.ID] = e
				if !IsAuthoritativeSemanticEdge(e) {
					topo.usedNonAuthoritativeBlast = true
					if e.Metadata != nil && e.Metadata["cross_language_service"] == "true" {
						topo.usedNonAuthoritativeCrossSvc = true
					}
				}
				if srcNode.Module != "" && srcNode.Module != "." {
					if _, modOK := safeNodes["module:"+srcNode.Module]; modOK {
						if cur.depth == 0 && !topo.targetModules[srcNode.Module] && IsAuthoritativeSemanticEdge(e) {
							topo.directAuthModules[srcNode.Module] = true
						}
						if !topo.blastModules[srcNode.Module] {
							topo.blastModules[srcNode.Module] = true
							if !topo.targetModules[srcNode.Module] {
								if cur.depth == 0 {
									topo.directImpactedModules[srcNode.Module] = true
								} else {
									topo.transitiveImpactedModules[srcNode.Module] = true
								}
							}
						}
					}
				}
				if !symVisited[srcNode.ID] {
					symVisited[srcNode.ID] = true
					symQueue = append(symQueue, symQItem{id: srcNode.ID, depth: cur.depth + 1})
				}
			case types.EdgeTests:
				srcNode, ok := safeNodes[e.FromID]
				if !ok || srcNode.Kind != types.NodeTest {
					continue
				}
				topo.symbolLinkedTests[srcNode.ID] = srcNode
				if !IsAuthoritativeSemanticEdge(e) {
					topo.usedNonAuthoritativeTests = true
				}
			}
		}
	}

	// Ensure any module discovered by RunQuery(QueryBlastRadius) is also reflected.
	for _, n := range blastQuery.Nodes {
		if !isSafeGraphNode(sb, n) || n.Kind != types.NodeModule || n.Module == "" {
			continue
		}
		if !topo.blastModules[n.Module] {
			topo.blastModules[n.Module] = true
			if !topo.targetModules[n.Module] {
				topo.transitiveImpactedModules[n.Module] = true
			}
		}
	}
	for _, e := range blastQuery.Edges {
		if !isSafeGraphEdge(sb, e) {
			continue
		}
		if e.Kind == types.EdgeImports || e.Kind == types.EdgeDependsOn {
			fromN, ok1 := safeNodes[e.FromID]
			toN, ok2 := safeNodes[e.ToID]
			if ok1 && ok2 && fromN.Kind == types.NodeModule && toN.Kind == types.NodeModule {
				internalEdgeMap[e.ID] = e
			}
		}
	}

	// Forward BFS up to maxDepth from blastModules to capture internal & external dependencies.
	fwdQueue := make([]qItem, 0, len(topo.blastModules))
	fwdVisited := make(map[string]bool, len(topo.blastModules))
	for mod := range topo.blastModules {
		fwdVisited[mod] = true
		fwdQueue = append(fwdQueue, qItem{mod: mod, depth: 0})
	}
	sort.Slice(fwdQueue, func(i, j int) bool { return fwdQueue[i].mod < fwdQueue[j].mod })

	extEdgeMap := make(map[string]types.KnowledgeEdge)
	importedExternalNames := make(map[string]bool)

	for len(fwdQueue) > 0 {
		cur := fwdQueue[0]
		fwdQueue = fwdQueue[1:]
		if cur.depth >= maxDepth {
			continue
		}
		modID := "module:" + cur.mod
		for _, e := range fwd[modID] {
			if e.Kind != types.EdgeImports && e.Kind != types.EdgeDependsOn {
				continue
			}
			dstNode, ok := safeNodes[e.ToID]
			if !ok {
				continue
			}
			switch dstNode.Kind {
			case types.NodeModule:
				internalEdgeMap[e.ID] = e
				if dstNode.Module != "" && !topo.blastModules[dstNode.Module] {
					topo.forwardDepModules[dstNode.Module] = true
				}
				if dstNode.Module != "" && !fwdVisited[dstNode.Module] {
					fwdVisited[dstNode.Module] = true
					fwdQueue = append(fwdQueue, qItem{mod: dstNode.Module, depth: cur.depth + 1})
				}
			case types.NodeDependency:
				topo.externalDeps[dstNode.ID] = dstNode
				extEdgeMap[e.ID] = e
				if dstNode.Name != "" {
					importedExternalNames[dstNode.Name] = true
				}
				if imp := e.Metadata["import_path"]; imp != "" {
					importedExternalNames[imp] = true
				}
			}
		}
	}

	// Link manifest NodeDependency nodes when a manifest file is targeted OR matches an external import prefix.
	targetManifest := false
	for _, tp := range resolvedTargets {
		if fs, ok := g.Files[tp]; ok && fs.ExtractorKind == ExtractorManifest {
			targetManifest = true
			break
		}
	}
	for id, n := range safeNodes {
		if n.Kind != types.NodeProject {
			continue
		}
		projTargeted := targetManifest && nodeMatchesTargetPaths(n, resolvedTargets)
		for _, e := range fwd[id] {
			if e.Kind != types.EdgeDependsOn {
				continue
			}
			depNode, ok := safeNodes[e.ToID]
			if !ok || depNode.Kind != types.NodeDependency {
				continue
			}
			matched := projTargeted
			if !matched && depNode.Name != "" {
				for imp := range importedExternalNames {
					if imp == depNode.Name || strings.HasPrefix(imp, depNode.Name+"/") {
						matched = true
						break
					}
				}
			}
			if matched {
				topo.externalDeps[depNode.ID] = depNode
				extEdgeMap[e.ID] = e
			}
		}
	}

	topo.internalEdges = make([]types.KnowledgeEdge, 0, len(internalEdgeMap))
	for _, e := range internalEdgeMap {
		topo.internalEdges = append(topo.internalEdges, e)
	}
	sort.Slice(topo.internalEdges, func(i, j int) bool { return topo.internalEdges[i].ID < topo.internalEdges[j].ID })

	topo.externalDepEdges = make([]types.KnowledgeEdge, 0, len(extEdgeMap))
	for _, e := range extEdgeMap {
		topo.externalDepEdges = append(topo.externalDepEdges, e)
	}
	sort.Slice(topo.externalDepEdges, func(i, j int) bool { return topo.externalDepEdges[i].ID < topo.externalDepEdges[j].ID })

	return topo
}

func impactCollectScopePaths(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	resolvedTargets []string,
	blastQuery types.GraphQueryResult,
	topo impactModuleTopology,
) (directAndBlastPaths []string, blastPaths []string) {
	blastSet := make(map[string]bool)
	addSafe := func(dst map[string]bool, p string) {
		norm := normalizeSlashPath(p)
		if norm == "" || norm == "." || sb.IsSensitivePath(norm) {
			return
		}
		dst[norm] = true
	}

	for _, p := range expandClosurePaths(g, blastQuery.Nodes, blastQuery.Edges, resolvedTargets) {
		addSafe(blastSet, p)
	}

	// Include all non-markdown source files belonging to modules in blastModules.
	for _, n := range g.Nodes {
		if !isSafeGraphNode(sb, n) {
			continue
		}
		if n.Kind == types.NodeModule && topo.blastModules[n.Module] {
			for _, sp := range n.SourcePaths {
				addSafe(blastSet, sp)
			}
		}
	}

	directAndBlastSet := make(map[string]bool, len(blastSet))
	for p := range blastSet {
		directAndBlastSet[p] = true
	}

	// Include forward internal dependency module files in directAndBlastPaths (positive closure).
	for _, n := range g.Nodes {
		if !isSafeGraphNode(sb, n) {
			continue
		}
		if n.Kind == types.NodeModule && topo.forwardDepModules[n.Module] {
			for _, sp := range n.SourcePaths {
				addSafe(directAndBlastSet, sp)
			}
		}
	}
	for _, e := range topo.internalEdges {
		for _, sp := range e.SourcePaths {
			addSafe(directAndBlastSet, sp)
		}
	}
	for _, e := range topo.externalDepEdges {
		for _, sp := range e.SourcePaths {
			addSafe(directAndBlastSet, sp)
		}
	}

	blastPaths = impactSortedSetKeys(blastSet)
	directAndBlastPaths = impactSortedSetKeys(directAndBlastSet)
	return directAndBlastPaths, blastPaths
}

func impactSortedSetKeys(m map[string]bool) []string {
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

func impactNodeEvidenceRef(sb *sandbox.Sandbox, n types.KnowledgeNode) string {
	norm := normalizeSlashPath(n.Path)
	if norm == "" || norm == "." || (sb != nil && sb.IsSensitivePath(norm)) {
		for _, sp := range n.SourcePaths {
			spNorm := normalizeSlashPath(sp)
			if spNorm != "" && spNorm != "." && (sb == nil || !sb.IsSensitivePath(spNorm)) {
				return spNorm
			}
		}
		return ""
	}
	if n.Line > 0 {
		return fmt.Sprintf("%s:%d", norm, n.Line)
	}
	return norm
}

func impactAllGoAST(g *types.ProjectKnowledgeGraph, paths []string) bool {
	if g == nil || len(paths) == 0 {
		return false
	}
	for _, p := range paths {
		fs, ok := g.Files[p]
		if !ok || fs.ExtractorKind != ExtractorGoAST {
			return false
		}
	}
	return true
}

func impactSafePathSetFromNodes(sb *sandbox.Sandbox, nodes []types.KnowledgeNode) []string {
	set := make(map[string]bool)
	for _, n := range nodes {
		for _, sp := range n.SourcePaths {
			norm := normalizeSlashPath(sp)
			if norm != "" && norm != "." && (sb == nil || !sb.IsSensitivePath(norm)) {
				set[norm] = true
			}
		}
		if n.Kind == types.NodeFile && n.Path != "" {
			norm := normalizeSlashPath(n.Path)
			if norm != "" && norm != "." && (sb == nil || !sb.IsSensitivePath(norm)) {
				set[norm] = true
			}
		}
	}
	return impactSortedSetKeys(set)
}

func impactBuildRelatedModules(
	sb *sandbox.Sandbox,
	safeNodes map[string]types.KnowledgeNode,
	topo impactModuleTopology,
	canConfirmExhaustive bool,
	closureVerified bool,
	inventoryDrifted bool,
) types.ImpactDimensionDetail {
	items := impactSortedSetKeys(topo.blastModules)
	evSet := make(map[string]bool)
	for mod := range topo.blastModules {
		if mn, ok := safeNodes["module:"+mod]; ok {
			for _, sp := range mn.SourcePaths {
				norm := normalizeSlashPath(sp)
				if norm != "" && norm != "." && !sb.IsSensitivePath(norm) {
					evSet[norm] = true
				}
			}
		}
	}
	for _, e := range topo.internalEdges {
		for _, sp := range e.SourcePaths {
			norm := normalizeSlashPath(sp)
			if norm != "" && norm != "." && !sb.IsSensitivePath(norm) {
				evSet[norm] = true
			}
		}
	}

	directCount := len(topo.directImpactedModules)
	transCount := len(topo.transitiveImpactedModules)
	depCount := directCount + transCount

	severity := "low"
	switch {
	case depCount >= 2 || transCount >= 1 || len(items) >= 4:
		severity = "high"
	case depCount == 1:
		severity = "medium"
	}

	summary := "No related modules matched in the knowledge graph."
	if len(items) > 0 {
		summary = fmt.Sprintf(
			"Blast radius covers %d module(s): %d target, %d direct importer(s), and %d transitive importer(s).",
			len(items), len(topo.targetModules), directCount, transCount,
		)
		if len(topo.forwardDepModules) > 0 {
			summary += fmt.Sprintf(" Also depends on %d internal upstream module(s).", len(topo.forwardDepModules))
		}
	}

	tier := types.EpistemicInferred
	stale := !canConfirmExhaustive || !closureVerified || inventoryDrifted
	if canConfirmExhaustive && !topo.usedNonAuthoritativeBlast {
		tier = types.EpistemicConfirmed
		stale = false
	} else if closureVerified && !inventoryDrifted && topo.usedNonAuthoritativeBlast {
		stale = false
	}

	return types.ImpactDimensionDetail{
		Dimension:     "related_modules",
		Severity:      severity,
		EpistemicTier: tier,
		Summary:       summary,
		AffectedItems: items,
		EvidenceRefs:  impactSortedSetKeys(evSet),
		Stale:         stale,
	}
}

func impactBuildPublicInterfaces(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	safeNodes map[string]types.KnowledgeNode,
	resolvedTargets []string,
	topo impactModuleTopology,
	canConfirmExhaustive bool,
) types.ImpactDimensionDetail {
	scopeMods := make(map[string]bool, len(topo.targetModules)+len(topo.directImpactedModules))
	for m := range topo.targetModules {
		scopeMods[m] = true
	}
	for m := range topo.directImpactedModules {
		scopeMods[m] = true
	}

	var matched []types.KnowledgeNode
	targetAPIs := 0
	targetFuncs := 0
	for _, n := range safeNodes {
		if (n.Kind != types.NodeFunction && n.Kind != types.NodeAPI) || !n.Exported {
			continue
		}
		inTarget := nodeMatchesTargetPaths(n, resolvedTargets) || topo.targetModules[n.Module]
		inDirect := scopeMods[n.Module]
		if !inTarget && !inDirect {
			continue
		}
		matched = append(matched, n)
		if inTarget {
			if n.Kind == types.NodeAPI {
				targetAPIs++
			} else {
				targetFuncs++
			}
		}
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].ID < matched[j].ID })

	itemSet := make(map[string]bool, len(matched))
	evSet := make(map[string]bool, len(matched))
	for _, n := range matched {
		var label string
		if n.Kind == types.NodeAPI {
			label = fmt.Sprintf("api:%s [%s]", n.Name, n.Module)
		} else if recv := n.Metadata["receiver"]; recv != "" {
			label = fmt.Sprintf("%s.(%s).%s", n.Module, recv, n.Name)
		} else {
			label = fmt.Sprintf("%s.%s", n.Module, n.Name)
		}
		itemSet[label] = true
		if ref := impactNodeEvidenceRef(sb, n); ref != "" {
			evSet[ref] = true
		}
	}

	severity := "low"
	switch {
	case targetAPIs > 0 || (targetFuncs >= 3 && len(topo.directImpactedModules) > 0) || len(matched) >= 6:
		severity = "high"
	case len(matched) > 0:
		severity = "medium"
	}

	summary := "No exported functions or API surfaces found in target or directly impacted modules."
	if len(matched) > 0 {
		summary = fmt.Sprintf(
			"Found %d exported function/API symbol(s) across target and directly impacted modules (%d API surface(s) and %d exported function(s) directly in target scope).",
			len(matched), targetAPIs, targetFuncs,
		)
	}

	// Positive facts (exported interfaces in target/direct files) get CONFIRMED ONLY when
	// RevalidatePositivePaths passes on their SourcePaths, no matched node is Stale,
	// ExtractorKind == "go_ast", AND any non-target impacted module was reached via >=1
	// authoritative semantic edge (INV-13).
	tier := types.EpistemicInferred
	stale := false
	if len(matched) > 0 {
		anyNodeStale := false
		reachedOnlyNonAuth := false
		for _, n := range matched {
			if n.Stale {
				anyNodeStale = true
			}
			inTarget := nodeMatchesTargetPaths(n, resolvedTargets) || topo.targetModules[n.Module]
			if !inTarget && !topo.directAuthModules[n.Module] {
				reachedOnlyNonAuth = true
			}
		}
		srcPaths := impactSafePathSetFromNodes(sb, matched)
		posOK, _ := RevalidatePositivePaths(sb, g, srcPaths)
		if posOK && !anyNodeStale && impactAllGoAST(g, srcPaths) && !reachedOnlyNonAuth {
			tier = types.EpistemicConfirmed
		} else {
			stale = !posOK || anyNodeStale
		}
	} else {
		if canConfirmExhaustive && !topo.usedNonAuthoritativeBlast {
			tier = types.EpistemicConfirmed
		} else if !canConfirmExhaustive {
			stale = true
		}
	}

	return types.ImpactDimensionDetail{
		Dimension:     "public_interfaces",
		Severity:      severity,
		EpistemicTier: tier,
		Summary:       summary,
		AffectedItems: impactSortedSetKeys(itemSet),
		EvidenceRefs:  impactSortedSetKeys(evSet),
		Stale:         stale,
	}
}

func impactBuildExistingBehavior(
	sb *sandbox.Sandbox,
	safeNodes map[string]types.KnowledgeNode,
	topo impactModuleTopology,
	scopedCrossRefs []types.CrossSessionRef,
	closureVerified bool,
	inventoryDrifted bool,
) types.ImpactDimensionDetail {
	itemSet := make(map[string]bool)
	evSet := make(map[string]bool)

	featureCount := 0
	for _, n := range safeNodes {
		if n.Kind == types.NodeFeature && topo.blastModules[n.Module] {
			featureCount++
			itemSet[fmt.Sprintf("feature:%s (%s)", n.Name, n.Module)] = true
			if ref := impactNodeEvidenceRef(sb, n); ref != "" {
				evSet[ref] = true
			}
		}
	}
	for mod := range topo.blastModules {
		itemSet[fmt.Sprintf("module:%s", mod)] = true
		if mn, ok := safeNodes["module:"+mod]; ok {
			for _, sp := range mn.SourcePaths {
				norm := normalizeSlashPath(sp)
				if norm != "" && norm != "." && !sb.IsSensitivePath(norm) {
					evSet[norm] = true
				}
			}
		}
	}

	decisionCount := 0
	highFindingCount := 0
	for _, ref := range scopedCrossRefs {
		if ref.Kind == "decision" {
			decisionCount++
		}
		if ref.Kind == "finding" {
			sev := strings.ToUpper(strings.TrimSpace(ref.Severity))
			if sev == "HIGH" || sev == "CRITICAL" {
				highFindingCount++
			}
		}
		itemSet[fmt.Sprintf("%s:%s (audit=%s, digest=%s)", ref.Kind, ref.CanonicalID, ref.SourceAuditID, ref.RecordDigest)] = true
		for _, p := range ref.SafePaths {
			if p != "" && !sb.IsSensitivePath(p) {
				evSet[p] = true
			}
		}
	}

	severity := "low"
	switch {
	case decisionCount > 0 || highFindingCount > 0 || (len(topo.blastModules) >= 3 && featureCount > 0):
		severity = "high"
	case len(scopedCrossRefs) > 0 || featureCount > 0 || len(topo.directImpactedModules) > 0:
		severity = "medium"
	}

	summary := "No behavioral modules, features, or cross-session records matched blast radius."
	if len(topo.blastModules) > 0 || len(scopedCrossRefs) > 0 {
		summary = fmt.Sprintf(
			"Behavioral blast radius touches %d module(s), %d feature node(s), and %d cross-session record(s) (%d prior decision(s)).",
			len(topo.blastModules), featureCount, len(scopedCrossRefs), decisionCount,
		)
	}

	return types.ImpactDimensionDetail{
		Dimension:     "existing_behavior",
		Severity:      severity,
		EpistemicTier: types.EpistemicInferred,
		Summary:       summary,
		AffectedItems: impactSortedSetKeys(itemSet),
		EvidenceRefs:  impactSortedSetKeys(evSet),
		Stale:         !closureVerified || inventoryDrifted,
	}
}

func impactBuildDataStructures(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	safeNodes map[string]types.KnowledgeNode,
	resolvedTargets []string,
	blastPaths []string,
	topo impactModuleTopology,
	canConfirmExhaustive bool,
) types.ImpactDimensionDetail {
	blastPathSet := make(map[string]bool, len(blastPaths))
	for _, p := range blastPaths {
		blastPathSet[p] = true
	}

	var models []types.KnowledgeNode
	targetModels := 0
	for _, n := range safeNodes {
		if n.Kind != types.NodeDataModel || !n.Exported {
			continue
		}
		inTarget := nodeMatchesTargetPaths(n, resolvedTargets) || topo.targetModules[n.Module]
		inBlast := topo.blastModules[n.Module] || blastPathSet[normalizeSlashPath(n.Path)]
		if !inTarget && !inBlast {
			continue
		}
		models = append(models, n)
		if inTarget {
			targetModels++
		}
	}
	sort.Slice(models, func(i, j int) bool { return models[i].ID < models[j].ID })

	itemSet := make(map[string]bool, len(models))
	evSet := make(map[string]bool, len(models))
	for _, n := range models {
		typeKind := n.Metadata["type_kind"]
		if typeKind != "" {
			itemSet[fmt.Sprintf("%s.%s (%s)", n.Module, n.Name, typeKind)] = true
		} else {
			itemSet[fmt.Sprintf("%s.%s", n.Module, n.Name)] = true
		}
		if ref := impactNodeEvidenceRef(sb, n); ref != "" {
			evSet[ref] = true
		}
	}

	severity := "low"
	switch {
	case (targetModels > 0 && len(topo.directImpactedModules) > 0) || targetModels >= 3:
		severity = "high"
	case len(models) > 0:
		severity = "medium"
	}

	summary := "No exported data models (structs/interfaces) found in blast radius."
	if len(models) > 0 {
		summary = fmt.Sprintf(
			"Blast radius includes %d exported data structure(s) (%d directly in target scope).",
			len(models), targetModels,
		)
	}

	// Positive facts (exported data models) get CONFIRMED ONLY when RevalidatePositivePaths
	// passes on their SourcePaths, no matched node is Stale, AND ExtractorKind == "go_ast".
	tier := types.EpistemicInferred
	stale := false
	if len(models) > 0 {
		anyNodeStale := false
		for _, n := range models {
			if n.Stale {
				anyNodeStale = true
				break
			}
		}
		srcPaths := impactSafePathSetFromNodes(sb, models)
		posOK, _ := RevalidatePositivePaths(sb, g, srcPaths)
		if posOK && !anyNodeStale && impactAllGoAST(g, srcPaths) {
			tier = types.EpistemicConfirmed
		} else {
			stale = !posOK || anyNodeStale
		}
	} else {
		if canConfirmExhaustive {
			tier = types.EpistemicConfirmed
		} else {
			stale = true
		}
	}

	return types.ImpactDimensionDetail{
		Dimension:     "data_structures",
		Severity:      severity,
		EpistemicTier: tier,
		Summary:       summary,
		AffectedItems: impactSortedSetKeys(itemSet),
		EvidenceRefs:  impactSortedSetKeys(evSet),
		Stale:         stale,
	}
}

func impactBuildDependencies(
	sb *sandbox.Sandbox,
	safeNodes map[string]types.KnowledgeNode,
	topo impactModuleTopology,
	canConfirmExhaustive bool,
	closureVerified bool,
	inventoryDrifted bool,
) types.ImpactDimensionDetail {
	itemSet := make(map[string]bool)
	evSet := make(map[string]bool)

	internalCount := 0
	for _, e := range topo.internalEdges {
		fromN, ok1 := safeNodes[e.FromID]
		toN, ok2 := safeNodes[e.ToID]
		if !ok1 || !ok2 {
			continue
		}
		internalCount++
		itemSet[fmt.Sprintf("import:%s -> %s", fromN.Module, toN.Module)] = true
		for _, sp := range e.SourcePaths {
			norm := normalizeSlashPath(sp)
			if norm != "" && norm != "." && !sb.IsSensitivePath(norm) {
				evSet[norm] = true
			}
		}
	}

	extCount := 0
	for _, dep := range topo.externalDeps {
		extCount++
		eco := dep.Metadata["ecosystem"]
		if eco != "" {
			itemSet[fmt.Sprintf("dependency:%s (%s)", dep.Name, eco)] = true
		} else {
			itemSet[fmt.Sprintf("dependency:%s", dep.Name)] = true
		}
		for _, sp := range dep.SourcePaths {
			norm := normalizeSlashPath(sp)
			if norm != "" && norm != "." && !sb.IsSensitivePath(norm) {
				evSet[norm] = true
			}
		}
	}
	for _, e := range topo.externalDepEdges {
		for _, sp := range e.SourcePaths {
			norm := normalizeSlashPath(sp)
			if norm != "" && norm != "." && !sb.IsSensitivePath(norm) {
				evSet[norm] = true
			}
		}
	}

	totalLinks := internalCount + extCount
	severity := "low"
	switch {
	case totalLinks >= 4 || len(topo.transitiveImpactedModules) > 0:
		severity = "high"
	case totalLinks > 0:
		severity = "medium"
	}

	summary := "No internal module imports or external/manifest dependencies linked to blast radius."
	if totalLinks > 0 {
		summary = fmt.Sprintf(
			"Blast radius involves %d internal module import link(s) and %d external/manifest dependency node(s).",
			internalCount, extCount,
		)
	}

	tier := types.EpistemicInferred
	stale := !canConfirmExhaustive || !closureVerified || inventoryDrifted
	if canConfirmExhaustive && !topo.usedNonAuthoritativeBlast {
		tier = types.EpistemicConfirmed
		stale = false
	} else if closureVerified && !inventoryDrifted && topo.usedNonAuthoritativeBlast {
		stale = false
	}

	return types.ImpactDimensionDetail{
		Dimension:     "dependencies",
		Severity:      severity,
		EpistemicTier: tier,
		Summary:       summary,
		AffectedItems: impactSortedSetKeys(itemSet),
		EvidenceRefs:  impactSortedSetKeys(evSet),
		Stale:         stale,
	}
}

func impactBuildAffectedTests(
	sb *sandbox.Sandbox,
	safeNodes map[string]types.KnowledgeNode,
	topo impactModuleTopology,
	canConfirmExhaustive bool,
	closureVerified bool,
	inventoryDrifted bool,
) (types.ImpactDimensionDetail, []string) {
	itemSet := make(map[string]bool)
	evSet := make(map[string]bool)
	testedMods := make(map[string]bool)
	testFilesWithFuncs := make(map[string]bool)
	testFiles := make(map[string]bool)

	testNodeCount := 0
	for _, n := range safeNodes {
		if !topo.blastModules[n.Module] {
			continue
		}
		if n.Kind == types.NodeTest {
			testNodeCount++
			testedMods[n.Module] = true
			normP := normalizeSlashPath(n.Path)
			if normP != "" && normP != "." && !sb.IsSensitivePath(normP) {
				testFilesWithFuncs[normP] = true
				testFiles[normP] = true
			}
			itemSet[fmt.Sprintf("%s (%s)", n.Name, normP)] = true
			if ref := impactNodeEvidenceRef(sb, n); ref != "" {
				evSet[ref] = true
			}
		} else if n.Kind == types.NodeFile && (n.Metadata["is_test"] == "true" || isTestFocusPath(n.Path)) {
			normP := normalizeSlashPath(n.Path)
			if normP != "" && normP != "." && !sb.IsSensitivePath(normP) {
				testedMods[n.Module] = true
				testFiles[normP] = true
				evSet[normP] = true
			}
		}
	}
	// Include cross-module symbol-linked tests discovered via EdgeTests(test -> symbol).
	for _, n := range topo.symbolLinkedTests {
		normP := normalizeSlashPath(n.Path)
		if normP == "" || normP == "." || sb.IsSensitivePath(normP) {
			continue
		}
		label := fmt.Sprintf("%s (%s)", n.Name, normP)
		if !itemSet[label] {
			testNodeCount++
			itemSet[label] = true
			testFilesWithFuncs[normP] = true
			testFiles[normP] = true
			if n.Module != "" {
				testedMods[n.Module] = true
			}
			for mod := range topo.targetModules {
				testedMods[mod] = true
			}
			if ref := impactNodeEvidenceRef(sb, n); ref != "" {
				evSet[ref] = true
			}
		}
	}
	for tf := range testFiles {
		if !testFilesWithFuncs[tf] {
			itemSet[tf] = true
		}
	}

	// Check which impacted modules have zero tests.
	var untestedMods []string
	anyTargetUntested := false
	for mod := range topo.blastModules {
		if !testedMods[mod] {
			untestedMods = append(untestedMods, mod)
			if topo.targetModules[mod] {
				anyTargetUntested = true
			}
		}
	}
	sort.Strings(untestedMods)

	var testWarnings []string
	if len(untestedMods) > 0 {
		testWarnings = append(testWarnings, fmt.Sprintf("impacted module(s) have zero indexed tests: %s", strings.Join(untestedMods, ", ")))
	}

	severity := "low"
	switch {
	case len(topo.blastModules) > 0 && (len(testFiles) == 0 || anyTargetUntested || len(untestedMods) >= 2):
		severity = "high"
	case len(itemSet) > 0 || len(untestedMods) > 0:
		severity = "medium"
	}

	summary := "No affected tests or impacted modules detected."
	if len(topo.blastModules) > 0 {
		summary = fmt.Sprintf(
			"Found %d test node(s) across %d test file(s) covering %d/%d impacted module(s).",
			testNodeCount, len(testFiles), len(testedMods), len(topo.blastModules),
		)
		if len(untestedMods) > 0 {
			summary += fmt.Sprintf(" Warning: zero tests indexed for %s.", strings.Join(untestedMods, ", "))
		}
	}

	tier := types.EpistemicInferred
	stale := !canConfirmExhaustive || !closureVerified || inventoryDrifted
	if canConfirmExhaustive && !topo.usedNonAuthoritativeBlast && !topo.usedNonAuthoritativeTests {
		tier = types.EpistemicConfirmed
		stale = false
	} else if closureVerified && !inventoryDrifted && (topo.usedNonAuthoritativeBlast || topo.usedNonAuthoritativeTests) {
		stale = false
	}

	return types.ImpactDimensionDetail{
		Dimension:     "affected_tests",
		Severity:      severity,
		EpistemicTier: tier,
		Summary:       summary,
		AffectedItems: impactSortedSetKeys(itemSet),
		EvidenceRefs:  impactSortedSetKeys(evSet),
		Stale:         stale,
	}, testWarnings
}

var impactPerfIndicators = map[string]bool{
	"mutex": true, "rwmutex": true, "lock": true, "unlock": true, "atomic": true,
	"sync": true, "chan": true, "channel": true, "pool": true, "worker": true,
	"queue": true, "cache": true, "batch": true, "stream": true, "buffer": true,
	"io": true, "file": true, "walk": true, "read": true, "write": true, "flush": true,
	"http": true, "sql": true, "db": true, "query": true, "store": true, "index": true,
	"hash": true, "sha256": true, "marshal": true, "unmarshal": true, "encode": true,
	"decode": true, "parse": true, "scan": true, "regex": true, "exec": true,
	"conn": true, "socket": true, "sort": true, "compress": true,
}

func impactBuildPerformance(
	sb *sandbox.Sandbox,
	safeNodes map[string]types.KnowledgeNode,
	topo impactModuleTopology,
	closureVerified bool,
	inventoryDrifted bool,
) types.ImpactDimensionDetail {
	itemSet := make(map[string]bool)
	evSet := make(map[string]bool)

	hotModules := 0
	maxFanIn := 0
	for mod := range topo.blastModules {
		fi := topo.moduleFanIn[mod]
		if fi > maxFanIn {
			maxFanIn = fi
		}
		if fi >= 2 || (topo.targetModules[mod] && len(topo.blastModules) >= 3) {
			hotModules++
			itemSet[fmt.Sprintf("hot_path_module:%s (fan_in=%d)", mod, fi)] = true
			if mn, ok := safeNodes["module:"+mod]; ok {
				for _, sp := range mn.SourcePaths {
					norm := normalizeSlashPath(sp)
					if norm != "" && norm != "." && !sb.IsSensitivePath(norm) {
						evSet[norm] = true
					}
				}
			}
		}
	}

	perfSymbols := 0
	targetPerfSymbols := 0
	benchmarkCount := 0
	for _, n := range safeNodes {
		if !topo.blastModules[n.Module] {
			continue
		}
		if n.Kind == types.NodeTest {
			if n.Metadata["test_kind"] == "benchmark" || strings.HasPrefix(n.Name, "Benchmark") {
				benchmarkCount++
			}
			continue
		}
		if n.Kind != types.NodeFunction && n.Kind != types.NodeDataModel && n.Kind != types.NodeAPI {
			continue
		}
		toks := impactTokenize(n.Name + " " + n.Signature + " " + n.Summary)
		var matchedToks []string
		for _, t := range toks {
			if impactPerfIndicators[t] {
				matchedToks = append(matchedToks, t)
			}
		}
		if len(matchedToks) > 0 {
			perfSymbols++
			if topo.targetModules[n.Module] {
				targetPerfSymbols++
			}
			itemSet[fmt.Sprintf("perf_symbol:%s.%s (%s)", n.Module, n.Name, strings.Join(matchedToks, ","))] = true
			if ref := impactNodeEvidenceRef(sb, n); ref != "" {
				evSet[ref] = true
			}
		}
	}

	if len(topo.blastModules) > 0 && benchmarkCount == 0 {
		itemSet["unbenchmarked_blast_radius (0 Benchmark* tests)"] = true
	}

	hasConcreteIndicator := hotModules > 0 || perfSymbols > 0
	tier := types.EpistemicSpeculative
	if hasConcreteIndicator {
		tier = types.EpistemicInferred
	}

	severity := "low"
	switch {
	case maxFanIn >= 3 && targetPerfSymbols > 0:
		severity = "high"
	case hasConcreteIndicator || len(topo.transitiveImpactedModules) > 0:
		severity = "medium"
	}

	summary := "No static performance indicators detected; runtime performance impact is speculative without benchmarks."
	if hasConcreteIndicator {
		summary = fmt.Sprintf(
			"Heuristic indicators: %d hot-path/high-fan-in module(s) (max fan-in=%d), %d concurrency/I/O/serialization symbol(s), and %d benchmark test(s) in blast radius.",
			hotModules, maxFanIn, perfSymbols, benchmarkCount,
		)
	} else if len(topo.blastModules) > 0 {
		summary = fmt.Sprintf(
			"Blast radius spans %d module(s) with %d benchmark test(s); runtime impact cannot be confirmed statically.",
			len(topo.blastModules), benchmarkCount,
		)
	}

	return types.ImpactDimensionDetail{
		Dimension:     "performance",
		Severity:      severity,
		EpistemicTier: tier,
		Summary:       summary,
		AffectedItems: impactSortedSetKeys(itemSet),
		EvidenceRefs:  impactSortedSetKeys(evSet),
		Stale:         !closureVerified || inventoryDrifted,
	}
}

func impactIsUXSurfacePath(p string) bool {
	low := strings.ToLower(normalizeSlashPath(p))
	if low == "" {
		return false
	}
	base := path.Base(low)
	if base == "main.go" || strings.HasPrefix(base, "readme") || strings.Contains(base, "config") {
		return true
	}
	for _, seg := range strings.Split(low, "/") {
		switch seg {
		case "cli", "cmd", "mcp", "http", "api", "server", "web", "ui", "frontend", "config", "handler", "handlers", "route", "routes":
			return true
		}
	}
	return false
}

func impactBuildUserExperience(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	safeNodes map[string]types.KnowledgeNode,
	resolvedTargets []string,
	blastPaths []string,
	topo impactModuleTopology,
	proposedChange string,
	closureVerified bool,
	inventoryDrifted bool,
) types.ImpactDimensionDetail {
	itemSet := make(map[string]bool)
	evSet := make(map[string]bool)

	apiSurfaces := 0
	directAPISurfaces := 0
	cliOrConfigSurfaces := 0
	docSurfaces := 0

	for _, n := range safeNodes {
		if n.Kind == types.NodeAPI && (topo.blastModules[n.Module] || nodeMatchesTargetPaths(n, resolvedTargets)) {
			apiSurfaces++
			if topo.targetModules[n.Module] || nodeMatchesTargetPaths(n, resolvedTargets) {
				directAPISurfaces++
			}
			apiKind := n.Metadata["api_kind"]
			if apiKind == "" {
				apiKind = "api"
			}
			itemSet[fmt.Sprintf("%s:%s (%s)", apiKind, n.Name, n.Module)] = true
			if ref := impactNodeEvidenceRef(sb, n); ref != "" {
				evSet[ref] = true
			}
		}
	}

	for mod := range topo.blastModules {
		if impactIsUXSurfacePath(mod) {
			cliOrConfigSurfaces++
			itemSet[fmt.Sprintf("surface_module:%s", mod)] = true
			if mn, ok := safeNodes["module:"+mod]; ok {
				for _, sp := range mn.SourcePaths {
					norm := normalizeSlashPath(sp)
					if norm != "" && norm != "." && !sb.IsSensitivePath(norm) {
						evSet[norm] = true
					}
				}
			}
		}
	}
	for _, bp := range blastPaths {
		if impactIsUXSurfacePath(bp) {
			cliOrConfigSurfaces++
			itemSet[fmt.Sprintf("surface_file:%s", bp)] = true
			evSet[bp] = true
		}
	}

	// Surface README / documentation nodes that reference impacted modules or target symbols.
	scopeTokens := impactCollectScopeDomainTokens(safeNodes, resolvedTargets, topo)
	propTokens := impactTokenize(proposedChange)
	for _, n := range safeNodes {
		if n.Kind != types.NodeRequirement {
			continue
		}
		normP := normalizeSlashPath(n.Path)
		if normP == "" || sb.IsSensitivePath(normP) {
			continue
		}
		if topo.blastModules[n.Module] || nodeMatchesTargetPaths(n, resolvedTargets) {
			docSurfaces++
			itemSet[fmt.Sprintf("doc:%s (%s)", n.Name, normP)] = true
			if ref := impactNodeEvidenceRef(sb, n); ref != "" {
				evSet[ref] = true
			}
			continue
		}
		reqTokens := impactTokenize(n.Name + " " + n.Summary)
		if len(impactOverlapTokens(reqTokens, scopeTokens)) > 0 &&
			(len(propTokens) == 0 || len(impactOverlapTokens(reqTokens, propTokens)) > 0 || impactMentionsModule(n.Name+" "+n.Summary, topo.blastModules)) {
			docSurfaces++
			itemSet[fmt.Sprintf("doc:%s (%s)", n.Name, normP)] = true
			if ref := impactNodeEvidenceRef(sb, n); ref != "" {
				evSet[ref] = true
			}
		}
	}
	// Also check config files directly in targets (not already covered).
	for _, tp := range resolvedTargets {
		if fs, ok := g.Files[tp]; ok && !sb.IsSensitivePath(tp) {
			if fs.ExtractorKind == ExtractorMarkdown || impactIsUXSurfacePath(tp) {
				evSet[tp] = true
			}
		}
	}

	severity := "low"
	switch {
	case directAPISurfaces > 0 && (cliOrConfigSurfaces > 0 || apiSurfaces >= 2):
		severity = "high"
	case apiSurfaces > 0 || cliOrConfigSurfaces > 0 || docSurfaces > 0:
		severity = "medium"
	}

	summary := "No CLI, MCP, HTTP API, config, or README user-facing surface detected in blast radius."
	if len(itemSet) > 0 {
		summary = fmt.Sprintf(
			"Blast radius reaches user-facing surfaces: %d API endpoint/tool(s), %d CLI/config surface(s), and %d documented surface reference(s).",
			apiSurfaces, cliOrConfigSurfaces, docSurfaces,
		)
	}

	return types.ImpactDimensionDetail{
		Dimension:     "user_experience",
		Severity:      severity,
		EpistemicTier: types.EpistemicInferred,
		Summary:       summary,
		AffectedItems: impactSortedSetKeys(itemSet),
		EvidenceRefs:  impactSortedSetKeys(evSet),
		Stale:         !closureVerified || inventoryDrifted,
	}
}

var impactCompatKeywords = map[string]bool{
	"dto": true, "schema": true, "wire": true, "config": true, "request": true,
	"response": true, "payload": true, "record": true, "event": true, "version": true,
	"migration": true, "protocol": true, "contract": true, "options": true, "option": true,
	"spec": true, "manifest": true, "json": true, "proto": true, "sql": true, "api": true,
}

var impactBreakingChangeSignals = map[string]bool{
	"remove": true, "delete": true, "drop": true, "deprecate": true, "rename": true,
	"break": true, "breaking": true, "incompatible": true, "bypass": true, "disable": true,
	"skip": true, "relax": true, "loosen": true, "weaken": true, "override": true,
	"replace": true, "rewrite": true, "unexport": true, "revert": true, "omit": true,
	"alter": true, "change": true, "modify": true, "migrate": true, "split": true, "merge": true,
}

func impactBuildBackwardCompatibility(
	sb *sandbox.Sandbox,
	safeNodes map[string]types.KnowledgeNode,
	resolvedTargets []string,
	topo impactModuleTopology,
	proposedChange string,
	closureVerified bool,
	inventoryDrifted bool,
) types.ImpactDimensionDetail {
	itemSet := make(map[string]bool)
	evSet := make(map[string]bool)

	directExportedSchemaOrAPI := 0
	downstreamExportedSchemaOrAPI := 0
	wireCompatSymbols := 0

	for _, n := range safeNodes {
		if !n.Exported {
			continue
		}
		inTarget := nodeMatchesTargetPaths(n, resolvedTargets) || topo.targetModules[n.Module]
		inBlast := topo.blastModules[n.Module]
		if !inTarget && !inBlast {
			continue
		}

		switch n.Kind {
		case types.NodeAPI:
			if inTarget {
				directExportedSchemaOrAPI++
			} else {
				downstreamExportedSchemaOrAPI++
			}
			itemSet[fmt.Sprintf("api:%s [%s]", n.Name, n.Module)] = true
			if ref := impactNodeEvidenceRef(sb, n); ref != "" {
				evSet[ref] = true
			}
		case types.NodeDataModel:
			if inTarget {
				directExportedSchemaOrAPI++
			} else {
				downstreamExportedSchemaOrAPI++
			}
			itemSet[fmt.Sprintf("data_model:%s.%s", n.Module, n.Name)] = true
			if ref := impactNodeEvidenceRef(sb, n); ref != "" {
				evSet[ref] = true
			}
		case types.NodeFunction:
			toks := impactTokenize(n.Name + " " + n.Signature + " " + n.Path)
			isWire := false
			for _, t := range toks {
				if impactCompatKeywords[t] {
					isWire = true
					break
				}
			}
			if isWire || (inTarget && len(topo.directImpactedModules) > 0) {
				wireCompatSymbols++
				if isWire && inTarget {
					directExportedSchemaOrAPI++
				}
				itemSet[fmt.Sprintf("exported_contract:%s.%s", n.Module, n.Name)] = true
				if ref := impactNodeEvidenceRef(sb, n); ref != "" {
					evSet[ref] = true
				}
			}
		}
	}

	hasBreakingSignal := false
	for _, tok := range impactSplitIdentifier(proposedChange) {
		if impactBreakingChangeSignals[tok] {
			hasBreakingSignal = true
			break
		}
	}

	severity := "low"
	switch {
	case directExportedSchemaOrAPI > 0:
		severity = "high"
	case downstreamExportedSchemaOrAPI > 0 || wireCompatSymbols > 0 || (hasBreakingSignal && len(topo.directImpactedModules) > 0):
		severity = "medium"
	}

	summary := "No exported APIs, data models, or wire/schema contracts detected in blast radius."
	if len(itemSet) > 0 {
		summary = fmt.Sprintf(
			"Compatibility surface includes %d directly targeted exported schema/API symbol(s), %d downstream exported schema/API symbol(s), and %d exported contract symbol(s).",
			directExportedSchemaOrAPI, downstreamExportedSchemaOrAPI, wireCompatSymbols,
		)
		if hasBreakingSignal {
			summary += " Proposed change contains potential breaking/modification signals."
		}
	}

	return types.ImpactDimensionDetail{
		Dimension:     "backward_compatibility",
		Severity:      severity,
		EpistemicTier: types.EpistemicInferred,
		Summary:       summary,
		AffectedItems: impactSortedSetKeys(itemSet),
		EvidenceRefs:  impactSortedSetKeys(evSet),
		Stale:         !closureVerified || inventoryDrifted,
	}
}

func impactFilterCrossSessionRefsForScope(
	safeRefs []types.CrossSessionRef,
	blastPaths []string,
	resolvedTargets []string,
	blastModules map[string]bool,
) []types.CrossSessionRef {
	if len(safeRefs) == 0 {
		return nil
	}
	pathSet := make(map[string]bool, len(blastPaths)+len(resolvedTargets))
	for _, p := range blastPaths {
		pathSet[p] = true
	}
	for _, p := range resolvedTargets {
		pathSet[p] = true
	}

	var matched []types.CrossSessionRef
	for _, ref := range safeRefs {
		hits := false
		for _, sp := range ref.SafePaths {
			norm := normalizeSlashPath(sp)
			if norm == "" || norm == "." {
				continue
			}
			if pathSet[norm] || blastModules[moduleDirForPath(norm)] || blastModules[norm] {
				hits = true
				break
			}
			for _, tp := range resolvedTargets {
				if strings.HasPrefix(norm, tp+"/") || strings.HasPrefix(tp, norm+"/") {
					hits = true
					break
				}
			}
			if hits {
				break
			}
		}
		if hits {
			matched = append(matched, types.CloneCrossSessionRef(ref))
		}
	}
	if len(matched) == 0 {
		return nil
	}
	sort.Slice(matched, func(i, j int) bool {
		if matched[i].Kind != matched[j].Kind {
			return matched[i].Kind < matched[j].Kind
		}
		if matched[i].SourceAuditID != matched[j].SourceAuditID {
			return matched[i].SourceAuditID < matched[j].SourceAuditID
		}
		return matched[i].CanonicalID < matched[j].CanonicalID
	})
	return matched
}

func impactCollectScopeDomainTokens(
	safeNodes map[string]types.KnowledgeNode,
	resolvedTargets []string,
	topo impactModuleTopology,
) []string {
	tokSet := make(map[string]bool)
	addText := func(s string) {
		for _, tok := range impactTokenize(s) {
			tokSet[tok] = true
		}
	}
	for mod := range topo.blastModules {
		addText(mod)
	}
	for _, tp := range resolvedTargets {
		addText(tp)
	}
	for _, n := range safeNodes {
		if !topo.blastModules[n.Module] && !nodeMatchesTargetPaths(n, resolvedTargets) {
			continue
		}
		if n.Kind == types.NodeAPI || n.Kind == types.NodeDataModel || (n.Kind == types.NodeFunction && n.Exported) || n.Kind == types.NodeFeature {
			addText(n.Name)
		}
	}
	return impactSortedSetKeys(tokSet)
}

func impactMentionsModule(text string, modules map[string]bool) bool {
	low := strings.ToLower(text)
	for mod := range modules {
		if mod == "" || mod == "." {
			continue
		}
		if strings.Contains(low, strings.ToLower(mod)) {
			return true
		}
	}
	return false
}

var impactNormativeTerms = map[string]bool{
	"must": true, "shall": true, "never": true, "required": true, "require": true,
	"compatible": true, "compatibility": true, "backward": true, "stable": true,
	"invariant": true, "guarantee": true, "preserve": true, "cannot": true,
	"forbid": true, "forbidden": true, "enforce": true, "always": true, "only": true,
}

func impactDetectRequirementConflicts(
	sb *sandbox.Sandbox,
	safeNodes map[string]types.KnowledgeNode,
	resolvedTargets []string,
	blastPaths []string,
	topo impactModuleTopology,
	proposedChange string,
	scopedCrossRefs []types.CrossSessionRef,
) []types.RequirementConflict {
	var conflicts []types.RequirementConflict

	// (a) Cross-session DecisionRecord refs touching blastPaths (strictly citing ONLY
	// SourceAuditID, CanonicalID, RecordDigest, SafePaths — zero unverified free text).
	for _, ref := range scopedCrossRefs {
		if ref.Kind != "decision" {
			continue
		}
		conflicts = append(conflicts, types.RequirementConflict{
			ID: fmt.Sprintf("conflict:decision:%s:%s", ref.SourceAuditID, ref.CanonicalID),
			Summary: fmt.Sprintf(
				"Proposed change touches paths governed by prior decision %s (source_audit_id=%s, record_digest=%s, safe_paths=%s).",
				ref.CanonicalID, ref.SourceAuditID, ref.RecordDigest, strings.Join(ref.SafePaths, ", "),
			),
			SourceKind:    "cross_session_decision",
			ReferenceID:   ref.CanonicalID,
			EvidenceRefs:  types.CloneStringSlice(ref.SafePaths),
			EpistemicTier: types.EpistemicInferred,
		})
	}

	// (b) Documented NodeRequirement nodes touching impacted modules or matching change signals.
	scopeTokens := impactCollectScopeDomainTokens(safeNodes, resolvedTargets, topo)
	propRawTokens := impactSplitIdentifier(proposedChange)
	propTokens := impactTokenize(proposedChange)
	var activeSignals []string
	sigSeen := make(map[string]bool)
	for _, tok := range propRawTokens {
		if impactBreakingChangeSignals[tok] && !sigSeen[tok] {
			sigSeen[tok] = true
			activeSignals = append(activeSignals, tok)
		}
	}
	sort.Strings(activeSignals)

	blastPathSet := make(map[string]bool, len(blastPaths))
	for _, p := range blastPaths {
		blastPathSet[p] = true
	}

	type scoredReq struct {
		node    types.KnowledgeNode
		score   int
		reasons []string
	}
	var matchedReqs []scoredReq

	for _, n := range safeNodes {
		if n.Kind != types.NodeRequirement {
			continue
		}
		ref := impactNodeEvidenceRef(sb, n)
		if ref == "" {
			continue
		}
		fullText := strings.TrimSpace(n.Name + " " + n.Summary + " " + n.Metadata["section"])
		reqTokens := impactTokenize(fullText)

		touchesModule := topo.blastModules[n.Module] ||
			blastPathSet[normalizeSlashPath(n.Path)] ||
			nodeMatchesTargetPaths(n, resolvedTargets) ||
			impactMentionsModule(fullText, topo.blastModules)
		scopeOverlap := impactOverlapTokens(reqTokens, scopeTokens)
		if !touchesModule && len(scopeOverlap) == 0 {
			continue
		}

		propOverlap := impactOverlapTokens(reqTokens, propTokens)
		isNormative := false
		for _, tok := range impactSplitIdentifier(fullText) {
			if impactNormativeTerms[tok] {
				isNormative = true
				break
			}
		}

		// Require either:
		//  - proposedChange overlap or breaking signals on a requirement touching the blast radius, OR
		//  - direct normative requirement constraining the touched module/symbols.
		triggered := false
		score := 0
		var reasons []string

		if len(propOverlap) > 0 {
			triggered = true
			score += len(propOverlap) * 3
			reasons = append(reasons, "overlap="+strings.Join(propOverlap, ","))
		}
		if len(activeSignals) > 0 && (touchesModule || len(scopeOverlap) >= 1) {
			triggered = true
			score += len(activeSignals) * 2
			reasons = append(reasons, "change_signals="+strings.Join(activeSignals, ","))
		}
		if isNormative && (touchesModule || len(scopeOverlap) >= 2) {
			triggered = true
			score += 3
			reasons = append(reasons, "normative_constraint")
		}
		if !triggered {
			continue
		}
		if n.Metadata["kind"] == "bullet" {
			score += 2
		}
		if touchesModule {
			score += 2
		}
		matchedReqs = append(matchedReqs, scoredReq{node: n, score: score, reasons: reasons})
	}

	sort.Slice(matchedReqs, func(i, j int) bool {
		if matchedReqs[i].score != matchedReqs[j].score {
			return matchedReqs[i].score > matchedReqs[j].score
		}
		return matchedReqs[i].node.ID < matchedReqs[j].node.ID
	})

	// Keep deterministic, deduplicated top requirement conflicts.
	seenDocSummaries := make(map[string]bool)
	for _, mr := range matchedReqs {
		if len(conflicts) >= impactMaxReqConflicts {
			break
		}
		ref := impactNodeEvidenceRef(sb, mr.node)
		title := sanitizeText(mr.node.Name, 160)
		if title == "" {
			title = sanitizeText(mr.node.Summary, 160)
		}
		key := strings.ToLower(ref + "|" + title)
		if seenDocSummaries[key] {
			continue
		}
		seenDocSummaries[key] = true

		conflicts = append(conflicts, types.RequirementConflict{
			ID: fmt.Sprintf("conflict:req:%s", types.SHA256Hex([]byte(mr.node.ID))[:12]),
			Summary: fmt.Sprintf(
				"Potential conflict with documented requirement %q at %s (%s).",
				title, ref, strings.Join(mr.reasons, "; "),
			),
			SourceKind:    "documentation",
			ReferenceID:   mr.node.ID,
			EvidenceRefs:  []string{ref},
			EpistemicTier: types.EpistemicInferred,
		})
	}

	if len(conflicts) == 0 {
		return nil
	}
	return conflicts
}

func impactDetectSimplifications(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	safeNodes map[string]types.KnowledgeNode,
	resolvedTargets []string,
	topo impactModuleTopology,
) []types.SimplificationOpportunity {
	var opps []types.SimplificationOpportunity
	addOpp := func(id, summary, benefit string, paths []string) {
		if len(opps) >= impactMaxSimplifications {
			return
		}
		var safePaths []string
		for _, p := range normalizeSourcePaths(paths...) {
			if !sb.IsSensitivePath(p) {
				safePaths = append(safePaths, p)
			}
		}
		if len(safePaths) == 0 {
			return
		}
		opps = append(opps, types.SimplificationOpportunity{
			ID:              id,
			Summary:         summary,
			AffectedPaths:   safePaths,
			ExpectedBenefit: benefit,
			EpistemicTier:   types.EpistemicInferred,
		})
	}

	// 1. High fan-out modules in blast radius.
	blastModList := impactSortedSetKeys(topo.blastModules)
	for _, mod := range blastModList {
		fanOut := topo.moduleFanOut[mod]
		if fanOut >= impactHighFanOutCount {
			var modPaths []string
			if mn, ok := safeNodes["module:"+mod]; ok {
				modPaths = mn.SourcePaths
			}
			addOpp(
				fmt.Sprintf("simplify:fanout:%s", types.SHA256Hex([]byte(mod))[:10]),
				fmt.Sprintf("Module %s has high outgoing dependency fan-out (%d imports/dependencies); consider consolidating behind a narrower facade or dependency boundary.", mod, fanOut),
				"Reduces coupling and shrinks future change blast radius.",
				modPaths,
			)
		}
	}

	// 2. Large monolithic files in target or blast radius.
	symbolCountByFile := make(map[string]int)
	exportedCountByMod := make(map[string]int)
	apiByName := make(map[string][]types.KnowledgeNode)
	for _, n := range safeNodes {
		if !topo.blastModules[n.Module] && !nodeMatchesTargetPaths(n, resolvedTargets) {
			continue
		}
		switch n.Kind {
		case types.NodeFunction, types.NodeDataModel, types.NodeAPI:
			if normP := normalizeSlashPath(n.Path); normP != "" && !isTestFocusPath(normP) {
				symbolCountByFile[normP]++
			}
			if n.Exported && !isTestFocusPath(n.Path) {
				exportedCountByMod[n.Module]++
			}
			if n.Kind == types.NodeAPI {
				key := strings.ToLower(strings.TrimSpace(n.Name))
				if key != "" {
					apiByName[key] = append(apiByName[key], n)
				}
			}
		}
	}

	fileList := make([]string, 0, len(g.Files))
	for fp := range g.Files {
		fileList = append(fileList, fp)
	}
	sort.Strings(fileList)
	for _, fp := range fileList {
		if sb.IsSensitivePath(fp) || isTestFocusPath(fp) {
			continue
		}
		fs := g.Files[fp]
		if fs.ExtractorKind == ExtractorMarkdown || fs.ExtractorKind == ExtractorManifest {
			continue
		}
		mod := moduleDirForPath(fp)
		if !topo.blastModules[mod] && !pathMatchesScope(fp, "", resolvedTargets) {
			continue
		}
		symCount := symbolCountByFile[fp]
		if fs.Size >= impactMonolithFileBytes || symCount >= impactMonolithSymbolCount {
			addOpp(
				fmt.Sprintf("simplify:monolith:%s", types.SHA256Hex([]byte(fp))[:10]),
				fmt.Sprintf("File %s is large (%d bytes, %d symbols); consider splitting cohesive responsibilities into smaller files.", fp, fs.Size, symCount),
				"Improves readability, review locality, and targeted testability.",
				[]string{fp},
			)
		}
	}

	// 3. Duplicate / parallel API wrappers across blast radius.
	apiKeys := make([]string, 0, len(apiByName))
	for k := range apiByName {
		apiKeys = append(apiKeys, k)
	}
	sort.Strings(apiKeys)
	for _, k := range apiKeys {
		nodes := apiByName[k]
		if len(nodes) < 2 {
			continue
		}
		var paths []string
		for _, n := range nodes {
			paths = append(paths, n.Path)
		}
		addOpp(
			fmt.Sprintf("simplify:dup_api:%s", types.SHA256Hex([]byte(k))[:10]),
			fmt.Sprintf("API surface %q is registered %d times across blast radius; consider unifying duplicate/parallel wrappers.", k, len(nodes)),
			"Eliminates behavioral drift between parallel entrypoints.",
			paths,
		)
	}

	// 4. Thin pass-through intermediate layer (depth 1 importer that has <=2 exported symbols
	// and is itself imported by downstream modules).
	for _, mod := range impactSortedSetKeys(topo.directImpactedModules) {
		if topo.moduleFanIn[mod] > 0 && exportedCountByMod[mod] > 0 && exportedCountByMod[mod] <= 2 {
			var modPaths []string
			if mn, ok := safeNodes["module:"+mod]; ok {
				for _, sp := range mn.SourcePaths {
					if !isTestFocusPath(sp) {
						modPaths = append(modPaths, sp)
					}
				}
			}
			addOpp(
				fmt.Sprintf("simplify:passthrough:%s", types.SHA256Hex([]byte(mod))[:10]),
				fmt.Sprintf("Module %s acts as a thin intermediate wrapper (%d exported symbol(s)) between target and downstream consumers; evaluate whether indirection is still needed.", mod, exportedCountByMod[mod]),
				"Removes unnecessary forwarding layer and simplifies call chains.",
				modPaths,
			)
		}
	}

	// 5. Wide exported surface on target module with few consumers.
	for _, mod := range impactSortedSetKeys(topo.targetModules) {
		if exportedCountByMod[mod] >= impactWideExportCount && topo.moduleFanIn[mod] <= 1 {
			var modPaths []string
			if mn, ok := safeNodes["module:"+mod]; ok {
				for _, sp := range mn.SourcePaths {
					if !isTestFocusPath(sp) {
						modPaths = append(modPaths, sp)
					}
				}
			}
			addOpp(
				fmt.Sprintf("simplify:wide_api:%s", types.SHA256Hex([]byte(mod))[:10]),
				fmt.Sprintf("Target module %s exposes %d exported symbols with fan-in=%d; consider unexporting internal helpers to narrow its public contract.", mod, exportedCountByMod[mod], topo.moduleFanIn[mod]),
				"Reduces backward-compatibility maintenance surface.",
				modPaths,
			)
		}
	}

	if len(opps) == 0 {
		return nil
	}
	sort.Slice(opps, func(i, j int) bool { return opps[i].ID < opps[j].ID })
	return opps
}

func impactRedactStringSlice(in []string) []string {
	if len(in) == 0 {
		return in
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = redactText(s)
	}
	return out
}

func impactRedactDimension(d *types.ImpactDimensionDetail) {
	if d == nil {
		return
	}
	d.Summary = redactText(d.Summary)
	d.AffectedItems = impactRedactStringSlice(d.AffectedItems)
	d.EvidenceRefs = impactRedactStringSlice(d.EvidenceRefs)
}

func impactRedactReport(r *types.SystemImpactReport) {
	if r == nil {
		return
	}
	r.ProposedChange = redactText(r.ProposedChange)
	r.TargetPaths = impactRedactStringSlice(r.TargetPaths)
	impactRedactDimension(&r.RelatedModules)
	impactRedactDimension(&r.PublicInterfaces)
	impactRedactDimension(&r.ExistingBehavior)
	impactRedactDimension(&r.DataStructures)
	impactRedactDimension(&r.Dependencies)
	impactRedactDimension(&r.AffectedTests)
	impactRedactDimension(&r.Performance)
	impactRedactDimension(&r.UserExperience)
	impactRedactDimension(&r.BackwardCompatibility)
	for i := range r.RequirementConflicts {
		r.RequirementConflicts[i].Summary = redactText(r.RequirementConflicts[i].Summary)
		r.RequirementConflicts[i].ReferenceID = redactText(r.RequirementConflicts[i].ReferenceID)
		r.RequirementConflicts[i].EvidenceRefs = impactRedactStringSlice(r.RequirementConflicts[i].EvidenceRefs)
	}
	for i := range r.SimplificationOpportunities {
		r.SimplificationOpportunities[i].Summary = redactText(r.SimplificationOpportunities[i].Summary)
		r.SimplificationOpportunities[i].ExpectedBenefit = redactText(r.SimplificationOpportunities[i].ExpectedBenefit)
		r.SimplificationOpportunities[i].AffectedPaths = impactRedactStringSlice(r.SimplificationOpportunities[i].AffectedPaths)
	}
	r.StalePaths = impactRedactStringSlice(r.StalePaths)
	r.Warnings = impactRedactStringSlice(r.Warnings)
}

// --- Optional Tool-Free Model Impact Enrichment Helpers (F-006, F-010) ---

var impactDefaultDenyPatterns = []string{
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

func impactIsDefaultSensitivePath(raw string) bool {
	cand := ParseCitationPath(raw)
	if cand == "" {
		cand = strings.TrimSpace(raw)
	}
	norm := strings.ToLower(normalizeSlashPath(cand))
	if norm == "" || norm == "." {
		return false
	}
	segments := strings.Split(norm, "/")
	for _, pat := range impactDefaultDenyPatterns {
		if ok, _ := path.Match(pat, norm); ok {
			return true
		}
		for _, seg := range segments {
			if ok, _ := path.Match(pat, seg); ok {
				return true
			}
		}
	}
	return false
}

func impactFilterPromptPaths(paths []string, g *types.ProjectKnowledgeGraph) []string {
	if len(paths) == 0 {
		return nil
	}
	var out []string
	seen := make(map[string]struct{}, len(paths))
	for _, raw := range paths {
		if impactIsDefaultSensitivePath(raw) {
			continue
		}
		cand := ParseCitationPath(raw)
		if cand != "" && g != nil {
			norm := normalizeSlashPath(cand)
			if _, ok := g.Files[norm]; !ok {
				// Still allow module dirs present as safe nodes, drop unindexed files.
				if _, modOK := g.Nodes["module:"+norm]; !modOK {
					continue
				}
			}
		}
		red := redactText(strings.TrimSpace(raw))
		if red == "" {
			continue
		}
		if _, dup := seen[red]; dup {
			continue
		}
		seen[red] = struct{}{}
		out = append(out, red)
	}
	sort.Strings(out)
	return out
}

func impactSanitizeDimensionForPrompt(d types.ImpactDimensionDetail, g *types.ProjectKnowledgeGraph) types.ImpactDimensionDetail {
	cp := types.CloneImpactDimensionDetail(d)
	cp.Summary = redactText(cp.Summary)
	var cleanItems []string
	for _, item := range cp.AffectedItems {
		if impactItemHasDefaultSensitivePath(item) {
			continue
		}
		cleanItems = append(cleanItems, redactText(item))
	}
	cp.AffectedItems = cleanItems
	cp.EvidenceRefs = impactFilterPromptPaths(cp.EvidenceRefs, g)
	return cp
}

func impactItemHasDefaultSensitivePath(item string) bool {
	trimmed := strings.TrimSpace(item)
	if trimmed == "" {
		return false
	}
	if impactLooksLikePath(trimmed) && impactIsDefaultSensitivePath(trimmed) {
		return true
	}
	// Inspect parenthesized path annotations like "TestFoo (.env)" or "doc:x (secrets/a.key)".
	if l := strings.LastIndex(trimmed, "("); l >= 0 {
		if r := strings.LastIndex(trimmed, ")"); r > l+1 {
			inner := strings.TrimSpace(trimmed[l+1 : r])
			if impactLooksLikePath(inner) && impactIsDefaultSensitivePath(inner) {
				return true
			}
		}
	}
	return false
}

func impactLooksLikePath(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	if strings.Contains(s, "/") || strings.Contains(s, `\`) || strings.HasPrefix(s, ".") {
		return true
	}
	ext := path.Ext(s)
	return ext != "" && len(ext) <= 10
}

type impactPromptPayload struct {
	WorkspaceHash               string                            `json:"workspace_hash,omitempty"`
	TargetPaths                 []string                          `json:"target_paths,omitempty"`
	ProposedChange              string                            `json:"proposed_change,omitempty"`
	ClosureVerified             bool                              `json:"closure_verified"`
	InventoryDrifted            bool                              `json:"inventory_drifted"`
	StalePaths                  []string                          `json:"stale_paths,omitempty"`
	Dimensions                  []types.ImpactDimensionDetail     `json:"dimensions"`
	RequirementConflicts        []types.RequirementConflict       `json:"requirement_conflicts,omitempty"`
	SimplificationOpportunities []types.SimplificationOpportunity `json:"simplification_opportunities,omitempty"`
	CrossSessionRefs            []types.CrossSessionRef           `json:"cross_session_refs,omitempty"`
	AllowedPaths                []string                          `json:"allowed_paths,omitempty"`
	GraphSymbols                []string                          `json:"graph_symbols,omitempty"`
}

// BuildImpactModelPrompt constructs a strictly redacted, deny-filtered, tool-free prompt pair
// asking a model to refine 9-dimension impact summaries, requirement conflicts, and
// simplification opportunities in strict JSON without overriding verification or epistemic invariants.
func BuildImpactModelPrompt(base types.SystemImpactReport, g *types.ProjectKnowledgeGraph) (systemPrompt string, userPrompt string) {
	systemPrompt = strings.TrimSpace(`You are an advisory software architecture impact analyst.
You have NO filesystem or shell tools. Reason strictly from the provided deterministic impact report and graph digest.

Rules:
1. Return ONLY a single valid JSON object (optionally wrapped in a json code fence) with NO extra prose.
2. Every path in evidence_refs or affected_paths MUST come verbatim from allowed_paths (optional :line suffix allowed). Never invent or reference sensitive/denied paths.
3. Model additions are strictly advisory: use ONLY "INFERRED" or "SPECULATIVE" for epistemic_tier. NEVER claim "CONFIRMED".
4. Do NOT attempt to override closure_verified, inventory_drifted, or stale_paths.
5. Never include credentials, tokens, or secrets.

Expected JSON schema:
{
  "dimension_updates": {
    "related_modules": {"summary": "...", "severity": "low|medium|high", "epistemic_tier": "INFERRED|SPECULATIVE", "affected_items": ["..."], "evidence_refs": ["path/to/file.go"]},
    "public_interfaces": {"summary": "..."},
    "existing_behavior": {"summary": "..."},
    "data_structures": {"summary": "..."},
    "dependencies": {"summary": "..."},
    "affected_tests": {"summary": "..."},
    "performance": {"summary": "..."},
    "user_experience": {"summary": "..."},
    "backward_compatibility": {"summary": "..."}
  },
  "requirement_conflicts": [
    {"id": "conflict:model:1", "summary": "...", "reference_id": "...", "evidence_refs": ["path/to/file.go:10"], "epistemic_tier": "INFERRED"}
  ],
  "simplification_opportunities": [
    {"id": "simplify:model:1", "summary": "...", "affected_paths": ["path/to/file.go"], "expected_benefit": "...", "epistemic_tier": "INFERRED"}
  ]
}`)

	payload := impactPromptPayload{
		WorkspaceHash:    redactText(base.WorkspaceHash),
		TargetPaths:      impactFilterPromptPaths(base.TargetPaths, g),
		ProposedChange:   redactText(base.ProposedChange),
		ClosureVerified:  base.ClosureVerified,
		InventoryDrifted: base.InventoryDrifted,
		StalePaths:       impactFilterPromptPaths(base.StalePaths, g),
		Dimensions: []types.ImpactDimensionDetail{
			impactSanitizeDimensionForPrompt(base.RelatedModules, g),
			impactSanitizeDimensionForPrompt(base.PublicInterfaces, g),
			impactSanitizeDimensionForPrompt(base.ExistingBehavior, g),
			impactSanitizeDimensionForPrompt(base.DataStructures, g),
			impactSanitizeDimensionForPrompt(base.Dependencies, g),
			impactSanitizeDimensionForPrompt(base.AffectedTests, g),
			impactSanitizeDimensionForPrompt(base.Performance, g),
			impactSanitizeDimensionForPrompt(base.UserExperience, g),
			impactSanitizeDimensionForPrompt(base.BackwardCompatibility, g),
		},
	}

	for _, c := range base.RequirementConflicts {
		ev := impactFilterPromptPaths(c.EvidenceRefs, g)
		if len(c.EvidenceRefs) > 0 && len(ev) == 0 {
			continue
		}
		payload.RequirementConflicts = append(payload.RequirementConflicts, types.RequirementConflict{
			ID:            redactText(c.ID),
			Summary:       redactText(c.Summary),
			SourceKind:    redactText(c.SourceKind),
			ReferenceID:   redactText(c.ReferenceID),
			EvidenceRefs:  ev,
			EpistemicTier: c.EpistemicTier,
		})
	}
	for _, s := range base.SimplificationOpportunities {
		ap := impactFilterPromptPaths(s.AffectedPaths, g)
		if len(s.AffectedPaths) > 0 && len(ap) == 0 {
			continue
		}
		payload.SimplificationOpportunities = append(payload.SimplificationOpportunities, types.SimplificationOpportunity{
			ID:              redactText(s.ID),
			Summary:         redactText(s.Summary),
			AffectedPaths:   ap,
			ExpectedBenefit: redactText(s.ExpectedBenefit),
			EpistemicTier:   s.EpistemicTier,
		})
	}
	for _, r := range base.CrossSessionRefs {
		sp := impactFilterPromptPaths(r.SafePaths, g)
		if len(sp) == 0 {
			continue
		}
		cp := types.CloneCrossSessionRef(r)
		cp.SafePaths = sp
		payload.CrossSessionRefs = append(payload.CrossSessionRefs, cp)
	}

	if g != nil {
		var allowed []string
		for fp := range g.Files {
			if impactIsDefaultSensitivePath(fp) {
				continue
			}
			allowed = append(allowed, fp)
		}
		sort.Strings(allowed)
		if len(allowed) > impactMaxPromptPaths {
			allowed = allowed[:impactMaxPromptPaths]
		}
		payload.AllowedPaths = allowed

		blastModSet := make(map[string]bool, len(base.RelatedModules.AffectedItems))
		for _, m := range base.RelatedModules.AffectedItems {
			blastModSet[m] = true
		}

		var symLines []string
		for _, n := range g.Nodes {
			if n.Path != "" && impactIsDefaultSensitivePath(n.Path) {
				continue
			}
			if n.Kind != types.NodeAPI && n.Kind != types.NodeDataModel && n.Kind != types.NodeFunction && n.Kind != types.NodeRequirement {
				continue
			}
			if len(blastModSet) > 0 && !blastModSet[n.Module] && n.Kind != types.NodeRequirement {
				continue
			}
			line := fmt.Sprintf("%s %s (%s:%d)", n.Kind, sanitizeText(n.Name, 120), normalizeSlashPath(n.Path), n.Line)
			if n.Signature != "" {
				line += " :: " + sanitizeText(n.Signature, 160)
			}
			symLines = append(symLines, line)
		}
		sort.Strings(symLines)
		if len(symLines) > impactMaxPromptNodes {
			symLines = symLines[:impactMaxPromptNodes]
		}
		payload.GraphSymbols = symLines
	}

	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		userPrompt = redactText(fmt.Sprintf("Analyze impact for targets=%v proposed_change=%q", payload.TargetPaths, payload.ProposedChange))
	} else {
		userPrompt = redactText("Deterministic impact analysis baseline and graph context:\n" + string(raw))
	}
	systemPrompt = redactText(systemPrompt)
	return systemPrompt, userPrompt
}

type impactModelDimUpdate struct {
	Summary       string              `json:"summary,omitempty"`
	Severity      string              `json:"severity,omitempty"`
	EpistemicTier types.EpistemicTier `json:"epistemic_tier,omitempty"`
	AffectedItems []string            `json:"affected_items,omitempty"`
	EvidenceRefs  []string            `json:"evidence_refs,omitempty"`
}

type impactModelConflict struct {
	ID            string              `json:"id,omitempty"`
	Summary       string              `json:"summary"`
	SourceKind    string              `json:"source_kind,omitempty"`
	ReferenceID   string              `json:"reference_id,omitempty"`
	EvidenceRefs  []string            `json:"evidence_refs,omitempty"`
	EpistemicTier types.EpistemicTier `json:"epistemic_tier,omitempty"`
}

type impactModelSimplification struct {
	ID              string              `json:"id,omitempty"`
	Summary         string              `json:"summary"`
	AffectedPaths   []string            `json:"affected_paths,omitempty"`
	ExpectedBenefit string              `json:"expected_benefit,omitempty"`
	EpistemicTier   types.EpistemicTier `json:"epistemic_tier,omitempty"`
}

type impactModelPayload struct {
	DimensionUpdates            map[string]impactModelDimUpdate `json:"dimension_updates,omitempty"`
	RelatedModules              *impactModelDimUpdate           `json:"related_modules,omitempty"`
	PublicInterfaces            *impactModelDimUpdate           `json:"public_interfaces,omitempty"`
	ExistingBehavior            *impactModelDimUpdate           `json:"existing_behavior,omitempty"`
	DataStructures              *impactModelDimUpdate           `json:"data_structures,omitempty"`
	Dependencies                *impactModelDimUpdate           `json:"dependencies,omitempty"`
	AffectedTests               *impactModelDimUpdate           `json:"affected_tests,omitempty"`
	Performance                 *impactModelDimUpdate           `json:"performance,omitempty"`
	UserExperience              *impactModelDimUpdate           `json:"user_experience,omitempty"`
	BackwardCompatibility       *impactModelDimUpdate           `json:"backward_compatibility,omitempty"`
	RequirementConflicts        []impactModelConflict           `json:"requirement_conflicts,omitempty"`
	SimplificationOpportunities []impactModelSimplification     `json:"simplification_opportunities,omitempty"`
}

func impactStripJSONFence(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "```") {
		nl := strings.IndexByte(s, '\n')
		if nl < 0 {
			return ""
		}
		rest := s[nl+1:]
		if end := strings.LastIndex(rest, "```"); end >= 0 {
			return strings.TrimSpace(rest[:end])
		}
		return strings.TrimSpace(rest)
	}
	return s
}

func impactValidateModelCitation(raw string, sb *sandbox.Sandbox, g *types.ProjectKnowledgeGraph, keepLineSuffix bool) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.Trim(trimmed, "`\"'")
	trimmed = strings.TrimSpace(trimmed)
	if trimmed == "" {
		return "", false
	}

	cand := ParseCitationPath(trimmed)
	if cand == "" {
		return "", false
	}
	suffix := ""
	if keepLineSuffix && len(trimmed) > len(cand) && strings.HasPrefix(trimmed, cand) {
		rawSuffix := strings.TrimSpace(trimmed[len(cand):])
		if citeColonLineRe.MatchString(rawSuffix) || citeAnchorLineRe.MatchString(rawSuffix) {
			suffix = rawSuffix
		}
	}

	if sb.IsSensitivePath(cand) {
		return "", false
	}
	_, relSlash, _, err := pathutil.ResolveWorkspacePath(cand, sb.Root(), true)
	if err != nil {
		return "", false
	}
	relNorm := normalizeSlashPath(relSlash)
	if relNorm == "" || relNorm == "." {
		return "", false
	}
	if sb.IsSensitivePath(relNorm) {
		return "", false
	}
	if _, indexed := g.Files[relNorm]; !indexed {
		return "", false
	}
	if keepLineSuffix && suffix != "" {
		return relNorm + suffix, true
	}
	return relNorm, true
}

func impactModelItemTouchesDeniedPath(item string, sb *sandbox.Sandbox) bool {
	trimmed := strings.TrimSpace(item)
	if trimmed == "" {
		return false
	}
	if impactLooksLikePath(trimmed) {
		if cand := ParseCitationPath(trimmed); cand != "" {
			if sb.IsSensitivePath(cand) {
				return true
			}
			if _, relSlash, _, err := pathutil.ResolveWorkspacePath(cand, sb.Root(), true); err == nil {
				if sb.IsSensitivePath(normalizeSlashPath(relSlash)) {
					return true
				}
			} else if strings.Contains(cand, "..") {
				return true
			}
		}
	}
	// Check parenthesized or whitespace-separated path-like tokens.
	for _, field := range strings.FieldsFunc(trimmed, func(r rune) bool {
		return unicode.IsSpace(r) || r == '(' || r == ')' || r == '[' || r == ']' || r == ',' || r == ';'
	}) {
		if !impactLooksLikePath(field) {
			continue
		}
		cand := ParseCitationPath(field)
		if cand == "" {
			continue
		}
		if sb.IsSensitivePath(cand) {
			return true
		}
		if _, relSlash, _, err := pathutil.ResolveWorkspacePath(cand, sb.Root(), true); err == nil {
			if sb.IsSensitivePath(normalizeSlashPath(relSlash)) {
				return true
			}
		} else if strings.Contains(cand, "..") {
			return true
		}
	}
	return false
}

func impactSeverityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func impactMaxSeverity(baseSev, modelSev string) string {
	bRank := impactSeverityRank(baseSev)
	mRank := impactSeverityRank(modelSev)
	if mRank > bRank {
		return strings.ToLower(strings.TrimSpace(modelSev))
	}
	if bRank > 0 {
		return strings.ToLower(strings.TrimSpace(baseSev))
	}
	return "low"
}

func impactCapModelTier(requested types.EpistemicTier) types.EpistemicTier {
	if requested == types.EpistemicSpeculative {
		return types.EpistemicSpeculative
	}
	return types.EpistemicInferred
}

// MergeModelImpact parses strict JSON from a tool-free model response (handling ```json fences),
// redacts all strings via sandbox.RedactSecrets, validates every evidence_ref and affected_path
// against live sb.IsSensitivePath and g.Files, and merges safe additions into a deep-cloned copy
// of base without ever overriding ClosureVerified, InventoryDrifted, StalePaths, or promoting
// any claim or dimension to EpistemicConfirmed.
func MergeModelImpact(
	base types.SystemImpactReport,
	rawModelJSON string,
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
) (types.SystemImpactReport, error) {
	if sb == nil {
		return types.SystemImpactReport{}, errors.New("sandbox is nil")
	}
	if g == nil {
		return types.SystemImpactReport{}, errors.New("knowledge graph is nil")
	}

	cleaned := impactStripJSONFence(rawModelJSON)
	if cleaned == "" {
		return types.SystemImpactReport{}, errors.New("model impact JSON is empty")
	}
	if !strings.HasPrefix(cleaned, "{") {
		return types.SystemImpactReport{}, errors.New("model impact JSON must be a JSON object")
	}

	var payload impactModelPayload
	dec := json.NewDecoder(strings.NewReader(cleaned))
	if err := dec.Decode(&payload); err != nil {
		return types.SystemImpactReport{}, fmt.Errorf("parse model impact JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return types.SystemImpactReport{}, errors.New("model impact JSON contains trailing tokens")
	}

	merged := types.CloneSystemImpactReport(base)

	// Collect all dimension updates (dimension_updates map plus optional direct dimension fields).
	updates := make(map[string]impactModelDimUpdate, 9)
	directMap := map[string]*impactModelDimUpdate{
		"related_modules":        payload.RelatedModules,
		"public_interfaces":      payload.PublicInterfaces,
		"existing_behavior":      payload.ExistingBehavior,
		"data_structures":        payload.DataStructures,
		"dependencies":           payload.Dependencies,
		"affected_tests":         payload.AffectedTests,
		"performance":            payload.Performance,
		"user_experience":        payload.UserExperience,
		"backward_compatibility": payload.BackwardCompatibility,
	}
	for dimKey, upd := range directMap {
		if upd != nil {
			updates[dimKey] = *upd
		}
	}
	for rawKey, upd := range payload.DimensionUpdates {
		key := strings.ToLower(strings.TrimSpace(rawKey))
		if _, ok := directMap[key]; ok {
			updates[key] = upd
		}
	}

	dimPtrs := map[string]*types.ImpactDimensionDetail{
		"related_modules":        &merged.RelatedModules,
		"public_interfaces":      &merged.PublicInterfaces,
		"existing_behavior":      &merged.ExistingBehavior,
		"data_structures":        &merged.DataStructures,
		"dependencies":           &merged.Dependencies,
		"affected_tests":         &merged.AffectedTests,
		"performance":            &merged.Performance,
		"user_experience":        &merged.UserExperience,
		"backward_compatibility": &merged.BackwardCompatibility,
	}

	updateKeys := make([]string, 0, len(updates))
	for k := range updates {
		updateKeys = append(updateKeys, k)
	}
	sort.Strings(updateKeys)

	for _, key := range updateKeys {
		upd := updates[key]
		dst := dimPtrs[key]

		// Reject entire dimension update if ANY evidence_ref or path-like affected_item is denied/invalid.
		validRefs := make([]string, 0, len(upd.EvidenceRefs))
		rejected := false
		for _, rawRef := range upd.EvidenceRefs {
			canon, ok := impactValidateModelCitation(rawRef, sb, g, true)
			if !ok {
				rejected = true
				break
			}
			validRefs = append(validRefs, canon)
		}
		if !rejected {
			for _, item := range upd.AffectedItems {
				if impactModelItemTouchesDeniedPath(item, sb) {
					rejected = true
					break
				}
			}
		}
		if rejected {
			merged.Warnings = appendUniqueWarning(merged.Warnings, fmt.Sprintf("rejected model update for dimension %s due to denied or unindexed path reference", key))
			continue
		}

		// Merge validated summary, severity (monotonic), items, and refs.
		summaryText := redactText(strings.TrimSpace(upd.Summary))
		if summaryText != "" {
			if strings.TrimSpace(dst.Summary) == "" {
				dst.Summary = summaryText
			} else if dst.Summary != summaryText {
				dst.Summary = dst.Summary + " Model enrichment: " + summaryText
			}
		}
		if strings.TrimSpace(upd.Severity) != "" {
			dst.Severity = impactMaxSeverity(dst.Severity, upd.Severity)
		}

		addedNewItem := false
		if len(upd.AffectedItems) > 0 {
			existing := make(map[string]bool, len(dst.AffectedItems))
			for _, it := range dst.AffectedItems {
				existing[it] = true
			}
			for _, rawItem := range upd.AffectedItems {
				cleanItem := redactText(strings.TrimSpace(rawItem))
				if cleanItem == "" || existing[cleanItem] {
					continue
				}
				existing[cleanItem] = true
				dst.AffectedItems = append(dst.AffectedItems, cleanItem)
				addedNewItem = true
			}
			sort.Strings(dst.AffectedItems)
		}

		if len(validRefs) > 0 {
			existingRefs := make(map[string]bool, len(dst.EvidenceRefs))
			for _, r := range dst.EvidenceRefs {
				existingRefs[r] = true
			}
			for _, vr := range validRefs {
				if !existingRefs[vr] {
					existingRefs[vr] = true
					dst.EvidenceRefs = append(dst.EvidenceRefs, vr)
				}
			}
			sort.Strings(dst.EvidenceRefs)
		}

		// Epistemic tier rule: strictly non-upgrading and NEVER promotes to CONFIRMED.
		// If the model adds new unverified items to a previously CONFIRMED dimension, downgrade to INFERRED.
		if dst.EpistemicTier == types.EpistemicConfirmed {
			if addedNewItem {
				dst.EpistemicTier = types.EpistemicInferred
			}
		} else if dst.EpistemicTier == types.EpistemicSpeculative {
			dst.EpistemicTier = types.EpistemicSpeculative
		} else {
			if upd.EpistemicTier == types.EpistemicSpeculative {
				dst.EpistemicTier = types.EpistemicSpeculative
			} else {
				dst.EpistemicTier = types.EpistemicInferred
			}
		}
	}

	// Merge validated model RequirementConflicts.
	existingConflictIDs := make(map[string]bool, len(merged.RequirementConflicts))
	existingConflictSummaries := make(map[string]bool, len(merged.RequirementConflicts))
	for _, c := range merged.RequirementConflicts {
		existingConflictIDs[c.ID] = true
		existingConflictSummaries[strings.ToLower(strings.TrimSpace(c.Summary))] = true
	}
	modelConflictIdx := 0
	for _, mc := range payload.RequirementConflicts {
		summary := redactText(strings.TrimSpace(mc.Summary))
		if summary == "" {
			continue
		}
		if len(mc.EvidenceRefs) == 0 {
			merged.Warnings = appendUniqueWarning(merged.Warnings, "rejected model requirement_conflict with no verified evidence_refs")
			continue
		}
		validRefs := make([]string, 0, len(mc.EvidenceRefs))
		bad := false
		for _, rawRef := range mc.EvidenceRefs {
			canon, ok := impactValidateModelCitation(rawRef, sb, g, true)
			if !ok {
				bad = true
				break
			}
			validRefs = append(validRefs, canon)
		}
		if bad || len(validRefs) == 0 {
			merged.Warnings = appendUniqueWarning(merged.Warnings, "rejected model requirement_conflict due to denied or unindexed path reference")
			continue
		}
		sort.Strings(validRefs)

		modelConflictIdx++
		id := redactText(strings.TrimSpace(mc.ID))
		if id == "" || existingConflictIDs[id] {
			id = fmt.Sprintf("conflict:model:%d", modelConflictIdx)
			for existingConflictIDs[id] {
				modelConflictIdx++
				id = fmt.Sprintf("conflict:model:%d", modelConflictIdx)
			}
		}
		if existingConflictSummaries[strings.ToLower(summary)] {
			continue
		}
		existingConflictIDs[id] = true
		existingConflictSummaries[strings.ToLower(summary)] = true

		merged.RequirementConflicts = append(merged.RequirementConflicts, types.RequirementConflict{
			ID:            id,
			Summary:       summary,
			SourceKind:    "model_analysis",
			ReferenceID:   redactText(strings.TrimSpace(mc.ReferenceID)),
			EvidenceRefs:  validRefs,
			EpistemicTier: impactCapModelTier(mc.EpistemicTier),
		})
	}

	// Merge validated model SimplificationOpportunities.
	existingOppIDs := make(map[string]bool, len(merged.SimplificationOpportunities))
	existingOppSummaries := make(map[string]bool, len(merged.SimplificationOpportunities))
	for _, o := range merged.SimplificationOpportunities {
		existingOppIDs[o.ID] = true
		existingOppSummaries[strings.ToLower(strings.TrimSpace(o.Summary))] = true
	}
	modelOppIdx := 0
	for _, mo := range payload.SimplificationOpportunities {
		summary := redactText(strings.TrimSpace(mo.Summary))
		if summary == "" {
			continue
		}
		if len(mo.AffectedPaths) == 0 {
			merged.Warnings = appendUniqueWarning(merged.Warnings, "rejected model simplification_opportunity with no verified affected_paths")
			continue
		}
		validPaths := make([]string, 0, len(mo.AffectedPaths))
		bad := false
		for _, rawPath := range mo.AffectedPaths {
			canon, ok := impactValidateModelCitation(rawPath, sb, g, false)
			if !ok {
				bad = true
				break
			}
			validPaths = append(validPaths, canon)
		}
		if bad || len(validPaths) == 0 {
			merged.Warnings = appendUniqueWarning(merged.Warnings, "rejected model simplification_opportunity due to denied or unindexed path reference")
			continue
		}
		validPaths = normalizeSourcePaths(validPaths...)

		modelOppIdx++
		id := redactText(strings.TrimSpace(mo.ID))
		if id == "" || existingOppIDs[id] {
			id = fmt.Sprintf("simplify:model:%d", modelOppIdx)
			for existingOppIDs[id] {
				modelOppIdx++
				id = fmt.Sprintf("simplify:model:%d", modelOppIdx)
			}
		}
		if existingOppSummaries[strings.ToLower(summary)] {
			continue
		}
		existingOppIDs[id] = true
		existingOppSummaries[strings.ToLower(summary)] = true

		merged.SimplificationOpportunities = append(merged.SimplificationOpportunities, types.SimplificationOpportunity{
			ID:              id,
			Summary:         summary,
			AffectedPaths:   validPaths,
			ExpectedBenefit: redactText(strings.TrimSpace(mo.ExpectedBenefit)),
			EpistemicTier:   impactCapModelTier(mo.EpistemicTier),
		})
	}

	// Explicitly preserve deterministic freshness & provenance invariants.
	merged.WorkspaceHash = base.WorkspaceHash
	merged.TargetPaths = types.CloneStringSlice(base.TargetPaths)
	merged.ProposedChange = redactText(base.ProposedChange)
	merged.ClosureVerified = base.ClosureVerified
	merged.InventoryDrifted = base.InventoryDrifted
	merged.StalePaths = types.CloneStringSlice(base.StalePaths)

	impactRedactReport(&merged)
	return merged, nil
}

// BuildCompactWorkflowImpactContext formats a concise, deny-filtered, token-budgeted
// summary of blast-radius impact dimensions, requirement conflicts, and simplifications
// for advisory injection into verify_start workflows.
func BuildCompactWorkflowImpactContext(sb *sandbox.Sandbox, rep types.SystemImpactReport, maxChars int) string {
	if maxChars <= 0 {
		maxChars = 1400
	}
	dims := []types.ImpactDimensionDetail{
		rep.RelatedModules,
		rep.PublicInterfaces,
		rep.AffectedTests,
		rep.BackwardCompatibility,
		rep.UserExperience,
		rep.Performance,
	}
	var b strings.Builder
	b.WriteString("### System Impact Blast-Radius Hints (Advisory)\n")
	written := 0
	for _, d := range dims {
		if d.Dimension == "" || strings.TrimSpace(d.Summary) == "" || (d.Severity == "low" && len(d.AffectedItems) == 0) {
			continue
		}
		if sb != nil {
			hasDenied := false
			for _, ref := range d.EvidenceRefs {
				if p := ParseCitationPath(ref); p != "" && sb.IsSensitivePath(p) {
					hasDenied = true
					break
				}
			}
			if hasDenied {
				continue
			}
		}
		line := fmt.Sprintf("- [%s | %s | %s] %s\n", d.Dimension, d.Severity, d.EpistemicTier, sanitizeText(d.Summary, 160))
		if b.Len()+len(line) > maxChars {
			break
		}
		b.WriteString(line)
		written++
	}
	for _, rc := range rep.RequirementConflicts {
		line := fmt.Sprintf("- [requirement_conflict | %s] %s\n", rc.EpistemicTier, sanitizeText(rc.Summary, 160))
		if b.Len()+len(line) > maxChars {
			break
		}
		b.WriteString(line)
		written++
	}
	for _, simp := range rep.SimplificationOpportunities {
		line := fmt.Sprintf("- [simplification | %s] %s\n", simp.EpistemicTier, sanitizeText(simp.Summary, 160))
		if b.Len()+len(line) > maxChars {
			break
		}
		b.WriteString(line)
		written++
	}
	if written == 0 {
		return ""
	}
	return strings.TrimSpace(b.String())
}
