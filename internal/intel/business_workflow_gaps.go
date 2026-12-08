package intel

import (
	"fmt"
	"sort"
	"strings"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

func (st *wfWorkspaceState) resolveCalleeKey(caller *wfFuncFact, raw string) (string, bool) {
	leaf := raw
	if dot := strings.LastIndexByte(raw, '.'); dot >= 0 {
		leaf = raw[dot+1:]
	}
	filterLang := func(list []*wfFuncFact) []*wfFuncFact {
		var filtered []*wfFuncFact
		for _, c := range list {
			if c.Key == caller.Key {
				continue
			}
			if caller.Lang != "" && c.Lang != "" && c.Lang != caller.Lang {
				continue
			}
			filtered = append(filtered, c)
		}
		return filtered
	}

	// Try exact module match first (filtered strictly by caller.Lang), then unique name match.
	cands := filterLang(st.funcsByModuleName[caller.Module+"::"+leaf])
	if len(cands) == 0 {
		cands = filterLang(st.funcsByName[leaf])
	}
	if len(cands) == 1 {
		return cands[0].Key, true
	}
	if len(cands) > 1 {
		var samePath []*wfFuncFact
		for _, c := range cands {
			if c.Path == caller.Path {
				samePath = append(samePath, c)
			}
		}
		if len(samePath) == 1 {
			return samePath[0].Key, true
		}
	}
	return "", false
}

func (st *wfWorkspaceState) resolveLocalCallees() {
	for _, ff := range st.funcsByKey {
		unresolvedSeen := map[string]bool{}
		if len(ff.LocalCalleeSites) > 0 {
			resolvedSites := make([]wfCalleeSite, 0, len(ff.LocalCalleeSites))
			for _, cs := range ff.LocalCalleeSites {
				if key, ok := st.resolveCalleeKey(ff, cs.RawName); ok {
					cs.ResolvedKey = key
					resolvedSites = append(resolvedSites, cs)
				} else {
					ff.HasUnresolvedCall = true
					siteTag := fmt.Sprintf("%s@%d:%d", cs.RawName, cs.Line, cs.Order)
					if !unresolvedSeen[siteTag] {
						unresolvedSeen[siteTag] = true
						st.unresolvedCallSiteCount++
					}
				}
			}
			ff.LocalCalleeSites = resolvedSites
		}
		if len(ff.LocalCallees) > 0 {
			resolved := make([]string, 0, len(ff.LocalCallees))
			seenSiteRaw := map[string]bool{}
			for _, cs := range ff.LocalCalleeSites {
				seenSiteRaw[cs.RawName] = true
			}
			for _, raw := range ff.LocalCallees {
				if key, ok := st.resolveCalleeKey(ff, raw); ok {
					resolved = append(resolved, key)
				} else {
					ff.HasUnresolvedCall = true
					if !seenSiteRaw[raw] && !unresolvedSeen["raw:"+raw] {
						unresolvedSeen["raw:"+raw] = true
						st.unresolvedCallSiteCount++
					}
				}
			}
			ff.LocalCallees = resolved
		}
	}
}

func (st *wfWorkspaceState) closureFacts(root *wfFuncFact) (visited []*wfFuncFact, hasUnresolved bool) {
	if root == nil {
		return nil, false
	}
	seen := map[string]bool{root.Key: true}
	type qItem struct {
		ff  *wfFuncFact
		hop int
	}
	q := []qItem{{ff: root, hop: 0}}
	for len(q) > 0 {
		cur := q[0]
		q = q[1:]
		visited = append(visited, cur.ff)
		if cur.ff.HasUnresolvedCall || cur.ff.HasInterfaceCall || cur.ff.HasDynamicCall {
			hasUnresolved = true
		}
		if cur.hop >= maxWorkflowTraversalHops {
			if len(cur.ff.LocalCallees) > 0 {
				hasUnresolved = true
			}
			continue
		}
		for _, ck := range cur.ff.LocalCallees {
			if seen[ck] {
				continue
			}
			seen[ck] = true
			if next, ok := st.funcsByKey[ck]; ok {
				q = append(q, qItem{ff: next, hop: cur.hop + 1})
			} else {
				hasUnresolved = true
			}
		}
	}
	return visited, hasUnresolved
}

func closureHasAsyncOrDynamic(closure []*wfFuncFact) (hasAsync, hasDynamic, hasInterface, hasExternal bool) {
	for _, cf := range closure {
		if cf == nil {
			continue
		}
		if cf.HasAsyncBoundary {
			hasAsync = true
		}
		if cf.HasDynamicCall || cf.HasDynamicStateMutation {
			hasDynamic = true
		}
		if cf.HasInterfaceCall {
			hasInterface = true
		}
		if cf.HasExternalServiceCall || len(cf.OutboundHTTPCalls) > 0 {
			hasExternal = true
		}
	}
	return hasAsync, hasDynamic, hasInterface, hasExternal
}

func transitionEpistemicTier(st *wfWorkspaceState, tr wfTransitionFact, fn *wfFuncFact, forceBelowConfirmed bool) types.EpistemicTier {
	if !tr.FromGoAST || st.staleFiles[tr.Path] {
		return types.EpistemicInferred
	}
	if forceBelowConfirmed || tr.EntityHeuristic || tr.IsDynamicTo || fn == nil ||
		fn.HasAmbiguousControlFlow || fn.HasUnresolvedCall || fn.HasInterfaceCall || fn.HasDynamicCall {
		return types.EpistemicStronglySupported
	}
	return types.EpistemicConfirmed
}

// -----------------------------------------------------------------------------
// Synthesis: Entities, Transitions, Multi-Hop Workflows
// -----------------------------------------------------------------------------

func (st *wfWorkspaceState) buildBusinessEntities(focusPaths []string) []types.BusinessEntitySummary {
	var out []types.BusinessEntitySummary
	funcTouchesEntity := func(ff *wfFuncFact, entName string) (direct bool, touchesOther bool) {
		if ff == nil || entName == "" {
			return false, false
		}
		if ff.Receiver == entName {
			return true, false
		}
		for _, pt := range ff.ParamTypes {
			if strings.EqualFold(strings.TrimPrefix(pt, "*"), entName) {
				return true, false
			}
		}
		for _, rt := range ff.ReturnTypes {
			if strings.EqualFold(strings.TrimPrefix(rt, "*"), entName) {
				return true, false
			}
		}
		matchedOther := false
		for _, sm := range ff.StatusMutations {
			if strings.EqualFold(sm.Entity, entName) {
				if !sm.EntityHeuristic {
					return true, false
				}
				return false, false
			} else if sm.Entity != "" {
				matchedOther = true
			}
		}
		if ff.Receiver != "" && !strings.EqualFold(ff.Receiver, entName) {
			matchedOther = true
		}
		return false, matchedOther
	}

	for _, ent := range st.entities {
		if !isFocusMatchingPath(ent.Path, focusPaths) {
			continue
		}
		statesSet := map[string]bool{}
		hasPartialOrHeuristic := false

		for _, ef := range st.enums {
			directMatch := false
			for _, ft := range ent.FieldTypes {
				if strings.EqualFold(strings.TrimPrefix(ft, "*"), ef.Name) {
					directMatch = true
					break
				}
			}
			heuristicMatch := false
			if !directMatch && ef.Module == ent.Module && strings.Contains(strings.ToLower(ef.Name), strings.ToLower(ent.Name)) {
				heuristicMatch = true
			}
			if !directMatch && !heuristicMatch && ef.Module == ent.Module && len(ent.StatusFields) > 0 && ef.Name == "Status" {
				heuristicMatch = true
			}
			if !directMatch && !heuristicMatch {
				continue
			}
			if !directMatch || !ef.FromGoAST || st.staleFiles[ef.Path] || (ent.PkgKey != "" && ef.PkgKey != "" && ent.PkgKey != ef.PkgKey) {
				hasPartialOrHeuristic = true
			}
			for _, s := range ef.States {
				statesSet[s] = true
			}
		}

		for _, tr := range st.transitions {
			// Isolate entities strictly: ignore transitions positively bound to a different entity.
			if tr.Entity != "" && !strings.EqualFold(tr.Entity, ent.Name) {
				continue
			}
			directEnt := tr.Entity != "" && strings.EqualFold(tr.Entity, ent.Name) && !tr.EntityHeuristic && tr.FromGoAST && !st.staleFiles[tr.Path]
			if tr.Entity == "" && tr.Path != ent.Path {
				continue
			}
			if !directEnt || tr.IsDynamicTo {
				hasPartialOrHeuristic = true
			}
			if tr.ToState != "" {
				statesSet[tr.ToState] = true
			}
			if tr.FromState != "" {
				statesSet[tr.FromState] = true
			}
		}
		states := sortedKeysFromBoolMap(statesSet)

		opsSet := map[string]bool{}
		for _, ff := range st.funcsByKey {
			if ff.Module != ent.Module && ff.Receiver != ent.Name {
				continue
			}
			directOp, touchesOther := funcTouchesEntity(ff, ent.Name)
			if directOp {
				if !ff.FromGoAST || st.staleFiles[ff.Path] {
					hasPartialOrHeuristic = true
				}
				opsSet[ff.Name] = true
				continue
			}
			if touchesOther {
				continue
			}
			if len(ff.StatusMutations) > 0 || isBusinessWorkflowFuncName(ff.Name) {
				hasPartialOrHeuristic = true
				opsSet[ff.Name] = true
			}
		}
		ops := sortedKeysFromBoolMap(opsSet)

		// F-013: Fix stale Go AST bug (stale -> INFERRED) and require every included state & op to be
		// directly verified against this specific entity from fresh Go AST for CONFIRMED.
		tier := types.EpistemicInferred
		if ent.FromGoAST && !st.staleFiles[ent.Path] {
			if !hasPartialOrHeuristic {
				tier = types.EpistemicConfirmed
			} else {
				tier = types.EpistemicStronglySupported
			}
		}

		out = append(out, types.BusinessEntitySummary{
			ID:            fmt.Sprintf("entity:%s:%s", ent.Path, ent.Name),
			Name:          redactText(ent.Name),
			Module:        ent.Module,
			Path:          ent.Path,
			Fields:        sortedStringsCopy(ent.Fields),
			StatusFields:  sortedStringsCopy(ent.StatusFields),
			States:        states,
			LifecycleOps:  ops,
			EvidenceRefs:  []string{discFormatCitation(ent.Path, ent.Line)},
			EpistemicTier: tier,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if len(out) > maxWorkflowItems {
		st.outputTruncated = true
		out = out[:maxWorkflowItems]
	}
	return out
}

func (st *wfWorkspaceState) buildBusinessStateTransitions(focusPaths []string) []types.BusinessStateTransition {
	var out []types.BusinessStateTransition
	seen := map[string]bool{}
	for _, tr := range st.transitions {
		if !isFocusMatchingPath(tr.Path, focusPaths) {
			continue
		}
		toState := tr.ToState
		if toState == "" && tr.IsDynamicTo {
			toState = "<dynamic>"
		}
		if toState == "" {
			continue
		}
		ref := discFormatCitation(tr.Path, tr.Line)
		key := fmt.Sprintf("%s|%s|%s|%s|%s", tr.Entity, tr.FromState, toState, tr.TriggerSymbol, ref)
		if seen[key] {
			continue
		}
		seen[key] = true
		var fn *wfFuncFact
		if tr.FuncKey != "" {
			fn = st.funcsByKey[tr.FuncKey]
		}
		if fn == nil && tr.TriggerSymbol != "" {
			for _, cand := range st.funcsByName[tr.TriggerSymbol] {
				if cand.Path == tr.Path {
					fn = cand
					break
				}
			}
		}
		tier := transitionEpistemicTier(st, tr, fn, false)
		out = append(out, types.BusinessStateTransition{
			Entity:        redactText(tr.Entity),
			FromState:     redactText(tr.FromState),
			ToState:       redactText(toState),
			TriggerSymbol: redactText(tr.TriggerSymbol),
			GuardSummary:  redactText(tr.GuardSummary),
			EvidenceRef:   ref,
			EpistemicTier: tier,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].EvidenceRef != out[j].EvidenceRef {
			return out[i].EvidenceRef < out[j].EvidenceRef
		}
		return out[i].ToState < out[j].ToState
	})
	if len(out) > maxWorkflowItems*2 {
		st.outputTruncated = true
		out = out[:maxWorkflowItems*2]
	}
	return out
}

func normalizeGraphSymbolLeaf(sym string) (recv string, leaf string) {
	s := strings.TrimSpace(sym)
	if s == "" {
		return "", ""
	}
	if dot := strings.LastIndexByte(s, '.'); dot >= 0 {
		leaf = strings.TrimSpace(s[dot+1:])
		recvPart := strings.TrimSpace(s[:dot])
		recvPart = strings.TrimPrefix(recvPart, "(")
		recvPart = strings.TrimSuffix(recvPart, ")")
		recvPart = strings.TrimPrefix(recvPart, "*")
		recv = strings.TrimSpace(recvPart)
		return recv, leaf
	}
	return "", s
}

func (st *wfWorkspaceState) matchFuncByPathAndSymbol(normPath, module, symName string, line int, wantRecv string) *wfFuncFact {
	recv, leaf := normalizeGraphSymbolLeaf(symName)
	if wantRecv == "" {
		wantRecv = recv
	}
	if leaf == "" {
		return nil
	}
	if normPath != "" {
		var pathMatches []*wfFuncFact
		for _, cand := range st.funcsByName[leaf] {
			if cand.Path != normPath {
				continue
			}
			if wantRecv != "" && cand.Receiver != "" && !strings.EqualFold(cand.Receiver, wantRecv) {
				continue
			}
			if line > 0 && cand.Line == line {
				return cand
			}
			pathMatches = append(pathMatches, cand)
		}
		if len(pathMatches) == 1 {
			return pathMatches[0]
		}
		if len(pathMatches) == 0 {
			var fallback []*wfFuncFact
			for _, cand := range st.funcsByName[leaf] {
				if cand.Path == normPath {
					if line > 0 && cand.Line == line {
						return cand
					}
					fallback = append(fallback, cand)
				}
			}
			if len(fallback) == 1 {
				return fallback[0]
			}
		}
	}
	if module != "" {
		var modMatches []*wfFuncFact
		for _, cand := range st.funcsByModuleName[module+"::"+leaf] {
			if wantRecv != "" && cand.Receiver != "" && !strings.EqualFold(cand.Receiver, wantRecv) {
				continue
			}
			modMatches = append(modMatches, cand)
		}
		if len(modMatches) == 1 {
			return modMatches[0]
		}
	}
	return nil
}

func (st *wfWorkspaceState) resolveGraphNodeToFuncFact(sb *sandbox.Sandbox, g *types.ProjectKnowledgeGraph, nodeID string) *wfFuncFact {
	if nodeID == "" {
		return nil
	}
	if ff, ok := st.funcsByKey[nodeID]; ok {
		return ff
	}
	if g != nil {
		if n, ok := g.Nodes[nodeID]; ok {
			if !isSafeGraphNode(sb, n) || n.Kind != types.NodeFunction {
				return nil
			}
			return st.matchFuncByPathAndSymbol(
				normalizeSlashPath(n.Path),
				n.Module,
				n.Name,
				n.Line,
				strings.TrimPrefix(strings.TrimSpace(n.Metadata["receiver"]), "*"),
			)
		}
	}
	if strings.HasPrefix(nodeID, "func:") {
		rest := strings.TrimPrefix(nodeID, "func:")
		if colon := strings.IndexByte(rest, ':'); colon > 0 {
			relPath := normalizeSlashPath(rest[:colon])
			sym := rest[colon+1:]
			if relPath != "" && (sb == nil || !sb.IsSensitivePath(relPath)) {
				return st.matchFuncByPathAndSymbol(relPath, moduleDirForPath(relPath), sym, 0, "")
			}
		}
	}
	return nil
}

func isWorkflowGraphEdgeKind(kind types.GraphEdgeKind) bool {
	switch kind {
	case types.EdgeCalls,
		types.EdgeAffects,
		types.EdgeDependsOn,
		types.GraphEdgeKind("service_calls"),
		types.GraphEdgeKind("uses"):
		return true
	default:
		return false
	}
}

func isWorkflowServiceEdge(e types.KnowledgeEdge, g *types.ProjectKnowledgeGraph) bool {
	if e.Kind == types.GraphEdgeKind("service_calls") {
		return true
	}
	if e.Metadata != nil && e.Metadata["cross_language_service"] == "true" {
		return true
	}
	if e.Kind == types.EdgeDependsOn {
		if e.Metadata != nil && e.Metadata["protocol"] != "" {
			return true
		}
		if g != nil {
			if target, ok := g.Nodes[e.ToID]; ok && target.Kind == types.NodeAPI {
				return true
			}
		}
	}
	return false
}

func isWorkflowNonASTEdge(e types.KnowledgeEdge) bool {
	if e.Metadata == nil {
		return false
	}
	ext := strings.TrimSpace(e.Metadata["extractor"])
	if ext != "" && !IsAuthoritativeCodeExtractor(ext) && ext != "go_ast_inferred" {
		return true
	}
	// Heuristic edges without an authoritative Go AST origin count as non-AST (`INFERRED`).
	if ext == "" && strings.EqualFold(strings.TrimSpace(e.Metadata["authoritative"]), "false") {
		return true
	}
	return false
}

type wfTestEdgeTarget struct {
	path          string
	authoritative bool
	astExtractor  bool
}

func (st *wfWorkspaceState) buildBusinessWorkflows(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	focusPaths []string,
) []types.BusinessWorkflow {
	// Index APIs -> entry functions and test coverage edges with authority metadata.
	apiByHandler := map[string]types.KnowledgeNode{}
	for _, n := range g.Nodes {
		if n.Kind == types.NodeAPI && isSafeGraphNode(sb, n) {
			apiByHandler[n.ID] = n
		}
	}
	testsByTarget := map[string][]wfTestEdgeTarget{}
	for _, e := range g.Edges {
		if e.Kind != types.EdgeTests || !isSafeGraphEdge(sb, e) {
			continue
		}
		if tn, ok := g.Nodes[e.FromID]; ok && isSafeGraphNode(sb, tn) && tn.Path != "" && !sb.IsSensitivePath(tn.Path) {
			ext := strings.TrimSpace(e.Metadata["extractor"])
			astExt := ext == "" || IsAuthoritativeCodeExtractor(ext)
			testsByTarget[e.ToID] = append(testsByTarget[e.ToID], wfTestEdgeTarget{
				path:          normalizeSlashPath(tn.Path),
				authoritative: IsAuthoritativeSemanticEdge(e),
				astExtractor:  astExt,
			})
		}
	}

	// Map each inspected *wfFuncFact back to safe NodeFunction IDs in g.Nodes
	// so edges keyed on slightly different method receiver forms still connect.
	graphIDsByFuncKey := map[string][]string{}
	graphIDSet := map[string]map[string]bool{}
	for _, n := range g.Nodes {
		if n.Kind != types.NodeFunction || !isSafeGraphNode(sb, n) {
			continue
		}
		if ff := st.resolveGraphNodeToFuncFact(sb, g, n.ID); ff != nil {
			if graphIDSet[ff.Key] == nil {
				graphIDSet[ff.Key] = map[string]bool{}
			}
			if !graphIDSet[ff.Key][n.ID] {
				graphIDSet[ff.Key][n.ID] = true
				graphIDsByFuncKey[ff.Key] = append(graphIDsByFuncKey[ff.Key], n.ID)
			}
		}
	}
	for k := range graphIDsByFuncKey {
		sort.Strings(graphIDsByFuncKey[k])
	}

	// Build candidate workflow entrypoints, recording non-authoritative API->handler EdgeCalls.
	var roots []*wfFuncFact
	seenRoots := map[string]bool{}
	entryEdgeHeuristic := map[string]bool{}
	entryEdgeNonAST := map[string]bool{}
	for _, e := range g.Edges {
		if e.Kind != types.EdgeCalls || !isSafeGraphEdge(sb, e) {
			continue
		}
		if apiNode, isAPI := apiByHandler[e.FromID]; isAPI {
			if ff := st.resolveGraphNodeToFuncFact(sb, g, e.ToID); ff != nil {
				if !IsAuthoritativeSemanticEdge(e) {
					entryEdgeHeuristic[ff.Key] = true
				}
				if isWorkflowNonASTEdge(e) {
					entryEdgeNonAST[ff.Key] = true
				}
				if !seenRoots[ff.Key] {
					if ff.RoutePath == "" {
						ff.RoutePath = apiNode.Name
					}
					ff.IsHTTPHandler = true
					seenRoots[ff.Key] = true
					roots = append(roots, ff)
				}
			}
		}
	}
	for _, ff := range st.funcsByKey {
		if seenRoots[ff.Key] || ff.IsGetter {
			continue
		}
		if ff.IsHTTPHandler || (ff.IsExported && (isBusinessWorkflowFuncName(ff.Name) || len(ff.StatusMutations) > 0 || len(ff.WriteCalls) > 0)) {
			seenRoots[ff.Key] = true
			roots = append(roots, ff)
		}
	}
	sort.Slice(roots, func(i, j int) bool { return roots[i].Key < roots[j].Key })

	// Build graph adjacency for EdgeCalls / EdgeAffects / EdgeDependsOn / EdgeServiceCalls / EdgeUses up to 3 hops.
	graphOut := map[string][]types.KnowledgeEdge{}
	for _, e := range g.Edges {
		if !isSafeGraphEdge(sb, e) || !isWorkflowGraphEdgeKind(e.Kind) {
			continue
		}
		if fromNode, ok := g.Nodes[e.FromID]; ok && !isSafeGraphNode(sb, fromNode) {
			continue
		}
		if toNode, ok := g.Nodes[e.ToID]; ok && !isSafeGraphNode(sb, toNode) {
			continue
		}
		graphOut[e.FromID] = append(graphOut[e.FromID], e)
	}
	for fromID := range graphOut {
		edges := graphOut[fromID]
		sort.Slice(edges, func(i, j int) bool {
			if edges[i].ToID != edges[j].ToID {
				return edges[i].ToID < edges[j].ToID
			}
			if edges[i].Kind != edges[j].Kind {
				return edges[i].Kind < edges[j].Kind
			}
			return edges[i].ID < edges[j].ID
		})
	}

	var out []types.BusinessWorkflow
	for _, root := range roots {
		if !isFocusMatchingPath(root.Path, focusPaths) {
			continue
		}

		// Unified bounded (maxWorkflowTraversalHops), deduplicated closure combining
		// local AST/lexical calls AND safe graph-resolved edges.
		type wfClosureProv struct {
			viaService bool
			viaNonAST  bool
			crossLang  bool
		}
		type wfReachNode struct {
			ff         *wfFuncFact
			graphID    string
			hop        int
			viaService bool
			viaNonAST  bool
			crossLang  bool
		}

		closure := []*wfFuncFact{root}
		funcProv := map[string]wfClosureProv{
			root.Key: {viaService: false, viaNonAST: !root.FromGoAST || entryEdgeNonAST[root.Key]},
		}
		seenFuncKeys := map[string]bool{root.Key: true}
		seenGraphIDs := map[string]bool{root.Key: true}
		q := []wfReachNode{{
			ff:        root,
			graphID:   root.Key,
			hop:       0,
			viaNonAST: !root.FromGoAST || entryEdgeNonAST[root.Key],
		}}
		for _, altID := range graphIDsByFuncKey[root.Key] {
			if !seenGraphIDs[altID] {
				seenGraphIDs[altID] = true
				q = append(q, wfReachNode{
					ff:        root,
					graphID:   altID,
					hop:       0,
					viaNonAST: !root.FromGoAST || entryEdgeNonAST[root.Key],
				})
			}
		}

		usedHeuristicEdge := !root.FromGoAST || entryEdgeHeuristic[root.Key]
		usedServiceEdge := false
		usedNonASTEdge := !root.FromGoAST || entryEdgeNonAST[root.Key]
		crossLang := false
		chainTruncated := false

		addFuncToClosure := func(nextFF *wfFuncFact, nextHop int, nextService, nextNonAST, nextCrossLang bool) {
			if nextNonAST || !nextFF.FromGoAST {
				nextNonAST = true
				usedNonASTEdge = true
			}
			if nextService {
				usedServiceEdge = true
			}
			if nextFF.Lang != "" && root.Lang != "" && nextFF.Lang != root.Lang {
				nextCrossLang = true
				crossLang = true
			}
			if prev, exists := funcProv[nextFF.Key]; exists {
				prev.viaService = prev.viaService || nextService
				prev.viaNonAST = prev.viaNonAST || nextNonAST
				prev.crossLang = prev.crossLang || nextCrossLang
				funcProv[nextFF.Key] = prev
			}
			if seenFuncKeys[nextFF.Key] {
				return
			}
			seenFuncKeys[nextFF.Key] = true
			funcProv[nextFF.Key] = wfClosureProv{viaService: nextService, viaNonAST: nextNonAST, crossLang: nextCrossLang}
			closure = append(closure, nextFF)
			q = append(q, wfReachNode{
				ff:         nextFF,
				graphID:    nextFF.Key,
				hop:        nextHop,
				viaService: nextService,
				viaNonAST:  nextNonAST,
				crossLang:  nextCrossLang,
			})
			for _, altID := range graphIDsByFuncKey[nextFF.Key] {
				if !seenGraphIDs[altID] {
					seenGraphIDs[altID] = true
					q = append(q, wfReachNode{
						ff:         nextFF,
						graphID:    altID,
						hop:        nextHop,
						viaService: nextService,
						viaNonAST:  nextNonAST,
						crossLang:  nextCrossLang,
					})
				}
			}
		}

		for len(q) > 0 {
			cur := q[0]
			q = q[1:]
			if cur.hop >= maxWorkflowTraversalHops {
				if (cur.ff != nil && len(cur.ff.LocalCallees) > 0) || len(graphOut[cur.graphID]) > 0 {
					chainTruncated = true
				}
				continue
			}

			if cur.ff != nil {
				for _, ck := range cur.ff.LocalCallees {
					if nextFF, ok := st.funcsByKey[ck]; ok {
						addFuncToClosure(nextFF, cur.hop+1, cur.viaService, cur.viaNonAST || !nextFF.FromGoAST, cur.crossLang)
					}
				}
			}

			for _, e := range graphOut[cur.graphID] {
				edgeIsService := isWorkflowServiceEdge(e, g)
				edgeIsNonAST := isWorkflowNonASTEdge(e)
				edgeCrossLang := cur.crossLang || e.Metadata["cross_language"] == "true" || e.Metadata["cross_language_service"] == "true"
				nextService := cur.viaService || edgeIsService
				nextNonAST := cur.viaNonAST || edgeIsNonAST

				markEdgeUsed := func() {
					if !IsAuthoritativeSemanticEdge(e) {
						usedHeuristicEdge = true
					}
					if edgeIsService {
						usedServiceEdge = true
					}
					if edgeIsNonAST {
						usedNonASTEdge = true
					}
					if edgeCrossLang {
						crossLang = true
					}
				}

				if targetFF := st.resolveGraphNodeToFuncFact(sb, g, e.ToID); targetFF != nil {
					markEdgeUsed()
					addFuncToClosure(targetFF, cur.hop+1, nextService, nextNonAST, edgeCrossLang)
					if !seenGraphIDs[e.ToID] {
						seenGraphIDs[e.ToID] = true
						q = append(q, wfReachNode{
							ff:         targetFF,
							graphID:    e.ToID,
							hop:        cur.hop + 1,
							viaService: nextService,
							viaNonAST:  nextNonAST,
							crossLang:  edgeCrossLang,
						})
					}
					continue
				}

				if apiNode, okAPI := g.Nodes[e.ToID]; okAPI && apiNode.Kind == types.NodeAPI && isSafeGraphNode(sb, apiNode) {
					markEdgeUsed()
					if !seenGraphIDs[apiNode.ID] {
						seenGraphIDs[apiNode.ID] = true
						q = append(q, wfReachNode{
							ff:         nil,
							graphID:    apiNode.ID,
							hop:        cur.hop + 1,
							viaService: nextService,
							viaNonAST:  nextNonAST,
							crossLang:  edgeCrossLang,
						})
					}
					if hSym := strings.TrimSpace(apiNode.Metadata["handler_symbol"]); hSym != "" && cur.hop+2 <= maxWorkflowTraversalHops {
						if hFF := st.matchFuncByPathAndSymbol(normalizeSlashPath(apiNode.Path), apiNode.Module, hSym, 0, ""); hFF != nil {
							addFuncToClosure(hFF, cur.hop+2, nextService, nextNonAST, edgeCrossLang)
						}
					} else if hSym != "" && cur.hop+2 > maxWorkflowTraversalHops {
						chainTruncated = true
					}
				}
			}
		}

		steps := make([]types.BusinessWorkflowStep, 0, 8)
		modsSeen := map[string]bool{root.Module: true}
		crossMods := []string{root.Module}
		entitiesSet := map[string]bool{}
		compSet := map[string]bool{}
		authTestsSet := map[string]bool{}
		heurTestsSet := map[string]bool{}
		heurTestNonAST := false
		var wfTransitions []types.BusinessStateTransition
		anyStale := st.staleFiles[root.Path]
		allGoAST := root.FromGoAST
		boundarySet := map[string]bool{}
		uncertaintySet := map[string]bool{}
		addUncertainty := func(u string) {
			if strings.TrimSpace(u) != "" {
				uncertaintySet[u] = true
			}
		}
		addBoundary := func(b string) {
			if strings.TrimSpace(b) != "" {
				boundarySet[b] = true
			}
		}

		addStep := func(sym, mod, kind, ref string, tier types.EpistemicTier, boundaryKind string, stepUncertainties []string) {
			var uOut []string
			if len(stepUncertainties) > 0 {
				uSeen := map[string]bool{}
				for _, u := range stepUncertainties {
					if strings.TrimSpace(u) != "" && !uSeen[u] {
						uSeen[u] = true
						uOut = append(uOut, u)
					}
				}
			}
			steps = append(steps, types.BusinessWorkflowStep{
				Symbol:        redactText(sym),
				Module:        mod,
				Kind:          kind,
				EvidenceRef:   ref,
				EpistemicTier: tier,
				BoundaryKind:  boundaryKind,
				Uncertainties: uOut,
			})
		}

		for _, ff := range closure {
			prov := funcProv[ff.Key]
			ffStale := st.staleFiles[ff.Path]
			if !ff.FromGoAST {
				allGoAST = false
				addUncertainty("includes non-Go heuristic parser facts")
			}
			if ffStale {
				anyStale = true
				addUncertainty("includes stale files modified after graph sync")
			}
			if !modsSeen[ff.Module] {
				modsSeen[ff.Module] = true
				crossMods = append(crossMods, ff.Module)
				usedHeuristicEdge = true
				addBoundary("cross_module")
			}
			if prov.crossLang {
				addBoundary("cross_language")
			}
			if prov.viaService || ff.HasExternalServiceCall || len(ff.OutboundHTTPCalls) > 0 {
				addBoundary("external_service")
			}
			if ff.HasAsyncBoundary {
				addBoundary("async")
				addUncertainty("contains asynchronous or concurrent execution boundaries")
			}
			if ff.HasInterfaceCall {
				addBoundary("dynamic_interface")
				addUncertainty("invokes interface methods whose concrete implementation cannot be statically bound")
			}
			if ff.HasDynamicCall {
				addBoundary("dynamic_call")
				addUncertainty("contains dynamic or reflection-based dispatch")
			}
			if ff.HasUnresolvedCall {
				addUncertainty("contains unresolved callee references")
			}
			if ff.HasAmbiguousControlFlow {
				addUncertainty("contains ambiguous intra-procedural control flow")
			}

			stepTier := types.EpistemicInferred
			if ff.FromGoAST && !ffStale && !prov.viaService && !prov.viaNonAST && !prov.crossLang {
				if len(closure) == 1 && !usedHeuristicEdge && !entryEdgeHeuristic[ff.Key] &&
					!ff.HasUnresolvedCall && !ff.HasInterfaceCall && !ff.HasDynamicCall &&
					!ff.HasAmbiguousControlFlow && !ff.HasAsyncBoundary && !ff.HasExternalServiceCall && !st.coverageIncomplete {
					stepTier = types.EpistemicConfirmed
				} else {
					stepTier = types.EpistemicStronglySupported
				}
			}
			stepBoundary := ""
			var stepUnc []string
			switch {
			case prov.crossLang:
				stepBoundary = "cross_language"
				stepUnc = append(stepUnc, "cross-language boundary reached via heuristic/service edge")
			case prov.viaService:
				stepBoundary = "external_service"
				stepUnc = append(stepUnc, "service call boundary cannot be statically verified end-to-end")
			case ff.Module != root.Module:
				stepBoundary = "cross_module"
			case ff.HasDynamicCall:
				stepBoundary = "dynamic"
				stepUnc = append(stepUnc, "contains dynamic or reflection call")
			case ff.HasInterfaceCall:
				stepBoundary = "dynamic"
				stepUnc = append(stepUnc, "invokes interface method")
			}
			if ff.HasAsyncBoundary {
				stepUnc = append(stepUnc, "launches or interacts with async execution")
			}
			if ff.HasUnresolvedCall {
				stepUnc = append(stepUnc, "callee resolution incomplete")
			}

			stepKind := "business_logic"
			if ff.IsHTTPHandler {
				stepKind = "api_entry"
			} else if ff.StatusGuardExpr != "" || ff.HasIdempotencyGuard {
				stepKind = "validation"
			}
			addStep(ff.Name, ff.Module, stepKind, discFormatCitation(ff.Path, ff.Line), stepTier, stepBoundary, stepUnc)

			for _, sm := range ff.StatusMutations {
				if sm.Entity != "" {
					entitiesSet[sm.Entity] = true
				}
				toS := sm.ToState
				if toS == "" && sm.IsDynamicTo {
					toS = "<dynamic>"
				}
				trFact := wfTransitionFact{
					Entity:          sm.Entity,
					FromState:       sm.FromState,
					ToState:         toS,
					IsDynamicTo:     sm.IsDynamicTo,
					EntityHeuristic: sm.EntityHeuristic,
					FuncKey:         ff.Key,
					TriggerSymbol:   ff.Name,
					GuardSummary:    sm.GuardExpr,
					Module:          ff.Module,
					Path:            ff.Path,
					Line:            sm.Line,
					Lang:            ff.Lang,
					FromGoAST:       ff.FromGoAST,
				}
				forceBelow := len(closure) > 1 || usedHeuristicEdge || usedServiceEdge || usedNonASTEdge || prov.viaService || prov.viaNonAST || prov.crossLang
				trTier := transitionEpistemicTier(st, trFact, ff, forceBelow)
				if toS != "" {
					wfTransitions = append(wfTransitions, types.BusinessStateTransition{
						Entity:        redactText(sm.Entity),
						FromState:     redactText(sm.FromState),
						ToState:       redactText(toS),
						TriggerSymbol: redactText(ff.Name),
						GuardSummary:  redactText(sm.GuardExpr),
						EvidenceRef:   discFormatCitation(ff.Path, sm.Line),
						EpistemicTier: trTier,
					})
				}
				writeBnd := ""
				var writeUnc []string
				if sm.IsDynamicTo {
					writeBnd = "dynamic"
					writeUnc = append(writeUnc, "dynamic target state value cannot be statically resolved")
					addUncertainty("contains dynamic destination state assignment")
				}
				addStep(ff.Name+".state", ff.Module, "state_write", discFormatCitation(ff.Path, sm.Line), trTier, writeBnd, writeUnc)
			}

			siteTier := stepTier
			if siteTier == types.EpistemicConfirmed && (ff.HasInterfaceCall || ff.HasDynamicCall || ff.HasUnresolvedCall) {
				siteTier = types.EpistemicStronglySupported
			}
			extEmitted := map[string]bool{}
			for _, wc := range ff.WriteCalls {
				sk := "persistence"
				bnd := ""
				if isOutboundHTTPClientCall(wc.Name, wc.Name) || strings.Contains(strings.ToLower(wc.Name), "publish") || strings.Contains(strings.ToLower(wc.Name), "charge") {
					sk = "external_call"
					bnd = "external_service"
					addBoundary("external_service")
				}
				addStep(wc.Name, ff.Module, sk, discFormatCitation(ff.Path, wc.Line), siteTier, bnd, nil)
			}
			for _, oc := range ff.OutboundHTTPCalls {
				extEmitted[fmt.Sprintf("%s@%d", oc.Name, oc.Line)] = true
				extTier := siteTier
				if extTier == types.EpistemicConfirmed {
					extTier = types.EpistemicStronglySupported
				}
				addStep(oc.Name, ff.Module, "external_call", discFormatCitation(ff.Path, oc.Line), extTier, "external_service", []string{"external network behavior cannot be verified statically"})
			}
			for _, ec := range ff.ExternalServiceCalls {
				key := fmt.Sprintf("%s@%d", ec.Name, ec.Line)
				if extEmitted[key] {
					continue
				}
				extTier := siteTier
				if extTier == types.EpistemicConfirmed {
					extTier = types.EpistemicStronglySupported
				}
				addStep(ec.Name, ff.Module, "external_call", discFormatCitation(ff.Path, ec.Line), extTier, "external_service", []string{"external SDK/service behavior cannot be verified statically"})
			}
			for _, as := range ff.AsyncSites {
				asyncTier := siteTier
				if asyncTier == types.EpistemicConfirmed {
					asyncTier = types.EpistemicStronglySupported
				}
				addStep(as.Name, ff.Module, "async", discFormatCitation(ff.Path, as.Line), asyncTier, "async", []string{"asynchronous/concurrent execution timing cannot be linearly proved statically"})
			}
			if ff.HasRollbackOrComp {
				compSet[fmt.Sprintf("%s (%s)", ff.Name, discFormatCitation(ff.Path, ff.Line))] = true
				addStep(ff.Name+".compensate", ff.Module, "compensation", discFormatCitation(ff.Path, ff.Line), stepTier, "", nil)
			} else if ff.ReturnsError || ff.HasErrorProp {
				compSet[fmt.Sprintf("error return in %s", ff.Name)] = true
			}

			recordTestRef := func(ref wfTestEdgeTarget) {
				if ref.authoritative {
					authTestsSet[ref.path] = true
				} else {
					heurTestsSet[ref.path] = true
					if !ref.astExtractor {
						heurTestNonAST = true
					}
				}
			}
			for _, trRef := range testsByTarget[ff.Key] {
				recordTestRef(trRef)
			}
			for _, altID := range graphIDsByFuncKey[ff.Key] {
				for _, trRef := range testsByTarget[altID] {
					recordTestRef(trRef)
				}
			}
			for _, trRef := range testsByTarget["module:"+ff.Module] {
				recordTestRef(trRef)
			}
		}

		// Require meaningful workflow steps or mutations.
		if len(steps) < 2 && len(wfTransitions) == 0 && !root.IsHTTPHandler {
			continue
		}

		testsSet := map[string]bool{}
		usedHeuristicTestEdge := false
		for tp := range authTestsSet {
			testsSet[tp] = true
		}
		for tp := range heurTestsSet {
			testsSet[tp] = true
			if !authTestsSet[tp] {
				usedHeuristicTestEdge = true
			}
		}

		if chainTruncated {
			st.truncatedChainCount++
			addUncertainty(fmt.Sprintf("workflow call chain truncated at max hop depth (%d)", maxWorkflowTraversalHops))
		}
		if st.coverageIncomplete {
			addUncertainty("workspace scan coverage incomplete due to exclusions, size/budget limits, or parse failures")
		}
		if entryEdgeHeuristic[root.Key] {
			addUncertainty("workflow entrypoint linked via non-authoritative heuristic API edge")
		}
		if usedHeuristicTestEdge {
			addUncertainty("relevant test link derived from non-authoritative symbol-level test edge")
		}

		// F-013 + INV-13 strict epistemic ceiling for BusinessWorkflow.
		tier := types.EpistemicInferred
		singleFuncClean := len(closure) == 1 && len(crossMods) <= 1 && !usedHeuristicEdge && !usedHeuristicTestEdge &&
			!root.HasUnresolvedCall && !root.HasInterfaceCall && !root.HasDynamicCall &&
			!root.HasAmbiguousControlFlow && !root.HasAsyncBoundary && !root.HasExternalServiceCall &&
			!st.coverageIncomplete && !chainTruncated
		if allGoAST && !anyStale && !crossLang && !usedServiceEdge && !usedNonASTEdge && !(usedHeuristicTestEdge && heurTestNonAST) {
			if singleFuncClean {
				tier = types.EpistemicConfirmed
			} else {
				tier = types.EpistemicStronglySupported
			}
		}

		entryLabel := root.Name
		if root.RoutePath != "" {
			if root.HTTPMethod != "" {
				entryLabel = root.HTTPMethod + " " + root.RoutePath
			} else {
				entryLabel = root.RoutePath
			}
		}
		out = append(out, types.BusinessWorkflow{
			ID:                        fmt.Sprintf("wf:%s", types.SHA256Hex([]byte(root.Key))[:12]),
			Name:                      redactText(entryLabel),
			Entrypoint:                redactText(root.Key),
			Entities:                  sortedKeysFromBoolMap(entitiesSet),
			Steps:                     steps,
			CrossModulePath:           crossMods,
			StateTransitions:          wfTransitions,
			ErrorAndCompensationPaths: sortedKeysFromBoolMap(compSet),
			RelevantTests:             sortedKeysFromBoolMap(testsSet),
			EpistemicTier:             tier,
			Stale:                     anyStale,
			Uncertainties:             sortedKeysFromBoolMap(uncertaintySet),
			BoundaryCrossings:         sortedKeysFromBoolMap(boundarySet),
			ChainTruncated:            chainTruncated,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if len(out) > maxWorkflowItems {
		st.outputTruncated = true
		out = out[:maxWorkflowItems]
	}
	return out
}

// -----------------------------------------------------------------------------
// 7 Evidence-Grounded Business Workflow Gap Detectors + F-004 Abstention
// -----------------------------------------------------------------------------

func (st *wfWorkspaceState) detectWorkflowGaps(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	focusPaths []string,
	workflows []types.BusinessWorkflow,
) []types.BusinessWorkflowGap {
	wfByEntry := map[string]types.BusinessWorkflow{}
	wfByEntity := map[string]types.BusinessWorkflow{}
	wfByModule := map[string]types.BusinessWorkflow{}
	for _, wf := range workflows {
		if wf.Entrypoint != "" {
			wfByEntry[wf.Entrypoint] = wf
		}
		for _, ent := range wf.Entities {
			if ent != "" {
				if _, exists := wfByEntity[ent]; !exists {
					wfByEntity[ent] = wf
				}
			}
		}
		for _, mod := range wf.CrossModulePath {
			if mod != "" {
				if _, exists := wfByModule[mod]; !exists {
					wfByModule[mod] = wf
				}
			}
		}
	}
	resolveWorkflowID := func(funcKey, entity, module string) string {
		if funcKey != "" {
			if wf, ok := wfByEntry[funcKey]; ok {
				return wf.ID
			}
		}
		if entity != "" {
			if wf, ok := wfByEntity[entity]; ok {
				return wf.ID
			}
		}
		if module != "" {
			if wf, ok := wfByModule[module]; ok {
				return wf.ID
			}
		}
		return ""
	}
	collectBoundariesForClosure := func(root *wfFuncFact, closure []*wfFuncFact, truncated bool, extraBoundaries ...string) ([]string, []string) {
		bSet := map[string]bool{}
		uSet := map[string]bool{}
		for _, eb := range extraBoundaries {
			if strings.TrimSpace(eb) != "" {
				bSet[eb] = true
			}
		}
		if truncated {
			uSet[fmt.Sprintf("call chain truncated at max hop depth (%d)", maxWorkflowTraversalHops)] = true
		}
		if st.coverageIncomplete {
			uSet["workspace scan coverage incomplete"] = true
		}
		hasAsync, hasDyn, hasIface, hasExt := closureHasAsyncOrDynamic(closure)
		if hasAsync {
			bSet["async"] = true
			uSet["closure touches asynchronous boundaries"] = true
		}
		if hasDyn {
			bSet["dynamic_call"] = true
			uSet["closure contains dynamic dispatch"] = true
		}
		if hasIface {
			bSet["dynamic_interface"] = true
			uSet["closure invokes interface methods"] = true
		}
		if hasExt {
			bSet["external_service"] = true
		}
		for _, cf := range closure {
			if root != nil && cf.Module != root.Module {
				bSet["cross_module"] = true
			}
			if root != nil && cf.Lang != "" && root.Lang != "" && cf.Lang != root.Lang {
				bSet["cross_language"] = true
			}
			if !cf.FromGoAST {
				uSet["extracted via non-Go heuristic parser"] = true
			}
			if st.staleFiles[cf.Path] {
				uSet["includes stale files modified after graph sync"] = true
			}
		}
		return sortedKeysFromBoolMap(bSet), sortedKeysFromBoolMap(uSet)
	}

	var gaps []types.BusinessWorkflowGap
	seenGapID := map[string]bool{}
	addGap := func(gap types.BusinessWorkflowGap) {
		if len(gap.EvidenceRefs) == 0 {
			return
		}
		if seenGapID[gap.ID] {
			return
		}
		if len(gaps) >= maxWorkflowGaps {
			st.outputTruncated = true
			return
		}
		seenGapID[gap.ID] = true
		gaps = append(gaps, gap)
	}

	// Detector 1: missing_state_transition (absence-based -> F-001 unconditional ceiling below CONFIRMED).
	if st.coverageIncomplete {
		st.abstainReason(string(types.WorkflowGapMissingStateTransition), "incomplete_coverage")
	} else {
		modHasDynMut := map[string]bool{}
		modHasAsync := map[string]bool{}
		for _, ff := range st.funcsByKey {
			if ff.HasDynamicStateMutation {
				modHasDynMut[ff.Module] = true
			}
			if ff.HasAsyncBoundary {
				modHasAsync[ff.Module] = true
			}
		}
		for _, ef := range st.enums {
			if !isFocusMatchingPath(ef.Path, focusPaths) || len(ef.States) < 3 {
				continue
			}
			if modHasDynMut[ef.Module] {
				st.abstainReason(string(types.WorkflowGapMissingStateTransition), "dynamic_state_mutation")
				continue
			}
			// Check whether any dynamic state assignment hits an entity in this module/enum.
			hasDynamicAssignment := false
			assignedCanonical := map[string]bool{}
			for _, tr := range st.transitions {
				if tr.Module != ef.Module && !strings.Contains(strings.ToLower(ef.Name), strings.ToLower(tr.Entity)) {
					continue
				}
				if tr.IsDynamicTo {
					hasDynamicAssignment = true
					break
				}
				if tr.ToState != "" {
					lowTo := strings.ToLower(tr.ToState)
					assignedCanonical[lowTo] = true
					if mapped, okA := ef.StateAliases[lowTo]; okA {
						assignedCanonical[strings.ToLower(mapped)] = true
					}
					if canon := canonicalStateToken(tr.ToState); canon != "" {
						assignedCanonical[canon] = true
					}
				}
			}
			if hasDynamicAssignment {
				st.abstainReason(string(types.WorkflowGapMissingStateTransition), "dynamic_state_mutation")
				continue
			}
			siblingAssigned := 0
			var missingRecovery []string
			for _, sName := range ef.States {
				lowS := strings.ToLower(sName)
				canon := canonicalStateToken(sName)
				aliasCanon := false
				if mapped, okA := ef.StateAliases[lowS]; okA && assignedCanonical[strings.ToLower(mapped)] {
					aliasCanon = true
				}
				if assignedCanonical[lowS] || aliasCanon || (canon != "" && assignedCanonical[canon]) {
					siblingAssigned++
				} else if isRecoveryStateName(sName) {
					missingRecovery = append(missingRecovery, sName)
				}
			}
			if siblingAssigned >= 2 && len(missingRecovery) > 0 {
				sort.Strings(missingRecovery)
				// F-001: absence-of-code MUST NEVER receive CONFIRMED.
				tier := types.EpistemicStronglySupported
				uncertainties := []string{
					"absence in scanned workspace files does not prove absence across external services, SQL/ORM triggers, or dynamic writers",
				}
				if !ef.FromGoAST || st.staleFiles[ef.Path] || modHasAsync[ef.Module] {
					tier = types.EpistemicInferred
					if !ef.FromGoAST {
						uncertainties = append(uncertainties, "enum/state assignments extracted via non-Go heuristic parser")
					}
					if st.staleFiles[ef.Path] {
						uncertainties = append(uncertainties, "file modified after graph sync (stale)")
					}
					if modHasAsync[ef.Module] {
						uncertainties = append(uncertainties, "module contains asynchronous execution boundaries")
					}
				}
				ref := discFormatCitation(ef.Path, ef.Line)
				gid := fmt.Sprintf("wf:gap:missing_state_transition:%s:%s", ef.Path, ef.Name)
				var boundaries []string
				if modHasAsync[ef.Module] {
					boundaries = append(boundaries, "async")
				}
				addGap(types.BusinessWorkflowGap{
					ID:                gid,
					Kind:              types.WorkflowGapMissingStateTransition,
					WorkflowID:        resolveWorkflowID("", ef.Name, ef.Module),
					Entity:            redactText(ef.Name),
					Title:             fmt.Sprintf("State enum %s declares recovery/terminal state(s) (%s) with zero transition assignments", ef.Name, strings.Join(missingRecovery, ", ")),
					Severity:          "medium",
					EpistemicTier:     tier,
					EvidenceRefs:      []string{ref},
					RecommendedFix:    fmt.Sprintf("Implement guarded state transition paths to %s or remove unused states from %s.", strings.Join(missingRecovery, ", "), ef.Name),
					Uncertainties:     uncertainties,
					BoundaryCrossings: boundaries,
				})
			}
		}
	}

	// Deterministic function iteration order.
	funcKeys := make([]string, 0, len(st.funcsByKey))
	for k := range st.funcsByKey {
		funcKeys = append(funcKeys, k)
	}
	sort.Strings(funcKeys)

	// Collect status mutators per entity for Detector 3 (inconsistent_business_rule).
	mutatorsByEntity := map[string][]*wfFuncFact{}
	for _, k := range funcKeys {
		ff := st.funcsByKey[k]
		if ff.IsConstructor || ff.IsGetter || len(ff.StatusMutations) == 0 {
			continue
		}
		seenEntForFunc := map[string]bool{}
		for _, sm := range ff.StatusMutations {
			if sm.Entity != "" && !seenEntForFunc[sm.Entity] {
				seenEntForFunc[sm.Entity] = true
				mutatorsByEntity[sm.Entity] = append(mutatorsByEntity[sm.Entity], ff)
			}
		}
	}

	// Detector 2: incomplete_failure_handling
	// (a) Directly observed positive defects (_ = save/write, empty catch {}, except: pass) obey F-002 precision.
	// (b) Absence of error propagation after state mutation abstains on incomplete coverage, unresolved delegation, or async/dynamic boundaries.
	for _, k := range funcKeys {
		ff := st.funcsByKey[k]
		if !isFocusMatchingPath(ff.Path, focusPaths) || ff.IsGetter {
			continue
		}
		wfID := resolveWorkflowID(ff.Key, ff.Receiver, ff.Module)
		for _, de := range ff.DiscardedErrors {
			ref := discFormatCitation(ff.Path, de.Line)
			tier := types.EpistemicInferred
			var unc []string
			if ff.FromGoAST {
				if !st.staleFiles[ff.Path] && de.VerifiedExactError {
					tier = types.EpistemicConfirmed
				} else if !st.staleFiles[ff.Path] {
					tier = types.EpistemicStronglySupported
					unc = append(unc, "callee signature, import alias, shadowing, or positional error slot could not be unambiguously resolved by Go AST")
				} else {
					unc = append(unc, "source file is stale since graph sync")
				}
			} else if !st.staleFiles[ff.Path] {
				tier = types.EpistemicStronglySupported
				unc = append(unc, "detected via non-Go heuristic parser (INV-13 ceiling below CONFIRMED)")
			} else {
				unc = append(unc, "stale non-Go source file")
			}
			var bnd []string
			if ff.HasExternalServiceCall || len(ff.OutboundHTTPCalls) > 0 {
				bnd = append(bnd, "external_service")
			}
			gid := fmt.Sprintf("wf:gap:incomplete_failure_handling:%s:%d", ff.Path, de.Line)
			addGap(types.BusinessWorkflowGap{
				ID:                gid,
				Kind:              types.WorkflowGapIncompleteFailureHandling,
				WorkflowID:        wfID,
				Entity:            redactText(ff.Receiver),
				Title:             fmt.Sprintf("Discarded error/exception on %s in workflow function %s (%s)", de.Call, ff.Name, ref),
				Severity:          "high",
				EpistemicTier:     tier,
				EvidenceRefs:      []string{ref},
				RecommendedFix:    fmt.Sprintf("Check, log, or propagate failures from %s in %s and roll back partial state changes.", de.Call, ff.Name),
				Uncertainties:     unc,
				BoundaryCrossings: bnd,
			})
		}
		if len(ff.UncheckedAfterState) > 0 && !ff.IsGetter {
			closure, hasUnresolved := st.closureFacts(ff)
			hasAsync, hasDyn, _, _ := closureHasAsyncOrDynamic(closure)
			switch {
			case st.coverageIncomplete:
				st.abstainReason(string(types.WorkflowGapIncompleteFailureHandling), "incomplete_coverage")
			case hasAsync || hasDyn:
				st.abstainReason(string(types.WorkflowGapIncompleteFailureHandling), "async_or_dynamic_boundary")
			case hasUnresolved:
				st.abstainReason(string(types.WorkflowGapIncompleteFailureHandling), "unresolved_or_interface_call")
			default:
				wc := ff.UncheckedAfterState[0]
				ref := discFormatCitation(ff.Path, wc.Line)
				tier := types.EpistemicStronglySupported
				if !ff.FromGoAST || st.staleFiles[ff.Path] || len(closure) > 1 {
					tier = types.EpistemicInferred
				}
				bnd, unc := collectBoundariesForClosure(ff, closure, false)
				unc = append(unc, "absence of error check or rollback in scanned AST does not rule out outer middleware or external compensation")
				gid := fmt.Sprintf("wf:gap:incomplete_failure_handling:mut:%s:%d", ff.Path, wc.Line)
				addGap(types.BusinessWorkflowGap{
					ID:                gid,
					Kind:              types.WorkflowGapIncompleteFailureHandling,
					WorkflowID:        wfID,
					Entity:            redactText(ff.Receiver),
					Title:             fmt.Sprintf("Workflow %s mutates state before fallible %s without error propagation or rollback (%s)", ff.Name, wc.Name, ref),
					Severity:          "high",
					EpistemicTier:     tier,
					EvidenceRefs:      []string{ref},
					RecommendedFix:    fmt.Sprintf("Propagate errors from %s in %s and revert prior state changes if it fails.", wc.Name, ff.Name),
					Uncertainties:     unc,
					BoundaryCrossings: bnd,
				})
			}
		}
	}

	// Detector 3: inconsistent_business_rule (absence-based -> abstain on incomplete coverage or unresolved/async/dynamic delegation).
	if st.coverageIncomplete {
		st.abstainReason(string(types.WorkflowGapInconsistentBusinessRule), "incomplete_coverage")
	} else {
		entNames := make([]string, 0, len(mutatorsByEntity))
		for e := range mutatorsByEntity {
			entNames = append(entNames, e)
		}
		sort.Strings(entNames)
		for _, ent := range entNames {
			muts := mutatorsByEntity[ent]
			if len(muts) < 2 {
				continue
			}
			var guardedFn *wfFuncFact
			for _, m := range muts {
				closure, _ := st.closureFacts(m)
				hasClosureGuard := false
				for _, cf := range closure {
					if cf.StatusGuardExpr != "" {
						hasClosureGuard = true
						break
					}
				}
				if hasClosureGuard {
					guardedFn = m
					break
				}
			}
			if guardedFn == nil {
				continue
			}
			for _, m := range muts {
				if !isFocusMatchingPath(m.Path, focusPaths) {
					continue
				}
				closure, hasUnresolved := st.closureFacts(m)
				hasClosureGuard := false
				for _, cf := range closure {
					if cf.StatusGuardExpr != "" {
						hasClosureGuard = true
						break
					}
				}
				if hasClosureGuard {
					continue
				}
				hasAsync, hasDyn, _, _ := closureHasAsyncOrDynamic(closure)
				if hasAsync || hasDyn {
					st.abstainReason(string(types.WorkflowGapInconsistentBusinessRule), "async_or_dynamic_boundary")
					continue
				}
				if hasUnresolved {
					st.abstainReason(string(types.WorkflowGapInconsistentBusinessRule), "unresolved_or_interface_call")
					continue
				}
				mutLine := m.StatusMutations[0].Line
				ref := discFormatCitation(m.Path, mutLine)
				tier := types.EpistemicStronglySupported
				if !m.FromGoAST || st.staleFiles[m.Path] || len(closure) > 1 {
					tier = types.EpistemicInferred
				}
				bnd, unc := collectBoundariesForClosure(m, closure, false)
				unc = append(unc, "absence of an inline status guard does not prove the invariant is absent in upstream callers or DB constraints")
				gid := fmt.Sprintf("wf:gap:inconsistent_business_rule:%s:%s:%s", ent, m.Path, m.Name)
				addGap(types.BusinessWorkflowGap{
					ID:                gid,
					Kind:              types.WorkflowGapInconsistentBusinessRule,
					WorkflowID:        resolveWorkflowID(m.Key, ent, m.Module),
					Entity:            redactText(ent),
					Title:             fmt.Sprintf("Inconsistent state guard on %s: %s mutates status without precondition while %s checks status", ent, m.Name, guardedFn.Name),
					Severity:          "medium",
					EpistemicTier:     tier,
					EvidenceRefs:      []string{ref},
					RecommendedFix:    fmt.Sprintf("Enforce the same %s status precondition guard in %s as in %s.", ent, m.Name, guardedFn.Name),
					Uncertainties:     unc,
					BoundaryCrossings: bnd,
				})
			}
		}
	}

	// Detectors 4, 5, 6, 7 across inspected functions.
	for _, k := range funcKeys {
		ff := st.funcsByKey[k]
		if !isFocusMatchingPath(ff.Path, focusPaths) || ff.IsGetter {
			continue
		}
		closure, hasUnresolved := st.closureFacts(ff)
		hasAsync, hasDyn, hasIface, hasExt := closureHasAsyncOrDynamic(closure)
		wfID := resolveWorkflowID(ff.Key, ff.Receiver, ff.Module)

		var writeSites []wfCallSite
		var httpSites []wfCallSite
		var rmwSites []wfRMWSite
		hasTx := false
		hasRollback := false
		hasIdemp := false
		hasLockCAS := false
		hasTimeout := false
		hasRetry := false
		for _, cf := range closure {
			writeSites = append(writeSites, cf.WriteCalls...)
			httpSites = append(httpSites, cf.OutboundHTTPCalls...)
			rmwSites = append(rmwSites, cf.RMWRaceMutations...)
			if cf.HasTxBoundary {
				hasTx = true
			}
			if cf.HasRollbackOrComp {
				hasRollback = true
			}
			if cf.HasIdempotencyGuard {
				hasIdemp = true
			}
			if cf.HasLockOrCAS {
				hasLockCAS = true
			}
			if cf.HasTimeout {
				hasTimeout = true
			}
			if cf.HasRetryOrRecovery {
				hasRetry = true
			}
		}

		// Detector 4: missing_idempotency
		isMutatingHTTPOrBiz := (ff.IsHTTPHandler && (ff.HTTPMethod == "" || ff.HTTPMethod == "POST" || ff.HTTPMethod == "PUT" || ff.HTTPMethod == "PATCH")) ||
			isBusinessWorkflowFuncName(ff.Name)
		if isMutatingHTTPOrBiz && (len(writeSites) > 0 || len(httpSites) > 0) && !hasIdemp {
			switch {
			case st.coverageIncomplete:
				st.abstainReason(string(types.WorkflowGapMissingIdempotency), "incomplete_coverage")
			case hasAsync || hasDyn:
				st.abstainReason(string(types.WorkflowGapMissingIdempotency), "async_or_dynamic_boundary")
			case hasUnresolved || hasIface:
				st.abstainReason(string(types.WorkflowGapMissingIdempotency), "unresolved_or_interface_call")
			case isCheckoutPaymentOrderEntry(ff):
				targetLine := ff.Line
				if len(writeSites) > 0 {
					targetLine = writeSites[0].Line
				} else if len(httpSites) > 0 {
					targetLine = httpSites[0].Line
				}
				ref := discFormatCitation(ff.Path, targetLine)
				tier := types.EpistemicStronglySupported
				if !ff.FromGoAST || len(closure) > 1 || st.staleFiles[ff.Path] {
					tier = types.EpistemicInferred
				}
				bnd, unc := collectBoundariesForClosure(ff, closure, false)
				unc = append(unc, "absence of explicit idempotency-key handling in scanned code does not rule out gateway middleware or DB unique constraints")
				gid := fmt.Sprintf("wf:gap:missing_idempotency:%s:%s", ff.Path, ff.Name)
				addGap(types.BusinessWorkflowGap{
					ID:                gid,
					Kind:              types.WorkflowGapMissingIdempotency,
					WorkflowID:        wfID,
					Entity:            redactText(ff.Receiver),
					Title:             fmt.Sprintf("Mutating workflow entrypoint %s lacks idempotency or deduplication key guard (%s)", ff.Name, ref),
					Severity:          "high",
					EpistemicTier:     tier,
					EvidenceRefs:      []string{ref},
					RecommendedFix:    fmt.Sprintf("Accept and enforce an idempotency/request_id key (or unique constraint/upsert) before executing mutations in %s.", ff.Name),
					Uncertainties:     unc,
					BoundaryCrossings: bnd,
				})
			}
		}

		// Detector 5: partial_transaction_failure
		// Require >=2 distinct write/outbound targets executable on ONE feasible execution path,
		// and abstain conservatively on async/dynamic boundaries or hop-depth truncation even if only 1 write appeared before the boundary.
		expandedWrites, expandedHTTPs, hasAmbiguousFlow, hopTruncated := st.collectExpandedWriteSites(ff)
		distinctWrites, totalRawSites, feasibleFirstLine, hasUnresolvedOrder := analyzeFeasibleWriteTargets(ff.Key, expandedWrites, expandedHTTPs)
		uncondWrites := filterUnconditionalCallSites(expandedWrites)
		uncondHTTPs := filterUnconditionalCallSites(expandedHTTPs)
		hasConditionalWrites := len(uncondWrites) < len(expandedWrites) || len(uncondHTTPs) < len(expandedHTTPs)
		uncondDistinctWrites := distinctWrites
		uncondFirstLine := feasibleFirstLine
		if hasConditionalWrites {
			uncondDistinctWrites, _, uncondFirstLine, _ = analyzeFeasibleWriteTargets(ff.Key, uncondWrites, uncondHTTPs)
		}
		if !hasTx && !hasRollback {
			abstainPartialReason := ""
			switch {
			case (totalRawSites >= 1 || hasExt) && hopTruncated:
				abstainPartialReason = "hop_depth_truncated"
			case (totalRawSites >= 1 || hasExt) && (hasAsync || hasDyn):
				abstainPartialReason = "async_or_dynamic_boundary"
			case distinctWrites >= 2:
				switch {
				case st.coverageIncomplete:
					abstainPartialReason = "incomplete_coverage"
				case hasUnresolved || hasIface:
					abstainPartialReason = "unresolved_or_interface_call"
				case hasAmbiguousFlow || hasUnresolvedOrder || (hasConditionalWrites && uncondDistinctWrites < 2):
					abstainPartialReason = "ambiguous_control_flow"
				}
			case totalRawSites >= 2 && (st.coverageIncomplete || hasUnresolved || hasIface || hasAmbiguousFlow || hasUnresolvedOrder || writeSitesShareLoopBranchAmbiguity(expandedWrites, expandedHTTPs)):
				if st.coverageIncomplete {
					abstainPartialReason = "incomplete_coverage"
				} else if hasUnresolved || hasIface {
					abstainPartialReason = "unresolved_or_interface_call"
				} else {
					abstainPartialReason = "ambiguous_control_flow"
				}
			}

			if abstainPartialReason != "" {
				st.abstainReason(string(types.WorkflowGapPartialTransactionFailure), abstainPartialReason)
			} else if distinctWrites >= 2 {
				firstLine := ff.Line
				if uncondFirstLine > 0 {
					firstLine = uncondFirstLine
				} else if feasibleFirstLine > 0 {
					firstLine = feasibleFirstLine
				}
				ref := discFormatCitation(ff.Path, firstLine)
				tier := types.EpistemicStronglySupported
				if !ff.FromGoAST || len(closure) > 1 || st.staleFiles[ff.Path] {
					tier = types.EpistemicInferred
				}
				bnd, unc := collectBoundariesForClosure(ff, closure, false)
				unc = append(unc, "static call-path analysis cannot prove whether external callers or out-of-band queues compensate partial failures")
				gid := fmt.Sprintf("wf:gap:partial_transaction_failure:%s:%s", ff.Path, ff.Name)
				addGap(types.BusinessWorkflowGap{
					ID:                gid,
					Kind:              types.WorkflowGapPartialTransactionFailure,
					WorkflowID:        wfID,
					Entity:            redactText(ff.Receiver),
					Title:             fmt.Sprintf("Workflow %s performs %d sequential writes/external calls without transaction or rollback (%s)", ff.Name, distinctWrites, ref),
					Severity:          "high",
					EpistemicTier:     tier,
					EvidenceRefs:      []string{ref},
					RecommendedFix:    fmt.Sprintf("Wrap multi-step writes in a transaction (BeginTx/WithTx) or register compensating rollback handlers on failure in %s.", ff.Name),
					Uncertainties:     unc,
					BoundaryCrossings: bnd,
				})
			}
		}

		// Detector 6: retry_recovery_gap
		if len(httpSites) > 0 && !hasTimeout && !hasRetry {
			switch {
			case st.coverageIncomplete:
				st.abstainReason(string(types.WorkflowGapRetryRecoveryGap), "incomplete_coverage")
			case hasAsync || hasDyn:
				st.abstainReason(string(types.WorkflowGapRetryRecoveryGap), "async_or_dynamic_boundary")
			case hasUnresolved || hasIface || hopTruncated:
				st.abstainReason(string(types.WorkflowGapRetryRecoveryGap), "unresolved_or_interface_call")
			default:
				ref := discFormatCitation(ff.Path, httpSites[0].Line)
				tier := types.EpistemicStronglySupported
				if !ff.FromGoAST || len(closure) > 1 || st.staleFiles[ff.Path] {
					tier = types.EpistemicInferred
				}
				bnd, unc := collectBoundariesForClosure(ff, closure, false, "external_service")
				unc = append(unc, "static inspection cannot rule out injected HTTP transport deadlines, service-mesh timeouts, or retry middleware")
				gid := fmt.Sprintf("wf:gap:retry_recovery_gap:%s:%d", ff.Path, httpSites[0].Line)
				addGap(types.BusinessWorkflowGap{
					ID:                gid,
					Kind:              types.WorkflowGapRetryRecoveryGap,
					WorkflowID:        wfID,
					Entity:            redactText(ff.Receiver),
					Title:             fmt.Sprintf("Outbound external call %s in %s lacks request timeout and retry/recovery handling (%s)", httpSites[0].Name, ff.Name, ref),
					Severity:          "medium",
					EpistemicTier:     tier,
					EvidenceRefs:      []string{ref},
					RecommendedFix:    fmt.Sprintf("Configure an explicit timeout/context deadline and bounded retry/circuit-breaker handling around %s in %s.", httpSites[0].Name, ff.Name),
					Uncertainties:     unc,
					BoundaryCrossings: bnd,
				})
			}
		}

		// Detector 7: operation_race_condition
		if len(rmwSites) > 0 && !hasLockCAS && !hasTx {
			callerSync := st.hasSynchronizedCaller(ff)
			if !callerSync {
				switch {
				case st.coverageIncomplete:
					st.abstainReason(string(types.WorkflowGapOperationRaceCondition), "incomplete_coverage")
				case hasAsync || hasDyn:
					st.abstainReason(string(types.WorkflowGapOperationRaceCondition), "async_or_dynamic_boundary")
				case hasUnresolved || hasIface || hopTruncated:
					st.abstainReason(string(types.WorkflowGapOperationRaceCondition), "unresolved_or_interface_call")
				case !ff.IsExported && !ff.IsHTTPHandler:
					st.abstainReason(string(types.WorkflowGapOperationRaceCondition), "unexported_without_synchronized_caller")
				default:
					ref := discFormatCitation(ff.Path, rmwSites[0].Line)
					tier := types.EpistemicStronglySupported
					if !ff.FromGoAST || len(closure) > 1 || st.staleFiles[ff.Path] {
						tier = types.EpistemicInferred
					}
					bnd, unc := collectBoundariesForClosure(ff, closure, false)
					unc = append(unc, "static RMW detection cannot see runtime row/advisory locks or external distributed mutexes")
					gid := fmt.Sprintf("wf:gap:operation_race_condition:%s:%s:%s", ff.Path, ff.Name, rmwSites[0].Target)
					addGap(types.BusinessWorkflowGap{
						ID:                gid,
						Kind:              types.WorkflowGapOperationRaceCondition,
						WorkflowID:        wfID,
						Entity:            redactText(ff.Receiver),
						Title:             fmt.Sprintf("Unguarded read-modify-write on %s in %s lacks lock, CAS version check, or transaction (%s)", rmwSites[0].Target, ff.Name, ref),
						Severity:          "high",
						EpistemicTier:     tier,
						EvidenceRefs:      []string{ref},
						RecommendedFix:    fmt.Sprintf("Protect the read-modify-write cycle on %s in %s with a mutex, optimistic expected_version CAS check, or DB transaction (FOR UPDATE).", rmwSites[0].Target, ff.Name),
						Uncertainties:     unc,
						BoundaryCrossings: bnd,
					})
				}
			}
		}
	}

	_ = sb
	_ = g
	sort.Slice(gaps, func(i, j int) bool { return gaps[i].ID < gaps[j].ID })
	return gaps
}

func isCheckoutPaymentOrderEntry(ff *wfFuncFact) bool {
	if ff == nil {
		return false
	}
	low := strings.ToLower(ff.Name + " " + ff.RoutePath)
	for _, kw := range []string{
		"checkout", "payment", "pay", "charge", "order", "transfer",
		"refund", "subscribe", "booking", "invoice", "payout", "withdraw",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return ff.IsHTTPHandler && (ff.HTTPMethod == "POST" || ff.HTTPMethod == "PUT")
}

func composeBranchPathsWithInv(prefix, suffix []wfBranchFrame, invID int, ownerFuncKey string) []wfBranchFrame {
	if len(prefix) == 0 && len(suffix) == 0 {
		return nil
	}
	out := make([]wfBranchFrame, 0, len(prefix)+len(suffix))
	out = append(out, prefix...)
	for _, f := range suffix {
		if f.InvocationID == 0 {
			f.InvocationID = invID
		}
		if f.OwnerFuncKey == "" {
			f.OwnerFuncKey = ownerFuncKey
		}
		out = append(out, f)
	}
	return out
}

func hasConditionalBranchFrame(bp []wfBranchFrame) bool {
	for _, f := range bp {
		if f.Conditional {
			return true
		}
	}
	return false
}

func filterUnconditionalCallSites(sites []wfCallSite) []wfCallSite {
	if len(sites) == 0 {
		return nil
	}
	out := make([]wfCallSite, 0, len(sites))
	for _, s := range sites {
		if !hasConditionalBranchFrame(s.BranchPath) {
			out = append(out, s)
		}
	}
	return out
}

func branchPathSignature(bp []wfBranchFrame) string {
	if len(bp) == 0 {
		return ""
	}
	var b strings.Builder
	for i, f := range bp {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%d:%d:%t:%t:%d", f.GroupID, f.Arm, f.ExitsEarly, f.Conditional, f.InvocationID)
	}
	return b.String()
}

func areCallSitesMutuallyExclusive(a, b wfCallSite) bool {
	excl, _ := classifyCallSiteExclusivity(a, b)
	return excl
}

func classifyCallSiteExclusivity(a, b wfCallSite) (exclusive bool, unresolved bool) {
	// (a) Shared GroupID (within the same invocation) with distinct Arm (e.g. if vs else, or distinct switch cases).
	for _, fa := range a.BranchPath {
		for _, fb := range b.BranchPath {
			if fa.GroupID == fb.GroupID && fa.InvocationID == fb.InvocationID && fa.Arm != fb.Arm {
				return true, false
			}
		}
	}
	hasFrame := func(bp []wfBranchFrame, target wfBranchFrame) bool {
		for _, f := range bp {
			if f.GroupID == target.GroupID && f.InvocationID == target.InvocationID && f.Arm == target.Arm {
				return true
			}
		}
		return false
	}
	orderInOwner := func(site wfCallSite, ownerFuncKey string, invID int) (order int, sameInvocation bool) {
		if len(site.OrderStack) > 0 {
			for _, step := range site.OrderStack {
				if step.InvocationID == invID && (ownerFuncKey == "" || step.FuncKey == "" || step.FuncKey == ownerFuncKey) {
					return step.Order, true
				}
			}
			return 0, false
		}
		if invID == 0 && (ownerFuncKey == "" || site.FuncKey == "" || site.FuncKey == ownerFuncKey) {
			return site.Order, true
		}
		return 0, false
	}

	// (b) One site is inside a block that always returns (ExitsEarly) and the other site
	// is a continuation in the same invocation AFTER that block exits.
	// Writes that precede the branch or occur in a caller after a callee returns cannot be
	// prevented by the return; unresolved order triggers conservative abstention.
	sawUnresolved := false
	checkEarlyExitAgainst := func(exitBranchPath []wfBranchFrame, other wfCallSite) bool {
		for _, f := range exitBranchPath {
			if !f.ExitsEarly || hasFrame(other.BranchPath, f) {
				continue
			}
			otherOrder, sameInv := orderInOwner(other, f.OwnerFuncKey, f.InvocationID)
			if !sameInv {
				continue
			}
			if f.StartOrder <= 0 || f.EndOrder <= 0 || otherOrder <= 0 {
				sawUnresolved = true
				continue
			}
			if otherOrder > f.EndOrder {
				return true
			}
			if otherOrder >= f.StartOrder && otherOrder <= f.EndOrder {
				sawUnresolved = true
			}
		}
		return false
	}
	if checkEarlyExitAgainst(a.BranchPath, b) || checkEarlyExitAgainst(b.BranchPath, a) {
		return true, false
	}
	return false, sawUnresolved
}

func (st *wfWorkspaceState) collectExpandedWriteSites(root *wfFuncFact) (writes []wfCallSite, https []wfCallSite, hasAmbiguousFlow bool, truncated bool) {
	if root == nil {
		return nil, nil, false, false
	}
	const maxExpandedVisits = 64
	visits := 0
	nextInvID := 0
	allocInvID := func() int {
		nextInvID++
		return nextInvID
	}
	onStack := map[string]bool{root.Key: true}
	var dfs func(cur *wfFuncFact, invID int, prefix []wfBranchFrame, orderPrefix []wfOrderStep, hop int)
	dfs = func(cur *wfFuncFact, invID int, prefix []wfBranchFrame, orderPrefix []wfOrderStep, hop int) {
		visits++
		if visits > maxExpandedVisits {
			hasAmbiguousFlow = true
			truncated = true
			return
		}
		if cur.HasAmbiguousControlFlow {
			hasAmbiguousFlow = true
		}
		for _, w := range cur.WriteCalls {
			fk := w.FuncKey
			if fk == "" {
				fk = cur.Key
			}
			ordStack := make([]wfOrderStep, 0, len(orderPrefix)+1)
			ordStack = append(ordStack, orderPrefix...)
			ordStack = append(ordStack, wfOrderStep{
				FuncKey:      cur.Key,
				InvocationID: invID,
				Order:        w.Order,
			})
			writes = append(writes, wfCallSite{
				FuncKey:    fk,
				Name:       w.Name,
				Line:       w.Line,
				Order:      w.Order,
				OrderStack: ordStack,
				BranchPath: composeBranchPathsWithInv(prefix, w.BranchPath, invID, cur.Key),
			})
		}
		for _, h := range cur.OutboundHTTPCalls {
			fk := h.FuncKey
			if fk == "" {
				fk = cur.Key
			}
			ordStack := make([]wfOrderStep, 0, len(orderPrefix)+1)
			ordStack = append(ordStack, orderPrefix...)
			ordStack = append(ordStack, wfOrderStep{
				FuncKey:      cur.Key,
				InvocationID: invID,
				Order:        h.Order,
			})
			https = append(https, wfCallSite{
				FuncKey:    fk,
				Name:       h.Name,
				Line:       h.Line,
				Order:      h.Order,
				OrderStack: ordStack,
				BranchPath: composeBranchPathsWithInv(prefix, h.BranchPath, invID, cur.Key),
			})
		}
		if hop >= maxWorkflowTraversalHops {
			if len(cur.LocalCalleeSites) > 0 || len(cur.LocalCallees) > 0 {
				hasAmbiguousFlow = true
				truncated = true
			}
			return
		}
		for _, cs := range cur.LocalCalleeSites {
			if cs.ResolvedKey == "" || onStack[cs.ResolvedKey] {
				continue
			}
			callee, ok := st.funcsByKey[cs.ResolvedKey]
			if !ok {
				continue
			}
			childInvID := allocInvID()
			nextOrderPrefix := make([]wfOrderStep, 0, len(orderPrefix)+1)
			nextOrderPrefix = append(nextOrderPrefix, orderPrefix...)
			nextOrderPrefix = append(nextOrderPrefix, wfOrderStep{
				FuncKey:      cur.Key,
				InvocationID: invID,
				Order:        cs.Order,
			})
			onStack[callee.Key] = true
			dfs(callee, childInvID, composeBranchPathsWithInv(prefix, cs.BranchPath, invID, cur.Key), nextOrderPrefix, hop+1)
			delete(onStack, callee.Key)
		}
	}
	dfs(root, allocInvID(), nil, nil, 0)
	return writes, https, hasAmbiguousFlow, truncated
}

func writeSitesShareLoopBranchAmbiguity(writes, https []wfCallSite) bool {
	all := make([]wfCallSite, 0, len(writes)+len(https))
	all = append(all, writes...)
	all = append(all, https...)
	for i := 0; i < len(all); i++ {
		for j := i + 1; j < len(all); j++ {
			if areCallSitesMutuallyExclusive(all[i], all[j]) {
				for _, fa := range all[i].BranchPath {
					if fa.InLoop {
						return true
					}
				}
				for _, fb := range all[j].BranchPath {
					if fb.InLoop {
						return true
					}
				}
			}
		}
	}
	return false
}

func countDistinctWriteTargets(writes, https []wfCallSite) int {
	maxFeasible, _, _, _ := analyzeFeasibleWriteTargets("", writes, https)
	return maxFeasible
}

func analyzeFeasibleWriteTargets(rootKey string, writes, https []wfCallSite) (maxFeasible int, totalDistinctRaw int, firstLine int, hasUnresolvedOrder bool) {
	dedup := make([]wfCallSite, 0, len(writes)+len(https))
	seenOccurrence := map[string]bool{}
	rawTargetSet := map[string]bool{}
	targetID := func(s wfCallSite) string {
		return fmt.Sprintf("%s|%s@%d", s.FuncKey, s.Name, s.Line)
	}
	addSite := func(s wfCallSite) {
		tid := targetID(s)
		rawTargetSet[tid] = true
		occKey := tid + "#" + branchPathSignature(s.BranchPath)
		if seenOccurrence[occKey] {
			return
		}
		seenOccurrence[occKey] = true
		dedup = append(dedup, s)
	}
	for _, w := range writes {
		addSite(w)
	}
	for _, h := range https {
		addSite(h)
	}

	totalDistinctRaw = len(rawTargetSet)
	if totalDistinctRaw < 2 {
		if len(dedup) > 0 && (rootKey == "" || dedup[0].FuncKey == rootKey) {
			firstLine = dedup[0].Line
		}
		return totalDistinctRaw, totalDistinctRaw, firstLine, false
	}

	n := len(dedup)
	compat := func(i, j int) bool {
		if targetID(dedup[i]) == targetID(dedup[j]) {
			return false
		}
		excl, unres := classifyCallSiteExclusivity(dedup[i], dedup[j])
		if unres {
			hasUnresolvedOrder = true
		}
		return !excl
	}

	var best []int
	if n <= 16 {
		var cur []int
		var search func(idx int)
		search = func(idx int) {
			if len(cur) > len(best) {
				best = append([]int(nil), cur...)
			}
			if len(cur)+(n-idx) <= len(best) {
				return
			}
			for k := idx; k < n; k++ {
				ok := true
				for _, chosen := range cur {
					if !compat(chosen, k) {
						ok = false
						break
					}
				}
				if ok {
					cur = append(cur, k)
					search(k + 1)
					cur = cur[:len(cur)-1]
				}
			}
		}
		search(0)
	} else {
		// Bounded check for large functions: find any compatible pair, then greedily extend.
		for i := 0; i < n && len(best) < 2; i++ {
			for j := i + 1; j < n; j++ {
				if compat(i, j) {
					best = []int{i, j}
					for k := j + 1; k < n; k++ {
						ok := true
						for _, chosen := range best {
							if !compat(chosen, k) {
								ok = false
								break
							}
						}
						if ok {
							best = append(best, k)
						}
					}
					break
				}
			}
		}
		if len(best) == 0 && n > 0 {
			best = []int{0}
		}
	}

	maxFeasible = len(best)
	for _, idx := range best {
		s := dedup[idx]
		if rootKey == "" || s.FuncKey == rootKey {
			if firstLine == 0 || (s.Line > 0 && s.Line < firstLine) {
				firstLine = s.Line
			}
		}
	}
	return maxFeasible, totalDistinctRaw, firstLine, hasUnresolvedOrder
}

func (st *wfWorkspaceState) hasSynchronizedCaller(target *wfFuncFact) bool {
	for _, caller := range st.funcsByKey {
		if caller.Key == target.Key {
			continue
		}
		for _, ck := range caller.LocalCallees {
			if ck == target.Key && (caller.HasLockOrCAS || caller.HasTxBoundary) {
				return true
			}
		}
	}
	return false
}

func sortedKeysFromBoolMap(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		if strings.TrimSpace(k) != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil
	}
	return out
}
