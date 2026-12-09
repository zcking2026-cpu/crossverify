package intel

import (
	"fmt"
	"sort"
	"strings"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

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
		// Also cap below CONFIRMED whenever uninspected schema/IDL/infra files exist in the workspace.
		tier := types.EpistemicInferred
		if ent.FromGoAST && !st.staleFiles[ent.Path] {
			if !hasPartialOrHeuristic && !st.hasUninspectedSchemaOrInfra {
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

func (st *wfWorkspaceState) populateCrossLanguageTransactionFlags(sb *sandbox.Sandbox, g *types.ProjectKnowledgeGraph) {
	if g == nil {
		return
	}
	modLang := map[string]string{}
	for p, fs := range g.Files {
		norm := normalizeSlashPath(p)
		if norm == "" || (sb != nil && sb.IsSensitivePath(norm)) {
			continue
		}
		lang := strings.ToLower(strings.TrimSpace(fs.Language))
		if lang == "" {
			lang = workflowFileLanguage(norm)
		}
		if lang != "" {
			mod := moduleDirForPath(norm)
			if modLang[mod] == "" {
				modLang[mod] = lang
			}
		}
	}
	for _, ff := range st.funcsByKey {
		if ff.Module != "" && ff.Lang != "" && modLang[ff.Module] == "" {
			modLang[ff.Module] = strings.ToLower(ff.Lang)
		}
	}
	nodeModAndLang := func(nodeID string) (string, string) {
		if strings.HasPrefix(nodeID, "module:") {
			mod := normalizeSlashPath(strings.TrimPrefix(nodeID, "module:"))
			return mod, modLang[mod]
		}
		if n, ok := g.Nodes[nodeID]; ok && isSafeGraphNode(sb, n) {
			mod := normalizeSlashPath(n.Module)
			if mod == "" && n.Path != "" {
				mod = moduleDirForPath(n.Path)
			}
			lang := strings.ToLower(strings.TrimSpace(n.Metadata["language"]))
			if lang == "" && n.Path != "" {
				lang = workflowFileLanguage(n.Path)
			}
			if lang == "" {
				lang = modLang[mod]
			}
			return mod, lang
		}
		return "", ""
	}

	for _, e := range g.Edges {
		if !isSafeGraphEdge(sb, e) {
			continue
		}
		if e.Kind != types.EdgeDependsOn && e.Kind != types.GraphEdgeKind("service_calls") && e.Kind != types.EdgeCalls {
			continue
		}
		fromMod, fromLang := nodeModAndLang(e.FromID)
		toMod, toLang := nodeModAndLang(e.ToID)
		isCrossLang := (e.Metadata != nil && e.Metadata["cross_language"] == "true") ||
			(fromLang != "" && toLang != "" && fromLang != toLang)
		isServiceEdge := isWorkflowServiceEdge(e, g) || (e.Kind == types.EdgeDependsOn && fromMod != "" && toMod != "" && fromMod != toMod)
		if !isCrossLang || !isServiceEdge {
			continue
		}
		st.markModuleFlag(&st.moduleHasCrossLangTx, fromMod)
		st.markModuleFlag(&st.moduleHasCrossLangTx, toMod)
		if ffFrom := st.resolveGraphNodeToFuncFact(sb, g, e.FromID); ffFrom != nil {
			ffFrom.HasCrossLangTransaction = true
			ffFrom.addBoundaryTag("cross_language_transaction")
		}
		if ffTo := st.resolveGraphNodeToFuncFact(sb, g, e.ToID); ffTo != nil {
			ffTo.HasCrossLangTransaction = true
			ffTo.addBoundaryTag("cross_language_transaction")
		}
		if toNode, okT := g.Nodes[e.ToID]; okT && toNode.Kind == types.NodeAPI && isSafeGraphNode(sb, toNode) {
			toPath := normalizeSlashPath(toNode.Path)
			if hSym := strings.TrimSpace(toNode.Metadata["handler_symbol"]); hSym != "" {
				if hFF := st.matchFuncByPathAndSymbol(toPath, toNode.Module, hSym, 0, ""); hFF != nil {
					hFF.HasCrossLangTransaction = true
					hFF.addBoundaryTag("cross_language_transaction")
				}
			}
			for _, ff := range st.funcsByKey {
				if ff.Path == toPath && (ff.IsHTTPHandler || ff.Module == toNode.Module) {
					ff.HasCrossLangTransaction = true
					ff.addBoundaryTag("cross_language_transaction")
				}
			}
		}
	}
}

func (st *wfWorkspaceState) buildBusinessWorkflows(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	focusPaths []string,
) []types.BusinessWorkflow {
	st.populateCrossLanguageTransactionFlags(sb, g)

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
				addBoundary("cross_language_transaction")
			}
			if ff.HasCrossLangTransaction || st.moduleHasCrossLangTx[ff.Module] {
				addBoundary("cross_language_transaction")
			}
			if ff.HasORMHook || st.moduleHasORMHook[ff.Module] {
				addBoundary("orm_hook")
				addUncertainty("module contains ORM lifecycle hooks or dynamic ORM mutations")
			}
			if ff.HasDIContainer || (ff.Lang == "go" && st.moduleHasDIContainer[ff.Module]) {
				addBoundary("dependency_injection")
				addUncertainty("workflow relies on dependency-injected abstractions or DI container wiring")
			}
			if ff.HasEventDrivenBoundary || st.moduleHasEventDriven[ff.Module] {
				addBoundary("event_driven")
				addUncertainty("workflow participates in event-driven asynchronous state transitions")
			}
			if ff.HasFrameworkLifecycle || st.moduleHasFrameworkLifecycle[ff.Module] {
				addBoundary("framework_lifecycle")
				addUncertainty("workflow executes under framework middleware or lifecycle hooks")
			}
			if ff.HasDynamicRouting || st.moduleHasDynamicRouting[ff.Module] {
				addBoundary("dynamic_routing")
				addUncertainty("module registers routes dynamically")
			}
			for extraTag := range ff.ExtraBoundaries {
				addBoundary(extraTag)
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

			ffHasSpecialBoundary := ff.HasORMHook || ff.HasDIContainer || ff.HasEventDrivenBoundary ||
				ff.HasFrameworkLifecycle || ff.HasDynamicRouting || ff.HasCrossLangTransaction ||
				len(ff.ExtraBoundaries) > 0 || st.hasUninspectedSchemaOrInfra
			stepTier := types.EpistemicInferred
			if ff.FromGoAST && !ffStale && !prov.viaService && !prov.viaNonAST && !prov.crossLang {
				if len(closure) == 1 && !usedHeuristicEdge && !entryEdgeHeuristic[ff.Key] &&
					!ff.HasUnresolvedCall && !ff.HasInterfaceCall && !ff.HasDynamicCall &&
					!ff.HasAmbiguousControlFlow && !ff.HasAsyncBoundary && !ff.HasExternalServiceCall &&
					!st.coverageIncomplete && !ffHasSpecialBoundary {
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
		if st.hasUninspectedSchemaOrInfra {
			addUncertainty("workspace includes uninspected schema/IDL/infra files; workflow completeness capped below CONFIRMED")
		}
		if entryEdgeHeuristic[root.Key] {
			addUncertainty("workflow entrypoint linked via non-authoritative heuristic API edge")
		}
		if usedHeuristicTestEdge {
			addUncertainty("relevant test link derived from non-authoritative symbol-level test edge")
		}

		// F-013 + INV-13 strict epistemic ceiling for BusinessWorkflow.
		rootHasRealWorldBoundary := root.HasORMHook || root.HasDIContainer || root.HasEventDrivenBoundary ||
			root.HasFrameworkLifecycle || root.HasDynamicRouting || root.HasCrossLangTransaction ||
			len(root.ExtraBoundaries) > 0 || st.hasUninspectedSchemaOrInfra
		tier := types.EpistemicInferred
		singleFuncClean := len(closure) == 1 && len(crossMods) <= 1 && !usedHeuristicEdge && !usedHeuristicTestEdge &&
			!root.HasUnresolvedCall && !root.HasInterfaceCall && !root.HasDynamicCall &&
			!root.HasAmbiguousControlFlow && !root.HasAsyncBoundary && !root.HasExternalServiceCall &&
			!st.coverageIncomplete && !chainTruncated && !rootHasRealWorldBoundary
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
