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
	// Try exact module match first, then unique name match.
	cands := st.funcsByModuleName[caller.Module+"::"+leaf]
	if len(cands) == 0 {
		cands = st.funcsByName[leaf]
	}
	if len(cands) == 1 && cands[0].Key != caller.Key {
		return cands[0].Key, true
	}
	if len(cands) > 1 {
		for _, c := range cands {
			if c.Path == caller.Path && c.Key != caller.Key {
				return c.Key, true
			}
		}
	}
	return "", false
}

func (st *wfWorkspaceState) resolveLocalCallees() {
	for _, ff := range st.funcsByKey {
		if len(ff.LocalCallees) > 0 {
			resolved := make([]string, 0, len(ff.LocalCallees))
			for _, raw := range ff.LocalCallees {
				if key, ok := st.resolveCalleeKey(ff, raw); ok {
					resolved = append(resolved, key)
				} else {
					ff.HasUnresolvedCall = true
				}
			}
			ff.LocalCallees = resolved
		}
		if len(ff.LocalCalleeSites) > 0 {
			resolvedSites := make([]wfCalleeSite, 0, len(ff.LocalCalleeSites))
			for _, cs := range ff.LocalCalleeSites {
				if key, ok := st.resolveCalleeKey(ff, cs.RawName); ok {
					cs.ResolvedKey = key
					resolvedSites = append(resolvedSites, cs)
				} else {
					ff.HasUnresolvedCall = true
				}
			}
			ff.LocalCalleeSites = resolvedSites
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
		if cur.ff.HasUnresolvedCall || cur.ff.HasInterfaceCall {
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

// -----------------------------------------------------------------------------
// Synthesis: Entities, Transitions, Multi-Hop Workflows
// -----------------------------------------------------------------------------

func (st *wfWorkspaceState) buildBusinessEntities(focusPaths []string) []types.BusinessEntitySummary {
	var out []types.BusinessEntitySummary
	for _, ent := range st.entities {
		if !isFocusMatchingPath(ent.Path, focusPaths) {
			continue
		}
		statesSet := map[string]bool{}
		for _, ef := range st.enums {
			// Match enum type to entity status field or same module/entity prefix.
			matched := false
			for _, ft := range ent.FieldTypes {
				if strings.EqualFold(strings.TrimPrefix(ft, "*"), ef.Name) {
					matched = true
					break
				}
			}
			if !matched && ef.Module == ent.Module && strings.Contains(strings.ToLower(ef.Name), strings.ToLower(ent.Name)) {
				matched = true
			}
			if !matched && ef.Module == ent.Module && len(ent.StatusFields) > 0 && ef.Name == "Status" {
				matched = true
			}
			if matched {
				for _, s := range ef.States {
					statesSet[s] = true
				}
			}
		}
		for _, tr := range st.transitions {
			if tr.Path == ent.Path || tr.Module == ent.Module || strings.EqualFold(tr.Entity, ent.Name) {
				if tr.ToState != "" {
					statesSet[tr.ToState] = true
				}
				if tr.FromState != "" {
					statesSet[tr.FromState] = true
				}
			}
		}
		states := sortedKeysFromBoolMap(statesSet)

		opsSet := map[string]bool{}
		for _, ff := range st.funcsByKey {
			if ff.Module != ent.Module && ff.Receiver != ent.Name {
				continue
			}
			if ff.Receiver == ent.Name || len(ff.StatusMutations) > 0 || isBusinessWorkflowFuncName(ff.Name) {
				opsSet[ff.Name] = true
			}
		}
		ops := sortedKeysFromBoolMap(opsSet)

		tier := types.EpistemicStronglySupported
		if ent.FromGoAST && !st.staleFiles[ent.Path] {
			tier = types.EpistemicConfirmed
		} else if !ent.FromGoAST {
			tier = types.EpistemicInferred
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
		tier := types.EpistemicInferred
		if tr.FromGoAST && !st.staleFiles[tr.Path] {
			tier = types.EpistemicConfirmed
		}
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
	if ext != "" && !IsAuthoritativeCodeExtractor(ext) {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(e.Metadata["authoritative"]), "false")
}

func (st *wfWorkspaceState) buildBusinessWorkflows(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	focusPaths []string,
) []types.BusinessWorkflow {
	// Index APIs -> entry functions and test coverage edges.
	apiByHandler := map[string]types.KnowledgeNode{}
	for _, n := range g.Nodes {
		if n.Kind == types.NodeAPI && isSafeGraphNode(sb, n) {
			apiByHandler[n.ID] = n
		}
	}
	testsByTarget := map[string][]string{}
	for _, e := range g.Edges {
		if e.Kind != types.EdgeTests || !isSafeGraphEdge(sb, e) {
			continue
		}
		if tn, ok := g.Nodes[e.FromID]; ok && isSafeGraphNode(sb, tn) && tn.Path != "" && !sb.IsSensitivePath(tn.Path) {
			testsByTarget[e.ToID] = append(testsByTarget[e.ToID], normalizeSlashPath(tn.Path))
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

	// Build candidate workflow entrypoints.
	var roots []*wfFuncFact
	seenRoots := map[string]bool{}
	for _, e := range g.Edges {
		if e.Kind != types.EdgeCalls || !isSafeGraphEdge(sb, e) {
			continue
		}
		if apiNode, isAPI := apiByHandler[e.FromID]; isAPI {
			if ff := st.resolveGraphNodeToFuncFact(sb, g, e.ToID); ff != nil && !seenRoots[ff.Key] {
				if ff.RoutePath == "" {
					ff.RoutePath = apiNode.Name
				}
				ff.IsHTTPHandler = true
				seenRoots[ff.Key] = true
				roots = append(roots, ff)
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
		}
		type wfReachNode struct {
			ff         *wfFuncFact
			graphID    string
			hop        int
			viaService bool
			viaNonAST  bool
		}

		closure := []*wfFuncFact{root}
		funcProv := map[string]wfClosureProv{
			root.Key: {viaService: false, viaNonAST: !root.FromGoAST},
		}
		seenFuncKeys := map[string]bool{root.Key: true}
		seenGraphIDs := map[string]bool{root.Key: true}
		q := []wfReachNode{{
			ff:        root,
			graphID:   root.Key,
			hop:       0,
			viaNonAST: !root.FromGoAST,
		}}
		for _, altID := range graphIDsByFuncKey[root.Key] {
			if !seenGraphIDs[altID] {
				seenGraphIDs[altID] = true
				q = append(q, wfReachNode{
					ff:        root,
					graphID:   altID,
					hop:       0,
					viaNonAST: !root.FromGoAST,
				})
			}
		}

		usedHeuristicEdge := !root.FromGoAST
		usedServiceEdge := false
		usedNonASTEdge := !root.FromGoAST
		crossLang := false

		addFuncToClosure := func(nextFF *wfFuncFact, nextHop int, nextService, nextNonAST bool) {
			if nextNonAST || !nextFF.FromGoAST {
				nextNonAST = true
				usedNonASTEdge = true
			}
			if nextService {
				usedServiceEdge = true
			}
			if prev, exists := funcProv[nextFF.Key]; exists {
				prev.viaService = prev.viaService || nextService
				prev.viaNonAST = prev.viaNonAST || nextNonAST
				funcProv[nextFF.Key] = prev
			}
			if seenFuncKeys[nextFF.Key] {
				return
			}
			seenFuncKeys[nextFF.Key] = true
			funcProv[nextFF.Key] = wfClosureProv{viaService: nextService, viaNonAST: nextNonAST}
			closure = append(closure, nextFF)
			q = append(q, wfReachNode{
				ff:         nextFF,
				graphID:    nextFF.Key,
				hop:        nextHop,
				viaService: nextService,
				viaNonAST:  nextNonAST,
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
					})
				}
			}
		}

		for len(q) > 0 {
			cur := q[0]
			q = q[1:]
			if cur.hop >= maxWorkflowTraversalHops {
				continue
			}

			if cur.ff != nil {
				for _, ck := range cur.ff.LocalCallees {
					if nextFF, ok := st.funcsByKey[ck]; ok {
						addFuncToClosure(nextFF, cur.hop+1, cur.viaService, cur.viaNonAST || !nextFF.FromGoAST)
					}
				}
			}

			for _, e := range graphOut[cur.graphID] {
				edgeIsService := isWorkflowServiceEdge(e, g)
				edgeIsNonAST := isWorkflowNonASTEdge(e)
				if !IsAuthoritativeSemanticEdge(e) {
					usedHeuristicEdge = true
				}
				if edgeIsService {
					usedServiceEdge = true
				}
				if edgeIsNonAST {
					usedNonASTEdge = true
				}
				if e.Metadata["cross_language"] == "true" || e.Metadata["cross_language_service"] == "true" {
					crossLang = true
				}

				nextService := cur.viaService || edgeIsService
				nextNonAST := cur.viaNonAST || edgeIsNonAST

				if targetFF := st.resolveGraphNodeToFuncFact(sb, g, e.ToID); targetFF != nil {
					addFuncToClosure(targetFF, cur.hop+1, nextService, nextNonAST)
					if !seenGraphIDs[e.ToID] {
						seenGraphIDs[e.ToID] = true
						q = append(q, wfReachNode{
							ff:         targetFF,
							graphID:    e.ToID,
							hop:        cur.hop + 1,
							viaService: nextService,
							viaNonAST:  nextNonAST,
						})
					}
					continue
				}

				if apiNode, okAPI := g.Nodes[e.ToID]; okAPI && apiNode.Kind == types.NodeAPI && isSafeGraphNode(sb, apiNode) {
					if !seenGraphIDs[apiNode.ID] {
						seenGraphIDs[apiNode.ID] = true
						q = append(q, wfReachNode{
							ff:         nil,
							graphID:    apiNode.ID,
							hop:        cur.hop + 1,
							viaService: nextService,
							viaNonAST:  nextNonAST,
						})
					}
					if hSym := strings.TrimSpace(apiNode.Metadata["handler_symbol"]); hSym != "" && cur.hop+2 <= maxWorkflowTraversalHops {
						if hFF := st.matchFuncByPathAndSymbol(normalizeSlashPath(apiNode.Path), apiNode.Module, hSym, 0, ""); hFF != nil {
							addFuncToClosure(hFF, cur.hop+2, nextService, nextNonAST)
						}
					}
				}
			}
		}

		steps := make([]types.BusinessWorkflowStep, 0, 8)
		modsSeen := map[string]bool{root.Module: true}
		crossMods := []string{root.Module}
		entitiesSet := map[string]bool{}
		compSet := map[string]bool{}
		testsSet := map[string]bool{}
		var wfTransitions []types.BusinessStateTransition
		anyStale := st.staleFiles[root.Path]
		allGoAST := root.FromGoAST

		addStep := func(sym, mod, kind, ref string) {
			steps = append(steps, types.BusinessWorkflowStep{
				Symbol:      redactText(sym),
				Module:      mod,
				Kind:        kind,
				EvidenceRef: ref,
			})
		}

		for _, ff := range closure {
			prov := funcProv[ff.Key]
			if !ff.FromGoAST {
				allGoAST = false
			}
			if st.staleFiles[ff.Path] {
				anyStale = true
			}
			if !modsSeen[ff.Module] {
				modsSeen[ff.Module] = true
				crossMods = append(crossMods, ff.Module)
				usedHeuristicEdge = true
			}
			stepKind := "business_logic"
			if ff.IsHTTPHandler {
				stepKind = "api_entry"
			} else if ff.StatusGuardExpr != "" || ff.HasIdempotencyGuard {
				stepKind = "validation"
			}
			addStep(ff.Name, ff.Module, stepKind, discFormatCitation(ff.Path, ff.Line))

			for _, sm := range ff.StatusMutations {
				if sm.Entity != "" {
					entitiesSet[sm.Entity] = true
				}
				toS := sm.ToState
				if toS == "" && sm.IsDynamicTo {
					toS = "<dynamic>"
				}
				if toS != "" {
					trTier := types.EpistemicInferred
					if ff.FromGoAST && !st.staleFiles[ff.Path] && !prov.viaService && !prov.viaNonAST && !usedServiceEdge && !usedNonASTEdge {
						if len(closure) == 1 && !usedHeuristicEdge {
							trTier = types.EpistemicConfirmed
						} else {
							trTier = types.EpistemicStronglySupported
						}
					}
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
				addStep(ff.Name+".state", ff.Module, "state_write", discFormatCitation(ff.Path, sm.Line))
			}
			for _, wc := range ff.WriteCalls {
				sk := "persistence"
				if isOutboundHTTPClientCall(wc.Name, wc.Name) || strings.Contains(strings.ToLower(wc.Name), "publish") || strings.Contains(strings.ToLower(wc.Name), "charge") {
					sk = "external_call"
				}
				addStep(wc.Name, ff.Module, sk, discFormatCitation(ff.Path, wc.Line))
			}
			for _, oc := range ff.OutboundHTTPCalls {
				addStep(oc.Name, ff.Module, "external_call", discFormatCitation(ff.Path, oc.Line))
			}
			if ff.HasRollbackOrComp {
				compSet[fmt.Sprintf("%s (%s)", ff.Name, discFormatCitation(ff.Path, ff.Line))] = true
				addStep(ff.Name+".compensate", ff.Module, "compensation", discFormatCitation(ff.Path, ff.Line))
			} else if ff.ReturnsError || ff.HasErrorProp {
				compSet[fmt.Sprintf("error return in %s", ff.Name)] = true
			}
			for _, tf := range testsByTarget[ff.Key] {
				testsSet[tf] = true
			}
			for _, altID := range graphIDsByFuncKey[ff.Key] {
				for _, tf := range testsByTarget[altID] {
					testsSet[tf] = true
				}
			}
			for _, tf := range testsByTarget["module:"+ff.Module] {
				testsSet[tf] = true
			}
		}

		// Require meaningful workflow steps or mutations.
		if len(steps) < 2 && len(wfTransitions) == 0 && !root.IsHTTPHandler {
			continue
		}

		// INV-13 strict epistemic ceiling.
		tier := types.EpistemicInferred
		if allGoAST && !anyStale && !crossLang && !usedServiceEdge && !usedNonASTEdge {
			if len(crossMods) > 1 || usedHeuristicEdge || len(closure) > 1 {
				tier = types.EpistemicStronglySupported
			} else {
				tier = types.EpistemicConfirmed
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
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if len(out) > maxWorkflowItems {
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
) []types.BusinessWorkflowGap {
	var gaps []types.BusinessWorkflowGap
	seenGapID := map[string]bool{}
	addGap := func(gap types.BusinessWorkflowGap) {
		if len(gaps) >= maxWorkflowGaps || len(gap.EvidenceRefs) == 0 {
			return
		}
		if seenGapID[gap.ID] {
			return
		}
		seenGapID[gap.ID] = true
		gaps = append(gaps, gap)
	}

	// Detector 1: missing_state_transition (absence-based -> abstain if coverage incomplete).
	if st.coverageIncomplete {
		st.abstain(string(types.WorkflowGapMissingStateTransition))
	} else {
		for _, ef := range st.enums {
			if !isFocusMatchingPath(ef.Path, focusPaths) || len(ef.States) < 3 {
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
					assignedCanonical[strings.ToLower(tr.ToState)] = true
					if canon := canonicalStateToken(tr.ToState); canon != "" {
						assignedCanonical[canon] = true
					}
				}
			}
			if hasDynamicAssignment {
				continue
			}
			siblingAssigned := 0
			var missingRecovery []string
			for _, sName := range ef.States {
				canon := canonicalStateToken(sName)
				if assignedCanonical[strings.ToLower(sName)] || (canon != "" && assignedCanonical[canon]) {
					siblingAssigned++
				} else if isRecoveryStateName(sName) {
					missingRecovery = append(missingRecovery, sName)
				}
			}
			if siblingAssigned >= 2 && len(missingRecovery) > 0 {
				sort.Strings(missingRecovery)
				tier := types.EpistemicInferred
				if ef.FromGoAST && !st.staleFiles[ef.Path] {
					tier = types.EpistemicConfirmed
				}
				ref := discFormatCitation(ef.Path, ef.Line)
				gid := fmt.Sprintf("wf:gap:missing_state_transition:%s:%s", ef.Path, ef.Name)
				addGap(types.BusinessWorkflowGap{
					ID:             gid,
					Kind:           types.WorkflowGapMissingStateTransition,
					Entity:         redactText(ef.Name),
					Title:          fmt.Sprintf("State enum %s declares recovery/terminal state(s) (%s) with zero transition assignments", ef.Name, strings.Join(missingRecovery, ", ")),
					Severity:       "medium",
					EpistemicTier:  tier,
					EvidenceRefs:   []string{ref},
					RecommendedFix: fmt.Sprintf("Implement guarded state transition paths to %s or remove unused states from %s.", strings.Join(missingRecovery, ", "), ef.Name),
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
		for _, sm := range ff.StatusMutations {
			if sm.Entity != "" {
				mutatorsByEntity[sm.Entity] = append(mutatorsByEntity[sm.Entity], ff)
				break
			}
		}
	}

	// Detector 2: incomplete_failure_handling
	// (a) Directly observed positive defects (_ = save/write, empty catch {}, except: pass) are ALWAYS reportable.
	// (b) Absence of error propagation after state mutation abstains on incomplete coverage or unresolved delegation.
	for _, k := range funcKeys {
		ff := st.funcsByKey[k]
		if !isFocusMatchingPath(ff.Path, focusPaths) || ff.IsGetter {
			continue
		}
		for _, de := range ff.DiscardedErrors {
			ref := discFormatCitation(ff.Path, de.Line)
			tier := types.EpistemicInferred
			if ff.FromGoAST && !st.staleFiles[ff.Path] {
				tier = types.EpistemicConfirmed
			}
			gid := fmt.Sprintf("wf:gap:incomplete_failure_handling:%s:%d", ff.Path, de.Line)
			addGap(types.BusinessWorkflowGap{
				ID:             gid,
				Kind:           types.WorkflowGapIncompleteFailureHandling,
				Entity:         redactText(ff.Receiver),
				Title:          fmt.Sprintf("Discarded error/exception on %s in workflow function %s (%s)", de.Call, ff.Name, ref),
				Severity:       "high",
				EpistemicTier:  tier,
				EvidenceRefs:   []string{ref},
				RecommendedFix: fmt.Sprintf("Check, log, or propagate failures from %s in %s and roll back partial state changes.", de.Call, ff.Name),
			})
		}
		if len(ff.UncheckedAfterState) > 0 && !ff.IsGetter {
			closure, hasUnresolved := st.closureFacts(ff)
			_ = closure
			if st.coverageIncomplete || hasUnresolved {
				st.abstain(string(types.WorkflowGapIncompleteFailureHandling))
			} else {
				wc := ff.UncheckedAfterState[0]
				ref := discFormatCitation(ff.Path, wc.Line)
				tier := types.EpistemicStronglySupported
				if !ff.FromGoAST || st.staleFiles[ff.Path] {
					tier = types.EpistemicInferred
				}
				gid := fmt.Sprintf("wf:gap:incomplete_failure_handling:mut:%s:%d", ff.Path, wc.Line)
				addGap(types.BusinessWorkflowGap{
					ID:             gid,
					Kind:           types.WorkflowGapIncompleteFailureHandling,
					Entity:         redactText(ff.Receiver),
					Title:          fmt.Sprintf("Workflow %s mutates state before fallible %s without error propagation or rollback (%s)", ff.Name, wc.Name, ref),
					Severity:       "high",
					EpistemicTier:  tier,
					EvidenceRefs:   []string{ref},
					RecommendedFix: fmt.Sprintf("Propagate errors from %s in %s and revert prior state changes if it fails.", wc.Name, ff.Name),
				})
			}
		}
	}

	// Detector 3: inconsistent_business_rule (absence-based -> abstain on incomplete coverage or unresolved delegation).
	if st.coverageIncomplete {
		st.abstain(string(types.WorkflowGapInconsistentBusinessRule))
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
				if hasUnresolved {
					st.abstain(string(types.WorkflowGapInconsistentBusinessRule))
					continue
				}
				mutLine := m.StatusMutations[0].Line
				ref := discFormatCitation(m.Path, mutLine)
				tier := types.EpistemicStronglySupported
				if !m.FromGoAST || st.staleFiles[m.Path] {
					tier = types.EpistemicInferred
				}
				gid := fmt.Sprintf("wf:gap:inconsistent_business_rule:%s:%s:%s", ent, m.Path, m.Name)
				addGap(types.BusinessWorkflowGap{
					ID:             gid,
					Kind:           types.WorkflowGapInconsistentBusinessRule,
					Entity:         redactText(ent),
					Title:          fmt.Sprintf("Inconsistent state guard on %s: %s mutates status without precondition while %s checks status", ent, m.Name, guardedFn.Name),
					Severity:       "medium",
					EpistemicTier:  tier,
					EvidenceRefs:   []string{ref},
					RecommendedFix: fmt.Sprintf("Enforce the same %s status precondition guard in %s as in %s.", ent, m.Name, guardedFn.Name),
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
			if st.coverageIncomplete || hasUnresolved {
				st.abstain(string(types.WorkflowGapMissingIdempotency))
			} else if isCheckoutPaymentOrderEntry(ff) {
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
				gid := fmt.Sprintf("wf:gap:missing_idempotency:%s:%s", ff.Path, ff.Name)
				addGap(types.BusinessWorkflowGap{
					ID:             gid,
					Kind:           types.WorkflowGapMissingIdempotency,
					Entity:         redactText(ff.Receiver),
					Title:          fmt.Sprintf("Mutating workflow entrypoint %s lacks idempotency or deduplication key guard (%s)", ff.Name, ref),
					Severity:       "high",
					EpistemicTier:  tier,
					EvidenceRefs:   []string{ref},
					RecommendedFix: fmt.Sprintf("Accept and enforce an idempotency/request_id key (or unique constraint/upsert) before executing mutations in %s.", ff.Name),
				})
			}
		}

		// Detector 5: partial_transaction_failure
		// Require >=2 distinct write/outbound targets executable on ONE feasible execution path.
		expandedWrites, expandedHTTPs, hasAmbiguousFlow := st.collectExpandedWriteSites(ff)
		distinctWrites, totalRawSites, feasibleFirstLine, hasUnresolvedOrder := analyzeFeasibleWriteTargets(ff.Key, expandedWrites, expandedHTTPs)
		uncondWrites := filterUnconditionalCallSites(expandedWrites)
		uncondHTTPs := filterUnconditionalCallSites(expandedHTTPs)
		hasConditionalWrites := len(uncondWrites) < len(expandedWrites) || len(uncondHTTPs) < len(expandedHTTPs)
		uncondDistinctWrites := distinctWrites
		uncondFirstLine := feasibleFirstLine
		if hasConditionalWrites {
			uncondDistinctWrites, _, uncondFirstLine, _ = analyzeFeasibleWriteTargets(ff.Key, uncondWrites, uncondHTTPs)
		}
		if distinctWrites >= 2 && !hasTx && !hasRollback {
			if st.coverageIncomplete || hasUnresolved || hasAmbiguousFlow || hasUnresolvedOrder || (hasConditionalWrites && uncondDistinctWrites < 2) {
				st.abstain(string(types.WorkflowGapPartialTransactionFailure))
			} else {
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
				gid := fmt.Sprintf("wf:gap:partial_transaction_failure:%s:%s", ff.Path, ff.Name)
				addGap(types.BusinessWorkflowGap{
					ID:             gid,
					Kind:           types.WorkflowGapPartialTransactionFailure,
					Entity:         redactText(ff.Receiver),
					Title:          fmt.Sprintf("Workflow %s performs %d sequential writes/external calls without transaction or rollback (%s)", ff.Name, distinctWrites, ref),
					Severity:       "high",
					EpistemicTier:  tier,
					EvidenceRefs:   []string{ref},
					RecommendedFix: fmt.Sprintf("Wrap multi-step writes in a transaction (BeginTx/WithTx) or register compensating rollback handlers on failure in %s.", ff.Name),
				})
			}
		} else if totalRawSites >= 2 && !hasTx && !hasRollback && (st.coverageIncomplete || hasUnresolved || hasAmbiguousFlow || hasUnresolvedOrder || writeSitesShareLoopBranchAmbiguity(expandedWrites, expandedHTTPs)) {
			st.abstain(string(types.WorkflowGapPartialTransactionFailure))
		}

		// Detector 6: retry_recovery_gap
		if len(httpSites) > 0 && !hasTimeout && !hasRetry {
			if st.coverageIncomplete || hasUnresolved {
				st.abstain(string(types.WorkflowGapRetryRecoveryGap))
			} else {
				ref := discFormatCitation(ff.Path, httpSites[0].Line)
				tier := types.EpistemicStronglySupported
				if !ff.FromGoAST || len(closure) > 1 || st.staleFiles[ff.Path] {
					tier = types.EpistemicInferred
				}
				gid := fmt.Sprintf("wf:gap:retry_recovery_gap:%s:%d", ff.Path, httpSites[0].Line)
				addGap(types.BusinessWorkflowGap{
					ID:             gid,
					Kind:           types.WorkflowGapRetryRecoveryGap,
					Entity:         redactText(ff.Receiver),
					Title:          fmt.Sprintf("Outbound external call %s in %s lacks request timeout and retry/recovery handling (%s)", httpSites[0].Name, ff.Name, ref),
					Severity:       "medium",
					EpistemicTier:  tier,
					EvidenceRefs:   []string{ref},
					RecommendedFix: fmt.Sprintf("Configure an explicit timeout/context deadline and bounded retry/circuit-breaker handling around %s in %s.", httpSites[0].Name, ff.Name),
				})
			}
		}

		// Detector 7: operation_race_condition
		if len(rmwSites) > 0 && !hasLockCAS && !hasTx {
			// Also check whether an inspected caller already holds a lock/tx.
			callerSync := st.hasSynchronizedCaller(ff)
			if !callerSync {
				if st.coverageIncomplete || hasUnresolved || (!ff.IsExported && !ff.IsHTTPHandler) {
					st.abstain(string(types.WorkflowGapOperationRaceCondition))
				} else {
					ref := discFormatCitation(ff.Path, rmwSites[0].Line)
					tier := types.EpistemicStronglySupported
					if !ff.FromGoAST || len(closure) > 1 || st.staleFiles[ff.Path] {
						tier = types.EpistemicInferred
					}
					gid := fmt.Sprintf("wf:gap:operation_race_condition:%s:%s:%s", ff.Path, ff.Name, rmwSites[0].Target)
					addGap(types.BusinessWorkflowGap{
						ID:             gid,
						Kind:           types.WorkflowGapOperationRaceCondition,
						Entity:         redactText(ff.Receiver),
						Title:          fmt.Sprintf("Unguarded read-modify-write on %s in %s lacks lock, CAS version check, or transaction (%s)", rmwSites[0].Target, ff.Name, ref),
						Severity:       "high",
						EpistemicTier:  tier,
						EvidenceRefs:   []string{ref},
						RecommendedFix: fmt.Sprintf("Protect the read-modify-write cycle on %s in %s with a mutex, optimistic expected_version CAS check, or DB transaction (FOR UPDATE).", rmwSites[0].Target, ff.Name),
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

func (st *wfWorkspaceState) collectExpandedWriteSites(root *wfFuncFact) (writes []wfCallSite, https []wfCallSite, hasAmbiguousFlow bool) {
	if root == nil {
		return nil, nil, false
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
			if len(cur.LocalCalleeSites) > 0 {
				hasAmbiguousFlow = true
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
	return writes, https, hasAmbiguousFlow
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
