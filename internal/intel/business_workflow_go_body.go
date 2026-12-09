package intel

import (
	"go/ast"
	"go/token"
	"strings"
)

func (st *wfWorkspaceState) inspectGoFuncBody(
	pg *wfParsedGoFile,
	pkg *goPackageInfo,
	fn *ast.FuncDecl,
	ff *wfFuncFact,
	paramNames map[string]bool,
	paramTypes map[string]string,
) {
	// Track variable types, proven io.Discard aliases, and active local declarations/types in lexical scope.
	lex := newGoLexicalState()
	rootScope := newGoBlockScope()
	// Register function and generic receiver type parameter names BEFORE binding params/walking body
	// so type parameters colliding with package types (e.g. `func Run[Store ...](s Store)`) never
	// resolve to package-level method signatures as CONFIRMED.
	if fn.Type != nil && fn.Type.TypeParams != nil {
		for _, f := range fn.Type.TypeParams.List {
			for _, tp := range f.Names {
				if tp != nil && tp.Name != "" && tp.Name != "_" {
					rootScope.declareType(tp.Name, lex)
				}
			}
		}
	}
	for _, rtp := range goReceiverTypeParamNames(fn.Recv) {
		rootScope.declareType(rtp, lex)
	}
	varTypes := lex.varTypes
	activeVars := lex.activeVars
	for pn, pt := range paramTypes {
		activeVars[pn] = true
		if pt != "" {
			varTypes[pn] = pt
			if lex.localTypes[pt] {
				lex.varTypeShadowed[pn] = true
			}
		}
	}
	if fn.Recv != nil {
		for _, f := range fn.Recv.List {
			rt := strings.TrimPrefix(exprTypeString(f.Type), "*")
			for _, rn := range f.Names {
				if rn != nil && rn.Name != "" && rn.Name != "_" {
					activeVars[rn.Name] = true
					if rt != "" {
						varTypes[rn.Name] = rt
						if lex.localTypes[rt] {
							lex.varTypeShadowed[rn.Name] = true
						}
					}
				}
			}
		}
	}
	if fn.Type != nil && fn.Type.Results != nil {
		for _, f := range fn.Type.Results.List {
			rt := strings.TrimPrefix(exprTypeString(f.Type), "*")
			for _, rn := range f.Names {
				if rn != nil && rn.Name != "" && rn.Name != "_" {
					activeVars[rn.Name] = true
					if rt != "" {
						varTypes[rn.Name] = rt
						if lex.localTypes[rt] {
							lex.varTypeShadowed[rn.Name] = true
						}
					}
				}
			}
		}
	}

	insp := &goBodyInspector{
		st:             st,
		pg:             pg,
		pkg:            pkg,
		ff:             ff,
		paramNames:     paramNames,
		fset:           pg.fset,
		src:            pg.src,
		lex:            lex,
		rawCallsSeen:   map[string]bool{},
		branchEndOrder: map[wfBranchKey]int{},
	}

	if fn.Recv != nil {
		for _, f := range fn.Recv.List {
			for _, rn := range f.Names {
				if rn != nil && rn.Name != "" && rn.Name != "_" {
					rootScope.declared[rn.Name] = true
				}
			}
		}
	}
	for pn := range paramNames {
		rootScope.declared[pn] = true
	}
	if fn.Type != nil && fn.Type.Results != nil {
		for _, f := range fn.Type.Results.List {
			for _, rn := range f.Names {
				if rn != nil && rn.Name != "" && rn.Name != "_" {
					rootScope.declared[rn.Name] = true
				}
			}
		}
	}
	if fn.Body != nil {
		insp.walkStmts(fn.Body.List, "", map[string]string{}, nil, false, false, rootScope)
	}
	patchBranchEndOrders := func(bp []wfBranchFrame) {
		for i := range bp {
			if endOrd, ok := insp.branchEndOrder[wfBranchKey{groupID: bp[i].GroupID, arm: bp[i].Arm}]; ok {
				bp[i].EndOrder = endOrd
			}
		}
	}
	for i := range ff.WriteCalls {
		patchBranchEndOrders(ff.WriteCalls[i].BranchPath)
	}
	for i := range ff.OutboundHTTPCalls {
		patchBranchEndOrders(ff.OutboundHTTPCalls[i].BranchPath)
	}
	for i := range ff.ExternalServiceCalls {
		patchBranchEndOrders(ff.ExternalServiceCalls[i].BranchPath)
	}
	for i := range ff.AsyncSites {
		patchBranchEndOrders(ff.AsyncSites[i].BranchPath)
	}
	for i := range ff.ReadCalls {
		patchBranchEndOrders(ff.ReadCalls[i].BranchPath)
	}
	for i := range ff.LocalCalleeSites {
		patchBranchEndOrders(ff.LocalCalleeSites[i].BranchPath)
	}

	// Check if a read -> field mutation -> write cycle occurred inside this function.
	if insp.seenReadLine > 0 && insp.rmwCandidate != nil && len(ff.WriteCalls) > 0 {
		for _, wc := range ff.WriteCalls {
			if wc.Line >= insp.rmwCandidate.Line {
				ff.RMWRaceMutations = append(ff.RMWRaceMutations, *insp.rmwCandidate)
				break
			}
		}
	}

	// Detect fallible write/HTTP call after state mutation without error checking/propagation/cleanup.
	if insp.mutatedStateBeforeCall && !insp.hasAnyErrorCheck && !ff.HasErrorProp && !ff.HasRollbackOrComp && len(insp.postStateFallibleCalls) > 0 {
		discardLines := map[int]bool{}
		for _, de := range ff.DiscardedErrors {
			discardLines[de.Line] = true
		}
		for _, pc := range insp.postStateFallibleCalls {
			if !discardLines[pc.Line] {
				ff.UncheckedAfterState = append(ff.UncheckedAfterState, pc)
			}
		}
	}
}

func (insp *goBodyInspector) allocOrder() int {
	insp.nextOrder++
	return insp.nextOrder
}

func (insp *goBodyInspector) recordBranchEnd(gid, arm, endOrd int) {
	k := wfBranchKey{groupID: gid, arm: arm}
	if endOrd > insp.branchEndOrder[k] {
		insp.branchEndOrder[k] = endOrd
	}
}

func (insp *goBodyInspector) allocConditionalPath(branchPath []wfBranchFrame, inLoop bool) (int, []wfBranchFrame) {
	scGid := insp.st.allocBranchGroupID()
	scStart := insp.allocOrder()
	scPath := appendBranchFrame(branchPath, wfBranchFrame{
		GroupID:      scGid,
		Arm:          0,
		InLoop:       inLoop,
		Conditional:  true,
		OwnerFuncKey: insp.ff.Key,
		StartOrder:   scStart,
	})
	return scGid, scPath
}

func (insp *goBodyInspector) recordExprCalls(expr ast.Expr, branchPath []wfBranchFrame, inDefer bool, inLoop bool) {
	if expr == nil {
		return
	}
	switch e := expr.(type) {
	case *ast.ParenExpr:
		insp.recordExprCalls(e.X, branchPath, inDefer, inLoop)

	case *ast.BinaryExpr:
		if e.Op == token.LAND || e.Op == token.LOR {
			insp.recordExprCalls(e.X, branchPath, inDefer, inLoop)
			if goExprContainsCall(e.Y) {
				scGid, scPath := insp.allocConditionalPath(branchPath, inLoop)
				insp.recordExprCalls(e.Y, scPath, inDefer, inLoop)
				insp.recordBranchEnd(scGid, 0, insp.allocOrder())
			} else {
				insp.recordExprCalls(e.Y, branchPath, inDefer, inLoop)
			}
			return
		}
		insp.recordExprCalls(e.X, branchPath, inDefer, inLoop)
		insp.recordExprCalls(e.Y, branchPath, inDefer, inLoop)

	case *ast.UnaryExpr:
		if e.Op == token.AND {
			if name := goAddressedIdentName(e); name != "" {
				delete(insp.lex.varIsDiscard, name)
			}
		}
		if e.Op == token.ARROW {
			insp.ff.HasAsyncBoundary = true
			insp.st.asyncBoundaryCount++
			cLine := insp.fset.Position(e.Pos()).Line
			cOrder := 0
			if !inDefer {
				cOrder = insp.allocOrder()
			}
			insp.ff.AsyncSites = append(insp.ff.AsyncSites, wfCallSite{FuncKey: insp.ff.Key, Name: "<- chan", Line: cLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
		}
		insp.recordExprCalls(e.X, branchPath, inDefer, inLoop)

	case *ast.SelectorExpr:
		insp.recordExprCalls(e.X, branchPath, inDefer, inLoop)

	case *ast.IndexExpr:
		insp.recordExprCalls(e.X, branchPath, inDefer, inLoop)
		insp.recordExprCalls(e.Index, branchPath, inDefer, inLoop)

	case *ast.IndexListExpr:
		insp.recordExprCalls(e.X, branchPath, inDefer, inLoop)
		for _, idx := range e.Indices {
			insp.recordExprCalls(idx, branchPath, inDefer, inLoop)
		}

	case *ast.SliceExpr:
		insp.recordExprCalls(e.X, branchPath, inDefer, inLoop)
		insp.recordExprCalls(e.Low, branchPath, inDefer, inLoop)
		insp.recordExprCalls(e.High, branchPath, inDefer, inLoop)
		insp.recordExprCalls(e.Max, branchPath, inDefer, inLoop)

	case *ast.TypeAssertExpr:
		insp.recordExprCalls(e.X, branchPath, inDefer, inLoop)

	case *ast.StarExpr:
		insp.recordExprCalls(e.X, branchPath, inDefer, inLoop)

	case *ast.KeyValueExpr:
		insp.recordExprCalls(e.Key, branchPath, inDefer, inLoop)
		insp.recordExprCalls(e.Value, branchPath, inDefer, inLoop)

	case *ast.CompositeLit:
		for _, elt := range e.Elts {
			insp.recordExprCalls(elt, branchPath, inDefer, inLoop)
		}
		tName := strings.TrimPrefix(exprTypeString(e.Type), "*")
		for _, elt := range e.Elts {
			kv, okKV := elt.(*ast.KeyValueExpr)
			if !okKV {
				continue
			}
			kIdent, okK := kv.Key.(*ast.Ident)
			if !okK || !isStatusFieldName(kIdent.Name) {
				continue
			}
			toVal, isDyn := goStatusValueString(kv.Value)
			if toVal == "" && !isDyn {
				continue
			}
			cLine := insp.fset.Position(kv.Pos()).Line
			ent := tName
			entHeuristic := false
			if ent == "" || strings.HasPrefix(ent, "struct{") {
				ent = insp.ff.Receiver
				entHeuristic = true
			}
			insp.mutatedStateBeforeCall = true
			insp.ff.StatusMutations = append(insp.ff.StatusMutations, wfStatusMutation{
				Entity:          ent,
				FieldName:       kIdent.Name,
				ToState:         toVal,
				IsDynamicTo:     isDyn,
				EntityHeuristic: entHeuristic,
				Line:            cLine,
				Guarded:         true, // literal construction initializes a new value
			})
			insp.st.transitions = append(insp.st.transitions, wfTransitionFact{
				Entity:          ent,
				FieldName:       kIdent.Name,
				ToState:         toVal,
				IsDynamicTo:     isDyn,
				EntityHeuristic: entHeuristic,
				FuncKey:         insp.ff.Key,
				TriggerSymbol:   insp.ff.Name,
				GuardSummary:    "struct initialization",
				Module:          insp.ff.Module,
				Path:            insp.ff.Path,
				Line:            cLine,
				Lang:            "go",
				Guarded:         true,
				FromGoAST:       true,
			})
		}

	case *ast.FuncLit:
		if e.Body != nil {
			for _, name := range goFindAddrTakenIdents(e.Body) {
				delete(insp.lex.varIsDiscard, name)
			}
			preDiscard := cloneBoolMap(insp.lex.varIsDiscard)
			litScope := newGoBlockScope()
			declareFuncLitScopeVars(litScope, e.Type, insp.lex)
			scGid, litPath := insp.allocConditionalPath(branchPath, inLoop)
			insp.walkStmts(e.Body.List, "", map[string]string{}, litPath, inDefer, inLoop, litScope)
			litScope.restoreTypesOnly(insp.lex)
			setBoolMap(insp.lex.varIsDiscard, intersectBoolMaps(preDiscard, insp.lex.varIsDiscard))
			insp.recordBranchEnd(scGid, 0, insp.allocOrder())
		}

	case *ast.CallExpr:
		// In Go, receiver/callee and arguments evaluate left-to-right BEFORE the call itself.
		if fl, okFL := goUnwrapParens(e.Fun).(*ast.FuncLit); okFL {
			for _, arg := range e.Args {
				insp.recordExprCalls(arg, branchPath, inDefer, inLoop)
			}
			if fl.Body != nil {
				litScope := newGoBlockScope()
				declareFuncLitScopeVars(litScope, fl.Type, insp.lex)
				insp.walkStmts(fl.Body.List, "", map[string]string{}, branchPath, inDefer, inLoop, litScope)
				litScope.restoreTypesOnly(insp.lex)
			}
			return
		}
		insp.recordExprCalls(e.Fun, branchPath, inDefer, inLoop)
		for _, arg := range e.Args {
			insp.recordExprCalls(arg, branchPath, inDefer, inLoop)
		}

		cLine := insp.fset.Position(e.Pos()).Line
		cOrder := 0
		if !inDefer {
			cOrder = insp.allocOrder()
		}
		fun := goUnwrapParens(e.Fun)
		full, leaf := goCallFullName(e)

		// 1. Check reflect.* dynamic calls/mutations.
		if insp.isGoReflectDynamicCall(e) {
			insp.ff.HasDynamicCall = true
			insp.ff.HasUnresolvedCall = true
			insp.ff.HasDynamicStateMutation = true
			insp.st.dynamicCallCount++
			insp.st.unresolvedCallSiteCount++
			if full != "" && !insp.rawCallsSeen[full] {
				insp.rawCallsSeen[full] = true
				insp.ff.RawCalls = append(insp.ff.RawCalls, full)
			}
			return
		}

		// 2. Check indirect / dynamic calls (`handlers[k]()`, `getFn()()`, type assertions, local func callbacks).
		isDynamic := false
		isInterfaceTypeAssert := false
		switch fv := fun.(type) {
		case *ast.CallExpr:
			isDynamic = true
		case *ast.TypeAssertExpr:
			isDynamic = true
		case *ast.IndexExpr:
			if id, okID := goUnwrapParens(fv.X).(*ast.Ident); okID && !insp.isLocalDeclared(id.Name) {
				if _, isGenericFunc := insp.pkg.funcs[id.Name]; isGenericFunc {
					break
				}
				if _, isType := insp.pkg.definedTypes[id.Name]; isType {
					break
				}
			}
			isDynamic = true
		case *ast.IndexListExpr:
			if id, okID := goUnwrapParens(fv.X).(*ast.Ident); okID && !insp.isLocalDeclared(id.Name) {
				if _, isGenericFunc := insp.pkg.funcs[id.Name]; isGenericFunc {
					break
				}
				if _, isType := insp.pkg.definedTypes[id.Name]; isType {
					break
				}
			}
			isDynamic = true
		case *ast.SelectorExpr:
			switch sx := goUnwrapParens(fv.X).(type) {
			case *ast.TypeAssertExpr:
				isDynamic = true
				isInterfaceTypeAssert = true
			case *ast.IndexExpr, *ast.IndexListExpr:
				isDynamic = true
			case *ast.CallExpr:
				if rt, _ := insp.resolveExprType(sx); rt == "" {
					isDynamic = true
				}
			}
		case *ast.Ident:
			if insp.isLocalDeclared(fv.Name) {
				isDynamic = true
			}
		}

		if isDynamic {
			insp.ff.HasDynamicCall = true
			insp.ff.HasUnresolvedCall = true
			insp.st.dynamicCallCount++
			insp.st.unresolvedCallSiteCount++
			if isInterfaceTypeAssert {
				insp.ff.HasInterfaceCall = true
				insp.st.interfaceCallCount++
			}
			if full != "" {
				if !insp.rawCallsSeen[full] {
					insp.rawCallsSeen[full] = true
					insp.ff.RawCalls = append(insp.ff.RawCalls, full)
				}
				if !inDefer && isOutboundHTTPClientCall(full, leaf) {
					site := wfCallSite{FuncKey: insp.ff.Key, Name: full, Line: cLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)}
					insp.ff.OutboundHTTPCalls = append(insp.ff.OutboundHTTPCalls, site)
					if insp.mutatedStateBeforeCall {
						insp.postStateFallibleCalls = append(insp.postStateFallibleCalls, site)
					}
				} else if !inDefer && isWriteSideEffectName(full, leaf) {
					site := wfCallSite{FuncKey: insp.ff.Key, Name: full, Line: cLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)}
					insp.ff.WriteCalls = append(insp.ff.WriteCalls, site)
					if insp.mutatedStateBeforeCall {
						insp.postStateFallibleCalls = append(insp.postStateFallibleCalls, site)
					}
				}
			}
			return
		}

		if full == "" {
			return
		}
		if !insp.rawCallsSeen[full] {
			insp.rawCallsSeen[full] = true
			insp.ff.RawCalls = append(insp.ff.RawCalls, full)
		}

		// 3. Check receiver type on selector calls BEFORE any write/read/HTTP early return!
		var recvType string
		isCustomHTTPClient := false
		isCustomHTTPClientMethod := false
		isInterfaceRecv := false
		isGRPCClientCall := false
		if sel, okSel := fun.(*ast.SelectorExpr); okSel && sel.Sel != nil {
			rt, _ := insp.resolveExprType(sel.X)
			recvType = rt
			rootIdent := strings.Split(full, ".")[0]
			if strings.HasPrefix(rt, "func(") {
				insp.ff.HasDynamicCall = true
				insp.ff.HasUnresolvedCall = true
				insp.st.dynamicCallCount++
				insp.st.unresolvedCallSiteCount++
			} else if isGoGRPCClientType(rt, insp.pg.imports) {
				isGRPCClientCall = true
				insp.ff.addBoundaryTag("cross_service_rpc")
			} else if !isStdHTTPOrCtxParam(rootIdent, rt) && insp.isInterfaceType(rt) {
				isInterfaceRecv = true
				insp.ff.HasInterfaceCall = true
				insp.ff.HasUnresolvedCall = true
				insp.st.interfaceCallCount++
				insp.st.unresolvedCallSiteCount++
				if strings.Contains(rt, ".") {
					insp.ff.addBoundaryTag("dependency_injection")
				}
			}
			// Check custom *http.Client / http.Client receiver.
			if isGoHTTPClientTypeName(rt, insp.pg.imports) || goIsHTTPClientCompositeLit(sel.X, insp.pg.imports) {
				isCustomHTTPClient = true
				mName := sel.Sel.Name
				if mName == "Do" || mName == "Get" || mName == "Post" || mName == "PostForm" || mName == "Head" {
					isCustomHTTPClientMethod = true
					if id, okID := goUnwrapParens(sel.X).(*ast.Ident); okID {
						if insp.lex.varHasHTTPTimeout[id.Name] || (insp.pkg.pkgVars[id.Name] != "" && insp.pkg.pkgVarHasHTTPTimeout[id.Name]) {
							insp.ff.HasTimeout = true
						}
					} else if innerSel, okIS := goUnwrapParens(sel.X).(*ast.SelectorExpr); okIS && innerSel.Sel != nil {
						baseT, _ := insp.resolveExprType(innerSel.X)
						if baseT != "" && insp.pkg.structFieldHasHTTPTimeout[baseT+"."+innerSel.Sel.Name] {
							insp.ff.HasTimeout = true
						}
					} else if goIsHTTPClientLitWithTimeout(sel.X, insp.pg.imports, insp.pkg.pkgVarHasHTTPTimeout, insp.lex.varHasHTTPTimeout) {
						insp.ff.HasTimeout = true
					}
				}
			}
		}

		// Wire real-world pattern calls: DI containers, framework lifecycle hooks, ORM callbacks/updates, event-driven & async boundaries.
		if isGoDIContainerCallName(full, leaf) {
			insp.ff.HasDIContainer = true
			insp.ff.addBoundaryTag("dependency_injection")
			insp.st.markModuleFlag(&insp.st.moduleHasDIContainer, insp.ff.Module)
		}
		if isFrameworkLifecycleCallName(full, leaf) {
			insp.ff.HasFrameworkLifecycle = true
			insp.ff.addBoundaryTag("framework_lifecycle")
			insp.st.markModuleFlag(&insp.st.moduleHasFrameworkLifecycle, insp.ff.Module)
		}
		if isEventDrivenCallName(full, leaf) {
			insp.ff.HasAsyncBoundary = true
			insp.ff.HasEventDrivenBoundary = true
			insp.ff.addBoundaryTag("event_driven")
			insp.st.markModuleFlag(&insp.st.moduleHasEventDriven, insp.ff.Module)
			insp.st.asyncBoundaryCount++
			insp.ff.AsyncSites = append(insp.ff.AsyncSites, wfCallSite{FuncKey: insp.ff.Key, Name: full, Line: cLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
		} else if isAsyncBoundaryCallName(full, leaf) {
			insp.ff.HasAsyncBoundary = true
			insp.st.asyncBoundaryCount++
			insp.ff.AsyncSites = append(insp.ff.AsyncSites, wfCallSite{FuncKey: insp.ff.Key, Name: full, Line: cLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
			if isAsyncConsumerCallName(full, leaf) {
				insp.ff.addBoundaryTag("async_consumer")
			}
		}
		insp.recordGoGORMCallMutation(e, full, leaf, cLine)

		isHTTP := isOutboundHTTPClientCall(full, leaf) || isCustomHTTPClientMethod
		isExtSDK := insp.checkExternalSDKByImportOrType(e, full, leaf, recvType) || isCustomHTTPClient || isGRPCClientCall
		isWrite := isWriteSideEffectName(full, leaf)
		isRead := isReadStoreCallName(full, leaf) && !isCustomHTTPClientMethod

		if isExtSDK {
			insp.ff.HasExternalServiceCall = true
			insp.st.externalServiceCount++
			insp.ff.ExternalServiceCalls = append(insp.ff.ExternalServiceCalls, wfCallSite{FuncKey: insp.ff.Key, Name: full, Line: cLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
		}
		if !inDefer && isHTTP {
			site := wfCallSite{FuncKey: insp.ff.Key, Name: full, Line: cLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)}
			insp.ff.OutboundHTTPCalls = append(insp.ff.OutboundHTTPCalls, site)
			if insp.mutatedStateBeforeCall {
				insp.postStateFallibleCalls = append(insp.postStateFallibleCalls, site)
			}
		}
		if !inDefer && isWrite && !isCustomHTTPClientMethod {
			site := wfCallSite{FuncKey: insp.ff.Key, Name: full, Line: cLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)}
			insp.ff.WriteCalls = append(insp.ff.WriteCalls, site)
			if insp.mutatedStateBeforeCall {
				insp.postStateFallibleCalls = append(insp.postStateFallibleCalls, site)
			}
		}
		if !inDefer && isRead {
			insp.ff.ReadCalls = append(insp.ff.ReadCalls, wfCallSite{FuncKey: insp.ff.Key, Name: full, Line: cLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
			if insp.seenReadLine == 0 {
				insp.seenReadLine = cLine
			}
		}

		// Detect http.HandleFunc("/route", handler), Asynq mux.HandleFunc("topic", handler),
		// and dynamic/loop-registered wrapped routes.
		lowLeaf := strings.ToLower(leaf)
		if (lowLeaf == "handlefunc" || lowLeaf == "handle" || lowLeaf == "post" || lowLeaf == "put" || lowLeaf == "patch" || lowLeaf == "delete" || lowLeaf == "get" || lowLeaf == "method" || lowLeaf == "methodfunc" || lowLeaf == "addroute") && len(e.Args) >= 1 {
			if bl, okB := e.Args[0].(*ast.BasicLit); okB && bl.Kind == token.STRING {
				route := strings.Trim(bl.Value, `"'`+"`")
				if inLoop {
					insp.ff.HasDynamicRouting = true
					insp.ff.addBoundaryTag("dynamic_routing")
					insp.st.markModuleFlag(&insp.st.moduleHasDynamicRouting, insp.ff.Module)
					insp.st.dynamicCallCount++
				}
				if strings.HasPrefix(route, "/") && len(e.Args) >= 2 {
					hFull, hLeaf := "", ""
					if id, okI := e.Args[1].(*ast.Ident); okI {
						hFull, hLeaf = id.Name, id.Name
					} else if sel, okS := e.Args[1].(*ast.SelectorExpr); okS {
						hLeaf = sel.Sel.Name
						hFull = exprTypeString(sel)
					}
					if hLeaf != "" {
						insp.ff.LocalCallees = append(insp.ff.LocalCallees, hFull)
					}
				} else if !strings.HasPrefix(route, "/") && route != "" && (lowLeaf == "handlefunc" || lowLeaf == "handle") && len(e.Args) >= 2 {
					// Asynq / topic-based async message consumer registration (`mux.HandleFunc("order:created", handler)`).
					insp.ff.HasAsyncBoundary = true
					insp.ff.addBoundaryTag("async_consumer")
					insp.st.asyncBoundaryCount++
					insp.ff.AsyncSites = append(insp.ff.AsyncSites, wfCallSite{FuncKey: insp.ff.Key, Name: full, Line: cLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
				}
			} else if inLoop || lowLeaf == "handlefunc" || lowLeaf == "handle" || lowLeaf == "method" || lowLeaf == "methodfunc" || lowLeaf == "addroute" {
				// Dynamic variable or loop-registered route table (`for _, rt := range routes { mux.HandleFunc(rt.Path, wrap(rt.Handler)) }`).
				if inLoop || len(e.Args) >= 2 {
					insp.ff.HasDynamicRouting = true
					insp.ff.addBoundaryTag("dynamic_routing")
					insp.st.markModuleFlag(&insp.st.moduleHasDynamicRouting, insp.ff.Module)
					insp.st.dynamicCallCount++
				}
			}
		}

		isGORMFluent := isGoGORMDBType(recvType, insp.pg.imports) && isGoGORMFluentMethod(leaf)
		if isHTTP || isWrite || isRead || isExtSDK || isInterfaceRecv || isGORMFluent {
			return
		}
		rootIdent := strings.Split(full, ".")[0]
		if !isBenignOrHandledCall(full, leaf, insp.paramNames) {
			if isStdHTTPOrCtxParam(rootIdent, insp.lex.varTypes[rootIdent]) {
				return
			}
			insp.ff.LocalCallees = append(insp.ff.LocalCallees, full)
			if !inDefer {
				insp.ff.LocalCalleeSites = append(insp.ff.LocalCalleeSites, wfCalleeSite{
					RawName:    full,
					Line:       cLine,
					Order:      cOrder,
					BranchPath: cloneBranchPath(branchPath),
				})
			}
		}
	}
}

func (insp *goBodyInspector) walkStmts(stmts []ast.Stmt, activeGuard string, env map[string]string, branchPath []wfBranchFrame, inDefer bool, inLoop bool, scope *goBlockScope) map[string]string {
	localGuard := activeGuard
	curEnv := cloneStringMap(env)
	for _, stmt := range stmts {
		switch s := stmt.(type) {
		case *ast.DeferStmt:
			if s.Call != nil {
				full, leaf := goCallFullName(s.Call)
				if isRollbackOrCompKeywordText(full) || isRollbackOrCompKeywordText(leaf) {
					insp.ff.HasRollbackOrComp = true
				}
				if isLockOrCASKeywordText(full) {
					insp.ff.HasLockOrCAS = true
				}
				insp.recordExprCalls(s.Call, branchPath, true, inLoop)
			}

		case *ast.DeclStmt:
			if gd, okGD := s.Decl.(*ast.GenDecl); okGD {
				for _, sp := range gd.Specs {
					if ts, okTS := sp.(*ast.TypeSpec); okTS {
						if ts.Name != nil && ts.Name.Name != "" && ts.Name.Name != "_" {
							scope.declareType(ts.Name.Name, insp.lex)
						}
						continue
					}
					vs, okVS := sp.(*ast.ValueSpec)
					if !okVS {
						continue
					}
					for _, val := range vs.Values {
						insp.recordExprCalls(val, branchPath, inDefer, inLoop)
					}
					specType := ""
					specTypeShadowed := false
					if vs.Type != nil {
						specType = strings.TrimPrefix(exprTypeString(vs.Type), "*")
						specTypeShadowed = specType != "" && insp.lex.localTypes[specType]
					}
					valTypes := make([]string, len(vs.Values))
					valTypeShadowed := make([]bool, len(vs.Values))
					valHasHTTPTimeout := make([]bool, len(vs.Values))
					valIsDiscard := make([]bool, len(vs.Values))
					for idx, val := range vs.Values {
						if specType == "" {
							if tn := goCompositeLitTypeName(val); tn != "" {
								valTypes[idx] = tn
								valTypeShadowed[idx] = insp.lex.localTypes[tn]
							} else if rt, amb := insp.resolveExprType(val); rt != "" {
								if !amb {
									valTypes[idx] = rt
								} else if insp.lex.localTypes[rt] || insp.isExprLocalTypeShadowed(val) {
									valTypes[idx] = rt
									valTypeShadowed[idx] = true
								}
							}
						}
						if goIsHTTPClientLitWithTimeout(val, insp.pg.imports, insp.pkg.pkgVarHasHTTPTimeout, insp.lex.varHasHTTPTimeout) || goExprIsTimedTransportOrDialer(val, insp.pg.imports, insp.pkg.pkgVarHasHTTPTimeout, insp.lex.varHasHTTPTimeout) {
							valHasHTTPTimeout[idx] = true
						}
						if insp.isExprProvenIODiscard(val) {
							valIsDiscard[idx] = true
						}
					}
					for idx, nameID := range vs.Names {
						if nameID != nil && nameID.Name != "_" {
							if gd.Tok == token.VAR || gd.Tok == token.CONST {
								scope.declareVar(nameID.Name, curEnv, insp.lex)
							} else {
								clearRootStateEnv(curEnv, nameID.Name)
							}
							if specType != "" {
								insp.lex.varTypes[nameID.Name] = specType
								if specTypeShadowed {
									insp.lex.varTypeShadowed[nameID.Name] = true
								}
							}
							if idx < len(vs.Values) {
								applyCompositeLitState(curEnv, nameID.Name, vs.Values[idx])
								if specType == "" && valTypes[idx] != "" {
									insp.lex.varTypes[nameID.Name] = valTypes[idx]
									if valTypeShadowed[idx] {
										insp.lex.varTypeShadowed[nameID.Name] = true
									}
								}
								if valHasHTTPTimeout[idx] {
									insp.lex.varHasHTTPTimeout[nameID.Name] = true
								}
								if valIsDiscard[idx] {
									insp.lex.varIsDiscard[nameID.Name] = true
								}
							}
						}
					}
				}
			}

		case *ast.AssignStmt:
			sLine := insp.fset.Position(s.Pos()).Line
			// Check for `_ = fallibleCall(...)` or multi-return `a, _ := fallibleCall(...)` outside defer.
			if !inDefer && len(s.Rhs) == 1 && len(s.Lhs) >= 1 {
				var blankIdxs []int
				for idx, lhsExpr := range s.Lhs {
					if id, okI := goUnwrapParens(lhsExpr).(*ast.Ident); okI && id.Name == "_" {
						blankIdxs = append(blankIdxs, idx)
					}
				}
				if len(blankIdxs) > 0 {
					if call, okC := goUnwrapParens(s.Rhs[0]).(*ast.CallExpr); okC {
						sig := insp.resolveCallSigForDiscard(call)
						full, _ := goCallFullName(call)
						if full == "" {
							full = goNodeText(insp.fset, insp.src, call.Fun)
						}
						emitDiscard := false
						verifiedExact := false
						lastBlank := false
						for _, bi := range blankIdxs {
							if bi == len(s.Lhs)-1 {
								lastBlank = true
								break
							}
						}
						if sig.known {
							if len(s.Lhs) == len(sig.resultTypes) {
								for _, bi := range blankIdxs {
									if bi < len(sig.resultTypes) && sig.resultTypes[bi] == "error" {
										emitDiscard = true
										verifiedExact = sig.unambiguous
										break
									}
								}
							} else if sig.plausibleWrite && lastBlank {
								for _, rt := range sig.resultTypes {
									if rt == "error" {
										emitDiscard = true
										verifiedExact = false
										break
									}
								}
							}
						} else if sig.plausibleWrite && lastBlank {
							emitDiscard = true
							verifiedExact = false
						}
						if emitDiscard {
							_, callLeaf := goCallFullName(call)
							// Skip idiomatic Go best-effort cleanup inside an `if err != nil { ... }` branch
							// (e.g., `_ = l.file.Close()`, `_ = tx.Rollback()`, `_ = os.Remove(tmp)`).
							if insp.errCleanupDepth > 0 && goIsBestEffortCleanupCall(full, callLeaf) {
								emitDiscard = false
							}
						}
						if emitDiscard && insp.isGoInfallibleWriterCall(call) {
							// Skip writes to Go stdlib infallible writers (`hash.Hash`, `bytes.Buffer`, `strings.Builder`, `io.Discard`),
							// whose Write method is guaranteed by contract never to return a non-nil error.
							emitDiscard = false
						}
						if emitDiscard {
							insp.ff.DiscardedErrors = append(insp.ff.DiscardedErrors, wfDiscardedError{
								Kind:               "ignored_err",
								Call:               full,
								Line:               sLine,
								VerifiedExactError: verifiedExact,
							})
						}
					}
				}
			}

			// Evaluate LHS sub-expressions and RHS calls before shadowing/resetting/updating LHS object state.
			for _, lhs := range s.Lhs {
				insp.recordExprCalls(lhs, branchPath, inDefer, inLoop)
			}
			for _, rhs := range s.Rhs {
				isCleanupAssign := false
				if len(s.Lhs) == 1 {
					if id, okID := goUnwrapParens(s.Lhs[0]).(*ast.Ident); okID {
						lowName := strings.ToLower(id.Name)
						if strings.Contains(lowName, "cleanup") || strings.Contains(lowName, "teardown") || lowName == "closefn" || lowName == "rollback" {
							if _, okFL := goUnwrapParens(rhs).(*ast.FuncLit); okFL {
								isCleanupAssign = true
							}
						}
					}
				}
				if isCleanupAssign {
					insp.errCleanupDepth++
				}
				insp.recordExprCalls(rhs, branchPath, inDefer, inLoop)
				if isCleanupAssign {
					insp.errCleanupDepth--
				}
			}

			// Resolve RHS types BEFORE declaring/shadowing LHS idents (Go evaluates RHS before LHS binding).
			var rhsResolvedTypes []string
			var rhsTypeShadowed []bool
			var rhsHasHTTPTimeout []bool
			var rhsIsDiscard []bool
			if len(s.Rhs) == 1 && len(s.Lhs) > 1 {
				if call, okC := goUnwrapParens(s.Rhs[0]).(*ast.CallExpr); okC {
					resTypes := insp.resolveCallResultsRec(call)
					if len(resTypes) == len(s.Lhs) {
						rhsResolvedTypes = resTypes
					}
				}
			} else if len(s.Rhs) == len(s.Lhs) {
				rhsResolvedTypes = make([]string, len(s.Rhs))
				rhsTypeShadowed = make([]bool, len(s.Rhs))
				rhsHasHTTPTimeout = make([]bool, len(s.Rhs))
				rhsIsDiscard = make([]bool, len(s.Rhs))
				for idx, rhs := range s.Rhs {
					if tn := goCompositeLitTypeName(rhs); tn != "" {
						rhsResolvedTypes[idx] = tn
						rhsTypeShadowed[idx] = insp.lex.localTypes[tn]
					} else if rt, amb := insp.resolveExprType(rhs); rt != "" {
						if !amb {
							rhsResolvedTypes[idx] = rt
						} else if insp.lex.localTypes[rt] || insp.isExprLocalTypeShadowed(rhs) {
							rhsResolvedTypes[idx] = rt
							rhsTypeShadowed[idx] = true
						}
					}
					if goIsHTTPClientLitWithTimeout(rhs, insp.pg.imports, insp.pkg.pkgVarHasHTTPTimeout, insp.lex.varHasHTTPTimeout) || goExprIsTimedTransportOrDialer(rhs, insp.pg.imports, insp.pkg.pkgVarHasHTTPTimeout, insp.lex.varHasHTTPTimeout) {
						rhsHasHTTPTimeout[idx] = true
					}
					if insp.isExprProvenIODiscard(rhs) {
						rhsIsDiscard[idx] = true
					}
				}
			}

			// Track newly declared/shadowed bindings in the current lexical block.
			if s.Tok == token.DEFINE {
				for _, lhs := range s.Lhs {
					if id, okI := goUnwrapParens(lhs).(*ast.Ident); okI && id.Name != "_" {
						scope.declareVar(id.Name, curEnv, insp.lex)
					}
				}
			}

			// Check status/state field assignments (`order.Status = StatusPaid`), whole-object reassignments, or RMW mutations.
			for idx, lhs := range s.Lhs {
				switch lv := goUnwrapParens(lhs).(type) {
				case *ast.SelectorExpr:
					fName := lv.Sel.Name
					lowField := strings.ToLower(fName)
					if fName == "Timeout" {
						if id, okID := goUnwrapParens(lv.X).(*ast.Ident); okID && isGoHTTPClientTypeName(insp.lex.varTypes[id.Name], insp.pg.imports) {
							insp.lex.varHasHTTPTimeout[id.Name] = true
						}
					}
					if isStatusFieldName(fName) && idx < len(s.Rhs) {
						toVal, isDyn := goStatusValueString(s.Rhs[idx])
						ent, entHeuristic := insp.inferEntityFromExpr(lv.X, insp.ff.Receiver)
						targetKey := goStatusSelectorTargetKey(insp.fset, insp.src, lv)
						fromState := ""
						if targetKey != "" {
							fromState = curEnv[targetKey]
						}
						guarded := localGuard != ""
						gSummary := localGuard
						insp.mutatedStateBeforeCall = true
						insp.ff.StatusMutations = append(insp.ff.StatusMutations, wfStatusMutation{
							Entity:          ent,
							FieldName:       fName,
							FromState:       fromState,
							ToState:         toVal,
							IsDynamicTo:     isDyn,
							EntityHeuristic: entHeuristic,
							Line:            sLine,
							Guarded:         guarded,
							GuardExpr:       gSummary,
						})
						insp.st.transitions = append(insp.st.transitions, wfTransitionFact{
							Entity:          ent,
							FieldName:       fName,
							FromState:       fromState,
							ToState:         toVal,
							IsDynamicTo:     isDyn,
							EntityHeuristic: entHeuristic,
							FuncKey:         insp.ff.Key,
							TriggerSymbol:   insp.ff.Name,
							GuardSummary:    gSummary,
							Module:          insp.ff.Module,
							Path:            insp.ff.Path,
							Line:            sLine,
							Lang:            "go",
							Guarded:         guarded,
							FromGoAST:       true,
						})
						if targetKey != "" {
							if toVal != "" && !isDyn {
								curEnv[targetKey] = toVal
							} else {
								delete(curEnv, targetKey)
							}
						}
					} else if objKey := goTargetObjectKey(insp.fset, insp.src, lv); objKey != "" {
						clearObjectStateEnv(curEnv, objKey)
						if idx < len(s.Rhs) {
							applyCompositeLitState(curEnv, objKey, s.Rhs[idx])
						}
					}
					if insp.seenReadLine > 0 && wfRMWFieldTokens[lowField] {
						insp.rmwCandidate = &wfRMWSite{Target: fName, Line: sLine}
					}
				case *ast.Ident:
					if lv.Name != "" && lv.Name != "_" {
						clearRootStateEnv(curEnv, lv.Name)
						if idx < len(s.Rhs) {
							applyCompositeLitState(curEnv, lv.Name, s.Rhs[idx])
						}
						if idx < len(rhsResolvedTypes) && rhsResolvedTypes[idx] != "" {
							insp.lex.varTypes[lv.Name] = strings.TrimPrefix(rhsResolvedTypes[idx], "*")
							if idx < len(rhsTypeShadowed) && rhsTypeShadowed[idx] {
								insp.lex.varTypeShadowed[lv.Name] = true
							} else {
								delete(insp.lex.varTypeShadowed, lv.Name)
							}
						} else if s.Tok == token.ASSIGN && idx < len(s.Rhs) && !isGoNilIdent(s.Rhs[idx]) {
							delete(insp.lex.varTypes, lv.Name)
							delete(insp.lex.varTypeShadowed, lv.Name)
							delete(insp.lex.varHasHTTPTimeout, lv.Name)
						}
						if idx < len(rhsHasHTTPTimeout) && rhsHasHTTPTimeout[idx] {
							insp.lex.varHasHTTPTimeout[lv.Name] = true
						}
						if idx < len(rhsIsDiscard) && rhsIsDiscard[idx] {
							insp.lex.varIsDiscard[lv.Name] = true
						} else {
							delete(insp.lex.varIsDiscard, lv.Name)
						}
					}
				case *ast.StarExpr:
					if objKey := goTargetObjectKey(insp.fset, insp.src, lv.X); objKey != "" {
						clearObjectStateEnv(curEnv, objKey)
					}
				}
			}

		case *ast.IncDecStmt:
			insp.recordExprCalls(s.X, branchPath, inDefer, inLoop)
			if sel, okS := s.X.(*ast.SelectorExpr); okS && insp.seenReadLine > 0 {
				lowField := strings.ToLower(sel.Sel.Name)
				if wfRMWFieldTokens[lowField] {
					insp.rmwCandidate = &wfRMWSite{Target: sel.Sel.Name, Line: insp.fset.Position(s.Pos()).Line}
				}
			}

		case *ast.ExprStmt:
			insp.recordExprCalls(s.X, branchPath, inDefer, inLoop)

		case *ast.ReturnStmt:
			for _, r := range s.Results {
				insp.recordExprCalls(r, branchPath, inDefer, inLoop)
				if id, okI := r.(*ast.Ident); okI && id.Name == "err" {
					insp.ff.HasErrorProp = true
				} else if _, okC := r.(*ast.CallExpr); okC && insp.ff.ReturnsError {
					insp.ff.HasErrorProp = true
				}
			}

		case *ast.SendStmt:
			sLine := insp.fset.Position(s.Pos()).Line
			insp.ff.HasAsyncBoundary = true
			insp.st.asyncBoundaryCount++
			sOrder := 0
			if !inDefer {
				sOrder = insp.allocOrder()
			}
			insp.ff.AsyncSites = append(insp.ff.AsyncSites, wfCallSite{FuncKey: insp.ff.Key, Name: "chan <-", Line: sLine, Order: sOrder, BranchPath: cloneBranchPath(branchPath)})
			insp.recordExprCalls(s.Chan, branchPath, inDefer, inLoop)
			insp.recordExprCalls(s.Value, branchPath, inDefer, inLoop)

		case *ast.GoStmt:
			sLine := insp.fset.Position(s.Pos()).Line
			insp.ff.HasAsyncBoundary = true
			insp.st.asyncBoundaryCount++
			goLabel := "go func"
			if s.Call != nil {
				if gFull, _ := goCallFullName(s.Call); gFull != "" {
					goLabel = "go " + gFull
				}
			}
			gOrder := 0
			if !inDefer {
				gOrder = insp.allocOrder()
			}
			insp.ff.AsyncSites = append(insp.ff.AsyncSites, wfCallSite{FuncKey: insp.ff.Key, Name: goLabel, Line: sLine, Order: gOrder, BranchPath: cloneBranchPath(branchPath)})
			if s.Call != nil {
				scGid, scPath := insp.allocConditionalPath(branchPath, inLoop)
				insp.recordExprCalls(s.Call, scPath, inDefer, inLoop)
				insp.recordBranchEnd(scGid, 0, insp.allocOrder())
			}

		case *ast.LabeledStmt:
			if s.Stmt != nil {
				curEnv = insp.walkStmts([]ast.Stmt{s.Stmt}, localGuard, curEnv, branchPath, inDefer, inLoop, scope)
			}

		case *ast.BranchStmt:
			if s.Tok == token.GOTO {
				insp.ff.HasAmbiguousControlFlow = true
			}

		case *ast.IfStmt:
			ifScope := newGoBlockScope()
			if s.Init != nil {
				curEnv = insp.walkStmts([]ast.Stmt{s.Init}, localGuard, curEnv, branchPath, inDefer, inLoop, ifScope)
			}
			insp.recordExprCalls(s.Cond, branchPath, inDefer, inLoop)
			// Check `if err != nil { ... }` or `if fallibleCall(...) != nil`
			condText := goNodeText(insp.fset, insp.src, s.Cond)
			if strings.Contains(condText, "err != nil") || strings.Contains(condText, "err == nil") || goExprChecksFallibleNil(s.Cond) {
				insp.hasAnyErrorCheck = true
			}
			// Check status guard condition.
			condTargetKey, _, condSummary, hasStatusCond := insp.exprMentionsStatus(s.Cond)
			if hasStatusCond && insp.ff.StatusGuardExpr == "" {
				insp.ff.StatusGuardExpr = condSummary
			}

			gid := insp.st.allocBranchGroupID()
			thenExits := goBlockAlwaysReturns(s.Body)
			elseExits := goStmtAlwaysReturns(s.Else)

			thenEnv := applyStatusFactsToEnv(cloneStringMap(curEnv), evalStatusCond(insp.fset, insp.src, s.Cond, true))
			elseEnv := applyStatusFactsToEnv(cloneStringMap(curEnv), evalStatusCond(insp.fset, insp.src, s.Cond, false))

			thenGuard := localGuard
			if hasStatusCond {
				thenGuard = condSummary
			}
			thenStart := insp.allocOrder()
			thenPath := appendBranchFrame(branchPath, wfBranchFrame{
				GroupID:      gid,
				Arm:          0,
				ExitsEarly:   thenExits,
				InLoop:       inLoop,
				OwnerFuncKey: insp.ff.Key,
				StartOrder:   thenStart,
			})
			preDiscard := cloneBoolMap(insp.lex.varIsDiscard)
			thenDiscard := cloneBoolMap(preDiscard)
			if s.Body != nil {
				isErrBranch := goIsErrNotNilCond(s.Cond)
				if isErrBranch {
					insp.errCleanupDepth++
				}
				thenBlockScope := newGoBlockScope()
				thenEnv = insp.walkStmts(s.Body.List, thenGuard, thenEnv, thenPath, inDefer, inLoop, thenBlockScope)
				thenBlockScope.restoreTo(thenEnv, insp.lex)
				thenDiscard = cloneBoolMap(insp.lex.varIsDiscard)
				if isErrBranch {
					insp.errCleanupDepth--
				}
			}
			insp.recordBranchEnd(gid, 0, insp.allocOrder())

			setBoolMap(insp.lex.varIsDiscard, preDiscard)
			elseStart := insp.allocOrder()
			elsePath := appendBranchFrame(branchPath, wfBranchFrame{
				GroupID:      gid,
				Arm:          1,
				ExitsEarly:   elseExits,
				InLoop:       inLoop,
				OwnerFuncKey: insp.ff.Key,
				StartOrder:   elseStart,
			})
			if s.Else != nil {
				elseGuard := localGuard
				if hasStatusCond {
					elseGuard = condSummary
				}
				elseEnv = insp.walkStmts([]ast.Stmt{s.Else}, elseGuard, elseEnv, elsePath, inDefer, inLoop, ifScope)
			}
			elseDiscard := cloneBoolMap(insp.lex.varIsDiscard)
			insp.recordBranchEnd(gid, 1, insp.allocOrder())

			condMentionsInitShadow := condTargetKey != "" && ifScope.ownsKey(condTargetKey)
			switch {
			case thenExits && !elseExits:
				curEnv = elseEnv
				setBoolMap(insp.lex.varIsDiscard, elseDiscard)
				if hasStatusCond && !condMentionsInitShadow {
					localGuard = condSummary
				}
			case !thenExits && elseExits && s.Else != nil:
				curEnv = thenEnv
				setBoolMap(insp.lex.varIsDiscard, thenDiscard)
				if hasStatusCond && !condMentionsInitShadow {
					localGuard = condSummary
				}
			case thenExits && elseExits:
				curEnv = map[string]string{}
				setBoolMap(insp.lex.varIsDiscard, preDiscard)
			default:
				curEnv = intersectStringMaps(thenEnv, elseEnv)
				setBoolMap(insp.lex.varIsDiscard, intersectBoolMaps(thenDiscard, elseDiscard))
			}
			if thenExits && elseExits {
				ifScope.restoreTypesOnly(insp.lex)
			} else {
				ifScope.restoreTo(curEnv, insp.lex)
			}

		case *ast.SwitchStmt:
			swScope := newGoBlockScope()
			if s.Init != nil {
				curEnv = insp.walkStmts([]ast.Stmt{s.Init}, localGuard, curEnv, branchPath, inDefer, inLoop, swScope)
			}
			insp.recordExprCalls(s.Tag, branchPath, inDefer, inLoop)
			tagHasFallibleCall := goExprContainsFallibleCall(s.Tag)
			tagKey, _, tagSummary, hasStatusTag := insp.exprMentionsStatus(s.Tag)
			if hasStatusTag && insp.ff.StatusGuardExpr == "" {
				insp.ff.StatusGuardExpr = tagSummary
			}
			if s.Body != nil {
				nonDefaultCaseIdx := 0
				for _, item := range s.Body.List {
					cc, okCC := item.(*ast.CaseClause)
					if !okCC || len(cc.List) == 0 {
						continue
					}
					for exprIdx, expr := range cc.List {
						if tagHasFallibleCall && isGoNilIdent(expr) {
							insp.hasAnyErrorCheck = true
						}
						if nonDefaultCaseIdx == 0 && exprIdx == 0 {
							insp.recordExprCalls(expr, branchPath, inDefer, inLoop)
						} else if goExprContainsCall(expr) {
							scGid, scPath := insp.allocConditionalPath(branchPath, inLoop)
							insp.recordExprCalls(expr, scPath, inDefer, inLoop)
							insp.recordBranchEnd(scGid, 0, insp.allocOrder())
						} else {
							insp.recordExprCalls(expr, branchPath, inDefer, inLoop)
						}
					}
					nonDefaultCaseIdx++
				}
				gid := insp.st.allocBranchGroupID()
				hasDefault := false
				hasFallthroughIn := false
				var prevFallthroughEnv map[string]string
				var prevFallthroughDiscard map[string]bool
				var branchEnvs []map[string]string
				var branchDiscards []map[string]bool
				preDiscard := cloneBoolMap(insp.lex.varIsDiscard)
				armIdx := 0
				for _, item := range s.Body.List {
					cc, okCC := item.(*ast.CaseClause)
					if !okCC {
						continue
					}
					if len(cc.List) == 0 {
						hasDefault = true
					}
					caseExits := goStmtsAlwaysReturn(cc.Body)
					endsWithFallthrough := goStmtsEndWithFallthrough(cc.Body)
					caseStart := insp.allocOrder()
					casePath := appendBranchFrame(branchPath, wfBranchFrame{
						GroupID:      gid,
						Arm:          armIdx,
						ExitsEarly:   caseExits,
						InLoop:       inLoop,
						OwnerFuncKey: insp.ff.Key,
						StartOrder:   caseStart,
					})
					caseEnv := cloneStringMap(curEnv)
					caseGuard := localGuard
					if hasStatusTag {
						caseGuard = tagSummary
						if tagKey != "" {
							if len(cc.List) == 1 {
								if val := goLiteralOrConstStatusValue(cc.List[0]); val != "" {
									caseEnv[tagKey] = val
								} else {
									delete(caseEnv, tagKey)
								}
							} else {
								delete(caseEnv, tagKey)
							}
						}
					} else if len(cc.List) == 1 {
						if _, _, cs, okE := insp.exprMentionsStatus(cc.List[0]); okE {
							if insp.ff.StatusGuardExpr == "" {
								insp.ff.StatusGuardExpr = cs
							}
							caseGuard = cs
							caseEnv = applyStatusFactsToEnv(caseEnv, evalStatusCond(insp.fset, insp.src, cc.List[0], true))
						}
					}
					if hasFallthroughIn {
						caseEnv = intersectStringMaps(caseEnv, prevFallthroughEnv)
						setBoolMap(insp.lex.varIsDiscard, intersectBoolMaps(preDiscard, prevFallthroughDiscard))
					} else {
						setBoolMap(insp.lex.varIsDiscard, preDiscard)
					}
					caseScope := newGoBlockScope()
					outCaseEnv := insp.walkStmts(cc.Body, caseGuard, caseEnv, casePath, inDefer, inLoop, caseScope)
					caseScope.restoreTo(outCaseEnv, insp.lex)
					outCaseDiscard := cloneBoolMap(insp.lex.varIsDiscard)
					insp.recordBranchEnd(gid, armIdx, insp.allocOrder())
					if !caseExits && !endsWithFallthrough {
						branchEnvs = append(branchEnvs, outCaseEnv)
						branchDiscards = append(branchDiscards, outCaseDiscard)
					}
					if endsWithFallthrough {
						hasFallthroughIn = true
						prevFallthroughEnv = outCaseEnv
						prevFallthroughDiscard = outCaseDiscard
					} else {
						hasFallthroughIn = false
						prevFallthroughEnv = nil
						prevFallthroughDiscard = nil
						armIdx++
					}
				}
				if !hasDefault {
					branchEnvs = append(branchEnvs, cloneStringMap(curEnv))
					branchDiscards = append(branchDiscards, cloneBoolMap(preDiscard))
				}
				curEnv = intersectAllStringMaps(branchEnvs)
				if len(branchDiscards) > 0 {
					setBoolMap(insp.lex.varIsDiscard, intersectAllBoolMaps(branchDiscards))
				} else {
					setBoolMap(insp.lex.varIsDiscard, preDiscard)
				}
				if len(branchEnvs) == 0 {
					swScope.restoreTypesOnly(insp.lex)
				} else {
					swScope.restoreTo(curEnv, insp.lex)
				}
			} else {
				swScope.restoreTo(curEnv, insp.lex)
			}

		case *ast.TypeSwitchStmt:
			tsScope := newGoBlockScope()
			if s.Init != nil {
				curEnv = insp.walkStmts([]ast.Stmt{s.Init}, localGuard, curEnv, branchPath, inDefer, inLoop, tsScope)
			}
			if s.Assign != nil {
				curEnv = insp.walkStmts([]ast.Stmt{s.Assign}, localGuard, curEnv, branchPath, inDefer, inLoop, tsScope)
			}
			if s.Body != nil {
				gid := insp.st.allocBranchGroupID()
				hasDefault := false
				var branchEnvs []map[string]string
				var branchDiscards []map[string]bool
				preDiscard := cloneBoolMap(insp.lex.varIsDiscard)
				armIdx := 0
				for _, item := range s.Body.List {
					cc, okCC := item.(*ast.CaseClause)
					if !okCC {
						continue
					}
					if len(cc.List) == 0 {
						hasDefault = true
					}
					caseExits := goStmtsAlwaysReturn(cc.Body)
					caseStart := insp.allocOrder()
					casePath := appendBranchFrame(branchPath, wfBranchFrame{
						GroupID:      gid,
						Arm:          armIdx,
						ExitsEarly:   caseExits,
						InLoop:       inLoop,
						OwnerFuncKey: insp.ff.Key,
						StartOrder:   caseStart,
					})
					setBoolMap(insp.lex.varIsDiscard, preDiscard)
					caseScope := newGoBlockScope()
					outCaseEnv := insp.walkStmts(cc.Body, localGuard, cloneStringMap(curEnv), casePath, inDefer, inLoop, caseScope)
					caseScope.restoreTo(outCaseEnv, insp.lex)
					outCaseDiscard := cloneBoolMap(insp.lex.varIsDiscard)
					insp.recordBranchEnd(gid, armIdx, insp.allocOrder())
					if !caseExits {
						branchEnvs = append(branchEnvs, outCaseEnv)
						branchDiscards = append(branchDiscards, outCaseDiscard)
					}
					armIdx++
				}
				if !hasDefault {
					branchEnvs = append(branchEnvs, cloneStringMap(curEnv))
					branchDiscards = append(branchDiscards, cloneBoolMap(preDiscard))
				}
				curEnv = intersectAllStringMaps(branchEnvs)
				if len(branchDiscards) > 0 {
					setBoolMap(insp.lex.varIsDiscard, intersectAllBoolMaps(branchDiscards))
				} else {
					setBoolMap(insp.lex.varIsDiscard, preDiscard)
				}
				if len(branchEnvs) == 0 {
					tsScope.restoreTypesOnly(insp.lex)
				} else {
					tsScope.restoreTo(curEnv, insp.lex)
				}
			} else {
				tsScope.restoreTo(curEnv, insp.lex)
			}

		case *ast.SelectStmt:
			sLine := insp.fset.Position(s.Pos()).Line
			insp.ff.HasAsyncBoundary = true
			insp.st.asyncBoundaryCount++
			sOrder := 0
			if !inDefer {
				sOrder = insp.allocOrder()
			}
			insp.ff.AsyncSites = append(insp.ff.AsyncSites, wfCallSite{FuncKey: insp.ff.Key, Name: "select", Line: sLine, Order: sOrder, BranchPath: cloneBranchPath(branchPath)})
			if s.Body != nil {
				gid := insp.st.allocBranchGroupID()
				var branchEnvs []map[string]string
				var branchDiscards []map[string]bool
				preDiscard := cloneBoolMap(insp.lex.varIsDiscard)
				armIdx := 0
				for _, item := range s.Body.List {
					cc, okCC := item.(*ast.CommClause)
					if !okCC {
						continue
					}
					caseExits := goStmtsAlwaysReturn(cc.Body)
					caseStart := insp.allocOrder()
					casePath := appendBranchFrame(branchPath, wfBranchFrame{
						GroupID:      gid,
						Arm:          armIdx,
						ExitsEarly:   caseExits,
						InLoop:       inLoop,
						OwnerFuncKey: insp.ff.Key,
						StartOrder:   caseStart,
					})
					setBoolMap(insp.lex.varIsDiscard, preDiscard)
					commScope := newGoBlockScope()
					caseEnv := cloneStringMap(curEnv)
					if cc.Comm != nil {
						caseEnv = insp.walkStmts([]ast.Stmt{cc.Comm}, localGuard, caseEnv, casePath, inDefer, inLoop, commScope)
					}
					outCaseEnv := insp.walkStmts(cc.Body, localGuard, caseEnv, casePath, inDefer, inLoop, commScope)
					commScope.restoreTo(outCaseEnv, insp.lex)
					outCaseDiscard := cloneBoolMap(insp.lex.varIsDiscard)
					insp.recordBranchEnd(gid, armIdx, insp.allocOrder())
					if !caseExits {
						branchEnvs = append(branchEnvs, outCaseEnv)
						branchDiscards = append(branchDiscards, outCaseDiscard)
					}
					armIdx++
				}
				curEnv = intersectAllStringMaps(branchEnvs)
				if len(branchDiscards) > 0 {
					setBoolMap(insp.lex.varIsDiscard, intersectAllBoolMaps(branchDiscards))
				} else {
					setBoolMap(insp.lex.varIsDiscard, preDiscard)
				}
			}

		case *ast.BlockStmt:
			childScope := newGoBlockScope()
			curEnv = insp.walkStmts(s.List, localGuard, curEnv, branchPath, inDefer, inLoop, childScope)
			childScope.restoreTo(curEnv, insp.lex)

		case *ast.ForStmt:
			forScope := newGoBlockScope()
			if s.Init != nil {
				curEnv = insp.walkStmts([]ast.Stmt{s.Init}, localGuard, curEnv, branchPath, inDefer, inLoop, forScope)
			}
			loopEnv := cloneStringMap(curEnv)
			preDiscard := cloneBoolMap(insp.lex.varIsDiscard)
			for _, pref := range goFindMutatedObjectPrefixes(insp.fset, insp.src, s.Body) {
				clearObjectStateEnv(loopEnv, pref)
				delete(insp.lex.varIsDiscard, pref)
			}
			for _, addrName := range goFindAddrTakenIdents(s.Body) {
				delete(insp.lex.varIsDiscard, addrName)
			}
			for _, addrName := range goFindAddrTakenIdents(s.Cond) {
				delete(insp.lex.varIsDiscard, addrName)
			}
			if s.Post != nil {
				for _, pref := range goFindMutatedObjectPrefixes(insp.fset, insp.src, &ast.BlockStmt{List: []ast.Stmt{s.Post}}) {
					clearObjectStateEnv(loopEnv, pref)
					delete(insp.lex.varIsDiscard, pref)
				}
				for _, addrName := range goFindAddrTakenIdents(s.Post) {
					delete(insp.lex.varIsDiscard, addrName)
				}
			}
			if s.Cond != nil {
				insp.recordExprCalls(s.Cond, branchPath, inDefer, true)
			}
			if s.Body != nil {
				bodyScope := newGoBlockScope()
				loopEnv = insp.walkStmts(s.Body.List, localGuard, loopEnv, branchPath, inDefer, true, bodyScope)
				bodyScope.restoreTo(loopEnv, insp.lex)
			}
			if s.Post != nil {
				switch goLoopBodyReachesPost(s.Body) {
				case goLoopPostReachable:
					loopEnv = insp.walkStmts([]ast.Stmt{s.Post}, localGuard, loopEnv, branchPath, inDefer, true, forScope)
				case goLoopPostConditional:
					postGID, postPath := insp.allocConditionalPath(branchPath, true)
					loopEnv = insp.walkStmts([]ast.Stmt{s.Post}, localGuard, loopEnv, postPath, inDefer, true, forScope)
					insp.recordBranchEnd(postGID, 0, insp.allocOrder())
				case goLoopPostUnreachable:
				}
			}
			curEnv = intersectStringMaps(curEnv, loopEnv)
			setBoolMap(insp.lex.varIsDiscard, intersectBoolMaps(preDiscard, insp.lex.varIsDiscard))
			forScope.restoreTo(curEnv, insp.lex)

		case *ast.RangeStmt:
			insp.recordExprCalls(s.X, branchPath, inDefer, inLoop)
			if s.Tok != token.DEFINE {
				insp.recordExprCalls(s.Key, branchPath, inDefer, inLoop)
				insp.recordExprCalls(s.Value, branchPath, inDefer, inLoop)
			}
			rangeScope := newGoBlockScope()
			loopEnv := cloneStringMap(curEnv)
			preDiscard := cloneBoolMap(insp.lex.varIsDiscard)
			if s.Tok == token.DEFINE {
				var rangeElemType string
				if xt, amb := insp.resolveExprType(s.X); !amb && strings.HasPrefix(xt, "[]") {
					rangeElemType = strings.TrimPrefix(strings.TrimPrefix(xt, "[]"), "*")
				}
				if id, okI := s.Key.(*ast.Ident); okI && id.Name != "_" {
					rangeScope.declareVar(id.Name, loopEnv, insp.lex)
				}
				if id, okI := s.Value.(*ast.Ident); okI && id.Name != "_" {
					rangeScope.declareVar(id.Name, loopEnv, insp.lex)
					if rangeElemType != "" {
						insp.lex.varTypes[id.Name] = rangeElemType
					}
				}
			} else {
				if id, okI := s.Key.(*ast.Ident); okI && id.Name != "_" {
					clearRootStateEnv(loopEnv, id.Name)
					delete(insp.lex.varIsDiscard, id.Name)
				}
				if id, okI := s.Value.(*ast.Ident); okI && id.Name != "_" {
					clearRootStateEnv(loopEnv, id.Name)
					delete(insp.lex.varIsDiscard, id.Name)
				}
			}
			for _, pref := range goFindMutatedObjectPrefixes(insp.fset, insp.src, s.Body) {
				clearObjectStateEnv(loopEnv, pref)
				delete(insp.lex.varIsDiscard, pref)
			}
			for _, addrName := range goFindAddrTakenIdents(s.Body) {
				delete(insp.lex.varIsDiscard, addrName)
			}
			if s.Body != nil {
				bodyScope := newGoBlockScope()
				loopEnv = insp.walkStmts(s.Body.List, localGuard, loopEnv, branchPath, inDefer, true, bodyScope)
				bodyScope.restoreTo(loopEnv, insp.lex)
			}
			curEnv = intersectStringMaps(curEnv, loopEnv)
			setBoolMap(insp.lex.varIsDiscard, intersectBoolMaps(preDiscard, insp.lex.varIsDiscard))
			rangeScope.restoreTo(curEnv, insp.lex)
		}
	}
	return curEnv
}

func (insp *goBodyInspector) recordGoGORMCallMutation(call *ast.CallExpr, full, leaf string, cLine int) {
	if call == nil {
		return
	}
	lowFull := strings.ToLower(full)
	lowLeaf := strings.ToLower(leaf)
	if lowLeaf == "callback" && strings.Contains(lowFull, ".") {
		insp.ff.HasORMHook = true
		insp.ff.HasDynamicStateMutation = true
		insp.ff.addBoundaryTag("orm_hook")
		insp.st.markModuleFlag(&insp.st.moduleHasORMHook, insp.ff.Module)
		return
	}
	if lowLeaf == "update" || lowLeaf == "updatecolumn" {
		if len(call.Args) >= 2 {
			if bl, okB := goUnwrapParens(call.Args[0]).(*ast.BasicLit); okB && bl.Kind == token.STRING {
				col := strings.Trim(bl.Value, `"'`+"`")
				if isStatusFieldName(col) {
					toVal, isDyn := goStatusValueString(call.Args[1])
					ent := insp.ff.Receiver
					entHeur := true
					if ent == "" {
						ent = inferGoGORMModelEntity(call)
					}
					if isDyn {
						insp.ff.HasDynamicStateMutation = true
					}
					insp.mutatedStateBeforeCall = true
					insp.ff.StatusMutations = append(insp.ff.StatusMutations, wfStatusMutation{
						Entity: ent, FieldName: col, ToState: toVal, IsDynamicTo: isDyn, EntityHeuristic: entHeur, Line: cLine,
					})
					insp.st.transitions = append(insp.st.transitions, wfTransitionFact{
						Entity: ent, FieldName: col, ToState: toVal, IsDynamicTo: isDyn, EntityHeuristic: entHeur,
						FuncKey: insp.ff.Key, TriggerSymbol: insp.ff.Name, Module: insp.ff.Module,
						Path: insp.ff.Path, Line: cLine, Lang: "go", FromGoAST: true,
					})
				}
			}
		}
		return
	}
	if lowLeaf == "updates" || lowLeaf == "updatecolumns" {
		if len(call.Args) >= 1 {
			arg0 := goUnwrapParens(call.Args[0])
			if u, ok := arg0.(*ast.UnaryExpr); ok && u.Op == token.AND {
				arg0 = goUnwrapParens(u.X)
			}
			cl, okCL := arg0.(*ast.CompositeLit)
			if okCL {
				if _, isMap := cl.Type.(*ast.MapType); isMap {
					ent := insp.ff.Receiver
					if ent == "" {
						ent = inferGoGORMModelEntity(call)
					}
					for _, elt := range cl.Elts {
						kv, okKV := elt.(*ast.KeyValueExpr)
						if !okKV {
							continue
						}
						bl, okB := goUnwrapParens(kv.Key).(*ast.BasicLit)
						if !okB || bl.Kind != token.STRING {
							continue
						}
						col := strings.Trim(bl.Value, `"'`+"`")
						if !isStatusFieldName(col) {
							continue
						}
						toVal, isDyn := goStatusValueString(kv.Value)
						if isDyn {
							insp.ff.HasDynamicStateMutation = true
						}
						insp.mutatedStateBeforeCall = true
						insp.ff.StatusMutations = append(insp.ff.StatusMutations, wfStatusMutation{
							Entity: ent, FieldName: col, ToState: toVal, IsDynamicTo: isDyn, EntityHeuristic: true, Line: cLine,
						})
						insp.st.transitions = append(insp.st.transitions, wfTransitionFact{
							Entity: ent, FieldName: col, ToState: toVal, IsDynamicTo: isDyn, EntityHeuristic: true,
							FuncKey: insp.ff.Key, TriggerSymbol: insp.ff.Name, Module: insp.ff.Module,
							Path: insp.ff.Path, Line: cLine, Lang: "go", FromGoAST: true,
						})
					}
				}
			} else {
				// Dynamic updates map/struct variable (`db.Model(&order).Updates(patch)`).
				insp.ff.HasORMHook = true
				insp.ff.HasDynamicStateMutation = true
				insp.ff.addBoundaryTag("orm_hook")
			}
		}
	}
}

func inferGoGORMModelEntity(call *ast.CallExpr) string {
	cur := ast.Expr(call)
	for cur != nil {
		c, ok := goUnwrapParens(cur).(*ast.CallExpr)
		if !ok {
			return ""
		}
		sel, okSel := goUnwrapParens(c.Fun).(*ast.SelectorExpr)
		if !okSel || sel.Sel == nil {
			return ""
		}
		if strings.EqualFold(sel.Sel.Name, "Model") && len(c.Args) > 0 {
			arg := goUnwrapParens(c.Args[0])
			if u, okU := arg.(*ast.UnaryExpr); okU && u.Op == token.AND {
				arg = goUnwrapParens(u.X)
			}
			if cl, okCL := arg.(*ast.CompositeLit); okCL {
				return strings.TrimPrefix(exprTypeString(cl.Type), "*")
			}
			if id, okID := arg.(*ast.Ident); okID {
				return strings.Title(id.Name)
			}
		}
		cur = sel.X
	}
	return ""
}
