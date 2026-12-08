package intel

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
)

// -----------------------------------------------------------------------------
// Go AST Extraction
// -----------------------------------------------------------------------------

func (st *wfWorkspaceState) extractGoWorkflowFacts(relPath string, data []byte, fileStale bool) {
	fset := token.NewFileSet()
	src := string(data)
	astFile, err := parser.ParseFile(fset, relPath, src, parser.ParseComments)
	if err != nil {
		st.coverageIncomplete = true
		return
	}
	modDir := moduleDirForPath(relPath)

	// 1. Structs, interfaces, type aliases, and const enum groups.
	enumByType := map[string]*wfEnumFact{}
	ensureEnumForType := func(typeName string, line int) *wfEnumFact {
		clean := strings.TrimPrefix(strings.TrimSpace(typeName), "*")
		if clean == "" {
			return nil
		}
		if ef, ok := enumByType[clean]; ok {
			return ef
		}
		low := strings.ToLower(clean)
		if strings.Contains(low, "status") || strings.Contains(low, "state") {
			ef := &wfEnumFact{
				Name:         clean,
				Module:       modDir,
				Path:         relPath,
				Line:         line,
				Lang:         "go",
				StateAliases: map[string]string{},
				FromGoAST:    true,
			}
			enumByType[clean] = ef
			return ef
		}
		return nil
	}
	for _, decl := range astFile.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		switch gen.Tok {
		case token.TYPE:
			for _, spec := range gen.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok || ts.Name == nil {
					continue
				}
				typeName := ts.Name.Name
				line := fset.Position(ts.Pos()).Line
				switch t := ts.Type.(type) {
				case *ast.InterfaceType:
					st.interfaceTypes[typeName] = true
				case *ast.StructType:
					if t.Fields == nil {
						continue
					}
					var fields []string
					var statusFields []string
					fieldTypes := map[string]string{}
					for _, f := range t.Fields.List {
						ft := exprTypeString(f.Type)
						for _, fn := range f.Names {
							if fn == nil || fn.Name == "" {
								continue
							}
							fields = append(fields, fn.Name)
							fieldTypes[fn.Name] = ft
							if isStatusFieldName(fn.Name) {
								statusFields = append(statusFields, fn.Name)
							}
						}
					}
					if isBusinessEntityTypeName(typeName, fields, statusFields) {
						st.entities = append(st.entities, &wfEntityFact{
							Name:         typeName,
							Module:       modDir,
							Path:         relPath,
							Line:         line,
							Lang:         "go",
							Fields:       fields,
							StatusFields: statusFields,
							FieldTypes:   fieldTypes,
							FromGoAST:    true,
						})
					}
				case *ast.Ident:
					ensureEnumForType(typeName, line)
				}
			}

		case token.CONST:
			// Group const declarations by explicit type or shared status/state/lifecycle tokens.
			var lastType string
			untypedGroup := &wfEnumFact{
				Name:         "Status",
				Module:       modDir,
				Path:         relPath,
				Line:         fset.Position(gen.Pos()).Line,
				Lang:         "go",
				StateAliases: map[string]string{},
				FromGoAST:    true,
			}
			lifecycleHits := 0
			for _, spec := range gen.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				if vs.Type != nil {
					lastType = exprTypeString(vs.Type)
				}
				for idx, id := range vs.Names {
					if id == nil || id.Name == "_" || id.Name == "" {
						continue
					}
					valLit := ""
					if idx < len(vs.Values) {
						if bl, okB := vs.Values[idx].(*ast.BasicLit); okB && bl.Kind == token.STRING {
							valLit = strings.Trim(bl.Value, `"'`+"`")
						}
					}
					if lastType != "" {
						if ef := ensureEnumForType(lastType, fset.Position(vs.Pos()).Line); ef != nil {
							ef.States = append(ef.States, id.Name)
							ef.StateAliases[strings.ToLower(id.Name)] = id.Name
							if canon := canonicalStateToken(id.Name); canon != "" {
								ef.StateAliases[canon] = id.Name
							}
							if valLit != "" {
								ef.StateAliases[strings.ToLower(valLit)] = id.Name
							}
							continue
						}
					}
					lowName := strings.ToLower(id.Name)
					isStateName := strings.HasPrefix(lowName, "status") || strings.HasPrefix(lowName, "state") ||
						strings.Contains(lowName, "status") || strings.Contains(lowName, "state")
					if isStateName || isLifecycleConstToken(lowName) || isLifecycleConstToken(strings.ToLower(valLit)) {
						if isStateName {
							lifecycleHits += 2
						} else {
							lifecycleHits++
						}
						untypedGroup.States = append(untypedGroup.States, id.Name)
						untypedGroup.StateAliases[lowName] = id.Name
						if canon := canonicalStateToken(id.Name); canon != "" {
							untypedGroup.StateAliases[canon] = id.Name
						}
						if valLit != "" {
							untypedGroup.StateAliases[strings.ToLower(valLit)] = id.Name
						}
					}
				}
			}
			if len(untypedGroup.States) >= 3 && lifecycleHits >= 3 {
				st.enums = append(st.enums, untypedGroup)
			}
		}
	}
	for _, ef := range enumByType {
		if len(ef.States) >= 2 {
			st.enums = append(st.enums, ef)
		}
	}

	// 2. Inspect functions & methods.
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	for _, decl := range astFile.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil || fn.Name == nil {
			continue
		}
		fnName := fn.Name.Name
		recvType := goReceiverTypeName(fn)
		symName := fnName
		if recvType != "" {
			symName = fmt.Sprintf("(*%s).%s", recvType, fnName)
		}
		startLine := fset.Position(fn.Pos()).Line
		endLine := fset.Position(fn.End()).Line
		fnBodyText := extractLineRange(lines, startLine, endLine)

		ff := &wfFuncFact{
			Key:                 "func:" + relPath + ":" + symName,
			Name:                fnName,
			Receiver:            recvType,
			Module:              modDir,
			Path:                relPath,
			Line:                startLine,
			EndLine:             endLine,
			Lang:                "go",
			IsExported:          ast.IsExported(fnName),
			IsConstructor:       isConstructorFuncName(fnName),
			IsGetter:            isReadOnlyGetterName(fnName),
			IsHTTPHandler:       isHTTPHandlerSignature(fn),
			ReturnsError:        goFuncReturnsError(fn),
			HasTxBoundary:       isTxKeywordText(fnBodyText),
			HasRollbackOrComp:   isRollbackOrCompKeywordText(fnBodyText),
			HasIdempotencyGuard: isIdempotencyKeywordText(fnBodyText),
			HasLockOrCAS:        isLockOrCASKeywordText(fnBodyText),
			HasTimeout:          isTimeoutKeywordText(fnBodyText),
			HasRetryOrRecovery:  isRetryRecoveryKeywordText(fnBodyText),
			FromGoAST:           true,
			Stale:               fileStale,
		}

		// Record parameter types & names to detect injected interfaces/callbacks.
		paramNames := map[string]bool{}
		paramTypes := map[string]string{}
		if fn.Type != nil && fn.Type.Params != nil {
			for _, f := range fn.Type.Params.List {
				pt := strings.TrimPrefix(exprTypeString(f.Type), "*")
				for _, pn := range f.Names {
					if pn != nil && pn.Name != "" && pn.Name != "_" {
						paramNames[pn.Name] = true
						paramTypes[pn.Name] = pt
					}
				}
			}
		}

		// Inspect AST body in statement order for guards, mutations, calls, discards, RMW.
		st.inspectGoFuncBody(fset, fn, ff, paramNames, paramTypes, src)

		// Only override getter flag if function executes actual mutations or storage/POST writes.
		clearGetterFlagIfMutating(ff)

		st.funcsByKey[ff.Key] = ff
		st.funcsByName[fnName] = append(st.funcsByName[fnName], ff)
		modKey := modDir + "::" + fnName
		st.funcsByModuleName[modKey] = append(st.funcsByModuleName[modKey], ff)
	}
}

func goReceiverTypeName(fn *ast.FuncDecl) string {
	if fn == nil || fn.Recv == nil || len(fn.Recv.List) == 0 {
		return ""
	}
	t := fn.Recv.List[0].Type
	if star, ok := t.(*ast.StarExpr); ok {
		t = star.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func goFuncReturnsError(fn *ast.FuncDecl) bool {
	if fn == nil || fn.Type == nil || fn.Type.Results == nil {
		return false
	}
	for _, r := range fn.Type.Results.List {
		if exprTypeString(r.Type) == "error" {
			return true
		}
	}
	return false
}

func extractLineRange(lines []string, startLine, endLine int) string {
	if startLine < 1 {
		startLine = 1
	}
	if endLine > len(lines) {
		endLine = len(lines)
	}
	if startLine > endLine || startLine > len(lines) {
		return ""
	}
	return strings.Join(lines[startLine-1:endLine], "\n")
}

func goCallFullName(call *ast.CallExpr) (full string, leaf string) {
	if call == nil {
		return "", ""
	}
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		return fn.Name, fn.Name
	case *ast.SelectorExpr:
		leaf = fn.Sel.Name
		left := exprTypeString(fn.X)
		if left == "" {
			return leaf, leaf
		}
		return left + "." + leaf, leaf
	default:
		return "", ""
	}
}

func (st *wfWorkspaceState) inspectGoFuncBody(
	fset *token.FileSet,
	fn *ast.FuncDecl,
	ff *wfFuncFact,
	paramNames map[string]bool,
	paramTypes map[string]string,
	src string,
) {
	// Track variable types inferred from assignments (`order := ...` or params).
	varTypes := map[string]string{}
	for pn, pt := range paramTypes {
		if pt != "" {
			varTypes[pn] = pt
		}
	}

	hasAnyErrorCheck := false
	seenReadLine := 0
	var rmwCandidate *wfRMWSite
	mutatedStateBeforeCall := false
	rawCallsSeen := map[string]bool{}

	recordRawCall := func(full, leaf string, branchPath []wfBranchFrame, cLine int, cOrder int, inDefer bool) {
		if full == "" {
			return
		}
		if !rawCallsSeen[full] {
			rawCallsSeen[full] = true
			ff.RawCalls = append(ff.RawCalls, full)
		}
		if isOutboundHTTPClientCall(full, leaf) || isWriteSideEffectName(full, leaf) || isReadStoreCallName(full, leaf) {
			return
		}
		// Detect interface delegation or callback parameter calls.
		rootIdent := strings.Split(full, ".")[0]
		if !isStdHTTPOrCtxParam(rootIdent, paramTypes[rootIdent]) && (paramNames[full] || paramNames[rootIdent]) {
			if pt := paramTypes[rootIdent]; pt != "" && st.interfaceTypes[pt] {
				ff.HasInterfaceCall = true
			}
			if paramNames[full] {
				ff.HasUnresolvedCall = true
			}
		}
		if !isBenignOrHandledCall(full, leaf, paramNames) {
			if isStdHTTPOrCtxParam(rootIdent, paramTypes[rootIdent]) {
				return
			}
			ff.LocalCallees = append(ff.LocalCallees, full)
			if !inDefer {
				ff.LocalCalleeSites = append(ff.LocalCalleeSites, wfCalleeSite{
					RawName:    full,
					Line:       cLine,
					Order:      cOrder,
					BranchPath: cloneBranchPath(branchPath),
				})
			}
		}
	}

	inferEntityFromExpr := func(x ast.Expr, fallback string) string {
		x = goUnwrapParens(x)
		if star, okS := x.(*ast.StarExpr); okS {
			x = goUnwrapParens(star.X)
		}
		switch v := x.(type) {
		case *ast.Ident:
			if t := varTypes[v.Name]; t != "" {
				return t
			}
			if v.Name != "" && !strings.EqualFold(v.Name, "self") && !strings.EqualFold(v.Name, "this") {
				return strings.Title(v.Name)
			}
		case *ast.SelectorExpr:
			if t := varTypes[v.Sel.Name]; t != "" {
				return t
			}
			if v.Sel != nil && v.Sel.Name != "" {
				return strings.Title(v.Sel.Name)
			}
		}
		if fallback != "" {
			return fallback
		}
		return ff.Receiver
	}

	exprMentionsStatus := func(expr ast.Expr) (targetKey string, entity string, summary string, ok bool) {
		if expr == nil {
			return "", "", "", false
		}
		ast.Inspect(expr, func(n ast.Node) bool {
			if ok {
				return false
			}
			switch node := n.(type) {
			case *ast.SelectorExpr:
				if isStatusFieldName(node.Sel.Name) {
					ok = true
					entity = inferEntityFromExpr(node.X, "")
					targetKey = goStatusSelectorTargetKey(fset, src, node)
					summary = "status check on " + exprTypeString(node)
					return false
				}
			case *ast.CallExpr:
				full, leaf := goCallFullName(node)
				low := strings.ToLower(leaf)
				if strings.Contains(low, "transition") || strings.Contains(low, "can") && strings.Contains(low, "status") {
					ok = true
					summary = "guard " + full
					return false
				}
			}
			return true
		})
		return targetKey, entity, summary, ok
	}

	nextOrder := 0
	allocOrder := func() int {
		nextOrder++
		return nextOrder
	}
	type wfBranchKey struct {
		groupID int
		arm     int
	}
	branchEndOrder := map[wfBranchKey]int{}
	recordBranchEnd := func(gid, arm, endOrd int) {
		k := wfBranchKey{groupID: gid, arm: arm}
		if endOrd > branchEndOrder[k] {
			branchEndOrder[k] = endOrd
		}
	}

	var postStateFallibleCalls []wfCallSite
	var walkStmts func(stmts []ast.Stmt, activeGuard string, env map[string]string, branchPath []wfBranchFrame, inDefer bool, inLoop bool, scope *goBlockScope) map[string]string
	allocConditionalPath := func(branchPath []wfBranchFrame, inLoop bool) (int, []wfBranchFrame) {
		scGid := st.allocBranchGroupID()
		scStart := allocOrder()
		scPath := appendBranchFrame(branchPath, wfBranchFrame{
			GroupID:      scGid,
			Arm:          0,
			InLoop:       inLoop,
			Conditional:  true,
			OwnerFuncKey: ff.Key,
			StartOrder:   scStart,
		})
		return scGid, scPath
	}

	var recordExprCalls func(expr ast.Expr, branchPath []wfBranchFrame, inDefer bool, inLoop bool)
	recordExprCalls = func(expr ast.Expr, branchPath []wfBranchFrame, inDefer bool, inLoop bool) {
		if expr == nil {
			return
		}
		switch e := expr.(type) {
		case *ast.ParenExpr:
			recordExprCalls(e.X, branchPath, inDefer, inLoop)

		case *ast.BinaryExpr:
			if e.Op == token.LAND || e.Op == token.LOR {
				recordExprCalls(e.X, branchPath, inDefer, inLoop)
				if goExprContainsCall(e.Y) {
					scGid, scPath := allocConditionalPath(branchPath, inLoop)
					recordExprCalls(e.Y, scPath, inDefer, inLoop)
					recordBranchEnd(scGid, 0, allocOrder())
				} else {
					recordExprCalls(e.Y, branchPath, inDefer, inLoop)
				}
				return
			}
			recordExprCalls(e.X, branchPath, inDefer, inLoop)
			recordExprCalls(e.Y, branchPath, inDefer, inLoop)

		case *ast.UnaryExpr:
			recordExprCalls(e.X, branchPath, inDefer, inLoop)

		case *ast.SelectorExpr:
			recordExprCalls(e.X, branchPath, inDefer, inLoop)

		case *ast.IndexExpr:
			recordExprCalls(e.X, branchPath, inDefer, inLoop)
			recordExprCalls(e.Index, branchPath, inDefer, inLoop)

		case *ast.IndexListExpr:
			recordExprCalls(e.X, branchPath, inDefer, inLoop)
			for _, idx := range e.Indices {
				recordExprCalls(idx, branchPath, inDefer, inLoop)
			}

		case *ast.SliceExpr:
			recordExprCalls(e.X, branchPath, inDefer, inLoop)
			recordExprCalls(e.Low, branchPath, inDefer, inLoop)
			recordExprCalls(e.High, branchPath, inDefer, inLoop)
			recordExprCalls(e.Max, branchPath, inDefer, inLoop)

		case *ast.TypeAssertExpr:
			recordExprCalls(e.X, branchPath, inDefer, inLoop)

		case *ast.StarExpr:
			recordExprCalls(e.X, branchPath, inDefer, inLoop)

		case *ast.KeyValueExpr:
			recordExprCalls(e.Key, branchPath, inDefer, inLoop)
			recordExprCalls(e.Value, branchPath, inDefer, inLoop)

		case *ast.CompositeLit:
			for _, elt := range e.Elts {
				recordExprCalls(elt, branchPath, inDefer, inLoop)
			}
			tName := exprTypeString(e.Type)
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
				cLine := fset.Position(kv.Pos()).Line
				ent := tName
				if ent == "" {
					ent = ff.Receiver
				}
				mutatedStateBeforeCall = true
				ff.StatusMutations = append(ff.StatusMutations, wfStatusMutation{
					Entity:      ent,
					FieldName:   kIdent.Name,
					ToState:     toVal,
					IsDynamicTo: isDyn,
					Line:        cLine,
					Guarded:     true, // literal construction initializes a new value
				})
				st.transitions = append(st.transitions, wfTransitionFact{
					Entity:        ent,
					FieldName:     kIdent.Name,
					ToState:       toVal,
					IsDynamicTo:   isDyn,
					TriggerSymbol: ff.Name,
					GuardSummary:  "struct initialization",
					Module:        ff.Module,
					Path:          ff.Path,
					Line:          cLine,
					Lang:          "go",
					Guarded:       true,
					FromGoAST:     true,
				})
			}

		case *ast.FuncLit:
			if e.Body != nil {
				litScope := newGoBlockScope()
				declareFuncLitScopeVars(litScope, e.Type, varTypes)
				scGid, litPath := allocConditionalPath(branchPath, inLoop)
				walkStmts(e.Body.List, "", map[string]string{}, litPath, inDefer, inLoop, litScope)
				litScope.restoreTypesOnly(varTypes)
				recordBranchEnd(scGid, 0, allocOrder())
			}

		case *ast.CallExpr:
			// In Go, receiver/callee and arguments evaluate left-to-right BEFORE the call itself.
			if fl, okFL := goUnwrapParens(e.Fun).(*ast.FuncLit); okFL {
				for _, arg := range e.Args {
					recordExprCalls(arg, branchPath, inDefer, inLoop)
				}
				if fl.Body != nil {
					litScope := newGoBlockScope()
					declareFuncLitScopeVars(litScope, fl.Type, varTypes)
					walkStmts(fl.Body.List, "", map[string]string{}, branchPath, inDefer, inLoop, litScope)
					litScope.restoreTypesOnly(varTypes)
				}
				return
			}
			recordExprCalls(e.Fun, branchPath, inDefer, inLoop)
			for _, arg := range e.Args {
				recordExprCalls(arg, branchPath, inDefer, inLoop)
			}
			full, leaf := goCallFullName(e)
			if full == "" {
				return
			}
			cLine := fset.Position(e.Pos()).Line
			cOrder := 0
			if !inDefer {
				cOrder = allocOrder()
			}
			recordRawCall(full, leaf, branchPath, cLine, cOrder, inDefer)
			if !inDefer && isOutboundHTTPClientCall(full, leaf) {
				site := wfCallSite{FuncKey: ff.Key, Name: full, Line: cLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)}
				ff.OutboundHTTPCalls = append(ff.OutboundHTTPCalls, site)
				if mutatedStateBeforeCall {
					postStateFallibleCalls = append(postStateFallibleCalls, site)
				}
			}
			if !inDefer && isWriteSideEffectName(full, leaf) {
				site := wfCallSite{FuncKey: ff.Key, Name: full, Line: cLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)}
				ff.WriteCalls = append(ff.WriteCalls, site)
				if mutatedStateBeforeCall {
					postStateFallibleCalls = append(postStateFallibleCalls, site)
				}
			}
			if !inDefer && isReadStoreCallName(full, leaf) {
				ff.ReadCalls = append(ff.ReadCalls, wfCallSite{FuncKey: ff.Key, Name: full, Line: cLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
				if seenReadLine == 0 {
					seenReadLine = cLine
				}
			}
			// Detect http.HandleFunc("/route", handler) or mux.Post("/route", handler)
			lowLeaf := strings.ToLower(leaf)
			if (lowLeaf == "handlefunc" || lowLeaf == "handle" || lowLeaf == "post" || lowLeaf == "put" || lowLeaf == "patch") && len(e.Args) >= 1 {
				if bl, okB := e.Args[0].(*ast.BasicLit); okB && bl.Kind == token.STRING {
					route := strings.Trim(bl.Value, `"'`+"`")
					if strings.HasPrefix(route, "/") && len(e.Args) >= 2 {
						hFull, hLeaf := "", ""
						if id, okI := e.Args[1].(*ast.Ident); okI {
							hFull, hLeaf = id.Name, id.Name
						} else if sel, okS := e.Args[1].(*ast.SelectorExpr); okS {
							hLeaf = sel.Sel.Name
							hFull = exprTypeString(sel)
						}
						if hLeaf != "" {
							ff.LocalCallees = append(ff.LocalCallees, hFull)
							_ = hLeaf
						}
					}
				}
			}
		}
	}

	walkStmts = func(stmts []ast.Stmt, activeGuard string, env map[string]string, branchPath []wfBranchFrame, inDefer bool, inLoop bool, scope *goBlockScope) map[string]string {
		localGuard := activeGuard
		curEnv := cloneStringMap(env)
		for _, stmt := range stmts {
			switch s := stmt.(type) {
			case *ast.DeferStmt:
				if s.Call != nil {
					full, leaf := goCallFullName(s.Call)
					if isRollbackOrCompKeywordText(full) || isRollbackOrCompKeywordText(leaf) {
						ff.HasRollbackOrComp = true
					}
					if isLockOrCASKeywordText(full) {
						ff.HasLockOrCAS = true
					}
					recordExprCalls(s.Call, branchPath, true, inLoop)
				}

			case *ast.DeclStmt:
				if gd, okGD := s.Decl.(*ast.GenDecl); okGD {
					for _, sp := range gd.Specs {
						vs, okVS := sp.(*ast.ValueSpec)
						if !okVS {
							continue
						}
						for _, val := range vs.Values {
							recordExprCalls(val, branchPath, inDefer, inLoop)
						}
						specType := ""
						if vs.Type != nil {
							specType = strings.TrimPrefix(exprTypeString(vs.Type), "*")
						}
						for idx, nameID := range vs.Names {
							if nameID != nil && nameID.Name != "_" {
								if gd.Tok == token.VAR || gd.Tok == token.CONST {
									scope.declareVar(nameID.Name, curEnv, varTypes)
								} else {
									clearRootStateEnv(curEnv, nameID.Name)
								}
								if specType != "" {
									varTypes[nameID.Name] = specType
								}
								if idx < len(vs.Values) {
									applyCompositeLitState(curEnv, nameID.Name, vs.Values[idx])
									if specType == "" {
										if tn := goCompositeLitTypeName(vs.Values[idx]); tn != "" {
											varTypes[nameID.Name] = tn
										}
									}
								}
							}
						}
					}
				}

			case *ast.AssignStmt:
				sLine := fset.Position(s.Pos()).Line
				// Check for `_ = fallibleCall(...)` outside defer.
				if !inDefer && len(s.Rhs) == 1 && len(s.Lhs) >= 1 {
					if lastIdent, okI := s.Lhs[len(s.Lhs)-1].(*ast.Ident); okI && lastIdent.Name == "_" {
						if call, okC := s.Rhs[0].(*ast.CallExpr); okC {
							full, leaf := goCallFullName(call)
							if isWriteSideEffectName(full, leaf) || isOutboundHTTPClientCall(full, leaf) {
								ff.DiscardedErrors = append(ff.DiscardedErrors, wfDiscardedError{
									Kind: "ignored_err",
									Call: full,
									Line: sLine,
								})
							}
						}
					}
				}
				// Evaluate LHS sub-expressions and RHS calls before shadowing/resetting/updating LHS object state.
				for _, lhs := range s.Lhs {
					recordExprCalls(lhs, branchPath, inDefer, inLoop)
				}
				for _, rhs := range s.Rhs {
					recordExprCalls(rhs, branchPath, inDefer, inLoop)
				}
				// Track newly declared/shadowed bindings in the current lexical block.
				if s.Tok == token.DEFINE {
					for _, lhs := range s.Lhs {
						if id, okI := goUnwrapParens(lhs).(*ast.Ident); okI && id.Name != "_" {
							scope.declareVar(id.Name, curEnv, varTypes)
						}
					}
				}
				// Track variable type from RHS composite lit (`order := &Order{...}`).
				if len(s.Lhs) >= 1 && len(s.Rhs) == 1 {
					if id, okI := s.Lhs[0].(*ast.Ident); okI && id.Name != "_" {
						if tn := goCompositeLitTypeName(s.Rhs[0]); tn != "" {
							varTypes[id.Name] = tn
						}
					}
				}
				// Check status/state field assignments (`order.Status = StatusPaid`), whole-object reassignments, or RMW mutations.
				for idx, lhs := range s.Lhs {
					switch lv := goUnwrapParens(lhs).(type) {
					case *ast.SelectorExpr:
						fName := lv.Sel.Name
						lowField := strings.ToLower(fName)
						if isStatusFieldName(fName) && idx < len(s.Rhs) {
							toVal, isDyn := goStatusValueString(s.Rhs[idx])
							ent := inferEntityFromExpr(lv.X, ff.Receiver)
							targetKey := goStatusSelectorTargetKey(fset, src, lv)
							fromState := ""
							if targetKey != "" {
								fromState = curEnv[targetKey]
							}
							guarded := localGuard != ""
							gSummary := localGuard
							mutatedStateBeforeCall = true
							ff.StatusMutations = append(ff.StatusMutations, wfStatusMutation{
								Entity:      ent,
								FieldName:   fName,
								FromState:   fromState,
								ToState:     toVal,
								IsDynamicTo: isDyn,
								Line:        sLine,
								Guarded:     guarded,
								GuardExpr:   gSummary,
							})
							st.transitions = append(st.transitions, wfTransitionFact{
								Entity:        ent,
								FieldName:     fName,
								FromState:     fromState,
								ToState:       toVal,
								IsDynamicTo:   isDyn,
								TriggerSymbol: ff.Name,
								GuardSummary:  gSummary,
								Module:        ff.Module,
								Path:          ff.Path,
								Line:          sLine,
								Lang:          "go",
								Guarded:       guarded,
								FromGoAST:     true,
							})
							if targetKey != "" {
								if toVal != "" && !isDyn {
									curEnv[targetKey] = toVal
								} else {
									delete(curEnv, targetKey)
								}
							}
						} else if objKey := goTargetObjectKey(fset, src, lv); objKey != "" {
							clearObjectStateEnv(curEnv, objKey)
							if idx < len(s.Rhs) {
								applyCompositeLitState(curEnv, objKey, s.Rhs[idx])
							}
						}
						if seenReadLine > 0 && wfRMWFieldTokens[lowField] {
							rmwCandidate = &wfRMWSite{Target: fName, Line: sLine}
						}
					case *ast.Ident:
						if lv.Name != "" && lv.Name != "_" {
							clearRootStateEnv(curEnv, lv.Name)
							if idx < len(s.Rhs) {
								applyCompositeLitState(curEnv, lv.Name, s.Rhs[idx])
							}
						}
					case *ast.StarExpr:
						if objKey := goTargetObjectKey(fset, src, lv.X); objKey != "" {
							clearObjectStateEnv(curEnv, objKey)
						}
					}
				}

			case *ast.IncDecStmt:
				recordExprCalls(s.X, branchPath, inDefer, inLoop)
				if sel, okS := s.X.(*ast.SelectorExpr); okS && seenReadLine > 0 {
					lowField := strings.ToLower(sel.Sel.Name)
					if wfRMWFieldTokens[lowField] {
						rmwCandidate = &wfRMWSite{Target: sel.Sel.Name, Line: fset.Position(s.Pos()).Line}
					}
				}

			case *ast.ExprStmt:
				recordExprCalls(s.X, branchPath, inDefer, inLoop)

			case *ast.ReturnStmt:
				for _, r := range s.Results {
					recordExprCalls(r, branchPath, inDefer, inLoop)
					if id, okI := r.(*ast.Ident); okI && id.Name == "err" {
						ff.HasErrorProp = true
					} else if _, okC := r.(*ast.CallExpr); okC && ff.ReturnsError {
						ff.HasErrorProp = true
					}
				}

			case *ast.SendStmt:
				recordExprCalls(s.Chan, branchPath, inDefer, inLoop)
				recordExprCalls(s.Value, branchPath, inDefer, inLoop)

			case *ast.GoStmt:
				if s.Call != nil {
					scGid, scPath := allocConditionalPath(branchPath, inLoop)
					recordExprCalls(s.Call, scPath, inDefer, inLoop)
					recordBranchEnd(scGid, 0, allocOrder())
				}

			case *ast.LabeledStmt:
				if s.Stmt != nil {
					curEnv = walkStmts([]ast.Stmt{s.Stmt}, localGuard, curEnv, branchPath, inDefer, inLoop, scope)
				}

			case *ast.BranchStmt:
				if s.Tok == token.GOTO {
					ff.HasAmbiguousControlFlow = true
				}

			case *ast.IfStmt:
				ifScope := newGoBlockScope()
				if s.Init != nil {
					curEnv = walkStmts([]ast.Stmt{s.Init}, localGuard, curEnv, branchPath, inDefer, inLoop, ifScope)
				}
				recordExprCalls(s.Cond, branchPath, inDefer, inLoop)
				// Check `if err != nil { ... }` or `if fallibleCall(...) != nil`
				condText := goNodeText(fset, src, s.Cond)
				if strings.Contains(condText, "err != nil") || strings.Contains(condText, "err == nil") || goExprChecksFallibleNil(s.Cond) {
					hasAnyErrorCheck = true
				}
				// Check status guard condition.
				condTargetKey, _, condSummary, hasStatusCond := exprMentionsStatus(s.Cond)
				if hasStatusCond && ff.StatusGuardExpr == "" {
					ff.StatusGuardExpr = condSummary
				}

				gid := st.allocBranchGroupID()
				thenExits := goBlockAlwaysReturns(s.Body)
				elseExits := goStmtAlwaysReturns(s.Else)

				thenEnv := applyStatusFactsToEnv(cloneStringMap(curEnv), evalStatusCond(fset, src, s.Cond, true))
				elseEnv := applyStatusFactsToEnv(cloneStringMap(curEnv), evalStatusCond(fset, src, s.Cond, false))

				thenGuard := localGuard
				if hasStatusCond {
					thenGuard = condSummary
				}
				thenStart := allocOrder()
				thenPath := appendBranchFrame(branchPath, wfBranchFrame{
					GroupID:      gid,
					Arm:          0,
					ExitsEarly:   thenExits,
					InLoop:       inLoop,
					OwnerFuncKey: ff.Key,
					StartOrder:   thenStart,
				})
				if s.Body != nil {
					thenBlockScope := newGoBlockScope()
					thenEnv = walkStmts(s.Body.List, thenGuard, thenEnv, thenPath, inDefer, inLoop, thenBlockScope)
					thenBlockScope.restoreTo(thenEnv, varTypes)
				}
				recordBranchEnd(gid, 0, allocOrder())

				elseStart := allocOrder()
				elsePath := appendBranchFrame(branchPath, wfBranchFrame{
					GroupID:      gid,
					Arm:          1,
					ExitsEarly:   elseExits,
					InLoop:       inLoop,
					OwnerFuncKey: ff.Key,
					StartOrder:   elseStart,
				})
				if s.Else != nil {
					elseGuard := localGuard
					if hasStatusCond {
						elseGuard = condSummary
					}
					elseEnv = walkStmts([]ast.Stmt{s.Else}, elseGuard, elseEnv, elsePath, inDefer, inLoop, ifScope)
				}
				recordBranchEnd(gid, 1, allocOrder())

				condMentionsInitShadow := condTargetKey != "" && ifScope.ownsKey(condTargetKey)
				switch {
				case thenExits && !elseExits:
					curEnv = elseEnv
					if hasStatusCond && !condMentionsInitShadow {
						localGuard = condSummary
					}
				case !thenExits && elseExits && s.Else != nil:
					curEnv = thenEnv
					if hasStatusCond && !condMentionsInitShadow {
						localGuard = condSummary
					}
				case thenExits && elseExits:
					curEnv = map[string]string{}
				default:
					curEnv = intersectStringMaps(thenEnv, elseEnv)
				}
				if thenExits && elseExits {
					ifScope.restoreTypesOnly(varTypes)
				} else {
					ifScope.restoreTo(curEnv, varTypes)
				}

			case *ast.SwitchStmt:
				swScope := newGoBlockScope()
				if s.Init != nil {
					curEnv = walkStmts([]ast.Stmt{s.Init}, localGuard, curEnv, branchPath, inDefer, inLoop, swScope)
				}
				recordExprCalls(s.Tag, branchPath, inDefer, inLoop)
				tagHasFallibleCall := goExprContainsFallibleCall(s.Tag)
				tagKey, _, tagSummary, hasStatusTag := exprMentionsStatus(s.Tag)
				if hasStatusTag && ff.StatusGuardExpr == "" {
					ff.StatusGuardExpr = tagSummary
				}
				if s.Body != nil {
					// Evaluate switch case expressions in Go's top-to-bottom, left-to-right order
					// BEFORE any case body executes (including a syntactically earlier `default:` clause).
					nonDefaultCaseIdx := 0
					for _, item := range s.Body.List {
						cc, okCC := item.(*ast.CaseClause)
						if !okCC || len(cc.List) == 0 {
							continue
						}
						for exprIdx, expr := range cc.List {
							if tagHasFallibleCall && isGoNilIdent(expr) {
								hasAnyErrorCheck = true
							}
							if nonDefaultCaseIdx == 0 && exprIdx == 0 {
								recordExprCalls(expr, branchPath, inDefer, inLoop)
							} else if goExprContainsCall(expr) {
								scGid, scPath := allocConditionalPath(branchPath, inLoop)
								recordExprCalls(expr, scPath, inDefer, inLoop)
								recordBranchEnd(scGid, 0, allocOrder())
							} else {
								recordExprCalls(expr, branchPath, inDefer, inLoop)
							}
						}
						nonDefaultCaseIdx++
					}
					gid := st.allocBranchGroupID()
					hasDefault := false
					hasFallthroughIn := false
					var prevFallthroughEnv map[string]string
					var branchEnvs []map[string]string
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
						caseStart := allocOrder()
						casePath := appendBranchFrame(branchPath, wfBranchFrame{
							GroupID:      gid,
							Arm:          armIdx,
							ExitsEarly:   caseExits,
							InLoop:       inLoop,
							OwnerFuncKey: ff.Key,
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
							if _, _, cs, okE := exprMentionsStatus(cc.List[0]); okE {
								if ff.StatusGuardExpr == "" {
									ff.StatusGuardExpr = cs
								}
								caseGuard = cs
								caseEnv = applyStatusFactsToEnv(caseEnv, evalStatusCond(fset, src, cc.List[0], true))
							}
						}
						if hasFallthroughIn {
							// Case can be reached either directly or via fallthrough from the preceding case:
							// retain only state facts that match identically across both incoming paths.
							caseEnv = intersectStringMaps(caseEnv, prevFallthroughEnv)
						}
						caseScope := newGoBlockScope()
						outCaseEnv := walkStmts(cc.Body, caseGuard, caseEnv, casePath, inDefer, inLoop, caseScope)
						caseScope.restoreTo(outCaseEnv, varTypes)
						recordBranchEnd(gid, armIdx, allocOrder())
						if !caseExits && !endsWithFallthrough {
							branchEnvs = append(branchEnvs, outCaseEnv)
						}
						if endsWithFallthrough {
							hasFallthroughIn = true
							prevFallthroughEnv = outCaseEnv
						} else {
							hasFallthroughIn = false
							prevFallthroughEnv = nil
							armIdx++
						}
					}
					if !hasDefault {
						branchEnvs = append(branchEnvs, cloneStringMap(curEnv))
					}
					curEnv = intersectAllStringMaps(branchEnvs)
					if len(branchEnvs) == 0 {
						swScope.restoreTypesOnly(varTypes)
					} else {
						swScope.restoreTo(curEnv, varTypes)
					}
				} else {
					swScope.restoreTo(curEnv, varTypes)
				}

			case *ast.TypeSwitchStmt:
				tsScope := newGoBlockScope()
				if s.Init != nil {
					curEnv = walkStmts([]ast.Stmt{s.Init}, localGuard, curEnv, branchPath, inDefer, inLoop, tsScope)
				}
				if s.Assign != nil {
					curEnv = walkStmts([]ast.Stmt{s.Assign}, localGuard, curEnv, branchPath, inDefer, inLoop, tsScope)
				}
				if s.Body != nil {
					gid := st.allocBranchGroupID()
					hasDefault := false
					var branchEnvs []map[string]string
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
						caseStart := allocOrder()
						casePath := appendBranchFrame(branchPath, wfBranchFrame{
							GroupID:      gid,
							Arm:          armIdx,
							ExitsEarly:   caseExits,
							InLoop:       inLoop,
							OwnerFuncKey: ff.Key,
							StartOrder:   caseStart,
						})
						caseScope := newGoBlockScope()
						outCaseEnv := walkStmts(cc.Body, localGuard, cloneStringMap(curEnv), casePath, inDefer, inLoop, caseScope)
						caseScope.restoreTo(outCaseEnv, varTypes)
						recordBranchEnd(gid, armIdx, allocOrder())
						if !caseExits {
							branchEnvs = append(branchEnvs, outCaseEnv)
						}
						armIdx++
					}
					if !hasDefault {
						branchEnvs = append(branchEnvs, cloneStringMap(curEnv))
					}
					curEnv = intersectAllStringMaps(branchEnvs)
					if len(branchEnvs) == 0 {
						tsScope.restoreTypesOnly(varTypes)
					} else {
						tsScope.restoreTo(curEnv, varTypes)
					}
				} else {
					tsScope.restoreTo(curEnv, varTypes)
				}

			case *ast.SelectStmt:
				if s.Body != nil {
					gid := st.allocBranchGroupID()
					var branchEnvs []map[string]string
					armIdx := 0
					for _, item := range s.Body.List {
						cc, okCC := item.(*ast.CommClause)
						if !okCC {
							continue
						}
						caseExits := goStmtsAlwaysReturn(cc.Body)
						caseStart := allocOrder()
						casePath := appendBranchFrame(branchPath, wfBranchFrame{
							GroupID:      gid,
							Arm:          armIdx,
							ExitsEarly:   caseExits,
							InLoop:       inLoop,
							OwnerFuncKey: ff.Key,
							StartOrder:   caseStart,
						})
						commScope := newGoBlockScope()
						caseEnv := cloneStringMap(curEnv)
						if cc.Comm != nil {
							caseEnv = walkStmts([]ast.Stmt{cc.Comm}, localGuard, caseEnv, casePath, inDefer, inLoop, commScope)
						}
						outCaseEnv := walkStmts(cc.Body, localGuard, caseEnv, casePath, inDefer, inLoop, commScope)
						commScope.restoreTo(outCaseEnv, varTypes)
						recordBranchEnd(gid, armIdx, allocOrder())
						if !caseExits {
							branchEnvs = append(branchEnvs, outCaseEnv)
						}
						armIdx++
					}
					curEnv = intersectAllStringMaps(branchEnvs)
				}

			case *ast.BlockStmt:
				childScope := newGoBlockScope()
				curEnv = walkStmts(s.List, localGuard, curEnv, branchPath, inDefer, inLoop, childScope)
				childScope.restoreTo(curEnv, varTypes)

			case *ast.ForStmt:
				forScope := newGoBlockScope()
				if s.Init != nil {
					curEnv = walkStmts([]ast.Stmt{s.Init}, localGuard, curEnv, branchPath, inDefer, inLoop, forScope)
				}
				loopEnv := cloneStringMap(curEnv)
				for _, pref := range goFindMutatedObjectPrefixes(fset, src, s.Body) {
					clearObjectStateEnv(loopEnv, pref)
				}
				if s.Post != nil {
					for _, pref := range goFindMutatedObjectPrefixes(fset, src, &ast.BlockStmt{List: []ast.Stmt{s.Post}}) {
						clearObjectStateEnv(loopEnv, pref)
					}
				}
				if s.Cond != nil {
					recordExprCalls(s.Cond, branchPath, inDefer, true)
				}
				if s.Body != nil {
					bodyScope := newGoBlockScope()
					loopEnv = walkStmts(s.Body.List, localGuard, loopEnv, branchPath, inDefer, true, bodyScope)
					bodyScope.restoreTo(loopEnv, varTypes)
				}
				if s.Post != nil {
					switch goLoopBodyReachesPost(s.Body) {
					case goLoopPostReachable:
						loopEnv = walkStmts([]ast.Stmt{s.Post}, localGuard, loopEnv, branchPath, inDefer, true, forScope)
					case goLoopPostConditional:
						postGID, postPath := allocConditionalPath(branchPath, true)
						loopEnv = walkStmts([]ast.Stmt{s.Post}, localGuard, loopEnv, postPath, inDefer, true, forScope)
						recordBranchEnd(postGID, 0, allocOrder())
					case goLoopPostUnreachable:
						// Body unconditionally exits via return/break before reaching post; skip s.Post effects.
					}
				}
				curEnv = intersectStringMaps(curEnv, loopEnv)
				forScope.restoreTo(curEnv, varTypes)

			case *ast.RangeStmt:
				recordExprCalls(s.X, branchPath, inDefer, inLoop)
				if s.Tok != token.DEFINE {
					recordExprCalls(s.Key, branchPath, inDefer, inLoop)
					recordExprCalls(s.Value, branchPath, inDefer, inLoop)
				}
				rangeScope := newGoBlockScope()
				loopEnv := cloneStringMap(curEnv)
				if s.Tok == token.DEFINE {
					if id, okI := s.Key.(*ast.Ident); okI && id.Name != "_" {
						rangeScope.declareVar(id.Name, loopEnv, varTypes)
					}
					if id, okI := s.Value.(*ast.Ident); okI && id.Name != "_" {
						rangeScope.declareVar(id.Name, loopEnv, varTypes)
					}
				} else {
					if id, okI := s.Key.(*ast.Ident); okI && id.Name != "_" {
						clearRootStateEnv(loopEnv, id.Name)
					}
					if id, okI := s.Value.(*ast.Ident); okI && id.Name != "_" {
						clearRootStateEnv(loopEnv, id.Name)
					}
				}
				for _, pref := range goFindMutatedObjectPrefixes(fset, src, s.Body) {
					clearObjectStateEnv(loopEnv, pref)
				}
				if s.Body != nil {
					bodyScope := newGoBlockScope()
					loopEnv = walkStmts(s.Body.List, localGuard, loopEnv, branchPath, inDefer, true, bodyScope)
					bodyScope.restoreTo(loopEnv, varTypes)
				}
				curEnv = intersectStringMaps(curEnv, loopEnv)
				rangeScope.restoreTo(curEnv, varTypes)
			}
		}
		return curEnv
	}

	rootScope := newGoBlockScope()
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
		walkStmts(fn.Body.List, "", map[string]string{}, nil, false, false, rootScope)
	}
	patchBranchEndOrders := func(bp []wfBranchFrame) {
		for i := range bp {
			if endOrd, ok := branchEndOrder[wfBranchKey{groupID: bp[i].GroupID, arm: bp[i].Arm}]; ok {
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
	for i := range ff.ReadCalls {
		patchBranchEndOrders(ff.ReadCalls[i].BranchPath)
	}
	for i := range ff.LocalCalleeSites {
		patchBranchEndOrders(ff.LocalCalleeSites[i].BranchPath)
	}

	// Check if a read -> field mutation -> write cycle occurred inside this function.
	if seenReadLine > 0 && rmwCandidate != nil && len(ff.WriteCalls) > 0 {
		for _, wc := range ff.WriteCalls {
			if wc.Line >= rmwCandidate.Line {
				ff.RMWRaceMutations = append(ff.RMWRaceMutations, *rmwCandidate)
				break
			}
		}
	}

	// Detect fallible write/HTTP call after state mutation without error checking/propagation/cleanup.
	if mutatedStateBeforeCall && !hasAnyErrorCheck && !ff.HasErrorProp && !ff.HasRollbackOrComp && len(postStateFallibleCalls) > 0 {
		discardLines := map[int]bool{}
		for _, de := range ff.DiscardedErrors {
			discardLines[de.Line] = true
		}
		for _, pc := range postStateFallibleCalls {
			if !discardLines[pc.Line] {
				ff.UncheckedAfterState = append(ff.UncheckedAfterState, pc)
			}
		}
	}
	_ = src
}

type goStatusFact struct {
	exact    string
	excluded map[string]bool
}

type goBlockScope struct {
	declared    map[string]bool
	savedEnv    map[string]string
	savedTypes  map[string]string
	savedHadTyp map[string]bool
}

func newGoBlockScope() *goBlockScope {
	return &goBlockScope{
		declared:    map[string]bool{},
		savedEnv:    map[string]string{},
		savedTypes:  map[string]string{},
		savedHadTyp: map[string]bool{},
	}
}

func goKeyHasRootIdent(key, root string) bool {
	if key == "" || root == "" {
		return false
	}
	clean := strings.TrimLeft(key, "(*")
	if clean == root {
		return true
	}
	if len(clean) <= len(root) || !strings.HasPrefix(clean, root) {
		return false
	}
	next := clean[len(root)]
	return next == '.' || next == '[' || next == ')'
}

func clearRootStateEnv(env map[string]string, root string) {
	if len(env) == 0 || root == "" {
		return
	}
	for k := range env {
		if goKeyHasRootIdent(k, root) {
			delete(env, k)
		}
	}
}

func (s *goBlockScope) declareVar(name string, curEnv map[string]string, varTypes map[string]string) {
	if s == nil || name == "" || name == "_" {
		return
	}
	if !s.declared[name] {
		s.declared[name] = true
		for k, v := range curEnv {
			if goKeyHasRootIdent(k, name) {
				s.savedEnv[k] = v
			}
		}
		if vt, ok := varTypes[name]; ok {
			s.savedTypes[name] = vt
			s.savedHadTyp[name] = true
		} else {
			s.savedHadTyp[name] = false
		}
		clearRootStateEnv(curEnv, name)
		delete(varTypes, name)
		return
	}
	clearRootStateEnv(curEnv, name)
}

func (s *goBlockScope) restoreTypesOnly(varTypes map[string]string) {
	if s == nil || len(s.declared) == 0 {
		return
	}
	for name := range s.declared {
		if s.savedHadTyp[name] {
			varTypes[name] = s.savedTypes[name]
		} else {
			delete(varTypes, name)
		}
	}
}

func (s *goBlockScope) restoreTo(env map[string]string, varTypes map[string]string) {
	if s == nil || len(s.declared) == 0 {
		return
	}
	for name := range s.declared {
		clearRootStateEnv(env, name)
	}
	for k, v := range s.savedEnv {
		env[k] = v
	}
	s.restoreTypesOnly(varTypes)
}

func (s *goBlockScope) ownsKey(key string) bool {
	if s == nil || key == "" || len(s.declared) == 0 {
		return false
	}
	for name := range s.declared {
		if goKeyHasRootIdent(key, name) {
			return true
		}
	}
	return false
}

func goCompositeLitTypeName(rhs ast.Expr) string {
	rhs = goUnwrapParens(rhs)
	if u, ok := rhs.(*ast.UnaryExpr); ok && u.Op == token.AND {
		rhs = goUnwrapParens(u.X)
	}
	if cl, ok := rhs.(*ast.CompositeLit); ok {
		return strings.TrimPrefix(exprTypeString(cl.Type), "*")
	}
	return ""
}

func goUnwrapParens(e ast.Expr) ast.Expr {
	for e != nil {
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			return e
		}
		e = p.X
	}
	return nil
}

func goTargetObjectKey(fset *token.FileSet, src string, x ast.Expr) string {
	x = goUnwrapParens(x)
	if star, ok := x.(*ast.StarExpr); ok {
		x = goUnwrapParens(star.X)
	}
	if x == nil {
		return ""
	}
	if s := exprTypeString(x); s != "" {
		return s
	}
	return strings.TrimSpace(goNodeText(fset, src, x))
}

func goStatusSelectorTargetKey(fset *token.FileSet, src string, sel *ast.SelectorExpr) string {
	if sel == nil || sel.Sel == nil || !isStatusFieldName(sel.Sel.Name) {
		return ""
	}
	obj := goTargetObjectKey(fset, src, sel.X)
	if obj == "" {
		return ""
	}
	return obj + "." + sel.Sel.Name
}

func goLiteralOrConstStatusValue(expr ast.Expr) string {
	expr = goUnwrapParens(expr)
	if expr == nil {
		return ""
	}
	if sel, ok := expr.(*ast.SelectorExpr); ok && sel.Sel != nil && isStatusFieldName(sel.Sel.Name) {
		return ""
	}
	val, isDyn := goStatusValueString(expr)
	if isDyn {
		return ""
	}
	return val
}

func evalStatusCond(fset *token.FileSet, src string, cond ast.Expr, truth bool) map[string]goStatusFact {
	cond = goUnwrapParens(cond)
	if cond == nil {
		return nil
	}
	switch e := cond.(type) {
	case *ast.UnaryExpr:
		if e.Op == token.NOT {
			return evalStatusCond(fset, src, e.X, !truth)
		}
	case *ast.BinaryExpr:
		switch e.Op {
		case token.EQL, token.NEQ:
			isEq := (e.Op == token.EQL) == truth
			var targetKey, val string
			if sel, ok := goUnwrapParens(e.X).(*ast.SelectorExpr); ok && isStatusFieldName(sel.Sel.Name) {
				targetKey = goStatusSelectorTargetKey(fset, src, sel)
				val = goLiteralOrConstStatusValue(e.Y)
			} else if sel, ok := goUnwrapParens(e.Y).(*ast.SelectorExpr); ok && isStatusFieldName(sel.Sel.Name) {
				targetKey = goStatusSelectorTargetKey(fset, src, sel)
				val = goLiteralOrConstStatusValue(e.X)
			}
			if targetKey != "" && val != "" {
				if isEq {
					return map[string]goStatusFact{targetKey: {exact: val}}
				}
				return map[string]goStatusFact{targetKey: {excluded: map[string]bool{val: true}}}
			}
		case token.LAND:
			if truth {
				return combineConjunctiveStatusFacts(
					evalStatusCond(fset, src, e.X, true),
					evalStatusCond(fset, src, e.Y, true),
				)
			}
			return combineDisjunctiveStatusFacts(
				evalStatusCond(fset, src, e.X, false),
				evalStatusCond(fset, src, e.Y, false),
			)
		case token.LOR:
			if truth {
				return combineDisjunctiveStatusFacts(
					evalStatusCond(fset, src, e.X, true),
					evalStatusCond(fset, src, e.Y, true),
				)
			}
			return combineConjunctiveStatusFacts(
				evalStatusCond(fset, src, e.X, false),
				evalStatusCond(fset, src, e.Y, false),
			)
		}
	}
	return nil
}

func combineConjunctiveStatusFacts(a, b map[string]goStatusFact) map[string]goStatusFact {
	if len(a) == 0 {
		return b
	}
	if len(b) == 0 {
		return a
	}
	out := make(map[string]goStatusFact, len(a)+len(b))
	for k, fa := range a {
		out[k] = fa
	}
	for k, fb := range b {
		fa, exists := out[k]
		if !exists {
			out[k] = fb
			continue
		}
		excl := map[string]bool{}
		for s := range fa.excluded {
			excl[s] = true
		}
		for s := range fb.excluded {
			excl[s] = true
		}
		exact := ""
		switch {
		case fa.exact != "" && fb.exact != "":
			if fa.exact == fb.exact {
				exact = fa.exact
			}
		case fa.exact != "":
			exact = fa.exact
		case fb.exact != "":
			exact = fb.exact
		}
		if exact != "" && excl[exact] {
			exact = ""
		}
		out[k] = goStatusFact{exact: exact, excluded: excl}
	}
	return out
}

func combineDisjunctiveStatusFacts(a, b map[string]goStatusFact) map[string]goStatusFact {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	out := map[string]goStatusFact{}
	for k, fa := range a {
		fb, exists := b[k]
		if !exists {
			continue
		}
		exact := ""
		if fa.exact != "" && fb.exact != "" && fa.exact == fb.exact {
			exact = fa.exact
		}
		var excl map[string]bool
		for s := range fa.excluded {
			if fb.excluded[s] {
				if excl == nil {
					excl = map[string]bool{}
				}
				excl[s] = true
			}
		}
		if exact != "" || len(excl) > 0 {
			out[k] = goStatusFact{exact: exact, excluded: excl}
		}
	}
	return out
}

func applyStatusFactsToEnv(env map[string]string, facts map[string]goStatusFact) map[string]string {
	if env == nil {
		env = map[string]string{}
	}
	for k, fact := range facts {
		if fact.exact != "" && !fact.excluded[fact.exact] {
			env[k] = fact.exact
			continue
		}
		if len(fact.excluded) > 0 {
			if cur, ok := env[k]; ok && fact.excluded[cur] {
				delete(env, k)
			}
		}
	}
	return env
}

func clearObjectStateEnv(env map[string]string, objPrefix string) {
	if len(env) == 0 || objPrefix == "" {
		return
	}
	dotPrefix := objPrefix + "."
	for k := range env {
		if k == objPrefix || strings.HasPrefix(k, dotPrefix) {
			delete(env, k)
		}
	}
}

func applyCompositeLitState(env map[string]string, objPrefix string, rhs ast.Expr) {
	if objPrefix == "" || rhs == nil {
		return
	}
	rhs = goUnwrapParens(rhs)
	if u, ok := rhs.(*ast.UnaryExpr); ok && u.Op == token.AND {
		rhs = goUnwrapParens(u.X)
	}
	cl, ok := rhs.(*ast.CompositeLit)
	if !ok {
		return
	}
	for _, elt := range cl.Elts {
		kv, okKV := elt.(*ast.KeyValueExpr)
		if !okKV {
			continue
		}
		kIdent, okK := kv.Key.(*ast.Ident)
		if !okK || !isStatusFieldName(kIdent.Name) {
			continue
		}
		if val := goLiteralOrConstStatusValue(kv.Value); val != "" {
			env[objPrefix+"."+kIdent.Name] = val
		}
	}
}

func goFindMutatedObjectPrefixes(fset *token.FileSet, src string, body *ast.BlockStmt) []string {
	if body == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for _, lhs := range as.Lhs {
			switch lv := goUnwrapParens(lhs).(type) {
			case *ast.SelectorExpr:
				if isStatusFieldName(lv.Sel.Name) {
					add(goStatusSelectorTargetKey(fset, src, lv))
				} else {
					add(goTargetObjectKey(fset, src, lv))
				}
			case *ast.Ident:
				if lv.Name != "_" {
					add(lv.Name)
				}
			case *ast.StarExpr:
				add(goTargetObjectKey(fset, src, lv.X))
			}
		}
		return true
	})
	return out
}

func cloneStringMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func intersectStringMaps(a, b map[string]string) map[string]string {
	if len(a) == 0 || len(b) == 0 {
		return map[string]string{}
	}
	out := map[string]string{}
	for k, va := range a {
		if vb, ok := b[k]; ok && va != "" && va == vb {
			out[k] = va
		}
	}
	return out
}

func intersectAllStringMaps(envs []map[string]string) map[string]string {
	if len(envs) == 0 {
		return map[string]string{}
	}
	cur := cloneStringMap(envs[0])
	for i := 1; i < len(envs); i++ {
		cur = intersectStringMaps(cur, envs[i])
	}
	return cur
}

func cloneBranchPath(bp []wfBranchFrame) []wfBranchFrame {
	if len(bp) == 0 {
		return nil
	}
	out := make([]wfBranchFrame, len(bp))
	copy(out, bp)
	return out
}

func appendBranchFrame(bp []wfBranchFrame, frame wfBranchFrame) []wfBranchFrame {
	out := make([]wfBranchFrame, len(bp)+1)
	copy(out, bp)
	out[len(bp)] = frame
	return out
}

func goBlockAlwaysReturns(b *ast.BlockStmt) bool {
	if b == nil || len(b.List) == 0 {
		return false
	}
	return goStmtsAlwaysReturn(b.List)
}

func goStmtsAlwaysReturn(stmts []ast.Stmt) bool {
	if len(stmts) == 0 {
		return false
	}
	for _, st := range stmts {
		if goStmtAlwaysReturns(st) {
			return true
		}
	}
	return false
}

func goStmtAlwaysReturns(st ast.Stmt) bool {
	if st == nil {
		return false
	}
	switch s := st.(type) {
	case *ast.ReturnStmt:
		return true
	case *ast.BlockStmt:
		return goStmtsAlwaysReturn(s.List)
	case *ast.IfStmt:
		return s.Else != nil && goBlockAlwaysReturns(s.Body) && goStmtAlwaysReturns(s.Else)
	}
	return false
}

func goStmtsEndWithFallthrough(stmts []ast.Stmt) bool {
	if len(stmts) == 0 {
		return false
	}
	if bs, ok := stmts[len(stmts)-1].(*ast.BranchStmt); ok && bs.Tok == token.FALLTHROUGH {
		return true
	}
	return false
}

func goStatusValueString(expr ast.Expr) (val string, isDynamic bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		return strings.Trim(e.Value, `"'`+"`"), false
	case *ast.SelectorExpr:
		return exprTypeString(e), false
	case *ast.Ident:
		// Uppercase / `Status...` / `State...` idents are enum constants; lowercase parameter idents are dynamic.
		if e.Name == "" {
			return "", false
		}
		if strings.HasPrefix(e.Name, "Status") || strings.HasPrefix(e.Name, "State") || ast.IsExported(e.Name) {
			return e.Name, false
		}
		return "", true
	default:
		return "", true
	}
}

func declareFuncLitScopeVars(litScope *goBlockScope, ft *ast.FuncType, varTypes map[string]string) {
	if litScope == nil || ft == nil {
		return
	}
	dummyEnv := map[string]string{}
	for _, fieldList := range []*ast.FieldList{ft.Params, ft.Results} {
		if fieldList == nil {
			continue
		}
		for _, f := range fieldList.List {
			for _, id := range f.Names {
				if id != nil && id.Name != "" && id.Name != "_" {
					litScope.declareVar(id.Name, dummyEnv, varTypes)
				}
			}
		}
	}
}

func goExprHasCallMatching(expr ast.Expr, pred func(*ast.CallExpr) bool) bool {
	if expr == nil {
		return false
	}
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if found {
			return false
		}
		if c, ok := n.(*ast.CallExpr); ok && (pred == nil || pred(c)) {
			found = true
			return false
		}
		return true
	})
	return found
}

func goExprContainsCall(expr ast.Expr) bool {
	return goExprHasCallMatching(expr, nil)
}

func goExprContainsFallibleCall(expr ast.Expr) bool {
	return goExprHasCallMatching(expr, func(c *ast.CallExpr) bool {
		full, leaf := goCallFullName(c)
		return isWriteSideEffectName(full, leaf) || isOutboundHTTPClientCall(full, leaf)
	})
}

func isGoNilIdent(expr ast.Expr) bool {
	id, ok := goUnwrapParens(expr).(*ast.Ident)
	return ok && id.Name == "nil"
}

func goExprChecksFallibleNil(expr ast.Expr) bool {
	expr = goUnwrapParens(expr)
	if expr == nil {
		return false
	}
	be, ok := expr.(*ast.BinaryExpr)
	if !ok {
		return false
	}
	switch be.Op {
	case token.LAND, token.LOR:
		return goExprChecksFallibleNil(be.X) || goExprChecksFallibleNil(be.Y)
	case token.EQL, token.NEQ:
		if isGoNilIdent(be.X) && goExprContainsFallibleCall(be.Y) {
			return true
		}
		if isGoNilIdent(be.Y) && goExprContainsFallibleCall(be.X) {
			return true
		}
	}
	return false
}

type goLoopPostReachability int

const (
	goLoopPostUnreachable goLoopPostReachability = iota
	goLoopPostReachable
	goLoopPostConditional
)

type goLoopStmtFlow struct {
	fallsThrough bool
	jumpsToPost  bool
	exitsLoop    bool
	unresolved   bool
}

// goLoopBodyReachesPost classifies whether a Go for-loop body reaches its Post statement
// (unconditionally, conditionally/unresolved, or never due to guaranteed return/break).
func goLoopBodyReachesPost(body *ast.BlockStmt) goLoopPostReachability {
	if body == nil || len(body.List) == 0 {
		return goLoopPostReachable
	}
	flow := goAnalyzeLoopStmts(body.List)
	canReachPost := flow.fallsThrough || flow.jumpsToPost
	if flow.unresolved {
		return goLoopPostConditional
	}
	if !canReachPost {
		return goLoopPostUnreachable
	}
	if flow.exitsLoop {
		return goLoopPostConditional
	}
	return goLoopPostReachable
}

func goAnalyzeLoopStmts(stmts []ast.Stmt) goLoopStmtFlow {
	stillRunning := true
	anyJumpsToPost := false
	anyExitsLoop := false
	anyUnresolved := false
	for _, st := range stmts {
		if !stillRunning {
			break
		}
		f := goAnalyzeLoopStmt(st)
		anyJumpsToPost = anyJumpsToPost || f.jumpsToPost
		anyExitsLoop = anyExitsLoop || f.exitsLoop
		anyUnresolved = anyUnresolved || f.unresolved
		stillRunning = f.fallsThrough
	}
	return goLoopStmtFlow{
		fallsThrough: stillRunning,
		jumpsToPost:  anyJumpsToPost,
		exitsLoop:    anyExitsLoop,
		unresolved:   anyUnresolved,
	}
}

func goAnalyzeLoopStmt(st ast.Stmt) goLoopStmtFlow {
	switch s := st.(type) {
	case nil:
		return goLoopStmtFlow{fallsThrough: true}
	case *ast.ReturnStmt:
		return goLoopStmtFlow{exitsLoop: true}
	case *ast.ExprStmt:
		if call, ok := goUnwrapParens(s.X).(*ast.CallExpr); ok {
			if id, okID := goUnwrapParens(call.Fun).(*ast.Ident); okID && id.Name == "panic" {
				return goLoopStmtFlow{exitsLoop: true}
			}
		}
		return goLoopStmtFlow{fallsThrough: true}
	case *ast.BranchStmt:
		switch s.Tok {
		case token.BREAK:
			if s.Label == nil {
				return goLoopStmtFlow{exitsLoop: true}
			}
			return goLoopStmtFlow{exitsLoop: true, unresolved: true}
		case token.CONTINUE:
			if s.Label == nil {
				return goLoopStmtFlow{jumpsToPost: true}
			}
			return goLoopStmtFlow{unresolved: true}
		case token.GOTO:
			return goLoopStmtFlow{unresolved: true}
		}
		return goLoopStmtFlow{fallsThrough: true}
	case *ast.BlockStmt:
		return goAnalyzeLoopStmts(s.List)
	case *ast.LabeledStmt:
		// A label inside the loop may be targeted by a goto; preserve conservative reachability.
		f := goAnalyzeLoopStmt(s.Stmt)
		f.unresolved = true
		return f
	case *ast.IfStmt:
		thenFlow := goAnalyzeLoopStmt(s.Body)
		elseFlow := goLoopStmtFlow{fallsThrough: true}
		if s.Else != nil {
			elseFlow = goAnalyzeLoopStmt(s.Else)
		}
		return goLoopStmtFlow{
			fallsThrough: thenFlow.fallsThrough || elseFlow.fallsThrough,
			jumpsToPost:  thenFlow.jumpsToPost || elseFlow.jumpsToPost,
			exitsLoop:    thenFlow.exitsLoop || elseFlow.exitsLoop,
			unresolved:   thenFlow.unresolved || elseFlow.unresolved,
		}
	case *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt, *ast.ForStmt, *ast.RangeStmt:
		// Inside nested switches/selects/loops, unlabeled break/continue target the inner construct;
		// inspect conservatively for outer-affecting return/goto/labeled-branch/continue.
		unresolved := false
		ast.Inspect(s, func(n ast.Node) bool {
			if n == nil || unresolved {
				return false
			}
			switch inner := n.(type) {
			case *ast.FuncLit:
				return false
			case *ast.ReturnStmt:
				unresolved = true
				return false
			case *ast.BranchStmt:
				if inner.Tok == token.GOTO || inner.Label != nil || inner.Tok == token.CONTINUE {
					unresolved = true
					return false
				}
			}
			return true
		})
		return goLoopStmtFlow{fallsThrough: true, unresolved: unresolved}
	default:
		return goLoopStmtFlow{fallsThrough: true}
	}
}

func goNodeText(fset *token.FileSet, src string, n ast.Node) string {
	if n == nil {
		return ""
	}
	start := fset.Position(n.Pos()).Offset
	end := fset.Position(n.End()).Offset
	if start >= 0 && end >= start && end <= len(src) {
		return src[start:end]
	}
	return ""
}
