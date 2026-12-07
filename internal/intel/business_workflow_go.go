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
		hasMutatingHTTP := false
		for _, oc := range ff.OutboundHTTPCalls {
			if !strings.HasPrefix(strings.ToLower(oc.Name), "http.get") {
				hasMutatingHTTP = true
				break
			}
		}
		if len(ff.StatusMutations) > 0 || len(ff.WriteCalls) > 0 || hasMutatingHTTP {
			ff.IsGetter = false
		}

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

	// Track early-return status guards active in the enclosing block.
	earlyReturnGuard := ""
	hasAnyErrorCheck := false
	seenReadLine := 0
	var rmwCandidate *wfRMWSite
	mutatedStateBeforeCall := false
	rawCallsSeen := map[string]bool{}

	recordRawCall := func(full, leaf string) {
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
		}
	}

	inferEntityFromExpr := func(x ast.Expr, fallback string) string {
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

	exprMentionsStatus := func(expr ast.Expr) (entity string, fromState string, summary string, ok bool) {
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
		if ok {
			// Try extracting literal/const compared in `x.Status == StatusPending` / `!= StatusPending`.
			ast.Inspect(expr, func(n ast.Node) bool {
				if fromState != "" {
					return false
				}
				if bin, isBin := n.(*ast.BinaryExpr); isBin {
					if sel, okS := bin.X.(*ast.SelectorExpr); okS && isStatusFieldName(sel.Sel.Name) {
						fromState = goConstExprString(bin.Y)
					} else if sel, okS := bin.Y.(*ast.SelectorExpr); okS && isStatusFieldName(sel.Sel.Name) {
						fromState = goConstExprString(bin.X)
					}
				}
				return true
			})
		}
		return entity, fromState, summary, ok
	}

	var postStateFallibleCalls []wfCallSite
	var walkStmts func(stmts []ast.Stmt, activeGuard string, activeFrom string, inDefer bool)
	walkExprForCalls := func(expr ast.Expr, line int, inDefer bool) {
		if expr == nil {
			return
		}
		ast.Inspect(expr, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.CallExpr:
				full, leaf := goCallFullName(node)
				if full == "" {
					return true
				}
				recordRawCall(full, leaf)
				if !inDefer && isOutboundHTTPClientCall(full, leaf) {
					cLine := fset.Position(node.Pos()).Line
					ff.OutboundHTTPCalls = append(ff.OutboundHTTPCalls, wfCallSite{Name: full, Line: cLine})
					if mutatedStateBeforeCall {
						postStateFallibleCalls = append(postStateFallibleCalls, wfCallSite{Name: full, Line: cLine})
					}
				}
				if !inDefer && isWriteSideEffectName(full, leaf) {
					cLine := fset.Position(node.Pos()).Line
					ff.WriteCalls = append(ff.WriteCalls, wfCallSite{Name: full, Line: cLine})
					if mutatedStateBeforeCall {
						postStateFallibleCalls = append(postStateFallibleCalls, wfCallSite{Name: full, Line: cLine})
					}
				}
				if !inDefer && isReadStoreCallName(full, leaf) {
					cLine := fset.Position(node.Pos()).Line
					ff.ReadCalls = append(ff.ReadCalls, wfCallSite{Name: full, Line: cLine})
					if seenReadLine == 0 {
						seenReadLine = cLine
					}
				}
				// Detect http.HandleFunc("/route", handler) or mux.Post("/route", handler)
				lowLeaf := strings.ToLower(leaf)
				if (lowLeaf == "handlefunc" || lowLeaf == "handle" || lowLeaf == "post" || lowLeaf == "put" || lowLeaf == "patch") && len(node.Args) >= 1 {
					if bl, okB := node.Args[0].(*ast.BasicLit); okB && bl.Kind == token.STRING {
						route := strings.Trim(bl.Value, `"'`+"`")
						if strings.HasPrefix(route, "/") && len(node.Args) >= 2 {
							hFull, hLeaf := "", ""
							if id, okI := node.Args[1].(*ast.Ident); okI {
								hFull, hLeaf = id.Name, id.Name
							} else if sel, okS := node.Args[1].(*ast.SelectorExpr); okS {
								hLeaf = sel.Sel.Name
								hFull = exprTypeString(sel)
							}
							if hLeaf != "" {
								ff.LocalCallees = append(ff.LocalCallees, hFull)
								// Tag route metadata later or record in func fact
								_ = hLeaf
							}
						}
					}
				}
			case *ast.CompositeLit:
				tName := exprTypeString(node.Type)
				for _, elt := range node.Elts {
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
			}
			return true
		})
	}

	walkStmts = func(stmts []ast.Stmt, activeGuard string, activeFrom string, inDefer bool) {
		localGuard := activeGuard
		localFrom := activeFrom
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
					walkExprForCalls(s.Call, fset.Position(s.Pos()).Line, true)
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
				// Track variable type from RHS call / composite lit (`order, err := store.Get(...)`).
				if len(s.Lhs) >= 1 && len(s.Rhs) == 1 {
					if id, okI := s.Lhs[0].(*ast.Ident); okI && id.Name != "_" {
						switch rhs := s.Rhs[0].(type) {
						case *ast.CompositeLit:
							if tn := exprTypeString(rhs.Type); tn != "" {
								varTypes[id.Name] = strings.TrimPrefix(tn, "*")
							}
						case *ast.UnaryExpr:
							if cl, okCL := rhs.X.(*ast.CompositeLit); okCL {
								if tn := exprTypeString(cl.Type); tn != "" {
									varTypes[id.Name] = strings.TrimPrefix(tn, "*")
								}
							}
						}
					}
				}
				// Check status/state field assignments (`order.Status = StatusPaid`) or RMW field mutations (`acct.Balance -= amt`).
				for idx, lhs := range s.Lhs {
					if sel, okS := lhs.(*ast.SelectorExpr); okS {
						fName := sel.Sel.Name
						lowField := strings.ToLower(fName)
						if isStatusFieldName(fName) && idx < len(s.Rhs) {
							toVal, isDyn := goStatusValueString(s.Rhs[idx])
							ent := inferEntityFromExpr(sel.X, ff.Receiver)
							guarded := localGuard != "" || earlyReturnGuard != ""
							gSummary := localGuard
							if gSummary == "" {
								gSummary = earlyReturnGuard
							}
							mutatedStateBeforeCall = true
							ff.StatusMutations = append(ff.StatusMutations, wfStatusMutation{
								Entity:      ent,
								FieldName:   fName,
								FromState:   localFrom,
								ToState:     toVal,
								IsDynamicTo: isDyn,
								Line:        sLine,
								Guarded:     guarded,
								GuardExpr:   gSummary,
							})
							st.transitions = append(st.transitions, wfTransitionFact{
								Entity:        ent,
								FieldName:     fName,
								FromState:     localFrom,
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
						}
						if seenReadLine > 0 && wfRMWFieldTokens[lowField] {
							rmwCandidate = &wfRMWSite{Target: fName, Line: sLine}
						}
					}
				}
				for _, rhs := range s.Rhs {
					walkExprForCalls(rhs, sLine, inDefer)
				}

			case *ast.IncDecStmt:
				if sel, okS := s.X.(*ast.SelectorExpr); okS && seenReadLine > 0 {
					lowField := strings.ToLower(sel.Sel.Name)
					if wfRMWFieldTokens[lowField] {
						rmwCandidate = &wfRMWSite{Target: sel.Sel.Name, Line: fset.Position(s.Pos()).Line}
					}
				}

			case *ast.ExprStmt:
				walkExprForCalls(s.X, fset.Position(s.Pos()).Line, inDefer)

			case *ast.ReturnStmt:
				for _, r := range s.Results {
					walkExprForCalls(r, fset.Position(s.Pos()).Line, inDefer)
					if id, okI := r.(*ast.Ident); okI && id.Name == "err" {
						ff.HasErrorProp = true
					} else if _, okC := r.(*ast.CallExpr); okC && ff.ReturnsError {
						ff.HasErrorProp = true
					}
				}

			case *ast.IfStmt:
				if s.Init != nil {
					walkStmts([]ast.Stmt{s.Init}, localGuard, localFrom, inDefer)
				}
				// Check `if err != nil { ... }`
				condText := goNodeText(fset, src, s.Cond)
				if strings.Contains(condText, "err != nil") || strings.Contains(condText, "err == nil") {
					hasAnyErrorCheck = true
				}
				// Check status guard condition.
				_, condFrom, condSummary, hasStatusCond := exprMentionsStatus(s.Cond)
				if hasStatusCond {
					if ff.StatusGuardExpr == "" {
						ff.StatusGuardExpr = condSummary
					}
					// If body returns early, guard protects rest of function!
					if goBlockAlwaysReturns(s.Body) {
						earlyReturnGuard = condSummary
						localGuard = condSummary
						if condFrom != "" {
							localFrom = condFrom
						}
					} else {
						walkStmts(s.Body.List, condSummary, condFrom, inDefer)
						if s.Else != nil {
							walkStmts([]ast.Stmt{s.Else}, localGuard, localFrom, inDefer)
						}
						continue
					}
				}
				if s.Body != nil {
					walkStmts(s.Body.List, localGuard, localFrom, inDefer)
				}
				if s.Else != nil {
					walkStmts([]ast.Stmt{s.Else}, localGuard, localFrom, inDefer)
				}

			case *ast.SwitchStmt:
				if s.Init != nil {
					walkStmts([]ast.Stmt{s.Init}, localGuard, localFrom, inDefer)
				}
				_, _, tagSummary, hasStatusTag := exprMentionsStatus(s.Tag)
				if hasStatusTag && ff.StatusGuardExpr == "" {
					ff.StatusGuardExpr = tagSummary
				}
				if s.Body != nil {
					for _, item := range s.Body.List {
						cc, okCC := item.(*ast.CaseClause)
						if !okCC {
							continue
						}
						caseGuard := localGuard
						caseFrom := localFrom
						if hasStatusTag {
							caseGuard = tagSummary
							if len(cc.List) > 0 {
								caseFrom = goConstExprString(cc.List[0])
							}
						} else {
							for _, expr := range cc.List {
								if _, cf, cs, okE := exprMentionsStatus(expr); okE {
									if ff.StatusGuardExpr == "" {
										ff.StatusGuardExpr = cs
									}
									caseGuard = cs
									if cf != "" {
										caseFrom = cf
									}
									break
								}
							}
						}
						walkStmts(cc.Body, caseGuard, caseFrom, inDefer)
					}
				}

			case *ast.BlockStmt:
				walkStmts(s.List, localGuard, localFrom, inDefer)

			case *ast.ForStmt:
				if s.Body != nil {
					walkStmts(s.Body.List, localGuard, localFrom, inDefer)
				}

			case *ast.RangeStmt:
				if s.Body != nil {
					walkStmts(s.Body.List, localGuard, localFrom, inDefer)
				}
			}
		}
	}

	if fn.Body != nil {
		walkStmts(fn.Body.List, "", "", false)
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

func goBlockAlwaysReturns(b *ast.BlockStmt) bool {
	if b == nil || len(b.List) == 0 {
		return false
	}
	last := b.List[len(b.List)-1]
	_, isRet := last.(*ast.ReturnStmt)
	return isRet
}

func goConstExprString(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return exprTypeString(e)
	case *ast.BasicLit:
		return strings.Trim(e.Value, `"'`+"`")
	default:
		return ""
	}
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
