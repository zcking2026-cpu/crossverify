package intel

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"strings"
)

// -----------------------------------------------------------------------------
// Go AST Extraction (2-Pass Package-Aware Analysis + F-002 Error Precision)
// -----------------------------------------------------------------------------

type wfGoSourcePayload struct {
	path  string
	data  []byte
	stale bool
}

type wfParsedGoFile struct {
	path         string
	src          string
	lines        []string
	fset         *token.FileSet
	astFile      *ast.File
	modDir       string
	pkgName      string
	pkgKey       string
	stale        bool
	imports      map[string]goFileImport
	hasDotImport bool
}

func (st *wfWorkspaceState) extractGoWorkflowFacts(relPath string, data []byte, fileStale bool) {
	st.extractAllGoWorkflowFacts([]wfGoSourcePayload{{
		path:  relPath,
		data:  data,
		stale: fileStale,
	}})
}

func (st *wfWorkspaceState) extractAllGoWorkflowFacts(payloads []wfGoSourcePayload) {
	parsedFiles := make([]*wfParsedGoFile, 0, len(payloads))
	for _, p := range payloads {
		fset := token.NewFileSet()
		src := string(p.data)
		astFile, err := parser.ParseFile(fset, p.path, src, parser.ParseComments)
		if err != nil {
			st.recordParseFailure("go")
			st.warnings = appendUniqueWarning(st.warnings, fmt.Sprintf("Go AST parse failed for %s", p.path))
			continue
		}
		modDir := moduleDirForPath(p.path)
		pkgName := ""
		if astFile.Name != nil {
			pkgName = astFile.Name.Name
		}
		pkgKey := modDir + "::" + pkgName
		imports, hasDot := parseGoFileImports(astFile)
		parsedFiles = append(parsedFiles, &wfParsedGoFile{
			path:         p.path,
			src:          src,
			lines:        strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n"),
			fset:         fset,
			astFile:      astFile,
			modDir:       modDir,
			pkgName:      pkgName,
			pkgKey:       pkgKey,
			stale:        p.stale,
			imports:      imports,
			hasDotImport: hasDot,
		})
	}

	// Pass 1: Index all same-package interfaces, structs, fields, enums, funcs, methods, and http.Client Timeout configs.
	for _, pg := range parsedFiles {
		st.collectGoPackageDeclarations(pg)
	}
	for _, pg := range parsedFiles {
		st.collectGoHTTPTimeoutMetadata(pg)
	}

	// Pass 2: Inspect every Go function/method body with complete same-package context.
	for _, pg := range parsedFiles {
		st.inspectGoFileFunctions(pg)
	}
}

func parseGoFileImports(astFile *ast.File) (map[string]goFileImport, bool) {
	imports := map[string]goFileImport{}
	hasDot := false
	if astFile == nil {
		return imports, false
	}
	for _, imp := range astFile.Imports {
		if imp == nil || imp.Path == nil {
			continue
		}
		impPath := strings.Trim(imp.Path.Value, `"'`+"`")
		if impPath == "" {
			continue
		}
		localName := path.Base(impPath)
		explicitAlias := false
		if imp.Name != nil {
			switch imp.Name.Name {
			case ".":
				hasDot = true
				continue
			case "_":
				continue
			default:
				localName = imp.Name.Name
				explicitAlias = true
			}
		}
		if _, collision := imports[localName]; collision {
			explicitAlias = true
		}
		imports[localName] = goFileImport{
			importPath:    impPath,
			explicitAlias: explicitAlias,
		}
	}
	return imports, hasDot
}

func extractGoFuncSig(ft *ast.FuncType) goFuncSig {
	var sig goFuncSig
	if ft == nil {
		return sig
	}
	if ft.Params != nil {
		for _, f := range ft.Params.List {
			ts := exprTypeString(f.Type)
			if len(f.Names) == 0 {
				sig.params = append(sig.params, ts)
			} else {
				for range f.Names {
					sig.params = append(sig.params, ts)
				}
			}
		}
	}
	if ft.Results != nil {
		for _, f := range ft.Results.List {
			ts := exprTypeString(f.Type)
			if len(f.Names) == 0 {
				sig.results = append(sig.results, ts)
			} else {
				for range f.Names {
					sig.results = append(sig.results, ts)
				}
			}
		}
	}
	return sig
}

func (st *wfWorkspaceState) collectGoPackageDeclarations(pg *wfParsedGoFile) {
	pkg := st.ensureGoPackage(pg.pkgKey, pg.modDir, pg.pkgName)
	if st.pkgInterfaces == nil {
		st.pkgInterfaces = map[string]map[string]bool{}
	}
	if st.pkgInterfaces[pg.pkgKey] == nil {
		st.pkgInterfaces[pg.pkgKey] = map[string]bool{}
	}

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
				Module:       pg.modDir,
				PkgKey:       pg.pkgKey,
				Path:         pg.path,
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

	for _, decl := range pg.astFile.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			switch d.Tok {
			case token.TYPE:
				for _, spec := range d.Specs {
					ts, ok := spec.(*ast.TypeSpec)
					if !ok || ts.Name == nil {
						continue
					}
					typeName := ts.Name.Name
					pkg.definedTypes[typeName] = true
					pkg.declaredIdents[typeName] = true
					line := pg.fset.Position(ts.Pos()).Line
					switch t := ts.Type.(type) {
					case *ast.InterfaceType:
						st.interfaceTypes[typeName] = true
						st.pkgInterfaces[pg.pkgKey][typeName] = true
						st.addQualifiedInterface(pg.pkgName, typeName)
						if baseMod := path.Base(normalizeSlashPath(pg.modDir)); baseMod != "" && baseMod != "." {
							st.addQualifiedInterface(baseMod, typeName)
						}
						ifaceInfo := goInterfaceInfo{methods: map[string]goFuncSig{}}
						if t.Methods != nil {
							for _, m := range t.Methods.List {
								if len(m.Names) == 0 {
									ifaceInfo.hasEmbedded = true
									continue
								}
								if ft, okFT := m.Type.(*ast.FuncType); okFT {
									sig := extractGoFuncSig(ft)
									for _, mn := range m.Names {
										if mn != nil && mn.Name != "" {
											ifaceInfo.methods[mn.Name] = sig
										}
									}
								}
							}
						}
						pkg.interfaces[typeName] = ifaceInfo

					case *ast.StructType:
						if t.Fields == nil {
							continue
						}
						var fields []string
						var statusFields []string
						fieldTypes := map[string]string{}
						var embedded []string
						for _, f := range t.Fields.List {
							ft := exprTypeString(f.Type)
							if len(f.Names) == 0 {
								if cleanEmb := strings.TrimPrefix(ft, "*"); cleanEmb != "" {
									embedded = append(embedded, cleanEmb)
								}
								continue
							}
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
						pkg.structs[typeName] = goStructInfo{fields: fieldTypes, embedded: embedded}
						if isBusinessEntityTypeName(typeName, fields, statusFields) {
							st.entities = append(st.entities, &wfEntityFact{
								Name:         typeName,
								Module:       pg.modDir,
								PkgKey:       pg.pkgKey,
								Path:         pg.path,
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

			case token.VAR:
				for _, spec := range d.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					specType := ""
					if vs.Type != nil {
						specType = strings.TrimPrefix(exprTypeString(vs.Type), "*")
					}
					for idx, id := range vs.Names {
						if id == nil || id.Name == "" || id.Name == "_" {
							continue
						}
						pkg.declaredIdents[id.Name] = true
						vt := specType
						if vt == "" && idx < len(vs.Values) {
							vt = goCompositeLitTypeName(vs.Values[idx])
						}
						if vt != "" {
							pkg.pkgVars[id.Name] = vt
						}
						if idx < len(vs.Values) && (goIsHTTPClientLitWithTimeout(vs.Values[idx], pg.imports, pkg.pkgVarHasHTTPTimeout, nil) || goExprIsTimedTransportOrDialer(vs.Values[idx], pg.imports, pkg.pkgVarHasHTTPTimeout, nil)) {
							pkg.pkgVarHasHTTPTimeout[id.Name] = true
						}
					}
				}

			case token.CONST:
				var lastType string
				untypedGroup := &wfEnumFact{
					Name:         "Status",
					Module:       pg.modDir,
					PkgKey:       pg.pkgKey,
					Path:         pg.path,
					Line:         pg.fset.Position(d.Pos()).Line,
					Lang:         "go",
					StateAliases: map[string]string{},
					FromGoAST:    true,
				}
				lifecycleHits := 0
				for _, spec := range d.Specs {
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
						pkg.declaredIdents[id.Name] = true
						valLit := ""
						if idx < len(vs.Values) {
							if bl, okB := vs.Values[idx].(*ast.BasicLit); okB && bl.Kind == token.STRING {
								valLit = strings.Trim(bl.Value, `"'`+"`")
							}
						}
						if lastType != "" {
							if ef := ensureEnumForType(lastType, pg.fset.Position(vs.Pos()).Line); ef != nil {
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

		case *ast.FuncDecl:
			if d.Name == nil {
				continue
			}
			sig := extractGoFuncSig(d.Type)
			recvType := goReceiverTypeName(d)
			if recvType != "" {
				pkg.methods[recvType+"."+d.Name.Name] = sig
			} else {
				pkg.declaredIdents[d.Name.Name] = true
				pkg.funcs[d.Name.Name] = sig
			}
		}
	}
	for _, ef := range enumByType {
		if len(ef.States) >= 2 {
			st.enums = append(st.enums, ef)
		}
	}
}

func (st *wfWorkspaceState) collectGoHTTPTimeoutMetadata(pg *wfParsedGoFile) {
	pkg := st.ensureGoPackage(pg.pkgKey, pg.modDir, pg.pkgName)
	ast.Inspect(pg.astFile, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CompositeLit:
			stType := strings.TrimPrefix(exprTypeString(node.Type), "*")
			if stInfo, ok := pkg.structs[stType]; ok {
				for _, elt := range node.Elts {
					kv, okKV := elt.(*ast.KeyValueExpr)
					if !okKV {
						continue
					}
					kID, okK := kv.Key.(*ast.Ident)
					if !okK || kID.Name == "" {
						continue
					}
					if ft, hasField := stInfo.fields[kID.Name]; hasField && isGoHTTPClientTypeName(ft, pg.imports) {
						if goIsHTTPClientLitWithTimeout(kv.Value, pg.imports, pkg.pkgVarHasHTTPTimeout, nil) {
							pkg.structFieldHasHTTPTimeout[stType+"."+kID.Name] = true
						}
					}
				}
			}
		case *ast.AssignStmt:
			if len(node.Lhs) == 1 && len(node.Rhs) == 1 {
				if sel, okS := goUnwrapParens(node.Lhs[0]).(*ast.SelectorExpr); okS && sel.Sel != nil {
					if sel.Sel.Name == "Timeout" {
						if inner, okIn := goUnwrapParens(sel.X).(*ast.SelectorExpr); okIn && inner.Sel != nil {
							for stName, stInfo := range pkg.structs {
								if ft, okF := stInfo.fields[inner.Sel.Name]; okF && isGoHTTPClientTypeName(ft, pg.imports) {
									pkg.structFieldHasHTTPTimeout[stName+"."+inner.Sel.Name] = true
								}
							}
						}
					} else if goIsHTTPClientLitWithTimeout(node.Rhs[0], pg.imports, pkg.pkgVarHasHTTPTimeout, nil) {
						for stName, stInfo := range pkg.structs {
							if ft, okF := stInfo.fields[sel.Sel.Name]; okF && isGoHTTPClientTypeName(ft, pg.imports) {
								pkg.structFieldHasHTTPTimeout[stName+"."+sel.Sel.Name] = true
							}
						}
					}
				}
			}
		}
		return true
	})
}

func isGoHTTPClientTypeName(typeStr string, imports map[string]goFileImport) bool {
	clean := strings.TrimPrefix(strings.TrimSpace(typeStr), "*")
	dot := strings.LastIndexByte(clean, '.')
	if dot <= 0 {
		return false
	}
	pkgAlias := clean[:dot]
	typeName := clean[dot+1:]
	if typeName != "Client" {
		return false
	}
	if imp, ok := imports[pkgAlias]; ok && imp.importPath == "net/http" {
		return true
	}
	return clean == "http.Client"
}

func isGoHTTPTransportTypeName(typeStr string, imports map[string]goFileImport) bool {
	clean := strings.TrimPrefix(strings.TrimSpace(typeStr), "*")
	dot := strings.LastIndexByte(clean, '.')
	if dot <= 0 {
		return false
	}
	pkgAlias := clean[:dot]
	typeName := clean[dot+1:]
	if typeName != "Transport" {
		return false
	}
	if imp, ok := imports[pkgAlias]; ok && imp.importPath == "net/http" {
		return true
	}
	return clean == "http.Transport"
}

func isGoNetDialerTypeName(typeStr string, imports map[string]goFileImport) bool {
	clean := strings.TrimPrefix(strings.TrimSpace(typeStr), "*")
	dot := strings.LastIndexByte(clean, '.')
	if dot <= 0 {
		return false
	}
	pkgAlias := clean[:dot]
	typeName := clean[dot+1:]
	if typeName != "Dialer" {
		return false
	}
	if imp, ok := imports[pkgAlias]; ok && imp.importPath == "net" {
		return true
	}
	return clean == "net.Dialer"
}

func goExprIsTimedTransportOrDialer(expr ast.Expr, imports map[string]goFileImport, pkgTimed, localTimed map[string]bool) bool {
	expr = goUnwrapParens(expr)
	if expr == nil {
		return false
	}
	if u, ok := expr.(*ast.UnaryExpr); ok && u.Op == token.AND {
		expr = goUnwrapParens(u.X)
	}
	switch v := expr.(type) {
	case *ast.Ident:
		return (localTimed != nil && localTimed[v.Name]) || (pkgTimed != nil && pkgTimed[v.Name])
	case *ast.CompositeLit:
		tn := exprTypeString(v.Type)
		if isGoNetDialerTypeName(tn, imports) {
			for _, elt := range v.Elts {
				if kv, okKV := elt.(*ast.KeyValueExpr); okKV {
					if id, okID := kv.Key.(*ast.Ident); okID && id.Name == "Timeout" {
						return true
					}
				}
			}
			return false
		}
		if isGoHTTPTransportTypeName(tn, imports) {
			for _, elt := range v.Elts {
				kv, okKV := elt.(*ast.KeyValueExpr)
				if !okKV {
					continue
				}
				id, okID := kv.Key.(*ast.Ident)
				if !okID {
					continue
				}
				switch id.Name {
				case "ResponseHeaderTimeout", "TLSHandshakeTimeout", "ExpectContinueTimeout", "IdleConnTimeout":
					return true
				case "DialContext", "Dial":
					if sel, okSel := goUnwrapParens(kv.Value).(*ast.SelectorExpr); okSel {
						if goExprIsTimedTransportOrDialer(sel.X, imports, pkgTimed, localTimed) {
							return true
						}
					}
				}
			}
			return false
		}
	}
	return false
}

func goIsHTTPClientLitWithTimeout(expr ast.Expr, imports map[string]goFileImport, pkgTimed, localTimed map[string]bool) bool {
	expr = goUnwrapParens(expr)
	if u, ok := expr.(*ast.UnaryExpr); ok && u.Op == token.AND {
		expr = goUnwrapParens(u.X)
	}
	cl, ok := expr.(*ast.CompositeLit)
	if !ok {
		return false
	}
	if !isGoHTTPClientTypeName(exprTypeString(cl.Type), imports) {
		return false
	}
	for _, elt := range cl.Elts {
		if kv, okKV := elt.(*ast.KeyValueExpr); okKV {
			if id, okID := kv.Key.(*ast.Ident); okID {
				if id.Name == "Timeout" {
					return true
				}
				if id.Name == "Transport" && goExprIsTimedTransportOrDialer(kv.Value, imports, pkgTimed, localTimed) {
					return true
				}
			}
		}
	}
	return false
}

func goIsHTTPClientCompositeLit(expr ast.Expr, imports map[string]goFileImport) bool {
	expr = goUnwrapParens(expr)
	if u, ok := expr.(*ast.UnaryExpr); ok && u.Op == token.AND {
		expr = goUnwrapParens(u.X)
	}
	cl, ok := expr.(*ast.CompositeLit)
	if !ok {
		return false
	}
	return isGoHTTPClientTypeName(exprTypeString(cl.Type), imports)
}

func (st *wfWorkspaceState) inspectGoFileFunctions(pg *wfParsedGoFile) {
	pkg := st.ensureGoPackage(pg.pkgKey, pg.modDir, pg.pkgName)
	for _, decl := range pg.astFile.Decls {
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
		startLine := pg.fset.Position(fn.Pos()).Line
		endLine := pg.fset.Position(fn.End()).Line
		fnBodyText := extractLineRange(pg.lines, startLine, endLine)
		sig := extractGoFuncSig(fn.Type)

		ff := &wfFuncFact{
			Key:                 "func:" + pg.path + ":" + symName,
			Name:                fnName,
			Receiver:            recvType,
			Module:              pg.modDir,
			PkgKey:              pg.pkgKey,
			Path:                pg.path,
			Line:                startLine,
			EndLine:             endLine,
			Lang:                "go",
			IsExported:          ast.IsExported(fnName),
			IsConstructor:       isConstructorFuncName(fnName),
			IsGetter:            isReadOnlyGetterName(fnName),
			IsHTTPHandler:       isHTTPHandlerSignature(fn),
			ParamTypes:          sig.params,
			ReturnTypes:         sig.results,
			ReturnsError:        goFuncReturnsError(fn),
			HasTxBoundary:       isTxKeywordText(fnBodyText),
			HasRollbackOrComp:   isRollbackOrCompKeywordText(fnBodyText),
			HasIdempotencyGuard: isIdempotencyKeywordText(fnBodyText),
			HasLockOrCAS:        isLockOrCASKeywordText(fnBodyText),
			HasTimeout:          isTimeoutKeywordText(fnBodyText),
			HasRetryOrRecovery:  isRetryRecoveryKeywordText(fnBodyText),
			FromGoAST:           true,
			Stale:               pg.stale,
		}

		// Record parameter types & names to detect injected interfaces/callbacks, GORM hooks/tx, and Asynq consumers.
		paramNames := map[string]bool{}
		paramTypes := map[string]string{}
		hasGormDBParam := false
		if fn.Type != nil && fn.Type.Params != nil {
			for _, f := range fn.Type.Params.List {
				pt := strings.TrimPrefix(exprTypeString(f.Type), "*")
				lowPT := strings.ToLower(pt)
				if strings.HasSuffix(lowPT, "gorm.db") || lowPT == "gorm.db" {
					hasGormDBParam = true
				}
				if strings.HasSuffix(lowPT, "asynq.task") || lowPT == "asynq.task" {
					ff.addBoundaryTag("async_consumer")
				}
				for _, pn := range f.Names {
					if pn != nil && pn.Name != "" && pn.Name != "_" {
						paramNames[pn.Name] = true
						paramTypes[pn.Name] = pt
						lowPN := strings.ToLower(pn.Name)
						if (lowPN == "tx" || strings.HasPrefix(lowPN, "tx_")) && (strings.Contains(lowPT, "gorm.db") || strings.Contains(lowPT, "sql.tx")) {
							ff.HasTxBoundary = true
						}
					}
				}
			}
		}
		// Recognize Go GORM lifecycle hooks (BeforeSave, BeforeUpdate, AfterUpdate, AfterCreate, BeforeCreate, BeforeDelete, AfterDelete).
		if isGoGORMHookMethodName(fnName) && (recvType != "" || hasGormDBParam) {
			ff.HasORMHook = true
			ff.HasDynamicStateMutation = true
			ff.HasTxBoundary = true
			ff.addBoundaryTag("orm_hook")
			st.markModuleFlag(&st.moduleHasORMHook, pg.modDir)
		}

		// Inspect AST body in statement order for guards, mutations, calls, discards, RMW, boundaries.
		st.inspectGoFuncBody(pg, pkg, fn, ff, paramNames, paramTypes)

		// Only override getter flag if function executes actual mutations or storage/POST writes.
		clearGetterFlagIfMutating(ff)

		st.funcsByKey[ff.Key] = ff
		st.funcsByName[fnName] = append(st.funcsByName[fnName], ff)
		modKey := pg.modDir + "::" + fnName
		st.funcsByModuleName[modKey] = append(st.funcsByModuleName[modKey], ff)
	}
}

func isGoGORMHookMethodName(name string) bool {
	switch name {
	case "BeforeSave", "AfterSave", "BeforeCreate", "AfterCreate",
		"BeforeUpdate", "AfterUpdate", "BeforeDelete", "AfterDelete":
		return true
	default:
		return false
	}
}

func goReceiverTypeName(fn *ast.FuncDecl) string {
	if fn == nil || fn.Recv == nil || len(fn.Recv.List) == 0 {
		return ""
	}
	t := goUnwrapParens(fn.Recv.List[0].Type)
	if star, ok := t.(*ast.StarExpr); ok {
		t = goUnwrapParens(star.X)
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func goReceiverTypeParamNames(recv *ast.FieldList) []string {
	if recv == nil {
		return nil
	}
	var names []string
	for _, f := range recv.List {
		t := goUnwrapParens(f.Type)
		if star, ok := t.(*ast.StarExpr); ok {
			t = goUnwrapParens(star.X)
		}
		switch idx := t.(type) {
		case *ast.IndexExpr:
			if id, ok := goUnwrapParens(idx.Index).(*ast.Ident); ok && id.Name != "" && id.Name != "_" {
				names = append(names, id.Name)
			}
		case *ast.IndexListExpr:
			for _, arg := range idx.Indices {
				if id, ok := goUnwrapParens(arg).(*ast.Ident); ok && id.Name != "" && id.Name != "_" {
					names = append(names, id.Name)
				}
			}
		}
	}
	return names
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
	switch fn := goUnwrapParens(call.Fun).(type) {
	case *ast.Ident:
		return fn.Name, fn.Name
	case *ast.SelectorExpr:
		leaf = fn.Sel.Name
		left := exprTypeString(fn.X)
		if left == "" {
			if innerCall, okIC := goUnwrapParens(fn.X).(*ast.CallExpr); okIC {
				innerFull, _ := goCallFullName(innerCall)
				left = innerFull
			}
		}
		if left == "" {
			return leaf, leaf
		}
		return left + "." + leaf, leaf
	default:
		return "", ""
	}
}
