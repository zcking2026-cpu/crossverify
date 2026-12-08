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

var goStdlibErrorFuncs = map[string][]string{
	"os.WriteFile":               {"error"},
	"os.Remove":                  {"error"},
	"os.RemoveAll":               {"error"},
	"os.Rename":                  {"error"},
	"os.Mkdir":                   {"error"},
	"os.MkdirAll":                {"error"},
	"os.Chmod":                   {"error"},
	"os.Chown":                   {"error"},
	"os.Truncate":                {"error"},
	"os.Symlink":                 {"error"},
	"os.Link":                    {"error"},
	"os.Setenv":                  {"error"},
	"os.Unsetenv":                {"error"},
	"io/ioutil.WriteFile":        {"error"},
	"fmt.Fprintf":                {"int", "error"},
	"fmt.Fprintln":               {"int", "error"},
	"fmt.Fprint":                 {"int", "error"},
	"io.Copy":                    {"int64", "error"},
	"io.CopyN":                   {"int64", "error"},
	"io.CopyBuffer":              {"int64", "error"},
	"io.WriteString":             {"int", "error"},
	"encoding/json.Unmarshal":    {"error"},
	"net/http.Post":              {"*http.Response", "error"},
	"net/http.PostForm":          {"*http.Response", "error"},
	"net/http.Get":               {"*http.Response", "error"},
	"net/http.Head":              {"*http.Response", "error"},
	"net/http.ListenAndServe":    {"error"},
	"net/http.ListenAndServeTLS": {"error"},
}

var goStdlibMethodSigs = map[string][]string{
	"database/sql.DB.Exec":          {"sql.Result", "error"},
	"database/sql.DB.ExecContext":   {"sql.Result", "error"},
	"database/sql.DB.Close":         {"error"},
	"database/sql.DB.Ping":          {"error"},
	"database/sql.DB.PingContext":   {"error"},
	"database/sql.Tx.Commit":        {"error"},
	"database/sql.Tx.Rollback":      {"error"},
	"database/sql.Tx.Exec":          {"sql.Result", "error"},
	"database/sql.Tx.ExecContext":   {"sql.Result", "error"},
	"database/sql.Stmt.Exec":        {"sql.Result", "error"},
	"database/sql.Stmt.ExecContext": {"sql.Result", "error"},
	"database/sql.Rows.Close":       {"error"},
	"os.File.Write":                 {"int", "error"},
	"os.File.WriteString":           {"int", "error"},
	"os.File.Sync":                  {"error"},
	"os.File.Close":                 {"error"},
	"net/http.Client.Do":            {"*http.Response", "error"},
	"net/http.Client.Post":          {"*http.Response", "error"},
	"net/http.Client.PostForm":      {"*http.Response", "error"},
	"net/http.Client.Get":           {"*http.Response", "error"},
	"net/http.Client.Head":          {"*http.Response", "error"},
	"bufio.Writer.Flush":            {"error"},
	"encoding/json.Encoder.Encode":  {"error"},
	"encoding/json.Decoder.Decode":  {"error"},
}

var goStdlibReturnTypes = map[string][]string{
	"database/sql.Open":              {"*sql.DB", "error"},
	"database/sql.DB.Begin":          {"*sql.Tx", "error"},
	"database/sql.DB.BeginTx":        {"*sql.Tx", "error"},
	"database/sql.DB.Prepare":        {"*sql.Stmt", "error"},
	"database/sql.DB.PrepareContext": {"*sql.Stmt", "error"},
	"database/sql.DB.Query":          {"*sql.Rows", "error"},
	"database/sql.DB.QueryContext":   {"*sql.Rows", "error"},
	"os.Open":                        {"*os.File", "error"},
	"os.Create":                      {"*os.File", "error"},
	"os.OpenFile":                    {"*os.File", "error"},
	"bufio.NewWriter":                {"*bufio.Writer"},
	"encoding/json.NewEncoder":       {"*json.Encoder"},
	"encoding/json.NewDecoder":       {"*json.Decoder"},
	"reflect.ValueOf":                {"reflect.Value"},
	"reflect.New":                    {"reflect.Value"},
	"reflect.Indirect":               {"reflect.Value"},
	"reflect.TypeOf":                 {"reflect.Type"},
	"crypto/sha256.New":              {"hash.Hash"},
	"crypto/sha512.New":              {"hash.Hash"},
	"crypto/sha1.New":                {"hash.Hash"},
	"crypto/md5.New":                 {"hash.Hash"},
	"crypto/hmac.New":                {"hash.Hash"},
	"hash/fnv.New32":                 {"hash.Hash32"},
	"hash/fnv.New32a":                {"hash.Hash32"},
	"hash/fnv.New64":                 {"hash.Hash64"},
	"hash/fnv.New64a":                {"hash.Hash64"},
	"bytes.NewBuffer":                {"*bytes.Buffer"},
	"bytes.NewBufferString":          {"*bytes.Buffer"},
}

func goIsInfallibleWriterType(typeName string) bool {
	t := strings.TrimPrefix(strings.TrimSpace(typeName), "*")
	switch t {
	case "hash.Hash", "hash.Hash32", "hash.Hash64", "bytes.Buffer", "strings.Builder":
		return true
	}
	return false
}

func goIsBestEffortCleanupCall(full, leaf string) bool {
	switch strings.ToLower(strings.TrimSpace(leaf)) {
	case "close", "rollback", "remove", "removeall", "unsetenv", "flush", "cancel", "release", "abort", "cleanup", "dispose":
		return true
	}
	low := strings.ToLower(strings.TrimSpace(full))
	return strings.HasSuffix(low, ".close") ||
		strings.HasSuffix(low, ".rollback") ||
		strings.HasSuffix(low, ".remove") ||
		strings.HasSuffix(low, ".removeall") ||
		strings.HasSuffix(low, ".flush")
}

func goIsErrNotNilCond(cond ast.Expr) bool {
	bin, ok := goUnwrapParens(cond).(*ast.BinaryExpr)
	if !ok || bin.Op != token.NEQ {
		return false
	}
	isNil := func(e ast.Expr) bool {
		id, okI := goUnwrapParens(e).(*ast.Ident)
		return okI && id.Name == "nil"
	}
	isErrIdent := func(e ast.Expr) bool {
		id, okI := goUnwrapParens(e).(*ast.Ident)
		if !okI {
			return false
		}
		low := strings.ToLower(id.Name)
		return low == "err" || strings.HasSuffix(low, "err") || strings.HasPrefix(low, "err_")
	}
	return (isErrIdent(bin.X) && isNil(bin.Y)) || (isErrIdent(bin.Y) && isNil(bin.X))
}

var goConcreteStdlibTypes = map[string]bool{
	"sql.DB":        true,
	"sql.Tx":        true,
	"sql.Stmt":      true,
	"sql.Rows":      true,
	"os.File":       true,
	"http.Client":   true,
	"http.Request":  true,
	"bufio.Writer":  true,
	"json.Encoder":  true,
	"json.Decoder":  true,
	"reflect.Value": true,
	"reflect.Type":  true,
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
						if idx < len(vs.Values) && goIsHTTPClientLitWithTimeout(vs.Values[idx], pg.imports) {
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
						if goIsHTTPClientLitWithTimeout(kv.Value, pg.imports) {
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
					} else if goIsHTTPClientLitWithTimeout(node.Rhs[0], pg.imports) {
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

func goIsHTTPClientLitWithTimeout(expr ast.Expr, imports map[string]goFileImport) bool {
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
			if id, okID := kv.Key.(*ast.Ident); okID && id.Name == "Timeout" {
				return true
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
			return leaf, leaf
		}
		return left + "." + leaf, leaf
	default:
		return "", ""
	}
}

type goResolvedCallSig struct {
	known          bool
	unambiguous    bool
	resultTypes    []string
	plausibleWrite bool
}

var goReflectDynamicMethods = map[string]bool{
	"ValueOf": true, "MethodByName": true, "FieldByName": true, "FieldByIndex": true, "Field": true,
	"Set": true, "SetString": true, "SetInt": true, "SetUint": true, "SetBool": true,
	"SetFloat": true, "SetBytes": true, "SetPointer": true, "SetMapIndex": true, "SetZero": true,
	"Call": true, "CallSlice": true, "New": true, "Indirect": true, "Elem": true, "MakeFunc": true,
}

func (st *wfWorkspaceState) inspectGoFuncBody(
	pg *wfParsedGoFile,
	pkg *goPackageInfo,
	fn *ast.FuncDecl,
	ff *wfFuncFact,
	paramNames map[string]bool,
	paramTypes map[string]string,
) {
	fset := pg.fset
	src := pg.src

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
	varHasHTTPTimeout := lex.varHasHTTPTimeout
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

	isLocalDeclared := func(name string) bool {
		return lex.activeVars[name]
	}
	isLocalOrPkgIdent := func(name string) bool {
		return lex.activeVars[name] || lex.localTypes[name] || pkg.declaredIdents[name]
	}
	isExprProvenIODiscard := func(expr ast.Expr) bool {
		expr = goUnwrapParens(expr)
		if expr == nil {
			return false
		}
		switch e := expr.(type) {
		case *ast.Ident:
			return lex.activeVars[e.Name] && lex.varIsDiscard[e.Name]
		case *ast.SelectorExpr:
			if e.Sel == nil || e.Sel.Name != "Discard" {
				return false
			}
			if xID, okXI := goUnwrapParens(e.X).(*ast.Ident); okXI && !isLocalOrPkgIdent(xID.Name) {
				if impA, okIA := pg.imports[xID.Name]; okIA && impA.importPath == "io" {
					return true
				}
			}
		}
		return false
	}
	isExprLocalTypeShadowed := func(expr ast.Expr) bool {
		expr = goUnwrapParens(expr)
		if u, ok := expr.(*ast.UnaryExpr); ok && u.Op == token.AND {
			expr = goUnwrapParens(u.X)
		}
		if s, ok := expr.(*ast.StarExpr); ok {
			expr = goUnwrapParens(s.X)
		}
		switch v := expr.(type) {
		case *ast.Ident:
			if lex.activeVars[v.Name] {
				if lex.varTypeShadowed[v.Name] {
					return true
				}
				t := strings.TrimPrefix(strings.TrimSpace(lex.varTypes[v.Name]), "*")
				return t != "" && lex.localTypes[t]
			}
		case *ast.CompositeLit:
			tn := strings.TrimPrefix(exprTypeString(v.Type), "*")
			return tn != "" && lex.localTypes[tn]
		}
		return false
	}
	isInterfaceType := func(cleanType string) bool {
		if cleanType == "" || lex.localTypes[cleanType] {
			return false
		}
		if goConcreteStdlibTypes[cleanType] {
			return false
		}
		if _, ok := pkg.interfaces[cleanType]; ok {
			return true
		}
		if _, isStruct := pkg.structs[cleanType]; isStruct {
			return false
		}
		if strings.HasPrefix(cleanType, "interface{") || cleanType == "any" {
			return true
		}
		if st.pkgInterfaces != nil && st.pkgInterfaces[pg.pkgKey][cleanType] {
			return true
		}
		return st.interfaceTypes[cleanType]
	}

	var resolveExprType func(expr ast.Expr) (cleanType string, shadowedOrAmbig bool)
	var resolveCallResultsRec func(call *ast.CallExpr) []string

	resolveStructFieldType := func(structName, fieldName string) (string, bool) {
		seen := map[string]bool{}
		q := []string{structName}
		for len(q) > 0 {
			cur := q[0]
			q = q[1:]
			if seen[cur] {
				continue
			}
			seen[cur] = true
			stInfo, ok := pkg.structs[cur]
			if !ok {
				continue
			}
			if ft, okF := stInfo.fields[fieldName]; okF {
				return ft, true
			}
			for _, emb := range stInfo.embedded {
				if !seen[emb] {
					q = append(q, emb)
				}
			}
		}
		return "", false
	}

	resolveExprType = func(expr ast.Expr) (string, bool) {
		expr = goUnwrapParens(expr)
		if expr == nil {
			return "", true
		}
		if u, ok := expr.(*ast.UnaryExpr); ok && u.Op == token.AND {
			expr = goUnwrapParens(u.X)
		}
		if s, ok := expr.(*ast.StarExpr); ok {
			expr = goUnwrapParens(s.X)
		}
		switch v := expr.(type) {
		case *ast.Ident:
			if lex.activeVars[v.Name] {
				t := strings.TrimPrefix(strings.TrimSpace(lex.varTypes[v.Name]), "*")
				_, shadowsImp := pg.imports[v.Name]
				return t, shadowsImp || t == "" || lex.localTypes[t] || lex.varTypeShadowed[v.Name]
			}
			if pt, ok := pkg.pkgVars[v.Name]; ok {
				return strings.TrimPrefix(pt, "*"), false
			}
			return "", true
		case *ast.SelectorExpr:
			if v.Sel == nil {
				return "", true
			}
			if id, okID := goUnwrapParens(v.X).(*ast.Ident); okID && !isLocalOrPkgIdent(id.Name) {
				if imp, okImp := pg.imports[id.Name]; okImp {
					if imp.importPath == "net/http" && v.Sel.Name == "DefaultClient" {
						return "http.Client", imp.explicitAlias
					}
					if imp.importPath == "io" && v.Sel.Name == "Discard" {
						return "io.Writer", false
					}
				}
			}
			baseType, baseAmbig := resolveExprType(v.X)
			if baseType != "" && !strings.Contains(baseType, ".") && !lex.localTypes[baseType] && !isExprLocalTypeShadowed(v.X) {
				if ft, okF := resolveStructFieldType(baseType, v.Sel.Name); okF {
					cleanFT := strings.TrimPrefix(ft, "*")
					return cleanFT, baseAmbig || lex.localTypes[cleanFT]
				}
			}
			return "", true
		case *ast.CompositeLit:
			tn := strings.TrimPrefix(exprTypeString(v.Type), "*")
			return tn, tn == "" || lex.localTypes[tn]
		case *ast.CallExpr:
			if resolveCallResultsRec != nil {
				results := resolveCallResultsRec(v)
				if len(results) == 1 {
					cleanR := strings.TrimPrefix(results[0], "*")
					return cleanR, lex.localTypes[cleanR]
				}
			}
			return "", true
		default:
			return "", true
		}
	}
	resolveCallResultsRec = func(call *ast.CallExpr) []string {
		if call == nil {
			return nil
		}
		switch fun := goUnwrapParens(call.Fun).(type) {
		case *ast.Ident:
			if isLocalDeclared(fun.Name) || lex.localTypes[fun.Name] || pg.hasDotImport {
				return nil
			}
			if sig, ok := pkg.funcs[fun.Name]; ok {
				return sig.results
			}
		case *ast.SelectorExpr:
			if fun.Sel == nil {
				return nil
			}
			method := fun.Sel.Name
			if id, okID := goUnwrapParens(fun.X).(*ast.Ident); okID && !isLocalOrPkgIdent(id.Name) {
				if imp, okImp := pg.imports[id.Name]; okImp && !imp.explicitAlias {
					if res, okStd := goStdlibReturnTypes[imp.importPath+"."+method]; okStd {
						return res
					}
				}
			}
			recvType, ambig := resolveExprType(fun.X)
			if !ambig && recvType != "" {
				if dot := strings.LastIndexByte(recvType, '.'); dot > 0 {
					pkgAlias := recvType[:dot]
					tName := recvType[dot+1:]
					if imp, okImp := pg.imports[pkgAlias]; okImp && !imp.explicitAlias {
						if res, okStd := goStdlibReturnTypes[imp.importPath+"."+tName+"."+method]; okStd {
							return res
						}
					}
				} else if !lex.localTypes[recvType] {
					if sig, okM := pkg.methods[recvType+"."+method]; okM {
						return sig.results
					}
					if iface, okI := pkg.interfaces[recvType]; okI {
						if sig, okIM := iface.methods[method]; okIM {
							return sig.results
						}
					}
				}
			}
		}
		return nil
	}

	isGoInfallibleWriterCall := func(call *ast.CallExpr) bool {
		if call == nil {
			return false
		}
		sel, okS := goUnwrapParens(call.Fun).(*ast.SelectorExpr)
		if !okS || sel.Sel == nil {
			return false
		}
		if len(call.Args) > 0 {
			if pkgID, okP := goUnwrapParens(sel.X).(*ast.Ident); okP && !isLocalOrPkgIdent(pkgID.Name) {
				if imp, okImp := pg.imports[pkgID.Name]; okImp {
					stdKey := imp.importPath + "." + sel.Sel.Name
					if stdKey == "fmt.Fprintf" || stdKey == "fmt.Fprintln" || stdKey == "fmt.Fprint" || stdKey == "io.WriteString" {
						arg0 := goUnwrapParens(call.Args[0])
						if ue, okU := arg0.(*ast.UnaryExpr); okU && ue.Op == token.AND {
							arg0 = goUnwrapParens(ue.X)
						}
						if rt, amb := resolveExprType(arg0); !amb && goIsInfallibleWriterType(rt) {
							return true
						}
						if isExprProvenIODiscard(arg0) {
							return true
						}
					}
				}
			}
		}
		if sel.Sel.Name == "Write" || sel.Sel.Name == "WriteString" {
			recv := goUnwrapParens(sel.X)
			if isExprProvenIODiscard(recv) {
				return true
			}
			if rt, amb := resolveExprType(recv); !amb && goIsInfallibleWriterType(rt) {
				return true
			}
		}
		return false
	}

	resolveCallSigForDiscard := func(call *ast.CallExpr) goResolvedCallSig {
		if call == nil {
			return goResolvedCallSig{}
		}
		full, leaf := goCallFullName(call)
		plausible := isWriteSideEffectName(full, leaf) || isOutboundHTTPClientCall(full, leaf)
		shadowedErrorType := pkg.definedTypes["error"] || lex.localTypes["error"]

		switch fun := goUnwrapParens(call.Fun).(type) {
		case *ast.Ident:
			fnName := fun.Name
			if fnName == "delete" || fnName == "close" || fnName == "copy" || fnName == "print" || fnName == "println" || fnName == "append" || fnName == "len" || fnName == "cap" {
				return goResolvedCallSig{}
			}
			if lex.localTypes[fnName] {
				return goResolvedCallSig{}
			}
			if isLocalDeclared(fnName) {
				// Local variable or callback parameter shadows package functions.
				ft := strings.TrimSpace(varTypes[fnName])
				if strings.HasPrefix(ft, "func(") && !strings.Contains(ft, "error") {
					// Explicit non-error callback type like func(string) int -> definitely non-error.
					return goResolvedCallSig{known: true, unambiguous: false, resultTypes: []string{"non_error"}}
				}
				return goResolvedCallSig{known: false, unambiguous: false, plausibleWrite: plausible || strings.Contains(ft, "error")}
			}
			if sig, ok := pkg.funcs[fnName]; ok {
				return goResolvedCallSig{
					known:          true,
					unambiguous:    !pg.hasDotImport && !shadowedErrorType,
					resultTypes:    sig.results,
					plausibleWrite: plausible,
				}
			}
			return goResolvedCallSig{known: false, unambiguous: false, plausibleWrite: plausible}

		case *ast.SelectorExpr:
			if fun.Sel == nil {
				return goResolvedCallSig{}
			}
			method := fun.Sel.Name
			if id, okID := goUnwrapParens(fun.X).(*ast.Ident); okID && !isLocalOrPkgIdent(id.Name) {
				if imp, okImp := pg.imports[id.Name]; okImp {
					key := imp.importPath + "." + method
					if res, okStd := goStdlibErrorFuncs[key]; okStd {
						return goResolvedCallSig{
							known:          true,
							unambiguous:    !imp.explicitAlias && !shadowedErrorType && !pg.hasDotImport,
							resultTypes:    res,
							plausibleWrite: true,
						}
					}
					if imp.importPath == "fmt" || imp.importPath == "strings" || imp.importPath == "bytes" || imp.importPath == "strconv" {
						return goResolvedCallSig{}
					}
					return goResolvedCallSig{known: false, unambiguous: false, plausibleWrite: plausible}
				}
			}

			recvType, ambig := resolveExprType(fun.X)
			if recvType != "" {
				if dot := strings.LastIndexByte(recvType, '.'); dot > 0 {
					pkgAlias := recvType[:dot]
					tName := recvType[dot+1:]
					if imp, okImp := pg.imports[pkgAlias]; okImp {
						key := imp.importPath + "." + tName + "." + method
						if res, okStd := goStdlibMethodSigs[key]; okStd {
							return goResolvedCallSig{
								known:          true,
								unambiguous:    !ambig && !imp.explicitAlias && !shadowedErrorType && !pg.hasDotImport,
								resultTypes:    res,
								plausibleWrite: true,
							}
						}
					}
					return goResolvedCallSig{known: false, unambiguous: false, plausibleWrite: plausible}
				}
				if lex.localTypes[recvType] || isExprLocalTypeShadowed(fun.X) {
					return goResolvedCallSig{known: false, unambiguous: false, plausibleWrite: plausible}
				}
				if sig, okM := pkg.methods[recvType+"."+method]; okM {
					return goResolvedCallSig{
						known:          true,
						unambiguous:    !ambig && pkg.definedTypes[recvType] && !shadowedErrorType && !pg.hasDotImport,
						resultTypes:    sig.results,
						plausibleWrite: plausible,
					}
				}
				if iface, okI := pkg.interfaces[recvType]; okI {
					if sig, okIM := iface.methods[method]; okIM {
						return goResolvedCallSig{
							known:          true,
							unambiguous:    !ambig && pkg.definedTypes[recvType] && !shadowedErrorType && !pg.hasDotImport,
							resultTypes:    sig.results,
							plausibleWrite: plausible,
						}
					}
				}
			}
			return goResolvedCallSig{known: false, unambiguous: false, plausibleWrite: plausible}

		default:
			return goResolvedCallSig{known: false, unambiguous: false, plausibleWrite: plausible}
		}
	}

	isGoReflectDynamicCall := func(call *ast.CallExpr) bool {
		if call == nil {
			return false
		}
		sel, ok := goUnwrapParens(call.Fun).(*ast.SelectorExpr)
		if !ok || sel.Sel == nil {
			return false
		}
		method := sel.Sel.Name
		if !goReflectDynamicMethods[method] {
			return false
		}
		// Walk down selector/call chain to see if root is stdlib `reflect` or a `reflect.Value`/`reflect.Type` var.
		cur := goUnwrapParens(sel.X)
		for cur != nil {
			switch x := cur.(type) {
			case *ast.Ident:
				if !isLocalOrPkgIdent(x.Name) {
					if imp, ok := pg.imports[x.Name]; ok && imp.importPath == "reflect" {
						return true
					}
				}
				if t := varTypes[x.Name]; t == "reflect.Value" || t == "reflect.Type" {
					return true
				}
				return false
			case *ast.CallExpr:
				if cSel, okCS := goUnwrapParens(x.Fun).(*ast.SelectorExpr); okCS {
					cur = goUnwrapParens(cSel.X)
					continue
				}
				return false
			case *ast.SelectorExpr:
				cur = goUnwrapParens(x.X)
			default:
				return false
			}
		}
		return false
	}

	hasAnyErrorCheck := false
	seenReadLine := 0
	var rmwCandidate *wfRMWSite
	mutatedStateBeforeCall := false
	rawCallsSeen := map[string]bool{}

	checkExternalSDKByImportOrType := func(call *ast.CallExpr, full, leaf, recvType string) bool {
		if isExternalServiceSDKCall(full, leaf, recvType) {
			return true
		}
		if sel, ok := goUnwrapParens(call.Fun).(*ast.SelectorExpr); ok {
			if id, okID := goUnwrapParens(sel.X).(*ast.Ident); okID && !isLocalOrPkgIdent(id.Name) {
				if imp, okImp := pg.imports[id.Name]; okImp {
					lowImp := strings.ToLower(imp.importPath)
					for _, sdk := range []string{"grpc", "kafka", "sarama", "nats", "sqs", "pubsub", "go-redis", "stripe", "aws-sdk", "resty", "fasthttp"} {
						if strings.Contains(lowImp, sdk) {
							return true
						}
					}
				}
			}
		}
		if dot := strings.IndexByte(recvType, '.'); dot > 0 {
			pkgAlias := recvType[:dot]
			if imp, okImp := pg.imports[pkgAlias]; okImp {
				lowImp := strings.ToLower(imp.importPath)
				for _, sdk := range []string{"grpc", "kafka", "sarama", "nats", "sqs", "pubsub", "go-redis", "stripe", "aws-sdk", "resty", "fasthttp"} {
					if strings.Contains(lowImp, sdk) {
						return true
					}
				}
			}
		}
		return false
	}

	inferEntityFromExpr := func(x ast.Expr, fallback string) (entity string, heuristic bool) {
		x = goUnwrapParens(x)
		if star, okS := x.(*ast.StarExpr); okS {
			x = goUnwrapParens(star.X)
		}
		switch v := x.(type) {
		case *ast.Ident:
			if t := strings.TrimPrefix(varTypes[v.Name], "*"); t != "" && !strings.HasPrefix(t, "interface{") && t != "any" {
				return t, false
			}
			if pt := strings.TrimPrefix(pkg.pkgVars[v.Name], "*"); pt != "" && !strings.HasPrefix(pt, "interface{") && pt != "any" {
				return pt, false
			}
			if v.Name != "" && !strings.EqualFold(v.Name, "self") && !strings.EqualFold(v.Name, "this") {
				return strings.Title(v.Name), true
			}
		case *ast.SelectorExpr:
			if ft, ambig := resolveExprType(x); !ambig && ft != "" && !strings.HasPrefix(ft, "interface{") && ft != "any" {
				return strings.TrimPrefix(ft, "*"), false
			}
			if v.Sel != nil && v.Sel.Name != "" {
				if t := strings.TrimPrefix(varTypes[v.Sel.Name], "*"); t != "" {
					return t, true
				}
				return strings.Title(v.Sel.Name), true
			}
		}
		if fallback != "" {
			return fallback, true
		}
		return ff.Receiver, true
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
					entity, _ = inferEntityFromExpr(node.X, "")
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
	errCleanupDepth := 0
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
			if e.Op == token.ARROW {
				ff.HasAsyncBoundary = true
				st.asyncBoundaryCount++
				cLine := fset.Position(e.Pos()).Line
				cOrder := 0
				if !inDefer {
					cOrder = allocOrder()
				}
				ff.AsyncSites = append(ff.AsyncSites, wfCallSite{FuncKey: ff.Key, Name: "<- chan", Line: cLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
			}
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
				cLine := fset.Position(kv.Pos()).Line
				ent := tName
				entHeuristic := false
				if ent == "" || strings.HasPrefix(ent, "struct{") {
					ent = ff.Receiver
					entHeuristic = true
				}
				mutatedStateBeforeCall = true
				ff.StatusMutations = append(ff.StatusMutations, wfStatusMutation{
					Entity:          ent,
					FieldName:       kIdent.Name,
					ToState:         toVal,
					IsDynamicTo:     isDyn,
					EntityHeuristic: entHeuristic,
					Line:            cLine,
					Guarded:         true, // literal construction initializes a new value
				})
				st.transitions = append(st.transitions, wfTransitionFact{
					Entity:          ent,
					FieldName:       kIdent.Name,
					ToState:         toVal,
					IsDynamicTo:     isDyn,
					EntityHeuristic: entHeuristic,
					FuncKey:         ff.Key,
					TriggerSymbol:   ff.Name,
					GuardSummary:    "struct initialization",
					Module:          ff.Module,
					Path:            ff.Path,
					Line:            cLine,
					Lang:            "go",
					Guarded:         true,
					FromGoAST:       true,
				})
			}

		case *ast.FuncLit:
			if e.Body != nil {
				preDiscard := cloneBoolMap(lex.varIsDiscard)
				litScope := newGoBlockScope()
				declareFuncLitScopeVars(litScope, e.Type, lex)
				scGid, litPath := allocConditionalPath(branchPath, inLoop)
				walkStmts(e.Body.List, "", map[string]string{}, litPath, inDefer, inLoop, litScope)
				litScope.restoreTypesOnly(lex)
				setBoolMap(lex.varIsDiscard, intersectBoolMaps(preDiscard, lex.varIsDiscard))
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
					declareFuncLitScopeVars(litScope, fl.Type, lex)
					walkStmts(fl.Body.List, "", map[string]string{}, branchPath, inDefer, inLoop, litScope)
					litScope.restoreTypesOnly(lex)
				}
				return
			}
			recordExprCalls(e.Fun, branchPath, inDefer, inLoop)
			for _, arg := range e.Args {
				recordExprCalls(arg, branchPath, inDefer, inLoop)
			}

			cLine := fset.Position(e.Pos()).Line
			cOrder := 0
			if !inDefer {
				cOrder = allocOrder()
			}
			fun := goUnwrapParens(e.Fun)
			full, leaf := goCallFullName(e)

			// 1. Check reflect.* dynamic calls/mutations.
			if isGoReflectDynamicCall(e) {
				ff.HasDynamicCall = true
				ff.HasUnresolvedCall = true
				ff.HasDynamicStateMutation = true
				st.dynamicCallCount++
				st.unresolvedCallSiteCount++
				if full != "" && !rawCallsSeen[full] {
					rawCallsSeen[full] = true
					ff.RawCalls = append(ff.RawCalls, full)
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
				if id, okID := goUnwrapParens(fv.X).(*ast.Ident); okID && !isLocalDeclared(id.Name) {
					if _, isGenericFunc := pkg.funcs[id.Name]; isGenericFunc {
						break
					}
					if _, isType := pkg.definedTypes[id.Name]; isType {
						break
					}
				}
				isDynamic = true
			case *ast.IndexListExpr:
				if id, okID := goUnwrapParens(fv.X).(*ast.Ident); okID && !isLocalDeclared(id.Name) {
					if _, isGenericFunc := pkg.funcs[id.Name]; isGenericFunc {
						break
					}
					if _, isType := pkg.definedTypes[id.Name]; isType {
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
					if rt, _ := resolveExprType(sx); rt == "" {
						isDynamic = true
					}
				}
			case *ast.Ident:
				if isLocalDeclared(fv.Name) {
					isDynamic = true
				}
			}

			if isDynamic {
				ff.HasDynamicCall = true
				ff.HasUnresolvedCall = true
				st.dynamicCallCount++
				st.unresolvedCallSiteCount++
				if isInterfaceTypeAssert {
					ff.HasInterfaceCall = true
					st.interfaceCallCount++
				}
				if full != "" {
					if !rawCallsSeen[full] {
						rawCallsSeen[full] = true
						ff.RawCalls = append(ff.RawCalls, full)
					}
					if !inDefer && isOutboundHTTPClientCall(full, leaf) {
						site := wfCallSite{FuncKey: ff.Key, Name: full, Line: cLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)}
						ff.OutboundHTTPCalls = append(ff.OutboundHTTPCalls, site)
						if mutatedStateBeforeCall {
							postStateFallibleCalls = append(postStateFallibleCalls, site)
						}
					} else if !inDefer && isWriteSideEffectName(full, leaf) {
						site := wfCallSite{FuncKey: ff.Key, Name: full, Line: cLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)}
						ff.WriteCalls = append(ff.WriteCalls, site)
						if mutatedStateBeforeCall {
							postStateFallibleCalls = append(postStateFallibleCalls, site)
						}
					}
				}
				return
			}

			if full == "" {
				return
			}
			if !rawCallsSeen[full] {
				rawCallsSeen[full] = true
				ff.RawCalls = append(ff.RawCalls, full)
			}

			// 3. Check receiver type on selector calls BEFORE any write/read/HTTP early return!
			var recvType string
			isCustomHTTPClient := false
			isCustomHTTPClientMethod := false
			isInterfaceRecv := false
			if sel, okSel := fun.(*ast.SelectorExpr); okSel && sel.Sel != nil {
				rt, _ := resolveExprType(sel.X)
				recvType = rt
				rootIdent := strings.Split(full, ".")[0]
				if strings.HasPrefix(rt, "func(") {
					ff.HasDynamicCall = true
					ff.HasUnresolvedCall = true
					st.dynamicCallCount++
					st.unresolvedCallSiteCount++
				} else if !isStdHTTPOrCtxParam(rootIdent, rt) && isInterfaceType(rt) {
					isInterfaceRecv = true
					ff.HasInterfaceCall = true
					ff.HasUnresolvedCall = true
					st.interfaceCallCount++
					st.unresolvedCallSiteCount++
				}
				// Check custom *http.Client / http.Client receiver.
				if isGoHTTPClientTypeName(rt, pg.imports) || goIsHTTPClientCompositeLit(sel.X, pg.imports) {
					isCustomHTTPClient = true
					mName := sel.Sel.Name
					if mName == "Do" || mName == "Get" || mName == "Post" || mName == "PostForm" || mName == "Head" {
						isCustomHTTPClientMethod = true
						if id, okID := goUnwrapParens(sel.X).(*ast.Ident); okID {
							if varHasHTTPTimeout[id.Name] || (pkg.pkgVars[id.Name] != "" && pkg.pkgVarHasHTTPTimeout[id.Name]) {
								ff.HasTimeout = true
							}
						} else if innerSel, okIS := goUnwrapParens(sel.X).(*ast.SelectorExpr); okIS && innerSel.Sel != nil {
							baseT, _ := resolveExprType(innerSel.X)
							if baseT != "" && pkg.structFieldHasHTTPTimeout[baseT+"."+innerSel.Sel.Name] {
								ff.HasTimeout = true
							}
						} else if goIsHTTPClientLitWithTimeout(sel.X, pg.imports) {
							ff.HasTimeout = true
						}
					}
				}
			}

			isHTTP := isOutboundHTTPClientCall(full, leaf) || isCustomHTTPClientMethod
			isExtSDK := checkExternalSDKByImportOrType(e, full, leaf, recvType) || isCustomHTTPClient
			isWrite := isWriteSideEffectName(full, leaf)
			isRead := isReadStoreCallName(full, leaf) && !isCustomHTTPClientMethod

			if isExtSDK {
				ff.HasExternalServiceCall = true
				st.externalServiceCount++
				ff.ExternalServiceCalls = append(ff.ExternalServiceCalls, wfCallSite{FuncKey: ff.Key, Name: full, Line: cLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
			}
			if !inDefer && isHTTP {
				site := wfCallSite{FuncKey: ff.Key, Name: full, Line: cLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)}
				ff.OutboundHTTPCalls = append(ff.OutboundHTTPCalls, site)
				if mutatedStateBeforeCall {
					postStateFallibleCalls = append(postStateFallibleCalls, site)
				}
			}
			if !inDefer && isWrite && !isCustomHTTPClientMethod {
				site := wfCallSite{FuncKey: ff.Key, Name: full, Line: cLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)}
				ff.WriteCalls = append(ff.WriteCalls, site)
				if mutatedStateBeforeCall {
					postStateFallibleCalls = append(postStateFallibleCalls, site)
				}
			}
			if !inDefer && isRead {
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

			if isHTTP || isWrite || isRead || isExtSDK || isInterfaceRecv {
				return
			}
			rootIdent := strings.Split(full, ".")[0]
			if !isBenignOrHandledCall(full, leaf, paramNames) {
				if isStdHTTPOrCtxParam(rootIdent, varTypes[rootIdent]) {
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
						if ts, okTS := sp.(*ast.TypeSpec); okTS {
							if ts.Name != nil && ts.Name.Name != "" && ts.Name.Name != "_" {
								scope.declareType(ts.Name.Name, lex)
							}
							continue
						}
						vs, okVS := sp.(*ast.ValueSpec)
						if !okVS {
							continue
						}
						for _, val := range vs.Values {
							recordExprCalls(val, branchPath, inDefer, inLoop)
						}
						specType := ""
						specTypeShadowed := false
						if vs.Type != nil {
							specType = strings.TrimPrefix(exprTypeString(vs.Type), "*")
							specTypeShadowed = specType != "" && lex.localTypes[specType]
						}
						valTypes := make([]string, len(vs.Values))
						valTypeShadowed := make([]bool, len(vs.Values))
						valHasHTTPTimeout := make([]bool, len(vs.Values))
						valIsDiscard := make([]bool, len(vs.Values))
						for idx, val := range vs.Values {
							if specType == "" {
								if tn := goCompositeLitTypeName(val); tn != "" {
									valTypes[idx] = tn
									valTypeShadowed[idx] = lex.localTypes[tn]
								} else if rt, amb := resolveExprType(val); rt != "" {
									if !amb {
										valTypes[idx] = rt
									} else if lex.localTypes[rt] || isExprLocalTypeShadowed(val) {
										valTypes[idx] = rt
										valTypeShadowed[idx] = true
									}
								}
							}
							if goIsHTTPClientLitWithTimeout(val, pg.imports) {
								valHasHTTPTimeout[idx] = true
							}
							if isExprProvenIODiscard(val) {
								valIsDiscard[idx] = true
							}
						}
						for idx, nameID := range vs.Names {
							if nameID != nil && nameID.Name != "_" {
								if gd.Tok == token.VAR || gd.Tok == token.CONST {
									scope.declareVar(nameID.Name, curEnv, lex)
								} else {
									clearRootStateEnv(curEnv, nameID.Name)
								}
								if specType != "" {
									lex.varTypes[nameID.Name] = specType
									if specTypeShadowed {
										lex.varTypeShadowed[nameID.Name] = true
									}
								}
								if idx < len(vs.Values) {
									applyCompositeLitState(curEnv, nameID.Name, vs.Values[idx])
									if specType == "" && valTypes[idx] != "" {
										lex.varTypes[nameID.Name] = valTypes[idx]
										if valTypeShadowed[idx] {
											lex.varTypeShadowed[nameID.Name] = true
										}
									}
									if valHasHTTPTimeout[idx] {
										lex.varHasHTTPTimeout[nameID.Name] = true
									}
									if valIsDiscard[idx] {
										lex.varIsDiscard[nameID.Name] = true
									}
								}
							}
						}
					}
				}

			case *ast.AssignStmt:
				sLine := fset.Position(s.Pos()).Line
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
							sig := resolveCallSigForDiscard(call)
							full, _ := goCallFullName(call)
							if full == "" {
								full = goNodeText(fset, src, call.Fun)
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
								if errCleanupDepth > 0 && goIsBestEffortCleanupCall(full, callLeaf) {
									emitDiscard = false
								}
							}
							if emitDiscard && isGoInfallibleWriterCall(call) {
								// Skip writes to Go stdlib infallible writers (`hash.Hash`, `bytes.Buffer`, `strings.Builder`, `io.Discard`),
								// whose Write method is guaranteed by contract never to return a non-nil error.
								emitDiscard = false
							}
							if emitDiscard {
								ff.DiscardedErrors = append(ff.DiscardedErrors, wfDiscardedError{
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
					recordExprCalls(lhs, branchPath, inDefer, inLoop)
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
						errCleanupDepth++
					}
					recordExprCalls(rhs, branchPath, inDefer, inLoop)
					if isCleanupAssign {
						errCleanupDepth--
					}
				}

				// Resolve RHS types BEFORE declaring/shadowing LHS idents (Go evaluates RHS before LHS binding).
				var rhsResolvedTypes []string
				var rhsTypeShadowed []bool
				var rhsHasHTTPTimeout []bool
				var rhsIsDiscard []bool
				if len(s.Rhs) == 1 && len(s.Lhs) > 1 {
					if call, okC := goUnwrapParens(s.Rhs[0]).(*ast.CallExpr); okC {
						resTypes := resolveCallResultsRec(call)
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
							rhsTypeShadowed[idx] = lex.localTypes[tn]
						} else if rt, amb := resolveExprType(rhs); rt != "" {
							if !amb {
								rhsResolvedTypes[idx] = rt
							} else if lex.localTypes[rt] || isExprLocalTypeShadowed(rhs) {
								rhsResolvedTypes[idx] = rt
								rhsTypeShadowed[idx] = true
							}
						}
						if goIsHTTPClientLitWithTimeout(rhs, pg.imports) {
							rhsHasHTTPTimeout[idx] = true
						}
						if isExprProvenIODiscard(rhs) {
							rhsIsDiscard[idx] = true
						}
					}
				}

				// Track newly declared/shadowed bindings in the current lexical block.
				if s.Tok == token.DEFINE {
					for _, lhs := range s.Lhs {
						if id, okI := goUnwrapParens(lhs).(*ast.Ident); okI && id.Name != "_" {
							scope.declareVar(id.Name, curEnv, lex)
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
							if id, okID := goUnwrapParens(lv.X).(*ast.Ident); okID && isGoHTTPClientTypeName(varTypes[id.Name], pg.imports) {
								varHasHTTPTimeout[id.Name] = true
							}
						}
						if isStatusFieldName(fName) && idx < len(s.Rhs) {
							toVal, isDyn := goStatusValueString(s.Rhs[idx])
							ent, entHeuristic := inferEntityFromExpr(lv.X, ff.Receiver)
							targetKey := goStatusSelectorTargetKey(fset, src, lv)
							fromState := ""
							if targetKey != "" {
								fromState = curEnv[targetKey]
							}
							guarded := localGuard != ""
							gSummary := localGuard
							mutatedStateBeforeCall = true
							ff.StatusMutations = append(ff.StatusMutations, wfStatusMutation{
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
							st.transitions = append(st.transitions, wfTransitionFact{
								Entity:          ent,
								FieldName:       fName,
								FromState:       fromState,
								ToState:         toVal,
								IsDynamicTo:     isDyn,
								EntityHeuristic: entHeuristic,
								FuncKey:         ff.Key,
								TriggerSymbol:   ff.Name,
								GuardSummary:    gSummary,
								Module:          ff.Module,
								Path:            ff.Path,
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
							if idx < len(rhsResolvedTypes) && rhsResolvedTypes[idx] != "" {
								lex.varTypes[lv.Name] = strings.TrimPrefix(rhsResolvedTypes[idx], "*")
								if idx < len(rhsTypeShadowed) && rhsTypeShadowed[idx] {
									lex.varTypeShadowed[lv.Name] = true
								} else {
									delete(lex.varTypeShadowed, lv.Name)
								}
							} else if s.Tok == token.ASSIGN && idx < len(s.Rhs) && !isGoNilIdent(s.Rhs[idx]) {
								delete(lex.varTypes, lv.Name)
								delete(lex.varTypeShadowed, lv.Name)
								delete(lex.varHasHTTPTimeout, lv.Name)
							}
							if idx < len(rhsHasHTTPTimeout) && rhsHasHTTPTimeout[idx] {
								lex.varHasHTTPTimeout[lv.Name] = true
							}
							if idx < len(rhsIsDiscard) && rhsIsDiscard[idx] {
								lex.varIsDiscard[lv.Name] = true
							} else {
								delete(lex.varIsDiscard, lv.Name)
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
				sLine := fset.Position(s.Pos()).Line
				ff.HasAsyncBoundary = true
				st.asyncBoundaryCount++
				sOrder := 0
				if !inDefer {
					sOrder = allocOrder()
				}
				ff.AsyncSites = append(ff.AsyncSites, wfCallSite{FuncKey: ff.Key, Name: "chan <-", Line: sLine, Order: sOrder, BranchPath: cloneBranchPath(branchPath)})
				recordExprCalls(s.Chan, branchPath, inDefer, inLoop)
				recordExprCalls(s.Value, branchPath, inDefer, inLoop)

			case *ast.GoStmt:
				sLine := fset.Position(s.Pos()).Line
				ff.HasAsyncBoundary = true
				st.asyncBoundaryCount++
				goLabel := "go func"
				if s.Call != nil {
					if gFull, _ := goCallFullName(s.Call); gFull != "" {
						goLabel = "go " + gFull
					}
				}
				gOrder := 0
				if !inDefer {
					gOrder = allocOrder()
				}
				ff.AsyncSites = append(ff.AsyncSites, wfCallSite{FuncKey: ff.Key, Name: goLabel, Line: sLine, Order: gOrder, BranchPath: cloneBranchPath(branchPath)})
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
				preDiscard := cloneBoolMap(lex.varIsDiscard)
				thenDiscard := cloneBoolMap(preDiscard)
				if s.Body != nil {
					isErrBranch := goIsErrNotNilCond(s.Cond)
					if isErrBranch {
						errCleanupDepth++
					}
					thenBlockScope := newGoBlockScope()
					thenEnv = walkStmts(s.Body.List, thenGuard, thenEnv, thenPath, inDefer, inLoop, thenBlockScope)
					thenBlockScope.restoreTo(thenEnv, lex)
					thenDiscard = cloneBoolMap(lex.varIsDiscard)
					if isErrBranch {
						errCleanupDepth--
					}
				}
				recordBranchEnd(gid, 0, allocOrder())

				setBoolMap(lex.varIsDiscard, preDiscard)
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
				elseDiscard := cloneBoolMap(lex.varIsDiscard)
				recordBranchEnd(gid, 1, allocOrder())

				condMentionsInitShadow := condTargetKey != "" && ifScope.ownsKey(condTargetKey)
				switch {
				case thenExits && !elseExits:
					curEnv = elseEnv
					setBoolMap(lex.varIsDiscard, elseDiscard)
					if hasStatusCond && !condMentionsInitShadow {
						localGuard = condSummary
					}
				case !thenExits && elseExits && s.Else != nil:
					curEnv = thenEnv
					setBoolMap(lex.varIsDiscard, thenDiscard)
					if hasStatusCond && !condMentionsInitShadow {
						localGuard = condSummary
					}
				case thenExits && elseExits:
					curEnv = map[string]string{}
					setBoolMap(lex.varIsDiscard, preDiscard)
				default:
					curEnv = intersectStringMaps(thenEnv, elseEnv)
					setBoolMap(lex.varIsDiscard, intersectBoolMaps(thenDiscard, elseDiscard))
				}
				if thenExits && elseExits {
					ifScope.restoreTypesOnly(lex)
				} else {
					ifScope.restoreTo(curEnv, lex)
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
					var prevFallthroughDiscard map[string]bool
					var branchEnvs []map[string]string
					var branchDiscards []map[string]bool
					preDiscard := cloneBoolMap(lex.varIsDiscard)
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
							caseEnv = intersectStringMaps(caseEnv, prevFallthroughEnv)
							setBoolMap(lex.varIsDiscard, intersectBoolMaps(preDiscard, prevFallthroughDiscard))
						} else {
							setBoolMap(lex.varIsDiscard, preDiscard)
						}
						caseScope := newGoBlockScope()
						outCaseEnv := walkStmts(cc.Body, caseGuard, caseEnv, casePath, inDefer, inLoop, caseScope)
						caseScope.restoreTo(outCaseEnv, lex)
						outCaseDiscard := cloneBoolMap(lex.varIsDiscard)
						recordBranchEnd(gid, armIdx, allocOrder())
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
						setBoolMap(lex.varIsDiscard, intersectAllBoolMaps(branchDiscards))
					} else {
						setBoolMap(lex.varIsDiscard, preDiscard)
					}
					if len(branchEnvs) == 0 {
						swScope.restoreTypesOnly(lex)
					} else {
						swScope.restoreTo(curEnv, lex)
					}
				} else {
					swScope.restoreTo(curEnv, lex)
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
					var branchDiscards []map[string]bool
					preDiscard := cloneBoolMap(lex.varIsDiscard)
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
						setBoolMap(lex.varIsDiscard, preDiscard)
						caseScope := newGoBlockScope()
						outCaseEnv := walkStmts(cc.Body, localGuard, cloneStringMap(curEnv), casePath, inDefer, inLoop, caseScope)
						caseScope.restoreTo(outCaseEnv, lex)
						outCaseDiscard := cloneBoolMap(lex.varIsDiscard)
						recordBranchEnd(gid, armIdx, allocOrder())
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
						setBoolMap(lex.varIsDiscard, intersectAllBoolMaps(branchDiscards))
					} else {
						setBoolMap(lex.varIsDiscard, preDiscard)
					}
					if len(branchEnvs) == 0 {
						tsScope.restoreTypesOnly(lex)
					} else {
						tsScope.restoreTo(curEnv, lex)
					}
				} else {
					tsScope.restoreTo(curEnv, lex)
				}

			case *ast.SelectStmt:
				sLine := fset.Position(s.Pos()).Line
				ff.HasAsyncBoundary = true
				st.asyncBoundaryCount++
				sOrder := 0
				if !inDefer {
					sOrder = allocOrder()
				}
				ff.AsyncSites = append(ff.AsyncSites, wfCallSite{FuncKey: ff.Key, Name: "select", Line: sLine, Order: sOrder, BranchPath: cloneBranchPath(branchPath)})
				if s.Body != nil {
					gid := st.allocBranchGroupID()
					var branchEnvs []map[string]string
					var branchDiscards []map[string]bool
					preDiscard := cloneBoolMap(lex.varIsDiscard)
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
						setBoolMap(lex.varIsDiscard, preDiscard)
						commScope := newGoBlockScope()
						caseEnv := cloneStringMap(curEnv)
						if cc.Comm != nil {
							caseEnv = walkStmts([]ast.Stmt{cc.Comm}, localGuard, caseEnv, casePath, inDefer, inLoop, commScope)
						}
						outCaseEnv := walkStmts(cc.Body, localGuard, caseEnv, casePath, inDefer, inLoop, commScope)
						commScope.restoreTo(outCaseEnv, lex)
						outCaseDiscard := cloneBoolMap(lex.varIsDiscard)
						recordBranchEnd(gid, armIdx, allocOrder())
						if !caseExits {
							branchEnvs = append(branchEnvs, outCaseEnv)
							branchDiscards = append(branchDiscards, outCaseDiscard)
						}
						armIdx++
					}
					curEnv = intersectAllStringMaps(branchEnvs)
					if len(branchDiscards) > 0 {
						setBoolMap(lex.varIsDiscard, intersectAllBoolMaps(branchDiscards))
					} else {
						setBoolMap(lex.varIsDiscard, preDiscard)
					}
				}

			case *ast.BlockStmt:
				childScope := newGoBlockScope()
				curEnv = walkStmts(s.List, localGuard, curEnv, branchPath, inDefer, inLoop, childScope)
				childScope.restoreTo(curEnv, lex)

			case *ast.ForStmt:
				forScope := newGoBlockScope()
				if s.Init != nil {
					curEnv = walkStmts([]ast.Stmt{s.Init}, localGuard, curEnv, branchPath, inDefer, inLoop, forScope)
				}
				loopEnv := cloneStringMap(curEnv)
				preDiscard := cloneBoolMap(lex.varIsDiscard)
				for _, pref := range goFindMutatedObjectPrefixes(fset, src, s.Body) {
					clearObjectStateEnv(loopEnv, pref)
					delete(lex.varIsDiscard, pref)
				}
				if s.Post != nil {
					for _, pref := range goFindMutatedObjectPrefixes(fset, src, &ast.BlockStmt{List: []ast.Stmt{s.Post}}) {
						clearObjectStateEnv(loopEnv, pref)
						delete(lex.varIsDiscard, pref)
					}
				}
				if s.Cond != nil {
					recordExprCalls(s.Cond, branchPath, inDefer, true)
				}
				if s.Body != nil {
					bodyScope := newGoBlockScope()
					loopEnv = walkStmts(s.Body.List, localGuard, loopEnv, branchPath, inDefer, true, bodyScope)
					bodyScope.restoreTo(loopEnv, lex)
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
					}
				}
				curEnv = intersectStringMaps(curEnv, loopEnv)
				setBoolMap(lex.varIsDiscard, intersectBoolMaps(preDiscard, lex.varIsDiscard))
				forScope.restoreTo(curEnv, lex)

			case *ast.RangeStmt:
				recordExprCalls(s.X, branchPath, inDefer, inLoop)
				if s.Tok != token.DEFINE {
					recordExprCalls(s.Key, branchPath, inDefer, inLoop)
					recordExprCalls(s.Value, branchPath, inDefer, inLoop)
				}
				rangeScope := newGoBlockScope()
				loopEnv := cloneStringMap(curEnv)
				preDiscard := cloneBoolMap(lex.varIsDiscard)
				if s.Tok == token.DEFINE {
					var rangeElemType string
					if xt, amb := resolveExprType(s.X); !amb && strings.HasPrefix(xt, "[]") {
						rangeElemType = strings.TrimPrefix(strings.TrimPrefix(xt, "[]"), "*")
					}
					if id, okI := s.Key.(*ast.Ident); okI && id.Name != "_" {
						rangeScope.declareVar(id.Name, loopEnv, lex)
					}
					if id, okI := s.Value.(*ast.Ident); okI && id.Name != "_" {
						rangeScope.declareVar(id.Name, loopEnv, lex)
						if rangeElemType != "" {
							lex.varTypes[id.Name] = rangeElemType
						}
					}
				} else {
					if id, okI := s.Key.(*ast.Ident); okI && id.Name != "_" {
						clearRootStateEnv(loopEnv, id.Name)
						delete(lex.varIsDiscard, id.Name)
					}
					if id, okI := s.Value.(*ast.Ident); okI && id.Name != "_" {
						clearRootStateEnv(loopEnv, id.Name)
						delete(lex.varIsDiscard, id.Name)
					}
				}
				for _, pref := range goFindMutatedObjectPrefixes(fset, src, s.Body) {
					clearObjectStateEnv(loopEnv, pref)
					delete(lex.varIsDiscard, pref)
				}
				if s.Body != nil {
					bodyScope := newGoBlockScope()
					loopEnv = walkStmts(s.Body.List, localGuard, loopEnv, branchPath, inDefer, true, bodyScope)
					bodyScope.restoreTo(loopEnv, lex)
				}
				curEnv = intersectStringMaps(curEnv, loopEnv)
				setBoolMap(lex.varIsDiscard, intersectBoolMaps(preDiscard, lex.varIsDiscard))
				rangeScope.restoreTo(curEnv, lex)
			}
		}
		return curEnv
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
}

type goStatusFact struct {
	exact    string
	excluded map[string]bool
}

type goLexicalState struct {
	varTypes          map[string]string
	activeVars        map[string]bool
	varHasHTTPTimeout map[string]bool
	varIsDiscard      map[string]bool
	varTypeShadowed   map[string]bool
	localTypes        map[string]bool
}

func newGoLexicalState() *goLexicalState {
	return &goLexicalState{
		varTypes:          map[string]string{},
		activeVars:        map[string]bool{},
		varHasHTTPTimeout: map[string]bool{},
		varIsDiscard:      map[string]bool{},
		varTypeShadowed:   map[string]bool{},
		localTypes:        map[string]bool{},
	}
}

type goBlockScope struct {
	declared             map[string]bool
	savedEnv             map[string]string
	savedTypes           map[string]string
	savedHadTyp          map[string]bool
	savedDeclared        map[string]bool
	savedTimeout         map[string]bool
	savedHadTimeout      map[string]bool
	savedDiscard         map[string]bool
	savedHadDiscard      map[string]bool
	savedTypeShadowed    map[string]bool
	savedHadTypeShadowed map[string]bool
	declaredTypes        map[string]bool
	savedLocalTypes      map[string]bool
}

func newGoBlockScope() *goBlockScope {
	return &goBlockScope{
		declared:             map[string]bool{},
		savedEnv:             map[string]string{},
		savedTypes:           map[string]string{},
		savedHadTyp:          map[string]bool{},
		savedDeclared:        map[string]bool{},
		savedTimeout:         map[string]bool{},
		savedHadTimeout:      map[string]bool{},
		savedDiscard:         map[string]bool{},
		savedHadDiscard:      map[string]bool{},
		savedTypeShadowed:    map[string]bool{},
		savedHadTypeShadowed: map[string]bool{},
		declaredTypes:        map[string]bool{},
		savedLocalTypes:      map[string]bool{},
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

func (s *goBlockScope) declareType(name string, lex *goLexicalState) {
	if s == nil || lex == nil || name == "" || name == "_" {
		return
	}
	if !s.declaredTypes[name] {
		s.declaredTypes[name] = true
		s.savedLocalTypes[name] = lex.localTypes[name]
	}
	lex.localTypes[name] = true
}

func (s *goBlockScope) declareVar(name string, curEnv map[string]string, lex *goLexicalState) {
	if s == nil || lex == nil || name == "" || name == "_" {
		return
	}
	if !s.declared[name] {
		s.declared[name] = true
		for k, v := range curEnv {
			if goKeyHasRootIdent(k, name) {
				s.savedEnv[k] = v
			}
		}
		if vt, ok := lex.varTypes[name]; ok {
			s.savedTypes[name] = vt
			s.savedHadTyp[name] = true
		} else {
			s.savedHadTyp[name] = false
		}
		s.savedDeclared[name] = lex.activeVars[name]
		lex.activeVars[name] = true
		if ht, ok := lex.varHasHTTPTimeout[name]; ok {
			s.savedTimeout[name] = ht
			s.savedHadTimeout[name] = true
		} else {
			s.savedHadTimeout[name] = false
		}
		delete(lex.varHasHTTPTimeout, name)
		if d, ok := lex.varIsDiscard[name]; ok {
			s.savedDiscard[name] = d
			s.savedHadDiscard[name] = true
		} else {
			s.savedHadDiscard[name] = false
		}
		delete(lex.varIsDiscard, name)
		if sh, ok := lex.varTypeShadowed[name]; ok {
			s.savedTypeShadowed[name] = sh
			s.savedHadTypeShadowed[name] = true
		} else {
			s.savedHadTypeShadowed[name] = false
		}
		delete(lex.varTypeShadowed, name)
		clearRootStateEnv(curEnv, name)
		delete(lex.varTypes, name)
		return
	}
	clearRootStateEnv(curEnv, name)
}

func (s *goBlockScope) restoreTypesOnly(lex *goLexicalState) {
	if s == nil || lex == nil {
		return
	}
	for name := range s.declared {
		if s.savedHadTyp[name] {
			lex.varTypes[name] = s.savedTypes[name]
		} else {
			delete(lex.varTypes, name)
		}
		if s.savedDeclared[name] {
			lex.activeVars[name] = true
		} else {
			delete(lex.activeVars, name)
		}
		if s.savedHadTimeout[name] {
			lex.varHasHTTPTimeout[name] = s.savedTimeout[name]
		} else {
			delete(lex.varHasHTTPTimeout, name)
		}
		if s.savedHadDiscard[name] {
			lex.varIsDiscard[name] = s.savedDiscard[name]
		} else {
			delete(lex.varIsDiscard, name)
		}
		if s.savedHadTypeShadowed[name] {
			lex.varTypeShadowed[name] = s.savedTypeShadowed[name]
		} else {
			delete(lex.varTypeShadowed, name)
		}
	}
	for tName := range s.declaredTypes {
		if s.savedLocalTypes[tName] {
			lex.localTypes[tName] = true
		} else {
			delete(lex.localTypes, tName)
		}
	}
}

func (s *goBlockScope) restoreTo(env map[string]string, lex *goLexicalState) {
	if s == nil {
		return
	}
	for name := range s.declared {
		clearRootStateEnv(env, name)
	}
	for k, v := range s.savedEnv {
		env[k] = v
	}
	s.restoreTypesOnly(lex)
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

func cloneBoolMap(m map[string]bool) map[string]bool {
	out := make(map[string]bool, len(m))
	for k, v := range m {
		if v {
			out[k] = true
		}
	}
	return out
}

func setBoolMap(dst, src map[string]bool) {
	for k := range dst {
		delete(dst, k)
	}
	for k, v := range src {
		if v {
			dst[k] = true
		}
	}
}

func intersectBoolMaps(a, b map[string]bool) map[string]bool {
	if len(a) == 0 || len(b) == 0 {
		return map[string]bool{}
	}
	out := map[string]bool{}
	for k, va := range a {
		if va && b[k] {
			out[k] = true
		}
	}
	return out
}

func intersectAllBoolMaps(maps []map[string]bool) map[string]bool {
	if len(maps) == 0 {
		return map[string]bool{}
	}
	cur := cloneBoolMap(maps[0])
	for i := 1; i < len(maps); i++ {
		cur = intersectBoolMaps(cur, maps[i])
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

func declareFuncLitScopeVars(litScope *goBlockScope, ft *ast.FuncType, lex *goLexicalState) {
	if litScope == nil || ft == nil || lex == nil {
		return
	}
	dummyEnv := map[string]string{}
	for _, fieldList := range []*ast.FieldList{ft.Params, ft.Results} {
		if fieldList == nil {
			continue
		}
		for _, f := range fieldList.List {
			ftStr := strings.TrimPrefix(exprTypeString(f.Type), "*")
			ftShadowed := ftStr != "" && lex.localTypes[ftStr]
			for _, id := range f.Names {
				if id != nil && id.Name != "" && id.Name != "_" {
					litScope.declareVar(id.Name, dummyEnv, lex)
					if ftStr != "" {
						lex.varTypes[id.Name] = ftStr
						if ftShadowed {
							lex.varTypeShadowed[id.Name] = true
						}
					}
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
