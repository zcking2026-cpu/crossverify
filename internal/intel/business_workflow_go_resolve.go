package intel

import (
	"go/ast"
	"go/token"
	"path"
	"strings"
)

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

type wfBranchKey struct {
	groupID int
	arm     int
}

type goBodyInspector struct {
	st         *wfWorkspaceState
	pg         *wfParsedGoFile
	pkg        *goPackageInfo
	ff         *wfFuncFact
	paramNames map[string]bool
	fset       *token.FileSet
	src        string
	lex        *goLexicalState

	hasAnyErrorCheck       bool
	seenReadLine           int
	rmwCandidate           *wfRMWSite
	mutatedStateBeforeCall bool
	rawCallsSeen           map[string]bool
	nextOrder              int
	branchEndOrder         map[wfBranchKey]int
	postStateFallibleCalls []wfCallSite
	errCleanupDepth        int
}

func (insp *goBodyInspector) isLocalDeclared(name string) bool {
	return insp.lex.activeVars[name]
}

func (insp *goBodyInspector) isLocalOrPkgIdent(name string) bool {
	return insp.lex.activeVars[name] || insp.lex.localTypes[name] || insp.pkg.declaredIdents[name]
}

func (insp *goBodyInspector) isExprProvenIODiscard(expr ast.Expr) bool {
	expr = goUnwrapParens(expr)
	if expr == nil {
		return false
	}
	switch e := expr.(type) {
	case *ast.Ident:
		return insp.lex.activeVars[e.Name] && insp.lex.varIsDiscard[e.Name]
	case *ast.SelectorExpr:
		if e.Sel == nil || e.Sel.Name != "Discard" {
			return false
		}
		if xID, okXI := goUnwrapParens(e.X).(*ast.Ident); okXI && !insp.isLocalOrPkgIdent(xID.Name) {
			if impA, okIA := insp.pg.imports[xID.Name]; okIA && impA.importPath == "io" {
				return true
			}
		}
	}
	return false
}

func (insp *goBodyInspector) isExprLocalTypeShadowed(expr ast.Expr) bool {
	expr = goUnwrapParens(expr)
	if u, ok := expr.(*ast.UnaryExpr); ok && u.Op == token.AND {
		expr = goUnwrapParens(u.X)
	}
	if s, ok := expr.(*ast.StarExpr); ok {
		expr = goUnwrapParens(s.X)
	}
	switch v := expr.(type) {
	case *ast.Ident:
		if insp.lex.activeVars[v.Name] {
			if insp.lex.varTypeShadowed[v.Name] {
				return true
			}
			t := strings.TrimPrefix(strings.TrimSpace(insp.lex.varTypes[v.Name]), "*")
			return t != "" && insp.lex.localTypes[t]
		}
	case *ast.CompositeLit:
		tn := strings.TrimPrefix(exprTypeString(v.Type), "*")
		return tn != "" && insp.lex.localTypes[tn]
	}
	return false
}

func (insp *goBodyInspector) isInterfaceType(cleanType string) bool {
	if cleanType == "" || insp.lex.localTypes[cleanType] {
		return false
	}
	if goConcreteStdlibTypes[cleanType] {
		return false
	}
	if _, ok := insp.pkg.interfaces[cleanType]; ok {
		return true
	}
	if _, isStruct := insp.pkg.structs[cleanType]; isStruct {
		return false
	}
	if strings.HasPrefix(cleanType, "interface{") || cleanType == "any" {
		return true
	}
	if insp.st.pkgInterfaces != nil && insp.st.pkgInterfaces[insp.pg.pkgKey][cleanType] {
		return true
	}
	if dot := strings.LastIndexByte(cleanType, '.'); dot > 0 {
		pkgAlias := cleanType[:dot]
		tName := cleanType[dot+1:]
		if insp.st.qualifiedInterfaces != nil && insp.st.qualifiedInterfaces[cleanType] {
			return true
		}
		if imp, ok := insp.pg.imports[pkgAlias]; ok {
			impBase := path.Base(imp.importPath)
			if insp.st.qualifiedInterfaces != nil && insp.st.qualifiedInterfaces[impBase+"."+tName] {
				return true
			}
			for _, gp := range insp.st.goPackages {
				if gp == nil {
					continue
				}
				if gp.pkgName == pkgAlias || gp.pkgName == impBase || strings.HasSuffix(imp.importPath, "/"+gp.module) {
					if _, okI := gp.interfaces[tName]; okI {
						return true
					}
				}
			}
		}
		return false
	}
	return insp.st.interfaceTypes[cleanType]
}

func isGoGORMDBImportAndType(importPath, typeName string) bool {
	if typeName != "DB" {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(importPath))
	return low == "gorm.io/gorm" || strings.HasSuffix(low, "/gorm")
}

func isGoGORMDBType(cleanType string, imports map[string]goFileImport) bool {
	t := strings.TrimPrefix(strings.TrimSpace(cleanType), "*")
	dot := strings.LastIndexByte(t, '.')
	if dot <= 0 {
		return false
	}
	pkgAlias := t[:dot]
	tName := t[dot+1:]
	if imp, ok := imports[pkgAlias]; ok {
		return isGoGORMDBImportAndType(imp.importPath, tName)
	}
	return false
}

func isGoGORMFluentMethod(method string) bool {
	switch method {
	case "Model", "Where", "Not", "Or", "Table", "Session", "WithContext",
		"Clauses", "Debug", "Preload", "Joins", "Select", "Omit", "Order",
		"Limit", "Offset", "Group", "Having", "Scopes", "Unscoped", "Attrs",
		"Assign", "Set", "Update", "Updates", "UpdateColumn", "UpdateColumns",
		"Create", "CreateInBatches", "Save", "Delete", "First", "Find",
		"Take", "Last", "Scan", "Pluck", "Count", "Begin", "Commit",
		"Rollback", "SavePoint", "RollbackTo":
		return true
	default:
		return false
	}
}

func isGoGRPCClientType(cleanType string, imports map[string]goFileImport) bool {
	t := strings.TrimPrefix(strings.TrimSpace(cleanType), "*")
	if t == "" || isGoHTTPClientTypeName(t, imports) {
		return false
	}
	lowT := strings.ToLower(t)
	if strings.Contains(lowT, "asynq.") || strings.Contains(lowT, "redis.") {
		return false
	}
	if strings.HasSuffix(t, "ServiceClient") {
		return true
	}
	if dot := strings.LastIndexByte(t, '.'); dot > 0 {
		pkgAlias := t[:dot]
		lowAlias := strings.ToLower(pkgAlias)
		tName := t[dot+1:]
		if strings.HasSuffix(tName, "Client") {
			if lowAlias == "pb" || strings.HasSuffix(lowAlias, "pb") || strings.Contains(lowAlias, "proto") || strings.Contains(lowAlias, "grpc") {
				return true
			}
			if imp, ok := imports[pkgAlias]; ok {
				lowImp := strings.ToLower(imp.importPath)
				if strings.Contains(lowImp, "proto") || strings.Contains(lowImp, "grpc") || strings.HasSuffix(lowImp, "/pb") || strings.Contains(lowImp, "/pb/") {
					return true
				}
			}
		}
	}
	return false
}

func (insp *goBodyInspector) resolveStructFieldType(structName, fieldName string) (string, bool) {
	seen := map[string]bool{}
	q := []string{structName}
	for len(q) > 0 {
		cur := q[0]
		q = q[1:]
		if seen[cur] {
			continue
		}
		seen[cur] = true
		stInfo, ok := insp.pkg.structs[cur]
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

func (insp *goBodyInspector) resolveExprType(expr ast.Expr) (string, bool) {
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
		if insp.lex.activeVars[v.Name] {
			t := strings.TrimPrefix(strings.TrimSpace(insp.lex.varTypes[v.Name]), "*")
			_, shadowsImp := insp.pg.imports[v.Name]
			return t, shadowsImp || t == "" || insp.lex.localTypes[t] || insp.lex.varTypeShadowed[v.Name]
		}
		if pt, ok := insp.pkg.pkgVars[v.Name]; ok {
			return strings.TrimPrefix(pt, "*"), false
		}
		return "", true
	case *ast.SelectorExpr:
		if v.Sel == nil {
			return "", true
		}
		if id, okID := goUnwrapParens(v.X).(*ast.Ident); okID && !insp.isLocalOrPkgIdent(id.Name) {
			if imp, okImp := insp.pg.imports[id.Name]; okImp {
				if imp.importPath == "net/http" && v.Sel.Name == "DefaultClient" {
					return "http.Client", imp.explicitAlias
				}
				if imp.importPath == "io" && v.Sel.Name == "Discard" {
					return "io.Writer", false
				}
			}
		}
		baseType, baseAmbig := insp.resolveExprType(v.X)
		if baseType != "" && !strings.Contains(baseType, ".") && !insp.lex.localTypes[baseType] && !insp.isExprLocalTypeShadowed(v.X) {
			if ft, okF := insp.resolveStructFieldType(baseType, v.Sel.Name); okF {
				cleanFT := strings.TrimPrefix(ft, "*")
				return cleanFT, baseAmbig || insp.lex.localTypes[cleanFT]
			}
		}
		return "", true
	case *ast.CompositeLit:
		tn := strings.TrimPrefix(exprTypeString(v.Type), "*")
		return tn, tn == "" || insp.lex.localTypes[tn]
	case *ast.CallExpr:
		results := insp.resolveCallResultsRec(v)
		if len(results) == 1 {
			cleanR := strings.TrimPrefix(results[0], "*")
			return cleanR, insp.lex.localTypes[cleanR]
		}
		return "", true
	default:
		return "", true
	}
}

func (insp *goBodyInspector) resolveCallResultsRec(call *ast.CallExpr) []string {
	if call == nil {
		return nil
	}
	switch fun := goUnwrapParens(call.Fun).(type) {
	case *ast.Ident:
		if insp.isLocalDeclared(fun.Name) || insp.lex.localTypes[fun.Name] || insp.pg.hasDotImport {
			return nil
		}
		if sig, ok := insp.pkg.funcs[fun.Name]; ok {
			return sig.results
		}
	case *ast.SelectorExpr:
		if fun.Sel == nil {
			return nil
		}
		method := fun.Sel.Name
		if id, okID := goUnwrapParens(fun.X).(*ast.Ident); okID && !insp.isLocalOrPkgIdent(id.Name) {
			if imp, okImp := insp.pg.imports[id.Name]; okImp && !imp.explicitAlias {
				if res, okStd := goStdlibReturnTypes[imp.importPath+"."+method]; okStd {
					return res
				}
			}
		}
		recvType, ambig := insp.resolveExprType(fun.X)
		if !ambig && recvType != "" {
			if dot := strings.LastIndexByte(recvType, '.'); dot > 0 {
				pkgAlias := recvType[:dot]
				tName := recvType[dot+1:]
				if imp, okImp := insp.pg.imports[pkgAlias]; okImp {
					if !imp.explicitAlias {
						if res, okStd := goStdlibReturnTypes[imp.importPath+"."+tName+"."+method]; okStd {
							return res
						}
					}
					if isGoGORMDBImportAndType(imp.importPath, tName) && isGoGORMFluentMethod(method) {
						return []string{recvType}
					}
				}
			} else if !insp.lex.localTypes[recvType] {
				if sig, okM := insp.pkg.methods[recvType+"."+method]; okM {
					return sig.results
				}
				if iface, okI := insp.pkg.interfaces[recvType]; okI {
					if sig, okIM := iface.methods[method]; okIM {
						return sig.results
					}
				}
			}
		}
	}
	return nil
}

func goAddressedIdentName(expr ast.Expr) string {
	expr = goUnwrapParens(expr)
	u, ok := expr.(*ast.UnaryExpr)
	if !ok || u.Op != token.AND {
		return ""
	}
	if id, okID := goUnwrapParens(u.X).(*ast.Ident); okID && id.Name != "" && id.Name != "_" {
		return id.Name
	}
	return ""
}

func goExprTakesAddrOfIdent(root ast.Node, target string) bool {
	if root == nil || target == "" {
		return false
	}
	found := false
	ast.Inspect(root, func(n ast.Node) bool {
		if found || n == nil {
			return false
		}
		if u, ok := n.(*ast.UnaryExpr); ok && u.Op == token.AND {
			if goAddressedIdentName(u) == target {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func (insp *goBodyInspector) isGoInfallibleWriterCall(call *ast.CallExpr) bool {
	if call == nil {
		return false
	}
	sel, okS := goUnwrapParens(call.Fun).(*ast.SelectorExpr)
	if !okS || sel.Sel == nil {
		return false
	}
	isSafeDiscardTarget := func(target ast.Expr) bool {
		if !insp.isExprProvenIODiscard(target) {
			return false
		}
		if id, okID := goUnwrapParens(target).(*ast.Ident); okID && goExprTakesAddrOfIdent(call, id.Name) {
			delete(insp.lex.varIsDiscard, id.Name)
			return false
		}
		return true
	}
	if len(call.Args) > 0 {
		if pkgID, okP := goUnwrapParens(sel.X).(*ast.Ident); okP && !insp.isLocalOrPkgIdent(pkgID.Name) {
			if imp, okImp := insp.pg.imports[pkgID.Name]; okImp {
				stdKey := imp.importPath + "." + sel.Sel.Name
				if stdKey == "fmt.Fprintf" || stdKey == "fmt.Fprintln" || stdKey == "fmt.Fprint" || stdKey == "io.WriteString" {
					arg0 := goUnwrapParens(call.Args[0])
					if ue, okU := arg0.(*ast.UnaryExpr); okU && ue.Op == token.AND {
						arg0 = goUnwrapParens(ue.X)
					}
					if rt, amb := insp.resolveExprType(arg0); !amb && goIsInfallibleWriterType(rt) {
						return true
					}
					if isSafeDiscardTarget(arg0) {
						return true
					}
				}
			}
		}
	}
	if sel.Sel.Name == "Write" || sel.Sel.Name == "WriteString" {
		recv := goUnwrapParens(sel.X)
		if isSafeDiscardTarget(recv) {
			return true
		}
		if rt, amb := insp.resolveExprType(recv); !amb && goIsInfallibleWriterType(rt) {
			return true
		}
	}
	return false
}

func (insp *goBodyInspector) resolveCallSigForDiscard(call *ast.CallExpr) goResolvedCallSig {
	if call == nil {
		return goResolvedCallSig{}
	}
	full, leaf := goCallFullName(call)
	plausible := isWriteSideEffectName(full, leaf) || isOutboundHTTPClientCall(full, leaf)
	shadowedErrorType := insp.pkg.definedTypes["error"] || insp.lex.localTypes["error"]

	switch fun := goUnwrapParens(call.Fun).(type) {
	case *ast.Ident:
		fnName := fun.Name
		if fnName == "delete" || fnName == "close" || fnName == "copy" || fnName == "print" || fnName == "println" || fnName == "append" || fnName == "len" || fnName == "cap" {
			return goResolvedCallSig{}
		}
		if insp.lex.localTypes[fnName] {
			return goResolvedCallSig{}
		}
		if insp.isLocalDeclared(fnName) {
			// Local variable or callback parameter shadows package functions.
			ft := strings.TrimSpace(insp.lex.varTypes[fnName])
			if strings.HasPrefix(ft, "func(") && !strings.Contains(ft, "error") {
				// Explicit non-error callback type like func(string) int -> definitely non-error.
				return goResolvedCallSig{known: true, unambiguous: false, resultTypes: []string{"non_error"}}
			}
			return goResolvedCallSig{known: false, unambiguous: false, plausibleWrite: plausible || strings.Contains(ft, "error")}
		}
		if sig, ok := insp.pkg.funcs[fnName]; ok {
			return goResolvedCallSig{
				known:          true,
				unambiguous:    !insp.pg.hasDotImport && !shadowedErrorType,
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
		if id, okID := goUnwrapParens(fun.X).(*ast.Ident); okID && !insp.isLocalOrPkgIdent(id.Name) {
			if imp, okImp := insp.pg.imports[id.Name]; okImp {
				key := imp.importPath + "." + method
				if res, okStd := goStdlibErrorFuncs[key]; okStd {
					return goResolvedCallSig{
						known:          true,
						unambiguous:    !imp.explicitAlias && !shadowedErrorType && !insp.pg.hasDotImport,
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

		recvType, ambig := insp.resolveExprType(fun.X)
		if recvType != "" {
			if dot := strings.LastIndexByte(recvType, '.'); dot > 0 {
				pkgAlias := recvType[:dot]
				tName := recvType[dot+1:]
				if imp, okImp := insp.pg.imports[pkgAlias]; okImp {
					key := imp.importPath + "." + tName + "." + method
					if res, okStd := goStdlibMethodSigs[key]; okStd {
						return goResolvedCallSig{
							known:          true,
							unambiguous:    !ambig && !imp.explicitAlias && !shadowedErrorType && !insp.pg.hasDotImport,
							resultTypes:    res,
							plausibleWrite: true,
						}
					}
				}
				return goResolvedCallSig{known: false, unambiguous: false, plausibleWrite: plausible}
			}
			if insp.lex.localTypes[recvType] || insp.isExprLocalTypeShadowed(fun.X) {
				return goResolvedCallSig{known: false, unambiguous: false, plausibleWrite: plausible}
			}
			if sig, okM := insp.pkg.methods[recvType+"."+method]; okM {
				return goResolvedCallSig{
					known:          true,
					unambiguous:    !ambig && insp.pkg.definedTypes[recvType] && !shadowedErrorType && !insp.pg.hasDotImport,
					resultTypes:    sig.results,
					plausibleWrite: plausible,
				}
			}
			if iface, okI := insp.pkg.interfaces[recvType]; okI {
				if sig, okIM := iface.methods[method]; okIM {
					return goResolvedCallSig{
						known:          true,
						unambiguous:    !ambig && insp.pkg.definedTypes[recvType] && !shadowedErrorType && !insp.pg.hasDotImport,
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

func (insp *goBodyInspector) isGoReflectDynamicCall(call *ast.CallExpr) bool {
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
			if !insp.isLocalOrPkgIdent(x.Name) {
				if imp, ok := insp.pg.imports[x.Name]; ok && imp.importPath == "reflect" {
					return true
				}
			}
			if t := insp.lex.varTypes[x.Name]; t == "reflect.Value" || t == "reflect.Type" {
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

func (insp *goBodyInspector) checkExternalSDKByImportOrType(call *ast.CallExpr, full, leaf, recvType string) bool {
	if isExternalServiceSDKCall(full, leaf, recvType) || isGoGRPCClientType(recvType, insp.pg.imports) {
		return true
	}
	if sel, ok := goUnwrapParens(call.Fun).(*ast.SelectorExpr); ok {
		if id, okID := goUnwrapParens(sel.X).(*ast.Ident); okID && !insp.isLocalOrPkgIdent(id.Name) {
			if imp, okImp := insp.pg.imports[id.Name]; okImp {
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
		if imp, okImp := insp.pg.imports[pkgAlias]; okImp {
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

func (insp *goBodyInspector) inferEntityFromExpr(x ast.Expr, fallback string) (entity string, heuristic bool) {
	x = goUnwrapParens(x)
	if star, okS := x.(*ast.StarExpr); okS {
		x = goUnwrapParens(star.X)
	}
	switch v := x.(type) {
	case *ast.Ident:
		if t := strings.TrimPrefix(insp.lex.varTypes[v.Name], "*"); t != "" && !strings.HasPrefix(t, "interface{") && t != "any" {
			return t, false
		}
		if pt := strings.TrimPrefix(insp.pkg.pkgVars[v.Name], "*"); pt != "" && !strings.HasPrefix(pt, "interface{") && pt != "any" {
			return pt, false
		}
		if v.Name != "" && !strings.EqualFold(v.Name, "self") && !strings.EqualFold(v.Name, "this") {
			return strings.Title(v.Name), true
		}
	case *ast.SelectorExpr:
		if ft, ambig := insp.resolveExprType(x); !ambig && ft != "" && !strings.HasPrefix(ft, "interface{") && ft != "any" {
			return strings.TrimPrefix(ft, "*"), false
		}
		if v.Sel != nil && v.Sel.Name != "" {
			if t := strings.TrimPrefix(insp.lex.varTypes[v.Sel.Name], "*"); t != "" {
				return t, true
			}
			return strings.Title(v.Sel.Name), true
		}
	}
	if fallback != "" {
		return fallback, true
	}
	return insp.ff.Receiver, true
}

func (insp *goBodyInspector) exprMentionsStatus(expr ast.Expr) (targetKey string, entity string, summary string, ok bool) {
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
				entity, _ = insp.inferEntityFromExpr(node.X, "")
				targetKey = goStatusSelectorTargetKey(insp.fset, insp.src, node)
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
