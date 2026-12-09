package intel

import (
	"go/ast"
	"go/token"
	"strings"
)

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

func goFindAddrTakenIdents(node ast.Node) []string {
	if node == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	ast.Inspect(node, func(n ast.Node) bool {
		if u, ok := n.(*ast.UnaryExpr); ok && u.Op == token.AND {
			if name := goAddressedIdentName(u); name != "" && !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
		return true
	})
	return out
}
