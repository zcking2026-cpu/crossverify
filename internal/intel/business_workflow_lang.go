package intel

import (
	"regexp"
	"sort"
	"strings"

	"crossverify/internal/types"
)

// -----------------------------------------------------------------------------
// TS / JS Structural Workflow Extraction
// -----------------------------------------------------------------------------

var (
	wfTSTypeUnionRe         = regexp.MustCompile(`(?m)^(?:export[ \t]+)?type[ \t]+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+);?`)
	wfTSEnumHeadRe          = regexp.MustCompile(`(?m)^(?:export[ \t]+)?enum[ \t]+([A-Za-z_$][\w$]*)\s*\{([^}]*)\}`)
	wfTSInterfaceRe         = regexp.MustCompile(`(?m)^(?:export[ \t]+)?(?:interface|class)[ \t]+([A-Za-z_$][\w$]*)[^{]*\{([^}]*)\}`)
	wfTSStatusAssign        = regexp.MustCompile(`\b(?:this|[A-Za-z_$][\w$]*)\.(status|state|stage|phase)\s*=\s*([^;\n]+)`)
	wfTSObjStatusLit        = regexp.MustCompile(`\bstatus\s*:\s*([^,}\n]+)`)
	wfTSRouteCallRe         = regexp.MustCompile(`\b(?:app|router|server)\.(post|put|patch|get|delete)\s*\(\s*['"]([^'"]+)['"]`)
	wfTSCallRe              = regexp.MustCompile(`\b([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\(`)
	wfTSFieldDeclRe         = regexp.MustCompile(`(?m)^\s*(?:readonly\s+|private\s+|public\s+|protected\s+)?([A-Za-z_$][\w$]*)\s*[?:]\s*([A-Za-z_$][\w$<>\[\] |]*)`)
	wfTSPromiseEmptyCatchRe = regexp.MustCompile(`\.catch\s*\(\s*(?:\([^)]*\)|[A-Za-z_$][\w$]*)?\s*=>\s*\{\s*\}\s*\)`)
)

func (st *wfWorkspaceState) extractTSJSWorkflowFacts(relPath string, data []byte, fileStale bool) {
	src := strings.ReplaceAll(string(data), "\r\n", "\n")
	modDir := moduleDirForPath(relPath)
	masked := maskJSTSCommentsAndStrings(src)
	lines := strings.Split(src, "\n")

	// 1. Extract union enums (`export type TaskStatus = "queued" | "running" | "done" | "cancelled"`).
	for _, m := range wfTSTypeUnionRe.FindAllStringSubmatchIndex(src, -1) {
		name := src[m[2]:m[3]]
		rhs := src[m[4]:m[5]]
		line := 1 + strings.Count(src[:m[0]], "\n")
		var states []string
		aliases := map[string]string{}
		for _, part := range strings.Split(rhs, "|") {
			tok := strings.TrimSpace(strings.Trim(part, `"'`+"`"))
			if tok != "" && !strings.ContainsAny(tok, " (){}") {
				states = append(states, tok)
				aliases[strings.ToLower(tok)] = tok
				if canon := canonicalStateToken(tok); canon != "" {
					aliases[canon] = tok
				}
			}
		}
		if len(states) >= 2 && (isStatusFieldName(name) || strings.Contains(strings.ToLower(name), "status") || strings.Contains(strings.ToLower(name), "state")) {
			st.enums = append(st.enums, &wfEnumFact{
				Name: name, Module: modDir, Path: relPath, Line: line, Lang: "typescript",
				States: states, StateAliases: aliases, FromGoAST: false,
			})
		}
	}

	// 2. Extract TS `enum XStatus { Pending = "PENDING", ... }`.
	for _, m := range wfTSEnumHeadRe.FindAllStringSubmatchIndex(src, -1) {
		name := src[m[2]:m[3]]
		body := src[m[4]:m[5]]
		line := 1 + strings.Count(src[:m[0]], "\n")
		var states []string
		aliases := map[string]string{}
		for _, part := range strings.Split(body, ",") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			k := strings.TrimSpace(strings.Split(p, "=")[0])
			if k == "" {
				continue
			}
			fullName := name + "." + k
			states = append(states, fullName)
			aliases[strings.ToLower(fullName)] = fullName
			aliases[strings.ToLower(k)] = fullName
			if canon := canonicalStateToken(k); canon != "" {
				aliases[canon] = fullName
			}
		}
		if len(states) >= 2 {
			st.enums = append(st.enums, &wfEnumFact{
				Name: name, Module: modDir, Path: relPath, Line: line, Lang: "typescript",
				States: states, StateAliases: aliases, FromGoAST: false,
			})
		}
	}

	// 3. Extract interfaces / classes as candidate business entities.
	for _, m := range wfTSInterfaceRe.FindAllStringSubmatchIndex(src, -1) {
		name := src[m[2]:m[3]]
		body := src[m[4]:m[5]]
		line := 1 + strings.Count(src[:m[0]], "\n")
		var fields, statusFields []string
		fieldTypes := map[string]string{}
		for _, fm := range wfTSFieldDeclRe.FindAllStringSubmatch(body, -1) {
			fn := fm[1]
			ft := strings.TrimSpace(fm[2])
			fields = append(fields, fn)
			fieldTypes[fn] = ft
			if isStatusFieldName(fn) {
				statusFields = append(statusFields, fn)
			}
		}
		if isBusinessEntityTypeName(name, fields, statusFields) {
			st.entities = append(st.entities, &wfEntityFact{
				Name: name, Module: modDir, Path: relPath, Line: line, Lang: "typescript",
				Fields: fields, StatusFields: statusFields, FieldTypes: fieldTypes, FromGoAST: false,
			})
		}
	}

	// 4. Extract functions / class methods via brace matching on masked source.
	ext := extractJSTSWithContext(relPath, data, "typescript", TSJSResolutionContext{})
	funcNodes := make([]types.KnowledgeNode, 0)
	for _, n := range ext.Nodes {
		if n.Kind == types.NodeFunction && n.Line > 0 {
			funcNodes = append(funcNodes, n)
		}
	}
	sort.Slice(funcNodes, func(i, j int) bool { return funcNodes[i].Line < funcNodes[j].Line })

	// Precompute route line methods from raw src.
	routeMethodByLine := map[int]string{}
	routePathByLine := map[int]string{}
	for _, rm := range wfTSRouteCallRe.FindAllStringSubmatchIndex(src, -1) {
		l := 1 + strings.Count(src[:rm[0]], "\n")
		routeMethodByLine[l] = strings.ToUpper(src[rm[2]:rm[3]])
		routePathByLine[l] = src[rm[4]:rm[5]]
	}

	maskedLines := strings.Split(masked, "\n")
	for i, fn := range funcNodes {
		startLine := fn.Line
		fallbackEnd := len(lines)
		if i+1 < len(funcNodes) && funcNodes[i+1].Line > startLine {
			fallbackEnd = funcNodes[i+1].Line - 1
		}
		endLine := tsFuncEndLine(lines, masked, startLine, fallbackEnd)
		bodyRaw := extractLineRange(lines, startLine, endLine)
		bodyMasked := extractLineRange(maskedLines, startLine, endLine)

		fnName := fn.Name
		recv := fn.Metadata["receiver"]
		if dot := strings.LastIndexByte(fnName, '.'); dot >= 0 && recv == "" {
			recv = fnName[:dot]
			fnName = fnName[dot+1:]
		}
		httpMethod := routeMethodByLine[startLine]
		routePath := routePathByLine[startLine]
		if httpMethod == "" && (fnName == "POST" || fnName == "PUT" || fnName == "PATCH") {
			httpMethod = fnName
		}

		ff := &wfFuncFact{
			Key:                 fn.ID,
			Name:                fnName,
			Receiver:            recv,
			Module:              modDir,
			Path:                relPath,
			Line:                startLine,
			EndLine:             endLine,
			Lang:                "typescript",
			IsExported:          fn.Exported,
			IsConstructor:       isConstructorFuncName(fnName),
			IsGetter:            isReadOnlyGetterName(fnName),
			IsHTTPHandler:       httpMethod != "" || strings.Contains(strings.ToLower(fn.Signature), "req") && strings.Contains(strings.ToLower(fn.Signature), "res"),
			HTTPMethod:          httpMethod,
			RoutePath:           routePath,
			HasTxBoundary:       isTxKeywordText(bodyMasked),
			HasRollbackOrComp:   isRollbackOrCompKeywordText(bodyMasked),
			HasIdempotencyGuard: isIdempotencyKeywordText(bodyRaw),
			HasLockOrCAS:        isLockOrCASKeywordText(bodyRaw),
			HasTimeout:          isTimeoutKeywordText(bodyMasked),
			HasRetryOrRecovery:  isRetryRecoveryKeywordText(bodyMasked),
			FromGoAST:           false,
			Stale:               fileStale,
		}

		// Empty catch blocks (try/catch and Promise .catch(() => {})).
		for _, loc := range discEmptyCatchRe.FindAllStringIndex(bodyRaw, -1) {
			cLine := startLine + strings.Count(bodyRaw[:loc[0]], "\n")
			ff.DiscardedErrors = append(ff.DiscardedErrors, wfDiscardedError{
				Kind: "empty_catch", Call: "catch", Line: cLine,
			})
		}
		for _, loc := range wfTSPromiseEmptyCatchRe.FindAllStringIndex(bodyRaw, -1) {
			cLine := startLine + strings.Count(bodyRaw[:loc[0]], "\n")
			ff.DiscardedErrors = append(ff.DiscardedErrors, wfDiscardedError{
				Kind: "empty_catch", Call: ".catch", Line: cLine,
			})
		}

		// Guards & status mutations.
		bodyLines := strings.Split(bodyRaw, "\n")
		hasGuard := false
		guardExpr := ""
		seenRead := 0
		for offset, bl := range bodyLines {
			curLine := startLine + offset
			trim := strings.TrimSpace(bl)
			low := strings.ToLower(trim)
			if strings.HasPrefix(low, "if ") || strings.HasPrefix(low, "if(") || strings.HasPrefix(low, "switch ") || strings.HasPrefix(low, "switch(") {
				if strings.Contains(low, ".status") || strings.Contains(low, ".state") || strings.Contains(low, "cantransition") {
					hasGuard = true
					guardExpr = trim
					if ff.StatusGuardExpr == "" {
						ff.StatusGuardExpr = trim
					}
				}
			}
			for _, sm := range wfTSStatusAssign.FindAllStringSubmatch(bl, -1) {
				fName := sm[1]
				rhs := strings.TrimSpace(sm[2])
				toVal, isDyn := tsStatusVal(rhs)
				ent := recv
				if ent == "" {
					ent = inferEntityTokenFromAssign(bl)
				}
				ff.StatusMutations = append(ff.StatusMutations, wfStatusMutation{
					Entity: ent, FieldName: fName, ToState: toVal, IsDynamicTo: isDyn,
					Line: curLine, Guarded: hasGuard, GuardExpr: guardExpr,
				})
				st.transitions = append(st.transitions, wfTransitionFact{
					Entity: ent, FieldName: fName, ToState: toVal, IsDynamicTo: isDyn,
					TriggerSymbol: fnName, GuardSummary: guardExpr, Module: modDir,
					Path: relPath, Line: curLine, Lang: "typescript", Guarded: hasGuard, FromGoAST: false,
				})
			}
			for _, om := range wfTSObjStatusLit.FindAllStringSubmatch(bl, -1) {
				rhs := strings.TrimSpace(om[1])
				toVal, isDyn := tsStatusVal(rhs)
				if toVal == "" && !isDyn {
					continue
				}
				ent := recv
				if ent == "" {
					ent = inferEntityTokenFromAssign(bl)
				}
				ff.StatusMutations = append(ff.StatusMutations, wfStatusMutation{
					Entity: ent, FieldName: "status", ToState: toVal, IsDynamicTo: isDyn,
					Line: curLine, Guarded: hasGuard, GuardExpr: guardExpr,
				})
				st.transitions = append(st.transitions, wfTransitionFact{
					Entity: ent, FieldName: "status", ToState: toVal, IsDynamicTo: isDyn,
					TriggerSymbol: fnName, GuardSummary: guardExpr, Module: modDir,
					Path: relPath, Line: curLine, Lang: "typescript", Guarded: hasGuard, FromGoAST: false,
				})
			}
			for _, cm := range wfTSCallRe.FindAllStringSubmatch(bl, -1) {
				full := cm[1]
				leaf := full
				if dot := strings.LastIndexByte(full, '.'); dot >= 0 {
					leaf = full[dot+1:]
				}
				if isOutboundHTTPClientCall(full, leaf) {
					ff.OutboundHTTPCalls = append(ff.OutboundHTTPCalls, wfCallSite{Name: full, Line: curLine})
				} else if isWriteSideEffectName(full, leaf) {
					ff.WriteCalls = append(ff.WriteCalls, wfCallSite{Name: full, Line: curLine})
				} else if isReadStoreCallName(full, leaf) {
					ff.ReadCalls = append(ff.ReadCalls, wfCallSite{Name: full, Line: curLine})
					if seenRead == 0 {
						seenRead = curLine
					}
				} else if !isBenignOrHandledCall(full, leaf, map[string]bool{}) && full != fnName {
					ff.LocalCallees = append(ff.LocalCallees, full)
				}
			}
		}

		// RMW detection on TS/JS.
		if seenRead > 0 && len(ff.WriteCalls) > 0 {
			for offset, bl := range bodyLines {
				curLine := startLine + offset
				if curLine < seenRead {
					continue
				}
				low := strings.ToLower(bl)
				for tok := range wfRMWFieldTokens {
					if strings.Contains(low, "."+tok) && (strings.Contains(low, "=") || strings.Contains(low, "+=") || strings.Contains(low, "-=")) {
						ff.RMWRaceMutations = append(ff.RMWRaceMutations, wfRMWSite{Target: tok, Line: curLine})
						break
					}
				}
			}
		}

		st.funcsByKey[ff.Key] = ff
		st.funcsByName[fnName] = append(st.funcsByName[fnName], ff)
		st.funcsByModuleName[modDir+"::"+fnName] = append(st.funcsByModuleName[modDir+"::"+fnName], ff)
	}
}

func tsStatusVal(rhs string) (string, bool) {
	trimmed := strings.TrimSpace(strings.TrimRight(rhs, ";,"))
	if trimmed == "" {
		return "", false
	}
	if strings.HasPrefix(trimmed, `"`) || strings.HasPrefix(trimmed, `'`) || strings.HasPrefix(trimmed, "`") {
		return strings.Trim(trimmed, `"'`+"`"), false
	}
	if strings.Contains(trimmed, ".") {
		return trimmed, false
	}
	return "", true
}

func tsFuncEndLine(lines []string, masked string, startLine, fallbackEnd int) int {
	if startLine < 1 || startLine > len(lines) {
		return fallbackEnd
	}
	offset := 0
	curLine := 1
	for curLine < startLine && offset < len(masked) {
		nl := strings.IndexByte(masked[offset:], '\n')
		if nl < 0 {
			return fallbackEnd
		}
		offset += nl + 1
		curLine++
	}
	window := len(masked) - offset
	if window > 240 {
		window = 240
	}
	if window <= 0 {
		return fallbackEnd
	}
	relBrace := strings.IndexByte(masked[offset:offset+window], '{')
	if relBrace < 0 {
		return fallbackEnd
	}
	if _, endIdx := extractBraceBlock(masked, offset+relBrace); endIdx > offset+relBrace && endIdx <= len(masked) {
		endLine := 1 + strings.Count(masked[:endIdx], "\n")
		if endLine >= startLine && endLine <= len(lines) {
			return endLine
		}
	}
	return fallbackEnd
}

func inferEntityTokenFromAssign(line string) string {
	fields := strings.Fields(strings.TrimSpace(line))
	for _, f := range fields {
		if dot := strings.IndexByte(f, '.'); dot > 0 {
			obj := strings.Trim(f[:dot], "({ ")
			if obj != "" && obj != "this" && obj != "self" {
				return strings.Title(obj)
			}
		}
	}
	return ""
}

// -----------------------------------------------------------------------------
// Python Structural Workflow Extraction
// -----------------------------------------------------------------------------

var (
	wfPyStatusAssign = regexp.MustCompile(`\b([A-Za-z_]\w*)\.(status|state|stage|phase)\s*=\s*([^\n#]+)`)
	wfPyEnumMemberRe = regexp.MustCompile(`^([A-Z][A-Z0-9_]*)\s*=\s*([^\n#]+)`)
)

func (st *wfWorkspaceState) extractPythonWorkflowFacts(relPath string, data []byte, fileStale bool) {
	rawLines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	cleanLines := stripPythonDocstringsAndComments(rawLines)
	modDir := moduleDirForPath(relPath)

	// Pass 1: Classes (Enums and BusinessEntities) and functions by indentation.
	type pyBlock struct {
		kind      string // class | func
		name      string
		bases     string
		startLine int
		indent    int
		isRoute   bool
		httpMeth  string
		routePath string
	}
	var pendingRouteMeth, pendingRoutePath string
	var blocks []pyBlock
	var stack []pyBlock

	closeBlocksAt := func(curIndent int, endLine int) {
		for len(stack) > 0 && stack[len(stack)-1].indent >= curIndent {
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			_ = endLine
			blocks = append(blocks, top)
		}
	}

	// Track class fields/enums directly.
	var curClass *wfEntityFact
	var curEnum *wfEnumFact
	curClassIndent := -1

	for i, line := range cleanLines {
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		ind := leadingIndentWidth(line)
		if curClassIndent >= 0 && ind <= curClassIndent {
			if curClass != nil && isBusinessEntityTypeName(curClass.Name, curClass.Fields, curClass.StatusFields) {
				st.entities = append(st.entities, curClass)
			}
			if curEnum != nil && len(curEnum.States) >= 2 {
				st.enums = append(st.enums, curEnum)
			}
			curClass = nil
			curEnum = nil
			curClassIndent = -1
		}
		closeBlocksAt(ind, i)

		if rm := pyDecoratorRoute.FindStringSubmatch(trim); rm != nil {
			pendingRouteMeth = strings.ToUpper(rm[1])
			pendingRoutePath = rm[2]
			continue
		}
		if cm := pyClassHeaderRe.FindStringSubmatch(trim); cm != nil {
			clsName := cm[1]
			bases := cm[2]
			curClassIndent = ind
			if strings.Contains(bases, "Enum") {
				curEnum = &wfEnumFact{
					Name: clsName, Module: modDir, Path: relPath, Line: i + 1, Lang: "python",
					StateAliases: map[string]string{}, FromGoAST: false,
				}
			} else {
				curClass = &wfEntityFact{
					Name: clsName, Module: modDir, Path: relPath, Line: i + 1, Lang: "python",
					FieldTypes: map[string]string{}, FromGoAST: false,
				}
			}
			stack = append(stack, pyBlock{kind: "class", name: clsName, bases: bases, startLine: i + 1, indent: ind})
			continue
		}
		if curEnum != nil && ind > curClassIndent {
			if em := wfPyEnumMemberRe.FindStringSubmatch(trim); em != nil {
				mName := em[1]
				full := curEnum.Name + "." + mName
				curEnum.States = append(curEnum.States, full)
				curEnum.StateAliases[strings.ToLower(full)] = full
				curEnum.StateAliases[strings.ToLower(mName)] = full
				if canon := canonicalStateToken(mName); canon != "" {
					curEnum.StateAliases[canon] = full
				}
				val := strings.Trim(strings.TrimSpace(em[2]), `"'`)
				if val != "" {
					curEnum.StateAliases[strings.ToLower(val)] = full
				}
			}
		}
		if curClass != nil && ind > curClassIndent && !strings.HasPrefix(trim, "def ") && !strings.HasPrefix(trim, "async def ") {
			if fm := pyFieldAssignRe.FindStringSubmatch(trim); fm != nil {
				fn := fm[1]
				ft := strings.TrimSpace(fm[2])
				curClass.Fields = append(curClass.Fields, fn)
				curClass.FieldTypes[fn] = ft
				if isStatusFieldName(fn) {
					curClass.StatusFields = append(curClass.StatusFields, fn)
				}
			}
		}
		if dm := pyDefHeaderRe.FindStringSubmatch(trim); dm != nil {
			fnName := dm[1]
			isR := pendingRouteMeth != ""
			hm, rp := pendingRouteMeth, pendingRoutePath
			pendingRouteMeth, pendingRoutePath = "", ""
			stack = append(stack, pyBlock{
				kind: "func", name: fnName, startLine: i + 1, indent: ind,
				isRoute: isR, httpMeth: hm, routePath: rp,
			})
		}
	}
	if curClass != nil && isBusinessEntityTypeName(curClass.Name, curClass.Fields, curClass.StatusFields) {
		st.entities = append(st.entities, curClass)
	}
	if curEnum != nil && len(curEnum.States) >= 2 {
		st.enums = append(st.enums, curEnum)
	}
	closeBlocksAt(0, len(cleanLines))

	// Sort function blocks and compute endLine for each.
	var funcBlocks []pyBlock
	for _, b := range blocks {
		if b.kind == "func" {
			funcBlocks = append(funcBlocks, b)
		}
	}
	sort.Slice(funcBlocks, func(i, j int) bool { return funcBlocks[i].startLine < funcBlocks[j].startLine })

	for i, fb := range funcBlocks {
		startLine := fb.startLine
		endLine := len(cleanLines)
		if i+1 < len(funcBlocks) && funcBlocks[i+1].startLine > startLine {
			endLine = funcBlocks[i+1].startLine - 1
		}
		body := extractLineRange(cleanLines, startLine, endLine)
		rawBody := extractLineRange(rawLines, startLine, endLine)

		ff := &wfFuncFact{
			Key:                 "func:" + relPath + ":" + fb.name,
			Name:                fb.name,
			Module:              modDir,
			Path:                relPath,
			Line:                startLine,
			EndLine:             endLine,
			Lang:                "python",
			IsExported:          !strings.HasPrefix(fb.name, "_"),
			IsConstructor:       isConstructorFuncName(fb.name),
			IsGetter:            isReadOnlyGetterName(fb.name),
			IsHTTPHandler:       fb.isRoute,
			HTTPMethod:          fb.httpMeth,
			RoutePath:           fb.routePath,
			HasTxBoundary:       isTxKeywordText(body),
			HasRollbackOrComp:   isRollbackOrCompKeywordText(body),
			HasIdempotencyGuard: isIdempotencyKeywordText(body),
			HasLockOrCAS:        isLockOrCASKeywordText(body),
			HasTimeout:          isTimeoutKeywordText(body),
			HasRetryOrRecovery:  isRetryRecoveryKeywordText(body),
			FromGoAST:           false,
			Stale:               fileStale,
		}

		for _, loc := range discPythonBareExcept.FindAllStringIndex(rawBody, -1) {
			cLine := startLine + strings.Count(rawBody[:loc[0]], "\n")
			ff.DiscardedErrors = append(ff.DiscardedErrors, wfDiscardedError{
				Kind: "except_pass", Call: "except", Line: cLine,
			})
		}

		hasGuard := false
		guardExpr := ""
		seenRead := 0
		bodyLines := strings.Split(body, "\n")
		for offset, bl := range bodyLines {
			curLine := startLine + offset
			trim := strings.TrimSpace(bl)
			low := strings.ToLower(trim)
			if strings.HasPrefix(low, "if ") || strings.HasPrefix(low, "elif ") {
				if strings.Contains(low, ".status") || strings.Contains(low, ".state") || strings.Contains(low, "can_transition") {
					hasGuard = true
					guardExpr = trim
					if ff.StatusGuardExpr == "" {
						ff.StatusGuardExpr = trim
					}
				}
			}
			for _, sm := range wfPyStatusAssign.FindAllStringSubmatch(bl, -1) {
				obj := sm[1]
				fName := sm[2]
				rhs := strings.TrimSpace(sm[3])
				toVal, isDyn := tsStatusVal(rhs)
				ent := ""
				if obj != "self" {
					ent = strings.Title(obj)
				}
				ff.StatusMutations = append(ff.StatusMutations, wfStatusMutation{
					Entity: ent, FieldName: fName, ToState: toVal, IsDynamicTo: isDyn,
					Line: curLine, Guarded: hasGuard, GuardExpr: guardExpr,
				})
				st.transitions = append(st.transitions, wfTransitionFact{
					Entity: ent, FieldName: fName, ToState: toVal, IsDynamicTo: isDyn,
					TriggerSymbol: fb.name, GuardSummary: guardExpr, Module: modDir,
					Path: relPath, Line: curLine, Lang: "python", Guarded: hasGuard, FromGoAST: false,
				})
			}
			for _, cm := range pyCallExprRe.FindAllStringSubmatch(bl, -1) {
				full := cm[1]
				leaf := full
				if dot := strings.LastIndexByte(full, '.'); dot >= 0 {
					leaf = full[dot+1:]
				}
				if isOutboundHTTPClientCall(full, leaf) {
					ff.OutboundHTTPCalls = append(ff.OutboundHTTPCalls, wfCallSite{Name: full, Line: curLine})
				} else if isWriteSideEffectName(full, leaf) {
					ff.WriteCalls = append(ff.WriteCalls, wfCallSite{Name: full, Line: curLine})
				} else if isReadStoreCallName(full, leaf) {
					ff.ReadCalls = append(ff.ReadCalls, wfCallSite{Name: full, Line: curLine})
					if seenRead == 0 {
						seenRead = curLine
					}
				} else if !isBenignOrHandledCall(full, leaf, map[string]bool{}) && full != fb.name {
					ff.LocalCallees = append(ff.LocalCallees, full)
				}
			}
		}

		if seenRead > 0 && len(ff.WriteCalls) > 0 {
			for offset, bl := range bodyLines {
				curLine := startLine + offset
				if curLine < seenRead {
					continue
				}
				low := strings.ToLower(bl)
				for tok := range wfRMWFieldTokens {
					if strings.Contains(low, "."+tok) && (strings.Contains(low, "=") || strings.Contains(low, "+=") || strings.Contains(low, "-=")) {
						ff.RMWRaceMutations = append(ff.RMWRaceMutations, wfRMWSite{Target: tok, Line: curLine})
						break
					}
				}
			}
		}

		st.funcsByKey[ff.Key] = ff
		st.funcsByName[fb.name] = append(st.funcsByName[fb.name], ff)
		st.funcsByModuleName[modDir+"::"+fb.name] = append(st.funcsByModuleName[modDir+"::"+fb.name], ff)
	}
}
