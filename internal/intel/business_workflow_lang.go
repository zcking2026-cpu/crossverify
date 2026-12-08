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

		// Guards, status mutations, and branch-aware calls.
		bodyLines := strings.Split(bodyRaw, "\n")
		maskedBodyLines := strings.Split(bodyMasked, "\n")
		hasGuard := false
		guardExpr := ""
		seenRead := 0
		var tsStack []langBranchFrame
		lastClosedBranch := map[int]langBranchFrame{}
		earlyExits := map[langBranchKey]bool{}
		branchEndOrders := map[langBranchKey]int{}
		nextOrder := 0
		allocOrder := func() int {
			nextOrder++
			return nextOrder
		}
		braceDepth := 0

		recordTSCall := func(full string, branchPath []wfBranchFrame, curLine int) bool {
			if wfLangKeywordCalls[strings.ToLower(full)] || full == fnName {
				return false
			}
			leaf := full
			if dot := strings.LastIndexByte(full, '.'); dot >= 0 {
				leaf = full[dot+1:]
			}
			cOrder := allocOrder()
			if isOutboundHTTPClientCall(full, leaf) {
				ff.OutboundHTTPCalls = append(ff.OutboundHTTPCalls, wfCallSite{FuncKey: ff.Key, Name: full, Line: curLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
				return true
			} else if isWriteSideEffectName(full, leaf) {
				ff.WriteCalls = append(ff.WriteCalls, wfCallSite{FuncKey: ff.Key, Name: full, Line: curLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
				return true
			} else if isReadStoreCallName(full, leaf) {
				ff.ReadCalls = append(ff.ReadCalls, wfCallSite{FuncKey: ff.Key, Name: full, Line: curLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
				if seenRead == 0 {
					seenRead = curLine
				}
			} else if !isBenignOrHandledCall(full, leaf, map[string]bool{}) {
				ff.LocalCallees = append(ff.LocalCallees, full)
				ff.LocalCalleeSites = append(ff.LocalCalleeSites, wfCalleeSite{RawName: full, Line: curLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
			}
			return false
		}

		for offset, bl := range bodyLines {
			curLine := startLine + offset
			trim := strings.TrimSpace(bl)
			low := strings.ToLower(trim)
			maskedLine := ""
			if offset < len(maskedBodyLines) {
				maskedLine = maskedBodyLines[offset]
			}
			trimMasked := strings.TrimSpace(maskedLine)

			// Pop frames for leading '}' before checking else/else-if on this line.
			leadingCloses := 0
			for leadingCloses < len(trimMasked) && trimMasked[leadingCloses] == '}' {
				leadingCloses++
			}
			if leadingCloses > 0 {
				for i := 0; i < leadingCloses && braceDepth > 0; i++ {
					popLangFramesAbove(&tsStack, braceDepth, lastClosedBranch, branchEndOrders, allocOrder)
					braceDepth--
				}
			}

			restMasked := strings.TrimSpace(trimMasked[leadingCloses:])
			restLow := strings.ToLower(restMasked)
			opensOnLine := strings.Count(restMasked, "{")
			closesAfterOpen := strings.Count(restMasked, "}")
			inLoopNow := langStackInLoop(tsStack)

			if strings.HasPrefix(low, "if ") || strings.HasPrefix(low, "if(") || strings.HasPrefix(low, "switch ") || strings.HasPrefix(low, "switch(") {
				if strings.Contains(low, ".status") || strings.Contains(low, ".state") || strings.Contains(low, "cantransition") {
					hasGuard = true
					guardExpr = trim
					if ff.StatusGuardExpr == "" {
						ff.StatusGuardExpr = trim
					}
				}
			}

			preCondBranchPath := langBranchPathFromStack(ff.Key, tsStack)
			condOpenBraceOffset := -1
			if (strings.HasPrefix(restLow, "if ") || strings.HasPrefix(restLow, "if(")) && opensOnLine > 0 {
				condOpenBraceOffset = strings.IndexByte(maskedLine, '{')
			}
			callMatches := wfTSCallRe.FindAllStringSubmatchIndex(bl, -1)
			lineHasWriteOrHTTP := false
			if condOpenBraceOffset >= 0 {
				for _, cm := range callMatches {
					if cm[0] < condOpenBraceOffset {
						if recordTSCall(bl[cm[2]:cm[3]], preCondBranchPath, curLine) {
							lineHasWriteOrHTTP = true
						}
					}
				}
			}

			// Track branch structure on masked JS/TS lines.
			switch {
			case strings.HasPrefix(restLow, "else if ") || strings.HasPrefix(restLow, "else if(") || restLow == "else" || strings.HasPrefix(restLow, "else ") || strings.HasPrefix(restLow, "else{"):
				targetDepth := braceDepth + 1
				gid := 0
				arm := 1
				if prev, ok := lastClosedBranch[targetDepth]; ok {
					gid = prev.groupID
					arm = prev.arm + 1
					delete(lastClosedBranch, targetDepth)
				} else {
					gid = st.allocBranchGroupID()
				}
				if opensOnLine > 0 {
					tsStack = append(tsStack, langBranchFrame{
						depth:      targetDepth,
						isBranch:   true,
						groupID:    gid,
						arm:        arm,
						inLoop:     inLoopNow,
						startOrder: allocOrder(),
					})
				} else {
					ff.HasAmbiguousControlFlow = true
				}
			case strings.HasPrefix(restLow, "if ") || strings.HasPrefix(restLow, "if("):
				if opensOnLine > 0 {
					tsStack = append(tsStack, langBranchFrame{
						depth:      braceDepth + 1,
						isBranch:   true,
						groupID:    st.allocBranchGroupID(),
						arm:        0,
						inLoop:     inLoopNow,
						startOrder: allocOrder(),
					})
				} else if !strings.HasSuffix(restLow, "{") {
					// Single-line or multi-line braceless if condition.
					if wfTSCallRe.MatchString(restMasked) {
						ff.HasAmbiguousControlFlow = true
					}
				}
			case strings.HasPrefix(restLow, "switch ") || strings.HasPrefix(restLow, "switch("):
				if opensOnLine > 0 {
					tsStack = append(tsStack, langBranchFrame{
						depth:    braceDepth + 1,
						isSwitch: true,
						groupID:  st.allocBranchGroupID(),
						nextArm:  0,
						inLoop:   inLoopNow,
					})
				}
			case strings.HasPrefix(restLow, "case ") || strings.HasPrefix(restLow, "default:"):
				popSwitchCaseFrame(&tsStack, braceDepth, branchEndOrders, allocOrder)
				if sw := findSwitchFrame(tsStack, braceDepth); sw != nil {
					arm := sw.nextArm
					sw.nextArm++
					tsStack = append(tsStack, langBranchFrame{
						depth:      braceDepth,
						isBranch:   true,
						groupID:    sw.groupID,
						arm:        arm,
						inLoop:     inLoopNow,
						startOrder: allocOrder(),
					})
				}
			case strings.HasPrefix(restLow, "for ") || strings.HasPrefix(restLow, "for(") || strings.HasPrefix(restLow, "while ") || strings.HasPrefix(restLow, "while("):
				if opensOnLine > 0 {
					tsStack = append(tsStack, langBranchFrame{
						depth:  braceDepth + 1,
						inLoop: true,
					})
				}
			}

			braceDepth += opensOnLine
			curBranchPath := langBranchPathFromStack(ff.Key, tsStack)
			if isTSReturnOrThrow(restLow) && len(tsStack) > 0 {
				top := tsStack[len(tsStack)-1]
				if top.isBranch && top.depth == braceDepth {
					earlyExits[langBranchKey{groupID: top.groupID, arm: top.arm}] = true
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
			for _, cm := range callMatches {
				if condOpenBraceOffset >= 0 && cm[0] < condOpenBraceOffset {
					continue
				}
				if recordTSCall(bl[cm[2]:cm[3]], curBranchPath, curLine) {
					lineHasWriteOrHTTP = true
				}
			}
			if lineHasWriteOrHTTP && strings.Contains(restMasked, "?") && strings.Contains(restMasked, ":") {
				ff.HasAmbiguousControlFlow = true
			}

			for i := 0; i < closesAfterOpen && braceDepth > 0; i++ {
				popLangFramesAbove(&tsStack, braceDepth, lastClosedBranch, branchEndOrders, allocOrder)
				braceDepth--
			}
		}
		popLangFramesAbove(&tsStack, 1, lastClosedBranch, branchEndOrders, allocOrder)
		applyBranchFrameMeta(ff, ff.Key, earlyExits, branchEndOrders)
		clearGetterFlagIfMutating(ff)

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
		var pyStack []langBranchFrame
		lastClosedPyBranch := map[int]langBranchFrame{}
		pyEarlyExits := map[langBranchKey]bool{}
		pyEndOrders := map[langBranchKey]int{}
		nextOrder := 0
		allocOrder := func() int {
			nextOrder++
			return nextOrder
		}

		recordPyCall := func(full string, branchPath []wfBranchFrame, curLine int) bool {
			if wfLangKeywordCalls[strings.ToLower(full)] || full == fb.name {
				return false
			}
			leaf := full
			if dot := strings.LastIndexByte(full, '.'); dot >= 0 {
				leaf = full[dot+1:]
			}
			cOrder := allocOrder()
			if isOutboundHTTPClientCall(full, leaf) {
				ff.OutboundHTTPCalls = append(ff.OutboundHTTPCalls, wfCallSite{FuncKey: ff.Key, Name: full, Line: curLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
				return true
			} else if isWriteSideEffectName(full, leaf) {
				ff.WriteCalls = append(ff.WriteCalls, wfCallSite{FuncKey: ff.Key, Name: full, Line: curLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
				return true
			} else if isReadStoreCallName(full, leaf) {
				ff.ReadCalls = append(ff.ReadCalls, wfCallSite{FuncKey: ff.Key, Name: full, Line: curLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
				if seenRead == 0 {
					seenRead = curLine
				}
			} else if !isBenignOrHandledCall(full, leaf, map[string]bool{}) {
				ff.LocalCallees = append(ff.LocalCallees, full)
				ff.LocalCalleeSites = append(ff.LocalCalleeSites, wfCalleeSite{RawName: full, Line: curLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
			}
			return false
		}

		for offset, bl := range bodyLines {
			curLine := startLine + offset
			trim := strings.TrimSpace(bl)
			if trim == "" {
				continue
			}
			low := strings.ToLower(trim)
			ind := leadingIndentWidth(bl)
			if offset > 0 {
				popLangFramesAtOrAboveIndent(&pyStack, ind, lastClosedPyBranch, pyEndOrders, allocOrder)
			}
			inLoopNow := langStackInLoop(pyStack)

			if strings.HasPrefix(low, "if ") || strings.HasPrefix(low, "elif ") {
				if strings.Contains(low, ".status") || strings.Contains(low, ".state") || strings.Contains(low, "can_transition") {
					hasGuard = true
					guardExpr = trim
					if ff.StatusGuardExpr == "" {
						ff.StatusGuardExpr = trim
					}
				}
			}

			preIfBranchPath := langBranchPathFromStack(ff.Key, pyStack)
			isPyIfHeader := (strings.HasPrefix(low, "if ") || strings.HasPrefix(low, "if(")) &&
				func() bool {
					colon := strings.IndexByte(trim, ':')
					return colon >= 0 && strings.TrimSpace(trim[colon+1:]) == ""
				}()
			lineHasWriteOrHTTP := false
			pyCallMatches := pyCallExprRe.FindAllStringSubmatch(bl, -1)
			if isPyIfHeader {
				for _, cm := range pyCallMatches {
					if recordPyCall(cm[1], preIfBranchPath, curLine) {
						lineHasWriteOrHTTP = true
					}
				}
			}

			switch {
			case strings.HasPrefix(low, "if ") || strings.HasPrefix(low, "if("):
				if colon := strings.IndexByte(trim, ':'); colon >= 0 && strings.TrimSpace(trim[colon+1:]) != "" {
					ff.HasAmbiguousControlFlow = true
				} else {
					pyStack = append(pyStack, langBranchFrame{
						depth:      ind,
						isBranch:   true,
						groupID:    st.allocBranchGroupID(),
						arm:        0,
						inLoop:     inLoopNow,
						startOrder: allocOrder(),
					})
				}
			case strings.HasPrefix(low, "elif ") || strings.HasPrefix(low, "elif(") || low == "else:" || strings.HasPrefix(low, "else:"):
				gid := 0
				arm := 1
				if prev, ok := lastClosedPyBranch[ind]; ok {
					gid = prev.groupID
					arm = prev.arm + 1
					delete(lastClosedPyBranch, ind)
				} else {
					gid = st.allocBranchGroupID()
				}
				if colon := strings.IndexByte(trim, ':'); colon >= 0 && strings.TrimSpace(trim[colon+1:]) != "" {
					ff.HasAmbiguousControlFlow = true
				} else {
					pyStack = append(pyStack, langBranchFrame{
						depth:      ind,
						isBranch:   true,
						groupID:    gid,
						arm:        arm,
						inLoop:     inLoopNow,
						startOrder: allocOrder(),
					})
				}
			case strings.HasPrefix(low, "for ") || strings.HasPrefix(low, "while ") || strings.HasPrefix(low, "async for "):
				pyStack = append(pyStack, langBranchFrame{
					depth:  ind,
					inLoop: true,
				})
			}

			curBranchPath := langBranchPathFromStack(ff.Key, pyStack)
			if (low == "return" || strings.HasPrefix(low, "return ") || low == "raise" || strings.HasPrefix(low, "raise ")) && len(pyStack) > 0 {
				top := pyStack[len(pyStack)-1]
				if top.isBranch && ind > top.depth {
					pyEarlyExits[langBranchKey{groupID: top.groupID, arm: top.arm}] = true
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
			if !isPyIfHeader {
				for _, cm := range pyCallMatches {
					if recordPyCall(cm[1], curBranchPath, curLine) {
						lineHasWriteOrHTTP = true
					}
				}
			}
			if lineHasWriteOrHTTP && strings.Contains(low, " if ") && strings.Contains(low, " else ") {
				ff.HasAmbiguousControlFlow = true
			}
		}
		popLangFramesAtOrAboveIndent(&pyStack, 0, lastClosedPyBranch, pyEndOrders, allocOrder)
		applyBranchFrameMeta(ff, ff.Key, pyEarlyExits, pyEndOrders)
		clearGetterFlagIfMutating(ff)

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

var wfLangKeywordCalls = map[string]bool{
	"if": true, "elif": true, "else": true, "for": true, "while": true,
	"switch": true, "catch": true, "with": true, "return": true, "throw": true,
	"assert": true, "raise": true, "except": true, "await": true, "typeof": true,
	"yield": true, "async": true, "function": true, "def": true,
}

type langBranchFrame struct {
	depth      int
	isBranch   bool
	isSwitch   bool
	groupID    int
	arm        int
	nextArm    int
	inLoop     bool
	startOrder int
}

type langBranchKey struct {
	groupID int
	arm     int
}

func recordLangBranchEnd(top langBranchFrame, endOrders map[langBranchKey]int, allocOrder func() int) {
	if !top.isBranch || endOrders == nil || allocOrder == nil {
		return
	}
	k := langBranchKey{groupID: top.groupID, arm: top.arm}
	if ord := allocOrder(); ord > endOrders[k] {
		endOrders[k] = ord
	}
}

func popLangFramesAbove(stack *[]langBranchFrame, depth int, lastClosed map[int]langBranchFrame, endOrders map[langBranchKey]int, allocOrder func() int) {
	for len(*stack) > 0 && (*stack)[len(*stack)-1].depth >= depth {
		top := (*stack)[len(*stack)-1]
		*stack = (*stack)[:len(*stack)-1]
		if top.isBranch {
			lastClosed[top.depth] = top
			recordLangBranchEnd(top, endOrders, allocOrder)
		}
		for d := range lastClosed {
			if d > top.depth {
				delete(lastClosed, d)
			}
		}
	}
}

func popLangFramesAtOrAboveIndent(stack *[]langBranchFrame, indent int, lastClosed map[int]langBranchFrame, endOrders map[langBranchKey]int, allocOrder func() int) {
	for len(*stack) > 0 && (*stack)[len(*stack)-1].depth >= indent {
		top := (*stack)[len(*stack)-1]
		*stack = (*stack)[:len(*stack)-1]
		if top.isBranch {
			lastClosed[top.depth] = top
			recordLangBranchEnd(top, endOrders, allocOrder)
		}
		for d := range lastClosed {
			if d > indent {
				delete(lastClosed, d)
			}
		}
	}
}

func popSwitchCaseFrame(stack *[]langBranchFrame, depth int, endOrders map[langBranchKey]int, allocOrder func() int) {
	if len(*stack) > 0 {
		top := (*stack)[len(*stack)-1]
		if top.isBranch && top.depth == depth {
			*stack = (*stack)[:len(*stack)-1]
			recordLangBranchEnd(top, endOrders, allocOrder)
		}
	}
}

func findSwitchFrame(stack []langBranchFrame, depth int) *langBranchFrame {
	for i := len(stack) - 1; i >= 0; i-- {
		if stack[i].isSwitch && stack[i].depth == depth {
			return &stack[i]
		}
	}
	return nil
}

func langStackInLoop(stack []langBranchFrame) bool {
	for _, f := range stack {
		if f.inLoop {
			return true
		}
	}
	return false
}

func langBranchPathFromStack(ownerFuncKey string, stack []langBranchFrame) []wfBranchFrame {
	var bp []wfBranchFrame
	for _, f := range stack {
		if f.isBranch {
			bp = append(bp, wfBranchFrame{
				GroupID:      f.groupID,
				Arm:          f.arm,
				InLoop:       f.inLoop,
				OwnerFuncKey: ownerFuncKey,
				StartOrder:   f.startOrder,
			})
		}
	}
	return bp
}

func isTSReturnOrThrow(restLow string) bool {
	return restLow == "return" ||
		strings.HasPrefix(restLow, "return ") ||
		strings.HasPrefix(restLow, "return;") ||
		strings.HasPrefix(restLow, "throw ")
}

func applyBranchFrameMeta(ff *wfFuncFact, ownerFuncKey string, earlyExits map[langBranchKey]bool, endOrders map[langBranchKey]int) {
	if ff == nil {
		return
	}
	patch := func(bp []wfBranchFrame) {
		for i := range bp {
			k := langBranchKey{groupID: bp[i].GroupID, arm: bp[i].Arm}
			if bp[i].OwnerFuncKey == "" {
				bp[i].OwnerFuncKey = ownerFuncKey
			}
			if earlyExits[k] {
				bp[i].ExitsEarly = true
			}
			if endOrd := endOrders[k]; endOrd > bp[i].EndOrder {
				bp[i].EndOrder = endOrd
			}
		}
	}
	for i := range ff.WriteCalls {
		patch(ff.WriteCalls[i].BranchPath)
	}
	for i := range ff.OutboundHTTPCalls {
		patch(ff.OutboundHTTPCalls[i].BranchPath)
	}
	for i := range ff.ReadCalls {
		patch(ff.ReadCalls[i].BranchPath)
	}
	for i := range ff.LocalCalleeSites {
		patch(ff.LocalCalleeSites[i].BranchPath)
	}
}
