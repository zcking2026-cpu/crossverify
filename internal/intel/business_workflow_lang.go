package intel

import (
	"fmt"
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
	wfTSDynamicBracketCall  = regexp.MustCompile(`[A-Za-z_$][\w$.)\]]*\[[^\]\n]+\]\s*\(`)
	wfTSDynamicReflectCall  = regexp.MustCompile(`\b(?:eval|Function)\s*\(|\bReflect\.apply\s*\(|\.\s*(?:apply|call)\s*\(`)
	wfTSDynamicImportRe     = regexp.MustCompile(`\bimport\s*\(([^)\n]+)\)`)
	wfTSAsyncCallRe         = regexp.MustCompile(`\b(?:Promise\.(?:all|race|allSettled|any)|setTimeout|setInterval|setImmediate|EventEmitter)\b|\.[Ee]mit\s*\(`)
	wfTSExtSDKImportRe      = regexp.MustCompile(`(?m)(?:from\s+['"][^'"]*(?:got|undici|kafka|nats|aws-sdk|sqs|pubsub|ioredis|redis|stripe|grpc)[^'"]*['"]|require\s*\(\s*['"][^'"]*(?:got|undici|kafka|nats|aws-sdk|sqs|pubsub|ioredis|redis|stripe|grpc)[^'"]*['"]\s*\))`)
)

func (st *wfWorkspaceState) extractTSJSWorkflowFacts(relPath string, data []byte, lang string, fileStale bool) {
	if lang == "" {
		lang = "typescript"
	}
	src := strings.ReplaceAll(string(data), "\r\n", "\n")
	modDir := moduleDirForPath(relPath)
	masked := maskJSTSCommentsAndStrings(src)
	lines := strings.Split(src, "\n")

	if hasTSJSBraceImbalance(masked) {
		st.recordParseFailure(lang)
		st.warnings = appendUniqueWarning(st.warnings, fmt.Sprintf("%s syntax/brace imbalance detected in %s", lang, relPath))
	}

	lowSrc := strings.ToLower(src)
	fileImportsGot := strings.Contains(lowSrc, `"got"`) || strings.Contains(lowSrc, `'got'`)
	fileImportsUndici := strings.Contains(lowSrc, `"undici"`) || strings.Contains(lowSrc, `'undici'`)
	fileImportsExtSDK := wfTSExtSDKImportRe.MatchString(lowSrc)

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
				Name: name, Module: modDir, Path: relPath, Line: line, Lang: lang,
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
				Name: name, Module: modDir, Path: relPath, Line: line, Lang: lang,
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
				Name: name, Module: modDir, Path: relPath, Line: line, Lang: lang,
				Fields: fields, StatusFields: statusFields, FieldTypes: fieldTypes, FromGoAST: false,
			})
		}
	}

	// 4. Extract functions / class methods via brace matching on masked source.
	ext := extractJSTSWithContext(relPath, data, lang, TSJSResolutionContext{})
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
			Lang:                lang,
			IsExported:          fn.Exported,
			IsConstructor:       isConstructorFuncName(fnName),
			IsGetter:            isReadOnlyGetterName(fnName),
			IsHTTPHandler:       httpMethod != "" || (strings.Contains(strings.ToLower(fn.Signature), "req") && strings.Contains(strings.ToLower(fn.Signature), "res")),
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

		// Guards, status mutations, boundaries, and branch-aware calls.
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
			lowFull := strings.ToLower(full)
			if wfLangKeywordCalls[lowFull] || full == fnName {
				return false
			}
			leaf := full
			if dot := strings.LastIndexByte(full, '.'); dot >= 0 {
				leaf = full[dot+1:]
			}
			cOrder := allocOrder()

			isDynamicName := lowFull == "eval" || lowFull == "function" || lowFull == "reflect.apply"
			if isDynamicName {
				ff.HasDynamicCall = true
				ff.HasUnresolvedCall = true
				st.dynamicCallCount++
				st.unresolvedCallSiteCount++
				return false
			}

			isHTTP := isOutboundHTTPClientCall(full, leaf) ||
				(fileImportsGot && (lowFull == "got" || strings.HasPrefix(lowFull, "got."))) ||
				(fileImportsUndici && strings.HasPrefix(lowFull, "undici."))
			isExtSDK := isExternalServiceSDKCall(full, leaf, "") ||
				(fileImportsExtSDK && (strings.HasPrefix(lowFull, "kafka.") || strings.HasPrefix(lowFull, "producer.") || strings.HasPrefix(lowFull, "nats.") || strings.HasPrefix(lowFull, "sqs.") || strings.HasPrefix(lowFull, "pubsub.") || strings.HasPrefix(lowFull, "redis.") || strings.HasPrefix(lowFull, "stripe.") || strings.HasPrefix(lowFull, "grpc.")))
			if isExtSDK {
				ff.HasExternalServiceCall = true
				st.externalServiceCount++
				ff.ExternalServiceCalls = append(ff.ExternalServiceCalls, wfCallSite{FuncKey: ff.Key, Name: full, Line: curLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
			}
			if isHTTP {
				ff.OutboundHTTPCalls = append(ff.OutboundHTTPCalls, wfCallSite{FuncKey: ff.Key, Name: full, Line: curLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
				return true
			}
			if isWriteSideEffectName(full, leaf) {
				ff.WriteCalls = append(ff.WriteCalls, wfCallSite{FuncKey: ff.Key, Name: full, Line: curLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
				return true
			}
			if isReadStoreCallName(full, leaf) {
				ff.ReadCalls = append(ff.ReadCalls, wfCallSite{FuncKey: ff.Key, Name: full, Line: curLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
				if seenRead == 0 {
					seenRead = curLine
				}
				return false
			}
			if isExtSDK {
				return false
			}
			if !isBenignOrHandledCall(full, leaf, map[string]bool{}) {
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
			callMatches := wfTSCallRe.FindAllStringSubmatchIndex(maskedLine, -1)
			lineHasWriteOrHTTP := false
			if condOpenBraceOffset >= 0 {
				for _, cm := range callMatches {
					if cm[0] < condOpenBraceOffset {
						if recordTSCall(maskedLine[cm[2]:cm[3]], preCondBranchPath, curLine) {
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

			// Detect dynamic calls (`eval`, `Function`, `obj[k]()`, `.apply/.call`, dynamic `import(expr)`).
			hasDynOnLine := wfTSDynamicBracketCall.MatchString(trimMasked) || wfTSDynamicReflectCall.MatchString(trimMasked)
			if !hasDynOnLine {
				for _, im := range wfTSDynamicImportRe.FindAllStringSubmatch(trimMasked, -1) {
					arg := strings.TrimSpace(im[1])
					// String literals were masked to quotes/spaces by maskJSTSCommentsAndStrings; non-literal args remain identifiers/exprs.
					stripped := strings.TrimSpace(strings.Trim(arg, `"'`+"` "))
					if stripped != "" {
						hasDynOnLine = true
						break
					}
				}
			}
			if hasDynOnLine {
				ff.HasDynamicCall = true
				ff.HasUnresolvedCall = true
				st.dynamicCallCount++
				st.unresolvedCallSiteCount++
			}

			// Detect async boundaries (`Promise.all`, `Promise.race`, `setTimeout`, `setInterval`, `setImmediate`, `EventEmitter`, `.emit(`).
			if am := wfTSAsyncCallRe.FindString(trimMasked); am != "" {
				ff.HasAsyncBoundary = true
				st.asyncBoundaryCount++
				ff.AsyncSites = append(ff.AsyncSites, wfCallSite{
					FuncKey: ff.Key, Name: strings.TrimSuffix(am, "("), Line: curLine, Order: allocOrder(), BranchPath: cloneBranchPath(curBranchPath),
				})
			}

			for _, sm := range wfTSStatusAssign.FindAllStringSubmatch(bl, -1) {
				fName := sm[1]
				rhs := strings.TrimSpace(sm[2])
				toVal, isDyn := tsStatusVal(rhs)
				ent := recv
				entHeuristic := recv == ""
				if ent == "" {
					ent = inferEntityTokenFromAssign(bl)
				}
				ff.StatusMutations = append(ff.StatusMutations, wfStatusMutation{
					Entity: ent, FieldName: fName, ToState: toVal, IsDynamicTo: isDyn, EntityHeuristic: entHeuristic,
					Line: curLine, Guarded: hasGuard, GuardExpr: guardExpr,
				})
				st.transitions = append(st.transitions, wfTransitionFact{
					Entity: ent, FieldName: fName, ToState: toVal, IsDynamicTo: isDyn, EntityHeuristic: entHeuristic,
					FuncKey: ff.Key, TriggerSymbol: fnName, GuardSummary: guardExpr, Module: modDir,
					Path: relPath, Line: curLine, Lang: lang, Guarded: hasGuard, FromGoAST: false,
				})
			}
			for _, om := range wfTSObjStatusLit.FindAllStringSubmatch(bl, -1) {
				rhs := strings.TrimSpace(om[1])
				toVal, isDyn := tsStatusVal(rhs)
				if toVal == "" && !isDyn {
					continue
				}
				ent := recv
				entHeuristic := recv == ""
				if ent == "" {
					ent = inferEntityTokenFromAssign(bl)
				}
				ff.StatusMutations = append(ff.StatusMutations, wfStatusMutation{
					Entity: ent, FieldName: "status", ToState: toVal, IsDynamicTo: isDyn, EntityHeuristic: entHeuristic,
					Line: curLine, Guarded: hasGuard, GuardExpr: guardExpr,
				})
				st.transitions = append(st.transitions, wfTransitionFact{
					Entity: ent, FieldName: "status", ToState: toVal, IsDynamicTo: isDyn, EntityHeuristic: entHeuristic,
					FuncKey: ff.Key, TriggerSymbol: fnName, GuardSummary: guardExpr, Module: modDir,
					Path: relPath, Line: curLine, Lang: lang, Guarded: hasGuard, FromGoAST: false,
				})
			}
			for _, cm := range callMatches {
				if condOpenBraceOffset >= 0 && cm[0] < condOpenBraceOffset {
					continue
				}
				if recordTSCall(maskedLine[cm[2]:cm[3]], curBranchPath, curLine) {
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
				var rmwTarget string
				for tok := range wfRMWFieldTokens {
					if langLineMutatesField(low, tok) {
						rmwTarget = tok
						break
					}
				}
				if rmwTarget != "" {
					for _, wc := range ff.WriteCalls {
						if wc.Line >= curLine {
							ff.RMWRaceMutations = append(ff.RMWRaceMutations, wfRMWSite{Target: rmwTarget, Line: curLine})
							break
						}
					}
					if len(ff.RMWRaceMutations) > 0 {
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

func hasTSJSBraceImbalance(masked string) bool {
	depth := 0
	for i := 0; i < len(masked); i++ {
		switch masked[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth < 0 {
				return true
			}
		}
	}
	return depth != 0
}

func langLineMutatesField(lowLine, fieldTok string) bool {
	needle := "." + fieldTok
	idx := strings.Index(lowLine, needle)
	if idx < 0 {
		return false
	}
	rest := strings.TrimLeft(lowLine[idx+len(needle):], " \t")
	if rest == "" {
		return false
	}
	if strings.HasPrefix(rest, "++") || strings.HasPrefix(rest, "--") ||
		strings.HasPrefix(rest, "+=") || strings.HasPrefix(rest, "-=") ||
		strings.HasPrefix(rest, "*=") || strings.HasPrefix(rest, "/=") {
		return true
	}
	if rest[0] == '=' {
		// Reject comparison/arrow operators (==, ===, =>).
		if len(rest) >= 2 && (rest[1] == '=' || rest[1] == '>') {
			return false
		}
		return true
	}
	return false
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
	wfPyStatusAssign      = regexp.MustCompile(`\b([A-Za-z_]\w*)\.(status|state|stage|phase)\s*=\s*([^\n#]+)`)
	wfPyEnumMemberRe      = regexp.MustCompile(`^([A-Z][A-Z0-9_]*)\s*=\s*([^\n#]+)`)
	wfPyExceptPassRe      = regexp.MustCompile(`(?m)^[ \t]*except(?:\s+[^:\n]+)?:\s*(?:#[^\n]*)?\r?\n[ \t]+pass\b`)
	wfPyDynamicDispatchRe = regexp.MustCompile(`\b(?:eval|exec|getattr|setattr|delattr|__import__)\s*\(|\bimportlib\.import_module\s*\(|[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*\[[^\]\n]+\]\s*\(`)
	wfPyAsyncBoundaryRe   = regexp.MustCompile(`\b(?:BackgroundTasks|asyncio\.(?:create_task|gather|ensure_future)|threading\.Thread)\b|\.(?:add_task|delay|apply_async)\s*\(`)
	wfPyDefStartRe        = regexp.MustCompile(`^(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	wfPyClassStartRe      = regexp.MustCompile(`^class\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]*)\)?|:)`)
)

func (st *wfWorkspaceState) extractPythonWorkflowFacts(relPath string, data []byte, fileStale bool) {
	rawSrc := strings.ReplaceAll(string(data), "\r\n", "\n")
	rawLines := strings.Split(rawSrc, "\n")
	cleanLines := stripPythonDocstringsAndComments(rawLines)
	modDir := moduleDirForPath(relPath)

	if hasPythonIndentAnomaly(cleanLines) {
		st.recordParseFailure("python")
		st.warnings = appendUniqueWarning(st.warnings, fmt.Sprintf("python indentation/syntax anomaly detected in %s", relPath))
	}

	// Pass 1: Classes (Enums and BusinessEntities) and functions by indentation,
	// preserving contiguous @decorator lines directly above `def` separately from
	// single/multiline `def` headers and indentation-derived suite ranges [defLine, suiteEndLine].
	type pyBlock struct {
		kind               string // class | func
		name               string
		className          string
		ownerPrefix        string
		isNested           bool
		bases              string
		decoratorStartLine int // first contiguous decorator line if any, else defLine
		defLine            int // actual def / class line
		headerEndLine      int // closing line of single- or multiline def/class header
		suiteEndLine       int // actual indentation-derived closing line of the suite
		indent             int
		isRoute            bool
		httpMeth           string
		routePath          string
	}
	var pendingRouteMeth, pendingRoutePath, pendingDecorBuf string
	pendingDecorStartLine := 0
	decorParenDepth := 0
	parenDepth := 0
	prevContinued := false
	openHeaderIdx := -1
	var blocks []pyBlock
	var stack []pyBlock

	closeBlocksAt := func(curIndent int, endLine int) {
		for len(stack) > 0 && stack[len(stack)-1].indent >= curIndent {
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			minEnd := top.headerEndLine
			if minEnd < top.defLine {
				minEnd = top.defLine
			}
			suiteEnd := endLine
			if suiteEnd > len(cleanLines) {
				suiteEnd = len(cleanLines)
			}
			for suiteEnd > minEnd && strings.TrimSpace(cleanLines[suiteEnd-1]) == "" {
				suiteEnd--
			}
			if suiteEnd < minEnd {
				suiteEnd = minEnd
			}
			top.suiteEndLine = suiteEnd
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
			if decorParenDepth == 0 && openHeaderIdx < 0 {
				pendingDecorStartLine = 0
				pendingDecorBuf = ""
				pendingRouteMeth, pendingRoutePath = "", ""
			}
			continue
		}
		if openHeaderIdx >= 0 && openHeaderIdx < len(stack) {
			stack[openHeaderIdx].headerEndLine = i + 1
			if stack[openHeaderIdx].kind == "class" && !stack[openHeaderIdx].isNested && curEnum == nil && strings.Contains(trim, "Enum") {
				stack[openHeaderIdx].bases = strings.TrimSpace(stack[openHeaderIdx].bases + " " + trim)
				if curClass != nil && curClass.Name == stack[openHeaderIdx].name {
					curEnum = &wfEnumFact{
						Name: curClass.Name, Module: modDir, Path: relPath, Line: curClass.Line, Lang: "python",
						StateAliases: map[string]string{}, FromGoAST: false,
					}
					curClass = nil
				}
			}
			parenDepth = pyUpdateParenDepth(parenDepth, trim)
			prevContinued = strings.HasSuffix(trim, `\`)
			if parenDepth == 0 && !prevContinued {
				openHeaderIdx = -1
			}
			continue
		}
		ind := leadingIndentWidth(line)
		inContinuation := parenDepth > 0 || prevContinued
		if !inContinuation {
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
		}

		if decorParenDepth > 0 {
			decorParenDepth = pyUpdateParenDepth(decorParenDepth, trim)
			if pendingDecorBuf != "" {
				pendingDecorBuf += " " + trim
			}
			if decorParenDepth == 0 && pendingRouteMeth == "" && pendingDecorBuf != "" {
				if rm := pyDecoratorRoute.FindStringSubmatch(pendingDecorBuf); rm != nil {
					pendingRouteMeth = strings.ToUpper(rm[1])
					pendingRoutePath = rm[2]
				}
			}
			parenDepth = pyUpdateParenDepth(parenDepth, trim)
			prevContinued = strings.HasSuffix(trim, `\`)
			continue
		}
		if !inContinuation && strings.HasPrefix(trim, "@") {
			if pendingDecorStartLine == 0 {
				pendingDecorStartLine = i + 1
			}
			decorParenDepth = pyUpdateParenDepth(0, trim)
			pendingDecorBuf = trim
			if rm := pyDecoratorRoute.FindStringSubmatch(trim); rm != nil {
				pendingRouteMeth = strings.ToUpper(rm[1])
				pendingRoutePath = rm[2]
			}
			parenDepth = pyUpdateParenDepth(parenDepth, trim)
			prevContinued = strings.HasSuffix(trim, `\`)
			continue
		}

		enclosingFunc := ""
		for sIdx := len(stack) - 1; sIdx >= 0; sIdx-- {
			if stack[sIdx].kind == "func" {
				enclosingFunc = stack[sIdx].name
				break
			}
		}

		if !inContinuation {
			if cm := wfPyClassStartRe.FindStringSubmatch(trim); cm != nil {
				clsName := cm[1]
				bases := cm[2]
				decorStart := i + 1
				if pendingDecorStartLine > 0 {
					decorStart = pendingDecorStartLine
				}
				pendingDecorStartLine = 0
				pendingDecorBuf = ""
				pendingRouteMeth, pendingRoutePath = "", ""
				isNestedCls := enclosingFunc != ""
				if !isNestedCls {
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
				}
				stack = append(stack, pyBlock{
					kind: "class", name: clsName, isNested: isNestedCls, bases: bases,
					decoratorStartLine: decorStart, defLine: i + 1, headerEndLine: i + 1, indent: ind,
				})
				parenDepth = pyUpdateParenDepth(parenDepth, trim)
				prevContinued = strings.HasSuffix(trim, `\`)
				if parenDepth > 0 || prevContinued {
					openHeaderIdx = len(stack) - 1
				}
				continue
			}
		}
		if curEnum != nil && enclosingFunc == "" && ind > curClassIndent {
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
		if curClass != nil && enclosingFunc == "" && ind > curClassIndent && !strings.HasPrefix(trim, "def ") && !strings.HasPrefix(trim, "async def ") {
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
		if !inContinuation {
			if dm := wfPyDefStartRe.FindStringSubmatch(trim); dm != nil {
				fnName := dm[1]
				isR := pendingRouteMeth != ""
				hm, rp := pendingRouteMeth, pendingRoutePath
				decorStart := i + 1
				if pendingDecorStartLine > 0 {
					decorStart = pendingDecorStartLine
				}
				pendingDecorStartLine = 0
				pendingDecorBuf = ""
				pendingRouteMeth, pendingRoutePath = "", ""
				clsOwner := ""
				if curClass != nil && enclosingFunc == "" && ind > curClassIndent {
					clsOwner = curClass.Name
				}
				isNestedFn := enclosingFunc != ""
				ownerPrefix := clsOwner
				if isNestedFn {
					var parts []string
					for _, sb := range stack {
						if sb.name != "" {
							parts = append(parts, sb.name)
						}
					}
					ownerPrefix = strings.Join(parts, ".")
				}
				stack = append(stack, pyBlock{
					kind: "func", name: fnName, className: clsOwner, ownerPrefix: ownerPrefix, isNested: isNestedFn,
					decoratorStartLine: decorStart, defLine: i + 1, headerEndLine: i + 1, indent: ind,
					isRoute: isR, httpMeth: hm, routePath: rp,
				})
				parenDepth = pyUpdateParenDepth(parenDepth, trim)
				prevContinued = strings.HasSuffix(trim, `\`)
				if parenDepth > 0 || prevContinued {
					openHeaderIdx = len(stack) - 1
				}
				continue
			}
		}
		pendingDecorStartLine = 0
		pendingDecorBuf = ""
		pendingRouteMeth, pendingRoutePath = "", ""
		parenDepth = pyUpdateParenDepth(parenDepth, trim)
		prevContinued = strings.HasSuffix(trim, `\`)
	}
	if curClass != nil && isBusinessEntityTypeName(curClass.Name, curClass.Fields, curClass.StatusFields) {
		st.entities = append(st.entities, curClass)
	}
	if curEnum != nil && len(curEnum.States) >= 2 {
		st.enums = append(st.enums, curEnum)
	}
	closeBlocksAt(0, len(cleanLines))

	// Sort function blocks in declaration order.
	var funcBlocks []pyBlock
	for _, b := range blocks {
		if b.kind == "func" {
			funcBlocks = append(funcBlocks, b)
		}
	}
	sort.Slice(funcBlocks, func(i, j int) bool { return funcBlocks[i].defLine < funcBlocks[j].defLine })

	for _, fb := range funcBlocks {
		decoratorStartLine := fb.decoratorStartLine
		defLine := fb.defLine
		if defLine == 0 {
			defLine = decoratorStartLine
		}
		if decoratorStartLine == 0 || decoratorStartLine > defLine {
			decoratorStartLine = defLine
		}
		headerEndLine := fb.headerEndLine
		if headerEndLine < defLine {
			headerEndLine = defLine
		}
		suiteEndLine := fb.suiteEndLine
		if suiteEndLine < headerEndLine {
			suiteEndLine = headerEndLine
		}
		if suiteEndLine > len(cleanLines) {
			suiteEndLine = len(cleanLines)
		}
		decoratorHeader := extractLineRange(cleanLines, decoratorStartLine, headerEndLine)
		cleanHeaderOnly, cleanInlineSuite := pyHeaderInlineSuiteSuffix(cleanLines, defLine, headerEndLine)
		_, rawInlineSuite := pyHeaderInlineSuiteSuffix(rawLines, defLine, headerEndLine)
		if cleanInlineSuite != "" {
			if headerEndLine > decoratorStartLine {
				decoratorHeader = extractLineRange(cleanLines, decoratorStartLine, headerEndLine-1) + "\n" + cleanHeaderOnly
			} else {
				decoratorHeader = cleanHeaderOnly
			}
		}

		// Exclude nested `def` / `async def` / `class` declarations (including their decorators
		// and suite ranges) so uncalled nested helper bodies are never attributed to the enclosing function.
		isLineInNestedBlock := func(lineNo int) bool {
			for _, other := range blocks {
				if other.defLine <= headerEndLine || other.defLine > suiteEndLine {
					continue
				}
				if other.indent <= fb.indent {
					continue
				}
				startEx := other.decoratorStartLine
				if startEx == 0 || startEx > other.defLine {
					startEx = other.defLine
				}
				if startEx <= headerEndLine {
					startEx = headerEndLine + 1
				}
				endEx := other.suiteEndLine
				if endEx < other.headerEndLine {
					endEx = other.headerEndLine
				}
				if lineNo >= startEx && lineNo <= endEx {
					return true
				}
			}
			return false
		}

		spanLen := suiteEndLine - defLine + 1
		if spanLen < 0 {
			spanLen = 0
		}
		bodyLines := make([]string, spanLen)
		maskedRawLines := make([]string, spanLen)
		for offset := 0; offset < spanLen; offset++ {
			curLine := defLine + offset
			if curLine < headerEndLine {
				continue
			}
			if curLine == headerEndLine {
				if cleanInlineSuite != "" {
					bodyLines[offset] = cleanInlineSuite
					if rawInlineSuite != "" {
						maskedRawLines[offset] = rawInlineSuite
					} else {
						maskedRawLines[offset] = cleanInlineSuite
					}
				}
				continue
			}
			if isLineInNestedBlock(curLine) {
				continue
			}
			if curLine >= 1 && curLine <= len(cleanLines) {
				bodyLines[offset] = cleanLines[curLine-1]
			}
			if curLine >= 1 && curLine <= len(rawLines) {
				maskedRawLines[offset] = rawLines[curLine-1]
			}
		}
		body := strings.Join(bodyLines, "\n")
		rawBody := strings.Join(maskedRawLines, "\n")
		controlText := decoratorHeader + "\n" + body

		funcKey := "func:" + relPath + ":" + fb.name
		if fb.ownerPrefix != "" {
			funcKey = "func:" + relPath + ":" + fb.ownerPrefix + "." + fb.name
		}
		ff := &wfFuncFact{
			Key:                 funcKey,
			Name:                fb.name,
			Receiver:            fb.className,
			Module:              modDir,
			Path:                relPath,
			Line:                defLine,
			EndLine:             suiteEndLine,
			Lang:                "python",
			IsExported:          !fb.isNested && !strings.HasPrefix(fb.name, "_"),
			IsConstructor:       isConstructorFuncName(fb.name),
			IsGetter:            isReadOnlyGetterName(fb.name),
			IsHTTPHandler:       fb.isRoute,
			HTTPMethod:          fb.httpMeth,
			RoutePath:           fb.routePath,
			HasTxBoundary:       isTxKeywordText(controlText),
			HasRollbackOrComp:   isRollbackOrCompKeywordText(controlText),
			HasIdempotencyGuard: isIdempotencyKeywordText(controlText),
			HasLockOrCAS:        isLockOrCASKeywordText(controlText),
			HasTimeout:          isTimeoutKeywordText(controlText),
			HasRetryOrRecovery:  isRetryRecoveryKeywordText(controlText),
			FromGoAST:           false,
			Stale:               fileStale,
		}

		for _, loc := range wfPyExceptPassRe.FindAllStringIndex(rawBody, -1) {
			cLine := defLine + strings.Count(rawBody[:loc[0]], "\n")
			ff.DiscardedErrors = append(ff.DiscardedErrors, wfDiscardedError{
				Kind: "except_pass", Call: "except", Line: cLine,
			})
		}

		hasGuard := false
		guardExpr := ""
		seenRead := 0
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
			lowFull := strings.ToLower(full)
			if wfLangKeywordCalls[lowFull] || full == fb.name {
				return false
			}
			leaf := full
			if dot := strings.LastIndexByte(full, '.'); dot >= 0 {
				leaf = full[dot+1:]
			}
			cOrder := allocOrder()
			if lowFull == "eval" || lowFull == "exec" || lowFull == "getattr" || lowFull == "setattr" || lowFull == "delattr" || lowFull == "__import__" || lowFull == "importlib.import_module" {
				ff.HasDynamicCall = true
				ff.HasUnresolvedCall = true
				st.dynamicCallCount++
				st.unresolvedCallSiteCount++
				if lowFull == "setattr" {
					ff.HasDynamicStateMutation = true
				}
				return false
			}
			isHTTP := isOutboundHTTPClientCall(full, leaf) ||
				(strings.Contains(lowFull, "aiohttp") && (leaf == "get" || leaf == "post" || leaf == "put" || leaf == "patch" || leaf == "delete" || leaf == "request"))
			isExtSDK := isExternalServiceSDKCall(full, leaf, "") ||
				strings.Contains(lowFull, "aiohttp") ||
				strings.Contains(lowFull, "boto3") ||
				strings.Contains(lowFull, "celery")
			if isExtSDK {
				ff.HasExternalServiceCall = true
				st.externalServiceCount++
				ff.ExternalServiceCalls = append(ff.ExternalServiceCalls, wfCallSite{FuncKey: ff.Key, Name: full, Line: curLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
			}
			if isHTTP {
				ff.OutboundHTTPCalls = append(ff.OutboundHTTPCalls, wfCallSite{FuncKey: ff.Key, Name: full, Line: curLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
				return true
			}
			if isWriteSideEffectName(full, leaf) {
				ff.WriteCalls = append(ff.WriteCalls, wfCallSite{FuncKey: ff.Key, Name: full, Line: curLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
				return true
			}
			if isReadStoreCallName(full, leaf) {
				ff.ReadCalls = append(ff.ReadCalls, wfCallSite{FuncKey: ff.Key, Name: full, Line: curLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
				if seenRead == 0 {
					seenRead = curLine
				}
				return false
			}
			if isExtSDK {
				return false
			}
			if !isBenignOrHandledCall(full, leaf, map[string]bool{}) {
				ff.LocalCallees = append(ff.LocalCallees, full)
				ff.LocalCalleeSites = append(ff.LocalCalleeSites, wfCalleeSite{RawName: full, Line: curLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
			}
			return false
		}

		for offset, bl := range bodyLines {
			curLine := defLine + offset
			trim := strings.TrimSpace(bl)
			if trim == "" || curLine < headerEndLine {
				continue
			}
			low := strings.ToLower(trim)
			ind := leadingIndentWidth(bl)
			if curLine > headerEndLine+1 {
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

			if dm := wfPyDynamicDispatchRe.FindString(trim); dm != "" {
				ff.HasDynamicCall = true
				ff.HasUnresolvedCall = true
				st.dynamicCallCount++
				st.unresolvedCallSiteCount++
				if strings.HasPrefix(strings.ToLower(dm), "setattr") {
					ff.HasDynamicStateMutation = true
				}
			}
			if am := wfPyAsyncBoundaryRe.FindString(trim); am != "" {
				ff.HasAsyncBoundary = true
				st.asyncBoundaryCount++
				ff.AsyncSites = append(ff.AsyncSites, wfCallSite{
					FuncKey: ff.Key, Name: strings.TrimSuffix(am, "("), Line: curLine, Order: allocOrder(), BranchPath: cloneBranchPath(curBranchPath),
				})
			}

			for _, sm := range wfPyStatusAssign.FindAllStringSubmatch(bl, -1) {
				obj := sm[1]
				fName := sm[2]
				rhs := strings.TrimSpace(sm[3])
				toVal, isDyn := tsStatusVal(rhs)
				ent := fb.className
				entHeuristic := true
				if obj == "self" && fb.className != "" {
					ent = fb.className
					entHeuristic = false
				} else if obj != "self" {
					ent = strings.Title(obj)
					entHeuristic = true
				}
				ff.StatusMutations = append(ff.StatusMutations, wfStatusMutation{
					Entity: ent, FieldName: fName, ToState: toVal, IsDynamicTo: isDyn, EntityHeuristic: entHeuristic,
					Line: curLine, Guarded: hasGuard, GuardExpr: guardExpr,
				})
				st.transitions = append(st.transitions, wfTransitionFact{
					Entity: ent, FieldName: fName, ToState: toVal, IsDynamicTo: isDyn, EntityHeuristic: entHeuristic,
					FuncKey: ff.Key, TriggerSymbol: fb.name, GuardSummary: guardExpr, Module: modDir,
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
				curLine := defLine + offset
				if curLine < seenRead || curLine <= headerEndLine {
					continue
				}
				low := strings.ToLower(bl)
				var rmwTarget string
				for tok := range wfRMWFieldTokens {
					if langLineMutatesField(low, tok) {
						rmwTarget = tok
						break
					}
				}
				if rmwTarget != "" {
					for _, wc := range ff.WriteCalls {
						if wc.Line >= curLine {
							ff.RMWRaceMutations = append(ff.RMWRaceMutations, wfRMWSite{Target: rmwTarget, Line: curLine})
							break
						}
					}
					if len(ff.RMWRaceMutations) > 0 {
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

func pyUpdateParenDepth(depth int, line string) int {
	inQuote := byte(0)
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQuote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			inQuote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		}
	}
	return depth
}

func hasPythonIndentAnomaly(cleanLines []string) bool {
	indentStack := []int{0}
	parenDepth := 0
	prevContinued := false
	prevEndedWithColon := false

	for _, line := range cleanLines {
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		// Check mixed spaces and tabs in leading indent.
		seenSpace := false
		seenTab := false
		for i := 0; i < len(line); i++ {
			if line[i] == ' ' {
				seenSpace = true
			} else if line[i] == '\t' {
				seenTab = true
			} else {
				break
			}
		}
		if seenSpace && seenTab {
			return true
		}

		inContinuation := parenDepth > 0 || prevContinued
		ind := leadingIndentWidth(line)
		if !inContinuation {
			top := indentStack[len(indentStack)-1]
			if ind > top {
				if !prevEndedWithColon {
					return true
				}
				indentStack = append(indentStack, ind)
			} else if ind < top {
				for len(indentStack) > 1 && indentStack[len(indentStack)-1] > ind {
					indentStack = indentStack[:len(indentStack)-1]
				}
				if indentStack[len(indentStack)-1] != ind {
					return true
				}
			}
		}

		parenDepth = pyUpdateParenDepth(parenDepth, trim)
		prevContinued = strings.HasSuffix(trim, `\`)
		if parenDepth == 0 && !prevContinued {
			prevEndedWithColon = strings.HasSuffix(trim, ":")
		}
	}
	return parenDepth > 0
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
	for i := range ff.ExternalServiceCalls {
		patch(ff.ExternalServiceCalls[i].BranchPath)
	}
	for i := range ff.AsyncSites {
		patch(ff.AsyncSites[i].BranchPath)
	}
	for i := range ff.ReadCalls {
		patch(ff.ReadCalls[i].BranchPath)
	}
	for i := range ff.LocalCalleeSites {
		patch(ff.LocalCalleeSites[i].BranchPath)
	}
}

// pyHeaderInlineSuiteSuffix splits a Python function header line when an executable
// single-line suite follows the header's closing suite colon (e.g. `def pay(req): db.insert(req)`).
// It scans from defLine through headerEndLine tracking parens/brackets/braces/quotes so type
// annotation colons inside parameter lists are ignored.
func pyHeaderInlineSuiteSuffix(lines []string, defLine, headerEndLine int) (headerOnlyLastLine, inlineSuite string) {
	if defLine < 1 || headerEndLine < defLine || headerEndLine > len(lines) {
		return "", ""
	}
	parenDepth, bracketDepth, braceDepth := 0, 0, 0
	seenParamOpen, seenParamClose := false, false
	inQuote := byte(0)

	for ln := defLine; ln <= headerEndLine; ln++ {
		s := lines[ln-1]
		for j := 0; j < len(s); j++ {
			c := s[j]
			if inQuote != 0 {
				if c == '\\' && j+1 < len(s) {
					j++
					continue
				}
				if c == inQuote {
					inQuote = 0
				}
				continue
			}
			if c == '#' {
				break
			}
			if c == '\'' || c == '"' {
				inQuote = c
				continue
			}
			switch c {
			case '(':
				parenDepth++
				seenParamOpen = true
			case ')':
				if parenDepth > 0 {
					parenDepth--
					if parenDepth == 0 && seenParamOpen {
						seenParamClose = true
					}
				}
			case '[':
				bracketDepth++
			case ']':
				if bracketDepth > 0 {
					bracketDepth--
				}
			case '{':
				braceDepth++
			case '}':
				if braceDepth > 0 {
					braceDepth--
				}
			case ':':
				if ln == headerEndLine && seenParamClose && parenDepth == 0 && bracketDepth == 0 && braceDepth == 0 {
					prefix := s[:j+1]
					rest := strings.TrimSpace(s[j+1:])
					if rest == "" || strings.HasPrefix(rest, "#") {
						return s, ""
					}
					return prefix, rest
				}
			}
		}
	}
	return lines[headerEndLine-1], ""
}
