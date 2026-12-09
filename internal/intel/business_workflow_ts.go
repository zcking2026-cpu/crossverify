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
	wfTSAsyncCallRe          = regexp.MustCompile(`\b(?:Promise\.(?:all|race|allSettled|any)|setTimeout|setInterval|setImmediate|EventEmitter|eachMessage)\b|\.[Ee]mit\s*\(|\bnew\s+(?:Worker|Queue)\s*\(`)
	wfTSExtSDKImportRe       = regexp.MustCompile(`(?m)(?:from\s+['"][^'"]*(?:got|undici|kafka|nats|aws-sdk|sqs|pubsub|ioredis|redis|stripe|grpc|bullmq|amqplib)[^'"]*['"]|require\s*\(\s*['"][^'"]*(?:got|undici|kafka|nats|aws-sdk|sqs|pubsub|ioredis|redis|stripe|grpc|bullmq|amqplib)[^'"]*['"]\s*\))`)
	wfTSPrismaHookRe         = regexp.MustCompile(`\.\$(?:use|extends)\s*\(`)
	wfTSPrismaModelCallRe    = regexp.MustCompile(`\bprisma\.([A-Za-z_$][\w$]*)\.(?:update|updateMany|upsert|create|delete)\s*\(`)
	wfTSNestClassDecorRe     = regexp.MustCompile(`@(Controller|Injectable|UseGuards|UseFilters|UseInterceptors|UsePipes)\b`)
	wfTSNestMethodRouteRe    = regexp.MustCompile(`@(Post|Put|Patch|Delete|Get)\s*\(\s*(?:['"]([^'"]*)['"])?`)
	wfTSNestInjectRe         = regexp.MustCompile(`@Inject\s*\(`)
	wfTSDynamicRouteRe       = regexp.MustCompile(`\b(?:app|router|server|fastify|hono)\s*\[[^\]\n]+\]\s*\(`)
	wfTSMiddlewareTopRe      = regexp.MustCompile(`\b(?:app|router|server|fastify|hono)\.(?:use|addHook)\s*\(`)
	wfTSAxiosCreateAssignRe  = regexp.MustCompile(`(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*axios\.create\s*\(`)
	wfTSReactCallbackLineRe  = regexp.MustCompile(`\b(?:useEffect|useLayoutEffect|useCallback|useMemo)\s*\(|\baddEventListener\s*\(|\bon[A-Z][A-Za-z0-9]*\s*[=:]|\.(?:on|once)\s*\(`)
	wfTSMultilineMethodHead  = regexp.MustCompile(`^[ \t]*(?:(?:public|private|protected|readonly|static|override|async|get|set)[ \t]+)*([A-Za-z_$][A-Za-z0-9_$]*)[ \t]*(?:<[^>]*>)?\(`)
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

	// File-level pattern scanning: Prisma middleware, dynamic routing, middleware registration, axios.create clients.
	if wfTSPrismaHookRe.MatchString(masked) {
		st.markModuleFlag(&st.moduleHasORMHook, modDir)
	}
	if wfTSDynamicRouteRe.MatchString(masked) {
		st.markModuleFlag(&st.moduleHasDynamicRouting, modDir)
		st.dynamicCallCount++
	}
	if wfTSMiddlewareTopRe.MatchString(masked) {
		st.markModuleFlag(&st.moduleHasFrameworkLifecycle, modDir)
	}
	axiosClientTimed := extractTSAxiosClients(src, masked)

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
	seenFuncLine := map[int]bool{}
	for _, n := range ext.Nodes {
		if n.Kind == types.NodeFunction && n.Line > 0 {
			funcNodes = append(funcNodes, n)
			seenFuncLine[n.Line] = true
		}
	}

	// Scan TS classes for NestJS decorators (@Controller, @Injectable, @Inject, @UseInterceptors,
	// @UseGuards, @UseFilters, @Post/@Put/@Patch/@Delete/@Get) and multiline class methods that
	// single-line tsMethodDeclRe may not have captured.
	classInfoByName, extraMethods := scanTSClassDecoratorsAndMethods(relPath, modDir, lang, lines, masked, seenFuncLine)
	for _, em := range extraMethods {
		funcNodes = append(funcNodes, em)
		seenFuncLine[em.Line] = true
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

		// Inspect contiguous decorators directly above this method/function declaration.
		decorBlock := collectTSLeadingDecorators(lines, startLine)
		hasNestDI := false
		hasNestLifecycle := false
		if recv != "" {
			if ci, okCI := classInfoByName[recv]; okCI {
				if ci.hasDI {
					hasNestDI = true
				}
				if ci.hasLifecycle {
					hasNestLifecycle = true
				}
				if ci.controllerPrefix != "" && routePath == "" {
					routePath = ci.controllerPrefix
				}
			}
		}
		if decorBlock != "" {
			if rm := wfTSNestMethodRouteRe.FindStringSubmatch(decorBlock); rm != nil {
				httpMethod = strings.ToUpper(rm[1])
				subPath := strings.TrimSpace(rm[2])
				if routePath != "" && subPath != "" {
					routePath = strings.TrimRight(routePath, "/") + "/" + strings.TrimLeft(subPath, "/")
				} else if subPath != "" {
					routePath = subPath
				}
				if routePath == "" {
					routePath = "/"
				}
			}
			if strings.Contains(decorBlock, "@UseInterceptors") {
				hasNestDI = true
				hasNestLifecycle = true
			}
			if strings.Contains(decorBlock, "@UseGuards") || strings.Contains(decorBlock, "@UseFilters") || strings.Contains(decorBlock, "@UsePipes") {
				hasNestLifecycle = true
			}
			if wfTSNestInjectRe.MatchString(decorBlock) || strings.Contains(decorBlock, "@Injectable") || strings.Contains(decorBlock, "@Controller") {
				hasNestDI = true
			}
		}
		if wfTSNestInjectRe.MatchString(bodyRaw) {
			hasNestDI = true
		}

		ff := &wfFuncFact{
			Key:                   fn.ID,
			Name:                  fnName,
			Receiver:              recv,
			Module:                modDir,
			Path:                  relPath,
			Line:                  startLine,
			EndLine:               endLine,
			Lang:                  lang,
			IsExported:            fn.Exported,
			IsConstructor:         isConstructorFuncName(fnName),
			IsGetter:              isReadOnlyGetterName(fnName),
			IsHTTPHandler:         httpMethod != "" || (strings.Contains(strings.ToLower(fn.Signature), "req") && strings.Contains(strings.ToLower(fn.Signature), "res")),
			HTTPMethod:            httpMethod,
			RoutePath:             routePath,
			HasTxBoundary:         isTxKeywordText(bodyMasked),
			HasRollbackOrComp:     isRollbackOrCompKeywordText(bodyMasked),
			HasIdempotencyGuard:   isIdempotencyKeywordText(bodyRaw),
			HasLockOrCAS:          isLockOrCASKeywordText(bodyRaw),
			HasTimeout:            isTimeoutKeywordText(bodyMasked),
			HasRetryOrRecovery:    isRetryRecoveryKeywordText(bodyMasked),
			HasDIContainer:        hasNestDI,
			HasFrameworkLifecycle: hasNestLifecycle,
			FromGoAST:             false,
			Stale:                 fileStale,
		}
		if hasNestDI {
			ff.addBoundaryTag("dependency_injection")
		}
		if hasNestLifecycle {
			ff.addBoundaryTag("framework_lifecycle")
		}
		if wfTSPrismaHookRe.MatchString(bodyMasked) {
			ff.HasORMHook = true
			ff.HasDynamicStateMutation = true
			ff.addBoundaryTag("orm_hook")
			st.markModuleFlag(&st.moduleHasORMHook, modDir)
		}
		if wfTSDynamicRouteRe.MatchString(bodyMasked) {
			ff.HasDynamicRouting = true
			ff.HasDynamicCall = true
			ff.addBoundaryTag("dynamic_routing")
			st.markModuleFlag(&st.moduleHasDynamicRouting, modDir)
		}

		// Local axios.create(...) variables inside this function merge with file-level ones.
		fnAxiosClients := extractTSAxiosClients(bodyRaw, bodyMasked)
		for k, v := range axiosClientTimed {
			if _, exists := fnAxiosClients[k]; !exists {
				fnAxiosClients[k] = v
			}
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
		callbackGroupID := 0
		nextCallbackArm := 0
		allocCallbackArm := func() (int, int) {
			if callbackGroupID == 0 {
				callbackGroupID = st.allocBranchGroupID()
			}
			arm := nextCallbackArm
			nextCallbackArm++
			return callbackGroupID, arm
		}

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

			if isFrameworkLifecycleCallName(full, leaf) {
				ff.HasFrameworkLifecycle = true
				ff.addBoundaryTag("framework_lifecycle")
				st.markModuleFlag(&st.moduleHasFrameworkLifecycle, modDir)
			}
			if isEventDrivenCallName(full, leaf) {
				ff.HasAsyncBoundary = true
				ff.HasEventDrivenBoundary = true
				ff.addBoundaryTag("event_driven")
				st.markModuleFlag(&st.moduleHasEventDriven, modDir)
				st.asyncBoundaryCount++
				ff.AsyncSites = append(ff.AsyncSites, wfCallSite{FuncKey: ff.Key, Name: full, Line: curLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
			} else if isAsyncBoundaryCallName(full, leaf) {
				ff.HasAsyncBoundary = true
				st.asyncBoundaryCount++
				ff.AsyncSites = append(ff.AsyncSites, wfCallSite{FuncKey: ff.Key, Name: full, Line: curLine, Order: cOrder, BranchPath: cloneBranchPath(branchPath)})
				if isAsyncConsumerCallName(full, leaf) {
					ff.addBoundaryTag("async_consumer")
				}
			}

			isAxiosClientHTTP := false
			if dot := strings.IndexByte(full, '.'); dot > 0 {
				recvIdent := full[:dot]
				lowLeaf := strings.ToLower(leaf)
				if timed, okAx := fnAxiosClients[recvIdent]; okAx && (lowLeaf == "get" || lowLeaf == "post" || lowLeaf == "put" || lowLeaf == "patch" || lowLeaf == "delete" || lowLeaf == "request") {
					isAxiosClientHTTP = true
					if timed {
						ff.HasTimeout = true
					}
				}
			}

			isHTTP := isOutboundHTTPClientCall(full, leaf) ||
				isAxiosClientHTTP ||
				(fileImportsGot && (lowFull == "got" || strings.HasPrefix(lowFull, "got."))) ||
				(fileImportsUndici && strings.HasPrefix(lowFull, "undici."))
			isExtSDK := isExternalServiceSDKCall(full, leaf, "") ||
				isAxiosClientHTTP ||
				(fileImportsExtSDK && (strings.HasPrefix(lowFull, "kafka.") || strings.HasPrefix(lowFull, "producer.") || strings.HasPrefix(lowFull, "consumer.") || strings.HasPrefix(lowFull, "nats.") || strings.HasPrefix(lowFull, "sqs.") || strings.HasPrefix(lowFull, "pubsub.") || strings.HasPrefix(lowFull, "redis.") || strings.HasPrefix(lowFull, "stripe.") || strings.HasPrefix(lowFull, "grpc.")))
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
			default:
				// Isolate disjoint React `useEffect` / `onClick` / event callback closures inside a function
				// into mutually exclusive arms so separate callbacks are never merged into one sequential write path.
				if offset > 0 && opensOnLine > 0 {
					isReactOrEventCb := wfTSReactCallbackLineRe.MatchString(restMasked)
					isNestedArrowOrFn := strings.Contains(restMasked, "=>") || strings.Contains(restLow, "function(") || strings.Contains(restLow, "function (")
					isControlBlock := strings.HasPrefix(restLow, "try") || strings.HasPrefix(restLow, "catch") || strings.HasPrefix(restLow, "finally")
					if !isControlBlock && (isReactOrEventCb || isNestedArrowOrFn) {
						gid, arm := allocCallbackArm()
						tsStack = append(tsStack, langBranchFrame{
							depth:      braceDepth + opensOnLine,
							isBranch:   true,
							groupID:    gid,
							arm:        arm,
							inLoop:     inLoopNow,
							startOrder: allocOrder(),
						})
						if isReactOrEventCb {
							ff.addBoundaryTag("framework_lifecycle")
						}
					}
				}
			}

			braceDepth += opensOnLine
			curBranchPath := langBranchPathFromStack(ff.Key, tsStack)
			// Handle single-line braceless arrow callbacks (`onClick={() => repo.save(id)}`).
			inlineArrowOffset := -1
			var inlineArrowBranchPath []wfBranchFrame
			if offset > 0 && opensOnLine == 0 && strings.Contains(maskedLine, "=>") {
				if idxArrow := strings.Index(maskedLine, "=>"); idxArrow >= 0 {
					gid, arm := allocCallbackArm()
					inlineArrowOffset = idxArrow
					inlineArrowBranchPath = append(cloneBranchPath(curBranchPath), wfBranchFrame{
						GroupID:      gid,
						Arm:          arm,
						InLoop:       inLoopNow,
						OwnerFuncKey: ff.Key,
						StartOrder:   allocOrder(),
					})
					if wfTSReactCallbackLineRe.MatchString(restMasked) {
						ff.addBoundaryTag("framework_lifecycle")
					}
				}
			}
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

			// Detect async boundaries (`Promise.all`, `Promise.race`, `setTimeout`, `setInterval`, `setImmediate`, `EventEmitter`, `.emit(`, BullMQ `new Worker`/`new Queue`, KafkaJS `eachMessage`).
			if am := wfTSAsyncCallRe.FindString(trimMasked); am != "" {
				ff.HasAsyncBoundary = true
				st.asyncBoundaryCount++
				lowAM := strings.ToLower(am)
				if strings.Contains(lowAM, "worker") || strings.Contains(lowAM, "queue") || strings.Contains(lowAM, "eachmessage") {
					ff.addBoundaryTag("async_consumer")
				}
				if strings.Contains(lowAM, "emit") {
					ff.HasEventDrivenBoundary = true
					ff.addBoundaryTag("event_driven")
					st.markModuleFlag(&st.moduleHasEventDriven, modDir)
				}
				ff.AsyncSites = append(ff.AsyncSites, wfCallSite{
					FuncKey: ff.Key, Name: strings.TrimSuffix(am, "("), Line: curLine, Order: allocOrder(), BranchPath: cloneBranchPath(curBranchPath),
				})
			}

			prismaEntityHint := ""
			if pm := wfTSPrismaModelCallRe.FindStringSubmatch(bl); pm != nil {
				prismaEntityHint = strings.Title(pm[1])
			}

			for _, sm := range wfTSStatusAssign.FindAllStringSubmatch(bl, -1) {
				fName := sm[1]
				rhs := strings.TrimSpace(sm[2])
				toVal, isDyn := tsStatusVal(rhs)
				ent := recv
				entHeuristic := recv == ""
				if ent == "" && prismaEntityHint != "" {
					ent = prismaEntityHint
				}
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
				if ent == "" && prismaEntityHint != "" {
					ent = prismaEntityHint
				}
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
				callBP := curBranchPath
				if inlineArrowOffset >= 0 && cm[0] > inlineArrowOffset {
					callBP = inlineArrowBranchPath
				}
				if recordTSCall(maskedLine[cm[2]:cm[3]], callBP, curLine) {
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
	// Scan forward without the 240-byte truncation limit so multiline constructor/method signatures
	// (e.g. NestJS DI constructors/controllers with @Inject/@Body/@Headers parameters) reliably locate `{`.
	maxScan := len(masked) - offset
	if maxScan > 8192 {
		maxScan = 8192
	}
	if maxScan <= 0 {
		return fallbackEnd
	}
	parenDepth := 0
	bracketDepth := 0
	angleDepth := 0
	relBrace := -1
	for j := 0; j < maxScan; j++ {
		c := masked[offset+j]
		switch c {
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case '[':
			bracketDepth++
		case ']':
			if bracketDepth > 0 {
				bracketDepth--
			}
		case '<':
			if parenDepth == 0 && bracketDepth == 0 {
				angleDepth++
			}
		case '>':
			if parenDepth == 0 && bracketDepth == 0 && angleDepth > 0 {
				// Avoid matching `=>` arrow token as a closing generic angle bracket.
				if j == 0 || masked[offset+j-1] != '=' {
					angleDepth--
				}
			}
		case ';':
			if parenDepth == 0 && bracketDepth == 0 && angleDepth == 0 {
				// Ambient/interface declaration without body.
				return startLine
			}
		case '{':
			if parenDepth == 0 && bracketDepth == 0 && angleDepth == 0 {
				relBrace = j
				j = maxScan // break
			}
		}
	}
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

type tsClassDecorInfo struct {
	hasDI            bool
	hasLifecycle     bool
	controllerPrefix string
}

func collectTSLeadingDecorators(lines []string, startLine int) string {
	if startLine <= 1 || startLine > len(lines) {
		return ""
	}
	var collected []string
	parenDepth := 0
	for l := startLine - 1; l >= 1; l-- {
		trim := strings.TrimSpace(lines[l-1])
		if trim == "" || strings.HasPrefix(trim, "//") || strings.HasPrefix(trim, "*") || strings.HasPrefix(trim, "/*") {
			if len(collected) > 0 && parenDepth == 0 {
				break
			}
			continue
		}
		// Walk upwards through multiline decorator calls `)` ... `@Dec(`.
		opens := strings.Count(trim, "(")
		closes := strings.Count(trim, ")")
		if strings.HasPrefix(trim, "@") {
			collected = append(collected, trim)
			parenDepth += closes - opens
			if parenDepth < 0 {
				parenDepth = 0
			}
			continue
		}
		if parenDepth > 0 || strings.HasSuffix(trim, ")") || strings.HasSuffix(trim, ",") {
			if parenDepth > 0 || (l > 1 && strings.Contains(lines[l-2], "@")) {
				collected = append(collected, trim)
				parenDepth += closes - opens
				if parenDepth < 0 {
					parenDepth = 0
				}
				continue
			}
		}
		break
	}
	if len(collected) == 0 {
		return ""
	}
	for i, j := 0, len(collected)-1; i < j; i, j = i+1, j-1 {
		collected[i], collected[j] = collected[j], collected[i]
	}
	return strings.Join(collected, "\n")
}

func scanTSClassDecoratorsAndMethods(
	relPath, modDir, lang string,
	lines []string,
	masked string,
	seenFuncLine map[int]bool,
) (map[string]tsClassDecorInfo, []types.KnowledgeNode) {
	infoByClass := map[string]tsClassDecorInfo{}
	var extra []types.KnowledgeNode

	ctrlPrefixRe := regexp.MustCompile(`@Controller\s*\(\s*['"]([^'"]*)['"]`)
	for _, loc := range tsClassDeclRe.FindAllStringSubmatchIndex(masked, -1) {
		clsName := sanitizeIdentifier(masked[loc[2]:loc[3]])
		if clsName == "" {
			continue
		}
		clsLine := lineNumberAtByteOffset(masked, loc[0])
		exported := strings.Contains(masked[loc[0]:loc[1]], "export ")
		decor := collectTSLeadingDecorators(lines, clsLine)
		ci := tsClassDecorInfo{}
		if wfTSNestClassDecorRe.MatchString(decor) {
			if strings.Contains(decor, "@Controller") || strings.Contains(decor, "@Injectable") || strings.Contains(decor, "@UseInterceptors") {
				ci.hasDI = true
			}
			if strings.Contains(decor, "@UseGuards") || strings.Contains(decor, "@UseFilters") || strings.Contains(decor, "@UseInterceptors") || strings.Contains(decor, "@UsePipes") {
				ci.hasLifecycle = true
			}
			if cm := ctrlPrefixRe.FindStringSubmatch(decor); cm != nil {
				p := strings.TrimSpace(cm[1])
				if p != "" && !strings.HasPrefix(p, "/") {
					p = "/" + p
				}
				ci.controllerPrefix = p
			}
		}

		openBrace := strings.LastIndexByte(masked[:loc[1]], '{')
		start, end := extractBraceBlock(masked, openBrace)
		if start < 0 || end <= start+1 {
			infoByClass[clsName] = ci
			continue
		}
		rawClassEndLine := lineNumberAtByteOffset(masked, end-1)
		rawClassBody := extractLineRange(lines, clsLine, rawClassEndLine)
		if wfTSNestInjectRe.MatchString(rawClassBody) {
			ci.hasDI = true
		}
		infoByClass[clsName] = ci

		// Walk top-level statements inside the class body (braceDepth == 1) to catch multiline methods.
		maskedClassLines := strings.Split(masked[start+1:end-1], "\n")
		baseLine := lineNumberAtByteOffset(masked, start+1)
		depth := 0
		for li, mbl := range maskedClassLines {
			curLine := baseLine + li
			trim := strings.TrimSpace(mbl)
			if depth == 0 && trim != "" && !strings.HasPrefix(trim, "@") && !seenFuncLine[curLine] {
				if mm := wfTSMultilineMethodHead.FindStringSubmatch(mbl); mm != nil {
					mName := sanitizeIdentifier(mm[1])
					if mName != "" && !tsReservedKeywords[mName] && !wfLangKeywordCalls[strings.ToLower(mName)] {
						// Verify this actually opens a method body `{` (not a call expression or field init).
						mEnd := tsFuncEndLine(lines, masked, curLine, curLine)
						if mEnd > curLine || (mEnd == curLine && strings.Contains(mbl, "{")) {
							extra = append(extra, types.KnowledgeNode{
								ID:       fmt.Sprintf("func:%s:%s.%s", relPath, clsName, mName),
								Kind:     types.NodeFunction,
								Name:     clsName + "." + mName,
								Module:   modDir,
								Path:     relPath,
								Line:     curLine,
								Exported: exported && !strings.HasPrefix(mName, "_"),
								Metadata: map[string]string{
									"language":  lang,
									"receiver":  clsName,
									"extractor": ExtractorTSJSParser,
								},
							})
							seenFuncLine[curLine] = true
						}
					}
				}
			}
			depth += strings.Count(mbl, "{") - strings.Count(mbl, "}")
			if depth < 0 {
				depth = 0
			}
		}
	}
	return infoByClass, extra
}

func extractTSAxiosClients(raw, masked string) map[string]bool {
	out := map[string]bool{}
	for _, loc := range wfTSAxiosCreateAssignRe.FindAllStringSubmatchIndex(masked, -1) {
		varName := masked[loc[2]:loc[3]]
		if varName == "" {
			continue
		}
		openParen := loc[1] - 1
		// Scan matching parenthesis slice in raw text to see if `timeout` is configured.
		depth := 0
		endIdx := openParen
		for i := openParen; i < len(masked); i++ {
			if masked[i] == '(' {
				depth++
			} else if masked[i] == ')' {
				depth--
				if depth == 0 {
					endIdx = i
					break
				}
			}
		}
		hasTimeout := false
		if endIdx > openParen && endIdx <= len(raw) {
			argSlice := strings.ToLower(raw[openParen : endIdx+1])
			if strings.Contains(argSlice, "timeout") {
				hasTimeout = true
			}
		}
		out[varName] = hasTimeout
	}
	return out
}

func isTSReturnOrThrow(restLow string) bool {
	return restLow == "return" ||
		strings.HasPrefix(restLow, "return ") ||
		strings.HasPrefix(restLow, "return;") ||
		strings.HasPrefix(restLow, "throw ")
}
