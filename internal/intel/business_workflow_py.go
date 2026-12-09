package intel

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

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
	wfPyORMFieldAssignRe  = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:models\.[A-Za-z_][A-Za-z0-9_]*|Column|mapped_column|db\.Column|Field)\s*\(`)
	wfPyORMHookDecorRe    = regexp.MustCompile(`@(?:receiver\s*\([^)]*(?:pre_save|post_save|pre_delete|post_delete)|event\.listens_for\s*\()`)
	wfPyORMHookCallRe     = regexp.MustCompile(`\b(?:pre_save|post_save|pre_delete|post_delete)\.connect\s*\(|\bevent\.listen\s*\(`)
	wfPyORMUpdateStatusRe = regexp.MustCompile(`(?:([A-Za-z_][A-Za-z0-9_]*)\.objects\b[^\n]*)?\.update\s*\([^\n]*\b(status|state|stage|phase)\s*=\s*([^,)\n]+)`)
	wfPyFastAPIDependsRe  = regexp.MustCompile(`\bDepends\s*\(`)
	wfPyCeleryTaskDecorRe = regexp.MustCompile(`@(?:[A-Za-z_][A-Za-z0-9_.]*\.)?(?:task|shared_task)\b`)
	wfPyMiddlewareDecorRe = regexp.MustCompile(`@(?:[A-Za-z_][A-Za-z0-9_.]*\.)?(?:middleware|before_request|after_request|errorhandler)\b`)
	wfPyMiddlewareTopRe   = regexp.MustCompile(`(?m)^MIDDLEWARE\s*=|\b(?:app|router)\.add_middleware\s*\(`)
	wfPyDynamicRoutingRe  = regexp.MustCompile(`\b(?:add_api_route|add_url_rule)\s*\(|(?m)^urlpatterns\s*=|\brouter\.register\s*\(`)
	wfPyHTTPClientBindRe  = regexp.MustCompile(`(?:\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(httpx\.(?:Async)?Client|requests\.Session)\s*\(([^)\n]*)\)|\bwith\s+(httpx\.(?:Async)?Client|requests\.Session)\s*\(([^)\n]*)\)\s+as\s+([A-Za-z_][A-Za-z0-9_]*))`)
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

	// File/module-level pattern checks: ORM signal hooks, framework middleware, dynamic routing, HTTP client bindings.
	cleanJoined := strings.Join(cleanLines, "\n")
	if wfPyORMHookCallRe.MatchString(cleanJoined) {
		st.markModuleFlag(&st.moduleHasORMHook, modDir)
	}
	if wfPyMiddlewareTopRe.MatchString(cleanJoined) {
		st.markModuleFlag(&st.moduleHasFrameworkLifecycle, modDir)
	}
	if wfPyDynamicRoutingRe.MatchString(cleanJoined) {
		st.markModuleFlag(&st.moduleHasDynamicRouting, modDir)
		st.dynamicCallCount++
	}
	modHTTPClients := extractPyHTTPClients(cleanJoined)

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
			} else if om := wfPyORMFieldAssignRe.FindStringSubmatch(trim); om != nil {
				fn := om[1]
				curClass.Fields = append(curClass.Fields, fn)
				curClass.FieldTypes[fn] = "orm_column"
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
		if wfPyORMHookDecorRe.MatchString(decoratorHeader) || wfPyORMHookCallRe.MatchString(body) {
			ff.HasORMHook = true
			ff.HasDynamicStateMutation = true
			ff.addBoundaryTag("orm_hook")
			st.markModuleFlag(&st.moduleHasORMHook, modDir)
		}
		if wfPyFastAPIDependsRe.MatchString(decoratorHeader) {
			ff.HasDIContainer = true
			ff.addBoundaryTag("dependency_injection")
			st.markModuleFlag(&st.moduleHasDIContainer, modDir)
		}
		if wfPyCeleryTaskDecorRe.MatchString(decoratorHeader) {
			ff.addBoundaryTag("async_consumer")
		}
		if wfPyMiddlewareDecorRe.MatchString(decoratorHeader) || wfPyMiddlewareTopRe.MatchString(body) {
			ff.HasFrameworkLifecycle = true
			ff.addBoundaryTag("framework_lifecycle")
			st.markModuleFlag(&st.moduleHasFrameworkLifecycle, modDir)
		}
		if wfPyDynamicRoutingRe.MatchString(body) {
			ff.HasDynamicRouting = true
			ff.HasDynamicCall = true
			ff.addBoundaryTag("dynamic_routing")
			st.markModuleFlag(&st.moduleHasDynamicRouting, modDir)
		}

		fnHTTPClients := extractPyHTTPClients(body)
		for k, v := range modHTTPClients {
			if _, exists := fnHTTPClients[k]; !exists {
				fnHTTPClients[k] = v
			}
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
			isClientHTTP := false
			if dot := strings.IndexByte(full, '.'); dot > 0 {
				recvIdent := full[:dot]
				lowLeaf := strings.ToLower(leaf)
				if timed, okC := fnHTTPClients[recvIdent]; okC && (lowLeaf == "get" || lowLeaf == "post" || lowLeaf == "put" || lowLeaf == "patch" || lowLeaf == "delete" || lowLeaf == "request") {
					isClientHTTP = true
					if timed {
						ff.HasTimeout = true
					}
				}
			}
			isHTTP := isOutboundHTTPClientCall(full, leaf) ||
				isClientHTTP ||
				(strings.Contains(lowFull, "aiohttp") && (leaf == "get" || leaf == "post" || leaf == "put" || leaf == "patch" || leaf == "delete" || leaf == "request"))
			isExtSDK := isExternalServiceSDKCall(full, leaf, "") ||
				isClientHTTP ||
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
			if !isBenignOrHandledCall(full, leaf, map[string]bool{}) && !isTxKeywordText(full) && !isRollbackOrCompKeywordText(full) {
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
			for _, om := range wfPyORMUpdateStatusRe.FindAllStringSubmatch(bl, -1) {
				modelHint := om[1]
				fName := om[2]
				rhs := strings.TrimSpace(om[3])
				toVal, isDyn := tsStatusVal(rhs)
				ent := fb.className
				if modelHint != "" {
					ent = modelHint
				}
				if isDyn {
					ff.HasDynamicStateMutation = true
				}
				ff.StatusMutations = append(ff.StatusMutations, wfStatusMutation{
					Entity: ent, FieldName: fName, ToState: toVal, IsDynamicTo: isDyn, EntityHeuristic: true,
					Line: curLine, Guarded: hasGuard, GuardExpr: guardExpr,
				})
				st.transitions = append(st.transitions, wfTransitionFact{
					Entity: ent, FieldName: fName, ToState: toVal, IsDynamicTo: isDyn, EntityHeuristic: true,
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
		// Guard unqualified function indexes so nested helper defs never shadow or pollute module-level lookup.
		if !fb.isNested {
			st.funcsByName[fb.name] = append(st.funcsByName[fb.name], ff)
			st.funcsByModuleName[modDir+"::"+fb.name] = append(st.funcsByModuleName[modDir+"::"+fb.name], ff)
		}
	}
}

func extractPyHTTPClients(src string) map[string]bool {
	out := map[string]bool{}
	hasAdapterRetry := strings.Contains(src, "HTTPAdapter(") && strings.Contains(strings.ToLower(src), "max_retries")
	for _, m := range wfPyHTTPClientBindRe.FindAllStringSubmatch(src, -1) {
		var varName, args string
		if m[1] != "" {
			varName = m[1]
			args = m[3]
		} else if m[6] != "" {
			varName = m[6]
			args = m[5]
		}
		if varName == "" {
			continue
		}
		lowArgs := strings.ToLower(args)
		hasTimeout := strings.Contains(lowArgs, "timeout") || hasAdapterRetry
		// Also check subsequent `varName.timeout = ...` or `varName.mount(..., HTTPAdapter(...))` in same source.
		if !hasTimeout {
			if strings.Contains(src, varName+".timeout") || (strings.Contains(src, varName+".mount(") && strings.Contains(src, "HTTPAdapter")) {
				hasTimeout = true
			}
		}
		out[varName] = hasTimeout
	}
	return out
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
