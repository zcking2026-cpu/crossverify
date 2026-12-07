package intel

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"crossverify/internal/types"
)

var (
	pyClassHeaderRe   = regexp.MustCompile(`^class\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]*)\))?\s*:`)
	pyDefHeaderRe     = regexp.MustCompile(`^(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)`)
	pyImpRe           = regexp.MustCompile(`^import\s+(.+)$`)
	pyDecoratorRoute  = regexp.MustCompile(`^@[A-Za-z_][A-Za-z0-9_.]*\.(get|post|put|delete|patch|route|api_route)\s*\(\s*['"]([^'"]+)['"]`)
	pyFieldAssignRe   = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([A-Za-z_][A-Za-z0-9_\[\], .|]*)`)
	pySelfMutationRe  = regexp.MustCompile(`\bself\.([A-Za-z_][A-Za-z0-9_]*)\s*(?:\+|-|\*|/)?=[^=]`)
	pyCallExprRe      = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?)\s*\(`)
	pyHTTPClientRe    = regexp.MustCompile(`\b(?:requests|httpx|session|client)\.(get|post|put|delete|patch|request)\s*\(\s*(?:f)?['"]([^'"]+)['"]`)
	pyReqLineRe       = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)`)
)

var pyReservedCallNames = map[string]bool{
	"if": true, "elif": true, "for": true, "while": true, "with": true, "return": true,
	"def": true, "class": true, "assert": true, "raise": true, "except": true, "print": true,
	"len": true, "str": true, "int": true, "float": true, "bool": true, "list": true,
	"dict": true, "set": true, "tuple": true, "range": true, "enumerate": true, "zip": true,
	"isinstance": true, "issubclass": true, "hasattr": true, "getattr": true, "setattr": true,
	"super": true, "type": true, "ValueError": true, "TypeError": true, "RuntimeError": true,
	"KeyError": true, "Exception": true,
}

type pyScopeKind string

const (
	pyScopeClass pyScopeKind = "class"
	pyScopeFunc  pyScopeKind = "func"
)

type pyScope struct {
	indent    int
	kind      pyScopeKind
	name      string
	nodeID    string
	isTestCls bool
	isTestFn  bool
	calls     map[string]bool
	states    map[string]bool
	httpCalls map[string]bool
	fields    []string
}

// stripPythonDocstringsAndComments masks triple-quoted docstrings and # comments line-by-line
// while keeping exact line counts and preserving regular single-line string literals (needed for
// route decorators and HTTP client URL extraction).
func stripPythonDocstringsAndComments(lines []string) []string {
	out := make([]string, len(lines))
	inTriple := ""
	for i, line := range lines {
		var b strings.Builder
		b.Grow(len(line))
		n := len(line)
		for j := 0; j < n; j++ {
			if inTriple != "" {
				if j+3 <= n && line[j:j+3] == inTriple {
					b.WriteString("   ")
					j += 2
					inTriple = ""
				} else {
					b.WriteByte(' ')
				}
				continue
			}
			// Triple-quoted string/docstring start.
			if j+3 <= n && (line[j:j+3] == `"""` || line[j:j+3] == `'''`) {
				inTriple = line[j : j+3]
				b.WriteString("   ")
				j += 2
				continue
			}
			c := line[j]
			if c == '\'' || c == '"' {
				quote := c
				b.WriteByte(quote)
				j++
				escaped := false
				for j < n {
					ch := line[j]
					b.WriteByte(ch)
					if escaped {
						escaped = false
					} else if ch == '\\' {
						escaped = true
					} else if ch == quote {
						break
					}
					j++
				}
				continue
			}
			if c == '#' {
				break
			}
			b.WriteByte(c)
		}
		out[i] = b.String()
	}
	return out
}

func leadingIndentWidth(line string) int {
	w := 0
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case ' ':
			w++
		case '\t':
			w += 4
		default:
			return w
		}
	}
	return w
}

// extractPythonIndentParser parses Python files using an indentation-aware block parser
// (ExtractorPythonParser) that captures class methods, unittest.TestCase test_* methods,
// @app/@router decorators bound to handlers, class inheritance, dataclass/Pydantic fields,
// function/method calls, self.<attr> state mutations, and outbound HTTP client calls.
func extractPythonIndentParser(relPath string, data []byte) ExtractedFile {
	modDir := moduleDirForPath(relPath)
	modID := "module:" + modDir
	fileID := "file:" + relPath
	isTest := isHeuristicTestFile(relPath)

	nodes := []types.KnowledgeNode{
		{
			ID:          modID,
			Kind:        types.NodeModule,
			Name:        modDir,
			Module:      modDir,
			Path:        modDir,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"language": "python", "extractor": ExtractorPythonParser}),
		},
		{
			ID:          fileID,
			Kind:        types.NodeFile,
			Name:        path.Base(relPath),
			Module:      modDir,
			Path:        relPath,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata: sanitizeMetadata(map[string]string{
				"language":               "python",
				"is_test":                strconv.FormatBool(isTest),
				"python_spec_provenance": pythonSpecProvenanceVersion,
				"extractor":              ExtractorPythonParser,
			}),
		},
	}
	edges := []types.KnowledgeEdge{
		makeEdge(types.EdgeDefines, modID, fileID, relPath, 0.85, map[string]string{"extractor": ExtractorPythonParser}),
	}

	rawLines := redactedLines(data)
	cleanLines := stripPythonDocstringsAndComments(rawLines)

	seenDeps := map[string]struct{}{}
	nodeIdxByID := map[string]int{}
	addNode := func(n types.KnowledgeNode) int {
		if idx, exists := nodeIdxByID[n.ID]; exists {
			return idx
		}
		nodeIdxByID[n.ID] = len(nodes)
		nodes = append(nodes, n)
		return len(nodes) - 1
	}
	nodeIdxByID[modID] = 0
	nodeIdxByID[fileID] = 1

	var stack []*pyScope
	flushScope := func(sc *pyScope) {
		if sc == nil {
			return
		}
		idx, ok := nodeIdxByID[sc.nodeID]
		if !ok {
			return
		}
		if nodes[idx].Metadata == nil {
			nodes[idx].Metadata = map[string]string{}
		}
		if len(sc.calls) > 0 {
			list := make([]string, 0, len(sc.calls))
			for k := range sc.calls {
				list = append(list, k)
			}
			sort.Strings(list)
			if len(list) > 24 {
				list = list[:24]
			}
			if sc.isTestFn {
				nodes[idx].Metadata["test_calls"] = strings.Join(list, ",")
			} else {
				nodes[idx].Metadata["raw_calls"] = strings.Join(list, ",")
			}
		}
		if len(sc.states) > 0 {
			list := make([]string, 0, len(sc.states))
			for k := range sc.states {
				list = append(list, k)
			}
			sort.Strings(list)
			if len(list) > 12 {
				list = list[:12]
			}
			nodes[idx].Metadata["state_targets"] = strings.Join(list, ",")
		}
		if len(sc.httpCalls) > 0 {
			list := make([]string, 0, len(sc.httpCalls))
			for k := range sc.httpCalls {
				list = append(list, k)
			}
			sort.Strings(list)
			nodes[idx].Metadata["http_client_targets"] = strings.Join(list, ",")
		}
		if len(sc.fields) > 0 {
			sort.Strings(sc.fields)
			if len(sc.fields) > 20 {
				sc.fields = sc.fields[:20]
			}
			nodes[idx].Metadata["fields"] = strings.Join(sc.fields, ",")
		}
		nodes[idx].Metadata = sanitizeMetadata(nodes[idx].Metadata)
	}

	type pendingRoute struct {
		method string
		route  string
		line   int
	}
	var pendingRoutes []pendingRoute
	fileHTTP := map[string]bool{}
	testCount := 0

	for i := 0; i < len(cleanLines); i++ {
		line := cleanLines[i]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		lineNo := i + 1
		indent := leadingIndentWidth(line)

		// Pop scopes whose indentation is >= current line's indentation.
		for len(stack) > 0 && indent <= stack[len(stack)-1].indent {
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			flushScope(top)
		}

		// Imports (supports top-level and indented lazy imports).
		if loc := pyFromImpRe.FindStringSubmatchIndex(trimmed); loc != nil {
			spec := sanitizeText(trimmed[loc[2]:loc[3]], 256)
			names, nextIdx := parsePythonFromImportNames(cleanLines, i, trimmed[loc[1]:])
			i = nextIdx
			if strings.HasPrefix(spec, ".") {
				if len(names) > 0 {
					bareDots := strings.TrimLeft(spec, ".") == ""
					for _, impName := range names {
						targetSpec := spec + "." + impName
						if bareDots {
							targetSpec = spec + impName
						}
						e := makeRelativeImportEdge(modID, modID, relPath, 0.78, targetSpec, spec)
						e.Metadata["extractor"] = ExtractorPythonParser
						edges = append(edges, e)
					}
				} else {
					e := makeRelativeImportEdge(modID, modID, relPath, 0.78, spec, "")
					e.Metadata["extractor"] = ExtractorPythonParser
					edges = append(edges, e)
				}
			} else if spec != "" {
				top := sanitizeText(strings.Split(spec, ".")[0], 256)
				if top != "" {
					depID := "dep:python:" + top
					if _, dup := seenDeps[depID]; !dup {
						seenDeps[depID] = struct{}{}
						addNode(types.KnowledgeNode{
							ID:          depID,
							Kind:        types.NodeDependency,
							Name:        top,
							SourcePaths: normalizeSourcePaths(relPath),
							Metadata:    sanitizeMetadata(map[string]string{"ecosystem": "python", "extractor": ExtractorPythonParser}),
						})
					}
					if len(names) > 0 {
						for _, impName := range names {
							targetSpec := sanitizeText(spec+"."+impName, 256)
							e := makePythonImportEdge(modID, depID, relPath, 0.78, targetSpec, spec)
							e.Metadata["extractor"] = ExtractorPythonParser
							edges = append(edges, e)
						}
					} else {
						e := makePythonImportEdge(modID, depID, relPath, 0.78, spec, "")
						e.Metadata["extractor"] = ExtractorPythonParser
						edges = append(edges, e)
					}
				}
			}
			continue
		}
		if m := pyImpRe.FindStringSubmatch(trimmed); m != nil {
			for _, rawPart := range strings.Split(m[1], ",") {
				fields := strings.Fields(strings.TrimSpace(rawPart))
				if len(fields) == 0 {
					continue
				}
				spec := sanitizeText(fields[0], 256)
				if spec == "" {
					continue
				}
				top := sanitizeText(strings.Split(spec, ".")[0], 256)
				if top == "" {
					continue
				}
				depID := "dep:python:" + top
				if _, dup := seenDeps[depID]; !dup {
					seenDeps[depID] = struct{}{}
					addNode(types.KnowledgeNode{
						ID:          depID,
						Kind:        types.NodeDependency,
						Name:        top,
						SourcePaths: normalizeSourcePaths(relPath),
						Metadata:    sanitizeMetadata(map[string]string{"ecosystem": "python", "extractor": ExtractorPythonParser}),
					})
				}
				e := makePythonImportEdge(modID, depID, relPath, 0.78, spec, "")
				e.Metadata["extractor"] = ExtractorPythonParser
				edges = append(edges, e)
			}
			continue
		}

		// Route decorator -> bind to the immediately following def / async def.
		if !isTest {
			if m := pyDecoratorRoute.FindStringSubmatch(trimmed); m != nil {
				method := strings.ToUpper(strings.TrimSpace(m[1]))
				if method == "ROUTE" || method == "API_ROUTE" {
					method = "ANY"
				}
				route := sanitizeText(m[2], 256)
				if route != "" {
					pendingRoutes = append(pendingRoutes, pendingRoute{method: method, route: route, line: lineNo})
				}
				continue
			}
		}
		if strings.HasPrefix(trimmed, "@") {
			// Other decorators (@dataclass, @classmethod, etc.) — keep pendingRoutes intact.
			continue
		}

		// Class declaration (supports inheritance, Protocol, BaseModel, unittest.TestCase).
		if m := pyClassHeaderRe.FindStringSubmatch(trimmed); m != nil {
			pendingRoutes = nil
			clsName := sanitizeIdentifier(m[1])
			if clsName == "" {
				continue
			}
			var bases []string
			isTestCls := strings.HasPrefix(clsName, "Test")
			if rawBases := strings.TrimSpace(m[2]); rawBases != "" {
				for _, part := range strings.Split(rawBases, ",") {
					b := sanitizeIdentifier(strings.TrimSpace(part))
					if b == "" {
						continue
					}
					if idx := strings.IndexByte(b, '='); idx >= 0 {
						continue
					}
					bases = append(bases, b)
					if strings.Contains(b, "TestCase") {
						isTestCls = true
					}
				}
			}
			meta := map[string]string{
				"language":  "python",
				"type_kind": "class",
				"extractor": ExtractorPythonParser,
			}
			if len(bases) > 0 {
				meta["implements_or_extends"] = strings.Join(bases, ",")
			}
			modelID := fmt.Sprintf("model:%s:%s", relPath, clsName)
			addNode(types.KnowledgeNode{
				ID:          modelID,
				Kind:        types.NodeDataModel,
				Name:        sanitizeText(clsName, 256),
				Module:      modDir,
				Path:        relPath,
				Line:        lineNo,
				Signature:   "class " + clsName,
				Exported:    !strings.HasPrefix(clsName, "_"),
				SourcePaths: normalizeSourcePaths(relPath),
				Metadata:    sanitizeMetadata(meta),
			})
			edges = append(edges, makeEdge(types.EdgeDefines, fileID, modelID, relPath, 0.85, map[string]string{"extractor": ExtractorPythonParser}))
			stack = append(stack, &pyScope{
				indent:    indent,
				kind:      pyScopeClass,
				name:      clsName,
				nodeID:    modelID,
				isTestCls: isTestCls,
				calls:     map[string]bool{},
				states:    map[string]bool{},
				httpCalls: map[string]bool{},
			})
			continue
		}

		// Function or class method declaration (def / async def).
		if m := pyDefHeaderRe.FindStringSubmatch(trimmed); m != nil {
			fnName := sanitizeIdentifier(m[1])
			if fnName == "" {
				pendingRoutes = nil
				continue
			}
			var enclosingClass *pyScope
			for sIdx := len(stack) - 1; sIdx >= 0; sIdx-- {
				if stack[sIdx].kind == pyScopeClass {
					enclosingClass = stack[sIdx]
					break
				}
			}
			displayName := fnName
			if enclosingClass != nil {
				displayName = enclosingClass.name + "." + fnName
			}

			isTestFn := (isTest || (enclosingClass != nil && enclosingClass.isTestCls)) && strings.HasPrefix(fnName, "test_")
			var nodeID string
			if isTestFn {
				testCount++
				nodeID = fmt.Sprintf("test:%s:%s", relPath, displayName)
				addNode(types.KnowledgeNode{
					ID:          nodeID,
					Kind:        types.NodeTest,
					Name:        sanitizeText(displayName, 256),
					Module:      modDir,
					Path:        relPath,
					Line:        lineNo,
					Signature:   "def " + displayName + "()",
					SourcePaths: normalizeSourcePaths(relPath),
					Metadata:    sanitizeMetadata(map[string]string{"language": "python", "test_kind": "unit", "extractor": ExtractorPythonParser}),
				})
				edges = append(edges,
					makeEdge(types.EdgeDefines, fileID, nodeID, relPath, 0.82, map[string]string{"extractor": ExtractorPythonParser}),
					makeEdge(types.EdgeTests, nodeID, modID, relPath, 0.82, map[string]string{"extractor": ExtractorPythonParser}),
				)
			} else {
				nodeID = fmt.Sprintf("func:%s:%s", relPath, displayName)
				meta := map[string]string{"language": "python", "extractor": ExtractorPythonParser}
				if enclosingClass != nil {
					meta["receiver"] = enclosingClass.name
				}
				addNode(types.KnowledgeNode{
					ID:          nodeID,
					Kind:        types.NodeFunction,
					Name:        sanitizeText(displayName, 256),
					Module:      modDir,
					Path:        relPath,
					Line:        lineNo,
					Signature:   "def " + displayName + "()",
					Exported:    !strings.HasPrefix(fnName, "_"),
					SourcePaths: normalizeSourcePaths(relPath),
					Metadata:    sanitizeMetadata(meta),
				})
				edges = append(edges, makeEdge(types.EdgeDefines, fileID, nodeID, relPath, 0.85, map[string]string{"extractor": ExtractorPythonParser}))

				// Bind any pending @app/@router route decorators directly to this handler function!
				for _, pr := range pendingRoutes {
					apiID := fmt.Sprintf("api:%s:http:%s:%s", relPath, pr.method, pr.route)
					addNode(types.KnowledgeNode{
						ID:          apiID,
						Kind:        types.NodeAPI,
						Name:        fmt.Sprintf("%s %s", pr.method, pr.route),
						Module:      modDir,
						Path:        relPath,
						Line:        pr.line,
						Signature:   fmt.Sprintf("%s %s -> %s", pr.method, pr.route, displayName),
						Exported:    true,
						SourcePaths: normalizeSourcePaths(relPath),
						Metadata: sanitizeMetadata(map[string]string{
							"language":       "python",
							"api_kind":       "http",
							"method":         pr.method,
							"route":          normalizeHTTPServiceRoute(pr.route),
							"handler_symbol": displayName,
							"extractor":      ExtractorPythonParser,
						}),
					})
					edges = append(edges,
						makeEdge(types.EdgeDefines, fileID, apiID, relPath, 0.80, map[string]string{"extractor": ExtractorPythonParser}),
						makeEdge(types.EdgeExposes, modID, apiID, relPath, 0.80, map[string]string{"api_kind": "http", "extractor": ExtractorPythonParser}),
						makeEdge(types.EdgeCalls, apiID, nodeID, relPath, 0.80, map[string]string{"relation": "api_handler", "extractor": ExtractorPythonParser}),
					)
				}
			}
			pendingRoutes = nil
			stack = append(stack, &pyScope{
				indent:    indent,
				kind:      pyScopeFunc,
				name:      fnName,
				nodeID:    nodeID,
				isTestFn:  isTestFn,
				calls:     map[string]bool{},
				states:    map[string]bool{},
				httpCalls: map[string]bool{},
			})
			continue
		}

		// Any non-decorator, non-def statement clears stale pendingRoutes.
		pendingRoutes = nil

		// Inspect body line against active scope!
		var activeFunc, activeClass *pyScope
		for sIdx := len(stack) - 1; sIdx >= 0; sIdx-- {
			if activeFunc == nil && stack[sIdx].kind == pyScopeFunc {
				activeFunc = stack[sIdx]
			}
			if activeClass == nil && stack[sIdx].kind == pyScopeClass {
				activeClass = stack[sIdx]
			}
		}

		// Class-level annotated fields (dataclass / Pydantic / TypedDict).
		if activeFunc == nil && activeClass != nil && indent > activeClass.indent {
			if fm := pyFieldAssignRe.FindStringSubmatch(trimmed); fm != nil {
				fName := sanitizeIdentifier(fm[1])
				if fName != "" && !strings.HasPrefix(fName, "_") {
					activeClass.fields = append(activeClass.fields, fName)
				}
			}
		}

		// HTTP client calls (requests/httpx/client).
		for _, hm := range pyHTTPClientRe.FindAllStringSubmatch(trimmed, -1) {
			if norm := normalizeHTTPServiceRoute(hm[2]); norm != "" {
				fileHTTP[norm] = true
				if activeFunc != nil {
					activeFunc.httpCalls[norm] = true
				}
			}
		}

		// Function/method calls and self.<attr> state mutations inside active function/test.
		if activeFunc != nil {
			for _, cm := range pyCallExprRe.FindAllStringSubmatch(trimmed, -1) {
				callName := strings.TrimSpace(cm[1])
				if callName == "" || callName == activeFunc.name {
					continue
				}
				base := callName
				if dot := strings.LastIndexByte(callName, '.'); dot >= 0 {
					base = callName[dot+1:]
				}
				head := callName
				if dot := strings.IndexByte(callName, '.'); dot >= 0 {
					head = callName[:dot]
				}
				if pyReservedCallNames[head] || pyReservedCallNames[base] {
					continue
				}
				if head == "self" && activeClass != nil {
					activeFunc.calls[activeClass.name+"."+base] = true
				} else {
					activeFunc.calls[callName] = true
				}
			}
			for _, sm := range pySelfMutationRe.FindAllStringSubmatch(trimmed, -1) {
				attr := sanitizeIdentifier(sm[1])
				if attr != "" {
					if activeClass != nil {
						activeFunc.states[activeClass.name+"."+attr] = true
					} else {
						activeFunc.states[attr] = true
					}
				}
			}
		}
	}

	// Flush remaining open scopes.
	for len(stack) > 0 {
		top := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		flushScope(top)
	}

	if len(fileHTTP) > 0 {
		list := make([]string, 0, len(fileHTTP))
		for k := range fileHTTP {
			list = append(list, k)
		}
		sort.Strings(list)
		if nodes[1].Metadata == nil {
			nodes[1].Metadata = map[string]string{}
		}
		nodes[1].Metadata["http_client_targets"] = strings.Join(list, ",")
		nodes[1].Metadata = sanitizeMetadata(nodes[1].Metadata)
	}

	if isTest && testCount == 0 {
		testID := fmt.Sprintf("test:%s:file", relPath)
		addNode(types.KnowledgeNode{
			ID:          testID,
			Kind:        types.NodeTest,
			Name:        path.Base(relPath),
			Module:      modDir,
			Path:        relPath,
			Line:        1,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"language": "python", "test_kind": "file", "extractor": ExtractorPythonParser}),
		})
		edges = append(edges,
			makeEdge(types.EdgeDefines, fileID, testID, relPath, 0.75, map[string]string{"extractor": ExtractorPythonParser}),
			makeEdge(types.EdgeTests, testID, modID, relPath, 0.75, map[string]string{"extractor": ExtractorPythonParser}),
		)
	}

	return ExtractedFile{
		Path:          relPath,
		Language:      "python",
		ExtractorKind: ExtractorPythonParser,
		Module:        modDir,
		Nodes:         nodes,
		Edges:         edges,
	}
}

// extractRequirementsTxt extracts Python package dependencies declared in requirements*.txt.
func extractRequirementsTxt(relPath string, data []byte) ExtractedFile {
	modDir := moduleDirForPath(relPath)
	fileID := "file:" + relPath
	projID := "project:python:" + relPath

	nodes := []types.KnowledgeNode{
		{
			ID:          fileID,
			Kind:        types.NodeFile,
			Name:        path.Base(relPath),
			Module:      modDir,
			Path:        relPath,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"language": "manifest", "manifest_kind": "requirements_txt"}),
		},
		{
			ID:          projID,
			Kind:        types.NodeProject,
			Name:        path.Base(relPath),
			Module:      modDir,
			Path:        relPath,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"ecosystem": "python", "manifest_kind": "requirements_txt"}),
		},
	}
	edges := []types.KnowledgeEdge{
		makeEdge(types.EdgeDefines, fileID, projID, relPath, 0.95, map[string]string{"extractor": ExtractorManifest}),
	}

	seen := map[string]bool{}
	for _, rawLine := range redactedLines(data) {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		if hash := strings.IndexByte(line, '#'); hash >= 0 {
			line = strings.TrimSpace(line[:hash])
		}
		m := pyReqLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		pkg := strings.ToLower(sanitizeIdentifier(m[1]))
		if pkg == "" || seen[pkg] {
			continue
		}
		seen[pkg] = true
		depID := "dep:python:" + pkg
		nodes = append(nodes, types.KnowledgeNode{
			ID:          depID,
			Kind:        types.NodeDependency,
			Name:        pkg,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"ecosystem": "python", "source_manifest": relPath}),
		})
		edges = append(edges, makeEdge(types.EdgeDependsOn, projID, depID, relPath, 0.95, map[string]string{"extractor": ExtractorManifest}))
	}

	return ExtractedFile{
		Path:          relPath,
		Language:      "manifest",
		ExtractorKind: ExtractorManifest,
		Module:        modDir,
		Nodes:         nodes,
		Edges:         edges,
	}
}
