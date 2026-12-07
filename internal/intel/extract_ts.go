package intel

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"crossverify/internal/types"
)

// TSJSResolutionContext holds workspace-level path alias and monorepo workspace rules
// parsed from tsconfig.json / jsconfig.json and package.json manifests.
type TSJSResolutionContext struct {
	BaseURL          string
	PathAliases      map[string][]string // e.g. "@app/*" -> ["src/app/*"]
	WorkspaceGlobs   []string            // from root package.json "workspaces"
	PackageDirsByPkg map[string]string   // workspace package name -> relative dir
}

// ParseTSConfigResolution extracts compilerOptions.baseUrl and compilerOptions.paths
// from a tsconfig.json or jsconfig.json payload (tolerating // and /* */ comments and trailing commas).
func ParseTSConfigResolution(data []byte) (string, map[string][]string) {
	cleaned := stripJSONCommentsAndTrailingCommas(string(data))
	var parsed struct {
		CompilerOptions struct {
			BaseURL string              `json:"baseUrl"`
			Paths   map[string][]string `json:"paths"`
		} `json:"compilerOptions"`
	}
	if err := json.Unmarshal([]byte(cleaned), &parsed); err != nil {
		return "", nil
	}
	baseURL := normalizeSlashPath(parsed.CompilerOptions.BaseURL)
	if baseURL == "." {
		baseURL = ""
	}
	if len(parsed.CompilerOptions.Paths) == 0 {
		return baseURL, nil
	}
	out := make(map[string][]string, len(parsed.CompilerOptions.Paths))
	for k, vals := range parsed.CompilerOptions.Paths {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		var cleanVals []string
		for _, v := range vals {
			if tv := strings.TrimSpace(strings.ReplaceAll(v, "\\", "/")); tv != "" {
				cleanVals = append(cleanVals, tv)
			}
		}
		if len(cleanVals) > 0 {
			out[k] = cleanVals
		}
	}
	return baseURL, out
}

// ParsePackageJSONWorkspaces extracts package name and workspace patterns from package.json.
func ParsePackageJSONWorkspaces(data []byte) (pkgName string, workspaces []string) {
	var parsed struct {
		Name       string `json:"name"`
		Workspaces any    `json:"workspaces"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return "", nil
	}
	pkgName = strings.TrimSpace(parsed.Name)
	switch w := parsed.Workspaces.(type) {
	case []any:
		for _, item := range w {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				workspaces = append(workspaces, normalizeSlashPath(s))
			}
		}
	case map[string]any:
		if pkgs, ok := w["packages"].([]any); ok {
			for _, item := range pkgs {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					workspaces = append(workspaces, normalizeSlashPath(s))
				}
			}
		}
	}
	sort.Strings(workspaces)
	return pkgName, workspaces
}

func stripJSONCommentsAndTrailingCommas(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	inStr := false
	escaped := false
	for i := 0; i < len(src); i++ {
		c := src[i]
		if inStr {
			b.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			b.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '/' {
			for i < len(src) && src[i] != '\n' {
				i++
			}
			if i < len(src) {
				b.WriteByte('\n')
			}
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '*' {
			i += 2
			for i+1 < len(src) && !(src[i] == '*' && src[i+1] == '/') {
				if src[i] == '\n' {
					b.WriteByte('\n')
				}
				i++
			}
			i++
			continue
		}
		b.WriteByte(c)
	}
	// Remove trailing commas before } or ].
	re := regexp.MustCompile(`,\s*([}\]])`)
	return re.ReplaceAllString(b.String(), "$1")
}

// resolveTSJSWorkspaceImport resolves tsconfig paths aliases and monorepo package names
// to a normalized workspace-relative directory when possible.
func resolveTSJSWorkspaceImport(spec string, ctx TSJSResolutionContext) string {
	spec = strings.TrimSpace(spec)
	if spec == "" || strings.HasPrefix(spec, ".") {
		return ""
	}
	// 1. Exact or subpath match against monorepo workspace packages.
	if len(ctx.PackageDirsByPkg) > 0 {
		if dir, ok := ctx.PackageDirsByPkg[spec]; ok && dir != "" {
			return dir
		}
		for pkg, dir := range ctx.PackageDirsByPkg {
			if strings.HasPrefix(spec, pkg+"/") {
				sub := strings.TrimPrefix(spec, pkg+"/")
				target := path.Clean(path.Join(dir, sub))
				if ext := path.Ext(target); ext != "" {
					target = path.Dir(target)
				}
				return normalizeSlashPath(target)
			}
		}
	}
	// 2. Match tsconfig compilerOptions.paths aliases deterministically.
	if len(ctx.PathAliases) > 0 {
		keys := make([]string, 0, len(ctx.PathAliases))
		for k := range ctx.PathAliases {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			if len(keys[i]) != len(keys[j]) {
				return len(keys[i]) > len(keys[j])
			}
			return keys[i] < keys[j]
		})
		for _, pattern := range keys {
			targets := ctx.PathAliases[pattern]
			if len(targets) == 0 {
				continue
			}
			if star := strings.IndexByte(pattern, '*'); star >= 0 {
				prefix := pattern[:star]
				suffix := pattern[star+1:]
				if strings.HasPrefix(spec, prefix) && strings.HasSuffix(spec, suffix) && len(spec) >= len(prefix)+len(suffix) {
					matched := spec[len(prefix) : len(spec)-len(suffix)]
					mapped := strings.Replace(targets[0], "*", matched, 1)
					if ctx.BaseURL != "" && !strings.HasPrefix(mapped, ctx.BaseURL+"/") {
						mapped = path.Join(ctx.BaseURL, mapped)
					}
					mapped = path.Clean(mapped)
					if mapped == ".." || strings.HasPrefix(mapped, "../") {
						continue
					}
					if path.Ext(mapped) != "" {
						mapped = path.Dir(mapped)
					}
					return normalizeSlashPath(mapped)
				}
			} else if spec == pattern {
				mapped := targets[0]
				if ctx.BaseURL != "" && !strings.HasPrefix(mapped, ctx.BaseURL+"/") {
					mapped = path.Join(ctx.BaseURL, mapped)
				}
				mapped = path.Clean(mapped)
				if mapped == ".." || strings.HasPrefix(mapped, "../") {
					continue
				}
				if path.Ext(mapped) != "" {
					mapped = path.Dir(mapped)
				}
				return normalizeSlashPath(mapped)
			}
		}
	}
	return ""
}

// stripJSTSCommentsAndStrings preserves line numbers and brace structure while masking
// string/template literals and comments so downstream lexical matching never creates
// false symbols, imports, calls, or route definitions from comments or strings.
type tsLexedSource struct {
	codeOnly string // comments replaced by spaces, string contents masked with spaces (quotes kept)
	rawLines []string
}

func lexJSTSSource(text string) tsLexedSource {
	var out strings.Builder
	out.Grow(len(text))
	n := len(text)
	for i := 0; i < n; i++ {
		c := text[i]
		// Line comment
		if c == '/' && i+1 < n && text[i+1] == '/' {
			out.WriteString("  ")
			i += 2
			for i < n && text[i] != '\n' {
				out.WriteByte(' ')
				i++
			}
			if i < n && text[i] == '\n' {
				out.WriteByte('\n')
			}
			continue
		}
		// Block comment
		if c == '/' && i+1 < n && text[i+1] == '*' {
			out.WriteString("  ")
			i += 2
			for i < n {
				if text[i] == '*' && i+1 < n && text[i+1] == '/' {
					out.WriteString("  ")
					i++
					break
				}
				if text[i] == '\n' {
					out.WriteByte('\n')
				} else {
					out.WriteByte(' ')
				}
				i++
			}
			continue
		}
		// String or template literal
		if c == '\'' || c == '"' || c == '`' {
			quote := c
			out.WriteByte(quote)
			i++
			escaped := false
			for i < n {
				ch := text[i]
				if ch == '\n' {
					out.WriteByte('\n')
					escaped = false
					i++
					continue
				}
				if escaped {
					out.WriteByte(' ')
					escaped = false
					i++
					continue
				}
				if ch == '\\' {
					out.WriteByte(' ')
					escaped = true
					i++
					continue
				}
				if ch == quote {
					out.WriteByte(quote)
					break
				}
				out.WriteByte(' ')
				i++
			}
			continue
		}
		out.WriteByte(c)
	}
	return tsLexedSource{
		codeOnly: out.String(),
		rawLines: strings.Split(text, "\n"),
	}
}

var (
	tsClassDeclRe      = regexp.MustCompile(`(?m)^[ \t]*(?:export[ \t]+)?(?:default[ \t]+)?(?:abstract[ \t]+)?class[ \t]+([A-Za-z_$][A-Za-z0-9_$]*)(?:<[^>]*>)?(?:[ \t]+extends[ \t]+([A-Za-z0-9_$.]+)(?:<[^>]*>)?)?(?:[ \t]+implements[ \t]+([A-Za-z0-9_$, \t.<>]+))?[ \t]*\{`)
	tsInterfaceDeclRe  = regexp.MustCompile(`(?m)^[ \t]*(?:export[ \t]+)?interface[ \t]+([A-Za-z_$][A-Za-z0-9_$]*)(?:<[^>]*>)?(?:[ \t]+extends[ \t]+([A-Za-z0-9_$, \t.]+))?[ \t]*\{`)
	tsTypeDeclRe       = regexp.MustCompile(`(?m)^[ \t]*(?:export[ \t]+)?type[ \t]+([A-Za-z_$][A-Za-z0-9_$]*)(?:<[^>]*>)?[ \t]*=`)
	tsFuncDeclRe       = regexp.MustCompile(`(?m)^[ \t]*(?:export[ \t]+)?(?:default[ \t]+)?(?:async[ \t]+)?function[ \t]+([A-Za-z_$][A-Za-z0-9_$]*)[ \t]*\(`)
	tsArrowFuncRe      = regexp.MustCompile(`(?m)^[ \t]*(?:export[ \t]+)?(?:const|let|var)[ \t]+([A-Za-z_$][A-Za-z0-9_$]*)[ \t]*(?::[^=]+)?=[ \t]*(?:async[ \t]+)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)[ \t]*(?::[^=]+)?=>`)
	tsMethodDeclRe     = regexp.MustCompile(`^[ \t]+(?:(?:public|private|protected|readonly|static|override|async|get|set)[ \t]+)*([A-Za-z_$][A-Za-z0-9_$]*)[ \t]*(?:<[^>]*>)?\([^;]*\)[ \t]*(?::[^{;]+)?\{`)
	tsRouteHandlerRe   = regexp.MustCompile(`\b(?:app|router|server|fastify|hono)\.(get|post|put|delete|patch|all|use)\s*\(\s*['"` + "`" + `]([^'"` + "`" + `]+)['"` + "`" + `]\s*(?:,\s*(?:[A-Za-z0-9_$.()\[\],\s]*?,\s*)?([A-Za-z_$][A-Za-z0-9_$.]*))?`)
	tsTestBlockRe      = regexp.MustCompile(`(?m)^[ \t]*(?:test|it)(?:\.(?:only|skip|concurrent))?\s*\(\s*['"` + "`" + `]([^'"` + "`" + `]+)['"` + "`" + `]`)
	tsHTTPClientCallRe = regexp.MustCompile(`\b(?:fetch|axios(?:\.(?:get|post|put|delete|patch|request))?|httpClient(?:\.(?:get|post|put|delete|patch))?)\s*\(\s*['"` + "`" + `]([^'"` + "`" + `]+)['"` + "`" + `]`)
	tsCallExprRe       = regexp.MustCompile(`\b([A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)?)\s*\(`)
	tsStateMutRe       = regexp.MustCompile(`\b(?:this\.([A-Za-z_$][A-Za-z0-9_$]*)\s*=|setState\s*\(|([A-Za-z_$][A-Za-z0-9_$]*Store|state|store)\.(?:set|update|dispatch|commit|mutate)\s*\()`)
)

var tsReservedKeywords = map[string]bool{
	"if": true, "for": true, "while": true, "switch": true, "catch": true, "return": true,
	"function": true, "class": true, "constructor": true, "super": true, "new": true,
	"typeof": true, "await": true, "throw": true, "import": true, "export": true, "default": true,
	"describe": true, "test": true, "it": true, "expect": true, "beforeEach": true, "afterEach": true,
	"beforeAll": true, "afterAll": true, "console": true, "JSON": true, "Object": true,
	"Array": true, "Promise": true, "Math": true, "Date": true, "Error": true, "Map": true, "Set": true,
}

func lineNumberAtByteOffset(s string, offset int) int {
	if offset <= 0 {
		return 1
	}
	if offset > len(s) {
		offset = len(s)
	}
	return 1 + strings.Count(s[:offset], "\n")
}

// extractBraceBlock returns the substring enclosed by the matching { ... } starting at openIdx in codeOnly,
// returning endIdx (exclusive) or -1 if unbalanced.
func extractBraceBlock(codeOnly string, openIdx int) (int, int) {
	if openIdx < 0 || openIdx >= len(codeOnly) || codeOnly[openIdx] != '{' {
		return -1, -1
	}
	depth := 0
	for i := openIdx; i < len(codeOnly); i++ {
		switch codeOnly[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return openIdx, i + 1
			}
		}
	}
	return openIdx, len(codeOnly)
}

func collectTSCallsAndState(block string, selfName string) (calls []string, states []string) {
	callSeen := map[string]bool{}
	for _, m := range tsCallExprRe.FindAllStringSubmatch(block, -1) {
		name := strings.TrimSpace(m[1])
		if name == "" || name == selfName {
			continue
		}
		base := name
		if dot := strings.LastIndexByte(name, '.'); dot >= 0 {
			base = name[dot+1:]
		}
		head := name
		if dot := strings.IndexByte(name, '.'); dot >= 0 {
			head = name[:dot]
		}
		if tsReservedKeywords[head] || tsReservedKeywords[base] {
			continue
		}
		if !callSeen[name] {
			callSeen[name] = true
			calls = append(calls, name)
		}
	}
	stateSeen := map[string]bool{}
	for _, m := range tsStateMutRe.FindAllStringSubmatch(block, -1) {
		target := strings.TrimSpace(m[1])
		if target == "" {
			target = strings.TrimSpace(m[2])
		}
		if target == "" {
			target = "component_state"
		}
		if !stateSeen[target] {
			stateSeen[target] = true
			states = append(states, target)
		}
	}
	sort.Strings(calls)
	sort.Strings(states)
	if len(calls) > 24 {
		calls = calls[:24]
	}
	if len(states) > 12 {
		states = states[:12]
	}
	return calls, states
}

func extractHTTPTargetsFromSnippet(rawSnippet string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range tsHTTPClientCallRe.FindAllStringSubmatch(rawSnippet, -1) {
		norm := normalizeHTTPServiceRoute(m[1])
		if norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
	}
	sort.Strings(out)
	return out
}

// extractJSTSWithContext parses TypeScript/JavaScript files using a pure-Go lexical and
// brace-aware parser (ExtractorTSJSParser) with workspace tsconfig/package.json resolution.
func extractJSTSWithContext(relPath string, data []byte, lang string, tsCtx TSJSResolutionContext) ExtractedFile {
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
			Metadata:    sanitizeMetadata(map[string]string{"language": lang, "extractor": ExtractorTSJSParser}),
		},
		{
			ID:          fileID,
			Kind:        types.NodeFile,
			Name:        path.Base(relPath),
			Module:      modDir,
			Path:        relPath,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"language": lang, "is_test": strconv.FormatBool(isTest), "extractor": ExtractorTSJSParser}),
		},
	}
	edges := []types.KnowledgeEdge{
		makeEdge(types.EdgeDefines, modID, fileID, relPath, 0.85, map[string]string{"extractor": ExtractorTSJSParser}),
	}

	text := strings.ReplaceAll(redactText(string(data)), "\r\n", "\n")
	lexed := lexJSTSSource(text)
	// Build a comment-stripped version WITH string literals intact for import/route/HTTP URL matching.
	noComments := stripJSCommentsOnly(text)

	seenDeps := map[string]struct{}{}
	seenImports := map[string]struct{}{}
	addImport := func(rawSpec string) {
		spec := sanitizeJSTSLiteral(rawSpec, 256)
		if spec == "" {
			return
		}
		if _, dup := seenImports[spec]; dup {
			return
		}
		seenImports[spec] = struct{}{}

		if strings.HasPrefix(spec, ".") {
			if targetDir := resolveRelativeImportDir(modDir, spec); targetDir != "" {
				e := makeRelativeImportEdge(modID, "module:"+sanitizeIdentifier(targetDir), relPath, 0.80, spec, "")
				e.Metadata["extractor"] = ExtractorTSJSParser
				edges = append(edges, e)
			}
			return
		}
		if resolvedDir := resolveTSJSWorkspaceImport(spec, tsCtx); resolvedDir != "" {
			edges = append(edges, makeEdge(types.EdgeImports, modID, "module:"+sanitizeIdentifier(resolvedDir), relPath, 0.82, map[string]string{
				"import_path": spec,
				"internal":    "true",
				"resolved_by": "tsconfig_or_workspace",
				"extractor":   ExtractorTSJSParser,
			}))
			return
		}
		depID := "dep:npm:" + spec
		if _, dup := seenDeps[depID]; !dup {
			seenDeps[depID] = struct{}{}
			nodes = append(nodes, types.KnowledgeNode{
				ID:          depID,
				Kind:        types.NodeDependency,
				Name:        spec,
				SourcePaths: normalizeSourcePaths(relPath),
				Metadata:    sanitizeMetadata(map[string]string{"ecosystem": "npm", "extractor": ExtractorTSJSParser}),
			})
		}
		edges = append(edges, makeEdge(types.EdgeImports, modID, depID, relPath, 0.80, map[string]string{
			"import_path": spec,
			"internal":    "false",
			"extractor":   ExtractorTSJSParser,
		}))
	}

	for _, m := range jsImportFromRe.FindAllStringSubmatch(noComments, -1) {
		addImport(firstNonEmptySubmatch(m, 1))
	}
	for _, m := range jsImportBareRe.FindAllStringSubmatch(noComments, -1) {
		addImport(firstNonEmptySubmatch(m, 1))
	}
	for _, m := range jsExportFromRe.FindAllStringSubmatch(noComments, -1) {
		addImport(firstNonEmptySubmatch(m, 1))
	}
	for _, m := range jsRequireRe.FindAllStringSubmatch(noComments, -1) {
		addImport(firstNonEmptySubmatch(m, 1))
	}
	for _, m := range jsDynamicImportRe.FindAllStringSubmatch(noComments, -1) {
		addImport(firstNonEmptySubmatch(m, 1))
	}

	seenNodes := map[string]bool{}
	addNodeOnce := func(n types.KnowledgeNode) bool {
		if seenNodes[n.ID] {
			return false
		}
		seenNodes[n.ID] = true
		nodes = append(nodes, n)
		return true
	}

	// 1. Classes (with extends/implements + indented class methods).
	for _, loc := range tsClassDeclRe.FindAllStringSubmatchIndex(lexed.codeOnly, -1) {
		rawMatch := lexed.codeOnly[loc[0]:loc[1]]
		name := sanitizeIdentifier(lexed.codeOnly[loc[2]:loc[3]])
		if name == "" {
			continue
		}
		line := lineNumberAtByteOffset(lexed.codeOnly, loc[0])
		exported := strings.Contains(rawMatch, "export ")
		var parents []string
		if loc[4] >= 0 && loc[5] > loc[4] {
			if p := sanitizeIdentifier(lexed.codeOnly[loc[4]:loc[5]]); p != "" {
				parents = append(parents, p)
			}
		}
		if loc[6] >= 0 && loc[7] > loc[6] {
			for _, part := range strings.Split(lexed.codeOnly[loc[6]:loc[7]], ",") {
				if p := sanitizeIdentifier(part); p != "" {
					parents = append(parents, p)
				}
			}
		}
		meta := map[string]string{
			"language":  lang,
			"type_kind": "class",
			"extractor": ExtractorTSJSParser,
		}
		if len(parents) > 0 {
			meta["implements_or_extends"] = strings.Join(parents, ",")
		}
		modelID := fmt.Sprintf("model:%s:%s", relPath, name)
		if addNodeOnce(types.KnowledgeNode{
			ID:          modelID,
			Kind:        types.NodeDataModel,
			Name:        sanitizeText(name, 256),
			Module:      modDir,
			Path:        relPath,
			Line:        line,
			Signature:   "class " + name,
			Exported:    exported,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(meta),
		}) {
			edges = append(edges, makeEdge(types.EdgeDefines, fileID, modelID, relPath, 0.85, map[string]string{"extractor": ExtractorTSJSParser}))
		}

		// Extract methods inside the class brace block.
		openBrace := strings.LastIndexByte(lexed.codeOnly[:loc[1]], '{')
		if start, end := extractBraceBlock(lexed.codeOnly, openBrace); start >= 0 && end > start+1 {
			bodyCode := lexed.codeOnly[start+1 : end-1]
			bodyLines := strings.Split(bodyCode, "\n")
			baseLine := lineNumberAtByteOffset(lexed.codeOnly, start+1)
			relOffset := 0
			for li, bl := range bodyLines {
				if mm := tsMethodDeclRe.FindStringSubmatch(bl); mm != nil {
					mName := sanitizeIdentifier(mm[1])
					if mName != "" && !tsReservedKeywords[mName] {
						mLine := baseLine + li
						methodBraceIdx := start + 1 + relOffset + strings.LastIndexByte(bl, '{')
						var mCalls, mStates, mHTTP []string
						if ms, me := extractBraceBlock(lexed.codeOnly, methodBraceIdx); ms >= 0 && me > ms {
							mCalls, mStates = collectTSCallsAndState(lexed.codeOnly[ms:me], mName)
							if ms < len(noComments) {
								endRaw := me
								if endRaw > len(noComments) {
									endRaw = len(noComments)
								}
								mHTTP = extractHTTPTargetsFromSnippet(noComments[ms:endRaw])
							}
						}
						fMeta := map[string]string{
							"language":  lang,
							"receiver":  name,
							"extractor": ExtractorTSJSParser,
						}
						if len(mCalls) > 0 {
							fMeta["raw_calls"] = strings.Join(mCalls, ",")
						}
						if len(mStates) > 0 {
							fMeta["state_targets"] = strings.Join(mStates, ",")
						}
						if len(mHTTP) > 0 {
							fMeta["http_client_targets"] = strings.Join(mHTTP, ",")
						}
						funcID := fmt.Sprintf("func:%s:%s.%s", relPath, name, mName)
						if addNodeOnce(types.KnowledgeNode{
							ID:          funcID,
							Kind:        types.NodeFunction,
							Name:        sanitizeText(name+"."+mName, 256),
							Module:      modDir,
							Path:        relPath,
							Line:        mLine,
							Signature:   fmt.Sprintf("%s.%s()", name, mName),
							Exported:    exported && !strings.HasPrefix(mName, "_"),
							SourcePaths: normalizeSourcePaths(relPath),
							Metadata:    sanitizeMetadata(fMeta),
						}) {
							edges = append(edges, makeEdge(types.EdgeDefines, fileID, funcID, relPath, 0.82, map[string]string{"extractor": ExtractorTSJSParser}))
						}
					}
				}
				relOffset += len(bl) + 1
			}
		}
	}

	// 2. Interfaces & Type aliases.
	for _, loc := range tsInterfaceDeclRe.FindAllStringSubmatchIndex(lexed.codeOnly, -1) {
		rawMatch := lexed.codeOnly[loc[0]:loc[1]]
		name := sanitizeIdentifier(lexed.codeOnly[loc[2]:loc[3]])
		if name == "" {
			continue
		}
		line := lineNumberAtByteOffset(lexed.codeOnly, loc[0])
		exported := strings.Contains(rawMatch, "export ")
		meta := map[string]string{"language": lang, "type_kind": "interface", "extractor": ExtractorTSJSParser}
		if loc[4] >= 0 && loc[5] > loc[4] {
			var parents []string
			for _, part := range strings.Split(lexed.codeOnly[loc[4]:loc[5]], ",") {
				if p := sanitizeIdentifier(part); p != "" {
					parents = append(parents, p)
				}
			}
			if len(parents) > 0 {
				meta["implements_or_extends"] = strings.Join(parents, ",")
			}
		}
		modelID := fmt.Sprintf("model:%s:%s", relPath, name)
		if addNodeOnce(types.KnowledgeNode{
			ID:          modelID,
			Kind:        types.NodeDataModel,
			Name:        sanitizeText(name, 256),
			Module:      modDir,
			Path:        relPath,
			Line:        line,
			Signature:   "interface " + name,
			Exported:    exported,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(meta),
		}) {
			edges = append(edges, makeEdge(types.EdgeDefines, fileID, modelID, relPath, 0.85, map[string]string{"extractor": ExtractorTSJSParser}))
		}
	}
	for _, loc := range tsTypeDeclRe.FindAllStringSubmatchIndex(lexed.codeOnly, -1) {
		rawMatch := lexed.codeOnly[loc[0]:loc[1]]
		name := sanitizeIdentifier(lexed.codeOnly[loc[2]:loc[3]])
		if name == "" {
			continue
		}
		line := lineNumberAtByteOffset(lexed.codeOnly, loc[0])
		exported := strings.Contains(rawMatch, "export ")
		modelID := fmt.Sprintf("model:%s:%s", relPath, name)
		if addNodeOnce(types.KnowledgeNode{
			ID:          modelID,
			Kind:        types.NodeDataModel,
			Name:        sanitizeText(name, 256),
			Module:      modDir,
			Path:        relPath,
			Line:        line,
			Signature:   "type " + name,
			Exported:    exported,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"language": lang, "type_kind": "type_alias", "extractor": ExtractorTSJSParser}),
		}) {
			edges = append(edges, makeEdge(types.EdgeDefines, fileID, modelID, relPath, 0.82, map[string]string{"extractor": ExtractorTSJSParser}))
		}
	}

	// 3. Top-level named functions & arrow functions with body call/state/HTTP capture.
	addTSFunc := func(name string, matchStart, matchEnd int, exported bool, sig string) {
		if name == "" || tsReservedKeywords[name] {
			return
		}
		line := lineNumberAtByteOffset(lexed.codeOnly, matchStart)
		bracePos := strings.IndexByte(lexed.codeOnly[matchEnd:], '{')
		var calls, states, httpTargets []string
		if bracePos >= 0 && bracePos < 160 {
			openIdx := matchEnd + bracePos
			if ms, me := extractBraceBlock(lexed.codeOnly, openIdx); ms >= 0 && me > ms {
				calls, states = collectTSCallsAndState(lexed.codeOnly[ms:me], name)
				if ms < len(noComments) {
					endRaw := me
					if endRaw > len(noComments) {
						endRaw = len(noComments)
					}
					httpTargets = extractHTTPTargetsFromSnippet(noComments[ms:endRaw])
				}
			}
		}
		meta := map[string]string{"language": lang, "extractor": ExtractorTSJSParser}
		if len(calls) > 0 {
			meta["raw_calls"] = strings.Join(calls, ",")
		}
		if len(states) > 0 {
			meta["state_targets"] = strings.Join(states, ",")
		}
		if len(httpTargets) > 0 {
			meta["http_client_targets"] = strings.Join(httpTargets, ",")
		}
		funcID := fmt.Sprintf("func:%s:%s", relPath, name)
		if addNodeOnce(types.KnowledgeNode{
			ID:          funcID,
			Kind:        types.NodeFunction,
			Name:        sanitizeText(name, 256),
			Module:      modDir,
			Path:        relPath,
			Line:        line,
			Signature:   sig,
			Exported:    exported,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(meta),
		}) {
			edges = append(edges, makeEdge(types.EdgeDefines, fileID, funcID, relPath, 0.82, map[string]string{"extractor": ExtractorTSJSParser}))
		}
	}

	for _, loc := range tsFuncDeclRe.FindAllStringSubmatchIndex(lexed.codeOnly, -1) {
		raw := lexed.codeOnly[loc[0]:loc[1]]
		name := sanitizeIdentifier(lexed.codeOnly[loc[2]:loc[3]])
		addTSFunc(name, loc[0], loc[1], strings.Contains(raw, "export "), "function "+name+"()")
	}
	for _, loc := range tsArrowFuncRe.FindAllStringSubmatchIndex(lexed.codeOnly, -1) {
		raw := lexed.codeOnly[loc[0]:loc[1]]
		name := sanitizeIdentifier(lexed.codeOnly[loc[2]:loc[3]])
		addTSFunc(name, loc[0], loc[1], strings.Contains(raw, "export "), "const "+name+" = () =>")
	}

	// 4. Route definitions with handler symbol capture (Express/Fastify/Hono).
	if !isTest {
		for _, loc := range tsRouteHandlerRe.FindAllStringSubmatchIndex(noComments, -1) {
			method := strings.ToUpper(strings.TrimSpace(noComments[loc[2]:loc[3]]))
			route := sanitizeText(noComments[loc[4]:loc[5]], 256)
			if route == "" {
				continue
			}
			handlerSym := ""
			if loc[6] >= 0 && loc[7] > loc[6] {
				handlerSym = sanitizeIdentifier(noComments[loc[6]:loc[7]])
				if tsReservedKeywords[handlerSym] {
					handlerSym = ""
				}
			}
			line := lineNumberAtByteOffset(noComments, loc[0])
			apiID := fmt.Sprintf("api:%s:http:%s:%s", relPath, method, route)
			meta := map[string]string{
				"language":  lang,
				"api_kind":  "http",
				"method":    method,
				"route":     normalizeHTTPServiceRoute(route),
				"extractor": ExtractorTSJSParser,
			}
			if handlerSym != "" {
				meta["handler_symbol"] = handlerSym
			}
			if addNodeOnce(types.KnowledgeNode{
				ID:          apiID,
				Kind:        types.NodeAPI,
				Name:        fmt.Sprintf("%s %s", method, route),
				Module:      modDir,
				Path:        relPath,
				Line:        line,
				Signature:   fmt.Sprintf("%s %s", method, route),
				Exported:    true,
				SourcePaths: normalizeSourcePaths(relPath),
				Metadata:    sanitizeMetadata(meta),
			}) {
				edges = append(edges,
					makeEdge(types.EdgeDefines, fileID, apiID, relPath, 0.80, map[string]string{"extractor": ExtractorTSJSParser}),
					makeEdge(types.EdgeExposes, modID, apiID, relPath, 0.80, map[string]string{"api_kind": "http", "extractor": ExtractorTSJSParser}),
				)
			}
		}
		// File-level HTTP client calls (for module-level or inline client calls).
		if fileHTTP := extractHTTPTargetsFromSnippet(noComments); len(fileHTTP) > 0 {
			for i := range nodes {
				if nodes[i].ID == fileID {
					if nodes[i].Metadata == nil {
						nodes[i].Metadata = map[string]string{}
					}
					nodes[i].Metadata["http_client_targets"] = strings.Join(fileHTTP, ",")
					break
				}
			}
		}
	}

	// 5. Test blocks with called-symbol capture for symbol-level EdgeTests.
	testCount := 0
	for _, loc := range tsTestBlockRe.FindAllStringSubmatchIndex(noComments, -1) {
		testCount++
		testName := sanitizeText(noComments[loc[2]:loc[3]], 256)
		line := lineNumberAtByteOffset(noComments, loc[0])
		var testCalls []string
		if bracePos := strings.IndexByte(lexed.codeOnly[loc[1]:], '{'); bracePos >= 0 && bracePos < 160 {
			if ms, me := extractBraceBlock(lexed.codeOnly, loc[1]+bracePos); ms >= 0 && me > ms {
				testCalls, _ = collectTSCallsAndState(lexed.codeOnly[ms:me], "")
			}
		}
		meta := map[string]string{"language": lang, "test_kind": "unit", "extractor": ExtractorTSJSParser}
		if len(testCalls) > 0 {
			meta["test_calls"] = strings.Join(testCalls, ",")
		}
		testID := fmt.Sprintf("test:%s:L%d", relPath, line)
		if addNodeOnce(types.KnowledgeNode{
			ID:          testID,
			Kind:        types.NodeTest,
			Name:        testName,
			Module:      modDir,
			Path:        relPath,
			Line:        line,
			Signature:   "test(" + testName + ")",
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(meta),
		}) {
			edges = append(edges,
				makeEdge(types.EdgeDefines, fileID, testID, relPath, 0.80, map[string]string{"extractor": ExtractorTSJSParser}),
				makeEdge(types.EdgeTests, testID, modID, relPath, 0.80, map[string]string{"extractor": ExtractorTSJSParser}),
			)
		}
	}
	if isTest && testCount == 0 {
		testID := fmt.Sprintf("test:%s:file", relPath)
		if addNodeOnce(types.KnowledgeNode{
			ID:          testID,
			Kind:        types.NodeTest,
			Name:        path.Base(relPath),
			Module:      modDir,
			Path:        relPath,
			Line:        1,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"language": lang, "test_kind": "file", "extractor": ExtractorTSJSParser}),
		}) {
			edges = append(edges,
				makeEdge(types.EdgeDefines, fileID, testID, relPath, 0.75, map[string]string{"extractor": ExtractorTSJSParser}),
				makeEdge(types.EdgeTests, testID, modID, relPath, 0.75, map[string]string{"extractor": ExtractorTSJSParser}),
			)
		}
	}

	return ExtractedFile{
		Path:          relPath,
		Language:      lang,
		ExtractorKind: ExtractorTSJSParser,
		Module:        modDir,
		Nodes:         nodes,
		Edges:         edges,
	}
}

// stripJSCommentsOnly strips // and /* */ comments while preserving string literals and newlines.
func stripJSCommentsOnly(text string) string {
	var out strings.Builder
	out.Grow(len(text))
	n := len(text)
	for i := 0; i < n; i++ {
		c := text[i]
		if c == '\'' || c == '"' || c == '`' {
			quote := c
			out.WriteByte(quote)
			i++
			escaped := false
			for i < n {
				ch := text[i]
				out.WriteByte(ch)
				if escaped {
					escaped = false
				} else if ch == '\\' {
					escaped = true
				} else if ch == quote {
					break
				}
				i++
			}
			continue
		}
		if c == '/' && i+1 < n && text[i+1] == '/' {
			out.WriteString("  ")
			i += 2
			for i < n && text[i] != '\n' {
				out.WriteByte(' ')
				i++
			}
			if i < n && text[i] == '\n' {
				out.WriteByte('\n')
			}
			continue
		}
		if c == '/' && i+1 < n && text[i+1] == '*' {
			out.WriteString("  ")
			i += 2
			for i < n {
				if text[i] == '*' && i+1 < n && text[i+1] == '/' {
					out.WriteString("  ")
					i++
					break
				}
				if text[i] == '\n' {
					out.WriteByte('\n')
				} else {
					out.WriteByte(' ')
				}
				i++
			}
			continue
		}
		out.WriteByte(c)
	}
	return out.String()
}
