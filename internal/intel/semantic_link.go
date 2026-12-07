package intel

import (
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

// CurrentGraphExtractorVersion tracks the structural/semantic extraction schema.
// Saved graphs with a lower version are refreshed through SyncGraph so upgraded
// Go, TS/JS, Python, and cross-language edges are always materialized cleanly.
const CurrentGraphExtractorVersion = 2

// IsAuthoritativeCodeExtractor reports whether kind provides authoritative AST/manifest
// semantics eligible for exhaustive CONFIRMED promotion (INV-13). Lexical/indent parsers
// and regex heuristics intentionally return false so mixed-language or lexical conclusions
// remain conservatively bounded at STRONGLY_SUPPORTED/INFERRED even when file hashes match.
func IsAuthoritativeCodeExtractor(kind string) bool {
	switch kind {
	case ExtractorGoAST, ExtractorManifest:
		return true
	default:
		return false
	}
}

// IsAuthoritativeSemanticEdge reports whether an edge was produced by an authoritative
// extractor (Go AST or Manifest) and is NOT an inferred cross-language service link.
func IsAuthoritativeSemanticEdge(e types.KnowledgeEdge) bool {
	if e.Metadata != nil {
		if e.Metadata["cross_language_service"] == "true" {
			return false
		}
		if ext := strings.TrimSpace(e.Metadata["extractor"]); ext != "" {
			return IsAuthoritativeCodeExtractor(ext)
		}
	}
	return e.Confidence >= 0.90
}

// ParseGoWorkUseDirs parses `use (...)` and single-line `use ./dir` directives from go.work.
func ParseGoWorkUseDirs(data []byte) []string {
	var dirs []string
	seen := map[string]bool{}
	inBlock := false
	for _, rawLine := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		if inBlock {
			if strings.HasPrefix(line, ")") {
				inBlock = false
				continue
			}
			d := normalizeSlashPath(strings.Trim(strings.Fields(line)[0], `"`))
			if d != "" && !seen[d] {
				seen[d] = true
				dirs = append(dirs, d)
			}
			continue
		}
		if strings.HasPrefix(line, "use ") || line == "use(" {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "use"))
			if strings.HasPrefix(rest, "(") {
				inBlock = true
				continue
			}
			if fields := strings.Fields(rest); len(fields) > 0 {
				d := normalizeSlashPath(strings.Trim(fields[0], `"`))
				if d != "" && !seen[d] {
					seen[d] = true
					dirs = append(dirs, d)
				}
			}
		}
	}
	sort.Strings(dirs)
	return dirs
}

// WorkspaceResolutionContext aggregates workspace-level manifest resolution rules and
// SHA-256 digests so manifest-only changes reliably invalidate affected language files.
type WorkspaceResolutionContext struct {
	GoModPath        string
	GoLocalReplaces  map[string]string
	GoWorkModules    map[string]string // modulePath -> relative dir from go.work use dirs
	TSJS             TSJSResolutionContext
	ManifestDigests  map[string]string // manifest relPath -> content SHA-256
}

func collectWorkspaceResolutionContext(sb *sandbox.Sandbox, entries []sandbox.WorkspaceFileEntry) WorkspaceResolutionContext {
	ctx := WorkspaceResolutionContext{
		GoWorkModules: map[string]string{},
		TSJS: TSJSResolutionContext{
			PathAliases:      map[string][]string{},
			PackageDirsByPkg: map[string]string{},
		},
		ManifestDigests: map[string]string{},
	}
	if sb == nil {
		return ctx
	}

	var goWorkUseDirs []string
	for _, e := range entries {
		rel := normalizeSlashPath(e.RelPath)
		if !isResolutionManifestPath(rel) || sb.IsSensitivePath(rel) {
			continue
		}
		data, sha, _, _, rerr := sb.ReadWorkspaceBytes(rel)
		if rerr != nil {
			continue
		}
		ctx.ManifestDigests[rel] = sha
		base := strings.ToLower(path.Base(rel))
		dir := moduleDirForPath(rel)
		switch base {
		case "go.mod":
			modPath := ParseGoModModulePath(data)
			if rel == "go.mod" {
				ctx.GoModPath = modPath
				ctx.GoLocalReplaces = ParseGoModLocalReplaces(data)
			}
		case "go.work":
			if rel == "go.work" {
				goWorkUseDirs = ParseGoWorkUseDirs(data)
			}
		case "tsconfig.json", "jsconfig.json":
			if rel == "tsconfig.json" || rel == "jsconfig.json" || len(ctx.TSJS.PathAliases) == 0 {
				baseURL, pathsMap := ParseTSConfigResolution(data)
				if baseURL != "" && ctx.TSJS.BaseURL == "" {
					if dir != "." {
						ctx.TSJS.BaseURL = normalizeSlashPath(path.Join(dir, baseURL))
					} else {
						ctx.TSJS.BaseURL = baseURL
					}
				}
				for k, vals := range pathsMap {
					mapped := make([]string, 0, len(vals))
					for _, v := range vals {
						if dir != "." {
							mapped = append(mapped, normalizeSlashPath(path.Join(dir, v)))
						} else {
							mapped = append(mapped, v)
						}
					}
					ctx.TSJS.PathAliases[k] = mapped
				}
			}
		case "package.json":
			pkgName, workspaces := ParsePackageJSONWorkspaces(data)
			if rel == "package.json" && len(workspaces) > 0 {
				ctx.TSJS.WorkspaceGlobs = workspaces
			}
			if pkgName != "" && dir != "" && dir != "." {
				ctx.TSJS.PackageDirsByPkg[pkgName] = dir
			}
		}
	}

	// Read sub-module go.mod files referenced by root go.work even if nested deeply.
	for _, useDir := range goWorkUseDirs {
		subGoMod := normalizeSlashPath(path.Join(useDir, "go.mod"))
		if subGoMod == "go.mod" || sb.IsSensitivePath(subGoMod) {
			continue
		}
		if data, sha, _, _, rerr := sb.ReadWorkspaceBytes(subGoMod); rerr == nil {
			ctx.ManifestDigests[subGoMod] = sha
			if modPath := ParseGoModModulePath(data); modPath != "" {
				ctx.GoWorkModules[modPath] = useDir
			}
		}
	}
	return ctx
}

func isTSJSFilePath(p string) bool {
	switch strings.ToLower(path.Ext(p)) {
	case ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs":
		return true
	default:
		return false
	}
}

func isResolutionManifestPath(relPath string) bool {
	base := strings.ToLower(path.Base(relPath))
	switch base {
	case "go.mod", "go.work", "tsconfig.json", "jsconfig.json", "package.json", "pyproject.toml", "requirements.txt":
		return true
	default:
		return strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt")
	}
}

func manifestDigestChangedForLanguage(prevDigests, curDigests map[string]string, lang string) bool {
	matchesLang := func(p string) bool {
		base := strings.ToLower(path.Base(p))
		switch lang {
		case "go":
			return base == "go.mod" || base == "go.work"
		case "tsjs":
			return base == "tsconfig.json" || base == "jsconfig.json" || base == "package.json"
		case "python":
			return base == "pyproject.toml" || (strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"))
		default:
			return false
		}
	}
	for p, sha := range curDigests {
		if matchesLang(p) && prevDigests[p] != sha {
			return true
		}
	}
	for p, sha := range prevDigests {
		if matchesLang(p) && curDigests[p] != sha {
			return true
		}
	}
	return false
}

// BuildLanguageCapabilities constructs an honest per-language extractor capability and
// confidence ceiling report from the live non-sensitive workspace graph.
func BuildLanguageCapabilities(g *types.ProjectKnowledgeGraph, sb *sandbox.Sandbox) []types.LanguageCapabilityProfile {
	if g == nil || len(g.Files) == 0 {
		return nil
	}
	type key struct {
		lang string
		ext  string
	}
	counts := map[key]int{}
	for p, fs := range g.Files {
		if sb != nil && sb.IsSensitivePath(p) {
			continue
		}
		lang := strings.TrimSpace(fs.Language)
		if lang == "" {
			lang = "unknown"
		}
		ext := strings.TrimSpace(fs.ExtractorKind)
		if ext == "" {
			ext = ExtractorMetadataOnly
		}
		counts[key{lang: lang, ext: ext}]++
	}
	profiles := make([]types.LanguageCapabilityProfile, 0, len(counts))
	for k, cnt := range counts {
		prof := types.LanguageCapabilityProfile{
			Language:      k.lang,
			ExtractorKind: k.ext,
			FileCount:     cnt,
		}
		switch k.ext {
		case ExtractorGoAST:
			prof.ConfidenceCeiling = 1.0
			prof.Capabilities = []string{"go_ast_symbols", "struct_interface_method_sets", "direct_method_indirect_calls", "api_to_handler", "state_mutations", "test_to_symbol", "go_mod_and_go_work"}
			prof.Limitations = []string{"type_resolution_is_ast_structural_not_full_go_types_ssa", "reflection_and_dynamic_dispatch_are_inferred"}
		case ExtractorTSJSParser:
			prof.ConfidenceCeiling = 0.85
			prof.Capabilities = []string{"comment_string_aware_lexing", "multiline_imports_and_tsconfig_paths", "package_workspaces", "class_interface_inheritance", "route_to_handler", "calls_and_state_mutations", "test_to_symbol"}
			prof.Limitations = []string{"lexical_brace_parser_not_typescript_compiler_typechecker", "dynamic_imports_and_higher_order_macros_are_best_effort"}
		case ExtractorPythonParser:
			prof.ConfidenceCeiling = 0.85
			prof.Capabilities = []string{"indent_aware_block_parsing", "class_methods_and_unittest_methods", "route_decorators_to_handlers", "class_inheritance_and_fields", "calls_and_self_state_mutations", "test_to_symbol", "pyproject_and_requirements"}
			prof.Limitations = []string{"indentation_block_parser_not_full_cpython_ast_or_mypy", "metaprogramming_and_dynamic_getattr_are_not_resolved"}
		case ExtractorManifest:
			prof.ConfidenceCeiling = 0.95
			prof.Capabilities = []string{"declared_dependencies", "workspace_and_module_resolution"}
			prof.Limitations = []string{"manifest_declarations_only_not_runtime_lockfile_graph"}
		case ExtractorMarkdown:
			prof.ConfidenceCeiling = 0.75
			prof.Capabilities = []string{"documented_headings_and_requirements"}
			prof.Limitations = []string{"documentation_claims_never_promote_to_confirmed_code_facts"}
		case ExtractorRegexHeuristic:
			prof.ConfidenceCeiling = 0.70
			prof.Capabilities = []string{"regex_imports_and_top_level_symbols"}
			prof.Limitations = []string{"regex_heuristic_only_cannot_confirm_exhaustive_semantics"}
		default:
			prof.ConfidenceCeiling = 0.50
			prof.Capabilities = []string{"file_inventory_metadata_only"}
			prof.Limitations = []string{"no_semantic_extraction"}
		}
		profiles = append(profiles, prof)
	}
	sort.Slice(profiles, func(i, j int) bool {
		if profiles[i].Language != profiles[j].Language {
			return profiles[i].Language < profiles[j].Language
		}
		return profiles[i].ExtractorKind < profiles[j].ExtractorKind
	})
	return profiles
}

var (
	routeParamBracesRe = regexp.MustCompile(`\{[^}]+\}`)
	routeParamColonRe  = regexp.MustCompile(`:[A-Za-z_][A-Za-z0-9_]*`)
	routeParamDollarRe = regexp.MustCompile(`\$\{[^}]+\}`)
)

// normalizeHTTPServiceRoute normalizes URLs/paths (e.g., "http://svc:8080/api/orders/${id}?x=1"
// or "/api/orders/:id") into a stable canonical path pattern ("/api/orders/{param}") for
// cross-language HTTP producer/consumer matching.
func normalizeHTTPServiceRoute(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		if u, err := url.Parse(s); err == nil && u.Path != "" {
			s = u.Path
		}
	}
	if q := strings.IndexByte(s, '?'); q >= 0 {
		s = s[:q]
	}
	if h := strings.IndexByte(s, '#'); h >= 0 {
		s = s[:h]
	}
	if !strings.HasPrefix(s, "/") {
		// Accept template URLs like `${API_BASE}/api/orders`
		if idx := strings.Index(s, "/"); idx >= 0 {
			s = s[idx:]
		} else {
			return ""
		}
	}
	s = routeParamDollarRe.ReplaceAllString(s, "{param}")
	s = routeParamBracesRe.ReplaceAllString(s, "{param}")
	s = routeParamColonRe.ReplaceAllString(s, "{param}")
	s = path.Clean(s)
	if s == "." || s == "/" || s == "" {
		return ""
	}
	return strings.ToLower(s)
}

func splitCSVSet(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// LinkWorkspaceSemantics runs a single deterministic post-extraction linking pass over g to
// materialize symbol-level EdgeCalls, EdgeImplements, EdgeAffects, EdgeTests, API->handler links,
// and cross-language service EdgeDependsOn relationships without modifying existing nodes' paths.
func LinkWorkspaceSemantics(g *types.ProjectKnowledgeGraph, sb *sandbox.Sandbox) {
	if g == nil || len(g.Nodes) == 0 {
		return
	}

	existingEdgeIDs := make(map[string]bool, len(g.Edges))
	for _, e := range g.Edges {
		existingEdgeIDs[e.ID] = true
	}
	addSemanticEdge := func(kind types.GraphEdgeKind, fromID, toID, srcPath string, conf float64, meta map[string]string) {
		if fromID == "" || toID == "" || fromID == toID {
			return
		}
		if sb != nil && (isSensitiveEdgeEndpoint(sb, fromID) || isSensitiveEdgeEndpoint(sb, toID) || (srcPath != "" && sb.IsSensitivePath(srcPath))) {
			return
		}
		if _, ok := g.Nodes[fromID]; !ok {
			return
		}
		if _, ok := g.Nodes[toID]; !ok {
			return
		}
		e := makeEdge(kind, fromID, toID, srcPath, conf, meta)
		if existingEdgeIDs[e.ID] {
			return
		}
		existingEdgeIDs[e.ID] = true
		g.Edges = append(g.Edges, e)
	}

	// Build deterministic lookup tables for functions, data models, interfaces, and HTTP APIs.
	funcByExact := map[string][]types.KnowledgeNode{}   // e.g. "CreateOrder" or "OrderService.create"
	funcByShort := map[string][]types.KnowledgeNode{}   // short method/func name
	modelByName := map[string][]types.KnowledgeNode{}   // struct/class/interface name
	goStructMethods := map[string]map[string]bool{}     // modelID -> method name set
	goInterfaces := []types.KnowledgeNode{}
	goStructs := []types.KnowledgeNode{}
	apiByRoute := map[string][]types.KnowledgeNode{}    // normalized route -> API nodes

	nodeIDs := make([]string, 0, len(g.Nodes))
	for id := range g.Nodes {
		nodeIDs = append(nodeIDs, id)
	}
	sort.Strings(nodeIDs)

	for _, id := range nodeIDs {
		n := g.Nodes[id]
		if n.Stale || (sb != nil && n.Path != "" && sb.IsSensitivePath(n.Path)) {
			continue
		}
		switch n.Kind {
		case types.NodeFunction:
			funcByExact[n.Name] = append(funcByExact[n.Name], n)
			short := n.Name
			if dot := strings.LastIndexByte(short, '.'); dot >= 0 {
				short = short[dot+1:]
			}
			funcByShort[short] = append(funcByShort[short], n)
			if n.Metadata["language"] == "go" {
				if recv := strings.TrimPrefix(strings.TrimSpace(n.Metadata["receiver"]), "*"); recv != "" {
					if idx := strings.IndexByte(recv, '['); idx >= 0 {
						recv = recv[:idx]
					}
					key := n.Module + "::" + recv
					if goStructMethods[key] == nil {
						goStructMethods[key] = map[string]bool{}
					}
					goStructMethods[key][n.Name] = true
				}
			}
		case types.NodeDataModel:
			modelByName[n.Name] = append(modelByName[n.Name], n)
			if n.Metadata["language"] == "go" {
				switch n.Metadata["type_kind"] {
				case "interface":
					goInterfaces = append(goInterfaces, n)
				case "struct":
					goStructs = append(goStructs, n)
				}
			}
		case types.NodeAPI:
			route := strings.TrimSpace(n.Metadata["route"])
			if route == "" {
				// Fallback to normalizing node name (e.g. "/api/orders" or "POST /api/orders").
				parts := strings.Fields(n.Name)
				if len(parts) > 0 {
					route = normalizeHTTPServiceRoute(parts[len(parts)-1])
				}
			}
			if route != "" {
				apiByRoute[route] = append(apiByRoute[route], n)
			}
		}
	}

	resolveFuncTarget := func(caller types.KnowledgeNode, rawCall string) (types.KnowledgeNode, string, bool) {
		rawCall = strings.TrimSpace(rawCall)
		if rawCall == "" {
			return types.KnowledgeNode{}, "", false
		}
		lang := caller.Metadata["language"]
		callKind := "direct"
		if strings.Contains(rawCall, ".") {
			callKind = "method"
		}
		pickBest := func(cands []types.KnowledgeNode) (types.KnowledgeNode, bool) {
			if len(cands) == 0 {
				return types.KnowledgeNode{}, false
			}
			// Prefer same language, then same file, then same module, then unique match.
			var sameLang []types.KnowledgeNode
			for _, c := range cands {
				if c.ID == caller.ID {
					continue
				}
				if lang == "" || c.Metadata["language"] == lang {
					sameLang = append(sameLang, c)
				}
			}
			if len(sameLang) == 0 {
				return types.KnowledgeNode{}, false
			}
			for _, c := range sameLang {
				if c.Path == caller.Path {
					return c, true
				}
			}
			for _, c := range sameLang {
				if c.Module == caller.Module {
					return c, true
				}
			}
			// If qualified as pkg.Symbol, match module basename.
			if dot := strings.IndexByte(rawCall, '.'); dot > 0 {
				pkgHint := strings.ToLower(rawCall[:dot])
				for _, c := range sameLang {
					if strings.ToLower(path.Base(c.Module)) == pkgHint || strings.ToLower(c.Metadata["receiver"]) == pkgHint {
						return c, true
					}
				}
			}
			if len(sameLang) == 1 {
				return sameLang[0], true
			}
			return sameLang[0], true
		}

		if t, ok := pickBest(funcByExact[rawCall]); ok {
			return t, callKind, true
		}
		short := rawCall
		if dot := strings.LastIndexByte(short, '.'); dot >= 0 {
			short = short[dot+1:]
		}
		if t, ok := pickBest(funcByShort[short]); ok {
			return t, callKind, true
		}
		return types.KnowledgeNode{}, "", false
	}

	// 1. Go struct -> interface method-set satisfaction (EdgeImplements, conf 0.90, go_ast).
	for _, iface := range goInterfaces {
		reqMethods := splitCSVSet(iface.Metadata["methods"])
		if len(reqMethods) == 0 {
			continue // Never emit vacuous satisfaction for empty interface{}/any.
		}
		for _, st := range goStructs {
			key := st.Module + "::" + st.Name
			have := goStructMethods[key]
			if len(have) < len(reqMethods) {
				continue
			}
			satisfied := true
			for _, m := range reqMethods {
				if !have[m] {
					satisfied = false
					break
				}
			}
			if satisfied {
				addSemanticEdge(types.EdgeImplements, st.ID, iface.ID, st.Path, 0.90, map[string]string{
					"match_basis": "go_ast_method_set",
					"extractor":   ExtractorGoAST,
				})
			}
		}
	}

	// 2. TS/JS & Python extends/implements + Go embedded types -> EdgeImplements.
	for _, id := range nodeIDs {
		n := g.Nodes[id]
		if n.Stale || n.Kind != types.NodeDataModel {
			continue
		}
		ext := n.Metadata["extractor"]
		if ext == "" && n.Metadata["language"] == "go" {
			ext = ExtractorGoAST
		}
		conf := 0.85
		if ext == ExtractorGoAST {
			conf = 0.90
		}
		parents := append(splitCSVSet(n.Metadata["implements_or_extends"]), splitCSVSet(n.Metadata["embedded_types"])...)
		for _, pName := range parents {
			base := pName
			if dot := strings.LastIndexByte(base, '.'); dot >= 0 {
				base = base[dot+1:]
			}
			for _, cand := range modelByName[base] {
				if cand.ID == n.ID {
					continue
				}
				if n.Metadata["language"] != "" && cand.Metadata["language"] != "" && n.Metadata["language"] != cand.Metadata["language"] {
					continue
				}
				addSemanticEdge(types.EdgeImplements, n.ID, cand.ID, n.Path, conf, map[string]string{
					"extractor": ext,
				})
				break
			}
		}
	}

	// 3. NodeAPI -> handler NodeFunction, Function -> Function EdgeCalls, Function -> State EdgeAffects, Test -> Symbol EdgeTests.
	for _, id := range nodeIDs {
		n := g.Nodes[id]
		if n.Stale {
			continue
		}
		ext := n.Metadata["extractor"]
		if ext == "" && n.Metadata["language"] == "go" {
			ext = ExtractorGoAST
		}

		switch n.Kind {
		case types.NodeAPI:
			if hSym := strings.TrimSpace(n.Metadata["handler_symbol"]); hSym != "" {
				if target, _, ok := resolveFuncTarget(n, hSym); ok {
					conf := 0.80
					if ext == ExtractorGoAST {
						conf = 0.95
					}
					addSemanticEdge(types.EdgeCalls, n.ID, target.ID, n.Path, conf, map[string]string{
						"relation":  "api_handler",
						"extractor": ext,
					})
				}
			}

		case types.NodeFunction:
			callConf := 0.78
			stateConf := 0.75
			if ext == ExtractorGoAST {
				callConf = 0.92
				stateConf = 0.90
			}
			for _, rawCall := range splitCSVSet(n.Metadata["raw_calls"]) {
				if target, callKind, ok := resolveFuncTarget(n, rawCall); ok {
					addSemanticEdge(types.EdgeCalls, n.ID, target.ID, n.Path, callConf, map[string]string{
						"call_kind": callKind,
						"extractor": ext,
					})
				}
			}
			for _, rawIndirect := range splitCSVSet(n.Metadata["indirect_calls"]) {
				if target, _, ok := resolveFuncTarget(n, rawIndirect); ok {
					addSemanticEdge(types.EdgeCalls, n.ID, target.ID, n.Path, callConf-0.05, map[string]string{
						"call_kind": "indirect",
						"extractor": ext,
					})
				}
			}
			for _, stTarget := range splitCSVSet(n.Metadata["state_targets"]) {
				modelHint := stTarget
				if dot := strings.IndexByte(modelHint, '.'); dot > 0 {
					modelHint = modelHint[:dot]
				}
				linkedModel := false
				if recv := strings.TrimPrefix(strings.TrimSpace(n.Metadata["receiver"]), "*"); recv != "" {
					for _, cand := range modelByName[recv] {
						if cand.Module == n.Module {
							addSemanticEdge(types.EdgeAffects, n.ID, cand.ID, n.Path, stateConf, map[string]string{
								"state_field": stTarget,
								"extractor":   ext,
							})
							linkedModel = true
							break
						}
					}
				}
				if !linkedModel {
					for _, cand := range modelByName[modelHint] {
						if cand.Metadata["language"] == n.Metadata["language"] {
							addSemanticEdge(types.EdgeAffects, n.ID, cand.ID, n.Path, stateConf, map[string]string{
								"state_field": stTarget,
								"extractor":   ext,
							})
							linkedModel = true
							break
						}
					}
				}
				if !linkedModel && n.Module != "" {
					addSemanticEdge(types.EdgeAffects, n.ID, "module:"+n.Module, n.Path, stateConf, map[string]string{
						"state_field": stTarget,
						"extractor":   ext,
					})
				}
			}

		case types.NodeTest:
			testConf := 0.80
			if ext == ExtractorGoAST {
				testConf = 0.92
			}
			for _, rawCall := range splitCSVSet(n.Metadata["test_calls"]) {
				if target, _, ok := resolveFuncTarget(n, rawCall); ok {
					addSemanticEdge(types.EdgeTests, n.ID, target.ID, n.Path, testConf, map[string]string{
						"target_kind": "symbol",
						"extractor":   ext,
					})
				}
			}
		}

		// 4. Cross-language HTTP service dependencies (EdgeDependsOn, confidence 0.75, INFERRED).
		for _, targetRoute := range splitCSVSet(n.Metadata["http_client_targets"]) {
			producers := apiByRoute[targetRoute]
			for _, apiNode := range producers {
				if apiNode.Module == n.Module && apiNode.Path == n.Path {
					continue
				}
				fromModID := "module:" + n.Module
				toModID := "module:" + apiNode.Module
				crossLang := n.Metadata["language"] != "" && apiNode.Metadata["language"] != "" && n.Metadata["language"] != apiNode.Metadata["language"]
				meta := map[string]string{
					"cross_language_service": "true",
					"cross_language":         boolToStr(crossLang),
					"protocol":               "http",
					"route":                  targetRoute,
					"consumer_path":          n.Path,
					"producer_path":          apiNode.Path,
					"producer_api":           apiNode.ID,
					"extractor":              ext,
				}
				addSemanticEdge(types.EdgeDependsOn, fromModID, toModID, n.Path, 0.75, meta)
				addSemanticEdge(types.EdgeDependsOn, n.ID, apiNode.ID, n.Path, 0.75, meta)
			}
		}
	}

	// Deterministic edge ordering.
	sort.Slice(g.Edges, func(i, j int) bool {
		if g.Edges[i].ID != g.Edges[j].ID {
			return g.Edges[i].ID < g.Edges[j].ID
		}
		return string(g.Edges[i].Kind) < string(g.Edges[j].Kind)
	})
}

func boolToStr(v bool) string {
	if v {
		return "true"
	}
	return "false"
}
