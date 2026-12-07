package intel

import (
	"go/ast"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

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
// extractor (Go AST or Manifest) and is NOT an inferred cross-language service, legacy
// pre-marker heuristic edge, or heuristic link.
func IsAuthoritativeSemanticEdge(e types.KnowledgeEdge) bool {
	if e.Metadata != nil {
		if e.Metadata["cross_language_service"] == "true" {
			return false
		}
		if strings.EqualFold(strings.TrimSpace(e.Metadata["authoritative"]), "false") {
			return false
		}
	}

	switch e.Kind {
	case types.EdgeCalls:
		// Name-based call and api_handler edges lack go/types scope binding and can match
		// shadowed local identifiers; treat all EdgeCalls (including pre-fix saved v2 edges
		// with extractor="go_ast" and no authoritative="false") as non-authoritative unless
		// explicitly proven via go/types scope binding.
		if e.Metadata == nil {
			return false
		}
		if strings.TrimSpace(e.Metadata["scope_binding"]) == "go_types" &&
			strings.EqualFold(strings.TrimSpace(e.Metadata["authoritative"]), "true") {
			return IsAuthoritativeCodeExtractor(strings.TrimSpace(e.Metadata["extractor"]))
		}
		return false

	case types.EdgeAffects:
		// Treat linker-synthesized and legacy heuristic state mutation edges as
		// non-authoritative even when extractor=="go_ast" and authoritative is absent.
		if e.Metadata != nil {
			if strings.TrimSpace(e.Metadata["state_field"]) != "" ||
				strings.TrimSpace(e.Metadata["match_basis"]) != "" ||
				e.Metadata["semantic_linker"] == "true" {
				return false
			}
		}
		if strings.HasPrefix(e.FromID, "func:") {
			return false
		}

	case types.EdgeTests:
		// Symbol-level EdgeTests (test -> func/symbol) rely on name matching without
		// go/types scope binding, whereas file/module-level EdgeTests remain authoritative
		// when produced by go_ast.
		if e.Metadata != nil &&
			(e.Metadata["target_kind"] == "symbol" ||
				strings.TrimSpace(e.Metadata["match_basis"]) != "" ||
				e.Metadata["semantic_linker"] == "true") {
			return false
		}

	case types.EdgeImplements:
		if e.Metadata == nil {
			return false
		}
		ext := strings.TrimSpace(e.Metadata["extractor"])
		// Synthesized module -> feature structural links come from live module surfaces
		// (graph_continuity.go) rather than AST method-set or embedding heuristics.
		if strings.TrimSpace(e.Metadata["origin"]) == "feature_synthesis" &&
			strings.HasPrefix(e.FromID, "module:") &&
			strings.HasPrefix(e.ToID, "feature:") &&
			ext == "" {
			return e.Confidence >= 0.90
		}
		mb := strings.TrimSpace(e.Metadata["match_basis"])
		rm := strings.TrimSpace(e.Metadata["receiver_mode"])
		auth := strings.TrimSpace(e.Metadata["authoritative"])
		if mb == "go_ast_method_set" && rm != "" && ext == ExtractorGoAST && !strings.EqualFold(auth, "false") {
			return true
		}
		if mb == "go_ast_embedded_verified" && ext == ExtractorGoAST && strings.EqualFold(auth, "true") {
			return true
		}
		return false
	}

	if e.Metadata != nil {
		if ext := strings.TrimSpace(e.Metadata["extractor"]); ext != "" {
			return IsAuthoritativeCodeExtractor(ext)
		}
	}
	return e.Confidence >= 0.90
}

func sameGoDeclaringPackage(a, b types.KnowledgeNode) bool {
	modA := strings.TrimSpace(a.Module)
	modB := strings.TrimSpace(b.Module)
	pkgA := strings.TrimSpace(a.Metadata["package"])
	pkgB := strings.TrimSpace(b.Metadata["package"])
	return modA != "" && modB != "" && modA == modB && pkgA != "" && pkgB != "" && pkgA == pkgB
}

// ApplySemanticEpistemicCeiling enforces INV-13 by capping tier below EpistemicConfirmed
// whenever any contributing semantic edge fails IsAuthoritativeSemanticEdge.
func ApplySemanticEpistemicCeiling(tier types.EpistemicTier, edges []types.KnowledgeEdge) types.EpistemicTier {
	if tier != types.EpistemicConfirmed {
		return tier
	}
	for _, e := range edges {
		if !IsAuthoritativeSemanticEdge(e) {
			return types.EpistemicInferred
		}
	}
	return tier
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

func splitCSVTypeList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	start := 0
	bracketDepth := 0
	parenDepth := 0
	angleDepth := 0
	braceDepth := 0
	flush := func(end int) {
		p := strings.TrimSpace(raw[start:end])
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
		start = end + 1
	}
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '[':
			bracketDepth++
		case ']':
			if bracketDepth > 0 {
				bracketDepth--
			}
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case '<':
			angleDepth++
		case '>':
			if angleDepth > 0 {
				angleDepth--
			}
		case '{':
			braceDepth++
		case '}':
			if braceDepth > 0 {
				braceDepth--
			}
		case ',':
			if bracketDepth == 0 && parenDepth == 0 && angleDepth == 0 && braceDepth == 0 {
				flush(i)
			}
		}
	}
	flush(len(raw))
	return out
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
	hasTombstones := false
	for _, e := range g.Edges {
		if e.Tombstoned || e.Kind == types.EdgeTombstoned {
			hasTombstones = true
			continue
		}
		existingEdgeIDs[e.ID] = true
	}
	resurrectedIDs := map[string]bool{}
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
		edgeMeta := make(map[string]string, len(meta)+1)
		for k, v := range meta {
			edgeMeta[k] = v
		}
		edgeMeta["semantic_linker"] = "true"
		e := makeEdge(kind, fromID, toID, srcPath, conf, edgeMeta)
		if existingEdgeIDs[e.ID] {
			return
		}
		existingEdgeIDs[e.ID] = true
		if hasTombstones {
			resurrectedIDs[e.ID] = true
		}
		g.Edges = append(g.Edges, e)
	}

	// Build deterministic lookup tables for functions, data models, interfaces, and HTTP APIs.
	funcByExact := map[string][]types.KnowledgeNode{}                   // e.g. "CreateOrder" or "OrderService.create"
	funcByShort := map[string][]types.KnowledgeNode{}                   // short method/func name
	modelByName := map[string][]types.KnowledgeNode{}                   // struct/class/interface name
	goStructMethods := map[string]map[string]types.KnowledgeNode{}      // module::pkg::recv -> method name -> method node
	goInterfacesByKey := map[string][]types.KnowledgeNode{}             // module::pkg::name -> interface nodes
	goInterfaces := []types.KnowledgeNode{}
	goStructs := []types.KnowledgeNode{}
	apiByRoute := map[string][]types.KnowledgeNode{} // normalized route -> API nodes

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
					key := n.Module + "::" + n.Metadata["package"] + "::" + recv
					if goStructMethods[key] == nil {
						goStructMethods[key] = map[string]types.KnowledgeNode{}
					}
					goStructMethods[key][n.Name] = n
				}
			}
		case types.NodeDataModel:
			modelByName[n.Name] = append(modelByName[n.Name], n)
			if n.Metadata["language"] == "go" {
				switch n.Metadata["type_kind"] {
				case "interface":
					goInterfaces = append(goInterfaces, n)
					ik := n.Module + "::" + n.Metadata["package"] + "::" + n.Name
					goInterfacesByKey[ik] = append(goInterfacesByKey[ik], n)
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

	// Map internal Go imports to module dirs, and unaliased internal Go imports by source file ->
	// target package name -> import path so directory names differing from Go package names
	// (e.g. pkg_v1 declaring package item) still resolve qualified type identities accurately.
	internalGoModByImportPath := map[string]string{}
	unaliasedGoImportsByFile := map[string]map[string]string{}
	for _, e := range g.Edges {
		if e.Tombstoned || e.Kind != types.EdgeImports || e.Metadata == nil {
			continue
		}
		if e.Metadata["internal"] != "true" {
			continue
		}
		if !strings.HasPrefix(e.ToID, "module:") {
			continue
		}
		targetMod, ok := g.Nodes[e.ToID]
		if !ok {
			continue
		}
		impPath := strings.TrimSpace(e.Metadata["import_path"])
		if impPath == "" {
			continue
		}
		if targetMod.Module != "" {
			internalGoModByImportPath[impPath] = targetMod.Module
		}
		if strings.TrimSpace(e.Metadata["import_alias"]) != "" {
			continue
		}
		pkgName := strings.TrimSpace(targetMod.Metadata["package"])
		if pkgName == "" {
			continue
		}
		for _, sp := range e.SourcePaths {
			norm := normalizeSlashPath(sp)
			if norm == "" || norm == "." {
				continue
			}
			if unaliasedGoImportsByFile[norm] == nil {
				unaliasedGoImportsByFile[norm] = map[string]string{}
			}
			unaliasedGoImportsByFile[norm][pkgName] = impPath
		}
	}

	// 1. Go struct -> interface method-set satisfaction with canonical signatures,
	// embedded interface expansion, cross-package type identity, and receiver method-set rules.
	for _, iface := range goInterfaces {
		reqMethods, hasUnresolvedEmbed, ifaceContradicted := resolveGoInterfaceRequirements(iface, goInterfacesByKey)
		if ifaceContradicted || len(reqMethods) == 0 {
			continue // Never emit vacuous or contradictory interface satisfaction.
		}
		for _, st := range goStructs {
			key := st.Module + "::" + st.Metadata["package"] + "::" + st.Name
			have := goStructMethods[key]
			if len(have) < len(reqMethods) {
				continue
			}

			satisfied := true
			allValueRecv := true
			authoritative := !hasUnresolvedEmbed
			unverifiedTypeIdentity := false
			samePkg := sameGoDeclaringPackage(st, iface)
			if st.Metadata["has_dot_import"] == "true" || iface.Metadata["has_dot_import"] == "true" ||
				st.Metadata["has_type_params"] == "true" || iface.Metadata["has_type_params"] == "true" {
				authoritative = false
				unverifiedTypeIdentity = true
			}

			for _, req := range reqMethods {
				stMeth, ok := have[req.name]
				if !ok {
					satisfied = false
					break
				}
				// In Go, unexported interface methods belong strictly to their declaring package
				// and can never be satisfied by a type declared in a different package (F-004).
				if !ast.IsExported(req.name) && (!sameGoDeclaringPackage(st, req.owner) || !sameGoDeclaringPackage(stMeth, req.owner)) {
					satisfied = false
					break
				}
				reqSig := strings.TrimSpace(req.sig)
				stSig := strings.TrimSpace(stMeth.Metadata["signature"])
				if reqSig == "" || stSig == "" {
					authoritative = false
				} else {
					reqImports := mergeGoImpPkgMaps(unaliasedGoImportsByFile[normalizeSlashPath(req.owner.Path)], extractGoImpPkgMap(req.owner.Metadata))
					stImports := mergeGoImpPkgMaps(unaliasedGoImportsByFile[normalizeSlashPath(stMeth.Path)], extractGoImpPkgMap(stMeth.Metadata))
					normReq, reqUnknownQual, reqUnqualCustom := analyzeGoCanonicalSig(reqSig, reqImports, samePkg)
					normSt, stUnknownQual, stUnqualCustom := analyzeGoCanonicalSig(stSig, stImports, samePkg)
					if normReq != normSt {
						// Contradicted signature (arity, variadic form, param/return types, or mismatched import path): OMIT edge completely.
						satisfied = false
						break
					}
					if reqUnknownQual || stUnknownQual || reqUnqualCustom || stUnqualCustom {
						authoritative = false
						unverifiedTypeIdentity = true
					}
				}
				if req.owner.Metadata["has_dot_import"] == "true" || stMeth.Metadata["has_dot_import"] == "true" {
					authoritative = false
					unverifiedTypeIdentity = true
				}
				isPtr := false
				if rp, hasRP := stMeth.Metadata["receiver_ptr"]; hasRP {
					isPtr = rp == "true"
				} else {
					isPtr = strings.HasPrefix(strings.TrimSpace(stMeth.Metadata["receiver"]), "*")
				}
				if isPtr {
					allValueRecv = false
				}
			}
			if !satisfied {
				continue
			}

			receiverMode := "pointer_only"
			if allValueRecv {
				receiverMode = "value_or_pointer"
			}
			if authoritative {
				addSemanticEdge(types.EdgeImplements, st.ID, iface.ID, st.Path, 0.90, map[string]string{
					"match_basis":   "go_ast_method_set",
					"extractor":     ExtractorGoAST,
					"receiver_mode": receiverMode,
				})
			} else {
				meta := map[string]string{
					"match_basis":   "go_ast_inferred_method_set",
					"extractor":     "go_ast_inferred",
					"receiver_mode": receiverMode,
				}
				if hasUnresolvedEmbed {
					meta["unresolved_embeds"] = "true"
				}
				if unverifiedTypeIdentity {
					meta["type_identity_verified"] = "false"
				}
				addSemanticEdge(types.EdgeImplements, st.ID, iface.ID, st.Path, 0.70, meta)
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
		parents := append(splitCSVTypeList(n.Metadata["implements_or_extends"]), splitCSVTypeList(n.Metadata["embedded_types"])...)
		for _, pName := range parents {
			if n.Metadata["language"] == "go" && strings.ContainsAny(pName, "[]") {
				continue
			}
			base := pName
			hasQualifier := false
			if dot := strings.LastIndexByte(base, '.'); dot >= 0 {
				base = base[dot+1:]
				hasQualifier = true
			}
			for _, cand := range modelByName[base] {
				if cand.ID == n.ID {
					continue
				}
				if n.Metadata["language"] != "" && cand.Metadata["language"] != "" && n.Metadata["language"] != cand.Metadata["language"] {
					continue
				}
				embedExt := ext
				embedConf := conf
				embedAuth := ""
				embedBasis := ""
				if n.Metadata["language"] == "go" {
					// A Go interface embedding a non-interface type (e.g. a struct) is a type-set constraint,
					// not an interface implementation relationship.
					if n.Metadata["type_kind"] == "interface" && cand.Metadata["type_kind"] != "" && cand.Metadata["type_kind"] != "interface" {
						continue
					}
					if !hasQualifier {
						if !sameGoDeclaringPackage(cand, n) {
							continue
						}
						if ext != ExtractorGoAST || n.Metadata["has_dot_import"] == "true" || n.Metadata["has_type_params"] == "true" || cand.Metadata["has_type_params"] == "true" {
							embedExt = "go_ast_inferred"
							embedConf = 0.75
							embedAuth = "false"
							embedBasis = "go_ast_embedded_inferred"
						} else {
							embedExt = ExtractorGoAST
							embedConf = 0.90
							embedAuth = "true"
							embedBasis = "go_ast_embedded_verified"
						}
					} else {
						if !ast.IsExported(base) {
							continue
						}
						qual := pName[:strings.IndexByte(pName, '.')]
						impPath := n.Metadata["imp_pkg:"+qual]
						if impPath == "" {
							continue
						}
						if targetMod, isInternal := internalGoModByImportPath[impPath]; isInternal {
							if cand.Module != targetMod || strings.HasSuffix(cand.Metadata["package"], "_test") {
								continue
							}
						} else if isExternalGoImport(impPath) || !strings.Contains(impPath, "/") || cand.Module == "." || !strings.HasSuffix("/"+impPath, "/"+cand.Module) {
							continue
						}
						embedExt = "go_ast_inferred"
						embedConf = 0.75
						embedAuth = "false"
						embedBasis = "go_ast_embedded_inferred"
					}
				}
				embedMeta := map[string]string{
					"extractor": embedExt,
				}
				if embedBasis != "" {
					embedMeta["match_basis"] = embedBasis
				}
				if embedAuth != "" {
					embedMeta["authoritative"] = embedAuth
				}
				addSemanticEdge(types.EdgeImplements, n.ID, cand.ID, n.Path, embedConf, embedMeta)
				break
			}
		}
	}

	// 3. NodeAPI -> handler NodeFunction, Function -> Function EdgeCalls, Function -> State EdgeAffects, Test -> Symbol EdgeTests.
	// Note (F-003): Name-based call/state/test-symbol edges lack full go/types scope binding and can match
	// shadowed local identifiers, so Go heuristic edges here are explicitly marked non-authoritative ("go_ast_inferred")
	// with confidence < 0.80 to preserve INV-13 epistemic ceilings.
	for _, id := range nodeIDs {
		n := g.Nodes[id]
		if n.Stale {
			continue
		}
		ext := n.Metadata["extractor"]
		if ext == "" && n.Metadata["language"] == "go" {
			ext = ExtractorGoAST
		}
		heuristicExt := ext
		if ext == ExtractorGoAST {
			heuristicExt = "go_ast_inferred"
		}

		switch n.Kind {
		case types.NodeAPI:
			if hSym := strings.TrimSpace(n.Metadata["handler_symbol"]); hSym != "" {
				if target, _, ok := resolveFuncTarget(n, hSym); ok {
					conf := 0.80
					meta := map[string]string{
						"relation":      "api_handler",
						"extractor":     heuristicExt,
						"authoritative": "false",
					}
					if ext == ExtractorGoAST {
						conf = 0.75
						meta["match_basis"] = "ast_call_name_heuristic"
					}
					addSemanticEdge(types.EdgeCalls, n.ID, target.ID, n.Path, conf, meta)
				}
			}

		case types.NodeFunction:
			callConf := 0.78
			indirectConf := 0.73
			stateConf := 0.75
			if ext == ExtractorGoAST {
				callConf = 0.75
				indirectConf = 0.70
				stateConf = 0.75
			}
			for _, rawCall := range splitCSVSet(n.Metadata["raw_calls"]) {
				if target, callKind, ok := resolveFuncTarget(n, rawCall); ok {
					meta := map[string]string{
						"call_kind":     callKind,
						"extractor":     heuristicExt,
						"authoritative": "false",
					}
					if ext == ExtractorGoAST {
						meta["match_basis"] = "ast_call_name_heuristic"
					}
					addSemanticEdge(types.EdgeCalls, n.ID, target.ID, n.Path, callConf, meta)
				}
			}
			for _, rawIndirect := range splitCSVSet(n.Metadata["indirect_calls"]) {
				if target, _, ok := resolveFuncTarget(n, rawIndirect); ok {
					meta := map[string]string{
						"call_kind":     "indirect",
						"extractor":     heuristicExt,
						"authoritative": "false",
					}
					if ext == ExtractorGoAST {
						meta["match_basis"] = "ast_call_name_heuristic"
					}
					addSemanticEdge(types.EdgeCalls, n.ID, target.ID, n.Path, indirectConf, meta)
				}
			}
			for _, stTarget := range splitCSVSet(n.Metadata["state_targets"]) {
				modelHint := stTarget
				if dot := strings.IndexByte(modelHint, '.'); dot > 0 {
					modelHint = modelHint[:dot]
				}
				stateMeta := map[string]string{
					"state_field":   stTarget,
					"extractor":     heuristicExt,
					"authoritative": "false",
				}
				if ext == ExtractorGoAST {
					stateMeta["match_basis"] = "ast_state_name_heuristic"
				}
				linkedModel := false
				if recv := strings.TrimPrefix(strings.TrimSpace(n.Metadata["receiver"]), "*"); recv != "" {
					for _, cand := range modelByName[recv] {
						if cand.Module == n.Module {
							addSemanticEdge(types.EdgeAffects, n.ID, cand.ID, n.Path, stateConf, stateMeta)
							linkedModel = true
							break
						}
					}
				}
				if !linkedModel {
					for _, cand := range modelByName[modelHint] {
						if cand.Metadata["language"] == n.Metadata["language"] {
							addSemanticEdge(types.EdgeAffects, n.ID, cand.ID, n.Path, stateConf, stateMeta)
							linkedModel = true
							break
						}
					}
				}
				if !linkedModel && n.Module != "" {
					addSemanticEdge(types.EdgeAffects, n.ID, "module:"+n.Module, n.Path, stateConf, stateMeta)
				}
			}

		case types.NodeTest:
			testConf := 0.80
			if ext == ExtractorGoAST {
				testConf = 0.75
			}
			for _, rawCall := range splitCSVSet(n.Metadata["test_calls"]) {
				if target, _, ok := resolveFuncTarget(n, rawCall); ok {
					meta := map[string]string{
						"target_kind":   "symbol",
						"extractor":     heuristicExt,
						"authoritative": "false",
					}
					if ext == ExtractorGoAST {
						meta["match_basis"] = "ast_test_call_name_heuristic"
					}
					addSemanticEdge(types.EdgeTests, n.ID, target.ID, n.Path, testConf, meta)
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

	if len(resurrectedIDs) > 0 {
		filtered := make([]types.KnowledgeEdge, 0, len(g.Edges))
		for _, e := range g.Edges {
			if (e.Tombstoned || e.Kind == types.EdgeTombstoned) && resurrectedIDs[e.ID] {
				continue
			}
			filtered = append(filtered, e)
		}
		g.Edges = filtered
	}

	// Deterministic edge ordering.
	sort.Slice(g.Edges, func(i, j int) bool {
		if g.Edges[i].ID != g.Edges[j].ID {
			return g.Edges[i].ID < g.Edges[j].ID
		}
		return string(g.Edges[i].Kind) < string(g.Edges[j].Kind)
	})
}

var goPredeclaredTypes = map[string]bool{
	"any": true, "bool": true, "byte": true, "comparable": true,
	"complex64": true, "complex128": true, "error": true,
	"float32": true, "float64": true,
	"int": true, "int8": true, "int16": true, "int32": true, "int64": true,
	"rune": true, "string": true,
	"uint": true, "uint8": true, "uint16": true, "uint32": true, "uint64": true, "uintptr": true,
	"interface{}": true, "struct{}": true,
}

var goTypeKeywords = map[string]bool{
	"map": true, "chan": true, "func": true, "struct": true, "interface": true,
}

type goReqMethod struct {
	name  string
	sig   string
	owner types.KnowledgeNode
}

func resolveGoInterfaceRequirements(
	iface types.KnowledgeNode,
	goInterfacesByKey map[string][]types.KnowledgeNode,
) (reqs []goReqMethod, hasUnresolvedEmbed bool, contradicted bool) {
	reqMap := map[string]goReqMethod{}
	visiting := map[string]bool{}

	var visit func(cur types.KnowledgeNode)
	visit = func(cur types.KnowledgeNode) {
		if visiting[cur.ID] {
			hasUnresolvedEmbed = true
			return
		}
		visiting[cur.ID] = true
		defer delete(visiting, cur.ID)

		if cur.Metadata["has_unresolved_embed"] == "true" || cur.Metadata["has_type_params"] == "true" {
			hasUnresolvedEmbed = true
		}

		for _, mName := range splitCSVSet(cur.Metadata["methods"]) {
			mSig := strings.TrimSpace(cur.Metadata["method_sig:"+mName])
			if existing, ok := reqMap[mName]; ok {
				if existing.sig != "" && mSig != "" {
					n1, _, _ := analyzeGoCanonicalSig(existing.sig, extractGoImpPkgMap(existing.owner.Metadata), true)
					n2, _, _ := analyzeGoCanonicalSig(mSig, extractGoImpPkgMap(cur.Metadata), true)
					if n1 != n2 {
						contradicted = true
					}
				}
				continue
			}
			reqMap[mName] = goReqMethod{name: mName, sig: mSig, owner: cur}
		}

		embeds := splitCSVTypeList(cur.Metadata["embedded_interfaces"])
		if len(embeds) == 0 {
			embeds = splitCSVTypeList(cur.Metadata["embedded_types"])
		}
		for _, embName := range embeds {
			if strings.Contains(embName, ".") || strings.ContainsAny(embName, "[]") {
				hasUnresolvedEmbed = true
				continue
			}
			key := cur.Module + "::" + cur.Metadata["package"] + "::" + embName
			cands := goInterfacesByKey[key]
			if len(cands) != 1 || cands[0].Metadata["has_type_params"] == "true" {
				hasUnresolvedEmbed = true
				continue
			}
			visit(cands[0])
		}
	}

	visit(iface)
	if len(reqMap) == 0 {
		return nil, hasUnresolvedEmbed, contradicted
	}
	names := make([]string, 0, len(reqMap))
	for name := range reqMap {
		names = append(names, name)
	}
	sort.Strings(names)
	reqs = make([]goReqMethod, 0, len(names))
	for _, name := range names {
		reqs = append(reqs, reqMap[name])
	}
	return reqs, hasUnresolvedEmbed, contradicted
}

func extractGoImpPkgMap(meta map[string]string) map[string]string {
	if len(meta) == 0 {
		return nil
	}
	var out map[string]string
	for k, v := range meta {
		if strings.HasPrefix(k, "imp_pkg:") {
			qual := strings.TrimPrefix(k, "imp_pkg:")
			if qual != "" && v != "" {
				if out == nil {
					out = map[string]string{}
				}
				out[qual] = v
			}
		}
	}
	return out
}

func mergeGoImpPkgMaps(base, override map[string]string) map[string]string {
	if len(base) == 0 {
		return override
	}
	if len(override) == 0 {
		return base
	}
	out := make(map[string]string, len(base)+len(override))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range override {
		out[k] = v
	}
	return out
}

func isGoIdentStartByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func readGoSigIdent(s string, pos int) (ident string, next int) {
	i := pos
	for i < len(s) {
		if s[i] < utf8.RuneSelf {
			if isGoIdentStartByte(s[i]) || (i > pos && s[i] >= '0' && s[i] <= '9') {
				i++
				continue
			}
			break
		}
		r, w := utf8.DecodeRuneInString(s[i:])
		if unicode.IsLetter(r) || (i > pos && unicode.IsDigit(r)) {
			i += w
			continue
		}
		break
	}
	return s[pos:i], i
}

func isGoIdentStartAt(s string, pos int) bool {
	if pos >= len(s) {
		return false
	}
	if s[pos] < utf8.RuneSelf {
		return isGoIdentStartByte(s[pos])
	}
	r, _ := utf8.DecodeRuneInString(s[pos:])
	return unicode.IsLetter(r)
}

func readQuotedStringEnd(s string, pos int) int {
	i := pos + 1
	for i < len(s) {
		if s[i] == '\\' && i+1 < len(s) {
			i += 2
			continue
		}
		if s[i] == '"' {
			return i + 1
		}
		i++
	}
	return len(s)
}

func extractGoSigQualifiers(sig string) []string {
	if sig == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for i := 0; i < len(sig); {
		if sig[i] == '"' {
			i = readQuotedStringEnd(sig, i)
			continue
		}
		if !isGoIdentStartAt(sig, i) {
			if sig[i] >= '0' && sig[i] <= '9' {
				for i < len(sig) && ((sig[i] >= '0' && sig[i] <= '9') || sig[i] == '_') {
					i++
				}
				continue
			}
			i++
			continue
		}
		tok, next := readGoSigIdent(sig, i)
		i = next
		if i < len(sig) && sig[i] == '.' && isGoIdentStartAt(sig, i+1) {
			if !seen[tok] {
				seen[tok] = true
				out = append(out, tok)
			}
			_, nextSel := readGoSigIdent(sig, i+1)
			i = nextSel
		}
	}
	sort.Strings(out)
	return out
}

func analyzeGoCanonicalSig(sig string, pkgImports map[string]string, samePkg bool) (normalizedSig string, unknownQual bool, hasUnqualifiedCustom bool) {
	if sig == "" {
		return "", false, false
	}
	var b strings.Builder
	b.Grow(len(sig))

	for i := 0; i < len(sig); {
		if sig[i] == '"' {
			next := readQuotedStringEnd(sig, i)
			b.WriteString(sig[i:next])
			i = next
			continue
		}
		if !isGoIdentStartAt(sig, i) {
			if sig[i] >= '0' && sig[i] <= '9' {
				start := i
				for i < len(sig) && ((sig[i] >= '0' && sig[i] <= '9') || sig[i] == '_') {
					i++
				}
				b.WriteString(sig[start:i])
				continue
			}
			b.WriteByte(sig[i])
			i++
			continue
		}

		tok, next := readGoSigIdent(sig, i)
		i = next

		// Handle empty interface{} / struct{} or non-empty inline interface{...} / struct{...}.
		if (tok == "interface" || tok == "struct") && i < len(sig) && sig[i] == '{' {
			if i+1 < len(sig) && sig[i+1] == '}' {
				if tok == "interface" {
					b.WriteString("any")
				} else {
					b.WriteString("struct{}")
				}
				i += 2
				continue
			}
			if !samePkg {
				hasUnqualifiedCustom = true
			}
			b.WriteString(tok)
			continue
		}

		// Handle package-qualified type reference: <qual>.<Sel>.
		if i < len(sig) && sig[i] == '.' && isGoIdentStartAt(sig, i+1) {
			sel, nextSel := readGoSigIdent(sig, i+1)
			i = nextSel
			impPath := pkgImports[tok]
			if impPath != "" {
				b.WriteString(impPath)
				b.WriteByte('.')
				b.WriteString(sel)
			} else {
				if !samePkg {
					unknownQual = true
				}
				b.WriteString(tok)
				b.WriteByte('.')
				b.WriteString(sel)
			}
			continue
		}

		// Inline struct/interface field or method label ("Name:Type"): skip custom-type flag.
		if i < len(sig) && sig[i] == ':' {
			b.WriteString(tok)
			continue
		}

		if goTypeKeywords[tok] {
			b.WriteString(tok)
			continue
		}

		switch tok {
		case "byte":
			b.WriteString("uint8")
		case "rune":
			b.WriteString("int32")
		default:
			b.WriteString(tok)
			if !goPredeclaredTypes[tok] && !samePkg {
				hasUnqualifiedCustom = true
			}
		}
	}
	return b.String(), unknownQual, hasUnqualifiedCustom
}

func boolToStr(v bool) string {
	if v {
		return "true"
	}
	return "false"
}
