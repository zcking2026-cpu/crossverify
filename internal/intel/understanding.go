package intel

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"crossverify/internal/pathutil"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

const (
	defaultCompactGraphContextChars = 4000
	maxUnderstandingTextBytes       = 1024
)

var genericDocHeadings = map[string]bool{
	"overview":          true,
	"introduction":      true,
	"summary":           true,
	"requirements":      true,
	"requirement":       true,
	"features":          true,
	"feature":           true,
	"installation":      true,
	"install":           true,
	"setup":             true,
	"getting started":   true,
	"usage":             true,
	"testing":           true,
	"tests":             true,
	"architecture":      true,
	"design":            true,
	"contributing":      true,
	"license":           true,
	"changelog":         true,
	"table of contents": true,
	"roadmap":           true,
	"references":        true,
	"appendix":          true,
}

var genericRequirementStopwords = map[string]bool{
	"the": true, "and": true, "for": true, "with": true, "from": true, "into": true,
	"that": true, "this": true, "will": true, "must": true, "should": true, "shall": true,
	"can": true, "could": true, "would": true, "may": true, "might": true, "have": true,
	"has": true, "had": true, "are": true, "was": true, "were": true, "been": true,
	"being": true, "not": true, "all": true, "any": true, "each": true, "every": true,
	"when": true, "where": true, "while": true, "before": true, "after": true, "under": true,
	"over": true, "only": true, "also": true, "more": true, "most": true, "such": true,
	"than": true, "then": true, "them": true, "they": true, "their": true, "there": true,
	"via": true, "use": true, "uses": true, "used": true, "using": true,
	"support": true, "supports": true, "supported": true,
	"provide": true, "provides": true, "provided": true,
	"allow": true, "allows": true, "allowed": true,
	"enable": true, "enables": true, "enabled": true,
	"ensure": true, "ensures": true, "ensured": true,
	"system": true, "application": true, "project": true, "feature": true, "features": true,
	"requirement": true, "requirements": true, "module": true, "modules": true,
	"package": true, "packages": true, "service": true, "services": true,
	"endpoint": true, "endpoints": true, "handler": true, "handlers": true,
	"handle": true, "handles": true, "file": true, "files": true, "code": true,
	"data": true, "api": true, "apis": true, "pkg": true, "cmd": true, "internal": true,
	"src": true, "lib": true, "main": true, "init": true, "new": true, "get": true,
	"set": true, "run": true, "err": true, "error": true, "errors": true, "test": true,
	"tests": true, "func": true, "function": true, "type": true, "struct": true,
	"interface": true, "go": true, "v1": true, "v2": true, "id": true, "ok": true,
}

func isSensitiveModule(sb *sandbox.Sandbox, mod string) bool {
	if sb == nil {
		return false
	}
	norm := normalizeSlashPath(mod)
	if norm == "" || norm == "." {
		return false
	}
	return sb.IsSensitivePath(norm) || sb.IsSensitivePath(norm+"/_")
}

func filterSafePathSlice(sb *sandbox.Sandbox, paths []string) []string {
	norm := normalizeSourcePaths(paths...)
	if len(norm) == 0 {
		return nil
	}
	if sb == nil {
		return norm
	}
	out := make([]string, 0, len(norm))
	for _, p := range norm {
		if sb.IsSensitivePath(p) {
			continue
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func redactKnowledgeNode(n types.KnowledgeNode) types.KnowledgeNode {
	cp := types.CloneKnowledgeNode(n)
	cp.Name = redactText(cp.Name)
	cp.Signature = redactText(cp.Signature)
	cp.Summary = redactText(cp.Summary)
	if len(cp.Metadata) > 0 {
		redMeta := make(map[string]string, len(cp.Metadata))
		for k, v := range cp.Metadata {
			redMeta[k] = redactText(v)
		}
		cp.Metadata = redMeta
	}
	return cp
}

func redactUnderstandingClaim(c types.UnderstandingClaim) types.UnderstandingClaim {
	cp := types.CloneUnderstandingClaim(c)
	cp.ID = sanitizeText(cp.ID, 256)
	cp.Statement = sanitizeText(cp.Statement, maxUnderstandingTextBytes)
	cp.EvidenceRefs = normalizeSourcePaths(cp.EvidenceRefs...)
	return cp
}

func warningMentionsDeniedPath(w string, deniedPaths []string) bool {
	if w == "" || len(deniedPaths) == 0 {
		return false
	}
	lowW := strings.ToLower(strings.ReplaceAll(w, "\\", "/"))
	for _, dp := range deniedPaths {
		norm := normalizeSlashPath(dp)
		if norm == "" || norm == "." {
			continue
		}
		if strings.Contains(lowW, strings.ToLower(norm)) {
			return true
		}
		dir := moduleDirForPath(norm)
		if dir != "" && dir != "." && strings.Contains(lowW, strings.ToLower(dir)+"/") {
			return true
		}
	}
	return false
}

func isCodeModuleFile(relPath string, fs types.KnowledgeFileState) bool {
	switch fs.ExtractorKind {
	case ExtractorGoAST, ExtractorTSJSParser, ExtractorPythonParser, ExtractorRegexHeuristic:
		return true
	case ExtractorMetadataOnly:
		return isGoFilePath(relPath)
	default:
		return false
	}
}

func isFileMarkedTest(relPath string, safeNodes map[string]types.KnowledgeNode) bool {
	if strings.HasSuffix(strings.ToLower(relPath), "_test.go") || isTestFocusPath(relPath) {
		return true
	}
	if fn, ok := safeNodes["file:"+relPath]; ok && fn.Metadata["is_test"] == "true" {
		return true
	}
	return false
}

func pathMatchesAnyFocus(p string, safeFocusPaths []string) bool {
	norm := normalizeSlashPath(p)
	if norm == "" || norm == "." {
		return false
	}
	for _, fp := range safeFocusPaths {
		if norm == fp || strings.HasPrefix(norm, fp+"/") || path.Dir(norm) == fp {
			return true
		}
	}
	return false
}

func anyPathInSet(paths []string, set map[string]bool) bool {
	for _, p := range paths {
		if set[normalizeSlashPath(p)] {
			return true
		}
	}
	return false
}

func sortUnderstandingClaims(claims []types.UnderstandingClaim) {
	sort.Slice(claims, func(i, j int) bool {
		if claims[i].ID != claims[j].ID {
			return claims[i].ID < claims[j].ID
		}
		return claims[i].Statement < claims[j].Statement
	})
}

func sortKnowledgeNodesCanonical(nodes []types.KnowledgeNode) {
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Path != nodes[j].Path {
			return nodes[i].Path < nodes[j].Path
		}
		if nodes[i].Line != nodes[j].Line {
			return nodes[i].Line < nodes[j].Line
		}
		if nodes[i].Name != nodes[j].Name {
			return nodes[i].Name < nodes[j].Name
		}
		return nodes[i].ID < nodes[j].ID
	})
}

type moduleAccumulator struct {
	module        string
	langCounts    map[string]int
	files         map[string]bool
	testFiles     map[string]bool
	exportedCount int
	imports       map[string]bool
	stale         bool
}

func (m *moduleAccumulator) primaryLanguage() string {
	bestLang := ""
	bestCount := 0
	for lang, cnt := range m.langCounts {
		if lang == "" {
			continue
		}
		if cnt > bestCount || (cnt == bestCount && (bestLang == "" || lang < bestLang)) {
			bestLang = lang
			bestCount = cnt
		}
	}
	return bestLang
}

func (m *moduleAccumulator) sortedSourcePaths() []string {
	out := make([]string, 0, len(m.files))
	for p := range m.files {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func (m *moduleAccumulator) sortedTestPaths() []string {
	out := make([]string, 0, len(m.testFiles))
	for p := range m.testFiles {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func (m *moduleAccumulator) sortedImports() []string {
	if len(m.imports) == 0 {
		return nil
	}
	out := make([]string, 0, len(m.imports))
	for imp := range m.imports {
		out = append(out, imp)
	}
	sort.Strings(out)
	return out
}

type safeGraphView struct {
	safeFiles        map[string]types.KnowledgeFileState
	deniedGraphPaths []string
	safeNodes        map[string]types.KnowledgeNode
	safeEdges        []types.KnowledgeEdge
	modules          map[string]*moduleAccumulator
}

func buildSafeGraphView(sb *sandbox.Sandbox, g *types.ProjectKnowledgeGraph) safeGraphView {
	view := safeGraphView{
		safeFiles: make(map[string]types.KnowledgeFileState),
		safeNodes: make(map[string]types.KnowledgeNode),
		modules:   make(map[string]*moduleAccumulator),
	}
	if sb == nil || g == nil {
		return view
	}

	for rawPath, fs := range g.Files {
		norm := normalizeSlashPath(rawPath)
		if norm == "" || norm == "." {
			continue
		}
		if sb.IsSensitivePath(norm) || (fs.Path != "" && sb.IsSensitivePath(fs.Path)) {
			view.deniedGraphPaths = append(view.deniedGraphPaths, norm)
			continue
		}
		fsCopy := fs
		fsCopy.Path = norm
		view.safeFiles[norm] = fsCopy
	}
	sort.Strings(view.deniedGraphPaths)

	for id, n := range g.Nodes {
		if !isSafeGraphNode(sb, n) {
			continue
		}
		if n.Module != "" && isSensitiveModule(sb, n.Module) {
			continue
		}
		if n.Kind == types.NodeModule && isSensitiveModule(sb, n.Name) {
			continue
		}
		cp := redactKnowledgeNode(n)
		stripSensitiveNodeMetadata(sb, &cp)
		view.safeNodes[id] = cp
	}

	ensureModule := func(mod string) *moduleAccumulator {
		acc, ok := view.modules[mod]
		if !ok {
			acc = &moduleAccumulator{
				module:     mod,
				langCounts: map[string]int{},
				files:      map[string]bool{},
				testFiles:  map[string]bool{},
				imports:    map[string]bool{},
			}
			view.modules[mod] = acc
		}
		return acc
	}

	// Build module inventory strictly from safe code/test files so denied sibling files never leak.
	for p, fs := range view.safeFiles {
		if !isCodeModuleFile(p, fs) {
			continue
		}
		mod := moduleDirForPath(p)
		if isSensitiveModule(sb, mod) {
			continue
		}
		acc := ensureModule(mod)
		acc.files[p] = true
		if fs.Language != "" {
			acc.langCounts[fs.Language]++
		}
		if isFileMarkedTest(p, view.safeNodes) {
			acc.testFiles[p] = true
		}
		if fs.Stale || fs.HintReused || !fs.ContentDigestVerified {
			acc.stale = true
		}
	}

	// Pick up module node metadata/staleness for safe modules.
	for _, n := range view.safeNodes {
		if n.Kind == types.NodeModule {
			mod := normalizeSlashPath(n.Module)
			if mod == "" {
				mod = normalizeSlashPath(n.Name)
			}
			if mod == "" || isSensitiveModule(sb, mod) {
				continue
			}
			if acc, ok := view.modules[mod]; ok {
				if n.Stale {
					acc.stale = true
				}
				if lang := n.Metadata["language"]; lang != "" && len(acc.langCounts) == 0 {
					acc.langCounts[lang]++
				}
			}
		}
	}

	// Count directly observed exported declarations per safe module (excluding heuristic NodeAPI matches).
	for _, n := range view.safeNodes {
		if !n.Exported {
			continue
		}
		switch n.Kind {
		case types.NodeFunction, types.NodeDataModel:
			if n.Path != "" && isFileMarkedTest(n.Path, view.safeNodes) {
				continue
			}
			mod := normalizeSlashPath(n.Module)
			if mod == "" && n.Path != "" {
				mod = moduleDirForPath(n.Path)
			}
			if acc, ok := view.modules[mod]; ok {
				acc.exportedCount++
			}
		}
	}

	// Collect safe live edges and module imports.
	for _, e := range g.Edges {
		if !isSafeGraphEdge(sb, e) {
			continue
		}
		if isSensitiveEdgeEndpoint(sb, e.FromID) || isSensitiveEdgeEndpoint(sb, e.ToID) {
			continue
		}
		if strings.HasPrefix(e.FromID, "module:") {
			fromMod := normalizeSlashPath(strings.TrimPrefix(e.FromID, "module:"))
			if isSensitiveModule(sb, fromMod) {
				continue
			}
			if _, ok := view.modules[fromMod]; !ok {
				continue
			}
		} else if _, ok := view.safeNodes[e.FromID]; !ok {
			continue
		}

		resolvedToID := e.ToID
		if e.Kind == types.EdgeImports {
			if projected, ok := resolveProjectedModuleTargetID(sb, e, view.safeNodes, view.safeFiles); ok && projected != "" {
				resolvedToID = projected
			}
		}
		if isSensitiveEdgeEndpoint(sb, resolvedToID) {
			continue
		}
		if strings.HasPrefix(resolvedToID, "module:") {
			toMod := normalizeSlashPath(strings.TrimPrefix(resolvedToID, "module:"))
			if isSensitiveModule(sb, toMod) {
				continue
			}
			if _, ok := view.modules[toMod]; !ok {
				continue
			}
		} else if _, ok := view.safeNodes[resolvedToID]; !ok {
			continue
		}

		cp := types.CloneKnowledgeEdge(e)
		cp.ToID = resolvedToID
		if len(cp.Metadata) > 0 {
			stripSensitiveMetadataMap(sb, cp.Metadata)
			redMeta := make(map[string]string, len(cp.Metadata))
			for k, v := range cp.Metadata {
				redMeta[k] = redactText(v)
			}
			if len(redMeta) > 0 {
				cp.Metadata = redMeta
			} else {
				cp.Metadata = nil
			}
		}
		view.safeEdges = append(view.safeEdges, cp)

		if cp.Kind == types.EdgeImports && strings.HasPrefix(cp.FromID, "module:") {
			fromMod := normalizeSlashPath(strings.TrimPrefix(cp.FromID, "module:"))
			if acc, ok := view.modules[fromMod]; ok {
				impLabel := strings.TrimSpace(cp.Metadata["import_path"])
				if impLabel == "" {
					impLabel = stripNodePrefix(cp.ToID)
				}
				impLabel = redactText(impLabel)
				if impLabel != "" && !sb.IsSensitivePath(impLabel) && !isSensitiveModule(sb, impLabel) {
					acc.imports[impLabel] = true
				}
			}
		}
	}
	sort.Slice(view.safeEdges, func(i, j int) bool {
		if view.safeEdges[i].ID != view.safeEdges[j].ID {
			return view.safeEdges[i].ID < view.safeEdges[j].ID
		}
		return string(view.safeEdges[i].Kind) < string(view.safeEdges[j].Kind)
	})

	return view
}

func splitIdentifierTokens(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	var cur []rune
	runes := []rune(s)
	flush := func() {
		if len(cur) == 0 {
			return
		}
		tok := strings.ToLower(string(cur))
		cur = cur[:0]
		if len(tok) >= 2 {
			out = append(out, tok)
			if len(tok) >= 4 && strings.HasSuffix(tok, "s") && !strings.HasSuffix(tok, "ss") {
				out = append(out, tok[:len(tok)-1])
			}
		}
	}
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if len(cur) > 0 && unicode.IsUpper(r) {
			prev := runes[i-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower) {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return out
}

type verifiedCodeIndex struct {
	exactPhrases map[string]bool // lowercased exact routes, full symbols, module paths
	tokens       map[string]bool // lowercased domain tokens
}

func buildVerifiedCodeIndex(
	g *types.ProjectKnowledgeGraph,
	view safeGraphView,
	staleSet map[string]bool,
) verifiedCodeIndex {
	idx := verifiedCodeIndex{
		exactPhrases: map[string]bool{},
		tokens:       map[string]bool{},
	}
	if g == nil || g.HintOnly {
		return idx
	}

	isVerifiedFile := func(p string) bool {
		norm := normalizeSlashPath(p)
		fs, ok := view.safeFiles[norm]
		if !ok {
			return false
		}
		if !fs.ContentDigestVerified || fs.Stale || fs.HintReused || staleSet[norm] {
			return false
		}
		return isCodeModuleFile(norm, fs)
	}

	addTokens := func(raw string) {
		for _, tok := range splitIdentifierTokens(raw) {
			if len(tok) < 3 || genericRequirementStopwords[tok] {
				continue
			}
			idx.tokens[tok] = true
		}
	}

	for mod, acc := range view.modules {
		hasVerified := false
		for p := range acc.files {
			if isVerifiedFile(p) {
				hasVerified = true
				base := strings.TrimSuffix(path.Base(p), path.Ext(p))
				addTokens(base)
			}
		}
		if !hasVerified {
			continue
		}
		if mod != "" && mod != "." {
			idx.exactPhrases[strings.ToLower(mod)] = true
			addTokens(mod)
		}
		if mn, ok := view.safeNodes["module:"+mod]; ok && !mn.Stale {
			if pkg := mn.Metadata["package"]; pkg != "" {
				addTokens(pkg)
			}
		}
	}

	for _, n := range view.safeNodes {
		if n.Stale {
			continue
		}
		switch n.Kind {
		case types.NodeFunction, types.NodeAPI, types.NodeDataModel, types.NodeFeature:
			if n.Path != "" && !isVerifiedFile(n.Path) {
				continue
			}
			if len(n.SourcePaths) > 0 {
				allVerified := true
				for _, sp := range n.SourcePaths {
					if !isVerifiedFile(sp) {
						allVerified = false
						break
					}
				}
				if !allVerified {
					continue
				}
			}
			lowName := strings.ToLower(strings.TrimSpace(n.Name))
			if len(lowName) >= 3 && !genericRequirementStopwords[lowName] {
				idx.exactPhrases[lowName] = true
			}
			addTokens(n.Name)
		}
	}

	return idx
}

func requirementHasVerifiedCodeMatch(statement string, idx verifiedCodeIndex) bool {
	if len(idx.exactPhrases) == 0 && len(idx.tokens) == 0 {
		return false
	}
	lowStmt := strings.ToLower(statement)
	for phrase := range idx.exactPhrases {
		if strings.Contains(phrase, "/") || strings.Contains(phrase, "_") {
			if strings.Contains(lowStmt, phrase) {
				return true
			}
		}
	}
	// Check exact word matches and domain token matches.
	for _, rawWord := range strings.FieldsFunc(lowStmt, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' && r != '/' && r != '-'
	}) {
		word := strings.Trim(rawWord, "-_/")
		if word == "" {
			continue
		}
		if idx.exactPhrases[word] {
			return true
		}
		if strings.HasPrefix(rawWord, "/") && idx.exactPhrases[rawWord] {
			return true
		}
	}
	for _, tok := range splitIdentifierTokens(statement) {
		if len(tok) < 3 || genericRequirementStopwords[tok] {
			continue
		}
		if idx.tokens[tok] || idx.exactPhrases[tok] {
			return true
		}
	}
	return false
}

func isEntrypointFile(relPath string, safeNodes map[string]types.KnowledgeNode) bool {
	if isFileMarkedTest(relPath, safeNodes) {
		return false
	}
	if fn, ok := safeNodes["file:"+relPath]; ok {
		if fn.Metadata["language"] == "go" && fn.Metadata["package"] == "main" {
			return true
		}
	}
	low := strings.ToLower(relPath)
	base := path.Base(low)
	if strings.HasPrefix(low, "cmd/") && base == "main.go" {
		return true
	}
	switch base {
	case "main.py", "main.rs", "app.py":
		return true
	}
	return false
}

func isVerifiedGoEntrypointFile(
	relPath string,
	safeNodes map[string]types.KnowledgeNode,
	safeFiles map[string]types.KnowledgeFileState,
) bool {
	norm := normalizeSlashPath(relPath)
	if norm == "" || isFileMarkedTest(norm, safeNodes) {
		return false
	}
	fs, ok := safeFiles[norm]
	if !ok || fs.ExtractorKind != ExtractorGoAST {
		return false
	}
	fn, ok := safeNodes["file:"+norm]
	if !ok {
		return false
	}
	return fn.Metadata["language"] == "go" &&
		fn.Metadata["package"] == "main" &&
		fn.Metadata["has_go_func_main"] == "true"
}

func claimIDStable(prefix, key string) string {
	clean := sanitizeText(key, 180)
	clean = strings.ReplaceAll(clean, " ", "_")
	return prefix + ":" + clean
}

// BuildUnderstanding synthesizes an epistemically stratified ProjectUnderstanding directly from a
// ProjectKnowledgeGraph with live deny-policy filtering, exhaustive scope revalidation, and
// per-claim positive closure verification (F-004, F-008).
func BuildUnderstanding(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	focusPaths []string,
	crossRefs []types.CrossSessionRef,
	maxFiles int,
) (types.ProjectUnderstanding, error) {
	if sb == nil {
		return types.ProjectUnderstanding{}, errors.New("sandbox is nil")
	}
	if g == nil {
		return types.ProjectUnderstanding{}, errors.New("knowledge graph is nil")
	}

	view := buildSafeGraphView(sb, g)

	var warnings []string
	if len(view.deniedGraphPaths) > 0 {
		warnings = appendUniqueWarning(warnings, "filtered sensitive paths from knowledge graph under active deny policy")
	}

	// Filter and normalize focusPaths.
	// Convention: focusPaths == nil => omitted (scan workspace);
	// focusPaths != nil && len(safeFocusPaths) == 0 (empty slice, blank entries, dot, outside root, or all denied)
	// => explicit empty/invalid focus (fail closed with zero scanned files and zero false absence gaps).
	focusProvided := focusPaths != nil
	safeFocusPaths, hadSensitiveFocus := normalizeQueryTargetPaths(sb, focusPaths)
	if hadSensitiveFocus {
		warnings = appendUniqueWarning(warnings, "filtered sensitive focus path from understanding scope")
	}
	hasFocus := len(safeFocusPaths) > 0
	focusEmptyAfterFilter := focusProvided && len(safeFocusPaths) == 0
	if focusEmptyAfterFilter {
		warnings = appendUniqueWarning(warnings, "no valid non-sensitive focus paths remained after filtering")
	}

	// Determine focused modules when focusPaths is provided.
	focusModules := make(map[string]bool)
	if hasFocus {
		for _, fp := range safeFocusPaths {
			for mod := range view.modules {
				if mod == fp || strings.HasPrefix(mod, fp+"/") {
					focusModules[mod] = true
				}
			}
			if fs, exists := view.safeFiles[fp]; exists {
				if isCodeModuleFile(fp, fs) {
					mod := moduleDirForPath(fp)
					if _, ok := view.modules[mod]; ok {
						focusModules[mod] = true
					}
				}
			} else if !isDocFocusPath(fp) {
				if mod := moduleDirForPath(fp); mod != "" && mod != "." {
					if _, ok := view.modules[mod]; ok {
						focusModules[mod] = true
					}
				}
			}
			for p, fs := range view.safeFiles {
				if strings.HasPrefix(p, fp+"/") && isCodeModuleFile(p, fs) {
					mod := moduleDirForPath(p)
					if _, ok := view.modules[mod]; ok {
						focusModules[mod] = true
					}
				}
			}
		}
	}

	inFocusModule := func(mod string) bool {
		if focusEmptyAfterFilter {
			return false
		}
		if !hasFocus {
			return true
		}
		return focusModules[mod]
	}

	inFocusPath := func(p string) bool {
		if focusEmptyAfterFilter {
			return false
		}
		if !hasFocus {
			return true
		}
		if pathMatchesAnyFocus(p, safeFocusPaths) {
			return true
		}
		mod := moduleDirForPath(p)
		return focusModules[mod]
	}

	inFocusNode := func(n types.KnowledgeNode) bool {
		if focusEmptyAfterFilter {
			return false
		}
		if !hasFocus {
			return true
		}
		if n.Path != "" && inFocusPath(n.Path) {
			return true
		}
		if n.Module != "" && focusModules[normalizeSlashPath(n.Module)] {
			return true
		}
		for _, sp := range n.SourcePaths {
			if inFocusPath(sp) {
				return true
			}
		}
		return false
	}

	// Collect code/manifest scope paths vs markdown doc paths for RevalidateExhaustiveScope.
	// Markdown files are excluded from codeScopePaths when code/manifest files exist so
	// clean Go workspaces containing README.md can verify exhaustive code/testing claims (F-004),
	// while live workspace walk inside RevalidateExhaustiveScope still detects any drift in README.md.
	var nonDocScopePaths []string
	var docScopePaths []string
	for p, fs := range view.safeFiles {
		if !inFocusPath(p) {
			continue
		}
		if fs.ExtractorKind == ExtractorMarkdown {
			docScopePaths = append(docScopePaths, p)
		} else {
			nonDocScopePaths = append(nonDocScopePaths, p)
		}
	}
	if hasFocus {
		for _, fp := range safeFocusPaths {
			if _, exists := view.safeFiles[fp]; exists {
				continue
			}
			matchedPrefix := false
			for p := range view.safeFiles {
				if strings.HasPrefix(p, fp+"/") {
					matchedPrefix = true
					break
				}
			}
			if !matchedPrefix && !isDocFocusPath(fp) {
				nonDocScopePaths = append(nonDocScopePaths, fp)
			}
		}
	}
	nonDocScopePaths = normalizeSourcePaths(nonDocScopePaths...)
	docScopePaths = normalizeSourcePaths(docScopePaths...)

	var scopePaths []string
	switch {
	case len(nonDocScopePaths) > 0:
		scopePaths = nonDocScopePaths
	case len(docScopePaths) > 0:
		scopePaths = docScopePaths
	case hasFocus:
		scopePaths = safeFocusPaths
	}

	exhaustiveConfirmed, closureValid, inventoryDrifted, rawStalePaths, revalWarnings :=
		RevalidateExhaustiveScope(sb, g, scopePaths, maxFiles)

	staleSet := make(map[string]bool)
	for _, sp := range filterSafePathSlice(sb, rawStalePaths) {
		staleSet[sp] = true
	}
	if len(docScopePaths) > 0 {
		if _, docStale := RevalidatePositivePaths(sb, g, docScopePaths); len(docStale) > 0 {
			for _, sp := range filterSafePathSlice(sb, docStale) {
				staleSet[sp] = true
			}
		}
	}

	for _, w := range revalWarnings {
		if !warningMentionsDeniedPath(w, view.deniedGraphPaths) {
			warnings = appendUniqueWarning(warnings, redactText(w))
		}
	}
	for _, w := range g.Warnings {
		if !warningMentionsDeniedPath(w, view.deniedGraphPaths) {
			warnings = appendUniqueWarning(warnings, redactText(w))
		}
	}

	// Run bounded business workflow analysis (read-only on Sandbox + ProjectKnowledgeGraph).
	var wfMap *types.BusinessWorkflowMap
	if focusEmptyAfterFilter {
		wfMap = AnalyzeBusinessWorkflows(sb, g, focusPaths)
	} else {
		wfMap = AnalyzeBusinessWorkflows(sb, g, safeFocusPaths)
	}
	codeownersRules := loadCodeownersRules(sb)

	// Build scoped Modules list and TestingProfile.
	modules := make([]types.ModuleSummary, 0, len(view.modules))
	modSourcePaths := make(map[string][]string, len(view.modules))
	modTestPaths := make(map[string][]string, len(view.modules))
	modStale := make(map[string]bool, len(view.modules))

	for mod, acc := range view.modules {
		if !inFocusModule(mod) {
			continue
		}
		srcPaths := acc.sortedSourcePaths()
		testPaths := acc.sortedTestPaths()
		isStale := acc.stale || g.HintOnly || anyPathInSet(srcPaths, staleSet)
		if !isStale && len(srcPaths) > 0 {
			if ok, posStale := RevalidatePositivePaths(sb, g, srcPaths); !ok {
				isStale = true
				for _, sp := range filterSafePathSlice(sb, posStale) {
					staleSet[sp] = true
				}
			}
		}
		modSourcePaths[mod] = srcPaths
		modTestPaths[mod] = testPaths
		modStale[mod] = isStale

		owners := resolveModuleOwners(sb, mod, srcPaths, codeownersRules)
		responsibility := deriveModuleResponsibility(mod, srcPaths, view.safeNodes, wfMap)

		modules = append(modules, types.ModuleSummary{
			Module:          mod,
			Language:        acc.primaryLanguage(),
			FileCount:       len(srcPaths),
			TestFileCount:   len(testPaths),
			ExportedSymbols: acc.exportedCount,
			Imports:         acc.sortedImports(),
			SourcePaths:     srcPaths,
			Owners:          owners,
			Responsibility:  responsibility,
			Stale:           isStale,
		})
	}
	sort.Slice(modules, func(i, j int) bool { return modules[i].Module < modules[j].Module })

	// Compute TestingProfile across scoped modules.
	testFilesInScope := make(map[string]bool)
	testFuncsByModule := make(map[string]int)
	totalTestFuncs := 0
	testedByEdge := make(map[string]bool)

	for _, m := range modules {
		for _, tp := range modTestPaths[m.Module] {
			testFilesInScope[tp] = true
		}
	}
	for _, n := range view.safeNodes {
		if n.Kind != types.NodeTest {
			continue
		}
		if !inFocusNode(n) {
			continue
		}
		totalTestFuncs++
		mod := normalizeSlashPath(n.Module)
		if mod == "" && n.Path != "" {
			mod = moduleDirForPath(n.Path)
		}
		if mod != "" {
			testFuncsByModule[mod]++
		}
		if n.Path != "" && !sb.IsSensitivePath(n.Path) {
			testFilesInScope[normalizeSlashPath(n.Path)] = true
		}
	}
	for _, e := range view.safeEdges {
		if e.Kind == types.EdgeTests && strings.HasPrefix(e.ToID, "module:") {
			targetMod := normalizeSlashPath(strings.TrimPrefix(e.ToID, "module:"))
			if inFocusModule(targetMod) {
				testedByEdge[targetMod] = true
			}
		}
	}

	var testedModules []string
	var untestedModules []string
	for _, m := range modules {
		if m.TestFileCount > 0 || testFuncsByModule[m.Module] > 0 || testedByEdge[m.Module] {
			testedModules = append(testedModules, m.Module)
		} else if m.FileCount > m.TestFileCount {
			untestedModules = append(untestedModules, m.Module)
		}
	}
	sort.Strings(testedModules)
	sort.Strings(untestedModules)

	testingTier := types.EpistemicInferred
	if exhaustiveConfirmed && !focusEmptyAfterFilter {
		testingTier = types.EpistemicConfirmed
	}
	testingProfile := types.TestingProfile{
		TotalTestFiles:     len(testFilesInScope),
		TotalTestFunctions: totalTestFuncs,
		TestedModules:      testedModules,
		UntestedModules:    untestedModules,
		EpistemicTier:      testingTier,
	}

	// Collect Entrypoints, APIs, DataModels.
	entrypointSet := make(map[string]bool)
	var apis []types.KnowledgeNode
	var dataModels []types.KnowledgeNode
	var projectNodes []types.KnowledgeNode

	for _, n := range view.safeNodes {
		switch n.Kind {
		case types.NodeFunction:
			if n.Metadata["language"] != "go" && n.Name == "main" && n.Metadata["receiver"] == "" && n.Path != "" && !isFileMarkedTest(n.Path, view.safeNodes) {
				if inFocusNode(n) && !sb.IsSensitivePath(n.Path) {
					entrypointSet[normalizeSlashPath(n.Path)] = true
				}
			}
		case types.NodeFile:
			if n.Path != "" && inFocusNode(n) && !sb.IsSensitivePath(n.Path) && isEntrypointFile(n.Path, view.safeNodes) {
				entrypointSet[normalizeSlashPath(n.Path)] = true
			}
		case types.NodeAPI:
			if !inFocusNode(n) {
				continue
			}
			cp := redactKnowledgeNode(n)
			cp.SourcePaths = filterSafePathSlice(sb, cp.SourcePaths)
			if len(cp.SourcePaths) == 0 && cp.Path != "" && !sb.IsSensitivePath(cp.Path) {
				cp.SourcePaths = []string{normalizeSlashPath(cp.Path)}
			}
			cp.Stale = cp.Stale || g.HintOnly || anyPathInSet(cp.SourcePaths, staleSet)
			apis = append(apis, cp)
		case types.NodeDataModel:
			if !inFocusNode(n) {
				continue
			}
			cp := redactKnowledgeNode(n)
			cp.SourcePaths = filterSafePathSlice(sb, cp.SourcePaths)
			if len(cp.SourcePaths) == 0 && cp.Path != "" && !sb.IsSensitivePath(cp.Path) {
				cp.SourcePaths = []string{normalizeSlashPath(cp.Path)}
			}
			cp.Stale = cp.Stale || g.HintOnly || anyPathInSet(cp.SourcePaths, staleSet)
			dataModels = append(dataModels, cp)
		case types.NodeProject:
			if focusEmptyAfterFilter {
				continue
			}
			if !hasFocus || inFocusNode(n) {
				projectNodes = append(projectNodes, redactKnowledgeNode(n))
			}
		}
	}

	entrypoints := make([]string, 0, len(entrypointSet))
	for ep := range entrypointSet {
		entrypoints = append(entrypoints, ep)
	}
	sort.Strings(entrypoints)
	sortKnowledgeNodesCanonical(apis)
	sortKnowledgeNodesCanonical(dataModels)
	sortKnowledgeNodesCanonical(projectNodes)

	// Per-claim live verification helper strictly enforcing F-004 & F-008.
	var confirmedFacts []types.UnderstandingClaim
	var inferredRequirements []types.UnderstandingClaim

	addStructuralClaim := func(id, statement, sourceKind string, evidenceRefs []string, nodeStale bool, requireExhaustive bool) {
		safeRefs := filterSafePathSlice(sb, evidenceRefs)
		if len(safeRefs) == 0 || pathListHasSensitive(sb, evidenceRefs) {
			return
		}
		cleanStmt := sanitizeText(statement, maxUnderstandingTextBytes)
		if cleanStmt == "" {
			return
		}

		posValid, posStale := RevalidatePositivePaths(sb, g, safeRefs)
		for _, sp := range filterSafePathSlice(sb, posStale) {
			staleSet[sp] = true
		}

		isStale := !posValid || nodeStale || g.HintOnly
		allAuthoritative := true
		hasHeuristic := false
		hasMarkdown := false

		for _, ref := range safeRefs {
			fs, ok := view.safeFiles[ref]
			if !ok || !fs.ContentDigestVerified || fs.Stale || fs.HintReused {
				isStale = true
				allAuthoritative = false
				continue
			}
			switch fs.ExtractorKind {
			case ExtractorMarkdown:
				hasMarkdown = true
				allAuthoritative = false
			case ExtractorRegexHeuristic, ExtractorTSJSParser, ExtractorPythonParser:
				hasHeuristic = true
				allAuthoritative = false
			case ExtractorManifest:
				if sourceKind != "manifest" {
					allAuthoritative = false
				}
			case ExtractorGoAST:
				if sourceKind != "ast_code" && sourceKind != "test_code" {
					allAuthoritative = false
				}
			default:
				allAuthoritative = false
			}
		}

		if hasMarkdown {
			return
		}

		if !isStale && allAuthoritative && (!requireExhaustive || exhaustiveConfirmed) &&
			(sourceKind == "ast_code" || sourceKind == "test_code" || sourceKind == "manifest") {
			confirmedFacts = append(confirmedFacts, types.UnderstandingClaim{
				ID:            id,
				Statement:     cleanStmt,
				EpistemicTier: types.EpistemicConfirmed,
				SourceKind:    sourceKind,
				EvidenceRefs:  safeRefs,
				Stale:         false,
			})
			return
		}

		outKind := sourceKind
		if hasHeuristic && !allAuthoritative {
			outKind = "heuristic"
		}
		downgradedStmt := cleanStmt
		if isStale {
			downgradedStmt = sanitizeText("[stale/unverified] "+cleanStmt, maxUnderstandingTextBytes)
		}
		inferredRequirements = append(inferredRequirements, types.UnderstandingClaim{
			ID:            id,
			Statement:     downgradedStmt,
			EpistemicTier: types.EpistemicInferred,
			SourceKind:    outKind,
			EvidenceRefs:  safeRefs,
			Stale:         isStale,
		})
	}

	// Count direct dependencies per project node from safe edges.
	depsByProject := make(map[string]int)
	for _, e := range view.safeEdges {
		if e.Kind == types.EdgeDependsOn {
			depsByProject[e.FromID]++
		}
	}
	for _, pn := range projectNodes {
		eco := pn.Metadata["ecosystem"]
		if eco == "" {
			eco = "project"
		}
		stmt := fmt.Sprintf("Manifest %s declares %s project %s (%d declared dependencies)",
			pn.Path, eco, pn.Name, depsByProject[pn.ID])
		addStructuralClaim(claimIDStable("fact:manifest", pn.ID), stmt, "manifest", pn.SourcePaths, pn.Stale, false)
	}

	for _, m := range modules {
		lang := m.Language
		if lang == "" {
			lang = "unknown"
		}
		var stmt string
		if exhaustiveConfirmed {
			stmt = fmt.Sprintf("Module %s (%s) contains %d file(s) (%d test file(s)) and %d exported declaration(s)",
				m.Module, lang, m.FileCount, m.TestFileCount, m.ExportedSymbols)
		} else {
			stmt = fmt.Sprintf("Indexed graph currently observes %d file(s) (%d test file(s)) and %d exported declaration(s) in module %s (%s; inventory incomplete/non-exhaustive)",
				m.FileCount, m.TestFileCount, m.ExportedSymbols, m.Module, lang)
		}
		addStructuralClaim(claimIDStable("fact:module", m.Module), stmt, "ast_code", m.SourcePaths, m.Stale, true)
	}

	for _, ep := range entrypoints {
		epNodeStale := false
		if fn, ok := view.safeNodes["file:"+ep]; ok && fn.Stale {
			epNodeStale = true
		}
		if isVerifiedGoEntrypointFile(ep, view.safeNodes, view.safeFiles) {
			stmt := fmt.Sprintf("Executable entrypoint defined at %s", ep)
			addStructuralClaim(claimIDStable("fact:entrypoint", ep), stmt, "ast_code", []string{ep}, epNodeStale, false)
		} else {
			stmt := fmt.Sprintf("Candidate executable entrypoint at %s (filename/package heuristic; no verified entrypoint AST)", ep)
			addStructuralClaim(claimIDStable("fact:entrypoint", ep), stmt, "heuristic", []string{ep}, epNodeStale, false)
		}
	}

	for _, api := range apis {
		apiKind := api.Metadata["api_kind"]
		if apiKind == "" {
			apiKind = "api"
		}
		loc := api.Path
		if api.Line > 0 {
			loc = fmt.Sprintf("%s:%d", api.Path, api.Line)
		}
		stmt := fmt.Sprintf("Candidate %s registration/call site %s observed in module %s at %s (heuristic selector/struct match)", apiKind, api.Name, api.Module, loc)
		addStructuralClaim(claimIDStable("fact:api", api.ID), stmt, "heuristic", api.SourcePaths, api.Stale, false)
	}

	for _, dm := range dataModels {
		typeKind := dm.Metadata["type_kind"]
		if typeKind == "" {
			typeKind = "type"
		}
		loc := dm.Path
		if dm.Line > 0 {
			loc = fmt.Sprintf("%s:%d", dm.Path, dm.Line)
		}
		stmt := fmt.Sprintf("Module %s defines exported %s %s at %s", dm.Module, typeKind, dm.Name, loc)
		addStructuralClaim(claimIDStable("fact:model", dm.ID), stmt, "ast_code", dm.SourcePaths, dm.Stale, false)
	}

	for _, mod := range testedModules {
		tPaths := modTestPaths[mod]
		if len(tPaths) == 0 {
			continue
		}
		var stmt string
		if exhaustiveConfirmed {
			stmt = fmt.Sprintf("Module %s has %d test file(s) defining %d test function(s)",
				mod, len(tPaths), testFuncsByModule[mod])
		} else {
			stmt = fmt.Sprintf("Indexed graph currently observes %d test file(s) defining %d test function(s) in module %s (inventory incomplete/non-exhaustive)",
				len(tPaths), testFuncsByModule[mod], mod)
		}
		addStructuralClaim(claimIDStable("fact:tests", mod), stmt, "test_code", tPaths, modStale[mod], true)
	}

	// Stratify extracted BusinessWorkflows claims into ConfirmedFacts (direct Go AST facts)
	// vs InferredRequirements (multi-hop / heuristic / TS / JS / Python workflows, INV-13),
	// preserving all 4 epistemic tiers (CONFIRMED, STRONGLY_SUPPORTED, INFERRED, SPECULATIVE).
	preserveWorkflowClaimTier := func(raw types.EpistemicTier, isStale bool) types.EpistemicTier {
		if !raw.IsValid() || raw == types.EpistemicConfirmed {
			if isStale || g.HintOnly {
				return types.EpistemicInferred
			}
			return types.EpistemicStronglySupported
		}
		if raw == types.EpistemicStronglySupported && (isStale || g.HintOnly) {
			return types.EpistemicInferred
		}
		return raw
	}
	if wfMap != nil {
		for _, ent := range wfMap.Entities {
			if !inFocusPath(ent.Path) {
				continue
			}
			var stmt string
			if len(ent.States) > 0 {
				stmt = fmt.Sprintf("Business entity %s in %s tracks states [%s]", ent.Name, ent.Module, strings.Join(ent.States, ", "))
			} else if len(ent.StatusFields) > 0 {
				stmt = fmt.Sprintf("Business entity %s in %s declares status field(s) [%s]", ent.Name, ent.Module, strings.Join(ent.StatusFields, ", "))
			} else {
				stmt = fmt.Sprintf("Business entity %s in %s participates in domain lifecycle", ent.Name, ent.Module)
			}
			entStale := modStale[ent.Module] || g.HintOnly
			if ent.EpistemicTier == types.EpistemicConfirmed {
				addStructuralClaim(claimIDStable("fact:wf_entity", ent.ID), stmt, "ast_code", []string{ent.Path}, modStale[ent.Module], false)
			} else if refs := filterSafePathSlice(sb, []string{ent.Path}); len(refs) > 0 {
				tier := preserveWorkflowClaimTier(ent.EpistemicTier, entStale)
				srcKind := "heuristic"
				if tier == types.EpistemicStronglySupported && isGoFilePath(ent.Path) {
					srcKind = "ast_code"
				}
				inferredRequirements = append(inferredRequirements, types.UnderstandingClaim{
					ID:            claimIDStable("inferred:wf_entity", ent.ID),
					Statement:     sanitizeText(stmt, maxUnderstandingTextBytes),
					EpistemicTier: tier,
					SourceKind:    srcKind,
					EvidenceRefs:  refs,
					Stale:         entStale,
				})
			}
		}

		for _, tr := range wfMap.StateTransitions {
			trPath := ParseCitationPath(tr.EvidenceRef)
			if trPath == "" || !inFocusPath(trPath) {
				continue
			}
			stmt := fmt.Sprintf("Function %s transitions %s to state %s", tr.TriggerSymbol, tr.Entity, tr.ToState)
			if tr.FromState != "" {
				stmt = fmt.Sprintf("Function %s transitions %s from %s to %s", tr.TriggerSymbol, tr.Entity, tr.FromState, tr.ToState)
			}
			trMod := moduleDirForPath(trPath)
			trStale := modStale[trMod] || anyPathInSet([]string{trPath}, staleSet) || g.HintOnly
			if tr.EpistemicTier == types.EpistemicConfirmed {
				addStructuralClaim(claimIDStable("fact:wf_transition", tr.EvidenceRef+":"+tr.ToState), stmt, "ast_code", []string{trPath}, modStale[trMod], false)
			} else if refs := filterSafePathSlice(sb, []string{trPath}); len(refs) > 0 {
				tier := preserveWorkflowClaimTier(tr.EpistemicTier, trStale)
				srcKind := "heuristic"
				if tier == types.EpistemicStronglySupported && isGoFilePath(trPath) {
					srcKind = "ast_code"
				}
				inferredRequirements = append(inferredRequirements, types.UnderstandingClaim{
					ID:            claimIDStable("inferred:wf_transition", tr.EvidenceRef+":"+tr.ToState),
					Statement:     sanitizeText(stmt, maxUnderstandingTextBytes),
					EpistemicTier: tier,
					SourceKind:    srcKind,
					EvidenceRefs:  refs,
					Stale:         trStale,
				})
			}
		}

		for _, wf := range wfMap.Workflows {
			var wfPaths []string
			for _, step := range wf.Steps {
				if p := ParseCitationPath(step.EvidenceRef); p != "" && inFocusPath(p) {
					wfPaths = append(wfPaths, p)
				}
			}
			safeWfPaths := filterSafePathSlice(sb, wfPaths)
			if len(safeWfPaths) == 0 {
				continue
			}
			stmt := fmt.Sprintf("Business workflow %s spans %d step(s) across module(s) [%s]", wf.Name, len(wf.Steps), strings.Join(wf.CrossModulePath, ", "))
			if len(wf.Entities) > 0 {
				stmt += fmt.Sprintf(" affecting [%s]", strings.Join(wf.Entities, ", "))
			}
			wfStale := wf.Stale || g.HintOnly
			if wf.EpistemicTier == types.EpistemicConfirmed && len(wf.CrossModulePath) <= 1 && !wf.Stale {
				addStructuralClaim(claimIDStable("fact:workflow", wf.ID), stmt, "ast_code", safeWfPaths, wf.Stale, false)
			} else {
				tier := preserveWorkflowClaimTier(wf.EpistemicTier, wfStale)
				srcKind := "heuristic"
				if tier == types.EpistemicStronglySupported && isGoFilePath(safeWfPaths[0]) {
					srcKind = "ast_code"
				}
				inferredRequirements = append(inferredRequirements, types.UnderstandingClaim{
					ID:            claimIDStable("inferred:workflow", wf.ID),
					Statement:     sanitizeText(stmt, maxUnderstandingTextBytes),
					EpistemicTier: tier,
					SourceKind:    srcKind,
					EvidenceRefs:  safeWfPaths,
					Stale:         wfStale,
				})
			}
		}
	}

	// Build DocumentedRequirements strictly from NodeRequirement (always documentation / INFERRED).
	reqsByFile := make(map[string][]types.KnowledgeNode)
	for _, n := range view.safeNodes {
		if n.Kind != types.NodeRequirement {
			continue
		}
		if focusEmptyAfterFilter {
			continue
		}
		docPath := normalizeSlashPath(n.Path)
		if docPath == "" && len(n.SourcePaths) > 0 {
			docPath = normalizeSlashPath(n.SourcePaths[0])
		}
		if docPath == "" || sb.IsSensitivePath(docPath) {
			continue
		}
		if hasFocus && !inFocusNode(n) {
			// When focused on specific code modules, still include doc requirements that directly reference focused modules/paths.
			matchedFocusRef := false
			lowText := strings.ToLower(n.Name + " " + n.Summary)
			for mod := range focusModules {
				if mod != "" && mod != "." && strings.Contains(lowText, strings.ToLower(mod)) {
					matchedFocusRef = true
					break
				}
				leaf := path.Base(mod)
				if len(leaf) >= 3 && !genericRequirementStopwords[strings.ToLower(leaf)] && strings.Contains(lowText, strings.ToLower(leaf)) {
					matchedFocusRef = true
					break
				}
			}
			if !matchedFocusRef {
				continue
			}
		}
		reqsByFile[docPath] = append(reqsByFile[docPath], n)
	}

	var docTitle string
	var documentedRequirements []types.UnderstandingClaim
	docFilesUsed := make(map[string]bool)

	docPathsSorted := make([]string, 0, len(reqsByFile))
	for dp := range reqsByFile {
		docPathsSorted = append(docPathsSorted, dp)
	}
	sort.Strings(docPathsSorted)

	for _, dp := range docPathsSorted {
		nodes := reqsByFile[dp]
		sortKnowledgeNodesCanonical(nodes)

		sectionsWithBullets := make(map[string]bool)
		nonTitleCandidates := 0
		for _, rn := range nodes {
			if rn.Metadata["kind"] == "bullet" {
				nonTitleCandidates++
				if sec := strings.TrimSpace(rn.Metadata["section"]); sec != "" {
					sectionsWithBullets[strings.ToLower(sec)] = true
				}
			} else if rn.Metadata["kind"] == "heading" {
				if rn.Metadata["level"] == "1" && docTitle == "" {
					docTitle = sanitizeText(rn.Name, 160)
				}
				if rn.Metadata["level"] != "1" && !genericDocHeadings[strings.ToLower(strings.TrimSpace(rn.Name))] {
					nonTitleCandidates++
				}
			} else {
				nonTitleCandidates++
			}
		}

		for _, rn := range nodes {
			kind := rn.Metadata["kind"]
			if kind == "heading" && nonTitleCandidates > 0 {
				lowHeading := strings.ToLower(strings.TrimSpace(rn.Name))
				if rn.Metadata["level"] == "1" || sectionsWithBullets[lowHeading] || genericDocHeadings[lowHeading] {
					continue
				}
			}

			refs := filterSafePathSlice(sb, rn.SourcePaths)
			if len(refs) == 0 {
				refs = filterSafePathSlice(sb, []string{dp})
			}
			if len(refs) == 0 {
				continue
			}
			posValid, posStale := RevalidatePositivePaths(sb, g, refs)
			for _, sp := range filterSafePathSlice(sb, posStale) {
				staleSet[sp] = true
			}
			isStale := !posValid || rn.Stale || g.HintOnly
			if fs, ok := view.safeFiles[dp]; ok && (fs.Stale || fs.HintReused || !fs.ContentDigestVerified) {
				isStale = true
			}

			stmt := strings.TrimSpace(rn.Summary)
			if stmt == "" {
				stmt = strings.TrimSpace(rn.Name)
			}
			if kind == "heading" {
				stmt = strings.TrimSpace(strings.TrimLeft(stmt, "#"))
			}
			stmt = sanitizeText(stmt, maxUnderstandingTextBytes)
			if stmt == "" {
				continue
			}

			docFilesUsed[dp] = true
			documentedRequirements = append(documentedRequirements, types.UnderstandingClaim{
				ID:            sanitizeText(rn.ID, 256),
				Statement:     stmt,
				EpistemicTier: types.EpistemicInferred,
				SourceKind:    "documentation",
				EvidenceRefs:  refs,
				Stale:         isStale,
			})
		}
	}

	// Derive structural InferredRequirements (surface contracts & internal coupling).
	apisByKind := make(map[string][]types.KnowledgeNode)
	for _, api := range apis {
		k := api.Metadata["api_kind"]
		if k == "" {
			k = "api"
		}
		apisByKind[k] = append(apisByKind[k], api)
	}
	apiKindsSorted := make([]string, 0, len(apisByKind))
	for k := range apisByKind {
		apiKindsSorted = append(apiKindsSorted, k)
	}
	sort.Strings(apiKindsSorted)
	for _, k := range apiKindsSorted {
		group := apisByKind[k]
		names := make([]string, 0, len(group))
		var refs []string
		anyStale := false
		for _, api := range group {
			names = append(names, api.Name)
			refs = append(refs, api.SourcePaths...)
			if api.Stale {
				anyStale = true
			}
		}
		sort.Strings(names)
		refs = filterSafePathSlice(sb, refs)
		if len(refs) == 0 {
			continue
		}
		label := strings.Join(names, ", ")
		if len(names) > 6 {
			label = fmt.Sprintf("%s (+%d more)", strings.Join(names[:6], ", "), len(names)-6)
		}
		inferredRequirements = append(inferredRequirements, types.UnderstandingClaim{
			ID:            claimIDStable("inferred:surface", k),
			Statement:     sanitizeText(fmt.Sprintf("Candidate %s surface contract covers %s (heuristic match)", k, label), maxUnderstandingTextBytes),
			EpistemicTier: types.EpistemicInferred,
			SourceKind:    "heuristic",
			EvidenceRefs:  refs,
			Stale:         anyStale,
		})
	}

	modelsByMod := make(map[string][]types.KnowledgeNode)
	for _, dm := range dataModels {
		modelsByMod[dm.Module] = append(modelsByMod[dm.Module], dm)
	}
	modelModsSorted := make([]string, 0, len(modelsByMod))
	for mod := range modelsByMod {
		modelModsSorted = append(modelModsSorted, mod)
	}
	sort.Strings(modelModsSorted)
	for _, mod := range modelModsSorted {
		group := modelsByMod[mod]
		names := make([]string, 0, len(group))
		var refs []string
		anyStale := false
		for _, dm := range group {
			names = append(names, dm.Name)
			refs = append(refs, dm.SourcePaths...)
			if dm.Stale {
				anyStale = true
			}
		}
		sort.Strings(names)
		refs = filterSafePathSlice(sb, refs)
		if len(refs) == 0 {
			continue
		}
		inferredRequirements = append(inferredRequirements, types.UnderstandingClaim{
			ID:            claimIDStable("inferred:schema", mod),
			Statement:     sanitizeText(fmt.Sprintf("Exported data models in %s (%s) define structural domain contracts", mod, strings.Join(names, ", ")), maxUnderstandingTextBytes),
			EpistemicTier: types.EpistemicInferred,
			SourceKind:    "heuristic",
			EvidenceRefs:  refs,
			Stale:         anyStale,
		})
	}

	// Internal module import contracts.
	internalDeps := make(map[string]map[string]bool)
	internalDepRefs := make(map[string][]string)
	for _, e := range view.safeEdges {
		if e.Kind != types.EdgeImports || e.Metadata["internal"] != "true" {
			continue
		}
		if !strings.HasPrefix(e.FromID, "module:") || !strings.HasPrefix(e.ToID, "module:") {
			continue
		}
		fromMod := normalizeSlashPath(strings.TrimPrefix(e.FromID, "module:"))
		toMod := normalizeSlashPath(strings.TrimPrefix(e.ToID, "module:"))
		if fromMod == toMod || !inFocusModule(fromMod) {
			continue
		}
		if internalDeps[fromMod] == nil {
			internalDeps[fromMod] = map[string]bool{}
		}
		internalDeps[fromMod][toMod] = true
		internalDepRefs[fromMod] = append(internalDepRefs[fromMod], e.SourcePaths...)
	}
	depFromSorted := make([]string, 0, len(internalDeps))
	for fm := range internalDeps {
		depFromSorted = append(depFromSorted, fm)
	}
	sort.Strings(depFromSorted)
	for _, fm := range depFromSorted {
		targets := make([]string, 0, len(internalDeps[fm]))
		for tm := range internalDeps[fm] {
			targets = append(targets, tm)
		}
		sort.Strings(targets)
		refs := filterSafePathSlice(sb, internalDepRefs[fm])
		if len(refs) == 0 {
			continue
		}
		inferredRequirements = append(inferredRequirements, types.UnderstandingClaim{
			ID:            claimIDStable("inferred:coupling", fm),
			Statement:     sanitizeText(fmt.Sprintf("Module %s depends on internal module(s) %s", fm, strings.Join(targets, ", ")), maxUnderstandingTextBytes),
			EpistemicTier: types.EpistemicInferred,
			SourceKind:    "heuristic",
			EvidenceRefs:  refs,
			Stale:         modStale[fm] || anyPathInSet(refs, staleSet),
		})
	}

	// Build UnverifiedAssumptions.
	var unverifiedAssumptions []types.UnderstandingClaim
	unverifiedAssumptions = append(unverifiedAssumptions, types.UnderstandingClaim{
		ID:            "assumption:runtime_behavior",
		Statement:     "Runtime configuration, external service behavior, and dynamic execution paths are not verified by static graph analysis",
		EpistemicTier: types.EpistemicSpeculative,
		SourceKind:    "heuristic",
	})

	var heuristicFiles []string
	var failedGoFiles []string
	for p, fs := range view.safeFiles {
		if fs.ExtractorKind == ExtractorRegexHeuristic || fs.ExtractorKind == ExtractorTSJSParser || fs.ExtractorKind == ExtractorPythonParser {
			heuristicFiles = append(heuristicFiles, p)
		}
		if isGoFilePath(p) && fs.ExtractorKind != ExtractorGoAST {
			failedGoFiles = append(failedGoFiles, p)
		}
	}
	sort.Strings(heuristicFiles)
	sort.Strings(failedGoFiles)

	if len(heuristicFiles) > 0 {
		unverifiedAssumptions = append(unverifiedAssumptions, types.UnderstandingClaim{
			ID:            "assumption:heuristic_extractors",
			Statement:     fmt.Sprintf("Non-Go source extraction for %d file(s) relies on regex heuristics rather than full AST analysis", len(heuristicFiles)),
			EpistemicTier: types.EpistemicInferred,
			SourceKind:    "heuristic",
			EvidenceRefs:  heuristicFiles,
		})
	}
	if len(failedGoFiles) > 0 {
		unverifiedAssumptions = append(unverifiedAssumptions, types.UnderstandingClaim{
			ID:            "assumption:go_parse_fallback",
			Statement:     fmt.Sprintf("%d Go file(s) failed AST parsing and fell back to metadata-only indexing", len(failedGoFiles)),
			EpistemicTier: types.EpistemicInferred,
			SourceKind:    "heuristic",
			EvidenceRefs:  failedGoFiles,
		})
	}
	if !g.Complete || g.HintOnly || !g.AuthoritativeEnumeration {
		unverifiedAssumptions = append(unverifiedAssumptions, types.UnderstandingClaim{
			ID:            "assumption:graph_completeness",
			Statement:     "Knowledge graph snapshot is incomplete, hint-only, or truncated; unindexed files or edges may exist",
			EpistemicTier: types.EpistemicInferred,
			SourceKind:    "heuristic",
			Stale:         true,
		})
	}
	if len(docFilesUsed) > 0 {
		docList := make([]string, 0, len(docFilesUsed))
		for dp := range docFilesUsed {
			docList = append(docList, dp)
		}
		sort.Strings(docList)
		unverifiedAssumptions = append(unverifiedAssumptions, types.UnderstandingClaim{
			ID:            "assumption:doc_code_alignment",
			Statement:     "Documentation requirements are treated as unverified claims until matched to live-verified code and tests",
			EpistemicTier: types.EpistemicSpeculative,
			SourceKind:    "documentation",
			EvidenceRefs:  docList,
		})
	}

	// Build final sorted StalePaths strictly filtered against sb.IsSensitivePath.
	stalePaths := make([]string, 0, len(staleSet))
	for p := range staleSet {
		if p != "" && p != "." && !sb.IsSensitivePath(p) {
			stalePaths = append(stalePaths, p)
		}
	}
	sort.Strings(stalePaths)

	if inventoryDrifted || len(stalePaths) > 0 {
		unverifiedAssumptions = append(unverifiedAssumptions, types.UnderstandingClaim{
			ID:            "assumption:live_drift",
			Statement:     "Workspace files or policy drifted after graph sync; affected structural claims require re-sync before confirmation",
			EpistemicTier: types.EpistemicInferred,
			SourceKind:    "heuristic",
			EvidenceRefs:  stalePaths,
			Stale:         true,
		})
	}

	// Build KnownGaps:
	// 1) Documented requirements with zero verified matching code symbols/modules.
	// 2) Modules with zero test files (UntestedModules).
	// 3) Stale / incomplete / truncated / drifted graph conditions.
	var knownGaps []types.UnderstandingClaim
	verifiedIdx := buildVerifiedCodeIndex(g, view, staleSet)
	for _, docReq := range documentedRequirements {
		if !requirementHasVerifiedCodeMatch(docReq.Statement, verifiedIdx) {
			knownGaps = append(knownGaps, types.UnderstandingClaim{
				ID:            claimIDStable("gap:unimplemented", docReq.ID),
				Statement:     sanitizeText(fmt.Sprintf("Documented requirement has no verified matching code symbols or modules: %s", docReq.Statement), maxUnderstandingTextBytes),
				EpistemicTier: types.EpistemicInferred,
				SourceKind:    "documentation",
				EvidenceRefs:  types.CloneStringSlice(docReq.EvidenceRefs),
				Stale:         docReq.Stale,
			})
		}
	}

	for _, mod := range untestedModules {
		// F-001: Absence-derived KnownGaps MUST NEVER receive CONFIRMED, even on an exhaustive
		// complete workspace scan; cap strictly at STRONGLY_SUPPORTED (INFERRED when incomplete/stale).
		untestedGapTier := types.EpistemicInferred
		if exhaustiveConfirmed && !focusEmptyAfterFilter && !modStale[mod] {
			untestedGapTier = types.EpistemicStronglySupported
		}
		knownGaps = append(knownGaps, types.UnderstandingClaim{
			ID:            claimIDStable("gap:untested_module", mod),
			Statement:     sanitizeText(fmt.Sprintf("Module %s has no test files or test functions indexed (absence in scanned workspace does not rule out external or integration tests)", mod), maxUnderstandingTextBytes),
			EpistemicTier: untestedGapTier,
			SourceKind:    "test_code",
			EvidenceRefs:  types.CloneStringSlice(modSourcePaths[mod]),
			Stale:         modStale[mod],
		})
	}

	if !g.Complete || g.HintOnly || !g.AuthoritativeEnumeration {
		var reasons []string
		if !g.Complete {
			reasons = append(reasons, "incomplete")
		}
		if g.HintOnly {
			reasons = append(reasons, "hint-only")
		}
		if !g.AuthoritativeEnumeration {
			reasons = append(reasons, "truncated/non-authoritative enumeration")
		}
		knownGaps = append(knownGaps, types.UnderstandingClaim{
			ID:            "gap:graph:incomplete",
			Statement:     sanitizeText(fmt.Sprintf("Knowledge graph requires verified resync (%s)", strings.Join(reasons, ", ")), maxUnderstandingTextBytes),
			EpistemicTier: types.EpistemicInferred,
			SourceKind:    "heuristic",
			Stale:         true,
		})
	}
	if inventoryDrifted || len(stalePaths) > 0 {
		stmt := "Workspace inventory or deny policy drifted since last knowledge graph sync"
		if len(stalePaths) > 0 {
			stmt = fmt.Sprintf("Workspace drifted since last knowledge graph sync (%d stale path(s))", len(stalePaths))
		}
		knownGaps = append(knownGaps, types.UnderstandingClaim{
			ID:            "gap:graph:drifted",
			Statement:     sanitizeText(stmt, maxUnderstandingTextBytes),
			EpistemicTier: types.EpistemicInferred,
			SourceKind:    "heuristic",
			EvidenceRefs:  types.CloneStringSlice(stalePaths),
			Stale:         true,
		})
	}

	// Filter HistoricalDecisions live from crossRefs (Kind == "decision").
	safeCrossRefs := filterSafeCrossSessionRefsLive(sb, crossRefs)
	var historicalDecisions []types.CrossSessionRef
	for _, ref := range safeCrossRefs {
		if ref.Kind != "decision" {
			continue
		}
		if focusEmptyAfterFilter {
			continue
		}
		if hasFocus {
			hit := false
			for _, sp := range ref.SafePaths {
				if inFocusPath(sp) {
					hit = true
					break
				}
			}
			if !hit {
				continue
			}
		}
		historicalDecisions = append(historicalDecisions, ref)
	}
	sort.Slice(historicalDecisions, func(i, j int) bool {
		if historicalDecisions[i].SourceAuditID != historicalDecisions[j].SourceAuditID {
			return historicalDecisions[i].SourceAuditID < historicalDecisions[j].SourceAuditID
		}
		return historicalDecisions[i].CanonicalID < historicalDecisions[j].CanonicalID
	})

	// Build redacted PurposeSummary.
	purposeParts := make([]string, 0, 4)
	if len(projectNodes) > 0 {
		p0 := projectNodes[0]
		eco := p0.Metadata["ecosystem"]
		if eco != "" {
			purposeParts = append(purposeParts, fmt.Sprintf("%s (%s)", p0.Name, eco))
		} else {
			purposeParts = append(purposeParts, p0.Name)
		}
	} else if docTitle != "" {
		purposeParts = append(purposeParts, docTitle)
	} else if g.WorkspaceHash != "" {
		purposeParts = append(purposeParts, "Workspace "+g.WorkspaceHash)
	} else {
		purposeParts = append(purposeParts, "Workspace")
	}
	purposeParts = append(purposeParts, fmt.Sprintf("%d module(s), %d entrypoint(s), %d API(s), %d exported data model(s), %d test file(s)",
		len(modules), len(entrypoints), len(apis), len(dataModels), testingProfile.TotalTestFiles))
	if hasFocus {
		purposeParts = append(purposeParts, fmt.Sprintf("scoped to focus path(s): %s", strings.Join(safeFocusPaths, ", ")))
	}
	if inventoryDrifted || len(stalePaths) > 0 {
		purposeParts = append(purposeParts, "live workspace drift detected")
	}
	purposeSummary := sanitizeText(strings.Join(purposeParts, "; "), maxUnderstandingTextBytes)

	// Deterministic sorting across every slice.
	sortUnderstandingClaims(confirmedFacts)
	sortUnderstandingClaims(documentedRequirements)
	sortUnderstandingClaims(inferredRequirements)
	sortUnderstandingClaims(unverifiedAssumptions)
	sortUnderstandingClaims(knownGaps)
	sort.Strings(warnings)

	return types.ProjectUnderstanding{
		WorkspaceHash:          g.WorkspaceHash,
		PurposeSummary:         purposeSummary,
		ConfirmedFacts:         confirmedFacts,
		DocumentedRequirements: documentedRequirements,
		InferredRequirements:   inferredRequirements,
		UnverifiedAssumptions:  unverifiedAssumptions,
		KnownGaps:              knownGaps,
		Modules:                modules,
		Entrypoints:            entrypoints,
		APIs:                   apis,
		DataModels:             dataModels,
		BusinessWorkflows:      wfMap,
		TestingProfile:         testingProfile,
		LanguageCapabilities:   BuildLanguageCapabilities(g, sb),
		HistoricalDecisions:    historicalDecisions,
		ClosureVerified:        closureValid && !focusEmptyAfterFilter,
		InventoryDrifted:       inventoryDrifted,
		StalePaths:             stalePaths,
		Warnings:               warnings,
		GeneratedAt:            time.Now().UTC().Round(0),
	}, nil
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	const suffix = "\n...[truncated]"
	if maxBytes <= len(suffix) {
		cut := maxBytes
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		return s[:cut]
	}
	limit := maxBytes - len(suffix)
	cut := limit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strings.TrimRight(s[:cut], " \t\r\n") + suffix
}

// BuildCompactGraphContext produces a concise, deterministic, deny-filtered, Dual-Plane-redacted
// plain-text project context block suitable for injecting into verification prompts when
// use_knowledge_graph=true. It never emits denied paths or raw file bodies and strictly bounds
// output to maxChars (default 4000).
func BuildCompactGraphContext(sb *sandbox.Sandbox, g *types.ProjectKnowledgeGraph, focusPaths []string, maxChars int) string {
	if sb == nil || g == nil {
		return ""
	}
	if maxChars <= 0 {
		maxChars = defaultCompactGraphContextChars
	}

	view := buildSafeGraphView(sb, g)
	safeFocusPaths, _ := normalizeQueryTargetPaths(sb, focusPaths)

	focusModules := make(map[string]bool)
	for _, fp := range safeFocusPaths {
		for mod := range view.modules {
			if mod == fp || strings.HasPrefix(mod, fp+"/") {
				focusModules[mod] = true
			}
		}
		if fs, exists := view.safeFiles[fp]; exists {
			if isCodeModuleFile(fp, fs) {
				mod := moduleDirForPath(fp)
				if _, ok := view.modules[mod]; ok {
					focusModules[mod] = true
				}
			}
		} else if !isDocFocusPath(fp) {
			if mod := moduleDirForPath(fp); mod != "" && mod != "." {
				if _, ok := view.modules[mod]; ok {
					focusModules[mod] = true
				}
			}
		}
		for p, fs := range view.safeFiles {
			if strings.HasPrefix(p, fp+"/") && isCodeModuleFile(p, fs) {
				mod := moduleDirForPath(p)
				if _, ok := view.modules[mod]; ok {
					focusModules[mod] = true
				}
			}
		}
	}

	var projects []types.KnowledgeNode
	var apis []types.KnowledgeNode
	var models []types.KnowledgeNode
	testCount := 0
	for _, n := range view.safeNodes {
		switch n.Kind {
		case types.NodeProject:
			projects = append(projects, n)
		case types.NodeAPI:
			apis = append(apis, n)
		case types.NodeDataModel:
			models = append(models, n)
		case types.NodeTest:
			testCount++
		}
	}
	sortKnowledgeNodesCanonical(projects)

	// Prioritize focus-matching APIs & models first, then canonical sort.
	sortNodesFocusFirst := func(nodes []types.KnowledgeNode) {
		sort.Slice(nodes, func(i, j int) bool {
			iFocus := focusModules[normalizeSlashPath(nodes[i].Module)] || pathMatchesAnyFocus(nodes[i].Path, safeFocusPaths)
			jFocus := focusModules[normalizeSlashPath(nodes[j].Module)] || pathMatchesAnyFocus(nodes[j].Path, safeFocusPaths)
			if iFocus != jFocus {
				return iFocus
			}
			if nodes[i].Path != nodes[j].Path {
				return nodes[i].Path < nodes[j].Path
			}
			if nodes[i].Line != nodes[j].Line {
				return nodes[i].Line < nodes[j].Line
			}
			if nodes[i].Name != nodes[j].Name {
				return nodes[i].Name < nodes[j].Name
			}
			return nodes[i].ID < nodes[j].ID
		})
	}
	sortNodesFocusFirst(apis)
	sortNodesFocusFirst(models)

	modNames := make([]string, 0, len(view.modules))
	for mod := range view.modules {
		modNames = append(modNames, mod)
	}
	sort.Slice(modNames, func(i, j int) bool {
		iFocus := focusModules[modNames[i]]
		jFocus := focusModules[modNames[j]]
		if iFocus != jFocus {
			return iFocus
		}
		return modNames[i] < modNames[j]
	})

	// Build internal module dependency adjacency for blast-radius hints.
	fwdMods := make(map[string]map[string]bool)
	revMods := make(map[string]map[string]bool)
	testsForMod := make(map[string]map[string]bool)
	for _, e := range view.safeEdges {
		if e.Kind == types.EdgeImports && e.Metadata["internal"] == "true" &&
			strings.HasPrefix(e.FromID, "module:") && strings.HasPrefix(e.ToID, "module:") {
			fromMod := normalizeSlashPath(strings.TrimPrefix(e.FromID, "module:"))
			toMod := normalizeSlashPath(strings.TrimPrefix(e.ToID, "module:"))
			if fromMod != toMod {
				if fwdMods[fromMod] == nil {
					fwdMods[fromMod] = map[string]bool{}
				}
				if revMods[toMod] == nil {
					revMods[toMod] = map[string]bool{}
				}
				fwdMods[fromMod][toMod] = true
				revMods[toMod][fromMod] = true
			}
		} else if e.Kind == types.EdgeTests && strings.HasPrefix(e.ToID, "module:") {
			toMod := normalizeSlashPath(strings.TrimPrefix(e.ToID, "module:"))
			if tn, ok := view.safeNodes[e.FromID]; ok && tn.Path != "" && !sb.IsSensitivePath(tn.Path) {
				if testsForMod[toMod] == nil {
					testsForMod[toMod] = map[string]bool{}
				}
				testsForMod[toMod][normalizeSlashPath(tn.Path)] = true
			}
		}
	}

	var b strings.Builder
	b.WriteString("[Project Knowledge Graph Context]\n")

	wsLabel := g.WorkspaceHash
	if len(projects) > 0 {
		p0 := projects[0]
		if eco := p0.Metadata["ecosystem"]; eco != "" {
			wsLabel = fmt.Sprintf("%s (%s)", p0.Name, eco)
		} else {
			wsLabel = p0.Name
		}
	}
	if wsLabel == "" {
		wsLabel = "workspace"
	}
	fmt.Fprintf(&b, "Workspace: %s | complete=%t hint_only=%t authoritative=%t\n",
		sanitizeText(wsLabel, 160), g.Complete, g.HintOnly, g.AuthoritativeEnumeration)
	fmt.Fprintf(&b, "Inventory: files=%d modules=%d apis=%d data_models=%d tests=%d\n",
		len(view.safeFiles), len(view.modules), len(apis), len(models), testCount)
	if len(safeFocusPaths) > 0 {
		fmt.Fprintf(&b, "Focus Paths: %s\n", strings.Join(safeFocusPaths, ", "))
	}

	if len(modNames) > 0 {
		b.WriteString("Key Modules:\n")
		limit := len(modNames)
		if limit > 15 {
			limit = 15
		}
		for _, mod := range modNames[:limit] {
			acc := view.modules[mod]
			lang := acc.primaryLanguage()
			if lang == "" {
				lang = "unknown"
			}
			line := fmt.Sprintf("- %s (%s, files=%d, tests=%d, exported=%d)",
				mod, lang, len(acc.files), len(acc.testFiles), acc.exportedCount)
			if imps := acc.sortedImports(); len(imps) > 0 {
				impLimit := len(imps)
				if impLimit > 5 {
					impLimit = 5
				}
				line += fmt.Sprintf(" imports=[%s]", strings.Join(imps[:impLimit], ", "))
			}
			b.WriteString(sanitizeText(line, 300))
			b.WriteByte('\n')
		}
		if len(modNames) > limit {
			fmt.Fprintf(&b, "- ... (+%d more modules)\n", len(modNames)-limit)
		}
	}

	if len(apis) > 0 {
		b.WriteString("APIs:\n")
		limit := len(apis)
		if limit > 12 {
			limit = 12
		}
		for _, api := range apis[:limit] {
			kind := api.Metadata["api_kind"]
			if kind == "" {
				kind = "api"
			}
			loc := api.Path
			if api.Line > 0 {
				loc = fmt.Sprintf("%s:%d", api.Path, api.Line)
			}
			line := fmt.Sprintf("- [%s] %s (%s)", kind, api.Name, loc)
			b.WriteString(sanitizeText(line, 240))
			b.WriteByte('\n')
		}
		if len(apis) > limit {
			fmt.Fprintf(&b, "- ... (+%d more APIs)\n", len(apis)-limit)
		}
	}

	if len(models) > 0 {
		b.WriteString("Data Models:\n")
		limit := len(models)
		if limit > 12 {
			limit = 12
		}
		for _, dm := range models[:limit] {
			tk := dm.Metadata["type_kind"]
			if tk == "" {
				tk = "type"
			}
			loc := dm.Path
			if dm.Line > 0 {
				loc = fmt.Sprintf("%s:%d", dm.Path, dm.Line)
			}
			line := fmt.Sprintf("- %s (%s, %s)", dm.Name, tk, loc)
			b.WriteString(sanitizeText(line, 240))
			b.WriteByte('\n')
		}
		if len(models) > limit {
			fmt.Fprintf(&b, "- ... (+%d more data models)\n", len(models)-limit)
		}
	}

	// Dependency & Blast-Radius Hints.
	hintMods := make([]string, 0)
	if len(focusModules) > 0 {
		for mod := range focusModules {
			hintMods = append(hintMods, mod)
		}
		sort.Strings(hintMods)
	} else {
		for _, mod := range modNames {
			if len(fwdMods[mod]) > 0 || len(revMods[mod]) > 0 {
				hintMods = append(hintMods, mod)
			}
		}
		if len(hintMods) > 8 {
			hintMods = hintMods[:8]
		}
	}

	var hintLines []string
	for _, mod := range hintMods {
		if len(fwdMods[mod]) > 0 {
			targets := make([]string, 0, len(fwdMods[mod]))
			for t := range fwdMods[mod] {
				targets = append(targets, t)
			}
			sort.Strings(targets)
			hintLines = append(hintLines, fmt.Sprintf("- %s imports internal: %s", mod, strings.Join(targets, ", ")))
		}
		if len(revMods[mod]) > 0 {
			// Collect 1-hop and 2-hop reverse dependents deterministically.
			blastSet := make(map[string]bool)
			for d1 := range revMods[mod] {
				blastSet[d1] = true
				for d2 := range revMods[d1] {
					if d2 != mod {
						blastSet[d2] = true
					}
				}
			}
			blastList := make([]string, 0, len(blastSet))
			for bm := range blastSet {
				blastList = append(blastList, bm)
			}
			sort.Strings(blastList)
			hintLines = append(hintLines, fmt.Sprintf("- %s blast dependents: %s", mod, strings.Join(blastList, ", ")))
		}
		if len(focusModules) > 0 && len(testsForMod[mod]) > 0 {
			tFiles := make([]string, 0, len(testsForMod[mod]))
			for tf := range testsForMod[mod] {
				tFiles = append(tFiles, tf)
			}
			sort.Strings(tFiles)
			hintLines = append(hintLines, fmt.Sprintf("- %s tests: %s", mod, strings.Join(tFiles, ", ")))
		}
	}
	if len(hintLines) > 0 {
		b.WriteString("Dependency & Blast Hints:\n")
		for _, hl := range hintLines {
			b.WriteString(sanitizeText(hl, 300))
			b.WriteByte('\n')
		}
	}

	redacted, _ := sandbox.RedactSecrets(strings.TrimRight(b.String(), "\n"))
	return truncateUTF8Bytes(redacted, maxChars)
}

type understandingPromptSnapshot struct {
	WorkspaceHash          string                       `json:"workspace_hash"`
	PurposeSummary         string                       `json:"purpose_summary,omitempty"`
	GraphSummary           *types.KnowledgeGraphSummary `json:"graph_summary,omitempty"`
	AvailableEvidencePaths []string                     `json:"available_evidence_paths,omitempty"`
	Modules                []types.ModuleSummary        `json:"modules,omitempty"`
	Entrypoints            []string                     `json:"entrypoints,omitempty"`
	APIs                   []types.KnowledgeNode        `json:"apis,omitempty"`
	DataModels             []types.KnowledgeNode        `json:"data_models,omitempty"`
	TestingProfile         types.TestingProfile         `json:"testing_profile"`
	ConfirmedFacts         []types.UnderstandingClaim   `json:"confirmed_facts,omitempty"`
	DocumentedRequirements []types.UnderstandingClaim   `json:"documented_requirements,omitempty"`
	InferredRequirements   []types.UnderstandingClaim   `json:"inferred_requirements,omitempty"`
	UnverifiedAssumptions  []types.UnderstandingClaim   `json:"unverified_assumptions,omitempty"`
	KnownGaps              []types.UnderstandingClaim   `json:"known_gaps,omitempty"`
	HistoricalDecisions    []types.CrossSessionRef      `json:"historical_decisions,omitempty"`
	ClosureVerified        bool                         `json:"closure_verified"`
	InventoryDrifted       bool                         `json:"inventory_drifted"`
	StalePaths             []string                     `json:"stale_paths,omitempty"`
	Warnings               []string                     `json:"warnings,omitempty"`
}

func collectSafePathsFromUnderstanding(u types.ProjectUnderstanding) []string {
	var all []string
	for _, m := range u.Modules {
		all = append(all, m.SourcePaths...)
	}
	all = append(all, u.Entrypoints...)
	for _, api := range u.APIs {
		all = append(all, api.SourcePaths...)
		if api.Path != "" {
			all = append(all, api.Path)
		}
	}
	for _, dm := range u.DataModels {
		all = append(all, dm.SourcePaths...)
		if dm.Path != "" {
			all = append(all, dm.Path)
		}
	}
	for _, list := range [][]types.UnderstandingClaim{
		u.ConfirmedFacts,
		u.DocumentedRequirements,
		u.InferredRequirements,
		u.UnverifiedAssumptions,
		u.KnownGaps,
	} {
		for _, c := range list {
			all = append(all, c.EvidenceRefs...)
		}
	}
	all = append(all, u.StalePaths...)
	return normalizeSourcePaths(all...)
}

func redactProjectUnderstandingCopy(u types.ProjectUnderstanding) types.ProjectUnderstanding {
	cp := types.CloneProjectUnderstanding(u)
	cp.PurposeSummary = sanitizeText(cp.PurposeSummary, maxUnderstandingTextBytes)
	for i := range cp.ConfirmedFacts {
		cp.ConfirmedFacts[i] = redactUnderstandingClaim(cp.ConfirmedFacts[i])
	}
	for i := range cp.DocumentedRequirements {
		cp.DocumentedRequirements[i] = redactUnderstandingClaim(cp.DocumentedRequirements[i])
	}
	for i := range cp.InferredRequirements {
		cp.InferredRequirements[i] = redactUnderstandingClaim(cp.InferredRequirements[i])
	}
	for i := range cp.UnverifiedAssumptions {
		cp.UnverifiedAssumptions[i] = redactUnderstandingClaim(cp.UnverifiedAssumptions[i])
	}
	for i := range cp.KnownGaps {
		cp.KnownGaps[i] = redactUnderstandingClaim(cp.KnownGaps[i])
	}
	for i := range cp.Modules {
		for j := range cp.Modules[i].Imports {
			cp.Modules[i].Imports[j] = redactText(cp.Modules[i].Imports[j])
		}
		for j := range cp.Modules[i].Owners {
			cp.Modules[i].Owners[j] = redactText(cp.Modules[i].Owners[j])
		}
		cp.Modules[i].Responsibility = sanitizeText(cp.Modules[i].Responsibility, 240)
	}
	if cp.BusinessWorkflows != nil {
		for i := range cp.BusinessWorkflows.Entities {
			cp.BusinessWorkflows.Entities[i].Name = redactText(cp.BusinessWorkflows.Entities[i].Name)
		}
		for i := range cp.BusinessWorkflows.StateTransitions {
			cp.BusinessWorkflows.StateTransitions[i].Entity = redactText(cp.BusinessWorkflows.StateTransitions[i].Entity)
			cp.BusinessWorkflows.StateTransitions[i].TriggerSymbol = redactText(cp.BusinessWorkflows.StateTransitions[i].TriggerSymbol)
			cp.BusinessWorkflows.StateTransitions[i].GuardSummary = redactText(cp.BusinessWorkflows.StateTransitions[i].GuardSummary)
		}
		for i := range cp.BusinessWorkflows.Workflows {
			cp.BusinessWorkflows.Workflows[i].Name = redactText(cp.BusinessWorkflows.Workflows[i].Name)
			cp.BusinessWorkflows.Workflows[i].Entrypoint = redactText(cp.BusinessWorkflows.Workflows[i].Entrypoint)
			for j := range cp.BusinessWorkflows.Workflows[i].Steps {
				cp.BusinessWorkflows.Workflows[i].Steps[j].Symbol = redactText(cp.BusinessWorkflows.Workflows[i].Steps[j].Symbol)
				for k := range cp.BusinessWorkflows.Workflows[i].Steps[j].Uncertainties {
					cp.BusinessWorkflows.Workflows[i].Steps[j].Uncertainties[k] = redactText(cp.BusinessWorkflows.Workflows[i].Steps[j].Uncertainties[k])
				}
			}
			for j := range cp.BusinessWorkflows.Workflows[i].Uncertainties {
				cp.BusinessWorkflows.Workflows[i].Uncertainties[j] = redactText(cp.BusinessWorkflows.Workflows[i].Uncertainties[j])
			}
			for j := range cp.BusinessWorkflows.Workflows[i].BoundaryCrossings {
				cp.BusinessWorkflows.Workflows[i].BoundaryCrossings[j] = redactText(cp.BusinessWorkflows.Workflows[i].BoundaryCrossings[j])
			}
		}
		for i := range cp.BusinessWorkflows.Gaps {
			cp.BusinessWorkflows.Gaps[i].Title = redactText(cp.BusinessWorkflows.Gaps[i].Title)
			cp.BusinessWorkflows.Gaps[i].RecommendedFix = redactText(cp.BusinessWorkflows.Gaps[i].RecommendedFix)
			for j := range cp.BusinessWorkflows.Gaps[i].Uncertainties {
				cp.BusinessWorkflows.Gaps[i].Uncertainties[j] = redactText(cp.BusinessWorkflows.Gaps[i].Uncertainties[j])
			}
			for j := range cp.BusinessWorkflows.Gaps[i].BoundaryCrossings {
				cp.BusinessWorkflows.Gaps[i].BoundaryCrossings[j] = redactText(cp.BusinessWorkflows.Gaps[i].BoundaryCrossings[j])
			}
		}
		if cp.BusinessWorkflows.ScanCoverage != nil {
			for k, v := range cp.BusinessWorkflows.ScanCoverage.AbstainedByDetector {
				cp.BusinessWorkflows.ScanCoverage.AbstainedByDetector[k] = redactText(v)
			}
			for i := range cp.BusinessWorkflows.ScanCoverage.SchemaOrInfraPaths {
				cp.BusinessWorkflows.ScanCoverage.SchemaOrInfraPaths[i] = redactText(cp.BusinessWorkflows.ScanCoverage.SchemaOrInfraPaths[i])
			}
		}
		for i := range cp.BusinessWorkflows.Warnings {
			cp.BusinessWorkflows.Warnings[i] = redactText(cp.BusinessWorkflows.Warnings[i])
		}
	}
	for i := range cp.APIs {
		cp.APIs[i] = redactKnowledgeNode(cp.APIs[i])
	}
	for i := range cp.DataModels {
		cp.DataModels[i] = redactKnowledgeNode(cp.DataModels[i])
	}
	for i := range cp.Warnings {
		cp.Warnings[i] = redactText(cp.Warnings[i])
	}
	return cp
}

// BuildUnderstandingModelPrompt builds a strictly redacted, deny-filtered, tool-free JSON prompt
// asking an advisory model for optional purpose_summary, inferred_requirements,
// unverified_assumptions, and known_gaps in strict JSON schema (F-006, F-010).
func BuildUnderstandingModelPrompt(u types.ProjectUnderstanding, g *types.ProjectKnowledgeGraph) (systemPrompt string, userPrompt string) {
	redU := redactProjectUnderstandingCopy(u)
	snap := understandingPromptSnapshot{
		WorkspaceHash:          redU.WorkspaceHash,
		PurposeSummary:         redU.PurposeSummary,
		AvailableEvidencePaths: collectSafePathsFromUnderstanding(redU),
		Modules:                redU.Modules,
		Entrypoints:            redU.Entrypoints,
		APIs:                   redU.APIs,
		DataModels:             redU.DataModels,
		TestingProfile:         redU.TestingProfile,
		ConfirmedFacts:         redU.ConfirmedFacts,
		DocumentedRequirements: redU.DocumentedRequirements,
		InferredRequirements:   redU.InferredRequirements,
		UnverifiedAssumptions:  redU.UnverifiedAssumptions,
		KnownGaps:              redU.KnownGaps,
		HistoricalDecisions:    redU.HistoricalDecisions,
		ClosureVerified:        redU.ClosureVerified,
		InventoryDrifted:       redU.InventoryDrifted,
		StalePaths:             redU.StalePaths,
		Warnings:               redU.Warnings,
	}
	if g != nil {
		// Emit ONLY aggregate counts/flags from g (never unpurged file paths).
		summary := SummarizeGraph(g)
		snap.GraphSummary = &summary
	}

	rawJSON, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		rawJSON = []byte("{}")
	}

	sys := strings.TrimSpace(`You are an advisory software architecture synthesizer operating in strict tool-free mode.
Analyze the provided redacted ProjectUnderstanding snapshot and return STRICT JSON ONLY (no prose outside the JSON object) conforming to this exact schema:
{
  "purpose_summary": "optional concise high-level project purpose summary",
  "inferred_requirements": [
    {
      "id": "optional unique identifier",
      "statement": "concise architectural or behavioral requirement inferred from the snapshot",
      "epistemic_tier": "INFERRED or SPECULATIVE",
      "evidence_refs": ["exact/relative/path/from/available_evidence_paths"]
    }
  ],
  "unverified_assumptions": [
    {
      "id": "optional unique identifier",
      "statement": "explicit unverified assumption or static-analysis blind spot",
      "epistemic_tier": "INFERRED or SPECULATIVE",
      "evidence_refs": ["exact/relative/path/from/available_evidence_paths"]
    }
  ],
  "known_gaps": [
    {
      "id": "optional unique identifier",
      "statement": "concrete missing capability, untested area, or doc-vs-code gap",
      "epistemic_tier": "INFERRED or SPECULATIVE",
      "evidence_refs": ["exact/relative/path/from/available_evidence_paths"]
    }
  ]
}

Hard rules:
1. Tool-free only: do not attempt to call tools or claim you read files beyond the snapshot.
2. Never output or modify confirmed_facts, and never claim epistemic_tier CONFIRMED or STRONGLY_SUPPORTED.
3. Every entry in evidence_refs MUST be an exact workspace-relative path from available_evidence_paths; never invent paths or reference sensitive files.
4. Keep claims grounded, non-duplicative, concise, and free of secrets.`)

	user := "Synthesize optional enrichment fields from the following redacted ProjectUnderstanding snapshot:\n\n```json\n" +
		string(rawJSON) + "\n```"

	sysRed, _ := sandbox.RedactSecrets(sys)
	userRed, _ := sandbox.RedactSecrets(user)
	return sysRed, userRed
}

type modelUnderstandingClaimInput struct {
	ID            string   `json:"id,omitempty"`
	Statement     string   `json:"statement"`
	EpistemicTier string   `json:"epistemic_tier,omitempty"`
	SourceKind    string   `json:"source_kind,omitempty"`
	EvidenceRefs  []string `json:"evidence_refs,omitempty"`
}

type modelUnderstandingPayload struct {
	PurposeSummary        string                         `json:"purpose_summary,omitempty"`
	ConfirmedFacts        []json.RawMessage              `json:"confirmed_facts,omitempty"`
	InferredRequirements  []modelUnderstandingClaimInput `json:"inferred_requirements,omitempty"`
	UnverifiedAssumptions []modelUnderstandingClaimInput `json:"unverified_assumptions,omitempty"`
	KnownGaps             []modelUnderstandingClaimInput `json:"known_gaps,omitempty"`
}

func stripOptionalJSONFence(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "```") {
		return trimmed
	}
	nl := strings.IndexByte(trimmed, '\n')
	if nl < 0 {
		return trimmed
	}
	header := strings.TrimSpace(trimmed[3:nl])
	if header != "" && !strings.EqualFold(header, "json") {
		return trimmed
	}
	rest := trimmed[nl+1:]
	if !strings.HasSuffix(rest, "```") {
		return trimmed
	}
	return strings.TrimSpace(rest[:len(rest)-3])
}

func validateModelEvidenceRefs(
	sb *sandbox.Sandbox,
	validGraphFiles map[string]bool,
	rawRefs []string,
) (safeRefs []string, ok bool) {
	if len(rawRefs) == 0 {
		return nil, true
	}
	seen := make(map[string]struct{}, len(rawRefs))
	out := make([]string, 0, len(rawRefs))
	for _, raw := range rawRefs {
		cand := ParseCitationPath(raw)
		if cand == "" {
			return nil, false
		}
		_, relSlash, _, err := pathutil.ResolveWorkspacePath(cand, sb.Root(), true)
		if err != nil {
			return nil, false
		}
		norm := normalizeSlashPath(relSlash)
		if norm == "" || norm == "." {
			return nil, false
		}
		if sb.IsSensitivePath(norm) {
			return nil, false
		}
		if !validGraphFiles[norm] {
			return nil, false
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	sort.Strings(out)
	return out, true
}

func capModelEpistemicTier(raw string) (tier types.EpistemicTier, downgraded bool) {
	norm := strings.ToUpper(strings.TrimSpace(raw))
	switch norm {
	case string(types.EpistemicSpeculative):
		return types.EpistemicSpeculative, false
	case string(types.EpistemicInferred), "":
		return types.EpistemicInferred, false
	case string(types.EpistemicConfirmed), string(types.EpistemicStronglySupported):
		return types.EpistemicInferred, true
	default:
		return types.EpistemicInferred, true
	}
}

// MergeModelUnderstanding parses strict model enrichment JSON (with optional ```json fences),
// redacts all strings via sandbox.RedactSecrets, validates every evidence_refs path against
// live sb.IsSensitivePath and g.Files (omitting any claim citing denied or nonexistent paths),
// strictly refuses to modify or add to ConfirmedFacts, enforces SourceKind="model" and
// EpistemicTier INFERRED/SPECULATIVE, and merges cleanly into a deep clone of base (F-006, F-010).
func MergeModelUnderstanding(
	base types.ProjectUnderstanding,
	rawModelJSON string,
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
) (types.ProjectUnderstanding, error) {
	if sb == nil {
		return types.ProjectUnderstanding{}, errors.New("sandbox is nil")
	}
	if g == nil {
		return types.ProjectUnderstanding{}, errors.New("knowledge graph is nil")
	}

	cleaned := stripOptionalJSONFence(rawModelJSON)
	if cleaned == "" || cleaned[0] != '{' {
		return types.ProjectUnderstanding{}, errors.New("model understanding output must be a strict JSON object")
	}

	var payload modelUnderstandingPayload
	if err := json.Unmarshal([]byte(cleaned), &payload); err != nil {
		return types.ProjectUnderstanding{}, fmt.Errorf("parse model understanding JSON: %w", err)
	}

	merged := types.CloneProjectUnderstanding(base)

	validGraphFiles := make(map[string]bool, len(g.Files))
	for rawPath, fs := range g.Files {
		norm := normalizeSlashPath(rawPath)
		if norm == "" || norm == "." {
			continue
		}
		if sb.IsSensitivePath(norm) || (fs.Path != "" && sb.IsSensitivePath(fs.Path)) {
			continue
		}
		validGraphFiles[norm] = true
	}

	if len(payload.ConfirmedFacts) > 0 {
		merged.Warnings = appendUniqueWarning(merged.Warnings,
			"ignored model-supplied confirmed_facts; model claims cannot modify CONFIRMED facts")
	}

	if summary := sanitizeText(payload.PurposeSummary, maxUnderstandingTextBytes); summary != "" {
		merged.PurposeSummary = summary
	}

	omittedInvalidRefs := false
	downgradedTier := false

	mergeSlice := func(category string, existing []types.UnderstandingClaim, incoming []modelUnderstandingClaimInput) []types.UnderstandingClaim {
		if len(incoming) == 0 {
			return existing
		}
		usedIDs := make(map[string]bool, len(existing))
		seenStmts := make(map[string]bool, len(existing))
		for _, c := range existing {
			usedIDs[c.ID] = true
			seenStmts[strings.ToLower(strings.TrimSpace(c.Statement))] = true
		}

		for _, item := range incoming {
			stmt := sanitizeText(item.Statement, maxUnderstandingTextBytes)
			if stmt == "" {
				continue
			}
			lowStmt := strings.ToLower(stmt)
			if seenStmts[lowStmt] {
				continue
			}
			safeRefs, ok := validateModelEvidenceRefs(sb, validGraphFiles, item.EvidenceRefs)
			if !ok {
				omittedInvalidRefs = true
				continue
			}
			tier, wasDowngraded := capModelEpistemicTier(item.EpistemicTier)
			if wasDowngraded {
				downgradedTier = true
			}

			isStale := g.HintOnly
			if len(safeRefs) > 0 && !isStale {
				if posValid, _ := RevalidatePositivePaths(sb, g, safeRefs); !posValid {
					isStale = true
				}
			}

			id := sanitizeText(item.ID, 180)
			if id == "" {
				id = fmt.Sprintf("model:%s:%s", category, types.SHA256Hex([]byte(stmt))[:12])
			} else if !strings.HasPrefix(id, "model:") {
				id = "model:" + id
			}
			baseID := id
			for suffix := 2; usedIDs[id]; suffix++ {
				id = fmt.Sprintf("%s#%d", baseID, suffix)
			}

			usedIDs[id] = true
			seenStmts[lowStmt] = true
			existing = append(existing, types.UnderstandingClaim{
				ID:            id,
				Statement:     stmt,
				EpistemicTier: tier,
				SourceKind:    "model",
				EvidenceRefs:  safeRefs,
				Stale:         isStale,
			})
		}
		sortUnderstandingClaims(existing)
		return existing
	}

	merged.InferredRequirements = mergeSlice("inferred", merged.InferredRequirements, payload.InferredRequirements)
	merged.UnverifiedAssumptions = mergeSlice("assumption", merged.UnverifiedAssumptions, payload.UnverifiedAssumptions)
	merged.KnownGaps = mergeSlice("gap", merged.KnownGaps, payload.KnownGaps)

	if omittedInvalidRefs {
		merged.Warnings = appendUniqueWarning(merged.Warnings,
			"omitted one or more model claims referencing denied or unindexed evidence paths")
	}
	if downgradedTier {
		merged.Warnings = appendUniqueWarning(merged.Warnings,
			"downgraded one or more model claims from CONFIRMED/unsupported tier to INFERRED")
	}

	sort.Strings(merged.Warnings)
	return merged, nil
}

type codeownersRule struct {
	pattern  string
	owners   []string
	anchored bool
	dirOnly  bool
	re       *regexp.Regexp
}

func loadCodeownersRules(sb *sandbox.Sandbox) []codeownersRule {
	if sb == nil {
		return nil
	}
	candidates := []string{"CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS"}
	for _, cand := range candidates {
		if sb.IsSensitivePath(cand) {
			continue
		}
		data, _, _, _, err := sb.ReadWorkspaceBytes(cand)
		if err != nil || len(data) == 0 {
			continue
		}
		return parseCodeownersBytes(data)
	}
	return nil
}

func parseCodeownersBytes(data []byte) []codeownersRule {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	var rules []codeownersRule
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}
		// Strip inline trailing comment outside escaped chars.
		if idx := strings.Index(line, " #"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		pat := fields[0]
		var owners []string
		for _, ow := range fields[1:] {
			if strings.HasPrefix(ow, "#") {
				break
			}
			clean := strings.TrimSpace(redactText(ow))
			if clean != "" {
				owners = append(owners, clean)
			}
		}
		rule, ok := compileCodeownersRule(pat, owners)
		if ok {
			rules = append(rules, rule)
		}
	}
	return rules
}

func compileCodeownersRule(rawPattern string, owners []string) (codeownersRule, bool) {
	pat := strings.TrimSpace(strings.ReplaceAll(rawPattern, "\\", "/"))
	if pat == "" {
		return codeownersRule{}, false
	}
	dirOnly := strings.HasSuffix(pat, "/")
	anchored := strings.HasPrefix(pat, "/")
	trimmed := strings.TrimPrefix(pat, "/")
	if !anchored && strings.Contains(strings.TrimSuffix(trimmed, "/"), "/") {
		anchored = true
	}
	trimmed = strings.TrimSuffix(trimmed, "/")
	if trimmed == "" {
		if dirOnly || pat == "/" {
			re, err := regexp.Compile(`^.*$`)
			if err != nil {
				return codeownersRule{}, false
			}
			return codeownersRule{pattern: pat, owners: owners, anchored: true, dirOnly: true, re: re}, true
		}
		return codeownersRule{}, false
	}

	var expr strings.Builder
	if anchored {
		expr.WriteByte('^')
	} else {
		expr.WriteString(`(?:^|/)`)
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] == '*' {
			if i+1 < len(trimmed) && trimmed[i+1] == '*' {
				if i+2 < len(trimmed) && trimmed[i+2] == '/' {
					expr.WriteString(`(?:.*/)?`)
					i += 2
				} else {
					expr.WriteString(`.*`)
					i++
				}
			} else {
				expr.WriteString(`[^/]*`)
			}
			continue
		}
		if trimmed[i] == '?' {
			expr.WriteString(`[^/]`)
			continue
		}
		expr.WriteString(regexp.QuoteMeta(string(trimmed[i])))
	}
	if dirOnly || (!strings.Contains(path.Base(trimmed), ".") && trimmed != "*") {
		expr.WriteString(`(?:/.*)?$`)
	} else if trimmed == "*" {
		expr.WriteString(`(?:/.*)?$`)
	} else {
		expr.WriteByte('$')
	}
	re, err := regexp.Compile(expr.String())
	if err != nil {
		return codeownersRule{}, false
	}
	return codeownersRule{
		pattern:  pat,
		owners:   owners,
		anchored: anchored,
		dirOnly:  dirOnly,
		re:       re,
	}, true
}

func resolveOwnersForPath(relPath string, rules []codeownersRule) []string {
	norm := normalizeSlashPath(relPath)
	if norm == "" || len(rules) == 0 {
		return nil
	}
	var matched []string
	for _, r := range rules {
		if r.re != nil && r.re.MatchString(norm) {
			matched = r.owners
		}
	}
	if len(matched) == 0 {
		return nil
	}
	return append([]string(nil), matched...)
}

func resolveModuleOwners(sb *sandbox.Sandbox, mod string, srcPaths []string, rules []codeownersRule) []string {
	if len(rules) == 0 {
		return nil
	}
	ownerSet := map[string]bool{}
	targets := srcPaths
	if len(targets) == 0 && mod != "" && mod != "." {
		targets = []string{mod + "/_"}
	}
	for _, p := range targets {
		if sb != nil && sb.IsSensitivePath(p) {
			continue
		}
		for _, ow := range resolveOwnersForPath(p, rules) {
			clean := strings.TrimSpace(redactText(ow))
			if clean != "" {
				ownerSet[clean] = true
			}
		}
	}
	if len(ownerSet) == 0 {
		return nil
	}
	out := make([]string, 0, len(ownerSet))
	for ow := range ownerSet {
		out = append(out, ow)
	}
	sort.Strings(out)
	return out
}

func deriveModuleResponsibility(
	mod string,
	srcPaths []string,
	safeNodes map[string]types.KnowledgeNode,
	wfMap *types.BusinessWorkflowMap,
) string {
	// 1. Package doc comment from non-test file node summary (prefer doc.go, else sorted file order).
	var docSummaries []string
	var apiNames []string
	var modelNames []string
	var funcNames []string

	sortedSrc := append([]string(nil), srcPaths...)
	sort.Strings(sortedSrc)
	// Put doc.go first if present.
	sort.SliceStable(sortedSrc, func(i, j int) bool {
		iDoc := strings.EqualFold(path.Base(sortedSrc[i]), "doc.go")
		jDoc := strings.EqualFold(path.Base(sortedSrc[j]), "doc.go")
		if iDoc != jDoc {
			return iDoc
		}
		return sortedSrc[i] < sortedSrc[j]
	})

	for _, sp := range sortedSrc {
		if isTestFocusPath(sp) {
			continue
		}
		if fn, ok := safeNodes["file:"+sp]; ok && strings.TrimSpace(fn.Summary) != "" {
			docSummaries = append(docSummaries, strings.TrimSpace(fn.Summary))
			break
		}
	}

	if wfMap != nil {
		for _, ent := range wfMap.Entities {
			if ent.Module == mod && ent.Name != "" {
				modelNames = append(modelNames, ent.Name)
			}
		}
	}
	for _, n := range safeNodes {
		if normalizeSlashPath(n.Module) != mod && moduleDirForPath(n.Path) != mod {
			continue
		}
		if n.Path != "" && isTestFocusPath(n.Path) {
			continue
		}
		switch n.Kind {
		case types.NodeAPI:
			if n.Name != "" {
				apiNames = append(apiNames, n.Name)
			}
		case types.NodeDataModel:
			if n.Exported && n.Name != "" {
				modelNames = append(modelNames, n.Name)
			}
		case types.NodeFunction:
			if n.Exported && n.Name != "" {
				funcNames = append(funcNames, n.Name)
			}
		}
	}

	dedupSortCap := func(in []string, max int) []string {
		if len(in) == 0 {
			return nil
		}
		seen := map[string]bool{}
		var out []string
		for _, item := range in {
			if item == "" || seen[item] {
				continue
			}
			seen[item] = true
			out = append(out, item)
		}
		sort.Strings(out)
		if max > 0 && len(out) > max {
			out = out[:max]
		}
		return out
	}
	apiNames = dedupSortCap(apiNames, 3)
	modelNames = dedupSortCap(modelNames, 3)
	funcNames = dedupSortCap(funcNames, 3)

	var parts []string
	if len(docSummaries) > 0 {
		parts = append(parts, docSummaries[0])
	}
	if len(apiNames) > 0 {
		parts = append(parts, "Exposes APIs ["+strings.Join(apiNames, ", ")+"]")
	}
	if len(modelNames) > 0 {
		parts = append(parts, "manages models ["+strings.Join(modelNames, ", ")+"]")
	} else if len(parts) == 0 && len(funcNames) > 0 {
		parts = append(parts, "Provides ["+strings.Join(funcNames, ", ")+"]")
	}
	if len(parts) == 0 {
		return ""
	}
	return sanitizeText(strings.Join(parts, "; "), 240)
}
