package intel

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"crossverify/internal/pathutil"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

func isHistoricalNodeKind(k types.GraphNodeKind) bool {
	switch k {
	case types.NodeDecision, types.NodeFinding, types.NodeTask, types.NodeCommit:
		return true
	default:
		return false
	}
}

func isSynthesizedOrHistoricalEndpoint(id string) bool {
	return strings.HasPrefix(id, "feature:") ||
		strings.HasPrefix(id, "decision:") ||
		strings.HasPrefix(id, "finding:") ||
		strings.HasPrefix(id, "task:") ||
		strings.HasPrefix(id, "commit:")
}

var extensionlessImportSuffixes = []string{
	".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".py",
}

// resolvePythonDottedModuleTargetID resolves a `dep:python:<top>` EdgeImports edge using its
// full dotted `import_path` (and optional `base_import_path` from `from <base> import <name>`)
// to the most specific allowed live `module:<dir>` node in safeNodes/filesMap.
// When sb is non-nil, any sensitive dotted target is rejected immediately without falling back
// to an allowed ancestor/sibling module.
func resolvePythonDottedModuleTargetID(
	sb *sandbox.Sandbox,
	e types.KnowledgeEdge,
	safeNodes map[string]types.KnowledgeNode,
	filesMap map[string]types.KnowledgeFileState,
) (string, bool) {
	if e.Kind != types.EdgeImports || !strings.HasPrefix(e.ToID, "dep:python:") || len(filesMap) == 0 || len(safeNodes) == 0 {
		return "", false
	}
	if sb != nil && edgeReferencesSensitiveWorkspacePath(sb, e) {
		return "", false
	}

	impSpec := strings.TrimSpace(e.Metadata["import_path"])
	baseSpec := strings.TrimSpace(e.Metadata["base_import_path"])
	if impSpec == "" {
		impSpec = strings.TrimSpace(strings.TrimPrefix(e.ToID, "dep:python:"))
	}
	if impSpec == "" || strings.HasPrefix(impSpec, ".") {
		return "", false
	}

	resolveExact := func(spec string) (string, bool) {
		cands := pythonDottedSpecCandidates(spec)
		if len(cands) == 0 {
			return "", false
		}
		exact := cands[0]
		// 1. Exact package directory match (`module:pkg/sub/client` or `module:pkg`)
		if _, ok := safeNodes["module:"+exact]; ok {
			return "module:" + exact, true
		}
		// 2. Exact module file match (`pkg/sub/client.py`/`.pyi` -> parent `module:pkg/sub`)
		for _, ext := range []string{".py", ".pyi"} {
			if _, ok := filesMap[exact+ext]; ok {
				parentDir := path.Dir(exact)
				if parentDir == "" || parentDir == "/" {
					parentDir = "."
				}
				if _, hasParent := safeNodes["module:"+parentDir]; hasParent {
					return "module:" + parentDir, true
				}
			}
		}
		return "", false
	}

	if modID, ok := resolveExact(impSpec); ok {
		return modID, true
	}

	// For `from <baseSpec> import <symbol>`, if `<baseSpec>.<symbol>` is not itself a submodule
	// or subpackage, resolve `<baseSpec>` only when backed by an actual live Python file
	// (`<base>.py`/`.pyi`) or package init (`<base>/__init__.py`/`.pyi`). Never fall back to
	// an arbitrary ancestor module when a deeper submodule target is missing or denied.
	if baseSpec != "" && baseSpec != impSpec {
		baseCands := pythonDottedSpecCandidates(baseSpec)
		if len(baseCands) > 0 {
			basePath := baseCands[0]
			for _, ext := range []string{".py", ".pyi"} {
				if _, ok := filesMap[basePath+ext]; ok {
					parentDir := path.Dir(basePath)
					if parentDir == "" || parentDir == "/" {
						parentDir = "."
					}
					if _, hasParent := safeNodes["module:"+parentDir]; hasParent {
						return "module:" + parentDir, true
					}
				}
			}
			for _, initFile := range []string{"/__init__.py", "/__init__.pyi"} {
				if _, ok := filesMap[basePath+initFile]; ok {
					if _, hasPkg := safeNodes["module:"+basePath]; hasPkg {
						return "module:" + basePath, true
					}
				}
			}
		}
	}

	return "", false
}

func isPythonRelativeImportEdge(e types.KnowledgeEdge) bool {
	if e.Kind != types.EdgeImports || !strings.HasPrefix(e.FromID, "module:") || e.FromID != e.ToID {
		return false
	}
	imp := strings.TrimSpace(e.Metadata["import_path"])
	if imp == "" || !strings.HasPrefix(imp, ".") {
		return false
	}
	if strings.HasPrefix(imp, "./") || strings.HasPrefix(imp, "../") {
		return false
	}
	// Distinguish Python relative imports from bare-dot CommonJS `require(".")` / `require("..")`
	// using the edge's source-file provenance whenever available.
	if len(e.SourcePaths) > 0 {
		hasPythonSource := false
		for _, sp := range e.SourcePaths {
			if isPythonFilePath(sp) {
				hasPythonSource = true
				break
			}
		}
		if !hasPythonSource {
			return false
		}
	}
	return true
}

// resolvePythonRelativeModuleTargetID resolves a Python relative EdgeImports self-edge
// (e.g. `from ..shared import helper` stored with FromID==ToID==`module:pkg/api` and
// `import_path: "..shared.helper"`, `base_import_path: "..shared"`) from the importing
// directory to the target allowed `module:<dir>` node without mutating stored graph.Edges.
func resolvePythonRelativeModuleTargetID(
	sb *sandbox.Sandbox,
	e types.KnowledgeEdge,
	safeNodes map[string]types.KnowledgeNode,
	filesMap map[string]types.KnowledgeFileState,
) (string, bool) {
	if !isPythonRelativeImportEdge(e) || len(filesMap) == 0 || len(safeNodes) == 0 {
		return "", false
	}
	if sb != nil && edgeReferencesSensitiveWorkspacePath(sb, e) {
		return "", false
	}

	fromDir := edgeOriginDir(e)
	impSpec := strings.TrimSpace(e.Metadata["import_path"])
	baseSpec := strings.TrimSpace(e.Metadata["base_import_path"])

	hasRegularPackageInit := func(relTarget string) bool {
		for _, initFile := range []string{"/__init__.py", "/__init__.pyi"} {
			if _, ok := filesMap[relTarget+initFile]; ok {
				return true
			}
		}
		return false
	}
	hasModuleFile := func(relTarget string) bool {
		for _, ext := range []string{".py", ".pyi"} {
			if _, ok := filesMap[relTarget+ext]; ok {
				return true
			}
		}
		return false
	}

	// Unified Python import precedence:
	// 1. Regular package initializer (`<target>/__init__.py[i]`) -> `module:<target>`
	// 2. Module file (`<target>.py[i]`) -> parent `module:<parentDir>`
	// 3. Indexed namespace directory (`module:<target>`), allowed for exact targets only.
	resolveTargetPath := func(relTarget string, allowNamespaceDir bool) (string, bool) {
		if relTarget == "" || relTarget == "." {
			return "", false
		}
		if sb != nil && isSensitivePythonRelativeTarget(sb, relTarget) {
			return "", false
		}
		if hasRegularPackageInit(relTarget) {
			if _, hasPkg := safeNodes["module:"+relTarget]; hasPkg {
				return "module:" + relTarget, true
			}
		}
		if hasModuleFile(relTarget) {
			parentDir := path.Dir(relTarget)
			if parentDir == "" || parentDir == "/" {
				parentDir = "."
			}
			if _, hasParent := safeNodes["module:"+parentDir]; hasParent {
				return "module:" + parentDir, true
			}
		}
		if allowNamespaceDir {
			if _, ok := safeNodes["module:"+relTarget]; ok {
				return "module:" + relTarget, true
			}
		}
		return "", false
	}

	// When `from <base> import <name>` specifies a non-bare-dot base module/package, classify
	// the base first: if a module file `<base>.py[i]` wins over a namespace directory (no
	// `<base>/__init__.py[i]`), Python loads `<base>.py[i]` and never descends into the
	// shadowed directory `<base>/<name>`.
	if baseSpec != "" && baseSpec != impSpec && strings.TrimLeft(baseSpec, ".") != "" {
		if basePath, ok := resolvePythonRelativeImport(fromDir, baseSpec); ok {
			if sb != nil && isSensitivePythonRelativeTarget(sb, basePath) {
				return "", false
			}
			if !hasRegularPackageInit(basePath) && hasModuleFile(basePath) {
				return resolveTargetPath(basePath, false)
			}
		}
	}

	if targetPath, ok := resolvePythonRelativeImport(fromDir, impSpec); ok {
		if modID, okMod := resolveTargetPath(targetPath, true); okMod {
			return modID, true
		}
	}

	if baseSpec != "" && baseSpec != impSpec {
		if basePath, ok := resolvePythonRelativeImport(fromDir, baseSpec); ok {
			if modID, okMod := resolveTargetPath(basePath, false); okMod {
				return modID, true
			}
		}
	}

	return "", false
}

// resolveProjectedModuleTargetID maps an EdgeImports edge to a live allowed `module:<dir>`
// node ID without mutating stored graph.Edges:
//   - Python relative imports (`from ..shared import helper`) resolved from the importing dir
//     BEFORE accepting a stored self-endpoint,
//   - extensionless JS/TS relative imports (`module:<dir>/<stem>` -> `module:<dir>`),
//   - Python dotted imports (`dep:python:<top>` with full `import_path`).
func resolveProjectedModuleTargetID(
	sb *sandbox.Sandbox,
	e types.KnowledgeEdge,
	safeNodes map[string]types.KnowledgeNode,
	filesMap map[string]types.KnowledgeFileState,
) (string, bool) {
	if e.Kind != types.EdgeImports || len(filesMap) == 0 || len(safeNodes) == 0 {
		return "", false
	}
	if sb != nil && edgeReferencesSensitiveWorkspacePath(sb, e) {
		return "", false
	}
	if isPythonRelativeImportEdge(e) {
		return resolvePythonRelativeModuleTargetID(sb, e, safeNodes, filesMap)
	}
	if strings.HasPrefix(e.ToID, "module:") {
		if _, exists := safeNodes[e.ToID]; exists {
			return e.ToID, true
		}
		cand := strings.TrimPrefix(e.ToID, "module:")
		if cand == "" || cand == "." {
			return "", false
		}
		parentDir := path.Dir(cand)
		if parentDir == "" || parentDir == "/" {
			parentDir = "."
		}
		parentModID := "module:" + parentDir
		if _, hasParent := safeNodes[parentModID]; !hasParent {
			return "", false
		}
		for _, ext := range extensionlessImportSuffixes {
			if _, ok := filesMap[cand+ext]; ok {
				return parentModID, true
			}
		}
		return "", false
	}
	if strings.HasPrefix(e.ToID, "dep:python:") {
		return resolvePythonDottedModuleTargetID(sb, e, safeNodes, filesMap)
	}
	return "", false
}

// resolveExtensionlessModuleTargetID preserves the sandbox-less projection entry point
// while delegating to resolveProjectedModuleTargetID.
func resolveExtensionlessModuleTargetID(
	e types.KnowledgeEdge,
	safeNodes map[string]types.KnowledgeNode,
	filesMap map[string]types.KnowledgeFileState,
) (string, bool) {
	return resolveProjectedModuleTargetID(nil, e, safeNodes, filesMap)
}

func slugifyFeatureName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	var b strings.Builder
	prevDash := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

// SynthesizeFeatureNodesInGraph deterministically derives grounded NodeFeature entities
// from live non-denied modules that expose public APIs or cohesive exported domain surfaces,
// linking them via EdgeImplements (module -> feature), EdgeExposes (feature -> api), and
// EdgeDocumentedBy (feature -> requirement) so modules_for_feature and
// features_depending_on_module queries operate directly on real codebases.
func SynthesizeFeatureNodesInGraph(graph *types.ProjectKnowledgeGraph, sb *sandbox.Sandbox) {
	if graph == nil || len(graph.Nodes) == 0 {
		return
	}

	type modFeatureAgg struct {
		module      string
		sourcePaths map[string]bool
		apis        []types.KnowledgeNode
		exported    int
		stale       bool
	}
	byMod := map[string]*modFeatureAgg{}
	getAgg := func(mod string) *modFeatureAgg {
		if mod == "" {
			mod = "."
		}
		a, ok := byMod[mod]
		if !ok {
			a = &modFeatureAgg{module: mod, sourcePaths: map[string]bool{}}
			byMod[mod] = a
		}
		return a
	}

	var reqNodes []types.KnowledgeNode
	for _, n := range graph.Nodes {
		if sb != nil && !isSafeGraphNode(sb, n) {
			continue
		}
		switch n.Kind {
		case types.NodeAPI:
			if n.Path != "" && !isTestFocusPath(n.Path) {
				agg := getAgg(n.Module)
				agg.apis = append(agg.apis, n)
				agg.sourcePaths[n.Path] = true
				agg.stale = agg.stale || n.Stale
			}
		case types.NodeFunction, types.NodeDataModel:
			if n.Exported && n.Path != "" && !isTestFocusPath(n.Path) {
				agg := getAgg(n.Module)
				agg.exported++
				agg.sourcePaths[n.Path] = true
				agg.stale = agg.stale || n.Stale
			}
		case types.NodeRequirement:
			reqNodes = append(reqNodes, n)
		}
	}

	modNames := make([]string, 0, len(byMod))
	for m := range byMod {
		modNames = append(modNames, m)
	}
	sort.Strings(modNames)

	edgeByID := make(map[string]types.KnowledgeEdge, len(graph.Edges))
	for _, e := range graph.Edges {
		edgeByID[e.ID] = e
	}

	for _, mod := range modNames {
		agg := byMod[mod]
		// Only synthesize feature nodes for modules exposing APIs or meaningful exported surfaces.
		if len(agg.apis) == 0 && agg.exported < 2 {
			continue
		}
		if sb != nil && isSensitiveModule(sb, mod) {
			continue
		}
		base := path.Base(mod)
		if base == "." || base == "/" || base == "" {
			base = "workspace-root"
		}
		slug := slugifyFeatureName(mod)
		if slug == "" {
			slug = slugifyFeatureName(base)
		}
		if slug == "" {
			continue
		}

		srcPaths := make([]string, 0, len(agg.sourcePaths))
		for sp := range agg.sourcePaths {
			if sb != nil && sb.IsSensitivePath(sp) {
				continue
			}
			srcPaths = append(srcPaths, sp)
		}
		sort.Strings(srcPaths)
		if len(srcPaths) == 0 {
			continue
		}

		featID := "feature:" + slug
		featNode := types.KnowledgeNode{
			ID:          featID,
			Kind:        types.NodeFeature,
			Name:        base,
			Module:      mod,
			Path:        srcPaths[0],
			Exported:    true,
			Summary:     fmt.Sprintf("Feature surface for module %s (%d API(s), %d exported symbol(s))", mod, len(agg.apis), agg.exported),
			SourcePaths: srcPaths,
			Stale:       agg.stale,
			Metadata: map[string]string{
				"origin":       "synthesized_from_live_code",
				"module":       mod,
				"api_count":    fmt.Sprintf("%d", len(agg.apis)),
				"export_count": fmt.Sprintf("%d", agg.exported),
			},
		}
		if sb != nil && !isSafeGraphNode(sb, featNode) {
			continue
		}
		graph.Nodes[featID] = featNode

		modID := "module:" + mod
		if _, hasMod := graph.Nodes[modID]; hasMod {
			e := types.KnowledgeEdge{
				ID:          makeEdgeID(types.EdgeImplements, modID, featID),
				Kind:        types.EdgeImplements,
				FromID:      modID,
				ToID:        featID,
				SourcePaths: srcPaths,
				Confidence:  0.90,
				Metadata:    map[string]string{"origin": "feature_synthesis"},
			}
			edgeByID[e.ID] = e
		}

		sort.Slice(agg.apis, func(i, j int) bool { return agg.apis[i].ID < agg.apis[j].ID })
		for _, api := range agg.apis {
			e := types.KnowledgeEdge{
				ID:          makeEdgeID(types.EdgeExposes, featID, api.ID),
				Kind:        types.EdgeExposes,
				FromID:      featID,
				ToID:        api.ID,
				SourcePaths: normalizeSourcePaths(api.Path),
				Confidence:  0.95,
				Metadata:    map[string]string{"origin": "feature_synthesis"},
			}
			edgeByID[e.ID] = e
		}

		// Link documented requirements whose tokens match this feature's module/name.
		featTokens := map[string]bool{}
		for _, tok := range splitIdentifierTokens(mod + " " + base) {
			if len(tok) >= 3 && !genericRequirementStopwords[tok] {
				featTokens[tok] = true
			}
		}
		if len(featTokens) > 0 {
			for _, req := range reqNodes {
				matched := false
				for _, tok := range splitIdentifierTokens(req.Name + " " + req.Summary) {
					if featTokens[tok] {
						matched = true
						break
					}
				}
				if matched {
					e := types.KnowledgeEdge{
						ID:          makeEdgeID(types.EdgeDocumentedBy, featID, req.ID),
						Kind:        types.EdgeDocumentedBy,
						FromID:      featID,
						ToID:        req.ID,
						SourcePaths: normalizeSourcePaths(req.Path),
						Confidence:  0.75,
						Metadata:    map[string]string{"origin": "feature_synthesis"},
					}
					edgeByID[e.ID] = e
				}
			}
		}
	}

	edges := make([]types.KnowledgeEdge, 0, len(edgeByID))
	for _, e := range edgeByID {
		edges = append(edges, e)
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].ID != edges[j].ID {
			return edges[i].ID < edges[j].ID
		}
		return string(edges[i].Kind) < string(edges[j].Kind)
	})
	graph.Edges = edges
}

// computeSourceFilesDigest computes an opaque SHA-256 over the sorted live ContentSHA256
// values of safePaths in graph so historical non-decision nodes can detect live-code drift
// without storing any raw file paths in Metadata keys.
func computeSourceFilesDigest(graph *types.ProjectKnowledgeGraph, safePaths []string) string {
	if graph == nil || len(safePaths) == 0 {
		return ""
	}
	normPaths := normalizeSourcePaths(safePaths...)
	h := sha256.New()
	_, _ = io.WriteString(h, "crossverify:hist_source_files:v1\n")
	count := 0
	for _, p := range normPaths {
		if fs, ok := graph.Files[p]; ok && fs.ContentDigestVerified && fs.ContentSHA256 != "" {
			_, _ = fmt.Fprintf(h, "%d:%s=%s\n", len(p), p, fs.ContentSHA256)
			count++
		}
	}
	if count == 0 {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func recordLiveFileSnapshotsInMeta(graph *types.ProjectKnowledgeGraph, meta map[string]string, safePaths []string) {
	if graph == nil || meta == nil {
		return
	}
	if digest := computeSourceFilesDigest(graph, safePaths); digest != "" {
		meta["source_files_digest"] = digest
	}
}

func upsertHistoricalNodeEdges(
	graph *types.ProjectKnowledgeGraph,
	nodeID string,
	replaceKinds map[types.GraphEdgeKind]bool,
	newEdges []types.KnowledgeEdge,
) {
	kept := make([]types.KnowledgeEdge, 0, len(graph.Edges)+len(newEdges))
	for _, e := range graph.Edges {
		if e.FromID == nodeID && replaceKinds[e.Kind] {
			continue
		}
		kept = append(kept, e)
	}
	kept = append(kept, newEdges...)
	sort.Slice(kept, func(i, j int) bool {
		if kept[i].ID != kept[j].ID {
			return kept[i].ID < kept[j].ID
		}
		return string(kept[i].Kind) < string(kept[j].Kind)
	})
	graph.Edges = kept
}

// UpsertFindingInGraph indexes a canonical finding reference into graph as a NodeFinding
// linked via EdgeRelatesTo to validated non-denied files. Strictly advisory — never stores
// unverified prose and never overrides live source-code evidence.
func UpsertFindingInGraph(
	graph *types.ProjectKnowledgeGraph,
	sb *sandbox.Sandbox,
	auditID string,
	enr types.FindingEnrichment,
	rawPaths []string,
	now time.Time,
) bool {
	if graph == nil || sb == nil {
		return false
	}
	auditID = strings.TrimSpace(auditID)
	findingID := strings.TrimSpace(enr.FindingID)
	if auditID == "" || findingID == "" {
		return false
	}
	safePaths, ok := resolveAndFilterPathsStrict(sb, rawPaths)
	if !ok || len(safePaths) == 0 {
		return false
	}

	nodeID := fmt.Sprintf("finding:%s:%s", auditID, findingID)
	status := string(enr.ValidationState)
	if status == "" {
		status = string(enr.Status)
	}
	safeName, _ := sandbox.RedactSecrets(fmt.Sprintf("Finding %s (%s/%s)", findingID, enr.Severity, status))
	meta := map[string]string{
		"source_audit_id":  auditID,
		"finding_id":       findingID,
		"severity":         string(enr.Severity),
		"status":           string(enr.Status),
		"validation_state": string(enr.ValidationState),
		"epistemic_role":   "historical_advisory",
	}
	if snap := strings.TrimSpace(enr.ValidationSnapshotSHA); snap != "" {
		meta["validation_snapshot_sha"] = snap
	}
	recordLiveFileSnapshotsInMeta(graph, meta, safePaths)

	node := types.KnowledgeNode{
		ID:          nodeID,
		Kind:        types.NodeFinding,
		Name:        safeName,
		Path:        safePaths[0],
		Module:      moduleDirForPath(safePaths[0]),
		SourcePaths: append([]string(nil), safePaths...),
		Metadata:    meta,
	}
	if !isSafeGraphNode(sb, node) {
		return false
	}
	if graph.Nodes == nil {
		graph.Nodes = make(map[string]types.KnowledgeNode)
	}
	graph.Nodes[nodeID] = node

	var newEdges []types.KnowledgeEdge
	for _, p := range safePaths {
		toID := "file:" + p
		newEdges = append(newEdges, types.KnowledgeEdge{
			ID:          makeEdgeID(types.EdgeRelatesTo, nodeID, toID),
			Kind:        types.EdgeRelatesTo,
			FromID:      nodeID,
			ToID:        toID,
			SourcePaths: []string{p},
			Confidence:  1.0,
			Metadata: map[string]string{
				"source_audit_id": auditID,
				"finding_id":      findingID,
			},
		})
	}
	upsertHistoricalNodeEdges(graph, nodeID, map[types.GraphEdgeKind]bool{types.EdgeRelatesTo: true}, newEdges)
	if !now.IsZero() {
		graph.SyncedAt = now.UTC().Round(0)
	}
	return true
}

// UpsertTaskInGraph indexes an ImprovementTask into graph as a NodeTask linked via
// EdgeAffects to affected workspace files and EdgeDerivedFrom to its originating decision/findings.
func UpsertTaskInGraph(
	graph *types.ProjectKnowledgeGraph,
	sb *sandbox.Sandbox,
	auditID string,
	task types.ImprovementTask,
	rawPaths []string,
	now time.Time,
) bool {
	if graph == nil || sb == nil {
		return false
	}
	auditID = strings.TrimSpace(auditID)
	taskID := strings.TrimSpace(task.ID)
	if auditID == "" || taskID == "" || task.Revision < 1 {
		return false
	}
	safePaths, ok := resolveAndFilterPathsStrict(sb, rawPaths)
	if !ok || len(safePaths) == 0 {
		return false
	}

	nodeID := fmt.Sprintf("task:%s:%s", auditID, taskID)
	safeTitle, _ := sandbox.RedactSecrets(strings.TrimSpace(task.Title))
	if safeTitle == "" {
		safeTitle = taskID
	}
	meta := map[string]string{
		"source_audit_id": auditID,
		"task_id":         taskID,
		"status":          string(task.Status),
		"revision":        fmt.Sprintf("%d", task.Revision),
		"epistemic_role":  "historical_advisory",
	}
	if decID := strings.TrimSpace(task.DecisionID); decID != "" {
		meta["decision_id"] = decID
	}
	if snap := strings.TrimSpace(task.ImplementedSnapshotSHA); snap != "" {
		meta["implemented_snapshot_sha"] = snap
	}
	recordLiveFileSnapshotsInMeta(graph, meta, safePaths)

	node := types.KnowledgeNode{
		ID:          nodeID,
		Kind:        types.NodeTask,
		Name:        fmt.Sprintf("Task %s (%s): %s", taskID, task.Status, sanitizeText(safeTitle, 96)),
		Path:        safePaths[0],
		Module:      moduleDirForPath(safePaths[0]),
		SourcePaths: append([]string(nil), safePaths...),
		Metadata:    meta,
	}
	if !isSafeGraphNode(sb, node) {
		return false
	}
	if graph.Nodes == nil {
		graph.Nodes = make(map[string]types.KnowledgeNode)
	}
	graph.Nodes[nodeID] = node

	var newEdges []types.KnowledgeEdge
	for _, p := range safePaths {
		toID := "file:" + p
		newEdges = append(newEdges, types.KnowledgeEdge{
			ID:          makeEdgeID(types.EdgeAffects, nodeID, toID),
			Kind:        types.EdgeAffects,
			FromID:      nodeID,
			ToID:        toID,
			SourcePaths: []string{p},
			Confidence:  1.0,
			Metadata: map[string]string{
				"source_audit_id": auditID,
				"task_id":         taskID,
			},
		})
	}
	if decID := strings.TrimSpace(task.DecisionID); decID != "" {
		decNodeID := fmt.Sprintf("decision:%s:%s", auditID, decID)
		if _, exists := graph.Nodes[decNodeID]; exists {
			newEdges = append(newEdges, types.KnowledgeEdge{
				ID:          makeEdgeID(types.EdgeDerivedFrom, nodeID, decNodeID),
				Kind:        types.EdgeDerivedFrom,
				FromID:      nodeID,
				ToID:        decNodeID,
				SourcePaths: append([]string(nil), safePaths...),
				Confidence:  1.0,
			})
		}
	}
	for _, fid := range task.FindingIDs {
		fid = strings.TrimSpace(fid)
		if fid == "" {
			continue
		}
		fNodeID := fmt.Sprintf("finding:%s:%s", auditID, fid)
		if _, exists := graph.Nodes[fNodeID]; exists {
			newEdges = append(newEdges, types.KnowledgeEdge{
				ID:          makeEdgeID(types.EdgeDerivedFrom, nodeID, fNodeID),
				Kind:        types.EdgeDerivedFrom,
				FromID:      nodeID,
				ToID:        fNodeID,
				SourcePaths: append([]string(nil), safePaths...),
				Confidence:  1.0,
			})
		}
	}

	upsertHistoricalNodeEdges(graph, nodeID, map[types.GraphEdgeKind]bool{
		types.EdgeAffects:     true,
		types.EdgeDerivedFrom: true,
	}, newEdges)
	if !now.IsZero() {
		graph.SyncedAt = now.UTC().Round(0)
	}
	return true
}

// UpsertCodeChangeInGraph indexes a code change (Git HEAD commit, promoted task edit, or
// rollback) into graph as a NodeCommit linked via EdgeAffects to every validated non-denied file.
func UpsertCodeChangeInGraph(
	graph *types.ProjectKnowledgeGraph,
	sb *sandbox.Sandbox,
	changeID string,
	sourceKind string,
	label string,
	rawPaths []string,
	commitOrPatchSHA string,
	now time.Time,
) bool {
	if graph == nil || sb == nil {
		return false
	}
	changeID = strings.TrimSpace(changeID)
	if changeID == "" {
		return false
	}
	safePaths, ok := resolveAndFilterPathsStrict(sb, rawPaths)
	if !ok || len(safePaths) == 0 {
		return false
	}

	nodeID := "commit:" + changeID
	safeLabel, _ := sandbox.RedactSecrets(strings.TrimSpace(label))
	if safeLabel == "" {
		safeLabel = fmt.Sprintf("Code change %s", changeID)
	}
	meta := map[string]string{
		"change_id":      changeID,
		"source_kind":    strings.TrimSpace(sourceKind),
		"epistemic_role": "historical_advisory",
	}
	if sha := strings.TrimSpace(commitOrPatchSHA); sha != "" {
		meta["commit_or_patch_sha"] = sha
	}
	if !now.IsZero() {
		meta["recorded_at"] = now.UTC().Format(time.RFC3339)
	}
	recordLiveFileSnapshotsInMeta(graph, meta, safePaths)

	node := types.KnowledgeNode{
		ID:          nodeID,
		Kind:        types.NodeCommit,
		Name:        sanitizeText(safeLabel, 120),
		Path:        safePaths[0],
		Module:      moduleDirForPath(safePaths[0]),
		SourcePaths: append([]string(nil), safePaths...),
		Metadata:    meta,
	}
	if !isSafeGraphNode(sb, node) {
		return false
	}
	if graph.Nodes == nil {
		graph.Nodes = make(map[string]types.KnowledgeNode)
	}
	graph.Nodes[nodeID] = node

	var newEdges []types.KnowledgeEdge
	for _, p := range safePaths {
		toID := "file:" + p
		newEdges = append(newEdges, types.KnowledgeEdge{
			ID:          makeEdgeID(types.EdgeAffects, nodeID, toID),
			Kind:        types.EdgeAffects,
			FromID:      nodeID,
			ToID:        toID,
			SourcePaths: []string{p},
			Confidence:  1.0,
			Metadata: map[string]string{
				"change_id":   changeID,
				"source_kind": strings.TrimSpace(sourceKind),
			},
		})
	}
	upsertHistoricalNodeEdges(graph, nodeID, map[types.GraphEdgeKind]bool{types.EdgeAffects: true}, newEdges)
	if !now.IsZero() {
		graph.SyncedAt = now.UTC().Round(0)
	}
	return true
}

func filterSafeCommittedPaths(sb *sandbox.Sandbox, rawPaths []string, dirtySet map[string]bool) (safePaths []string, hasDirtyCommitted bool) {
	if sb == nil || len(rawPaths) == 0 {
		return nil, false
	}
	root := sb.Root()
	seen := make(map[string]struct{}, len(rawPaths))
	safe := make([]string, 0, len(rawPaths))
	for _, raw := range rawPaths {
		cand := ParseCitationPath(raw)
		if cand == "" {
			continue
		}
		absPath, relSlash, missingOnDisk, err := pathutil.ResolveWorkspacePath(cand, root, true)
		if err != nil {
			continue
		}
		relNorm := normalizeSlashPath(relSlash)
		if relNorm == "" || relNorm == "." {
			continue
		}
		if sb.IsSensitivePath(relNorm) || isSensitiveModule(sb, relNorm) {
			continue
		}
		if dirtySet[relNorm] {
			hasDirtyCommitted = true
		}
		if missingOnDisk {
			continue
		}
		info, lerr := os.Lstat(absPath)
		if lerr != nil || !info.Mode().IsRegular() {
			continue
		}
		if _, dup := seen[relNorm]; dup {
			continue
		}
		seen[relNorm] = struct{}{}
		safe = append(safe, relNorm)
	}
	if len(safe) == 0 {
		return nil, hasDirtyCommitted
	}
	sort.Strings(safe)
	return safe, hasDirtyCommitted
}

// UpsertGitCommitInGraph indexes or preserves an immutable Git commit node in graph
// under the stable full-SHA ID "commit:git:<fullSHA>" (migrating any legacy short-SHA
// "commit:git:<shortSHA>" node and its edges if present). Existing commit nodes preserve
// their original source_files_digest and Stale/superseded markers across re-syncs instead
// of overwriting them with mutated working-tree digests. When any safe committed path is
// present in dirtyPaths, the commit node is marked Stale=true / superseded_by_live_code=true
// without recording dirty working-tree digests as the committed baseline.
func UpsertGitCommitInGraph(
	graph *types.ProjectKnowledgeGraph,
	sb *sandbox.Sandbox,
	fullSHA, shortSHA, label string,
	committedPaths, dirtyPaths []string,
	now time.Time,
) bool {
	if graph == nil || sb == nil {
		return false
	}
	fullSHA = strings.TrimSpace(fullSHA)
	shortSHA = strings.TrimSpace(shortSHA)
	idSuffix := fullSHA
	if idSuffix == "" {
		idSuffix = shortSHA
	}
	if idSuffix == "" {
		return false
	}
	changeID := "git:" + idSuffix
	nodeID := "commit:" + changeID

	dirtySet := make(map[string]bool, len(dirtyPaths))
	for _, dp := range dirtyPaths {
		norm := normalizeSlashPath(dp)
		if norm == "" || norm == "." {
			continue
		}
		if sb.IsSensitivePath(norm) || isSensitiveModule(sb, norm) {
			continue
		}
		dirtySet[norm] = true
	}

	// Check for an already-indexed immutable commit node (canonical full-SHA ID or legacy short-SHA ID).
	var (
		existing     types.KnowledgeNode
		found        bool
		migratedFrom string
	)
	if graph.Nodes != nil {
		if n, ok := graph.Nodes[nodeID]; ok && n.Kind == types.NodeCommit {
			existing = n
			found = true
		} else if shortSHA != "" && shortSHA != idSuffix {
			legacyID := "commit:git:" + shortSHA
			if legacy, ok := graph.Nodes[legacyID]; ok && legacy.Kind == types.NodeCommit {
				legacySHA := strings.TrimSpace(legacy.Metadata["commit_or_patch_sha"])
				if (fullSHA != "" && legacySHA == fullSHA) ||
					legacySHA == shortSHA ||
					(legacySHA == "" && legacy.Metadata["change_id"] == "git:"+shortSHA) {
					existing = legacy
					found = true
					migratedFrom = legacyID
				}
			}
		}
	}

	if found {
		cp := types.CloneKnowledgeNode(existing)
		if !isSafeGraphNode(sb, cp) {
			return false
		}
		if cp.Metadata == nil {
			cp.Metadata = map[string]string{}
		}
		cp.ID = nodeID
		cp.Metadata["change_id"] = changeID
		if cp.Metadata["source_kind"] == "" {
			cp.Metadata["source_kind"] = "git_commit"
		}
		if cp.Metadata["epistemic_role"] == "" {
			cp.Metadata["epistemic_role"] = "historical_advisory"
		}
		if fullSHA != "" {
			cp.Metadata["commit_or_patch_sha"] = fullSHA
		} else if cp.Metadata["commit_or_patch_sha"] == "" && shortSHA != "" {
			cp.Metadata["commit_or_patch_sha"] = shortSHA
		}

		// Preserve existing source_files_digest, Stale, superseded_by_live_code, and stale_reason;
		// additionally mark stale/superseded if any safe committed path is currently dirty or drifted.
		dirtyOverlap := false
		for _, sp := range cp.SourcePaths {
			if dirtySet[normalizeSlashPath(sp)] {
				dirtyOverlap = true
				break
			}
		}
		if !dirtyOverlap {
			_, dirtyOverlap = filterSafeCommittedPaths(sb, committedPaths, dirtySet)
		}
		if dirtyOverlap {
			cp.Stale = true
			cp.Metadata["superseded_by_live_code"] = "true"
			if cp.Metadata["stale_reason"] == "" {
				cp.Metadata["stale_reason"] = "working tree has uncommitted modifications to committed file(s)"
			}
		}
		if recDigest := cp.Metadata["source_files_digest"]; recDigest != "" {
			if liveDigest := computeSourceFilesDigest(graph, cp.SourcePaths); liveDigest != "" && liveDigest != recDigest {
				cp.Stale = true
				cp.Metadata["superseded_by_live_code"] = "true"
			}
		}

		if migratedFrom != "" {
			delete(graph.Nodes, migratedFrom)
		}
		graph.Nodes[nodeID] = cp

		if migratedFrom != "" && len(graph.Edges) > 0 {
			edgeByID := make(map[string]types.KnowledgeEdge, len(graph.Edges))
			for _, e := range graph.Edges {
				ec := types.CloneKnowledgeEdge(e)
				changed := false
				if ec.FromID == migratedFrom {
					ec.FromID = nodeID
					changed = true
				}
				if ec.ToID == migratedFrom {
					ec.ToID = nodeID
					changed = true
				}
				if changed {
					idKind := ec.Kind
					if ec.Tombstoned && ec.Metadata != nil && ec.Metadata["original_kind"] != "" {
						idKind = types.GraphEdgeKind(ec.Metadata["original_kind"])
					}
					ec.ID = makeEdgeID(idKind, ec.FromID, ec.ToID)
					if ec.Metadata != nil && ec.Metadata["change_id"] == "git:"+shortSHA {
						ec.Metadata["change_id"] = changeID
					}
				}
				edgeByID[ec.ID] = ec
			}
			migratedEdges := make([]types.KnowledgeEdge, 0, len(edgeByID))
			for _, e := range edgeByID {
				migratedEdges = append(migratedEdges, e)
			}
			sort.Slice(migratedEdges, func(i, j int) bool {
				if migratedEdges[i].ID != migratedEdges[j].ID {
					return migratedEdges[i].ID < migratedEdges[j].ID
				}
				return string(migratedEdges[i].Kind) < string(migratedEdges[j].Kind)
			})
			graph.Edges = migratedEdges
		}
		if !now.IsZero() && (migratedFrom != "" || dirtyOverlap) {
			graph.SyncedAt = now.UTC().Round(0)
		}
		return true
	}

	safePaths, hasDirtyCommitted := filterSafeCommittedPaths(sb, committedPaths, dirtySet)
	if len(safePaths) == 0 {
		return false
	}

	safeLabel, _ := sandbox.RedactSecrets(strings.TrimSpace(label))
	if safeLabel == "" {
		safeLabel = fmt.Sprintf("Git HEAD %s", idSuffix)
	}
	meta := map[string]string{
		"change_id":      changeID,
		"source_kind":    "git_commit",
		"epistemic_role": "historical_advisory",
	}
	if fullSHA != "" {
		meta["commit_or_patch_sha"] = fullSHA
	} else if shortSHA != "" {
		meta["commit_or_patch_sha"] = shortSHA
	}
	if !now.IsZero() {
		meta["recorded_at"] = now.UTC().Format(time.RFC3339)
	}

	stale := false
	if hasDirtyCommitted {
		stale = true
		meta["superseded_by_live_code"] = "true"
		meta["stale_reason"] = "working tree has uncommitted modifications to committed file(s)"
		// Never record dirty working-tree digests as the committed baseline.
	} else {
		recordLiveFileSnapshotsInMeta(graph, meta, safePaths)
	}

	node := types.KnowledgeNode{
		ID:          nodeID,
		Kind:        types.NodeCommit,
		Name:        sanitizeText(safeLabel, 120),
		Path:        safePaths[0],
		Module:      moduleDirForPath(safePaths[0]),
		SourcePaths: append([]string(nil), safePaths...),
		Stale:       stale,
		Metadata:    meta,
	}
	if !isSafeGraphNode(sb, node) {
		return false
	}
	if graph.Nodes == nil {
		graph.Nodes = make(map[string]types.KnowledgeNode)
	}
	graph.Nodes[nodeID] = node

	var newEdges []types.KnowledgeEdge
	for _, p := range safePaths {
		toID := "file:" + p
		newEdges = append(newEdges, types.KnowledgeEdge{
			ID:          makeEdgeID(types.EdgeAffects, nodeID, toID),
			Kind:        types.EdgeAffects,
			FromID:      nodeID,
			ToID:        toID,
			SourcePaths: []string{p},
			Confidence:  1.0,
			Metadata: map[string]string{
				"change_id":   changeID,
				"source_kind": "git_commit",
			},
		})
	}
	upsertHistoricalNodeEdges(graph, nodeID, map[types.GraphEdgeKind]bool{types.EdgeAffects: true}, newEdges)
	if !now.IsZero() {
		graph.SyncedAt = now.UTC().Round(0)
	}
	return true
}

// CarryOverAndReconcileHistoricalNodes carries safe historical nodes (decisions, findings,
// tasks, code changes) from existing into syncedGraph and reconciles every historical node
// against live source files so stale or superseded historical records are explicitly marked
// Stale=true and NEVER silently override live source-code evidence.
func CarryOverAndReconcileHistoricalNodes(
	syncedGraph *types.ProjectKnowledgeGraph,
	existing *types.ProjectKnowledgeGraph,
	sb *sandbox.Sandbox,
) {
	if syncedGraph == nil {
		return
	}
	if syncedGraph.Nodes == nil {
		syncedGraph.Nodes = map[string]types.KnowledgeNode{}
	}

	if existing != nil {
		preservedIDs := map[string]bool{}
		for id, n := range existing.Nodes {
			if !isHistoricalNodeKind(n.Kind) {
				continue
			}
			if _, already := syncedGraph.Nodes[id]; already {
				continue
			}
			if sb != nil && !isSafeGraphNode(sb, n) {
				continue
			}
			cp := types.CloneKnowledgeNode(n)
			// Detect live-code changes between existing and syncedGraph for any referenced source file.
			for _, sp := range cp.SourcePaths {
				norm := normalizeSlashPath(sp)
				if norm == "" || norm == "." {
					continue
				}
				oldFS, hadOld := existing.Files[norm]
				newFS, hasNew := syncedGraph.Files[norm]
				if !hasNew || (hadOld && oldFS.ContentDigestVerified && newFS.ContentDigestVerified && oldFS.ContentSHA256 != "" && newFS.ContentSHA256 != "" && oldFS.ContentSHA256 != newFS.ContentSHA256) {
					cp.Stale = true
					if cp.Metadata == nil {
						cp.Metadata = map[string]string{}
					}
					cp.Metadata["superseded_by_live_code"] = "true"
					break
				}
			}
			syncedGraph.Nodes[id] = cp
			preservedIDs[id] = true
		}
		if len(preservedIDs) > 0 {
			edgeByID := make(map[string]types.KnowledgeEdge, len(syncedGraph.Edges)+len(existing.Edges))
			for _, e := range syncedGraph.Edges {
				edgeByID[e.ID] = e
			}
			for _, e := range existing.Edges {
				if e.Tombstoned || e.Kind == types.EdgeTombstoned {
					continue
				}
				if !preservedIDs[e.FromID] && !preservedIDs[e.ToID] {
					continue
				}
				if sb != nil && isSensitiveEdge(sb, e) {
					continue
				}
				if _, hasFrom := syncedGraph.Nodes[e.FromID]; !hasFrom {
					continue
				}
				if _, hasTo := syncedGraph.Nodes[e.ToID]; !hasTo {
					continue
				}
				if _, exists := edgeByID[e.ID]; !exists {
					edgeByID[e.ID] = types.CloneKnowledgeEdge(e)
				}
			}
			edges := make([]types.KnowledgeEdge, 0, len(edgeByID))
			for _, e := range edgeByID {
				edges = append(edges, e)
			}
			sort.Slice(edges, func(i, j int) bool {
				if edges[i].ID != edges[j].ID {
					return edges[i].ID < edges[j].ID
				}
				return string(edges[i].Kind) < string(edges[j].Kind)
			})
			syncedGraph.Edges = edges
		}
	}

	ReconcileHistoricalNodesAgainstLiveGraph(syncedGraph, sb)
}

// ReconcileHistoricalNodesAgainstLiveGraph checks every historical node (decision, finding,
// task, code change) against live graph.Files so historical records referencing deleted or
// content-mutated files are explicitly marked Stale=true with superseded_by_live_code=true.
func ReconcileHistoricalNodesAgainstLiveGraph(graph *types.ProjectKnowledgeGraph, sb *sandbox.Sandbox) {
	if graph == nil || len(graph.Nodes) == 0 {
		return
	}
	for id, n := range graph.Nodes {
		if !isHistoricalNodeKind(n.Kind) {
			continue
		}
		if sb != nil && !isSafeGraphNode(sb, n) {
			delete(graph.Nodes, id)
			continue
		}
		stale := n.Stale
		superseded := n.Metadata != nil && n.Metadata["superseded_by_live_code"] == "true"
		for _, sp := range n.SourcePaths {
			norm := normalizeSlashPath(sp)
			if norm == "" || norm == "." {
				continue
			}
			liveFS, exists := graph.Files[norm]
			if !exists {
				stale = true
				superseded = true
				break
			}
			if liveFS.Stale {
				stale = true
			}
		}
		if !superseded && n.Metadata != nil {
			if recordedDigest := n.Metadata["source_files_digest"]; recordedDigest != "" {
				if liveDigest := computeSourceFilesDigest(graph, n.SourcePaths); liveDigest != "" && liveDigest != recordedDigest {
					stale = true
					superseded = true
				}
			}
		}
		n.Stale = stale
		if superseded {
			if n.Metadata == nil {
				n.Metadata = map[string]string{}
			}
			n.Metadata["superseded_by_live_code"] = "true"
		}
		graph.Nodes[id] = n
	}
}
