package intel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

const (
	defaultGraphMaxFiles   = 2000
	defaultGraphMaxRetries = 2
)

// SyncOptions configures ProjectKnowledgeGraph synchronization and coherent snapshot verification.
type SyncOptions struct {
	WorkspaceHash            string
	WorkspacePath            string
	VerifyContent            bool
	ForceFull                bool
	MaxFiles                 int
	MaxRetries               int
	BeforeFinalManifestCheck func()
}

// DefaultSyncOptions returns production-safe verified snapshot sync defaults.
func DefaultSyncOptions() SyncOptions {
	return SyncOptions{
		VerifyContent: true,
		MaxFiles:      defaultGraphMaxFiles,
		MaxRetries:    defaultGraphMaxRetries,
	}
}

type cachedRead struct {
	sha      string
	relSlash string
	size     int64
	modTime  int64
}

type existingFileIndex struct {
	ownedNodes  map[string][]types.KnowledgeNode // relPath -> non-shared nodes owned by file
	sharedNodes map[string][]types.KnowledgeNode // relPath -> module/dependency nodes touched by file
	fileEdges   map[string][]types.KnowledgeEdge // relPath -> live edges contributed by file
	tombstoned  []types.KnowledgeEdge
}

func indexExistingGraph(g *types.ProjectKnowledgeGraph) existingFileIndex {
	idx := existingFileIndex{
		ownedNodes:  map[string][]types.KnowledgeNode{},
		sharedNodes: map[string][]types.KnowledgeNode{},
		fileEdges:   map[string][]types.KnowledgeEdge{},
	}
	if g == nil {
		return idx
	}
	for _, n := range g.Nodes {
		if n.Kind == types.NodeFeature || isHistoricalNodeKind(n.Kind) {
			continue
		}
		cp := types.CloneKnowledgeNode(n)
		if isSharedNodeKind(cp.Kind) {
			for _, sp := range cp.SourcePaths {
				norm := normalizeSlashPath(sp)
				if norm == "" || norm == "." {
					continue
				}
				idx.sharedNodes[norm] = append(idx.sharedNodes[norm], cp)
			}
			continue
		}
		owner := normalizeSlashPath(cp.Path)
		if (owner == "" || owner == ".") && len(cp.SourcePaths) == 1 {
			owner = normalizeSlashPath(cp.SourcePaths[0])
		}
		if owner != "" && owner != "." {
			idx.ownedNodes[owner] = append(idx.ownedNodes[owner], cp)
		}
	}
	for _, e := range g.Edges {
		cp := types.CloneKnowledgeEdge(e)
		if isSemanticLinkerEdge(cp) {
			continue
		}
		if cp.Tombstoned || cp.Kind == types.EdgeTombstoned {
			idx.tombstoned = append(idx.tombstoned, cp)
			continue
		}
		if isSynthesizedOrHistoricalEndpoint(cp.FromID) || isSynthesizedOrHistoricalEndpoint(cp.ToID) {
			continue
		}
		for _, sp := range cp.SourcePaths {
			norm := normalizeSlashPath(sp)
			if norm == "" || norm == "." {
				continue
			}
			idx.fileEdges[norm] = append(idx.fileEdges[norm], cp)
		}
	}
	return idx
}

// isSemanticLinkerEdge reports whether e was materialized by the workspace-wide
// LinkWorkspaceSemantics pass (either explicitly stamped with semantic_linker="true"
// or matching pre-marker v2 linker-exclusive edge signatures) so incremental sync
// never preserves stale cross-file semantic edges from unchanged source files.
func isSemanticLinkerEdge(e types.KnowledgeEdge) bool {
	if e.Metadata != nil && e.Metadata["semantic_linker"] == "true" {
		return true
	}
	kind := e.Kind
	if (e.Tombstoned || kind == types.EdgeTombstoned) && e.Metadata != nil {
		if orig := types.GraphEdgeKind(strings.TrimSpace(e.Metadata["original_kind"])); orig != "" {
			kind = orig
		}
	}
	switch kind {
	case types.EdgeImplements:
		// File-local extract*.go never emit EdgeImplements; feature synthesis uses
		// origin="feature_synthesis" on module -> feature edges.
		return e.Metadata == nil || e.Metadata["origin"] != "feature_synthesis"
	case types.EdgeCalls:
		if e.Metadata == nil {
			return false
		}
		if strings.TrimSpace(e.Metadata["call_kind"]) != "" {
			return true
		}
		if e.Metadata["relation"] == "api_handler" && e.Metadata["extractor"] != ExtractorPythonParser {
			return true
		}
		return false
	case types.EdgeAffects:
		return e.Metadata != nil && strings.TrimSpace(e.Metadata["state_field"]) != ""
	case types.EdgeTests:
		return e.Metadata != nil && e.Metadata["target_kind"] == "symbol"
	case types.EdgeDependsOn:
		return e.Metadata != nil && e.Metadata["cross_language_service"] == "true"
	default:
		return false
	}
}

func isSharedNodeKind(kind types.GraphNodeKind) bool {
	return kind == types.NodeModule || kind == types.NodeDependency
}

func isDependencyEdgeKind(kind types.GraphEdgeKind) bool {
	switch kind {
	case types.EdgeImports,
		types.EdgeCalls,
		types.EdgeDependsOn,
		types.EdgeTests,
		types.EdgeImplements,
		types.EdgeDocumentedBy,
		types.EdgeRelatesTo,
		types.EdgeAffects,
		types.EdgeDerivedFrom,
		types.EdgeDecidedFor:
		return true
	default:
		return false
	}
}

func computeManifestDigest(manifest map[string]string) string {
	keys := make([]string, 0, len(manifest))
	for k := range manifest {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	h := sha256.New()
	_, _ = io.WriteString(h, "crossverify:graph_snapshot:v1\n")
	for _, k := range keys {
		_, _ = fmt.Fprintf(h, "%d:%s=%s\n", len(k), k, manifest[k])
	}
	return hex.EncodeToString(h.Sum(nil))
}

func manifestsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		if vb, ok := b[k]; !ok || va != vb {
			return false
		}
	}
	return true
}

// ComputeLiveResolutionManifestDigests walks workspace resolution manifests using the exact
// same scope and walker rules as SyncGraph and returns their live SHA-256 digests keyed by
// normalized relative path.
func ComputeLiveResolutionManifestDigests(sb *sandbox.Sandbox, maxFiles int) (map[string]string, error) {
	if sb == nil {
		return nil, errors.New("sandbox is nil")
	}
	if maxFiles <= 0 {
		maxFiles = defaultGraphMaxFiles
	}
	entries, _, err := sb.WalkWorkspaceFiles(maxFiles)
	if err != nil {
		return nil, fmt.Errorf("walk workspace files: %w", err)
	}
	wsCtx := collectWorkspaceResolutionContext(sb, entries)
	if len(wsCtx.ManifestDigests) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(wsCtx.ManifestDigests))
	for k, v := range wsCtx.ManifestDigests {
		out[k] = v
	}
	return out, nil
}

// ResolutionManifestDigestsEqual reports whether stored and live resolution manifest
// digest maps match exactly (detecting additions, removals, and modified digests, while
// treating nil and empty maps as equal).
func ResolutionManifestDigestsEqual(stored, live map[string]string) bool {
	return manifestsEqual(stored, live)
}

func appendUniqueWarning(warnings []string, msg string) []string {
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return warnings
	}
	for _, existing := range warnings {
		if existing == msg {
			return warnings
		}
	}
	return append(warnings, msg)
}

func mergeNodeIntoMap(nodes map[string]types.KnowledgeNode, incoming types.KnowledgeNode, contributingPath string) {
	cp := types.CloneKnowledgeNode(incoming)
	if isSharedNodeKind(cp.Kind) && contributingPath != "" {
		cp.SourcePaths = normalizeSourcePaths(contributingPath)
	} else if len(cp.SourcePaths) == 0 && contributingPath != "" {
		cp.SourcePaths = normalizeSourcePaths(contributingPath)
	} else {
		cp.SourcePaths = normalizeSourcePaths(cp.SourcePaths...)
	}

	prev, exists := nodes[cp.ID]
	if !exists {
		nodes[cp.ID] = cp
		return
	}
	prev.SourcePaths = mergeSourcePaths(prev.SourcePaths, cp.SourcePaths)
	prev.Stale = prev.Stale || cp.Stale
	if prev.Summary == "" && cp.Summary != "" {
		prev.Summary = cp.Summary
	}
	if prev.Signature == "" && cp.Signature != "" {
		prev.Signature = cp.Signature
	}
	if len(cp.Metadata) > 0 {
		if prev.Metadata == nil {
			prev.Metadata = make(map[string]string, len(cp.Metadata))
		}
		for k, v := range cp.Metadata {
			if prev.Metadata[k] == "" || (k == "package" && !strings.HasSuffix(v, "_test")) {
				prev.Metadata[k] = v
			}
		}
	}
	nodes[cp.ID] = prev
}

func mergeEdgeIntoMap(edges map[string]types.KnowledgeEdge, incoming types.KnowledgeEdge, contributingPath string) {
	cp := types.CloneKnowledgeEdge(incoming)
	if contributingPath != "" {
		cp.SourcePaths = normalizeSourcePaths(contributingPath)
	} else {
		cp.SourcePaths = normalizeSourcePaths(cp.SourcePaths...)
	}
	prev, exists := edges[cp.ID]
	if !exists {
		edges[cp.ID] = cp
		return
	}
	prev.SourcePaths = mergeSourcePaths(prev.SourcePaths, cp.SourcePaths)
	if cp.Confidence > prev.Confidence {
		prev.Confidence = cp.Confidence
	}
	if len(cp.Metadata) > 0 {
		if prev.Metadata == nil {
			prev.Metadata = make(map[string]string, len(cp.Metadata))
		}
		for k, v := range cp.Metadata {
			if prev.Metadata[k] == "" {
				prev.Metadata[k] = v
			}
		}
	}
	edges[cp.ID] = prev
}

func tombstoneEdge(e types.KnowledgeEdge) types.KnowledgeEdge {
	cp := types.CloneKnowledgeEdge(e)
	if cp.Metadata == nil {
		cp.Metadata = map[string]string{}
	}
	if !cp.Tombstoned && cp.Kind != types.EdgeTombstoned && cp.Kind != "" {
		cp.Metadata["original_kind"] = string(cp.Kind)
	}
	cp.Kind = types.EdgeTombstoned
	cp.Tombstoned = true
	return cp
}

func collectTransitiveDependents(edges []types.KnowledgeEdge, seedNodeIDs map[string]bool) map[string]bool {
	revAdj := make(map[string][]string)
	for _, e := range edges {
		if e.Tombstoned || e.Kind == types.EdgeTombstoned {
			continue
		}
		if !isDependencyEdgeKind(e.Kind) {
			continue
		}
		revAdj[e.ToID] = append(revAdj[e.ToID], e.FromID)
	}
	visited := make(map[string]bool)
	queue := make([]string, 0, len(seedNodeIDs))
	for id := range seedNodeIDs {
		queue = append(queue, id)
	}
	sort.Strings(queue)

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, dep := range revAdj[cur] {
			if visited[dep] || seedNodeIDs[dep] {
				continue
			}
			visited[dep] = true
			queue = append(queue, dep)
		}
	}
	return visited
}

func buildGraphPass(
	sb *sandbox.Sandbox,
	workingExisting *types.ProjectKnowledgeGraph,
	prevIdx existingFileIndex,
	entries []sandbox.WorkspaceFileEntry,
	authoritativeEnum bool,
	forceReextract bool,
	goModChanged bool,
	tsManifestChanged bool,
	pyManifestChanged bool,
	manifestDigests map[string]string,
	opts SyncOptions,
	liveDenyDigest string,
	generation int64,
	now time.Time,
	preReadGoMod *cachedRead,
	fileReads map[string]cachedRead,
	reusedFiles map[string]bool,
	extractedFiles map[string]ExtractedFile,
	warnings []string,
) *types.ProjectKnowledgeGraph {
	wsPath := opts.WorkspacePath
	if strings.TrimSpace(wsPath) == "" && sb != nil {
		wsPath = sb.Root()
	}
	wsHash := opts.WorkspaceHash
	if strings.TrimSpace(wsHash) == "" && workingExisting != nil {
		wsHash = workingExisting.WorkspaceHash
	}

	filesMap := make(map[string]types.KnowledgeFileState, len(entries))
	nodesMap := make(map[string]types.KnowledgeNode)
	liveEdgesMap := make(map[string]types.KnowledgeEdge)

	visitedSet := make(map[string]bool, len(entries))
	for _, entry := range entries {
		rel := entry.RelPath
		visitedSet[rel] = true

		if reusedFiles[rel] && workingExisting != nil {
			prevFS := workingExisting.Files[rel]
			newFS := prevFS
			newFS.Path = rel
			newFS.Size = entry.Size
			newFS.ModTimeUnixNano = entry.ModTimeUnixNano
			newFS.Stale = false
			if !opts.VerifyContent {
				newFS.HintReused = true
			} else {
				newFS.HintReused = false
				if cr, ok := fileReads[rel]; ok {
					newFS.ContentSHA256 = cr.sha
					newFS.ContentDigestVerified = true
					newFS.Size = cr.size
					newFS.ModTimeUnixNano = cr.modTime
				}
			}
			if authoritativeEnum {
				newFS.UnreconciledAddition = false
			}
			filesMap[rel] = newFS

			fileNodeStale := false
			if fn, ok := workingExisting.Nodes["file:"+rel]; ok && fn.Stale {
				fileNodeStale = true
			}
			for _, n := range prevIdx.ownedNodes[rel] {
				if !isSafeGraphNode(sb, n) {
					continue
				}
				mergeNodeIntoMap(nodesMap, n, rel)
			}
			for _, n := range prevIdx.sharedNodes[rel] {
				if !isSafeGraphNode(sb, n) {
					continue
				}
				if !fileNodeStale {
					n.Stale = false
				}
				mergeNodeIntoMap(nodesMap, n, rel)
			}
			for _, e := range prevIdx.fileEdges[rel] {
				if isSensitiveEdge(sb, e) {
					continue
				}
				mergeEdgeIntoMap(liveEdgesMap, e, rel)
			}
			continue
		}

		ext, ok := extractedFiles[rel]
		if !ok {
			continue
		}
		cr := fileReads[rel]
		if rel == "go.mod" && preReadGoMod != nil {
			cr = *preReadGoMod
		}
		unreconciledAddition := false
		if !authoritativeEnum && workingExisting != nil {
			if prevFS, existed := workingExisting.Files[rel]; !existed || prevFS.UnreconciledAddition {
				unreconciledAddition = true
			}
		}
		filesMap[rel] = types.KnowledgeFileState{
			Path:                  rel,
			Language:              ext.Language,
			ExtractorKind:         ext.ExtractorKind,
			Size:                  cr.size,
			ModTimeUnixNano:       cr.modTime,
			ContentSHA256:         cr.sha,
			ContentDigestVerified: cr.sha != "",
			HintReused:            false,
			Stale:                 false,
			UnreconciledAddition:  unreconciledAddition,
			ExtractorVersion:      CurrentGraphExtractorVersion,
			IndexedAt:             now,
		}
		for _, w := range ext.Warnings {
			warnings = appendUniqueWarning(warnings, w)
		}
		for _, n := range ext.Nodes {
			if !isSafeGraphNode(sb, n) {
				continue
			}
			mergeNodeIntoMap(nodesMap, n, rel)
		}
		for _, e := range ext.Edges {
			if isSensitiveEdge(sb, e) {
				continue
			}
			mergeEdgeIntoMap(liveEdgesMap, e, rel)
		}
	}

	// Preserve unvisited (or unreadable) prior files when enumeration is NOT authoritative.
	if !authoritativeEnum && workingExisting != nil {
		for oldPath, oldFS := range workingExisting.Files {
			if _, indexed := filesMap[oldPath]; indexed {
				continue
			}
			if sb != nil && sb.IsSensitivePath(oldPath) {
				continue
			}
			markStale := oldFS.Stale ||
				forceReextract ||
				oldFS.ExtractorVersion != CurrentGraphExtractorVersion ||
				(goModChanged && isGoFilePath(oldPath)) ||
				(tsManifestChanged && isTSJSFilePath(oldPath)) ||
				(pyManifestChanged && isPythonFilePath(oldPath)) ||
				!canReusePythonContext(workingExisting, prevIdx, oldPath)
			preservedFS := oldFS
			if markStale {
				preservedFS.Stale = true
			}
			filesMap[oldPath] = preservedFS
			for _, n := range prevIdx.ownedNodes[oldPath] {
				if !isSafeGraphNode(sb, n) {
					continue
				}
				if markStale {
					n.Stale = true
				}
				mergeNodeIntoMap(nodesMap, n, oldPath)
			}
			for _, n := range prevIdx.sharedNodes[oldPath] {
				if !isSafeGraphNode(sb, n) {
					continue
				}
				if markStale {
					n.Stale = true
				}
				mergeNodeIntoMap(nodesMap, n, oldPath)
			}
			for _, e := range prevIdx.fileEdges[oldPath] {
				if isSensitiveEdge(sb, e) {
					continue
				}
				mergeEdgeIntoMap(liveEdgesMap, e, oldPath)
			}
		}
	}

	// Collect tombstoned edges and handle renames + deletions when authoritative.
	tombstonesByID := make(map[string]types.KnowledgeEdge)
	if !opts.ForceFull {
		for _, te := range prevIdx.tombstoned {
			if isSensitiveEdge(sb, te) {
				continue
			}
			if _, resurrected := liveEdgesMap[te.ID]; !resurrected {
				tombstonesByID[te.ID] = types.CloneKnowledgeEdge(te)
			}
		}
	}

	if authoritativeEnum && workingExisting != nil {
		absentPaths := make([]string, 0)
		for oldPath := range workingExisting.Files {
			if !visitedSet[oldPath] {
				absentPaths = append(absentPaths, oldPath)
			}
		}
		sort.Strings(absentPaths)

		addedPaths := make([]string, 0)
		for newPath := range filesMap {
			if prevFS, existed := workingExisting.Files[newPath]; !existed || prevFS.UnreconciledAddition {
				addedPaths = append(addedPaths, newPath)
			}
		}
		sort.Strings(addedPaths)

		// Unique 1:1 ContentSHA256 rename detection.
		absentBySHA := make(map[string][]string)
		for _, oldPath := range absentPaths {
			oldFS := workingExisting.Files[oldPath]
			if oldFS.ContentDigestVerified && oldFS.ContentSHA256 != "" {
				absentBySHA[oldFS.ContentSHA256] = append(absentBySHA[oldFS.ContentSHA256], oldPath)
			}
		}
		addedBySHA := make(map[string][]string)
		for _, newPath := range addedPaths {
			newFS := filesMap[newPath]
			if newFS.ContentDigestVerified && newFS.ContentSHA256 != "" {
				addedBySHA[newFS.ContentSHA256] = append(addedBySHA[newFS.ContentSHA256], newPath)
			}
		}

		renamedOldToNew := make(map[string]string)
		renamedNewSet := make(map[string]bool)
		for sha, oldList := range absentBySHA {
			if len(oldList) != 1 {
				continue
			}
			newList := addedBySHA[sha]
			if len(newList) != 1 {
				continue
			}
			renamedOldToNew[oldList[0]] = newList[0]
			renamedNewSet[newList[0]] = true
		}

		// Re-key rename provenance and transitively mark dependent nodes Stale.
		if len(renamedOldToNew) > 0 {
			renameSeedIDs := make(map[string]bool)
			for oldPath, newPath := range renamedOldToNew {
				if fn, ok := nodesMap["file:"+newPath]; ok {
					if fn.Metadata == nil {
						fn.Metadata = map[string]string{}
					}
					fn.Metadata["renamed_from"] = oldPath
					nodesMap["file:"+newPath] = fn
				}
				for _, oldNode := range prevIdx.ownedNodes[oldPath] {
					renameSeedIDs[oldNode.ID] = true
				}
				renameSeedIDs["module:"+moduleDirForPath(oldPath)] = true
			}
			dependentIDs := collectTransitiveDependents(workingExisting.Edges, renameSeedIDs)
			dependentModules := make(map[string]bool)
			for depID := range dependentIDs {
				if n, ok := nodesMap[depID]; ok {
					n.Stale = true
					nodesMap[depID] = n
					if n.Kind == types.NodeModule && n.Module != "" {
						dependentModules[n.Module] = true
					}
				}
			}
			if len(dependentModules) > 0 {
				for id, n := range nodesMap {
					if n.Module != "" && dependentModules[n.Module] && !renamedNewSet[n.Path] {
						n.Stale = true
						nodesMap[id] = n
					}
				}
			}
		}

		// Identify deleted nodes (nodes present in existing that do not survive in nodesMap).
		// Synthesized features and historical nodes (decisions, findings, tasks, commits) are
		// refreshed/reconciled separately after buildGraphPass so live-code sync never spuriously
		// tombstones historical or freshly re-synthesized feature edges.
		deletedNodeIDs := make(map[string]bool)
		for oldID, oldNode := range workingExisting.Nodes {
			if oldNode.Kind == types.NodeFeature || isHistoricalNodeKind(oldNode.Kind) {
				continue
			}
			if _, alive := nodesMap[oldID]; !alive {
				deletedNodeIDs[oldID] = true
			}
		}

		if len(deletedNodeIDs) > 0 {
			// Tombstone any previously existing edge incident to a deleted node.
			for _, oldEdge := range workingExisting.Edges {
				if oldEdge.Tombstoned || oldEdge.Kind == types.EdgeTombstoned {
					continue
				}
				if deletedNodeIDs[oldEdge.FromID] || deletedNodeIDs[oldEdge.ToID] {
					delete(liveEdgesMap, oldEdge.ID)
					te := tombstoneEdge(oldEdge)
					if !isSensitiveEdge(sb, te) {
						tombstonesByID[oldEdge.ID] = te
					}
				}
			}
			// Also tombstone any edge emitted by surviving files that still points to a deleted node.
			for edgeID, e := range liveEdgesMap {
				if deletedNodeIDs[e.FromID] || deletedNodeIDs[e.ToID] {
					delete(liveEdgesMap, edgeID)
					te := tombstoneEdge(e)
					if !isSensitiveEdge(sb, te) {
						tombstonesByID[edgeID] = te
					}
				}
			}
		}
	}

	allEdges := make([]types.KnowledgeEdge, 0, len(liveEdgesMap)+len(tombstonesByID))
	for _, e := range liveEdgesMap {
		allEdges = append(allEdges, e)
	}
	for _, te := range tombstonesByID {
		allEdges = append(allEdges, te)
	}
	sort.Slice(allEdges, func(i, j int) bool {
		if allEdges[i].ID != allEdges[j].ID {
			return allEdges[i].ID < allEdges[j].ID
		}
		return string(allEdges[i].Kind) < string(allEdges[j].Kind)
	})

	var manifestDigestsCopy map[string]string
	if len(manifestDigests) > 0 {
		manifestDigestsCopy = make(map[string]string, len(manifestDigests))
		for k, v := range manifestDigests {
			manifestDigestsCopy[k] = v
		}
	}
	return &types.ProjectKnowledgeGraph{
		WorkspaceHash:             wsHash,
		WorkspacePath:             wsPath,
		Generation:                generation,
		ExtractorVersion:          CurrentGraphExtractorVersion,
		DenyPolicyDigest:          liveDenyDigest,
		ResolutionManifestDigests: manifestDigestsCopy,
		Complete:                  false,
		HintOnly:                  !opts.VerifyContent,
		AuthoritativeEnumeration:  authoritativeEnum,
		Files:                     filesMap,
		Nodes:                     nodesMap,
		Edges:                     allEdges,
		Warnings:                  warnings,
		SyncedAt:                  now,
	}
}

// SyncGraph synchronizes the ProjectKnowledgeGraph against the live workspace through sb.
// In verified mode (VerifyContent=true), every changed file is read ONCE via sb.ReadWorkspaceBytes,
// extracted from that exact byte buffer, and verified against a post-scan manifest walk+hash check.
// In hint-only mode (VerifyContent=false), unchanged (Size, ModTimeUnixNano) entries may be reused
// when previously digest-verified and non-stale, and the graph is always marked Complete=false, HintOnly=true.
func SyncGraph(
	ctx context.Context,
	sb *sandbox.Sandbox,
	existing *types.ProjectKnowledgeGraph,
	opts SyncOptions,
) (*types.ProjectKnowledgeGraph, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if sb == nil {
		return nil, errors.New("sandbox is nil")
	}

	maxFiles := opts.MaxFiles
	if maxFiles <= 0 {
		maxFiles = defaultGraphMaxFiles
	}
	maxRetries := opts.MaxRetries
	if maxRetries == 0 {
		maxRetries = defaultGraphMaxRetries
	} else if maxRetries < 0 {
		maxRetries = 0
	}

	var workingExisting *types.ProjectKnowledgeGraph
	if existing != nil {
		cloned := types.CloneProjectKnowledgeGraph(*existing)
		workingExisting = &cloned
	}

	liveDenyDigest := sb.DenyPolicyDigest()
	denyPolicyChanged := workingExisting != nil && workingExisting.DenyPolicyDigest != liveDenyDigest
	purgedCount := 0
	if denyPolicyChanged {
		purgedCount += PurgeDeniedPaths(workingExisting, sb)
	}
	// If the sandbox deny policy changed (either tightened or relaxed), force re-extraction of
	// surviving files so tightening rebuilds clean shared module/edge structure without taint and
	// relaxing restores previously filtered import/dependency edges to match a fresh sync.
	forceReextract := opts.ForceFull || denyPolicyChanged || (workingExisting != nil && workingExisting.ExtractorVersion != CurrentGraphExtractorVersion)

	generation := int64(1)
	if existing != nil && existing.Generation > 0 {
		generation = existing.Generation + 1
	}

	prevIdx := indexExistingGraph(workingExisting)

	// Hint-only mode (VerifyContent == false).
	if !opts.VerifyContent {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entries, truncated, err := sb.WalkWorkspaceFiles(maxFiles)
		if err != nil {
			return nil, fmt.Errorf("walk workspace files: %w", err)
		}
		now := time.Now().UTC().Round(0)
		var warnings []string
		if truncated {
			warnings = appendUniqueWarning(warnings, "workspace enumeration truncated at max_files; graph marked incomplete")
		}

		goModPath := ""
		var goLocalReplaces map[string]string
		goModChanged := false
		goModContextKnown := false
		goModSeen := false
		hadExistingGoMod := false
		if workingExisting != nil {
			_, hadExistingGoMod = workingExisting.Files["go.mod"]
		}
		var preReadGoMod *cachedRead
		fileReads := make(map[string]cachedRead, len(entries))
		reusedFiles := make(map[string]bool, len(entries))
		extractedFiles := make(map[string]ExtractedFile, len(entries))

		wsCtx := collectWorkspaceResolutionContext(sb, entries)
		goModPath = wsCtx.GoModPath
		goLocalReplaces = mergeGoReplacesAndWork(wsCtx.GoLocalReplaces, wsCtx.GoWorkModules)
		var prevManifestDigests map[string]string
		if workingExisting != nil {
			prevManifestDigests = workingExisting.ResolutionManifestDigests
		}
		goWorkChanged := manifestDigestChangedForLanguage(prevManifestDigests, wsCtx.ManifestDigests, "go")
		tsManifestChanged := manifestDigestChangedForLanguage(prevManifestDigests, wsCtx.ManifestDigests, "tsjs")
		pyManifestChanged := manifestDigestChangedForLanguage(prevManifestDigests, wsCtx.ManifestDigests, "python")
		if goWorkChanged {
			goModChanged = true
		}

		// Resolve go.mod first so Go import resolution and go_module_context checks are accurate.
		for _, e := range entries {
			if e.RelPath != "go.mod" {
				continue
			}
			goModSeen = true
			data, sha, relSlash, info, rerr := sb.ReadWorkspaceBytes(e.RelPath)
			if rerr != nil {
				if !errors.Is(rerr, os.ErrNotExist) && !sb.IsSensitivePath(e.RelPath) {
					warnings = appendUniqueWarning(warnings, fmt.Sprintf("skipped unreadable file %s: %s", e.RelPath, sanitizeText(rerr.Error(), 200)))
				}
				break
			}
			goModPath = ParseGoModModulePath(data)
			goLocalReplaces = mergeGoReplacesAndWork(ParseGoModLocalReplaces(data), wsCtx.GoWorkModules)
			wsCtx.GoModPath = goModPath
			wsCtx.GoLocalReplaces = ParseGoModLocalReplaces(data)
			wsCtx.ManifestDigests[relSlash] = sha
			goModContextKnown = true
			cr := cachedRead{
				sha:      sha,
				relSlash: relSlash,
				size:     info.Size(),
				modTime:  info.ModTime().UnixNano(),
			}
			preReadGoMod = &cr
			fileReads[relSlash] = cr

			canReuseGoMod := workingExisting != nil && !forceReextract
			if canReuseGoMod {
				prev, ok := workingExisting.Files[relSlash]
				if ok && prev.ContentDigestVerified && prev.ContentSHA256 == sha && !prev.Stale {
					reusedFiles[relSlash] = true
				} else {
					goModChanged = true
					extractedFiles[relSlash] = extractFileWithGoContext(relSlash, data, goModPath, goLocalReplaces)
				}
			} else {
				extractedFiles[relSlash] = extractFileWithGoContext(relSlash, data, goModPath, goLocalReplaces)
			}
			break
		}
		if !goModSeen {
			if !truncated {
				goModPath = ""
				goLocalReplaces = nil
				goModContextKnown = true
				if hadExistingGoMod {
					goModChanged = true
				}
			} else if !sb.IsSensitivePath("go.mod") {
				data, sha, _, _, rerr := sb.ReadWorkspaceBytes("go.mod")
				if rerr == nil {
					goModPath = ParseGoModModulePath(data)
					goLocalReplaces = ParseGoModLocalReplaces(data)
					goModContextKnown = true
					if !hadExistingGoMod || findExistingGoModulePath(workingExisting) != goModPath || workingExisting.Files["go.mod"].ContentSHA256 != sha {
						goModChanged = true
					}
				} else if errors.Is(rerr, os.ErrNotExist) {
					goModPath = ""
					goLocalReplaces = nil
					goModContextKnown = true
					if hadExistingGoMod {
						goModChanged = true
					}
				}
			}
		}
		currentGoModCtx := ""
		if goModContextKnown {
			currentGoModCtx = canonicalGoModuleContextWithReplaces(goModPath, goLocalReplaces)
		}

		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			rel := entry.RelPath
			if rel == "go.mod" && (preReadGoMod != nil || reusedFiles[rel]) {
				continue
			}
			if workingExisting != nil && !forceReextract {
				if prev, ok := workingExisting.Files[rel]; ok &&
					prev.ExtractorVersion == CurrentGraphExtractorVersion &&
					prev.ContentDigestVerified &&
					!prev.Stale &&
					prev.Size == entry.Size &&
					prev.ModTimeUnixNano == entry.ModTimeUnixNano &&
					canReuseGoContext(workingExisting, rel, goModChanged, goModContextKnown, currentGoModCtx) &&
					!(tsManifestChanged && isTSJSFilePath(rel)) &&
					!(pyManifestChanged && isPythonFilePath(rel)) &&
					canReusePythonContext(workingExisting, prevIdx, rel) {
					reusedFiles[rel] = true
					continue
				}
			}

			data, sha, relSlash, info, rerr := sb.ReadWorkspaceBytes(rel)
			if rerr != nil {
				if !errors.Is(rerr, os.ErrNotExist) && !sb.IsSensitivePath(rel) {
					warnings = appendUniqueWarning(warnings, fmt.Sprintf("skipped unreadable file %s: %s", rel, sanitizeText(rerr.Error(), 200)))
				}
				continue
			}
			fileReads[relSlash] = cachedRead{
				sha:      sha,
				relSlash: relSlash,
				size:     info.Size(),
				modTime:  info.ModTime().UnixNano(),
			}
			extractedFiles[relSlash] = extractFileWithContext(relSlash, data, wsCtx)
		}

		// Hint-only sync has no post-scan final manifest check, so enumeration is NEVER authoritative:
		// unvisited prior entries are always preserved without publishing deletions, tombstones, or renames.
		graph := buildGraphPass(
			sb,
			workingExisting,
			prevIdx,
			entries,
			false,
			forceReextract,
			goModChanged,
			tsManifestChanged,
			pyManifestChanged,
			wsCtx.ManifestDigests,
			opts,
			liveDenyDigest,
			generation,
			now,
			preReadGoMod,
			fileReads,
			reusedFiles,
			extractedFiles,
			warnings,
		)
		graph.AuthoritativeEnumeration = false
		graph.Complete = false
		graph.HintOnly = true
		graph.SourceSnapshotDigest = ""
		LinkWorkspaceSemantics(graph, sb)
		SynthesizeFeatureNodesInGraph(graph, sb)
		CarryOverAndReconcileHistoricalNodes(graph, workingExisting, sb)
		purgedCount += PurgeDeniedPaths(graph, sb)
		graph.PurgedDeniedCount = purgedCount
		return graph, nil
	}

	// Verified coherent snapshot mode (VerifyContent == true).
	var finalGraph *types.ProjectKnowledgeGraph
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entries, truncated, err := sb.WalkWorkspaceFiles(maxFiles)
		if err != nil {
			return nil, fmt.Errorf("walk workspace files: %w", err)
		}
		now := time.Now().UTC().Round(0)
		var warnings []string
		if truncated {
			warnings = appendUniqueWarning(warnings, "workspace enumeration truncated at max_files; graph marked incomplete")
		}

		capturedManifest := make(map[string]string, len(entries))
		fileReads := make(map[string]cachedRead, len(entries))
		reusedFiles := make(map[string]bool, len(entries))
		extractedFiles := make(map[string]ExtractedFile, len(entries))

		readMismatch := false
		goModPath := ""
		var goLocalReplaces map[string]string
		goModChanged := false
		goModContextKnown := false
		goModSeen := false
		hadExistingGoMod := false
		if workingExisting != nil {
			_, hadExistingGoMod = workingExisting.Files["go.mod"]
		}
		var preReadGoMod *cachedRead

		wsCtx := collectWorkspaceResolutionContext(sb, entries)
		var prevManifestDigests map[string]string
		if workingExisting != nil {
			prevManifestDigests = workingExisting.ResolutionManifestDigests
		}
		goWorkChanged := manifestDigestChangedForLanguage(prevManifestDigests, wsCtx.ManifestDigests, "go")
		tsManifestChanged := manifestDigestChangedForLanguage(prevManifestDigests, wsCtx.ManifestDigests, "tsjs")
		pyManifestChanged := manifestDigestChangedForLanguage(prevManifestDigests, wsCtx.ManifestDigests, "python")
		if goWorkChanged {
			goModChanged = true
		}

		// Pre-read go.mod once if present so .go files resolve internal imports accurately.
		for _, e := range entries {
			if e.RelPath != "go.mod" {
				continue
			}
			goModSeen = true
			data, sha, relSlash, info, rerr := sb.ReadWorkspaceBytes(e.RelPath)
			if rerr != nil {
				if errors.Is(rerr, os.ErrNotExist) {
					readMismatch = true
				} else if !sb.IsSensitivePath(e.RelPath) {
					readMismatch = true
					warnings = appendUniqueWarning(warnings, fmt.Sprintf("failed to read %s: %s", e.RelPath, sanitizeText(rerr.Error(), 200)))
				}
				break
			}
			capturedManifest[relSlash] = sha
			goModPath = ParseGoModModulePath(data)
			goLocalReplaces = mergeGoReplacesAndWork(ParseGoModLocalReplaces(data), wsCtx.GoWorkModules)
			wsCtx.GoModPath = goModPath
			wsCtx.GoLocalReplaces = ParseGoModLocalReplaces(data)
			wsCtx.ManifestDigests[relSlash] = sha
			goModContextKnown = true
			cr := cachedRead{
				sha:      sha,
				relSlash: relSlash,
				size:     info.Size(),
				modTime:  info.ModTime().UnixNano(),
			}
			preReadGoMod = &cr
			fileReads[relSlash] = cr

			canReuseGoMod := workingExisting != nil && !forceReextract
			if canReuseGoMod {
				prev, ok := workingExisting.Files[relSlash]
				if ok && prev.ContentDigestVerified && prev.ContentSHA256 == sha && !prev.Stale {
					reusedFiles[relSlash] = true
				} else {
					goModChanged = true
					extractedFiles[relSlash] = extractFileWithGoContext(relSlash, data, goModPath, goLocalReplaces)
				}
			} else {
				extractedFiles[relSlash] = extractFileWithGoContext(relSlash, data, goModPath, goLocalReplaces)
			}
			break
		}
		if !goModSeen {
			if !truncated {
				goModPath = ""
				goLocalReplaces = nil
				goModContextKnown = true
				if hadExistingGoMod {
					goModChanged = true
				}
			} else if !sb.IsSensitivePath("go.mod") {
				data, sha, _, _, rerr := sb.ReadWorkspaceBytes("go.mod")
				if rerr == nil {
					goModPath = ParseGoModModulePath(data)
					goLocalReplaces = ParseGoModLocalReplaces(data)
					goModContextKnown = true
					if !hadExistingGoMod || findExistingGoModulePath(workingExisting) != goModPath || workingExisting.Files["go.mod"].ContentSHA256 != sha {
						goModChanged = true
					}
				} else if errors.Is(rerr, os.ErrNotExist) {
					goModPath = ""
					goLocalReplaces = nil
					goModContextKnown = true
					if hadExistingGoMod {
						goModChanged = true
					}
				}
			}
		}
		currentGoModCtx := ""
		if goModContextKnown {
			currentGoModCtx = canonicalGoModuleContextWithReplaces(goModPath, goLocalReplaces)
		}

		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			rel := entry.RelPath
			if rel == "go.mod" && preReadGoMod != nil {
				continue
			}
			data, sha, relSlash, info, rerr := sb.ReadWorkspaceBytes(rel)
			if rerr != nil {
				if errors.Is(rerr, os.ErrNotExist) {
					readMismatch = true
				} else if !sb.IsSensitivePath(rel) {
					readMismatch = true
					warnings = appendUniqueWarning(warnings, fmt.Sprintf("failed to read %s: %s", rel, sanitizeText(rerr.Error(), 200)))
				}
				continue
			}
			capturedManifest[relSlash] = sha
			fileReads[relSlash] = cachedRead{
				sha:      sha,
				relSlash: relSlash,
				size:     info.Size(),
				modTime:  info.ModTime().UnixNano(),
			}

			canReuse := false
			if workingExisting != nil && !forceReextract {
				if prev, ok := workingExisting.Files[relSlash]; ok &&
					prev.ExtractorVersion == CurrentGraphExtractorVersion &&
					prev.ContentDigestVerified &&
					prev.ContentSHA256 == sha &&
					!prev.Stale &&
					canReuseGoContext(workingExisting, relSlash, goModChanged, goModContextKnown, currentGoModCtx) &&
					!(tsManifestChanged && isTSJSFilePath(relSlash)) &&
					!(pyManifestChanged && isPythonFilePath(relSlash)) &&
					canReusePythonContext(workingExisting, prevIdx, relSlash) {
					canReuse = true
				}
			}
			if canReuse {
				reusedFiles[relSlash] = true
				continue
			}
			extractedFiles[relSlash] = extractFileWithContext(relSlash, data, wsCtx)
		}

		if opts.BeforeFinalManifestCheck != nil {
			opts.BeforeFinalManifestCheck()
		}

		if err := ctx.Err(); err != nil {
			return nil, err
		}
		finalEntries, finalTruncated, ferr := sb.WalkWorkspaceFiles(maxFiles)
		if ferr != nil {
			return nil, fmt.Errorf("final manifest walk: %w", ferr)
		}
		finalManifest := make(map[string]string, len(finalEntries))
		finalHashErr := false
		for _, fe := range finalEntries {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			fsha, herr := sb.HashWorkspaceFile(fe.RelPath)
			if herr != nil {
				finalHashErr = true
				break
			}
			finalManifest[fe.RelPath] = fsha
		}

		if truncated || finalTruncated {
			candidate := buildGraphPass(
				sb,
				workingExisting,
				prevIdx,
				entries,
				false,
				forceReextract,
				goModChanged,
				tsManifestChanged,
				pyManifestChanged,
				wsCtx.ManifestDigests,
				opts,
				liveDenyDigest,
				generation,
				now,
				preReadGoMod,
				fileReads,
				reusedFiles,
				extractedFiles,
				warnings,
			)
			candidate.AuthoritativeEnumeration = false
			candidate.Complete = false
			candidate.SourceSnapshotDigest = ""
			candidate.Warnings = appendUniqueWarning(candidate.Warnings, "workspace enumeration truncated at max_files; graph marked incomplete")
			finalGraph = candidate
			break
		}

		if !readMismatch && !finalHashErr && manifestsEqual(capturedManifest, finalManifest) {
			candidate := buildGraphPass(
				sb,
				workingExisting,
				prevIdx,
				entries,
				true,
				forceReextract,
				goModChanged,
				tsManifestChanged,
				pyManifestChanged,
				wsCtx.ManifestDigests,
				opts,
				liveDenyDigest,
				generation,
				now,
				preReadGoMod,
				fileReads,
				reusedFiles,
				extractedFiles,
				warnings,
			)
			candidate.Complete = true
			candidate.HintOnly = false
			candidate.AuthoritativeEnumeration = true
			candidate.SourceSnapshotDigest = computeManifestDigest(capturedManifest)
			finalGraph = candidate
			break
		}

		if attempt == maxRetries {
			candidate := buildGraphPass(
				sb,
				workingExisting,
				prevIdx,
				entries,
				false,
				forceReextract,
				goModChanged,
				tsManifestChanged,
				pyManifestChanged,
				wsCtx.ManifestDigests,
				opts,
				liveDenyDigest,
				generation,
				now,
				preReadGoMod,
				fileReads,
				reusedFiles,
				extractedFiles,
				warnings,
			)
			candidate.AuthoritativeEnumeration = false
			candidate.Complete = false
			candidate.SourceSnapshotDigest = ""
			candidate.Warnings = appendUniqueWarning(candidate.Warnings, "workspace mutated during scan; graph marked incomplete")
			finalGraph = candidate
		}
	}

	LinkWorkspaceSemantics(finalGraph, sb)
	SynthesizeFeatureNodesInGraph(finalGraph, sb)
	CarryOverAndReconcileHistoricalNodes(finalGraph, workingExisting, sb)
	if extraPurged := PurgeDeniedPaths(finalGraph, sb); extraPurged > 0 {
		purgedCount += extraPurged
		if n := len(finalGraph.QualityHistory); n > 0 {
			finalGraph.QualityHistory[n-1] = ComputeGraphQualitySnapshot(finalGraph)
		}
	}
	finalGraph.PurgedDeniedCount = purgedCount
	return finalGraph, nil
}

func storedGoModuleContext(g *types.ProjectKnowledgeGraph, relPath string) string {
	if g == nil {
		return ""
	}
	n, ok := g.Nodes["file:"+relPath]
	if !ok {
		return ""
	}
	return n.Metadata["go_module_context"]
}

func canReuseGoContext(
	workingExisting *types.ProjectKnowledgeGraph,
	relSlash string,
	goModChanged bool,
	goModContextKnown bool,
	currentGoModCtx string,
) bool {
	if !isGoFilePath(relSlash) {
		return true
	}
	if goModChanged || !goModContextKnown || currentGoModCtx == "" {
		return false
	}
	return storedGoModuleContext(workingExisting, relSlash) == currentGoModCtx
}

func isPythonFilePath(p string) bool {
	return strings.EqualFold(path.Ext(p), ".py")
}

// canReusePythonContext forces incremental re-extraction for Python files persisted under
// legacy graphs where dotted Python imports collapsed onto a single dep:python:<top> edge
// without per-spec python_spec_provenance metadata.
func canReusePythonContext(
	workingExisting *types.ProjectKnowledgeGraph,
	prevIdx existingFileIndex,
	relSlash string,
) bool {
	if !isPythonFilePath(relSlash) {
		return true
	}
	if workingExisting == nil {
		return false
	}
	fn, ok := workingExisting.Nodes["file:"+relSlash]
	if !ok || fn.Metadata["python_spec_provenance"] != pythonSpecProvenanceVersion {
		return false
	}
	for _, e := range prevIdx.fileEdges[relSlash] {
		if e.Kind == types.EdgeImports && strings.HasPrefix(e.ToID, "dep:python:") {
			if e.Metadata["python_spec_provenance"] != pythonSpecProvenanceVersion {
				return false
			}
		}
	}
	return true
}

func findExistingGoModulePath(g *types.ProjectKnowledgeGraph) string {
	if g == nil {
		return ""
	}
	fallbackPath := ""
	fallbackMod := ""
	for _, n := range g.Nodes {
		if n.Kind == types.NodeProject && n.Metadata["ecosystem"] == "go" && n.Metadata["module_path"] != "" {
			normPath := normalizeSlashPath(n.Path)
			if normPath == "go.mod" {
				return n.Metadata["module_path"]
			}
			if fallbackMod == "" || normPath < fallbackPath {
				fallbackPath = normPath
				fallbackMod = n.Metadata["module_path"]
			}
		}
	}
	return fallbackMod
}

// SummarizeGraph returns compact counts and freshness metadata for a ProjectKnowledgeGraph.
func SummarizeGraph(g *types.ProjectKnowledgeGraph) types.KnowledgeGraphSummary {
	if g == nil {
		return types.KnowledgeGraphSummary{}
	}
	staleNodes := 0
	for _, n := range g.Nodes {
		if n.Stale {
			staleNodes++
		}
	}
	activeEdges := 0
	for _, e := range g.Edges {
		if !e.Tombstoned && e.Kind != types.EdgeTombstoned {
			activeEdges++
		}
	}
	return types.KnowledgeGraphSummary{
		WorkspaceHash:            g.WorkspaceHash,
		Generation:               g.Generation,
		DenyPolicyDigest:         g.DenyPolicyDigest,
		Complete:                 g.Complete,
		HintOnly:                 g.HintOnly,
		AuthoritativeEnumeration: g.AuthoritativeEnumeration,
		FileCount:                len(g.Files),
		NodeCount:                len(g.Nodes),
		EdgeCount:                activeEdges,
		StaleNodeCount:           staleNodes,
		PurgedDeniedCount:        g.PurgedDeniedCount,
		SyncedAt:                 g.SyncedAt,
	}
}

func pathListHasSensitive(sb *sandbox.Sandbox, paths []string) bool {
	if sb == nil {
		return false
	}
	for _, p := range paths {
		if p != "" && sb.IsSensitivePath(p) {
			return true
		}
	}
	return false
}

var pathBearingMetadataKeys = []string{
	"renamed_from",
	"previous_path",
	"from_path",
	"source_path",
	"path",
	"target_path",
}

func isSensitiveMetadataPathValue(sb *sandbox.Sandbox, raw string) bool {
	if sb == nil || strings.TrimSpace(raw) == "" {
		return false
	}
	norm := normalizeSlashPath(raw)
	if norm != "" && norm != "." && sb.IsSensitivePath(norm) {
		return true
	}
	return sb.IsSensitivePath(raw)
}

func stripSensitiveMetadataMap(sb *sandbox.Sandbox, meta map[string]string) int {
	if sb == nil || len(meta) == 0 {
		return 0
	}
	stripped := 0
	for _, key := range pathBearingMetadataKeys {
		val, ok := meta[key]
		if !ok {
			continue
		}
		if isSensitiveMetadataPathValue(sb, val) {
			delete(meta, key)
			stripped++
		}
	}
	if rawList, ok := meta["source_files_digest_paths"]; ok {
		paths := parseSourceFilesDigestPaths(rawList)
		hasSensitive := false
		for _, p := range paths {
			if isSensitiveMetadataPathValue(sb, p) || isSensitiveModule(sb, p) {
				hasSensitive = true
				break
			}
		}
		if hasSensitive {
			delete(meta, "source_files_digest_paths")
			delete(meta, "source_files_digest")
			if _, hasProv := meta["source_files_provenance"]; hasProv {
				meta["source_files_provenance"] = "unknown"
			}
			stripped++
		}
	}
	return stripped
}

func stripSensitiveNodeMetadata(sb *sandbox.Sandbox, node *types.KnowledgeNode) int {
	if sb == nil || node == nil || len(node.Metadata) == 0 {
		return 0
	}
	stripped := stripSensitiveMetadataMap(sb, node.Metadata)
	if len(node.Metadata) == 0 {
		node.Metadata = nil
	}
	return stripped
}

func isSensitiveEdgeEndpoint(sb *sandbox.Sandbox, id string) bool {
	if sb == nil || id == "" {
		return false
	}
	if strings.HasPrefix(id, "file:") {
		p := strings.TrimPrefix(id, "file:")
		return isSensitiveMetadataPathValue(sb, p) || isSensitiveModule(sb, p)
	}
	if strings.HasPrefix(id, "module:") {
		return isSensitiveModule(sb, strings.TrimPrefix(id, "module:"))
	}
	if strings.HasPrefix(id, "dep:python:") {
		return isSensitivePythonDottedSpec(sb, strings.TrimPrefix(id, "dep:python:"))
	}
	for _, pref := range []string{"symbol:", "api:", "func:", "model:", "test:", "req:"} {
		if strings.HasPrefix(id, pref) {
			rest := strings.TrimPrefix(id, pref)
			p := rest
			if idx := strings.IndexByte(rest, ':'); idx >= 0 {
				p = rest[:idx]
			}
			return isSensitiveMetadataPathValue(sb, p) || isSensitiveModule(sb, p)
		}
	}
	return false
}

func edgeOriginDir(e types.KnowledgeEdge) string {
	if strings.HasPrefix(e.FromID, "module:") {
		mod := normalizeSlashPath(strings.TrimPrefix(e.FromID, "module:"))
		if mod != "" {
			return mod
		}
	}
	if strings.HasPrefix(e.FromID, "file:") {
		p := normalizeSlashPath(strings.TrimPrefix(e.FromID, "file:"))
		if p != "" && p != "." {
			return moduleDirForPath(p)
		}
	}
	for _, sp := range e.SourcePaths {
		if norm := normalizeSlashPath(sp); norm != "" && norm != "." {
			return moduleDirForPath(norm)
		}
	}
	return "."
}

func resolvePythonRelativeImportCandidates(fromDir, spec string) ([]string, bool) {
	dots := 0
	for dots < len(spec) && spec[dots] == '.' {
		dots++
	}
	if dots == 0 {
		return nil, false
	}
	base := normalizeSlashPath(fromDir)
	if base == "" {
		base = "."
	}
	for i := 1; i < dots; i++ {
		if base == "." || base == ".." || strings.HasPrefix(base, "../") {
			return nil, false
		}
		base = path.Dir(base)
	}
	rest := strings.TrimSpace(spec[dots:])
	restSlash := strings.ReplaceAll(rest, ".", "/")
	var joined string
	if restSlash == "" {
		joined = base
	} else if base == "." {
		joined = path.Clean(restSlash)
	} else {
		joined = path.Clean(path.Join(base, restSlash))
	}
	joined = normalizeSlashPath(joined)
	if joined == "" || joined == "." || joined == ".." || strings.HasPrefix(joined, "../") {
		return nil, false
	}
	candidates := []string{joined}
	// When spec has dotted submodule/symbol segments after the leading dots (e.g. .pkg.sub
	// or .vault_cfg.sym), also check each module/package prefix down to base so denying
	// pyapp/vault_cfg.py or pyapp/vault_pkg/__init__.py catches `from .vault_pkg import helper`.
	for cur := joined; cur != "" && cur != "." && cur != ".."; cur = path.Dir(cur) {
		if cur != joined {
			candidates = append(candidates, cur)
		}
		if cur == base {
			break
		}
	}
	return candidates, true
}

func resolvePythonRelativeImport(fromDir, spec string) (string, bool) {
	candidates, ok := resolvePythonRelativeImportCandidates(fromDir, spec)
	if !ok || len(candidates) == 0 {
		return "", false
	}
	return candidates[0], true
}

var (
	jsTSRelativeCandidateSuffixes = []string{
		".ts",
		".tsx",
		".mts",
		".cts",
		".js",
		".jsx",
		".mjs",
		".cjs",
		".json",
		".d.ts",
		"/index.ts",
		"/index.tsx",
		"/index.mts",
		"/index.cts",
		"/index.js",
		"/index.jsx",
		"/index.mjs",
		"/index.cjs",
		"/index.json",
		"/index.d.ts",
	}

	pyRelativeCandidateSuffixes = []string{
		".py",
		".pyi",
		"/__init__.py",
		"/__init__.pyi",
	}
)

func isSensitiveJSTSRelativeTarget(sb *sandbox.Sandbox, norm string) bool {
	if isSensitiveMetadataPathValue(sb, norm) || isSensitiveModule(sb, norm) {
		return true
	}
	for _, suffix := range jsTSRelativeCandidateSuffixes {
		if isSensitiveMetadataPathValue(sb, norm+suffix) {
			return true
		}
	}
	ext := strings.ToLower(path.Ext(norm))
	switch ext {
	case ".js", ".jsx", ".mjs", ".cjs":
		stem := norm[:len(norm)-len(ext)]
		if stem != "" && stem != "." && !strings.HasSuffix(stem, "/") {
			var tsExts []string
			switch ext {
			case ".js":
				tsExts = []string{".ts", ".tsx", ".mts", ".cts", ".d.ts"}
			case ".jsx":
				tsExts = []string{".tsx", ".ts", ".d.ts"}
			case ".mjs":
				tsExts = []string{".mts", ".ts", ".tsx", ".cts", ".d.mts", ".d.ts"}
			case ".cjs":
				tsExts = []string{".cts", ".ts", ".tsx", ".mts", ".d.cts", ".d.ts"}
			}
			for _, tsExt := range tsExts {
				if isSensitiveMetadataPathValue(sb, stem+tsExt) {
					return true
				}
			}
		}
	}
	return false
}

func isSensitivePythonRelativeTarget(sb *sandbox.Sandbox, resolved string) bool {
	if isSensitiveMetadataPathValue(sb, resolved) || isSensitiveModule(sb, resolved) {
		return true
	}
	for _, suffix := range pyRelativeCandidateSuffixes {
		if isSensitiveMetadataPathValue(sb, resolved+suffix) {
			return true
		}
	}
	return false
}

// pythonDottedSpecCandidates converts an absolute dotted Python import spec (e.g. "pkg.sub.client")
// into normalized slash-separated candidate paths ordered from most specific to top-level
// (e.g. ["pkg/sub/client", "pkg/sub", "pkg"]). Returns nil for empty, relative, or malformed specs.
func pythonDottedSpecCandidates(spec string) []string {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" || strings.HasPrefix(trimmed, ".") || strings.ContainsAny(trimmed, `/\`) {
		return nil
	}
	parts := strings.Split(trimmed, ".")
	segs := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || p == "." || p == ".." {
			return nil
		}
		segs = append(segs, p)
	}
	if len(segs) == 0 {
		return nil
	}
	candidates := make([]string, 0, len(segs))
	for i := len(segs); i >= 1; i-- {
		cand := normalizeSlashPath(strings.Join(segs[:i], "/"))
		if cand == "" || cand == "." || cand == ".." || strings.HasPrefix(cand, "../") {
			continue
		}
		candidates = append(candidates, cand)
	}
	return candidates
}

// isSensitivePythonDottedSpec reports whether any candidate module/file target for a dotted
// Python import spec (or any package prefix along it) matches sb.IsSensitivePath.
func isSensitivePythonDottedSpec(sb *sandbox.Sandbox, spec string) bool {
	if sb == nil {
		return false
	}
	for _, cand := range pythonDottedSpecCandidates(spec) {
		if isSensitivePythonRelativeTarget(sb, cand) {
			return true
		}
	}
	return false
}

func isSensitiveRelativeSpec(sb *sandbox.Sandbox, fromDir, spec string) bool {
	specSlash := strings.TrimSpace(strings.ReplaceAll(spec, "\\", "/"))
	if specSlash == "" {
		return false
	}
	specClean := strings.TrimSpace(stripModuleURLQueryFragment(specSlash))
	if specClean == "" {
		return false
	}
	if strings.HasPrefix(specClean, "./") || strings.HasPrefix(specClean, "../") || specClean == "." || specClean == ".." {
		var joined string
		if fromDir == "" || fromDir == "." {
			joined = path.Clean(specClean)
		} else {
			joined = path.Clean(path.Join(fromDir, specClean))
		}
		norm := normalizeSlashPath(joined)
		if norm == "" || norm == ".." || strings.HasPrefix(norm, "../") {
			return false
		}
		if norm == "." {
			for _, suffix := range jsTSRelativeCandidateSuffixes {
				if strings.HasPrefix(suffix, "/index.") && isSensitiveMetadataPathValue(sb, strings.TrimPrefix(suffix, "/")) {
					return true
				}
			}
			if specSlash == "." || specSlash == ".." {
				for _, suffix := range pyRelativeCandidateSuffixes {
					if strings.HasPrefix(suffix, "/__init__.") && isSensitiveMetadataPathValue(sb, strings.TrimPrefix(suffix, "/")) {
						return true
					}
				}
			}
			return false
		}
		if isSensitiveJSTSRelativeTarget(sb, norm) {
			return true
		}
		if specSlash == "." || specSlash == ".." {
			return isSensitivePythonRelativeTarget(sb, norm)
		}
		return false
	}
	if strings.HasPrefix(specSlash, ".") {
		if candidates, ok := resolvePythonRelativeImportCandidates(fromDir, specSlash); ok {
			for _, resolved := range candidates {
				if isSensitivePythonRelativeTarget(sb, resolved) {
					return true
				}
			}
		}
	}
	return false
}

func edgeReferencesSensitiveWorkspacePath(sb *sandbox.Sandbox, e types.KnowledgeEdge) bool {
	if sb == nil {
		return false
	}
	fromDir := edgeOriginDir(e)
	isPythonDepEdge := strings.HasPrefix(e.ToID, "dep:python:")
	if strings.HasPrefix(e.ToID, "dep:") {
		rest := strings.TrimPrefix(e.ToID, "dep:")
		if idx := strings.IndexByte(rest, ':'); idx >= 0 {
			eco := rest[:idx]
			spec := rest[idx+1:]
			if isSensitiveRelativeSpec(sb, fromDir, spec) {
				return true
			}
			if eco == "python" && isSensitivePythonDottedSpec(sb, spec) {
				return true
			}
		}
	}
	if len(e.Metadata) == 0 {
		return false
	}
	if tm := strings.TrimSpace(e.Metadata["target_module"]); tm != "" && isSensitiveModule(sb, tm) {
		return true
	}
	if tp := strings.TrimSpace(e.Metadata["target_path"]); tp != "" && (isSensitiveMetadataPathValue(sb, tp) || isSensitiveModule(sb, tp)) {
		return true
	}
	if imp := strings.TrimSpace(e.Metadata["import_path"]); imp != "" {
		if isSensitiveRelativeSpec(sb, fromDir, imp) {
			return true
		}
		if isPythonDepEdge && isSensitivePythonDottedSpec(sb, imp) {
			return true
		}
	}
	if baseImp := strings.TrimSpace(e.Metadata["base_import_path"]); baseImp != "" {
		if isSensitiveRelativeSpec(sb, fromDir, baseImp) {
			return true
		}
		if isPythonDepEdge && isSensitivePythonDottedSpec(sb, baseImp) {
			return true
		}
	}
	return false
}

func isSensitiveEdge(sb *sandbox.Sandbox, e types.KnowledgeEdge) bool {
	if sb == nil {
		return false
	}
	if pathListHasSensitive(sb, e.SourcePaths) {
		return true
	}
	if isSensitiveEdgeEndpoint(sb, e.FromID) || isSensitiveEdgeEndpoint(sb, e.ToID) {
		return true
	}
	return edgeReferencesSensitiveWorkspacePath(sb, e)
}

// PurgeDeniedPaths transitively removes every file entry, node, and edge whose Path, endpoint,
// workspace-relative import/target metadata, or ANY SourcePaths entry matches sb.IsSensitivePath,
// and strips path-bearing metadata (e.g. renamed_from), returning the total count of purged items.
func PurgeDeniedPaths(g *types.ProjectKnowledgeGraph, sb *sandbox.Sandbox) int {
	if g == nil || sb == nil {
		return 0
	}
	purged := 0

	for p, fs := range g.Files {
		if sb.IsSensitivePath(p) || (fs.Path != "" && sb.IsSensitivePath(fs.Path)) {
			delete(g.Files, p)
			purged++
		}
	}

	removedNodes := make(map[string]bool)
	for id, node := range g.Nodes {
		if (node.Path != "" && (sb.IsSensitivePath(node.Path) || isSensitiveModule(sb, node.Path))) ||
			(node.Module != "" && isSensitiveModule(sb, node.Module)) ||
			(node.Kind == types.NodeModule && isSensitiveModule(sb, node.Name)) ||
			isSensitiveEdgeEndpoint(sb, id) {
			delete(g.Nodes, id)
			removedNodes[id] = true
			purged++
			continue
		}
		if pathListHasSensitive(sb, node.SourcePaths) {
			if isSharedNodeKind(node.Kind) {
				remaining := make([]string, 0, len(node.SourcePaths))
				removedCount := 0
				for _, sp := range node.SourcePaths {
					if sp != "" && sb.IsSensitivePath(sp) {
						removedCount++
						continue
					}
					remaining = append(remaining, sp)
				}
				remaining = normalizeSourcePaths(remaining...)
				if len(remaining) > 0 {
					cp := types.CloneKnowledgeNode(node)
					cp.SourcePaths = remaining
					cp.Stale = true
					purged += removedCount
					purged += stripSensitiveNodeMetadata(sb, &cp)
					g.Nodes[id] = cp
					continue
				}
			}
			delete(g.Nodes, id)
			removedNodes[id] = true
			purged++
			continue
		}
		if len(node.Metadata) > 0 {
			cp := types.CloneKnowledgeNode(node)
			if stripped := stripSensitiveNodeMetadata(sb, &cp); stripped > 0 {
				g.Nodes[id] = cp
				purged += stripped
			}
		}
	}

	if len(g.Edges) > 0 {
		kept := make([]types.KnowledgeEdge, 0, len(g.Edges))
		for _, edge := range g.Edges {
			if removedNodes[edge.FromID] || removedNodes[edge.ToID] || isSensitiveEdge(sb, edge) {
				purged++
				continue
			}
			if len(edge.Metadata) > 0 {
				cp := types.CloneKnowledgeEdge(edge)
				if stripped := stripSensitiveMetadataMap(sb, cp.Metadata); stripped > 0 {
					if len(cp.Metadata) == 0 {
						cp.Metadata = nil
					}
					purged += stripped
					edge = cp
				}
			}
			kept = append(kept, edge)
		}
		g.Edges = kept
	}

	if purged > 0 {
		g.Complete = false
		g.SourceSnapshotDigest = ""
	}
	return purged
}

// UpsertDecisionInGraph indexes a digest-verified DecisionRecord into graph as a NodeDecision
// linked via EdgeDecidedFor edges to each validated canonical workspace file path (INV-10).
// It fails closed (returning false without modifying graph) when graph/sb is nil, the decision
// digest or required identity fields are missing/invalid, or any rawPath is escaping, denied,
// missing, or non-regular. Unverified free-text rationale is never persisted in the graph.
func UpsertDecisionInGraph(
	graph *types.ProjectKnowledgeGraph,
	sb *sandbox.Sandbox,
	rec types.DecisionRecord,
	rawPaths []string,
	now time.Time,
) bool {
	if graph == nil || sb == nil {
		return false
	}

	verifiedDigest, ok := verifyStoredDecisionDigest(rec)
	if !ok {
		return false
	}
	auditID := strings.TrimSpace(rec.AuditID)
	decisionID := strings.TrimSpace(rec.ID)
	outcome := strings.TrimSpace(string(rec.Outcome))
	if auditID == "" || decisionID == "" || outcome == "" || !rec.Outcome.IsValid() {
		return false
	}

	safePaths, ok := resolveAndFilterPathsStrict(sb, rawPaths)
	if !ok || len(safePaths) == 0 {
		return false
	}

	nodeID := fmt.Sprintf("decision:%s:%s", auditID, decisionID)
	safeName, _ := sandbox.RedactSecrets(fmt.Sprintf("Decision %s (%s)", decisionID, outcome))

	var prevNode *types.KnowledgeNode
	if graph.Nodes != nil {
		if old, exists := graph.Nodes[nodeID]; exists && old.Kind == types.NodeDecision {
			prevNode = &old
		}
	}

	meta := map[string]string{
		"source_audit_id": auditID,
		"decision_id":     decisionID,
		"record_digest":   verifiedDigest,
		"digest_kind":     DigestKindStoredRecord,
		"outcome":         outcome,
	}
	if !rec.CreatedAt.IsZero() {
		meta["recorded_at"] = rec.CreatedAt.UTC().Format(time.RFC3339)
	}
	supersedesID := strings.TrimSpace(rec.SupersedesDecisionID)
	if supersedesID != "" {
		meta["supersedes_decision_id"] = supersedesID
	}
	if threadID := strings.TrimSpace(rec.ThreadID); threadID != "" {
		meta["thread_id"] = threadID
	}

	// Derive decision-time source_files_digest strictly from verified rec.ContractBaseline
	// (sorted normalized paths -> canonical SHA-256 over path + "\x00" + FileSHA256) and
	// NEVER overwrite existing baseline provenance with live disk hashes on later upserts.
	nodeStale := false
	if prevNode != nil && prevNode.Metadata != nil &&
		prevNode.Metadata["source_files_provenance"] == "decision_contract_baseline" &&
		strings.TrimSpace(prevNode.Metadata["source_files_digest"]) != "" &&
		strings.TrimSpace(prevNode.Metadata["source_files_digest_paths"]) != "" {
		meta["source_files_digest"] = prevNode.Metadata["source_files_digest"]
		meta["source_files_digest_paths"] = prevNode.Metadata["source_files_digest_paths"]
		meta["source_files_provenance"] = "decision_contract_baseline"
	} else if digest, pathsJSON, prov := computeDecisionContractBaselineProvenance(sb, rec, safePaths); prov == "decision_contract_baseline" && digest != "" && pathsJSON != "" {
		meta["source_files_digest"] = digest
		meta["source_files_digest_paths"] = pathsJSON
		meta["source_files_provenance"] = "decision_contract_baseline"
	} else {
		meta["source_files_provenance"] = "unknown"
	}
	if prevNode != nil {
		if prevNode.Stale {
			nodeStale = true
		}
		if prevNode.Metadata != nil {
			if prevNode.Metadata["superseded_by_live_code"] == "true" {
				meta["superseded_by_live_code"] = "true"
			}
			if reason := strings.TrimSpace(prevNode.Metadata["stale_reason"]); reason != "" {
				meta["stale_reason"] = reason
			}
		}
	}

	node := types.KnowledgeNode{
		ID:          nodeID,
		Kind:        types.NodeDecision,
		Name:        safeName,
		Path:        safePaths[0],
		Module:      moduleDirForPath(safePaths[0]),
		SourcePaths: append([]string(nil), safePaths...),
		Stale:       nodeStale,
		Metadata:    meta,
	}
	if !isSafeGraphNode(sb, node) {
		return false
	}

	if graph.Nodes == nil {
		graph.Nodes = make(map[string]types.KnowledgeNode)
	}
	graph.Nodes[node.ID] = node

	keptEdges := make([]types.KnowledgeEdge, 0, len(graph.Edges)+len(safePaths)+1)
	for _, e := range graph.Edges {
		if e.FromID == node.ID {
			if e.Kind == types.EdgeDecidedFor || e.Kind == types.EdgeRelatesTo {
				continue
			}
			if e.Tombstoned && (e.Metadata["original_kind"] == string(types.EdgeDecidedFor) || e.Metadata["original_kind"] == string(types.EdgeRelatesTo)) {
				continue
			}
		}
		keptEdges = append(keptEdges, e)
	}

	for _, p := range safePaths {
		toID := "file:" + p
		keptEdges = append(keptEdges, types.KnowledgeEdge{
			ID:          makeEdgeID(types.EdgeDecidedFor, node.ID, toID),
			Kind:        types.EdgeDecidedFor,
			FromID:      node.ID,
			ToID:        toID,
			SourcePaths: []string{p},
			Confidence:  1.0,
			Metadata: map[string]string{
				"source_audit_id": auditID,
				"decision_id":     decisionID,
				"record_digest":   verifiedDigest,
			},
		})
	}

	if supersedesID != "" {
		supNodeID := fmt.Sprintf("decision:%s:%s", auditID, supersedesID)
		if supNodeID != node.ID {
			if supNode, exists := graph.Nodes[supNodeID]; exists && isSafeGraphNode(sb, supNode) {
				keptEdges = append(keptEdges, types.KnowledgeEdge{
					ID:          makeEdgeID(types.EdgeRelatesTo, node.ID, supNodeID),
					Kind:        types.EdgeRelatesTo,
					FromID:      node.ID,
					ToID:        supNodeID,
					SourcePaths: append([]string(nil), safePaths...),
					Confidence:  1.0,
					Metadata: map[string]string{
						"source_audit_id":        auditID,
						"decision_id":            decisionID,
						"record_digest":          verifiedDigest,
						"supersedes_decision_id": supersedesID,
					},
				})
			}
		}
	}

	sort.Slice(keptEdges, func(i, j int) bool {
		if keptEdges[i].ID != keptEdges[j].ID {
			return keptEdges[i].ID < keptEdges[j].ID
		}
		return string(keptEdges[i].Kind) < string(keptEdges[j].Kind)
	})
	graph.Edges = keptEdges

	if now.IsZero() {
		now = time.Now()
	}
	graph.SyncedAt = now.UTC().Round(0)
	return true
}

// InvalidatePathsInGraph clears the entire graph if paths is empty, or removes matching file
// entries and their nodes/edges while transitively marking dependent nodes Stale=true.
func InvalidatePathsInGraph(g *types.ProjectKnowledgeGraph, paths []string) {
	if g == nil {
		return
	}
	g.Complete = false
	g.SourceSnapshotDigest = ""

	if len(paths) == 0 {
		g.Files = map[string]types.KnowledgeFileState{}
		g.Nodes = map[string]types.KnowledgeNode{}
		g.Edges = nil
		g.AuthoritativeEnumeration = false
		return
	}

	targetSet := make(map[string]bool, len(paths))
	for _, raw := range paths {
		norm := normalizeSlashPath(raw)
		if norm != "" && norm != "." {
			targetSet[norm] = true
		}
	}
	if len(targetSet) == 0 {
		return
	}

	matchesTarget := func(p string) bool {
		norm := normalizeSlashPath(p)
		if norm == "" || norm == "." {
			return false
		}
		if targetSet[norm] {
			return true
		}
		for t := range targetSet {
			if strings.HasPrefix(norm, t+"/") {
				return true
			}
		}
		return false
	}

	// Capture reverse dependencies before deleting edges.
	seedNodes := make(map[string]bool)
	removedNodes := make(map[string]bool)

	for p, fs := range g.Files {
		if matchesTarget(p) || matchesTarget(fs.Path) {
			delete(g.Files, p)
		}
	}

	for id, node := range g.Nodes {
		if matchesTarget(node.Path) && !isSharedNodeKind(node.Kind) {
			delete(g.Nodes, id)
			removedNodes[id] = true
			seedNodes[id] = true
			continue
		}
		if len(node.SourcePaths) > 0 {
			remaining := make([]string, 0, len(node.SourcePaths))
			hit := false
			for _, sp := range node.SourcePaths {
				if matchesTarget(sp) {
					hit = true
					continue
				}
				remaining = append(remaining, sp)
			}
			if hit {
				seedNodes[id] = true
				if len(remaining) == 0 {
					delete(g.Nodes, id)
					removedNodes[id] = true
				} else {
					node.SourcePaths = normalizeSourcePaths(remaining...)
					node.Stale = true
					g.Nodes[id] = node
				}
			}
		}
	}

	dependentIDs := collectTransitiveDependents(g.Edges, seedNodes)
	dependentModules := make(map[string]bool)
	for depID := range dependentIDs {
		if n, ok := g.Nodes[depID]; ok {
			n.Stale = true
			g.Nodes[depID] = n
			if n.Kind == types.NodeModule && n.Module != "" {
				dependentModules[n.Module] = true
			}
		}
	}
	if len(dependentModules) > 0 {
		for id, n := range g.Nodes {
			if n.Module != "" && dependentModules[n.Module] {
				n.Stale = true
				g.Nodes[id] = n
			}
		}
	}

	if len(g.Edges) > 0 {
		kept := make([]types.KnowledgeEdge, 0, len(g.Edges))
		for _, edge := range g.Edges {
			if removedNodes[edge.FromID] || removedNodes[edge.ToID] {
				continue
			}
			if len(edge.SourcePaths) > 0 {
				remaining := make([]string, 0, len(edge.SourcePaths))
				for _, sp := range edge.SourcePaths {
					if !matchesTarget(sp) {
						remaining = append(remaining, sp)
					}
				}
				if len(remaining) == 0 {
					continue
				}
				edge.SourcePaths = normalizeSourcePaths(remaining...)
			}
			kept = append(kept, edge)
		}
		g.Edges = kept
	}
}

// RevalidatePositivePaths verifies that every path in the positive closure exists in g.Files,
// is non-denied, has ContentDigestVerified=true and Stale=false, and matches live sb.HashWorkspaceFile.
func RevalidatePositivePaths(sb *sandbox.Sandbox, g *types.ProjectKnowledgeGraph, paths []string) (valid bool, stalePaths []string) {
	normPaths := normalizeSourcePaths(paths...)
	if sb == nil || g == nil {
		return false, normPaths
	}
	if len(normPaths) == 0 {
		return true, nil
	}

	stale := make([]string, 0)
	for _, p := range normPaths {
		if sb.IsSensitivePath(p) {
			stale = append(stale, p)
			continue
		}
		fs, ok := g.Files[p]
		if !ok || !fs.ContentDigestVerified || fs.ContentSHA256 == "" || fs.Stale {
			stale = append(stale, p)
			continue
		}
		liveSHA, err := sb.HashWorkspaceFile(p)
		if err != nil || liveSHA != fs.ContentSHA256 {
			stale = append(stale, p)
			continue
		}
	}
	if len(stale) == 0 {
		return true, nil
	}
	sort.Strings(stale)
	return false, stale
}

func isGoFilePath(p string) bool {
	return strings.EqualFold(path.Ext(p), ".go")
}

// RevalidateExhaustiveScope enforces all 4 F-004 preconditions before promoting an exhaustive
// graph claim to EpistemicConfirmed:
//  1. Complete, non-hint-only graph with AuthoritativeEnumeration.
//  2. Live workspace walk + content hash confirms zero unindexed new files, zero missing files,
//     and zero content-hash drift anywhere in the workspace/scope (even in previously unrelated files).
//  3. Authoritative Go AST extractor coverage for code files (regex heuristic non-Go files or
//     failed Go AST parses downgrade exhaustiveConfirmed to false).
//  4. RevalidatePositivePaths passes for scopePaths.
func RevalidateExhaustiveScope(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	scopePaths []string,
	maxFiles int,
) (exhaustiveConfirmed bool, closureValid bool, inventoryDrifted bool, stalePaths []string, warnings []string) {
	if sb == nil || g == nil {
		return false, false, true, normalizeSourcePaths(scopePaths...), []string{"knowledge graph or sandbox unavailable"}
	}
	if maxFiles <= 0 {
		maxFiles = defaultGraphMaxFiles
	}

	graphComplete := g.Complete && g.AuthoritativeEnumeration && !g.HintOnly
	if !g.Complete {
		warnings = appendUniqueWarning(warnings, "knowledge graph is incomplete; exhaustive claim downgraded")
	}
	if !g.AuthoritativeEnumeration {
		warnings = appendUniqueWarning(warnings, "workspace enumeration is not authoritative; exhaustive claim downgraded")
	}
	if g.HintOnly {
		warnings = appendUniqueWarning(warnings, "knowledge graph is hint-only; exhaustive claim downgraded")
	}

	staleSet := make(map[string]bool)
	closureValid, posStale := RevalidatePositivePaths(sb, g, scopePaths)
	for _, sp := range posStale {
		staleSet[sp] = true
	}
	if !closureValid {
		warnings = appendUniqueWarning(warnings, "one or more scope files are stale or unverified")
	}

	if g.DenyPolicyDigest != sb.DenyPolicyDigest() {
		inventoryDrifted = true
		warnings = appendUniqueWarning(warnings, "sandbox deny policy changed since graph sync")
	}

	entries, truncated, err := sb.WalkWorkspaceFiles(maxFiles)
	if err != nil {
		inventoryDrifted = true
		warnings = appendUniqueWarning(warnings, fmt.Sprintf("live workspace walk failed: %s", sanitizeText(err.Error(), 200)))
	} else {
		if truncated {
			inventoryDrifted = true
			warnings = appendUniqueWarning(warnings, "live workspace walk truncated; exhaustive inventory unverified")
		}
		liveSet := make(map[string]bool, len(entries))
		for _, e := range entries {
			liveSet[e.RelPath] = true
			fs, indexed := g.Files[e.RelPath]
			if !indexed {
				inventoryDrifted = true
				staleSet[e.RelPath] = true
				warnings = appendUniqueWarning(warnings, "unindexed workspace file detected since graph sync")
				continue
			}
			liveSHA, herr := sb.HashWorkspaceFile(e.RelPath)
			if herr != nil || !fs.ContentDigestVerified || fs.ContentSHA256 == "" || fs.Stale || liveSHA != fs.ContentSHA256 {
				inventoryDrifted = true
				staleSet[e.RelPath] = true
				warnings = appendUniqueWarning(warnings, "workspace file content drifted since graph sync")
			}
		}
		if !truncated {
			for indexedPath := range g.Files {
				if !liveSet[indexedPath] {
					inventoryDrifted = true
					if !sb.IsSensitivePath(indexedPath) {
						staleSet[indexedPath] = true
					}
					warnings = appendUniqueWarning(warnings, "indexed workspace file missing since graph sync")
				}
			}
		}
	}

	hasNonAuthoritativeCode := false
	hasFailedGoAST := false
	hasMarkdownInScope := false

	for p, fs := range g.Files {
		if !IsAuthoritativeCodeExtractor(fs.ExtractorKind) && fs.ExtractorKind != ExtractorMarkdown {
			hasNonAuthoritativeCode = true
		}
		if isGoFilePath(p) && fs.ExtractorKind != ExtractorGoAST {
			hasFailedGoAST = true
		}
	}
	for _, sp := range normalizeSourcePaths(scopePaths...) {
		if fs, ok := g.Files[sp]; ok {
			if fs.ExtractorKind == ExtractorMarkdown {
				hasMarkdownInScope = true
			}
			if !IsAuthoritativeCodeExtractor(fs.ExtractorKind) && fs.ExtractorKind != ExtractorMarkdown {
				hasNonAuthoritativeCode = true
			}
		}
	}

	if hasNonAuthoritativeCode {
		warnings = appendUniqueWarning(warnings, "extractor coverage is heuristic for non-Go files")
	}
	if hasFailedGoAST {
		warnings = appendUniqueWarning(warnings, "one or more Go files failed authoritative Go AST extraction")
	}
	if hasMarkdownInScope {
		warnings = appendUniqueWarning(warnings, "documentation markdown nodes cannot be promoted to CONFIRMED code facts")
	}

	if len(staleSet) > 0 {
		stalePaths = make([]string, 0, len(staleSet))
		for p := range staleSet {
			if sb.IsSensitivePath(p) {
				continue
			}
			stalePaths = append(stalePaths, p)
		}
		sort.Strings(stalePaths)
		if len(stalePaths) == 0 {
			stalePaths = nil
		}
	}

	exhaustiveConfirmed = graphComplete &&
		closureValid &&
		!inventoryDrifted &&
		!hasNonAuthoritativeCode &&
		!hasFailedGoAST &&
		!hasMarkdownInScope

	return exhaustiveConfirmed, closureValid, inventoryDrifted, stalePaths, warnings
}
