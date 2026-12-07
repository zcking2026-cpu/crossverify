package intel

import (
	"path"
	"path/filepath"
	"sort"
	"strings"

	"crossverify/internal/pathutil"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

const (
	staticBlastMaxDepth            = 3
	staticBlastHighDirectThreshold = 3
	staticBlastHighTotalThreshold  = 6
)

// EstimateStaticScopeBlastRadius computes deterministic static impacted module counts
// from g using reverse EdgeImports/EdgeDependsOn reachability (depth <= 3), skipping
// sensitive paths via sb.IsSensitivePath.
//
// directModules counts distinct non-target modules reachable at depth 1.
// totalModules counts distinct non-target modules reachable across depths 1..3.
// highBlast is true when directModules >= 3 || totalModules >= 6.
func EstimateStaticScopeBlastRadius(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	focusPaths []string,
) (directModules int, totalModules int, highBlast bool) {
	if g == nil || len(focusPaths) == 0 {
		return 0, 0, false
	}

	safeFocus := resolveSafeBlastFocusPaths(sb, focusPaths)
	if len(safeFocus) == 0 {
		return 0, 0, false
	}

	safeNodes, _, rev := buildGraphAdjacency(sb, g)
	if len(safeNodes) == 0 {
		return 0, 0, false
	}

	targetModules := make(map[string]bool)
	seedNodeIDs := make(map[string]bool)
	for id, n := range safeNodes {
		if !nodeMatchesTargetPaths(n, safeFocus) {
			continue
		}
		if n.Kind == types.NodeModule && n.Module != "" {
			targetModules[n.Module] = true
			seedNodeIDs[id] = true
		} else if n.Module != "" {
			if _, ok := safeNodes["module:"+n.Module]; ok {
				targetModules[n.Module] = true
				seedNodeIDs["module:"+n.Module] = true
			}
			if n.Kind == types.NodeFile {
				seedNodeIDs[id] = true
			}
		} else if n.Kind == types.NodeFile {
			seedNodeIDs[id] = true
		}
	}
	for _, tp := range safeFocus {
		if _, ok := safeNodes["module:"+tp]; ok {
			targetModules[tp] = true
			seedNodeIDs["module:"+tp] = true
		} else if mod := moduleDirForPath(tp); mod != "" {
			if _, ok := safeNodes["module:"+mod]; ok {
				targetModules[mod] = true
				seedNodeIDs["module:"+mod] = true
			}
		}
	}
	if len(seedNodeIDs) == 0 {
		return 0, 0, false
	}

	type queueEntry struct {
		nodeID string
		depth  int
	}
	seedList := make([]string, 0, len(seedNodeIDs))
	for id := range seedNodeIDs {
		seedList = append(seedList, id)
	}
	sort.Strings(seedList)

	queue := make([]queueEntry, 0, len(seedList))
	minDepthByNode := make(map[string]int, len(seedList))
	enqueue := func(nodeID string, depth int) {
		if prev, seen := minDepthByNode[nodeID]; !seen || depth < prev {
			minDepthByNode[nodeID] = depth
			queue = append(queue, queueEntry{nodeID: nodeID, depth: depth})
		}
	}
	for _, id := range seedList {
		enqueue(id, 0)
	}

	directSet := make(map[string]bool)
	allImpactedSet := make(map[string]bool)

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur.depth >= staticBlastMaxDepth {
			continue
		}
		incoming := rev[cur.nodeID]
		ordered := make([]types.KnowledgeEdge, len(incoming))
		copy(ordered, incoming)
		sort.Slice(ordered, func(i, j int) bool {
			if ordered[i].FromID != ordered[j].FromID {
				return ordered[i].FromID < ordered[j].FromID
			}
			return ordered[i].ID < ordered[j].ID
		})
		for _, e := range ordered {
			if e.Kind != types.EdgeImports && e.Kind != types.EdgeDependsOn {
				continue
			}
			srcNode, ok := safeNodes[e.FromID]
			if !ok {
				continue
			}
			nextDepth := cur.depth + 1
			enqueue(srcNode.ID, nextDepth)
			if srcMod := blastModuleName(srcNode); srcMod != "" {
				if _, modExists := safeNodes["module:"+srcMod]; modExists {
					enqueue("module:"+srcMod, nextDepth)
				}
				if !targetModules[srcMod] {
					allImpactedSet[srcMod] = true
					if nextDepth == 1 {
						directSet[srcMod] = true
					}
				}
			}
		}
	}

	directModules = len(directSet)
	totalModules = len(allImpactedSet)
	highBlast = directModules >= staticBlastHighDirectThreshold || totalModules >= staticBlastHighTotalThreshold
	return directModules, totalModules, highBlast
}

func resolveSafeBlastFocusPaths(sb *sandbox.Sandbox, focusPaths []string) []string {
	out := make([]string, 0, len(focusPaths))
	seen := make(map[string]struct{}, len(focusPaths))
	for _, raw := range focusPaths {
		cand := ParseCitationPath(raw)
		if cand == "" {
			cand = strings.TrimSpace(raw)
		}
		if cand == "" {
			continue
		}
		var norm string
		if sb != nil && (strings.HasPrefix(cand, "/") || filepath.IsAbs(filepath.FromSlash(cand))) {
			_, relSlash, _, err := pathutil.ResolveWorkspacePath(cand, sb.Root(), false)
			if err != nil {
				continue
			}
			norm = normalizeSlashPath(relSlash)
		} else {
			slashed := filepath.ToSlash(cand)
			cleaned := path.Clean(slashed)
			if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
				continue
			}
			norm = normalizeSlashPath(cleaned)
		}
		if norm == "" {
			continue
		}
		if sb != nil && (sb.IsSensitivePath(norm) || sb.IsSensitivePath(cand) || isSensitiveModule(sb, norm)) {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	sort.Strings(out)
	return out
}

func blastModuleName(n types.KnowledgeNode) string {
	if m := normalizeSlashPath(n.Module); m != "" {
		return m
	}
	if n.Kind == types.NodeModule {
		if n.Path != "" {
			if p := normalizeSlashPath(n.Path); p != "" {
				return p
			}
		}
		if strings.HasPrefix(n.ID, "module:") {
			if m := normalizeSlashPath(strings.TrimPrefix(n.ID, "module:")); m != "" {
				return m
			}
		}
	}
	if n.Kind == types.NodeFile && n.Path != "" {
		return moduleDirForPath(n.Path)
	}
	return ""
}
