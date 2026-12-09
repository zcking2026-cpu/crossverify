package intel

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"path"
	"sort"
	"strings"
	"time"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

const maxRequirementBaselineBytes = 1024 * 1024

func isRequirementBaselinePath(relPath string) bool {
	norm := normalizeSlashPath(relPath)
	if norm == "" || norm == "." || isNonRequirementMarkdownPath(norm) {
		return false
	}
	low := strings.ToLower(norm)
	base := strings.ToLower(path.Base(norm))

	switch base {
	case "openapi.yaml", "openapi.yml", "openapi.json",
		"swagger.yaml", "swagger.yml", "swagger.json":
		return true
	}
	if strings.HasSuffix(base, ".proto") {
		return true
	}

	if !strings.HasSuffix(base, ".md") {
		return false
	}
	if low == "readme.md" {
		return true
	}
	for _, prefix := range []string{"spec", "requirements", "prd", "design", "adr", "rfc"} {
		if strings.HasPrefix(base, prefix) {
			return true
		}
	}
	for _, dirPrefix := range []string{
		"docs/specs/",
		"docs/spec/",
		"docs/requirements/",
		"docs/prd/",
		"docs/adr/",
		"docs/rfcs/",
		"docs/architecture/",
	} {
		if strings.HasPrefix(low, dirPrefix) {
			return true
		}
	}
	return false
}

// CollectRequirementBaseline captures live SHA-256 signatures for non-sensitive requirement
// markdown and API/schema/proto specification documents matching the authoritative allowlist
// (root README.md, SPEC*.md, REQUIREMENTS*.md, PRD*.md, DESIGN*.md, ADR*.md, RFC*.md,
// docs/specs|spec|requirements|prd|adr|rfcs|architecture/*.md, root/subdir openapi.{yaml,yml,json}
// and swagger.{yaml,yml,json}, plus *.proto files discovered by the bounded workspace walk,
// bounded by size and strict deny-policy exclusions).
func CollectRequirementBaseline(sb *sandbox.Sandbox, maxFiles int) ([]types.DecisionContractSignature, error) {
	if sb == nil {
		return nil, errors.New("sandbox is nil")
	}
	entries, truncated, err := sb.WalkWorkspaceFiles(maxFiles)
	if err != nil {
		return nil, err
	}
	if truncated {
		return nil, fmt.Errorf("workspace walk truncated while collecting requirement baseline (max_files=%d)", maxFiles)
	}
	var out []types.DecisionContractSignature
	for _, entry := range entries {
		norm := normalizeSlashPath(entry.RelPath)
		if !isRequirementBaselinePath(norm) || sb.IsSensitivePath(norm) {
			continue
		}
		if entry.Size > maxRequirementBaselineBytes {
			continue
		}
		data, sha, relSlash, _, rerr := sb.ReadWorkspaceBytes(norm)
		if rerr != nil {
			return nil, fmt.Errorf("read requirement baseline %q: %w", norm, rerr)
		}
		if int64(len(data)) > maxRequirementBaselineBytes {
			continue
		}
		out = append(out, types.DecisionContractSignature{
			Path:       normalizeSlashPath(relSlash),
			FileSHA256: sha,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Path < out[j].Path
	})
	return out, nil
}

func isNonCodeDocPathForInventory(relPath string) bool {
	norm := normalizeSlashPath(relPath)
	base := strings.ToLower(path.Base(norm))
	if base == "" || base == "." {
		return true
	}
	ext := strings.ToLower(path.Ext(base))
	// Preserve real source/config/manifest files even if their name starts with a doc prefix.
	switch ext {
	case ".go", ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs",
		".py", ".pyi", ".rs", ".java", ".kt", ".c", ".cc", ".cpp", ".h", ".hpp",
		".cs", ".rb", ".php", ".swift", ".scala", ".sql", ".sh", ".ps1",
		".mod", ".work", ".sum", ".toml", ".yaml", ".yml", ".json":
		return false
	}
	if strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt") {
		return false
	}
	if isNonRequirementMarkdownPath(norm) {
		return true
	}
	switch ext {
	case ".md", ".markdown", ".txt", ".rst", ".adoc":
		return true
	}
	for _, prefix := range []string{"license", "copying", "changelog", "notice"} {
		if strings.HasPrefix(base, prefix) {
			return true
		}
	}
	return false
}

// ComputeCodeInventorySHA256 computes a deterministic SHA-256 over all non-sensitive workspace
// non-document files using the exact same executable-mode, Git-index-mode, and symlink semantics
// as workspace_fingerprint_v2 (skipping sensitive paths and non-code documentation files such as
// .md, .txt, .rst, LICENSE*, COPYING*, CHANGELOG*, NOTICE*). Returns (shaHex, complete, err)
// where complete=false if the bounded workspace walk exceeded maxFiles or byte limits.
func ComputeCodeInventorySHA256(sb *sandbox.Sandbox, maxFiles int) (string, bool, error) {
	if sb == nil {
		return "", false, errors.New("sandbox is nil")
	}
	fp, err := sb.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{
		ExcludeSensitive: true,
		MaxNonGitFiles:   maxFiles,
		ExcludePath:      isNonCodeDocPathForInventory,
	})
	if err != nil {
		if sandbox.IsFingerprintBudgetExceeded(err) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("compute code inventory fingerprint: %w", err)
	}
	return strings.TrimPrefix(fp, sandbox.WorkspaceFingerprintV2Prefix), true, nil
}

// ComputeFileContractSignatureFromBytes derives both FileSHA256 and ExportedSignatureDigest
// deterministically from the exact same live file bytes so decision contract baselines never
// suffer TOCTOU mismatch between file content and exported symbol signatures (F-005).
func ComputeFileContractSignatureFromBytes(relPath string, data []byte) types.DecisionContractSignature {
	norm := normalizeSlashPath(relPath)
	fileSum := sha256.Sum256(data)
	fileSHA := hex.EncodeToString(fileSum[:])

	ext := extractFileWithGoContext(norm, data, "", nil)
	var sigs []string
	for _, n := range ext.Nodes {
		switch n.Kind {
		case types.NodeFunction, types.NodeDataModel, types.NodeAPI:
			if !n.Exported && n.Kind != types.NodeAPI {
				continue
			}
			line := fmt.Sprintf("%s|%s|%s|%s", n.Kind, n.Name, n.Signature, n.Metadata["route"])
			sigs = append(sigs, line)
		}
	}
	sort.Strings(sigs)
	sigDigest := ""
	if len(sigs) > 0 {
		sigDigest = types.SHA256Hex([]byte(strings.Join(sigs, "\n")))
	}
	return types.DecisionContractSignature{
		Path:                    norm,
		FileSHA256:              fileSHA,
		ExportedSignatureDigest: sigDigest,
	}
}

// EvaluateDecisionFreshnessAgainstSandbox evaluates comparable live-code freshness for one
// DecisionRecord against live workspace bytes and supersession history (F-005).
//   - git_head_sha fallback is strictly commit_provenance_only and NEVER verifies clean worktree freshness.
//   - workspace_fingerprint_v2 compares strictly against liveFingerprintV2.
//   - ContractBaseline compares each baseline path's FileSHA256 & ExportedSignatureDigest against live bytes.
//   - FreshnessVerified is true ONLY when !Stale and either workspace_fingerprint_v2 matches OR
//     ContractBaseline is present and verified unchanged against live bytes.
func EvaluateDecisionFreshnessAgainstSandbox(
	sb *sandbox.Sandbox,
	rec types.DecisionRecord,
	allDecisions []types.DecisionRecord,
	liveFingerprintV2 string,
) types.DecisionFreshnessStatus {
	return EvaluateDecisionFreshnessWithOptions(sb, rec, allDecisions, liveFingerprintV2, nil, false, "")
}

// EvaluateDecisionFreshnessWithOptions evaluates full 4-level freshness supporting supersession,
// scoped ContractBaseline, scoped RequirementBaseline (distinguishing captured empty vs legacy
// unknown), CodeInventorySHA256, and typed SnapshotFormat.
func EvaluateDecisionFreshnessWithOptions(
	sb *sandbox.Sandbox,
	rec types.DecisionRecord,
	allDecisions []types.DecisionRecord,
	liveFingerprintV2 string,
	liveReqBaseline []types.DecisionContractSignature,
	liveReqCaptured bool,
	liveCodeInventorySHA string,
) types.DecisionFreshnessStatus {
	st := types.DecisionFreshnessStatus{
		DecisionID:              rec.ID,
		Outcome:                 string(rec.Outcome),
		SnapshotFormat:          strings.TrimSpace(rec.SnapshotFormat),
		SnapshotComparison:      "unknown",
		ContractComparison:      "unknown",
		RequirementComparison:   "unknown",
		CodeInventoryComparison: "unknown",
	}

	// 1. Supersession chain check.
	for _, other := range allDecisions {
		if other.ID != "" && other.ID != rec.ID && strings.TrimSpace(other.SupersedesDecisionID) == rec.ID {
			st.SupersededBy = other.ID
			st.Stale = true
			st.StaleReason = "superseded_by_decision"
			break
		}
	}

	// 2. Digest-bound live-bytes contract baseline comparison.
	hasDeniedContractCitation := false
	hasUnverifiedContractCitation := false
	if len(rec.ContractBaseline) > 0 {
		if sb != nil {
			var changedPaths []string
			for _, base := range rec.ContractBaseline {
				norm := normalizeSlashPath(base.Path)
				if norm == "" || norm == "." {
					hasUnverifiedContractCitation = true
					continue
				}
				if sb.IsSensitivePath(norm) {
					hasDeniedContractCitation = true
					continue
				}
				data, _, relSlash, _, err := sb.ReadWorkspaceBytes(norm)
				if err != nil {
					if sb.IsSensitivePath(relSlash) || strings.Contains(strings.ToLower(err.Error()), "sensitive file denylist") {
						hasDeniedContractCitation = true
						continue
					}
					changedPaths = append(changedPaths, norm)
					continue
				}
				if sb.IsSensitivePath(relSlash) {
					hasDeniedContractCitation = true
					continue
				}
				liveSig := ComputeFileContractSignatureFromBytes(norm, data)
				if liveSig.FileSHA256 != base.FileSHA256 ||
					(base.ExportedSignatureDigest != "" && liveSig.ExportedSignatureDigest != base.ExportedSignatureDigest) {
					changedPaths = append(changedPaths, norm)
				}
			}
			if len(changedPaths) > 0 {
				sort.Strings(changedPaths)
				st.ContractComparison = "changed"
				st.ContractChanged = true
				st.ChangedPaths = changedPaths
				st.Stale = true
				if st.StaleReason == "" {
					st.StaleReason = "contract_or_evidence_changed"
				}
			} else if hasDeniedContractCitation || hasUnverifiedContractCitation {
				st.ContractComparison = "unknown"
			} else {
				st.ContractComparison = "unchanged"
			}
		} else {
			hasUnverifiedContractCitation = true
		}
	}

	// 3. Scoped RequirementBaseline comparison (legacy uncaptured records stay "unknown").
	hasDeniedReqCitation := false
	if sb != nil && len(rec.RequirementBaseline) > 0 {
		for _, b := range rec.RequirementBaseline {
			norm := normalizeSlashPath(b.Path)
			if norm != "" && norm != "." && isRequirementBaselinePath(norm) && sb.IsSensitivePath(norm) {
				hasDeniedReqCitation = true
				break
			}
		}
	}
	if rec.RequirementBaselineCaptured && liveReqCaptured {
		recReqMap := make(map[string]string, len(rec.RequirementBaseline))
		for _, b := range rec.RequirementBaseline {
			norm := normalizeSlashPath(b.Path)
			if norm == "" || norm == "." || !isRequirementBaselinePath(norm) || (sb != nil && sb.IsSensitivePath(norm)) {
				continue
			}
			recReqMap[norm] = b.FileSHA256
		}
		liveReqMap := make(map[string]string, len(liveReqBaseline))
		for _, l := range liveReqBaseline {
			norm := normalizeSlashPath(l.Path)
			if norm == "" || norm == "." || !isRequirementBaselinePath(norm) || (sb != nil && sb.IsSensitivePath(norm)) {
				continue
			}
			liveReqMap[norm] = l.FileSHA256
		}

		changedReqSet := make(map[string]bool)
		for p, recSHA := range recReqMap {
			liveSHA, ok := liveReqMap[p]
			if !ok || liveSHA != recSHA {
				changedReqSet[p] = true
			}
		}
		for p := range liveReqMap {
			if _, ok := recReqMap[p]; !ok {
				changedReqSet[p] = true
			}
		}
		if len(changedReqSet) > 0 {
			changedReqPaths := make([]string, 0, len(changedReqSet))
			for p := range changedReqSet {
				changedReqPaths = append(changedReqPaths, p)
			}
			sort.Strings(changedReqPaths)
			st.RequirementComparison = "changed"
			st.RequirementsChanged = true
			st.ChangedRequirementPaths = changedReqPaths
			st.Stale = true
			if st.StaleReason == "" {
				st.StaleReason = "requirements_changed"
			}
		} else if hasDeniedReqCitation {
			st.RequirementComparison = "unknown"
		} else {
			st.RequirementComparison = "unchanged"
		}
	}

	// 4. Code inventory digest comparison.
	recCodeSHA := strings.TrimSpace(rec.CodeInventorySHA256)
	liveCodeSHA := strings.TrimSpace(liveCodeInventorySHA)
	if recCodeSHA != "" && liveCodeSHA != "" {
		if recCodeSHA == liveCodeSHA {
			st.CodeInventoryComparison = "unchanged"
		} else {
			st.CodeInventoryComparison = "changed"
			st.Stale = true
			if st.StaleReason == "" {
				st.StaleReason = "code_inventory_changed"
			}
		}
	}

	contractsCompatible := len(rec.ContractBaseline) == 0 ||
		(!hasDeniedContractCitation && !hasUnverifiedContractCitation && st.ContractComparison == "unchanged")
	reqsCompatible := !hasDeniedReqCitation &&
		(!rec.RequirementBaselineCaptured || !liveReqCaptured || st.RequirementComparison == "unchanged")

	// 5. Typed snapshot provenance comparison.
	snapFormat := strings.TrimSpace(rec.SnapshotFormat)
	snapSHA := strings.TrimSpace(rec.SnapshotSHA)
	switch snapFormat {
	case "workspace_fingerprint_v2":
		if snapSHA != "" && strings.TrimSpace(liveFingerprintV2) != "" {
			if snapSHA == strings.TrimSpace(liveFingerprintV2) {
				st.SnapshotComparison = "fresh"
			} else {
				st.SnapshotComparison = "drifted"
				unrelatedDocSafe := !st.Stale &&
					st.CodeInventoryComparison == "unchanged" &&
					!hasDeniedReqCitation &&
					(!rec.RequirementBaselineCaptured || st.RequirementComparison == "unchanged") &&
					contractsCompatible
				if !unrelatedDocSafe {
					st.Stale = true
					if st.StaleReason == "" {
						st.StaleReason = "workspace_snapshot_drifted"
					}
				}
			}
		}
	case "git_head_sha":
		st.SnapshotComparison = "commit_provenance_only"
	default:
		st.SnapshotComparison = "unknown"
	}

	// 6. Suppression gate: require verified non-stale freshness (live-code authoritative) and
	// policy-compatible citations on every freshness path (including exact snapshot matches
	// and contract/doc-drift recovery). git_head_sha is strictly commit_provenance_only and
	// NEVER verifies live worktree freshness, even if baselines are unchanged.
	unrelatedDocSafe := st.SnapshotComparison == "drifted" &&
		st.CodeInventoryComparison == "unchanged" &&
		!hasDeniedReqCitation &&
		(!rec.RequirementBaselineCaptured || st.RequirementComparison == "unchanged") &&
		contractsCompatible
	if !st.Stale &&
		snapFormat != "git_head_sha" &&
		st.SnapshotComparison != "commit_provenance_only" &&
		contractsCompatible &&
		reqsCompatible &&
		(st.SnapshotComparison == "fresh" || st.ContractComparison == "unchanged" || unrelatedDocSafe) {
		st.FreshnessVerified = true
	}
	return st
}

func normalizeRootCauseClusterKey(s string) string {
	fields := strings.Fields(strings.ToLower(strings.TrimSpace(redactText(s))))
	if len(fields) == 0 {
		return ""
	}
	return strings.TrimSpace(strings.TrimRight(strings.Join(fields, " "), ".:;"))
}

type defectClusterRecord struct {
	Key           string
	ClusterKind   string // "root_cause" | "category" | "path"
	RootCause     string
	Category      string
	Module        string
	AffectedPaths []string
	FindingIDs    []string
	HitKeys       map[string]bool
}

func computeRecurringDefectClusters(sb *sandbox.Sandbox, crossRefs []types.CrossSessionRef) []defectClusterRecord {
	type clusterAcc struct {
		key        string
		kind       string
		rootCause  string
		category   string
		mod        string
		paths      map[string]bool
		hitKeys    map[string]bool
		hitDisplay map[string]bool
	}
	causeClusters := map[string]*clusterAcc{}
	pathClusters := map[string]*clusterAcc{}

	getOrCreate := func(m map[string]*clusterAcc, key, kind, mod string) *clusterAcc {
		if a, ok := m[key]; ok {
			return a
		}
		a := &clusterAcc{
			key:        key,
			kind:       kind,
			mod:        mod,
			paths:      map[string]bool{},
			hitKeys:    map[string]bool{},
			hitDisplay: map[string]bool{},
		}
		m[key] = a
		return a
	}

	for _, ref := range crossRefs {
		if ref.Kind != "finding" {
			continue
		}
		hitKey := ref.SourceAuditID + "\x00" + ref.CanonicalID
		normRC := normalizeRootCauseClusterKey(ref.RootCause)
		normCat := normalizeRootCauseClusterKey(ref.FindingCategory)

		for _, sp := range ref.SafePaths {
			normP := normalizeSlashPath(sp)
			if normP == "" || (sb != nil && sb.IsSensitivePath(normP)) {
				continue
			}
			mod := moduleDirForPath(normP)
			if mod == "" {
				mod = "."
			}
			if sb != nil && isSensitiveModule(sb, mod) {
				mod = "."
			}

			pa := getOrCreate(pathClusters, normP, "path", mod)
			pa.paths[normP] = true
			pa.hitKeys[hitKey] = true
			pa.hitDisplay[ref.CanonicalID] = true
			if pa.rootCause == "" && strings.TrimSpace(ref.RootCause) != "" {
				pa.rootCause = sanitizeText(ref.RootCause, 200)
			}
			if pa.category == "" && strings.TrimSpace(ref.FindingCategory) != "" {
				pa.category = sanitizeText(ref.FindingCategory, 80)
			}

			if normRC != "" || normCat != "" {
				ckey := ""
				ckind := ""
				if normRC != "" {
					ckey = mod + "\x00rc:" + normRC
					ckind = "root_cause"
				} else {
					ckey = mod + "\x00cat:" + normCat
					ckind = "category"
				}
				ca := getOrCreate(causeClusters, ckey, ckind, mod)
				ca.paths[normP] = true
				ca.hitKeys[hitKey] = true
				ca.hitDisplay[ref.CanonicalID] = true
				if ca.rootCause == "" && strings.TrimSpace(ref.RootCause) != "" {
					ca.rootCause = sanitizeText(ref.RootCause, 200)
				}
				if ca.category == "" && strings.TrimSpace(ref.FindingCategory) != "" {
					ca.category = sanitizeText(ref.FindingCategory, 80)
				}
			}
		}
	}

	var result []defectClusterRecord
	coveredByCauseHitKeyAndPath := map[string]bool{}

	for _, ca := range causeClusters {
		if len(ca.hitKeys) < 2 {
			continue
		}
		paths := make([]string, 0, len(ca.paths))
		for p := range ca.paths {
			paths = append(paths, p)
			for hk := range ca.hitKeys {
				coveredByCauseHitKeyAndPath[hk+"\x00"+p] = true
			}
		}
		sort.Strings(paths)
		ids := make([]string, 0, len(ca.hitDisplay))
		for id := range ca.hitDisplay {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		rc := ca.rootCause
		if rc == "" {
			if ca.category != "" {
				rc = fmt.Sprintf("category:%s", ca.category)
			} else if len(paths) > 0 {
				rc = fmt.Sprintf("recurring defects in %s", paths[0])
			}
		}
		result = append(result, defectClusterRecord{
			Key:           ca.key,
			ClusterKind:   ca.kind,
			RootCause:     rc,
			Category:      ca.category,
			Module:        ca.mod,
			AffectedPaths: paths,
			FindingIDs:    ids,
			HitKeys:       ca.hitKeys,
		})
	}

	for _, pa := range pathClusters {
		if len(pa.hitKeys) < 2 {
			continue
		}
		allCovered := true
		for p := range pa.paths {
			for hk := range pa.hitKeys {
				if !coveredByCauseHitKeyAndPath[hk+"\x00"+p] {
					allCovered = false
					break
				}
			}
			if !allCovered {
				break
			}
		}
		if allCovered {
			continue
		}
		paths := make([]string, 0, len(pa.paths))
		for p := range pa.paths {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		ids := make([]string, 0, len(pa.hitDisplay))
		for id := range pa.hitDisplay {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		rc := pa.rootCause
		if rc == "" && len(paths) > 0 {
			rc = fmt.Sprintf("recurring defects in %s", paths[0])
		}
		result = append(result, defectClusterRecord{
			Key:           pa.key,
			ClusterKind:   "path",
			RootCause:     rc,
			Category:      pa.category,
			Module:        pa.mod,
			AffectedPaths: paths,
			FindingIDs:    ids,
			HitKeys:       pa.hitKeys,
		})
	}

	sort.Slice(result, func(i, j int) bool {
		if len(result[i].HitKeys) != len(result[j].HitKeys) {
			return len(result[i].HitKeys) > len(result[j].HitKeys)
		}
		if result[i].Module != result[j].Module {
			return result[i].Module < result[j].Module
		}
		if result[i].RootCause != result[j].RootCause {
			return result[i].RootCause < result[j].RootCause
		}
		return result[i].Key < result[j].Key
	})
	return result
}

// ComputeKnowledgeQualityReport evaluates structural graph quality, extractor tier coverage,
// unresolved import ratio, stale/superseded/unknown decisions, repeated defect & root-cause
// clusters, longitudinal architectural trends, and rolled-back / conflicted tasks.
func ComputeKnowledgeQualityReport(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	crossRefs []types.CrossSessionRef,
) types.KnowledgeQualityReport {
	rep := types.KnowledgeQualityReport{
		ExtractorDistribution: map[string]int{},
	}
	if g != nil {
		for p, fs := range g.Files {
			if sb != nil && sb.IsSensitivePath(p) {
				continue
			}
			ext := strings.TrimSpace(fs.ExtractorKind)
			if ext == "" {
				ext = ExtractorMetadataOnly
			}
			rep.ExtractorDistribution[ext]++
		}
		internalImports := 0
		unresolvedImports := 0
		for _, e := range g.Edges {
			if e.Tombstoned || e.Kind == types.EdgeTombstoned {
				continue
			}
			if sb != nil && isSensitiveEdge(sb, e) {
				continue
			}
			switch e.Kind {
			case types.EdgeCalls, types.EdgeImplements, types.EdgeAffects, types.EdgeTests, types.EdgeDependsOn:
				rep.SemanticEdgeCount++
			case types.EdgeImports:
				if e.Metadata["internal"] == "true" {
					internalImports++
					if _, exists := g.Nodes[e.ToID]; !exists {
						if _, projOK := resolveProjectedModuleTargetID(sb, e, g.Nodes, g.Files); !projOK {
							unresolvedImports++
						}
					}
				}
			}
		}
		fileCount := len(g.Files)
		if fileCount > 0 {
			rep.SemanticEdgeDensity = float64(rep.SemanticEdgeCount) / float64(fileCount)
		}
		if internalImports > 0 {
			rep.UnresolvedInternalImportRatio = float64(unresolvedImports) / float64(internalImports)
		}
		rep.ArchitecturalTrend = ComputeArchitecturalTrend(g.QualityHistory)
	}

	findingHitsByMod := map[string]map[string]bool{}
	rollbackHotspotModSet := map[string]bool{}
	var driftWarns []string
	var reqDriftWarns []string
	for _, ref := range crossRefs {
		switch ref.Kind {
		case "decision":
			rep.TotalDecisions++
			if ref.Stale {
				rep.StaleDecisionCount++
			}
			if ref.SupersededBy != "" {
				rep.SupersededDecisionCount++
			}
			if !ref.Stale && (ref.SnapshotComparison == "commit_provenance_only" || (ref.SnapshotComparison != "fresh" && ref.ContractComparison != "unchanged")) {
				rep.UnknownFreshnessDecisionCount++
			}
			if ref.ContractChanged {
				driftWarns = appendUniqueWarning(driftWarns, fmt.Sprintf("decision %s contract/evidence drifted on %s", ref.CanonicalID, strings.Join(ref.SafePaths, ", ")))
			}
			lowReason := strings.ToLower(strings.TrimSpace(ref.StaleReason))
			if ref.Stale && (lowReason == "requirements_changed" || strings.Contains(lowReason, "requirement")) {
				rep.RequirementsDriftedDecisionCount++
				scopeDesc := "workspace"
				if len(ref.SafePaths) > 0 {
					scopeDesc = strings.Join(ref.SafePaths, ", ")
				}
				reqDriftWarns = appendUniqueWarning(reqDriftWarns, fmt.Sprintf("decision %s requirements drifted on %s", ref.CanonicalID, scopeDesc))
			}
		case "finding":
			hitKey := ref.SourceAuditID + ":" + ref.CanonicalID
			for _, sp := range ref.SafePaths {
				mod := moduleDirForPath(sp)
				if mod != "" && !isSensitiveModule(sb, mod) {
					if findingHitsByMod[mod] == nil {
						findingHitsByMod[mod] = map[string]bool{}
					}
					findingHitsByMod[mod][hitKey] = true
				}
			}
		case "task":
			if ref.ExecutionOutcome == "ROLLED_BACK" || ref.RollbackCount > 0 {
				rep.RolledBackTaskCount++
			}
			if ref.RollbackCount >= 2 {
				rep.RepeatedRollbackTaskCount++
				for _, sp := range ref.SafePaths {
					if mod := moduleDirForPath(sp); mod != "" && !isSensitiveModule(sb, mod) {
						rollbackHotspotModSet[mod] = true
					}
				}
			}
			if ref.ExecutionOutcome == "ROLLBACK_CONFLICT" {
				rep.RollbackConflictCount++
			}
			if strings.EqualFold(strings.TrimSpace(ref.StatusOrOutcome), string(types.TaskRegressed)) ||
				strings.EqualFold(strings.TrimSpace(ref.ExecutionOutcome), "REGRESSED") {
				rep.RegressedTaskCount++
			}
		}
	}

	clusters := computeRecurringDefectClusters(sb, crossRefs)
	rep.RepeatedDefectClusterCount = len(clusters)
	if len(clusters) > 0 {
		rep.RecurringRootCauses = make([]types.RecurringRootCauseSummary, 0, len(clusters))
		for _, cl := range clusters {
			rep.RecurringRootCauses = append(rep.RecurringRootCauses, types.RecurringRootCauseSummary{
				RootCause:     cl.RootCause,
				Category:      cl.Category,
				Occurrences:   len(cl.HitKeys),
				AffectedPaths: types.CloneStringSlice(cl.AffectedPaths),
				Module:        cl.Module,
			})
		}
	}

	var hotspotMods []string
	for mod, hits := range findingHitsByMod {
		if len(hits) >= 2 {
			hotspotMods = append(hotspotMods, mod)
		}
	}
	var rbHotspots []string
	for mod := range rollbackHotspotModSet {
		rbHotspots = append(rbHotspots, mod)
	}
	sort.Strings(hotspotMods)
	sort.Strings(rbHotspots)
	sort.Strings(driftWarns)
	sort.Strings(reqDriftWarns)
	rep.DefectHotspotModules = hotspotMods
	rep.RollbackHotspotModules = rbHotspots
	rep.ContractDriftWarnings = driftWarns
	rep.RequirementDriftWarnings = reqDriftWarns
	return rep
}

func normalizeRejectionMatchText(s string) string {
	fields := strings.Fields(strings.ToLower(strings.TrimSpace(s)))
	if len(fields) == 0 {
		return ""
	}
	joined := strings.TrimRight(strings.Join(fields, " "), ".:;")
	return strings.TrimSpace(joined)
}

// RecommendationRejectionKey returns a deterministic solution-bound rejection key
// binding opportunity ID, normalized title, and normalized recommended solution so an
// unchanged title or category ID never suppresses a changed recommendation.
func RecommendationRejectionKey(opp types.DiscoveryOpportunity) string {
	return recommendationRejectionKey(opp.ID, opp.Title, opp.RecommendedSolution)
}

func recommendationRejectionKey(candID, title, recommendedSolution string) string {
	id := strings.TrimSpace(candID)
	normTitle := normalizeRejectionMatchText(title)
	normSol := normalizeRejectionMatchText(recommendedSolution)
	if normSol == "" {
		return id
	}
	digest := types.SHA256Hex([]byte(normTitle + "\x00" + normSol))[:12]
	return fmt.Sprintf("%s@sol:%s", id, digest)
}

func candidateAlternativesMatch(
	alternatives []string,
	safePaths []string,
	candID, title, recommendedSolution string,
	refs []string,
) (bool, string) {
	if len(alternatives) == 0 {
		return false, ""
	}
	// Check path overlap when entry carries workspace paths.
	pathMatch := len(safePaths) == 0
	if !pathMatch && len(refs) > 0 {
		refSet := map[string]bool{}
		for _, r := range refs {
			norm := normalizeSlashPath(ParseCitationPath(r))
			if norm != "" {
				refSet[norm] = true
			}
		}
		for _, sp := range safePaths {
			if refSet[normalizeSlashPath(sp)] {
				pathMatch = true
				break
			}
		}
	}
	if !pathMatch {
		return false, ""
	}

	trimmedCandID := strings.TrimSpace(candID)
	normTitle := normalizeRejectionMatchText(title)
	normSolution := normalizeRejectionMatchText(recommendedSolution)
	expectedSolutionBoundKey := ""
	normCombined := ""
	if normSolution != "" {
		expectedSolutionBoundKey = recommendationRejectionKey(trimmedCandID, title, recommendedSolution)
		if normTitle != "" {
			normCombined = normalizeRejectionMatchText(title + ": " + recommendedSolution)
		}
	}
	for _, alt := range alternatives {
		trimmedAlt := strings.TrimSpace(alt)
		if trimmedAlt == "" {
			continue
		}
		normAlt := normalizeRejectionMatchText(trimmedAlt)
		if normSolution != "" {
			// When a recommended solution is present, NEVER match on bare title or bare candID alone.
			if expectedSolutionBoundKey != "" && strings.EqualFold(trimmedAlt, expectedSolutionBoundKey) {
				return true, alt
			}
			if normAlt == "" {
				continue
			}
			if normAlt == normSolution {
				return true, alt
			}
			if normCombined != "" && normAlt == normCombined {
				return true, alt
			}
			continue
		}
		if trimmedCandID != "" && strings.EqualFold(trimmedAlt, trimmedCandID) {
			return true, alt
		}
		if normAlt == "" {
			continue
		}
		if normTitle != "" && normAlt == normTitle {
			return true, alt
		}
	}
	return false, ""
}

func rejectionEntryMatchesCandidate(entry types.RejectionMemoryEntry, candID, title, recommendedSolution string, refs []string) (bool, string) {
	return candidateAlternativesMatch(entry.RejectedAlternatives, entry.SafePaths, candID, title, recommendedSolution, refs)
}

func lookupRejectedAlternativeReason(reasons map[string]string, matchedAlt string, opp types.DiscoveryOpportunity) string {
	if len(reasons) == 0 {
		return ""
	}
	if direct := strings.TrimSpace(reasons[matchedAlt]); direct != "" {
		return redactText(direct)
	}
	trimmedMatched := strings.TrimSpace(matchedAlt)
	if trimmedMatched != "" {
		if direct := strings.TrimSpace(reasons[trimmedMatched]); direct != "" {
			return redactText(direct)
		}
	}

	keys := make([]string, 0, len(reasons))
	for k := range reasons {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	normMatched := normalizeRejectionMatchText(matchedAlt)
	for _, k := range keys {
		val := strings.TrimSpace(reasons[k])
		if val == "" {
			continue
		}
		tk := strings.TrimSpace(k)
		if trimmedMatched != "" && strings.EqualFold(tk, trimmedMatched) {
			return redactText(val)
		}
		if normMatched != "" && normalizeRejectionMatchText(tk) == normMatched {
			return redactText(val)
		}
	}

	solKey := recommendationRejectionKey(opp.ID, opp.Title, opp.RecommendedSolution)
	normSol := normalizeRejectionMatchText(opp.RecommendedSolution)
	normComb := ""
	if normSol != "" && normalizeRejectionMatchText(opp.Title) != "" {
		normComb = normalizeRejectionMatchText(opp.Title + ": " + opp.RecommendedSolution)
	}
	for _, k := range keys {
		val := strings.TrimSpace(reasons[k])
		if val == "" {
			continue
		}
		tk := strings.TrimSpace(k)
		if solKey != "" && strings.EqualFold(tk, solKey) {
			return redactText(val)
		}
		nk := normalizeRejectionMatchText(tk)
		if normSol != "" && (nk == normSol || (normComb != "" && nk == normComb)) {
			return redactText(val)
		}
	}
	return ""
}

// ApplyRejectionFeedback filters opportunities against verified historical rejection memory:
//   - Active, non-stale rejections with verified fresh evidence suppress matching unchanged recommendations.
//   - Stale or contract-drifted rejections allow the recommendation through with ReconsiderationJustified=true!
func ApplyRejectionFeedback(
	opps []types.DiscoveryOpportunity,
	memory []types.RejectionMemoryEntry,
) ([]types.DiscoveryOpportunity, []types.SuppressedRecommendation) {
	return ApplyDecisionFeedback(opps, memory, nil)
}

// ApplyDecisionFeedback filters discovery opportunities against both historical rejection memory
// (with rejection reasons and staleness/requirements-drift reconsideration) and accepted memory
// (suppressing active verified accepted items while reopening reverted/regressed or drifted ones).
func ApplyDecisionFeedback(
	opps []types.DiscoveryOpportunity,
	rejections []types.RejectionMemoryEntry,
	acceptances []types.AcceptedMemoryEntry,
) ([]types.DiscoveryOpportunity, []types.SuppressedRecommendation) {
	if len(opps) == 0 || (len(rejections) == 0 && len(acceptances) == 0) {
		return opps, nil
	}
	kept := make([]types.DiscoveryOpportunity, 0, len(opps))
	var suppressed []types.SuppressedRecommendation
	for _, opp := range opps {
		suppressedHere := false
		reconsiderationReason := ""

		// 1. Rejection memory evaluation.
		for _, mem := range rejections {
			if mem.SupersededBy != "" {
				continue
			}
			matched, alt := rejectionEntryMatchesCandidate(mem, opp.ID, opp.Title, opp.RecommendedSolution, opp.EvidenceRefs)
			if !matched {
				continue
			}
			if mem.FreshnessVerified && !mem.Stale && !mem.ContractChanged && !mem.RequirementsChanged {
				suppressed = append(suppressed, types.SuppressedRecommendation{
					OpportunityID:          opp.ID,
					Title:                  opp.Title,
					SuppressedByDecisionID: mem.DecisionID,
					Reason:                 "suppressed_by_verified_unchanged_rejection",
					RejectedAlternative:    alt,
					RejectionReason:        lookupRejectedAlternativeReason(mem.RejectedAlternativeReasons, alt, opp),
				})
				suppressedHere = true
				break
			}
			// Record the first stale/unverified reconsideration reason without breaking so a later
			// eligible fresh rejection still suppresses this candidate (F-008).
			if reconsiderationReason == "" {
				if mem.RequirementsChanged {
					reconsiderationReason = fmt.Sprintf("previous rejection %s is stale: requirements changed", mem.DecisionID)
				} else if mem.ContractChanged {
					reconsiderationReason = fmt.Sprintf("previous rejection %s is stale: contract/evidence changed", mem.DecisionID)
				} else if mem.Stale {
					reconsiderationReason = fmt.Sprintf("previous rejection %s is stale (%s)", mem.DecisionID, mem.StaleReason)
				} else {
					reconsiderationReason = fmt.Sprintf("previous rejection %s lacks verified live baseline; reconsideration allowed", mem.DecisionID)
				}
			}
		}

		// 2. Acceptance memory evaluation (if not already suppressed by rejection).
		if !suppressedHere {
			for _, acc := range acceptances {
				if acc.SupersededBy != "" {
					continue
				}
				matched, _ := candidateAlternativesMatch(acc.AcceptedRecommendations, acc.SafePaths, opp.ID, opp.Title, opp.RecommendedSolution, opp.EvidenceRefs)
				if !matched {
					continue
				}
				if acc.Reverted {
					reason := strings.TrimSpace(acc.RevertedReason)
					if reason == "" {
						reason = fmt.Sprintf("previously accepted recommendation %s was rolled back or regressed", acc.DecisionID)
					} else {
						reason = redactText(reason)
					}
					reconsiderationReason = reason
					continue
				}
				if acc.FreshnessVerified && !acc.Stale && !acc.ContractChanged && !acc.RequirementsChanged {
					accReason := strings.TrimSpace(acc.AcceptanceReason)
					if accReason == "" {
						accReason = strings.TrimSpace(acc.Rationale)
					}
					if accReason != "" {
						accReason = redactText(accReason)
					}
					suppressed = append(suppressed, types.SuppressedRecommendation{
						OpportunityID:          opp.ID,
						Title:                  opp.Title,
						SuppressedByDecisionID: acc.DecisionID,
						Reason:                 "suppressed_by_accepted_decision",
						AcceptanceReason:       accReason,
					})
					suppressedHere = true
					break
				}
				if reconsiderationReason == "" {
					if acc.RequirementsChanged {
						reconsiderationReason = fmt.Sprintf("previous acceptance %s is stale: requirements changed", acc.DecisionID)
					} else if acc.ContractChanged {
						reconsiderationReason = fmt.Sprintf("previous acceptance %s is stale: contract/evidence changed", acc.DecisionID)
					} else if acc.Stale {
						reconsiderationReason = fmt.Sprintf("previous acceptance %s is stale (%s)", acc.DecisionID, acc.StaleReason)
					} else {
						reconsiderationReason = fmt.Sprintf("previous acceptance %s lacks verified live baseline; reconsideration allowed", acc.DecisionID)
					}
				}
			}
		}

		if !suppressedHere {
			if reconsiderationReason != "" {
				opp.ReconsiderationJustified = true
				opp.ReconsiderationReason = reconsiderationReason
			}
			kept = append(kept, opp)
		}
	}
	return kept, suppressed
}

// ImproveOptions configures a read-only, advisory continuous improvement scan (Phase 7 Sec 6).
type ImproveOptions struct {
	FocusPaths          []string
	MaxItems            int
	MaxFiles            int
	CrossSessionRefs    []types.CrossSessionRef
	RejectionMemory     []types.RejectionMemoryEntry
	AcceptedMemory      []types.AcceptedMemoryEntry
	HistoricalTradeoffs []types.HistoricalTradeoffSummary
}

// RunImprovementScan executes a purely read-only, strictly advisory (INV-1) continuous
// improvement analysis aggregating repeated defects, regressed/rolled-back/unfinished tasks,
// architectural hotspots, missing tests, stale/contract-drifted decisions, simplification
// opportunities, and recent-change gaps with optional task DAG candidates.
func RunImprovementScan(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	opts ImproveOptions,
) (types.ImprovementReport, error) {
	if sb == nil {
		return types.ImprovementReport{}, errors.New("sandbox is nil")
	}
	if g == nil {
		return types.ImprovementReport{}, errors.New("knowledge graph is nil")
	}
	maxItems := opts.MaxItems
	if maxItems <= 0 {
		maxItems = 20
	}
	if maxItems > 100 {
		maxItems = 100
	}

	safeCrossRefs := filterSafeCrossSessionRefsLive(sb, opts.CrossSessionRefs)
	kq := ComputeKnowledgeQualityReport(sb, g, safeCrossRefs)
	if len(opts.HistoricalTradeoffs) > 0 {
		kq.HistoricalTradeoffs = sanitizeHistoricalTradeoffs(sb, opts.HistoricalTradeoffs)
		seenReqDriftIDs := map[string]bool{}
		for _, ref := range safeCrossRefs {
			if ref.Kind == "decision" && ref.Stale && strings.Contains(strings.ToLower(ref.StaleReason), "requirement") {
				seenReqDriftIDs[ref.CanonicalID] = true
			}
		}
		for _, tr := range kq.HistoricalTradeoffs {
			if tr.RequirementsChanged && tr.DecisionID != "" && !seenReqDriftIDs[tr.DecisionID] {
				seenReqDriftIDs[tr.DecisionID] = true
				kq.RequirementsDriftedDecisionCount++
				scopeDesc := "workspace"
				if len(tr.SafePaths) > 0 {
					scopeDesc = strings.Join(tr.SafePaths, ", ")
				}
				kq.RequirementDriftWarnings = appendUniqueWarning(kq.RequirementDriftWarnings,
					fmt.Sprintf("decision %s requirements drifted on %s", tr.DecisionID, scopeDesc))
			}
		}
		sort.Strings(kq.RequirementDriftWarnings)
	}
	var items []types.ImprovementItem
	var warnings []string

	if opts.FocusPaths != nil && len(opts.FocusPaths) == 0 {
		warnings = appendUniqueWarning(warnings, "explicit empty focus_paths provided; skipping full workspace improvement scan")
		return types.ImprovementReport{
			WorkspaceHash:    g.WorkspaceHash,
			ReadOnly:         true,
			AdvisoryOnly:     true,
			RankingSummary:   buildImprovementRankingSummary(nil, 0, nil),
			KnowledgeQuality: kq,
			Warnings:         warnings,
			GeneratedAt:      time.Now().UTC().Round(0),
		}, nil
	}

	// 1. Repeated defects & root-cause clusters across sessions (2+ distinct findings).
	clusters := computeRecurringDefectClusters(sb, safeCrossRefs)
	for _, cl := range clusters {
		targetLabel := cl.Module
		itemID := ""
		if cl.ClusterKind == "path" && len(cl.AffectedPaths) == 1 {
			targetLabel = cl.AffectedPaths[0]
			itemID = "improve:repeated_defect:" + targetLabel
		} else {
			itemID = fmt.Sprintf("improve:repeated_defect:%s:%s", cl.Module, types.SHA256Hex([]byte(cl.Key))[:8])
		}
		causePart := ""
		titleCause := ""
		if cl.RootCause != "" && !strings.HasPrefix(cl.RootCause, "recurring defects in ") {
			causePart = fmt.Sprintf(" root_cause=%q", cl.RootCause)
			titleCause = fmt.Sprintf(" [root cause: %s]", sanitizeText(cl.RootCause, 72))
		}
		if cl.Category != "" {
			causePart += fmt.Sprintf(" category=%q", cl.Category)
		}
		summary := fmt.Sprintf("Module %s accumulated %d cross-session finding(s) (%s) across %s;%s structural root-cause hardening is recommended.",
			cl.Module, len(cl.HitKeys), strings.Join(cl.FindingIDs, ", "), strings.Join(cl.AffectedPaths, ", "), causePart)
		problem := summary
		if cl.RootCause != "" {
			problem = fmt.Sprintf("Recurring defect root cause %q appeared %d times in %s (%s).", cl.RootCause, len(cl.HitKeys), cl.Module, strings.Join(cl.AffectedPaths, ", "))
		}
		items = append(items, types.ImprovementItem{
			ID:                 itemID,
			Category:           "repeated_defect",
			Title:              fmt.Sprintf("Recurring defects clustered in %s (%d findings)%s", targetLabel, len(cl.HitKeys), titleCause),
			ActionTier:         types.ActionTierMandatoryCorrection,
			Bucket:             types.BucketMandatoryCorrection,
			SourceKind:         "cross_session",
			EpistemicTier:      types.EpistemicStronglySupported,
			Summary:            summary,
			Problem:            problem,
			ImpactScope:        fmt.Sprintf("Modules/Files: %s | Workflow: Repeated bug hotspots", strings.Join(cl.AffectedPaths, ", ")),
			WhyWorthHandling:   "Addresses the shared structural root cause instead of shipping isolated point patches.",
			EvidenceRefs:       types.CloneStringSlice(cl.AffectedPaths),
			RecommendedAction:  fmt.Sprintf("Audit root cause (%s), simplify invariants, and add regression tests for %s", cl.RootCause, strings.Join(cl.AffectedPaths, ", ")),
			Alternatives: []string{
				"Apply targeted point validation fixes at each cited location with shared regression tests",
				fmt.Sprintf("Refactor shared invariants across %s to eliminate the recurring failure mode structurally", cl.Module),
			},
			ImplementationCost: 3,
			EstimatedCost:      "Medium (0.5-1.5 days to harden invariants and add regression tests)",
			PotentialSideEffects: []string{
				"Hardening shared invariants may surface latent contract assumptions across sibling callers",
			},
			VerificationMethod: fmt.Sprintf("Run `go test -race ./...` with dedicated regression tests covering %s", strings.Join(cl.AffectedPaths, ", ")),
			RelatedIDs:         append([]string(nil), cl.FindingIDs...),
			PriorityScore:      92.0 + float64(minInt(len(cl.HitKeys), 5)),
		})
	}

	// 2. Regressed, rolled-back, rollback-conflicted, or unfinished improvement tasks.
	for _, ref := range safeCrossRefs {
		if ref.Kind != "task" {
			continue
		}
		failSuffix := ""
		if fs := sanitizeText(ref.LastFailureSummary, 180); fs != "" {
			failSuffix = " Last failure: " + fs
		}
		switch {
		case ref.ExecutionOutcome == "ROLLBACK_CONFLICT":
			prio := 96.0
			repeatPrefix := ""
			if ref.RollbackCount >= 2 {
				prio = 98.0
				repeatPrefix = fmt.Sprintf(" (repeated rollback hotspot: %d rollbacks)", ref.RollbackCount)
			}
			items = append(items, types.ImprovementItem{
				ID:                 "improve:rollback_conflict:" + ref.CanonicalID,
				Category:           "regressed_or_rolled_back_task",
				Title:              fmt.Sprintf("Reconcile rollback conflict on task %s%s", ref.CanonicalID, repeatPrefix),
				ActionTier:         types.ActionTierMandatoryCorrection,
				Bucket:             types.BucketMandatoryCorrection,
				SourceKind:         "cross_session",
				EpistemicTier:      types.EpistemicConfirmed,
				Summary:            fmt.Sprintf("Task %s (status=%s, rollbacks=%d) recorded ROLLBACK_CONFLICT on attempt %s; inspect workspace diff before resuming.%s", ref.CanonicalID, ref.StatusOrOutcome, ref.RollbackCount, ref.LastAttemptID, failSuffix),
				Problem:            fmt.Sprintf("Task %s has unresolved ROLLBACK_CONFLICT (%d rollback(s)) on attempt %s.%s", ref.CanonicalID, ref.RollbackCount, ref.LastAttemptID, failSuffix),
				ImpactScope:        deriveImpactScopeFromRefsAndWorkflow(ref.SafePaths, "Task recovery and workspace state integrity"),
				WhyWorthHandling:   "Workspace remains quarantined until rollback conflicts are reconciled cleanly.",
				EvidenceRefs:       types.CloneStringSlice(ref.SafePaths),
				RecommendedAction:  "Review conflicting files and reconcile explicitly via verify_tasks(action='rollback', reconcile=true)",
				Alternatives: []string{
					"Inspect live diff manually and reconcile via verify_tasks(action='rollback', reconcile=true)",
					"Discard stale task attempt and start a freshly scoped remediation task from current HEAD",
				},
				ImplementationCost: 2,
				EstimatedCost:      "Low-Medium (<0.5 day to reconcile conflict and verify build/tests)",
				PotentialSideEffects: []string{
					"Reconciling may overwrite manual intervening edits if not reviewed line-by-line",
				},
				VerificationMethod: "Inspect `git diff` and pass full test suite (`go test -race ./...`) after reconciliation",
				RelatedIDs:         []string{ref.CanonicalID, ref.SourceAuditID},
				PriorityScore:      prio,
			})
		case ref.StatusOrOutcome == string(types.TaskRegressed) || ref.ExecutionOutcome == "ROLLED_BACK" || ref.RollbackCount > 0:
			prio := 90.0
			title := fmt.Sprintf("Stabilize regressed/rolled-back task %s", ref.CanonicalID)
			if ref.RollbackCount >= 2 {
				prio = 95.0 + float64(minInt(ref.RollbackCount-2, 3))
				title = fmt.Sprintf("Stabilize repeated rollback hotspot task %s (%d rollbacks)", ref.CanonicalID, ref.RollbackCount)
			}
			items = append(items, types.ImprovementItem{
				ID:                 "improve:rolled_back_task:" + ref.CanonicalID,
				Category:           "regressed_or_rolled_back_task",
				Title:              title,
				ActionTier:         types.ActionTierMandatoryCorrection,
				Bucket:             types.BucketMandatoryCorrection,
				SourceKind:         "cross_session",
				EpistemicTier:      types.EpistemicStronglySupported,
				Summary:            fmt.Sprintf("Task %s (status=%s, outcome=%s, rollbacks=%d) failed to stay verified and needs scoped remediation.%s", ref.CanonicalID, ref.StatusOrOutcome, ref.ExecutionOutcome, ref.RollbackCount, failSuffix),
				Problem:            fmt.Sprintf("Task %s experienced %d rollback(s) / regression (%s).%s", ref.CanonicalID, ref.RollbackCount, ref.StatusOrOutcome, failSuffix),
				ImpactScope:        deriveImpactScopeFromRefsAndWorkflow(ref.SafePaths, "Task verification and post-closure stability"),
				WhyWorthHandling:   "Repeated rollbacks indicate unstable assumptions or insufficient pre-promotion test coverage.",
				EvidenceRefs:       types.CloneStringSlice(ref.SafePaths),
				RecommendedAction:  "Inspect root cause of rollback/regression and create a narrowed, independently verified remediation task",
				Alternatives: []string{
					"Narrow task scope to a single failing invariant with isolated regression tests",
					"Defer non-essential refactoring and address only the verified failure path",
				},
				ImplementationCost: 3,
				EstimatedCost:      "Medium (0.5-1 day to isolate rollback trigger and stabilize tests)",
				PotentialSideEffects: []string{
					"Splitting a previously broad task into smaller steps delays full feature rollout slightly",
				},
				VerificationMethod: "Run targeted failure reproduction plus `go test -race ./...` cleanly before re-promoting",
				RelatedIDs:         []string{ref.CanonicalID, ref.SourceAuditID},
				PriorityScore:      prio,
			})
		case ref.StatusOrOutcome == string(types.TaskOpen) || ref.StatusOrOutcome == string(types.TaskInProgress) || ref.StatusOrOutcome == string(types.TaskReReviewPending):
			items = append(items, types.ImprovementItem{
				ID:                 "improve:unfinished_task:" + ref.CanonicalID,
				Category:           "unfinished_task",
				Title:              fmt.Sprintf("Complete unfinished task %s (%s)", ref.CanonicalID, ref.StatusOrOutcome),
				ActionTier:         types.ActionTierOptionalImprovement,
				Bucket:             types.BucketValuableImprovement,
				SourceKind:         "cross_session",
				EpistemicTier:      types.EpistemicConfirmed,
				Summary:            fmt.Sprintf("Improvement task %s from audit %s remains %s.", ref.CanonicalID, ref.SourceAuditID, ref.StatusOrOutcome),
				Problem:            fmt.Sprintf("Accepted improvement task %s remains unfinished (%s).", ref.CanonicalID, ref.StatusOrOutcome),
				ImpactScope:        deriveImpactScopeFromRefsAndWorkflow(ref.SafePaths, "Accepted remediation follow-through"),
				WhyWorthHandling:   "Prevents accepted fixes from lingering incomplete across sessions.",
				EvidenceRefs:       types.CloneStringSlice(ref.SafePaths),
				RecommendedAction:  "Resume or explicitly defer task " + ref.CanonicalID,
				Alternatives: []string{
					"Complete implementation and verification of task " + ref.CanonicalID,
					"Mark task " + ref.CanonicalID + " deferred if superseded by newer code",
				},
				ImplementationCost: 2,
				EstimatedCost:      "Low-Medium (depends on remaining task scope)",
				PotentialSideEffects: []string{
					"Resuming an older task requires rebasing against any newer workspace changes",
				},
				VerificationMethod: "Verify task status transitions through `verify_tasks(action=\"verify\")` cleanly",
				RelatedIDs:         []string{ref.CanonicalID, ref.SourceAuditID},
				PriorityScore:      72.0,
			})
		}
	}

	// 3. Stale / contract-drifted historical decisions (live source code always authoritative).
	for _, ref := range safeCrossRefs {
		if ref.Kind != "decision" || !ref.Stale || ref.SupersededBy != "" {
			continue
		}
		items = append(items, types.ImprovementItem{
			ID:                 "improve:stale_decision:" + ref.CanonicalID,
			Category:           "stale_decision",
			Title:              fmt.Sprintf("Review stale decision %s (%s)", ref.CanonicalID, ref.StaleReason),
			ActionTier:         types.ActionTierOptionalImprovement,
			Bucket:             types.BucketValuableImprovement,
			SourceKind:         "cross_session",
			EpistemicTier:      types.EpistemicStronglySupported,
			Summary:            fmt.Sprintf("Historical decision %s (%s) drifted against live code (%s); live code remains authoritative until a superseding decision is recorded.", ref.CanonicalID, ref.StatusOrOutcome, ref.StaleReason),
			Problem:            fmt.Sprintf("Decision %s is stale (%s) relative to current live code/requirements.", ref.CanonicalID, ref.StaleReason),
			ImpactScope:        deriveImpactScopeFromRefsAndWorkflow(ref.SafePaths, "Cross-session decision memory and architecture alignment"),
			WhyWorthHandling:   "Keeps engineering memory synchronized with live workspace reality before future decisions rely on stale assumptions.",
			EvidenceRefs:       types.CloneStringSlice(ref.SafePaths),
			RecommendedAction:  "Record a superseding decision via verify_decide(action='record', supersedes_decision_id='" + ref.CanonicalID + "')",
			Alternatives: []string{
				"Supersede " + ref.CanonicalID + " via verify_decide after reviewing live code",
				"Re-validate prior decision assumptions if drift reflects temporary experiment",
			},
			ImplementationCost: 1,
			EstimatedCost:      "Low (<30 minutes to review diff and record updated decision)",
			PotentialSideEffects: []string{
				"Appends a new immutable decision record to the audit decision ledger",
			},
			VerificationMethod: "Confirm superseding decision validates cleanly via `verify_findings(action=\"replay\")`",
			RelatedIDs:         []string{ref.CanonicalID, ref.SourceAuditID},
			PriorityScore:      78.0,
		})
	}

	// 3b. Longitudinal architectural degradation signal derived from Knowledge Graph quality history.
	if kq.ArchitecturalTrend != nil && kq.ArchitecturalTrend.Status == "degrading" {
		trend := kq.ArchitecturalTrend
		severe := trend.OversizedFileDelta >= 2 ||
			trend.HighCouplingModuleDelta >= 2 ||
			trend.UntestedModuleRatioDelta >= 0.25 ||
			trend.UnresolvedImportDelta >= 0.25
		bucket := types.BucketValuableImprovement
		tier := types.ActionTierOptionalImprovement
		prio := 84.0
		if severe {
			bucket = types.BucketMandatoryCorrection
			tier = types.ActionTierMandatoryCorrection
			prio = 91.0
		}
		trendRefs := collectGroundedTrendEvidenceRefs(sb, g, opts.FocusPaths, 3)
		items = append(items, types.ImprovementItem{
			ID:                "improve:architectural_degradation:trend",
			Category:          "architectural_degradation",
			Title:             fmt.Sprintf("Longitudinal architectural degradation detected across %d graph snapshot(s)", trend.SnapshotsCompared),
			ActionTier:        tier,
			Bucket:            bucket,
			SourceKind:        "graph_trend",
			EpistemicTier:     types.EpistemicStronglySupported,
			Summary:           trend.Summary,
			Problem:           trend.Summary,
			ImpactScope:       deriveImpactScopeFromRefsAndWorkflow(trendRefs, "Repository modularity, coupling, and test coverage health"),
			WhyWorthHandling:  "Reversing rising coupling, oversized files, or falling test ratios early avoids compounding technical debt.",
			EvidenceRefs:      trendRefs,
			RecommendedAction: "Decompose newly oversized/high-coupling modules, restore missing module tests, and resolve broken internal imports",
			Alternatives: []string{
				"Halt structural growth by adding targeted tests and decomposing the largest modified files first",
				"Schedule a dedicated refactoring pass to split high-coupling packages and repair unresolved internal imports",
			},
			ImplementationCost: 3,
			EstimatedCost:      "Medium (1-2 days across degraded modules)",
			PotentialSideEffects: []string{
				"Refactoring degraded modules introduces temporary import and test-fixture updates across callers",
			},
			VerificationMethod: "Re-sync knowledge graph (`verify_project(action=\"sync\")`) and verify quality trend metrics recover while tests pass",
			PriorityScore:      prio,
		})
	}

	// 4. Discovery-grounded architectural degradation, missing tests, simplifications, and recent-change gaps.
	dRes, derr := RunDiscovery(sb, g, DiscoverOptions{
		FocusPaths:            opts.FocusPaths,
		IncludeEvolutionRisks: true,
		MaxOpportunities:      maxItems,
		MaxFiles:              opts.MaxFiles,
		RejectionMemory:       opts.RejectionMemory,
		AcceptedMemory:        opts.AcceptedMemory,
	})
	suppressedAll := append([]types.SuppressedRecommendation(nil), dRes.SuppressedRecommendations...)
	var filteredDecisions []types.FilteredOpportunityDecision
	if derr != nil {
		warnings = appendUniqueWarning(warnings, "discovery sub-scan warning: "+derr.Error())
	} else {
		for _, w := range dRes.Warnings {
			warnings = appendUniqueWarning(warnings, w)
		}
		if dRes.Summary != nil && len(dRes.Summary.FilteredOpportunities) > 0 {
			filteredDecisions = append(filteredDecisions, dRes.Summary.FilteredOpportunities...)
		}
		allOpps := append(append([]types.DiscoveryOpportunity{}, dRes.Opportunities...), dRes.EvolutionRisks...)
		for _, opp := range allOpps {
			items = append(items, improvementItemFromDiscoveryOpp(opp))
		}
	}

	// 5. Surface any remaining unresolved BusinessWorkflowMap gaps not suppressed by feedback memory,
	//    retaining suppressed workflow gaps cleanly in SuppressedRecommendations.
	wfMap := AnalyzeBusinessWorkflows(sb, g, opts.FocusPaths)
	if wfMap != nil && len(wfMap.Gaps) > 0 {
		wfOpps := workflowGapsToDiscoveryOpportunities(sb, g, wfMap, nil)
		wfValid, _ := ValidateAndRankAllOpportunities(sb, g, wfOpps)
		wfFiltered, wfSuppressed := ApplyDecisionFeedback(wfValid, opts.RejectionMemory, opts.AcceptedMemory)
		suppressedAll = mergeSuppressedRecommendations(suppressedAll, wfSuppressed)
		for _, opp := range wfFiltered {
			evalOpp, dec := EvaluateOpportunityJudgment(g, opp)
			if dec != nil {
				filteredDecisions = append(filteredDecisions, *dec)
			}
			if ShouldFilterOpportunityFromActiveList(evalOpp) {
				continue
			}
			items = append(items, improvementItemFromDiscoveryOpp(evalOpp))
		}
	}

	// Deduplicate by ID, ensure all 10 dimensions + judgment + canonical Bucket/ActionTier, and sort by
	// 4-bucket RecommendationBucket precedence first, then normalized PriorityScore desc.
	dedup := make([]types.ImprovementItem, 0, len(items))
	seenID := map[string]bool{}
	for _, it := range items {
		if seenID[it.ID] {
			continue
		}
		seenID[it.ID] = true
		EnsureImprovementItemTenDimensions(g, &it)
		dedup = append(dedup, it)
	}
	sort.Slice(dedup, func(i, j int) bool {
		bA := recommendationBucketRank(dedup[i].Bucket)
		bB := recommendationBucketRank(dedup[j].Bucket)
		if bA != bB {
			return bA < bB
		}
		if dedup[i].PriorityScore != dedup[j].PriorityScore {
			return dedup[i].PriorityScore > dedup[j].PriorityScore
		}
		return dedup[i].ID < dedup[j].ID
	})
	if len(dedup) > maxItems {
		dedup = dedup[:maxItems]
	}

	prunedNoise := 0
	if dRes.Summary != nil {
		prunedNoise = dRes.Summary.PrunedLowValueCount
	}
	mergedFiltered := MergeFilteredOpportunityDecisions(filteredDecisions)
	rankingSummary := buildImprovementRankingSummary(dedup, prunedNoise, mergedFiltered)

	// Build optional developer-controlled SuggestedTasks for top actionable items (max 8).
	// NEVER auto-emit SuggestedTasks for BucketProductOpportunity, BucketSpeculativeIdea,
	// or rejected/deferred items.
	var suggestedTasks []types.SuggestedImprovementTask
	for _, it := range dedup {
		if len(suggestedTasks) >= 8 {
			break
		}
		if it.Bucket != types.BucketMandatoryCorrection && it.Bucket != types.BucketValuableImprovement {
			continue
		}
		if it.ActionTier == types.ActionTierSpeculativeIdea ||
			it.Disposition == DispositionRejected ||
			it.Disposition == DispositionDeferred {
			continue
		}
		var findingIDs []string
		decID := ""
		for _, rid := range it.RelatedIDs {
			if strings.HasPrefix(rid, "dec_") {
				decID = rid
			} else if strings.HasPrefix(rid, "F-") || strings.HasPrefix(rid, "cf_") {
				findingIDs = append(findingIDs, rid)
			}
		}
		suggestedTasks = append(suggestedTasks, types.SuggestedImprovementTask{
			Title:              it.Title,
			Description:        it.Summary,
			AffectedFiles:      types.CloneStringSlice(it.EvidenceRefs),
			FindingIDs:         findingIDs,
			DecisionID:         decID,
			PriorityScore:      it.PriorityScore,
			ActionTier:         ActionTierForRecommendationBucket(it.Bucket),
			Bucket:             it.Bucket,
			VerificationMethod: it.VerificationMethod,
		})
	}

	return types.ImprovementReport{
		WorkspaceHash:             g.WorkspaceHash,
		ReadOnly:                  true,
		AdvisoryOnly:              true,
		Items:                     dedup,
		RankingSummary:            rankingSummary,
		FilteredOpportunities:     mergedFiltered,
		SuppressedRecommendations: suppressedAll,
		SuggestedTasks:            suggestedTasks,
		KnowledgeQuality:          kq,
		Warnings:                  warnings,
		GeneratedAt:               time.Now().UTC().Round(0),
	}, nil
}

func collectGroundedTrendEvidenceRefs(sb *sandbox.Sandbox, g *types.ProjectKnowledgeGraph, focusPaths []string, limit int) []string {
	if g == nil || len(g.Files) == 0 || limit <= 0 {
		return nil
	}
	safeFocus, _ := normalizeQueryTargetPaths(sb, focusPaths)
	var codeRefs []string
	var otherRefs []string
	for fp, fs := range g.Files {
		norm := normalizeSlashPath(fp)
		if norm == "" || (sb != nil && sb.IsSensitivePath(norm)) || discIsDefaultSensitivePath(norm) {
			continue
		}
		if len(safeFocus) > 0 && !discPathMatchesFocus(norm, safeFocus) {
			continue
		}
		if (discIsCodeFile(fs) || fs.ExtractorKind == "") && !isTestFocusPath(norm) {
			codeRefs = append(codeRefs, norm)
		} else {
			otherRefs = append(otherRefs, norm)
		}
	}
	sort.Strings(codeRefs)
	sort.Strings(otherRefs)
	combined := append(codeRefs, otherRefs...)
	if len(combined) > limit {
		combined = combined[:limit]
	}
	return combined
}

func normalizeDiscoveryScoreTo100(score float64) float64 {
	if score <= 0 {
		return 0
	}
	norm := (score / 3.85) * 100.0
	if norm > 100.0 {
		norm = 100.0
	}
	return math.Round(norm*10) / 10
}

func recommendationBucketForImprovementItem(item types.ImprovementItem) types.RecommendationBucket {
	if norm := types.NormalizeRecommendationBucket(string(item.Bucket)); norm != "" {
		return norm
	}
	switch item.ActionTier {
	case types.ActionTierMandatoryCorrection:
		return types.BucketMandatoryCorrection
	case types.ActionTierSpeculativeIdea:
		return types.BucketSpeculativeIdea
	default:
		if item.Category == "repeated_defect" || item.Category == "regressed_or_rolled_back_task" {
			return types.BucketMandatoryCorrection
		}
		return types.BucketValuableImprovement
	}
}

func buildImprovementRankingSummary(items []types.ImprovementItem, prunedLowValue int, filtered []types.FilteredOpportunityDecision) *types.DiscoveryRankingSummary {
	sum := &types.DiscoveryRankingSummary{
		PrunedLowValueCount:   prunedLowValue,
		FilteredOpportunities: MergeFilteredOpportunityDecisions(filtered),
	}
	for _, it := range items {
		bucket := recommendationBucketForImprovementItem(it)
		switch bucket {
		case types.BucketMandatoryCorrection:
			sum.MandatoryCorrections++
		case types.BucketValuableImprovement:
			sum.ValuableImprovements++
		case types.BucketProductOpportunity:
			sum.ProductOpportunities++
		case types.BucketSpeculativeIdea:
			sum.SpeculativeIdeas++
		default:
			sum.ValuableImprovements++
		}
	}
	sum.OptionalImprovements = sum.ValuableImprovements + sum.ProductOpportunities
	return sum
}

// EnsureImprovementItemNineFields normalizes Bucket/ActionTier and populates missing
// structured 9-field attributes on an ImprovementItem using grounded existing fields.
func EnsureImprovementItemNineFields(item *types.ImprovementItem) {
	if item == nil {
		return
	}
	item.Title = discRedactTrim(item.Title)
	item.Summary = discRedactTrim(item.Summary)
	item.RecommendedAction = discRedactTrim(item.RecommendedAction)
	item.Problem = discRedactTrim(item.Problem)
	if item.Problem == "" {
		item.Problem = item.Summary
	}
	if item.Problem == "" {
		item.Problem = item.Title
	}
	if item.Summary == "" {
		item.Summary = item.Problem
	}

	item.Bucket = recommendationBucketForImprovementItem(*item)
	item.ActionTier = ActionTierForRecommendationBucket(item.Bucket)

	item.ImpactScope = discRedactTrim(item.ImpactScope)
	if item.ImpactScope == "" {
		item.ImpactScope = deriveImpactScopeFromRefsAndWorkflow(item.EvidenceRefs, item.Category)
	}

	item.WhyWorthHandling = cleanOptionalJudgmentProse(item.WhyWorthHandling)
	if item.WhyWorthHandling == "" {
		item.WhyWorthHandling = item.Summary
	}

	if item.ImplementationCost < 1 || item.ImplementationCost > 5 {
		item.ImplementationCost = 2
	}
	item.EstimatedCost = discRedactTrim(item.EstimatedCost)
	if item.EstimatedCost == "" {
		item.EstimatedCost = deriveCostLabelFromScore(item.ImplementationCost)
	}

	item.Alternatives = cleanSubstantiveProseSlice(item.Alternatives, 220)
	if len(item.Alternatives) == 0 {
		item.Alternatives = deriveDefaultAlternatives("", "", item.Bucket, item.EvidenceRefs)
	}
	item.PotentialSideEffects = cleanSubstantiveProseSlice(item.PotentialSideEffects, 220)
	if len(item.PotentialSideEffects) == 0 {
		item.PotentialSideEffects = deriveDefaultSideEffects("", "", item.Bucket)
	}
	item.VerificationMethod = cleanOptionalJudgmentProse(item.VerificationMethod)
	if item.VerificationMethod == "" {
		item.VerificationMethod = deriveDefaultVerificationMethod("", "", item.EvidenceRefs)
	}
	item.UrgencyRationale = cleanOptionalJudgmentProse(item.UrgencyRationale)
	item.SimplerAlternative = cleanOptionalJudgmentProse(item.SimplerAlternative)
	item.DispositionReason = cleanOptionalJudgmentProse(item.DispositionReason)
}

func improvementItemFromDiscoveryOpp(opp types.DiscoveryOpportunity) types.ImprovementItem {
	cp := types.CloneDiscoveryOpportunity(opp)
	EnsureRecommendationNineFields(&cp)
	PopulateOpportunityTenDimensions(nil, &cp)

	cat := "simplification"
	switch cp.Perspective {
	case types.PerspectiveArchitecture, types.PerspectiveMaintainability, types.PerspectiveExtensibility:
		cat = "architectural_degradation"
	case types.PerspectiveReliability, types.PerspectiveCodeQuality:
		if strings.Contains(strings.ToLower(cp.Title), "test") {
			cat = "missing_tests"
		}
	case types.PerspectiveFunctionalCompleteness, types.PerspectiveCompatibility:
		cat = "recent_change_gap"
	}
	sourceKind := strings.TrimSpace(cp.SourceKind)
	if sourceKind == "" {
		sourceKind = "static_analysis"
	}
	item := types.ImprovementItem{
		ID:                        "improve:" + cp.ID,
		Category:                  cat,
		Title:                     cp.Title,
		ActionTier:                cp.ActionTier,
		Bucket:                    cp.Bucket,
		SourceKind:                sourceKind,
		EpistemicTier:             cp.EpistemicTier,
		Summary:                   cp.WhatIsMissing,
		Problem:                   cp.Problem,
		ImpactScope:               cp.ImpactScope,
		WhyWorthHandling:          cp.WhyWorthHandling,
		EvidenceRefs:              types.CloneStringSlice(cp.EvidenceRefs),
		RecommendedAction:         cp.RecommendedSolution,
		Alternatives:              types.CloneStringSlice(cp.Alternatives),
		UserValue:                 cp.UserValue,
		EngineeringImpact:         cp.EngineeringImpact,
		ImplementationCost:        cp.ImplementationCost,
		TechnicalRisk:             cp.TechnicalRisk,
		DependencyImpact:          cp.DependencyImpact,
		Confidence:                cp.Confidence,
		FunctionalImpact:          cp.FunctionalImpact,
		MaintenanceCost:           cp.MaintenanceCost,
		ExistingCapabilityOverlap: cp.ExistingCapabilityOverlap,
		OverlappingCapabilityRefs: types.CloneStringSlice(cp.OverlappingCapabilityRefs),
		TimingUrgency:             cp.TimingUrgency,
		UrgencyRationale:          cp.UrgencyRationale,
		SimplerAlternative:        cp.SimplerAlternative,
		JudgmentFlags:             types.CloneStringSlice(cp.JudgmentFlags),
		Disposition:               cp.Disposition,
		DispositionReason:         cp.DispositionReason,
		EstimatedCost:             cp.EstimatedCost,
		PotentialSideEffects:      types.CloneStringSlice(cp.PotentialSideEffects),
		VerificationMethod:        cp.VerificationMethod,
		PriorityScore:             normalizeDiscoveryScoreTo100(cp.PriorityScore),
		ReconsiderationJustified:  cp.ReconsiderationJustified,
		ReconsiderationReason:     cp.ReconsiderationReason,
	}
	EnsureImprovementItemTenDimensions(nil, &item)
	return item
}

func sanitizeHistoricalTradeoffs(sb *sandbox.Sandbox, in []types.HistoricalTradeoffSummary) []types.HistoricalTradeoffSummary {
	if len(in) == 0 {
		return nil
	}
	out := make([]types.HistoricalTradeoffSummary, 0, len(in))
	for _, item := range in {
		cp := types.CloneHistoricalTradeoffSummary(item)
		cp.DecisionID = sanitizeText(cp.DecisionID, 128)
		cp.Outcome = sanitizeText(cp.Outcome, 64)
		cp.Rationale = sanitizeText(strings.TrimSpace(cp.Rationale), 400)
		cp.StaleReason = sanitizeText(cp.StaleReason, 160)
		cp.SafePaths = filterSafePathSlice(sb, cp.SafePaths)
		for i := range cp.AcceptedRecommendations {
			cp.AcceptedRecommendations[i] = redactText(strings.TrimSpace(cp.AcceptedRecommendations[i]))
		}
		for k, v := range cp.AcceptanceReasons {
			cp.AcceptanceReasons[k] = redactText(strings.TrimSpace(v))
		}
		for i := range cp.RejectedAlternatives {
			cp.RejectedAlternatives[i] = redactText(strings.TrimSpace(cp.RejectedAlternatives[i]))
		}
		for k, v := range cp.RejectionReasons {
			cp.RejectionReasons[k] = redactText(strings.TrimSpace(v))
		}
		out = append(out, cp)
	}
	return out
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
