package intel

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"crossverify/internal/pathutil"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

const (
	DigestKindStoredRecord        = "stored_record_digest"
	DigestKindProjectionReference = "projection_reference_digest"

	defaultQueryMaxDepth = 4
	maxQueryMaxDepth     = 16
)

var (
	citeAnchorLineRe = regexp.MustCompile(`(?i)#L\d+(?:-L?\d+)?$`)
	citeColonLineRe  = regexp.MustCompile(`:\d+(?:-\d+|:\d+)?$`)
)

// ParseCitationPath extracts the raw file path from a location citation such as
// "pkg/a.go:42", "pkg/a.go:10-25", "pkg/a.go#L10-L20", or "C:\repo\pkg\a.go:10-20".
// Windows drive prefixes (e.g. "C:\...") are preserved safely. Non-file inline citations
// and empty strings return "".
func ParseCitationPath(location string) string {
	trimmed := strings.TrimSpace(location)
	trimmed = strings.Trim(trimmed, "`\"'")
	trimmed = strings.TrimSpace(trimmed)
	if trimmed == "" {
		return ""
	}
	low := strings.ToLower(trimmed)
	if low == "inline" || strings.HasPrefix(low, "inline:") {
		return ""
	}
	if m := citeAnchorLineRe.FindStringIndex(trimmed); m != nil {
		trimmed = strings.TrimSpace(trimmed[:m[0]])
	} else if m := citeColonLineRe.FindStringIndex(trimmed); m != nil && m[0] > 1 {
		trimmed = strings.TrimSpace(trimmed[:m[0]])
	}
	trimmed = strings.Trim(trimmed, "`\"'")
	trimmed = strings.TrimSpace(trimmed)
	if trimmed == "" {
		return ""
	}
	low = strings.ToLower(trimmed)
	if low == "inline" || strings.HasPrefix(low, "inline:") {
		return ""
	}
	return trimmed
}

// RawCrossSessionRecord carries raw cross-session provenance data supplied by the
// orchestrator from persistence/collab stores so internal/intel never imports
// persistence or session packages (F-007).
type RawCrossSessionRecord struct {
	Kind               string // "decision" | "finding" | "task"
	SourceAuditID      string
	CanonicalID        string
	StatusOrOutcome    string
	Severity           string
	RawPaths           []string
	RevisionOrSnapshot string
	RecordDigest       string                   // stored DecisionRecord digest when Kind == "decision"
	Decision           *types.DecisionRecord    // required when Kind == "decision" for canonical digest verification
	Finding            *types.FindingEnrichment // optional structured enrichment when Kind == "finding"
	RootCause          string
	FindingCategory    string
	LastFailureSummary string
	Stale              bool
	StaleReason        string
	SupersededBy       string
	SnapshotFormat     string
	SnapshotComparison string
	ContractComparison string
	ContractChanged    bool
	ExecutionOutcome   string
	RollbackCount      int
	LastAttemptID      string
	RecordedAt         time.Time
}

type projectionReferencePayload struct {
	Version            string   `json:"version"`
	Kind               string   `json:"kind"`
	SourceAuditID      string   `json:"source_audit_id"`
	CanonicalID        string   `json:"canonical_id"`
	RevisionOrSnapshot string   `json:"revision_or_snapshot"`
	SafePaths          []string `json:"safe_paths"`
}

// ComputeProjectionReferenceDigest computes the versioned v1 SHA-256 digest over canonical
// structured provenance fields for cross-session findings and improvement tasks.
func ComputeProjectionReferenceDigest(kind, sourceAuditID, canonicalID, revisionOrSnapshot string, safePaths []string) string {
	payload := projectionReferencePayload{
		Version:            "v1",
		Kind:               strings.ToLower(strings.TrimSpace(kind)),
		SourceAuditID:      strings.TrimSpace(sourceAuditID),
		CanonicalID:        strings.TrimSpace(canonicalID),
		RevisionOrSnapshot: strings.TrimSpace(revisionOrSnapshot),
		SafePaths:          normalizeSourcePaths(safePaths...),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return types.SHA256Hex([]byte(fmt.Sprintf("v1|%s|%s|%s|%s|%s",
			payload.Kind, payload.SourceAuditID, payload.CanonicalID, payload.RevisionOrSnapshot, strings.Join(payload.SafePaths, ","))))
	}
	return types.SHA256Hex(raw)
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// verifyStoredDecisionDigest delegates to the single shared pure canonicalizer in internal/types
// so internal/intel and internal/collab never diverge on canonical DecisionRecord digests (INV-11, F-007).
func verifyStoredDecisionDigest(rec types.DecisionRecord) (string, bool) {
	stored := strings.TrimSpace(rec.RecordDigest)
	if !isValidSHA256Hex(stored) {
		return "", false
	}
	if err := types.VerifyDecisionRecordDigest(rec); err != nil {
		return "", false
	}
	return stored, true
}

func resolveAndFilterPathsStrict(sb *sandbox.Sandbox, rawPaths []string) ([]string, bool) {
	if sb == nil || len(rawPaths) == 0 {
		return nil, false
	}
	root := sb.Root()
	seen := make(map[string]struct{}, len(rawPaths))
	safe := make([]string, 0, len(rawPaths))
	for _, raw := range rawPaths {
		cand := ParseCitationPath(raw)
		if cand == "" {
			return nil, false
		}
		absPath, relSlash, missingOnDisk, err := pathutil.ResolveWorkspacePath(cand, root, true)
		if err != nil {
			return nil, false
		}
		relNorm := normalizeSlashPath(relSlash)
		if relNorm == "" || relNorm == "." {
			return nil, false
		}
		if sb.IsSensitivePath(relNorm) {
			return nil, false
		}
		if missingOnDisk {
			return nil, false
		}
		info, lerr := os.Lstat(absPath)
		if lerr != nil || !info.Mode().IsRegular() {
			return nil, false
		}
		if _, dup := seen[relNorm]; dup {
			continue
		}
		seen[relNorm] = struct{}{}
		safe = append(safe, relNorm)
	}
	if len(safe) == 0 {
		return nil, false
	}
	sort.Strings(safe)
	return safe, true
}

// BuildCrossSessionRefs filters and projects raw cross-session provenance records into safe,
// digest-bound CrossSessionRef entries (F-007).
// Every path is resolved via pathutil.ResolveWorkspacePath(p, sb.Root(), true) BEFORE checking
// sb.IsSensitivePath(rel) and must refer to a live regular file on disk. Any record with
// unresolved/escaping/missing paths, zero resolvable paths, invalid/missing DecisionRecord digest,
// conflicting decision metadata, or ANY path matching sb.IsSensitivePath is omitted.
// Unverified free text (rationale/summary/description) is never emitted.
func BuildCrossSessionRefs(sb *sandbox.Sandbox, rawRefs []RawCrossSessionRecord) []types.CrossSessionRef {
	if sb == nil || len(rawRefs) == 0 {
		return nil
	}

	out := make([]types.CrossSessionRef, 0, len(rawRefs))
	for _, raw := range rawRefs {
		kind := strings.ToLower(strings.TrimSpace(raw.Kind))
		if kind != "decision" && kind != "finding" && kind != "task" {
			continue
		}

		var (
			auditID         string
			canonicalID     string
			statusOrOutcome string
			digest          string
			digestKind      string
			projectionBasis string
			recordedAt      time.Time
		)

		switch kind {
		case "decision":
			if raw.Decision == nil {
				continue
			}
			verifiedDigest, valid := verifyStoredDecisionDigest(*raw.Decision)
			if !valid {
				continue
			}
			if rawDigest := strings.TrimSpace(raw.RecordDigest); rawDigest != "" && rawDigest != verifiedDigest {
				continue
			}
			decAuditID := strings.TrimSpace(raw.Decision.AuditID)
			decCanonicalID := strings.TrimSpace(raw.Decision.ID)
			decOutcome := strings.TrimSpace(string(raw.Decision.Outcome))
			if decAuditID == "" || decCanonicalID == "" || decOutcome == "" {
				continue
			}
			if rawAuditID := strings.TrimSpace(raw.SourceAuditID); rawAuditID != "" && rawAuditID != decAuditID {
				continue
			}
			if rawCanonicalID := strings.TrimSpace(raw.CanonicalID); rawCanonicalID != "" && rawCanonicalID != decCanonicalID {
				continue
			}
			if rawStatus := strings.TrimSpace(raw.StatusOrOutcome); rawStatus != "" && rawStatus != decOutcome {
				continue
			}
			auditID = decAuditID
			canonicalID = decCanonicalID
			statusOrOutcome = decOutcome
			recordedAt = raw.Decision.CreatedAt
			digest = verifiedDigest
			digestKind = DigestKindStoredRecord

		case "finding", "task":
			auditID = strings.TrimSpace(raw.SourceAuditID)
			canonicalID = strings.TrimSpace(raw.CanonicalID)
			if auditID == "" || canonicalID == "" {
				continue
			}
			statusOrOutcome = strings.TrimSpace(raw.StatusOrOutcome)
			recordedAt = raw.RecordedAt
		}

		safePaths, ok := resolveAndFilterPathsStrict(sb, raw.RawPaths)
		if !ok {
			continue
		}

		if kind == "finding" || kind == "task" {
			projectionBasis = strings.TrimSpace(raw.RevisionOrSnapshot)
			digest = ComputeProjectionReferenceDigest(kind, auditID, canonicalID, projectionBasis, safePaths)
			digestKind = DigestKindProjectionReference
		}

		if !recordedAt.IsZero() {
			recordedAt = recordedAt.UTC().Round(0)
		}

		rawRootCause := strings.TrimSpace(raw.RootCause)
		rawFindingCat := strings.TrimSpace(raw.FindingCategory)
		if kind == "finding" && raw.Finding != nil {
			if rawRootCause == "" {
				rawRootCause = strings.TrimSpace(raw.Finding.RootCause)
			}
			if rawFindingCat == "" {
				rawFindingCat = strings.TrimSpace(string(raw.Finding.Category))
			}
		}

		out = append(out, types.CrossSessionRef{
			Kind:               kind,
			SourceAuditID:      auditID,
			CanonicalID:        canonicalID,
			RecordDigest:       digest,
			DigestKind:         digestKind,
			ProjectionBasis:    projectionBasis,
			StatusOrOutcome:    statusOrOutcome,
			Severity:           strings.TrimSpace(raw.Severity),
			SafePaths:          safePaths,
			Stale:              raw.Stale,
			StaleReason:        strings.TrimSpace(raw.StaleReason),
			SupersededBy:       strings.TrimSpace(raw.SupersededBy),
			SnapshotFormat:     strings.TrimSpace(raw.SnapshotFormat),
			SnapshotComparison: strings.TrimSpace(raw.SnapshotComparison),
			ContractComparison: strings.TrimSpace(raw.ContractComparison),
			ContractChanged:    raw.ContractChanged,
			ExecutionOutcome:   strings.TrimSpace(raw.ExecutionOutcome),
			RollbackCount:      raw.RollbackCount,
			LastAttemptID:      strings.TrimSpace(raw.LastAttemptID),
			RootCause:          sanitizeText(rawRootCause, 200),
			FindingCategory:    sanitizeText(rawFindingCat, 80),
			LastFailureSummary: sanitizeText(strings.TrimSpace(raw.LastFailureSummary), 240),
			RecordedAt:         recordedAt,
		})
	}

	if len(out) == 0 {
		return nil
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if out[i].SourceAuditID != out[j].SourceAuditID {
			return out[i].SourceAuditID < out[j].SourceAuditID
		}
		return out[i].CanonicalID < out[j].CanonicalID
	})
	return out
}

func filterSafeCrossSessionRefsLive(sb *sandbox.Sandbox, refs []types.CrossSessionRef) []types.CrossSessionRef {
	if sb == nil || len(refs) == 0 {
		return nil
	}
	out := make([]types.CrossSessionRef, 0, len(refs))
	for _, ref := range refs {
		kind := strings.ToLower(strings.TrimSpace(ref.Kind))
		if kind != "decision" && kind != "finding" && kind != "task" {
			continue
		}
		auditID := strings.TrimSpace(ref.SourceAuditID)
		canonicalID := strings.TrimSpace(ref.CanonicalID)
		if auditID == "" || canonicalID == "" {
			continue
		}
		digest := strings.TrimSpace(ref.RecordDigest)
		if !isValidSHA256Hex(digest) {
			continue
		}
		switch kind {
		case "decision":
			if ref.DigestKind != DigestKindStoredRecord {
				continue
			}
		case "finding", "task":
			if ref.DigestKind != DigestKindProjectionReference {
				continue
			}
		}
		safePaths, ok := resolveAndFilterPathsStrict(sb, ref.SafePaths)
		if !ok {
			continue
		}
		projectionBasis := strings.TrimSpace(ref.ProjectionBasis)
		if kind == "finding" || kind == "task" {
			want := ComputeProjectionReferenceDigest(kind, auditID, canonicalID, projectionBasis, safePaths)
			if digest != want {
				continue
			}
		}
		cp := types.CloneCrossSessionRef(ref)
		cp.Kind = kind
		cp.SourceAuditID = auditID
		cp.CanonicalID = canonicalID
		cp.RecordDigest = digest
		cp.ProjectionBasis = projectionBasis
		cp.SafePaths = safePaths
		cp.RootCause = sanitizeText(cp.RootCause, 200)
		cp.FindingCategory = sanitizeText(cp.FindingCategory, 80)
		cp.LastFailureSummary = sanitizeText(cp.LastFailureSummary, 240)
		out = append(out, cp)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func filterSafeNodesLive(sb *sandbox.Sandbox, nodes []types.KnowledgeNode) []types.KnowledgeNode {
	if len(nodes) == 0 {
		return nil
	}
	out := make([]types.KnowledgeNode, 0, len(nodes))
	seen := make(map[string]struct{}, len(nodes))
	for _, n := range nodes {
		if _, dup := seen[n.ID]; dup {
			continue
		}
		if sb != nil && ((n.Path != "" && sb.IsSensitivePath(n.Path)) || pathListHasSensitive(sb, n.SourcePaths)) {
			continue
		}
		seen[n.ID] = struct{}{}
		cp := types.CloneKnowledgeNode(n)
		stripSensitiveNodeMetadata(sb, &cp)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if len(out) == 0 {
		return nil
	}
	return out
}

func filterSafeEdgesLive(sb *sandbox.Sandbox, edges []types.KnowledgeEdge) []types.KnowledgeEdge {
	if len(edges) == 0 {
		return nil
	}
	out := make([]types.KnowledgeEdge, 0, len(edges))
	seen := make(map[string]struct{}, len(edges))
	for _, e := range edges {
		if !isSafeGraphEdge(sb, e) {
			continue
		}
		if _, dup := seen[e.ID]; dup {
			continue
		}
		seen[e.ID] = struct{}{}
		cp := types.CloneKnowledgeEdge(e)
		if sb != nil && len(cp.Metadata) > 0 {
			stripSensitiveMetadataMap(sb, cp.Metadata)
			if len(cp.Metadata) == 0 {
				cp.Metadata = nil
			}
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if len(out) == 0 {
		return nil
	}
	return out
}

func normalizeQueryTargetPaths(sb *sandbox.Sandbox, rawPaths []string) (safePaths []string, hadSensitive bool) {
	if len(rawPaths) == 0 {
		return nil, false
	}
	seen := make(map[string]struct{}, len(rawPaths))
	for _, raw := range rawPaths {
		cand := ParseCitationPath(raw)
		if cand == "" {
			continue
		}
		var norm string
		if sb != nil {
			_, relSlash, _, err := pathutil.ResolveWorkspacePath(cand, sb.Root(), true)
			if err != nil {
				continue
			}
			norm = normalizeSlashPath(relSlash)
			if norm == "" || norm == "." {
				continue
			}
			if sb.IsSensitivePath(norm) {
				hadSensitive = true
				continue
			}
		} else {
			norm = normalizeSlashPath(cand)
			if norm == "" || norm == "." {
				continue
			}
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		safePaths = append(safePaths, norm)
	}
	sort.Strings(safePaths)
	return safePaths, hadSensitive
}

func isSafeGraphNode(sb *sandbox.Sandbox, n types.KnowledgeNode) bool {
	if sb == nil {
		return true
	}
	if n.Path != "" && (sb.IsSensitivePath(n.Path) || isSensitiveModule(sb, n.Path)) {
		return false
	}
	if n.Module != "" && isSensitiveModule(sb, n.Module) {
		return false
	}
	if n.Kind == types.NodeModule && isSensitiveModule(sb, n.Name) {
		return false
	}
	if isSensitiveEdgeEndpoint(sb, n.ID) {
		return false
	}
	if rawList := n.Metadata["source_files_digest_paths"]; rawList != "" {
		for _, p := range parseSourceFilesDigestPaths(rawList) {
			if isSensitiveMetadataPathValue(sb, p) || isSensitiveModule(sb, p) {
				return false
			}
		}
	}
	return !pathListHasSensitive(sb, n.SourcePaths)
}

func isSafeGraphEdge(sb *sandbox.Sandbox, e types.KnowledgeEdge) bool {
	if e.Tombstoned || e.Kind == types.EdgeTombstoned {
		return false
	}
	return !isSensitiveEdge(sb, e)
}

func stripNodePrefix(s string) string {
	for _, pref := range []string{"module:", "file:", "feature:", "api:", "func:", "model:", "test:", "req:"} {
		if strings.HasPrefix(s, pref) {
			return strings.TrimPrefix(s, pref)
		}
	}
	return s
}

func pathMatchesScope(p, target string, targetPaths []string) bool {
	normP := normalizeSlashPath(p)
	if normP == "" || normP == "." {
		return false
	}
	cleanTarget := strings.TrimSpace(target)
	if cleanTarget == "" && len(targetPaths) == 0 {
		return true
	}
	for _, tp := range targetPaths {
		if normP == tp || strings.HasPrefix(normP, tp+"/") || path.Dir(normP) == tp {
			return true
		}
	}
	if cleanTarget != "" {
		stripped := normalizeSlashPath(stripNodePrefix(cleanTarget))
		lowP := strings.ToLower(normP)
		lowT := strings.ToLower(stripped)
		if stripped != "" && stripped != "." {
			if normP == stripped || strings.HasPrefix(normP, stripped+"/") || path.Dir(normP) == stripped {
				return true
			}
			if strings.Contains(lowP, lowT) {
				return true
			}
		}
	}
	return false
}

func nodeMatchesTargetPaths(n types.KnowledgeNode, targetPaths []string) bool {
	if len(targetPaths) == 0 {
		return false
	}
	for _, tp := range targetPaths {
		if n.Path != "" && (n.Path == tp || strings.HasPrefix(n.Path, tp+"/") || (n.Kind == types.NodeModule && (n.Module == tp || n.Module == path.Dir(tp)))) {
			return true
		}
		if n.Module != "" && (n.Module == tp || strings.HasPrefix(n.Module, tp+"/")) {
			return true
		}
		for _, sp := range n.SourcePaths {
			if sp == tp || strings.HasPrefix(sp, tp+"/") {
				return true
			}
		}
	}
	return false
}

func nodeMatchesTargetString(n types.KnowledgeNode, target string) bool {
	t := strings.TrimSpace(target)
	if t == "" {
		return false
	}
	if n.ID == t || n.Name == t || n.Module == t || n.Path == t {
		return true
	}
	stripped := stripNodePrefix(t)
	lowT := strings.ToLower(stripped)
	if lowT == "" {
		return false
	}
	if strings.EqualFold(n.Name, stripped) || strings.EqualFold(n.Module, stripped) || strings.EqualFold(n.Path, stripped) {
		return true
	}
	if strings.Contains(strings.ToLower(n.Name), lowT) ||
		strings.Contains(strings.ToLower(n.Module), lowT) ||
		strings.Contains(strings.ToLower(n.Path), lowT) {
		return true
	}
	if (n.Kind == types.NodeFeature || n.Kind == types.NodeRequirement || n.Kind == types.NodeAPI) &&
		strings.Contains(strings.ToLower(n.Summary), lowT) {
		return true
	}
	return false
}

func expandClosurePaths(g *types.ProjectKnowledgeGraph, nodes []types.KnowledgeNode, edges []types.KnowledgeEdge, targetPaths []string) []string {
	set := make(map[string]bool)
	for _, n := range nodes {
		for _, sp := range n.SourcePaths {
			if norm := normalizeSlashPath(sp); norm != "" && norm != "." {
				set[norm] = true
			}
		}
		if n.Kind == types.NodeFile && n.Path != "" {
			if norm := normalizeSlashPath(n.Path); norm != "" && norm != "." {
				set[norm] = true
			}
		}
	}
	for _, e := range edges {
		for _, sp := range e.SourcePaths {
			if norm := normalizeSlashPath(sp); norm != "" && norm != "." {
				set[norm] = true
			}
		}
	}
	for _, tp := range targetPaths {
		if g != nil {
			if _, ok := g.Files[tp]; ok {
				set[tp] = true
				continue
			}
			matchedDir := false
			for fp := range g.Files {
				if strings.HasPrefix(fp, tp+"/") {
					set[fp] = true
					matchedDir = true
				}
			}
			if !matchedDir {
				set[tp] = true
			}
		} else {
			set[tp] = true
		}
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func buildGraphAdjacency(sb *sandbox.Sandbox, g *types.ProjectKnowledgeGraph) (
	safeNodes map[string]types.KnowledgeNode,
	fwd map[string][]types.KnowledgeEdge,
	rev map[string][]types.KnowledgeEdge,
) {
	safeNodes = make(map[string]types.KnowledgeNode)
	fwd = make(map[string][]types.KnowledgeEdge)
	rev = make(map[string][]types.KnowledgeEdge)
	if g == nil {
		return safeNodes, fwd, rev
	}
	for id, n := range g.Nodes {
		if !isSafeGraphNode(sb, n) {
			continue
		}
		cp := types.CloneKnowledgeNode(n)
		stripSensitiveNodeMetadata(sb, &cp)
		safeNodes[id] = cp
	}
	for _, e := range g.Edges {
		if !isSafeGraphEdge(sb, e) {
			continue
		}
		if _, ok := safeNodes[e.FromID]; !ok {
			continue
		}
		effectiveEdge := e
		if isPythonRelativeImportEdge(effectiveEdge) {
			if resolvedTo, okRes := resolveProjectedModuleTargetID(sb, effectiveEdge, safeNodes, g.Files); okRes {
				effectiveEdge = types.CloneKnowledgeEdge(effectiveEdge)
				effectiveEdge.ToID = resolvedTo
			} else {
				continue
			}
		} else if _, ok := safeNodes[effectiveEdge.ToID]; !ok {
			if resolvedTo, okRes := resolveProjectedModuleTargetID(sb, effectiveEdge, safeNodes, g.Files); okRes {
				effectiveEdge = types.CloneKnowledgeEdge(effectiveEdge)
				effectiveEdge.ToID = resolvedTo
			} else {
				continue
			}
		}
		fwd[effectiveEdge.FromID] = append(fwd[effectiveEdge.FromID], effectiveEdge)
		rev[effectiveEdge.ToID] = append(rev[effectiveEdge.ToID], effectiveEdge)
		// Also project internal Python module edges when `dep:python:<pkg.mod>` resolves to a workspace module.
		if strings.HasPrefix(e.ToID, "dep:python:") {
			if resolvedTo, okRes := resolveProjectedModuleTargetID(sb, e, safeNodes, g.Files); okRes && resolvedTo != e.ToID {
				proj := types.CloneKnowledgeEdge(e)
				proj.ToID = resolvedTo
				fwd[proj.FromID] = append(fwd[proj.FromID], proj)
				rev[proj.ToID] = append(rev[proj.ToID], proj)
			}
		}
	}
	return safeNodes, fwd, rev
}

func isOpenTaskStatus(status string) bool {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case string(types.TaskVerified), string(types.TaskDeferred):
		return false
	default:
		return true
	}
}

func filterQueryTargetString(sb *sandbox.Sandbox, target string) (cleanTarget string, filteredOut bool) {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return "", false
	}
	if sb == nil {
		return trimmed, false
	}
	if isSensitiveEdgeEndpoint(sb, trimmed) {
		return "", true
	}
	stripped := strings.TrimSpace(stripNodePrefix(trimmed))
	cand := ParseCitationPath(stripped)
	if cand == "" {
		cand = stripped
	}
	slashed := strings.ReplaceAll(cand, "\\", "/")
	if cand == ".." || strings.HasPrefix(slashed, "../") || strings.Contains(slashed, "/../") || strings.HasSuffix(slashed, "/..") {
		return "", true
	}
	if filepath.VolumeName(cand) != "" {
		_, relSlash, _, err := pathutil.ResolveWorkspacePath(cand, sb.Root(), true)
		if err != nil {
			return "", true
		}
		norm := normalizeSlashPath(relSlash)
		if sb.IsSensitivePath(norm) || isSensitiveModule(sb, norm) {
			return "", true
		}
		return trimmed, false
	}
	if strings.HasPrefix(slashed, "/") {
		if _, relSlash, _, err := pathutil.ResolveWorkspacePath(cand, sb.Root(), true); err == nil {
			norm := normalizeSlashPath(relSlash)
			if sb.IsSensitivePath(norm) || isSensitiveModule(sb, norm) {
				return "", true
			}
			return trimmed, false
		}
		if sb.IsSensitivePath(cand) || isSensitiveModule(sb, cand) {
			return "", true
		}
		// Reject real host paths outside the workspace root while keeping virtual API routes (e.g. "/v1/login").
		if _, statErr := os.Lstat(cand); statErr == nil {
			return "", true
		}
		return trimmed, false
	}
	_, relSlash, _, err := pathutil.ResolveWorkspacePath(cand, sb.Root(), true)
	if err != nil {
		return "", true
	}
	norm := normalizeSlashPath(relSlash)
	if sb.IsSensitivePath(norm) || isSensitiveModule(sb, norm) || sb.IsSensitivePath(cand) || isSensitiveModule(sb, cand) {
		return "", true
	}
	return trimmed, false
}

// RunQuery executes one of the 7 structured ProjectKnowledgeGraph queries with live sensitive-path
// filtering, closure/inventory revalidation, and epistemic tier gating.
func RunQuery(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	kind types.GraphQueryKind,
	target string,
	targetPaths []string,
	maxDepth int,
	crossRefs []types.CrossSessionRef,
) (types.GraphQueryResult, error) {
	if !kind.IsValid() {
		return types.GraphQueryResult{}, fmt.Errorf("invalid graph query kind %q", kind)
	}
	if maxDepth <= 0 {
		maxDepth = defaultQueryMaxDepth
	}
	if maxDepth > maxQueryMaxDepth {
		maxDepth = maxQueryMaxDepth
	}

	hasRawTargetPaths := false
	for _, tp := range targetPaths {
		if strings.TrimSpace(tp) != "" {
			hasRawTargetPaths = true
			break
		}
	}
	scopeProvided := hasRawTargetPaths || strings.TrimSpace(target) != ""

	cleanTarget, hadFilteredTarget := filterQueryTargetString(sb, target)
	safeTargetPaths, hadSensitiveTarget := normalizeQueryTargetPaths(sb, targetPaths)

	res := types.GraphQueryResult{
		Kind:          kind,
		Target:        cleanTarget,
		TargetPaths:   safeTargetPaths,
		EpistemicTier: types.EpistemicInferred,
	}
	if hadSensitiveTarget || hadFilteredTarget {
		res.Warnings = appendUniqueWarning(res.Warnings, "filtered sensitive target path from query scope")
	}
	if scopeProvided && len(safeTargetPaths) == 0 && cleanTarget == "" {
		res.ClosureVerified = false
		res.Warnings = appendUniqueWarning(res.Warnings, "requested query targets were filtered or unavailable; returning empty scoped result")
		return res, nil
	}

	// Cross-session provenance queries (decisions_for_scope, prior_findings_for_scope, open_tasks_for_scope).
	switch kind {
	case types.QueryDecisionsForScope, types.QueryPriorFindingsForScope, types.QueryOpenTasksForScope:
		return runCrossSessionQuery(sb, g, res, kind, cleanTarget, safeTargetPaths, crossRefs), nil
	}

	if g == nil {
		res.Warnings = appendUniqueWarning(res.Warnings, "knowledge graph unavailable")
		return res, nil
	}

	safeNodes, fwd, rev := buildGraphAdjacency(sb, g)

	matchedNodes := make(map[string]types.KnowledgeNode)
	matchedEdges := make(map[string]types.KnowledgeEdge)
	addNode := func(id string) {
		if n, ok := safeNodes[id]; ok {
			matchedNodes[id] = n
		}
	}
	addEdge := func(e types.KnowledgeEdge) {
		matchedEdges[e.ID] = e
		addNode(e.FromID)
		addNode(e.ToID)
	}

	switch kind {
	case types.QueryModulesForFeature:
		// Seed from feature, api, requirement, module, or file nodes matching target/targetPaths.
		seedIDs := make(map[string]bool)
		for id, n := range safeNodes {
			if n.Kind != types.NodeFeature && n.Kind != types.NodeAPI && n.Kind != types.NodeRequirement && n.Kind != types.NodeModule && n.Kind != types.NodeFile {
				continue
			}
			if (cleanTarget == "" && len(safeTargetPaths) == 0) ||
				nodeMatchesTargetPaths(n, safeTargetPaths) ||
				nodeMatchesTargetString(n, cleanTarget) {
				seedIDs[id] = true
				addNode(id)
			}
		}

		// Expand from seeds to owning/implementing modules and their transitive dependencies.
		type qItem struct {
			id    string
			depth int
		}
		queue := make([]qItem, 0, len(seedIDs))
		visited := make(map[string]bool, len(seedIDs))
		for id := range seedIDs {
			visited[id] = true
			queue = append(queue, qItem{id: id, depth: 0})
		}
		sort.Slice(queue, func(i, j int) bool { return queue[i].id < queue[j].id })

		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			curNode := safeNodes[cur.id]
			if curNode.Module != "" {
				modID := "module:" + curNode.Module
				if _, ok := safeNodes[modID]; ok && !visited[modID] {
					visited[modID] = true
					addNode(modID)
					queue = append(queue, qItem{id: modID, depth: cur.depth})
				}
			}
			if cur.depth >= maxDepth {
				continue
			}
			// Reverse structural ownership/implementation edges (e.g. module --exposes--> api, module --implements--> feature).
			for _, e := range rev[cur.id] {
				if e.Kind == types.EdgeExposes || e.Kind == types.EdgeImplements || e.Kind == types.EdgeDefines || e.Kind == types.EdgeRelatesTo || e.Kind == types.EdgeDocumentedBy {
					addEdge(e)
					if !visited[e.FromID] {
						visited[e.FromID] = true
						queue = append(queue, qItem{id: e.FromID, depth: cur.depth + 1})
					}
				}
			}
			// Forward dependencies from modules/features.
			for _, e := range fwd[cur.id] {
				if e.Kind == types.EdgeImports || e.Kind == types.EdgeDependsOn || e.Kind == types.EdgeImplements || e.Kind == types.EdgeDocumentedBy || e.Kind == types.EdgeRelatesTo {
					nextNode, ok := safeNodes[e.ToID]
					if !ok {
						continue
					}
					if nextNode.Kind == types.NodeModule || nextNode.Kind == types.NodeFile || nextNode.Kind == types.NodeFeature || nextNode.Kind == types.NodeAPI {
						addEdge(e)
						if !visited[e.ToID] {
							visited[e.ToID] = true
							queue = append(queue, qItem{id: e.ToID, depth: cur.depth + 1})
						}
					}
				}
			}
		}

	case types.QueryFeaturesDependingOnModule:
		// Seed target module(s).
		seedMods := make(map[string]bool)
		for id, n := range safeNodes {
			if n.Kind == types.NodeModule && (nodeMatchesTargetPaths(n, safeTargetPaths) || nodeMatchesTargetString(n, cleanTarget)) {
				seedMods[id] = true
			} else if n.Kind == types.NodeFile && (nodeMatchesTargetPaths(n, safeTargetPaths) || nodeMatchesTargetString(n, cleanTarget)) {
				if n.Module != "" {
					if _, ok := safeNodes["module:"+n.Module]; ok {
						seedMods["module:"+n.Module] = true
					}
				}
			}
		}

		// Reverse dependency BFS to find all modules/features depending on seed modules.
		type qItem struct {
			id    string
			depth int
		}
		visited := make(map[string]bool, len(seedMods))
		queue := make([]qItem, 0, len(seedMods))
		for id := range seedMods {
			visited[id] = true
			addNode(id)
			queue = append(queue, qItem{id: id, depth: 0})
		}
		sort.Slice(queue, func(i, j int) bool { return queue[i].id < queue[j].id })

		affectedMods := make(map[string]bool)
		for id := range seedMods {
			affectedMods[id] = true
		}

		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			if cur.depth >= maxDepth {
				continue
			}
			for _, e := range rev[cur.id] {
				if e.Kind == types.EdgeImports || e.Kind == types.EdgeDependsOn || e.Kind == types.EdgeCalls || e.Kind == types.EdgeAffects || e.Kind == types.EdgeRelatesTo {
					addEdge(e)
					if !visited[e.FromID] {
						visited[e.FromID] = true
						if n, ok := safeNodes[e.FromID]; ok && n.Kind == types.NodeModule {
							affectedMods[e.FromID] = true
						}
						queue = append(queue, qItem{id: e.FromID, depth: cur.depth + 1})
					}
				}
			}
		}

		// Collect features, APIs, and requirements exposed/implemented by any affected module.
		for modID := range affectedMods {
			for _, e := range fwd[modID] {
				if e.Kind == types.EdgeExposes || e.Kind == types.EdgeImplements || e.Kind == types.EdgeRelatesTo {
					if targetNode, ok := safeNodes[e.ToID]; ok &&
						(targetNode.Kind == types.NodeFeature || targetNode.Kind == types.NodeAPI || targetNode.Kind == types.NodeRequirement) {
						addEdge(e)
					}
				}
			}
			for _, e := range rev[modID] {
				if e.Kind == types.EdgeImplements || e.Kind == types.EdgeDependsOn || e.Kind == types.EdgeRelatesTo {
					if srcNode, ok := safeNodes[e.FromID]; ok &&
						(srcNode.Kind == types.NodeFeature || srcNode.Kind == types.NodeAPI || srcNode.Kind == types.NodeRequirement) {
						addEdge(e)
					}
				}
			}
		}

	case types.QueryBlastRadius:
		seedIDs := make(map[string]bool)
		for id, n := range safeNodes {
			if nodeMatchesTargetPaths(n, safeTargetPaths) || nodeMatchesTargetString(n, cleanTarget) {
				seedIDs[id] = true
				addNode(id)
				if n.Module != "" {
					modID := "module:" + n.Module
					if _, ok := safeNodes[modID]; ok {
						seedIDs[modID] = true
						addNode(modID)
					}
				}
			}
		}

		type qItem struct {
			id    string
			depth int
		}
		visited := make(map[string]bool, len(seedIDs))
		queue := make([]qItem, 0, len(seedIDs))
		for id := range seedIDs {
			visited[id] = true
			queue = append(queue, qItem{id: id, depth: 0})
		}
		sort.Slice(queue, func(i, j int) bool { return queue[i].id < queue[j].id })

		impactedModules := make(map[string]bool)
		for id := range seedIDs {
			if n, ok := safeNodes[id]; ok && n.Kind == types.NodeModule {
				impactedModules[id] = true
			}
		}

		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			if cur.depth >= maxDepth {
				continue
			}
			for _, e := range rev[cur.id] {
				if isDependencyEdgeKind(e.Kind) {
					addEdge(e)
					if !visited[e.FromID] {
						visited[e.FromID] = true
						if n, ok := safeNodes[e.FromID]; ok && n.Kind == types.NodeModule {
							impactedModules[e.FromID] = true
						}
						queue = append(queue, qItem{id: e.FromID, depth: cur.depth + 1})
					}
				}
			}
		}

		// Attach exposed APIs and tests for impacted modules.
		for modID := range impactedModules {
			for _, e := range fwd[modID] {
				if e.Kind == types.EdgeExposes || e.Kind == types.EdgeImplements {
					addEdge(e)
				}
			}
			for _, e := range rev[modID] {
				if e.Kind == types.EdgeTests {
					addEdge(e)
				}
			}
		}

	case types.QueryTestsCoveringScope:
		seedMods := make(map[string]bool)
		for id, n := range safeNodes {
			if (cleanTarget == "" && len(safeTargetPaths) == 0) && n.Kind == types.NodeModule {
				seedMods[id] = true
				continue
			}
			if nodeMatchesTargetPaths(n, safeTargetPaths) || nodeMatchesTargetString(n, cleanTarget) {
				if n.Kind == types.NodeModule {
					seedMods[id] = true
				} else if n.Kind == types.NodeTest {
					addNode(id)
					if n.Module != "" {
						if _, ok := safeNodes["module:"+n.Module]; ok {
							seedMods["module:"+n.Module] = true
						}
					}
				} else if n.Module != "" {
					if _, ok := safeNodes["module:"+n.Module]; ok {
						seedMods["module:"+n.Module] = true
					}
				}
			}
		}

		// Include target modules and transitive dependents (whose tests can exercise target scope).
		type qItem struct {
			id    string
			depth int
		}
		coveredMods := make(map[string]bool, len(seedMods))
		queue := make([]qItem, 0, len(seedMods))
		for id := range seedMods {
			coveredMods[id] = true
			addNode(id)
			queue = append(queue, qItem{id: id, depth: 0})
		}
		sort.Slice(queue, func(i, j int) bool { return queue[i].id < queue[j].id })

		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			if cur.depth >= maxDepth {
				continue
			}
			for _, e := range rev[cur.id] {
				if e.Kind == types.EdgeImports || e.Kind == types.EdgeDependsOn {
					if n, ok := safeNodes[e.FromID]; ok && n.Kind == types.NodeModule {
						addEdge(e)
						if !coveredMods[e.FromID] {
							coveredMods[e.FromID] = true
							queue = append(queue, qItem{id: e.FromID, depth: cur.depth + 1})
						}
					}
				}
			}
		}

		for modID := range coveredMods {
			for _, e := range rev[modID] {
				if e.Kind == types.EdgeTests {
					addEdge(e)
				}
			}
		}
	}

	rawNodes := make([]types.KnowledgeNode, 0, len(matchedNodes))
	for _, n := range matchedNodes {
		rawNodes = append(rawNodes, n)
	}
	rawEdges := make([]types.KnowledgeEdge, 0, len(matchedEdges))
	for _, e := range matchedEdges {
		rawEdges = append(rawEdges, e)
	}

	res.Nodes = filterSafeNodesLive(sb, rawNodes)
	res.Edges = filterSafeEdgesLive(sb, rawEdges)

	closurePaths := expandClosurePaths(g, res.Nodes, res.Edges, safeTargetPaths)
	exhaustiveConfirmed, closureValid, inventoryDrifted, stalePaths, warnings := RevalidateExhaustiveScope(sb, g, closurePaths, 0)
	res.ClosureVerified = closureValid
	res.InventoryDrifted = inventoryDrifted
	res.StalePaths = filterSafePathSlice(sb, stalePaths)
	for _, w := range warnings {
		res.Warnings = appendUniqueWarning(res.Warnings, w)
	}
	if exhaustiveConfirmed {
		res.EpistemicTier = ApplySemanticEpistemicCeiling(types.EpistemicConfirmed, res.Edges)
		if res.EpistemicTier != types.EpistemicConfirmed {
			res.Warnings = appendUniqueWarning(res.Warnings, "query traversed inferred or non-authoritative semantic edge; epistemic tier capped below CONFIRMED")
		}
	} else {
		res.EpistemicTier = types.EpistemicInferred
	}
	return res, nil
}

func runCrossSessionQuery(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	res types.GraphQueryResult,
	kind types.GraphQueryKind,
	cleanTarget string,
	safeTargetPaths []string,
	crossRefs []types.CrossSessionRef,
) types.GraphQueryResult {
	wantKind := ""
	switch kind {
	case types.QueryDecisionsForScope:
		wantKind = "decision"
	case types.QueryPriorFindingsForScope:
		wantKind = "finding"
	case types.QueryOpenTasksForScope:
		wantKind = "task"
	}

	safeRefs := filterSafeCrossSessionRefsLive(sb, crossRefs)
	matched := make([]types.CrossSessionRef, 0, len(safeRefs))
	seenDecisionRef := make(map[string]bool)
	scopeClosureSet := make(map[string]bool)
	for _, ref := range safeRefs {
		if ref.Kind != wantKind {
			continue
		}
		if kind == types.QueryOpenTasksForScope && !isOpenTaskStatus(ref.StatusOrOutcome) {
			continue
		}
		hitsScope := false
		for _, p := range ref.SafePaths {
			if pathMatchesScope(p, cleanTarget, safeTargetPaths) {
				hitsScope = true
				break
			}
		}
		if !hitsScope {
			continue
		}
		matched = append(matched, ref)
		if ref.Kind == "decision" {
			seenDecisionRef[ref.SourceAuditID+"\x00"+ref.CanonicalID] = true
		}
		for _, p := range ref.SafePaths {
			scopeClosureSet[p] = true
		}
	}

	// Surface graph-indexed NodeDecision entries (and their EdgeDecidedFor / EdgeRelatesTo edges)
	// alongside cross-session refs for decisions_for_scope, re-validating every backing path live
	// against sb so newly denied or missing paths fail closed even before PurgeDeniedPaths runs.
	if kind == types.QueryDecisionsForScope && g != nil && sb != nil {
		matchedDecisionNodes := make([]types.KnowledgeNode, 0)
		matchedDecisionPaths := make(map[string]map[string]bool)
		safeGraphDecisionIDs := make(map[string]bool)

		for _, n := range g.Nodes {
			if n.Kind != types.NodeDecision {
				continue
			}
			if !isSafeGraphNode(sb, n) {
				continue
			}
			auditID := strings.TrimSpace(n.Metadata["source_audit_id"])
			decisionID := strings.TrimSpace(n.Metadata["decision_id"])
			recordDigest := strings.TrimSpace(n.Metadata["record_digest"])
			digestKind := strings.TrimSpace(n.Metadata["digest_kind"])
			outcome := strings.TrimSpace(n.Metadata["outcome"])
			if auditID == "" || decisionID == "" || outcome == "" || !types.DecisionOutcome(outcome).IsValid() || !isValidSHA256Hex(recordDigest) || digestKind != DigestKindStoredRecord {
				continue
			}
			if n.ID != fmt.Sprintf("decision:%s:%s", auditID, decisionID) {
				continue
			}
			safePaths, ok := resolveAndFilterPathsStrict(sb, n.SourcePaths)
			if !ok || len(safePaths) == 0 {
				continue
			}
			safeGraphDecisionIDs[n.ID] = true

			hitsScope := false
			for _, p := range safePaths {
				if pathMatchesScope(p, cleanTarget, safeTargetPaths) {
					hitsScope = true
					break
				}
			}
			if !hitsScope && cleanTarget != "" && (n.ID == cleanTarget || decisionID == cleanTarget) {
				hitsScope = true
			}
			if !hitsScope {
				continue
			}

			cp := types.CloneKnowledgeNode(n)
			cp.SourcePaths = append([]string(nil), safePaths...)
			matchedDecisionNodes = append(matchedDecisionNodes, cp)

			pathSet := make(map[string]bool, len(safePaths))
			for _, p := range safePaths {
				pathSet[p] = true
				scopeClosureSet[p] = true
			}
			matchedDecisionPaths[n.ID] = pathSet

			refKey := auditID + "\x00" + decisionID
			if !seenDecisionRef[refKey] {
				seenDecisionRef[refKey] = true
				var recordedAt time.Time
				if rawTS := strings.TrimSpace(n.Metadata["recorded_at"]); rawTS != "" {
					if parsed, err := time.Parse(time.RFC3339, rawTS); err == nil {
						recordedAt = parsed.UTC().Round(0)
					}
				}
				matched = append(matched, types.CrossSessionRef{
					Kind:            "decision",
					SourceAuditID:   auditID,
					CanonicalID:     decisionID,
					RecordDigest:    recordDigest,
					DigestKind:      DigestKindStoredRecord,
					StatusOrOutcome: outcome,
					SafePaths:       append([]string(nil), safePaths...),
					RecordedAt:      recordedAt,
				})
			}
		}

		if len(matchedDecisionNodes) > 0 {
			rawEdges := make([]types.KnowledgeEdge, 0)
			for _, e := range g.Edges {
				if !isSafeGraphEdge(sb, e) {
					continue
				}
				pathSet, ok := matchedDecisionPaths[e.FromID]
				if !ok {
					continue
				}
				switch e.Kind {
				case types.EdgeDecidedFor:
					if strings.HasPrefix(e.ToID, "file:") {
						targetPath := strings.TrimPrefix(e.ToID, "file:")
						if pathSet[targetPath] {
							rawEdges = append(rawEdges, e)
						}
					}
				case types.EdgeRelatesTo:
					if safeGraphDecisionIDs[e.ToID] {
						rawEdges = append(rawEdges, e)
					}
				}
			}
			res.Nodes = filterSafeNodesLive(sb, matchedDecisionNodes)
			res.Edges = filterSafeEdgesLive(sb, rawEdges)
		}
	}

	if len(matched) > 0 {
		sort.Slice(matched, func(i, j int) bool {
			if matched[i].Kind != matched[j].Kind {
				return matched[i].Kind < matched[j].Kind
			}
			if matched[i].SourceAuditID != matched[j].SourceAuditID {
				return matched[i].SourceAuditID < matched[j].SourceAuditID
			}
			return matched[i].CanonicalID < matched[j].CanonicalID
		})
		res.CrossSessionRefs = matched
	}

	// Include any concrete or expanded targetPaths (and target-matched files) for freshness verification.
	for _, p := range expandClosurePaths(g, nil, nil, safeTargetPaths) {
		scopeClosureSet[p] = true
	}
	if g != nil && cleanTarget != "" && len(safeTargetPaths) == 0 {
		for fp := range g.Files {
			if pathMatchesScope(fp, cleanTarget, nil) {
				scopeClosureSet[fp] = true
			}
		}
	}
	concretePaths := make([]string, 0, len(scopeClosureSet))
	for p := range scopeClosureSet {
		concretePaths = append(concretePaths, p)
	}
	sort.Strings(concretePaths)

	if g == nil || sb == nil {
		res.ClosureVerified = false
		res.InventoryDrifted = false
		res.EpistemicTier = types.EpistemicInferred
		res.Warnings = appendUniqueWarning(res.Warnings, "knowledge graph or sandbox unavailable; cross-session query downgraded to INFERRED")
		return res
	}

	closureValid, stalePaths := RevalidatePositivePaths(sb, g, concretePaths)
	denyDrifted := g.DenyPolicyDigest != sb.DenyPolicyDigest()
	res.ClosureVerified = closureValid
	res.InventoryDrifted = !closureValid || denyDrifted
	res.StalePaths = filterSafePathSlice(sb, stalePaths)

	if !closureValid {
		res.Warnings = appendUniqueWarning(res.Warnings, "one or more scope files are stale or modified since graph sync")
	}
	if denyDrifted {
		res.Warnings = appendUniqueWarning(res.Warnings, "sandbox deny policy changed since graph sync")
	}
	if !g.Complete {
		res.Warnings = appendUniqueWarning(res.Warnings, "knowledge graph is incomplete")
	}
	if g.HintOnly {
		res.Warnings = appendUniqueWarning(res.Warnings, "knowledge graph is hint-only")
	}

	if closureValid && !res.InventoryDrifted && g.Complete && !g.HintOnly {
		res.EpistemicTier = types.EpistemicConfirmed
	} else {
		res.EpistemicTier = types.EpistemicInferred
	}
	return res
}

func sortedStringsCopy(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}
