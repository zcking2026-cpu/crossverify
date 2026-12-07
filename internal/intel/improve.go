package intel

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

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
	st := types.DecisionFreshnessStatus{
		DecisionID:         rec.ID,
		Outcome:            string(rec.Outcome),
		SnapshotFormat:     strings.TrimSpace(rec.SnapshotFormat),
		SnapshotComparison: "unknown",
		ContractComparison: "unknown",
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

	// 2. Typed snapshot provenance comparison.
	snapFormat := strings.TrimSpace(rec.SnapshotFormat)
	snapSHA := strings.TrimSpace(rec.SnapshotSHA)
	switch snapFormat {
	case "workspace_fingerprint_v2":
		if snapSHA != "" && strings.TrimSpace(liveFingerprintV2) != "" {
			if snapSHA == strings.TrimSpace(liveFingerprintV2) {
				st.SnapshotComparison = "fresh"
			} else {
				st.SnapshotComparison = "drifted"
				if !st.Stale {
					st.Stale = true
					st.StaleReason = "workspace_snapshot_drifted"
				}
			}
		}
	case "git_head_sha":
		st.SnapshotComparison = "commit_provenance_only"
	default:
		st.SnapshotComparison = "unknown"
	}

	// 3. Digest-bound live-bytes contract baseline comparison.
	if sb != nil && len(rec.ContractBaseline) > 0 {
		var changedPaths []string
		for _, base := range rec.ContractBaseline {
			norm := normalizeSlashPath(base.Path)
			if norm == "" || norm == "." || sb.IsSensitivePath(norm) {
				continue
			}
			data, _, _, _, err := sb.ReadWorkspaceBytes(norm)
			if err != nil {
				changedPaths = append(changedPaths, norm)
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
			if st.StaleReason == "" || st.StaleReason == "workspace_snapshot_drifted" {
				st.StaleReason = "contract_or_evidence_changed"
			}
		} else {
			st.ContractComparison = "unchanged"
		}
	}

	// 4. Suppression gate: require verified non-stale freshness (live-code authoritative).
	// git_head_sha is strictly commit_provenance_only and NEVER verifies live worktree freshness,
	// even if a ContractBaseline is unchanged.
	if !st.Stale &&
		snapFormat != "git_head_sha" &&
		st.SnapshotComparison != "commit_provenance_only" &&
		(st.SnapshotComparison == "fresh" || st.ContractComparison == "unchanged") {
		st.FreshnessVerified = true
	}
	return st
}

// ComputeKnowledgeQualityReport evaluates structural graph quality, extractor tier coverage,
// unresolved import ratio, stale/superseded/unknown decisions, repeated defect clusters, and
// rolled-back / conflicted tasks.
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
	}

	findingHitsByPath := map[string]map[string]bool{}
	var driftWarns []string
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
		case "finding":
			for _, sp := range ref.SafePaths {
				if findingHitsByPath[sp] == nil {
					findingHitsByPath[sp] = map[string]bool{}
				}
				findingHitsByPath[sp][ref.SourceAuditID+":"+ref.CanonicalID] = true
			}
		case "task":
			if ref.ExecutionOutcome == "ROLLED_BACK" || ref.RollbackCount > 0 {
				rep.RolledBackTaskCount++
			}
			if ref.ExecutionOutcome == "ROLLBACK_CONFLICT" {
				rep.RollbackConflictCount++
			}
		}
	}
	for _, hits := range findingHitsByPath {
		if len(hits) >= 2 {
			rep.RepeatedDefectClusterCount++
		}
	}
	sort.Strings(driftWarns)
	rep.ContractDriftWarnings = driftWarns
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

func rejectionEntryMatchesCandidate(entry types.RejectionMemoryEntry, candID, title, recommendedSolution string, refs []string) (bool, string) {
	if len(entry.RejectedAlternatives) == 0 {
		return false, ""
	}
	// Check path overlap when entry carries workspace paths.
	pathMatch := len(entry.SafePaths) == 0
	if !pathMatch && len(refs) > 0 {
		refSet := map[string]bool{}
		for _, r := range refs {
			norm := normalizeSlashPath(ParseCitationPath(r))
			if norm != "" {
				refSet[norm] = true
			}
		}
		for _, sp := range entry.SafePaths {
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
	for _, alt := range entry.RejectedAlternatives {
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

// ApplyRejectionFeedback filters opportunities against verified historical rejection memory:
//   - Active, non-stale rejections with verified fresh evidence suppress matching unchanged recommendations.
//   - Stale or contract-drifted rejections allow the recommendation through with ReconsiderationJustified=true!
func ApplyRejectionFeedback(
	opps []types.DiscoveryOpportunity,
	memory []types.RejectionMemoryEntry,
) ([]types.DiscoveryOpportunity, []types.SuppressedRecommendation) {
	if len(opps) == 0 || len(memory) == 0 {
		return opps, nil
	}
	kept := make([]types.DiscoveryOpportunity, 0, len(opps))
	var suppressed []types.SuppressedRecommendation
	for _, opp := range opps {
		suppressedHere := false
		reconsiderationReason := ""
		for _, mem := range memory {
			if mem.SupersededBy != "" {
				continue
			}
			matched, alt := rejectionEntryMatchesCandidate(mem, opp.ID, opp.Title, opp.RecommendedSolution, opp.EvidenceRefs)
			if !matched {
				continue
			}
			if mem.FreshnessVerified && !mem.Stale && !mem.ContractChanged {
				suppressed = append(suppressed, types.SuppressedRecommendation{
					OpportunityID:          opp.ID,
					Title:                  opp.Title,
					SuppressedByDecisionID: mem.DecisionID,
					Reason:                 "suppressed_by_verified_unchanged_rejection",
					RejectedAlternative:    alt,
				})
				suppressedHere = true
				break
			}
			// Record the first stale/unverified reconsideration reason without breaking so a later
			// eligible fresh rejection still suppresses this candidate (F-008).
			if reconsiderationReason == "" {
				if mem.ContractChanged {
					reconsiderationReason = fmt.Sprintf("previous rejection %s is stale: contract/evidence changed", mem.DecisionID)
				} else if mem.Stale {
					reconsiderationReason = fmt.Sprintf("previous rejection %s is stale (%s)", mem.DecisionID, mem.StaleReason)
				} else {
					reconsiderationReason = fmt.Sprintf("previous rejection %s lacks verified live baseline; reconsideration allowed", mem.DecisionID)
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
	FocusPaths       []string
	MaxItems         int
	MaxFiles         int
	CrossSessionRefs []types.CrossSessionRef
	RejectionMemory  []types.RejectionMemoryEntry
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
	var items []types.ImprovementItem
	var warnings []string

	// 1. Repeated defects across sessions (2+ distinct findings on same live file).
	findingsByPath := map[string][]types.CrossSessionRef{}
	for _, ref := range safeCrossRefs {
		if ref.Kind != "finding" {
			continue
		}
		for _, sp := range ref.SafePaths {
			findingsByPath[sp] = append(findingsByPath[sp], ref)
		}
	}
	for p, refs := range findingsByPath {
		if len(refs) < 2 {
			continue
		}
		var ids []string
		for _, r := range refs {
			ids = append(ids, r.CanonicalID)
		}
		sort.Strings(ids)
		items = append(items, types.ImprovementItem{
			ID:                "improve:repeated_defect:" + p,
			Category:          "repeated_defect",
			Title:             fmt.Sprintf("Recurring defects clustered in %s (%d findings)", p, len(refs)),
			ActionTier:        types.ActionTierMandatoryCorrection,
			EpistemicTier:     types.EpistemicStronglySupported,
			Summary:           fmt.Sprintf("File %s accumulated %d cross-session findings (%s); root-cause structural hardening is recommended.", p, len(refs), strings.Join(ids, ", ")),
			EvidenceRefs:      []string{p},
			RecommendedAction: "Audit root cause, simplify invariants, and add regression tests for " + p,
			RelatedIDs:        ids,
			PriorityScore:     92.0 + float64(minInt(len(refs), 5)),
		})
	}

	// 2. Regressed, rolled-back, rollback-conflicted, or unfinished improvement tasks.
	for _, ref := range safeCrossRefs {
		if ref.Kind != "task" {
			continue
		}
		switch {
		case ref.ExecutionOutcome == "ROLLBACK_CONFLICT":
			items = append(items, types.ImprovementItem{
				ID:                "improve:rollback_conflict:" + ref.CanonicalID,
				Category:          "regressed_or_rolled_back_task",
				Title:             fmt.Sprintf("Reconcile rollback conflict on task %s", ref.CanonicalID),
				ActionTier:        types.ActionTierMandatoryCorrection,
				EpistemicTier:     types.EpistemicConfirmed,
				Summary:           fmt.Sprintf("Task %s (status=%s) recorded ROLLBACK_CONFLICT on attempt %s; inspect workspace diff before resuming.", ref.CanonicalID, ref.StatusOrOutcome, ref.LastAttemptID),
				EvidenceRefs:      types.CloneStringSlice(ref.SafePaths),
				RecommendedAction: "Review conflicting files and reconcile explicitly via verify_tasks(action='rollback', reconcile=true)",
				RelatedIDs:        []string{ref.CanonicalID, ref.SourceAuditID},
				PriorityScore:     96.0,
			})
		case ref.StatusOrOutcome == string(types.TaskRegressed) || ref.ExecutionOutcome == "ROLLED_BACK" || ref.RollbackCount > 0:
			items = append(items, types.ImprovementItem{
				ID:                "improve:rolled_back_task:" + ref.CanonicalID,
				Category:          "regressed_or_rolled_back_task",
				Title:             fmt.Sprintf("Stabilize regressed/rolled-back task %s", ref.CanonicalID),
				ActionTier:        types.ActionTierMandatoryCorrection,
				EpistemicTier:     types.EpistemicStronglySupported,
				Summary:           fmt.Sprintf("Task %s (status=%s, outcome=%s, rollbacks=%d) failed to stay verified and needs scoped remediation.", ref.CanonicalID, ref.StatusOrOutcome, ref.ExecutionOutcome, ref.RollbackCount),
				EvidenceRefs:      types.CloneStringSlice(ref.SafePaths),
				RecommendedAction: "Inspect root cause of rollback/regression and create a narrowed remediation task",
				RelatedIDs:        []string{ref.CanonicalID, ref.SourceAuditID},
				PriorityScore:     90.0,
			})
		case ref.StatusOrOutcome == string(types.TaskOpen) || ref.StatusOrOutcome == string(types.TaskInProgress) || ref.StatusOrOutcome == string(types.TaskReReviewPending):
			items = append(items, types.ImprovementItem{
				ID:                "improve:unfinished_task:" + ref.CanonicalID,
				Category:          "unfinished_task",
				Title:             fmt.Sprintf("Complete unfinished task %s (%s)", ref.CanonicalID, ref.StatusOrOutcome),
				ActionTier:        types.ActionTierOptionalImprovement,
				EpistemicTier:     types.EpistemicConfirmed,
				Summary:           fmt.Sprintf("Improvement task %s from audit %s remains %s.", ref.CanonicalID, ref.SourceAuditID, ref.StatusOrOutcome),
				EvidenceRefs:      types.CloneStringSlice(ref.SafePaths),
				RecommendedAction: "Resume or explicitly defer task " + ref.CanonicalID,
				RelatedIDs:        []string{ref.CanonicalID, ref.SourceAuditID},
				PriorityScore:     72.0,
			})
		}
	}

	// 3. Stale / contract-drifted historical decisions (live source code always authoritative).
	for _, ref := range safeCrossRefs {
		if ref.Kind != "decision" || !ref.Stale || ref.SupersededBy != "" {
			continue
		}
		items = append(items, types.ImprovementItem{
			ID:                "improve:stale_decision:" + ref.CanonicalID,
			Category:          "stale_decision",
			Title:             fmt.Sprintf("Review stale decision %s (%s)", ref.CanonicalID, ref.StaleReason),
			ActionTier:        types.ActionTierOptionalImprovement,
			EpistemicTier:     types.EpistemicStronglySupported,
			Summary:           fmt.Sprintf("Historical decision %s (%s) drifted against live code (%s); live code remains authoritative until a superseding decision is recorded.", ref.CanonicalID, ref.StatusOrOutcome, ref.StaleReason),
			EvidenceRefs:      types.CloneStringSlice(ref.SafePaths),
			RecommendedAction: "Record a superseding decision via verify_decide(action='record', supersedes_decision_id='" + ref.CanonicalID + "')",
			RelatedIDs:        []string{ref.CanonicalID, ref.SourceAuditID},
			PriorityScore:     78.0,
		})
	}

	// 4. Discovery-grounded architectural degradation, missing tests, simplifications, and recent-change gaps.
	dRes, derr := RunDiscovery(sb, g, DiscoverOptions{
		FocusPaths:            opts.FocusPaths,
		IncludeEvolutionRisks: true,
		MaxOpportunities:      maxItems,
		MaxFiles:              opts.MaxFiles,
		RejectionMemory:       opts.RejectionMemory,
	})
	if derr != nil {
		warnings = appendUniqueWarning(warnings, "discovery sub-scan warning: "+derr.Error())
	} else {
		for _, w := range dRes.Warnings {
			warnings = appendUniqueWarning(warnings, w)
		}
		allOpps := append(append([]types.DiscoveryOpportunity{}, dRes.Opportunities...), dRes.EvolutionRisks...)
		for _, opp := range allOpps {
			cat := "simplification"
			switch opp.Perspective {
			case types.PerspectiveArchitecture, types.PerspectiveMaintainability, types.PerspectiveExtensibility:
				cat = "architectural_degradation"
			case types.PerspectiveReliability, types.PerspectiveCodeQuality:
				if strings.Contains(strings.ToLower(opp.Title), "test") {
					cat = "missing_tests"
				}
			case types.PerspectiveFunctionalCompleteness, types.PerspectiveCompatibility:
				cat = "recent_change_gap"
			}
			items = append(items, types.ImprovementItem{
				ID:                       "improve:" + opp.ID,
				Category:                 cat,
				Title:                    opp.Title,
				ActionTier:               opp.ActionTier,
				EpistemicTier:            opp.EpistemicTier,
				Summary:                  opp.WhatIsMissing,
				EvidenceRefs:             types.CloneStringSlice(opp.EvidenceRefs),
				RecommendedAction:        opp.RecommendedSolution,
				PriorityScore:            opp.PriorityScore,
				ReconsiderationJustified: opp.ReconsiderationJustified,
				ReconsiderationReason:    opp.ReconsiderationReason,
			})
		}
	}

	// Deduplicate by ID and rank deterministically by PriorityScore desc.
	dedup := make([]types.ImprovementItem, 0, len(items))
	seenID := map[string]bool{}
	for _, it := range items {
		if seenID[it.ID] {
			continue
		}
		seenID[it.ID] = true
		dedup = append(dedup, it)
	}
	sort.Slice(dedup, func(i, j int) bool {
		if dedup[i].PriorityScore != dedup[j].PriorityScore {
			return dedup[i].PriorityScore > dedup[j].PriorityScore
		}
		return dedup[i].ID < dedup[j].ID
	})
	if len(dedup) > maxItems {
		dedup = dedup[:maxItems]
	}

	// Build optional developer-controlled SuggestedTasks for top actionable items (max 8).
	var suggestedTasks []types.SuggestedImprovementTask
	for _, it := range dedup {
		if len(suggestedTasks) >= 8 {
			break
		}
		if it.ActionTier == types.ActionTierSpeculativeIdea {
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
			Title:         it.Title,
			Description:   it.Summary,
			AffectedFiles: types.CloneStringSlice(it.EvidenceRefs),
			FindingIDs:    findingIDs,
			DecisionID:    decID,
			PriorityScore: it.PriorityScore,
			ActionTier:    it.ActionTier,
		})
	}

	return types.ImprovementReport{
		WorkspaceHash:             g.WorkspaceHash,
		ReadOnly:                  true,
		AdvisoryOnly:              true,
		Items:                     dedup,
		SuppressedRecommendations: dRes.SuppressedRecommendations,
		SuggestedTasks:            suggestedTasks,
		KnowledgeQuality:          kq,
		Warnings:                  warnings,
		GeneratedAt:               time.Now().UTC().Round(0),
	}, nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
