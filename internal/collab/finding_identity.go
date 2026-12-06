package collab

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"crossverify/internal/types"
)

var (
	// ErrAmbiguousFindingID indicates a short/raw finding identifier matched >=2 canonical findings.
	ErrAmbiguousFindingID = errors.New("ambiguous finding ID")
	// ErrFindingNotFound indicates a finding identifier matched zero canonical findings.
	ErrFindingNotFound = errors.New("finding ID not found")
)

var (
	locAnchorLineRe = regexp.MustCompile(`(?i)#L(\d+)(?:-L?(\d+))?$`)
	locColonLineRe  = regexp.MustCompile(`:(\d+)(?:-(\d+)|:(\d+))?$`)
)

type parsedLocation struct {
	path      string
	startLine int
	endLine   int
	isInline  bool
	valid     bool
}

func stripMatchingQuotes(s string) string {
	for len(s) >= 2 {
		first, last := s[0], s[len(s)-1]
		if (first == '`' && last == '`') || (first == '"' && last == '"') || (first == '\'' && last == '\'') {
			s = strings.TrimSpace(s[1 : len(s)-1])
			continue
		}
		break
	}
	return s
}

func parseFindingLocation(raw string) parsedLocation {
	trimmed := stripMatchingQuotes(strings.TrimSpace(raw))
	if trimmed == "" {
		return parsedLocation{isInline: true, valid: true}
	}
	low := strings.ToLower(trimmed)
	if low == "inline" || strings.HasPrefix(low, "inline:") || low == "n/a" || low == "none" {
		return parsedLocation{path: low, isInline: true, valid: true}
	}

	parseBounds := func(startRaw, endRaw string, hasEnd bool) (int, int, bool) {
		s, err1 := strconv.Atoi(startRaw)
		if err1 != nil || s < 1 {
			return 0, 0, false
		}
		e := s
		if hasEnd {
			parsedEnd, err2 := strconv.Atoi(endRaw)
			if err2 != nil || parsedEnd < 1 {
				return 0, 0, false
			}
			e = parsedEnd
		}
		if s > e {
			s, e = e, s
		}
		return s, e, true
	}

	pathPart := trimmed
	startLine, endLine := 0, 0
	if m := locAnchorLineRe.FindStringSubmatchIndex(trimmed); m != nil {
		hasEnd := m[4] >= 0 && m[5] >= 0
		endRaw := ""
		if hasEnd {
			endRaw = trimmed[m[4]:m[5]]
		}
		s, e, ok := parseBounds(trimmed[m[2]:m[3]], endRaw, hasEnd)
		if !ok {
			return parsedLocation{path: trimmed, valid: false}
		}
		pathPart = trimmed[:m[0]]
		startLine, endLine = s, e
	} else if m := locColonLineRe.FindStringSubmatchIndex(trimmed); m != nil && m[0] > 1 {
		// Group 2 is -end, Group 3 is :col; for :line:col we verify the single line.
		hasRangeEnd := m[4] >= 0 && m[5] >= 0
		endRaw := ""
		if hasRangeEnd {
			endRaw = trimmed[m[4]:m[5]]
		} else if m[6] >= 0 && m[7] >= 0 {
			if col, err := strconv.Atoi(trimmed[m[6]:m[7]]); err != nil || col < 0 {
				return parsedLocation{path: trimmed, valid: false}
			}
		}
		s, e, ok := parseBounds(trimmed[m[2]:m[3]], endRaw, hasRangeEnd)
		if !ok {
			return parsedLocation{path: trimmed, valid: false}
		}
		pathPart = trimmed[:m[0]]
		startLine, endLine = s, e
	}

	norm := strings.ReplaceAll(strings.TrimSpace(pathPart), "\\", "/")
	for strings.HasPrefix(norm, "./") {
		norm = strings.TrimPrefix(norm, "./")
	}
	if norm == "" {
		return parsedLocation{isInline: true, valid: true}
	}
	return parsedLocation{
		path:      norm,
		startLine: startLine,
		endLine:   endLine,
		isInline:  false,
		valid:     true,
	}
}

func cloneEnrichment(enr types.FindingEnrichment) types.FindingEnrichment {
	return types.CloneFindingEnrichment(enr)
}

func normalizeRawFindingID(alias, raw string) string {
	trimmed := strings.TrimSpace(raw)
	if alias != "" && strings.HasPrefix(trimmed, alias+":") && len(trimmed) > len(alias)+1 {
		trimmed = strings.TrimSpace(trimmed[len(alias)+1:])
	}
	if trimmed == "" {
		return "UNSPECIFIED"
	}
	return trimmed
}

func normalizeClaimLocationKey(loc string) string {
	p := parseFindingLocation(loc)
	if p.isInline {
		return p.path
	}
	if !p.valid {
		return strings.TrimSpace(loc)
	}
	if p.startLine == 0 {
		return p.path
	}
	if p.endLine == p.startLine {
		return fmt.Sprintf("%s:%d", p.path, p.startLine)
	}
	return fmt.Sprintf("%s:%d-%d", p.path, p.startLine, p.endLine)
}

func inferFindingCategory(f types.Finding) types.FindingCategory {
	text := strings.ToLower(strings.Join([]string{
		f.Summary,
		f.CounterexampleOrImpact,
		f.Evidence,
		f.Location,
	}, " "))

	containsAny := func(needles ...string) bool {
		for _, n := range needles {
			if strings.Contains(text, n) {
				return true
			}
		}
		return false
	}

	if f.Stage == 3 {
		return types.CategorySecurity
	}
	if f.Stage == 1 {
		switch {
		case containsAny("missing feature", "unimplemented", "stub"):
			return types.CategoryMissingFeature
		case containsAny("documentation", "docstring", "readme"):
			return types.CategoryDocumentationGap
		case containsAny("workflow", "lifecycle"):
			return types.CategoryWorkflowGap
		case containsAny("business rule", "policy violation"):
			return types.CategoryBusinessRuleGap
		default:
			return types.CategoryRequirementGap
		}
	}
	if containsAny("security", "auth", "bypass", "inject", "secret", "token", "redact", "traversal", "symlink", "privilege", "xss", "csrf", "ssrf", "leak") {
		return types.CategorySecurity
	}
	if containsAny("test gap", "missing test", "untested", "fake test", "cheating", "tautolog", "_test.go", "coverage") {
		return types.CategoryTestGap
	}
	if containsAny("race", "deadlock", "panic", "crash", "hang", "corrupt", "timeout", "retry", "recovery") {
		return types.CategoryReliability
	}
	if containsAny("performance", "latency", "alloc", "quadratic", "o(n^2)", "bottleneck", "memory", "throughput") {
		return types.CategoryPerformance
	}
	if containsAny("documentation", "docstring", "readme", "comment drift") {
		return types.CategoryDocumentationGap
	}
	if containsAny("ux", "ergonomic", "error message", "usability") {
		return types.CategoryUXIssue
	}
	if containsAny("workflow", "lifecycle", "pipeline") {
		return types.CategoryWorkflowGap
	}
	if containsAny("architecture", "design flaw", "coupling", "boundary", "abstraction") {
		return types.CategoryDesignFlaw
	}
	if containsAny("missing feature", "unimplemented", "stub") {
		return types.CategoryMissingFeature
	}
	if containsAny("business rule", "policy violation") {
		return types.CategoryBusinessRuleGap
	}
	if containsAny("edge case", "off-by-one", "overflow", "nil pointer", "empty input") {
		return types.CategoryEdgeCase
	}
	return types.CategoryBug
}

func lineRangesOverlap(startA, endA, startB, endB, tolerance int) bool {
	if startA == 0 || startB == 0 {
		return true
	}
	if endA < startA {
		endA = startA
	}
	if endB < startB {
		endB = startB
	}
	return startA-tolerance <= endB && startB-tolerance <= endA
}

func findCorrelationGroupID(
	synth *types.SynthesizedReport,
	canonicalID, synthID, baseSynthID, rawID, alias string,
	totalForRaw int,
	f types.Finding,
) string {
	if synth == nil || len(synth.ConsensusIssues) == 0 {
		return ""
	}
	fLoc := parseFindingLocation(f.Location)
	for _, cg := range synth.ConsensusIssues {
		if slices.Contains(cg.FindingIDs, canonicalID) || slices.Contains(cg.FindingIDs, synthID) {
			return cg.ID
		}
		matchedBase := slices.Contains(cg.FindingIDs, baseSynthID) ||
			(slices.Contains(cg.FindingIDs, rawID) && slices.Contains(cg.Models, alias))
		if !matchedBase {
			continue
		}
		if totalForRaw <= 1 {
			return cg.ID
		}
		if cg.Stage != 0 && f.Stage != 0 && cg.Stage != f.Stage {
			continue
		}
		cgLoc := parseFindingLocation(cg.Location)
		if fLoc.valid && cgLoc.valid && fLoc.path == cgLoc.path {
			if fLoc.startLine == 0 || cgLoc.startLine == 0 || lineRangesOverlap(fLoc.startLine, fLoc.endLine, cgLoc.startLine, cgLoc.endLine, 5) {
				return cg.ID
			}
		}
	}
	return ""
}

func findPriorCanonicalID(
	existing map[string]types.FindingEnrichment,
	round int,
	alias, rawID, location string,
) string {
	locKey := normalizeClaimLocationKey(location)
	bestRound := -1
	bestID := ""
	for cid, prev := range existing {
		if prev.Lineage.SourceRound >= round {
			continue
		}
		if prev.Lineage.ReviewerAlias != alias || prev.Lineage.RawID != rawID {
			continue
		}
		if normalizeClaimLocationKey(prev.Lineage.ClaimLocation) != locKey {
			continue
		}
		if prev.Lineage.SourceRound > bestRound || (prev.Lineage.SourceRound == bestRound && cid < bestID) {
			bestRound = prev.Lineage.SourceRound
			bestID = cid
		}
	}
	return bestID
}

// IngestRoundFindings assigns claim-unique CanonicalFindingIDs (`fnd:r<round>:<alias>:<rawID>#<seq>`)
// across perModel reviewer outputs while preserving prior enrichments in existing.
func IngestRoundFindings(
	round int,
	reviewerOrder []string,
	perModel map[string]*types.RoundResult,
	synth *types.SynthesizedReport,
	existing map[string]types.FindingEnrichment,
	now time.Time,
) (map[string]types.FindingEnrichment, []string) {
	out := make(map[string]types.FindingEnrichment, len(existing))
	for k, v := range existing {
		out[k] = cloneEnrichment(v)
	}

	ts := now
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	seenReviewers := make(map[string]bool, len(perModel))
	orderedReviewers := make([]string, 0, len(perModel))
	for _, alias := range reviewerOrder {
		if alias == "" || seenReviewers[alias] {
			continue
		}
		if res, ok := perModel[alias]; ok && res != nil {
			seenReviewers[alias] = true
			orderedReviewers = append(orderedReviewers, alias)
		}
	}
	var extraReviewers []string
	for alias, res := range perModel {
		if alias == "" || seenReviewers[alias] || res == nil {
			continue
		}
		extraReviewers = append(extraReviewers, alias)
	}
	sort.Strings(extraReviewers)
	orderedReviewers = append(orderedReviewers, extraReviewers...)

	var newlyIngested []string
	seenIngested := map[string]bool{}
	var roundCanonicalIDs []string
	roundSet := map[string]bool{}
	roundMeta := make([]ingestedFindingMeta, 0)
	prevConfirmedTier := map[string]bool{}
	prevStrongTier := map[string]bool{}

	roundScope := fmt.Sprintf("r%d", round)

	for _, alias := range orderedReviewers {
		res := perModel[alias]
		if res == nil || len(res.Findings) == 0 {
			continue
		}

		totals := make(map[string]int, len(res.Findings))
		for _, f := range res.Findings {
			rawID := normalizeRawFindingID(alias, f.ID)
			totals[rawID]++
		}

		seqs := make(map[string]int, len(totals))
		for _, f := range res.Findings {
			rawID := normalizeRawFindingID(alias, f.ID)
			seqs[rawID]++
			seq := seqs[rawID]
			total := totals[rawID]

			canonicalID := types.FormatCanonicalFindingID("reviewer", roundScope, alias, rawID, seq)
			baseSynthID := alias + ":" + rawID
			disambigID := fmt.Sprintf("%s#%d", baseSynthID, seq)
			synthID := baseSynthID
			if total > 1 {
				synthID = disambigID
			}
			displayID := fmt.Sprintf("%s:%s", roundScope, synthID)
			corrGroupID := findCorrelationGroupID(synth, canonicalID, synthID, baseSynthID, rawID, alias, total, f)
			priorID := findPriorCanonicalID(existing, round, alias, rawID, f.Location)

			var affectedFiles []string
			parsedLoc := parseFindingLocation(f.Location)
			if !parsedLoc.isInline && parsedLoc.valid && parsedLoc.path != "" {
				affectedFiles = []string{filepath.ToSlash(parsedLoc.path)}
			}

			enr := types.FindingEnrichment{
				FindingID: canonicalID,
				Lineage: types.FindingLineage{
					CanonicalID:        canonicalID,
					RawID:              rawID,
					DisplayID:          displayID,
					ClaimLocation:      strings.TrimSpace(f.Location),
					ClaimOptionID:      strings.TrimSpace(f.OptionID),
					OriginType:         "reviewer",
					ReviewerAlias:      alias,
					SourceRound:        round,
					SynthesizedID:      synthID,
					CorrelationGroupID: corrGroupID,
					PriorCanonicalID:   priorID,
				},
				Stage:               f.Stage,
				Severity:            f.Severity,
				Status:              f.Status,
				Summary:             strings.TrimSpace(f.Summary),
				ClaimEvidence:       strings.TrimSpace(f.Evidence),
				Category:            inferFindingCategory(f),
				RequirementClass:    types.ReqExplicit,
				DiscoveryOrigin:     "reviewer",
				UserImpact:          strings.TrimSpace(f.CounterexampleOrImpact),
				AffectedFiles:       affectedFiles,
				ValidationState:     types.ValidationPending,
				ValidationUpdatedAt: ts,
			}

			if res.FindingChecks != nil {
				var (
					chk types.FindingValidationCheck
					ok  bool
				)
				disambigKey := fmt.Sprintf("%s#%d", rawID, seq)
				for _, key := range []string{canonicalID, displayID, synthID, disambigKey} {
					if key == "" {
						continue
					}
					if cand, found := res.FindingChecks[key]; found {
						chk = cand
						ok = true
						break
					}
				}
				// Bare raw IDs may bind ONLY when this reviewer emitted a single claim for rawID.
				if !ok && total == 1 {
					if cand, found := res.FindingChecks[rawID]; found {
						chk = cand
						ok = true
					} else if trimmedID := strings.TrimSpace(f.ID); trimmedID != "" {
						if cand, found := res.FindingChecks[trimmedID]; found {
							chk = cand
							ok = true
						}
					}
				}
				if ok {
					cp := types.CloneFindingValidationCheck(&chk)
					cp.FindingID = canonicalID
					cp.CommandID = strings.TrimSpace(cp.CommandID)
					enr.VerificationCheck = cp
				}
			}

			prev, existed := out[canonicalID]
			if existed && prev.ValidationState != "" && prev.ValidationState != types.ValidationPending {
				// Never clobber an already-verified enrichment state on idempotent re-ingestion.
				enr.ValidationState = prev.ValidationState
				enr.ValidationReason = prev.ValidationReason
				enr.ValidationUpdatedAt = prev.ValidationUpdatedAt
				enr.ValidationSnapshotSHA = prev.ValidationSnapshotSHA
				enr.EvidenceRefs = slices.Clone(prev.EvidenceRefs)
				if prev.Category != "" {
					enr.Category = prev.Category
				}
				if prev.RequirementClass != "" {
					enr.RequirementClass = prev.RequirementClass
				}
				if prev.DiscoveryOrigin != "" {
					enr.DiscoveryOrigin = prev.DiscoveryOrigin
				}
				if len(prev.Assumptions) > 0 {
					enr.Assumptions = slices.Clone(prev.Assumptions)
				}
				if prev.ValidationState == types.ValidationConfirmed && prev.EpistemicTier == types.EpistemicConfirmed {
					prevConfirmedTier[canonicalID] = true
				}
			} else if existed && len(prev.EvidenceRefs) > 0 {
				enr.EvidenceRefs = slices.Clone(prev.EvidenceRefs)
			}
			if existed && prev.EpistemicTier == types.EpistemicStronglySupported {
				prevStrongTier[canonicalID] = true
			}
			if existed && (synth == nil || len(synth.AdvisoryLinks) == 0) {
				enr.ClusterID = prev.ClusterID
				enr.RelatedFindingIDs = slices.Clone(prev.RelatedFindingIDs)
				enr.ConflictWithFindingIDs = slices.Clone(prev.ConflictWithFindingIDs)
				enr.RelationKind = prev.RelationKind
			}
			if existed && prev.VerificationCheck != nil {
				// Finding-owned VerificationCheck is immutable once ingested.
				enr.VerificationCheck = types.CloneFindingValidationCheck(prev.VerificationCheck)
			}

			out[canonicalID] = enr
			if !roundSet[canonicalID] {
				roundSet[canonicalID] = true
				roundCanonicalIDs = append(roundCanonicalIDs, canonicalID)
			}
			roundMeta = append(roundMeta, ingestedFindingMeta{
				canonicalID: canonicalID,
				roundScope:  roundScope,
				alias:       alias,
				rawID:       rawID,
				baseSynthID: baseSynthID,
				disambigID:  disambigID,
				synthID:     synthID,
				displayID:   displayID,
				totalForRaw: total,
				stage:       f.Stage,
				location:    strings.TrimSpace(f.Location),
			})
			if !existed && !seenIngested[canonicalID] {
				seenIngested[canonicalID] = true
				newlyIngested = append(newlyIngested, canonicalID)
			}
		}
	}

	if synth != nil && len(synth.AdvisoryLinks) > 0 {
		applyAdvisoryLinksToRoundFindings(synth.AdvisoryLinks, roundSet, roundMeta, out)
	}

	for _, cid := range roundCanonicalIDs {
		enr := out[cid]
		switch {
		case prevConfirmedTier[cid] && !isSpeculativeFinding(enr):
			enr.EpistemicTier = types.EpistemicConfirmed
		case synth == nil && prevStrongTier[cid] && !isSpeculativeFinding(enr) &&
			len(enr.RelatedFindingIDs) > 0 && enr.RelationKind.IsValid():
			enr.EpistemicTier = types.EpistemicStronglySupported
		default:
			enr.EpistemicTier = computeFindingEpistemicTierWithEnrichments(enr, nil, synth, out)
		}
		out[cid] = enr
	}

	sort.Strings(newlyIngested)
	return out, newlyIngested
}

type ingestedFindingMeta struct {
	canonicalID string
	roundScope  string
	alias       string
	rawID       string
	baseSynthID string
	disambigID  string
	synthID     string
	displayID   string
	totalForRaw int
	stage       int
	location    string
}

func resolveAdvisoryLinkFindingIDs(
	link types.AdvisoryFindingRelation,
	roundMeta []ingestedFindingMeta,
	out map[string]types.FindingEnrichment,
) []string {
	if len(link.FindingIDs) == 0 {
		return nil
	}
	var resolved []string
	seen := make(map[string]bool, len(link.FindingIDs))
	addCID := func(cid string) {
		if cid == "" || seen[cid] {
			return
		}
		seen[cid] = true
		resolved = append(resolved, cid)
	}

	for _, rawRef := range link.FindingIDs {
		ref := strings.TrimSpace(rawRef)
		if ref == "" {
			continue
		}

		// 1. Exact canonical finding ID match (roundMeta or existing enrichments).
		canonicalMatched := false
		for _, m := range roundMeta {
			if m.canonicalID == ref {
				addCID(m.canonicalID)
				canonicalMatched = true
				break
			}
		}
		if canonicalMatched {
			continue
		}
		if _, exists := out[ref]; exists {
			addCID(ref)
			continue
		}

		// 2. Exact match against DisplayID, SynthesizedID, or sequence-disambiguated ID.
		// When a reviewer repeated rawID (totalForRaw > 1), SynthesizedID and DisplayID
		// carry "#seq" (e.g. "claude:F-001#1" vs "claude:F-001#2"), so a bare "claude:F-001"
		// NEVER matches here. Require a unique match in roundMeta.
		var exactMatches []ingestedFindingMeta
		for _, m := range roundMeta {
			if m.displayID == ref ||
				m.synthID == ref ||
				m.disambigID == ref ||
				m.roundScope+":"+m.disambigID == ref {
				exactMatches = append(exactMatches, m)
			}
		}
		if len(exactMatches) == 1 {
			addCID(exactMatches[0].canonicalID)
			continue
		}
		if len(exactMatches) > 1 {
			continue
		}

		// 3. Legacy bare references (alias:rawID, rN:alias:rawID, or bare rawID without #seq):
		// ONLY resolve when the reference uniquely identifies a SINGLE non-disambiguated claim
		// across the round (totalForRaw == 1 and bareMatchCount == 1). Never fall back to
		// location proximity to disambiguate colliding siblings.
		var bareMatches []ingestedFindingMeta
		for _, m := range roundMeta {
			isBaseMatch := m.baseSynthID == ref ||
				m.roundScope+":"+m.baseSynthID == ref ||
				(m.rawID == ref && slices.Contains(link.Models, m.alias))
			if isBaseMatch {
				bareMatches = append(bareMatches, m)
			}
		}
		if len(bareMatches) != 1 || bareMatches[0].totalForRaw != 1 {
			continue
		}
		m := bareMatches[0]
		if link.Stage != 0 && m.stage != 0 && link.Stage != m.stage {
			continue
		}
		addCID(m.canonicalID)
	}

	return resolved
}

func sortedStringSetKeys(set map[string]struct{}) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func applyAdvisoryLinksToRoundFindings(
	links []types.AdvisoryFindingRelation,
	roundSet map[string]bool,
	roundMeta []ingestedFindingMeta,
	out map[string]types.FindingEnrichment,
) {
	related := make(map[string]map[string]struct{})
	conflicts := make(map[string]map[string]struct{})
	sawConflict := make(map[string]bool)
	sawDuplicate := make(map[string]bool)
	sawRefinement := make(map[string]bool)
	conflictCluster := make(map[string]string)
	relatedCluster := make(map[string]string)
	touched := make(map[string]bool)

	seedExisting := func(cid string) {
		if touched[cid] {
			return
		}
		touched[cid] = true
		if roundSet[cid] {
			return
		}
		prev := out[cid]
		if len(prev.RelatedFindingIDs) > 0 {
			related[cid] = make(map[string]struct{}, len(prev.RelatedFindingIDs))
			for _, id := range prev.RelatedFindingIDs {
				if trimmed := strings.TrimSpace(id); trimmed != "" && trimmed != cid {
					related[cid][trimmed] = struct{}{}
				}
			}
		}
		if len(prev.ConflictWithFindingIDs) > 0 {
			conflicts[cid] = make(map[string]struct{}, len(prev.ConflictWithFindingIDs))
			for _, id := range prev.ConflictWithFindingIDs {
				if trimmed := strings.TrimSpace(id); trimmed != "" && trimmed != cid {
					conflicts[cid][trimmed] = struct{}{}
				}
			}
		}
		switch prev.RelationKind {
		case types.RelationConflict:
			sawConflict[cid] = true
			if prev.ClusterID != "" {
				conflictCluster[cid] = prev.ClusterID
			}
		case types.RelationDuplicate:
			sawDuplicate[cid] = true
			if prev.ClusterID != "" {
				relatedCluster[cid] = prev.ClusterID
			}
		case types.RelationRefinement:
			sawRefinement[cid] = true
			if prev.ClusterID != "" {
				relatedCluster[cid] = prev.ClusterID
			}
		}
	}

	for _, link := range links {
		if link.RelationKind != types.RelationConflict &&
			link.RelationKind != types.RelationDuplicate &&
			link.RelationKind != types.RelationRefinement {
			continue
		}
		cids := resolveAdvisoryLinkFindingIDs(link, roundMeta, out)
		if len(cids) < 2 {
			continue
		}
		clusterID := strings.TrimSpace(link.ClusterID)
		for _, cid := range cids {
			if _, ok := out[cid]; !ok {
				continue
			}
			seedExisting(cid)
			for _, other := range cids {
				if other == cid {
					continue
				}
				if link.RelationKind == types.RelationConflict {
					if conflicts[cid] == nil {
						conflicts[cid] = make(map[string]struct{})
					}
					conflicts[cid][other] = struct{}{}
				} else {
					if related[cid] == nil {
						related[cid] = make(map[string]struct{})
					}
					related[cid][other] = struct{}{}
				}
			}
			switch link.RelationKind {
			case types.RelationConflict:
				sawConflict[cid] = true
				if clusterID != "" && conflictCluster[cid] == "" {
					conflictCluster[cid] = clusterID
				}
			case types.RelationDuplicate:
				sawDuplicate[cid] = true
				if clusterID != "" && relatedCluster[cid] == "" {
					relatedCluster[cid] = clusterID
				}
			case types.RelationRefinement:
				sawRefinement[cid] = true
				if clusterID != "" && relatedCluster[cid] == "" {
					relatedCluster[cid] = clusterID
				}
			}
		}
	}

	for cid := range touched {
		enr := out[cid]
		enr.RelatedFindingIDs = sortedStringSetKeys(related[cid])
		enr.ConflictWithFindingIDs = sortedStringSetKeys(conflicts[cid])
		switch {
		case sawConflict[cid]:
			enr.RelationKind = types.RelationConflict
		case sawDuplicate[cid]:
			enr.RelationKind = types.RelationDuplicate
		case sawRefinement[cid]:
			enr.RelationKind = types.RelationRefinement
		}
		switch {
		case sawConflict[cid] && conflictCluster[cid] != "":
			enr.ClusterID = conflictCluster[cid]
		case relatedCluster[cid] != "":
			enr.ClusterID = relatedCluster[cid]
		case conflictCluster[cid] != "":
			enr.ClusterID = conflictCluster[cid]
		}
		out[cid] = enr
	}
}

// ResolveFindingID resolves a canonical ID, DisplayID, SynthesizedID, or RawID to a unique
// CanonicalFindingID. Ambiguous matches return ErrAmbiguousFindingID with every matching
// CanonicalID and ClaimLocation in sorted order.
func ResolveFindingID(query string, enrichments map[string]types.FindingEnrichment) (string, error) {
	q := strings.TrimSpace(query)
	if q == "" {
		return "", fmt.Errorf("%w: empty finding ID", ErrFindingNotFound)
	}
	if _, ok := enrichments[q]; ok {
		return q, nil
	}

	type match struct {
		canonicalID string
		location    string
	}
	var matches []match
	for cid, enr := range enrichments {
		if enr.Lineage.CanonicalID == q ||
			enr.Lineage.DisplayID == q ||
			enr.Lineage.SynthesizedID == q ||
			enr.Lineage.RawID == q {
			matches = append(matches, match{
				canonicalID: cid,
				location:    enr.Lineage.ClaimLocation,
			})
		}
	}

	if len(matches) == 0 {
		return "", fmt.Errorf("%w: %q", ErrFindingNotFound, q)
	}
	if len(matches) == 1 {
		return matches[0].canonicalID, nil
	}

	sort.Slice(matches, func(i, j int) bool {
		return matches[i].canonicalID < matches[j].canonicalID
	})
	details := make([]string, len(matches))
	for i, m := range matches {
		details[i] = fmt.Sprintf("%s (location=%q)", m.canonicalID, m.location)
	}
	return "", fmt.Errorf("%w: %q matches %d findings: %s", ErrAmbiguousFindingID, q, len(matches), strings.Join(details, ", "))
}
