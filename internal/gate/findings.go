package gate

import (
	"fmt"
	"sort"
	"strings"

	"crossverify/internal/types"
)

// IsUnresolvedFindingStatus reports whether st represents an unresolved finding status
// (OPEN, DISPUTED, or REGRESSED).
func IsUnresolvedFindingStatus(st types.FindingStatus) bool {
	return st == types.StatusOpen || st == types.StatusDisputed || st == types.StatusRegressed
}

func isBlockingSeverity(sev types.Severity) bool {
	return sev == types.SeverityCritical || sev == types.SeverityHigh
}

func severityRank(s types.Severity) int {
	switch s {
	case types.SeverityCritical:
		return 4
	case types.SeverityHigh:
		return 3
	case types.SeverityMedium:
		return 2
	case types.SeverityLow:
		return 1
	default:
		return 0
	}
}

func findingStatusRank(st types.FindingStatus) int {
	switch st {
	case types.StatusRegressed:
		return 6
	case types.StatusOpen:
		return 5
	case types.StatusDisputed:
		return 4
	case types.StatusWithdrawn:
		return 2
	case types.StatusFixed:
		return 1
	default:
		// Unknown/empty status is treated more conservatively than FIXED/WITHDRAWN.
		return 3
	}
}

func compareStrings(a, b string) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func compareFindingsCanonical(a, b types.Finding) int {
	if c := compareStrings(strings.TrimSpace(a.ID), strings.TrimSpace(b.ID)); c != 0 {
		return c
	}
	// Worst status & worst severity first so canonical representative selection is order-independent.
	if sa, sb := findingStatusRank(a.Status), findingStatusRank(b.Status); sa != sb {
		if sa > sb {
			return -1
		}
		return 1
	}
	if ra, rb := severityRank(a.Severity), severityRank(b.Severity); ra != rb {
		if ra > rb {
			return -1
		}
		return 1
	}
	if a.Stage != b.Stage {
		if a.Stage < b.Stage {
			return -1
		}
		return 1
	}
	for _, pair := range [][2]string{
		{a.Location, b.Location},
		{a.OptionID, b.OptionID},
		{a.Summary, b.Summary},
		{a.Evidence, b.Evidence},
		{a.CounterexampleOrImpact, b.CounterexampleOrImpact},
		{a.WhyTestsMissedIt, b.WhyTestsMissedIt},
		{a.MinimalFix, b.MinimalFix},
		{a.ID, b.ID},
	} {
		if c := compareStrings(pair[0], pair[1]); c != 0 {
			return c
		}
	}
	return 0
}

func sortFindingsCanonical(fs []types.Finding) {
	sort.Slice(fs, func(i, j int) bool {
		return compareFindingsCanonical(fs[i], fs[j]) < 0
	})
}

func uniqueSortedOwners(fs []types.Finding) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		oid := strings.TrimSpace(f.OptionID)
		if !seen[oid] {
			seen[oid] = true
			out = append(out, oid)
		}
	}
	sort.Strings(out)
	return out
}

func mergeOptionOwners(a, b []string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, s := range a {
		t := strings.TrimSpace(s)
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	for _, s := range b {
		t := strings.TrimSpace(s)
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	sort.Strings(out)
	return out
}

type canonFindingEntry struct {
	finding     types.Finding
	owners      []string
	allLocs     []string
	hadConflict bool
	hadEmptyID  bool
}

type canonFindingsResult struct {
	ordered     []canonFindingEntry
	byID        map[string]int
	emptyIdx    int
	hasConflict bool
	notes       []string
}

func canonicalizeFindings(findings []types.Finding, scope string) canonFindingsResult {
	res := canonFindingsResult{
		byID:     map[string]int{},
		emptyIdx: -1,
	}
	if len(findings) == 0 {
		return res
	}

	var keyOrder []string
	grouped := map[string][]types.Finding{}
	for _, f := range findings {
		key := strings.TrimSpace(f.ID)
		if _, seen := grouped[key]; !seen {
			keyOrder = append(keyOrder, key)
		}
		grouped[key] = append(grouped[key], f)
	}

	for _, key := range keyOrder {
		group := grouped[key]
		if key == "" {
			res.emptyIdx = len(res.ordered)
			if len(group) == 1 {
				res.ordered = append(res.ordered, canonFindingEntry{
					finding:    group[0],
					owners:     uniqueSortedOwners(group),
					allLocs:    []string{group[0].Location},
					hadEmptyID: true,
				})
				continue
			}
			// Multiple empty-ID records collide on ID == "": fail closed conservatively.
			sorted := append([]types.Finding(nil), group...)
			sortFindingsCanonical(sorted)
			merged := sorted[0]
			merged.ID = ""
			worstSt := sorted[0].Status
			worstSev := sorted[0].Severity
			locSeen := map[string]bool{}
			var locs []string
			for _, e := range sorted {
				if findingStatusRank(e.Status) > findingStatusRank(worstSt) {
					worstSt = e.Status
				}
				if severityRank(e.Severity) > severityRank(worstSev) {
					worstSev = e.Severity
				}
				if !locSeen[e.Location] {
					locSeen[e.Location] = true
					locs = append(locs, e.Location)
				}
			}
			sort.Strings(locs)
			owners := uniqueSortedOwners(sorted)
			merged.Status = worstSt
			merged.Severity = worstSev
			if len(owners) > 1 {
				merged.OptionID = ""
			} else if len(owners) == 1 {
				merged.OptionID = owners[0]
			}
			res.hasConflict = true
			res.notes = append(res.notes, fmt.Sprintf("Rule 2: empty finding ID \"\" collision in %s (%d entries; retaining worst blocking status/severity)", scope, len(group)))
			res.ordered = append(res.ordered, canonFindingEntry{
				finding:     merged,
				owners:      owners,
				allLocs:     locs,
				hadConflict: true,
				hadEmptyID:  true,
			})
			continue
		}

		res.byID[key] = len(res.ordered)
		if len(group) == 1 {
			f := group[0]
			f.ID = key
			res.ordered = append(res.ordered, canonFindingEntry{
				finding: f,
				owners:  uniqueSortedOwners(group),
				allLocs: []string{f.Location},
			})
			continue
		}

		allExact := true
		for i := 1; i < len(group); i++ {
			if group[i] != group[0] {
				allExact = false
				break
			}
		}
		if allExact {
			f := group[0]
			f.ID = key
			res.ordered = append(res.ordered, canonFindingEntry{
				finding: f,
				owners:  uniqueSortedOwners(group),
				allLocs: []string{f.Location},
			})
			continue
		}

		// Conflicting duplicate non-empty Finding.ID: merge deterministically retaining worst
		// blocking Status/Severity and all conflicting OptionID owners.
		sorted := append([]types.Finding(nil), group...)
		sortFindingsCanonical(sorted)
		merged := sorted[0]
		merged.ID = key
		worstSt := sorted[0].Status
		worstSev := sorted[0].Severity
		locSeen := map[string]bool{}
		var locs []string
		for _, e := range sorted {
			if findingStatusRank(e.Status) > findingStatusRank(worstSt) {
				worstSt = e.Status
			}
			if severityRank(e.Severity) > severityRank(worstSev) {
				worstSev = e.Severity
			}
			if !locSeen[e.Location] {
				locSeen[e.Location] = true
				locs = append(locs, e.Location)
			}
		}
		sort.Strings(locs)
		owners := uniqueSortedOwners(sorted)
		merged.Status = worstSt
		merged.Severity = worstSev
		if len(owners) > 1 {
			merged.OptionID = ""
		} else if len(owners) == 1 {
			merged.OptionID = owners[0]
		}
		res.hasConflict = true
		res.notes = append(res.notes, fmt.Sprintf("Rule 2: conflicting duplicate finding ID %q in %s (retaining worst blocking status/severity)", key, scope))
		res.ordered = append(res.ordered, canonFindingEntry{
			finding:     merged,
			owners:      owners,
			allLocs:     locs,
			hadConflict: true,
		})
	}

	sort.Strings(res.notes)
	return res
}

// RestoreUnresolvedPriorFindings canonically merges duplicates in cur and prior,
// restores all unresolved prior findings (preserving prior Location/OptionID and worst
// blocking Status/Severity on conflicting duplicates), appends omitted unresolved prior
// findings sorted canonically by ID, and returns deterministic conflict notes without
// mutating caller input slices.
func RestoreUnresolvedPriorFindings(cur []types.Finding, prior []types.Finding) ([]types.Finding, []string) {
	curCanon := canonicalizeFindings(cur, "current findings")
	priorCanon := canonicalizeFindings(prior, "prior findings")

	out := make([]types.Finding, len(curCanon.ordered))
	for i, ce := range curCanon.ordered {
		out[i] = ce.finding
	}

	var omitted []types.Finding
	for _, pe := range priorCanon.ordered {
		prev := pe.finding
		if prev.Status == types.StatusFixed || prev.Status == types.StatusWithdrawn {
			continue
		}
		curIdx := -1
		if pe.hadEmptyID {
			curIdx = curCanon.emptyIdx
		} else if idx, ok := curCanon.byID[prev.ID]; ok {
			curIdx = idx
		}
		if curIdx >= 0 {
			if curCanon.ordered[curIdx].hadConflict {
				if findingStatusRank(prev.Status) > findingStatusRank(out[curIdx].Status) {
					out[curIdx].Status = prev.Status
				}
				if severityRank(prev.Severity) > severityRank(out[curIdx].Severity) {
					out[curIdx].Severity = prev.Severity
				}
				out[curIdx].Location = prev.Location
				out[curIdx].OptionID = prev.OptionID
			} else {
				out[curIdx].Status = prev.Status
				out[curIdx].Severity = prev.Severity
				out[curIdx].Location = prev.Location
				out[curIdx].OptionID = prev.OptionID
			}
		} else {
			omitted = append(omitted, prev)
		}
	}
	if len(omitted) > 0 {
		sortFindingsCanonical(omitted)
		out = append(out, omitted...)
	}

	noteSet := map[string]bool{}
	var notes []string
	for _, n := range curCanon.notes {
		if !noteSet[n] {
			noteSet[n] = true
			notes = append(notes, n)
		}
	}
	for _, n := range priorCanon.notes {
		if !noteSet[n] {
			noteSet[n] = true
			notes = append(notes, n)
		}
	}
	sort.Strings(notes)
	return out, notes
}

type findingEvalResult struct {
	needsRetry       bool
	unverifiedIDs    []string
	hasConflict      bool
	optionOwnersByID map[string][]string
	notes            []string
}

// evaluateFindingTransitions enforces Rule 1 evidence & anti-sycophancy checks on
// re-verification rounds, plus duplicate/empty Finding.ID deduplication and conflict
// detection on both res.Findings and in.PriorFindings.
func evaluateFindingTransitions(in EvalInput, res *types.RoundResult, evs []types.FileEvidence, facts PathFactsView) findingEvalResult {
	if res == nil {
		return findingEvalResult{}
	}

	curCanon := canonicalizeFindings(res.Findings, "current findings")
	priorCanon := canonicalizeFindings(in.PriorFindings, "prior findings")

	outFindings := make([]types.Finding, len(curCanon.ordered))
	optionOwnersByID := make(map[string][]string, len(curCanon.ordered)+len(priorCanon.ordered))
	for i, ce := range curCanon.ordered {
		outFindings[i] = ce.finding
		key := strings.TrimSpace(ce.finding.ID)
		optionOwnersByID[key] = mergeOptionOwners(optionOwnersByID[key], ce.owners)
	}
	res.Findings = outFindings

	hasConflict := curCanon.hasConflict || priorCanon.hasConflict
	noteSet := map[string]bool{}
	var conflictNotes []string
	addConflictNote := func(n string) {
		if n != "" && !noteSet[n] {
			noteSet[n] = true
			conflictNotes = append(conflictNotes, n)
		}
	}
	for _, n := range curCanon.notes {
		addConflictNote(n)
	}
	for _, n := range priorCanon.notes {
		addConflictNote(n)
	}

	if len(priorCanon.ordered) == 0 {
		sort.Strings(conflictNotes)
		return findingEvalResult{
			hasConflict:      hasConflict,
			optionOwnersByID: optionOwnersByID,
			notes:            conflictNotes,
		}
	}

	auditType := in.AuditType
	if auditType == "" {
		auditType = types.AuditCodeDelivery
	}
	hasWorkspaceRoot := strings.TrimSpace(in.WorkspaceRoot) != ""
	if facts == nil {
		facts = emptyPathFactsView{hasWorkspaceRoot: hasWorkspaceRoot}
	}

	unverifiedSet := map[string]bool{}
	var unverified []string
	markUnverified := func(id string) {
		if !unverifiedSet[id] {
			unverifiedSet[id] = true
			unverified = append(unverified, id)
		}
	}

	allRequiredDiskInspected := func() bool {
		if len(in.RequiredInspectPaths) == 0 {
			return false
		}
		for _, rp := range in.RequiredInspectPaths {
			rel, missing, okPath := facts.ResolveWorkspacePath(rp, false)
			if !okPath || !evidenceMatchesParsedLoc(evs, parsedLoc{file: rel, missingOnDisk: missing}) {
				return false
			}
		}
		return true
	}

	checkLocEvidence := func(loc string, requireInlineChange bool, allowDiskFallbackForInline bool) bool {
		pl, ok := parseLocationWithFacts(loc, facts, hasWorkspaceRoot)
		if !ok {
			return false
		}
		if pl.isInline {
			if in.InlineRev != nil {
				if requireInlineChange {
					return in.InlineRev.Changed
				}
				return true
			}
			if auditType == types.AuditCodeDelivery {
				// In code_delivery without inline text, a finding anchored to `inline:...`
				// (e.g. `inline: Trusted Harness Context`) may close or downgrade when fresh
				// host_command_outputs or workspace inspection evidence is present this round,
				// rather than requiring every RequiredInspectPaths file on disk.
				if allowDiskFallbackForInline {
					hasValidHostEv := false
					for _, hco := range in.HostCommandOutputs {
						if hasValidHostCommandRecord(hco) {
							hasValidHostEv = true
							break
						}
					}
					return hasValidHostEv || len(evs) > 0
				}
				return false
			}
			// In pure-disk non-code audits (design_or_plan / general_artifact / option_selection)
			// with declared RequiredInspectPaths, verify all explicit disk artifacts were inspected.
			if allowDiskFallbackForInline && len(in.RequiredInspectPaths) > 0 {
				return allRequiredDiskInspected()
			}
			if requireInlineChange {
				return false
			}
			return true
		}
		return evidenceMatchesParsedLoc(evs, pl)
	}

	var omitted []types.Finding
	for _, pe := range priorCanon.ordered {
		prev := pe.finding
		key := strings.TrimSpace(prev.ID)
		optionOwnersByID[key] = mergeOptionOwners(optionOwnersByID[key], pe.owners)

		wasOpenish := prev.Status != types.StatusFixed && prev.Status != types.StatusWithdrawn
		if !wasOpenish {
			continue
		}

		idx := -1
		if pe.hadEmptyID {
			idx = curCanon.emptyIdx
		} else if foundIdx, present := curCanon.byID[key]; present {
			idx = foundIdx
		}
		if idx < 0 {
			// Model silently omitted an unresolved prior finding; collect for canonical sorted restoration.
			markUnverified(prev.ID)
			omitted = append(omitted, prev)
			continue
		}

		cur := res.Findings[idx]
		curEntry := curCanon.ordered[idx]

		// If current findings had conflicting duplicates on this ID, prevent ANY weakening,
		// relocation, or ownership change of the verified prior finding!
		if curEntry.hadConflict {
			if findingStatusRank(prev.Status) > findingStatusRank(res.Findings[idx].Status) {
				res.Findings[idx].Status = prev.Status
			}
			if severityRank(prev.Severity) > severityRank(res.Findings[idx].Severity) {
				res.Findings[idx].Severity = prev.Severity
			}
			res.Findings[idx].Location = prev.Location
			res.Findings[idx].OptionID = prev.OptionID
			continue
		}

		isClosure := cur.Status == types.StatusFixed || cur.Status == types.StatusWithdrawn
		isDowngrade := isBlockingSeverity(prev.Severity) && !isBlockingSeverity(cur.Severity)
		isOwnerChange := strings.TrimSpace(cur.OptionID) != strings.TrimSpace(prev.OptionID)

		prevTrim := strings.TrimSpace(prev.Location)
		curTrim := strings.TrimSpace(cur.Location)
		prevLoc, prevLocOK := parseLocationWithFacts(prev.Location, facts, hasWorkspaceRoot)
		curLoc, curLocOK := parseLocationWithFacts(cur.Location, facts, hasWorkspaceRoot)
		isLocationErase := prevTrim != "" && curTrim == ""
		isLocationAssign := prevTrim == "" && curTrim != ""
		isRelocation := isLocationAssign || (prevTrim != "" &&
			(isLocationErase || !prevLocOK || !curLocOK ||
				prevLoc.isInline != curLoc.isInline ||
				prevLoc.file != curLoc.file ||
				prevLoc.startLine != curLoc.startLine ||
				prevLoc.endLine != curLoc.endLine))

		if !isClosure && !isDowngrade && !isRelocation && !isOwnerChange {
			continue
		}

		// Inline WITHDRAWN without downgrade/relocation/owner change may pass on rebuttal alone;
		// inline FIXED, blocking downgrade, relocation, or ownership change requires InlineRev.Changed.
		requireInlineChange := cur.Status == types.StatusFixed || isDowngrade || isRelocation || isOwnerChange

		allowDiskFallback := auditType != types.AuditCodeDelivery || (prevLocOK && prevLoc.isInline)
		verified := true
		if isLocationErase {
			// Never allow erasing a populated finding location into an empty string.
			verified = false
		} else if prevTrim == "" {
			// An open finding with an empty prior location cannot be closed/downgraded/reassigned
			// by assigning an unverified inline label; code_delivery requires real working-tree evidence,
			// and non-code inline closures require InlineRev.Changed.
			if curTrim != "" {
				if curLocOK && curLoc.isInline {
					verified = auditType != types.AuditCodeDelivery && ((in.InlineRev != nil && in.InlineRev.Changed) || (in.InlineRev == nil && allRequiredDiskInspected()))
				} else {
					verified = checkLocEvidence(cur.Location, true, allowDiskFallback)
				}
			} else {
				verified = auditType != types.AuditCodeDelivery && in.InlineRev != nil && in.InlineRev.Changed
			}
		} else {
			if !checkLocEvidence(prev.Location, requireInlineChange, allowDiskFallback) {
				verified = false
			}
			// If prior finding itself had multiple conflicting locations, require all of them verified.
			if verified && pe.hadConflict {
				for _, pLoc := range pe.allLocs {
					if !checkLocEvidence(pLoc, requireInlineChange, allowDiskFallback) {
						verified = false
						break
					}
				}
			}
			if verified && (isRelocation || cur.Location != prev.Location) && !checkLocEvidence(cur.Location, requireInlineChange, allowDiskFallback) {
				verified = false
			}
		}
		if !verified {
			markUnverified(prev.ID)
			// Single atomic rollback of all gate-relevant fields so exhausted retries
			// can never persist a weakened baseline into LatestResult.
			res.Findings[idx].Status = prev.Status
			res.Findings[idx].Severity = prev.Severity
			res.Findings[idx].Location = prev.Location
			res.Findings[idx].OptionID = prev.OptionID
		}
	}

	if len(omitted) > 0 {
		sortFindingsCanonical(omitted)
		res.Findings = append(res.Findings, omitted...)
	}

	sort.Strings(unverified)
	sort.Strings(conflictNotes)
	notes := append([]string{}, conflictNotes...)
	if len(unverified) > 0 {
		notes = append(notes, fmt.Sprintf("Rule 1: finding(s) %v had unverified closure/downgrade/relocation/ownership change without fresh working-tree evidence or changed inline artifact hash (reverted to prior baseline)", unverified))
	}
	return findingEvalResult{
		needsRetry:       len(unverified) > 0,
		unverifiedIDs:    unverified,
		hasConflict:      hasConflict,
		optionOwnersByID: optionOwnersByID,
		notes:            notes,
	}
}
