package gate

import (
	"fmt"
	"sort"
	"strconv"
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

type findingClaimKey struct {
	loc string
	opt string
}

func makeFindingClaimKey(f types.Finding) findingClaimKey {
	loc := f.Location
	if strings.TrimSpace(loc) == "" {
		loc = ""
	}
	return findingClaimKey{
		loc: loc,
		opt: strings.TrimSpace(f.OptionID),
	}
}

func compareClaimKeys(a, b findingClaimKey) int {
	if c := compareStrings(a.loc, b.loc); c != 0 {
		return c
	}
	return compareStrings(a.opt, b.opt)
}

func parseConflictClaimID(id string) (string, bool) {
	trimmed := strings.TrimSpace(id)
	idx := strings.LastIndex(trimmed, "#conflict-")
	if idx <= 0 {
		return "", false
	}
	suffix := trimmed[idx+len("#conflict-"):]
	if suffix == "" {
		return "", false
	}
	for i := 0; i < len(suffix); i++ {
		if suffix[i] < '0' || suffix[i] > '9' {
			return "", false
		}
	}
	n, err := strconv.Atoi(suffix)
	if err != nil || n <= 0 || strconv.Itoa(n) != suffix {
		return "", false
	}
	return trimmed[:idx], true
}

func formatConflictClaimSummary(baseID string, f types.Finding) string {
	prefix := fmt.Sprintf("Conflicting claim from duplicate finding %s", baseID)
	sum := strings.TrimSpace(f.Summary)
	if sum == "" {
		return fmt.Sprintf("%s (location=%q option_id=%q)", prefix, f.Location, f.OptionID)
	}
	if strings.HasPrefix(sum, prefix) {
		return sum
	}
	return fmt.Sprintf("%s: %s", prefix, sum)
}

type canonFindingEntry struct {
	finding     types.Finding
	owners      []string
	allLocs     []string
	claims      []types.Finding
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
	sort.Strings(keyOrder)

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
		// blocking Status/Severity (never allowing closed/withdrawn to mask conflicts) and
		// capturing every distinct (Location, OptionID) claim so none can be silently dropped.
		sorted := append([]types.Finding(nil), group...)
		sortFindingsCanonical(sorted)
		worstSt := sorted[0].Status
		worstSev := sorted[0].Severity
		locSeen := map[string]bool{}
		var locs []string
		claimByKey := map[findingClaimKey]types.Finding{}
		var claimKeys []findingClaimKey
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
			ck := makeFindingClaimKey(e)
			if _, seen := claimByKey[ck]; !seen {
				rep := e
				rep.ID = key
				rep.Location = ck.loc
				rep.OptionID = ck.opt
				claimByKey[ck] = rep
				claimKeys = append(claimKeys, ck)
			}
		}
		if !IsUnresolvedFindingStatus(worstSt) {
			worstSt = types.StatusOpen
		}
		sort.Strings(locs)
		owners := uniqueSortedOwners(sorted)

		primaryKey := makeFindingClaimKey(sorted[0])
		primary := claimByKey[primaryKey]
		primary.Status = worstSt
		primary.Severity = worstSev

		var extraKeys []findingClaimKey
		for _, ck := range claimKeys {
			if ck != primaryKey {
				extraKeys = append(extraKeys, ck)
			}
		}
		sort.Slice(extraKeys, func(i, j int) bool {
			return compareClaimKeys(extraKeys[i], extraKeys[j]) < 0
		})
		claims := make([]types.Finding, 0, 1+len(extraKeys))
		claims = append(claims, primary)
		for _, ck := range extraKeys {
			c := claimByKey[ck]
			c.Status = worstSt
			c.Severity = worstSev
			claims = append(claims, c)
		}

		res.hasConflict = true
		res.notes = append(res.notes, fmt.Sprintf("Rule 2: conflicting duplicate finding ID %q in %s (retaining worst blocking status/severity)", key, scope))
		res.ordered = append(res.ordered, canonFindingEntry{
			finding:     primary,
			owners:      owners,
			allLocs:     locs,
			claims:      claims,
			hadConflict: true,
		})
	}

	sort.Strings(res.notes)
	return res
}

type priorClaimLookup struct {
	baseID string
	loc    string
	opt    string
}

type conflictResolution struct {
	out                []types.Finding
	outIdxByID         map[string]int
	outEmptyIdx        int
	conflictPinnedByID map[string]bool
	omittedPinned      []types.Finding
}

func mergeConflictContributions(id string, contribs []types.Finding, priorEntry *types.Finding) types.Finding {
	sorted := append([]types.Finding(nil), contribs...)
	sortFindingsCanonical(sorted)

	merged := sorted[0]
	worstSt := sorted[0].Status
	worstSev := sorted[0].Severity
	for _, c := range sorted[1:] {
		if findingStatusRank(c.Status) > findingStatusRank(worstSt) {
			worstSt = c.Status
		}
		if severityRank(c.Severity) > severityRank(worstSev) {
			worstSev = c.Severity
		}
	}
	if priorEntry != nil {
		if findingStatusRank(priorEntry.Status) > findingStatusRank(worstSt) {
			worstSt = priorEntry.Status
		}
		if severityRank(priorEntry.Severity) > severityRank(worstSev) {
			worstSev = priorEntry.Severity
		}
		pck := makeFindingClaimKey(*priorEntry)
		merged.Location = pck.loc
		merged.OptionID = pck.opt
	} else {
		mck := makeFindingClaimKey(merged)
		merged.Location = mck.loc
		merged.OptionID = mck.opt
	}
	if !IsUnresolvedFindingStatus(worstSt) {
		worstSt = types.StatusOpen
	}
	merged.ID = id
	merged.Status = worstSt
	merged.Severity = worstSev
	return merged
}

func allocNextConflictClaimID(baseID string, nextSuffix *int, usedIDs map[string]bool) string {
	for {
		cand := fmt.Sprintf("%s#conflict-%d", baseID, *nextSuffix)
		*nextSuffix++
		if !usedIDs[cand] {
			usedIDs[cand] = true
			return cand
		}
	}
}

func preservedClaimKeyForPinnedID(id string, priorCanon canonFindingsResult, conflictContribs map[string][]types.Finding) (findingClaimKey, bool) {
	if pIdx, pHas := priorCanon.byID[id]; pHas {
		return makeFindingClaimKey(priorCanon.ordered[pIdx].finding), true
	}
	if existing := conflictContribs[id]; len(existing) > 0 {
		return makeFindingClaimKey(existing[0]), true
	}
	return findingClaimKey{}, false
}

// resolveConflictClaims materializes every distinct (Location, OptionID) claim from
// conflicting duplicate non-empty Finding.ID groups across curCanon and priorCanon into
// explicit persisted findings, anchoring primary findings to verified prior (Location, OptionID)
// when present and assigning deterministic, collision-free <ID>#conflict-<n> IDs (reusing
// stable prior claim IDs when matching baseID + (Location, OptionID) already exist). All
// contributions targeting the same final ID are accumulated and merged deterministically
// before emitting the final ledger, independent of input group ordering.
func resolveConflictClaims(curCanon, priorCanon canonFindingsResult) conflictResolution {
	usedIDs := make(map[string]bool, len(curCanon.byID)+len(priorCanon.byID))
	for id := range curCanon.byID {
		usedIDs[id] = true
	}
	for id := range priorCanon.byID {
		usedIDs[id] = true
	}

	priorClaimIDs := map[priorClaimLookup]string{}
	sortedPrior := make([]types.Finding, 0, len(priorCanon.ordered))
	for _, pe := range priorCanon.ordered {
		if !pe.hadEmptyID {
			sortedPrior = append(sortedPrior, pe.finding)
		}
	}
	sortFindingsCanonical(sortedPrior)
	for _, pf := range sortedPrior {
		if baseID, ok := parseConflictClaimID(pf.ID); ok {
			ck := makeFindingClaimKey(pf)
			lk := priorClaimLookup{baseID: baseID, loc: ck.loc, opt: ck.opt}
			if _, exists := priorClaimIDs[lk]; !exists {
				priorClaimIDs[lk] = pf.ID
			}
		}
	}

	conflictBaseSet := map[string]bool{}
	var conflictBaseIDs []string
	for _, ce := range curCanon.ordered {
		if ce.hadConflict && !ce.hadEmptyID && !conflictBaseSet[ce.finding.ID] {
			conflictBaseSet[ce.finding.ID] = true
			conflictBaseIDs = append(conflictBaseIDs, ce.finding.ID)
		}
	}
	for _, pe := range priorCanon.ordered {
		if pe.hadConflict && !pe.hadEmptyID && !conflictBaseSet[pe.finding.ID] {
			conflictBaseSet[pe.finding.ID] = true
			conflictBaseIDs = append(conflictBaseIDs, pe.finding.ID)
		}
	}
	sort.Strings(conflictBaseIDs)

	conflictContribs := map[string][]types.Finding{}
	conflictPinnedByID := map[string]bool{}
	reusedConsumed := map[string]bool{}
	inOutID := make(map[string]bool, len(curCanon.ordered))
	for _, ce := range curCanon.ordered {
		if !ce.hadEmptyID {
			inOutID[ce.finding.ID] = true
		}
	}

	for _, baseID := range conflictBaseIDs {
		curIdx, hasCur := curCanon.byID[baseID]
		priorIdx, hasPrior := priorCanon.byID[baseID]

		var groupSources []types.Finding
		if hasPrior {
			pe := priorCanon.ordered[priorIdx]
			if len(pe.claims) > 0 {
				groupSources = append(groupSources, pe.claims...)
			} else {
				groupSources = append(groupSources, pe.finding)
			}
		}
		if hasCur {
			ce := curCanon.ordered[curIdx]
			if len(ce.claims) > 0 {
				groupSources = append(groupSources, ce.claims...)
			} else {
				groupSources = append(groupSources, ce.finding)
			}
		}

		worstSt := groupSources[0].Status
		worstSev := groupSources[0].Severity
		for _, gs := range groupSources[1:] {
			if findingStatusRank(gs.Status) > findingStatusRank(worstSt) {
				worstSt = gs.Status
			}
			if severityRank(gs.Severity) > severityRank(worstSev) {
				worstSev = gs.Severity
			}
		}
		if !IsUnresolvedFindingStatus(worstSt) {
			worstSt = types.StatusOpen
		}

		var primaryKey findingClaimKey
		var primary types.Finding
		if hasPrior {
			primary = priorCanon.ordered[priorIdx].finding
			primaryKey = makeFindingClaimKey(primary)
		} else {
			primary = curCanon.ordered[curIdx].finding
			primaryKey = makeFindingClaimKey(primary)
		}
		primary.ID = baseID
		primary.Location = primaryKey.loc
		primary.OptionID = primaryKey.opt
		primary.Status = worstSt
		primary.Severity = worstSev

		extraByKey := map[findingClaimKey]types.Finding{}
		var extraKeys []findingClaimKey
		for _, gs := range groupSources {
			ck := makeFindingClaimKey(gs)
			if ck == primaryKey {
				continue
			}
			if _, exists := extraByKey[ck]; !exists {
				rep := gs
				rep.ID = baseID
				rep.Location = ck.loc
				rep.OptionID = ck.opt
				rep.Status = worstSt
				rep.Severity = worstSev
				extraByKey[ck] = rep
				extraKeys = append(extraKeys, ck)
			}
		}
		sort.Slice(extraKeys, func(i, j int) bool {
			return compareClaimKeys(extraKeys[i], extraKeys[j]) < 0
		})

		extraClaims := make([]types.Finding, len(extraKeys))
		assigned := make([]bool, len(extraKeys))
		for i, ck := range extraKeys {
			c := extraByKey[ck]
			lk := priorClaimLookup{baseID: baseID, loc: ck.loc, opt: ck.opt}
			if reusedID, ok := priorClaimIDs[lk]; ok && !reusedConsumed[reusedID] {
				reusedConsumed[reusedID] = true
				c.ID = reusedID
				assigned[i] = true
			}
			extraClaims[i] = c
		}
		nextSuffix := 1
		for i := range extraClaims {
			if assigned[i] {
				continue
			}
			extraClaims[i].ID = allocNextConflictClaimID(baseID, &nextSuffix, usedIDs)
		}
		for i := range extraClaims {
			extraClaims[i].Summary = formatConflictClaimSummary(baseID, extraClaims[i])
		}

		conflictPinnedByID[baseID] = true
		conflictContribs[baseID] = append(conflictContribs[baseID], primary)

		for _, c := range extraClaims {
			conflictPinnedByID[c.ID] = true
			conflictContribs[c.ID] = append(conflictContribs[c.ID], c)
			if hasCur {
				inOutID[c.ID] = true
			}
		}
	}

	// curCanon.ordered is sorted canonically by Finding.ID so any relocated singleton ID
	// allocation below is independent of input slice permutation.
	out := make([]types.Finding, 0, len(curCanon.ordered)+len(conflictPinnedByID))
	for _, ce := range curCanon.ordered {
		if ce.hadEmptyID {
			out = append(out, ce.finding)
			continue
		}
		id := ce.finding.ID
		if conflictPinnedByID[id] {
			if !ce.hadConflict {
				ck := makeFindingClaimKey(ce.finding)
				preservedKey, hasPreserved := preservedClaimKeyForPinnedID(id, priorCanon, conflictContribs)
				if !hasPreserved || ck == preservedKey {
					conflictContribs[id] = append(conflictContribs[id], ce.finding)
				} else if !conflictBaseSet[id] {
					// Singleton under a reused pinned ID at a distinct (Location, OptionID):
					// materialize it as its own deterministic claim rather than forcing it back
					// onto the pinned binding and dropping the new claim.
					lk := priorClaimLookup{baseID: id, loc: ck.loc, opt: ck.opt}
					newID := ""
					if reusedID, ok := priorClaimIDs[lk]; ok && !reusedConsumed[reusedID] {
						reusedConsumed[reusedID] = true
						usedIDs[reusedID] = true
						newID = reusedID
					} else if ok && conflictPinnedByID[reusedID] {
						if rKey, rHas := preservedClaimKeyForPinnedID(reusedID, priorCanon, conflictContribs); rHas && rKey == ck {
							newID = reusedID
						}
					}
					if newID == "" {
						nextSuffix := 1
						newID = allocNextConflictClaimID(id, &nextSuffix, usedIDs)
					}
					relocated := ce.finding
					relocated.ID = newID
					relocated.Location = ck.loc
					relocated.OptionID = ck.opt
					if !IsUnresolvedFindingStatus(relocated.Status) {
						relocated.Status = types.StatusOpen
					}
					relocated.Summary = formatConflictClaimSummary(id, relocated)

					conflictPinnedByID[newID] = true
					inOutID[newID] = true
					conflictContribs[newID] = append(conflictContribs[newID], relocated)
				}
			}
			continue
		}
		out = append(out, ce.finding)
	}

	pinnedIDs := make([]string, 0, len(conflictPinnedByID))
	for id := range conflictPinnedByID {
		pinnedIDs = append(pinnedIDs, id)
	}
	sort.Strings(pinnedIDs)

	var omittedPinned []types.Finding
	for _, id := range pinnedIDs {
		var priorPtr *types.Finding
		if pIdx, pHas := priorCanon.byID[id]; pHas {
			p := priorCanon.ordered[pIdx].finding
			priorPtr = &p
		}
		merged := mergeConflictContributions(id, conflictContribs[id], priorPtr)
		if inOutID[id] {
			out = append(out, merged)
		} else {
			omittedPinned = append(omittedPinned, merged)
		}
	}

	sortFindingsCanonical(out)
	sortFindingsCanonical(omittedPinned)

	outIdxByID := make(map[string]int, len(out))
	outEmptyIdx := -1
	for i, f := range out {
		key := strings.TrimSpace(f.ID)
		if key == "" {
			outEmptyIdx = i
		} else {
			outIdxByID[key] = i
		}
	}

	return conflictResolution{
		out:                out,
		outIdxByID:         outIdxByID,
		outEmptyIdx:        outEmptyIdx,
		conflictPinnedByID: conflictPinnedByID,
		omittedPinned:      omittedPinned,
	}
}

func appendOmittedUnique(omitted *[]types.Finding, seen map[string]bool, f types.Finding) {
	id := strings.TrimSpace(f.ID)
	if id != "" {
		if seen[id] {
			return
		}
		seen[id] = true
	}
	*omitted = append(*omitted, f)
}

// RestoreUnresolvedPriorFindings canonically merges duplicates in cur and prior,
// restores all unresolved prior findings (preserving prior Location/OptionID, worst
// blocking Status/Severity, and all distinct conflicting (Location, OptionID) claims),
// appends omitted unresolved prior findings sorted canonically by ID, and returns
// deterministic conflict notes without mutating caller input slices.
func RestoreUnresolvedPriorFindings(cur []types.Finding, prior []types.Finding) ([]types.Finding, []string) {
	curCanon := canonicalizeFindings(cur, "current findings")
	priorCanon := canonicalizeFindings(prior, "prior findings")

	cr := resolveConflictClaims(curCanon, priorCanon)
	out := cr.out

	var omitted []types.Finding
	seenOmitted := map[string]bool{}
	for _, op := range cr.omittedPinned {
		appendOmittedUnique(&omitted, seenOmitted, op)
	}
	for _, pe := range priorCanon.ordered {
		prev := pe.finding
		if !pe.hadEmptyID && cr.conflictPinnedByID[prev.ID] {
			continue
		}
		if prev.Status == types.StatusFixed || prev.Status == types.StatusWithdrawn {
			continue
		}
		curIdx := -1
		if pe.hadEmptyID {
			curIdx = cr.outEmptyIdx
		} else if idx, ok := cr.outIdxByID[prev.ID]; ok {
			curIdx = idx
		}
		if curIdx >= 0 {
			if curCanon.ordered[curCanon.emptyIdxSafe(pe.hadEmptyID, prev.ID)].hadConflict {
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
			appendOmittedUnique(&omitted, seenOmitted, prev)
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

func (r canonFindingsResult) emptyIdxSafe(hadEmptyID bool, id string) int {
	if hadEmptyID {
		return r.emptyIdx
	}
	if idx, ok := r.byID[id]; ok {
		return idx
	}
	return -1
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

	cr := resolveConflictClaims(curCanon, priorCanon)
	res.Findings = cr.out

	optionOwnersByID := make(map[string][]string, len(res.Findings)+len(priorCanon.ordered))
	for _, f := range res.Findings {
		key := strings.TrimSpace(f.ID)
		if key == "" && curCanon.emptyIdx >= 0 {
			optionOwnersByID[""] = mergeOptionOwners(optionOwnersByID[""], curCanon.ordered[curCanon.emptyIdx].owners)
		} else {
			optionOwnersByID[key] = mergeOptionOwners(optionOwnersByID[key], []string{f.OptionID})
		}
	}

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
	seenOmitted := map[string]bool{}
	for _, op := range cr.omittedPinned {
		appendOmittedUnique(&omitted, seenOmitted, op)
		if key := strings.TrimSpace(op.ID); key != "" {
			optionOwnersByID[key] = mergeOptionOwners(optionOwnersByID[key], []string{op.OptionID})
		}
	}
	for _, pe := range priorCanon.ordered {
		prev := pe.finding
		key := strings.TrimSpace(prev.ID)
		if key == "" {
			optionOwnersByID[""] = mergeOptionOwners(optionOwnersByID[""], pe.owners)
		} else if !cr.conflictPinnedByID[key] {
			optionOwnersByID[key] = mergeOptionOwners(optionOwnersByID[key], pe.owners)
		}

		if !pe.hadEmptyID && cr.conflictPinnedByID[key] {
			if _, inOut := cr.outIdxByID[key]; !inOut {
				markUnverified(prev.ID)
			}
			continue
		}

		wasOpenish := prev.Status != types.StatusFixed && prev.Status != types.StatusWithdrawn
		if !wasOpenish {
			continue
		}

		idx := -1
		if pe.hadEmptyID {
			idx = cr.outEmptyIdx
		} else if foundIdx, present := cr.outIdxByID[key]; present {
			idx = foundIdx
		}
		if idx < 0 {
			// Model silently omitted an unresolved prior finding; collect for canonical sorted restoration.
			markUnverified(prev.ID)
			appendOmittedUnique(&omitted, seenOmitted, prev)
			continue
		}

		cur := res.Findings[idx]
		curCanonIdx := curCanon.emptyIdxSafe(pe.hadEmptyID, key)

		// If current findings had conflicting duplicates on this ID, prevent ANY weakening,
		// relocation, or ownership change of the verified prior finding!
		if curCanonIdx >= 0 && curCanon.ordered[curCanonIdx].hadConflict {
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
