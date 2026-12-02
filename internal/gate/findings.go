package gate

import (
	"fmt"
	"sort"
	"strings"

	"crossverify/internal/types"
)

// IsReservedOptionID reports whether id is a reserved option_selection sentinel
// that cannot be used as a candidate option ID or recommended for PASS (F-010).
func IsReservedOptionID(id string) bool {
	t := strings.TrimSpace(id)
	return strings.EqualFold(t, "NONE") || strings.EqualFold(t, "ALTERNATIVE")
}

func isBlockingSeverity(sev types.Severity) bool {
	return sev == types.SeverityCritical || sev == types.SeverityHigh
}

func isBlockingFindingStatus(st types.FindingStatus) bool {
	return st == types.StatusOpen || st == types.StatusDisputed || st == types.StatusRegressed
}

type findingEvalResult struct {
	needsRetry    bool
	unverifiedIDs []string
	notes         []string
}

// evaluateFindingTransitions enforces Rule 1 evidence & anti-sycophancy checks on
// re-verification rounds, performing atomic rollback of unverified closures, blocking
// downgrades, location relocations, or option_id ownership changes.
func evaluateFindingTransitions(in EvalInput, res *types.RoundResult, evs []types.FileEvidence, facts PathFactsView) findingEvalResult {
	if len(in.PriorFindings) == 0 || res == nil {
		return findingEvalResult{}
	}
	auditType := in.AuditType
	if auditType == "" {
		auditType = types.AuditCodeDelivery
	}
	hasWorkspaceRoot := strings.TrimSpace(in.WorkspaceRoot) != ""
	if facts == nil {
		facts = emptyPathFactsView{hasWorkspaceRoot: hasWorkspaceRoot}
	}

	curIdxMap := map[string]int{}
	for i, cf := range res.Findings {
		curIdxMap[cf.ID] = i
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

	for _, prev := range in.PriorFindings {
		wasOpenish := prev.Status != types.StatusFixed && prev.Status != types.StatusWithdrawn
		if !wasOpenish {
			continue
		}
		idx, present := curIdxMap[prev.ID]
		if !present {
			// Model silently omitted an unresolved prior finding; restore it atomically.
			markUnverified(prev.ID)
			carried := prev
			res.Findings = append(res.Findings, carried)
			curIdxMap[carried.ID] = len(res.Findings) - 1
			continue
		}
		cur := res.Findings[idx]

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

	sort.Strings(unverified)
	var notes []string
	if len(unverified) > 0 {
		notes = append(notes, fmt.Sprintf("Rule 1: finding(s) %v had unverified closure/downgrade/relocation/ownership change without fresh working-tree evidence or changed inline artifact hash (reverted to prior baseline)", unverified))
	}
	return findingEvalResult{
		needsRetry:    len(unverified) > 0,
		unverifiedIDs: unverified,
		notes:         notes,
	}
}
