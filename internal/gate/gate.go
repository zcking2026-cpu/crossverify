package gate

import (
	"fmt"
	"path/filepath"
	"strings"

	"crossverify/internal/types"
)

type EvalInput struct {
	AuditType               types.AuditType
	SubstantiveRound        int
	MaxRounds               int
	PriorFindings           []types.Finding
	PriorRequestedCommands  []string
	HostCommandOutputs      []types.HostCommandOutput
	FilesInspectedThisRound []string
	InlineRev               *types.InlineArtifactRev
	Result                  *types.RoundResult
}

type EvalOutput struct {
	Result                   *types.RoundResult
	NeedsRule1Retry          bool
	UnverifiedFindingIDs     []string
	ConsumesSubstantiveRound bool
	GateNotes                []string
}

func normalizeCmd(cmd string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(cmd)), " ")
}

func normalizeRelPath(p string) string {
	p = strings.TrimSpace(p)
	p = filepath.ToSlash(p)
	p = strings.TrimPrefix(p, "./")
	return strings.ToLower(p)
}

func extractLocationFile(loc string) (filePath string, isInline bool) {
	loc = strings.TrimSpace(loc)
	low := strings.ToLower(loc)
	if strings.HasPrefix(low, "inline:") || low == "inline" {
		return "", true
	}
	// Handle optional Windows drive prefix or path:line or path:start-end
	// Split at last ':' if trailing segment starts with digit or line spec.
	if idx := strings.LastIndex(loc, ":"); idx > 1 {
		tail := loc[idx+1:]
		if len(tail) > 0 && (tail[0] >= '0' && tail[0] <= '9') {
			return normalizeRelPath(loc[:idx]), false
		}
	}
	return normalizeRelPath(loc), false
}

func isBlockingSeverity(sev types.Severity) bool {
	return sev == types.SeverityCritical || sev == types.SeverityHigh
}

func isBlockingFindingStatus(st types.FindingStatus) bool {
	return st == types.StatusOpen || st == types.StatusDisputed || st == types.StatusRegressed
}

func EvaluateRound(in EvalInput) EvalOutput {
	res := in.Result
	if res == nil {
		res = &types.RoundResult{Verdict: types.VerdictFail}
	}
	auditType := in.AuditType
	if auditType == "" {
		auditType = types.AuditCodeDelivery
	}
	maxRounds := in.MaxRounds
	if maxRounds <= 0 {
		maxRounds = 3
	}

	var notes []string
	var unverified []string

	// Build inspected file set for Rule 1.
	inspectedSet := map[string]bool{}
	for _, f := range in.FilesInspectedThisRound {
		if nf := normalizeRelPath(f); nf != "" {
			inspectedSet[nf] = true
		}
	}

	// Rule 1: Evidence & anti-sycophancy verification on re-verification closures (FIXED / WITHDRAWN)
	// AND protection against silently omitting prior unresolved findings or rewriting repo locations to inline:.
	if len(in.PriorFindings) > 0 {
		curMap := map[string]types.Finding{}
		for _, cf := range res.Findings {
			curMap[cf.ID] = cf
		}
		unverifiedSet := map[string]bool{}
		markUnverified := func(id string) {
			if !unverifiedSet[id] {
				unverifiedSet[id] = true
				unverified = append(unverified, id)
			}
		}

		checkLocationVerified := func(loc string, newStatus types.FindingStatus) bool {
			filePath, isInline := extractLocationFile(loc)
			if isInline {
				if newStatus == types.StatusFixed {
					return in.InlineRev != nil && in.InlineRev.Changed
				}
				return true
			}
			if filePath != "" {
				return inspectedSet[filePath]
			}
			return true
		}

		for _, prev := range in.PriorFindings {
			wasOpenish := prev.Status != types.StatusFixed && prev.Status != types.StatusWithdrawn
			if !wasOpenish {
				continue
			}
			cur, present := curMap[prev.ID]
			if !present {
				// Model silently omitted an unresolved prior finding; preserve it as OPEN and require verification!
				markUnverified(prev.ID)
				carried := prev
				carried.Status = types.StatusOpen
				res.Findings = append(res.Findings, carried)
				continue
			}
			nowClosed := cur.Status == types.StatusFixed || cur.Status == types.StatusWithdrawn
			if !nowClosed {
				continue
			}
			// Always validate original prev.Location (prevents rewriting a repo file location to "inline:..." to dodge disk read).
			if strings.TrimSpace(prev.Location) != "" && !checkLocationVerified(prev.Location, cur.Status) {
				markUnverified(cur.ID)
				continue
			}
			if strings.TrimSpace(cur.Location) != "" && cur.Location != prev.Location && !checkLocationVerified(cur.Location, cur.Status) {
				markUnverified(cur.ID)
			}
		}
	}

	needsRule1Retry := len(unverified) > 0
	if needsRule1Retry {
		notes = append(notes, fmt.Sprintf("Rule 1: finding(s) %v transitioned to FIXED/WITHDRAWN without fresh file read or changed inline artifact hash", unverified))
	}

	// Rule 2: Hard PASS preconditions & strict host-evidence gate.
	hasBlockingDefect := false

	for _, s1 := range res.Stage1PlanChecks {
		st := strings.ToUpper(strings.TrimSpace(s1.Status))
		if st == "MISSING" || st == "PARTIAL" || st == "DIVERGED" {
			hasBlockingDefect = true
			notes = append(notes, fmt.Sprintf("Rule 2: Stage 1 requirement %q is %s", s1.Requirement, st))
		}
	}

	for _, f := range res.Findings {
		if isBlockingSeverity(f.Severity) && isBlockingFindingStatus(f.Status) {
			hasBlockingDefect = true
			notes = append(notes, fmt.Sprintf("Rule 2: blocking %s finding %s remains %s", f.Severity, f.ID, f.Status))
		}
	}

	// Collect host command outputs by normalized command string.
	hostCmdRan := map[string]int{} // normalized cmd -> exit code (keep non-zero if duplicate)
	hostCmdFailed := false
	for _, hco := range in.HostCommandOutputs {
		nc := normalizeCmd(hco.Command)
		if nc != "" {
			if prev, exists := hostCmdRan[nc]; !exists || hco.ExitCode != 0 || prev == 0 {
				hostCmdRan[nc] = hco.ExitCode
			}
		}
		if hco.ExitCode != 0 {
			hostCmdFailed = true
			notes = append(notes, fmt.Sprintf("Rule 2: host command %q exited %d", hco.Command, hco.ExitCode))
		}
	}

	var missingHostCmds []string
	if auditType == types.AuditCodeDelivery {
		if strings.EqualFold(res.Stage2CodeAndTests.TestIntegrityStatus, "CHEATING") {
			hasBlockingDefect = true
			notes = append(notes, "Rule 2: Stage 2 test_integrity_status is CHEATING")
		}
		for _, cr := range res.Stage2CodeAndTests.CommandsRun {
			if (cr.Status == "executed" && cr.ExitCode != 0) || cr.Status == "timeout" {
				hasBlockingDefect = true
				notes = append(notes, fmt.Sprintf("Rule 2: verifier command %q failed (status=%s exit=%d)", cr.CommandID, cr.Status, cr.ExitCode))
			}
		}
		if hostCmdFailed {
			hasBlockingDefect = true
		}

		// Check any prior requested commands omitted from HostCommandOutputs, plus newly requested commands not already satisfied.
		missingSeen := map[string]bool{}
		addMissing := func(cmd string) {
			nc := normalizeCmd(cmd)
			if nc == "" || missingSeen[nc] {
				return
			}
			if _, ok := hostCmdRan[nc]; ok {
				return
			}
			missingSeen[nc] = true
			missingHostCmds = append(missingHostCmds, strings.TrimSpace(cmd))
		}
		for _, pc := range in.PriorRequestedCommands {
			addMissing(pc)
		}
		for _, rc := range res.Stage2CodeAndTests.RequestedHostCommands {
			addMissing(rc)
		}
		res.Stage2CodeAndTests.RequestedHostCommands = missingHostCmds
	}

	// Compute deterministic verdict.
	modelEarlyEscalate := res.Verdict == types.VerdictEscalate
	verdict := res.Verdict

	if needsRule1Retry && verdict == types.VerdictPass {
		verdict = types.VerdictFail
	}
	if hasBlockingDefect && !modelEarlyEscalate {
		verdict = types.VerdictFail
	} else if !hasBlockingDefect && !modelEarlyEscalate && auditType == types.AuditCodeDelivery && len(missingHostCmds) > 0 {
		verdict = types.VerdictNeedsHostEvidence
		notes = append(notes, fmt.Sprintf("Rule 2: waiting on host verification command(s): %v", missingHostCmds))
	}

	// Rule 3: Round cap stalemate escalation (pure NEEDS_HOST_EVIDENCE does NOT consume a substantive round).
	consumesRound := verdict != types.VerdictNeedsHostEvidence
	if consumesRound && !modelEarlyEscalate && in.SubstantiveRound >= maxRounds && (hasBlockingDefect || verdict == types.VerdictFail) {
		verdict = types.VerdictEscalate
		notes = append(notes, fmt.Sprintf("Rule 3: reached max_rounds (%d) with unresolved blocking issues; escalating to human", maxRounds))
	}

	res.Verdict = verdict
	if len(notes) > 0 {
		res.GateNotes = append(res.GateNotes, notes...)
	}

	return EvalOutput{
		Result:                   res,
		NeedsRule1Retry:          needsRule1Retry,
		UnverifiedFindingIDs:     unverified,
		ConsumesSubstantiveRound: consumesRound,
		GateNotes:                notes,
	}
}
