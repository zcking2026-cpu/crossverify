package gate

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"crossverify/internal/types"
)

const CurrentPolicyVersion = "v2.0"

// IsSupportedPolicyVersion reports whether v matches the native v2 gate policy version.
func IsSupportedPolicyVersion(v string) bool {
	return v == CurrentPolicyVersion
}

type EvalInput struct {
	AuditType                 types.AuditType
	DeliveryMode              types.DeliveryMode
	TriageOnly                bool
	ColdStart                 bool
	WorkspaceRoot             string
	SubstantiveRound          int
	MaxRounds                 int
	PriorVerdict              types.Verdict
	PriorStage1Checks         []types.Stage1Check
	PriorFindings             []types.Finding
	PriorRequestedCommands    []string
	PriorFailedCommands       []types.ExecutedCommandResult
	PriorUnchangedPaths       []string
	PriorUnchangedKnown       bool                           // true when PriorUnchangedPaths is an authoritative fingerprint check (even if empty)
	PriorVerifiedStage1       []types.VerifiedStage1Citation // authoritative range-verified IMPLEMENTED Stage 1 citations still matching disk fingerprint
	PriorVerifiedStage1Known  bool                           // true when PriorVerifiedStage1 is authoritative (even if empty)
	TrustedCommands           map[string]types.VerifyCommand
	HostCommandOutputs        []types.HostCommandOutput
	FilesInspectedThisRound   []string                     // legacy whole-file fallback for callers/tests
	InspectedEvidence         []types.FileEvidence         // preferred range-aware evidence
	RequiredInspectPaths      []string                     // disk artifact/plan paths required before PASS
	WorkspaceChangedFiles     []string                     // server-observed changed workspace files (for docs-only gate)
	WorkspaceChangedKnown     bool                         // true when WorkspaceChangedFiles came from complete server git inventory
	WorkspaceDocsOnlyEligible bool                         // true only when server verified every changed file is non-executable mode 100644 doc
	WorkspaceNonDocModePaths  []string                     // server-observed tracked paths with non-100644 Git mode (100755/120000/160000)
	WorkspaceDirtyFiles       []string                     // server-observed uncommitted/untracked files (blocks committed mode PASS)
	FilteredStagedFiles       []string                     // server-observed staged non-LFS clean-filtered paths requiring staged-diff inspection (F-004)
	InspectedStagedPaths      []string                     // canonical workspace paths whose staged index diff was delivered via git_diff(base="staged")
	InspectedStagedDigests    []types.StagedEvidenceDigest // per-path SHA-256 digests of delivered git_diff(base="staged") output
	CodeRevisionChanged       bool                         // true when HEAD/worktree/tree drifted since prior NEEDS_HOST_EVIDENCE round (F-002)
	SubmittedOptionIDs        []string                     // authoritative option_selection roster
	BudgetExhausted           bool
	InlineRev                 *types.InlineArtifactRev
	Result                    *types.RoundResult
}

type EvalOutput struct {
	Result                   *types.RoundResult
	NeedsRule1Retry          bool
	UnverifiedFindingIDs     []string
	ConsumesSubstantiveRound bool
	GateNotes                []string
	VerifiedStage1Citations  []types.VerifiedStage1Citation
	PolicyVersion            string
	EvidenceDigest           string
}

// DecisionEngine is a pure, deterministic gate decision engine that evaluates
// a round without mutating caller inputs or performing live filesystem I/O.
type DecisionEngine struct{}

// NewDecisionEngine creates a pure deterministic DecisionEngine.
func NewDecisionEngine() *DecisionEngine {
	return &DecisionEngine{}
}

var defaultEngine = NewDecisionEngine()

// EvaluateRound preserves backward compatibility by pre-capturing workspace path facts
// and delegating to the pure DecisionEngine.
func EvaluateRound(in EvalInput) EvalOutput {
	facts := CapturePathFacts(in)
	return defaultEngine.Evaluate(in, facts)
}

func cloneRoundResult(r *types.RoundResult) *types.RoundResult {
	if r == nil {
		return &types.RoundResult{Verdict: types.VerdictFail}
	}
	cp := *r
	cp.DerivedInvariants = slices.Clone(r.DerivedInvariants)
	cp.Stage1PlanChecks = slices.Clone(r.Stage1PlanChecks)
	if r.Stage2CodeAndTests.CommandsRun != nil {
		cmds := make([]types.ExecutedCommandResult, len(r.Stage2CodeAndTests.CommandsRun))
		for i, cr := range r.Stage2CodeAndTests.CommandsRun {
			cmds[i] = cr
			cmds[i].Command = slices.Clone(cr.Command)
		}
		cp.Stage2CodeAndTests.CommandsRun = cmds
	}
	cp.Stage2CodeAndTests.RequestedHostCommands = slices.Clone(r.Stage2CodeAndTests.RequestedHostCommands)
	cp.Stage2CodeAndTests.Findings = slices.Clone(r.Stage2CodeAndTests.Findings)
	cp.Stage3SecurityInvariants.Findings = slices.Clone(r.Stage3SecurityInvariants.Findings)
	if r.OptionEvaluation != nil {
		oe := *r.OptionEvaluation
		if r.OptionEvaluation.Options != nil {
			opts := make([]types.OptionAssessment, len(r.OptionEvaluation.Options))
			for i, opt := range r.OptionEvaluation.Options {
				opts[i] = opt
				opts[i].Pros = slices.Clone(opt.Pros)
				opts[i].Cons = slices.Clone(opt.Cons)
				opts[i].Dealbreakers = slices.Clone(opt.Dealbreakers)
				opts[i].CodebaseEvidence = slices.Clone(opt.CodebaseEvidence)
			}
			oe.Options = opts
		}
		cp.OptionEvaluation = &oe
	}
	cp.Findings = slices.Clone(r.Findings)
	cp.GateNotes = slices.Clone(r.GateNotes)
	return &cp
}

func canonicalizeStagedInputs(in EvalInput, facts PathFactsView) ([]types.StagedEvidenceDigest, []string) {
	var digests []types.StagedEvidenceDigest
	if len(in.InspectedStagedDigests) > 0 {
		digests = make([]types.StagedEvidenceDigest, 0, len(in.InspectedStagedDigests))
		for _, sd := range in.InspectedStagedDigests {
			if norm, ok := normalizeEvidencePathWithFacts(sd.Path, facts); ok {
				digests = append(digests, types.StagedEvidenceDigest{
					Path:       norm,
					DiffSHA256: sd.DiffSHA256,
				})
			} else if sd.Path != "" {
				digests = append(digests, sd)
			}
		}
	}
	var paths []string
	if len(in.InspectedStagedPaths) > 0 {
		paths = make([]string, 0, len(in.InspectedStagedPaths))
		for _, sp := range in.InspectedStagedPaths {
			if norm, ok := normalizeEvidencePathWithFacts(sp, facts); ok {
				paths = append(paths, norm)
			} else if sp != "" {
				paths = append(paths, sp)
			}
		}
	}
	return digests, paths
}

func matchingStage1EvidenceSHA(evs []types.FileEvidence, target parsedLoc) string {
	if target.isInline || target.file == "" || target.missingOnDisk {
		return ""
	}
	const tolerance = 5
	var shas []string
	for _, ev := range evs {
		if ev.Path != target.file || ev.IsDeletion || ev.ContentSHA256 == "" {
			continue
		}
		matched := false
		if ev.StartLine == 0 || target.startLine == 0 {
			matched = true
		} else {
			evEnd := ev.EndLine
			if evEnd < ev.StartLine {
				evEnd = ev.StartLine
			}
			tEnd := target.endLine
			if tEnd < target.startLine {
				tEnd = target.startLine
			}
			if ev.StartLine-tolerance <= tEnd && target.startLine-tolerance <= evEnd {
				matched = true
			}
		}
		if matched {
			shas = append(shas, ev.ContentSHA256)
		}
	}
	if len(shas) == 0 {
		return ""
	}
	sort.Strings(shas)
	return shas[0]
}

// Evaluate applies deterministic Rule 1, Rule 2, Rule 3, and option_selection policies
// using solely pre-captured PathFactsView (zero live filesystem I/O) without mutating in.Result.
func (e *DecisionEngine) Evaluate(in EvalInput, facts PathFactsView) EvalOutput {
	res := cloneRoundResult(in.Result)
	auditType := in.AuditType
	if auditType == "" {
		auditType = types.AuditCodeDelivery
	}
	maxRounds := in.MaxRounds
	if maxRounds <= 0 {
		maxRounds = 3
	}
	hasWorkspaceRoot := strings.TrimSpace(in.WorkspaceRoot) != ""
	if facts == nil {
		facts = emptyPathFactsView{hasWorkspaceRoot: hasWorkspaceRoot}
	}

	evs := buildEffectiveEvidenceWithFacts(in, facts)
	stagedDigests, stagedPaths := canonicalizeStagedInputs(in, facts)

	// Rule 1: Evidence & anti-sycophancy verification on re-verification rounds with
	// atomic gate-field rollback for unverified closures, blocking downgrades,
	// location relocations, or option_id ownership changes.
	fEval := evaluateFindingTransitions(in, res, evs, facts)
	needsRule1Retry := fEval.needsRetry
	unverified := fEval.unverifiedIDs
	var notes []string
	notes = append(notes, fEval.notes...)

	// F-018: Non-code audits default an omitted stage2_code_and_tests.test_integrity_status to "N/A".
	if auditType != types.AuditCodeDelivery && strings.TrimSpace(res.Stage2CodeAndTests.TestIntegrityStatus) == "" {
		res.Stage2CodeAndTests.TestIntegrityStatus = "N/A"
	}

	// Dedicated deterministic gate for blind multi-option selection.
	if auditType == types.AuditOptionSelection {
		return evaluateOptionSelectionRound(in, res, evs, stagedDigests, stagedPaths, facts, hasWorkspaceRoot, maxRounds, needsRule1Retry, unverified, notes)
	}

	// Rule 2: Hard PASS preconditions & strict host-evidence gate.
	hasBlockingDefect := false
	hasPassOnlyBlocker := false

	// Collect host command outputs early so host-only continuation is evaluated accurately.
	hostCmdRan := map[string]int{} // normalized cmd -> exit code (keep non-zero if duplicate)
	var passingHostOutputs []types.HostCommandOutput
	var failedHostNotes []string
	hostCmdFailed := false
	hasPassingHostCmd := false
	for _, hco := range in.HostCommandOutputs {
		nc := normalizeCmd(hco.Command)
		if nc != "" {
			if prev, exists := hostCmdRan[nc]; !exists || hco.ExitCode != 0 || prev == 0 {
				hostCmdRan[nc] = hco.ExitCode
			}
		}
		if hco.ExitCode != 0 {
			hostCmdFailed = true
			failedHostNotes = append(failedHostNotes, fmt.Sprintf("Rule 2: host command %q exited %d", hco.Command, hco.ExitCode))
		} else if hasValidHostCommandRecord(hco) {
			hasPassingHostCmd = true
			passingHostOutputs = append(passingHostOutputs, hco)
		}
	}
	sort.Strings(failedHostNotes)
	notes = append(notes, failedHostNotes...)

	// Host-only continuation applies ONLY when the immediately preceding round was a grounded
	// NEEDS_HOST_EVIDENCE deferral, host supplied passing command outputs, and neither scope paths
	// nor code revision (HEAD/worktree/tree) changed since the deferral (F-002).
	isHostCmdOnlyContinuation := in.PriorVerdict == types.VerdictNeedsHostEvidence &&
		len(in.PriorRequestedCommands) > 0 &&
		hasPassingHostCmd &&
		len(in.RequiredInspectPaths) == 0 &&
		!in.CodeRevisionChanged

	var priorStage1Locs []parsedLoc
	priorImplementedFiles := map[string]bool{}
	for _, ps1 := range in.PriorStage1Checks {
		plocs, _, okP := extractStage1LocationsWithFacts(ps1.Evidence, facts, hasWorkspaceRoot)
		if !okP {
			continue
		}
		if isHostCmdOnlyContinuation {
			for _, ppl := range plocs {
				if !ppl.isInline {
					priorStage1Locs = append(priorStage1Locs, ppl)
				}
			}
		}
		if strings.EqualFold(strings.TrimSpace(ps1.Status), "IMPLEMENTED") {
			for _, ppl := range plocs {
				if !ppl.isInline && ppl.file != "" {
					priorImplementedFiles[ppl.file] = true
				}
			}
		}
	}
	matchesPriorStage1Citation := func(pl parsedLoc) bool {
		for _, p := range priorStage1Locs {
			if p.file == pl.file && p.startLine == pl.startLine && p.endLine == pl.endLine {
				return true
			}
		}
		return false
	}

	verifiedPriorLocs := map[string]bool{}
	verifiedPriorByKey := map[string]types.VerifiedStage1Citation{}
	priorVerifiedSorted := slices.Clone(in.PriorVerifiedStage1)
	sort.Slice(priorVerifiedSorted, func(i, j int) bool {
		a, b := priorVerifiedSorted[i], priorVerifiedSorted[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.StartLine != b.StartLine {
			return a.StartLine < b.StartLine
		}
		if a.EndLine != b.EndLine {
			return a.EndLine < b.EndLine
		}
		return a.ContentSHA256 < b.ContentSHA256
	})
	for _, vc := range priorVerifiedSorted {
		if norm, okV := normalizeEvidencePathWithFacts(vc.Path, facts); okV {
			k := stage1CiteKey(norm, vc.StartLine, vc.EndLine)
			verifiedPriorLocs[k] = true
			if _, exists := verifiedPriorByKey[k]; !exists {
				cp := vc
				cp.Path = norm
				verifiedPriorByKey[k] = cp
			}
		}
	}
	unchangedPriorSet := map[string]bool{}
	for _, up := range in.PriorUnchangedPaths {
		if norm, okU := normalizeEvidencePathWithFacts(up, facts); okU {
			unchangedPriorSet[norm] = true
		}
	}
	wsChangedSet := map[string]bool{}
	for _, cp := range in.WorkspaceChangedFiles {
		if norm, okC := normalizeEvidencePathWithFacts(cp, facts); okC {
			wsChangedSet[norm] = true
		}
	}
	isUnchangedPriorImplemented := func(pl parsedLoc) bool {
		if in.ColdStart || in.SubstantiveRound <= 1 || pl.isInline || pl.file == "" {
			return false
		}
		if in.PriorVerifiedStage1Known {
			return verifiedPriorLocs[stage1CiteKey(pl.file, pl.startLine, pl.endLine)]
		}
		if !priorImplementedFiles[pl.file] {
			return false
		}
		if in.PriorUnchangedKnown || len(unchangedPriorSet) > 0 {
			return unchangedPriorSet[pl.file]
		}
		if in.WorkspaceChangedKnown && auditType != types.AuditCodeDelivery {
			return !wsChangedSet[pl.file]
		}
		return false
	}

	var verifiedStage1 []types.VerifiedStage1Citation
	seenVerifiedStage1 := map[string]bool{}
	reliedPriorStage1 := map[string]types.VerifiedStage1Citation{}
	var stage1Notes []string
	if len(res.Stage1PlanChecks) == 0 {
		hasBlockingDefect = true
		stage1Notes = append(stage1Notes, "Rule 2: stage1_plan_checks is empty; cannot verify requirement compliance")
	}
	for _, s1 := range res.Stage1PlanChecks {
		st := strings.ToUpper(strings.TrimSpace(s1.Status))
		if st == "MISSING" || st == "PARTIAL" || st == "DIVERGED" {
			hasBlockingDefect = true
			stage1Notes = append(stage1Notes, fmt.Sprintf("Rule 2: Stage 1 requirement %q is %s", s1.Requirement, st))
		}
		// Bind repo file citations in Stage 1 Evidence to actual inspected files/ranges.
		// Blocks BOTH PASS and premature NEEDS_HOST_EVIDENCE.
		// Supports multi-path / natural-language evidence strings and exempts unchanged files
		// whose exact IMPLEMENTED citation already passed range grounding in a prior round.
		evTrim := strings.TrimSpace(s1.Evidence)
		locs, hasInline, okLocs := extractStage1LocationsWithFacts(s1.Evidence, facts, hasWorkspaceRoot)
		if !okLocs {
			if evTrim != "" {
				hasBlockingDefect = true
				stage1Notes = append(stage1Notes, fmt.Sprintf("Rule 2: Stage 1 evidence %q could not be resolved within workspace", s1.Evidence))
			}
		} else if !hasInline {
			var checkGrounded []types.VerifiedStage1Citation
			checkAllGrounded := true
			for _, pl := range locs {
				if pl.isInline {
					continue
				}
				k := stage1CiteKey(pl.file, pl.startLine, pl.endLine)
				if evidenceMatchesParsedLoc(evs, pl) {
					checkGrounded = append(checkGrounded, types.VerifiedStage1Citation{
						Path:          pl.file,
						StartLine:     pl.startLine,
						EndLine:       pl.endLine,
						ContentSHA256: matchingStage1EvidenceSHA(evs, pl),
					})
					continue
				}
				if isHostCmdOnlyContinuation && len(evs) == 0 && matchesPriorStage1Citation(pl) {
					sha := ""
					if pvc, okP := verifiedPriorByKey[k]; okP {
						reliedPriorStage1[k] = pvc
						sha = pvc.ContentSHA256
					}
					checkGrounded = append(checkGrounded, types.VerifiedStage1Citation{
						Path:          pl.file,
						StartLine:     pl.startLine,
						EndLine:       pl.endLine,
						ContentSHA256: sha,
					})
					continue
				}
				if st == "IMPLEMENTED" && isUnchangedPriorImplemented(pl) {
					sha := ""
					if pvc, okP := verifiedPriorByKey[k]; okP {
						reliedPriorStage1[k] = pvc
						sha = pvc.ContentSHA256
					}
					checkGrounded = append(checkGrounded, types.VerifiedStage1Citation{
						Path:          pl.file,
						StartLine:     pl.startLine,
						EndLine:       pl.endLine,
						ContentSHA256: sha,
					})
					continue
				}
				checkAllGrounded = false
				hasBlockingDefect = true
				stage1Notes = append(stage1Notes, fmt.Sprintf("Rule 2: Stage 1 evidence %q (%s) was not freshly inspected this round", s1.Evidence, pl.file))
			}
			if st == "IMPLEMENTED" && checkAllGrounded {
				for _, vc := range checkGrounded {
					k := stage1CiteKey(vc.Path, vc.StartLine, vc.EndLine)
					if !seenVerifiedStage1[k] {
						seenVerifiedStage1[k] = true
						verifiedStage1 = append(verifiedStage1, vc)
					}
				}
			}
		}
	}
	sort.Strings(stage1Notes)
	notes = append(notes, stage1Notes...)

	var findingNotes []string
	for _, f := range res.Findings {
		if isBlockingSeverity(f.Severity) && isBlockingFindingStatus(f.Status) {
			hasBlockingDefect = true
			findingNotes = append(findingNotes, fmt.Sprintf("Rule 2: blocking %s finding %s remains %s", f.Severity, f.ID, f.Status))
		}
	}
	sort.Strings(findingNotes)
	notes = append(notes, findingNotes...)

	// Required scope disk files must ALWAYS resolve strictly as workspace disk paths (never skipped as inline
	// and never stripping literal punctuation) and be inspected this round.
	var reqPathNotes []string
	for _, reqPath := range in.RequiredInspectPaths {
		rel, missing, ok := facts.ResolveWorkspacePath(reqPath, false)
		if !ok {
			hasBlockingDefect = true
			reqPathNotes = append(reqPathNotes, fmt.Sprintf("Rule 2: required scope artifact %q could not be resolved inside workspace", reqPath))
			continue
		}
		if !evidenceMatchesParsedLoc(evs, parsedLoc{file: rel, missingOnDisk: missing}) {
			hasBlockingDefect = true
			reqPathNotes = append(reqPathNotes, fmt.Sprintf("Rule 2: required scope artifact %q was not inspected this round", reqPath))
		}
	}
	sort.Strings(reqPathNotes)
	notes = append(notes, reqPathNotes...)

	// F-014: DerivedInvariants == 0 and BudgetExhausted are PASS-only preconditions (precedence step 3),
	// enforced after grounded NEEDS_HOST_EVIDENCE deferral so pending host commands do not burn a round.
	if len(res.DerivedInvariants) == 0 {
		hasPassOnlyBlocker = true
		notes = append(notes, "Rule 2: derived_invariants is empty; cannot PASS without deriving project invariants")
	}
	if in.BudgetExhausted {
		hasPassOnlyBlocker = true
		notes = append(notes, "Rule 2: exploration was halted by context/turn hard budget; cannot auto-PASS")
	}

	var missingHostCmds []string
	if auditType == types.AuditCodeDelivery {
		if in.DeliveryMode == types.DeliveryCommitted {
			if !in.WorkspaceChangedKnown {
				hasBlockingDefect = true
				notes = append(notes, "Rule 2: delivery_mode=committed requires available, complete Git history rooted at HEAD")
			}
			if len(in.WorkspaceDirtyFiles) > 0 {
				hasBlockingDefect = true
				dirtySorted := slices.Clone(in.WorkspaceDirtyFiles)
				sort.Strings(dirtySorted)
				notes = append(notes, fmt.Sprintf("Rule 2: delivery_mode=committed requires a clean working tree, but uncommitted files exist: %v", dirtySorted))
			}
		} else if len(in.FilteredStagedFiles) > 0 && !isHostCmdOnlyContinuation {
			// F-004: Staged files transformed by a non-LFS clean filter have index blobs differing from
			// working-tree bytes; require explicit git_diff(base="staged") inspection so transformed index
			// content is audited before PASS can unlock git commit!
			stagedSeen := make(map[string]bool, len(stagedPaths)+len(stagedDigests))
			for _, sp := range stagedPaths {
				if sp != "" {
					stagedSeen[sp] = true
				}
			}
			for _, sd := range stagedDigests {
				if sd.Path != "" {
					stagedSeen[sd.Path] = true
				}
			}
			var missingStagedNotes []string
			for _, fp := range in.FilteredStagedFiles {
				norm, ok := normalizeEvidencePathWithFacts(fp, facts)
				if !ok || !stagedSeen[norm] {
					hasBlockingDefect = true
					missingStagedNotes = append(missingStagedNotes, fmt.Sprintf("Rule 2: clean-filtered staged file %q has a transformed index blob and was not inspected via git_diff(base=\"staged\")", fp))
				}
			}
			sort.Strings(missingStagedNotes)
			notes = append(notes, missingStagedNotes...)
		}
		if strings.EqualFold(res.Stage2CodeAndTests.TestIntegrityStatus, "CHEATING") {
			hasBlockingDefect = true
			notes = append(notes, "Rule 2: Stage 2 test_integrity_status is CHEATING")
		}
		if strings.TrimSpace(res.Stage2CodeAndTests.TestIntegrityStatus) == "" {
			// F-018: Explicit test_integrity_status is required for BOTH PASS and NEEDS_HOST_EVIDENCE.
			hasBlockingDefect = true
			notes = append(notes, "Rule 2: code_delivery requires explicit stage2_code_and_tests.test_integrity_status (SOLID|SUSPECT|CHEATING|N/A)")
		}
		hasPassingExecCmd := false
		var execCmdNotes []string
		for _, cr := range res.Stage2CodeAndTests.CommandsRun {
			if (cr.Status == "executed" && cr.ExitCode != 0) || cr.Status == "timeout" {
				hasBlockingDefect = true
				execCmdNotes = append(execCmdNotes, fmt.Sprintf("Rule 2: verifier command %q failed (status=%s exit=%d)", cr.CommandID, cr.Status, cr.ExitCode))
			} else if cr.Status == "executed" && cr.ExitCode == 0 {
				hasPassingExecCmd = true
			}
		}
		sort.Strings(execCmdNotes)
		notes = append(notes, execCmdNotes...)
		if hostCmdFailed {
			hasBlockingDefect = true
		}

		// Verify all PriorFailedCommands obligations were cleared by identical (CommandID, Command argv) pass,
		// or (if trust was removed/changed) by a newly trusted replacement command ID passing with identical argv
		// or an unambiguous exact-argv passing host command (F-013).
		var priorFailedNotes []string
		for _, pf := range in.PriorFailedCommands {
			stillTrustedIdentical := false
			if tc, ok := in.TrustedCommands[pf.CommandID]; ok && slices.Equal(tc.Cmd, pf.Command) {
				stillTrustedIdentical = true
			}
			cleared := false
			for _, cr := range res.Stage2CodeAndTests.CommandsRun {
				if cr.Status != "executed" || cr.ExitCode != 0 || !slices.Equal(cr.Command, pf.Command) {
					continue
				}
				if cr.CommandID == pf.CommandID {
					cleared = true
					break
				}
				if !stillTrustedIdentical && len(pf.Command) > 0 {
					if repl, ok := in.TrustedCommands[cr.CommandID]; ok && slices.Equal(repl.Cmd, pf.Command) {
						cleared = true
						break
					}
				}
			}
			if !cleared && !stillTrustedIdentical && len(pf.Command) > 0 {
				for _, hco := range passingHostOutputs {
					if HostCommandMatchesArgv(hco, pf.Command) {
						cleared = true
						break
					}
				}
			}
			if !cleared {
				hasBlockingDefect = true
				if !stillTrustedIdentical {
					priorFailedNotes = append(priorFailedNotes, fmt.Sprintf("Rule 2: previously failed verifier command %q (%v) is no longer trusted with identical argv; re-trust or supply explicit host command verification", pf.CommandID, pf.Command))
				} else {
					priorFailedNotes = append(priorFailedNotes, fmt.Sprintf("Rule 2: previously failed verifier command %q (%v) has not been re-run and passed with matching command", pf.CommandID, pf.Command))
				}
			}
		}
		sort.Strings(priorFailedNotes)
		notes = append(notes, priorFailedNotes...)

		// Check any prior requested commands omitted from HostCommandOutputs, plus newly requested commands not already satisfied.
		// Pick a deterministic canonical representative per normalized command within each request list while retaining prior-round precedence.
		missingByNorm := map[string]string{}
		for _, pc := range in.PriorRequestedCommands {
			nc := normalizeCmd(pc)
			if nc == "" {
				continue
			}
			if _, ok := hostCmdRan[nc]; ok {
				continue
			}
			trimmed := strings.TrimSpace(pc)
			if cur, exists := missingByNorm[nc]; !exists || trimmed < cur {
				missingByNorm[nc] = trimmed
			}
		}
		newByNorm := map[string]string{}
		for _, rc := range res.Stage2CodeAndTests.RequestedHostCommands {
			nc := normalizeCmd(rc)
			if nc == "" {
				continue
			}
			if _, ok := hostCmdRan[nc]; ok {
				continue
			}
			if _, fromPrior := missingByNorm[nc]; fromPrior {
				continue
			}
			trimmed := strings.TrimSpace(rc)
			if cur, exists := newByNorm[nc]; !exists || trimmed < cur {
				newByNorm[nc] = trimmed
			}
		}
		for nc, rep := range newByNorm {
			missingByNorm[nc] = rep
		}
		for _, rep := range missingByNorm {
			missingHostCmds = append(missingHostCmds, rep)
		}
		sort.Strings(missingHostCmds)
		res.Stage2CodeAndTests.RequestedHostCommands = missingHostCmds

		// Grounded workspace inspection blocks BOTH PASS and premature NEEDS_HOST_EVIDENCE.
		if len(evs) == 0 && !isHostCmdOnlyContinuation {
			hasBlockingDefect = true
			notes = append(notes, "Rule 2: code_delivery requires fresh workspace file/diff inspection before PASS or deferral")
		}
		if !hasPassingExecCmd && !hasPassingHostCmd {
			// F-016: Docs-only execution-evidence exemption requires:
			//   1. Reviewer test_integrity_status == "N/A" and docs-only inspected evidence,
			//   2. Complete server-observed Git change inventory (no failed diff_base or assume-unchanged/skip-worktree), AND
			//   3. Server verification (WorkspaceDocsOnlyEligible) that EVERY changed file is a regular non-executable doc file (mode 100644).
			docsOnly := strings.EqualFold(res.Stage2CodeAndTests.TestIntegrityStatus, "N/A") &&
				isDocsOnlyEvidenceWithFacts(evs, facts, in.WorkspaceNonDocModePaths) &&
				in.WorkspaceChangedKnown &&
				in.WorkspaceDocsOnlyEligible &&
				len(in.WorkspaceChangedFiles) > 0 &&
				arePathsDocsOnly(in.WorkspaceChangedFiles)
			if !docsOnly {
				hasPassOnlyBlocker = true
				notes = append(notes, "Rule 2: code_delivery PASS requires at least one passing executed verifier command or passing host_command_outputs (or requested_host_commands -> NEEDS_HOST_EVIDENCE)")
			}
		}
	}

	// Compute deterministic verdict with strict precedence (F-010):
	// 1. Blocking defects -> FAIL
	// 2. Clean code + missingHostCmds -> NEEDS_HOST_EVIDENCE (non-substantive round)
	// 3. PASS-only preconditions (empty invariants, uninspected scope, missing execution evidence, budget exhausted) -> FAIL
	// For code_delivery, model-requested ESCALATE NEVER overrides blocking defects or missing host commands before max_rounds.
	modelEarlyEscalate := res.Verdict == types.VerdictEscalate &&
		(auditType != types.AuditCodeDelivery || (!hasBlockingDefect && !needsRule1Retry && len(missingHostCmds) == 0))
	verdict := res.Verdict

	if verdict == types.VerdictNeedsHostEvidence && (auditType != types.AuditCodeDelivery || len(missingHostCmds) == 0) {
		verdict = types.VerdictFail
		notes = append(notes, "Rule 2: NEEDS_HOST_EVIDENCE requires audit_type=code_delivery and at least one unfulfilled requested_host_commands entry")
	}
	if (hasBlockingDefect || needsRule1Retry) && !modelEarlyEscalate {
		verdict = types.VerdictFail
	} else if !hasBlockingDefect && !needsRule1Retry && !modelEarlyEscalate && auditType == types.AuditCodeDelivery && len(missingHostCmds) > 0 {
		verdict = types.VerdictNeedsHostEvidence
		notes = append(notes, fmt.Sprintf("Rule 2: waiting on host verification command(s): %v", missingHostCmds))
	} else if verdict == types.VerdictPass && hasPassOnlyBlocker {
		verdict = types.VerdictFail
	}

	// Rule 3: Round cap stalemate escalation (pure NEEDS_HOST_EVIDENCE and triage_only rounds do NOT consume a substantive round).
	consumesRound := verdict != types.VerdictNeedsHostEvidence
	if in.TriageOnly {
		consumesRound = false
		if verdict == types.VerdictPass || verdict == types.VerdictNeedsHostEvidence {
			verdict = types.VerdictFail
			notes = append(notes, "Triage-only alignment round: PASS is forbidden before code implementation; apply agreed minimal fixes, run verification commands, and call formal verify_reverify (triage_only=false).")
		}
	}
	if consumesRound && !modelEarlyEscalate && in.SubstantiveRound >= maxRounds && (hasBlockingDefect || verdict == types.VerdictFail) {
		verdict = types.VerdictEscalate
		notes = append(notes, fmt.Sprintf("Rule 3: reached max_rounds (%d) with unresolved blocking issues; escalating to human", maxRounds))
	}

	res.Verdict = verdict
	if len(notes) > 0 {
		res.GateNotes = append(res.GateNotes, notes...)
	}

	allDigestStage1 := make([]types.VerifiedStage1Citation, 0, len(verifiedStage1)+len(reliedPriorStage1))
	allDigestStage1 = append(allDigestStage1, verifiedStage1...)
	for _, pvc := range reliedPriorStage1 {
		allDigestStage1 = append(allDigestStage1, pvc)
	}

	evidenceDigest := ComputeEvidenceDigest(EvidenceDigestInput{
		InspectedEvidence:       evs,
		ExecutedCmds:            res.Stage2CodeAndTests.CommandsRun,
		HostCommandOutputs:      in.HostCommandOutputs,
		InspectedStagedDigests:  stagedDigests,
		InspectedStagedPaths:    stagedPaths,
		VerifiedStage1Citations: allDigestStage1,
	})

	return EvalOutput{
		Result:                   res,
		NeedsRule1Retry:          needsRule1Retry,
		UnverifiedFindingIDs:     unverified,
		ConsumesSubstantiveRound: consumesRound,
		GateNotes:                notes,
		VerifiedStage1Citations:  verifiedStage1,
		PolicyVersion:            CurrentPolicyVersion,
		EvidenceDigest:           evidenceDigest,
	}
}

func evaluateOptionSelectionRound(
	in EvalInput,
	res *types.RoundResult,
	evs []types.FileEvidence,
	stagedDigests []types.StagedEvidenceDigest,
	stagedPaths []string,
	facts PathFactsView,
	hasWorkspaceRoot bool,
	maxRounds int,
	needsRule1Retry bool,
	unverified []string,
	notes []string,
) EvalOutput {
	roster := map[string]bool{}
	for _, id := range in.SubmittedOptionIDs {
		if t := strings.TrimSpace(id); t != "" {
			roster[t] = true
		}
	}
	rosterIDs := make([]string, 0, len(roster))
	for id := range roster {
		rosterIDs = append(rosterIDs, id)
	}
	sort.Strings(rosterIDs)

	hasBlocker := false
	allInfeasible := false
	var recAssess *types.OptionAssessment

	// Submitted disk artifacts (e.g. option write-ups on disk) must ALWAYS resolve as workspace disk paths
	// (never skipped as inline and never stripping literal punctuation) and be inspected before PASS.
	var reqPathNotes []string
	for _, reqPath := range in.RequiredInspectPaths {
		rel, missing, ok := facts.ResolveWorkspacePath(reqPath, false)
		if !ok {
			hasBlocker = true
			reqPathNotes = append(reqPathNotes, fmt.Sprintf("Rule 2 (option_selection): required artifact %q could not be resolved inside workspace", reqPath))
			continue
		}
		if !evidenceMatchesParsedLoc(evs, parsedLoc{file: rel, missingOnDisk: missing}) {
			hasBlocker = true
			reqPathNotes = append(reqPathNotes, fmt.Sprintf("Rule 2 (option_selection): required artifact %q was not inspected this round", reqPath))
		}
	}
	sort.Strings(reqPathNotes)
	notes = append(notes, reqPathNotes...)

	if res.OptionEvaluation == nil || len(res.OptionEvaluation.Options) == 0 {
		hasBlocker = true
		notes = append(notes, "Rule 2 (option_selection): option_evaluation.options is empty")
	} else {
		oe := res.OptionEvaluation
		assessed := map[string]*types.OptionAssessment{}
		var optionAssessNotes []string
		for i := range oe.Options {
			opt := &oe.Options[i]
			assessed[opt.OptionID] = opt
			if IsReservedOptionID(opt.OptionID) {
				hasBlocker = true
				optionAssessNotes = append(optionAssessNotes, fmt.Sprintf("Rule 2 (option_selection): option_id %q is reserved and cannot be used as a candidate option", opt.OptionID))
			}
			if len(roster) > 0 && !roster[opt.OptionID] {
				hasBlocker = true
				optionAssessNotes = append(optionAssessNotes, fmt.Sprintf("Rule 2 (option_selection): assessed unknown option_id %q not in submitted roster", opt.OptionID))
			}
			// F-010: Require >= 1 inspected codebase_evidence entry per option with exact line-range overlap (tolerance 0).
			evOK := false
			for _, cite := range opt.CodebaseEvidence {
				if pl, ok := parseLocationWithFacts(cite, facts, hasWorkspaceRoot); ok && !pl.isInline && evidenceMatchesParsedLocWithTolerance(evs, pl, 0) {
					evOK = true
					break
				}
			}
			if !evOK {
				hasBlocker = true
				optionAssessNotes = append(optionAssessNotes, fmt.Sprintf("Rule 2 (option_selection): option %q lacks freshly inspected codebase_evidence", opt.OptionID))
			}
		}
		for _, id := range rosterIDs {
			if _, ok := assessed[id]; !ok {
				hasBlocker = true
				optionAssessNotes = append(optionAssessNotes, fmt.Sprintf("Rule 2 (option_selection): submitted option %q omitted from option_evaluation.options", id))
			}
		}
		sort.Strings(optionAssessNotes)
		notes = append(notes, optionAssessNotes...)

		// Check if every assessed option is INFEASIBLE and count genuinely viable tie candidates (F-008, F-009).
		allInfeasible = len(oe.Options) > 0
		for _, opt := range oe.Options {
			if opt.Feasibility != "INFEASIBLE" {
				allInfeasible = false
			}
		}
		if allInfeasible {
			hasBlocker = true
			notes = append(notes, "Rule 2 (option_selection): all submitted options are INFEASIBLE")
		}

		if oe.RecommendedOption != "" {
			recAssess = assessed[oe.RecommendedOption]
		}
	}

	// Count genuinely viable candidates (in roster, non-reserved, non-INFEASIBLE, zero dealbreakers) for F-009.
	viableCount := 0
	if res.OptionEvaluation != nil {
		seenViable := map[string]bool{}
		for _, opt := range res.OptionEvaluation.Options {
			if seenViable[opt.OptionID] || IsReservedOptionID(opt.OptionID) {
				continue
			}
			if len(roster) > 0 && !roster[opt.OptionID] {
				continue
			}
			if opt.Feasibility != "INFEASIBLE" && len(opt.Dealbreakers) == 0 {
				seenViable[opt.OptionID] = true
				viableCount++
			}
		}
	}

	// Validate finding option_id ownership and evaluate shared + recommended-option blockers.
	recID := ""
	if res.OptionEvaluation != nil {
		recID = res.OptionEvaluation.RecommendedOption
	}
	var optFindingNotes []string
	for _, f := range res.Findings {
		oid := strings.TrimSpace(f.OptionID)
		if oid != "" && len(roster) > 0 && !roster[oid] {
			hasBlocker = true
			optFindingNotes = append(optFindingNotes, fmt.Sprintf("Rule 2 (option_selection): finding %s references unknown option_id %q", f.ID, oid))
		}
		if isBlockingSeverity(f.Severity) && isBlockingFindingStatus(f.Status) {
			// Shared findings (OptionID == "") or findings on RecommendedOption block PASS;
			// findings explicitly owned by a rejected option explain why it was rejected.
			if oid == "" || (recID != "" && oid == recID) {
				hasBlocker = true
				optFindingNotes = append(optFindingNotes, fmt.Sprintf("Rule 2 (option_selection): blocking %s finding %s (option_id=%q) affects recommendation", f.Severity, f.ID, oid))
			}
		}
	}
	sort.Strings(optFindingNotes)
	notes = append(notes, optFindingNotes...)

	// PASS-specific recommendation validation.
	if res.Verdict == types.VerdictPass {
		if in.BudgetExhausted {
			hasBlocker = true
			notes = append(notes, "Rule 2 (option_selection): context/turn hard budget exhausted; cannot auto-PASS")
		}
		if recID == "" || IsReservedOptionID(recID) || recAssess == nil {
			hasBlocker = true
			notes = append(notes, fmt.Sprintf("Rule 2 (option_selection): recommended_option %q must match a non-reserved submitted option_id", recID))
		} else {
			if recAssess.Feasibility == "INFEASIBLE" {
				hasBlocker = true
				notes = append(notes, fmt.Sprintf("Rule 2 (option_selection): recommended_option %q is rated INFEASIBLE", recID))
			}
			if len(recAssess.Dealbreakers) > 0 {
				hasBlocker = true
				notes = append(notes, fmt.Sprintf("Rule 2 (option_selection): recommended_option %q lists non-empty dealbreakers", recID))
			}
		}
	}

	// F-008 & F-009: Early technical-tie ESCALATE requires complete grounded roster coverage
	// (no hasBlocker, no Rule 1 rollback) AND at least 2 viable candidates without dealbreakers!
	modelEarlyEscalate := res.Verdict == types.VerdictEscalate && !hasBlocker && !needsRule1Retry && !allInfeasible && viableCount >= 2
	if res.Verdict == types.VerdictEscalate && !modelEarlyEscalate {
		if allInfeasible {
			notes = append(notes, "Rule 2 (option_selection): early ESCALATE requires viable candidates; forcing FAIL because all submitted options are INFEASIBLE")
		} else if viableCount < 2 {
			notes = append(notes, fmt.Sprintf("Rule 2 (option_selection): early technical-tie ESCALATE requires >=2 viable candidates without dealbreakers (found %d); forcing FAIL", viableCount))
		} else {
			notes = append(notes, "Rule 2 (option_selection): early ESCALATE requires grounded full-roster coverage without unresolved blockers; forcing FAIL")
		}
		hasBlocker = true
	}
	verdict := res.Verdict
	if verdict == types.VerdictNeedsHostEvidence {
		verdict = types.VerdictFail
		notes = append(notes, "Rule 2 (option_selection): NEEDS_HOST_EVIDENCE is not valid for option_selection")
	}
	if (hasBlocker || needsRule1Retry) && !modelEarlyEscalate {
		verdict = types.VerdictFail
	}
	consumesRound := !in.TriageOnly
	if in.TriageOnly && verdict == types.VerdictPass {
		verdict = types.VerdictFail
		notes = append(notes, "Triage-only alignment round: PASS is forbidden in triage_only mode; call formal verify_reverify (triage_only=false) to obtain PASS.")
	}
	if consumesRound && !modelEarlyEscalate && in.SubstantiveRound >= maxRounds && verdict == types.VerdictFail {
		verdict = types.VerdictEscalate
		notes = append(notes, fmt.Sprintf("Rule 3: reached max_rounds (%d); escalating option selection to human", maxRounds))
	}

	res.Verdict = verdict
	if len(notes) > 0 {
		res.GateNotes = append(res.GateNotes, notes...)
	}

	evidenceDigest := ComputeEvidenceDigest(EvidenceDigestInput{
		InspectedEvidence:      evs,
		ExecutedCmds:           res.Stage2CodeAndTests.CommandsRun,
		HostCommandOutputs:     in.HostCommandOutputs,
		InspectedStagedDigests: stagedDigests,
		InspectedStagedPaths:   stagedPaths,
	})

	return EvalOutput{
		Result:                   res,
		NeedsRule1Retry:          needsRule1Retry,
		UnverifiedFindingIDs:     unverified,
		ConsumesSubstantiveRound: consumesRound,
		GateNotes:                notes,
		PolicyVersion:            CurrentPolicyVersion,
		EvidenceDigest:           evidenceDigest,
	}
}
