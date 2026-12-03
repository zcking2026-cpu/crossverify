package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"sort"
	"strings"

	"crossverify/internal/types"
)

// ReviewerProvenance captures a participating reviewer's policy version and evidence digest.
type ReviewerProvenance struct {
	Alias          string
	PolicyVersion  string
	EvidenceDigest string
}

// ComputeMultiModelEvidenceDigest returns a canonical SHA-256 hex digest over
// participating reviewers' provenance records, sorted by alias.
func ComputeMultiModelEvidenceDigest(provenances map[string]ReviewerProvenance) string {
	h := sha256.New()
	_, _ = io.WriteString(h, "crossverify:multi_model_provenance:v1\n")
	keys := make([]string, 0, len(provenances))
	for k := range provenances {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	writeIntLine(h, len(keys))
	for _, k := range keys {
		p := provenances[k]
		writeLenStr(h, k)
		writeLenStr(h, p.Alias)
		writeLenStr(h, p.PolicyVersion)
		writeLenStr(h, p.EvidenceDigest)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func parseLocationRangeWithFacts(loc string, facts PathFactsView, hasWorkspaceRoot bool) parsedLoc {
	pl, ok := parseLocationWithFacts(loc, facts, hasWorkspaceRoot)
	if !ok {
		return parsedLoc{file: strings.ToLower(strings.TrimSpace(loc))}
	}
	return pl
}

func locationsOverlap(a, b parsedLoc) bool {
	if a.file == "" || b.file == "" || a.file != b.file {
		return false
	}
	return rangesOverlap(a.startLine, a.endLine, b.startLine, b.endLine, 5)
}

func namespaceFindingID(alias, id string) string {
	prefix := alias + ":"
	if strings.HasPrefix(id, prefix) {
		return id
	}
	return prefix + id
}

// SynthesizeMultiModel performs deterministic Go correlation across multiple reviewer results
// without an extra LLM call, preserving 100% of raw per-model verdicts and single-model catches.
func SynthesizeMultiModel(perModel map[string]*types.RoundResult, modelOrder []string, failedModels map[string]string) types.SynthesizedReport {
	return SynthesizeMultiModelForWorkspace(perModel, modelOrder, failedModels, "", nil)
}

// SynthesizeMultiModelForWorkspace pre-captures workspace path facts and delegates to
// the pure SynthesizeMultiModelWithFacts decision synthesizer.
func SynthesizeMultiModelForWorkspace(perModel map[string]*types.RoundResult, modelOrder []string, failedModels map[string]string, workspaceRoot string, usedModels map[string]string) types.SynthesizedReport {
	facts := CaptureSynthPathFacts(workspaceRoot, perModel)
	return SynthesizeMultiModelWithFacts(perModel, modelOrder, failedModels, usedModels, facts)
}

// SynthesizeMultiModelWithFacts performs pure, deterministic multi-model correlation using
// pre-captured PathFactsView (zero live filesystem I/O) without mutating or aliasing caller inputs.
func SynthesizeMultiModelWithFacts(perModel map[string]*types.RoundResult, modelOrder []string, failedModels map[string]string, usedModels map[string]string, facts PathFactsView) types.SynthesizedReport {
	hasWorkspaceRoot := factsHasWorkspaceRoot(facts)
	if facts == nil {
		facts = emptyPathFactsView{hasWorkspaceRoot: false}
	}

	order := modelOrder
	if len(order) == 0 {
		for k := range perModel {
			order = append(order, k)
		}
		for k := range failedModels {
			if _, ok := perModel[k]; !ok {
				order = append(order, k)
			}
		}
		sort.Strings(order)
	}

	report := types.SynthesizedReport{
		PerModelVerdicts:    map[string]types.Verdict{},
		PerModelResults:     map[string]*types.RoundResult{},
		FailedModels:        map[string]string{},
		ConsensusIssues:     []types.CorrelationGroup{},
		SingleModelCatches:  []types.SingleModelCatch{},
		DirectDisagreements: []types.Disagreement{},
	}
	if len(usedModels) > 0 {
		report.UsedModels = map[string]string{}
		for k, v := range usedModels {
			report.UsedModels[k] = v
		}
	}

	effectiveModelFor := func(alias string) string {
		if m := strings.TrimSpace(usedModels[alias]); m != "" {
			return strings.ToLower(m)
		}
		return strings.ToLower(alias)
	}

	type taggedFinding struct {
		model          string
		effectiveModel string
		finding        types.Finding
		loc            parsedLoc
	}
	compareTaggedFindings := func(a, b taggedFinding) int {
		if a.loc.isInline != b.loc.isInline {
			if !a.loc.isInline && b.loc.isInline {
				return -1
			}
			return 1
		}
		if c := compareStrings(a.loc.file, b.loc.file); c != 0 {
			return c
		}
		if a.loc.startLine != b.loc.startLine {
			if a.loc.startLine < b.loc.startLine {
				return -1
			}
			return 1
		}
		if a.loc.endLine != b.loc.endLine {
			if a.loc.endLine < b.loc.endLine {
				return -1
			}
			return 1
		}
		if c := compareStrings(a.finding.Location, b.finding.Location); c != 0 {
			return c
		}
		if a.finding.Stage != b.finding.Stage {
			if a.finding.Stage < b.finding.Stage {
				return -1
			}
			return 1
		}
		if sa, sb := severityRank(a.finding.Severity), severityRank(b.finding.Severity); sa != sb {
			if sa > sb {
				return -1
			}
			return 1
		}
		if c := compareStrings(a.finding.ID, b.finding.ID); c != 0 {
			return c
		}
		if c := compareStrings(a.finding.Summary, b.finding.Summary); c != 0 {
			return c
		}
		return compareFindingsCanonical(a.finding, b.finding)
	}

	var all []taggedFinding
	reqCmdBest := map[string]string{}
	seenEffective := map[string]string{} // effectiveModel -> first alias
	duplicateEffective := false

	for _, alias := range order {
		if errMsg, failed := failedModels[alias]; failed {
			report.FailedModels[alias] = errMsg
			continue
		}
		res, ok := perModel[alias]
		if !ok || res == nil {
			continue
		}
		eff := effectiveModelFor(alias)
		if firstAlias, dup := seenEffective[eff]; dup {
			duplicateEffective = true
			report.DirectDisagreements = append(report.DirectDisagreements, types.Disagreement{
				Area: "duplicate_effective_model",
				Note: fmt.Sprintf("Reviewer slots %q and %q both evaluated using effective model %q after failover; results cannot count as independent multi-model consensus.", firstAlias, alias, eff),
			})
		} else {
			seenEffective[eff] = alias
		}

		// Deep-copy per-model result and canonically sort per-model findings BEFORE clustering.
		cp := cloneRoundResult(res)
		modelTagged := make([]taggedFinding, len(cp.Findings))
		for i, f := range cp.Findings {
			f.ID = namespaceFindingID(alias, f.ID)
			modelTagged[i] = taggedFinding{
				model:          alias,
				effectiveModel: eff,
				finding:        f,
				loc:            parseLocationRangeWithFacts(f.Location, facts, hasWorkspaceRoot),
			}
		}
		sort.Slice(modelTagged, func(i, j int) bool {
			return compareTaggedFindings(modelTagged[i], modelTagged[j]) < 0
		})
		for i, tf := range modelTagged {
			cp.Findings[i] = tf.finding
		}
		all = append(all, modelTagged...)

		report.PerModelVerdicts[alias] = cp.Verdict
		report.PerModelResults[alias] = cp
		for _, cmd := range cp.Stage2CodeAndTests.RequestedHostCommands {
			nc := normalizeCmd(cmd)
			if nc == "" {
				continue
			}
			trimmed := strings.TrimSpace(cmd)
			if cur, exists := reqCmdBest[nc]; !exists || trimmed < cur {
				reqCmdBest[nc] = trimmed
			}
		}
	}
	if len(reqCmdBest) > 0 {
		report.AllRequestedHostCmds = make([]string, 0, len(reqCmdBest))
		for _, rep := range reqCmdBest {
			report.AllRequestedHostCmds = append(report.AllRequestedHostCmds, rep)
		}
		sort.Strings(report.AllRequestedHostCmds)
	}

	// Deterministic clustering of overlapping findings across >=2 distinct effective models.
	used := make([]bool, len(all))
	consensusSeq := 0
	for i := 0; i < len(all); i++ {
		if used[i] {
			continue
		}
		cluster := []int{i}
		effInCluster := map[string]bool{all[i].effectiveModel: true}
		for j := i + 1; j < len(all); j++ {
			if used[j] || effInCluster[all[j].effectiveModel] {
				continue
			}
			if all[i].finding.Stage == all[j].finding.Stage && locationsOverlap(all[i].loc, all[j].loc) {
				cluster = append(cluster, j)
				effInCluster[all[j].effectiveModel] = true
			}
		}
		if len(effInCluster) >= 2 {
			consensusSeq++
			var ids []string
			var models []string
			maxSev := all[i].finding.Severity
			for _, idx := range cluster {
				used[idx] = true
				ids = append(ids, all[idx].finding.ID)
				models = append(models, all[idx].model)
				if severityRank(all[idx].finding.Severity) > severityRank(maxSev) {
					maxSev = all[idx].finding.Severity
				}
			}
			report.ConsensusIssues = append(report.ConsensusIssues, types.CorrelationGroup{
				ID:         fmt.Sprintf("C-%03d", consensusSeq),
				Location:   all[i].finding.Location,
				Stage:      all[i].finding.Stage,
				Severity:   maxSev,
				FindingIDs: ids,
				Models:     models,
			})
		}
	}

	for i, tf := range all {
		if !used[i] {
			report.SingleModelCatches = append(report.SingleModelCatches, types.SingleModelCatch{
				ModelAlias: tf.model,
				Finding:    tf.finding,
			})
		}
	}

	// Detect direct disagreements across participating models (verdict split OR option recommendation split).
	hasPass := false
	hasFail := false
	hasNeedsEvidence := false
	hasEscalate := false
	optionPicks := map[string]string{} // alias -> recommended_option
	uniquePicks := map[string]bool{}
	for _, alias := range order {
		v, ok := report.PerModelVerdicts[alias]
		if !ok {
			continue
		}
		switch v {
		case types.VerdictPass:
			hasPass = true
		case types.VerdictFail:
			hasFail = true
		case types.VerdictNeedsHostEvidence:
			hasNeedsEvidence = true
		case types.VerdictEscalate:
			hasEscalate = true
		}
		if res := report.PerModelResults[alias]; res != nil && res.OptionEvaluation != nil {
			if pick := strings.TrimSpace(res.OptionEvaluation.RecommendedOption); pick != "" && v == types.VerdictPass {
				optionPicks[alias] = pick
				uniquePicks[pick] = true
			}
		}
	}
	if hasPass && (hasFail || hasEscalate) {
		mv := map[string]types.Verdict{}
		for k, v := range report.PerModelVerdicts {
			mv[k] = v
		}
		report.DirectDisagreements = append(report.DirectDisagreements, types.Disagreement{
			Area:          "overall_verdict",
			ModelVerdicts: mv,
			Note:          "Models disagreed on overall PASS vs FAIL/ESCALATE verdict; unanimous gate requires resolving all blocking findings.",
		})
	}
	optionSplit := len(uniquePicks) >= 2
	if optionSplit {
		mv := map[string]types.Verdict{}
		var parts []string
		for _, alias := range order {
			if pick, ok := optionPicks[alias]; ok {
				mv[alias] = report.PerModelVerdicts[alias]
				parts = append(parts, fmt.Sprintf("%s=%s", alias, pick))
			}
		}
		report.DirectDisagreements = append(report.DirectDisagreements, types.Disagreement{
			Area:          "recommended_option",
			ModelVerdicts: mv,
			Note:          fmt.Sprintf("Reviewers recommended different options (%s); escalating to human for final choice.", strings.Join(parts, ", ")),
		})
	}

	// Unanimous gate precedence: ESCALATE (or failed/duplicate/option-split model) > FAIL > NEEDS_HOST_EVIDENCE > PASS.
	switch {
	case len(report.FailedModels) > 0 || hasEscalate || optionSplit || duplicateEffective || len(report.PerModelVerdicts) == 0:
		report.AggregateVerdict = types.VerdictEscalate
	case hasFail:
		report.AggregateVerdict = types.VerdictFail
	case hasNeedsEvidence:
		report.AggregateVerdict = types.VerdictNeedsHostEvidence
	default:
		report.AggregateVerdict = types.VerdictPass
	}

	return report
}
