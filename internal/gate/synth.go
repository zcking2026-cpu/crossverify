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

func parseLocationRange(loc, workspaceRoot string) parsedLoc {
	pl, ok := parseLocation(loc, workspaceRoot)
	if !ok {
		return parsedLoc{file: strings.ToLower(strings.TrimSpace(loc))}
	}
	return pl
}

func locationsOverlap(a, b parsedLoc) bool {
	if a.file == "" || b.file == "" || a.file != b.file {
		return false
	}
	if a.startLine == 0 || b.startLine == 0 {
		return true
	}
	const tolerance = 5
	return a.startLine-tolerance <= b.endLine && b.startLine-tolerance <= a.endLine
}

func severityRank(s types.Severity) int {
	switch s {
	case types.SeverityCritical:
		return 4
	case types.SeverityHigh:
		return 3
	case types.SeverityMedium:
		return 2
	default:
		return 1
	}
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

// SynthesizeMultiModelForWorkspace adds canonical workspace-root location normalization,
// effective-model deduplication after failover, and option_selection recommendation consensus.
func SynthesizeMultiModelForWorkspace(perModel map[string]*types.RoundResult, modelOrder []string, failedModels map[string]string, workspaceRoot string, usedModels map[string]string) types.SynthesizedReport {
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
	var all []taggedFinding
	reqCmdSeen := map[string]bool{}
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

		// Copy findings with namespaced IDs for unambiguous multi-model attribution.
		cp := *res
		cp.Findings = make([]types.Finding, len(res.Findings))
		for i, f := range res.Findings {
			f.ID = namespaceFindingID(alias, f.ID)
			cp.Findings[i] = f
			all = append(all, taggedFinding{
				model:          alias,
				effectiveModel: eff,
				finding:        f,
				loc:            parseLocationRange(f.Location, workspaceRoot),
			})
		}
		report.PerModelVerdicts[alias] = cp.Verdict
		report.PerModelResults[alias] = &cp
		for _, cmd := range cp.Stage2CodeAndTests.RequestedHostCommands {
			nc := normalizeCmd(cmd)
			if nc != "" && !reqCmdSeen[nc] {
				reqCmdSeen[nc] = true
				report.AllRequestedHostCmds = append(report.AllRequestedHostCmds, cmd)
			}
		}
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
