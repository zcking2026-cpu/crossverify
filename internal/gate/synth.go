package gate

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"crossverify/internal/types"
)

type parsedLoc struct {
	file      string
	startLine int
	endLine   int
}

func parseLocationRange(loc string) parsedLoc {
	loc = strings.TrimSpace(loc)
	file, isInline := extractLocationFile(loc)
	if isInline {
		return parsedLoc{file: strings.ToLower(loc)}
	}
	pl := parsedLoc{file: file}
	if idx := strings.LastIndex(loc, ":"); idx > 1 {
		tail := loc[idx+1:]
		if dash := strings.Index(tail, "-"); dash > 0 {
			s, err1 := strconv.Atoi(tail[:dash])
			e, err2 := strconv.Atoi(tail[dash+1:])
			if err1 == nil && err2 == nil {
				pl.startLine = s
				pl.endLine = e
			}
		} else if n, err := strconv.Atoi(tail); err == nil {
			pl.startLine = n
			pl.endLine = n
		}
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

	type taggedFinding struct {
		model   string
		finding types.Finding
		loc     parsedLoc
	}
	var all []taggedFinding
	reqCmdSeen := map[string]bool{}

	for _, alias := range order {
		if errMsg, failed := failedModels[alias]; failed {
			report.FailedModels[alias] = errMsg
			continue
		}
		res, ok := perModel[alias]
		if !ok || res == nil {
			continue
		}
		// Copy findings with namespaced IDs for unambiguous multi-model attribution.
		cp := *res
		cp.Findings = make([]types.Finding, len(res.Findings))
		for i, f := range res.Findings {
			f.ID = namespaceFindingID(alias, f.ID)
			cp.Findings[i] = f
			all = append(all, taggedFinding{
				model:   alias,
				finding: f,
				loc:     parseLocationRange(f.Location),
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

	// Deterministic clustering of overlapping findings across >=2 distinct models.
	used := make([]bool, len(all))
	consensusSeq := 0
	for i := 0; i < len(all); i++ {
		if used[i] {
			continue
		}
		cluster := []int{i}
		modelsInCluster := map[string]bool{all[i].model: true}
		for j := i + 1; j < len(all); j++ {
			if used[j] || modelsInCluster[all[j].model] {
				continue
			}
			if all[i].finding.Stage == all[j].finding.Stage && locationsOverlap(all[i].loc, all[j].loc) {
				cluster = append(cluster, j)
				modelsInCluster[all[j].model] = true
			}
		}
		if len(modelsInCluster) >= 2 {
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

	// Detect direct disagreements across participating models.
	hasPass := false
	hasFail := false
	hasNeedsEvidence := false
	hasEscalate := false
	for _, v := range report.PerModelVerdicts {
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

	// Unanimous gate precedence: ESCALATE (or failed model) > FAIL > NEEDS_HOST_EVIDENCE > PASS.
	switch {
	case len(report.FailedModels) > 0 || hasEscalate || len(report.PerModelVerdicts) == 0:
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
