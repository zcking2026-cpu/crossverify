package prompts

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"crossverify/internal/types"
)

var jsonFenceRe = regexp.MustCompile("(?s)```(?:json)?\\s*(\\{.*?\\})\\s*```")

func collectJSONCandidates(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	var cands []string
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] && json.Valid([]byte(s)) {
			seen[s] = true
			cands = append(cands, s)
		}
	}

	if strings.HasPrefix(trimmed, "{") {
		add(trimmed)
	}
	// Prefer fenced JSON blocks (reverse order so final summary block wins when multiple valid RoundResults exist).
	matches := jsonFenceRe.FindAllStringSubmatch(trimmed, -1)
	for i := len(matches) - 1; i >= 0; i-- {
		add(matches[i][1])
	}
	// Scan all balanced top-level JSON objects in raw prose.
	var balanced []string
	start := strings.IndexByte(trimmed, '{')
	for start >= 0 {
		depth := 0
		inStr := false
		escaped := false
		endIdx := -1
		for i := start; i < len(trimmed); i++ {
			ch := trimmed[i]
			if inStr {
				if escaped {
					escaped = false
				} else if ch == '\\' {
					escaped = true
				} else if ch == '"' {
					inStr = false
				}
				continue
			}
			switch ch {
			case '"':
				inStr = true
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					endIdx = i
				}
			}
			if endIdx >= 0 {
				break
			}
		}
		if endIdx > start {
			balanced = append(balanced, trimmed[start:endIdx+1])
			next := strings.IndexByte(trimmed[endIdx+1:], '{')
			if next < 0 {
				break
			}
			start = endIdx + 1 + next
		} else {
			next := strings.IndexByte(trimmed[start+1:], '{')
			if next < 0 {
				break
			}
			start = start + 1 + next
		}
	}
	for i := len(balanced) - 1; i >= 0; i-- {
		add(balanced[i])
	}
	return cands
}

func ParseRoundResult(raw string) (*types.RoundResult, error) {
	cands := collectJSONCandidates(raw)
	if len(cands) == 0 {
		return nil, errors.New("no valid JSON object found in model output")
	}
	var lastErr error
	for _, jsonStr := range cands {
		res, err := parseRoundResultCandidate(jsonStr)
		if err == nil {
			return res, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func parseRoundResultCandidate(jsonStr string) (*types.RoundResult, error) {
	var res types.RoundResult
	if err := json.Unmarshal([]byte(jsonStr), &res); err != nil {
		return nil, fmt.Errorf("unmarshal RoundResult: %w", err)
	}

	res.Verdict = types.Verdict(strings.ToUpper(strings.TrimSpace(string(res.Verdict))))
	switch res.Verdict {
	case types.VerdictPass, types.VerdictFail, types.VerdictNeedsHostEvidence, types.VerdictEscalate:
	default:
		return nil, fmt.Errorf("invalid verdict %q", res.Verdict)
	}

	// Merge any stage-nested findings into top-level findings if not already present by ID.
	seenID := map[string]bool{}
	for _, f := range res.Findings {
		if f.ID != "" {
			seenID[f.ID] = true
		}
	}
	appendUnique := func(stage int, list []types.Finding) {
		for _, f := range list {
			if f.Stage == 0 {
				f.Stage = stage
			}
			if f.ID != "" && seenID[f.ID] {
				continue
			}
			if f.ID != "" {
				seenID[f.ID] = true
			}
			res.Findings = append(res.Findings, f)
		}
	}
	appendUnique(2, res.Stage2CodeAndTests.Findings)
	appendUnique(3, res.Stage3SecurityInvariants.Findings)

	for i := range res.Findings {
		f := &res.Findings[i]
		if f.ID == "" {
			f.ID = fmt.Sprintf("F-%03d", i+1)
		}
		f.Severity = types.Severity(strings.ToUpper(strings.TrimSpace(string(f.Severity))))
		switch f.Severity {
		case types.SeverityCritical, types.SeverityHigh, types.SeverityMedium, types.SeverityLow:
		default:
			return nil, fmt.Errorf("finding %s has invalid severity %q", f.ID, f.Severity)
		}
		f.Status = types.FindingStatus(strings.ToUpper(strings.TrimSpace(string(f.Status))))
		if f.Status == "" {
			f.Status = types.StatusOpen
		}
		switch f.Status {
		case types.StatusOpen, types.StatusFixed, types.StatusWithdrawn, types.StatusDisputed, types.StatusRegressed:
		default:
			return nil, fmt.Errorf("finding %s has invalid status %q", f.ID, f.Status)
		}
	}

	for i := range res.Stage1PlanChecks {
		res.Stage1PlanChecks[i].Status = strings.ToUpper(strings.TrimSpace(res.Stage1PlanChecks[i].Status))
	}
	res.Stage2CodeAndTests.TestIntegrityStatus = strings.ToUpper(strings.TrimSpace(res.Stage2CodeAndTests.TestIntegrityStatus))

	// Normalize nil slices to empty slices for predictable JSON output.
	if res.DerivedInvariants == nil {
		res.DerivedInvariants = []types.DerivedInvariant{}
	}
	if res.Stage1PlanChecks == nil {
		res.Stage1PlanChecks = []types.Stage1Check{}
	}
	if res.Stage2CodeAndTests.CommandsRun == nil {
		res.Stage2CodeAndTests.CommandsRun = []types.ExecutedCommandResult{}
	}
	if res.Stage2CodeAndTests.RequestedHostCommands == nil {
		res.Stage2CodeAndTests.RequestedHostCommands = []string{}
	}
	if res.Stage2CodeAndTests.Findings == nil {
		res.Stage2CodeAndTests.Findings = []types.Finding{}
	}
	if res.Stage3SecurityInvariants.Findings == nil {
		res.Stage3SecurityInvariants.Findings = []types.Finding{}
	}
	if res.Findings == nil {
		res.Findings = []types.Finding{}
	}

	return &res, nil
}
