package prompts

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"crossverify/internal/types"
)

var jsonFenceRe = regexp.MustCompile("(?s)```(?:json)?\\s*(\\{.*?\\})\\s*```")

type jsonCandidate struct {
	text   string
	endPos int
	fenced bool
}

func collectJSONCandidates(raw string) []jsonCandidate {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	var cands []jsonCandidate
	seenIdx := map[string]int{}
	add := func(s string, endPos int, fenced bool) {
		s = strings.TrimSpace(s)
		if s == "" || !json.Valid([]byte(s)) {
			return
		}
		if idx, exists := seenIdx[s]; exists {
			// Retain the latest source position when the final report repeats an earlier JSON object.
			if endPos > cands[idx].endPos {
				cands[idx].endPos = endPos
			}
			if fenced {
				cands[idx].fenced = true
			}
			return
		}
		seenIdx[s] = len(cands)
		cands = append(cands, jsonCandidate{text: s, endPos: endPos, fenced: fenced})
	}

	if strings.HasPrefix(trimmed, "{") && json.Valid([]byte(trimmed)) {
		add(trimmed, len(trimmed), true)
		return cands
	}

	// Collect fenced JSON blocks with end offset.
	matches := jsonFenceRe.FindAllStringSubmatchIndex(trimmed, -1)
	for _, m := range matches {
		if len(m) >= 4 {
			add(trimmed[m[2]:m[3]], m[1], true)
		}
	}

	// Scan all balanced top-level JSON objects in raw prose with end offset.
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
			add(trimmed[start:endIdx+1], endIdx+1, false)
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
	return cands
}

func isAuthoritativeCandidate(jsonStr string) bool {
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(jsonStr), &top); err != nil {
		return false
	}
	for k := range top {
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "verdict", "findings", "stage1_plan_checks", "option_evaluation":
			return true
		}
	}
	return false
}

// rejectDuplicateJSONKeys rejects case-insensitive duplicate member keys within any
// JSON object (preventing repeated "findings"/"verdict" keys from silently overwriting).
func rejectDuplicateJSONKeys(jsonStr string) error {
	dec := json.NewDecoder(bytes.NewReader([]byte(jsonStr)))
	return checkDuplicateKeysValue(dec)
}

func checkDuplicateKeysValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		// Use strings.EqualFold (Unicode simple case folding) to match Go encoding/json's exact
		// case-insensitive struct field decoding (including long-s \u017f -> s and Kelvin \u212a -> k).
		var seenKeys []string
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kTok.(string)
			if !ok {
				return fmt.Errorf("expected object key, got %T", kTok)
			}
			for _, prev := range seenKeys {
				if strings.EqualFold(prev, key) {
					return fmt.Errorf("duplicate JSON object key %q (conflicts with %q)", key, prev)
				}
			}
			seenKeys = append(seenKeys, key)
			if err := checkDuplicateKeysValue(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token() // consume '}'
		return err
	case '[':
		for dec.More() {
			if err := checkDuplicateKeysValue(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token() // consume ']'
		return err
	}
	return nil
}

func ParseRoundResult(raw string) (*types.RoundResult, error) {
	return ParseRoundResultForAuditType(raw, "")
}

// ParseRoundResultForAuditType parses and validates a RoundResult JSON payload with
// scene-specific enforcement: code_delivery requires a non-empty stage2_code_and_tests.test_integrity_status
// enum so omissions trigger parser correction rather than consuming a substantive round, while
// non-code audit types default empty test_integrity_status to "N/A" (F-017).
func ParseRoundResultForAuditType(raw string, auditType types.AuditType) (*types.RoundResult, error) {
	cands := collectJSONCandidates(raw)
	if len(cands) == 0 {
		return nil, errors.New("no valid JSON object found in model output")
	}

	var auth []jsonCandidate
	for _, c := range cands {
		if isAuthoritativeCandidate(c.text) {
			auth = append(auth, c)
		}
	}
	if len(auth) == 0 {
		return nil, errors.New("no authoritative RoundResult JSON object found in model output")
	}
	// Pick the latest authoritative RoundResult candidate by end position (preferring fenced on tie).
	sort.Slice(auth, func(i, j int) bool {
		if auth[i].endPos != auth[j].endPos {
			return auth[i].endPos > auth[j].endPos
		}
		return auth[i].fenced && !auth[j].fenced
	})
	// Authoritative candidate validation error is final — never fall back to an earlier fragment!
	res, err := parseRoundResultCandidate(auth[0].text)
	if err != nil {
		return nil, err
	}
	if auditType == types.AuditCodeDelivery {
		if res.Stage2CodeAndTests.TestIntegrityStatus == "" {
			return nil, fmt.Errorf("code_delivery requires non-empty stage2_code_and_tests.test_integrity_status (SOLID|SUSPECT|CHEATING|N/A)")
		}
	} else if auditType != "" && res.Stage2CodeAndTests.TestIntegrityStatus == "" {
		res.Stage2CodeAndTests.TestIntegrityStatus = "N/A"
	}
	return res, nil
}

type rawStage2Result struct {
	TestIntegrityStatus   string                        `json:"test_integrity_status,omitempty"`
	CommandsRun           []types.ExecutedCommandResult `json:"commands_run"`
	RequestedHostCommands []string                      `json:"requested_host_commands"`
	Findings              []json.RawMessage             `json:"findings"`
}

type rawStage3Result struct {
	Findings []json.RawMessage `json:"findings"`
}

type rawRoundResult struct {
	Verdict                  types.Verdict            `json:"verdict"`
	Summary                  string                   `json:"summary,omitempty"`
	DerivedInvariants        []types.DerivedInvariant `json:"derived_invariants"`
	Stage1PlanChecks         []types.Stage1Check      `json:"stage1_plan_checks"`
	Stage2CodeAndTests       rawStage2Result          `json:"stage2_code_and_tests"`
	Stage3SecurityInvariants rawStage3Result          `json:"stage3_security_invariants"`
	OptionEvaluation         *types.OptionEvaluation  `json:"option_evaluation,omitempty"`
	Findings                 []types.Finding          `json:"findings"`
	GateNotes                []string                 `json:"gate_notes,omitempty"`
}

func normalizeFindingFields(f *types.Finding) error {
	f.ID = strings.TrimSpace(f.ID)
	if strings.TrimSpace(f.Location) == "" {
		f.Location = ""
	}
	f.OptionID = strings.TrimSpace(f.OptionID)
	f.Severity = types.Severity(strings.ToUpper(strings.TrimSpace(string(f.Severity))))
	switch f.Severity {
	case types.SeverityCritical, types.SeverityHigh, types.SeverityMedium, types.SeverityLow:
	default:
		return fmt.Errorf("finding %s has invalid severity %q", f.ID, f.Severity)
	}
	f.Status = types.FindingStatus(strings.ToUpper(strings.TrimSpace(string(f.Status))))
	if f.Status == "" {
		f.Status = types.StatusOpen
	}
	switch f.Status {
	case types.StatusOpen, types.StatusFixed, types.StatusWithdrawn, types.StatusDisputed, types.StatusRegressed:
	default:
		return fmt.Errorf("finding %s has invalid status %q", f.ID, f.Status)
	}
	return nil
}

func findingsConflict(a, b types.Finding) string {
	if a.Severity != b.Severity {
		return fmt.Sprintf("severity %s vs %s", a.Severity, b.Severity)
	}
	if a.Status != b.Status {
		return fmt.Sprintf("status %s vs %s", a.Status, b.Status)
	}
	if a.Stage != 0 && b.Stage != 0 && a.Stage != b.Stage {
		return fmt.Sprintf("stage %d vs %d", a.Stage, b.Stage)
	}
	if a.Location != b.Location {
		return fmt.Sprintf("location %q vs %q", a.Location, b.Location)
	}
	if a.OptionID != b.OptionID {
		return fmt.Sprintf("option_id %q vs %q", a.OptionID, b.OptionID)
	}
	return ""
}

func parseRoundResultCandidate(jsonStr string) (*types.RoundResult, error) {
	if err := rejectDuplicateJSONKeys(jsonStr); err != nil {
		return nil, fmt.Errorf("ambiguous RoundResult JSON: %w", err)
	}

	var raw rawRoundResult
	if err := json.Unmarshal([]byte(jsonStr), &raw); err != nil {
		return nil, fmt.Errorf("unmarshal RoundResult: %w", err)
	}

	res := types.RoundResult{
		Verdict:           types.Verdict(strings.ToUpper(strings.TrimSpace(string(raw.Verdict)))),
		Summary:           raw.Summary,
		DerivedInvariants: raw.DerivedInvariants,
		Stage1PlanChecks:  raw.Stage1PlanChecks,
		Stage2CodeAndTests: types.Stage2Result{
			TestIntegrityStatus:   strings.ToUpper(strings.TrimSpace(raw.Stage2CodeAndTests.TestIntegrityStatus)),
			CommandsRun:           raw.Stage2CodeAndTests.CommandsRun,
			RequestedHostCommands: raw.Stage2CodeAndTests.RequestedHostCommands,
			Findings:              []types.Finding{},
		},
		Stage3SecurityInvariants: types.Stage3Result{
			Findings: []types.Finding{},
		},
		OptionEvaluation: raw.OptionEvaluation,
		Findings:         make([]types.Finding, 0, len(raw.Findings)),
		GateNotes:        raw.GateNotes,
	}

	switch res.Verdict {
	case types.VerdictPass, types.VerdictFail, types.VerdictNeedsHostEvidence, types.VerdictEscalate:
	default:
		return nil, fmt.Errorf("invalid verdict %q", res.Verdict)
	}

	// Process top-level findings first, rejecting duplicate explicit IDs.
	byID := map[string]types.Finding{}
	idxByID := map[string]int{}
	topExplicitIDs := map[string]bool{}
	for _, f := range raw.Findings {
		if err := normalizeFindingFields(&f); err != nil {
			return nil, err
		}
		if f.ID != "" {
			if _, dup := byID[f.ID]; dup {
				return nil, fmt.Errorf("duplicate finding ID %q in top-level findings[]", f.ID)
			}
			byID[f.ID] = f
			idxByID[f.ID] = len(res.Findings)
			topExplicitIDs[f.ID] = true
		}
		res.Findings = append(res.Findings, f)
	}

	// Tolerant decoding for legacy/model-nested stage2.findings and stage3.findings:
	// accept either string ID cross-references (validated against top-level findings)
	// or full Finding objects (merged if new, rejected on material field conflict).
	type stageRef struct {
		stage int
		id    string
	}
	var refs []stageRef
	processNested := func(stage int, items []json.RawMessage) error {
		for idx, item := range items {
			trimmed := bytes.TrimSpace(item)
			if len(trimmed) == 0 {
				return fmt.Errorf("stage%d findings[%d] is empty", stage, idx)
			}
			switch trimmed[0] {
			case '"':
				var id string
				if err := json.Unmarshal(trimmed, &id); err != nil {
					return fmt.Errorf("stage%d findings[%d] invalid string reference: %w", stage, idx, err)
				}
				id = strings.TrimSpace(id)
				if id == "" {
					return fmt.Errorf("stage%d findings[%d] contains empty string ID reference", stage, idx)
				}
				refs = append(refs, stageRef{stage: stage, id: id})
			case '{':
				var f types.Finding
				if err := json.Unmarshal(trimmed, &f); err != nil {
					return fmt.Errorf("stage%d findings[%d] invalid Finding object: %w", stage, idx, err)
				}
				if f.Stage == 0 {
					f.Stage = stage
				}
				if err := normalizeFindingFields(&f); err != nil {
					return err
				}
				if f.ID != "" {
					if existing, exists := byID[f.ID]; exists {
						if diff := findingsConflict(existing, f); diff != "" {
							return fmt.Errorf("conflicting duplicate finding %q between top-level findings and stage%d (%s)", f.ID, stage, diff)
						}
						// F-022: Persist inferred stage onto canonical entry when top-level omitted stage (0)
						// so a conflicting second nested stage assignment is rejected rather than ignored.
						if existing.Stage == 0 && f.Stage != 0 {
							existing.Stage = f.Stage
							byID[f.ID] = existing
							if canonIdx, ok := idxByID[f.ID]; ok {
								res.Findings[canonIdx].Stage = f.Stage
							}
						}
						continue
					}
					byID[f.ID] = f
					idxByID[f.ID] = len(res.Findings)
				}
				res.Findings = append(res.Findings, f)
			default:
				return fmt.Errorf("stage%d findings[%d] must be a Finding object or finding ID string", stage, idx)
			}
		}
		return nil
	}
	if err := processNested(2, raw.Stage2CodeAndTests.Findings); err != nil {
		return nil, err
	}
	if err := processNested(3, raw.Stage3SecurityInvariants.Findings); err != nil {
		return nil, err
	}

	// Assign collision-free IDs to any legacy findings missing an explicit ID.
	nextSeq := 1
	for i := range res.Findings {
		if res.Findings[i].ID == "" {
			for {
				cand := fmt.Sprintf("F-%03d", nextSeq)
				nextSeq++
				if _, used := byID[cand]; !used {
					res.Findings[i].ID = cand
					byID[cand] = res.Findings[i]
					break
				}
			}
		}
	}

	// Final uniqueness verification across normalized ledger.
	finalSeen := map[string]bool{}
	for _, f := range res.Findings {
		if finalSeen[f.ID] {
			return nil, fmt.Errorf("duplicate normalized finding ID %q", f.ID)
		}
		finalSeen[f.ID] = true
	}

	// Verify every nested string ID reference resolves strictly to an explicitly submitted top-level finding
	// (never accidentally resolving to an anonymous auto-generated ID or nested-only object).
	for _, r := range refs {
		if !topExplicitIDs[r.id] {
			return nil, fmt.Errorf("unresolved finding ID reference %q in stage%d findings; emit the full Finding object with explicit ID in top-level findings[]", r.id, r.stage)
		}
	}

	// Validate Stage 1 plan checks.
	for i := range res.Stage1PlanChecks {
		c := &res.Stage1PlanChecks[i]
		c.Requirement = strings.TrimSpace(c.Requirement)
		c.Status = strings.ToUpper(strings.TrimSpace(c.Status))
		if c.Requirement == "" {
			return nil, fmt.Errorf("stage1_plan_checks[%d] has empty requirement", i)
		}
		if strings.TrimSpace(c.Evidence) == "" {
			return nil, fmt.Errorf("stage1_plan_checks[%d] has empty evidence", i)
		}
		switch c.Status {
		case "IMPLEMENTED", "PARTIAL", "MISSING", "DIVERGED":
		default:
			return nil, fmt.Errorf("stage1_plan_checks[%d] has invalid status %q", i, c.Status)
		}
	}

	// Validate Stage 2 test_integrity_status when supplied.
	if st := res.Stage2CodeAndTests.TestIntegrityStatus; st != "" {
		switch st {
		case "SOLID", "SUSPECT", "CHEATING", "N/A":
		default:
			return nil, fmt.Errorf("invalid stage2 test_integrity_status %q", st)
		}
	}

	// Validate OptionEvaluation when present.
	if res.OptionEvaluation != nil {
		oe := res.OptionEvaluation
		oe.RecommendedOption = strings.TrimSpace(oe.RecommendedOption)
		oe.Rationale = strings.TrimSpace(oe.Rationale)
		oe.SuggestedAlternative = strings.TrimSpace(oe.SuggestedAlternative)
		if oe.Options == nil {
			oe.Options = []types.OptionAssessment{}
		}
		seenOpt := map[string]bool{}
		for i := range oe.Options {
			opt := &oe.Options[i]
			opt.OptionID = strings.TrimSpace(opt.OptionID)
			opt.Title = strings.TrimSpace(opt.Title)
			opt.Feasibility = strings.ToUpper(strings.TrimSpace(opt.Feasibility))
			if opt.OptionID == "" {
				return nil, fmt.Errorf("option_evaluation.options[%d] has empty option_id", i)
			}
			if seenOpt[opt.OptionID] {
				return nil, fmt.Errorf("duplicate option_id %q in option_evaluation.options", opt.OptionID)
			}
			seenOpt[opt.OptionID] = true
			switch opt.Feasibility {
			case "VIABLE", "RISKY", "INFEASIBLE":
			default:
				return nil, fmt.Errorf("option_evaluation.options[%q] has invalid feasibility %q", opt.OptionID, opt.Feasibility)
			}
			if opt.Pros == nil {
				opt.Pros = []string{}
			}
			if opt.Cons == nil {
				opt.Cons = []string{}
			}
			if opt.Dealbreakers == nil {
				opt.Dealbreakers = []string{}
			}
			if opt.CodebaseEvidence == nil {
				opt.CodebaseEvidence = []string{}
			}
		}
	}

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
	if res.Findings == nil {
		res.Findings = []types.Finding{}
	}

	return &res, nil
}
