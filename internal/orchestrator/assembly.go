package orchestrator

import (
	"encoding/json"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"crossverify/internal/gate"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func cloneBoolPtr(v *bool) *bool {
	if v == nil {
		return nil
	}
	cp := *v
	return &cp
}

func startRequestToPersistedSpec(req transport.StartAuditRequest) persistence.PersistedAuditSpec {
	var waitCopy *int
	if req.WaitSeconds != nil {
		w := *req.WaitSeconds
		waitCopy = &w
	}
	return persistence.PersistedAuditSpec{
		WorkspacePath:         req.WorkspacePath,
		Objective:             req.Objective,
		AuditType:             req.AuditType,
		DeliveryMode:          req.DeliveryMode,
		ArtifactPaths:         slices.Clone(req.ArtifactPaths),
		ArtifactText:          req.ArtifactText,
		PlanPath:              req.PlanPath,
		PlanText:              req.PlanText,
		DiffBase:              req.DiffBase,
		FocusPaths:            slices.Clone(req.FocusPaths),
		Options:               slices.Clone(req.Options),
		HostCommandOutputs:    slices.Clone(req.HostCommandOutputs),
		Models:                slices.Clone(req.Models),
		ReviewerCount:         req.ReviewerCount,
		TargetFamilies:        slices.Clone(req.TargetFamilies),
		CallerFamily:          req.CallerFamily,
		AllowSameFamily:       req.AllowSameFamily,
		ReasoningEffort:       req.ReasoningEffort,
		MaxTurns:              req.MaxTurns,
		WaitSeconds:           waitCopy,
		Detail:                req.Detail,
		Roles:                 slices.Clone(req.Roles),
		BaselineID:            req.BaselineID,
		CostBudgetUSD:         req.CostBudgetUSD,
		TaskType:              req.TaskType,
		WorkflowDepth:         req.WorkflowDepth,
		IncludeDiscovery:      cloneBoolPtr(req.IncludeDiscovery),
		IncludeImpactAnalysis: cloneBoolPtr(req.IncludeImpactAnalysis),
		AutonomyMode:          req.AutonomyMode,
		UseKnowledgeGraph:     cloneBoolPtr(req.UseKnowledgeGraph),
	}
}

func persistedSpecToPromptInput(spec persistence.PersistedAuditSpec) prompts.InitialAuditInput {
	return prompts.InitialAuditInput{
		Objective:          spec.Objective,
		AuditType:          spec.AuditType,
		DeliveryMode:       spec.DeliveryMode,
		ArtifactPaths:      spec.ArtifactPaths,
		ArtifactText:       spec.ArtifactText,
		PlanPath:           spec.PlanPath,
		PlanText:           spec.PlanText,
		DiffBase:           spec.DiffBase,
		FocusPaths:         spec.FocusPaths,
		Options:            spec.Options,
		HostCommandOutputs: spec.HostCommandOutputs,
	}
}

func reverifyRequestToPromptInput(req transport.ReverifyRequest) prompts.ReverifyInput {
	return prompts.ReverifyInput{
		AuthorResponse:     req.AuthorResponse,
		ArtifactPaths:      req.ArtifactPaths,
		Options:            req.Options,
		HostCommandOutputs: req.HostCommandOutputs,
		TriageOnly:         req.TriageOnly,
	}
}

func approvalToSummary(ha *persistence.HumanApproval) *transport.ApprovalSummary {
	if ha == nil {
		return nil
	}
	var bindingCopy *types.PassBinding
	if ha.Binding != nil {
		b := *ha.Binding
		b.FileHashes = maps.Clone(b.FileHashes)
		b.StagedFileHashes = maps.Clone(b.StagedFileHashes)
		b.DeletedFiles = slices.Clone(b.DeletedFiles)
		bindingCopy = &b
	}
	return &transport.ApprovalSummary{
		ApprovedAt:      ha.ApprovedAt,
		Reason:          ha.Reason,
		AcknowledgedIDs: slices.Clone(ha.AcknowledgedIDs),
		ApprovedByTTY:   ha.ApprovedByTTY,
		OriginalVerdict: ha.OriginalVerdict,
		Binding:         bindingCopy,
	}
}

func findingModuleGroup(loc string) string {
	s := strings.TrimSpace(loc)
	if s == "" {
		return "root"
	}
	lower := strings.ToLower(s)
	if lower == "inline" || strings.HasPrefix(lower, "inline:") {
		return "inline"
	}
	// Take the leading path token before any comma/whitespace prose.
	if idx := strings.IndexAny(s, " \t\r\n,"); idx >= 0 {
		s = s[:idx]
	}
	s = strings.Trim(s, "`'\"")
	if idx := strings.Index(s, "#"); idx >= 0 {
		s = s[:idx]
	}
	// Strip trailing :line / :start-end / :line:col suffixes while preserving Windows drive letters if any.
	for {
		colon := strings.LastIndex(s, ":")
		if colon <= 1 {
			break
		}
		tail := s[colon+1:]
		allLineChars := len(tail) > 0
		for i := 0; i < len(tail); i++ {
			ch := tail[i]
			if (ch < '0' || ch > '9') && ch != '-' {
				allLineChars = false
				break
			}
		}
		if !allLineChars {
			break
		}
		s = s[:colon]
	}
	s = strings.ReplaceAll(s, "\\", "/")
	isDirHint := strings.HasSuffix(s, "/")
	s = strings.TrimLeft(s, "/")
	for strings.HasPrefix(s, "./") {
		s = strings.TrimPrefix(s, "./")
	}
	s = strings.TrimSuffix(s, "/")
	if s == "" || s == "." {
		return "root"
	}
	dir := s
	if !isDirHint {
		dir = filepath.ToSlash(filepath.Dir(s))
	}
	if dir == "" || dir == "." || dir == "/" {
		return "root"
	}
	parts := strings.Split(dir, "/")
	if len(parts) >= 2 {
		return parts[0] + "/" + parts[1]
	}
	return parts[0]
}

func summarizeUnresolvedBlockers(report *types.RoundResult, multi *types.SynthesizedReport, reviewers []string) (int, map[string][]string) {
	blockingCount := 0
	rawGroups := map[string][]string{}
	seenInGroup := map[string]map[string]bool{}
	record := func(prefix string, f types.Finding) {
		if !gate.IsUnresolvedFindingStatus(f.Status) {
			return
		}
		if f.Severity != types.SeverityCritical && f.Severity != types.SeverityHigh {
			return
		}
		blockingCount++
		grp := findingModuleGroup(f.Location)
		id := strings.TrimSpace(f.ID)
		if prefix != "" {
			id = prefix + id
		}
		if id == "" {
			id = "(unnamed)"
		}
		if seenInGroup[grp] == nil {
			seenInGroup[grp] = map[string]bool{}
		}
		if !seenInGroup[grp][id] {
			seenInGroup[grp][id] = true
			rawGroups[grp] = append(rawGroups[grp], id)
		}
	}
	if report != nil {
		for _, f := range report.Findings {
			record("", f)
		}
	} else if multi != nil {
		for _, alias := range reviewers {
			if mr := multi.PerModelResults[alias]; mr != nil {
				for _, f := range mr.Findings {
					record(alias+":", f)
				}
			}
		}
	}
	if len(rawGroups) < 2 {
		return blockingCount, nil
	}
	return blockingCount, rawGroups
}

func buildCompactAuditSummary(resp *transport.AuditResponse) *transport.CompactAuditSummary {
	if resp == nil {
		return nil
	}
	counts := map[string]int{
		"CRITICAL": 0,
		"HIGH":     0,
		"MEDIUM":   0,
		"LOW":      0,
	}
	var blockers []string
	var requestedHostCmds []string
	var optionEval *types.OptionEvaluation
	var perModelOptEvals map[string]*types.OptionEvaluation
	var gateNotes []string
	summary := ""

	addFinding := func(prefix string, f types.Finding) {
		if !gate.IsUnresolvedFindingStatus(f.Status) {
			return
		}
		sev := strings.ToUpper(strings.TrimSpace(string(f.Severity)))
		if _, ok := counts[sev]; ok {
			counts[sev]++
		}
		if f.Severity == types.SeverityCritical || f.Severity == types.SeverityHigh {
			loc := strings.TrimSpace(f.Location)
			if loc == "" {
				loc = "(no location)"
			}
			line := fmt.Sprintf("%s[%s][%s] %s — %s", prefix, f.ID, sev, loc, strings.TrimSpace(f.Summary))
			if mf := strings.TrimSpace(f.MinimalFix); mf != "" {
				line += " | minimal_fix: " + mf
			}
			blockers = append(blockers, line)
		}
	}

	if resp.Report != nil {
		summary = resp.Report.Summary
		for _, f := range resp.Report.Findings {
			addFinding("", f)
		}
		for _, chk := range resp.Report.Stage1PlanChecks {
			st := strings.ToUpper(strings.TrimSpace(chk.Status))
			if st == "MISSING" || st == "PARTIAL" || st == "DIVERGED" {
				blockers = append(blockers, fmt.Sprintf("[Stage1:%s] %s", st, strings.TrimSpace(chk.Requirement)))
			}
		}
		if len(resp.Report.Stage2CodeAndTests.RequestedHostCommands) > 0 {
			requestedHostCmds = append([]string{}, resp.Report.Stage2CodeAndTests.RequestedHostCommands...)
		}
		if resp.AuditType == types.AuditOptionSelection && resp.Report.OptionEvaluation != nil {
			optionEval = resp.Report.OptionEvaluation
		}
		gateNotes = append(gateNotes, resp.Report.GateNotes...)
	} else if resp.MultiModelReport != nil {
		var parts []string
		for _, alias := range resp.Reviewers {
			if v, ok := resp.MultiModelReport.PerModelVerdicts[alias]; ok {
				parts = append(parts, fmt.Sprintf("%s=%s", alias, v))
			}
			if mr := resp.MultiModelReport.PerModelResults[alias]; mr != nil {
				for _, f := range mr.Findings {
					addFinding(alias+":", f)
				}
				for _, chk := range mr.Stage1PlanChecks {
					st := strings.ToUpper(strings.TrimSpace(chk.Status))
					if st == "MISSING" || st == "PARTIAL" || st == "DIVERGED" {
						blockers = append(blockers, fmt.Sprintf("[%s:Stage1:%s] %s", alias, st, strings.TrimSpace(chk.Requirement)))
					}
				}
				if resp.AuditType == types.AuditOptionSelection && mr.OptionEvaluation != nil {
					if perModelOptEvals == nil {
						perModelOptEvals = map[string]*types.OptionEvaluation{}
					}
					perModelOptEvals[alias] = mr.OptionEvaluation
				}
				gateNotes = append(gateNotes, mr.GateNotes...)
			}
		}
		if len(resp.MultiModelReport.AllRequestedHostCmds) > 0 {
			requestedHostCmds = append([]string{}, resp.MultiModelReport.AllRequestedHostCmds...)
		}
		summary = strings.Join(parts, ", ")
	}

	var fixGroups map[string][]string
	if resp.Status == types.JobCompleted && resp.Verdict == types.VerdictFail {
		_, fixGroups = summarizeUnresolvedBlockers(resp.Report, resp.MultiModelReport, resp.Reviewers)
	}

	return &transport.CompactAuditSummary{
		Summary:                   summary,
		SeverityCounts:            counts,
		BlockingSummaries:         blockers,
		SuggestedFixGroups:        fixGroups,
		RequestedHostCommands:     requestedHostCmds,
		OptionEvaluation:          optionEval,
		PerModelOptionEvaluations: perModelOptEvals,
		GateNotes:                 gateNotes,
		DetailHint:                "Pass detail='full' to verify_status or read session_path for the complete report.",
	}
}

func buildAuditResponse(sess *persistence.Session) *transport.AuditResponse {
	resp := &transport.AuditResponse{
		AuditID:          sess.AuditID,
		Status:           sess.Status,
		AuditType:        sess.AuditType,
		DeliveryMode:     sess.DeliveryMode,
		HostFamily:       sess.HostFamily,
		Reviewers:        sess.ReviewerOrder,
		Round:            sess.TotalRounds,
		SubstantiveRound: sess.SubstantiveRound,
		TriageOnly:       sess.LastRoundTriageOnly,
		MaxRounds:        sess.MaxRounds,
		Verdict:          sess.LatestVerdict,
		Report:           sess.LatestSingle,
		MultiModelReport: sess.LatestReport,
		HumanApproval:    approvalToSummary(sess.HumanApproval),
		LatestTelemetry:  sess.LatestTelemetry,
		Warnings:         sess.Warnings,
		Error:            sess.LastError,
	}
	if len(sess.Request.Roles) > 0 {
		resp.Roles = slices.Clone(sess.Request.Roles)
	}
	if sess.WorkflowPlan != nil {
		wp := types.CloneEffectiveWorkflowPlan(*sess.WorkflowPlan)
		resp.WorkflowPlan = &wp
	}
	if sess.CumulativeUsage.Calls > 0 {
		cu := sess.CumulativeUsage
		resp.CumulativeUsage = &cu
	}
	switch sess.Status {
	case types.JobRunning:
		p := sess.Progress
		resp.Progress = &p
		resp.NextAction = "call verify_status"
	case types.JobCompleted:
		switch sess.LatestVerdict {
		case types.VerdictNeedsHostEvidence:
			resp.NextAction = "verify requested_host_commands are authorized project checks, run them, and call verify_reverify with host_command_outputs"
		case types.VerdictFail:
			if sess.LastRoundTriageOnly {
				resp.NextAction = "triage alignment complete: implement the agreed minimal fixes, run verification tests, then call formal verify_reverify (triage_only=false) with fresh host_command_outputs to obtain PASS"
			} else {
				blockingCount, fixGroups := summarizeUnresolvedBlockers(sess.LatestSingle, sess.LatestReport, sess.ReviewerOrder)
				if len(fixGroups) >= 2 {
					resp.NextAction = "triage findings first (use verify_reverify with triage_only=true for disputed/large items), dispatch disjoint module groups to parallel subagents with complexity-matched model tiers, then review unified diff, run full tests, and call verify_reverify"
				} else if blockingCount >= 3 {
					resp.NextAction = "3+ blocking findings detected: evaluate using 1 round of verify_reverify with triage_only=true to align on downgrades and minimal_fix before coding, then implement minimal fixes, run tests, and call verify_reverify"
				} else {
					resp.NextAction = "fix findings or gather code-backed evidence, then call verify_reverify"
				}
			}
		case types.VerdictEscalate:
			resp.NextAction = "stop and present both sides' evidence to the human for a decision"
		}
	case types.JobInterrupted:
		resp.NextAction = "previous process exited mid-round; call verify_reverify to re-run from completed state"
	}
	return resp
}

// synthesizeRoundResults aggregates single- or multi-model outcomes onto persisted.
// Returns (singleFailedErr, true) when a single-reviewer audit failed at the provider level.
func synthesizeRoundResults(persisted *persistence.Session, failedModels map[string]string, facts gate.PathFactsView, triageOnly, anyConsumesRound bool) (string, bool) {
	if len(persisted.ReviewerOrder) == 1 {
		onlyAlias := persisted.ReviewerOrder[0]
		if errMsg, failed := failedModels[onlyAlias]; failed {
			return errMsg, true
		}
		st := persisted.Reviewers[onlyAlias]
		if triageOnly {
			capped := gate.ApplyTriageOnlyCap(st.LatestVerdict)
			if capped != st.LatestVerdict {
				st.LatestVerdict = capped
				if st.LatestResult != nil {
					st.LatestResult.Verdict = capped
				}
			}
		}
		persisted.LatestSingle = st.LatestResult
		persisted.LatestReport = nil
		persisted.LatestVerdict = st.LatestVerdict
		if !triageOnly && anyConsumesRound {
			persisted.SubstantiveRound++
		}
		return "", false
	}

	perModel := map[string]*types.RoundResult{}
	usedModels := map[string]string{}
	for _, alias := range persisted.ReviewerOrder {
		st := persisted.Reviewers[alias]
		if st != nil && st.LatestResult != nil {
			perModel[alias] = st.LatestResult
			usedModels[alias] = st.Model.Model
		}
	}
	syn := gate.SynthesizeMultiModelWithFacts(perModel, persisted.ReviewerOrder, failedModels, usedModels, facts)
	if triageOnly {
		syn.AggregateVerdict = gate.ApplyTriageOnlyCap(syn.AggregateVerdict)
	}
	persisted.LatestReport = &syn
	persisted.LatestSingle = nil
	persisted.LatestVerdict = syn.AggregateVerdict
	if !triageOnly && anyConsumesRound && syn.AggregateVerdict != types.VerdictNeedsHostEvidence {
		persisted.SubstantiveRound++
	}
	return "", false
}

func computeAggregatePassDigest(persisted *persistence.Session) string {
	if persisted == nil || len(persisted.ReviewerOrder) == 0 {
		return ""
	}
	if len(persisted.ReviewerOrder) == 1 {
		if st := persisted.Reviewers[persisted.ReviewerOrder[0]]; st != nil {
			return st.EvaluatedEvidenceDigest
		}
		return ""
	}
	provenances := make(map[string]gate.ReviewerProvenance, len(persisted.ReviewerOrder))
	for _, alias := range persisted.ReviewerOrder {
		if st := persisted.Reviewers[alias]; st != nil {
			provenances[alias] = gate.ReviewerProvenance{
				Alias:          alias,
				PolicyVersion:  st.EvaluatedPolicyVersion,
				EvidenceDigest: st.EvaluatedEvidenceDigest,
			}
		}
	}
	return gate.ComputeMultiModelEvidenceDigest(provenances)
}

func normalizeDetailMode(detail, defaultMode string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(detail))
	if mode == "" {
		return defaultMode, nil
	}
	if mode != "compact" && mode != "full" {
		return "", fmt.Errorf("invalid detail %q (allowed: compact, full)", detail)
	}
	return mode, nil
}

func applyDetailMode(resp *transport.AuditResponse, mode string) *transport.AuditResponse {
	if resp == nil {
		return nil
	}
	if mode == "compact" && resp.Status != types.JobRunning {
		resp.CompactSummary = buildCompactAuditSummary(resp)
		resp.Report = nil
		resp.MultiModelReport = nil
	}
	return resp
}

const (
	maxOpReceipts = 64
	opReceiptTTL  = 7 * 24 * time.Hour
)

func pruneOpReceipts(receipts map[string]types.OpReceipt, now time.Time) map[string]types.OpReceipt {
	if len(receipts) == 0 {
		return nil
	}
	out := make(map[string]types.OpReceipt, len(receipts))
	for k, r := range receipts {
		if !r.RecordedAt.IsZero() && now.Sub(r.RecordedAt) > opReceiptTTL {
			continue
		}
		out[k] = r
	}
	if len(out) <= maxOpReceipts {
		return out
	}
	type kv struct {
		key string
		ts  time.Time
	}
	items := make([]kv, 0, len(out))
	for k, r := range out {
		items = append(items, kv{key: k, ts: r.RecordedAt})
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].ts.Equal(items[j].ts) {
			return items[i].ts.Before(items[j].ts)
		}
		return items[i].key < items[j].key
	})
	excess := len(items) - maxOpReceipts
	for i := 0; i < excess; i++ {
		delete(out, items[i].key)
	}
	return out
}

func emptyToNil[T any](in []T) []T {
	if len(in) == 0 {
		return nil
	}
	return slices.Clone(in)
}

func computeStartRequestFingerprint(normWorkspace string, req transport.StartAuditRequest) string {
	canonical := transport.StartAuditRequest{
		WorkspacePath:         normWorkspace,
		Objective:             req.Objective,
		AuditType:             req.AuditType,
		DeliveryMode:          req.DeliveryMode,
		ArtifactPaths:         emptyToNil(req.ArtifactPaths),
		ArtifactText:          req.ArtifactText,
		PlanPath:              req.PlanPath,
		PlanText:              req.PlanText,
		DiffBase:              req.DiffBase,
		FocusPaths:            emptyToNil(req.FocusPaths),
		Options:               emptyToNil(req.Options),
		HostCommandOutputs:    emptyToNil(req.HostCommandOutputs),
		Models:                emptyToNil(req.Models),
		ReviewerCount:         req.ReviewerCount,
		TargetFamilies:        emptyToNil(req.TargetFamilies),
		CallerFamily:          req.CallerFamily,
		AllowSameFamily:       req.AllowSameFamily,
		ReasoningEffort:       req.ReasoningEffort,
		MaxTurns:              req.MaxTurns,
		Roles:                 emptyToNil(req.Roles),
		BaselineID:            req.BaselineID,
		CostBudgetUSD:         req.CostBudgetUSD,
		TaskType:              types.TaskType(strings.ToUpper(strings.TrimSpace(string(req.TaskType)))),
		WorkflowDepth:         types.WorkflowDepth(strings.ToLower(strings.TrimSpace(string(req.WorkflowDepth)))),
		IncludeDiscovery:      cloneBoolPtr(req.IncludeDiscovery),
		IncludeImpactAnalysis: cloneBoolPtr(req.IncludeImpactAnalysis),
		AutonomyMode:          strings.ToLower(strings.TrimSpace(req.AutonomyMode)),
		UseKnowledgeGraph:     cloneBoolPtr(req.UseKnowledgeGraph),
		// WaitSeconds, Detail, and IdempotencyKey intentionally excluded.
	}
	raw, _ := json.Marshal(canonical)
	return types.SHA256Hex(raw)
}

func computeReverifyRequestFingerprint(req transport.ReverifyRequest) string {
	canonical := transport.ReverifyRequest{
		AuditID:            strings.TrimSpace(req.AuditID),
		AuthorResponse:     req.AuthorResponse,
		ArtifactText:       req.ArtifactText,
		ArtifactPaths:      emptyToNil(req.ArtifactPaths),
		Options:            emptyToNil(req.Options),
		HostCommandOutputs: emptyToNil(req.HostCommandOutputs),
		ReverifyScope:      req.ReverifyScope,
		ColdStart:          req.ColdStart,
		TriageOnly:         req.TriageOnly,
		ReasoningEffort:    req.ReasoningEffort,
		MaxTurns:           req.MaxTurns,
		CostBudgetUSD:      req.CostBudgetUSD,
		// WaitSeconds, Detail, and IdempotencyKey intentionally excluded.
	}
	raw, _ := json.Marshal(canonical)
	return types.SHA256Hex(raw)
}

func computeCancelRequestFingerprint(req transport.CancelRequest) string {
	canonical := transport.CancelRequest{
		AuditID:   strings.TrimSpace(req.AuditID),
		AttemptID: strings.TrimSpace(req.AttemptID),
		// IdempotencyKey intentionally excluded.
	}
	raw, _ := json.Marshal(canonical)
	return types.SHA256Hex(raw)
}

func computeDiscussRequestFingerprint(req transport.DiscussRequest) string {
	var propCopy *transport.DiscussProposalInput
	if req.Proposal != nil {
		p := *req.Proposal
		p.AffectedFiles = emptyToNil(p.AffectedFiles)
		propCopy = &p
	}
	canonical := transport.DiscussRequest{
		Action:          strings.ToLower(strings.TrimSpace(req.Action)),
		AuditID:         strings.TrimSpace(req.AuditID),
		ThreadID:        strings.TrimSpace(req.ThreadID),
		Topic:           req.Topic,
		FindingIDs:      emptyToNil(req.FindingIDs),
		Message:         req.Message,
		Stance:          strings.ToUpper(strings.TrimSpace(req.Stance)),
		Proposal:        propCopy,
		TargetReviewers: emptyToNil(req.TargetReviewers),
		VerifyCommands:  emptyToNil(req.VerifyCommands),
		Reason:          req.Reason,
		// Detail and IdempotencyKey intentionally excluded.
	}
	raw, _ := json.Marshal(canonical)
	return types.SHA256Hex(raw)
}

func applyCollabProjection(cs *persistence.CollabState, resp *transport.AuditResponse) {
	if cs == nil || resp == nil {
		return
	}
	cl := cs.CostLedger
	if cl.BudgetUSD > 0 || len(cl.Entries) > 0 || cl.SpentUSD > 0 || cl.ReservedUSD > 0 || cl.UncertainUSD > 0 || cl.BoundViolated {
		snapCopy := cl
		snapCopy.Entries = slices.Clone(cl.Entries)
		resp.CostLedger = &snapCopy
		cost := cl.SpentUSD
		resp.EstimatedCostUSD = &cost
	}
	if cs.CollaborationState != "" {
		resp.CollaborationState = cs.CollaborationState
	}
	openThreads := 0
	for _, th := range cs.Threads {
		if th.Status == types.ThreadOpen || th.Status == types.ThreadStalled {
			openThreads++
		}
	}
	resp.OpenThreads = openThreads
	resp.PendingDecisions = len(cs.PendingDecisionThreadIDs)
	if strings.TrimSpace(cs.ActiveBaselineID) != "" {
		resp.BaselineID = cs.ActiveBaselineID
	}
	resp.OpenTasks = countOpenTasks(cs.Tasks)
}
