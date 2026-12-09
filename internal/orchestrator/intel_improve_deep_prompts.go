package orchestrator

import (
	"fmt"
	"sort"
	"strings"

	"crossverify/internal/sandbox"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

// -----------------------------------------------------------------------------
// Prompts & Policy-Filtered Context Builders
// -----------------------------------------------------------------------------

func buildDeepImproveContext(
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	staticRep types.ImprovementReport,
	csi crossSessionIntelligence,
	req transport.ProjectRequest,
) string {
	var b strings.Builder
	b.WriteString("# Workspace Continuous Improvement Context (Read-Only, Policy-Filtered)\n")
	if graph != nil {
		b.WriteString(fmt.Sprintf("Indexed files: %d, modules: %d\n", len(graph.Files), countModuleNodes(graph)))
		files := make([]string, 0, len(graph.Files))
		for fp := range graph.Files {
			if sb == nil || !sb.IsSensitivePath(fp) {
				files = append(files, fp)
			}
		}
		sort.Strings(files)
		if len(files) > 50 {
			files = files[:50]
		}
		b.WriteString("## Allowed Live Workspace Files\n")
		for _, fp := range files {
			b.WriteString("- " + fp + "\n")
		}
		// Include compact excerpts of up to 8 key code files (focus_paths prioritized).
		excerpts := selectKeyFileExcerptsForDeepImprove(sb, graph, files, req.FocusPaths, 8, 2400)
		if len(excerpts) > 0 {
			b.WriteString("\n## Live Source File Excerpts (With Line Numbers)\n")
			for _, ex := range excerpts {
				b.WriteString(ex)
			}
		}
	}

	if len(staticRep.Items) > 0 {
		b.WriteString("\n## Static Continuous Improvement Candidates\n")
		limit := len(staticRep.Items)
		if limit > 15 {
			limit = 15
		}
		for i := 0; i < limit; i++ {
			it := staticRep.Items[i]
			b.WriteString(fmt.Sprintf("- %s [%s|%s]: %s (refs=%s)\n", it.ID, it.Category, it.Bucket, it.Title, strings.Join(it.EvidenceRefs, ", ")))
		}
	}

	if staticRep.KnowledgeQuality.BaselineDriftCount > 0 {
		b.WriteString(fmt.Sprintf("\n## Unimplemented Baseline Requirements (%d)\n", staticRep.KnowledgeQuality.BaselineDriftCount))
		for _, u := range staticRep.KnowledgeQuality.UnimplementedBaselineRequirements {
			b.WriteString("- " + u + "\n")
		}
	}

	if len(csi.historicalTradeoffs) > 0 {
		b.WriteString("\n## Historical Decision Tradeoffs\n")
		limit := len(csi.historicalTradeoffs)
		if limit > 8 {
			limit = 8
		}
		for i := 0; i < limit; i++ {
			tr := csi.historicalTradeoffs[i]
			b.WriteString(fmt.Sprintf("- %s (%s): rationale=%s accepted=%v rejected=%v stale=%v\n",
				tr.DecisionID, tr.Outcome, tr.Rationale, tr.AcceptedRecommendations, tr.RejectedAlternatives, tr.Stale))
		}
	}
	return b.String()
}

func countModuleNodes(g *types.ProjectKnowledgeGraph) int {
	if g == nil {
		return 0
	}
	n := 0
	for _, node := range g.Nodes {
		if node.Kind == types.NodeModule {
			n++
		}
	}
	return n
}

func selectKeyFileExcerptsForDeepImprove(
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	sortedFiles []string,
	focusPaths []string,
	maxFiles int,
	maxBytesPerFile int,
) []string {
	if sb == nil || len(sortedFiles) == 0 || maxFiles <= 0 {
		return nil
	}
	normFocus := normalizeDeepFocusPaths(sb, focusPaths)
	var prioritized []string
	var rest []string
	for _, fp := range sortedFiles {
		if isBaselineNonLiveDocPath(fp) {
			continue
		}
		matchedFocus := false
		for _, foc := range normFocus {
			if fp == foc || strings.HasPrefix(fp, foc+"/") {
				matchedFocus = true
				break
			}
		}
		if matchedFocus {
			prioritized = append(prioritized, fp)
		} else {
			rest = append(rest, fp)
		}
	}
	ordered := append(prioritized, rest...)
	if len(ordered) > maxFiles {
		ordered = ordered[:maxFiles]
	}

	var excerpts []string
	for _, fp := range ordered {
		raw, _, normRel, tooLarge, err := sb.ReadWorkspaceBytesLimited(fp, int64(maxBytesPerFile))
		if err != nil || len(raw) == 0 {
			continue
		}
		_ = tooLarge
		text, _ := sandbox.RedactSecrets(string(raw))
		lines := strings.Split(strings.TrimRight(text, "\r\n"), "\n")
		var eb strings.Builder
		eb.WriteString(fmt.Sprintf("### %s (%d lines shown)\n", normRel, len(lines)))
		for i, line := range lines {
			if i >= 80 {
				break
			}
			eb.WriteString(fmt.Sprintf("%d: %s\n", i+1, line))
		}
		excerpts = append(excerpts, eb.String())
	}
	return excerpts
}

func buildDeepImproveAnalysisPrompt(roleLabel, alias, contextText string, req transport.ProjectRequest) (string, string) {
	sys := "You are an independent senior software engineering reviewer running a read-only, tool-free Deep Improvement Mode analysis.\n" +
		"Emit ONLY valid JSON: {\"proposals\":[{\"id\":\"...\",\"title\":\"...\",\"perspective\":\"reliability|architecture|functional_completeness|code_quality|maintainability|extensibility|performance|compatibility|product_opportunities|user_experience\"," +
		"\"recommendation_bucket\":\"mandatory_correction|valuable_improvement|product_opportunity|speculative_idea\"," +
		"\"epistemic_tier\":\"INFERRED|SPECULATIVE\",\"what_is_missing\":\"...\",\"why_it_matters\":\"...\",\"problem\":\"...\",\"impact_scope\":\"...\",\"why_worth_handling\":\"...\",\"affected_workflow\":\"...\"," +
		"\"evidence_refs\":[\"path/file.go:1-10\"],\"consequence_if_unresolved\":\"...\",\"recommended_solution\":\"...\"," +
		"\"alternatives\":[\"...\",\"...\"],\"estimated_cost\":\"...\",\"expected_benefit\":\"...\",\"potential_side_effects\":[\"...\"],\"verification_method\":\"...\"," +
		"\"user_value\":4,\"engineering_impact\":4,\"implementation_cost\":2,\"technical_risk\":2,\"confidence\":0.85}]}.\n" +
		"STRICT GROUNDING RULES:\n" +
		"1. Every evidence_refs path MUST exist in Allowed Live Workspace Files and line anchors MUST lie strictly within actual file lines.\n" +
		"2. Supply ALL 9 concrete explanation fields with substantive engineering detail (never filler like TBD/TODO/none).\n" +
		"3. Never claim CONFIRMED for model inferences; keep epistemic_tier strictly INFERRED or SPECULATIVE.\n"
	usr := appendTaskReasoningContext(fmt.Sprintf("Role: %s (%s)\n\n%s", roleLabel, alias, contextText), req)
	return sys, usr
}

func buildDeepDiscussionPrompt(
	speakerAlias string,
	otherAlias string,
	otherProps []types.DiscoveryOpportunity,
	speakerProps []types.DiscoveryOpportunity,
	priorDisagreements []types.ModelDisagreement,
	round int,
) (string, string) {
	sys := "You are participating in a bounded cross-model architectural discussion on continuous improvement proposals.\n" +
		"Emit ONLY valid JSON: {\"disagreements\":[{\"id\":\"dis_1\",\"topic\":\"...\",\"target_id\":\"<existing proposal id>\",\"stance\":\"CORROBORATE|CHALLENGE|REFINE\",\"primary_position\":\"...\",\"peer_position\":\"...\",\"evidence_refs\":[\"path/file.go:1-10\"],\"resolution\":\"...\"}],\"refined_proposals\":[],\"no_novelty\":false}.\n" +
		"RULES:\n" +
		"1. Every disagreement MUST include a non-empty target_id matching an existing proposal ID below and cite ONLY exact non-sensitive file paths with valid line anchors related to that target proposal's module or direct imports.\n" +
		"2. If no novel challenge/refinement exists, set \"no_novelty\":true and emit empty arrays.\n"
	var usr strings.Builder
	usr.WriteString(fmt.Sprintf("# Cross-Model Discussion Round %d (Speaker=%s, Counterpart=%s)\n", round, speakerAlias, otherAlias))
	usr.WriteString("\n## Proposals Under Review\n")
	for _, p := range otherProps {
		usr.WriteString(fmt.Sprintf("- %s [%s]: %s | %s (refs=%s)\n", p.ID, p.Bucket, p.Title, p.RecommendedSolution, strings.Join(p.EvidenceRefs, ", ")))
	}
	if len(speakerProps) > 0 {
		usr.WriteString("\n## Your Own Prior Proposals\n")
		for _, p := range speakerProps {
			usr.WriteString(fmt.Sprintf("- %s [%s]: %s (refs=%s)\n", p.ID, p.Bucket, p.Title, strings.Join(p.EvidenceRefs, ", ")))
		}
	}
	if len(priorDisagreements) > 0 {
		usr.WriteString("\n## Prior Round Disagreements\n")
		for _, d := range priorDisagreements {
			usr.WriteString(fmt.Sprintf("- %s [%s target=%s]: %s (%s)\n", d.ID, d.Stance, d.TargetID, d.Topic, strings.Join(d.EvidenceRefs, ", ")))
		}
	}
	return sys, usr.String()
}

func buildDeepImproveAdjudicationPrompt(
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	primaryAlias string,
	knownProposals map[string]types.DiscoveryOpportunity,
	disagreements []types.ModelDisagreement,
) (string, string) {
	sys := "You are the primary adjudicator verifying candidate improvement proposals and cross-model disagreements strictly against live code evidence.\n" +
		"Emit ONLY valid JSON: {\"adjudications\":[{\"proposal_id\":\"<exact ID below>\",\"disposition\":\"accepted|refined|rejected|deferred\",\"rationale\":\"...\",\"evidence_refs\":[\"path/file.go:1-10\"],\"resolved_disagreement_id\":\"\",\"recommendation_bucket\":\"mandatory_correction|valuable_improvement|product_opportunity|speculative_idea\"}]}.\n" +
		"STRICT ADJUDICATION RULES:\n" +
		"1. proposal_id MUST match an exact listed proposal ID.\n" +
		"2. evidence_refs MUST cite exact live file paths/line ranges directly bound to that proposal's target files, module, or 1-hop imports.\n"
	var usr strings.Builder
	usr.WriteString(fmt.Sprintf("# Primary Adjudication (Model=%s)\n\n## Known Candidate Proposals\n", primaryAlias))
	ids := make([]string, 0, len(knownProposals))
	for id := range knownProposals {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		p := knownProposals[id]
		usr.WriteString(fmt.Sprintf("- %s [%s]: %s (refs=%s)\n", p.ID, p.Bucket, p.Title, strings.Join(p.EvidenceRefs, ", ")))
	}
	if len(disagreements) > 0 {
		usr.WriteString("\n## Validated Disagreements\n")
		for _, d := range disagreements {
			usr.WriteString(fmt.Sprintf("- %s [%s target=%s]: %s | primary=%s | peer=%s (refs=%s)\n",
				d.ID, d.Stance, d.TargetID, d.Topic, d.PrimaryPosition, d.PeerPosition, strings.Join(d.EvidenceRefs, ", ")))
		}
	}
	return sys, usr.String()
}
