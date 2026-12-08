package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func redactStringMap(in map[string]string) map[string]string {
	return redactStringMapForCLI(in)
}

func redactSingleLineList(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, item := range in {
		if clean := singleLineRedacted(item); clean != "" {
			out = append(out, clean)
		}
	}
	return out
}

func redactKnowledgeNodeForCLI(n types.KnowledgeNode) types.KnowledgeNode {
	n.ID = redactCLIString(n.ID)
	n.Kind = types.GraphNodeKind(redactCLIString(string(n.Kind)))
	n.Name = redactCLIString(n.Name)
	n.Module = redactCLIString(n.Module)
	n.Path = redactCLIString(n.Path)
	n.Signature = redactCLIString(n.Signature)
	n.Summary = redactCLIString(n.Summary)
	n.SourcePaths = redactStringSlice(n.SourcePaths)
	n.Metadata = redactStringMap(n.Metadata)
	return n
}

func redactKnowledgeNodesForCLI(in []types.KnowledgeNode) []types.KnowledgeNode {
	if in == nil {
		return nil
	}
	out := make([]types.KnowledgeNode, len(in))
	for i, n := range in {
		out[i] = redactKnowledgeNodeForCLI(n)
	}
	return out
}

func redactKnowledgeEdgeForCLI(e types.KnowledgeEdge) types.KnowledgeEdge {
	e.ID = redactCLIString(e.ID)
	e.Kind = types.GraphEdgeKind(redactCLIString(string(e.Kind)))
	e.FromID = redactCLIString(e.FromID)
	e.ToID = redactCLIString(e.ToID)
	e.SourcePaths = redactStringSlice(e.SourcePaths)
	e.Metadata = redactStringMap(e.Metadata)
	return e
}

func redactCrossSessionRefForCLI(r types.CrossSessionRef) types.CrossSessionRef {
	r.Kind = redactCLIString(r.Kind)
	r.SourceAuditID = redactCLIString(r.SourceAuditID)
	r.CanonicalID = redactCLIString(r.CanonicalID)
	r.RecordDigest = redactCLIString(r.RecordDigest)
	r.DigestKind = redactCLIString(r.DigestKind)
	r.ProjectionBasis = redactCLIString(r.ProjectionBasis)
	r.StatusOrOutcome = redactCLIString(r.StatusOrOutcome)
	r.Severity = redactCLIString(r.Severity)
	r.SafePaths = redactStringSlice(r.SafePaths)
	r.StaleReason = redactCLIString(r.StaleReason)
	r.SupersededBy = redactCLIString(r.SupersededBy)
	r.SnapshotFormat = redactCLIString(r.SnapshotFormat)
	r.SnapshotComparison = redactCLIString(r.SnapshotComparison)
	r.ContractComparison = redactCLIString(r.ContractComparison)
	r.ExecutionOutcome = redactCLIString(r.ExecutionOutcome)
	r.LastAttemptID = redactCLIString(r.LastAttemptID)
	return r
}

func redactCrossSessionRefsForCLI(in []types.CrossSessionRef) []types.CrossSessionRef {
	if in == nil {
		return nil
	}
	out := make([]types.CrossSessionRef, len(in))
	for i, r := range in {
		out[i] = redactCrossSessionRefForCLI(r)
	}
	return out
}

func redactUnderstandingClaimsForCLI(in []types.UnderstandingClaim) []types.UnderstandingClaim {
	if in == nil {
		return nil
	}
	out := make([]types.UnderstandingClaim, len(in))
	for i, c := range in {
		c.ID = redactCLIString(c.ID)
		c.Statement = redactCLIString(c.Statement)
		c.EpistemicTier = types.EpistemicTier(redactCLIString(string(c.EpistemicTier)))
		c.SourceKind = redactCLIString(c.SourceKind)
		c.EvidenceRefs = redactStringSlice(c.EvidenceRefs)
		out[i] = c
	}
	return out
}

func redactBusinessStateTransitionsForCLI(in []types.BusinessStateTransition) []types.BusinessStateTransition {
	if in == nil {
		return nil
	}
	out := make([]types.BusinessStateTransition, len(in))
	for i, tr := range in {
		tr.Entity = redactCLIString(tr.Entity)
		tr.FromState = redactCLIString(tr.FromState)
		tr.ToState = redactCLIString(tr.ToState)
		tr.TriggerSymbol = redactCLIString(tr.TriggerSymbol)
		tr.GuardSummary = redactCLIString(tr.GuardSummary)
		tr.EvidenceRef = redactCLIString(tr.EvidenceRef)
		tr.EpistemicTier = types.EpistemicTier(redactCLIString(string(tr.EpistemicTier)))
		out[i] = tr
	}
	return out
}

func redactBusinessWorkflowMapForCLI(in *types.BusinessWorkflowMap) *types.BusinessWorkflowMap {
	if in == nil {
		return nil
	}
	bw := types.CloneBusinessWorkflowMap(in)
	for i := range bw.Entities {
		bw.Entities[i].ID = redactCLIString(bw.Entities[i].ID)
		bw.Entities[i].Name = redactCLIString(bw.Entities[i].Name)
		bw.Entities[i].Module = redactCLIString(bw.Entities[i].Module)
		bw.Entities[i].Path = redactCLIString(bw.Entities[i].Path)
		bw.Entities[i].Fields = redactStringSlice(bw.Entities[i].Fields)
		bw.Entities[i].StatusFields = redactStringSlice(bw.Entities[i].StatusFields)
		bw.Entities[i].States = redactStringSlice(bw.Entities[i].States)
		bw.Entities[i].LifecycleOps = redactStringSlice(bw.Entities[i].LifecycleOps)
		bw.Entities[i].EvidenceRefs = redactStringSlice(bw.Entities[i].EvidenceRefs)
		bw.Entities[i].EpistemicTier = types.EpistemicTier(redactCLIString(string(bw.Entities[i].EpistemicTier)))
	}
	bw.StateTransitions = redactBusinessStateTransitionsForCLI(bw.StateTransitions)
	for i := range bw.Workflows {
		bw.Workflows[i].ID = redactCLIString(bw.Workflows[i].ID)
		bw.Workflows[i].Name = redactCLIString(bw.Workflows[i].Name)
		bw.Workflows[i].Entrypoint = redactCLIString(bw.Workflows[i].Entrypoint)
		bw.Workflows[i].Entities = redactStringSlice(bw.Workflows[i].Entities)
		for j := range bw.Workflows[i].Steps {
			bw.Workflows[i].Steps[j].Symbol = redactCLIString(bw.Workflows[i].Steps[j].Symbol)
			bw.Workflows[i].Steps[j].Module = redactCLIString(bw.Workflows[i].Steps[j].Module)
			bw.Workflows[i].Steps[j].Kind = redactCLIString(bw.Workflows[i].Steps[j].Kind)
			bw.Workflows[i].Steps[j].EvidenceRef = redactCLIString(bw.Workflows[i].Steps[j].EvidenceRef)
		}
		bw.Workflows[i].CrossModulePath = redactStringSlice(bw.Workflows[i].CrossModulePath)
		bw.Workflows[i].StateTransitions = redactBusinessStateTransitionsForCLI(bw.Workflows[i].StateTransitions)
		bw.Workflows[i].ErrorAndCompensationPaths = redactStringSlice(bw.Workflows[i].ErrorAndCompensationPaths)
		bw.Workflows[i].RelevantTests = redactStringSlice(bw.Workflows[i].RelevantTests)
		bw.Workflows[i].EpistemicTier = types.EpistemicTier(redactCLIString(string(bw.Workflows[i].EpistemicTier)))
	}
	for i := range bw.Gaps {
		bw.Gaps[i].ID = redactCLIString(bw.Gaps[i].ID)
		bw.Gaps[i].Kind = types.BusinessWorkflowGapKind(redactCLIString(string(bw.Gaps[i].Kind)))
		bw.Gaps[i].WorkflowID = redactCLIString(bw.Gaps[i].WorkflowID)
		bw.Gaps[i].Entity = redactCLIString(bw.Gaps[i].Entity)
		bw.Gaps[i].Title = redactCLIString(bw.Gaps[i].Title)
		bw.Gaps[i].Severity = redactCLIString(bw.Gaps[i].Severity)
		bw.Gaps[i].EpistemicTier = types.EpistemicTier(redactCLIString(string(bw.Gaps[i].EpistemicTier)))
		bw.Gaps[i].EvidenceRefs = redactStringSlice(bw.Gaps[i].EvidenceRefs)
		bw.Gaps[i].RecommendedFix = redactCLIString(bw.Gaps[i].RecommendedFix)
	}
	bw.AbstainedDetectors = redactStringSlice(bw.AbstainedDetectors)
	bw.Warnings = redactStringSlice(bw.Warnings)
	return bw
}

func redactSuppressedRecommendationsForCLI(in []types.SuppressedRecommendation) []types.SuppressedRecommendation {
	if in == nil {
		return nil
	}
	out := make([]types.SuppressedRecommendation, len(in))
	for i, s := range in {
		s.OpportunityID = redactCLIString(s.OpportunityID)
		s.Title = redactCLIString(s.Title)
		s.SuppressedByDecisionID = redactCLIString(s.SuppressedByDecisionID)
		s.Reason = redactCLIString(s.Reason)
		s.RejectedAlternative = redactCLIString(s.RejectedAlternative)
		s.RejectionReason = redactCLIString(s.RejectionReason)
		out[i] = s
	}
	return out
}

func redactHistoricalTradeoffsForCLI(in []types.HistoricalTradeoffSummary) []types.HistoricalTradeoffSummary {
	if in == nil {
		return nil
	}
	out := make([]types.HistoricalTradeoffSummary, len(in))
	for i, ht := range in {
		ht.DecisionID = redactCLIString(ht.DecisionID)
		ht.Outcome = redactCLIString(ht.Outcome)
		ht.SafePaths = redactStringSlice(ht.SafePaths)
		ht.AcceptedRecommendations = redactStringSlice(ht.AcceptedRecommendations)
		ht.RejectedAlternatives = redactStringSlice(ht.RejectedAlternatives)
		ht.StaleReason = redactCLIString(ht.StaleReason)
		out[i] = ht
	}
	return out
}

func redactKnowledgeQualityForCLI(kq types.KnowledgeQualityReport) types.KnowledgeQualityReport {
	kq.ExtractorDistribution = redactStringIntMapForCLI(kq.ExtractorDistribution)
	kq.ContractDriftWarnings = redactStringSlice(kq.ContractDriftWarnings)
	kq.RequirementDriftWarnings = redactStringSlice(kq.RequirementDriftWarnings)
	kq.DefectHotspotModules = redactStringSlice(kq.DefectHotspotModules)
	kq.HistoricalTradeoffs = redactHistoricalTradeoffsForCLI(kq.HistoricalTradeoffs)
	return kq
}

func redactDiscoveryOpportunitiesForCLI(in []types.DiscoveryOpportunity) []types.DiscoveryOpportunity {
	if in == nil {
		return nil
	}
	out := make([]types.DiscoveryOpportunity, len(in))
	for i, d := range in {
		d.ID = redactCLIString(d.ID)
		d.Title = redactCLIString(d.Title)
		d.Perspective = types.DiscoveryPerspective(redactCLIString(string(d.Perspective)))
		d.Classification = types.DiscoveryClassification(redactCLIString(string(d.Classification)))
		d.ActionTier = types.DiscoveryActionTier(redactCLIString(string(d.ActionTier)))
		d.SourceKind = redactCLIString(d.SourceKind)
		d.EvolutionCategory = types.EvolutionRiskCategory(redactCLIString(string(d.EvolutionCategory)))
		d.EpistemicTier = types.EpistemicTier(redactCLIString(string(d.EpistemicTier)))
		d.WhatIsMissing = redactCLIString(d.WhatIsMissing)
		d.WhyItMatters = redactCLIString(d.WhyItMatters)
		d.AffectedWorkflow = redactCLIString(d.AffectedWorkflow)
		d.EvidenceRefs = redactStringSlice(d.EvidenceRefs)
		d.ConsequenceIfUnresolved = redactCLIString(d.ConsequenceIfUnresolved)
		d.RecommendedSolution = redactCLIString(d.RecommendedSolution)
		d.EstimatedCost = redactCLIString(d.EstimatedCost)
		d.ExpectedBenefit = redactCLIString(d.ExpectedBenefit)
		d.Assumptions = redactStringSlice(d.Assumptions)
		d.ReconsiderationReason = redactCLIString(d.ReconsiderationReason)
		out[i] = d
	}
	return out
}

func redactImpactDimensionForCLI(d types.ImpactDimensionDetail) types.ImpactDimensionDetail {
	d.Dimension = redactCLIString(d.Dimension)
	d.Severity = redactCLIString(d.Severity)
	d.EpistemicTier = types.EpistemicTier(redactCLIString(string(d.EpistemicTier)))
	d.Summary = redactCLIString(d.Summary)
	d.AffectedItems = redactStringSlice(d.AffectedItems)
	d.EvidenceRefs = redactStringSlice(d.EvidenceRefs)
	return d
}

func redactProjectResponseForCLI(resp *transport.ProjectResponse) *transport.ProjectResponse {
	if resp == nil {
		return nil
	}
	cp := *resp
	cp.Action = redactCLIString(cp.Action)
	cp.WorkspaceHash = redactCLIString(cp.WorkspaceHash)
	cp.InvalidatedScope = redactCLIString(cp.InvalidatedScope)
	cp.Warnings = redactStringSlice(resp.Warnings)
	cp.NextAction = redactCLIString(cp.NextAction)
	if resp.GraphSummary != nil {
		gs := *resp.GraphSummary
		gs.WorkspaceHash = redactCLIString(gs.WorkspaceHash)
		gs.DenyPolicyDigest = redactCLIString(gs.DenyPolicyDigest)
		cp.GraphSummary = &gs
	}
	if resp.QueryResult != nil {
		qr := *resp.QueryResult
		qr.Kind = types.GraphQueryKind(redactCLIString(string(qr.Kind)))
		qr.Target = redactCLIString(qr.Target)
		qr.TargetPaths = redactStringSlice(qr.TargetPaths)
		qr.Nodes = redactKnowledgeNodesForCLI(qr.Nodes)
		if qr.Edges != nil {
			edges := make([]types.KnowledgeEdge, len(qr.Edges))
			for i, e := range qr.Edges {
				edges[i] = redactKnowledgeEdgeForCLI(e)
			}
			qr.Edges = edges
		}
		qr.CrossSessionRefs = redactCrossSessionRefsForCLI(qr.CrossSessionRefs)
		qr.StalePaths = redactStringSlice(qr.StalePaths)
		qr.EpistemicTier = types.EpistemicTier(redactCLIString(string(qr.EpistemicTier)))
		qr.Warnings = redactStringSlice(qr.Warnings)
		cp.QueryResult = &qr
	}
	if resp.Understanding != nil {
		u := *resp.Understanding
		u.WorkspaceHash = redactCLIString(u.WorkspaceHash)
		u.PurposeSummary = redactCLIString(u.PurposeSummary)
		u.ConfirmedFacts = redactUnderstandingClaimsForCLI(u.ConfirmedFacts)
		u.DocumentedRequirements = redactUnderstandingClaimsForCLI(u.DocumentedRequirements)
		u.InferredRequirements = redactUnderstandingClaimsForCLI(u.InferredRequirements)
		u.UnverifiedAssumptions = redactUnderstandingClaimsForCLI(u.UnverifiedAssumptions)
		u.KnownGaps = redactUnderstandingClaimsForCLI(u.KnownGaps)
		if u.Modules != nil {
			mods := make([]types.ModuleSummary, len(u.Modules))
			for i, m := range u.Modules {
				m.Module = redactCLIString(m.Module)
				m.Language = redactCLIString(m.Language)
				m.Imports = redactStringSlice(m.Imports)
				m.SourcePaths = redactStringSlice(m.SourcePaths)
				m.Owners = redactStringSlice(m.Owners)
				m.Responsibility = redactCLIString(m.Responsibility)
				mods[i] = m
			}
			u.Modules = mods
		}
		u.Entrypoints = redactStringSlice(u.Entrypoints)
		u.APIs = redactKnowledgeNodesForCLI(u.APIs)
		u.DataModels = redactKnowledgeNodesForCLI(u.DataModels)
		u.BusinessWorkflows = redactBusinessWorkflowMapForCLI(u.BusinessWorkflows)
		u.TestingProfile.TestedModules = redactStringSlice(u.TestingProfile.TestedModules)
		u.TestingProfile.UntestedModules = redactStringSlice(u.TestingProfile.UntestedModules)
		u.TestingProfile.EpistemicTier = types.EpistemicTier(redactCLIString(string(u.TestingProfile.EpistemicTier)))
		if u.LanguageCapabilities != nil {
			caps := make([]types.LanguageCapabilityProfile, len(u.LanguageCapabilities))
			for i, c := range u.LanguageCapabilities {
				c.Language = redactCLIString(c.Language)
				c.ExtractorKind = redactCLIString(c.ExtractorKind)
				c.Capabilities = redactStringSlice(c.Capabilities)
				c.Limitations = redactStringSlice(c.Limitations)
				caps[i] = c
			}
			u.LanguageCapabilities = caps
		}
		u.HistoricalDecisions = redactCrossSessionRefsForCLI(u.HistoricalDecisions)
		u.StalePaths = redactStringSlice(u.StalePaths)
		u.Warnings = redactStringSlice(u.Warnings)
		cp.Understanding = &u
	}
	cp.Opportunities = redactDiscoveryOpportunitiesForCLI(resp.Opportunities)
	cp.EvolutionRisks = redactDiscoveryOpportunitiesForCLI(resp.EvolutionRisks)
	if resp.DiscoverySummary != nil {
		ds := *resp.DiscoverySummary
		cp.DiscoverySummary = &ds
	}
	cp.SuppressedRecommendations = redactSuppressedRecommendationsForCLI(resp.SuppressedRecommendations)
	if resp.KnowledgeQuality != nil {
		kq := redactKnowledgeQualityForCLI(*resp.KnowledgeQuality)
		cp.KnowledgeQuality = &kq
	}
	if resp.Improvement != nil {
		imp := *resp.Improvement
		imp.WorkspaceHash = redactCLIString(imp.WorkspaceHash)
		imp.Warnings = redactStringSlice(imp.Warnings)
		if imp.Items != nil {
			items := make([]types.ImprovementItem, len(imp.Items))
			for i, it := range imp.Items {
				it.ID = redactCLIString(it.ID)
				it.Category = redactCLIString(it.Category)
				it.Title = redactCLIString(it.Title)
				it.ActionTier = types.DiscoveryActionTier(redactCLIString(string(it.ActionTier)))
				it.EpistemicTier = types.EpistemicTier(redactCLIString(string(it.EpistemicTier)))
				it.Summary = redactCLIString(it.Summary)
				it.EvidenceRefs = redactStringSlice(it.EvidenceRefs)
				it.RecommendedAction = redactCLIString(it.RecommendedAction)
				it.RelatedIDs = redactStringSlice(it.RelatedIDs)
				it.ReconsiderationReason = redactCLIString(it.ReconsiderationReason)
				items[i] = it
			}
			imp.Items = items
		}
		imp.SuppressedRecommendations = redactSuppressedRecommendationsForCLI(imp.SuppressedRecommendations)
		if imp.SuggestedTasks != nil {
			tasks := make([]types.SuggestedImprovementTask, len(imp.SuggestedTasks))
			for i, t := range imp.SuggestedTasks {
				t.Title = redactCLIString(t.Title)
				t.Description = redactCLIString(t.Description)
				t.AffectedFiles = redactStringSlice(t.AffectedFiles)
				t.FindingIDs = redactStringSlice(t.FindingIDs)
				t.DecisionID = redactCLIString(t.DecisionID)
				t.ActionTier = types.DiscoveryActionTier(redactCLIString(string(t.ActionTier)))
				tasks[i] = t
			}
			imp.SuggestedTasks = tasks
		}
		imp.KnowledgeQuality = redactKnowledgeQualityForCLI(imp.KnowledgeQuality)
		cp.Improvement = &imp
	}
	if resp.WorkflowPlan != nil {
		wp := types.CloneEffectiveWorkflowPlan(*resp.WorkflowPlan)
		wp.UnderstandingDepth = redactCLIString(wp.UnderstandingDepth)
		wp.ReasoningDepth = redactCLIString(wp.ReasoningDepth)
		wp.DiscoveryMode = redactCLIString(wp.DiscoveryMode)
		wp.DiscoveryPerspectives = redactStringSlice(wp.DiscoveryPerspectives)
		wp.RecommendedRoles = redactStringSlice(wp.RecommendedRoles)
		wp.EffectiveAutonomyMode = redactCLIString(wp.EffectiveAutonomyMode)
		wp.Rationale = redactCLIString(wp.Rationale)
		cp.WorkflowPlan = &wp
	}
	if resp.Impact != nil {
		imp := *resp.Impact
		imp.WorkspaceHash = redactCLIString(imp.WorkspaceHash)
		imp.TargetPaths = redactStringSlice(imp.TargetPaths)
		imp.ProposedChange = redactCLIString(imp.ProposedChange)
		imp.RelatedModules = redactImpactDimensionForCLI(imp.RelatedModules)
		imp.PublicInterfaces = redactImpactDimensionForCLI(imp.PublicInterfaces)
		imp.ExistingBehavior = redactImpactDimensionForCLI(imp.ExistingBehavior)
		imp.DataStructures = redactImpactDimensionForCLI(imp.DataStructures)
		imp.Dependencies = redactImpactDimensionForCLI(imp.Dependencies)
		imp.AffectedTests = redactImpactDimensionForCLI(imp.AffectedTests)
		imp.Performance = redactImpactDimensionForCLI(imp.Performance)
		imp.UserExperience = redactImpactDimensionForCLI(imp.UserExperience)
		imp.BackwardCompatibility = redactImpactDimensionForCLI(imp.BackwardCompatibility)
		if imp.RequirementConflicts != nil {
			conflicts := make([]types.RequirementConflict, len(imp.RequirementConflicts))
			for i, c := range imp.RequirementConflicts {
				c.ID = redactCLIString(c.ID)
				c.Summary = redactCLIString(c.Summary)
				c.SourceKind = redactCLIString(c.SourceKind)
				c.ReferenceID = redactCLIString(c.ReferenceID)
				c.EvidenceRefs = redactStringSlice(c.EvidenceRefs)
				c.EpistemicTier = types.EpistemicTier(redactCLIString(string(c.EpistemicTier)))
				conflicts[i] = c
			}
			imp.RequirementConflicts = conflicts
		}
		if imp.SimplificationOpportunities != nil {
			simps := make([]types.SimplificationOpportunity, len(imp.SimplificationOpportunities))
			for i, s := range imp.SimplificationOpportunities {
				s.ID = redactCLIString(s.ID)
				s.Summary = redactCLIString(s.Summary)
				s.AffectedPaths = redactStringSlice(s.AffectedPaths)
				s.ExpectedBenefit = redactCLIString(s.ExpectedBenefit)
				s.EpistemicTier = types.EpistemicTier(redactCLIString(string(s.EpistemicTier)))
				simps[i] = s
			}
			imp.SimplificationOpportunities = simps
		}
		imp.CrossSessionRefs = redactCrossSessionRefsForCLI(imp.CrossSessionRefs)
		imp.StalePaths = redactStringSlice(imp.StalePaths)
		imp.Warnings = redactStringSlice(imp.Warnings)
		cp.Impact = &imp
	}
	if resp.ModelReasoning != nil {
		mr := types.CloneModelReasoningSummary(resp.ModelReasoning)
		mr.Mode = redactCLIString(mr.Mode)
		mr.TriggerMode = redactCLIString(mr.TriggerMode)
		mr.TaskType = types.TaskType(redactCLIString(string(mr.TaskType)))
		mr.HostFamily = redactCLIString(mr.HostFamily)
		mr.ReasoningDepth = redactCLIString(mr.ReasoningDepth)
		mr.NoveltyKey = redactCLIString(mr.NoveltyKey)
		mr.DegradedReason = redactCLIString(mr.DegradedReason)
		mr.SynthesisGuidance = redactCLIString(mr.SynthesisGuidance)
		for i := range mr.IndependentAnalyses {
			mr.IndependentAnalyses[i].ModelAlias = redactCLIString(mr.IndependentAnalyses[i].ModelAlias)
			mr.IndependentAnalyses[i].ModelFamily = redactCLIString(mr.IndependentAnalyses[i].ModelFamily)
			mr.IndependentAnalyses[i].AddedItemIDs = redactStringSlice(mr.IndependentAnalyses[i].AddedItemIDs)
			mr.IndependentAnalyses[i].EvidenceRefsUsed = redactStringSlice(mr.IndependentAnalyses[i].EvidenceRefsUsed)
		}
		for i := range mr.Rebuttals {
			mr.Rebuttals[i].ReviewerAlias = redactCLIString(mr.Rebuttals[i].ReviewerAlias)
			mr.Rebuttals[i].TargetID = redactCLIString(mr.Rebuttals[i].TargetID)
			mr.Rebuttals[i].Stance = redactCLIString(mr.Rebuttals[i].Stance)
			mr.Rebuttals[i].Rationale = redactCLIString(mr.Rebuttals[i].Rationale)
			mr.Rebuttals[i].EvidenceRefs = redactStringSlice(mr.Rebuttals[i].EvidenceRefs)
		}
		for i := range mr.ExecutedLayers {
			mr.ExecutedLayers[i].Layer = redactCLIString(mr.ExecutedLayers[i].Layer)
			mr.ExecutedLayers[i].Status = redactCLIString(mr.ExecutedLayers[i].Status)
			mr.ExecutedLayers[i].Reason = redactCLIString(mr.ExecutedLayers[i].Reason)
			mr.ExecutedLayers[i].ModelsUsed = redactStringSlice(mr.ExecutedLayers[i].ModelsUsed)
		}
		cp.ModelReasoning = mr
	}
	if resp.ReasoningTrace != nil {
		tr := types.CloneReasoningLayerRecords(resp.ReasoningTrace)
		for i := range tr {
			tr[i].Layer = redactCLIString(tr[i].Layer)
			tr[i].Status = redactCLIString(tr[i].Status)
			tr[i].Reason = redactCLIString(tr[i].Reason)
			tr[i].ModelsUsed = redactStringSlice(tr[i].ModelsUsed)
		}
		cp.ReasoningTrace = tr
	}
	if resp.DeveloperSummary != nil {
		ds := types.CloneEngineeringSummary(resp.DeveloperSummary)
		ds.Understood = redactCLIString(ds.Understood)
		ds.Discovered = redactStringSlice(ds.Discovered)
		ds.ContributingModels = redactStringSlice(ds.ContributingModels)
		ds.Uncertainties = redactStringSlice(ds.Uncertainties)
		ds.NextExecutableTasks = redactStringSlice(ds.NextExecutableTasks)
		for i := range ds.Recommendations {
			ds.Recommendations[i].ID = redactCLIString(ds.Recommendations[i].ID)
			ds.Recommendations[i].Title = redactCLIString(ds.Recommendations[i].Title)
			ds.Recommendations[i].ActionTier = types.DiscoveryActionTier(redactCLIString(string(ds.Recommendations[i].ActionTier)))
			ds.Recommendations[i].Why = redactCLIString(ds.Recommendations[i].Why)
			ds.Recommendations[i].EvidenceRefs = redactStringSlice(ds.Recommendations[i].EvidenceRefs)
			ds.Recommendations[i].SourceKind = redactCLIString(ds.Recommendations[i].SourceKind)
		}
		cp.DeveloperSummary = ds
	}
	cp.CostLedger = redactCostLedgerForCLI(resp.CostLedger)
	if resp.EstimatedCostUSD != nil {
		c := *resp.EstimatedCostUSD
		cp.EstimatedCostUSD = &c
	}
	return &cp
}

func printProjectGraphSummary(w io.Writer, gs *types.KnowledgeGraphSummary, compact bool) {
	if gs == nil {
		return
	}
	extra := ""
	if gs.HintOnly {
		extra += " hint_only=true"
	}
	if gs.PurgedDeniedCount > 0 {
		extra += fmt.Sprintf(" purged_denied=%d", gs.PurgedDeniedCount)
	}
	writeRedactedf(w, "Graph: gen=%d files=%d nodes=%d edges=%d stale=%d complete=%t authoritative=%t%s\n",
		gs.Generation, gs.FileCount, gs.NodeCount, gs.EdgeCount, gs.StaleNodeCount,
		gs.Complete, gs.AuthoritativeEnumeration, extra)
	if !compact && !gs.SyncedAt.IsZero() {
		writeRedactedf(w, "Synced At: %s\n", gs.SyncedAt.UTC().Format(time.RFC3339))
	}
}

func printProjectCrossSessionRefs(w io.Writer, heading string, refs []types.CrossSessionRef) {
	if len(refs) == 0 {
		return
	}
	writeRedactedf(w, "\n%s (%d):\n", heading, len(refs))
	for _, ref := range refs {
		status := fallbackDash(singleLineRedacted(ref.StatusOrOutcome))
		paths := fallbackDash(singleLineRedacted(strings.Join(ref.SafePaths, ",")))
		writeRedactedf(w, "  - [%s] %s (audit=%s, status=%s, paths=%s)\n",
			fallbackDash(singleLineRedacted(ref.Kind)),
			fallbackDash(singleLineRedacted(ref.CanonicalID)),
			fallbackDash(singleLineRedacted(ref.SourceAuditID)),
			status,
			paths)
	}
}

func printProjectClaims(w io.Writer, heading string, claims []types.UnderstandingClaim, compact bool) {
	if len(claims) == 0 {
		return
	}
	writeRedactedf(w, "\n%s (%d):\n", heading, len(claims))
	for _, c := range claims {
		staleTag := ""
		if c.Stale {
			staleTag = " [stale]"
		}
		writeRedactedf(w, "  - [%s|%s] %s%s: %s\n",
			fallbackDash(singleLineRedacted(string(c.EpistemicTier))),
			fallbackDash(singleLineRedacted(c.SourceKind)),
			fallbackDash(singleLineRedacted(c.ID)),
			staleTag,
			singleLineRedacted(c.Statement))
		if !compact && len(c.EvidenceRefs) > 0 {
			writeRedactedf(w, "      evidence: %s\n", singleLineRedacted(strings.Join(c.EvidenceRefs, ", ")))
		}
	}
}

func printProjectModuleSummary(w io.Writer, modules []types.ModuleSummary, compact bool) {
	if len(modules) == 0 {
		writeRedacted(w, "\nModules: (none)\n")
		return
	}
	writeRedactedf(w, "\nModules (%d):\n", len(modules))
	for _, m := range modules {
		ownersPart := ""
		if owners := redactSingleLineList(m.Owners); len(owners) > 0 {
			ownersPart = " owners=" + strings.Join(owners, ", ")
		}
		writeRedactedf(w, "  - %s [%s] files=%d tests=%d exported=%d%s\n",
			fallbackDash(singleLineRedacted(m.Module)),
			fallbackDash(singleLineRedacted(m.Language)),
			m.FileCount, m.TestFileCount, m.ExportedSymbols, ownersPart)
		if respText := singleLineRedacted(m.Responsibility); respText != "" {
			writeRedactedf(w, "      responsibility: %s\n", respText)
		}
	}
}

func formatBusinessStateTransition(tr types.BusinessStateTransition, includeEvidence bool) string {
	entity := fallbackDash(singleLineRedacted(tr.Entity))
	from := fallbackDash(singleLineRedacted(tr.FromState))
	to := fallbackDash(singleLineRedacted(tr.ToState))
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s: %s -> %s", entity, from, to)
	if trig := singleLineRedacted(tr.TriggerSymbol); trig != "" {
		sb.WriteString(" via ")
		sb.WriteString(trig)
	}
	if guard := singleLineRedacted(tr.GuardSummary); guard != "" {
		sb.WriteString(" [guard=")
		sb.WriteString(guard)
		sb.WriteString("]")
	}
	if includeEvidence {
		if ev := singleLineRedacted(tr.EvidenceRef); ev != "" {
			sb.WriteString(" (")
			sb.WriteString(ev)
			sb.WriteString(")")
		}
	}
	return sb.String()
}

func printProjectBusinessWorkflows(w io.Writer, bw *types.BusinessWorkflowMap, compact bool) {
	if bw == nil {
		return
	}
	covNote := ""
	if bw.CoverageIncomplete {
		covNote = " | coverage_incomplete=true"
	}
	writeRedactedf(w, "\nBusiness Workflows: entities=%d | transitions=%d | workflows=%d | gaps=%d | scanned_files=%d%s\n",
		len(bw.Entities), len(bw.StateTransitions), len(bw.Workflows), len(bw.Gaps), bw.ScannedFileCount, covNote)

	const (
		compactMaxEntities    = 5
		compactMaxTransitions = 5
		compactMaxWorkflows   = 4
		compactMaxSteps       = 6
		compactMaxGaps        = 5
	)

	if len(bw.Entities) > 0 {
		if compact {
			limit := min(len(bw.Entities), compactMaxEntities)
			parts := make([]string, 0, limit)
			for _, ent := range bw.Entities[:limit] {
				name := fallbackDash(singleLineRedacted(ent.Name))
				if states := redactSingleLineList(ent.States); len(states) > 0 {
					name += " [" + strings.Join(states, "->") + "]"
				}
				parts = append(parts, name)
			}
			suffix := ""
			if len(bw.Entities) > limit {
				suffix = fmt.Sprintf(" (+%d more)", len(bw.Entities)-limit)
			}
			writeRedactedf(w, "  Entities: %s%s\n", strings.Join(parts, ", "), suffix)
		} else {
			writeRedactedf(w, "  Entities (%d):\n", len(bw.Entities))
			for _, ent := range bw.Entities {
				name := fallbackDash(singleLineRedacted(ent.Name))
				tier := fallbackDash(singleLineRedacted(string(ent.EpistemicTier)))
				loc := singleLineRedacted(ent.Path)
				if mod := singleLineRedacted(ent.Module); mod != "" {
					if loc != "" && loc != mod {
						loc = mod + " @ " + loc
					} else if loc == "" {
						loc = mod
					}
				}
				locPart := ""
				if loc != "" {
					locPart = " (" + loc + ")"
				}
				statesPart := ""
				if states := redactSingleLineList(ent.States); len(states) > 0 {
					statesPart = " [" + strings.Join(states, "->") + "]"
				}
				writeRedactedf(w, "    - %s [%s]%s%s\n", name, tier, locPart, statesPart)
				if fields := redactSingleLineList(ent.Fields); len(fields) > 0 {
					writeRedactedf(w, "        fields: %s\n", strings.Join(fields, ", "))
				}
				if statusFields := redactSingleLineList(ent.StatusFields); len(statusFields) > 0 {
					writeRedactedf(w, "        status_fields: %s\n", strings.Join(statusFields, ", "))
				}
				if ops := redactSingleLineList(ent.LifecycleOps); len(ops) > 0 {
					writeRedactedf(w, "        lifecycle_ops: %s\n", strings.Join(ops, ", "))
				}
				if evs := redactSingleLineList(ent.EvidenceRefs); len(evs) > 0 {
					writeRedactedf(w, "        evidence: %s\n", strings.Join(evs, ", "))
				}
			}
		}
	}

	if len(bw.StateTransitions) > 0 {
		limit := len(bw.StateTransitions)
		if compact {
			limit = min(limit, compactMaxTransitions)
		}
		writeRedactedf(w, "  State Transitions (%d/%d):\n", limit, len(bw.StateTransitions))
		for _, tr := range bw.StateTransitions[:limit] {
			writeRedactedf(w, "    - %s\n", formatBusinessStateTransition(tr, !compact))
		}
	}

	if len(bw.Workflows) > 0 {
		limit := len(bw.Workflows)
		if compact {
			limit = min(limit, compactMaxWorkflows)
		}
		writeRedactedf(w, "  Top Workflows (%d/%d):\n", limit, len(bw.Workflows))
		for _, wf := range bw.Workflows[:limit] {
			staleTag := ""
			if wf.Stale {
				staleTag = " [stale]"
			}
			entry := ""
			if e := singleLineRedacted(wf.Entrypoint); e != "" {
				entry = " entry=" + e
			}
			writeRedactedf(w, "    - %s [%s]%s%s\n",
				fallbackDash(singleLineRedacted(wf.Name)),
				fallbackDash(singleLineRedacted(string(wf.EpistemicTier))),
				staleTag,
				entry)
			if !compact {
				if ents := redactSingleLineList(wf.Entities); len(ents) > 0 {
					writeRedactedf(w, "        entities: %s\n", strings.Join(ents, ", "))
				}
			}
			if len(wf.Steps) > 0 {
				stepLimit := len(wf.Steps)
				if compact {
					stepLimit = min(stepLimit, compactMaxSteps)
				}
				steps := make([]string, 0, stepLimit)
				for _, st := range wf.Steps[:stepLimit] {
					sym := fallbackDash(singleLineRedacted(st.Symbol))
					if kind := singleLineRedacted(st.Kind); kind != "" {
						sym += "(" + kind + ")"
					}
					if !compact {
						if ev := singleLineRedacted(st.EvidenceRef); ev != "" {
							sym += " [" + ev + "]"
						}
					}
					steps = append(steps, sym)
				}
				stepSuffix := ""
				if len(wf.Steps) > stepLimit {
					stepSuffix = fmt.Sprintf(" (+%d more)", len(wf.Steps)-stepLimit)
				}
				writeRedactedf(w, "        steps: %s%s\n", strings.Join(steps, " -> "), stepSuffix)
			}
			if !compact {
				if cmp := redactSingleLineList(wf.CrossModulePath); len(cmp) > 0 {
					writeRedactedf(w, "        cross_module_path: %s\n", strings.Join(cmp, " -> "))
				}
				if len(wf.StateTransitions) > 0 {
					localTrans := make([]string, 0, len(wf.StateTransitions))
					for _, tr := range wf.StateTransitions {
						localTrans = append(localTrans, formatBusinessStateTransition(tr, true))
					}
					writeRedactedf(w, "        transitions: %s\n", strings.Join(localTrans, "; "))
				}
				if ecp := redactSingleLineList(wf.ErrorAndCompensationPaths); len(ecp) > 0 {
					writeRedactedf(w, "        error_and_compensation_paths: %s\n", strings.Join(ecp, ", "))
				}
				if tests := redactSingleLineList(wf.RelevantTests); len(tests) > 0 {
					writeRedactedf(w, "        relevant_tests: %s\n", strings.Join(tests, ", "))
				}
			}
		}
	}

	if len(bw.Gaps) > 0 {
		limit := len(bw.Gaps)
		if compact {
			limit = min(limit, compactMaxGaps)
		}
		writeRedactedf(w, "  Workflow Gaps (%d/%d):\n", limit, len(bw.Gaps))
		for _, g := range bw.Gaps[:limit] {
			writeRedactedf(w, "    - %s [%s|%s|%s] %s\n",
				fallbackDash(singleLineRedacted(g.ID)),
				fallbackDash(singleLineRedacted(g.Severity)),
				fallbackDash(singleLineRedacted(string(g.Kind))),
				fallbackDash(singleLineRedacted(string(g.EpistemicTier))),
				fallbackDash(singleLineRedacted(g.Title)))
			if !compact {
				if evs := redactSingleLineList(g.EvidenceRefs); len(evs) > 0 {
					writeRedactedf(w, "        evidence: %s\n", strings.Join(evs, ", "))
				}
			}
			if fix := singleLineRedacted(g.RecommendedFix); fix != "" {
				writeRedactedf(w, "        fix: %s\n", fix)
			}
		}
	}

	if abstained := redactSingleLineList(bw.AbstainedDetectors); len(abstained) > 0 {
		writeRedactedf(w, "  Abstained Detectors: %s\n", strings.Join(abstained, ", "))
	}
	for _, warn := range bw.Warnings {
		if clean := singleLineRedacted(warn); clean != "" {
			writeRedactedf(w, "  Workflow Warning: %s\n", clean)
		}
	}
}

func printProjectOpportunities(w io.Writer, heading string, items []types.DiscoveryOpportunity, compact bool, isEvolution bool) {
	if len(items) == 0 {
		writeRedactedf(w, "\n%s: (none)\n", heading)
		return
	}
	writeRedactedf(w, "\n%s (%d):\n", heading, len(items))
	for _, item := range items {
		tag := string(item.Perspective)
		if isEvolution && strings.TrimSpace(string(item.EvolutionCategory)) != "" {
			tag = string(item.EvolutionCategory)
		}
		writeRedactedf(w, "  - %s [%s|%s|%s|score=%.2f] %s\n",
			fallbackDash(singleLineRedacted(item.ID)),
			fallbackDash(singleLineRedacted(string(item.ActionTier))),
			fallbackDash(singleLineRedacted(tag)),
			fallbackDash(singleLineRedacted(string(item.EpistemicTier))),
			item.PriorityScore,
			fallbackDash(singleLineRedacted(item.Title)))
		if !compact {
			if s := singleLineRedacted(item.WhatIsMissing); s != "" {
				writeRedactedf(w, "      missing: %s\n", s)
			}
			if s := singleLineRedacted(item.WhyItMatters); s != "" {
				writeRedactedf(w, "      why: %s\n", s)
			}
			if s := singleLineRedacted(item.RecommendedSolution); s != "" {
				writeRedactedf(w, "      recommendation: %s\n", s)
			}
			if len(item.EvidenceRefs) > 0 {
				writeRedactedf(w, "      evidence: %s\n", singleLineRedacted(strings.Join(item.EvidenceRefs, ", ")))
			}
		}
	}
}

func printProjectImprovement(w io.Writer, rep *types.ImprovementReport, compact bool) {
	if rep == nil {
		return
	}
	writeRedactedf(w, "Improvement Scan: read_only=%t | advisory_only=%t | candidates=%d | suggested_tasks=%d | suppressed=%d\n",
		rep.ReadOnly, rep.AdvisoryOnly, len(rep.Items), len(rep.SuggestedTasks), len(rep.SuppressedRecommendations))
	if len(rep.Items) == 0 {
		writeRedacted(w, "\nImprovement Candidates: (none)\n")
	} else {
		writeRedactedf(w, "\nImprovement Candidates (%d):\n", len(rep.Items))
		for _, it := range rep.Items {
			writeRedactedf(w, "  - %s [%s|%s|%s|score=%.1f] %s\n",
				fallbackDash(singleLineRedacted(it.ID)),
				fallbackDash(singleLineRedacted(it.Category)),
				fallbackDash(singleLineRedacted(string(it.ActionTier))),
				fallbackDash(singleLineRedacted(string(it.EpistemicTier))),
				it.PriorityScore,
				fallbackDash(singleLineRedacted(it.Title)))
			if !compact && strings.TrimSpace(it.RecommendedAction) != "" {
				writeRedactedf(w, "      action: %s\n", singleLineRedacted(it.RecommendedAction))
			}
		}
	}
	if len(rep.SuggestedTasks) > 0 {
		writeRedactedf(w, "\nSuggested Tasks (%d):\n", len(rep.SuggestedTasks))
		for _, t := range rep.SuggestedTasks {
			writeRedactedf(w, "  - [%s|score=%.1f] %s\n",
				fallbackDash(singleLineRedacted(string(t.ActionTier))),
				t.PriorityScore,
				fallbackDash(singleLineRedacted(t.Title)))
		}
	}
}

func printProjectKnowledgeQuality(w io.Writer, kq *types.KnowledgeQualityReport, compact bool) {
	if kq == nil {
		return
	}
	writeRedactedf(w, "\nKnowledge Quality: semantic_edges=%d (density=%.2f) | decisions=%d (stale=%d, superseded=%d, req_drifted=%d) | repeated_defect_clusters=%d | rolled_back_tasks=%d | rollback_conflicts=%d | regressed_tasks=%d\n",
		kq.SemanticEdgeCount, kq.SemanticEdgeDensity, kq.TotalDecisions, kq.StaleDecisionCount, kq.SupersededDecisionCount, kq.RequirementsDriftedDecisionCount,
		kq.RepeatedDefectClusterCount, kq.RolledBackTaskCount, kq.RollbackConflictCount, kq.RegressedTaskCount)
	if warnings := redactSingleLineList(kq.ContractDriftWarnings); len(warnings) > 0 {
		writeRedactedf(w, "  Contract Drift Warnings: %s\n", strings.Join(warnings, "; "))
	}
	if warnings := redactSingleLineList(kq.RequirementDriftWarnings); len(warnings) > 0 {
		writeRedactedf(w, "  Requirement Drift Warnings: %s\n", strings.Join(warnings, "; "))
	}
	if hotspots := redactSingleLineList(kq.DefectHotspotModules); len(hotspots) > 0 {
		writeRedactedf(w, "  Defect Hotspot Modules: %s\n", strings.Join(hotspots, ", "))
	}
	if len(kq.HistoricalTradeoffs) > 0 {
		limit := len(kq.HistoricalTradeoffs)
		if compact && limit > 5 {
			limit = 5
		}
		writeRedactedf(w, "  Historical Tradeoffs (%d):\n", len(kq.HistoricalTradeoffs))
		for _, ht := range kq.HistoricalTradeoffs[:limit] {
			flags := make([]string, 0, 3)
			if ht.Stale {
				if reason := singleLineRedacted(ht.StaleReason); reason != "" {
					flags = append(flags, "stale="+reason)
				} else {
					flags = append(flags, "stale=true")
				}
			}
			if ht.ContractChanged {
				flags = append(flags, "contract_changed=true")
			}
			if ht.RequirementsChanged {
				flags = append(flags, "requirements_changed=true")
			}
			flagPart := ""
			if len(flags) > 0 {
				flagPart = " [" + strings.Join(flags, ", ") + "]"
			}
			writeRedactedf(w, "    - %s (%s)%s\n",
				fallbackDash(singleLineRedacted(ht.DecisionID)),
				fallbackDash(singleLineRedacted(ht.Outcome)),
				flagPart)
			if acc := redactSingleLineList(ht.AcceptedRecommendations); len(acc) > 0 {
				writeRedactedf(w, "        accepted: %s\n", strings.Join(acc, "; "))
			}
			if rej := redactSingleLineList(ht.RejectedAlternatives); len(rej) > 0 {
				writeRedactedf(w, "        rejected: %s\n", strings.Join(rej, "; "))
			}
			if paths := redactSingleLineList(ht.SafePaths); !compact && len(paths) > 0 {
				writeRedactedf(w, "        paths: %s\n", strings.Join(paths, ", "))
			}
		}
	}
}

func printProjectSuppressedRecommendations(w io.Writer, suppressed []types.SuppressedRecommendation) {
	if len(suppressed) == 0 {
		return
	}
	writeRedactedf(w, "\nSuppressed Unchanged Rejections (%d):\n", len(suppressed))
	for _, s := range suppressed {
		extra := ""
		if rr := singleLineRedacted(s.RejectionReason); rr != "" {
			extra = " | rejection_reason: " + rr
		}
		writeRedactedf(w, "  - %s (suppressed by %s: %s%s)\n",
			fallbackDash(singleLineRedacted(s.Title)),
			fallbackDash(singleLineRedacted(s.SuppressedByDecisionID)),
			fallbackDash(singleLineRedacted(s.Reason)),
			extra)
	}
}

func printProjectReasoningTrace(w io.Writer, trace []types.ReasoningLayerRecord) {
	if len(trace) == 0 {
		return
	}
	writeRedacted(w, "\nReasoning Trace:\n")
	for _, rec := range trace {
		layer := fallbackDash(singleLineRedacted(rec.Layer))
		status := fallbackDash(singleLineRedacted(rec.Status))
		details := make([]string, 0, 3)
		if models := redactSingleLineList(rec.ModelsUsed); len(models) > 0 {
			details = append(details, "models="+strings.Join(models, ", "))
		}
		if rec.DurationMs > 0 {
			details = append(details, fmt.Sprintf("duration=%dms", rec.DurationMs))
		}
		if reason := singleLineRedacted(rec.Reason); reason != "" {
			details = append(details, "reason="+reason)
		}
		if len(details) > 0 {
			writeRedactedf(w, "  - %s [%s] | %s\n", layer, status, strings.Join(details, " | "))
		} else {
			writeRedactedf(w, "  - %s [%s]\n", layer, status)
		}
	}
}

func printProjectDeveloperSummary(w io.Writer, ds *types.EngineeringSummary) {
	if ds == nil {
		return
	}
	writeRedactedf(w, "\nDeveloper Summary:\n")
	writeRedactedf(w, "  Understood: %s\n", fallbackDash(singleLineRedacted(ds.Understood)))
	writeRedactedf(w, "  Models: %s | Verified: %d | Inferred: %d\n",
		fallbackDash(singleLineRedacted(strings.Join(ds.ContributingModels, ", "))),
		ds.VerifiedCount, ds.InferredCount)
	if len(ds.Recommendations) > 0 {
		writeRedactedf(w, "  Top Recommendations (%d):\n", len(ds.Recommendations))
		for _, rec := range ds.Recommendations {
			writeRedactedf(w, "    - [%s] %s — %s\n",
				fallbackDash(singleLineRedacted(string(rec.ActionTier))),
				singleLineRedacted(rec.Title),
				singleLineRedacted(rec.Why))
		}
	}
	if len(ds.Uncertainties) > 0 {
		writeRedactedf(w, "  Uncertainties: %s\n", singleLineRedacted(strings.Join(ds.Uncertainties, "; ")))
	}
	if len(ds.NextExecutableTasks) > 0 {
		writeRedactedf(w, "  Next Tasks: %s\n", singleLineRedacted(strings.Join(ds.NextExecutableTasks, " | ")))
	}
}

func printProjectResult(w io.Writer, resp *transport.ProjectResponse, detail string, asJSON bool) {
	if w == nil {
		return
	}
	if asJSON {
		b, err := json.MarshalIndent(redactProjectResponseForCLI(resp), "", "  ")
		if err != nil {
			return
		}
		fmt.Fprintln(w, string(b))
		return
	}
	if resp == nil {
		return
	}
	compact := strings.EqualFold(strings.TrimSpace(detail), "compact")

	writeRedactedf(w, "Project Action: %s | Workspace Hash: %s\n",
		fallbackDash(singleLineRedacted(resp.Action)),
		fallbackDash(singleLineRedacted(resp.WorkspaceHash)))

	if resp.Action == transport.ProjectActionInvalidate {
		writeRedactedf(w, "Invalidated Scope: %s | Cost Ledger Preserved: %t\n",
			fallbackDash(singleLineRedacted(resp.InvalidatedScope)),
			resp.CostLedgerPreserved)
	}

	printProjectGraphSummary(w, resp.GraphSummary, compact)
	if wp := resp.WorkflowPlan; wp != nil {
		writeRedactedf(w, "Workflow Plan: task_type=%s | depth=%s | reasoning=%s | discovery=%s | impact=%t (max_depth=%d)\n",
			fallbackDash(singleLineRedacted(string(wp.TaskType))),
			fallbackDash(singleLineRedacted(string(wp.Depth))),
			fallbackDash(singleLineRedacted(wp.ReasoningDepth)),
			fallbackDash(singleLineRedacted(wp.DiscoveryMode)),
			wp.EnableImpactAnalysis,
			wp.ImpactMaxDepth)
	}

	switch resp.Action {
	case transport.ProjectActionQuery:
		if qr := resp.QueryResult; qr != nil {
			writeRedactedf(w, "Query: kind=%s | epistemic=%s | closure_verified=%t | inventory_drifted=%t\n",
				fallbackDash(singleLineRedacted(string(qr.Kind))),
				fallbackDash(singleLineRedacted(string(qr.EpistemicTier))),
				qr.ClosureVerified,
				qr.InventoryDrifted)
			if strings.TrimSpace(qr.Target) != "" {
				writeRedactedf(w, "Target: %s\n", singleLineRedacted(qr.Target))
			}
			if len(qr.TargetPaths) > 0 {
				writeRedactedf(w, "Target Paths: %s\n", singleLineRedacted(strings.Join(qr.TargetPaths, ", ")))
			}
			if len(qr.Nodes) == 0 {
				writeRedacted(w, "\nNodes: (none)\n")
			} else {
				writeRedactedf(w, "\nNodes (%d):\n", len(qr.Nodes))
				for _, n := range qr.Nodes {
					loc := singleLineRedacted(n.Path)
					if loc != "" && n.Line > 0 {
						loc = fmt.Sprintf("%s:%d", loc, n.Line)
					}
					if loc == "" {
						loc = singleLineRedacted(n.Module)
					}
					staleTag := ""
					if n.Stale {
						staleTag = " [stale]"
					}
					if loc != "" {
						writeRedactedf(w, "  - [%s] %s (%s)%s\n",
							fallbackDash(singleLineRedacted(string(n.Kind))),
							fallbackDash(singleLineRedacted(n.Name)),
							loc,
							staleTag)
					} else {
						writeRedactedf(w, "  - [%s] %s%s\n",
							fallbackDash(singleLineRedacted(string(n.Kind))),
							fallbackDash(singleLineRedacted(n.Name)),
							staleTag)
					}
				}
			}
			if len(qr.Edges) > 0 {
				writeRedactedf(w, "\nEdges (%d):\n", len(qr.Edges))
				for _, e := range qr.Edges {
					tomb := ""
					if e.Tombstoned {
						tomb = " [tombstoned]"
					}
					writeRedactedf(w, "  - %s --%s--> %s%s\n",
						fallbackDash(singleLineRedacted(e.FromID)),
						fallbackDash(singleLineRedacted(string(e.Kind))),
						fallbackDash(singleLineRedacted(e.ToID)),
						tomb)
				}
			}
			printProjectCrossSessionRefs(w, "Cross-Session Refs", qr.CrossSessionRefs)
			if len(qr.StalePaths) > 0 {
				writeRedactedf(w, "\nStale Paths: %s\n", singleLineRedacted(strings.Join(qr.StalePaths, ", ")))
			}
		}

	case transport.ProjectActionUnderstand:
		if u := resp.Understanding; u != nil {
			writeRedactedf(w, "Understanding: closure_verified=%t | inventory_drifted=%t\n",
				u.ClosureVerified, u.InventoryDrifted)
			if s := singleLineRedacted(u.PurposeSummary); s != "" {
				writeRedactedf(w, "Purpose: %s\n", s)
			}
			printProjectModuleSummary(w, u.Modules, compact)
			if len(u.Entrypoints) > 0 {
				writeRedactedf(w, "\nEntrypoints: %s\n", singleLineRedacted(strings.Join(u.Entrypoints, ", ")))
			}
			printProjectBusinessWorkflows(w, u.BusinessWorkflows, compact)
			writeRedactedf(w, "\nTesting Profile: test_files=%d test_functions=%d tested_modules=%d untested_modules=%d epistemic=%s\n",
				u.TestingProfile.TotalTestFiles,
				u.TestingProfile.TotalTestFunctions,
				len(u.TestingProfile.TestedModules),
				len(u.TestingProfile.UntestedModules),
				fallbackDash(singleLineRedacted(string(u.TestingProfile.EpistemicTier))))
			printProjectClaims(w, "Confirmed Facts", u.ConfirmedFacts, compact)
			printProjectClaims(w, "Documented Requirements", u.DocumentedRequirements, compact)
			printProjectClaims(w, "Inferred Requirements", u.InferredRequirements, compact)
			printProjectClaims(w, "Unverified Assumptions", u.UnverifiedAssumptions, compact)
			printProjectClaims(w, "Known Gaps", u.KnownGaps, compact)
			printProjectCrossSessionRefs(w, "Historical Decisions", u.HistoricalDecisions)
			if len(u.StalePaths) > 0 {
				writeRedactedf(w, "\nStale Paths: %s\n", singleLineRedacted(strings.Join(u.StalePaths, ", ")))
			}
		}

	case transport.ProjectActionDiscover:
		if ds := resp.DiscoverySummary; ds != nil {
			writeRedactedf(w, "Ranking Summary: mandatory=%d | optional=%d | speculative=%d | pruned_low_value=%d\n",
				ds.MandatoryCorrections, ds.OptionalImprovements, ds.SpeculativeIdeas, ds.PrunedLowValueCount)
		}
		printProjectOpportunities(w, "Opportunities", resp.Opportunities, compact, false)
		printProjectOpportunities(w, "Evolution Risks", resp.EvolutionRisks, compact, true)

	case transport.ProjectActionImpact:
		if imp := resp.Impact; imp != nil {
			writeRedactedf(w, "Impact: closure_verified=%t | inventory_drifted=%t\n",
				imp.ClosureVerified, imp.InventoryDrifted)
			if len(imp.TargetPaths) > 0 {
				writeRedactedf(w, "Target Paths: %s\n", singleLineRedacted(strings.Join(imp.TargetPaths, ", ")))
			}
			if s := singleLineRedacted(imp.ProposedChange); s != "" {
				writeRedactedf(w, "Proposed Change: %s\n", s)
			}
			dims := []types.ImpactDimensionDetail{
				imp.RelatedModules,
				imp.PublicInterfaces,
				imp.ExistingBehavior,
				imp.DataStructures,
				imp.Dependencies,
				imp.AffectedTests,
				imp.Performance,
				imp.UserExperience,
				imp.BackwardCompatibility,
			}
			writeRedacted(w, "\nImpact Dimensions (9):\n")
			for _, d := range dims {
				staleTag := ""
				if d.Stale {
					staleTag = " [stale]"
				}
				writeRedactedf(w, "  - %-22s [severity=%-6s|%s]%s %s\n",
					fallbackDash(singleLineRedacted(d.Dimension)),
					fallbackDash(singleLineRedacted(d.Severity)),
					fallbackDash(singleLineRedacted(string(d.EpistemicTier))),
					staleTag,
					fallbackDash(singleLineRedacted(d.Summary)))
				if !compact && len(d.AffectedItems) > 0 {
					writeRedactedf(w, "      affected: %s\n", singleLineRedacted(strings.Join(d.AffectedItems, ", ")))
				}
			}
			if len(imp.RequirementConflicts) > 0 {
				writeRedactedf(w, "\nRequirement Conflicts (%d):\n", len(imp.RequirementConflicts))
				for _, c := range imp.RequirementConflicts {
					writeRedactedf(w, "  - %s [%s|%s]: %s\n",
						fallbackDash(singleLineRedacted(c.ID)),
						fallbackDash(singleLineRedacted(string(c.EpistemicTier))),
						fallbackDash(singleLineRedacted(c.SourceKind)),
						singleLineRedacted(c.Summary))
				}
			}
			if len(imp.SimplificationOpportunities) > 0 {
				writeRedactedf(w, "\nSimplification Opportunities (%d):\n", len(imp.SimplificationOpportunities))
				for _, s := range imp.SimplificationOpportunities {
					writeRedactedf(w, "  - %s [%s]: %s\n",
						fallbackDash(singleLineRedacted(s.ID)),
						fallbackDash(singleLineRedacted(string(s.EpistemicTier))),
						singleLineRedacted(s.Summary))
				}
			}
			printProjectCrossSessionRefs(w, "Cross-Session Refs", imp.CrossSessionRefs)
			if len(imp.StalePaths) > 0 {
				writeRedactedf(w, "\nStale Paths: %s\n", singleLineRedacted(strings.Join(imp.StalePaths, ", ")))
			}
		}

	case transport.ProjectActionImprove:
		printProjectImprovement(w, resp.Improvement, compact)
	}

	kq := resp.KnowledgeQuality
	if kq == nil && resp.Action == transport.ProjectActionImprove && resp.Improvement != nil {
		kqCopy := resp.Improvement.KnowledgeQuality
		kq = &kqCopy
	}
	printProjectKnowledgeQuality(w, kq, compact)

	suppressed := resp.SuppressedRecommendations
	if len(suppressed) == 0 && resp.Action == transport.ProjectActionImprove && resp.Improvement != nil {
		suppressed = resp.Improvement.SuppressedRecommendations
	}
	printProjectSuppressedRecommendations(w, suppressed)

	if mr := resp.ModelReasoning; mr != nil {
		writeRedactedf(w, "\nModel Reasoning: mode=%s | trigger=%s | depth=%s | static=%d | model_inferred=%d | calls=%d\n",
			fallbackDash(singleLineRedacted(mr.Mode)),
			fallbackDash(singleLineRedacted(mr.TriggerMode)),
			fallbackDash(singleLineRedacted(mr.ReasoningDepth)),
			mr.StaticConfirmedCount,
			mr.ModelInferredCount,
			mr.CallsUsed)
		if mr.Degraded {
			writeRedactedf(w, "  Degraded: %s\n", singleLineRedacted(mr.DegradedReason))
		}
		if len(mr.IndependentAnalyses) > 0 {
			models := make([]string, 0, len(mr.IndependentAnalyses))
			for _, a := range mr.IndependentAnalyses {
				models = append(models, fmt.Sprintf("%s(%s:+%d)", singleLineRedacted(a.ModelAlias), singleLineRedacted(a.ModelFamily), a.AddedItemCount))
			}
			writeRedactedf(w, "  Models: %s\n", strings.Join(models, ", "))
		}
		if len(mr.Rebuttals) > 0 {
			writeRedactedf(w, "  Evidence Rebuttals (%d):\n", len(mr.Rebuttals))
			for _, r := range mr.Rebuttals {
				writeRedactedf(w, "    - [%s] %s on %s: %s\n",
					singleLineRedacted(r.Stance),
					singleLineRedacted(r.ReviewerAlias),
					singleLineRedacted(r.TargetID),
					singleLineRedacted(r.Rationale))
			}
		}
	}
	trace := resp.ReasoningTrace
	if len(trace) == 0 && resp.ModelReasoning != nil {
		trace = resp.ModelReasoning.ExecutedLayers
	}
	if len(trace) > 0 {
		printProjectReasoningTrace(w, trace)
	}
	printProjectDeveloperSummary(w, resp.DeveloperSummary)

	if resp.EstimatedCostUSD != nil {
		writeRedactedf(w, "\nEstimated cost: $%.4f\n", *resp.EstimatedCostUSD)
	}
	if resp.CostLedger != nil && resp.CostLedger.BoundViolated {
		writeRedactedf(w, "Cost budget violated: %s\n", singleLineRedacted(resp.CostLedger.BoundViolationReason))
	}
	for _, warn := range resp.Warnings {
		writeRedactedf(w, "Warning: %s\n", warn)
	}
	if strings.TrimSpace(resp.NextAction) != "" {
		writeRedactedf(w, "Next: %s\n", resp.NextAction)
	}
}
