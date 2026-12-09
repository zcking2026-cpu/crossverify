package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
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

func sortedRedactedStringMapEntries(in map[string]string) []string {
	if len(in) == 0 {
		return nil
	}
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		rk := singleLineRedacted(k)
		rv := singleLineRedacted(in[k])
		if rk == "" && rv == "" {
			continue
		}
		if rk == "" {
			out = append(out, rv)
		} else if rv == "" {
			out = append(out, rk)
		} else {
			out = append(out, rk+"="+rv)
		}
	}
	return out
}

func sortedRedactedStringIntEntries(in map[string]int) []string {
	if len(in) == 0 {
		return nil
	}
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		rk := singleLineRedacted(k)
		if rk == "" {
			continue
		}
		out = append(out, fmt.Sprintf("%s:%d", rk, in[k]))
	}
	return out
}

func truncateConciseLine(s string, maxLen int) string {
	clean := singleLineRedacted(s)
	if maxLen <= 0 || len(clean) <= maxLen {
		return clean
	}
	if maxLen > 3 {
		return strings.TrimSpace(clean[:maxLen-3]) + "..."
	}
	return clean[:maxLen]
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
	r.RootCause = redactCLIString(r.RootCause)
	r.FindingCategory = redactCLIString(r.FindingCategory)
	r.LastFailureSummary = redactCLIString(r.LastFailureSummary)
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

func redactWorkflowScanCoverageForCLI(in *types.WorkflowScanCoverage) *types.WorkflowScanCoverage {
	if in == nil {
		return nil
	}
	cp := types.CloneWorkflowScanCoverage(in)
	cp.ScannedByLanguage = redactStringIntMapForCLI(cp.ScannedByLanguage)
	cp.ParseFailuresByLanguage = redactStringIntMapForCLI(cp.ParseFailuresByLanguage)
	cp.AbstainedByDetector = redactStringMap(cp.AbstainedByDetector)
	cp.SchemaOrInfraPaths = redactStringSlice(cp.SchemaOrInfraPaths)
	return cp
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
			bw.Workflows[i].Steps[j].EpistemicTier = types.EpistemicTier(redactCLIString(string(bw.Workflows[i].Steps[j].EpistemicTier)))
			bw.Workflows[i].Steps[j].BoundaryKind = redactCLIString(bw.Workflows[i].Steps[j].BoundaryKind)
			bw.Workflows[i].Steps[j].Uncertainties = redactStringSlice(bw.Workflows[i].Steps[j].Uncertainties)
		}
		bw.Workflows[i].CrossModulePath = redactStringSlice(bw.Workflows[i].CrossModulePath)
		bw.Workflows[i].StateTransitions = redactBusinessStateTransitionsForCLI(bw.Workflows[i].StateTransitions)
		bw.Workflows[i].ErrorAndCompensationPaths = redactStringSlice(bw.Workflows[i].ErrorAndCompensationPaths)
		bw.Workflows[i].RelevantTests = redactStringSlice(bw.Workflows[i].RelevantTests)
		bw.Workflows[i].EpistemicTier = types.EpistemicTier(redactCLIString(string(bw.Workflows[i].EpistemicTier)))
		bw.Workflows[i].Uncertainties = redactStringSlice(bw.Workflows[i].Uncertainties)
		bw.Workflows[i].BoundaryCrossings = redactStringSlice(bw.Workflows[i].BoundaryCrossings)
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
		bw.Gaps[i].Uncertainties = redactStringSlice(bw.Gaps[i].Uncertainties)
		bw.Gaps[i].BoundaryCrossings = redactStringSlice(bw.Gaps[i].BoundaryCrossings)
	}
	bw.ScanCoverage = redactWorkflowScanCoverageForCLI(bw.ScanCoverage)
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
		s.AcceptanceReason = redactCLIString(s.AcceptanceReason)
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
		ht.Rationale = redactCLIString(ht.Rationale)
		ht.SafePaths = redactStringSlice(ht.SafePaths)
		ht.AcceptedRecommendations = redactStringSlice(ht.AcceptedRecommendations)
		ht.AcceptanceReasons = redactStringMap(ht.AcceptanceReasons)
		ht.RejectedAlternatives = redactStringSlice(ht.RejectedAlternatives)
		ht.RejectionReasons = redactStringMap(ht.RejectionReasons)
		ht.StaleReason = redactCLIString(ht.StaleReason)
		out[i] = ht
	}
	return out
}

func redactRecurringRootCausesForCLI(in []types.RecurringRootCauseSummary) []types.RecurringRootCauseSummary {
	if in == nil {
		return nil
	}
	out := make([]types.RecurringRootCauseSummary, len(in))
	for i, rc := range in {
		rc.RootCause = redactCLIString(rc.RootCause)
		rc.Category = redactCLIString(rc.Category)
		rc.AffectedPaths = redactStringSlice(rc.AffectedPaths)
		rc.Module = redactCLIString(rc.Module)
		out[i] = rc
	}
	return out
}

func redactArchitecturalTrendForCLI(in *types.ArchitecturalTrendSummary) *types.ArchitecturalTrendSummary {
	if in == nil {
		return nil
	}
	cp := *in
	cp.Status = redactCLIString(cp.Status)
	cp.Summary = redactCLIString(cp.Summary)
	return &cp
}

func redactKnowledgeQualityForCLI(kq types.KnowledgeQualityReport) types.KnowledgeQualityReport {
	kq.ExtractorDistribution = redactStringIntMapForCLI(kq.ExtractorDistribution)
	kq.ContractDriftWarnings = redactStringSlice(kq.ContractDriftWarnings)
	kq.RequirementDriftWarnings = redactStringSlice(kq.RequirementDriftWarnings)
	kq.DefectHotspotModules = redactStringSlice(kq.DefectHotspotModules)
	kq.HistoricalTradeoffs = redactHistoricalTradeoffsForCLI(kq.HistoricalTradeoffs)
	kq.RecurringRootCauses = redactRecurringRootCausesForCLI(kq.RecurringRootCauses)
	kq.ArchitecturalTrend = redactArchitecturalTrendForCLI(kq.ArchitecturalTrend)
	kq.RollbackHotspotModules = redactStringSlice(kq.RollbackHotspotModules)
	kq.UnimplementedBaselineRequirements = redactStringSlice(kq.UnimplementedBaselineRequirements)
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
		d.Bucket = types.RecommendationBucket(redactCLIString(string(d.Bucket)))
		d.SourceKind = redactCLIString(d.SourceKind)
		d.EvolutionCategory = types.EvolutionRiskCategory(redactCLIString(string(d.EvolutionCategory)))
		d.EpistemicTier = types.EpistemicTier(redactCLIString(string(d.EpistemicTier)))
		d.WhatIsMissing = redactCLIString(d.WhatIsMissing)
		d.WhyItMatters = redactCLIString(d.WhyItMatters)
		d.Problem = redactCLIString(d.Problem)
		d.ImpactScope = redactCLIString(d.ImpactScope)
		d.WhyWorthHandling = redactCLIString(d.WhyWorthHandling)
		d.AffectedWorkflow = redactCLIString(d.AffectedWorkflow)
		d.EvidenceRefs = redactStringSlice(d.EvidenceRefs)
		d.ConsequenceIfUnresolved = redactCLIString(d.ConsequenceIfUnresolved)
		d.RecommendedSolution = redactCLIString(d.RecommendedSolution)
		d.Alternatives = redactStringSlice(d.Alternatives)
		d.EstimatedCost = redactCLIString(d.EstimatedCost)
		d.ExpectedBenefit = redactCLIString(d.ExpectedBenefit)
		d.PotentialSideEffects = redactStringSlice(d.PotentialSideEffects)
		d.VerificationMethod = redactCLIString(d.VerificationMethod)
		d.Assumptions = redactStringSlice(d.Assumptions)
		d.ExistingCapabilityOverlap = redactCLIString(d.ExistingCapabilityOverlap)
		d.OverlappingCapabilityRefs = redactStringSlice(d.OverlappingCapabilityRefs)
		d.TimingUrgency = redactCLIString(d.TimingUrgency)
		d.UrgencyRationale = redactCLIString(d.UrgencyRationale)
		d.SimplerAlternative = redactCLIString(d.SimplerAlternative)
		d.JudgmentFlags = redactStringSlice(d.JudgmentFlags)
		d.Disposition = redactCLIString(d.Disposition)
		d.DispositionReason = redactCLIString(d.DispositionReason)
		d.ReconsiderationReason = redactCLIString(d.ReconsiderationReason)
		out[i] = d
	}
	return out
}

func redactFilteredOpportunitiesForCLI(in []types.FilteredOpportunityDecision) []types.FilteredOpportunityDecision {
	if in == nil {
		return nil
	}
	out := make([]types.FilteredOpportunityDecision, len(in))
	for i, f := range in {
		f.ID = redactCLIString(f.ID)
		f.Title = redactCLIString(f.Title)
		f.Bucket = types.RecommendationBucket(redactCLIString(string(f.Bucket)))
		f.Disposition = redactCLIString(f.Disposition)
		f.ReasonCodes = redactStringSlice(f.ReasonCodes)
		f.Rationale = redactCLIString(f.Rationale)
		f.SimplerAlternative = redactCLIString(f.SimplerAlternative)
		f.OverlappingRefs = redactStringSlice(f.OverlappingRefs)
		out[i] = f
	}
	return out
}

func redactDeepImproveStagesForCLI(in []types.DeepImproveStageStatus) []types.DeepImproveStageStatus {
	if in == nil {
		return nil
	}
	out := make([]types.DeepImproveStageStatus, len(in))
	for i, st := range in {
		st.Stage = redactCLIString(st.Stage)
		st.Status = redactCLIString(st.Status)
		st.ModelAlias = redactCLIString(st.ModelAlias)
		st.ModelFamily = redactCLIString(st.ModelFamily)
		st.Reason = redactCLIString(st.Reason)
		out[i] = st
	}
	return out
}

func redactModelDisagreementsForCLI(in []types.ModelDisagreement) []types.ModelDisagreement {
	if in == nil {
		return nil
	}
	out := make([]types.ModelDisagreement, len(in))
	for i, d := range in {
		d.ID = redactCLIString(d.ID)
		d.Topic = redactCLIString(d.Topic)
		d.TargetID = redactCLIString(d.TargetID)
		d.Stance = redactCLIString(d.Stance)
		d.PrimaryModel = redactCLIString(d.PrimaryModel)
		d.PeerModel = redactCLIString(d.PeerModel)
		d.PrimaryPosition = redactCLIString(d.PrimaryPosition)
		d.PeerPosition = redactCLIString(d.PeerPosition)
		d.EvidenceRefs = redactStringSlice(d.EvidenceRefs)
		d.Resolution = redactCLIString(d.Resolution)
		out[i] = d
	}
	return out
}

func redactProposalAdjudicationsForCLI(in []types.ProposalAdjudication) []types.ProposalAdjudication {
	if in == nil {
		return nil
	}
	out := make([]types.ProposalAdjudication, len(in))
	for i, a := range in {
		a.ProposalID = redactCLIString(a.ProposalID)
		a.Title = redactCLIString(a.Title)
		a.ProposedBy = redactCLIString(a.ProposedBy)
		a.Disposition = redactCLIString(a.Disposition)
		a.Rationale = redactCLIString(a.Rationale)
		a.EvidenceRefs = redactStringSlice(a.EvidenceRefs)
		a.ResolvedDisagreementID = redactCLIString(a.ResolvedDisagreementID)
		a.Bucket = types.RecommendationBucket(redactCLIString(string(a.Bucket)))
		a.ActionTier = types.DiscoveryActionTier(redactCLIString(string(a.ActionTier)))
		out[i] = a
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

func redactAutoReviewFindingsForCLI(in []types.AutoReviewFinding) []types.AutoReviewFinding {
	if in == nil {
		return nil
	}
	out := make([]types.AutoReviewFinding, len(in))
	for i, f := range in {
		f.ID = redactCLIString(f.ID)
		f.Severity = redactCLIString(f.Severity)
		f.Category = redactCLIString(f.Category)
		f.Title = redactCLIString(f.Title)
		f.Description = redactCLIString(f.Description)
		f.FilePath = redactCLIString(f.FilePath)
		f.ModelAlias = redactCLIString(f.ModelAlias)
		f.ProviderFamily = redactCLIString(f.ProviderFamily)
		f.SuggestedFix = redactCLIString(f.SuggestedFix)
		out[i] = f
	}
	return out
}

func redactAutoReviewDisagreementsForCLI(in []types.AutoReviewDisagreement) []types.AutoReviewDisagreement {
	if in == nil {
		return nil
	}
	out := make([]types.AutoReviewDisagreement, len(in))
	for i, d := range in {
		d.Topic = redactCLIString(d.Topic)
		d.Positions = redactStringMap(d.Positions)
		d.PrimaryResolution = redactCLIString(d.PrimaryResolution)
		out[i] = d
	}
	return out
}

func redactAutoReviewReportForCLI(in *types.AutoReviewReport) *types.AutoReviewReport {
	if in == nil {
		return nil
	}
	cp := types.CloneAutoReviewReport(in)
	cp.SchemaVersion = redactCLIString(cp.SchemaVersion)
	cp.ReviewID = redactCLIString(cp.ReviewID)
	cp.WorkspaceHash = redactCLIString(cp.WorkspaceHash)
	cp.WorkspacePath = redactCLIString(cp.WorkspacePath)
	cp.SnapshotID = redactCLIString(cp.SnapshotID)
	cp.Status = redactCLIString(cp.Status)
	cp.ReasoningStatus = types.ReasoningExecutionStatus(redactCLIString(string(cp.ReasoningStatus)))
	cp.ReasoningWhy = redactCLIString(cp.ReasoningWhy)
	cp.ModelsUsed = redactStringSlice(cp.ModelsUsed)
	cp.ProviderFamilies = redactStringSlice(cp.ProviderFamilies)
	cp.ChangedFiles = redactStringSlice(cp.ChangedFiles)
	cp.StagedFiles = redactStringSlice(cp.StagedFiles)
	cp.UnstagedFiles = redactStringSlice(cp.UnstagedFiles)
	cp.UntrackedFiles = redactStringSlice(cp.UntrackedFiles)
	cp.DeletedFiles = redactStringSlice(cp.DeletedFiles)
	cp.RenamedFiles = redactStringSlice(cp.RenamedFiles)
	cp.StaticFacts = redactStringSlice(cp.StaticFacts)
	cp.ConfirmedIssues = redactAutoReviewFindingsForCLI(cp.ConfirmedIssues)
	cp.SuggestedImprovements = redactAutoReviewFindingsForCLI(cp.SuggestedImprovements)
	cp.Disagreements = redactAutoReviewDisagreementsForCLI(cp.Disagreements)
	cp.PrimarySynthesis = redactCLIString(cp.PrimarySynthesis)
	cp.OmittedFiles = redactStringSlice(cp.OmittedFiles)
	cp.IncompleteReason = redactCLIString(cp.IncompleteReason)
	cp.RecordDigest = redactCLIString(cp.RecordDigest)
	return cp
}

func redactWorkflowLocalReviewViewForCLI(in *types.WorkflowLocalReviewView) *types.WorkflowLocalReviewView {
	if in == nil {
		return nil
	}
	cp := *in
	cp.Freshness = redactCLIString(cp.Freshness)
	cp.Status = redactCLIString(cp.Status)
	cp.ReasoningStatus = types.ReasoningExecutionStatus(redactCLIString(string(cp.ReasoningStatus)))
	cp.ReasoningWhy = redactCLIString(cp.ReasoningWhy)
	cp.ModelsUsed = redactStringSlice(in.ModelsUsed)
	cp.ProviderFamilies = redactStringSlice(in.ProviderFamilies)
	cp.IncompleteReason = redactCLIString(cp.IncompleteReason)
	cp.Report = redactAutoReviewReportForCLI(in.Report)
	return &cp
}

func redactPublicationRecordForCLI(in *types.PublicationRecord) *types.PublicationRecord {
	if in == nil {
		return nil
	}
	cp := types.ClonePublicationRecord(in)
	cp.SchemaVersion = redactCLIString(cp.SchemaVersion)
	cp.PublicationID = redactCLIString(cp.PublicationID)
	cp.WorkspaceHash = redactCLIString(cp.WorkspaceHash)
	cp.WorkspacePath = redactCLIString(cp.WorkspacePath)
	cp.Branch = redactCLIString(cp.Branch)
	cp.Remote = redactCLIString(cp.Remote)
	cp.DestinationRef = redactCLIString(cp.DestinationRef)
	cp.CommitSHA = redactCLIString(cp.CommitSHA)
	cp.TreeSHA = redactCLIString(cp.TreeSHA)
	cp.ValidationReceiptID = redactCLIString(cp.ValidationReceiptID)
	cp.ValidationReceiptDigest = redactCLIString(cp.ValidationReceiptDigest)
	cp.RecoveryCommands = redactStringSlice(cp.RecoveryCommands)
	cp.RecordDigest = redactCLIString(cp.RecordDigest)
	return cp
}

func redactWorkspaceWorkflowStatusForCLI(in *types.WorkspaceWorkflowStatus) *types.WorkspaceWorkflowStatus {
	if in == nil {
		return nil
	}
	cp := *in
	cp.WorkspacePath = redactCLIString(cp.WorkspacePath)
	cp.WorkspaceHash = redactCLIString(cp.WorkspaceHash)

	cp.CurrentObjective.Status = redactCLIString(cp.CurrentObjective.Status)
	cp.CurrentObjective.GrantID = redactCLIString(cp.CurrentObjective.GrantID)
	cp.CurrentObjective.DefaultAuditID = redactCLIString(cp.CurrentObjective.DefaultAuditID)
	cp.CurrentObjective.Summary = redactCLIString(cp.CurrentObjective.Summary)
	cp.CurrentObjective.ScopePaths = redactStringSlice(in.CurrentObjective.ScopePaths)
	cp.CurrentObjective.SelectedOpportunityIDs = redactStringSlice(in.CurrentObjective.SelectedOpportunityIDs)
	cp.CurrentObjective.IssuedBy = redactCLIString(cp.CurrentObjective.IssuedBy)
	if in.CurrentObjective.ExpiresAt != nil {
		ts := *in.CurrentObjective.ExpiresAt
		cp.CurrentObjective.ExpiresAt = &ts
	}

	cp.LocalChanges.CanonicalSnapshotID = redactCLIString(cp.LocalChanges.CanonicalSnapshotID)
	cp.LocalChanges.Branch = redactCLIString(cp.LocalChanges.Branch)
	cp.LocalChanges.HeadSHA = redactCLIString(cp.LocalChanges.HeadSHA)
	cp.LocalChanges.StagedFiles = redactStringSlice(in.LocalChanges.StagedFiles)
	cp.LocalChanges.UnstagedFiles = redactStringSlice(in.LocalChanges.UnstagedFiles)
	cp.LocalChanges.UntrackedFiles = redactStringSlice(in.LocalChanges.UntrackedFiles)
	cp.LocalChanges.DeletedFiles = redactStringSlice(in.LocalChanges.DeletedFiles)
	cp.LocalChanges.RenamedFiles = redactStringSlice(in.LocalChanges.RenamedFiles)

	cp.ParticipatingModels.HostFamily = redactCLIString(cp.ParticipatingModels.HostFamily)
	cp.ParticipatingModels.ConfiguredExternalModels = redactStringSlice(in.ParticipatingModels.ConfiguredExternalModels)
	cp.ParticipatingModels.ExternalFamilies = redactStringSlice(in.ParticipatingModels.ExternalFamilies)
	if in.ParticipatingModels.HostCapabilities != nil {
		caps := make([]types.HostCapabilityEntry, len(in.ParticipatingModels.HostCapabilities))
		for i, c := range in.ParticipatingModels.HostCapabilities {
			c.Host = redactCLIString(c.Host)
			c.ConfigPath = redactCLIString(c.ConfigPath)
			c.Layout = redactCLIString(c.Layout)
			c.VerifiedEvents = redactStringSlice(c.VerifiedEvents)
			c.ExperimentalEvents = redactStringSlice(c.ExperimentalEvents)
			c.OutputContract = redactCLIString(c.OutputContract)
			c.FallbackCommands = redactStringSlice(c.FallbackCommands)
			caps[i] = c
		}
		cp.ParticipatingModels.HostCapabilities = caps
	}

	if lr := redactWorkflowLocalReviewViewForCLI(&in.LocalReview); lr != nil {
		cp.LocalReview = *lr
	}

	if in.ConfirmedIssues != nil {
		issues := make([]types.WorkflowIssueItem, len(in.ConfirmedIssues))
		for i, it := range in.ConfirmedIssues {
			it.Source = redactCLIString(it.Source)
			it.ID = redactCLIString(it.ID)
			it.Severity = redactCLIString(it.Severity)
			it.Title = redactCLIString(it.Title)
			it.FilePath = redactCLIString(it.FilePath)
			issues[i] = it
		}
		cp.ConfirmedIssues = issues
	}
	if in.SuggestedImprovements != nil {
		imps := make([]types.WorkflowImprovementItem, len(in.SuggestedImprovements))
		for i, it := range in.SuggestedImprovements {
			it.Source = redactCLIString(it.Source)
			it.Bucket = redactCLIString(it.Bucket)
			it.ID = redactCLIString(it.ID)
			it.Title = redactCLIString(it.Title)
			it.Summary = redactCLIString(it.Summary)
			imps[i] = it
		}
		cp.SuggestedImprovements = imps
	}
	if in.Disagreements != nil {
		dis := make([]types.WorkflowDisagreementItem, len(in.Disagreements))
		for i, d := range in.Disagreements {
			d.Source = redactCLIString(d.Source)
			d.Topic = redactCLIString(d.Topic)
			d.Positions = redactStringMap(d.Positions)
			d.Resolution = redactCLIString(d.Resolution)
			dis[i] = d
		}
		cp.Disagreements = dis
	}
	if in.TestsExecuted != nil {
		tests := make([]types.WorkflowTestRecord, len(in.TestsExecuted))
		for i, t := range in.TestsExecuted {
			t.Source = redactCLIString(t.Source)
			t.Command = redactCLIString(t.Command)
			t.Freshness = redactCLIString(t.Freshness)
			if t.RecordedAt != nil {
				ts := *t.RecordedAt
				t.RecordedAt = &ts
			}
			tests[i] = t
		}
		cp.TestsExecuted = tests
	}

	cp.RepairsCompleted.Blockers = redactStringSlice(in.RepairsCompleted.Blockers)

	cp.VerificationStatus.LocalAdvisoryReview = redactCLIString(cp.VerificationStatus.LocalAdvisoryReview)
	cp.VerificationStatus.WriteAuthorization = redactCLIString(cp.VerificationStatus.WriteAuthorization)
	cp.VerificationStatus.WriteScopePaths = redactStringSlice(in.VerificationStatus.WriteScopePaths)
	cp.VerificationStatus.PendingConfirmationTaskIDs = redactStringSlice(in.VerificationStatus.PendingConfirmationTaskIDs)
	cp.VerificationStatus.IndependentTaskVerification = redactCLIString(cp.VerificationStatus.IndependentTaskVerification)
	cp.VerificationStatus.ProtectedGitDeliveryAuth = redactCLIString(cp.VerificationStatus.ProtectedGitDeliveryAuth)

	cp.GitPublication.CurrentBranch = redactCLIString(cp.GitPublication.CurrentBranch)
	cp.GitPublication.AllowedRemoteNames = redactStringSlice(in.GitPublication.AllowedRemoteNames)
	cp.GitPublication.AllowedBranchPatterns = redactStringSlice(in.GitPublication.AllowedBranchPatterns)
	cp.GitPublication.Status = redactCLIString(cp.GitPublication.Status)
	cp.GitPublication.LatestPublication = redactPublicationRecordForCLI(in.GitPublication.LatestPublication)
	cp.GitPublication.NextAction = redactCLIString(cp.GitPublication.NextAction)

	return &cp
}

func shortSHALabel(sha string) string {
	s := strings.TrimSpace(sha)
	if s == "" {
		return "-"
	}
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func printProjectLocalReview(w io.Writer, view *types.WorkflowLocalReviewView, compact bool) {
	if w == nil || view == nil {
		return
	}
	line := fmt.Sprintf("\nLocal Review: freshness=%s | digest_verified=%t",
		fallbackDash(singleLineRedacted(view.Freshness)),
		view.DigestVerified)
	if st := singleLineRedacted(view.Status); st != "" {
		line += " | status=" + st
	}
	if rs := singleLineRedacted(string(view.ReasoningStatus)); rs != "" {
		line += " | reasoning=" + rs
	}
	writeRedactedf(w, "%s\n", line)
	if len(view.ModelsUsed) > 0 {
		writeRedactedf(w, "  Models: %s | Cost: $%.4f | Duration: %dms\n",
			singleLineRedacted(strings.Join(view.ModelsUsed, ", ")),
			view.CostUSD,
			view.DurationMs)
	}
	if why := singleLineRedacted(view.ReasoningWhy); why != "" {
		writeRedactedf(w, "  Note: %s\n", why)
	}
	if inc := singleLineRedacted(view.IncompleteReason); inc != "" {
		writeRedactedf(w, "  Incomplete: %s\n", inc)
	}
	if rep := view.Report; rep != nil {
		if syn := singleLineRedacted(rep.PrimarySynthesis); syn != "" {
			writeRedactedf(w, "  Synthesis: %s\n", syn)
		}
		if len(rep.ConfirmedIssues) > 0 {
			writeRedactedf(w, "  Confirmed Issues (%d):\n", len(rep.ConfirmedIssues))
			for _, f := range rep.ConfirmedIssues {
				loc := singleLineRedacted(f.FilePath)
				if loc != "" && f.Line > 0 {
					loc = fmt.Sprintf("%s:%d", loc, f.Line)
				}
				if loc != "" {
					writeRedactedf(w, "    - [%s] %s (%s): %s\n",
						fallbackDash(singleLineRedacted(f.Severity)),
						fallbackDash(singleLineRedacted(f.ID)),
						loc,
						fallbackDash(singleLineRedacted(f.Title)))
				} else {
					writeRedactedf(w, "    - [%s] %s: %s\n",
						fallbackDash(singleLineRedacted(f.Severity)),
						fallbackDash(singleLineRedacted(f.ID)),
						fallbackDash(singleLineRedacted(f.Title)))
				}
			}
		}
		if !compact && len(rep.SuggestedImprovements) > 0 {
			writeRedactedf(w, "  Suggested Improvements (%d):\n", len(rep.SuggestedImprovements))
			for _, f := range rep.SuggestedImprovements {
				writeRedactedf(w, "    - [%s] %s: %s\n",
					fallbackDash(singleLineRedacted(f.Category)),
					fallbackDash(singleLineRedacted(f.ID)),
					fallbackDash(singleLineRedacted(f.Title)))
			}
		}
		if len(rep.Disagreements) > 0 {
			writeRedactedf(w, "  Disagreements (%d):\n", len(rep.Disagreements))
			for _, d := range rep.Disagreements {
				pos := sortedRedactedStringMapEntries(d.Positions)
				posStr := "-"
				if len(pos) > 0 {
					posStr = strings.Join(pos, ", ")
				}
				writeRedactedf(w, "    - %s [%s] -> %s\n",
					fallbackDash(singleLineRedacted(d.Topic)),
					posStr,
					fallbackDash(singleLineRedacted(d.PrimaryResolution)))
			}
		}
	}
}

// printWorkspaceWorkflowStatus renders the consolidated 11-field developer-facing workflow status view
// (including all 5 distinct non-conflated verification badges) while hiding internal approval plumbing
// whenever zero blockers exist (W5, F-011).
func printWorkspaceWorkflowStatus(w io.Writer, st *types.WorkspaceWorkflowStatus) {
	if w == nil || st == nil {
		return
	}
	writeRedactedf(w, "CrossVerify Workspace Status: %s\n", fallbackDash(singleLineRedacted(st.WorkspacePath)))

	// 1. Objective
	switch strings.TrimSpace(st.CurrentObjective.Status) {
	case "active":
		writeRedactedf(w, "\nObjective: %s\n", fallbackDash(singleLineRedacted(st.CurrentObjective.Summary)))
		var objMeta []string
		if len(st.CurrentObjective.ScopePaths) > 0 {
			objMeta = append(objMeta, "scope="+singleLineRedacted(strings.Join(st.CurrentObjective.ScopePaths, ",")))
		}
		if len(st.CurrentObjective.SelectedOpportunityIDs) > 0 {
			objMeta = append(objMeta, "opportunities="+singleLineRedacted(strings.Join(st.CurrentObjective.SelectedOpportunityIDs, ",")))
		}
		if st.CurrentObjective.ExpiresAt != nil {
			objMeta = append(objMeta, "expires="+st.CurrentObjective.ExpiresAt.UTC().Format(time.RFC3339))
		}
		if len(objMeta) > 0 {
			writeRedactedf(w, "  %s\n", strings.Join(objMeta, " | "))
		}
	case "advisory_hint":
		writeRedactedf(w, "\nObjective: %s (advisory hint)\n", fallbackDash(singleLineRedacted(st.CurrentObjective.Summary)))
	default:
		writeRedacted(w, "\nObjective: (none)\n")
	}

	// 2. Local Changes
	branch := singleLineRedacted(st.LocalChanges.Branch)
	if branch == "" {
		branch = "(detached)"
	}
	writeRedactedf(w, "\nLocal Changes: branch=%s | clean=%t | head=%s | snapshot=%s\n",
		branch,
		st.LocalChanges.Clean,
		shortSHALabel(st.LocalChanges.HeadSHA),
		shortSHALabel(st.LocalChanges.CanonicalSnapshotID))
	if !st.LocalChanges.Clean {
		if len(st.LocalChanges.StagedFiles) > 0 {
			writeRedactedf(w, "  Staged (%d):    %s\n", len(st.LocalChanges.StagedFiles), singleLineRedacted(strings.Join(st.LocalChanges.StagedFiles, ", ")))
		}
		if len(st.LocalChanges.UnstagedFiles) > 0 {
			writeRedactedf(w, "  Unstaged (%d):  %s\n", len(st.LocalChanges.UnstagedFiles), singleLineRedacted(strings.Join(st.LocalChanges.UnstagedFiles, ", ")))
		}
		if len(st.LocalChanges.UntrackedFiles) > 0 {
			writeRedactedf(w, "  Untracked (%d): %s\n", len(st.LocalChanges.UntrackedFiles), singleLineRedacted(strings.Join(st.LocalChanges.UntrackedFiles, ", ")))
		}
		if len(st.LocalChanges.DeletedFiles) > 0 {
			writeRedactedf(w, "  Deleted (%d):   %s\n", len(st.LocalChanges.DeletedFiles), singleLineRedacted(strings.Join(st.LocalChanges.DeletedFiles, ", ")))
		}
		if len(st.LocalChanges.RenamedFiles) > 0 {
			writeRedactedf(w, "  Renamed (%d):   %s\n", len(st.LocalChanges.RenamedFiles), singleLineRedacted(strings.Join(st.LocalChanges.RenamedFiles, ", ")))
		}
	}

	// 3. Models & Host Capabilities
	hostFam := singleLineRedacted(st.ParticipatingModels.HostFamily)
	if hostFam == "" {
		hostFam = "(auto)"
	}
	extModels := "(none)"
	if len(st.ParticipatingModels.ConfiguredExternalModels) > 0 {
		extModels = singleLineRedacted(strings.Join(st.ParticipatingModels.ConfiguredExternalModels, ", "))
	}
	writeRedacted(w, "\nModels & Host Capabilities:\n")
	writeRedactedf(w, "  Host family: %s | External models: %s\n", hostFam, extModels)
	for _, hc := range st.ParticipatingModels.HostCapabilities {
		expPart := ""
		if len(hc.ExperimentalEvents) > 0 {
			expPart = " | experimental=[" + singleLineRedacted(strings.Join(hc.ExperimentalEvents, ",")) + "]"
		}
		fallbackPart := ""
		if len(hc.FallbackCommands) > 0 {
			fallbackPart = " | fallback=" + singleLineRedacted(strings.Join(hc.FallbackCommands, " + "))
		}
		writeRedactedf(w, "  - %-11s verified=[%s]%s%s\n",
			fallbackDash(singleLineRedacted(hc.Host)),
			singleLineRedacted(strings.Join(hc.VerifiedEvents, ",")),
			expPart,
			fallbackPart)
	}

	// 4. Local Review
	lr := st.LocalReview
	lrLine := fmt.Sprintf("\nLocal Review: freshness=%s | digest_verified=%t",
		fallbackDash(singleLineRedacted(lr.Freshness)),
		lr.DigestVerified)
	if s := singleLineRedacted(lr.Status); s != "" {
		lrLine += " | status=" + s
	}
	if rs := singleLineRedacted(string(lr.ReasoningStatus)); rs != "" {
		lrLine += " | reasoning=" + rs
	}
	writeRedactedf(w, "%s\n", lrLine)
	if len(lr.ModelsUsed) > 0 {
		writeRedactedf(w, "  Models: %s | Cost: $%.4f | Duration: %dms\n",
			singleLineRedacted(strings.Join(lr.ModelsUsed, ", ")),
			lr.CostUSD,
			lr.DurationMs)
	}
	if why := singleLineRedacted(lr.ReasoningWhy); why != "" {
		writeRedactedf(w, "  Note: %s\n", why)
	}
	if inc := singleLineRedacted(lr.IncompleteReason); inc != "" {
		writeRedactedf(w, "  Incomplete: %s\n", inc)
	}
	if lr.Report != nil {
		if syn := singleLineRedacted(lr.Report.PrimarySynthesis); syn != "" {
			writeRedactedf(w, "  Synthesis: %s\n", syn)
		}
	}

	// 5. Confirmed Issues
	if len(st.ConfirmedIssues) == 0 {
		writeRedacted(w, "\nConfirmed Issues (0): (none)\n")
	} else {
		writeRedactedf(w, "\nConfirmed Issues (%d):\n", len(st.ConfirmedIssues))
		for _, it := range st.ConfirmedIssues {
			loc := singleLineRedacted(it.FilePath)
			if loc != "" && it.Line > 0 {
				loc = fmt.Sprintf("%s:%d", loc, it.Line)
			}
			locPart := ""
			if loc != "" {
				locPart = " " + loc
			}
			writeRedactedf(w, "  - [%s] %s (%s)%s: %s\n",
				fallbackDash(singleLineRedacted(it.Severity)),
				fallbackDash(singleLineRedacted(it.ID)),
				fallbackDash(singleLineRedacted(it.Source)),
				locPart,
				fallbackDash(singleLineRedacted(it.Title)))
		}
	}

	// 6. Suggested Improvements
	if len(st.SuggestedImprovements) == 0 {
		writeRedacted(w, "\nSuggested Improvements (0): (none)\n")
	} else {
		writeRedactedf(w, "\nSuggested Improvements (%d):\n", len(st.SuggestedImprovements))
		for _, it := range st.SuggestedImprovements {
			optTag := ""
			if it.Optional {
				optTag = " [optional]"
			}
			writeRedactedf(w, "  - [%s] %s (%s)%s: %s\n",
				fallbackDash(singleLineRedacted(it.Bucket)),
				fallbackDash(singleLineRedacted(it.ID)),
				fallbackDash(singleLineRedacted(it.Source)),
				optTag,
				fallbackDash(singleLineRedacted(it.Title)))
		}
	}

	// 7. Disagreements
	if len(st.Disagreements) == 0 {
		writeRedacted(w, "\nDisagreements (0): (none)\n")
	} else {
		writeRedactedf(w, "\nDisagreements (%d):\n", len(st.Disagreements))
		for _, d := range st.Disagreements {
			pos := sortedRedactedStringMapEntries(d.Positions)
			posPart := ""
			if len(pos) > 0 {
				posPart = " [" + strings.Join(pos, ", ") + "]"
			}
			writeRedactedf(w, "  - (%s) %s%s -> %s\n",
				fallbackDash(singleLineRedacted(d.Source)),
				fallbackDash(singleLineRedacted(d.Topic)),
				posPart,
				fallbackDash(singleLineRedacted(d.Resolution)))
		}
	}

	// 8. Tests Executed
	if len(st.TestsExecuted) == 0 {
		writeRedacted(w, "\nTests Executed (0): (none)\n")
	} else {
		writeRedactedf(w, "\nTests Executed (%d):\n", len(st.TestsExecuted))
		for _, t := range st.TestsExecuted {
			res := "FAIL"
			if t.Passed {
				res = "PASS"
			}
			writeRedactedf(w, "  - [%s|%s] %s (exit=%d, source=%s)\n",
				res,
				fallbackDash(singleLineRedacted(t.Freshness)),
				fallbackDash(singleLineRedacted(t.Command)),
				t.ExitCode,
				fallbackDash(singleLineRedacted(t.Source)))
		}
	}

	// 9. Repairs (hide internal approval/blocker plumbing when zero blockers exist)
	rep := st.RepairsCompleted
	writeRedactedf(w, "\nRepairs: total=%d | open=%d | in_progress=%d | implemented=%d | verified=%d | regressed=%d\n",
		rep.Total, rep.Open, rep.InProgress, rep.Implemented, rep.Verified, rep.Regressed)
	if rep.AwaitingConfirmation > 0 || len(rep.Blockers) > 0 {
		if rep.AwaitingConfirmation > 0 {
			writeRedactedf(w, "  Awaiting confirmation: %d\n", rep.AwaitingConfirmation)
		}
		if len(rep.Blockers) > 0 {
			writeRedactedf(w, "  Blockers (%d):\n", len(rep.Blockers))
			for _, b := range rep.Blockers {
				writeRedactedf(w, "    - %s\n", singleLineRedacted(b))
			}
		}
	}

	// 10. Verification Badges (5 distinct non-conflated authority & verification badges)
	b := st.VerificationStatus
	writeScopeSuffix := ""
	if len(b.WriteScopePaths) > 0 {
		writeScopeSuffix = " [scope=" + singleLineRedacted(strings.Join(b.WriteScopePaths, ",")) + "]"
	}
	pendingSummary := "0 (none)"
	if b.PendingConfirmations > 0 {
		if len(b.PendingConfirmationTaskIDs) > 0 {
			pendingSummary = fmt.Sprintf("%d (%s)", b.PendingConfirmations, singleLineRedacted(strings.Join(b.PendingConfirmationTaskIDs, ", ")))
		} else {
			pendingSummary = fmt.Sprintf("%d", b.PendingConfirmations)
		}
	}
	writeRedacted(w, "\nVerification Badges:\n")
	writeRedactedf(w, "  1. Local Advisory Review:         %s\n", fallbackDash(singleLineRedacted(b.LocalAdvisoryReview)))
	writeRedactedf(w, "  2. Write Authorization:           %s%s\n", fallbackDash(singleLineRedacted(b.WriteAuthorization)), writeScopeSuffix)
	writeRedactedf(w, "  3. Pending Confirmations:         %s\n", pendingSummary)
	writeRedactedf(w, "  4. Independent Task Verification: %s\n", fallbackDash(singleLineRedacted(b.IndependentTaskVerification)))
	writeRedactedf(w, "  5. Protected Git Delivery Auth:   %s\n", fallbackDash(singleLineRedacted(b.ProtectedGitDeliveryAuth)))

	// 11. Git Publication
	gp := st.GitPublication
	gpBranch := singleLineRedacted(gp.CurrentBranch)
	if gpBranch == "" {
		gpBranch = "(detached)"
	}
	writeRedactedf(w, "\nGit Publication: branch=%s (protected=%t) | status=%s | auto_commit=%t | auto_push=%t\n",
		gpBranch,
		gp.IsProtectedBranch,
		fallbackDash(singleLineRedacted(gp.Status)),
		gp.AutoCommitFeatureBranches,
		gp.AutoPushFeatureBranches)
	if gp.LatestPublication != nil {
		writeRedactedf(w, "  Latest: id=%s | commit=%s | committed=%t | pushed=%t\n",
			fallbackDash(singleLineRedacted(gp.LatestPublication.PublicationID)),
			shortSHALabel(gp.LatestPublication.CommitSHA),
			gp.LatestPublication.Committed,
			gp.LatestPublication.Pushed)
	}
	if next := singleLineRedacted(gp.NextAction); next != "" {
		writeRedactedf(w, "  Next: %s\n", next)
	}
}

func redactProjectResponseForCLI(resp *transport.ProjectResponse) *transport.ProjectResponse {
	if resp == nil {
		return nil
	}
	cp := *resp
	cp.Action = redactCLIString(cp.Action)
	cp.WorkspaceHash = redactCLIString(cp.WorkspaceHash)
	cp.ReasoningStatus = types.ReasoningExecutionStatus(redactCLIString(string(cp.ReasoningStatus)))
	cp.ReasoningStatusLabel = redactCLIString(cp.ReasoningStatusLabel)
	cp.ReasoningStatusExplanation = redactCLIString(cp.ReasoningStatusExplanation)
	cp.DeeperReasoningHint = redactCLIString(cp.DeeperReasoningHint)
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
		ds := types.CloneDiscoveryRankingSummary(resp.DiscoverySummary)
		ds.FilteredOpportunities = redactFilteredOpportunitiesForCLI(ds.FilteredOpportunities)
		cp.DiscoverySummary = ds
	}
	cp.SuppressedRecommendations = redactSuppressedRecommendationsForCLI(resp.SuppressedRecommendations)
	if resp.KnowledgeQuality != nil {
		kq := redactKnowledgeQualityForCLI(*resp.KnowledgeQuality)
		cp.KnowledgeQuality = &kq
	}
	if resp.Improvement != nil {
		imp := types.CloneImprovementReport(*resp.Improvement)
		imp.WorkspaceHash = redactCLIString(imp.WorkspaceHash)
		imp.ReasoningStatus = types.ReasoningExecutionStatus(redactCLIString(string(imp.ReasoningStatus)))
		imp.ReasoningStatusLabel = redactCLIString(imp.ReasoningStatusLabel)
		imp.ReasoningStatusExplanation = redactCLIString(imp.ReasoningStatusExplanation)
		imp.DeeperReasoningHint = redactCLIString(imp.DeeperReasoningHint)
		imp.Warnings = redactStringSlice(imp.Warnings)
		if imp.RankingSummary != nil {
			imp.RankingSummary.FilteredOpportunities = redactFilteredOpportunitiesForCLI(imp.RankingSummary.FilteredOpportunities)
		}
		imp.FilteredOpportunities = redactFilteredOpportunitiesForCLI(imp.FilteredOpportunities)
		if imp.Items != nil {
			items := make([]types.ImprovementItem, len(imp.Items))
			for i, it := range imp.Items {
				it.ID = redactCLIString(it.ID)
				it.Category = redactCLIString(it.Category)
				it.Title = redactCLIString(it.Title)
				it.ActionTier = types.DiscoveryActionTier(redactCLIString(string(it.ActionTier)))
				it.Bucket = types.RecommendationBucket(redactCLIString(string(it.Bucket)))
				it.SourceKind = redactCLIString(it.SourceKind)
				it.EpistemicTier = types.EpistemicTier(redactCLIString(string(it.EpistemicTier)))
				it.Summary = redactCLIString(it.Summary)
				it.Problem = redactCLIString(it.Problem)
				it.ImpactScope = redactCLIString(it.ImpactScope)
				it.WhyWorthHandling = redactCLIString(it.WhyWorthHandling)
				it.EvidenceRefs = redactStringSlice(it.EvidenceRefs)
				it.RecommendedAction = redactCLIString(it.RecommendedAction)
				it.Alternatives = redactStringSlice(it.Alternatives)
				it.ExistingCapabilityOverlap = redactCLIString(it.ExistingCapabilityOverlap)
				it.OverlappingCapabilityRefs = redactStringSlice(it.OverlappingCapabilityRefs)
				it.TimingUrgency = redactCLIString(it.TimingUrgency)
				it.UrgencyRationale = redactCLIString(it.UrgencyRationale)
				it.SimplerAlternative = redactCLIString(it.SimplerAlternative)
				it.JudgmentFlags = redactStringSlice(it.JudgmentFlags)
				it.Disposition = redactCLIString(it.Disposition)
				it.DispositionReason = redactCLIString(it.DispositionReason)
				it.EstimatedCost = redactCLIString(it.EstimatedCost)
				it.PotentialSideEffects = redactStringSlice(it.PotentialSideEffects)
				it.VerificationMethod = redactCLIString(it.VerificationMethod)
				it.RelatedIDs = redactStringSlice(it.RelatedIDs)
				it.ReconsiderationReason = redactCLIString(it.ReconsiderationReason)
				items[i] = it
			}
			imp.Items = items
		}
		imp.DeepModeStages = redactDeepImproveStagesForCLI(imp.DeepModeStages)
		imp.ModelDisagreements = redactModelDisagreementsForCLI(imp.ModelDisagreements)
		imp.PrimaryAdjudications = redactProposalAdjudicationsForCLI(imp.PrimaryAdjudications)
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
				t.Bucket = types.RecommendationBucket(redactCLIString(string(t.Bucket)))
				t.VerificationMethod = redactCLIString(t.VerificationMethod)
				t.DependsOnSuggestedIDs = redactStringSlice(t.DependsOnSuggestedIDs)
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
		mr.ReasoningStatus = types.ReasoningExecutionStatus(redactCLIString(string(mr.ReasoningStatus)))
		mr.ReasoningStatusLabel = redactCLIString(mr.ReasoningStatusLabel)
		mr.ReasoningStatusExplanation = redactCLIString(mr.ReasoningStatusExplanation)
		mr.DeeperReasoningHint = redactCLIString(mr.DeeperReasoningHint)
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
		mr.Disagreements = redactModelDisagreementsForCLI(mr.Disagreements)
		mr.Adjudications = redactProposalAdjudicationsForCLI(mr.Adjudications)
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
		ds.DisagreementHighlights = redactStringSlice(ds.DisagreementHighlights)
		ds.AdjudicationHighlights = redactStringSlice(ds.AdjudicationHighlights)
		ds.Uncertainties = redactStringSlice(ds.Uncertainties)
		ds.NextExecutableTasks = redactStringSlice(ds.NextExecutableTasks)
		ds.ReasoningStatus = types.ReasoningExecutionStatus(redactCLIString(string(ds.ReasoningStatus)))
		ds.ReasoningStatusLabel = redactCLIString(ds.ReasoningStatusLabel)
		ds.ReasoningStatusExplanation = redactCLIString(ds.ReasoningStatusExplanation)
		ds.DeeperReasoningHint = redactCLIString(ds.DeeperReasoningHint)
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
	cp.LocalReview = redactWorkflowLocalReviewViewForCLI(resp.LocalReview)
	cp.WorkflowStatus = redactWorkspaceWorkflowStatusForCLI(resp.WorkflowStatus)
	cp.CostLedger = redactCostLedgerForCLI(resp.CostLedger)
	if resp.EstimatedCostUSD != nil {
		c := *resp.EstimatedCostUSD
		cp.EstimatedCostUSD = &c
	}
	return &cp
}

func bucketDisplayLabel(b types.RecommendationBucket) string {
	switch b {
	case types.BucketMandatoryCorrection:
		return "Mandatory Corrections"
	case types.BucketValuableImprovement:
		return "Valuable Improvements"
	case types.BucketProductOpportunity:
		return "Product Opportunities"
	case types.BucketSpeculativeIdea:
		return "Speculative Ideas"
	default:
		return "Valuable Improvements"
	}
}

func resolveOpportunityBucket(item types.DiscoveryOpportunity) types.RecommendationBucket {
	if norm := types.NormalizeRecommendationBucket(string(item.Bucket)); norm != "" {
		return norm
	}
	switch item.ActionTier {
	case types.ActionTierMandatoryCorrection:
		return types.BucketMandatoryCorrection
	case types.ActionTierSpeculativeIdea:
		return types.BucketSpeculativeIdea
	default:
		if item.Perspective == types.PerspectiveProductOpportunities {
			return types.BucketProductOpportunity
		}
		return types.BucketValuableImprovement
	}
}

func resolveImprovementBucket(it types.ImprovementItem) types.RecommendationBucket {
	if norm := types.NormalizeRecommendationBucket(string(it.Bucket)); norm != "" {
		return norm
	}
	switch it.ActionTier {
	case types.ActionTierMandatoryCorrection:
		return types.BucketMandatoryCorrection
	case types.ActionTierSpeculativeIdea:
		return types.BucketSpeculativeIdea
	default:
		return types.BucketValuableImprovement
	}
}

func resolveTaskBucket(t types.SuggestedImprovementTask) types.RecommendationBucket {
	if norm := types.NormalizeRecommendationBucket(string(t.Bucket)); norm != "" {
		return norm
	}
	switch t.ActionTier {
	case types.ActionTierMandatoryCorrection:
		return types.BucketMandatoryCorrection
	case types.ActionTierSpeculativeIdea:
		return types.BucketSpeculativeIdea
	default:
		return types.BucketValuableImprovement
	}
}

func resolveActionableRecBucket(rec types.ActionableRecommendation) types.RecommendationBucket {
	switch rec.ActionTier {
	case types.ActionTierMandatoryCorrection:
		return types.BucketMandatoryCorrection
	case types.ActionTierSpeculativeIdea:
		return types.BucketSpeculativeIdea
	default:
		return types.BucketValuableImprovement
	}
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

func printWorkflowScanCoverage(w io.Writer, sc *types.WorkflowScanCoverage, compact bool) {
	if sc == nil {
		return
	}
	denyPart := fmt.Sprintf("skipped_deny=%d", sc.SkippedByDenyCount)
	if sc.DeniedSubtreePruned {
		denyPart += " (lower bound; denied subtree pruned)"
	}
	parts := []string{
		fmt.Sprintf("scanned=%d/%d", sc.ScannedFileCount, sc.TotalCandidateFiles),
		fmt.Sprintf("unsupported_lang=%d", sc.UnsupportedLanguageFileCount),
		fmt.Sprintf("parse_failures=%d", sc.ParseFailuresTotal),
		denyPart,
	}
	if !compact || sc.SkippedByBudgetCount > 0 {
		parts = append(parts, fmt.Sprintf("skipped_budget=%d", sc.SkippedByBudgetCount))
	}
	if !compact || sc.SkippedBySizeCount > 0 {
		parts = append(parts, fmt.Sprintf("skipped_size=%d", sc.SkippedBySizeCount))
	}
	if !compact || sc.SkippedTestOrGeneratedCount > 0 {
		parts = append(parts, fmt.Sprintf("skipped_test_or_gen=%d", sc.SkippedTestOrGeneratedCount))
	}
	if sc.SkippedUnreadableCount > 0 {
		parts = append(parts, fmt.Sprintf("skipped_unreadable=%d", sc.SkippedUnreadableCount))
	}
	if sc.StaleFileCount > 0 {
		parts = append(parts, fmt.Sprintf("stale_files=%d", sc.StaleFileCount))
	}
	if langs := sortedRedactedStringIntEntries(sc.ScannedByLanguage); len(langs) > 0 {
		parts = append(parts, "langs="+strings.Join(langs, ","))
	}
	if parseErrs := sortedRedactedStringIntEntries(sc.ParseFailuresByLanguage); len(parseErrs) > 0 {
		parts = append(parts, "parse_failures_by_lang="+strings.Join(parseErrs, ","))
	}
	writeRedactedf(w, "  Scan Coverage: %s\n", strings.Join(parts, " | "))

	hasCallInfo := sc.UnresolvedCallSiteCount > 0 ||
		sc.InterfaceCallCount > 0 ||
		sc.DynamicCallCount > 0 ||
		sc.AsyncBoundaryCount > 0 ||
		sc.ExternalServiceCallCount > 0 ||
		sc.TruncatedChainCount > 0 ||
		sc.OutputTruncated
	if !compact || hasCallInfo {
		callParts := []string{
			fmt.Sprintf("unresolved=%d", sc.UnresolvedCallSiteCount),
			fmt.Sprintf("interface=%d", sc.InterfaceCallCount),
			fmt.Sprintf("dynamic=%d", sc.DynamicCallCount),
			fmt.Sprintf("async=%d", sc.AsyncBoundaryCount),
			fmt.Sprintf("external=%d", sc.ExternalServiceCallCount),
			fmt.Sprintf("truncated_chains=%d", sc.TruncatedChainCount),
		}
		if sc.OutputTruncated {
			callParts = append(callParts, "output_truncated=true")
		}
		writeRedactedf(w, "  Call/Boundary Coverage: %s\n", strings.Join(callParts, " | "))
	}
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

	printWorkflowScanCoverage(w, bw.ScanCoverage, compact)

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
			if wf.ChainTruncated {
				staleTag += " [chain_truncated]"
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
						if bk := singleLineRedacted(st.BoundaryKind); bk != "" {
							sym += " <" + bk + ">"
						}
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
				if bc := redactSingleLineList(wf.BoundaryCrossings); len(bc) > 0 {
					writeRedactedf(w, "        boundary_crossings: %s\n", strings.Join(bc, ", "))
				}
				if unc := redactSingleLineList(wf.Uncertainties); len(unc) > 0 {
					writeRedactedf(w, "        uncertainties: %s\n", strings.Join(unc, "; "))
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
				if bc := redactSingleLineList(g.BoundaryCrossings); len(bc) > 0 {
					writeRedactedf(w, "        boundary_crossings: %s\n", strings.Join(bc, ", "))
				}
				if unc := redactSingleLineList(g.Uncertainties); len(unc) > 0 {
					writeRedactedf(w, "        uncertainties: %s\n", strings.Join(unc, "; "))
				}
			}
			if fix := singleLineRedacted(g.RecommendedFix); fix != "" {
				writeRedactedf(w, "        fix: %s\n", fix)
			}
		}
	}

	// Render abstained detectors cleanly, including per-detector reasons when ScanCoverage reports them.
	if bw.ScanCoverage != nil && len(bw.ScanCoverage.AbstainedByDetector) > 0 {
		entries := sortedRedactedStringMapEntries(bw.ScanCoverage.AbstainedByDetector)
		seen := make(map[string]bool, len(bw.ScanCoverage.AbstainedByDetector))
		for k := range bw.ScanCoverage.AbstainedByDetector {
			seen[k] = true
		}
		for _, det := range bw.AbstainedDetectors {
			if !seen[det] {
				if clean := singleLineRedacted(det); clean != "" {
					entries = append(entries, clean)
				}
			}
		}
		if len(entries) > 0 {
			writeRedactedf(w, "  Abstained Detectors: %s\n", strings.Join(entries, "; "))
		}
	} else if abstained := redactSingleLineList(bw.AbstainedDetectors); len(abstained) > 0 {
		writeRedactedf(w, "  Abstained Detectors: %s\n", strings.Join(abstained, ", "))
	}

	for _, warn := range bw.Warnings {
		if clean := singleLineRedacted(warn); clean != "" {
			writeRedactedf(w, "  Workflow Warning: %s\n", clean)
		}
	}
}

func formatCostSummary(implCost int, estimatedCost string) string {
	est := singleLineRedacted(estimatedCost)
	switch {
	case implCost > 0 && est != "":
		return fmt.Sprintf("%d/5 (%s)", implCost, est)
	case implCost > 0:
		return fmt.Sprintf("%d/5", implCost)
	case est != "":
		return est
	default:
		return ""
	}
}

func printProjectOpportunities(w io.Writer, heading string, items []types.DiscoveryOpportunity, compact bool, isEvolution bool) {
	if len(items) == 0 {
		writeRedactedf(w, "\n%s: (none)\n", heading)
		return
	}
	writeRedactedf(w, "\n%s (%d):\n", heading, len(items))
	grouped := make(map[types.RecommendationBucket][]types.DiscoveryOpportunity, 4)
	for _, item := range items {
		b := resolveOpportunityBucket(item)
		grouped[b] = append(grouped[b], item)
	}
	for _, bucket := range types.AllRecommendationBuckets() {
		bItems := grouped[bucket]
		if len(bItems) == 0 {
			continue
		}
		writeRedactedf(w, "  %s (%d):\n", bucketDisplayLabel(bucket), len(bItems))
		for _, item := range bItems {
			tag := string(item.Perspective)
			if isEvolution && strings.TrimSpace(string(item.EvolutionCategory)) != "" {
				tag = string(item.EvolutionCategory)
			}
			reconsiderTag := ""
			if item.ReconsiderationJustified {
				reconsiderTag = " [RECONSIDERED]"
			}
			writeRedactedf(w, "    - %s [%s|%s|%s|score=%.2f]%s %s\n",
				fallbackDash(singleLineRedacted(item.ID)),
				fallbackDash(singleLineRedacted(string(bucket))),
				fallbackDash(singleLineRedacted(tag)),
				fallbackDash(singleLineRedacted(string(item.EpistemicTier))),
				item.PriorityScore,
				reconsiderTag,
				fallbackDash(singleLineRedacted(item.Title)))
			if item.ReconsiderationJustified || strings.TrimSpace(item.ReconsiderationReason) != "" {
				reason := singleLineRedacted(item.ReconsiderationReason)
				if reason == "" {
					reason = "reopened due to code or requirement change"
				}
				writeRedactedf(w, "        RECONSIDERATION JUSTIFIED: %s\n", reason)
			}
			if compact {
				if rec := truncateConciseLine(item.RecommendedSolution, 180); rec != "" {
					writeRedactedf(w, "        recommendation: %s\n", rec)
				}
				if evs := redactSingleLineList(item.EvidenceRefs); len(evs) > 0 {
					limit := min(len(evs), 3)
					writeRedactedf(w, "        evidence: %s\n", strings.Join(evs[:limit], ", "))
				}
				continue
			}
			// Full mode: render all 9 structured recommendation fields cleanly.
			problem := singleLineRedacted(item.Problem)
			if problem == "" {
				problem = singleLineRedacted(item.WhatIsMissing)
			}
			if problem != "" {
				writeRedactedf(w, "        problem: %s\n", problem)
			}
			if evs := redactSingleLineList(item.EvidenceRefs); len(evs) > 0 {
				writeRedactedf(w, "        evidence: %s\n", strings.Join(evs, ", "))
			}
			impactScope := singleLineRedacted(item.ImpactScope)
			if impactScope == "" {
				impactScope = singleLineRedacted(item.AffectedWorkflow)
			}
			if impactScope != "" {
				writeRedactedf(w, "        impact_scope: %s\n", impactScope)
			}
			whyWorth := singleLineRedacted(item.WhyWorthHandling)
			if whyWorth == "" {
				whyWorth = singleLineRedacted(item.WhyItMatters)
			}
			if whyWorth != "" {
				writeRedactedf(w, "        why_worth_handling: %s\n", whyWorth)
			}
			if sol := singleLineRedacted(item.RecommendedSolution); sol != "" {
				writeRedactedf(w, "        recommendation: %s\n", sol)
			}
			if alts := redactSingleLineList(item.Alternatives); len(alts) > 0 {
				writeRedactedf(w, "        alternatives: %s\n", strings.Join(alts, "; "))
			}
			if costStr := formatCostSummary(item.ImplementationCost, item.EstimatedCost); costStr != "" {
				writeRedactedf(w, "        cost: %s\n", costStr)
			}
			if sideEff := redactSingleLineList(item.PotentialSideEffects); len(sideEff) > 0 {
				writeRedactedf(w, "        potential_side_effects: %s\n", strings.Join(sideEff, "; "))
			}
			if vm := singleLineRedacted(item.VerificationMethod); vm != "" {
				writeRedactedf(w, "        verification_method: %s\n", vm)
			}
		}
	}
}

func printDeepModeStages(w io.Writer, indent string, executed bool, stages []types.DeepImproveStageStatus) {
	if !executed && len(stages) == 0 {
		return
	}
	writeRedactedf(w, "%sDeep Mode: executed=%t\n", indent, executed)
	if len(stages) == 0 {
		return
	}
	writeRedactedf(w, "%sDeep Mode Stages (%d):\n", indent, len(stages))
	for _, st := range stages {
		var details []string
		if alias := singleLineRedacted(st.ModelAlias); alias != "" {
			modelPart := "model=" + alias
			if fam := singleLineRedacted(st.ModelFamily); fam != "" {
				modelPart += " (" + fam + ")"
			}
			details = append(details, modelPart)
		}
		if st.ItemsProduced > 0 {
			details = append(details, fmt.Sprintf("items=%d", st.ItemsProduced))
		}
		if reason := singleLineRedacted(st.Reason); reason != "" {
			details = append(details, "reason="+reason)
		}
		if len(details) > 0 {
			writeRedactedf(w, "%s  - %s [%s] | %s\n",
				indent,
				fallbackDash(singleLineRedacted(st.Stage)),
				fallbackDash(singleLineRedacted(st.Status)),
				strings.Join(details, " | "))
		} else {
			writeRedactedf(w, "%s  - %s [%s]\n",
				indent,
				fallbackDash(singleLineRedacted(st.Stage)),
				fallbackDash(singleLineRedacted(st.Status)))
		}
	}
}

func printModelDisagreements(w io.Writer, indent string, disagreements []types.ModelDisagreement, compact bool) {
	if len(disagreements) == 0 {
		return
	}
	limit := len(disagreements)
	if compact && limit > 3 {
		limit = 3
	}
	writeRedactedf(w, "%sModel Disagreements (%d):\n", indent, len(disagreements))
	for _, d := range disagreements[:limit] {
		var meta []string
		if id := singleLineRedacted(d.ID); id != "" {
			meta = append(meta, "id="+id)
		}
		if target := singleLineRedacted(d.TargetID); target != "" {
			meta = append(meta, "target="+target)
		}
		pm := singleLineRedacted(d.PrimaryModel)
		peer := singleLineRedacted(d.PeerModel)
		if pm != "" || peer != "" {
			meta = append(meta, fmt.Sprintf("%s vs %s", fallbackDash(pm), fallbackDash(peer)))
		}
		metaSuffix := ""
		if len(meta) > 0 {
			metaSuffix = " (" + strings.Join(meta, ", ") + ")"
		}
		writeRedactedf(w, "%s  - [%s] %s%s\n",
			indent,
			fallbackDash(singleLineRedacted(d.Stance)),
			fallbackDash(singleLineRedacted(d.Topic)),
			metaSuffix)
		if pos := singleLineRedacted(d.PrimaryPosition); pos != "" {
			writeRedactedf(w, "%s      primary: %s\n", indent, pos)
		}
		if pos := singleLineRedacted(d.PeerPosition); pos != "" {
			writeRedactedf(w, "%s      peer: %s\n", indent, pos)
		}
		if evs := redactSingleLineList(d.EvidenceRefs); len(evs) > 0 {
			evLimit := len(evs)
			if compact && evLimit > 3 {
				evLimit = 3
			}
			writeRedactedf(w, "%s      evidence: %s\n", indent, strings.Join(evs[:evLimit], ", "))
		}
		if res := singleLineRedacted(d.Resolution); res != "" {
			writeRedactedf(w, "%s      resolution: %s\n", indent, res)
		}
	}
	if len(disagreements) > limit {
		writeRedactedf(w, "%s  (+%d more disagreements)\n", indent, len(disagreements)-limit)
	}
}

func printPrimaryAdjudications(w io.Writer, indent string, adjudications []types.ProposalAdjudication, compact bool) {
	if len(adjudications) == 0 {
		return
	}
	limit := len(adjudications)
	if compact && limit > 5 {
		limit = 5
	}
	writeRedactedf(w, "%sPrimary Adjudications (%d):\n", indent, len(adjudications))
	for _, a := range adjudications[:limit] {
		tags := []string{
			fallbackDash(singleLineRedacted(a.Disposition)),
			fmt.Sprintf("verified=%t", a.EvidenceVerified),
		}
		if b := singleLineRedacted(string(a.Bucket)); b != "" {
			tags = append(tags, b)
		} else if t := singleLineRedacted(string(a.ActionTier)); t != "" {
			tags = append(tags, t)
		}
		titlePart := ""
		if title := singleLineRedacted(a.Title); title != "" {
			titlePart = " " + title
		}
		byPart := ""
		if by := singleLineRedacted(a.ProposedBy); by != "" {
			byPart = " (by=" + by + ")"
		}
		writeRedactedf(w, "%s  - %s [%s]%s%s\n",
			indent,
			fallbackDash(singleLineRedacted(a.ProposalID)),
			strings.Join(tags, "|"),
			titlePart,
			byPart)
		if rat := singleLineRedacted(a.Rationale); rat != "" {
			writeRedactedf(w, "%s      rationale: %s\n", indent, rat)
		}
		if evs := redactSingleLineList(a.EvidenceRefs); len(evs) > 0 {
			evLimit := len(evs)
			if compact && evLimit > 3 {
				evLimit = 3
			}
			writeRedactedf(w, "%s      evidence: %s\n", indent, strings.Join(evs[:evLimit], ", "))
		}
		if !compact {
			if disID := singleLineRedacted(a.ResolvedDisagreementID); disID != "" {
				writeRedactedf(w, "%s      resolved_disagreement: %s\n", indent, disID)
			}
		}
	}
	if len(adjudications) > limit {
		writeRedactedf(w, "%s  (+%d more adjudications)\n", indent, len(adjudications)-limit)
	}
}

func printSuggestedTasks(w io.Writer, indent string, tasks []types.SuggestedImprovementTask, compact bool) {
	if len(tasks) == 0 {
		return
	}
	writeRedactedf(w, "%sSuggested Tasks (%d):\n", indent, len(tasks))
	for _, t := range tasks {
		bucket := resolveTaskBucket(t)
		writeRedactedf(w, "%s  - [%s|score=%.1f] %s\n",
			indent,
			fallbackDash(singleLineRedacted(string(bucket))),
			t.PriorityScore,
			fallbackDash(singleLineRedacted(t.Title)))
		if !compact {
			if desc := singleLineRedacted(t.Description); desc != "" {
				writeRedactedf(w, "%s      description: %s\n", indent, desc)
			}
		}
		if files := redactSingleLineList(t.AffectedFiles); len(files) > 0 {
			writeRedactedf(w, "%s      affected_files: %s\n", indent, strings.Join(files, ", "))
		}
		if vm := singleLineRedacted(t.VerificationMethod); vm != "" {
			writeRedactedf(w, "%s      verification_method: %s\n", indent, vm)
		}
		if deps := redactSingleLineList(t.DependsOnSuggestedIDs); len(deps) > 0 {
			writeRedactedf(w, "%s      depends_on: %s\n", indent, strings.Join(deps, ", "))
		}
		if !compact {
			if fids := redactSingleLineList(t.FindingIDs); len(fids) > 0 {
				writeRedactedf(w, "%s      findings: %s\n", indent, strings.Join(fids, ", "))
			}
			if dec := singleLineRedacted(t.DecisionID); dec != "" {
				writeRedactedf(w, "%s      decision_id: %s\n", indent, dec)
			}
		}
	}
}

func printProjectImprovement(w io.Writer, rep *types.ImprovementReport, compact bool, includeTopSections bool) {
	if rep == nil {
		return
	}
	writeRedactedf(w, "\nImprovement Scan: read_only=%t | advisory_only=%t | deep_mode=%t | candidates=%d | suggested_tasks=%d | suppressed=%d\n",
		rep.ReadOnly, rep.AdvisoryOnly, rep.DeepModeExecuted, len(rep.Items), len(rep.SuggestedTasks), len(rep.SuppressedRecommendations))
	if rs := rep.RankingSummary; rs != nil {
		writeRedactedf(w, "Ranking Summary: mandatory=%d | valuable=%d | product=%d | optional=%d | speculative=%d | pruned_low_value=%d\n",
			rs.MandatoryCorrections, rs.ValuableImprovements, rs.ProductOpportunities, rs.OptionalImprovements, rs.SpeculativeIdeas, rs.PrunedLowValueCount)
	}
	if len(rep.Items) == 0 {
		writeRedacted(w, "\nImprovement Candidates: (none)\n")
	} else {
		writeRedactedf(w, "\nImprovement Candidates (%d):\n", len(rep.Items))
		grouped := make(map[types.RecommendationBucket][]types.ImprovementItem, 4)
		for _, it := range rep.Items {
			b := resolveImprovementBucket(it)
			grouped[b] = append(grouped[b], it)
		}
		for _, bucket := range types.AllRecommendationBuckets() {
			bItems := grouped[bucket]
			if len(bItems) == 0 {
				continue
			}
			writeRedactedf(w, "  %s (%d):\n", bucketDisplayLabel(bucket), len(bItems))
			for _, it := range bItems {
				reconsiderTag := ""
				if it.ReconsiderationJustified {
					reconsiderTag = " [RECONSIDERED]"
				}
				writeRedactedf(w, "    - %s [%s|%s|%s|score=%.1f]%s %s\n",
					fallbackDash(singleLineRedacted(it.ID)),
					fallbackDash(singleLineRedacted(it.Category)),
					fallbackDash(singleLineRedacted(string(bucket))),
					fallbackDash(singleLineRedacted(string(it.EpistemicTier))),
					it.PriorityScore,
					reconsiderTag,
					fallbackDash(singleLineRedacted(it.Title)))
				if it.ReconsiderationJustified || strings.TrimSpace(it.ReconsiderationReason) != "" {
					reason := singleLineRedacted(it.ReconsiderationReason)
					if reason == "" {
						reason = "reopened due to code or requirement change"
					}
					writeRedactedf(w, "        RECONSIDERATION JUSTIFIED: %s\n", reason)
				}
				if compact {
					if act := truncateConciseLine(it.RecommendedAction, 180); act != "" {
						writeRedactedf(w, "        recommendation: %s\n", act)
					}
					if evs := redactSingleLineList(it.EvidenceRefs); len(evs) > 0 {
						limit := min(len(evs), 3)
						writeRedactedf(w, "        evidence: %s\n", strings.Join(evs[:limit], ", "))
					}
					continue
				}
				// Full mode: render all 9 structured recommendation fields cleanly.
				problem := singleLineRedacted(it.Problem)
				if problem == "" {
					problem = singleLineRedacted(it.Summary)
				}
				if problem != "" {
					writeRedactedf(w, "        problem: %s\n", problem)
				}
				if evs := redactSingleLineList(it.EvidenceRefs); len(evs) > 0 {
					writeRedactedf(w, "        evidence: %s\n", strings.Join(evs, ", "))
				}
				if scope := singleLineRedacted(it.ImpactScope); scope != "" {
					writeRedactedf(w, "        impact_scope: %s\n", scope)
				}
				if why := singleLineRedacted(it.WhyWorthHandling); why != "" {
					writeRedactedf(w, "        why_worth_handling: %s\n", why)
				}
				if act := singleLineRedacted(it.RecommendedAction); act != "" {
					writeRedactedf(w, "        recommendation: %s\n", act)
				}
				if alts := redactSingleLineList(it.Alternatives); len(alts) > 0 {
					writeRedactedf(w, "        alternatives: %s\n", strings.Join(alts, "; "))
				}
				if costStr := formatCostSummary(it.ImplementationCost, it.EstimatedCost); costStr != "" {
					writeRedactedf(w, "        cost: %s\n", costStr)
				}
				if sideEff := redactSingleLineList(it.PotentialSideEffects); len(sideEff) > 0 {
					writeRedactedf(w, "        potential_side_effects: %s\n", strings.Join(sideEff, "; "))
				}
				if vm := singleLineRedacted(it.VerificationMethod); vm != "" {
					writeRedactedf(w, "        verification_method: %s\n", vm)
				}
			}
		}
	}
	filtered := rep.FilteredOpportunities
	if len(filtered) == 0 && rep.RankingSummary != nil {
		filtered = rep.RankingSummary.FilteredOpportunities
	}
	printFilteredOpportunities(w, filtered, compact)
	if includeTopSections {
		if rep.DeepModeExecuted || len(rep.DeepModeStages) > 0 {
			writeRedacted(w, "\n")
			printDeepModeStages(w, "", rep.DeepModeExecuted, rep.DeepModeStages)
		}
		if len(rep.ModelDisagreements) > 0 {
			writeRedacted(w, "\n")
			printModelDisagreements(w, "", rep.ModelDisagreements, compact)
		}
		if len(rep.PrimaryAdjudications) > 0 {
			writeRedacted(w, "\n")
			printPrimaryAdjudications(w, "", rep.PrimaryAdjudications, compact)
		}
		if len(rep.SuggestedTasks) > 0 {
			writeRedacted(w, "\n")
			printSuggestedTasks(w, "", rep.SuggestedTasks, compact)
		}
	}
}

func printProjectKnowledgeQuality(w io.Writer, kq *types.KnowledgeQualityReport, compact bool) {
	if kq == nil {
		return
	}
	writeRedactedf(w, "\nKnowledge Quality: semantic_edges=%d (density=%.2f) | decisions=%d (stale=%d, superseded=%d, req_drifted=%d) | repeated_defect_clusters=%d | rolled_back_tasks=%d | repeated_rollbacks=%d | rollback_conflicts=%d | regressed_tasks=%d | baseline_drift=%d\n",
		kq.SemanticEdgeCount, kq.SemanticEdgeDensity, kq.TotalDecisions, kq.StaleDecisionCount, kq.SupersededDecisionCount, kq.RequirementsDriftedDecisionCount,
		kq.RepeatedDefectClusterCount, kq.RolledBackTaskCount, kq.RepeatedRollbackTaskCount, kq.RollbackConflictCount, kq.RegressedTaskCount, kq.BaselineDriftCount)
	if at := kq.ArchitecturalTrend; at != nil {
		summarySuffix := ""
		if s := singleLineRedacted(at.Summary); s != "" {
			summarySuffix = " — " + s
		}
		writeRedactedf(w, "  Architectural Trend: status=%s (snapshots=%d, oversized_delta=%+d, high_coupling_delta=%+d, untested_ratio_delta=%+.2f, unresolved_import_delta=%+.2f)%s\n",
			fallbackDash(singleLineRedacted(at.Status)),
			at.SnapshotsCompared,
			at.OversizedFileDelta,
			at.HighCouplingModuleDelta,
			at.UntestedModuleRatioDelta,
			at.UnresolvedImportDelta,
			summarySuffix)
	}
	if warnings := redactSingleLineList(kq.ContractDriftWarnings); len(warnings) > 0 {
		writeRedactedf(w, "  Contract Drift Warnings: %s\n", strings.Join(warnings, "; "))
	}
	if warnings := redactSingleLineList(kq.RequirementDriftWarnings); len(warnings) > 0 {
		writeRedactedf(w, "  Requirement Drift Warnings: %s\n", strings.Join(warnings, "; "))
	}
	if hotspots := redactSingleLineList(kq.DefectHotspotModules); len(hotspots) > 0 {
		writeRedactedf(w, "  Defect Hotspot Modules: %s\n", strings.Join(hotspots, ", "))
	}
	if rbHotspots := redactSingleLineList(kq.RollbackHotspotModules); len(rbHotspots) > 0 {
		writeRedactedf(w, "  Rollback Hotspot Modules: %s\n", strings.Join(rbHotspots, ", "))
	}
	if unimpl := redactSingleLineList(kq.UnimplementedBaselineRequirements); len(unimpl) > 0 {
		writeRedactedf(w, "  Unimplemented Baseline Requirements (%d): %s\n", len(unimpl), strings.Join(unimpl, "; "))
	}
	if len(kq.RecurringRootCauses) > 0 {
		limit := len(kq.RecurringRootCauses)
		if compact && limit > 5 {
			limit = 5
		}
		writeRedactedf(w, "  Recurring Root Causes (%d):\n", len(kq.RecurringRootCauses))
		for _, rc := range kq.RecurringRootCauses[:limit] {
			var meta []string
			if cat := singleLineRedacted(rc.Category); cat != "" {
				meta = append(meta, "category="+cat)
			}
			meta = append(meta, fmt.Sprintf("occurrences=%d", rc.Occurrences))
			if mod := singleLineRedacted(rc.Module); mod != "" {
				meta = append(meta, "module="+mod)
			}
			pathsPart := ""
			if paths := redactSingleLineList(rc.AffectedPaths); len(paths) > 0 {
				pathsPart = " (paths=" + strings.Join(paths, ", ") + ")"
			}
			writeRedactedf(w, "    - %s [%s]%s\n",
				fallbackDash(singleLineRedacted(rc.RootCause)),
				strings.Join(meta, "|"),
				pathsPart)
		}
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
			if rat := singleLineRedacted(ht.Rationale); rat != "" {
				writeRedactedf(w, "        rationale: %s\n", rat)
			}
			if acc := redactSingleLineList(ht.AcceptedRecommendations); len(acc) > 0 {
				writeRedactedf(w, "        accepted: %s\n", strings.Join(acc, "; "))
			}
			if accReasons := sortedRedactedStringMapEntries(ht.AcceptanceReasons); len(accReasons) > 0 {
				writeRedactedf(w, "        acceptance_reasons: %s\n", strings.Join(accReasons, "; "))
			}
			if rej := redactSingleLineList(ht.RejectedAlternatives); len(rej) > 0 {
				writeRedactedf(w, "        rejected: %s\n", strings.Join(rej, "; "))
			}
			if rejReasons := sortedRedactedStringMapEntries(ht.RejectionReasons); len(rejReasons) > 0 {
				writeRedactedf(w, "        rejection_reasons: %s\n", strings.Join(rejReasons, "; "))
			}
			if paths := redactSingleLineList(ht.SafePaths); !compact && len(paths) > 0 {
				writeRedactedf(w, "        paths: %s\n", strings.Join(paths, ", "))
			}
		}
	}
}

func isAcceptedDecisionSuppression(s types.SuppressedRecommendation) bool {
	if strings.EqualFold(strings.TrimSpace(s.Reason), "suppressed_by_accepted_decision") {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(s.Reason), "suppressed_by_verified_unchanged_rejection") {
		return false
	}
	return strings.TrimSpace(s.AcceptanceReason) != "" && strings.TrimSpace(s.RejectionReason) == "" && strings.TrimSpace(s.RejectedAlternative) == ""
}

func printProjectSuppressedRecommendations(w io.Writer, suppressed []types.SuppressedRecommendation) {
	if len(suppressed) == 0 {
		return
	}
	var rejectedSup, acceptedSup []types.SuppressedRecommendation
	for _, s := range suppressed {
		if isAcceptedDecisionSuppression(s) {
			acceptedSup = append(acceptedSup, s)
		} else {
			rejectedSup = append(rejectedSup, s)
		}
	}
	if len(rejectedSup) > 0 {
		writeRedactedf(w, "\nSuppressed by Unchanged Rejection (%d):\n", len(rejectedSup))
		for _, s := range rejectedSup {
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
	if len(acceptedSup) > 0 {
		writeRedactedf(w, "\nSuppressed by Accepted Decision (%d):\n", len(acceptedSup))
		for _, s := range acceptedSup {
			extra := ""
			if ar := singleLineRedacted(s.AcceptanceReason); ar != "" {
				extra = " | acceptance_reason: " + ar
			}
			writeRedactedf(w, "  - %s (suppressed by %s: %s%s)\n",
				fallbackDash(singleLineRedacted(s.Title)),
				fallbackDash(singleLineRedacted(s.SuppressedByDecisionID)),
				fallbackDash(singleLineRedacted(s.Reason)),
				extra)
		}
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

type summaryBucketItem struct {
	ID            string
	Title         string
	EpistemicTier types.EpistemicTier
	Why           string
}

func collectDeveloperSummaryBuckets(resp *transport.ProjectResponse) (counts types.DiscoveryRankingSummary, grouped map[types.RecommendationBucket][]summaryBucketItem, hasBuckets bool) {
	grouped = make(map[types.RecommendationBucket][]summaryBucketItem, 4)
	if resp == nil {
		return counts, grouped, false
	}

	addItem := func(b types.RecommendationBucket, it summaryBucketItem) {
		grouped[b] = append(grouped[b], it)
		hasBuckets = true
	}

	if resp.DiscoverySummary != nil {
		counts = *resp.DiscoverySummary
		hasBuckets = true
	} else if resp.Improvement != nil && resp.Improvement.RankingSummary != nil {
		counts = *resp.Improvement.RankingSummary
		hasBuckets = true
	}

	switch {
	case len(resp.Opportunities) > 0 || len(resp.EvolutionRisks) > 0:
		for _, opp := range append(append([]types.DiscoveryOpportunity(nil), resp.Opportunities...), resp.EvolutionRisks...) {
			b := resolveOpportunityBucket(opp)
			why := singleLineRedacted(opp.WhyWorthHandling)
			if why == "" {
				why = singleLineRedacted(opp.WhyItMatters)
			}
			if why == "" {
				why = singleLineRedacted(opp.Problem)
			}
			addItem(b, summaryBucketItem{
				ID:            opp.ID,
				Title:         opp.Title,
				EpistemicTier: opp.EpistemicTier,
				Why:           why,
			})
		}
		if resp.DiscoverySummary == nil {
			counts.MandatoryCorrections = len(grouped[types.BucketMandatoryCorrection])
			counts.ValuableImprovements = len(grouped[types.BucketValuableImprovement])
			counts.ProductOpportunities = len(grouped[types.BucketProductOpportunity])
			counts.SpeculativeIdeas = len(grouped[types.BucketSpeculativeIdea])
			counts.OptionalImprovements = counts.ValuableImprovements + counts.ProductOpportunities
		}

	case resp.Improvement != nil && len(resp.Improvement.Items) > 0:
		for _, it := range resp.Improvement.Items {
			b := resolveImprovementBucket(it)
			why := singleLineRedacted(it.WhyWorthHandling)
			if why == "" {
				why = singleLineRedacted(it.Summary)
			}
			addItem(b, summaryBucketItem{
				ID:            it.ID,
				Title:         it.Title,
				EpistemicTier: it.EpistemicTier,
				Why:           why,
			})
		}
		if resp.Improvement.RankingSummary == nil {
			counts.MandatoryCorrections = len(grouped[types.BucketMandatoryCorrection])
			counts.ValuableImprovements = len(grouped[types.BucketValuableImprovement])
			counts.ProductOpportunities = len(grouped[types.BucketProductOpportunity])
			counts.SpeculativeIdeas = len(grouped[types.BucketSpeculativeIdea])
			counts.OptionalImprovements = counts.ValuableImprovements + counts.ProductOpportunities
		}

	case resp.DeveloperSummary != nil && len(resp.DeveloperSummary.Recommendations) > 0:
		for _, rec := range resp.DeveloperSummary.Recommendations {
			b := resolveActionableRecBucket(rec)
			addItem(b, summaryBucketItem{
				ID:    rec.ID,
				Title: rec.Title,
				Why:   singleLineRedacted(rec.Why),
			})
		}
		if resp.DiscoverySummary == nil && (resp.Improvement == nil || resp.Improvement.RankingSummary == nil) {
			counts.MandatoryCorrections = len(grouped[types.BucketMandatoryCorrection])
			counts.ValuableImprovements = len(grouped[types.BucketValuableImprovement])
			counts.ProductOpportunities = len(grouped[types.BucketProductOpportunity])
			counts.SpeculativeIdeas = len(grouped[types.BucketSpeculativeIdea])
			counts.OptionalImprovements = counts.ValuableImprovements + counts.ProductOpportunities
		}
	}

	return counts, grouped, hasBuckets
}

func printFilteredOpportunities(w io.Writer, filtered []types.FilteredOpportunityDecision, compact bool) {
	if len(filtered) == 0 {
		return
	}
	writeRedactedf(w, "\nFiltered/Deferred Opportunities (%d):\n", len(filtered))
	limit := len(filtered)
	if compact && limit > 5 {
		limit = 5
	}
	for _, f := range filtered[:limit] {
		tags := []string{fallbackDash(singleLineRedacted(f.Disposition))}
		if b := singleLineRedacted(string(f.Bucket)); b != "" {
			tags = append(tags, b)
		}
		if codes := redactSingleLineList(f.ReasonCodes); len(codes) > 0 {
			tags = append(tags, "reasons="+strings.Join(codes, ","))
		}
		writeRedactedf(w, "  - %s [%s] %s\n",
			fallbackDash(singleLineRedacted(f.ID)),
			strings.Join(tags, "|"),
			fallbackDash(singleLineRedacted(f.Title)))
		if rat := singleLineRedacted(f.Rationale); rat != "" {
			writeRedactedf(w, "      rationale: %s\n", rat)
		}
		if alt := singleLineRedacted(f.SimplerAlternative); alt != "" {
			writeRedactedf(w, "      simpler_alternative: %s\n", alt)
		}
		if !compact {
			if refs := redactSingleLineList(f.OverlappingRefs); len(refs) > 0 {
				writeRedactedf(w, "      overlapping_refs: %s\n", strings.Join(refs, ", "))
			}
		}
	}
	if len(filtered) > limit {
		writeRedactedf(w, "  (+%d more filtered/deferred opportunities)\n", len(filtered)-limit)
	}
}

func resolveProjectReasoningStatusForRender(resp *transport.ProjectResponse) (label, explanation, hint string) {
	if resp == nil {
		return "", "", ""
	}
	pick := func(st types.ReasoningExecutionStatus, lbl, expl, h string) {
		if label == "" {
			if t := strings.TrimSpace(lbl); t != "" {
				label = t
			} else if st.IsValid() {
				label = st.Label()
			} else if strings.TrimSpace(string(st)) != "" {
				label = string(st)
			}
		}
		if explanation == "" && strings.TrimSpace(expl) != "" {
			explanation = strings.TrimSpace(expl)
		}
		if hint == "" && strings.TrimSpace(h) != "" {
			hint = strings.TrimSpace(h)
		}
	}
	pick(resp.ReasoningStatus, resp.ReasoningStatusLabel, resp.ReasoningStatusExplanation, resp.DeeperReasoningHint)
	if resp.DeveloperSummary != nil {
		pick(resp.DeveloperSummary.ReasoningStatus, resp.DeveloperSummary.ReasoningStatusLabel, resp.DeveloperSummary.ReasoningStatusExplanation, resp.DeveloperSummary.DeeperReasoningHint)
	}
	if resp.Improvement != nil {
		pick(resp.Improvement.ReasoningStatus, resp.Improvement.ReasoningStatusLabel, resp.Improvement.ReasoningStatusExplanation, resp.Improvement.DeeperReasoningHint)
	}
	if resp.ModelReasoning != nil {
		pick(resp.ModelReasoning.ReasoningStatus, resp.ModelReasoning.ReasoningStatusLabel, resp.ModelReasoning.ReasoningStatusExplanation, resp.ModelReasoning.DeeperReasoningHint)
	}
	return label, explanation, hint
}

func printProjectReasoningStatus(w io.Writer, resp *transport.ProjectResponse) {
	label, explanation, hint := resolveProjectReasoningStatusForRender(resp)
	cleanLabel := singleLineRedacted(label)
	cleanExpl := singleLineRedacted(explanation)
	cleanHint := singleLineRedacted(hint)
	if cleanLabel != "" || cleanExpl != "" {
		if cleanLabel != "" && cleanExpl != "" {
			writeRedactedf(w, "Reasoning Status: %s — %s\n", cleanLabel, cleanExpl)
		} else if cleanLabel != "" {
			writeRedactedf(w, "Reasoning Status: %s\n", cleanLabel)
		} else {
			writeRedactedf(w, "Reasoning Status: %s\n", cleanExpl)
		}
	}
	if cleanHint != "" {
		writeRedactedf(w, "Deeper Reasoning Hint: %s\n", cleanHint)
	}
}

func printProjectDeveloperSummary(w io.Writer, resp *transport.ProjectResponse, compact bool) {
	if resp == nil || resp.DeveloperSummary == nil {
		return
	}
	ds := resp.DeveloperSummary
	writeRedacted(w, "\nDeveloper Summary:\n")
	writeRedactedf(w, "  Understood: %s\n", fallbackDash(singleLineRedacted(ds.Understood)))
	if statusLabel := singleLineRedacted(ds.ReasoningStatusLabel); statusLabel != "" {
		writeRedactedf(w, "  Reasoning Status: %s\n", statusLabel)
	} else if ds.ReasoningStatus.IsValid() {
		writeRedactedf(w, "  Reasoning Status: %s\n", singleLineRedacted(ds.ReasoningStatus.Label()))
	}
	writeRedactedf(w, "  Models: %s\n", fallbackDash(singleLineRedacted(strings.Join(ds.ContributingModels, ", "))))
	writeRedactedf(w, "  Facts vs Inferences: Verified (CONFIRMED): %d | Strongly Supported: %d | Inferred: %d | Speculative: %d\n",
		ds.VerifiedCount, ds.StronglySupportedCount, ds.InferredCount, ds.SpeculativeCount)

	// 4-Bucket Prioritized Conclusions.
	counts, grouped, hasBuckets := collectDeveloperSummaryBuckets(resp)
	if hasBuckets {
		prunedPart := ""
		if counts.PrunedLowValueCount > 0 {
			prunedPart = fmt.Sprintf(" | Pruned Low-Value=%d", counts.PrunedLowValueCount)
		}
		writeRedactedf(w, "  Prioritized Conclusions: Mandatory Corrections=%d | Valuable Improvements=%d | Product Opportunities=%d | Speculative Ideas=%d%s\n",
			counts.MandatoryCorrections, counts.ValuableImprovements, counts.ProductOpportunities, counts.SpeculativeIdeas, prunedPart)
		perBucketCap := 5
		if compact {
			perBucketCap = 3
		}
		for _, bucket := range types.AllRecommendationBuckets() {
			bItems := grouped[bucket]
			if len(bItems) == 0 {
				continue
			}
			writeRedactedf(w, "    %s (%d):\n", bucketDisplayLabel(bucket), len(bItems))
			limit := min(len(bItems), perBucketCap)
			for _, it := range bItems[:limit] {
				idPart := ""
				if id := singleLineRedacted(it.ID); id != "" {
					idPart = "[" + id + "] "
				}
				tierPart := ""
				if t := singleLineRedacted(string(it.EpistemicTier)); t != "" {
					tierPart = " (" + t + ")"
				}
				whyPart := ""
				if why := truncateConciseLine(it.Why, 140); why != "" {
					whyPart = " — " + why
				}
				writeRedactedf(w, "      - %s%s%s%s\n", idPart, fallbackDash(singleLineRedacted(it.Title)), tierPart, whyPart)
			}
			if len(bItems) > limit {
				writeRedactedf(w, "      (+%d more)\n", len(bItems)-limit)
			}
		}
	}

	// Model Disagreements, Primary Adjudications & Deep Mode Stages.
	if resp.Improvement != nil && (resp.Improvement.DeepModeExecuted || len(resp.Improvement.DeepModeStages) > 0) {
		printDeepModeStages(w, "  ", resp.Improvement.DeepModeExecuted, resp.Improvement.DeepModeStages)
	}
	if highlights := redactSingleLineList(ds.DisagreementHighlights); len(highlights) > 0 {
		writeRedactedf(w, "  Disagreement Highlights (%d):\n", len(highlights))
		for _, h := range highlights {
			writeRedactedf(w, "    - %s\n", h)
		}
	}
	var disagreements []types.ModelDisagreement
	var adjudications []types.ProposalAdjudication
	if resp.Improvement != nil {
		disagreements = resp.Improvement.ModelDisagreements
		adjudications = resp.Improvement.PrimaryAdjudications
	}
	if resp.ModelReasoning != nil {
		if len(disagreements) == 0 {
			disagreements = resp.ModelReasoning.Disagreements
		}
		if len(adjudications) == 0 {
			adjudications = resp.ModelReasoning.Adjudications
		}
	}
	printModelDisagreements(w, "  ", disagreements, compact)
	if highlights := redactSingleLineList(ds.AdjudicationHighlights); len(highlights) > 0 {
		writeRedactedf(w, "  Adjudication Highlights (%d):\n", len(highlights))
		for _, h := range highlights {
			writeRedactedf(w, "    - %s\n", h)
		}
	}
	printPrimaryAdjudications(w, "  ", adjudications, compact)

	// Uncertainties & Concrete Actionable Next Steps.
	if uncs := redactSingleLineList(ds.Uncertainties); len(uncs) > 0 {
		writeRedactedf(w, "  Uncertainties: %s\n", strings.Join(uncs, "; "))
	}
	if tasks := redactSingleLineList(ds.NextExecutableTasks); len(tasks) > 0 {
		writeRedactedf(w, "  Next Tasks: %s\n", strings.Join(tasks, " | "))
	}
	if resp.Improvement != nil && len(resp.Improvement.SuggestedTasks) > 0 {
		printSuggestedTasks(w, "  ", resp.Improvement.SuggestedTasks, compact)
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

	// 1. Brief 1-line header + Top-Down Reasoning Status.
	writeRedactedf(w, "Project Action: %s\n", fallbackDash(singleLineRedacted(resp.Action)))
	printProjectReasoningStatus(w, resp)

	if resp.Action == transport.ProjectActionInvalidate {
		writeRedactedf(w, "Invalidated Scope: %s | Cost Ledger Preserved: %t\n",
			fallbackDash(singleLineRedacted(resp.InvalidatedScope)),
			resp.CostLedgerPreserved)
	}

	// 2. Top-Down Developer Summary right at the top.
	hasDevSummary := resp.DeveloperSummary != nil
	printProjectDeveloperSummary(w, resp, compact)

	// 3. Detailed Action Output.
	switch resp.Action {
	case transport.ProjectActionQuery:
		if qr := resp.QueryResult; qr != nil {
			writeRedactedf(w, "\nQuery: kind=%s | epistemic=%s | closure_verified=%t | inventory_drifted=%t\n",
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
			writeRedactedf(w, "\nUnderstanding: closure_verified=%t | inventory_drifted=%t\n",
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
			writeRedactedf(w, "\nRanking Summary: mandatory=%d | valuable=%d | product=%d | optional=%d | speculative=%d | pruned_low_value=%d\n",
				ds.MandatoryCorrections, ds.ValuableImprovements, ds.ProductOpportunities, ds.OptionalImprovements, ds.SpeculativeIdeas, ds.PrunedLowValueCount)
		}
		printProjectOpportunities(w, "Opportunities", resp.Opportunities, compact, false)
		printProjectOpportunities(w, "Evolution Risks", resp.EvolutionRisks, compact, true)
		if resp.DiscoverySummary != nil {
			printFilteredOpportunities(w, resp.DiscoverySummary.FilteredOpportunities, compact)
		}

	case transport.ProjectActionImpact:
		if imp := resp.Impact; imp != nil {
			writeRedactedf(w, "\nImpact: closure_verified=%t | inventory_drifted=%t\n",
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
				if !compact && len(d.EvidenceRefs) > 0 {
					writeRedactedf(w, "      evidence: %s\n", singleLineRedacted(strings.Join(d.EvidenceRefs, ", ")))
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
		printProjectImprovement(w, resp.Improvement, compact, !hasDevSummary)

	case transport.ProjectActionReview:
		printProjectLocalReview(w, resp.LocalReview, compact)

	case transport.ProjectActionWorkflowStatus:
		if resp.WorkflowStatus != nil {
			writeRedacted(w, "\n")
			printWorkspaceWorkflowStatus(w, resp.WorkflowStatus)
		}
	}

	// 4. Knowledge Quality & Separated Suppressions.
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

	// 5. Concise Plumbing & Telemetry Footer (Model Reasoning, Reasoning Trace, Workflow Plan, Graph, Workspace Hash, Cost Ledger).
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
		if !hasDevSummary && resp.Improvement == nil {
			printModelDisagreements(w, "  ", mr.Disagreements, compact)
			printPrimaryAdjudications(w, "  ", mr.Adjudications, compact)
		}
	}
	trace := resp.ReasoningTrace
	if len(trace) == 0 && resp.ModelReasoning != nil {
		trace = resp.ModelReasoning.ExecutedLayers
	}
	if len(trace) > 0 {
		printProjectReasoningTrace(w, trace)
	}

	if resp.WorkflowPlan != nil || resp.GraphSummary != nil || strings.TrimSpace(resp.WorkspaceHash) != "" || resp.CostLedger != nil || resp.EstimatedCostUSD != nil {
		writeRedacted(w, "\n")
	}
	if wp := resp.WorkflowPlan; wp != nil {
		writeRedactedf(w, "Workflow Plan: task_type=%s | depth=%s | reasoning=%s | discovery=%s | impact=%t (max_depth=%d)\n",
			fallbackDash(singleLineRedacted(string(wp.TaskType))),
			fallbackDash(singleLineRedacted(string(wp.Depth))),
			fallbackDash(singleLineRedacted(wp.ReasoningDepth)),
			fallbackDash(singleLineRedacted(wp.DiscoveryMode)),
			wp.EnableImpactAnalysis,
			wp.ImpactMaxDepth)
	}
	printProjectGraphSummary(w, resp.GraphSummary, compact)
	if strings.TrimSpace(resp.WorkspaceHash) != "" {
		writeRedactedf(w, "Workspace Hash: %s\n", fallbackDash(singleLineRedacted(resp.WorkspaceHash)))
	}
	if resp.CostLedger != nil {
		writeRedactedf(w, "Cost Ledger: spent=$%.4f | budget=$%.4f | reserved=$%.4f | entries=%d\n",
			resp.CostLedger.SpentUSD, resp.CostLedger.BudgetUSD, resp.CostLedger.ReservedUSD, len(resp.CostLedger.Entries))
		if resp.CostLedger.BoundViolated {
			writeRedactedf(w, "Cost budget violated: %s\n", singleLineRedacted(resp.CostLedger.BoundViolationReason))
		}
	}
	if resp.EstimatedCostUSD != nil {
		writeRedactedf(w, "Estimated cost: $%.4f\n", *resp.EstimatedCostUSD)
	}
	for _, warn := range resp.Warnings {
		writeRedactedf(w, "Warning: %s\n", warn)
	}
	if strings.TrimSpace(resp.NextAction) != "" {
		writeRedactedf(w, "Next: %s\n", resp.NextAction)
	}
}
