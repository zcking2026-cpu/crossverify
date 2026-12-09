package types

import "time"

func cloneTimePtr(src *time.Time) *time.Time {
	if src == nil {
		return nil
	}
	cp := *src
	return &cp
}

func cloneStringSliceMap(src map[string][]string) map[string][]string {
	if src == nil {
		return nil
	}
	dst := make(map[string][]string, len(src))
	for k, v := range src {
		dst[k] = CloneStringSlice(v)
	}
	return dst
}

// CloneStringSlice returns a deep copy of src, preserving nil vs non-nil empty slices.
func CloneStringSlice(src []string) []string {
	if src == nil {
		return nil
	}
	dst := make([]string, len(src))
	copy(dst, src)
	return dst
}

// CloneStringMap returns a deep copy of src, preserving nil vs non-nil empty maps.
func CloneStringMap(src map[string]string) map[string]string {
	if src == nil {
		return nil
	}
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func cloneStringIntMap(src map[string]int) map[string]int {
	if src == nil {
		return nil
	}
	dst := make(map[string]int, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func cloneDecisionContractSignatures(src []DecisionContractSignature) []DecisionContractSignature {
	if src == nil {
		return nil
	}
	dst := make([]DecisionContractSignature, len(src))
	copy(dst, src)
	return dst
}

// CloneFindingValidationCheck returns a deep copy of src, including ExpectedExitCode.
func CloneFindingValidationCheck(src *FindingValidationCheck) *FindingValidationCheck {
	if src == nil {
		return nil
	}
	dst := *src
	if src.ExpectedExitCode != nil {
		code := *src.ExpectedExitCode
		dst.ExpectedExitCode = &code
	}
	return &dst
}

// CloneFindingEnrichment returns a deep copy of src.
func CloneFindingEnrichment(src FindingEnrichment) FindingEnrichment {
	dst := src
	dst.EvidenceRefs = CloneStringSlice(src.EvidenceRefs)
	dst.AffectedFiles = CloneStringSlice(src.AffectedFiles)
	dst.ReproductionSteps = CloneStringSlice(src.ReproductionSteps)
	dst.VerificationCheck = CloneFindingValidationCheck(src.VerificationCheck)
	dst.RelatedFindingIDs = CloneStringSlice(src.RelatedFindingIDs)
	dst.ConflictWithFindingIDs = CloneStringSlice(src.ConflictWithFindingIDs)
	dst.Assumptions = CloneStringSlice(src.Assumptions)
	return dst
}

// CloneAdvisoryFindingRelation returns a deep copy of r.
func CloneAdvisoryFindingRelation(r AdvisoryFindingRelation) AdvisoryFindingRelation {
	dst := r
	dst.FindingIDs = CloneStringSlice(r.FindingIDs)
	dst.Models = CloneStringSlice(r.Models)
	return dst
}

// CloneAdvisoryFindingRelations returns a deep copy of in, preserving nil vs non-nil empty slices.
func CloneAdvisoryFindingRelations(in []AdvisoryFindingRelation) []AdvisoryFindingRelation {
	if in == nil {
		return nil
	}
	dst := make([]AdvisoryFindingRelation, len(in))
	for i, r := range in {
		dst[i] = CloneAdvisoryFindingRelation(r)
	}
	return dst
}

// CloneBaselineRequirementItem returns a deep copy of src, including VerificationCheck.
func CloneBaselineRequirementItem(src BaselineRequirementItem) BaselineRequirementItem {
	dst := src
	dst.AcceptanceCriteria = CloneStringSlice(src.AcceptanceCriteria)
	dst.VerificationCheck = CloneFindingValidationCheck(src.VerificationCheck)
	return dst
}

// CloneAnalysisBaseline returns a deep copy of src, deep-cloning every requirement item.
func CloneAnalysisBaseline(src AnalysisBaseline) AnalysisBaseline {
	dst := src
	if src.Items != nil {
		dst.Items = make([]BaselineRequirementItem, len(src.Items))
		for i, item := range src.Items {
			dst.Items[i] = CloneBaselineRequirementItem(item)
		}
	}
	dst.BusinessRules = CloneStringSlice(src.BusinessRules)
	dst.UserJourneys = CloneStringSlice(src.UserJourneys)
	dst.EdgeCases = CloneStringSlice(src.EdgeCases)
	dst.FailureScenarios = CloneStringSlice(src.FailureScenarios)
	dst.ProductOpportunities = CloneStringSlice(src.ProductOpportunities)
	return dst
}

// CloneAlternativeEvaluation returns a deep copy of src.
func CloneAlternativeEvaluation(src *AlternativeEvaluation) *AlternativeEvaluation {
	if src == nil {
		return nil
	}
	dst := *src
	dst.SupportingEvidence = CloneStringSlice(src.SupportingEvidence)
	dst.Advantages = CloneStringSlice(src.Advantages)
	dst.Disadvantages = CloneStringSlice(src.Disadvantages)
	dst.HiddenDependencies = CloneStringSlice(src.HiddenDependencies)
	dst.LongTermConsequences = CloneStringSlice(src.LongTermConsequences)
	dst.UnresolvedUncertainties = CloneStringSlice(src.UnresolvedUncertainties)
	dst.ExistingAlternativesConsidered = CloneStringSlice(src.ExistingAlternativesConsidered)
	return &dst
}

// CloneDimensionComparisonRow returns a deep copy of src.
func CloneDimensionComparisonRow(src DimensionComparisonRow) DimensionComparisonRow {
	dst := src
	dst.ScoresByProposal = cloneStringIntMap(src.ScoresByProposal)
	return dst
}

// CloneDecisionBrief returns a deep copy of src.
func CloneDecisionBrief(src *DecisionBrief) *DecisionBrief {
	if src == nil {
		return nil
	}
	dst := *src
	if src.AlternativesEvaluated != nil {
		dst.AlternativesEvaluated = make([]AlternativeComparisonRow, len(src.AlternativesEvaluated))
		for i, row := range src.AlternativesEvaluated {
			cp := row
			cp.Evaluation = CloneAlternativeEvaluation(row.Evaluation)
			dst.AlternativesEvaluated[i] = cp
		}
	}
	if src.TradeoffComparison != nil {
		dst.TradeoffComparison = make([]DimensionComparisonRow, len(src.TradeoffComparison))
		for i, row := range src.TradeoffComparison {
			dst.TradeoffComparison[i] = CloneDimensionComparisonRow(row)
		}
	}
	if src.JudgmentComparison != nil {
		dst.JudgmentComparison = make([]DimensionComparisonRow, len(src.JudgmentComparison))
		for i, row := range src.JudgmentComparison {
			dst.JudgmentComparison[i] = CloneDimensionComparisonRow(row)
		}
	}
	dst.SupportingEvidence = CloneStringSlice(src.SupportingEvidence)
	dst.Advantages = CloneStringSlice(src.Advantages)
	dst.Disadvantages = CloneStringSlice(src.Disadvantages)
	dst.HiddenDependencies = CloneStringSlice(src.HiddenDependencies)
	dst.LongTermConsequences = CloneStringSlice(src.LongTermConsequences)
	dst.AcceptedRecommendations = CloneStringSlice(src.AcceptedRecommendations)
	dst.AcceptedRecommendationReasons = CloneStringMap(src.AcceptedRecommendationReasons)
	dst.RejectedAlternatives = CloneStringSlice(src.RejectedAlternatives)
	dst.RejectedAlternativeReasons = CloneStringMap(src.RejectedAlternativeReasons)
	dst.UnresolvedUncertainties = CloneStringSlice(src.UnresolvedUncertainties)
	dst.ProposalDispositionsUsed = CloneStringMap(src.ProposalDispositionsUsed)
	return &dst
}

// CloneDecisionFreshnessStatus returns a deep copy of src.
func CloneDecisionFreshnessStatus(src DecisionFreshnessStatus) DecisionFreshnessStatus {
	dst := src
	dst.ChangedPaths = CloneStringSlice(src.ChangedPaths)
	dst.ChangedRequirementPaths = CloneStringSlice(src.ChangedRequirementPaths)
	return dst
}

// CloneDecisionFreshnessReport returns a deep copy of src.
func CloneDecisionFreshnessReport(src *DecisionFreshnessReport) *DecisionFreshnessReport {
	if src == nil {
		return nil
	}
	dst := *src
	if src.Entries != nil {
		dst.Entries = make([]DecisionFreshnessStatus, len(src.Entries))
		for i, entry := range src.Entries {
			dst.Entries[i] = CloneDecisionFreshnessStatus(entry)
		}
	}
	return &dst
}

// CloneDecisionRecord returns a deep copy of src.
func CloneDecisionRecord(src DecisionRecord) DecisionRecord {
	dst := src
	dst.FindingIDs = CloneStringSlice(src.FindingIDs)
	dst.ProposalIDs = CloneStringSlice(src.ProposalIDs)
	dst.ProposalDispositions = CloneStringMap(src.ProposalDispositions)
	dst.AcceptedRisks = CloneStringSlice(src.AcceptedRisks)
	dst.AcceptedRecommendations = CloneStringSlice(src.AcceptedRecommendations)
	dst.AcceptedRecommendationReasons = CloneStringMap(src.AcceptedRecommendationReasons)
	dst.RejectedAlternatives = CloneStringSlice(src.RejectedAlternatives)
	dst.RejectedAlternativeReasons = CloneStringMap(src.RejectedAlternativeReasons)
	dst.ContractBaseline = cloneDecisionContractSignatures(src.ContractBaseline)
	dst.RequirementBaseline = cloneDecisionContractSignatures(src.RequirementBaseline)
	dst.Evaluation = CloneAlternativeEvaluation(src.Evaluation)
	return dst
}

// CloneTaskVerificationProof returns a deep copy of src, including Command and ExitCode.
func CloneTaskVerificationProof(src TaskVerificationProof) TaskVerificationProof {
	dst := src
	dst.Command = CloneStringSlice(src.Command)
	if src.ExitCode != nil {
		code := *src.ExitCode
		dst.ExitCode = &code
	}
	return dst
}

// CloneFileEditOps returns a deep copy of src, preserving nil vs non-nil empty slices.
func CloneFileEditOps(src []FileEditOp) []FileEditOp {
	if src == nil {
		return nil
	}
	dst := make([]FileEditOp, len(src))
	copy(dst, src)
	return dst
}

// CloneTaskExecutionPlan returns a deep copy of src.
func CloneTaskExecutionPlan(src TaskExecutionPlan) TaskExecutionPlan {
	dst := src
	dst.TargetPaths = CloneStringSlice(src.TargetPaths)
	dst.Edits = CloneFileEditOps(src.Edits)
	dst.VerifyCommandIDs = CloneStringSlice(src.VerifyCommandIDs)
	dst.ConsequentialReasons = CloneStringSlice(src.ConsequentialReasons)
	return dst
}

// ClonePromotionIntent returns a deep copy of src.
func ClonePromotionIntent(src *PromotionIntent) *PromotionIntent {
	if src == nil {
		return nil
	}
	dst := *src
	dst.TargetFiles = CloneStringSlice(src.TargetFiles)
	dst.PreWriteHashes = CloneStringMap(src.PreWriteHashes)
	dst.ExpectedPostWriteHashes = CloneStringMap(src.ExpectedPostWriteHashes)
	if src.ExpectedPostWriteModes != nil {
		dst.ExpectedPostWriteModes = make(map[string]uint32, len(src.ExpectedPostWriteModes))
		for k, v := range src.ExpectedPostWriteModes {
			dst.ExpectedPostWriteModes[k] = v
		}
	}
	return &dst
}

// ClonePromotionRecoveryEntries returns a deep copy of src, preserving nil vs non-nil empty slices.
func ClonePromotionRecoveryEntries(src []PromotionRecoveryEntry) []PromotionRecoveryEntry {
	if src == nil {
		return nil
	}
	dst := make([]PromotionRecoveryEntry, len(src))
	copy(dst, src)
	return dst
}

// CloneExecutedCommandResults returns a deep copy of src, preserving nil vs non-nil empty slices.
func CloneExecutedCommandResults(src []ExecutedCommandResult) []ExecutedCommandResult {
	if src == nil {
		return nil
	}
	dst := make([]ExecutedCommandResult, len(src))
	for i, res := range src {
		cp := res
		cp.Command = CloneStringSlice(res.Command)
		dst[i] = cp
	}
	return dst
}

// CloneTaskExecutionAttempt returns a deep copy of src.
func CloneTaskExecutionAttempt(src TaskExecutionAttempt) TaskExecutionAttempt {
	dst := src
	dst.TargetFiles = CloneStringSlice(src.TargetFiles)
	dst.Edits = CloneFileEditOps(src.Edits)
	dst.VerifyCommandIDs = CloneStringSlice(src.VerifyCommandIDs)
	dst.CommandResults = CloneExecutedCommandResults(src.CommandResults)
	dst.ConsequentialReasons = CloneStringSlice(src.ConsequentialReasons)
	dst.PromotionIntent = ClonePromotionIntent(src.PromotionIntent)
	dst.RecoveryEntries = ClonePromotionRecoveryEntries(src.RecoveryEntries)
	dst.Warnings = CloneStringSlice(src.Warnings)
	if src.CompletedAt != nil {
		ts := *src.CompletedAt
		dst.CompletedAt = &ts
	}
	return dst
}

// CloneTaskExecutionAttempts returns a deep copy of src, preserving nil vs non-nil empty slices.
func CloneTaskExecutionAttempts(src []TaskExecutionAttempt) []TaskExecutionAttempt {
	if src == nil {
		return nil
	}
	dst := make([]TaskExecutionAttempt, len(src))
	for i, attempt := range src {
		dst[i] = CloneTaskExecutionAttempt(attempt)
	}
	return dst
}

// CloneWorkspaceExecutionLease returns a deep copy of src.
func CloneWorkspaceExecutionLease(src WorkspaceExecutionLease) WorkspaceExecutionLease {
	dst := src
	dst.PromotionIntent = ClonePromotionIntent(src.PromotionIntent)
	if src.RecoveryAcquiredAt != nil {
		ts := *src.RecoveryAcquiredAt
		dst.RecoveryAcquiredAt = &ts
	}
	return dst
}

// CloneTaskVerificationMilestones returns a deep copy of src.
func CloneTaskVerificationMilestones(src *TaskVerificationMilestones) *TaskVerificationMilestones {
	if src == nil {
		return nil
	}
	dst := *src
	dst.CodeModifiedAt = cloneTimePtr(src.CodeModifiedAt)
	dst.TestsCommandIDs = CloneStringSlice(src.TestsCommandIDs)
	dst.TestsPassedAt = cloneTimePtr(src.TestsPassedAt)
	dst.ReviewPassedAt = cloneTimePtr(src.ReviewPassedAt)
	return &dst
}

// CloneTaskActionGuidance returns a deep copy of src.
func CloneTaskActionGuidance(src TaskActionGuidance) TaskActionGuidance {
	dst := src
	dst.BlockedBy = CloneStringSlice(src.BlockedBy)
	dst.Milestones = CloneTaskVerificationMilestones(src.Milestones)
	return dst
}

// CloneTaskWorkflowCoordination returns a deep copy of src.
func CloneTaskWorkflowCoordination(src *TaskWorkflowCoordination) *TaskWorkflowCoordination {
	if src == nil {
		return nil
	}
	dst := *src
	dst.ReadyTaskIDs = CloneStringSlice(src.ReadyTaskIDs)
	dst.BlockedTasks = cloneStringSliceMap(src.BlockedTasks)
	dst.TopologicalOrder = CloneStringSlice(src.TopologicalOrder)
	if src.PerTaskGuidance != nil {
		dst.PerTaskGuidance = make(map[string]TaskActionGuidance, len(src.PerTaskGuidance))
		for k, v := range src.PerTaskGuidance {
			dst.PerTaskGuidance[k] = CloneTaskActionGuidance(v)
		}
	}
	return &dst
}

// CloneTaskApprovalRecord returns a deep copy of src.
func CloneTaskApprovalRecord(src TaskApprovalRecord) TaskApprovalRecord {
	dst := src
	dst.ScopeFiles = CloneStringSlice(src.ScopeFiles)
	return dst
}

// CloneImprovementTask returns a deep copy of src.
func CloneImprovementTask(src ImprovementTask) ImprovementTask {
	dst := src
	dst.FindingIDs = CloneStringSlice(src.FindingIDs)
	dst.DependsOnTaskIDs = CloneStringSlice(src.DependsOnTaskIDs)
	dst.AffectedFiles = CloneStringSlice(src.AffectedFiles)
	dst.AcceptedSolutionKeys = CloneStringSlice(src.AcceptedSolutionKeys)
	dst.OriginScopeFiles = CloneStringSlice(src.OriginScopeFiles)
	dst.VerifyCommandIDs = CloneStringSlice(src.VerifyCommandIDs)
	dst.BaselineFileHashes = CloneStringMap(src.BaselineFileHashes)
	dst.BaselineMetadataHashes = CloneStringMap(src.BaselineMetadataHashes)
	dst.ImplementedFileHashes = CloneStringMap(src.ImplementedFileHashes)
	dst.ImplementedMetadataHashes = CloneStringMap(src.ImplementedMetadataHashes)
	dst.Milestones = CloneTaskVerificationMilestones(src.Milestones)
	if src.VerificationProofs != nil {
		dst.VerificationProofs = make([]TaskVerificationProof, len(src.VerificationProofs))
		for i, proof := range src.VerificationProofs {
			dst.VerificationProofs[i] = CloneTaskVerificationProof(proof)
		}
	}
	if src.History != nil {
		dst.History = make([]TaskTransition, len(src.History))
		copy(dst.History, src.History)
	}
	if src.ActiveExecution != nil {
		cp := CloneTaskExecutionAttempt(*src.ActiveExecution)
		dst.ActiveExecution = &cp
	}
	dst.ExecutionHistory = CloneTaskExecutionAttempts(src.ExecutionHistory)
	return dst
}

// CloneEvidenceReference returns a deep copy of src.
func CloneEvidenceReference(src EvidenceReference) EvidenceReference {
	dst := src
	dst.FindingIDs = CloneStringSlice(src.FindingIDs)
	dst.Command = CloneStringSlice(src.Command)
	if src.ExitCode != nil {
		code := *src.ExitCode
		dst.ExitCode = &code
	}
	return dst
}

// CloneDiscussionMessage returns a deep copy of src.
func CloneDiscussionMessage(src DiscussionMessage) DiscussionMessage {
	dst := src
	dst.EvidenceRefs = CloneStringSlice(src.EvidenceRefs)
	dst.ProposalIDs = CloneStringSlice(src.ProposalIDs)
	dst.NoveltyKeys = CloneStringSlice(src.NoveltyKeys)
	dst.ResolvedConflictIDs = CloneStringSlice(src.ResolvedConflictIDs)
	return dst
}

// CloneThreadSummary returns a deep copy of src.
func CloneThreadSummary(src *ThreadSummary) *ThreadSummary {
	if src == nil {
		return nil
	}
	dst := *src
	dst.CompetingProposals = CloneStringSlice(src.CompetingProposals)
	dst.KeyCounterarguments = CloneStringSlice(src.KeyCounterarguments)
	dst.VerifiedEvidenceRefs = CloneStringSlice(src.VerifiedEvidenceRefs)
	dst.UnresolvedQuestions = CloneStringSlice(src.UnresolvedQuestions)
	return &dst
}

// CloneDiscussionThread returns a deep copy of src.
func CloneDiscussionThread(src DiscussionThread) DiscussionThread {
	dst := src
	dst.FindingIDs = CloneStringSlice(src.FindingIDs)
	dst.Participants = CloneStringSlice(src.Participants)
	dst.SeenNoveltyKeys = CloneStringSlice(src.SeenNoveltyKeys)
	dst.OpenConflictIDs = CloneStringSlice(src.OpenConflictIDs)
	dst.WithdrawnFindingIDs = CloneStringSlice(src.WithdrawnFindingIDs)
	dst.ReferencedDecisionIDs = CloneStringSlice(src.ReferencedDecisionIDs)
	if src.Messages != nil {
		dst.Messages = make([]DiscussionMessage, len(src.Messages))
		for i, msg := range src.Messages {
			dst.Messages[i] = CloneDiscussionMessage(msg)
		}
	}
	dst.Summary = CloneThreadSummary(src.Summary)
	return dst
}

// CloneTechnicalProposal returns a deep copy of src.
func CloneTechnicalProposal(src TechnicalProposal) TechnicalProposal {
	dst := src
	dst.AffectedFiles = CloneStringSlice(src.AffectedFiles)
	dst.EvidenceRefs = CloneStringSlice(src.EvidenceRefs)
	dst.Evaluation = CloneAlternativeEvaluation(src.Evaluation)
	return dst
}

// CloneCostLedgerSnapshot returns a deep copy of src.
func CloneCostLedgerSnapshot(src CostLedgerSnapshot) CostLedgerSnapshot {
	dst := src
	if src.Entries != nil {
		dst.Entries = make([]CostEntry, len(src.Entries))
		copy(dst.Entries, src.Entries)
	}
	return dst
}

// CloneEffectiveWorkflowPlan returns a deep copy of src.
func CloneEffectiveWorkflowPlan(src EffectiveWorkflowPlan) EffectiveWorkflowPlan {
	dst := src
	dst.DiscoveryPerspectives = CloneStringSlice(src.DiscoveryPerspectives)
	dst.RecommendedRoles = CloneStringSlice(src.RecommendedRoles)
	return dst
}

// CloneKnowledgeNode returns a deep copy of src.
func CloneKnowledgeNode(src KnowledgeNode) KnowledgeNode {
	dst := src
	dst.SourcePaths = CloneStringSlice(src.SourcePaths)
	dst.Metadata = CloneStringMap(src.Metadata)
	return dst
}

// CloneKnowledgeEdge returns a deep copy of src.
func CloneKnowledgeEdge(src KnowledgeEdge) KnowledgeEdge {
	dst := src
	dst.SourcePaths = CloneStringSlice(src.SourcePaths)
	dst.Metadata = CloneStringMap(src.Metadata)
	return dst
}

func cloneKnowledgeNodes(src []KnowledgeNode) []KnowledgeNode {
	if src == nil {
		return nil
	}
	dst := make([]KnowledgeNode, len(src))
	for i, node := range src {
		dst[i] = CloneKnowledgeNode(node)
	}
	return dst
}

func cloneKnowledgeEdges(src []KnowledgeEdge) []KnowledgeEdge {
	if src == nil {
		return nil
	}
	dst := make([]KnowledgeEdge, len(src))
	for i, edge := range src {
		dst[i] = CloneKnowledgeEdge(edge)
	}
	return dst
}

// CloneGraphQualitySnapshot returns a copy of src.
func CloneGraphQualitySnapshot(src GraphQualitySnapshot) GraphQualitySnapshot {
	return src
}

// CloneGraphQualitySnapshots returns a deep copy of src, preserving nil vs non-nil empty slices.
func CloneGraphQualitySnapshots(src []GraphQualitySnapshot) []GraphQualitySnapshot {
	if src == nil {
		return nil
	}
	dst := make([]GraphQualitySnapshot, len(src))
	copy(dst, src)
	return dst
}

// CloneArchitecturalTrendSummary returns a deep copy of src.
func CloneArchitecturalTrendSummary(src *ArchitecturalTrendSummary) *ArchitecturalTrendSummary {
	if src == nil {
		return nil
	}
	cp := *src
	return &cp
}

// CloneRecurringRootCauseSummary returns a deep copy of src.
func CloneRecurringRootCauseSummary(src RecurringRootCauseSummary) RecurringRootCauseSummary {
	dst := src
	dst.AffectedPaths = CloneStringSlice(src.AffectedPaths)
	return dst
}

// CloneRecurringRootCauseSummaries returns a deep copy of src, preserving nil vs non-nil empty slices.
func CloneRecurringRootCauseSummaries(src []RecurringRootCauseSummary) []RecurringRootCauseSummary {
	if src == nil {
		return nil
	}
	dst := make([]RecurringRootCauseSummary, len(src))
	for i, item := range src {
		dst[i] = CloneRecurringRootCauseSummary(item)
	}
	return dst
}

// CloneProjectKnowledgeGraph returns a deep copy of src.
func CloneProjectKnowledgeGraph(src ProjectKnowledgeGraph) ProjectKnowledgeGraph {
	dst := src
	if src.ResolutionManifestDigests != nil {
		dst.ResolutionManifestDigests = make(map[string]string, len(src.ResolutionManifestDigests))
		for k, v := range src.ResolutionManifestDigests {
			dst.ResolutionManifestDigests[k] = v
		}
	}
	if src.Files != nil {
		dst.Files = make(map[string]KnowledgeFileState, len(src.Files))
		for k, v := range src.Files {
			dst.Files[k] = v
		}
	}
	if src.Nodes != nil {
		dst.Nodes = make(map[string]KnowledgeNode, len(src.Nodes))
		for k, v := range src.Nodes {
			dst.Nodes[k] = CloneKnowledgeNode(v)
		}
	}
	dst.Edges = cloneKnowledgeEdges(src.Edges)
	dst.QualityHistory = CloneGraphQualitySnapshots(src.QualityHistory)
	dst.Warnings = CloneStringSlice(src.Warnings)
	return dst
}

// CloneCrossSessionRef returns a deep copy of src.
func CloneCrossSessionRef(src CrossSessionRef) CrossSessionRef {
	dst := src
	dst.SafePaths = CloneStringSlice(src.SafePaths)
	return dst
}

func cloneCrossSessionRefs(src []CrossSessionRef) []CrossSessionRef {
	if src == nil {
		return nil
	}
	dst := make([]CrossSessionRef, len(src))
	for i, ref := range src {
		dst[i] = CloneCrossSessionRef(ref)
	}
	return dst
}

// CloneGraphQueryResult returns a deep copy of src.
func CloneGraphQueryResult(src GraphQueryResult) GraphQueryResult {
	dst := src
	dst.TargetPaths = CloneStringSlice(src.TargetPaths)
	dst.Nodes = cloneKnowledgeNodes(src.Nodes)
	dst.Edges = cloneKnowledgeEdges(src.Edges)
	dst.CrossSessionRefs = cloneCrossSessionRefs(src.CrossSessionRefs)
	dst.StalePaths = CloneStringSlice(src.StalePaths)
	dst.Warnings = CloneStringSlice(src.Warnings)
	return dst
}

// CloneUnderstandingClaim returns a deep copy of src.
func CloneUnderstandingClaim(src UnderstandingClaim) UnderstandingClaim {
	dst := src
	dst.EvidenceRefs = CloneStringSlice(src.EvidenceRefs)
	return dst
}

func cloneUnderstandingClaims(src []UnderstandingClaim) []UnderstandingClaim {
	if src == nil {
		return nil
	}
	dst := make([]UnderstandingClaim, len(src))
	for i, claim := range src {
		dst[i] = CloneUnderstandingClaim(claim)
	}
	return dst
}

func cloneModuleSummary(src ModuleSummary) ModuleSummary {
	dst := src
	dst.Imports = CloneStringSlice(src.Imports)
	dst.SourcePaths = CloneStringSlice(src.SourcePaths)
	dst.Owners = CloneStringSlice(src.Owners)
	return dst
}

// CloneBusinessEntitySummary returns a deep copy of src.
func CloneBusinessEntitySummary(src BusinessEntitySummary) BusinessEntitySummary {
	dst := src
	dst.Fields = CloneStringSlice(src.Fields)
	dst.StatusFields = CloneStringSlice(src.StatusFields)
	dst.States = CloneStringSlice(src.States)
	dst.LifecycleOps = CloneStringSlice(src.LifecycleOps)
	dst.EvidenceRefs = CloneStringSlice(src.EvidenceRefs)
	return dst
}

// CloneBusinessWorkflowStep returns a deep copy of src.
func CloneBusinessWorkflowStep(src BusinessWorkflowStep) BusinessWorkflowStep {
	dst := src
	dst.Uncertainties = CloneStringSlice(src.Uncertainties)
	return dst
}

// CloneBusinessWorkflow returns a deep copy of src.
func CloneBusinessWorkflow(src BusinessWorkflow) BusinessWorkflow {
	dst := src
	dst.Entities = CloneStringSlice(src.Entities)
	if src.Steps != nil {
		dst.Steps = make([]BusinessWorkflowStep, len(src.Steps))
		for i, step := range src.Steps {
			dst.Steps[i] = CloneBusinessWorkflowStep(step)
		}
	}
	dst.CrossModulePath = CloneStringSlice(src.CrossModulePath)
	if src.StateTransitions != nil {
		dst.StateTransitions = make([]BusinessStateTransition, len(src.StateTransitions))
		copy(dst.StateTransitions, src.StateTransitions)
	}
	dst.ErrorAndCompensationPaths = CloneStringSlice(src.ErrorAndCompensationPaths)
	dst.RelevantTests = CloneStringSlice(src.RelevantTests)
	dst.Uncertainties = CloneStringSlice(src.Uncertainties)
	dst.BoundaryCrossings = CloneStringSlice(src.BoundaryCrossings)
	return dst
}

// CloneBusinessWorkflowGap returns a deep copy of src.
func CloneBusinessWorkflowGap(src BusinessWorkflowGap) BusinessWorkflowGap {
	dst := src
	dst.EvidenceRefs = CloneStringSlice(src.EvidenceRefs)
	dst.Uncertainties = CloneStringSlice(src.Uncertainties)
	dst.BoundaryCrossings = CloneStringSlice(src.BoundaryCrossings)
	return dst
}

// CloneWorkflowScanCoverage returns a deep copy of src.
func CloneWorkflowScanCoverage(src *WorkflowScanCoverage) *WorkflowScanCoverage {
	if src == nil {
		return nil
	}
	dst := *src
	dst.ScannedByLanguage = cloneStringIntMap(src.ScannedByLanguage)
	dst.ParseFailuresByLanguage = cloneStringIntMap(src.ParseFailuresByLanguage)
	dst.AbstainedByDetector = CloneStringMap(src.AbstainedByDetector)
	dst.SchemaOrInfraPaths = CloneStringSlice(src.SchemaOrInfraPaths)
	return &dst
}

// CloneBusinessWorkflowMap returns a deep copy of src.
func CloneBusinessWorkflowMap(src *BusinessWorkflowMap) *BusinessWorkflowMap {
	if src == nil {
		return nil
	}
	dst := *src
	if src.Entities != nil {
		dst.Entities = make([]BusinessEntitySummary, len(src.Entities))
		for i, ent := range src.Entities {
			dst.Entities[i] = CloneBusinessEntitySummary(ent)
		}
	}
	if src.StateTransitions != nil {
		dst.StateTransitions = make([]BusinessStateTransition, len(src.StateTransitions))
		copy(dst.StateTransitions, src.StateTransitions)
	}
	if src.Workflows != nil {
		dst.Workflows = make([]BusinessWorkflow, len(src.Workflows))
		for i, wf := range src.Workflows {
			dst.Workflows[i] = CloneBusinessWorkflow(wf)
		}
	}
	if src.Gaps != nil {
		dst.Gaps = make([]BusinessWorkflowGap, len(src.Gaps))
		for i, gap := range src.Gaps {
			dst.Gaps[i] = CloneBusinessWorkflowGap(gap)
		}
	}
	dst.ScanCoverage = CloneWorkflowScanCoverage(src.ScanCoverage)
	dst.AbstainedDetectors = CloneStringSlice(src.AbstainedDetectors)
	dst.Warnings = CloneStringSlice(src.Warnings)
	return &dst
}

// CloneRejectionMemoryEntry returns a deep copy of src.
func CloneRejectionMemoryEntry(src RejectionMemoryEntry) RejectionMemoryEntry {
	dst := src
	dst.RejectedAlternatives = CloneStringSlice(src.RejectedAlternatives)
	dst.RejectedAlternativeReasons = CloneStringMap(src.RejectedAlternativeReasons)
	dst.SafePaths = CloneStringSlice(src.SafePaths)
	return dst
}

// CloneAcceptedMemoryEntry returns a deep copy of src.
func CloneAcceptedMemoryEntry(src AcceptedMemoryEntry) AcceptedMemoryEntry {
	dst := src
	dst.SafePaths = CloneStringSlice(src.SafePaths)
	dst.AcceptedRecommendations = CloneStringSlice(src.AcceptedRecommendations)
	dst.TaskIDs = CloneStringSlice(src.TaskIDs)
	return dst
}

// CloneHistoricalTradeoffSummary returns a deep copy of src.
func CloneHistoricalTradeoffSummary(src HistoricalTradeoffSummary) HistoricalTradeoffSummary {
	dst := src
	dst.SafePaths = CloneStringSlice(src.SafePaths)
	dst.AcceptedRecommendations = CloneStringSlice(src.AcceptedRecommendations)
	dst.AcceptanceReasons = CloneStringMap(src.AcceptanceReasons)
	dst.RejectedAlternatives = CloneStringSlice(src.RejectedAlternatives)
	dst.RejectionReasons = CloneStringMap(src.RejectionReasons)
	return dst
}

// CloneKnowledgeQualityReport returns a deep copy of src.
func CloneKnowledgeQualityReport(src KnowledgeQualityReport) KnowledgeQualityReport {
	dst := src
	dst.ExtractorDistribution = cloneStringIntMap(src.ExtractorDistribution)
	dst.ContractDriftWarnings = CloneStringSlice(src.ContractDriftWarnings)
	dst.RequirementDriftWarnings = CloneStringSlice(src.RequirementDriftWarnings)
	dst.DefectHotspotModules = CloneStringSlice(src.DefectHotspotModules)
	if src.HistoricalTradeoffs != nil {
		dst.HistoricalTradeoffs = make([]HistoricalTradeoffSummary, len(src.HistoricalTradeoffs))
		for i, item := range src.HistoricalTradeoffs {
			dst.HistoricalTradeoffs[i] = CloneHistoricalTradeoffSummary(item)
		}
	}
	dst.RecurringRootCauses = CloneRecurringRootCauseSummaries(src.RecurringRootCauses)
	dst.ArchitecturalTrend = CloneArchitecturalTrendSummary(src.ArchitecturalTrend)
	dst.RollbackHotspotModules = CloneStringSlice(src.RollbackHotspotModules)
	dst.UnimplementedBaselineRequirements = CloneStringSlice(src.UnimplementedBaselineRequirements)
	return dst
}

// CloneDeepImproveStageStatus returns a copy of src.
func CloneDeepImproveStageStatus(src DeepImproveStageStatus) DeepImproveStageStatus {
	return src
}

// CloneDeepImproveStageStatuses returns a deep copy of src, preserving nil vs non-nil empty slices.
func CloneDeepImproveStageStatuses(src []DeepImproveStageStatus) []DeepImproveStageStatus {
	if src == nil {
		return nil
	}
	dst := make([]DeepImproveStageStatus, len(src))
	copy(dst, src)
	return dst
}

// CloneModelDisagreement returns a deep copy of src.
func CloneModelDisagreement(src ModelDisagreement) ModelDisagreement {
	dst := src
	dst.EvidenceRefs = CloneStringSlice(src.EvidenceRefs)
	return dst
}

// CloneModelDisagreements returns a deep copy of src, preserving nil vs non-nil empty slices.
func CloneModelDisagreements(src []ModelDisagreement) []ModelDisagreement {
	if src == nil {
		return nil
	}
	dst := make([]ModelDisagreement, len(src))
	for i, item := range src {
		dst[i] = CloneModelDisagreement(item)
	}
	return dst
}

// CloneProposalAdjudication returns a deep copy of src.
func CloneProposalAdjudication(src ProposalAdjudication) ProposalAdjudication {
	dst := src
	dst.EvidenceRefs = CloneStringSlice(src.EvidenceRefs)
	return dst
}

// CloneProposalAdjudications returns a deep copy of src, preserving nil vs non-nil empty slices.
func CloneProposalAdjudications(src []ProposalAdjudication) []ProposalAdjudication {
	if src == nil {
		return nil
	}
	dst := make([]ProposalAdjudication, len(src))
	for i, item := range src {
		dst[i] = CloneProposalAdjudication(item)
	}
	return dst
}

// CloneFilteredOpportunityDecision returns a deep copy of src.
func CloneFilteredOpportunityDecision(src FilteredOpportunityDecision) FilteredOpportunityDecision {
	dst := src
	dst.ReasonCodes = CloneStringSlice(src.ReasonCodes)
	dst.OverlappingRefs = CloneStringSlice(src.OverlappingRefs)
	return dst
}

// CloneFilteredOpportunityDecisions returns a deep copy of src, preserving nil vs non-nil empty slices.
func CloneFilteredOpportunityDecisions(src []FilteredOpportunityDecision) []FilteredOpportunityDecision {
	if src == nil {
		return nil
	}
	dst := make([]FilteredOpportunityDecision, len(src))
	for i, item := range src {
		dst[i] = CloneFilteredOpportunityDecision(item)
	}
	return dst
}

// CloneImprovementItem returns a deep copy of src.
func CloneImprovementItem(src ImprovementItem) ImprovementItem {
	dst := src
	dst.EvidenceRefs = CloneStringSlice(src.EvidenceRefs)
	dst.Alternatives = CloneStringSlice(src.Alternatives)
	dst.OverlappingCapabilityRefs = CloneStringSlice(src.OverlappingCapabilityRefs)
	dst.JudgmentFlags = CloneStringSlice(src.JudgmentFlags)
	dst.PotentialSideEffects = CloneStringSlice(src.PotentialSideEffects)
	dst.RelatedIDs = CloneStringSlice(src.RelatedIDs)
	return dst
}

// CloneSuggestedImprovementTask returns a deep copy of src.
func CloneSuggestedImprovementTask(src SuggestedImprovementTask) SuggestedImprovementTask {
	dst := src
	dst.AffectedFiles = CloneStringSlice(src.AffectedFiles)
	dst.FindingIDs = CloneStringSlice(src.FindingIDs)
	dst.DependsOnSuggestedIDs = CloneStringSlice(src.DependsOnSuggestedIDs)
	return dst
}

// CloneImprovementReport returns a deep copy of src.
func CloneImprovementReport(src ImprovementReport) ImprovementReport {
	dst := src
	if src.Items != nil {
		dst.Items = make([]ImprovementItem, len(src.Items))
		for i, item := range src.Items {
			dst.Items[i] = CloneImprovementItem(item)
		}
	}
	dst.RankingSummary = CloneDiscoveryRankingSummary(src.RankingSummary)
	dst.FilteredOpportunities = CloneFilteredOpportunityDecisions(src.FilteredOpportunities)
	dst.DeepModeStages = CloneDeepImproveStageStatuses(src.DeepModeStages)
	dst.ModelDisagreements = CloneModelDisagreements(src.ModelDisagreements)
	dst.PrimaryAdjudications = CloneProposalAdjudications(src.PrimaryAdjudications)
	if src.SuppressedRecommendations != nil {
		dst.SuppressedRecommendations = make([]SuppressedRecommendation, len(src.SuppressedRecommendations))
		copy(dst.SuppressedRecommendations, src.SuppressedRecommendations)
	}
	if src.SuggestedTasks != nil {
		dst.SuggestedTasks = make([]SuggestedImprovementTask, len(src.SuggestedTasks))
		for i, task := range src.SuggestedTasks {
			dst.SuggestedTasks[i] = CloneSuggestedImprovementTask(task)
		}
	}
	dst.KnowledgeQuality = CloneKnowledgeQualityReport(src.KnowledgeQuality)
	dst.Warnings = CloneStringSlice(src.Warnings)
	return dst
}

func cloneTestingProfile(src TestingProfile) TestingProfile {
	dst := src
	dst.TestedModules = CloneStringSlice(src.TestedModules)
	dst.UntestedModules = CloneStringSlice(src.UntestedModules)
	return dst
}

// CloneProjectUnderstanding returns a deep copy of src.
func CloneProjectUnderstanding(src ProjectUnderstanding) ProjectUnderstanding {
	dst := src
	dst.ConfirmedFacts = cloneUnderstandingClaims(src.ConfirmedFacts)
	dst.DocumentedRequirements = cloneUnderstandingClaims(src.DocumentedRequirements)
	dst.InferredRequirements = cloneUnderstandingClaims(src.InferredRequirements)
	dst.UnverifiedAssumptions = cloneUnderstandingClaims(src.UnverifiedAssumptions)
	dst.KnownGaps = cloneUnderstandingClaims(src.KnownGaps)
	if src.Modules != nil {
		dst.Modules = make([]ModuleSummary, len(src.Modules))
		for i, mod := range src.Modules {
			dst.Modules[i] = cloneModuleSummary(mod)
		}
	}
	dst.Entrypoints = CloneStringSlice(src.Entrypoints)
	dst.APIs = cloneKnowledgeNodes(src.APIs)
	dst.DataModels = cloneKnowledgeNodes(src.DataModels)
	dst.BusinessWorkflows = CloneBusinessWorkflowMap(src.BusinessWorkflows)
	dst.TestingProfile = cloneTestingProfile(src.TestingProfile)
	if src.LanguageCapabilities != nil {
		dst.LanguageCapabilities = make([]LanguageCapabilityProfile, len(src.LanguageCapabilities))
		for i, capProf := range src.LanguageCapabilities {
			cp := capProf
			cp.Capabilities = CloneStringSlice(capProf.Capabilities)
			cp.Limitations = CloneStringSlice(capProf.Limitations)
			dst.LanguageCapabilities[i] = cp
		}
	}
	dst.HistoricalDecisions = cloneCrossSessionRefs(src.HistoricalDecisions)
	dst.StalePaths = CloneStringSlice(src.StalePaths)
	dst.Warnings = CloneStringSlice(src.Warnings)
	return dst
}

// CloneDiscoveryOpportunity returns a deep copy of src.
func CloneDiscoveryOpportunity(src DiscoveryOpportunity) DiscoveryOpportunity {
	dst := src
	dst.EvidenceRefs = CloneStringSlice(src.EvidenceRefs)
	dst.Alternatives = CloneStringSlice(src.Alternatives)
	dst.PotentialSideEffects = CloneStringSlice(src.PotentialSideEffects)
	dst.Assumptions = CloneStringSlice(src.Assumptions)
	dst.OverlappingCapabilityRefs = CloneStringSlice(src.OverlappingCapabilityRefs)
	dst.JudgmentFlags = CloneStringSlice(src.JudgmentFlags)
	return dst
}

// CloneDiscoveryRankingSummary returns a deep copy of src.
func CloneDiscoveryRankingSummary(src *DiscoveryRankingSummary) *DiscoveryRankingSummary {
	if src == nil {
		return nil
	}
	cp := *src
	cp.FilteredOpportunities = CloneFilteredOpportunityDecisions(src.FilteredOpportunities)
	return &cp
}

// CloneReasoningLayerRecords returns a deep copy of src.
func CloneReasoningLayerRecords(src []ReasoningLayerRecord) []ReasoningLayerRecord {
	if src == nil {
		return nil
	}
	dst := make([]ReasoningLayerRecord, len(src))
	for i, item := range src {
		cp := item
		cp.ModelsUsed = CloneStringSlice(item.ModelsUsed)
		dst[i] = cp
	}
	return dst
}

// CloneEngineeringSummary returns a deep copy of src.
func CloneEngineeringSummary(src *EngineeringSummary) *EngineeringSummary {
	if src == nil {
		return nil
	}
	dst := *src
	dst.Discovered = CloneStringSlice(src.Discovered)
	dst.ContributingModels = CloneStringSlice(src.ContributingModels)
	dst.DisagreementHighlights = CloneStringSlice(src.DisagreementHighlights)
	dst.AdjudicationHighlights = CloneStringSlice(src.AdjudicationHighlights)
	dst.Uncertainties = CloneStringSlice(src.Uncertainties)
	dst.NextExecutableTasks = CloneStringSlice(src.NextExecutableTasks)
	if src.Recommendations != nil {
		dst.Recommendations = make([]ActionableRecommendation, len(src.Recommendations))
		for i, rec := range src.Recommendations {
			cp := rec
			cp.EvidenceRefs = CloneStringSlice(rec.EvidenceRefs)
			dst.Recommendations[i] = cp
		}
	}
	return &dst
}

// CloneModelReasoningSummary returns a deep copy of src.
func CloneModelReasoningSummary(src *ModelReasoningSummary) *ModelReasoningSummary {
	if src == nil {
		return nil
	}
	dst := *src
	if src.IndependentAnalyses != nil {
		dst.IndependentAnalyses = make([]ModelIndependentAnalysis, len(src.IndependentAnalyses))
		for i, item := range src.IndependentAnalyses {
			cp := item
			cp.AddedItemIDs = CloneStringSlice(item.AddedItemIDs)
			cp.EvidenceRefsUsed = CloneStringSlice(item.EvidenceRefsUsed)
			dst.IndependentAnalyses[i] = cp
		}
	}
	if src.Rebuttals != nil {
		dst.Rebuttals = make([]ModelRebuttalNote, len(src.Rebuttals))
		for i, r := range src.Rebuttals {
			cp := r
			cp.EvidenceRefs = CloneStringSlice(r.EvidenceRefs)
			dst.Rebuttals[i] = cp
		}
	}
	dst.Disagreements = CloneModelDisagreements(src.Disagreements)
	dst.Adjudications = CloneProposalAdjudications(src.Adjudications)
	dst.ExecutedLayers = CloneReasoningLayerRecords(src.ExecutedLayers)
	return &dst
}

// CloneImpactDimensionDetail returns a deep copy of src.
func CloneImpactDimensionDetail(src ImpactDimensionDetail) ImpactDimensionDetail {
	dst := src
	dst.AffectedItems = CloneStringSlice(src.AffectedItems)
	dst.EvidenceRefs = CloneStringSlice(src.EvidenceRefs)
	return dst
}

func cloneRequirementConflict(src RequirementConflict) RequirementConflict {
	dst := src
	dst.EvidenceRefs = CloneStringSlice(src.EvidenceRefs)
	return dst
}

func cloneSimplificationOpportunity(src SimplificationOpportunity) SimplificationOpportunity {
	dst := src
	dst.AffectedPaths = CloneStringSlice(src.AffectedPaths)
	return dst
}

// CloneSystemImpactReport returns a deep copy of src.
func CloneSystemImpactReport(src SystemImpactReport) SystemImpactReport {
	dst := src
	dst.TargetPaths = CloneStringSlice(src.TargetPaths)
	dst.RelatedModules = CloneImpactDimensionDetail(src.RelatedModules)
	dst.PublicInterfaces = CloneImpactDimensionDetail(src.PublicInterfaces)
	dst.ExistingBehavior = CloneImpactDimensionDetail(src.ExistingBehavior)
	dst.DataStructures = CloneImpactDimensionDetail(src.DataStructures)
	dst.Dependencies = CloneImpactDimensionDetail(src.Dependencies)
	dst.AffectedTests = CloneImpactDimensionDetail(src.AffectedTests)
	dst.Performance = CloneImpactDimensionDetail(src.Performance)
	dst.UserExperience = CloneImpactDimensionDetail(src.UserExperience)
	dst.BackwardCompatibility = CloneImpactDimensionDetail(src.BackwardCompatibility)
	if src.RequirementConflicts != nil {
		dst.RequirementConflicts = make([]RequirementConflict, len(src.RequirementConflicts))
		for i, c := range src.RequirementConflicts {
			dst.RequirementConflicts[i] = cloneRequirementConflict(c)
		}
	}
	if src.SimplificationOpportunities != nil {
		dst.SimplificationOpportunities = make([]SimplificationOpportunity, len(src.SimplificationOpportunities))
		for i, opp := range src.SimplificationOpportunities {
			dst.SimplificationOpportunities[i] = cloneSimplificationOpportunity(opp)
		}
	}
	dst.CrossSessionRefs = cloneCrossSessionRefs(src.CrossSessionRefs)
	dst.StalePaths = CloneStringSlice(src.StalePaths)
	dst.Warnings = CloneStringSlice(src.Warnings)
	return dst
}

// CloneObjectiveGrantRecord returns a deep copy of src.
func CloneObjectiveGrantRecord(src ObjectiveGrantRecord) ObjectiveGrantRecord {
	dst := src
	dst.AllowedAuditIDs = CloneStringSlice(src.AllowedAuditIDs)
	dst.AllowedScopePaths = CloneStringSlice(src.AllowedScopePaths)
	dst.SelectedOpportunityIDs = CloneStringSlice(src.SelectedOpportunityIDs)
	dst.RevokedAt = cloneTimePtr(src.RevokedAt)
	return dst
}

// CloneAutoReviewFinding returns a copy of src.
func CloneAutoReviewFinding(src AutoReviewFinding) AutoReviewFinding {
	return src
}

// CloneAutoReviewFindings returns a deep copy of src, preserving nil vs non-nil empty slices.
func CloneAutoReviewFindings(src []AutoReviewFinding) []AutoReviewFinding {
	if src == nil {
		return nil
	}
	dst := make([]AutoReviewFinding, len(src))
	copy(dst, src)
	return dst
}

// CloneAutoReviewDisagreement returns a deep copy of src.
func CloneAutoReviewDisagreement(src AutoReviewDisagreement) AutoReviewDisagreement {
	dst := src
	dst.Positions = CloneStringMap(src.Positions)
	return dst
}

// CloneAutoReviewDisagreements returns a deep copy of src, preserving nil vs non-nil empty slices.
func CloneAutoReviewDisagreements(src []AutoReviewDisagreement) []AutoReviewDisagreement {
	if src == nil {
		return nil
	}
	dst := make([]AutoReviewDisagreement, len(src))
	for i, item := range src {
		dst[i] = CloneAutoReviewDisagreement(item)
	}
	return dst
}

// CloneAutoReviewClaim returns a deep copy of src.
func CloneAutoReviewClaim(src *AutoReviewClaim) *AutoReviewClaim {
	if src == nil {
		return nil
	}
	cp := *src
	return &cp
}

// CloneAutoReviewReport returns a deep copy of src.
func CloneAutoReviewReport(src *AutoReviewReport) *AutoReviewReport {
	if src == nil {
		return nil
	}
	dst := *src
	dst.ModelsUsed = CloneStringSlice(src.ModelsUsed)
	dst.ProviderFamilies = CloneStringSlice(src.ProviderFamilies)
	dst.ChangedFiles = CloneStringSlice(src.ChangedFiles)
	dst.StagedFiles = CloneStringSlice(src.StagedFiles)
	dst.UnstagedFiles = CloneStringSlice(src.UnstagedFiles)
	dst.UntrackedFiles = CloneStringSlice(src.UntrackedFiles)
	dst.DeletedFiles = CloneStringSlice(src.DeletedFiles)
	dst.RenamedFiles = CloneStringSlice(src.RenamedFiles)
	dst.StaticFacts = CloneStringSlice(src.StaticFacts)
	dst.ConfirmedIssues = CloneAutoReviewFindings(src.ConfirmedIssues)
	dst.SuggestedImprovements = CloneAutoReviewFindings(src.SuggestedImprovements)
	dst.Disagreements = CloneAutoReviewDisagreements(src.Disagreements)
	dst.OmittedFiles = CloneStringSlice(src.OmittedFiles)
	dst.DeliveredAt = cloneTimePtr(src.DeliveredAt)
	return &dst
}

// ClonePublicationValidationReceipt returns a deep copy of src.
func ClonePublicationValidationReceipt(src *PublicationValidationReceipt) *PublicationValidationReceipt {
	if src == nil {
		return nil
	}
	dst := *src
	dst.ValidatedPaths = CloneStringSlice(src.ValidatedPaths)
	dst.ValidationCommands = CloneStringSlice(src.ValidationCommands)
	dst.ExitCodes = cloneStringIntMap(src.ExitCodes)
	return &dst
}

// ClonePublicationRecord returns a deep copy of src.
func ClonePublicationRecord(src *PublicationRecord) *PublicationRecord {
	if src == nil {
		return nil
	}
	dst := *src
	dst.RecoveryCommands = CloneStringSlice(src.RecoveryCommands)
	return &dst
}

// CloneHostCapabilityEntry returns a deep copy of src.
func CloneHostCapabilityEntry(src HostCapabilityEntry) HostCapabilityEntry {
	dst := src
	dst.VerifiedEvents = CloneStringSlice(src.VerifiedEvents)
	dst.ExperimentalEvents = CloneStringSlice(src.ExperimentalEvents)
	dst.FallbackCommands = CloneStringSlice(src.FallbackCommands)
	return dst
}

// CloneHostCapabilityEntries returns a deep copy of src, preserving nil vs non-nil empty slices.
func CloneHostCapabilityEntries(src []HostCapabilityEntry) []HostCapabilityEntry {
	if src == nil {
		return nil
	}
	dst := make([]HostCapabilityEntry, len(src))
	for i, item := range src {
		dst[i] = CloneHostCapabilityEntry(item)
	}
	return dst
}

// CloneWorkflowObjectiveView returns a deep copy of src.
func CloneWorkflowObjectiveView(src WorkflowObjectiveView) WorkflowObjectiveView {
	dst := src
	dst.ScopePaths = CloneStringSlice(src.ScopePaths)
	dst.SelectedOpportunityIDs = CloneStringSlice(src.SelectedOpportunityIDs)
	dst.ExpiresAt = cloneTimePtr(src.ExpiresAt)
	return dst
}

// CloneWorkflowLocalChangesView returns a deep copy of src.
func CloneWorkflowLocalChangesView(src WorkflowLocalChangesView) WorkflowLocalChangesView {
	dst := src
	dst.StagedFiles = CloneStringSlice(src.StagedFiles)
	dst.UnstagedFiles = CloneStringSlice(src.UnstagedFiles)
	dst.UntrackedFiles = CloneStringSlice(src.UntrackedFiles)
	dst.DeletedFiles = CloneStringSlice(src.DeletedFiles)
	dst.RenamedFiles = CloneStringSlice(src.RenamedFiles)
	return dst
}

// CloneWorkflowModelsView returns a deep copy of src.
func CloneWorkflowModelsView(src WorkflowModelsView) WorkflowModelsView {
	dst := src
	dst.ConfiguredExternalModels = CloneStringSlice(src.ConfiguredExternalModels)
	dst.ExternalFamilies = CloneStringSlice(src.ExternalFamilies)
	dst.HostCapabilities = CloneHostCapabilityEntries(src.HostCapabilities)
	return dst
}

// CloneWorkflowLocalReviewView returns a deep copy of src.
func CloneWorkflowLocalReviewView(src WorkflowLocalReviewView) WorkflowLocalReviewView {
	dst := src
	dst.ModelsUsed = CloneStringSlice(src.ModelsUsed)
	dst.ProviderFamilies = CloneStringSlice(src.ProviderFamilies)
	dst.Report = CloneAutoReviewReport(src.Report)
	return dst
}

// CloneWorkflowLocalReviewViewPtr returns a deep copy of a pointer to WorkflowLocalReviewView.
func CloneWorkflowLocalReviewViewPtr(src *WorkflowLocalReviewView) *WorkflowLocalReviewView {
	if src == nil {
		return nil
	}
	cp := CloneWorkflowLocalReviewView(*src)
	return &cp
}

// CloneWorkflowDisagreementItem returns a deep copy of src.
func CloneWorkflowDisagreementItem(src WorkflowDisagreementItem) WorkflowDisagreementItem {
	dst := src
	dst.Positions = CloneStringMap(src.Positions)
	return dst
}

// CloneWorkflowTestRecord returns a deep copy of src.
func CloneWorkflowTestRecord(src WorkflowTestRecord) WorkflowTestRecord {
	dst := src
	dst.RecordedAt = cloneTimePtr(src.RecordedAt)
	return dst
}

// CloneWorkflowRepairsView returns a deep copy of src.
func CloneWorkflowRepairsView(src WorkflowRepairsView) WorkflowRepairsView {
	dst := src
	dst.Blockers = CloneStringSlice(src.Blockers)
	return dst
}

// CloneWorkflowVerificationBadges returns a deep copy of src.
func CloneWorkflowVerificationBadges(src WorkflowVerificationBadges) WorkflowVerificationBadges {
	dst := src
	dst.WriteScopePaths = CloneStringSlice(src.WriteScopePaths)
	dst.PendingConfirmationTaskIDs = CloneStringSlice(src.PendingConfirmationTaskIDs)
	return dst
}

// CloneWorkflowGitPublicationView returns a deep copy of src.
func CloneWorkflowGitPublicationView(src WorkflowGitPublicationView) WorkflowGitPublicationView {
	dst := src
	dst.AllowedRemoteNames = CloneStringSlice(src.AllowedRemoteNames)
	dst.AllowedBranchPatterns = CloneStringSlice(src.AllowedBranchPatterns)
	dst.LatestPublication = ClonePublicationRecord(src.LatestPublication)
	return dst
}

// CloneWorkspaceWorkflowStatus returns a deep copy of src.
func CloneWorkspaceWorkflowStatus(src *WorkspaceWorkflowStatus) *WorkspaceWorkflowStatus {
	if src == nil {
		return nil
	}
	dst := *src
	dst.CurrentObjective = CloneWorkflowObjectiveView(src.CurrentObjective)
	dst.LocalChanges = CloneWorkflowLocalChangesView(src.LocalChanges)
	dst.ParticipatingModels = CloneWorkflowModelsView(src.ParticipatingModels)
	dst.LocalReview = CloneWorkflowLocalReviewView(src.LocalReview)
	if src.ConfirmedIssues != nil {
		dst.ConfirmedIssues = make([]WorkflowIssueItem, len(src.ConfirmedIssues))
		copy(dst.ConfirmedIssues, src.ConfirmedIssues)
	}
	if src.SuggestedImprovements != nil {
		dst.SuggestedImprovements = make([]WorkflowImprovementItem, len(src.SuggestedImprovements))
		copy(dst.SuggestedImprovements, src.SuggestedImprovements)
	}
	if src.Disagreements != nil {
		dst.Disagreements = make([]WorkflowDisagreementItem, len(src.Disagreements))
		for i, item := range src.Disagreements {
			dst.Disagreements[i] = CloneWorkflowDisagreementItem(item)
		}
	}
	if src.TestsExecuted != nil {
		dst.TestsExecuted = make([]WorkflowTestRecord, len(src.TestsExecuted))
		for i, item := range src.TestsExecuted {
			dst.TestsExecuted[i] = CloneWorkflowTestRecord(item)
		}
	}
	dst.RepairsCompleted = CloneWorkflowRepairsView(src.RepairsCompleted)
	dst.VerificationStatus = CloneWorkflowVerificationBadges(src.VerificationStatus)
	dst.GitPublication = CloneWorkflowGitPublicationView(src.GitPublication)
	return &dst
}
