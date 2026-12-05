package types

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

// CloneDecisionRecord returns a deep copy of src.
func CloneDecisionRecord(src DecisionRecord) DecisionRecord {
	dst := src
	dst.FindingIDs = CloneStringSlice(src.FindingIDs)
	dst.ProposalIDs = CloneStringSlice(src.ProposalIDs)
	dst.AcceptedRisks = CloneStringSlice(src.AcceptedRisks)
	dst.RejectedAlternatives = CloneStringSlice(src.RejectedAlternatives)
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

// CloneImprovementTask returns a deep copy of src.
func CloneImprovementTask(src ImprovementTask) ImprovementTask {
	dst := src
	dst.FindingIDs = CloneStringSlice(src.FindingIDs)
	dst.DependsOnTaskIDs = CloneStringSlice(src.DependsOnTaskIDs)
	dst.AffectedFiles = CloneStringSlice(src.AffectedFiles)
	dst.VerifyCommandIDs = CloneStringSlice(src.VerifyCommandIDs)
	dst.BaselineFileHashes = CloneStringMap(src.BaselineFileHashes)
	dst.ImplementedFileHashes = CloneStringMap(src.ImplementedFileHashes)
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
