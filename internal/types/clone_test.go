package types

import (
	"reflect"
	"testing"
	"time"
)

func intPtr(v int) *int {
	return &v
}

func TestCloneStringSliceAndMap(t *testing.T) {
	if got := CloneStringSlice(nil); got != nil {
		t.Fatalf("CloneStringSlice(nil) = %#v, want nil", got)
	}
	emptySlice := []string{}
	gotEmptySlice := CloneStringSlice(emptySlice)
	if gotEmptySlice == nil || len(gotEmptySlice) != 0 {
		t.Fatalf("CloneStringSlice(empty) = %#v, want non-nil empty", gotEmptySlice)
	}
	origSlice := []string{"a", "b"}
	clonedSlice := CloneStringSlice(origSlice)
	clonedSlice[0] = "z"
	if origSlice[0] != "a" {
		t.Fatalf("mutating cloned slice mutated original: %v", origSlice)
	}

	if got := CloneStringMap(nil); got != nil {
		t.Fatalf("CloneStringMap(nil) = %#v, want nil", got)
	}
	emptyMap := map[string]string{}
	gotEmptyMap := CloneStringMap(emptyMap)
	if gotEmptyMap == nil || len(gotEmptyMap) != 0 {
		t.Fatalf("CloneStringMap(empty) = %#v, want non-nil empty", gotEmptyMap)
	}
	origMap := map[string]string{"k1": "v1"}
	clonedMap := CloneStringMap(origMap)
	clonedMap["k1"] = "changed"
	clonedMap["k2"] = "added"
	if len(origMap) != 1 || origMap["k1"] != "v1" {
		t.Fatalf("mutating cloned map mutated original: %v", origMap)
	}
}

func TestCloneFindingValidationCheck(t *testing.T) {
	if got := CloneFindingValidationCheck(nil); got != nil {
		t.Fatalf("CloneFindingValidationCheck(nil) = %#v, want nil", got)
	}

	orig := &FindingValidationCheck{
		FindingID:          "f1",
		ExpectedSubstring:  "ok",
		ForbiddenSubstring: "panic",
		CommandID:          "cmd1",
		ExpectedExitCode:   intPtr(2),
		ExpectNonZeroExit:  true,
		ExpectedOutput:     "out",
	}
	cloned := CloneFindingValidationCheck(orig)
	if !reflect.DeepEqual(orig, cloned) {
		t.Fatalf("cloned mismatch: got %#v, want %#v", cloned, orig)
	}
	if cloned == orig || cloned.ExpectedExitCode == orig.ExpectedExitCode {
		t.Fatalf("expected distinct pointers for struct and ExpectedExitCode")
	}

	*cloned.ExpectedExitCode = 99
	cloned.ExpectedSubstring = "mutated"
	if *orig.ExpectedExitCode != 2 || orig.ExpectedSubstring != "ok" {
		t.Fatalf("mutating cloned FindingValidationCheck mutated original: %#v, exit=%d", orig, *orig.ExpectedExitCode)
	}
}

func TestCloneFindingEnrichment(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	orig := FindingEnrichment{
		FindingID:             "f1",
		EvidenceRefs:          []string{"ev1"},
		AffectedFiles:         []string{"a.go"},
		ReproductionSteps:     []string{"step1"},
		VerificationCheck:     &FindingValidationCheck{FindingID: "f1", ExpectedSubstring: "sub", ExpectedExitCode: intPtr(0)},
		ValidationState:       ValidationConfirmed,
		ValidationUpdatedAt:   now,
		ValidationSnapshotSHA: "sha1",
	}
	cloned := CloneFindingEnrichment(orig)
	if !reflect.DeepEqual(orig, cloned) {
		t.Fatalf("cloned mismatch: got %#v, want %#v", cloned, orig)
	}

	cloned.EvidenceRefs[0] = "ev2"
	cloned.AffectedFiles[0] = "b.go"
	cloned.ReproductionSteps[0] = "step2"
	*cloned.VerificationCheck.ExpectedExitCode = 7
	cloned.VerificationCheck.ExpectedSubstring = "changed"

	if orig.EvidenceRefs[0] != "ev1" ||
		orig.AffectedFiles[0] != "a.go" ||
		orig.ReproductionSteps[0] != "step1" ||
		*orig.VerificationCheck.ExpectedExitCode != 0 ||
		orig.VerificationCheck.ExpectedSubstring != "sub" {
		t.Fatalf("mutating cloned FindingEnrichment mutated original: %#v", orig)
	}
}

func TestCloneBaselineRequirementItemAndAnalysisBaseline(t *testing.T) {
	now := time.Unix(1700000100, 0).UTC()
	item := BaselineRequirementItem{
		ID:                 "req-1",
		Title:              "Title",
		Description:        "Desc",
		Class:              ReqExplicit,
		AcceptanceCriteria: []string{"ac1", "ac2"},
		VerificationCheck: &FindingValidationCheck{
			FindingID:         "req-1",
			ExpectedSubstring: "expected-sub",
			ExpectedExitCode:  intPtr(1),
		},
	}

	clonedItem := CloneBaselineRequirementItem(item)
	if !reflect.DeepEqual(item, clonedItem) {
		t.Fatalf("cloned item mismatch: got %#v, want %#v", clonedItem, item)
	}
	clonedItem.AcceptanceCriteria[0] = "mutated-ac"
	*clonedItem.VerificationCheck.ExpectedExitCode = 42
	clonedItem.VerificationCheck.ExpectedSubstring = "mutated-sub"
	if item.AcceptanceCriteria[0] != "ac1" ||
		*item.VerificationCheck.ExpectedExitCode != 1 ||
		item.VerificationCheck.ExpectedSubstring != "expected-sub" {
		t.Fatalf("mutating cloned BaselineRequirementItem mutated original: %#v", item)
	}

	orig := AnalysisBaseline{
		ID:                      "base-1",
		NormalizedWorkspacePath: "/ws",
		RequirementsSHA256:      "abc",
		BaselineDigest:          "dig",
		Items:                   []BaselineRequirementItem{item},
		BusinessRules:           []string{"br1"},
		UserJourneys:            []string{"uj1"},
		EdgeCases:               []string{"ec1"},
		FailureScenarios:        []string{"fs1"},
		ProductOpportunities:    []string{"po1"},
		CreatedAt:               now,
	}

	cloned := CloneAnalysisBaseline(orig)
	if !reflect.DeepEqual(orig, cloned) {
		t.Fatalf("cloned baseline mismatch: got %#v, want %#v", cloned, orig)
	}

	// Specifically verify nested VerificationCheck inside AnalysisBaseline.Items[0] is deep-cloned.
	*cloned.Items[0].VerificationCheck.ExpectedExitCode = 99
	cloned.Items[0].VerificationCheck.ExpectedSubstring = "mutated-baseline-sub"
	cloned.Items[0].AcceptanceCriteria[1] = "mutated-ac2"
	cloned.BusinessRules[0] = "br2"
	cloned.UserJourneys[0] = "uj2"
	cloned.EdgeCases[0] = "ec2"
	cloned.FailureScenarios[0] = "fs2"
	cloned.ProductOpportunities[0] = "po2"

	if *orig.Items[0].VerificationCheck.ExpectedExitCode != 1 ||
		orig.Items[0].VerificationCheck.ExpectedSubstring != "expected-sub" ||
		orig.Items[0].AcceptanceCriteria[1] != "ac2" ||
		orig.BusinessRules[0] != "br1" ||
		orig.UserJourneys[0] != "uj1" ||
		orig.EdgeCases[0] != "ec1" ||
		orig.FailureScenarios[0] != "fs1" ||
		orig.ProductOpportunities[0] != "po1" {
		t.Fatalf("mutating cloned AnalysisBaseline mutated original: %#v", orig)
	}

	// Nil Items slice stays nil; non-nil empty Items slice stays non-nil empty.
	nilItems := CloneAnalysisBaseline(AnalysisBaseline{ID: "nil"})
	if nilItems.Items != nil {
		t.Fatalf("expected nil Items to stay nil, got %#v", nilItems.Items)
	}
	emptyItems := CloneAnalysisBaseline(AnalysisBaseline{ID: "empty", Items: []BaselineRequirementItem{}})
	if emptyItems.Items == nil || len(emptyItems.Items) != 0 {
		t.Fatalf("expected empty Items to stay non-nil empty, got %#v", emptyItems.Items)
	}
}

func TestCloneDecisionRecord(t *testing.T) {
	orig := DecisionRecord{
		ID:                   "dec-1",
		AuditID:              "aud-1",
		FindingIDs:           []string{"f1"},
		ProposalIDs:          []string{"p1"},
		Outcome:              DecisionAccept,
		Rationale:            "solid",
		AcceptedRisks:        []string{"r1"},
		RejectedAlternatives: []string{"alt1"},
		RecordDigest:         "d1",
		CreatedAt:            time.Unix(1700000200, 0).UTC(),
	}
	cloned := CloneDecisionRecord(orig)
	if !reflect.DeepEqual(orig, cloned) {
		t.Fatalf("cloned mismatch: got %#v, want %#v", cloned, orig)
	}
	cloned.FindingIDs[0] = "f2"
	cloned.ProposalIDs[0] = "p2"
	cloned.AcceptedRisks[0] = "r2"
	cloned.RejectedAlternatives[0] = "alt2"

	if orig.FindingIDs[0] != "f1" || orig.ProposalIDs[0] != "p1" || orig.AcceptedRisks[0] != "r1" || orig.RejectedAlternatives[0] != "alt1" {
		t.Fatalf("mutating cloned DecisionRecord mutated original: %#v", orig)
	}
}

func TestCloneTaskVerificationProofAndImprovementTask(t *testing.T) {
	now := time.Unix(1700000300, 0).UTC()
	proof := TaskVerificationProof{
		Kind:           "materialized_command",
		SnapshotSHA:    "sha1",
		TaskRevision:   2,
		Command:        []string{"go", "test", "./..."},
		ExitCode:       intPtr(0),
		ServerObserved: true,
		RecordedAt:     now,
	}

	clonedProof := CloneTaskVerificationProof(proof)
	if !reflect.DeepEqual(proof, clonedProof) {
		t.Fatalf("cloned proof mismatch: got %#v, want %#v", clonedProof, proof)
	}
	clonedProof.Command[0] = "rm"
	*clonedProof.ExitCode = 1
	if proof.Command[0] != "go" || *proof.ExitCode != 0 {
		t.Fatalf("mutating cloned TaskVerificationProof mutated original: %#v", proof)
	}

	orig := ImprovementTask{
		ID:                    "task-1",
		AuditID:               "aud-1",
		Revision:              3,
		Title:                 "Fix bug",
		FindingIDs:            []string{"f1"},
		DependsOnTaskIDs:      []string{"task-0"},
		AffectedFiles:         []string{"a.go"},
		VerificationMode:      TaskVerifyServerCommandAndReview,
		VerifyCommandIDs:      []string{"cmd1"},
		BaselineFileHashes:    map[string]string{"a.go": "h1"},
		ImplementedFileHashes: map[string]string{"a.go": "h2"},
		Status:                TaskVerified,
		VerificationProofs:    []TaskVerificationProof{proof},
		History: []TaskTransition{
			{FromStatus: TaskOpen, ToStatus: TaskVerified, TaskRevision: 3, Actor: "server", RecordedAt: now},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}

	cloned := CloneImprovementTask(orig)
	if !reflect.DeepEqual(orig, cloned) {
		t.Fatalf("cloned task mismatch: got %#v, want %#v", cloned, orig)
	}
	cloned.FindingIDs[0] = "f2"
	cloned.DependsOnTaskIDs[0] = "task-9"
	cloned.AffectedFiles[0] = "b.go"
	cloned.VerifyCommandIDs[0] = "cmd2"
	cloned.BaselineFileHashes["a.go"] = "mutated"
	cloned.ImplementedFileHashes["b.go"] = "added"
	cloned.VerificationProofs[0].Command[1] = "vet"
	*cloned.VerificationProofs[0].ExitCode = 5
	cloned.History[0].Reason = "mutated"

	if orig.FindingIDs[0] != "f1" ||
		orig.DependsOnTaskIDs[0] != "task-0" ||
		orig.AffectedFiles[0] != "a.go" ||
		orig.VerifyCommandIDs[0] != "cmd1" ||
		orig.BaselineFileHashes["a.go"] != "h1" ||
		len(orig.ImplementedFileHashes) != 1 ||
		orig.VerificationProofs[0].Command[1] != "test" ||
		*orig.VerificationProofs[0].ExitCode != 0 ||
		orig.History[0].Reason != "" {
		t.Fatalf("mutating cloned ImprovementTask mutated original: %#v", orig)
	}
}

func TestCloneEvidenceReference(t *testing.T) {
	orig := EvidenceReference{
		ID:             "ev-1",
		Kind:           EvidenceVerifyCommand,
		FindingIDs:     []string{"f1"},
		Command:        []string{"go", "test"},
		ExitCode:       intPtr(0),
		ServerObserved: true,
		CreatedAt:      time.Unix(1700000400, 0).UTC(),
	}
	cloned := CloneEvidenceReference(orig)
	if !reflect.DeepEqual(orig, cloned) {
		t.Fatalf("cloned mismatch: got %#v, want %#v", cloned, orig)
	}
	cloned.FindingIDs[0] = "f2"
	cloned.Command[0] = "echo"
	*cloned.ExitCode = 2
	if orig.FindingIDs[0] != "f1" || orig.Command[0] != "go" || *orig.ExitCode != 0 {
		t.Fatalf("mutating cloned EvidenceReference mutated original: %#v", orig)
	}
}

func TestCloneDiscussionTypes(t *testing.T) {
	now := time.Unix(1700000500, 0).UTC()
	msg := DiscussionMessage{
		ID:           "m1",
		ThreadID:     "t1",
		Sequence:     1,
		Round:        1,
		Author:       "primary",
		AuthorType:   "primary",
		Stance:       StanceClaim,
		Content:      "claim",
		EvidenceRefs: []string{"ev1"},
		ProposalIDs:  []string{"p1"},
		CreatedAt:    now,
	}
	clonedMsg := CloneDiscussionMessage(msg)
	if !reflect.DeepEqual(msg, clonedMsg) {
		t.Fatalf("cloned msg mismatch: got %#v, want %#v", clonedMsg, msg)
	}
	clonedMsg.EvidenceRefs[0] = "ev2"
	clonedMsg.ProposalIDs[0] = "p2"
	if msg.EvidenceRefs[0] != "ev1" || msg.ProposalIDs[0] != "p1" {
		t.Fatalf("mutating cloned DiscussionMessage mutated original: %#v", msg)
	}

	if got := CloneThreadSummary(nil); got != nil {
		t.Fatalf("CloneThreadSummary(nil) = %#v, want nil", got)
	}
	summary := &ThreadSummary{
		OriginalClaim:        "claim",
		CompetingProposals:   []string{"p1"},
		KeyCounterarguments:  []string{"c1"},
		VerifiedEvidenceRefs: []string{"ev1"},
		UnresolvedQuestions:  []string{"q1"},
		GeneratedAt:          now,
	}
	clonedSummary := CloneThreadSummary(summary)
	if !reflect.DeepEqual(summary, clonedSummary) {
		t.Fatalf("cloned summary mismatch: got %#v, want %#v", clonedSummary, summary)
	}
	clonedSummary.CompetingProposals[0] = "p2"
	clonedSummary.KeyCounterarguments[0] = "c2"
	clonedSummary.VerifiedEvidenceRefs[0] = "ev2"
	clonedSummary.UnresolvedQuestions[0] = "q2"
	if summary.CompetingProposals[0] != "p1" ||
		summary.KeyCounterarguments[0] != "c1" ||
		summary.VerifiedEvidenceRefs[0] != "ev1" ||
		summary.UnresolvedQuestions[0] != "q1" {
		t.Fatalf("mutating cloned ThreadSummary mutated original: %#v", summary)
	}

	thread := DiscussionThread{
		ID:           "t1",
		AuditID:      "aud-1",
		Topic:        "topic",
		FindingIDs:   []string{"f1"},
		Participants: []string{"a", "b"},
		Status:       ThreadOpen,
		CurrentRound: 1,
		MaxRounds:    5,
		Messages:     []DiscussionMessage{msg},
		Summary:      summary,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	clonedThread := CloneDiscussionThread(thread)
	if !reflect.DeepEqual(thread, clonedThread) {
		t.Fatalf("cloned thread mismatch: got %#v, want %#v", clonedThread, thread)
	}
	clonedThread.FindingIDs[0] = "f2"
	clonedThread.Participants[0] = "z"
	clonedThread.Messages[0].EvidenceRefs[0] = "ev9"
	clonedThread.Summary.CompetingProposals[0] = "p9"
	if thread.FindingIDs[0] != "f1" ||
		thread.Participants[0] != "a" ||
		thread.Messages[0].EvidenceRefs[0] != "ev1" ||
		thread.Summary.CompetingProposals[0] != "p1" {
		t.Fatalf("mutating cloned DiscussionThread mutated original: %#v", thread)
	}

	prop := TechnicalProposal{
		ID:            "p1",
		ThreadID:      "t1",
		Author:        "primary",
		AuthorType:    "primary",
		Title:         "Proposal",
		Summary:       "Sum",
		AffectedFiles: []string{"a.go"},
		EvidenceRefs:  []string{"ev1"},
		Status:        "PROPOSED",
		Revision:      1,
		CreatedAt:     now,
	}
	clonedProp := CloneTechnicalProposal(prop)
	if !reflect.DeepEqual(prop, clonedProp) {
		t.Fatalf("cloned proposal mismatch: got %#v, want %#v", clonedProp, prop)
	}
	clonedProp.AffectedFiles[0] = "b.go"
	clonedProp.EvidenceRefs[0] = "ev2"
	if prop.AffectedFiles[0] != "a.go" || prop.EvidenceRefs[0] != "ev1" {
		t.Fatalf("mutating cloned TechnicalProposal mutated original: %#v", prop)
	}
}

func TestCloneCostLedgerSnapshot(t *testing.T) {
	orig := CostLedgerSnapshot{
		BudgetUSD:   10.0,
		SpentUSD:    1.5,
		ReservedUSD: 0.5,
		Entries: []CostEntry{
			{ReservationID: "r1", Provider: "openai", Model: "gpt", ReservedUSD: 0.5, Status: "reserved"},
		},
	}
	cloned := CloneCostLedgerSnapshot(orig)
	if !reflect.DeepEqual(orig, cloned) {
		t.Fatalf("cloned mismatch: got %#v, want %#v", cloned, orig)
	}
	cloned.Entries[0].Status = "settled"
	if orig.Entries[0].Status != "reserved" {
		t.Fatalf("mutating cloned CostLedgerSnapshot mutated original: %#v", orig)
	}

	if got := CloneCostLedgerSnapshot(CostLedgerSnapshot{}); got.Entries != nil {
		t.Fatalf("expected nil Entries to remain nil, got %#v", got.Entries)
	}
	empty := CloneCostLedgerSnapshot(CostLedgerSnapshot{Entries: []CostEntry{}})
	if empty.Entries == nil || len(empty.Entries) != 0 {
		t.Fatalf("expected empty Entries to remain non-nil empty, got %#v", empty.Entries)
	}
}
