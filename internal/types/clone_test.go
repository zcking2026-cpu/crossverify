package types

import (
	"encoding/json"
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
		FindingID:              "f1",
		EvidenceRefs:           []string{"ev1"},
		AffectedFiles:          []string{"a.go"},
		ReproductionSteps:      []string{"step1"},
		VerificationCheck:      &FindingValidationCheck{FindingID: "f1", ExpectedSubstring: "sub", ExpectedExitCode: intPtr(0)},
		ValidationState:        ValidationConfirmed,
		ValidationUpdatedAt:    now,
		ValidationSnapshotSHA:  "sha1",
		ClusterID:              "cl-1",
		RelatedFindingIDs:      []string{"f2"},
		ConflictWithFindingIDs: []string{"f3"},
		RelationKind:           RelationConflict,
		EpistemicTier:          EpistemicStronglySupported,
		Assumptions:            []string{"assume-1"},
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
	cloned.RelatedFindingIDs[0] = "f2-mut"
	cloned.ConflictWithFindingIDs[0] = "f3-mut"
	cloned.Assumptions[0] = "assume-mut"

	if orig.EvidenceRefs[0] != "ev1" ||
		orig.AffectedFiles[0] != "a.go" ||
		orig.ReproductionSteps[0] != "step1" ||
		*orig.VerificationCheck.ExpectedExitCode != 0 ||
		orig.VerificationCheck.ExpectedSubstring != "sub" ||
		orig.RelatedFindingIDs[0] != "f2" ||
		orig.ConflictWithFindingIDs[0] != "f3" ||
		orig.Assumptions[0] != "assume-1" {
		t.Fatalf("mutating cloned FindingEnrichment mutated original: %#v", orig)
	}

	nilFE := CloneFindingEnrichment(FindingEnrichment{FindingID: "nil"})
	if nilFE.RelatedFindingIDs != nil || nilFE.ConflictWithFindingIDs != nil || nilFE.Assumptions != nil {
		t.Fatalf("expected nil slices on FindingEnrichment to stay nil, got %#v", nilFE)
	}
	emptyFE := CloneFindingEnrichment(FindingEnrichment{
		FindingID:              "empty",
		RelatedFindingIDs:      []string{},
		ConflictWithFindingIDs: []string{},
		Assumptions:            []string{},
	})
	if emptyFE.RelatedFindingIDs == nil || len(emptyFE.RelatedFindingIDs) != 0 ||
		emptyFE.ConflictWithFindingIDs == nil || len(emptyFE.ConflictWithFindingIDs) != 0 ||
		emptyFE.Assumptions == nil || len(emptyFE.Assumptions) != 0 {
		t.Fatalf("expected empty slices on FindingEnrichment to stay non-nil empty, got %#v", emptyFE)
	}
}

func TestCloneAdvisoryFindingRelations(t *testing.T) {
	for _, kind := range []FindingRelationKind{RelationDuplicate, RelationRefinement, RelationConflict} {
		if !kind.IsValid() {
			t.Fatalf("FindingRelationKind %q expected valid", kind)
		}
	}
	for _, bad := range []FindingRelationKind{"", "unrelated", "DUPLICATE"} {
		if bad.IsValid() {
			t.Fatalf("FindingRelationKind %q unexpectedly valid", bad)
		}
	}

	if got := CloneAdvisoryFindingRelations(nil); got != nil {
		t.Fatalf("CloneAdvisoryFindingRelations(nil) = %#v, want nil", got)
	}
	empty := CloneAdvisoryFindingRelations([]AdvisoryFindingRelation{})
	if empty == nil || len(empty) != 0 {
		t.Fatalf("CloneAdvisoryFindingRelations(empty) = %#v, want non-nil empty", empty)
	}

	single := AdvisoryFindingRelation{
		ClusterID:    "cl-1",
		RelationKind: RelationRefinement,
		Location:     "internal/types/domain.go:290",
		Stage:        2,
		FindingIDs:   []string{"f1", "f2"},
		Models:       []string{"codex-gpt", "claude-opus"},
		Note:         "same root cause",
	}
	clonedSingle := CloneAdvisoryFindingRelation(single)
	if !reflect.DeepEqual(single, clonedSingle) {
		t.Fatalf("CloneAdvisoryFindingRelation mismatch: got %#v, want %#v", clonedSingle, single)
	}
	clonedSingle.FindingIDs[0] = "f-mut"
	clonedSingle.Models[0] = "m-mut"
	if single.FindingIDs[0] != "f1" || single.Models[0] != "codex-gpt" {
		t.Fatalf("mutating cloned AdvisoryFindingRelation mutated original: %#v", single)
	}

	nilInner := CloneAdvisoryFindingRelation(AdvisoryFindingRelation{ClusterID: "nil"})
	if nilInner.FindingIDs != nil || nilInner.Models != nil {
		t.Fatalf("expected nil inner slices to stay nil, got %#v", nilInner)
	}
	emptyInner := CloneAdvisoryFindingRelation(AdvisoryFindingRelation{
		ClusterID:  "empty",
		FindingIDs: []string{},
		Models:     []string{},
	})
	if emptyInner.FindingIDs == nil || len(emptyInner.FindingIDs) != 0 ||
		emptyInner.Models == nil || len(emptyInner.Models) != 0 {
		t.Fatalf("expected empty inner slices to stay non-nil empty, got %#v", emptyInner)
	}

	origSlice := []AdvisoryFindingRelation{single}
	clonedSlice := CloneAdvisoryFindingRelations(origSlice)
	if !reflect.DeepEqual(origSlice, clonedSlice) {
		t.Fatalf("CloneAdvisoryFindingRelations mismatch: got %#v, want %#v", clonedSlice, origSlice)
	}
	clonedSlice[0].FindingIDs[1] = "f2-mut"
	clonedSlice[0].Models[1] = "m2-mut"
	clonedSlice[0].Note = "mutated"
	if origSlice[0].FindingIDs[1] != "f2" || origSlice[0].Models[1] != "claude-opus" || origSlice[0].Note != "same root cause" {
		t.Fatalf("mutating cloned AdvisoryFindingRelations mutated original: %#v", origSlice)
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
		ID:                  "m1",
		ThreadID:            "t1",
		Sequence:            1,
		Round:               1,
		Author:              "primary",
		AuthorType:          "primary",
		Stance:              StanceClaim,
		Content:             "claim",
		EvidenceRefs:        []string{"ev1"},
		ProposalIDs:         []string{"p1"},
		NoveltyKeys:         []string{"nk1"},
		ResolvedConflictIDs: []string{"cf1"},
		CreatedAt:           now,
	}
	clonedMsg := CloneDiscussionMessage(msg)
	if !reflect.DeepEqual(msg, clonedMsg) {
		t.Fatalf("cloned msg mismatch: got %#v, want %#v", clonedMsg, msg)
	}
	clonedMsg.EvidenceRefs[0] = "ev2"
	clonedMsg.ProposalIDs[0] = "p2"
	clonedMsg.NoveltyKeys[0] = "nk2"
	clonedMsg.ResolvedConflictIDs[0] = "cf2"
	if msg.EvidenceRefs[0] != "ev1" ||
		msg.ProposalIDs[0] != "p1" ||
		msg.NoveltyKeys[0] != "nk1" ||
		msg.ResolvedConflictIDs[0] != "cf1" {
		t.Fatalf("mutating cloned DiscussionMessage mutated original: %#v", msg)
	}
	nilMsg := CloneDiscussionMessage(DiscussionMessage{ID: "nil"})
	if nilMsg.NoveltyKeys != nil || nilMsg.ResolvedConflictIDs != nil {
		t.Fatalf("expected nil slices on DiscussionMessage to stay nil, got %#v", nilMsg)
	}
	emptyMsg := CloneDiscussionMessage(DiscussionMessage{
		ID:                  "empty",
		NoveltyKeys:         []string{},
		ResolvedConflictIDs: []string{},
	})
	if emptyMsg.NoveltyKeys == nil || len(emptyMsg.NoveltyKeys) != 0 ||
		emptyMsg.ResolvedConflictIDs == nil || len(emptyMsg.ResolvedConflictIDs) != 0 {
		t.Fatalf("expected empty slices on DiscussionMessage to stay non-nil empty, got %#v", emptyMsg)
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
		ID:                    "t1",
		AuditID:               "aud-1",
		Topic:                 "topic",
		FindingIDs:            []string{"f1"},
		Participants:          []string{"a", "b"},
		Status:                ThreadOpen,
		CurrentRound:          1,
		MaxRounds:             5,
		SeenNoveltyKeys:       []string{"nk1"},
		ZeroNoveltyRounds:     1,
		OpenConflictIDs:       []string{"cf1"},
		StopReason:            "no_new_evidence",
		ReferencedDecisionIDs: []string{"dec-1"},
		Messages:              []DiscussionMessage{msg},
		Summary:               summary,
		CreatedAt:             now,
		UpdatedAt:             now,
	}
	clonedThread := CloneDiscussionThread(thread)
	if !reflect.DeepEqual(thread, clonedThread) {
		t.Fatalf("cloned thread mismatch: got %#v, want %#v", clonedThread, thread)
	}
	clonedThread.FindingIDs[0] = "f2"
	clonedThread.Participants[0] = "z"
	clonedThread.SeenNoveltyKeys[0] = "nk9"
	clonedThread.OpenConflictIDs[0] = "cf9"
	clonedThread.ReferencedDecisionIDs[0] = "dec-9"
	clonedThread.Messages[0].EvidenceRefs[0] = "ev9"
	clonedThread.Messages[0].NoveltyKeys[0] = "nk9"
	clonedThread.Messages[0].ResolvedConflictIDs[0] = "cf9"
	clonedThread.Summary.CompetingProposals[0] = "p9"
	if thread.FindingIDs[0] != "f1" ||
		thread.Participants[0] != "a" ||
		thread.SeenNoveltyKeys[0] != "nk1" ||
		thread.OpenConflictIDs[0] != "cf1" ||
		thread.ReferencedDecisionIDs[0] != "dec-1" ||
		thread.Messages[0].EvidenceRefs[0] != "ev1" ||
		thread.Messages[0].NoveltyKeys[0] != "nk1" ||
		thread.Messages[0].ResolvedConflictIDs[0] != "cf1" ||
		thread.Summary.CompetingProposals[0] != "p1" {
		t.Fatalf("mutating cloned DiscussionThread mutated original: %#v", thread)
	}
	nilThread := CloneDiscussionThread(DiscussionThread{ID: "nil"})
	if nilThread.SeenNoveltyKeys != nil || nilThread.OpenConflictIDs != nil || nilThread.ReferencedDecisionIDs != nil {
		t.Fatalf("expected nil slices on DiscussionThread to stay nil, got %#v", nilThread)
	}
	emptyThread := CloneDiscussionThread(DiscussionThread{
		ID:                    "empty",
		SeenNoveltyKeys:       []string{},
		OpenConflictIDs:       []string{},
		ReferencedDecisionIDs: []string{},
	})
	if emptyThread.SeenNoveltyKeys == nil || len(emptyThread.SeenNoveltyKeys) != 0 ||
		emptyThread.OpenConflictIDs == nil || len(emptyThread.OpenConflictIDs) != 0 ||
		emptyThread.ReferencedDecisionIDs == nil || len(emptyThread.ReferencedDecisionIDs) != 0 {
		t.Fatalf("expected empty slices on DiscussionThread to stay non-nil empty, got %#v", emptyThread)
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

func TestCloneEffectiveWorkflowPlan(t *testing.T) {
	orig := EffectiveWorkflowPlan{
		PlanVersion:              CurrentWorkflowPlanVersion,
		TaskType:                 TaskFeatureImplementation,
		Depth:                    WorkflowDepthDeep,
		AuditType:                AuditCodeDelivery,
		UnderstandingDepth:       "deep",
		EnableDiscovery:          true,
		EnableImpactAnalysis:     true,
		RecommendedRoles:         []string{"architect", "security"},
		SuggestedMaxDebateRounds: 3,
		UseKnowledgeGraph:        true,
		EffectiveAutonomyMode:    "supervised",
		Rationale:                "full check",
	}
	cloned := CloneEffectiveWorkflowPlan(orig)
	if !reflect.DeepEqual(orig, cloned) {
		t.Fatalf("cloned mismatch: got %#v, want %#v", cloned, orig)
	}
	cloned.RecommendedRoles[0] = "mutated"
	if orig.RecommendedRoles[0] != "architect" {
		t.Fatalf("mutating cloned EffectiveWorkflowPlan mutated original: %#v", orig)
	}

	if got := CloneEffectiveWorkflowPlan(EffectiveWorkflowPlan{}); got.RecommendedRoles != nil {
		t.Fatalf("expected nil RecommendedRoles to remain nil, got %#v", got.RecommendedRoles)
	}
	empty := CloneEffectiveWorkflowPlan(EffectiveWorkflowPlan{RecommendedRoles: []string{}})
	if empty.RecommendedRoles == nil || len(empty.RecommendedRoles) != 0 {
		t.Fatalf("expected empty RecommendedRoles to remain non-nil empty, got %#v", empty.RecommendedRoles)
	}
}

func TestCloneKnowledgeNodeEdgeAndGraph(t *testing.T) {
	now := time.Unix(1700000600, 0).UTC()
	node := KnowledgeNode{
		ID:          "node-1",
		Kind:        NodeFunction,
		Name:        "Handle",
		Module:      "internal/intel",
		Path:        "internal/intel/graph.go",
		Line:        42,
		Signature:   "func Handle() error",
		Exported:    true,
		Summary:     "handles requests",
		SourcePaths: []string{"internal/intel/graph.go"},
		Stale:       false,
		Metadata:    map[string]string{"owner": "core"},
	}
	clonedNode := CloneKnowledgeNode(node)
	if !reflect.DeepEqual(node, clonedNode) {
		t.Fatalf("cloned node mismatch: got %#v, want %#v", clonedNode, node)
	}
	clonedNode.SourcePaths[0] = "other.go"
	clonedNode.Metadata["owner"] = "mutated"
	clonedNode.Metadata["extra"] = "added"
	if node.SourcePaths[0] != "internal/intel/graph.go" || node.Metadata["owner"] != "core" || len(node.Metadata) != 1 {
		t.Fatalf("mutating cloned KnowledgeNode mutated original: %#v", node)
	}

	edge := KnowledgeEdge{
		ID:          "edge-1",
		Kind:        EdgeCalls,
		FromID:      "node-1",
		ToID:        "node-2",
		SourcePaths: []string{"internal/intel/graph.go"},
		Confidence:  0.95,
		Tombstoned:  false,
		Metadata:    map[string]string{"callsite": "45"},
	}
	clonedEdge := CloneKnowledgeEdge(edge)
	if !reflect.DeepEqual(edge, clonedEdge) {
		t.Fatalf("cloned edge mismatch: got %#v, want %#v", clonedEdge, edge)
	}
	clonedEdge.SourcePaths[0] = "changed.go"
	clonedEdge.Metadata["callsite"] = "99"
	clonedEdge.Metadata["new"] = "x"
	if edge.SourcePaths[0] != "internal/intel/graph.go" || edge.Metadata["callsite"] != "45" || len(edge.Metadata) != 1 {
		t.Fatalf("mutating cloned KnowledgeEdge mutated original: %#v", edge)
	}

	graph := ProjectKnowledgeGraph{
		WorkspaceHash:            "ws-hash",
		WorkspacePath:            "/repo",
		Generation:               5,
		DenyPolicyDigest:         "deny-sha",
		Complete:                 true,
		HintOnly:                 false,
		AuthoritativeEnumeration: true,
		SourceSnapshotDigest:     "snap-sha",
		Files: map[string]KnowledgeFileState{
			"internal/intel/graph.go": {
				Path:                  "internal/intel/graph.go",
				Language:              "go",
				ExtractorKind:         "go_ast",
				Size:                  1024,
				ModTimeUnixNano:       1700000600000000000,
				ContentSHA256:         "file-sha",
				ContentDigestVerified: true,
				IndexedAt:             now,
			},
		},
		Nodes: map[string]KnowledgeNode{
			"node-1": node,
		},
		Edges:             []KnowledgeEdge{edge},
		PurgedDeniedCount: 2,
		Warnings:          []string{"warn-1"},
		SyncedAt:          now,
	}
	clonedGraph := CloneProjectKnowledgeGraph(graph)
	if !reflect.DeepEqual(graph, clonedGraph) {
		t.Fatalf("cloned graph mismatch: got %#v, want %#v", clonedGraph, graph)
	}
	clonedGraph.Files["new.go"] = KnowledgeFileState{Path: "new.go"}
	fState := clonedGraph.Files["internal/intel/graph.go"]
	fState.Stale = true
	clonedGraph.Files["internal/intel/graph.go"] = fState
	clonedGraph.Nodes["node-1"].SourcePaths[0] = "mutated.go"
	clonedGraph.Nodes["node-1"].Metadata["owner"] = "mutated-graph"
	clonedGraph.Nodes["node-2"] = KnowledgeNode{ID: "node-2"}
	clonedGraph.Edges[0].SourcePaths[0] = "mutated-edge.go"
	clonedGraph.Edges[0].Metadata["callsite"] = "999"
	clonedGraph.Warnings[0] = "warn-mutated"

	if len(graph.Files) != 1 || graph.Files["internal/intel/graph.go"].Stale ||
		len(graph.Nodes) != 1 || graph.Nodes["node-1"].SourcePaths[0] != "internal/intel/graph.go" ||
		graph.Nodes["node-1"].Metadata["owner"] != "core" ||
		graph.Edges[0].SourcePaths[0] != "internal/intel/graph.go" ||
		graph.Edges[0].Metadata["callsite"] != "45" ||
		graph.Warnings[0] != "warn-1" {
		t.Fatalf("mutating cloned ProjectKnowledgeGraph mutated original: %#v", graph)
	}

	nilGraph := CloneProjectKnowledgeGraph(ProjectKnowledgeGraph{WorkspaceHash: "nil"})
	if nilGraph.Files != nil || nilGraph.Nodes != nil || nilGraph.Edges != nil || nilGraph.Warnings != nil {
		t.Fatalf("expected nil collections to stay nil, got %#v", nilGraph)
	}
	emptyGraph := CloneProjectKnowledgeGraph(ProjectKnowledgeGraph{
		WorkspaceHash: "empty",
		Files:         map[string]KnowledgeFileState{},
		Nodes:         map[string]KnowledgeNode{},
		Edges:         []KnowledgeEdge{},
		Warnings:      []string{},
	})
	if emptyGraph.Files == nil || emptyGraph.Nodes == nil || emptyGraph.Edges == nil || emptyGraph.Warnings == nil {
		t.Fatalf("expected non-nil empty collections to stay non-nil, got %#v", emptyGraph)
	}
}

func TestCloneCrossSessionRefAndGraphQueryResult(t *testing.T) {
	now := time.Unix(1700000700, 0).UTC()
	ref := CrossSessionRef{
		Kind:            "finding",
		SourceAuditID:   "aud-1",
		CanonicalID:     "fnd-1",
		RecordDigest:    "dig-1",
		DigestKind:      "projection_reference_digest",
		ProjectionBasis: "r1:snap1",
		StatusOrOutcome: "OPEN",
		Severity:        "HIGH",
		SafePaths:       []string{"internal/types/intel.go"},
		RecordedAt:      now,
	}
	clonedRef := CloneCrossSessionRef(ref)
	if !reflect.DeepEqual(ref, clonedRef) {
		t.Fatalf("cloned ref mismatch: got %#v, want %#v", clonedRef, ref)
	}
	clonedRef.ProjectionBasis = "mut-basis"
	clonedRef.SafePaths[0] = "other.go"
	if ref.ProjectionBasis != "r1:snap1" || ref.SafePaths[0] != "internal/types/intel.go" {
		t.Fatalf("mutating cloned CrossSessionRef mutated original: %#v", ref)
	}

	res := GraphQueryResult{
		Kind:        QueryBlastRadius,
		Target:      "internal/types",
		TargetPaths: []string{"internal/types/intel.go"},
		Nodes: []KnowledgeNode{
			{ID: "n1", Kind: NodeFile, Name: "intel.go", SourcePaths: []string{"a.go"}, Metadata: map[string]string{"k": "v"}},
		},
		Edges: []KnowledgeEdge{
			{ID: "e1", Kind: EdgeImports, FromID: "n1", ToID: "n2", SourcePaths: []string{"b.go"}, Metadata: map[string]string{"m": "1"}},
		},
		CrossSessionRefs: []CrossSessionRef{ref},
		ClosureVerified:  true,
		InventoryDrifted: false,
		StalePaths:       []string{"stale.go"},
		EpistemicTier:    EpistemicConfirmed,
		Warnings:         []string{"w1"},
	}
	clonedRes := CloneGraphQueryResult(res)
	if !reflect.DeepEqual(res, clonedRes) {
		t.Fatalf("cloned query result mismatch: got %#v, want %#v", clonedRes, res)
	}
	clonedRes.TargetPaths[0] = "mut.go"
	clonedRes.Nodes[0].SourcePaths[0] = "mut-n.go"
	clonedRes.Nodes[0].Metadata["k"] = "mut-v"
	clonedRes.Edges[0].SourcePaths[0] = "mut-e.go"
	clonedRes.Edges[0].Metadata["m"] = "mut-1"
	clonedRes.CrossSessionRefs[0].SafePaths[0] = "mut-ref.go"
	clonedRes.StalePaths[0] = "mut-stale.go"
	clonedRes.Warnings[0] = "mut-w"

	if res.TargetPaths[0] != "internal/types/intel.go" ||
		res.Nodes[0].SourcePaths[0] != "a.go" ||
		res.Nodes[0].Metadata["k"] != "v" ||
		res.Edges[0].SourcePaths[0] != "b.go" ||
		res.Edges[0].Metadata["m"] != "1" ||
		res.CrossSessionRefs[0].SafePaths[0] != "internal/types/intel.go" ||
		res.StalePaths[0] != "stale.go" ||
		res.Warnings[0] != "w1" {
		t.Fatalf("mutating cloned GraphQueryResult mutated original: %#v", res)
	}

	nilRes := CloneGraphQueryResult(GraphQueryResult{Kind: QueryBlastRadius})
	if nilRes.Nodes != nil || nilRes.Edges != nil || nilRes.CrossSessionRefs != nil {
		t.Fatalf("expected nil slices to stay nil, got %#v", nilRes)
	}
	emptyRes := CloneGraphQueryResult(GraphQueryResult{
		Kind:             QueryBlastRadius,
		Nodes:            []KnowledgeNode{},
		Edges:            []KnowledgeEdge{},
		CrossSessionRefs: []CrossSessionRef{},
	})
	if emptyRes.Nodes == nil || emptyRes.Edges == nil || emptyRes.CrossSessionRefs == nil {
		t.Fatalf("expected empty slices to stay non-nil, got %#v", emptyRes)
	}
}

func TestCloneUnderstandingClaimAndProjectUnderstanding(t *testing.T) {
	now := time.Unix(1700000800, 0).UTC()
	makeClaim := func(id string) UnderstandingClaim {
		return UnderstandingClaim{
			ID:            id,
			Statement:     "stmt-" + id,
			EpistemicTier: EpistemicConfirmed,
			SourceKind:    "ast_code",
			EvidenceRefs:  []string{"ev-" + id},
		}
	}

	claim := makeClaim("c1")
	clonedClaim := CloneUnderstandingClaim(claim)
	if !reflect.DeepEqual(claim, clonedClaim) {
		t.Fatalf("cloned claim mismatch: got %#v, want %#v", clonedClaim, claim)
	}
	clonedClaim.EvidenceRefs[0] = "mutated"
	if claim.EvidenceRefs[0] != "ev-c1" {
		t.Fatalf("mutating cloned UnderstandingClaim mutated original: %#v", claim)
	}

	orig := ProjectUnderstanding{
		WorkspaceHash:          "ws-1",
		PurposeSummary:         "cross-model verifier",
		ConfirmedFacts:         []UnderstandingClaim{makeClaim("cf")},
		DocumentedRequirements: []UnderstandingClaim{makeClaim("dr")},
		InferredRequirements:   []UnderstandingClaim{makeClaim("ir")},
		UnverifiedAssumptions:  []UnderstandingClaim{makeClaim("ua")},
		KnownGaps:              []UnderstandingClaim{makeClaim("kg")},
		Modules: []ModuleSummary{
			{
				Module:          "internal/types",
				Language:        "go",
				FileCount:       5,
				TestFileCount:   3,
				ExportedSymbols: 40,
				Imports:         []string{"time"},
				SourcePaths:     []string{"internal/types/intel.go"},
			},
		},
		Entrypoints: []string{"cmd/crossverify/main.go"},
		APIs: []KnowledgeNode{
			{ID: "api-1", Kind: NodeAPI, Name: "verify_start", SourcePaths: []string{"a.go"}, Metadata: map[string]string{"k": "1"}},
		},
		DataModels: []KnowledgeNode{
			{ID: "dm-1", Kind: NodeDataModel, Name: "Session", SourcePaths: []string{"b.go"}, Metadata: map[string]string{"k": "2"}},
		},
		TestingProfile: TestingProfile{
			TotalTestFiles:     10,
			TotalTestFunctions: 55,
			TestedModules:      []string{"internal/types"},
			UntestedModules:    []string{"cmd/crossverify"},
			EpistemicTier:      EpistemicConfirmed,
		},
		HistoricalDecisions: []CrossSessionRef{
			{Kind: "decision", SourceAuditID: "aud-1", CanonicalID: "dec-1", SafePaths: []string{"a.go"}, RecordedAt: now},
		},
		ClosureVerified:  true,
		InventoryDrifted: false,
		StalePaths:       []string{"s.go"},
		Warnings:         []string{"w1"},
		GeneratedAt:      now,
	}

	cloned := CloneProjectUnderstanding(orig)
	if !reflect.DeepEqual(orig, cloned) {
		t.Fatalf("cloned understanding mismatch: got %#v, want %#v", cloned, orig)
	}

	cloned.ConfirmedFacts[0].EvidenceRefs[0] = "m1"
	cloned.DocumentedRequirements[0].EvidenceRefs[0] = "m2"
	cloned.InferredRequirements[0].EvidenceRefs[0] = "m3"
	cloned.UnverifiedAssumptions[0].EvidenceRefs[0] = "m4"
	cloned.KnownGaps[0].EvidenceRefs[0] = "m5"
	cloned.Modules[0].Imports[0] = "mut-imp"
	cloned.Modules[0].SourcePaths[0] = "mut-src"
	cloned.Entrypoints[0] = "mut-entry"
	cloned.APIs[0].SourcePaths[0] = "mut-api"
	cloned.APIs[0].Metadata["k"] = "mut-1"
	cloned.DataModels[0].SourcePaths[0] = "mut-dm"
	cloned.DataModels[0].Metadata["k"] = "mut-2"
	cloned.TestingProfile.TestedModules[0] = "mut-tested"
	cloned.TestingProfile.UntestedModules[0] = "mut-untested"
	cloned.HistoricalDecisions[0].SafePaths[0] = "mut-dec"
	cloned.StalePaths[0] = "mut-stale"
	cloned.Warnings[0] = "mut-warn"

	if orig.ConfirmedFacts[0].EvidenceRefs[0] != "ev-cf" ||
		orig.DocumentedRequirements[0].EvidenceRefs[0] != "ev-dr" ||
		orig.InferredRequirements[0].EvidenceRefs[0] != "ev-ir" ||
		orig.UnverifiedAssumptions[0].EvidenceRefs[0] != "ev-ua" ||
		orig.KnownGaps[0].EvidenceRefs[0] != "ev-kg" ||
		orig.Modules[0].Imports[0] != "time" ||
		orig.Modules[0].SourcePaths[0] != "internal/types/intel.go" ||
		orig.Entrypoints[0] != "cmd/crossverify/main.go" ||
		orig.APIs[0].SourcePaths[0] != "a.go" ||
		orig.APIs[0].Metadata["k"] != "1" ||
		orig.DataModels[0].SourcePaths[0] != "b.go" ||
		orig.DataModels[0].Metadata["k"] != "2" ||
		orig.TestingProfile.TestedModules[0] != "internal/types" ||
		orig.TestingProfile.UntestedModules[0] != "cmd/crossverify" ||
		orig.HistoricalDecisions[0].SafePaths[0] != "a.go" ||
		orig.StalePaths[0] != "s.go" ||
		orig.Warnings[0] != "w1" {
		t.Fatalf("mutating cloned ProjectUnderstanding mutated original: %#v", orig)
	}

	nilPU := CloneProjectUnderstanding(ProjectUnderstanding{WorkspaceHash: "nil"})
	if nilPU.ConfirmedFacts != nil || nilPU.Modules != nil || nilPU.APIs != nil || nilPU.HistoricalDecisions != nil {
		t.Fatalf("expected nil slices to remain nil, got %#v", nilPU)
	}
	emptyPU := CloneProjectUnderstanding(ProjectUnderstanding{
		WorkspaceHash:       "empty",
		ConfirmedFacts:      []UnderstandingClaim{},
		Modules:             []ModuleSummary{},
		APIs:                []KnowledgeNode{},
		HistoricalDecisions: []CrossSessionRef{},
	})
	if emptyPU.ConfirmedFacts == nil || emptyPU.Modules == nil || emptyPU.APIs == nil || emptyPU.HistoricalDecisions == nil {
		t.Fatalf("expected empty slices to remain non-nil, got %#v", emptyPU)
	}
}

func TestCloneDiscoveryOpportunity(t *testing.T) {
	orig := DiscoveryOpportunity{
		ID:                      "opp-1",
		Title:                   "Add incremental cache",
		Perspective:             PerspectivePerformance,
		EvolutionCategory:       RiskPerformanceBottlenecks,
		EpistemicTier:           EpistemicStronglySupported,
		WhatIsMissing:           "file digest cache",
		WhyItMatters:            "reduces scan latency",
		AffectedWorkflow:        "graph sync",
		EvidenceRefs:            []string{"internal/intel/graph.go:10"},
		ConsequenceIfUnresolved: "slow startup",
		RecommendedSolution:     "cache file hashes",
		EstimatedCost:           "low",
		ExpectedBenefit:         "high",
		Assumptions:             []string{"mtime changes on write"},
		UserValue:               4,
		EngineeringImpact:       5,
		ImplementationCost:      2,
		TechnicalRisk:           1,
		Confidence:              0.85,
		PriorityScore:           8.2,
	}
	cloned := CloneDiscoveryOpportunity(orig)
	if !reflect.DeepEqual(orig, cloned) {
		t.Fatalf("cloned opportunity mismatch: got %#v, want %#v", cloned, orig)
	}
	cloned.EvidenceRefs[0] = "mut-ev"
	cloned.Assumptions[0] = "mut-assump"
	if orig.EvidenceRefs[0] != "internal/intel/graph.go:10" || orig.Assumptions[0] != "mtime changes on write" {
		t.Fatalf("mutating cloned DiscoveryOpportunity mutated original: %#v", orig)
	}
}

func TestCloneImpactDimensionDetailAndSystemImpactReport(t *testing.T) {
	now := time.Unix(1700000900, 0).UTC()
	makeDim := func(name string) ImpactDimensionDetail {
		return ImpactDimensionDetail{
			Dimension:     name,
			Severity:      "medium",
			EpistemicTier: EpistemicConfirmed,
			Summary:       "summary-" + name,
			AffectedItems: []string{"item-" + name},
			EvidenceRefs:  []string{"ev-" + name},
		}
	}

	dim := makeDim("related_modules")
	clonedDim := CloneImpactDimensionDetail(dim)
	if !reflect.DeepEqual(dim, clonedDim) {
		t.Fatalf("cloned dimension mismatch: got %#v, want %#v", clonedDim, dim)
	}
	clonedDim.AffectedItems[0] = "mut-item"
	clonedDim.EvidenceRefs[0] = "mut-ev"
	if dim.AffectedItems[0] != "item-related_modules" || dim.EvidenceRefs[0] != "ev-related_modules" {
		t.Fatalf("mutating cloned ImpactDimensionDetail mutated original: %#v", dim)
	}

	orig := SystemImpactReport{
		WorkspaceHash:         "ws-hash",
		TargetPaths:           []string{"internal/types/intel.go"},
		ProposedChange:        "add intel types",
		RelatedModules:        makeDim("related_modules"),
		PublicInterfaces:      makeDim("public_interfaces"),
		ExistingBehavior:      makeDim("existing_behavior"),
		DataStructures:        makeDim("data_structures"),
		Dependencies:          makeDim("dependencies"),
		AffectedTests:         makeDim("affected_tests"),
		Performance:           makeDim("performance"),
		UserExperience:        makeDim("user_experience"),
		BackwardCompatibility: makeDim("backward_compatibility"),
		RequirementConflicts: []RequirementConflict{
			{
				ID:            "rc-1",
				Summary:       "conflict",
				SourceKind:    "decision",
				ReferenceID:   "dec-1",
				EvidenceRefs:  []string{"ev-rc1"},
				EpistemicTier: EpistemicStronglySupported,
			},
		},
		SimplificationOpportunities: []SimplificationOpportunity{
			{
				ID:              "simp-1",
				Summary:         "consolidate helper",
				AffectedPaths:   []string{"a.go"},
				ExpectedBenefit: "less duplication",
				EpistemicTier:   EpistemicInferred,
			},
		},
		CrossSessionRefs: []CrossSessionRef{
			{Kind: "finding", SourceAuditID: "aud-2", CanonicalID: "f-1", SafePaths: []string{"b.go"}, RecordedAt: now},
		},
		ClosureVerified:  true,
		InventoryDrifted: false,
		StalePaths:       []string{"stale.go"},
		Warnings:         []string{"warn-1"},
		GeneratedAt:      now,
	}

	cloned := CloneSystemImpactReport(orig)
	if !reflect.DeepEqual(orig, cloned) {
		t.Fatalf("cloned impact report mismatch: got %#v, want %#v", cloned, orig)
	}

	cloned.TargetPaths[0] = "mut-target"
	dims := []*ImpactDimensionDetail{
		&cloned.RelatedModules,
		&cloned.PublicInterfaces,
		&cloned.ExistingBehavior,
		&cloned.DataStructures,
		&cloned.Dependencies,
		&cloned.AffectedTests,
		&cloned.Performance,
		&cloned.UserExperience,
		&cloned.BackwardCompatibility,
	}
	for _, d := range dims {
		d.AffectedItems[0] = "mut-item"
		d.EvidenceRefs[0] = "mut-ev"
	}
	cloned.RequirementConflicts[0].EvidenceRefs[0] = "mut-rc"
	cloned.SimplificationOpportunities[0].AffectedPaths[0] = "mut-simp"
	cloned.CrossSessionRefs[0].SafePaths[0] = "mut-ref"
	cloned.StalePaths[0] = "mut-stale"
	cloned.Warnings[0] = "mut-warn"

	origDims := []struct {
		name string
		val  ImpactDimensionDetail
	}{
		{"related_modules", orig.RelatedModules},
		{"public_interfaces", orig.PublicInterfaces},
		{"existing_behavior", orig.ExistingBehavior},
		{"data_structures", orig.DataStructures},
		{"dependencies", orig.Dependencies},
		{"affected_tests", orig.AffectedTests},
		{"performance", orig.Performance},
		{"user_experience", orig.UserExperience},
		{"backward_compatibility", orig.BackwardCompatibility},
	}
	for _, d := range origDims {
		if d.val.AffectedItems[0] != "item-"+d.name || d.val.EvidenceRefs[0] != "ev-"+d.name {
			t.Fatalf("mutating cloned %s mutated original: %#v", d.name, d.val)
		}
	}
	if orig.TargetPaths[0] != "internal/types/intel.go" ||
		orig.RequirementConflicts[0].EvidenceRefs[0] != "ev-rc1" ||
		orig.SimplificationOpportunities[0].AffectedPaths[0] != "a.go" ||
		orig.CrossSessionRefs[0].SafePaths[0] != "b.go" ||
		orig.StalePaths[0] != "stale.go" ||
		orig.Warnings[0] != "warn-1" {
		t.Fatalf("mutating cloned SystemImpactReport mutated original: %#v", orig)
	}

	nilRep := CloneSystemImpactReport(SystemImpactReport{WorkspaceHash: "nil"})
	if nilRep.RequirementConflicts != nil || nilRep.SimplificationOpportunities != nil || nilRep.CrossSessionRefs != nil {
		t.Fatalf("expected nil slices to remain nil, got %#v", nilRep)
	}
	emptyRep := CloneSystemImpactReport(SystemImpactReport{
		WorkspaceHash:               "empty",
		RequirementConflicts:        []RequirementConflict{},
		SimplificationOpportunities: []SimplificationOpportunity{},
		CrossSessionRefs:            []CrossSessionRef{},
	})
	if emptyRep.RequirementConflicts == nil || emptyRep.SimplificationOpportunities == nil || emptyRep.CrossSessionRefs == nil {
		t.Fatalf("expected empty slices to remain non-nil, got %#v", emptyRep)
	}
}

func TestIntelEnumsAndJSONRoundTrip(t *testing.T) {
	if got := len(AllTaskTypes()); got != 12 {
		t.Fatalf("AllTaskTypes() len = %d, want 12", got)
	}
	for _, v := range AllTaskTypes() {
		if !v.IsValid() {
			t.Fatalf("TaskType %q expected valid", v)
		}
	}
	if TaskType("UNKNOWN").IsValid() {
		t.Fatalf("unknown TaskType unexpectedly valid")
	}

	if got := len(AllWorkflowDepths()); got != 3 {
		t.Fatalf("AllWorkflowDepths() len = %d, want 3", got)
	}
	for _, v := range AllWorkflowDepths() {
		if !v.IsValid() {
			t.Fatalf("WorkflowDepth %q expected valid", v)
		}
	}
	if WorkflowDepth("invalid").IsValid() {
		t.Fatalf("invalid WorkflowDepth unexpectedly valid")
	}

	if got := len(AllEpistemicTiers()); got != 4 {
		t.Fatalf("AllEpistemicTiers() len = %d, want 4", got)
	}
	for _, v := range AllEpistemicTiers() {
		if !v.IsValid() {
			t.Fatalf("EpistemicTier %q expected valid", v)
		}
	}
	if EpistemicTier("GUESS").IsValid() {
		t.Fatalf("invalid EpistemicTier unexpectedly valid")
	}

	if got := len(AllGraphNodeKinds()); got != 14 {
		t.Fatalf("AllGraphNodeKinds() len = %d, want 14", got)
	}
	for _, v := range AllGraphNodeKinds() {
		if !v.IsValid() {
			t.Fatalf("GraphNodeKind %q expected valid", v)
		}
	}
	if GraphNodeKind("unknown").IsValid() {
		t.Fatalf("invalid GraphNodeKind unexpectedly valid")
	}

	if got := len(AllGraphEdgeKinds()); got != 13 {
		t.Fatalf("AllGraphEdgeKinds() len = %d, want 13", got)
	}
	for _, v := range AllGraphEdgeKinds() {
		if !v.IsValid() {
			t.Fatalf("GraphEdgeKind %q expected valid", v)
		}
	}
	if GraphEdgeKind("unknown").IsValid() {
		t.Fatalf("invalid GraphEdgeKind unexpectedly valid")
	}

	if got := len(AllGraphQueryKinds()); got != 7 {
		t.Fatalf("AllGraphQueryKinds() len = %d, want 7", got)
	}
	for _, v := range AllGraphQueryKinds() {
		if !v.IsValid() {
			t.Fatalf("GraphQueryKind %q expected valid", v)
		}
	}
	if GraphQueryKind("unknown").IsValid() {
		t.Fatalf("invalid GraphQueryKind unexpectedly valid")
	}

	if got := len(AllDiscoveryPerspectives()); got != 10 {
		t.Fatalf("AllDiscoveryPerspectives() len = %d, want 10", got)
	}
	for _, v := range AllDiscoveryPerspectives() {
		if !v.IsValid() {
			t.Fatalf("DiscoveryPerspective %q expected valid", v)
		}
	}
	if DiscoveryPerspective("unknown").IsValid() {
		t.Fatalf("invalid DiscoveryPerspective unexpectedly valid")
	}

	if got := len(AllEvolutionRiskCategories()); got != 11 {
		t.Fatalf("AllEvolutionRiskCategories() len = %d, want 11", got)
	}
	for _, v := range AllEvolutionRiskCategories() {
		if !v.IsValid() {
			t.Fatalf("EvolutionRiskCategory %q expected valid", v)
		}
	}
	if EvolutionRiskCategory("unknown").IsValid() {
		t.Fatalf("invalid EvolutionRiskCategory unexpectedly valid")
	}

	now := time.Unix(1700001000, 0).UTC()
	summary := KnowledgeGraphSummary{
		WorkspaceHash:            "ws",
		Generation:               2,
		DenyPolicyDigest:         "deny",
		Complete:                 true,
		AuthoritativeEnumeration: true,
		FileCount:                12,
		NodeCount:                48,
		EdgeCount:                90,
		StaleNodeCount:           1,
		PurgedDeniedCount:        3,
		SyncedAt:                 now,
	}
	raw, err := json.Marshal(summary)
	if err != nil {
		t.Fatalf("marshal KnowledgeGraphSummary: %v", err)
	}
	var decoded KnowledgeGraphSummary
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal KnowledgeGraphSummary: %v", err)
	}
	if !reflect.DeepEqual(summary, decoded) {
		t.Fatalf("KnowledgeGraphSummary round-trip mismatch: got %#v, want %#v", decoded, summary)
	}
}

func TestPhase3AdditiveJSONOmitEmptyAndRoundTrip(t *testing.T) {
	checkOmitted := func(t *testing.T, label string, v any, forbiddenKeys []string) {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("%s: marshal: %v", label, err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("%s: unmarshal map: %v", label, err)
		}
		for _, k := range forbiddenKeys {
			if _, exists := m[k]; exists {
				t.Fatalf("%s: zero field %q should be omitted, raw=%s", label, k, string(raw))
			}
		}
	}

	checkOmitted(t, "SynthesizedReport", SynthesizedReport{
		AggregateVerdict:    VerdictPass,
		PerModelVerdicts:    map[string]Verdict{},
		PerModelResults:     map[string]*RoundResult{},
		ConsensusIssues:     []CorrelationGroup{},
		SingleModelCatches:  []SingleModelCatch{},
		DirectDisagreements: []Disagreement{},
	}, []string{"advisory_links"})

	checkOmitted(t, "FindingEnrichment", FindingEnrichment{
		FindingID:       "f1",
		ValidationState: ValidationPending,
	}, []string{"cluster_id", "related_finding_ids", "conflict_with_finding_ids", "relation_kind", "epistemic_tier", "assumptions"})

	checkOmitted(t, "DiscussionMessage", DiscussionMessage{
		ID:         "m1",
		ThreadID:   "t1",
		Sequence:   1,
		Round:      1,
		Author:     "a",
		AuthorType: "primary",
		Stance:     StanceClaim,
		Content:    "c",
	}, []string{"novelty_keys", "resolved_conflict_ids"})

	checkOmitted(t, "DiscussionThread", DiscussionThread{
		ID:           "t1",
		AuditID:      "a1",
		Topic:        "topic",
		Status:       ThreadOpen,
		CurrentRound: 1,
		MaxRounds:    3,
	}, []string{"seen_novelty_keys", "zero_novelty_rounds", "open_conflict_ids", "stop_reason", "referenced_decision_ids"})

	report := SynthesizedReport{
		AggregateVerdict:    VerdictFail,
		PerModelVerdicts:    map[string]Verdict{"m1": VerdictFail},
		PerModelResults:     map[string]*RoundResult{},
		ConsensusIssues:     []CorrelationGroup{},
		SingleModelCatches:  []SingleModelCatch{},
		DirectDisagreements: []Disagreement{},
		AdvisoryLinks: []AdvisoryFindingRelation{{
			ClusterID:    "cl-1",
			RelationKind: RelationDuplicate,
			Location:     "a.go:10",
			Stage:        2,
			FindingIDs:   []string{"f1", "f2"},
			Models:       []string{"m1", "m2"},
			Note:         "duplicate claim",
		}},
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal SynthesizedReport: %v", err)
	}
	var decoded SynthesizedReport
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal SynthesizedReport: %v", err)
	}
	if !reflect.DeepEqual(report, decoded) {
		t.Fatalf("SynthesizedReport round-trip mismatch: got %#v, want %#v", decoded, report)
	}
}

func TestPhase4TaskExecutionEnums(t *testing.T) {
	statuses := AllTaskExecutionStatuses()
	if len(statuses) != 13 {
		t.Fatalf("AllTaskExecutionStatuses() len = %d, want 13", len(statuses))
	}
	seen := make(map[TaskExecutionStatus]bool, len(statuses))
	for _, s := range statuses {
		if !s.IsValid() {
			t.Fatalf("TaskExecutionStatus %q expected valid", s)
		}
		if seen[s] {
			t.Fatalf("duplicate TaskExecutionStatus %q in AllTaskExecutionStatuses()", s)
		}
		seen[s] = true
	}
	for _, bad := range []TaskExecutionStatus{"", "planned", "UNKNOWN"} {
		if bad.IsValid() {
			t.Fatalf("TaskExecutionStatus %q unexpectedly valid", bad)
		}
	}

	for _, s := range []PromotionIntentStatus{
		PromotionIntentPromoting,
		PromotionIntentCommitted,
		PromotionIntentInterrupted,
		PromotionIntentRolledBack,
		PromotionIntentRollbackConflict,
	} {
		if !s.IsValid() {
			t.Fatalf("PromotionIntentStatus %q expected valid", s)
		}
	}
	for _, bad := range []PromotionIntentStatus{"", "promoting", "UNKNOWN"} {
		if bad.IsValid() {
			t.Fatalf("PromotionIntentStatus %q unexpectedly valid", bad)
		}
	}

	for _, s := range []WorkspaceExecutionLeaseStatus{WorkspaceLeaseActive, WorkspaceLeaseQuarantined} {
		if !s.IsValid() {
			t.Fatalf("WorkspaceExecutionLeaseStatus %q expected valid", s)
		}
	}
	for _, bad := range []WorkspaceExecutionLeaseStatus{"", "active", "EXPIRED"} {
		if bad.IsValid() {
			t.Fatalf("WorkspaceExecutionLeaseStatus %q unexpectedly valid", bad)
		}
	}
}

func TestClonePhase4ExecutionTypes(t *testing.T) {
	now := time.Unix(1700002000, 0).UTC()
	completed := now.Add(2 * time.Minute)

	// CloneFileEditOps
	if got := CloneFileEditOps(nil); got != nil {
		t.Fatalf("CloneFileEditOps(nil) = %#v, want nil", got)
	}
	if got := CloneFileEditOps([]FileEditOp{}); got == nil || len(got) != 0 {
		t.Fatalf("CloneFileEditOps(empty) = %#v, want non-nil empty", got)
	}
	origEdits := []FileEditOp{
		{Path: "a.go", Action: "modify", Content: "package a", ExpectedBaseSHA256: "sha-a"},
	}
	clonedEdits := CloneFileEditOps(origEdits)
	if !reflect.DeepEqual(origEdits, clonedEdits) {
		t.Fatalf("CloneFileEditOps mismatch: got %#v, want %#v", clonedEdits, origEdits)
	}
	clonedEdits[0].Path = "mut.go"
	clonedEdits[0].Content = "mutated"
	if origEdits[0].Path != "a.go" || origEdits[0].Content != "package a" {
		t.Fatalf("mutating cloned FileEditOps mutated original: %#v", origEdits)
	}

	// CloneTaskExecutionPlan
	origPlan := TaskExecutionPlan{
		AttemptID:            "att-1",
		TaskID:               "task-1",
		TaskRevision:         2,
		Summary:              "apply fix",
		TargetPaths:          []string{"a.go"},
		Edits:                []FileEditOp{{Path: "a.go", Action: "modify", Content: "v1", ExpectedBaseSHA256: "base1"}},
		VerifyCommandIDs:     []string{"test"},
		ConsequentialReasons: []string{"touches_auth"},
		RequiresConfirmation: true,
		CreatedAt:            now,
	}
	clonedPlan := CloneTaskExecutionPlan(origPlan)
	if !reflect.DeepEqual(origPlan, clonedPlan) {
		t.Fatalf("CloneTaskExecutionPlan mismatch: got %#v, want %#v", clonedPlan, origPlan)
	}
	clonedPlan.TargetPaths[0] = "b.go"
	clonedPlan.Edits[0].Content = "v2"
	clonedPlan.VerifyCommandIDs[0] = "lint"
	clonedPlan.ConsequentialReasons[0] = "other"
	if origPlan.TargetPaths[0] != "a.go" ||
		origPlan.Edits[0].Content != "v1" ||
		origPlan.VerifyCommandIDs[0] != "test" ||
		origPlan.ConsequentialReasons[0] != "touches_auth" {
		t.Fatalf("mutating cloned TaskExecutionPlan mutated original: %#v", origPlan)
	}
	nilPlan := CloneTaskExecutionPlan(TaskExecutionPlan{AttemptID: "nil"})
	if nilPlan.TargetPaths != nil || nilPlan.Edits != nil || nilPlan.VerifyCommandIDs != nil || nilPlan.ConsequentialReasons != nil {
		t.Fatalf("expected nil slices on TaskExecutionPlan to stay nil, got %#v", nilPlan)
	}
	emptyPlan := CloneTaskExecutionPlan(TaskExecutionPlan{
		AttemptID:            "empty",
		TargetPaths:          []string{},
		Edits:                []FileEditOp{},
		VerifyCommandIDs:     []string{},
		ConsequentialReasons: []string{},
	})
	if emptyPlan.TargetPaths == nil || emptyPlan.Edits == nil || emptyPlan.VerifyCommandIDs == nil || emptyPlan.ConsequentialReasons == nil {
		t.Fatalf("expected empty slices on TaskExecutionPlan to stay non-nil, got %#v", emptyPlan)
	}

	// ClonePromotionIntent
	if got := ClonePromotionIntent(nil); got != nil {
		t.Fatalf("ClonePromotionIntent(nil) = %#v, want nil", got)
	}
	origIntent := &PromotionIntent{
		AttemptID:               "att-1",
		WorkspaceHash:           "ws-hash",
		AuditID:                 "aud-1",
		TaskID:                  "task-1",
		TaskRevision:            2,
		OwnerPID:                1234,
		Status:                  PromotionIntentPromoting,
		TargetFiles:             []string{"a.go"},
		PreWriteHashes:          map[string]string{"a.go": "pre-sha"},
		ExpectedPostWriteHashes: map[string]string{"a.go": "post-sha"},
		BackupBundlePath:        "/tmp/backup.tar",
		BackupBundleSHA256:      "bundle-sha",
		StartedAt:               now,
		UpdatedAt:               now,
	}
	clonedIntent := ClonePromotionIntent(origIntent)
	if !reflect.DeepEqual(origIntent, clonedIntent) {
		t.Fatalf("ClonePromotionIntent mismatch: got %#v, want %#v", clonedIntent, origIntent)
	}
	if clonedIntent == origIntent {
		t.Fatalf("ClonePromotionIntent returned identical pointer")
	}
	clonedIntent.TargetFiles[0] = "z.go"
	clonedIntent.PreWriteHashes["a.go"] = "mut-pre"
	clonedIntent.PreWriteHashes["b.go"] = "extra"
	clonedIntent.ExpectedPostWriteHashes["a.go"] = "mut-post"
	if origIntent.TargetFiles[0] != "a.go" ||
		origIntent.PreWriteHashes["a.go"] != "pre-sha" ||
		len(origIntent.PreWriteHashes) != 1 ||
		origIntent.ExpectedPostWriteHashes["a.go"] != "post-sha" {
		t.Fatalf("mutating cloned PromotionIntent mutated original: %#v", origIntent)
	}
	nilIntent := ClonePromotionIntent(&PromotionIntent{AttemptID: "nil"})
	if nilIntent.TargetFiles != nil || nilIntent.PreWriteHashes != nil || nilIntent.ExpectedPostWriteHashes != nil {
		t.Fatalf("expected nil collections on PromotionIntent to stay nil, got %#v", nilIntent)
	}
	emptyIntent := ClonePromotionIntent(&PromotionIntent{
		AttemptID:               "empty",
		TargetFiles:             []string{},
		PreWriteHashes:          map[string]string{},
		ExpectedPostWriteHashes: map[string]string{},
	})
	if emptyIntent.TargetFiles == nil || emptyIntent.PreWriteHashes == nil || emptyIntent.ExpectedPostWriteHashes == nil {
		t.Fatalf("expected empty collections on PromotionIntent to stay non-nil, got %#v", emptyIntent)
	}

	// ClonePromotionRecoveryEntries
	if got := ClonePromotionRecoveryEntries(nil); got != nil {
		t.Fatalf("ClonePromotionRecoveryEntries(nil) = %#v, want nil", got)
	}
	if got := ClonePromotionRecoveryEntries([]PromotionRecoveryEntry{}); got == nil || len(got) != 0 {
		t.Fatalf("ClonePromotionRecoveryEntries(empty) = %#v, want non-nil empty", got)
	}
	origEntries := []PromotionRecoveryEntry{
		{Path: "a.go", Classification: "APPLIED", PreWriteSHA: "pre", ExpectedPostSHA: "post", LiveSHA: "post"},
	}
	clonedEntries := ClonePromotionRecoveryEntries(origEntries)
	if !reflect.DeepEqual(origEntries, clonedEntries) {
		t.Fatalf("ClonePromotionRecoveryEntries mismatch: got %#v, want %#v", clonedEntries, origEntries)
	}
	clonedEntries[0].Classification = "CONFLICTED"
	if origEntries[0].Classification != "APPLIED" {
		t.Fatalf("mutating cloned PromotionRecoveryEntries mutated original: %#v", origEntries)
	}

	// CloneExecutedCommandResults
	if got := CloneExecutedCommandResults(nil); got != nil {
		t.Fatalf("CloneExecutedCommandResults(nil) = %#v, want nil", got)
	}
	if got := CloneExecutedCommandResults([]ExecutedCommandResult{}); got == nil || len(got) != 0 {
		t.Fatalf("CloneExecutedCommandResults(empty) = %#v, want non-nil empty", got)
	}
	origCmds := []ExecutedCommandResult{
		{CommandID: "unit", Command: []string{"go", "test", "./..."}, Status: "executed", ExitCode: 0, Output: "ok"},
		{CommandID: "empty-cmd", Command: []string{}, Status: "unavailable"},
		{CommandID: "nil-cmd", Command: nil, Status: "unavailable"},
	}
	clonedCmds := CloneExecutedCommandResults(origCmds)
	if !reflect.DeepEqual(origCmds, clonedCmds) {
		t.Fatalf("CloneExecutedCommandResults mismatch: got %#v, want %#v", clonedCmds, origCmds)
	}
	clonedCmds[0].Command[1] = "vet"
	if origCmds[0].Command[1] != "test" {
		t.Fatalf("mutating cloned ExecutedCommandResults.Command mutated original: %#v", origCmds)
	}
	if clonedCmds[1].Command == nil || clonedCmds[2].Command != nil {
		t.Fatalf("nil vs empty Command slice semantics broken: %#v", clonedCmds)
	}

	// CloneTaskExecutionAttempt & CloneTaskExecutionAttempts
	origAttempt := TaskExecutionAttempt{
		AttemptID:              "att-1",
		TaskID:                 "task-1",
		TaskRevision:           3,
		AutonomyMode:           "supervised",
		Status:                 TaskExecAwaitingConfirmation,
		StagingDir:             "/tmp/stage-1",
		BaseManifestSHA256:     "base-manifest",
		StagedPatchSHA256:      "patch-sha",
		TargetFiles:            []string{"a.go"},
		Edits:                  []FileEditOp{{Path: "a.go", Action: "modify", Content: "old"}},
		VerifyCommandIDs:       []string{"unit"},
		CommandResults:         []ExecutedCommandResult{{CommandID: "unit", Command: []string{"go", "test"}, Status: "executed", ExitCode: 0, Output: "PASS"}},
		DiagnosisIterations:    1,
		MaxDiagnosisIterations: 3,
		ConsequentialReasons:   []string{"security_sensitive"},
		ConfirmationRequired:   true,
		ConfirmationID:         "conf-1",
		ApprovalID:             "appr-1",
		PromotionIntent:        origIntent,
		RecoveryEntries:        []PromotionRecoveryEntry{{Path: "a.go", Classification: "UNCHANGED", PreWriteSHA: "pre"}},
		Warnings:               []string{"warn-1"},
		LastError:              "none",
		StartedAt:              now,
		UpdatedAt:              now,
		CompletedAt:            &completed,
	}
	clonedAttempt := CloneTaskExecutionAttempt(origAttempt)
	if !reflect.DeepEqual(origAttempt, clonedAttempt) {
		t.Fatalf("CloneTaskExecutionAttempt mismatch: got %#v, want %#v", clonedAttempt, origAttempt)
	}
	if clonedAttempt.PromotionIntent == origAttempt.PromotionIntent {
		t.Fatalf("expected distinct PromotionIntent pointer on cloned attempt")
	}
	if clonedAttempt.CompletedAt == origAttempt.CompletedAt {
		t.Fatalf("expected distinct CompletedAt pointer on cloned attempt")
	}
	clonedAttempt.TargetFiles[0] = "mut.go"
	clonedAttempt.Edits[0].Content = "mut-content"
	clonedAttempt.VerifyCommandIDs[0] = "mut-cmd"
	clonedAttempt.CommandResults[0].Command[0] = "rm"
	clonedAttempt.ConsequentialReasons[0] = "mut-reason"
	clonedAttempt.PromotionIntent.TargetFiles[0] = "mut-intent.go"
	clonedAttempt.PromotionIntent.PreWriteHashes["a.go"] = "mut-hash"
	clonedAttempt.RecoveryEntries[0].Classification = "CONFLICTED"
	clonedAttempt.Warnings[0] = "mut-warn"
	*clonedAttempt.CompletedAt = now.Add(99 * time.Hour)

	if origAttempt.TargetFiles[0] != "a.go" ||
		origAttempt.Edits[0].Content != "old" ||
		origAttempt.VerifyCommandIDs[0] != "unit" ||
		origAttempt.CommandResults[0].Command[0] != "go" ||
		origAttempt.ConsequentialReasons[0] != "security_sensitive" ||
		origAttempt.PromotionIntent.TargetFiles[0] != "a.go" ||
		origAttempt.PromotionIntent.PreWriteHashes["a.go"] != "pre-sha" ||
		origAttempt.RecoveryEntries[0].Classification != "UNCHANGED" ||
		origAttempt.Warnings[0] != "warn-1" ||
		!origAttempt.CompletedAt.Equal(completed) {
		t.Fatalf("mutating cloned TaskExecutionAttempt mutated original: %#v", origAttempt)
	}

	if got := CloneTaskExecutionAttempts(nil); got != nil {
		t.Fatalf("CloneTaskExecutionAttempts(nil) = %#v, want nil", got)
	}
	if got := CloneTaskExecutionAttempts([]TaskExecutionAttempt{}); got == nil || len(got) != 0 {
		t.Fatalf("CloneTaskExecutionAttempts(empty) = %#v, want non-nil empty", got)
	}
	origAttempts := []TaskExecutionAttempt{origAttempt}
	clonedAttempts := CloneTaskExecutionAttempts(origAttempts)
	if !reflect.DeepEqual(origAttempts, clonedAttempts) {
		t.Fatalf("CloneTaskExecutionAttempts mismatch: got %#v, want %#v", clonedAttempts, origAttempts)
	}
	clonedAttempts[0].CommandResults[0].Command[1] = "build"
	clonedAttempts[0].PromotionIntent.ExpectedPostWriteHashes["a.go"] = "mut-post"
	if origAttempts[0].CommandResults[0].Command[1] != "test" ||
		origAttempts[0].PromotionIntent.ExpectedPostWriteHashes["a.go"] != "post-sha" {
		t.Fatalf("mutating cloned TaskExecutionAttempts mutated original: %#v", origAttempts)
	}

	// CloneWorkspaceExecutionLease
	origLease := WorkspaceExecutionLease{
		WorkspaceHash:      "ws-hash",
		CanonicalWorkspace: "/repo/demo",
		OwnerPID:           5678,
		AuditID:            "aud-1",
		TaskID:             "task-1",
		AttemptID:          "att-1",
		Status:             WorkspaceLeaseQuarantined,
		QuarantinedReason:  "promotion_interrupted",
		PromotionIntent:    origIntent,
		AcquiredAt:         now,
		HeartbeatAt:        now,
		LeaseTTLSeconds:    60,
	}
	clonedLease := CloneWorkspaceExecutionLease(origLease)
	if !reflect.DeepEqual(origLease, clonedLease) {
		t.Fatalf("CloneWorkspaceExecutionLease mismatch: got %#v, want %#v", clonedLease, origLease)
	}
	if clonedLease.PromotionIntent == origLease.PromotionIntent {
		t.Fatalf("expected distinct PromotionIntent pointer on cloned lease")
	}
	clonedLease.PromotionIntent.PreWriteHashes["a.go"] = "mut-lease-hash"
	if origLease.PromotionIntent.PreWriteHashes["a.go"] != "pre-sha" {
		t.Fatalf("mutating cloned WorkspaceExecutionLease mutated original: %#v", origLease)
	}
	nilIntentLease := CloneWorkspaceExecutionLease(WorkspaceExecutionLease{WorkspaceHash: "ws"})
	if nilIntentLease.PromotionIntent != nil {
		t.Fatalf("expected nil PromotionIntent on lease to stay nil")
	}

	// CloneImprovementTask with ActiveExecution & ExecutionHistory
	origTask := ImprovementTask{
		ID:               "task-1",
		AuditID:          "aud-1",
		Revision:         3,
		Title:            "Fix bug",
		VerificationMode: TaskVerifyServerCommandAndReview,
		Status:           TaskInProgress,
		ActiveExecution:  &origAttempt,
		ExecutionHistory: []TaskExecutionAttempt{origAttempt},
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	clonedTask := CloneImprovementTask(origTask)
	if !reflect.DeepEqual(origTask, clonedTask) {
		t.Fatalf("CloneImprovementTask with execution fields mismatch: got %#v, want %#v", clonedTask, origTask)
	}
	if clonedTask.ActiveExecution == origTask.ActiveExecution {
		t.Fatalf("expected distinct ActiveExecution pointer on cloned ImprovementTask")
	}
	clonedTask.ActiveExecution.TargetFiles[0] = "mut-active.go"
	clonedTask.ActiveExecution.PromotionIntent.PreWriteHashes["a.go"] = "mut-active-pre"
	*clonedTask.ActiveExecution.CompletedAt = now.Add(48 * time.Hour)
	clonedTask.ExecutionHistory[0].Warnings[0] = "mut-hist-warn"
	clonedTask.ExecutionHistory[0].Edits[0].Content = "mut-hist-edit"
	if origTask.ActiveExecution.TargetFiles[0] != "a.go" ||
		origTask.ActiveExecution.PromotionIntent.PreWriteHashes["a.go"] != "pre-sha" ||
		!origTask.ActiveExecution.CompletedAt.Equal(completed) ||
		origTask.ExecutionHistory[0].Warnings[0] != "warn-1" ||
		origTask.ExecutionHistory[0].Edits[0].Content != "old" {
		t.Fatalf("mutating cloned ImprovementTask execution fields mutated original: %#v", origTask)
	}

	nilExecTask := CloneImprovementTask(ImprovementTask{ID: "nil-exec"})
	if nilExecTask.ActiveExecution != nil || nilExecTask.ExecutionHistory != nil {
		t.Fatalf("expected nil ActiveExecution and ExecutionHistory to stay nil, got %#v", nilExecTask)
	}
	emptyExecTask := CloneImprovementTask(ImprovementTask{
		ID:               "empty-exec",
		ExecutionHistory: []TaskExecutionAttempt{},
	})
	if emptyExecTask.ActiveExecution != nil || emptyExecTask.ExecutionHistory == nil || len(emptyExecTask.ExecutionHistory) != 0 {
		t.Fatalf("expected empty ExecutionHistory to stay non-nil empty, got %#v", emptyExecTask)
	}
}

func TestPhase4AdditiveJSONOmitEmptyAndRoundTrip(t *testing.T) {
	checkOmitted := func(t *testing.T, label string, v any, forbiddenKeys []string) {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("%s: marshal: %v", label, err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("%s: unmarshal map: %v", label, err)
		}
		for _, k := range forbiddenKeys {
			if _, exists := m[k]; exists {
				t.Fatalf("%s: zero field %q should be omitted, raw=%s", label, k, string(raw))
			}
		}
	}

	// VerifyCommand backward-compatibility: ExecutionSafe=false omitted.
	checkOmitted(t, "VerifyCommand", VerifyCommand{
		Cmd: []string{"go", "test", "./..."},
	}, []string{"timeout_seconds", "execution_safe"})

	// VerifyCommand populated round-trip.
	vc := VerifyCommand{Cmd: []string{"go", "test", "./..."}, TimeoutSeconds: 60, ExecutionSafe: true}
	vcRaw, err := json.Marshal(vc)
	if err != nil {
		t.Fatalf("marshal VerifyCommand: %v", err)
	}
	var vcDec VerifyCommand
	if err := json.Unmarshal(vcRaw, &vcDec); err != nil {
		t.Fatalf("unmarshal VerifyCommand: %v", err)
	}
	if !reflect.DeepEqual(vc, vcDec) {
		t.Fatalf("VerifyCommand round-trip mismatch: got %#v, want %#v", vcDec, vc)
	}

	// ImprovementTask backward-compatibility: zero ActiveExecution/ExecutionHistory omitted.
	now := time.Unix(1700003000, 0).UTC()
	completed := now.Add(time.Minute)
	checkOmitted(t, "ImprovementTask", ImprovementTask{
		ID:               "task-1",
		AuditID:          "aud-1",
		Revision:         1,
		Title:            "Legacy task",
		VerificationMode: TaskVerifyServerCommandAndReview,
		Status:           TaskOpen,
		CreatedAt:        now,
		UpdatedAt:        now,
	}, []string{"active_execution", "execution_history"})

	// OmitEmpty checks on new Phase 4 structs.
	checkOmitted(t, "FileEditOp", FileEditOp{
		Path:   "a.go",
		Action: "delete",
	}, []string{"content", "expected_base_sha256"})

	checkOmitted(t, "TaskExecutionPlan", TaskExecutionPlan{
		AttemptID:    "att-1",
		TaskID:       "task-1",
		TaskRevision: 1,
		CreatedAt:    now,
	}, []string{"summary", "target_paths", "edits", "verify_command_ids", "consequential_reasons", "requires_confirmation"})

	checkOmitted(t, "PromotionIntent", PromotionIntent{
		AttemptID:     "att-1",
		WorkspaceHash: "ws-1",
		AuditID:       "aud-1",
		TaskID:        "task-1",
		TaskRevision:  1,
		OwnerPID:      100,
		Status:        PromotionIntentPromoting,
		StartedAt:     now,
		UpdatedAt:     now,
	}, []string{"target_files", "pre_write_hashes", "expected_post_write_hashes", "backup_bundle_path", "backup_bundle_sha256"})

	checkOmitted(t, "PromotionRecoveryEntry", PromotionRecoveryEntry{
		Path:           "a.go",
		Classification: "UNCHANGED",
	}, []string{"pre_write_sha", "expected_post_sha", "live_sha"})

	checkOmitted(t, "TaskExecutionAttempt", TaskExecutionAttempt{
		AttemptID:    "att-1",
		TaskID:       "task-1",
		TaskRevision: 1,
		AutonomyMode: "supervised",
		Status:       TaskExecPlanned,
		StartedAt:    now,
		UpdatedAt:    now,
	}, []string{
		"staging_dir", "base_manifest_sha256", "staged_patch_sha256", "target_files",
		"edits", "verify_command_ids", "command_results", "diagnosis_iterations",
		"max_diagnosis_iterations", "consequential_reasons", "confirmation_required",
		"confirmation_id", "approval_id", "promotion_intent", "recovery_entries",
		"warnings", "last_error", "completed_at",
	})

	checkOmitted(t, "WorkspaceExecutionLease", WorkspaceExecutionLease{
		WorkspaceHash:      "ws-1",
		CanonicalWorkspace: "/repo",
		OwnerPID:           100,
		AuditID:            "aud-1",
		TaskID:             "task-1",
		AttemptID:          "att-1",
		Status:             WorkspaceLeaseActive,
		AcquiredAt:         now,
		HeartbeatAt:        now,
		LeaseTTLSeconds:    60,
	}, []string{"quarantined_reason", "promotion_intent"})

	// Full populated JSON round-trip checks for all Phase 4 structs.
	assertRoundTrip := func(t *testing.T, label string, src any, dst any) {
		t.Helper()
		raw, err := json.Marshal(src)
		if err != nil {
			t.Fatalf("%s: marshal: %v", label, err)
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			t.Fatalf("%s: unmarshal: %v", label, err)
		}
		gotVal := reflect.ValueOf(dst).Elem().Interface()
		if !reflect.DeepEqual(src, gotVal) {
			t.Fatalf("%s round-trip mismatch:\n got:  %#v\n want: %#v", label, gotVal, src)
		}
	}

	plan := TaskExecutionPlan{
		AttemptID:            "att-1",
		TaskID:               "task-1",
		TaskRevision:         2,
		Summary:              "fix race",
		TargetPaths:          []string{"a.go"},
		Edits:                []FileEditOp{{Path: "a.go", Action: "modify", Content: "fixed", ExpectedBaseSHA256: "base-sha"}},
		VerifyCommandIDs:     []string{"unit"},
		ConsequentialReasons: []string{"auth_change"},
		RequiresConfirmation: true,
		CreatedAt:            now,
	}
	var planDec TaskExecutionPlan
	assertRoundTrip(t, "TaskExecutionPlan", plan, &planDec)

	approval := TaskApprovalRecord{
		ApprovalID:          "appr-1",
		WorkspaceHash:       "ws-hash",
		CanonicalWorkspace:  "/repo/demo",
		AuditID:             "aud-1",
		TaskID:              "task-1",
		TaskRevision:        2,
		AffectedFilesDigest: "files-sha",
		ApprovedBy:          "operator",
		Reason:              "reviewed task scope",
		ApprovedAt:          now,
		ExpiresAt:           now.Add(time.Hour),
		RecordDigest:        "rec-sha",
	}
	var approvalDec TaskApprovalRecord
	assertRoundTrip(t, "TaskApprovalRecord", approval, &approvalDec)

	confirm := ConsequentialConfirmationRecord{
		ConfirmationID:             "conf-1",
		WorkspaceHash:              "ws-hash",
		CanonicalWorkspace:         "/repo/demo",
		AuditID:                    "aud-1",
		TaskID:                     "task-1",
		TaskRevision:               2,
		ExecutionAttemptID:         "att-1",
		PreWriteBaseManifestSHA256: "base-manifest",
		ImmutableStagedPatchSHA256: "patch-sha",
		OperationKind:              "promote",
		TargetPathsDigest:          "targets-sha",
		ApprovedBy:                 "operator",
		Reason:                     "verified staged diff",
		ConfirmedAt:                now,
		ExpiresAt:                  now.Add(30 * time.Minute),
		RecordDigest:               "conf-rec-sha",
	}
	var confirmDec ConsequentialConfirmationRecord
	assertRoundTrip(t, "ConsequentialConfirmationRecord", confirm, &confirmDec)

	intent := PromotionIntent{
		AttemptID:               "att-1",
		WorkspaceHash:           "ws-hash",
		AuditID:                 "aud-1",
		TaskID:                  "task-1",
		TaskRevision:            2,
		OwnerPID:                4242,
		Status:                  PromotionIntentCommitted,
		TargetFiles:             []string{"a.go"},
		PreWriteHashes:          map[string]string{"a.go": "pre-sha"},
		ExpectedPostWriteHashes: map[string]string{"a.go": "post-sha"},
		BackupBundlePath:        "/tmp/bundle.tar",
		BackupBundleSHA256:      "bundle-sha",
		StartedAt:               now,
		UpdatedAt:               completed,
	}
	var intentDec PromotionIntent
	assertRoundTrip(t, "PromotionIntent", intent, &intentDec)

	attempt := TaskExecutionAttempt{
		AttemptID:              "att-1",
		TaskID:                 "task-1",
		TaskRevision:           2,
		AutonomyMode:           "autonomous",
		Status:                 TaskExecPromoted,
		StagingDir:             "/tmp/stage",
		BaseManifestSHA256:     "base-sha",
		StagedPatchSHA256:      "patch-sha",
		TargetFiles:            []string{"a.go"},
		Edits:                  []FileEditOp{{Path: "a.go", Action: "modify", Content: "fixed", ExpectedBaseSHA256: "pre-sha"}},
		VerifyCommandIDs:       []string{"unit"},
		CommandResults:         []ExecutedCommandResult{{CommandID: "unit", Command: []string{"go", "test"}, Status: "executed", ExitCode: 0, Output: "ok"}},
		DiagnosisIterations:    1,
		MaxDiagnosisIterations: 3,
		ConsequentialReasons:   []string{"auth_change"},
		ConfirmationRequired:   true,
		ConfirmationID:         "conf-1",
		ApprovalID:             "appr-1",
		PromotionIntent:        &intent,
		RecoveryEntries:        []PromotionRecoveryEntry{{Path: "a.go", Classification: "APPLIED", PreWriteSHA: "pre-sha", ExpectedPostSHA: "post-sha", LiveSHA: "post-sha"}},
		Warnings:               []string{"minor warning"},
		LastError:              "",
		StartedAt:              now,
		UpdatedAt:              completed,
		CompletedAt:            &completed,
	}
	var attemptDec TaskExecutionAttempt
	assertRoundTrip(t, "TaskExecutionAttempt", attempt, &attemptDec)

	lease := WorkspaceExecutionLease{
		WorkspaceHash:      "ws-hash",
		CanonicalWorkspace: "/repo/demo",
		OwnerPID:           4242,
		AuditID:            "aud-1",
		TaskID:             "task-1",
		AttemptID:          "att-1",
		Status:             WorkspaceLeaseQuarantined,
		QuarantinedReason:  "interrupted promotion",
		PromotionIntent:    &intent,
		AcquiredAt:         now,
		HeartbeatAt:        completed,
		LeaseTTLSeconds:    120,
	}
	var leaseDec WorkspaceExecutionLease
	assertRoundTrip(t, "WorkspaceExecutionLease", lease, &leaseDec)

	taskWithExec := ImprovementTask{
		ID:               "task-1",
		AuditID:          "aud-1",
		Revision:         2,
		Title:            "Fix race",
		VerificationMode: TaskVerifyServerCommandAndReview,
		Status:           TaskImplemented,
		ActiveExecution:  &attempt,
		ExecutionHistory: []TaskExecutionAttempt{attempt},
		CreatedAt:        now,
		UpdatedAt:        completed,
	}
	var taskDec ImprovementTask
	assertRoundTrip(t, "ImprovementTask(with execution)", taskWithExec, &taskDec)
}

func TestCloneWave2ACollabAndIntelTypes(t *testing.T) {
	now := time.Unix(1700004000, 0).UTC()

	// 1. BusinessWorkflowGapKind enum coverage.
	gapKinds := AllBusinessWorkflowGapKinds()
	if len(gapKinds) != 7 {
		t.Fatalf("AllBusinessWorkflowGapKinds() len = %d, want 7", len(gapKinds))
	}
	for _, k := range gapKinds {
		if !k.IsValid() {
			t.Fatalf("BusinessWorkflowGapKind %q expected valid", k)
		}
	}
	if BusinessWorkflowGapKind("bogus").IsValid() {
		t.Fatalf("invalid BusinessWorkflowGapKind unexpectedly valid")
	}

	// 2. CloneBusinessWorkflowMap & CloneProjectUnderstanding (with ModuleSummary.Owners & BusinessWorkflows).
	if got := CloneBusinessWorkflowMap(nil); got != nil {
		t.Fatalf("CloneBusinessWorkflowMap(nil) = %#v, want nil", got)
	}
	emptyBW := CloneBusinessWorkflowMap(&BusinessWorkflowMap{
		Entities:           []BusinessEntitySummary{},
		StateTransitions:   []BusinessStateTransition{},
		Workflows:          []BusinessWorkflow{},
		Gaps:               []BusinessWorkflowGap{},
		AbstainedDetectors: []string{},
		Warnings:           []string{},
	})
	if emptyBW.Entities == nil || emptyBW.StateTransitions == nil || emptyBW.Workflows == nil ||
		emptyBW.Gaps == nil || emptyBW.AbstainedDetectors == nil || emptyBW.Warnings == nil {
		t.Fatalf("expected empty BusinessWorkflowMap slices to remain non-nil empty, got %#v", emptyBW)
	}

	origPU := ProjectUnderstanding{
		WorkspaceHash: "ws-w2a",
		Modules: []ModuleSummary{
			{
				Module:         "internal/orders",
				Imports:        []string{"internal/db"},
				SourcePaths:    []string{"internal/orders/service.go"},
				Owners:         []string{"team-checkout"},
				Responsibility: "order lifecycle orchestration",
			},
		},
		BusinessWorkflows: &BusinessWorkflowMap{
			Entities: []BusinessEntitySummary{
				{
					ID:            "ent-order",
					Name:          "Order",
					Module:        "internal/orders",
					Path:          "internal/orders/model.go",
					Fields:        []string{"ID", "Total"},
					StatusFields:  []string{"Status"},
					States:        []string{"PENDING", "PAID"},
					LifecycleOps:  []string{"PayOrder"},
					EvidenceRefs:  []string{"internal/orders/model.go:10"},
					EpistemicTier: EpistemicConfirmed,
				},
			},
			StateTransitions: []BusinessStateTransition{
				{
					Entity:        "Order",
					FromState:     "PENDING",
					ToState:       "PAID",
					TriggerSymbol: "PayOrder",
					GuardSummary:  "status == PENDING",
					EvidenceRef:   "internal/orders/service.go:25",
					EpistemicTier: EpistemicConfirmed,
				},
			},
			Workflows: []BusinessWorkflow{
				{
					ID:                        "wf-checkout",
					Name:                      "Checkout",
					Entrypoint:                "HandleCheckout",
					Entities:                  []string{"Order"},
					Steps:                     []BusinessWorkflowStep{{Symbol: "PayOrder", Module: "internal/orders", Kind: "state_write", EvidenceRef: "service.go:20"}},
					CrossModulePath:           []string{"internal/api", "internal/orders"},
					StateTransitions:          []BusinessStateTransition{{Entity: "Order", FromState: "PENDING", ToState: "PAID", EpistemicTier: EpistemicConfirmed}},
					ErrorAndCompensationPaths: []string{"RefundPayment"},
					RelevantTests:             []string{"internal/orders/service_test.go"},
					EpistemicTier:             EpistemicStronglySupported,
				},
			},
			Gaps: []BusinessWorkflowGap{
				{
					ID:             "gap-1",
					Kind:           WorkflowGapMissingIdempotency,
					WorkflowID:     "wf-checkout",
					Entity:         "Order",
					Title:          "Missing idempotency key on payment retry",
					Severity:       "high",
					EpistemicTier:  EpistemicInferred,
					EvidenceRefs:   []string{"internal/orders/service.go:40"},
					RecommendedFix: "persist idempotency key",
				},
			},
			CoverageIncomplete: true,
			ScannedFileCount:   12,
			AbstainedDetectors: []string{"distributed_tx"},
			Warnings:           []string{"partial graph"},
		},
		GeneratedAt: now,
	}
	clonedPU := CloneProjectUnderstanding(origPU)
	if !reflect.DeepEqual(origPU, clonedPU) {
		t.Fatalf("CloneProjectUnderstanding Wave 2A mismatch: got %#v, want %#v", clonedPU, origPU)
	}
	if clonedPU.BusinessWorkflows == origPU.BusinessWorkflows {
		t.Fatalf("expected distinct BusinessWorkflows pointer")
	}
	clonedPU.Modules[0].Owners[0] = "mut-owner"
	clonedPU.BusinessWorkflows.Entities[0].Fields[0] = "MutField"
	clonedPU.BusinessWorkflows.Entities[0].StatusFields[0] = "MutStatus"
	clonedPU.BusinessWorkflows.Entities[0].States[0] = "MUT_STATE"
	clonedPU.BusinessWorkflows.Entities[0].LifecycleOps[0] = "MutOp"
	clonedPU.BusinessWorkflows.Entities[0].EvidenceRefs[0] = "mut-ev"
	clonedPU.BusinessWorkflows.StateTransitions[0].ToState = "CANCELLED"
	clonedPU.BusinessWorkflows.Workflows[0].Entities[0] = "MutEnt"
	clonedPU.BusinessWorkflows.Workflows[0].Steps[0].Symbol = "MutStep"
	clonedPU.BusinessWorkflows.Workflows[0].CrossModulePath[0] = "mut/mod"
	clonedPU.BusinessWorkflows.Workflows[0].StateTransitions[0].ToState = "FAILED"
	clonedPU.BusinessWorkflows.Workflows[0].ErrorAndCompensationPaths[0] = "MutComp"
	clonedPU.BusinessWorkflows.Workflows[0].RelevantTests[0] = "mut_test.go"
	clonedPU.BusinessWorkflows.Gaps[0].EvidenceRefs[0] = "mut-gap-ev"
	clonedPU.BusinessWorkflows.AbstainedDetectors[0] = "mut-det"
	clonedPU.BusinessWorkflows.Warnings[0] = "mut-warn"

	if origPU.Modules[0].Owners[0] != "team-checkout" ||
		origPU.BusinessWorkflows.Entities[0].Fields[0] != "ID" ||
		origPU.BusinessWorkflows.Entities[0].StatusFields[0] != "Status" ||
		origPU.BusinessWorkflows.Entities[0].States[0] != "PENDING" ||
		origPU.BusinessWorkflows.Entities[0].LifecycleOps[0] != "PayOrder" ||
		origPU.BusinessWorkflows.Entities[0].EvidenceRefs[0] != "internal/orders/model.go:10" ||
		origPU.BusinessWorkflows.StateTransitions[0].ToState != "PAID" ||
		origPU.BusinessWorkflows.Workflows[0].Entities[0] != "Order" ||
		origPU.BusinessWorkflows.Workflows[0].Steps[0].Symbol != "PayOrder" ||
		origPU.BusinessWorkflows.Workflows[0].CrossModulePath[0] != "internal/api" ||
		origPU.BusinessWorkflows.Workflows[0].StateTransitions[0].ToState != "PAID" ||
		origPU.BusinessWorkflows.Workflows[0].ErrorAndCompensationPaths[0] != "RefundPayment" ||
		origPU.BusinessWorkflows.Workflows[0].RelevantTests[0] != "internal/orders/service_test.go" ||
		origPU.BusinessWorkflows.Gaps[0].EvidenceRefs[0] != "internal/orders/service.go:40" ||
		origPU.BusinessWorkflows.AbstainedDetectors[0] != "distributed_tx" ||
		origPU.BusinessWorkflows.Warnings[0] != "partial graph" {
		t.Fatalf("mutating cloned ProjectUnderstanding mutated original: %#v", origPU)
	}

	// 3. CloneKnowledgeQualityReport & CloneImprovementReport.
	origKQ := KnowledgeQualityReport{
		ExtractorDistribution:            map[string]int{"go_ast": 10},
		RegressedTaskCount:               2,
		RequirementsDriftedDecisionCount: 1,
		ContractDriftWarnings:            []string{"cd-1"},
		RequirementDriftWarnings:         []string{"rd-1"},
		DefectHotspotModules:             []string{"internal/orders"},
		HistoricalTradeoffs: []HistoricalTradeoffSummary{
			{
				DecisionID:              "dec-1",
				Outcome:                 "PARTIAL_ACCEPT",
				SafePaths:               []string{"a.go"},
				AcceptedRecommendations: []string{"rec-1"},
				RejectedAlternatives:    []string{"alt-1"},
			},
		},
	}
	clonedKQ := CloneKnowledgeQualityReport(origKQ)
	if !reflect.DeepEqual(origKQ, clonedKQ) {
		t.Fatalf("CloneKnowledgeQualityReport mismatch: got %#v, want %#v", clonedKQ, origKQ)
	}
	clonedKQ.ExtractorDistribution["go_ast"] = 99
	clonedKQ.ExtractorDistribution["extra"] = 1
	clonedKQ.ContractDriftWarnings[0] = "mut-cd"
	clonedKQ.RequirementDriftWarnings[0] = "mut-rd"
	clonedKQ.DefectHotspotModules[0] = "mut-mod"
	clonedKQ.HistoricalTradeoffs[0].SafePaths[0] = "mut.go"
	clonedKQ.HistoricalTradeoffs[0].AcceptedRecommendations[0] = "mut-rec"
	clonedKQ.HistoricalTradeoffs[0].RejectedAlternatives[0] = "mut-alt"
	if origKQ.ExtractorDistribution["go_ast"] != 10 || len(origKQ.ExtractorDistribution) != 1 ||
		origKQ.ContractDriftWarnings[0] != "cd-1" || origKQ.RequirementDriftWarnings[0] != "rd-1" ||
		origKQ.DefectHotspotModules[0] != "internal/orders" ||
		origKQ.HistoricalTradeoffs[0].SafePaths[0] != "a.go" ||
		origKQ.HistoricalTradeoffs[0].AcceptedRecommendations[0] != "rec-1" ||
		origKQ.HistoricalTradeoffs[0].RejectedAlternatives[0] != "alt-1" {
		t.Fatalf("mutating cloned KnowledgeQualityReport mutated original: %#v", origKQ)
	}

	nilKQ := CloneKnowledgeQualityReport(KnowledgeQualityReport{})
	if nilKQ.ExtractorDistribution != nil || nilKQ.RequirementDriftWarnings != nil ||
		nilKQ.DefectHotspotModules != nil || nilKQ.HistoricalTradeoffs != nil {
		t.Fatalf("expected nil KnowledgeQualityReport collections to remain nil, got %#v", nilKQ)
	}
	emptyKQ := CloneKnowledgeQualityReport(KnowledgeQualityReport{
		ExtractorDistribution:    map[string]int{},
		RequirementDriftWarnings: []string{},
		DefectHotspotModules:     []string{},
		HistoricalTradeoffs:      []HistoricalTradeoffSummary{},
	})
	if emptyKQ.ExtractorDistribution == nil || emptyKQ.RequirementDriftWarnings == nil ||
		emptyKQ.DefectHotspotModules == nil || emptyKQ.HistoricalTradeoffs == nil {
		t.Fatalf("expected empty KnowledgeQualityReport collections to remain non-nil empty, got %#v", emptyKQ)
	}

	origIR := ImprovementReport{
		WorkspaceHash: "ws-w2a",
		ReadOnly:      true,
		AdvisoryOnly:  true,
		Items: []ImprovementItem{
			{
				ID:            "imp-1",
				Category:      "repeated_defect",
				Title:         "Fix hotspot",
				ActionTier:    ActionTierMandatoryCorrection,
				EpistemicTier: EpistemicConfirmed,
				Summary:       "Repeated failures",
				EvidenceRefs:  []string{"ev-1"},
				RelatedIDs:    []string{"f-1"},
			},
		},
		SuppressedRecommendations: []SuppressedRecommendation{
			{
				OpportunityID:          "opp-1",
				Title:                  "Use global lock",
				SuppressedByDecisionID: "dec-1",
				Reason:                 "previously rejected",
				RejectedAlternative:    "alt-1",
				RejectionReason:        "contention",
			},
		},
		SuggestedTasks: []SuggestedImprovementTask{
			{
				Title:         "Add guard",
				Description:   "Add guard",
				AffectedFiles: []string{"a.go"},
				FindingIDs:    []string{"f-1"},
				ActionTier:    ActionTierOptionalImprovement,
			},
		},
		KnowledgeQuality: origKQ,
		Warnings:         []string{"w1"},
		GeneratedAt:      now,
	}
	clonedIR := CloneImprovementReport(origIR)
	if !reflect.DeepEqual(origIR, clonedIR) {
		t.Fatalf("CloneImprovementReport mismatch: got %#v, want %#v", clonedIR, origIR)
	}
	clonedIR.Items[0].EvidenceRefs[0] = "mut-ev"
	clonedIR.Items[0].RelatedIDs[0] = "mut-rel"
	clonedIR.SuppressedRecommendations[0].RejectionReason = "mut-reason"
	clonedIR.SuggestedTasks[0].AffectedFiles[0] = "mut.go"
	clonedIR.SuggestedTasks[0].FindingIDs[0] = "mut-f"
	clonedIR.KnowledgeQuality.DefectHotspotModules[0] = "mut-mod"
	clonedIR.Warnings[0] = "mut-w"
	if origIR.Items[0].EvidenceRefs[0] != "ev-1" ||
		origIR.Items[0].RelatedIDs[0] != "f-1" ||
		origIR.SuppressedRecommendations[0].RejectionReason != "contention" ||
		origIR.SuggestedTasks[0].AffectedFiles[0] != "a.go" ||
		origIR.SuggestedTasks[0].FindingIDs[0] != "f-1" ||
		origIR.KnowledgeQuality.DefectHotspotModules[0] != "internal/orders" ||
		origIR.Warnings[0] != "w1" {
		t.Fatalf("mutating cloned ImprovementReport mutated original: %#v", origIR)
	}

	// 4. RejectionMemoryEntry & AcceptedMemoryEntry.
	rejMem := RejectionMemoryEntry{
		DecisionID:                 "dec-rej",
		SourceAuditID:              "aud-1",
		Outcome:                    "REJECT",
		RejectedAlternatives:       []string{"alt-1"},
		RejectedAlternativeReasons: map[string]string{"alt-1": "unsafe"},
		SafePaths:                  []string{"a.go"},
		RequirementsChanged:        true,
		FreshnessVerified:          true,
	}
	clonedRejMem := CloneRejectionMemoryEntry(rejMem)
	if !reflect.DeepEqual(rejMem, clonedRejMem) {
		t.Fatalf("CloneRejectionMemoryEntry mismatch: got %#v, want %#v", clonedRejMem, rejMem)
	}
	clonedRejMem.RejectedAlternatives[0] = "mut-alt"
	clonedRejMem.RejectedAlternativeReasons["alt-1"] = "mut-reason"
	clonedRejMem.SafePaths[0] = "mut.go"
	if rejMem.RejectedAlternatives[0] != "alt-1" || rejMem.RejectedAlternativeReasons["alt-1"] != "unsafe" || rejMem.SafePaths[0] != "a.go" {
		t.Fatalf("mutating cloned RejectionMemoryEntry mutated original: %#v", rejMem)
	}

	accMem := AcceptedMemoryEntry{
		DecisionID:              "dec-acc",
		Outcome:                 "ACCEPT",
		SafePaths:               []string{"b.go"},
		AcceptedRecommendations: []string{"rec-1"},
		TaskIDs:                 []string{"tsk-1"},
		FreshnessVerified:       true,
	}
	clonedAccMem := CloneAcceptedMemoryEntry(accMem)
	if !reflect.DeepEqual(accMem, clonedAccMem) {
		t.Fatalf("CloneAcceptedMemoryEntry mismatch: got %#v, want %#v", clonedAccMem, accMem)
	}
	clonedAccMem.SafePaths[0] = "mut.go"
	clonedAccMem.AcceptedRecommendations[0] = "mut-rec"
	clonedAccMem.TaskIDs[0] = "mut-tsk"
	if accMem.SafePaths[0] != "b.go" || accMem.AcceptedRecommendations[0] != "rec-1" || accMem.TaskIDs[0] != "tsk-1" {
		t.Fatalf("mutating cloned AcceptedMemoryEntry mutated original: %#v", accMem)
	}

	// 5. CloneDecisionRecord, CloneImprovementTask, CloneDecisionBrief, CloneDecisionFreshnessReport Wave 2A fields.
	dec := DecisionRecord{
		ID:                          "dec-w2a",
		AuditID:                     "aud-1",
		Outcome:                     DecisionPartialAccept,
		Rationale:                   "reason",
		AcceptedRecommendations:     []string{"rec-1"},
		RejectedAlternativeReasons:  map[string]string{"alt-1": "slow"},
		ContractBaseline:            []DecisionContractSignature{{Path: "api.go", FileSHA256: "h1"}},
		RequirementBaseline:         []DecisionContractSignature{{Path: "SPEC.md", FileSHA256: "h2"}},
		RequirementBaselineCaptured: true,
		CodeInventorySHA256:         "inv-sha",
		RecordDigest:                "dig",
		CreatedAt:                   now,
	}
	clonedDec := CloneDecisionRecord(dec)
	if !reflect.DeepEqual(dec, clonedDec) {
		t.Fatalf("CloneDecisionRecord Wave 2A mismatch: got %#v, want %#v", clonedDec, dec)
	}
	clonedDec.AcceptedRecommendations[0] = "mut-rec"
	clonedDec.RejectedAlternativeReasons["alt-1"] = "mut-reason"
	clonedDec.ContractBaseline[0].FileSHA256 = "mut-h1"
	clonedDec.RequirementBaseline[0].FileSHA256 = "mut-h2"
	if dec.AcceptedRecommendations[0] != "rec-1" || dec.RejectedAlternativeReasons["alt-1"] != "slow" ||
		dec.ContractBaseline[0].FileSHA256 != "h1" || dec.RequirementBaseline[0].FileSHA256 != "h2" {
		t.Fatalf("mutating cloned DecisionRecord mutated original: %#v", dec)
	}

	tsk := ImprovementTask{
		ID:                   "tsk-w2a",
		AuditID:              "aud-1",
		Revision:             1,
		Title:                "Task",
		AcceptedSolutionKeys: []string{"sol-1"},
		VerificationMode:     TaskVerifyIndependentReviewOnly,
		Status:               TaskOpen,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	clonedTsk := CloneImprovementTask(tsk)
	if !reflect.DeepEqual(tsk, clonedTsk) {
		t.Fatalf("CloneImprovementTask Wave 2A mismatch: got %#v, want %#v", clonedTsk, tsk)
	}
	clonedTsk.AcceptedSolutionKeys[0] = "mut-sol"
	if tsk.AcceptedSolutionKeys[0] != "sol-1" {
		t.Fatalf("mutating cloned ImprovementTask.AcceptedSolutionKeys mutated original: %#v", tsk)
	}

	brief := &DecisionBrief{
		DecisionAuthority:          "host_or_human_only",
		TradeoffComparison:         []DimensionComparisonRow{{Dimension: "correctness", ScoresByProposal: map[string]int{"p1": 5}, LeadingProposalID: "p1"}},
		AcceptedRecommendations:    []string{"rec-1"},
		RejectedAlternativeReasons: map[string]string{"alt-1": "slow"},
	}
	clonedBrief := CloneDecisionBrief(brief)
	if !reflect.DeepEqual(brief, clonedBrief) {
		t.Fatalf("CloneDecisionBrief mismatch: got %#v, want %#v", clonedBrief, brief)
	}
	clonedBrief.TradeoffComparison[0].ScoresByProposal["p1"] = 1
	clonedBrief.AcceptedRecommendations[0] = "mut-rec"
	clonedBrief.RejectedAlternativeReasons["alt-1"] = "mut-reason"
	if brief.TradeoffComparison[0].ScoresByProposal["p1"] != 5 ||
		brief.AcceptedRecommendations[0] != "rec-1" ||
		brief.RejectedAlternativeReasons["alt-1"] != "slow" {
		t.Fatalf("mutating cloned DecisionBrief mutated original: %#v", brief)
	}

	freshRep := &DecisionFreshnessReport{
		LiveCodeAuthoritative: true,
		Entries: []DecisionFreshnessStatus{
			{
				DecisionID:              "dec-w2a",
				SnapshotComparison:      "fresh",
				ContractComparison:      "unchanged",
				RequirementComparison:   "changed",
				RequirementsChanged:     true,
				ChangedRequirementPaths: []string{"SPEC.md"},
				CodeInventoryComparison: "unchanged",
				FreshnessVerified:       true,
			},
		},
	}
	clonedFresh := CloneDecisionFreshnessReport(freshRep)
	if !reflect.DeepEqual(freshRep, clonedFresh) {
		t.Fatalf("CloneDecisionFreshnessReport mismatch: got %#v, want %#v", clonedFresh, freshRep)
	}
	clonedFresh.Entries[0].ChangedRequirementPaths[0] = "MUT.md"
	if freshRep.Entries[0].ChangedRequirementPaths[0] != "SPEC.md" {
		t.Fatalf("mutating cloned DecisionFreshnessReport mutated original: %#v", freshRep)
	}
}

func TestPhase8RecommendationBucketNormalization(t *testing.T) {
	buckets := AllRecommendationBuckets()
	if len(buckets) != 4 {
		t.Fatalf("AllRecommendationBuckets() len = %d, want 4", len(buckets))
	}
	for _, b := range buckets {
		if !b.IsValid() || !IsValidRecommendationBucket(b) {
			t.Fatalf("RecommendationBucket %q expected valid", b)
		}
	}
	if IsValidRecommendationBucket("optional_improvement") || RecommendationBucket("").IsValid() {
		t.Fatalf("invalid RecommendationBucket unexpectedly reported valid")
	}
	// Legacy DiscoveryActionTier literals remain unchanged.
	if ActionTierMandatoryCorrection != "mandatory_correction" ||
		ActionTierOptionalImprovement != "optional_improvement" ||
		ActionTierSpeculativeIdea != "speculative_idea" {
		t.Fatalf("legacy DiscoveryActionTier literals drifted")
	}

	cases := []struct {
		raw  string
		want RecommendationBucket
	}{
		{"mandatory_correction", BucketMandatoryCorrection},
		{"  MANDATORY-CORRECTION ", BucketMandatoryCorrection},
		{"valuable_improvement", BucketValuableImprovement},
		{"optional_improvement", BucketValuableImprovement},
		{"product_opportunity", BucketProductOpportunity},
		{"product opportunity", BucketProductOpportunity},
		{"speculative_idea", BucketSpeculativeIdea},
		{"speculative_future_idea", BucketSpeculativeIdea},
		{"", ""},
		{"nonsense", ""},
	}
	for _, tc := range cases {
		if got := NormalizeRecommendationBucket(tc.raw); got != tc.want {
			t.Fatalf("NormalizeRecommendationBucket(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestCloneAndRoundTripPhase8IntelAndCollabTypes(t *testing.T) {
	now := time.Unix(1700005000, 0).UTC()
	t1 := now.Add(time.Minute)
	t2 := now.Add(2 * time.Minute)

	assertRoundTrip := func(t *testing.T, label string, src any, dst any) {
		t.Helper()
		raw, err := json.Marshal(src)
		if err != nil {
			t.Fatalf("%s: marshal: %v", label, err)
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			t.Fatalf("%s: unmarshal: %v", label, err)
		}
		got := reflect.ValueOf(dst).Elem().Interface()
		if !reflect.DeepEqual(src, got) {
			t.Fatalf("%s JSON round-trip mismatch:\n got:  %#v\n want: %#v", label, got, src)
		}
	}

	// 1. BusinessWorkflowStep, BusinessWorkflow, BusinessWorkflowGap, WorkflowScanCoverage & BusinessWorkflowMap.
	if got := CloneWorkflowScanCoverage(nil); got != nil {
		t.Fatalf("CloneWorkflowScanCoverage(nil) = %#v, want nil", got)
	}
	origBWM := &BusinessWorkflowMap{
		Workflows: []BusinessWorkflow{
			{
				ID:   "wf-1",
				Name: "OrderCheckout",
				Steps: []BusinessWorkflowStep{
					{
						Symbol:        "ChargeCard",
						Module:        "internal/payments",
						Kind:          "external_call",
						EvidenceRef:   "internal/payments/client.go:42",
						EpistemicTier: EpistemicStronglySupported,
						BoundaryKind:  "external_service",
						Uncertainties: []string{"retry policy configured dynamically"},
					},
				},
				EpistemicTier:     EpistemicStronglySupported,
				Uncertainties:     []string{"async webhook completion"},
				BoundaryCrossings: []string{"external_service:stripe"},
				ChainTruncated:    true,
			},
		},
		Gaps: []BusinessWorkflowGap{
			{
				ID:                "gap-p8",
				Kind:              WorkflowGapMissingIdempotency,
				Title:             "Payment retry lacks idempotency",
				Severity:          "high",
				EpistemicTier:     EpistemicInferred,
				EvidenceRefs:      []string{"internal/payments/client.go:42"},
				Uncertainties:     []string{"upstream dedupe unknown"},
				BoundaryCrossings: []string{"external_service"},
			},
		},
		ScanCoverage: &WorkflowScanCoverage{
			TotalCandidateFiles:          50,
			ScannedFileCount:             40,
			ScannedByLanguage:            map[string]int{"go": 35, "ts": 5},
			UnsupportedLanguageFileCount: 2,
			SkippedTestOrGeneratedCount:  3,
			SkippedByBudgetCount:         1,
			SkippedBySizeCount:           1,
			SkippedByDenyCount:           2,
			DeniedSubtreePruned:          true,
			SkippedUnreadableCount:       1,
			StaleFileCount:               0,
			ParseFailuresTotal:           1,
			ParseFailuresByLanguage:      map[string]int{"ts": 1},
			UnresolvedCallSiteCount:      4,
			InterfaceCallCount:           3,
			DynamicCallCount:             2,
			AsyncBoundaryCount:           1,
			ExternalServiceCallCount:     2,
			TruncatedChainCount:          1,
			OutputTruncated:              true,
			AbstainedByDetector:          map[string]string{"race": "incomplete_coverage"},
		},
	}
	clonedBWM := CloneBusinessWorkflowMap(origBWM)
	if !reflect.DeepEqual(origBWM, clonedBWM) {
		t.Fatalf("CloneBusinessWorkflowMap Phase 8 mismatch:\n got:  %#v\n want: %#v", clonedBWM, origBWM)
	}
	var decBWM BusinessWorkflowMap
	assertRoundTrip(t, "BusinessWorkflowMap(Phase8)", *origBWM, &decBWM)

	clonedBWM.Workflows[0].Steps[0].Uncertainties[0] = "mut-step-unc"
	clonedBWM.Workflows[0].Uncertainties[0] = "mut-wf-unc"
	clonedBWM.Workflows[0].BoundaryCrossings[0] = "mut-wf-bc"
	clonedBWM.Gaps[0].Uncertainties[0] = "mut-gap-unc"
	clonedBWM.Gaps[0].BoundaryCrossings[0] = "mut-gap-bc"
	clonedBWM.ScanCoverage.ScannedByLanguage["go"] = 999
	clonedBWM.ScanCoverage.ParseFailuresByLanguage["ts"] = 999
	clonedBWM.ScanCoverage.AbstainedByDetector["race"] = "mutated"
	if origBWM.Workflows[0].Steps[0].Uncertainties[0] != "retry policy configured dynamically" ||
		origBWM.Workflows[0].Uncertainties[0] != "async webhook completion" ||
		origBWM.Workflows[0].BoundaryCrossings[0] != "external_service:stripe" ||
		origBWM.Gaps[0].Uncertainties[0] != "upstream dedupe unknown" ||
		origBWM.Gaps[0].BoundaryCrossings[0] != "external_service" ||
		origBWM.ScanCoverage.ScannedByLanguage["go"] != 35 ||
		origBWM.ScanCoverage.ParseFailuresByLanguage["ts"] != 1 ||
		origBWM.ScanCoverage.AbstainedByDetector["race"] != "incomplete_coverage" {
		t.Fatalf("mutating cloned BusinessWorkflowMap Phase 8 fields mutated original")
	}

	// 2. DiscoveryOpportunity, DiscoveryRankingSummary, ImprovementReport, ModelReasoningSummary, EngineeringSummary.
	origOpp := DiscoveryOpportunity{
		ID:                   "opp-p8",
		Title:                "Add batch query endpoint",
		Perspective:          PerspectiveProductOpportunities,
		ActionTier:           ActionTierOptionalImprovement,
		Bucket:               BucketProductOpportunity,
		EpistemicTier:        EpistemicStronglySupported,
		WhatIsMissing:        "batch lookup",
		WhyItMatters:         "reduces N+1 RPCs",
		Problem:              "clients make sequential per-item calls",
		ImpactScope:          "internal/api",
		WhyWorthHandling:     "cuts p99 latency by 60%",
		Alternatives:         []string{"client-side caching", "GraphQL"},
		PotentialSideEffects: []string{"larger payload memory"},
		VerificationMethod:   "go test ./internal/api -run TestBatch",
	}
	clonedOpp := CloneDiscoveryOpportunity(origOpp)
	if !reflect.DeepEqual(origOpp, clonedOpp) {
		t.Fatalf("CloneDiscoveryOpportunity Phase 8 mismatch")
	}
	var decOpp DiscoveryOpportunity
	assertRoundTrip(t, "DiscoveryOpportunity(Phase8)", origOpp, &decOpp)
	clonedOpp.Alternatives[0] = "mut-alt"
	clonedOpp.PotentialSideEffects[0] = "mut-side"
	if origOpp.Alternatives[0] != "client-side caching" || origOpp.PotentialSideEffects[0] != "larger payload memory" {
		t.Fatalf("mutating cloned DiscoveryOpportunity Phase 8 slices mutated original")
	}

	origIR := ImprovementReport{
		WorkspaceHash: "ws-p8",
		ReadOnly:      true,
		AdvisoryOnly:  true,
		Items: []ImprovementItem{
			{
				ID:                   "imp-p8",
				Category:             "architectural_degradation",
				Title:                "Split monolith handler",
				ActionTier:           ActionTierOptionalImprovement,
				Bucket:               BucketValuableImprovement,
				SourceKind:           "static_analysis",
				EpistemicTier:        EpistemicStronglySupported,
				Summary:              "Oversized handler file",
				Problem:              "handler.go exceeds 1200 lines",
				ImpactScope:          "internal/mcp",
				WhyWorthHandling:     "improves testability",
				Alternatives:         []string{"extract sub-handlers"},
				ImplementationCost:   2,
				EstimatedCost:        "medium",
				PotentialSideEffects: []string{"file moves"},
				VerificationMethod:   "go test ./internal/mcp",
				PriorityScore:        7.5,
			},
		},
		RankingSummary: &DiscoveryRankingSummary{
			MandatoryCorrections: 1,
			OptionalImprovements: 3,
			ValuableImprovements: 2,
			ProductOpportunities: 1,
			SpeculativeIdeas:     1,
			PrunedLowValueCount:  2,
		},
		DeepModeExecuted: true,
		DeepModeStages: []DeepImproveStageStatus{
			{Stage: "primary_analysis", Status: "executed", ModelAlias: "claude", ModelFamily: "anthropic", ItemsProduced: 3},
		},
		ModelDisagreements: []ModelDisagreement{
			{
				ID:              "dis-1",
				Topic:           "caching strategy",
				TargetID:        "imp-p8",
				Stance:          "CHALLENGE",
				PrimaryModel:    "claude",
				PeerModel:       "gpt",
				PrimaryPosition: "use in-memory LRU",
				PeerPosition:    "avoid cache until profiled",
				EvidenceRefs:    []string{"internal/mcp/server.go:10"},
				Resolution:      "refined to bounded cache",
			},
		},
		PrimaryAdjudications: []ProposalAdjudication{
			{
				ProposalID:             "prop-1",
				Title:                  "Bounded cache",
				ProposedBy:             "gpt",
				Disposition:            "refined",
				Rationale:              "evidence shows bounded memory",
				EvidenceVerified:       true,
				EvidenceRefs:           []string{"internal/mcp/server.go:10"},
				ResolvedDisagreementID: "dis-1",
				Bucket:                 BucketValuableImprovement,
				ActionTier:             ActionTierOptionalImprovement,
			},
		},
		SuppressedRecommendations: []SuppressedRecommendation{
			{
				OpportunityID:          "opp-sup",
				Title:                  "Already accepted",
				SuppressedByDecisionID: "dec-1",
				Reason:                 "accepted previously",
				AcceptanceReason:       "tracked in task-1",
			},
		},
		SuggestedTasks: []SuggestedImprovementTask{
			{
				Title:                 "Extract handler helpers",
				Description:           "Split handler",
				ActionTier:            ActionTierOptionalImprovement,
				Bucket:                BucketValuableImprovement,
				VerificationMethod:    "go test ./internal/mcp",
				DependsOnSuggestedIDs: []string{"sug-0"},
			},
		},
		KnowledgeQuality: KnowledgeQualityReport{
			HistoricalTradeoffs: []HistoricalTradeoffSummary{
				{
					DecisionID:        "dec-1",
					Outcome:           "PARTIAL_ACCEPT",
					Rationale:         "balanced",
					AcceptanceReasons: map[string]string{"rec-1": "low risk"},
					RejectionReasons:  map[string]string{"alt-1": "high lock contention"},
				},
			},
			RecurringRootCauses: []RecurringRootCauseSummary{
				{RootCause: "missing nil guard", Category: "reliability", Occurrences: 3, AffectedPaths: []string{"a.go"}, Module: "internal/core"},
			},
			ArchitecturalTrend: &ArchitecturalTrendSummary{
				Status:                   "degrading",
				SnapshotsCompared:        4,
				OversizedFileDelta:       2,
				HighCouplingModuleDelta:  1,
				UntestedModuleRatioDelta: 0.05,
				UnresolvedImportDelta:    0.02,
				Summary:                  "2 more oversized files",
			},
			RepeatedRollbackTaskCount:         1,
			RollbackHotspotModules:            []string{"internal/core"},
			BaselineDriftCount:                2,
			UnimplementedBaselineRequirements: []string{"REQ-42"},
		},
		GeneratedAt: now,
	}
	clonedIR := CloneImprovementReport(origIR)
	if !reflect.DeepEqual(origIR, clonedIR) {
		t.Fatalf("CloneImprovementReport Phase 8 mismatch:\n got:  %#v\n want: %#v", clonedIR, origIR)
	}
	var decIR ImprovementReport
	assertRoundTrip(t, "ImprovementReport(Phase8)", origIR, &decIR)

	clonedIR.Items[0].Alternatives[0] = "mut"
	clonedIR.Items[0].PotentialSideEffects[0] = "mut"
	clonedIR.RankingSummary.ValuableImprovements = 99
	clonedIR.DeepModeStages[0].Status = "failed"
	clonedIR.ModelDisagreements[0].EvidenceRefs[0] = "mut-ev"
	clonedIR.PrimaryAdjudications[0].EvidenceRefs[0] = "mut-adj"
	clonedIR.SuggestedTasks[0].DependsOnSuggestedIDs[0] = "mut-dep"
	clonedIR.KnowledgeQuality.HistoricalTradeoffs[0].AcceptanceReasons["rec-1"] = "mut"
	clonedIR.KnowledgeQuality.HistoricalTradeoffs[0].RejectionReasons["alt-1"] = "mut"
	clonedIR.KnowledgeQuality.RecurringRootCauses[0].AffectedPaths[0] = "mut.go"
	clonedIR.KnowledgeQuality.ArchitecturalTrend.Status = "improving"
	clonedIR.KnowledgeQuality.RollbackHotspotModules[0] = "mut-mod"
	clonedIR.KnowledgeQuality.UnimplementedBaselineRequirements[0] = "MUT-REQ"

	if origIR.Items[0].Alternatives[0] != "extract sub-handlers" ||
		origIR.Items[0].PotentialSideEffects[0] != "file moves" ||
		origIR.RankingSummary.ValuableImprovements != 2 ||
		origIR.DeepModeStages[0].Status != "executed" ||
		origIR.ModelDisagreements[0].EvidenceRefs[0] != "internal/mcp/server.go:10" ||
		origIR.PrimaryAdjudications[0].EvidenceRefs[0] != "internal/mcp/server.go:10" ||
		origIR.SuggestedTasks[0].DependsOnSuggestedIDs[0] != "sug-0" ||
		origIR.KnowledgeQuality.HistoricalTradeoffs[0].AcceptanceReasons["rec-1"] != "low risk" ||
		origIR.KnowledgeQuality.HistoricalTradeoffs[0].RejectionReasons["alt-1"] != "high lock contention" ||
		origIR.KnowledgeQuality.RecurringRootCauses[0].AffectedPaths[0] != "a.go" ||
		origIR.KnowledgeQuality.ArchitecturalTrend.Status != "degrading" ||
		origIR.KnowledgeQuality.RollbackHotspotModules[0] != "internal/core" ||
		origIR.KnowledgeQuality.UnimplementedBaselineRequirements[0] != "REQ-42" {
		t.Fatalf("mutating cloned ImprovementReport Phase 8 fields mutated original")
	}

	// 3. ModelReasoningSummary & EngineeringSummary (DeveloperSummary) Phase 8 fields.
	origMRS := &ModelReasoningSummary{
		Mode:                "independent_multi_model",
		StaticFactCount:     10,
		StaticInferredCount: 4,
		Disagreements:       origIR.ModelDisagreements,
		Adjudications:       origIR.PrimaryAdjudications,
	}
	clonedMRS := CloneModelReasoningSummary(origMRS)
	if !reflect.DeepEqual(origMRS, clonedMRS) {
		t.Fatalf("CloneModelReasoningSummary Phase 8 mismatch")
	}
	var decMRS ModelReasoningSummary
	assertRoundTrip(t, "ModelReasoningSummary(Phase8)", *origMRS, &decMRS)
	clonedMRS.Disagreements[0].EvidenceRefs[0] = "mut-mrs-dis"
	clonedMRS.Adjudications[0].EvidenceRefs[0] = "mut-mrs-adj"
	if origMRS.Disagreements[0].EvidenceRefs[0] != "internal/mcp/server.go:10" ||
		origMRS.Adjudications[0].EvidenceRefs[0] != "internal/mcp/server.go:10" {
		t.Fatalf("mutating cloned ModelReasoningSummary Phase 8 slices mutated original")
	}

	origES := &EngineeringSummary{
		Understood:             "Analyzed workspace",
		VerifiedCount:          5,
		StronglySupportedCount: 3,
		InferredCount:          2,
		SpeculativeCount:       1,
		DisagreementHighlights: []string{"dis-1: caching"},
		AdjudicationHighlights: []string{"prop-1: refined"},
	}
	clonedES := CloneEngineeringSummary(origES)
	if !reflect.DeepEqual(origES, clonedES) {
		t.Fatalf("CloneEngineeringSummary Phase 8 mismatch")
	}
	var decES EngineeringSummary
	assertRoundTrip(t, "EngineeringSummary(Phase8)", *origES, &decES)
	clonedES.DisagreementHighlights[0] = "mut-d"
	clonedES.AdjudicationHighlights[0] = "mut-a"
	if origES.DisagreementHighlights[0] != "dis-1: caching" || origES.AdjudicationHighlights[0] != "prop-1: refined" {
		t.Fatalf("mutating cloned EngineeringSummary Phase 8 slices mutated original")
	}

	// 4. ProjectKnowledgeGraph.QualityHistory & CrossSessionRef & AcceptedMemoryEntry.
	origPKG := ProjectKnowledgeGraph{
		WorkspaceHash: "ws-qh",
		QualityHistory: []GraphQualitySnapshot{
			{
				SyncedAt:                      now,
				FileCount:                     25,
				OversizedFileCount:            2,
				MaxFileLines:                  950,
				HighCouplingModuleCount:       1,
				UntestedModuleRatio:           0.2,
				SemanticEdgeDensity:           1.5,
				UnresolvedInternalImportRatio: 0.05,
			},
		},
		SyncedAt: now,
	}
	clonedPKG := CloneProjectKnowledgeGraph(origPKG)
	if !reflect.DeepEqual(origPKG, clonedPKG) {
		t.Fatalf("CloneProjectKnowledgeGraph QualityHistory mismatch")
	}
	var decPKG ProjectKnowledgeGraph
	assertRoundTrip(t, "ProjectKnowledgeGraph(Phase8)", origPKG, &decPKG)
	clonedPKG.QualityHistory[0].OversizedFileCount = 99
	if origPKG.QualityHistory[0].OversizedFileCount != 2 {
		t.Fatalf("mutating cloned QualityHistory mutated original")
	}

	origRef := CrossSessionRef{
		Kind:               "finding",
		SourceAuditID:      "aud-1",
		CanonicalID:        "f-1",
		RootCause:          "unchecked error",
		FindingCategory:    "reliability",
		LastFailureSummary: "nil deref in handler",
		RecordedAt:         now,
	}
	clonedRef := CloneCrossSessionRef(origRef)
	if !reflect.DeepEqual(origRef, clonedRef) {
		t.Fatalf("CloneCrossSessionRef Phase 8 mismatch")
	}
	var decRef CrossSessionRef
	assertRoundTrip(t, "CrossSessionRef(Phase8)", origRef, &decRef)

	origAcc := AcceptedMemoryEntry{
		DecisionID:       "dec-1",
		Rationale:        "low risk fix",
		AcceptanceReason: "approved by lead",
	}
	clonedAcc := CloneAcceptedMemoryEntry(origAcc)
	if !reflect.DeepEqual(origAcc, clonedAcc) {
		t.Fatalf("CloneAcceptedMemoryEntry Phase 8 mismatch")
	}
	var decAcc AcceptedMemoryEntry
	assertRoundTrip(t, "AcceptedMemoryEntry(Phase8)", origAcc, &decAcc)

	// 5. DecisionRecord.AcceptedRecommendationReasons, ImprovementTask.Milestones & TaskWorkflowCoordination.
	origDec := DecisionRecord{
		ID:                            "dec-p8",
		AuditID:                       "aud-1",
		Outcome:                       DecisionAccept,
		Rationale:                     "accepted",
		AcceptedRecommendationReasons: map[string]string{"rec-1": "clear win"},
		RecordDigest:                  "dig",
		CreatedAt:                     now,
	}
	clonedDec := CloneDecisionRecord(origDec)
	if !reflect.DeepEqual(origDec, clonedDec) {
		t.Fatalf("CloneDecisionRecord Phase 8 mismatch")
	}
	clonedDec.AcceptedRecommendationReasons["rec-1"] = "mutated"
	if origDec.AcceptedRecommendationReasons["rec-1"] != "clear win" {
		t.Fatalf("mutating cloned DecisionRecord.AcceptedRecommendationReasons mutated original")
	}

	if got := CloneTaskVerificationMilestones(nil); got != nil {
		t.Fatalf("CloneTaskVerificationMilestones(nil) = %#v, want nil", got)
	}
	if got := CloneTaskWorkflowCoordination(nil); got != nil {
		t.Fatalf("CloneTaskWorkflowCoordination(nil) = %#v, want nil", got)
	}

	milestones := &TaskVerificationMilestones{
		CodeModified:            true,
		CodeModifiedSnapshotSHA: "snap-1",
		CodeModifiedRevision:    2,
		CodeModifiedAt:          &now,
		TestsStatus:             "passed",
		TestsPassed:             true,
		TestsMode:               "materialized_command",
		TestsSnapshotSHA:        "snap-1",
		TestsRevision:           2,
		TestsCommandIDs:         []string{"go-test"},
		TestsPassedAt:           &t1,
		IndependentReviewPassed: true,
		ReReviewAuditID:         "aud-re",
		ReviewerModel:           "codex-gpt",
		ReviewSnapshotSHA:       "snap-1",
		ReviewRevision:          2,
		ReviewPassedAt:          &t2,
	}
	origTask := ImprovementTask{
		ID:                  "tsk-p8",
		AuditID:             "aud-1",
		Revision:            2,
		Title:               "Task with milestones",
		VerificationMode:    TaskVerifyServerCommandAndReview,
		Status:              TaskImplemented,
		HostLifecycleStatus: "paused",
		HostLifecycleReason: "waiting on dependency",
		Milestones:          milestones,
		CreatedAt:           now,
		UpdatedAt:           t2,
	}
	clonedTask := CloneImprovementTask(origTask)
	if !reflect.DeepEqual(origTask, clonedTask) {
		t.Fatalf("CloneImprovementTask Phase 8 mismatch:\n got:  %#v\n want: %#v", clonedTask, origTask)
	}
	var decTask ImprovementTask
	assertRoundTrip(t, "ImprovementTask(Phase8)", origTask, &decTask)
	if clonedTask.Milestones == origTask.Milestones ||
		clonedTask.Milestones.CodeModifiedAt == origTask.Milestones.CodeModifiedAt ||
		clonedTask.Milestones.TestsPassedAt == origTask.Milestones.TestsPassedAt ||
		clonedTask.Milestones.ReviewPassedAt == origTask.Milestones.ReviewPassedAt {
		t.Fatalf("expected distinct milestone and timestamp pointers")
	}
	clonedTask.Milestones.TestsCommandIDs[0] = "mut-cmd"
	*clonedTask.Milestones.CodeModifiedAt = now.Add(time.Hour)
	*clonedTask.Milestones.TestsPassedAt = now.Add(2 * time.Hour)
	*clonedTask.Milestones.ReviewPassedAt = now.Add(3 * time.Hour)
	if origTask.Milestones.TestsCommandIDs[0] != "go-test" ||
		!origTask.Milestones.CodeModifiedAt.Equal(now) ||
		!origTask.Milestones.TestsPassedAt.Equal(t1) ||
		!origTask.Milestones.ReviewPassedAt.Equal(t2) {
		t.Fatalf("mutating cloned ImprovementTask.Milestones mutated original")
	}

	origCoord := &TaskWorkflowCoordination{
		ReadyTaskIDs:     []string{"tsk-1"},
		BlockedTasks:     map[string][]string{"tsk-2": {"tsk-1"}},
		TopologicalOrder: []string{"tsk-1", "tsk-2"},
		PerTaskGuidance: map[string]TaskActionGuidance{
			"tsk-2": {
				TaskID:           "tsk-2",
				Status:           TaskOpen,
				Ready:            false,
				BlockedBy:        []string{"tsk-1"},
				Milestones:       milestones,
				NextStep:         "wait for tsk-1",
				ReReviewPlanText: "verify tsk-2 changes",
			},
		},
	}
	clonedCoord := CloneTaskWorkflowCoordination(origCoord)
	if !reflect.DeepEqual(origCoord, clonedCoord) {
		t.Fatalf("CloneTaskWorkflowCoordination mismatch:\n got:  %#v\n want: %#v", clonedCoord, origCoord)
	}
	var decCoord TaskWorkflowCoordination
	assertRoundTrip(t, "TaskWorkflowCoordination(Phase8)", *origCoord, &decCoord)
	clonedCoord.ReadyTaskIDs[0] = "mut-ready"
	clonedCoord.BlockedTasks["tsk-2"][0] = "mut-blk"
	clonedCoord.TopologicalOrder[0] = "mut-topo"
	g2 := clonedCoord.PerTaskGuidance["tsk-2"]
	g2.BlockedBy[0] = "mut-guidance-blk"
	g2.Milestones.TestsCommandIDs[0] = "mut-guidance-cmd"
	clonedCoord.PerTaskGuidance["tsk-2"] = g2
	if origCoord.ReadyTaskIDs[0] != "tsk-1" ||
		origCoord.BlockedTasks["tsk-2"][0] != "tsk-1" ||
		origCoord.TopologicalOrder[0] != "tsk-1" ||
		origCoord.PerTaskGuidance["tsk-2"].BlockedBy[0] != "tsk-1" ||
		origCoord.PerTaskGuidance["tsk-2"].Milestones.TestsCommandIDs[0] != "go-test" {
		t.Fatalf("mutating cloned TaskWorkflowCoordination mutated original")
	}
}

func TestPhase9ReasoningExecutionStatusLabelsAndValidation(t *testing.T) {
	all := AllReasoningExecutionStatuses()
	if len(all) != 7 {
		t.Fatalf("AllReasoningExecutionStatuses() len = %d, want 7", len(all))
	}
	wantLabels := map[ReasoningExecutionStatus]string{
		ReasoningStatusStaticOnly:          "Static Only",
		ReasoningStatusSingleModel:         "Single Model",
		ReasoningStatusMultiModel:          "Multi-Model",
		ReasoningStatusDeepImprovement:     "Deep Improvement",
		ReasoningStatusDegraded:            "Degraded",
		ReasoningStatusProviderUnavailable: "Provider Unavailable",
		ReasoningStatusBudgetExhausted:     "Budget Exhausted",
	}
	for _, st := range all {
		if !st.IsValid() {
			t.Fatalf("ReasoningExecutionStatus %q expected valid", st)
		}
		if got, want := st.Label(), wantLabels[st]; got != want {
			t.Fatalf("ReasoningExecutionStatus(%q).Label() = %q, want %q", st, got, want)
		}
	}
	for _, bad := range []ReasoningExecutionStatus{"", "unknown", "STATIC_ONLY", "deep"} {
		if bad.IsValid() {
			t.Fatalf("ReasoningExecutionStatus %q unexpectedly valid", bad)
		}
		if got := bad.Label(); got != "" {
			t.Fatalf("ReasoningExecutionStatus(%q).Label() = %q, want empty", bad, got)
		}
	}
}

func TestCloneAndRoundTripPhase9IntelAndCollabTypes(t *testing.T) {
	now := time.Unix(1700009000, 0).UTC()

	assertRoundTrip := func(t *testing.T, label string, src any, dst any) {
		t.Helper()
		raw, err := json.Marshal(src)
		if err != nil {
			t.Fatalf("%s: marshal: %v", label, err)
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			t.Fatalf("%s: unmarshal: %v", label, err)
		}
		got := reflect.ValueOf(dst).Elem().Interface()
		if !reflect.DeepEqual(src, got) {
			t.Fatalf("%s JSON round-trip mismatch:\n got:  %#v\n want: %#v", label, got, src)
		}
	}

	// 1. FilteredOpportunityDecision nil/empty preservation and deep cloning.
	if got := CloneFilteredOpportunityDecisions(nil); got != nil {
		t.Fatalf("CloneFilteredOpportunityDecisions(nil) = %#v, want nil", got)
	}
	if empty := CloneFilteredOpportunityDecisions([]FilteredOpportunityDecision{}); empty == nil || len(empty) != 0 {
		t.Fatalf("CloneFilteredOpportunityDecisions(empty) = %#v, want non-nil empty", empty)
	}

	filtered := FilteredOpportunityDecision{
		ID:                 "opp-filt-1",
		Title:              "Redundant wrapper helper",
		Bucket:             BucketProductOpportunity,
		Disposition:        "rejected",
		ReasonCodes:        []string{"duplicate_capability", "high_maintenance_cost"},
		Rationale:          "existing helper already covers this path",
		SimplerAlternative: "reuse internal/util.Normalize",
		OverlappingRefs:    []string{"internal/util/norm.go:12"},
	}

	// 2. DiscoveryOpportunity Phase 9 fields + deep clone + JSON round-trip.
	origOpp := DiscoveryOpportunity{
		ID:                        "opp-p9",
		Title:                     "Unify retry backoff",
		Perspective:               PerspectiveReliability,
		ActionTier:                ActionTierOptionalImprovement,
		Bucket:                    BucketValuableImprovement,
		EpistemicTier:             EpistemicStronglySupported,
		WhatIsMissing:             "shared jitter policy",
		WhyItMatters:              "prevents thundering herd",
		UserValue:                 4,
		EngineeringImpact:         4,
		ImplementationCost:        2,
		TechnicalRisk:             1,
		FunctionalImpact:          4,
		MaintenanceCost:           2,
		ExistingCapabilityOverlap: "partial",
		OverlappingCapabilityRefs: []string{"internal/engine/retry.go:25"},
		TimingUrgency:             "next_milestone",
		UrgencyRationale:          "needed before multi-provider burst load",
		SimplerAlternative:        "add jitter parameter to existing retry helper",
		JudgmentFlags:             []string{"partial_overlap", "simpler_alternative_available"},
		Disposition:               "recommended",
		DispositionReason:         "high reliability gain with minimal code",
		Confidence:                0.85,
		PriorityScore:             7.8,
	}
	clonedOpp := CloneDiscoveryOpportunity(origOpp)
	if !reflect.DeepEqual(origOpp, clonedOpp) {
		t.Fatalf("CloneDiscoveryOpportunity Phase 9 mismatch")
	}
	var decOpp DiscoveryOpportunity
	assertRoundTrip(t, "DiscoveryOpportunity(Phase9)", origOpp, &decOpp)
	clonedOpp.OverlappingCapabilityRefs[0] = "mut.go:1"
	clonedOpp.JudgmentFlags[0] = "mut_flag"
	if origOpp.OverlappingCapabilityRefs[0] != "internal/engine/retry.go:25" ||
		origOpp.JudgmentFlags[0] != "partial_overlap" {
		t.Fatalf("mutating cloned DiscoveryOpportunity Phase 9 slices mutated original")
	}

	// 3. DiscoveryRankingSummary.FilteredOpportunities + ImprovementItem + ImprovementReport.
	origIR := ImprovementReport{
		WorkspaceHash: "ws-p9",
		ReadOnly:      true,
		AdvisoryOnly:  true,
		Items: []ImprovementItem{
			{
				ID:                        "imp-p9",
				Category:                  "simplification",
				Title:                     "Consolidate config defaults",
				ActionTier:                ActionTierOptionalImprovement,
				Bucket:                    BucketValuableImprovement,
				EpistemicTier:             EpistemicStronglySupported,
				Summary:                   "Two duplicate default helpers exist",
				UserValue:                 3,
				EngineeringImpact:         4,
				ImplementationCost:        2,
				TechnicalRisk:             1,
				DependencyImpact:          2,
				Confidence:                0.9,
				FunctionalImpact:          3,
				MaintenanceCost:           1,
				ExistingCapabilityOverlap: "partial",
				OverlappingCapabilityRefs: []string{"internal/config/config.go:154"},
				TimingUrgency:             "now",
				UrgencyRationale:          "prevents config drift in active phase",
				SimplerAlternative:        "share DefaultConfig helper",
				JudgmentFlags:             []string{"low_risk_win"},
				Disposition:               "recommended",
				DispositionReason:         "reduces maintenance burden",
				PriorityScore:             7.4,
			},
		},
		RankingSummary: &DiscoveryRankingSummary{
			MandatoryCorrections:  0,
			OptionalImprovements:  1,
			ValuableImprovements:  1,
			ProductOpportunities:  0,
			SpeculativeIdeas:      0,
			FilteredOpportunities: []FilteredOpportunityDecision{filtered},
		},
		FilteredOpportunities:      []FilteredOpportunityDecision{filtered},
		ReasoningStatus:            ReasoningStatusDeepImprovement,
		ReasoningStatusLabel:       ReasoningStatusDeepImprovement.Label(),
		ReasoningStatusExplanation: "Executed 4-stage deep improvement workflow.",
		DeeperReasoningHint:        "Deep improvement already active.",
		GeneratedAt:                now,
	}
	clonedIR := CloneImprovementReport(origIR)
	if !reflect.DeepEqual(origIR, clonedIR) {
		t.Fatalf("CloneImprovementReport Phase 9 mismatch:\n got:  %#v\n want: %#v", clonedIR, origIR)
	}
	var decIR ImprovementReport
	assertRoundTrip(t, "ImprovementReport(Phase9)", origIR, &decIR)

	clonedIR.Items[0].OverlappingCapabilityRefs[0] = "mut-imp-ref"
	clonedIR.Items[0].JudgmentFlags[0] = "mut-imp-flag"
	clonedIR.RankingSummary.FilteredOpportunities[0].ReasonCodes[0] = "mut-rank-rc"
	clonedIR.RankingSummary.FilteredOpportunities[0].OverlappingRefs[0] = "mut-rank-ref"
	clonedIR.FilteredOpportunities[0].ReasonCodes[0] = "mut-rep-rc"
	clonedIR.FilteredOpportunities[0].OverlappingRefs[0] = "mut-rep-ref"
	if origIR.Items[0].OverlappingCapabilityRefs[0] != "internal/config/config.go:154" ||
		origIR.Items[0].JudgmentFlags[0] != "low_risk_win" ||
		origIR.RankingSummary.FilteredOpportunities[0].ReasonCodes[0] != "duplicate_capability" ||
		origIR.RankingSummary.FilteredOpportunities[0].OverlappingRefs[0] != "internal/util/norm.go:12" ||
		origIR.FilteredOpportunities[0].ReasonCodes[0] != "duplicate_capability" ||
		origIR.FilteredOpportunities[0].OverlappingRefs[0] != "internal/util/norm.go:12" {
		t.Fatalf("mutating cloned ImprovementReport Phase 9 slices mutated original")
	}

	// 4. WorkflowScanCoverage Phase 9 fields + EngineeringSummary & ModelReasoningSummary status fields.
	origCov := &WorkflowScanCoverage{
		TotalCandidateFiles:            25,
		ScannedFileCount:               20,
		SchemaOrInfraFileCount:         3,
		SchemaOrInfraPaths:             []string{"migrations/001_init.sql", "infra/main.tf"},
		HasUninspectedSchemaOrInfra:    true,
		SchemaOrInfraMayAffectWorkflow: true,
		FocusInvalidOrEmpty:            true,
	}
	clonedCov := CloneWorkflowScanCoverage(origCov)
	if !reflect.DeepEqual(origCov, clonedCov) {
		t.Fatalf("CloneWorkflowScanCoverage Phase 9 mismatch")
	}
	var decCov WorkflowScanCoverage
	assertRoundTrip(t, "WorkflowScanCoverage(Phase9)", *origCov, &decCov)
	clonedCov.SchemaOrInfraPaths[0] = "mut.sql"
	if origCov.SchemaOrInfraPaths[0] != "migrations/001_init.sql" {
		t.Fatalf("mutating cloned WorkflowScanCoverage.SchemaOrInfraPaths mutated original")
	}

	origES := &EngineeringSummary{
		Understood:                 "Static graph analysis complete.",
		ReasoningStatus:            ReasoningStatusStaticOnly,
		ReasoningStatusLabel:       ReasoningStatusStaticOnly.Label(),
		ReasoningStatusExplanation: "Static analysis ran at $0 with no model calls.",
		DeeperReasoningHint:        "Pass use_model=true or deep_mode=true for model reasoning.",
	}
	if !reflect.DeepEqual(origES, CloneEngineeringSummary(origES)) {
		t.Fatalf("CloneEngineeringSummary Phase 9 mismatch")
	}
	var decES EngineeringSummary
	assertRoundTrip(t, "EngineeringSummary(Phase9)", *origES, &decES)

	origMRS := &ModelReasoningSummary{
		Mode:                       "static_only_degraded",
		ReasoningStatus:            ReasoningStatusBudgetExhausted,
		ReasoningStatusLabel:       ReasoningStatusBudgetExhausted.Label(),
		ReasoningStatusExplanation: "Workspace reasoning budget exhausted.",
		DeeperReasoningHint:        "Raise cost_budget_usd to enable deeper passes.",
	}
	if !reflect.DeepEqual(origMRS, CloneModelReasoningSummary(origMRS)) {
		t.Fatalf("CloneModelReasoningSummary Phase 9 mismatch")
	}
	var decMRS ModelReasoningSummary
	assertRoundTrip(t, "ModelReasoningSummary(Phase9)", *origMRS, &decMRS)

	// 5. ImprovementTask & TaskApprovalRecord Phase 9 provenance/opt-in fields.
	origTask := ImprovementTask{
		ID:                               "tsk-p9",
		AuditID:                          "aud-p9",
		Revision:                         1,
		Title:                            "Add optional batch export",
		TaskOriginClass:                  TaskOriginOptionalProductOpportunity,
		SourceOpportunityID:              "opp-prod-1",
		RecommendationBucket:             BucketProductOpportunity,
		OptionalProductOpportunity:       true,
		OptionalOpportunityOptInVerified: true,
		OptionalOpportunityOptInDigest:   "optin_sha256_deadbeef",
		OptionalOpportunityOptInAt:       "2026-12-08T16:00:00Z",
		OriginScopeFiles:                 []string{"internal/cli/export.go"},
		VerificationMode:                 TaskVerifyServerCommandAndReview,
		Status:                           TaskOpen,
		CreatedAt:                        now,
		UpdatedAt:                        now,
	}
	clonedTask := CloneImprovementTask(origTask)
	if !reflect.DeepEqual(origTask, clonedTask) {
		t.Fatalf("CloneImprovementTask Phase 9 mismatch")
	}
	var decTask ImprovementTask
	assertRoundTrip(t, "ImprovementTask(Phase9)", origTask, &decTask)
	clonedTask.OriginScopeFiles[0] = "mut-scope.go"
	if origTask.OriginScopeFiles[0] != "internal/cli/export.go" {
		t.Fatalf("mutating cloned ImprovementTask.OriginScopeFiles mutated original")
	}

	origApproval := TaskApprovalRecord{
		ApprovalID:          "tapr_p9",
		WorkspaceHash:       "ws-hash",
		CanonicalWorkspace:  "/repo",
		AuditID:             "aud-p9",
		TaskID:              "tsk-p9",
		TaskRevision:        1,
		AffectedFilesDigest: "aff-sha",
		OptInOptional:       true,
		TaskOriginClass:     TaskOriginOptionalProductOpportunity,
		ScopeFiles:          []string{"internal/cli/export.go"},
		ApprovedBy:          "operator",
		Reason:              "explicitly opt in to product opportunity",
		ApprovedAt:          now,
		ExpiresAt:           now.Add(time.Hour),
		RecordDigest:        "rec-sha",
	}
	clonedApproval := CloneTaskApprovalRecord(origApproval)
	if !reflect.DeepEqual(origApproval, clonedApproval) {
		t.Fatalf("CloneTaskApprovalRecord Phase 9 mismatch")
	}
	var decApproval TaskApprovalRecord
	assertRoundTrip(t, "TaskApprovalRecord(Phase9)", origApproval, &decApproval)
	clonedApproval.ScopeFiles[0] = "mut-approval.go"
	if origApproval.ScopeFiles[0] != "internal/cli/export.go" {
		t.Fatalf("mutating cloned TaskApprovalRecord.ScopeFiles mutated original")
	}

	// 6. AlternativeDimensionScores, AlternativeEvaluation, and DecisionBrief Phase 9 fields.
	origEval := &AlternativeEvaluation{
		Dimensions: AlternativeDimensionScores{
			Correctness:           5,
			Simplicity:            4,
			Maintainability:       5,
			LongTermComplexity:    4,
			UserImpact:            5,
			MigrationRequirements: 5,
			Reversibility:         5,
			EvidenceQuality:       4,
		},
		SupportingEvidence:             []string{"internal/types/intel.go:1"},
		ExistingAlternativesConsidered: []string{"extend existing DTO", "create v2 endpoint"},
		MigrationPlan:                  "Zero-downtime additive omitempty rollout.",
		ReversibilityNotes:             "Remove optional fields without breaking clients.",
		EvidenceUncertaintySummary:     "Benchmarks verified locally; production latency inferred.",
	}
	clonedEval := CloneAlternativeEvaluation(origEval)
	if !reflect.DeepEqual(origEval, clonedEval) {
		t.Fatalf("CloneAlternativeEvaluation Phase 9 mismatch")
	}
	var decEval AlternativeEvaluation
	assertRoundTrip(t, "AlternativeEvaluation(Phase9)", *origEval, &decEval)
	clonedEval.ExistingAlternativesConsidered[0] = "mut-alt-considered"
	if origEval.ExistingAlternativesConsidered[0] != "extend existing DTO" {
		t.Fatalf("mutating cloned AlternativeEvaluation.ExistingAlternativesConsidered mutated original")
	}

	origBrief := &DecisionBrief{
		DecisionAuthority: "host_or_human_only",
		DecisionID:        "dec-p9",
		Outcome:           DecisionAccept,
		TradeoffComparison: []DimensionComparisonRow{
			{Dimension: "correctness", ScoresByProposal: map[string]int{"p1": 5}, LeadingProposalID: "p1"},
		},
		JudgmentComparison: []DimensionComparisonRow{
			{Dimension: "reversibility", ScoresByProposal: map[string]int{"p1": 5, "p2": 2}, LeadingProposalID: "p1", TradeoffNote: "additive rollout is trivial to revert"},
		},
		AcceptedRecommendations:       []string{"p1"},
		AcceptedRecommendationReasons: map[string]string{"p1": "highest reversibility and zero migration risk"},
	}
	clonedBrief := CloneDecisionBrief(origBrief)
	if !reflect.DeepEqual(origBrief, clonedBrief) {
		t.Fatalf("CloneDecisionBrief Phase 9 mismatch")
	}
	var decBrief DecisionBrief
	assertRoundTrip(t, "DecisionBrief(Phase9)", *origBrief, &decBrief)
	clonedBrief.JudgmentComparison[0].ScoresByProposal["p1"] = 1
	clonedBrief.AcceptedRecommendationReasons["p1"] = "mutated"
	if origBrief.JudgmentComparison[0].ScoresByProposal["p1"] != 5 ||
		origBrief.AcceptedRecommendationReasons["p1"] != "highest reversibility and zero migration risk" {
		t.Fatalf("mutating cloned DecisionBrief Phase 9 fields mutated original")
	}
}

func TestCloneAndRoundTripPhase10Types(t *testing.T) {
	now := time.Unix(1700010000, 0).UTC()
	exp := now.Add(4 * time.Hour)
	revAt := now.Add(30 * time.Minute)
	delAt := now.Add(2 * time.Minute)
	recAt := now.Add(3 * time.Minute)

	assertRoundTrip := func(t *testing.T, label string, src any, dst any) {
		t.Helper()
		raw, err := json.Marshal(src)
		if err != nil {
			t.Fatalf("%s: marshal: %v", label, err)
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			t.Fatalf("%s: unmarshal: %v", label, err)
		}
		got := reflect.ValueOf(dst).Elem().Interface()
		if !reflect.DeepEqual(src, got) {
			t.Fatalf("%s JSON round-trip mismatch:\n got:  %#v\n want: %#v", label, got, src)
		}
	}

	// 1. ImprovementTask Phase 10 fields + TaskOriginUserAuthorizedRequest.
	if TaskOriginUserAuthorizedRequest != "user_authorized_request" {
		t.Fatalf("TaskOriginUserAuthorizedRequest = %q", TaskOriginUserAuthorizedRequest)
	}
	origTask := ImprovementTask{
		ID:                      "tsk_p10",
		AuditID:                 "aud_obj_1234567890ab",
		Revision:                1,
		Title:                   "Implement scoped auth fix",
		TaskOriginClass:         TaskOriginUserAuthorizedRequest,
		ObjectiveGrantID:        "objg_1234567890ab",
		ObjectiveSummary:        "Fix auth token validation",
		UserSelectedOpportunity: true,
		AffectedFiles:           []string{"internal/auth/token.go"},
		VerificationMode:        TaskVerifyServerCommandAndReview,
		Status:                  TaskOpen,
		CreatedAt:               now,
		UpdatedAt:               now,
	}
	clonedTask := CloneImprovementTask(origTask)
	if !reflect.DeepEqual(origTask, clonedTask) {
		t.Fatalf("CloneImprovementTask Phase 10 mismatch")
	}
	var decTask ImprovementTask
	assertRoundTrip(t, "ImprovementTask(Phase10)", origTask, &decTask)

	// 2. ObjectiveGrantRecord clone + mutation isolation + JSON round-trip.
	origGrant := ObjectiveGrantRecord{
		SchemaVersion:          ObjectiveGrantSchemaVersion,
		GrantID:                "objg_1234567890ab",
		DefaultAuditID:         "aud_obj_1234567890ab",
		AllowedAuditIDs:        []string{"aud_existing_1"},
		HostSessionID:          "sess_host_1",
		WorkspaceHash:          "ws_hash_p10",
		WorkspacePath:          "/repo/p10",
		ObjectiveSummary:       "Refactor config policy and tests",
		PromptDigest:           "prompt_sha256",
		AllowedScopePaths:      []string{"internal/config/**", "internal/types/**"},
		SelectedOpportunityIDs: []string{"opp_1"},
		IssuedBy:               "operator_tty",
		HostFormat:             "tty",
		IssuedAt:               now,
		ExpiresAt:              exp,
		Revoked:                true,
		RevokedAt:              &revAt,
		RevokeReason:           "operator cancelled",
		RecordDigest:           "grant_digest_sha256",
	}
	clonedGrant := CloneObjectiveGrantRecord(origGrant)
	if !reflect.DeepEqual(origGrant, clonedGrant) {
		t.Fatalf("CloneObjectiveGrantRecord mismatch:\n got:  %#v\n want: %#v", clonedGrant, origGrant)
	}
	var decGrant ObjectiveGrantRecord
	assertRoundTrip(t, "ObjectiveGrantRecord", origGrant, &decGrant)

	clonedGrant.AllowedAuditIDs[0] = "mut_aud"
	clonedGrant.AllowedScopePaths[0] = "mut/**"
	clonedGrant.SelectedOpportunityIDs[0] = "mut_opp"
	*clonedGrant.RevokedAt = now.Add(99 * time.Hour)
	if origGrant.AllowedAuditIDs[0] != "aud_existing_1" ||
		origGrant.AllowedScopePaths[0] != "internal/config/**" ||
		origGrant.SelectedOpportunityIDs[0] != "opp_1" ||
		!origGrant.RevokedAt.Equal(revAt) {
		t.Fatalf("mutating cloned ObjectiveGrantRecord mutated original: %#v", origGrant)
	}

	// Nil vs empty slices on ObjectiveGrantRecord.
	nilGrant := CloneObjectiveGrantRecord(ObjectiveGrantRecord{GrantID: "nil"})
	if nilGrant.AllowedAuditIDs != nil || nilGrant.AllowedScopePaths != nil || nilGrant.SelectedOpportunityIDs != nil || nilGrant.RevokedAt != nil {
		t.Fatalf("expected nil fields on ObjectiveGrantRecord to remain nil: %#v", nilGrant)
	}
	emptyGrant := CloneObjectiveGrantRecord(ObjectiveGrantRecord{
		GrantID:                "empty",
		AllowedAuditIDs:        []string{},
		AllowedScopePaths:      []string{},
		SelectedOpportunityIDs: []string{},
	})
	if emptyGrant.AllowedAuditIDs == nil || emptyGrant.AllowedScopePaths == nil || emptyGrant.SelectedOpportunityIDs == nil {
		t.Fatalf("expected empty slices on ObjectiveGrantRecord to stay non-nil empty: %#v", emptyGrant)
	}

	// 3. AutoReviewClaim, AutoReviewReport, PublicationValidationReceipt, PublicationRecord.
	if CloneAutoReviewClaim(nil) != nil || CloneAutoReviewReport(nil) != nil ||
		ClonePublicationValidationReceipt(nil) != nil || ClonePublicationRecord(nil) != nil ||
		CloneWorkflowLocalReviewViewPtr(nil) != nil || CloneWorkspaceWorkflowStatus(nil) != nil {
		t.Fatalf("expected nil pointers to clone to nil")
	}
	if CloneAutoReviewFindings(nil) != nil || CloneAutoReviewDisagreements(nil) != nil || CloneHostCapabilityEntries(nil) != nil {
		t.Fatalf("expected nil slices to clone to nil")
	}
	if empty := CloneAutoReviewFindings([]AutoReviewFinding{}); empty == nil || len(empty) != 0 {
		t.Fatalf("expected empty AutoReviewFindings slice to stay non-nil empty")
	}
	if empty := CloneAutoReviewDisagreements([]AutoReviewDisagreement{}); empty == nil || len(empty) != 0 {
		t.Fatalf("expected empty AutoReviewDisagreements slice to stay non-nil empty")
	}
	if empty := CloneHostCapabilityEntries([]HostCapabilityEntry{}); empty == nil || len(empty) != 0 {
		t.Fatalf("expected empty HostCapabilityEntries slice to stay non-nil empty")
	}

	origClaim := &AutoReviewClaim{
		OwnerToken:     "tok_1",
		PID:            4242,
		ClaimedAt:      now,
		ExpiresAt:      exp,
		SnapshotID:     "revsnap_v1:abc",
		Generation:     3,
		HostClientName: "antigravity",
		CallerFamily:   "google",
	}
	clonedClaim := CloneAutoReviewClaim(origClaim)
	if !reflect.DeepEqual(origClaim, clonedClaim) || clonedClaim == origClaim {
		t.Fatalf("CloneAutoReviewClaim mismatch or pointer aliasing")
	}
	clonedClaim.OwnerToken = "mut"
	clonedClaim.HostClientName = "claude"
	clonedClaim.CallerFamily = "anthropic"
	if origClaim.OwnerToken != "tok_1" || origClaim.HostClientName != "antigravity" || origClaim.CallerFamily != "google" {
		t.Fatalf("mutating cloned AutoReviewClaim mutated original")
	}
	var decClaim AutoReviewClaim
	assertRoundTrip(t, "AutoReviewClaim", *origClaim, &decClaim)

	origReport := &AutoReviewReport{
		SchemaVersion:    AutoReviewSchemaVersion,
		ReviewID:         "arev_1",
		WorkspaceHash:    "ws_hash_p10",
		WorkspacePath:    "/repo/p10",
		SnapshotID:       "revsnap_v1:abc",
		Generation:       2,
		Status:           "completed",
		ReasoningStatus:  ReasoningStatusMultiModel,
		ReasoningWhy:     "2 cross-family reviewers completed",
		ModelsUsed:       []string{"codex-gpt", "claude-opus"},
		ProviderFamilies: []string{"openai", "anthropic"},
		ChangedFiles:     []string{"a.go", "b.go"},
		StagedFiles:      []string{"a.go"},
		UnstagedFiles:    []string{"b.go"},
		UntrackedFiles:   []string{"c.go"},
		DeletedFiles:     []string{"old.go"},
		RenamedFiles:     []string{"x.go -> y.go"},
		StaticFacts:      []string{"2 files changed"},
		ConfirmedIssues: []AutoReviewFinding{
			{
				ID:             "AR-1",
				Severity:       "HIGH",
				Category:       "correctness",
				Title:          "Nil dereference",
				Description:    "pointer may be nil",
				FilePath:       "a.go",
				Line:           42,
				Grounded:       true,
				ModelAlias:     "codex-gpt",
				ProviderFamily: "openai",
				SuggestedFix:   "add nil check",
			},
		},
		SuggestedImprovements: []AutoReviewFinding{
			{
				ID:       "AR-2",
				Severity: "LOW",
				Title:    "Extract helper",
				Grounded: false,
			},
		},
		Disagreements: []AutoReviewDisagreement{
			{
				Topic:             "retry strategy",
				Positions:         map[string]string{"openai": "exponential", "anthropic": "linear"},
				PrimaryResolution: "exponential with jitter",
			},
		},
		PrimarySynthesis: "Fix nil dereference before merge.",
		CostUSD:          0.04,
		DurationMs:       1800,
		Truncated:        true,
		OmittedFiles:     []string{"huge.bin"},
		IncompleteReason: "diff capped at 48KiB",
		Deduped:          false,
		DeliveredToHost:  true,
		DeliveredAt:      &delAt,
		CreatedAt:        now,
		DigestVerified:   true,
		RecordDigest:     "report_digest_sha256",
	}
	clonedReport := CloneAutoReviewReport(origReport)
	if !reflect.DeepEqual(origReport, clonedReport) || clonedReport == origReport {
		t.Fatalf("CloneAutoReviewReport mismatch")
	}
	var decReport AutoReviewReport
	assertRoundTrip(t, "AutoReviewReport", *origReport, &decReport)

	clonedReport.ModelsUsed[0] = "mut"
	clonedReport.ProviderFamilies[0] = "mut"
	clonedReport.ChangedFiles[0] = "mut"
	clonedReport.StagedFiles[0] = "mut"
	clonedReport.UnstagedFiles[0] = "mut"
	clonedReport.UntrackedFiles[0] = "mut"
	clonedReport.DeletedFiles[0] = "mut"
	clonedReport.RenamedFiles[0] = "mut"
	clonedReport.StaticFacts[0] = "mut"
	clonedReport.ConfirmedIssues[0].Title = "mut"
	clonedReport.SuggestedImprovements[0].Title = "mut"
	clonedReport.Disagreements[0].Positions["openai"] = "mut"
	clonedReport.OmittedFiles[0] = "mut"
	*clonedReport.DeliveredAt = now.Add(50 * time.Hour)
	if origReport.ModelsUsed[0] != "codex-gpt" ||
		origReport.ProviderFamilies[0] != "openai" ||
		origReport.ChangedFiles[0] != "a.go" ||
		origReport.StagedFiles[0] != "a.go" ||
		origReport.UnstagedFiles[0] != "b.go" ||
		origReport.UntrackedFiles[0] != "c.go" ||
		origReport.DeletedFiles[0] != "old.go" ||
		origReport.RenamedFiles[0] != "x.go -> y.go" ||
		origReport.StaticFacts[0] != "2 files changed" ||
		origReport.ConfirmedIssues[0].Title != "Nil dereference" ||
		origReport.SuggestedImprovements[0].Title != "Extract helper" ||
		origReport.Disagreements[0].Positions["openai"] != "exponential" ||
		origReport.OmittedFiles[0] != "huge.bin" ||
		!origReport.DeliveredAt.Equal(delAt) {
		t.Fatalf("mutating cloned AutoReviewReport mutated original: %#v", origReport)
	}

	origValReceipt := &PublicationValidationReceipt{
		SchemaVersion:      PublicationValidationSchemaVersion,
		ReceiptID:          "pval_1",
		WorkspaceHash:      "ws_hash_p10",
		WorkspacePath:      "/repo/p10",
		BaseHeadSHA:        "head_sha_1",
		ProspectiveTreeSHA: "tree_sha_1",
		ValidatedPaths:     []string{"a.go", "b.go"},
		ValidationCommands: []string{"go-test"},
		ExitCodes:          map[string]int{"go-test": 0},
		Confined:           true,
		ConfinementMode:    PublicationConfinementSandboxWrapper,
		ValidatedAt:        now,
		ExpiresAt:          exp,
		RecordDigest:       "val_digest",
	}
	clonedValReceipt := ClonePublicationValidationReceipt(origValReceipt)
	if !reflect.DeepEqual(origValReceipt, clonedValReceipt) || clonedValReceipt == origValReceipt {
		t.Fatalf("ClonePublicationValidationReceipt mismatch")
	}
	var decValReceipt PublicationValidationReceipt
	assertRoundTrip(t, "PublicationValidationReceipt", *origValReceipt, &decValReceipt)
	clonedValReceipt.ValidatedPaths[0] = "mut.go"
	clonedValReceipt.ValidationCommands[0] = "mut-cmd"
	clonedValReceipt.ExitCodes["go-test"] = 2
	clonedValReceipt.Confined = false
	clonedValReceipt.ConfinementMode = "mutated"
	if origValReceipt.ValidatedPaths[0] != "a.go" ||
		origValReceipt.ValidationCommands[0] != "go-test" ||
		origValReceipt.ExitCodes["go-test"] != 0 ||
		!origValReceipt.Confined ||
		origValReceipt.ConfinementMode != PublicationConfinementSandboxWrapper {
		t.Fatalf("mutating cloned PublicationValidationReceipt mutated original")
	}

	origPub := &PublicationRecord{
		SchemaVersion:           PublicationRecordSchemaVersion,
		PublicationID:           "pub_1",
		WorkspaceHash:           "ws_hash_p10",
		WorkspacePath:           "/repo/p10",
		Branch:                  "feat/p10-auto",
		Remote:                  "origin",
		DestinationRef:          "refs/heads/feat/p10-auto",
		CommitSHA:               "commit_sha_1",
		TreeSHA:                 "tree_sha_1",
		ValidationReceiptID:     "pval_1",
		ValidationReceiptDigest: "val_digest",
		Committed:               true,
		Pushed:                  true,
		RecoveryCommands:        []string{"git reset --soft HEAD~1", "git revert commit_sha_1"},
		PublishedAt:             now,
		RecordDigest:            "pub_digest",
	}
	clonedPub := ClonePublicationRecord(origPub)
	if !reflect.DeepEqual(origPub, clonedPub) || clonedPub == origPub {
		t.Fatalf("ClonePublicationRecord mismatch")
	}
	var decPub PublicationRecord
	assertRoundTrip(t, "PublicationRecord", *origPub, &decPub)
	clonedPub.RecoveryCommands[0] = "mut"
	if origPub.RecoveryCommands[0] != "git reset --soft HEAD~1" {
		t.Fatalf("mutating cloned PublicationRecord mutated original")
	}

	// 4. Consolidated 11-field WorkspaceWorkflowStatus + all nested view structs.
	origStatus := &WorkspaceWorkflowStatus{
		WorkspacePath: "/repo/p10",
		WorkspaceHash: "ws_hash_p10",
		GeneratedAt:   now,
		CurrentObjective: WorkflowObjectiveView{
			Status:                 "active",
			GrantID:                "objg_1234567890ab",
			DefaultAuditID:         "aud_obj_1234567890ab",
			Summary:                "Fix auth",
			ScopePaths:             []string{"internal/auth/**"},
			SelectedOpportunityIDs: []string{"opp_1"},
			IssuedBy:               "operator_tty",
			ExpiresAt:              &exp,
		},
		LocalChanges: WorkflowLocalChangesView{
			CanonicalSnapshotID: "revsnap_v1:abc",
			Branch:              "feat/p10-auto",
			HeadSHA:             "head_sha_1",
			Clean:               false,
			StagedFiles:         []string{"a.go"},
			UnstagedFiles:       []string{"b.go"},
			UntrackedFiles:      []string{"c.go"},
			DeletedFiles:        []string{"old.go"},
			RenamedFiles:        []string{"x.go -> y.go"},
		},
		ParticipatingModels: WorkflowModelsView{
			HostFamily:               "google",
			ConfiguredExternalModels: []string{"codex-gpt", "claude-opus"},
			ExternalFamilies:         []string{"openai", "anthropic"},
			HostCapabilities: []HostCapabilityEntry{
				{
					Host:               "antigravity",
					ConfigPath:         "~/.gemini/config/plugins/crossverify/hooks.json",
					Layout:             "named_groups",
					VerifiedEvents:     []string{"PreToolUse", "PreInvocation", "PostToolUse", "Stop"},
					ExperimentalEvents: []string{"UserPromptSubmit"},
					OutputContract:     "protojson",
					FallbackCommands:   []string{"crossverify authorize", "crossverify review"},
				},
			},
		},
		LocalReview: WorkflowLocalReviewView{
			Freshness:           "FRESH",
			DigestVerified:      true,
			Status:              "completed",
			ReasoningStatus:     ReasoningStatusMultiModel,
			ReasoningWhy:        "2 cross-family reviewers completed",
			ModelsUsed:          []string{"codex-gpt", "claude-opus"},
			ProviderFamilies:    []string{"openai", "anthropic"},
			CostUSD:             0.04,
			DurationMs:          1800,
			PendingGeneration:   2,
			CompletedGeneration: 2,
			Report:              origReport,
		},
		ConfirmedIssues: []WorkflowIssueItem{
			{Source: "local_review", ID: "AR-1", Severity: "HIGH", Title: "Nil dereference", FilePath: "a.go", Line: 42, Grounded: true},
		},
		SuggestedImprovements: []WorkflowImprovementItem{
			{Source: "local_review", Bucket: string(BucketValuableImprovement), ID: "AR-2", Title: "Extract helper", Summary: "Simplify loop", Optional: true},
		},
		Disagreements: []WorkflowDisagreementItem{
			{Source: "local_review", Topic: "retry", Positions: map[string]string{"openai": "exp"}, Resolution: "exp"},
		},
		TestsExecuted: []WorkflowTestRecord{
			{Source: "task_verify", Command: "go test ./...", ExitCode: 0, Passed: true, Freshness: "FRESH", RecordedAt: &recAt},
		},
		RepairsCompleted: WorkflowRepairsView{
			Total:                3,
			Open:                 0,
			InProgress:           0,
			Implemented:          1,
			Verified:             2,
			Regressed:            0,
			AwaitingConfirmation: 1,
			Blockers:             []string{"tsk_3 awaiting confirmation"},
		},
		VerificationStatus: WorkflowVerificationBadges{
			LocalAdvisoryReview:         "FRESH_ISSUES_FOUND",
			WriteAuthorization:          "WORKSPACE_SCOPED_GRANT",
			WriteScopePaths:             []string{"internal/auth/**"},
			PendingConfirmations:        1,
			PendingConfirmationTaskIDs:  []string{"tsk_3"},
			IndependentTaskVerification: "IMPLEMENTED_PENDING_VERIFY",
			ProtectedGitDeliveryAuth:    "NOT_REQUIRED_FEATURE_BRANCH",
		},
		GitPublication: WorkflowGitPublicationView{
			CurrentBranch:             "feat/p10-auto",
			IsProtectedBranch:         false,
			AutoCommitFeatureBranches: true,
			AutoPushFeatureBranches:   true,
			AllowedRemoteNames:        []string{"origin"},
			AllowedBranchPatterns:     []string{"feat/*"},
			Status:                    "pushed",
			LatestPublication:         origPub,
			NextAction:                "open PR when ready",
		},
	}

	clonedStatus := CloneWorkspaceWorkflowStatus(origStatus)
	if !reflect.DeepEqual(origStatus, clonedStatus) || clonedStatus == origStatus {
		t.Fatalf("CloneWorkspaceWorkflowStatus mismatch:\n got:  %#v\n want: %#v", clonedStatus, origStatus)
	}
	var decStatus WorkspaceWorkflowStatus
	assertRoundTrip(t, "WorkspaceWorkflowStatus", *origStatus, &decStatus)

	// Verify deep mutation isolation across every nested field in WorkspaceWorkflowStatus.
	clonedStatus.CurrentObjective.ScopePaths[0] = "mut/**"
	clonedStatus.CurrentObjective.SelectedOpportunityIDs[0] = "mut"
	*clonedStatus.CurrentObjective.ExpiresAt = now.Add(99 * time.Hour)
	clonedStatus.LocalChanges.StagedFiles[0] = "mut"
	clonedStatus.LocalChanges.UnstagedFiles[0] = "mut"
	clonedStatus.LocalChanges.UntrackedFiles[0] = "mut"
	clonedStatus.LocalChanges.DeletedFiles[0] = "mut"
	clonedStatus.LocalChanges.RenamedFiles[0] = "mut"
	clonedStatus.ParticipatingModels.ConfiguredExternalModels[0] = "mut"
	clonedStatus.ParticipatingModels.ExternalFamilies[0] = "mut"
	clonedStatus.ParticipatingModels.HostCapabilities[0].VerifiedEvents[0] = "mut"
	clonedStatus.ParticipatingModels.HostCapabilities[0].FallbackCommands[0] = "mut"
	clonedStatus.LocalReview.ModelsUsed[0] = "mut"
	clonedStatus.LocalReview.ProviderFamilies[0] = "mut"
	clonedStatus.LocalReview.Report.ChangedFiles[0] = "mut"
	clonedStatus.ConfirmedIssues[0].Title = "mut"
	clonedStatus.SuggestedImprovements[0].Title = "mut"
	clonedStatus.Disagreements[0].Positions["openai"] = "mut"
	*clonedStatus.TestsExecuted[0].RecordedAt = now.Add(99 * time.Hour)
	clonedStatus.RepairsCompleted.Blockers[0] = "mut"
	clonedStatus.VerificationStatus.WriteScopePaths[0] = "mut"
	clonedStatus.VerificationStatus.PendingConfirmationTaskIDs[0] = "mut"
	clonedStatus.GitPublication.AllowedRemoteNames[0] = "mut"
	clonedStatus.GitPublication.AllowedBranchPatterns[0] = "mut"
	clonedStatus.GitPublication.LatestPublication.RecoveryCommands[0] = "mut"

	if origStatus.CurrentObjective.ScopePaths[0] != "internal/auth/**" ||
		origStatus.CurrentObjective.SelectedOpportunityIDs[0] != "opp_1" ||
		!origStatus.CurrentObjective.ExpiresAt.Equal(exp) ||
		origStatus.LocalChanges.StagedFiles[0] != "a.go" ||
		origStatus.ParticipatingModels.HostCapabilities[0].VerifiedEvents[0] != "PreToolUse" ||
		origStatus.LocalReview.Report.ChangedFiles[0] != "a.go" ||
		origStatus.ConfirmedIssues[0].Title != "Nil dereference" ||
		origStatus.SuggestedImprovements[0].Title != "Extract helper" ||
		origStatus.Disagreements[0].Positions["openai"] != "exp" ||
		!origStatus.TestsExecuted[0].RecordedAt.Equal(recAt) ||
		origStatus.RepairsCompleted.Blockers[0] != "tsk_3 awaiting confirmation" ||
		origStatus.VerificationStatus.WriteScopePaths[0] != "internal/auth/**" ||
		origStatus.VerificationStatus.PendingConfirmationTaskIDs[0] != "tsk_3" ||
		origStatus.GitPublication.AllowedRemoteNames[0] != "origin" ||
		origStatus.GitPublication.AllowedBranchPatterns[0] != "feat/*" ||
		origStatus.GitPublication.LatestPublication.RecoveryCommands[0] != "git reset --soft HEAD~1" {
		t.Fatalf("mutating cloned WorkspaceWorkflowStatus mutated original")
	}

	clonedLRPtr := CloneWorkflowLocalReviewViewPtr(&origStatus.LocalReview)
	if !reflect.DeepEqual(&origStatus.LocalReview, clonedLRPtr) || clonedLRPtr == &origStatus.LocalReview {
		t.Fatalf("CloneWorkflowLocalReviewViewPtr mismatch")
	}
	clonedLRPtr.ModelsUsed[0] = "mut-ptr"
	if origStatus.LocalReview.ModelsUsed[0] != "codex-gpt" {
		t.Fatalf("mutating CloneWorkflowLocalReviewViewPtr mutated original")
	}
}
