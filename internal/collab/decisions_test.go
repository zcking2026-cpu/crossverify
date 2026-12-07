package collab

import (
	"strings"
	"testing"
	"time"

	"crossverify/internal/types"
)

func TestBuildDecisionRecordRejectsCollidingProposalDispositionKeys(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	for i := 0; i < 20; i++ {
		_, err := BuildDecisionRecord(DecisionInput{
			AuditID:     "aud_f005_collab",
			ProposalIDs: []string{"p1"},
			ProposalDispositions: map[string]string{
				" p1": "ACCEPTED",
				"p1":  "REJECTED",
			},
			Outcome:   types.DecisionPartialAccept,
			Rationale: "Colliding raw keys must fail deterministically regardless of map iteration order.",
			Now:       now,
		}, nil)
		if err == nil {
			t.Fatalf("iteration %d: expected deterministic error for colliding ProposalDispositions keys", i)
		}
		if !strings.Contains(err.Error(), "conflicting proposal_dispositions keys") {
			t.Fatalf("iteration %d: unexpected error %v", i, err)
		}
	}

	// Non-colliding whitespace-padded keys should still normalize cleanly.
	rec, err := BuildDecisionRecord(DecisionInput{
		AuditID:     "aud_f005_collab",
		ProposalIDs: []string{"p1"},
		ProposalDispositions: map[string]string{
			" p1 ": " accepted ",
		},
		Outcome:   types.DecisionPartialAccept,
		Rationale: "Single padded key normalizes cleanly.",
		Now:       now,
	}, nil)
	if err != nil {
		t.Fatalf("BuildDecisionRecord valid padded key failed: %v", err)
	}
	if rec.ProposalDispositions["p1"] != "ACCEPTED" || len(rec.ProposalDispositions) != 1 {
		t.Fatalf("unexpected normalized ProposalDispositions: %+v", rec.ProposalDispositions)
	}
}
