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

func TestBuildDecisionRecordWave2AFieldsValidationAndIsolation(t *testing.T) {
	now := time.Date(2026, 12, 8, 10, 30, 0, 0, time.UTC)

	// 1. Colliding or empty keys/values in RejectedAlternativeReasons must fail deterministically.
	for i := 0; i < 20; i++ {
		_, err := BuildDecisionRecord(DecisionInput{
			AuditID:              "aud_w2a_err",
			Outcome:              types.DecisionPartialAccept,
			Rationale:            "Collision check",
			RejectedAlternatives: []string{"alt1"},
			RejectedAlternativeReasons: map[string]string{
				" alt1": "too complex",
				"alt1":  "untested",
			},
			Now: now,
		}, nil)
		if err == nil {
			t.Fatalf("iteration %d: expected deterministic collision error", i)
		}
		if !strings.Contains(err.Error(), "conflicting rejected_alternative_reasons keys") {
			t.Fatalf("iteration %d: unexpected error %v", i, err)
		}
	}

	for _, badMap := range []map[string]string{
		{"": "reason"},
		{"   ": "reason"},
		{"alt1": ""},
		{"alt1": "   "},
	} {
		_, err := BuildDecisionRecord(DecisionInput{
			AuditID:                    "aud_w2a_err",
			Outcome:                    types.DecisionReject,
			Rationale:                  "Empty reason rejection",
			RejectedAlternativeReasons: badMap,
			Now:                        now,
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "rejected_alternative_reasons cannot contain an empty key or value") {
			t.Fatalf("expected empty key/value error for %v, got %v", badMap, err)
		}
	}

	// 2. Valid Wave 2A inputs normalize cleanly, bind into RecordDigest, and isolate caller mutations.
	acceptedRecs := []string{" rec_b ", "rec_a", "rec_b", "  "}
	rejReasons := map[string]string{" alt1 ": " global mutex bottleneck ", "alt2": " breaks backward compat"}
	reqBaseline := []types.DecisionContractSignature{
		{Path: "docs/requirements.md", FileSHA256: "reqsha_2", ExportedSignatureDigest: "sig_2"},
		{Path: "README.md", FileSHA256: "reqsha_1"},
	}

	rec, err := BuildDecisionRecord(DecisionInput{
		AuditID:                     "aud_w2a_ok",
		ThreadID:                    "thr_1",
		ProposalIDs:                 []string{"prop_1", "prop_2"},
		ProposalDispositions:        map[string]string{"prop_1": "ACCEPTED", "prop_2": "REJECTED"},
		Outcome:                     types.DecisionPartialAccept,
		Rationale:                   "Select prop_1 with recorded requirement baseline and code inventory hash.",
		AcceptedRecommendations:     acceptedRecs,
		RejectedAlternatives:        []string{"alt1", "alt2"},
		RejectedAlternativeReasons:  rejReasons,
		SnapshotSHA:                 "v2:snap",
		SnapshotFormat:              "workspace_fingerprint_v2",
		RequirementBaseline:         reqBaseline,
		RequirementBaselineCaptured: true,
		CodeInventorySHA256:         "  inv_sha_abc123  ",
		Author:                      "primary",
		Now:                         now,
	}, nil)
	if err != nil {
		t.Fatalf("BuildDecisionRecord Wave 2A failed: %v", err)
	}

	// Mutate caller slices/maps after BuildDecisionRecord to verify isolation.
	acceptedRecs[0] = "MUTATED"
	rejReasons["alt1"] = "MUTATED"
	reqBaseline[0].FileSHA256 = "MUTATED"

	if len(rec.AcceptedRecommendations) != 2 || rec.AcceptedRecommendations[0] != "rec_a" || rec.AcceptedRecommendations[1] != "rec_b" {
		t.Fatalf("unexpected normalized AcceptedRecommendations: %#v", rec.AcceptedRecommendations)
	}
	if len(rec.RejectedAlternativeReasons) != 2 || rec.RejectedAlternativeReasons["alt1"] != "global mutex bottleneck" || rec.RejectedAlternativeReasons["alt2"] != "breaks backward compat" {
		t.Fatalf("unexpected normalized RejectedAlternativeReasons: %#v", rec.RejectedAlternativeReasons)
	}
	if len(rec.RequirementBaseline) != 2 || rec.RequirementBaseline[0].FileSHA256 != "reqsha_2" {
		t.Fatalf("caller mutation leaked into RequirementBaseline: %#v", rec.RequirementBaseline)
	}
	if !rec.RequirementBaselineCaptured {
		t.Fatalf("expected RequirementBaselineCaptured=true")
	}
	if rec.CodeInventorySHA256 != "inv_sha_abc123" {
		t.Fatalf("CodeInventorySHA256 = %q, want %q", rec.CodeInventorySHA256, "inv_sha_abc123")
	}

	if err := VerifyDecisionDigest(rec); err != nil {
		t.Fatalf("collab.VerifyDecisionDigest failed: %v", err)
	}
	if err := types.VerifyDecisionRecordDigest(rec); err != nil {
		t.Fatalf("types.VerifyDecisionRecordDigest failed: %v", err)
	}

	// Equivalent canonical inputs produce the identical digest (modulo minted ID).
	rec2, err := BuildDecisionRecord(DecisionInput{
		AuditID:                     "aud_w2a_ok",
		ThreadID:                    "thr_1",
		ProposalIDs:                 []string{"prop_2", "prop_1"},
		ProposalDispositions:        map[string]string{"prop_2": "rejected", "prop_1": "accepted"},
		Outcome:                     types.DecisionPartialAccept,
		Rationale:                   "Select prop_1 with recorded requirement baseline and code inventory hash.",
		AcceptedRecommendations:     []string{"rec_a", "rec_b"},
		RejectedAlternatives:        []string{"alt2", "alt1"},
		RejectedAlternativeReasons:  map[string]string{"alt2": "breaks backward compat", "alt1": "global mutex bottleneck"},
		SnapshotSHA:                 "v2:snap",
		SnapshotFormat:              "workspace_fingerprint_v2",
		RequirementBaseline:         []types.DecisionContractSignature{{Path: "README.md", FileSHA256: "reqsha_1"}, {Path: "docs/requirements.md", FileSHA256: "reqsha_2", ExportedSignatureDigest: "sig_2"}},
		RequirementBaselineCaptured: true,
		CodeInventorySHA256:         "inv_sha_abc123",
		Author:                      "primary",
		Now:                         now,
	}, nil)
	if err != nil {
		t.Fatalf("BuildDecisionRecord rec2 failed: %v", err)
	}
	rec2SameID := rec2
	rec2SameID.ID = rec.ID
	dig2SameID, err := ComputeDecisionDigest(rec2SameID)
	if err != nil {
		t.Fatalf("ComputeDecisionDigest(rec2SameID): %v", err)
	}
	if dig2SameID != rec.RecordDigest {
		t.Fatalf("equivalent Wave 2A DecisionInputs produced different digests: %s vs %s", dig2SameID, rec.RecordDigest)
	}

	// Tampering any Wave 2A field must fail VerifyDecisionDigest.
	tamperRec := types.CloneDecisionRecord(rec)
	tamperRec.CodeInventorySHA256 = "tampered"
	if err := VerifyDecisionDigest(tamperRec); err == nil {
		t.Fatalf("expected VerifyDecisionDigest to fail on tampered CodeInventorySHA256")
	}
	tamperRec = types.CloneDecisionRecord(rec)
	tamperRec.RequirementBaselineCaptured = false
	if err := VerifyDecisionDigest(tamperRec); err == nil {
		t.Fatalf("expected VerifyDecisionDigest to fail on tampered RequirementBaselineCaptured")
	}
	tamperRec = types.CloneDecisionRecord(rec)
	tamperRec.AcceptedRecommendations[0] = "rec_x"
	if err := VerifyDecisionDigest(tamperRec); err == nil {
		t.Fatalf("expected VerifyDecisionDigest to fail on tampered AcceptedRecommendations")
	}
	tamperRec = types.CloneDecisionRecord(rec)
	tamperRec.RejectedAlternativeReasons["alt1"] = "tampered"
	if err := VerifyDecisionDigest(tamperRec); err == nil {
		t.Fatalf("expected VerifyDecisionDigest to fail on tampered RejectedAlternativeReasons")
	}
}
