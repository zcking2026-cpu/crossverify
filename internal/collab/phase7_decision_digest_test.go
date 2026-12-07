package collab

import (
	"encoding/json"
	"testing"
	"time"

	"crossverify/internal/types"
)

func TestPhase7DecisionDigestLegacyAndExtendedCompatibility(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

	// 1. Pre-Phase-7 legacy DecisionRecord (zero new fields) must verify identically via both packages.
	legacy, err := BuildDecisionRecord(DecisionInput{
		AuditID:              "aud_legacy1",
		ThreadID:             "thr_1",
		FindingIDs:           []string{"F-2", "F-1"},
		ProposalIDs:          []string{"prop_b", "prop_a"},
		Outcome:              types.DecisionAccept,
		Rationale:            "Accept minimal bounded change.",
		AcceptedRisks:        []string{"low residual latency"},
		RejectedAlternatives: []string{"full rewrite"},
		SnapshotSHA:          "snap_legacy_1",
		Author:               "primary",
		Now:                  now,
	}, nil)
	if err != nil {
		t.Fatalf("BuildDecisionRecord legacy failed: %v", err)
	}
	if err := VerifyDecisionDigest(legacy); err != nil {
		t.Fatalf("collab.VerifyDecisionDigest legacy failed: %v", err)
	}
	if err := types.VerifyDecisionRecordDigest(legacy); err != nil {
		t.Fatalf("types.VerifyDecisionRecordDigest legacy failed: %v", err)
	}
	// Ensure canonical JSON of legacy record omits all Phase 7 optional fields.
	raw, err := json.Marshal(types.CanonicalizeDecisionRecord(legacy))
	if err != nil {
		t.Fatalf("marshal canonical legacy: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal canonical legacy: %v", err)
	}
	for _, k := range []string{"proposal_dispositions", "snapshot_format", "contract_baseline", "evaluation"} {
		if _, present := m[k]; present {
			t.Fatalf("legacy canonical JSON unexpectedly contains %q: %s", k, string(raw))
		}
	}

	// 2. Phase 7 DecisionRecord with ProposalDispositions, SnapshotFormat, ContractBaseline, Evaluation.
	ext, err := BuildDecisionRecord(DecisionInput{
		AuditID:              "aud_phase7",
		ThreadID:             "thr_2",
		FindingIDs:           []string{"F-1"},
		ProposalIDs:          []string{"prop_1", "prop_2"},
		ProposalDispositions: map[string]string{"prop_1": "ACCEPTED", "prop_2": "REJECTED"},
		Outcome:              types.DecisionPartialAccept,
		Rationale:            "Adopt prop_1 and reject prop_2 based on 10-dimension trade-off evaluation.",
		RejectedAlternatives: []string{"prop_2 global lock"},
		SnapshotSHA:          "v2:deadbeef",
		SnapshotFormat:       "workspace_fingerprint_v2",
		ContractBaseline: []types.DecisionContractSignature{
			{Path: "pkg/service.go", FileSHA256: "abc123", ExportedSignatureDigest: "sig456"},
		},
		Evaluation: &types.AlternativeEvaluation{
			Dimensions: types.AlternativeDimensionScores{
				FunctionalCompleteness:  5,
				UserExperience:          4,
				Complexity:              2,
				Maintainability:         5,
				Performance:             4,
				Reliability:             5,
				Compatibility:           5,
				Extensibility:           4,
				ImplementationCost:      2,
				LongTermOperationalCost: 1,
			},
			SupportingEvidence:      []string{"pkg/service.go:10"},
			Advantages:              []string{"zero breaking API change"},
			Disadvantages:           []string{"extra interface indirection"},
			HiddenDependencies:      []string{"internal/store"},
			LongTermConsequences:    []string{"clean migration path"},
			Confidence:              0.85,
			UnresolvedUncertainties: []string{"throughput above 10k rps"},
		},
		Author: "primary",
		Now:    now,
	}, nil)
	if err != nil {
		t.Fatalf("BuildDecisionRecord extended failed: %v", err)
	}
	if err := VerifyDecisionDigest(ext); err != nil {
		t.Fatalf("collab.VerifyDecisionDigest extended failed: %v", err)
	}
	if err := types.VerifyDecisionRecordDigest(ext); err != nil {
		t.Fatalf("types.VerifyDecisionRecordDigest extended failed: %v", err)
	}

	// Tamper checks on every Phase 7 field must fail digest verification.
	t1 := types.CloneDecisionRecord(ext)
	t1.SnapshotFormat = "git_head_sha"
	if err := VerifyDecisionDigest(t1); err == nil {
		t.Fatalf("expected tamper on SnapshotFormat to fail digest verification")
	}
	t2 := types.CloneDecisionRecord(ext)
	t2.ContractBaseline[0].FileSHA256 = "tampered"
	if err := VerifyDecisionDigest(t2); err == nil {
		t.Fatalf("expected tamper on ContractBaseline to fail digest verification")
	}
	t3 := types.CloneDecisionRecord(ext)
	t3.ProposalDispositions["prop_2"] = "ACCEPTED"
	if err := VerifyDecisionDigest(t3); err == nil {
		t.Fatalf("expected tamper on ProposalDispositions to fail digest verification")
	}
	t4 := types.CloneDecisionRecord(ext)
	t4.Evaluation.Dimensions.Reliability = 1
	if err := VerifyDecisionDigest(t4); err == nil {
		t.Fatalf("expected tamper on Evaluation to fail digest verification")
	}
}
