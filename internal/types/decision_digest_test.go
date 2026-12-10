package types

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestNormalizeProposalDispositionsAndCollisions(t *testing.T) {
	// Empty / nil / whitespace-only inputs collapse cleanly to nil without error.
	for _, tc := range []map[string]string{
		nil,
		{},
		{"": "accepted", "   ": "rejected"},
		{"p1": "   "},
	} {
		got, err := NormalizeProposalDispositions(tc)
		if err != nil {
			t.Fatalf("NormalizeProposalDispositions(%v) unexpected error: %v", tc, err)
		}
		if got != nil {
			t.Fatalf("NormalizeProposalDispositions(%v) = %v, want nil", tc, got)
		}
	}

	// Valid trimming and upper-casing.
	norm, err := NormalizeProposalDispositions(map[string]string{
		" prop_a ": " accepted ",
		"prop_b":   "rejected",
		"   ":      "ignored",
		"prop_c":   "",
	})
	if err != nil {
		t.Fatalf("NormalizeProposalDispositions valid failed: %v", err)
	}
	if len(norm) != 2 || norm["prop_a"] != "ACCEPTED" || norm["prop_b"] != "REJECTED" {
		t.Fatalf("unexpected normalized map: %#v", norm)
	}

	// Duplicate keys normalizing to the same non-empty key MUST fail deterministically.
	collisionCases := []map[string]string{
		{" p1": "ACCEPTED", "p1": "REJECTED"},
		{"p1 ": "accepted", " p1": "ACCEPTED"},
		{" p1": "", "p1": "ACCEPTED"},
	}
	for _, tc := range collisionCases {
		_, err := NormalizeProposalDispositions(tc)
		if err == nil {
			t.Fatalf("expected collision error for %v, got nil", tc)
		}
		if !strings.Contains(err.Error(), `conflicting proposal_dispositions keys normalizing to "p1"`) {
			t.Fatalf("unexpected collision error message: %v", err)
		}
	}
}

func TestComputeDecisionRecordDigestDeterminismAndLegacyCompatibility(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

	// 1. Collision inside ProposalDispositions fails ComputeDecisionRecordDigest deterministically.
	badRec := DecisionRecord{
		ID:                   "dec_collide",
		AuditID:              "aud_1",
		Outcome:              DecisionPartialAccept,
		Rationale:            "Collision test",
		ProposalDispositions: map[string]string{" p1": "ACCEPTED", "p1": "REJECTED"},
		CreatedAt:            now,
	}
	if _, err := ComputeDecisionRecordDigest(badRec); err == nil {
		t.Fatalf("expected ComputeDecisionRecordDigest to fail on colliding ProposalDispositions")
	}
	// CanonicalizeDecisionRecord must itself be deterministic even on colliding inputs.
	c1, err1 := json.Marshal(CanonicalizeDecisionRecord(badRec))
	c2, err2 := json.Marshal(CanonicalizeDecisionRecord(badRec))
	if err1 != nil || err2 != nil {
		t.Fatalf("marshal canonical colliding record failed: %v %v", err1, err2)
	}
	if !bytes.Equal(c1, c2) {
		t.Fatalf("CanonicalizeDecisionRecord was non-deterministic on colliding map: %s vs %s", c1, c2)
	}

	// 2. Equivalent non-colliding whitespace/case variations yield identical digests.
	recA := DecisionRecord{
		ID:                   "dec_norm",
		AuditID:              "aud_1",
		ProposalIDs:          []string{"p2", "p1"},
		ProposalDispositions: map[string]string{" p1": "accepted", "p2 ": " rejected "},
		Outcome:              DecisionPartialAccept,
		Rationale:            "Select p1",
		CreatedAt:            now,
	}
	recB := DecisionRecord{
		ID:                   "dec_norm",
		AuditID:              "aud_1",
		ProposalIDs:          []string{"p1", "p2"},
		ProposalDispositions: map[string]string{"p2": "REJECTED", "p1": "ACCEPTED"},
		Outcome:              DecisionPartialAccept,
		Rationale:            "Select p1",
		CreatedAt:            now,
	}
	digA, err := ComputeDecisionRecordDigest(recA)
	if err != nil {
		t.Fatalf("ComputeDecisionRecordDigest(recA): %v", err)
	}
	digB, err := ComputeDecisionRecordDigest(recB)
	if err != nil {
		t.Fatalf("ComputeDecisionRecordDigest(recB): %v", err)
	}
	if digA != digB {
		t.Fatalf("expected identical digests for equivalent ProposalDispositions: %s vs %s", digA, digB)
	}
	recB.RecordDigest = digA
	if err := VerifyDecisionRecordDigest(recB); err != nil {
		t.Fatalf("VerifyDecisionRecordDigest failed: %v", err)
	}

	// 3. Legacy DecisionRecord (nil ProposalDispositions and zero Phase 7 fields) retains
	// byte-for-byte identical canonical JSON without any additive keys.
	legacy := DecisionRecord{
		ID:                   "dec_legacy",
		AuditID:              "aud_legacy",
		ThreadID:             "thr_1",
		FindingIDs:           []string{"F-2", "F-1"},
		ProposalIDs:          []string{"prop_b", "prop_a"},
		Outcome:              DecisionAccept,
		Rationale:            "Accept legacy baseline.",
		AcceptedRisks:        []string{"r1"},
		RejectedAlternatives: []string{"alt2", "alt1"},
		SnapshotSHA:          "snap_1",
		Author:               "primary",
		CreatedAt:            now,
	}
	canonRaw, err := json.Marshal(CanonicalizeDecisionRecord(legacy))
	if err != nil {
		t.Fatalf("marshal legacy: %v", err)
	}
	wantLegacyJSON := `{"id":"dec_legacy","audit_id":"aud_legacy","thread_id":"thr_1","finding_ids":["F-1","F-2"],"proposal_ids":["prop_a","prop_b"],"outcome":"ACCEPT","rationale":"Accept legacy baseline.","accepted_risks":["r1"],"rejected_alternatives":["alt1","alt2"],"snapshot_sha":"snap_1","author":"primary","record_digest":"","created_at":"2026-12-07T10:00:00Z"}`
	if string(canonRaw) != wantLegacyJSON {
		t.Fatalf("legacy canonical JSON drifted:\n got: %s\nwant: %s", canonRaw, wantLegacyJSON)
	}

	// Non-nil empty Wave 2A / Phase 8 collections must also collapse cleanly to preserve exact legacy JSON.
	legacyWithEmptyWave2A := legacy
	legacyWithEmptyWave2A.AcceptedRecommendations = []string{}
	legacyWithEmptyWave2A.AcceptedRecommendationReasons = map[string]string{}
	legacyWithEmptyWave2A.RejectedAlternativeReasons = map[string]string{}
	legacyWithEmptyWave2A.RequirementBaseline = []DecisionContractSignature{}
	canonEmptyRaw, err := json.Marshal(CanonicalizeDecisionRecord(legacyWithEmptyWave2A))
	if err != nil {
		t.Fatalf("marshal legacyWithEmptyWave2A: %v", err)
	}
	if string(canonEmptyRaw) != wantLegacyJSON {
		t.Fatalf("legacy canonical JSON drifted with empty Wave 2A / Phase 8 slices/maps:\n got: %s\nwant: %s", canonEmptyRaw, wantLegacyJSON)
	}
	digLegacy, err := ComputeDecisionRecordDigest(legacy)
	if err != nil {
		t.Fatalf("ComputeDecisionRecordDigest(legacy): %v", err)
	}
	digLegacyEmpty, err := ComputeDecisionRecordDigest(legacyWithEmptyWave2A)
	if err != nil {
		t.Fatalf("ComputeDecisionRecordDigest(legacyWithEmptyWave2A): %v", err)
	}
	if digLegacy != digLegacyEmpty {
		t.Fatalf("legacy digest drifted when AcceptedRecommendationReasons is empty map: %s vs %s", digLegacy, digLegacyEmpty)
	}
}

func TestPhase8AcceptedRecommendationReasonsDigestAndTamperDetection(t *testing.T) {
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

	// Colliding or empty keys/values fail ComputeDecisionRecordDigest deterministically.
	badCollide := DecisionRecord{
		ID:        "dec_p8_bad",
		AuditID:   "aud_p8",
		Outcome:   DecisionAccept,
		Rationale: "Test colliding accepted recommendation reasons",
		AcceptedRecommendationReasons: map[string]string{
			" rec_1": "reason a",
			"rec_1 ": "reason b",
		},
		CreatedAt: now,
	}
	if _, err := ComputeDecisionRecordDigest(badCollide); err == nil {
		t.Fatalf("expected ComputeDecisionRecordDigest to fail on colliding AcceptedRecommendationReasons")
	}
	c1, err1 := json.Marshal(CanonicalizeDecisionRecord(badCollide))
	c2, err2 := json.Marshal(CanonicalizeDecisionRecord(badCollide))
	if err1 != nil || err2 != nil || !bytes.Equal(c1, c2) {
		t.Fatalf("CanonicalizeDecisionRecord must remain deterministic on colliding AcceptedRecommendationReasons")
	}

	badEmpty := badCollide
	badEmpty.AcceptedRecommendationReasons = map[string]string{"rec_1": "   "}
	if _, err := ComputeDecisionRecordDigest(badEmpty); err == nil {
		t.Fatalf("expected ComputeDecisionRecordDigest to fail on empty value in AcceptedRecommendationReasons")
	}

	// Equivalent whitespace/order variations produce identical digests.
	recA := DecisionRecord{
		ID:                      "dec_p8_ok",
		AuditID:                 "aud_p8",
		Outcome:                 DecisionAccept,
		Rationale:               "Accept structured recommendations",
		AcceptedRecommendations: []string{"rec_2", "rec_1"},
		AcceptedRecommendationReasons: map[string]string{
			" rec_1 ": " eliminates race condition ",
			"rec_2":   " improves startup latency",
		},
		CreatedAt: now,
	}
	recB := DecisionRecord{
		ID:                      "dec_p8_ok",
		AuditID:                 "aud_p8",
		Outcome:                 DecisionAccept,
		Rationale:               "Accept structured recommendations",
		AcceptedRecommendations: []string{"rec_1", "rec_2"},
		AcceptedRecommendationReasons: map[string]string{
			"rec_2": "improves startup latency",
			"rec_1": "eliminates race condition",
		},
		CreatedAt: now,
	}
	digA, err := ComputeDecisionRecordDigest(recA)
	if err != nil {
		t.Fatalf("ComputeDecisionRecordDigest(recA): %v", err)
	}
	digB, err := ComputeDecisionRecordDigest(recB)
	if err != nil {
		t.Fatalf("ComputeDecisionRecordDigest(recB): %v", err)
	}
	if digA != digB {
		t.Fatalf("expected identical digests for equivalent AcceptedRecommendationReasons: %s vs %s", digA, digB)
	}

	recB.RecordDigest = digA
	if err := VerifyDecisionRecordDigest(recB); err != nil {
		t.Fatalf("VerifyDecisionRecordDigest(recB) failed: %v", err)
	}

	// Tampering any AcceptedRecommendationReasons entry must fail verification.
	tampered := CloneDecisionRecord(recB)
	tampered.AcceptedRecommendationReasons["rec_1"] = "tampered reason"
	if err := VerifyDecisionRecordDigest(tampered); err == nil {
		t.Fatalf("expected VerifyDecisionRecordDigest to detect tampered AcceptedRecommendationReasons")
	}
	// Adding a new entry must also fail verification.
	tamperedExtra := CloneDecisionRecord(recB)
	tamperedExtra.AcceptedRecommendationReasons["rec_3"] = "injected"
	if err := VerifyDecisionRecordDigest(tamperedExtra); err == nil {
		t.Fatalf("expected VerifyDecisionRecordDigest to detect injected AcceptedRecommendationReasons entry")
	}
}

func TestNormalizeStringMapTrimmedAndSliceUnique(t *testing.T) {
	// nil and empty maps collapse to nil without error.
	for _, tc := range []map[string]string{nil, {}} {
		got, err := NormalizeStringMapTrimmed(tc, "rejected_alternative_reasons")
		if err != nil {
			t.Fatalf("NormalizeStringMapTrimmed(%v) unexpected error: %v", tc, err)
		}
		if got != nil {
			t.Fatalf("NormalizeStringMapTrimmed(%v) = %v, want nil", tc, got)
		}
	}

	// Empty or whitespace-only keys or values must be rejected deterministically.
	emptyCases := []map[string]string{
		{"": "reason"},
		{"   ": "reason"},
		{"alt1": ""},
		{"alt1": "   "},
		{" alt1": "", "alt1": "reason"},
	}
	for _, tc := range emptyCases {
		_, err := NormalizeStringMapTrimmed(tc, "rejected_alternative_reasons")
		if err == nil {
			t.Fatalf("expected error for empty key/value in %v, got nil", tc)
		}
		if !strings.Contains(err.Error(), "rejected_alternative_reasons cannot contain an empty key or value") {
			t.Fatalf("unexpected error for %v: %v", tc, err)
		}
	}

	// Colliding normalized keys must fail deterministically regardless of map iteration order.
	for i := 0; i < 20; i++ {
		_, err := NormalizeStringMapTrimmed(map[string]string{
			" alt1": "reason a",
			"alt1 ": "reason b",
		}, "rejected_alternative_reasons")
		if err == nil {
			t.Fatalf("iteration %d: expected collision error, got nil", i)
		}
		if !strings.Contains(err.Error(), `conflicting rejected_alternative_reasons keys normalizing to "alt1"`) {
			t.Fatalf("iteration %d: unexpected collision error: %v", i, err)
		}
	}

	// Valid map trims both keys and values.
	normMap, err := NormalizeStringMapTrimmed(map[string]string{
		" alt1 ": " too complex ",
		"alt2":   "breaks invariant",
	}, "rejected_alternative_reasons")
	if err != nil {
		t.Fatalf("NormalizeStringMapTrimmed valid failed: %v", err)
	}
	if len(normMap) != 2 || normMap["alt1"] != "too complex" || normMap["alt2"] != "breaks invariant" {
		t.Fatalf("unexpected normalized map: %#v", normMap)
	}

	// NormalizeStringSliceTrimmedUnique trims, drops empty, deduplicates, sorts, returns nil on empty.
	for _, emptySlice := range [][]string{nil, {}, {"", "   ", "\t"}} {
		if got := NormalizeStringSliceTrimmedUnique(emptySlice); got != nil {
			t.Fatalf("NormalizeStringSliceTrimmedUnique(%v) = %v, want nil", emptySlice, got)
		}
	}
	gotSlice := NormalizeStringSliceTrimmedUnique([]string{" rec-c ", "rec-a", "rec-b", "rec-a ", "   "})
	wantSlice := []string{"rec-a", "rec-b", "rec-c"}
	if len(gotSlice) != len(wantSlice) {
		t.Fatalf("NormalizeStringSliceTrimmedUnique len = %d, want %d (%v)", len(gotSlice), len(wantSlice), gotSlice)
	}
	for i := range wantSlice {
		if gotSlice[i] != wantSlice[i] {
			t.Fatalf("NormalizeStringSliceTrimmedUnique[%d] = %q, want %q (all=%v)", i, gotSlice[i], wantSlice[i], gotSlice)
		}
	}
}

func TestWave2ADecisionRecordDigestBindingAndTamperDetection(t *testing.T) {
	now := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)

	// Invalid RejectedAlternativeReasons fails ComputeDecisionRecordDigest deterministically,
	// while CanonicalizeDecisionRecord stays deterministic across repeated calls.
	badRec := DecisionRecord{
		ID:                         "dec_bad_reasons",
		AuditID:                    "aud_w2a",
		Outcome:                    DecisionReject,
		Rationale:                  "Reject colliding reasons",
		RejectedAlternativeReasons: map[string]string{" alt1": "r1", "alt1": "r2"},
		CreatedAt:                  now,
	}
	if _, err := ComputeDecisionRecordDigest(badRec); err == nil {
		t.Fatalf("expected ComputeDecisionRecordDigest to fail on colliding RejectedAlternativeReasons")
	}
	c1, err1 := json.Marshal(CanonicalizeDecisionRecord(badRec))
	c2, err2 := json.Marshal(CanonicalizeDecisionRecord(badRec))
	if err1 != nil || err2 != nil {
		t.Fatalf("marshal canonical colliding record failed: %v %v", err1, err2)
	}
	if !bytes.Equal(c1, c2) {
		t.Fatalf("CanonicalizeDecisionRecord non-deterministic on colliding RejectedAlternativeReasons: %s vs %s", c1, c2)
	}

	emptyValRec := badRec
	emptyValRec.RejectedAlternativeReasons = map[string]string{"alt1": "   "}
	if _, err := ComputeDecisionRecordDigest(emptyValRec); err == nil {
		t.Fatalf("expected ComputeDecisionRecordDigest to fail on empty value in RejectedAlternativeReasons")
	}

	// Equivalent Wave 2A whitespace/order inputs yield identical digests.
	recA := DecisionRecord{
		ID:                      "dec_w2a",
		AuditID:                 "aud_w2a",
		Outcome:                 DecisionPartialAccept,
		Rationale:               "Accept modular boundary with explicit tradeoff record.",
		AcceptedRecommendations: []string{" rec_b ", "rec_a", "rec_b", " "},
		RejectedAlternatives:    []string{"alt_2", "alt_1"},
		RejectedAlternativeReasons: map[string]string{
			" alt_1 ": " global lock contention ",
			"alt_2":   " breaks wire compatibility",
		},
		RequirementBaseline: []DecisionContractSignature{
			{Path: "docs/b.md", FileSHA256: "sha_b"},
			{Path: "docs/a.md", FileSHA256: "sha_a", ExportedSignatureDigest: "sig_a"},
		},
		RequirementBaselineCaptured: true,
		CodeInventorySHA256:         "  inv_sha256_deadbeef  ",
		Evaluation: &AlternativeEvaluation{
			Dimensions: AlternativeDimensionScores{
				Correctness:          5,
				Simplicity:           4,
				OperationalCost:      2,
				ImplementationEffort: 3,
			},
		},
		CreatedAt: now,
	}
	recB := DecisionRecord{
		ID:                      "dec_w2a",
		AuditID:                 "aud_w2a",
		Outcome:                 DecisionPartialAccept,
		Rationale:               "Accept modular boundary with explicit tradeoff record.",
		AcceptedRecommendations: []string{"rec_a", "rec_b"},
		RejectedAlternatives:    []string{"alt_1", "alt_2"},
		RejectedAlternativeReasons: map[string]string{
			"alt_2": "breaks wire compatibility",
			"alt_1": "global lock contention",
		},
		RequirementBaseline: []DecisionContractSignature{
			{Path: "docs/a.md", FileSHA256: "sha_a", ExportedSignatureDigest: "sig_a"},
			{Path: "docs/b.md", FileSHA256: "sha_b"},
		},
		RequirementBaselineCaptured: true,
		CodeInventorySHA256:         "inv_sha256_deadbeef",
		Evaluation: &AlternativeEvaluation{
			Dimensions: AlternativeDimensionScores{
				Correctness:          5,
				Simplicity:           4,
				OperationalCost:      2,
				ImplementationEffort: 3,
			},
		},
		CreatedAt: now,
	}

	digA, err := ComputeDecisionRecordDigest(recA)
	if err != nil {
		t.Fatalf("ComputeDecisionRecordDigest(recA): %v", err)
	}
	digB, err := ComputeDecisionRecordDigest(recB)
	if err != nil {
		t.Fatalf("ComputeDecisionRecordDigest(recB): %v", err)
	}
	if digA != digB {
		t.Fatalf("expected identical digests for equivalent Wave 2A records: %s vs %s", digA, digB)
	}
	recB.RecordDigest = digA
	if err := VerifyDecisionRecordDigest(recB); err != nil {
		t.Fatalf("VerifyDecisionRecordDigest(recB): %v", err)
	}

	// Tampering any Wave 2A field must fail VerifyDecisionRecordDigest.
	tamperCases := []struct {
		name   string
		mutate func(r *DecisionRecord)
	}{
		{"AcceptedRecommendations", func(r *DecisionRecord) { r.AcceptedRecommendations[0] = "rec_tampered" }},
		{"RejectedAlternativeReasons", func(r *DecisionRecord) { r.RejectedAlternativeReasons["alt_1"] = "tampered" }},
		{"RequirementBaseline.FileSHA256", func(r *DecisionRecord) { r.RequirementBaseline[0].FileSHA256 = "tampered" }},
		{"RequirementBaselineCaptured", func(r *DecisionRecord) { r.RequirementBaselineCaptured = false }},
		{"CodeInventorySHA256", func(r *DecisionRecord) { r.CodeInventorySHA256 = "tampered_inv" }},
		{"Dimensions.Correctness", func(r *DecisionRecord) { r.Evaluation.Dimensions.Correctness = 1 }},
		{"Dimensions.Simplicity", func(r *DecisionRecord) { r.Evaluation.Dimensions.Simplicity = 1 }},
		{"Dimensions.OperationalCost", func(r *DecisionRecord) { r.Evaluation.Dimensions.OperationalCost = 5 }},
		{"Dimensions.ImplementationEffort", func(r *DecisionRecord) { r.Evaluation.Dimensions.ImplementationEffort = 5 }},
	}
	for _, tc := range tamperCases {
		tampered := CloneDecisionRecord(recB)
		tc.mutate(&tampered)
		if err := VerifyDecisionRecordDigest(tampered); err == nil {
			t.Fatalf("expected VerifyDecisionRecordDigest to fail after tampering %s", tc.name)
		}
	}
}

func TestPhase9DecisionRecordFrozenPrePhase9CompatAndTamperDetection(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	// 1. Frozen pre-Phase-9 DecisionRecord with populated Evaluation and zero Phase 9 fields
	// must serialize to the exact pre-Phase-9 canonical JSON and SHA-256 digest.
	prePhase9 := DecisionRecord{
		ID:                      "dec_pre_phase9",
		AuditID:                 "aud_pre_phase9",
		ThreadID:                "thr_9",
		FindingIDs:              []string{"F-2", "F-1"},
		ProposalIDs:             []string{"prop_b", "prop_a"},
		ProposalDispositions:    map[string]string{"prop_a": "ACCEPTED", "prop_b": "REJECTED"},
		Outcome:                 DecisionPartialAccept,
		Rationale:               "Keep additive contract.",
		AcceptedRisks:           []string{"risk_1"},
		AcceptedRecommendations: []string{"rec_1"},
		AcceptedRecommendationReasons: map[string]string{
			"rec_1": "lowest operational overhead",
		},
		RejectedAlternatives: []string{"alt_1"},
		RejectedAlternativeReasons: map[string]string{
			"alt_1": "breaking schema migration",
		},
		SnapshotSHA:                 "snap_pre9",
		SnapshotFormat:              "workspace_fingerprint_v2",
		RequirementBaselineCaptured: true,
		CodeInventorySHA256:         "inv_pre9",
		Evaluation: &AlternativeEvaluation{
			Dimensions: AlternativeDimensionScores{
				Maintainability:      5,
				Correctness:          5,
				Simplicity:           4,
				OperationalCost:      4,
				ImplementationEffort: 4,
			},
			SupportingEvidence: []string{"ev_b", "ev_a"},
			Advantages:         []string{"zero downtime"},
			Confidence:         0.9,
		},
		Author:    "primary",
		CreatedAt: now,
	}

	canonPre9, err := json.Marshal(CanonicalizeDecisionRecord(prePhase9))
	if err != nil {
		t.Fatalf("marshal prePhase9: %v", err)
	}
	wantPre9JSON := `{"id":"dec_pre_phase9","audit_id":"aud_pre_phase9","thread_id":"thr_9","finding_ids":["F-1","F-2"],"proposal_ids":["prop_a","prop_b"],"proposal_dispositions":{"prop_a":"ACCEPTED","prop_b":"REJECTED"},"outcome":"PARTIAL_ACCEPT","rationale":"Keep additive contract.","accepted_risks":["risk_1"],"accepted_recommendations":["rec_1"],"accepted_recommendation_reasons":{"rec_1":"lowest operational overhead"},"rejected_alternatives":["alt_1"],"rejected_alternative_reasons":{"alt_1":"breaking schema migration"},"snapshot_sha":"snap_pre9","snapshot_format":"workspace_fingerprint_v2","requirement_baseline_captured":true,"code_inventory_sha256":"inv_pre9","evaluation":{"dimensions":{"maintainability":5,"correctness":5,"simplicity":4,"operational_cost":4,"implementation_effort":4},"supporting_evidence":["ev_a","ev_b"],"advantages":["zero downtime"],"confidence":0.9},"author":"primary","record_digest":"","created_at":"2026-12-08T12:00:00Z"}`
	if string(canonPre9) != wantPre9JSON {
		t.Fatalf("pre-Phase-9 canonical JSON drifted:\n got: %s\nwant: %s", canonPre9, wantPre9JSON)
	}
	wantFrozenDigest := SHA256Hex([]byte(wantPre9JSON))
	gotPre9Digest, err := ComputeDecisionRecordDigest(prePhase9)
	if err != nil {
		t.Fatalf("ComputeDecisionRecordDigest(prePhase9): %v", err)
	}
	if gotPre9Digest != wantFrozenDigest {
		t.Fatalf("pre-Phase-9 digest mismatch: got %s, want %s", gotPre9Digest, wantFrozenDigest)
	}

	// Empty / whitespace-only Phase 9 evaluation fields must collapse cleanly to the exact frozen digest.
	prePhase9WithEmptyP9 := CloneDecisionRecord(prePhase9)
	prePhase9WithEmptyP9.Evaluation.ExistingAlternativesConsidered = []string{"", "   "}
	prePhase9WithEmptyP9.Evaluation.MigrationPlan = "   "
	prePhase9WithEmptyP9.Evaluation.ReversibilityNotes = "\t"
	prePhase9WithEmptyP9.Evaluation.EvidenceUncertaintySummary = "  "
	gotEmptyP9Digest, err := ComputeDecisionRecordDigest(prePhase9WithEmptyP9)
	if err != nil {
		t.Fatalf("ComputeDecisionRecordDigest(prePhase9WithEmptyP9): %v", err)
	}
	if gotEmptyP9Digest != wantFrozenDigest {
		t.Fatalf("empty/whitespace Phase 9 fields altered pre-Phase-9 digest: got %s, want %s", gotEmptyP9Digest, wantFrozenDigest)
	}

	// 2. Populated Phase 9 fields normalize deterministically regardless of ordering/whitespace/duplicates.
	recA := CloneDecisionRecord(prePhase9)
	recA.Evaluation.Dimensions.LongTermComplexity = 4
	recA.Evaluation.Dimensions.UserImpact = 5
	recA.Evaluation.Dimensions.MigrationRequirements = 5
	recA.Evaluation.Dimensions.Reversibility = 5
	recA.Evaluation.Dimensions.EvidenceQuality = 4
	recA.Evaluation.ExistingAlternativesConsidered = []string{"  v2 endpoint ", "extend DTO", "extend DTO", ""}
	recA.Evaluation.MigrationPlan = "  additive omitempty rollout  "
	recA.Evaluation.ReversibilityNotes = "  drop optional fields safely  "
	recA.Evaluation.EvidenceUncertaintySummary = "  unit tests verified; prod p99 inferred  "

	recB := CloneDecisionRecord(prePhase9)
	recB.Evaluation.Dimensions.LongTermComplexity = 4
	recB.Evaluation.Dimensions.UserImpact = 5
	recB.Evaluation.Dimensions.MigrationRequirements = 5
	recB.Evaluation.Dimensions.Reversibility = 5
	recB.Evaluation.Dimensions.EvidenceQuality = 4
	recB.Evaluation.ExistingAlternativesConsidered = []string{"extend DTO", "v2 endpoint"}
	recB.Evaluation.MigrationPlan = "additive omitempty rollout"
	recB.Evaluation.ReversibilityNotes = "drop optional fields safely"
	recB.Evaluation.EvidenceUncertaintySummary = "unit tests verified; prod p99 inferred"

	digA, err := ComputeDecisionRecordDigest(recA)
	if err != nil {
		t.Fatalf("ComputeDecisionRecordDigest(recA): %v", err)
	}
	digB, err := ComputeDecisionRecordDigest(recB)
	if err != nil {
		t.Fatalf("ComputeDecisionRecordDigest(recB): %v", err)
	}
	if digA != digB {
		t.Fatalf("expected identical Phase 9 digests for equivalent inputs: %s vs %s", digA, digB)
	}
	if digA == wantFrozenDigest {
		t.Fatalf("Phase 9 populated digest must differ from pre-Phase-9 digest")
	}

	recB.RecordDigest = digA
	if err := VerifyDecisionRecordDigest(recB); err != nil {
		t.Fatalf("VerifyDecisionRecordDigest(recB): %v", err)
	}

	// 3. Mutating EVERY new persisted Phase 9 field MUST break digest verification.
	phase9TamperCases := []struct {
		name   string
		mutate func(r *DecisionRecord)
	}{
		{"Dimensions.LongTermComplexity", func(r *DecisionRecord) { r.Evaluation.Dimensions.LongTermComplexity = 1 }},
		{"Dimensions.UserImpact", func(r *DecisionRecord) { r.Evaluation.Dimensions.UserImpact = 1 }},
		{"Dimensions.MigrationRequirements", func(r *DecisionRecord) { r.Evaluation.Dimensions.MigrationRequirements = 1 }},
		{"Dimensions.Reversibility", func(r *DecisionRecord) { r.Evaluation.Dimensions.Reversibility = 1 }},
		{"Dimensions.EvidenceQuality", func(r *DecisionRecord) { r.Evaluation.Dimensions.EvidenceQuality = 1 }},
		{"ExistingAlternativesConsidered", func(r *DecisionRecord) { r.Evaluation.ExistingAlternativesConsidered[0] = "tampered alt" }},
		{"MigrationPlan", func(r *DecisionRecord) { r.Evaluation.MigrationPlan = "tampered migration" }},
		{"ReversibilityNotes", func(r *DecisionRecord) { r.Evaluation.ReversibilityNotes = "tampered reversibility" }},
		{"EvidenceUncertaintySummary", func(r *DecisionRecord) { r.Evaluation.EvidenceUncertaintySummary = "tampered uncertainty" }},
	}
	for _, tc := range phase9TamperCases {
		tampered := CloneDecisionRecord(recB)
		tc.mutate(&tampered)
		if err := VerifyDecisionRecordDigest(tampered); err == nil {
			t.Fatalf("expected VerifyDecisionRecordDigest to fail after tampering Phase 9 field %s", tc.name)
		}
	}
}
