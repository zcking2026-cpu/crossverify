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
}
