package types

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

func canonicalSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	cp := make([]string, len(in))
	copy(cp, in)
	sort.Strings(cp)
	return cp
}

func canonicalAlternativeEvaluation(src *AlternativeEvaluation) *AlternativeEvaluation {
	if src == nil {
		return nil
	}
	cp := *src
	cp.SupportingEvidence = canonicalSortedStrings(src.SupportingEvidence)
	cp.Advantages = canonicalSortedStrings(src.Advantages)
	cp.Disadvantages = canonicalSortedStrings(src.Disadvantages)
	cp.HiddenDependencies = canonicalSortedStrings(src.HiddenDependencies)
	cp.LongTermConsequences = canonicalSortedStrings(src.LongTermConsequences)
	cp.UnresolvedUncertainties = canonicalSortedStrings(src.UnresolvedUncertainties)
	return &cp
}

func canonicalContractBaseline(src []DecisionContractSignature) []DecisionContractSignature {
	if len(src) == 0 {
		return nil
	}
	cp := make([]DecisionContractSignature, len(src))
	copy(cp, src)
	sort.Slice(cp, func(i, j int) bool {
		if cp[i].Path != cp[j].Path {
			return cp[i].Path < cp[j].Path
		}
		if cp[i].FileSHA256 != cp[j].FileSHA256 {
			return cp[i].FileSHA256 < cp[j].FileSHA256
		}
		return cp[i].ExportedSignatureDigest < cp[j].ExportedSignatureDigest
	})
	return cp
}

func canonicalProposalDispositions(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]string, len(src))
	for k, v := range src {
		tk := strings.TrimSpace(k)
		tv := strings.ToUpper(strings.TrimSpace(v))
		if tk == "" || tv == "" {
			continue
		}
		out[tk] = tv
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// CanonicalizeDecisionRecord returns a deterministic canonical copy of rec suitable for
// digest hashing. All Phase 7 additive fields use omitempty and remain nil/zero on legacy
// records so historical DecisionRecords retain byte-for-byte identical canonical JSON.
func CanonicalizeDecisionRecord(rec DecisionRecord) DecisionRecord {
	cp := rec
	cp.RecordDigest = ""
	if !cp.CreatedAt.IsZero() {
		cp.CreatedAt = cp.CreatedAt.UTC().Round(0)
	}
	cp.FindingIDs = canonicalSortedStrings(cp.FindingIDs)
	cp.ProposalIDs = canonicalSortedStrings(cp.ProposalIDs)
	cp.AcceptedRisks = canonicalSortedStrings(cp.AcceptedRisks)
	cp.RejectedAlternatives = canonicalSortedStrings(cp.RejectedAlternatives)
	cp.ContractBaseline = canonicalContractBaseline(cp.ContractBaseline)
	cp.ProposalDispositions = canonicalProposalDispositions(cp.ProposalDispositions)
	cp.Evaluation = canonicalAlternativeEvaluation(cp.Evaluation)
	return cp
}

// ComputeDecisionRecordDigest computes the single authoritative SHA-256 hex digest shared
// by both internal/collab and internal/intel (INV-10, INV-11) so ledger replay and graph
// projection can never diverge.
func ComputeDecisionRecordDigest(rec DecisionRecord) (string, error) {
	cp := CanonicalizeDecisionRecord(rec)
	raw, err := json.Marshal(cp)
	if err != nil {
		return "", fmt.Errorf("marshal canonical decision record: %w", err)
	}
	return SHA256Hex(raw), nil
}

// VerifyDecisionRecordDigest checks rec.RecordDigest in constant time against
// ComputeDecisionRecordDigest.
func VerifyDecisionRecordDigest(rec DecisionRecord) error {
	stored := strings.TrimSpace(rec.RecordDigest)
	if stored == "" {
		return fmt.Errorf("decision %q record_digest is empty", rec.ID)
	}
	want, err := ComputeDecisionRecordDigest(rec)
	if err != nil {
		return err
	}
	if len(stored) != len(want) || subtle.ConstantTimeCompare([]byte(stored), []byte(want)) != 1 {
		return fmt.Errorf("decision %q record_digest mismatch: got %q, want %q", rec.ID, stored, want)
	}
	return nil
}
