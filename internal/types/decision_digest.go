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
	cp.ExistingAlternativesConsidered = NormalizeStringSliceTrimmedUnique(src.ExistingAlternativesConsidered)
	cp.MigrationPlan = strings.TrimSpace(src.MigrationPlan)
	cp.ReversibilityNotes = strings.TrimSpace(src.ReversibilityNotes)
	cp.EvidenceUncertaintySummary = strings.TrimSpace(src.EvidenceUncertaintySummary)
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

// NormalizeProposalDispositions deterministically normalizes proposal disposition keys
// (trimming whitespace) and values (upper-casing trimmed strings). Any empty trimmed key or
// empty normalized value is omitted; if two distinct raw keys normalize to the same
// non-empty trimmed key, an error is returned deterministically.
func NormalizeProposalDispositions(src map[string]string) (map[string]string, error) {
	if len(src) == 0 {
		return nil, nil
	}
	rawKeys := make([]string, 0, len(src))
	for k := range src {
		rawKeys = append(rawKeys, k)
	}
	sort.Strings(rawKeys)

	seenNormalized := make(map[string]struct{}, len(rawKeys))
	out := make(map[string]string, len(rawKeys))
	for _, k := range rawKeys {
		tk := strings.TrimSpace(k)
		if tk == "" {
			continue
		}
		if _, dup := seenNormalized[tk]; dup {
			return nil, fmt.Errorf("conflicting proposal_dispositions keys normalizing to %q", tk)
		}
		seenNormalized[tk] = struct{}{}
		tv := strings.ToUpper(strings.TrimSpace(src[k]))
		if tv == "" {
			continue
		}
		out[tk] = tv
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func canonicalProposalDispositions(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	if norm, err := NormalizeProposalDispositions(src); err == nil {
		return norm
	}
	rawKeys := make([]string, 0, len(src))
	for k := range src {
		rawKeys = append(rawKeys, k)
	}
	sort.Strings(rawKeys)

	out := make(map[string]string, len(src))
	for _, k := range rawKeys {
		tk := strings.TrimSpace(k)
		tv := strings.ToUpper(strings.TrimSpace(src[k]))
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

// NormalizeStringMapTrimmed deterministically trims keys and values in src.
// It returns (nil, nil) when len(src) == 0, sorts raw keys before validation,
// rejects any empty trimmed key or value, and rejects duplicate/colliding normalized keys.
func NormalizeStringMapTrimmed(src map[string]string, label string) (map[string]string, error) {
	if len(src) == 0 {
		return nil, nil
	}
	label = strings.TrimSpace(label)
	if label == "" {
		label = "map"
	}
	rawKeys := make([]string, 0, len(src))
	for k := range src {
		rawKeys = append(rawKeys, k)
	}
	sort.Strings(rawKeys)

	seenNormalized := make(map[string]struct{}, len(rawKeys))
	out := make(map[string]string, len(rawKeys))
	for _, k := range rawKeys {
		tk := strings.TrimSpace(k)
		tv := strings.TrimSpace(src[k])
		if tk == "" || tv == "" {
			return nil, fmt.Errorf("%s cannot contain an empty key or value", label)
		}
		if _, dup := seenNormalized[tk]; dup {
			return nil, fmt.Errorf("conflicting %s keys normalizing to %q", label, tk)
		}
		seenNormalized[tk] = struct{}{}
		out[tk] = tv
	}
	return out, nil
}

// NormalizeStringSliceTrimmedUnique trims whitespace from each entry, drops empty items,
// deduplicates, and returns a sorted slice (or nil when empty).
func NormalizeStringSliceTrimmedUnique(src []string) []string {
	if len(src) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(src))
	out := make([]string, 0, len(src))
	for _, item := range src {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

func canonicalStringMapTrimmed(src map[string]string, label string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	if norm, err := NormalizeStringMapTrimmed(src, label); err == nil {
		return norm
	}
	rawKeys := make([]string, 0, len(src))
	for k := range src {
		rawKeys = append(rawKeys, k)
	}
	sort.Strings(rawKeys)

	out := make(map[string]string, len(src))
	for _, k := range rawKeys {
		tk := strings.TrimSpace(k)
		tv := strings.TrimSpace(src[k])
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
	cp.AcceptedRecommendations = NormalizeStringSliceTrimmedUnique(cp.AcceptedRecommendations)
	if len(cp.AcceptedRecommendationReasons) > 0 {
		cp.AcceptedRecommendationReasons = canonicalStringMapTrimmed(cp.AcceptedRecommendationReasons, "accepted_recommendation_reasons")
	} else {
		cp.AcceptedRecommendationReasons = nil
	}
	cp.RejectedAlternatives = canonicalSortedStrings(cp.RejectedAlternatives)
	cp.RejectedAlternativeReasons = canonicalStringMapTrimmed(cp.RejectedAlternativeReasons, "rejected_alternative_reasons")
	cp.ContractBaseline = canonicalContractBaseline(cp.ContractBaseline)
	cp.RequirementBaseline = canonicalContractBaseline(cp.RequirementBaseline)
	cp.CodeInventorySHA256 = strings.TrimSpace(cp.CodeInventorySHA256)
	cp.ProposalDispositions = canonicalProposalDispositions(cp.ProposalDispositions)
	cp.Evaluation = canonicalAlternativeEvaluation(cp.Evaluation)
	return cp
}

// ComputeDecisionRecordDigest computes the single authoritative SHA-256 hex digest shared
// by both internal/collab and internal/intel (INV-10, INV-11) so ledger replay and graph
// projection can never diverge.
func ComputeDecisionRecordDigest(rec DecisionRecord) (string, error) {
	if _, err := NormalizeProposalDispositions(rec.ProposalDispositions); err != nil {
		return "", err
	}
	if _, err := NormalizeStringMapTrimmed(rec.RejectedAlternativeReasons, "rejected_alternative_reasons"); err != nil {
		return "", err
	}
	if len(rec.AcceptedRecommendationReasons) > 0 {
		if _, err := NormalizeStringMapTrimmed(rec.AcceptedRecommendationReasons, "accepted_recommendation_reasons"); err != nil {
			return "", err
		}
	}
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
