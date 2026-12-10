package collab

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"crossverify/internal/types"
)

// NewDecisionID generates a random dec_<12hex> decision identifier using crypto/rand.
func NewDecisionID() string {
	return randomHexID("dec", 6)
}

func normalizeInputStringList(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, item := range in {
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
	return out
}

// ComputeDecisionDigest delegates to the single shared pure canonicalizer in internal/types
// so internal/collab and internal/intel can never diverge on canonical JSON bytes (INV-11, F-007).
func ComputeDecisionDigest(rec types.DecisionRecord) (string, error) {
	return types.ComputeDecisionRecordDigest(rec)
}

// VerifyDecisionDigest recomputes the canonical DecisionRecord digest and rejects
// any empty or mismatched RecordDigest.
func VerifyDecisionDigest(rec types.DecisionRecord) error {
	return types.VerifyDecisionRecordDigest(rec)
}

// DecisionInput carries validated inputs for constructing an immutable Phase 3 / Phase 7 DecisionRecord.
type DecisionInput struct {
	AuditID                       string
	ThreadID                      string
	FindingIDs                    []string
	ProposalIDs                   []string
	ProposalDispositions          map[string]string
	Outcome                       types.DecisionOutcome
	Rationale                     string
	AcceptedRisks                 []string
	AcceptedRecommendations       []string
	AcceptedRecommendationReasons map[string]string
	RejectedAlternatives          []string
	RejectedAlternativeReasons    map[string]string
	SnapshotSHA                   string
	SnapshotFormat                string
	ContractBaseline              []types.DecisionContractSignature
	RequirementBaseline           []types.DecisionContractSignature
	RequirementBaselineCaptured   bool
	CodeInventorySHA256           string
	Evaluation                    *types.AlternativeEvaluation
	SupersedesDecisionID          string
	Author                        string
	Now                           time.Time
}

// BuildDecisionRecord validates DecisionInput against existing decision history,
// mints a fresh DecisionID, stamps CreatedAt, and computes the canonical RecordDigest.
func BuildDecisionRecord(in DecisionInput, existing []types.DecisionRecord) (types.DecisionRecord, error) {
	auditID := strings.TrimSpace(in.AuditID)
	if auditID == "" {
		return types.DecisionRecord{}, errors.New("decision audit_id is required")
	}
	if !in.Outcome.IsValid() {
		return types.DecisionRecord{}, fmt.Errorf("invalid decision outcome %q", in.Outcome)
	}
	rationale := strings.TrimSpace(in.Rationale)
	if rationale == "" {
		if in.Outcome == types.DecisionReject {
			return types.DecisionRecord{}, errors.New("decision outcome REJECT requires non-empty rationale explaining justification or accepted risks")
		}
		return types.DecisionRecord{}, errors.New("decision rationale is required")
	}

	supersedesID := strings.TrimSpace(in.SupersedesDecisionID)
	if supersedesID != "" {
		found := false
		for _, prev := range existing {
			if prev.ID == supersedesID && (prev.AuditID == "" || prev.AuditID == auditID) {
				found = true
				break
			}
		}
		if !found {
			return types.DecisionRecord{}, fmt.Errorf("supersedes_decision_id %q does not reference an existing decision in audit %q", supersedesID, auditID)
		}
	}

	existingIDs := make(map[string]struct{}, len(existing))
	for _, prev := range existing {
		if prev.ID != "" {
			existingIDs[prev.ID] = struct{}{}
		}
	}
	decID := NewDecisionID()
	for {
		if _, dup := existingIDs[decID]; !dup {
			break
		}
		decID = NewDecisionID()
	}

	ts := in.Now
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	ts = ts.UTC().Round(0)

	var baselineCopy []types.DecisionContractSignature
	if len(in.ContractBaseline) > 0 {
		baselineCopy = make([]types.DecisionContractSignature, len(in.ContractBaseline))
		copy(baselineCopy, in.ContractBaseline)
	}
	var reqBaselineCopy []types.DecisionContractSignature
	if len(in.RequirementBaseline) > 0 {
		reqBaselineCopy = make([]types.DecisionContractSignature, len(in.RequirementBaseline))
		copy(reqBaselineCopy, in.RequirementBaseline)
	}
	dispCopy, derr := types.NormalizeProposalDispositions(in.ProposalDispositions)
	if derr != nil {
		return types.DecisionRecord{}, derr
	}
	acceptedReasonsCopy, aerr := types.NormalizeStringMapTrimmed(in.AcceptedRecommendationReasons, "accepted_recommendation_reasons")
	if aerr != nil {
		return types.DecisionRecord{}, aerr
	}
	rejectedReasonsCopy, rerr := types.NormalizeStringMapTrimmed(in.RejectedAlternativeReasons, "rejected_alternative_reasons")
	if rerr != nil {
		return types.DecisionRecord{}, rerr
	}

	rec := types.DecisionRecord{
		ID:                            decID,
		AuditID:                       auditID,
		ThreadID:                      strings.TrimSpace(in.ThreadID),
		FindingIDs:                    normalizeInputStringList(in.FindingIDs),
		ProposalIDs:                   normalizeInputStringList(in.ProposalIDs),
		ProposalDispositions:          dispCopy,
		Outcome:                       in.Outcome,
		Rationale:                     rationale,
		AcceptedRisks:                 normalizeInputStringList(in.AcceptedRisks),
		AcceptedRecommendations:       types.NormalizeStringSliceTrimmedUnique(in.AcceptedRecommendations),
		AcceptedRecommendationReasons: acceptedReasonsCopy,
		RejectedAlternatives:          normalizeInputStringList(in.RejectedAlternatives),
		RejectedAlternativeReasons:    rejectedReasonsCopy,
		SnapshotSHA:                   strings.TrimSpace(in.SnapshotSHA),
		SnapshotFormat:                strings.TrimSpace(in.SnapshotFormat),
		ContractBaseline:              baselineCopy,
		RequirementBaseline:           reqBaselineCopy,
		RequirementBaselineCaptured:   in.RequirementBaselineCaptured,
		CodeInventorySHA256:           strings.TrimSpace(in.CodeInventorySHA256),
		Evaluation:                    types.CloneAlternativeEvaluation(in.Evaluation),
		SupersedesDecisionID:          supersedesID,
		Author:                        strings.TrimSpace(in.Author),
		CreatedAt:                     ts,
	}

	digest, err := ComputeDecisionDigest(rec)
	if err != nil {
		return types.DecisionRecord{}, err
	}
	rec.RecordDigest = digest
	return rec, nil
}

func sortedStringsCopy(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		trimmed := strings.TrimSpace(s)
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
