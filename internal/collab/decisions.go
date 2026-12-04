package collab

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"crossverify/internal/types"
)

// NewDecisionID generates a random dec_<12hex> decision identifier using crypto/rand.
func NewDecisionID() string {
	return randomHexID("dec", 6)
}

func sortedStringsCopy(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	cp := slices.Clone(in)
	sort.Strings(cp)
	return cp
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

// ComputeDecisionDigest computes the deterministic canonical JSON SHA-256 hex digest
// over all immutable fields of a DecisionRecord (with RecordDigest zeroed and slices
// sorted deterministically on a defensive copy).
func ComputeDecisionDigest(rec types.DecisionRecord) (string, error) {
	cp := rec
	cp.RecordDigest = ""
	if !cp.CreatedAt.IsZero() {
		cp.CreatedAt = cp.CreatedAt.UTC().Round(0)
	}
	cp.FindingIDs = sortedStringsCopy(cp.FindingIDs)
	cp.ProposalIDs = sortedStringsCopy(cp.ProposalIDs)
	cp.AcceptedRisks = sortedStringsCopy(cp.AcceptedRisks)
	cp.RejectedAlternatives = sortedStringsCopy(cp.RejectedAlternatives)

	raw, err := json.Marshal(cp)
	if err != nil {
		return "", fmt.Errorf("marshal canonical decision record: %w", err)
	}
	return types.SHA256Hex(raw), nil
}

// VerifyDecisionDigest recomputes the canonical DecisionRecord digest and rejects
// any empty or mismatched RecordDigest.
func VerifyDecisionDigest(rec types.DecisionRecord) error {
	if strings.TrimSpace(rec.RecordDigest) == "" {
		return fmt.Errorf("decision %q record_digest is empty", rec.ID)
	}
	want, err := ComputeDecisionDigest(rec)
	if err != nil {
		return err
	}
	if len(rec.RecordDigest) != len(want) || subtle.ConstantTimeCompare([]byte(rec.RecordDigest), []byte(want)) != 1 {
		return fmt.Errorf("decision %q record_digest mismatch: got %q, want %q", rec.ID, rec.RecordDigest, want)
	}
	return nil
}

// DecisionInput carries validated inputs for constructing an immutable Phase 3 DecisionRecord.
type DecisionInput struct {
	AuditID              string
	ThreadID             string
	FindingIDs           []string
	ProposalIDs          []string
	Outcome              types.DecisionOutcome
	Rationale            string
	AcceptedRisks        []string
	RejectedAlternatives []string
	SnapshotSHA          string
	SupersedesDecisionID string
	Author               string
	Now                  time.Time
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

	rec := types.DecisionRecord{
		ID:                   decID,
		AuditID:              auditID,
		ThreadID:             strings.TrimSpace(in.ThreadID),
		FindingIDs:           normalizeInputStringList(in.FindingIDs),
		ProposalIDs:          normalizeInputStringList(in.ProposalIDs),
		Outcome:              in.Outcome,
		Rationale:            rationale,
		AcceptedRisks:        normalizeInputStringList(in.AcceptedRisks),
		RejectedAlternatives: normalizeInputStringList(in.RejectedAlternatives),
		SnapshotSHA:          strings.TrimSpace(in.SnapshotSHA),
		SupersedesDecisionID: supersedesID,
		Author:               strings.TrimSpace(in.Author),
		CreatedAt:            ts,
	}

	digest, err := ComputeDecisionDigest(rec)
	if err != nil {
		return types.DecisionRecord{}, err
	}
	rec.RecordDigest = digest
	return rec, nil
}
