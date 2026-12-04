package collab

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"crossverify/internal/types"
)

// ReplayInput collects all persisted Phase 3–5 artifacts for deterministic verification replay.
type ReplayInput struct {
	AuditID     string
	Baselines   []types.AnalysisBaseline
	Enrichments map[string]types.FindingEnrichment
	Evidence    []types.EvidenceReference
	Threads     []types.DiscussionThread
	Decisions   []types.DecisionRecord
}

// ReplayAuditState deterministically re-verifies every decision digest, baseline digest,
// finding server-evidence provenance, and thread verified evidence reference, producing
// a canonical RecomputedStateDigest across sorted artifacts.
func ReplayAuditState(in ReplayInput) types.AuditReplayReport {
	report := types.AuditReplayReport{
		AuditID:          strings.TrimSpace(in.AuditID),
		CheckedDecisions: len(in.Decisions),
		CheckedBaselines: len(in.Baselines),
		CheckedFindings:  len(in.Enrichments),
		CheckedEvidence:  len(in.Evidence),
		CheckedThreads:   len(in.Threads),
	}

	var mismatches []string

	// 1. Verify every DecisionRecord digest deterministically.
	decisions := slices.Clone(in.Decisions)
	sort.SliceStable(decisions, func(i, j int) bool {
		if decisions[i].ID != decisions[j].ID {
			return decisions[i].ID < decisions[j].ID
		}
		return decisions[i].RecordDigest < decisions[j].RecordDigest
	})

	type replayDecisionDigest struct {
		ID               string `json:"id"`
		AuditID          string `json:"audit_id,omitempty"`
		Outcome          string `json:"outcome"`
		RecordDigest     string `json:"record_digest"`
		RecomputedDigest string `json:"recomputed_digest"`
	}
	decisionSnapshots := make([]replayDecisionDigest, 0, len(decisions))
	for _, dec := range decisions {
		if report.AuditID != "" && dec.AuditID != "" && dec.AuditID != report.AuditID {
			mismatches = append(mismatches, fmt.Sprintf("decision %s audit_id mismatch: got %q, want %q", dec.ID, dec.AuditID, report.AuditID))
		}
		if err := VerifyDecisionDigest(dec); err != nil {
			mismatches = append(mismatches, fmt.Sprintf("decision digest verification failed: %v", err))
		}
		recomp, err := ComputeDecisionDigest(dec)
		if err != nil {
			recomp = ""
		}
		decisionSnapshots = append(decisionSnapshots, replayDecisionDigest{
			ID:               dec.ID,
			AuditID:          dec.AuditID,
			Outcome:          string(dec.Outcome),
			RecordDigest:     dec.RecordDigest,
			RecomputedDigest: recomp,
		})
	}

	// 2. Verify every AnalysisBaseline digest deterministically.
	baselines := slices.Clone(in.Baselines)
	sort.SliceStable(baselines, func(i, j int) bool {
		if baselines[i].ID != baselines[j].ID {
			return baselines[i].ID < baselines[j].ID
		}
		return baselines[i].BaselineDigest < baselines[j].BaselineDigest
	})

	type replayBaselineDigest struct {
		ID               string `json:"id"`
		BaselineDigest   string `json:"baseline_digest"`
		RecomputedDigest string `json:"recomputed_digest"`
	}
	baselineSnapshots := make([]replayBaselineDigest, 0, len(baselines))
	for _, b := range baselines {
		if err := VerifyBaselineDigest(b); err != nil {
			mismatches = append(mismatches, fmt.Sprintf("baseline digest verification failed: %v", err))
		}
		recomp, err := ComputeBaselineDigest(b)
		if err != nil {
			recomp = ""
		}
		baselineSnapshots = append(baselineSnapshots, replayBaselineDigest{
			ID:               b.ID,
			BaselineDigest:   b.BaselineDigest,
			RecomputedDigest: recomp,
		})
	}

	// 3. Index evidence references deterministically.
	evByID := make(map[string]types.EvidenceReference, len(in.Evidence))
	evList := slices.Clone(in.Evidence)
	sort.SliceStable(evList, func(i, j int) bool {
		if evList[i].ID != evList[j].ID {
			return evList[i].ID < evList[j].ID
		}
		return evList[i].SnapshotSHA < evList[j].SnapshotSHA
	})

	type replayEvidenceDigest struct {
		ID             string             `json:"id"`
		Kind           types.EvidenceKind `json:"kind"`
		SnapshotSHA    string             `json:"snapshot_sha,omitempty"`
		ContentSHA256  string             `json:"content_sha256,omitempty"`
		OutputDigest   string             `json:"output_digest,omitempty"`
		ServerObserved bool               `json:"server_observed"`
		ClaimVerified  bool               `json:"claim_verified,omitempty"`
		ProofSource    string             `json:"proof_source,omitempty"`
		FindingIDs     []string           `json:"finding_ids,omitempty"`
	}
	evidenceSnapshots := make([]replayEvidenceDigest, 0, len(evList))
	for _, ev := range evList {
		if id := strings.TrimSpace(ev.ID); id != "" {
			if prev, dup := evByID[id]; dup && (prev.ServerObserved != ev.ServerObserved || prev.ClaimVerified != ev.ClaimVerified || prev.ProofSource != ev.ProofSource) {
				mismatches = append(mismatches, fmt.Sprintf("duplicate evidence id %q has conflicting provenance flags", id))
			}
			evByID[id] = ev
		}
		evidenceSnapshots = append(evidenceSnapshots, replayEvidenceDigest{
			ID:             ev.ID,
			Kind:           ev.Kind,
			SnapshotSHA:    ev.SnapshotSHA,
			ContentSHA256:  ev.ContentSHA256,
			OutputDigest:   ev.OutputDigest,
			ServerObserved: ev.ServerObserved,
			ClaimVerified:  ev.ClaimVerified,
			ProofSource:    ev.ProofSource,
			FindingIDs:     sortedStringsCopy(ev.FindingIDs),
		})
	}

	// 4. Verify every FindingEnrichment provenance deterministically.
	findingKeys := make([]string, 0, len(in.Enrichments))
	for k := range in.Enrichments {
		findingKeys = append(findingKeys, k)
	}
	sort.Strings(findingKeys)

	type replayFindingDigest struct {
		Key                   string                        `json:"key"`
		FindingID             string                        `json:"finding_id"`
		Summary               string                        `json:"summary,omitempty"`
		ClaimEvidence         string                        `json:"claim_evidence,omitempty"`
		VerificationCheck     *types.FindingValidationCheck `json:"verification_check,omitempty"`
		ValidationState       types.ValidationState         `json:"validation_state"`
		ValidationSnapshotSHA string                        `json:"validation_snapshot_sha,omitempty"`
		EvidenceRefs          []string                      `json:"evidence_refs,omitempty"`
	}
	findingSnapshots := make([]replayFindingDigest, 0, len(findingKeys))
	for _, fid := range findingKeys {
		enr := in.Enrichments[fid]
		if enr.FindingID != "" && enr.FindingID != fid {
			mismatches = append(mismatches, fmt.Sprintf("finding map key %q mismatches enrichment finding_id %q", fid, enr.FindingID))
		}
		if enr.ValidationState.IsQualifyingServerVerified() && !HasQualifyingServerEvidence(fid, in.Enrichments, in.Evidence) {
			if enr.ValidationState == types.ValidationConfirmed {
				detail := "proof_source=finding_check required"
				if enr.VerificationCheck == nil {
					detail = "immutable verification_check missing; " + detail
				} else if verr := ValidateCheckBoundToFinding(*enr.VerificationCheck, enr, nil); verr != nil && strings.TrimSpace(enr.VerificationCheck.CommandID) == "" {
					detail = fmt.Sprintf("immutable verification_check invalid (%v); %s", verr, detail)
				} else if verr := ValidateClaimSpecificCheck(*enr.VerificationCheck); verr != nil {
					detail = fmt.Sprintf("immutable verification_check invalid (%v); %s", verr, detail)
				}
				mismatches = append(mismatches, fmt.Sprintf("finding %s has validation_state CONFIRMED without server-observed evidence (claim_verified=true required; %s)", fid, detail))
			} else {
				mismatches = append(mismatches, fmt.Sprintf("finding %s has validation_state %s without server-observed evidence", fid, enr.ValidationState))
			}
		}
		findingSnapshots = append(findingSnapshots, replayFindingDigest{
			Key:                   fid,
			FindingID:             enr.FindingID,
			Summary:               enr.Summary,
			ClaimEvidence:         enr.ClaimEvidence,
			VerificationCheck:     cloneFindingValidationCheck(enr.VerificationCheck),
			ValidationState:       enr.ValidationState,
			ValidationSnapshotSHA: enr.ValidationSnapshotSHA,
			EvidenceRefs:          sortedStringsCopy(enr.EvidenceRefs),
		})
	}

	// 5. Verify every Thread.Summary.VerifiedEvidenceRefs strictly points to ServerObserved == true evidence.
	threads := slices.Clone(in.Threads)
	sort.SliceStable(threads, func(i, j int) bool {
		return threads[i].ID < threads[j].ID
	})

	type replayThreadDigest struct {
		ID                   string             `json:"id"`
		Status               types.ThreadStatus `json:"status"`
		CurrentRound         int                `json:"current_round"`
		MessageCount         int                `json:"message_count"`
		VerifiedEvidenceRefs []string           `json:"verified_evidence_refs,omitempty"`
	}
	threadSnapshots := make([]replayThreadDigest, 0, len(threads))
	for _, th := range threads {
		var verifiedRefs []string
		if th.Summary != nil {
			verifiedRefs = sortedStringsCopy(th.Summary.VerifiedEvidenceRefs)
			for _, refID := range verifiedRefs {
				trimmedRef := strings.TrimSpace(refID)
				ev, ok := evByID[trimmedRef]
				if !ok {
					mismatches = append(mismatches, fmt.Sprintf("thread %s summary references missing evidence %q in verified_evidence_refs", th.ID, refID))
					continue
				}
				if !ev.ServerObserved {
					mismatches = append(mismatches, fmt.Sprintf("thread %s summary references non-server-observed evidence %q in verified_evidence_refs", th.ID, refID))
				}
			}
		}
		threadSnapshots = append(threadSnapshots, replayThreadDigest{
			ID:                   th.ID,
			Status:               th.Status,
			CurrentRound:         th.CurrentRound,
			MessageCount:         len(th.Messages),
			VerifiedEvidenceRefs: verifiedRefs,
		})
	}

	canonicalState := struct {
		AuditID   string                 `json:"audit_id"`
		Decisions []replayDecisionDigest `json:"decisions"`
		Baselines []replayBaselineDigest `json:"baselines"`
		Evidence  []replayEvidenceDigest `json:"evidence"`
		Findings  []replayFindingDigest  `json:"findings"`
		Threads   []replayThreadDigest   `json:"threads"`
	}{
		AuditID:   report.AuditID,
		Decisions: decisionSnapshots,
		Baselines: baselineSnapshots,
		Evidence:  evidenceSnapshots,
		Findings:  findingSnapshots,
		Threads:   threadSnapshots,
	}

	raw, _ := json.Marshal(canonicalState)
	report.RecomputedStateDigest = types.SHA256Hex(raw)
	report.Mismatches = mismatches
	report.Verified = len(mismatches) == 0
	return report
}

func severitySortRank(sev types.Severity) int {
	switch types.Severity(strings.ToUpper(strings.TrimSpace(string(sev)))) {
	case types.SeverityCritical:
		return 4
	case types.SeverityHigh:
		return 3
	case types.SeverityMedium:
		return 2
	case types.SeverityLow:
		return 1
	default:
		return 0
	}
}

// FilterFindings returns deterministically sorted deep-cloned FindingEnrichments
// matching the optional case-insensitive severity, category, reqClass, and valState filters.
func FilterFindings(enrichments map[string]types.FindingEnrichment, severity, category, reqClass, valState string) []types.FindingEnrichment {
	if len(enrichments) == 0 {
		return nil
	}
	wantSev := strings.TrimSpace(severity)
	wantCat := strings.TrimSpace(category)
	wantReqClass := strings.TrimSpace(reqClass)
	wantValState := strings.TrimSpace(valState)

	type entry struct {
		key string
		enr types.FindingEnrichment
	}
	var matched []entry
	for k, enr := range enrichments {
		if wantSev != "" && !strings.EqualFold(string(enr.Severity), wantSev) {
			continue
		}
		if wantCat != "" && !strings.EqualFold(string(enr.Category), wantCat) {
			continue
		}
		if wantReqClass != "" && !strings.EqualFold(string(enr.RequirementClass), wantReqClass) {
			continue
		}
		if wantValState != "" && !strings.EqualFold(string(enr.ValidationState), wantValState) {
			continue
		}
		matched = append(matched, entry{key: k, enr: cloneEnrichment(enr)})
	}

	sort.Slice(matched, func(i, j int) bool {
		ra, rb := severitySortRank(matched[i].enr.Severity), severitySortRank(matched[j].enr.Severity)
		if ra != rb {
			return ra > rb
		}
		if matched[i].enr.FindingID != matched[j].enr.FindingID {
			return matched[i].enr.FindingID < matched[j].enr.FindingID
		}
		return matched[i].key < matched[j].key
	})

	out := make([]types.FindingEnrichment, len(matched))
	for i, m := range matched {
		out[i] = m.enr
	}
	return out
}
