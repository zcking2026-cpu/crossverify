package collab

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"crossverify/internal/types"
)

func normalizeDigestTime(ts time.Time) time.Time {
	if ts.IsZero() {
		return time.Time{}
	}
	return ts.UTC().Round(0)
}

func cloneIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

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
		if evList[i].SnapshotSHA != evList[j].SnapshotSHA {
			return evList[i].SnapshotSHA < evList[j].SnapshotSHA
		}
		if evList[i].Kind != evList[j].Kind {
			return evList[i].Kind < evList[j].Kind
		}
		if evList[i].Path != evList[j].Path {
			return evList[i].Path < evList[j].Path
		}
		return evList[i].CommandID < evList[j].CommandID
	})

	type replayEvidenceDigest struct {
		ID             string             `json:"id"`
		Kind           types.EvidenceKind `json:"kind"`
		Path           string             `json:"path,omitempty"`
		StartLine      int                `json:"start_line,omitempty"`
		EndLine        int                `json:"end_line,omitempty"`
		SnapshotSHA    string             `json:"snapshot_sha,omitempty"`
		ContentSHA256  string             `json:"content_sha256,omitempty"`
		CommandID      string             `json:"command_id,omitempty"`
		Command        []string           `json:"command,omitempty"`
		ExitCode       *int               `json:"exit_code,omitempty"`
		OutputDigest   string             `json:"output_digest,omitempty"`
		Summary        string             `json:"summary,omitempty"`
		ServerObserved bool               `json:"server_observed"`
		ClaimVerified  bool               `json:"claim_verified,omitempty"`
		ProofSource    string             `json:"proof_source,omitempty"`
		CheckSummary   string             `json:"check_summary,omitempty"`
		CheckDigest    string             `json:"check_digest,omitempty"`
		CreatedBy      string             `json:"created_by,omitempty"`
		FindingIDs     []string           `json:"finding_ids,omitempty"`
	}
	evidenceSnapshots := make([]replayEvidenceDigest, 0, len(evList))
	for _, ev := range evList {
		if id := strings.TrimSpace(ev.ID); id != "" {
			if prev, dup := evByID[id]; dup && (prev.ServerObserved != ev.ServerObserved ||
				prev.ClaimVerified != ev.ClaimVerified ||
				prev.ProofSource != ev.ProofSource ||
				prev.CheckSummary != ev.CheckSummary ||
				prev.CheckDigest != ev.CheckDigest ||
				prev.SnapshotSHA != ev.SnapshotSHA ||
				prev.Kind != ev.Kind ||
				prev.Path != ev.Path ||
				prev.CommandID != ev.CommandID) {
				mismatches = append(mismatches, fmt.Sprintf("duplicate evidence id %q has conflicting provenance flags", id))
			}
			evByID[id] = ev
		}
		evidenceSnapshots = append(evidenceSnapshots, replayEvidenceDigest{
			ID:             ev.ID,
			Kind:           ev.Kind,
			Path:           ev.Path,
			StartLine:      ev.StartLine,
			EndLine:        ev.EndLine,
			SnapshotSHA:    ev.SnapshotSHA,
			ContentSHA256:  ev.ContentSHA256,
			CommandID:      ev.CommandID,
			Command:        slices.Clone(ev.Command),
			ExitCode:       cloneIntPtr(ev.ExitCode),
			OutputDigest:   ev.OutputDigest,
			Summary:        ev.Summary,
			ServerObserved: ev.ServerObserved,
			ClaimVerified:  ev.ClaimVerified,
			ProofSource:    ev.ProofSource,
			CheckSummary:   ev.CheckSummary,
			CheckDigest:    ev.CheckDigest,
			CreatedBy:      ev.CreatedBy,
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
		Key                    string                        `json:"key"`
		FindingID              string                        `json:"finding_id"`
		RawID                  string                        `json:"raw_id,omitempty"`
		ClaimLocation          string                        `json:"claim_location,omitempty"`
		Summary                string                        `json:"summary,omitempty"`
		ClaimEvidence          string                        `json:"claim_evidence,omitempty"`
		ExpectedBehavior       string                        `json:"expected_behavior,omitempty"`
		ActualBehavior         string                        `json:"actual_behavior,omitempty"`
		RootCause              string                        `json:"root_cause,omitempty"`
		UserImpact             string                        `json:"user_impact,omitempty"`
		VerificationCheck      *types.FindingValidationCheck `json:"verification_check,omitempty"`
		ValidationState        types.ValidationState         `json:"validation_state"`
		ValidationSnapshotSHA  string                        `json:"validation_snapshot_sha,omitempty"`
		EvidenceRefs           []string                      `json:"evidence_refs,omitempty"`
		ClusterID              string                        `json:"cluster_id,omitempty"`
		RelatedFindingIDs      []string                      `json:"related_finding_ids,omitempty"`
		ConflictWithFindingIDs []string                      `json:"conflict_with_finding_ids,omitempty"`
		RelationKind           types.FindingRelationKind     `json:"relation_kind,omitempty"`
		EpistemicTier          types.EpistemicTier           `json:"epistemic_tier,omitempty"`
		Assumptions            []string                      `json:"assumptions,omitempty"`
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
				} else if strings.TrimSpace(enr.ValidationSnapshotSHA) == "" {
					detail = "validation_snapshot_sha missing; " + detail
				} else if verr := ValidateClaimSpecificCheck(*enr.VerificationCheck); verr != nil {
					detail = fmt.Sprintf("immutable verification_check invalid (%v); %s", verr, detail)
				} else {
					hintSet := false
					if enr.VerificationCheck.ExpectedSubstring != "" || enr.VerificationCheck.ForbiddenSubstring != "" {
						contentChk := types.FindingValidationCheck{
							FindingID:          enr.VerificationCheck.FindingID,
							ExpectedSubstring:  enr.VerificationCheck.ExpectedSubstring,
							ForbiddenSubstring: enr.VerificationCheck.ForbiddenSubstring,
						}
						if verr := ValidateCheckBoundToFinding(contentChk, enr, nil); verr != nil {
							detail = fmt.Sprintf("immutable verification_check invalid (%v); %s", verr, detail)
							hintSet = true
						}
					}
					if !hintSet {
						for _, refID := range enr.EvidenceRefs {
							ev, ok := evByID[strings.TrimSpace(refID)]
							if !ok || !ev.ServerObserved || !ev.ClaimVerified || ev.ProofSource != "finding_check" || !slices.Contains(ev.FindingIDs, fid) {
								continue
							}
							if ev.Kind == types.EvidenceVerifyCommand && strings.TrimSpace(enr.VerificationCheck.CommandID) != "" {
								if verr := ValidateCheckBoundToFinding(*enr.VerificationCheck, enr, ev.Command); verr != nil {
									detail = fmt.Sprintf("immutable verification_check invalid (%v); %s", verr, detail)
									break
								}
							}
							gotDig := strings.TrimSpace(ev.CheckDigest)
							if gotDig == "" {
								detail = fmt.Sprintf("evidence %s missing check_digest; %s", ev.ID, detail)
								break
							}
							wantDig := ComputeFindingCheckProofDigest(fid, enr.ValidationSnapshotSHA, *enr.VerificationCheck, ev)
							if wantDig == "" || gotDig != wantDig {
								detail = fmt.Sprintf("evidence %s check_digest mismatch; %s", ev.ID, detail)
								break
							}
						}
					}
				}
				mismatches = append(mismatches, fmt.Sprintf("finding %s has validation_state CONFIRMED without server-observed evidence (claim_verified=true required; %s)", fid, detail))
			} else {
				mismatches = append(mismatches, fmt.Sprintf("finding %s has validation_state %s without server-observed evidence", fid, enr.ValidationState))
			}
		}
		if enr.EpistemicTier == types.EpistemicConfirmed {
			switch {
			case isSpeculativeFinding(enr):
				mismatches = append(mismatches, fmt.Sprintf("finding %s has epistemic_tier CONFIRMED despite speculative/optional/assumption markers", fid))
			case enr.ValidationState != types.ValidationConfirmed:
				mismatches = append(mismatches, fmt.Sprintf("finding %s has epistemic_tier CONFIRMED with non-CONFIRMED validation_state %s", fid, enr.ValidationState))
			case !HasClaimVerifiedEvidence(fid, in.Enrichments, in.Evidence):
				mismatches = append(mismatches, fmt.Sprintf("finding %s has epistemic_tier CONFIRMED without valid server-observed finding_check proof", fid))
			}
		}
		findingSnapshots = append(findingSnapshots, replayFindingDigest{
			Key:                    fid,
			FindingID:              enr.FindingID,
			RawID:                  enr.Lineage.RawID,
			ClaimLocation:          enr.Lineage.ClaimLocation,
			Summary:                enr.Summary,
			ClaimEvidence:          enr.ClaimEvidence,
			ExpectedBehavior:       enr.ExpectedBehavior,
			ActualBehavior:         enr.ActualBehavior,
			RootCause:              enr.RootCause,
			UserImpact:             enr.UserImpact,
			VerificationCheck:      types.CloneFindingValidationCheck(enr.VerificationCheck),
			ValidationState:        enr.ValidationState,
			ValidationSnapshotSHA:  enr.ValidationSnapshotSHA,
			EvidenceRefs:           sortedStringsCopy(enr.EvidenceRefs),
			ClusterID:              enr.ClusterID,
			RelatedFindingIDs:      sortedStringsCopy(enr.RelatedFindingIDs),
			ConflictWithFindingIDs: sortedStringsCopy(enr.ConflictWithFindingIDs),
			RelationKind:           enr.RelationKind,
			EpistemicTier:          enr.EpistemicTier,
			Assumptions:            sortedStringsCopy(enr.Assumptions),
		})
	}

	// 5. Verify every Thread.Summary.VerifiedEvidenceRefs strictly points to ServerObserved == true evidence.
	threads := slices.Clone(in.Threads)
	sort.SliceStable(threads, func(i, j int) bool {
		return threads[i].ID < threads[j].ID
	})

	type replayThreadMessageDigest struct {
		ID                  string                 `json:"id"`
		Sequence            int                    `json:"sequence"`
		Round               int                    `json:"round"`
		Author              string                 `json:"author"`
		AuthorType          string                 `json:"author_type,omitempty"`
		RoleID              string                 `json:"role_id,omitempty"`
		Stance              types.DiscussionStance `json:"stance"`
		Content             string                 `json:"content"`
		EvidenceRefs        []string               `json:"evidence_refs,omitempty"`
		ProposalIDs         []string               `json:"proposal_ids,omitempty"`
		ConclusionChanged   bool                   `json:"conclusion_changed,omitempty"`
		Interrupted         bool                   `json:"interrupted,omitempty"`
		CreatedAt           time.Time              `json:"created_at,omitempty"`
		NoveltyKeys         []string               `json:"novelty_keys,omitempty"`
		ResolvedConflictIDs []string               `json:"resolved_conflict_ids,omitempty"`
	}
	type replayThreadSummaryDigest struct {
		OriginalClaim        string    `json:"original_claim"`
		CompetingProposals   []string  `json:"competing_proposals,omitempty"`
		KeyCounterarguments  []string  `json:"key_counterarguments,omitempty"`
		VerifiedEvidenceRefs []string  `json:"verified_evidence_refs,omitempty"`
		UnresolvedQuestions  []string  `json:"unresolved_questions,omitempty"`
		GeneratedAt          time.Time `json:"generated_at,omitempty"`
	}
	type replayThreadDigest struct {
		ID                    string                      `json:"id"`
		Topic                 string                      `json:"topic,omitempty"`
		FindingIDs            []string                    `json:"finding_ids,omitempty"`
		Participants          []string                    `json:"participants,omitempty"`
		Status                types.ThreadStatus          `json:"status"`
		CurrentRound          int                         `json:"current_round"`
		MaxRounds             int                         `json:"max_rounds,omitempty"`
		StagnantTurns         int                         `json:"stagnant_turns,omitempty"`
		UnresolvedReason      string                      `json:"unresolved_reason,omitempty"`
		MessageCount          int                         `json:"message_count"`
		Messages              []replayThreadMessageDigest `json:"messages,omitempty"`
		Summary               *replayThreadSummaryDigest  `json:"summary,omitempty"`
		VerifiedEvidenceRefs  []string                    `json:"verified_evidence_refs,omitempty"`
		SeenNoveltyKeys       []string                    `json:"seen_novelty_keys,omitempty"`
		ZeroNoveltyRounds     int                         `json:"zero_novelty_rounds,omitempty"`
		OpenConflictIDs       []string                    `json:"open_conflict_ids,omitempty"`
		StopReason            string                      `json:"stop_reason,omitempty"`
		ReferencedDecisionIDs []string                    `json:"referenced_decision_ids,omitempty"`
	}
	threadSnapshots := make([]replayThreadDigest, 0, len(threads))
	for _, th := range threads {
		var verifiedRefs []string
		var summaryDigest *replayThreadSummaryDigest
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
			summaryDigest = &replayThreadSummaryDigest{
				OriginalClaim:        th.Summary.OriginalClaim,
				CompetingProposals:   slices.Clone(th.Summary.CompetingProposals),
				KeyCounterarguments:  slices.Clone(th.Summary.KeyCounterarguments),
				VerifiedEvidenceRefs: verifiedRefs,
				UnresolvedQuestions:  slices.Clone(th.Summary.UnresolvedQuestions),
				GeneratedAt:          normalizeDigestTime(th.Summary.GeneratedAt),
			}
		}
		var msgDigests []replayThreadMessageDigest
		if len(th.Messages) > 0 {
			msgDigests = make([]replayThreadMessageDigest, 0, len(th.Messages))
			for _, msg := range th.Messages {
				msgDigests = append(msgDigests, replayThreadMessageDigest{
					ID:                  msg.ID,
					Sequence:            msg.Sequence,
					Round:               msg.Round,
					Author:              msg.Author,
					AuthorType:          msg.AuthorType,
					RoleID:              msg.RoleID,
					Stance:              msg.Stance,
					Content:             msg.Content,
					EvidenceRefs:        sortedStringsCopy(msg.EvidenceRefs),
					ProposalIDs:         sortedStringsCopy(msg.ProposalIDs),
					ConclusionChanged:   msg.ConclusionChanged,
					Interrupted:         msg.Interrupted,
					CreatedAt:           normalizeDigestTime(msg.CreatedAt),
					NoveltyKeys:         sortedStringsCopy(msg.NoveltyKeys),
					ResolvedConflictIDs: sortedStringsCopy(msg.ResolvedConflictIDs),
				})
			}
		}
		threadSnapshots = append(threadSnapshots, replayThreadDigest{
			ID:                    th.ID,
			Topic:                 th.Topic,
			FindingIDs:            sortedStringsCopy(th.FindingIDs),
			Participants:          sortedStringsCopy(th.Participants),
			Status:                th.Status,
			CurrentRound:          th.CurrentRound,
			MaxRounds:             th.MaxRounds,
			StagnantTurns:         th.StagnantTurns,
			UnresolvedReason:      th.UnresolvedReason,
			MessageCount:          len(th.Messages),
			Messages:              msgDigests,
			Summary:               summaryDigest,
			VerifiedEvidenceRefs:  verifiedRefs,
			SeenNoveltyKeys:       sortedStringsCopy(th.SeenNoveltyKeys),
			ZeroNoveltyRounds:     th.ZeroNoveltyRounds,
			OpenConflictIDs:       sortedStringsCopy(th.OpenConflictIDs),
			StopReason:            th.StopReason,
			ReferencedDecisionIDs: sortedStringsCopy(th.ReferencedDecisionIDs),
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
