package collab

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"crossverify/internal/types"
)

// ErrInvalidTransition is returned when a collaboration lifecycle transition
// violates the 14-state machine or involves an unknown CollaborationState.
var ErrInvalidTransition = errors.New("invalid collaboration state transition")

// allowedTransitions encodes every legal edge of the 14-state collaboration
// lifecycle from Rev 4 Section 6.1 in deterministic canonical order.
var allowedTransitions = map[types.CollaborationState][]types.CollaborationState{
	types.CollabReviewPending: {
		types.CollabReviewRunning,
		types.CollabCancelled,
	},
	types.CollabReviewRunning: {
		types.CollabFindingsAvailable,
		types.CollabVerified,
		types.CollabFailed,
		types.CollabCancelled,
	},
	types.CollabFindingsAvailable: {
		types.CollabDiscussionPending,
		types.CollabDiscussionActive,
		types.CollabVerificationRunning,
		types.CollabDecisionPending,
		types.CollabReviewRunning,
	},
	types.CollabDiscussionPending: {
		types.CollabDiscussionActive,
		types.CollabVerificationRunning,
		types.CollabDecisionPending,
		types.CollabUnresolved,
		types.CollabCancelled,
	},
	types.CollabDiscussionActive: {
		types.CollabVerificationRunning,
		types.CollabDecisionPending,
		types.CollabUnresolved,
		types.CollabDiscussionPending,
		types.CollabFailed,
		types.CollabCancelled,
	},
	types.CollabVerificationRunning: {
		types.CollabDiscussionActive,
		types.CollabDecisionPending,
		types.CollabFindingsAvailable,
		types.CollabFailed,
		types.CollabCancelled,
	},
	types.CollabDecisionPending: {
		types.CollabImprovementPending,
		types.CollabUnresolved,
		types.CollabVerified,
		types.CollabDiscussionActive,
		types.CollabReviewRunning,
	},
	types.CollabImprovementPending: {
		types.CollabImplementationRunning,
		types.CollabUnresolved,
		types.CollabCancelled,
	},
	types.CollabImplementationRunning: {
		types.CollabReReviewPending,
		types.CollabUnresolved,
		types.CollabCancelled,
	},
	types.CollabReReviewPending: {
		types.CollabVerified,
		types.CollabDiscussionActive,
		types.CollabImplementationRunning,
		types.CollabFailed,
		types.CollabCancelled,
	},
	types.CollabVerified: {
		types.CollabReReviewPending,
		types.CollabReviewRunning,
	},
	types.CollabUnresolved: {
		types.CollabDiscussionActive,
		types.CollabVerificationRunning,
		types.CollabDecisionPending,
		types.CollabImprovementPending,
		types.CollabReviewRunning,
	},
	types.CollabFailed: {
		types.CollabReviewRunning,
		types.CollabDiscussionActive,
		types.CollabVerificationRunning,
		types.CollabReReviewPending,
	},
	types.CollabCancelled: {
		types.CollabReviewRunning,
		types.CollabDiscussionActive,
	},
}

// AllowedTransitions returns a cloned slice of all legal target states from the given state.
// Unknown states return nil.
func AllowedTransitions(from types.CollaborationState) []types.CollaborationState {
	targets, ok := allowedTransitions[from]
	if !ok {
		return nil
	}
	return slices.Clone(targets)
}

// ValidateTransition verifies that transitioning from -> to is permitted.
// Identity transitions (from == to) are allowed when the state is valid.
// Invalid states or disallowed edges fail with a wrapped ErrInvalidTransition.
func ValidateTransition(from, to types.CollaborationState) error {
	if !from.IsValid() || !to.IsValid() {
		return fmt.Errorf("%w: %q -> %q", ErrInvalidTransition, from, to)
	}
	if from == to {
		return nil
	}
	for _, allowed := range allowedTransitions[from] {
		if allowed == to {
			return nil
		}
	}
	return fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, from, to)
}

// DeriveInitialState maps a core JobStatus, Verdict, and unresolved finding count
// into the initial CollaborationState for an audit.
func DeriveInitialState(status types.JobStatus, verdict types.Verdict, openFindings int) types.CollaborationState {
	switch status {
	case types.JobRunning:
		return types.CollabReviewRunning
	case types.JobFailed, types.JobInterrupted:
		return types.CollabFailed
	case types.JobCancelled:
		return types.CollabCancelled
	case types.JobCompleted:
		if verdict == types.VerdictPass && openFindings == 0 {
			return types.CollabVerified
		}
		return types.CollabFindingsAvailable
	default:
		return types.CollabReviewPending
	}
}

func stripDoubleQuotedSegments(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inQuote := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inQuote = false
			}
			continue
		}
		if c == '"' {
			inQuote = true
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

var checkSummaryFailRe = regexp.MustCompile(
	`(?:^|[^a-z0-9_])(?:failed|fail:|mismatch|not found|did not pass|rejected|ad-hoc|ad_hoc|skipped|timeout|timed out|unavailable|error:)(?:$|[^a-z0-9_])`,
)

func checkSummaryAttestsPass(summary string) bool {
	trimmed := strings.TrimSpace(summary)
	if trimmed == "" {
		return false
	}
	unquoted := strings.ToLower(stripDoubleQuotedSegments(trimmed))
	if strings.HasPrefix(unquoted, "command ") {
		rest := strings.TrimLeft(unquoted[len("command "):], " \t")
		if sp := strings.IndexAny(rest, " \t("); sp >= 0 {
			unquoted = "command " + rest[sp:]
		}
	}
	return !checkSummaryFailRe.MatchString(unquoted)
}

func hasLinkedServerEvidence(
	findingID string,
	enrichments map[string]types.FindingEnrichment,
	evidence []types.EvidenceReference,
	requireClaimVerified bool,
) bool {
	if strings.TrimSpace(findingID) == "" || len(enrichments) == 0 || len(evidence) == 0 {
		return false
	}
	enr, ok := enrichments[findingID]
	if !ok {
		return false
	}

	refIDs := make(map[string]struct{}, len(enr.EvidenceRefs))
	for _, id := range enr.EvidenceRefs {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			refIDs[trimmed] = struct{}{}
		}
	}

	if !requireClaimVerified {
		for _, ev := range evidence {
			if !ev.ServerObserved {
				continue
			}
			linked := slices.Contains(ev.FindingIDs, findingID)
			if !linked {
				if id := strings.TrimSpace(ev.ID); id != "" {
					_, linked = refIDs[id]
				}
			}
			if linked {
				return true
			}
		}
		return false
	}

	if enr.VerificationCheck == nil {
		return false
	}
	chk := *enr.VerificationCheck
	if ValidateClaimSpecificCheck(chk) != nil {
		return false
	}
	wantSnapshotSHA := strings.TrimSpace(enr.ValidationSnapshotSHA)
	if wantSnapshotSHA == "" || len(refIDs) == 0 {
		return false
	}

	needContent := chk.ExpectedSubstring != "" || chk.ForbiddenSubstring != ""
	wantCmdID := strings.TrimSpace(chk.CommandID)
	needCmd := wantCmdID != ""
	if !needContent && !needCmd {
		return false
	}

	parsedLoc := parseFindingLocation(enr.Lineage.ClaimLocation)
	contentChk := types.FindingValidationCheck{
		FindingID:          chk.FindingID,
		ExpectedSubstring:  chk.ExpectedSubstring,
		ForbiddenSubstring: chk.ForbiddenSubstring,
	}

	hasContentProof := !needContent
	hasCmdProof := !needCmd

	for _, ev := range evidence {
		if !ev.ServerObserved || !ev.ClaimVerified || ev.ProofSource != "finding_check" {
			continue
		}
		evID := strings.TrimSpace(ev.ID)
		if evID == "" {
			continue
		}
		if _, inEnrRefs := refIDs[evID]; !inEnrRefs {
			continue
		}
		if !slices.Contains(ev.FindingIDs, findingID) {
			continue
		}
		if strings.TrimSpace(ev.SnapshotSHA) != wantSnapshotSHA {
			continue
		}
		if !checkSummaryAttestsPass(ev.CheckSummary) {
			continue
		}
		gotDigest := strings.TrimSpace(ev.CheckDigest)
		if gotDigest == "" {
			continue
		}
		wantDigest := ComputeFindingCheckProofDigest(findingID, wantSnapshotSHA, chk, ev)
		if wantDigest == "" || len(gotDigest) != len(wantDigest) || subtle.ConstantTimeCompare([]byte(gotDigest), []byte(wantDigest)) != 1 {
			continue
		}

		if needContent && !hasContentProof && ev.Kind == types.EvidenceFileSpan {
			evPath := normalizeEvidencePath(ev.Path)
			if evPath != "" && strings.TrimSpace(ev.ContentSHA256) != "" && ev.StartLine > 0 && ev.EndLine >= ev.StartLine {
				locMatch := true
				if !parsedLoc.isInline {
					if !parsedLoc.valid || evPath != parsedLoc.path {
						locMatch = false
					} else if parsedLoc.startLine > 0 && (ev.StartLine > parsedLoc.startLine || ev.EndLine < parsedLoc.endLine) {
						locMatch = false
					}
				}
				if locMatch && ValidateCheckBoundToFinding(contentChk, enr, nil) == nil {
					hasContentProof = true
				}
			}
		}

		if needCmd && !hasCmdProof && ev.Kind == types.EvidenceVerifyCommand {
			if strings.TrimSpace(ev.CommandID) == wantCmdID &&
				len(ev.Command) > 0 && strings.TrimSpace(ev.Command[0]) != "" &&
				ev.ExitCode != nil &&
				strings.TrimSpace(ev.OutputDigest) != "" &&
				(chk.ExpectedExitCode == nil || *ev.ExitCode == *chk.ExpectedExitCode) &&
				(!chk.ExpectNonZeroExit || *ev.ExitCode != 0) &&
				ValidateCheckBoundToFinding(chk, enr, ev.Command) == nil {
				hasCmdProof = true
			}
		}

		if hasContentProof && hasCmdProof {
			return true
		}
	}
	return hasContentProof && hasCmdProof
}

// HasClaimVerifiedEvidence reports whether findingID holds a valid immutable finding-owned
// VerificationCheck and links to at least one server-observed EvidenceReference with
// ClaimVerified == true and ProofSource == "finding_check" (F-004).
func HasClaimVerifiedEvidence(findingID string, enrichments map[string]types.FindingEnrichment, evidence []types.EvidenceReference) bool {
	return hasLinkedServerEvidence(findingID, enrichments, evidence, true)
}

// HasQualifyingServerEvidence reports whether findingID has a qualifying terminal
// validation state (CONFIRMED, PARTIALLY_CONFIRMED, or REJECTED) backed by qualifying
// server-observed evidence: CONFIRMED strictly requires ClaimVerified == true, while
// PARTIALLY_CONFIRMED and REJECTED require ServerObserved == true (F-004, F-005).
func HasQualifyingServerEvidence(findingID string, enrichments map[string]types.FindingEnrichment, evidence []types.EvidenceReference) bool {
	if strings.TrimSpace(findingID) == "" || len(enrichments) == 0 || len(evidence) == 0 {
		return false
	}
	enr, ok := enrichments[findingID]
	if !ok || !enr.ValidationState.IsQualifyingServerVerified() {
		return false
	}
	if enr.ValidationState == types.ValidationConfirmed {
		return HasClaimVerifiedEvidence(findingID, enrichments, evidence)
	}
	return hasLinkedServerEvidence(findingID, enrichments, evidence, false)
}

// EvaluateStalledOutcome determines the deterministic audit-level CollaborationState
// and unresolved reason when a discussion thread reaches STALLED (F-005).
func EvaluateStalledOutcome(findingIDs []string, enrichments map[string]types.FindingEnrichment, evidence []types.EvidenceReference) (types.CollaborationState, string) {
	const insufficientReason = "insufficient_verified_evidence_stalled"

	if len(findingIDs) == 0 {
		for _, ev := range evidence {
			if ev.ServerObserved {
				return types.CollabDecisionPending, ""
			}
		}
		return types.CollabUnresolved, insufficientReason
	}

	for _, fid := range findingIDs {
		if !HasQualifyingServerEvidence(fid, enrichments, evidence) {
			return types.CollabUnresolved, insufficientReason
		}
	}
	return types.CollabDecisionPending, ""
}
