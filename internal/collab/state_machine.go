package collab

import (
	"errors"
	"fmt"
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
	if requireClaimVerified {
		if enr.VerificationCheck == nil || ValidateClaimSpecificCheck(*enr.VerificationCheck) != nil {
			return false
		}
	}

	refIDs := make(map[string]struct{}, len(enr.EvidenceRefs))
	for _, id := range enr.EvidenceRefs {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			refIDs[trimmed] = struct{}{}
		}
	}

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
		if !linked {
			continue
		}
		if !requireClaimVerified {
			return true
		}
		if !ev.ClaimVerified || ev.ProofSource != "finding_check" {
			continue
		}
		// Enforce claim-grounding and command specificity identically in replay/qualification.
		// If VerificationCheck specifies a CommandID, only a command evidence ref carrying ev.Command
		// (or an exact non-command check on file_span) satisfies ValidateCheckBoundToFinding.
		if strings.TrimSpace(enr.VerificationCheck.CommandID) != "" && ev.Kind != types.EvidenceVerifyCommand {
			continue
		}
		if ValidateCheckBoundToFinding(*enr.VerificationCheck, enr, ev.Command) == nil {
			return true
		}
	}
	return false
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
