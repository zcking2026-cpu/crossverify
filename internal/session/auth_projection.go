package session

import (
	"time"

	"crossverify/internal/persistence"
	"crossverify/internal/types"
)

// PassAuthCandidate is an authorization-focused projection of a persisted session,
// decoupling delivery hook evaluation from full Session/reviewer storage details.
type PassAuthCandidate struct {
	AuditID                string
	AuditType              types.AuditType
	DeliveryMode           types.DeliveryMode
	WorkspacePath          string
	Status                 types.JobStatus
	LatestVerdict          types.Verdict
	UpdatedAt              time.Time
	PassBinding            *types.PassBinding
	HumanApproval          *persistence.HumanApproval
	MigratedFromLegacy     bool
	VerifiedGitUnavailable bool
}

// ListAuthCandidates scans the store via ListSessions and returns authorization projections
// for all readable sessions, preserving corrupt/future-schema skip behavior.
func (s *Store) ListAuthCandidates() ([]PassAuthCandidate, error) {
	sessions, err := s.ListSessions()
	if err != nil {
		return nil, err
	}
	out := make([]PassAuthCandidate, 0, len(sessions))
	for _, sess := range sessions {
		if sess == nil {
			continue
		}
		out = append(out, PassAuthCandidate{
			AuditID:                sess.AuditID,
			AuditType:              sess.AuditType,
			DeliveryMode:           sess.DeliveryMode,
			WorkspacePath:          sess.WorkspacePath,
			Status:                 sess.Status,
			LatestVerdict:          sess.LatestVerdict,
			UpdatedAt:              sess.UpdatedAt,
			PassBinding:            sess.PassBinding,
			HumanApproval:          sess.HumanApproval,
			MigratedFromLegacy:     sess.MigratedFromLegacy,
			VerifiedGitUnavailable: sess.VerifiedGitUnavailable,
		})
	}
	return out, nil
}
