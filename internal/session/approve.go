package session

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"crossverify/internal/persistence"
	"crossverify/internal/types"
)

// ApprovalPreview captures the read-only summary needed to present and staleness-check
// an interactive human approval prompt without exposing raw Reviewer/Request internals.
type ApprovalPreview struct {
	AuditID         string
	WorkspacePath   string
	AuditType       types.AuditType
	Status          types.JobStatus
	LatestVerdict   types.Verdict
	TotalRounds     int
	UpdatedAt       time.Time
	OpenFindingIDs  []string
}

// ApproveAuditRequest configures a transactional human approval update.
type ApproveAuditRequest struct {
	AuditID         string
	CheckStaleness  bool
	OrigTotalRounds int
	OrigUpdatedAt   time.Time
	Reason          string
	AcknowledgedIDs []string
	PolicyVersion   string
	GitContext      *types.TrustedGitContext
	CollectGit      func(workspacePath string) (*types.TrustedGitContext, error)
	Now             time.Time
}

// ResolveSessionWorkspace returns the canonical session workspace path, falling back
// to Request.WorkspacePath for older records where top-level WorkspacePath is empty.
func ResolveSessionWorkspace(sess *persistence.Session) string {
	if sess == nil {
		return ""
	}
	if ws := strings.TrimSpace(sess.WorkspacePath); ws != "" {
		return ws
	}
	return strings.TrimSpace(sess.Request.WorkspacePath)
}

// CollectUnresolvedFindingIDs returns sorted unique IDs of all unresolved findings
// (OPEN, DISPUTED, and REGRESSED) across LatestSingle and Reviewer states.
func CollectUnresolvedFindingIDs(sess *persistence.Session) []string {
	if sess == nil {
		return nil
	}
	seen := map[string]bool{}
	var ids []string
	addFrom := func(findings []types.Finding) {
		for _, f := range findings {
			if f.ID == "" || seen[f.ID] {
				continue
			}
			if f.Status == types.StatusOpen || f.Status == types.StatusDisputed || f.Status == types.StatusRegressed {
				seen[f.ID] = true
				ids = append(ids, f.ID)
			}
		}
	}
	if sess.LatestSingle != nil {
		addFrom(sess.LatestSingle.Findings)
	}
	for _, st := range sess.Reviewers {
		if st != nil && st.LatestResult != nil {
			addFrom(st.LatestResult.Findings)
		}
	}
	slices.Sort(ids)
	return ids
}

// LoadApprovalPreview loads auditID and projects its resolved workspace and unresolved findings.
func (s *Store) LoadApprovalPreview(auditID string) (*ApprovalPreview, error) {
	sess, err := s.Load(auditID)
	if err != nil {
		return nil, err
	}
	return &ApprovalPreview{
		AuditID:        sess.AuditID,
		WorkspacePath:  ResolveSessionWorkspace(sess),
		AuditType:      sess.AuditType,
		Status:         sess.Status,
		LatestVerdict:  sess.LatestVerdict,
		TotalRounds:    sess.TotalRounds,
		UpdatedAt:      sess.UpdatedAt,
		OpenFindingIDs: CollectUnresolvedFindingIDs(sess),
	}, nil
}

// ApproveAudit validates approval eligibility, collects/verifies the workspace Git snapshot
// outside the store lock, verifies staleness inside Store.UpdateTx, and binds HumanApproval.
func (s *Store) ApproveAudit(req ApproveAuditRequest) (*persistence.Session, time.Time, error) {
	if s == nil {
		return nil, time.Time{}, errors.New("session store is not initialized")
	}
	if err := validateID(req.AuditID); err != nil {
		return nil, time.Time{}, err
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		return nil, time.Time{}, errors.New("approval reason is required")
	}
	if strings.TrimSpace(req.PolicyVersion) == "" {
		return nil, time.Time{}, errors.New("policy version is required")
	}

	gc := req.GitContext
	var defaultAckIDs []string
	if gc == nil {
		if req.CollectGit == nil {
			return nil, time.Time{}, errors.New("cannot bind approval: GitContext or CollectGit callback is required")
		}
		sess, err := s.Load(req.AuditID)
		if err != nil {
			return nil, time.Time{}, fmt.Errorf("load audit %s: %w", req.AuditID, err)
		}
		if sess.Status == types.JobRunning {
			return nil, time.Time{}, fmt.Errorf("audit %s is currently running; wait for completion or cancel first", req.AuditID)
		}
		if sess.AuditType != "" && sess.AuditType != types.AuditCodeDelivery {
			return nil, time.Time{}, fmt.Errorf("only code_delivery audits can unlock git commit/push (got audit_type=%s)", sess.AuditType)
		}
		ws := ResolveSessionWorkspace(sess)
		collected, gerr := req.CollectGit(ws)
		if gerr != nil {
			return nil, time.Time{}, gerr
		}
		if collected == nil || !collected.Available {
			return nil, time.Time{}, fmt.Errorf("cannot bind approval because Git workspace snapshot is unavailable for %q", ws)
		}
		gc = collected
		defaultAckIDs = CollectUnresolvedFindingIDs(sess)
	} else if !gc.Available {
		return nil, time.Time{}, errors.New("cannot bind approval because Git workspace snapshot is unavailable")
	}

	var approvedAt time.Time
	updated, err := s.UpdateTx(req.AuditID, func(fresh *persistence.Session, _ *StoreTx) error {
		if fresh.Status == types.JobRunning {
			return fmt.Errorf("audit %s started running while awaiting confirmation; aborting approval", req.AuditID)
		}
		if req.CheckStaleness && (fresh.TotalRounds != req.OrigTotalRounds || !fresh.UpdatedAt.Equal(req.OrigUpdatedAt)) {
			return fmt.Errorf("audit %s changed while awaiting confirmation (rounds %d->%d); inspect latest status and re-run crossverify approve",
				req.AuditID, req.OrigTotalRounds, fresh.TotalRounds)
		}
		if fresh.AuditType != "" && fresh.AuditType != types.AuditCodeDelivery {
			return fmt.Errorf("only code_delivery audits can unlock git commit/push (got audit_type=%s)", fresh.AuditType)
		}
		ackIDs := req.AcknowledgedIDs
		if ackIDs == nil {
			if defaultAckIDs != nil {
				ackIDs = defaultAckIDs
			} else {
				ackIDs = CollectUnresolvedFindingIDs(fresh)
			}
		}
		now := req.Now.UTC()
		if req.Now.IsZero() {
			now = time.Now().UTC()
		}
		BindHumanApproval(fresh, gc, req.PolicyVersion, reason, ackIDs, now)
		fresh.UpdatedAt = now
		approvedAt = now
		return nil
	})
	if err != nil {
		return nil, time.Time{}, err
	}
	return updated, approvedAt, nil
}
