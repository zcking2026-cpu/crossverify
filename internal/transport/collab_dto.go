package transport

import "crossverify/internal/types"

// DiscussProposalInput carries a technical proposal submitted via verify_discuss.
type DiscussProposalInput struct {
	Title          string   `json:"title"`
	Summary        string   `json:"summary"`
	Approach       string   `json:"approach,omitempty"`
	Tradeoffs      string   `json:"tradeoffs,omitempty"`
	Risks          string   `json:"risks,omitempty"`
	EffortEstimate string   `json:"effort_estimate,omitempty"`
	AffectedFiles  []string `json:"affected_files,omitempty"`
}

// DiscussRequest is the wire DTO for the additive MCP tool `verify_discuss`.
type DiscussRequest struct {
	Action          string                `json:"action"` // start | respond | rebut | history | summarize | park
	AuditID         string                `json:"audit_id"`
	ThreadID        string                `json:"thread_id,omitempty"`
	Topic           string                `json:"topic,omitempty"`
	FindingIDs      []string              `json:"finding_ids,omitempty"`
	Message         string                `json:"message,omitempty"`
	Stance          string                `json:"stance,omitempty"`
	Proposal        *DiscussProposalInput `json:"proposal,omitempty"`
	TargetReviewers []string              `json:"target_reviewers,omitempty"`
	VerifyCommands  []string              `json:"verify_commands,omitempty"`
	Reason          string                `json:"reason,omitempty"`
	Detail          string                `json:"detail,omitempty"` // compact | full
	IdempotencyKey  string                `json:"idempotency_key,omitempty"`
}

// DiscussResponse is returned by `verify_discuss`.
type DiscussResponse struct {
	AuditID                  string                    `json:"audit_id"`
	CollaborationState       types.CollaborationState  `json:"collaboration_state"`
	Thread                   *types.DiscussionThread   `json:"thread,omitempty"`
	Threads                  []types.DiscussionThread  `json:"threads,omitempty"`
	Proposals                []types.TechnicalProposal `json:"proposals,omitempty"`
	Evidence                 []types.EvidenceReference `json:"evidence,omitempty"`
	Summary                  *types.ThreadSummary      `json:"summary,omitempty"`
	PendingDecisionThreadIDs []string                  `json:"pending_decision_thread_ids,omitempty"`
	Replayed                 bool                      `json:"replayed,omitempty"`
	NextAction               string                    `json:"next_action,omitempty"`
	Warnings                 []string                  `json:"warnings,omitempty"`
}
