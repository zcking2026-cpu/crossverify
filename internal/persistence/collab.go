package persistence

import (
	"time"

	"crossverify/internal/types"
)

const CurrentCollabSchemaVersion = 1

// CollabState is the single atomic per-audit sidecar document stored at
// <sessionsDir>/collab/<auditID>.json. Keeping collaboration, cost accounting,
// and digest-bound recipient bindings outside <auditID>.json guarantees core
// v2 delivery sessions remain 100% readable by older hooks during rollout/rollback.
type CollabState struct {
	CollabSchemaVersion      int                                         `json:"collab_schema_version"`
	AuditID                  string                                      `json:"audit_id"`
	Revision                 uint64                                      `json:"revision"`
	CollaborationState       types.CollaborationState                    `json:"collaboration_state,omitempty"`
	PendingDecisionThreadIDs []string                                    `json:"pending_decision_thread_ids,omitempty"`
	UnresolvedReason         string                                      `json:"unresolved_reason,omitempty"`
	ActiveAttempt            *types.CollabActiveAttempt                  `json:"active_attempt,omitempty"`
	AttemptLog               []types.CollabAttemptRecord                 `json:"attempt_log,omitempty"`
	CostLedger               types.CostLedgerSnapshot                    `json:"cost_ledger,omitempty"`
	RecipientBindings        map[string]types.TranscriptRecipientBinding `json:"recipient_bindings,omitempty"`
	AppliedOpIDs             map[string]types.OpReceipt                  `json:"applied_op_ids,omitempty"`
	ActiveBaselineID         string                                      `json:"active_baseline_id,omitempty"`
	Baselines                []types.AnalysisBaseline                    `json:"baselines,omitempty"`
	Enrichments              map[string]types.FindingEnrichment          `json:"enrichments,omitempty"`
	Evidence                 []types.EvidenceReference                   `json:"evidence,omitempty"`
	Threads                  []types.DiscussionThread                    `json:"threads,omitempty"`
	Proposals                []types.TechnicalProposal                   `json:"proposals,omitempty"`
	Decisions                []types.DecisionRecord                      `json:"decisions,omitempty"`
	Tasks                    []types.ImprovementTask                     `json:"tasks,omitempty"`
	CreatedAt                time.Time                                   `json:"created_at"`
	UpdatedAt                time.Time                                   `json:"updated_at"`
}
