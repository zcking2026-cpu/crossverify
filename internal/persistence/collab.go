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
	CollabSchemaVersion int                                         `json:"collab_schema_version"`
	AuditID             string                                      `json:"audit_id"`
	Revision            uint64                                      `json:"revision"`
	CostLedger          types.CostLedgerSnapshot                    `json:"cost_ledger,omitempty"`
	RecipientBindings   map[string]types.TranscriptRecipientBinding `json:"recipient_bindings,omitempty"`
	AppliedOpIDs        map[string]types.OpReceipt                  `json:"applied_op_ids,omitempty"`
	CreatedAt           time.Time                                   `json:"created_at"`
	UpdatedAt           time.Time                                   `json:"updated_at"`
}
