package persistence

import (
	"time"

	"crossverify/internal/types"
)

const CurrentKnowledgeSchemaVersion = 1

// KnowledgeGraphRecord is the workspace-scoped persisted envelope storing a
// ProjectKnowledgeGraph alongside its cumulative engineering-intelligence cost ledger.
type KnowledgeGraphRecord struct {
	KnowledgeSchemaVersion int                          `json:"knowledge_schema_version"`
	WorkspaceHash          string                       `json:"workspace_hash"`
	WorkspacePath          string                       `json:"workspace_path"`
	Generation             int64                        `json:"generation"`
	Graph                  *types.ProjectKnowledgeGraph `json:"graph,omitempty"`
	CostLedger             types.CostLedgerSnapshot     `json:"cost_ledger,omitempty"`
	CreatedAt              time.Time                    `json:"created_at"`
	UpdatedAt              time.Time                    `json:"updated_at"`
}
