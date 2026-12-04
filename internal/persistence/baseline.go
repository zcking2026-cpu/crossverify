package persistence

import (
	"time"

	"crossverify/internal/types"
)

const CurrentBaselineSchemaVersion = 1

// StandaloneBaselineRecord persists an immutable workspace-scoped AnalysisBaseline
// under <sessionsDir>/baselines/<baselineID>.json so Config C can execute
// verify_baseline(create) on a fresh workspace BEFORE verify_start(baseline_id=...) (F-016).
type StandaloneBaselineRecord struct {
	BaselineSchemaVersion int                        `json:"baseline_schema_version"`
	Baseline              types.AnalysisBaseline     `json:"baseline"`
	AppliedOpIDs          map[string]types.OpReceipt `json:"applied_op_ids,omitempty"`
	CreatedAt             time.Time                  `json:"created_at"`
	UpdatedAt             time.Time                  `json:"updated_at"`
}
