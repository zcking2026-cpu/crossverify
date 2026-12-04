package persistence

import (
	"time"

	"crossverify/internal/types"
)

const CurrentProfileSchemaVersion = 1

// ReviewerProfileLedger is persisted atomically at <sessionsDir>/profiles/reviewers.json
// under its own dedicated cross-process lock (profiles/reviewers.lock), strictly separate
// from per-audit and per-collab locks (F-004).
type ReviewerProfileLedger struct {
	ProfileSchemaVersion int                                         `json:"profile_schema_version"`
	Profiles             map[string]types.ReviewerPerformanceProfile `json:"profiles"`
	UpdatedAt            time.Time                                   `json:"updated_at"`
}
