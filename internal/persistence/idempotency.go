package persistence

import "time"

const CurrentIdempotencySchemaVersion = 1

type IdempotencyStatus string

const (
	IdempotencyPending   IdempotencyStatus = "PENDING"
	IdempotencyCommitted IdempotencyStatus = "COMMITTED"
)

// IdempotencyEntry tracks a recoverable two-step verify_start intent claim.
type IdempotencyEntry struct {
	ScopeKey           string            `json:"scope_key"`
	RequestFingerprint string            `json:"request_fingerprint"`
	Status             IdempotencyStatus `json:"status"`
	AuditID            string            `json:"audit_id"`
	AttemptID          string            `json:"attempt_id"`
	OwnerPID           int               `json:"owner_pid"`
	LeaseExpiresAt     time.Time         `json:"lease_expires_at"`
	CreatedAt          time.Time         `json:"created_at"`
	UpdatedAt          time.Time         `json:"updated_at"`
}

// IdempotencyLedger is persisted atomically at <sessionsDir>/idempotency/ledger.json.
type IdempotencyLedger struct {
	SchemaVersion int                         `json:"schema_version"`
	Entries       map[string]IdempotencyEntry `json:"entries"`
	UpdatedAt     time.Time                   `json:"updated_at"`
}
