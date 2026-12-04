package types

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strings"
	"time"
)

// ModelPricing defines per-1M-token USD rates plus optional fixed per-call surcharges.
type ModelPricing struct {
	InputPer1M      float64 `yaml:"input_per_1m" json:"input_per_1m"`
	OutputPer1M     float64 `yaml:"output_per_1m" json:"output_per_1m"`
	ReasoningPer1M  float64 `yaml:"reasoning_per_1m,omitempty" json:"reasoning_per_1m,omitempty"`
	CacheReadPer1M  float64 `yaml:"cache_read_per_1m,omitempty" json:"cache_read_per_1m,omitempty"`
	CacheWritePer1M float64 `yaml:"cache_write_per_1m,omitempty" json:"cache_write_per_1m,omitempty"`
	FixedPerCallUSD float64 `yaml:"fixed_per_call_usd,omitempty" json:"fixed_per_call_usd,omitempty"`
}

// IsConfigured reports whether any non-negative billing rate is explicitly set.
func (p *ModelPricing) IsConfigured() bool {
	if p == nil {
		return false
	}
	return p.InputPer1M >= 0 && p.OutputPer1M >= 0 &&
		(p.InputPer1M > 0 || p.OutputPer1M > 0 || p.ReasoningPer1M > 0 || p.FixedPerCallUSD > 0)
}

// RecipientIdentity uniquely identifies the downstream model recipient that received a wire transcript.
// Warm-resume is allowed ONLY when all 5 fields match identically along with the exact transcript digest.
type RecipientIdentity struct {
	ProviderName       string `json:"provider_name"`
	NormalizedEndpoint string `json:"normalized_endpoint"`
	RoutingIdentity    string `json:"routing_identity,omitempty"`
	CanonicalModelID   string `json:"canonical_model_id"`
	Dialect            string `json:"dialect"`
}

// NormalizeEndpointURL canonicalizes scheme://lowercase-host:explicit-port/normalized-base-path
// while stripping userinfo, query parameters, and fragments.
func NormalizeEndpointURL(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		switch scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	cleanPath := strings.TrimRight(u.EscapedPath(), "/")
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	if port != "" {
		return scheme + "://" + host + ":" + port + cleanPath
	}
	return scheme + "://" + host + cleanPath
}

// IsComplete reports whether all mandatory fields of RecipientIdentity are populated.
func (r RecipientIdentity) IsComplete() bool {
	return strings.TrimSpace(r.ProviderName) != "" &&
		strings.TrimSpace(r.NormalizedEndpoint) != "" &&
		strings.TrimSpace(r.CanonicalModelID) != "" &&
		strings.TrimSpace(r.Dialect) != ""
}

// Equals performs strict equality across all 5 recipient dimensions.
func (r RecipientIdentity) Equals(other RecipientIdentity) bool {
	return r.ProviderName == other.ProviderName &&
		r.NormalizedEndpoint == other.NormalizedEndpoint &&
		r.RoutingIdentity == other.RoutingIdentity &&
		r.CanonicalModelID == other.CanonicalModelID &&
		r.Dialect == other.Dialect
}

// TranscriptRecipientBinding pairs a RecipientIdentity with the exact SHA-256 and generation
// of the persisted wire transcript bytes so split-file writes or legacy overwrites force ColdStart.
type TranscriptRecipientBinding struct {
	Identity             RecipientIdentity `json:"identity"`
	TranscriptSHA256     string            `json:"transcript_sha256"`
	TranscriptGeneration uint64            `json:"transcript_generation"`
	BoundAt              time.Time         `json:"bound_at"`
}

// SHA256Hex returns the lowercase hex SHA-256 digest of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// OpReceipt records a durable idempotency outcome co-published with its state mutation.
type OpReceipt struct {
	Key                string    `json:"key"`
	RequestFingerprint string    `json:"request_fingerprint"`
	ResourceID         string    `json:"resource_id,omitempty"`
	AttemptID          string    `json:"attempt_id,omitempty"`
	Round              int       `json:"round,omitempty"`
	Status             string    `json:"status,omitempty"`
	RecordedAt         time.Time `json:"recorded_at"`
}

// CostEntry records a single reservation/settlement event in an audit's CostLedger.
type CostEntry struct {
	ReservationID string    `json:"reservation_id"`
	AuditID       string    `json:"audit_id,omitempty"`
	AttemptID     string    `json:"attempt_id,omitempty"`
	OwnerPID      int       `json:"owner_pid,omitempty"`
	ReviewerAlias string    `json:"reviewer_alias,omitempty"`
	Provider      string    `json:"provider"`
	Model         string    `json:"model"`
	Phase         string    `json:"phase,omitempty"`
	ReservedUSD   float64   `json:"reserved_usd"`
	ActualUSD     float64   `json:"actual_usd,omitempty"`
	UncertainUSD  float64   `json:"uncertain_usd,omitempty"`
	UsageComplete bool      `json:"usage_complete"`
	BoundViolated bool      `json:"bound_violated,omitempty"`
	Status        string    `json:"status"` // reserved | settled | uncertain | released | bound_violated
	RecordedAt    time.Time `json:"recorded_at"`
}

// CostLedgerSnapshot captures durable audit-wide cost accounting and fail-closed violation state.
type CostLedgerSnapshot struct {
	BudgetUSD            float64     `json:"budget_usd,omitempty"`
	SpentUSD             float64     `json:"spent_usd,omitempty"`
	ReservedUSD          float64     `json:"reserved_usd,omitempty"`
	UncertainUSD         float64     `json:"uncertain_usd,omitempty"`
	BoundViolated        bool        `json:"bound_violated,omitempty"`
	BoundViolationReason string      `json:"bound_violation_reason,omitempty"`
	Entries              []CostEntry `json:"entries,omitempty"`
}

// ProviderStatusInfo reports health, circuit-breaker state, and discovery info for a configured provider.
type ProviderStatusInfo struct {
	Name         string   `json:"name"`
	Type         string   `json:"type"`
	BaseURL      string   `json:"base_url"`
	IsExternal   bool     `json:"is_external"`
	Reachable    bool     `json:"reachable"`
	Error        string   `json:"error,omitempty"`
	CircuitState string   `json:"circuit_state,omitempty"`
	Models       []string `json:"models,omitempty"`
}

// ReviewerRoleID identifies one of the 10 logical reviewer roles.
type ReviewerRoleID string

// ReviewerRoleSpec declares a logical reviewer specialization independently of physical model choice.
type ReviewerRoleSpec struct {
	ID                 ReviewerRoleID `json:"id"`
	Name               string         `json:"name"`
	Objective          string         `json:"objective"`
	FocusAreas         []string       `json:"focus_areas"`
	InputBounds        []string       `json:"input_bounds"`
	OutputContract     []string       `json:"output_contract"`
	EvaluationCriteria []string       `json:"evaluation_criteria"`
	DefaultWeight      float64        `json:"default_weight"`
}
