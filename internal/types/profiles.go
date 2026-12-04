package types

import (
	"math"
	"time"
)

// ReviewerPerformanceProfile tracks cross-session accuracy, efficiency, and Wilson lower-bound
// reliability metrics for a logical reviewer model (Phase 7, stored in profiles/reviewers.json).
type ReviewerPerformanceProfile struct {
	ModelAlias            string    `json:"model_alias"`
	Provider              string    `json:"provider,omitempty"`
	CanonicalModelID      string    `json:"canonical_model_id,omitempty"`
	Family                string    `json:"family,omitempty"`
	TotalReviews          int       `json:"total_reviews"`
	TotalFindings         int       `json:"total_findings"`
	ConfirmedFindings     int       `json:"confirmed_findings"`
	FalsePositives        int       `json:"false_positives"`
	UniqueFunctionalGaps  int       `json:"unique_functional_gaps"`
	ValidRebuttals        int       `json:"valid_rebuttals"`
	TotalCostUSD          float64   `json:"total_cost_usd,omitempty"`
	TotalDurationMs       int64     `json:"total_duration_ms,omitempty"`
	AvgDurationMs         int64     `json:"avg_duration_ms,omitempty"`
	ConfirmedRate         float64   `json:"confirmed_rate,omitempty"`
	WilsonLowerBound      float64   `json:"wilson_lower_bound,omitempty"`
	FalsePositiveRate     float64   `json:"false_positive_rate,omitempty"`
	ColdStartExploration  bool      `json:"cold_start_exploration,omitempty"`
	UpdatedAt             time.Time `json:"updated_at"`
}

// WilsonScoreLowerBound computes the lower bound of the Wilson score confidence interval
// for binomial proportion successes/total at normal quantile z (e.g., z=1.96 for 95%).
func WilsonScoreLowerBound(successes, total int, z float64) float64 {
	if total <= 0 || successes <= 0 {
		return 0
	}
	if successes > total {
		successes = total
	}
	if z <= 0 {
		z = 1.96
	}
	n := float64(total)
	p := float64(successes) / n
	z2 := z * z
	denom := 1.0 + z2/n
	center := p + z2/(2.0*n)
	rad := z * math.Sqrt((p*(1.0-p)+z2/(4.0*n))/n)
	lb := (center - rad) / denom
	if lb < 0 {
		return 0
	}
	if lb > 1 {
		return 1
	}
	return lb
}
