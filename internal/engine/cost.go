package engine

import (
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"crossverify/internal/types"
)

var (
	ErrCostBudgetExceeded           = errors.New("audit cost budget exceeded")
	ErrUnknownModelPricing          = errors.New("unknown model pricing under active cost budget")
	ErrUnboundedGatewayBilling      = errors.New("unbounded gateway billing under active cost budget (configure billing_overhead_multiplier >= 1.0 or supports_preflight_count)")
	ErrUnboundedBillableRequest     = errors.New("unbounded billable request parameters")
	ErrProviderBillingBoundViolated = errors.New("provider billing bound violated: actual cost exceeded reserved upper bound")
)

const costFloatTolerance = 1e-9

func sanitizeRate(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return v
}

func nonNegInt(n int) int {
	if n < 0 {
		return 0
	}
	return n
}

// ComputeMaxCostUSD computes the worst-case USD upper bound for a single provider HTTP send.
func ComputeMaxCostUSD(boundInputTokens, maxOutputTokens, maxReasoningTokens int, pricing types.ModelPricing, overheadMult float64, extraInputTokens int) float64 {
	effMult := overheadMult
	if math.IsNaN(effMult) || math.IsInf(effMult, 0) || effMult < 1.0 {
		effMult = 1.0
	}
	effectiveInput := math.Ceil(float64(nonNegInt(boundInputTokens))*effMult) + float64(nonNegInt(extraInputTokens))

	inRate := sanitizeRate(pricing.InputPer1M)
	if cw := sanitizeRate(pricing.CacheWritePer1M); cw > inRate {
		inRate = cw
	}
	// Cover providers where prompt_tokens includes cached_tokens alongside separate cache_read reporting.
	if cr := sanitizeRate(pricing.CacheReadPer1M); cr > 0 {
		inRate += cr
	}

	outRate := sanitizeRate(pricing.OutputPer1M)
	reasonRate := sanitizeRate(pricing.ReasoningPer1M)
	fixed := sanitizeRate(pricing.FixedPerCallUSD)

	return effectiveInput*inRate/1e6 +
		float64(nonNegInt(maxOutputTokens))*outRate/1e6 +
		float64(nonNegInt(maxReasoningTokens))*reasonRate/1e6 +
		fixed
}

// ComputeActualCostUSD computes exact USD cost from reported token usage and configured pricing.
func ComputeActualCostUSD(usage types.TokenUsage, pricing types.ModelPricing) float64 {
	return float64(nonNegInt(usage.PromptTokens))*sanitizeRate(pricing.InputPer1M)/1e6 +
		float64(nonNegInt(usage.CompletionTokens))*sanitizeRate(pricing.OutputPer1M)/1e6 +
		float64(nonNegInt(usage.ReasoningTokens))*sanitizeRate(pricing.ReasoningPer1M)/1e6 +
		float64(nonNegInt(usage.CacheReadTokens))*sanitizeRate(pricing.CacheReadPer1M)/1e6 +
		float64(nonNegInt(usage.CacheWriteTokens))*sanitizeRate(pricing.CacheWritePer1M)/1e6 +
		sanitizeRate(pricing.FixedPerCallUSD)
}

// CostLedger provides thread-safe, fail-closed per-audit USD budget reservation,
// settlement, uncertain-spend retention, and billing-bound violation tripping.
type CostLedger struct {
	mu                   sync.Mutex
	budgetUSD            float64
	spentUSD             float64
	reservedUSD          float64
	uncertainUSD         float64
	boundViolated        bool
	boundViolationReason string
	entries              []types.CostEntry
	entryIndex           map[string]int
	nextSeq              uint64
}

func NewCostLedger(budgetUSD float64, initial *types.CostLedgerSnapshot) *CostLedger {
	if math.IsNaN(budgetUSD) || math.IsInf(budgetUSD, 0) || budgetUSD < 0 {
		budgetUSD = 0
	}
	l := &CostLedger{
		budgetUSD:  budgetUSD,
		entryIndex: map[string]int{},
	}
	if initial != nil {
		if l.budgetUSD <= 0 && initial.BudgetUSD > 0 && !math.IsNaN(initial.BudgetUSD) && !math.IsInf(initial.BudgetUSD, 0) {
			l.budgetUSD = initial.BudgetUSD
		}
		l.spentUSD = sanitizeRate(initial.SpentUSD)
		l.reservedUSD = sanitizeRate(initial.ReservedUSD)
		l.uncertainUSD = sanitizeRate(initial.UncertainUSD)
		l.boundViolated = initial.BoundViolated
		l.boundViolationReason = initial.BoundViolationReason
		if len(initial.Entries) > 0 {
			l.entries = make([]types.CostEntry, len(initial.Entries))
			for i, e := range initial.Entries {
				l.entries[i] = e
				if e.ReservationID != "" {
					l.entryIndex[e.ReservationID] = i
				}
			}
			l.nextSeq = uint64(len(initial.Entries))
		}
	}
	return l
}

func (l *CostLedger) BudgetUSD() float64 {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.budgetUSD
}

func (l *CostLedger) Reserve(auditID, attemptID, reviewerAlias, provider, model, phase string, bound BillableUpperBound) (string, error) {
	if l == nil {
		return "", nil
	}
	if math.IsNaN(bound.MaxCostUSD) || math.IsInf(bound.MaxCostUSD, 0) || bound.MaxCostUSD < 0 {
		return "", fmt.Errorf("%w: invalid max cost %v", ErrUnboundedBillableRequest, bound.MaxCostUSD)
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.budgetUSD > 0 {
		if l.boundViolated {
			return "", fmt.Errorf("%w: %s", ErrProviderBillingBoundViolated, l.boundViolationReason)
		}
		projected := l.spentUSD + l.reservedUSD + l.uncertainUSD + bound.MaxCostUSD
		if projected > l.budgetUSD+1e-12 {
			return "", fmt.Errorf("%w: projected %.6f USD (spent=%.6f reserved=%.6f uncertain=%.6f new=%.6f) exceeds budget %.6f USD",
				ErrCostBudgetExceeded, projected, l.spentUSD, l.reservedUSD, l.uncertainUSD, bound.MaxCostUSD, l.budgetUSD)
		}
	}

	var resID string
	for {
		l.nextSeq++
		cand := fmt.Sprintf("res_%06d", l.nextSeq)
		if _, exists := l.entryIndex[cand]; !exists {
			resID = cand
			break
		}
	}

	l.reservedUSD += bound.MaxCostUSD
	idx := len(l.entries)
	l.entries = append(l.entries, types.CostEntry{
		ReservationID: resID,
		AuditID:       auditID,
		AttemptID:     attemptID,
		ReviewerAlias: reviewerAlias,
		Provider:      provider,
		Model:         model,
		Phase:         phase,
		ReservedUSD:   bound.MaxCostUSD,
		Status:        "reserved",
		RecordedAt:    time.Now().UTC(),
	})
	l.entryIndex[resID] = idx
	return resID, nil
}

func (l *CostLedger) Settle(reservationID string, usage types.TokenUsage, pricing types.ModelPricing) error {
	if l == nil || reservationID == "" {
		return nil
	}
	actualCost := ComputeActualCostUSD(usage, pricing)

	l.mu.Lock()
	defer l.mu.Unlock()

	idx, ok := l.entryIndex[reservationID]
	if !ok {
		return fmt.Errorf("unknown cost reservation %q", reservationID)
	}
	entry := &l.entries[idx]
	if entry.Status != "reserved" {
		return fmt.Errorf("cost reservation %q is in state %q (expected reserved)", reservationID, entry.Status)
	}

	l.reservedUSD -= entry.ReservedUSD
	if l.reservedUSD < 1e-12 {
		l.reservedUSD = 0
	}
	l.spentUSD += actualCost
	entry.ActualUSD = actualCost
	entry.UsageComplete = usage.UsageComplete

	if l.budgetUSD > 0 && actualCost > entry.ReservedUSD+costFloatTolerance {
		reason := fmt.Sprintf("reservation %s (%s/%s) actual cost %.6f USD exceeded reserved upper bound %.6f USD",
			reservationID, entry.Provider, entry.Model, actualCost, entry.ReservedUSD)
		l.boundViolated = true
		l.boundViolationReason = reason
		entry.BoundViolated = true
		entry.Status = "bound_violated"
		return fmt.Errorf("%w: %s", ErrProviderBillingBoundViolated, reason)
	}

	entry.Status = "settled"
	return nil
}

func (l *CostLedger) MarkUncertain(reservationID string) {
	if l == nil || reservationID == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	idx, ok := l.entryIndex[reservationID]
	if !ok {
		return
	}
	entry := &l.entries[idx]
	if entry.Status != "reserved" {
		return
	}
	l.reservedUSD -= entry.ReservedUSD
	if l.reservedUSD < 1e-12 {
		l.reservedUSD = 0
	}
	l.uncertainUSD += entry.ReservedUSD
	entry.UncertainUSD = entry.ReservedUSD
	entry.Status = "uncertain"
}

func (l *CostLedger) Release(reservationID string) {
	if l == nil || reservationID == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	idx, ok := l.entryIndex[reservationID]
	if !ok {
		return
	}
	entry := &l.entries[idx]
	if entry.Status != "reserved" {
		return
	}
	l.reservedUSD -= entry.ReservedUSD
	if l.reservedUSD < 1e-12 {
		l.reservedUSD = 0
	}
	entry.Status = "released"
}

func (l *CostLedger) Snapshot() types.CostLedgerSnapshot {
	if l == nil {
		return types.CostLedgerSnapshot{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	entriesCopy := make([]types.CostEntry, len(l.entries))
	copy(entriesCopy, l.entries)
	return types.CostLedgerSnapshot{
		BudgetUSD:            l.budgetUSD,
		SpentUSD:             l.spentUSD,
		ReservedUSD:          l.reservedUSD,
		UncertainUSD:         l.uncertainUSD,
		BoundViolated:        l.boundViolated,
		BoundViolationReason: l.boundViolationReason,
		Entries:              entriesCopy,
	}
}
