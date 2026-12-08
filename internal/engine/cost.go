package engine

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"sync"
	"time"

	"crossverify/internal/types"
)

var (
	ErrCostBudgetExceeded           = errors.New("audit cost budget exceeded")
	ErrBudgetCeilingActivated       = errors.New("audit cost budget ceiling activated after estimation")
	ErrUnknownModelPricing          = errors.New("unknown model pricing under active cost budget")
	ErrUnboundedGatewayBilling      = errors.New("unbounded gateway billing under active cost budget (configure billing_overhead_multiplier >= 1.0)")
	ErrUnboundedBillableRequest     = errors.New("unbounded billable request parameters")
	ErrProviderBillingBoundViolated = errors.New("provider billing bound violated: actual cost exceeded reserved upper bound")
)

const (
	BudgetScopeRequest   = "request"
	BudgetScopeWorkspace = "workspace"
	BudgetScopeSuite     = "suite"
)

// ScopedCostBudgetError preserves the originating CostLedger scope on budget denials
// while preserving errors.Is(err, ErrCostBudgetExceeded) compatibility.
type ScopedCostBudgetError struct {
	Scope string
	Err   error
}

func (e *ScopedCostBudgetError) Error() string {
	if e == nil {
		return ""
	}
	if e.Scope != "" && e.Err != nil {
		return fmt.Sprintf("[%s] %s", e.Scope, e.Err.Error())
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return ErrCostBudgetExceeded.Error()
}

func (e *ScopedCostBudgetError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// CostBudgetScope returns the originating ledger scope ("request", "workspace", "suite", or "")
// from a budget denial error.
func CostBudgetScope(err error) string {
	var scoped *ScopedCostBudgetError
	if errors.As(err, &scoped) {
		return scoped.Scope
	}
	return ""
}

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

// EffectiveModelPricing returns pricing with ReasoningPer1M defaulted to OutputPer1M
// when defaultReasoningToOutput is true and ReasoningPer1M is unset (<= 0) while OutputPer1M > 0.
func EffectiveModelPricing(pricing types.ModelPricing, defaultReasoningToOutput bool) types.ModelPricing {
	eff := pricing
	if defaultReasoningToOutput && sanitizeRate(eff.ReasoningPer1M) <= 0 && sanitizeRate(eff.OutputPer1M) > 0 {
		eff.ReasoningPer1M = sanitizeRate(eff.OutputPer1M)
	}
	return eff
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

// BudgetStore provides durable atomic persistence hooks for CostLedger operations
// (for example, backed by CollabStore.UpdateTx in orchestrator).
//
// Settle returns (updatedSnapshot, boundViolated, err). When checkBound is true and
// actualUSD exceeds the reservation bound, the store MUST durably persist the
// bound_violated state and return boundViolated=true (with err==nil or wrapping
// ErrProviderBillingBoundViolated). Any other non-nil err indicates a persistence
// failure where the reservation was not durably settled.
type BudgetStore interface {
	Reserve(operationBudgetUSD float64, boundUnenforced bool, entry types.CostEntry) (types.CostEntry, types.CostLedgerSnapshot, error)
	Settle(reservationID string, actualUSD float64, usageComplete bool, checkBound bool) (types.CostLedgerSnapshot, bool, error)
	MarkUncertain(reservationID string) (types.CostLedgerSnapshot, error)
	Release(reservationID string) (types.CostLedgerSnapshot, error)
	Snapshot() (types.CostLedgerSnapshot, error)
}

func sanitizeBudget(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 0
	}
	return v
}

func effectiveBudgetUSD(opBudget, storedBudget float64) float64 {
	op := sanitizeBudget(opBudget)
	st := sanitizeBudget(storedBudget)
	switch {
	case op > 0 && st > 0:
		if op < st {
			return op
		}
		return st
	case op > 0:
		return op
	case st > 0:
		return st
	default:
		return 0
	}
}

// CostLedger provides thread-safe, fail-closed per-audit USD budget reservation,
// settlement, uncertain-spend retention, and billing-bound violation tripping.
type CostLedger struct {
	mu                   sync.Mutex
	store                BudgetStore
	scope                string
	opBudgetUSD          float64
	storedBudgetUSD      float64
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
	opBudget := sanitizeBudget(budgetUSD)
	l := &CostLedger{
		opBudgetUSD: opBudget,
		budgetUSD:   opBudget,
		entryIndex:  map[string]int{},
	}
	if initial != nil {
		l.storedBudgetUSD = sanitizeBudget(initial.BudgetUSD)
		if l.budgetUSD <= 0 && l.storedBudgetUSD > 0 {
			l.budgetUSD = l.storedBudgetUSD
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

// NewCostLedgerWithStore constructs a CostLedger backed by a durable atomic BudgetStore.
// When both operationBudgetUSD and the store's persisted budget are positive, the lower
// positive budget acts as the effective ceiling; when operationBudgetUSD == 0, any
// positive durable store budget remains enforced.
func NewCostLedgerWithStore(operationBudgetUSD float64, store BudgetStore) *CostLedger {
	opBudget := sanitizeBudget(operationBudgetUSD)
	l := &CostLedger{
		store:       store,
		opBudgetUSD: opBudget,
		budgetUSD:   opBudget,
		entryIndex:  map[string]int{},
	}
	if store != nil {
		if snap, err := store.Snapshot(); err == nil {
			l.applySnapshotLocked(snap)
		}
	}
	return l
}

func (l *CostLedger) applySnapshotLocked(snap types.CostLedgerSnapshot) {
	l.storedBudgetUSD = sanitizeBudget(snap.BudgetUSD)
	l.budgetUSD = effectiveBudgetUSD(l.opBudgetUSD, l.storedBudgetUSD)
	l.spentUSD = sanitizeRate(snap.SpentUSD)
	l.reservedUSD = sanitizeRate(snap.ReservedUSD)
	l.uncertainUSD = sanitizeRate(snap.UncertainUSD)
	l.boundViolated = snap.BoundViolated
	l.boundViolationReason = snap.BoundViolationReason
	l.entries = make([]types.CostEntry, len(snap.Entries))
	l.entryIndex = make(map[string]int, len(snap.Entries))
	for i, e := range snap.Entries {
		l.entries[i] = e
		if e.ReservationID != "" {
			l.entryIndex[e.ReservationID] = i
		}
	}
	if uint64(len(snap.Entries)) > l.nextSeq {
		l.nextSeq = uint64(len(snap.Entries))
	}
}

func (l *CostLedger) nextReservationIDLocked() string {
	for {
		l.nextSeq++
		var buf [12]byte
		var cand string
		if _, err := rand.Read(buf[:]); err == nil {
			cand = "res_" + hex.EncodeToString(buf[:])
		} else {
			cand = fmt.Sprintf("res_%d_%06d", os.Getpid(), l.nextSeq)
		}
		if _, exists := l.entryIndex[cand]; !exists {
			return cand
		}
	}
}

// SetScope labels the ledger ("request", "workspace", "suite") so budget denials preserve
// their originating scope via ScopedCostBudgetError while remaining compatible with errors.Is.
func (l *CostLedger) SetScope(scope string) *CostLedger {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.scope = scope
	return l
}

// Scope returns the ledger's configured budget scope label.
func (l *CostLedger) Scope() string {
	if l == nil {
		return ""
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.scope
}

func (l *CostLedger) wrapBudgetErrLocked(err error) error {
	if err == nil || l.scope == "" || !errors.Is(err, ErrCostBudgetExceeded) {
		return err
	}
	var existing *ScopedCostBudgetError
	if errors.As(err, &existing) && existing.Scope != "" {
		return err
	}
	return &ScopedCostBudgetError{Scope: l.scope, Err: err}
}

func (l *CostLedger) BudgetUSD() float64 {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.store != nil {
		if snap, err := l.store.Snapshot(); err == nil {
			l.applySnapshotLocked(snap)
		}
		return effectiveBudgetUSD(l.opBudgetUSD, l.storedBudgetUSD)
	}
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

	resID := l.nextReservationIDLocked()
	entry := types.CostEntry{
		ReservationID: resID,
		AuditID:       auditID,
		AttemptID:     attemptID,
		OwnerPID:      os.Getpid(),
		ReviewerAlias: reviewerAlias,
		Provider:      provider,
		Model:         model,
		Phase:         phase,
		ReservedUSD:   bound.MaxCostUSD,
		Status:        "reserved",
		RecordedAt:    time.Now().UTC(),
	}

	if l.store != nil {
		persisted, snap, err := l.store.Reserve(l.opBudgetUSD, bound.BoundUnenforced, entry)
		if err != nil {
			return "", l.wrapBudgetErrLocked(err)
		}
		l.applySnapshotLocked(snap)
		if persisted.ReservationID != "" {
			resID = persisted.ReservationID
		}
		return resID, nil
	}

	if l.budgetUSD > 0 {
		if l.boundViolated {
			return "", fmt.Errorf("%w: %s", ErrProviderBillingBoundViolated, l.boundViolationReason)
		}
		if bound.BoundUnenforced {
			return "", ErrBudgetCeilingActivated
		}
		projected := l.spentUSD + l.reservedUSD + l.uncertainUSD + bound.MaxCostUSD
		if projected > l.budgetUSD+1e-12 {
			baseErr := fmt.Errorf("%w: projected %.6f USD (spent=%.6f reserved=%.6f uncertain=%.6f new=%.6f) exceeds budget %.6f USD",
				ErrCostBudgetExceeded, projected, l.spentUSD, l.reservedUSD, l.uncertainUSD, bound.MaxCostUSD, l.budgetUSD)
			return "", l.wrapBudgetErrLocked(baseErr)
		}
	}

	l.reservedUSD += bound.MaxCostUSD
	idx := len(l.entries)
	l.entries = append(l.entries, entry)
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

	if l.store != nil {
		if l.opBudgetUSD == 0 && l.storedBudgetUSD == 0 {
			if s, err := l.store.Snapshot(); err == nil {
				l.storedBudgetUSD = sanitizeBudget(s.BudgetUSD)
			}
		}
		checkBound := effectiveBudgetUSD(l.opBudgetUSD, l.storedBudgetUSD) > 0
		snap, boundViolated, serr := l.store.Settle(reservationID, actualCost, usage.UsageComplete, checkBound)
		if boundViolated || errors.Is(serr, ErrProviderBillingBoundViolated) {
			l.applySnapshotLocked(snap)
			l.boundViolated = true
			reason := l.boundViolationReason
			if reason == "" {
				reason = fmt.Sprintf("reservation %s actual cost %.6f USD exceeded reserved upper bound", reservationID, actualCost)
				l.boundViolationReason = reason
			}
			if serr != nil && errors.Is(serr, ErrProviderBillingBoundViolated) {
				return serr
			}
			return fmt.Errorf("%w: %s", ErrProviderBillingBoundViolated, reason)
		}
		if serr != nil {
			// Persistence error (not bound violation): retain reservation in memory conservatively.
			return serr
		}
		l.applySnapshotLocked(snap)
		return nil
	}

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

	if l.store != nil {
		if snap, err := l.store.MarkUncertain(reservationID); err == nil {
			l.applySnapshotLocked(snap)
		}
		// On persistence error, retain reservation in memory conservatively.
		return
	}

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

// ReleaseWithError releases an unused reservation and returns any durable store
// persistence error while conservatively retaining the in-memory reservation.
func (l *CostLedger) ReleaseWithError(reservationID string) error {
	if l == nil || reservationID == "" {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.store != nil {
		snap, err := l.store.Release(reservationID)
		if err != nil {
			// On persistence error, retain reservation in memory conservatively.
			return fmt.Errorf("release cost reservation %q: %w", reservationID, err)
		}
		l.applySnapshotLocked(snap)
		return nil
	}

	idx, ok := l.entryIndex[reservationID]
	if !ok {
		return nil
	}
	entry := &l.entries[idx]
	if entry.Status != "reserved" {
		return nil
	}
	l.reservedUSD -= entry.ReservedUSD
	if l.reservedUSD < 1e-12 {
		l.reservedUSD = 0
	}
	entry.Status = "released"
	return nil
}

func (l *CostLedger) Release(reservationID string) {
	_ = l.ReleaseWithError(reservationID)
}

func (l *CostLedger) Snapshot() types.CostLedgerSnapshot {
	if l == nil {
		return types.CostLedgerSnapshot{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.store != nil {
		if snap, err := l.store.Snapshot(); err == nil {
			l.applySnapshotLocked(snap)
		}
	}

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

// CostLedgerTotals captures the scalar accounting state of a CostLedger without
// allocating or copying its Entries slice.
type CostLedgerTotals struct {
	BudgetUSD            float64
	SpentUSD             float64
	ReservedUSD          float64
	UncertainUSD         float64
	BoundViolated        bool
	BoundViolationReason string
	EntryCount           int
}

// Totals returns a lightweight scalar summary of the CostLedger without allocating or
// copying its Entries slice. For store-backed ledgers, it refreshes from the store first.
func (l *CostLedger) Totals() CostLedgerTotals {
	if l == nil {
		return CostLedgerTotals{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.store != nil {
		if snap, err := l.store.Snapshot(); err == nil {
			l.applySnapshotLocked(snap)
		}
	}

	return CostLedgerTotals{
		BudgetUSD:            l.budgetUSD,
		SpentUSD:             l.spentUSD,
		ReservedUSD:          l.reservedUSD,
		UncertainUSD:         l.uncertainUSD,
		BoundViolated:        l.boundViolated,
		BoundViolationReason: l.boundViolationReason,
		EntryCount:           len(l.entries),
	}
}

// DeduplicateCostLedgers merges primary, secondary, and additional ledgers into a
// single ordered slice, omitting nil entries and duplicate pointers so each active
// ledger is charged, rolled back, and settled at most once per outbound request.
func DeduplicateCostLedgers(primary, secondary *CostLedger, additional []*CostLedger) []*CostLedger {
	capacity := 2 + len(additional)
	out := make([]*CostLedger, 0, capacity)
	seen := make(map[*CostLedger]struct{}, capacity)
	add := func(l *CostLedger) {
		if l == nil {
			return
		}
		if _, dup := seen[l]; dup {
			return
		}
		seen[l] = struct{}{}
		out = append(out, l)
	}
	add(primary)
	add(secondary)
	for _, l := range additional {
		add(l)
	}
	return out
}

// OrderCostLedgersByScope returns active ledgers stably ordered by admission scope
// priority: BudgetScopeRequest first, BudgetScopeSuite (and any other non-request,
// non-workspace ledgers) second, and BudgetScopeWorkspace last. Ordering ensures an
// inadmissible request fails on private or intermediate ceilings before touching any
// durable shared workspace ledger.
func OrderCostLedgersByScope(ledgers []*CostLedger) []*CostLedger {
	if len(ledgers) == 0 {
		return make([]*CostLedger, 0)
	}
	if len(ledgers) == 1 {
		if ledgers[0] == nil {
			return make([]*CostLedger, 0)
		}
		return []*CostLedger{ledgers[0]}
	}
	reqs := make([]*CostLedger, 0, len(ledgers))
	mids := make([]*CostLedger, 0, len(ledgers))
	workspaces := make([]*CostLedger, 0, len(ledgers))
	for _, l := range ledgers {
		if l == nil {
			continue
		}
		switch l.Scope() {
		case BudgetScopeRequest:
			reqs = append(reqs, l)
		case BudgetScopeWorkspace:
			workspaces = append(workspaces, l)
		default:
			mids = append(mids, l)
		}
	}
	out := make([]*CostLedger, 0, len(reqs)+len(mids)+len(workspaces))
	out = append(out, reqs...)
	out = append(out, mids...)
	out = append(out, workspaces...)
	return out
}

// AnyLedgerHasBudget reports whether any ledger in ledgers currently enforces a positive USD ceiling.
func AnyLedgerHasBudget(ledgers []*CostLedger) bool {
	for _, l := range ledgers {
		if l != nil && l.BudgetUSD() > 0 {
			return true
		}
	}
	return false
}
