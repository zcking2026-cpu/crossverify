package orchestrator

import (
	"errors"
	"fmt"
	"math"
	"strings"

	"crossverify/internal/engine"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

// collabBudgetStore adapts session.CollabStore to engine.BudgetStore so all budget-tracked
// operations on an audit share one durable atomic cost ledger in collab/<auditID>.json.
type collabBudgetStore struct {
	store   *session.CollabStore
	auditID string
}

func sanitizePositiveBudget(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 0
	}
	return v
}

func (s *collabBudgetStore) Reserve(operationBudgetUSD float64, entry types.CostEntry) (types.CostEntry, types.CostLedgerSnapshot, error) {
	if s == nil || s.store == nil || strings.TrimSpace(s.auditID) == "" {
		return types.CostEntry{}, types.CostLedgerSnapshot{}, errors.New("durable budget store is not initialized")
	}
	persisted, snap, err := s.store.ReserveBudget(s.auditID, operationBudgetUSD, entry)
	if err != nil {
		switch {
		case errors.Is(err, session.ErrBudgetExceeded):
			return persisted, snap, fmt.Errorf("%w: %w", engine.ErrCostBudgetExceeded, err)
		case errors.Is(err, session.ErrBudgetBoundViolated):
			return persisted, snap, fmt.Errorf("%w: %w", engine.ErrProviderBillingBoundViolated, err)
		default:
			return persisted, snap, err
		}
	}
	return persisted, snap, nil
}

func (s *collabBudgetStore) Settle(reservationID string, actualUSD float64, usageComplete bool, checkBound bool) (types.CostLedgerSnapshot, bool, error) {
	if s == nil || s.store == nil || strings.TrimSpace(s.auditID) == "" {
		return types.CostLedgerSnapshot{}, false, errors.New("durable budget store is not initialized")
	}
	snap, boundViolated, err := s.store.SettleBudget(s.auditID, reservationID, actualUSD, usageComplete, checkBound)
	if err != nil {
		return snap, boundViolated, err
	}
	if boundViolated {
		reason := strings.TrimSpace(snap.BoundViolationReason)
		if reason == "" {
			reason = fmt.Sprintf("reservation %s actual cost %.6f USD exceeded reserved upper bound", reservationID, actualUSD)
		}
		return snap, true, fmt.Errorf("%w: %w: %s", engine.ErrProviderBillingBoundViolated, session.ErrBudgetBoundViolated, reason)
	}
	return snap, false, nil
}

func (s *collabBudgetStore) MarkUncertain(reservationID string) (types.CostLedgerSnapshot, error) {
	if s == nil || s.store == nil || strings.TrimSpace(s.auditID) == "" {
		return types.CostLedgerSnapshot{}, errors.New("durable budget store is not initialized")
	}
	return s.store.MarkBudgetUncertain(s.auditID, reservationID)
}

func (s *collabBudgetStore) Release(reservationID string) (types.CostLedgerSnapshot, error) {
	if s == nil || s.store == nil || strings.TrimSpace(s.auditID) == "" {
		return types.CostLedgerSnapshot{}, errors.New("durable budget store is not initialized")
	}
	return s.store.ReleaseBudget(s.auditID, reservationID)
}

func (s *collabBudgetStore) Snapshot() (types.CostLedgerSnapshot, error) {
	if s == nil || s.store == nil || strings.TrimSpace(s.auditID) == "" {
		return types.CostLedgerSnapshot{}, errors.New("durable budget store is not initialized")
	}
	return s.store.LoadCostLedger(s.auditID)
}

// newAuditCostLedger constructs a CostLedger backed by CollabStore whenever a positive
// budget ceiling is configured or an existing collab sidecar may carry prior spend/ceilings.
// Zero-budget Round 1 audits without existing collab state stay purely in-memory to avoid
// extra disk I/O and file descriptor pressure on the hot path.
func newAuditCostLedger(
	collabStore *session.CollabStore,
	auditID string,
	operationBudgetUSD, sessionBudgetUSD float64,
	hasExistingCollab bool,
) *engine.CostLedger {
	auditID = strings.TrimSpace(auditID)
	op := sanitizePositiveBudget(operationBudgetUSD)
	sessB := sanitizePositiveBudget(sessionBudgetUSD)
	if collabStore != nil && auditID != "" && (op > 0 || sessB > 0 || hasExistingCollab) {
		if sessB > 0 {
			_ = collabStore.EnsureBudgetCeiling(auditID, sessB)
		}
		effectiveOpCap := op
		if effectiveOpCap <= 0 || (sessB > 0 && sessB < effectiveOpCap) {
			effectiveOpCap = sessB
		}
		return engine.NewCostLedgerWithStore(effectiveOpCap, &collabBudgetStore{
			store:   collabStore,
			auditID: auditID,
		})
	}
	return engine.NewCostLedger(0, nil)
}
