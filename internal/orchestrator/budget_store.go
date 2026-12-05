package orchestrator

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"sync/atomic"

	"crossverify/internal/engine"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

// collabBudgetStore adapts session.CollabStore to engine.BudgetStore so all budget-tracked
// operations on an audit share one durable atomic cost ledger in collab/<auditID>.json.
type collabBudgetStore struct {
	store             *session.CollabStore
	auditID           string
	touched           *atomic.Bool
	skipFirstSnapshot atomic.Bool
}

func sanitizePositiveBudget(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 0
	}
	return v
}

func (s *collabBudgetStore) Reserve(operationBudgetUSD float64, boundUnenforced bool, entry types.CostEntry) (types.CostEntry, types.CostLedgerSnapshot, error) {
	if s == nil || s.store == nil || strings.TrimSpace(s.auditID) == "" {
		return types.CostEntry{}, types.CostLedgerSnapshot{}, errors.New("durable budget store is not initialized")
	}
	persisted, snap, err := s.store.ReserveBudget(s.auditID, operationBudgetUSD, boundUnenforced, entry)
	if err != nil {
		switch {
		case errors.Is(err, session.ErrBudgetCeilingActivated):
			return persisted, snap, fmt.Errorf("%w: %w", engine.ErrBudgetCeilingActivated, err)
		case errors.Is(err, session.ErrBudgetExceeded):
			return persisted, snap, fmt.Errorf("%w: %w", engine.ErrCostBudgetExceeded, err)
		case errors.Is(err, session.ErrBudgetBoundViolated):
			return persisted, snap, fmt.Errorf("%w: %w", engine.ErrProviderBillingBoundViolated, err)
		default:
			return persisted, snap, err
		}
	}
	if s.touched != nil {
		s.touched.Store(true)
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
	if s.skipFirstSnapshot.CompareAndSwap(true, false) {
		return types.CostLedgerSnapshot{}, nil
	}
	return s.store.LoadCostLedger(s.auditID)
}

// newAuditCostLedger constructs a CostLedger backed by CollabStore whenever collabStore and
// auditID are present, ensuring even zero-budget Round 1 audits share the durable atomic
// budget authority from their very first real send while deferring disk writes until a
// positive session budget is configured or the first reservation occurs (F-005).
func newAuditCostLedger(
	collabStore *session.CollabStore,
	auditID string,
	operationBudgetUSD, sessionBudgetUSD float64,
	hasExistingCollab bool,
) *engine.CostLedger {
	return newAuditCostLedgerWithTouched(collabStore, auditID, operationBudgetUSD, sessionBudgetUSD, hasExistingCollab, nil)
}

func newAuditCostLedgerWithTouched(
	collabStore *session.CollabStore,
	auditID string,
	operationBudgetUSD, sessionBudgetUSD float64,
	hasExistingCollab bool,
	touched *atomic.Bool,
) *engine.CostLedger {
	auditID = strings.TrimSpace(auditID)
	op := sanitizePositiveBudget(operationBudgetUSD)
	sessB := sanitizePositiveBudget(sessionBudgetUSD)
	if collabStore != nil && auditID != "" {
		if sessB > 0 {
			_ = collabStore.EnsureBudgetCeiling(auditID, sessB)
		}
		effectiveOpCap := op
		if effectiveOpCap <= 0 || (sessB > 0 && sessB < effectiveOpCap) {
			effectiveOpCap = sessB
		}
		bs := &collabBudgetStore{
			store:   collabStore,
			auditID: auditID,
			touched: touched,
		}
		if !hasExistingCollab && op == 0 && sessB == 0 && touched != nil {
			bs.skipFirstSnapshot.Store(true)
		}
		return engine.NewCostLedgerWithStore(effectiveOpCap, bs)
	}
	return engine.NewCostLedger(0, nil)
}

// knowledgeBudgetStore adapts session.KnowledgeStore to engine.BudgetStore so all
// model-backed verify_project operations on a workspace share one durable atomic cost
// ledger in knowledge/<workspaceHash>.json without mutating Graph or Generation (F-006).
type knowledgeBudgetStore struct {
	store         *session.KnowledgeStore
	workspaceHash string
	workspacePath string
}

func (s *knowledgeBudgetStore) Reserve(operationBudgetUSD float64, boundUnenforced bool, entry types.CostEntry) (types.CostEntry, types.CostLedgerSnapshot, error) {
	if s == nil || s.store == nil || strings.TrimSpace(s.workspaceHash) == "" {
		return types.CostEntry{}, types.CostLedgerSnapshot{}, errors.New("durable workspace budget store is not initialized")
	}
	persisted, snap, err := s.store.ReserveBudget(s.workspaceHash, s.workspacePath, operationBudgetUSD, boundUnenforced, entry)
	if err != nil {
		switch {
		case errors.Is(err, session.ErrBudgetCeilingActivated):
			return persisted, snap, fmt.Errorf("%w: %w", engine.ErrBudgetCeilingActivated, err)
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

func (s *knowledgeBudgetStore) Settle(reservationID string, actualUSD float64, usageComplete bool, checkBound bool) (types.CostLedgerSnapshot, bool, error) {
	if s == nil || s.store == nil || strings.TrimSpace(s.workspaceHash) == "" {
		return types.CostLedgerSnapshot{}, false, errors.New("durable workspace budget store is not initialized")
	}
	snap, boundViolated, err := s.store.SettleBudget(s.workspaceHash, reservationID, actualUSD, usageComplete, checkBound)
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

func (s *knowledgeBudgetStore) MarkUncertain(reservationID string) (types.CostLedgerSnapshot, error) {
	if s == nil || s.store == nil || strings.TrimSpace(s.workspaceHash) == "" {
		return types.CostLedgerSnapshot{}, errors.New("durable workspace budget store is not initialized")
	}
	return s.store.MarkUncertainBudget(s.workspaceHash, reservationID)
}

func (s *knowledgeBudgetStore) Release(reservationID string) (types.CostLedgerSnapshot, error) {
	if s == nil || s.store == nil || strings.TrimSpace(s.workspaceHash) == "" {
		return types.CostLedgerSnapshot{}, errors.New("durable workspace budget store is not initialized")
	}
	return s.store.ReleaseBudget(s.workspaceHash, reservationID)
}

func (s *knowledgeBudgetStore) Snapshot() (types.CostLedgerSnapshot, error) {
	if s == nil || s.store == nil || strings.TrimSpace(s.workspaceHash) == "" {
		return types.CostLedgerSnapshot{}, errors.New("durable workspace budget store is not initialized")
	}
	return s.store.BudgetSnapshot(s.workspaceHash)
}

// newWorkspaceCostLedger constructs a CostLedger backed by KnowledgeStore for
// workspace-scoped model-backed engineering intelligence operations (F-006).
func newWorkspaceCostLedger(ks *session.KnowledgeStore, workspaceHash, workspacePath string, opBudgetUSD float64) *engine.CostLedger {
	workspaceHash = strings.TrimSpace(workspaceHash)
	op := sanitizePositiveBudget(opBudgetUSD)
	if ks != nil && workspaceHash != "" {
		bs := &knowledgeBudgetStore{
			store:         ks,
			workspaceHash: workspaceHash,
			workspacePath: workspacePath,
		}
		return engine.NewCostLedgerWithStore(op, bs)
	}
	return engine.NewCostLedger(op, nil)
}
