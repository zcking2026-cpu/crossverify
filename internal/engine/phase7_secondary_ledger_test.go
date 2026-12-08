package engine

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/types"
)

func TestPhase7SecondaryCostLedgerAdmissionSettlementAndRollback(t *testing.T) {
	pricing := types.ModelPricing{
		InputPer1M:  10.0,
		OutputPer1M: 10.0,
	}
	bound := BillableUpperBound{
		MaxInputTokens:  1000,
		MaxOutputTokens: 1000,
		Pricing:         pricing,
		MaxCostUSD:      0.02, // $0.02 max bound per call
	}

	// 1. Primary uncapped ($0) + Secondary suite cap ($0.03) enforces suite-wide budget across two workspaces.
	ws1Ledger := NewCostLedger(0, nil)
	ws2Ledger := NewCostLedger(0, nil)
	suiteLedger := NewCostLedger(0.03, nil)

	// Call 1 on workspace 1: max bound $0.02 <= $0.03 -> admitted and settled at $0.015!
	_, err := DoWithRetryAndBreaker(context.Background(), RetryOptions{
		Provider:        "mock",
		Model:           "m1",
		AuditID:         "ws1",
		Ledger:          ws1Ledger,
		SecondaryLedger: suiteLedger,
		Bound:           bound,
		Pricing:         pricing,
		BudgetEnforced:  true,
	}, func(ctx context.Context) (ProviderChatResponse, error) {
		return ProviderChatResponse{
			AssistantText: "ok",
			Usage: types.TokenUsage{
				PromptTokens:     1000,
				CompletionTokens: 500,
				UsageComplete:    true,
			},
		}, nil
	})
	if err != nil {
		t.Fatalf("call 1 expected success, got %v", err)
	}
	if got := suiteLedger.Snapshot().SpentUSD; got < 0.0149 || got > 0.0151 {
		t.Fatalf("expected suite spent ~$0.015, got %.6f", got)
	}

	// Call 2 on workspace 2: remaining suite budget is $0.015 < bound $0.02 -> MUST fail closed BEFORE send,
	// AND workspace 2 primary ledger MUST release its reservation (0 reserved, 0 spent, 0 uncertain)!
	sentCall2 := false
	_, err = DoWithRetryAndBreaker(context.Background(), RetryOptions{
		Provider:        "mock",
		Model:           "m1",
		AuditID:         "ws2",
		Ledger:          ws2Ledger,
		SecondaryLedger: suiteLedger,
		Bound:           bound,
		Pricing:         pricing,
		BudgetEnforced:  true,
	}, func(ctx context.Context) (ProviderChatResponse, error) {
		sentCall2 = true
		return ProviderChatResponse{}, nil
	})
	if !errors.Is(err, ErrCostBudgetExceeded) {
		t.Fatalf("call 2 expected ErrCostBudgetExceeded, got %v", err)
	}
	if sentCall2 {
		t.Fatalf("call 2 must NOT have transmitted when SecondaryLedger rejected reservation")
	}
	ws2Snap := ws2Ledger.Snapshot()
	if ws2Snap.ReservedUSD != 0 || ws2Snap.SpentUSD != 0 || ws2Snap.UncertainUSD != 0 {
		t.Fatalf("expected ws2 primary reservation rolled back cleanly, got %+v", ws2Snap)
	}

	// 2. Incomplete usage under active SecondaryLedger marks BOTH ledgers uncertain conservatively.
	ws3Ledger := NewCostLedger(0, nil)
	suiteLedger2 := NewCostLedger(0.05, nil)
	_, err = DoWithRetryAndBreaker(context.Background(), RetryOptions{
		Provider:        "mock",
		Model:           "m1",
		AuditID:         "ws3",
		Ledger:          ws3Ledger,
		SecondaryLedger: suiteLedger2,
		Bound:           bound,
		Pricing:         pricing,
		BudgetEnforced:  true,
	}, func(ctx context.Context) (ProviderChatResponse, error) {
		return ProviderChatResponse{
			AssistantText: "ok",
			Usage:         types.TokenUsage{UsageComplete: false},
		}, nil
	})
	if err != nil {
		t.Fatalf("incomplete usage call failed: %v", err)
	}
	if ws3Ledger.Snapshot().UncertainUSD != 0.02 || suiteLedger2.Snapshot().UncertainUSD != 0.02 {
		t.Fatalf("expected both ledgers to record $0.02 uncertain, ws3=%+v suite=%+v", ws3Ledger.Snapshot(), suiteLedger2.Snapshot())
	}

	// 3. Pre-send local abort releases BOTH primary and secondary reservations cleanly.
	ws4Ledger := NewCostLedger(0.10, nil)
	suiteLedger3 := NewCostLedger(0.10, nil)
	_, err = DoWithRetryAndBreaker(context.Background(), RetryOptions{
		Provider:        "mock",
		Model:           "m1",
		AuditID:         "ws4",
		Ledger:          ws4Ledger,
		SecondaryLedger: suiteLedger3,
		Bound:           bound,
		Pricing:         pricing,
		BudgetEnforced:  true,
	}, func(ctx context.Context) (ProviderChatResponse, error) {
		return ProviderChatResponse{}, ErrEgressPolicyDenied
	})
	if !errors.Is(err, ErrEgressPolicyDenied) {
		t.Fatalf("expected ErrEgressPolicyDenied, got %v", err)
	}
	if ws4Ledger.Snapshot().ReservedUSD != 0 || suiteLedger3.Snapshot().ReservedUSD != 0 {
		t.Fatalf("expected both reservations released on pre-send error, ws4=%+v suite=%+v", ws4Ledger.Snapshot(), suiteLedger3.Snapshot())
	}
}

func TestPhase7SecondaryCostLedgerBoundViolationPropagatesAndBlocksSecondWorkspace(t *testing.T) {
	pricing := types.ModelPricing{
		InputPer1M:  10.0,
		OutputPer1M: 10.0,
	}
	bound := BillableUpperBound{
		MaxInputTokens:  1000,
		MaxOutputTokens: 1000,
		Pricing:         pricing,
		MaxCostUSD:      0.02, // $0.02 reserved upper bound per call
	}

	t.Run("primary_and_secondary_bound_violation_settles_both_and_blocks_second_workspace", func(t *testing.T) {
		ws1Ledger := NewCostLedger(0.10, nil)
		ws2Ledger := NewCostLedger(0.10, nil)
		// Suite budget ($0.50) has ample dollar headroom beyond the $0.05 actual spend,
		// so workspace 2 can only be denied if BoundViolated=true propagated into suiteLedger.
		suiteLedger := NewCostLedger(0.50, nil)

		// Call 1 on workspace 1: complete usage costs $0.05 > $0.02 reserved bound.
		_, err := DoWithRetryAndBreaker(context.Background(), RetryOptions{
			Provider:        "mock",
			Model:           "m1",
			AuditID:         "ws1",
			Ledger:          ws1Ledger,
			SecondaryLedger: suiteLedger,
			Bound:           bound,
			Pricing:         pricing,
			BudgetEnforced:  true,
			MaxRetries:      2,
		}, func(ctx context.Context) (ProviderChatResponse, error) {
			return ProviderChatResponse{
				AssistantText: "over-bound",
				Usage: types.TokenUsage{
					PromptTokens:     2000,
					CompletionTokens: 3000,
					UsageComplete:    true,
				},
			}, nil
		})
		if !errors.Is(err, ErrProviderBillingBoundViolated) {
			t.Fatalf("expected ErrProviderBillingBoundViolated from over-bound call, got %v", err)
		}

		ws1Snap := ws1Ledger.Snapshot()
		if !ws1Snap.BoundViolated || ws1Snap.ReservedUSD != 0 || ws1Snap.UncertainUSD != 0 || math.Abs(ws1Snap.SpentUSD-0.05) > 1e-9 {
			t.Fatalf("expected ws1 primary ledger bound_violated with $0.05 spent, got %+v", ws1Snap)
		}

		suiteSnap := suiteLedger.Snapshot()
		if math.Abs(suiteSnap.SpentUSD-0.05) > 1e-9 {
			t.Fatalf("expected secondary suite ledger to record actual settled spend $0.05, got %.6f (snap=%+v)", suiteSnap.SpentUSD, suiteSnap)
		}
		if suiteSnap.ReservedUSD != 0 || suiteSnap.UncertainUSD != 0 {
			t.Fatalf("expected secondary suite ledger reserved=0 and uncertain=0 (not marked uncertain), got %+v", suiteSnap)
		}
		if !suiteSnap.BoundViolated || strings.TrimSpace(suiteSnap.BoundViolationReason) == "" {
			t.Fatalf("expected secondary suite ledger BoundViolated=true with non-empty reason, got %+v", suiteSnap)
		}
		if len(suiteSnap.Entries) != 1 || suiteSnap.Entries[0].Status != "bound_violated" || !suiteSnap.Entries[0].BoundViolated || math.Abs(suiteSnap.Entries[0].ActualUSD-0.05) > 1e-9 {
			t.Fatalf("expected single bound_violated entry with ActualUSD=$0.05 on suite ledger, got %+v", suiteSnap.Entries)
		}

		// Subsequent send from workspace 2 sharing the same suiteLedger MUST be denied pre-send.
		sentWS2 := false
		_, err = DoWithRetryAndBreaker(context.Background(), RetryOptions{
			Provider:        "mock",
			Model:           "m1",
			AuditID:         "ws2",
			Ledger:          ws2Ledger,
			SecondaryLedger: suiteLedger,
			Bound:           bound,
			Pricing:         pricing,
			BudgetEnforced:  true,
		}, func(ctx context.Context) (ProviderChatResponse, error) {
			sentWS2 = true
			return ProviderChatResponse{}, nil
		})
		if !errors.Is(err, ErrProviderBillingBoundViolated) {
			t.Fatalf("expected workspace 2 call denied with ErrProviderBillingBoundViolated, got %v", err)
		}
		if sentWS2 {
			t.Fatalf("workspace 2 call must NOT hit provider after suite ledger bound violation")
		}
		ws2Snap := ws2Ledger.Snapshot()
		if ws2Snap.ReservedUSD != 0 || ws2Snap.SpentUSD != 0 || ws2Snap.UncertainUSD != 0 || len(ws2Snap.Entries) != 1 || ws2Snap.Entries[0].Status != "released" {
			t.Fatalf("expected ws2 reservation rolled back cleanly after secondary denial, got %+v", ws2Snap)
		}
	})

	t.Run("primary_store_settle_error_still_settles_secondary_and_preserves_both_errors", func(t *testing.T) {
		ws1Store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 0.10})
		ws1Store.settleErr = errors.New("primary store io error")
		ws1Ledger := NewCostLedgerWithStore(0.10, ws1Store)
		suiteLedger := NewCostLedger(0.50, nil)

		_, err := DoWithRetryAndBreaker(context.Background(), RetryOptions{
			Provider:        "mock",
			Model:           "m1",
			AuditID:         "ws1_store_err",
			Ledger:          ws1Ledger,
			SecondaryLedger: suiteLedger,
			Bound:           bound,
			Pricing:         pricing,
			BudgetEnforced:  true,
		}, func(ctx context.Context) (ProviderChatResponse, error) {
			return ProviderChatResponse{
				AssistantText: "over-bound",
				Usage: types.TokenUsage{
					PromptTokens:     2000,
					CompletionTokens: 3000,
					UsageComplete:    true,
				},
			}, nil
		})
		if !errors.Is(err, ErrProviderBillingBoundViolated) || !strings.Contains(err.Error(), "primary store io error") {
			t.Fatalf("expected joined ErrProviderBillingBoundViolated + primary store error, got %v", err)
		}
		ws1Snap := ws1Ledger.Snapshot()
		if ws1Snap.ReservedUSD != 0.02 || ws1Snap.UncertainUSD != 0 || len(ws1Snap.Entries) != 1 || ws1Snap.Entries[0].Status != "reserved" {
			t.Fatalf("expected primary reservation retained conservatively on store Settle failure, got %+v", ws1Snap)
		}
		suiteSnap := suiteLedger.Snapshot()
		if !suiteSnap.BoundViolated || math.Abs(suiteSnap.SpentUSD-0.05) > 1e-9 || suiteSnap.UncertainUSD != 0 {
			t.Fatalf("expected secondary ledger still settled at $0.05 and flagged BoundViolated, got %+v", suiteSnap)
		}
	})

	t.Run("secondary_store_settle_error_preserves_primary_bound_violation_and_retains_secondary_reservation", func(t *testing.T) {
		ws1Ledger := NewCostLedger(0.10, nil)
		suiteStore := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 0.50})
		suiteStore.settleErr = errors.New("suite store io error")
		suiteLedger := NewCostLedgerWithStore(0.50, suiteStore)

		_, err := DoWithRetryAndBreaker(context.Background(), RetryOptions{
			Provider:        "mock",
			Model:           "m1",
			AuditID:         "ws1_sec_err",
			Ledger:          ws1Ledger,
			SecondaryLedger: suiteLedger,
			Bound:           bound,
			Pricing:         pricing,
			BudgetEnforced:  true,
		}, func(ctx context.Context) (ProviderChatResponse, error) {
			return ProviderChatResponse{
				AssistantText: "over-bound",
				Usage: types.TokenUsage{
					PromptTokens:     2000,
					CompletionTokens: 3000,
					UsageComplete:    true,
				},
			}, nil
		})
		if !errors.Is(err, ErrProviderBillingBoundViolated) || !strings.Contains(err.Error(), "suite store io error") {
			t.Fatalf("expected joined ErrProviderBillingBoundViolated + suite store error, got %v", err)
		}
		ws1Snap := ws1Ledger.Snapshot()
		if !ws1Snap.BoundViolated || math.Abs(ws1Snap.SpentUSD-0.05) > 1e-9 {
			t.Fatalf("expected primary ledger settled at $0.05 with BoundViolated=true, got %+v", ws1Snap)
		}
		suiteSnap := suiteLedger.Snapshot()
		if suiteSnap.ReservedUSD != 0.02 || suiteSnap.UncertainUSD != 0 || len(suiteSnap.Entries) != 1 || suiteSnap.Entries[0].Status != "reserved" {
			t.Fatalf("expected secondary reservation retained conservatively on store Settle failure, got %+v", suiteSnap)
		}
	})
}

func TestPhase7CostLedgerTotalsMatchesSnapshot(t *testing.T) {
	assertTotalsMatchSnapshot := func(t *testing.T, label string, ledger *CostLedger) {
		t.Helper()
		snap := ledger.Snapshot()
		totals := ledger.Totals()
		if totals.BudgetUSD != snap.BudgetUSD ||
			math.Abs(totals.SpentUSD-snap.SpentUSD) > 1e-12 ||
			math.Abs(totals.ReservedUSD-snap.ReservedUSD) > 1e-12 ||
			math.Abs(totals.UncertainUSD-snap.UncertainUSD) > 1e-12 ||
			totals.BoundViolated != snap.BoundViolated ||
			totals.BoundViolationReason != snap.BoundViolationReason ||
			totals.EntryCount != len(snap.Entries) {
			t.Fatalf("%s: Totals() %+v does not match Snapshot() %+v (entries=%d)", label, totals, snap, len(snap.Entries))
		}
	}

	var nilLedger *CostLedger
	if got := nilLedger.Totals(); got != (CostLedgerTotals{}) {
		t.Fatalf("expected zero CostLedgerTotals for nil receiver, got %+v", got)
	}

	pricing := types.ModelPricing{InputPer1M: 10.0, OutputPer1M: 10.0}
	bound := BillableUpperBound{MaxInputTokens: 1000, MaxOutputTokens: 1000, Pricing: pricing, MaxCostUSD: 0.05}

	t.Run("in_memory_ledger", func(t *testing.T) {
		ledger := NewCostLedger(1.00, nil)
		assertTotalsMatchSnapshot(t, "initial", ledger)

		r1, err := ledger.Reserve("aud", "att1", "rev", "mock", "m1", "p1", bound)
		if err != nil {
			t.Fatalf("reserve r1: %v", err)
		}
		r2, err := ledger.Reserve("aud", "att2", "rev", "mock", "m1", "p2", bound)
		if err != nil {
			t.Fatalf("reserve r2: %v", err)
		}
		r3, err := ledger.Reserve("aud", "att3", "rev", "mock", "m1", "p3", bound)
		if err != nil {
			t.Fatalf("reserve r3: %v", err)
		}
		r4, err := ledger.Reserve("aud", "att4", "rev", "mock", "m1", "p4", bound)
		if err != nil {
			t.Fatalf("reserve r4: %v", err)
		}
		assertTotalsMatchSnapshot(t, "after_reserves", ledger)

		if err := ledger.Settle(r1, types.TokenUsage{PromptTokens: 1000, CompletionTokens: 1000, UsageComplete: true}, pricing); err != nil {
			t.Fatalf("settle r1: %v", err)
		}
		ledger.MarkUncertain(r2)
		ledger.Release(r3)
		assertTotalsMatchSnapshot(t, "after_settle_uncertain_release", ledger)

		// Keep r4 reserved while reserving r5, then trigger bound violation on r5.
		r5, err := ledger.Reserve("aud", "att5", "rev", "mock", "m1", "p5", bound)
		if err != nil {
			t.Fatalf("reserve r5: %v", err)
		}
		if err := ledger.Settle(r5, types.TokenUsage{PromptTokens: 10000, CompletionTokens: 5000, UsageComplete: true}, pricing); !errors.Is(err, ErrProviderBillingBoundViolated) {
			t.Fatalf("expected ErrProviderBillingBoundViolated on r5, got %v", err)
		}
		_ = r4
		assertTotalsMatchSnapshot(t, "after_bound_violation", ledger)
		if got := ledger.Totals(); !got.BoundViolated || got.BoundViolationReason == "" || got.EntryCount != 5 || math.Abs(got.ReservedUSD-0.05) > 1e-9 || math.Abs(got.UncertainUSD-0.05) > 1e-9 || math.Abs(got.SpentUSD-0.17) > 1e-9 {
			t.Fatalf("unexpected in-memory Totals() after violation: %+v", got)
		}
	})

	t.Run("store_backed_ledger_refreshes_from_store", func(t *testing.T) {
		store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 2.00})
		ledgerA := NewCostLedgerWithStore(2.00, store)
		ledgerB := NewCostLedgerWithStore(2.00, store)

		assertTotalsMatchSnapshot(t, "store_initial", ledgerA)

		// Mutate through sibling ledgerB sharing the same store so ledgerA must refresh in Totals().
		extRes1, err := ledgerB.Reserve("aud_b", "att1", "rev", "mock", "m1", "p1", bound)
		if err != nil {
			t.Fatalf("ledgerB reserve 1: %v", err)
		}
		if _, err := ledgerB.Reserve("aud_b", "att2", "rev", "mock", "m1", "p2", bound); err != nil {
			t.Fatalf("ledgerB reserve 2: %v", err)
		}
		extRes3, err := ledgerB.Reserve("aud_b", "att3", "rev", "mock", "m1", "p3", bound)
		if err != nil {
			t.Fatalf("ledgerB reserve 3: %v", err)
		}
		ledgerB.MarkUncertain(extRes3)
		if err := ledgerB.Settle(extRes1, types.TokenUsage{PromptTokens: 10000, CompletionTokens: 2000, UsageComplete: true}, pricing); !errors.Is(err, ErrProviderBillingBoundViolated) {
			t.Fatalf("expected ErrProviderBillingBoundViolated from ledgerB, got %v", err)
		}

		// Call Totals() on ledgerA BEFORE Snapshot() to verify Totals() independently refreshes from store.
		totalsA := ledgerA.Totals()
		snapA := ledgerA.Snapshot()
		if totalsA.BudgetUSD != snapA.BudgetUSD ||
			math.Abs(totalsA.SpentUSD-snapA.SpentUSD) > 1e-12 ||
			math.Abs(totalsA.ReservedUSD-snapA.ReservedUSD) > 1e-12 ||
			math.Abs(totalsA.UncertainUSD-snapA.UncertainUSD) > 1e-12 ||
			totalsA.BoundViolated != snapA.BoundViolated ||
			totalsA.BoundViolationReason != snapA.BoundViolationReason ||
			totalsA.EntryCount != len(snapA.Entries) {
			t.Fatalf("store-backed Totals() %+v did not match Snapshot() %+v", totalsA, snapA)
		}
		if !totalsA.BoundViolated || totalsA.BoundViolationReason == "" || totalsA.EntryCount != 3 || math.Abs(totalsA.ReservedUSD-0.05) > 1e-9 || math.Abs(totalsA.UncertainUSD-0.05) > 1e-9 || math.Abs(totalsA.SpentUSD-0.12) > 1e-9 {
			t.Fatalf("unexpected store-backed Totals() values: %+v", totalsA)
		}

		// Store read error falls back conservatively to cached scalar state matching Snapshot().
		store.mu.Lock()
		store.snapshotErr = errors.New("store read failure")
		store.mu.Unlock()
		assertTotalsMatchSnapshot(t, "store_snapshot_err_fallback", ledgerA)
	})
}

func TestPhase7SecondaryCostLedgerRollbackReleaseErrorDiagnostic(t *testing.T) {
	pricing := types.ModelPricing{
		InputPer1M:  10.0,
		OutputPer1M: 10.0,
	}
	bound := BillableUpperBound{
		MaxInputTokens:  1000,
		MaxOutputTokens: 1000,
		Pricing:         pricing,
		MaxCostUSD:      0.02, // $0.02 max bound per call
	}

	t.Run("secondary_budget_denial_surfaces_primary_durable_release_failure_and_retains_reservation", func(t *testing.T) {
		releaseErr := errors.New("durable primary store release io error")
		primaryStore := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 0.10})
		primaryStore.releaseErr = releaseErr
		primaryLedger := NewCostLedgerWithStore(0.10, primaryStore)
		// Secondary ledger ceiling ($0.01) is below bound ($0.02), so secondary Reserve denies admission.
		secondaryLedger := NewCostLedger(0.01, nil)

		sendCalls := 0
		_, err := DoWithRetryAndBreaker(context.Background(), RetryOptions{
			Provider:        "mock",
			Model:           "m1",
			AuditID:         "ws_rollback_fail",
			Ledger:          primaryLedger,
			SecondaryLedger: secondaryLedger,
			Bound:           bound,
			Pricing:         pricing,
			BudgetEnforced:  true,
		}, func(ctx context.Context) (ProviderChatResponse, error) {
			sendCalls++
			return ProviderChatResponse{}, nil
		})
		if err == nil {
			t.Fatalf("expected error on secondary denial with primary release failure, got nil")
		}
		if !errors.Is(err, ErrCostBudgetExceeded) {
			t.Fatalf("expected errors.Is(err, ErrCostBudgetExceeded), got %v", err)
		}
		if !errors.Is(err, releaseErr) || !strings.Contains(err.Error(), "rollback primary ledger reservation") {
			t.Fatalf("expected error to wrap durable release diagnostic %q, got %v", releaseErr, err)
		}
		if sendCalls != 0 {
			t.Fatalf("expected zero provider calls when secondary ledger denied admission, got %d", sendCalls)
		}

		primarySnap := primaryLedger.Snapshot()
		if math.Abs(primarySnap.ReservedUSD-0.02) > 1e-9 || primarySnap.SpentUSD != 0 || primarySnap.UncertainUSD != 0 ||
			len(primarySnap.Entries) != 1 || primarySnap.Entries[0].Status != "reserved" {
			t.Fatalf("expected primary reservation conservatively retained on durable release failure, got %+v", primarySnap)
		}

		// Verify in-memory cache also conservatively retains the reservation even if store reads later fail.
		primaryStore.mu.Lock()
		primaryStore.snapshotErr = errors.New("snapshot read error")
		primaryStore.mu.Unlock()
		cachedSnap := primaryLedger.Snapshot()
		if math.Abs(cachedSnap.ReservedUSD-0.02) > 1e-9 || len(cachedSnap.Entries) != 1 || cachedSnap.Entries[0].Status != "reserved" {
			t.Fatalf("expected cached primary snapshot to retain reservation conservatively, got %+v", cachedSnap)
		}

		secSnap := secondaryLedger.Snapshot()
		if secSnap.ReservedUSD != 0 || secSnap.SpentUSD != 0 || secSnap.UncertainUSD != 0 || len(secSnap.Entries) != 0 {
			t.Fatalf("expected secondary ledger untouched after admission denial, got %+v", secSnap)
		}
	})

	t.Run("secondary_ceiling_activation_with_failed_primary_rollback_does_not_reenter_or_swallow_error", func(t *testing.T) {
		releaseErr := errors.New("durable primary release failed on ceiling activation")
		primaryStore := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 0})
		primaryStore.releaseErr = releaseErr
		primaryLedger := NewCostLedgerWithStore(0, primaryStore)
		secondaryLedger := NewCostLedger(0.10, nil)

		unenforcedBound := bound
		unenforcedBound.BoundUnenforced = true
		reestimateCalls := 0
		sendCalls := 0
		_, err := DoWithRetryAndBreaker(context.Background(), RetryOptions{
			Provider:        "mock",
			Model:           "m1",
			AuditID:         "ws_ceiling_rollback_fail",
			Ledger:          primaryLedger,
			SecondaryLedger: secondaryLedger,
			Bound:           unenforcedBound,
			Pricing:         pricing,
			ReestimateOnCeiling: func() (BillableUpperBound, types.ModelPricing, error) {
				reestimateCalls++
				return bound, pricing, nil
			},
		}, func(ctx context.Context) (ProviderChatResponse, error) {
			sendCalls++
			return ProviderChatResponse{}, nil
		})
		if !errors.Is(err, ErrBudgetCeilingActivated) || !errors.Is(err, releaseErr) {
			t.Fatalf("expected joined ErrBudgetCeilingActivated + releaseErr, got %v", err)
		}
		if reestimateCalls != 0 {
			t.Fatalf("expected ReestimateOnCeiling NOT to run after failed primary rollback, got %d calls", reestimateCalls)
		}
		if sendCalls != 0 {
			t.Fatalf("expected zero provider calls after failed primary rollback, got %d", sendCalls)
		}
		primarySnap := primaryLedger.Snapshot()
		if len(primarySnap.Entries) != 1 || primarySnap.Entries[0].Status != "reserved" {
			t.Fatalf("expected single retained primary reservation without duplicate reserve, got %+v", primarySnap)
		}
	})

	t.Run("release_with_error_direct_semantics", func(t *testing.T) {
		var nilLedger *CostLedger
		if err := nilLedger.ReleaseWithError("res_1"); err != nil {
			t.Fatalf("nil ledger ReleaseWithError expected nil, got %v", err)
		}

		memLedger := NewCostLedger(1.0, nil)
		if err := memLedger.ReleaseWithError(""); err != nil {
			t.Fatalf("empty reservationID ReleaseWithError expected nil, got %v", err)
		}
		resID, err := memLedger.Reserve("aud", "att", "rev", "mock", "m1", "p1", bound)
		if err != nil {
			t.Fatalf("memLedger.Reserve: %v", err)
		}
		if err := memLedger.ReleaseWithError(resID); err != nil {
			t.Fatalf("memLedger.ReleaseWithError: %v", err)
		}
		if snap := memLedger.Snapshot(); snap.ReservedUSD != 0 || snap.Entries[0].Status != "released" {
			t.Fatalf("expected released in-memory reservation, got %+v", snap)
		}

		storeErr := errors.New("disk full")
		store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 1.0})
		storeLedger := NewCostLedgerWithStore(1.0, store)
		sResID, err := storeLedger.Reserve("aud", "att", "rev", "mock", "m1", "p1", bound)
		if err != nil {
			t.Fatalf("storeLedger.Reserve: %v", err)
		}
		store.releaseErr = storeErr
		if err := storeLedger.ReleaseWithError(sResID); !errors.Is(err, storeErr) {
			t.Fatalf("expected store error wrapped from ReleaseWithError, got %v", err)
		}
		if snap := storeLedger.Snapshot(); math.Abs(snap.ReservedUSD-0.02) > 1e-9 || snap.Entries[0].Status != "reserved" {
			t.Fatalf("expected reservation retained after store ReleaseWithError failure, got %+v", snap)
		}
		store.releaseErr = nil
		if err := storeLedger.ReleaseWithError(sResID); err != nil {
			t.Fatalf("expected ReleaseWithError success once store recovers, got %v", err)
		}
		if snap := storeLedger.Snapshot(); snap.ReservedUSD != 0 || snap.Entries[0].Status != "released" {
			t.Fatalf("expected reservation released once store recovers, got %+v", snap)
		}
	})
}

func TestPhase7AdditionalCostLedgersDeduplicationAndMultiLedgerEnforcement(t *testing.T) {
	pricing := types.ModelPricing{
		InputPer1M:  10.0,
		OutputPer1M: 10.0,
	}
	bound := BillableUpperBound{
		MaxInputTokens:  1000,
		MaxOutputTokens: 1000,
		Pricing:         pricing,
		MaxCostUSD:      0.02,
	}

	t.Run("deduplicates_duplicate_pointers_and_enforces_three_ledgers", func(t *testing.T) {
		wsLedger := NewCostLedger(0, nil)     // uncapped durable workspace
		reqLedger := NewCostLedger(0.05, nil) // request cap $0.05
		suiteLedger := NewCostLedger(0.10, nil)

		_, err := DoWithRetryAndBreaker(context.Background(), RetryOptions{
			Provider:        "mock",
			Model:           "m1",
			AuditID:         "dedup_3",
			Ledger:          wsLedger,
			SecondaryLedger: suiteLedger,
			AdditionalCostLedgers: []*CostLedger{
				nil,
				wsLedger,
				reqLedger,
				suiteLedger,
				reqLedger,
			},
			Bound:          bound,
			Pricing:        pricing,
			BudgetEnforced: true,
		}, func(ctx context.Context) (ProviderChatResponse, error) {
			return ProviderChatResponse{
				AssistantText: "ok",
				Usage: types.TokenUsage{
					PromptTokens:     500,
					CompletionTokens: 1000,
					UsageComplete:    true,
				},
			}, nil
		})
		if err != nil {
			t.Fatalf("DoWithRetryAndBreaker: %v", err)
		}
		for name, l := range map[string]*CostLedger{"ws": wsLedger, "req": reqLedger, "suite": suiteLedger} {
			tot := l.Totals()
			if tot.EntryCount != 1 || math.Abs(tot.SpentUSD-0.015) > 1e-9 || tot.ReservedUSD != 0 || tot.UncertainUSD != 0 {
				t.Fatalf("ledger %s double-charged or mis-settled: %+v", name, tot)
			}
		}
	})

	t.Run("uncertain_failure_and_retry_respects_remaining_headroom_across_all_active_ledgers", func(t *testing.T) {
		wsLedger := NewCostLedger(0, nil)
		reqLedger := NewCostLedger(0.03, nil) // fits 1 call ($0.02), blocks retry after uncertain $0.02
		suiteLedger := NewCostLedger(0.50, nil)

		calls := 0
		_, err := DoWithRetryAndBreaker(context.Background(), RetryOptions{
			Provider:              "mock",
			Model:                 "m1",
			AuditID:               "retry_headroom_block",
			Ledger:                wsLedger,
			SecondaryLedger:       suiteLedger,
			AdditionalCostLedgers: []*CostLedger{reqLedger},
			Bound:                 bound,
			Pricing:               pricing,
			BudgetEnforced:        true,
			MaxRetries:            1,
			BaseDelay:             1,
			MaxDelay:              1,
		}, func(ctx context.Context) (ProviderChatResponse, error) {
			calls++
			return ProviderChatResponse{}, &ProviderError{HTTPStatus: http.StatusInternalServerError, Retryable: true, BodySnippet: "boom"}
		})
		if !errors.Is(err, ErrCostBudgetExceeded) {
			t.Fatalf("expected ErrCostBudgetExceeded on retry after uncertain failure exhausted reqLedger headroom, got %v", err)
		}
		if calls != 1 {
			t.Fatalf("expected retry aborted pre-send after 1 HTTP call, got %d", calls)
		}
		for name, l := range map[string]*CostLedger{"ws": wsLedger, "suite": suiteLedger} {
			snap := l.Snapshot()
			if len(snap.Entries) != 2 || snap.Entries[0].Status != "uncertain" || snap.Entries[1].Status != "released" || math.Abs(snap.UncertainUSD-0.02) > 1e-9 || snap.ReservedUSD != 0 {
				t.Fatalf("expected uncertain+released entries and $0.02 uncertain on %s, got %+v", name, snap)
			}
		}
		if reqSnap := reqLedger.Snapshot(); len(reqSnap.Entries) != 1 || reqSnap.Entries[0].Status != "uncertain" || math.Abs(reqSnap.UncertainUSD-0.02) > 1e-9 || reqSnap.ReservedUSD != 0 {
			t.Fatalf("expected 1 uncertain entry and $0.02 uncertain on reqLedger, got %+v", reqSnap)
		}

		// With $0.05 request cap, attempt 0 uncertain ($0.02) + attempt 1 success ($0.015) both fit and track across all ledgers.
		ws2 := NewCostLedger(0, nil)
		req2 := NewCostLedger(0.05, nil)
		suite2 := NewCostLedger(0.50, nil)
		calls2 := 0
		_, err2 := DoWithRetryAndBreaker(context.Background(), RetryOptions{
			Provider:              "mock",
			Model:                 "m1",
			AuditID:               "retry_headroom_ok",
			Ledger:                ws2,
			SecondaryLedger:       suite2,
			AdditionalCostLedgers: []*CostLedger{req2},
			Bound:                 bound,
			Pricing:               pricing,
			BudgetEnforced:        true,
			MaxRetries:            1,
			BaseDelay:             1,
			MaxDelay:              1,
		}, func(ctx context.Context) (ProviderChatResponse, error) {
			calls2++
			if calls2 == 1 {
				return ProviderChatResponse{}, &ProviderError{HTTPStatus: http.StatusInternalServerError, Retryable: true, BodySnippet: "transient"}
			}
			return ProviderChatResponse{
				AssistantText: "recovered",
				Usage:         types.TokenUsage{PromptTokens: 500, CompletionTokens: 1000, UsageComplete: true},
			}, nil
		})
		if err2 != nil {
			t.Fatalf("retry_headroom_ok failed: %v", err2)
		}
		if calls2 != 2 {
			t.Fatalf("expected 2 HTTP calls, got %d", calls2)
		}
		for name, l := range map[string]*CostLedger{"ws": ws2, "req": req2, "suite": suite2} {
			tot := l.Totals()
			if tot.EntryCount != 2 || math.Abs(tot.UncertainUSD-0.02) > 1e-9 || math.Abs(tot.SpentUSD-0.015) > 1e-9 || tot.ReservedUSD != 0 {
				t.Fatalf("unexpected totals after uncertain+success on %s: %+v", name, tot)
			}
		}
	})

	t.Run("third_ledger_denial_rolls_back_all_prior_and_joins_release_error", func(t *testing.T) {
		wsLedger := NewCostLedger(0.10, nil)
		reqReleaseErr := errors.New("req release io err")
		reqStore := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 0.25})
		reqStore.releaseErr = reqReleaseErr
		reqLedger := NewCostLedgerWithStore(0.25, reqStore)
		suiteLedger := NewCostLedger(0.01, nil) // below bound $0.02 -> denies admission

		_, err := DoWithRetryAndBreaker(context.Background(), RetryOptions{
			Provider:              "mock",
			Model:                 "m1",
			AuditID:               "third_deny",
			Ledger:                wsLedger,
			SecondaryLedger:       reqLedger,
			AdditionalCostLedgers: []*CostLedger{suiteLedger},
			Bound:                 bound,
			Pricing:               pricing,
			BudgetEnforced:        true,
		}, func(ctx context.Context) (ProviderChatResponse, error) {
			t.Fatalf("sendFn must not execute when 3rd ledger denies")
			return ProviderChatResponse{}, nil
		})
		if !errors.Is(err, ErrCostBudgetExceeded) || !errors.Is(err, reqReleaseErr) {
			t.Fatalf("expected ErrCostBudgetExceeded joined with reqReleaseErr, got %v", err)
		}
		// wsLedger (index 0) must still be rolled back cleanly even though reqLedger (index 1) failed ReleaseWithError!
		if tot := wsLedger.Totals(); tot.ReservedUSD != 0 || tot.EntryCount != 1 {
			t.Fatalf("expected primary ledger rolled back cleanly, got %+v", tot)
		}
		if tot := reqLedger.Totals(); math.Abs(tot.ReservedUSD-0.02) > 1e-9 {
			t.Fatalf("expected reqLedger reservation retained conservatively on release failure, got %+v", tot)
		}
	})

	t.Run("independent_three_ledger_settlement_orders_bound_violation_first", func(t *testing.T) {
		storeErr := errors.New("ws store settle io error")
		wsStore := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 0.10})
		wsStore.settleErr = storeErr
		wsLedger := NewCostLedgerWithStore(0.10, wsStore)
		reqLedger := NewCostLedger(0.25, nil)
		suiteLedger := NewCostLedger(0.50, nil)

		_, err := DoWithRetryAndBreaker(context.Background(), RetryOptions{
			Provider:              "mock",
			Model:                 "m1",
			AuditID:               "settle_order",
			Ledger:                wsLedger,
			SecondaryLedger:       suiteLedger,
			AdditionalCostLedgers: []*CostLedger{reqLedger},
			Bound:                 bound,
			Pricing:               pricing,
			BudgetEnforced:        true,
		}, func(ctx context.Context) (ProviderChatResponse, error) {
			return ProviderChatResponse{
				AssistantText: "over",
				Usage:         types.TokenUsage{PromptTokens: 2000, CompletionTokens: 3000, UsageComplete: true},
			}, nil
		})
		if !errors.Is(err, ErrProviderBillingBoundViolated) || !errors.Is(err, storeErr) {
			t.Fatalf("expected joined ErrProviderBillingBoundViolated + storeErr, got %v", err)
		}
		if !strings.HasPrefix(err.Error(), ErrProviderBillingBoundViolated.Error()) {
			t.Fatalf("expected ErrProviderBillingBoundViolated ordered first in joined error, got %q", err.Error())
		}
		if tot := reqLedger.Totals(); !tot.BoundViolated || math.Abs(tot.SpentUSD-0.05) > 1e-9 {
			t.Fatalf("expected reqLedger independently settled at $0.05 and flagged BoundViolated, got %+v", tot)
		}
		if tot := suiteLedger.Totals(); !tot.BoundViolated || math.Abs(tot.SpentUSD-0.05) > 1e-9 {
			t.Fatalf("expected suiteLedger independently settled at $0.05 and flagged BoundViolated, got %+v", tot)
		}
	})

	t.Run("runner_detects_request_only_cap_when_primary_workspace_uncapped", func(t *testing.T) {
		var sawSend bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sawSend = true
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"finish_reason": "stop",
					"message":       map[string]any{"role": "assistant", "content": "ok"},
				}},
			})
		}))
		defer srv.Close()

		oai := NewOpenAICompatProvider("oai_req_cap", config.ProviderConfig{
			Type:    config.ProviderTypeOpenAICompat,
			BaseURL: srv.URL + "/v1",
			APIKey:  "k",
		})
		reg := NewProviderRegistry()
		reg.RegisterProvider(oai)
		eng := NewMultiProviderEngineWithRegistry(&config.Config{}, reg, nil)
		sb := makeTempWorkspace(t)

		wsUncapped := NewCostLedger(0, nil)
		reqCapped := NewCostLedger(0.25, nil)

		// Unconfigured pricing must fail pre-send with ErrUnknownModelPricing when ONLY AdditionalCostLedgers has a positive cap!
		_, err := eng.RunRound(context.Background(), RoundRequest{
			AuditID:               "req_only_cap_no_price",
			Target:                types.ModelConfig{Alias: "m1", Provider: "oai_req_cap", Model: "gpt-test"},
			Sandbox:               sb,
			SystemPrompt:          "sys",
			UserPrompt:            "usr",
			Round:                 1,
			MaxTurns:              1,
			DisableTools:          true,
			CostLedger:            wsUncapped,
			AdditionalCostLedgers: []*CostLedger{reqCapped},
		}, nil)
		if !errors.Is(err, ErrUnknownModelPricing) {
			t.Fatalf("expected ErrUnknownModelPricing when AdditionalCostLedgers has cap $0.25 and model lacks pricing, got %v", err)
		}
		if sawSend {
			t.Fatalf("provider should not be called without pricing under active AdditionalCostLedgers cap")
		}
	})
}

type trackedBudgetStore struct {
	*fakeBudgetStore
	trackMu    sync.Mutex
	reserveIDs []string
	onReserve  func(entry types.CostEntry)
}

func newTrackedBudgetStore(initial types.CostLedgerSnapshot) *trackedBudgetStore {
	return &trackedBudgetStore{fakeBudgetStore: newFakeBudgetStore(initial)}
}

func (s *trackedBudgetStore) Reserve(operationBudgetUSD float64, boundUnenforced bool, entry types.CostEntry) (types.CostEntry, types.CostLedgerSnapshot, error) {
	s.trackMu.Lock()
	s.reserveIDs = append(s.reserveIDs, entry.AuditID)
	hook := s.onReserve
	s.trackMu.Unlock()
	if hook != nil {
		hook(entry)
	}
	return s.fakeBudgetStore.Reserve(operationBudgetUSD, boundUnenforced, entry)
}

func (s *trackedBudgetStore) callsFor(auditID string) int {
	s.trackMu.Lock()
	defer s.trackMu.Unlock()
	n := 0
	for _, id := range s.reserveIDs {
		if id == auditID {
			n++
		}
	}
	return n
}

func (s *trackedBudgetStore) totalTrackedCalls() int {
	s.trackMu.Lock()
	defer s.trackMu.Unlock()
	return len(s.reserveIDs)
}

func TestPhase7CostLedgerAdmissionOrderingAndConcurrentIsolation(t *testing.T) {
	pricing := types.ModelPricing{
		InputPer1M:  10.0,
		OutputPer1M: 10.0,
	}
	makeBound := func(maxUSD float64) BillableUpperBound {
		return BillableUpperBound{
			MaxInputTokens:  1000,
			MaxOutputTokens: 1000,
			Pricing:         pricing,
			MaxCostUSD:      maxUSD,
		}
	}

	t.Run("order_cost_ledgers_by_scope_and_deduplicate_preservation", func(t *testing.T) {
		wsLedger := NewCostLedger(1.00, nil).SetScope(BudgetScopeWorkspace)
		suiteLedger := NewCostLedger(1.00, nil).SetScope(BudgetScopeSuite)
		otherLedger := NewCostLedger(1.00, nil)
		reqLedger := NewCostLedger(0.50, nil).SetScope(BudgetScopeRequest)

		deduped := DeduplicateCostLedgers(wsLedger, suiteLedger, []*CostLedger{nil, wsLedger, otherLedger, reqLedger, suiteLedger})
		if len(deduped) != 4 {
			t.Fatalf("expected 4 unique ledgers from DeduplicateCostLedgers, got %d", len(deduped))
		}
		if deduped[0] != wsLedger || deduped[1] != suiteLedger || deduped[2] != otherLedger || deduped[3] != reqLedger {
			t.Fatalf("expected DeduplicateCostLedgers to preserve unique first-seen order without dropping ledgers")
		}

		ordered := OrderCostLedgersByScope(deduped)
		if len(ordered) != 4 {
			t.Fatalf("expected 4 ordered ledgers, got %d", len(ordered))
		}
		if ordered[0] != reqLedger || ordered[1] != suiteLedger || ordered[2] != otherLedger || ordered[3] != wsLedger {
			t.Fatalf("expected scope admission order [request, suite, unscoped, workspace], got [%q, %q, %q, %q]",
				ordered[0].Scope(), ordered[1].Scope(), ordered[2].Scope(), ordered[3].Scope())
		}
	})

	t.Run("request_cap_denial_never_touches_workspace_or_suite_and_allows_concurrent_admissible_attempt", func(t *testing.T) {
		workspaceStore := newTrackedBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 1.00})
		workspaceLedger := NewCostLedgerWithStore(1.00, workspaceStore).SetScope(BudgetScopeWorkspace)

		suiteStore := newTrackedBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 1.00})
		suiteLedger := NewCostLedgerWithStore(1.00, suiteStore).SetScope(BudgetScopeSuite)

		reqStoreA := newTrackedBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 0.10})
		reqLedgerA := NewCostLedgerWithStore(0.10, reqStoreA).SetScope(BudgetScopeRequest)

		reqStoreB := newTrackedBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 1.00})
		reqLedgerB := NewCostLedgerWithStore(1.00, reqStoreB).SetScope(BudgetScopeRequest)

		attemptAInReq := make(chan struct{})
		releaseAttemptA := make(chan struct{})
		reqStoreA.onReserve = func(entry types.CostEntry) {
			if entry.AuditID == "attempt_a" {
				close(attemptAInReq)
				select {
				case <-releaseAttemptA:
				case <-time.After(3 * time.Second):
				}
			}
		}

		attemptBStarted := make(chan struct{})
		var sendACalled, sendBCalled atomic.Bool
		var errA, errB error
		var wg sync.WaitGroup
		wg.Add(2)

		go func() {
			defer wg.Done()
			_, errA = DoWithRetryAndBreaker(context.Background(), RetryOptions{
				Provider:              "mock",
				Model:                 "m1",
				AuditID:               "attempt_a",
				Ledger:                workspaceLedger,
				SecondaryLedger:       suiteLedger,
				AdditionalCostLedgers: []*CostLedger{reqLedgerA},
				Bound:                 makeBound(0.80),
				Pricing:               pricing,
				BudgetEnforced:        true,
			}, func(ctx context.Context) (ProviderChatResponse, error) {
				sendACalled.Store(true)
				return ProviderChatResponse{}, nil
			})
		}()

		select {
		case <-attemptAInReq:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for Attempt A to enter request Reserve")
		}

		go func() {
			defer wg.Done()
			close(attemptBStarted)
			_, errB = DoWithRetryAndBreaker(context.Background(), RetryOptions{
				Provider:              "mock",
				Model:                 "m1",
				AuditID:               "attempt_b",
				Ledger:                workspaceLedger,
				SecondaryLedger:       suiteLedger,
				AdditionalCostLedgers: []*CostLedger{reqLedgerB},
				Bound:                 makeBound(0.80),
				Pricing:               pricing,
				BudgetEnforced:        true,
			}, func(ctx context.Context) (ProviderChatResponse, error) {
				sendBCalled.Store(true)
				return ProviderChatResponse{
					AssistantText: "ok",
					Usage: types.TokenUsage{
						PromptTokens:     1000,
						CompletionTokens: 1000,
						UsageComplete:    true,
					},
				}, nil
			})
		}()

		<-attemptBStarted
		time.Sleep(15 * time.Millisecond)
		if workspaceStore.totalTrackedCalls() != 0 || suiteStore.totalTrackedCalls() != 0 {
			close(releaseAttemptA)
			wg.Wait()
			t.Fatalf("expected 0 workspace/suite Reserve calls while Attempt A held request admission, got ws=%d suite=%d",
				workspaceStore.totalTrackedCalls(), suiteStore.totalTrackedCalls())
		}

		close(releaseAttemptA)
		wg.Wait()

		if !errors.Is(errA, ErrCostBudgetExceeded) || CostBudgetScope(errA) != BudgetScopeRequest {
			t.Fatalf("expected Attempt A denied at request scope, got err=%v scope=%q", errA, CostBudgetScope(errA))
		}
		if sendACalled.Load() {
			t.Fatalf("expected Attempt A not to invoke sendFn")
		}
		if workspaceStore.callsFor("attempt_a") != 0 {
			t.Fatalf("expected Attempt A to make 0 workspace Reserve calls, got %d", workspaceStore.callsFor("attempt_a"))
		}
		if suiteStore.callsFor("attempt_a") != 0 {
			t.Fatalf("expected Attempt A to make 0 suite Reserve calls, got %d", suiteStore.callsFor("attempt_a"))
		}

		if errB != nil {
			t.Fatalf("expected admissible concurrent Attempt B to succeed, got %v", errB)
		}
		if !sendBCalled.Load() {
			t.Fatalf("expected Attempt B to invoke sendFn")
		}
		if workspaceStore.callsFor("attempt_b") != 1 || suiteStore.callsFor("attempt_b") != 1 {
			t.Fatalf("expected Attempt B to reserve once on workspace and suite, got ws=%d suite=%d",
				workspaceStore.callsFor("attempt_b"), suiteStore.callsFor("attempt_b"))
		}
		for name, l := range map[string]*CostLedger{"workspace": workspaceLedger, "suite": suiteLedger, "reqB": reqLedgerB} {
			tot := l.Totals()
			if tot.EntryCount != 1 || tot.ReservedUSD != 0 || math.Abs(tot.SpentUSD-0.02) > 1e-9 {
				t.Fatalf("expected %s settled with Attempt B spend $0.02 and 1 entry, got %+v", name, tot)
			}
		}
	})

	t.Run("suite_denial_after_request_pass_never_touches_workspace_and_allows_concurrent_admissible_attempt", func(t *testing.T) {
		workspaceStore := newTrackedBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 1.00})
		workspaceLedger := NewCostLedgerWithStore(1.00, workspaceStore).SetScope(BudgetScopeWorkspace)

		// Suite has $0.70 remaining headroom ($1.00 cap - $0.30 spent).
		suiteStore := newTrackedBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 1.00, SpentUSD: 0.30})
		suiteLedger := NewCostLedgerWithStore(1.00, suiteStore).SetScope(BudgetScopeSuite)

		reqLedgerA := NewCostLedger(1.00, nil).SetScope(BudgetScopeRequest)
		reqLedgerB := NewCostLedger(1.00, nil).SetScope(BudgetScopeRequest)

		attemptAInSuite := make(chan struct{})
		releaseAttemptA := make(chan struct{})
		suiteStore.onReserve = func(entry types.CostEntry) {
			if entry.AuditID == "attempt_a" {
				close(attemptAInSuite)
				select {
				case <-releaseAttemptA:
				case <-time.After(3 * time.Second):
				}
			}
		}

		attemptBStarted := make(chan struct{})
		var sendACalled, sendBCalled atomic.Bool
		var errA, errB error
		var wg sync.WaitGroup
		wg.Add(2)

		go func() {
			defer wg.Done()
			_, errA = DoWithRetryAndBreaker(context.Background(), RetryOptions{
				Provider:              "mock",
				Model:                 "m1",
				AuditID:               "attempt_a",
				Ledger:                workspaceLedger,
				SecondaryLedger:       suiteLedger,
				AdditionalCostLedgers: []*CostLedger{reqLedgerA},
				Bound:                 makeBound(0.80), // passes req ($1.00), exceeds suite ($0.70 remaining)
				Pricing:               pricing,
				BudgetEnforced:        true,
			}, func(ctx context.Context) (ProviderChatResponse, error) {
				sendACalled.Store(true)
				return ProviderChatResponse{}, nil
			})
		}()

		select {
		case <-attemptAInSuite:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for Attempt A to reach suite Reserve")
		}

		go func() {
			defer wg.Done()
			close(attemptBStarted)
			_, errB = DoWithRetryAndBreaker(context.Background(), RetryOptions{
				Provider:              "mock",
				Model:                 "m1",
				AuditID:               "attempt_b",
				Ledger:                workspaceLedger,
				SecondaryLedger:       suiteLedger,
				AdditionalCostLedgers: []*CostLedger{reqLedgerB},
				Bound:                 makeBound(0.60), // fits req ($1.00), suite ($0.70), and workspace ($1.00)
				Pricing:               pricing,
				BudgetEnforced:        true,
			}, func(ctx context.Context) (ProviderChatResponse, error) {
				sendBCalled.Store(true)
				return ProviderChatResponse{
					AssistantText: "ok",
					Usage: types.TokenUsage{
						PromptTokens:     1000,
						CompletionTokens: 1000,
						UsageComplete:    true,
					},
				}, nil
			})
		}()

		<-attemptBStarted
		time.Sleep(15 * time.Millisecond)
		if workspaceStore.totalTrackedCalls() != 0 || suiteStore.callsFor("attempt_b") != 0 {
			close(releaseAttemptA)
			wg.Wait()
			t.Fatalf("expected 0 workspace calls and Attempt B serialized before suite Reserve while Attempt A held admission lock, ws=%d suiteB=%d",
				workspaceStore.totalTrackedCalls(), suiteStore.callsFor("attempt_b"))
		}

		close(releaseAttemptA)
		wg.Wait()

		if !errors.Is(errA, ErrCostBudgetExceeded) || CostBudgetScope(errA) != BudgetScopeSuite {
			t.Fatalf("expected Attempt A denied at suite scope, got err=%v scope=%q", errA, CostBudgetScope(errA))
		}
		if sendACalled.Load() {
			t.Fatalf("expected Attempt A not to invoke sendFn")
		}
		if workspaceStore.callsFor("attempt_a") != 0 {
			t.Fatalf("expected Attempt A to make 0 durable workspace Reserve calls after suite denial, got %d", workspaceStore.callsFor("attempt_a"))
		}
		reqASnap := reqLedgerA.Snapshot()
		if reqASnap.ReservedUSD != 0 || len(reqASnap.Entries) != 1 || reqASnap.Entries[0].Status != "released" {
			t.Fatalf("expected Attempt A request reservation rolled back cleanly, got %+v", reqASnap)
		}

		if errB != nil {
			t.Fatalf("expected admissible concurrent Attempt B to succeed, got %v", errB)
		}
		if !sendBCalled.Load() {
			t.Fatalf("expected Attempt B to invoke sendFn")
		}
		if workspaceStore.callsFor("attempt_b") != 1 {
			t.Fatalf("expected Attempt B to reserve once on workspace, got %d", workspaceStore.callsFor("attempt_b"))
		}
		wsTot := workspaceLedger.Totals()
		if wsTot.EntryCount != 1 || wsTot.ReservedUSD != 0 || math.Abs(wsTot.SpentUSD-0.02) > 1e-9 {
			t.Fatalf("expected workspace settled cleanly with Attempt B only, got %+v", wsTot)
		}
	})

	t.Run("workspace_denial_rolls_back_shared_suite_before_releasing_admission_mutex", func(t *testing.T) {
		// Workspace has $0.70 remaining headroom ($1.00 cap - $0.30 spent), while suite has full $1.00 headroom.
		// Attempt A ($0.80) reserves request + suite ($0.80, leaving only $0.20 on suite), then fails on workspace.
		// Attempt B ($0.60) fits all ceilings and MUST NOT observe Attempt A's transient $0.80 suite reservation.
		workspaceStore := newTrackedBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 1.00, SpentUSD: 0.30})
		workspaceLedger := NewCostLedgerWithStore(1.00, workspaceStore).SetScope(BudgetScopeWorkspace)

		suiteStore := newTrackedBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 1.00})
		suiteLedger := NewCostLedgerWithStore(1.00, suiteStore).SetScope(BudgetScopeSuite)

		reqLedgerA := NewCostLedger(1.00, nil).SetScope(BudgetScopeRequest)
		reqLedgerB := NewCostLedger(1.00, nil).SetScope(BudgetScopeRequest)

		attemptAInWS := make(chan struct{})
		releaseAttemptA := make(chan struct{})
		workspaceStore.onReserve = func(entry types.CostEntry) {
			if entry.AuditID == "attempt_a" {
				close(attemptAInWS)
				select {
				case <-releaseAttemptA:
				case <-time.After(3 * time.Second):
				}
			}
		}

		attemptBStarted := make(chan struct{})
		var sendBCalled atomic.Bool
		var errA, errB error
		var wg sync.WaitGroup
		wg.Add(2)

		go func() {
			defer wg.Done()
			_, errA = DoWithRetryAndBreaker(context.Background(), RetryOptions{
				Provider:              "mock",
				Model:                 "m1",
				AuditID:               "attempt_a",
				Ledger:                workspaceLedger,
				SecondaryLedger:       suiteLedger,
				AdditionalCostLedgers: []*CostLedger{reqLedgerA},
				Bound:                 makeBound(0.80),
				Pricing:               pricing,
				BudgetEnforced:        true,
			}, func(ctx context.Context) (ProviderChatResponse, error) {
				return ProviderChatResponse{}, nil
			})
		}()

		select {
		case <-attemptAInWS:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for Attempt A to enter workspace Reserve")
		}

		go func() {
			defer wg.Done()
			close(attemptBStarted)
			_, errB = DoWithRetryAndBreaker(context.Background(), RetryOptions{
				Provider:              "mock",
				Model:                 "m1",
				AuditID:               "attempt_b",
				Ledger:                workspaceLedger,
				SecondaryLedger:       suiteLedger,
				AdditionalCostLedgers: []*CostLedger{reqLedgerB},
				Bound:                 makeBound(0.60),
				Pricing:               pricing,
				BudgetEnforced:        true,
			}, func(ctx context.Context) (ProviderChatResponse, error) {
				sendBCalled.Store(true)
				return ProviderChatResponse{
					AssistantText: "ok",
					Usage: types.TokenUsage{
						PromptTokens:     1000,
						CompletionTokens: 1000,
						UsageComplete:    true,
					},
				}, nil
			})
		}()

		<-attemptBStarted
		time.Sleep(15 * time.Millisecond)
		if suiteStore.callsFor("attempt_b") != 0 {
			close(releaseAttemptA)
			wg.Wait()
			t.Fatalf("expected Attempt B blocked on sharedLedgerAdmissionMu until Attempt A rolled back suite, got suite calls=%d",
				suiteStore.callsFor("attempt_b"))
		}

		close(releaseAttemptA)
		wg.Wait()

		if !errors.Is(errA, ErrCostBudgetExceeded) || CostBudgetScope(errA) != BudgetScopeWorkspace {
			t.Fatalf("expected Attempt A denied at workspace scope, got err=%v scope=%q", errA, CostBudgetScope(errA))
		}
		if errB != nil || !sendBCalled.Load() {
			t.Fatalf("expected Attempt B to succeed cleanly after Attempt A rolled back suite, got err=%v send=%v", errB, sendBCalled.Load())
		}
		suiteSnap := suiteLedger.Snapshot()
		if suiteSnap.ReservedUSD != 0 || math.Abs(suiteSnap.SpentUSD-0.02) > 1e-9 || len(suiteSnap.Entries) != 2 {
			t.Fatalf("expected suite ledger with Attempt A rolled back and Attempt B settled ($0.02), got %+v", suiteSnap)
		}
	})

	t.Run("provider_io_runs_concurrently_outside_shared_ledger_admission_mutex", func(t *testing.T) {
		wsLedger := NewCostLedger(2.00, nil).SetScope(BudgetScopeWorkspace)
		suiteLedger := NewCostLedger(2.00, nil).SetScope(BudgetScopeSuite)
		reqB1 := NewCostLedger(1.00, nil).SetScope(BudgetScopeRequest)
		reqB2 := NewCostLedger(1.00, nil).SetScope(BudgetScopeRequest)

		var inSend atomic.Int32
		bothInSend := make(chan struct{})
		var once sync.Once

		runCall := func(auditID string, reqL *CostLedger) error {
			_, err := DoWithRetryAndBreaker(context.Background(), RetryOptions{
				Provider:              "mock",
				Model:                 "m1",
				AuditID:               auditID,
				Ledger:                wsLedger,
				SecondaryLedger:       suiteLedger,
				AdditionalCostLedgers: []*CostLedger{reqL},
				Bound:                 makeBound(0.80),
				Pricing:               pricing,
				BudgetEnforced:        true,
			}, func(ctx context.Context) (ProviderChatResponse, error) {
				if inSend.Add(1) == 2 {
					once.Do(func() { close(bothInSend) })
				}
				select {
				case <-bothInSend:
				case <-time.After(2 * time.Second):
					return ProviderChatResponse{}, errors.New("timed out waiting for concurrent sendFn entry (admission mutex leaked into I/O)")
				}
				return ProviderChatResponse{
					AssistantText: "ok",
					Usage: types.TokenUsage{
						PromptTokens:     500,
						CompletionTokens: 500,
						UsageComplete:    true,
					},
				}, nil
			})
			return err
		}

		var err1, err2 error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); err1 = runCall("b1", reqB1) }()
		go func() { defer wg.Done(); err2 = runCall("b2", reqB2) }()
		wg.Wait()

		if err1 != nil || err2 != nil {
			t.Fatalf("expected concurrent multi-ledger provider calls to overlap outside admission mutex, got err1=%v err2=%v", err1, err2)
		}
		if tot := wsLedger.Totals(); tot.EntryCount != 2 || tot.ReservedUSD != 0 || math.Abs(tot.SpentUSD-0.02) > 1e-9 {
			t.Fatalf("expected both concurrent calls settled cleanly ($0.02 total), got %+v", tot)
		}
	})
}
