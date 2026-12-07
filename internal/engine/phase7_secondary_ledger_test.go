package engine

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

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
