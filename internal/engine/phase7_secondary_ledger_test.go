package engine

import (
	"context"
	"errors"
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
