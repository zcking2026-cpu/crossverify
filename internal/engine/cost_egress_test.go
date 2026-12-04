package engine

import (
	"context"
	"encoding/json"
	"errors"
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

func TestIsLoopbackURLAndEgressPolicy(t *testing.T) {
	for _, u := range []string{
		"http://127.0.0.1:3425/v1",
		"http://127.10.20.30:8080",
		"http://localhost:11434",
		"https://LOCALHOST/v1",
		"http://[::1]:11434/api/chat",
	} {
		if !IsLoopbackURL(u) {
			t.Fatalf("expected IsLoopbackURL(%q) = true", u)
		}
	}
	for _, u := range []string{
		"https://api.openai.com/v1",
		"https://192.168.1.50:11434",
		"file:///etc/passwd",
		"",
		"://bad",
	} {
		if IsLoopbackURL(u) {
			t.Fatalf("expected IsLoopbackURL(%q) = false", u)
		}
	}

	localOnly := &config.EgressPolicy{LocalOnly: true}
	if err := CheckEgressPolicy(localOnly, "ollama", config.ProviderTypeOllama, "http://127.0.0.1:11434"); err != nil {
		t.Fatalf("local_only should allow loopback ollama: %v", err)
	}
	if err := CheckEgressPolicy(localOnly, "magpie", config.ProviderTypeMagpie, "http://localhost:3425/v1"); err != nil {
		t.Fatalf("local_only should allow loopback magpie: %v", err)
	}
	if err := CheckEgressPolicy(localOnly, "openai", config.ProviderTypeOpenAICompat, "http://127.0.0.1:9000/v1"); !errors.Is(err, ErrEgressPolicyDenied) {
		t.Fatalf("local_only must deny openai_compat even on loopback: %v", err)
	}
	if err := CheckEgressPolicy(localOnly, "ollama_remote", config.ProviderTypeOllama, "https://gpu.example.com:11434"); !errors.Is(err, ErrEgressPolicyDenied) {
		t.Fatalf("local_only must deny non-loopback ollama: %v", err)
	}

	restricted := &config.EgressPolicy{
		AllowedProviders: []string{"openai_direct"},
		AllowedHosts:     []string{"api.openai.com"},
	}
	if err := CheckEgressPolicy(restricted, "openai_direct", config.ProviderTypeOpenAICompat, "https://api.openai.com/v1"); err != nil {
		t.Fatalf("expected allowed provider+host to pass: %v", err)
	}
	if err := CheckEgressPolicy(restricted, "anthropic", config.ProviderTypeAnthropic, "https://api.openai.com/v1"); !errors.Is(err, ErrEgressPolicyDenied) {
		t.Fatalf("expected disallowed provider to fail: %v", err)
	}
	if err := CheckEgressPolicy(restricted, "openai_direct", config.ProviderTypeOpenAICompat, "https://evil.example.com/v1"); !errors.Is(err, ErrEgressPolicyDenied) {
		t.Fatalf("expected disallowed host to fail: %v", err)
	}
}

func TestHTTPRedirectBlockedFailClosedAndLocalOnlyBlocksCloudFallback(t *testing.T) {
	var redirectTargetHit atomic.Bool
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/v1/chat/completions", http.StatusFound)
	}))
	defer redirSrv.Close()

	client := NewProviderHTTPClient(5*time.Second, nil, "oai", config.ProviderTypeOpenAICompat)
	_, err := client.Get(redirSrv.URL + "/v1/models")
	if !errors.Is(err, ErrRedirectBlocked) {
		t.Fatalf("expected ErrRedirectBlocked, got %v", err)
	}
	if redirectTargetHit.Load() {
		t.Fatalf("redirect target MUST NEVER be contacted when 3xx redirect is blocked")
	}

	// Adapter-level 3xx block check.
	oaiRedir := NewOpenAICompatProvider("oai_redir", config.ProviderConfig{
		Type:    config.ProviderTypeOpenAICompat,
		BaseURL: redirSrv.URL + "/v1",
		APIKey:  "k",
	})
	_, chatErr := oaiRedir.Chat(context.Background(), ProviderChatRequest{
		Model:    types.ModelConfig{Model: "gpt-5"},
		Messages: []CanonicalMessage{{Role: "user", Content: "hi"}},
	})
	if !errors.Is(chatErr, ErrRedirectBlocked) || IsFailoverEligible(chatErr) {
		t.Fatalf("adapter Chat must block 3xx fail-closed and not mark failover eligible, got %v", chatErr)
	}

	// Workspace local_only egress_policy blocks cloud fallback after local primary fails 503.
	sb := makeTempWorkspace(t)
	var cloudHit atomic.Bool
	localErrSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"local down"}`))
	}))
	defer localErrSrv.Close()

	cloudSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cloudHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer cloudSrv.Close()

	cfg := &config.Config{
		Providers: map[string]config.ProviderConfig{
			"local_oll": {Type: config.ProviderTypeOllama, BaseURL: localErrSrv.URL},
			"cloud_oai": {Type: config.ProviderTypeOpenAICompat, BaseURL: cloudSrv.URL + "/v1", APIKey: "sk-cloud"},
		},
	}
	eng := NewMultiProviderEngine(cfg, nil)
	eng.maxHTTPRetries = 0
	_, egErr := eng.RunRound(context.Background(), RoundRequest{
		AuditID:         "aud_egress_block",
		AuditType:       types.AuditCodeDelivery,
		Target:          types.ModelConfig{Alias: "local", Provider: "local_oll", Model: "llama3"},
		FallbackTargets: []types.ModelConfig{{Alias: "cloud", Provider: "cloud_oai", Model: "gpt-5"}},
		AllowFailover:   true,
		Sandbox:         sb,
		SystemPrompt:    "sys",
		UserPrompt:      "check",
		Round:           1,
		MaxTurns:        3,
		EgressPolicy:    &config.EgressPolicy{LocalOnly: true},
	}, nil)
	if !errors.Is(egErr, ErrEgressPolicyDenied) || cloudHit.Load() {
		t.Fatalf("expected local_only to block cloud fallback with ErrEgressPolicyDenied without touching cloudSrv, err=%v cloudHit=%v", egErr, cloudHit.Load())
	}
}

func TestCostLedgerConcurrencyBoundsUncertainAndViolationTrip(t *testing.T) {
	// 1. Concurrent -race stress test on CostLedger
	ledger := NewCostLedger(5.00, nil)
	pricing := types.ModelPricing{
		InputPer1M:      1.0,
		OutputPer1M:     2.0,
		ReasoningPer1M:  3.0,
		CacheReadPer1M:  0.1,
		CacheWritePer1M: 1.25,
		FixedPerCallUSD: 0.001,
	}
	bound := BillableUpperBound{
		MaxInputTokens:     1000,
		MaxOutputTokens:    500,
		MaxReasoningTokens: 100,
		MaxCostUSD:         ComputeMaxCostUSD(1000, 500, 100, pricing, 1.0, 0),
		Pricing:            pricing,
	}

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				resID, err := ledger.Reserve("aud", "att", "rev", "openai", "gpt-5", "p", bound)
				if err != nil {
					t.Errorf("unexpected reserve error: %v", err)
					return
				}
				switch (gid + i) % 3 {
				case 0:
					if serr := ledger.Settle(resID, types.TokenUsage{
						PromptTokens: 400, CompletionTokens: 100, ReasoningTokens: 20, UsageComplete: true,
					}, pricing); serr != nil {
						t.Errorf("unexpected settle error: %v", serr)
					}
				case 1:
					ledger.MarkUncertain(resID)
				default:
					ledger.Release(resID)
				}
				_ = ledger.Snapshot()
			}
		}(g)
	}
	wg.Wait()

	snap := ledger.Snapshot()
	if snap.ReservedUSD != 0 || snap.SpentUSD <= 0 || snap.UncertainUSD <= 0 || snap.BoundViolated {
		t.Fatalf("unexpected concurrent CostLedger snapshot: %+v", snap)
	}

	// 2. High-density + reasoning usage remains bounded by EstimateMaxBillableUnits
	oai := NewOpenAICompatProvider("oai", config.ProviderConfig{
		Type:    config.ProviderTypeOpenAICompat,
		BaseURL: "http://127.0.0.1:9999/v1",
		APIKey:  "k",
	})
	densePayload := strings.Repeat("a ", 500) // ~1000 high-density tokens
	highPricing := &types.ModelPricing{
		InputPer1M:      10.0,
		OutputPer1M:     30.0,
		ReasoningPer1M:  30.0,
		CacheReadPer1M:  2.0,
		FixedPerCallUSD: 0.005,
	}
	estBound, err := oai.EstimateMaxBillableUnits(ProviderChatRequest{
		Model:              types.ModelConfig{Model: "gpt-5", ReasoningEffort: "high", APIFormat: config.APIFormatOpenAIChat},
		Dialect:            config.APIFormatOpenAIChat,
		Messages:           []CanonicalMessage{{Role: "user", Content: densePayload}},
		MaxOutputTokens:    1000,
		MaxReasoningTokens: 500,
		BudgetEnforced:     true,
		Pricing:            highPricing,
	})
	if err != nil {
		t.Fatalf("EstimateMaxBillableUnits: %v", err)
	}
	tightLedger := NewCostLedger(estBound.MaxCostUSD, nil)
	resTight, err := tightLedger.Reserve("aud", "att", "rev", "oai", "gpt-5", "turn1", estBound)
	if err != nil {
		t.Fatalf("Reserve exact MaxCostUSD failed: %v", err)
	}
	// Simulate high-density prompt_tokens (= len(densePayload)) + cached_tokens + max output + max reasoning
	if err := tightLedger.Settle(resTight, types.TokenUsage{
		PromptTokens:     len(densePayload),
		CacheReadTokens:  len(densePayload),
		CompletionTokens: 1000,
		ReasoningTokens:  500,
		UsageComplete:    true,
	}, *highPricing); err != nil {
		t.Fatalf("high-density + reasoning usage must stay within EstimateMaxBillableUnits bound, got %v", err)
	}

	// 3. Fail-closed bound-violation trip when actualCost > reservedMaxCost
	violLedger := NewCostLedger(10.0, nil)
	resViol, err := violLedger.Reserve("aud", "att", "rev", "oai", "gpt-5", "turn1", BillableUpperBound{
		MaxInputTokens:  100,
		MaxOutputTokens: 100,
		MaxCostUSD:      0.01,
		Pricing:         *highPricing,
	})
	if err != nil {
		t.Fatalf("Reserve failed: %v", err)
	}
	err = violLedger.Settle(resViol, types.TokenUsage{
		PromptTokens:     50000,
		CompletionTokens: 10000,
		UsageComplete:    true,
	}, *highPricing)
	if !errors.Is(err, ErrProviderBillingBoundViolated) {
		t.Fatalf("expected ErrProviderBillingBoundViolated, got %v", err)
	}
	vs := violLedger.Snapshot()
	if !vs.BoundViolated || vs.Entries[0].Status != "bound_violated" || !vs.Entries[0].BoundViolated {
		t.Fatalf("expected BoundViolated snapshot state, got %+v", vs)
	}
	// Subsequent budgeted reserve MUST fail closed!
	if _, err := violLedger.Reserve("aud", "att", "rev", "oai", "gpt-5", "turn2", BillableUpperBound{MaxCostUSD: 0.001}); !errors.Is(err, ErrProviderBillingBoundViolated) {
		t.Fatalf("expected subsequent Reserve to fail closed with ErrProviderBillingBoundViolated, got %v", err)
	}

	// 4. Uncertain reservation retention on timeout/EOF before retry stops when remaining budget insufficient
	var attempts atomic.Int32
	srvTimeout := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n == 1 {
			// Ambiguous EOF mid-connection
			if hj, ok := w.(http.Hijacker); ok {
				conn, _, herr := hj.Hijack()
				if herr == nil {
					_ = conn.Close()
					return
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": "ok"}}},
			"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 5},
		})
	}))
	defer srvTimeout.Close()

	singleBound := BillableUpperBound{MaxCostUSD: 0.60, Pricing: *highPricing}
	uncertainLedger := NewCostLedger(1.00, nil) // fits 1 attempt (0.60), NOT 2 when 0.60 stays in UncertainUSD!
	adapter := NewOpenAICompatProvider("oai_eof", config.ProviderConfig{
		Type:    config.ProviderTypeOpenAICompat,
		BaseURL: srvTimeout.URL + "/v1",
		APIKey:  "k",
	})
	_, retryErr := DoWithRetryAndBreaker(context.Background(), RetryOptions{
		Provider:       "oai_eof",
		Model:          "gpt-5",
		Ledger:         uncertainLedger,
		Bound:          singleBound,
		Pricing:        *highPricing,
		BudgetEnforced: true,
		MaxRetries:     2,
		BaseDelay:      5 * time.Millisecond,
	}, func(callCtx context.Context) (ProviderChatResponse, error) {
		return adapter.Chat(callCtx, ProviderChatRequest{
			Model:    types.ModelConfig{Model: "gpt-5"},
			Messages: []CanonicalMessage{{Role: "user", Content: "hi"}},
		})
	})
	if !errors.Is(retryErr, ErrCostBudgetExceeded) || attempts.Load() != 1 {
		t.Fatalf("expected 1st EOF to retain 0.60 in UncertainUSD and block 2nd retry with ErrCostBudgetExceeded, got err=%v attempts=%d", retryErr, attempts.Load())
	}
	uSnap := uncertainLedger.Snapshot()
	if uSnap.UncertainUSD != 0.60 || uSnap.ReservedUSD != 0 {
		t.Fatalf("expected UncertainUSD=0.60 and ReservedUSD=0, got %+v", uSnap)
	}
}

func TestRunnerEnforcesUnknownPricingAndUnboundedGatewayUnderBudget(t *testing.T) {
	sb := makeTempWorkspace(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("provider server must never be called when pricing/gateway bound fails pre-send")
	}))
	defer srv.Close()

	cfg := &config.Config{
		Providers: map[string]config.ProviderConfig{
			"magpie": {
				Type:    config.ProviderTypeMagpie,
				BaseURL: srv.URL + "/v1",
				APIKey:  "k",
				Pricing: map[string]types.ModelPricing{
					"priced-model": {InputPer1M: 1, OutputPer1M: 2},
				},
			},
		},
	}
	eng := NewMultiProviderEngine(cfg, nil)

	// Missing pricing -> ErrUnknownModelPricing
	_, err := eng.RunRound(context.Background(), RoundRequest{
		AuditID:      "aud_noprice",
		AuditType:    types.AuditCodeDelivery,
		Target:       types.ModelConfig{Alias: "unpriced", Provider: "magpie", Model: "unpriced-model"},
		Sandbox:      sb,
		SystemPrompt: "sys",
		UserPrompt:   "user",
		Round:        1,
		MaxTurns:     3,
		CostLedger:   NewCostLedger(1.0, nil),
	}, nil)
	if !errors.Is(err, ErrUnknownModelPricing) {
		t.Fatalf("expected ErrUnknownModelPricing, got %v", err)
	}

	// Configured pricing on unbounded Magpie gateway -> ErrUnboundedGatewayBilling
	_, err = eng.RunRound(context.Background(), RoundRequest{
		AuditID:      "aud_unbounded",
		AuditType:    types.AuditCodeDelivery,
		Target:       types.ModelConfig{Alias: "priced", Provider: "magpie", Model: "priced-model"},
		Sandbox:      sb,
		SystemPrompt: "sys",
		UserPrompt:   "user",
		Round:        1,
		MaxTurns:     3,
		CostLedger:   NewCostLedger(1.0, nil),
	}, nil)
	if !errors.Is(err, ErrUnboundedGatewayBilling) {
		t.Fatalf("expected ErrUnboundedGatewayBilling, got %v", err)
	}

	// Bounded gateway with sufficient budget succeeds and settles CostLedger cleanly.
	srvOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","derived_invariants":[],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			}}},
			"usage": map[string]any{"prompt_tokens": 120, "completion_tokens": 40},
		})
	}))
	defer srvOK.Close()

	cfgOK := &config.Config{
		Providers: map[string]config.ProviderConfig{
			"magpie": {
				Type:                      config.ProviderTypeMagpie,
				BaseURL:                   srvOK.URL + "/v1",
				APIKey:                    "k",
				BillingOverheadMultiplier: 1.2,
				Pricing: map[string]types.ModelPricing{
					"priced-model": {InputPer1M: 1, OutputPer1M: 2},
				},
			},
		},
	}
	ledgerOK := NewCostLedger(1.0, nil)
	_, err = NewMultiProviderEngine(cfgOK, nil).RunRound(context.Background(), RoundRequest{
		AuditID:      "aud_bounded_ok",
		AuditType:    types.AuditCodeDelivery,
		Target:       types.ModelConfig{Alias: "priced", Provider: "magpie", Model: "priced-model"},
		Sandbox:      sb,
		SystemPrompt: "sys",
		UserPrompt:   "user",
		Round:        1,
		MaxTurns:     3,
		CostLedger:   ledgerOK,
	}, nil)
	if err != nil {
		t.Fatalf("expected bounded magpie RunRound to succeed, got %v", err)
	}
	okSnap := ledgerOK.Snapshot()
	if okSnap.ReservedUSD != 0 || okSnap.SpentUSD <= 0 || okSnap.BoundViolated {
		t.Fatalf("unexpected settled ledger snapshot: %+v", okSnap)
	}
}
