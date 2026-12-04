package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/types"
)

func TestMagpiePreflightBypassRemovedFailClosed(t *testing.T) {
	sb := makeTempWorkspace(t)
	var httpHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","derived_invariants":[],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			}}},
			"usage": map[string]any{"prompt_tokens": 10, "completion_tokens": 5},
		})
	}))
	defer srv.Close()

	pricing := types.ModelPricing{InputPer1M: 1.0, OutputPer1M: 2.0}
	badMultipliers := []struct {
		name string
		mult float64
	}{
		{name: "zero", mult: 0},
		{name: "below_one", mult: 0.99},
		{name: "negative", mult: -1.5},
		{name: "nan", mult: math.NaN()},
		{name: "pos_inf", mult: math.Inf(1)},
		{name: "neg_inf", mult: math.Inf(-1)},
	}

	for _, tc := range badMultipliers {
		t.Run("rejects_"+tc.name, func(t *testing.T) {
			httpHits.Store(0)
			cfg := &config.Config{
				Providers: map[string]config.ProviderConfig{
					"magpie": {
						Type:                      config.ProviderTypeMagpie,
						BaseURL:                   srv.URL + "/v1",
						APIKey:                    "mag-key",
						SupportsPreflightCount:    true,
						BillingOverheadMultiplier: tc.mult,
						Pricing: map[string]types.ModelPricing{
							"priced-model": pricing,
						},
					},
				},
			}
			eng := NewMultiProviderEngine(cfg, nil)
			_, err := eng.RunRound(context.Background(), RoundRequest{
				AuditID:      "aud_f007_" + tc.name,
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
				t.Fatalf("expected ErrUnboundedGatewayBilling for %s multiplier=%v, got %v", tc.name, tc.mult, err)
			}
			if httpHits.Load() != 0 {
				t.Fatalf("expected ZERO HTTP requests on unbounded Magpie gateway (%s), got %d", tc.name, httpHits.Load())
			}
		})
	}

	t.Run("explicit_finite_multiplier_succeeds_without_preflight_label", func(t *testing.T) {
		httpHits.Store(0)
		p := NewMagpieProvider("magpie_bounded", config.ProviderConfig{
			Type:                      config.ProviderTypeMagpie,
			BaseURL:                   srv.URL + "/v1",
			APIKey:                    "mag-key",
			SupportsPreflightCount:    true,
			BillingOverheadMultiplier: 1.25,
		})
		for _, dialect := range []string{config.APIFormatOpenAIChat, config.APIFormatAnthropicMessages} {
			bound, err := p.EstimateMaxBillableUnits(ProviderChatRequest{
				Model:          types.ModelConfig{Model: "priced-model", APIFormat: dialect},
				Dialect:        dialect,
				Messages:       []CanonicalMessage{{Role: "user", Content: "check"}},
				BudgetEnforced: true,
				Pricing:        &pricing,
			})
			if err != nil {
				t.Fatalf("EstimateMaxBillableUnits(%s) failed: %v", dialect, err)
			}
			if strings.Contains(bound.Source, "+preflight") {
				t.Fatalf("Bound.Source must never emit +preflight, got %q", bound.Source)
			}
			if want := "magpie:" + dialect + ":wire_bytes"; bound.Source != want {
				t.Fatalf("Bound.Source = %q, want %q", bound.Source, want)
			}
			if bound.MaxCostUSD <= 0 {
				t.Fatalf("expected positive MaxCostUSD, got %v", bound.MaxCostUSD)
			}
		}

		cfg := &config.Config{
			Providers: map[string]config.ProviderConfig{
				"magpie": {
					Type:                      config.ProviderTypeMagpie,
					BaseURL:                   srv.URL + "/v1",
					APIKey:                    "mag-key",
					SupportsPreflightCount:    true,
					BillingOverheadMultiplier: 1.0,
					Pricing: map[string]types.ModelPricing{
						"priced-model": pricing,
					},
				},
			},
		}
		ledger := NewCostLedger(1.0, nil)
		_, err := NewMultiProviderEngine(cfg, nil).RunRound(context.Background(), RoundRequest{
			AuditID:      "aud_f007_ok",
			AuditType:    types.AuditCodeDelivery,
			Target:       types.ModelConfig{Alias: "priced", Provider: "magpie", Model: "priced-model"},
			Sandbox:      sb,
			SystemPrompt: "sys",
			UserPrompt:   "user",
			Round:        1,
			MaxTurns:     3,
			CostLedger:   ledger,
		}, nil)
		if err != nil {
			t.Fatalf("expected Magpie with BillingOverheadMultiplier=1.0 to succeed, got %v", err)
		}
		if httpHits.Load() != 1 {
			t.Fatalf("expected 1 HTTP hit, got %d", httpHits.Load())
		}
	})
}

func TestEgressPolicyContextHelpersNilSafeAndImmutable(t *testing.T) {
	if got := EgressPolicyFromContext(nil); got != nil {
		t.Fatalf("expected nil from nil ctx, got %+v", got)
	}
	ctxNil := WithEgressPolicy(nil, nil)
	if ctxNil == nil || EgressPolicyFromContext(ctxNil) != nil {
		t.Fatalf("WithEgressPolicy(nil, nil) returned invalid ctx/policy")
	}

	orig := &config.EgressPolicy{
		LocalOnly:        true,
		AllowedProviders: []string{"magpie"},
		AllowedHosts:     []string{"127.0.0.1"},
	}
	ctxWith := WithEgressPolicy(context.Background(), orig)
	orig.AllowedHosts[0] = "evil.example.com"
	orig.LocalOnly = false

	got := EgressPolicyFromContext(ctxWith)
	if got == nil || !got.LocalOnly || len(got.AllowedHosts) != 1 || got.AllowedHosts[0] != "127.0.0.1" {
		t.Fatalf("expected immutable policy snapshot in context, got %+v", got)
	}
}

func TestConcurrentRequestScopedEgressPolicySharedAdapters(t *testing.T) {
	var redirTargetHits atomic.Int32
	redirTargetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirTargetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer redirTargetSrv.Close()

	var deniedModelHits atomic.Int32
	var chatHits atomic.Int32
	var redirHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/messages":
			redirHits.Add(1)
			http.Redirect(w, r, redirTargetSrv.URL+"/v1/messages", http.StatusFound)
			return
		case "/v1/chat/completions":
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), "model-denied") {
				deniedModelHits.Add(1)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			chatHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"finish_reason": "stop",
					"message":       map[string]any{"role": "assistant", "content": "ok"},
				}},
				"usage": map[string]any{"prompt_tokens": 10, "completion_tokens": 5},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	hostPort := strings.TrimPrefix(srv.URL, "http://")

	// 1. Single shared MagpieProvider concurrently executing Goroutines A, B, C, D.
	sharedMagpie := NewMagpieProvider("magpie_shared", config.ProviderConfig{
		Type:    config.ProviderTypeMagpie,
		BaseURL: srv.URL + "/v1",
		APIKey:  "mag-key",
	})
	checked, ok := sharedMagpie.client.Transport.(*egressCheckedTransport)
	if !ok {
		t.Fatalf("expected NewProviderHTTPClient to install *egressCheckedTransport even when static policy is nil, got %T", sharedMagpie.client.Transport)
	}
	if lt, ok := checked.localTransport.(*http.Transport); !ok || lt.Proxy != nil {
		t.Fatalf("expected localTransport.Proxy == nil, got %+v", checked.localTransport)
	}

	const iterations = 6
	var wg sync.WaitGroup
	for i := 0; i < iterations; i++ {
		// Goroutine A: AllowedHosts permitting test server -> succeeds
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx := WithEgressPolicy(context.Background(), &config.EgressPolicy{
				AllowedHosts: []string{hostPort},
			})
			resp, err := sharedMagpie.Chat(ctx, ProviderChatRequest{
				Model:    types.ModelConfig{Model: "model-allowed", APIFormat: config.APIFormatOpenAIChat},
				Dialect:  config.APIFormatOpenAIChat,
				Messages: []CanonicalMessage{{Role: "user", Content: "ping"}},
			})
			if err != nil || resp.AssistantText != "ok" {
				t.Errorf("Goroutine A (allowed host) failed: resp=%+v err=%v", resp, err)
			}
		}()

		// Goroutine B: AllowedHosts denying test server -> ErrEgressPolicyDenied with ZERO HTTP hits
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx := WithEgressPolicy(context.Background(), &config.EgressPolicy{
				AllowedHosts: []string{"api.allowed-elsewhere.example"},
			})
			_, err := sharedMagpie.Chat(ctx, ProviderChatRequest{
				Model:    types.ModelConfig{Model: "model-denied", APIFormat: config.APIFormatOpenAIChat},
				Dialect:  config.APIFormatOpenAIChat,
				Messages: []CanonicalMessage{{Role: "user", Content: "ping"}},
			})
			if !errors.Is(err, ErrEgressPolicyDenied) {
				t.Errorf("Goroutine B expected ErrEgressPolicyDenied, got %v", err)
			}
		}()

		// Goroutine C: LocalOnly: true -> selects localTransport and succeeds on loopback
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx := WithEgressPolicy(context.Background(), &config.EgressPolicy{
				LocalOnly: true,
			})
			resp, err := sharedMagpie.Chat(ctx, ProviderChatRequest{
				Model:    types.ModelConfig{Model: "model-local", APIFormat: config.APIFormatOpenAIChat},
				Dialect:  config.APIFormatOpenAIChat,
				Messages: []CanonicalMessage{{Role: "user", Content: "ping"}},
			})
			if err != nil || resp.AssistantText != "ok" {
				t.Errorf("Goroutine C (local_only) failed: resp=%+v err=%v", resp, err)
			}
		}()

		// Goroutine D: 3xx redirect endpoint -> fails closed with ErrRedirectBlocked
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx := WithEgressPolicy(context.Background(), &config.EgressPolicy{
				AllowedHosts: []string{hostPort},
			})
			_, err := sharedMagpie.Chat(ctx, ProviderChatRequest{
				Model:    types.ModelConfig{Model: "model-redir", APIFormat: config.APIFormatAnthropicMessages},
				Dialect:  config.APIFormatAnthropicMessages,
				Messages: []CanonicalMessage{{Role: "user", Content: "ping"}},
			})
			if !errors.Is(err, ErrRedirectBlocked) {
				t.Errorf("Goroutine D expected ErrRedirectBlocked, got %v", err)
			}
		}()
	}
	wg.Wait()

	if deniedModelHits.Load() != 0 {
		t.Fatalf("Goroutine B hit server %d times despite ErrEgressPolicyDenied", deniedModelHits.Load())
	}
	if redirTargetHits.Load() != 0 {
		t.Fatalf("Goroutine D hit redirect target %d times despite ErrRedirectBlocked", redirTargetHits.Load())
	}
	if chatHits.Load() != 2*iterations {
		t.Fatalf("expected %d successful chat hits (A+C), got %d", 2*iterations, chatHits.Load())
	}
	if redirHits.Load() != iterations {
		t.Fatalf("expected %d redirect probe hits (D), got %d", iterations, redirHits.Load())
	}

	// 2. Also verify shared OpenAICompatProvider concurrently across allowed, denied, and RunRound workspaces.
	var oaiDeniedHits atomic.Int32
	oaiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "DENIED_WORKSPACE") {
			oaiDeniedHits.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{
				"finish_reason": "stop",
				"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","derived_invariants":[],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				},
			}},
		})
	}))
	defer oaiSrv.Close()

	sharedOAI := NewOpenAICompatProvider("oai_shared", config.ProviderConfig{
		Type:    config.ProviderTypeOpenAICompat,
		BaseURL: oaiSrv.URL + "/v1",
		APIKey:  "k",
	})
	oaiHostPort := strings.TrimPrefix(oaiSrv.URL, "http://")
	reg := NewProviderRegistry()
	reg.RegisterProvider(sharedOAI)
	eng := NewMultiProviderEngineWithRegistry(&config.Config{}, reg, nil)
	sb := makeTempWorkspace(t)

	var oaiWG sync.WaitGroup
	for i := 0; i < 4; i++ {
		oaiWG.Add(2)
		go func() {
			defer oaiWG.Done()
			_, err := eng.RunRound(context.Background(), RoundRequest{
				AuditID:      "aud_ws_allow",
				AuditType:    types.AuditCodeDelivery,
				Target:       types.ModelConfig{Alias: "oai", Provider: "oai_shared", Model: "gpt-5"},
				Sandbox:      sb,
				SystemPrompt: "sys",
				UserPrompt:   "ALLOWED_WORKSPACE",
				Round:        1,
				MaxTurns:     2,
				EgressPolicy: &config.EgressPolicy{AllowedHosts: []string{oaiHostPort}},
			}, nil)
			if err != nil {
				t.Errorf("RunRound allowed workspace failed: %v", err)
			}
		}()
		go func() {
			defer oaiWG.Done()
			_, err := eng.RunRound(context.Background(), RoundRequest{
				AuditID:      "aud_ws_deny",
				AuditType:    types.AuditCodeDelivery,
				Target:       types.ModelConfig{Alias: "oai", Provider: "oai_shared", Model: "gpt-5"},
				Sandbox:      sb,
				SystemPrompt: "sys",
				UserPrompt:   "DENIED_WORKSPACE",
				Round:        1,
				MaxTurns:     2,
				EgressPolicy: &config.EgressPolicy{AllowedHosts: []string{"not-this-host.example"}},
			}, nil)
			if !errors.Is(err, ErrEgressPolicyDenied) {
				t.Errorf("RunRound denied workspace expected ErrEgressPolicyDenied, got %v", err)
			}
		}()
	}
	oaiWG.Wait()
	if oaiDeniedHits.Load() != 0 {
		t.Fatalf("denied workspace reached OAI server %d times", oaiDeniedHits.Load())
	}

	// 3. Ambient HTTP_PROXY/HTTPS_PROXY + active transport Proxy verification:
	// Verify LocalOnly: true selects localTransport (Proxy == nil) and bypasses an active proxy
	// that normalTransport WOULD route through.
	var trapHits atomic.Int32
	trapProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		trapHits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer trapProxy.Close()

	t.Setenv("HTTP_PROXY", trapProxy.URL)
	t.Setenv("HTTPS_PROXY", trapProxy.URL)

	trapURL, err := url.Parse(trapProxy.URL)
	if err != nil {
		t.Fatalf("parse trap proxy URL: %v", err)
	}
	dt, ok := http.DefaultTransport.(*http.Transport)
	if !ok || dt == nil {
		t.Fatalf("expected *http.Transport as http.DefaultTransport")
	}
	origProxy := dt.Proxy
	t.Cleanup(func() {
		dt.Proxy = origProxy
	})
	dt.Proxy = http.ProxyURL(trapURL)
	proxiedMagpie := NewMagpieProvider("magpie_proxied", config.ProviderConfig{
		Type:    config.ProviderTypeMagpie,
		BaseURL: srv.URL + "/v1",
		APIKey:  "mag-key",
	})
	dt.Proxy = origProxy

	// Control without LocalOnly uses normalTransport -> hits trap proxy (1 hit).
	_, ctrlErr := proxiedMagpie.Chat(WithEgressPolicy(context.Background(), &config.EgressPolicy{
		AllowedHosts: []string{hostPort},
	}), ProviderChatRequest{
		Model:    types.ModelConfig{Model: "model-proxy-ctrl", APIFormat: config.APIFormatOpenAIChat},
		Dialect:  config.APIFormatOpenAIChat,
		Messages: []CanonicalMessage{{Role: "user", Content: "ping"}},
	})
	if ctrlErr == nil || trapHits.Load() != 1 {
		t.Fatalf("expected non-LocalOnly control call to route via trap proxy (hits=1), got err=%v hits=%d", ctrlErr, trapHits.Load())
	}

	// Concurrent LocalOnly=true calls on the same shared adapter bypass trap proxy completely (0 additional hits).
	var proxyWG sync.WaitGroup
	for i := 0; i < 6; i++ {
		proxyWG.Add(1)
		go func() {
			defer proxyWG.Done()
			ctx := WithEgressPolicy(context.Background(), &config.EgressPolicy{LocalOnly: true})
			resp, err := proxiedMagpie.Chat(ctx, ProviderChatRequest{
				Model:    types.ModelConfig{Model: "model-local", APIFormat: config.APIFormatOpenAIChat},
				Dialect:  config.APIFormatOpenAIChat,
				Messages: []CanonicalMessage{{Role: "user", Content: "ping"}},
			})
			if err != nil || resp.AssistantText != "ok" {
				t.Errorf("LocalOnly call failed to bypass trap proxy: resp=%+v err=%v", resp, err)
			}
		}()
	}
	proxyWG.Wait()
	if trapHits.Load() != 1 {
		t.Fatalf("expected 0 trap proxy hits for concurrent LocalOnly calls (total hits=1), got %d", trapHits.Load())
	}
}

type fakeBudgetStore struct {
	mu            sync.Mutex
	snap          types.CostLedgerSnapshot
	reserveErr    error
	settleErr     error
	uncertainErr  error
	releaseErr    error
	snapshotErr   error
	beforeReserve func(call int32, snap *types.CostLedgerSnapshot)
	reserveCalls  atomic.Int32
	settleCalls   atomic.Int32
	releaseCalls  atomic.Int32
	uncertCalls   atomic.Int32
}

func newFakeBudgetStore(initial types.CostLedgerSnapshot) *fakeBudgetStore {
	return &fakeBudgetStore{snap: initial}
}

func (s *fakeBudgetStore) SetBudgetUSD(budgetUSD float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.snap.BudgetUSD = budgetUSD
}

func (s *fakeBudgetStore) cloneSnapLocked() types.CostLedgerSnapshot {
	cp := s.snap
	cp.Entries = append([]types.CostEntry(nil), s.snap.Entries...)
	return cp
}

func (s *fakeBudgetStore) Reserve(operationBudgetUSD float64, boundUnenforced bool, entry types.CostEntry) (types.CostEntry, types.CostLedgerSnapshot, error) {
	callNum := s.reserveCalls.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.beforeReserve != nil {
		s.beforeReserve(callNum, &s.snap)
	}
	if s.reserveErr != nil {
		return types.CostEntry{}, types.CostLedgerSnapshot{}, s.reserveErr
	}
	effBudget := effectiveBudgetUSD(operationBudgetUSD, s.snap.BudgetUSD)
	if effBudget > 0 {
		s.snap.BudgetUSD = effBudget
		if s.snap.BoundViolated {
			return types.CostEntry{}, types.CostLedgerSnapshot{}, fmt.Errorf("%w: %s", ErrProviderBillingBoundViolated, s.snap.BoundViolationReason)
		}
		if boundUnenforced {
			return types.CostEntry{}, types.CostLedgerSnapshot{}, ErrBudgetCeilingActivated
		}
		projected := s.snap.SpentUSD + s.snap.ReservedUSD + s.snap.UncertainUSD + entry.ReservedUSD
		if projected > effBudget+1e-12 {
			return types.CostEntry{}, types.CostLedgerSnapshot{}, fmt.Errorf("%w: projected %.6f > %.6f", ErrCostBudgetExceeded, projected, effBudget)
		}
	}
	s.snap.ReservedUSD += entry.ReservedUSD
	s.snap.Entries = append(s.snap.Entries, entry)
	return entry, s.cloneSnapLocked(), nil
}

func (s *fakeBudgetStore) Settle(reservationID string, actualUSD float64, usageComplete bool, checkBound bool) (types.CostLedgerSnapshot, bool, error) {
	s.settleCalls.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.settleErr != nil {
		return types.CostLedgerSnapshot{}, false, s.settleErr
	}
	for i := range s.snap.Entries {
		e := &s.snap.Entries[i]
		if e.ReservationID != reservationID {
			continue
		}
		if e.Status != "reserved" {
			return types.CostLedgerSnapshot{}, false, fmt.Errorf("reservation %q in state %q", reservationID, e.Status)
		}
		s.snap.ReservedUSD -= e.ReservedUSD
		if s.snap.ReservedUSD < 1e-12 {
			s.snap.ReservedUSD = 0
		}
		s.snap.SpentUSD += actualUSD
		e.ActualUSD = actualUSD
		e.UsageComplete = usageComplete
		if checkBound && actualUSD > e.ReservedUSD+costFloatTolerance {
			s.snap.BoundViolated = true
			s.snap.BoundViolationReason = fmt.Sprintf("reservation %s exceeded bound", reservationID)
			e.BoundViolated = true
			e.Status = "bound_violated"
			return s.cloneSnapLocked(), true, nil
		}
		e.Status = "settled"
		return s.cloneSnapLocked(), false, nil
	}
	return types.CostLedgerSnapshot{}, false, fmt.Errorf("unknown reservation %q", reservationID)
}

func (s *fakeBudgetStore) MarkUncertain(reservationID string) (types.CostLedgerSnapshot, error) {
	s.uncertCalls.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.uncertainErr != nil {
		return types.CostLedgerSnapshot{}, s.uncertainErr
	}
	for i := range s.snap.Entries {
		e := &s.snap.Entries[i]
		if e.ReservationID != reservationID || e.Status != "reserved" {
			continue
		}
		s.snap.ReservedUSD -= e.ReservedUSD
		if s.snap.ReservedUSD < 1e-12 {
			s.snap.ReservedUSD = 0
		}
		s.snap.UncertainUSD += e.ReservedUSD
		e.UncertainUSD = e.ReservedUSD
		e.Status = "uncertain"
		break
	}
	return s.cloneSnapLocked(), nil
}

func (s *fakeBudgetStore) Release(reservationID string) (types.CostLedgerSnapshot, error) {
	s.releaseCalls.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.releaseErr != nil {
		return types.CostLedgerSnapshot{}, s.releaseErr
	}
	for i := range s.snap.Entries {
		e := &s.snap.Entries[i]
		if e.ReservationID != reservationID || e.Status != "reserved" {
			continue
		}
		s.snap.ReservedUSD -= e.ReservedUSD
		if s.snap.ReservedUSD < 1e-12 {
			s.snap.ReservedUSD = 0
		}
		e.Status = "released"
		break
	}
	return s.cloneSnapLocked(), nil
}

func (s *fakeBudgetStore) Snapshot() (types.CostLedgerSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.snapshotErr != nil {
		return types.CostLedgerSnapshot{}, s.snapshotErr
	}
	return s.cloneSnapLocked(), nil
}

func TestDoWithRetryAndBreakerConservativeFailureAndStoreHooks(t *testing.T) {
	pricing := types.ModelPricing{InputPer1M: 10.0, OutputPer1M: 20.0}
	bound := BillableUpperBound{
		MaxInputTokens:  1000,
		MaxOutputTokens: 500,
		MaxCostUSD:      0.50,
		Pricing:         pricing,
	}

	t.Run("pre_send_errors_release_reservation", func(t *testing.T) {
		cases := []struct {
			name string
			err  error
		}{
			{name: "egress_denied", err: ErrEgressPolicyDenied},
			{name: "egress_wrapped", err: &ProviderError{Provider: "p", Code: "egress_denied", Err: ErrEgressPolicyDenied}},
			{name: "dial_refused", err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}},
			{name: "dns_error", err: &net.DNSError{Err: "no such host", Name: "bad.example"}},
			{name: "request_build_error", err: &ProviderError{Provider: "p", Code: "request_build_error", Err: errors.New("bad url")}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 2.0})
				ledger := NewCostLedgerWithStore(2.0, store)
				_, gotErr := DoWithRetryAndBreaker(context.Background(), RetryOptions{
					Provider:       "p",
					Model:          "m",
					Ledger:         ledger,
					Bound:          bound,
					Pricing:        pricing,
					BudgetEnforced: true,
					MaxRetries:     0,
				}, func(ctx context.Context) (ProviderChatResponse, error) {
					return ProviderChatResponse{}, tc.err
				})
				if gotErr == nil {
					t.Fatalf("expected error")
				}
				snap := ledger.Snapshot()
				if snap.ReservedUSD != 0 || snap.UncertainUSD != 0 || store.releaseCalls.Load() != 1 || store.uncertCalls.Load() != 0 {
					t.Fatalf("expected Release on pre-send error %s, got snap=%+v release=%d uncert=%d",
						tc.name, snap, store.releaseCalls.Load(), store.uncertCalls.Load())
				}
				if len(snap.Entries) != 1 || snap.Entries[0].Status != "released" || snap.Entries[0].OwnerPID != os.Getpid() {
					t.Fatalf("expected released CostEntry with OwnerPID=%d, got %+v", os.Getpid(), snap.Entries)
				}
				if snap.Entries[0].ReservationID == "res_000001" || !strings.HasPrefix(snap.Entries[0].ReservationID, "res_") {
					t.Fatalf("expected collision-resistant random reservation ID, got %q", snap.Entries[0].ReservationID)
				}
			})
		}
	})

	t.Run("post_dispatch_cancel_marks_uncertain_not_release", func(t *testing.T) {
		store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 2.0})
		ledger := NewCostLedgerWithStore(2.0, store)

		ctx, cancel := context.WithCancel(context.Background())
		_, err := DoWithRetryAndBreaker(ctx, RetryOptions{
			Provider:       "p",
			Model:          "m",
			Ledger:         ledger,
			Bound:          bound,
			Pricing:        pricing,
			BudgetEnforced: true,
			MaxRetries:     2,
		}, func(callCtx context.Context) (ProviderChatResponse, error) {
			cancel()
			return ProviderChatResponse{}, &ProviderError{Provider: "p", Code: "transport_error", Err: context.Canceled}
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		snap := ledger.Snapshot()
		if snap.UncertainUSD != 0.50 || snap.ReservedUSD != 0 || store.uncertCalls.Load() != 1 || store.releaseCalls.Load() != 0 {
			t.Fatalf("post-dispatch cancellation MUST call MarkUncertain (not Release), snap=%+v uncert=%d release=%d",
				snap, store.uncertCalls.Load(), store.releaseCalls.Load())
		}
		if len(snap.Entries) != 1 || snap.Entries[0].Status != "uncertain" {
			t.Fatalf("expected entry status uncertain, got %+v", snap.Entries)
		}
	})

	t.Run("socket_write_and_read_errors_mark_uncertain_not_release", func(t *testing.T) {
		for _, op := range []string{"write", "read"} {
			t.Run("op_"+op, func(t *testing.T) {
				store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 2.0})
				ledger := NewCostLedgerWithStore(2.0, store)
				_, err := DoWithRetryAndBreaker(context.Background(), RetryOptions{
					Provider:       "p",
					Model:          "m",
					Ledger:         ledger,
					Bound:          bound,
					Pricing:        pricing,
					BudgetEnforced: true,
					MaxRetries:     0,
				}, func(ctx context.Context) (ProviderChatResponse, error) {
					return ProviderChatResponse{}, &ProviderError{
						Provider: "p",
						Code:     "transport_error",
						Err:      &net.OpError{Op: op, Net: "tcp", Err: errors.New("broken pipe")},
					}
				})
				if err == nil {
					t.Fatalf("expected error")
				}
				snap := ledger.Snapshot()
				if snap.UncertainUSD != 0.50 || snap.ReservedUSD != 0 || store.uncertCalls.Load() != 1 || store.releaseCalls.Load() != 0 {
					t.Fatalf("socket %s error MUST call MarkUncertain (not Release), snap=%+v uncert=%d release=%d",
						op, snap, store.uncertCalls.Load(), store.releaseCalls.Load())
				}
			})
		}
	})

	t.Run("redirect_blocked_marks_uncertain_not_release_and_no_retry", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{name: "bare_err_redirect_blocked", err: ErrRedirectBlocked},
			{name: "provider_wrapped_redirect_blocked", err: &ProviderError{Provider: "p", Code: "redirect_blocked", Err: ErrRedirectBlocked}},
			{name: "url_wrapped_redirect_blocked", err: &url.Error{Op: "Post", URL: "https://origin.example/v1/chat/completions", Err: ErrRedirectBlocked}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 2.0})
				ledger := NewCostLedgerWithStore(2.0, store)
				var sendCalls atomic.Int32
				_, gotErr := DoWithRetryAndBreaker(context.Background(), RetryOptions{
					Provider:       "p",
					Model:          "m",
					Ledger:         ledger,
					Bound:          bound,
					Pricing:        pricing,
					BudgetEnforced: true,
					MaxRetries:     2,
					BaseDelay:      time.Millisecond,
				}, func(ctx context.Context) (ProviderChatResponse, error) {
					sendCalls.Add(1)
					return ProviderChatResponse{}, tc.err
				})
				if !errors.Is(gotErr, ErrRedirectBlocked) {
					t.Fatalf("expected ErrRedirectBlocked, got %v", gotErr)
				}
				if sendCalls.Load() != 1 {
					t.Fatalf("blocked redirect MUST NOT retry initial POST: got sendCalls=%d, want 1", sendCalls.Load())
				}
				snap := ledger.Snapshot()
				if snap.UncertainUSD != 0.50 || snap.ReservedUSD != 0 || store.uncertCalls.Load() != 1 || store.releaseCalls.Load() != 0 {
					t.Fatalf("blocked redirect (%s) MUST call MarkUncertain (not Release), snap=%+v uncert=%d release=%d",
						tc.name, snap, store.uncertCalls.Load(), store.releaseCalls.Load())
				}
				if len(snap.Entries) != 1 || snap.Entries[0].Status != "uncertain" {
					t.Fatalf("expected entry status uncertain, got %+v", snap.Entries)
				}
			})
		}
	})

	t.Run("budget_store_reserve_error_zero_outbound_calls", func(t *testing.T) {
		store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 2.0})
		store.reserveErr = errors.New("disk full during reserve")
		ledger := NewCostLedgerWithStore(2.0, store)
		var sendCalls atomic.Int32
		_, err := DoWithRetryAndBreaker(context.Background(), RetryOptions{
			Provider:       "p",
			Model:          "m",
			Ledger:         ledger,
			Bound:          bound,
			Pricing:        pricing,
			BudgetEnforced: true,
			MaxRetries:     2,
		}, func(ctx context.Context) (ProviderChatResponse, error) {
			sendCalls.Add(1)
			return ProviderChatResponse{}, nil
		})
		if err == nil || !strings.Contains(err.Error(), "disk full") {
			t.Fatalf("expected store reserve error, got %v", err)
		}
		if sendCalls.Load() != 0 {
			t.Fatalf("expected ZERO outbound sendFn calls when BudgetStore.Reserve fails, got %d", sendCalls.Load())
		}
	})

	t.Run("budget_store_release_error_retains_reservation_conservatively", func(t *testing.T) {
		store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 2.0})
		store.releaseErr = errors.New("io error during release")
		ledger := NewCostLedgerWithStore(2.0, store)
		_, _ = DoWithRetryAndBreaker(context.Background(), RetryOptions{
			Provider:       "p",
			Model:          "m",
			Ledger:         ledger,
			Bound:          bound,
			Pricing:        pricing,
			BudgetEnforced: true,
			MaxRetries:     0,
		}, func(ctx context.Context) (ProviderChatResponse, error) {
			return ProviderChatResponse{}, ErrEgressPolicyDenied
		})
		snap := ledger.Snapshot()
		if snap.ReservedUSD != 0.50 || len(snap.Entries) != 1 || snap.Entries[0].Status != "reserved" {
			t.Fatalf("expected reservation conservatively retained when BudgetStore.Release fails, got %+v", snap)
		}
		// Ensure cached in-memory snapshot also retains reservation even if subsequent Snapshot() fails.
		store.snapshotErr = errors.New("snapshot read error")
		cachedSnap := ledger.Snapshot()
		if cachedSnap.ReservedUSD != 0.50 || cachedSnap.Entries[0].Status != "reserved" {
			t.Fatalf("expected in-memory cached snapshot to retain reservation, got %+v", cachedSnap)
		}
	})

	t.Run("budget_store_settle_error_retains_reservation_and_surfaces_error", func(t *testing.T) {
		store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 2.0})
		store.settleErr = errors.New("io error during settle")
		ledger := NewCostLedgerWithStore(2.0, store)
		_, err := DoWithRetryAndBreaker(context.Background(), RetryOptions{
			Provider:       "p",
			Model:          "m",
			Ledger:         ledger,
			Bound:          bound,
			Pricing:        pricing,
			BudgetEnforced: true,
			MaxRetries:     0,
		}, func(ctx context.Context) (ProviderChatResponse, error) {
			return ProviderChatResponse{
				AssistantText: "ok",
				Usage:         types.TokenUsage{PromptTokens: 100, CompletionTokens: 50, UsageComplete: true},
			}, nil
		})
		if err == nil || !strings.Contains(err.Error(), "io error during settle") {
			t.Fatalf("expected BudgetStore.Settle error surfaced, got %v", err)
		}
		snap := ledger.Snapshot()
		if snap.ReservedUSD != 0.50 || snap.SpentUSD != 0 || len(snap.Entries) != 1 || snap.Entries[0].Status != "reserved" {
			t.Fatalf("expected reservation retained when BudgetStore.Settle fails, got %+v", snap)
		}
	})

	t.Run("budget_usd_effective_ceiling_with_store_when_op_budget_zero", func(t *testing.T) {
		store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 3.50})
		ledgerFromZero := NewCostLedgerWithStore(0, store)
		if got := ledgerFromZero.BudgetUSD(); got != 3.50 {
			t.Fatalf("expected BudgetUSD()=3.50 when opBudget=0 and storeBudget=3.50, got %v", got)
		}
		// Lower positive budget wins when both are positive.
		ledgerLowerOp := NewCostLedgerWithStore(1.25, store)
		if got := ledgerLowerOp.BudgetUSD(); got != 1.25 {
			t.Fatalf("expected lower opBudget=1.25 to govern over storeBudget=3.50, got %v", got)
		}
		ledgerHigherOp := NewCostLedgerWithStore(9.00, store)
		if got := ledgerHigherOp.BudgetUSD(); got != 3.50 {
			t.Fatalf("expected lower storeBudget=3.50 to govern over opBudget=9.00, got %v", got)
		}

		// Verify MultiProviderEngine treats opBudget=0 + stored BudgetUSD>0 as budget-enforced (F-005).
		sb := makeTempWorkspace(t)
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		eng := NewMultiProviderEngine(&config.Config{
			Providers: map[string]config.ProviderConfig{
				"magpie": {Type: config.ProviderTypeMagpie, BaseURL: srv.URL + "/v1", APIKey: "k"},
			},
		}, nil)
		_, runErr := eng.RunRound(context.Background(), RoundRequest{
			AuditID:      "aud_stored_budget",
			AuditType:    types.AuditCodeDelivery,
			Target:       types.ModelConfig{Alias: "unpriced", Provider: "magpie", Model: "unpriced-model"},
			Sandbox:      sb,
			SystemPrompt: "sys",
			UserPrompt:   "user",
			Round:        1,
			MaxTurns:     2,
			CostLedger:   ledgerFromZero,
		}, nil)
		if !errors.Is(runErr, ErrUnknownModelPricing) || hits.Load() != 0 {
			t.Fatalf("expected ErrUnknownModelPricing when store has BudgetUSD>0 even with opBudget=0, err=%v hits=%d", runErr, hits.Load())
		}
	})

	t.Run("budget_store_settle_bound_violation_and_concurrent_unique_ids", func(t *testing.T) {
		store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 5.00})
		ledger := NewCostLedgerWithStore(0, store)

		var wg sync.WaitGroup
		ids := make([]string, 32)
		for i := 0; i < 32; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				resID, rerr := ledger.Reserve("aud", "att", "rev", "oai", "gpt-5", "turn", BillableUpperBound{MaxCostUSD: 0.01, Pricing: pricing})
				if rerr != nil {
					t.Errorf("concurrent reserve %d failed: %v", idx, rerr)
					return
				}
				ids[idx] = resID
			}(i)
		}
		wg.Wait()

		seen := map[string]bool{}
		for _, id := range ids {
			if !strings.HasPrefix(id, "res_") || seen[id] {
				t.Fatalf("expected unique collision-resistant res_* ID, got %q (seen=%v)", id, seen[id])
			}
			seen[id] = true
		}

		// Settle one entry with cost exceeding reserved 0.01 -> ErrProviderBillingBoundViolated
		serr := ledger.Settle(ids[0], types.TokenUsage{PromptTokens: 100000, CompletionTokens: 10000, UsageComplete: true}, pricing)
		if !errors.Is(serr, ErrProviderBillingBoundViolated) {
			t.Fatalf("expected ErrProviderBillingBoundViolated, got %v", serr)
		}
		snap := ledger.Snapshot()
		if !snap.BoundViolated {
			t.Fatalf("expected BoundViolated=true on snapshot after violation")
		}
		if _, rerr := ledger.Reserve("aud", "att", "rev", "oai", "gpt-5", "turn2", BillableUpperBound{MaxCostUSD: 0.01}); !errors.Is(rerr, ErrProviderBillingBoundViolated) {
			t.Fatalf("expected subsequent Reserve to fail closed with ErrProviderBillingBoundViolated, got %v", rerr)
		}
	})
}

func TestHTTPErrorStatusesMarkUncertainAndReduceHeadroom(t *testing.T) {
	pricing := types.ModelPricing{InputPer1M: 10.0, OutputPer1M: 20.0}
	bound := BillableUpperBound{
		MaxInputTokens:  1000,
		MaxOutputTokens: 500,
		MaxCostUSD:      0.50,
		Pricing:         pricing,
	}

	t.Run("http_errors_mark_uncertain_not_release", func(t *testing.T) {
		statuses := []int{
			http.StatusBadGateway,          // 502
			http.StatusGatewayTimeout,      // 504
			http.StatusRequestTimeout,      // 408
			499,                            // nginx / proxy client closed request
			http.StatusInternalServerError, // 500
			http.StatusServiceUnavailable,  // 503
			http.StatusBadRequest,          // 400
		}
		for _, code := range statuses {
			t.Run(fmt.Sprintf("status_%d", code), func(t *testing.T) {
				store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 2.0})
				ledger := NewCostLedgerWithStore(2.0, store)
				_, err := DoWithRetryAndBreaker(context.Background(), RetryOptions{
					Provider:       "p",
					Model:          "m",
					Ledger:         ledger,
					Bound:          bound,
					Pricing:        pricing,
					BudgetEnforced: true,
					MaxRetries:     0,
				}, func(ctx context.Context) (ProviderChatResponse, error) {
					return ProviderChatResponse{}, &ProviderError{
						Provider:   "p",
						Code:       fmt.Sprintf("http_%d", code),
						HTTPStatus: code,
					}
				})
				if err == nil {
					t.Fatalf("expected HTTP %d error", code)
				}
				snap := ledger.Snapshot()
				if snap.UncertainUSD != 0.50 || snap.ReservedUSD != 0 || store.uncertCalls.Load() != 1 || store.releaseCalls.Load() != 0 {
					t.Fatalf("HTTP %d MUST call MarkUncertain (not Release), snap=%+v uncert=%d release=%d",
						code, snap, store.uncertCalls.Load(), store.releaseCalls.Load())
				}
				if len(snap.Entries) != 1 || snap.Entries[0].Status != "uncertain" {
					t.Fatalf("expected entry status uncertain for HTTP %d, got %+v", code, snap.Entries)
				}
			})
		}

		// read_error carrying HTTPStatus >= 400 must also mark uncertain, not release.
		store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 2.0})
		ledger := NewCostLedgerWithStore(2.0, store)
		_, _ = DoWithRetryAndBreaker(context.Background(), RetryOptions{
			Provider:       "p",
			Model:          "m",
			Ledger:         ledger,
			Bound:          bound,
			Pricing:        pricing,
			BudgetEnforced: true,
			MaxRetries:     0,
		}, func(ctx context.Context) (ProviderChatResponse, error) {
			return ProviderChatResponse{}, &ProviderError{
				Provider:   "p",
				Code:       "read_error",
				HTTPStatus: http.StatusBadGateway,
				Err:        io.ErrUnexpectedEOF,
			}
		})
		if snap := ledger.Snapshot(); snap.UncertainUSD != 0.50 || store.uncertCalls.Load() != 1 || store.releaseCalls.Load() != 0 {
			t.Fatalf("read_error with HTTP 502 MUST call MarkUncertain (not Release), got snap=%+v uncert=%d release=%d",
				snap, store.uncertCalls.Load(), store.releaseCalls.Load())
		}
	})

	for _, statusCode := range []int{http.StatusBadGateway, http.StatusGatewayTimeout} {
		t.Run(fmt.Sprintf("gateway_%d_reduces_retry_headroom", statusCode), func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.WriteHeader(statusCode)
				_, _ = w.Write([]byte(`{"error":"gateway error"}`))
			}))
			defer srv.Close()

			adapter := NewOpenAICompatProvider("oai_gw", config.ProviderConfig{
				Type:    config.ProviderTypeOpenAICompat,
				BaseURL: srv.URL + "/v1",
				APIKey:  "k",
			})
			req := ProviderChatRequest{
				Model:          types.ModelConfig{Model: "gpt-5", APIFormat: config.APIFormatOpenAIChat},
				Dialect:        config.APIFormatOpenAIChat,
				Messages:       []CanonicalMessage{{Role: "user", Content: "check"}},
				BudgetEnforced: true,
				Pricing:        &pricing,
			}
			estBound, err := adapter.EstimateMaxBillableUnits(req)
			if err != nil {
				t.Fatalf("EstimateMaxBillableUnits: %v", err)
			}

			// Budget fits 1 reservation, NOT 2 once attempt 0 retains UncertainUSD.
			tightBudget := estBound.MaxCostUSD * 1.5
			store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: tightBudget})
			ledger := NewCostLedgerWithStore(tightBudget, store)

			_, retryErr := DoWithRetryAndBreaker(context.Background(), RetryOptions{
				Provider:       "oai_gw",
				Model:          "gpt-5",
				Ledger:         ledger,
				Bound:          estBound,
				Pricing:        pricing,
				BudgetEnforced: true,
				MaxRetries:     2,
				BaseDelay:      2 * time.Millisecond,
			}, func(callCtx context.Context) (ProviderChatResponse, error) {
				return adapter.Chat(callCtx, req)
			})
			if !errors.Is(retryErr, ErrCostBudgetExceeded) {
				t.Fatalf("expected ErrCostBudgetExceeded on retry after HTTP %d reduced headroom, got %v", statusCode, retryErr)
			}
			if hits.Load() != 1 {
				t.Fatalf("expected exactly 1 HTTP hit (retry attempt 1 blocked pre-send), got %d", hits.Load())
			}
			snap := ledger.Snapshot()
			if math.Abs(snap.UncertainUSD-estBound.MaxCostUSD) > 1e-12 || snap.ReservedUSD != 0 {
				t.Fatalf("expected UncertainUSD=%v and ReservedUSD=0, got %+v", estBound.MaxCostUSD, snap)
			}
		})

		t.Run(fmt.Sprintf("gateway_%d_reduces_failover_headroom", statusCode), func(t *testing.T) {
			sb := makeTempWorkspace(t)
			var primaryHits atomic.Int32
			srvPrimary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				primaryHits.Add(1)
				w.WriteHeader(statusCode)
				_, _ = w.Write([]byte(`{"error":"gateway timeout"}`))
			}))
			defer srvPrimary.Close()

			var fallbackHits atomic.Int32
			srvFallback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fallbackHits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role":    "assistant",
						"content": `{"verdict":"PASS","derived_invariants":[],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
					}}},
					"usage": map[string]any{"prompt_tokens": 10, "completion_tokens": 5},
				})
			}))
			defer srvFallback.Close()

			cfg := &config.Config{
				Providers: map[string]config.ProviderConfig{
					"primary": {
						Type:    config.ProviderTypeOpenAICompat,
						BaseURL: srvPrimary.URL + "/v1",
						APIKey:  "k1",
						Pricing: map[string]types.ModelPricing{"gpt-5": pricing},
					},
					"fallback": {
						Type:    config.ProviderTypeOpenAICompat,
						BaseURL: srvFallback.URL + "/v1",
						APIKey:  "k2",
						Pricing: map[string]types.ModelPricing{"gpt-5-bak": pricing},
					},
				},
			}
			eng := NewMultiProviderEngine(cfg, nil)
			eng.maxHTTPRetries = 0

			pAdapter, _ := eng.Providers().GetProvider("primary")
			fbAdapter, _ := eng.Providers().GetProvider("fallback")
			bPrimary, err := pAdapter.EstimateMaxBillableUnits(ProviderChatRequest{
				Model:          types.ModelConfig{Alias: "p", Provider: "primary", Model: "gpt-5"},
				Dialect:        config.APIFormatOpenAIChat,
				SystemPrompt:   "sys",
				Messages:       []CanonicalMessage{{Role: "user", Content: "user", CacheHint: true}},
				Tools:          reviewerTools(false),
				BudgetEnforced: true,
				Pricing:        &pricing,
			})
			if err != nil {
				t.Fatalf("estimate primary: %v", err)
			}
			bFallback, err := fbAdapter.EstimateMaxBillableUnits(ProviderChatRequest{
				Model:          types.ModelConfig{Alias: "fb", Provider: "fallback", Model: "gpt-5-bak"},
				Dialect:        config.APIFormatOpenAIChat,
				SystemPrompt:   "sys",
				Messages:       []CanonicalMessage{{Role: "user", Content: "user", CacheHint: true}},
				Tools:          reviewerTools(false),
				BudgetEnforced: true,
				Pricing:        &pricing,
			})
			if err != nil {
				t.Fatalf("estimate fallback: %v", err)
			}

			// Budget covers primary OR fallback alone, NOT primary's UncertainUSD + fallback!
			tightFailoverBudget := bPrimary.MaxCostUSD + bFallback.MaxCostUSD*0.5
			store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: tightFailoverBudget})
			ledger := NewCostLedgerWithStore(tightFailoverBudget, store)

			_, fbErr := eng.RunRound(context.Background(), RoundRequest{
				AuditID:         fmt.Sprintf("aud_f006_fb_%d", statusCode),
				AuditType:       types.AuditCodeDelivery,
				Target:          types.ModelConfig{Alias: "p", Provider: "primary", Model: "gpt-5"},
				FallbackTargets: []types.ModelConfig{{Alias: "fb", Provider: "fallback", Model: "gpt-5-bak"}},
				AllowFailover:   true,
				Sandbox:         sb,
				SystemPrompt:    "sys",
				UserPrompt:      "user",
				Round:           1,
				MaxTurns:        2,
				CostLedger:      ledger,
			}, nil)
			if !errors.Is(fbErr, ErrCostBudgetExceeded) {
				t.Fatalf("expected ErrCostBudgetExceeded blocking failover after HTTP %d, got %v", statusCode, fbErr)
			}
			if primaryHits.Load() != 1 || fallbackHits.Load() != 0 {
				t.Fatalf("expected primaryHits=1 and fallbackHits=0, got primary=%d fallback=%d",
					primaryHits.Load(), fallbackHits.Load())
			}
			snap := ledger.Snapshot()
			if math.Abs(snap.UncertainUSD-bPrimary.MaxCostUSD) > 1e-12 || snap.ReservedUSD != 0 {
				t.Fatalf("expected UncertainUSD=%v after primary HTTP %d, got %+v", bPrimary.MaxCostUSD, statusCode, snap)
			}
		})
	}
}

func TestAllFiveAdaptersSetBoundUnenforcedFromBudgetEnforced(t *testing.T) {
	pricing := &types.ModelPricing{InputPer1M: 1.0, OutputPer1M: 2.0}
	adapters := []struct {
		name    string
		adapter ProviderAdapter
		model   types.ModelConfig
		pricing *types.ModelPricing
	}{
		{
			name: "magpie",
			adapter: NewMagpieProvider("mag", config.ProviderConfig{
				Type:                      config.ProviderTypeMagpie,
				BaseURL:                   "http://127.0.0.1:1/v1",
				BillingOverheadMultiplier: 1.1,
			}),
			model:   types.ModelConfig{Model: "m", APIFormat: config.APIFormatOpenAIChat},
			pricing: pricing,
		},
		{
			name: "openai_compat",
			adapter: NewOpenAICompatProvider("oai", config.ProviderConfig{
				Type:    config.ProviderTypeOpenAICompat,
				BaseURL: "http://127.0.0.1:1/v1",
			}),
			model:   types.ModelConfig{Model: "gpt-5", APIFormat: config.APIFormatOpenAIChat},
			pricing: pricing,
		},
		{
			name: "anthropic",
			adapter: NewAnthropicProvider("ant", config.ProviderConfig{
				Type:    config.ProviderTypeAnthropic,
				BaseURL: "http://127.0.0.1:1",
			}),
			model:   types.ModelConfig{Model: "claude-opus-4-6"},
			pricing: pricing,
		},
		{
			name: "google_gemini",
			adapter: NewGeminiProvider("gem", config.ProviderConfig{
				Type:    config.ProviderTypeGoogleGemini,
				BaseURL: "http://127.0.0.1:1",
			}),
			model:   types.ModelConfig{Model: "gemini-2.5-pro"},
			pricing: pricing,
		},
		{
			name: "ollama",
			adapter: NewOllamaProvider("oll", config.ProviderConfig{
				Type:    config.ProviderTypeOllama,
				BaseURL: "http://127.0.0.1:1",
			}),
			model:   types.ModelConfig{Model: "qwen2.5"},
			pricing: nil,
		},
	}

	for _, tc := range adapters {
		t.Run(tc.name, func(t *testing.T) {
			bUnenf, err := tc.adapter.EstimateMaxBillableUnits(ProviderChatRequest{
				Model:          tc.model,
				Messages:       []CanonicalMessage{{Role: "user", Content: "hi"}},
				BudgetEnforced: false,
				Pricing:        tc.pricing,
			})
			if err != nil {
				t.Fatalf("EstimateMaxBillableUnits(BudgetEnforced=false): %v", err)
			}
			if !bUnenf.BoundUnenforced {
				t.Fatalf("%s: expected BoundUnenforced=true when BudgetEnforced=false", tc.name)
			}

			bEnf, err := tc.adapter.EstimateMaxBillableUnits(ProviderChatRequest{
				Model:          tc.model,
				Messages:       []CanonicalMessage{{Role: "user", Content: "hi"}},
				BudgetEnforced: true,
				Pricing:        tc.pricing,
			})
			if err != nil {
				t.Fatalf("EstimateMaxBillableUnits(BudgetEnforced=true): %v", err)
			}
			if bEnf.BoundUnenforced {
				t.Fatalf("%s: expected BoundUnenforced=false when BudgetEnforced=true", tc.name)
			}
		})
	}
}

func TestInMemoryLedgerAndNilReestimatorFailClosedOnCeilingActivation(t *testing.T) {
	inMem := NewCostLedger(1.0, nil)
	if _, err := inMem.Reserve("aud", "att", "rev", "oai", "gpt-5", "t1", BillableUpperBound{
		MaxCostUSD:      0,
		BoundUnenforced: true,
	}); !errors.Is(err, ErrBudgetCeilingActivated) {
		t.Fatalf("expected ErrBudgetCeilingActivated on in-memory CostLedger with BoundUnenforced=true, got %v", err)
	}

	now := time.Now()
	cb := NewCircuitBreaker(1, time.Second, func() time.Time { return now })
	cb.RecordFailure()
	now = now.Add(2 * time.Second)
	if cb.State() != CircuitHalfOpen {
		t.Fatalf("expected HALF_OPEN breaker, got %s", cb.State())
	}

	var sendHits atomic.Int32
	_, err := DoWithRetryAndBreaker(context.Background(), RetryOptions{
		Provider:            "oai",
		Model:               "gpt-5",
		Breaker:             cb,
		Ledger:              inMem,
		Bound:               BillableUpperBound{MaxCostUSD: 0, BoundUnenforced: true},
		ReestimateOnCeiling: nil,
		MaxRetries:          2,
	}, func(ctx context.Context) (ProviderChatResponse, error) {
		sendHits.Add(1)
		return ProviderChatResponse{}, nil
	})
	if !errors.Is(err, ErrBudgetCeilingActivated) {
		t.Fatalf("expected ErrBudgetCeilingActivated when ReestimateOnCeiling==nil, got %v", err)
	}
	if sendHits.Load() != 0 {
		t.Fatalf("expected ZERO outbound sendFn calls, got %d", sendHits.Load())
	}
	if IsFailoverEligible(err) {
		t.Fatalf("ErrBudgetCeilingActivated must NOT be failover-eligible")
	}
	// Breaker probe must have been cancelled cleanly so a subsequent Allow() does not see a stuck halfOpenInFlight.
	if err := cb.Allow(); err != nil {
		t.Fatalf("expected HALF_OPEN probe cancelled after ErrBudgetCeilingActivated, got %v", err)
	}
}

func TestMidFlightCeilingActivationAttempt0ReestimatesFailClosedAndEnforces(t *testing.T) {
	sb := makeTempWorkspace(t)
	pricing := types.ModelPricing{InputPer1M: 2.0, OutputPer1M: 4.0}
	passJSON := `{"verdict":"PASS","derived_invariants":[],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`

	t.Run("unpriced_model_fails_closed_zero_http", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 0})
		store.beforeReserve = func(call int32, snap *types.CostLedgerSnapshot) {
			if call == 1 {
				snap.BudgetUSD = 1.00
			}
		}
		eng := NewMultiProviderEngine(&config.Config{
			Providers: map[string]config.ProviderConfig{
				"oai": {Type: config.ProviderTypeOpenAICompat, BaseURL: srv.URL + "/v1", APIKey: "k"},
			},
		}, nil)
		_, err := eng.RunRound(context.Background(), RoundRequest{
			AuditID:      "aud_f005_noprice",
			AuditType:    types.AuditCodeDelivery,
			Target:       types.ModelConfig{Alias: "unpriced", Provider: "oai", Model: "gpt-5"},
			Sandbox:      sb,
			SystemPrompt: "sys",
			UserPrompt:   "user",
			Round:        1,
			MaxTurns:     2,
			CostLedger:   NewCostLedgerWithStore(0, store),
		}, nil)
		if !errors.Is(err, ErrUnknownModelPricing) || hits.Load() != 0 {
			t.Fatalf("expected ErrUnknownModelPricing and 0 HTTP hits, got err=%v hits=%d", err, hits.Load())
		}
	})

	t.Run("unbounded_magpie_fails_closed_zero_http", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 0})
		store.beforeReserve = func(call int32, snap *types.CostLedgerSnapshot) {
			if call == 1 {
				snap.BudgetUSD = 1.00
			}
		}
		eng := NewMultiProviderEngine(&config.Config{
			Providers: map[string]config.ProviderConfig{
				"magpie": {
					Type:    config.ProviderTypeMagpie,
					BaseURL: srv.URL + "/v1",
					APIKey:  "k",
					Pricing: map[string]types.ModelPricing{"m": pricing},
				},
			},
		}, nil)
		_, err := eng.RunRound(context.Background(), RoundRequest{
			AuditID:      "aud_f005_unbounded",
			AuditType:    types.AuditCodeDelivery,
			Target:       types.ModelConfig{Alias: "m", Provider: "magpie", Model: "m"},
			Sandbox:      sb,
			SystemPrompt: "sys",
			UserPrompt:   "user",
			Round:        1,
			MaxTurns:     2,
			CostLedger:   NewCostLedgerWithStore(0, store),
		}, nil)
		if !errors.Is(err, ErrUnboundedGatewayBilling) || hits.Load() != 0 {
			t.Fatalf("expected ErrUnboundedGatewayBilling and 0 HTTP hits, got err=%v hits=%d", err, hits.Load())
		}
	})

	t.Run("valid_pricing_over_new_ceiling_fails_closed_zero_http", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 0})
		store.beforeReserve = func(call int32, snap *types.CostLedgerSnapshot) {
			if call == 1 {
				snap.BudgetUSD = 0.0001
			}
		}
		eng := NewMultiProviderEngine(&config.Config{
			Providers: map[string]config.ProviderConfig{
				"magpie": {
					Type:                      config.ProviderTypeMagpie,
					BaseURL:                   srv.URL + "/v1",
					APIKey:                    "k",
					BillingOverheadMultiplier: 1.2,
					Pricing:                   map[string]types.ModelPricing{"m": pricing},
				},
			},
		}, nil)
		_, err := eng.RunRound(context.Background(), RoundRequest{
			AuditID:      "aud_f005_over",
			AuditType:    types.AuditCodeDelivery,
			Target:       types.ModelConfig{Alias: "m", Provider: "magpie", Model: "m"},
			Sandbox:      sb,
			SystemPrompt: "sys",
			UserPrompt:   "user",
			Round:        1,
			MaxTurns:     2,
			CostLedger:   NewCostLedgerWithStore(0, store),
		}, nil)
		if !errors.Is(err, ErrCostBudgetExceeded) || hits.Load() != 0 {
			t.Fatalf("expected ErrCostBudgetExceeded and 0 HTTP hits, got err=%v hits=%d", err, hits.Load())
		}
		if store.reserveCalls.Load() != 2 {
			t.Fatalf("expected 2 Reserve calls (unenforced -> ErrBudgetCeilingActivated -> enforced -> ErrCostBudgetExceeded), got %d",
				store.reserveCalls.Load())
		}
	})

	t.Run("valid_pricing_within_new_ceiling_succeeds_sends_max_tokens_and_settles", func(t *testing.T) {
		var sawMaxTokens atomic.Bool
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			body, _ := io.ReadAll(r.Body)
			var payload map[string]any
			if json.Unmarshal(body, &payload) == nil && payload["max_tokens"] != nil {
				sawMaxTokens.Store(true)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": passJSON,
				}}},
				"usage": map[string]any{"prompt_tokens": 50, "completion_tokens": 20},
			})
		}))
		defer srv.Close()

		store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 0})
		store.beforeReserve = func(call int32, snap *types.CostLedgerSnapshot) {
			if call == 1 {
				snap.BudgetUSD = 5.00
			}
		}
		ledger := NewCostLedgerWithStore(0, store)
		eng := NewMultiProviderEngine(&config.Config{
			Providers: map[string]config.ProviderConfig{
				"magpie": {
					Type:                      config.ProviderTypeMagpie,
					BaseURL:                   srv.URL + "/v1",
					APIKey:                    "k",
					BillingOverheadMultiplier: 1.2,
					Pricing:                   map[string]types.ModelPricing{"m": pricing},
				},
			},
		}, nil)
		_, err := eng.RunRound(context.Background(), RoundRequest{
			AuditID:      "aud_f005_ok",
			AuditType:    types.AuditCodeDelivery,
			Target:       types.ModelConfig{Alias: "m", Provider: "magpie", Model: "m"},
			Sandbox:      sb,
			SystemPrompt: "sys",
			UserPrompt:   "user",
			Round:        1,
			MaxTurns:     2,
			CostLedger:   ledger,
		}, nil)
		if err != nil {
			t.Fatalf("expected RunRound to succeed under newly activated ceiling, got %v", err)
		}
		if hits.Load() != 1 || !sawMaxTokens.Load() {
			t.Fatalf("expected 1 HTTP hit with max_tokens enforced on wire, hits=%d sawMaxTokens=%v", hits.Load(), sawMaxTokens.Load())
		}
		snap := ledger.Snapshot()
		if snap.BudgetUSD != 5.00 || snap.SpentUSD <= 0 || snap.ReservedUSD != 0 || snap.UncertainUSD != 0 || snap.BoundViolated {
			t.Fatalf("unexpected settled snapshot after mid-flight ceiling activation: %+v", snap)
		}
	})

	t.Run("incomplete_usage_after_mid_flight_ceiling_marks_uncertain", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": passJSON,
				}}},
			})
		}))
		defer srv.Close()

		store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 0})
		store.beforeReserve = func(call int32, snap *types.CostLedgerSnapshot) {
			if call == 1 {
				snap.BudgetUSD = 5.00
			}
		}
		ledger := NewCostLedgerWithStore(0, store)
		eng := NewMultiProviderEngine(&config.Config{
			Providers: map[string]config.ProviderConfig{
				"oai": {
					Type:    config.ProviderTypeOpenAICompat,
					BaseURL: srv.URL + "/v1",
					APIKey:  "k",
					Pricing: map[string]types.ModelPricing{"gpt-5": pricing},
				},
			},
		}, nil)
		_, err := eng.RunRound(context.Background(), RoundRequest{
			AuditID:      "aud_f005_incomplete_usage",
			AuditType:    types.AuditCodeDelivery,
			Target:       types.ModelConfig{Alias: "oai", Provider: "oai", Model: "gpt-5"},
			Sandbox:      sb,
			SystemPrompt: "sys",
			UserPrompt:   "user",
			Round:        1,
			MaxTurns:     2,
			CostLedger:   ledger,
		}, nil)
		if err != nil {
			t.Fatalf("RunRound failed: %v", err)
		}
		snap := ledger.Snapshot()
		if snap.UncertainUSD <= 0 || snap.SpentUSD != 0 || snap.ReservedUSD != 0 {
			t.Fatalf("expected incomplete usage under newly activated ceiling to mark UncertainUSD>0, got %+v", snap)
		}
	})
}

func TestTurnLevelBudgetRecheckEnforcesCeilingOnTurn2(t *testing.T) {
	sb := makeTempWorkspace(t)
	pricing := types.ModelPricing{InputPer1M: 2.0, OutputPer1M: 4.0}
	passJSON := `{"verdict":"PASS","derived_invariants":[],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`

	t.Run("turn2_recheck_rejects_unpriced_model_zero_http", func(t *testing.T) {
		store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 0})
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := hits.Add(1)
			if n == 1 {
				store.SetBudgetUSD(2.00)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{map[string]any{
						"id":       "tc_1",
						"type":     "function",
						"function": map[string]any{"name": "list_dir", "arguments": `{}`},
					}},
				}}},
			})
		}))
		defer srv.Close()

		eng := NewMultiProviderEngine(&config.Config{
			Providers: map[string]config.ProviderConfig{
				"oai": {Type: config.ProviderTypeOpenAICompat, BaseURL: srv.URL + "/v1", APIKey: "k"},
			},
		}, nil)
		_, err := eng.RunRound(context.Background(), RoundRequest{
			AuditID:      "aud_turn2_unpriced",
			AuditType:    types.AuditCodeDelivery,
			Target:       types.ModelConfig{Alias: "oai", Provider: "oai", Model: "gpt-5"},
			Sandbox:      sb,
			SystemPrompt: "sys",
			UserPrompt:   "user",
			Round:        1,
			MaxTurns:     3,
			CostLedger:   NewCostLedgerWithStore(0, store),
		}, nil)
		if !errors.Is(err, ErrUnknownModelPricing) || hits.Load() != 1 {
			t.Fatalf("expected Turn 2 recheck to fail closed with ErrUnknownModelPricing and 0 Turn-2 HTTP hits, got err=%v hits=%d",
				err, hits.Load())
		}
	})

	t.Run("turn2_recheck_succeeds_and_enforces_max_tokens", func(t *testing.T) {
		store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 0})
		var hits atomic.Int32
		var turn1SawMaxTokens, turn2SawMaxTokens atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := hits.Add(1)
			body, _ := io.ReadAll(r.Body)
			var payload map[string]any
			_ = json.Unmarshal(body, &payload)
			hasMax := payload["max_tokens"] != nil
			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				turn1SawMaxTokens.Store(hasMax)
				store.SetBudgetUSD(5.00)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role": "assistant",
						"tool_calls": []any{map[string]any{
							"id":       "tc_1",
							"type":     "function",
							"function": map[string]any{"name": "list_dir", "arguments": `{}`},
						}},
					}}},
					"usage": map[string]any{"prompt_tokens": 30, "completion_tokens": 10},
				})
				return
			}
			turn2SawMaxTokens.Store(hasMax)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": passJSON,
				}}},
				"usage": map[string]any{"prompt_tokens": 60, "completion_tokens": 20},
			})
		}))
		defer srv.Close()

		ledger := NewCostLedgerWithStore(0, store)
		eng := NewMultiProviderEngine(&config.Config{
			Providers: map[string]config.ProviderConfig{
				"oai": {
					Type:    config.ProviderTypeOpenAICompat,
					BaseURL: srv.URL + "/v1",
					APIKey:  "k",
					Pricing: map[string]types.ModelPricing{"gpt-5": pricing},
				},
			},
		}, nil)
		_, err := eng.RunRound(context.Background(), RoundRequest{
			AuditID:      "aud_turn2_enforced",
			AuditType:    types.AuditCodeDelivery,
			Target:       types.ModelConfig{Alias: "oai", Provider: "oai", Model: "gpt-5"},
			Sandbox:      sb,
			SystemPrompt: "sys",
			UserPrompt:   "user",
			Round:        1,
			MaxTurns:     3,
			CostLedger:   ledger,
		}, nil)
		if err != nil {
			t.Fatalf("expected Turn 2 under sufficient ceiling to succeed, got %v", err)
		}
		if hits.Load() != 2 || turn1SawMaxTokens.Load() || !turn2SawMaxTokens.Load() {
			t.Fatalf("expected Turn 1 unenforced and Turn 2 enforced max_tokens, hits=%d t1=%v t2=%v",
				hits.Load(), turn1SawMaxTokens.Load(), turn2SawMaxTokens.Load())
		}
	})
}

func TestCeilingActivationBetweenRetryAttempt0AndAttempt1(t *testing.T) {
	sb := makeTempWorkspace(t)
	pricing := types.ModelPricing{InputPer1M: 5.0, OutputPer1M: 10.0}
	passJSON := `{"verdict":"PASS","derived_invariants":[],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`

	t.Run("accounts_uncertain_502_and_blocks_tight_retry_attempt_1", func(t *testing.T) {
		var hits atomic.Int32
		store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 0})
		var srv *httptest.Server

		oaiAdapter := NewOpenAICompatProvider("oai_tmp", config.ProviderConfig{
			Type:    config.ProviderTypeOpenAICompat,
			BaseURL: "http://127.0.0.1:1/v1",
		})
		b0, err := oaiAdapter.EstimateMaxBillableUnits(ProviderChatRequest{
			Model:          types.ModelConfig{Alias: "oai", Provider: "oai", Model: "gpt-5"},
			Dialect:        config.APIFormatOpenAIChat,
			SystemPrompt:   "sys",
			Messages:       []CanonicalMessage{{Role: "user", Content: "user", CacheHint: true}},
			Tools:          reviewerTools(false),
			BudgetEnforced: false,
			Pricing:        &pricing,
		})
		if err != nil || b0.MaxCostUSD <= 0 {
			t.Fatalf("EstimateMaxBillableUnits: bound=%+v err=%v", b0, err)
		}
		// Tight ceiling activated after attempt 0's 502: enough for 1 reservation, NOT UncertainUSD + retry!
		tightCeiling := b0.MaxCostUSD * 1.5

		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			store.SetBudgetUSD(tightCeiling)
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"error":"upstream 502"}`))
		}))
		defer srv.Close()

		ledger := NewCostLedgerWithStore(0, store)
		eng := NewMultiProviderEngine(&config.Config{
			Providers: map[string]config.ProviderConfig{
				"oai": {
					Type:    config.ProviderTypeOpenAICompat,
					BaseURL: srv.URL + "/v1",
					APIKey:  "k",
					Pricing: map[string]types.ModelPricing{"gpt-5": pricing},
				},
			},
		}, nil)
		eng.maxHTTPRetries = 1
		eng.retryBackoffBase = 2 * time.Millisecond

		_, runErr := eng.RunRound(context.Background(), RoundRequest{
			AuditID:      "aud_retry_ceiling_tight",
			AuditType:    types.AuditCodeDelivery,
			Target:       types.ModelConfig{Alias: "oai", Provider: "oai", Model: "gpt-5"},
			Sandbox:      sb,
			SystemPrompt: "sys",
			UserPrompt:   "user",
			Round:        1,
			MaxTurns:     2,
			CostLedger:   ledger,
		}, nil)
		if !errors.Is(runErr, ErrCostBudgetExceeded) {
			t.Fatalf("expected ErrCostBudgetExceeded when retry attempt 1 accounts for uncertain 502 against new ceiling, got %v", runErr)
		}
		if hits.Load() != 1 {
			t.Fatalf("expected ZERO HTTP requests on retry attempt 1 after ceiling exceeded, got total hits=%d", hits.Load())
		}
		snap := ledger.Snapshot()
		if math.Abs(snap.UncertainUSD-b0.MaxCostUSD) > 1e-12 || snap.ReservedUSD != 0 || snap.BudgetUSD != tightCeiling {
			t.Fatalf("expected UncertainUSD=%v preserved under ceiling=%v, got %+v", b0.MaxCostUSD, tightCeiling, snap)
		}
	})

	t.Run("sufficient_ceiling_reestimates_sends_max_tokens_and_preserves_502_uncertain", func(t *testing.T) {
		var hits atomic.Int32
		var attempt0SawMaxTokens, attempt1SawMaxTokens atomic.Bool
		store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 0})

		oaiAdapter := NewOpenAICompatProvider("oai_tmp", config.ProviderConfig{
			Type:    config.ProviderTypeOpenAICompat,
			BaseURL: "http://127.0.0.1:1/v1",
		})
		b0, err := oaiAdapter.EstimateMaxBillableUnits(ProviderChatRequest{
			Model:          types.ModelConfig{Alias: "oai", Provider: "oai", Model: "gpt-5"},
			Dialect:        config.APIFormatOpenAIChat,
			SystemPrompt:   "sys",
			Messages:       []CanonicalMessage{{Role: "user", Content: "user", CacheHint: true}},
			Tools:          reviewerTools(false),
			BudgetEnforced: false,
			Pricing:        &pricing,
		})
		if err != nil {
			t.Fatalf("EstimateMaxBillableUnits: %v", err)
		}
		sufficientCeiling := b0.MaxCostUSD * 4.0

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := hits.Add(1)
			body, _ := io.ReadAll(r.Body)
			var payload map[string]any
			_ = json.Unmarshal(body, &payload)
			hasMax := payload["max_tokens"] != nil
			if n == 1 {
				attempt0SawMaxTokens.Store(hasMax)
				store.SetBudgetUSD(sufficientCeiling)
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte(`{"error":"transient 502"}`))
				return
			}
			attempt1SawMaxTokens.Store(hasMax)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": passJSON,
				}}},
				"usage": map[string]any{"prompt_tokens": 50, "completion_tokens": 25},
			})
		}))
		defer srv.Close()

		ledger := NewCostLedgerWithStore(0, store)
		eng := NewMultiProviderEngine(&config.Config{
			Providers: map[string]config.ProviderConfig{
				"oai": {
					Type:    config.ProviderTypeOpenAICompat,
					BaseURL: srv.URL + "/v1",
					APIKey:  "k",
					Pricing: map[string]types.ModelPricing{"gpt-5": pricing},
				},
			},
		}, nil)
		eng.maxHTTPRetries = 1
		eng.retryBackoffBase = 2 * time.Millisecond

		_, runErr := eng.RunRound(context.Background(), RoundRequest{
			AuditID:      "aud_retry_ceiling_ok",
			AuditType:    types.AuditCodeDelivery,
			Target:       types.ModelConfig{Alias: "oai", Provider: "oai", Model: "gpt-5"},
			Sandbox:      sb,
			SystemPrompt: "sys",
			UserPrompt:   "user",
			Round:        1,
			MaxTurns:     2,
			CostLedger:   ledger,
		}, nil)
		if runErr != nil {
			t.Fatalf("expected retry attempt 1 to succeed under sufficient ceiling, got %v", runErr)
		}
		if hits.Load() != 2 || attempt0SawMaxTokens.Load() || !attempt1SawMaxTokens.Load() {
			t.Fatalf("expected attempt 0 unenforced and attempt 1 enforced max_tokens, hits=%d a0=%v a1=%v",
				hits.Load(), attempt0SawMaxTokens.Load(), attempt1SawMaxTokens.Load())
		}
		snap := ledger.Snapshot()
		if math.Abs(snap.UncertainUSD-b0.MaxCostUSD) > 1e-12 || snap.SpentUSD <= 0 || snap.ReservedUSD != 0 {
			t.Fatalf("expected UncertainUSD=%v from attempt 0 502 and SpentUSD>0 from attempt 1, got %+v",
				b0.MaxCostUSD, snap)
		}
	})

	t.Run("unbounded_magpie_fails_closed_on_retry_after_ceiling_activation", func(t *testing.T) {
		var hits atomic.Int32
		store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: 0})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			store.SetBudgetUSD(5.00)
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"error":"gateway 502"}`))
		}))
		defer srv.Close()

		eng := NewMultiProviderEngine(&config.Config{
			Providers: map[string]config.ProviderConfig{
				"magpie": {
					Type:    config.ProviderTypeMagpie,
					BaseURL: srv.URL + "/v1",
					APIKey:  "k",
					Pricing: map[string]types.ModelPricing{"m": pricing},
				},
			},
		}, nil)
		eng.maxHTTPRetries = 1
		eng.retryBackoffBase = 2 * time.Millisecond

		_, runErr := eng.RunRound(context.Background(), RoundRequest{
			AuditID:      "aud_retry_magpie_unbounded",
			AuditType:    types.AuditCodeDelivery,
			Target:       types.ModelConfig{Alias: "m", Provider: "magpie", Model: "m"},
			Sandbox:      sb,
			SystemPrompt: "sys",
			UserPrompt:   "user",
			Round:        1,
			MaxTurns:     2,
			CostLedger:   NewCostLedgerWithStore(0, store),
		}, nil)
		if !errors.Is(runErr, ErrUnboundedGatewayBilling) || hits.Load() != 1 {
			t.Fatalf("expected ErrUnboundedGatewayBilling on retry re-estimation with 1 total HTTP hit, got err=%v hits=%d",
				runErr, hits.Load())
		}
	})
}

func TestBlockedRedirectRetainsInitialPostAsUncertainAndReducesHeadroom(t *testing.T) {
	sb := makeTempWorkspace(t)
	pricing := types.ModelPricing{InputPer1M: 5.0, OutputPer1M: 10.0}

	cases := []struct {
		name     string
		provName string
		provType string
		dialect  string
		modelID  string
		build    func(originBaseURL string) ProviderAdapter
		provCfg  func(originBaseURL string) config.ProviderConfig
	}{
		{
			name:     "openai_compat",
			provName: "oai_redir",
			provType: config.ProviderTypeOpenAICompat,
			dialect:  config.APIFormatOpenAIChat,
			modelID:  "gpt-5",
			build: func(originBaseURL string) ProviderAdapter {
				return NewOpenAICompatProvider("oai_redir", config.ProviderConfig{
					Type:    config.ProviderTypeOpenAICompat,
					BaseURL: originBaseURL + "/v1",
					APIKey:  "k-oai",
				})
			},
			provCfg: func(originBaseURL string) config.ProviderConfig {
				return config.ProviderConfig{
					Type:    config.ProviderTypeOpenAICompat,
					BaseURL: originBaseURL + "/v1",
					APIKey:  "k-oai",
					Pricing: map[string]types.ModelPricing{"gpt-5": pricing},
				}
			},
		},
		{
			name:     "magpie",
			provName: "magpie_redir",
			provType: config.ProviderTypeMagpie,
			dialect:  config.APIFormatOpenAIChat,
			modelID:  "magpie-model",
			build: func(originBaseURL string) ProviderAdapter {
				return NewMagpieProvider("magpie_redir", config.ProviderConfig{
					Type:                      config.ProviderTypeMagpie,
					BaseURL:                   originBaseURL + "/v1",
					APIKey:                    "k-mag",
					BillingOverheadMultiplier: 1.25,
				})
			},
			provCfg: func(originBaseURL string) config.ProviderConfig {
				return config.ProviderConfig{
					Type:                      config.ProviderTypeMagpie,
					BaseURL:                   originBaseURL + "/v1",
					APIKey:                    "k-mag",
					BillingOverheadMultiplier: 1.25,
					Pricing:                   map[string]types.ModelPricing{"magpie-model": pricing},
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var targetHits atomic.Int32
			targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				targetHits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			defer targetSrv.Close()

			var originHits atomic.Int32
			var sawNonPost atomic.Bool
			originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				originHits.Add(1)
				if r.Method != http.MethodPost {
					sawNonPost.Store(true)
				}
				http.Redirect(w, r, targetSrv.URL+"/redirected", http.StatusSeeOther)
			}))
			defer originSrv.Close()

			adapter := tc.build(originSrv.URL)
			target := types.ModelConfig{
				Alias:     tc.provName,
				Provider:  tc.provName,
				Model:     tc.modelID,
				APIFormat: tc.dialect,
			}
			estBound, err := adapter.EstimateMaxBillableUnits(ProviderChatRequest{
				Model:          target,
				Dialect:        tc.dialect,
				SystemPrompt:   "sys",
				Messages:       []CanonicalMessage{{Role: "user", Content: "user", CacheHint: true}},
				Tools:          reviewerTools(false),
				BudgetEnforced: true,
				Pricing:        &pricing,
			})
			if err != nil || estBound.MaxCostUSD <= 0 {
				t.Fatalf("EstimateMaxBillableUnits failed: bound=%+v err=%v", estBound, err)
			}

			// Tight positive budget: enough for 1 send, strictly smaller than 2 sends.
			tightBudget := estBound.MaxCostUSD * 1.5
			store := newFakeBudgetStore(types.CostLedgerSnapshot{BudgetUSD: tightBudget})
			ledger := NewCostLedgerWithStore(tightBudget, store)

			reg := NewProviderRegistry()
			reg.RegisterProvider(adapter)
			cfg := &config.Config{
				Providers: map[string]config.ProviderConfig{
					tc.provName: tc.provCfg(originSrv.URL),
				},
			}
			eng := NewMultiProviderEngineWithRegistry(cfg, reg, nil)
			eng.retryBackoffBase = time.Millisecond

			// 1. First RunRound dispatches initial POST, blocks 303 redirect fail-closed, does NOT retry,
			// and retains reservation as UncertainUSD.
			_, runErr1 := eng.RunRound(context.Background(), RoundRequest{
				AuditID:      "aud_f006_redir_" + tc.name,
				AuditType:    types.AuditCodeDelivery,
				Target:       target,
				Sandbox:      sb,
				SystemPrompt: "sys",
				UserPrompt:   "user",
				Round:        1,
				MaxTurns:     2,
				CostLedger:   ledger,
			}, nil)
			if !errors.Is(runErr1, ErrRedirectBlocked) {
				t.Fatalf("expected RunRound error wrapping ErrRedirectBlocked, got %v", runErr1)
			}
			if sawNonPost.Load() {
				t.Fatalf("expected originSrv to receive only POST requests")
			}
			if originHits.Load() != 1 {
				t.Fatalf("expected exactly 1 initial POST to originSrv (no retries), got %d", originHits.Load())
			}
			if targetHits.Load() != 0 {
				t.Fatalf("redirect targetSrv MUST NEVER be contacted, got %d hits", targetHits.Load())
			}
			if store.uncertCalls.Load() != 1 || store.releaseCalls.Load() != 0 {
				t.Fatalf("expected MarkUncertain=1 and Release=0 on blocked redirect, got uncert=%d release=%d",
					store.uncertCalls.Load(), store.releaseCalls.Load())
			}

			snap := ledger.Snapshot()
			if snap.ReservedUSD != 0 || snap.UncertainUSD <= 0 || math.Abs(snap.UncertainUSD-estBound.MaxCostUSD) > 1e-12 {
				t.Fatalf("expected ReservedUSD=0 and UncertainUSD=%v, got %+v", estBound.MaxCostUSD, snap)
			}
			if len(snap.Entries) != 1 || snap.Entries[0].Status != "uncertain" {
				t.Fatalf("expected 1 CostEntry with Status==\"uncertain\", got %+v", snap.Entries)
			}

			// 2. Second RunRound with remaining headroom (BudgetUSD - UncertainUSD < estBound.MaxCostUSD)
			// must fail closed with ErrCostBudgetExceeded and send ZERO additional POSTs.
			_, runErr2 := eng.RunRound(context.Background(), RoundRequest{
				AuditID:      "aud_f006_redir_" + tc.name,
				AuditType:    types.AuditCodeDelivery,
				Target:       target,
				Sandbox:      sb,
				SystemPrompt: "sys",
				UserPrompt:   "user",
				Round:        2,
				MaxTurns:     2,
				ColdStart:    true,
				CostLedger:   ledger,
			}, nil)
			if !errors.Is(runErr2, ErrCostBudgetExceeded) {
				t.Fatalf("expected second RunRound to fail closed with ErrCostBudgetExceeded due to retained UncertainUSD, got %v", runErr2)
			}
			if originHits.Load() != 1 {
				t.Fatalf("expected originHits to remain 1 (zero additional POSTs), got %d", originHits.Load())
			}
			if targetHits.Load() != 0 {
				t.Fatalf("expected targetHits to remain 0, got %d", targetHits.Load())
			}
		})
	}
}

func TestAnthropicSignedThinkingBlocksPreservedAndRecipientScoped(t *testing.T) {
	sb := makeTempWorkspace(t)
	passJSON := `{"verdict":"PASS","summary":"verified","derived_invariants":[],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`

	thinkingBlock1 := `{"type":"thinking","thinking":"Inspecting workspace files first.","signature":"sig_turn1_exact_abc123"}`
	redactedBlock1 := `{"type":"redacted_thinking","data":"enc_redacted_payload_xyz789"}`
	thinkingBlock2 := `{"type":"thinking","thinking":"All checks passed cleanly.","signature":"sig_turn2_exact_def456"}`

	assertBlockOrder := func(t *testing.T, rawReq []byte, msgIdx int, wantTypes []string, wantExactRaw []string) {
		t.Helper()
		var payload struct {
			Messages []struct {
				Role    string            `json:"role"`
				Content []json.RawMessage `json:"content"`
			} `json:"messages"`
		}
		if err := json.Unmarshal(rawReq, &payload); err != nil {
			t.Fatalf("unmarshal anthropic request: %v\nbody=%s", err, string(rawReq))
		}
		if msgIdx >= len(payload.Messages) {
			t.Fatalf("expected message index %d in %d messages; body=%s", msgIdx, len(payload.Messages), string(rawReq))
		}
		msg := payload.Messages[msgIdx]
		if msg.Role != "assistant" {
			t.Fatalf("message[%d].role = %q, want assistant", msgIdx, msg.Role)
		}
		if len(msg.Content) != len(wantTypes) {
			t.Fatalf("message[%d].content len = %d, want %d; body=%s", msgIdx, len(msg.Content), len(wantTypes), string(rawReq))
		}
		for i, wantType := range wantTypes {
			var blk map[string]any
			if err := json.Unmarshal(msg.Content[i], &blk); err != nil {
				t.Fatalf("unmarshal block[%d]: %v", i, err)
			}
			if gotType, _ := blk["type"].(string); gotType != wantType {
				t.Fatalf("message[%d].content[%d].type = %q, want %q; full=%s", msgIdx, i, gotType, wantType, string(msg.Content[i]))
			}
			if i < len(wantExactRaw) && wantExactRaw[i] != "" {
				if string(msg.Content[i]) != wantExactRaw[i] {
					t.Fatalf("message[%d].content[%d] raw mismatch:\n got: %s\nwant: %s", msgIdx, i, string(msg.Content[i]), wantExactRaw[i])
				}
			}
		}
	}

	t.Run("live_two_turn_tool_continuation_and_persisted_warm_resume", func(t *testing.T) {
		var mu sync.Mutex
		var seenReqs [][]byte
		var callNum atomic.Int32

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/messages" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			seenReqs = append(seenReqs, raw)
			mu.Unlock()

			n := callNum.Add(1)
			w.Header().Set("Content-Type", "application/json")
			switch n {
			case 1:
				// Round 1 Turn 1: thinking(signature) + redacted_thinking(data) + text + tool_use
				_, _ = w.Write([]byte(`{"stop_reason":"tool_use","content":[` +
					thinkingBlock1 + `,` +
					redactedBlock1 + `,` +
					`{"type":"text","text":"Checking directory contents."},` +
					`{"type":"tool_use","id":"tu_anth_1","name":"list_dir","input":{}}` +
					`],"usage":{"input_tokens":100,"output_tokens":60}}`))
			case 2:
				// Round 1 Turn 2: thinking(signature) + final PASS verdict
				_, _ = w.Write([]byte(`{"stop_reason":"end_turn","content":[` +
					thinkingBlock2 + `,` +
					`{"type":"text","text":` + fmt.Sprintf("%q", passJSON) + `}` +
					`],"usage":{"input_tokens":180,"output_tokens":75}}`))
			default:
				// Round 2 Turn 1 (warm resume): final PASS verdict
				_, _ = w.Write([]byte(`{"stop_reason":"end_turn","content":[` +
					`{"type":"text","text":` + fmt.Sprintf("%q", passJSON) + `}` +
					`],"usage":{"input_tokens":240,"output_tokens":40}}`))
			}
		}))
		defer srv.Close()

		cfg := &config.Config{
			Providers: map[string]config.ProviderConfig{
				"anthropic": {
					Type:    config.ProviderTypeAnthropic,
					BaseURL: srv.URL,
					APIKey:  "ant-test-key",
				},
			},
		}
		eng := NewMultiProviderEngine(cfg, nil)
		model := types.ModelConfig{
			Alias:           "claude-opus",
			Provider:        "anthropic",
			Model:           "claude-opus-4-6",
			ReasoningEffort: "high",
		}

		// Round 1: live two-turn tool continuation
		r1Out, err := eng.RunRound(context.Background(), RoundRequest{
			AuditID:      "aud_anth_thinking",
			AuditType:    types.AuditCodeDelivery,
			Target:       model,
			Sandbox:      sb,
			SystemPrompt: "anthropic sys",
			UserPrompt:   "audit round 1",
			Round:        1,
			MaxTurns:     4,
		}, nil)
		if err != nil {
			t.Fatalf("Round 1 failed: %v", err)
		}
		if len(r1Out.Transcript) == 0 || r1Out.TranscriptSHA256 == "" {
			t.Fatalf("expected persisted transcript from Round 1")
		}
		if !strings.Contains(string(r1Out.Transcript), "sig_turn1_exact_abc123") ||
			!strings.Contains(string(r1Out.Transcript), "enc_redacted_payload_xyz789") ||
			!strings.Contains(string(r1Out.Transcript), "sig_turn2_exact_def456") {
			t.Fatalf("persisted transcript missing native Anthropic thinking blocks: %s", string(r1Out.Transcript))
		}

		mu.Lock()
		if len(seenReqs) != 2 {
			mu.Unlock()
			t.Fatalf("expected 2 requests in Round 1, got %d", len(seenReqs))
		}
		turn2Req := append([]byte(nil), seenReqs[1]...)
		mu.Unlock()

		// Turn 2 messages: [0]=user(r1), [1]=assistant(thinking, redacted_thinking, text, tool_use), [2]=user(tool_result)
		assertBlockOrder(t, turn2Req, 1,
			[]string{"thinking", "redacted_thinking", "text", "tool_use"},
			[]string{thinkingBlock1, redactedBlock1},
		)

		// Round 2: warm resume using persisted Round 1 transcript + exact TranscriptRecipientBinding
		binding := &types.TranscriptRecipientBinding{
			Identity:             r1Out.RecipientIdentity,
			TranscriptSHA256:     r1Out.TranscriptSHA256,
			TranscriptGeneration: 1,
		}
		_, err = eng.RunRound(context.Background(), RoundRequest{
			AuditID:               "aud_anth_thinking",
			AuditType:             types.AuditCodeDelivery,
			Target:                model,
			Sandbox:               sb,
			SystemPrompt:          "anthropic sys",
			UserPrompt:            "audit round 2",
			Round:                 2,
			PriorTranscript:       r1Out.Transcript,
			PriorDialect:          r1Out.Dialect,
			PriorRecipientBinding: binding,
			MaxTurns:              4,
		}, nil)
		if err != nil {
			t.Fatalf("Round 2 warm resume failed: %v", err)
		}

		mu.Lock()
		if len(seenReqs) != 3 {
			mu.Unlock()
			t.Fatalf("expected 3 total requests after Round 2 warm resume, got %d", len(seenReqs))
		}
		r2Req := append([]byte(nil), seenReqs[2]...)
		mu.Unlock()

		// Round 2 wire messages:
		// [0]=user(r1), [1]=assistant(t1 thinking+redacted+text+tool_use), [2]=user(tool_result),
		// [3]=assistant(t2 thinking+text), [4]=user(r2)
		assertBlockOrder(t, r2Req, 1,
			[]string{"thinking", "redacted_thinking", "text", "tool_use"},
			[]string{thinkingBlock1, redactedBlock1},
		)
		assertBlockOrder(t, r2Req, 3,
			[]string{"thinking", "text"},
			[]string{thinkingBlock2},
		)
	})

	t.Run("recipient_change_and_failover_exclude_prior_native_thinking_blocks", func(t *testing.T) {
		var mu sync.Mutex
		var primaryReqs, secondaryReqs [][]byte
		var primaryHits atomic.Int32

		srvPrimary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			primaryReqs = append(primaryReqs, raw)
			mu.Unlock()
			n := primaryHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				_, _ = w.Write([]byte(`{"stop_reason":"tool_use","content":[` +
					thinkingBlock1 + `,` +
					redactedBlock1 + `,` +
					`{"type":"tool_use","id":"tu_p1","name":"list_dir","input":{}}` +
					`],"usage":{"input_tokens":80,"output_tokens":40}}`))
				return
			}
			// Fail Turn 2 with 503 to exercise failover to another Anthropic recipient.
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"primary overloaded"}`))
		}))
		defer srvPrimary.Close()

		srvSecondary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			secondaryReqs = append(secondaryReqs, raw)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"stop_reason":"end_turn","content":[` +
				`{"type":"text","text":` + fmt.Sprintf("%q", passJSON) + `}` +
				`],"usage":{"input_tokens":50,"output_tokens":30}}`))
		}))
		defer srvSecondary.Close()

		// 1. Failover across Anthropic providers must NEVER leak candidate 0's native thinking blocks.
		engFB := NewMultiProviderEngine(&config.Config{
			Providers: map[string]config.ProviderConfig{
				"anth_primary":   {Type: config.ProviderTypeAnthropic, BaseURL: srvPrimary.URL, APIKey: "k1"},
				"anth_secondary": {Type: config.ProviderTypeAnthropic, BaseURL: srvSecondary.URL, APIKey: "k2"},
			},
		}, nil)
		engFB.maxHTTPRetries = 0
		outFB, err := engFB.RunRound(context.Background(), RoundRequest{
			AuditID:         "aud_anth_fb",
			AuditType:       types.AuditCodeDelivery,
			Target:          types.ModelConfig{Alias: "p", Provider: "anth_primary", Model: "claude-opus-4-6", ReasoningEffort: "high"},
			FallbackTargets: []types.ModelConfig{{Alias: "fb", Provider: "anth_secondary", Model: "claude-sonnet-4-6", ReasoningEffort: "high"}},
			AllowFailover:   true,
			Sandbox:         sb,
			SystemPrompt:    "sys",
			UserPrompt:      "audit",
			Round:           1,
			MaxTurns:        4,
		}, nil)
		if err != nil || outFB.WinningCandidateIndex != 1 {
			t.Fatalf("expected failover to candidate 1 to succeed, out=%+v err=%v", outFB, err)
		}
		mu.Lock()
		if len(secondaryReqs) != 1 {
			mu.Unlock()
			t.Fatalf("expected 1 secondary request, got %d", len(secondaryReqs))
		}
		fbBody := string(secondaryReqs[0])
		mu.Unlock()
		if strings.Contains(fbBody, "sig_turn1_exact_abc123") || strings.Contains(fbBody, "enc_redacted_payload_xyz789") || strings.Contains(fbBody, `"redacted_thinking"`) {
			t.Fatalf("native Anthropic thinking blocks leaked across failover: %s", fbBody)
		}

		// 2. Direct adapter-level recipient mismatch checks (model change, endpoint/provider change, non-Anthropic adapter):
		anthA := NewAnthropicProvider("anth_a", config.ProviderConfig{
			Type:    config.ProviderTypeAnthropic,
			BaseURL: srvPrimary.URL,
			APIKey:  "k1",
		})
		anthB := NewAnthropicProvider("anth_b", config.ProviderConfig{
			Type:    config.ProviderTypeAnthropic,
			BaseURL: srvSecondary.URL,
			APIKey:  "k2",
		})
		modelOpus := types.ModelConfig{Model: "claude-opus-4-6", ReasoningEffort: "high"}
		modelSonnet := types.ModelConfig{Model: "claude-sonnet-4-6", ReasoningEffort: "high"}
		origRecipient := anthA.RecipientIdentity(modelOpus)

		msgsWithThinking := []CanonicalMessage{
			{Role: "user", Content: "check"},
			{
				Role:      "assistant",
				Content:   "checking",
				ToolCalls: []CanonicalToolCall{{ID: "tu_1", Name: "list_dir", Arguments: `{}`}},
				NativeThinking: &ProviderNativeBlocks{
					Recipient: origRecipient,
					Blocks:    []json.RawMessage{json.RawMessage(thinkingBlock1), json.RawMessage(redactedBlock1)},
				},
			},
			{Role: "tool", ToolCallID: "tu_1", ToolName: "list_dir", Content: "[]"},
		}

		// Same recipient emits exact ordered thinking + redacted_thinking ahead of text & tool_use.
		sameWire, _, _, err := anthA.buildWireBody(ProviderChatRequest{
			Model:    modelOpus,
			Messages: msgsWithThinking,
		})
		if err != nil {
			t.Fatalf("same recipient buildWireBody: %v", err)
		}
		assertBlockOrder(t, sameWire, 1,
			[]string{"thinking", "redacted_thinking", "text", "tool_use"},
			[]string{thinkingBlock1, redactedBlock1},
		)

		// Different model on same Anthropic provider MUST exclude native thinking blocks.
		diffModelWire, _, _, err := anthA.buildWireBody(ProviderChatRequest{
			Model:    modelSonnet,
			Messages: msgsWithThinking,
		})
		if err != nil {
			t.Fatalf("different model buildWireBody: %v", err)
		}
		assertBlockOrder(t, diffModelWire, 1, []string{"text", "tool_use"}, nil)
		if strings.Contains(string(diffModelWire), "sig_turn1_exact_abc123") || strings.Contains(string(diffModelWire), "enc_redacted_payload_xyz789") {
			t.Fatalf("native thinking blocks leaked after model change: %s", string(diffModelWire))
		}

		// Different Anthropic provider/endpoint MUST exclude native thinking blocks.
		diffProvWire, _, _, err := anthB.buildWireBody(ProviderChatRequest{
			Model:    modelOpus,
			Messages: msgsWithThinking,
		})
		if err != nil {
			t.Fatalf("different provider buildWireBody: %v", err)
		}
		assertBlockOrder(t, diffProvWire, 1, []string{"text", "tool_use"}, nil)

		// Non-Anthropic providers (OpenAI, Gemini) MUST NEVER emit Anthropic native thinking blocks.
		oai := NewOpenAICompatProvider("oai", config.ProviderConfig{Type: config.ProviderTypeOpenAICompat, BaseURL: srvSecondary.URL + "/v1", APIKey: "k"})
		oaiWire, _, _, _, err := oai.buildWireBody(ProviderChatRequest{Model: types.ModelConfig{Model: "gpt-5"}, Messages: msgsWithThinking})
		if err != nil {
			t.Fatalf("openai buildWireBody: %v", err)
		}
		if strings.Contains(string(oaiWire), "sig_turn1_exact_abc123") || strings.Contains(string(oaiWire), "enc_redacted_payload_xyz789") {
			t.Fatalf("native Anthropic thinking blocks leaked to OpenAI wire body: %s", string(oaiWire))
		}

		gem := NewGeminiProvider("gem", config.ProviderConfig{Type: config.ProviderTypeGoogleGemini, BaseURL: srvSecondary.URL, APIKey: "k"})
		gemWire, _, _, err := gem.buildWireBody(ProviderChatRequest{Model: types.ModelConfig{Model: "gemini-2.5-pro"}, Messages: msgsWithThinking})
		if err != nil {
			t.Fatalf("gemini buildWireBody: %v", err)
		}
		if strings.Contains(string(gemWire), "sig_turn1_exact_abc123") || strings.Contains(string(gemWire), "enc_redacted_payload_xyz789") {
			t.Fatalf("native Anthropic thinking blocks leaked to Gemini wire body: %s", string(gemWire))
		}

		// 3. Runner warm-resume with changed model ID forces cold start and emits zero prior thinking blocks.
		validTranscript, validSHA, err := MarshalCanonicalTranscript(append([]CanonicalMessage{{Role: "system", Content: "sys"}},
			append(msgsWithThinking, CanonicalMessage{Role: "assistant", Content: passJSON})...))
		if err != nil {
			t.Fatalf("MarshalCanonicalTranscript: %v", err)
		}
		mu.Lock()
		secondaryReqs = nil
		mu.Unlock()
		_, err = engFB.RunRound(context.Background(), RoundRequest{
			AuditID:         "aud_anth_change",
			AuditType:       types.AuditCodeDelivery,
			Target:          types.ModelConfig{Alias: "fb", Provider: "anth_secondary", Model: "claude-sonnet-4-6", ReasoningEffort: "high"},
			Sandbox:         sb,
			SystemPrompt:    "sys",
			UserPrompt:      "round 2 fresh",
			Round:           2,
			PriorTranscript: validTranscript,
			PriorRecipientBinding: &types.TranscriptRecipientBinding{
				Identity:             origRecipient,
				TranscriptSHA256:     validSHA,
				TranscriptGeneration: 1,
			},
			MaxTurns: 3,
		}, nil)
		if err != nil {
			t.Fatalf("Round 2 changed recipient failed: %v", err)
		}
		mu.Lock()
		changedBody := string(secondaryReqs[0])
		mu.Unlock()
		if strings.Contains(changedBody, "sig_turn1_exact_abc123") || strings.Contains(changedBody, "enc_redacted_payload_xyz789") {
			t.Fatalf("warm-resume with changed recipient leaked prior Anthropic thinking blocks: %s", changedBody)
		}
	})
}

func TestGeminiReasoningDefaultPricingAndWireBounds(t *testing.T) {
	sb := makeTempWorkspace(t)
	passJSON := `{"verdict":"PASS","summary":"gemini ok","derived_invariants":[],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`

	// README Gemini pricing config: InputPer1M=1.25, OutputPer1M=10.00, ReasoningPer1M unset (0).
	readmePricing := types.ModelPricing{
		InputPer1M:  1.25,
		OutputPer1M: 10.00,
	}

	t.Run("readme_pricing_defaults_reasoning_to_output_for_reserve_and_settle_and_respects_budget", func(t *testing.T) {
		var mu sync.Mutex
		var seenBodies [][]byte
		var hits atomic.Int32

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			seenBodies = append(seenBodies, raw)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"candidates": []any{map[string]any{
					"finishReason": "STOP",
					"content": map[string]any{
						"role":  "model",
						"parts": []any{map[string]any{"text": passJSON}},
					},
				}},
				"usageMetadata": map[string]any{
					"promptTokenCount":     1000,
					"candidatesTokenCount": 500,
					"thoughtsTokenCount":   6000,
					"totalTokenCount":      7500,
				},
			})
		}))
		defer srv.Close()

		gem := NewGeminiProvider("gemini", config.ProviderConfig{
			Type:    config.ProviderTypeGoogleGemini,
			BaseURL: srv.URL,
			APIKey:  "gem-key",
		})
		target := types.ModelConfig{
			Alias:           "gemini-pro",
			Provider:        "gemini",
			Model:           "gemini-2.5-pro",
			ReasoningEffort: "high",
		}

		// EstimateMaxBillableUnits must default ReasoningPer1M to OutputPer1M (10.00) and reserve
		// against gemini-2.5-pro's documented maximum (32768) while emitting wire thinkingBudget=8192.
		probeReq := ProviderChatRequest{
			Model:          target,
			Dialect:        config.APIFormatGeminiGenerateContent,
			SystemPrompt:   "sys",
			Messages:       []CanonicalMessage{{Role: "user", Content: "check", CacheHint: true}},
			Tools:          reviewerTools(false),
			BudgetEnforced: true,
			Pricing:        &readmePricing,
		}
		bound, err := gem.EstimateMaxBillableUnits(probeReq)
		if err != nil {
			t.Fatalf("EstimateMaxBillableUnits: %v", err)
		}
		if bound.MaxReasoningTokens != 32768 {
			t.Fatalf("MaxReasoningTokens = %d, want 32768 (documented gemini-2.5-pro max)", bound.MaxReasoningTokens)
		}
		if bound.Pricing.ReasoningPer1M != 10.00 {
			t.Fatalf("effective Bound.Pricing.ReasoningPer1M = %v, want 10.00", bound.Pricing.ReasoningPer1M)
		}
		// Must include both maxOutput (8192 * $10/1M = $0.08192) AND documented maxReasoning (32768 * $10/1M = $0.32768).
		wantMinCost := float64(bound.MaxOutputTokens)*10.00/1e6 + float64(32768)*10.00/1e6
		if bound.MaxCostUSD < wantMinCost {
			t.Fatalf("MaxCostUSD = %.6f, expected >= %.6f (output + documented max reasoning at $10/1M)", bound.MaxCostUSD, wantMinCost)
		}

		// Direct DoWithRetryAndBreaker test: even if caller passes raw readmePricing (ReasoningPer1M=0)
		// in RetryOptions.Pricing, settlement MUST use effective Bound.Pricing (ReasoningPer1M=10.00).
		directLedger := NewCostLedger(1.0, nil)
		_, err = DoWithRetryAndBreaker(context.Background(), RetryOptions{
			Provider:       "gemini",
			Model:          target.Model,
			Ledger:         directLedger,
			Bound:          bound,
			Pricing:        readmePricing, // raw pricing with ReasoningPer1M == 0
			BudgetEnforced: true,
			MaxRetries:     0,
		}, func(callCtx context.Context) (ProviderChatResponse, error) {
			return gem.Chat(callCtx, probeReq)
		})
		if err != nil {
			t.Fatalf("direct DoWithRetryAndBreaker failed: %v", err)
		}
		// Expected actual cost = 1000*1.25/1e6 + 500*10/1e6 + 6000*10/1e6 = 0.00125 + 0.005 + 0.060 = 0.06625 USD.
		wantActualUSD := 1000*1.25/1e6 + 500*10.00/1e6 + 6000*10.00/1e6
		directSnap := directLedger.Snapshot()
		if math.Abs(directSnap.SpentUSD-wantActualUSD) > 1e-9 || directSnap.BoundViolated {
			t.Fatalf("direct settlement SpentUSD = %.9f, want %.9f (BoundViolated=%v)", directSnap.SpentUSD, wantActualUSD, directSnap.BoundViolated)
		}

		// Full runner end-to-end with repeated calls against a tight cost_budget_usd:
		// Budget fits 1 reservation + actual spend ($0.06625), NOT actual spend ($0.06625) + 2nd reservation!
		tightBudget := bound.MaxCostUSD + wantActualUSD*0.5
		runnerLedger := NewCostLedger(tightBudget, nil)
		hits.Store(0)
		mu.Lock()
		seenBodies = nil
		mu.Unlock()

		eng := NewMultiProviderEngine(&config.Config{
			Providers: map[string]config.ProviderConfig{
				"gemini": {
					Type:    config.ProviderTypeGoogleGemini,
					BaseURL: srv.URL,
					APIKey:  "gem-key",
					Pricing: map[string]types.ModelPricing{
						"gemini-2.5-pro": readmePricing,
					},
				},
			},
		}, nil)

		_, err = eng.RunRound(context.Background(), RoundRequest{
			AuditID:      "aud_gem_budget",
			AuditType:    types.AuditCodeDelivery,
			Target:       target,
			Sandbox:      sb,
			SystemPrompt: "sys",
			UserPrompt:   "check",
			Round:        1,
			MaxTurns:     2,
			CostLedger:   runnerLedger,
		}, nil)
		if err != nil {
			t.Fatalf("RunRound 1 failed: %v", err)
		}
		snap1 := runnerLedger.Snapshot()
		if math.Abs(snap1.SpentUSD-wantActualUSD) > 1e-9 || snap1.ReservedUSD != 0 || snap1.BoundViolated {
			t.Fatalf("RunRound 1 ledger snapshot mismatch: got %+v want SpentUSD=%.9f", snap1, wantActualUSD)
		}

		// Verify wire payload carried thinkingConfig.thinkingBudget=8192.
		mu.Lock()
		if len(seenBodies) != 1 {
			mu.Unlock()
			t.Fatalf("expected 1 wire body, got %d", len(seenBodies))
		}
		var wirePayload struct {
			GenerationConfig struct {
				ThinkingConfig *struct {
					ThinkingBudget *int `json:"thinkingBudget"`
				} `json:"thinkingConfig"`
			} `json:"generationConfig"`
		}
		if err := json.Unmarshal(seenBodies[0], &wirePayload); err != nil {
			mu.Unlock()
			t.Fatalf("unmarshal gemini wire payload: %v", err)
		}
		mu.Unlock()
		if wirePayload.GenerationConfig.ThinkingConfig == nil ||
			wirePayload.GenerationConfig.ThinkingConfig.ThinkingBudget == nil ||
			*wirePayload.GenerationConfig.ThinkingConfig.ThinkingBudget != 8192 {
			t.Fatalf("expected wire thinkingConfig.thinkingBudget=8192, got %+v", wirePayload.GenerationConfig.ThinkingConfig)
		}

		// Second call must fail closed with ErrCostBudgetExceeded BEFORE hitting server because
		// settled thoughts cost ($0.06625) + 2nd reservation exceeds tightBudget!
		_, err2 := eng.RunRound(context.Background(), RoundRequest{
			AuditID:      "aud_gem_budget",
			AuditType:    types.AuditCodeDelivery,
			Target:       target,
			Sandbox:      sb,
			SystemPrompt: "sys",
			UserPrompt:   "check",
			Round:        2,
			MaxTurns:     2,
			ColdStart:    true,
			CostLedger:   runnerLedger,
		}, nil)
		if !errors.Is(err2, ErrCostBudgetExceeded) {
			t.Fatalf("expected 2nd Gemini RunRound to fail closed with ErrCostBudgetExceeded, got %v", err2)
		}
		if hits.Load() != 1 {
			t.Fatalf("expected 0 HTTP hits on blocked 2nd Gemini call (total hits=1), got %d", hits.Load())
		}
	})

	t.Run("gemini_25_flash_reasoning_none_under_budget_sends_explicit_zero_thinking_budget", func(t *testing.T) {
		for _, modelID := range []string{"gemini-2.5-flash", "gemini-2.5-flash-lite"} {
			t.Run(modelID, func(t *testing.T) {
				var sawBody atomic.Value
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					raw, _ := io.ReadAll(r.Body)
					sawBody.Store(string(raw))
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"candidates": []any{map[string]any{
							"finishReason": "STOP",
							"content": map[string]any{
								"role":  "model",
								"parts": []any{map[string]any{"text": passJSON}},
							},
						}},
						"usageMetadata": map[string]any{
							"promptTokenCount":     120,
							"candidatesTokenCount": 40,
							"thoughtsTokenCount":   0,
							"totalTokenCount":      160,
						},
					})
				}))
				defer srv.Close()

				flashPricing := types.ModelPricing{InputPer1M: 0.30, OutputPer1M: 2.50}
				gem := NewGeminiProvider("gemini", config.ProviderConfig{
					Type:    config.ProviderTypeGoogleGemini,
					BaseURL: srv.URL,
					APIKey:  "gem-key",
				})
				req := ProviderChatRequest{
					Model:          types.ModelConfig{Model: modelID, ReasoningEffort: "none"},
					Messages:       []CanonicalMessage{{Role: "user", Content: "hi"}},
					BudgetEnforced: true,
					Pricing:        &flashPricing,
				}
				bound, err := gem.EstimateMaxBillableUnits(req)
				if err != nil {
					t.Fatalf("EstimateMaxBillableUnits(%s, none): %v", modelID, err)
				}
				if bound.MaxReasoningTokens != 0 {
					t.Fatalf("expected MaxReasoningTokens=0 for %s with reasoning_effort=none, got %d", modelID, bound.MaxReasoningTokens)
				}
				if bound.Pricing.ReasoningPer1M != 2.50 {
					t.Fatalf("expected effective ReasoningPer1M=2.50, got %v", bound.Pricing.ReasoningPer1M)
				}
				if _, err := gem.Chat(context.Background(), req); err != nil {
					t.Fatalf("Chat(%s, none): %v", modelID, err)
				}
				bodyStr, _ := sawBody.Load().(string)
				var parsed struct {
					GenerationConfig struct {
						ThinkingConfig *struct {
							ThinkingBudget *int `json:"thinkingBudget"`
						} `json:"thinkingConfig"`
					} `json:"generationConfig"`
				}
				if err := json.Unmarshal([]byte(bodyStr), &parsed); err != nil {
					t.Fatalf("unmarshal flash request: %v", err)
				}
				if parsed.GenerationConfig.ThinkingConfig == nil ||
					parsed.GenerationConfig.ThinkingConfig.ThinkingBudget == nil ||
					*parsed.GenerationConfig.ThinkingConfig.ThinkingBudget != 0 {
					t.Fatalf("%s with reasoning_effort=none under budget MUST emit explicit thinkingConfig.thinkingBudget=0; body=%s", modelID, bodyStr)
				}
			})
		}
	})

	t.Run("gemini_25_pro_unset_effort_establishes_positive_wire_bound_under_budget", func(t *testing.T) {
		gem := NewGeminiProvider("gemini", config.ProviderConfig{
			Type:    config.ProviderTypeGoogleGemini,
			BaseURL: "http://127.0.0.1:1",
			APIKey:  "gem-key",
		})
		req := ProviderChatRequest{
			Model:          types.ModelConfig{Model: "gemini-2.5-pro"}, // unset reasoning_effort
			Messages:       []CanonicalMessage{{Role: "user", Content: "hi"}},
			BudgetEnforced: true,
			Pricing:        &readmePricing,
		}
		raw, _, wireBudget, err := gem.buildWireBody(req)
		if err != nil {
			t.Fatalf("buildWireBody(gemini-2.5-pro, unset, BudgetEnforced=true): %v", err)
		}
		if wireBudget < 128 {
			t.Fatalf("expected documented positive thinkingBudget >= 128 for gemini-2.5-pro under budget, got %d", wireBudget)
		}
		if !strings.Contains(string(raw), fmt.Sprintf(`"thinkingBudget":%d`, wireBudget)) {
			t.Fatalf("expected explicit wire thinkingBudget=%d for gemini-2.5-pro under budget, got %s", wireBudget, string(raw))
		}
		bound, err := gem.EstimateMaxBillableUnits(req)
		if err != nil {
			t.Fatalf("EstimateMaxBillableUnits(gemini-2.5-pro, unset, BudgetEnforced=true): %v", err)
		}
		if bound.MaxReasoningTokens != 32768 {
			t.Fatalf("expected MaxReasoningTokens=32768 (documented gemini-2.5-pro max), got %d", bound.MaxReasoningTokens)
		}
	})

	t.Run("gemini_25_pro_low_reserves_documented_max_and_settles_over_target_thoughts", func(t *testing.T) {
		var sawBody atomic.Value
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			sawBody.Store(string(raw))
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"candidates": []any{map[string]any{
					"finishReason": "STOP",
					"content": map[string]any{
						"role":  "model",
						"parts": []any{map[string]any{"text": passJSON}},
					},
				}},
				// Provider returns 12000 thought tokens: above wire thinkingBudget=1024 target,
				// but within gemini-2.5-pro's documented 32768 ceiling.
				"usageMetadata": map[string]any{
					"promptTokenCount":     800,
					"candidatesTokenCount": 400,
					"thoughtsTokenCount":   12000,
					"totalTokenCount":      13200,
				},
			})
		}))
		defer srv.Close()

		gem := NewGeminiProvider("gemini", config.ProviderConfig{
			Type:    config.ProviderTypeGoogleGemini,
			BaseURL: srv.URL,
			APIKey:  "gem-key",
		})
		target := types.ModelConfig{
			Alias:           "gemini-pro-low",
			Provider:        "gemini",
			Model:           "gemini-2.5-pro",
			ReasoningEffort: "low",
		}
		probeReq := ProviderChatRequest{
			Model:          target,
			Dialect:        config.APIFormatGeminiGenerateContent,
			SystemPrompt:   "sys",
			Messages:       []CanonicalMessage{{Role: "user", Content: "check", CacheHint: true}},
			Tools:          reviewerTools(false),
			BudgetEnforced: true,
			Pricing:        &readmePricing,
		}
		bound, err := gem.EstimateMaxBillableUnits(probeReq)
		if err != nil {
			t.Fatalf("EstimateMaxBillableUnits(gemini-2.5-pro, low): %v", err)
		}
		if bound.MaxReasoningTokens != 32768 {
			t.Fatalf("MaxReasoningTokens = %d, want 32768", bound.MaxReasoningTokens)
		}
		if bound.Pricing.ReasoningPer1M != 10.00 {
			t.Fatalf("Pricing.ReasoningPer1M = %v, want 10.00", bound.Pricing.ReasoningPer1M)
		}
		wantMinCost := float64(bound.MaxOutputTokens)*10.00/1e6 + float64(32768)*10.00/1e6
		if bound.MaxCostUSD < wantMinCost {
			t.Fatalf("MaxCostUSD = %.6f, expected >= %.6f (output + 32768 max reasoning at $10/1M)", bound.MaxCostUSD, wantMinCost)
		}

		// Budget exactly matches reserved MaxCostUSD; settlement with 12000 actual thought tokens
		// MUST succeed without triggering ErrProviderBillingBoundViolated and bill all 12000 tokens at OutputPer1M.
		ledger := NewCostLedger(bound.MaxCostUSD, nil)
		eng := NewMultiProviderEngine(&config.Config{
			Providers: map[string]config.ProviderConfig{
				"gemini": {
					Type:    config.ProviderTypeGoogleGemini,
					BaseURL: srv.URL,
					APIKey:  "gem-key",
					Pricing: map[string]types.ModelPricing{
						"gemini-2.5-pro": readmePricing,
					},
				},
			},
		}, nil)
		_, err = eng.RunRound(context.Background(), RoundRequest{
			AuditID:      "aud_gem_pro_low_over_target",
			AuditType:    types.AuditCodeDelivery,
			Target:       target,
			Sandbox:      sb,
			SystemPrompt: "sys",
			UserPrompt:   "check",
			Round:        1,
			MaxTurns:     2,
			CostLedger:   ledger,
		}, nil)
		if err != nil {
			t.Fatalf("RunRound(gemini-2.5-pro, low) with 12000 thought tokens failed: %v", err)
		}

		bodyStr, _ := sawBody.Load().(string)
		var wirePayload struct {
			GenerationConfig struct {
				ThinkingConfig *struct {
					ThinkingBudget *int `json:"thinkingBudget"`
				} `json:"thinkingConfig"`
			} `json:"generationConfig"`
		}
		if err := json.Unmarshal([]byte(bodyStr), &wirePayload); err != nil {
			t.Fatalf("unmarshal gemini wire payload: %v", err)
		}
		if wirePayload.GenerationConfig.ThinkingConfig == nil ||
			wirePayload.GenerationConfig.ThinkingConfig.ThinkingBudget == nil ||
			*wirePayload.GenerationConfig.ThinkingConfig.ThinkingBudget != 1024 {
			t.Fatalf("expected wire thinkingConfig.thinkingBudget=1024 for reasoning_effort=low, got %+v", wirePayload.GenerationConfig.ThinkingConfig)
		}

		// Expected actual cost = 800*1.25/1e6 + 400*10/1e6 + 12000*10/1e6 = 0.001 + 0.004 + 0.120 = 0.125 USD.
		wantActualUSD := 800*1.25/1e6 + 400*10.00/1e6 + 12000*10.00/1e6
		snap := ledger.Snapshot()
		if snap.BoundViolated || snap.ReservedUSD != 0 || math.Abs(snap.SpentUSD-wantActualUSD) > 1e-9 {
			t.Fatalf("expected clean settlement with SpentUSD=%.9f (12000 thought tokens at $10/1M), got %+v", wantActualUSD, snap)
		}

		// Also verify gemini-2.5-flash / gemini-2.5-flash-lite with enabled thinking reserve documented 24576 max
		// while emitting caller's wire thinkingBudget=1024.
		flashPricing := types.ModelPricing{InputPer1M: 0.30, OutputPer1M: 2.50}
		for _, flashModel := range []string{
			"gemini-2.5-flash",
			"gemini-2.5-flash-preview-05-20",
			"gemini-2.5-flash-lite",
			"gemini-2.5-flash-lite-preview-06-17",
		} {
			fReq := ProviderChatRequest{
				Model:          types.ModelConfig{Model: flashModel, ReasoningEffort: "low"},
				Messages:       []CanonicalMessage{{Role: "user", Content: "hi"}},
				BudgetEnforced: true,
				Pricing:        &flashPricing,
			}
			fRaw, _, fWireBudget, fErr := gem.buildWireBody(fReq)
			if fErr != nil || fWireBudget != 1024 || !strings.Contains(string(fRaw), `"thinkingBudget":1024`) {
				t.Fatalf("%s low wire mismatch: budget=%d err=%v raw=%s", flashModel, fWireBudget, fErr, string(fRaw))
			}
			fBound, fErr := gem.EstimateMaxBillableUnits(fReq)
			if fErr != nil || fBound.MaxReasoningTokens != 24576 {
				t.Fatalf("%s low expected MaxReasoningTokens=24576, got bound=%+v err=%v", flashModel, fBound, fErr)
			}
		}
	})

	t.Run("gemini_25_pro_none_and_unknown_models_fail_closed_under_budget_zero_http", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		cases := []struct {
			name   string
			model  string
			effort string
		}{
			{name: "gemini_25_pro_reasoning_none", model: "gemini-2.5-pro", effort: "none"},
			{name: "gemini_25_pro_preview_reasoning_none", model: "gemini-2.5-pro-preview-05-06", effort: "none"},
			{name: "gemini_25_pro_custom_low", model: "gemini-2.5-pro-custom", effort: "low"},
			{name: "gemini_25_pro_custom_unset", model: "gemini-2.5-pro-custom", effort: ""},
			{name: "gemini_25_pro_custom_models_prefix", model: "models/gemini-2.5-pro-custom", effort: "high"},
			{name: "gemini_25_flash_exp_next_none", model: "gemini-2.5-flash-exp-next", effort: "none"},
			{name: "gemini_25_flash_exp_next_low", model: "gemini-2.5-flash-exp-next", effort: "low"},
			{name: "gemini_25_flash_experimental_xyz", model: "gemini-2.5-flash-experimental-xyz", effort: "high"},
			{name: "gemini_25_flash_lite_foo_none", model: "gemini-2.5-flash-lite-foo", effort: "none"},
			{name: "gemini_25_flash_lite_foo_low", model: "gemini-2.5-flash-lite-foo", effort: "low"},
			{name: "gemini_25_flash_lite_unverified", model: "gemini-2.5-flash-lite-unverified", effort: ""},
			{name: "gemini_3_pro_unset", model: "gemini-3-pro", effort: ""},
			{name: "gemini_3_pro_none", model: "gemini-3-pro", effort: "none"},
			{name: "gemini_3_pro_high", model: "gemini-3-pro", effort: "high"},
			{name: "gemini_unknown_model_none", model: "gemini-experimental-unknown", effort: "none"},
			{name: "gemini_unknown_model_unset", model: "gemini-experimental-unknown", effort: ""},
			{name: "gemini_25_pro_invalid_effort", model: "gemini-2.5-pro", effort: "turbo"},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				hits.Store(0)
				cfg := &config.Config{
					Providers: map[string]config.ProviderConfig{
						"gemini": {
							Type:    config.ProviderTypeGoogleGemini,
							BaseURL: srv.URL,
							APIKey:  "gem-key",
							Pricing: map[string]types.ModelPricing{
								tc.model: readmePricing,
							},
						},
					},
				}
				eng := NewMultiProviderEngine(cfg, nil)
				_, err := eng.RunRound(context.Background(), RoundRequest{
					AuditID:      "aud_gem_unbounded_" + tc.name,
					AuditType:    types.AuditCodeDelivery,
					Target:       types.ModelConfig{Alias: "gem", Provider: "gemini", Model: tc.model, ReasoningEffort: tc.effort},
					Sandbox:      sb,
					SystemPrompt: "sys",
					UserPrompt:   "check",
					Round:        1,
					MaxTurns:     2,
					CostLedger:   NewCostLedger(5.0, nil),
				}, nil)
				if !errors.Is(err, ErrUnboundedBillableRequest) {
					t.Fatalf("%s: expected ErrUnboundedBillableRequest, got %v", tc.name, err)
				}
				if IsFailoverEligible(err) {
					t.Fatalf("%s: ErrUnboundedBillableRequest must not be failover-eligible", tc.name)
				}
				if hits.Load() != 0 {
					t.Fatalf("%s: expected ZERO HTTP requests on fail-closed reject, got %d", tc.name, hits.Load())
				}
			})
		}

		// Explicit MaxReasoningTokens > 0 on undocumented variants under recognized prefixes MUST also fail closed pre-send.
		gem := NewGeminiProvider("gemini", config.ProviderConfig{
			Type:    config.ProviderTypeGoogleGemini,
			BaseURL: srv.URL,
			APIKey:  "gem-key",
		})
		for _, undocumented := range []string{"gemini-2.5-pro-custom", "gemini-2.5-flash-exp-next", "gemini-2.5-flash-lite-foo"} {
			hits.Store(0)
			if _, err := gem.EstimateMaxBillableUnits(ProviderChatRequest{
				Model:              types.ModelConfig{Model: undocumented},
				Messages:           []CanonicalMessage{{Role: "user", Content: "check"}},
				MaxReasoningTokens: 1024,
				BudgetEnforced:     true,
				Pricing:            &readmePricing,
			}); !errors.Is(err, ErrUnboundedBillableRequest) {
				t.Fatalf("EstimateMaxBillableUnits(%s, MaxReasoningTokens=1024): expected ErrUnboundedBillableRequest, got %v", undocumented, err)
			}
			if hits.Load() != 0 {
				t.Fatalf("expected ZERO HTTP hits for undocumented variant %s, got %d", undocumented, hits.Load())
			}
		}

		// Explicit ReasoningPer1M > 0 must be respected rather than overwritten by OutputPer1M.
		customPricing := types.ModelPricing{InputPer1M: 1.25, OutputPer1M: 10.00, ReasoningPer1M: 15.00}
		eff := EffectiveModelPricing(customPricing, true)
		if eff.ReasoningPer1M != 15.00 {
			t.Fatalf("explicit ReasoningPer1M=15.00 must be preserved, got %v", eff.ReasoningPer1M)
		}
	})
}
