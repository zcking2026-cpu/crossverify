package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

func TestDisableToolsOmitsWireToolsAndBlocksHallucinatedCalls(t *testing.T) {
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	markerPath := filepath.Join(ws, "tool_executed.marker")

	// Configure a real Sandbox WITH a trusted command that would create a marker file if executed.
	// Even with a populated sandbox, DisableTools=true MUST never expose or execute any tool.
	sb, err := sandbox.New(ws, map[string]types.VerifyCommand{
		"canary": {
			Cmd:            []string{"go", "env"},
			TimeoutSeconds: 10,
		},
	}, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}

	var (
		mu             sync.Mutex
		capturedBodies []map[string]any
		callNum        atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Errorf("unmarshal request body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		capturedBodies = append(capturedBodies, body)
		mu.Unlock()

		n := callNum.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			// Turn 1: provider hallucinates BOTH read_file and run_verify_command tool calls.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"finish_reason": "tool_calls",
					"message": map[string]any{
						"role":    "assistant",
						"content": "",
						"tool_calls": []map[string]any{
							{
								"id":   "call_fake_read",
								"type": "function",
								"function": map[string]any{
									"name":      "read_file",
									"arguments": `{"path":"app.go"}`,
								},
							},
							{
								"id":   "call_fake_cmd",
								"type": "function",
								"function": map[string]any{
									"name":      "run_verify_command",
									"arguments": `{"command_id":"canary"}`,
								},
							},
						},
					},
				}},
				"usage": map[string]any{"prompt_tokens": 50, "completion_tokens": 10, "total_tokens": 60},
			})
			return
		}
		// Turn 2: responds with plain JSON after corrective tool-disabled user message.
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"finish_reason": "stop",
				"message": map[string]any{
					"role":    "assistant",
					"content": `{"ok":true,"note":"plain json"}`,
				},
			}},
			"usage": map[string]any{"prompt_tokens": 70, "completion_tokens": 15, "total_tokens": 85},
		})
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.Providers = map[string]config.ProviderConfig{
		"testprov": {
			Type:                  config.ProviderTypeOpenAICompat,
			BaseURL:               srv.URL,
			APIKey:                "test-key",
			APIFormat:             config.APIFormatOpenAIChat,
			RequestTimeoutSeconds: 10,
		},
	}
	model := types.ModelConfig{
		Alias:     "toolfree-test",
		Family:    "openai",
		Engine:    "multi-provider",
		Provider:  "testprov",
		Model:     "gpt-test",
		APIFormat: config.APIFormatOpenAIChat,
	}
	cfg.Models = []types.ModelConfig{model}

	pb := prompts.NewBuilder("")
	eng := NewMultiProviderEngine(cfg, pb)
	eng.retryBackoffBase = 10 * time.Millisecond

	out, err := eng.RunRound(context.Background(), RoundRequest{
		AuditID:       "project:test",
		AttemptID:     "att_1",
		Round:         1,
		ReviewerAlias: "project-understand",
		Target:        model,
		Sandbox:       sb,
		SystemPrompt:  "Return strict JSON only.",
		UserPrompt:    "Analyze the project snapshot.",
		ColdStart:     true,
		DisableTools:  true,
		MaxTurns:      2,
		Validator: func(in TurnValidationInput) TurnValidationResult {
			var parsed map[string]any
			if err := json.Unmarshal([]byte(in.RawAssistantText), &parsed); err != nil {
				return TurnValidationResult{Accepted: false, RetryPrompt: "Emit valid JSON."}
			}
			return TurnValidationResult{Accepted: true}
		},
	}, nil)
	if err != nil {
		t.Fatalf("RunRound with DisableTools failed: %v", err)
	}
	if out.TurnsUsed != 2 {
		t.Fatalf("TurnsUsed = %d, want 2", out.TurnsUsed)
	}
	if len(out.ToolCalls) != 0 {
		t.Fatalf("expected 0 executed ToolCalls under DisableTools, got %+v", out.ToolCalls)
	}
	if len(out.ExecutedCmds) != 0 {
		t.Fatalf("expected 0 ExecutedCmds under DisableTools, got %+v", out.ExecutedCmds)
	}
	if len(out.InspectedEvidence) != 0 {
		t.Fatalf("expected 0 InspectedEvidence under DisableTools, got %+v", out.InspectedEvidence)
	}
	if _, statErr := os.Stat(markerPath); !os.IsNotExist(statErr) {
		t.Fatalf("canary marker file should not exist")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(capturedBodies) != 2 {
		t.Fatalf("captured %d HTTP requests, want 2", len(capturedBodies))
	}
	finalWrapSnippet := pb.FinalTurnWrapUpPrompt()
	for i, body := range capturedBodies {
		if _, hasTools := body["tools"]; hasTools {
			t.Fatalf("turn %d wire payload unexpectedly contained tools field: %v", i+1, body["tools"])
		}
		rawWire, _ := json.Marshal(body)
		if finalWrapSnippet != "" && strings.Contains(string(rawWire), finalWrapSnippet) {
			t.Fatalf("turn %d wire payload unexpectedly injected FinalTurnWrapUpPrompt", i+1)
		}
	}

	// Verify turn 2 included the corrective tools-disabled user prompt and NO orphaned tool_calls.
	turn2Raw, _ := json.Marshal(capturedBodies[1])
	if !strings.Contains(strings.ToLower(string(turn2Raw)), "tools are disabled") {
		t.Fatalf("turn 2 payload missing corrective tools-disabled message: %s", string(turn2Raw))
	}
	if strings.Contains(string(turn2Raw), "call_fake_read") || strings.Contains(string(turn2Raw), "call_fake_cmd") {
		t.Fatalf("turn 2 payload leaked orphaned hallucinated tool_calls: %s", string(turn2Raw))
	}
}

func TestDisableToolsFailsClosedWhenFinalTurnAttemptsToolCall(t *testing.T) {
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	sb, err := sandbox.New(ws, map[string]types.VerifyCommand{
		"canary": {Cmd: []string{"go", "env"}, TimeoutSeconds: 10},
	}, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err == nil {
			if _, hasTools := body["tools"]; hasTools {
				t.Errorf("wire payload unexpectedly had tools field")
			}
		}
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"finish_reason": "tool_calls",
				"message": map[string]any{
					"role":    "assistant",
					"content": "",
					"tool_calls": []map[string]any{{
						"id":   "call_persistent_tool",
						"type": "function",
						"function": map[string]any{
							"name":      "read_file",
							"arguments": `{"path":"app.go"}`,
						},
					}},
				},
			}},
			"usage": map[string]any{"prompt_tokens": 40, "completion_tokens": 10, "total_tokens": 50},
		})
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.Providers = map[string]config.ProviderConfig{
		"testprov": {
			Type:                  config.ProviderTypeOpenAICompat,
			BaseURL:               srv.URL,
			APIKey:                "test-key",
			APIFormat:             config.APIFormatOpenAIChat,
			RequestTimeoutSeconds: 10,
		},
	}
	model := types.ModelConfig{
		Alias:     "toolfree-fail",
		Family:    "openai",
		Engine:    "multi-provider",
		Provider:  "testprov",
		Model:     "gpt-test",
		APIFormat: config.APIFormatOpenAIChat,
	}
	cfg.Models = []types.ModelConfig{model}

	eng := NewMultiProviderEngine(cfg, prompts.NewBuilder(""))
	eng.retryBackoffBase = 10 * time.Millisecond

	out, err := eng.RunRound(context.Background(), RoundRequest{
		AuditID:       "project:test-fail",
		AttemptID:     "att_2",
		Round:         1,
		ReviewerAlias: "project-impact",
		Target:        model,
		Sandbox:       sb,
		SystemPrompt:  "Return strict JSON only.",
		UserPrompt:    "Analyze impact.",
		ColdStart:     true,
		DisableTools:  true,
		MaxTurns:      2,
	}, nil)
	if err == nil {
		t.Fatalf("expected fail-closed error when final turn attempts tool call, got nil")
	}
	if !strings.Contains(err.Error(), "model attempted tool call while DisableTools is enabled") {
		t.Fatalf("unexpected error: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("HTTP calls = %d, want 2", calls.Load())
	}
	if len(out.ToolCalls) != 0 || len(out.ExecutedCmds) != 0 || len(out.InspectedEvidence) != 0 {
		t.Fatalf("expected zero tool executions, got tools=%d cmds=%d ev=%d", len(out.ToolCalls), len(out.ExecutedCmds), len(out.InspectedEvidence))
	}
}

func TestBeforeSendAbortsMultiTurnBeforeTurn2WithoutFailoverAndReleasesBudget(t *testing.T) {
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}

	var primaryCalls atomic.Int32
	primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := primaryCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			// Turn 1 requests a read_file tool call, forcing a multi-turn round.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"finish_reason": "tool_calls",
					"message": map[string]any{
						"role":    "assistant",
						"content": "",
						"tool_calls": []map[string]any{{
							"id":   "call_read_app",
							"type": "function",
							"function": map[string]any{
								"name":      "read_file",
								"arguments": `{"path":"app.go"}`,
							},
						}},
					},
				}},
				"usage": map[string]any{"prompt_tokens": 50, "completion_tokens": 10, "total_tokens": 60},
			})
			return
		}
		t.Errorf("turn %d must never be transmitted after BeforeSend policy drift", n)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer primarySrv.Close()

	var fallbackCalls atomic.Int32
	fallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackCalls.Add(1)
		t.Errorf("fallback provider must never be called on BeforeSend policy drift")
		w.WriteHeader(http.StatusOK)
	}))
	defer fallbackSrv.Close()

	pricing := types.ModelPricing{InputPer1M: 1.0, OutputPer1M: 2.0}
	cfg := config.DefaultConfig()
	cfg.Providers = map[string]config.ProviderConfig{
		"primary_prov": {
			Type:                  config.ProviderTypeOpenAICompat,
			BaseURL:               primarySrv.URL,
			APIKey:                "test-key",
			APIFormat:             config.APIFormatOpenAIChat,
			RequestTimeoutSeconds: 10,
			Pricing:               map[string]types.ModelPricing{"gpt-primary": pricing},
		},
		"fallback_prov": {
			Type:                  config.ProviderTypeOpenAICompat,
			BaseURL:               fallbackSrv.URL,
			APIKey:                "test-key",
			APIFormat:             config.APIFormatOpenAIChat,
			RequestTimeoutSeconds: 10,
			Pricing:               map[string]types.ModelPricing{"gpt-fallback": pricing},
		},
	}
	primaryModel := types.ModelConfig{
		Alias:     "primary-model",
		Family:    "openai",
		Engine:    "multi-provider",
		Provider:  "primary_prov",
		Model:     "gpt-primary",
		APIFormat: config.APIFormatOpenAIChat,
		Pricing:   &pricing,
	}
	fallbackModel := types.ModelConfig{
		Alias:     "fallback-model",
		Family:    "openai",
		Engine:    "multi-provider",
		Provider:  "fallback_prov",
		Model:     "gpt-fallback",
		APIFormat: config.APIFormatOpenAIChat,
		Pricing:   &pricing,
	}
	cfg.Models = []types.ModelConfig{primaryModel, fallbackModel}

	eng := NewMultiProviderEngine(cfg, prompts.NewBuilder(""))
	eng.retryBackoffBase = 5 * time.Millisecond
	eng.maxHTTPRetries = 2

	ledger := NewCostLedger(5.0, nil)
	errPolicyDrift := errors.New("workspace deny policy drifted; start a fresh round")
	var beforeSendCalls atomic.Int32

	_, err = eng.RunRound(context.Background(), RoundRequest{
		AuditID:         "aud_before_send_multiturn",
		AttemptID:       "att_mt_1",
		Round:           1,
		ReviewerAlias:   "reviewer-mt",
		Target:          primaryModel,
		FallbackTargets: []types.ModelConfig{fallbackModel},
		AllowFailover:   true,
		Sandbox:         sb,
		SystemPrompt:    "Review the workspace.",
		UserPrompt:      "Inspect app.go.",
		ColdStart:       true,
		MaxTurns:        4,
		CostLedger:      ledger,
		BeforeSend: func(ctx context.Context) error {
			if beforeSendCalls.Add(1) >= 2 {
				return errPolicyDrift
			}
			return nil
		},
	}, nil)
	if err == nil {
		t.Fatalf("expected BeforeSend policy-drift error before turn 2, got nil")
	}
	if !errors.Is(err, errPolicyDrift) {
		t.Fatalf("expected error wrapping %q, got %v", errPolicyDrift, err)
	}
	if !errors.Is(err, ErrBeforeSendAborted) {
		t.Fatalf("expected ErrBeforeSendAborted, got %v", err)
	}
	if errors.Is(err, context.Canceled) {
		t.Fatalf("BeforeSend drift error must not appear as context.Canceled: %v", err)
	}
	if IsFailoverEligible(err) {
		t.Fatalf("BeforeSend drift error must not be failover-eligible: %v", err)
	}
	if got := primaryCalls.Load(); got != 1 {
		t.Fatalf("primary HTTP calls = %d, want 1 (turn 2 must never be sent)", got)
	}
	if got := fallbackCalls.Load(); got != 0 {
		t.Fatalf("fallback HTTP calls = %d, want 0 (no failover on policy drift)", got)
	}
	if got := beforeSendCalls.Load(); got != 2 {
		t.Fatalf("BeforeSend calls = %d, want 2 (turn 1 pass + turn 2 abort)", got)
	}

	snap := ledger.Snapshot()
	if snap.ReservedUSD != 0 {
		t.Fatalf("expected ReservedUSD=0 after aborted turn 2 release, got %v (entries=%+v)", snap.ReservedUSD, snap.Entries)
	}
	if snap.UncertainUSD != 0 {
		t.Fatalf("expected UncertainUSD=0 since turn 2 was never transmitted, got %v (entries=%+v)", snap.UncertainUSD, snap.Entries)
	}
	if snap.SpentUSD <= 0 {
		t.Fatalf("expected Turn 1 settled spend > 0, got %+v", snap)
	}
	if len(snap.Entries) != 2 {
		t.Fatalf("expected 2 cost ledger entries (turn 1 settled + turn 2 released), got %d: %+v", len(snap.Entries), snap.Entries)
	}
	if snap.Entries[0].Status != "settled" {
		t.Fatalf("entry[0] status = %q, want settled", snap.Entries[0].Status)
	}
	if snap.Entries[1].Status != "released" {
		t.Fatalf("entry[1] status = %q, want released", snap.Entries[1].Status)
	}

	provAdapter, pErr := eng.Providers().GetProvider("primary_prov")
	if pErr != nil {
		t.Fatalf("GetProvider: %v", pErr)
	}
	if st := provAdapter.CircuitState(); st != CircuitClosed {
		t.Fatalf("primary circuit breaker state = %q, want %q", st, CircuitClosed)
	}
}

func TestBeforeSendAbortsTransientRetryWithoutSendingRetryOrFailover(t *testing.T) {
	var primaryCalls atomic.Int32
	primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := primaryCalls.Add(1)
		if n == 1 {
			// Attempt 1 returns a retryable HTTP 429 transient error.
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate limited"}`))
			return
		}
		t.Errorf("transient retry attempt %d must never be transmitted after BeforeSend policy drift", n)
		w.WriteHeader(http.StatusOK)
	}))
	defer primarySrv.Close()

	var fallbackCalls atomic.Int32
	fallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackCalls.Add(1)
		t.Errorf("fallback provider must never be called when retry aborts on BeforeSend policy drift")
		w.WriteHeader(http.StatusOK)
	}))
	defer fallbackSrv.Close()

	pricing := types.ModelPricing{InputPer1M: 1.0, OutputPer1M: 2.0}
	cfg := config.DefaultConfig()
	cfg.Providers = map[string]config.ProviderConfig{
		"primary_prov": {
			Type:                  config.ProviderTypeOpenAICompat,
			BaseURL:               primarySrv.URL,
			APIKey:                "test-key",
			APIFormat:             config.APIFormatOpenAIChat,
			RequestTimeoutSeconds: 10,
			Pricing:               map[string]types.ModelPricing{"gpt-primary": pricing},
		},
		"fallback_prov": {
			Type:                  config.ProviderTypeOpenAICompat,
			BaseURL:               fallbackSrv.URL,
			APIKey:                "test-key",
			APIFormat:             config.APIFormatOpenAIChat,
			RequestTimeoutSeconds: 10,
			Pricing:               map[string]types.ModelPricing{"gpt-fallback": pricing},
		},
	}
	primaryModel := types.ModelConfig{
		Alias:     "primary-retry",
		Family:    "openai",
		Engine:    "multi-provider",
		Provider:  "primary_prov",
		Model:     "gpt-primary",
		APIFormat: config.APIFormatOpenAIChat,
		Pricing:   &pricing,
	}
	fallbackModel := types.ModelConfig{
		Alias:     "fallback-retry",
		Family:    "openai",
		Engine:    "multi-provider",
		Provider:  "fallback_prov",
		Model:     "gpt-fallback",
		APIFormat: config.APIFormatOpenAIChat,
		Pricing:   &pricing,
	}
	cfg.Models = []types.ModelConfig{primaryModel, fallbackModel}

	eng := NewMultiProviderEngine(cfg, prompts.NewBuilder(""))
	eng.retryBackoffBase = 5 * time.Millisecond
	eng.maxHTTPRetries = 2

	ledger := NewCostLedger(5.0, nil)
	// Wrap io.EOF inside the policy-drift error to also verify that retry/failover
	// helpers never mistake a BeforeSend rejection for a transient transport EOF.
	errPolicyDrift := fmt.Errorf("policy drift detected while reloading config: %w", io.EOF)
	var beforeSendCalls atomic.Int32

	_, err := eng.RunRound(context.Background(), RoundRequest{
		AuditID:         "aud_before_send_retry",
		AttemptID:       "att_retry_1",
		Round:           1,
		ReviewerAlias:   "reviewer-retry",
		Target:          primaryModel,
		FallbackTargets: []types.ModelConfig{fallbackModel},
		AllowFailover:   true,
		SystemPrompt:    "Return strict JSON.",
		UserPrompt:      "Analyze snapshot.",
		ColdStart:       true,
		DisableTools:    true,
		MaxTurns:        2,
		CostLedger:      ledger,
		BeforeSend: func(ctx context.Context) error {
			if beforeSendCalls.Add(1) >= 2 {
				return errPolicyDrift
			}
			return nil
		},
	}, nil)
	if err == nil {
		t.Fatalf("expected BeforeSend policy-drift error before transient retry, got nil")
	}
	if !errors.Is(err, errPolicyDrift) {
		t.Fatalf("expected error wrapping %q, got %v", errPolicyDrift, err)
	}
	if !errors.Is(err, ErrBeforeSendAborted) {
		t.Fatalf("expected ErrBeforeSendAborted, got %v", err)
	}
	if errors.Is(err, context.Canceled) {
		t.Fatalf("BeforeSend drift error must not appear as context.Canceled: %v", err)
	}
	if IsFailoverEligible(err) {
		t.Fatalf("BeforeSend drift error wrapping io.EOF must still not be failover-eligible: %v", err)
	}
	if got := primaryCalls.Load(); got != 1 {
		t.Fatalf("primary HTTP calls = %d, want 1 (retry must never be sent)", got)
	}
	if got := fallbackCalls.Load(); got != 0 {
		t.Fatalf("fallback HTTP calls = %d, want 0 (no failover on policy drift)", got)
	}
	if got := beforeSendCalls.Load(); got != 2 {
		t.Fatalf("BeforeSend calls = %d, want 2 (attempt 1 pass + retry abort, no further retries)", got)
	}

	snap := ledger.Snapshot()
	if snap.ReservedUSD != 0 {
		t.Fatalf("expected ReservedUSD=0 after aborted retry release, got %v (entries=%+v)", snap.ReservedUSD, snap.Entries)
	}
	if len(snap.Entries) != 2 {
		t.Fatalf("expected 2 cost ledger entries (attempt 1 uncertain + aborted retry released), got %d: %+v", len(snap.Entries), snap.Entries)
	}
	if snap.Entries[0].Status != "uncertain" {
		t.Fatalf("entry[0] status = %q, want uncertain (attempt 1 hit HTTP 429)", snap.Entries[0].Status)
	}
	if snap.Entries[1].Status != "released" {
		t.Fatalf("entry[1] status = %q, want released (aborted retry never hit wire)", snap.Entries[1].Status)
	}
	if snap.UncertainUSD != snap.Entries[0].ReservedUSD {
		t.Fatalf("UncertainUSD = %v, want only attempt 1 reserved amount %v", snap.UncertainUSD, snap.Entries[0].ReservedUSD)
	}
}

func TestBeforeSendChecksFailoverCandidateAndAbortsBeforeSend(t *testing.T) {
	var primaryCalls atomic.Int32
	primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryCalls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"primary unavailable"}`))
	}))
	defer primarySrv.Close()

	var fallback1Calls atomic.Int32
	fallback1Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallback1Calls.Add(1)
		t.Errorf("fallback 1 must never be transmitted when BeforeSend rejects")
		w.WriteHeader(http.StatusOK)
	}))
	defer fallback1Srv.Close()

	var fallback2Calls atomic.Int32
	fallback2Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallback2Calls.Add(1)
		t.Errorf("fallback 2 must never be attempted after BeforeSend aborts on fallback 1")
		w.WriteHeader(http.StatusOK)
	}))
	defer fallback2Srv.Close()

	pricing := types.ModelPricing{InputPer1M: 1.0, OutputPer1M: 2.0}
	cfg := config.DefaultConfig()
	cfg.Providers = map[string]config.ProviderConfig{
		"primary_prov": {
			Type:                  config.ProviderTypeOpenAICompat,
			BaseURL:               primarySrv.URL,
			APIKey:                "test-key",
			APIFormat:             config.APIFormatOpenAIChat,
			RequestTimeoutSeconds: 10,
			Pricing:               map[string]types.ModelPricing{"gpt-primary": pricing},
		},
		"fallback1_prov": {
			Type:                  config.ProviderTypeOpenAICompat,
			BaseURL:               fallback1Srv.URL,
			APIKey:                "test-key",
			APIFormat:             config.APIFormatOpenAIChat,
			RequestTimeoutSeconds: 10,
			Pricing:               map[string]types.ModelPricing{"gpt-fb1": pricing},
		},
		"fallback2_prov": {
			Type:                  config.ProviderTypeOpenAICompat,
			BaseURL:               fallback2Srv.URL,
			APIKey:                "test-key",
			APIFormat:             config.APIFormatOpenAIChat,
			RequestTimeoutSeconds: 10,
			Pricing:               map[string]types.ModelPricing{"gpt-fb2": pricing},
		},
	}
	primaryModel := types.ModelConfig{Alias: "primary", Provider: "primary_prov", Model: "gpt-primary", APIFormat: config.APIFormatOpenAIChat, Pricing: &pricing}
	fb1Model := types.ModelConfig{Alias: "fb1", Provider: "fallback1_prov", Model: "gpt-fb1", APIFormat: config.APIFormatOpenAIChat, Pricing: &pricing}
	fb2Model := types.ModelConfig{Alias: "fb2", Provider: "fallback2_prov", Model: "gpt-fb2", APIFormat: config.APIFormatOpenAIChat, Pricing: &pricing}

	eng := NewMultiProviderEngine(cfg, prompts.NewBuilder(""))
	eng.maxHTTPRetries = 0

	ledger := NewCostLedger(5.0, nil)
	errPolicyDrift := errors.New("workspace policy changed before failover send")
	var beforeSendCalls atomic.Int32

	_, err := eng.RunRound(context.Background(), RoundRequest{
		AuditID:         "aud_before_send_failover",
		AttemptID:       "att_fo_1",
		Round:           1,
		ReviewerAlias:   "reviewer-fo",
		Target:          primaryModel,
		FallbackTargets: []types.ModelConfig{fb1Model, fb2Model},
		AllowFailover:   true,
		SystemPrompt:    "Return strict JSON.",
		UserPrompt:      "Analyze snapshot.",
		ColdStart:       true,
		DisableTools:    true,
		MaxTurns:        2,
		CostLedger:      ledger,
		BeforeSend: func(ctx context.Context) error {
			if beforeSendCalls.Add(1) >= 2 {
				return errPolicyDrift
			}
			return nil
		},
	}, nil)
	if err == nil {
		t.Fatalf("expected BeforeSend policy-drift error before failover send, got nil")
	}
	if !errors.Is(err, errPolicyDrift) || !errors.Is(err, ErrBeforeSendAborted) {
		t.Fatalf("expected error wrapping policy drift and ErrBeforeSendAborted, got %v", err)
	}
	if primaryCalls.Load() != 1 || fallback1Calls.Load() != 0 || fallback2Calls.Load() != 0 {
		t.Fatalf("unexpected HTTP calls: primary=%d fb1=%d fb2=%d (want 1, 0, 0)", primaryCalls.Load(), fallback1Calls.Load(), fallback2Calls.Load())
	}
	if beforeSendCalls.Load() != 2 {
		t.Fatalf("BeforeSend calls = %d, want 2", beforeSendCalls.Load())
	}
	snap := ledger.Snapshot()
	if snap.ReservedUSD != 0 {
		t.Fatalf("expected ReservedUSD=0 after failover BeforeSend abort, got %v", snap.ReservedUSD)
	}
	if len(snap.Entries) != 2 || snap.Entries[1].Status != "released" {
		t.Fatalf("expected fallback 1 reservation to be released, got entries=%+v", snap.Entries)
	}
}
