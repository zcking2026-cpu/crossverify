package orchestrator

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/prompts"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func TestIntelModelReasoningCrossFamilyMultiModelRebuttalAndNoveltyCache(t *testing.T) {
	ws := t.TempDir()
	writeFile := func(rel, content string) {
		t.Helper()
		full := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	writeFile("go.mod", "module example.com/orders\n\ngo 1.24\n")
	writeFile("pkg/orders/handler.go", `package orders

import "net/http"

func CreateOrder(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusCreated)
}
`)
	writeFile("pkg/orders/secret.env", "API_TOKEN=super-secret-value\n")

	var (
		mu             sync.Mutex
		calledModels   []string
		rebuttalCalls  atomic.Int32
		totalHTTPCalls atomic.Int32
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		totalHTTPCalls.Add(1)
		var wire struct {
			Model    string `json:"model"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(raw, &wire)

		mu.Lock()
		calledModels = append(calledModels, wire.Model)
		mu.Unlock()

		isRebuttal := false
		for _, m := range wire.Messages {
			if strings.Contains(m.Content, "# Bounded Evidence Rebuttal") || strings.Contains(m.Content, `"rebuttals"`) {
				isRebuttal = true
				break
			}
		}

		var content string
		switch {
		case isRebuttal:
			rebuttalCalls.Add(1)
			content = `{"rebuttals":[
				{"target_id":"m1","stance":"REFINE","rationale":"Confirmed handler lacks idempotency key check on POST creation","evidence_refs":["pkg/orders/handler.go:5"]},
				{"target_id":"m2","stance":"CHALLENGE","rationale":"Should be dropped because ref is denied","evidence_refs":["pkg/orders/secret.env:1"]}
			]}`
		case wire.Model == "gpt-reviewer":
			content = `{"opportunities":[
				{"id":"m1","perspective":"functional_completeness","title":"Add idempotency key for CreateOrder","what_is_missing":"Idempotency key check in CreateOrder","why_it_matters":"POST /orders retries can duplicate orders","affected_workflow":"order_creation","consequence_if_unresolved":"Duplicate order records under network retries","recommended_solution":"Require Idempotency-Key header and deduplicate by key","estimated_cost":"low","expected_benefit":"Safe client retries without duplicate billing","evidence_refs":["pkg/orders/handler.go:5"],"epistemic_tier":"INFERRED","user_value":4,"engineering_impact":4,"implementation_cost":2,"technical_risk":2,"confidence":0.85}
			]}`
		default:
			content = `{"opportunities":[
				{"id":"m2","perspective":"reliability","title":"Validate Content-Type and request body bounds","what_is_missing":"Request payload validation in CreateOrder","why_it_matters":"CreateOrder ignores malformed request bodies","affected_workflow":"order_creation","consequence_if_unresolved":"Invalid payloads return 201 Created instead of 400","recommended_solution":"Decode and validate JSON body with MaxBytesReader","estimated_cost":"low","expected_benefit":"Fail fast on malformed requests","evidence_refs":["pkg/orders/handler.go:5"],"epistemic_tier":"STRONGLY_SUPPORTED","user_value":4,"engineering_impact":4,"implementation_cost":2,"technical_risk":1,"confidence":0.90}
			]}`
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"finish_reason": "stop",
				"message": map[string]any{
					"role":    "assistant",
					"content": content,
				},
			}},
			"usage": map[string]any{
				"prompt_tokens":     120,
				"completion_tokens": 50,
				"total_tokens":      170,
			},
		})
	}))
	defer srv.Close()

	sessionsDir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Providers = map[string]config.ProviderConfig{
		"mockprov": {
			Type:                  config.ProviderTypeOpenAICompat,
			BaseURL:               srv.URL,
			APIKey:                "test-key",
			APIFormat:             config.APIFormatOpenAIChat,
			RequestTimeoutSeconds: 5,
		},
	}
	// Configure 3 families: Anthropic (same as caller), OpenAI, Google.
	cfg.Models = []types.ModelConfig{
		{
			Alias:     "claude-same",
			Family:    "anthropic",
			Engine:    "multi-provider",
			Provider:  "mockprov",
			Model:     "claude-same-family",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{InputPer1M: 1, OutputPer1M: 2, FixedPerCallUSD: 0.001},
		},
		{
			Alias:     "openai-rev",
			Family:    "openai",
			Engine:    "multi-provider",
			Provider:  "mockprov",
			Model:     "gpt-reviewer",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{InputPer1M: 1, OutputPer1M: 2, FixedPerCallUSD: 0.001},
		},
		{
			Alias:     "gemini-rev",
			Family:    "google",
			Engine:    "multi-provider",
			Provider:  "mockprov",
			Model:     "gemini-reviewer",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{InputPer1M: 1, OutputPer1M: 2, FixedPerCallUSD: 0.001},
		},
	}

	eng := engine.NewMultiProviderEngine(cfg, prompts.NewBuilder(""))
	reg := engine.NewRegistry()
	eng.RegisterAliases(reg)
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	svc := New(cfg, store, reg, prompts.NewBuilder(""))

	// 1. Deep multi-model discovery with Anthropic host client -> MUST skip claude-same,
	// consult both openai-rev and gemini-rev independently, and run 1 bounded rebuttal pass.
	resp1, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
		Action:         transport.ProjectActionDiscover,
		WorkspacePath:  ws,
		UseModel:       true,
		ReasoningDepth: types.WorkflowDepthDeep,
		CostBudgetUSD:  5.0,
		Detail:         "full",
	}, "claude-code", nil)
	if err != nil {
		t.Fatalf("ProjectWithHost(discover, deep, use_model=true): %v", err)
	}
	if resp1.ModelReasoning == nil {
		t.Fatalf("expected ModelReasoning summary in response")
	}
	if resp1.ModelReasoning.ReusedCachedSynthesis {
		t.Fatalf("first model reasoning call should not report ReusedCachedSynthesis=true")
	}
	if len(resp1.ModelReasoning.IndependentAnalyses) != 2 {
		t.Fatalf("expected 2 independent cross-family models consulted, got %+v", resp1.ModelReasoning.IndependentAnalyses)
	}
	mu.Lock()
	for _, m := range calledModels {
		if m == "claude-same-family" {
			mu.Unlock()
			t.Fatalf("same-family anthropic model should not have been called when host is claude-code; called=%v", calledModels)
		}
	}
	mu.Unlock()

	if rebuttalCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 bounded rebuttal call, got %d", rebuttalCalls.Load())
	}
	// Only the grounded non-denied rebuttal must survive (the secret.env rebuttal must be dropped!).
	if len(resp1.ModelReasoning.Rebuttals) != 1 {
		t.Fatalf("expected exactly 1 grounded non-denied rebuttal, got %+v", resp1.ModelReasoning.Rebuttals)
	}
	if resp1.ModelReasoning.Rebuttals[0].Stance != "REFINE" {
		t.Fatalf("unexpected surviving rebuttal: %+v", resp1.ModelReasoning.Rebuttals[0])
	}
	if resp1.ModelReasoning.SynthesisGuidance == "" || resp1.ModelReasoning.Mode != "independent_multi_model" {
		t.Fatalf("expected SynthesisGuidance and Mode=independent_multi_model: %+v", resp1.ModelReasoning)
	}
	// Verify model-inferred opportunities are clearly tagged with SourceKind="model_inference"
	// and never falsely elevated to confirmed_defect.
	foundModelOpp := false
	for _, opp := range resp1.Opportunities {
		if opp.SourceKind == "model_inference" {
			foundModelOpp = true
			if opp.Classification == types.DiscoveryConfirmedDefect {
				t.Fatalf("model_inference opportunity must NEVER be classified as confirmed_defect: %+v", opp)
			}
		}
	}
	if !foundModelOpp {
		t.Fatalf("expected model-inferred opportunities tagged with SourceKind=model_inference, got %+v", resp1.Opportunities)
	}

	callsAfterFirst := totalHTTPCalls.Load()

	// 2. Identical second call with NO new code/graph information MUST reuse cached synthesis
	// with ZERO additional HTTP calls!
	resp2, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
		Action:         transport.ProjectActionDiscover,
		WorkspacePath:  ws,
		UseModel:       true,
		ReasoningDepth: types.WorkflowDepthDeep,
		CostBudgetUSD:  5.0,
		Detail:         "full",
	}, "claude-code", nil)
	if err != nil {
		t.Fatalf("second ProjectWithHost(discover, deep, use_model=true): %v", err)
	}
	if totalHTTPCalls.Load() != callsAfterFirst {
		t.Fatalf("expected 0 new HTTP calls on unchanged novelty key; before=%d after=%d", callsAfterFirst, totalHTTPCalls.Load())
	}
	if resp2.ModelReasoning == nil || !resp2.ModelReasoning.ReusedCachedSynthesis {
		t.Fatalf("expected ReusedCachedSynthesis=true on repeated identical call, got %+v", resp2.ModelReasoning)
	}

	// 3. Mutate live workspace file and re-sync -> novelty key changes, triggering fresh model calls!
	writeFile("pkg/orders/handler.go", `package orders

import "net/http"

func CreateOrder(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.WriteHeader(http.StatusCreated)
}
`)
	if _, err := svc.Project(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionSync,
		WorkspacePath: ws,
	}, nil); err != nil {
		t.Fatalf("Project(sync) after file mutation: %v", err)
	}

	resp3, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
		Action:         transport.ProjectActionDiscover,
		WorkspacePath:  ws,
		UseModel:       true,
		ReasoningDepth: types.WorkflowDepthDeep,
		CostBudgetUSD:  5.0,
		Detail:         "full",
	}, "claude-code", nil)
	if err != nil {
		t.Fatalf("third ProjectWithHost after code change: %v", err)
	}
	if totalHTTPCalls.Load() <= callsAfterFirst {
		t.Fatalf("expected fresh HTTP calls after code mutation & sync; before=%d after=%d", callsAfterFirst, totalHTTPCalls.Load())
	}
	if resp3.ModelReasoning == nil || resp3.ModelReasoning.ReusedCachedSynthesis {
		t.Fatalf("expected fresh (non-cached) ModelReasoning after code mutation, got %+v", resp3.ModelReasoning)
	}
}
