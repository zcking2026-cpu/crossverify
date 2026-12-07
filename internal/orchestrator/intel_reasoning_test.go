package orchestrator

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
	"crossverify/internal/engine"
	"crossverify/internal/intel"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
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

func TestIntelModelReasoningDriftBypassesCacheAndPreservesLiveStaticScan(t *testing.T) {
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
	writeFile("go.mod", "module example.com/f001drift\n\ngo 1.24\n")
	writeFile("pkg/work/worker.go", `package work

// HandleTask processes work items.
func HandleTask(id string) string {
	if id == "" {
		panic("not implemented")
	}
	return id
}
`)

	var httpCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)

		var content string
		switch {
		case strings.Contains(body, "# Discovery Request"):
			content = `{"opportunities":[
				{"id":"model-disc-1","perspective":"reliability","title":"Add structured logging in HandleTask","what_is_missing":"Structured logging","why_it_matters":"Improves diagnostics","affected_workflow":"worker","consequence_if_unresolved":"Opaque failures","recommended_solution":"Log task ID","estimated_cost":"low","expected_benefit":"Better observability","evidence_refs":["pkg/work/worker.go:4"],"epistemic_tier":"INFERRED","user_value":3,"engineering_impact":3,"implementation_cost":1,"technical_risk":1,"confidence":0.8}
			]}`
		case strings.Contains(body, "ProjectUnderstanding"):
			content = `{"purpose_summary":"Worker module","inferred_requirements":[{"id":"u1","statement":"HandleTask validates non-empty IDs","epistemic_tier":"INFERRED","evidence_refs":["pkg/work/worker.go"]}]}`
		default:
			content = `{"dimension_updates":{"existing_behavior":{"summary":"Worker processes task IDs","severity":"low","epistemic_tier":"INFERRED","evidence_refs":["pkg/work/worker.go"]}},"requirement_conflicts":[{"id":"c1","summary":"Empty ID behavior changed","evidence_refs":["pkg/work/worker.go:4"],"epistemic_tier":"INFERRED"}]}`
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"finish_reason": "stop",
				"message":       map[string]any{"role": "assistant", "content": content},
			}},
			"usage": map[string]any{"prompt_tokens": 80, "completion_tokens": 30, "total_tokens": 110},
		})
	}))
	defer srv.Close()

	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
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
	cfg.Models = []types.ModelConfig{{
		Alias:     "openai-rev",
		Family:    "openai",
		Engine:    "multi-provider",
		Provider:  "mockprov",
		Model:     "gpt-rev",
		APIFormat: config.APIFormatOpenAIChat,
		Pricing:   &types.ModelPricing{InputPer1M: 1, OutputPer1M: 2, FixedPerCallUSD: 0.001},
	}}
	eng := engine.NewMultiProviderEngine(cfg, prompts.NewBuilder(""))
	reg := engine.NewRegistry()
	eng.RegisterAliases(reg)
	svc := New(cfg, store, reg, prompts.NewBuilder(""))

	hasStubOpp := func(opps []types.DiscoveryOpportunity) bool {
		for _, o := range opps {
			if strings.Contains(o.ID, "stub_impl") {
				return true
			}
		}
		return false
	}

	// 1. Initial discover with use_model=true: detects static stub_impl and populates cache.
	d1, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		CallerFamily:  "anthropic",
		UseModel:      true,
		CostBudgetUSD: 5.0,
		Detail:        "full",
	}, "", nil)
	if err != nil {
		t.Fatalf("initial discover: %v", err)
	}
	if !hasStubOpp(d1.Opportunities) {
		t.Fatalf("expected static stub_impl opportunity in initial scan, got %+v", d1.Opportunities)
	}
	if d1.ModelReasoning == nil || d1.ModelReasoning.ReusedCachedSynthesis {
		t.Fatalf("expected fresh synthesis on first discover, got %+v", d1.ModelReasoning)
	}
	callsAfterD1 := httpCalls.Load()

	// 2. Repeated identical discover without drift hits cache (0 HTTP calls).
	d2, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		CallerFamily:  "anthropic",
		UseModel:      true,
		CostBudgetUSD: 5.0,
		Detail:        "full",
	}, "", nil)
	if err != nil {
		t.Fatalf("cached discover: %v", err)
	}
	if httpCalls.Load() != callsAfterD1 || d2.ModelReasoning == nil || !d2.ModelReasoning.ReusedCachedSynthesis {
		t.Fatalf("expected cache hit with 0 HTTP calls, calls=%d->%d reasoning=%+v", callsAfterD1, httpCalls.Load(), d2.ModelReasoning)
	}

	// Also populate understand & impact caches while clean.
	u1, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionUnderstand,
		WorkspacePath: ws,
		CallerFamily:  "anthropic",
		UseModel:      true,
		CostBudgetUSD: 5.0,
		Detail:        "full",
	}, "", nil)
	if err != nil || u1.Understanding == nil || u1.Understanding.InventoryDrifted {
		t.Fatalf("initial understand failed: err=%v u=%+v", err, u1)
	}
	imp1, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionImpact,
		WorkspacePath: ws,
		TargetPaths:   []string{"pkg/work/worker.go"},
		CallerFamily:  "anthropic",
		UseModel:      true,
		CostBudgetUSD: 5.0,
		Detail:        "full",
	}, "", nil)
	if err != nil || imp1.Impact == nil || imp1.Impact.InventoryDrifted {
		t.Fatalf("initial impact failed: err=%v imp=%+v", err, imp1)
	}

	// Verify model-only cache merge preserves fresh static facts when replayed on clean graph.
	pol, err := config.ResolveWorkspacePolicyStrict(cfg, ws)
	if err != nil {
		t.Fatalf("ResolveWorkspacePolicyStrict: %v", err)
	}
	liveSB, err := sandbox.New(filepath.FromSlash(pol.CanonicalWorkspace), nil, pol.DenyGlobs)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	rec, err := svc.KnowledgeStore().Load(pol.WorkspaceHash)
	if err != nil || rec == nil || rec.Graph == nil {
		t.Fatalf("KnowledgeStore.Load: rec=%v err=%v", rec, err)
	}
	freshU := types.CloneProjectUnderstanding(*u1.Understanding)
	freshU.ConfirmedFacts = []types.UnderstandingClaim{{
		ID:            "fact:live:fresh",
		Statement:     "Fresh static confirmed fact preserved",
		EpistemicTier: types.EpistemicConfirmed,
		SourceKind:    "ast_code",
		EvidenceRefs:  []string{"pkg/work/worker.go"},
	}}
	replayedU, uSum, _, okU := replayCachedUnderstanding(liveSB, rec.Graph, transport.ProjectRequest{Action: transport.ProjectActionUnderstand}, "anthropic", "k-u", freshU, cachedReasoningEntry{
		modelOutputs: []cachedModelOutput{{
			target:  cfg.Models[0],
			rawText: `{"purpose_summary":"Cached model delta summary","inferred_requirements":[{"id":"u1","statement":"Model inferred req","epistemic_tier":"INFERRED","evidence_refs":["pkg/work/worker.go"]}]}`,
		}},
	})
	if !okU || uSum == nil || !uSum.ReusedCachedSynthesis {
		t.Fatalf("expected replayCachedUnderstanding to succeed, ok=%v sum=%+v", okU, uSum)
	}
	if len(replayedU.ConfirmedFacts) != 1 || replayedU.ConfirmedFacts[0].ID != "fact:live:fresh" {
		t.Fatalf("cached understanding replay overwrote fresh ConfirmedFacts: %+v", replayedU.ConfirmedFacts)
	}

	freshImp := types.CloneSystemImpactReport(*imp1.Impact)
	freshImp.RelatedModules.Summary = "Fresh live static module summary"
	replayedImp, impSum, _, okImp := replayCachedImpact(liveSB, rec.Graph, transport.ProjectRequest{Action: transport.ProjectActionImpact}, "anthropic", "k-i", freshImp, cachedReasoningEntry{
		modelOutputs: []cachedModelOutput{{
			target:  cfg.Models[0],
			rawText: `{"requirement_conflicts":[{"id":"c1","summary":"Cached model conflict","evidence_refs":["pkg/work/worker.go:4"],"epistemic_tier":"INFERRED"}]}`,
		}},
	})
	if !okImp || impSum == nil || !impSum.ReusedCachedSynthesis {
		t.Fatalf("expected replayCachedImpact to succeed, ok=%v sum=%+v", okImp, impSum)
	}
	if replayedImp.RelatedModules.Summary != "Fresh live static module summary" {
		t.Fatalf("cached impact replay overwrote fresh static RelatedModules.Summary: %q", replayedImp.RelatedModules.Summary)
	}

	// 3. Remove the stub on disk WITHOUT calling sync!
	writeFile("pkg/work/worker.go", `package work

// HandleTask processes work items cleanly.
func HandleTask(id string) string {
	if id == "" {
		return "default"
	}
	return id
}
`)

	callsBeforeDrifted := httpCalls.Load()
	d3, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		CallerFamily:  "anthropic",
		UseModel:      true,
		CostBudgetUSD: 5.0,
		Detail:        "full",
	}, "", nil)
	if err != nil {
		t.Fatalf("discover after live stub removal without sync: %v", err)
	}
	if hasStubOpp(d3.Opportunities) {
		t.Fatalf("removed stub_impl opportunity was resurrected from cache! opps=%+v", d3.Opportunities)
	}
	if d3.ModelReasoning == nil || d3.ModelReasoning.ReusedCachedSynthesis {
		t.Fatalf("expected live drift to bypass cache read, got %+v", d3.ModelReasoning)
	}
	if httpCalls.Load() <= callsBeforeDrifted {
		t.Fatalf("expected fresh HTTP call on drifted workspace, calls=%d->%d", callsBeforeDrifted, httpCalls.Load())
	}

	// Repeat discover while still drifted (without sync): cache write MUST also have been skipped!
	callsBeforeDrifted2 := httpCalls.Load()
	d4, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		CallerFamily:  "anthropic",
		UseModel:      true,
		CostBudgetUSD: 5.0,
		Detail:        "full",
	}, "", nil)
	if err != nil {
		t.Fatalf("second drifted discover: %v", err)
	}
	if d4.ModelReasoning == nil || d4.ModelReasoning.ReusedCachedSynthesis || httpCalls.Load() <= callsBeforeDrifted2 {
		t.Fatalf("expected drifted workspace to skip cache write as well, calls=%d->%d reasoning=%+v", callsBeforeDrifted2, httpCalls.Load(), d4.ModelReasoning)
	}

	// 4. Verify understand and impact also preserve live drift / downgrade signals and bypass stale cache!
	u2, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionUnderstand,
		WorkspacePath: ws,
		CallerFamily:  "anthropic",
		UseModel:      true,
		CostBudgetUSD: 5.0,
		Detail:        "full",
	}, "", nil)
	if err != nil {
		t.Fatalf("understand after drift without sync: %v", err)
	}
	if u2.Understanding == nil || !u2.Understanding.InventoryDrifted {
		t.Fatalf("expected live InventoryDrifted=true preserved on understand, got %+v", u2.Understanding)
	}
	if u2.ModelReasoning == nil || u2.ModelReasoning.ReusedCachedSynthesis {
		t.Fatalf("expected understand cache bypassed on drift, got %+v", u2.ModelReasoning)
	}

	imp2, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionImpact,
		WorkspacePath: ws,
		TargetPaths:   []string{"pkg/work/worker.go"},
		CallerFamily:  "anthropic",
		UseModel:      true,
		CostBudgetUSD: 5.0,
		Detail:        "full",
	}, "", nil)
	if err != nil {
		t.Fatalf("impact after drift without sync: %v", err)
	}
	if imp2.Impact == nil || !imp2.Impact.InventoryDrifted || imp2.Impact.ClosureVerified {
		t.Fatalf("expected live InventoryDrifted=true & ClosureVerified=false preserved on impact, got %+v", imp2.Impact)
	}
	if imp2.ModelReasoning == nil || imp2.ModelReasoning.ReusedCachedSynthesis {
		t.Fatalf("expected impact cache bypassed on drift, got %+v", imp2.ModelReasoning)
	}
}

func TestIntelModelReasoningExhaustedWorkspaceBudgetCeilingPreflight(t *testing.T) {
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/f002budget\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(ws, "pkg"), 0o755); err != nil {
		t.Fatalf("mkdir pkg: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "pkg", "app.go"), []byte("package pkg\n\nfunc Run() int { return 1 }\n"), 0o600); err != nil {
		t.Fatalf("write pkg/app.go: %v", err)
	}

	var httpCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"finish_reason": "stop",
				"message": map[string]any{
					"role":    "assistant",
					"content": `{"opportunities":[{"id":"m1","perspective":"reliability","title":"Validate Run inputs","what_is_missing":"Input check","why_it_matters":"Safety","affected_workflow":"run","consequence_if_unresolved":"Bad state","recommended_solution":"Validate args","estimated_cost":"low","expected_benefit":"Safer execution","evidence_refs":["pkg/app.go:3"],"epistemic_tier":"INFERRED","user_value":3,"engineering_impact":3,"implementation_cost":1,"technical_risk":1,"confidence":0.8}]}`,
				},
			}},
			"usage": map[string]any{"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
		})
	}))
	defer srv.Close()

	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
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
	cfg.Models = []types.ModelConfig{{
		Alias:     "openai-rev",
		Family:    "openai",
		Engine:    "multi-provider",
		Provider:  "mockprov",
		Model:     "gpt-rev",
		APIFormat: config.APIFormatOpenAIChat,
		// Each call costs ~0.001 + token cost, and pre-call reservation upper bound exceeds remaining ceiling.
		Pricing: &types.ModelPricing{InputPer1M: 1, OutputPer1M: 2, FixedPerCallUSD: 0.001},
	}}
	eng := engine.NewMultiProviderEngine(cfg, prompts.NewBuilder(""))
	reg := engine.NewRegistry()
	eng.RegisterAliases(reg)
	svc := New(cfg, store, reg, prompts.NewBuilder(""))

	// 1. Run once with budget 0.05 to populate cache AND persist workspace BudgetUSD=0.05.
	_, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	const ceilingUSD = 0.05
	r1, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		CallerFamily:  "anthropic",
		UseModel:      true,
		CostBudgetUSD: ceilingUSD,
		Detail:        "full",
	}, "", nil)
	if err != nil {
		t.Fatalf("initial discover: %v", err)
	}
	if r1.CostLedger == nil || r1.CostLedger.BudgetUSD != ceilingUSD {
		t.Fatalf("expected persisted BudgetUSD=%v, got %+v", ceilingUSD, r1.CostLedger)
	}
	// Exhaust the stored 0.05 workspace ceiling cleanly via durable ledger reserve+settle.
	canonWS, _, _ := config.WorkspaceIdentity(ws)
	remaining := ceilingUSD - r1.CostLedger.SpentUSD
	if remaining > 0 {
		resEntry, _, rerr := svc.KnowledgeStore().ReserveBudget(wsHash, canonWS, ceilingUSD, false, types.CostEntry{
			ReservationID: "res_exhaust_ceiling",
			OwnerPID:      os.Getpid(),
			Provider:      "mockprov",
			Model:         "gpt-rev",
			ReservedUSD:   remaining,
			Status:        "reserved",
			RecordedAt:    time.Now().UTC(),
		})
		if rerr != nil {
			t.Fatalf("ReserveBudget to exhaust ceiling: %v", rerr)
		}
		if _, _, serr := svc.KnowledgeStore().SettleBudget(wsHash, resEntry.ReservationID, remaining, true, true); serr != nil {
			t.Fatalf("SettleBudget to exhaust ceiling: %v", serr)
		}
	}

	callsBeforeExhausted := httpCalls.Load()

	// 2a. Omitted req.CostBudgetUSD (0) MUST NOT reuse cache and MUST fail closed with ErrCostBudgetExceeded and 0 HTTP calls!
	_, errZero := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		CallerFamily:  "anthropic",
		UseModel:      true,
		CostBudgetUSD: 0,
	}, "", nil)
	if !errors.Is(errZero, engine.ErrCostBudgetExceeded) {
		t.Fatalf("expected ErrCostBudgetExceeded with omitted CostBudgetUSD when stored workspace ceiling exhausted, got %v", errZero)
	}
	if httpCalls.Load() != callsBeforeExhausted {
		t.Fatalf("exhausted workspace ceiling (omitted budget) triggered unexpected HTTP call")
	}

	// 2b. Higher req.CostBudgetUSD (10.0 > stored 0.005) MUST ALSO NOT reuse cache and MUST fail closed with ErrCostBudgetExceeded and 0 HTTP calls!
	_, errHigher := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		CallerFamily:  "anthropic",
		UseModel:      true,
		CostBudgetUSD: 10.0,
	}, "", nil)
	if !errors.Is(errHigher, engine.ErrCostBudgetExceeded) {
		t.Fatalf("expected ErrCostBudgetExceeded with higher CostBudgetUSD (10.0 > 0.005) when stored ceiling exhausted, got %v", errHigher)
	}
	if httpCalls.Load() != callsBeforeExhausted {
		t.Fatalf("exhausted workspace ceiling (higher budget) triggered unexpected HTTP call")
	}
}

func TestIntelModelReasoningRebuttalStrictPeerClaimValidation(t *testing.T) {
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
	writeFile("go.mod", "module example.com/rebuttalcheck\n\ngo 1.24\n")
	writeFile("pkg/auth/guard.go", `package auth

func CheckRole(role string) bool {
	return role == "admin"
}
`)
	writeFile("pkg/orders/handler.go", `package orders

import "example.com/rebuttalcheck/pkg/auth"

func CreateOrder(role string) bool {
	return auth.CheckRole(role)
}
`)
	writeFile("pkg/billing/invoice.go", `package billing

func EmitInvoice(id string) string {
	return id
}
`)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var wire struct {
			Model    string `json:"model"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(raw, &wire)

		isRebuttal := false
		for _, m := range wire.Messages {
			if strings.Contains(m.Content, "# Bounded Evidence Rebuttal") {
				isRebuttal = true
				break
			}
		}

		var content string
		switch {
		case isRebuttal:
			content = `{"rebuttals":[
				{"target_id":"invented-claim-id","stance":"CHALLENGE","rationale":"Invented target ID should be dropped","evidence_refs":["pkg/orders/handler.go:5"]},
				{"target_id":"m1","stance":"CHALLENGE","rationale":"Unrelated module file should be dropped","evidence_refs":["pkg/billing/invoice.go:3"]},
				{"target_id":"m1","stance":"REFINE","rationale":"Direct claim file tie should be retained","evidence_refs":["pkg/orders/handler.go:5"]},
				{"target_id":"m1","stance":"CORROBORATE","rationale":"Imported neighbor module tie should be retained","evidence_refs":["pkg/auth/guard.go:3"]}
			]}`
		case wire.Model == "gpt-reviewer":
			content = `{"opportunities":[
				{"id":"m1","perspective":"functional_completeness","title":"Check role permissions on CreateOrder","what_is_missing":"Fine-grained role check","why_it_matters":"Authorization","affected_workflow":"orders","consequence_if_unresolved":"Over-privileged callers","recommended_solution":"Verify scopes","estimated_cost":"low","expected_benefit":"Tighter access control","evidence_refs":["pkg/orders/handler.go:5"],"epistemic_tier":"INFERRED","user_value":4,"engineering_impact":4,"implementation_cost":2,"technical_risk":2,"confidence":0.85}
			]}`
		default:
			content = `{"opportunities":[
				{"id":"m2","perspective":"reliability","title":"Add idempotency to EmitInvoice","what_is_missing":"Invoice dedup","why_it_matters":"Avoid duplicate billing","affected_workflow":"billing","consequence_if_unresolved":"Duplicate charges","recommended_solution":"Track invoice key","estimated_cost":"low","expected_benefit":"Safe retries","evidence_refs":["pkg/billing/invoice.go:3"],"epistemic_tier":"INFERRED","user_value":4,"engineering_impact":4,"implementation_cost":2,"technical_risk":1,"confidence":0.85}
			]}`
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"finish_reason": "stop",
				"message":       map[string]any{"role": "assistant", "content": content},
			}},
			"usage": map[string]any{"prompt_tokens": 100, "completion_tokens": 40, "total_tokens": 140},
		})
	}))
	defer srv.Close()

	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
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
	cfg.Models = []types.ModelConfig{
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
	svc := New(cfg, store, reg, prompts.NewBuilder(""))

	resp, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
		Action:         transport.ProjectActionDiscover,
		WorkspacePath:  ws,
		CallerFamily:   "anthropic",
		UseModel:       true,
		ReasoningDepth: types.WorkflowDepthDeep,
		CostBudgetUSD:  5.0,
		Detail:         "full",
	}, "", nil)
	if err != nil {
		t.Fatalf("ProjectWithHost(discover, deep): %v", err)
	}
	if resp.ModelReasoning == nil {
		t.Fatalf("expected ModelReasoning")
	}
	if len(resp.ModelReasoning.Rebuttals) != 2 {
		t.Fatalf("expected exactly 2 claim-tied rebuttals (direct + import neighbor) and invented/unrelated dropped, got %+v", resp.ModelReasoning.Rebuttals)
	}
	for _, rb := range resp.ModelReasoning.Rebuttals {
		if rb.TargetID != "m1" {
			t.Fatalf("unexpected non-peer TargetID survived: %+v", rb)
		}
		for _, ref := range rb.EvidenceRefs {
			if strings.Contains(ref, "billing/invoice.go") {
				t.Fatalf("unrelated module citation survived rebuttal validation: %+v", rb)
			}
		}
	}

	// Verify direct fallback parseAndValidateRebuttals also enforces nonexistent-on-disk + peer-claim validation.
	pol, _ := config.ResolveWorkspacePolicyStrict(cfg, ws)
	liveSB, _ := sandbox.New(filepath.FromSlash(pol.CanonicalWorkspace), nil, pol.DenyGlobs)
	rec, _ := svc.KnowledgeStore().Load(pol.WorkspaceHash)
	peerClaims := map[string]peerClaimRecord{
		"m1": {
			ID:           "m1",
			EvidenceRefs: []string{"pkg/orders/handler.go"},
			Modules:      []string{"pkg/orders"},
		},
	}
	directNotes, derr := parseAndValidateRebuttals(`{"rebuttals":[
		{"target_id":"ghost","stance":"CHALLENGE","rationale":"Ghost ID","evidence_refs":["pkg/orders/handler.go"]},
		{"target_id":"m1","stance":"CHALLENGE","rationale":"Unrelated module","evidence_refs":["pkg/billing/invoice.go"]},
		{"target_id":"m1","stance":"CHALLENGE","rationale":"Missing file","evidence_refs":["pkg/orders/missing.go"]},
		{"target_id":"m1","stance":"REFINE","rationale":"Valid tied ref","evidence_refs":["pkg/orders/handler.go:5"]}
	]}`, "gemini-rev", liveSB, rec.Graph, peerClaims)
	if derr != nil || len(directNotes) != 1 || directNotes[0].TargetID != "m1" || directNotes[0].Stance != "REFINE" {
		t.Fatalf("unexpected direct parseAndValidateRebuttals result: err=%v notes=%+v", derr, directNotes)
	}
}

func TestIntelModelReasoningFailClosedCrossFamilyAutoSelection(t *testing.T) {
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/f004failclosed\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(ws, "pkg"), 0o755); err != nil {
		t.Fatalf("mkdir pkg: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "pkg", "app.go"), []byte("package pkg\n\nfunc Run() int { return 1 }\n"), 0o600); err != nil {
		t.Fatalf("write pkg/app.go: %v", err)
	}

	var httpCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		raw, _ := io.ReadAll(r.Body)
		content := `{"opportunities":[{"id":"m1","perspective":"reliability","title":"Explicit pin works","what_is_missing":"Note","why_it_matters":"Note","affected_workflow":"pkg","consequence_if_unresolved":"Note","recommended_solution":"Note","estimated_cost":"low","expected_benefit":"Note","evidence_refs":["pkg/app.go:3"],"epistemic_tier":"INFERRED","user_value":3,"engineering_impact":3,"implementation_cost":1,"technical_risk":1,"confidence":0.8}]}`
		if strings.Contains(string(raw), "ProjectUnderstanding") {
			content = `{"purpose_summary":"Explicit pin understanding"}`
		} else if strings.Contains(string(raw), "dimension_updates") {
			content = `{"dimension_updates":{"existing_behavior":{"summary":"Explicit pin impact"}}}`
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"finish_reason": "stop",
				"message":       map[string]any{"role": "assistant", "content": content},
			}},
			"usage": map[string]any{"prompt_tokens": 50, "completion_tokens": 20, "total_tokens": 70},
		})
	}))
	defer srv.Close()

	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cfg := config.DefaultConfig()
	cfg.Defaults.AllowSameFamily = false
	cfg.Providers = map[string]config.ProviderConfig{
		"mockprov": {
			Type:                  config.ProviderTypeOpenAICompat,
			BaseURL:               srv.URL,
			APIKey:                "test-key",
			APIFormat:             config.APIFormatOpenAIChat,
			RequestTimeoutSeconds: 5,
		},
	}
	cfg.Models = []types.ModelConfig{{
		Alias:     "claude-alias",
		Family:    "anthropic",
		Engine:    "multi-provider",
		Provider:  "mockprov",
		Model:     "claude-3-7-sonnet",
		APIFormat: config.APIFormatOpenAIChat,
		Pricing:   &types.ModelPricing{InputPer1M: 1, OutputPer1M: 2, FixedPerCallUSD: 0.001},
	}}
	eng := engine.NewMultiProviderEngine(cfg, prompts.NewBuilder(""))
	reg := engine.NewRegistry()
	eng.RegisterAliases(reg)
	svc := New(cfg, store, reg, prompts.NewBuilder(""))

	// 1. Standard & Deep automatic cross-family selection with Anthropic caller and Anthropic-only models MUST fail closed with 0 HTTP calls!
	for _, tc := range []struct {
		name   string
		action string
		depth  types.WorkflowDepth
		target []string
	}{
		{name: "discover_standard", action: transport.ProjectActionDiscover, depth: types.WorkflowDepthStandard},
		{name: "discover_deep", action: transport.ProjectActionDiscover, depth: types.WorkflowDepthDeep},
		{name: "understand_standard", action: transport.ProjectActionUnderstand, depth: types.WorkflowDepthStandard},
		{name: "understand_deep", action: transport.ProjectActionUnderstand, depth: types.WorkflowDepthDeep},
		{name: "impact_standard", action: transport.ProjectActionImpact, depth: types.WorkflowDepthStandard, target: []string{"pkg/app.go"}},
		{name: "impact_deep", action: transport.ProjectActionImpact, depth: types.WorkflowDepthDeep, target: []string{"pkg/app.go"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, perr := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
				Action:         tc.action,
				WorkspacePath:  ws,
				TargetPaths:    tc.target,
				CallerFamily:   "anthropic",
				UseModel:       true,
				ReasoningDepth: tc.depth,
				CostBudgetUSD:  5.0,
			}, "", nil)
			if perr == nil {
				t.Fatalf("expected fail-closed error when only same-family anthropic model is configured")
			}
			if got := httpCalls.Load(); got != 0 {
				t.Fatalf("expected 0 HTTP calls on fail-closed cross-family rejection, got %d", got)
			}
		})
	}

	// 2. Explicit model pin Models: ["claude-alias"] still works!
	explicitResp, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		CallerFamily:  "anthropic",
		Models:        []string{"claude-alias"},
		UseModel:      true,
		CostBudgetUSD: 5.0,
		Detail:        "full",
	}, "", nil)
	if err != nil {
		t.Fatalf("expected explicit model pin to work, got %v", err)
	}
	if explicitResp.ModelReasoning == nil || len(explicitResp.ModelReasoning.IndependentAnalyses) != 1 || explicitResp.ModelReasoning.IndependentAnalyses[0].ModelAlias != "claude-alias" {
		t.Fatalf("unexpected ModelReasoning for explicit pin: %+v", explicitResp.ModelReasoning)
	}
	if got := httpCalls.Load(); got != 1 {
		t.Fatalf("expected 1 HTTP call for explicit pin, got %d", got)
	}
}

func TestAdaptiveTaskComplexityReasoningAcrossAllProfiles(t *testing.T) {
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "pkg"), 0o700); err != nil {
		t.Fatalf("mkdir pkg: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/adapt\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "pkg", "service.go"), []byte("package pkg\n\nfunc Serve(id string) error { return nil }\n"), 0o600); err != nil {
		t.Fatalf("write service.go: %v", err)
	}

	var mu sync.Mutex
	var capturedPrompts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		rawBody := string(body)
		mu.Lock()
		capturedPrompts = append(capturedPrompts, rawBody)
		mu.Unlock()
		var content string
		if strings.Contains(rawBody, "Bounded Evidence Rebuttal") {
			content = `{"rebuttals":[]}`
		} else {
			tag := "std"
			if strings.Contains(rawBody, "gpt-b") {
				tag = "alt"
			}
			content = fmt.Sprintf(`{"opportunities":[{"id":"mod-%s-1","title":"Adaptive finding %s","perspective":"reliability","epistemic_tier":"INFERRED","what_is_missing":"Missing validation","why_it_matters":"Prevents bad input","affected_workflow":"Serve","evidence_refs":["pkg/service.go:3"],"consequence_if_unresolved":"Silent failure","recommended_solution":"Validate id","estimated_cost":"Low","expected_benefit":"Safe input handling","user_value":4,"engineering_impact":4,"implementation_cost":1,"technical_risk":1,"confidence":0.8}],"evolution_risks":[]}`, tag, tag)
		}
		resp := map[string]any{
			"id":      "chatcmpl-adapt",
			"object":  "chat.completion",
			"choices": []map[string]any{{"index": 0, "message": map[string]any{"role": "assistant", "content": content}, "finish_reason": "stop"}},
			"usage":   map[string]any{"prompt_tokens": 120, "completion_tokens": 60, "total_tokens": 180},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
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
	cfg.Models = []types.ModelConfig{
		{
			Alias:     "gpt-a",
			Family:    "openai",
			Engine:    "multi-provider",
			Provider:  "mockprov",
			Model:     "gpt-a",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{InputPer1M: 1, OutputPer1M: 2, FixedPerCallUSD: 0.001},
		},
		{
			Alias:     "gemini-b",
			Family:    "google",
			Engine:    "multi-provider",
			Provider:  "mockprov",
			Model:     "gpt-b",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{InputPer1M: 1, OutputPer1M: 2, FixedPerCallUSD: 0.001},
		},
	}
	eng := engine.NewMultiProviderEngine(cfg, prompts.NewBuilder(""))
	reg := engine.NewRegistry()
	eng.RegisterAliases(reg)
	svc := New(cfg, store, reg, prompts.NewBuilder(""))

	// 1. BUG_FIX -> fast depth, single model (never multi-model!), focused perspectives, max 5 items.
	bugResp, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		TaskType:      types.TaskBugFix,
		Objective:     "Fix empty id bug in Serve",
		CallerFamily:  "anthropic",
		UseModel:      true,
		CostBudgetUSD: 5.0,
	}, "", nil)
	if err != nil {
		t.Fatalf("BUG_FIX discover: %v", err)
	}
	if bugResp.WorkflowPlan == nil || bugResp.WorkflowPlan.TaskType != types.TaskBugFix || bugResp.WorkflowPlan.DiscoveryMaxItems != 5 {
		t.Fatalf("unexpected BUG_FIX workflow plan: %+v", bugResp.WorkflowPlan)
	}
	if bugResp.ModelReasoning == nil || bugResp.ModelReasoning.ReasoningDepth != "fast" || bugResp.ModelReasoning.Mode != "single_model" || bugResp.ModelReasoning.TaskType != types.TaskBugFix {
		t.Fatalf("expected fast single_model reasoning for BUG_FIX, got %+v", bugResp.ModelReasoning)
	}
	if bugResp.DiscoverySummary == nil {
		t.Fatalf("expected non-nil DiscoverySummary on discover response")
	}

	// 2. FEATURE_IMPLEMENTATION -> standard depth, single model.
	featResp, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		TaskType:      types.TaskFeatureImplementation,
		Objective:     "Implement batch export endpoint",
		CallerFamily:  "anthropic",
		UseModel:      true,
		CostBudgetUSD: 5.0,
	}, "", nil)
	if err != nil {
		t.Fatalf("FEATURE_IMPLEMENTATION discover: %v", err)
	}
	if featResp.ModelReasoning == nil || featResp.ModelReasoning.ReasoningDepth != "standard" || featResp.ModelReasoning.Mode != "single_model" {
		t.Fatalf("expected standard single_model reasoning for FEATURE_IMPLEMENTATION, got %+v", featResp.ModelReasoning)
	}

	// 3. ARCHITECTURE_REVIEW -> deep depth, independent_multi_model across both cross-family models!
	archResp, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		TaskType:      types.TaskArchitectureReview,
		Objective:     "Evaluate module boundaries and scalability",
		CallerFamily:  "anthropic",
		UseModel:      true,
		CostBudgetUSD: 5.0,
	}, "", nil)
	if err != nil {
		t.Fatalf("ARCHITECTURE_REVIEW discover: %v", err)
	}
	if archResp.ModelReasoning == nil || archResp.ModelReasoning.ReasoningDepth != "deep" || archResp.ModelReasoning.Mode != "independent_multi_model" {
		t.Fatalf("expected deep independent_multi_model reasoning for ARCHITECTURE_REVIEW, got %+v", archResp.ModelReasoning)
	}
	if len(archResp.ModelReasoning.IndependentAnalyses) != 2 {
		t.Fatalf("expected 2 independent analyses for deep ARCHITECTURE_REVIEW, got %d", len(archResp.ModelReasoning.IndependentAnalyses))
	}

	// 4. Static BUG_FIX impact automatically adapts max_depth=2 without requiring model calls ($0).
	impResp, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionImpact,
		WorkspacePath: ws,
		TargetPaths:   []string{"pkg/service.go"},
		TaskType:      types.TaskBugFix,
		UseModel:      false,
	}, "", nil)
	if err != nil {
		t.Fatalf("BUG_FIX static impact: %v", err)
	}
	if impResp.WorkflowPlan == nil || impResp.WorkflowPlan.ImpactMaxDepth != 2 {
		t.Fatalf("expected BUG_FIX WorkflowPlan.ImpactMaxDepth=2, got %+v", impResp.WorkflowPlan)
	}

	// Verify task-tailored prompt instructions actually reached the model.
	mu.Lock()
	joined := strings.Join(capturedPrompts, "\n")
	mu.Unlock()
	for _, want := range []string{"TASK FOCUS (BUG_FIX", "TASK FOCUS (FEATURE_IMPLEMENTATION", "TASK FOCUS (ARCHITECTURE_REVIEW"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected captured model prompts to contain %q", want)
		}
	}
}

func TestIntelModelReasoningPreservesPrunedLowValueCountF005(t *testing.T) {
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "pkg", "app"), 0o755); err != nil {
		t.Fatalf("mkdir pkg/app: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/f005pruned\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "pkg", "app", "app.go"), []byte("package app\n\nfunc Run() int { return 1 }\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}

	gptModelJSON := `{
  "opportunities": [],
  "evolution_risks": [
    {
      "id": "risk:low-filler-gpt",
      "title": "Low-value speculative filler risk from GPT",
      "perspective": "architecture",
      "evolution_category": "scalability",
      "epistemic_tier": "SPECULATIVE",
      "what_is_missing": "Minor speculative scalability note.",
      "why_it_matters": "Low likelihood future edge case.",
      "affected_workflow": "App execution.",
      "evidence_refs": ["pkg/app/app.go:3"],
      "consequence_if_unresolved": "Negligible impact.",
      "recommended_solution": "Defer until needed.",
      "estimated_cost": "High (5 days).",
      "expected_benefit": "Minimal gain.",
      "assumptions": ["Unlikely future traffic spike"],
      "user_value": 1,
      "engineering_impact": 1,
      "implementation_cost": 5,
      "technical_risk": 5,
      "confidence": 0.1
    },
    {
      "id": "risk:substantive-gpt",
      "title": "Substantive concurrency evolution risk from GPT",
      "perspective": "architecture",
      "evolution_category": "concurrency",
      "epistemic_tier": "SPECULATIVE",
      "what_is_missing": "Shared state synchronization plan.",
      "why_it_matters": "Future parallel callers could race.",
      "affected_workflow": "App execution.",
      "evidence_refs": ["pkg/app/app.go:3"],
      "consequence_if_unresolved": "Data races under concurrency.",
      "recommended_solution": "Isolate mutable state behind mutex or worker.",
      "estimated_cost": "Low (0.5 day).",
      "expected_benefit": "Prevents future race bugs.",
      "assumptions": ["Concurrent callers will be introduced"],
      "user_value": 4,
      "engineering_impact": 5,
      "implementation_cost": 2,
      "technical_risk": 2,
      "confidence": 0.8
    }
  ]
}`

	geminiModelJSON := `{
  "opportunities": [],
  "evolution_risks": [
    {
      "id": "risk:low-filler-gemini",
      "title": "Low-value speculative filler risk from Gemini",
      "perspective": "architecture",
      "evolution_category": "maintainability",
      "epistemic_tier": "SPECULATIVE",
      "what_is_missing": "Minor cosmetic layering note.",
      "why_it_matters": "Low likelihood future refactor concern.",
      "affected_workflow": "App maintenance.",
      "evidence_refs": ["pkg/app/app.go:3"],
      "consequence_if_unresolved": "Negligible friction.",
      "recommended_solution": "Defer until package grows.",
      "estimated_cost": "High (4 days).",
      "expected_benefit": "Minimal clarity gain.",
      "assumptions": ["Package expands dramatically"],
      "user_value": 1,
      "engineering_impact": 1,
      "implementation_cost": 5,
      "technical_risk": 5,
      "confidence": 0.1
    },
    {
      "id": "risk:substantive-gemini",
      "title": "Substantive failure recovery evolution risk from Gemini",
      "perspective": "architecture",
      "evolution_category": "failure_recovery",
      "epistemic_tier": "SPECULATIVE",
      "what_is_missing": "Structured failure recovery hooks for Run.",
      "why_it_matters": "Production failures will lack graceful degradation as workloads grow.",
      "affected_workflow": "App execution recovery.",
      "evidence_refs": ["pkg/app/app.go:3"],
      "consequence_if_unresolved": "Uncaught transient failures cascade under load.",
      "recommended_solution": "Expose context-aware retry and error recovery hooks at entry point.",
      "estimated_cost": "Low (0.5 day).",
      "expected_benefit": "Resilient recovery from transient errors.",
      "assumptions": ["Service grows to handle external production traffic"],
      "user_value": 4,
      "engineering_impact": 4,
      "implementation_cost": 2,
      "technical_risk": 2,
      "confidence": 0.75
    }
  ]
}`

	var totalHTTPCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		totalHTTPCalls.Add(1)
		raw, _ := io.ReadAll(r.Body)
		var wire struct {
			Model    string `json:"model"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(raw, &wire)

		isRebuttal := false
		for _, m := range wire.Messages {
			if strings.Contains(m.Content, "# Bounded Evidence Rebuttal") {
				isRebuttal = true
				break
			}
		}

		content := gptModelJSON
		switch {
		case isRebuttal:
			content = `{"rebuttals":[]}`
		case wire.Model == "gemini-rev":
			content = geminiModelJSON
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"finish_reason": "stop",
				"message":       map[string]any{"role": "assistant", "content": content},
			}},
			"usage": map[string]any{"prompt_tokens": 120, "completion_tokens": 60, "total_tokens": 180},
		})
	}))
	defer srv.Close()

	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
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
	cfg.Models = []types.ModelConfig{
		{
			Alias:     "openai-rev",
			Family:    "openai",
			Engine:    "multi-provider",
			Provider:  "mockprov",
			Model:     "gpt-rev",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{InputPer1M: 1, OutputPer1M: 2, FixedPerCallUSD: 0.001},
		},
		{
			Alias:     "gemini-rev",
			Family:    "google",
			Engine:    "multi-provider",
			Provider:  "mockprov",
			Model:     "gemini-rev",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{InputPer1M: 1, OutputPer1M: 2, FixedPerCallUSD: 0.001},
		},
	}
	eng := engine.NewMultiProviderEngine(cfg, prompts.NewBuilder(""))
	reg := engine.NewRegistry()
	eng.RegisterAliases(reg)
	svc := New(cfg, store, reg, prompts.NewBuilder(""))

	includeEvo := true
	baseReq := transport.ProjectRequest{
		Action:                transport.ProjectActionDiscover,
		WorkspacePath:         ws,
		Perspectives:          []string{string(types.PerspectiveArchitecture)},
		IncludeEvolutionRisks: &includeEvo,
		MaxOpportunities:      10,
		CallerFamily:          "anthropic",
		CostBudgetUSD:         5.0,
		Detail:                "full",
	}

	// 1. Baseline static-only discovery count.
	staticReq := baseReq
	staticReq.UseModel = false
	staticResp, err := svc.ProjectWithHost(context.Background(), staticReq, "", nil)
	if err != nil {
		t.Fatalf("static discover: %v", err)
	}
	staticPruned := 0
	if staticResp.DiscoverySummary != nil {
		staticPruned = staticResp.DiscoverySummary.PrunedLowValueCount
	}

	assertRiskPresence := func(t *testing.T, label string, risks []types.DiscoveryOpportunity, wantPresent, wantAbsent []string) {
		t.Helper()
		seen := make(map[string]bool, len(risks))
		for _, r := range risks {
			seen[r.ID] = true
		}
		for _, id := range wantPresent {
			if !seen[id] {
				t.Fatalf("%s: expected substantive risk %q to be present, got risks=%+v", label, id, risks)
			}
		}
		for _, id := range wantAbsent {
			if seen[id] {
				t.Fatalf("%s: expected low-value risk %q to be pruned, got risks=%+v", label, id, risks)
			}
		}
	}

	// 2. Single-model use_model=true discovery MUST preserve the low-value model risk pruned in pass 1.
	singleReq := baseReq
	singleReq.UseModel = true
	singleReq.ReasoningDepth = types.WorkflowDepthStandard
	resp1, err := svc.ProjectWithHost(context.Background(), singleReq, "", nil)
	if err != nil {
		t.Fatalf("single-model discover: %v", err)
	}
	if resp1.DiscoverySummary == nil {
		t.Fatalf("expected non-nil DiscoverySummary")
	}
	if want := staticPruned + 1; resp1.DiscoverySummary.PrunedLowValueCount != want {
		t.Fatalf("single-model DiscoverySummary.PrunedLowValueCount = %d, want %d (staticPruned=%d + 1)",
			resp1.DiscoverySummary.PrunedLowValueCount, want, staticPruned)
	}
	assertRiskPresence(t, "single-model", resp1.EvolutionRisks, []string{"risk:substantive-gpt"}, []string{"risk:low-filler-gpt"})

	// 3. Cached replay MUST preserve the exact same PrunedLowValueCount with 0 extra HTTP calls.
	callsAfterFirst := totalHTTPCalls.Load()
	resp2, err := svc.ProjectWithHost(context.Background(), singleReq, "", nil)
	if err != nil {
		t.Fatalf("cached single-model discover: %v", err)
	}
	if totalHTTPCalls.Load() != callsAfterFirst {
		t.Fatalf("expected 0 extra HTTP calls on cached replay, before=%d after=%d", callsAfterFirst, totalHTTPCalls.Load())
	}
	if resp2.ModelReasoning == nil || !resp2.ModelReasoning.ReusedCachedSynthesis {
		t.Fatalf("expected ReusedCachedSynthesis=true on cached replay, got %+v", resp2.ModelReasoning)
	}
	if resp2.DiscoverySummary == nil || resp2.DiscoverySummary.PrunedLowValueCount != staticPruned+1 {
		t.Fatalf("cached replay DiscoverySummary.PrunedLowValueCount = %+v, want %d", resp2.DiscoverySummary, staticPruned+1)
	}
	assertRiskPresence(t, "cached-replay", resp2.EvolutionRisks, []string{"risk:substantive-gpt"}, []string{"risk:low-filler-gpt"})

	// 4. Multi-model deep discovery counts each model's pruned item while counting shared static input once.
	deepReq := baseReq
	deepReq.UseModel = true
	deepReq.ReasoningDepth = types.WorkflowDepthDeep
	respDeep, err := svc.ProjectWithHost(context.Background(), deepReq, "", nil)
	if err != nil {
		t.Fatalf("multi-model deep discover: %v", err)
	}
	if respDeep.ModelReasoning == nil || len(respDeep.ModelReasoning.IndependentAnalyses) != 2 {
		t.Fatalf("expected 2 independent analyses for deep discover, got %+v", respDeep.ModelReasoning)
	}
	if respDeep.DiscoverySummary == nil {
		t.Fatalf("expected non-nil DiscoverySummary on deep discover")
	}
	if want := staticPruned + 2; respDeep.DiscoverySummary.PrunedLowValueCount != want {
		t.Fatalf("deep DiscoverySummary.PrunedLowValueCount = %d, want %d (staticPruned=%d + 2)",
			respDeep.DiscoverySummary.PrunedLowValueCount, want, staticPruned)
	}
	assertRiskPresence(
		t,
		"multi-model-deep",
		respDeep.EvolutionRisks,
		[]string{"risk:substantive-gpt", "risk:substantive-gemini"},
		[]string{"risk:low-filler-gpt", "risk:low-filler-gemini"},
	)

	// 5. Direct multi-model merge check with non-zero static PrunedLowValueCount + static speculative items
	// pushed past specCap proves shared static pruning is counted ONCE (never multiplied per model).
	pol, err := config.ResolveWorkspacePolicyStrict(cfg, ws)
	if err != nil {
		t.Fatalf("ResolveWorkspacePolicyStrict: %v", err)
	}
	liveSB, err := sandbox.New(filepath.FromSlash(pol.CanonicalWorkspace), nil, pol.DenyGlobs)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	rec, err := svc.KnowledgeStore().Load(pol.WorkspaceHash)
	if err != nil || rec == nil || rec.Graph == nil {
		t.Fatalf("KnowledgeStore.Load: rec=%v err=%v", rec, err)
	}

	makeStaticSpecOpp := func(id, title string) types.DiscoveryOpportunity {
		return types.DiscoveryOpportunity{
			ID:                      id,
			Title:                   title,
			Perspective:             types.PerspectiveArchitecture,
			EpistemicTier:           types.EpistemicSpeculative,
			Classification:          types.DiscoverySpeculativeFutureIdea,
			ActionTier:              types.ActionTierSpeculativeIdea,
			SourceKind:              "static_analysis",
			WhatIsMissing:           "Speculative static modularity enhancement.",
			WhyItMatters:            "Could simplify future extension.",
			AffectedWorkflow:        "App architecture.",
			EvidenceRefs:            []string{"pkg/app/app.go:3"},
			ConsequenceIfUnresolved: "Moderate coupling over time.",
			RecommendedSolution:     "Introduce package boundary when needed.",
			EstimatedCost:           "Medium (1 day).",
			ExpectedBenefit:         "Cleaner module separation.",
			UserValue:               4,
			EngineeringImpact:       4,
			ImplementationCost:      2,
			TechnicalRisk:           2,
			Confidence:              0.7,
		}
	}

	// 3 static speculative opps (specCap=2 for MaxOpportunities=10) + 3 prior static pruned items.
	// Adding a model optional opp triggers pruning 1 static speculative opp in each MergeModelDiscovery AND once in final synthesis.
	synthBase := intel.DiscoverResult{
		Opportunities: []types.DiscoveryOpportunity{
			makeStaticSpecOpp("static:spec:1", "Static speculative idea one"),
			makeStaticSpecOpp("static:spec:2", "Static speculative idea two"),
			makeStaticSpecOpp("static:spec:3", "Static speculative idea three"),
		},
		Summary: &types.DiscoveryRankingSummary{
			SpeculativeIdeas:    3,
			PrunedLowValueCount: 3,
		},
		ClosureVerified: true,
	}
	dOpts := intel.DiscoverOptions{
		Perspectives:          []types.DiscoveryPerspective{types.PerspectiveArchitecture},
		IncludeEvolutionRisks: true,
		MaxOpportunities:      10,
	}
	modelWithOptAndLowRisk := func(tag string) string {
		return fmt.Sprintf(`{
  "opportunities": [
    {
      "id": "model:opt:%s",
      "title": "Add boundary interface %s",
      "perspective": "architecture",
      "epistemic_tier": "INFERRED",
      "what_is_missing": "Explicit interface boundary for Run.",
      "why_it_matters": "Decouples callers from implementation details.",
      "affected_workflow": "App execution.",
      "evidence_refs": ["pkg/app/app.go:3"],
      "consequence_if_unresolved": "Tight caller coupling.",
      "recommended_solution": "Extract narrow Runner interface.",
      "estimated_cost": "Low (0.5 day).",
      "expected_benefit": "Easier testing and swapping.",
      "user_value": 4,
      "engineering_impact": 4,
      "implementation_cost": 1,
      "technical_risk": 1,
      "confidence": 0.8
    }
  ],
  "evolution_risks": [
    {
      "id": "risk:low:%s",
      "title": "Low-value risk %s",
      "perspective": "architecture",
      "evolution_category": "scalability",
      "epistemic_tier": "SPECULATIVE",
      "what_is_missing": "Minor speculative note.",
      "why_it_matters": "Low likelihood edge case.",
      "affected_workflow": "App execution.",
      "evidence_refs": ["pkg/app/app.go:3"],
      "consequence_if_unresolved": "Negligible impact.",
      "recommended_solution": "Defer.",
      "estimated_cost": "High (5 days).",
      "expected_benefit": "Minimal gain.",
      "assumptions": ["Unlikely spike"],
      "user_value": 1,
      "engineering_impact": 1,
      "implementation_cost": 5,
      "technical_risk": 5,
      "confidence": 0.1
    }
  ]
}`, tag, tag, tag, tag)
	}

	m1, err := intel.MergeModelDiscovery(synthBase, modelWithOptAndLowRisk("m1"), liveSB, rec.Graph, dOpts)
	if err != nil {
		t.Fatalf("MergeModelDiscovery m1: %v", err)
	}
	if m1.ModelPrunedCount != 1 {
		t.Fatalf("m1.ModelPrunedCount = %d, want 1 (only model-originated low-value risk, not static specCap item)", m1.ModelPrunedCount)
	}
	if m1.Summary == nil || m1.Summary.PrunedLowValueCount != 5 {
		t.Fatalf("m1.Summary.PrunedLowValueCount = %+v, want 5 (3 base + 1 static specCap + 1 model low-value risk)", m1.Summary)
	}

	m2, err := intel.MergeModelDiscovery(synthBase, modelWithOptAndLowRisk("m2"), liveSB, rec.Graph, dOpts)
	if err != nil {
		t.Fatalf("MergeModelDiscovery m2: %v", err)
	}
	if m2.ModelPrunedCount != 1 {
		t.Fatalf("m2.ModelPrunedCount = %d, want 1", m2.ModelPrunedCount)
	}

	staticIDs := map[string]bool{"static:spec:1": true, "static:spec:2": true, "static:spec:3": true}
	finalMerged, _, _, _ := buildDiscoveryReasoningMerge(
		liveSB,
		rec.Graph,
		deepReq,
		"anthropic",
		"f005-test-key",
		synthBase,
		dOpts,
		staticIDs,
		[]modelDiscOutcome{
			{target: cfg.Models[0], merged: m1},
			{target: cfg.Models[1], merged: m2},
		},
	)
	// Expected total pruned = 3 (shared static base, counted ONCE)
	//   + 1 (m1 low-value model risk)
	//   + 1 (m2 low-value model risk)
	//   + 1 (static speculative opp exceeding specCap=2 in final synthesis, counted ONCE)
	//   = 6.
	if finalMerged.Summary == nil || finalMerged.Summary.PrunedLowValueCount != 6 {
		t.Fatalf("buildDiscoveryReasoningMerge Summary.PrunedLowValueCount = %+v, want 6", finalMerged.Summary)
	}
}
