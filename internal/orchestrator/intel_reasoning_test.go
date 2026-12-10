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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

func TestIntelModelReasoningPrunedCountOverlapAndDedupF003(t *testing.T) {
	t.Parallel()
	setupWorkspace := func(t *testing.T) string {
		t.Helper()
		ws := t.TempDir()
		if err := os.MkdirAll(filepath.Join(ws, "pkg", "app"), 0o755); err != nil {
			t.Fatalf("mkdir pkg/app: %v", err)
		}
		if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/f003overlap\n\ngo 1.24\n"), 0o600); err != nil {
			t.Fatalf("write go.mod: %v", err)
		}
		if err := os.WriteFile(filepath.Join(ws, "pkg", "app", "app.go"), []byte("package app\n\nfunc Run() int { return 1 }\n"), 0o600); err != nil {
			t.Fatalf("write app.go: %v", err)
		}
		return ws
	}

	makeRiskJSON := func(id, title string, lowValue bool) string {
		if lowValue {
			return fmt.Sprintf(`{
  "opportunities": [],
  "evolution_risks": [
    {
      "id": %q,
      "title": %q,
      "perspective": "architecture",
      "evolution_category": "concurrency",
      "epistemic_tier": "SPECULATIVE",
      "what_is_missing": "Minor speculative concurrency note.",
      "why_it_matters": "Low likelihood edge case.",
      "affected_workflow": "App execution.",
      "evidence_refs": ["pkg/app/app.go:3"],
      "consequence_if_unresolved": "Negligible impact.",
      "recommended_solution": "Defer until needed.",
      "estimated_cost": "High (5 days).",
      "expected_benefit": "Minimal gain.",
      "assumptions": ["Unlikely future concurrent callers"],
      "user_value": 1,
      "engineering_impact": 1,
      "implementation_cost": 5,
      "technical_risk": 5,
      "confidence": 0.1
    }
  ]
}`, id, title)
		}
		return fmt.Sprintf(`{
  "opportunities": [],
  "evolution_risks": [
    {
      "id": %q,
      "title": %q,
      "perspective": "architecture",
      "evolution_category": "concurrency",
      "epistemic_tier": "SPECULATIVE",
      "what_is_missing": "Shared state synchronization plan for Run.",
      "why_it_matters": "Future parallel callers will race on mutable package state.",
      "affected_workflow": "App execution.",
      "evidence_refs": ["pkg/app/app.go:3"],
      "consequence_if_unresolved": "Data races under parallel traffic.",
      "recommended_solution": "Isolate mutable state behind mutex or worker.",
      "estimated_cost": "Low (0.5 day).",
      "expected_benefit": "Prevents future race conditions.",
      "assumptions": ["Concurrent callers will be introduced"],
      "user_value": 4,
      "engineering_impact": 5,
      "implementation_cost": 2,
      "technical_risk": 2,
      "confidence": 0.85
    }
  ]
}`, id, title)
	}

	newTwoModelService := func(t *testing.T, gptContent, geminiContent string) (*Service, *atomic.Int32, *config.Config) {
		t.Helper()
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
			content := gptContent
			switch {
			case isRebuttal:
				content = `{"rebuttals":[]}`
			case wire.Model == "gemini-rev":
				content = geminiContent
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"finish_reason": "stop",
					"message":       map[string]any{"role": "assistant", "content": content},
				}},
				"usage": map[string]any{"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
			})
		}))
		t.Cleanup(srv.Close)

		store, err := session.NewStore(t.TempDir())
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
		return New(cfg, store, reg, prompts.NewBuilder("")), &totalHTTPCalls, cfg
	}

	t.Run("returned_substantive_risk_not_counted_as_pruned_live_and_cached", func(t *testing.T) {
		ws := setupWorkspace(t)
		gptLow := makeRiskJSON("risk:low-a", "Shared concurrency bottleneck", true)
		geminiHigh := makeRiskJSON("risk:high-b", "  SHARED Concurrency Bottleneck  ", false)
		svc, calls, _ := newTwoModelService(t, gptLow, geminiHigh)

		includeEvo := true
		staticResp, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
			Action:                transport.ProjectActionDiscover,
			WorkspacePath:         ws,
			Perspectives:          []string{string(types.PerspectiveArchitecture)},
			IncludeEvolutionRisks: &includeEvo,
			MaxOpportunities:      10,
			CallerFamily:          "anthropic",
			UseModel:              false,
		}, "", nil)
		if err != nil {
			t.Fatalf("static discover: %v", err)
		}
		staticPruned := 0
		if staticResp.DiscoverySummary != nil {
			staticPruned = staticResp.DiscoverySummary.PrunedLowValueCount
		}

		deepReq := transport.ProjectRequest{
			Action:                transport.ProjectActionDiscover,
			WorkspacePath:         ws,
			Perspectives:          []string{string(types.PerspectiveArchitecture)},
			IncludeEvolutionRisks: &includeEvo,
			MaxOpportunities:      10,
			CallerFamily:          "anthropic",
			UseModel:              true,
			ReasoningDepth:        types.WorkflowDepthDeep,
			CostBudgetUSD:         5.0,
			Detail:                "full",
		}

		liveResp, err := svc.ProjectWithHost(context.Background(), deepReq, "", nil)
		if err != nil {
			t.Fatalf("live deep discover: %v", err)
		}
		if liveResp.ModelReasoning == nil || liveResp.ModelReasoning.ReusedCachedSynthesis {
			t.Fatalf("expected fresh live synthesis, got %+v", liveResp.ModelReasoning)
		}
		foundReturned := false
		for _, r := range liveResp.EvolutionRisks {
			if r.ID == "risk:high-b" {
				foundReturned = true
				break
			}
		}
		if !foundReturned {
			t.Fatalf("expected substantive risk:high-b to survive in EvolutionRisks, got %+v", liveResp.EvolutionRisks)
		}
		if liveResp.DiscoverySummary == nil || liveResp.DiscoverySummary.PrunedLowValueCount != staticPruned {
			t.Fatalf("live PrunedLowValueCount = %+v, want %d (must NOT count returned risk as pruned)", liveResp.DiscoverySummary, staticPruned)
		}

		callsAfterLive := calls.Load()
		cachedResp, err := svc.ProjectWithHost(context.Background(), deepReq, "", nil)
		if err != nil {
			t.Fatalf("cached deep discover: %v", err)
		}
		if calls.Load() != callsAfterLive {
			t.Fatalf("expected 0 extra HTTP calls on cached replay, before=%d after=%d", callsAfterLive, calls.Load())
		}
		if cachedResp.ModelReasoning == nil || !cachedResp.ModelReasoning.ReusedCachedSynthesis {
			t.Fatalf("expected ReusedCachedSynthesis=true, got %+v", cachedResp.ModelReasoning)
		}
		if cachedResp.DiscoverySummary == nil || cachedResp.DiscoverySummary.PrunedLowValueCount != staticPruned {
			t.Fatalf("cached PrunedLowValueCount = %+v, want %d (must NOT count returned risk as pruned)", cachedResp.DiscoverySummary, staticPruned)
		}
	})

	t.Run("duplicate_pruned_low_value_risk_counted_once_live_and_cached", func(t *testing.T) {
		ws := setupWorkspace(t)
		gptLow := makeRiskJSON("risk:low-gpt", "Shared speculative noise", true)
		geminiLow := makeRiskJSON("risk:low-gemini", "shared SPECULATIVE noise", true)
		svc, calls, _ := newTwoModelService(t, gptLow, geminiLow)

		includeEvo := true
		staticResp, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
			Action:                transport.ProjectActionDiscover,
			WorkspacePath:         ws,
			Perspectives:          []string{string(types.PerspectiveArchitecture)},
			IncludeEvolutionRisks: &includeEvo,
			MaxOpportunities:      10,
			CallerFamily:          "anthropic",
			UseModel:              false,
		}, "", nil)
		if err != nil {
			t.Fatalf("static discover: %v", err)
		}
		staticPruned := 0
		if staticResp.DiscoverySummary != nil {
			staticPruned = staticResp.DiscoverySummary.PrunedLowValueCount
		}

		deepReq := transport.ProjectRequest{
			Action:                transport.ProjectActionDiscover,
			WorkspacePath:         ws,
			Perspectives:          []string{string(types.PerspectiveArchitecture)},
			IncludeEvolutionRisks: &includeEvo,
			MaxOpportunities:      10,
			CallerFamily:          "anthropic",
			UseModel:              true,
			ReasoningDepth:        types.WorkflowDepthDeep,
			CostBudgetUSD:         5.0,
			Detail:                "full",
		}

		liveResp, err := svc.ProjectWithHost(context.Background(), deepReq, "", nil)
		if err != nil {
			t.Fatalf("live deep discover: %v", err)
		}
		for _, r := range liveResp.EvolutionRisks {
			if r.ID == "risk:low-gpt" || r.ID == "risk:low-gemini" {
				t.Fatalf("expected low-value risk %q to be pruned, got %+v", r.ID, liveResp.EvolutionRisks)
			}
		}
		wantPruned := staticPruned + 1
		if liveResp.DiscoverySummary == nil || liveResp.DiscoverySummary.PrunedLowValueCount != wantPruned {
			t.Fatalf("live PrunedLowValueCount = %+v, want %d (duplicate pruned claim must be counted once)", liveResp.DiscoverySummary, wantPruned)
		}

		callsAfterLive := calls.Load()
		cachedResp, err := svc.ProjectWithHost(context.Background(), deepReq, "", nil)
		if err != nil {
			t.Fatalf("cached deep discover: %v", err)
		}
		if calls.Load() != callsAfterLive {
			t.Fatalf("expected 0 extra HTTP calls on cached replay, before=%d after=%d", callsAfterLive, calls.Load())
		}
		if cachedResp.ModelReasoning == nil || !cachedResp.ModelReasoning.ReusedCachedSynthesis {
			t.Fatalf("expected ReusedCachedSynthesis=true, got %+v", cachedResp.ModelReasoning)
		}
		if cachedResp.DiscoverySummary == nil || cachedResp.DiscoverySummary.PrunedLowValueCount != wantPruned {
			t.Fatalf("cached PrunedLowValueCount = %+v, want %d (duplicate pruned claim must be counted once)", cachedResp.DiscoverySummary, wantPruned)
		}
	})

	t.Run("spec_cap_overlap_between_model_merge_and_final_synthesis_counted_once", func(t *testing.T) {
		ws := setupWorkspace(t)
		svc, _, cfg := newTwoModelService(t, `{"opportunities":[],"evolution_risks":[]}`, `{"opportunities":[],"evolution_risks":[]}`)
		if _, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
			Action:        transport.ProjectActionSync,
			WorkspacePath: ws,
		}, "", nil); err != nil {
			t.Fatalf("Project(sync): %v", err)
		}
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

		makeStaticSpec := func(id, title string) types.DiscoveryOpportunity {
			return types.DiscoveryOpportunity{
				ID:                      id,
				Title:                   title,
				Perspective:             types.PerspectiveArchitecture,
				EpistemicTier:           types.EpistemicSpeculative,
				Classification:          types.DiscoverySpeculativeFutureIdea,
				ActionTier:              types.ActionTierSpeculativeIdea,
				SourceKind:              "static_analysis",
				WhatIsMissing:           "Speculative modularity option.",
				WhyItMatters:            "Could simplify future extension.",
				AffectedWorkflow:        "App architecture.",
				EvidenceRefs:            []string{"pkg/app/app.go:3"},
				ConsequenceIfUnresolved: "Moderate coupling.",
				RecommendedSolution:     "Extract boundary.",
				EstimatedCost:           "Medium.",
				ExpectedBenefit:         "Cleaner separation.",
				UserValue:               5,
				EngineeringImpact:       5,
				ImplementationCost:      1,
				TechnicalRisk:           1,
				Confidence:              0.9,
			}
		}

		// MaxOpportunities=10 => specCap=2. Base has 2 high-scoring static speculative items and 0 optional/mandatory.
		base := intel.DiscoverResult{
			Opportunities: []types.DiscoveryOpportunity{
				makeStaticSpec("static:spec:1", "Static speculative one"),
				makeStaticSpec("static:spec:2", "Static speculative two"),
			},
			Summary:         &types.DiscoveryRankingSummary{SpeculativeIdeas: 2, PrunedLowValueCount: 0},
			ClosureVerified: true,
		}
		dOpts := intel.DiscoverOptions{
			Perspectives:          []types.DiscoveryPerspective{types.PerspectiveArchitecture},
			IncludeEvolutionRisks: false,
			MaxOpportunities:      10,
		}

		// Model A emits an optional opp (activating specCap=2) + lower-ranked speculative opp Y (pruned by specCap in A).
		modelAJSON := `{
  "opportunities": [
    {
      "id": "mod:opt:a",
      "title": "Optional boundary check",
      "perspective": "architecture",
      "epistemic_tier": "INFERRED",
      "what_is_missing": "Boundary check.",
      "why_it_matters": "Decouples callers.",
      "affected_workflow": "App execution.",
      "evidence_refs": ["pkg/app/app.go:3"],
      "consequence_if_unresolved": "Tighter coupling.",
      "recommended_solution": "Extract interface.",
      "estimated_cost": "Low.",
      "expected_benefit": "Cleaner API.",
      "user_value": 4,
      "engineering_impact": 4,
      "implementation_cost": 1,
      "technical_risk": 1,
      "confidence": 0.8
    },
    {
      "id": "mod:spec:y-a",
      "title": "Shared speculative future plugin bus",
      "perspective": "architecture",
      "epistemic_tier": "SPECULATIVE",
      "what_is_missing": "Plugin bus.",
      "why_it_matters": "Future extensibility.",
      "affected_workflow": "App execution.",
      "evidence_refs": ["pkg/app/app.go:3"],
      "consequence_if_unresolved": "Harder plugins.",
      "recommended_solution": "Add bus later.",
      "estimated_cost": "Medium.",
      "expected_benefit": "Flexible plugins.",
      "user_value": 3,
      "engineering_impact": 3,
      "implementation_cost": 3,
      "technical_risk": 3,
      "confidence": 0.6
    }
  ],
  "evolution_risks": []
}`
		// Model B emits ONLY the same speculative opp Y (no optional opp, so specCap is NOT active in B -> Y survives B's merge, then gets pruned in final synthesis!).
		modelBJSON := `{
  "opportunities": [
    {
      "id": "mod:spec:y-b",
      "title": "Shared speculative future plugin bus",
      "perspective": "architecture",
      "epistemic_tier": "SPECULATIVE",
      "what_is_missing": "Plugin bus.",
      "why_it_matters": "Future extensibility.",
      "affected_workflow": "App execution.",
      "evidence_refs": ["pkg/app/app.go:3"],
      "consequence_if_unresolved": "Harder plugins.",
      "recommended_solution": "Add bus later.",
      "estimated_cost": "Medium.",
      "expected_benefit": "Flexible plugins.",
      "user_value": 3,
      "engineering_impact": 3,
      "implementation_cost": 3,
      "technical_risk": 3,
      "confidence": 0.6
    }
  ],
  "evolution_risks": []
}`
		mA, err := intel.MergeModelDiscovery(base, modelAJSON, liveSB, rec.Graph, dOpts)
		if err != nil {
			t.Fatalf("MergeModelDiscovery A: %v", err)
		}
		if len(mA.ModelPrunedKeys) != 1 {
			t.Fatalf("expected Model A to prune Y once via specCap, got ModelPrunedKeys=%v", mA.ModelPrunedKeys)
		}
		mB, err := intel.MergeModelDiscovery(base, modelBJSON, liveSB, rec.Graph, dOpts)
		if err != nil {
			t.Fatalf("MergeModelDiscovery B: %v", err)
		}
		if len(mB.ModelPrunedKeys) != 0 {
			t.Fatalf("expected Model B not to prune Y without optional/mandatory opp, got ModelPrunedKeys=%v", mB.ModelPrunedKeys)
		}

		finalMerged, _, _, _ := buildDiscoveryReasoningMerge(
			liveSB,
			rec.Graph,
			transport.ProjectRequest{Action: transport.ProjectActionDiscover, ReasoningDepth: types.WorkflowDepthDeep},
			"anthropic",
			"f003-speccap-key",
			base,
			dOpts,
			map[string]bool{"static:spec:1": true, "static:spec:2": true},
			[]modelDiscOutcome{
				{target: cfg.Models[0], merged: mA},
				{target: cfg.Models[1], merged: mB},
			},
		)
		if finalMerged.Summary == nil || finalMerged.Summary.PrunedLowValueCount != 1 {
			t.Fatalf("expected Y pruned in A and final synthesis to be counted ONCE, got %+v", finalMerged.Summary)
		}
	})

	t.Run("capped_substantive_overlap_not_counted_as_pruned_live_and_cached", func(t *testing.T) {
		ws := setupWorkspace(t)
		// Model A emits low-value risk X and low-value opportunity X (both pruned by isLowValueDiscoveryNoise),
		// plus a distinct unmatched low-value risk Z that SHOULD still be counted once.
		gptCapped := `{
  "opportunities": [
    {
      "id": "opp:low-x",
      "title": "Shared capped architecture interface",
      "perspective": "architecture",
      "epistemic_tier": "INFERRED",
      "what_is_missing": "Minor speculative interface note.",
      "why_it_matters": "Low likelihood edge case.",
      "affected_workflow": "App execution.",
      "evidence_refs": ["pkg/app/app.go:3"],
      "consequence_if_unresolved": "Negligible impact.",
      "recommended_solution": "Defer until needed.",
      "estimated_cost": "High (5 days).",
      "expected_benefit": "Minimal gain.",
      "user_value": 1,
      "engineering_impact": 1,
      "implementation_cost": 5,
      "technical_risk": 5,
      "confidence": 0.1
    }
  ],
  "evolution_risks": [
    {
      "id": "risk:low-x",
      "title": "Shared capped concurrency risk",
      "perspective": "architecture",
      "evolution_category": "concurrency",
      "epistemic_tier": "SPECULATIVE",
      "what_is_missing": "Minor speculative concurrency note.",
      "why_it_matters": "Low likelihood edge case.",
      "affected_workflow": "App execution.",
      "evidence_refs": ["pkg/app/app.go:3"],
      "consequence_if_unresolved": "Negligible impact.",
      "recommended_solution": "Defer until needed.",
      "estimated_cost": "High (5 days).",
      "expected_benefit": "Minimal gain.",
      "assumptions": ["Unlikely future concurrent callers"],
      "user_value": 1,
      "engineering_impact": 1,
      "implementation_cost": 5,
      "technical_risk": 5,
      "confidence": 0.1
    },
    {
      "id": "risk:low-z",
      "title": "Unmatched capped speculative filler",
      "perspective": "architecture",
      "evolution_category": "scalability",
      "epistemic_tier": "SPECULATIVE",
      "what_is_missing": "Minor speculative scalability note.",
      "why_it_matters": "Low likelihood edge case.",
      "affected_workflow": "App execution.",
      "evidence_refs": ["pkg/app/app.go:3"],
      "consequence_if_unresolved": "Negligible impact.",
      "recommended_solution": "Defer until needed.",
      "estimated_cost": "High (5 days).",
      "expected_benefit": "Minimal gain.",
      "assumptions": ["Unlikely future load spike"],
      "user_value": 1,
      "engineering_impact": 1,
      "implementation_cost": 5,
      "technical_risk": 5,
      "confidence": 0.1
    }
  ]
}`
		// Model B emits higher-ranked substantive items Y that fill MaxOpportunities=1,
		// PLUS substantive versions of claim X (valid, non-low-value, excluded ONLY by MaxOpportunities=1).
		geminiCapped := `{
  "opportunities": [
    {
      "id": "opp:top-y",
      "title": "Top priority modular execution contract",
      "perspective": "architecture",
      "epistemic_tier": "INFERRED",
      "what_is_missing": "Explicit service boundary for Run.",
      "why_it_matters": "Prevents callers from coupling directly to package internals.",
      "affected_workflow": "App execution.",
      "evidence_refs": ["pkg/app/app.go:3"],
      "consequence_if_unresolved": "Hard to evolve execution pipeline safely.",
      "recommended_solution": "Define a clean Runner interface at the package boundary.",
      "estimated_cost": "Low (0.5 day).",
      "expected_benefit": "Enables safe modular extension.",
      "user_value": 5,
      "engineering_impact": 5,
      "implementation_cost": 1,
      "technical_risk": 1,
      "confidence": 0.95
    },
    {
      "id": "opp:sub-x",
      "title": "  SHARED Capped Architecture Interface  ",
      "perspective": "architecture",
      "epistemic_tier": "INFERRED",
      "what_is_missing": "Interface abstraction around Run.",
      "why_it_matters": "Decouples callers from concrete implementation.",
      "affected_workflow": "App execution.",
      "evidence_refs": ["pkg/app/app.go:3"],
      "consequence_if_unresolved": "Tighter coupling across callers.",
      "recommended_solution": "Introduce minimal interface for callers.",
      "estimated_cost": "Low (0.5 day).",
      "expected_benefit": "Improves testability and flexibility.",
      "user_value": 4,
      "engineering_impact": 4,
      "implementation_cost": 2,
      "technical_risk": 2,
      "confidence": 0.8
    }
  ],
  "evolution_risks": [
    {
      "id": "risk:top-y",
      "title": "Top priority failure recovery risk",
      "perspective": "architecture",
      "evolution_category": "failure_recovery",
      "epistemic_tier": "SPECULATIVE",
      "what_is_missing": "Graceful recovery boundaries for Run.",
      "why_it_matters": "Transient faults will cascade as dependencies grow.",
      "affected_workflow": "App execution.",
      "evidence_refs": ["pkg/app/app.go:3"],
      "consequence_if_unresolved": "Cascading failures under partial outages.",
      "recommended_solution": "Add structured error boundaries and retry hooks.",
      "estimated_cost": "Low (0.5 day).",
      "expected_benefit": "Resilient failure handling under load.",
      "assumptions": ["Service grows to integrate external I/O"],
      "user_value": 5,
      "engineering_impact": 5,
      "implementation_cost": 1,
      "technical_risk": 1,
      "confidence": 0.95
    },
    {
      "id": "risk:sub-x",
      "title": "  SHARED Capped Concurrency Risk  ",
      "perspective": "architecture",
      "evolution_category": "concurrency",
      "epistemic_tier": "SPECULATIVE",
      "what_is_missing": "Shared state synchronization plan for Run.",
      "why_it_matters": "Future parallel callers could race on mutable state.",
      "affected_workflow": "App execution.",
      "evidence_refs": ["pkg/app/app.go:3"],
      "consequence_if_unresolved": "Data races under parallel traffic.",
      "recommended_solution": "Isolate mutable state behind mutex or worker.",
      "estimated_cost": "Low (0.5 day).",
      "expected_benefit": "Prevents future race conditions.",
      "assumptions": ["Concurrent callers will be introduced"],
      "user_value": 4,
      "engineering_impact": 4,
      "implementation_cost": 2,
      "technical_risk": 2,
      "confidence": 0.8
    }
  ]
}`
		svc, calls, _ := newTwoModelService(t, gptCapped, geminiCapped)

		includeEvo := true
		staticResp, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
			Action:                transport.ProjectActionDiscover,
			WorkspacePath:         ws,
			Perspectives:          []string{string(types.PerspectiveArchitecture)},
			IncludeEvolutionRisks: &includeEvo,
			MaxOpportunities:      1,
			CallerFamily:          "anthropic",
			UseModel:              false,
		}, "", nil)
		if err != nil {
			t.Fatalf("static discover (MaxOpportunities=1): %v", err)
		}
		staticPruned := 0
		if staticResp.DiscoverySummary != nil {
			staticPruned = staticResp.DiscoverySummary.PrunedLowValueCount
		}

		deepReq := transport.ProjectRequest{
			Action:                transport.ProjectActionDiscover,
			WorkspacePath:         ws,
			Perspectives:          []string{string(types.PerspectiveArchitecture)},
			IncludeEvolutionRisks: &includeEvo,
			MaxOpportunities:      1,
			CallerFamily:          "anthropic",
			UseModel:              true,
			ReasoningDepth:        types.WorkflowDepthDeep,
			CostBudgetUSD:         5.0,
			Detail:                "full",
		}

		assertCappedResp := func(label string, resp *transport.ProjectResponse) {
			t.Helper()
			if len(resp.Opportunities) != 1 || resp.Opportunities[0].ID != "opp:top-y" {
				t.Fatalf("%s: expected MaxOpportunities=1 to keep only opp:top-y, got %+v", label, resp.Opportunities)
			}
			if len(resp.EvolutionRisks) != 1 || resp.EvolutionRisks[0].ID != "risk:top-y" {
				t.Fatalf("%s: expected MaxOpportunities=1 to keep only risk:top-y, got %+v", label, resp.EvolutionRisks)
			}
			// Only unmatched low-value risk:low-z may be counted (+1); neither opp:low-x nor risk:low-x
			// may be miscounted because Model B produced substantive counterparts truncated only by MaxOpportunities=1.
			wantPruned := staticPruned + 1
			if resp.DiscoverySummary == nil || resp.DiscoverySummary.PrunedLowValueCount != wantPruned {
				t.Fatalf("%s: PrunedLowValueCount = %+v, want %d (staticPruned=%d + 1 unmatched low-value risk only)",
					label, resp.DiscoverySummary, wantPruned, staticPruned)
			}
		}

		liveResp, err := svc.ProjectWithHost(context.Background(), deepReq, "", nil)
		if err != nil {
			t.Fatalf("live capped deep discover: %v", err)
		}
		if liveResp.ModelReasoning == nil || liveResp.ModelReasoning.ReusedCachedSynthesis {
			t.Fatalf("expected fresh live synthesis, got %+v", liveResp.ModelReasoning)
		}
		assertCappedResp("live", liveResp)

		callsAfterLive := calls.Load()
		cachedResp, err := svc.ProjectWithHost(context.Background(), deepReq, "", nil)
		if err != nil {
			t.Fatalf("cached capped deep discover: %v", err)
		}
		if calls.Load() != callsAfterLive {
			t.Fatalf("expected 0 extra HTTP calls on cached replay, before=%d after=%d", callsAfterLive, calls.Load())
		}
		if cachedResp.ModelReasoning == nil || !cachedResp.ModelReasoning.ReusedCachedSynthesis {
			t.Fatalf("expected ReusedCachedSynthesis=true on cached replay, got %+v", cachedResp.ModelReasoning)
		}
		assertCappedResp("cached", cachedResp)
	})
}

func TestIntelModelReasoningSameFamilyIndependenceAndModesF004(t *testing.T) {
	setupWorkspace := func(t *testing.T) string {
		t.Helper()
		ws := t.TempDir()
		if err := os.MkdirAll(filepath.Join(ws, "pkg", "app"), 0o755); err != nil {
			t.Fatalf("mkdir pkg/app: %v", err)
		}
		if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/f004family\n\ngo 1.24\n"), 0o600); err != nil {
			t.Fatalf("write go.mod: %v", err)
		}
		if err := os.WriteFile(filepath.Join(ws, "pkg", "app", "app.go"), []byte("package app\n\nfunc Run(id string) string { return id }\n"), 0o600); err != nil {
			t.Fatalf("write app.go: %v", err)
		}
		return ws
	}

	newServiceWithModels := func(t *testing.T, models []types.ModelConfig) (*Service, *atomic.Int32, *[]string, *sync.Mutex) {
		t.Helper()
		var httpCalls atomic.Int32
		var mu sync.Mutex
		var calledModels []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			httpCalls.Add(1)
			raw, _ := io.ReadAll(r.Body)
			body := string(raw)
			var wire struct {
				Model string `json:"model"`
			}
			_ = json.Unmarshal(raw, &wire)
			mu.Lock()
			calledModels = append(calledModels, wire.Model)
			mu.Unlock()

			var content string
			switch {
			case strings.Contains(body, "# Bounded Evidence Rebuttal"):
				content = `{"rebuttals":[]}`
			case strings.Contains(body, "# Discovery Request"):
				content = fmt.Sprintf(`{"opportunities":[{"id":"opp-%s","perspective":"reliability","title":"Validate input in Run (%s)","what_is_missing":"Input guard","why_it_matters":"Prevents empty IDs","affected_workflow":"Run","evidence_refs":["pkg/app/app.go:3"],"consequence_if_unresolved":"Empty ID propagation","recommended_solution":"Return error on empty id","estimated_cost":"low","expected_benefit":"Safer contract","epistemic_tier":"INFERRED","user_value":4,"engineering_impact":4,"implementation_cost":1,"technical_risk":1,"confidence":0.8}],"evolution_risks":[]}`, wire.Model, wire.Model)
			case strings.Contains(body, "ProjectUnderstanding"):
				content = fmt.Sprintf(`{"purpose_summary":"App package (%s)","inferred_requirements":[{"id":"u-%s","statement":"Run returns valid ID (%s)","epistemic_tier":"INFERRED","evidence_refs":["pkg/app/app.go"]}]}`, wire.Model, wire.Model, wire.Model)
			default:
				content = fmt.Sprintf(`{"dimension_updates":{"existing_behavior":{"summary":"Run echoes ID (%s)","severity":"low","epistemic_tier":"INFERRED","evidence_refs":["pkg/app/app.go"]}},"requirement_conflicts":[{"id":"c-%s","summary":"Empty ID contract (%s)","evidence_refs":["pkg/app/app.go:3"],"epistemic_tier":"INFERRED"}]}`, wire.Model, wire.Model, wire.Model)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"finish_reason": "stop",
					"message":       map[string]any{"role": "assistant", "content": content},
				}},
				"usage": map[string]any{"prompt_tokens": 90, "completion_tokens": 40, "total_tokens": 130},
			})
		}))
		t.Cleanup(srv.Close)

		store, err := session.NewStore(t.TempDir())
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
		cfg.Models = models
		eng := engine.NewMultiProviderEngine(cfg, prompts.NewBuilder(""))
		reg := engine.NewRegistry()
		eng.RegisterAliases(reg)
		return New(cfg, store, reg, prompts.NewBuilder("")), &httpCalls, &calledModels, &mu
	}

	sameFamilyModels := []types.ModelConfig{
		{
			Alias:     "gpt-primary",
			Family:    "openai",
			Engine:    "multi-provider",
			Provider:  "mockprov",
			Model:     "gpt-primary",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{InputPer1M: 1, OutputPer1M: 2, FixedPerCallUSD: 0.001},
		},
		{
			Alias:     "codex-secondary",
			Family:    "codex", // Normalizes to "openai" via config.DetectHostFamily/normalizeFamily.
			Engine:    "multi-provider",
			Provider:  "mockprov",
			Model:     "codex-secondary",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{InputPer1M: 1, OutputPer1M: 2, FixedPerCallUSD: 0.001},
		},
	}

	distinctFamilyModels := []types.ModelConfig{
		{
			Alias:     "codex-primary",
			Family:    "codex", // Normalizes to "openai".
			Engine:    "multi-provider",
			Provider:  "mockprov",
			Model:     "codex-primary",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{InputPer1M: 1, OutputPer1M: 2, FixedPerCallUSD: 0.001},
		},
		{
			Alias:     "gemini-peer",
			Family:    "gemini", // Normalizes to "google".
			Engine:    "multi-provider",
			Provider:  "mockprov",
			Model:     "gemini-peer",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{InputPer1M: 1, OutputPer1M: 2, FixedPerCallUSD: 0.001},
		},
	}

	t.Run("deep_adaptive_same_family_only_uses_single_target_plus_fallback", func(t *testing.T) {
		t.Setenv("CROSSVERIFY_HOST_FAMILY", "")
		for _, callerFam := range []string{"", "anthropic"} {
			label := callerFam
			if label == "" {
				label = "unknown_host"
			}
			t.Run(label, func(t *testing.T) {
				ws := setupWorkspace(t)
				svc, _, calledModels, mu := newServiceWithModels(t, sameFamilyModels)

				targets, fbs, _, err := svc.intel.resolveReasoningModels(transport.ProjectRequest{
					Action:         transport.ProjectActionDiscover,
					WorkspacePath:  ws,
					CallerFamily:   callerFam,
					ReasoningDepth: types.WorkflowDepthDeep,
					UseModel:       true,
				}, "")
				if err != nil {
					t.Fatalf("resolveReasoningModels: %v", err)
				}
				if len(targets) != 1 || targets[0].Alias != "gpt-primary" {
					t.Fatalf("expected 1 primary target [gpt-primary] when only same-family models exist, got %+v", targets)
				}
				if len(fbs) != 1 || fbs[0].Alias != "codex-secondary" {
					t.Fatalf("expected same-family candidate [codex-secondary] demoted to fallbacks, got %+v", fbs)
				}

				for _, act := range []struct {
					name    string
					action  string
					targets []string
				}{
					{name: "discover", action: transport.ProjectActionDiscover},
					{name: "understand", action: transport.ProjectActionUnderstand},
					{name: "impact", action: transport.ProjectActionImpact, targets: []string{"pkg/app/app.go"}},
				} {
					resp, perr := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
						Action:         act.action,
						WorkspacePath:  ws,
						TargetPaths:    act.targets,
						CallerFamily:   callerFam,
						TaskType:       types.TaskArchitectureReview,
						ReasoningDepth: types.WorkflowDepthDeep,
						UseModel:       true,
						CostBudgetUSD:  5.0,
						Detail:         "full",
					}, "", nil)
					if perr != nil {
						t.Fatalf("%s deep adaptive: %v", act.name, perr)
					}
					if resp.ModelReasoning == nil {
						t.Fatalf("%s: expected ModelReasoning", act.name)
					}
					if resp.ModelReasoning.Mode != "single_model" {
						t.Fatalf("%s: Mode = %q, want \"single_model\"", act.name, resp.ModelReasoning.Mode)
					}
					if len(resp.ModelReasoning.IndependentAnalyses) != 1 || resp.ModelReasoning.IndependentAnalyses[0].ModelAlias != "gpt-primary" {
						t.Fatalf("%s: expected 1 analysis from gpt-primary, got %+v", act.name, resp.ModelReasoning.IndependentAnalyses)
					}
				}

				mu.Lock()
				for _, m := range *calledModels {
					if m == "codex-secondary" {
						mu.Unlock()
						t.Fatalf("same-family fallback codex-secondary should not have been called as a peer target; called=%v", *calledModels)
					}
				}
				mu.Unlock()
			})
		}
	})

	t.Run("explicit_same_family_models_labeled_same_family_multi_model_live_and_cached", func(t *testing.T) {
		ws := setupWorkspace(t)
		svc, calls, _, _ := newServiceWithModels(t, sameFamilyModels)

		for _, act := range []struct {
			name    string
			action  string
			targets []string
		}{
			{name: "discover", action: transport.ProjectActionDiscover},
			{name: "understand", action: transport.ProjectActionUnderstand},
			{name: "impact", action: transport.ProjectActionImpact, targets: []string{"pkg/app/app.go"}},
		} {
			req := transport.ProjectRequest{
				Action:        act.action,
				WorkspacePath: ws,
				TargetPaths:   act.targets,
				Models:        []string{"gpt-primary", "codex-secondary"},
				UseModel:      true,
				CostBudgetUSD: 5.0,
				Detail:        "full",
			}
			callsBeforeLive := calls.Load()
			liveResp, err := svc.ProjectWithHost(context.Background(), req, "", nil)
			if err != nil {
				t.Fatalf("%s live explicit same-family: %v", act.name, err)
			}
			if gotLiveCalls := calls.Load() - callsBeforeLive; gotLiveCalls != 2 {
				t.Fatalf("%s live: expected exactly 2 HTTP calls (0 rebuttal calls for same-family pair), got %d", act.name, gotLiveCalls)
			}
			if liveResp.ModelReasoning == nil {
				t.Fatalf("%s: expected ModelReasoning", act.name)
			}
			if liveResp.ModelReasoning.Mode != "same_family_multi_model" {
				t.Fatalf("%s live: Mode = %q, want \"same_family_multi_model\" (must NOT be independent_multi_model)", act.name, liveResp.ModelReasoning.Mode)
			}
			if liveResp.ModelReasoning.CallsUsed != 2 {
				t.Fatalf("%s live: CallsUsed = %d, want 2 (no rebuttal call)", act.name, liveResp.ModelReasoning.CallsUsed)
			}
			if len(liveResp.ModelReasoning.IndependentAnalyses) != 2 {
				t.Fatalf("%s live: expected 2 analyses for explicit same-family pins, got %+v", act.name, liveResp.ModelReasoning.IndependentAnalyses)
			}
			assertSkippedRebuttal := func(phase string, layers []types.ReasoningLayerRecord) {
				t.Helper()
				for _, l := range layers {
					if l.Layer == "evidence_rebuttal" {
						if l.Status != "skipped" || l.Reason != "no_novel_claims" {
							t.Fatalf("%s %s: evidence_rebuttal layer = %+v, want status=skipped reason=no_novel_claims", act.name, phase, l)
						}
						return
					}
				}
				t.Fatalf("%s %s: expected skipped evidence_rebuttal layer, got %+v", act.name, phase, layers)
			}
			assertSkippedRebuttal("live", liveResp.ModelReasoning.ExecutedLayers)

			callsBeforeCache := calls.Load()
			cachedResp, err := svc.ProjectWithHost(context.Background(), req, "", nil)
			if err != nil {
				t.Fatalf("%s cached explicit same-family: %v", act.name, err)
			}
			if calls.Load() != callsBeforeCache {
				t.Fatalf("%s cached: expected 0 extra HTTP calls, before=%d after=%d", act.name, callsBeforeCache, calls.Load())
			}
			if cachedResp.ModelReasoning == nil || !cachedResp.ModelReasoning.ReusedCachedSynthesis {
				t.Fatalf("%s cached: expected ReusedCachedSynthesis=true, got %+v", act.name, cachedResp.ModelReasoning)
			}
			if cachedResp.ModelReasoning.Mode != "same_family_multi_model" {
				t.Fatalf("%s cached: Mode = %q, want \"same_family_multi_model\"", act.name, cachedResp.ModelReasoning.Mode)
			}
			assertSkippedRebuttal("cached", cachedResp.ModelReasoning.ExecutedLayers)
		}
	})

	t.Run("distinct_normalized_families_labeled_independent_multi_model_live_and_cached", func(t *testing.T) {
		ws := setupWorkspace(t)
		svc, calls, _, _ := newServiceWithModels(t, distinctFamilyModels)

		for _, act := range []struct {
			name    string
			action  string
			targets []string
		}{
			{name: "discover", action: transport.ProjectActionDiscover},
			{name: "understand", action: transport.ProjectActionUnderstand},
			{name: "impact", action: transport.ProjectActionImpact, targets: []string{"pkg/app/app.go"}},
		} {
			req := transport.ProjectRequest{
				Action:         act.action,
				WorkspacePath:  ws,
				TargetPaths:    act.targets,
				CallerFamily:   "anthropic",
				ReasoningDepth: types.WorkflowDepthDeep,
				UseModel:       true,
				CostBudgetUSD:  5.0,
				Detail:         "full",
			}
			liveResp, err := svc.ProjectWithHost(context.Background(), req, "", nil)
			if err != nil {
				t.Fatalf("%s live distinct families: %v", act.name, err)
			}
			if liveResp.ModelReasoning == nil || liveResp.ModelReasoning.Mode != "independent_multi_model" {
				t.Fatalf("%s live: expected Mode=\"independent_multi_model\", got %+v", act.name, liveResp.ModelReasoning)
			}
			if len(liveResp.ModelReasoning.IndependentAnalyses) != 2 {
				t.Fatalf("%s live: expected 2 analyses, got %+v", act.name, liveResp.ModelReasoning.IndependentAnalyses)
			}

			callsBeforeCache := calls.Load()
			cachedResp, err := svc.ProjectWithHost(context.Background(), req, "", nil)
			if err != nil {
				t.Fatalf("%s cached distinct families: %v", act.name, err)
			}
			if calls.Load() != callsBeforeCache {
				t.Fatalf("%s cached: expected 0 extra HTTP calls, before=%d after=%d", act.name, callsBeforeCache, calls.Load())
			}
			if cachedResp.ModelReasoning == nil || !cachedResp.ModelReasoning.ReusedCachedSynthesis || cachedResp.ModelReasoning.Mode != "independent_multi_model" {
				t.Fatalf("%s cached: expected ReusedCachedSynthesis=true and Mode=\"independent_multi_model\", got %+v", act.name, cachedResp.ModelReasoning)
			}
		}
	})
}

func TestIntelModelReasoningFailoverRecordsUsedModelAcrossWorkersAndPreservesFailureDiagnostics(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "pkg"), 0o755); err != nil {
		t.Fatalf("mkdir pkg: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/f002usedmodel\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "pkg", "app.go"), []byte("package pkg\n\nfunc Run(id string) string { return id }\n"), 0o600); err != nil {
		t.Fatalf("write pkg/app.go: %v", err)
	}

	var (
		localCalls atomic.Int32
		failLocal  atomic.Bool
	)
	localSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		localCalls.Add(1)
		if failLocal.Load() {
			http.Error(w, "local fallback unavailable", http.StatusInternalServerError)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)
		var content string
		switch {
		case strings.Contains(body, "# Discovery Request"):
			content = `{"opportunities":[{"id":"fb-disc-1","perspective":"reliability","title":"Guard empty id in Run","what_is_missing":"Guard","why_it_matters":"Safety","affected_workflow":"Run","evidence_refs":["pkg/app.go:3"],"consequence_if_unresolved":"Empty string","recommended_solution":"Check id","estimated_cost":"low","expected_benefit":"Safer contract","epistemic_tier":"INFERRED","user_value":4,"engineering_impact":4,"implementation_cost":1,"technical_risk":1,"confidence":0.8}],"evolution_risks":[]}`
		case strings.Contains(body, "ProjectUnderstanding"):
			content = `{"purpose_summary":"Local fallback understand","inferred_requirements":[{"id":"fb-u1","statement":"Run returns id","epistemic_tier":"INFERRED","evidence_refs":["pkg/app.go"]}]}`
		default:
			content = `{"dimension_updates":{"existing_behavior":{"summary":"Local fallback impact","severity":"low","epistemic_tier":"INFERRED","evidence_refs":["pkg/app.go"]}},"requirement_conflicts":[]}`
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"finish_reason": "stop",
				"message":       map[string]any{"role": "assistant", "content": content},
			}},
			"usage": map[string]any{"prompt_tokens": 50, "completion_tokens": 25, "total_tokens": 75},
		})
	}))
	defer localSrv.Close()

	normWS, err := config.NormalizeWorkspacePath(ws)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath: %v", err)
	}
	cfg := config.DefaultConfig()
	cfg.Providers = map[string]config.ProviderConfig{
		"remote_openai": {
			Type:                      config.ProviderTypeOpenAICompat,
			BaseURL:                   "https://api.openai.com/v1",
			APIKey:                    "remote-key",
			APIFormat:                 config.APIFormatOpenAIChat,
			RequestTimeoutSeconds:     5,
			BillingOverheadMultiplier: 1.0,
		},
		"local_magpie": {
			Type:                      config.ProviderTypeMagpie,
			BaseURL:                   localSrv.URL,
			APIKey:                    "local-key",
			APIFormat:                 config.APIFormatOpenAIChat,
			RequestTimeoutSeconds:     5,
			BillingOverheadMultiplier: 1.0,
		},
	}
	cfg.Models = []types.ModelConfig{
		{
			Alias:     "remote-primary",
			Family:    "openai",
			Engine:    "multi-provider",
			Provider:  "remote_openai",
			Model:     "gpt-remote",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{InputPer1M: 1, OutputPer1M: 2, FixedPerCallUSD: 0.001},
		},
		{
			Alias:     "local-fallback",
			Family:    "qwen",
			Engine:    "multi-provider",
			Provider:  "local_magpie",
			Model:     "qwen-local",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{InputPer1M: 0.1, OutputPer1M: 0.2, FixedPerCallUSD: 0.0005},
		},
	}
	cfg.Projects[normWS] = config.ProjectConfig{
		EgressPolicy: &config.EgressPolicy{LocalOnly: true},
	}
	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	eng := engine.NewMultiProviderEngine(cfg, prompts.NewBuilder(""))
	reg := engine.NewRegistry()
	eng.RegisterAliases(reg)
	svc := New(cfg, store, reg, prompts.NewBuilder(""))

	for _, tc := range []struct {
		action  string
		targets []string
	}{
		{action: transport.ProjectActionDiscover},
		{action: transport.ProjectActionUnderstand},
		{action: transport.ProjectActionImpact, targets: []string{"pkg/app.go"}},
	} {
		resp, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
			Action:        tc.action,
			WorkspacePath: ws,
			TargetPaths:   tc.targets,
			CallerFamily:  "anthropic",
			UseModel:      true,
			CostBudgetUSD: 5.0,
		}, "", nil)
		if err != nil {
			t.Fatalf("%s failover failed: %v", tc.action, err)
		}
		if resp.ModelReasoning == nil || len(resp.ModelReasoning.IndependentAnalyses) != 1 || resp.ModelReasoning.IndependentAnalyses[0].ModelAlias != "local-fallback" {
			t.Fatalf("%s: expected ModelReasoning.IndependentAnalyses to record local-fallback, got %+v", tc.action, resp.ModelReasoning)
		}
		if resp.DeveloperSummary == nil || len(resp.DeveloperSummary.ContributingModels) != 1 || !strings.Contains(resp.DeveloperSummary.ContributingModels[0], "local-fallback") {
			t.Fatalf("%s: expected DeveloperSummary.ContributingModels to identify local-fallback, got %+v", tc.action, resp.DeveloperSummary)
		}
		foundTrace := false
		for _, l := range resp.ReasoningTrace {
			if l.Layer == "primary_model" && len(l.ModelsUsed) == 1 && l.ModelsUsed[0] == "local-fallback" {
				foundTrace = true
			}
		}
		if !foundTrace {
			t.Fatalf("%s: expected ReasoningTrace primary_model to record local-fallback, got %+v", tc.action, resp.ReasoningTrace)
		}
	}

	// Failure diagnostics must still attribute failure to the originally scheduled target ("remote-primary")
	// when a scheduled peer fails while another succeeds.
	partResp, partErr := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		Models:        []string{"remote-primary", "local-fallback"},
		CallerFamily:  "anthropic",
		UseModel:      true,
		CostBudgetUSD: 5.0,
	}, "", nil)
	if partErr != nil {
		t.Fatalf("partial 2-model discover failed: %v", partErr)
	}
	foundSchedFailWarn := false
	for _, w := range partResp.Warnings {
		if strings.Contains(w, "independent model remote-primary failed") {
			foundSchedFailWarn = true
			break
		}
	}
	if !foundSchedFailWarn {
		t.Fatalf("expected failure diagnostic to name originally scheduled remote-primary, got warnings=%v", partResp.Warnings)
	}
	if partResp.ModelReasoning == nil || len(partResp.ModelReasoning.IndependentAnalyses) != 1 || partResp.ModelReasoning.IndependentAnalyses[0].ModelAlias != "local-fallback" {
		t.Fatalf("expected surviving contributor local-fallback, got %+v", partResp.ModelReasoning)
	}

	failLocal.Store(true)
	_, _, _, _, dErr := svc.intel.runDiscoveryModelReasoning(
		context.Background(),
		func() *config.ResolvedWorkspacePolicy {
			p, _ := config.ResolveWorkspacePolicyStrict(cfg, ws)
			return p
		}(),
		func() *sandbox.Sandbox {
			p, _ := config.ResolveWorkspacePolicyStrict(cfg, ws)
			s, _ := sandbox.New(filepath.FromSlash(p.CanonicalWorkspace), nil, p.DenyGlobs)
			return s
		}(),
		nil,
		transport.ProjectRequest{
			Action:        transport.ProjectActionDiscover,
			WorkspacePath: ws,
			CallerFamily:  "anthropic",
			UseModel:      true,
			MaxModelCalls: 1,
		},
		"",
		intel.ProjectReasoningPolicy{ShouldUseModel: true, TriggerMode: "explicit_model", TargetCount: 1, MaxModelCalls: 1, MaxTurnsPerCall: 1},
		newRequestCallLimiter(1),
		intel.DiscoverResult{},
		intel.DiscoverOptions{},
		nil,
	)
	if dErr == nil {
		t.Fatalf("expected failure when both remote-primary (egress) and local-fallback (500) fail")
	}
}

func TestIntelModelReasoningSkipCacheOnTransientLayerFailureAndPreservePolicySkips(t *testing.T) {
	t.Parallel()
	setupWS := func(t *testing.T) string {
		t.Helper()
		ws := t.TempDir()
		if err := os.MkdirAll(filepath.Join(ws, "pkg"), 0o755); err != nil {
			t.Fatalf("mkdir pkg: %v", err)
		}
		if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/f003cache\n\ngo 1.24\n"), 0o600); err != nil {
			t.Fatalf("write go.mod: %v", err)
		}
		if err := os.WriteFile(filepath.Join(ws, "pkg", "app.go"), []byte("package pkg\n\nfunc Run(id string) string { return id }\n"), 0o600); err != nil {
			t.Fatalf("write pkg/app.go: %v", err)
		}
		return ws
	}

	newTwoModelHarness := func(t *testing.T, failSecondary, failRebuttal *atomic.Bool) (*Service, *atomic.Int32) {
		t.Helper()
		var totalCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			totalCalls.Add(1)
			raw, _ := io.ReadAll(r.Body)
			body := string(raw)
			var wire struct {
				Model string `json:"model"`
			}
			_ = json.Unmarshal(raw, &wire)

			isRebuttal := strings.Contains(body, "# Bounded Evidence Rebuttal")
			if isRebuttal && failRebuttal != nil && failRebuttal.Load() {
				http.Error(w, "transient rebuttal error", http.StatusInternalServerError)
				return
			}
			if !isRebuttal && wire.Model == "gemini-rev" && failSecondary != nil && failSecondary.Load() {
				http.Error(w, "transient secondary error", http.StatusInternalServerError)
				return
			}

			var content string
			switch {
			case isRebuttal:
				content = `{"rebuttals":[{"target_id":"m1","stance":"CORROBORATE","rationale":"Verified pkg/app.go:3","evidence_refs":["pkg/app.go:3"]}]}`
			case strings.Contains(body, "# Discovery Request"):
				if wire.Model == "gpt-rev" {
					content = `{"opportunities":[{"id":"m1","perspective":"reliability","title":"Validate id in Run","what_is_missing":"Validation","why_it_matters":"Safety","affected_workflow":"Run","evidence_refs":["pkg/app.go:3"],"consequence_if_unresolved":"Empty id","recommended_solution":"Guard empty id","estimated_cost":"low","expected_benefit":"Safe","epistemic_tier":"INFERRED","user_value":4,"engineering_impact":4,"implementation_cost":1,"technical_risk":1,"confidence":0.85}],"evolution_risks":[]}`
				} else {
					content = `{"opportunities":[{"id":"m2","perspective":"maintainability","title":"Add unit tests for Run","what_is_missing":"Tests","why_it_matters":"Coverage","affected_workflow":"Run","evidence_refs":["pkg/app.go:3"],"consequence_if_unresolved":"Regressions","recommended_solution":"Add test","estimated_cost":"low","expected_benefit":"Confidence","epistemic_tier":"INFERRED","user_value":4,"engineering_impact":4,"implementation_cost":1,"technical_risk":1,"confidence":0.85}],"evolution_risks":[]}`
				}
			case strings.Contains(body, "ProjectUnderstanding"):
				if wire.Model == "gpt-rev" {
					content = `{"purpose_summary":"App module","inferred_requirements":[{"id":"u1","statement":"Run guards empty id","epistemic_tier":"INFERRED","evidence_refs":["pkg/app.go:3"]}]}`
				} else {
					content = `{"purpose_summary":"App module","known_gaps":[{"id":"u2","statement":"Missing unit test for Run","epistemic_tier":"INFERRED","evidence_refs":["pkg/app.go:3"]}]}`
				}
			default:
				if wire.Model == "gpt-rev" {
					content = `{"requirement_conflicts":[{"id":"c1","summary":"Signature change affects callers","evidence_refs":["pkg/app.go:3"],"epistemic_tier":"INFERRED"}]}`
				} else {
					content = `{"simplification_opportunities":[{"id":"s1","summary":"Simplify Run contract","affected_paths":["pkg/app.go"],"expected_benefit":"Simpler callers"}]}`
				}
			}

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"finish_reason": "stop",
					"message":       map[string]any{"role": "assistant", "content": content},
				}},
				"usage": map[string]any{"prompt_tokens": 80, "completion_tokens": 35, "total_tokens": 115},
			})
		}))
		t.Cleanup(srv.Close)

		cfg := config.DefaultConfig()
		cfg.Providers = map[string]config.ProviderConfig{
			"mockprov": {
				Type:                      config.ProviderTypeOpenAICompat,
				BaseURL:                   srv.URL,
				APIKey:                    "test-key",
				APIFormat:                 config.APIFormatOpenAIChat,
				RequestTimeoutSeconds:     5,
				BillingOverheadMultiplier: 1.0,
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
		store, err := session.NewStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		eng := engine.NewMultiProviderEngine(cfg, prompts.NewBuilder(""))
		reg := engine.NewRegistry()
		eng.RegisterAliases(reg)
		return New(cfg, store, reg, prompts.NewBuilder("")), &totalCalls
	}

	for _, tc := range []struct {
		name    string
		action  string
		targets []string
	}{
		{name: "discover", action: transport.ProjectActionDiscover},
		{name: "understand", action: transport.ProjectActionUnderstand},
		{name: "impact", action: transport.ProjectActionImpact, targets: []string{"pkg/app.go"}},
	} {
		t.Run(tc.name+"_secondary_recovers_after_transient_500", func(t *testing.T) {
			ws := setupWS(t)
			var failSec atomic.Bool
			failSec.Store(true)
			svc, calls := newTwoModelHarness(t, &failSec, nil)

			req := transport.ProjectRequest{
				Action:         tc.action,
				WorkspacePath:  ws,
				TargetPaths:    tc.targets,
				CallerFamily:   "anthropic",
				UseModel:       true,
				ReasoningDepth: types.WorkflowDepthDeep,
				CostBudgetUSD:  5.0,
				Detail:         "full",
			}

			// Request 1: secondary model fails transiently -> degraded partial 1-model output, MUST NOT cache.
			r1, err := svc.ProjectWithHost(context.Background(), req, "", nil)
			if err != nil {
				t.Fatalf("request 1 failed: %v", err)
			}
			if r1.ModelReasoning == nil || len(r1.ModelReasoning.IndependentAnalyses) != 1 {
				t.Fatalf("request 1: expected 1 partial analysis on secondary transient failure, got %+v", r1.ModelReasoning)
			}
			degradedLayer := false
			for _, l := range r1.ModelReasoning.ExecutedLayers {
				if l.Layer == "secondary_model" && l.Status == "degraded" {
					degradedLayer = true
				}
			}
			if !degradedLayer {
				t.Fatalf("request 1: expected secondary_model degraded in ExecutedLayers, got %+v", r1.ModelReasoning.ExecutedLayers)
			}

			// Request 2: secondary recovers -> MUST execute fresh (not return degraded cached output).
			failSec.Store(false)
			callsBeforeR2 := calls.Load()
			r2, err := svc.ProjectWithHost(context.Background(), req, "", nil)
			if err != nil {
				t.Fatalf("request 2 failed: %v", err)
			}
			if calls.Load() <= callsBeforeR2 {
				t.Fatalf("request 2: expected fresh HTTP calls after degraded request 1, before=%d after=%d", callsBeforeR2, calls.Load())
			}
			if r2.ModelReasoning == nil || r2.ModelReasoning.ReusedCachedSynthesis {
				t.Fatalf("request 2: must NOT reuse cache from degraded request 1, got %+v", r2.ModelReasoning)
			}
			if len(r2.ModelReasoning.IndependentAnalyses) != 2 {
				t.Fatalf("request 2: expected full recovered 2-model analyses, got %+v", r2.ModelReasoning.IndependentAnalyses)
			}
			for _, l := range r2.ModelReasoning.ExecutedLayers {
				if l.Status == "degraded" {
					t.Fatalf("request 2: expected no degraded layers after recovery, got %+v", r2.ModelReasoning.ExecutedLayers)
				}
			}

			// Request 3: healthy result from request 2 IS cached and reused with 0 HTTP calls.
			callsBeforeR3 := calls.Load()
			r3, err := svc.ProjectWithHost(context.Background(), req, "", nil)
			if err != nil {
				t.Fatalf("request 3 failed: %v", err)
			}
			if calls.Load() != callsBeforeR3 || r3.ModelReasoning == nil || !r3.ModelReasoning.ReusedCachedSynthesis {
				t.Fatalf("request 3: expected cached reuse of healthy request 2, calls=%d->%d mr=%+v", callsBeforeR3, calls.Load(), r3.ModelReasoning)
			}
		})
	}

	t.Run("rebuttal_transient_failure_skips_cache_until_recovered", func(t *testing.T) {
		ws := setupWS(t)
		var failReb atomic.Bool
		failReb.Store(true)
		svc, calls := newTwoModelHarness(t, nil, &failReb)

		req := transport.ProjectRequest{
			Action:         transport.ProjectActionDiscover,
			WorkspacePath:  ws,
			CallerFamily:   "anthropic",
			UseModel:       true,
			ReasoningDepth: types.WorkflowDepthDeep,
			CostBudgetUSD:  5.0,
			Detail:         "full",
		}

		r1, err := svc.ProjectWithHost(context.Background(), req, "", nil)
		if err != nil {
			t.Fatalf("rebuttal fail request 1: %v", err)
		}
		if r1.ModelReasoning == nil || len(r1.ModelReasoning.Rebuttals) != 0 {
			t.Fatalf("expected 0 rebuttals on degraded rebuttal request 1, got %+v", r1.ModelReasoning)
		}

		failReb.Store(false)
		callsBeforeR2 := calls.Load()
		r2, err := svc.ProjectWithHost(context.Background(), req, "", nil)
		if err != nil {
			t.Fatalf("rebuttal recovery request 2: %v", err)
		}
		if calls.Load() <= callsBeforeR2 || r2.ModelReasoning == nil || r2.ModelReasoning.ReusedCachedSynthesis {
			t.Fatalf("expected fresh execution when request 1 rebuttal degraded, calls=%d->%d mr=%+v", callsBeforeR2, calls.Load(), r2.ModelReasoning)
		}
		if len(r2.ModelReasoning.Rebuttals) != 1 {
			t.Fatalf("expected recovered rebuttal on request 2, got %+v", r2.ModelReasoning.Rebuttals)
		}
	})

	t.Run("intentional_policy_skips_preserve_cache_reuse", func(t *testing.T) {
		ws := setupWS(t)
		svc, calls := newTwoModelHarness(t, nil, nil)

		for _, maxCalls := range []int{1, 2} {
			req := transport.ProjectRequest{
				Action:         transport.ProjectActionDiscover,
				WorkspacePath:  ws,
				CallerFamily:   "anthropic",
				UseModel:       true,
				ReasoningDepth: types.WorkflowDepthDeep,
				MaxModelCalls:  maxCalls,
				CostBudgetUSD:  5.0,
			}
			r1, err := svc.ProjectWithHost(context.Background(), req, "", nil)
			if err != nil {
				t.Fatalf("max_model_calls=%d request 1: %v", maxCalls, err)
			}
			if r1.ModelReasoning == nil || r1.ModelReasoning.ReusedCachedSynthesis {
				t.Fatalf("max_model_calls=%d request 1 should be fresh, got %+v", maxCalls, r1.ModelReasoning)
			}
			callsBeforeR2 := calls.Load()
			r2, err := svc.ProjectWithHost(context.Background(), req, "", nil)
			if err != nil {
				t.Fatalf("max_model_calls=%d request 2: %v", maxCalls, err)
			}
			if calls.Load() != callsBeforeR2 || r2.ModelReasoning == nil || !r2.ModelReasoning.ReusedCachedSynthesis {
				t.Fatalf("max_model_calls=%d request 2 should reuse cache on intentional policy skip, calls=%d->%d mr=%+v",
					maxCalls, callsBeforeR2, calls.Load(), r2.ModelReasoning)
			}
		}
	})
}

func TestIntelModelReasoningSuiteLedgerTotalsPreflight(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "pkg"), 0o755); err != nil {
		t.Fatalf("mkdir pkg: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/f007suite\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "pkg", "app.go"), []byte("package pkg\n\nfunc Run() int { return 1 }\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}

	var httpCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": `{"purpose_summary":"ok"}`}}},
			"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
		})
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.Providers = map[string]config.ProviderConfig{
		"mockprov": {Type: config.ProviderTypeOpenAICompat, BaseURL: srv.URL, APIKey: "k", APIFormat: config.APIFormatOpenAIChat, RequestTimeoutSeconds: 5},
	}
	cfg.Models = []types.ModelConfig{
		{Alias: "openai-rev", Family: "openai", Engine: "multi-provider", Provider: "mockprov", Model: "gpt-rev", APIFormat: config.APIFormatOpenAIChat},
	}
	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	eng := engine.NewMultiProviderEngine(cfg, prompts.NewBuilder(""))
	reg := engine.NewRegistry()
	eng.RegisterAliases(reg)
	svc := New(cfg, store, reg, prompts.NewBuilder(""))

	exhaustedLedger := engine.NewCostLedger(1.0, &types.CostLedgerSnapshot{
		BudgetUSD: 1.0,
		SpentUSD:  1.0,
	})
	_, err = svc.ProjectWithHost(WithSuiteCostLedger(context.Background(), exhaustedLedger), transport.ProjectRequest{
		Action:        transport.ProjectActionUnderstand,
		WorkspacePath: ws,
		CallerFamily:  "anthropic",
		UseModel:      true,
	}, "", nil)
	if !errors.Is(err, engine.ErrCostBudgetExceeded) {
		t.Fatalf("expected ErrCostBudgetExceeded from suite Totals() preflight, got %v", err)
	}

	violatedLedger := engine.NewCostLedger(1.0, &types.CostLedgerSnapshot{
		BudgetUSD:            1.0,
		BoundViolated:        true,
		BoundViolationReason: "actual exceeded reserved upper bound",
	})
	_, err = svc.ProjectWithHost(WithSuiteCostLedger(context.Background(), violatedLedger), transport.ProjectRequest{
		Action:        transport.ProjectActionUnderstand,
		WorkspacePath: ws,
		CallerFamily:  "anthropic",
		UseModel:      true,
	}, "", nil)
	if !errors.Is(err, engine.ErrProviderBillingBoundViolated) {
		t.Fatalf("expected ErrProviderBillingBoundViolated from suite Totals() preflight, got %v", err)
	}
	if httpCalls.Load() != 0 {
		t.Fatalf("expected 0 HTTP calls when suite ledger preflight rejects, got %d", httpCalls.Load())
	}
}

func TestIntelModelReasoningFailoverCacheIsolationAndTransientRecoveryF001(t *testing.T) {
	t.Parallel()
	setupWS := func(t *testing.T) string {
		t.Helper()
		ws := t.TempDir()
		if err := os.MkdirAll(filepath.Join(ws, "pkg"), 0o755); err != nil {
			t.Fatalf("mkdir pkg: %v", err)
		}
		if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/f001cache\n\ngo 1.24\n"), 0o600); err != nil {
			t.Fatalf("write go.mod: %v", err)
		}
		if err := os.WriteFile(filepath.Join(ws, "pkg", "app.go"), []byte("package pkg\n\nfunc Run(id string) string { return id }\n"), 0o600); err != nil {
			t.Fatalf("write pkg/app.go: %v", err)
		}
		return ws
	}

	newFailoverService := func(t *testing.T, defaultFailStatus int) (*Service, *atomic.Int32, *atomic.Int32, *atomic.Int32) {
		t.Helper()
		var failStatusA atomic.Int32
		failStatusA.Store(int32(defaultFailStatus))
		var callsA atomic.Int32
		var callsB atomic.Int32

		handlerFor := func(modelTag string, counter *atomic.Int32, statusPtr *atomic.Int32) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				counter.Add(1)
				if statusPtr != nil {
					if st := int(statusPtr.Load()); st != 0 {
						http.Error(w, "transient primary outage", st)
						return
					}
				}
				raw, _ := io.ReadAll(r.Body)
				body := string(raw)
				var content string
				switch {
				case strings.Contains(body, "# Discovery Request"):
					content = fmt.Sprintf(`{"opportunities":[{"id":"opp-%s","perspective":"reliability","title":"Guard empty id (%s)","what_is_missing":"Guard","why_it_matters":"Safety","affected_workflow":"Run","evidence_refs":["pkg/app.go:3"],"consequence_if_unresolved":"Empty id","recommended_solution":"Check id","estimated_cost":"low","expected_benefit":"Safe","epistemic_tier":"INFERRED","user_value":4,"engineering_impact":4,"implementation_cost":1,"technical_risk":1,"confidence":0.85}],"evolution_risks":[]}`, modelTag, modelTag)
				case strings.Contains(body, "ProjectUnderstanding"):
					content = fmt.Sprintf(`{"purpose_summary":"Summary from %s","inferred_requirements":[{"id":"u-%s","statement":"Requirement from %s","epistemic_tier":"INFERRED","evidence_refs":["pkg/app.go:3"]}]}`, modelTag, modelTag, modelTag)
				default:
					content = fmt.Sprintf(`{"dimension_updates":{"existing_behavior":{"summary":"Impact from %s","severity":"low","epistemic_tier":"INFERRED","evidence_refs":["pkg/app.go:3"]}},"requirement_conflicts":[{"id":"c-%s","summary":"Conflict from %s","evidence_refs":["pkg/app.go:3"],"epistemic_tier":"INFERRED"}]}`, modelTag, modelTag, modelTag)
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []map[string]any{{
						"finish_reason": "stop",
						"message":       map[string]any{"role": "assistant", "content": content},
					}},
					"usage": map[string]any{"prompt_tokens": 60, "completion_tokens": 30, "total_tokens": 90},
				})
			}
		}

		srvA := httptest.NewServer(handlerFor("A", &callsA, &failStatusA))
		t.Cleanup(srvA.Close)
		srvB := httptest.NewServer(handlerFor("B", &callsB, nil))
		t.Cleanup(srvB.Close)

		cfg := config.DefaultConfig()
		cfg.Providers = map[string]config.ProviderConfig{
			"prov_a": {
				Type:                      config.ProviderTypeOpenAICompat,
				BaseURL:                   srvA.URL,
				APIKey:                    "key-a",
				APIFormat:                 config.APIFormatOpenAIChat,
				RequestTimeoutSeconds:     5,
				BillingOverheadMultiplier: 1.0,
			},
			"prov_b": {
				Type:                      config.ProviderTypeOpenAICompat,
				BaseURL:                   srvB.URL,
				APIKey:                    "key-b",
				APIFormat:                 config.APIFormatOpenAIChat,
				RequestTimeoutSeconds:     5,
				BillingOverheadMultiplier: 1.0,
			},
		}
		cfg.Models = []types.ModelConfig{
			{
				Alias:     "model-a",
				Family:    "openai",
				Engine:    "multi-provider",
				Provider:  "prov_a",
				Model:     "model-a",
				APIFormat: config.APIFormatOpenAIChat,
				Pricing:   &types.ModelPricing{InputPer1M: 1, OutputPer1M: 2, FixedPerCallUSD: 0.001},
			},
			{
				Alias:     "model-b",
				Family:    "google",
				Engine:    "multi-provider",
				Provider:  "prov_b",
				Model:     "model-b",
				APIFormat: config.APIFormatOpenAIChat,
				Pricing:   &types.ModelPricing{InputPer1M: 1, OutputPer1M: 2, FixedPerCallUSD: 0.001},
			},
		}
		store, err := session.NewStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		eng := engine.NewMultiProviderEngine(cfg, prompts.NewBuilder(""))
		reg := engine.NewRegistry()
		eng.RegisterAliases(reg)
		return New(cfg, store, reg, prompts.NewBuilder("")), &failStatusA, &callsA, &callsB
	}

	t.Run("cache_key_and_contributor_validation_isolate_pin_from_fallback", func(t *testing.T) {
		ws := setupWS(t)
		svc, _, _, _ := newFailoverService(t, http.StatusForbidden)
		pol, err := config.ResolveWorkspacePolicyStrict(svc.cfg, ws)
		if err != nil {
			t.Fatalf("ResolveWorkspacePolicyStrict: %v", err)
		}
		req := transport.ProjectRequest{Action: transport.ProjectActionDiscover, WorkspacePath: ws, UseModel: true}
		kAuto := computeReasoningNoveltyKey(pol, nil, req, "anthropic", [][]string{{"model-a", "model-b"}}, "d1")
		kPinA := computeReasoningNoveltyKey(pol, nil, req, "anthropic", [][]string{{"model-a"}}, "d1")
		kPairAB := computeReasoningNoveltyKey(pol, nil, req, "anthropic", [][]string{{"model-a"}, {"model-b"}}, "d1")
		kPairBA := computeReasoningNoveltyKey(pol, nil, req, "anthropic", [][]string{{"model-b"}, {"model-a"}}, "d1")
		if kAuto == kPinA {
			t.Fatalf("expected auto [A,B] key %q to differ from explicit pin [A] key %q", kAuto, kPinA)
		}
		if kPairAB == kPairBA {
			t.Fatalf("expected ordered role keys [A],[B] (%q) and [B],[A] (%q) to differ", kPairAB, kPairBA)
		}

		// Even under a shared key, getCachedReasoning must reject a cached fallback contributor when only A is allowed.
		svc.intel.putCachedReasoning(kPinA, cachedReasoningEntry{
			modelOutputs: []cachedModelOutput{{
				target:  svc.cfg.Models[1], // model-b
				rawText: `{"opportunities":[],"evolution_risks":[]}`,
			}},
		})
		if _, ok := svc.intel.getCachedReasoning(kPinA, map[string]bool{"model-a": true}); ok {
			t.Fatalf("expected getCachedReasoning to reject cached contributor model-b when only model-a is allowed")
		}
		if _, ok := svc.intel.getCachedReasoning(kPinA, map[string]bool{"model-a": true, "model-b": true}); !ok {
			t.Fatalf("expected getCachedReasoning to accept cached contributor model-b when model-b is in allowed candidates")
		}
	})

	for _, tc := range []struct {
		name        string
		action      string
		targets     []string
		failStatus1 int
		failStatus2 int
	}{
		{name: "discover_500", action: transport.ProjectActionDiscover, failStatus1: http.StatusInternalServerError, failStatus2: http.StatusForbidden},
		{name: "discover_403", action: transport.ProjectActionDiscover, failStatus1: http.StatusForbidden, failStatus2: http.StatusForbidden},
		{name: "understand_403", action: transport.ProjectActionUnderstand, failStatus1: http.StatusForbidden, failStatus2: http.StatusForbidden},
		{name: "impact_403", action: transport.ProjectActionImpact, targets: []string{"pkg/app.go"}, failStatus1: http.StatusForbidden, failStatus2: http.StatusForbidden},
	} {
		t.Run(tc.name+"_transient_failover_not_cached_and_recovery_calls_A", func(t *testing.T) {
			ws := setupWS(t)
			svc, failStatusA, callsA, callsB := newFailoverService(t, tc.failStatus1)

			autoReq := transport.ProjectRequest{
				Action:         tc.action,
				WorkspacePath:  ws,
				TargetPaths:    tc.targets,
				CallerFamily:   "anthropic",
				ReasoningDepth: types.WorkflowDepthStandard,
				UseModel:       true,
				CostBudgetUSD:  5.0,
				Detail:         "full",
			}

			// 1. Auto selection schedules model-a with fallback model-b; A fails transiently -> B wins, MUST NOT cache.
			r1, err := svc.ProjectWithHost(context.Background(), autoReq, "", nil)
			if err != nil {
				t.Fatalf("auto request 1 failed: %v", err)
			}
			if r1.ModelReasoning == nil || r1.ModelReasoning.ReusedCachedSynthesis {
				t.Fatalf("request 1 should not reuse cache, got %+v", r1.ModelReasoning)
			}
			if len(r1.ModelReasoning.IndependentAnalyses) != 1 || r1.ModelReasoning.IndependentAnalyses[0].ModelAlias != "model-b" {
				t.Fatalf("request 1 expected fallback model-b win, got %+v", r1.ModelReasoning)
			}
			if callsA.Load() == 0 || callsB.Load() != 1 {
				t.Fatalf("request 1 expected calls to both A and B, got A=%d B=%d", callsA.Load(), callsB.Load())
			}

			// 2. Explicit pin Models: ["model-a"] while A still fails MUST NOT replay B's output from cache!
			failStatusA.Store(int32(tc.failStatus2))
			callsABeforePin := callsA.Load()
			callsBBeforePin := callsB.Load()
			pinReq := autoReq
			pinReq.Models = []string{"model-a"}
			_, pinErr := svc.ProjectWithHost(context.Background(), pinReq, "", nil)
			if pinErr == nil {
				t.Fatalf("expected explicit pin Models:[model-a] to attempt model-a and fail instead of replaying model-b")
			}
			if callsA.Load() <= callsABeforePin || callsB.Load() != callsBBeforePin {
				t.Fatalf("explicit pin should hit A without hitting B: A=%d->%d B=%d->%d",
					callsABeforePin, callsA.Load(), callsBBeforePin, callsB.Load())
			}

			// 3. A recovers -> next automatic request MUST call A fresh instead of replaying B from cache!
			failStatusA.Store(0)
			callsABeforeRec := callsA.Load()
			callsBBeforeRec := callsB.Load()
			r3, err := svc.ProjectWithHost(context.Background(), autoReq, "", nil)
			if err != nil {
				t.Fatalf("recovered auto request 3 failed: %v", err)
			}
			if r3.ModelReasoning == nil || r3.ModelReasoning.ReusedCachedSynthesis {
				t.Fatalf("request 3 must NOT replay fallback B after A recovers, got %+v", r3.ModelReasoning)
			}
			if len(r3.ModelReasoning.IndependentAnalyses) != 1 || r3.ModelReasoning.IndependentAnalyses[0].ModelAlias != "model-a" {
				t.Fatalf("request 3 expected clean primary model-a win, got %+v", r3.ModelReasoning)
			}
			if callsA.Load() != callsABeforeRec+1 || callsB.Load() != callsBBeforeRec {
				t.Fatalf("request 3 expected 1 call to A and 0 to B, got A=%d->%d B=%d->%d",
					callsABeforeRec, callsA.Load(), callsBBeforeRec, callsB.Load())
			}

			// 4. Clean primary win from request 3 IS cached and reused on repeat automatic request!
			callsABeforeCache := callsA.Load()
			callsBBeforeCache := callsB.Load()
			r4, err := svc.ProjectWithHost(context.Background(), autoReq, "", nil)
			if err != nil {
				t.Fatalf("cached auto request 4 failed: %v", err)
			}
			if callsA.Load() != callsABeforeCache || callsB.Load() != callsBBeforeCache {
				t.Fatalf("request 4 expected 0 HTTP calls on cached replay, got A=%d->%d B=%d->%d",
					callsABeforeCache, callsA.Load(), callsBBeforeCache, callsB.Load())
			}
			if r4.ModelReasoning == nil || !r4.ModelReasoning.ReusedCachedSynthesis ||
				len(r4.ModelReasoning.IndependentAnalyses) != 1 || r4.ModelReasoning.IndependentAnalyses[0].ModelAlias != "model-a" {
				t.Fatalf("request 4 expected cached reuse of model-a, got %+v", r4.ModelReasoning)
			}
		})
	}

	t.Run("intentional_single_model_policy_skip_still_caches_clean_primary_win", func(t *testing.T) {
		ws := setupWS(t)
		svc, _, callsA, callsB := newFailoverService(t, 0)

		req := transport.ProjectRequest{
			Action:         transport.ProjectActionDiscover,
			WorkspacePath:  ws,
			CallerFamily:   "anthropic",
			ReasoningDepth: types.WorkflowDepthStandard,
			MaxModelCalls:  1,
			UseModel:       true,
			CostBudgetUSD:  5.0,
		}
		r1, err := svc.ProjectWithHost(context.Background(), req, "", nil)
		if err != nil {
			t.Fatalf("single-model request 1 failed: %v", err)
		}
		if r1.ModelReasoning == nil || r1.ModelReasoning.ReusedCachedSynthesis || callsA.Load() != 1 || callsB.Load() != 0 {
			t.Fatalf("unexpected single-model request 1 result: mr=%+v A=%d B=%d", r1.ModelReasoning, callsA.Load(), callsB.Load())
		}
		r2, err := svc.ProjectWithHost(context.Background(), req, "", nil)
		if err != nil {
			t.Fatalf("single-model request 2 failed: %v", err)
		}
		if r2.ModelReasoning == nil || !r2.ModelReasoning.ReusedCachedSynthesis || callsA.Load() != 1 || callsB.Load() != 0 {
			t.Fatalf("expected clean single-model policy skip to reuse cache with 0 extra calls: mr=%+v A=%d B=%d", r2.ModelReasoning, callsA.Load(), callsB.Load())
		}
	})
}
