package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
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

func boolPtrP7(v bool) *bool { return &v }

func setupPhase7AdaptiveWorkspace(t *testing.T) string {
	t.Helper()
	ws := t.TempDir()
	write := func(rel, content string) {
		full := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	write("go.mod", "module example.com/p7demo\n\ngo 1.24\n")
	write("pkg/orders/handler.go", `package orders

import "net/http"

func CreateOrder(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusCreated)
}
`)
	write("pkg/billing/charge.go", `package billing

import "example.com/p7demo/pkg/orders"

func Bill(w interface{}) {
	_ = orders.CreateOrder
}
`)
	return ws
}

func buildPhase7MockDualModelService(t *testing.T, serverURL string, adaptiveDefault bool) (*Service, *config.Config) {
	t.Helper()
	sessionsDir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Defaults.AdaptiveProjectReasoning = config.BoolPtr(adaptiveDefault)
	cfg.Providers = map[string]config.ProviderConfig{
		"mock-openai": {
			Type:                  config.ProviderTypeOpenAICompat,
			BaseURL:               serverURL,
			APIKey:                "test-key-openai",
			APIFormat:             config.APIFormatOpenAIChat,
			RequestTimeoutSeconds: 5,
		},
		"mock-anthropic": {
			Type:                  config.ProviderTypeOpenAICompat,
			BaseURL:               serverURL,
			APIKey:                "test-key-anthropic",
			APIFormat:             config.APIFormatOpenAIChat,
			RequestTimeoutSeconds: 5,
		},
	}
	cfg.Models = []types.ModelConfig{
		{Alias: "gpt-rev", Provider: "mock-openai", Engine: "multi-provider", Model: "gpt-reviewer", Family: "openai", APIFormat: config.APIFormatOpenAIChat},
		{Alias: "claude-rev", Provider: "mock-anthropic", Engine: "multi-provider", Model: "claude-reviewer", Family: "anthropic", APIFormat: config.APIFormatOpenAIChat},
	}
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	pb := prompts.NewBuilder("")
	eng := engine.NewMultiProviderEngine(cfg, pb)
	reg := engine.NewRegistry()
	eng.RegisterAliases(reg)
	return New(cfg, store, reg, pb), cfg
}

func TestPhase7AdaptiveReasoningPrecedenceAndTaskEscalation(t *testing.T) {
	t.Parallel()
	ws := setupPhase7AdaptiveWorkspace(t)

	var (
		mu         sync.Mutex
		calls      []string
		rebuttals  atomic.Int32
		totalCalls atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		totalCalls.Add(1)
		var wire struct {
			Model    string `json:"model"`
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(raw, &wire)
		mu.Lock()
		calls = append(calls, wire.Model)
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
			rebuttals.Add(1)
			content = `{"rebuttals":[{"target_id":"m1","stance":"CORROBORATE","rationale":"Confirmed CreateOrder omits idempotency key validation","evidence_refs":["pkg/orders/handler.go:5"]}]}`
		case wire.Model == "gpt-reviewer":
			content = `{"opportunities":[{"id":"m1","perspective":"functional_completeness","title":"Add idempotency key","what_is_missing":"Idempotency check","why_it_matters":"Retries duplicate orders","affected_workflow":"create_order","consequence_if_unresolved":"Duplicate orders on retry","recommended_solution":"Require Idempotency-Key header","estimated_cost":"low","expected_benefit":"Safe retries","evidence_refs":["pkg/orders/handler.go:5"],"epistemic_tier":"INFERRED","user_value":4,"engineering_impact":4,"implementation_cost":2,"technical_risk":2,"confidence":0.85}]}`
		default:
			content = `{"opportunities":[{"id":"m2","perspective":"reliability","title":"Validate order payload","what_is_missing":"Body validation","why_it_matters":"Malformed JSON returns 201","affected_workflow":"create_order","consequence_if_unresolved":"Invalid orders accepted","recommended_solution":"Decode and validate body","estimated_cost":"low","expected_benefit":"Fail fast on bad input","evidence_refs":["pkg/orders/handler.go:5"],"epistemic_tier":"STRONGLY_SUPPORTED","user_value":4,"engineering_impact":4,"implementation_cost":2,"technical_risk":1,"confidence":0.90}]}`
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"finish_reason": "stop",
				"message":       map[string]any{"role": "assistant", "content": content},
			}},
			"usage": map[string]any{"prompt_tokens": 80, "completion_tokens": 40, "total_tokens": 120},
		})
	}))
	defer srv.Close()

	svc, _ := buildPhase7MockDualModelService(t, srv.URL, false)
	ctx := context.Background()

	// 1. Legacy contextual request (TaskType=ARCHITECTURE_REVIEW, UseModel=false, AdaptiveReasoning=nil) MUST stay $0 static!
	respLegacy, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		TaskType:      types.TaskArchitectureReview,
		Objective:     "Evaluate order/billing architecture",
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("legacy discover failed: %v", err)
	}
	if totalCalls.Load() != 0 {
		t.Fatalf("legacy contextual request must make 0 HTTP calls, got %d", totalCalls.Load())
	}
	if respLegacy.ModelReasoning != nil {
		t.Fatalf("legacy static request must not populate ModelReasoning, got %+v", respLegacy.ModelReasoning)
	}
	if respLegacy.DeveloperSummary == nil || len(respLegacy.DeveloperSummary.ContributingModels) != 1 || respLegacy.DeveloperSummary.ContributingModels[0] != "static_only" {
		t.Fatalf("expected static_only DeveloperSummary, got %+v", respLegacy.DeveloperSummary)
	}
	if len(respLegacy.ReasoningTrace) < 2 || respLegacy.ReasoningTrace[1].Status != "skipped" || respLegacy.ReasoningTrace[1].Reason != "legacy_static_default" {
		t.Fatalf("expected legacy_static_default reasoning trace, got %+v", respLegacy.ReasoningTrace)
	}

	// 2. Adaptive BUG_FIX stays $0 static-only!
	respBug, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:            transport.ProjectActionDiscover,
		WorkspacePath:     ws,
		TaskType:          types.TaskBugFix,
		Objective:         "Fix status code typo",
		AdaptiveReasoning: boolPtrP7(true),
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("adaptive BUG_FIX failed: %v", err)
	}
	if totalCalls.Load() != 0 {
		t.Fatalf("adaptive BUG_FIX must make 0 HTTP calls, got %d", totalCalls.Load())
	}
	if len(respBug.ReasoningTrace) < 2 || respBug.ReasoningTrace[1].Reason != "task_type_static_sufficient" {
		t.Fatalf("expected task_type_static_sufficient trace, got %+v", respBug.ReasoningTrace)
	}

	// 3. Explicit JSON "use_model": false MUST override AdaptiveReasoning: true!
	var jsonOptOut transport.ProjectRequest
	rawJSON := []byte(`{"action":"discover","workspace_path":"` + filepath.ToSlash(ws) + `","task_type":"ARCHITECTURE_REVIEW","adaptive_reasoning":true,"use_model":false}`)
	if err := json.Unmarshal(rawJSON, &jsonOptOut); err != nil {
		t.Fatalf("unmarshal opt-out json: %v", err)
	}
	if !jsonOptOut.IsUseModelExplicitFalse() {
		t.Fatalf("expected IsUseModelExplicitFalse()=true after decoding explicit use_model=false")
	}
	respOptOut, err := svc.ProjectWithHost(ctx, jsonOptOut, "google-host", nil)
	if err != nil {
		t.Fatalf("json opt-out discover failed: %v", err)
	}
	if totalCalls.Load() != 0 {
		t.Fatalf("explicit use_model=false must make 0 HTTP calls, got %d", totalCalls.Load())
	}
	if len(respOptOut.ReasoningTrace) < 2 || respOptOut.ReasoningTrace[1].Reason != "disabled_by_caller" {
		t.Fatalf("expected disabled_by_caller trace, got %+v", respOptOut.ReasoningTrace)
	}

	// 4. Adaptive FEATURE_IMPLEMENTATION triggers lightweight single-model pass (1 HTTP call, 0 rebuttals).
	respFeat, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:            transport.ProjectActionDiscover,
		WorkspacePath:     ws,
		TaskType:          types.TaskFeatureImplementation,
		Objective:         "Implement order cancellation workflow",
		AdaptiveReasoning: boolPtrP7(true),
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("adaptive FEATURE_IMPLEMENTATION failed: %v", err)
	}
	if totalCalls.Load() != 1 {
		t.Fatalf("adaptive FEATURE_IMPLEMENTATION should make 1 lightweight model call, got %d", totalCalls.Load())
	}
	if respFeat.ModelReasoning == nil || respFeat.ModelReasoning.TriggerMode != "adaptive" || respFeat.ModelReasoning.Mode != "single_model" || respFeat.ModelReasoning.CallsUsed != 1 {
		t.Fatalf("unexpected FEATURE_IMPLEMENTATION ModelReasoning: %+v", respFeat.ModelReasoning)
	}

	// 5. Adaptive ARCHITECTURE_REVIEW escalates to 2 cross-family models + 1 bounded rebuttal (3 calls).
	totalCalls.Store(0)
	rebuttals.Store(0)
	respArch, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:            transport.ProjectActionDiscover,
		WorkspacePath:     ws,
		TaskType:          types.TaskArchitectureReview,
		Objective:         "Redesign orders and billing boundary",
		AdaptiveReasoning: boolPtrP7(true),
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("adaptive ARCHITECTURE_REVIEW failed: %v", err)
	}
	if totalCalls.Load() != 3 || rebuttals.Load() != 1 {
		t.Fatalf("expected 3 HTTP calls (2 models + 1 rebuttal), got calls=%d rebuttals=%d", totalCalls.Load(), rebuttals.Load())
	}
	if respArch.ModelReasoning == nil || respArch.ModelReasoning.Mode != "independent_multi_model" || len(respArch.ModelReasoning.Rebuttals) != 1 {
		t.Fatalf("expected independent_multi_model with 1 rebuttal, got %+v", respArch.ModelReasoning)
	}
	if respArch.DeveloperSummary == nil || len(respArch.DeveloperSummary.ContributingModels) != 2 {
		t.Fatalf("expected 2 contributing models in DeveloperSummary, got %+v", respArch.DeveloperSummary)
	}

	// 6. Operator config Defaults.AdaptiveProjectReasoning=true activates adaptive mode when AdaptiveReasoning is omitted,
	//    and DisableModel=true overrides it.
	svcCfgAdaptive, _ := buildPhase7MockDualModelService(t, srv.URL, true)
	totalCalls.Store(0)
	respCfgOptOut, err := svcCfgAdaptive.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		TaskType:      types.TaskFeatureImplementation,
		Objective:     "Check feature gaps",
		DisableModel:  true,
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("disable_model override failed: %v", err)
	}
	if totalCalls.Load() != 0 || respCfgOptOut.ModelReasoning != nil {
		t.Fatalf("disable_model=true must override operator adaptive default with 0 calls, got calls=%d", totalCalls.Load())
	}
	respCfgRun, err := svcCfgAdaptive.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		TaskType:      types.TaskFeatureImplementation,
		Objective:     "Check feature gaps",
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("operator adaptive default failed: %v", err)
	}
	if totalCalls.Load() != 1 || respCfgRun.ModelReasoning == nil || respCfgRun.ModelReasoning.TriggerMode != "adaptive" {
		t.Fatalf("expected operator adaptive default to trigger 1 model call, got calls=%d mr=%+v", totalCalls.Load(), respCfgRun.ModelReasoning)
	}
}

func TestPhase7MaxModelCallsAtomicPreSendCapAndLayerSkipping(t *testing.T) {
	t.Parallel()
	ws := setupPhase7AdaptiveWorkspace(t)

	var totalCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		totalCalls.Add(1)
		var wire struct {
			Model string `json:"model"`
		}
		_ = json.Unmarshal(raw, &wire)
		content := `{"opportunities":[{"id":"m1","perspective":"functional_completeness","title":"Add idempotency key","what_is_missing":"Missing idempotency key","why_it_matters":"Prevents duplicates","affected_workflow":"order","evidence_refs":["pkg/orders/handler.go:5"],"epistemic_tier":"INFERRED","user_value":4,"engineering_impact":4,"implementation_cost":2,"technical_risk":2,"confidence":0.85}]}`
		if wire.Model != "gpt-reviewer" {
			content = `{"opportunities":[{"id":"m2","perspective":"reliability","title":"Add payload validation","what_is_missing":"Missing validation","why_it_matters":"Prevents malformed orders","affected_workflow":"order","evidence_refs":["pkg/orders/handler.go:5"],"epistemic_tier":"INFERRED","user_value":4,"engineering_impact":4,"implementation_cost":2,"technical_risk":2,"confidence":0.85}]}`
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": content}}},
			"usage":   map[string]any{"prompt_tokens": 50, "completion_tokens": 30, "total_tokens": 80},
		})
	}))
	defer srv.Close()

	svc, _ := buildPhase7MockDualModelService(t, srv.URL, false)
	ctx := context.Background()

	// Cap = 1 on deep ARCHITECTURE_REVIEW -> strictly 1 HTTP call, secondary_model & rebuttal skipped.
	resp1, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:            transport.ProjectActionDiscover,
		WorkspacePath:     ws,
		TaskType:          types.TaskArchitectureReview,
		Objective:         "Check architecture with max_model_calls=1",
		AdaptiveReasoning: boolPtrP7(true),
		MaxModelCalls:     1,
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("cap=1 discover failed: %v", err)
	}
	if totalCalls.Load() != 1 {
		t.Fatalf("max_model_calls=1 must send strictly 1 HTTP call, got %d", totalCalls.Load())
	}
	if resp1.ModelReasoning == nil || resp1.ModelReasoning.CallsUsed != 1 || resp1.ModelReasoning.MaxModelCalls != 1 {
		t.Fatalf("unexpected cap=1 summary: %+v", resp1.ModelReasoning)
	}
	foundSecSkip, foundRebSkip := false, false
	for _, l := range resp1.ModelReasoning.ExecutedLayers {
		if l.Layer == "secondary_model" && l.Status == "skipped" {
			foundSecSkip = true
		}
		if l.Layer == "evidence_rebuttal" && l.Status == "skipped" {
			foundRebSkip = true
		}
	}
	if !foundSecSkip || !foundRebSkip {
		t.Fatalf("expected skipped secondary_model and evidence_rebuttal layers for cap=1, got %+v", resp1.ModelReasoning.ExecutedLayers)
	}

	// Cap = 2 on deep ARCHITECTURE_REVIEW -> strictly 2 HTTP calls (2 models, rebuttal skipped).
	totalCalls.Store(0)
	resp2, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:            transport.ProjectActionDiscover,
		WorkspacePath:     ws,
		TaskType:          types.TaskArchitectureReview,
		Objective:         "Check architecture with max_model_calls=2",
		AdaptiveReasoning: boolPtrP7(true),
		MaxModelCalls:     2,
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("cap=2 discover failed: %v", err)
	}
	if totalCalls.Load() != 2 {
		t.Fatalf("max_model_calls=2 must send strictly 2 HTTP calls, got %d", totalCalls.Load())
	}
	if resp2.ModelReasoning == nil || resp2.ModelReasoning.CallsUsed != 2 || len(resp2.ModelReasoning.Rebuttals) != 0 {
		t.Fatalf("expected 2 calls and 0 rebuttals for cap=2, got %+v", resp2.ModelReasoning)
	}

	// Retry bound test: server returns 500 -> with MaxModelCalls=1, strictly 1 HTTP attempt is sent (zero retries) and adaptive degrades gracefully!
	var failingCalls atomic.Int32
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		failingCalls.Add(1)
		http.Error(w, "upstream temporary error", http.StatusInternalServerError)
	}))
	defer failSrv.Close()

	failSvc, _ := buildPhase7MockDualModelService(t, failSrv.URL, false)
	respFail, err := failSvc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:            transport.ProjectActionDiscover,
		WorkspacePath:     ws,
		TaskType:          types.TaskFeatureImplementation,
		Objective:         "Implement retry-capped feature",
		AdaptiveReasoning: boolPtrP7(true),
		MaxModelCalls:     1,
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("adaptive mode must degrade cleanly on 500 with cap=1, got error: %v", err)
	}
	if failingCalls.Load() != 1 {
		t.Fatalf("max_model_calls=1 must block retry/failover sends after 1st attempt, got %d HTTP calls", failingCalls.Load())
	}
	if respFail.ModelReasoning == nil || !respFail.ModelReasoning.Degraded || respFail.ModelReasoning.Mode != "static_only_degraded" || respFail.ModelReasoning.ModelInferredCount != 0 {
		t.Fatalf("expected static_only_degraded without faked model output, got %+v", respFail.ModelReasoning)
	}
}

func TestPhase7AdaptiveGracefulDegradationVsExplicitFailClosed(t *testing.T) {
	t.Parallel()
	ws := setupPhase7AdaptiveWorkspace(t)
	ctx := context.Background()

	// 1. No configured models: adaptive degrades gracefully, explicit use_model fails closed.
	cfgNoModels := config.DefaultConfig()
	cfgNoModels.Models = nil
	storeNoModels, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	pbNoModels := prompts.NewBuilder("")
	engNoModels := engine.NewMultiProviderEngine(cfgNoModels, pbNoModels)
	regNoModels := engine.NewRegistry()
	engNoModels.RegisterAliases(regNoModels)
	svcNoModels := New(cfgNoModels, storeNoModels, regNoModels, pbNoModels)

	respDeg, err := svcNoModels.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:            transport.ProjectActionUnderstand,
		WorkspacePath:     ws,
		TaskType:          types.TaskFeatureImplementation,
		Objective:         "Understand workspace without providers",
		AdaptiveReasoning: boolPtrP7(true),
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("adaptive mode must gracefully degrade when no models configured: %v", err)
	}
	if respDeg.ModelReasoning == nil || !respDeg.ModelReasoning.Degraded || respDeg.ModelReasoning.Mode != "static_only_degraded" || respDeg.ModelReasoning.ModelInferredCount != 0 {
		t.Fatalf("expected static_only_degraded summary, got %+v", respDeg.ModelReasoning)
	}
	if respDeg.Understanding == nil || len(respDeg.Understanding.ConfirmedFacts) == 0 {
		t.Fatalf("expected intact static understanding on graceful degradation")
	}

	// Explicit use_model=true MUST still fail closed when no models configured.
	if _, err := svcNoModels.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionUnderstand,
		WorkspacePath: ws,
		UseModel:      true,
	}, "google-host", nil); err == nil {
		t.Fatalf("expected explicit use_model=true to fail closed when no models configured")
	}

	// 2. Egress LocalOnly blocking remote provider: adaptive degrades cleanly, explicit use_model fails closed with ErrEgressPolicyDenied.
	svcRemote, cfgRemote := buildPhase7MockDualModelService(t, "https://api.example.invalid/v1", false)
	canonWS, _, werr := config.WorkspaceIdentity(ws)
	if werr != nil {
		t.Fatalf("workspace identity: %v", werr)
	}
	cfgRemote.Projects = map[string]config.ProjectConfig{
		canonWS: {
			EgressPolicy: &config.EgressPolicy{LocalOnly: true},
		},
	}

	respEgressDeg, err := svcRemote.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:            transport.ProjectActionImpact,
		WorkspacePath:     ws,
		TargetPaths:       []string{"pkg/orders/handler.go"},
		ProposedChange:    "Change CreateOrder signature",
		TaskType:          types.TaskArchitectureReview,
		AdaptiveReasoning: boolPtrP7(true),
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("adaptive impact must degrade cleanly on egress denial: %v", err)
	}
	if respEgressDeg.ModelReasoning == nil || !respEgressDeg.ModelReasoning.Degraded || respEgressDeg.ModelReasoning.Mode != "static_only_degraded" {
		t.Fatalf("expected degraded impact summary, got %+v", respEgressDeg.ModelReasoning)
	}

	_, explicitErr := svcRemote.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:         transport.ProjectActionImpact,
		WorkspacePath:  ws,
		TargetPaths:    []string{"pkg/orders/handler.go"},
		ProposedChange: "Change CreateOrder signature",
		UseModel:       true,
	}, "google-host", nil)
	if !errors.Is(explicitErr, engine.ErrEgressPolicyDenied) {
		t.Fatalf("expected explicit use_model=true to fail closed with ErrEgressPolicyDenied, got: %v", explicitErr)
	}
}

func TestPhase7UnderstandingAndImpactConcurrentMultiModelWithRebuttalAndCompactSummary(t *testing.T) {
	t.Parallel()
	ws := setupPhase7AdaptiveWorkspace(t)

	var (
		understandRebuttals atomic.Int32
		impactRebuttals     atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var wire struct {
			Model    string `json:"model"`
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(raw, &wire)
		joined := ""
		for _, m := range wire.Messages {
			joined += "\n" + m.Content
		}

		var content string
		switch {
		case strings.Contains(joined, "# Bounded Evidence Rebuttal (understand)"):
			understandRebuttals.Add(1)
			content = `{"rebuttals":[{"target_id":"model:u1","stance":"REFINE","rationale":"CreateOrder also impacts billing coupling","evidence_refs":["pkg/orders/handler.go:5"]}]}`
		case strings.Contains(joined, "# Bounded Evidence Rebuttal (impact)"):
			impactRebuttals.Add(1)
			content = `{"rebuttals":[{"target_id":"c1","stance":"CORROBORATE","rationale":"Confirmed billing.Bill references orders.CreateOrder","evidence_refs":["pkg/billing/charge.go:5"]}]}`
		case strings.Contains(joined, "ProjectUnderstanding") || strings.Contains(joined, "inferred_requirements"):
			if wire.Model == "gpt-reviewer" {
				content = `{"inferred_requirements":[{"id":"u1","statement":"Order API must enforce idempotency","evidence_refs":["pkg/orders/handler.go:5"]}],"known_gaps":[],"unverified_assumptions":[]}`
			} else {
				content = `{"inferred_requirements":[],"known_gaps":[{"id":"u2","statement":"Billing package lacks unit tests","evidence_refs":["pkg/billing/charge.go:5"]}],"unverified_assumptions":[]}`
			}
		default:
			if wire.Model == "gpt-reviewer" {
				content = `{"requirement_conflicts":[{"id":"c1","summary":"Signature change breaks billing.Bill reference","source_kind":"code_dependency","evidence_refs":["pkg/billing/charge.go:5"]}],"simplification_opportunities":[]}`
			} else {
				content = `{"requirement_conflicts":[],"simplification_opportunities":[{"id":"s1","summary":"Extract order handler interface","affected_paths":["pkg/orders/handler.go"],"expected_benefit":"Decouple billing from net/http handler"}]}`
			}
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": content}}},
			"usage":   map[string]any{"prompt_tokens": 90, "completion_tokens": 45, "total_tokens": 135},
		})
	}))
	defer srv.Close()

	svc, _ := buildPhase7MockDualModelService(t, srv.URL, false)
	ctx := context.Background()

	uResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:            transport.ProjectActionUnderstand,
		WorkspacePath:     ws,
		TaskType:          types.TaskArchitectureReview,
		Objective:         "Deep architectural understanding",
		AdaptiveReasoning: boolPtrP7(true),
		Detail:            "compact",
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("understand multi-model failed: %v", err)
	}
	if uResp.ModelReasoning == nil || uResp.ModelReasoning.Mode != "independent_multi_model" || len(uResp.ModelReasoning.Rebuttals) != 1 || understandRebuttals.Load() != 1 {
		t.Fatalf("expected understand independent_multi_model with 1 rebuttal, got mr=%+v count=%d", uResp.ModelReasoning, understandRebuttals.Load())
	}
	if uResp.DeveloperSummary == nil || uResp.DeveloperSummary.Understood == "" || len(uResp.DeveloperSummary.ContributingModels) != 2 {
		t.Fatalf("compact understand must preserve DeveloperSummary, got %+v", uResp.DeveloperSummary)
	}

	iResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:            transport.ProjectActionImpact,
		WorkspacePath:     ws,
		TargetPaths:       []string{"pkg/orders/handler.go"},
		ProposedChange:    "Refactor CreateOrder signature",
		TaskType:          types.TaskArchitectureReview,
		AdaptiveReasoning: boolPtrP7(true),
		Detail:            "compact",
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("impact multi-model failed: %v", err)
	}
	if iResp.ModelReasoning == nil || iResp.ModelReasoning.Mode != "independent_multi_model" || len(iResp.ModelReasoning.Rebuttals) != 1 || impactRebuttals.Load() != 1 {
		t.Fatalf("expected impact independent_multi_model with 1 rebuttal, got mr=%+v count=%d", iResp.ModelReasoning, impactRebuttals.Load())
	}
	if iResp.DeveloperSummary == nil || len(iResp.DeveloperSummary.ContributingModels) != 2 {
		t.Fatalf("compact impact must preserve DeveloperSummary, got %+v", iResp.DeveloperSummary)
	}
}

func TestPhase7DualLedgerRequestBudgetIsolationAndCumulativeWorkspaceTracking(t *testing.T) {
	t.Parallel()
	ws := setupPhase7AdaptiveWorkspace(t)
	ctx := context.Background()

	var httpCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		content := `{"opportunities":[{"id":"m1","perspective":"functional_completeness","title":"Add validation","what_is_missing":"Validation","why_it_matters":"Prevents bad data","affected_workflow":"create_order","consequence_if_unresolved":"Invalid requests reach handler","recommended_solution":"Validate request body schema","estimated_cost":"low","expected_benefit":"Fail fast on invalid requests","evidence_refs":["pkg/orders/handler.go:5"],"epistemic_tier":"INFERRED","user_value":4,"engineering_impact":4,"implementation_cost":2,"technical_risk":1,"confidence":0.85}]}`
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": content}}},
			"usage":   map[string]any{"prompt_tokens": 50, "completion_tokens": 20, "total_tokens": 70},
		})
	}))
	defer srv.Close()

	svc, cfg := buildPhase7MockDualModelService(t, srv.URL, true)
	cfg.Defaults.ProjectReasoningBudgetUSD = 0.25
	// Each call reserves and settles ~$0.15 USD (so 1 call fits in $0.25, while 2 cumulative calls exceed $0.25).
	priced := &types.ModelPricing{FixedPerCallUSD: 0.15}
	for i := range cfg.Models {
		cfg.Models[i].Pricing = priced
	}

	// Request 1: spends $0.15 under fresh $0.25 requestLedger; durable workspace stays uncapped (BudgetUSD=0).
	r1, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		TaskType:      types.TaskFeatureImplementation,
		Objective:     "Implement order cancellation workflow",
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("request 1 failed: %v", err)
	}
	if httpCalls.Load() != 1 || r1.ModelReasoning == nil || r1.ModelReasoning.Degraded {
		t.Fatalf("expected 1 non-degraded call on request 1, calls=%d mr=%+v", httpCalls.Load(), r1.ModelReasoning)
	}
	if r1.CostLedger == nil || r1.CostLedger.BudgetUSD != 0 || r1.CostLedger.SpentUSD < 0.14 || r1.CostLedger.SpentUSD > 0.16 {
		t.Fatalf("request 1 workspace ledger should track cumulative spend ~$0.15 with BudgetUSD=0, got %+v", r1.CostLedger)
	}

	// Request 2 (new objective -> cache miss): gets a FRESH $0.25 request balance even though cumulative workspace spend will reach ~$0.30 (> $0.25)!
	r2, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		TaskType:      types.TaskFeatureImplementation,
		Objective:     "Implement order refund workflow",
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("request 2 failed: %v", err)
	}
	if httpCalls.Load() != 2 || r2.ModelReasoning == nil || r2.ModelReasoning.Degraded {
		t.Fatalf("expected request 2 to get fresh $0.25 headroom, calls=%d mr=%+v", httpCalls.Load(), r2.ModelReasoning)
	}
	if r2.CostLedger == nil || r2.CostLedger.BudgetUSD != 0 || r2.CostLedger.SpentUSD < 0.29 || r2.CostLedger.SpentUSD > 0.32 {
		t.Fatalf("expected durable workspace cumulative spend ~$0.30 with BudgetUSD=0, got %+v", r2.CostLedger)
	}

	// Request 3: lower ProjectReasoningBudgetUSD to $0.10 -> single $0.15 call exceeds per-request cap -> adaptive degrades without hitting HTTP!
	cfg.Defaults.ProjectReasoningBudgetUSD = 0.10
	callsBeforeCap := httpCalls.Load()
	r3, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		TaskType:      types.TaskFeatureImplementation,
		Objective:     "Implement invoice export workflow",
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("adaptive request exceeding request cap should degrade cleanly, got %v", err)
	}
	if httpCalls.Load() != callsBeforeCap {
		t.Fatalf("request budget cap $0.10 should block $0.15 call before HTTP send (calls=%d->%d)", callsBeforeCap, httpCalls.Load())
	}
	if r3.ModelReasoning == nil || !r3.ModelReasoning.Degraded {
		t.Fatalf("expected degraded adaptive summary when request cap blocks model send, got %+v", r3.ModelReasoning)
	}
}

func TestPhase7UniformHighBlastEscalationAcrossUnderstandDiscoverImpactAndRefactoring(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	write("go.mod", "module example.com/blastdemo\n\ngo 1.24\n")
	write("pkg/core/core.go", "package core\n\nfunc CoreID() string { return \"c\" }\n")
	write("pkg/m1/m1.go", "package m1\n\nimport \"example.com/blastdemo/pkg/core\"\n\nfunc F1() string { return core.CoreID() }\n")
	write("pkg/m2/m2.go", "package m2\n\nimport \"example.com/blastdemo/pkg/core\"\n\nfunc F2() string { return core.CoreID() }\n")
	write("pkg/m3/m3.go", "package m3\n\nimport \"example.com/blastdemo/pkg/core\"\n\nfunc F3() string { return core.CoreID() }\n")
	write("pkg/leaf/leaf.go", "package leaf\n\nfunc LeafHelper() int { return 42 }\n")

	var totalCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		totalCalls.Add(1)
		raw, _ := io.ReadAll(r.Body)
		var wire struct {
			Model    string `json:"model"`
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(raw, &wire)
		joined := ""
		for _, m := range wire.Messages {
			joined += "\n" + m.Content
		}
		var content string
		switch {
		case strings.Contains(joined, "# Bounded Evidence Rebuttal"):
			content = `{"rebuttals":[]}`
		case strings.Contains(joined, "ProjectUnderstanding"):
			if wire.Model == "gpt-reviewer" {
				content = `{"inferred_requirements":[{"id":"u1","statement":"CoreID stability needed across m1..m3","evidence_refs":["pkg/core/core.go:3"]}],"known_gaps":[],"unverified_assumptions":[]}`
			} else {
				content = `{"inferred_requirements":[],"known_gaps":[{"id":"u2","statement":"m1..m3 depend directly on CoreID","evidence_refs":["pkg/m1/m1.go:5"]}],"unverified_assumptions":[]}`
			}
		case strings.Contains(joined, "# Discovery Request"):
			if wire.Model == "gpt-reviewer" {
				content = `{"opportunities":[{"id":"d1","perspective":"compatibility","title":"Add CoreID contract tests","what_is_missing":"Contract tests","why_it_matters":"3 direct callers","affected_workflow":"core","consequence_if_unresolved":"Silent caller breakage across m1..m3","recommended_solution":"Add cross-module CoreID contract tests","estimated_cost":"low","expected_benefit":"Prevents regressions","evidence_refs":["pkg/core/core.go:3"],"epistemic_tier":"INFERRED","user_value":4,"engineering_impact":4,"implementation_cost":2,"technical_risk":1,"confidence":0.85}]}`
			} else {
				content = `{"opportunities":[{"id":"d2","perspective":"architecture","title":"Define Core provider interface","what_is_missing":"Interface boundary","why_it_matters":"Reduces direct coupling","affected_workflow":"core","consequence_if_unresolved":"Tight direct coupling across modules","recommended_solution":"Introduce Core interface wrapper","estimated_cost":"medium","expected_benefit":"Decouples dependents","evidence_refs":["pkg/m1/m1.go:5"],"epistemic_tier":"INFERRED","user_value":3,"engineering_impact":4,"implementation_cost":2,"technical_risk":2,"confidence":0.85}]}`
			}
		default:
			if wire.Model == "gpt-reviewer" {
				content = `{"requirement_conflicts":[{"id":"c1","summary":"Core change impacts m1..m3","source_kind":"code_dependency","evidence_refs":["pkg/core/core.go:3"]}],"simplification_opportunities":[]}`
			} else {
				content = `{"requirement_conflicts":[],"simplification_opportunities":[{"id":"s1","summary":"Wrap CoreID access","affected_paths":["pkg/core/core.go"],"expected_benefit":"Easier evolution"}]}`
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": content}}},
			"usage":   map[string]any{"prompt_tokens": 50, "completion_tokens": 25, "total_tokens": 75},
		})
	}))
	defer srv.Close()

	svc, _ := buildPhase7MockDualModelService(t, srv.URL, true)
	ctx := context.Background()

	// 1. High-blast scope (pkg/core has 3 direct dependents) escalates FEATURE_EXTENSION consistently across understand, discover, and impact.
	for _, req := range []transport.ProjectRequest{
		{Action: transport.ProjectActionUnderstand, WorkspacePath: ws, FocusPaths: []string{"pkg/core"}, TaskType: types.TaskFeatureExtension, Objective: "Extend core API"},
		{Action: transport.ProjectActionDiscover, WorkspacePath: ws, FocusPaths: []string{"pkg/core"}, TaskType: types.TaskFeatureExtension, Objective: "Extend core API"},
		{Action: transport.ProjectActionImpact, WorkspacePath: ws, TargetPaths: []string{"pkg/core/core.go"}, ProposedChange: "Extend CoreID", TaskType: types.TaskFeatureExtension},
	} {
		totalCalls.Store(0)
		resp, err := svc.ProjectWithHost(ctx, req, "google-host", nil)
		if err != nil {
			t.Fatalf("%s high-blast FEATURE_EXTENSION failed: %v", req.Action, err)
		}
		if resp.ModelReasoning == nil || resp.ModelReasoning.Mode != "independent_multi_model" || resp.ModelReasoning.MaxModelCalls != 3 || totalCalls.Load() != 3 {
			t.Fatalf("%s expected high-blast multi-model escalation (MaxModelCalls=3, calls=3), got calls=%d mr=%+v", req.Action, totalCalls.Load(), resp.ModelReasoning)
		}
	}

	// 2. Low-blast REFACTORING (pkg/leaf has 0 dependents) stays $0 static!
	totalCalls.Store(0)
	respLeafRefac, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		FocusPaths:    []string{"pkg/leaf/leaf.go"},
		TaskType:      types.TaskRefactoring,
		Objective:     "Tidy local helper in leaf",
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("low-blast REFACTORING failed: %v", err)
	}
	if totalCalls.Load() != 0 || respLeafRefac.ModelReasoning != nil {
		t.Fatalf("low-blast REFACTORING must stay $0 static, got calls=%d mr=%+v", totalCalls.Load(), respLeafRefac.ModelReasoning)
	}
	if len(respLeafRefac.ReasoningTrace) < 2 || respLeafRefac.ReasoningTrace[1].Reason != "task_type_static_sufficient" {
		t.Fatalf("expected task_type_static_sufficient for low-blast REFACTORING, got %+v", respLeafRefac.ReasoningTrace)
	}

	// 3. High-blast REFACTORING (pkg/core) escalates to multi-model (MaxModelCalls=3, calls=3).
	totalCalls.Store(0)
	respCoreRefac, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		FocusPaths:    []string{"pkg/core/core.go"},
		TaskType:      types.TaskRefactoring,
		Objective:     "Refactor shared core package",
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("high-blast REFACTORING failed: %v", err)
	}
	if totalCalls.Load() != 3 || respCoreRefac.ModelReasoning == nil || respCoreRefac.ModelReasoning.Mode != "independent_multi_model" {
		t.Fatalf("high-blast REFACTORING expected multi-model escalation (calls=3), got calls=%d mr=%+v", totalCalls.Load(), respCoreRefac.ModelReasoning)
	}
}

func TestPhase7ExplicitSlotAllocationPreventsRetryStarvation(t *testing.T) {
	t.Parallel()
	ws := setupPhase7AdaptiveWorkspace(t)
	ctx := context.Background()

	var gptCalls, claudeCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var wire struct {
			Model string `json:"model"`
		}
		_ = json.Unmarshal(raw, &wire)
		if wire.Model == "gpt-reviewer" {
			gptCalls.Add(1)
			http.Error(w, "primary 1 transient failure", http.StatusInternalServerError)
			return
		}
		claudeCalls.Add(1)
		content := `{"opportunities":[{"id":"m2","perspective":"reliability","title":"Validate order payload","what_is_missing":"Payload check","why_it_matters":"Prevents bad state","affected_workflow":"create_order","consequence_if_unresolved":"Corrupt state on malformed payload","recommended_solution":"Decode and validate payload schema","estimated_cost":"low","expected_benefit":"Prevents bad orders","evidence_refs":["pkg/orders/handler.go:5"],"epistemic_tier":"INFERRED","user_value":4,"engineering_impact":4,"implementation_cost":2,"technical_risk":1,"confidence":0.90}]}`
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": content}}},
			"usage":   map[string]any{"prompt_tokens": 50, "completion_tokens": 25, "total_tokens": 75},
		})
	}))
	defer srv.Close()

	svc, _ := buildPhase7MockDualModelService(t, srv.URL, true)

	// Deep ARCHITECTURE_REVIEW allocates MaxModelCalls=4: PrimarySlots=2, RebuttalSlots=1, RetryMargin=1.
	// Even though gpt-reviewer fails every attempt and consumes the entire RetryMargin (1+1=2 calls),
	// Primary 2 (claude-reviewer) MUST retain its dedicated PrimarySlot and succeed!
	resp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		TaskType:      types.TaskArchitectureReview,
		Objective:     "Evaluate architecture resilience",
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("expected Primary 2 to succeed when Primary 1 retries hit margin cap, got %v", err)
	}
	if claudeCalls.Load() != 1 {
		t.Fatalf("expected Primary 2 (claude-reviewer) to receive its guaranteed slot (1 call), got %d (gptCalls=%d)", claudeCalls.Load(), gptCalls.Load())
	}
	if gptCalls.Load() != 2 {
		t.Fatalf("expected Primary 1 (gpt-reviewer) bounded at 1 primary + 1 retry = 2 calls, got %d", gptCalls.Load())
	}
	if resp.ModelReasoning == nil || resp.ModelReasoning.CallsUsed != 3 || resp.ModelReasoning.MaxModelCalls != 4 {
		t.Fatalf("expected CallsUsed=3 (2 failed primary1 + 1 primary2) and MaxModelCalls=4, got %+v", resp.ModelReasoning)
	}
	if len(resp.ModelReasoning.IndependentAnalyses) != 1 || resp.ModelReasoning.IndependentAnalyses[0].ModelAlias != "claude-rev" {
		t.Fatalf("expected surviving analysis from claude-rev, got %+v", resp.ModelReasoning.IndependentAnalyses)
	}
}

func TestPhase7RequestBudgetCeilingEnforcedAlongsideExplicitWorkspaceAndSuiteBudgetsF002(t *testing.T) {
	t.Parallel()
	ws := setupPhase7AdaptiveWorkspace(t)
	ctx := context.Background()

	var httpCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		content := `{"opportunities":[{"id":"m1","perspective":"functional_completeness","title":"Add validation","what_is_missing":"Validation","why_it_matters":"Prevents bad data","affected_workflow":"create_order","consequence_if_unresolved":"Invalid requests reach handler","recommended_solution":"Validate request body schema","estimated_cost":"low","expected_benefit":"Fail fast on invalid requests","evidence_refs":["pkg/orders/handler.go:5"],"epistemic_tier":"INFERRED","user_value":4,"engineering_impact":4,"implementation_cost":2,"technical_risk":1,"confidence":0.85}]}`
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": content}}},
			"usage":   map[string]any{"prompt_tokens": 50, "completion_tokens": 20, "total_tokens": 70},
		})
	}))
	defer srv.Close()

	svc, cfg := buildPhase7MockDualModelService(t, srv.URL, false)
	cfg.Defaults.ProjectReasoningBudgetUSD = 0.10
	priced := &types.ModelPricing{FixedPerCallUSD: 0.15}
	for i := range cfg.Models {
		cfg.Models[i].Pricing = priced
	}

	suiteLedger := engine.NewCostLedger(5.00, nil)
	ctxWithSuite := WithSuiteCostLedger(ctx, suiteLedger)

	// Explicit CostBudgetUSD=5.00 and suite ceiling=5.00 have plenty of headroom,
	// but per-request ceiling ($0.10) is smaller than single-call cost ($0.15) ->
	// explicit use_model=true MUST fail closed with ErrCostBudgetExceeded and 0 HTTP sends.
	_, err := svc.ProjectWithHost(ctxWithSuite, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		TaskType:      types.TaskFeatureImplementation,
		Objective:     "Check per-request cap alongside explicit workspace and suite ceilings",
		UseModel:      true,
		CostBudgetUSD: 5.00,
	}, "google-host", nil)
	if !errors.Is(err, engine.ErrCostBudgetExceeded) {
		t.Fatalf("expected ErrCostBudgetExceeded when request cap ($0.10) < call cost ($0.15) even with explicit CostBudgetUSD=5.00, got %v", err)
	}
	if gotScope := engine.CostBudgetScope(err); gotScope != engine.BudgetScopeRequest {
		t.Fatalf("expected CostBudgetScope(err)=%q when request cap denies send, got %q (err=%v)", engine.BudgetScopeRequest, gotScope, err)
	}
	if httpCalls.Load() != 0 {
		t.Fatalf("expected 0 provider HTTP sends when request ledger blocks pre-send, got %d", httpCalls.Load())
	}
	if tot := suiteLedger.Totals(); tot.SpentUSD != 0 || tot.ReservedUSD != 0 || tot.UncertainUSD != 0 {
		t.Fatalf("expected suite ledger reservations rolled back cleanly, got %+v", tot)
	}

	// Adaptive mode with explicit CostBudgetUSD=5.00 and suite ceiling=5.00 must also respect
	// per-request ceiling ($0.10) with 0 HTTP sends and graceful static degradation.
	respAdaptive, err := svc.ProjectWithHost(ctxWithSuite, transport.ProjectRequest{
		Action:            transport.ProjectActionDiscover,
		WorkspacePath:     ws,
		TaskType:          types.TaskFeatureImplementation,
		Objective:         "Check adaptive request cap alongside explicit workspace and suite ceilings",
		AdaptiveReasoning: boolPtrP7(true),
		CostBudgetUSD:     5.00,
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("adaptive discover with tight per-request cap should degrade cleanly, got %v", err)
	}
	if httpCalls.Load() != 0 {
		t.Fatalf("expected 0 provider HTTP sends on adaptive request-cap block, got %d", httpCalls.Load())
	}
	if respAdaptive.ModelReasoning == nil || !respAdaptive.ModelReasoning.Degraded || respAdaptive.ModelReasoning.Mode != "static_only_degraded" {
		t.Fatalf("expected static_only_degraded summary when request cap blocks send, got %+v", respAdaptive.ModelReasoning)
	}
	if tot := suiteLedger.Totals(); tot.SpentUSD != 0 || tot.ReservedUSD != 0 || tot.UncertainUSD != 0 {
		t.Fatalf("expected suite ledger untouched on adaptive request-cap degradation, got %+v", tot)
	}

	// Conversely, when per-request ceiling is high ($5.00) and explicit CostBudgetUSD is tight ($0.10),
	// the explicit workspace ceiling still blocks with 0 HTTP sends.
	cfg.Defaults.ProjectReasoningBudgetUSD = 5.00
	_, errWS := svc.ProjectWithHost(ctxWithSuite, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		TaskType:      types.TaskFeatureImplementation,
		Objective:     "Check explicit workspace ceiling remains enforced when smaller than request cap",
		UseModel:      true,
		CostBudgetUSD: 0.10,
	}, "google-host", nil)
	if !errors.Is(errWS, engine.ErrCostBudgetExceeded) {
		t.Fatalf("expected ErrCostBudgetExceeded when explicit CostBudgetUSD ($0.10) < call cost ($0.15), got %v", errWS)
	}
	if gotScope := engine.CostBudgetScope(errWS); gotScope != engine.BudgetScopeWorkspace {
		t.Fatalf("expected CostBudgetScope(errWS)=%q when workspace cap denies send, got %q (err=%v)", engine.BudgetScopeWorkspace, gotScope, errWS)
	}
	if httpCalls.Load() != 0 {
		t.Fatalf("expected 0 provider HTTP sends when explicit workspace cap blocks, got %d", httpCalls.Load())
	}
}

func TestPhase7AdaptiveFalseBeatsExplicitUseModelTrueF001(t *testing.T) {
	t.Parallel()
	ws := setupPhase7AdaptiveWorkspace(t)
	ctx := context.Background()

	var httpCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		content := `{"opportunities":[{"id":"m1","perspective":"functional_completeness","title":"Add validation","what_is_missing":"Validation","why_it_matters":"Prevents bad data","affected_workflow":"create_order","consequence_if_unresolved":"Invalid requests reach handler","recommended_solution":"Validate request body schema","estimated_cost":"low","expected_benefit":"Fail fast on invalid requests","evidence_refs":["pkg/orders/handler.go:5"],"epistemic_tier":"INFERRED","user_value":4,"engineering_impact":4,"implementation_cost":2,"technical_risk":1,"confidence":0.85}]}`
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": content}}},
			"usage":   map[string]any{"prompt_tokens": 50, "completion_tokens": 20, "total_tokens": 70},
		})
	}))
	defer srv.Close()

	svc, cfg := buildPhase7MockDualModelService(t, srv.URL, true)
	cfg.Defaults.ProjectReasoningBudgetUSD = 5.00
	priced := &types.ModelPricing{FixedPerCallUSD: 0.05}
	for i := range cfg.Models {
		cfg.Models[i].Pricing = priced
	}
	suiteLedger := engine.NewCostLedger(5.00, nil)
	ctxWithSuite := WithSuiteCostLedger(ctx, suiteLedger)

	resp, err := svc.ProjectWithHost(ctxWithSuite, transport.ProjectRequest{
		Action:            transport.ProjectActionDiscover,
		WorkspacePath:     ws,
		TaskType:          types.TaskArchitectureReview,
		Objective:         "Explicit adaptive_reasoning=false must beat use_model=true",
		UseModel:          true,
		AdaptiveReasoning: boolPtrP7(false),
		CostBudgetUSD:     5.00,
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("discover with UseModel=true and AdaptiveReasoning=false failed: %v", err)
	}
	if httpCalls.Load() != 0 {
		t.Fatalf("explicit adaptive_reasoning=false must override use_model=true with 0 HTTP sends, got %d", httpCalls.Load())
	}
	if resp.ModelReasoning != nil {
		t.Fatalf("expected nil ModelReasoning when static_only due to adaptive_reasoning=false, got %+v", resp.ModelReasoning)
	}
	if resp.DeveloperSummary == nil || len(resp.DeveloperSummary.ContributingModels) != 1 || resp.DeveloperSummary.ContributingModels[0] != "static_only" {
		t.Fatalf("expected static_only DeveloperSummary, got %+v", resp.DeveloperSummary)
	}
	if len(resp.ReasoningTrace) < 2 || resp.ReasoningTrace[1].Layer != "model_reasoning" || resp.ReasoningTrace[1].Status != "skipped" || resp.ReasoningTrace[1].Reason != "disabled_by_caller" {
		t.Fatalf("expected ReasoningTrace recording skipped/disabled_by_caller, got %+v", resp.ReasoningTrace)
	}
}
