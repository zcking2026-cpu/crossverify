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
	cfg.Defaults.AdaptiveProjectReasoning = adaptiveDefault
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
	ws := setupPhase7AdaptiveWorkspace(t)

	var (
		mu          sync.Mutex
		calls       []string
		rebuttals   atomic.Int32
		totalCalls  atomic.Int32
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
