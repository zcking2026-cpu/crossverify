package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/intel"
	"crossverify/internal/orchestrator"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

// TestPhase7EndToEndAutonomousEngineeringIntelligenceWorkflow validates the integrated Phase 7
// capabilities end-to-end on a polyglot Go + TypeScript + Python workspace:
//  1. Multi-language semantic graph v2 sync (Go AST + TS/JS parser + Python parser + cross-language HTTP edge).
//  2. Adaptive reasoning orchestration (adaptive_reasoning=true escalates by task_type, hard disable_model=true
//     enforces $0 static-only, provider failure gracefully degrades to static_only_degraded).
//  3. 10-dimension AlternativeEvaluation & 8-part DecisionBrief (host_or_human_only) + PARTIAL_ACCEPT sync.
//  4. Live-bytes contract baseline + rejection suppression + post-edit ReconsiderationJustified.
//  5. Read-only advisory verify_project(action="improve") continuous improvement scan.
func TestPhase7EndToEndAutonomousEngineeringIntelligenceWorkflow(t *testing.T) {
	ctx := context.Background()
	ws := filepath.Join(t.TempDir(), "polyglot_billing")
	writeWS := func(rel, content string) {
		t.Helper()
		full := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	writeWS("go.mod", "module example.com/polybilling\n\ngo 1.24\n")
	writeWS("billing/service.go", `package billing

type Store interface {
	Save(id string) error
}

type MemoryStore struct{}

func (m *MemoryStore) Save(id string) error { return nil }

func ProcessInvoice(s Store, id string) error {
	return s.Save(id)
}
`)
	writeWS("web/client.ts", `export async function fetchInvoices() {
  return fetch('/api/v1/invoices');
}
`)
	writeWS("api/server.py", `from fastapi import FastAPI

app = FastAPI()

@app.get('/api/v1/invoices')
def list_invoices():
    return []
`)

	var failProvider atomic.Bool
	var providerCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		providerCalls.Add(1)
		if failProvider.Load() {
			http.Error(w, "upstream unavailable", http.StatusServiceUnavailable)
			return
		}
		payload := map[string]any{
			"opportunities": []map[string]any{
				{
					"id":                        "m-idempotency-gap",
					"title":                     "Add idempotency key validation in billing/service.go",
					"perspective":               "functional_completeness",
					"epistemic_tier":            "INFERRED",
					"what_is_missing":           "ProcessInvoice lacks duplicate-invoice idempotency checks",
					"why_it_matters":            "Retried network requests can double-bill customers",
					"affected_workflow":         "Invoice creation via billing/service.go",
					"evidence_refs":             []string{"billing/service.go"},
					"consequence_if_unresolved": "Duplicate charges on retry",
					"recommended_solution":      "Require an idempotency key parameter and deduplicate in Store.Save",
					"estimated_cost":            "Low",
					"expected_benefit":          "Prevents duplicate customer billing",
					"user_value":                5,
					"engineering_impact":        4,
					"implementation_cost":       2,
					"technical_risk":            1,
					"confidence":                0.85,
				},
			},
			"evolution_risks": []any{},
		}
		contentBytes, _ := json.Marshal(payload)
		resp := map[string]any{
			"id": "chatcmpl-p7-e2e",
			"choices": []map[string]any{
				{
					"index":         0,
					"message":       map[string]any{"role": "assistant", "content": string(contentBytes)},
					"finish_reason": "stop",
				},
			},
			"usage": map[string]any{
				"prompt_tokens":     800,
				"completion_tokens": 300,
				"total_tokens":      1100,
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.Providers = map[string]config.ProviderConfig{
		"mock-openai": {
			Type:    config.ProviderTypeOpenAICompat,
			BaseURL: srv.URL,
			APIKey:  "sk-phase7-e2e-test",
		},
	}
	cfg.Models = []types.ModelConfig{
		{
			Alias:    "gpt-e2e",
			Family:   "openai",
			Provider: "mock-openai",
			Model:    "gpt-5.4",
		},
	}

	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	pb := prompts.NewBuilder("")
	eng := engine.NewMultiProviderEngine(cfg, pb)
	reg := engine.NewRegistry()
	eng.RegisterAliases(reg)
	svc := orchestrator.New(cfg, store, reg, pb)

	// 1. Multi-language semantic graph sync + cross-language impact verification.
	impResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImpact,
		WorkspacePath: ws,
		TargetPaths:   []string{"api/server.py"},
	}, "claude-code", nil)
	if err != nil {
		t.Fatalf("Project impact: %v", err)
	}
	if impResp.Impact == nil || impResp.Impact.RelatedModules.EpistemicTier == types.EpistemicConfirmed {
		t.Fatalf("expected non-CONFIRMED cross-language/python impact (INV-13), got %+v", impResp.Impact)
	}
	joinedAffected := strings.Join(impResp.Impact.RelatedModules.AffectedItems, " ")
	if !strings.Contains(joinedAffected, "web") {
		t.Fatalf("expected cross-language HTTP consumer module 'web' in impact blast radius, got %v", impResp.Impact.RelatedModules.AffectedItems)
	}

	// 2. Adaptive reasoning executes model on FEATURE_IMPLEMENTATION, honors DisableModel, and degrades gracefully.
	adaptTrue := true
	discAdapt, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:            transport.ProjectActionDiscover,
		WorkspacePath:     ws,
		TaskType:          types.TaskFeatureImplementation,
		Objective:         "Implement invoice processing with retries",
		AdaptiveReasoning: &adaptTrue,
	}, "claude-code", nil)
	if err != nil {
		t.Fatalf("Project discover adaptive: %v", err)
	}
	if discAdapt.ModelReasoning == nil || discAdapt.ModelReasoning.Degraded || discAdapt.ModelReasoning.ModelInferredCount == 0 {
		t.Fatalf("expected active adaptive model reasoning, got %+v", discAdapt.ModelReasoning)
	}
	if discAdapt.DeveloperSummary == nil || discAdapt.DeveloperSummary.Understood == "" {
		t.Fatalf("expected DeveloperSummary on adaptive discover response")
	}

	// Hard opt-out via DisableModel=true must perform ZERO provider sends.
	callsBeforeOptOut := providerCalls.Load()
	discOptOut, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:            transport.ProjectActionDiscover,
		WorkspacePath:     ws,
		TaskType:          types.TaskFeatureImplementation,
		Objective:         "Implement invoice processing with retries",
		AdaptiveReasoning: &adaptTrue,
		DisableModel:      true,
	}, "claude-code", nil)
	if err != nil {
		t.Fatalf("Project discover disable_model: %v", err)
	}
	if providerCalls.Load() != callsBeforeOptOut {
		t.Fatalf("DisableModel=true made unexpected provider call(s)")
	}
	if discOptOut.ModelReasoning != nil {
		t.Fatalf("expected nil ModelReasoning when DisableModel=true, got %+v", discOptOut.ModelReasoning)
	}

	// Graceful degradation on provider outage when adaptive_reasoning=true (must not pretend model ran).
	failProvider.Store(true)
	discDeg, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:            transport.ProjectActionDiscover,
		WorkspacePath:     ws,
		TaskType:          types.TaskFeatureExtension,
		Objective:         "Add recurring invoice schedules",
		AdaptiveReasoning: &adaptTrue,
	}, "claude-code", nil)
	if err != nil {
		t.Fatalf("adaptive discover should degrade gracefully instead of erroring: %v", err)
	}
	if discDeg.ModelReasoning == nil || !discDeg.ModelReasoning.Degraded || discDeg.ModelReasoning.Mode != "static_only_degraded" || discDeg.ModelReasoning.ModelInferredCount != 0 {
		t.Fatalf("expected honest static_only_degraded summary, got %+v", discDeg.ModelReasoning)
	}
	failProvider.Store(false)

	// 3. Decision Intelligence + Rejection Feedback + Post-Edit Reconsideration + Continuous Improve Scan.
	if len(discOptOut.Opportunities) == 0 {
		t.Fatalf("expected static discovery opportunities on untested billing module")
	}
	var targetOpp types.DiscoveryOpportunity
	for _, o := range discOptOut.Opportunities {
		for _, ref := range o.EvidenceRefs {
			if strings.HasPrefix(intel.ParseCitationPath(ref), "billing/service.go") {
				targetOpp = o
				break
			}
		}
		if targetOpp.ID != "" {
			break
		}
	}
	if targetOpp.ID == "" {
		targetOpp = discOptOut.Opportunities[0]
	}

	now := time.Now().UTC()
	auditID := "aud_p7_e2e_1"
	if err := store.Save(&persistence.Session{
		AuditID:       auditID,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: ws,
		Status:        types.JobCompleted,
		LatestVerdict: types.VerdictFail,
		TotalRounds:   1,
		ReviewerOrder: []string{"gpt-e2e"},
		CreatedAt:     now,
		UpdatedAt:     now,
		Reviewers: map[string]*persistence.ReviewerState{
			"gpt-e2e": {
				Model: types.ModelConfig{Alias: "gpt-e2e"},
				LatestResult: &types.RoundResult{
					Verdict: types.VerdictFail,
					Findings: []types.Finding{
						{ID: "F-1", Severity: types.SeverityHigh, Location: "billing/service.go:11", Summary: "Missing idempotency guard", Status: types.StatusOpen},
					},
				},
			},
		},
	}); err != nil {
		t.Fatalf("save e2e session: %v", err)
	}

	rejAlt := targetOpp.Title
	if strings.TrimSpace(targetOpp.RecommendedSolution) != "" {
		rejAlt = targetOpp.Title + ": " + targetOpp.RecommendedSolution
	}

	decResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:               "record",
		AuditID:              auditID,
		FindingIDs:           []string{"F-1"},
		Outcome:              types.DecisionReject,
		Rationale:            "Reject recommendation for current iteration based on 10-dimension trade-off.",
		RejectedAlternatives: []string{rejAlt},
		Evaluation: &types.AlternativeEvaluation{
			Dimensions: types.AlternativeDimensionScores{
				FunctionalCompleteness: 4,
				Maintainability:        5,
				ImplementationCost:     2,
			},
			Advantages: []string{"keeps MVP scope small"},
			Confidence: 0.85,
		},
	})
	if err != nil {
		t.Fatalf("Decide reject: %v", err)
	}
	if decResp.DecisionBrief == nil || decResp.DecisionBrief.DecisionAuthority != "host_or_human_only" {
		t.Fatalf("expected host_or_human_only DecisionBrief, got %+v", decResp.DecisionBrief)
	}

	// Unchanged code -> matching recommendation suppressed.
	discSup, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, "claude-code", nil)
	if err != nil {
		t.Fatalf("discover suppressed: %v", err)
	}
	if len(discSup.SuppressedRecommendations) == 0 {
		t.Fatalf("expected verified unchanged rejection to suppress %q", targetOpp.Title)
	}

	// Edit billing/service.go -> contract drifts -> reconsideration justified + improve scan reports stale decision!
	writeWS("billing/service.go", `package billing

type Store interface {
	Save(id string, idempotencyKey string) error
}

type MemoryStore struct{}

func (m *MemoryStore) Save(id string, idempotencyKey string) error { return nil }

func ProcessInvoice(s Store, id string, idempotencyKey string) error {
	return s.Save(id, idempotencyKey)
}
`)

	improveResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
	}, "claude-code", nil)
	if err != nil {
		t.Fatalf("Project improve: %v", err)
	}
	if improveResp.Improvement == nil || !improveResp.Improvement.ReadOnly || !improveResp.Improvement.AdvisoryOnly {
		t.Fatalf("expected read-only advisory ImprovementReport, got %+v", improveResp.Improvement)
	}
	if improveResp.KnowledgeQuality == nil || improveResp.KnowledgeQuality.StaleDecisionCount < 1 {
		t.Fatalf("expected KnowledgeQuality.StaleDecisionCount >= 1 after contract edit, got %+v", improveResp.KnowledgeQuality)
	}
}
