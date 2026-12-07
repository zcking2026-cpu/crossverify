package eval

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"crossverify/internal/config"
	"crossverify/internal/types"
)

func TestPhase7ExternalOSSSlicesCrossLanguageAndZeroDenominatorRule(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	indDir := filepath.Join(repoRoot, "testdata", "benchmarks_independent")
	report, err := RunIndependentIntelligenceBenchmark(context.Background(), indDir, repoRoot)
	if err != nil {
		t.Fatalf("RunIndependentIntelligenceBenchmark: %v", err)
	}
	if len(report.Projects) != 10 {
		t.Fatalf("expected 10 independent projects (5 synthetic + 3 external MIT/BSD OSS + 2 live internal Go), got %d", len(report.Projects))
	}

	extCount := 0
	for _, p := range report.Projects {
		if p.IsExternalOSSSlice {
			extCount++
		}
	}
	if extCount != 3 {
		t.Fatalf("expected 3 external OSS slices, got %d", extCount)
	}
	if report.StaticOnly == nil || report.StaticOnly.ProjectCount != 10 {
		t.Fatalf("expected StaticOnly summary with 10 projects, got %+v", report.StaticOnly)
	}
	if report.ModelAssisted == nil || report.ModelAssisted.Executed || report.ModelAssisted.SkipReason != "offline_static_only_mode" {
		t.Fatalf("expected offline ModelAssisted report with Executed=false, got %+v", report.ModelAssisted)
	}
	if report.CrossLanguageQuality == nil {
		t.Fatalf("expected non-nil CrossLanguageQuality")
	}
	for _, lang := range []string{"go", "typescript", "python", "polyglot"} {
		if _, ok := report.CrossLanguageQuality.ByLanguage[lang]; !ok {
			t.Fatalf("expected language %q in CrossLanguageQuality.ByLanguage, got %+v", lang, report.CrossLanguageQuality.ByLanguage)
		}
	}
	if report.CrossLanguageQuality.SemanticExtractorCoverage < 0.95 {
		t.Fatalf("expected SemanticExtractorCoverage >= 0.95 across Go/TS/Python, got %.3f", report.CrossLanguageQuality.SemanticExtractorCoverage)
	}
	// F-010: zero expected service edges MUST set Applicable=false and Recall=0.0 (never vacuous 1.0!).
	if report.CrossLanguageQuality.CrossLanguageServiceEdgeApplicable || report.CrossLanguageQuality.CrossLanguageServiceEdgeRecall != 0.0 {
		t.Fatalf("expected CrossLanguageServiceEdgeApplicable=false and Recall=0.0 when no manifest declares service edges, got %+v", report.CrossLanguageQuality)
	}

	// Verify CrossLanguageServiceEdgeApplicable=true & Recall=1.0 when a sibling oracle declares expected_service_edges.
	tmpRoot := t.TempDir()
	tmpInd := filepath.Join(tmpRoot, "bench_ind")
	tmpOrc := filepath.Join(tmpRoot, "bench_ind_oracles")
	projDir := filepath.Join(tmpInd, "poly_http")
	for _, sub := range []string{filepath.Join(projDir, "web"), filepath.Join(projDir, "api"), tmpOrc} {
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", sub, err)
		}
	}
	if err := os.WriteFile(filepath.Join(projDir, "web", "client.ts"), []byte("export async function listOrders() { return fetch('/api/v1/orders'); }\n"), 0o600); err != nil {
		t.Fatalf("write client.ts: %v", err)
	}
	if err := os.WriteFile(filepath.Join(projDir, "api", "server.py"), []byte("@app.get('/api/v1/orders')\ndef get_orders():\n    return []\n"), 0o600); err != nil {
		t.Fatalf("write server.py: %v", err)
	}
	manifest := IndependentProjectManifest{
		ProjectID:   "poly_http",
		Language:    "polyglot",
		Description: "Cross-language TS -> Python HTTP edge test",
		ExpectedServiceEdges: []ExpectedServiceEdge{
			{FromPath: "web/client.ts", ToPath: "api/server.py", RoutePrefix: "/api/v1/orders"},
		},
	}
	mb, _ := json.MarshalIndent(manifest, "", "  ")
	if err := os.WriteFile(filepath.Join(tmpOrc, "poly_http.json"), mb, 0o600); err != nil {
		t.Fatalf("write oracle: %v", err)
	}
	polyRep, err := RunIndependentIntelligenceBenchmark(context.Background(), tmpInd, "")
	if err != nil {
		t.Fatalf("RunIndependentIntelligenceBenchmark poly_http: %v", err)
	}
	if polyRep.CrossLanguageQuality == nil || !polyRep.CrossLanguageQuality.CrossLanguageServiceEdgeApplicable || polyRep.CrossLanguageQuality.CrossLanguageServiceEdgeRecall != 1.0 {
		t.Fatalf("expected CrossLanguageServiceEdgeApplicable=true and Recall=1.0, got %+v", polyRep.CrossLanguageQuality)
	}
}

func TestPhase7LiveBenchmarkSuiteBudgetCeilingAndPairedDelta(t *testing.T) {
	// Build a minimal 2-project independent benchmark tree with sibling oracles.
	tmpRoot := t.TempDir()
	indDir := filepath.Join(tmpRoot, "ind")
	orcDir := filepath.Join(tmpRoot, "ind_oracles")
	if err := os.MkdirAll(orcDir, 0o755); err != nil {
		t.Fatalf("mkdir orcDir: %v", err)
	}
	for _, id := range []string{"p1_alpha", "p2_beta"} {
		pDir := filepath.Join(indDir, id, "pkg")
		if err := os.MkdirAll(pDir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", id, err)
		}
		if err := os.WriteFile(filepath.Join(indDir, id, "go.mod"), []byte("module example.com/"+id+"\n\ngo 1.22\n"), 0o600); err != nil {
			t.Fatalf("write go.mod: %v", err)
		}
		if err := os.WriteFile(filepath.Join(pDir, "svc.go"), []byte("package pkg\n\nfunc Run(x int) error { return nil }\n"), 0o600); err != nil {
			t.Fatalf("write svc.go: %v", err)
		}
		m := IndependentProjectManifest{
			ProjectID:   id,
			Language:    "go",
			Description: "Test slice " + id,
			Targets: []IndependentTargetSpec{
				{
					ID:                  "GAP-" + id,
					Kind:                "functional_gap",
					File:                "pkg/svc.go",
					AllowedPerspectives: []string{"reliability", "functional_completeness"},
					Keywords:            []string{"timeout", "validation", "untested"},
				},
			},
			RecommendationOracle: []RecommendationOracleRule{
				{
					ID:                  "ORC-" + id,
					File:                "pkg/svc.go",
					AllowedPerspectives: []string{"reliability", "functional_completeness", "maintainability"},
					Keywords:            []string{"timeout", "validation", "untested", "zero test files"},
					Useful:              true,
					Acceptable:          true,
				},
			},
		}
		b, _ := json.MarshalIndent(m, "", "  ")
		if err := os.WriteFile(filepath.Join(orcDir, id+".json"), b, 0o600); err != nil {
			t.Fatalf("write oracle %s: %v", id, err)
		}
	}

	// Mock OpenAI-compatible provider charging $0.04 per call (with configured pricing & usage).
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		payload := map[string]any{
			"opportunities": []map[string]any{
				{
					"id":                        "model-timeout-gap",
					"title":                     "Add context timeout validation in pkg/svc.go",
					"perspective":               "functional_completeness",
					"epistemic_tier":            "INFERRED",
					"what_is_missing":           "Run lacks request timeout validation",
					"why_it_matters":            "Unbounded operations can stall callers",
					"affected_workflow":         "pkg.Run execution",
					"evidence_refs":             []string{"pkg/svc.go"},
					"consequence_if_unresolved": "Calls may hang indefinitely",
					"recommended_solution":      "Accept context.Context with deadline validation",
					"estimated_cost":            "Low",
					"expected_benefit":          "Predictable latency bounds",
					"user_value":                4,
					"engineering_impact":        4,
					"implementation_cost":       1,
					"technical_risk":            1,
					"confidence":                0.8,
				},
			},
			"evolution_risks": []any{},
		}
		contentBytes, _ := json.Marshal(payload)
		resp := map[string]any{
			"id": "chatcmpl-test",
			"choices": []map[string]any{
				{
					"index": 0,
					"message": map[string]any{
						"role":    "assistant",
						"content": string(contentBytes),
					},
					"finish_reason": "stop",
				},
			},
			"usage": map[string]any{
				"prompt_tokens":     1000,
				"completion_tokens": 500,
				"total_tokens":      1500,
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.Providers = map[string]config.ProviderConfig{
		"mock": {
			Type:    config.ProviderTypeOpenAICompat,
			BaseURL: srv.URL,
			APIKey:  "sk-mock-live-eval-key",
		},
	}
	cfg.Models = []types.ModelConfig{
		{
			Alias:    "mock-model",
			Family:   "openai",
			Provider: "mock",
			Model:    "gpt-mock",
			Pricing: &types.ModelPricing{
				InputPer1M:      0.5,
				OutputPer1M:     0.5,
				FixedPerCallUSD: 0.04,
			},
		},
	}

	// Budget cap $0.085 admits slice 1 (bound ~$0.046..$0.055 <= $0.085, actual ~$0.04075)
	// and MUST stop fail-closed before slice 2 (remaining ~$0.044 < worst-case bound)!
	budgetCap := 0.085
	rep, err := RunLiveIndependentIntelligenceBenchmark(context.Background(), indDir, "", cfg, budgetCap)
	if err != nil {
		t.Fatalf("RunLiveIndependentIntelligenceBenchmark: %v", err)
	}
	if rep.StaticOnly == nil || rep.StaticOnly.ProjectCount != 2 {
		t.Fatalf("expected StaticOnly across all 2 projects, got %+v", rep.StaticOnly)
	}
	ma := rep.ModelAssisted
	if ma == nil || !ma.Executed {
		t.Fatalf("expected ModelAssisted Executed=true, got %+v", ma)
	}
	if ma.TotalCostUSD > budgetCap+1e-9 {
		t.Fatalf("suite budget overspent: TotalCostUSD=%.6f > cap=%.6f", ma.TotalCostUSD, budgetCap)
	}
	if ma.StopReason != "suite_budget_exhausted" {
		t.Fatalf("expected StopReason=suite_budget_exhausted, got %q (paired=%v skipped=%v calls=%d)", ma.StopReason, ma.PairedProjectIDs, ma.SkippedProjectIDs, calls.Load())
	}
	if len(ma.PairedProjectIDs) != 1 || ma.PairedProjectIDs[0] != "p1_alpha" {
		t.Fatalf("expected exactly p1_alpha paired, got paired=%v skipped=%v", ma.PairedProjectIDs, ma.SkippedProjectIDs)
	}
	if len(ma.SkippedProjectIDs) != 1 || ma.SkippedProjectIDs[0] != "p2_beta" {
		t.Fatalf("expected p2_beta skipped, got %v", ma.SkippedProjectIDs)
	}
	if ma.DeltaSummary == nil || ma.DeltaSummary.PairedProjectCount != 1 {
		t.Fatalf("expected DeltaSummary computed strictly over 1 paired project, got %+v", ma.DeltaSummary)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected exactly 1 outbound provider call before suite ceiling halted slice 2, got %d", calls.Load())
	}
}
