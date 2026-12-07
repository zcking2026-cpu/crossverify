package eval

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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

func TestPhase7LiveBenchmarkFailsClosedWhenAllModelCallsFail(t *testing.T) {
	tmpRoot := t.TempDir()
	indDir := filepath.Join(tmpRoot, "ind")
	orcDir := filepath.Join(tmpRoot, "ind_oracles")
	if err := os.MkdirAll(orcDir, 0o755); err != nil {
		t.Fatalf("mkdir orcDir: %v", err)
	}
	for _, id := range []string{"p1_fail", "p2_fail"} {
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
			Description: "Failing provider test slice " + id,
		}
		b, _ := json.MarshalIndent(m, "", "  ")
		if err := os.WriteFile(filepath.Join(orcDir, id+".json"), b, 0o600); err != nil {
			t.Fatalf("write oracle %s: %v", id, err)
		}
	}

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, `{"error":{"message":"simulated upstream 500 failure"}}`, http.StatusInternalServerError)
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.Providers = map[string]config.ProviderConfig{
		"mock": {
			Type:    config.ProviderTypeOpenAICompat,
			BaseURL: srv.URL,
			APIKey:  "sk-mock-failing-provider",
		},
	}
	cfg.Models = []types.ModelConfig{
		{
			Alias:    "mock-failing",
			Family:   "openai",
			Provider: "mock",
			Model:    "gpt-mock",
			Pricing: &types.ModelPricing{
				InputPer1M:      0.5,
				OutputPer1M:     0.5,
				FixedPerCallUSD: 0.01,
			},
		},
	}

	rep, err := RunLiveIndependentIntelligenceBenchmark(context.Background(), indDir, "", cfg, 5.0)
	if err == nil {
		t.Fatalf("expected non-nil error when every live model attempt fails with HTTP 500, got nil (report=%+v)", rep)
	}
	if rep != nil {
		t.Fatalf("expected nil report on fail-closed all-failed live benchmark, got %+v", rep)
	}
	if calls.Load() < 1 {
		t.Fatalf("expected at least 1 outbound provider attempt before failing closed, got %d", calls.Load())
	}
	if !strings.Contains(strings.ToLower(err.Error()), "zero projects completed model reasoning") {
		t.Fatalf("expected fail-closed error context, got: %v", err)
	}
}

func TestPhase7LiveBenchmarkPairedPerspectiveParity(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	srcFixture := filepath.Join(repoRoot, "testdata", "benchmarks_independent", "01_go_invoice_service")
	srcOracle := filepath.Join(repoRoot, "testdata", "benchmarks_independent_oracles", "01_go_invoice_service.json")
	oracleBytes, err := os.ReadFile(srcOracle)
	if err != nil {
		t.Fatalf("read oracle 01: %v", err)
	}

	tmpRoot := t.TempDir()
	indDir := filepath.Join(tmpRoot, "ind")
	orcDir := filepath.Join(tmpRoot, "ind_oracles")
	if err := copyDirRecursive(srcFixture, filepath.Join(indDir, "01_go_invoice_service")); err != nil {
		t.Fatalf("copy fixture 01: %v", err)
	}
	if err := os.MkdirAll(orcDir, 0o755); err != nil {
		t.Fatalf("mkdir orcDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(orcDir, "01_go_invoice_service.json"), oracleBytes, 0o600); err != nil {
		t.Fatalf("write oracle 01: %v", err)
	}

	// Mock model returning valid schema with ZERO extra discoveries so paired arms MUST match identically
	// across ALL perspectives — including "architecture" which FEATURE_IMPLEMENTATION would otherwise omit.
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		payload := map[string]any{
			"opportunities":   []any{},
			"evolution_risks": []any{},
		}
		contentBytes, _ := json.Marshal(payload)
		resp := map[string]any{
			"id": "chatcmpl-parity",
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
				"prompt_tokens":     800,
				"completion_tokens": 20,
				"total_tokens":      820,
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
			APIKey:  "sk-mock-parity",
		},
	}
	cfg.Models = []types.ModelConfig{
		{
			Alias:    "mock-parity",
			Family:   "openai",
			Provider: "mock",
			Model:    "gpt-mock",
			Pricing: &types.ModelPricing{
				InputPer1M:      0.5,
				OutputPer1M:     0.5,
				FixedPerCallUSD: 0.01,
			},
		},
	}

	rep, err := RunLiveIndependentIntelligenceBenchmark(context.Background(), indDir, "", cfg, 1.0)
	if err != nil {
		t.Fatalf("RunLiveIndependentIntelligenceBenchmark: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected exactly 1 provider call, got %d", calls.Load())
	}
	ma := rep.ModelAssisted
	if ma == nil || !ma.Executed || ma.StopReason != "completed" {
		t.Fatalf("expected completed ModelAssisted run, got %+v", ma)
	}
	if len(ma.PairedProjectIDs) != 1 || ma.PairedProjectIDs[0] != "01_go_invoice_service" {
		t.Fatalf("expected 01_go_invoice_service paired, got %v", ma.PairedProjectIDs)
	}
	if ma.StaticPaired == nil || ma.ModelPaired == nil || ma.DeltaSummary == nil {
		t.Fatalf("expected non-nil StaticPaired, ModelPaired, and DeltaSummary, got %+v", ma)
	}
	if ma.StaticPaired.ArchitectureInsightQuality <= 0 {
		t.Fatalf("expected StaticPaired.ArchitectureInsightQuality > 0 on 01_go_invoice_service, got %.3f", ma.StaticPaired.ArchitectureInsightQuality)
	}
	if math.Abs(ma.ModelPaired.ArchitectureInsightQuality-ma.StaticPaired.ArchitectureInsightQuality) > 1e-9 {
		t.Fatalf("expected identical ArchitectureInsightQuality across paired arms (architecture perspective must not be narrowed away): static=%.4f model=%.4f",
			ma.StaticPaired.ArchitectureInsightQuality, ma.ModelPaired.ArchitectureInsightQuality)
	}
	if math.Abs(ma.DeltaSummary.ArchitectureInsightQualityDelta) > 1e-9 {
		t.Fatalf("expected ArchitectureInsightQualityDelta == 0 when model emits zero extra discoveries, got %.6f", ma.DeltaSummary.ArchitectureInsightQualityDelta)
	}
	if len(rep.Projects) != 1 || len(ma.Projects) != 1 {
		t.Fatalf("expected 1 static and 1 live project result, got static=%d live=%d", len(rep.Projects), len(ma.Projects))
	}
	if ma.Projects[0].ArchitectureInsightsMatched != rep.Projects[0].ArchitectureInsightsMatched {
		t.Fatalf("expected identical ArchitectureInsightsMatched across arms: static=%d model=%d",
			rep.Projects[0].ArchitectureInsightsMatched, ma.Projects[0].ArchitectureInsightsMatched)
	}
}

func TestPhase7LiveBenchmarkProviderBillingBoundViolation(t *testing.T) {
	tmpRoot := t.TempDir()
	indDir := filepath.Join(tmpRoot, "ind")
	orcDir := filepath.Join(tmpRoot, "ind_oracles")
	if err := os.MkdirAll(orcDir, 0o755); err != nil {
		t.Fatalf("mkdir orcDir: %v", err)
	}
	for _, id := range []string{"p1_bound", "p2_should_not_send"} {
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
			Description: "Billing bound violation test slice " + id,
		}
		b, _ := json.MarshalIndent(m, "", "  ")
		if err := os.WriteFile(filepath.Join(orcDir, id+".json"), b, 0o600); err != nil {
			t.Fatalf("write oracle %s: %v", id, err)
		}
	}

	// Return usage far exceeding the pre-call reserved upper bound:
	// 2,000,000 prompt tokens @ $1/1M ($2.00) + 1,000,000 completion tokens @ $1/1M ($1.00) + $0.01 fixed = $3.01.
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		payload := map[string]any{
			"opportunities":   []any{},
			"evolution_risks": []any{},
		}
		contentBytes, _ := json.Marshal(payload)
		resp := map[string]any{
			"id": "chatcmpl-bound-viol",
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
				"prompt_tokens":     2000000,
				"completion_tokens": 1000000,
				"total_tokens":      3000000,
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
			APIKey:  "sk-mock-bound-viol",
		},
	}
	cfg.Models = []types.ModelConfig{
		{
			Alias:    "mock-bound-viol",
			Family:   "openai",
			Provider: "mock",
			Model:    "gpt-mock",
			Pricing: &types.ModelPricing{
				InputPer1M:      1.0,
				OutputPer1M:     1.0,
				FixedPerCallUSD: 0.01,
			},
		},
	}

	rep, err := RunLiveIndependentIntelligenceBenchmark(context.Background(), indDir, "", cfg, 0.50)
	if err != nil {
		t.Fatalf("expected structured provider_billing_bound_violated report without error, got err=%v", err)
	}
	ma := rep.ModelAssisted
	if ma == nil || !ma.Executed {
		t.Fatalf("expected ModelAssisted Executed=true, got %+v", ma)
	}
	if !ma.BoundViolated {
		t.Fatalf("expected BoundViolated=true, got %+v", ma)
	}
	if strings.TrimSpace(ma.BoundViolationReason) == "" {
		t.Fatalf("expected non-empty BoundViolationReason, got %+v", ma)
	}
	if ma.StopReason != "provider_billing_bound_violated" {
		t.Fatalf("expected StopReason=provider_billing_bound_violated, got %q", ma.StopReason)
	}
	const wantActualUSD = 3.01
	if math.Abs(ma.TotalCostUSD-wantActualUSD) > 1e-6 {
		t.Fatalf("expected actual settled TotalCostUSD=%.6f, got %.6f (uncertain=%.6f)", wantActualUSD, ma.TotalCostUSD, ma.UncertainCostUSD)
	}
	if ma.UncertainCostUSD != 0 {
		t.Fatalf("expected UncertainCostUSD=0 after settled bound violation, got %.6f", ma.UncertainCostUSD)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected exactly 1 provider call (halting all subsequent projects after bound violation), got %d", calls.Load())
	}
	if len(ma.SkippedProjectIDs) != 2 {
		t.Fatalf("expected both projects marked skipped after bound violation on slice 1, got skipped=%v paired=%v", ma.SkippedProjectIDs, ma.PairedProjectIDs)
	}
}
