package eval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/types"
)

func sharedPhase7IndependentReport(t *testing.T) *IndependentIntelligenceReport {
	t.Helper()
	p5 := sharedPhase5Report(t)
	if p5 == nil || p5.Independent == nil {
		t.Fatalf("sharedPhase5Report returned nil Independent report")
	}
	return p5.Independent
}

func TestPhase7ExternalOSSSlicesCrossLanguageAndZeroDenominatorRule(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping heavy full-corpus benchmark/E2E in -short mode; covered by linux-full & ci-full")
	}
	report := sharedPhase7IndependentReport(t)
	if len(report.Projects) != 12 {
		t.Fatalf("expected 12 independent projects (5 synthetic + 5 external MIT/BSD OSS + 2 live internal Go), got %d", len(report.Projects))
	}

	extCount := 0
	for _, p := range report.Projects {
		if p.IsExternalOSSSlice {
			extCount++
		}
	}
	if extCount != 5 {
		t.Fatalf("expected 5 external OSS slices, got %d", extCount)
	}
	if report.StaticOnly == nil || report.StaticOnly.ProjectCount != 12 {
		t.Fatalf("expected StaticOnly summary with 12 projects, got %+v", report.StaticOnly)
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
	rep, err := RunLiveIndependentIntelligenceBenchmarkWithOptions(context.Background(), indDir, "", cfg, budgetCap, IndependentBenchmarkOptions{SkipWorkflowAccuracy: true, SkipCodingTaskQuality: true})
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
	if ma.RegressionPairedApplicable {
		t.Fatalf("expected ModelAssisted.RegressionPairedApplicable=false, got true")
	}
	if ma.RegressionPairedNote != RegressionPairedStaticOnlyNote {
		t.Fatalf("expected RegressionPairedNote=%q, got %q", RegressionPairedStaticOnlyNote, ma.RegressionPairedNote)
	}
	if ma.ModelPaired == nil || ma.ModelPaired.RegressionApplicable || ma.ModelPaired.RegressionDetectionRate != 0.0 {
		t.Fatalf("expected ModelPaired.RegressionApplicable=false and RegressionDetectionRate=0.0, got %+v", ma.ModelPaired)
	}
	if rep.HumanEvaluation == nil || rep.HumanEvaluation.Executed || rep.HumanEvaluation.Status != "not_conducted" {
		t.Fatalf("expected HumanEvaluation Executed=false Status=not_conducted on live report, got %+v", rep.HumanEvaluation)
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

	rep, err := RunLiveIndependentIntelligenceBenchmarkWithOptions(context.Background(), indDir, "", cfg, 5.0, IndependentBenchmarkOptions{SkipWorkflowAccuracy: true, SkipCodingTaskQuality: true})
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

	rep, err := RunLiveIndependentIntelligenceBenchmarkWithOptions(context.Background(), indDir, "", cfg, 1.0, IndependentBenchmarkOptions{SkipWorkflowAccuracy: true, SkipCodingTaskQuality: true})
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
	if ma.RegressionPairedApplicable || ma.RegressionPairedNote != RegressionPairedStaticOnlyNote {
		t.Fatalf("expected RegressionPairedApplicable=false with static-only disclosure note, got applicable=%t note=%q",
			ma.RegressionPairedApplicable, ma.RegressionPairedNote)
	}
	if ma.StaticPaired == nil || !ma.StaticPaired.RegressionApplicable {
		t.Fatalf("expected StaticPaired.RegressionApplicable=true on 01_go_invoice_service, got %+v", ma.StaticPaired)
	}
	if ma.ModelPaired == nil || ma.ModelPaired.RegressionApplicable || ma.ModelPaired.RegressionDetectionRate != 0.0 {
		t.Fatalf("expected ModelPaired.RegressionApplicable=false and RegressionDetectionRate=0.0, got %+v", ma.ModelPaired)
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

	rep, err := RunLiveIndependentIntelligenceBenchmarkWithOptions(context.Background(), indDir, "", cfg, 0.50, IndependentBenchmarkOptions{SkipWorkflowAccuracy: true, SkipCodingTaskQuality: true})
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

func TestPhase7DisjointCohortsApplicabilityAndDisclosures(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping heavy full-corpus benchmark/E2E in -short mode; covered by linux-full & ci-full")
	}
	report := sharedPhase7IndependentReport(t)

	if report.CuratedFixtures == nil || report.ExternalRepos == nil || report.LiveInternalRepos == nil {
		t.Fatalf("expected all 3 disjoint cohort summaries to be populated, got curated=%+v external=%+v live=%+v",
			report.CuratedFixtures, report.ExternalRepos, report.LiveInternalRepos)
	}

	// 1. Exact disjoint membership: 5 curated + 5 external OSS + 2 live internal Go == 12, zero overlap.
	if report.CuratedFixtures.ProjectCount != 5 || len(report.CuratedFixtures.ProjectIDs) != 5 {
		t.Fatalf("expected 5 CuratedFixtures projects, got count=%d ids=%v", report.CuratedFixtures.ProjectCount, report.CuratedFixtures.ProjectIDs)
	}
	if report.ExternalRepos.ProjectCount != 5 || len(report.ExternalRepos.ProjectIDs) != 5 {
		t.Fatalf("expected 5 ExternalRepos projects, got count=%d ids=%v", report.ExternalRepos.ProjectCount, report.ExternalRepos.ProjectIDs)
	}
	if report.LiveInternalRepos.ProjectCount != 2 || len(report.LiveInternalRepos.ProjectIDs) != 2 {
		t.Fatalf("expected 2 LiveInternalRepos projects, got count=%d ids=%v", report.LiveInternalRepos.ProjectCount, report.LiveInternalRepos.ProjectIDs)
	}
	if sumCount := report.CuratedFixtures.ProjectCount + report.ExternalRepos.ProjectCount + report.LiveInternalRepos.ProjectCount; sumCount != len(report.Projects) || sumCount != 12 {
		t.Fatalf("expected cohort counts to sum to 12 (len(Projects)=%d), got %d", len(report.Projects), sumCount)
	}

	byID := make(map[string]IndependentProjectResult, len(report.Projects))
	for _, p := range report.Projects {
		byID[p.ProjectID] = p
	}
	seenAcrossCohorts := make(map[string]string, len(report.Projects))
	checkCohort := func(name string, got *IndependentMetricSummary, wantIDs []string, predicate func(IndependentProjectResult) bool) {
		t.Helper()
		wantSet := make(map[string]bool, len(wantIDs))
		for _, id := range wantIDs {
			wantSet[id] = true
		}
		var cohortProjects []IndependentProjectResult
		for _, id := range got.ProjectIDs {
			if prev, dup := seenAcrossCohorts[id]; dup {
				t.Fatalf("cohort overlap detected: project %q appeared in both %s and %s", id, prev, name)
			}
			seenAcrossCohorts[id] = name
			if !wantSet[id] {
				t.Fatalf("cohort %s contained unexpected project %q (want set %v)", name, id, wantIDs)
			}
			p, ok := byID[id]
			if !ok {
				t.Fatalf("cohort %s referenced unknown project %q", name, id)
			}
			if !predicate(p) {
				t.Fatalf("cohort %s project %q violated partition predicate (external=%t live=%t)", name, id, p.IsExternalOSSSlice, p.IsLiveProductionCode)
			}
			cohortProjects = append(cohortProjects, p)
		}
		if len(cohortProjects) != len(wantIDs) {
			t.Fatalf("cohort %s matched %d projects, want %d", name, len(cohortProjects), len(wantIDs))
		}

		// Manual raw-count recomputation over this cohort's projects.
		var (
			reqTot, reqHit         int
			funcTot, funcHit       int
			impTot, impHit         int
			archTot, archHit       int
			archEmit, archValid    int
			blastTot, blastHit     int
			blastEmit              int
			recTot, recUse, recAcc int
			fpCount, fnCount       int
			ctrlTot, ctrlFlag      int
			evTot, evVerified      int
			regTot, regDet         int
			costSum                float64
			latencySum             int64
		)
		for _, p := range cohortProjects {
			reqTot += p.RequirementOmissionsTotal
			reqHit += p.RequirementOmissionsMatched
			funcTot += p.FunctionalGapsTotal
			funcHit += p.FunctionalGapsMatched
			impTot += p.ImplicitGapsTotal
			impHit += p.ImplicitGapsMatched
			archTot += p.ArchitectureInsightsTotal
			archHit += p.ArchitectureInsightsMatched
			archEmit += p.ArchitectureInsightsEmitted
			archValid += p.ArchitectureInsightsValid
			blastTot += p.BlastRadiusTotal
			blastHit += p.BlastRadiusMatched
			blastEmit += p.BlastRadiusEmitted
			recTot += p.EmittedRecommendations
			recUse += p.UsefulRecommendations
			recAcc += p.AcceptedRecommendations
			fpCount += p.FindingLevelFPCount
			fnCount += p.FindingLevelFNCount
			ctrlTot += p.ControlFilesTotal
			ctrlFlag += p.ControlFilesFlagged
			evTot += p.EvidenceRefsTotal
			evVerified += p.EvidenceRefsVerified
			regTot += p.RegressionsTotal
			regDet += p.RegressionsDetected
			costSum += p.CostUSD
			latencySum += p.LatencyMs
		}

		assertRatio := func(metric string, actual float64, num, denom int) {
			t.Helper()
			want := 0.0
			if denom > 0 {
				want = float64(num) / float64(denom)
			}
			if math.Abs(actual-want) > 1e-9 {
				t.Fatalf("cohort %s %s = %.6f, want %.6f (%d/%d)", name, metric, actual, want, num, denom)
			}
		}

		if got.OmissionApplicable != (reqTot > 0) {
			t.Fatalf("cohort %s OmissionApplicable = %t, want %t (denom=%d)", name, got.OmissionApplicable, reqTot > 0, reqTot)
		}
		if got.FunctionalApplicable != (funcTot > 0) {
			t.Fatalf("cohort %s FunctionalApplicable = %t, want %t (denom=%d)", name, got.FunctionalApplicable, funcTot > 0, funcTot)
		}
		if got.ImplicitGapApplicable != (impTot > 0) {
			t.Fatalf("cohort %s ImplicitGapApplicable = %t, want %t (denom=%d)", name, got.ImplicitGapApplicable, impTot > 0, impTot)
		}
		if got.ArchPrecisionApplicable != (archEmit > 0) {
			t.Fatalf("cohort %s ArchPrecisionApplicable = %t, want %t (denom=%d)", name, got.ArchPrecisionApplicable, archEmit > 0, archEmit)
		}
		if got.BlastRadiusPrecisionApplicable != (blastEmit > 0) {
			t.Fatalf("cohort %s BlastRadiusPrecisionApplicable = %t, want %t (denom=%d)", name, got.BlastRadiusPrecisionApplicable, blastEmit > 0, blastEmit)
		}
		if got.RegressionApplicable != (regTot > 0) {
			t.Fatalf("cohort %s RegressionApplicable = %t, want %t (denom=%d)", name, got.RegressionApplicable, regTot > 0, regTot)
		}
		if got.CostPerUsefulApplicable != (recUse > 0) {
			t.Fatalf("cohort %s CostPerUsefulApplicable = %t, want %t (denom=%d)", name, got.CostPerUsefulApplicable, recUse > 0, recUse)
		}

		assertRatio("RequirementOmissionRecall", got.RequirementOmissionRecall, reqHit, reqTot)
		assertRatio("FunctionalCompletenessRecall", got.FunctionalCompletenessRecall, funcHit, funcTot)
		assertRatio("ImplicitGapRecall", got.ImplicitGapRecall, impHit, impTot)
		assertRatio("ArchitectureInsightQuality", got.ArchitectureInsightQuality, archHit, archTot)
		assertRatio("ArchitectureInsightPrecision", got.ArchitectureInsightPrecision, archValid, archEmit)
		assertRatio("BlastRadiusRecall", got.BlastRadiusRecall, blastHit, blastTot)
		assertRatio("BlastRadiusPrecision", got.BlastRadiusPrecision, blastHit, blastEmit)
		assertRatio("UsefulRecommendationPrecision", got.UsefulRecommendationPrecision, recUse, recTot)
		assertRatio("FalsePositiveRate", got.FalsePositiveRate, ctrlFlag, ctrlTot)
		assertRatio("EvidenceAccuracy", got.EvidenceAccuracy, evVerified, evTot)
		assertRatio("RecommendationAcceptanceRate", got.RecommendationAcceptanceRate, recAcc, recTot)
		assertRatio("RegressionDetectionRate", got.RegressionDetectionRate, regDet, regTot)
		assertRatio("CostPerUsefulRecommendation", got.CostPerUsefulRecommendation, int(math.Round(costSum*1e6)), recUse*1000000)
		if got.FindingLevelFPCount != fpCount || got.FindingLevelFNCount != fnCount {
			t.Fatalf("cohort %s FP/FN = %d/%d, want %d/%d", name, got.FindingLevelFPCount, got.FindingLevelFNCount, fpCount, fnCount)
		}
		if math.Abs(got.TotalCostUSD-costSum) > 1e-9 {
			t.Fatalf("cohort %s TotalCostUSD = %.6f, want %.6f", name, got.TotalCostUSD, costSum)
		}
		if got.TotalLatencyMs != latencySum {
			t.Fatalf("cohort %s TotalLatencyMs = %d, want %d", name, got.TotalLatencyMs, latencySum)
		}
	}

	checkCohort("CuratedFixtures", report.CuratedFixtures, []string{
		"01_go_invoice_service",
		"02_ts_taskflow_api",
		"03_py_pipeline_worker",
		"04_go_multi_module_order_platform",
		"05_polyglot_workspace_analytics",
	}, func(p IndependentProjectResult) bool {
		return !p.IsExternalOSSSlice && !p.IsLiveProductionCode
	})
	checkCohort("ExternalRepos", report.ExternalRepos, []string{
		"08_ext_go_chi",
		"09_ext_ts_hono",
		"10_ext_py_starlette",
		"11_ext_go_asynq",
		"12_ext_py_httpx",
	}, func(p IndependentProjectResult) bool {
		return p.IsExternalOSSSlice
	})
	checkCohort("LiveInternalRepos", report.LiveInternalRepos, []string{
		"06_live_crossverify_core_packages",
		"07_live_crossverify_intel_collab_packages",
	}, func(p IndependentProjectResult) bool {
		return p.IsLiveProductionCode && !p.IsExternalOSSSlice
	})
	if len(seenAcrossCohorts) != len(report.Projects) {
		t.Fatalf("union of 3 cohorts covered %d projects, want %d", len(seenAcrossCohorts), len(report.Projects))
	}

	// Explicit zero-denominator verification on real cohorts (never vacuous 1.0!).
	if report.LiveInternalRepos.OmissionApplicable || report.LiveInternalRepos.RequirementOmissionRecall != 0.0 {
		t.Fatalf("expected LiveInternalRepos OmissionApplicable=false and Recall=0.0 (zero omission targets), got %+v", report.LiveInternalRepos)
	}
	if report.LiveInternalRepos.FunctionalApplicable || report.LiveInternalRepos.FunctionalCompletenessRecall != 0.0 {
		t.Fatalf("expected LiveInternalRepos FunctionalApplicable=false and Recall=0.0 (zero functional_gap targets), got %+v", report.LiveInternalRepos)
	}
	if report.LiveInternalRepos.ImplicitGapApplicable || report.LiveInternalRepos.ImplicitGapRecall != 0.0 {
		t.Fatalf("expected LiveInternalRepos ImplicitGapApplicable=false and ImplicitGapRecall=0.0, got %+v", report.LiveInternalRepos)
	}
	if !report.ExternalRepos.FunctionalApplicable || !report.ExternalRepos.ImplicitGapApplicable {
		t.Fatalf("expected ExternalRepos FunctionalApplicable=true and ImplicitGapApplicable=true with 11_ext_go_asynq and 12_ext_py_httpx, got %+v", report.ExternalRepos)
	}
	if !report.CuratedFixtures.OmissionApplicable || !report.CuratedFixtures.ArchPrecisionApplicable || !report.CuratedFixtures.RegressionApplicable {
		t.Fatalf("expected CuratedFixtures applicability flags all true, got %+v", report.CuratedFixtures)
	}
	if !report.ExternalRepos.OmissionApplicable || !report.ExternalRepos.ArchPrecisionApplicable || !report.ExternalRepos.RegressionApplicable {
		t.Fatalf("expected ExternalRepos omission/arch_prec/regression applicability flags true, got %+v", report.ExternalRepos)
	}

	// 2. Explicit paired-vs-static-only regression label on offline ModelAssisted report.
	if report.ModelAssisted == nil || report.ModelAssisted.Executed {
		t.Fatalf("expected offline ModelAssisted Executed=false, got %+v", report.ModelAssisted)
	}
	if report.ModelAssisted.RegressionPairedApplicable {
		t.Fatalf("expected ModelAssisted.RegressionPairedApplicable=false, got true")
	}
	if report.ModelAssisted.RegressionPairedNote != RegressionPairedStaticOnlyNote {
		t.Fatalf("expected ModelAssisted.RegressionPairedNote=%q, got %q", RegressionPairedStaticOnlyNote, report.ModelAssisted.RegressionPairedNote)
	}

	// 3. 5th disclosure: explicit HumanEvaluationReport.
	if report.HumanEvaluation == nil {
		t.Fatalf("expected non-nil HumanEvaluation report")
	}
	if report.HumanEvaluation.Executed || report.HumanEvaluation.Status != "not_conducted" {
		t.Fatalf("expected HumanEvaluation Executed=false Status=not_conducted, got %+v", report.HumanEvaluation)
	}
	wantRubric := []string{
		"requirement_omission_relevance",
		"business_workflow_accuracy",
		"architecture_tradeoff_quality",
		"recommendation_actionability",
		"false_positive_burden",
	}
	if len(report.HumanEvaluation.RubricDimensions) != len(wantRubric) {
		t.Fatalf("expected %d rubric dimensions, got %v", len(wantRubric), report.HumanEvaluation.RubricDimensions)
	}
	for i, dim := range wantRubric {
		if report.HumanEvaluation.RubricDimensions[i] != dim {
			t.Fatalf("rubric[%d] = %q, want %q", i, report.HumanEvaluation.RubricDimensions[i], dim)
		}
	}
	lowerDisc := strings.ToLower(report.HumanEvaluation.Disclaimer)
	if !strings.Contains(lowerDisc, "human") || !strings.Contains(lowerDisc, "do not establish") {
		t.Fatalf("expected honest HumanEvaluation disclaimer, got %q", report.HumanEvaluation.Disclaimer)
	}

	// 4. Synthetic zero-denominator check for ArchPrecisionApplicable=false, RegressionApplicable=false, and empty cohorts.
	zeroRep := &IndependentIntelligenceReport{
		Projects: []IndependentProjectResult{
			{
				ProjectID:                   "synth_zero_denoms",
				RequirementOmissionsTotal:   0,
				FunctionalGapsTotal:         0,
				ArchitectureInsightsEmitted: 0,
				RegressionsTotal:            0,
			},
		},
	}
	aggregateIndependentReport(zeroRep)
	if zeroRep.CuratedFixtures.OmissionApplicable || zeroRep.CuratedFixtures.ArchPrecisionApplicable || zeroRep.CuratedFixtures.RegressionApplicable {
		t.Fatalf("expected all zero-denominator applicability flags false, got %+v", zeroRep.CuratedFixtures)
	}
	if zeroRep.CuratedFixtures.RequirementOmissionRecall != 0.0 ||
		zeroRep.CuratedFixtures.ArchitectureInsightPrecision != 0.0 ||
		zeroRep.CuratedFixtures.RegressionDetectionRate != 0.0 {
		t.Fatalf("zero denominators must never yield vacuous 1.0 ratios, got %+v", zeroRep.CuratedFixtures)
	}
	if zeroRep.ExternalRepos.ProjectCount != 0 || zeroRep.LiveInternalRepos.ProjectCount != 0 {
		t.Fatalf("expected empty ExternalRepos and LiveInternalRepos cohorts, got ext=%+v live=%+v", zeroRep.ExternalRepos, zeroRep.LiveInternalRepos)
	}
	if zeroRep.ExternalRepos.RequirementOmissionRecall != 0.0 || zeroRep.ExternalRepos.RegressionDetectionRate != 0.0 {
		t.Fatalf("empty cohort must emit 0.0 (never vacuous 1.0), got %+v", zeroRep.ExternalRepos)
	}

	// 5. JSON serialization explicitly emits all new fields including regression_paired_applicable: false
	// and false cohort applicability booleans when denominators are zero (F-002).
	rawJSON, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("json.Marshal(report): %v", err)
	}
	jsonText := string(rawJSON)
	for _, wantKey := range []string{
		`"curated_fixtures":`,
		`"external_repos":`,
		`"live_internal_repos":`,
		`"human_evaluation":`,
		`"regression_paired_applicable":false`,
		`"status":"not_conducted"`,
	} {
		if !strings.Contains(jsonText, wantKey) {
			t.Fatalf("expected report JSON to contain %s", wantKey)
		}
	}

	assertRawCohortBool := func(doc map[string]any, cohortKey, fieldKey string, want bool) {
		t.Helper()
		cohortRaw, ok := doc[cohortKey]
		if !ok {
			t.Fatalf("expected JSON top-level key %q", cohortKey)
		}
		cohortMap, ok := cohortRaw.(map[string]any)
		if !ok {
			t.Fatalf("expected %q to unmarshal as JSON object, got %T", cohortKey, cohortRaw)
		}
		val, exists := cohortMap[fieldKey]
		if !exists {
			t.Fatalf("expected cohort %q JSON to explicitly contain key %q (even when false)", cohortKey, fieldKey)
		}
		gotBool, ok := val.(bool)
		if !ok {
			t.Fatalf("expected cohort %q.%s to be JSON bool, got %T (%v)", cohortKey, fieldKey, val, val)
		}
		if gotBool != want {
			t.Fatalf("expected cohort %q.%s = %t in raw JSON, got %t", cohortKey, fieldKey, want, gotBool)
		}
	}

	var decodedReport map[string]any
	if err := json.Unmarshal(rawJSON, &decodedReport); err != nil {
		t.Fatalf("json.Unmarshal(rawJSON): %v", err)
	}
	assertRawCohortBool(decodedReport, "external_repos", "functional_applicable", true)
	assertRawCohortBool(decodedReport, "external_repos", "implicit_gap_applicable", true)
	assertRawCohortBool(decodedReport, "external_repos", "omission_applicable", true)
	assertRawCohortBool(decodedReport, "external_repos", "arch_precision_applicable", true)
	assertRawCohortBool(decodedReport, "external_repos", "blast_radius_precision_applicable", true)
	assertRawCohortBool(decodedReport, "external_repos", "regression_applicable", true)
	assertRawCohortBool(decodedReport, "live_internal_repos", "omission_applicable", false)
	assertRawCohortBool(decodedReport, "live_internal_repos", "functional_applicable", false)
	assertRawCohortBool(decodedReport, "live_internal_repos", "implicit_gap_applicable", false)
	assertRawCohortBool(decodedReport, "curated_fixtures", "omission_applicable", true)
	assertRawCohortBool(decodedReport, "curated_fixtures", "arch_precision_applicable", true)
	assertRawCohortBool(decodedReport, "curated_fixtures", "regression_applicable", true)

	zeroRawJSON, err := json.Marshal(zeroRep)
	if err != nil {
		t.Fatalf("json.Marshal(zeroRep): %v", err)
	}
	var decodedZero map[string]any
	if err := json.Unmarshal(zeroRawJSON, &decodedZero); err != nil {
		t.Fatalf("json.Unmarshal(zeroRawJSON): %v", err)
	}
	for _, cohortKey := range []string{"curated_fixtures", "external_repos", "live_internal_repos"} {
		for _, fieldKey := range []string{
			"omission_applicable",
			"functional_applicable",
			"implicit_gap_applicable",
			"arch_precision_applicable",
			"blast_radius_precision_applicable",
			"regression_applicable",
			"cost_per_useful_applicable",
		} {
			assertRawCohortBool(decodedZero, cohortKey, fieldKey, false)
		}
	}
}

func TestPhase7LiveBenchmarkRequestCapDenialContinuesUnderSuiteBudgetF005(t *testing.T) {
	tmpRoot := t.TempDir()
	indDir := filepath.Join(tmpRoot, "ind")
	orcDir := filepath.Join(tmpRoot, "ind_oracles")
	if err := os.MkdirAll(orcDir, 0o755); err != nil {
		t.Fatalf("mkdir orcDir: %v", err)
	}

	// Project 1: larger workspace (30 Go packages + 25 documented requirements) whose discovery
	// wire prompt upper bound exceeds the per-request ProjectReasoningBudgetUSD ($0.075), while
	// fitting comfortably inside the suite budget ($1.00).
	p1ID := "p1_large_request"
	p1Root := filepath.Join(indDir, p1ID)
	if err := os.MkdirAll(p1Root, 0o755); err != nil {
		t.Fatalf("mkdir p1: %v", err)
	}
	if err := os.WriteFile(filepath.Join(p1Root, "go.mod"), []byte("module example.com/"+p1ID+"\n\ngo 1.22\n"), 0o600); err != nil {
		t.Fatalf("write p1 go.mod: %v", err)
	}
	var readme strings.Builder
	readme.WriteString("# Large Service Specification\n\n## Requirements\n")
	for i := 1; i <= 25; i++ {
		readme.WriteString(fmt.Sprintf("- Requirement %02d: Service module mod%02d MUST validate tenant authorization, idempotency keys, and bounded retry deadlines before persisting audit records.\n", i, i))
	}
	if err := os.WriteFile(filepath.Join(p1Root, "README.md"), []byte(readme.String()), 0o600); err != nil {
		t.Fatalf("write p1 README.md: %v", err)
	}
	for i := 1; i <= 30; i++ {
		modDir := filepath.Join(p1Root, "pkg", fmt.Sprintf("module_%02d_service_component", i))
		if err := os.MkdirAll(modDir, 0o755); err != nil {
			t.Fatalf("mkdir mod %d: %v", i, err)
		}
		src := fmt.Sprintf("package module%02d\n\nfunc Execute%02d(id string) error { return nil }\n", i, i)
		if err := os.WriteFile(filepath.Join(modDir, fmt.Sprintf("handler_%02d.go", i)), []byte(src), 0o600); err != nil {
			t.Fatalf("write handler_%02d.go: %v", i, err)
		}
	}

	// Project 2: minimal single-file Go project whose worst-case bound fits BOTH the per-request cap
	// ($0.075) and the remaining suite budget ($1.00).
	p2ID := "p2_small_request"
	p2PkgDir := filepath.Join(indDir, p2ID, "pkg")
	if err := os.MkdirAll(p2PkgDir, 0o755); err != nil {
		t.Fatalf("mkdir p2: %v", err)
	}
	if err := os.WriteFile(filepath.Join(indDir, p2ID, "go.mod"), []byte("module example.com/"+p2ID+"\n\ngo 1.22\n"), 0o600); err != nil {
		t.Fatalf("write p2 go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(p2PkgDir, "svc.go"), []byte("package pkg\n\nfunc Run(x int) error { return nil }\n"), 0o600); err != nil {
		t.Fatalf("write p2 svc.go: %v", err)
	}

	for _, id := range []string{p1ID, p2ID} {
		m := IndependentProjectManifest{
			ProjectID:   id,
			Language:    "go",
			Description: "F-005 request-cap vs suite-budget test slice " + id,
			Targets: []IndependentTargetSpec{
				{
					ID:                  "GAP-" + id,
					Kind:                "functional_gap",
					File:                "pkg/svc.go",
					AllowedPerspectives: []string{"reliability", "functional_completeness"},
					Keywords:            []string{"timeout", "validation"},
				},
			},
		}
		if id == p1ID {
			m.Targets[0].File = "pkg/module_01_service_component/handler_01.go"
		}
		b, _ := json.MarshalIndent(m, "", "  ")
		if err := os.WriteFile(filepath.Join(orcDir, id+".json"), b, 0o600); err != nil {
			t.Fatalf("write oracle %s: %v", id, err)
		}
	}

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
			"id": "chatcmpl-f005",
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
				"completion_tokens": 200,
				"total_tokens":      1000,
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.Defaults.ProjectReasoningBudgetUSD = 0.10
	cfg.Providers = map[string]config.ProviderConfig{
		"mock": {
			Type:    config.ProviderTypeOpenAICompat,
			BaseURL: srv.URL,
			APIKey:  "sk-mock-f005",
		},
	}
	cfg.Models = []types.ModelConfig{
		{
			Alias:    "mock-f005",
			Family:   "openai",
			Provider: "mock",
			Model:    "gpt-mock",
			Pricing: &types.ModelPricing{
				InputPer1M:      10.0, // $0.01 per 1,000 wire bytes so p1 (~$0.19) > $0.10 and p2 (~$0.06) < $0.10
				OutputPer1M:     0.5,
				FixedPerCallUSD: 0.01,
			},
		},
	}

	suiteBudgetCap := 1.00
	rep, err := RunLiveIndependentIntelligenceBenchmarkWithOptions(context.Background(), indDir, "", cfg, suiteBudgetCap, IndependentBenchmarkOptions{SkipWorkflowAccuracy: true, SkipCodingTaskQuality: true})
	if err != nil {
		t.Fatalf("expected live benchmark to continue past per-request denial on p1 and succeed on p2, got err=%v", err)
	}
	ma := rep.ModelAssisted
	if ma == nil || !ma.Executed {
		t.Fatalf("expected ModelAssisted Executed=true, got %+v", ma)
	}
	if ma.StopReason != "completed" {
		t.Fatalf("expected StopReason=completed (NOT suite_budget_exhausted), got %q (skipped=%v degraded=%v warnings=%v)",
			ma.StopReason, ma.SkippedProjectIDs, ma.DegradedProjectIDs, ma.Warnings)
	}
	if ma.BoundViolated || ma.BoundViolationReason == "suite_budget_exhausted" || ma.BoundViolationReason != "" {
		t.Fatalf("unexpected BoundViolated=%t BoundViolationReason=%q", ma.BoundViolated, ma.BoundViolationReason)
	}
	if len(ma.SkippedProjectIDs) != 0 {
		t.Fatalf("expected zero SkippedProjectIDs (suite budget had ample headroom), got %v", ma.SkippedProjectIDs)
	}
	if len(ma.DegradedProjectIDs) != 1 || ma.DegradedProjectIDs[0] != p1ID {
		t.Fatalf("expected [%s] in DegradedProjectIDs, got %v", p1ID, ma.DegradedProjectIDs)
	}
	diag := ma.ProjectDiagnostics[p1ID]
	if !strings.Contains(diag, "per-request project_reasoning_budget_usd exceeded") || strings.Contains(diag, "suite_budget_exhausted") {
		t.Fatalf("expected actionable request-cap diagnostic for %s without suite_budget_exhausted, got %q", p1ID, diag)
	}
	if len(ma.Warnings) == 0 || !strings.Contains(strings.Join(ma.Warnings, "\n"), p1ID) {
		t.Fatalf("expected per-project warning recorded for %s, got %v", p1ID, ma.Warnings)
	}
	if len(ma.PairedProjectIDs) != 1 || ma.PairedProjectIDs[0] != p2ID {
		t.Fatalf("expected [%s] paired after p1 request-cap denial, got paired=%v", p2ID, ma.PairedProjectIDs)
	}
	if ma.DeltaSummary == nil || ma.DeltaSummary.PairedProjectCount != 1 {
		t.Fatalf("expected DeltaSummary over 1 paired project (%s), got %+v", p2ID, ma.DeltaSummary)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected exactly 1 HTTP call (0 for p1 pre-send block, 1 for p2), got %d", calls.Load())
	}
	if ma.TotalCostUSD <= 0 || ma.TotalCostUSD > suiteBudgetCap {
		t.Fatalf("expected positive TotalCostUSD <= %.2f from p2 execution, got %.6f", suiteBudgetCap, ma.TotalCostUSD)
	}
}

func TestPhase7LiveBenchmarkAllRequestCapDeniedFailsClosedWithDiagnosticF005(t *testing.T) {
	tmpRoot := t.TempDir()
	indDir := filepath.Join(tmpRoot, "ind")
	orcDir := filepath.Join(tmpRoot, "ind_oracles")
	if err := os.MkdirAll(orcDir, 0o755); err != nil {
		t.Fatalf("mkdir orcDir: %v", err)
	}
	for _, id := range []string{"p1_req_cap", "p2_req_cap"} {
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
			Description: "All request-cap denied slice " + id,
		}
		b, _ := json.MarshalIndent(m, "", "  ")
		if err := os.WriteFile(filepath.Join(orcDir, id+".json"), b, 0o600); err != nil {
			t.Fatalf("write oracle %s: %v", id, err)
		}
	}

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "unexpected HTTP send", http.StatusInternalServerError)
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.Defaults.ProjectReasoningBudgetUSD = 0.005
	cfg.Providers = map[string]config.ProviderConfig{
		"mock": {
			Type:    config.ProviderTypeOpenAICompat,
			BaseURL: srv.URL,
			APIKey:  "sk-mock-all-req-cap",
		},
	}
	cfg.Models = []types.ModelConfig{
		{
			Alias:    "mock-req-cap",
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

	rep, err := RunLiveIndependentIntelligenceBenchmarkWithOptions(context.Background(), indDir, "", cfg, 5.00, IndependentBenchmarkOptions{SkipWorkflowAccuracy: true, SkipCodingTaskQuality: true})
	if err == nil {
		t.Fatalf("expected fail-closed error when every project is denied by per-request cap, got nil (report=%+v)", rep)
	}
	if rep != nil {
		t.Fatalf("expected nil report on fail-closed benchmark, got %+v", rep)
	}
	if calls.Load() != 0 {
		t.Fatalf("expected 0 outbound HTTP calls when per-request cap denies pre-send, got %d", calls.Load())
	}
	if !errors.Is(err, engine.ErrCostBudgetExceeded) {
		t.Fatalf("expected wrapped engine.ErrCostBudgetExceeded, got: %v", err)
	}
	if gotScope := engine.CostBudgetScope(err); gotScope != engine.BudgetScopeRequest {
		t.Fatalf("expected request budget scope %q, got %q (err=%v)", engine.BudgetScopeRequest, gotScope, err)
	}
	if !strings.Contains(err.Error(), "zero projects completed model reasoning") {
		t.Fatalf("expected zero-projects fail-closed context, got: %v", err)
	}
	if !strings.Contains(err.Error(), "per-request project_reasoning_budget_usd exceeded") {
		t.Fatalf("expected actionable request-cap diagnostic, got: %v", err)
	}
	if strings.Contains(err.Error(), "suite_budget_exhausted") {
		t.Fatalf("must NOT falsely claim suite_budget_exhausted when suite spent $0, got: %v", err)
	}
}

func TestPhase7LiveBenchmarkOversizedFirstProjectContinuesToAffordableSecondF002(t *testing.T) {
	tmpRoot := t.TempDir()
	indDir := filepath.Join(tmpRoot, "ind")
	orcDir := filepath.Join(tmpRoot, "ind_oracles")
	if err := os.MkdirAll(orcDir, 0o755); err != nil {
		t.Fatalf("mkdir orcDir: %v", err)
	}

	// Project 1: large workspace whose discovery wire prompt upper bound (~$0.34+) exceeds BOTH
	// the $0.10 per-request ProjectReasoningBudgetUSD AND the $0.20 suite budget.
	p1ID := "p1_oversized_both_caps"
	p1Root := filepath.Join(indDir, p1ID)
	if err := os.MkdirAll(p1Root, 0o755); err != nil {
		t.Fatalf("mkdir p1: %v", err)
	}
	if err := os.WriteFile(filepath.Join(p1Root, "go.mod"), []byte("module example.com/"+p1ID+"\n\ngo 1.22\n"), 0o600); err != nil {
		t.Fatalf("write p1 go.mod: %v", err)
	}
	var readme strings.Builder
	readme.WriteString("# Oversized Service Specification\n\n## Requirements\n")
	for i := 1; i <= 60; i++ {
		readme.WriteString(fmt.Sprintf("- Requirement %02d: Service module mod%02d MUST validate tenant authorization, idempotency keys, dead-letter isolation, and bounded retry deadlines before persisting records.\n", i, i))
	}
	if err := os.WriteFile(filepath.Join(p1Root, "README.md"), []byte(readme.String()), 0o600); err != nil {
		t.Fatalf("write p1 README.md: %v", err)
	}
	for i := 1; i <= 60; i++ {
		modDir := filepath.Join(p1Root, "pkg", fmt.Sprintf("module_%02d_service_component_with_long_name", i))
		if err := os.MkdirAll(modDir, 0o755); err != nil {
			t.Fatalf("mkdir mod %d: %v", i, err)
		}
		srcA := fmt.Sprintf("package module%02d\n\nfunc Execute%02d(id string) error { return nil }\n", i, i)
		srcB := fmt.Sprintf("package module%02d\n\nfunc Validate%02d(id string) error { return nil }\n", i, i)
		if err := os.WriteFile(filepath.Join(modDir, fmt.Sprintf("handler_%02d.go", i)), []byte(srcA), 0o600); err != nil {
			t.Fatalf("write handler_%02d.go: %v", i, err)
		}
		if err := os.WriteFile(filepath.Join(modDir, fmt.Sprintf("validator_%02d.go", i)), []byte(srcB), 0o600); err != nil {
			t.Fatalf("write validator_%02d.go: %v", i, err)
		}
	}

	// Project 2: minimal single-file Go project whose worst-case bound (~$0.046) fits BOTH
	// the $0.10 per-request cap and the $0.20 suite budget.
	p2ID := "p2_affordable_both_caps"
	p2PkgDir := filepath.Join(indDir, p2ID, "pkg")
	if err := os.MkdirAll(p2PkgDir, 0o755); err != nil {
		t.Fatalf("mkdir p2: %v", err)
	}
	if err := os.WriteFile(filepath.Join(indDir, p2ID, "go.mod"), []byte("module example.com/"+p2ID+"\n\ngo 1.22\n"), 0o600); err != nil {
		t.Fatalf("write p2 go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(p2PkgDir, "svc.go"), []byte("package pkg\n\nfunc Run(x int) error { return nil }\n"), 0o600); err != nil {
		t.Fatalf("write p2 svc.go: %v", err)
	}

	for _, id := range []string{p1ID, p2ID} {
		targetFile := "pkg/svc.go"
		if id == p1ID {
			targetFile = "pkg/module_01_service_component_with_long_name/handler_01.go"
		}
		m := IndependentProjectManifest{
			ProjectID:   id,
			Language:    "go",
			Description: "F-002 oversized first project vs affordable second project slice " + id,
			Targets: []IndependentTargetSpec{
				{
					ID:                  "GAP-" + id,
					Kind:                "functional_gap",
					File:                targetFile,
					AllowedPerspectives: []string{"reliability", "functional_completeness"},
					Keywords:            []string{"timeout", "validation"},
				},
			},
		}
		b, _ := json.MarshalIndent(m, "", "  ")
		if err := os.WriteFile(filepath.Join(orcDir, id+".json"), b, 0o600); err != nil {
			t.Fatalf("write oracle %s: %v", id, err)
		}
	}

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
			"id": "chatcmpl-f002",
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
				"completion_tokens": 200,
				"total_tokens":      1000,
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.Defaults.ProjectReasoningBudgetUSD = 0.10
	cfg.Providers = map[string]config.ProviderConfig{
		"mock": {
			Type:    config.ProviderTypeOpenAICompat,
			BaseURL: srv.URL,
			APIKey:  "sk-mock-f002",
		},
	}
	cfg.Models = []types.ModelConfig{
		{
			Alias:    "mock-f002",
			Family:   "openai",
			Provider: "mock",
			Model:    "gpt-mock",
			Pricing: &types.ModelPricing{
				InputPer1M:      8.0, // p1 (~$0.34+) exceeds BOTH $0.10 request cap AND $0.20 suite budget; p2 (~$0.046) fits BOTH
				OutputPer1M:     0.5,
				FixedPerCallUSD: 0.005,
			},
		},
	}

	suiteBudgetCap := 0.20
	rep, err := RunLiveIndependentIntelligenceBenchmarkWithOptions(context.Background(), indDir, "", cfg, suiteBudgetCap, IndependentBenchmarkOptions{SkipWorkflowAccuracy: true, SkipCodingTaskQuality: true})
	if err != nil {
		t.Fatalf("expected live benchmark to deny oversized p1 via request cap and continue to affordable p2, got err=%v", err)
	}
	ma := rep.ModelAssisted
	if ma == nil || !ma.Executed {
		t.Fatalf("expected ModelAssisted Executed=true, got %+v", ma)
	}
	if ma.StopReason != "completed" {
		t.Fatalf("expected StopReason=completed (NOT suite_budget_exhausted), got %q (skipped=%v degraded=%v warnings=%v)",
			ma.StopReason, ma.SkippedProjectIDs, ma.DegradedProjectIDs, ma.Warnings)
	}
	if ma.BoundViolated || ma.BoundViolationReason != "" {
		t.Fatalf("unexpected BoundViolated=%t BoundViolationReason=%q", ma.BoundViolated, ma.BoundViolationReason)
	}
	if len(ma.SkippedProjectIDs) != 0 {
		t.Fatalf("expected zero SkippedProjectIDs, got %v", ma.SkippedProjectIDs)
	}
	if len(ma.DegradedProjectIDs) != 1 || ma.DegradedProjectIDs[0] != p1ID {
		t.Fatalf("expected [%s] in DegradedProjectIDs, got %v", p1ID, ma.DegradedProjectIDs)
	}
	diag := ma.ProjectDiagnostics[p1ID]
	t.Logf("p1 request-cap diagnostic: %s", diag)
	if !strings.Contains(diag, "per-request project_reasoning_budget_usd exceeded") || strings.Contains(diag, "suite_budget_exhausted") {
		t.Fatalf("expected actionable request-cap diagnostic for %s without suite_budget_exhausted, got %q", p1ID, diag)
	}
	if _, after, ok := strings.Cut(diag, "projected "); ok {
		var projectedUSD float64
		if n, serr := fmt.Sscanf(after, "%f USD", &projectedUSD); serr != nil || n != 1 {
			t.Fatalf("failed to parse projected USD from diagnostic %q: n=%d err=%v", diag, n, serr)
		}
		if projectedUSD < 0.30 {
			t.Fatalf("test setup invariant violated: expected p1 projected upper bound >= $0.30 (exceeding both $0.10 request cap and $%.2f suite budget), got $%.6f", suiteBudgetCap, projectedUSD)
		}
	} else {
		t.Fatalf("expected projected upper bound in request-cap diagnostic, got %q", diag)
	}
	if len(ma.Warnings) == 0 || !strings.Contains(strings.Join(ma.Warnings, "\n"), p1ID) {
		t.Fatalf("expected per-project warning recorded for %s, got %v", p1ID, ma.Warnings)
	}
	if len(ma.PairedProjectIDs) != 1 || ma.PairedProjectIDs[0] != p2ID {
		t.Fatalf("expected [%s] paired after p1 request-cap denial, got paired=%v", p2ID, ma.PairedProjectIDs)
	}
	if ma.DeltaSummary == nil || ma.DeltaSummary.PairedProjectCount != 1 {
		t.Fatalf("expected DeltaSummary over 1 paired project (%s), got %+v", p2ID, ma.DeltaSummary)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected exactly 1 HTTP call (0 for oversized p1, 1 for affordable p2), got %d", calls.Load())
	}
	if ma.TotalCostUSD <= 0 || ma.TotalCostUSD > suiteBudgetCap {
		t.Fatalf("expected positive TotalCostUSD <= %.2f from p2 execution, got %.6f", suiteBudgetCap, ma.TotalCostUSD)
	}
}

func TestPhase7DuplicateProjectIDAcrossCohortsRejectedF001(t *testing.T) {
	writeFile := func(t *testing.T, p, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", p, err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	makeLiveCfg := func(t *testing.T, calls *atomic.Int32) (*config.Config, func()) {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			http.Error(w, "unexpected outbound provider call on duplicate manifest IDs", http.StatusInternalServerError)
		}))
		cfg := config.DefaultConfig()
		cfg.Providers = map[string]config.ProviderConfig{
			"mock": {
				Type:    config.ProviderTypeOpenAICompat,
				BaseURL: srv.URL,
				APIKey:  "sk-mock-dup-id",
			},
		}
		cfg.Models = []types.ModelConfig{
			{
				Alias:    "mock-dup",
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
		return cfg, srv.Close
	}

	t.Run("curated_fixture_and_external_oss_slice_collision", func(t *testing.T) {
		tmpRoot := t.TempDir()
		indDir := filepath.Join(tmpRoot, "ind")
		orcDir := filepath.Join(tmpRoot, "ind_oracles")

		writeFile(t, filepath.Join(indDir, "01_curated_alpha", "go.mod"), "module example.com/alpha\n\ngo 1.22\n")
		writeFile(t, filepath.Join(indDir, "01_curated_alpha", "pkg", "svc.go"), "package pkg\n\nfunc Alpha() {}\n")
		writeFile(t, filepath.Join(indDir, "02_external_beta", "go.mod"), "module example.com/beta\n\ngo 1.22\n")
		writeFile(t, filepath.Join(indDir, "02_external_beta", "pkg", "svc.go"), "package pkg\n\nfunc Beta() {}\n")

		const sharedID = "shared_cohort_collision_id"
		curatedManifest := IndependentProjectManifest{
			ProjectID:   sharedID,
			Language:    "go",
			Description: "Curated fixture slice",
		}
		extManifest := IndependentProjectManifest{
			ProjectID:   sharedID,
			Language:    "go",
			SourceKind:  "external_oss_slice",
			Description: "External OSS slice",
		}
		cb, _ := json.MarshalIndent(curatedManifest, "", "  ")
		eb, _ := json.MarshalIndent(extManifest, "", "  ")
		writeFile(t, filepath.Join(orcDir, "01_curated_alpha.json"), string(cb))
		writeFile(t, filepath.Join(orcDir, "02_external_beta.json"), string(eb))

		_, err := RunIndependentIntelligenceBenchmark(context.Background(), indDir, "")
		if err == nil {
			t.Fatalf("expected duplicate project_id error across curated_fixtures and external_repos, got nil")
		}
		msg := err.Error()
		for _, want := range []string{sharedID, "curated_fixtures", "external_repos", "01_curated_alpha", "02_external_beta"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("expected error to mention %q, got: %s", want, msg)
			}
		}

		var calls atomic.Int32
		cfg, closeSrv := makeLiveCfg(t, &calls)
		defer closeSrv()

		rep, liveErr := RunLiveIndependentIntelligenceBenchmark(context.Background(), indDir, "", cfg, 1.0)
		if liveErr == nil {
			t.Fatalf("expected RunLiveIndependentIntelligenceBenchmark to fail closed on duplicate project_id, got report=%+v", rep)
		}
		if rep != nil {
			t.Fatalf("expected nil report on duplicate project_id failure, got %+v", rep)
		}
		if calls.Load() != 0 {
			t.Fatalf("expected ZERO live HTTP provider calls when duplicate project_id is rejected, got %d", calls.Load())
		}
		liveMsg := liveErr.Error()
		for _, want := range []string{sharedID, "curated_fixtures", "external_repos", "01_curated_alpha", "02_external_beta"} {
			if !strings.Contains(liveMsg, want) {
				t.Fatalf("expected live benchmark error to mention %q, got: %s", want, liveMsg)
			}
		}
	})

	t.Run("curated_fixture_and_live_internal_slice_collision", func(t *testing.T) {
		tmpRoot := t.TempDir()
		indDir := filepath.Join(tmpRoot, "ind")
		orcDir := filepath.Join(tmpRoot, "ind_oracles")
		liveRepoDir := filepath.Join(tmpRoot, "live_repo")

		const sharedLiveID = "06_live_crossverify_core_packages"
		writeFile(t, filepath.Join(indDir, "01_curated_dup_live", "go.mod"), "module example.com/dup\n\ngo 1.22\n")
		writeFile(t, filepath.Join(indDir, "01_curated_dup_live", "pkg", "svc.go"), "package pkg\n\nfunc Run() {}\n")
		writeFile(t, filepath.Join(liveRepoDir, "go.mod"), "module example.com/live\n\ngo 1.24\n")
		writeFile(t, filepath.Join(liveRepoDir, "internal", "pathutil", "pathutil.go"), "package pathutil\n\nfunc Clean(p string) string { return p }\n")

		curatedManifest := IndependentProjectManifest{
			ProjectID:   sharedLiveID,
			Language:    "go",
			Description: "Curated fixture colliding with live internal Go slice",
		}
		liveManifest := IndependentProjectManifest{
			ProjectID:            sharedLiveID,
			Language:             "go",
			SourceKind:           "live_go_slice",
			LivePackages:         []string{"internal/pathutil"},
			ControlFiles:         []string{"internal/pathutil/pathutil.go"},
			ImpactTargetFiles:    []string{"internal/pathutil/pathutil.go"},
			RegressionTargetFile: "internal/pathutil/pathutil.go",
		}
		cb, _ := json.MarshalIndent(curatedManifest, "", "  ")
		lb, _ := json.MarshalIndent(liveManifest, "", "  ")
		writeFile(t, filepath.Join(orcDir, "01_curated_dup_live.json"), string(cb))
		writeFile(t, filepath.Join(orcDir, sharedLiveID+".json"), string(lb))

		_, err := RunIndependentIntelligenceBenchmark(context.Background(), indDir, liveRepoDir)
		if err == nil {
			t.Fatalf("expected duplicate project_id error across curated_fixtures and live_internal_repos, got nil")
		}
		msg := err.Error()
		for _, want := range []string{sharedLiveID, "curated_fixtures", "live_internal_repos", "01_curated_dup_live"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("expected error to mention %q, got: %s", want, msg)
			}
		}

		var calls atomic.Int32
		cfg, closeSrv := makeLiveCfg(t, &calls)
		defer closeSrv()

		rep, liveErr := RunLiveIndependentIntelligenceBenchmark(context.Background(), indDir, liveRepoDir, cfg, 1.0)
		if liveErr == nil {
			t.Fatalf("expected RunLiveIndependentIntelligenceBenchmark to fail closed on live-slice collision, got report=%+v", rep)
		}
		if rep != nil {
			t.Fatalf("expected nil report on duplicate project_id failure, got %+v", rep)
		}
		if calls.Load() != 0 {
			t.Fatalf("expected ZERO live HTTP provider calls on live-slice collision, got %d", calls.Load())
		}
	})

	t.Run("same_cohort_curated_fixtures_collision", func(t *testing.T) {
		tmpRoot := t.TempDir()
		indDir := filepath.Join(tmpRoot, "ind")
		orcDir := filepath.Join(tmpRoot, "ind_oracles")

		writeFile(t, filepath.Join(indDir, "01_fixture_a", "go.mod"), "module example.com/a\n\ngo 1.22\n")
		writeFile(t, filepath.Join(indDir, "01_fixture_a", "pkg", "svc.go"), "package pkg\n\nfunc A() {}\n")
		writeFile(t, filepath.Join(indDir, "02_fixture_b", "go.mod"), "module example.com/b\n\ngo 1.22\n")
		writeFile(t, filepath.Join(indDir, "02_fixture_b", "pkg", "svc.go"), "package pkg\n\nfunc B() {}\n")

		const sharedID = "same_cohort_dup_id"
		for _, dirName := range []string{"01_fixture_a", "02_fixture_b"} {
			m := IndependentProjectManifest{
				ProjectID:   sharedID,
				Language:    "go",
				Description: "Same-cohort slice " + dirName,
			}
			mb, _ := json.MarshalIndent(m, "", "  ")
			writeFile(t, filepath.Join(orcDir, dirName+".json"), string(mb))
		}

		_, err := RunIndependentIntelligenceBenchmark(context.Background(), indDir, "")
		if err == nil {
			t.Fatalf("expected duplicate project_id error across same-cohort fixtures, got nil")
		}
		msg := err.Error()
		for _, want := range []string{sharedID, "curated_fixtures", "01_fixture_a", "02_fixture_b"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("expected error to mention %q, got: %s", want, msg)
			}
		}

		var calls atomic.Int32
		cfg, closeSrv := makeLiveCfg(t, &calls)
		defer closeSrv()

		rep, liveErr := RunLiveIndependentIntelligenceBenchmark(context.Background(), indDir, "", cfg, 1.0)
		if liveErr == nil {
			t.Fatalf("expected RunLiveIndependentIntelligenceBenchmark to fail closed on same-cohort collision, got report=%+v", rep)
		}
		if rep != nil {
			t.Fatalf("expected nil report on same-cohort duplicate project_id, got %+v", rep)
		}
		if calls.Load() != 0 {
			t.Fatalf("expected ZERO live HTTP provider calls on same-cohort collision, got %d", calls.Load())
		}
	})
}
