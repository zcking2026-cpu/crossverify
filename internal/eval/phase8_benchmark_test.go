package eval

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/types"
)

var (
	sharedWorkflowAccuracyOnce sync.Once
	sharedWorkflowAccuracyRep  *BusinessWorkflowAccuracyReport
	sharedWorkflowAccuracyErr  error
)

// sharedWorkflowAccuracyReport caches the standalone workflow accuracy suite across
// read-only workflow accuracy tests without initializing Phase 5 or CodingTaskQuality.
func sharedWorkflowAccuracyReport(t *testing.T) *BusinessWorkflowAccuracyReport {
	t.Helper()
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	indDir := filepath.Join(repoRoot, "testdata", "benchmarks_independent")
	sharedWorkflowAccuracyOnce.Do(func() {
		sharedWorkflowAccuracyRep, sharedWorkflowAccuracyErr = RunWorkflowAccuracySuite(indDir)
	})
	if sharedWorkflowAccuracyErr != nil {
		t.Fatalf("RunWorkflowAccuracySuite: %v", sharedWorkflowAccuracyErr)
	}
	return sharedWorkflowAccuracyRep
}

func TestPhase8BusinessWorkflowAccuracySuiteAndExternalOSS(t *testing.T) {
	rep := sharedWorkflowAccuracyReport(t)
	if rep == nil {
		t.Fatal("expected non-nil BusinessWorkflowAccuracyReport")
	}
	agg := rep.Aggregate
	t.Logf("WORKFLOW AGGREGATE: cases=%d ext=%d pos_tot=%d pos_eval=%d neg_tot=%d TP=%d FP=%d FN=%d abst=%d prec=%.3f recall_all=%.3f recall_eval=%.3f fpr=%.3f absence_confirmed_violations=%d",
		agg.TotalCases, agg.ExternalOSSSlicesEvaluated, agg.PositivesTotal, agg.PositivesEvaluated, agg.NegativesTotal,
		agg.TP, agg.FP, agg.FN, agg.AbstentionCount, agg.Precision, agg.RecallOverAllPositives, agg.RecallOverEvaluatedPositives, agg.FalsePositiveRate, agg.AbsenceConfirmedViolations)

	for _, kind := range types.AllBusinessWorkflowGapKinds() {
		dm, ok := rep.ByDetector[string(kind)]
		if !ok {
			t.Fatalf("missing detector metrics for %s", kind)
		}
		t.Logf("  detector=%-28s pos=%d eval=%d neg=%d TP=%d FP=%d FN=%d abst=%d prec=%.3f(app=%t) rec_all=%.3f rec_eval=%.3f fpr=%.3f(app=%t) abs_viol=%d",
			kind, dm.PositivesTotal, dm.PositivesEvaluated, dm.NegativesTotal, dm.TP, dm.FP, dm.FN, dm.AbstentionCount,
			dm.Precision, dm.PrecisionApplicable, dm.RecallOverAllPositives, dm.RecallOverEvaluatedPositives, dm.FalsePositiveRate, dm.FPRApplicable, dm.AbsenceConfirmedViolations)
		if dm.PositivesTotal <= 0 {
			t.Fatalf("detector %s expected PositivesTotal > 0", kind)
		}
		if dm.NegativesTotal <= 0 {
			t.Fatalf("detector %s expected NegativesTotal > 0", kind)
		}
		if dm.AbsenceConfirmedViolations != 0 {
			t.Fatalf("F-001 violation: detector %s emitted %d absence-derived CONFIRMED gap(s)", kind, dm.AbsenceConfirmedViolations)
		}
	}
	for _, c := range rep.Cases {
		if c.FP > 0 || c.FN > 0 {
			t.Logf("  case=%-42s cohort=%s tp=%d fp=%d fn=%d abst=%d abst_det=%v",
				c.CaseID, c.SourceCohort, c.TP, c.FP, c.FN, c.AbstentionCount, c.AbstainedDetectors)
		}
	}

	if agg.AbsenceConfirmedViolations != 0 {
		t.Fatalf("F-001 violation: aggregate AbsenceConfirmedViolations=%d, want 0", agg.AbsenceConfirmedViolations)
	}
	if agg.ExternalOSSSlicesEvaluated != 5 {
		t.Fatalf("expected 5 external OSS slices evaluated in workflow accuracy, got %d (%v)", agg.ExternalOSSSlicesEvaluated, rep.ExternalOSSSliceIDs)
	}
	if agg.AbstentionCount < 3 {
		t.Fatalf("expected >= 3 abstentions on masked boundary cases, got %d", agg.AbstentionCount)
	}
	if agg.PositivesEvaluated >= agg.PositivesTotal {
		t.Fatalf("expected PositivesEvaluated (%d) < PositivesTotal (%d) due to abstained boundary cases", agg.PositivesEvaluated, agg.PositivesTotal)
	}
	if agg.RecallOverAllPositives >= agg.RecallOverEvaluatedPositives {
		t.Fatalf("expected RecallOverAllPositives (%.3f) < RecallOverEvaluatedPositives (%.3f)", agg.RecallOverAllPositives, agg.RecallOverEvaluatedPositives)
	}
	if agg.RecallOverEvaluatedPositives < 0.90 {
		t.Fatalf("expected RecallOverEvaluatedPositives >= 0.90, got %.3f", agg.RecallOverEvaluatedPositives)
	}
	if agg.Precision < 0.85 {
		t.Fatalf("expected workflow Precision >= 0.85, got %.3f (TP=%d FP=%d)", agg.Precision, agg.TP, agg.FP)
	}
	if agg.FalsePositiveRate > 0.10 {
		t.Fatalf("expected workflow FalsePositiveRate <= 0.10 on clean controls, got %.3f", agg.FalsePositiveRate)
	}

	// Verify unconditional JSON serialization of applicability booleans and AbsenceConfirmedViolations (zero-denom safety).
	zeroDM := buildDetectorAccuracyMetrics(types.WorkflowGapMissingIdempotency, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	rawZero, err := json.Marshal(zeroDM)
	if err != nil {
		t.Fatalf("json.Marshal(zeroDM): %v", err)
	}
	var decodedZero map[string]any
	if err := json.Unmarshal(rawZero, &decodedZero); err != nil {
		t.Fatalf("json.Unmarshal(zeroDM): %v", err)
	}
	for _, wantBool := range []string{"precision_applicable", "recall_all_applicable", "recall_evaluated_applicable", "fpr_applicable"} {
		v, exists := decodedZero[wantBool]
		if !exists || v != false {
			t.Fatalf("expected %s:false unconditionally emitted in JSON, got exists=%t val=%v", wantBool, exists, v)
		}
	}
	if _, exists := decodedZero["absence_confirmed_violations"]; !exists {
		t.Fatalf("expected absence_confirmed_violations unconditionally emitted in JSON: %s", string(rawZero))
	}
}

func TestPhase8CodingTaskQualityRealLifecycleAndNegativeControl(t *testing.T) {
	cq, err := RunCodingTaskQualityBenchmark()
	if err != nil {
		t.Fatalf("RunCodingTaskQualityBenchmark: %v", err)
	}
	if cq == nil {
		t.Fatal("expected non-nil CodingTaskQualityReport")
	}
	t.Logf("CODING QUALITY: evaluated=%d verified=%d milestones=%.3f test_delta=%+d minimality=%.3f reg_rate=%.3f neg_caught=%t latency=%dms",
		cq.TasksEvaluated, cq.TasksVerified, cq.MilestoneCompletenessRate, cq.TestPassDelta,
		cq.PatchMinimalityScore, cq.PostFixRegressionRate, cq.NegativeControlCaught, cq.TotalLatencyMs)
	for _, tk := range cq.Tasks {
		t.Logf("  task=%s role=%s status=%s verified=%t rej=%t ms=%d/%d(code=%t,test=%t,rev=%t) before=%d/%d after=%d/%d delta=%+d lines=%d/%d(min=%.3f) regr=%t",
			tk.TaskID, tk.Role, tk.FinalTaskStatus, tk.Verified, tk.RejectedAsExpected,
			tk.MilestonesCompleted, tk.MilestonesTotal, tk.CodeModified, tk.TestsPassed, tk.IndependentReviewPassed,
			tk.TestsBeforePassed, tk.TestsBeforeFailed, tk.TestsAfterPassed, tk.TestsAfterFailed, tk.TestPassDelta,
			tk.ChangedLines, tk.TargetMaxLines, tk.PatchMinimalityScore, tk.Regressed)
	}

	if cq.TasksEvaluated != 2 || cq.PositiveTasksTotal != 1 || cq.TasksVerified != 1 {
		t.Fatalf("expected TasksEvaluated=2 PositiveTasksTotal=1 TasksVerified=1, got %+v", cq)
	}
	if !cq.ScriptedReviewerOffline || strings.TrimSpace(cq.DisclosureNote) == "" {
		t.Fatalf("expected ScriptedReviewerOffline=true with non-empty DisclosureNote, got scripted=%t note=%q", cq.ScriptedReviewerOffline, cq.DisclosureNote)
	}
	if math.Abs(cq.MilestoneCompletenessRate-1.0) > 1e-9 {
		t.Fatalf("expected MilestoneCompletenessRate=1.0 on positive fix, got %.3f", cq.MilestoneCompletenessRate)
	}
	if cq.TestPassDelta <= 0 {
		t.Fatalf("expected net TestPassDelta > 0, got %d", cq.TestPassDelta)
	}
	if math.Abs(cq.PatchMinimalityScore-1.0) > 1e-9 {
		t.Fatalf("expected positive PatchMinimalityScore=1.0, got %.3f", cq.PatchMinimalityScore)
	}
	if cq.PostFixRegressionRate != 0.0 {
		t.Fatalf("expected PostFixRegressionRate=0.0 on verified deliverables, got %.3f", cq.PostFixRegressionRate)
	}
	if !cq.NegativeControlCaught {
		t.Fatalf("expected NegativeControlCaught=true (regressive/bloated control must be rejected before VERIFIED), got %+v", cq.Tasks)
	}

	var posTask, negTask *CodingTaskCaseResult
	for i := range cq.Tasks {
		switch cq.Tasks[i].TaskID {
		case "task_01_discount_cap":
			posTask = &cq.Tasks[i]
		case "task_02_regressive_bloat_control":
			negTask = &cq.Tasks[i]
		}
	}
	if posTask == nil || negTask == nil {
		t.Fatalf("expected both positive and negative tasks in report, got %+v", cq.Tasks)
	}
	if !posTask.Verified || posTask.TestsStatus != "passed" || !posTask.MaterializedCommandExecuted || posTask.MaterializedCommandExitCode != 0 {
		t.Fatalf("positive task must verify via genuine Proof 2 materialized go_test exit 0: %+v", posTask)
	}
	for _, wantProof := range []string{"snapshot_delta", "materialized_command", "independent_rereview"} {
		if !slices.Contains(posTask.ProofKindsObserved, wantProof) {
			t.Fatalf("positive task missing expected proof kind %q in %v", wantProof, posTask.ProofKindsObserved)
		}
	}
	if negTask.Verified || !negTask.RejectedAsExpected || !negTask.MaterializedCommandExecuted || negTask.MaterializedCommandExitCode == 0 || negTask.TestsStatus == "passed" || negTask.TestsPassed {
		t.Fatalf("negative control must be caught specifically by genuine Proof 2 nonzero materialized go_test exit: %+v", negTask)
	}
	if !strings.Contains(negTask.VerifyError, `materialized verify command "go_test" failed (status=executed, exit_code=`) {
		t.Fatalf("expected negative control VerifyError to prove Proof 2 executed go_test and failed, got %q", negTask.VerifyError)
	}
}

func TestPhase8ThreeArmComparisonStrictQualificationAndIntersections(t *testing.T) {
	setupSimpleIndProject := func(t *testing.T, rootDir, id string, extraFunc bool) {
		t.Helper()
		pDir := filepath.Join(rootDir, "ind", id, "pkg")
		orcDir := filepath.Join(rootDir, "ind_oracles")
		if err := os.MkdirAll(pDir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", id, err)
		}
		if err := os.MkdirAll(orcDir, 0o755); err != nil {
			t.Fatalf("mkdir orc: %v", err)
		}
		if err := os.WriteFile(filepath.Join(rootDir, "ind", id, "go.mod"), []byte("module example.com/"+id+"\n\ngo 1.22\n"), 0o600); err != nil {
			t.Fatalf("write go.mod: %v", err)
		}
		src := "package pkg\n\nfunc Run(x int) error { return nil }\n"
		if extraFunc {
			src += "\nfunc Extra() error { return nil }\n"
		}
		if err := os.WriteFile(filepath.Join(pDir, "svc.go"), []byte(src), 0o600); err != nil {
			t.Fatalf("write svc.go: %v", err)
		}
		m := IndependentProjectManifest{
			ProjectID:   id,
			Language:    "go",
			Description: "3-arm live test slice " + id,
			Targets: []IndependentTargetSpec{
				{
					ID:                  "IMP-" + id,
					Kind:                "functional_gap",
					TargetClass:         "implicit",
					File:                "pkg/svc.go",
					AllowedPerspectives: []string{"reliability", "functional_completeness"},
					Keywords:            []string{"untested", "timeout", "rate limit"},
				},
			},
			RecommendationOracle: []RecommendationOracleRule{
				{
					ID:                  "ORC-" + id + "-REL",
					File:                "pkg/svc.go",
					AllowedPerspectives: []string{"reliability", "maintainability"},
					Keywords:            []string{"untested", "zero test", "safeguard"},
					Useful:              true,
					Acceptable:          true,
				},
				{
					ID:                  "ORC-" + id + "-MODEL",
					File:                "pkg/svc.go",
					AllowedPerspectives: []string{"functional_completeness"},
					Keywords:            []string{"timeout", "rate limit"},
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

	t.Run("full_3arm_distinct_families_with_disagreements_and_intersections", func(t *testing.T) {
		tmpRoot := t.TempDir()
		setupSimpleIndProject(t, tmpRoot, "p1_arm", false)
		setupSimpleIndProject(t, tmpRoot, "p2_arm", true)

		var srvCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			srvCalls.Add(1)
			var reqBody struct {
				Model    string `json:"model"`
				Messages []struct {
					Role    string `json:"role"`
					Content string `json:"content"`
				} `json:"messages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&reqBody)

			var promptJoined strings.Builder
			for _, msg := range reqBody.Messages {
				promptJoined.WriteString(msg.Content)
				promptJoined.WriteByte('\n')
			}
			promptText := promptJoined.String()

			// Evidence rebuttal call expects {"rebuttals": [...]}.
			var contentBytes []byte
			if strings.Contains(promptText, `"rebuttals"`) || strings.Contains(strings.ToLower(promptText), "rebut") {
				rebPayload := map[string]any{
					"rebuttals": []map[string]any{
						{
							"target_id":     "model-claude-timeout",
							"stance":        "REFINE",
							"rationale":     "Refine timeout budget to propagate context deadlines cleanly",
							"evidence_refs": []string{"pkg/svc.go:3"},
						},
					},
				}
				contentBytes, _ = json.Marshal(rebPayload)
			} else if strings.Contains(reqBody.Model, "gpt") || strings.Contains(reqBody.Model, "codex") {
				payload := map[string]any{
					"opportunities": []map[string]any{
						{
							"id":                        "model-openai-ratelimit",
							"title":                     "Add rate limit guard on pkg/svc.go Run",
							"perspective":               "functional_completeness",
							"epistemic_tier":            "INFERRED",
							"what_is_missing":           "Run lacks caller rate limit protection",
							"why_it_matters":            "Prevents burst overload",
							"affected_workflow":         "pkg.Run",
							"evidence_refs":             []string{"pkg/svc.go:3"},
							"consequence_if_unresolved": "Resource exhaustion",
							"recommended_solution":      "Enforce bounded rate limit middleware",
							"estimated_cost":            "Low",
							"expected_benefit":          "Predictable throughput",
							"user_value":                4,
							"engineering_impact":        4,
							"implementation_cost":       2,
							"technical_risk":            1,
							"confidence":                0.85,
						},
					},
					"evolution_risks": []any{},
				}
				contentBytes, _ = json.Marshal(payload)
			} else {
				payload := map[string]any{
					"opportunities": []map[string]any{
						{
							"id":                        "model-claude-timeout",
							"title":                     "Enforce timeout cancellation in pkg/svc.go Run",
							"perspective":               "functional_completeness",
							"epistemic_tier":            "INFERRED",
							"what_is_missing":           "Run lacks explicit context timeout propagation",
							"why_it_matters":            "Prevents hung downstream calls",
							"affected_workflow":         "pkg.Run",
							"evidence_refs":             []string{"pkg/svc.go:3"},
							"consequence_if_unresolved": "Hanging requests",
							"recommended_solution":      "Accept ctx context.Context and enforce deadline",
							"estimated_cost":            "Low",
							"expected_benefit":          "Bounded latency",
							"user_value":                4,
							"engineering_impact":        4,
							"implementation_cost":       1,
							"technical_risk":            1,
							"confidence":                0.85,
						},
					},
					"evolution_risks": []any{},
				}
				contentBytes, _ = json.Marshal(payload)
			}

			resp := map[string]any{
				"id": "chatcmpl-3arm",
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
					"prompt_tokens":     600,
					"completion_tokens": 120,
					"total_tokens":      720,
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
				APIKey:  "sk-mock-3arm",
			},
		}
		cfg.Models = []types.ModelConfig{
			{
				Alias:    "mock-claude",
				Family:   "anthropic",
				Provider: "mock",
				Model:    "claude-sonnet-4",
				Pricing:  &types.ModelPricing{InputPer1M: 1.0, OutputPer1M: 1.0, FixedPerCallUSD: 0.01},
			},
			{
				Alias:    "mock-gpt",
				Family:   "openai",
				Provider: "mock",
				Model:    "gpt-5.4",
				Pricing:  &types.ModelPricing{InputPer1M: 1.0, OutputPer1M: 1.0, FixedPerCallUSD: 0.01},
			},
		}

		rep, err := RunLiveIndependentIntelligenceBenchmarkWithOptions(context.Background(), filepath.Join(tmpRoot, "ind"), "", cfg, 5.0, IndependentBenchmarkOptions{SkipWorkflowAccuracy: true, SkipCodingTaskQuality: true})
		if err != nil {
			t.Fatalf("RunLiveIndependentIntelligenceBenchmark (3-arm): %v", err)
		}
		ma := rep.ModelAssisted
		if ma == nil || !ma.Executed {
			t.Fatalf("expected executed ModelAssisted report, got %+v", ma)
		}
		if ma.ExercisedAction != "discover" {
			t.Fatalf("expected ExercisedAction=discover, got %q", ma.ExercisedAction)
		}
		if len(ma.IncompleteArmProjects) != 0 {
			t.Fatalf("expected zero IncompleteArmProjects on full multi-family run, got %+v", ma.IncompleteArmProjects)
		}
		if ma.SingleModel == nil || !ma.SingleModel.Executed || len(ma.QualifiedSingleProjectIDs) != 2 {
			t.Fatalf("expected 2 qualified SingleModel projects, got single=%+v ids=%v", ma.SingleModel, ma.QualifiedSingleProjectIDs)
		}
		if ma.MultiModel == nil || !ma.MultiModel.Executed || len(ma.QualifiedMultiProjectIDs) != 2 {
			t.Fatalf("expected 2 qualified MultiModel projects, got multi=%+v ids=%v", ma.MultiModel, ma.QualifiedMultiProjectIDs)
		}
		if ma.SingleVsStatic == nil || ma.SingleVsStatic.PairedProjectCount != 2 {
			t.Fatalf("expected SingleVsStatic over 2 projects, got %+v", ma.SingleVsStatic)
		}
		if ma.MultiVsStatic == nil || ma.MultiVsStatic.PairedProjectCount != 2 {
			t.Fatalf("expected MultiVsStatic over 2 projects, got %+v", ma.MultiVsStatic)
		}
		if ma.MultiVsSingle == nil || ma.MultiVsSingle.PairedProjectCount != 2 {
			t.Fatalf("expected MultiVsSingle over 2 projects, got %+v", ma.MultiVsSingle)
		}
		if ma.MultiVsSingle.UniqueFindingsOverSingle <= 0 {
			t.Fatalf("expected MultiVsSingle.UniqueFindingsOverSingle > 0, got %+v", ma.MultiVsSingle)
		}
		if ma.MultiVsSingle.ConsensusDisagreementCount <= 0 {
			t.Fatalf("expected MultiVsSingle.ConsensusDisagreementCount > 0, got %+v", ma.MultiVsSingle)
		}
		if ma.MultiVsSingle.AdditionalCostUSD <= 0 {
			t.Fatalf("expected MultiVsSingle.AdditionalCostUSD > 0, got %+v", ma.MultiVsSingle)
		}
	})

	t.Run("same_family_and_degraded_multi_isolated_in_incomplete_arm_projects", func(t *testing.T) {
		tmpRoot := t.TempDir()
		setupSimpleIndProject(t, tmpRoot, "p1_deg", false)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var reqBody struct {
				Model string `json:"model"`
			}
			_ = json.NewDecoder(r.Body).Decode(&reqBody)
			if strings.Contains(reqBody.Model, "gpt-secondary-fail") {
				http.Error(w, `{"error":{"message":"secondary model unavailable"}}`, http.StatusServiceUnavailable)
				return
			}
			payload := map[string]any{"opportunities": []any{}, "evolution_risks": []any{}}
			contentBytes, _ := json.Marshal(payload)
			resp := map[string]any{
				"id": "chatcmpl-deg",
				"choices": []map[string]any{
					{"index": 0, "message": map[string]any{"role": "assistant", "content": string(contentBytes)}, "finish_reason": "stop"},
				},
				"usage": map[string]any{"prompt_tokens": 300, "completion_tokens": 20, "total_tokens": 320},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		}))
		defer srv.Close()

		// 2 distinct families where second fails -> MultiModel falls back to 1 contributor and MUST NOT be pooled!
		cfg := config.DefaultConfig()
		cfg.Providers = map[string]config.ProviderConfig{
			"mock": {Type: config.ProviderTypeOpenAICompat, BaseURL: srv.URL, APIKey: "sk-mock-deg"},
		}
		cfg.Models = []types.ModelConfig{
			{Alias: "m-anthropic", Family: "anthropic", Provider: "mock", Model: "claude-ok", Pricing: &types.ModelPricing{InputPer1M: 1, OutputPer1M: 1, FixedPerCallUSD: 0.01}},
			{Alias: "m-openai", Family: "openai", Provider: "mock", Model: "gpt-secondary-fail", Pricing: &types.ModelPricing{InputPer1M: 1, OutputPer1M: 1, FixedPerCallUSD: 0.01}},
		}

		rep, err := RunLiveIndependentIntelligenceBenchmarkWithOptions(context.Background(), filepath.Join(tmpRoot, "ind"), "", cfg, 5.0, IndependentBenchmarkOptions{SkipWorkflowAccuracy: true, SkipCodingTaskQuality: true})
		if err != nil {
			t.Fatalf("RunLiveIndependentIntelligenceBenchmark degraded test: %v", err)
		}
		ma := rep.ModelAssisted
		if len(ma.QualifiedSingleProjectIDs) != 1 {
			t.Fatalf("expected p1_deg qualified for SingleModel, got %v", ma.QualifiedSingleProjectIDs)
		}
		if len(ma.QualifiedMultiProjectIDs) != 0 {
			t.Fatalf("degraded 1-contributor MultiModel MUST NOT pool into QualifiedMultiProjectIDs, got %v", ma.QualifiedMultiProjectIDs)
		}
		if len(ma.IncompleteArmProjects) != 1 || ma.IncompleteArmProjects[0].Arm != "multi_model" {
			t.Fatalf("expected IncompleteArmProjects to capture degraded multi_model run, got %+v", ma.IncompleteArmProjects)
		}
		if ma.MultiVsSingle != nil {
			t.Fatalf("expected nil MultiVsSingle when QualifiedMultiProjectIDs is empty, got %+v", ma.MultiVsSingle)
		}

		// Same-family 2-model config MUST also isolate multi_model into IncompleteArmProjects!
		cfgSame := config.DefaultConfig()
		cfgSame.Providers = map[string]config.ProviderConfig{
			"mock": {Type: config.ProviderTypeOpenAICompat, BaseURL: srv.URL, APIKey: "sk-mock-same"},
		}
		cfgSame.Models = []types.ModelConfig{
			{Alias: "m-oai-1", Family: "openai", Provider: "mock", Model: "gpt-1", Pricing: &types.ModelPricing{InputPer1M: 1, OutputPer1M: 1, FixedPerCallUSD: 0.01}},
			{Alias: "m-oai-2", Family: "codex", Provider: "mock", Model: "gpt-2", Pricing: &types.ModelPricing{InputPer1M: 1, OutputPer1M: 1, FixedPerCallUSD: 0.01}},
		}
		repSame, err := RunLiveIndependentIntelligenceBenchmarkWithOptions(context.Background(), filepath.Join(tmpRoot, "ind"), "", cfgSame, 5.0, IndependentBenchmarkOptions{SkipWorkflowAccuracy: true, SkipCodingTaskQuality: true})
		if err != nil {
			t.Fatalf("RunLiveIndependentIntelligenceBenchmark same-family test: %v", err)
		}
		if len(repSame.ModelAssisted.QualifiedMultiProjectIDs) != 0 || len(repSame.ModelAssisted.IncompleteArmProjects) != 1 {
			t.Fatalf("same-family models must not qualify for MultiModel, got multi=%v incomplete=%+v",
				repSame.ModelAssisted.QualifiedMultiProjectIDs, repSame.ModelAssisted.IncompleteArmProjects)
		}
	})
}

func TestPhase8AntiFabricationHumanEvaluationHarness(t *testing.T) {
	opHome := t.TempDir()
	t.Setenv("APPDATA", opHome)
	t.Setenv("HOME", opHome)
	t.Setenv("USERPROFILE", opHome)
	// Build a minimal realistic IndependentIntelligenceReport with 3 arms so blinding shuffle can be verified.
	sampleReport := &IndependentIntelligenceReport{
		EvaluationMode: EvaluationModeIndependentLiveModelAssisted,
		GeneratedAt:    time.Now().UTC(),
		Projects: []IndependentProjectResult{
			{
				ProjectID:          "proj_alpha_go",
				Language:           "go",
				IsExternalOSSSlice: true,
				EmittedFindings: []EvaluatedFindingItem{
					{
						ID:             "static-1",
						Title:          "Untested pkg/handler via static_analysis",
						Perspective:    "reliability",
						Summary:        "pkg/handler has zero tests",
						Recommendation: "Add unit tests for pkg/handler",
						EvidenceRefs:   []string{"pkg/handler.go:1"},
					},
				},
			},
			{
				ProjectID: "proj_beta_py",
				Language:  "python",
				EmittedFindings: []EvaluatedFindingItem{
					{
						ID:             "static-2",
						Title:          "Unchecked timeout in worker",
						Perspective:    "functional_completeness",
						Summary:        "Worker omits request timeout",
						Recommendation: "Configure explicit timeout",
						EvidenceRefs:   []string{"worker.py:10"},
					},
				},
			},
		},
		ModelAssisted: &ModelAssistedBenchmarkReport{
			Executed: true,
			SingleModel: &ArmBenchmarkSummary{
				Arm:      "single_model",
				Executed: true,
				Projects: []IndependentProjectResult{
					{
						ProjectID: "proj_alpha_go",
						Language:  "go",
						EmittedFindings: []EvaluatedFindingItem{
							{
								ID:             "single-1",
								Title:          "Missing context propagation from single_model",
								Perspective:    "functional_completeness",
								Summary:        "Handler ignores request context",
								Recommendation: "Thread ctx.Done check",
								EvidenceRefs:   []string{"pkg/handler.go:4"},
							},
						},
					},
					{
						ProjectID: "proj_beta_py",
						Language:  "python",
						EmittedFindings: []EvaluatedFindingItem{
							{
								ID:             "single-2",
								Title:          "Retry loop missing jitter",
								Perspective:    "reliability",
								Summary:        "Fixed retry delay",
								Recommendation: "Add exponential backoff with jitter",
								EvidenceRefs:   []string{"worker.py:12"},
							},
						},
					},
				},
			},
			MultiModel: &ArmBenchmarkSummary{
				Arm:      "multi_model",
				Executed: true,
				Projects: []IndependentProjectResult{
					{
						ProjectID: "proj_alpha_go",
						Language:  "go",
						EmittedFindings: []EvaluatedFindingItem{
							{
								ID:             "multi-1",
								Title:          "Race on shared cache from multi_model",
								Perspective:    "reliability",
								Summary:        "Concurrent map access",
								Recommendation: "Guard cache with RWMutex",
								EvidenceRefs:   []string{"pkg/handler.go:8"},
							},
						},
					},
					{
						ProjectID: "proj_beta_py",
						Language:  "python",
						EmittedFindings: []EvaluatedFindingItem{
							{
								ID:             "multi-2",
								Title:          "Partial cleanup on exception",
								Perspective:    "reliability",
								Summary:        "Temp handle leaked on error",
								Recommendation: "Wrap handle in context manager",
								EvidenceRefs:   []string{"worker.py:20"},
							},
						},
					},
				},
			},
		},
	}

	evalDir := filepath.Join(t.TempDir(), "human_eval")
	expSum, err := ExportHumanEvalBlindPackets(sampleReport, evalDir)
	if err != nil {
		t.Fatalf("ExportHumanEvalBlindPackets: %v", err)
	}
	if expSum.PacketsExported != 2 || len(expSum.ArmsIncluded) != 3 {
		t.Fatalf("unexpected export summary: %+v", expSum)
	}

	// 1. Zero submissions MUST return Executed=false Status=not_conducted (never fabricate!).
	emptyRep, err := ImportAndScoreHumanEval(evalDir, 2)
	if err != nil {
		t.Fatalf("ImportAndScoreHumanEval(empty): %v", err)
	}
	if emptyRep.Executed || emptyRep.Status != "not_conducted" {
		t.Fatalf("expected Executed=false Status=not_conducted when 0 submissions exist, got %+v", emptyRep)
	}

	// 2. Packets on disk must be strictly blinded (zero true arm names leaked inside packets/).
	pkt1Bytes, err := os.ReadFile(filepath.Join(evalDir, "packets", "pkt_proj_alpha_go.json"))
	if err != nil {
		t.Fatalf("read pkt_proj_alpha_go.json: %v", err)
	}
	pktText := strings.ToLower(string(pkt1Bytes))
	for _, forbidden := range []string{"static_only", "single_model", "multi_model", "static_analysis", "model_inference"} {
		if strings.Contains(pktText, forbidden) {
			t.Fatalf("blinding leakage: packet JSON contained forbidden arm identifier %q", forbidden)
		}
	}
	var pkt1, pkt2 HumanEvalPacket
	if err := json.Unmarshal(pkt1Bytes, &pkt1); err != nil {
		t.Fatalf("unmarshal pkt1: %v", err)
	}
	if strings.TrimSpace(pkt1.ArmMapCommitmentSHA256) == "" {
		t.Fatalf("expected pkt1.ArmMapCommitmentSHA256 to be populated")
	}
	pkt2Bytes, err := os.ReadFile(filepath.Join(evalDir, "packets", "pkt_proj_beta_py.json"))
	if err != nil {
		t.Fatalf("read pkt2: %v", err)
	}
	if err := json.Unmarshal(pkt2Bytes, &pkt2); err != nil {
		t.Fatalf("unmarshal pkt2: %v", err)
	}
	if strings.TrimSpace(pkt2.ArmMapCommitmentSHA256) == "" {
		t.Fatalf("expected pkt2.ArmMapCommitmentSHA256 to be populated")
	}

	// Verify sealed/arm_key_map.json carries per-packet commitment nonces.
	keyMapBytesOrig, err := os.ReadFile(expSum.KeyMapPath)
	if err != nil {
		t.Fatalf("read sealed arm_key_map.json: %v", err)
	}
	var keyMapCheck HumanEvalKeyMap
	if err := json.Unmarshal(keyMapBytesOrig, &keyMapCheck); err != nil {
		t.Fatalf("unmarshal sealed arm_key_map.json: %v", err)
	}
	if strings.TrimSpace(keyMapCheck.CommitmentNonces[pkt1.PacketID]) == "" || strings.TrimSpace(keyMapCheck.CommitmentNonces[pkt2.PacketID]) == "" {
		t.Fatalf("expected non-empty commitment_nonces for all exported packets, got %+v", keyMapCheck.CommitmentNonces)
	}

	// 2b. Verify exported submission_template.json leaves judgments/preferences UNSET/NEUTRAL and fails closed if submitted raw.
	tmplRaw, err := os.ReadFile(expSum.SubmissionTemplatePath)
	if err != nil {
		t.Fatalf("read submission_template.json: %v", err)
	}
	var tmplSub HumanEvalSubmission
	if err := json.Unmarshal(tmplRaw, &tmplSub); err != nil {
		t.Fatalf("unmarshal submission_template.json: %v", err)
	}
	if tmplSub.PreferredBlindArmID != "" {
		t.Fatalf("template must leave preferred_blind_arm_id empty, got %q", tmplSub.PreferredBlindArmID)
	}
	for dim, val := range tmplSub.Scores {
		if strVal, ok := val.(string); !ok || strVal != "" {
			t.Fatalf("template score %q must be unset empty placeholder, got %#v", dim, val)
		}
	}
	for i, ir := range tmplSub.ItemRatings {
		if ir.Verdict != "" || ir.Useful || ir.Actionable || ir.EvidenceValid || ir.FalsePositive {
			t.Fatalf("template item_ratings[%d] must be unset/neutral, got %+v", i, ir)
		}
	}

	validSub := func(evalID, ts string, pkt HumanEvalPacket, blindArm string, score int, itemRef string) HumanEvalSubmission {
		return HumanEvalSubmission{
			SchemaVersion: HumanEvalPacketSchemaVersion,
			PacketID:      pkt.PacketID,
			PacketSHA256:  pkt.PacketSHA256,
			BlindArmID:    blindArm,
			EvaluatorType: "human",
			EvaluatorID:   evalID,
			EvaluatedAt:   ts,
			Scores: map[string]any{
				"requirement_omission_relevance": score,
				"business_workflow_accuracy":     "not_applicable",
				"architecture_tradeoff_quality":  score,
				"recommendation_actionability":   score,
				"false_positive_burden":          score,
			},
			ItemRatings: []HumanEvalItemRating{
				{
					ItemRef:       itemRef,
					Verdict:       "valid_useful",
					Useful:        true,
					Actionable:    true,
					EvidenceValid: true,
				},
			},
			MissedIssueDescriptions: []string{"Missing audit event emission"},
			PreferredBlindArmID:     blindArm,
		}
	}
	// Fresh deep-copied base submission builder for F-004 isolation across negative cases.
	newBaseSub := func() HumanEvalSubmission {
		return validSub("eng_alice", "2026-12-08T10:00:00Z", pkt1, "arm_a", 4, pkt1.Arms[0].Items[0].ItemRef)
	}
	writeSubFile := func(dir, name string, sub HumanEvalSubmission) string {
		t.Helper()
		p := filepath.Join(dir, "submissions", name)
		b, _ := json.MarshalIndent(sub, "", "  ")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatalf("write sub %s: %v", name, err)
		}
		return p
	}
	attestDir := func(dir string, roster []string) {
		t.Helper()
		if _, _, aerr := WriteHumanEvalOperatorAttestation(dir, "ops_lead", roster, "test operator attestation"); aerr != nil {
			t.Fatalf("WriteHumanEvalOperatorAttestation: %v", aerr)
		}
	}
	clearAttestation := func(dir string) {
		_ = os.Remove(filepath.Join(dir, "attestation.json"))
	}

	// Even with evaluator identity + operator attestation added, an unmodified template MUST fail closed.
	rawTmplSub := tmplSub
	rawTmplSub.EvaluatorID = "eng_alice"
	rawTmplSub.EvaluatedAt = "2026-12-08T10:00:00Z"
	rawTmplPath := writeSubFile(evalDir, "raw_template.json", rawTmplSub)
	attestDir(evalDir, nil)
	if rep, rerr := ImportAndScoreHumanEval(evalDir, 1); rerr == nil {
		t.Fatalf("expected raw unmodified template to fail closed, got report=%+v", rep)
	}
	_ = os.Remove(rawTmplPath)
	clearAttestation(evalDir)

	// 2c. Missing or tampered operator attestation MUST fail closed whenever submissions exist.
	attTestPath := writeSubFile(evalDir, "att_check.json", newBaseSub())
	if _, rerr := ImportAndScoreHumanEval(evalDir, 1); rerr == nil || !strings.Contains(rerr.Error(), "attestation.json") {
		t.Fatalf("expected missing attestation.json error, got %v", rerr)
	}
	attestDir(evalDir, []string{"eng_alice"})
	// Tamper attestation SHA-256 -> must fail closed.
	attPath := filepath.Join(evalDir, "attestation.json")
	attOrigBytes, err := os.ReadFile(attPath)
	if err != nil {
		t.Fatalf("read attestation.json: %v", err)
	}
	var attTampered HumanEvalOperatorAttestation
	if err := json.Unmarshal(attOrigBytes, &attTampered); err != nil {
		t.Fatalf("unmarshal attestation: %v", err)
	}
	attTampered.SubmissionFilesSHA256["att_check.json"] = strings.Repeat("f", 64)
	tamperedRaw, _ := json.MarshalIndent(attTampered, "", "  ")
	if err := os.WriteFile(attPath, tamperedRaw, 0o600); err != nil {
		t.Fatalf("write tampered attestation: %v", err)
	}
	if _, rerr := ImportAndScoreHumanEval(evalDir, 1); rerr == nil || !strings.Contains(strings.ToLower(rerr.Error()), "sha-256 mismatch") {
		t.Fatalf("expected attestation SHA-256 mismatch error, got %v", rerr)
	}
	// Unenrolled evaluator roster mismatch -> must fail closed.
	attestDir(evalDir, []string{"eng_bob"})
	if _, rerr := ImportAndScoreHumanEval(evalDir, 1); rerr == nil || !strings.Contains(rerr.Error(), "enrolled_evaluators") {
		t.Fatalf("expected enrolled_evaluators rejection for unenrolled eng_alice, got %v", rerr)
	}

	// 2d. F-002: Tampering sealed/arm_key_map.json (swapping two arms, removing nonce, or duplicate true arm) MUST fail closed.
	attestDir(evalDir, []string{"eng_alice"})
	{
		var swapped HumanEvalKeyMap
		_ = json.Unmarshal(keyMapBytesOrig, &swapped)
		m := swapped.Packets[pkt1.PacketID]
		m["arm_a"], m["arm_b"] = m["arm_b"], m["arm_a"]
		rawSwap, _ := json.MarshalIndent(swapped, "", "  ")
		if err := os.WriteFile(expSum.KeyMapPath, rawSwap, 0o600); err != nil {
			t.Fatalf("write swapped arm_key_map.json: %v", err)
		}
		if _, rerr := ImportAndScoreHumanEval(evalDir, 1); rerr == nil || !strings.Contains(strings.ToLower(rerr.Error()), "commitment mismatch") {
			t.Fatalf("expected commitment mismatch when arms are swapped in sealed/arm_key_map.json, got %v", rerr)
		}

		var noNonce HumanEvalKeyMap
		_ = json.Unmarshal(keyMapBytesOrig, &noNonce)
		noNonce.CommitmentNonces[pkt1.PacketID] = ""
		rawNoNonce, _ := json.MarshalIndent(noNonce, "", "  ")
		if err := os.WriteFile(expSum.KeyMapPath, rawNoNonce, 0o600); err != nil {
			t.Fatalf("write no-nonce arm_key_map.json: %v", err)
		}
		if _, rerr := ImportAndScoreHumanEval(evalDir, 1); rerr == nil || !strings.Contains(strings.ToLower(rerr.Error()), "commitment nonce") {
			t.Fatalf("expected missing commitment nonce error, got %v", rerr)
		}

		var dupArm HumanEvalKeyMap
		_ = json.Unmarshal(keyMapBytesOrig, &dupArm)
		dupArm.Packets[pkt1.PacketID]["arm_b"] = dupArm.Packets[pkt1.PacketID]["arm_a"]
		rawDupArm, _ := json.MarshalIndent(dupArm, "", "  ")
		if err := os.WriteFile(expSum.KeyMapPath, rawDupArm, 0o600); err != nil {
			t.Fatalf("write dup-arm arm_key_map.json: %v", err)
		}
		if _, rerr := ImportAndScoreHumanEval(evalDir, 1); rerr == nil || !strings.Contains(strings.ToLower(rerr.Error()), "bijection") {
			t.Fatalf("expected bijection violation error for duplicate true arm, got %v", rerr)
		}

		if err := os.WriteFile(expSum.KeyMapPath, keyMapBytesOrig, 0o600); err != nil {
			t.Fatalf("restore sealed/arm_key_map.json: %v", err)
		}
	}
	_ = os.Remove(attTestPath)
	clearAttestation(evalDir)

	// 3. F-004: Fail-closed rejection checks using a fresh deep-copied submission and valid attestation per case,
	//    asserting the exact expected error substring for every malformed/forged/unscored submission vector.
	badCases := []struct {
		name    string
		mutate  func(s HumanEvalSubmission) HumanEvalSubmission
		wantErr string
	}{
		{
			name:    "non_human_llm",
			mutate:  func(s HumanEvalSubmission) HumanEvalSubmission { s.EvaluatorType = "llm"; return s },
			wantErr: `evaluator_type must strictly equal "human"`,
		},
		{
			name:    "empty_evaluator_id",
			mutate:  func(s HumanEvalSubmission) HumanEvalSubmission { s.EvaluatorID = "  "; return s },
			wantErr: "evaluator_id is required",
		},
		{
			name:    "bad_timestamp",
			mutate:  func(s HumanEvalSubmission) HumanEvalSubmission { s.EvaluatedAt = "not-a-timestamp"; return s },
			wantErr: "invalid evaluated_at",
		},
		{
			name:    "bad_schema",
			mutate:  func(s HumanEvalSubmission) HumanEvalSubmission { s.SchemaVersion = "human_eval_v99"; return s },
			wantErr: "unsupported schema_version",
		},
		{
			name:    "bad_sha",
			mutate:  func(s HumanEvalSubmission) HumanEvalSubmission { s.PacketSHA256 = "0000deadbeef"; return s },
			wantErr: "does not match canonical packet hash",
		},
		{
			name: "bad_likert_range",
			mutate: func(s HumanEvalSubmission) HumanEvalSubmission {
				s.Scores["recommendation_actionability"] = 6
				return s
			},
			wantErr: "invalid score",
		},
		{
			name:    "bad_verdict",
			mutate:  func(s HumanEvalSubmission) HumanEvalSubmission { s.ItemRatings[0].Verdict = "hallucinated"; return s },
			wantErr: "invalid verdict",
		},
		{
			name:    "unknown_item_ref",
			mutate:  func(s HumanEvalSubmission) HumanEvalSubmission { s.ItemRatings[0].ItemRef = "forged#99"; return s },
			wantErr: "unknown item_ref",
		},
		{
			name: "all_not_applicable_unscored",
			mutate: func(s HumanEvalSubmission) HumanEvalSubmission {
				for k := range s.Scores {
					s.Scores[k] = "not_applicable"
				}
				s.ItemRatings = nil
				return s
			},
			wantErr: "no substantive human ratings",
		},
		{
			name: "identity_only_empty_scores_and_items",
			mutate: func(s HumanEvalSubmission) HumanEvalSubmission {
				s.Scores = map[string]any{}
				s.ItemRatings = nil
				return s
			},
			wantErr: "no substantive human ratings",
		},
	}
	for _, bc := range badCases {
		badPath := writeSubFile(evalDir, "bad_"+bc.name+".json", bc.mutate(newBaseSub()))
		attestDir(evalDir, nil)
		rep, rerr := ImportAndScoreHumanEval(evalDir, 1)
		if rerr == nil {
			t.Fatalf("expected fail-closed error for %s, got nil (report=%+v)", bc.name, rep)
		}
		if !strings.Contains(strings.ToLower(rerr.Error()), strings.ToLower(bc.wantErr)) {
			t.Fatalf("case %s: expected error containing %q, got %q", bc.name, bc.wantErr, rerr.Error())
		}
		_ = os.Remove(badPath)
		clearAttestation(evalDir)
	}

	// 4. Duplicate (evaluator_id, packet_id, blind_arm_id) MUST fail closed with fresh valid submissions.
	pDup1 := writeSubFile(evalDir, "dup1.json", newBaseSub())
	pDup2 := writeSubFile(evalDir, "dup2.json", newBaseSub())
	attestDir(evalDir, []string{"eng_alice"})
	if rep, rerr := ImportAndScoreHumanEval(evalDir, 1); rerr == nil || !strings.Contains(rerr.Error(), "duplicate human evaluation submission") {
		t.Fatalf("expected fail-closed duplicate submission error, got err=%v report=%+v", rerr, rep)
	}
	_ = os.Remove(pDup1)
	_ = os.Remove(pDup2)
	clearAttestation(evalDir)

	// 4b. Verify valid 2-arm export (static_only + single_model) passes bijection + commitment verification cleanly.
	twoArmReport := &IndependentIntelligenceReport{
		EvaluationMode: EvaluationModeIndependentLiveModelAssisted,
		GeneratedAt:    time.Now().UTC(),
		Projects:       sampleReport.Projects[:1],
		ModelAssisted: &ModelAssistedBenchmarkReport{
			Executed:    true,
			SingleModel: sampleReport.ModelAssisted.SingleModel,
		},
	}
	twoArmDir := filepath.Join(t.TempDir(), "human_eval_2arm")
	exp2, err := ExportHumanEvalBlindPackets(twoArmReport, twoArmDir)
	if err != nil {
		t.Fatalf("ExportHumanEvalBlindPackets(2-arm): %v", err)
	}
	if len(exp2.ArmsIncluded) != 2 {
		t.Fatalf("expected 2 arms included, got %v", exp2.ArmsIncluded)
	}
	pkt2ArmBytes, err := os.ReadFile(filepath.Join(twoArmDir, "packets", "pkt_proj_alpha_go.json"))
	if err != nil {
		t.Fatalf("read 2-arm packet: %v", err)
	}
	var pkt2Arm HumanEvalPacket
	if err := json.Unmarshal(pkt2ArmBytes, &pkt2Arm); err != nil {
		t.Fatalf("unmarshal 2-arm packet: %v", err)
	}
	itemOnlySub := validSub("eng_alice", "2026-12-08T10:00:00Z", pkt2Arm, pkt2Arm.Arms[0].BlindArmID, 4, pkt2Arm.Arms[0].Items[0].ItemRef)
	for k := range itemOnlySub.Scores {
		itemOnlySub.Scores[k] = "not_applicable"
	}
	itemOnlySub.ItemRatings[0].Verdict = "valid_low_value"
	writeSubFile(twoArmDir, "alice_2arm.json", itemOnlySub)
	attestDir(twoArmDir, []string{"eng_alice"})
	rep2Arm, err := ImportAndScoreHumanEval(twoArmDir, 1)
	if err != nil {
		t.Fatalf("ImportAndScoreHumanEval(2-arm): %v", err)
	}
	if !rep2Arm.Executed || rep2Arm.ProvenanceMode != HumanEvalProvenanceModeOperatorAttested || rep2Arm.TotalRatedItems != 1 {
		t.Fatalf("unexpected 2-arm human eval report: %+v", rep2Arm)
	}

	// 5. Partial completion (1 rater across 1 packet when minRaters=2) -> Status=partial, InterRaterApplicable=false!
	writeSubFile(evalDir, "alice_p1_a.json", validSub("eng_alice", "2026-12-08T10:00:00Z", pkt1, "arm_a", 4, pkt1.Arms[0].Items[0].ItemRef))
	attestDir(evalDir, []string{"eng_alice", "eng_bob"})
	partialRep, err := ImportAndScoreHumanEval(evalDir, 2)
	if err != nil {
		t.Fatalf("ImportAndScoreHumanEval(partial): %v", err)
	}
	if !partialRep.Executed || partialRep.Status != "partial" || partialRep.InterRaterApplicable || partialRep.UniqueEvaluators != 1 || partialRep.HumanLoggedFNCount != 1 {
		t.Fatalf("unexpected partial human eval report: %+v", partialRep)
	}
	if partialRep.ProvenanceMode != HumanEvalProvenanceModeOperatorAttested || partialRep.AttestedBy != "ops_lead" || partialRep.AttestedAt == "" || !partialRep.EnrolledRosterUsed {
		t.Fatalf("expected operator-attested provenance metadata on partial report, got %+v", partialRep)
	}

	// 6. Complete multi-rater unblinding across ALL packets -> Status=completed, InterRaterApplicable=true, exact unblinding & agreement!
	writeSubFile(evalDir, "bob_p1_a.json", validSub("eng_bob", "2026-12-08T10:05:00Z", pkt1, "arm_a", 5, pkt1.Arms[0].Items[0].ItemRef))
	writeSubFile(evalDir, "alice_p2_b.json", validSub("eng_alice", "2026-12-08T10:10:00Z", pkt2, "arm_b", 3, pkt2.Arms[1].Items[0].ItemRef))
	writeSubFile(evalDir, "bob_p2_b.json", validSub("eng_bob", "2026-12-08T10:15:00Z", pkt2, "arm_b", 3, pkt2.Arms[1].Items[0].ItemRef))
	attestDir(evalDir, []string{"eng_alice", "eng_bob"})

	fullRep, err := ImportAndScoreHumanEval(evalDir, 2)
	if err != nil {
		t.Fatalf("ImportAndScoreHumanEval(completed): %v", err)
	}
	if !fullRep.Executed || fullRep.Status != "completed" || fullRep.UniqueEvaluators != 2 || fullRep.SubmissionsCount != 4 || fullRep.TotalRatedItems != 4 || fullRep.HumanLoggedFNCount != 4 {
		t.Fatalf("unexpected completed human eval report: %+v", fullRep)
	}
	if fullRep.ProvenanceMode != HumanEvalProvenanceModeOperatorAttested || fullRep.AttestedBy != "ops_lead" || fullRep.AttestedAt == "" || !fullRep.EnrolledRosterUsed {
		t.Fatalf("expected operator-attested provenance metadata on completed report, got %+v", fullRep)
	}
	if !fullRep.InterRaterApplicable {
		t.Fatalf("expected InterRaterApplicable=true across overlapping raters, got false")
	}
	// On pkt1: 4 vs 5 across 4 dims -> 0.75 per dim. On pkt2: 3 vs 3 across 4 dims -> 1.0 per dim. Mean = 0.875.
	if math.Abs(fullRep.InterRaterAgreement-0.875) > 1e-6 {
		t.Fatalf("expected InterRaterAgreement=0.875, got %.6f", fullRep.InterRaterAgreement)
	}
	if !slices.Equal(fullRep.EvaluatedProjectIDs, []string{"proj_alpha_go", "proj_beta_py"}) {
		t.Fatalf("unexpected EvaluatedProjectIDs: %v", fullRep.EvaluatedProjectIDs)
	}
	if len(fullRep.ByCohort["external_repos"].MeanScores) == 0 || len(fullRep.ByCohort["curated_fixtures"].MeanScores) == 0 {
		t.Fatalf("expected both external_repos and curated_fixtures cohort scores populated, got %+v", fullRep.ByCohort)
	}
	if fullRep.SubmissionSetDigest == "" {
		t.Fatalf("expected non-empty SubmissionSetDigest")
	}
}

func TestPhase8IndependentReportNewMetricsAndAntiFabricationDisclosures(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping heavy full-corpus benchmark/E2E in -short mode; covered by linux-full & ci-full")
	}
	report := sharedPhase7IndependentReport(t)
	if len(report.Projects) != 12 {
		t.Fatalf("expected 12 independent projects, got %d", len(report.Projects))
	}

	// Verify ImplicitGap*, BlastRadiusPrecision*, FindingLevelFP/FN, EmittedFindings, and CostPerUseful*
	// across aggregate and external OSS cohort.
	if report.ExternalRepos == nil || !report.ExternalRepos.ImplicitGapApplicable || report.ExternalRepos.ImplicitGapRecall <= 0 {
		t.Fatalf("expected non-zero ImplicitGapRecall on ExternalRepos (11_ext_go_asynq & 12_ext_py_httpx), got %+v", report.ExternalRepos)
	}
	if !report.BlastRadiusPrecisionApplicable || report.BlastRadiusPrecision <= 0 {
		t.Fatalf("expected BlastRadiusPrecisionApplicable=true and > 0, got app=%t prec=%.3f", report.BlastRadiusPrecisionApplicable, report.BlastRadiusPrecision)
	}
	if report.FindingLevelFPCount < 0 || report.FindingLevelFNCount < 0 {
		t.Fatalf("unexpected negative finding counts: FP=%d FN=%d", report.FindingLevelFPCount, report.FindingLevelFNCount)
	}
	if !report.CostPerUsefulApplicable || report.CostPerUsefulRecommendation != 0.0 {
		t.Fatalf("expected offline static CostPerUsefulApplicable=true CostPerUsefulRecommendation=0.0, got app=%t cost=%.6f",
			report.CostPerUsefulApplicable, report.CostPerUsefulRecommendation)
	}
	for _, p := range report.Projects {
		if len(p.EmittedFindings) != p.EmittedRecommendations {
			t.Fatalf("project %s: len(EmittedFindings)=%d != EmittedRecommendations=%d",
				p.ProjectID, len(p.EmittedFindings), p.EmittedRecommendations)
		}
	}

	// Verify WorkflowAccuracy and CodingTaskQuality attachments.
	if report.WorkflowAccuracy == nil || report.WorkflowAccuracy.Aggregate.ExternalOSSSlicesEvaluated != 5 || report.WorkflowAccuracy.Aggregate.AbsenceConfirmedViolations != 0 {
		t.Fatalf("unexpected attached WorkflowAccuracy: %+v", report.WorkflowAccuracy)
	}
	if report.CodingTaskQuality == nil || report.CodingTaskQuality.TasksEvaluated != 2 || report.CodingTaskQuality.TasksVerified != 1 || !report.CodingTaskQuality.NegativeControlCaught {
		t.Fatalf("unexpected attached CodingTaskQuality: %+v", report.CodingTaskQuality)
	}

	// Verify offline 3-arm skip disclosures (SingleModel & MultiModel explicitly not executed).
	if report.ModelAssisted == nil || report.ModelAssisted.Executed {
		t.Fatalf("expected offline ModelAssisted.Executed=false, got %+v", report.ModelAssisted)
	}
	if report.ModelAssisted.SingleModel == nil || report.ModelAssisted.SingleModel.Executed || report.ModelAssisted.SingleModel.SkipReason != "offline_static_only_mode" {
		t.Fatalf("expected offline SingleModel skip disclosure, got %+v", report.ModelAssisted.SingleModel)
	}
	if report.ModelAssisted.MultiModel == nil || report.ModelAssisted.MultiModel.Executed || report.ModelAssisted.MultiModel.SkipReason != "offline_static_only_mode" {
		t.Fatalf("expected offline MultiModel skip disclosure, got %+v", report.ModelAssisted.MultiModel)
	}

	// Verify 11_ext_go_asynq and 12_ext_py_httpx carry authentic pinned OSS metadata and non-trivial targets.
	byID := make(map[string]IndependentProjectResult, len(report.Projects))
	for _, p := range report.Projects {
		byID[p.ProjectID] = p
	}
	for _, extID := range []string{"11_ext_go_asynq", "12_ext_py_httpx"} {
		p, ok := byID[extID]
		if !ok {
			t.Fatalf("missing external OSS project %q", extID)
		}
		if !p.IsExternalOSSSlice || p.UpstreamRepo == "" || p.UpstreamCommit == "" || p.License == "" {
			t.Fatalf("project %s missing OSS attribution metadata: %+v", extID, p)
		}
		if p.ImplicitGapsTotal == 0 || p.FunctionalGapsTotal == 0 || p.ImplicitGapsMatched != p.ImplicitGapsTotal {
			t.Fatalf("project %s expected non-trivial implicit & functional coverage, got implicit=%d/%d func=%d/%d",
				extID, p.ImplicitGapsMatched, p.ImplicitGapsTotal, p.FunctionalGapsMatched, p.FunctionalGapsTotal)
		}
	}
}
