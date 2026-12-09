package eval

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"crossverify/internal/types"
)

func TestPhase9WorkflowAccuracySuitePerLanguageAndRealWorldPatterns(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	indDir := filepath.Join(repoRoot, "testdata", "benchmarks_independent")

	rep, err := RunWorkflowAccuracySuite(indDir)
	if err != nil {
		t.Fatalf("RunWorkflowAccuracySuite: %v", err)
	}
	if rep == nil {
		t.Fatal("expected non-nil WorkflowAccuracyReport")
	}

	builtInCount := 0
	patternKinds := map[string]map[string]int{}
	for _, c := range rep.Cases {
		if c.SourceCohort == "benchmark_suite" {
			builtInCount++
		}
		if c.PatternTag != "" {
			if patternKinds[c.PatternTag] == nil {
				patternKinds[c.PatternTag] = map[string]int{}
			}
			patternKinds[c.PatternTag][c.Kind]++
		}
		if len(c.AbstentionFailures) > 0 {
			t.Errorf("case %s failed scoped abstention assertions: %v", c.CaseID, c.AbstentionFailures)
		}
		if c.FP > 0 || c.FN > 0 && c.AbstentionCount == 0 {
			t.Logf("  case=%-44s lang=%-10s pattern=%-24s kind=%-19s tp=%d fp=%d fn=%d abst=%d abst_assert=%d/%d",
				c.CaseID, c.Language, c.PatternTag, c.Kind, c.TP, c.FP, c.FN, c.AbstentionCount,
				c.AbstentionAssertionsPassed, c.AbstentionAssertionsTotal)
		}
	}

	t.Logf("PHASE 9 WORKFLOW AGGREGATE: total=%d builtin=%d ext=%d TP=%d FP=%d FN=%d abst=%d abst_assert=%d/%d scoped_viol=%d abs_conf_viol=%d prec=%.3f rec_all=%.3f rec_eval=%.3f fpr=%.3f",
		rep.Aggregate.TotalCases, builtInCount, rep.Aggregate.ExternalOSSSlicesEvaluated,
		rep.Aggregate.TP, rep.Aggregate.FP, rep.Aggregate.FN, rep.Aggregate.AbstentionCount,
		rep.AbstentionAssertionsPassed, rep.AbstentionAssertionsTotal,
		rep.ScopedSuppressedGapViolations, rep.Aggregate.AbsenceConfirmedViolations,
		rep.Aggregate.Precision, rep.Aggregate.RecallOverAllPositives, rep.Aggregate.RecallOverEvaluatedPositives, rep.Aggregate.FalsePositiveRate)

	if builtInCount < 24 {
		t.Fatalf("expected >= 24 built-in benchmark cases, got %d", builtInCount)
	}
	if rep.Aggregate.ExternalOSSSlicesEvaluated != 5 {
		t.Fatalf("expected 5 pinned external OSS slices preserved, got %d", rep.Aggregate.ExternalOSSSlicesEvaluated)
	}

	// Verify all 4 canonical languages populated in ByLanguage with applicability flags and zero violations.
	for _, lang := range []string{"go", "typescript", "python", "polyglot"} {
		lm, ok := rep.ByLanguage[lang]
		if !ok {
			t.Fatalf("missing ByLanguage entry for %q", lang)
		}
		t.Logf("  lang=%-10s cases=%2d pos=%2d eval=%2d neg=%2d TP=%2d FP=%d FN=%2d abst=%2d abst_assert=%2d/%2d scoped_viol=%d abs_viol=%d prec=%.3f(app=%t) rec_eval=%.3f(app=%t) fpr=%.3f(app=%t) fnr=%.3f(app=%t)",
			lang, lm.TotalCases, lm.PositivesTotal, lm.PositivesEvaluated, lm.NegativesTotal,
			lm.TP, lm.FP, lm.FN, lm.AbstentionCount,
			lm.AbstentionAssertionsPassed, lm.AbstentionAssertionsTotal,
			lm.ScopedSuppressedGapViolations, lm.AbsenceConfirmedViolations,
			lm.Precision, lm.PrecisionApplicable, lm.RecallOverEvaluatedPositives, lm.RecallApplicable,
			lm.FalsePositiveRate, lm.FPRateApplicable, lm.FalseNegativeRate, lm.FNRateApplicable)
		if lm.TotalCases == 0 {
			t.Fatalf("language %q has 0 cases", lang)
		}
		if !lm.PrecisionApplicable || !lm.RecallApplicable || !lm.FPRateApplicable || !lm.FNRateApplicable {
			t.Fatalf("language %q missing applicable metrics: prec=%t rec=%t fpr=%t fnr=%t",
				lang, lm.PrecisionApplicable, lm.RecallApplicable, lm.FPRateApplicable, lm.FNRateApplicable)
		}
		if lm.AbsenceConfirmedViolations != 0 {
			t.Fatalf("language %q had %d AbsenceConfirmedViolations, want 0", lang, lm.AbsenceConfirmedViolations)
		}
		if lm.ScopedSuppressedGapViolations != 0 {
			t.Fatalf("language %q had %d ScopedSuppressedGapViolations, want 0", lang, lm.ScopedSuppressedGapViolations)
		}
		if lm.AbstentionAssertionsTotal > 0 && lm.AbstentionAssertionsPassed != lm.AbstentionAssertionsTotal {
			t.Fatalf("language %q failed abstention assertions: %d/%d", lang, lm.AbstentionAssertionsPassed, lm.AbstentionAssertionsTotal)
		}
	}

	// Verify all 7 detectors populated in ByDetector with zero absence CONFIRMED violations.
	for _, kind := range types.AllBusinessWorkflowGapKinds() {
		dm, ok := rep.ByDetector[string(kind)]
		if !ok {
			t.Fatalf("missing ByDetector entry for %s", kind)
		}
		t.Logf("  detector=%-28s pos=%2d eval=%2d neg=%2d TP=%2d FP=%d FN=%2d abst=%2d prec=%.3f rec_eval=%.3f fpr=%.3f abs_viol=%d",
			kind, dm.PositivesTotal, dm.PositivesEvaluated, dm.NegativesTotal,
			dm.TP, dm.FP, dm.FN, dm.AbstentionCount, dm.Precision, dm.RecallOverEvaluatedPositives, dm.FalsePositiveRate, dm.AbsenceConfirmedViolations)
		if dm.PositivesTotal == 0 || dm.NegativesTotal == 0 {
			t.Fatalf("detector %s requires positives and negatives, got pos=%d neg=%d", kind, dm.PositivesTotal, dm.NegativesTotal)
		}
		if dm.AbsenceConfirmedViolations != 0 {
			t.Fatalf("detector %s emitted %d absence CONFIRMED violations", kind, dm.AbsenceConfirmedViolations)
		}
	}

	// Verify ALL 8 real-world patterns are represented with paired positive controls AND protective controls.
	wantPatterns := []string{
		"orm_hook",
		"dependency_injection",
		"async_consumer",
		"cross_service",
		"event_driven",
		"framework_lifecycle",
		"dynamic_routing",
		"cross_language_transaction",
	}
	for _, pat := range wantPatterns {
		counts := patternKinds[pat]
		if counts["positive"] == 0 {
			t.Fatalf("real-world pattern %q missing paired positive control case (counts=%+v)", pat, counts)
		}
		if counts["abstention_boundary"]+counts["negative_control"] == 0 {
			t.Fatalf("real-world pattern %q missing clean or abstention control case (counts=%+v)", pat, counts)
		}
	}

	// Strict global invariants.
	if rep.AbstentionAssertionsTotal <= 0 {
		t.Fatalf("expected AbstentionAssertionsTotal > 0, got %d", rep.AbstentionAssertionsTotal)
	}
	if rep.AbstentionAssertionsPassed != rep.AbstentionAssertionsTotal {
		t.Fatalf("expected AbstentionAssertionsPassed (%d) == AbstentionAssertionsTotal (%d)", rep.AbstentionAssertionsPassed, rep.AbstentionAssertionsTotal)
	}
	if rep.ScopedSuppressedGapViolations != 0 {
		t.Fatalf("expected ScopedSuppressedGapViolations == 0, got %d", rep.ScopedSuppressedGapViolations)
	}
	if rep.Aggregate.AbsenceConfirmedViolations != 0 {
		t.Fatalf("expected AbsenceConfirmedViolations == 0, got %d", rep.Aggregate.AbsenceConfirmedViolations)
	}
	if rep.Aggregate.Precision < 0.90 {
		t.Fatalf("expected aggregate Precision >= 0.90, got %.3f (TP=%d FP=%d)", rep.Aggregate.Precision, rep.Aggregate.TP, rep.Aggregate.FP)
	}
	if rep.Aggregate.RecallOverEvaluatedPositives < 0.90 {
		t.Fatalf("expected RecallOverEvaluatedPositives >= 0.90, got %.3f", rep.Aggregate.RecallOverEvaluatedPositives)
	}
	if rep.Aggregate.FalsePositiveRate > 0.05 {
		t.Fatalf("expected FalsePositiveRate <= 0.05, got %.3f", rep.Aggregate.FalsePositiveRate)
	}
}

func TestPhase9LanguageMetricsJSONUnconditionalFlagsAndScopedAbstentionViolationDetection(t *testing.T) {
	// 1. Verify LanguageAccuracyMetrics unconditionally serializes applicability booleans & zero counters.
	zeroLM := buildLanguageAccuracyMetrics("go", nil)
	raw, err := json.Marshal(zeroLM)
	if err != nil {
		t.Fatalf("json.Marshal(zeroLM): %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal(zeroLM): %v", err)
	}
	for _, boolField := range []string{
		"precision_applicable",
		"recall_applicable",
		"fp_rate_applicable",
		"fn_rate_applicable",
	} {
		v, ok := decoded[boolField]
		if !ok || v != false {
			t.Fatalf("expected %s:false unconditionally emitted in JSON, got ok=%t val=%v", boolField, ok, v)
		}
	}
	for _, intField := range []string{
		"abstention_assertions_total",
		"abstention_assertions_passed",
		"scoped_suppressed_gap_violations",
		"absence_confirmed_violations",
	} {
		if _, ok := decoded[intField]; !ok {
			t.Fatalf("expected %s unconditionally emitted in JSON: %s", intField, string(raw))
		}
	}

	// 2. Verify scoped abstention enforcement actively fails when a suppressed gap IS emitted!
	accMap := make(map[types.BusinessWorkflowGapKind]*detectorAccum)
	for _, k := range types.AllBusinessWorkflowGapKinds() {
		accMap[k] = &detectorAccum{}
	}
	la := &langAccum{}
	violatingCase := WorkflowOracleCase{
		CaseID:       "wf_synthetic_scoped_violation",
		Language:     "go",
		Kind:         "abstention_boundary",
		SourceCohort: "benchmark_suite",
		Files: map[string]string{
			"go.mod": "module example.com/viol\n\ngo 1.22\n",
			"orders/order.go": `package orders
type OrderStatus string
const (
	StatusPending  OrderStatus = "pending"
	StatusPaid     OrderStatus = "paid"
	StatusRefunded OrderStatus = "refunded"
)
type Order struct{ Status OrderStatus }
func CreateOrder() *Order { return &Order{Status: StatusPending} }
func MarkPaid(o *Order)   { o.Status = StatusPaid }
`,
		},
		ExpectAbstentions: []WorkflowAbstentionExpectation{
			{
				DetectorKind: string(types.WorkflowGapMissingStateTransition),
				Path:         "orders/order.go",
				Entity:       "OrderStatus",
			},
		},
	}
	res, _, err := evaluateWorkflowOracleCase("", violatingCase, accMap, la)
	if err != nil {
		t.Fatalf("evaluateWorkflowOracleCase: %v", err)
	}
	if res.AbstentionAssertionsTotal != 1 || res.AbstentionAssertionsPassed != 0 || res.ScopedSuppressedGapViolations != 1 {
		t.Fatalf("expected scoped abstention check to catch violation (total=1 passed=0 viol=1), got %+v", res)
	}
}
