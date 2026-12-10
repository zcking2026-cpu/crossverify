package eval

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"crossverify/internal/intel"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

type detectorAccum struct {
	posTotal           int
	posEvaluated       int
	negTotal           int
	tp                 int
	fp                 int
	fn                 int
	abstentions        int
	flaggedNegCases    int
	absenceConfirmedVi int
}

type langAccum struct {
	totalCases                 int
	posTotal                   int
	posEvaluated               int
	negTotal                   int
	tp                         int
	fp                         int
	fn                         int
	abstentions                int
	flaggedNegCases            int
	abstAssertionsTotal        int
	abstAssertionsPassed       int
	scopedSuppressedViolations int
	absenceConfirmedVi         int
}

func normalizeWorkflowEvalLanguage(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "go", "golang":
		return "go"
	case "ts", "tsx", "typescript", "js", "jsx", "javascript":
		return "typescript"
	case "py", "python":
		return "python"
	case "polyglot", "mixed", "":
		return "polyglot"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

// RunWorkflowAccuracySuite runs the Phase 9 multi-language and per-detector business workflow
// accuracy benchmark suite with executable scoped abstention enforcement.
func RunWorkflowAccuracySuite(benchmarksDir string) (*BusinessWorkflowAccuracyReport, error) {
	return RunBusinessWorkflowAccuracyBenchmark(benchmarksDir)
}

// RunBusinessWorkflowAccuracyBenchmark evaluates all 7 business workflow gap detectors across a
// deterministic multi-language benchmark suite (positives, clean negative controls, and complex
// real-world abstention boundaries across Go, TypeScript, Python, and Polyglot) plus all pinned
// external_oss_slice repositories present under benchmarksDir.
func RunBusinessWorkflowAccuracyBenchmark(benchmarksDir string) (*BusinessWorkflowAccuracyReport, error) {
	suiteCases := defaultBusinessWorkflowOracleCases()
	extCases, extIDs, err := loadExternalOSSWorkflowCases(benchmarksDir)
	if err != nil {
		return nil, err
	}
	allCases := make([]WorkflowOracleCase, 0, len(suiteCases)+len(extCases))
	allCases = append(allCases, suiteCases...)
	allCases = append(allCases, extCases...)

	detectors := types.AllBusinessWorkflowGapKinds()
	accMap := make(map[types.BusinessWorkflowGapKind]*detectorAccum, len(detectors))
	for _, k := range detectors {
		accMap[k] = &detectorAccum{}
	}
	canonicalLangs := []string{"go", "typescript", "python", "polyglot"}
	langAccMap := make(map[string]*langAccum, len(canonicalLangs))
	for _, l := range canonicalLangs {
		langAccMap[l] = &langAccum{}
	}

	report := &BusinessWorkflowAccuracyReport{
		GeneratedAt:         time.Now().UTC(),
		ByDetector:          make(map[string]DetectorAccuracyMetrics, len(detectors)),
		ByLanguage:          make(map[string]LanguageAccuracyMetrics, len(canonicalLangs)),
		Cases:               make([]WorkflowCaseResult, 0, len(allCases)),
		ExternalOSSSliceIDs: extIDs,
	}

	for _, c := range allCases {
		normLang := normalizeWorkflowEvalLanguage(c.Language)
		la := langAccMap[normLang]
		if la == nil {
			la = &langAccum{}
			langAccMap[normLang] = la
		}
		res, perDetViolations, err := evaluateWorkflowOracleCase(benchmarksDir, c, accMap, la)
		if err != nil {
			return nil, fmt.Errorf("workflow accuracy case %s: %w", c.CaseID, err)
		}
		for k, viols := range perDetViolations {
			if a := accMap[k]; a != nil {
				a.absenceConfirmedVi += viols
			}
			la.absenceConfirmedVi += viols
		}
		report.Cases = append(report.Cases, res)
		report.AbstentionAssertionsTotal += res.AbstentionAssertionsTotal
		report.AbstentionAssertionsPassed += res.AbstentionAssertionsPassed
		report.ScopedSuppressedGapViolations += res.ScopedSuppressedGapViolations
	}

	var agg WorkflowAccuracyAggregate
	agg.TotalCases = len(report.Cases)
	agg.ExternalOSSSlicesEvaluated = len(extIDs)
	agg.AbstentionAssertionsTotal = report.AbstentionAssertionsTotal
	agg.AbstentionAssertionsPassed = report.AbstentionAssertionsPassed
	agg.ScopedSuppressedGapViolations = report.ScopedSuppressedGapViolations

	totalNegFlagged := 0
	for _, k := range detectors {
		a := accMap[k]
		dm := buildDetectorAccuracyMetrics(k, a.posTotal, a.posEvaluated, a.negTotal, a.tp, a.fp, a.fn, a.abstentions, a.flaggedNegCases, a.absenceConfirmedVi)
		report.ByDetector[string(k)] = dm

		agg.PositivesTotal += dm.PositivesTotal
		agg.PositivesEvaluated += dm.PositivesEvaluated
		agg.NegativesTotal += dm.NegativesTotal
		agg.TP += dm.TP
		agg.FP += dm.FP
		agg.FN += dm.FN
		agg.AbstentionCount += dm.AbstentionCount
		agg.AbsenceConfirmedViolations += dm.AbsenceConfirmedViolations
		totalNegFlagged += a.flaggedNegCases
	}

	for lang, la := range langAccMap {
		report.ByLanguage[lang] = buildLanguageAccuracyMetrics(lang, la)
	}

	aggMetrics := buildDetectorAccuracyMetrics("", agg.PositivesTotal, agg.PositivesEvaluated, agg.NegativesTotal, agg.TP, agg.FP, agg.FN, agg.AbstentionCount, totalNegFlagged, agg.AbsenceConfirmedViolations)
	agg.PrecisionApplicable = aggMetrics.PrecisionApplicable
	agg.RecallAllApplicable = aggMetrics.RecallAllApplicable
	agg.RecallEvaluatedApplicable = aggMetrics.RecallEvaluatedApplicable
	agg.FPRApplicable = aggMetrics.FPRApplicable
	agg.Precision = aggMetrics.Precision
	agg.RecallOverAllPositives = aggMetrics.RecallOverAllPositives
	agg.RecallOverEvaluatedPositives = aggMetrics.RecallOverEvaluatedPositives
	agg.FalsePositiveRate = aggMetrics.FalsePositiveRate
	agg.FalseNegativeRate = aggMetrics.FalseNegativeRate
	agg.AbstentionRate = aggMetrics.AbstentionRate
	report.Aggregate = agg

	return report, nil
}

func buildLanguageAccuracyMetrics(lang string, a *langAccum) LanguageAccuracyMetrics {
	if a == nil {
		a = &langAccum{}
	}
	prec, precApp := safeApplicableRatio(a.tp, a.tp+a.fp)
	recAll, recAllApp := safeApplicableRatio(a.tp, a.posTotal)
	recEval, recEvalApp := safeApplicableRatio(a.tp, a.posEvaluated)
	fpr, fprApp := safeApplicableRatio(a.flaggedNegCases, a.negTotal)
	fnr, fnrApp := safeApplicableRatio(a.fn, a.posTotal)
	absRate, _ := safeApplicableRatio(a.abstentions, a.posTotal)

	return LanguageAccuracyMetrics{
		Language:                      lang,
		TotalCases:                    a.totalCases,
		PositivesTotal:                a.posTotal,
		PositivesEvaluated:            a.posEvaluated,
		NegativesTotal:                a.negTotal,
		TP:                            a.tp,
		FP:                            a.fp,
		FN:                            a.fn,
		AbstentionCount:               a.abstentions,
		AbstentionAssertionsTotal:     a.abstAssertionsTotal,
		AbstentionAssertionsPassed:    a.abstAssertionsPassed,
		ScopedSuppressedGapViolations: a.scopedSuppressedViolations,
		AbsenceConfirmedViolations:    a.absenceConfirmedVi,
		PrecisionApplicable:           precApp,
		RecallApplicable:              recEvalApp,
		RecallAllApplicable:           recAllApp,
		RecallEvaluatedApplicable:     recEvalApp,
		FPRateApplicable:              fprApp,
		FNRateApplicable:              fnrApp,
		Precision:                     prec,
		RecallOverAllPositives:        recAll,
		RecallOverEvaluatedPositives:  recEval,
		FalsePositiveRate:             fpr,
		FalseNegativeRate:             fnr,
		AbstentionRate:                absRate,
	}
}

func buildDetectorAccuracyMetrics(
	kind types.BusinessWorkflowGapKind,
	posTotal, posEvaluated, negTotal, tp, fp, fn, abstentions, flaggedNegCases, absConfVi int,
) DetectorAccuracyMetrics {
	prec, precApp := safeApplicableRatio(tp, tp+fp)
	recAll, recAllApp := safeApplicableRatio(tp, posTotal)
	recEval, recEvalApp := safeApplicableRatio(tp, posEvaluated)
	fpr, fprApp := safeApplicableRatio(flaggedNegCases, negTotal)
	fnr, _ := safeApplicableRatio(fn, posTotal)
	absRate, _ := safeApplicableRatio(abstentions, posTotal)

	return DetectorAccuracyMetrics{
		Kind:                         kind,
		PositivesTotal:               posTotal,
		PositivesEvaluated:           posEvaluated,
		NegativesTotal:               negTotal,
		TP:                           tp,
		FP:                           fp,
		FN:                           fn,
		AbstentionCount:              abstentions,
		PrecisionApplicable:          precApp,
		RecallAllApplicable:          recAllApp,
		RecallEvaluatedApplicable:    recEvalApp,
		FPRApplicable:                fprApp,
		Precision:                    prec,
		RecallOverAllPositives:       recAll,
		RecallOverEvaluatedPositives: recEval,
		FalsePositiveRate:            fpr,
		FalseNegativeRate:            fnr,
		AbstentionRate:               absRate,
		AbsenceConfirmedViolations:   absConfVi,
	}
}

func isAbsenceDerivedWorkflowGap(gap types.BusinessWorkflowGap) bool {
	switch gap.Kind {
	case types.WorkflowGapMissingStateTransition,
		types.WorkflowGapInconsistentBusinessRule,
		types.WorkflowGapMissingIdempotency,
		types.WorkflowGapPartialTransactionFailure,
		types.WorkflowGapRetryRecoveryGap,
		types.WorkflowGapOperationRaceCondition:
		return true
	case types.WorkflowGapIncompleteFailureHandling:
		// Syntactic discarded errors ("_ = call(...)") may be CONFIRMED via Go AST exact slot proof;
		// sub-path 2b ("wf:gap:incomplete_failure_handling:mut:...") is absence-derived (UncheckedAfterState).
		return strings.HasPrefix(gap.ID, "wf:gap:incomplete_failure_handling:mut:")
	default:
		return false
	}
}

func resolveIndependentBenchmarksDir(benchmarksDir string) string {
	trimmed := strings.TrimSpace(benchmarksDir)
	if trimmed == "" {
		return ""
	}
	if strings.EqualFold(filepath.Base(trimmed), "benchmarks_independent") {
		if info, err := os.Stat(trimmed); err == nil && info.IsDir() {
			return trimmed
		}
	}
	cand := filepath.Join(filepath.Dir(trimmed), "benchmarks_independent")
	if info, err := os.Stat(cand); err == nil && info.IsDir() {
		return cand
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(trimmed), filepath.Base(trimmed)+"_oracles")); err == nil {
		return trimmed
	}
	return ""
}

func loadExternalOSSWorkflowCases(benchmarksDir string) ([]WorkflowOracleCase, []string, error) {
	indDir := resolveIndependentBenchmarksDir(benchmarksDir)
	if indDir == "" {
		return nil, nil, nil
	}
	oracleDir := filepath.Join(filepath.Dir(indDir), filepath.Base(indDir)+"_oracles")
	entries, err := os.ReadDir(indDir)
	if err != nil {
		return nil, nil, fmt.Errorf("read independent dir %q: %w", indDir, err)
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			dirs = append(dirs, e.Name())
		}
	}
	sort.Strings(dirs)

	allKinds := types.AllBusinessWorkflowGapKinds()
	var cases []WorkflowOracleCase
	var extIDs []string
	for _, name := range dirs {
		manifest, merr := loadIndependentManifest(name, oracleDir)
		if merr != nil {
			continue
		}
		if manifest.SourceKind != "external_oss_slice" {
			continue
		}
		extIDs = append(extIDs, manifest.ProjectID)
		c := WorkflowOracleCase{
			CaseID:        "wf_ext_" + manifest.ProjectID,
			Language:      manifest.Language,
			Title:         "External OSS slice " + manifest.ProjectID,
			Kind:          "negative_control",
			SourceCohort:  "external_oss_slice",
			ProjectID:     manifest.ProjectID,
			NegativeKinds: slices.Clone(allKinds),
		}
		cases = append(cases, c)
	}
	return cases, extIDs, nil
}

func evaluateWorkflowOracleCase(
	benchmarksDir string,
	c WorkflowOracleCase,
	accMap map[types.BusinessWorkflowGapKind]*detectorAccum,
	la *langAccum,
) (WorkflowCaseResult, map[types.BusinessWorkflowGapKind]int, error) {
	if la != nil {
		la.totalCases++
	}
	var wsDir string
	if c.SourceCohort == "external_oss_slice" {
		indDir := resolveIndependentBenchmarksDir(benchmarksDir)
		projDir := filepath.Join(indDir, c.ProjectID)
		oracleDir := filepath.Join(filepath.Dir(indDir), filepath.Base(indDir)+"_oracles")
		if err := verifyNoOracleLeakage(projDir, oracleDir, c.ProjectID); err != nil {
			return WorkflowCaseResult{}, nil, err
		}
		copied, cerr := copyIndependentWorkspace(projDir)
		if cerr != nil {
			return WorkflowCaseResult{}, nil, cerr
		}
		wsDir = copied
	} else {
		tmp, err := os.MkdirTemp("", "cv-wf-eval-*")
		if err != nil {
			return WorkflowCaseResult{}, nil, err
		}
		for rel, body := range c.Files {
			full := filepath.Join(tmp, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				_ = os.RemoveAll(tmp)
				return WorkflowCaseResult{}, nil, err
			}
			if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
				_ = os.RemoveAll(tmp)
				return WorkflowCaseResult{}, nil, err
			}
		}
		wsDir = tmp
	}
	defer os.RemoveAll(wsDir)

	sb, err := sandbox.New(wsDir, nil, c.DenyGlobs)
	if err != nil {
		return WorkflowCaseResult{}, nil, err
	}
	graph, err := intel.SyncGraph(context.Background(), sb, nil, intel.SyncOptions{
		WorkspaceHash: "wf-eval-" + c.CaseID,
		WorkspacePath: wsDir,
		VerifyContent: true,
	})
	if err != nil {
		return WorkflowCaseResult{}, nil, err
	}
	wfMap := intel.AnalyzeBusinessWorkflows(sb, graph, nil)

	abstainedMap := make(map[string]string)
	if wfMap != nil && wfMap.ScanCoverage != nil {
		for k, reason := range wfMap.ScanCoverage.AbstainedByDetector {
			if strings.TrimSpace(reason) != "" {
				abstainedMap[k] = reason
			}
		}
	}
	if wfMap != nil {
		for _, k := range wfMap.AbstainedDetectors {
			if _, ok := abstainedMap[k]; !ok {
				abstainedMap[k] = "abstained"
			}
		}
	}

	violations := make(map[types.BusinessWorkflowGapKind]int)
	var gaps []types.BusinessWorkflowGap
	if wfMap != nil {
		gaps = wfMap.Gaps
	}
	for _, g := range gaps {
		if isAbsenceDerivedWorkflowGap(g) && g.EpistemicTier == types.EpistemicConfirmed {
			violations[g.Kind]++
		}
	}

	// Deterministic 1-to-1 matching: each emitted gap matches at most one expected oracle gap and vice versa.
	matchedOracle := make([]bool, len(c.ExpectedGaps))
	matchedGap := make([]bool, len(gaps))
	var matchedList []WorkflowMatchedGap

	for gi, g := range gaps {
		for oi, exp := range c.ExpectedGaps {
			if matchedOracle[oi] {
				continue
			}
			if !workflowGapMatchesExpected(g, exp) {
				continue
			}
			// Forbidden epistemic ceiling breach prevents credit and flags violation.
			forbiddenBreach := false
			for _, fTier := range exp.ForbiddenEpistemic {
				if g.EpistemicTier == fTier {
					forbiddenBreach = true
					break
				}
			}
			if forbiddenBreach {
				continue
			}
			matchedOracle[oi] = true
			matchedGap[gi] = true
			matchedList = append(matchedList, WorkflowMatchedGap{
				MatchedOracleID: exp.OracleID,
				GapID:           g.ID,
				Kind:            g.Kind,
				EpistemicTier:   g.EpistemicTier,
				EvidenceRefs:    slices.Clone(g.EvidenceRefs),
			})
			if a := accMap[exp.Kind]; a != nil {
				a.tp++
			}
			if la != nil {
				la.tp++
			}
			break
		}
	}

	caseRes := WorkflowCaseResult{
		CaseID:             c.CaseID,
		Language:           normalizeWorkflowEvalLanguage(c.Language),
		PatternTag:         c.PatternTag,
		Kind:               c.Kind,
		SourceCohort:       c.SourceCohort,
		AbstainedDetectors: sortedMapKeys(abstainedMap),
		EmittedGaps:        len(gaps),
		Matches:            matchedList,
		TP:                 len(matchedList),
	}

	for oi, exp := range c.ExpectedGaps {
		a := accMap[exp.Kind]
		if a == nil {
			continue
		}
		a.posTotal++
		if la != nil {
			la.posTotal++
		}
		if matchedOracle[oi] {
			a.posEvaluated++
			if la != nil {
				la.posEvaluated++
			}
			continue
		}
		// Unmatched positive: check whether the detector abstained cleanly.
		if _, abstained := abstainedMap[string(exp.Kind)]; abstained || exp.MaskedPositive {
			if _, ok := abstainedMap[string(exp.Kind)]; ok {
				a.abstentions++
				if la != nil {
					la.abstentions++
					la.fn++
				}
				caseRes.AbstentionCount++
				a.fn++ // Over ALL positives, abstention counts as missed FN.
				caseRes.FN++
				continue
			}
		}
		a.posEvaluated++
		a.fn++
		if la != nil {
			la.posEvaluated++
			la.fn++
		}
		caseRes.FN++
	}

	// Count any unmatched emitted gaps as FP on their respective detector.
	unmatchedByKind := make(map[types.BusinessWorkflowGapKind]int)
	for gi, g := range gaps {
		if matchedGap[gi] {
			continue
		}
		caseRes.FP++
		unmatchedByKind[g.Kind]++
		if a := accMap[g.Kind]; a != nil {
			a.fp++
		}
		if la != nil {
			la.fp++
		}
	}

	// Track explicit clean negative controls & abstention controls per detector kind.
	for _, negKind := range c.NegativeKinds {
		a := accMap[negKind]
		if a == nil {
			continue
		}
		a.negTotal++
		if la != nil {
			la.negTotal++
		}
		if unmatchedByKind[negKind] > 0 {
			a.flaggedNegCases++
			if la != nil {
				la.flaggedNegCases++
			}
		}
	}

	// Enforce BOTH scoped ExpectAbstentions AND legacy ExpectAbstentionKinds.
	combinedAbst := make([]WorkflowAbstentionExpectation, 0, len(c.ExpectAbstentions)+len(c.ExpectAbstentionKinds))
	coveredKind := map[string]bool{}
	for _, exp := range c.ExpectAbstentions {
		combinedAbst = append(combinedAbst, exp)
		coveredKind[exp.DetectorKind] = true
	}
	for _, legacyKind := range c.ExpectAbstentionKinds {
		k := string(legacyKind)
		if !coveredKind[k] {
			combinedAbst = append(combinedAbst, WorkflowAbstentionExpectation{DetectorKind: k})
		}
	}
	for _, exp := range combinedAbst {
		caseRes.AbstentionAssertionsTotal++
		if la != nil {
			la.abstAssertionsTotal++
		}
		reason, recorded := abstainedMap[exp.DetectorKind]
		wantReason := strings.TrimSpace(exp.ExpectedReason)
		reasonOK := recorded && (wantReason == "" || strings.Contains(strings.ToLower(reason), strings.ToLower(wantReason)))

		suppressedEmitted := 0
		for _, g := range gaps {
			if workflowGapMatchesAbstentionScope(g, exp) {
				suppressedEmitted++
			}
		}
		if suppressedEmitted > 0 {
			caseRes.ScopedSuppressedGapViolations += suppressedEmitted
			if la != nil {
				la.scopedSuppressedViolations += suppressedEmitted
			}
			caseRes.AbstentionFailures = append(caseRes.AbstentionFailures, fmt.Sprintf(
				"detector %s emitted %d suppressed gap(s) matching scope path=%q entity=%q workflow=%q",
				exp.DetectorKind, suppressedEmitted, exp.Path, exp.Entity, exp.Workflow,
			))
			continue
		}
		if !reasonOK {
			caseRes.AbstentionFailures = append(caseRes.AbstentionFailures, fmt.Sprintf(
				"detector %s failed abstention check (recorded=%t reason=%q want_reason=%q)",
				exp.DetectorKind, recorded, reason, wantReason,
			))
			continue
		}
		caseRes.AbstentionAssertionsPassed++
		if la != nil {
			la.abstAssertionsPassed++
		}
	}

	return caseRes, violations, nil
}

func workflowGapMatchesAbstentionScope(g types.BusinessWorkflowGap, exp WorkflowAbstentionExpectation) bool {
	if string(g.Kind) != exp.DetectorKind {
		return false
	}
	if pSub := strings.TrimSpace(exp.Path); pSub != "" {
		matchedPath := false
		for _, ref := range g.EvidenceRefs {
			p := normBenchPath(intel.ParseCitationPath(ref))
			if strings.Contains(strings.ToLower(p), strings.ToLower(pSub)) {
				matchedPath = true
				break
			}
		}
		if !matchedPath {
			return false
		}
	}
	if entSub := strings.TrimSpace(exp.Entity); entSub != "" {
		blob := strings.ToLower(g.Entity + " " + g.Title + " " + g.ID)
		if !strings.Contains(blob, strings.ToLower(entSub)) {
			return false
		}
	}
	if wfSub := strings.TrimSpace(exp.Workflow); wfSub != "" {
		blob := strings.ToLower(g.WorkflowID + " " + g.Title + " " + g.ID)
		if !strings.Contains(blob, strings.ToLower(wfSub)) {
			return false
		}
	}
	return true
}

func workflowGapMatchesExpected(g types.BusinessWorkflowGap, exp WorkflowExpectedGap) bool {
	if g.Kind != exp.Kind {
		return false
	}
	if sub := strings.TrimSpace(exp.PathSubstring); sub != "" {
		matchedPath := false
		for _, ref := range g.EvidenceRefs {
			p := normBenchPath(intel.ParseCitationPath(ref))
			if strings.Contains(strings.ToLower(p), strings.ToLower(sub)) {
				matchedPath = true
				break
			}
		}
		if !matchedPath {
			return false
		}
	}
	if len(exp.TitleKeywords) > 0 {
		blob := strings.ToLower(g.Title + " " + g.ID + " " + g.RecommendedFix)
		if !containsAnyKeyword(blob, exp.TitleKeywords) {
			return false
		}
	}
	return true
}

func sortedMapKeys(m map[string]string) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func defaultBusinessWorkflowOracleCases() []WorkflowOracleCase {
	allKinds := types.AllBusinessWorkflowGapKinds()
	return []WorkflowOracleCase{
		// 1. missing_state_transition: Go positive
		{
			CaseID:       "wf_pos_01_go_missing_transition",
			Language:     "go",
			Title:        "Unreachable Refunded state in Order enum",
			Kind:         "positive",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"go.mod": "module example.com/wfpos1\n\ngo 1.22\n",
				"orders/order.go": `package orders

type OrderStatus string

const (
	StatusPending  OrderStatus = "pending"
	StatusPaid     OrderStatus = "paid"
	StatusRefunded OrderStatus = "refunded"
)

type Order struct {
	ID     string
	Status OrderStatus
}

func CreateOrder(id string) *Order {
	return &Order{ID: id, Status: StatusPending}
}

func MarkPaid(o *Order) {
	o.Status = StatusPaid
}
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:           "MST-GO-1",
					Kind:               types.WorkflowGapMissingStateTransition,
					PathSubstring:      "orders/order.go",
					TitleKeywords:      []string{"refunded", "status"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
			},
		},
		// 2. missing_state_transition: Go reflection abstention boundary
		{
			CaseID:       "wf_abs_01_go_reflect_transition",
			Language:     "go",
			Title:        "Dynamic reflect mutation abstains missing_state_transition",
			Kind:         "abstention_boundary",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"go.mod": "module example.com/wfabs1\n\ngo 1.22\n",
				"orders/order.go": `package orders

import "reflect"

type OrderStatus string

const (
	StatusPending  OrderStatus = "pending"
	StatusPaid     OrderStatus = "paid"
	StatusRefunded OrderStatus = "refunded"
)

type Order struct {
	ID     string
	Status OrderStatus
}

func CreateOrder(id string) *Order {
	return &Order{ID: id, Status: StatusPending}
}

func MarkPaid(o *Order) {
	o.Status = StatusPaid
}

func DynamicPatch(o *Order, target string) {
	reflect.ValueOf(o).Elem().FieldByName("Status").SetString(target)
}
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:       "MST-ABS-1",
					Kind:           types.WorkflowGapMissingStateTransition,
					PathSubstring:  "orders/order.go",
					MaskedPositive: true,
				},
			},
			NegativeKinds:         []types.BusinessWorkflowGapKind{types.WorkflowGapMissingStateTransition},
			ExpectAbstentionKinds: []types.BusinessWorkflowGapKind{types.WorkflowGapMissingStateTransition},
			ExpectAbstentions: []WorkflowAbstentionExpectation{
				{
					DetectorKind:   string(types.WorkflowGapMissingStateTransition),
					Path:           "orders/order.go",
					Entity:         "OrderStatus",
					ExpectedReason: "dynamic_state_mutation",
				},
			},
		},
		// 3. incomplete_failure_handling: Go AST discard + Sub-path 2b + TS empty catch + Py except pass
		{
			CaseID:       "wf_pos_02_polyglot_failure_handling",
			Language:     "polyglot",
			Title:        "Go discarded error, concrete Sub-path 2b, TS empty catch, Python except-pass",
			Kind:         "positive",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"go.mod": "module example.com/wfpos2\n\ngo 1.22\n",
				"billing/svc.go": `package billing

import "os"

type Order struct {
	ID     string
	Status string
}

type Repo struct{}
func (r *Repo) SaveOrder(id string) error { return nil }

func PersistAudit(path string, body []byte) {
	_ = os.WriteFile(path, body, 0o600)
}

func MutateThenUncheckedConcrete(repo *Repo, o *Order) {
	o.Status = "paid"
	repo.SaveOrder(o.ID)
}
`,
				"web/handler.ts": `export async function saveClient(repo: any): Promise<void> {
  try {
    await repo.save({ id: "1" });
  } catch (err) {}
}
`,
				"py/job.py": `def run_job(repo):
    try:
        repo.save({"id": "1"})
    except ValueError as err:
        pass
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:      "IFH-GO-AST-1",
					Kind:          types.WorkflowGapIncompleteFailureHandling,
					PathSubstring: "billing/svc.go",
					TitleKeywords: []string{"persistaudit", "writefile"},
				},
				{
					OracleID:           "IFH-GO-MUT-2",
					Kind:               types.WorkflowGapIncompleteFailureHandling,
					PathSubstring:      "billing/svc.go",
					TitleKeywords:      []string{"mutatethenuncheckedconcrete", "mutates state", "saveorder"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
				{
					OracleID:           "IFH-TS-1",
					Kind:               types.WorkflowGapIncompleteFailureHandling,
					PathSubstring:      "web/handler.ts",
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
				{
					OracleID:           "IFH-PY-1",
					Kind:               types.WorkflowGapIncompleteFailureHandling,
					PathSubstring:      "py/job.py",
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
			},
		},
		// 4. inconsistent_business_rule: Go positive
		{
			CaseID:       "wf_pos_03_go_inconsistent_rule",
			Language:     "go",
			Title:        "ForceApprove mutates Order.Status without checking Status guard checked by CompleteOrder",
			Kind:         "positive",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"go.mod": "module example.com/wfpos3\n\ngo 1.22\n",
				"orders/approval.go": `package orders

import "errors"

type Order struct {
	ID     string
	Status string
}

func CompleteOrder(o *Order) error {
	if o.Status != "pending" {
		return errors.New("invalid state")
	}
	o.Status = "approved"
	return nil
}

func ForceApprove(o *Order) {
	o.Status = "approved"
}
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:           "IBR-GO-1",
					Kind:               types.WorkflowGapInconsistentBusinessRule,
					PathSubstring:      "orders/approval.go",
					TitleKeywords:      []string{"forceapprove"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
			},
		},
		// 5. missing_idempotency: Go HTTP checkout entrypoint without idempotency key
		{
			CaseID:       "wf_pos_04_go_missing_idempotency",
			Language:     "go",
			Title:        "HandleCheckout mutates repository without idempotency key",
			Kind:         "positive",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"go.mod": "module example.com/wfpos4\n\ngo 1.22\n",
				"api/checkout.go": `package api

import "net/http"

type PaymentRepo struct{}
func (p *PaymentRepo) SavePayment(id string) error { return nil }

func HandleCheckout(repo *PaymentRepo, w http.ResponseWriter, r *http.Request) {
	if err := repo.SavePayment("pay_1"); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
}
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:           "IDEMP-GO-1",
					Kind:               types.WorkflowGapMissingIdempotency,
					PathSubstring:      "api/checkout.go",
					TitleKeywords:      []string{"handlecheckout", "idempotency"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
			},
		},
		// 6. partial_transaction_failure + retry_recovery_gap + operation_race_condition: Go positives
		{
			CaseID:       "wf_pos_05_go_tx_retry_race",
			Language:     "go",
			Title:        "Sequential non-tx writes, untimed HTTP client, and unsynchronized RMW",
			Kind:         "positive",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"go.mod": "module example.com/wfpos5\n\ngo 1.22\n",
				"svc/payments.go": `package svc

import "net/http"

type OrderRepo struct{}
func (r *OrderRepo) SaveOrder(id string) error { return nil }

type LedgerRepo struct{}
func (r *LedgerRepo) SaveEntry(id string) error { return nil }

type Wallet struct {
	Balance int
}

type WalletStore struct{}
func (s *WalletStore) LoadWallet(id string) (*Wallet, error) { return &Wallet{Balance: 100}, nil }
func (s *WalletStore) SaveWallet(w *Wallet) error { return nil }

func ProcessTransfer(orders *OrderRepo, ledger *LedgerRepo, id string) error {
	if err := orders.SaveOrder(id); err != nil {
		return err
	}
	return ledger.SaveEntry(id)
}

func UntimedGatewayCall(url string) error {
	c := &http.Client{}
	req, err := http.NewRequest("POST", url, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func DebitWallet(store *WalletStore, id string, amt int) error {
	w, err := store.LoadWallet(id)
	if err != nil {
		return err
	}
	w.Balance -= amt
	return store.SaveWallet(w)
}
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:           "PTX-GO-1",
					Kind:               types.WorkflowGapPartialTransactionFailure,
					PathSubstring:      "svc/payments.go",
					TitleKeywords:      []string{"processtransfer"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
				{
					OracleID:           "RRG-GO-1",
					Kind:               types.WorkflowGapRetryRecoveryGap,
					PathSubstring:      "svc/payments.go",
					TitleKeywords:      []string{"untimedgatewaycall"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
				{
					OracleID:           "ORC-GO-1",
					Kind:               types.WorkflowGapOperationRaceCondition,
					PathSubstring:      "svc/payments.go",
					TitleKeywords:      []string{"debitwallet"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
				{
					OracleID:           "IDEMP-GO-2",
					Kind:               types.WorkflowGapMissingIdempotency,
					PathSubstring:      "svc/payments.go",
					TitleKeywords:      []string{"processtransfer"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
			},
		},
		// 7. Abstention boundary: async goroutine + unexported RMW + interface call
		{
			CaseID:       "wf_abs_02_go_async_unexported_boundaries",
			Language:     "go",
			Title:        "Async goroutine, unexported RMW, and interface call trigger conservative abstentions",
			Kind:         "abstention_boundary",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"go.mod": "module example.com/wfabs2\n\ngo 1.22\n",
				"svc/async.go": `package svc

type Repo struct{}
func (r *Repo) SaveOrder(id string) error { return nil }
func (r *Repo) ChargeCard(id string) error { return nil }

type Store interface {
	Save(id string) error
}

type Wallet struct {
	Balance int
}

type WalletStore struct{}
func (s *WalletStore) LoadWallet(id string) (*Wallet, error) { return &Wallet{}, nil }
func (s *WalletStore) SaveWallet(w *Wallet) error { return nil }

func DispatchAsyncOrder(repo *Repo, id string) error {
	if err := repo.SaveOrder(id); err != nil {
		return err
	}
	go func() {
		if err := repo.ChargeCard(id); err != nil {
			_ = err.Error()
		}
	}()
	return nil
}

func unexportedDebit(store *WalletStore, id string, amt int) error {
	w, err := store.LoadWallet(id)
	if err != nil {
		return err
	}
	w.Balance -= amt
	return store.SaveWallet(w)
}
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:       "PTX-ABS-1",
					Kind:           types.WorkflowGapPartialTransactionFailure,
					PathSubstring:  "svc/async.go",
					MaskedPositive: true,
				},
				{
					OracleID:       "ORC-ABS-1",
					Kind:           types.WorkflowGapOperationRaceCondition,
					PathSubstring:  "svc/async.go",
					MaskedPositive: true,
				},
			},
			NegativeKinds: []types.BusinessWorkflowGapKind{
				types.WorkflowGapPartialTransactionFailure,
				types.WorkflowGapOperationRaceCondition,
			},
			ExpectAbstentionKinds: []types.BusinessWorkflowGapKind{
				types.WorkflowGapPartialTransactionFailure,
				types.WorkflowGapOperationRaceCondition,
			},
			ExpectAbstentions: []WorkflowAbstentionExpectation{
				{
					DetectorKind:   string(types.WorkflowGapPartialTransactionFailure),
					Path:           "svc/async.go",
					Workflow:       "DispatchAsyncOrder",
					ExpectedReason: "async_or_dynamic_boundary",
				},
				{
					DetectorKind:   string(types.WorkflowGapOperationRaceCondition),
					Path:           "svc/async.go",
					Workflow:       "unexportedDebit",
					ExpectedReason: "unexported_without_synchronized_caller",
				},
			},
		},
		// 8. Clean Go negative control: complete states, checked errors, idiomatic Close(), timed client, mutex RMW, consistent guards, tx, idempotency
		{
			CaseID:       "wf_neg_01_go_clean_controls",
			Language:     "go",
			Title:        "Clean idiomatic Go service satisfies all 7 workflow detectors with zero FPs",
			Kind:         "negative_control",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"go.mod": "module example.com/wfneg1\n\ngo 1.22\n",
				"clean/service.go": `package clean

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"
)

type Status string

const (
	StatusPending   Status = "pending"
	StatusCompleted Status = "completed"
	StatusCancelled Status = "cancelled"
)

type Order struct {
	ID      string
	Status  Status
	Balance int
}

type SafeStore struct {
	mu     sync.Mutex
	client *http.Client
	file   *os.File
}

func NewSafeStore(f *os.File) *SafeStore {
	return &SafeStore{
		client: &http.Client{Timeout: 5 * time.Second},
		file:   f,
	}
}

func NewOrder(id string) *Order {
	return &Order{ID: id, Status: StatusPending, Balance: 100}
}

func CompleteOrder(o *Order) error {
	if o.Status != StatusPending {
		return errors.New("not pending")
	}
	o.Status = StatusCompleted
	return nil
}

func CancelOrder(o *Order) error {
	if o.Status != StatusPending {
		return errors.New("not pending")
	}
	o.Status = StatusCancelled
	return nil
}

func (s *SafeStore) DebitLocked(o *Order, amt int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if o.Balance >= amt {
		o.Balance -= amt
	}
	return nil
}

func (s *SafeStore) CloseClean() error {
	if s.file != nil {
		if err := s.file.Sync(); err != nil {
			_ = s.file.Close()
			return err
		}
		return s.file.Close()
	}
	return nil
}

func (s *SafeStore) DigestAndNotify(url, id string) (string, error) {
	h := sha256.New()
	_, _ = io.WriteString(h, id)
	_, _ = fmt.Fprintf(h, ":%s", url)

	req, err := http.NewRequest("POST", url, nil)
	if err != nil {
		return "", err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return "", err
	}
	if err := resp.Body.Close(); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}
`,
			},
			NegativeKinds: slices.Clone(allKinds),
		},
		// 9. Clean Python + TypeScript negative controls
		{
			CaseID:       "wf_neg_02_py_ts_clean_decorators",
			Language:     "polyglot",
			Title:        "Python @idempotent/@transaction.atomic/@tenacity.retry and TS clean >= comparison",
			Kind:         "negative_control",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"go.mod": "module example.com/wfneg2\n\ngo 1.22\n",
				"py/orders.py": `@idempotent
@transaction.atomic
def checkout_order(repo, order_id):
    order = repo.load_order(order_id)
    if order.balance >= 10:
        repo.save_order(order)
    repo.save_ledger(order_id)

@tenacity.retry
def dispatch_webhook(url):
    requests.post(url)
`,
				"ts/check.ts": `export function checkBalance(repo: any, id: string): boolean {
  const wallet = repo.findWallet(id);
  if (wallet.balance >= 100) {
    repo.saveAudit(id);
    return true;
  }
  return false;
}
`,
			},
			NegativeKinds: slices.Clone(allKinds),
		},
		// --- Phase 9 Real-World Pattern 1: ORM-generated state changes ---
		// 10. Go GORM hook abstention
		{
			CaseID:       "wf_p1_orm_go_gorm_hook_abstention",
			Language:     "go",
			PatternTag:   "orm_hook",
			Title:        "Go GORM BeforeUpdate hook abstains missing_state_transition cleanly",
			Kind:         "abstention_boundary",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"go.mod": "module example.com/p9gormabs\n\ngo 1.22\n",
				"orders/gorm_model.go": `package orders

import "gorm.io/gorm"

type OrderStatus string

const (
	StatusPending  OrderStatus = "pending"
	StatusPaid     OrderStatus = "paid"
	StatusRefunded OrderStatus = "refunded"
)

type Order struct {
	ID     string
	Status OrderStatus
}

func (o *Order) BeforeUpdate(tx *gorm.DB) error {
	return nil
}

func CreateOrder(id string) *Order {
	return &Order{ID: id, Status: StatusPending}
}

func MarkPaid(db *gorm.DB, o *Order, idempotencyKey string) error {
	return db.Transaction(func(tx *gorm.DB) error {
		o.Status = StatusPaid
		return tx.Save(o).Error
	})
}
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:       "ORM-GO-ABS-1",
					Kind:           types.WorkflowGapMissingStateTransition,
					PathSubstring:  "orders/gorm_model.go",
					MaskedPositive: true,
				},
			},
			NegativeKinds: []types.BusinessWorkflowGapKind{
				types.WorkflowGapMissingStateTransition,
				types.WorkflowGapPartialTransactionFailure,
			},
			ExpectAbstentions: []WorkflowAbstentionExpectation{
				{
					DetectorKind:   string(types.WorkflowGapMissingStateTransition),
					Path:           "orders/gorm_model.go",
					Entity:         "OrderStatus",
					ExpectedReason: "orm_hook",
				},
			},
		},
		// 11. Go GORM positive control (no hooks, no db.Transaction)
		{
			CaseID:       "wf_p1_orm_go_gorm_positive_control",
			Language:     "go",
			PatternTag:   "orm_hook",
			Title:        "Go GORM model without hooks or transaction catches missing_state_transition and partial_transaction_failure",
			Kind:         "positive",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"go.mod": "module example.com/p9gormpos\n\ngo 1.22\n",
				"orders/gorm_plain.go": `package orders

import "gorm.io/gorm"

type OrderStatus string

const (
	StatusPending  OrderStatus = "pending"
	StatusPaid     OrderStatus = "paid"
	StatusRefunded OrderStatus = "refunded"
)

type Order struct {
	ID     string
	Status OrderStatus
}

type AuditRow struct{ OrderID string }

func CreateOrder(id string) *Order {
	return &Order{ID: id, Status: StatusPending}
}

func SettleOrder(db *gorm.DB, o *Order, idempotencyKey string) error {
	if err := db.Model(o).Update("status", StatusPaid).Error; err != nil {
		return err
	}
	return db.Create(&AuditRow{OrderID: o.ID}).Error
}
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:           "ORM-GO-POS-D1",
					Kind:               types.WorkflowGapMissingStateTransition,
					PathSubstring:      "orders/gorm_plain.go",
					TitleKeywords:      []string{"refunded", "orderstatus"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
				{
					OracleID:           "ORM-GO-POS-D5",
					Kind:               types.WorkflowGapPartialTransactionFailure,
					PathSubstring:      "orders/gorm_plain.go",
					TitleKeywords:      []string{"settleorder"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
			},
		},
		// 12. TS Prisma $use middleware + $transaction abstention
		{
			CaseID:       "wf_p1_orm_ts_prisma_middleware_abstention",
			Language:     "typescript",
			PatternTag:   "orm_hook",
			Title:        "TS Prisma $use middleware and $transaction abstain missing_state_transition with zero FPs",
			Kind:         "abstention_boundary",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"orders/prisma_orders.ts": `export enum OrderStatus {
  Pending = "PENDING",
  Paid = "PAID",
  Refunded = "REFUNDED"
}

export interface Order {
  id: string;
  status: OrderStatus;
}

export function registerPrismaHooks(prisma: any): void {
  prisma.$use(async (params: any, next: any) => {
    return next(params);
  });
}

export async function createOrder(prisma: any, id: string, idempotencyKey: string): Promise<void> {
  await prisma.order.create({ data: { id, status: OrderStatus.Pending, idempotencyKey } });
}

export async function markOrderPaid(prisma: any, id: string, idempotencyKey: string): Promise<void> {
  await prisma.$transaction(async (tx: any) => {
    await tx.order.update({ where: { id }, data: { status: OrderStatus.Paid } });
    await tx.audit.create({ data: { orderId: id, idempotencyKey } });
  });
}
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:       "ORM-TS-ABS-1",
					Kind:           types.WorkflowGapMissingStateTransition,
					PathSubstring:  "orders/prisma_orders.ts",
					MaskedPositive: true,
				},
			},
			NegativeKinds: []types.BusinessWorkflowGapKind{
				types.WorkflowGapMissingStateTransition,
				types.WorkflowGapPartialTransactionFailure,
			},
			ExpectAbstentions: []WorkflowAbstentionExpectation{
				{
					DetectorKind:   string(types.WorkflowGapMissingStateTransition),
					Path:           "orders/prisma_orders.ts",
					Entity:         "OrderStatus",
					ExpectedReason: "orm_hook",
				},
			},
		},
		// 13. Python Django @receiver(pre_save) + transaction.atomic abstention
		{
			CaseID:       "wf_p1_orm_py_django_signal_abstention",
			Language:     "python",
			PatternTag:   "orm_hook",
			Title:        "Python Django @receiver(pre_save) and transaction.atomic abstain missing_state_transition cleanly",
			Kind:         "abstention_boundary",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"orders/django_models.py": `from enum import Enum

class OrderStatus(Enum):
    PENDING = "pending"
    PAID = "paid"
    REFUNDED = "refunded"

class Order(models.Model):
    status = models.CharField(max_length=32)

@receiver(pre_save, sender=Order)
def sync_order_state(sender, instance, **kwargs):
    pass

@transaction.atomic
def settle_order(order_id, idempotency_key):
    Order.objects.filter(id=order_id).update(status=OrderStatus.PENDING)
    Order.objects.filter(id=order_id).update(status=OrderStatus.PAID)
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:       "ORM-PY-ABS-1",
					Kind:           types.WorkflowGapMissingStateTransition,
					PathSubstring:  "orders/django_models.py",
					MaskedPositive: true,
				},
			},
			NegativeKinds: []types.BusinessWorkflowGapKind{
				types.WorkflowGapMissingStateTransition,
				types.WorkflowGapPartialTransactionFailure,
			},
			ExpectAbstentions: []WorkflowAbstentionExpectation{
				{
					DetectorKind:   string(types.WorkflowGapMissingStateTransition),
					Path:           "orders/django_models.py",
					Entity:         "OrderStatus",
					ExpectedReason: "orm_hook",
				},
			},
		},
		// 14. Python SQLAlchemy positive control (no @event.listens_for, no session.begin())
		{
			CaseID:       "wf_p1_orm_py_sqlalchemy_positive_control",
			Language:     "python",
			PatternTag:   "orm_hook",
			Title:        "Python SQLAlchemy model without event hooks or session.begin catches D1 and D5",
			Kind:         "positive",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"orders/sa_models.py": `from enum import Enum

class InvoiceStatus(Enum):
    PENDING = "pending"
    PAID = "paid"
    REFUNDED = "refunded"

class Invoice(Base):
    status = Column(String)

def create_invoice(inv):
    inv.status = InvoiceStatus.PENDING

def settle_invoice(session, audit, inv, idempotency_key):
    inv.status = InvoiceStatus.PAID
    session.save_invoice(inv)
    audit.insert_log(inv)
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:           "ORM-PY-POS-D1",
					Kind:               types.WorkflowGapMissingStateTransition,
					PathSubstring:      "orders/sa_models.py",
					TitleKeywords:      []string{"refunded", "invoicestatus"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
				{
					OracleID:           "ORM-PY-POS-D5",
					Kind:               types.WorkflowGapPartialTransactionFailure,
					PathSubstring:      "orders/sa_models.py",
					TitleKeywords:      []string{"settle_invoice"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
			},
		},
		// --- Phase 9 Real-World Pattern 2: Dependency injection ---
		// 15. Go cross-package interface + fx DI container abstention
		{
			CaseID:       "wf_p2_di_go_crosspkg_fx_abstention",
			Language:     "go",
			PatternTag:   "dependency_injection",
			Title:        "Go cross-package interface ports.OrderStore and fx.Provide abstain D4 and D5",
			Kind:         "abstention_boundary",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"go.mod": "module example.com/p9di\n\ngo 1.22\n",
				"ports/store.go": `package ports

type OrderStore interface {
	SaveOrder(id string) error
	SaveLedger(id string) error
}
`,
				"app/checkout.go": `package app

import "example.com/p9di/ports"

func ProcessCheckout(store ports.OrderStore, id string) error {
	if err := store.SaveOrder(id); err != nil {
		return err
	}
	return store.SaveLedger(id)
}
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:       "DI-GO-ABS-D4",
					Kind:           types.WorkflowGapMissingIdempotency,
					PathSubstring:  "app/checkout.go",
					MaskedPositive: true,
				},
				{
					OracleID:       "DI-GO-ABS-D5",
					Kind:           types.WorkflowGapPartialTransactionFailure,
					PathSubstring:  "app/checkout.go",
					MaskedPositive: true,
				},
			},
			NegativeKinds: []types.BusinessWorkflowGapKind{
				types.WorkflowGapMissingIdempotency,
				types.WorkflowGapPartialTransactionFailure,
			},
			ExpectAbstentions: []WorkflowAbstentionExpectation{
				{
					DetectorKind:   string(types.WorkflowGapMissingIdempotency),
					Path:           "app/checkout.go",
					Workflow:       "ProcessCheckout",
					ExpectedReason: "dependency_injection",
				},
				{
					DetectorKind:   string(types.WorkflowGapPartialTransactionFailure),
					Path:           "app/checkout.go",
					Workflow:       "ProcessCheckout",
					ExpectedReason: "dependency_injection",
				},
			},
		},
		// 16. TS NestJS @Controller/@Post/@Inject/@UseInterceptors multiline signature >240 bytes abstention
		{
			CaseID:       "wf_p2_di_ts_nestjs_controller_abstention",
			Language:     "typescript",
			PatternTag:   "dependency_injection",
			Title:        "TS NestJS controller with multiline DI constructor >240 bytes abstains D4 and D5",
			Kind:         "abstention_boundary",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"orders/orders.controller.ts": `@Controller("orders")
@Injectable()
export class OrdersController {
  constructor(
    @Inject("PRIMARY_ORDER_REPOSITORY_PROVIDER_TOKEN")
    private readonly orderRepository: OrderRepositoryContract,
    @Inject("PRIMARY_LEDGER_REPOSITORY_PROVIDER_TOKEN")
    private readonly ledgerRepository: LedgerRepositoryContract,
    @Inject("AUDIT_TELEMETRY_PROVIDER_TOKEN_SERVICE")
    private readonly auditTelemetry: AuditTelemetryContract,
  ) {}

  @Post("checkout")
  @UseInterceptors(IdempotencyInterceptor)
  async checkoutOrder(
    @Body() checkoutPayloadDto: CheckoutOrderRequestPayloadDto,
    @Headers("x-correlation-trace-header") correlationTraceHeader: string,
    @Headers("x-tenant-workspace-header") tenantWorkspaceHeader: string,
  ): Promise<void> {
    await this.orderRepository.saveOrder(checkoutPayloadDto);
    await this.ledgerRepository.saveLedger(checkoutPayloadDto);
  }
}
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:       "DI-TS-ABS-D4",
					Kind:           types.WorkflowGapMissingIdempotency,
					PathSubstring:  "orders/orders.controller.ts",
					MaskedPositive: true,
				},
				{
					OracleID:       "DI-TS-ABS-D5",
					Kind:           types.WorkflowGapPartialTransactionFailure,
					PathSubstring:  "orders/orders.controller.ts",
					MaskedPositive: true,
				},
			},
			NegativeKinds: []types.BusinessWorkflowGapKind{
				types.WorkflowGapMissingIdempotency,
				types.WorkflowGapPartialTransactionFailure,
			},
			ExpectAbstentions: []WorkflowAbstentionExpectation{
				{
					DetectorKind:   string(types.WorkflowGapMissingIdempotency),
					Path:           "orders/orders.controller.ts",
					Workflow:       "checkoutOrder",
					ExpectedReason: "dependency_injection",
				},
				{
					DetectorKind:   string(types.WorkflowGapPartialTransactionFailure),
					Path:           "orders/orders.controller.ts",
					Workflow:       "checkoutOrder",
					ExpectedReason: "dependency_injection",
				},
			},
		},
		// 17. TS plain checkout positive control (no DI decorators)
		{
			CaseID:       "wf_p2_di_ts_plain_positive_control",
			Language:     "typescript",
			PatternTag:   "dependency_injection",
			Title:        "Plain TS checkout without DI decorators catches D4 and D5",
			Kind:         "positive",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"orders/plain_checkout.ts": `export async function checkoutOrder(orderRepo: any, ledgerRepo: any, order: any): Promise<void> {
  await orderRepo.saveOrder(order);
  await ledgerRepo.saveLedger(order);
}
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:           "DI-TS-POS-D4",
					Kind:               types.WorkflowGapMissingIdempotency,
					PathSubstring:      "orders/plain_checkout.ts",
					TitleKeywords:      []string{"checkoutorder"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
				{
					OracleID:           "DI-TS-POS-D5",
					Kind:               types.WorkflowGapPartialTransactionFailure,
					PathSubstring:      "orders/plain_checkout.ts",
					TitleKeywords:      []string{"checkoutorder"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
			},
		},
		// 18. Python FastAPI Depends(...) DI abstention
		{
			CaseID:       "wf_p2_di_py_fastapi_depends_abstention",
			Language:     "python",
			PatternTag:   "dependency_injection",
			Title:        "Python FastAPI multiline Depends(...) route abstains D4 and D5",
			Kind:         "abstention_boundary",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"api/checkout.py": `@app.post("/checkout")
async def checkout_order(
    payload: dict,
    repo=Depends(get_order_repo),
    ledger=Depends(get_ledger_repo),
):
    repo.save_order(payload)
    ledger.save_entry(payload)
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:       "DI-PY-ABS-D4",
					Kind:           types.WorkflowGapMissingIdempotency,
					PathSubstring:  "api/checkout.py",
					MaskedPositive: true,
				},
				{
					OracleID:       "DI-PY-ABS-D5",
					Kind:           types.WorkflowGapPartialTransactionFailure,
					PathSubstring:  "api/checkout.py",
					MaskedPositive: true,
				},
			},
			NegativeKinds: []types.BusinessWorkflowGapKind{
				types.WorkflowGapMissingIdempotency,
				types.WorkflowGapPartialTransactionFailure,
			},
			ExpectAbstentions: []WorkflowAbstentionExpectation{
				{
					DetectorKind:   string(types.WorkflowGapMissingIdempotency),
					Path:           "api/checkout.py",
					Workflow:       "checkout_order",
					ExpectedReason: "dependency_injection",
				},
				{
					DetectorKind:   string(types.WorkflowGapPartialTransactionFailure),
					Path:           "api/checkout.py",
					Workflow:       "checkout_order",
					ExpectedReason: "dependency_injection",
				},
			},
		},
		// 19. Python FastAPI plain route positive control (no Depends)
		{
			CaseID:       "wf_p2_di_py_fastapi_positive_control",
			Language:     "python",
			PatternTag:   "dependency_injection",
			Title:        "Python FastAPI route without Depends catches D4 and D5",
			Kind:         "positive",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"api/plain_checkout.py": `@app.post("/checkout")
def checkout_order(payload, repo, ledger):
    repo.save_order(payload)
    ledger.save_entry(payload)
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:           "DI-PY-POS-D4",
					Kind:               types.WorkflowGapMissingIdempotency,
					PathSubstring:      "api/plain_checkout.py",
					TitleKeywords:      []string{"checkout_order"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
				{
					OracleID:           "DI-PY-POS-D5",
					Kind:               types.WorkflowGapPartialTransactionFailure,
					PathSubstring:      "api/plain_checkout.py",
					TitleKeywords:      []string{"checkout_order"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
			},
		},
		// --- Phase 9 Real-World Pattern 3: Asynchronous message consumers ---
		// 20. Python Celery clean consumer (acks_late, max_retries, message_id)
		{
			CaseID:       "wf_p3_async_py_celery_clean_consumer",
			Language:     "python",
			PatternTag:   "async_consumer",
			Title:        "Clean Python Celery consumer with acks_late, max_retries, and message_id produces zero FPs",
			Kind:         "negative_control",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"workers/payment_worker.py": `@app.task(acks_late=True, max_retries=3)
def process_payment(repo, msg):
    if repo.find_by_id(msg.message_id):
        return
    with transaction.atomic():
        repo.save_payment(msg)
        requests.post("https://billing.example.com/notify")
`,
			},
			NegativeKinds: slices.Clone(allKinds),
		},
		// 21. Python Celery positive control (missing message_id and acks_late/max_retries/timeout)
		{
			CaseID:       "wf_p3_async_py_celery_positive_control",
			Language:     "python",
			PatternTag:   "async_consumer",
			Title:        "Unguarded Python Celery consumer without message_id or acks_late catches D4 and D6",
			Kind:         "positive",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"workers/unsafe_worker.py": `@app.task
def charge_payment(repo, payload):
    with transaction.atomic():
        repo.save_payment(payload)
        requests.post("https://billing.example.com/notify")
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:           "ASYNC-PY-POS-D4",
					Kind:               types.WorkflowGapMissingIdempotency,
					PathSubstring:      "workers/unsafe_worker.py",
					TitleKeywords:      []string{"charge_payment"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
				{
					OracleID:           "ASYNC-PY-POS-D6",
					Kind:               types.WorkflowGapRetryRecoveryGap,
					PathSubstring:      "workers/unsafe_worker.py",
					TitleKeywords:      []string{"charge_payment"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
			},
		},
		// 22. TS BullMQ / KafkaJS async producer boundary abstention
		{
			CaseID:       "wf_p3_async_ts_bullmq_kafka_abstention",
			Language:     "typescript",
			PatternTag:   "async_consumer",
			Title:        "TS BullMQ queue.add and KafkaJS producer.send abstain D5 cleanly",
			Kind:         "abstention_boundary",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"workers/dispatch.ts": `import { Queue } from "bullmq";

export async function dispatchPayment(repo: any, queue: Queue, producer: any, idempotencyKey: string): Promise<void> {
  await repo.saveOrder(idempotencyKey);
  await queue.add("ship", { idempotencyKey });
  await producer.send({ topic: "orders" });
}
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:       "ASYNC-TS-ABS-D5",
					Kind:           types.WorkflowGapPartialTransactionFailure,
					PathSubstring:  "workers/dispatch.ts",
					MaskedPositive: true,
				},
			},
			NegativeKinds: []types.BusinessWorkflowGapKind{types.WorkflowGapPartialTransactionFailure},
			ExpectAbstentions: []WorkflowAbstentionExpectation{
				{
					DetectorKind:   string(types.WorkflowGapPartialTransactionFailure),
					Path:           "workers/dispatch.ts",
					Workflow:       "dispatchPayment",
					ExpectedReason: "async_or_dynamic_boundary",
				},
			},
		},
		// 23. Go Asynq + AMQP clean consumer with delivery_tag dedup & nack DLQ
		{
			CaseID:       "wf_p3_async_go_asynq_amqp_clean",
			Language:     "go",
			PatternTag:   "async_consumer",
			Title:        "Go Asynq/AMQP consumer with processed_events dedup and Nack DLQ produces zero FPs",
			Kind:         "negative_control",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"go.mod": "module example.com/p9asynq\n\ngo 1.22\n",
				"workers/consumer.go": `package workers

import (
	"context"
	"net/http"
)

type Delivery struct{ DeliveryTag uint64 }
func (d *Delivery) Nack(multiple, requeue bool) error { return nil }

type Repo struct{}
func (r *Repo) SaveOrder(id string) error { return nil }
func (r *Repo) RollbackOrder(id string) error { return nil }

func ConsumeOrderPayment(ctx context.Context, repo *Repo, d *Delivery, eventID string, url string) error {
	_ = d.DeliveryTag
	if eventID == "" {
		return d.Nack(false, false)
	}
	if err := repo.SaveOrder(eventID); err != nil {
		return d.Nack(false, true)
	}
	resp, err := http.Post(url, "application/json", nil)
	if err != nil {
		if rErr := repo.RollbackOrder(eventID); rErr != nil {
			return rErr
		}
		return d.Nack(false, true)
	}
	return resp.Body.Close()
}
`,
			},
			NegativeKinds: slices.Clone(allKinds),
		},
		// --- Phase 9 Real-World Pattern 4: Cross-service workflows ---
		// 24. Go http.Transport{ResponseHeaderTimeout} + net.Dialer{Timeout} + timed gRPC clean control
		{
			CaseID:       "wf_p4_xsvc_go_grpc_transport_clean",
			Language:     "go",
			PatternTag:   "cross_service",
			Title:        "Go ResponseHeaderTimeout/Dialer transport and timed gRPC client produce zero D6 FPs",
			Kind:         "negative_control",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"go.mod": "module example.com/p9xsvcclean\n\ngo 1.22\n",
				"gateway/client.go": `package gateway

import (
	"context"
	"net"
	"net/http"
	"time"
	pb "example.com/proto/paymentpb"
)

func CallWithTransportTimeout(url string) error {
	tr := &http.Transport{
		ResponseHeaderTimeout: 3 * time.Second,
		DialContext:           (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
	}
	c := &http.Client{Transport: tr}
	req, err := http.NewRequest("POST", url, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func CallGRPCTimed(ctx context.Context, client pb.PaymentServiceClient, req any) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_, err := client.Charge(ctx, req)
	return err
}
`,
			},
			NegativeKinds: slices.Clone(allKinds),
		},
		// 25. Go untimed gRPC *ServiceClient positive control
		{
			CaseID:       "wf_p4_xsvc_go_grpc_positive_control",
			Language:     "go",
			PatternTag:   "cross_service",
			Title:        "Go gRPC pb.PaymentServiceClient without timeout or retry catches D6",
			Kind:         "positive",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"go.mod": "module example.com/p9grpcpos\n\ngo 1.22\n",
				"gateway/grpc_call.go": `package gateway

import (
	"context"
	pb "example.com/proto/paymentpb"
)

func NotifyBillingRPC(ctx context.Context, client pb.PaymentServiceClient, req any) error {
	_, err := client.Charge(ctx, req)
	return err
}
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:           "XSVC-GO-POS-D6",
					Kind:               types.WorkflowGapRetryRecoveryGap,
					PathSubstring:      "gateway/grpc_call.go",
					TitleKeywords:      []string{"notifybillingrpc", "client.charge"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
			},
		},
		// 26. TS axios.create timed clean vs untimed positive control
		{
			CaseID:       "wf_p4_xsvc_ts_axios_timed_vs_untimed",
			Language:     "typescript",
			PatternTag:   "cross_service",
			Title:        "TS axios.create with timeout is clean while untimed axios.create catches D6",
			Kind:         "positive",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"clients/billing.ts": `import axios from "axios";

const timedApi = axios.create({ baseURL: "https://a.example", timeout: 3000 });
const rawApi = axios.create({ baseURL: "https://b.example" });

export async function notifyTimed(payload: any): Promise<void> {
  await timedApi.post("/ok", payload);
}

export async function notifyUntimed(payload: any): Promise<void> {
  await rawApi.post("/raw", payload);
}
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:           "XSVC-TS-POS-D6",
					Kind:               types.WorkflowGapRetryRecoveryGap,
					PathSubstring:      "clients/billing.ts",
					TitleKeywords:      []string{"notifyuntimed", "rawapi.post"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
			},
		},
		// 27. Python httpx.Client timed clean vs untimed positive control
		{
			CaseID:       "wf_p4_xsvc_py_httpx_timed_vs_untimed",
			Language:     "python",
			PatternTag:   "cross_service",
			Title:        "Python httpx.Client with timeout is clean while untimed httpx.Client catches D6",
			Kind:         "positive",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"clients/billing.py": `import httpx

safe_client = httpx.Client(timeout=5.0)
raw_client = httpx.Client()

def notify_safe(payload):
    safe_client.post("https://a.example/ok", json=payload)

def notify_unsafe(payload):
    raw_client.post("https://b.example/raw", json=payload)
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:           "XSVC-PY-POS-D6",
					Kind:               types.WorkflowGapRetryRecoveryGap,
					PathSubstring:      "clients/billing.py",
					TitleKeywords:      []string{"notify_unsafe", "raw_client.post"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
			},
		},
		// --- Phase 9 Real-World Pattern 5: Event-driven state transitions ---
		// 28. Go eventBus.Publish abstains D1 with event_driven reason
		{
			CaseID:       "wf_p5_event_go_bus_publish_abstention",
			Language:     "go",
			PatternTag:   "event_driven",
			Title:        "Go eventBus.Publish abstains missing_state_transition with event_driven reason",
			Kind:         "abstention_boundary",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"go.mod": "module example.com/p9event\n\ngo 1.22\n",
				"orders/events.go": `package orders

type OrderStatus string

const (
	StatusPending  OrderStatus = "pending"
	StatusPaid     OrderStatus = "paid"
	StatusRefunded OrderStatus = "refunded"
)

type Order struct {
	ID     string
	Status OrderStatus
}

type EventBus struct{}
func (b *EventBus) Publish(topic string, payload any) error { return nil }

func CreateOrder(id string) *Order {
	return &Order{ID: id, Status: StatusPending}
}

func MarkPaid(eventBus *EventBus, o *Order) error {
	o.Status = StatusPaid
	return eventBus.Publish("order.paid", o.ID)
}
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:       "EVT-GO-ABS-D1",
					Kind:           types.WorkflowGapMissingStateTransition,
					PathSubstring:  "orders/events.go",
					MaskedPositive: true,
				},
			},
			NegativeKinds: []types.BusinessWorkflowGapKind{types.WorkflowGapMissingStateTransition},
			ExpectAbstentions: []WorkflowAbstentionExpectation{
				{
					DetectorKind:   string(types.WorkflowGapMissingStateTransition),
					Path:           "orders/events.go",
					Entity:         "OrderStatus",
					ExpectedReason: "event_driven",
				},
			},
		},
		// 29. TS non-event status enum positive control
		{
			CaseID:       "wf_p5_event_ts_positive_control",
			Language:     "typescript",
			PatternTag:   "event_driven",
			Title:        "TS ShipmentStatus without event emission catches missing_state_transition",
			Kind:         "positive",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"orders/status.ts": `export enum ShipmentStatus {
  Pending = "PENDING",
  Shipped = "SHIPPED",
  Cancelled = "CANCELLED"
}

export interface Shipment {
  id: string;
  status: ShipmentStatus;
}

export function createShipment(s: Shipment): void {
  s.status = ShipmentStatus.Pending;
}

export function markShipped(s: Shipment): void {
  s.status = ShipmentStatus.Shipped;
}
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:           "EVT-TS-POS-D1",
					Kind:               types.WorkflowGapMissingStateTransition,
					PathSubstring:      "orders/status.ts",
					TitleKeywords:      []string{"cancelled", "shipmentstatus"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
			},
		},
		// --- Phase 9 Real-World Pattern 6: Framework lifecycle hooks ---
		// 30. TS/React disjoint useEffect and onClick callbacks clean control
		{
			CaseID:       "wf_p6_lifecycle_ts_react_disjoint_clean",
			Language:     "typescript",
			PatternTag:   "framework_lifecycle",
			Title:        "React component with disjoint useEffect and onClick writes produces zero D5 FPs",
			Kind:         "negative_control",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"ui/CheckoutPanel.tsx": `export function CheckoutPanel(props: { orderId: string; idempotencyKey: string }) {
  useEffect(() => {
    analyticsRepo.saveImpression(props.orderId);
  }, [props.orderId]);

  const handleCancel = () => {
    orderRepo.deleteDraft(props.orderId);
  };

  return (
    <div>
      <button onClick={() => { orderRepo.saveDraft(props.orderId); }}>Draft</button>
      <button onClick={handleCancel}>Cancel</button>
    </div>
  );
}
`,
			},
			NegativeKinds: slices.Clone(allKinds),
		},
		// 31. Go router middleware (r.Use + http.TimeoutHandler) abstention
		{
			CaseID:       "wf_p6_lifecycle_go_middleware_abstention",
			Language:     "go",
			PatternTag:   "framework_lifecycle",
			Title:        "Go router middleware r.Use and http.TimeoutHandler abstain D4 and D6 cleanly",
			Kind:         "abstention_boundary",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"go.mod": "module example.com/p9mw\n\ngo 1.22\n",
				"server/router.go": `package server

import (
	"net/http"
	"time"
)

type Router struct{}
func (r *Router) Use(mw func(http.Handler) http.Handler) {}
func (r *Router) Handle(pattern string, h http.Handler) {}

type Repo struct{}
func (r *Repo) SaveOrder(id string) error { return nil }

func SetupRouter(r *Router, h http.Handler) {
	r.Use(func(next http.Handler) http.Handler { return next })
	r.Handle("/checkout", http.TimeoutHandler(h, 5*time.Second, "timeout"))
}

func HandleCheckout(repo *Repo, w http.ResponseWriter, r *http.Request) {
	if err := repo.SaveOrder("ord_1"); err != nil {
		w.WriteHeader(500)
		return
	}
	resp, err := http.Post("https://billing.example.com/charge", "application/json", nil)
	if err != nil {
		w.WriteHeader(502)
		return
	}
	_ = resp.Body.Close()
	w.WriteHeader(200)
}
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:       "MW-GO-ABS-D4",
					Kind:           types.WorkflowGapMissingIdempotency,
					PathSubstring:  "server/router.go",
					MaskedPositive: true,
				},
				{
					OracleID:       "MW-GO-ABS-D6",
					Kind:           types.WorkflowGapRetryRecoveryGap,
					PathSubstring:  "server/router.go",
					MaskedPositive: true,
				},
			},
			NegativeKinds: []types.BusinessWorkflowGapKind{
				types.WorkflowGapMissingIdempotency,
				types.WorkflowGapRetryRecoveryGap,
			},
			ExpectAbstentions: []WorkflowAbstentionExpectation{
				{
					DetectorKind:   string(types.WorkflowGapMissingIdempotency),
					Path:           "server/router.go",
					Workflow:       "HandleCheckout",
					ExpectedReason: "framework_lifecycle",
				},
				{
					DetectorKind:   string(types.WorkflowGapRetryRecoveryGap),
					Path:           "server/router.go",
					Workflow:       "HandleCheckout",
					ExpectedReason: "framework_lifecycle",
				},
			},
		},
		// --- Phase 9 Real-World Pattern 7: Dynamic routing ---
		// 32. Python add_api_route dynamic routing abstention
		{
			CaseID:       "wf_p7_dynroute_py_abstention",
			Language:     "python",
			PatternTag:   "dynamic_routing",
			Title:        "Python add_api_route dynamic route registration abstains D4 and D5 cleanly",
			Kind:         "abstention_boundary",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"api/dynamic.py": `def checkout_order(repo, ledger, payload):
    repo.save_order(payload)
    ledger.save_entry(payload)

app.add_api_route("/checkout", checkout_order, methods=["POST"])
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:       "DYN-PY-ABS-D4",
					Kind:           types.WorkflowGapMissingIdempotency,
					PathSubstring:  "api/dynamic.py",
					MaskedPositive: true,
				},
				{
					OracleID:       "DYN-PY-ABS-D5",
					Kind:           types.WorkflowGapPartialTransactionFailure,
					PathSubstring:  "api/dynamic.py",
					MaskedPositive: true,
				},
			},
			NegativeKinds: []types.BusinessWorkflowGapKind{
				types.WorkflowGapMissingIdempotency,
				types.WorkflowGapPartialTransactionFailure,
			},
			ExpectAbstentions: []WorkflowAbstentionExpectation{
				{
					DetectorKind:   string(types.WorkflowGapMissingIdempotency),
					Path:           "api/dynamic.py",
					Workflow:       "checkout_order",
					ExpectedReason: "dynamic_routing",
				},
				{
					DetectorKind:   string(types.WorkflowGapPartialTransactionFailure),
					Path:           "api/dynamic.py",
					Workflow:       "checkout_order",
					ExpectedReason: "dynamic_routing",
				},
			},
		},
		// --- Phase 9 Real-World Pattern 8: Cross-language business transactions ---
		// 33. TS BFF calling Go service connected by g.Edges EdgeDependsOn
		{
			CaseID:       "wf_p8_xlang_bff_go_service_abstention",
			Language:     "polyglot",
			PatternTag:   "cross_language_transaction",
			Title:        "Cross-language TS BFF -> Go service transaction abstains D1, D4, and D5 cleanly",
			Kind:         "abstention_boundary",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"go.mod": "module example.com/p9xlang\n\ngo 1.22\n",
				"bff/checkout.ts": `export async function submitOrder(cache: any, payload: any): Promise<void> {
  await cache.saveSession(payload);
  await fetch("/api/orders", { method: "POST", signal: AbortSignal.timeout(3000) });
}
`,
				"orders/service.go": `package orders

import "net/http"

type OrderStatus string

const (
	StatusPending  OrderStatus = "pending"
	StatusPaid     OrderStatus = "paid"
	StatusRefunded OrderStatus = "refunded"
)

type Order struct {
	ID     string
	Status OrderStatus
}

type Repo struct{}
func (r *Repo) SaveOrder(id string) error  { return nil }
func (r *Repo) SaveLedger(id string) error { return nil }

func Register(mux *http.ServeMux) {
	mux.HandleFunc("/api/orders", HandleOrder)
}

func CreateOrder(id string) *Order {
	return &Order{ID: id, Status: StatusPending}
}

func HandleOrder(w http.ResponseWriter, r *http.Request) {
	repo := &Repo{}
	o := CreateOrder("1")
	o.Status = StatusPaid
	if err := repo.SaveOrder(o.ID); err != nil {
		w.WriteHeader(500)
		return
	}
	if err := repo.SaveLedger(o.ID); err != nil {
		w.WriteHeader(500)
		return
	}
	w.WriteHeader(200)
}
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:       "XLANG-ABS-D1",
					Kind:           types.WorkflowGapMissingStateTransition,
					PathSubstring:  "orders/service.go",
					MaskedPositive: true,
				},
				{
					OracleID:       "XLANG-ABS-D4",
					Kind:           types.WorkflowGapMissingIdempotency,
					PathSubstring:  "orders/service.go",
					MaskedPositive: true,
				},
				{
					OracleID:       "XLANG-ABS-D5",
					Kind:           types.WorkflowGapPartialTransactionFailure,
					PathSubstring:  "orders/service.go",
					MaskedPositive: true,
				},
			},
			NegativeKinds: []types.BusinessWorkflowGapKind{
				types.WorkflowGapMissingStateTransition,
				types.WorkflowGapMissingIdempotency,
				types.WorkflowGapPartialTransactionFailure,
			},
			ExpectAbstentions: []WorkflowAbstentionExpectation{
				{
					DetectorKind:   string(types.WorkflowGapMissingStateTransition),
					Path:           "orders/service.go",
					Entity:         "OrderStatus",
					ExpectedReason: "cross_language_transaction",
				},
				{
					DetectorKind:   string(types.WorkflowGapMissingIdempotency),
					Path:           "orders/service.go",
					Workflow:       "HandleOrder",
					ExpectedReason: "cross_language_transaction",
				},
				{
					DetectorKind:   string(types.WorkflowGapPartialTransactionFailure),
					Path:           "orders/service.go",
					Workflow:       "HandleOrder",
					ExpectedReason: "cross_language_transaction",
				},
			},
		},
		// 34. Declarative .proto + pure DDL .sql does NOT blind runtime Go detectors (capped < CONFIRMED)
		{
			CaseID:       "wf_p9_schema_declarative_runtime_positive",
			Language:     "polyglot",
			PatternTag:   "core",
			Title:        "Pure declarative .proto and DDL .sql do not cause blind abstention cliff on Go runtime detectors",
			Kind:         "positive",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"go.mod": "module example.com/p9schema\n\ngo 1.22\n",
				"proto/orders.proto": `syntax = "proto3";
package orders;
message Order { string id = 1; string status = 2; }
`,
				"migrations/001_orders.sql": `CREATE TABLE orders (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL
);
`,
				"orders/order.go": `package orders

type OrderStatus string

const (
	StatusPending  OrderStatus = "pending"
	StatusPaid     OrderStatus = "paid"
	StatusRefunded OrderStatus = "refunded"
)

type Order struct {
	ID     string
	Status OrderStatus
}

func CreateOrder(id string) *Order {
	return &Order{ID: id, Status: StatusPending}
}

func MarkPaid(o *Order) {
	o.Status = StatusPaid
}
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:           "SCHEMA-POS-D1",
					Kind:               types.WorkflowGapMissingStateTransition,
					PathSubstring:      "orders/order.go",
					TitleKeywords:      []string{"refunded", "orderstatus"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
			},
		},
		// 35. Framework lifecycle positive control: single React onClick callback performing 2 sequential non-tx writes
		{
			CaseID:       "wf_p6_lifecycle_ts_single_callback_positive",
			Language:     "typescript",
			PatternTag:   "framework_lifecycle",
			Title:        "Two sequential writes inside ONE React onClick callback still catch D5 (non-vacuous callback isolation)",
			Kind:         "positive",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"ui/UnsafePanel.tsx": `export function UnsafePanel(props: { orderId: string; idempotencyKey: string }) {
  return (
    <button onClick={() => {
      orderRepo.saveOrder(props.orderId);
      ledgerRepo.saveEntry(props.orderId);
    }}>Submit</button>
  );
}
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:           "MW-TS-POS-D5",
					Kind:               types.WorkflowGapPartialTransactionFailure,
					PathSubstring:      "ui/UnsafePanel.tsx",
					TitleKeywords:      []string{"unsafepanel"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
			},
		},
		// 36. Dynamic routing positive control: static TS router.post without app[method] catches D4 and D5
		{
			CaseID:       "wf_p7_dynroute_ts_static_positive",
			Language:     "typescript",
			PatternTag:   "dynamic_routing",
			Title:        "Static TS checkout route without dynamic app[method] registration catches D4 and D5",
			Kind:         "positive",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"routes/static_orders.ts": `export async function handleCheckout(orderRepo: any, billingRepo: any, body: any): Promise<void> {
  await orderRepo.saveOrder(body);
  await billingRepo.saveCharge(body);
}
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:           "DYN-TS-POS-D4",
					Kind:               types.WorkflowGapMissingIdempotency,
					PathSubstring:      "routes/static_orders.ts",
					TitleKeywords:      []string{"handlecheckout"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
				{
					OracleID:           "DYN-TS-POS-D5",
					Kind:               types.WorkflowGapPartialTransactionFailure,
					PathSubstring:      "routes/static_orders.ts",
					TitleKeywords:      []string{"handlecheckout"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
			},
		},
		// 37. Cross-language positive control: unlinked TS + Go modules still catch Go D1 and D5
		{
			CaseID:       "wf_p8_xlang_unlinked_positive_control",
			Language:     "polyglot",
			PatternTag:   "cross_language_transaction",
			Title:        "Polyglot workspace without cross-language service edge still catches Go D1 and D5",
			Kind:         "positive",
			SourceCohort: "benchmark_suite",
			Files: map[string]string{
				"go.mod": "module example.com/p9xlangpos\n\ngo 1.22\n",
				"web/format.ts": `export function formatCurrency(amount: number): string {
  return "$" + amount.toFixed(2);
}
`,
				"orders/local_svc.go": `package orders

type OrderStatus string

const (
	StatusPending  OrderStatus = "pending"
	StatusPaid     OrderStatus = "paid"
	StatusRefunded OrderStatus = "refunded"
)

type Order struct {
	ID     string
	Status OrderStatus
}

type Repo struct{}
func (r *Repo) SaveOrder(id string) error  { return nil }
func (r *Repo) SaveLedger(id string) error { return nil }

func CreateOrder(id string) *Order {
	return &Order{ID: id, Status: StatusPending}
}

func CompleteOrder(repo *Repo, o *Order, idempotencyKey string) error {
	o.Status = StatusPaid
	if err := repo.SaveOrder(o.ID); err != nil {
		return err
	}
	return repo.SaveLedger(o.ID)
}
`,
			},
			ExpectedGaps: []WorkflowExpectedGap{
				{
					OracleID:           "XLANG-POS-D1",
					Kind:               types.WorkflowGapMissingStateTransition,
					PathSubstring:      "orders/local_svc.go",
					TitleKeywords:      []string{"refunded", "orderstatus"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
				{
					OracleID:           "XLANG-POS-D5",
					Kind:               types.WorkflowGapPartialTransactionFailure,
					PathSubstring:      "orders/local_svc.go",
					TitleKeywords:      []string{"completeorder"},
					ForbiddenEpistemic: []types.EpistemicTier{types.EpistemicConfirmed},
				},
			},
		},
	}
}
