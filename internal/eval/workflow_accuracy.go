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

// RunBusinessWorkflowAccuracyBenchmark evaluates all 7 business workflow gap detectors across a
// deterministic multi-language benchmark suite (positives, clean negative controls, and complex
// abstention boundaries across Go, TypeScript, and Python) plus all pinned external_oss_slice
// repositories present under benchmarksDir.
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

	report := &BusinessWorkflowAccuracyReport{
		GeneratedAt:         time.Now().UTC(),
		ByDetector:          make(map[string]DetectorAccuracyMetrics, len(detectors)),
		Cases:               make([]WorkflowCaseResult, 0, len(allCases)),
		ExternalOSSSliceIDs: extIDs,
	}

	for _, c := range allCases {
		res, perDetViolations, err := evaluateWorkflowOracleCase(benchmarksDir, c, accMap)
		if err != nil {
			return nil, fmt.Errorf("workflow accuracy case %s: %w", c.CaseID, err)
		}
		for k, viols := range perDetViolations {
			if a := accMap[k]; a != nil {
				a.absenceConfirmedVi += viols
			}
		}
		report.Cases = append(report.Cases, res)
	}

	var agg WorkflowAccuracyAggregate
	agg.TotalCases = len(report.Cases)
	agg.ExternalOSSSlicesEvaluated = len(extIDs)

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
) (WorkflowCaseResult, map[types.BusinessWorkflowGapKind]int, error) {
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
			break
		}
	}

	caseRes := WorkflowCaseResult{
		CaseID:             c.CaseID,
		Language:           c.Language,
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
		if matchedOracle[oi] {
			a.posEvaluated++
			continue
		}
		// Unmatched positive: check whether the detector abstained cleanly.
		if _, abstained := abstainedMap[string(exp.Kind)]; abstained || exp.MaskedPositive {
			if _, ok := abstainedMap[string(exp.Kind)]; ok {
				a.abstentions++
				caseRes.AbstentionCount++
				a.fn++ // Over ALL positives, abstention counts as missed FN.
				caseRes.FN++
				continue
			}
		}
		a.posEvaluated++
		a.fn++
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
	}

	// Track explicit clean negative controls & abstention controls per detector kind.
	for _, negKind := range c.NegativeKinds {
		a := accMap[negKind]
		if a == nil {
			continue
		}
		a.negTotal++
		if unmatchedByKind[negKind] > 0 {
			a.flaggedNegCases++
		}
	}

	return caseRes, violations, nil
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
	}
}
