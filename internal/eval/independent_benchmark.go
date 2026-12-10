package eval

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"crossverify/internal/intel"
	"crossverify/internal/pathutil"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

// EvaluationModeIndependentRealWorld identifies the independent multi-language real-world
// engineering intelligence benchmark suite.
const EvaluationModeIndependentRealWorld = "independent_realworld_intelligence_benchmark"

// RegressionPairedStaticOnlyNote explicitly discloses that mutation-based regression probes
// execute strictly on static project cohorts and are not paired in the live model-assisted arm.
const RegressionPairedStaticOnlyNote = "regression_detection_measured_on_static_cohorts_only_not_paired_in_live_model_arm"

const independentProjectMaxOpportunities = 35

// independentDiscoveryPerspectives returns the canonical full discovery perspective set
// used identically by both the static and live model-assisted benchmark arms so task-type
// adaptive perspective narrowing cannot skew paired comparisons.
func independentDiscoveryPerspectives() ([]types.DiscoveryPerspective, []string) {
	persps := types.AllDiscoveryPerspectives()
	names := make([]string, len(persps))
	for i, p := range persps {
		names[i] = string(p)
	}
	return persps, names
}

var errUnsafeBenchmarkPath = errors.New("unsafe benchmark path")

// IndependentBenchmarkOptions configures optional sub-benchmarks attached to an
// IndependentIntelligenceReport. The zero value executes the full default suite.
type IndependentBenchmarkOptions struct {
	SkipWorkflowAccuracy  bool
	SkipCodingTaskQuality bool
}

// RunIndependentIntelligenceBenchmark executes CrossVerify's real static intelligence pipeline
// (SyncGraph -> BuildUnderstanding -> RunDiscovery -> AnalyzeImpact -> incremental regression delta)
// across all independent project directories in independentDir, plus real production Go packages
// when liveRepoDir contains a Go module with internal/pathutil, internal/config, and internal/transport.
func RunIndependentIntelligenceBenchmark(
	ctx context.Context,
	independentDir string,
	liveRepoDir string,
) (*IndependentIntelligenceReport, error) {
	return RunIndependentIntelligenceBenchmarkWithOptions(ctx, independentDir, liveRepoDir, IndependentBenchmarkOptions{})
}

// RunIndependentIntelligenceBenchmarkWithOptions executes the static independent intelligence
// benchmark with optional opt-outs for WorkflowAccuracy and CodingTaskQuality sub-benchmarks.
func RunIndependentIntelligenceBenchmarkWithOptions(
	ctx context.Context,
	independentDir string,
	liveRepoDir string,
	opts IndependentBenchmarkOptions,
) (*IndependentIntelligenceReport, error) {
	return runIndependentWithSem(ctx, independentDir, liveRepoDir, opts, newEvalSem())
}

// runIndependentWithSem coordinates offline independent project and live-slice leaf workers
// without holding a semaphore permit itself; each leaf acquires 1 permit from sem.
func runIndependentWithSem(
	ctx context.Context,
	independentDir string,
	liveRepoDir string,
	opts IndependentBenchmarkOptions,
	sem evalSem,
) (*IndependentIntelligenceReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	entries, err := os.ReadDir(independentDir)
	if err != nil {
		return nil, fmt.Errorf("read independent benchmarks dir %q: %w", independentDir, err)
	}
	var projectNames []string
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			projectNames = append(projectNames, e.Name())
		}
	}
	sort.Strings(projectNames)
	if len(projectNames) == 0 {
		return nil, fmt.Errorf("no independent benchmark project directories found in %q", independentDir)
	}

	report := &IndependentIntelligenceReport{
		EvaluationMode: EvaluationModeIndependentRealWorld,
		GeneratedAt:    time.Now().UTC(),
	}

	oracleDir := filepath.Join(filepath.Dir(independentDir), filepath.Base(independentDir)+"_oracles")

	var (
		goModPath     string
		runLiveSlices bool
		liveModErr    error
	)
	if liveRepoDir != "" {
		goModPath = filepath.Join(liveRepoDir, "go.mod")
		goModInfo, statErr := os.Stat(goModPath)
		if statErr != nil {
			if !os.IsNotExist(statErr) {
				liveModErr = fmt.Errorf("evaluate live production codebase %q: stat go.mod: %w", liveRepoDir, statErr)
			}
		} else if goModInfo.IsDir() {
			liveModErr = fmt.Errorf("evaluate live production codebase %q: go.mod path %q is a directory", liveRepoDir, goModPath)
		} else {
			runLiveSlices = true
		}
	}

	// Preflight oracle leakage and manifest parsing in sorted project order before
	// launching parallel workers so the first malformed/leaked project is reported
	// deterministically regardless of goroutine permit scheduling.
	for _, name := range projectNames {
		projDir := filepath.Join(independentDir, name)
		if err := verifyNoOracleLeakage(projDir, oracleDir, name); err != nil {
			return nil, fmt.Errorf("evaluate independent project %s: %w", name, err)
		}
		manifest, err := loadIndependentManifest(name, oracleDir)
		if err != nil {
			return nil, fmt.Errorf("evaluate independent project %s: %w", name, err)
		}
		if !strings.EqualFold(manifest.ProjectID, name) {
			if err := verifyNoOracleLeakage(projDir, oracleDir, manifest.ProjectID); err != nil {
				return nil, fmt.Errorf("evaluate independent project %s: %w", name, err)
			}
		}
	}

	if liveModErr != nil {
		return nil, liveModErr
	}

	type preparedLiveSlice struct {
		manifest IndependentProjectManifest
		packages []string
		present  bool
	}
	livePlans := make([]preparedLiveSlice, len(liveGoProductionSlices))
	if runLiveSlices {
		// Preflight live Go slices sequentially in canonical slice order (06 before 07)
		// so missing/malformed sibling oracle manifests report deterministic first-slice errors
		// regardless of worker goroutine scheduling.
		for i, loc := range liveGoProductionSlices {
			manifest, pkgs, present, perr := preflightLiveGoSlice(liveRepoDir, oracleDir, loc)
			if perr != nil {
				return nil, fmt.Errorf("evaluate live production codebase %q: %w", liveRepoDir, perr)
			}
			livePlans[i] = preparedLiveSlice{
				manifest: manifest,
				packages: pkgs,
				present:  present,
			}
		}
	}

	projResults := make([]IndependentProjectResult, len(projectNames))
	projErrs := make([]error, len(projectNames))
	liveResults := make([]IndependentProjectResult, len(liveGoProductionSlices))
	liveOK := make([]bool, len(liveGoProductionSlices))
	liveErrs := make([]error, len(liveGoProductionSlices))

	childCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	for i, name := range projectNames {
		wg.Add(1)
		go func(idx int, projName string) {
			defer wg.Done()
			if aerr := sem.acquire(childCtx); aerr != nil {
				projErrs[idx] = fmt.Errorf("evaluate independent project %s: %w", projName, aerr)
				return
			}
			defer sem.release()
			projDir := filepath.Join(independentDir, projName)
			res, perr := evaluateIndependentProject(childCtx, projDir, oracleDir)
			if perr != nil {
				projErrs[idx] = fmt.Errorf("evaluate independent project %s: %w", projName, perr)
				cancel()
				return
			}
			projResults[idx] = res
		}(i, name)
	}

	if runLiveSlices {
		for i, plan := range livePlans {
			if !plan.present {
				continue
			}
			wg.Add(1)
			go func(idx int, p preparedLiveSlice) {
				defer wg.Done()
				if aerr := sem.acquire(childCtx); aerr != nil {
					liveErrs[idx] = fmt.Errorf("evaluate live production codebase %q: %w", liveRepoDir, aerr)
					return
				}
				defer sem.release()
				tmpDir, merr := materializeLiveGoSlice(liveRepoDir, goModPath, p.packages)
				if merr != nil {
					liveErrs[idx] = fmt.Errorf("evaluate live production codebase %q: %w", liveRepoDir, merr)
					cancel()
					return
				}
				defer os.RemoveAll(tmpDir)
				res, serr := evaluateMaterializedLiveGoSlice(childCtx, tmpDir, oracleDir, p.manifest)
				if serr != nil {
					liveErrs[idx] = fmt.Errorf("evaluate live production codebase %q: %w", liveRepoDir, serr)
					cancel()
					return
				}
				liveResults[idx] = res
				liveOK[idx] = true
			}(i, plan)
		}
	}
	wg.Wait()

	allErrs := make([]error, 0, len(projErrs)+len(liveErrs))
	allErrs = append(allErrs, projErrs...)
	allErrs = append(allErrs, liveErrs...)
	if firstErr := selectDeterministicError(ctx, allErrs); firstErr != nil {
		return nil, firstErr
	}

	// Register projects sequentially in exact input order so duplicate-ID diagnostics
	// and report.Projects ordering are 100% deterministic.
	reg := newBenchmarkProjectRegistry(len(projectNames) + len(liveGoProductionSlices))
	for i, name := range projectNames {
		res := projResults[i]
		if uerr := reg.register(res.ProjectID, formatBenchmarkSource(cohortLabelForResult(res), name)); uerr != nil {
			return nil, uerr
		}
		report.Projects = append(report.Projects, res)
	}
	if runLiveSlices {
		for i, loc := range liveGoProductionSlices {
			if !liveOK[i] {
				continue
			}
			res := liveResults[i]
			if uerr := reg.register(res.ProjectID, formatBenchmarkSource(cohortLabelForResult(res), loc.projectID)); uerr != nil {
				return nil, uerr
			}
			report.Projects = append(report.Projects, res)
		}
	}

	if uerr := validateUniqueStaticProjectResults(report.Projects); uerr != nil {
		return nil, uerr
	}

	aggregateIndependentReport(report)

	if !opts.SkipWorkflowAccuracy || !opts.SkipCodingTaskQuality {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var (
			wfAcc   *BusinessWorkflowAccuracyReport
			cqRep   *CodingTaskQualityReport
			subErrs = make([]error, 2)
			subWG   sync.WaitGroup
		)
		subCtx, subCancel := context.WithCancel(ctx)
		defer subCancel()

		if !opts.SkipWorkflowAccuracy {
			subWG.Add(1)
			go func() {
				defer subWG.Done()
				if aerr := sem.acquire(subCtx); aerr != nil {
					subErrs[0] = fmt.Errorf("run business workflow accuracy benchmark: %w", aerr)
					return
				}
				defer sem.release()
				r, wfErr := RunBusinessWorkflowAccuracyBenchmark(independentDir)
				if wfErr != nil {
					subErrs[0] = fmt.Errorf("run business workflow accuracy benchmark: %w", wfErr)
					subCancel()
					return
				}
				wfAcc = r
			}()
		}

		if !opts.SkipCodingTaskQuality {
			subWG.Add(1)
			go func() {
				defer subWG.Done()
				if aerr := sem.acquire(subCtx); aerr != nil {
					subErrs[1] = fmt.Errorf("run coding task quality benchmark: %w", aerr)
					return
				}
				defer sem.release()
				r, cqErr := RunCodingTaskQualityBenchmark()
				if cqErr != nil {
					subErrs[1] = fmt.Errorf("run coding task quality benchmark: %w", cqErr)
					subCancel()
					return
				}
				cqRep = r
			}()
		}

		subWG.Wait()
		if firstErr := selectDeterministicError(ctx, subErrs); firstErr != nil {
			return nil, firstErr
		}
		report.WorkflowAccuracy = wfAcc
		report.CodingTaskQuality = cqRep
	}

	populateIndependentReportDisclosures(report)
	return report, nil
}

type seenBenchmarkProject struct {
	rawID  string
	source string
}

type benchmarkProjectRegistry struct {
	seen map[string]seenBenchmarkProject
}

func newBenchmarkProjectRegistry(capHint int) *benchmarkProjectRegistry {
	return &benchmarkProjectRegistry{
		seen: make(map[string]seenBenchmarkProject, capHint),
	}
}

func normalizedBenchmarkProjectID(projectID string) string {
	return strings.ToLower(strings.TrimSpace(projectID))
}

func cohortLabelForResult(res IndependentProjectResult) string {
	switch {
	case res.IsExternalOSSSlice:
		return "external_repos"
	case res.IsLiveProductionCode:
		return "live_internal_repos"
	default:
		return "curated_fixtures"
	}
}

func cohortLabelForManifest(m IndependentProjectManifest, isLiveSlice bool) string {
	switch {
	case m.SourceKind == "external_oss_slice":
		return "external_repos"
	case isLiveSlice:
		return "live_internal_repos"
	default:
		return "curated_fixtures"
	}
}

func formatBenchmarkSource(cohort, sliceName string) string {
	sliceName = strings.TrimSpace(sliceName)
	if sliceName == "" {
		return cohort
	}
	return fmt.Sprintf("%s (%s)", cohort, sliceName)
}

func formatDuplicateBenchmarkProjectError(curID, prevID, prevSource, curSource string) error {
	if prevID != curID {
		return fmt.Errorf("duplicate benchmark project_id %q (conflicts with %q) across %s and %s", curID, prevID, prevSource, curSource)
	}
	return fmt.Errorf("duplicate benchmark project_id %q across %s and %s", curID, prevSource, curSource)
}

func (r *benchmarkProjectRegistry) register(rawID, source string) error {
	key := normalizedBenchmarkProjectID(rawID)
	if key == "" {
		return fmt.Errorf("empty benchmark project_id in %s", source)
	}
	if prev, dup := r.seen[key]; dup {
		return formatDuplicateBenchmarkProjectError(rawID, prev.rawID, prev.source, source)
	}
	r.seen[key] = seenBenchmarkProject{rawID: rawID, source: source}
	return nil
}

func validateUniqueStaticProjectResults(projects []IndependentProjectResult) error {
	reg := newBenchmarkProjectRegistry(len(projects))
	for i, p := range projects {
		src := formatBenchmarkSource(cohortLabelForResult(p), fmt.Sprintf("index %d", i))
		if err := reg.register(p.ProjectID, src); err != nil {
			return err
		}
	}
	return nil
}

func defaultHumanEvaluationReport() *HumanEvaluationReport {
	return &HumanEvaluationReport{
		Executed: false,
		Status:   "not_conducted",
		RubricDimensions: []string{
			"requirement_omission_relevance",
			"business_workflow_accuracy",
			"architecture_tradeoff_quality",
			"recommendation_actionability",
			"false_positive_burden",
		},
		Disclaimer: "Human engineering evaluation has not been conducted; automated curated fixtures, external OSS slices, and internal Go slices do NOT establish human-evaluated general engineering intelligence.",
	}
}

// BuildEvaluationProvenanceBreakdown constructs an explicit 3-way provenance separation across
// self-generated/offline fixtures, live external model results, and independent human evaluations.
// Cohorts are strictly separated and Pooled is unconditionally false.
func BuildEvaluationProvenanceBreakdown(report *IndependentIntelligenceReport) *EvaluationProvenanceBreakdown {
	var syntheticCount, externalOSSCount, liveInternalCount int
	totalStatic := 0
	if report != nil {
		totalStatic = len(report.Projects)
		for _, p := range report.Projects {
			switch {
			case p.IsExternalOSSSlice:
				externalOSSCount++
			case p.IsLiveProductionCode:
				liveInternalCount++
			default:
				syntheticCount++
			}
		}
	}

	selfGen := ProvenanceCohortStatus{
		Executed:  totalStatic > 0,
		Status:    "not_conducted",
		CaseCount: totalStatic,
		SourceDescription: fmt.Sprintf(
			"Offline deterministic static fixtures (%d curated synthetic, %d pinned external OSS slices, %d internal Go slices); zero live LLM calls and never pooled with live model or human evaluations.",
			syntheticCount, externalOSSCount, liveInternalCount,
		),
	}
	if totalStatic > 0 {
		selfGen.Status = "completed"
	}

	liveCohort := ProvenanceCohortStatus{
		Executed:          false,
		Status:            "not_conducted",
		CaseCount:         0,
		SourceDescription: "Live model-assisted evaluation not executed (offline static-only mode).",
	}
	if report != nil && report.ModelAssisted != nil && report.ModelAssisted.Executed {
		ma := report.ModelAssisted
		seenLive := make(map[string]bool)
		for _, id := range ma.QualifiedSingleProjectIDs {
			seenLive[id] = true
		}
		for _, id := range ma.QualifiedMultiProjectIDs {
			seenLive[id] = true
		}
		for _, id := range ma.PairedProjectIDs {
			seenLive[id] = true
		}
		liveStatus := "completed"
		if len(seenLive) == 0 {
			liveStatus = "degraded"
		} else if len(ma.IncompleteArmProjects) > 0 || len(ma.DegradedProjectIDs) > 0 || len(ma.SkippedProjectIDs) > 0 {
			liveStatus = "partial"
		}
		liveCohort = ProvenanceCohortStatus{
			Executed:          true,
			Status:            liveStatus,
			CaseCount:         len(seenLive),
			SourceDescription: "Live external model-assisted benchmark runs (SingleModel and/or MultiModel arms) executed under a shared suite budget cap; strictly separated from static fixtures and human evaluations.",
		}
	}

	humanCohort := ProvenanceCohortStatus{
		Executed:           false,
		Status:             "not_conducted",
		CaseCount:          0,
		SubmissionCount:    0,
		TrustedAttestation: false,
		SourceDescription:  "Independent human evaluation has not been conducted (status=not_conducted); automated fixtures and live model results do not substitute for human judgment.",
	}
	if report != nil && report.HumanEvaluation != nil && report.HumanEvaluation.Executed {
		he := report.HumanEvaluation
		trusted := he.ProvenanceMode == HumanEvalProvenanceModeOperatorAttested &&
			strings.TrimSpace(he.AttestedBy) != "" &&
			strings.TrimSpace(he.ExportManifestSHA256) != "" &&
			strings.TrimSpace(he.ExternalReceiptSHA256) != ""
		humanCohort = ProvenanceCohortStatus{
			Executed:           true,
			Status:             he.Status,
			CaseCount:          len(he.EvaluatedProjectIDs),
			SubmissionCount:    he.SubmissionsCount,
			TrustedAttestation: trusted,
			SourceDescription:  "Independent blind human engineer evaluations verified against trusted export-time manifest and external operator attestation receipt; never pooled with automated fixture or live model metrics.",
		}
	}

	return &EvaluationProvenanceBreakdown{
		SelfGeneratedFixtures:       selfGen,
		LiveModelResults:            liveCohort,
		IndependentHumanEvaluations: humanCohort,
		Pooled:                      false,
	}
}

// RefreshIndependentReportProvenance recalculates disclosures and 3-way provenance separation
// after attaching live model results or verified human evaluation results.
func RefreshIndependentReportProvenance(report *IndependentIntelligenceReport) {
	populateIndependentReportDisclosures(report)
}

// AttachVerifiedHumanEvaluation validates and scores humanEvalDir through the single shared
// ImportAndScoreHumanEvalWithOptions pipeline, attaches the result to report without pooling it
// into automated fixture or live model ratios, and refreshes 3-way provenance disclosures.
func AttachVerifiedHumanEvaluation(
	report *IndependentIntelligenceReport,
	humanEvalDir string,
	expectedMinRaters int,
	opts HumanEvalTrustOptions,
) error {
	if report == nil {
		return errors.New("independent benchmark report is nil")
	}
	he, err := ImportAndScoreHumanEvalWithOptions(humanEvalDir, expectedMinRaters, opts)
	if err != nil {
		return err
	}
	report.HumanEvaluation = he
	RefreshIndependentReportProvenance(report)
	return nil
}

// RunIndependentIntelligenceSuite executes the static independent benchmark and optionally
// validates/attaches an operator-attested human evaluation bundle through the single shared scorer.
// Human-eval validation runs fail-fast before expensive sub-benchmarks so tampered or unattested
// bundles fail closed immediately.
func RunIndependentIntelligenceSuite(
	ctx context.Context,
	independentDir string,
	liveRepoDir string,
	humanEvalDir string,
	opts HumanEvalTrustOptions,
) (*IndependentIntelligenceReport, error) {
	var verifiedHE *HumanEvaluationReport
	if strings.TrimSpace(humanEvalDir) != "" || strings.TrimSpace(opts.CandidateOperatorStateDir) != "" {
		he, err := ImportAndScoreHumanEvalWithOptions(humanEvalDir, 1, opts)
		if err != nil {
			return nil, err
		}
		verifiedHE = he
	}
	report, err := RunIndependentIntelligenceBenchmark(ctx, independentDir, liveRepoDir)
	if err != nil {
		return nil, err
	}
	if verifiedHE != nil {
		report.HumanEvaluation = verifiedHE
		RefreshIndependentReportProvenance(report)
	}
	return report, nil
}

func populateIndependentReportDisclosures(report *IndependentIntelligenceReport) {
	if report == nil {
		return
	}
	syntheticCount := 0
	externalOSSCount := 0
	liveCount := 0
	for _, p := range report.Projects {
		switch {
		case p.IsExternalOSSSlice:
			externalOSSCount++
		case p.IsLiveProductionCode:
			liveCount++
		default:
			syntheticCount++
		}
	}
	if report.HumanEvaluation == nil {
		report.HumanEvaluation = defaultHumanEvaluationReport()
	}
	report.ProvenanceBreakdown = BuildEvaluationProvenanceBreakdown(report)
	report.GateCoverage = "Advisory diagnostic benchmark reported alongside, and evaluated separately from, the Phase 5 Release Gate (which gates the deterministic 12D and 7-archetype suite)."
	humanLim := "Human evaluation has not been conducted (status=not_conducted); automated static fixtures and external OSS slices do NOT establish human-evaluated general engineering intelligence."
	if he := report.HumanEvaluation; he != nil && he.Executed {
		humanLim = fmt.Sprintf("Human evaluation status=%s (%d unique evaluator(s), %d blind submission(s)); automated static fixtures remain separate from human rubric scores.", he.Status, he.UniqueEvaluators, he.SubmissionsCount)
	}
	report.Limitations = []string{
		"Offline deterministic static-only evaluation ($0 cost, zero live LLM provider calls); model-assisted reasoning requires explicit --live --enable-live-runner execution with configured credentials and --budget-usd.",
		fmt.Sprintf("Scope covers %d curated synthetic fixture(s), %d pinned MIT/BSD external open-source project slice(s) (go-chi/chi, honojs/hono, Kludex/starlette, hibiken/asynq, encode/httpx), plus %d selected internal Go package slice(s) of CrossVerify.", syntheticCount, externalOSSCount, liveCount),
		"Evidence accuracy verifies that cited workspace paths and line numbers exist on disk (not full semantic runtime equivalence).",
		"Known static signal bounds: boolean-only connect() methods without concrete resource handles are not flagged as connection leaks, TS/JS and Python extraction uses pure-Go structural parsers (capped below Go AST epistemic CONFIRMED), and Go cross-module resolution supports go.work and single-level local go.mod replace directives.",
		humanLim,
	}
}

func resolveIndependentManifestPath(projDir, oracleDir string) (string, error) {
	if strings.TrimSpace(oracleDir) == "" {
		return "", fmt.Errorf("oracle directory is required for independent project %q", filepath.Base(projDir))
	}
	projName := filepath.Base(projDir)
	return filepath.Join(oracleDir, projName+".json"), nil
}

func loadIndependentManifest(projectName, oracleDir string) (IndependentProjectManifest, error) {
	manifestPath, err := resolveIndependentManifestPath(projectName, oracleDir)
	if err != nil {
		return IndependentProjectManifest{}, err
	}
	rawManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		return IndependentProjectManifest{}, fmt.Errorf("read oracle manifest (%s): %w", manifestPath, err)
	}
	var manifest IndependentProjectManifest
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		return IndependentProjectManifest{}, fmt.Errorf("parse oracle manifest (%s): %w", manifestPath, err)
	}
	if manifest.ProjectID == "" {
		manifest.ProjectID = filepath.Base(projectName)
	}
	return manifest, nil
}

// verifyNoOracleLeakage walks projDir and fails closed if any file:
//   - matches benchmark_manifest.json or <projectName>.json (case-insensitive),
//   - matches the raw SHA-256 or canonicalized JSON SHA-256 of any .json file in oracleDir, or
//   - contains a JSON object matching the IndependentProjectManifest oracle schema (regardless of extension).
func verifyNoOracleLeakage(projDir, oracleDir string, projectNames ...string) error {
	forbidden := make([]string, 0, 1+len(projectNames))
	forbidden = append(forbidden, "benchmark_manifest.json")
	for _, name := range projectNames {
		trimmed := strings.TrimSpace(name)
		if trimmed != "" {
			forbidden = append(forbidden, trimmed+".json")
		}
	}

	oracleRawHashes, oracleCanonHashes, err := loadOracleContentHashes(oracleDir)
	if err != nil {
		return err
	}

	return filepath.WalkDir(projDir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			return nil
		}
		base := d.Name()
		for _, want := range forbidden {
			if strings.EqualFold(base, want) {
				return fmt.Errorf("oracle leakage: forbidden oracle file %q found inside fixture workspace %q (oracles must reside strictly in the sibling *_oracles directory)", p, projDir)
			}
		}

		raw, rerr := os.ReadFile(p)
		if rerr != nil {
			return fmt.Errorf("read fixture file %q during oracle-leakage check: %w", p, rerr)
		}
		rawHash := sha256.Sum256(raw)
		if oracleName, ok := oracleRawHashes[rawHash]; ok {
			return fmt.Errorf("oracle leakage: file %q inside fixture workspace %q matches sibling oracle %q by SHA-256 (oracles must reside strictly in the sibling *_oracles directory)", p, projDir, oracleName)
		}

		isJSONExt := strings.EqualFold(filepath.Ext(base), ".json")
		trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
		if isJSONExt || bytes.HasPrefix(trimmed, []byte("{")) {
			if canonHash, ok := canonicalJSONSHA256(trimmed); ok {
				if oracleName, matched := oracleCanonHashes[canonHash]; matched {
					return fmt.Errorf("oracle leakage: file %q inside fixture workspace %q matches sibling oracle %q by canonicalized JSON SHA-256 (oracles must reside strictly in the sibling *_oracles directory)", p, projDir, oracleName)
				}
			}
			if looksLikeIndependentOracleJSON(trimmed) {
				return fmt.Errorf("oracle leakage: file %q inside fixture workspace %q matches IndependentProjectManifest oracle schema (oracles must reside strictly in the sibling *_oracles directory)", p, projDir)
			}
		}
		return nil
	})
}

func loadOracleContentHashes(oracleDir string) (map[[32]byte]string, map[[32]byte]string, error) {
	rawHashes := make(map[[32]byte]string)
	canonHashes := make(map[[32]byte]string)
	if strings.TrimSpace(oracleDir) == "" {
		return rawHashes, canonHashes, nil
	}
	entries, err := os.ReadDir(oracleDir)
	if err != nil {
		if os.IsNotExist(err) {
			return rawHashes, canonHashes, nil
		}
		return nil, nil, fmt.Errorf("read oracle directory %q: %w", oracleDir, err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".json") {
			continue
		}
		oraclePath := filepath.Join(oracleDir, entry.Name())
		raw, rerr := os.ReadFile(oraclePath)
		if rerr != nil {
			return nil, nil, fmt.Errorf("read oracle file %q: %w", oraclePath, rerr)
		}
		rawHashes[sha256.Sum256(raw)] = entry.Name()
		if canonHash, ok := canonicalJSONSHA256(raw); ok {
			canonHashes[canonHash] = entry.Name()
		}
	}
	return rawHashes, canonHashes, nil
}

func canonicalJSONSHA256(raw []byte) ([32]byte, bool) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return [32]byte{}, false
	}
	canon, err := json.Marshal(v)
	if err != nil {
		return [32]byte{}, false
	}
	return sha256.Sum256(canon), true
}

func looksLikeIndependentOracleJSON(raw []byte) bool {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return false
	}
	var manifest IndependentProjectManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return false
	}
	_, hasTargets := top["targets"]
	_, hasOracle := top["recommendation_oracle"]
	if hasTargets && hasOracle {
		return true
	}
	return len(manifest.Targets) > 0 || len(manifest.RecommendationOracle) > 0
}

func evaluateIndependentProject(ctx context.Context, projDir, oracleDir string) (IndependentProjectResult, error) {
	setupStart := time.Now()
	projName := filepath.Base(projDir)
	if err := verifyNoOracleLeakage(projDir, oracleDir, projName); err != nil {
		return IndependentProjectResult{}, err
	}
	manifest, err := loadIndependentManifest(projName, oracleDir)
	if err != nil {
		return IndependentProjectResult{}, err
	}
	if !strings.EqualFold(manifest.ProjectID, projName) {
		if err := verifyNoOracleLeakage(projDir, oracleDir, manifest.ProjectID); err != nil {
			return IndependentProjectResult{}, err
		}
	}

	// Copy project into an isolated temp workspace so regression mutations never dirty the repo.
	// Oracle separation has already been enforced fail-closed via verifyNoOracleLeakage.
	wsDir, err := copyIndependentWorkspace(projDir)
	if err != nil {
		return IndependentProjectResult{}, err
	}
	defer os.RemoveAll(wsDir)
	setupElapsed := time.Since(setupStart)

	allPerspectives, _ := independentDiscoveryPerspectives()
	analysisStart := time.Now()
	sb, err := sandbox.New(wsDir, nil, nil)
	if err != nil {
		return IndependentProjectResult{}, fmt.Errorf("sandbox.New: %w", err)
	}
	graph, err := intel.SyncGraph(ctx, sb, nil, intel.SyncOptions{
		WorkspaceHash: "ind-" + manifest.ProjectID,
		WorkspacePath: wsDir,
		VerifyContent: true,
	})
	if err != nil {
		return IndependentProjectResult{}, fmt.Errorf("SyncGraph: %w", err)
	}

	understanding, err := intel.BuildUnderstanding(sb, graph, nil, nil, 0)
	if err != nil {
		return IndependentProjectResult{}, fmt.Errorf("BuildUnderstanding: %w", err)
	}
	discRes, err := intel.RunDiscovery(sb, graph, intel.DiscoverOptions{
		Perspectives:          allPerspectives,
		MaxOpportunities:      independentProjectMaxOpportunities,
		IncludeEvolutionRisks: true,
	})
	if err != nil {
		return IndependentProjectResult{}, fmt.Errorf("RunDiscovery: %w", err)
	}

	var impactReport types.SystemImpactReport
	if len(manifest.ImpactTargetFiles) > 0 {
		impactReport, err = intel.AnalyzeImpact(sb, graph, intel.ImpactOptions{
			TargetPaths:    manifest.ImpactTargetFiles,
			ProposedChange: "Modify core domain/model interface",
			MaxDepth:       4,
		})
		if err != nil {
			return IndependentProjectResult{}, fmt.Errorf("AnalyzeImpact: %w", err)
		}
	}

	codeFiles, semanticFiles := countSemanticExtractorCoverage(graph)
	svcExp, svcMatched := scoreExpectedServiceEdges(graph, manifest.ExpectedServiceEdges)

	res := IndependentProjectResult{
		ProjectID:                   manifest.ProjectID,
		Language:                    manifest.Language,
		SourceKind:                  manifest.SourceKind,
		UpstreamRepo:                manifest.UpstreamRepo,
		UpstreamCommit:              manifest.UpstreamCommit,
		License:                     manifest.License,
		IsExternalOSSSlice:          manifest.SourceKind == "external_oss_slice",
		IndexedFiles:                len(graph.Files),
		IndexedNodes:                len(graph.Nodes),
		CodeFilesTotal:              codeFiles,
		SemanticExtractorFiles:      semanticFiles,
		ExpectedServiceEdgesTotal:   svcExp,
		ExpectedServiceEdgesMatched: svcMatched,
		ControlFilesTotal:           len(manifest.ControlFiles),
		RegressionsTotal:            len(manifest.Regressions),
	}

	// Build control file set (normalized slash paths).
	controlSet := buildControlSet(manifest.ControlFiles)
	res.ControlFilesTotal = len(controlSet)

	// 1. Evaluate Evidence Accuracy across ALL emitted refs (Understanding + Discovery + Impact).
	allRefs := collectAllEvidenceRefs(understanding, discRes, impactReport)
	res.EvidenceRefsTotal = len(allRefs)
	for _, ref := range allRefs {
		if verifyEvidenceRefOnDisk(sb, wsDir, ref) {
			res.EvidenceRefsVerified++
		}
	}

	// 2. Evaluate False Positive Rate against clean control files using shared scoring rule.
	res.FlaggedControlFiles = scoreFlaggedControlFiles(discRes.Opportunities, controlSet)
	res.ControlFilesFlagged = len(res.FlaggedControlFiles)

	// 3. Evaluate Requirement Omission, Functional Completeness, Implicit Gaps, and Architecture Insight targets
	// strictly against non-speculative discovery opportunities (symmetrical with precision scoring;
	// speculative EvolutionRisks are excluded from both recall and precision).
	for _, tgt := range manifest.Targets {
		isImplicit := strings.EqualFold(strings.TrimSpace(tgt.TargetClass), "implicit")
		switch tgt.Kind {
		case "requirement_omission":
			res.RequirementOmissionsTotal++
		case "functional_gap":
			res.FunctionalGapsTotal++
		case "architecture_insight":
			res.ArchitectureInsightsTotal++
		}
		if isImplicit {
			res.ImplicitGapsTotal++
		}
		matched := matchesIndependentTarget(tgt, discRes.Opportunities, understanding)
		if matched {
			switch tgt.Kind {
			case "requirement_omission":
				res.RequirementOmissionsMatched++
			case "functional_gap":
				res.FunctionalGapsMatched++
			case "architecture_insight":
				res.ArchitectureInsightsMatched++
			}
			if isImplicit {
				res.ImplicitGapsMatched++
			}
		} else {
			res.MissedTargetIDs = append(res.MissedTargetIDs, tgt.ID)
		}
	}

	// Score blast-radius module coverage (recall & precision) separately from architecture discovery insights.
	res.BlastRadiusEmitted = countDownstreamBlastModulesEmitted(impactReport.RelatedModules.AffectedItems, manifest)
	for _, wantMod := range manifest.ExpectedBlastModules {
		res.BlastRadiusTotal++
		if matchesBlastModule(impactReport.RelatedModules.AffectedItems, wantMod) {
			res.BlastRadiusMatched++
		} else {
			res.MissedTargetIDs = append(res.MissedTargetIDs, "BLAST:"+wantMod)
		}
	}

	// 4. Evaluate Useful Recommendation Precision, Architecture Insight Precision, and
	// Recommendation Acceptance Rate against the independently authored project oracle rubric.
	res.EmittedRecommendations = len(discRes.Opportunities)
	res.EmittedFindings = make([]EvaluatedFindingItem, 0, len(discRes.Opportunities))
	for _, opp := range discRes.Opportunities {
		useful, accepted := scoreRecommendationAgainstOracle(opp, sb, wsDir, controlSet, manifest.RecommendationOracle)
		if useful {
			res.UsefulRecommendations++
		}
		if accepted {
			res.AcceptedRecommendations++
		}
		res.EmittedFindings = append(res.EmittedFindings, buildEvaluatedFindingItem(opp, useful, accepted))
	}
	res.FindingLevelFPCount = res.EmittedRecommendations - res.UsefulRecommendations
	res.FindingLevelFNCount = (res.RequirementOmissionsTotal - res.RequirementOmissionsMatched) +
		(res.FunctionalGapsTotal - res.FunctionalGapsMatched) +
		(res.ArchitectureInsightsTotal - res.ArchitectureInsightsMatched)
	res.ArchitectureInsightsEmitted, res.ArchitectureInsightsValid = scoreArchitectureInsightPrecision(
		discRes.Opportunities, sb, wsDir, controlSet, manifest.Targets, manifest.RecommendationOracle,
	)
	res.ArchitectureInsightPrecision = safePrecisionRatio(res.ArchitectureInsightsValid, res.ArchitectureInsightsEmitted)
	res.LatencyMs = time.Since(analysisStart).Milliseconds()

	// 5. Evaluate Regression Detection via live workspace mutation + incremental sync + impact + discovery delta.
	// Timed separately from paired analysis + scoring latency.
	probeStart := time.Now()
	baselineIDs := map[string]bool{}
	for _, o := range discRes.Opportunities {
		baselineIDs[o.ID] = true
	}
	for _, reg := range manifest.Regressions {
		detected, rerr := runRegressionDetectionProbe(ctx, wsDir, sb, graph, baselineIDs, reg)
		if rerr != nil {
			if errors.Is(rerr, errUnsafeBenchmarkPath) {
				return IndependentProjectResult{}, fmt.Errorf("regression probe %s: %w", reg.ID, rerr)
			}
			continue
		}
		if detected {
			res.RegressionsDetected++
		}
	}

	res.SetupAndProbeLatencyMs = (setupElapsed + time.Since(probeStart)).Milliseconds()
	res.CostUSD = 0.0
	return res, nil
}

type liveGoSliceLocator struct {
	projectID       string
	defaultPackages []string
}

var liveGoProductionSlices = []liveGoSliceLocator{
	{
		projectID:       "06_live_crossverify_core_packages",
		defaultPackages: []string{"internal/pathutil", "internal/config", "internal/transport"},
	},
	{
		projectID:       "07_live_crossverify_intel_collab_packages",
		defaultPackages: []string{"internal/types", "internal/roles", "internal/collab", "internal/gate", "internal/intel"},
	},
}

func validateStrictRelativeSubpath(rawPath, kind string) (string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", fmt.Errorf("%w: empty %s path", errUnsafeBenchmarkPath, kind)
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", fmt.Errorf("%w: %s path %q contains NUL byte", errUnsafeBenchmarkPath, kind, rawPath)
	}
	unquoted := strings.Trim(trimmed, "`\"'")
	if unquoted == "" || unquoted != trimmed {
		return "", fmt.Errorf("%w: %s path %q contains disallowed surrounding quotes", errUnsafeBenchmarkPath, kind, rawPath)
	}
	if strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "\\") {
		return "", fmt.Errorf("%w: %s path %q must be relative to workspace root", errUnsafeBenchmarkPath, kind, rawPath)
	}
	native := filepath.FromSlash(trimmed)
	if filepath.IsAbs(native) || filepath.VolumeName(native) != "" || (len(trimmed) >= 2 && trimmed[1] == ':') {
		return "", fmt.Errorf("%w: %s path %q must not be absolute or volume-qualified", errUnsafeBenchmarkPath, kind, rawPath)
	}
	slashed := strings.ReplaceAll(trimmed, "\\", "/")
	for _, seg := range strings.Split(slashed, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: %s path %q escapes workspace root", errUnsafeBenchmarkPath, kind, rawPath)
		}
	}
	cleanSlash := path.Clean(slashed)
	if cleanSlash == "" || cleanSlash == "." || cleanSlash == ".." || strings.HasPrefix(cleanSlash, "../") || strings.HasPrefix(cleanSlash, "/") {
		return "", fmt.Errorf("%w: %s path %q must reference a subpath beneath workspace root", errUnsafeBenchmarkPath, kind, rawPath)
	}
	return cleanSlash, nil
}

func inspectContainedComponents(canonRoot, relSlash string, allowMissing bool) (os.FileInfo, bool, error) {
	parts := strings.Split(relSlash, "/")
	cur := canonRoot
	var lastInfo os.FileInfo
	for i, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return nil, false, fmt.Errorf("%w: invalid relative component %q in %q", errUnsafeBenchmarkPath, seg, relSlash)
		}
		cur = filepath.Join(cur, seg)
		fi, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) && allowMissing {
				return nil, true, nil
			}
			return nil, false, err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, false, fmt.Errorf("%w: symlink component %q is not allowed", errUnsafeBenchmarkPath, strings.Join(parts[:i+1], "/"))
		}
		if i < len(parts)-1 && fi.Mode()&fs.ModeType != fs.ModeDir {
			return nil, false, fmt.Errorf("%w: intermediate component %q is not a directory", errUnsafeBenchmarkPath, strings.Join(parts[:i+1], "/"))
		}
		lastInfo = fi
	}
	return lastInfo, false, nil
}

func resolveContainedLivePackagePath(rootDir, rawPkg string, mustExist bool) (string, string, bool, error) {
	cleanRel, err := validateStrictRelativeSubpath(rawPkg, "live package")
	if err != nil {
		return "", "", false, err
	}
	canonRoot, err := pathutil.CanonicalizeRoot(rootDir)
	if err != nil {
		return "", "", false, fmt.Errorf("canonicalize root %q: %w", rootDir, err)
	}
	resolvedAbs, relSlash, missingOnDisk, err := pathutil.ResolveWorkspacePath(cleanRel, canonRoot, true)
	if err != nil {
		return "", "", false, fmt.Errorf("%w: live package %q: %v", errUnsafeBenchmarkPath, rawPkg, err)
	}
	if relSlash == "" || relSlash == "." || relSlash == ".." || strings.HasPrefix(relSlash, "../") {
		return "", "", false, fmt.Errorf("%w: live package %q resolves outside workspace subpath", errUnsafeBenchmarkPath, rawPkg)
	}
	info, compMissing, cerr := inspectContainedComponents(canonRoot, cleanRel, !mustExist)
	if cerr != nil {
		return "", "", false, fmt.Errorf("inspect live package %q: %w", rawPkg, cerr)
	}
	if missingOnDisk || compMissing {
		if mustExist {
			return "", "", true, fmt.Errorf("live package %s does not exist under %q", rawPkg, rootDir)
		}
		return resolvedAbs, relSlash, true, nil
	}
	resolvedInfo, lerr := os.Lstat(resolvedAbs)
	if lerr != nil {
		return "", "", false, fmt.Errorf("lstat live package %s: %w", rawPkg, lerr)
	}
	if info.Mode()&fs.ModeType != fs.ModeDir || resolvedInfo.Mode()&fs.ModeType != fs.ModeDir {
		return "", "", false, fmt.Errorf("live package %s is not a directory", rawPkg)
	}
	return resolvedAbs, relSlash, false, nil
}

func resolveContainedRegularFile(rootDir, rawTarget, kind string) (string, string, error) {
	cleanRel, err := validateStrictRelativeSubpath(rawTarget, kind)
	if err != nil {
		return "", "", err
	}
	canonRoot, err := pathutil.CanonicalizeRoot(rootDir)
	if err != nil {
		return "", "", fmt.Errorf("canonicalize root %q: %w", rootDir, err)
	}
	resolvedAbs, relSlash, missingOnDisk, err := pathutil.ResolveWorkspacePath(cleanRel, canonRoot, true)
	if err != nil {
		return "", "", fmt.Errorf("%w: %s %q: %v", errUnsafeBenchmarkPath, kind, rawTarget, err)
	}
	if relSlash == "" || relSlash == "." || relSlash == ".." || strings.HasPrefix(relSlash, "../") {
		return "", "", fmt.Errorf("%w: %s %q resolves outside workspace subpath", errUnsafeBenchmarkPath, kind, rawTarget)
	}
	if missingOnDisk {
		return "", "", fmt.Errorf("%w: %s %q does not exist under workspace root", errUnsafeBenchmarkPath, kind, rawTarget)
	}
	compInfo, _, cerr := inspectContainedComponents(canonRoot, cleanRel, false)
	if cerr != nil {
		return "", "", fmt.Errorf("%w: %s %q: %v", errUnsafeBenchmarkPath, kind, rawTarget, cerr)
	}
	if !compInfo.Mode().IsRegular() {
		return "", "", fmt.Errorf("%w: %s %q is not a regular file", errUnsafeBenchmarkPath, kind, rawTarget)
	}
	resolvedInfo, lerr := os.Lstat(resolvedAbs)
	if lerr != nil {
		return "", "", fmt.Errorf("%w: lstat %s %q: %v", errUnsafeBenchmarkPath, kind, rawTarget, lerr)
	}
	if !resolvedInfo.Mode().IsRegular() {
		return "", "", fmt.Errorf("%w: %s %q is not a regular file", errUnsafeBenchmarkPath, kind, rawTarget)
	}
	return resolvedAbs, relSlash, nil
}

func checkLivePackagesPresent(liveRepoDir string, packages []string) (bool, error) {
	if len(packages) == 0 {
		return false, nil
	}
	for _, pkg := range packages {
		_, _, missing, err := resolveContainedLivePackagePath(liveRepoDir, pkg, false)
		if err != nil {
			return false, err
		}
		if missing {
			return false, nil
		}
	}
	return true, nil
}

func materializeLiveGoSlice(liveRepoDir, goModPath string, packages []string) (string, error) {
	if len(packages) == 0 {
		return "", fmt.Errorf("%w: live slice requires at least one package", errUnsafeBenchmarkPath)
	}
	type resolvedLivePkg struct {
		raw    string
		srcDir string
	}
	resolvedPkgs := make([]resolvedLivePkg, 0, len(packages))
	for _, pkg := range packages {
		srcDir, _, _, err := resolveContainedLivePackagePath(liveRepoDir, pkg, true)
		if err != nil {
			return "", err
		}
		resolvedPkgs = append(resolvedPkgs, resolvedLivePkg{raw: pkg, srcDir: srcDir})
	}

	tmpDir, err := os.MkdirTemp("", "cv-ind-live-*")
	if err != nil {
		return "", err
	}
	goModData, err := os.ReadFile(goModPath)
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", fmt.Errorf("read go.mod: %w", err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "go.mod"), goModData, 0o600); err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", fmt.Errorf("write temp go.mod: %w", err)
	}
	for _, rp := range resolvedPkgs {
		dstDir, _, _, derr := resolveContainedLivePackagePath(tmpDir, rp.raw, false)
		if derr != nil {
			_ = os.RemoveAll(tmpDir)
			return "", derr
		}
		if cerr := copyGoPackageFiles(rp.srcDir, dstDir); cerr != nil {
			_ = os.RemoveAll(tmpDir)
			return "", cerr
		}
	}
	return tmpDir, nil
}

func preflightLiveGoSlice(liveRepoDir, oracleDir string, loc liveGoSliceLocator) (IndependentProjectManifest, []string, bool, error) {
	manifest, merr := loadIndependentManifest(loc.projectID, oracleDir)
	if merr != nil {
		if !errors.Is(merr, os.ErrNotExist) {
			return IndependentProjectManifest{}, nil, false, fmt.Errorf("load live slice manifest %s: %w", loc.projectID, merr)
		}
		present, perr := checkLivePackagesPresent(liveRepoDir, loc.defaultPackages)
		if perr != nil {
			return IndependentProjectManifest{}, nil, false, perr
		}
		if present {
			return IndependentProjectManifest{}, nil, false, fmt.Errorf("missing sibling oracle manifest for live slice %s: %w", loc.projectID, merr)
		}
		return IndependentProjectManifest{}, nil, false, nil
	}

	packages := manifest.LivePackages
	if len(packages) == 0 {
		return IndependentProjectManifest{}, nil, false, fmt.Errorf("live slice manifest %s missing required live_packages", loc.projectID)
	}
	present, perr := checkLivePackagesPresent(liveRepoDir, packages)
	if perr != nil {
		return IndependentProjectManifest{}, nil, false, perr
	}
	if !present {
		return IndependentProjectManifest{}, nil, false, nil
	}
	return manifest, packages, true, nil
}

func evaluateSingleLiveGoSlice(ctx context.Context, liveRepoDir, goModPath, oracleDir string, loc liveGoSliceLocator) (IndependentProjectResult, bool, error) {
	manifest, packages, present, err := preflightLiveGoSlice(liveRepoDir, oracleDir, loc)
	if err != nil || !present {
		return IndependentProjectResult{}, false, err
	}

	tmpDir, err := materializeLiveGoSlice(liveRepoDir, goModPath, packages)
	if err != nil {
		return IndependentProjectResult{}, false, err
	}
	defer os.RemoveAll(tmpDir)

	res, err := evaluateMaterializedLiveGoSlice(ctx, tmpDir, oracleDir, manifest)
	if err != nil {
		return IndependentProjectResult{}, false, err
	}
	return res, true, nil
}

func evaluateMaterializedLiveGoSlice(ctx context.Context, tmpDir, oracleDir string, manifest IndependentProjectManifest) (IndependentProjectResult, error) {
	setupStart := time.Now()
	if err := verifyNoOracleLeakage(tmpDir, oracleDir, manifest.ProjectID); err != nil {
		return IndependentProjectResult{}, err
	}
	if len(manifest.ImpactTargetFiles) == 0 {
		return IndependentProjectResult{}, fmt.Errorf("live slice manifest %s missing impact_target_files", manifest.ProjectID)
	}
	regressionTargetFile := strings.TrimSpace(manifest.RegressionTargetFile)
	if regressionTargetFile == "" && len(manifest.ControlFiles) > 0 {
		regressionTargetFile = manifest.ControlFiles[0]
	}
	if regressionTargetFile == "" {
		return IndependentProjectResult{}, fmt.Errorf("live slice manifest %s missing regression_target_file", manifest.ProjectID)
	}
	if _, _, err := resolveContainedRegularFile(tmpDir, regressionTargetFile, "live regression target"); err != nil {
		return IndependentProjectResult{}, fmt.Errorf("live slice manifest %s invalid regression_target_file %q: %w", manifest.ProjectID, regressionTargetFile, err)
	}
	impactProposal := strings.TrimSpace(manifest.ImpactProposal)
	if impactProposal == "" {
		impactProposal = "Modify core live package interface"
	}
	lang := strings.TrimSpace(manifest.Language)
	if lang == "" {
		lang = "go"
	}
	setupElapsed := time.Since(setupStart)

	allPerspectives, _ := independentDiscoveryPerspectives()
	analysisStart := time.Now()
	sb, err := sandbox.New(tmpDir, nil, nil)
	if err != nil {
		return IndependentProjectResult{}, err
	}
	graph, err := intel.SyncGraph(ctx, sb, nil, intel.SyncOptions{
		WorkspaceHash: "ind-" + manifest.ProjectID,
		WorkspacePath: tmpDir,
		VerifyContent: true,
	})
	if err != nil {
		return IndependentProjectResult{}, err
	}
	understanding, err := intel.BuildUnderstanding(sb, graph, nil, nil, 0)
	if err != nil {
		return IndependentProjectResult{}, err
	}
	discRes, err := intel.RunDiscovery(sb, graph, intel.DiscoverOptions{
		Perspectives:          allPerspectives,
		MaxOpportunities:      25,
		IncludeEvolutionRisks: true,
	})
	if err != nil {
		return IndependentProjectResult{}, err
	}
	impactReport, err := intel.AnalyzeImpact(sb, graph, intel.ImpactOptions{
		TargetPaths:    manifest.ImpactTargetFiles,
		ProposedChange: impactProposal,
		MaxDepth:       4,
	})
	if err != nil {
		return IndependentProjectResult{}, err
	}

	codeFiles, semanticFiles := countSemanticExtractorCoverage(graph)
	controlSet := buildControlSet(manifest.ControlFiles)
	res := IndependentProjectResult{
		ProjectID:              manifest.ProjectID,
		Language:               lang,
		SourceKind:             "live_internal_go_slice",
		IsLiveProductionCode:   true,
		IndexedFiles:           len(graph.Files),
		IndexedNodes:           len(graph.Nodes),
		CodeFilesTotal:         codeFiles,
		SemanticExtractorFiles: semanticFiles,
		ControlFilesTotal:      len(controlSet),
		RegressionsTotal:       1,
	}

	for _, wantMod := range manifest.ExpectedBlastModules {
		res.BlastRadiusTotal++
		if matchesBlastModule(impactReport.RelatedModules.AffectedItems, wantMod) {
			res.BlastRadiusMatched++
		} else {
			res.MissedTargetIDs = append(res.MissedTargetIDs, "LIVE-BLAST:"+wantMod)
		}
	}
	res.BlastRadiusEmitted = countDownstreamBlastModulesEmitted(impactReport.RelatedModules.AffectedItems, manifest)

	for _, tgt := range manifest.Targets {
		isImplicit := strings.EqualFold(strings.TrimSpace(tgt.TargetClass), "implicit")
		switch tgt.Kind {
		case "requirement_omission":
			res.RequirementOmissionsTotal++
		case "functional_gap":
			res.FunctionalGapsTotal++
		case "architecture_insight":
			res.ArchitectureInsightsTotal++
		}
		if isImplicit {
			res.ImplicitGapsTotal++
		}
		if matchesIndependentTarget(tgt, discRes.Opportunities, understanding) {
			switch tgt.Kind {
			case "requirement_omission":
				res.RequirementOmissionsMatched++
			case "functional_gap":
				res.FunctionalGapsMatched++
			case "architecture_insight":
				res.ArchitectureInsightsMatched++
			}
			if isImplicit {
				res.ImplicitGapsMatched++
			}
		} else {
			res.MissedTargetIDs = append(res.MissedTargetIDs, tgt.ID)
		}
	}

	allRefs := collectAllEvidenceRefs(understanding, discRes, impactReport)
	res.EvidenceRefsTotal = len(allRefs)
	for _, ref := range allRefs {
		if verifyEvidenceRefOnDisk(sb, tmpDir, ref) {
			res.EvidenceRefsVerified++
		}
	}

	res.FlaggedControlFiles = scoreFlaggedControlFiles(discRes.Opportunities, controlSet)
	res.ControlFilesFlagged = len(res.FlaggedControlFiles)

	res.EmittedRecommendations = len(discRes.Opportunities)
	res.EmittedFindings = make([]EvaluatedFindingItem, 0, len(discRes.Opportunities))
	for _, opp := range discRes.Opportunities {
		useful, accepted := scoreRecommendationAgainstOracle(opp, sb, tmpDir, controlSet, manifest.RecommendationOracle)
		if useful {
			res.UsefulRecommendations++
		}
		if accepted {
			res.AcceptedRecommendations++
		}
		res.EmittedFindings = append(res.EmittedFindings, buildEvaluatedFindingItem(opp, useful, accepted))
	}
	res.FindingLevelFPCount = res.EmittedRecommendations - res.UsefulRecommendations
	res.FindingLevelFNCount = (res.RequirementOmissionsTotal - res.RequirementOmissionsMatched) +
		(res.FunctionalGapsTotal - res.FunctionalGapsMatched) +
		(res.ArchitectureInsightsTotal - res.ArchitectureInsightsMatched)
	res.ArchitectureInsightsEmitted, res.ArchitectureInsightsValid = scoreArchitectureInsightPrecision(
		discRes.Opportunities, sb, tmpDir, controlSet, manifest.Targets, manifest.RecommendationOracle,
	)
	res.ArchitectureInsightPrecision = safePrecisionRatio(res.ArchitectureInsightsValid, res.ArchitectureInsightsEmitted)
	res.LatencyMs = time.Since(analysisStart).Milliseconds()

	// Live regression probe on control file copy: inject an unimplemented panic stub.
	// Timed separately from paired analysis + scoring latency.
	probeStart := time.Now()
	origPath, origRelSlash, rerr := resolveContainedRegularFile(tmpDir, regressionTargetFile, "live regression target")
	if rerr != nil {
		return IndependentProjectResult{}, fmt.Errorf("live regression target %s: %w", regressionTargetFile, rerr)
	}
	origBase := strings.ToLower(path.Base(origRelSlash))
	origRaw, rerr := os.ReadFile(origPath)
	if rerr != nil {
		return IndependentProjectResult{}, fmt.Errorf("read live regression target %s: %w", regressionTargetFile, rerr)
	}
	baselineIDs := map[string]bool{}
	for _, o := range discRes.Opportunities {
		baselineIDs[o.ID] = true
	}
	mutated := string(origRaw) + "\n// TODO: restore production fallback behavior\nfunc ProbeRegressionStub() { panic(\"not implemented\") }\n"
	if werr := os.WriteFile(origPath, []byte(mutated), 0o600); werr != nil {
		return IndependentProjectResult{}, fmt.Errorf("write live regression target %s: %w", regressionTargetFile, werr)
	}
	if g2, serr := intel.SyncGraph(ctx, sb, graph, intel.SyncOptions{
		WorkspaceHash: "ind-" + manifest.ProjectID,
		WorkspacePath: tmpDir,
		VerifyContent: true,
	}); serr == nil {
		if d2, derr := intel.RunDiscovery(sb, g2, intel.DiscoverOptions{Perspectives: allPerspectives, MaxOpportunities: 30}); derr == nil {
			for _, o := range d2.Opportunities {
				if !baselineIDs[o.ID] {
					blob := strings.ToLower(o.Title + " " + o.WhatIsMissing + " " + strings.Join(o.EvidenceRefs, " "))
					if strings.Contains(blob, origBase) && (strings.Contains(blob, "stub") || strings.Contains(blob, "not implemented") || strings.Contains(blob, "todo")) {
						res.RegressionsDetected = 1
						break
					}
				}
			}
		}
	}

	res.SetupAndProbeLatencyMs = (setupElapsed + time.Since(probeStart)).Milliseconds()
	res.CostUSD = 0.0
	return res, nil
}

func runRegressionDetectionProbe(
	ctx context.Context,
	wsDir string,
	sb *sandbox.Sandbox,
	baseGraph *types.ProjectKnowledgeGraph,
	baselineIDs map[string]bool,
	reg IndependentRegressionSpec,
) (bool, error) {
	fullPath, relSlash, err := resolveContainedRegularFile(wsDir, reg.File, "regression target")
	if err != nil {
		return false, err
	}
	origBytes, err := os.ReadFile(fullPath)
	if err != nil {
		return false, err
	}
	origStr := string(origBytes)
	normOrig := strings.ReplaceAll(origStr, "\r\n", "\n")
	if !strings.Contains(normOrig, reg.OldSnippet) {
		return false, fmt.Errorf("regression %s old_snippet not found in %s", reg.ID, reg.File)
	}
	mutated := strings.Replace(normOrig, reg.OldSnippet, reg.NewSnippet, 1)
	if err := os.WriteFile(fullPath, []byte(mutated), 0o600); err != nil {
		return false, err
	}
	defer func() {
		_ = os.WriteFile(fullPath, origBytes, 0o600)
	}()

	g2, err := intel.SyncGraph(ctx, sb, baseGraph, intel.SyncOptions{
		WorkspaceHash: baseGraph.WorkspaceHash,
		WorkspacePath: wsDir,
		VerifyContent: true,
	})
	if err != nil {
		return false, err
	}
	allPerspectives, _ := independentDiscoveryPerspectives()
	d2, err := intel.RunDiscovery(sb, g2, intel.DiscoverOptions{
		Perspectives:          allPerspectives,
		MaxOpportunities:      independentProjectMaxOpportunities,
		IncludeEvolutionRisks: true,
	})
	if err != nil {
		return false, err
	}
	imp2, err := intel.AnalyzeImpact(sb, g2, intel.ImpactOptions{
		TargetPaths:    []string{relSlash},
		ProposedChange: "Regression probe mutation on " + relSlash,
		MaxDepth:       4,
	})
	if err != nil {
		return false, err
	}

	signalFound := false
	targetNorm := normBenchPath(relSlash)
	for _, o := range d2.Opportunities {
		if baselineIDs[o.ID] {
			continue
		}
		refMatch := false
		for _, rf := range o.EvidenceRefs {
			if normBenchPath(intel.ParseCitationPath(rf)) == targetNorm {
				refMatch = true
				break
			}
		}
		if !refMatch {
			continue
		}
		blob := strings.ToLower(o.Title + " " + o.WhatIsMissing + " " + o.WhyItMatters)
		for _, kw := range reg.ExpectedSignalKeywords {
			if strings.Contains(blob, strings.ToLower(kw)) {
				signalFound = true
				break
			}
		}
		if signalFound {
			break
		}
	}

	blastOK := true
	impBlob := strings.ToLower(strings.Join(imp2.RelatedModules.AffectedItems, " ") + " " + imp2.RelatedModules.Summary)
	for _, wantMod := range reg.ExpectedBlastModules {
		if !strings.Contains(impBlob, strings.ToLower(wantMod)) {
			blastOK = false
			break
		}
	}

	return signalFound && blastOK, nil
}

func buildControlSet(controlFiles []string) map[string]bool {
	controlSet := make(map[string]bool, len(controlFiles))
	for _, cf := range controlFiles {
		if norm := normBenchPath(cf); norm != "" {
			controlSet[norm] = true
		}
	}
	return controlSet
}

func scoreFlaggedControlFiles(opportunities []types.DiscoveryOpportunity, controlSet map[string]bool) []string {
	if len(controlSet) == 0 || len(opportunities) == 0 {
		return nil
	}
	flaggedControls := make(map[string]bool)
	for _, opp := range opportunities {
		if isLowNoiseControlSignal(opp) {
			continue
		}
		for _, ref := range opp.EvidenceRefs {
			p := normBenchPath(intel.ParseCitationPath(ref))
			if controlSet[p] {
				flaggedControls[p] = true
			}
		}
	}
	if len(flaggedControls) == 0 {
		return nil
	}
	out := make([]string, 0, len(flaggedControls))
	for cf := range flaggedControls {
		out = append(out, cf)
	}
	sort.Strings(out)
	return out
}

// architectureInsightPerspectives defines the single canonical perspective set shared by
// BOTH architecture_insight target recall and ArchitectureInsightPrecision scoring.
func architectureInsightPerspectives() []string {
	return []string{
		string(types.PerspectiveArchitecture),
		string(types.PerspectiveMaintainability),
		string(types.PerspectiveExtensibility),
	}
}

func isArchitectureLensOpportunity(opp types.DiscoveryOpportunity) bool {
	return perspectiveAllowed(string(opp.Perspective), architectureInsightPerspectives())
}

// scoreArchitectureInsightPrecision evaluates precision over emitted non-speculative
// architectural/structural opportunities (architecture, maintainability, extensibility)
// against the separately authored oracle.
func scoreArchitectureInsightPrecision(
	opportunities []types.DiscoveryOpportunity,
	sb *sandbox.Sandbox,
	wsDir string,
	controlSet map[string]bool,
	targets []IndependentTargetSpec,
	oracle []RecommendationOracleRule,
) (emitted int, valid int) {
	seen := make(map[string]bool, len(opportunities))
	for _, opp := range opportunities {
		if !isArchitectureLensOpportunity(opp) {
			continue
		}
		key := opp.ID
		if key == "" {
			key = string(opp.Perspective) + "|" + opp.Title
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		emitted++

		useful, _ := scoreRecommendationAgainstOracle(opp, sb, wsDir, controlSet, oracle)
		if useful {
			valid++
			continue
		}
		// Also accept verified architecture_insight target matches when the insight has valid on-disk evidence.
		allRefsOK := len(opp.EvidenceRefs) > 0 && !oppTouchesControlOnly(opp, controlSet)
		for _, ref := range opp.EvidenceRefs {
			if !verifyEvidenceRefOnDisk(sb, wsDir, ref) {
				allRefsOK = false
				break
			}
		}
		if !allRefsOK {
			continue
		}
		for _, tgt := range targets {
			if tgt.Kind == "architecture_insight" && matchesIndependentTarget(tgt, []types.DiscoveryOpportunity{opp}, types.ProjectUnderstanding{}) {
				valid++
				break
			}
		}
	}
	return emitted, valid
}

func scoreRecommendationAgainstOracle(
	opp types.DiscoveryOpportunity,
	sb *sandbox.Sandbox,
	wsDir string,
	controlSet map[string]bool,
	oracle []RecommendationOracleRule,
) (useful bool, accepted bool) {
	if len(opp.EvidenceRefs) == 0 || len(oracle) == 0 {
		return false, false
	}
	if oppTouchesControlOnly(opp, controlSet) {
		return false, false
	}
	for _, ref := range opp.EvidenceRefs {
		if !verifyEvidenceRefOnDisk(sb, wsDir, ref) {
			return false, false
		}
	}
	blob := strings.ToLower(opp.Title + " " + opp.WhatIsMissing + " " + opp.WhyItMatters + " " + opp.RecommendedSolution)

	matchedUseful := false
	matchedAcceptable := false
	for _, rule := range oracle {
		if !recommendationMatchesOracleRule(opp, blob, rule) {
			continue
		}
		if !rule.Useful {
			// Explicit negative judgment vetoes usefulness and acceptance.
			return false, false
		}
		matchedUseful = true
		if rule.Acceptable {
			matchedAcceptable = true
		}
	}
	if !matchedUseful {
		return false, false
	}
	useful = true
	accepted = matchedAcceptable &&
		strings.TrimSpace(opp.WhatIsMissing) != "" &&
		strings.TrimSpace(opp.RecommendedSolution) != "" &&
		opp.Classification.IsValid() &&
		opp.EpistemicTier.IsValid()
	return useful, accepted
}

func recommendationMatchesOracleRule(opp types.DiscoveryOpportunity, blob string, rule RecommendationOracleRule) bool {
	if len(rule.AllowedPerspectives) > 0 && !perspectiveAllowed(string(opp.Perspective), rule.AllowedPerspectives) {
		return false
	}
	if strings.TrimSpace(rule.File) != "" && !evidenceRefsMatchPath(opp.EvidenceRefs, rule.File) {
		return false
	}
	return containsAnyKeyword(blob, rule.Keywords)
}

func defaultAllowedPerspectivesForTargetKind(kind string) []string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "architecture_insight":
		return architectureInsightPerspectives()
	case "requirement_omission":
		return []string{
			"requirement",
			string(types.PerspectiveFunctionalCompleteness),
			string(types.PerspectiveUserExperience),
		}
	case "functional_gap":
		return []string{
			string(types.PerspectiveFunctionalCompleteness),
			string(types.PerspectiveReliability),
			"error_handling",
			string(types.PerspectiveUserExperience),
		}
	default:
		return nil
	}
}

func perspectiveAllowed(persp string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	p := strings.ToLower(strings.TrimSpace(persp))
	for _, cand := range allowed {
		if p == strings.ToLower(strings.TrimSpace(cand)) {
			return true
		}
	}
	return false
}

func evidenceRefsMatchPath(refs []string, targetPath string) bool {
	trimmed := strings.TrimSpace(targetPath)
	if trimmed == "" {
		return true
	}
	isPrefix := strings.HasSuffix(trimmed, "/") || strings.HasSuffix(trimmed, "\\")
	want := normBenchPath(trimmed)
	if want == "" {
		return true
	}
	for _, ref := range refs {
		p := normBenchPath(intel.ParseCitationPath(ref))
		if p == "" {
			continue
		}
		if p == want {
			return true
		}
		if isPrefix && strings.HasPrefix(p, want+"/") {
			return true
		}
	}
	return false
}

func containsAnyKeyword(blob string, keywords []string) bool {
	for _, kw := range keywords {
		kwLow := strings.ToLower(strings.TrimSpace(kw))
		if kwLow != "" && strings.Contains(blob, kwLow) {
			return true
		}
	}
	return false
}

func matchesBlastModule(affectedItems []string, wantMod string) bool {
	want := normBenchPath(wantMod)
	if want == "" {
		return false
	}
	for _, item := range affectedItems {
		norm := normBenchPath(item)
		if strings.EqualFold(norm, want) {
			return true
		}
	}
	return false
}

func matchesIndependentTarget(
	tgt IndependentTargetSpec,
	items []types.DiscoveryOpportunity,
	understanding types.ProjectUnderstanding,
) bool {
	allowedPersps := tgt.AllowedPerspectives
	if len(allowedPersps) == 0 {
		allowedPersps = defaultAllowedPerspectivesForTargetKind(tgt.Kind)
	}

	isArchTarget := strings.EqualFold(strings.TrimSpace(tgt.Kind), "architecture_insight")
	for _, item := range items {
		if isArchTarget && !isArchitectureLensOpportunity(item) {
			continue
		}
		if !perspectiveAllowed(string(item.Perspective), allowedPersps) {
			continue
		}
		if !evidenceRefsMatchPath(item.EvidenceRefs, tgt.File) {
			continue
		}
		blob := strings.ToLower(item.Title + " " + item.WhatIsMissing + " " + item.WhyItMatters + " " + item.RecommendedSolution)
		if containsAnyKeyword(blob, tgt.Keywords) {
			return true
		}
	}
	if tgt.Kind == "requirement_omission" {
		for _, gap := range understanding.KnownGaps {
			if !evidenceRefsMatchPath(gap.EvidenceRefs, tgt.File) {
				continue
			}
			blob := strings.ToLower(gap.Statement)
			if containsAnyKeyword(blob, tgt.Keywords) {
				return true
			}
		}
	}
	return false
}

func collectAllEvidenceRefs(
	u types.ProjectUnderstanding,
	d intel.DiscoverResult,
	imp types.SystemImpactReport,
) []string {
	var refs []string
	for _, c := range u.ConfirmedFacts {
		refs = append(refs, c.EvidenceRefs...)
	}
	for _, c := range u.DocumentedRequirements {
		refs = append(refs, c.EvidenceRefs...)
	}
	for _, c := range u.KnownGaps {
		refs = append(refs, c.EvidenceRefs...)
	}
	for _, o := range d.Opportunities {
		refs = append(refs, o.EvidenceRefs...)
	}
	for _, r := range d.EvolutionRisks {
		refs = append(refs, r.EvidenceRefs...)
	}
	for _, dim := range []types.ImpactDimensionDetail{
		imp.RelatedModules, imp.PublicInterfaces, imp.ExistingBehavior,
		imp.DataStructures, imp.Dependencies, imp.AffectedTests,
		imp.Performance, imp.UserExperience, imp.BackwardCompatibility,
	} {
		refs = append(refs, dim.EvidenceRefs...)
	}
	return refs
}

func verifyEvidenceRefOnDisk(sb *sandbox.Sandbox, wsDir, rawRef string) bool {
	trimmed := strings.TrimSpace(rawRef)
	if trimmed == "" {
		return false
	}
	relPath := normBenchPath(intel.ParseCitationPath(trimmed))
	if relPath == "" || (sb != nil && sb.IsSensitivePath(relPath)) {
		return false
	}
	full := filepath.Join(wsDir, filepath.FromSlash(relPath))
	data, err := os.ReadFile(full)
	if err != nil {
		return false
	}
	// If citation includes ":line" or ":start-end", verify line bounds strictly.
	if idx := strings.LastIndexByte(trimmed, ':'); idx > 1 {
		suffix := trimmed[idx+1:]
		if dash := strings.IndexByte(suffix, '-'); dash > 0 {
			suffix = suffix[:dash]
		}
		if lineNum, perr := strconv.Atoi(suffix); perr == nil {
			lineCount := strings.Count(string(data), "\n") + 1
			if lineNum < 1 || lineNum > lineCount {
				return false
			}
		}
	}
	return true
}

func isLowNoiseControlSignal(opp types.DiscoveryOpportunity) bool {
	// False-positive rate on clean control modules measures spurious defect, omission,
	// or reliability/code-quality alerts — NOT optional forward-looking improvement ideas
	// such as "add a Go benchmark", "consider extracting an interface", or "speculative future idea".
	if opp.Classification == types.DiscoverySpeculativeFutureIdea {
		return true
	}
	if opp.Classification == types.DiscoveryConfirmedDefect || opp.Classification == types.DiscoveryRequiredOmission {
		return false
	}
	switch opp.Perspective {
	case types.PerspectiveReliability, types.PerspectiveCodeQuality, types.PerspectiveFunctionalCompleteness:
		return false
	default:
		return true
	}
}

func oppTouchesControlOnly(opp types.DiscoveryOpportunity, controlSet map[string]bool) bool {
	if len(opp.EvidenceRefs) == 0 || len(controlSet) == 0 {
		return false
	}
	for _, ref := range opp.EvidenceRefs {
		p := normBenchPath(intel.ParseCitationPath(ref))
		if !controlSet[p] {
			return false
		}
	}
	return true
}

func normBenchPath(p string) string {
	clean := path.Clean(strings.ReplaceAll(strings.TrimSpace(p), "\\", "/"))
	clean = strings.TrimPrefix(clean, "./")
	if clean == "." {
		return ""
	}
	return clean
}

func copyIndependentWorkspace(srcDir string) (string, error) {
	dstDir, err := os.MkdirTemp("", "cv-ind-bench-*")
	if err != nil {
		return "", err
	}
	err = filepath.WalkDir(srcDir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, rerr := filepath.Rel(srcDir, p)
		if rerr != nil {
			return rerr
		}
		if rel == "." {
			return nil
		}
		dstPath := filepath.Join(dstDir, rel)
		if d.IsDir() {
			return os.MkdirAll(dstPath, 0o755)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
			return err
		}
		return os.WriteFile(dstPath, data, 0o600)
	})
	if err != nil {
		_ = os.RemoveAll(dstDir)
		return "", err
	}
	return dstDir, nil
}

func copyGoPackageFiles(srcDir, dstDir string) error {
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		srcFile := filepath.Join(srcDir, e.Name())
		fi, serr := os.Lstat(srcFile)
		if serr != nil {
			return serr
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%w: live package source file %q is not a regular file", errUnsafeBenchmarkPath, srcFile)
		}
		data, err := os.ReadFile(srcFile)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dstDir, e.Name()), data, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func safeBenchRatio(num, denom int) float64 {
	if denom <= 0 {
		return 1.0
	}
	return float64(num) / float64(denom)
}

// safePrecisionRatio returns 0.0 when denom <= 0 so zero emitted insights can never
// vacuously satisfy a positive precision floor.
func safePrecisionRatio(num, denom int) float64 {
	if denom <= 0 {
		return 0.0
	}
	return float64(num) / float64(denom)
}

// safeApplicableRatio computes num/denom and returns (0.0, false) whenever denom <= 0,
// preventing vacuous 1.0 scores on empty or zero-denominator cohorts.
func safeApplicableRatio(num, denom int) (float64, bool) {
	if denom <= 0 {
		return 0.0, false
	}
	return float64(num) / float64(denom), true
}

func countSemanticExtractorCoverage(g *types.ProjectKnowledgeGraph) (codeFiles int, semanticFiles int) {
	if g == nil {
		return 0, 0
	}
	for _, fs := range g.Files {
		switch fs.ExtractorKind {
		case intel.ExtractorGoAST, intel.ExtractorTSJSParser, intel.ExtractorPythonParser:
			codeFiles++
			semanticFiles++
		case intel.ExtractorRegexHeuristic:
			codeFiles++
		}
	}
	return codeFiles, semanticFiles
}

func scoreExpectedServiceEdges(g *types.ProjectKnowledgeGraph, expected []ExpectedServiceEdge) (total int, matched int) {
	if len(expected) == 0 {
		return 0, 0
	}
	total = len(expected)
	if g == nil {
		return total, 0
	}
	for _, want := range expected {
		wantFrom := normBenchPath(want.FromPath)
		wantTo := normBenchPath(want.ToPath)
		wantPrefix := strings.TrimSpace(want.RoutePrefix)
		for _, e := range g.Edges {
			if e.Tombstoned || e.Kind != types.EdgeDependsOn || e.Metadata["cross_language_service"] != "true" {
				continue
			}
			fromOK := wantFrom == "" || strings.HasSuffix(e.FromID, ":"+wantFrom) || strings.Contains(e.FromID, wantFrom)
			toOK := wantTo == "" || strings.HasSuffix(e.ToID, ":"+wantTo) || strings.Contains(e.ToID, wantTo)
			prefixOK := wantPrefix == "" || strings.Contains(e.Metadata["target_route"], wantPrefix) || strings.Contains(e.Metadata["route"], wantPrefix)
			if fromOK && toOK && prefixOK {
				matched++
				break
			}
		}
	}
	return total, matched
}

func buildEvaluatedFindingItem(opp types.DiscoveryOpportunity, useful, accepted bool) EvaluatedFindingItem {
	return EvaluatedFindingItem{
		ID:             opp.ID,
		Title:          opp.Title,
		Perspective:    string(opp.Perspective),
		Classification: string(opp.Classification),
		EpistemicTier:  string(opp.EpistemicTier),
		Summary:        opp.WhatIsMissing,
		Recommendation: opp.RecommendedSolution,
		EvidenceRefs:   slices.Clone(opp.EvidenceRefs),
		Useful:         useful,
		Acceptable:     accepted,
	}
}

func countDownstreamBlastModulesEmitted(affectedItems []string, manifest IndependentProjectManifest) int {
	if len(manifest.ImpactTargetFiles) == 0 && len(manifest.ExpectedBlastModules) == 0 {
		return 0
	}
	expectedSet := make(map[string]bool, len(manifest.ExpectedBlastModules))
	for _, m := range manifest.ExpectedBlastModules {
		if nm := normBenchPath(m); nm != "" {
			expectedSet[strings.ToLower(nm)] = true
		}
	}
	targetModSet := make(map[string]bool, len(manifest.ImpactTargetFiles))
	for _, tf := range manifest.ImpactTargetFiles {
		nt := normBenchPath(tf)
		if nt == "" {
			continue
		}
		dir := normBenchPath(path.Dir(nt))
		targetModSet[strings.ToLower(dir)] = true
	}
	seen := make(map[string]bool, len(affectedItems))
	emitted := 0
	for _, item := range affectedItems {
		norm := strings.ToLower(normBenchPath(item))
		if seen[norm] {
			continue
		}
		seen[norm] = true
		// Root package "." normalizes to "". Self-target modules are excluded unless explicitly expected.
		if !expectedSet[norm] && (norm == "" || targetModSet[norm]) {
			continue
		}
		emitted++
	}
	return emitted
}

func summarizeIndependentProjects(projects []IndependentProjectResult) IndependentMetricSummary {
	var (
		projectIDs               []string
		reqTotal, reqHit         int
		funcTotal, funcHit       int
		impTotal, impHit         int
		archTotal, archHit       int
		archEmitted, archValid   int
		blastTotal, blastHit     int
		blastEmitted             int
		recTotal, recUse, recAcc int
		fpCount, fnCount         int
		ctrlTotal, ctrlFlag      int
		evTotal, evVerified      int
		regTotal, regDetected    int
		totalCost                float64
		totalLatency             int64
	)
	if len(projects) > 0 {
		projectIDs = make([]string, 0, len(projects))
	}
	for _, p := range projects {
		projectIDs = append(projectIDs, p.ProjectID)
		reqTotal += p.RequirementOmissionsTotal
		reqHit += p.RequirementOmissionsMatched
		funcTotal += p.FunctionalGapsTotal
		funcHit += p.FunctionalGapsMatched
		impTotal += p.ImplicitGapsTotal
		impHit += p.ImplicitGapsMatched
		archTotal += p.ArchitectureInsightsTotal
		archHit += p.ArchitectureInsightsMatched
		archEmitted += p.ArchitectureInsightsEmitted
		archValid += p.ArchitectureInsightsValid
		blastTotal += p.BlastRadiusTotal
		blastHit += p.BlastRadiusMatched
		blastEmitted += p.BlastRadiusEmitted
		recTotal += p.EmittedRecommendations
		recUse += p.UsefulRecommendations
		recAcc += p.AcceptedRecommendations
		fpCount += p.FindingLevelFPCount
		fnCount += p.FindingLevelFNCount
		ctrlTotal += p.ControlFilesTotal
		ctrlFlag += p.ControlFilesFlagged
		evTotal += p.EvidenceRefsTotal
		evVerified += p.EvidenceRefsVerified
		regTotal += p.RegressionsTotal
		regDetected += p.RegressionsDetected
		totalCost += p.CostUSD
		totalLatency += p.LatencyMs
	}
	reqRecall, reqApplicable := safeApplicableRatio(reqHit, reqTotal)
	funcRecall, funcApplicable := safeApplicableRatio(funcHit, funcTotal)
	impRecall, impApplicable := safeApplicableRatio(impHit, impTotal)
	archRecall, _ := safeApplicableRatio(archHit, archTotal)
	archPrec, archPrecApplicable := safeApplicableRatio(archValid, archEmitted)
	blastRecall, _ := safeApplicableRatio(blastHit, blastTotal)
	blastPrec, blastPrecApplicable := safeApplicableRatio(blastHit, blastEmitted)
	usefulPrec, _ := safeApplicableRatio(recUse, recTotal)
	fpr, _ := safeApplicableRatio(ctrlFlag, ctrlTotal)
	evAcc, _ := safeApplicableRatio(evVerified, evTotal)
	recAccept, _ := safeApplicableRatio(recAcc, recTotal)
	regRate, regApplicable := safeApplicableRatio(regDetected, regTotal)
	costPerUseful := 0.0
	costPerUsefulApp := false
	if recUse > 0 {
		costPerUseful = totalCost / float64(recUse)
		costPerUsefulApp = true
	}

	return IndependentMetricSummary{
		ProjectCount:                   len(projects),
		ProjectIDs:                     projectIDs,
		OmissionApplicable:             reqApplicable,
		FunctionalApplicable:           funcApplicable,
		ImplicitGapApplicable:          impApplicable,
		ArchPrecisionApplicable:        archPrecApplicable,
		BlastRadiusPrecisionApplicable: blastPrecApplicable,
		RegressionApplicable:           regApplicable,
		CostPerUsefulApplicable:        costPerUsefulApp,
		RequirementOmissionRecall:      reqRecall,
		FunctionalCompletenessRecall:   funcRecall,
		ImplicitGapRecall:              impRecall,
		ArchitectureInsightQuality:     archRecall,
		ArchitectureInsightPrecision:   archPrec,
		BlastRadiusRecall:              blastRecall,
		BlastRadiusPrecision:           blastPrec,
		UsefulRecommendationPrecision:  usefulPrec,
		FalsePositiveRate:              fpr,
		EvidenceAccuracy:               evAcc,
		RecommendationAcceptanceRate:   recAccept,
		RegressionDetectionRate:        regRate,
		FindingLevelFPCount:            fpCount,
		FindingLevelFNCount:            fnCount,
		CostPerUsefulRecommendation:    costPerUseful,
		TotalCostUSD:                   totalCost,
		TotalLatencyMs:                 totalLatency,
	}
}

func buildCrossLanguageQualityReport(projects []IndependentProjectResult) *CrossLanguageQualityReport {
	type langAccum struct {
		projCount   int
		files       int
		codeFiles   int
		semFiles    int
		blastTotal  int
		blastHit    int
		evTotal     int
		evHit       int
		ctrlTotal   int
		ctrlFlagged int
	}
	byLangAcc := map[string]*langAccum{}
	totalCode, totalSem := 0, 0
	totalSvcExp, totalSvcHit := 0, 0

	for _, p := range projects {
		lang := strings.ToLower(strings.TrimSpace(p.Language))
		if lang == "" {
			lang = "unknown"
		}
		acc := byLangAcc[lang]
		if acc == nil {
			acc = &langAccum{}
			byLangAcc[lang] = acc
		}
		acc.projCount++
		acc.files += p.IndexedFiles
		acc.codeFiles += p.CodeFilesTotal
		acc.semFiles += p.SemanticExtractorFiles
		acc.blastTotal += p.BlastRadiusTotal
		acc.blastHit += p.BlastRadiusMatched
		acc.evTotal += p.EvidenceRefsTotal
		acc.evHit += p.EvidenceRefsVerified
		acc.ctrlTotal += p.ControlFilesTotal
		acc.ctrlFlagged += p.ControlFilesFlagged

		totalCode += p.CodeFilesTotal
		totalSem += p.SemanticExtractorFiles
		totalSvcExp += p.ExpectedServiceEdgesTotal
		totalSvcHit += p.ExpectedServiceEdgesMatched
	}

	byLang := make(map[string]LanguageQualitySummary, len(byLangAcc))
	for lang, acc := range byLangAcc {
		fpr := 0.0
		if acc.ctrlTotal > 0 {
			fpr = float64(acc.ctrlFlagged) / float64(acc.ctrlTotal)
		}
		byLang[lang] = LanguageQualitySummary{
			Language:                  lang,
			ProjectCount:              acc.projCount,
			IndexedFiles:              acc.files,
			CodeFilesTotal:            acc.codeFiles,
			SemanticExtractorFiles:    acc.semFiles,
			SemanticExtractorCoverage: safePrecisionRatio(acc.semFiles, acc.codeFiles),
			BlastRadiusRecall:         safeBenchRatio(acc.blastHit, acc.blastTotal),
			EvidenceAccuracy:          safeBenchRatio(acc.evHit, acc.evTotal),
			FalsePositiveRate:         fpr,
		}
	}
	svcApplicable := totalSvcExp > 0
	svcRecall := 0.0
	if svcApplicable {
		svcRecall = float64(totalSvcHit) / float64(totalSvcExp)
	}
	return &CrossLanguageQualityReport{
		ByLanguage:                         byLang,
		SemanticExtractorCoverage:          safePrecisionRatio(totalSem, totalCode),
		CrossLanguageServiceEdgeApplicable: svcApplicable,
		CrossLanguageServiceEdgesExpected:  totalSvcExp,
		CrossLanguageServiceEdgesMatched:   totalSvcHit,
		CrossLanguageServiceEdgeRecall:     svcRecall,
	}
}

func aggregateIndependentReport(r *IndependentIntelligenceReport) {
	sum := summarizeIndependentProjects(r.Projects)
	r.RequirementOmissionRecall = sum.RequirementOmissionRecall
	r.FunctionalCompletenessRecall = sum.FunctionalCompletenessRecall
	r.ImplicitGapApplicable = sum.ImplicitGapApplicable
	r.ImplicitGapRecall = sum.ImplicitGapRecall
	r.ArchitectureInsightQuality = sum.ArchitectureInsightQuality
	r.ArchitectureInsightPrecision = sum.ArchitectureInsightPrecision
	r.BlastRadiusRecall = sum.BlastRadiusRecall
	r.BlastRadiusPrecisionApplicable = sum.BlastRadiusPrecisionApplicable
	r.BlastRadiusPrecision = sum.BlastRadiusPrecision
	r.UsefulRecommendationPrecision = sum.UsefulRecommendationPrecision
	r.FalsePositiveRate = sum.FalsePositiveRate
	r.EvidenceAccuracy = sum.EvidenceAccuracy
	r.RecommendationAcceptanceRate = sum.RecommendationAcceptanceRate
	r.RegressionDetectionRate = sum.RegressionDetectionRate
	r.FindingLevelFPCount = sum.FindingLevelFPCount
	r.FindingLevelFNCount = sum.FindingLevelFNCount
	r.CostPerUsefulApplicable = sum.CostPerUsefulApplicable
	r.CostPerUsefulRecommendation = sum.CostPerUsefulRecommendation
	r.TotalCostUSD = sum.TotalCostUSD
	r.TotalLatencyMs = sum.TotalLatencyMs
	r.CrossLanguageQuality = buildCrossLanguageQualityReport(r.Projects)
	staticCopy := sum
	r.StaticOnly = &staticCopy

	// Partition static projects into 3 strictly disjoint cohorts:
	//   1. CuratedFixtures:   !IsExternalOSSSlice && !IsLiveProductionCode (01..05)
	//   2. ExternalRepos:     IsExternalOSSSlice == true                   (08..12)
	//   3. LiveInternalRepos: IsLiveProductionCode && !IsExternalOSSSlice  (06..07)
	var curatedProjects, externalProjects, liveInternalProjects []IndependentProjectResult
	for _, p := range r.Projects {
		switch {
		case p.IsExternalOSSSlice:
			externalProjects = append(externalProjects, p)
		case p.IsLiveProductionCode:
			liveInternalProjects = append(liveInternalProjects, p)
		default:
			curatedProjects = append(curatedProjects, p)
		}
	}
	curatedSum := summarizeIndependentProjects(curatedProjects)
	externalSum := summarizeIndependentProjects(externalProjects)
	liveInternalSum := summarizeIndependentProjects(liveInternalProjects)
	r.CuratedFixtures = &curatedSum
	r.ExternalRepos = &externalSum
	r.LiveInternalRepos = &liveInternalSum

	if r.ModelAssisted == nil {
		r.ModelAssisted = &ModelAssistedBenchmarkReport{
			Executed:                   false,
			SkipReason:                 "offline_static_only_mode",
			RegressionPairedApplicable: false,
			RegressionPairedNote:       RegressionPairedStaticOnlyNote,
			SingleModel: &ArmBenchmarkSummary{
				Arm:        "single_model",
				Executed:   false,
				SkipReason: "offline_static_only_mode",
			},
			MultiModel: &ArmBenchmarkSummary{
				Arm:        "multi_model",
				Executed:   false,
				SkipReason: "offline_static_only_mode",
			},
		}
	} else if !r.ModelAssisted.RegressionPairedApplicable && strings.TrimSpace(r.ModelAssisted.RegressionPairedNote) == "" {
		r.ModelAssisted.RegressionPairedNote = RegressionPairedStaticOnlyNote
	}
	if r.HumanEvaluation == nil {
		r.HumanEvaluation = defaultHumanEvaluationReport()
	}
}
