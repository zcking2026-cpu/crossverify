package eval

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/intel"
	"crossverify/internal/orchestrator"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

// EvaluationModeIndependentLiveModelAssisted distinguishes live engine-enforced
// model-assisted benchmark runs from deterministic offline static-only runs.
const EvaluationModeIndependentLiveModelAssisted = "independent_realworld_live_model_assisted_benchmark"

// RunLiveIndependentIntelligenceBenchmark executes CrossVerify's real model-assisted
// project intelligence pipeline across independent benchmark slices under ONE shared
// engine-enforced suite CostLedger ceiling (SecondaryCostLedger, F-008), separating
// StaticOnly, SingleModel (1 contributor, standard depth), and MultiModel (>=2 distinct
// normalized families, deep depth) arms without pooling degraded runs, and computing
// strict intersection paired deltas (F-008, F-010).
func RunLiveIndependentIntelligenceBenchmark(
	ctx context.Context,
	independentDir string,
	liveRepoDir string,
	cfg *config.Config,
	budgetUSD float64,
) (*IndependentIntelligenceReport, error) {
	return RunLiveIndependentIntelligenceBenchmarkWithOptions(ctx, independentDir, liveRepoDir, cfg, budgetUSD, IndependentBenchmarkOptions{})
}

// RunLiveIndependentIntelligenceBenchmarkWithOptions executes the live model-assisted
// independent benchmark with optional static sub-benchmark opt-outs. Live model calls
// always execute strictly sequentially under ONE shared suite CostLedger (INV-3).
func RunLiveIndependentIntelligenceBenchmarkWithOptions(
	ctx context.Context,
	independentDir string,
	liveRepoDir string,
	cfg *config.Config,
	budgetUSD float64,
	opts IndependentBenchmarkOptions,
) (*IndependentIntelligenceReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil || len(cfg.Models) == 0 {
		return nil, errors.New("live benchmark requires operator config with at least one configured reviewer model")
	}
	if math.IsNaN(budgetUSD) || math.IsInf(budgetUSD, 0) || budgetUSD <= 0 {
		return nil, fmt.Errorf("live benchmark requires a positive finite budget_usd (got %v)", budgetUSD)
	}

	// 1. Run deterministic static baseline first so StaticOnly is always complete and authoritative.
	report, err := RunIndependentIntelligenceBenchmarkWithOptions(ctx, independentDir, liveRepoDir, opts)
	if err != nil {
		return nil, err
	}
	report.EvaluationMode = EvaluationModeIndependentLiveModelAssisted

	// 2. Construct ONE shared suite-wide CostLedger enforced atomically in engine (F-008).
	suiteLedger := engine.NewCostLedger(budgetUSD, nil).SetScope(engine.BudgetScopeSuite)
	liveCtx := orchestrator.WithSuiteCostLedger(ctx, suiteLedger)

	sessDir, err := os.MkdirTemp("", "cv-live-eval-sessions-*")
	if err != nil {
		return nil, fmt.Errorf("create temp sessions dir: %w", err)
	}
	defer os.RemoveAll(sessDir)

	store, err := session.NewStore(sessDir)
	if err != nil {
		return nil, fmt.Errorf("init eval session store: %w", err)
	}
	knowledgeStore := session.NewKnowledgeStore(sessDir)
	pb := prompts.NewBuilder("")
	eng := engine.NewMultiProviderEngine(cfg, pb)
	reg := engine.NewRegistry()
	eng.RegisterAliases(reg)
	svc := orchestrator.New(cfg, store, reg, pb)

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
	oracleDir := filepath.Join(filepath.Dir(independentDir), filepath.Base(independentDir)+"_oracles")

	if uerr := validateUniqueStaticProjectResults(report.Projects); uerr != nil {
		return nil, uerr
	}
	staticByID := make(map[string]IndependentProjectResult, len(report.Projects))
	manifestReg := newBenchmarkProjectRegistry(len(projectNames) + len(report.Projects))
	for _, sp := range report.Projects {
		staticByID[sp.ProjectID] = sp
		if sp.IsLiveProductionCode {
			if uerr := manifestReg.register(sp.ProjectID, formatBenchmarkSource(cohortLabelForResult(sp), sp.ProjectID)); uerr != nil {
				return nil, uerr
			}
		}
	}
	manifests := make([]IndependentProjectManifest, 0, len(projectNames))
	for _, name := range projectNames {
		manifest, merr := loadIndependentManifest(name, oracleDir)
		if merr != nil {
			return nil, fmt.Errorf("load oracle manifest %s: %w", name, merr)
		}
		if uerr := manifestReg.register(manifest.ProjectID, formatBenchmarkSource(cohortLabelForManifest(manifest, false), name)); uerr != nil {
			return nil, uerr
		}
		manifests = append(manifests, manifest)
	}

	_, allPerspectiveStrings := independentDiscoveryPerspectives()
	const exercisedAction = transport.ProjectActionDiscover

	singleArm := &ArmBenchmarkSummary{
		Arm:             "single_model",
		ReasoningDepth:  string(types.WorkflowDepthStandard),
		MaxModelCalls:   1,
		ExercisedAction: exercisedAction,
	}
	multiArm := &ArmBenchmarkSummary{
		Arm:             "multi_model",
		ReasoningDepth:  string(types.WorkflowDepthDeep),
		MaxModelCalls:   6,
		ExercisedAction: exercisedAction,
	}
	multiArmConfigured := len(cfg.Models) >= 2
	if !multiArmConfigured {
		multiArm.Executed = false
		multiArm.SkipReason = "fewer_than_2_configured_models"
	}

	liveRep := &ModelAssistedBenchmarkReport{
		Executed:                   true,
		ExercisedAction:            exercisedAction,
		BudgetCapUSD:               budgetUSD,
		StopReason:                 "completed",
		RegressionPairedApplicable: false,
		RegressionPairedNote:       RegressionPairedStaticOnlyNote,
		SingleModel:                singleArm,
		MultiModel:                 multiArm,
	}

	var (
		budgetExhausted     bool
		boundViolated       bool
		succeededAnyArm     int
		singleAttempted     int
		multiAttempted      int
		firstActionableErr  error
		singleQualifiedByID = make(map[string]IndependentProjectResult)
		multiQualifiedByID  = make(map[string]IndependentProjectResult)
		diagRecorded        = make(map[string]bool)
		degradedRecorded    = make(map[string]bool)
		skippedRecorded     = make(map[string]bool)
	)
	recordProjectDiagnostic := func(projectID, diag string) {
		trimmed := strings.TrimSpace(diag)
		if trimmed == "" {
			return
		}
		if liveRep.ProjectDiagnostics == nil {
			liveRep.ProjectDiagnostics = make(map[string]string)
		}
		if existing, ok := liveRep.ProjectDiagnostics[projectID]; ok && existing != "" {
			if !strings.Contains(existing, trimmed) {
				liveRep.ProjectDiagnostics[projectID] = existing + "; " + trimmed
			}
		} else {
			liveRep.ProjectDiagnostics[projectID] = trimmed
		}
		if !diagRecorded[projectID] {
			diagRecorded[projectID] = true
			liveRep.Warnings = append(liveRep.Warnings, fmt.Sprintf("project %s: %s", projectID, trimmed))
		}
	}
	markDegraded := func(projectID string) {
		if !degradedRecorded[projectID] {
			degradedRecorded[projectID] = true
			liveRep.DegradedProjectIDs = append(liveRep.DegradedProjectIDs, projectID)
		}
	}
	markSkipped := func(projectID string) {
		if !skippedRecorded[projectID] {
			skippedRecorded[projectID] = true
			liveRep.SkippedProjectIDs = append(liveRep.SkippedProjectIDs, projectID)
		}
	}

	runArmForProject := func(
		projDir string,
		name string,
		manifest IndependentProjectManifest,
		arm *ArmBenchmarkSummary,
		depth types.WorkflowDepth,
		maxModelCalls int,
		requireMulti bool,
	) (completed bool, stopSuite bool, fatalErr error) {
		if budgetExhausted {
			arm.SkippedProjectIDs = append(arm.SkippedProjectIDs, manifest.ProjectID)
			return false, true, nil
		}
		totals := suiteLedger.Totals()
		remaining := budgetUSD - (totals.SpentUSD + totals.ReservedUSD + totals.UncertainUSD)
		if totals.BoundViolated {
			budgetExhausted = true
			boundViolated = true
			liveRep.BoundViolated = true
			liveRep.BoundViolationReason = totals.BoundViolationReason
			liveRep.StopReason = "provider_billing_bound_violated"
			arm.SkippedProjectIDs = append(arm.SkippedProjectIDs, manifest.ProjectID)
			return false, true, nil
		}
		if remaining <= 0 {
			budgetExhausted = true
			liveRep.StopReason = "suite_budget_exhausted"
			arm.SkippedProjectIDs = append(arm.SkippedProjectIDs, manifest.ProjectID)
			return false, true, nil
		}

		setupStart := time.Now()
		if err := verifyNoOracleLeakage(projDir, oracleDir, name, manifest.ProjectID); err != nil {
			return false, false, err
		}
		wsDir, cerr := copyIndependentWorkspace(projDir)
		if cerr != nil {
			return false, false, cerr
		}
		setupElapsed := time.Since(setupStart)

		if requireMulti {
			multiAttempted++
		} else {
			singleAttempted++
		}
		arm.Executed = true

		analysisStart := time.Now()
		prevSpent := suiteLedger.Totals().SpentUSD
		includeEvo := true
		discResp, derr := svc.ProjectWithHost(liveCtx, transport.ProjectRequest{
			Action:                exercisedAction,
			WorkspacePath:         wsDir,
			UseModel:              true,
			TaskType:              types.TaskFeatureImplementation,
			Objective:             "Evaluate project gaps, requirement omissions, and architectural risks",
			Perspectives:          allPerspectiveStrings,
			IncludeEvolutionRisks: &includeEvo,
			MaxOpportunities:      independentProjectMaxOpportunities,
			ReasoningDepth:        depth,
			MaxModelCalls:         maxModelCalls,
			CostBudgetUSD:         0, // suiteLedger (BudgetScopeSuite) is sole suite authority
		}, "crossverify-eval", nil)

		if derr != nil {
			_ = os.RemoveAll(wsDir)
			postTotals := suiteLedger.Totals()
			if errors.Is(derr, engine.ErrProviderBillingBoundViolated) || postTotals.BoundViolated {
				budgetExhausted = true
				boundViolated = true
				liveRep.BoundViolated = true
				if strings.TrimSpace(postTotals.BoundViolationReason) != "" {
					liveRep.BoundViolationReason = postTotals.BoundViolationReason
				} else if strings.TrimSpace(liveRep.BoundViolationReason) == "" {
					liveRep.BoundViolationReason = derr.Error()
				}
				liveRep.StopReason = "provider_billing_bound_violated"
				arm.SkippedProjectIDs = append(arm.SkippedProjectIDs, manifest.ProjectID)
				return false, true, nil
			}
			if errors.Is(derr, engine.ErrCostBudgetExceeded) || errors.Is(derr, engine.ErrBudgetCeilingActivated) {
				switch engine.CostBudgetScope(derr) {
				case engine.BudgetScopeRequest:
					diag := fmt.Sprintf("per-request project_reasoning_budget_usd exceeded; continuing remaining projects under suite budget (%v)", derr)
					if firstActionableErr == nil {
						firstActionableErr = fmt.Errorf("project %s: per-request project_reasoning_budget_usd exceeded: %w", manifest.ProjectID, derr)
					}
					recordProjectDiagnostic(manifest.ProjectID, diag)
					markDegraded(manifest.ProjectID)
					arm.DisqualifiedProjectIDs = append(arm.DisqualifiedProjectIDs, manifest.ProjectID)
					liveRep.IncompleteArmProjects = append(liveRep.IncompleteArmProjects, IncompleteArmProject{
						ProjectID:      manifest.ProjectID,
						Arm:            arm.Arm,
						Reason:         "per_request_budget_exceeded",
						Degraded:       true,
						DegradedReason: diag,
					})
					return false, false, nil
				case engine.BudgetScopeSuite:
					budgetExhausted = true
					liveRep.StopReason = "suite_budget_exhausted"
					arm.SkippedProjectIDs = append(arm.SkippedProjectIDs, manifest.ProjectID)
					return false, true, nil
				}
			}
			if firstActionableErr == nil {
				firstActionableErr = fmt.Errorf("project %s (%s): %w", manifest.ProjectID, arm.Arm, derr)
			}
			recordProjectDiagnostic(manifest.ProjectID, derr.Error())
			markDegraded(manifest.ProjectID)
			arm.DisqualifiedProjectIDs = append(arm.DisqualifiedProjectIDs, manifest.ProjectID)
			liveRep.IncompleteArmProjects = append(liveRep.IncompleteArmProjects, IncompleteArmProject{
				ProjectID:      manifest.ProjectID,
				Arm:            arm.Arm,
				Reason:         "execution_error",
				Degraded:       true,
				DegradedReason: derr.Error(),
			})
			return false, false, nil
		}

		sb, sberr := sandbox.New(wsDir, nil, nil)
		if sberr != nil {
			_ = os.RemoveAll(wsDir)
			return false, false, sberr
		}
		var graph *types.ProjectKnowledgeGraph
		if wsHash := strings.TrimSpace(discResp.WorkspaceHash); wsHash != "" {
			if rec, lerr := knowledgeStore.Load(wsHash); lerr == nil && rec != nil && rec.Graph != nil {
				graph = rec.Graph
			}
		}
		if graph == nil {
			var gerr error
			graph, gerr = intel.SyncGraph(ctx, sb, nil, intel.SyncOptions{
				WorkspaceHash: "live-ind-" + arm.Arm + "-" + manifest.ProjectID,
				WorkspacePath: wsDir,
				VerifyContent: true,
			})
			if gerr != nil {
				_ = os.RemoveAll(wsDir)
				return false, false, gerr
			}
		}
		understanding, uerr := intel.BuildUnderstanding(sb, graph, nil, nil, 0)
		if uerr != nil {
			_ = os.RemoveAll(wsDir)
			return false, false, uerr
		}
		var impactReport types.SystemImpactReport
		if len(manifest.ImpactTargetFiles) > 0 {
			impactReport, _ = intel.AnalyzeImpact(sb, graph, intel.ImpactOptions{
				TargetPaths:    manifest.ImpactTargetFiles,
				ProposedChange: "Modify core domain/model interface",
				MaxDepth:       4,
			})
		}

		dRes := intel.DiscoverResult{
			Opportunities:  discResp.Opportunities,
			EvolutionRisks: discResp.EvolutionRisks,
		}
		projRes := scoreLiveProjectAgainstManifest(manifest, sb, wsDir, graph, understanding, dRes, impactReport)
		projRes.LatencyMs = time.Since(analysisStart).Milliseconds()
		projRes.SetupAndProbeLatencyMs = setupElapsed.Milliseconds()

		afterTotals := suiteLedger.Totals()
		if afterTotals.SpentUSD >= prevSpent {
			projRes.CostUSD = afterTotals.SpentUSD - prevSpent
		}
		arm.TotalCostUSD += projRes.CostUSD
		arm.TotalLatencyMs += projRes.LatencyMs
		if afterTotals.BoundViolated {
			budgetExhausted = true
			boundViolated = true
			liveRep.BoundViolated = true
			liveRep.BoundViolationReason = afterTotals.BoundViolationReason
			liveRep.StopReason = "provider_billing_bound_violated"
		}

		mr := discResp.ModelReasoning
		contributors := 0
		var distinctFams []string
		if mr != nil {
			projRes.ModelReasoningMode = mr.Mode
			projRes.Degraded = mr.Degraded
			projRes.DegradedReason = mr.DegradedReason
			contributors = len(mr.IndependentAnalyses)
			projRes.ModelContributorsCount = contributors
			distinctFams = normalizedAnalysisFamilies(mr.IndependentAnalyses)
			projRes.EffectiveModelFamilies = distinctFams
			projRes.ConsensusDisagreementCount = countModelDisagreements(mr)
		}
		_ = os.RemoveAll(wsDir)

		if mr == nil {
			reason := "returned no model reasoning summary"
			recordProjectDiagnostic(manifest.ProjectID, arm.Arm+": "+reason)
			markDegraded(manifest.ProjectID)
			arm.DisqualifiedProjectIDs = append(arm.DisqualifiedProjectIDs, manifest.ProjectID)
			liveRep.IncompleteArmProjects = append(liveRep.IncompleteArmProjects, IncompleteArmProject{
				ProjectID:      manifest.ProjectID,
				Arm:            arm.Arm,
				Reason:         "missing_model_reasoning_summary",
				Degraded:       true,
				DegradedReason: reason,
			})
			if firstActionableErr == nil {
				firstActionableErr = fmt.Errorf("project %s (%s) %s", manifest.ProjectID, arm.Arm, reason)
			}
			return false, afterTotals.BoundViolated, nil
		}

		if mr.Degraded {
			reason := strings.TrimSpace(mr.DegradedReason)
			if reason == "" {
				reason = "model reasoning degraded to static-only"
			}
			recordProjectDiagnostic(manifest.ProjectID, arm.Arm+": "+reason)
			markDegraded(manifest.ProjectID)
			arm.DisqualifiedProjectIDs = append(arm.DisqualifiedProjectIDs, manifest.ProjectID)
			liveRep.IncompleteArmProjects = append(liveRep.IncompleteArmProjects, IncompleteArmProject{
				ProjectID:        manifest.ProjectID,
				Arm:              arm.Arm,
				Reason:           "degraded",
				Mode:             mr.Mode,
				Contributors:     contributors,
				DistinctFamilies: distinctFams,
				Degraded:         true,
				DegradedReason:   reason,
			})
			if firstActionableErr == nil {
				firstActionableErr = fmt.Errorf("project %s (%s) model reasoning degraded: %s", manifest.ProjectID, arm.Arm, reason)
			}
			return false, afterTotals.BoundViolated, nil
		}

		if contributors == 0 {
			reason := fmt.Sprintf("produced no accepted model analyses (mode=%q)", mr.Mode)
			recordProjectDiagnostic(manifest.ProjectID, arm.Arm+": "+reason)
			markDegraded(manifest.ProjectID)
			arm.DisqualifiedProjectIDs = append(arm.DisqualifiedProjectIDs, manifest.ProjectID)
			liveRep.IncompleteArmProjects = append(liveRep.IncompleteArmProjects, IncompleteArmProject{
				ProjectID:      manifest.ProjectID,
				Arm:            arm.Arm,
				Reason:         "zero_accepted_analyses",
				Mode:           mr.Mode,
				Contributors:   0,
				Degraded:       mr.Degraded,
				DegradedReason: reason,
			})
			if firstActionableErr == nil {
				firstActionableErr = fmt.Errorf("project %s (%s) %s", manifest.ProjectID, arm.Arm, reason)
			}
			return false, afterTotals.BoundViolated, nil
		}

		// Model produced accepted output; now strictly verify arm qualification criteria.
		succeededAnyArm++

		if !requireMulti {
			if contributors != 1 {
				reason := fmt.Sprintf("single_model requires exactly 1 contributor, got %d", contributors)
				recordProjectDiagnostic(manifest.ProjectID, reason)
				arm.DisqualifiedProjectIDs = append(arm.DisqualifiedProjectIDs, manifest.ProjectID)
				liveRep.IncompleteArmProjects = append(liveRep.IncompleteArmProjects, IncompleteArmProject{
					ProjectID:        manifest.ProjectID,
					Arm:              arm.Arm,
					Reason:           "unexpected_contributor_count",
					Mode:             mr.Mode,
					Contributors:     contributors,
					DistinctFamilies: distinctFams,
					Degraded:         mr.Degraded,
					DegradedReason:   reason,
				})
				return true, afterTotals.BoundViolated, nil
			}
			arm.Projects = append(arm.Projects, projRes)
			arm.QualifiedProjectIDs = append(arm.QualifiedProjectIDs, manifest.ProjectID)
			liveRep.QualifiedSingleProjectIDs = append(liveRep.QualifiedSingleProjectIDs, manifest.ProjectID)
			singleQualifiedByID[manifest.ProjectID] = projRes
			return true, afterTotals.BoundViolated, nil
		}

		// MultiModel strict qualification: >= 2 contributors AND >= 2 distinct effective normalized model families.
		if contributors < 2 || len(distinctFams) < 2 {
			reason := fmt.Sprintf("multi_model requires >=2 contributors from >=2 distinct normalized families (got contributors=%d, families=%v, mode=%s)",
				contributors, distinctFams, mr.Mode)
			recordProjectDiagnostic(manifest.ProjectID, reason)
			arm.DisqualifiedProjectIDs = append(arm.DisqualifiedProjectIDs, manifest.ProjectID)
			liveRep.IncompleteArmProjects = append(liveRep.IncompleteArmProjects, IncompleteArmProject{
				ProjectID:        manifest.ProjectID,
				Arm:              arm.Arm,
				Reason:           "insufficient_contributors_or_distinct_families",
				Mode:             mr.Mode,
				Contributors:     contributors,
				DistinctFamilies: distinctFams,
				Degraded:         mr.Degraded,
				DegradedReason:   reason,
			})
			return true, afterTotals.BoundViolated, nil
		}

		arm.Projects = append(arm.Projects, projRes)
		arm.QualifiedProjectIDs = append(arm.QualifiedProjectIDs, manifest.ProjectID)
		liveRep.QualifiedMultiProjectIDs = append(liveRep.QualifiedMultiProjectIDs, manifest.ProjectID)
		multiQualifiedByID[manifest.ProjectID] = projRes
		return true, afterTotals.BoundViolated, nil
	}

	for i, name := range projectNames {
		projDir := filepath.Join(independentDir, name)
		manifest := manifests[i]

		_, stopNow, perr := runArmForProject(projDir, name, manifest, singleArm, types.WorkflowDepthStandard, 1, false)
		if perr != nil {
			return nil, perr
		}
		if stopNow {
			if multiArmConfigured {
				multiArm.SkippedProjectIDs = append(multiArm.SkippedProjectIDs, manifest.ProjectID)
			}
			continue
		}

		if multiArmConfigured {
			_, stopMulti, merr := runArmForProject(projDir, name, manifest, multiArm, types.WorkflowDepthDeep, 6, true)
			if merr != nil {
				return nil, merr
			}
			_ = stopMulti
		}
	}

	if multiArmConfigured && multiAttempted == 0 && !multiArm.Executed {
		multiArm.SkipReason = liveRep.StopReason
	}

	// Summarize qualified runs per arm.
	if len(singleArm.Projects) > 0 {
		sSum := summarizeIndependentProjects(singleArm.Projects)
		singleArm.Summary = &sSum
	}
	if len(multiArm.Projects) > 0 {
		mSum := summarizeIndependentProjects(multiArm.Projects)
		multiArm.Summary = &mSum
	}

	// Mark any static/live Go slices not succeeded/attempted across qualified/incomplete lists as skipped so pairing stays honest.
	completedOrFailedSet := make(map[string]bool, len(liveRep.QualifiedSingleProjectIDs)+len(liveRep.QualifiedMultiProjectIDs)+len(liveRep.DegradedProjectIDs)+len(liveRep.IncompleteArmProjects))
	for _, id := range liveRep.QualifiedSingleProjectIDs {
		completedOrFailedSet[id] = true
	}
	for _, id := range liveRep.QualifiedMultiProjectIDs {
		completedOrFailedSet[id] = true
	}
	for _, inc := range liveRep.IncompleteArmProjects {
		completedOrFailedSet[inc.ProjectID] = true
	}
	for _, id := range liveRep.DegradedProjectIDs {
		completedOrFailedSet[id] = true
	}
	for _, p := range report.Projects {
		if !completedOrFailedSet[p.ProjectID] {
			markSkipped(p.ProjectID)
			if !slices.Contains(singleArm.SkippedProjectIDs, p.ProjectID) {
				singleArm.SkippedProjectIDs = append(singleArm.SkippedProjectIDs, p.ProjectID)
			}
			if multiArmConfigured && !slices.Contains(multiArm.SkippedProjectIDs, p.ProjectID) {
				multiArm.SkippedProjectIDs = append(multiArm.SkippedProjectIDs, p.ProjectID)
			}
		}
	}

	finalTotals := suiteLedger.Totals()
	liveRep.TotalCostUSD = finalTotals.SpentUSD
	liveRep.UncertainCostUSD = finalTotals.UncertainUSD
	if finalTotals.BoundViolated || boundViolated {
		budgetExhausted = true
		boundViolated = true
		liveRep.BoundViolated = true
		if strings.TrimSpace(finalTotals.BoundViolationReason) != "" {
			liveRep.BoundViolationReason = finalTotals.BoundViolationReason
		}
		liveRep.StopReason = "provider_billing_bound_violated"
	}

	if succeededAnyArm == 0 && (!budgetExhausted || (!boundViolated && firstActionableErr != nil)) {
		if firstActionableErr != nil {
			return nil, fmt.Errorf("live model-assisted benchmark failed: zero projects completed model reasoning: %w", firstActionableErr)
		}
		return nil, errors.New("live model-assisted benchmark failed: zero projects completed model reasoning")
	}

	// Compute strict paired intersection deltas per arm pair.
	if len(liveRep.QualifiedSingleProjectIDs) > 0 {
		liveRep.SingleVsStatic = computePairedArmDelta(staticByID, singleQualifiedByID, liveRep.QualifiedSingleProjectIDs, false)
	}
	if len(liveRep.QualifiedMultiProjectIDs) > 0 {
		liveRep.MultiVsStatic = computePairedArmDelta(staticByID, multiQualifiedByID, liveRep.QualifiedMultiProjectIDs, false)
	}
	singleMultiIntersect := intersectOrderedIDs(liveRep.QualifiedSingleProjectIDs, liveRep.QualifiedMultiProjectIDs)
	if len(singleMultiIntersect) > 0 {
		liveRep.MultiVsSingle = computePairedArmDelta(singleQualifiedByID, multiQualifiedByID, singleMultiIntersect, true)
	}

	// Backward-compatible summary fields (prefer qualified MultiModel when available, else SingleModel).
	primaryPairedIDs := liveRep.QualifiedSingleProjectIDs
	primaryMap := singleQualifiedByID
	if len(liveRep.QualifiedMultiProjectIDs) > 0 {
		primaryPairedIDs = liveRep.QualifiedMultiProjectIDs
		primaryMap = multiQualifiedByID
	}
	if len(primaryPairedIDs) > 0 {
		var sPaired, mPaired []IndependentProjectResult
		for _, id := range primaryPairedIDs {
			if sp, ok := staticByID[id]; ok {
				sPaired = append(sPaired, sp)
			}
			if mp, ok := primaryMap[id]; ok {
				mPaired = append(mPaired, mp)
				liveRep.Projects = append(liveRep.Projects, mp)
			}
		}
		liveRep.PairedProjectIDs = slices.Clone(primaryPairedIDs)
		spSum := summarizeIndependentProjects(sPaired)
		mpSum := summarizeIndependentProjects(mPaired)
		liveRep.StaticPaired = &spSum
		liveRep.ModelPaired = &mpSum
		liveRep.DeltaSummary = buildDeltaSummary(spSum, mpSum, mPaired, nil, false)
	}
	liveRep.TotalLatencyMs = singleArm.TotalLatencyMs + multiArm.TotalLatencyMs

	report.ModelAssisted = liveRep
	return report, nil
}

func normalizedAnalysisFamilies(analyses []types.ModelIndependentAnalysis) []string {
	seen := make(map[string]bool, len(analyses))
	var out []string
	for _, a := range analyses {
		fam := config.DetectHostFamily(a.ModelFamily, "", "")
		if fam == "" {
			fam = strings.ToLower(strings.TrimSpace(a.ModelFamily))
		}
		if fam != "" && !seen[fam] {
			seen[fam] = true
			out = append(out, fam)
		}
	}
	sort.Strings(out)
	return out
}

func countModelDisagreements(mr *types.ModelReasoningSummary) int {
	if mr == nil {
		return 0
	}
	count := 0
	for _, d := range mr.Disagreements {
		stance := strings.ToUpper(strings.TrimSpace(d.Stance))
		if stance == "CHALLENGE" || stance == "REFINE" {
			count++
		}
	}
	for _, r := range mr.Rebuttals {
		stance := strings.ToUpper(strings.TrimSpace(r.Stance))
		if stance == "CHALLENGE" || stance == "REFINE" {
			count++
		}
	}
	return count
}

func intersectOrderedIDs(a, b []string) []string {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	inB := make(map[string]bool, len(b))
	for _, id := range b {
		inB[id] = true
	}
	var out []string
	for _, id := range a {
		if inB[id] {
			out = append(out, id)
		}
	}
	return out
}

func computePairedArmDelta(
	baselineByID map[string]IndependentProjectResult,
	targetByID map[string]IndependentProjectResult,
	pairedIDs []string,
	includeMultiOverSingle bool,
) *BenchmarkDeltaSummary {
	if len(pairedIDs) == 0 {
		return nil
	}
	baseProjects := make([]IndependentProjectResult, 0, len(pairedIDs))
	targetProjects := make([]IndependentProjectResult, 0, len(pairedIDs))
	for _, id := range pairedIDs {
		bp, okB := baselineByID[id]
		tp, okT := targetByID[id]
		if !okB || !okT {
			continue
		}
		baseProjects = append(baseProjects, bp)
		targetProjects = append(targetProjects, tp)
	}
	if len(baseProjects) == 0 {
		return nil
	}
	baseSum := summarizeIndependentProjects(baseProjects)
	targetSum := summarizeIndependentProjects(targetProjects)
	return buildDeltaSummary(baseSum, targetSum, targetProjects, baseProjects, includeMultiOverSingle)
}

func buildDeltaSummary(
	baseSum IndependentMetricSummary,
	targetSum IndependentMetricSummary,
	targetProjects []IndependentProjectResult,
	baseProjects []IndependentProjectResult,
	includeMultiOverSingle bool,
) *BenchmarkDeltaSummary {
	costPerUsefulDelta := 0.0
	if targetSum.CostPerUsefulApplicable {
		baseCPU := 0.0
		if baseSum.CostPerUsefulApplicable {
			baseCPU = baseSum.CostPerUsefulRecommendation
		}
		costPerUsefulDelta = targetSum.CostPerUsefulRecommendation - baseCPU
	}
	d := &BenchmarkDeltaSummary{
		PairedProjectCount:                 targetSum.ProjectCount,
		RequirementOmissionRecallDelta:     targetSum.RequirementOmissionRecall - baseSum.RequirementOmissionRecall,
		FunctionalCompletenessRecallDelta:  targetSum.FunctionalCompletenessRecall - baseSum.FunctionalCompletenessRecall,
		ImplicitGapRecallDelta:             targetSum.ImplicitGapRecall - baseSum.ImplicitGapRecall,
		ArchitectureInsightQualityDelta:    targetSum.ArchitectureInsightQuality - baseSum.ArchitectureInsightQuality,
		BlastRadiusPrecisionDelta:          targetSum.BlastRadiusPrecision - baseSum.BlastRadiusPrecision,
		UsefulRecommendationPrecisionDelta: targetSum.UsefulRecommendationPrecision - baseSum.UsefulRecommendationPrecision,
		FalsePositiveRateDelta:             targetSum.FalsePositiveRate - baseSum.FalsePositiveRate,
		EvidenceAccuracyDelta:              targetSum.EvidenceAccuracy - baseSum.EvidenceAccuracy,
		RecommendationAcceptanceDelta:      targetSum.RecommendationAcceptanceRate - baseSum.RecommendationAcceptanceRate,
		AdditionalCostUSD:                  targetSum.TotalCostUSD - baseSum.TotalCostUSD,
		AdditionalLatencyMs:                targetSum.TotalLatencyMs - baseSum.TotalLatencyMs,
		CostPerUsefulRecDelta:              costPerUsefulDelta,
	}
	if includeMultiOverSingle {
		baseByID := make(map[string]IndependentProjectResult, len(baseProjects))
		for _, bp := range baseProjects {
			baseByID[bp.ProjectID] = bp
		}
		for _, tp := range targetProjects {
			d.ConsensusDisagreementCount += tp.ConsensusDisagreementCount
			bp, ok := baseByID[tp.ProjectID]
			if !ok {
				continue
			}
			d.UniqueFindingsOverSingle += countUniqueFindingsOverBaseline(bp.EmittedFindings, tp.EmittedFindings)
		}
	}
	return d
}

func countUniqueFindingsOverBaseline(baseItems, targetItems []EvaluatedFindingItem) int {
	if len(targetItems) == 0 {
		return 0
	}
	baseKeys := make(map[string]bool, len(baseItems)*2)
	for _, it := range baseItems {
		if k := findingComparisonKey(it); k != "" {
			baseKeys[k] = true
		}
		if title := strings.ToLower(strings.TrimSpace(it.Title)); title != "" {
			baseKeys["title:"+title] = true
		}
	}
	seenTarget := make(map[string]bool, len(targetItems))
	unique := 0
	for _, it := range targetItems {
		k := findingComparisonKey(it)
		titleKey := "title:" + strings.ToLower(strings.TrimSpace(it.Title))
		if seenTarget[k] {
			continue
		}
		seenTarget[k] = true
		if baseKeys[k] || (it.Title != "" && baseKeys[titleKey]) {
			continue
		}
		unique++
	}
	return unique
}

func findingComparisonKey(it EvaluatedFindingItem) string {
	key := intel.DiscoveryClaimKey(types.DiscoveryOpportunity{
		ID:           it.ID,
		Perspective:  types.DiscoveryPerspective(it.Perspective),
		Title:        it.Title,
		EvidenceRefs: it.EvidenceRefs,
	})
	if strings.TrimSpace(key) != "" {
		return key
	}
	return strings.ToLower(strings.TrimSpace(it.ID + "|" + it.Title))
}

func scoreLiveProjectAgainstManifest(
	manifest IndependentProjectManifest,
	sb *sandbox.Sandbox,
	wsDir string,
	graph *types.ProjectKnowledgeGraph,
	understanding types.ProjectUnderstanding,
	discRes intel.DiscoverResult,
	impactReport types.SystemImpactReport,
) IndependentProjectResult {
	codeFiles, semanticFiles := countSemanticExtractorCoverage(graph)
	svcExp, svcMatched := scoreExpectedServiceEdges(graph, manifest.ExpectedServiceEdges)
	controlSet := buildControlSet(manifest.ControlFiles)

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
		ControlFilesTotal:           len(controlSet),
	}

	allRefs := collectAllEvidenceRefs(understanding, discRes, impactReport)
	res.EvidenceRefsTotal = len(allRefs)
	for _, ref := range allRefs {
		if verifyEvidenceRefOnDisk(sb, wsDir, ref) {
			res.EvidenceRefsVerified++
		}
	}

	res.FlaggedControlFiles = scoreFlaggedControlFiles(discRes.Opportunities, controlSet)
	res.ControlFilesFlagged = len(res.FlaggedControlFiles)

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

	res.BlastRadiusEmitted = countDownstreamBlastModulesEmitted(impactReport.RelatedModules.AffectedItems, manifest)
	for _, wantMod := range manifest.ExpectedBlastModules {
		res.BlastRadiusTotal++
		if matchesBlastModule(impactReport.RelatedModules.AffectedItems, wantMod) {
			res.BlastRadiusMatched++
		} else {
			res.MissedTargetIDs = append(res.MissedTargetIDs, "BLAST:"+wantMod)
		}
	}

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
	return res
}
