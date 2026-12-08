package eval

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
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
// engine-enforced suite CostLedger ceiling (SecondaryCostLedger, F-008), reporting
// StaticOnly and ModelAssisted separately with paired DeltaSummary strictly over
// identical completed slices (F-010).
func RunLiveIndependentIntelligenceBenchmark(
	ctx context.Context,
	independentDir string,
	liveRepoDir string,
	cfg *config.Config,
	budgetUSD float64,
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
	report, err := RunIndependentIntelligenceBenchmark(ctx, independentDir, liveRepoDir)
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
	liveRep := &ModelAssistedBenchmarkReport{
		Executed:                   true,
		BudgetCapUSD:               budgetUSD,
		StopReason:                 "completed",
		RegressionPairedApplicable: false,
		RegressionPairedNote:       RegressionPairedStaticOnlyNote,
	}
	var staticPaired []IndependentProjectResult
	var modelPaired []IndependentProjectResult

	budgetExhausted := false
	boundViolated := false
	succeededModelProjects := 0
	var firstActionableErr error
	recordProjectDiagnostic := func(projectID, diag string) {
		if strings.TrimSpace(diag) == "" {
			return
		}
		if liveRep.ProjectDiagnostics == nil {
			liveRep.ProjectDiagnostics = make(map[string]string)
		}
		liveRep.ProjectDiagnostics[projectID] = diag
		liveRep.Warnings = append(liveRep.Warnings, fmt.Sprintf("project %s: %s", projectID, diag))
	}

	for i, name := range projectNames {
		projDir := filepath.Join(independentDir, name)
		manifest := manifests[i]
		if budgetExhausted {
			liveRep.SkippedProjectIDs = append(liveRep.SkippedProjectIDs, manifest.ProjectID)
			continue
		}

		totals := suiteLedger.Totals()
		remaining := budgetUSD - (totals.SpentUSD + totals.ReservedUSD + totals.UncertainUSD)
		if totals.BoundViolated {
			budgetExhausted = true
			boundViolated = true
			liveRep.BoundViolated = true
			liveRep.BoundViolationReason = totals.BoundViolationReason
			liveRep.StopReason = "provider_billing_bound_violated"
			liveRep.SkippedProjectIDs = append(liveRep.SkippedProjectIDs, manifest.ProjectID)
			continue
		}
		if remaining <= 0 {
			budgetExhausted = true
			liveRep.StopReason = "suite_budget_exhausted"
			liveRep.SkippedProjectIDs = append(liveRep.SkippedProjectIDs, manifest.ProjectID)
			continue
		}

		setupStart := time.Now()
		if err := verifyNoOracleLeakage(projDir, oracleDir, name, manifest.ProjectID); err != nil {
			return nil, err
		}
		wsDir, cerr := copyIndependentWorkspace(projDir)
		if cerr != nil {
			return nil, cerr
		}
		setupElapsed := time.Since(setupStart)

		analysisStart := time.Now()
		prevSpent := suiteLedger.Totals().SpentUSD
		includeEvo := true
		discResp, derr := svc.ProjectWithHost(liveCtx, transport.ProjectRequest{
			Action:                transport.ProjectActionDiscover,
			WorkspacePath:         wsDir,
			UseModel:              true,
			TaskType:              types.TaskFeatureImplementation,
			Objective:             "Evaluate project gaps, requirement omissions, and architectural risks",
			Perspectives:          allPerspectiveStrings,
			IncludeEvolutionRisks: &includeEvo,
			MaxOpportunities:      independentProjectMaxOpportunities,
			CostBudgetUSD:         0, // suiteLedger (BudgetScopeSuite) is sole suite authority; request cap uses ProjectReasoningBudgetUSD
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
				liveRep.SkippedProjectIDs = append(liveRep.SkippedProjectIDs, manifest.ProjectID)
				continue
			}
			if errors.Is(derr, engine.ErrCostBudgetExceeded) || errors.Is(derr, engine.ErrBudgetCeilingActivated) {
				switch engine.CostBudgetScope(derr) {
				case engine.BudgetScopeRequest:
					diag := fmt.Sprintf("per-request project_reasoning_budget_usd exceeded; continuing remaining projects under suite budget (%v)", derr)
					if firstActionableErr == nil {
						firstActionableErr = fmt.Errorf("project %s: per-request project_reasoning_budget_usd exceeded: %w", manifest.ProjectID, derr)
					}
					recordProjectDiagnostic(manifest.ProjectID, diag)
					liveRep.DegradedProjectIDs = append(liveRep.DegradedProjectIDs, manifest.ProjectID)
					continue
				case engine.BudgetScopeSuite:
					budgetExhausted = true
					liveRep.StopReason = "suite_budget_exhausted"
					liveRep.SkippedProjectIDs = append(liveRep.SkippedProjectIDs, manifest.ProjectID)
					continue
				}
			}
			if firstActionableErr == nil {
				firstActionableErr = fmt.Errorf("project %s: %w", manifest.ProjectID, derr)
			}
			recordProjectDiagnostic(manifest.ProjectID, derr.Error())
			liveRep.DegradedProjectIDs = append(liveRep.DegradedProjectIDs, manifest.ProjectID)
			continue
		}

		sb, sberr := sandbox.New(wsDir, nil, nil)
		if sberr != nil {
			_ = os.RemoveAll(wsDir)
			return nil, sberr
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
				WorkspaceHash: "live-ind-" + manifest.ProjectID,
				WorkspacePath: wsDir,
				VerifyContent: true,
			})
			if gerr != nil {
				_ = os.RemoveAll(wsDir)
				return nil, gerr
			}
		}
		understanding, uerr := intel.BuildUnderstanding(sb, graph, nil, nil, 0)
		if uerr != nil {
			_ = os.RemoveAll(wsDir)
			return nil, uerr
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
		if afterTotals.BoundViolated {
			budgetExhausted = true
			boundViolated = true
			liveRep.BoundViolated = true
			liveRep.BoundViolationReason = afterTotals.BoundViolationReason
			liveRep.StopReason = "provider_billing_bound_violated"
		}
		if discResp.ModelReasoning != nil {
			projRes.ModelReasoningMode = discResp.ModelReasoning.Mode
			projRes.Degraded = discResp.ModelReasoning.Degraded
			projRes.DegradedReason = discResp.ModelReasoning.DegradedReason
			if discResp.ModelReasoning.Degraded {
				liveRep.DegradedProjectIDs = append(liveRep.DegradedProjectIDs, manifest.ProjectID)
				reason := strings.TrimSpace(discResp.ModelReasoning.DegradedReason)
				if reason == "" {
					reason = "model reasoning degraded to static-only"
				}
				recordProjectDiagnostic(manifest.ProjectID, reason)
				if firstActionableErr == nil {
					firstActionableErr = fmt.Errorf("project %s model reasoning degraded: %s", manifest.ProjectID, reason)
				}
			} else if len(discResp.ModelReasoning.IndependentAnalyses) > 0 {
				succeededModelProjects++
			} else {
				liveRep.DegradedProjectIDs = append(liveRep.DegradedProjectIDs, manifest.ProjectID)
				reason := fmt.Sprintf("produced no accepted model analyses (mode=%q)", discResp.ModelReasoning.Mode)
				recordProjectDiagnostic(manifest.ProjectID, reason)
				if firstActionableErr == nil {
					firstActionableErr = fmt.Errorf("project %s %s", manifest.ProjectID, reason)
				}
			}
		} else {
			liveRep.DegradedProjectIDs = append(liveRep.DegradedProjectIDs, manifest.ProjectID)
			recordProjectDiagnostic(manifest.ProjectID, "returned no model reasoning summary")
			if firstActionableErr == nil {
				firstActionableErr = fmt.Errorf("project %s returned no model reasoning summary", manifest.ProjectID)
			}
		}
		_ = os.RemoveAll(wsDir)

		liveRep.Projects = append(liveRep.Projects, projRes)
		if sp, ok := staticByID[manifest.ProjectID]; ok {
			liveRep.PairedProjectIDs = append(liveRep.PairedProjectIDs, manifest.ProjectID)
			staticPaired = append(staticPaired, sp)
			modelPaired = append(modelPaired, projRes)
		}
	}

	// Mark any live Go slices that were not executed in the model loop as skipped so pairing is 100% honest.
	executedSet := map[string]bool{}
	for _, id := range liveRep.PairedProjectIDs {
		executedSet[id] = true
	}
	for _, id := range liveRep.SkippedProjectIDs {
		executedSet[id] = true
	}
	for _, id := range liveRep.DegradedProjectIDs {
		executedSet[id] = true
	}
	for _, p := range report.Projects {
		if !executedSet[p.ProjectID] {
			liveRep.SkippedProjectIDs = append(liveRep.SkippedProjectIDs, p.ProjectID)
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

	if succeededModelProjects == 0 && (!budgetExhausted || (!boundViolated && firstActionableErr != nil)) {
		if firstActionableErr != nil {
			return nil, fmt.Errorf("live model-assisted benchmark failed: zero projects completed model reasoning: %w", firstActionableErr)
		}
		return nil, errors.New("live model-assisted benchmark failed: zero projects completed model reasoning")
	}

	for _, p := range liveRep.Projects {
		liveRep.TotalLatencyMs += p.LatencyMs
	}

	if len(liveRep.PairedProjectIDs) > 0 {
		spSum := summarizeIndependentProjects(staticPaired)
		mpSum := summarizeIndependentProjects(modelPaired)
		liveRep.StaticPaired = &spSum
		liveRep.ModelPaired = &mpSum
		liveRep.DeltaSummary = &BenchmarkDeltaSummary{
			PairedProjectCount:                 len(liveRep.PairedProjectIDs),
			RequirementOmissionRecallDelta:     mpSum.RequirementOmissionRecall - spSum.RequirementOmissionRecall,
			FunctionalCompletenessRecallDelta:  mpSum.FunctionalCompletenessRecall - spSum.FunctionalCompletenessRecall,
			ArchitectureInsightQualityDelta:    mpSum.ArchitectureInsightQuality - spSum.ArchitectureInsightQuality,
			UsefulRecommendationPrecisionDelta: mpSum.UsefulRecommendationPrecision - spSum.UsefulRecommendationPrecision,
			FalsePositiveRateDelta:             mpSum.FalsePositiveRate - spSum.FalsePositiveRate,
			EvidenceAccuracyDelta:              mpSum.EvidenceAccuracy - spSum.EvidenceAccuracy,
			RecommendationAcceptanceDelta:      mpSum.RecommendationAcceptanceRate - spSum.RecommendationAcceptanceRate,
			AdditionalCostUSD:                  mpSum.TotalCostUSD - spSum.TotalCostUSD,
			AdditionalLatencyMs:                mpSum.TotalLatencyMs - spSum.TotalLatencyMs,
		}
	}

	report.ModelAssisted = liveRep
	return report, nil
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
		switch tgt.Kind {
		case "requirement_omission":
			res.RequirementOmissionsTotal++
		case "functional_gap":
			res.FunctionalGapsTotal++
		case "architecture_insight":
			res.ArchitectureInsightsTotal++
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
		} else {
			res.MissedTargetIDs = append(res.MissedTargetIDs, tgt.ID)
		}
	}

	for _, wantMod := range manifest.ExpectedBlastModules {
		res.BlastRadiusTotal++
		if matchesBlastModule(impactReport.RelatedModules.AffectedItems, wantMod) {
			res.BlastRadiusMatched++
		} else {
			res.MissedTargetIDs = append(res.MissedTargetIDs, "BLAST:"+wantMod)
		}
	}

	res.EmittedRecommendations = len(discRes.Opportunities)
	for _, opp := range discRes.Opportunities {
		useful, accepted := scoreRecommendationAgainstOracle(opp, sb, wsDir, controlSet, manifest.RecommendationOracle)
		if useful {
			res.UsefulRecommendations++
		}
		if accepted {
			res.AcceptedRecommendations++
		}
	}
	res.ArchitectureInsightsEmitted, res.ArchitectureInsightsValid = scoreArchitectureInsightPrecision(
		discRes.Opportunities, sb, wsDir, controlSet, manifest.Targets, manifest.RecommendationOracle,
	)
	res.ArchitectureInsightPrecision = safePrecisionRatio(res.ArchitectureInsightsValid, res.ArchitectureInsightsEmitted)
	return res
}
