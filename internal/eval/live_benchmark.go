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
	suiteLedger := engine.NewCostLedger(budgetUSD, nil)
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

	staticByID := make(map[string]IndependentProjectResult, len(report.Projects))
	for _, sp := range report.Projects {
		staticByID[sp.ProjectID] = sp
	}

	liveRep := &ModelAssistedBenchmarkReport{
		Executed:     true,
		BudgetCapUSD: budgetUSD,
		StopReason:   "completed",
	}
	var staticPaired []IndependentProjectResult
	var modelPaired []IndependentProjectResult

	budgetExhausted := false
	for _, name := range projectNames {
		projDir := filepath.Join(independentDir, name)
		manifest, merr := loadIndependentManifest(name, oracleDir)
		if merr != nil {
			return nil, fmt.Errorf("load oracle manifest %s: %w", name, merr)
		}
		if budgetExhausted {
			liveRep.SkippedProjectIDs = append(liveRep.SkippedProjectIDs, manifest.ProjectID)
			continue
		}

		snap := suiteLedger.Snapshot()
		remaining := budgetUSD - (snap.SpentUSD + snap.ReservedUSD + snap.UncertainUSD)
		if snap.BoundViolated || remaining <= 0 {
			budgetExhausted = true
			liveRep.StopReason = "suite_budget_exhausted"
			liveRep.SkippedProjectIDs = append(liveRep.SkippedProjectIDs, manifest.ProjectID)
			continue
		}

		if err := verifyNoOracleLeakage(projDir, oracleDir, name, manifest.ProjectID); err != nil {
			return nil, err
		}
		wsDir, cerr := copyIndependentWorkspace(projDir)
		if cerr != nil {
			return nil, cerr
		}

		start := time.Now()
		prevSpent := suiteLedger.Snapshot().SpentUSD
		discResp, derr := svc.ProjectWithHost(liveCtx, transport.ProjectRequest{
			Action:           transport.ProjectActionDiscover,
			WorkspacePath:    wsDir,
			UseModel:         true,
			TaskType:         types.TaskFeatureImplementation,
			Objective:        "Evaluate project gaps, requirement omissions, and architectural risks",
			MaxOpportunities: independentProjectMaxOpportunities,
			CostBudgetUSD:    remaining,
		}, "crossverify-eval", nil)
		elapsedMs := time.Since(start).Milliseconds()

		if derr != nil {
			_ = os.RemoveAll(wsDir)
			if errors.Is(derr, engine.ErrCostBudgetExceeded) || errors.Is(derr, engine.ErrProviderBillingBoundViolated) {
				budgetExhausted = true
				liveRep.StopReason = "suite_budget_exhausted"
				liveRep.SkippedProjectIDs = append(liveRep.SkippedProjectIDs, manifest.ProjectID)
				continue
			}
			liveRep.DegradedProjectIDs = append(liveRep.DegradedProjectIDs, manifest.ProjectID)
			continue
		}

		sb, sberr := sandbox.New(wsDir, nil, nil)
		if sberr != nil {
			_ = os.RemoveAll(wsDir)
			return nil, sberr
		}
		graph, gerr := intel.SyncGraph(ctx, sb, nil, intel.SyncOptions{
			WorkspaceHash: "live-ind-" + manifest.ProjectID,
			WorkspacePath: wsDir,
			VerifyContent: true,
		})
		if gerr != nil {
			_ = os.RemoveAll(wsDir)
			return nil, gerr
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
		projRes.LatencyMs = elapsedMs
		afterSpent := suiteLedger.Snapshot().SpentUSD
		if afterSpent >= prevSpent {
			projRes.CostUSD = afterSpent - prevSpent
		}
		if discResp.ModelReasoning != nil {
			projRes.ModelReasoningMode = discResp.ModelReasoning.Mode
			projRes.Degraded = discResp.ModelReasoning.Degraded
			projRes.DegradedReason = discResp.ModelReasoning.DegradedReason
			if discResp.ModelReasoning.Degraded {
				liveRep.DegradedProjectIDs = append(liveRep.DegradedProjectIDs, manifest.ProjectID)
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

	finalSnap := suiteLedger.Snapshot()
	liveRep.TotalCostUSD = finalSnap.SpentUSD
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
