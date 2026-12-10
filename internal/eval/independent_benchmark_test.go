package eval

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"crossverify/internal/intel"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

func TestIndependentRealWorldIntelligenceBenchmark(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping heavy full-corpus benchmark/E2E in -short mode; covered by linux-full & ci-full")
	}
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	indDir := filepath.Join(repoRoot, "testdata", "benchmarks_independent")
	oracleDir := filepath.Join(repoRoot, "testdata", "benchmarks_independent_oracles")

	// Enforce strict separation: ZERO oracle manifest files (neither benchmark_manifest.json
	// nor <project_id>.json) may reside anywhere inside analyzer fixture workspaces.
	projDirs, err := os.ReadDir(indDir)
	if err != nil {
		t.Fatalf("read %s: %v", indDir, err)
	}
	forbiddenNames := []string{"benchmark_manifest.json"}
	for _, entry := range projDirs {
		if entry.IsDir() && !strings.HasPrefix(entry.Name(), ".") {
			forbiddenNames = append(forbiddenNames, entry.Name()+".json")
		}
	}
	if err := filepath.WalkDir(indDir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			return nil
		}
		for _, want := range forbiddenNames {
			if strings.EqualFold(d.Name(), want) {
				t.Fatalf("oracle leakage: found %s inside analyzer input tree %s (oracles must live strictly in %s)", p, indDir, oracleDir)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("walk %s: %v", indDir, err)
	}

	report := sharedPhase7IndependentReport(t)
	if report == nil || len(report.Projects) != 12 {
		t.Fatalf("expected 12 independent benchmark projects (5 synthetic + 5 pinned external MIT/BSD OSS + 2 live Go production slices), got %d (%+v)", len(report.Projects), report)
	}

	gotIDs := map[string]bool{}
	totalArchEmitted := 0
	totalArchValid := 0
	for _, p := range report.Projects {
		gotIDs[p.ProjectID] = true
		totalArchEmitted += p.ArchitectureInsightsEmitted
		totalArchValid += p.ArchitectureInsightsValid
		wantProjArchPrec := safePrecisionRatio(p.ArchitectureInsightsValid, p.ArchitectureInsightsEmitted)
		if math.Abs(p.ArchitectureInsightPrecision-wantProjArchPrec) > 1e-9 {
			t.Fatalf("project %s: ArchitectureInsightPrecision=%.6f, want %.6f (%d/%d)",
				p.ProjectID, p.ArchitectureInsightPrecision, wantProjArchPrec, p.ArchitectureInsightsValid, p.ArchitectureInsightsEmitted)
		}
		if p.ArchitectureInsightsEmitted == 0 && p.ArchitectureInsightPrecision != 0.0 {
			t.Fatalf("project %s: zero emitted arch insights must yield precision 0.0, got %.6f", p.ProjectID, p.ArchitectureInsightPrecision)
		}
		t.Logf("project=%s lang=%s live=%t files=%d nodes=%d req=%d/%d func=%d/%d arch=%d/%d arch_prec=%d/%d(%.3f) blast=%d/%d rec=%d(useful=%d,acc=%d) ctrl_fp=%d/%d ev=%d/%d reg=%d/%d latency=%dms missed=%v flagged_ctrl=%v",
			p.ProjectID, p.Language, p.IsLiveProductionCode, p.IndexedFiles, p.IndexedNodes,
			p.RequirementOmissionsMatched, p.RequirementOmissionsTotal,
			p.FunctionalGapsMatched, p.FunctionalGapsTotal,
			p.ArchitectureInsightsMatched, p.ArchitectureInsightsTotal,
			p.ArchitectureInsightsValid, p.ArchitectureInsightsEmitted, p.ArchitectureInsightPrecision,
			p.BlastRadiusMatched, p.BlastRadiusTotal,
			p.EmittedRecommendations, p.UsefulRecommendations, p.AcceptedRecommendations,
			p.ControlFilesFlagged, p.ControlFilesTotal,
			p.EvidenceRefsVerified, p.EvidenceRefsTotal,
			p.RegressionsDetected, p.RegressionsTotal,
			p.LatencyMs, p.MissedTargetIDs, p.FlaggedControlFiles,
		)
	}
	if totalArchEmitted <= 0 {
		t.Fatalf("expected total emitted architecture insights > 0 across independent projects, got %d", totalArchEmitted)
	}
	wantAggArchPrec := safePrecisionRatio(totalArchValid, totalArchEmitted)
	if math.Abs(report.ArchitectureInsightPrecision-wantAggArchPrec) > 1e-9 {
		t.Fatalf("aggregate ArchitectureInsightPrecision=%.6f, want %.6f (%d/%d)",
			report.ArchitectureInsightPrecision, wantAggArchPrec, totalArchValid, totalArchEmitted)
	}
	for _, wantID := range []string{
		"01_go_invoice_service",
		"02_ts_taskflow_api",
		"03_py_pipeline_worker",
		"04_go_multi_module_order_platform",
		"05_polyglot_workspace_analytics",
		"06_live_crossverify_core_packages",
		"07_live_crossverify_intel_collab_packages",
		"08_ext_go_chi",
		"09_ext_ts_hono",
		"10_ext_py_starlette",
		"11_ext_go_asynq",
		"12_ext_py_httpx",
	} {
		if !gotIDs[wantID] {
			t.Fatalf("expected independent report to include project %q, got %v", wantID, gotIDs)
		}
	}

	t.Logf("AGGREGATE: req_omission=%.3f func_complete=%.3f arch_recall=%.3f arch_prec=%.3f blast_recall=%.3f useful_prec=%.3f fpr=%.3f ev_acc=%.3f accept=%.3f reg_detect=%.3f cost=$%.4f latency=%dms",
		report.RequirementOmissionRecall,
		report.FunctionalCompletenessRecall,
		report.ArchitectureInsightQuality,
		report.ArchitectureInsightPrecision,
		report.BlastRadiusRecall,
		report.UsefulRecommendationPrecision,
		report.FalsePositiveRate,
		report.EvidenceAccuracy,
		report.RecommendationAcceptanceRate,
		report.RegressionDetectionRate,
		report.TotalCostUSD,
		report.TotalLatencyMs,
	)

	if report.EvidenceAccuracy < 0.99 {
		t.Fatalf("expected EvidenceAccuracy >= 0.99, got %.3f", report.EvidenceAccuracy)
	}
	if report.FalsePositiveRate > 0.25 {
		t.Fatalf("expected FalsePositiveRate <= 0.25 on clean control modules, got %.3f", report.FalsePositiveRate)
	}
	if report.RequirementOmissionRecall < 0.66 {
		t.Fatalf("expected RequirementOmissionRecall >= 0.66, got %.3f", report.RequirementOmissionRecall)
	}
	if report.FunctionalCompletenessRecall < 0.70 {
		t.Fatalf("expected FunctionalCompletenessRecall >= 0.70, got %.3f", report.FunctionalCompletenessRecall)
	}
	if report.ArchitectureInsightQuality < 0.70 {
		t.Fatalf("expected ArchitectureInsightQuality >= 0.70, got %.3f", report.ArchitectureInsightQuality)
	}
	if report.ArchitectureInsightPrecision < 0.70 {
		t.Fatalf("expected ArchitectureInsightPrecision >= 0.70, got %.3f", report.ArchitectureInsightPrecision)
	}
	if report.BlastRadiusRecall < 0.90 {
		t.Fatalf("expected BlastRadiusRecall >= 0.90, got %.3f", report.BlastRadiusRecall)
	}
	if report.UsefulRecommendationPrecision < 0.75 {
		t.Fatalf("expected UsefulRecommendationPrecision >= 0.75, got %.3f", report.UsefulRecommendationPrecision)
	}
	if report.RecommendationAcceptanceRate < 0.45 {
		t.Fatalf("expected RecommendationAcceptanceRate >= 0.45, got %.3f", report.RecommendationAcceptanceRate)
	}
	// Independent oracle judgments must differentiate useful optional context from accepted immediate actions.
	if report.RecommendationAcceptanceRate >= report.UsefulRecommendationPrecision {
		t.Fatalf("expected RecommendationAcceptanceRate (%.3f) < UsefulRecommendationPrecision (%.3f) to confirm independent oracle judgments",
			report.RecommendationAcceptanceRate, report.UsefulRecommendationPrecision)
	}
	if report.RegressionDetectionRate < 0.75 {
		t.Fatalf("expected RegressionDetectionRate >= 0.75, got %.3f", report.RegressionDetectionRate)
	}
	if !strings.Contains(report.GateCoverage, "Phase 5 Release Gate") || !strings.Contains(strings.ToLower(report.GateCoverage), "separately") {
		t.Fatalf("expected GateCoverage to explain separation from Phase 5 Release Gate, got %q", report.GateCoverage)
	}
	if len(report.Limitations) < 4 {
		t.Fatalf("expected >= 4 honest measurement Limitations, got %+v", report.Limitations)
	}
	joinedLims := strings.ToLower(strings.Join(report.Limitations, "\n"))
	for _, wantSub := range []string{"static-only", "curated synthetic", "internal go package", "line numbers", "connect()", "replace"} {
		if !strings.Contains(joinedLims, wantSub) {
			t.Fatalf("expected Limitations to disclose %q, got:\n%s", wantSub, joinedLims)
		}
	}
	if report.WorkflowAccuracy == nil || report.WorkflowAccuracy.Aggregate.ExternalOSSSlicesEvaluated != 5 || report.WorkflowAccuracy.Aggregate.AbsenceConfirmedViolations != 0 {
		t.Fatalf("unexpected WorkflowAccuracy in independent report: %+v", report.WorkflowAccuracy)
	}
	if report.CodingTaskQuality == nil || report.CodingTaskQuality.TasksEvaluated != 2 || !report.CodingTaskQuality.NegativeControlCaught {
		t.Fatalf("unexpected CodingTaskQuality in independent report: %+v", report.CodingTaskQuality)
	}
}

func TestIndependentProject04CrossModuleGoEdgeAndImpact(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	proj04Dir := filepath.Join(repoRoot, "testdata", "benchmarks_independent", "04_go_multi_module_order_platform")
	sb, err := sandbox.New(proj04Dir, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	g, err := intel.SyncGraph(context.Background(), sb, nil, intel.SyncOptions{
		WorkspaceHash: "test-proj04-crossmod",
		WorkspacePath: proj04Dir,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph(project 04): %v", err)
	}

	if _, ok := g.Nodes["project:example.com/orderplatform"]; !ok {
		t.Fatalf("expected root Go module node project:example.com/orderplatform in project 04 graph")
	}
	if _, ok := g.Nodes["project:example.com/orderplatform-domain"]; !ok {
		t.Fatalf("expected second Go module node project:example.com/orderplatform-domain in project 04 graph")
	}

	foundCrossModEdge := false
	for _, e := range g.Edges {
		if e.Tombstoned || e.Kind == types.EdgeTombstoned {
			continue
		}
		if e.Kind == types.EdgeImports &&
			e.FromID == "module:cmd/orderd" &&
			e.ToID == "module:pkg/domain" &&
			e.Metadata["import_path"] == "example.com/orderplatform-domain" &&
			e.Metadata["internal"] == "true" &&
			e.Metadata["replaced_module"] == "example.com/orderplatform-domain" {
			foundCrossModEdge = true
			break
		}
	}
	if !foundCrossModEdge {
		t.Fatalf("expected resolved cross-module EdgeImports from module:cmd/orderd -> module:pkg/domain via local replace example.com/orderplatform-domain, edges=%+v", g.Edges)
	}

	// Impact probe originating in the second Go module (pkg/domain) must traverse the local replace edge
	// into the root Go module (cmd/orderd).
	imp, err := intel.AnalyzeImpact(sb, g, intel.ImpactOptions{
		TargetPaths:    []string{"pkg/domain/order.go"},
		ProposedChange: "Change Order domain struct across Go module boundary",
		MaxDepth:       4,
	})
	if err != nil {
		t.Fatalf("AnalyzeImpact(pkg/domain/order.go): %v", err)
	}
	if !matchesBlastModule(imp.RelatedModules.AffectedItems, "cmd/orderd") {
		t.Fatalf("expected cross-module impact from pkg/domain/order.go to include cmd/orderd, got affected=%v", imp.RelatedModules.AffectedItems)
	}
}

func TestIndependentScoreRecommendationAgainstOracle(t *testing.T) {
	wsDir := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(wsDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	mustWrite("pkg/service/handler.go", "package service\n\nfunc Handle() {}\n")
	mustWrite("pkg/money/money.go", "package money\n\ntype Amount struct{}\n")

	sb, err := sandbox.New(wsDir, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	controlSet := map[string]bool{"pkg/money/money.go": true}
	oracle := []RecommendationOracleRule{
		{
			ID:                  "ORC-DEFECT",
			File:                "pkg/service/handler.go",
			AllowedPerspectives: []string{string(types.PerspectiveReliability)},
			Keywords:            []string{"ignored error", "writefile"},
			Useful:              true,
			Acceptable:          true,
			Rationale:           "Actionable silent write error.",
		},
		{
			ID:                  "ORC-OPTIONAL-BENCH",
			File:                "pkg/service/handler.go",
			AllowedPerspectives: []string{string(types.PerspectivePerformance)},
			Keywords:            []string{"lacks benchmark coverage"},
			Useful:              true,
			Acceptable:          false,
			Rationale:           "Useful optional micro-benchmark observation, not accepted immediately.",
		},
		{
			ID:                  "ORC-NOISE",
			File:                "pkg/service/",
			AllowedPerspectives: []string{string(types.PerspectiveProductOpportunities)},
			Keywords:            []string{"expose internal capabilities"},
			Useful:              false,
			Acceptable:          false,
			Rationale:           "Internal helper should not be exposed directly.",
		},
	}

	// 1. Validly formatted, disk-cited, non-control irrelevant recommendation NOT in oracle -> useful=false, accepted=false.
	irrelevant := types.DiscoveryOpportunity{
		ID:                  "disc:code_quality:irrelevant",
		Title:               "Rename variable x for stylistic flair in pkg/service/handler.go",
		Perspective:         types.PerspectiveCodeQuality,
		Classification:      types.DiscoveryStronglySupportedOpportunity,
		EpistemicTier:       types.EpistemicStronglySupported,
		WhatIsMissing:       "Variable naming could be more verbose.",
		WhyItMatters:        "Stylistic preference.",
		RecommendedSolution: "Rename x to requestPayloadContext.",
		EvidenceRefs:        []string{"pkg/service/handler.go:3"},
	}
	if u, a := scoreRecommendationAgainstOracle(irrelevant, sb, wsDir, controlSet, oracle); u || a {
		t.Fatalf("expected irrelevant non-oracle rec to score useful=false, accepted=false; got useful=%t accepted=%t", u, a)
	}

	// 2. Matched rule with Useful=true, Acceptable=false -> useful=true, accepted=false.
	usefulOnly := types.DiscoveryOpportunity{
		ID:                  "disc:performance:no_bench:pkg/service",
		Title:               "High-density module pkg/service lacks benchmark coverage",
		Perspective:         types.PerspectivePerformance,
		Classification:      types.DiscoveryStronglySupportedOpportunity,
		EpistemicTier:       types.EpistemicConfirmed,
		WhatIsMissing:       "Module lacks Benchmark* tests.",
		WhyItMatters:        "Helps track latency regressions.",
		RecommendedSolution: "Add BenchmarkHandle with b.ReportAllocs().",
		EvidenceRefs:        []string{"pkg/service/handler.go"},
	}
	if u, a := scoreRecommendationAgainstOracle(usefulOnly, sb, wsDir, controlSet, oracle); !u || a {
		t.Fatalf("expected Useful=true, Acceptable=false rule to yield useful=true, accepted=false; got useful=%t accepted=%t", u, a)
	}

	// 3. Matched rule with Useful=true, Acceptable=true -> useful=true, accepted=true.
	acceptedOpp := types.DiscoveryOpportunity{
		ID:                  "disc:reliability:ignored_err",
		Title:               "Ignored error return from WriteFile",
		Perspective:         types.PerspectiveReliability,
		Classification:      types.DiscoveryConfirmedDefect,
		EpistemicTier:       types.EpistemicConfirmed,
		WhatIsMissing:       "Function discards WriteFile error.",
		WhyItMatters:        "Silent data loss.",
		RecommendedSolution: "Propagate WriteFile error to caller.",
		EvidenceRefs:        []string{"pkg/service/handler.go:3"},
	}
	if u, a := scoreRecommendationAgainstOracle(acceptedOpp, sb, wsDir, controlSet, oracle); !u || !a {
		t.Fatalf("expected Useful=true, Acceptable=true rule to yield useful=true, accepted=true; got useful=%t accepted=%t", u, a)
	}

	// 4. Missing concrete solution downgrades accepted to false even on an Acceptable=true rule.
	missingSolution := acceptedOpp
	missingSolution.RecommendedSolution = "   "
	if u, a := scoreRecommendationAgainstOracle(missingSolution, sb, wsDir, controlSet, oracle); !u || a {
		t.Fatalf("expected missing RecommendedSolution to yield useful=true, accepted=false; got useful=%t accepted=%t", u, a)
	}

	// 5. Explicit Useful=false oracle rule vetoes credit.
	noisyOpp := types.DiscoveryOpportunity{
		ID:                  "disc:product_opportunities:surface",
		Title:               "Expose internal capabilities in pkg/service via a public CLI/API surface",
		Perspective:         types.PerspectiveProductOpportunities,
		Classification:      types.DiscoveryInferredOpportunity,
		EpistemicTier:       types.EpistemicInferred,
		WhatIsMissing:       "No direct public CLI.",
		RecommendedSolution: "Add CLI command.",
		EvidenceRefs:        []string{"pkg/service/handler.go"},
	}
	if u, a := scoreRecommendationAgainstOracle(noisyOpp, sb, wsDir, controlSet, oracle); u || a {
		t.Fatalf("expected explicit Useful=false rule to yield useful=false, accepted=false; got useful=%t accepted=%t", u, a)
	}

	// 6. Control-only or out-of-bounds line citation gets zero credit.
	outOfBounds := acceptedOpp
	outOfBounds.EvidenceRefs = []string{"pkg/service/handler.go:999"}
	if u, a := scoreRecommendationAgainstOracle(outOfBounds, sb, wsDir, controlSet, oracle); u || a {
		t.Fatalf("expected out-of-bounds citation to yield useful=false, accepted=false; got useful=%t accepted=%t", u, a)
	}
	controlOnly := acceptedOpp
	controlOnly.EvidenceRefs = []string{"pkg/money/money.go:1"}
	if u, a := scoreRecommendationAgainstOracle(controlOnly, sb, wsDir, controlSet, oracle); u || a {
		t.Fatalf("expected control-only citation to yield useful=false, accepted=false; got useful=%t accepted=%t", u, a)
	}
}

func TestIndependentMatchesTargetPerspectiveAndBehaviorAlignment(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	rawManifest, err := os.ReadFile(filepath.Join(repoRoot, "testdata", "benchmarks_independent_oracles", "03_py_pipeline_worker.json"))
	if err != nil {
		t.Fatalf("read python manifest: %v", err)
	}
	var pyManifest IndependentProjectManifest
	if err := json.Unmarshal(rawManifest, &pyManifest); err != nil {
		t.Fatalf("parse python manifest: %v", err)
	}
	var archPY1 *IndependentTargetSpec
	for i := range pyManifest.Targets {
		if pyManifest.Targets[i].ID == "ARCH-PY-1" {
			archPY1 = &pyManifest.Targets[i]
			break
		}
	}
	if archPY1 == nil {
		t.Fatalf("ARCH-PY-1 not found in 03_py_pipeline_worker.json")
	}

	// 1. Functional completeness stub finding on pipeline/worker.py (even with "pipeline/worker.py"
	// in its title/refs and even mentioning "close"/"lifecycle") MUST receive ZERO credit for ARCH-PY-1.
	stubFinding := types.DiscoveryOpportunity{
		ID:                  "disc:functional_completeness:stub_impl:pipeline/worker.py:19",
		Title:               "Unimplemented stub placeholder at pipeline/worker.py:19",
		Perspective:         types.PerspectiveFunctionalCompleteness,
		Classification:      types.DiscoveryRequiredOmission,
		EpistemicTier:       types.EpistemicConfirmed,
		WhatIsMissing:       "Source file pipeline/worker.py raises NotImplementedError placeholder at pipeline/worker.py:19.",
		WhyItMatters:        "Stubbed functions fail at runtime.",
		RecommendedSolution: "Implement replay_dead_letters in pipeline/worker.py.",
		EvidenceRefs:        []string{"pipeline/worker.py:19"},
	}
	if matchesIndependentTarget(*archPY1, []types.DiscoveryOpportunity{stubFinding}, types.ProjectUnderstanding{}) {
		t.Fatalf("expected functional_completeness stub finding on pipeline/worker.py to receive ZERO credit for ARCH-PY-1")
	}

	// Even if a functional_completeness finding mentions lifecycle/close keywords, wrong perspective must still fail.
	stubWithLifecycleText := stubFinding
	stubWithLifecycleText.WhatIsMissing = "Worker connect lacks close/teardown lifecycle."
	if matchesIndependentTarget(*archPY1, []types.DiscoveryOpportunity{stubWithLifecycleText}, types.ProjectUnderstanding{}) {
		t.Fatalf("expected functional_completeness item to be rejected by architecture_insight perspective filter")
	}

	// 2. Genuine architecture finding citing pipeline/worker.py with teardown/close keywords matches ARCH-PY-1.
	genuineArch := types.DiscoveryOpportunity{
		ID:                  "disc:architecture:lifecycle:pipeline/worker.py",
		Title:               "Connection lifecycle asymmetry in PipelineWorker",
		Perspective:         types.PerspectiveArchitecture,
		Classification:      types.DiscoveryStronglySupportedOpportunity,
		EpistemicTier:       types.EpistemicStronglySupported,
		WhatIsMissing:       "PipelineWorker opens connections via connect() without a corresponding close() teardown hook.",
		RecommendedSolution: "Add a context-manager close() teardown lifecycle method.",
		EvidenceRefs:        []string{"pipeline/worker.py:11"},
	}
	if !matchesIndependentTarget(*archPY1, []types.DiscoveryOpportunity{genuineArch}, types.ProjectUnderstanding{}) {
		t.Fatalf("expected genuine architecture lifecycle finding on pipeline/worker.py to match ARCH-PY-1")
	}

	// 3. Same architecture text citing the wrong file must NOT match ARCH-PY-1.
	wrongFileArch := genuineArch
	wrongFileArch.EvidenceRefs = []string{"pipeline/ingestor.py:1"}
	if matchesIndependentTarget(*archPY1, []types.DiscoveryOpportunity{wrongFileArch}, types.ProjectUnderstanding{}) {
		t.Fatalf("expected architecture finding citing wrong file to NOT match ARCH-PY-1")
	}

	// 4. requirement_omission via understanding.KnownGaps requires BOTH file evidence AND statement keyword.
	reqTgt := IndependentTargetSpec{
		ID:       "REQ-TEST",
		Kind:     "requirement_omission",
		File:     "pkg/domain/invoice.go",
		Keywords: []string{"proration"},
	}
	wrongFileGap := types.ProjectUnderstanding{
		KnownGaps: []types.UnderstandingClaim{
			{
				Statement:    "Missing proration rule in domain invoice calculation.",
				EvidenceRefs: []string{"pkg/other/file.go"},
			},
		},
	}
	if matchesIndependentTarget(reqTgt, nil, wrongFileGap) {
		t.Fatalf("expected KnownGaps match to require matching target file evidence")
	}
	rightFileGap := types.ProjectUnderstanding{
		KnownGaps: []types.UnderstandingClaim{
			{
				Statement:    "Missing proration rule in domain invoice calculation.",
				EvidenceRefs: []string{"pkg/domain/invoice.go:41"},
			},
		},
	}
	if !matchesIndependentTarget(reqTgt, nil, rightFileGap) {
		t.Fatalf("expected KnownGaps with matching file and behavior keyword to match requirement_omission target")
	}
}

func TestIndependentPropagatesLiveGoError(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	indDir := filepath.Join(repoRoot, "testdata", "benchmarks_independent")

	// 1. A directory that is NOT a Go module (no go.mod) is cleanly skipped (10 fixture projects:
	// 5 curated synthetic + 5 pinned external MIT/BSD OSS slices, no error, and neither internal Go slice).
	emptyLive := t.TempDir()
	fastIndOpts := IndependentBenchmarkOptions{SkipWorkflowAccuracy: true, SkipCodingTaskQuality: true}
	report, err := RunIndependentIntelligenceBenchmarkWithOptions(context.Background(), indDir, emptyLive, fastIndOpts)
	if err != nil {
		t.Fatalf("expected non-Go liveRepoDir to skip cleanly, got err=%v", err)
	}
	wantFixtureIDs := []string{
		"01_go_invoice_service",
		"02_ts_taskflow_api",
		"03_py_pipeline_worker",
		"04_go_multi_module_order_platform",
		"05_polyglot_workspace_analytics",
		"08_ext_go_chi",
		"09_ext_ts_hono",
		"10_ext_py_starlette",
		"11_ext_go_asynq",
		"12_ext_py_httpx",
	}
	if len(report.Projects) != len(wantFixtureIDs) {
		t.Fatalf("expected %d fixture projects (5 synthetic + 5 pinned external OSS slices) when liveRepoDir is not a Go repo, got %d", len(wantFixtureIDs), len(report.Projects))
	}
	gotIDs := make(map[string]bool, len(report.Projects))
	for _, p := range report.Projects {
		gotIDs[p.ProjectID] = true
	}
	for _, wantID := range wantFixtureIDs {
		if !gotIDs[wantID] {
			t.Fatalf("expected fixture project %q when liveRepoDir is not a Go repo, got %v", wantID, gotIDs)
		}
	}
	for _, liveID := range []string{
		"06_live_crossverify_core_packages",
		"07_live_crossverify_intel_collab_packages",
	} {
		if gotIDs[liveID] {
			t.Fatalf("expected internal Go live slice %q to be absent when liveRepoDir is not a Go repo, got %v", liveID, gotIDs)
		}
	}

	// 2. A live Go repo dir where a required package path is corrupted (regular file instead of directory)
	// MUST return an error instead of silently dropping the 4th project.
	brokenLive := t.TempDir()
	if err := os.WriteFile(filepath.Join(brokenLive, "go.mod"), []byte("module crossverify\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(brokenLive, "internal", "config"), 0o755); err != nil {
		t.Fatalf("mkdir internal/config: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(brokenLive, "internal", "transport"), 0o755); err != nil {
		t.Fatalf("mkdir internal/transport: %v", err)
	}
	if err := os.WriteFile(filepath.Join(brokenLive, "internal", "pathutil"), []byte("not-a-dir"), 0o600); err != nil {
		t.Fatalf("write corrupt pathutil file: %v", err)
	}

	if _, err := RunIndependentIntelligenceBenchmarkWithOptions(context.Background(), indDir, brokenLive, fastIndOpts); err == nil {
		t.Fatalf("expected error when live production codebase evaluation fails, got nil")
	} else if !strings.Contains(err.Error(), "live production codebase") {
		t.Fatalf("expected live production codebase error context, got %v", err)
	}
}

func TestPhase5SurfacesMalformedIndependentManifestError(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	srcBench := filepath.Join(repoRoot, "testdata", "benchmarks")
	tmpRoot := t.TempDir()
	dstBench := filepath.Join(tmpRoot, "benchmarks")
	if err := copyDirRecursive(srcBench, dstBench); err != nil {
		t.Fatalf("copy benchmarks dir: %v", err)
	}

	brokenProj := filepath.Join(tmpRoot, "benchmarks_independent", "01_malformed_project")
	if err := os.MkdirAll(brokenProj, 0o755); err != nil {
		t.Fatalf("mkdir malformed independent project: %v", err)
	}
	oracleDir := filepath.Join(tmpRoot, "benchmarks_independent_oracles")
	if err := os.MkdirAll(oracleDir, 0o755); err != nil {
		t.Fatalf("mkdir malformed oracle dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(oracleDir, "01_malformed_project.json"), []byte("{not valid json"), 0o600); err != nil {
		t.Fatalf("write malformed oracle manifest: %v", err)
	}

	report, err := RunPhase5EngineeringQualityBenchmark(context.Background(), dstBench)
	if err == nil {
		t.Fatalf("expected RunPhase5EngineeringQualityBenchmark to fail on malformed independent manifest, got nil error (report.Independent=%+v)", report.Independent)
	}
	if !strings.Contains(err.Error(), "independent") || !strings.Contains(err.Error(), "parse oracle manifest") {
		t.Fatalf("expected malformed independent oracle manifest error details, got: %v", err)
	}
}

func TestIndependentRejectsLeakedProjectNamedOracleInFixture(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	srcFixture := filepath.Join(repoRoot, "testdata", "benchmarks_independent", "03_py_pipeline_worker")
	srcOracle := filepath.Join(repoRoot, "testdata", "benchmarks_independent_oracles", "03_py_pipeline_worker.json")
	oracleBytes, err := os.ReadFile(srcOracle)
	if err != nil {
		t.Fatalf("read source oracle: %v", err)
	}

	setupFixture := func(t *testing.T, writeSiblingOracle bool) (indDir, projDir string) {
		t.Helper()
		tmpRoot := t.TempDir()
		indDir = filepath.Join(tmpRoot, "benchmarks_independent")
		projDir = filepath.Join(indDir, "03_py_pipeline_worker")
		if err := copyDirRecursive(srcFixture, projDir); err != nil {
			t.Fatalf("copy fixture: %v", err)
		}
		if writeSiblingOracle {
			oracleDir := filepath.Join(tmpRoot, "benchmarks_independent_oracles")
			if err := os.MkdirAll(oracleDir, 0o755); err != nil {
				t.Fatalf("mkdir oracleDir: %v", err)
			}
			if err := os.WriteFile(filepath.Join(oracleDir, "03_py_pipeline_worker.json"), oracleBytes, 0o600); err != nil {
				t.Fatalf("write sibling oracle: %v", err)
			}
		}
		return indDir, projDir
	}

	t.Run("rejects_project_named_oracle_at_fixture_root", func(t *testing.T) {
		indDir, projDir := setupFixture(t, true)
		if err := os.WriteFile(filepath.Join(projDir, "03_py_pipeline_worker.json"), oracleBytes, 0o600); err != nil {
			t.Fatalf("write leaked project oracle: %v", err)
		}
		if _, err := RunIndependentIntelligenceBenchmark(context.Background(), indDir, ""); err == nil {
			t.Fatalf("expected oracle-leakage error when <project>.json resides inside fixture dir, got nil")
		} else if !strings.Contains(strings.ToLower(err.Error()), "oracle leakage") {
			t.Fatalf("expected oracle leakage error, got: %v", err)
		}
	})

	t.Run("rejects_project_named_oracle_in_nested_subdir_case_insensitive", func(t *testing.T) {
		indDir, projDir := setupFixture(t, true)
		if err := os.WriteFile(filepath.Join(projDir, "pipeline", "03_PY_PIPELINE_WORKER.JSON"), oracleBytes, 0o600); err != nil {
			t.Fatalf("write nested leaked oracle: %v", err)
		}
		if _, err := RunIndependentIntelligenceBenchmark(context.Background(), indDir, ""); err == nil {
			t.Fatalf("expected oracle-leakage error when nested <project>.json resides inside fixture dir, got nil")
		} else if !strings.Contains(strings.ToLower(err.Error()), "oracle leakage") {
			t.Fatalf("expected oracle leakage error, got: %v", err)
		}
	})

	t.Run("rejects_in_fixture_benchmark_manifest_with_no_fallback", func(t *testing.T) {
		indDir, projDir := setupFixture(t, false)
		if err := os.WriteFile(filepath.Join(projDir, "benchmark_manifest.json"), oracleBytes, 0o600); err != nil {
			t.Fatalf("write leaked benchmark_manifest.json: %v", err)
		}
		if _, err := RunIndependentIntelligenceBenchmark(context.Background(), indDir, ""); err == nil {
			t.Fatalf("expected oracle-leakage error when benchmark_manifest.json resides inside fixture dir, got nil")
		} else if !strings.Contains(strings.ToLower(err.Error()), "oracle leakage") {
			t.Fatalf("expected oracle leakage error, got: %v", err)
		}
	})

	t.Run("fails_closed_when_sibling_oracle_missing", func(t *testing.T) {
		indDir, _ := setupFixture(t, false)
		if _, err := RunIndependentIntelligenceBenchmark(context.Background(), indDir, ""); err == nil {
			t.Fatalf("expected error when sibling oracle file is missing, got nil")
		} else if !strings.Contains(err.Error(), "read oracle manifest") {
			t.Fatalf("expected read oracle manifest error, got: %v", err)
		}
	})

	t.Run("rejects_renamed_sibling_oracle_copy", func(t *testing.T) {
		indDir, projDir := setupFixture(t, true)
		siblingSrc := filepath.Join(repoRoot, "testdata", "benchmarks_independent_oracles", "01_go_invoice_service.json")
		siblingBytes, err := os.ReadFile(siblingSrc)
		if err != nil {
			t.Fatalf("read sibling oracle %s: %v", siblingSrc, err)
		}
		siblingDst := filepath.Join(filepath.Dir(indDir), "benchmarks_independent_oracles", "01_go_invoice_service.json")
		if err := os.WriteFile(siblingDst, siblingBytes, 0o600); err != nil {
			t.Fatalf("write sibling oracle %s: %v", siblingDst, err)
		}

		leakedPath := filepath.Join(projDir, "notes", "custom_labels.json")
		if err := os.MkdirAll(filepath.Dir(leakedPath), 0o755); err != nil {
			t.Fatalf("mkdir notes: %v", err)
		}
		if err := os.WriteFile(leakedPath, siblingBytes, 0o600); err != nil {
			t.Fatalf("write renamed sibling oracle copy: %v", err)
		}

		isolatedTmp := t.TempDir()
		t.Setenv("TMP", isolatedTmp)
		t.Setenv("TEMP", isolatedTmp)
		if _, err := RunIndependentIntelligenceBenchmark(context.Background(), indDir, ""); err == nil {
			t.Fatalf("expected oracle-leakage error for renamed sibling oracle copy %s, got nil", leakedPath)
		} else if !strings.Contains(strings.ToLower(err.Error()), "oracle leakage") || !strings.Contains(err.Error(), "custom_labels.json") {
			t.Fatalf("expected oracle leakage error naming custom_labels.json, got: %v", err)
		}
		if copied, gerr := filepath.Glob(filepath.Join(isolatedTmp, "cv-ind-bench-*")); gerr != nil || len(copied) > 0 {
			t.Fatalf("expected leaked fixture to never be copied into analyzer temp workspace, got matches=%v err=%v", copied, gerr)
		}
	})

	t.Run("rejects_reformatted_pretty_printed_oracle_copy", func(t *testing.T) {
		indDir, projDir := setupFixture(t, true)
		var rawObj any
		if err := json.Unmarshal(oracleBytes, &rawObj); err != nil {
			t.Fatalf("unmarshal oracle: %v", err)
		}
		reformatted, err := json.MarshalIndent(rawObj, "", "    ")
		if err != nil {
			t.Fatalf("marshal pretty oracle: %v", err)
		}
		reformatted = append(reformatted, '\n')

		leakedPath := filepath.Join(projDir, "misc", "truth.json")
		if err := os.MkdirAll(filepath.Dir(leakedPath), 0o755); err != nil {
			t.Fatalf("mkdir misc: %v", err)
		}
		if err := os.WriteFile(leakedPath, reformatted, 0o600); err != nil {
			t.Fatalf("write reformatted oracle copy: %v", err)
		}

		isolatedTmp := t.TempDir()
		t.Setenv("TMP", isolatedTmp)
		t.Setenv("TEMP", isolatedTmp)
		if _, err := RunIndependentIntelligenceBenchmark(context.Background(), indDir, ""); err == nil {
			t.Fatalf("expected oracle-leakage error for reformatted oracle copy %s, got nil", leakedPath)
		} else if !strings.Contains(strings.ToLower(err.Error()), "oracle leakage") || !strings.Contains(err.Error(), "truth.json") {
			t.Fatalf("expected oracle leakage error naming truth.json, got: %v", err)
		}
		if copied, gerr := filepath.Glob(filepath.Join(isolatedTmp, "cv-ind-bench-*")); gerr != nil || len(copied) > 0 {
			t.Fatalf("expected leaked fixture to never be copied into analyzer temp workspace, got matches=%v err=%v", copied, gerr)
		}
	})

	t.Run("rejects_edited_renamed_oracle_manifest_schema", func(t *testing.T) {
		indDir, projDir := setupFixture(t, true)
		var edited IndependentProjectManifest
		if err := json.Unmarshal(oracleBytes, &edited); err != nil {
			t.Fatalf("unmarshal oracle manifest: %v", err)
		}
		edited.ProjectID = "custom_alias"
		edited.Description = "slightly edited copy to evade exact and canonical JSON hashes"
		editedBytes, err := json.MarshalIndent(edited, "", "  ")
		if err != nil {
			t.Fatalf("marshal edited oracle: %v", err)
		}

		leakedPath := filepath.Join(projDir, "docs", "ground_truth.json")
		if err := os.MkdirAll(filepath.Dir(leakedPath), 0o755); err != nil {
			t.Fatalf("mkdir docs: %v", err)
		}
		if err := os.WriteFile(leakedPath, editedBytes, 0o600); err != nil {
			t.Fatalf("write edited oracle copy: %v", err)
		}

		isolatedTmp := t.TempDir()
		t.Setenv("TMP", isolatedTmp)
		t.Setenv("TEMP", isolatedTmp)
		if _, err := RunIndependentIntelligenceBenchmark(context.Background(), indDir, ""); err == nil {
			t.Fatalf("expected oracle-leakage error for edited oracle schema copy %s, got nil", leakedPath)
		} else if !strings.Contains(strings.ToLower(err.Error()), "oracle leakage") || !strings.Contains(err.Error(), "ground_truth.json") {
			t.Fatalf("expected oracle leakage error naming ground_truth.json, got: %v", err)
		}
		if copied, gerr := filepath.Glob(filepath.Join(isolatedTmp, "cv-ind-bench-*")); gerr != nil || len(copied) > 0 {
			t.Fatalf("expected leaked fixture to never be copied into analyzer temp workspace, got matches=%v err=%v", copied, gerr)
		}
	})

	t.Run("rejects_edited_oracle_manifest_with_markdown_extension", func(t *testing.T) {
		indDir, projDir := setupFixture(t, true)
		var edited IndependentProjectManifest
		if err := json.Unmarshal(oracleBytes, &edited); err != nil {
			t.Fatalf("unmarshal oracle manifest: %v", err)
		}
		edited.ProjectID = "markdown_alias"
		edited.Description = "edited oracle manifest saved under a Markdown extension"
		editedBytes, err := json.MarshalIndent(edited, "", "  ")
		if err != nil {
			t.Fatalf("marshal edited oracle: %v", err)
		}

		leakedPath := filepath.Join(projDir, "docs", "notes.md")
		if err := os.MkdirAll(filepath.Dir(leakedPath), 0o755); err != nil {
			t.Fatalf("mkdir docs: %v", err)
		}
		if err := os.WriteFile(leakedPath, editedBytes, 0o600); err != nil {
			t.Fatalf("write edited markdown oracle copy: %v", err)
		}

		isolatedTmp := t.TempDir()
		t.Setenv("TMP", isolatedTmp)
		t.Setenv("TEMP", isolatedTmp)
		if _, err := RunIndependentIntelligenceBenchmark(context.Background(), indDir, ""); err == nil {
			t.Fatalf("expected oracle-leakage error for edited oracle schema saved as %s, got nil", leakedPath)
		} else if !strings.Contains(strings.ToLower(err.Error()), "oracle leakage") || !strings.Contains(err.Error(), "notes.md") {
			t.Fatalf("expected oracle leakage error naming notes.md, got: %v", err)
		}
		if copied, gerr := filepath.Glob(filepath.Join(isolatedTmp, "cv-ind-bench-*")); gerr != nil || len(copied) > 0 {
			t.Fatalf("expected leaked fixture to never be copied into analyzer temp workspace, got matches=%v err=%v", copied, gerr)
		}
	})
}

func TestIndependentLiveSliceSiblingOracleAndLeakage(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	srcFixture := filepath.Join(repoRoot, "testdata", "benchmarks_independent", "01_go_invoice_service")
	srcOracle01 := filepath.Join(repoRoot, "testdata", "benchmarks_independent_oracles", "01_go_invoice_service.json")
	srcOracle06 := filepath.Join(repoRoot, "testdata", "benchmarks_independent_oracles", "06_live_crossverify_core_packages.json")
	oracle01Bytes, err := os.ReadFile(srcOracle01)
	if err != nil {
		t.Fatalf("read oracle 01: %v", err)
	}
	oracle06Bytes, err := os.ReadFile(srcOracle06)
	if err != nil {
		t.Fatalf("read oracle 06: %v", err)
	}

	setupTempSuite := func(t *testing.T) (indDir, oracleDir string) {
		t.Helper()
		tmpRoot := t.TempDir()
		indDir = filepath.Join(tmpRoot, "benchmarks_independent")
		oracleDir = filepath.Join(tmpRoot, "benchmarks_independent_oracles")
		if err := copyDirRecursive(srcFixture, filepath.Join(indDir, "01_go_invoice_service")); err != nil {
			t.Fatalf("copy fixture 01: %v", err)
		}
		if err := os.MkdirAll(oracleDir, 0o755); err != nil {
			t.Fatalf("mkdir oracleDir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(oracleDir, "01_go_invoice_service.json"), oracle01Bytes, 0o600); err != nil {
			t.Fatalf("write oracle 01: %v", err)
		}
		return indDir, oracleDir
	}

	t.Run("missing_sibling_manifest_fails_closed_when_live_packages_exist", func(t *testing.T) {
		indDir, _ := setupTempSuite(t)
		if _, err := RunIndependentIntelligenceBenchmark(context.Background(), indDir, repoRoot); err == nil {
			t.Fatalf("expected missing sibling manifest for live slice 06 to fail closed, got nil")
		} else if !strings.Contains(err.Error(), "missing sibling oracle manifest") || !strings.Contains(err.Error(), "06_live_crossverify_core_packages") {
			t.Fatalf("expected missing sibling oracle manifest error for 06_live_crossverify_core_packages, got: %v", err)
		}
	})

	t.Run("malformed_sibling_manifest_fails_closed", func(t *testing.T) {
		indDir, oracleDir := setupTempSuite(t)
		if err := os.WriteFile(filepath.Join(oracleDir, "06_live_crossverify_core_packages.json"), []byte("{invalid json"), 0o600); err != nil {
			t.Fatalf("write malformed oracle 06: %v", err)
		}
		if _, err := RunIndependentIntelligenceBenchmark(context.Background(), indDir, repoRoot); err == nil {
			t.Fatalf("expected malformed sibling manifest for live slice 06 to fail closed, got nil")
		} else if !strings.Contains(err.Error(), "parse oracle manifest") {
			t.Fatalf("expected parse oracle manifest error, got: %v", err)
		}
	})

	t.Run("rejects_oracle_leakage_in_materialized_live_slice_before_analysis", func(t *testing.T) {
		oracleDir := filepath.Join(repoRoot, "testdata", "benchmarks_independent_oracles")
		manifest06, err := loadIndependentManifest("06_live_crossverify_core_packages", oracleDir)
		if err != nil {
			t.Fatalf("loadIndependentManifest(06): %v", err)
		}

		// Case 1: Leaked sibling JSON inside materialized slice temp dir.
		tmpSlice1, err := materializeLiveGoSlice(repoRoot, filepath.Join(repoRoot, "go.mod"), manifest06.LivePackages)
		if err != nil {
			t.Fatalf("materializeLiveGoSlice: %v", err)
		}
		defer os.RemoveAll(tmpSlice1)
		if err := os.WriteFile(filepath.Join(tmpSlice1, "internal", "pathutil", "06_live_crossverify_core_packages.json"), oracle06Bytes, 0o600); err != nil {
			t.Fatalf("write leaked live oracle: %v", err)
		}
		if _, err := evaluateMaterializedLiveGoSlice(context.Background(), tmpSlice1, oracleDir, manifest06); err == nil {
			t.Fatalf("expected oracle leakage error in materialized live slice, got nil")
		} else if !strings.Contains(strings.ToLower(err.Error()), "oracle leakage") {
			t.Fatalf("expected oracle leakage error, got: %v", err)
		}

		// Case 2: Edited oracle schema saved with Markdown extension inside materialized slice temp dir.
		tmpSlice2, err := materializeLiveGoSlice(repoRoot, filepath.Join(repoRoot, "go.mod"), manifest06.LivePackages)
		if err != nil {
			t.Fatalf("materializeLiveGoSlice(2): %v", err)
		}
		defer os.RemoveAll(tmpSlice2)
		edited := manifest06
		edited.Description = "edited live oracle copy disguised as markdown"
		editedBytes, err := json.MarshalIndent(edited, "", "  ")
		if err != nil {
			t.Fatalf("marshal edited live oracle: %v", err)
		}
		if err := os.WriteFile(filepath.Join(tmpSlice2, "docs_leak.md"), editedBytes, 0o600); err != nil {
			t.Fatalf("write disguised live oracle: %v", err)
		}
		if _, err := evaluateMaterializedLiveGoSlice(context.Background(), tmpSlice2, oracleDir, manifest06); err == nil {
			t.Fatalf("expected oracle leakage error for disguised markdown oracle in materialized live slice, got nil")
		} else if !strings.Contains(strings.ToLower(err.Error()), "oracle leakage") || !strings.Contains(err.Error(), "docs_leak.md") {
			t.Fatalf("expected oracle leakage error naming docs_leak.md, got: %v", err)
		}

		// Case 3: End-to-end RunIndependentIntelligenceBenchmark rejects leaked oracle file copied from a live package dir.
		indDir, tmpOracleDir := setupTempSuite(t)
		if err := os.WriteFile(filepath.Join(tmpOracleDir, "06_live_crossverify_core_packages.json"), oracle06Bytes, 0o600); err != nil {
			t.Fatalf("write oracle 06: %v", err)
		}
		fakeLiveRepo := t.TempDir()
		if err := os.WriteFile(filepath.Join(fakeLiveRepo, "go.mod"), []byte("module crossverify\n\ngo 1.24\n"), 0o600); err != nil {
			t.Fatalf("write fake go.mod: %v", err)
		}
		for _, pkg := range manifest06.LivePackages {
			pkgDir := filepath.Join(fakeLiveRepo, filepath.FromSlash(pkg))
			if err := os.MkdirAll(pkgDir, 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", pkg, err)
			}
			if err := os.WriteFile(filepath.Join(pkgDir, "stub.go"), []byte("package "+filepath.Base(pkg)+"\n"), 0o600); err != nil {
				t.Fatalf("write stub.go: %v", err)
			}
		}
		if err := os.WriteFile(filepath.Join(fakeLiveRepo, "internal", "pathutil", "leaked_oracle.go"), editedBytes, 0o600); err != nil {
			t.Fatalf("write leaked_oracle.go: %v", err)
		}
		if _, err := RunIndependentIntelligenceBenchmark(context.Background(), indDir, fakeLiveRepo); err == nil {
			t.Fatalf("expected RunIndependentIntelligenceBenchmark to reject leaked oracle inside live slice, got nil")
		} else if !strings.Contains(strings.ToLower(err.Error()), "oracle leakage") || !strings.Contains(err.Error(), "leaked_oracle.go") {
			t.Fatalf("expected oracle leakage error naming leaked_oracle.go, got: %v", err)
		}
	})
}

func TestIndependentSharedControlFileScoringRule(t *testing.T) {
	controlSet := buildControlSet([]string{"pkg/clean/a.go", "pkg/clean/b.go"})
	opps := []types.DiscoveryOpportunity{
		{
			ID:             "opt-perf",
			Perspective:    types.PerspectivePerformance,
			Classification: types.DiscoveryStronglySupportedOpportunity,
			EvidenceRefs:   []string{"pkg/clean/a.go:1"},
		},
		{
			ID:             "speculative",
			Perspective:    types.PerspectiveCodeQuality,
			Classification: types.DiscoverySpeculativeFutureIdea,
			EvidenceRefs:   []string{"pkg/clean/a.go:1"},
		},
		{
			ID:             "code-quality-alert",
			Perspective:    types.PerspectiveCodeQuality,
			Classification: types.DiscoveryStronglySupportedOpportunity,
			EvidenceRefs:   []string{"pkg/clean/b.go:12"},
		},
	}
	got := scoreFlaggedControlFiles(opps, controlSet)
	if len(got) != 1 || got[0] != "pkg/clean/b.go" {
		t.Fatalf("scoreFlaggedControlFiles() = %v, want [pkg/clean/b.go]", got)
	}
}

func TestIndependentArchitectureInsightPrecisionAndSymmetry(t *testing.T) {
	wsDir := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(wsDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	mustWrite("pkg/domain/order.go", "package domain\n\ntype Order struct{}\n")
	mustWrite("pkg/api/handler.go", "package api\n\nfunc Serve() {}\n")

	sb, err := sandbox.New(wsDir, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	controlSet := map[string]bool{}
	targets := []IndependentTargetSpec{
		{
			ID:                  "ARCH-1",
			Kind:                "architecture_insight",
			File:                "pkg/domain/order.go",
			AllowedPerspectives: []string{string(types.PerspectiveArchitecture), string(types.PerspectivePerformance)},
			Keywords:            []string{"boundary violation", "hotspot"},
		},
	}
	oracle := []RecommendationOracleRule{
		{
			ID:                  "ORC-ARCH-1",
			File:                "pkg/domain/order.go",
			AllowedPerspectives: []string{string(types.PerspectiveArchitecture)},
			Keywords:            []string{"boundary violation"},
			Useful:              true,
			Acceptable:          true,
		},
	}

	validArch := types.DiscoveryOpportunity{
		ID:                  "disc:architecture:layer_leak:pkg/domain->pkg/api",
		Title:               "Architectural boundary violation: pkg/domain imports pkg/api",
		Perspective:         types.PerspectiveArchitecture,
		Classification:      types.DiscoveryStronglySupportedOpportunity,
		EpistemicTier:       types.EpistemicStronglySupported,
		WhatIsMissing:       "Domain depends on outer api package.",
		RecommendedSolution: "Invert dependency via interface.",
		EvidenceRefs:        []string{"pkg/domain/order.go:1"},
	}
	unmatchedArch := types.DiscoveryOpportunity{
		ID:                  "disc:maintainability:spurious:pkg/api",
		Title:               "Spurious architecture claim in pkg/api",
		Perspective:         types.PerspectiveMaintainability,
		Classification:      types.DiscoveryInferredOpportunity,
		EpistemicTier:       types.EpistemicInferred,
		WhatIsMissing:       "Unmatched structural observation.",
		RecommendedSolution: "Refactor handler.",
		EvidenceRefs:        []string{"pkg/api/handler.go:1"},
	}
	perfOpp := types.DiscoveryOpportunity{
		ID:                  "disc:performance:no_bench:pkg/domain",
		Title:               "High-density hotspot module pkg/domain lacks benchmarks",
		Perspective:         types.PerspectivePerformance,
		Classification:      types.DiscoveryStronglySupportedOpportunity,
		EpistemicTier:       types.EpistemicConfirmed,
		WhatIsMissing:       "Zero Benchmark* tests.",
		RecommendedSolution: "Add benchmarks.",
		EvidenceRefs:        []string{"pkg/domain/order.go:1"},
	}

	// (a) An unmatched architecture emission increases ArchitectureInsightsEmitted and lowers precision.
	emitted1, valid1 := scoreArchitectureInsightPrecision([]types.DiscoveryOpportunity{validArch}, sb, wsDir, controlSet, targets, oracle)
	if emitted1 != 1 || valid1 != 1 || safePrecisionRatio(valid1, emitted1) != 1.0 {
		t.Fatalf("expected 1/1 (1.0) for single valid arch insight, got %d/%d (%.3f)", valid1, emitted1, safePrecisionRatio(valid1, emitted1))
	}
	emitted2, valid2 := scoreArchitectureInsightPrecision([]types.DiscoveryOpportunity{validArch, unmatchedArch}, sb, wsDir, controlSet, targets, oracle)
	prec2 := safePrecisionRatio(valid2, emitted2)
	if emitted2 != 2 || valid2 != 1 || math.Abs(prec2-0.5) > 1e-9 {
		t.Fatalf("expected unmatched arch emission to raise emitted to 2 and drop precision to 0.5, got %d/%d (%.3f)", valid2, emitted2, prec2)
	}

	// (b) Zero scored architecture emissions MUST yield ArchitectureInsightPrecision == 0.0 (never 1.0).
	emitted0, valid0 := scoreArchitectureInsightPrecision([]types.DiscoveryOpportunity{perfOpp}, sb, wsDir, controlSet, targets, oracle)
	prec0 := safePrecisionRatio(valid0, emitted0)
	if emitted0 != 0 || valid0 != 0 || prec0 != 0.0 {
		t.Fatalf("expected zero architecture emissions to yield 0/0 and precision 0.0, got %d/%d (%.3f)", valid0, emitted0, prec0)
	}
	emptyReport := &IndependentIntelligenceReport{
		Projects: []IndependentProjectResult{
			{
				ProjectID:                    "empty_arch_project",
				ArchitectureInsightsEmitted:  0,
				ArchitectureInsightsValid:    0,
				ArchitectureInsightPrecision: safePrecisionRatio(0, 0),
			},
		},
	}
	aggregateIndependentReport(emptyReport)
	if emptyReport.ArchitectureInsightPrecision != 0.0 {
		t.Fatalf("expected aggregate ArchitectureInsightPrecision == 0.0 when zero insights emitted, got %.3f", emptyReport.ArchitectureInsightPrecision)
	}
	if emptyReport.ArchitectureInsightPrecision >= 0.70 {
		t.Fatalf("zero emitted architecture insights must never pass a positive precision floor")
	}

	// (c) Symmetrical perspective enforcement: a Performance opportunity excluded from
	// ArchitectureInsightPrecision MUST NOT grant recall credit for an architecture_insight target,
	// even if AllowedPerspectives lists "performance".
	if matchesIndependentTarget(targets[0], []types.DiscoveryOpportunity{perfOpp}, types.ProjectUnderstanding{}) {
		t.Fatalf("expected performance-perspective opportunity excluded from precision to NOT grant architecture_insight recall credit")
	}
	if !matchesIndependentTarget(targets[0], []types.DiscoveryOpportunity{validArch}, types.ProjectUnderstanding{}) {
		t.Fatalf("expected architecture-lens opportunity to match architecture_insight target")
	}
}

func TestIndependentLiveSliceAndRegressionPathContainment(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	srcFixture := filepath.Join(repoRoot, "testdata", "benchmarks_independent", "01_go_invoice_service")
	srcOracle01 := filepath.Join(repoRoot, "testdata", "benchmarks_independent_oracles", "01_go_invoice_service.json")
	oracle01Bytes, err := os.ReadFile(srcOracle01)
	if err != nil {
		t.Fatalf("read oracle 01: %v", err)
	}

	writeFile := func(t *testing.T, p, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", p, err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	setupMinimalSuite := func(t *testing.T, manifest06 IndependentProjectManifest) (indDir, oracleDir string) {
		t.Helper()
		suiteRoot := t.TempDir()
		indDir = filepath.Join(suiteRoot, "benchmarks_independent")
		oracleDir = filepath.Join(suiteRoot, "benchmarks_independent_oracles")
		if err := copyDirRecursive(srcFixture, filepath.Join(indDir, "01_go_invoice_service")); err != nil {
			t.Fatalf("copy fixture 01: %v", err)
		}
		if err := os.MkdirAll(oracleDir, 0o755); err != nil {
			t.Fatalf("mkdir oracleDir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(oracleDir, "01_go_invoice_service.json"), oracle01Bytes, 0o600); err != nil {
			t.Fatalf("write oracle 01: %v", err)
		}
		raw06, err := json.MarshalIndent(manifest06, "", "  ")
		if err != nil {
			t.Fatalf("marshal manifest 06: %v", err)
		}
		if err := os.WriteFile(filepath.Join(oracleDir, "06_live_crossverify_core_packages.json"), raw06, 0o600); err != nil {
			t.Fatalf("write oracle 06: %v", err)
		}
		return indDir, oracleDir
	}

	t.Run("rejects_out_of_root_live_packages_before_copy_or_write", func(t *testing.T) {
		parentDir := t.TempDir()
		outsidePkgDir := filepath.Join(parentDir, "outside_pkg")
		writeFile(t, filepath.Join(outsidePkgDir, "secret.go"), "package outside\n\nconst Secret = \"DO_NOT_COPY\"\n")

		liveRepoDir := filepath.Join(parentDir, "repo")
		goModPath := filepath.Join(liveRepoDir, "go.mod")
		writeFile(t, goModPath, "module example.com/live\n\ngo 1.24\n")
		writeFile(t, filepath.Join(liveRepoDir, "internal", "pathutil", "pathutil.go"), "package pathutil\n\nfunc Clean(p string) string { return p }\n")

		cases := []struct {
			name string
			pkgs []string
		}{
			{name: "parent_traversal", pkgs: []string{"../outside_pkg"}},
			{name: "nested_traversal", pkgs: []string{"internal/../../outside_pkg"}},
			{name: "absolute_path", pkgs: []string{outsidePkgDir}},
			{name: "workspace_root_dot", pkgs: []string{"."}},
			{name: "empty_entry", pkgs: []string{""}},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				isolatedTmp := t.TempDir()
				t.Setenv("TMP", isolatedTmp)
				t.Setenv("TEMP", isolatedTmp)
				t.Setenv("TMPDIR", isolatedTmp)

				manifest := IndependentProjectManifest{
					ProjectID:            "06_live_crossverify_core_packages",
					Language:             "go",
					SourceKind:           "live_go_slice",
					LivePackages:         tc.pkgs,
					ControlFiles:         []string{"internal/pathutil/pathutil.go"},
					ImpactTargetFiles:    []string{"internal/pathutil/pathutil.go"},
					RegressionTargetFile: "internal/pathutil/pathutil.go",
				}
				indDir, _ := setupMinimalSuite(t, manifest)

				if _, err := RunIndependentIntelligenceBenchmark(context.Background(), indDir, liveRepoDir); err == nil {
					t.Fatalf("expected out-of-root live_packages %v to fail closed, got nil", tc.pkgs)
				} else if !errors.Is(err, errUnsafeBenchmarkPath) {
					t.Fatalf("expected errUnsafeBenchmarkPath for live_packages %v, got: %v", tc.pkgs, err)
				}
				if _, err := materializeLiveGoSlice(liveRepoDir, goModPath, tc.pkgs); err == nil {
					t.Fatalf("expected materializeLiveGoSlice(%v) to fail closed, got nil", tc.pkgs)
				} else if !errors.Is(err, errUnsafeBenchmarkPath) {
					t.Fatalf("expected errUnsafeBenchmarkPath from materializeLiveGoSlice(%v), got: %v", tc.pkgs, err)
				}
				if _, err := os.Stat(filepath.Join(isolatedTmp, "outside_pkg")); !os.IsNotExist(err) {
					t.Fatalf("expected nothing written to %s, stat err=%v", filepath.Join(isolatedTmp, "outside_pkg"), err)
				}
				if matches, gerr := filepath.Glob(filepath.Join(isolatedTmp, "cv-ind-live-*")); gerr != nil || len(matches) > 0 {
					t.Fatalf("expected invalid live_packages to fail before creating temp live slice dir, got matches=%v err=%v", matches, gerr)
				}
			})
		}

		t.Run("symlinked_live_package_rejected", func(t *testing.T) {
			linkPkg := filepath.Join(liveRepoDir, "internal", "escaped_link")
			if serr := os.Symlink(outsidePkgDir, linkPkg); serr != nil {
				t.Skipf("symlink unavailable: %v", serr)
			}
			defer os.Remove(linkPkg)

			if _, err := materializeLiveGoSlice(liveRepoDir, goModPath, []string{"internal/escaped_link"}); err == nil {
				t.Fatalf("expected symlinked live_packages dir to fail closed, got nil")
			} else if !errors.Is(err, errUnsafeBenchmarkPath) {
				t.Fatalf("expected errUnsafeBenchmarkPath for symlinked live package, got: %v", err)
			}
		})
	})

	t.Run("rejects_out_of_root_regression_target_file_and_leaves_sentinel_untouched", func(t *testing.T) {
		parentDir := t.TempDir()
		sentinelPath := filepath.Join(parentDir, "outside_sentinel.go")
		const sentinelContent = "package outside\n\nconst Sentinel = \"UNTOUCHED_SENTINEL\"\n"
		writeFile(t, sentinelPath, sentinelContent)

		sliceDir := filepath.Join(parentDir, "slice")
		writeFile(t, filepath.Join(sliceDir, "go.mod"), "module example.com/live\n\ngo 1.24\n")
		writeFile(t, filepath.Join(sliceDir, "internal", "pathutil", "pathutil.go"), "package pathutil\n\nfunc Clean(p string) string { return p }\n")
		oracleDir := filepath.Join(parentDir, "oracles")
		if err := os.MkdirAll(oracleDir, 0o755); err != nil {
			t.Fatalf("mkdir oracleDir: %v", err)
		}

		for _, tc := range []struct {
			name   string
			target string
		}{
			{name: "relative_parent_escape", target: "../outside_sentinel.go"},
			{name: "absolute_sentinel_path", target: sentinelPath},
			{name: "workspace_root_dot", target: "."},
		} {
			t.Run(tc.name, func(t *testing.T) {
				manifest := IndependentProjectManifest{
					ProjectID:            "06_live_crossverify_core_packages",
					Language:             "go",
					SourceKind:           "live_go_slice",
					LivePackages:         []string{"internal/pathutil"},
					ControlFiles:         []string{"internal/pathutil/pathutil.go"},
					ImpactTargetFiles:    []string{"internal/pathutil/pathutil.go"},
					RegressionTargetFile: tc.target,
				}
				if _, err := evaluateMaterializedLiveGoSlice(context.Background(), sliceDir, oracleDir, manifest); err == nil {
					t.Fatalf("expected out-of-root regression_target_file %q to fail closed, got nil", tc.target)
				} else if !errors.Is(err, errUnsafeBenchmarkPath) {
					t.Fatalf("expected errUnsafeBenchmarkPath for regression_target_file %q, got: %v", tc.target, err)
				}
				got, err := os.ReadFile(sentinelPath)
				if err != nil {
					t.Fatalf("read sentinel file: %v", err)
				}
				if string(got) != sentinelContent {
					t.Fatalf("outside sentinel file was modified! got:\n%s\nwant:\n%s", string(got), sentinelContent)
				}
			})
		}

		// Also verify end-to-end RunIndependentIntelligenceBenchmark when temp live slice is created inside parentDir.
		t.Run("end_to_end_live_benchmark_leaves_parent_sentinel_untouched", func(t *testing.T) {
			t.Setenv("TMP", parentDir)
			t.Setenv("TEMP", parentDir)
			t.Setenv("TMPDIR", parentDir)

			liveRepoDir := filepath.Join(t.TempDir(), "repo")
			writeFile(t, filepath.Join(liveRepoDir, "go.mod"), "module example.com/live\n\ngo 1.24\n")
			writeFile(t, filepath.Join(liveRepoDir, "internal", "pathutil", "pathutil.go"), "package pathutil\n\nfunc Clean(p string) string { return p }\n")

			manifest := IndependentProjectManifest{
				ProjectID:            "06_live_crossverify_core_packages",
				Language:             "go",
				SourceKind:           "live_go_slice",
				LivePackages:         []string{"internal/pathutil"},
				ControlFiles:         []string{"internal/pathutil/pathutil.go"},
				ImpactTargetFiles:    []string{"internal/pathutil/pathutil.go"},
				RegressionTargetFile: "../outside_sentinel.go",
			}
			indDir, _ := setupMinimalSuite(t, manifest)

			if _, err := RunIndependentIntelligenceBenchmark(context.Background(), indDir, liveRepoDir); err == nil {
				t.Fatalf("expected end-to-end live benchmark with ../outside_sentinel.go to fail closed, got nil")
			} else if !errors.Is(err, errUnsafeBenchmarkPath) {
				t.Fatalf("expected errUnsafeBenchmarkPath from end-to-end live benchmark, got: %v", err)
			}
			got, err := os.ReadFile(sentinelPath)
			if err != nil {
				t.Fatalf("read sentinel file: %v", err)
			}
			if string(got) != sentinelContent {
				t.Fatalf("outside sentinel file was modified during end-to-end run! got:\n%s\nwant:\n%s", string(got), sentinelContent)
			}
		})
	})

	t.Run("rejects_missing_directory_and_symlinked_regression_target_file", func(t *testing.T) {
		parentDir := t.TempDir()
		sentinelPath := filepath.Join(parentDir, "outside_sentinel.go")
		const sentinelContent = "package outside\n\nconst Sentinel = \"SYMLINK_UNTOUCHED\"\n"
		writeFile(t, sentinelPath, sentinelContent)

		sliceDir := filepath.Join(parentDir, "slice")
		const insideContent = "package pathutil\n\nfunc Clean(p string) string { return p }\n"
		insideFile := filepath.Join(sliceDir, "internal", "pathutil", "pathutil.go")
		writeFile(t, filepath.Join(sliceDir, "go.mod"), "module example.com/live\n\ngo 1.24\n")
		writeFile(t, insideFile, insideContent)

		oracleDir := filepath.Join(parentDir, "oracles")
		if err := os.MkdirAll(oracleDir, 0o755); err != nil {
			t.Fatalf("mkdir oracleDir: %v", err)
		}

		baseManifest := func(target string) IndependentProjectManifest {
			return IndependentProjectManifest{
				ProjectID:            "06_live_crossverify_core_packages",
				Language:             "go",
				SourceKind:           "live_go_slice",
				LivePackages:         []string{"internal/pathutil"},
				ControlFiles:         []string{"internal/pathutil/pathutil.go"},
				ImpactTargetFiles:    []string{"internal/pathutil/pathutil.go"},
				RegressionTargetFile: target,
			}
		}

		t.Run("missing_file", func(t *testing.T) {
			if _, err := evaluateMaterializedLiveGoSlice(context.Background(), sliceDir, oracleDir, baseManifest("internal/pathutil/missing.go")); err == nil {
				t.Fatalf("expected missing regression_target_file to fail closed, got nil")
			} else if !errors.Is(err, errUnsafeBenchmarkPath) {
				t.Fatalf("expected errUnsafeBenchmarkPath for missing regression_target_file, got: %v", err)
			}
		})

		t.Run("directory_target", func(t *testing.T) {
			if _, err := evaluateMaterializedLiveGoSlice(context.Background(), sliceDir, oracleDir, baseManifest("internal/pathutil")); err == nil {
				t.Fatalf("expected directory regression_target_file to fail closed, got nil")
			} else if !errors.Is(err, errUnsafeBenchmarkPath) {
				t.Fatalf("expected errUnsafeBenchmarkPath for directory regression_target_file, got: %v", err)
			}
		})

		t.Run("symlink_pointing_outside", func(t *testing.T) {
			linkPath := filepath.Join(sliceDir, "internal", "pathutil", "link_outside.go")
			if serr := os.Symlink(sentinelPath, linkPath); serr != nil {
				t.Skipf("symlink unavailable: %v", serr)
			}
			defer os.Remove(linkPath)

			if _, err := evaluateMaterializedLiveGoSlice(context.Background(), sliceDir, oracleDir, baseManifest("internal/pathutil/link_outside.go")); err == nil {
				t.Fatalf("expected outward symlink regression_target_file to fail closed, got nil")
			} else if !errors.Is(err, errUnsafeBenchmarkPath) {
				t.Fatalf("expected errUnsafeBenchmarkPath for outward symlink, got: %v", err)
			}
			got, err := os.ReadFile(sentinelPath)
			if err != nil {
				t.Fatalf("read sentinel: %v", err)
			}
			if string(got) != sentinelContent {
				t.Fatalf("outside sentinel modified via symlink! got:\n%s", string(got))
			}
		})

		t.Run("symlink_pointing_inside", func(t *testing.T) {
			linkPath := filepath.Join(sliceDir, "internal", "pathutil", "link_inside.go")
			if serr := os.Symlink(insideFile, linkPath); serr != nil {
				t.Skipf("symlink unavailable: %v", serr)
			}
			defer os.Remove(linkPath)

			if _, err := evaluateMaterializedLiveGoSlice(context.Background(), sliceDir, oracleDir, baseManifest("internal/pathutil/link_inside.go")); err == nil {
				t.Fatalf("expected in-workspace symlink regression_target_file to fail closed, got nil")
			} else if !errors.Is(err, errUnsafeBenchmarkPath) {
				t.Fatalf("expected errUnsafeBenchmarkPath for in-workspace symlink, got: %v", err)
			}
			got, err := os.ReadFile(insideFile)
			if err != nil {
				t.Fatalf("read inside file: %v", err)
			}
			if string(got) != insideContent {
				t.Fatalf("inside target file modified via symlink! got:\n%s", string(got))
			}
		})
	})

	t.Run("runRegressionDetectionProbe_enforces_fixture_containment", func(t *testing.T) {
		parentDir := t.TempDir()
		sentinelPath := filepath.Join(parentDir, "outside_fixture_sentinel.go")
		const sentinelContent = "package outside\n\nfunc Keep() string { return \"KEEP\" }\n"
		writeFile(t, sentinelPath, sentinelContent)

		wsDir := filepath.Join(parentDir, "ws")
		insideFile := filepath.Join(wsDir, "pkg", "money", "money.go")
		const insideContent = "package money\n\nfunc Keep() string { return \"KEEP\" }\n"
		writeFile(t, insideFile, insideContent)

		sb, err := sandbox.New(wsDir, nil, nil)
		if err != nil {
			t.Fatalf("sandbox.New: %v", err)
		}
		baseGraph := &types.ProjectKnowledgeGraph{WorkspaceHash: "test-reg-containment"}

		// Out-of-root relative traversal leaves sentinel untouched.
		detected, err := runRegressionDetectionProbe(context.Background(), wsDir, sb, baseGraph, map[string]bool{}, IndependentRegressionSpec{
			ID:         "REG-ESCAPE",
			File:       "../outside_fixture_sentinel.go",
			OldSnippet: `return "KEEP"`,
			NewSnippet: `panic("mutated")`,
		})
		if detected || err == nil || !errors.Is(err, errUnsafeBenchmarkPath) {
			t.Fatalf("expected errUnsafeBenchmarkPath for escaping reg.File, got detected=%v err=%v", detected, err)
		}
		got, rerr := os.ReadFile(sentinelPath)
		if rerr != nil {
			t.Fatalf("read sentinel: %v", rerr)
		}
		if string(got) != sentinelContent {
			t.Fatalf("outside fixture sentinel modified! got:\n%s", string(got))
		}

		// Missing file fails closed cleanly.
		if detected, err := runRegressionDetectionProbe(context.Background(), wsDir, sb, baseGraph, map[string]bool{}, IndependentRegressionSpec{
			ID:         "REG-MISSING",
			File:       "pkg/money/missing.go",
			OldSnippet: `return "KEEP"`,
			NewSnippet: `panic("mutated")`,
		}); detected || err == nil || !errors.Is(err, errUnsafeBenchmarkPath) {
			t.Fatalf("expected errUnsafeBenchmarkPath for missing reg.File, got detected=%v err=%v", detected, err)
		}

		// Symlinked reg.File fails closed cleanly and leaves target untouched.
		linkPath := filepath.Join(wsDir, "pkg", "money", "link.go")
		if serr := os.Symlink(insideFile, linkPath); serr != nil {
			t.Skipf("symlink unavailable: %v", serr)
		}
		defer os.Remove(linkPath)
		if detected, err := runRegressionDetectionProbe(context.Background(), wsDir, sb, baseGraph, map[string]bool{}, IndependentRegressionSpec{
			ID:         "REG-SYMLINK",
			File:       "pkg/money/link.go",
			OldSnippet: `return "KEEP"`,
			NewSnippet: `panic("mutated")`,
		}); detected || err == nil || !errors.Is(err, errUnsafeBenchmarkPath) {
			t.Fatalf("expected errUnsafeBenchmarkPath for symlinked reg.File, got detected=%v err=%v", detected, err)
		}
		gotInside, rerr := os.ReadFile(insideFile)
		if rerr != nil {
			t.Fatalf("read inside file: %v", rerr)
		}
		if string(gotInside) != insideContent {
			t.Fatalf("inside file modified via symlinked reg.File! got:\n%s", string(gotInside))
		}
	})
}

func copyDirRecursive(srcDir, dstDir string) error {
	return filepath.WalkDir(srcDir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, err := filepath.Rel(srcDir, p)
		if err != nil {
			return err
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
}
