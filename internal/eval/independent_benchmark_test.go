package eval

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

func TestIndependentRealWorldIntelligenceBenchmark(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	indDir := filepath.Join(repoRoot, "testdata", "benchmarks_independent")
	oracleDir := filepath.Join(repoRoot, "testdata", "benchmarks_independent_oracles")

	// Enforce strict separation: ZERO oracle manifest files may reside inside analyzer fixture workspaces.
	if err := filepath.WalkDir(indDir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if !d.IsDir() && strings.EqualFold(d.Name(), "benchmark_manifest.json") {
			t.Fatalf("oracle leakage: found %s inside analyzer input tree %s (oracles must live strictly in %s)", p, indDir, oracleDir)
		}
		return nil
	}); err != nil {
		t.Fatalf("walk %s: %v", indDir, err)
	}

	report, err := RunIndependentIntelligenceBenchmark(context.Background(), indDir, repoRoot)
	if err != nil {
		t.Fatalf("RunIndependentIntelligenceBenchmark: %v", err)
	}
	if report == nil || len(report.Projects) < 7 {
		t.Fatalf("expected at least 7 independent benchmark projects (5 multi-language/multi-module fixtures + 2 live Go production slices), got %+v", report)
	}

	gotIDs := map[string]bool{}
	for _, p := range report.Projects {
		gotIDs[p.ProjectID] = true
		t.Logf("project=%s lang=%s live=%t files=%d nodes=%d req=%d/%d func=%d/%d arch=%d/%d arch_prec=%d/%d blast=%d/%d rec=%d(useful=%d,acc=%d) ctrl_fp=%d/%d ev=%d/%d reg=%d/%d latency=%dms missed=%v flagged_ctrl=%v",
			p.ProjectID, p.Language, p.IsLiveProductionCode, p.IndexedFiles, p.IndexedNodes,
			p.RequirementOmissionsMatched, p.RequirementOmissionsTotal,
			p.FunctionalGapsMatched, p.FunctionalGapsTotal,
			p.ArchitectureInsightsMatched, p.ArchitectureInsightsTotal,
			p.ArchitectureInsightsValid, p.ArchitectureInsightsEmitted,
			p.BlastRadiusMatched, p.BlastRadiusTotal,
			p.EmittedRecommendations, p.UsefulRecommendations, p.AcceptedRecommendations,
			p.ControlFilesFlagged, p.ControlFilesTotal,
			p.EvidenceRefsVerified, p.EvidenceRefsTotal,
			p.RegressionsDetected, p.RegressionsTotal,
			p.LatencyMs, p.MissedTargetIDs, p.FlaggedControlFiles,
		)
	}
	for _, wantID := range []string{
		"01_go_invoice_service",
		"02_ts_taskflow_api",
		"03_py_pipeline_worker",
		"04_go_multi_module_order_platform",
		"05_polyglot_workspace_analytics",
		"06_live_crossverify_core_packages",
		"07_live_crossverify_intel_collab_packages",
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
		t.Fatalf("ARCH-PY-1 not found in 03_py_pipeline_worker/benchmark_manifest.json")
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

	// 1. A directory that is NOT a Go module (no go.mod) is cleanly skipped (5 fixture projects, no error).
	emptyLive := t.TempDir()
	report, err := RunIndependentIntelligenceBenchmark(context.Background(), indDir, emptyLive)
	if err != nil {
		t.Fatalf("expected non-Go liveRepoDir to skip cleanly, got err=%v", err)
	}
	if len(report.Projects) != 5 {
		t.Fatalf("expected 5 fixture projects when liveRepoDir is not a Go repo, got %d", len(report.Projects))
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

	if _, err := RunIndependentIntelligenceBenchmark(context.Background(), indDir, brokenLive); err == nil {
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
	if err := os.WriteFile(filepath.Join(brokenProj, "benchmark_manifest.json"), []byte("{not valid json"), 0o600); err != nil {
		t.Fatalf("write malformed manifest: %v", err)
	}

	report, err := RunPhase5EngineeringQualityBenchmark(context.Background(), dstBench)
	if err == nil {
		t.Fatalf("expected RunPhase5EngineeringQualityBenchmark to fail on malformed independent manifest, got nil error (report.Independent=%+v)", report.Independent)
	}
	if !strings.Contains(err.Error(), "independent") || !strings.Contains(err.Error(), "parse benchmark_manifest.json") {
		t.Fatalf("expected malformed independent manifest error details, got: %v", err)
	}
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
