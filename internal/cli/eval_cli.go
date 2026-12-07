package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"

	"crossverify/internal/config"
	"crossverify/internal/eval"
)

func printEvalUsage(w io.Writer) {
	writeRedacted(w, `Usage:
  crossverify eval [flags]

Run CrossVerify deterministic engineering quality & release-gate benchmarks.

Flags:
      --benchmarks-dir <path>   Path to curated benchmark archetypes directory (default testdata/benchmarks)
      --phase5[=true|false]     Run full Phase 5 12-dimension engineering quality suite (default true; false runs 7-archetype replay)
      --live[=false|true]       Require live provider execution (fail-closed if live credentials/runner unavailable; default false)
      --enable-live-runner      Explicitly authorize outbound live provider calls for --live with --budget-usd
      --budget-usd <usd>        Positive finite USD budget cap for evaluation (default 1.0)
      --config <path>           Optional operator config.yaml path for --live credential inspection
      --json                    Output indented JSON benchmark report
  -h, --help                    Show this help message
`)
}

func countConfiguredLiveModels(cfg *config.Config) int {
	if cfg == nil || len(cfg.Models) == 0 {
		return 0
	}
	count := 0
	for _, m := range cfg.Models {
		if strings.TrimSpace(m.Model) == "" {
			continue
		}
		_, prov, err := cfg.ResolveModelProvider(m)
		if err != nil {
			continue
		}
		if strings.TrimSpace(prov.BaseURL) == "" {
			continue
		}
		provType := strings.ToLower(strings.TrimSpace(prov.Type))
		if provType == config.ProviderTypeOllama {
			count++
			continue
		}
		apiKey := strings.TrimSpace(prov.APIKey)
		if apiKey == "" || strings.Contains(apiKey, "${") {
			continue
		}
		count++
	}
	return count
}

func runEvalLive(ctx context.Context, cfgPath, benchmarksDir string, budgetUSD float64, budgetVisited, enableLiveRunner, asJSON bool, stdout, stderr io.Writer) int {
	cfg, warnings, err := config.LoadWithWarnings(cfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeRedactedErrf(stderr,
				"eval --live error: no config found at %s; --live requires configured live provider credentials, at least one reviewer model, and an explicit --budget-usd cap (refusing to synthesize fake live metrics; omit --live for deterministic offline evaluation)\n",
				cfgPath,
			)
			return 1
		}
		writeRedactedErrf(stderr,
			"eval --live error: failed to load config %s (%v); --live requires configured live provider credentials and an explicit --budget-usd cap\n",
			cfgPath, err,
		)
		return 1
	}
	for _, warn := range warnings {
		writeRedactedErrf(stderr, "Warning: %s\n", warn)
	}

	if !budgetVisited {
		writeRedactedErr(stderr,
			"eval --live error: --live requires configured live provider credentials and an explicit --budget-usd cap (e.g. --live --budget-usd 1.0); refusing to run live calls without an explicit budget cap\n",
		)
		return 1
	}

	liveModels := countConfiguredLiveModels(cfg)
	if liveModels == 0 {
		writeRedactedErrf(stderr,
			"eval --live error: no live provider credentials/models configured in %s; --live requires configured live provider credentials, at least one model with valid provider credentials, and an explicit --budget-usd cap (refusing to synthesize fake live metrics; omit --live for deterministic offline evaluation)\n",
			cfgPath,
		)
		return 1
	}

	if !enableLiveRunner {
		writeRedactedErrf(stderr,
			"eval --live error: live provider benchmark execution is not enabled for the current config (%d configured model(s), --budget-usd %.2f); pass --enable-live-runner alongside configured live provider credentials and --budget-usd (refusing to synthesize fake live metrics or silently fall back to offline replay; omit --live for deterministic offline evaluation)\n",
			liveModels, budgetUSD,
		)
		return 1
	}

	indDir := benchmarksDir
	if filepath.Base(benchmarksDir) == "benchmarks" {
		cand := filepath.Join(filepath.Dir(benchmarksDir), "benchmarks_independent")
		if info, serr := os.Stat(cand); serr == nil && info.IsDir() {
			indDir = cand
		}
	}
	liveRepoDir := filepath.Dir(filepath.Dir(indDir))
	report, err := eval.RunLiveIndependentIntelligenceBenchmark(ctx, indDir, liveRepoDir, cfg, budgetUSD)
	if err != nil {
		writeRedactedErrf(stderr, "eval --live error: %v\n", err)
		return 1
	}
	if asJSON {
		b, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			writeRedactedErrf(stderr, "eval --live error: encode report: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, string(b))
		return 0
	}
	writeRedactedf(stdout, "CrossVerify Live Independent Intelligence Benchmark (%d project(s), cap=$%.4f)\n", len(report.Projects), budgetUSD)
	if report.StaticOnly != nil {
		writeRedactedf(stdout, "  StaticOnly:    omission=%.3f func=%.3f arch=%.3f useful=%.3f fpr=%.3f ev=%.3f cost=$%.4f\n",
			report.StaticOnly.RequirementOmissionRecall, report.StaticOnly.FunctionalCompletenessRecall,
			report.StaticOnly.ArchitectureInsightQuality, report.StaticOnly.UsefulRecommendationPrecision,
			report.StaticOnly.FalsePositiveRate, report.StaticOnly.EvidenceAccuracy, report.StaticOnly.TotalCostUSD)
	}
	if ma := report.ModelAssisted; ma != nil {
		writeRedactedf(stdout, "  ModelAssisted: executed=%t paired=%d skipped=%d degraded=%d stop=%s bound_violated=%t cost=$%.4f uncertain=$%.4f latency=%dms\n",
			ma.Executed, len(ma.PairedProjectIDs), len(ma.SkippedProjectIDs), len(ma.DegradedProjectIDs),
			ma.StopReason, ma.BoundViolated, ma.TotalCostUSD, ma.UncertainCostUSD, ma.TotalLatencyMs)
		if ma.BoundViolated && strings.TrimSpace(ma.BoundViolationReason) != "" {
			writeRedactedf(stdout, "  BoundViolation: %s\n", ma.BoundViolationReason)
		}
		if ma.DeltaSummary != nil {
			d := ma.DeltaSummary
			writeRedactedf(stdout, "  Paired Delta (%d project(s)): omission=%+.3f func=%+.3f arch=%+.3f useful=%+.3f fpr=%+.3f cost=$%+.4f\n",
				d.PairedProjectCount, d.RequirementOmissionRecallDelta, d.FunctionalCompletenessRecallDelta,
				d.ArchitectureInsightQualityDelta, d.UsefulRecommendationPrecisionDelta, d.FalsePositiveRateDelta, d.AdditionalCostUSD)
		}
	}
	return 0
}

func runEval(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}

	fs := flag.NewFlagSet("eval", flag.ContinueOnError)
	var flagBuf bytes.Buffer
	fs.SetOutput(&flagBuf)
	fs.Usage = func() {}

	benchmarksDirFlag := fs.String("benchmarks-dir", "testdata/benchmarks", "Path to curated benchmark archetypes directory")
	phase5Flag := fs.Bool("phase5", true, "Run full Phase 5 12-dimension engineering quality suite")
	liveFlag := fs.Bool("live", false, "Run live provider benchmark (fail-closed if unavailable)")
	enableLiveRunnerFlag := fs.Bool("enable-live-runner", false, "Explicitly authorize live provider calls for --live")
	budgetUSDFlag := fs.Float64("budget-usd", 1.0, "Positive finite USD budget cap")
	cfgPathFlag := fs.String("config", "", "Path to config.yaml (defaults to CROSSVERIFY_CONFIG or standard path)")
	asJSON := fs.Bool("json", false, "Output indented JSON benchmark report")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printEvalUsage(stdout)
			return 0
		}
		if flagBuf.Len() > 0 {
			writeRedactedErr(stderr, flagBuf.String())
		} else {
			writeRedactedErrf(stderr, "eval error: %v\n", err)
		}
		return 2
	}
	if fs.NArg() > 0 {
		writeRedactedErrf(stderr, "eval error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
		return 2
	}

	var benchmarksDirVisited, budgetVisited, cfgVisited bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "benchmarks-dir":
			benchmarksDirVisited = true
		case "budget-usd":
			budgetVisited = true
		case "config":
			cfgVisited = true
		}
	})

	// Validate numeric budget strictly before touching config, filesystem, or network.
	budgetUSD := *budgetUSDFlag
	if math.IsNaN(budgetUSD) || math.IsInf(budgetUSD, 0) || budgetUSD <= 0 {
		writeRedactedErrf(stderr, "eval error: --budget-usd must be a finite positive number (got %v)\n", budgetUSD)
		return 2
	}

	if cfgVisited && strings.TrimSpace(*cfgPathFlag) == "" {
		writeRedactedErr(stderr, "eval error: --config must not be empty\n")
		return 2
	}

	benchmarksDir := strings.TrimSpace(*benchmarksDirFlag)
	if benchmarksDir == "" {
		writeRedactedErr(stderr, "eval error: --benchmarks-dir must not be empty\n")
		return 2
	}
	if benchmarksDirVisited {
		info, statErr := os.Stat(benchmarksDir)
		if statErr != nil || !info.IsDir() {
			writeRedactedErrf(stderr, "eval error: --benchmarks-dir %q does not exist or is not a directory\n", benchmarksDir)
			return 2
		}
	}

	if *liveFlag {
		cfgPath := strings.TrimSpace(*cfgPathFlag)
		if !cfgVisited {
			cfgPath = config.DefaultConfigPath()
		}
		return runEvalLive(ctx, cfgPath, benchmarksDir, budgetUSD, budgetVisited, *enableLiveRunnerFlag, *asJSON, stdout, stderr)
	}

	info, statErr := os.Stat(benchmarksDir)
	if statErr != nil || !info.IsDir() {
		writeRedactedErrf(stderr, "eval error: --benchmarks-dir %q does not exist or is not a directory\n", benchmarksDir)
		return 2
	}

	if *phase5Flag {
		report, err := eval.RunPhase5EngineeringQualityBenchmark(ctx, benchmarksDir)
		if err != nil {
			writeRedactedErrf(stderr, "eval error: %v\n", err)
			return 1
		}
		if err := printPhase5EvalReport(stdout, report, benchmarksDir, *asJSON); err != nil {
			writeRedactedErrf(stderr, "eval error: encode report: %v\n", err)
			return 1
		}
		if !report.Gate.Passed {
			return 1
		}
		return 0
	}

	report, err := eval.RunDeterministicReplayBenchmark(ctx, benchmarksDir)
	if err != nil {
		writeRedactedErrf(stderr, "eval error: %v\n", err)
		return 1
	}
	if err := printReplayEvalReport(stdout, report, benchmarksDir, *asJSON); err != nil {
		writeRedactedErrf(stderr, "eval error: encode report: %v\n", err)
		return 1
	}
	if !report.ReleaseGate.Passed {
		return 1
	}
	return 0
}

func printPhase5EvalReport(w io.Writer, report *eval.Phase5BenchmarkReport, benchmarksDir string, asJSON bool) error {
	if w == nil || report == nil {
		return nil
	}
	if asJSON {
		b, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(w, string(b))
		return err
	}

	totalDims := len(eval.AllEngineeringDimensions())
	coveredDims := len(report.Metrics.DimensionsCovered)

	writeRedacted(w, "CrossVerify Engineering Quality Evaluation (Phase 5)\n")
	writeRedactedf(w, "  Mode:             %s\n", report.EvaluationMode)
	writeRedactedf(w, "  Benchmarks dir:   %s\n", benchmarksDir)
	writeRedactedf(w, "  Dimensions:       %d/%d covered\n", coveredDims, totalDims)
	writeRedacted(w, "\nPooled Config Comparison (7 Archetypes + 12D Suite):\n")
	writeRedactedf(w, "  Config A (Primary):      defect_recall=%.3f gap_recall=%.3f precision=%.3f dup_rate=%.3f\n",
		report.PooledConfigA.UniqueKnownDefectRecall,
		report.PooledConfigA.UniqueFunctionalGapRecall,
		report.PooledConfigA.ConfirmedFindingPrecision,
		report.PooledConfigA.DuplicateFindingRate,
	)
	writeRedactedf(w, "  Config B (Single-Round): defect_recall=%.3f gap_recall=%.3f precision=%.3f dup_rate=%.3f\n",
		report.PooledConfigB.UniqueKnownDefectRecall,
		report.PooledConfigB.UniqueFunctionalGapRecall,
		report.PooledConfigB.ConfirmedFindingPrecision,
		report.PooledConfigB.DuplicateFindingRate,
	)
	writeRedactedf(w, "  Config C (Full 10X):     defect_recall=%.3f gap_recall=%.3f precision=%.3f dup_rate=%.3f\n",
		report.PooledConfigC.UniqueKnownDefectRecall,
		report.PooledConfigC.UniqueFunctionalGapRecall,
		report.PooledConfigC.ConfirmedFindingPrecision,
		report.PooledConfigC.DuplicateFindingRate,
	)
	writeRedacted(w, "\nPhase 5 Subsystem Metrics:\n")
	writeRedactedf(w, "  Discovery:        precision=%.3f (useful=%d/%d, ungrounded=%d, rejected=%d)\n",
		report.Discovery.Precision,
		report.Discovery.UsefulMatchedCount,
		report.Discovery.EmittedValidCount,
		report.Discovery.UngroundedCount,
		report.Discovery.RejectedCount,
	)
	writeRedactedf(w, "  Impact:           recall=%.3f precision=%.3f (matched=%d/%d, fp=%d)\n",
		report.Impact.BlastRadiusRecall,
		report.Impact.Precision,
		report.Impact.MatchedBlastItems,
		report.Impact.ExpectedBlastItems,
		report.Impact.FalsePositiveItems,
	)
	writeRedactedf(w, "  Conflicts:        recall=%.3f (detected=%d/%d, false_conflicts=%d)\n",
		report.Conflicts.Recall,
		report.Conflicts.DetectedConflictPairs,
		report.Conflicts.LabeledConflictPairs,
		report.Conflicts.FalseConflictPairs,
	)
	writeRedactedf(w, "  Stale evidence:   rejection=%.3f (%d/%d, replay_verified_fail=%t)\n",
		report.StaleEvidence.RejectionRate,
		report.StaleEvidence.RejectedStaleCases,
		report.StaleEvidence.TotalStaleCases,
		report.StaleEvidence.ReplayVerifiedFail,
	)
	if report.Independent != nil {
		ind := report.Independent
		writeRedactedf(w, "\nIndependent Real-World Intelligence Benchmark (%d project(s)):\n", len(ind.Projects))
		writeRedactedf(w, "  Omission recall:  %.3f  Functional recall: %.3f  Arch recall: %.3f  Arch prec: %.3f\n",
			ind.RequirementOmissionRecall, ind.FunctionalCompletenessRecall, ind.ArchitectureInsightQuality, ind.ArchitectureInsightPrecision)
		writeRedactedf(w, "  Useful precision: %.3f  Acceptance rate:   %.3f  False pos:    %.3f\n",
			ind.UsefulRecommendationPrecision, ind.RecommendationAcceptanceRate, ind.FalsePositiveRate)
		writeRedactedf(w, "  Evidence acc:     %.3f  Regression detect: %.3f  Cost: $%.4f  Latency: %dms\n",
			ind.EvidenceAccuracy, ind.RegressionDetectionRate, ind.TotalCostUSD, ind.TotalLatencyMs)
		if cl := ind.CrossLanguageQuality; cl != nil {
			writeRedactedf(w, "  Cross-language:   semantic_coverage=%.3f  service_edge_applicable=%t  service_edge_recall=%.3f\n",
				cl.SemanticExtractorCoverage, cl.CrossLanguageServiceEdgeApplicable, cl.CrossLanguageServiceEdgeRecall)
		}
		if ma := ind.ModelAssisted; ma != nil {
			if ma.Executed {
				writeRedactedf(w, "  Model-assisted:   executed=%t  stop=%s  bound_violated=%t  cost=$%.4f  uncertain=$%.4f\n",
					ma.Executed, ma.StopReason, ma.BoundViolated, ma.TotalCostUSD, ma.UncertainCostUSD)
			} else {
				writeRedactedf(w, "  Model-assisted:   executed=%t  skip_reason=%s\n", ma.Executed, ma.SkipReason)
			}
		}
		if len(ind.Limitations) > 0 {
			writeRedacted(w, "  Limitations:\n")
			for _, lim := range ind.Limitations {
				writeRedactedf(w, "    - %s\n", lim)
			}
		}
	}

	gateStatus := "FAIL"
	if report.Gate.Passed {
		gateStatus = "PASS"
	}
	writeRedactedf(w, "\nPhase 5 Release Gate: %s\n", gateStatus)
	indCount := 0
	if report.Independent != nil {
		indCount = len(report.Independent.Projects)
	}
	writeRedactedf(w, "  Scope: evaluates the deterministic 12D + 7-archetype suite separately from the independent %d-project benchmark scores.\n", indCount)
	for _, crit := range report.Gate.Criteria {
		tag := "FAIL"
		if crit.Passed {
			tag = "PASS"
		}
		writeRedactedf(w, "  [%s] %-34s actual=%s (threshold: %s)\n", tag, crit.Name, crit.Actual, crit.Threshold)
	}
	return nil
}

func printReplayEvalReport(w io.Writer, report eval.BenchmarkReport, benchmarksDir string, asJSON bool) error {
	if w == nil {
		return nil
	}
	if asJSON {
		b, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(w, string(b))
		return err
	}

	writeRedacted(w, "CrossVerify Deterministic Replay Evaluation\n")
	writeRedactedf(w, "  Mode:             %s\n", report.EvaluationMode)
	writeRedactedf(w, "  Benchmarks dir:   %s\n", benchmarksDir)
	writeRedactedf(w, "  Archetypes:       %d\n", len(report.PerArchetype))
	writeRedacted(w, "\nConfig Comparison:\n")
	writeRedactedf(w, "  Config A (Primary):      defect_recall=%.3f gap_recall=%.3f precision=%.3f fpr=%.3f utility=%d\n",
		report.ConfigA.UniqueKnownDefectRecall,
		report.ConfigA.UniqueFunctionalGapRecall,
		report.ConfigA.ConfirmedFindingPrecision,
		report.ConfigA.FalsePositiveRate,
		report.ConfigA.NetUtilityScore,
	)
	writeRedactedf(w, "  Config B (Single-Round): defect_recall=%.3f gap_recall=%.3f precision=%.3f fpr=%.3f utility=%d\n",
		report.ConfigB.UniqueKnownDefectRecall,
		report.ConfigB.UniqueFunctionalGapRecall,
		report.ConfigB.ConfirmedFindingPrecision,
		report.ConfigB.FalsePositiveRate,
		report.ConfigB.NetUtilityScore,
	)
	writeRedactedf(w, "  Config C (Full 10X):     defect_recall=%.3f gap_recall=%.3f precision=%.3f fpr=%.3f utility=%d\n",
		report.ConfigC.UniqueKnownDefectRecall,
		report.ConfigC.UniqueFunctionalGapRecall,
		report.ConfigC.ConfirmedFindingPrecision,
		report.ConfigC.FalsePositiveRate,
		report.ConfigC.NetUtilityScore,
	)

	gateStatus := "FAIL"
	if report.ReleaseGate.Passed {
		gateStatus = "PASS"
	}
	writeRedactedf(w, "\nRelease Gate: %s (%d passed, %d failed)\n",
		gateStatus, len(report.ReleaseGate.PassedCriteria), len(report.ReleaseGate.FailedCriteria))
	for _, crit := range report.ReleaseGate.PassedCriteria {
		writeRedactedf(w, "  [PASS] %s\n", crit)
	}
	for _, crit := range report.ReleaseGate.FailedCriteria {
		writeRedactedf(w, "  [FAIL] %s\n", crit)
	}
	return nil
}
