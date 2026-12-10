package cli

import (
	"bufio"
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
	"sort"
	"strings"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/eval"
)

func printEvalUsage(w io.Writer) {
	writeRedacted(w, `Usage:
  crossverify eval [flags]
  crossverify eval coding-live [flags]
  crossverify eval human export --out <dir> [flags]
  crossverify eval human attest --dir <dir> --by <operator> [--evaluators <csv>] [--notes <text>] [--config <path>] [--operator-state-dir <path>] [--json]
  crossverify eval human import --dir <dir> [--min-raters <n>] [--config <path>] [--operator-state-dir <path>] [--json]

Run CrossVerify deterministic engineering quality & release-gate benchmarks, or live coding agent E2E evaluation.

Flags:
      --benchmarks-dir <path>              Path to curated benchmark archetypes directory (default testdata/benchmarks)
      --phase5[=true|false]                Run full Phase 5 12-dimension engineering quality suite (default true; false runs 7-archetype replay)
      --live[=false|true]                  Require live provider execution (fail-closed if live credentials/runner unavailable; default false)
      --live-coding[=false|true]           Run live coding agent 10-stage E2E evaluation (equivalent to 'crossverify eval coding-live')
      --authorize-live-coding              Explicitly authorize live coding agent E2E evaluation (required with --live-coding / coding-live)
      --enable-live-runner                 Explicitly authorize outbound live provider calls for --live or --live-coding with --budget-usd
      --budget-usd <usd>                   Positive finite USD budget cap (default 1.0 for eval; required explicit positive USD for coding-live / --live-coding)
      --host-model <alias>                 Host coding agent model alias from operator config (coding-live / --live-coding)
      --reviewer-model <alias>             Distinct-family reviewer model alias from operator config (coding-live / --live-coding)
      --external-host-command-mode         Use an operator-supplied external host CLI command outside the budgeted suite contract
      --allow-unmetered-host-command       Acknowledge external host command spend is unmetered by the suite ledger
      --external-host-command <cmd>        Operator-supplied external host CLI command (space/CSV or repeated argv; never loaded from repo .crossverify.yaml)
      --external-host-family <family>      Model family label for external host command cross-family enforcement
      --external-host-timeout <duration>   Wall-clock timeout for external host command phases (e.g. 60s)
      --allow-unconfined-eval-subprocesses Explicitly allow unconfined eval subprocess execution when no sandbox wrapper is configured
      --max-repair-iterations <n>          Maximum failure-diagnosis/repair iterations per scenario (default 2)
      --config <path>                      Optional operator config.yaml path for --live, coding-live, and trusted human-eval operator state root
      --human-eval-dir <path>              Optional operator-attested human-eval directory to validate and merge unblinded scores (Phase 5 / --live)
      --operator-state-dir <path>          Optional assertion path that must canonically match the trusted operator state root from config
      --json                               Output indented JSON benchmark report
  -h, --help                               Show this help message
`)
}

func printEvalCodingLiveUsage(w io.Writer) {
	writeRedacted(w, `Usage:
  crossverify eval coding-live [flags]

Run CrossVerify's 10-stage live coding agent end-to-end evaluation with fail-closed admission,
shared suite CostLedger enforcement, cross-family Gate v2.0 verification, and subprocess confinement.

Flags:
      --authorize-live-coding              Explicitly authorize live coding agent E2E evaluation (default false)
      --enable-live-runner                 Explicitly authorize outbound live provider calls (default false)
      --budget-usd <usd>                   Explicit positive finite USD suite budget cap (default 0; required > 0)
      --host-model <alias>                 Host coding agent model alias from operator config
      --reviewer-model <alias>             Distinct-family reviewer model alias from operator config
      --external-host-command-mode         Use an operator-supplied external host CLI command outside the budgeted suite contract (default false)
      --allow-unmetered-host-command       Explicitly acknowledge external host command spend is unmetered by the suite ledger (default false)
      --external-host-command <cmd>        Operator-supplied external host CLI command (space-separated, CSV, or repeated argv; never loaded from repo .crossverify.yaml)
      --external-host-family <family>      Model family label for external host command cross-family enforcement
      --external-host-timeout <duration>   Wall-clock timeout for external host command phases (e.g. 60s; default 0)
      --allow-unconfined-eval-subprocesses Explicitly allow unconfined eval subprocess execution when no sandbox wrapper is configured (default false)
      --max-repair-iterations <n>          Maximum failure-diagnosis/repair iterations per scenario (default 2)
      --config <path>                      Operator config.yaml path (never loads repo .crossverify.yaml overrides)
      --json                               Output indented JSON LiveCodingEvalReport
  -h, --help                               Show this help message
`)
}

func printEvalHumanUsage(w io.Writer) {
	writeRedacted(w, `Usage:
  crossverify eval human export --out <dir> [--benchmarks-dir <path>] [--live] [--enable-live-runner] [--budget-usd <usd>] [--config <path>] [--operator-state-dir <path>] [--json]
  crossverify eval human attest --dir <dir> --by <operator> [--evaluators <csv>] [--notes <text>] [--config <path>] [--operator-state-dir <path>] [--json]
  crossverify eval human import --dir <dir> [--min-raters <n>] [--config <path>] [--operator-state-dir <path>] [--json]

Manage blind human engineer evaluation packets, interactive TTY operator intake attestation, and fail-closed unblinded scoring.
`)
}

func loadHumanEvalTrustOptions(cfgPathFlag string, cfgVisited bool, candidateStateDir string) (eval.HumanEvalTrustOptions, error) {
	cfgPath := strings.TrimSpace(cfgPathFlag)
	if cfgVisited && cfgPath == "" {
		return eval.HumanEvalTrustOptions{}, errors.New("--config must not be empty")
	}
	if !cfgVisited {
		cfgPath = config.DefaultConfigPath()
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !cfgVisited {
			cfg = config.DefaultConfig()
		} else {
			return eval.HumanEvalTrustOptions{}, fmt.Errorf("load operator config %s: %w", cfgPath, err)
		}
	}
	return eval.HumanEvalTrustOptions{
		Config:                    cfg,
		CandidateOperatorStateDir: strings.TrimSpace(candidateStateDir),
	}, nil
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

func resolveEvalIndependentDirs(benchmarksDir string) (indDir, liveRepoDir string) {
	indDir = benchmarksDir
	if filepath.Base(benchmarksDir) == "benchmarks" {
		cand := filepath.Join(filepath.Dir(benchmarksDir), "benchmarks_independent")
		if info, serr := os.Stat(cand); serr == nil && info.IsDir() {
			indDir = cand
		}
	}
	liveRepoDir = filepath.Dir(filepath.Dir(indDir))
	return indDir, liveRepoDir
}

func validateLiveEvalConfigAndBudget(cfgPath string, budgetUSD float64, budgetVisited, enableLiveRunner bool, stderr io.Writer) (*config.Config, int, bool) {
	cfg, warnings, err := config.LoadWithWarnings(cfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeRedactedErrf(stderr,
				"eval --live error: no config found at %s; --live requires configured live provider credentials, at least one reviewer model, and an explicit --budget-usd cap (refusing to synthesize fake live metrics; omit --live for deterministic offline evaluation)\n",
				cfgPath,
			)
			return nil, 0, false
		}
		writeRedactedErrf(stderr,
			"eval --live error: failed to load config %s (%v); --live requires configured live provider credentials and an explicit --budget-usd cap\n",
			cfgPath, err,
		)
		return nil, 0, false
	}
	for _, warn := range warnings {
		writeRedactedErrf(stderr, "Warning: %s\n", warn)
	}
	if !budgetVisited {
		writeRedactedErr(stderr,
			"eval --live error: --live requires configured live provider credentials and an explicit --budget-usd cap (e.g. --live --budget-usd 1.0); refusing to run live calls without an explicit budget cap\n",
		)
		return nil, 0, false
	}
	liveModels := countConfiguredLiveModels(cfg)
	if liveModels == 0 {
		writeRedactedErrf(stderr,
			"eval --live error: no live provider credentials/models configured in %s; --live requires configured live provider credentials, at least one model with valid provider credentials, and an explicit --budget-usd cap (refusing to synthesize fake live metrics; omit --live for deterministic offline evaluation)\n",
			cfgPath,
		)
		return nil, 0, false
	}
	if !enableLiveRunner {
		writeRedactedErrf(stderr,
			"eval --live error: live provider benchmark execution is not enabled for the current config (%d configured model(s), --budget-usd %.2f); pass --enable-live-runner alongside configured live provider credentials and --budget-usd (refusing to synthesize fake live metrics or silently fall back to offline replay; omit --live for deterministic offline evaluation)\n",
			liveModels, budgetUSD,
		)
		return nil, 0, false
	}
	return cfg, liveModels, true
}

func runEvalLive(ctx context.Context, cfgPath, benchmarksDir, humanEvalDir, operatorStateDir string, budgetUSD float64, budgetVisited, enableLiveRunner, asJSON bool, stdout, stderr io.Writer) int {
	cfg, _, ok := validateLiveEvalConfigAndBudget(cfgPath, budgetUSD, budgetVisited, enableLiveRunner, stderr)
	if !ok {
		return 1
	}

	var preverifiedHE *eval.HumanEvaluationReport
	if strings.TrimSpace(humanEvalDir) != "" || strings.TrimSpace(operatorStateDir) != "" {
		trustOpts := eval.HumanEvalTrustOptions{
			Config:                    cfg,
			CandidateOperatorStateDir: strings.TrimSpace(operatorStateDir),
		}
		he, herr := eval.ImportAndScoreHumanEvalWithOptions(humanEvalDir, 1, trustOpts)
		if herr != nil {
			writeRedactedErrf(stderr, "eval --live error: %v\n", herr)
			return 1
		}
		preverifiedHE = he
	}

	indDir, liveRepoDir := resolveEvalIndependentDirs(benchmarksDir)
	report, err := eval.RunLiveIndependentIntelligenceBenchmark(ctx, indDir, liveRepoDir, cfg, budgetUSD)
	if err != nil {
		writeRedactedErrf(stderr, "eval --live error: %v\n", err)
		return 1
	}
	if preverifiedHE != nil {
		report.HumanEvaluation = preverifiedHE
	}
	eval.RefreshIndependentReportProvenance(report)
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
		writeRedactedf(stdout, "  StaticOnly:    omission=%s func=%s impl=%s arch=%.3f arch_prec=%s blast=%.3f blast_prec=%s useful=%.3f accept=%.3f fpr=%.3f ev=%.3f reg=%s fp=%d fn=%d cost=$%.4f\n",
			formatApplicableMetric(report.StaticOnly.RequirementOmissionRecall, report.StaticOnly.OmissionApplicable),
			formatApplicableMetric(report.StaticOnly.FunctionalCompletenessRecall, report.StaticOnly.FunctionalApplicable),
			formatApplicableMetric(report.StaticOnly.ImplicitGapRecall, report.StaticOnly.ImplicitGapApplicable),
			report.StaticOnly.ArchitectureInsightQuality,
			formatApplicableMetric(report.StaticOnly.ArchitectureInsightPrecision, report.StaticOnly.ArchPrecisionApplicable),
			report.StaticOnly.BlastRadiusRecall,
			formatApplicableMetric(report.StaticOnly.BlastRadiusPrecision, report.StaticOnly.BlastRadiusPrecisionApplicable),
			report.StaticOnly.UsefulRecommendationPrecision,
			report.StaticOnly.RecommendationAcceptanceRate,
			report.StaticOnly.FalsePositiveRate,
			report.StaticOnly.EvidenceAccuracy,
			formatApplicableMetric(report.StaticOnly.RegressionDetectionRate, report.StaticOnly.RegressionApplicable),
			report.StaticOnly.FindingLevelFPCount,
			report.StaticOnly.FindingLevelFNCount,
			report.StaticOnly.TotalCostUSD)
	}
	if report.CuratedFixtures != nil || report.ExternalRepos != nil || report.LiveInternalRepos != nil {
		writeRedacted(stdout, "  Separated Static Cohorts (disjoint):\n")
		printIndependentCohortSummary(stdout, "CuratedFixtures", report.CuratedFixtures)
		printIndependentCohortSummary(stdout, "ExternalRepos", report.ExternalRepos)
		printIndependentCohortSummary(stdout, "LiveInternalRepos", report.LiveInternalRepos)
	}
	if wf := report.WorkflowAccuracy; wf != nil {
		printWorkflowAccuracySummary(stdout, "  ", wf)
	}
	if cq := report.CodingTaskQuality; cq != nil {
		printCodingQualitySummary(stdout, "  ", cq)
	}
	if ma := report.ModelAssisted; ma != nil {
		writeRedactedf(stdout, "  ModelAssisted: executed=%t action=%s paired=%d qualified_single=%d qualified_multi=%d incomplete=%d skipped=%d degraded=%d stop=%s bound_violated=%t regression_paired_applicable=%t cost=$%.4f uncertain=$%.4f latency=%dms\n",
			ma.Executed, ma.ExercisedAction, len(ma.PairedProjectIDs), len(ma.QualifiedSingleProjectIDs), len(ma.QualifiedMultiProjectIDs),
			len(ma.IncompleteArmProjects), len(ma.SkippedProjectIDs), len(ma.DegradedProjectIDs),
			ma.StopReason, ma.BoundViolated, ma.RegressionPairedApplicable, ma.TotalCostUSD, ma.UncertainCostUSD, ma.TotalLatencyMs)
		printArmSummaryLine(stdout, "    SingleModel", ma.SingleModel)
		printArmSummaryLine(stdout, "    MultiModel ", ma.MultiModel)
		if ma.BoundViolated && strings.TrimSpace(ma.BoundViolationReason) != "" {
			writeRedactedf(stdout, "  BoundViolation: %s\n", ma.BoundViolationReason)
		}
		if len(ma.ProjectDiagnostics) > 0 {
			diagKeys := make([]string, 0, len(ma.ProjectDiagnostics))
			for k := range ma.ProjectDiagnostics {
				diagKeys = append(diagKeys, k)
			}
			sort.Strings(diagKeys)
			for _, k := range diagKeys {
				if msg := strings.TrimSpace(ma.ProjectDiagnostics[k]); msg != "" {
					writeRedactedf(stdout, "  ProjectDiagnostic[%s]: %s\n", k, msg)
				}
			}
		}
		printPairedDeltaLine(stdout, "  SingleVsStatic", ma.SingleVsStatic)
		printPairedDeltaLine(stdout, "  MultiVsStatic ", ma.MultiVsStatic)
		printPairedDeltaLine(stdout, "  MultiVsSingle ", ma.MultiVsSingle)
	}
	if he := report.HumanEvaluation; he != nil {
		printHumanEvalSummary(stdout, "  ", " ", he)
	}
	return 0
}

func runEvalHuman(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printEvalHumanUsage(stdout)
		return 0
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	switch sub {
	case "export":
		fs := flag.NewFlagSet("eval human export", flag.ContinueOnError)
		var flagBuf bytes.Buffer
		fs.SetOutput(&flagBuf)
		fs.Usage = func() {}

		outDirFlag := fs.String("out", "", "Output directory for exported blind packets")
		benchmarksDirFlag := fs.String("benchmarks-dir", "testdata/benchmarks", "Path to benchmark directory")
		liveFlag := fs.Bool("live", false, "Include live model arms (SingleModel/MultiModel) alongside StaticOnly")
		enableLiveRunnerFlag := fs.Bool("enable-live-runner", false, "Explicitly authorize outbound live provider calls for --live")
		budgetUSDFlag := fs.Float64("budget-usd", 1.0, "Positive finite USD budget cap when --live is enabled")
		cfgPathFlag := fs.String("config", "", "Path to operator config.yaml")
		operatorStateDirFlag := fs.String("operator-state-dir", "", "Optional operator state dir assertion (must match trusted operator config root)")
		asJSON := fs.Bool("json", false, "Output JSON export summary")

		if err := fs.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				printEvalHumanUsage(stdout)
				return 0
			}
			if flagBuf.Len() > 0 {
				writeRedactedErr(stderr, flagBuf.String())
			} else {
				writeRedactedErrf(stderr, "eval human export error: %v\n", err)
			}
			return 2
		}
		if fs.NArg() > 0 {
			writeRedactedErrf(stderr, "eval human export error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
			return 2
		}

		outDir := strings.TrimSpace(*outDirFlag)
		if outDir == "" {
			writeRedactedErr(stderr, "eval human export error: --out directory is required\n")
			return 2
		}
		benchmarksDir := strings.TrimSpace(*benchmarksDirFlag)
		if benchmarksDir == "" {
			writeRedactedErr(stderr, "eval human export error: --benchmarks-dir must not be empty\n")
			return 2
		}
		var budgetVisited, cfgVisited, opDirVisited bool
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "budget-usd":
				budgetVisited = true
			case "config":
				cfgVisited = true
			case "operator-state-dir":
				opDirVisited = true
			}
		})
		if opDirVisited && strings.TrimSpace(*operatorStateDirFlag) == "" {
			writeRedactedErr(stderr, "eval human export error: --operator-state-dir must not be empty\n")
			return 2
		}

		indDir, liveRepoDir := resolveEvalIndependentDirs(benchmarksDir)
		exportOpts := eval.IndependentBenchmarkOptions{
			SkipWorkflowAccuracy:  true,
			SkipCodingTaskQuality: true,
		}
		var (
			report    *eval.IndependentIntelligenceReport
			trustOpts eval.HumanEvalTrustOptions
			err       error
		)
		if *liveFlag {
			budgetUSD := *budgetUSDFlag
			if math.IsNaN(budgetUSD) || math.IsInf(budgetUSD, 0) || budgetUSD <= 0 {
				writeRedactedErrf(stderr, "eval human export error: --budget-usd must be finite positive (got %v)\n", budgetUSD)
				return 2
			}
			cfgPath := strings.TrimSpace(*cfgPathFlag)
			if !cfgVisited {
				cfgPath = config.DefaultConfigPath()
			}
			cfg, _, ok := validateLiveEvalConfigAndBudget(cfgPath, budgetUSD, budgetVisited, *enableLiveRunnerFlag, stderr)
			if !ok {
				return 1
			}
			trustOpts = eval.HumanEvalTrustOptions{
				Config:                    cfg,
				CandidateOperatorStateDir: strings.TrimSpace(*operatorStateDirFlag),
			}
			report, err = eval.RunLiveIndependentIntelligenceBenchmarkWithOptions(ctx, indDir, liveRepoDir, cfg, budgetUSD, exportOpts)
		} else {
			trustOpts, err = loadHumanEvalTrustOptions(*cfgPathFlag, cfgVisited, *operatorStateDirFlag)
			if err != nil {
				writeRedactedErrf(stderr, "eval human export error: %v\n", err)
				return 1
			}
			report, err = eval.RunIndependentIntelligenceBenchmarkWithOptions(ctx, indDir, liveRepoDir, exportOpts)
		}
		if err != nil {
			writeRedactedErrf(stderr, "eval human export error: %v\n", err)
			return 1
		}

		summary, err := eval.ExportHumanEvalBlindPacketsWithOptions(report, outDir, trustOpts)
		if err != nil {
			writeRedactedErrf(stderr, "eval human export error: %v\n", err)
			return 1
		}
		if *asJSON {
			b, err := json.MarshalIndent(summary, "", "  ")
			if err != nil {
				writeRedactedErrf(stderr, "eval human export error: encode JSON: %v\n", err)
				return 1
			}
			_, _ = fmt.Fprintln(stdout, string(b))
			return 0
		}
		writeRedactedf(stdout, "Human Eval Blind Packets Exported (%d packet(s))\n", summary.PacketsExported)
		writeRedactedf(stdout, "  BundleID: %s\n", summary.BundleID)
		writeRedactedf(stdout, "  OutDir:   %s\n", summary.OutDir)
		writeRedactedf(stdout, "  Arms:     %s\n", strings.Join(summary.ArmsIncluded, ", "))
		writeRedactedf(stdout, "  KeyMap:   %s\n", summary.KeyMapPath)
		writeRedactedf(stdout, "  Manifest: %s\n", summary.ExportManifestPath)
		writeRedactedf(stdout, "  Template: %s\n", summary.SubmissionTemplatePath)
		return 0

	case "attest":
		return runEvalHumanAttest(ctx, args[1:], stdin, stdout, stderr)

	case "import":
		fs := flag.NewFlagSet("eval human import", flag.ContinueOnError)
		var flagBuf bytes.Buffer
		fs.SetOutput(&flagBuf)
		fs.Usage = func() {}

		dirFlag := fs.String("dir", "", "Human evaluation directory containing packets/, sealed/, and submissions/")
		minRatersFlag := fs.Int("min-raters", 1, "Minimum distinct human evaluators expected for status=completed")
		cfgPathFlag := fs.String("config", "", "Path to operator config.yaml")
		operatorStateDirFlag := fs.String("operator-state-dir", "", "Optional operator state dir assertion (must match trusted operator config root)")
		asJSON := fs.Bool("json", false, "Output JSON HumanEvaluationReport")

		if err := fs.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				printEvalHumanUsage(stdout)
				return 0
			}
			if flagBuf.Len() > 0 {
				writeRedactedErr(stderr, flagBuf.String())
			} else {
				writeRedactedErrf(stderr, "eval human import error: %v\n", err)
			}
			return 2
		}
		if fs.NArg() > 0 {
			writeRedactedErrf(stderr, "eval human import error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
			return 2
		}
		var cfgVisited, opDirVisited bool
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "config":
				cfgVisited = true
			case "operator-state-dir":
				opDirVisited = true
			}
		})
		if opDirVisited && strings.TrimSpace(*operatorStateDirFlag) == "" {
			writeRedactedErr(stderr, "eval human import error: --operator-state-dir must not be empty\n")
			return 2
		}
		evalDir := strings.TrimSpace(*dirFlag)
		if evalDir == "" {
			writeRedactedErr(stderr, "eval human import error: --dir is required\n")
			return 2
		}
		if info, statErr := os.Stat(evalDir); statErr != nil || !info.IsDir() {
			writeRedactedErrf(stderr, "eval human import error: --dir %q does not exist or is not a directory\n", evalDir)
			return 2
		}
		if *minRatersFlag <= 0 {
			writeRedactedErrf(stderr, "eval human import error: --min-raters must be >= 1 (got %d)\n", *minRatersFlag)
			return 2
		}

		trustOpts, err := loadHumanEvalTrustOptions(*cfgPathFlag, cfgVisited, *operatorStateDirFlag)
		if err != nil {
			writeRedactedErrf(stderr, "eval human import error: %v\n", err)
			return 1
		}

		he, err := eval.ImportAndScoreHumanEvalWithOptions(evalDir, *minRatersFlag, trustOpts)
		if err != nil {
			writeRedactedErrf(stderr, "eval human import error: %v\n", err)
			return 1
		}
		if *asJSON {
			b, err := json.MarshalIndent(he, "", "  ")
			if err != nil {
				writeRedactedErrf(stderr, "eval human import error: encode JSON: %v\n", err)
				return 1
			}
			_, _ = fmt.Fprintln(stdout, string(b))
			return 0
		}
		writeRedacted(stdout, "Human Evaluation Unblinded Report\n")
		printHumanEvalSummary(stdout, "  ", " ", he)
		return 0

	default:
		writeRedactedErrf(stderr, "eval human error: unknown subcommand %q (expected export|attest|import)\n", args[0])
		return 2
	}
}

func runEvalHumanAttest(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}
	fs := flag.NewFlagSet("eval human attest", flag.ContinueOnError)
	var flagBuf bytes.Buffer
	fs.SetOutput(&flagBuf)
	fs.Usage = func() {}

	dirFlag := fs.String("dir", "", "Human evaluation directory containing submissions/")
	byFlag := fs.String("by", "", "Operator identifier attesting submission provenance")
	evaluatorsFlag := fs.String("evaluators", "", "Optional comma-separated roster of enrolled human evaluator IDs")
	notesFlag := fs.String("notes", "", "Optional attestation notes")
	cfgPathFlag := fs.String("config", "", "Path to operator config.yaml")
	operatorStateDirFlag := fs.String("operator-state-dir", "", "Optional operator state dir assertion (must match trusted operator config root)")
	asJSON := fs.Bool("json", false, "Output JSON HumanEvalOperatorAttestation")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printEvalHumanUsage(stdout)
			return 0
		}
		if flagBuf.Len() > 0 {
			writeRedactedErr(stderr, flagBuf.String())
		} else {
			writeRedactedErrf(stderr, "eval human attest error: %v\n", err)
		}
		return 2
	}
	if fs.NArg() > 0 {
		writeRedactedErrf(stderr, "eval human attest error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
		return 2
	}
	var cfgVisited, opDirVisited bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "config":
			cfgVisited = true
		case "operator-state-dir":
			opDirVisited = true
		}
	})
	if opDirVisited && strings.TrimSpace(*operatorStateDirFlag) == "" {
		writeRedactedErr(stderr, "eval human attest error: --operator-state-dir must not be empty\n")
		return 2
	}
	evalDir := strings.TrimSpace(*dirFlag)
	if evalDir == "" {
		writeRedactedErr(stderr, "eval human attest error: --dir is required\n")
		return 2
	}
	if info, statErr := os.Stat(evalDir); statErr != nil || !info.IsDir() {
		writeRedactedErrf(stderr, "eval human attest error: --dir %q does not exist or is not a directory\n", evalDir)
		return 2
	}
	attestedBy := strings.TrimSpace(*byFlag)
	if attestedBy == "" {
		writeRedactedErr(stderr, "eval human attest error: --by operator identifier is required\n")
		return 2
	}
	var enrolled []string
	if rawRoster := strings.TrimSpace(*evaluatorsFlag); rawRoster != "" {
		for _, part := range strings.Split(rawRoster, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				writeRedactedErr(stderr, "eval human attest error: --evaluators must not contain empty entries\n")
				return 2
			}
			enrolled = append(enrolled, trimmed)
		}
	}

	// Strictly human-only interactive terminal guard: fail closed immediately on non-TTY stdin
	// before touching operator state or writing attestation/receipt files.
	if !isInteractiveTerminal(stdin) {
		writeRedactedErr(stderr, "eval human attest error: crossverify eval human attest must be run interactively by a human operator in a terminal (TTY required)\n")
		return 1
	}
	if err := ctx.Err(); err != nil {
		return writePromptReadError(stderr, "eval human attest error", "cancelled", err)
	}

	trustOpts, err := loadHumanEvalTrustOptions(*cfgPathFlag, cfgVisited, *operatorStateDirFlag)
	if err != nil {
		writeRedactedErrf(stderr, "eval human attest error: %v\n", err)
		return 1
	}
	trustedRoot, err := eval.ResolveTrustedHumanEvalOperatorStateDir(trustOpts.Config)
	if err != nil {
		writeRedactedErrf(stderr, "eval human attest error: %v\n", err)
		return 1
	}
	if _, err := eval.ValidateOperatorStateDir(trustedRoot, trustOpts.CandidateOperatorStateDir, evalDir); err != nil {
		writeRedactedErrf(stderr, "eval human attest error: %v\n", err)
		return 1
	}

	// Prompt on stderr when --json is set so stdout stays pure machine-parseable JSON.
	promptOut := stdout
	if *asJSON {
		promptOut = stderr
	}
	writeRedacted(promptOut, "CrossVerify Human Evaluation Operator Attestation\n")
	writeRedactedf(promptOut, "  Directory:      %s\n", evalDir)
	writeRedactedf(promptOut, "  Operator:       %s\n", attestedBy)
	writeRedactedf(promptOut, "  OperatorState:  %s\n", trustedRoot)
	if len(enrolled) > 0 {
		writeRedactedf(promptOut, "  EnrolledRoster: %s\n", strings.Join(enrolled, ", "))
	}

	br := bufio.NewReader(stdin)
	line, readErr := readPromptLineCtx(ctx, `Confirm human evaluation intake attestation [type "ATTEST" or "yes"]: `, br, stdin, promptOut)
	if readErr != nil {
		return writePromptReadError(stderr, "eval human attest error", "failed to read confirmation", readErr)
	}
	reply := strings.TrimSpace(line)
	if !strings.EqualFold(reply, "yes") && !strings.EqualFold(reply, "y") && reply != "ATTEST" {
		writeRedactedErr(stderr, "eval human attest cancelled (confirmation did not match \"ATTEST\" or \"yes\").\n")
		return 1
	}

	att, attPath, receipt, receiptPath, err := eval.AttestHumanEvalSubmissions(evalDir, attestedBy, enrolled, *notesFlag, trustOpts)
	if err != nil {
		writeRedactedErrf(stderr, "eval human attest error: %v\n", err)
		return 1
	}
	if *asJSON {
		b, err := json.MarshalIndent(att, "", "  ")
		if err != nil {
			writeRedactedErrf(stderr, "eval human attest error: encode JSON: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, string(b))
		return 0
	}
	writeRedactedf(stdout, "Human Eval Operator Attestation Written (%d submission file(s))\n", len(att.SubmissionFilesSHA256))
	writeRedactedf(stdout, "  BundleID:   %s\n", receipt.BundleID)
	writeRedactedf(stdout, "  Path:       %s\n", attPath)
	writeRedactedf(stdout, "  Receipt:    %s\n", receiptPath)
	writeRedactedf(stdout, "  AttestedBy: %s\n", att.AttestedBy)
	writeRedactedf(stdout, "  AttestedAt: %s\n", att.AttestedAt)
	if len(att.EnrolledEvaluators) > 0 {
		writeRedactedf(stdout, "  Roster:     %s\n", strings.Join(att.EnrolledEvaluators, ", "))
	}
	return 0
}

type liveCodingEvalFlagBindings struct {
	authorizeLiveCoding       *bool
	hostModel                 *string
	reviewerModel             *string
	externalHostCommandMode   *bool
	allowUnmeteredHostCommand *bool
	externalHostCommand       multiStringFlag
	externalHostFamily        *string
	externalHostTimeout       *time.Duration
	allowUnconfined           *bool
	maxRepairIterations       *int
}

func registerLiveCodingOnlyFlags(fs *flag.FlagSet) *liveCodingEvalFlagBindings {
	b := &liveCodingEvalFlagBindings{}
	b.authorizeLiveCoding = fs.Bool("authorize-live-coding", false, "Explicitly authorize live coding agent E2E evaluation")
	b.hostModel = fs.String("host-model", "", "Host coding agent model alias from operator config")
	b.reviewerModel = fs.String("reviewer-model", "", "Distinct-family reviewer model alias from operator config")
	b.externalHostCommandMode = fs.Bool("external-host-command-mode", false, "Use an operator-supplied external host CLI command outside the budgeted suite contract")
	b.allowUnmeteredHostCommand = fs.Bool("allow-unmetered-host-command", false, "Acknowledge external host command spend is unmetered by the suite ledger")
	fs.Var(&b.externalHostCommand, "external-host-command", "Operator-supplied external host CLI command (space-separated, CSV, or repeatable argv flag)")
	b.externalHostFamily = fs.String("external-host-family", "", "Model family label for external host command cross-family enforcement")
	b.externalHostTimeout = fs.Duration("external-host-timeout", 0, "Wall-clock timeout for external host command phases")
	b.allowUnconfined = fs.Bool("allow-unconfined-eval-subprocesses", false, "Explicitly allow unconfined eval subprocess execution when no sandbox wrapper is configured")
	b.maxRepairIterations = fs.Int("max-repair-iterations", 2, "Maximum iterative failure-diagnosis/repair iterations per scenario")
	return b
}

func isLiveCodingOnlyFlagName(name string) bool {
	switch name {
	case "authorize-live-coding",
		"host-model",
		"reviewer-model",
		"external-host-command-mode",
		"allow-unmetered-host-command",
		"external-host-command",
		"external-host-family",
		"external-host-timeout",
		"allow-unconfined-eval-subprocesses",
		"max-repair-iterations":
		return true
	default:
		return false
	}
}

type liveCodingEvalParams struct {
	authorizeLiveCoding       bool
	enableLiveRunner          bool
	budgetUSD                 float64
	hostModel                 string
	reviewerModel             string
	externalHostCommandMode   bool
	allowUnmeteredHostCommand bool
	rawExternalHostCommand    []string
	externalHostFamily        string
	externalHostTimeout       time.Duration
	allowUnconfined           bool
	maxRepairIterations       int
	cfgPath                   string
	cfgVisited                bool
	asJSON                    bool
}

// parseExternalHostCommandFlags parses operator-supplied --external-host-command values.
// Supports repeated argv flags (each flag is one verbatim argv element), single CSV strings
// ("cmd,--arg,val"), and single space/quote-delimited command lines (preserving Windows
// backslashes outside \" escapes). Never reads commands from repo .crossverify.yaml.
func parseExternalHostCommandFlags(rawValues []string) ([]string, error) {
	if len(rawValues) == 0 {
		return nil, nil
	}
	if len(rawValues) > 1 {
		out := make([]string, len(rawValues))
		copy(out, rawValues)
		return out, nil
	}
	single := strings.TrimSpace(rawValues[0])
	if single == "" {
		return nil, nil
	}
	if strings.Contains(single, ",") && !strings.ContainsAny(single, `"'`) {
		fields := strings.Fields(single)
		if !strings.ContainsAny(single, " \t\r\n") || (len(fields) > 0 && strings.HasSuffix(fields[0], ",")) {
			parts := strings.Split(single, ",")
			out := make([]string, 0, len(parts))
			for _, part := range parts {
				trimmed := strings.TrimSpace(part)
				if trimmed != "" {
					out = append(out, trimmed)
				}
			}
			return out, nil
		}
	}
	return splitExternalCommandLine(single)
}

func splitExternalCommandLine(raw string) ([]string, error) {
	var (
		args    []string
		cur     strings.Builder
		quote   byte
		inToken bool
	)
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		switch {
		case quote == '\'':
			if ch == '\'' {
				quote = 0
			} else {
				cur.WriteByte(ch)
			}
		case quote == '"':
			if ch == '"' {
				quote = 0
			} else if ch == '\\' && i+1 < len(raw) && raw[i+1] == '"' {
				cur.WriteByte('"')
				i++
			} else {
				cur.WriteByte(ch)
			}
		default:
			switch ch {
			case ' ', '\t', '\r', '\n':
				if inToken {
					args = append(args, cur.String())
					cur.Reset()
					inToken = false
				}
			case '"', '\'':
				quote = ch
				inToken = true
			default:
				cur.WriteByte(ch)
				inToken = true
			}
		}
	}
	if quote != 0 {
		return nil, errors.New("unterminated quote in --external-host-command")
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args, nil
}

func executeLiveCodingEval(ctx context.Context, cmdLabel string, params liveCodingEvalParams, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}
	if params.maxRepairIterations < 0 {
		writeRedactedErrf(stderr, "%s error: --max-repair-iterations must be >= 0 (got %d)\n", cmdLabel, params.maxRepairIterations)
		return 2
	}
	externalHostCmd, parseErr := parseExternalHostCommandFlags(params.rawExternalHostCommand)
	if parseErr != nil {
		writeRedactedErrf(stderr, "%s error: %v\n", cmdLabel, parseErr)
		return 2
	}

	cfgPath := strings.TrimSpace(params.cfgPath)
	if !params.cfgVisited {
		cfgPath = config.DefaultConfigPath()
	}
	// Load strictly from resolved operator config (NO repo .crossverify.yaml workspace override).
	cfg, cfgErr := config.Load(cfgPath)
	if cfgErr != nil {
		cfg = nil
	}

	var sandboxWrapper []string
	allowUnconfined := params.allowUnconfined
	if cfg != nil {
		sandboxWrapper = cfg.Autonomy.ExecSandboxWrapper
		allowUnconfined = allowUnconfined || cfg.Autonomy.AllowUnconfinedTestSubprocesses
	}

	opts := eval.LiveCodingEvalOptions{
		AuthorizeLiveCoding:         params.authorizeLiveCoding,
		EnableLiveRunner:            params.enableLiveRunner,
		BudgetUSD:                   params.budgetUSD,
		HostModelAlias:              strings.TrimSpace(params.hostModel),
		ReviewerModelAlias:          strings.TrimSpace(params.reviewerModel),
		Config:                      cfg,
		ExternalHostCommandMode:     params.externalHostCommandMode,
		AllowUnmeteredHostCommand:   params.allowUnmeteredHostCommand,
		ExternalHostCommand:         externalHostCmd,
		ExternalHostFamily:          strings.TrimSpace(params.externalHostFamily),
		ExternalHostTimeout:         params.externalHostTimeout,
		AllowUnconfinedSubprocesses: allowUnconfined,
		SandboxWrapper:              sandboxWrapper,
		ExecutionMode:               eval.LiveCodingExecutionModeLiveProvider,
		MaxRepairIterations:         params.maxRepairIterations,
	}

	rep, err := eval.RunLiveCodingEval(ctx, opts)
	if err != nil {
		writeRedactedErrf(stderr, "%s error: %v\n", cmdLabel, err)
		return 1
	}
	if rep == nil {
		writeRedactedErrf(stderr, "%s error: live coding evaluator returned empty report\n", cmdLabel)
		return 1
	}
	if cfgErr != nil && cfg == nil && rep.Status == eval.LiveCodingStatusDenied && !rep.Executed &&
		strings.Contains(rep.DenialReason, "operator config") && (params.cfgVisited || !errors.Is(cfgErr, os.ErrNotExist)) {
		rep.DenialReason = fmt.Sprintf("load operator config %s: %v", cfgPath, cfgErr)
	}

	if params.asJSON {
		b, jerr := json.MarshalIndent(rep, "", "  ")
		if jerr != nil {
			writeRedactedErrf(stderr, "%s error: encode report: %v\n", cmdLabel, jerr)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, string(b))
	} else {
		writeRedacted(stdout, eval.FormatLiveCodingEvalText(rep))
	}

	if rep.Status == eval.LiveCodingStatusDenied ||
		rep.Status == eval.LiveCodingStatusFailed ||
		rep.Status == eval.LiveCodingStatusCancelled ||
		!rep.Passed {
		return 1
	}
	return 0
}

func runEvalCodingLive(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}
	fs := flag.NewFlagSet("eval coding-live", flag.ContinueOnError)
	var flagBuf bytes.Buffer
	fs.SetOutput(&flagBuf)
	fs.Usage = func() {}

	liveCodingFlags := registerLiveCodingOnlyFlags(fs)
	enableLiveRunnerFlag := fs.Bool("enable-live-runner", false, "Explicitly authorize outbound live provider calls")
	budgetUSDFlag := fs.Float64("budget-usd", 0, "Explicit positive finite USD suite budget cap")
	cfgPathFlag := fs.String("config", "", "Path to operator config.yaml (defaults to CROSSVERIFY_CONFIG or standard path)")
	asJSON := fs.Bool("json", false, "Output indented JSON LiveCodingEvalReport")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printEvalCodingLiveUsage(stdout)
			return 0
		}
		if flagBuf.Len() > 0 {
			writeRedactedErr(stderr, flagBuf.String())
		} else {
			writeRedactedErrf(stderr, "eval coding-live error: %v\n", err)
		}
		return 2
	}
	if fs.NArg() > 0 {
		writeRedactedErrf(stderr, "eval coding-live error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
		return 2
	}

	var cfgVisited bool
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "config" {
			cfgVisited = true
		}
	})
	if cfgVisited && strings.TrimSpace(*cfgPathFlag) == "" {
		writeRedactedErr(stderr, "eval coding-live error: --config must not be empty\n")
		return 2
	}

	return executeLiveCodingEval(ctx, "eval coding-live", liveCodingEvalParams{
		authorizeLiveCoding:       *liveCodingFlags.authorizeLiveCoding,
		enableLiveRunner:          *enableLiveRunnerFlag,
		budgetUSD:                 *budgetUSDFlag,
		hostModel:                 *liveCodingFlags.hostModel,
		reviewerModel:             *liveCodingFlags.reviewerModel,
		externalHostCommandMode:   *liveCodingFlags.externalHostCommandMode,
		allowUnmeteredHostCommand: *liveCodingFlags.allowUnmeteredHostCommand,
		rawExternalHostCommand:    liveCodingFlags.externalHostCommand,
		externalHostFamily:        *liveCodingFlags.externalHostFamily,
		externalHostTimeout:       *liveCodingFlags.externalHostTimeout,
		allowUnconfined:           *liveCodingFlags.allowUnconfined,
		maxRepairIterations:       *liveCodingFlags.maxRepairIterations,
		cfgPath:                   *cfgPathFlag,
		cfgVisited:                cfgVisited,
		asJSON:                    *asJSON,
	}, stdout, stderr)
}

func runEval(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(args) > 0 && strings.EqualFold(strings.TrimSpace(args[0]), "human") {
		return runEvalHuman(ctx, args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && strings.EqualFold(strings.TrimSpace(args[0]), "coding-live") {
		return runEvalCodingLive(ctx, args[1:], stdout, stderr)
	}

	fs := flag.NewFlagSet("eval", flag.ContinueOnError)
	var flagBuf bytes.Buffer
	fs.SetOutput(&flagBuf)
	fs.Usage = func() {}

	benchmarksDirFlag := fs.String("benchmarks-dir", "testdata/benchmarks", "Path to curated benchmark archetypes directory")
	phase5Flag := fs.Bool("phase5", true, "Run full Phase 5 12-dimension engineering quality suite")
	liveFlag := fs.Bool("live", false, "Run live provider benchmark (fail-closed if unavailable)")
	liveCodingFlag := fs.Bool("live-coding", false, "Run live coding agent 10-stage E2E evaluation (same as 'crossverify eval coding-live')")
	liveCodingFlags := registerLiveCodingOnlyFlags(fs)
	enableLiveRunnerFlag := fs.Bool("enable-live-runner", false, "Explicitly authorize live provider calls for --live or --live-coding")
	budgetUSDFlag := fs.Float64("budget-usd", 1.0, "Positive finite USD budget cap")
	cfgPathFlag := fs.String("config", "", "Path to config.yaml (defaults to CROSSVERIFY_CONFIG or standard path)")
	humanEvalDirFlag := fs.String("human-eval-dir", "", "Optional directory with blind human evaluation submissions")
	operatorStateDirFlag := fs.String("operator-state-dir", "", "Optional operator state dir assertion (must match trusted operator config root)")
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

	var benchmarksDirVisited, budgetVisited, cfgVisited, humanEvalVisited, opDirVisited bool
	var firstLiveCodingOnlyFlag string
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "benchmarks-dir":
			benchmarksDirVisited = true
		case "budget-usd":
			budgetVisited = true
		case "config":
			cfgVisited = true
		case "human-eval-dir":
			humanEvalVisited = true
		case "operator-state-dir":
			opDirVisited = true
		default:
			if isLiveCodingOnlyFlagName(f.Name) && firstLiveCodingOnlyFlag == "" {
				firstLiveCodingOnlyFlag = f.Name
			}
		}
	})

	if cfgVisited && strings.TrimSpace(*cfgPathFlag) == "" {
		writeRedactedErr(stderr, "eval error: --config must not be empty\n")
		return 2
	}

	if *liveCodingFlag {
		if *liveFlag {
			writeRedactedErr(stderr, "eval error: --live-coding cannot be combined with --live\n")
			return 2
		}
		if humanEvalVisited || opDirVisited {
			writeRedactedErr(stderr, "eval error: --live-coding cannot be combined with --human-eval-dir or --operator-state-dir\n")
			return 2
		}
		codingBudget := 0.0
		if budgetVisited {
			codingBudget = *budgetUSDFlag
		}
		return executeLiveCodingEval(ctx, "eval --live-coding", liveCodingEvalParams{
			authorizeLiveCoding:       *liveCodingFlags.authorizeLiveCoding,
			enableLiveRunner:          *enableLiveRunnerFlag,
			budgetUSD:                 codingBudget,
			hostModel:                 *liveCodingFlags.hostModel,
			reviewerModel:             *liveCodingFlags.reviewerModel,
			externalHostCommandMode:   *liveCodingFlags.externalHostCommandMode,
			allowUnmeteredHostCommand: *liveCodingFlags.allowUnmeteredHostCommand,
			rawExternalHostCommand:    liveCodingFlags.externalHostCommand,
			externalHostFamily:        *liveCodingFlags.externalHostFamily,
			externalHostTimeout:       *liveCodingFlags.externalHostTimeout,
			allowUnconfined:           *liveCodingFlags.allowUnconfined,
			maxRepairIterations:       *liveCodingFlags.maxRepairIterations,
			cfgPath:                   *cfgPathFlag,
			cfgVisited:                cfgVisited,
			asJSON:                    *asJSON,
		}, stdout, stderr)
	}
	if firstLiveCodingOnlyFlag != "" {
		writeRedactedErrf(stderr, "eval error: --%s requires --live-coding (or use 'crossverify eval coding-live')\n", firstLiveCodingOnlyFlag)
		return 2
	}

	// Validate numeric budget strictly before touching config, filesystem, or network.
	budgetUSD := *budgetUSDFlag
	if math.IsNaN(budgetUSD) || math.IsInf(budgetUSD, 0) || budgetUSD <= 0 {
		writeRedactedErrf(stderr, "eval error: --budget-usd must be a finite positive number (got %v)\n", budgetUSD)
		return 2
	}

	operatorStateDir := strings.TrimSpace(*operatorStateDirFlag)
	if opDirVisited && operatorStateDir == "" {
		writeRedactedErr(stderr, "eval error: --operator-state-dir must not be empty\n")
		return 2
	}

	humanEvalDir := strings.TrimSpace(*humanEvalDirFlag)
	if humanEvalVisited {
		if humanEvalDir == "" {
			writeRedactedErr(stderr, "eval error: --human-eval-dir must not be empty\n")
			return 2
		}
		if info, statErr := os.Stat(humanEvalDir); statErr != nil || !info.IsDir() {
			writeRedactedErrf(stderr, "eval error: --human-eval-dir %q does not exist or is not a directory\n", humanEvalDir)
			return 2
		}
	}
	if !*liveFlag && !*phase5Flag && humanEvalDir != "" {
		writeRedactedErr(stderr, "eval error: --human-eval-dir cannot be combined with offline --phase5=false (--human-eval-dir attaches unblinded human evaluation scores to the Phase 5 or --live independent benchmark report, not the 7-archetype replay report)\n")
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
		return runEvalLive(ctx, cfgPath, benchmarksDir, humanEvalDir, operatorStateDir, budgetUSD, budgetVisited, *enableLiveRunnerFlag, *asJSON, stdout, stderr)
	}

	info, statErr := os.Stat(benchmarksDir)
	if statErr != nil || !info.IsDir() {
		writeRedactedErrf(stderr, "eval error: --benchmarks-dir %q does not exist or is not a directory\n", benchmarksDir)
		return 2
	}

	if *phase5Flag {
		var preverifiedHE *eval.HumanEvaluationReport
		if humanEvalDir != "" || operatorStateDir != "" {
			trustOpts, terr := loadHumanEvalTrustOptions(*cfgPathFlag, cfgVisited, operatorStateDir)
			if terr != nil {
				writeRedactedErrf(stderr, "eval error: %v\n", terr)
				return 1
			}
			he, herr := eval.ImportAndScoreHumanEvalWithOptions(humanEvalDir, 1, trustOpts)
			if herr != nil {
				writeRedactedErrf(stderr, "eval error: %v\n", herr)
				return 1
			}
			preverifiedHE = he
		}
		report, err := eval.RunPhase5EngineeringQualityBenchmark(ctx, benchmarksDir)
		if err != nil {
			writeRedactedErrf(stderr, "eval error: %v\n", err)
			return 1
		}
		if preverifiedHE != nil && report.Independent != nil {
			report.Independent.HumanEvaluation = preverifiedHE
			eval.RefreshIndependentReportProvenance(report.Independent)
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
		writeRedactedf(w, "  Omission recall:  %.3f  Functional recall: %.3f  Implicit recall: %s  Arch recall: %.3f  Arch prec: %.3f\n",
			ind.RequirementOmissionRecall, ind.FunctionalCompletenessRecall,
			formatApplicableMetric(ind.ImplicitGapRecall, ind.ImplicitGapApplicable),
			ind.ArchitectureInsightQuality, ind.ArchitectureInsightPrecision)
		writeRedactedf(w, "  Useful precision: %.3f  Acceptance rate:   %.3f  False pos:    %.3f  Blast prec: %s\n",
			ind.UsefulRecommendationPrecision, ind.RecommendationAcceptanceRate, ind.FalsePositiveRate,
			formatApplicableMetric(ind.BlastRadiusPrecision, ind.BlastRadiusPrecisionApplicable))
		writeRedactedf(w, "  Evidence acc:     %.3f  Regression detect: %.3f  FP=%d FN=%d  Cost: $%.4f  Latency: %dms\n",
			ind.EvidenceAccuracy, ind.RegressionDetectionRate, ind.FindingLevelFPCount, ind.FindingLevelFNCount, ind.TotalCostUSD, ind.TotalLatencyMs)
		if ind.CuratedFixtures != nil || ind.ExternalRepos != nil || ind.LiveInternalRepos != nil {
			writeRedacted(w, "  Separated Static Cohorts (disjoint):\n")
			printIndependentCohortSummary(w, "CuratedFixtures", ind.CuratedFixtures)
			printIndependentCohortSummary(w, "ExternalRepos", ind.ExternalRepos)
			printIndependentCohortSummary(w, "LiveInternalRepos", ind.LiveInternalRepos)
		}
		if cl := ind.CrossLanguageQuality; cl != nil {
			writeRedactedf(w, "  Cross-language:   semantic_coverage=%.3f  service_edge_applicable=%t  service_edge_recall=%.3f\n",
				cl.SemanticExtractorCoverage, cl.CrossLanguageServiceEdgeApplicable, cl.CrossLanguageServiceEdgeRecall)
		}
		if wf := ind.WorkflowAccuracy; wf != nil {
			printWorkflowAccuracySummary(w, "  ", wf)
		}
		if cq := ind.CodingTaskQuality; cq != nil {
			printCodingQualitySummary(w, "  ", cq)
		}
		if ma := ind.ModelAssisted; ma != nil {
			if ma.Executed {
				writeRedactedf(w, "  ModelAssisted:    executed=%t action=%s stop=%s bound_violated=%t regression_paired_applicable=%t cost=$%.4f uncertain=$%.4f\n",
					ma.Executed, ma.ExercisedAction, ma.StopReason, ma.BoundViolated, ma.RegressionPairedApplicable, ma.TotalCostUSD, ma.UncertainCostUSD)
			} else {
				writeRedactedf(w, "  ModelAssisted:    executed=%t skip_reason=%s regression_paired_applicable=%t\n",
					ma.Executed, ma.SkipReason, ma.RegressionPairedApplicable)
			}
			printArmSummaryLine(w, "    SingleModel", ma.SingleModel)
			printArmSummaryLine(w, "    MultiModel ", ma.MultiModel)
		}
		if he := ind.HumanEvaluation; he != nil {
			printHumanEvalSummary(w, "  ", "  ", he)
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

func printWorkflowAccuracySummary(w io.Writer, indent string, wf *eval.BusinessWorkflowAccuracyReport) {
	if w == nil || wf == nil {
		return
	}
	a := wf.Aggregate
	writeRedactedf(w, "%sWorkflowAccuracy: cases=%d (ext=%d) prec=%s recall_all=%s recall_eval=%s fpr=%s abstentions=%d absence_confirmed_violations=%d\n",
		indent,
		a.TotalCases,
		a.ExternalOSSSlicesEvaluated,
		formatApplicableMetric(a.Precision, a.PrecisionApplicable),
		formatApplicableMetric(a.RecallOverAllPositives, a.RecallAllApplicable),
		formatApplicableMetric(a.RecallOverEvaluatedPositives, a.RecallEvaluatedApplicable),
		formatApplicableMetric(a.FalsePositiveRate, a.FPRApplicable),
		a.AbstentionCount,
		a.AbsenceConfirmedViolations,
	)
}

func printCodingQualitySummary(w io.Writer, indent string, cq *eval.CodingTaskQualityReport) {
	if w == nil || cq == nil {
		return
	}
	writeRedactedf(w, "%sCodingTaskQuality: verified=%d/%d (evaluated=%d) milestones=%.3f test_delta=%+d minimality=%.3f reg_rate=%.3f neg_caught=%t scripted_reviewer_offline=%t\n",
		indent,
		cq.TasksVerified,
		cq.PositiveTasksTotal,
		cq.TasksEvaluated,
		cq.MilestoneCompletenessRate,
		cq.TestPassDelta,
		cq.PatchMinimalityScore,
		cq.PostFixRegressionRate,
		cq.NegativeControlCaught,
		cq.ScriptedReviewerOffline,
	)
}

func printArmSummaryLine(w io.Writer, label string, arm *eval.ArmBenchmarkSummary) {
	if w == nil || arm == nil {
		return
	}
	if !arm.Executed {
		writeRedactedf(w, "%s: executed=false skip_reason=%s\n", label, arm.SkipReason)
		return
	}
	writeRedactedf(w, "%s: executed=true depth=%s max_calls=%d qualified=%d disqualified=%d skipped=%d cost=$%.4f latency=%dms\n",
		label, arm.ReasoningDepth, arm.MaxModelCalls,
		len(arm.QualifiedProjectIDs), len(arm.DisqualifiedProjectIDs), len(arm.SkippedProjectIDs),
		arm.TotalCostUSD, arm.TotalLatencyMs)
}

func printPairedDeltaLine(w io.Writer, label string, d *eval.BenchmarkDeltaSummary) {
	if w == nil || d == nil {
		return
	}
	writeRedactedf(w, "%s (%d project(s)): omission=%+.3f func=%+.3f impl=%+.3f arch=%+.3f useful=%+.3f fpr=%+.3f unique_over_single=%d disagreements=%d cost=$%+.4f\n",
		label, d.PairedProjectCount,
		d.RequirementOmissionRecallDelta, d.FunctionalCompletenessRecallDelta,
		d.ImplicitGapRecallDelta, d.ArchitectureInsightQualityDelta,
		d.UsefulRecommendationPrecisionDelta, d.FalsePositiveRateDelta,
		d.UniqueFindingsOverSingle, d.ConsensusDisagreementCount, d.AdditionalCostUSD)
}

func printHumanEvalSummary(w io.Writer, indent, sep string, he *eval.HumanEvaluationReport) {
	if w == nil || he == nil {
		return
	}
	if !he.Executed {
		writeRedactedf(w, "%sHumanEvaluation:%sexecuted=%t status=%s\n", indent, sep, he.Executed, he.Status)
		return
	}
	writeRedactedf(w, "%sHumanEvaluation:%sexecuted=%t status=%s provenance=%s attested_by=%s attested_at=%s roster=%t evaluators=%d submissions=%d rated_items=%d logged_fn=%d useful=%s missed_req=%s arch=%s func=%s fpr=%s dev_accept=%s inter_rater=%s digest=%s\n",
		indent, sep, he.Executed, he.Status, he.ProvenanceMode, he.AttestedBy, he.AttestedAt, he.EnrolledRosterUsed,
		he.UniqueEvaluators, he.SubmissionsCount,
		he.TotalRatedItems, he.HumanLoggedFNCount,
		formatApplicableMetric(he.UsefulRecommendationPrecision, he.UsefulRecommendationPrecisionApplicable),
		formatApplicableMetric(he.MissedRequirementRate, he.MissedRequirementRateApplicable),
		formatApplicableMetric(he.ArchitectureInsightQuality, he.ArchitectureInsightQualityApplicable),
		formatApplicableMetric(he.FunctionalImprovementValue, he.FunctionalImprovementValueApplicable),
		formatApplicableMetric(he.FalsePositiveRate, he.FalsePositiveRateApplicable),
		formatApplicableMetric(he.DeveloperAcceptanceRate, he.DeveloperAcceptanceRateApplicable),
		formatApplicableMetric(he.InterRaterAgreement, he.InterRaterAgreementApplicable),
		he.SubmissionSetDigest)
}

func formatApplicableMetric(val float64, applicable bool) string {
	if !applicable {
		return "n/a"
	}
	return fmt.Sprintf("%.3f", val)
}

func printIndependentCohortSummary(w io.Writer, label string, s *eval.IndependentMetricSummary) {
	if w == nil || s == nil {
		return
	}
	if s.ProjectCount == 0 {
		writeRedactedf(w, "    %-18s (0 project(s)): omission=n/a func=n/a arch=n/a arch_prec=n/a blast=n/a useful=n/a accept=n/a fpr=n/a ev=n/a reg=n/a\n", label)
		return
	}
	writeRedactedf(w, "    %-18s (%d project(s)): omission=%s func=%s arch=%.3f arch_prec=%s blast=%.3f useful=%.3f accept=%.3f fpr=%.3f ev=%.3f reg=%s\n",
		label,
		s.ProjectCount,
		formatApplicableMetric(s.RequirementOmissionRecall, s.OmissionApplicable),
		formatApplicableMetric(s.FunctionalCompletenessRecall, s.FunctionalApplicable),
		s.ArchitectureInsightQuality,
		formatApplicableMetric(s.ArchitectureInsightPrecision, s.ArchPrecisionApplicable),
		s.BlastRadiusRecall,
		s.UsefulRecommendationPrecision,
		s.RecommendationAcceptanceRate,
		s.FalsePositiveRate,
		s.EvidenceAccuracy,
		formatApplicableMetric(s.RegressionDetectionRate, s.RegressionApplicable),
	)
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
