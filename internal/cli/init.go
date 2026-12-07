package cli

import (
	"errors"
	"flag"
	"io"
	"math"
	"os"
	"strings"

	"crossverify/internal/config"
	"crossverify/internal/types"
)

func defaultPassTTLForMode(mode string) int {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case config.GitPolicyModeProtected, config.GitPolicyModeAdvisory:
		return config.DefaultProtectedPassTTLMinutes
	default:
		return config.DefaultLegacyPassTTLMinutes
	}
}

type initOptions struct {
	gitMode              string
	autonomyMode         string
	allowWrites          bool
	allowUnconfinedTests bool
	restrictedPaths      []string
	adaptiveReasoning    *bool
	projectBudgetUSD     *float64
}

func buildFreshRawConfigWithOptions(opts initOptions) *config.RawConfig {
	fresh := config.DefaultFreshConfig()
	gp := config.DefaultFreshGitPolicy()
	gp.Mode = opts.gitMode
	gp.PassTTLMinutes = defaultPassTTLForMode(opts.gitMode)
	gp.HumanApprovalTTLMinutes = config.DefaultHumanApprovalTTLMinutes

	ac := config.DefaultAutonomyConfig()
	ac.Mode = opts.autonomyMode
	ac.AllowWrites = opts.allowWrites
	ac.AllowUnconfinedTestSubprocesses = opts.allowUnconfinedTests
	if len(opts.restrictedPaths) > 0 {
		ac.RestrictedPaths = append([]string(nil), opts.restrictedPaths...)
	}

	defaults := fresh.Defaults
	adaptiveEnabled := opts.autonomyMode != config.AutonomyModeAdvisory
	if opts.adaptiveReasoning != nil {
		adaptiveEnabled = *opts.adaptiveReasoning
	}
	defaults.AdaptiveProjectReasoning = config.BoolPtr(adaptiveEnabled)
	if opts.projectBudgetUSD != nil {
		b := *opts.projectBudgetUSD
		if b == 0 {
			b = 0
		}
		defaults.ProjectReasoningBudgetUSD = b
	} else if !adaptiveEnabled {
		defaults.ProjectReasoningBudgetUSD = 0
	} else {
		defaults.ProjectReasoningBudgetUSD = config.DefaultFreshProjectReasoningBudgetUSD
	}

	return &config.RawConfig{
		Magpie:    fresh.Magpie,
		Providers: fresh.Providers,
		Defaults:  defaults,
		GitPolicy: gp,
		Autonomy:  ac,
		Models:    []types.ModelConfig{},
	}
}

func buildFreshRawConfig(mode, autonomyMode string) *config.RawConfig {
	return buildFreshRawConfigWithOptions(initOptions{
		gitMode:      mode,
		autonomyMode: autonomyMode,
	})
}

func runInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	cfgPathFlag := fs.String("config", "", "Path to config.yaml (defaults to CROSSVERIFY_CONFIG or standard path)")
	modeFlag := fs.String("mode", config.GitPolicyModeProtected, "Git policy mode (protected|legacy|advisory|strict)")
	workingModeFlag := fs.String("working-mode", "", "Working mode: read-only, collaborative, or autonomous")
	autonomyFlag := fs.String("autonomy", config.AutonomyModeCollaborative, "Autonomy mode alias (advisory|collaborative|autonomous)")
	allowWritesFlag := fs.Bool("allow-writes", false, "Explicit operator opt-in enabling staged scoped edits and local tests in collaborative/autonomous mode")
	allowUnconfinedTestsFlag := fs.Bool("allow-unconfined-tests", false, "Explicit operator opt-in allowing unconfined staged test subprocesses when exec_sandbox_wrapper is unset")
	restrictedPathsFlag := fs.String("restricted-paths", "", "Comma-separated workspace-relative path/glob patterns that always require confirmation")
	adaptiveReasoningFlag := fs.Bool("adaptive-reasoning", true, "Enable task-gated adaptive multi-model project reasoning (defaults true for collaborative/autonomous, false for read-only)")
	projectBudgetFlag := fs.Float64("project-budget-usd", config.DefaultFreshProjectReasoningBudgetUSD, "Per-request adaptive project reasoning USD cap (0 disables automatic cap)")
	forceFlag := fs.Bool("force", false, "Overwrite existing config.yaml if it already exists")
	if err := parseFlagSetRedacted(fs, args, stderr); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		writeRedactedErrf(stderr, "init error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
		return 2
	}

	workingModeVisited := false
	autonomyVisited := false
	adaptiveVisited := false
	projectBudgetVisited := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "working-mode":
			workingModeVisited = true
		case "autonomy":
			autonomyVisited = true
		case "adaptive-reasoning":
			adaptiveVisited = true
		case "project-budget-usd":
			projectBudgetVisited = true
		}
	})

	mode, err := config.ValidateGitPolicyMode(*modeFlag)
	if err != nil {
		writeRedactedErrf(stderr, "init error: %v\n", err)
		return 2
	}
	if mode == "" {
		writeRedactedErrf(stderr, "init error: --mode must not be empty (allowed: %s, %s, %s, %s)\n",
			config.GitPolicyModeProtected, config.GitPolicyModeLegacy, config.GitPolicyModeAdvisory, config.GitPolicyModeStrict)
		return 2
	}

	var autonomyMode string
	if workingModeVisited {
		wm, werr := config.NormalizeWorkingMode(*workingModeFlag)
		if werr != nil {
			writeRedactedErrf(stderr, "init error: %v\n", werr)
			return 2
		}
		if wm == "" {
			writeRedactedErrf(stderr, "init error: --working-mode must not be empty (allowed: %s, %s, %s)\n",
				config.WorkingModeReadOnly, config.WorkingModeCollaborative, config.WorkingModeAutonomous)
			return 2
		}
		autonomyMode = wm
		if autonomyVisited {
			am, aerr := config.ValidateAutonomyMode(*autonomyFlag)
			if aerr != nil {
				writeRedactedErrf(stderr, "init error: %v\n", aerr)
				return 2
			}
			if am == "" {
				writeRedactedErrf(stderr, "init error: --autonomy must not be empty (allowed: %s, %s, %s)\n",
					config.AutonomyModeAdvisory, config.AutonomyModeCollaborative, config.AutonomyModeAutonomous)
				return 2
			}
			if am != wm {
				writeRedactedErrf(stderr, "init error: conflicting --working-mode (%q -> %s) and --autonomy (%q)\n", *workingModeFlag, wm, *autonomyFlag)
				return 2
			}
		}
	} else {
		am, aerr := config.ValidateAutonomyMode(*autonomyFlag)
		if aerr != nil {
			writeRedactedErrf(stderr, "init error: %v\n", aerr)
			return 2
		}
		if am == "" {
			writeRedactedErrf(stderr, "init error: --autonomy must not be empty (allowed: %s, %s, %s)\n",
				config.AutonomyModeAdvisory, config.AutonomyModeCollaborative, config.AutonomyModeAutonomous)
			return 2
		}
		autonomyMode = am
	}

	if autonomyMode == config.AutonomyModeAdvisory && (*allowWritesFlag || *allowUnconfinedTestsFlag) {
		writeRedactedErr(stderr, "init error: --allow-writes and --allow-unconfined-tests cannot be enabled in Read-only (advisory) mode\n")
		return 2
	}

	var restrictedPaths []string
	if strings.TrimSpace(*restrictedPathsFlag) != "" {
		for _, part := range strings.Split(*restrictedPathsFlag, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				writeRedactedErr(stderr, "init error: --restricted-paths must not contain empty patterns\n")
				return 2
			}
			restrictedPaths = append(restrictedPaths, trimmed)
		}
	}

	var adaptiveOpt *bool
	if adaptiveVisited {
		adaptiveOpt = config.BoolPtr(*adaptiveReasoningFlag)
	}
	var projectBudgetOpt *float64
	if projectBudgetVisited {
		if math.IsNaN(*projectBudgetFlag) || math.IsInf(*projectBudgetFlag, 0) || *projectBudgetFlag < 0 {
			writeRedactedErr(stderr, "init error: --project-budget-usd must be finite and >= 0\n")
			return 2
		}
		v := *projectBudgetFlag
		projectBudgetOpt = &v
	}

	raw := buildFreshRawConfigWithOptions(initOptions{
		gitMode:              mode,
		autonomyMode:         autonomyMode,
		allowWrites:          *allowWritesFlag,
		allowUnconfinedTests: *allowUnconfinedTestsFlag,
		restrictedPaths:      restrictedPaths,
		adaptiveReasoning:    adaptiveOpt,
		projectBudgetUSD:     projectBudgetOpt,
	})
	if verr := config.Validate(&config.Config{
		Defaults:  raw.Defaults,
		GitPolicy: raw.GitPolicy,
		Autonomy:  raw.Autonomy,
	}); verr != nil {
		writeRedactedErrf(stderr, "init error: %v\n", verr)
		return 2
	}

	cfgPath := strings.TrimSpace(*cfgPathFlag)
	if cfgPath == "" {
		cfgPath = config.DefaultConfigPath()
	}

	if linfo, lerr := os.Lstat(cfgPath); lerr == nil {
		if linfo.IsDir() {
			writeRedactedErrf(stderr, "init error: target config path %s is a directory\n", cfgPath)
			return 1
		}
		if sinfo, serr := os.Stat(cfgPath); serr == nil && sinfo.IsDir() {
			writeRedactedErrf(stderr, "init error: target config path %s is a directory\n", cfgPath)
			return 1
		}
		if !*forceFlag {
			writeRedactedErrf(stderr, "init error: config already exists at %s (re-run with --force to overwrite)\n", cfgPath)
			return 1
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		writeRedactedErrf(stderr, "init error: inspect %s: %v\n", cfgPath, lerr)
		return 1
	}

	if err := config.Save(cfgPath, raw); err != nil {
		writeRedactedErrf(stderr, "init error: save config %s: %v\n", cfgPath, err)
		return 1
	}

	writeRedactedf(stdout, "Initialized CrossVerify config: %s\n", cfgPath)
	writeRedactedf(stdout, "  Working mode: %s\n", config.WorkingModeDisplayName(raw.Autonomy))
	writeRedactedf(stdout, "  Git policy:   mode=%s, protected_branches=%s, pass_ttl=%dm, human_approval_ttl=%dm\n",
		raw.GitPolicy.Mode,
		strings.Join(raw.GitPolicy.ProtectedBranches, ","),
		raw.GitPolicy.PassTTLMinutes,
		raw.GitPolicy.HumanApprovalTTLMinutes,
	)
	autonomyLine := "  Autonomy:     mode=%s, allow_writes=%t, allow_unconfined_test_subprocesses=%t\n"
	writeRedactedf(stdout, autonomyLine, raw.Autonomy.Mode, raw.Autonomy.AllowWrites, raw.Autonomy.AllowUnconfinedTestSubprocesses)
	writeRedactedf(stdout, "  Reasoning:    adaptive_project_reasoning=%t, project_reasoning_budget_usd=%.2f\n",
		raw.Defaults.EffectiveAdaptiveProjectReasoning(), raw.Defaults.ProjectReasoningBudgetUSD)
	if len(raw.Autonomy.RestrictedPaths) > 0 {
		writeRedactedf(stdout, "  Restricted:   %s\n", strings.Join(raw.Autonomy.RestrictedPaths, ", "))
	}
	writeRedactedf(stdout, "  Policy info:  %s\n", config.ExplainAutonomyPolicy(raw.Autonomy))
	writeRedactedf(stdout, "Next steps:\n  1. Add reviewer models under `models:` in %s (use ${ENV_VAR} placeholders for API keys).\n  2. Run `crossverify doctor` to verify provider connectivity and model availability.\n", cfgPath)
	return 0
}
