package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"runtime"
	"strings"
	"time"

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
	sandboxWrapper       []string
	authorizedWorkspaces []config.WorkspaceWriteGrant
	adaptiveReasoning    *bool
	projectBudgetUSD     *float64
	enableAutoReview     *bool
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
	if len(opts.sandboxWrapper) > 0 {
		ac.ExecSandboxWrapper = append([]string(nil), opts.sandboxWrapper...)
	}
	if len(opts.authorizedWorkspaces) > 0 {
		ac.AuthorizedWorkspaces = append([]config.WorkspaceWriteGrant(nil), opts.authorizedWorkspaces...)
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

	autoReviewEnabled := opts.autonomyMode != config.AutonomyModeAdvisory
	if opts.enableAutoReview != nil {
		autoReviewEnabled = *opts.enableAutoReview
	}
	ar := config.DefaultAutoReviewConfig()
	ar.Enabled = config.BoolPtr(autoReviewEnabled)

	return &config.RawConfig{
		Magpie:     fresh.Magpie,
		Providers:  fresh.Providers,
		Defaults:   defaults,
		GitPolicy:  gp,
		Autonomy:   ac,
		AutoReview: ar,
		Models:     []types.ModelConfig{},
	}
}

func buildFreshRawConfig(mode, autonomyMode string) *config.RawConfig {
	return buildFreshRawConfigWithOptions(initOptions{
		gitMode:      mode,
		autonomyMode: autonomyMode,
	})
}

func parseCommaSeparatedPatterns(raw, flagName string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			return nil, fmt.Errorf("%s must not contain empty patterns", flagName)
		}
		out = append(out, trimmed)
	}
	return out, nil
}

func workspaceHashForGrantMatch(grant config.WorkspaceWriteGrant) string {
	if h := strings.ToLower(strings.TrimSpace(grant.WorkspaceHash)); h != "" {
		return h
	}
	wsPath := strings.TrimSpace(grant.WorkspacePath)
	if wsPath == "" {
		return ""
	}
	if _, h, err := config.WorkspaceIdentity(wsPath); err == nil && h != "" {
		return strings.ToLower(h)
	}
	if norm, err := config.NormalizeWorkspacePath(wsPath); err == nil && norm != "" {
		key := norm
		if runtime.GOOS == "windows" {
			key = strings.ToLower(key)
		}
		return types.SHA256Hex([]byte(key))
	}
	return ""
}

func upsertWorkspaceWriteGrant(existing []config.WorkspaceWriteGrant, next config.WorkspaceWriteGrant) []config.WorkspaceWriteGrant {
	targetHash := strings.ToLower(strings.TrimSpace(next.WorkspaceHash))
	out := make([]config.WorkspaceWriteGrant, 0, len(existing)+1)
	replaced := false
	for _, g := range existing {
		if targetHash != "" && workspaceHashForGrantMatch(g) == targetHash {
			if !replaced {
				out = append(out, next)
				replaced = true
			}
			continue
		}
		out = append(out, g)
	}
	if !replaced {
		out = append(out, next)
	}
	return out
}

func printInitBoundarySummary(stdout io.Writer, ac config.AutonomyConfig) {
	conseq := ac.RequireConfirmationFor
	if len(conseq) == 0 {
		conseq = config.DefaultAutonomyConfig().RequireConfirmationFor
	}
	writeRedacted(stdout, "Workspace & Execution Boundary Summary:\n")
	writeRedacted(stdout, "  - Scoped write boundary:  canonical workspace root only (no symlink escape; rollback backup & crash quarantine preserved).\n")
	writeRedacted(stdout, "  - Test confinement:       exec_sandbox_wrapper is preferred; allow_unconfined_test_subprocesses stays false unless explicitly enabled (ordinary coding does not require unrestricted subprocesses).\n")
	writeRedactedf(stdout, "  - Step 8 confirmation:    independent patch-bound `crossverify tasks confirm` remains required for %s.\n", strings.Join(conseq, ", "))
}

func runInit(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	cfgPathFlag := fs.String("config", "", "Path to config.yaml (defaults to CROSSVERIFY_CONFIG or standard path)")
	modeFlag := fs.String("mode", config.GitPolicyModeProtected, "Git policy mode (protected|legacy|advisory|strict)")
	workingModeFlag := fs.String("working-mode", "", "Working mode: read-only, collaborative, or autonomous")
	autonomyFlag := fs.String("autonomy", config.AutonomyModeCollaborative, "Autonomy mode alias (advisory|collaborative|autonomous)")
	allowWritesFlag := fs.Bool("allow-writes", false, "Explicit operator opt-in enabling staged scoped edits and local tests in collaborative/autonomous mode")
	allowUnconfinedTestsFlag := fs.Bool("allow-unconfined-tests", false, "Explicit operator opt-in allowing unconfined staged test subprocesses when exec_sandbox_wrapper is unset")
	restrictedPathsFlag := fs.String("restricted-paths", "", "Comma-separated workspace-relative path/glob patterns that always require confirmation")
	workspaceFlag := fs.String("workspace", "", "Canonical workspace directory to grant one-time scoped write authorization (supports non-destructive upgrade on existing config.yaml)")
	scopePathsFlag := fs.String("scope-paths", "", "Optional comma-separated workspace-relative path/glob patterns attached to the --workspace write grant")
	var sandboxWrapperFlag multiStringFlag
	fs.Var(&sandboxWrapperFlag, "sandbox-wrapper", "Optional OS sandbox wrapper command tokens for confined test execution (preferred over --allow-unconfined-tests; repeatable or space-separated)")
	enableAutoReviewFlag := fs.Bool("enable-auto-review", true, "Enable automatic local multi-model review on host lifecycle hooks (defaults true for collaborative/autonomous, false for read-only)")
	interactiveFlag := fs.Bool("interactive", false, "Run an interactive TTY setup wizard for scoped workspace writes, sandbox wrapper, and local auto-review")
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

	var (
		modeVisited             bool
		workingModeVisited      bool
		autonomyVisited         bool
		allowWritesVisited      bool
		allowUnconfinedVisited  bool
		restrictedPathsVisited  bool
		workspaceVisited        bool
		scopePathsVisited       bool
		sandboxWrapperVisited   bool
		enableAutoReviewVisited bool
		adaptiveVisited         bool
		projectBudgetVisited    bool
	)
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "mode":
			modeVisited = true
		case "working-mode":
			workingModeVisited = true
		case "autonomy":
			autonomyVisited = true
		case "allow-writes":
			allowWritesVisited = true
		case "allow-unconfined-tests":
			allowUnconfinedVisited = true
		case "restricted-paths":
			restrictedPathsVisited = true
		case "workspace":
			workspaceVisited = true
		case "scope-paths":
			scopePathsVisited = true
		case "sandbox-wrapper":
			sandboxWrapperVisited = true
		case "enable-auto-review":
			enableAutoReviewVisited = true
		case "adaptive-reasoning":
			adaptiveVisited = true
		case "project-budget-usd":
			projectBudgetVisited = true
		}
	})

	if workspaceVisited && strings.TrimSpace(*workspaceFlag) == "" {
		writeRedactedErr(stderr, "init error: --workspace must not be empty\n")
		return 2
	}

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

	workspaceTarget := strings.TrimSpace(*workspaceFlag)

	if autonomyMode == config.AutonomyModeAdvisory && (*allowWritesFlag || *allowUnconfinedTestsFlag) {
		writeRedactedErr(stderr, "init error: --allow-writes and --allow-unconfined-tests cannot be enabled in Read-only (advisory) mode\n")
		return 2
	}
	if autonomyMode == config.AutonomyModeAdvisory && workspaceTarget != "" {
		writeRedactedErr(stderr, "init error: --workspace scoped write authorization cannot be enabled in Read-only (advisory) mode\n")
		return 2
	}

	restrictedPaths, rpErr := parseCommaSeparatedPatterns(*restrictedPathsFlag, "--restricted-paths")
	if rpErr != nil {
		writeRedactedErrf(stderr, "init error: %v\n", rpErr)
		return 2
	}

	scopePaths, spErr := parseCommaSeparatedPatterns(*scopePathsFlag, "--scope-paths")
	if spErr != nil {
		writeRedactedErrf(stderr, "init error: %v\n", spErr)
		return 2
	}
	if scopePathsVisited && len(scopePaths) == 0 {
		writeRedactedErr(stderr, "init error: --scope-paths must contain at least one workspace-relative pattern when specified\n")
		return 2
	}
	if scopePathsVisited && workspaceTarget == "" && !*interactiveFlag {
		writeRedactedErr(stderr, "init error: --scope-paths requires --workspace\n")
		return 2
	}

	var sandboxWrapper []string
	if sandboxWrapperVisited {
		parsedWrapper, wErr := parseExternalHostCommandFlags(sandboxWrapperFlag)
		if wErr != nil {
			writeRedactedErrf(stderr, "init error: invalid --sandbox-wrapper: %v\n", wErr)
			return 2
		}
		if len(parsedWrapper) == 0 {
			writeRedactedErr(stderr, "init error: --sandbox-wrapper must not be empty\n")
			return 2
		}
		sandboxWrapper = parsedWrapper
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

	var enableAutoReviewOpt *bool
	if enableAutoReviewVisited {
		enableAutoReviewOpt = config.BoolPtr(*enableAutoReviewFlag)
	}

	if *interactiveFlag {
		if !isInteractiveTerminal(stdin) {
			writeRedactedErr(stderr, "init error: crossverify init --interactive requires an interactive terminal (TTY required)\n")
			return 1
		}
		if err := ctx.Err(); err != nil {
			return writePromptReadError(stderr, "init error", "cancelled", err)
		}

		writeRedacted(stdout, "CrossVerify Interactive Workspace Setup\n")
		br := bufio.NewReader(stdin)

		if autonomyMode != config.AutonomyModeAdvisory && !workspaceVisited {
			defaultWS, wsErr := resolveDefaultWorkspaceRoot("")
			prompt := "Authorize scoped writes for a workspace directory? (enter path or leave blank to skip): "
			if wsErr == nil && defaultWS != "" {
				prompt = fmt.Sprintf("Authorize scoped writes for workspace [%s]? (y/N or path): ", defaultWS)
			}
			ans, readErr := readPromptLineCtx(ctx, prompt, br, stdin, stdout)
			if readErr != nil {
				return writePromptReadError(stderr, "init error", "failed reading workspace choice", readErr)
			}
			trimmedAns := strings.TrimSpace(ans)
			switch strings.ToLower(trimmedAns) {
			case "", "n", "no":
			case "y", "yes":
				if defaultWS != "" {
					workspaceTarget = defaultWS
					workspaceVisited = true
				}
			default:
				workspaceTarget = trimmedAns
				workspaceVisited = true
			}
		}

		if scopePathsVisited && workspaceTarget == "" {
			writeRedactedErr(stderr, "init error: --scope-paths requires a workspace authorization target\n")
			return 2
		}

		if workspaceTarget != "" && !scopePathsVisited {
			ans, readErr := readPromptLineCtx(ctx, "Optional comma-separated workspace-relative scope paths (Enter for entire workspace): ", br, stdin, stdout)
			if readErr != nil {
				return writePromptReadError(stderr, "init error", "failed reading scope paths", readErr)
			}
			if strings.TrimSpace(ans) != "" {
				parsed, perr := parseCommaSeparatedPatterns(ans, "--scope-paths")
				if perr != nil {
					writeRedactedErrf(stderr, "init error: %v\n", perr)
					return 2
				}
				scopePaths = parsed
				scopePathsVisited = true
			}
		}

		if !sandboxWrapperVisited {
			ans, readErr := readPromptLineCtx(ctx, `Optional OS sandbox wrapper command for confined local tests (e.g. "bwrap --unshare-net", Enter to skip): `, br, stdin, stdout)
			if readErr != nil {
				return writePromptReadError(stderr, "init error", "failed reading sandbox wrapper", readErr)
			}
			if strings.TrimSpace(ans) != "" {
				parsed, perr := parseExternalHostCommandFlags([]string{ans})
				if perr != nil || len(parsed) == 0 {
					writeRedactedErrf(stderr, "init error: invalid sandbox wrapper %q: %v\n", ans, perr)
					return 2
				}
				sandboxWrapper = parsed
				sandboxWrapperVisited = true
			}
		}

		if !enableAutoReviewVisited {
			defaultAR := autonomyMode != config.AutonomyModeAdvisory
			arPrompt := "Enable automatic local multi-model review on host hooks? [Y/n]: "
			if !defaultAR {
				arPrompt = "Enable automatic local multi-model review on host hooks? [y/N]: "
			}
			ans, readErr := readPromptLineCtx(ctx, arPrompt, br, stdin, stdout)
			if readErr != nil {
				return writePromptReadError(stderr, "init error", "failed reading auto-review choice", readErr)
			}
			switch strings.ToLower(strings.TrimSpace(ans)) {
			case "":
				enableAutoReviewOpt = config.BoolPtr(defaultAR)
			case "y", "yes":
				enableAutoReviewOpt = config.BoolPtr(true)
			case "n", "no":
				enableAutoReviewOpt = config.BoolPtr(false)
			default:
				writeRedactedErrf(stderr, "init error: expected yes/no for auto-review choice (got %q)\n", ans)
				return 2
			}
			enableAutoReviewVisited = true
		}
	}

	var wsGrant *config.WorkspaceWriteGrant
	if workspaceTarget != "" {
		canonWS, wsHash, wsErr := config.WorkspaceIdentity(workspaceTarget)
		if wsErr != nil {
			writeRedactedErrf(stderr, "init error: invalid --workspace %q: %v\n", workspaceTarget, wsErr)
			return 2
		}
		g := config.WorkspaceWriteGrant{
			WorkspacePath:     canonWS,
			WorkspaceHash:     wsHash,
			GrantedAt:         time.Now().UTC().Format(time.RFC3339),
			AllowedScopePaths: scopePaths,
		}
		if verr := config.ValidateAutonomy(&config.AutonomyConfig{
			AuthorizedWorkspaces: []config.WorkspaceWriteGrant{g},
		}); verr != nil {
			writeRedactedErrf(stderr, "init error: %v\n", verr)
			return 2
		}
		wsGrant = &g
	}

	cfgPath := strings.TrimSpace(*cfgPathFlag)
	if cfgPath == "" {
		cfgPath = config.DefaultConfigPath()
	}

	cfgExists := false
	if linfo, lerr := os.Lstat(cfgPath); lerr == nil {
		if linfo.IsDir() {
			writeRedactedErrf(stderr, "init error: target config path %s is a directory\n", cfgPath)
			return 1
		}
		if sinfo, serr := os.Stat(cfgPath); serr == nil && sinfo.IsDir() {
			writeRedactedErrf(stderr, "init error: target config path %s is a directory\n", cfgPath)
			return 1
		}
		cfgExists = true
	} else if !errors.Is(lerr, os.ErrNotExist) {
		writeRedactedErrf(stderr, "init error: inspect %s: %v\n", cfgPath, lerr)
		return 1
	}

	// Non-destructive upgrade path (F-012): when --workspace is passed on an existing config.yaml
	// without --force, load via config.LoadRaw (preserving ${ENV} placeholders per INV-9),
	// upsert only the scoped workspace grant + explicitly visited flags, validate, and save.
	if cfgExists && !*forceFlag {
		if wsGrant == nil {
			writeRedactedErrf(stderr, "init error: config already exists at %s (re-run with --force to overwrite, or pass --workspace <dir> to non-destructively authorize a workspace)\n", cfgPath)
			return 1
		}
		raw, rerr := config.LoadRaw(cfgPath)
		if rerr != nil {
			writeRedactedErrf(stderr, "init error: load existing config %s: %v\n", cfgPath, rerr)
			return 1
		}

		effectiveAutonomyMode := strings.ToLower(strings.TrimSpace(raw.Autonomy.Mode))
		if effectiveAutonomyMode == "" {
			effectiveAutonomyMode = config.AutonomyModeCollaborative
		}
		if workingModeVisited || autonomyVisited {
			effectiveAutonomyMode = autonomyMode
			raw.Autonomy.Mode = autonomyMode
		}
		if effectiveAutonomyMode == config.AutonomyModeAdvisory {
			writeRedactedErr(stderr, "init error: --workspace scoped write authorization cannot be enabled when config autonomy.mode is Read-only (advisory); pass --working-mode collaborative or autonomous to change mode\n")
			return 2
		}

		raw.Autonomy.AuthorizedWorkspaces = upsertWorkspaceWriteGrant(raw.Autonomy.AuthorizedWorkspaces, *wsGrant)

		if modeVisited {
			raw.GitPolicy.Mode = mode
		}
		if allowWritesVisited {
			raw.Autonomy.AllowWrites = *allowWritesFlag
		}
		if allowUnconfinedVisited {
			raw.Autonomy.AllowUnconfinedTestSubprocesses = *allowUnconfinedTestsFlag
		}
		if restrictedPathsVisited {
			raw.Autonomy.RestrictedPaths = restrictedPaths
		}
		if sandboxWrapperVisited {
			raw.Autonomy.ExecSandboxWrapper = sandboxWrapper
		}
		if adaptiveVisited {
			raw.Defaults.AdaptiveProjectReasoning = config.BoolPtr(*adaptiveReasoningFlag)
		}
		if projectBudgetVisited && projectBudgetOpt != nil {
			raw.Defaults.ProjectReasoningBudgetUSD = *projectBudgetOpt
		}
		if enableAutoReviewVisited && enableAutoReviewOpt != nil {
			raw.AutoReview.Enabled = config.BoolPtr(*enableAutoReviewOpt)
		}

		if verr := config.ValidateAutonomy(&raw.Autonomy); verr != nil {
			writeRedactedErrf(stderr, "init error: %v\n", verr)
			return 2
		}
		if verr := config.ValidateAutoReview(&raw.AutoReview); verr != nil {
			writeRedactedErrf(stderr, "init error: %v\n", verr)
			return 2
		}
		if modeVisited {
			if verr := config.ValidateGitPolicy(&raw.GitPolicy); verr != nil {
				writeRedactedErrf(stderr, "init error: %v\n", verr)
				return 2
			}
		}

		if err := config.Save(cfgPath, raw); err != nil {
			writeRedactedErrf(stderr, "init error: save config %s: %v\n", cfgPath, err)
			return 1
		}

		writeRedactedf(stdout, "Updated CrossVerify config (non-destructive workspace authorization): %s\n", cfgPath)
		writeRedactedf(stdout, "  Authorized workspace: %s (hash=%s)\n", wsGrant.WorkspacePath, wsGrant.WorkspaceHash)
		if len(wsGrant.AllowedScopePaths) > 0 {
			writeRedactedf(stdout, "  Scope paths:          %s\n", strings.Join(wsGrant.AllowedScopePaths, ", "))
		}
		writeRedactedf(stdout, "  Total authorized:     %d workspace(s)\n", len(raw.Autonomy.AuthorizedWorkspaces))
		if len(raw.Autonomy.ExecSandboxWrapper) > 0 {
			writeRedactedf(stdout, "  Sandbox wrapper:      %s\n", strings.Join(raw.Autonomy.ExecSandboxWrapper, " "))
		}
		writeRedactedf(stdout, "  Auto-review:          enabled=%t\n", raw.AutoReview.EffectiveAutoReviewEnabled())
		printInitBoundarySummary(stdout, raw.Autonomy)
		return 0
	}

	var authWorkspaces []config.WorkspaceWriteGrant
	if wsGrant != nil {
		authWorkspaces = []config.WorkspaceWriteGrant{*wsGrant}
	}
	raw := buildFreshRawConfigWithOptions(initOptions{
		gitMode:              mode,
		autonomyMode:         autonomyMode,
		allowWrites:          *allowWritesFlag,
		allowUnconfinedTests: *allowUnconfinedTestsFlag,
		restrictedPaths:      restrictedPaths,
		sandboxWrapper:       sandboxWrapper,
		authorizedWorkspaces: authWorkspaces,
		adaptiveReasoning:    adaptiveOpt,
		projectBudgetUSD:     projectBudgetOpt,
		enableAutoReview:     enableAutoReviewOpt,
	})
	if verr := config.Validate(&config.Config{
		Defaults:   raw.Defaults,
		GitPolicy:  raw.GitPolicy,
		Autonomy:   raw.Autonomy,
		AutoReview: raw.AutoReview,
	}); verr != nil {
		writeRedactedErrf(stderr, "init error: %v\n", verr)
		return 2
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
	writeRedactedf(stdout, "  Auto-review:  enabled=%t, debounce=%ds, max_budget_usd=%.2f\n",
		raw.AutoReview.EffectiveAutoReviewEnabled(),
		raw.AutoReview.EffectiveDebounceSeconds(),
		raw.AutoReview.MaxBudgetUSDPerReview,
	)
	if wsGrant != nil {
		scopeSummary := "(entire workspace)"
		if len(wsGrant.AllowedScopePaths) > 0 {
			scopeSummary = strings.Join(wsGrant.AllowedScopePaths, ", ")
		}
		writeRedactedf(stdout, "  Workspace:    %s [scoped writes authorized; scope=%s]\n", wsGrant.WorkspacePath, scopeSummary)
	}
	if len(raw.Autonomy.ExecSandboxWrapper) > 0 {
		writeRedactedf(stdout, "  Sandbox:      %s\n", strings.Join(raw.Autonomy.ExecSandboxWrapper, " "))
	}
	writeRedactedf(stdout, "  Reasoning:    adaptive_project_reasoning=%t, project_reasoning_budget_usd=%.2f\n",
		raw.Defaults.EffectiveAdaptiveProjectReasoning(), raw.Defaults.ProjectReasoningBudgetUSD)
	if len(raw.Autonomy.RestrictedPaths) > 0 {
		writeRedactedf(stdout, "  Restricted:   %s\n", strings.Join(raw.Autonomy.RestrictedPaths, ", "))
	}
	writeRedactedf(stdout, "  Policy info:  %s\n", config.ExplainAutonomyPolicy(raw.Autonomy))
	printInitBoundarySummary(stdout, raw.Autonomy)
	writeRedactedf(stdout, "Next steps:\n  1. Add reviewer models under `models:` in %s (use ${ENV_VAR} placeholders for API keys).\n  2. Run `crossverify doctor` to verify provider connectivity and model availability.\n", cfgPath)
	return 0
}
