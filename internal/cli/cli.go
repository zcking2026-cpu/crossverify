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
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/gate"
	"crossverify/internal/hook"
	"crossverify/internal/mcp"
	"crossverify/internal/orchestrator"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

const Version = "1.1.0"

func sessionsDir() string {
	if env := strings.TrimSpace(os.Getenv("CROSSVERIFY_SESSIONS_DIR")); env != "" {
		return env
	}
	return session.DefaultSessionsDir()
}

func buildServiceWithStore(cfg *config.Config, store *session.Store) *orchestrator.Service {
	pb := prompts.NewBuilder(cfg.PromptsDir)
	reg := engine.NewRegistry()
	multi := engine.NewMultiProviderEngineWithRegistry(cfg, reg.Providers(), pb)
	reg.Register(multi)
	multi.RegisterAliases(reg)
	return orchestrator.New(cfg, store, reg, pb)
}

func buildServiceWithWarnings(cfgPath string) (*config.Config, *orchestrator.Service, []string, error) {
	cfg, warnings, err := config.LoadWithWarnings(cfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			cfg = config.DefaultConfig()
			warnings = nil
		} else {
			return nil, nil, nil, err
		}
	}
	store, err := session.NewStore(sessionsDir())
	if err != nil {
		return nil, nil, nil, err
	}
	return cfg, buildServiceWithStore(cfg, store), warnings, nil
}

func buildServiceLazyWithWarnings(cfgPath string) (*config.Config, *orchestrator.Service, []string, error) {
	cfg, warnings, err := config.LoadWithWarnings(cfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			cfg = config.DefaultConfig()
			warnings = nil
		} else {
			return nil, nil, nil, err
		}
	}
	store := session.NewStoreLazy(sessionsDir())
	return cfg, buildServiceWithStore(cfg, store), warnings, nil
}

func buildService(cfgPath string) (*config.Config, *orchestrator.Service, error) {
	cfg, svc, _, err := buildServiceWithWarnings(cfgPath)
	return cfg, svc, err
}

func printUsage(w io.Writer) {
	writeRedactedf(w, `crossverify %s — Multi-Model AI Software Engineering Intelligence Platform (MCP + CLI)

Usage:
  crossverify init [flags]                Initialize config.yaml or non-destructively authorize a workspace (--workspace)
  crossverify authorize [flags]           Interactive TTY scoped objective authorization (--objective, --status, --revoke)
  crossverify review [flags]              Run explicit budgeted local multi-model review on live workspace changes
  crossverify publish [flags]             Opt-in feature-branch materialized validation, commit, and single-ref push
  crossverify mcp                         Run Stdio MCP server (for Antigravity, Codex, Claude Desktop)
  crossverify project <sync|invalidate|query|understand|discover|impact|improve|review|workflow-status> [flags]  Read-only project intelligence & observational views
  crossverify audit [flags]               Run a 3-stage verification audit from the terminal
  crossverify reverify [flags]            Continue an existing audit session for re-verification
  crossverify status [--workspace <dir>|--id <id>] [flags]  Consolidated workspace workflow status or single-audit status
  crossverify decisions --id <id> [flags] List advisory decision records for an audit session
  crossverify findings --id <id> [flags]  Inspect enriched findings or replay integrity for an audit session
  crossverify tasks [list|approve|confirm|rollback] [flags]  List, approve, confirm, or roll back improvement tasks
  crossverify models [flags]              List configured models, cross-family eligibility, and provider health
  crossverify approve --id <id> --reason "..."  Human-only interactive TTY sign-off for gated/protected-branch Git delivery
  crossverify override init [--rotate]    Initialize or rotate human override passphrase (TTY only)
  crossverify override --action <commit|push|merge> --reason "..." [flags]  Issue short-lived human override token (TTY only)
  crossverify override revoke --id <id>   Revoke an issued human override token (TTY only)
  crossverify cancel --id <id> [flags]    Cancel a running audit session
  crossverify gc [flags]                  Run 4-root pinned session garbage collection and crash-safe archival
  crossverify eval [flags]                Run deterministic engineering quality & release-gate benchmarks (12 dimensions)
  crossverify doctor [flags]              Verify config, provider connectivity, policy, host capabilities, and configured models
  crossverify trust add <workspace_path>  Trust .crossverify.yaml verify_commands for a workspace
  crossverify hook pre-tool [--format auto|antigravity|codex|claude]  PreToolUse policy gate hook
  crossverify hook <user-prompt|pre-invocation|post-tool|stop|auto-review-worker|install|git-pre-commit|git-pre-push>  Host lifecycle & Git hooks
  crossverify --help | --version
`, Version)
}

func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	case "-v", "--version", "version":
		writeRedactedf(stdout, "crossverify %s\n", Version)
		return 0
	case "init":
		return runInit(ctx, rest, stdin, stdout, stderr)
	case "authorize":
		return runAuthorize(ctx, rest, stdin, stdout, stderr)
	case "review":
		return runReview(ctx, rest, stdout, stderr)
	case "publish":
		return runPublish(ctx, rest, stdout, stderr)
	case "mcp", "--stdio":
		return runMCP(ctx, stdin, stdout, stderr)
	case "project":
		return runProject(ctx, rest, stdout, stderr)
	case "doctor":
		return runDoctor(ctx, rest, stdout, stderr)
	case "models":
		return runModels(ctx, rest, stdout, stderr)
	case "trust":
		return runTrust(rest, stdout, stderr)
	case "hook":
		return runHook(ctx, rest, stdin, stdout, stderr)
	case "audit":
		return runAudit(ctx, rest, stdout, stderr)
	case "reverify":
		return runReverify(ctx, rest, stdout, stderr)
	case "status":
		return runStatus(ctx, rest, stdout, stderr)
	case "decisions":
		return runDecisions(ctx, rest, stdout, stderr)
	case "findings":
		return runFindings(ctx, rest, stdout, stderr)
	case "tasks":
		return runTasks(ctx, rest, stdin, stdout, stderr)
	case "approve":
		return runApprove(ctx, rest, stdin, stdout, stderr)
	case "override":
		return runOverride(ctx, rest, stdin, stdout, stderr)
	case "cancel":
		return runCancel(rest, stdout, stderr)
	case "gc":
		return runGC(rest, stdout, stderr)
	case "eval":
		return runEval(ctx, rest, stdin, stdout, stderr)
	default:
		writeRedactedErrf(stderr, "unknown subcommand %q\n\n", sub)
		printUsage(stderr)
		return 2
	}
}

func redactCLIString(s string) string {
	if s == "" {
		return s
	}
	out := hook.RedactSensitiveTokens(s)
	out, _ = sandbox.RedactSecrets(out)
	return out
}

func writeRedacted(w io.Writer, msg string) {
	if w == nil || msg == "" {
		return
	}
	_, _ = io.WriteString(w, redactCLIString(msg))
}

func writeRedactedf(w io.Writer, format string, args ...any) {
	writeRedacted(w, fmt.Sprintf(format, args...))
}

func writeRedactedErr(w io.Writer, msg string) {
	writeRedacted(w, msg)
}

func writeRedactedErrf(w io.Writer, format string, args ...any) {
	writeRedactedErr(w, fmt.Sprintf(format, args...))
}

func parseFlagSetRedacted(fs *flag.FlagSet, args []string, stderr io.Writer) error {
	var buf bytes.Buffer
	fs.SetOutput(&buf)
	err := fs.Parse(args)
	if err != nil && buf.Len() > 0 {
		writeRedactedErr(stderr, buf.String())
	}
	return err
}

func runMCP(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer) int {
	return runMCPWithEnv(ctx, stdin, stdout, stderr, os.Getenv)
}

func runMCPWithEnv(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) int {
	_, svc, warnings, err := buildServiceLazyWithWarnings(config.DefaultConfigPath())
	if err != nil {
		writeRedactedErrf(stderr, "crossverify mcp init error: %v\n", err)
		return 1
	}
	for _, w := range warnings {
		writeRedactedErrf(stderr, "crossverify config warning: %s\n", w)
	}
	report, err := svc.RecoverOnStartup()
	if err != nil {
		writeRedactedErrf(stderr, "crossverify mcp startup recovery error: %v\n", err)
		return 1
	}
	if report != nil && (len(report.QuarantinedLeases) > 0 || len(report.ReleasedDeadLeases) > 0 || len(report.UpdatedTasks) > 0) {
		writeRedactedErrf(stderr, "crossverify mcp startup recovery: quarantined_leases=%d released_dead_leases=%d updated_tasks=%d\n",
			len(report.QuarantinedLeases), len(report.ReleasedDeadLeases), len(report.UpdatedTasks))
		for _, lease := range report.QuarantinedLeases {
			writeRedactedErrf(stderr, "crossverify mcp startup recovery warning: workspace %s quarantined (audit=%s task=%s attempt=%s reason=%s)\n",
				fallbackDash(singleLineRedacted(lease.CanonicalWorkspace)),
				fallbackDash(singleLineRedacted(lease.AuditID)),
				fallbackDash(singleLineRedacted(lease.TaskID)),
				fallbackDash(singleLineRedacted(lease.AttemptID)),
				fallbackDash(singleLineRedacted(lease.QuarantinedReason)))
		}
	}
	srv := mcp.NewProductionServer(svc, Version, getenv)
	if err := srv.Serve(ctx, stdin, stdout); err != nil && !errors.Is(err, context.Canceled) {
		writeRedactedErrf(stderr, "crossverify mcp error: %v\n", err)
		return 1
	}
	return 0
}

func runDoctor(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	cfgPathFlag := fs.String("config", "", "Path to config.yaml (defaults to CROSSVERIFY_CONFIG or standard path)")
	if err := parseFlagSetRedacted(fs, args, stderr); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		writeRedactedErrf(stderr, "doctor error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
		return 2
	}
	cfgPath := strings.TrimSpace(*cfgPathFlag)
	if cfgPath == "" {
		cfgPath = config.DefaultConfigPath()
	}
	cfg, warnings, err := config.LoadWithWarnings(cfgPath)
	cfgMissing := false
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			cfgMissing = true
			cfg = config.DefaultConfig()
			warnings = nil
		} else {
			writeRedactedErrf(stderr, "config error (%s): %v\n", cfgPath, err)
			return 1
		}
	}

	writeRedactedf(stdout, "crossverify doctor (%s)\n", Version)
	writeRedactedf(stdout, "  Config path:   %s", cfgPath)
	if cfgMissing {
		writeRedacted(stdout, " (NOT FOUND — using defaults)\n")
	} else {
		writeRedacted(stdout, " (loaded)\n")
	}
	writeRedactedf(stdout, "  Sessions dir:  %s\n", sessionsDir())
	writeRedactedf(stdout, "  Magpie URL:    %s\n", cfg.Magpie.BaseURL)
	hostFam := config.DetectHostFamily("", os.Getenv("CROSSVERIFY_HOST_FAMILY"), "")
	if hostFam == "" {
		writeRedacted(stdout, "  Host family:   (unset via CROSSVERIFY_HOST_FAMILY; will detect from MCP clientInfo)\n")
	} else {
		writeRedactedf(stdout, "  Host family:   %s\n", hostFam)
	}
	gpModeRaw := strings.ToLower(strings.TrimSpace(cfg.GitPolicy.Mode))
	gpModeEffective := gpModeRaw
	gpModeSuffix := ""
	if gpModeEffective == "" {
		gpModeEffective = config.GitPolicyModeProtected
		if cfgMissing {
			gpModeSuffix = " (default — no config.yaml)"
		} else {
			gpModeSuffix = " (default — protected)"
		}
	}
	gpBranches := cfg.GitPolicy.ProtectedBranches
	if len(gpBranches) == 0 {
		gpBranches = config.DefaultProtectedBranches()
	}
	gpPassTTL := cfg.GitPolicy.PassTTLMinutes
	if gpPassTTL <= 0 {
		gpPassTTL = defaultPassTTLForMode(gpModeEffective)
	}
	gpHumanTTL := cfg.GitPolicy.HumanApprovalTTLMinutes
	if gpHumanTTL <= 0 {
		gpHumanTTL = config.DefaultHumanApprovalTTLMinutes
	}
	gpLine := fmt.Sprintf("mode=%s%s, protected_branches=%s, pass_ttl=%dm, human_approval_ttl=%dm",
		gpModeEffective, gpModeSuffix, strings.Join(gpBranches, ","), gpPassTTL, gpHumanTTL)
	if len(cfg.GitPolicy.ProtectedRefPatterns) > 0 {
		gpLine += fmt.Sprintf(", protected_ref_patterns=%s", strings.Join(cfg.GitPolicy.ProtectedRefPatterns, ","))
	}
	if envHookMode := strings.TrimSpace(os.Getenv("CROSSVERIFY_HOOK_MODE")); envHookMode != "" {
		gpLine += fmt.Sprintf(" [env CROSSVERIFY_HOOK_MODE=%s]", envHookMode)
	}
	writeRedactedf(stdout, "  Git policy:    %s\n", gpLine)
	opPath, opErr := config.OperatorConfigPath()
	var (
		effPolicy  hook.EffectiveHookPolicy
		denialCode hook.DenialCode
		denialErr  string
	)
	if opErr != nil {
		writeRedactedf(stdout, "  Git summary:   unavailable (fail-closed resolving operator config path: %v)\n", opErr)
		writeRedactedf(stdout, "  Config Git summary: %s\n", config.ExplainGitPolicy(cfg.GitPolicy))
		writeRedactedf(stdout, "  Hook policy:   ERROR resolving operator config path (%v)\n", opErr)
	} else {
		effPolicy, denialCode, denialErr = hook.ResolveEffectiveHookPolicy(opPath)
		if denialCode != hook.DenialNone {
			writeRedactedf(stdout, "  Git summary:   fail-closed [%s] (%s)\n", denialCode, denialErr)
			writeRedactedf(stdout, "  Config Git summary: %s\n", config.ExplainGitPolicy(cfg.GitPolicy))
			writeRedactedf(stdout, "  Hook policy:   ERROR [%s] %s (source=%s)\n", denialCode, denialErr, opPath)
		} else {
			effGP := config.GitPolicyConfig{
				Mode:                      effPolicy.Mode,
				ProtectedBranches:         effPolicy.ProtectedBranches,
				ProtectedRefPatterns:      effPolicy.ProtectedRefPatterns,
				GateNonProtectedForcePush: effPolicy.GateNonProtectedForcePush,
				GateNonProtectedDeletes:   effPolicy.GateNonProtectedDeletes,
			}
			writeRedactedf(stdout, "  Git summary:   %s\n", config.ExplainGitPolicy(effGP))
			if !sameConfigPath(cfgPath, opPath) || gpModeEffective != effPolicy.Mode || !slices.Equal(gpBranches, effPolicy.ProtectedBranches) {
				writeRedactedf(stdout, "  Config Git summary: %s\n", config.ExplainGitPolicy(cfg.GitPolicy))
			}
			hookLine := fmt.Sprintf("mode=%s, protected_branches=%s, pass_ttl=%s, human_approval_ttl=%s, source=%s",
				effPolicy.Mode,
				strings.Join(effPolicy.ProtectedBranches, ","),
				formatDurationMinutes(effPolicy.PassTTL),
				formatDurationMinutes(effPolicy.HumanApprovalTTL),
				effPolicy.ConfigSource,
			)
			if len(effPolicy.ProtectedRefPatterns) > 0 {
				hookLine += fmt.Sprintf(", protected_ref_patterns=%s", strings.Join(effPolicy.ProtectedRefPatterns, ","))
			}
			if effPolicy.GateNonProtectedForcePush {
				hookLine += ", gate_non_protected_force_push=true"
			}
			if effPolicy.GateNonProtectedDeletes {
				hookLine += ", gate_non_protected_deletes=true"
			}
			writeRedactedf(stdout, "  Hook policy:   %s\n", hookLine)
		}
		if !sameConfigPath(cfgPath, opPath) {
			writeRedactedf(stdout, "  Hook warning:  inspected config %s differs from operator config %s; Git/PreToolUse hooks read operator policy strictly from %s (ignoring CROSSVERIFY_CONFIG and repo .crossverify.yaml).\n",
				cfgPath, opPath, opPath)
		}
	}
	autonomyMode := strings.ToLower(strings.TrimSpace(cfg.Autonomy.Mode))
	if autonomyMode == "" {
		autonomyMode = config.AutonomyModeCollaborative
	}
	wrapperStatus := "none"
	if len(cfg.Autonomy.ExecSandboxWrapper) > 0 {
		wrapperStatus = "configured"
	}
	reqPreApproval := cfg.Autonomy.RequireTaskApproval != nil && *cfg.Autonomy.RequireTaskApproval
	writeRedactedf(stdout, "  Working mode:  %s\n", config.WorkingModeDisplayName(cfg.Autonomy))
	autonomySummaryLine := fmt.Sprintf("mode=%s, allow_writes=%t, require_task_approval=%t, allow_unconfined_test_subprocesses=%t, exec_sandbox_wrapper=%s",
		autonomyMode, cfg.Autonomy.AllowWrites, reqPreApproval, cfg.Autonomy.AllowUnconfinedTestSubprocesses, wrapperStatus)
	if len(cfg.Autonomy.RestrictedPaths) > 0 {
		autonomySummaryLine += fmt.Sprintf(", restricted_paths=%s", strings.Join(cfg.Autonomy.RestrictedPaths, ","))
	}
	writeRedactedf(stdout, "  Autonomy:      %s\n", autonomySummaryLine)
	writeRedactedf(stdout, "  Autonomy info: %s\n", config.ExplainAutonomyPolicy(cfg.Autonomy))

	resolvedAR := cfg.AutoReview.ResolveAutoReviewConfig()
	writeRedactedf(stdout, "  Auto-review:   enabled=%t, debounce=%ds, min_changed_lines=%d, max_reviewers=%d, max_budget_usd=%.2f, hook_wait=%ds\n",
		resolvedAR.EffectiveAutoReviewEnabled(),
		resolvedAR.EffectiveDebounceSeconds(),
		resolvedAR.MinChangedLines,
		resolvedAR.MaxReviewers,
		resolvedAR.MaxBudgetUSDPerReview,
		resolvedAR.EffectiveHookWaitSeconds(),
	)

	if len(cfg.Autonomy.AuthorizedWorkspaces) == 0 {
		if cfg.Autonomy.AllowWrites {
			writeRedacted(stdout, "  Authorized workspaces: (global allow_writes=true)\n")
		} else {
			writeRedacted(stdout, "  Authorized workspaces: (none; run `crossverify init --workspace <dir>` to authorize scoped writes)\n")
		}
	} else {
		wsLabels := make([]string, 0, len(cfg.Autonomy.AuthorizedWorkspaces))
		for _, g := range cfg.Autonomy.AuthorizedWorkspaces {
			label := strings.TrimSpace(g.WorkspacePath)
			if label == "" {
				label = strings.TrimSpace(g.WorkspaceHash)
			}
			if len(g.AllowedScopePaths) > 0 {
				label += fmt.Sprintf(" [scope=%s]", strings.Join(g.AllowedScopePaths, ","))
			}
			wsLabels = append(wsLabels, label)
		}
		writeRedactedf(stdout, "  Authorized workspaces: %d (%s)\n", len(wsLabels), strings.Join(wsLabels, "; "))
	}

	pubRemotes := "none"
	if len(cfg.GitPolicy.AllowedRemoteNames) > 0 {
		pubRemotes = strings.Join(cfg.GitPolicy.AllowedRemoteNames, ",")
	}
	pubBranches := "none"
	if len(cfg.GitPolicy.AllowedBranchPatterns) > 0 {
		pubBranches = strings.Join(cfg.GitPolicy.AllowedBranchPatterns, ",")
	}
	writeRedactedf(stdout, "  Git publication: auto_commit_feature_branches=%t, auto_push_feature_branches=%t, allowed_remotes=[%s], allowed_branches=[%s]\n",
		cfg.GitPolicy.AutoCommitFeatureBranches,
		cfg.GitPolicy.AutoPushFeatureBranches,
		pubRemotes,
		pubBranches,
	)

	effectiveGitModeForMigration := gpModeEffective
	if opErr == nil && denialCode == hook.DenialNone && strings.TrimSpace(effPolicy.Mode) != "" {
		effectiveGitModeForMigration = effPolicy.Mode
	}
	if effectiveGitModeForMigration == config.GitPolicyModeLegacy {
		writeRedacted(stdout, "  Migration hint: effective git_policy.mode is legacy (gates all git pushes); switch to git_policy.mode: protected so feature-branch commits/pushes proceed freely while protected branches remain guarded.\n")
	}

	writeRedacted(stdout, "  Host capabilities:\n")
	for _, capSpec := range hook.SupportedHostCapabilities() {
		expSuffix := ""
		if len(capSpec.ExperimentalEvents) > 0 {
			expSuffix = fmt.Sprintf(" | experimental=[%s]", strings.Join(capSpec.ExperimentalEvents, ","))
		}
		writeRedactedf(stdout, "    - %-11s verified=[%s]%s | config=%s | fallback=%s\n",
			capSpec.DisplayName,
			strings.Join(capSpec.VerifiedDefaultEvents, ","),
			expSuffix,
			capSpec.DefaultConfigPath,
			capSpec.UnsupportedFallback,
		)
	}

	writeRedacted(stdout, "  Approval & confirmation guide:\n")
	writeRedacted(stdout, "    1. crossverify approve:       Protected-branch / gated Git delivery sign-off ONLY (not needed for local review or feature branches in protected mode).\n")
	writeRedacted(stdout, "    2. crossverify tasks approve: Exceptional task authorization (unclassified_agent, optional_product_opportunity, or expanded scope; not needed for authorized user objectives).\n")
	writeRedacted(stdout, "    3. crossverify tasks confirm: Patch-bound Step 8 confirmation for consequential edits (destructive_ops, irreversible_migrations, major_architecture_changes, external_publish_or_deploy, outside_workspace).\n")
	writeRedacted(stdout, "    4. GitHub / remote PR review: Team merge approval on your remote Git platform (independent of CrossVerify local advisory review).\n")

	for _, w := range warnings {
		writeRedactedf(stdout, "  Config warn:   %s\n", w)
	}

	multi := engine.NewMultiProviderEngine(cfg, prompts.NewBuilder(cfg.PromptsDir))
	providerStatuses := multi.Providers().HealthAll(ctx)

	providerByName := make(map[string]types.ProviderStatusInfo, len(providerStatuses))
	providerAvail := make(map[string]map[string]bool, len(providerStatuses))
	var magpieStatus types.ProviderStatusInfo
	hasMagpieStatus := false
	anyReachable := false
	for _, ps := range providerStatuses {
		key := strings.ToLower(strings.TrimSpace(ps.Name))
		providerByName[key] = ps
		if ps.Reachable {
			anyReachable = true
		}
		mset := make(map[string]bool, len(ps.Models))
		for _, id := range ps.Models {
			mset[strings.ToLower(id)] = true
		}
		providerAvail[key] = mset
		if key == config.ProviderTypeMagpie {
			magpieStatus = ps
			hasMagpieStatus = true
		}
	}
	if !hasMagpieStatus {
		magpieStatus = types.ProviderStatusInfo{
			Name:      config.ProviderTypeMagpie,
			Type:      config.ProviderTypeMagpie,
			BaseURL:   cfg.Magpie.BaseURL,
			Reachable: false,
			Error:     "magpie provider not registered",
		}
	}

	if magpieStatus.Reachable {
		writeRedactedf(stdout, "  Magpie status: reachable (%d models advertised)\n", len(magpieStatus.Models))
	} else {
		writeRedactedf(stdout, "  Magpie status: UNREACHABLE (%s)\n", magpieStatus.Error)
	}

	if len(providerStatuses) > 1 {
		writeRedactedf(stdout, "\nProviders (%d configured):\n", len(providerStatuses))
		for _, ps := range providerStatuses {
			locality := "local"
			if ps.IsExternal {
				locality = "external"
			}
			circuit := ps.CircuitState
			if circuit == "" {
				circuit = "closed"
			}
			if ps.Reachable {
				writeRedactedf(stdout, "  - %-16s type=%-14s (%s) url=%s [reachable, %d models, circuit=%s]\n",
					ps.Name, ps.Type, locality, ps.BaseURL, len(ps.Models), circuit)
			} else {
				writeRedactedf(stdout, "  - %-16s type=%-14s (%s) url=%s [UNREACHABLE: %s, circuit=%s]\n",
					ps.Name, ps.Type, locality, ps.BaseURL, ps.Error, circuit)
			}
		}
	}

	usableModels := 0
	if len(cfg.Models) == 0 {
		writeRedactedf(stdout, "\nNo models configured yet. Create %s with a starter config:\n\n", cfgPath)
		writeRedacted(stdout, `magpie:
  base_url: "http://127.0.0.1:3425/v1"
  api_key: "magpie"
defaults:
  reviewer_count: 1
  reverify_scope: failing_only
models:
  - alias: claude-opus
    family: anthropic
    engine: magpie-api
    model: "claude/claude-opus-4-6"
    reasoning_effort: "high"
  - alias: codex-gpt
    family: openai
    engine: magpie-api
    model: "codex/gpt-5.4"
    reasoning_effort: "high"
  - alias: agy-gemini
    family: google
    engine: magpie-api
    model: "antigravity/gemini-2.5-pro"
    reasoning_effort: "high"
`)
	} else {
		writeRedactedf(stdout, "\nConfigured models (default reviewer_count=%d, reverify_scope=%s):\n", cfg.Defaults.ReviewerCount, cfg.Defaults.ReverifyScope)
		for _, m := range cfg.Models {
			provName := strings.TrimSpace(m.Provider)
			if provName == "" {
				if m.Engine == "" || m.Engine == "magpie-api" || m.Engine == config.ProviderTypeMagpie {
					provName = config.ProviderTypeMagpie
				} else {
					provName = strings.TrimSpace(m.Engine)
				}
			}
			provKey := strings.ToLower(provName)
			ps, hasProv := providerByName[provKey]
			presence := "not in /v1/models"
			if !hasProv {
				presence = fmt.Sprintf("provider %q not registered", provName)
			} else if !ps.Reachable {
				presence = fmt.Sprintf("unchecked (%s unreachable)", ps.Name)
			} else if providerAvail[provKey][strings.ToLower(m.Model)] {
				presence = fmt.Sprintf("available in %s", ps.Name)
				sameFam := hostFam != "" && strings.EqualFold(m.Family, hostFam)
				if cfg.Defaults.AllowSameFamily || !sameFam {
					usableModels++
				}
			} else if provKey != config.ProviderTypeMagpie {
				presence = fmt.Sprintf("not advertised by %s", ps.Name)
			}
			if len(providerStatuses) > 1 || provKey != config.ProviderTypeMagpie {
				writeRedactedf(stdout, "  - %-16s provider=%-12s family=%-10s model=%-32s [%s]\n", m.Alias, provName, m.Family, m.Model, presence)
			} else {
				writeRedactedf(stdout, "  - %-16s family=%-10s model=%-32s [%s]\n", m.Alias, m.Family, m.Model, presence)
			}
		}
	}

	if !anyReachable || cfgMissing {
		return 1
	}
	if len(cfg.Models) == 0 {
		writeRedactedErr(stderr, "doctor error: no reviewer models are configured in config.yaml\n")
		return 1
	}
	if usableModels == 0 {
		if hostFam != "" && !cfg.Defaults.AllowSameFamily {
			writeRedactedErrf(stderr, "doctor error: no online cross-family reviewer model is available for host family %q\n", hostFam)
		} else {
			writeRedactedErr(stderr, "doctor error: none of the configured reviewer models are online in their configured providers\n")
		}
		return 1
	}
	return 0
}

func runModels(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("models", flag.ContinueOnError)
	cfgPathFlag := fs.String("config", "", "Path to config.yaml (defaults to CROSSVERIFY_CONFIG or standard path)")
	callerFam := fs.String("caller-family", "", "Host model family")
	includeProviders := fs.Bool("providers", false, "Include configured provider health and discovery details")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := parseFlagSetRedacted(fs, args, stderr); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		writeRedactedErrf(stderr, "models error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
		return 2
	}
	cfgPath := strings.TrimSpace(*cfgPathFlag)
	if cfgPath == "" {
		cfgPath = config.DefaultConfigPath()
	}
	_, svc, warnings, err := buildServiceWithWarnings(cfgPath)
	if err != nil {
		writeRedactedErrf(stderr, "models init error: %v\n", err)
		return 1
	}
	for _, w := range warnings {
		writeRedactedErrf(stderr, "Warning: %s\n", w)
	}
	resp, err := svc.ListModelsWithRequest(ctx, transport.ModelsRequest{
		CallerFamily:     *callerFam,
		IncludeProviders: *includeProviders,
	}, "")
	if err != nil {
		writeRedactedErrf(stderr, "models error: %v\n", err)
		return 1
	}
	printModelsResult(stdout, resp, *asJSON)
	return 0
}

func runTrust(args []string, stdout, stderr io.Writer) int {
	if len(args) < 2 || args[0] != "add" {
		writeRedactedErr(stderr, "Usage: crossverify trust add <workspace_path>\n")
		return 2
	}
	ws := args[1]
	cfgPath := config.DefaultConfigPath()
	sha, names, err := config.TrustWorkspaceCommands(cfgPath, ws)
	if err != nil {
		writeRedactedErrf(stderr, "trust add failed: %v\n", err)
		return 1
	}
	writeRedactedf(stdout, "Trusted .crossverify.yaml for %s\n  Commands: %s\n  SHA-256:  %s\n  Saved to: %s\n", ws, strings.Join(names, ", "), sha, cfgPath)
	return 0
}

func runHook(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		writeRedactedErr(stderr, "Usage: crossverify hook <pre-tool|user-prompt|pre-invocation|post-tool|stop|auto-review-worker|install|git-pre-commit|git-pre-push> [flags]\n")
		return 2
	}
	switch args[0] {
	case "pre-tool":
		fs := flag.NewFlagSet("hook pre-tool", flag.ContinueOnError)
		formatFlag := fs.String("format", "", "PreToolUse wire protocol format (auto|antigravity|claude|codex)")
		if err := parseFlagSetRedacted(fs, args[1:], stderr); err != nil {
			return 2
		}
		if fs.NArg() > 0 {
			writeRedactedErrf(stderr, "hook pre-tool error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
			return 2
		}
		formatPassed := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "format" {
				formatPassed = true
			}
		})
		rawFormat := ""
		if formatPassed {
			rawFormat = *formatFlag
		} else {
			rawFormat = os.Getenv("CROSSVERIFY_PRETOOL_FORMAT")
		}
		format, err := hook.ParsePreToolFormat(rawFormat)
		if err != nil {
			writeRedactedErrf(stderr, "hook pre-tool error: %v\n", err)
			return 2
		}
		opPath, err := config.OperatorConfigPath()
		if err != nil {
			writeRedactedErrf(stderr, "hook pre-tool error: failed resolving operator config path: %v\n", err)
			return 2
		}
		return hook.RunPreToolWithOptions(stdin, stdout, stderr, hook.HookOptions{
			SessionsDir:      sessionsDir(),
			Format:           format,
			PolicyConfigPath: opPath,
		})
	case "user-prompt":
		return runHookUserPrompt(ctx, args[1:], stdin, stdout, stderr)
	case "pre-invocation":
		return runHookPreInvocation(ctx, args[1:], stdin, stdout, stderr)
	case "post-tool":
		return runHookPostTool(ctx, args[1:], stdin, stdout, stderr)
	case "stop":
		return runHookStop(ctx, args[1:], stdin, stdout, stderr)
	case "auto-review-worker":
		return runHookAutoReviewWorker(ctx, args[1:], stdout, stderr)
	case "install":
		return runHookInstall(ctx, args[1:], stdout, stderr)
	case "git-pre-commit":
		ws := ""
		if len(args) > 1 {
			ws = args[1]
		}
		opPath, err := config.OperatorConfigPath()
		if err != nil {
			writeRedactedErrf(stderr, "hook git-pre-commit error: failed resolving operator config path: %v\n", err)
			return 1
		}
		return hook.RunGitPreCommitWithOptions(ws, stdout, stderr, hook.HookOptions{
			SessionsDir:      sessionsDir(),
			PolicyConfigPath: opPath,
		})
	case "git-pre-push":
		ws := ""
		if len(args) > 1 {
			ws = args[1]
		}
		opPath, err := config.OperatorConfigPath()
		if err != nil {
			writeRedactedErrf(stderr, "hook git-pre-push error: failed resolving operator config path: %v\n", err)
			return 1
		}
		return hook.RunGitPrePushWithOptions(ws, stdin, stdout, stderr, hook.HookOptions{
			SessionsDir:      sessionsDir(),
			PolicyConfigPath: opPath,
		})
	default:
		writeRedactedErrf(stderr, "unknown hook mode %q (expected pre-tool, user-prompt, pre-invocation, post-tool, stop, auto-review-worker, install, git-pre-commit, or git-pre-push)\n", args[0])
		return 2
	}
}

func formatDurationMinutes(d time.Duration) string {
	if d > 0 && d%time.Minute == 0 {
		return fmt.Sprintf("%dm", int(d/time.Minute))
	}
	return d.String()
}

func sameConfigPath(a, b string) bool {
	na, errA := config.NormalizeWorkspacePath(a)
	nb, errB := config.NormalizeWorkspacePath(b)
	if errA != nil || errB != nil {
		return filepath.Clean(a) == filepath.Clean(b)
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(na, nb)
	}
	return na == nb
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	var out []string
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

type multiStringFlag []string

func (m *multiStringFlag) String() string {
	return strings.Join(*m, ",")
}

func (m *multiStringFlag) Set(val string) error {
	*m = append(*m, val)
	return nil
}

// parseArtifactPathFlags parses repeatable --artifact values while preserving literal boundary
// whitespace (never trimming `" spec.md"` into `"spec.md"`). Supports both repeatable flags
// (`--artifact "a.md" --artifact " spec.md"`) and legacy single-flag CSV (`--artifact a.md,b.md`) (F-008).
func parseArtifactPathFlags(rawValues []string, workspaceRoot string) []string {
	if len(rawValues) == 0 {
		return nil
	}
	var out []string
	if len(rawValues) > 1 {
		for _, v := range rawValues {
			if v != "" {
				out = append(out, v)
			}
		}
		return out
	}
	single := rawValues[0]
	if single == "" {
		return nil
	}
	if !strings.Contains(single, ",") {
		return []string{single}
	}
	// If the literal path containing a comma exists on disk, treat it as a single path.
	if workspaceRoot != "" {
		cand := single
		if !filepath.IsAbs(filepath.FromSlash(cand)) {
			cand = filepath.Join(workspaceRoot, filepath.FromSlash(cand))
		}
		if _, err := os.Stat(cand); err == nil {
			return []string{single}
		}
	}
	for _, p := range strings.Split(single, ",") {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// parseHostCmdJSONFlags parses repeatable --host-cmd-json values (each a JSON object,
// JSON array of HostCommandOutput objects, or @path/to/file.json) enforcing explicit exit_code (F-019).
func parseHostCmdJSONFlags(rawValues []string) ([]types.HostCommandOutput, error) {
	var out []types.HostCommandOutput
	for _, raw := range rawValues {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		var data []byte
		if strings.HasPrefix(s, "@") {
			path := strings.TrimSpace(s[1:])
			if path == "" {
				return nil, errors.New("empty @file path for --host-cmd-json")
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return nil, fmt.Errorf("read --host-cmd-json file %q: %w", path, err)
			}
			data = b
		} else {
			data = []byte(s)
		}
		trimmed := strings.TrimSpace(string(data))
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "[") {
			var arr []types.HostCommandOutput
			if err := json.Unmarshal([]byte(trimmed), &arr); err != nil {
				return nil, err
			}
			out = append(out, arr...)
		} else {
			var one types.HostCommandOutput
			if err := json.Unmarshal([]byte(trimmed), &one); err != nil {
				return nil, err
			}
			out = append(out, one)
		}
	}
	return out, nil
}

func formatUsageSummary(u types.TokenUsage) string {
	if u.ReportedCalls == 0 {
		return fmt.Sprintf("unavailable (%d call(s))", u.Calls)
	}
	status := "complete"
	if !u.UsageComplete {
		status = fmt.Sprintf("partial %d/%d calls", u.ReportedCalls, u.Calls)
	}
	extra := ""
	if u.ReasoningTokens > 0 {
		extra += fmt.Sprintf(" reasoning=%d", u.ReasoningTokens)
	}
	if u.CacheReadTokens > 0 {
		extra += fmt.Sprintf(" cache_read=%d", u.CacheReadTokens)
	}
	return fmt.Sprintf("prompt=%d completion=%d%s total=%d (%s)", u.PromptTokens, u.CompletionTokens, extra, u.TotalTokens, status)
}

func redactStringSlice(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = redactCLIString(s)
	}
	return out
}

func sortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func redactFindingForCLI(f types.Finding) types.Finding {
	f.ID = redactCLIString(f.ID)
	f.OptionID = redactCLIString(f.OptionID)
	f.Location = redactCLIString(f.Location)
	f.Summary = redactCLIString(f.Summary)
	f.Evidence = redactCLIString(f.Evidence)
	f.CounterexampleOrImpact = redactCLIString(f.CounterexampleOrImpact)
	f.WhyTestsMissedIt = redactCLIString(f.WhyTestsMissedIt)
	f.MinimalFix = redactCLIString(f.MinimalFix)
	return f
}

func redactFindingsForCLI(in []types.Finding) []types.Finding {
	if in == nil {
		return nil
	}
	out := make([]types.Finding, len(in))
	for i, f := range in {
		out[i] = redactFindingForCLI(f)
	}
	return out
}

func redactOptionEvaluationForCLI(oe *types.OptionEvaluation) *types.OptionEvaluation {
	if oe == nil {
		return nil
	}
	cp := *oe
	cp.RecommendedOption = redactCLIString(cp.RecommendedOption)
	cp.Rationale = redactCLIString(cp.Rationale)
	cp.SuggestedAlternative = redactCLIString(cp.SuggestedAlternative)
	if oe.Options != nil {
		cp.Options = make([]types.OptionAssessment, len(oe.Options))
		for i, opt := range oe.Options {
			opt.OptionID = redactCLIString(opt.OptionID)
			opt.Title = redactCLIString(opt.Title)
			opt.Feasibility = redactCLIString(opt.Feasibility)
			opt.Pros = redactStringSlice(opt.Pros)
			opt.Cons = redactStringSlice(opt.Cons)
			opt.Dealbreakers = redactStringSlice(opt.Dealbreakers)
			opt.CodebaseEvidence = redactStringSlice(opt.CodebaseEvidence)
			cp.Options[i] = opt
		}
	}
	return &cp
}

func redactRoundResultForCLI(rr *types.RoundResult) *types.RoundResult {
	if rr == nil {
		return nil
	}
	cp := *rr
	cp.Summary = redactCLIString(cp.Summary)
	if rr.DerivedInvariants != nil {
		cp.DerivedInvariants = make([]types.DerivedInvariant, len(rr.DerivedInvariants))
		for i, inv := range rr.DerivedInvariants {
			inv.ID = redactCLIString(inv.ID)
			inv.Description = redactCLIString(inv.Description)
			inv.SourceRef = redactCLIString(inv.SourceRef)
			cp.DerivedInvariants[i] = inv
		}
	}
	if rr.Stage1PlanChecks != nil {
		cp.Stage1PlanChecks = make([]types.Stage1Check, len(rr.Stage1PlanChecks))
		for i, chk := range rr.Stage1PlanChecks {
			chk.Requirement = redactCLIString(chk.Requirement)
			chk.Status = redactCLIString(chk.Status)
			chk.Evidence = redactCLIString(chk.Evidence)
			cp.Stage1PlanChecks[i] = chk
		}
	}
	if rr.Stage2CodeAndTests.CommandsRun != nil {
		cp.Stage2CodeAndTests.CommandsRun = make([]types.ExecutedCommandResult, len(rr.Stage2CodeAndTests.CommandsRun))
		for i, cmd := range rr.Stage2CodeAndTests.CommandsRun {
			cmd.CommandID = redactCLIString(cmd.CommandID)
			cmd.Command = redactStringSlice(cmd.Command)
			cmd.Status = redactCLIString(cmd.Status)
			cmd.Output = redactCLIString(cmd.Output)
			cmd.Reason = redactCLIString(cmd.Reason)
			cp.Stage2CodeAndTests.CommandsRun[i] = cmd
		}
	}
	cp.Stage2CodeAndTests.RequestedHostCommands = redactStringSlice(rr.Stage2CodeAndTests.RequestedHostCommands)
	cp.Stage2CodeAndTests.Findings = redactFindingsForCLI(rr.Stage2CodeAndTests.Findings)
	cp.Stage3SecurityInvariants.Findings = redactFindingsForCLI(rr.Stage3SecurityInvariants.Findings)
	cp.OptionEvaluation = redactOptionEvaluationForCLI(rr.OptionEvaluation)
	cp.Findings = redactFindingsForCLI(rr.Findings)
	cp.GateNotes = redactStringSlice(rr.GateNotes)
	return &cp
}

func redactSynthesizedReportForCLI(sr *types.SynthesizedReport) *types.SynthesizedReport {
	if sr == nil {
		return nil
	}
	cp := *sr
	if sr.PerModelVerdicts != nil {
		cp.PerModelVerdicts = make(map[string]types.Verdict, len(sr.PerModelVerdicts))
		for _, k := range sortedMapKeys(sr.PerModelVerdicts) {
			cp.PerModelVerdicts[redactCLIString(k)] = sr.PerModelVerdicts[k]
		}
	}
	if sr.PerModelResults != nil {
		cp.PerModelResults = make(map[string]*types.RoundResult, len(sr.PerModelResults))
		for _, k := range sortedMapKeys(sr.PerModelResults) {
			cp.PerModelResults[redactCLIString(k)] = redactRoundResultForCLI(sr.PerModelResults[k])
		}
	}
	if sr.UsedModels != nil {
		cp.UsedModels = make(map[string]string, len(sr.UsedModels))
		for _, k := range sortedMapKeys(sr.UsedModels) {
			cp.UsedModels[redactCLIString(k)] = redactCLIString(sr.UsedModels[k])
		}
	}
	if sr.FailedModels != nil {
		cp.FailedModels = make(map[string]string, len(sr.FailedModels))
		for _, k := range sortedMapKeys(sr.FailedModels) {
			cp.FailedModels[redactCLIString(k)] = redactCLIString(sr.FailedModels[k])
		}
	}
	if sr.ConsensusIssues != nil {
		cp.ConsensusIssues = make([]types.CorrelationGroup, len(sr.ConsensusIssues))
		for i, cg := range sr.ConsensusIssues {
			cg.ID = redactCLIString(cg.ID)
			cg.Location = redactCLIString(cg.Location)
			cg.FindingIDs = redactStringSlice(cg.FindingIDs)
			cg.Models = redactStringSlice(cg.Models)
			cp.ConsensusIssues[i] = cg
		}
	}
	if sr.SingleModelCatches != nil {
		cp.SingleModelCatches = make([]types.SingleModelCatch, len(sr.SingleModelCatches))
		for i, smc := range sr.SingleModelCatches {
			smc.ModelAlias = redactCLIString(smc.ModelAlias)
			smc.Finding = redactFindingForCLI(smc.Finding)
			cp.SingleModelCatches[i] = smc
		}
	}
	if sr.DirectDisagreements != nil {
		cp.DirectDisagreements = make([]types.Disagreement, len(sr.DirectDisagreements))
		for i, d := range sr.DirectDisagreements {
			d.Area = redactCLIString(d.Area)
			d.Note = redactCLIString(d.Note)
			if d.ModelVerdicts != nil {
				mv := make(map[string]types.Verdict, len(d.ModelVerdicts))
				for _, k := range sortedMapKeys(d.ModelVerdicts) {
					mv[redactCLIString(k)] = d.ModelVerdicts[k]
				}
				d.ModelVerdicts = mv
			}
			cp.DirectDisagreements[i] = d
		}
	}
	cp.AllRequestedHostCmds = redactStringSlice(sr.AllRequestedHostCmds)
	return &cp
}

func redactCompactSummaryForCLI(cs *transport.CompactAuditSummary) *transport.CompactAuditSummary {
	if cs == nil {
		return nil
	}
	cp := *cs
	cp.Summary = redactCLIString(cp.Summary)
	if cs.SeverityCounts != nil {
		cp.SeverityCounts = make(map[string]int, len(cs.SeverityCounts))
		for k, v := range cs.SeverityCounts {
			cp.SeverityCounts[redactCLIString(k)] = v
		}
	}
	cp.BlockingSummaries = redactStringSlice(cs.BlockingSummaries)
	if cs.SuggestedFixGroups != nil {
		cp.SuggestedFixGroups = make(map[string][]string, len(cs.SuggestedFixGroups))
		for _, k := range sortedMapKeys(cs.SuggestedFixGroups) {
			cp.SuggestedFixGroups[redactCLIString(k)] = redactStringSlice(cs.SuggestedFixGroups[k])
		}
	}
	cp.RequestedHostCommands = redactStringSlice(cs.RequestedHostCommands)
	cp.OptionEvaluation = redactOptionEvaluationForCLI(cs.OptionEvaluation)
	if cs.PerModelOptionEvaluations != nil {
		cp.PerModelOptionEvaluations = make(map[string]*types.OptionEvaluation, len(cs.PerModelOptionEvaluations))
		for _, k := range sortedMapKeys(cs.PerModelOptionEvaluations) {
			cp.PerModelOptionEvaluations[redactCLIString(k)] = redactOptionEvaluationForCLI(cs.PerModelOptionEvaluations[k])
		}
	}
	cp.GateNotes = redactStringSlice(cs.GateNotes)
	cp.DetailHint = redactCLIString(cp.DetailHint)
	return &cp
}

func redactApprovalSummaryForCLI(a *transport.ApprovalSummary) *transport.ApprovalSummary {
	if a == nil {
		return nil
	}
	cp := *a
	cp.Reason = redactCLIString(cp.Reason)
	cp.AcknowledgedIDs = redactStringSlice(a.AcknowledgedIDs)
	if a.Binding != nil {
		b := *a.Binding
		if a.Binding.FileHashes != nil {
			b.FileHashes = make(map[string]string, len(a.Binding.FileHashes))
			for _, k := range sortedMapKeys(a.Binding.FileHashes) {
				b.FileHashes[redactCLIString(k)] = redactCLIString(a.Binding.FileHashes[k])
			}
		}
		if a.Binding.StagedFileHashes != nil {
			b.StagedFileHashes = make(map[string]string, len(a.Binding.StagedFileHashes))
			for _, k := range sortedMapKeys(a.Binding.StagedFileHashes) {
				b.StagedFileHashes[redactCLIString(k)] = redactCLIString(a.Binding.StagedFileHashes[k])
			}
		}
		b.DeletedFiles = redactStringSlice(a.Binding.DeletedFiles)
		cp.Binding = &b
	}
	return &cp
}

func redactTelemetryForCLI(rt *types.RoundTelemetry) *types.RoundTelemetry {
	if rt == nil {
		return nil
	}
	cp := *rt
	if rt.ByModel != nil {
		cp.ByModel = make(map[string]types.TokenUsage, len(rt.ByModel))
		for _, k := range sortedMapKeys(rt.ByModel) {
			cp.ByModel[redactCLIString(k)] = rt.ByModel[k]
		}
	}
	if rt.Attempts != nil {
		cp.Attempts = make([]types.AttemptTelemetry, len(rt.Attempts))
		for i, att := range rt.Attempts {
			att.ModelAlias = redactCLIString(att.ModelAlias)
			att.Model = redactCLIString(att.Model)
			att.Error = redactCLIString(att.Error)
			cp.Attempts[i] = att
		}
	}
	return &cp
}

func redactCostLedgerForCLI(cl *types.CostLedgerSnapshot) *types.CostLedgerSnapshot {
	if cl == nil {
		return nil
	}
	cp := *cl
	cp.BoundViolationReason = redactCLIString(cp.BoundViolationReason)
	if cl.Entries != nil {
		cp.Entries = make([]types.CostEntry, len(cl.Entries))
		for i, e := range cl.Entries {
			e.ReservationID = redactCLIString(e.ReservationID)
			e.AuditID = redactCLIString(e.AuditID)
			e.AttemptID = redactCLIString(e.AttemptID)
			e.ReviewerAlias = redactCLIString(e.ReviewerAlias)
			e.Provider = redactCLIString(e.Provider)
			e.Model = redactCLIString(e.Model)
			e.Phase = redactCLIString(e.Phase)
			e.Status = redactCLIString(e.Status)
			cp.Entries[i] = e
		}
	}
	return &cp
}

func redactModelsResponseForCLI(resp *transport.ModelsResponse) *transport.ModelsResponse {
	if resp == nil {
		return nil
	}
	cp := *resp
	cp.HostFamily = redactCLIString(cp.HostFamily)
	cp.MagpieError = redactCLIString(cp.MagpieError)
	if resp.Models != nil {
		cp.Models = make([]transport.ModelStatusInfo, len(resp.Models))
		for i, m := range resp.Models {
			m.Alias = redactCLIString(m.Alias)
			m.Family = redactCLIString(m.Family)
			m.Engine = redactCLIString(m.Engine)
			m.Provider = redactCLIString(m.Provider)
			m.Model = redactCLIString(m.Model)
			m.APIFormat = redactCLIString(m.APIFormat)
			cp.Models[i] = m
		}
	}
	if resp.Providers != nil {
		cp.Providers = make([]types.ProviderStatusInfo, len(resp.Providers))
		for i, p := range resp.Providers {
			p.Name = redactCLIString(p.Name)
			p.Type = redactCLIString(p.Type)
			p.BaseURL = redactCLIString(p.BaseURL)
			p.Error = redactCLIString(p.Error)
			p.CircuitState = redactCLIString(p.CircuitState)
			p.Models = redactStringSlice(p.Models)
			cp.Providers[i] = p
		}
	}
	return &cp
}

func printModelsResult(w io.Writer, resp *transport.ModelsResponse, asJSON bool) {
	if asJSON {
		b, _ := json.MarshalIndent(redactModelsResponseForCLI(resp), "", "  ")
		fmt.Fprintln(w, string(b))
		return
	}
	if resp == nil {
		return
	}
	hostFam := resp.HostFamily
	if hostFam == "" {
		hostFam = "(unset)"
	}
	writeRedactedf(w, "Host family: %s | Default reviewer_count: %d | Reverify scope: %s\n",
		hostFam, resp.DefaultCount, resp.DefaultReverify)
	if resp.MagpieReachable {
		writeRedacted(w, "Magpie: reachable\n")
	} else if resp.MagpieError != "" {
		writeRedactedf(w, "Magpie: UNREACHABLE (%s)\n", resp.MagpieError)
	} else {
		writeRedacted(w, "Magpie: UNREACHABLE\n")
	}
	if len(resp.Models) == 0 {
		writeRedacted(w, "\nConfigured models: (none)\n")
	} else {
		writeRedactedf(w, "\nConfigured models (%d):\n", len(resp.Models))
		writeRedactedf(w, "  %-18s %-12s %-14s %-18s %-28s %-10s %s\n",
			"ALIAS", "FAMILY", "PROVIDER", "API_FORMAT", "MODEL", "ELIGIBLE", "STATUS")
		for _, m := range resp.Models {
			prov := m.Provider
			if prov == "" {
				prov = m.Engine
			}
			elig := "yes"
			if !m.Eligible {
				if m.ExcludedSameFamily {
					elig = "no(same)"
				} else {
					elig = "no"
				}
			}
			status := "offline"
			if m.PresentInMagpie {
				status = "online"
			}
			writeRedactedf(w, "  %-18s %-12s %-14s %-18s %-28s %-10s %s\n",
				m.Alias, m.Family, prov, m.APIFormat, m.Model, elig, status)
		}
	}
	if len(resp.Providers) > 0 {
		writeRedactedf(w, "\nProviders (%d):\n", len(resp.Providers))
		writeRedactedf(w, "  %-16s %-14s %-10s %-10s %-18s %s\n",
			"NAME", "TYPE", "SCOPE", "CIRCUIT", "STATUS", "ENDPOINT")
		for _, p := range resp.Providers {
			scope := "local"
			if p.IsExternal {
				scope = "external"
			}
			circuit := p.CircuitState
			if circuit == "" {
				circuit = "closed"
			}
			st := fmt.Sprintf("online(%d)", len(p.Models))
			if !p.Reachable {
				st = "UNREACHABLE"
				if p.Error != "" {
					st = "UNREACHABLE: " + p.Error
				}
			}
			writeRedactedf(w, "  %-16s %-14s %-10s %-10s %-18s %s\n",
				p.Name, p.Type, scope, circuit, st, p.BaseURL)
		}
	}
}

// redactAuditResponseForCLI returns a non-mutating redacted copy of resp for CLI JSON output,
// masking sensitive override tokens and provider/credential secrets in diagnostic and report strings
// while preserving JSON keys, structure, value types, core metadata, and non-sensitive content.
func redactAuditResponseForCLI(resp *transport.AuditResponse) *transport.AuditResponse {
	if resp == nil {
		return nil
	}
	cp := *resp
	cp.HostFamily = redactCLIString(cp.HostFamily)
	cp.Reviewers = redactStringSlice(resp.Reviewers)
	cp.Roles = redactStringSlice(resp.Roles)
	cp.NextAction = redactCLIString(cp.NextAction)
	if resp.Progress != nil {
		p := *resp.Progress
		p.ModelAlias = redactCLIString(p.ModelAlias)
		p.Activity = redactCLIString(p.Activity)
		cp.Progress = &p
	}
	cp.Report = redactRoundResultForCLI(resp.Report)
	cp.MultiModelReport = redactSynthesizedReportForCLI(resp.MultiModelReport)
	cp.CompactSummary = redactCompactSummaryForCLI(resp.CompactSummary)
	cp.SessionPath = redactCLIString(cp.SessionPath)
	cp.HumanApproval = redactApprovalSummaryForCLI(resp.HumanApproval)
	cp.LatestTelemetry = redactTelemetryForCLI(resp.LatestTelemetry)
	if resp.CumulativeUsage != nil {
		u := *resp.CumulativeUsage
		cp.CumulativeUsage = &u
	}
	if resp.EstimatedCostUSD != nil {
		c := *resp.EstimatedCostUSD
		cp.EstimatedCostUSD = &c
	}
	cp.CostLedger = redactCostLedgerForCLI(resp.CostLedger)
	cp.CollaborationState = types.CollaborationState(redactCLIString(string(cp.CollaborationState)))
	cp.BaselineID = redactCLIString(cp.BaselineID)
	cp.Warnings = redactStringSlice(resp.Warnings)
	cp.Error = redactCLIString(cp.Error)
	return &cp
}

func fallbackDash(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return "-"
	}
	return trimmed
}

// singleLineRedacted scrubs secrets BEFORE flattening newlines so multi-line PEM blocks
// are always redacted cleanly before table rendering.
func singleLineRedacted(s string) string {
	redacted := redactCLIString(s)
	redacted = strings.ReplaceAll(redacted, "\r\n", " ")
	redacted = strings.ReplaceAll(redacted, "\n", " ")
	redacted = strings.ReplaceAll(redacted, "\r", " ")
	redacted = strings.ReplaceAll(redacted, "\t", " ")
	return strings.TrimSpace(redacted)
}

func redactStringMapForCLI(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for _, k := range sortedMapKeys(in) {
		out[redactCLIString(k)] = redactCLIString(in[k])
	}
	return out
}

func redactStringIntMapForCLI(in map[string]int) map[string]int {
	if in == nil {
		return nil
	}
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make(map[string]int, len(in))
	for _, k := range keys {
		out[redactCLIString(k)] = in[k]
	}
	return out
}

func redactDecisionContractSignaturesForCLI(in []types.DecisionContractSignature) []types.DecisionContractSignature {
	if in == nil {
		return nil
	}
	out := make([]types.DecisionContractSignature, len(in))
	for i, c := range in {
		c.Path = redactCLIString(c.Path)
		c.FileSHA256 = redactCLIString(c.FileSHA256)
		c.ExportedSignatureDigest = redactCLIString(c.ExportedSignatureDigest)
		out[i] = c
	}
	return out
}

func redactAlternativeEvaluationForCLI(ev *types.AlternativeEvaluation) *types.AlternativeEvaluation {
	if ev == nil {
		return nil
	}
	cp := *ev
	cp.SupportingEvidence = redactStringSlice(ev.SupportingEvidence)
	cp.Advantages = redactStringSlice(ev.Advantages)
	cp.Disadvantages = redactStringSlice(ev.Disadvantages)
	cp.HiddenDependencies = redactStringSlice(ev.HiddenDependencies)
	cp.LongTermConsequences = redactStringSlice(ev.LongTermConsequences)
	cp.UnresolvedUncertainties = redactStringSlice(ev.UnresolvedUncertainties)
	return &cp
}

func redactDecisionBriefForCLI(brief *types.DecisionBrief) *types.DecisionBrief {
	if brief == nil {
		return nil
	}
	cp := *brief
	cp.DecisionAuthority = redactCLIString(cp.DecisionAuthority)
	cp.DecisionID = redactCLIString(cp.DecisionID)
	cp.Outcome = types.DecisionOutcome(redactCLIString(string(cp.Outcome)))
	if brief.AlternativesEvaluated != nil {
		cp.AlternativesEvaluated = make([]types.AlternativeComparisonRow, len(brief.AlternativesEvaluated))
		for i, row := range brief.AlternativesEvaluated {
			row.ProposalID = redactCLIString(row.ProposalID)
			row.Title = redactCLIString(row.Title)
			row.Status = redactCLIString(row.Status)
			row.Author = redactCLIString(row.Author)
			row.Evaluation = redactAlternativeEvaluationForCLI(row.Evaluation)
			cp.AlternativesEvaluated[i] = row
		}
	}
	if brief.TradeoffComparison != nil {
		cp.TradeoffComparison = make([]types.DimensionComparisonRow, len(brief.TradeoffComparison))
		for i, row := range brief.TradeoffComparison {
			row.Dimension = redactCLIString(row.Dimension)
			row.ScoresByProposal = redactStringIntMapForCLI(row.ScoresByProposal)
			row.LeadingProposalID = redactCLIString(row.LeadingProposalID)
			row.TradeoffNote = redactCLIString(row.TradeoffNote)
			cp.TradeoffComparison[i] = row
		}
	}
	cp.SupportingEvidence = redactStringSlice(brief.SupportingEvidence)
	cp.Advantages = redactStringSlice(brief.Advantages)
	cp.Disadvantages = redactStringSlice(brief.Disadvantages)
	cp.HiddenDependencies = redactStringSlice(brief.HiddenDependencies)
	cp.LongTermConsequences = redactStringSlice(brief.LongTermConsequences)
	cp.AcceptedRecommendations = redactStringSlice(brief.AcceptedRecommendations)
	cp.RejectedAlternatives = redactStringSlice(brief.RejectedAlternatives)
	cp.RejectedAlternativeReasons = redactStringMapForCLI(brief.RejectedAlternativeReasons)
	cp.UnresolvedUncertainties = redactStringSlice(brief.UnresolvedUncertainties)
	cp.ProposalDispositionsUsed = redactStringMapForCLI(brief.ProposalDispositionsUsed)
	return &cp
}

func redactDecisionFreshnessForCLI(rep *types.DecisionFreshnessReport) *types.DecisionFreshnessReport {
	if rep == nil {
		return nil
	}
	cp := *rep
	cp.LiveSnapshotFormat = redactCLIString(cp.LiveSnapshotFormat)
	cp.LiveSnapshotSHA = redactCLIString(cp.LiveSnapshotSHA)
	if rep.Entries != nil {
		cp.Entries = make([]types.DecisionFreshnessStatus, len(rep.Entries))
		for i, e := range rep.Entries {
			e.DecisionID = redactCLIString(e.DecisionID)
			e.Outcome = redactCLIString(e.Outcome)
			e.StaleReason = redactCLIString(e.StaleReason)
			e.SupersededBy = redactCLIString(e.SupersededBy)
			e.SnapshotFormat = redactCLIString(e.SnapshotFormat)
			e.SnapshotComparison = redactCLIString(e.SnapshotComparison)
			e.ContractComparison = redactCLIString(e.ContractComparison)
			e.ChangedPaths = redactStringSlice(e.ChangedPaths)
			e.RequirementComparison = redactCLIString(e.RequirementComparison)
			e.ChangedRequirementPaths = redactStringSlice(e.ChangedRequirementPaths)
			e.CodeInventoryComparison = redactCLIString(e.CodeInventoryComparison)
			cp.Entries[i] = e
		}
	}
	return &cp
}

func redactDecisionRecordForCLI(rec types.DecisionRecord) types.DecisionRecord {
	rec.ID = redactCLIString(rec.ID)
	rec.AuditID = redactCLIString(rec.AuditID)
	rec.ThreadID = redactCLIString(rec.ThreadID)
	rec.FindingIDs = redactStringSlice(rec.FindingIDs)
	rec.ProposalIDs = redactStringSlice(rec.ProposalIDs)
	rec.ProposalDispositions = redactStringMapForCLI(rec.ProposalDispositions)
	rec.Outcome = types.DecisionOutcome(redactCLIString(string(rec.Outcome)))
	rec.Rationale = redactCLIString(rec.Rationale)
	rec.AcceptedRisks = redactStringSlice(rec.AcceptedRisks)
	rec.AcceptedRecommendations = redactStringSlice(rec.AcceptedRecommendations)
	rec.RejectedAlternatives = redactStringSlice(rec.RejectedAlternatives)
	rec.RejectedAlternativeReasons = redactStringMapForCLI(rec.RejectedAlternativeReasons)
	rec.SnapshotSHA = redactCLIString(rec.SnapshotSHA)
	rec.SnapshotFormat = redactCLIString(rec.SnapshotFormat)
	rec.ContractBaseline = redactDecisionContractSignaturesForCLI(rec.ContractBaseline)
	rec.RequirementBaseline = redactDecisionContractSignaturesForCLI(rec.RequirementBaseline)
	rec.CodeInventorySHA256 = redactCLIString(rec.CodeInventorySHA256)
	rec.Evaluation = redactAlternativeEvaluationForCLI(rec.Evaluation)
	rec.SupersedesDecisionID = redactCLIString(rec.SupersedesDecisionID)
	rec.Author = redactCLIString(rec.Author)
	rec.RecordDigest = redactCLIString(rec.RecordDigest)
	return rec
}

func redactDecideResponseForCLI(resp *transport.DecideResponse) *transport.DecideResponse {
	if resp == nil {
		return nil
	}
	cp := *resp
	cp.AuditID = redactCLIString(cp.AuditID)
	cp.CollaborationState = types.CollaborationState(redactCLIString(string(cp.CollaborationState)))
	if resp.Decision != nil {
		d := redactDecisionRecordForCLI(*resp.Decision)
		cp.Decision = &d
	}
	if resp.Decisions != nil {
		cp.Decisions = make([]types.DecisionRecord, len(resp.Decisions))
		for i, d := range resp.Decisions {
			cp.Decisions[i] = redactDecisionRecordForCLI(d)
		}
	}
	cp.DecisionBrief = redactDecisionBriefForCLI(resp.DecisionBrief)
	cp.Freshness = redactDecisionFreshnessForCLI(resp.Freshness)
	cp.NextAction = redactCLIString(cp.NextAction)
	cp.Warnings = redactStringSlice(resp.Warnings)
	return &cp
}

func redactFindingEnrichmentForCLI(f types.FindingEnrichment) types.FindingEnrichment {
	f.FindingID = redactCLIString(f.FindingID)
	f.Lineage.CanonicalID = redactCLIString(f.Lineage.CanonicalID)
	f.Lineage.RawID = redactCLIString(f.Lineage.RawID)
	f.Lineage.DisplayID = redactCLIString(f.Lineage.DisplayID)
	f.Lineage.ClaimLocation = redactCLIString(f.Lineage.ClaimLocation)
	f.Lineage.ClaimOptionID = redactCLIString(f.Lineage.ClaimOptionID)
	f.Lineage.OriginType = redactCLIString(f.Lineage.OriginType)
	f.Lineage.ReviewerAlias = redactCLIString(f.Lineage.ReviewerAlias)
	f.Lineage.SynthesizedID = redactCLIString(f.Lineage.SynthesizedID)
	f.Lineage.CorrelationGroupID = redactCLIString(f.Lineage.CorrelationGroupID)
	f.Lineage.PriorCanonicalID = redactCLIString(f.Lineage.PriorCanonicalID)
	f.Severity = types.Severity(redactCLIString(string(f.Severity)))
	f.Status = types.FindingStatus(redactCLIString(string(f.Status)))
	f.Summary = redactCLIString(f.Summary)
	f.ClaimEvidence = redactCLIString(f.ClaimEvidence)
	f.Category = types.FindingCategory(redactCLIString(string(f.Category)))
	f.RequirementClass = types.RequirementClass(redactCLIString(string(f.RequirementClass)))
	f.DiscoveryOrigin = redactCLIString(f.DiscoveryOrigin)
	f.ExpectedBehavior = redactCLIString(f.ExpectedBehavior)
	f.ActualBehavior = redactCLIString(f.ActualBehavior)
	f.RootCause = redactCLIString(f.RootCause)
	f.UserImpact = redactCLIString(f.UserImpact)
	f.EvidenceRefs = redactStringSlice(f.EvidenceRefs)
	f.AffectedFiles = redactStringSlice(f.AffectedFiles)
	f.ReproductionSteps = redactStringSlice(f.ReproductionSteps)
	if f.VerificationCheck != nil {
		chk := *f.VerificationCheck
		if chk.ExpectedExitCode != nil {
			code := *chk.ExpectedExitCode
			chk.ExpectedExitCode = &code
		}
		chk.FindingID = redactCLIString(chk.FindingID)
		chk.ExpectedSubstring = redactCLIString(chk.ExpectedSubstring)
		chk.ForbiddenSubstring = redactCLIString(chk.ForbiddenSubstring)
		chk.CommandID = redactCLIString(chk.CommandID)
		chk.ExpectedOutput = redactCLIString(chk.ExpectedOutput)
		f.VerificationCheck = &chk
	}
	f.ValidationState = types.ValidationState(redactCLIString(string(f.ValidationState)))
	f.ValidationReason = redactCLIString(f.ValidationReason)
	f.ValidationSnapshotSHA = redactCLIString(f.ValidationSnapshotSHA)
	return f
}

func redactEvidenceReferenceForCLI(ev types.EvidenceReference) types.EvidenceReference {
	ev.ID = redactCLIString(ev.ID)
	ev.Kind = types.EvidenceKind(redactCLIString(string(ev.Kind)))
	ev.FindingIDs = redactStringSlice(ev.FindingIDs)
	ev.Path = redactCLIString(ev.Path)
	ev.ContentSHA256 = redactCLIString(ev.ContentSHA256)
	ev.SnapshotSHA = redactCLIString(ev.SnapshotSHA)
	ev.CommandID = redactCLIString(ev.CommandID)
	ev.Command = redactStringSlice(ev.Command)
	if ev.ExitCode != nil {
		code := *ev.ExitCode
		ev.ExitCode = &code
	}
	ev.OutputDigest = redactCLIString(ev.OutputDigest)
	ev.Summary = redactCLIString(ev.Summary)
	ev.ProofSource = redactCLIString(ev.ProofSource)
	ev.CheckSummary = redactCLIString(ev.CheckSummary)
	ev.CheckDigest = redactCLIString(ev.CheckDigest)
	ev.CreatedBy = redactCLIString(ev.CreatedBy)
	return ev
}

func redactAuditReplayReportForCLI(rr *types.AuditReplayReport) *types.AuditReplayReport {
	if rr == nil {
		return nil
	}
	cp := *rr
	cp.AuditID = redactCLIString(cp.AuditID)
	cp.Mismatches = redactStringSlice(rr.Mismatches)
	cp.RecomputedStateDigest = redactCLIString(cp.RecomputedStateDigest)
	return &cp
}

func redactFindingsResponseForCLI(resp *transport.FindingsResponse) *transport.FindingsResponse {
	if resp == nil {
		return nil
	}
	cp := *resp
	cp.AuditID = redactCLIString(cp.AuditID)
	cp.CollaborationState = types.CollaborationState(redactCLIString(string(cp.CollaborationState)))
	if resp.Finding != nil {
		f := redactFindingEnrichmentForCLI(*resp.Finding)
		cp.Finding = &f
	}
	if resp.Findings != nil {
		cp.Findings = make([]types.FindingEnrichment, len(resp.Findings))
		for i, f := range resp.Findings {
			cp.Findings[i] = redactFindingEnrichmentForCLI(f)
		}
	}
	if resp.Evidence != nil {
		cp.Evidence = make([]types.EvidenceReference, len(resp.Evidence))
		for i, ev := range resp.Evidence {
			cp.Evidence[i] = redactEvidenceReferenceForCLI(ev)
		}
	}
	cp.ReplayReport = redactAuditReplayReportForCLI(resp.ReplayReport)
	cp.NextAction = redactCLIString(cp.NextAction)
	cp.Warnings = redactStringSlice(resp.Warnings)
	return &cp
}

func redactImprovementTaskForCLI(t types.ImprovementTask) types.ImprovementTask {
	t.ID = redactCLIString(t.ID)
	t.AuditID = redactCLIString(t.AuditID)
	t.Title = redactCLIString(t.Title)
	t.Description = redactCLIString(t.Description)
	t.DecisionID = redactCLIString(t.DecisionID)
	t.FindingIDs = redactStringSlice(t.FindingIDs)
	t.DependsOnTaskIDs = redactStringSlice(t.DependsOnTaskIDs)
	t.AffectedFiles = redactStringSlice(t.AffectedFiles)
	t.AcceptedSolutionKeys = redactStringSlice(t.AcceptedSolutionKeys)
	t.VerificationMode = types.TaskVerificationMode(redactCLIString(string(t.VerificationMode)))
	t.VerifyCommandIDs = redactStringSlice(t.VerifyCommandIDs)
	t.BaselineSnapshotSHA = redactCLIString(t.BaselineSnapshotSHA)
	t.BaselineSnapshotFormat = redactCLIString(t.BaselineSnapshotFormat)
	t.BaselineFileHashes = redactStringMapForCLI(t.BaselineFileHashes)
	t.BaselineMetadataHashes = redactStringMapForCLI(t.BaselineMetadataHashes)
	t.ImplementedSnapshotSHA = redactCLIString(t.ImplementedSnapshotSHA)
	t.ImplementedSnapshotFormat = redactCLIString(t.ImplementedSnapshotFormat)
	t.ImplementedFileHashes = redactStringMapForCLI(t.ImplementedFileHashes)
	t.ImplementedMetadataHashes = redactStringMapForCLI(t.ImplementedMetadataHashes)
	t.ReReviewAuditID = redactCLIString(t.ReReviewAuditID)
	t.ReReviewEffectiveModel = redactCLIString(t.ReReviewEffectiveModel)
	t.Status = types.ImprovementTaskStatus(redactCLIString(string(t.Status)))
	t.HostLifecycleStatus = redactCLIString(t.HostLifecycleStatus)
	t.HostLifecycleReason = redactCLIString(t.HostLifecycleReason)
	t.Milestones = redactTaskVerificationMilestonesForCLI(t.Milestones)
	t.DriftReason = redactCLIString(t.DriftReason)
	if t.VerificationProofs != nil {
		proofs := make([]types.TaskVerificationProof, len(t.VerificationProofs))
		for i, p := range t.VerificationProofs {
			p.Kind = redactCLIString(p.Kind)
			p.SnapshotSHA = redactCLIString(p.SnapshotSHA)
			p.EvidenceRefID = redactCLIString(p.EvidenceRefID)
			p.CommandID = redactCLIString(p.CommandID)
			p.Command = redactStringSlice(p.Command)
			if p.ExitCode != nil {
				code := *p.ExitCode
				p.ExitCode = &code
			}
			p.OutputDigest = redactCLIString(p.OutputDigest)
			p.ReReviewAuditID = redactCLIString(p.ReReviewAuditID)
			p.ReReviewVerdict = types.Verdict(redactCLIString(string(p.ReReviewVerdict)))
			p.ReReviewEffectiveModel = redactCLIString(p.ReReviewEffectiveModel)
			p.Summary = redactCLIString(p.Summary)
			proofs[i] = p
		}
		t.VerificationProofs = proofs
	}
	if t.History != nil {
		hist := make([]types.TaskTransition, len(t.History))
		for i, tr := range t.History {
			tr.FromStatus = types.ImprovementTaskStatus(redactCLIString(string(tr.FromStatus)))
			tr.ToStatus = types.ImprovementTaskStatus(redactCLIString(string(tr.ToStatus)))
			tr.Actor = redactCLIString(tr.Actor)
			tr.Reason = redactCLIString(tr.Reason)
			tr.SnapshotSHA = redactCLIString(tr.SnapshotSHA)
			hist[i] = tr
		}
		t.History = hist
	}
	if t.ActiveExecution != nil {
		ae := redactTaskExecutionAttemptForCLI(*t.ActiveExecution)
		t.ActiveExecution = &ae
	}
	if t.ExecutionHistory != nil {
		eh := make([]types.TaskExecutionAttempt, len(t.ExecutionHistory))
		for i, att := range t.ExecutionHistory {
			eh[i] = redactTaskExecutionAttemptForCLI(att)
		}
		t.ExecutionHistory = eh
	}
	return t
}

func redactTasksResponseForCLI(resp *transport.TasksResponse) *transport.TasksResponse {
	if resp == nil {
		return nil
	}
	cp := *resp
	cp.AuditID = redactCLIString(cp.AuditID)
	cp.CollaborationState = types.CollaborationState(redactCLIString(string(cp.CollaborationState)))
	if resp.Task != nil {
		t := redactImprovementTaskForCLI(*resp.Task)
		cp.Task = &t
	}
	if resp.Tasks != nil {
		cp.Tasks = make([]types.ImprovementTask, len(resp.Tasks))
		for i, t := range resp.Tasks {
			cp.Tasks[i] = redactImprovementTaskForCLI(t)
		}
	}
	if resp.ExecutionPlan != nil {
		ep := redactTaskExecutionPlanForCLI(*resp.ExecutionPlan)
		cp.ExecutionPlan = &ep
	}
	if resp.ActiveExecution != nil {
		ae := redactTaskExecutionAttemptForCLI(*resp.ActiveExecution)
		cp.ActiveExecution = &ae
	}
	if resp.RecoveryEntries != nil {
		cp.RecoveryEntries = redactPromotionRecoveryEntriesForCLI(resp.RecoveryEntries)
	}
	cp.PermissionSummary = redactCLIString(cp.PermissionSummary)
	cp.WorkflowCoordination = redactTaskWorkflowCoordinationForCLI(resp.WorkflowCoordination)
	if resp.CommandResults != nil {
		cp.CommandResults = redactExecutedCommandResultsForCLI(resp.CommandResults)
	}
	cp.DiagnosisSummary = redactCLIString(cp.DiagnosisSummary)
	cp.NextAction = redactCLIString(cp.NextAction)
	cp.Warnings = redactStringSlice(resp.Warnings)
	return &cp
}

func redactTaskVerificationMilestonesForCLI(m *types.TaskVerificationMilestones) *types.TaskVerificationMilestones {
	if m == nil {
		return nil
	}
	cp := *m
	cp.CodeModifiedSnapshotSHA = redactCLIString(cp.CodeModifiedSnapshotSHA)
	if m.CodeModifiedAt != nil {
		ts := *m.CodeModifiedAt
		cp.CodeModifiedAt = &ts
	}
	cp.TestsStatus = redactCLIString(cp.TestsStatus)
	cp.TestsMode = redactCLIString(cp.TestsMode)
	cp.TestsSnapshotSHA = redactCLIString(cp.TestsSnapshotSHA)
	cp.TestsCommandIDs = redactStringSlice(m.TestsCommandIDs)
	if m.TestsPassedAt != nil {
		ts := *m.TestsPassedAt
		cp.TestsPassedAt = &ts
	}
	cp.ReReviewAuditID = redactCLIString(cp.ReReviewAuditID)
	cp.ReviewerModel = redactCLIString(cp.ReviewerModel)
	cp.ReviewSnapshotSHA = redactCLIString(cp.ReviewSnapshotSHA)
	if m.ReviewPassedAt != nil {
		ts := *m.ReviewPassedAt
		cp.ReviewPassedAt = &ts
	}
	cp.InvalidatedReason = redactCLIString(cp.InvalidatedReason)
	return &cp
}

func redactTaskWorkflowCoordinationForCLI(wc *types.TaskWorkflowCoordination) *types.TaskWorkflowCoordination {
	if wc == nil {
		return nil
	}
	cp := *wc
	cp.ReadyTaskIDs = redactStringSlice(wc.ReadyTaskIDs)
	cp.TopologicalOrder = redactStringSlice(wc.TopologicalOrder)
	if wc.BlockedTasks != nil {
		cp.BlockedTasks = make(map[string][]string, len(wc.BlockedTasks))
		for k, deps := range wc.BlockedTasks {
			cp.BlockedTasks[redactCLIString(k)] = redactStringSlice(deps)
		}
	}
	if wc.PerTaskGuidance != nil {
		cp.PerTaskGuidance = make(map[string]types.TaskActionGuidance, len(wc.PerTaskGuidance))
		for k, g := range wc.PerTaskGuidance {
			g.TaskID = redactCLIString(g.TaskID)
			g.Status = types.ImprovementTaskStatus(redactCLIString(string(g.Status)))
			g.BlockedBy = redactStringSlice(g.BlockedBy)
			g.Milestones = redactTaskVerificationMilestonesForCLI(g.Milestones)
			g.NextStep = redactCLIString(g.NextStep)
			g.ReReviewPlanText = redactCLIString(g.ReReviewPlanText)
			cp.PerTaskGuidance[redactCLIString(k)] = g
		}
	}
	return &cp
}

// cliProgressMinInterval controls the minimum interval between CLI progress lines on stderr.
// Package tests may override it via t.Cleanup for fast, deterministic progress synchronization.
var cliProgressMinInterval = 250 * time.Millisecond

func newCLIProgressCallback(stderr io.Writer, minInterval time.Duration) (engine.ProgressCallback, func()) {
	if stderr == nil {
		return nil, func() {}
	}
	var (
		mu       sync.Mutex
		closed   bool
		lastEmit time.Time
		lastLine string
	)
	cb := func(snap types.ProgressSnapshot) {
		activity := strings.TrimSpace(snap.Activity)
		if activity == "" {
			return
		}
		var line string
		switch {
		case snap.Turn > 0 && snap.MaxTurns > 0:
			line = fmt.Sprintf("[round %d turn %d/%d] %s\n", snap.Round, snap.Turn, snap.MaxTurns, activity)
		case snap.Turn > 0:
			line = fmt.Sprintf("[round %d turn %d] %s\n", snap.Round, snap.Turn, activity)
		default:
			line = fmt.Sprintf("[round %d] %s\n", snap.Round, activity)
		}

		now := time.Now()
		mu.Lock()
		defer mu.Unlock()
		if closed || line == lastLine {
			return
		}
		if !lastEmit.IsZero() && minInterval > 0 && now.Sub(lastEmit) < minInterval {
			return
		}
		lastEmit = now
		lastLine = line
		writeRedactedErrf(stderr, "%s", line)
	}
	stop := func() {
		mu.Lock()
		closed = true
		mu.Unlock()
	}
	return cb, stop
}

func printAuditResult(w io.Writer, resp *transport.AuditResponse, asJSON bool) {
	if w == nil {
		return
	}
	if asJSON {
		b, _ := json.MarshalIndent(redactAuditResponseForCLI(resp), "", "  ")
		fmt.Fprintln(w, string(b))
		return
	}
	if resp == nil {
		return
	}
	writeRedactedf(w, "Audit ID: %s | Type: %s | Status: %s | Verdict: %s | Round: %d (substantive %d/%d)\n",
		resp.AuditID, resp.AuditType, resp.Status, resp.Verdict, resp.Round, resp.SubstantiveRound, resp.MaxRounds)
	if len(resp.Roles) > 0 {
		writeRedactedf(w, "Roles: %s\n", strings.Join(resp.Roles, ", "))
	}
	var collabParts []string
	if strings.TrimSpace(string(resp.CollaborationState)) != "" {
		collabParts = append(collabParts, fmt.Sprintf("state=%s", resp.CollaborationState))
	}
	if strings.TrimSpace(resp.BaselineID) != "" {
		collabParts = append(collabParts, fmt.Sprintf("baseline=%s", resp.BaselineID))
	}
	if resp.OpenThreads > 0 {
		collabParts = append(collabParts, fmt.Sprintf("open_threads=%d", resp.OpenThreads))
	}
	if resp.PendingDecisions > 0 {
		collabParts = append(collabParts, fmt.Sprintf("pending_decisions=%d", resp.PendingDecisions))
	}
	if resp.OpenTasks > 0 {
		collabParts = append(collabParts, fmt.Sprintf("open_tasks=%d", resp.OpenTasks))
	}
	if len(collabParts) > 0 {
		writeRedactedf(w, "Collaboration: %s\n", strings.Join(collabParts, " | "))
	}
	if resp.HumanApproval != nil {
		ackSuffix := ""
		if len(resp.HumanApproval.AcknowledgedIDs) > 0 {
			ackSuffix = fmt.Sprintf(" | acknowledged: %v", resp.HumanApproval.AcknowledgedIDs)
		}
		writeRedactedf(w, "Human Approval: approved at %s | reason: %s%s\n",
			resp.HumanApproval.ApprovedAt.Format(time.RFC3339), resp.HumanApproval.Reason, ackSuffix)
	}
	if resp.LatestTelemetry != nil {
		writeRedactedf(w, "Round telemetry: %dms | usage: %s\n", resp.LatestTelemetry.DurationMs, formatUsageSummary(resp.LatestTelemetry.TotalUsage))
	}
	if resp.CumulativeUsage != nil {
		writeRedactedf(w, "Session cumulative usage: %s\n", formatUsageSummary(*resp.CumulativeUsage))
	}
	if resp.EstimatedCostUSD != nil {
		writeRedactedf(w, "Estimated cost: $%.4f\n", *resp.EstimatedCostUSD)
	}
	if resp.CostLedger != nil && resp.CostLedger.BoundViolated {
		writeRedactedf(w, "Cost budget violated: %s\n", resp.CostLedger.BoundViolationReason)
	}
	if resp.Report != nil {
		if resp.Report.Summary != "" {
			writeRedactedf(w, "Summary: %s\n", resp.Report.Summary)
		}
		if oe := resp.Report.OptionEvaluation; oe != nil {
			writeRedactedf(w, "Recommended Option: %s | Rationale: %s\n", oe.RecommendedOption, oe.Rationale)
			for _, opt := range oe.Options {
				writeRedactedf(w, "  - Option %s [%s]: %s\n", opt.OptionID, opt.Feasibility, opt.Title)
			}
			if oe.SuggestedAlternative != "" {
				writeRedactedf(w, "Suggested Alternative: %s\n", oe.SuggestedAlternative)
			}
		}
		if len(resp.Report.Findings) > 0 {
			writeRedactedf(w, "Findings (%d):\n", len(resp.Report.Findings))
			for _, f := range resp.Report.Findings {
				optTag := ""
				if f.OptionID != "" {
					optTag = " opt=" + f.OptionID
				}
				writeRedactedf(w, "  - %s [%s %s%s] %s: %s\n", f.ID, f.Severity, f.Status, optTag, f.Location, f.Summary)
				if mf := strings.TrimSpace(f.MinimalFix); mf != "" {
					writeRedactedf(w, "      minimal_fix: %s\n", mf)
				}
			}
		}
	}
	if resp.MultiModelReport != nil {
		writeRedactedf(w, "Multi-model verdicts: %v (consensus=%d, single_catches=%d, disagreements=%d)\n",
			resp.MultiModelReport.PerModelVerdicts,
			len(resp.MultiModelReport.ConsensusIssues),
			len(resp.MultiModelReport.SingleModelCatches),
			len(resp.MultiModelReport.DirectDisagreements))
		for _, d := range resp.MultiModelReport.DirectDisagreements {
			writeRedactedf(w, "  - Disagreement [%s]: %s\n", d.Area, d.Note)
		}
	}
	for _, warn := range resp.Warnings {
		writeRedactedf(w, "Warning: %s\n", warn)
	}
	if resp.NextAction != "" {
		writeRedactedf(w, "Next: %s\n", resp.NextAction)
	}
	if resp.Error != "" {
		writeRedactedf(w, "Error: %s\n", resp.Error)
	}
}

func runAudit(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	ws := fs.String("workspace", ".", "Workspace root path")
	objective := fs.String("objective", "", "Neutral verification objective")
	auditType := fs.String("type", string(types.AuditCodeDelivery), "code_delivery|design_or_plan|general_artifact|option_selection")
	deliveryMode := fs.String("delivery-mode", "", "For code_delivery: pre_commit (default) or committed")
	planPath := fs.String("plan", "", "Plan/spec file path")
	var artifactFlags multiStringFlag
	fs.Var(&artifactFlags, "artifact", "Artifact file path (repeatable; or comma-separated without trimming literal boundary whitespace)")
	optionsJSON := fs.String("options-json", "", "JSON array of candidate options for option_selection")
	var hostCmdJSONs multiStringFlag
	fs.Var(&hostCmdJSONs, "host-cmd-json", "Host verification command output as JSON object/array or @file (repeatable; requires explicit exit_code)")
	diffBase := fs.String("diff-base", "", "Git diff base ref")
	modelsCSV := fs.String("models", "", "Comma-separated explicit models/aliases")
	count := fs.Int("count", 0, "Reviewer model count")
	callerFam := fs.String("caller-family", "", "Host model family")
	allowSame := fs.Bool("allow-same-family", false, "Allow same-family review")
	effort := fs.String("effort", "", "Optional one-round reasoning_effort override (low|medium|high|xhigh|none)")
	maxTurns := fs.Int("max-turns", 0, "Optional one-round max_turns override (0 inherits; explicit non-zero in [4, 40])")
	rolesCSV := fs.String("roles", "", "Comma-separated reviewer roles (e.g. security_reviewer,architecture_reviewer)")
	costBudget := fs.Float64("cost-budget", 0, "Optional maximum USD cost budget for the audit")
	idempotencyKey := fs.String("idempotency-key", "", "Optional idempotency key for safe retries")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := parseFlagSetRedacted(fs, args, stderr); err != nil {
		return 2
	}

	var opts []types.CandidateOption
	if strings.TrimSpace(*optionsJSON) != "" {
		if err := json.Unmarshal([]byte(*optionsJSON), &opts); err != nil {
			writeRedactedErrf(stderr, "invalid --options-json: %v\n", err)
			return 2
		}
	}
	hostOutputs, err := parseHostCmdJSONFlags(hostCmdJSONs)
	if err != nil {
		writeRedactedErrf(stderr, "invalid --host-cmd-json: %v\n", err)
		return 2
	}

	_, svc, warnings, err := buildServiceWithWarnings(config.DefaultConfigPath())
	if err != nil {
		writeRedactedErrf(stderr, "init error: %v\n", err)
		return 1
	}
	for _, w := range warnings {
		writeRedactedErrf(stderr, "Warning: %s\n", w)
	}
	var onProgress engine.ProgressCallback
	if !*asJSON {
		var stopProgress func()
		onProgress, stopProgress = newCLIProgressCallback(stderr, cliProgressMinInterval)
		defer stopProgress()
	}
	wait := 25
	resp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath:      *ws,
		Objective:          *objective,
		AuditType:          types.AuditType(*auditType),
		DeliveryMode:       types.DeliveryMode(*deliveryMode),
		PlanPath:           *planPath,
		ArtifactPaths:      parseArtifactPathFlags(artifactFlags, *ws),
		Options:            opts,
		HostCommandOutputs: hostOutputs,
		DiffBase:           *diffBase,
		Models:             splitCSV(*modelsCSV),
		ReviewerCount:      *count,
		CallerFamily:       *callerFam,
		AllowSameFamily:    *allowSame,
		ReasoningEffort:    *effort,
		MaxTurns:           *maxTurns,
		Roles:              splitCSV(*rolesCSV),
		CostBudgetUSD:      *costBudget,
		IdempotencyKey:     strings.TrimSpace(*idempotencyKey),
		WaitSeconds:        &wait,
	}, "", onProgress)
	if err != nil {
		writeRedactedErrf(stderr, "audit error: %v\n", err)
		return 1
	}
	for resp.Status == types.JobRunning {
		resp, err = svc.GetStatus(ctx, resp.AuditID, 25, onProgress)
		if err != nil {
			writeRedactedErrf(stderr, "poll error: %v\n", err)
			return 1
		}
	}
	printAuditResult(stdout, resp, *asJSON)
	if resp.Status != types.JobCompleted {
		return 1
	}
	return 0
}

func runReverify(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reverify", flag.ContinueOnError)
	id := fs.String("id", "", "Audit ID")
	response := fs.String("response", "", "Author response / fix summary")
	var artifactFlags multiStringFlag
	fs.Var(&artifactFlags, "artifact", "Updated artifact file path (repeatable; or comma-separated without trimming literal boundary whitespace)")
	optionsJSON := fs.String("options-json", "", "JSON array of updated candidate options for option_selection")
	var hostCmdJSONs multiStringFlag
	fs.Var(&hostCmdJSONs, "host-cmd-json", "Host verification command output as JSON object/array or @file (repeatable; requires explicit exit_code)")
	scope := fs.String("scope", "", "failing_only|all")
	coldStart := fs.Bool("cold-start", false, "Fresh model context without prior transcript")
	triageOnly := fs.Bool("triage-only", false, "Pre-code plan-alignment mode (no substantive round consumed; never grants PASS)")
	effort := fs.String("effort", "", "Optional one-round reasoning_effort override (low|medium|high|xhigh|none)")
	maxTurns := fs.Int("max-turns", 0, "Optional one-round max_turns override (0 inherits; explicit non-zero in [4, 40])")
	costBudget := fs.Float64("cost-budget", 0, "Optional maximum USD cost budget override")
	idempotencyKey := fs.String("idempotency-key", "", "Optional idempotency key for safe retries")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := parseFlagSetRedacted(fs, args, stderr); err != nil {
		return 2
	}

	var opts []types.CandidateOption
	if strings.TrimSpace(*optionsJSON) != "" {
		if err := json.Unmarshal([]byte(*optionsJSON), &opts); err != nil {
			writeRedactedErrf(stderr, "invalid --options-json: %v\n", err)
			return 2
		}
	}
	hostOutputs, err := parseHostCmdJSONFlags(hostCmdJSONs)
	if err != nil {
		writeRedactedErrf(stderr, "invalid --host-cmd-json: %v\n", err)
		return 2
	}

	_, svc, warnings, err := buildServiceWithWarnings(config.DefaultConfigPath())
	if err != nil {
		writeRedactedErrf(stderr, "init error: %v\n", err)
		return 1
	}
	for _, w := range warnings {
		writeRedactedErrf(stderr, "Warning: %s\n", w)
	}
	wsForArtifacts := ""
	if len(artifactFlags) == 1 && strings.Contains(artifactFlags[0], ",") && strings.TrimSpace(*id) != "" {
		if store, serr := session.NewStore(sessionsDir()); serr == nil {
			if sess, lerr := store.Load(strings.TrimSpace(*id)); lerr == nil {
				wsForArtifacts = strings.TrimSpace(sess.WorkspacePath)
				if wsForArtifacts == "" {
					wsForArtifacts = sess.Request.WorkspacePath
				}
			}
		}
	}

	var onProgress engine.ProgressCallback
	if !*asJSON {
		var stopProgress func()
		onProgress, stopProgress = newCLIProgressCallback(stderr, cliProgressMinInterval)
		defer stopProgress()
	}
	wait := 25
	resp, err := svc.Reverify(ctx, transport.ReverifyRequest{
		AuditID:            *id,
		AuthorResponse:     *response,
		ArtifactPaths:      parseArtifactPathFlags(artifactFlags, wsForArtifacts),
		Options:            opts,
		HostCommandOutputs: hostOutputs,
		ReverifyScope:      types.ReverifyScope(*scope),
		ColdStart:          *coldStart,
		TriageOnly:         *triageOnly,
		ReasoningEffort:    *effort,
		MaxTurns:           *maxTurns,
		CostBudgetUSD:      *costBudget,
		IdempotencyKey:     strings.TrimSpace(*idempotencyKey),
		WaitSeconds:        &wait,
	}, onProgress)
	if err != nil {
		writeRedactedErrf(stderr, "reverify error: %v\n", err)
		return 1
	}
	for resp.Status == types.JobRunning {
		resp, err = svc.GetStatus(ctx, resp.AuditID, 25, onProgress)
		if err != nil {
			writeRedactedErrf(stderr, "poll error: %v\n", err)
			return 1
		}
	}
	printAuditResult(stdout, resp, *asJSON)
	if resp.Status != types.JobCompleted {
		return 1
	}
	return 0
}

func printDecisionsResult(w io.Writer, resp *transport.DecideResponse, asJSON bool) {
	if w == nil {
		return
	}
	if asJSON {
		b, _ := json.MarshalIndent(redactDecideResponseForCLI(resp), "", "  ")
		fmt.Fprintln(w, string(b))
		return
	}
	if resp == nil {
		return
	}
	writeRedactedf(w, "Audit ID: %s | Collaboration State: %s\n", resp.AuditID, fallbackDash(string(resp.CollaborationState)))
	decisions := resp.Decisions
	if len(decisions) == 0 && resp.Decision != nil {
		decisions = []types.DecisionRecord{*resp.Decision}
	}
	if len(decisions) == 0 {
		writeRedacted(w, "\nDecisions: (none)\n")
	} else {
		writeRedactedf(w, "\nDecisions (%d):\n", len(decisions))
		writeRedactedf(w, "  %-18s %-19s %-16s %-24s %-32s %s\n",
			"ID", "OUTCOME", "THREAD_ID", "FINDINGS", "RATIONALE", "RECORD_DIGEST")
		for _, d := range decisions {
			threadID := fallbackDash(singleLineRedacted(d.ThreadID))
			findings := fallbackDash(singleLineRedacted(strings.Join(d.FindingIDs, ",")))
			rationale := fallbackDash(singleLineRedacted(d.Rationale))
			digest := fallbackDash(singleLineRedacted(d.RecordDigest))
			writeRedactedf(w, "  %-18s %-19s %-16s %-24s %-32s %s\n",
				fallbackDash(singleLineRedacted(d.ID)),
				fallbackDash(singleLineRedacted(string(d.Outcome))),
				threadID,
				findings,
				rationale,
				digest)
			if acc := redactSingleLineList(d.AcceptedRecommendations); len(acc) > 0 {
				writeRedactedf(w, "      accepted_recommendations: %s\n", strings.Join(acc, "; "))
			}
			for _, k := range sortedMapKeys(d.RejectedAlternativeReasons) {
				writeRedactedf(w, "      rejected_reason[%s]: %s\n",
					fallbackDash(singleLineRedacted(k)),
					fallbackDash(singleLineRedacted(d.RejectedAlternativeReasons[k])))
			}
		}
	}
	if brief := resp.DecisionBrief; brief != nil {
		writeRedactedf(w, "\nDecision Brief (authority=%s):\n", fallbackDash(singleLineRedacted(brief.DecisionAuthority)))
		if len(brief.TradeoffComparison) > 0 {
			writeRedactedf(w, "  Tradeoff Comparison (%d):\n", len(brief.TradeoffComparison))
			for _, row := range brief.TradeoffComparison {
				scoreKeys := make([]string, 0, len(row.ScoresByProposal))
				for k := range row.ScoresByProposal {
					scoreKeys = append(scoreKeys, k)
				}
				slices.Sort(scoreKeys)
				scoreParts := make([]string, 0, len(scoreKeys))
				for _, k := range scoreKeys {
					scoreParts = append(scoreParts, fmt.Sprintf("%s=%d", fallbackDash(singleLineRedacted(k)), row.ScoresByProposal[k]))
				}
				scoresStr := "-"
				if len(scoreParts) > 0 {
					scoresStr = strings.Join(scoreParts, ", ")
				}
				notePart := ""
				if note := singleLineRedacted(row.TradeoffNote); note != "" {
					notePart = " | note=" + note
				}
				writeRedactedf(w, "    - %s | leading=%s | scores=%s%s\n",
					fallbackDash(singleLineRedacted(row.Dimension)),
					fallbackDash(singleLineRedacted(row.LeadingProposalID)),
					scoresStr,
					notePart)
			}
		}
		if acc := redactSingleLineList(brief.AcceptedRecommendations); len(acc) > 0 {
			writeRedactedf(w, "  Accepted Recommendations: %s\n", strings.Join(acc, "; "))
		}
		for _, k := range sortedMapKeys(brief.RejectedAlternativeReasons) {
			writeRedactedf(w, "  Rejected Alternative Reason [%s]: %s\n",
				fallbackDash(singleLineRedacted(k)),
				fallbackDash(singleLineRedacted(brief.RejectedAlternativeReasons[k])))
		}
	}
	if fresh := resp.Freshness; fresh != nil && len(fresh.Entries) > 0 {
		writeRedactedf(w, "\nDecision Freshness (%d):\n", len(fresh.Entries))
		for _, e := range fresh.Entries {
			reqPart := ""
			if rc := singleLineRedacted(e.RequirementComparison); rc != "" {
				reqPart += " | requirements=" + rc
			}
			if cic := singleLineRedacted(e.CodeInventoryComparison); cic != "" {
				reqPart += " | code_inventory=" + cic
			}
			if paths := redactSingleLineList(e.ChangedRequirementPaths); len(paths) > 0 {
				reqPart += " | changed_req_paths=" + strings.Join(paths, ", ")
			}
			writeRedactedf(w, "  - %s | snapshot=%s | contract=%s%s\n",
				fallbackDash(singleLineRedacted(e.DecisionID)),
				fallbackDash(singleLineRedacted(e.SnapshotComparison)),
				fallbackDash(singleLineRedacted(e.ContractComparison)),
				reqPart)
		}
	}
	for _, warn := range resp.Warnings {
		writeRedactedf(w, "Warning: %s\n", warn)
	}
	if strings.TrimSpace(resp.NextAction) != "" {
		writeRedactedf(w, "Next: %s\n", resp.NextAction)
	}
}

func runDecisions(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("decisions", flag.ContinueOnError)
	id := fs.String("id", "", "Audit ID (required)")
	cfgPathFlag := fs.String("config", "", "Path to config.yaml (defaults to CROSSVERIFY_CONFIG or standard path)")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := parseFlagSetRedacted(fs, args, stderr); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		writeRedactedErrf(stderr, "decisions error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
		return 2
	}
	auditID := strings.TrimSpace(*id)
	if auditID == "" {
		writeRedactedErr(stderr, "decisions error: --id is required\n")
		return 2
	}
	cfgPath := strings.TrimSpace(*cfgPathFlag)
	if cfgPath == "" {
		cfgPath = config.DefaultConfigPath()
	}
	_, svc, warnings, err := buildServiceWithWarnings(cfgPath)
	if err != nil {
		writeRedactedErrf(stderr, "decisions init error: %v\n", err)
		return 1
	}
	for _, w := range warnings {
		writeRedactedErrf(stderr, "Warning: %s\n", w)
	}
	resp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:  "list",
		AuditID: auditID,
	})
	if err != nil {
		writeRedactedErrf(stderr, "decisions error: %v\n", err)
		return 1
	}
	printDecisionsResult(stdout, resp, *asJSON)
	return 0
}

func printFindingsResult(w io.Writer, resp *transport.FindingsResponse, asJSON bool) {
	if w == nil {
		return
	}
	if asJSON {
		b, _ := json.MarshalIndent(redactFindingsResponseForCLI(resp), "", "  ")
		fmt.Fprintln(w, string(b))
		return
	}
	if resp == nil {
		return
	}
	writeRedactedf(w, "Audit ID: %s | Collaboration State: %s\n", resp.AuditID, fallbackDash(string(resp.CollaborationState)))
	if resp.ReplayReport != nil {
		rr := resp.ReplayReport
		status := "VERIFIED"
		if !rr.Verified {
			status = "MISMATCH"
		}
		writeRedactedf(w, "\nAudit Replay: %s\n", status)
		writeRedactedf(w, "  Checked: decisions=%d baselines=%d findings=%d evidence=%d threads=%d\n",
			rr.CheckedDecisions, rr.CheckedBaselines, rr.CheckedFindings, rr.CheckedEvidence, rr.CheckedThreads)
		writeRedactedf(w, "  Recomputed State Digest: %s\n", fallbackDash(singleLineRedacted(rr.RecomputedStateDigest)))
		if len(rr.Mismatches) == 0 {
			writeRedacted(w, "  Mismatches: (none)\n")
		} else {
			writeRedactedf(w, "  Mismatches (%d):\n", len(rr.Mismatches))
			for _, m := range rr.Mismatches {
				writeRedactedf(w, "    - %s\n", singleLineRedacted(m))
			}
		}
	} else {
		if len(resp.Findings) == 0 {
			writeRedacted(w, "\nFindings: (none)\n")
		} else {
			writeRedactedf(w, "\nFindings (%d):\n", len(resp.Findings))
			writeRedactedf(w, "  %-28s %-10s %-18s %-20s %-18s %s\n",
				"FINDING_ID", "SEVERITY", "CATEGORY", "VALIDATION_STATE", "LOCATION", "SUMMARY")
			for _, f := range resp.Findings {
				writeRedactedf(w, "  %-28s %-10s %-18s %-20s %-18s %s\n",
					fallbackDash(singleLineRedacted(f.FindingID)),
					fallbackDash(singleLineRedacted(string(f.Severity))),
					fallbackDash(singleLineRedacted(string(f.Category))),
					fallbackDash(singleLineRedacted(string(f.ValidationState))),
					fallbackDash(singleLineRedacted(f.Lineage.ClaimLocation)),
					fallbackDash(singleLineRedacted(f.Summary)))
			}
		}
		if len(resp.Evidence) > 0 {
			writeRedactedf(w, "\nEvidence (%d):\n", len(resp.Evidence))
			for _, ev := range resp.Evidence {
				observed := "unverified"
				if ev.ServerObserved {
					observed = "server_observed"
				}
				target := strings.TrimSpace(ev.Path)
				if target == "" {
					target = strings.TrimSpace(ev.CommandID)
				}
				if target == "" && len(ev.Command) > 0 {
					target = strings.Join(ev.Command, " ")
				}
				evSummary := singleLineRedacted(ev.Summary)
				if evSummary != "" {
					writeRedactedf(w, "  - %s [%s %s] %s: %s\n",
						fallbackDash(singleLineRedacted(ev.ID)),
						fallbackDash(singleLineRedacted(string(ev.Kind))),
						observed,
						fallbackDash(singleLineRedacted(target)),
						evSummary)
				} else {
					writeRedactedf(w, "  - %s [%s %s] %s\n",
						fallbackDash(singleLineRedacted(ev.ID)),
						fallbackDash(singleLineRedacted(string(ev.Kind))),
						observed,
						fallbackDash(singleLineRedacted(target)))
				}
			}
		}
	}
	for _, warn := range resp.Warnings {
		writeRedactedf(w, "Warning: %s\n", warn)
	}
	if strings.TrimSpace(resp.NextAction) != "" {
		writeRedactedf(w, "Next: %s\n", resp.NextAction)
	}
}

func runFindings(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("findings", flag.ContinueOnError)
	id := fs.String("id", "", "Audit ID (required)")
	severity := fs.String("severity", "", "Filter by severity (CRITICAL|HIGH|MEDIUM|LOW)")
	category := fs.String("category", "", "Filter by finding category (e.g. BUG, SECURITY, TEST_GAP)")
	validationState := fs.String("validation-state", "", "Filter by validation state (PENDING|CONFIRMED|PARTIALLY_CONFIRMED|REJECTED|UNKNOWN)")
	replay := fs.Bool("replay", false, "Run deterministic audit replay integrity verification")
	cfgPathFlag := fs.String("config", "", "Path to config.yaml (defaults to CROSSVERIFY_CONFIG or standard path)")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := parseFlagSetRedacted(fs, args, stderr); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		writeRedactedErrf(stderr, "findings error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
		return 2
	}
	auditID := strings.TrimSpace(*id)
	if auditID == "" {
		writeRedactedErr(stderr, "findings error: --id is required\n")
		return 2
	}
	cfgPath := strings.TrimSpace(*cfgPathFlag)
	if cfgPath == "" {
		cfgPath = config.DefaultConfigPath()
	}
	_, svc, warnings, err := buildServiceWithWarnings(cfgPath)
	if err != nil {
		writeRedactedErrf(stderr, "findings init error: %v\n", err)
		return 1
	}
	for _, w := range warnings {
		writeRedactedErrf(stderr, "Warning: %s\n", w)
	}
	action := "list"
	if *replay {
		action = "replay"
	}
	resp, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:          action,
		AuditID:         auditID,
		Severity:        strings.TrimSpace(*severity),
		Category:        strings.TrimSpace(*category),
		ValidationState: strings.TrimSpace(*validationState),
	})
	if err != nil {
		writeRedactedErrf(stderr, "findings error: %v\n", err)
		return 1
	}
	printFindingsResult(stdout, resp, *asJSON)
	return 0
}

func formatTaskMilestoneBadge(t types.ImprovementTask, guidance *types.TaskActionGuidance) string {
	m := t.Milestones
	if m == nil && guidance != nil {
		m = guidance.Milestones
	}
	codeBadge := "-"
	testsBadge := "-"
	reviewBadge := "-"
	if t.VerificationMode == types.TaskVerifyIndependentReviewOnly {
		testsBadge = "n/a"
	}
	if m != nil {
		if m.CodeModified {
			codeBadge = "ok"
		}
		switch m.TestsStatus {
		case "passed":
			testsBadge = "pass"
		case "not_applicable":
			testsBadge = "n/a"
		default:
			if m.TestsPassed {
				testsBadge = "pass"
			} else if testsBadge != "n/a" {
				testsBadge = "-"
			}
		}
		if m.IndependentReviewPassed {
			reviewBadge = "ok"
		}
	}
	return fmt.Sprintf("[Code:%s|Tests:%s|Review:%s]", codeBadge, testsBadge, reviewBadge)
}

func formatTaskCommandSummary(results []types.ExecutedCommandResult) string {
	if len(results) == 0 {
		return ""
	}
	parts := make([]string, 0, len(results))
	for _, r := range results {
		parts = append(parts, fmt.Sprintf("%s:%s(exit=%d)",
			fallbackDash(singleLineRedacted(r.CommandID)),
			fallbackDash(singleLineRedacted(r.Status)),
			r.ExitCode))
	}
	return strings.Join(parts, ",")
}

func printTasksResult(w io.Writer, resp *transport.TasksResponse, asJSON bool) {
	if w == nil {
		return
	}
	if asJSON {
		b, _ := json.MarshalIndent(redactTasksResponseForCLI(resp), "", "  ")
		fmt.Fprintln(w, string(b))
		return
	}
	if resp == nil {
		return
	}
	writeRedactedf(w, "Audit ID: %s | Collaboration State: %s\n", resp.AuditID, fallbackDash(string(resp.CollaborationState)))
	tasks := resp.Tasks
	if len(tasks) == 0 && resp.Task != nil {
		tasks = []types.ImprovementTask{*resp.Task}
	}
	if len(tasks) == 0 {
		writeRedacted(w, "\nTasks: (none)\n")
	} else {
		writeRedactedf(w, "\nTasks (%d):\n", len(tasks))
		writeRedactedf(w, "  %-18s %-5s %-18s %-26s %-7s %-26s %-28s %s\n",
			"ID", "REV", "STATUS", "MILESTONES", "DRIFT", "MODE", "TITLE", "AFFECTED_FILES")
		for _, t := range tasks {
			drift := "no"
			if t.DriftDetected {
				drift = "YES"
			}
			var guidancePtr *types.TaskActionGuidance
			if resp.WorkflowCoordination != nil {
				if g, ok := resp.WorkflowCoordination.PerTaskGuidance[t.ID]; ok {
					guidancePtr = &g
				}
			}
			milestonesBadge := formatTaskMilestoneBadge(t, guidancePtr)
			writeRedactedf(w, "  %-18s %-5d %-18s %-26s %-7s %-26s %-28s %s\n",
				fallbackDash(singleLineRedacted(t.ID)),
				t.Revision,
				fallbackDash(singleLineRedacted(string(t.Status))),
				milestonesBadge,
				drift,
				fallbackDash(singleLineRedacted(string(t.VerificationMode))),
				fallbackDash(singleLineRedacted(t.Title)),
				fallbackDash(singleLineRedacted(strings.Join(t.AffectedFiles, ","))))
			if strings.TrimSpace(t.HostLifecycleStatus) != "" {
				if reason := singleLineRedacted(t.HostLifecycleReason); reason != "" {
					writeRedactedf(w, "      host_lifecycle: %s (%s)\n", singleLineRedacted(t.HostLifecycleStatus), reason)
				} else {
					writeRedactedf(w, "      host_lifecycle: %s\n", singleLineRedacted(t.HostLifecycleStatus))
				}
			}
			if len(t.DependsOnTaskIDs) > 0 {
				writeRedactedf(w, "      depends_on: %s\n", singleLineRedacted(strings.Join(t.DependsOnTaskIDs, ",")))
			}
			if guidancePtr != nil {
				readiness := "not_ready"
				if guidancePtr.Ready {
					readiness = "READY"
				} else if len(guidancePtr.BlockedBy) > 0 {
					readiness = "BLOCKED by " + singleLineRedacted(strings.Join(guidancePtr.BlockedBy, ","))
				}
				writeRedactedf(w, "      readiness: %s\n", readiness)
				if ns := singleLineRedacted(guidancePtr.NextStep); ns != "" {
					writeRedactedf(w, "      next_step: %s\n", ns)
				}
			}
			if t.Milestones != nil && strings.TrimSpace(t.Milestones.InvalidatedReason) != "" {
				writeRedactedf(w, "      milestones_invalidated: %s\n", singleLineRedacted(t.Milestones.InvalidatedReason))
			}
			if t.DriftDetected && strings.TrimSpace(t.DriftReason) != "" {
				writeRedactedf(w, "      drift_reason: %s\n", singleLineRedacted(t.DriftReason))
			}
			if t.ActiveExecution != nil {
				ae := t.ActiveExecution
				execLine := fmt.Sprintf("attempt=%s status=%s", fallbackDash(singleLineRedacted(ae.AttemptID)), fallbackDash(singleLineRedacted(string(ae.Status))))
				if ae.DiagnosisIterations > 0 || ae.MaxDiagnosisIterations > 0 {
					execLine += fmt.Sprintf(" diag=%d/%d", ae.DiagnosisIterations, ae.MaxDiagnosisIterations)
				}
				if cmdSum := formatTaskCommandSummary(ae.CommandResults); cmdSum != "" {
					execLine += " cmds=" + cmdSum
				}
				writeRedactedf(w, "      execution: %s\n", execLine)
			}
		}
	}
	if resp.WorkflowCoordination != nil {
		if len(resp.WorkflowCoordination.TopologicalOrder) > 0 {
			writeRedactedf(w, "Workflow Order: %s\n", singleLineRedacted(strings.Join(resp.WorkflowCoordination.TopologicalOrder, " -> ")))
		}
		if len(resp.WorkflowCoordination.ReadyTaskIDs) > 0 {
			writeRedactedf(w, "Ready Tasks: %s\n", singleLineRedacted(strings.Join(resp.WorkflowCoordination.ReadyTaskIDs, ", ")))
		}
		if len(resp.WorkflowCoordination.BlockedTasks) > 0 {
			keys := sortedMapKeys(resp.WorkflowCoordination.BlockedTasks)
			parts := make([]string, 0, len(keys))
			for _, k := range keys {
				parts = append(parts, fmt.Sprintf("%s<-%s", singleLineRedacted(k), singleLineRedacted(strings.Join(resp.WorkflowCoordination.BlockedTasks[k], "+"))))
			}
			writeRedactedf(w, "Blocked Tasks: %s\n", strings.Join(parts, "; "))
		}
	}
	if len(resp.CommandResults) > 0 {
		writeRedactedf(w, "Command Results: %s\n", formatTaskCommandSummary(resp.CommandResults))
	}
	if diag := singleLineRedacted(resp.DiagnosisSummary); diag != "" {
		writeRedactedf(w, "Diagnosis: %s\n", diag)
	}
	for _, warn := range resp.Warnings {
		writeRedactedf(w, "Warning: %s\n", warn)
	}
	if strings.TrimSpace(resp.NextAction) != "" {
		writeRedactedf(w, "Next: %s\n", resp.NextAction)
	}
}

func runTasks(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "approve":
			return runTasksApprove(ctx, args[1:], stdin, stdout, stderr)
		case "confirm":
			return runTasksConfirm(ctx, args[1:], stdin, stdout, stderr)
		case "rollback":
			return runTasksRollback(ctx, args[1:], stdin, stdout, stderr)
		case "list":
			args = args[1:]
		}
	}
	fs := flag.NewFlagSet("tasks", flag.ContinueOnError)
	id := fs.String("id", "", "Audit ID (required; alias of --audit)")
	audit := fs.String("audit", "", "Audit ID (required; alias of --id)")
	cfgPathFlag := fs.String("config", "", "Path to config.yaml (defaults to CROSSVERIFY_CONFIG or standard path)")
	sessionsDirFlag := fs.String("sessions-dir", "", "Optional sessions directory override (defaults to CROSSVERIFY_SESSIONS_DIR or standard path)")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := parseFlagSetRedacted(fs, args, stderr); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		writeRedactedErrf(stderr, "tasks error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
		return 2
	}
	auditID, err := resolveTasksAuditIDFlag(*audit, *id)
	if err != nil {
		writeRedactedErrf(stderr, "tasks error: %v\n", err)
		return 2
	}
	var cfgVisited, sessionsDirVisited bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "config":
			cfgVisited = true
		case "sessions-dir":
			sessionsDirVisited = true
		}
	})
	if cfgVisited && strings.TrimSpace(*cfgPathFlag) == "" {
		writeRedactedErr(stderr, "tasks error: --config must not be empty\n")
		return 2
	}
	if sessionsDirVisited && strings.TrimSpace(*sessionsDirFlag) == "" {
		writeRedactedErr(stderr, "tasks error: --sessions-dir must not be empty\n")
		return 2
	}
	_, svc, warnings, err := buildTasksService(strings.TrimSpace(*cfgPathFlag), cfgVisited, strings.TrimSpace(*sessionsDirFlag), sessionsDirVisited)
	if err != nil {
		writeRedactedErrf(stderr, "tasks init error: %v\n", err)
		return 1
	}
	for _, w := range warnings {
		writeRedactedErrf(stderr, "Warning: %s\n", w)
	}
	resp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:  "list",
		AuditID: auditID,
	})
	if err != nil {
		writeRedactedErrf(stderr, "tasks error: %v\n", err)
		return 1
	}
	printTasksResult(stdout, resp, *asJSON)
	return 0
}

// resolveDefaultWorkspaceRoot canonicalizes explicit when non-empty, or otherwise canonicalizes
// os.Getwd() and walks upward to the nearest directory containing a .git directory or file
// so invoking CLI commands from a nested subdirectory resolves the same Git repo root as MCP.
func resolveDefaultWorkspaceRoot(explicit string) (string, error) {
	trimmed := strings.TrimSpace(explicit)
	if trimmed != "" {
		canon, _, err := config.WorkspaceIdentity(trimmed)
		if err != nil {
			return "", err
		}
		return canon, nil
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("resolve working directory: %w", err)
	}
	canonCWD, _, err := config.WorkspaceIdentity(cwd)
	if err != nil {
		return "", err
	}
	cur := filepath.FromSlash(canonCWD)
	for {
		if _, statErr := os.Lstat(filepath.Join(cur, ".git")); statErr == nil {
			if canonRoot, _, idErr := config.WorkspaceIdentity(cur); idErr == nil {
				return canonRoot, nil
			}
			return canonCWD, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return canonCWD, nil
}

func runStatus(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	id := fs.String("id", "", "Audit ID (omit for consolidated workspace workflow status)")
	wait := fs.Int("wait", 0, "Seconds to wait if running (0-50; used with --id)")
	var workspaceFlag string
	fs.StringVar(&workspaceFlag, "workspace", "", "Target workspace directory (defaults to Git repo root / working directory)")
	fs.StringVar(&workspaceFlag, "w", "", "Target workspace directory (shorthand)")
	sessionsDirFlag := fs.String("sessions-dir", "", "Optional sessions directory override (defaults to CROSSVERIFY_SESSIONS_DIR or standard path)")
	cfgPathFlag := fs.String("config", "", "Path to config.yaml (defaults to CROSSVERIFY_CONFIG or standard path)")
	detailFlag := fs.String("detail", "", "Detail mode (full|compact)")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := parseFlagSetRedacted(fs, args, stderr); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		writeRedactedErrf(stderr, "status error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
		return 2
	}

	var workspaceVisited, cfgVisited, sessionsDirVisited, detailVisited bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "workspace", "w":
			workspaceVisited = true
		case "config":
			cfgVisited = true
		case "sessions-dir":
			sessionsDirVisited = true
		case "detail":
			detailVisited = true
		}
	})
	if workspaceVisited && strings.TrimSpace(workspaceFlag) == "" {
		writeRedactedErr(stderr, "status error: --workspace must not be empty\n")
		return 2
	}
	if cfgVisited && strings.TrimSpace(*cfgPathFlag) == "" {
		writeRedactedErr(stderr, "status error: --config must not be empty\n")
		return 2
	}
	if sessionsDirVisited && strings.TrimSpace(*sessionsDirFlag) == "" {
		writeRedactedErr(stderr, "status error: --sessions-dir must not be empty\n")
		return 2
	}
	detailNorm := strings.ToLower(strings.TrimSpace(*detailFlag))
	if detailVisited && detailNorm != "full" && detailNorm != "compact" {
		writeRedactedErrf(stderr, "status error: invalid --detail %q (allowed: full, compact)\n", *detailFlag)
		return 2
	}

	// Single-audit status mode: preserve 100% existing behavior when --id is non-empty.
	auditID := strings.TrimSpace(*id)
	if auditID != "" {
		cfgPath := strings.TrimSpace(*cfgPathFlag)
		if !cfgVisited {
			cfgPath = config.DefaultConfigPath()
		}
		cfg, warnings, err := config.LoadWithWarnings(cfgPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && !cfgVisited {
				cfg = config.DefaultConfig()
				warnings = nil
			} else {
				writeRedactedErrf(stderr, "init error: %v\n", err)
				return 1
			}
		}
		for _, w := range warnings {
			writeRedactedErrf(stderr, "Warning: %s\n", w)
		}
		sessDir := resolveEffectiveSessionsDir(*sessionsDirFlag, sessionsDirVisited)
		store, err := session.NewStore(sessDir)
		if err != nil {
			writeRedactedErrf(stderr, "init error: %v\n", err)
			return 1
		}
		svc := buildServiceWithStore(cfg, store)
		var resp *transport.AuditResponse
		if detailVisited {
			resp, err = svc.GetStatusWithDetail(ctx, auditID, *wait, detailNorm, nil)
		} else {
			resp, err = svc.GetStatus(ctx, auditID, *wait, nil)
		}
		if err != nil {
			writeRedactedErrf(stderr, "status error: %v\n", err)
			return 1
		}
		printAuditResult(stdout, resp, *asJSON)
		return 0
	}

	// Consolidated 11-field workspace workflow status mode: strictly observational (zero writes, F-010/F-011).
	wsRoot, err := resolveDefaultWorkspaceRoot(workspaceFlag)
	if err != nil {
		writeRedactedErrf(stderr, "status error: %v\n", err)
		return 1
	}
	cfgPath := strings.TrimSpace(*cfgPathFlag)
	if !cfgVisited {
		cfgPath = config.DefaultConfigPath()
	}
	cfg, warnings, err := config.LoadWithWarnings(cfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !cfgVisited {
			cfg = config.DefaultConfig()
			warnings = nil
		} else {
			writeRedactedErrf(stderr, "status config error: %v\n", err)
			return 1
		}
	}
	for _, w := range warnings {
		writeRedactedErrf(stderr, "Warning: %s\n", w)
	}
	sessDir := resolveEffectiveSessionsDir(*sessionsDirFlag, sessionsDirVisited)
	if err := config.ValidateNoWorkspaceStoreOverlap(wsRoot, sessDir); err != nil {
		writeRedactedErrf(stderr, "status error: %v\n", err)
		return 1
	}
	store := session.NewStoreLazy(sessDir)
	svc := buildServiceWithStore(cfg, store)
	status, err := svc.GetWorkspaceWorkflowStatus(ctx, wsRoot)
	if err != nil {
		writeRedactedErrf(stderr, "status error: %v\n", err)
		return 1
	}
	if *asJSON {
		b, _ := json.MarshalIndent(redactWorkspaceWorkflowStatusForCLI(status), "", "  ")
		fmt.Fprintln(stdout, string(b))
		return 0
	}
	printWorkspaceWorkflowStatus(stdout, status)
	return 0
}

func runCancel(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cancel", flag.ContinueOnError)
	id := fs.String("id", "", "Audit ID")
	attemptID := fs.String("attempt-id", "", "Optional active attempt ID fence for conditional cancellation")
	idempotencyKey := fs.String("idempotency-key", "", "Optional idempotency key for safe retries")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := parseFlagSetRedacted(fs, args, stderr); err != nil {
		return 2
	}
	_, svc, warnings, err := buildServiceWithWarnings(config.DefaultConfigPath())
	if err != nil {
		writeRedactedErrf(stderr, "init error: %v\n", err)
		return 1
	}
	for _, w := range warnings {
		writeRedactedErrf(stderr, "Warning: %s\n", w)
	}
	resp, err := svc.CancelWithRequest(transport.CancelRequest{
		AuditID:        *id,
		AttemptID:      strings.TrimSpace(*attemptID),
		IdempotencyKey: strings.TrimSpace(*idempotencyKey),
	})
	if err != nil {
		writeRedactedErrf(stderr, "cancel error: %v\n", err)
		return 1
	}
	printAuditResult(stdout, resp, *asJSON)
	return 0
}

// isInteractiveTerminalHook allows deterministic unit tests of TTY enforcement in runApprove and override commands.
var isInteractiveTerminalHook func(r io.Reader) bool

func isInteractiveTerminal(r io.Reader) bool {
	if isInteractiveTerminalHook != nil {
		return isInteractiveTerminalHook(r)
	}
	f, ok := r.(*os.File)
	if !ok || f == nil {
		return false
	}
	return isTerminalFile(f)
}

// runApprove implements `crossverify approve --id <audit_id> --reason "..."`, a strictly human-only
// interactive terminal sign-off that records approval metadata and binds it to the current Git tree.
func runApprove(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	id := fs.String("id", "", "Audit ID to approve (required)")
	reason := fs.String("reason", "", "Human approval rationale (required)")
	if err := parseFlagSetRedacted(fs, args, stderr); err != nil {
		return 2
	}
	auditID := strings.TrimSpace(*id)
	reasonText := strings.TrimSpace(*reason)
	if auditID == "" || reasonText == "" {
		writeRedactedErr(stderr, "approve error: both --id and non-empty --reason are required\n")
		return 2
	}
	if !isInteractiveTerminal(stdin) {
		writeRedactedErr(stderr, "approve error: crossverify approve must be run interactively by a human in a terminal (TTY required)\n")
		return 1
	}
	if err := ctx.Err(); err != nil {
		writeRedactedErrf(stderr, "approve error: cancelled: %v\n", err)
		return promptCancelExitCode(err)
	}

	store, err := session.NewStore(sessionsDir())
	if err != nil {
		writeRedactedErrf(stderr, "approve error: %v\n", err)
		return 1
	}
	preview, err := store.LoadApprovalPreview(auditID)
	if err != nil {
		writeRedactedErrf(stderr, "approve error: load audit %s: %v\n", auditID, err)
		return 1
	}
	if preview.Status == types.JobRunning {
		writeRedactedErrf(stderr, "approve error: audit %s is currently running; wait for completion or cancel first\n", auditID)
		return 1
	}
	if preview.AuditType != "" && preview.AuditType != types.AuditCodeDelivery {
		writeRedactedErrf(stderr, "approve error: only code_delivery audits can unlock git commit/push (got audit_type=%s)\n", preview.AuditType)
		return 1
	}

	writeRedacted(stdout, "CrossVerify Protected Git Delivery Sign-Off (CrossVerify Human Sign-Off)\n")
	writeRedacted(stdout, "  Applies To:       Gated / protected-branch Git delivery ONLY (NOT needed for local multi-model review or ordinary feature-branch work in protected mode).\n")
	writeRedactedf(stdout, "  Audit ID:         %s\n", preview.AuditID)
	writeRedactedf(stdout, "  Workspace:        %s\n", preview.WorkspacePath)
	writeRedactedf(stdout, "  Original Verdict: %s\n", preview.LatestVerdict)
	if len(preview.OpenFindingIDs) > 0 {
		writeRedactedf(stdout, "  Open Findings:    %s\n", strings.Join(preview.OpenFindingIDs, ", "))
	} else {
		writeRedacted(stdout, "  Open Findings:    (none)\n")
	}
	writeRedactedf(stdout, "  Reason:           %s\n", reasonText)

	br := bufio.NewReader(stdin)
	line, readErr := readPromptLineCtx(ctx, `Type "APPROVE" to sign off and unlock git commit/push for the current workspace state: `, br, stdin, stdout)
	if readErr != nil {
		if isContextErr(readErr) {
			writeRedactedErrf(stderr, "approve error: cancelled: %v\n", readErr)
		} else {
			writeRedactedErrf(stderr, "approve error: failed to read confirmation: %v\n", readErr)
		}
		return promptCancelExitCode(readErr)
	}
	if strings.TrimSpace(line) != "APPROVE" {
		writeRedactedErr(stderr, "Approval cancelled (confirmation did not match \"APPROVE\").\n")
		return 1
	}

	// F-008 & F-007: Collect workspace Git snapshot outside lock and commit staleness-checked HumanApproval inside Store.UpdateTx.
	updated, approvedAt, err := store.ApproveAudit(session.ApproveAuditRequest{
		AuditID:         auditID,
		CheckStaleness:  true,
		OrigTotalRounds: preview.TotalRounds,
		OrigUpdatedAt:   preview.UpdatedAt,
		Reason:          reasonText,
		AcknowledgedIDs: preview.OpenFindingIDs,
		PolicyVersion:   gate.CurrentPolicyVersion,
		CollectGit: func(ws string) (*types.TrustedGitContext, error) {
			sb, sberr := sandbox.New(ws, nil, nil)
			if sberr != nil {
				return nil, fmt.Errorf("cannot bind approval because workspace %q is unavailable: %w", ws, sberr)
			}
			gc := sb.CollectTrustedGitContext(ctx, "", types.DeliveryPreCommit)
			if !gc.Available {
				return nil, fmt.Errorf("cannot bind approval because Git workspace snapshot is unavailable for %q", ws)
			}
			return &gc, nil
		},
	})
	if err != nil {
		writeRedactedErrf(stderr, "approve error: %v\n", err)
		return 1
	}
	writeRedactedf(stdout, "Approved audit %s at %s. Subsequent workspace edits will invalidate this approval.\n",
		updated.AuditID, approvedAt.Format(time.RFC3339))
	return 0
}

// overrideAuthPathHook and readSecretHook are unexported unit-test seams so cli_test.go
// never touches the developer's real ~/.config/crossverify/override_auth.json.
var (
	overrideAuthPathHook func() (string, error)
	readSecretHook       func(prompt string, stdin io.Reader, out io.Writer) (string, error)
)

// RunWithOverrideAuthPathForTest executes Run while temporarily overriding the override auth
// file path for isolated tests, restoring the previous hook on return. Never wired from
// cmd/crossverify or any environment variable.
func RunWithOverrideAuthPathForTest(ctx context.Context, args []string, authPath string, stdin io.Reader, stdout, stderr io.Writer) int {
	prev := overrideAuthPathHook
	overrideAuthPathHook = func() (string, error) {
		return authPath, nil
	}
	defer func() {
		overrideAuthPathHook = prev
	}()
	return Run(ctx, args, stdin, stdout, stderr)
}

func resolveOverrideAuthPath() (string, error) {
	if overrideAuthPathHook != nil {
		return overrideAuthPathHook()
	}
	return session.DefaultOverrideAuthPath()
}

func isContextErr(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func promptCancelExitCode(err error) int {
	if errors.Is(err, context.Canceled) {
		return 130
	}
	return 1
}

func writePromptReadError(stderr io.Writer, prefix, fallbackLabel string, err error) int {
	if isContextErr(err) {
		writeRedactedErrf(stderr, "%s: cancelled: %v\n", prefix, err)
	} else {
		writeRedactedErrf(stderr, "%s: %s: %v\n", prefix, fallbackLabel, err)
	}
	return promptCancelExitCode(err)
}

func readPromptLineCtx(ctx context.Context, prompt string, br *bufio.Reader, stdin io.Reader, out io.Writer) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if br == nil {
		if stdin == nil {
			return "", errors.New("stdin reader is nil")
		}
		br = bufio.NewReader(stdin)
	}
	if prompt != "" && out != nil {
		writeRedacted(out, prompt)
	}
	type readRes struct {
		line string
		err  error
	}
	ch := make(chan readRes, 1)
	go func() {
		line, err := br.ReadString('\n')
		ch <- readRes{line: line, err: err}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case res := <-ch:
		if res.err != nil && (!errors.Is(res.err, io.EOF) || len(res.line) == 0) {
			return "", res.err
		}
		return strings.TrimRight(res.line, "\r\n"), nil
	}
}

func readPromptLine(prompt string, br *bufio.Reader, out io.Writer) (string, error) {
	return readPromptLineCtx(context.Background(), prompt, br, nil, out)
}

func readSecretLineWithEchoCtx(ctx context.Context, prompt string, br *bufio.Reader, stdin io.Reader, out io.Writer, disableEcho func(*os.File) (func(), bool)) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if readSecretHook != nil {
		return readSecretHook(prompt, stdin, out)
	}
	var disabled bool
	var restore func()
	if f, ok := stdin.(*os.File); ok && f != nil && isInteractiveTerminal(f) {
		if disableEcho == nil {
			return "", errors.New("unable to disable terminal echo for passphrase prompt; refusing to read secret with echo enabled")
		}
		restore, disabled = disableEcho(f)
		if !disabled {
			if restore != nil {
				restore()
			}
			return "", errors.New("unable to disable terminal echo for passphrase prompt; refusing to read secret with echo enabled")
		}
	}
	var restoreOnce sync.Once
	callRestore := func() {
		if restore != nil {
			restoreOnce.Do(restore)
		}
	}
	defer callRestore()

	val, err := readPromptLineCtx(ctx, prompt, br, stdin, out)
	// Restore terminal echo BEFORE printing trailing newline/errors or returning.
	callRestore()
	if disabled && out != nil {
		fmt.Fprintln(out)
	}
	return val, err
}

func readSecretLineWithEcho(prompt string, br *bufio.Reader, stdin io.Reader, out io.Writer, disableEcho func(*os.File) (func(), bool)) (string, error) {
	return readSecretLineWithEchoCtx(context.Background(), prompt, br, stdin, out, disableEcho)
}

func readSecretLineCtx(ctx context.Context, prompt string, br *bufio.Reader, stdin io.Reader, out io.Writer) (string, error) {
	return readSecretLineWithEchoCtx(ctx, prompt, br, stdin, out, disableTerminalEcho)
}

func readSecretLine(prompt string, br *bufio.Reader, stdin io.Reader, out io.Writer) (string, error) {
	return readSecretLineCtx(context.Background(), prompt, br, stdin, out)
}

func runOverride(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "init":
			return runOverrideInit(ctx, args[1:], stdin, stdout, stderr)
		case "revoke":
			return runOverrideRevoke(ctx, args[1:], stdin, stdout, stderr)
		}
	}
	return runOverrideCreate(ctx, args, stdin, stdout, stderr)
}

// overrideInitBlockedEnvVars lists AI-agent and CI automation session markers
// that refuse first-time `crossverify override init` enrollment.
var overrideInitBlockedEnvVars = []string{
	"CLAUDECODE",
	"CLAUDE_CODE_ENTRYPOINT",
	"CODEX_CI",
	"CODEX_SANDBOX",
	"ANTIGRAVITY_SESSION_ID",
	"CURSOR_AGENT",
	"CI",
	"GITHUB_ACTIONS",
}

func detectedOverrideInitBlockedEnv() string {
	for _, key := range overrideInitBlockedEnvVars {
		if strings.TrimSpace(os.Getenv(key)) != "" {
			return key
		}
	}
	return ""
}

func runOverrideInit(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("override init", flag.ContinueOnError)
	rotate := fs.Bool("rotate", false, "Rotate existing override passphrase")
	if err := parseFlagSetRedacted(fs, args, stderr); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		writeRedactedErrf(stderr, "override init error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
		return 2
	}
	if !isInteractiveTerminal(stdin) {
		writeRedactedErr(stderr, "override init error: crossverify override init must be run interactively by a human in a terminal (TTY required)\n")
		return 1
	}
	if !*rotate {
		if marker := detectedOverrideInitBlockedEnv(); marker != "" {
			writeRedactedErrf(stderr, "override init error: refused because %s is set; crossverify override init must be run by a human outside an agent/CI session\n", marker)
			return 1
		}
	}
	if err := ctx.Err(); err != nil {
		return writePromptReadError(stderr, "override init error", "cancelled", err)
	}
	authPath, err := resolveOverrideAuthPath()
	if err != nil {
		writeRedactedErrf(stderr, "override init error: %v\n", err)
		return 1
	}
	br := bufio.NewReader(stdin)
	now := time.Now().UTC()
	if *rotate {
		oldPass, err := readSecretLineCtx(ctx, "Enter current human override passphrase: ", br, stdin, stdout)
		if err != nil {
			return writePromptReadError(stderr, "override init error", "failed reading current passphrase", err)
		}
		newPass, err := readSecretLineCtx(ctx, "Enter new human override passphrase (min 8 chars): ", br, stdin, stdout)
		if err != nil {
			return writePromptReadError(stderr, "override init error", "failed reading new passphrase", err)
		}
		confirmPass, err := readSecretLineCtx(ctx, "Confirm new human override passphrase: ", br, stdin, stdout)
		if err != nil {
			return writePromptReadError(stderr, "override init error", "failed reading confirmation passphrase", err)
		}
		if newPass != confirmPass {
			writeRedactedErr(stderr, "override init error: passphrases do not match\n")
			return 1
		}
		if err := session.RotateHumanOverrideAuth(authPath, oldPass, newPass, now); err != nil {
			writeRedactedErrf(stderr, "override init error: %v\n", err)
			return 1
		}
		writeRedactedf(stdout, "Rotated human override passphrase at %s.\n", authPath)
		return 0
	}

	pass, err := readSecretLineCtx(ctx, "Enter new human override passphrase (min 8 chars): ", br, stdin, stdout)
	if err != nil {
		return writePromptReadError(stderr, "override init error", "failed reading passphrase", err)
	}
	confirmPass, err := readSecretLineCtx(ctx, "Confirm human override passphrase: ", br, stdin, stdout)
	if err != nil {
		return writePromptReadError(stderr, "override init error", "failed reading confirmation passphrase", err)
	}
	if pass != confirmPass {
		writeRedactedErr(stderr, "override init error: passphrases do not match\n")
		return 1
	}
	if err := session.InitHumanOverrideAuth(authPath, pass, now); err != nil {
		writeRedactedErrf(stderr, "override init error: %v\n", err)
		return 1
	}
	writeRedactedf(stdout, "Initialized human override auth at %s.\n", authPath)
	return 0
}

func runOverrideRevoke(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("override revoke", flag.ContinueOnError)
	id := fs.String("id", "", "Override ID to revoke (required)")
	if err := parseFlagSetRedacted(fs, args, stderr); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		writeRedactedErrf(stderr, "override revoke error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
		return 2
	}
	overrideID := strings.TrimSpace(*id)
	if overrideID == "" {
		writeRedactedErr(stderr, "override revoke error: --id is required\n")
		return 2
	}
	if !isInteractiveTerminal(stdin) {
		writeRedactedErr(stderr, "override revoke error: crossverify override revoke must be run interactively by a human in a terminal (TTY required)\n")
		return 1
	}
	if err := ctx.Err(); err != nil {
		return writePromptReadError(stderr, "override revoke error", "cancelled", err)
	}
	authPath, err := resolveOverrideAuthPath()
	if err != nil {
		writeRedactedErrf(stderr, "override revoke error: %v\n", err)
		return 1
	}
	if _, err := session.LoadOverrideAuthFingerprint(authPath); err != nil {
		writeRedactedErrf(stderr, "override revoke error: override auth is not initialized (%v); run `crossverify override init` first\n", err)
		return 1
	}
	br := bufio.NewReader(stdin)
	pass, err := readSecretLineCtx(ctx, "Enter human override passphrase: ", br, stdin, stdout)
	if err != nil {
		return writePromptReadError(stderr, "override revoke error", "failed reading passphrase", err)
	}
	if _, err := session.VerifyHumanOverridePassphrase(authPath, pass); err != nil {
		writeRedactedErrf(stderr, "override revoke error: %v\n", err)
		return 1
	}
	store, err := session.NewStore(sessionsDir())
	if err != nil {
		writeRedactedErrf(stderr, "override revoke error: %v\n", err)
		return 1
	}
	if err := store.RevokeHumanOverride(overrideID, time.Now().UTC()); err != nil {
		writeRedactedErrf(stderr, "override revoke error: %v\n", err)
		return 1
	}
	// overrideID is validated against ^ovr_[0-9a-f]{16}$ by RevokeHumanOverride (public ID, no secret).
	fmt.Fprintf(stdout, "Revoked override %s.\n", overrideID)
	return 0
}

func resolveOverrideGitRepoAndDir(ctx context.Context, ws string) (normRepo, normGitDir, rawRepo string, err error) {
	topOut, _, topCode, topErr := sandbox.RunHardenedGitWithOptions(ctx, ws, sandbox.GitRunOptions{}, nil, "rev-parse", "--show-toplevel")
	if topErr != nil || topCode != 0 || strings.TrimSpace(topOut) == "" {
		return "", "", "", fmt.Errorf("workspace %q is not a valid Git working tree", ws)
	}
	rawRepo = filepath.FromSlash(strings.TrimSpace(topOut))
	normRepo, err = config.NormalizeWorkspacePath(rawRepo)
	if err != nil {
		return "", "", "", err
	}

	gdOut, _, gdCode, gdErr := sandbox.RunHardenedGitWithOptions(ctx, rawRepo, sandbox.GitRunOptions{}, nil, "rev-parse", "--path-format=absolute", "--git-dir")
	if gdErr != nil || gdCode != 0 || strings.TrimSpace(gdOut) == "" {
		gdOut, _, gdCode, gdErr = sandbox.RunHardenedGitWithOptions(ctx, rawRepo, sandbox.GitRunOptions{}, nil, "rev-parse", "--absolute-git-dir")
		if gdErr != nil || gdCode != 0 || strings.TrimSpace(gdOut) == "" {
			return "", "", "", fmt.Errorf("could not resolve Git directory for %q", rawRepo)
		}
	}
	gd := filepath.FromSlash(strings.TrimSpace(gdOut))
	if !filepath.IsAbs(gd) {
		gd = filepath.Join(rawRepo, gd)
	}
	normGitDir, err = config.NormalizeWorkspacePath(gd)
	if err != nil {
		return "", "", "", err
	}
	return normRepo, normGitDir, rawRepo, nil
}

func runOverrideCreate(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("override", flag.ContinueOnError)
	action := fs.String("action", "", "Delivery action: commit, push, or merge (required)")
	reason := fs.String("reason", "", "Human override rationale (required)")
	workspace := fs.String("workspace", ".", "Workspace directory")
	var refs multiStringFlag
	fs.Var(&refs, "ref", "Source ref for push (defaults to HEAD) or merge (required; repeatable)")
	var remoteRefs multiStringFlag
	fs.Var(&remoteRefs, "remote-ref", "Canonical remote destination ref (refs/*) for push (defaults to local source ref; repeatable)")
	var deleteRefs multiStringFlag
	fs.Var(&deleteRefs, "delete-ref", "Canonical remote ref (refs/*) to explicitly authorize for deletion on push (repeatable)")
	var expectedRemoteOIDs multiStringFlag
	fs.Var(&expectedRemoteOIDs, "expected-remote-oid", "Expected current remote hex OID (40 or 64 non-zero hex chars) paired 1:1 with --delete-ref (repeatable)")
	ttl := fs.Duration("ttl", session.DefaultOverrideTTL, "Override token TTL (max 60m)")
	if err := parseFlagSetRedacted(fs, args, stderr); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		writeRedactedErrf(stderr, "override error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
		return 2
	}
	act := strings.ToLower(strings.TrimSpace(*action))
	switch act {
	case "commit", "push", "merge":
	default:
		writeRedactedErrf(stderr, "override error: --action must be one of commit, push, or merge (got %q)\n", *action)
		return 2
	}
	reasonText := strings.TrimSpace(*reason)
	if reasonText == "" {
		writeRedactedErr(stderr, "override error: non-empty --reason is required\n")
		return 2
	}
	if *ttl <= 0 || *ttl > session.MaxOverrideTTL {
		writeRedactedErrf(stderr, "override error: --ttl must be > 0 and <= %s (got %s)\n", session.MaxOverrideTTL, *ttl)
		return 2
	}
	if act == "commit" && len(refs) > 0 {
		writeRedactedErr(stderr, "override error: --ref is only valid with --action push or merge\n")
		return 2
	}
	if act != "push" && len(remoteRefs) > 0 {
		writeRedactedErr(stderr, "override error: --remote-ref is only valid with --action push\n")
		return 2
	}
	if act != "push" && (len(deleteRefs) > 0 || len(expectedRemoteOIDs) > 0) {
		writeRedactedErr(stderr, "override error: --delete-ref and --expected-remote-oid are only valid with --action push\n")
		return 2
	}
	if act == "merge" && len(refs) == 0 {
		writeRedactedErr(stderr, "override error: --ref <source_ref> is required with --action merge\n")
		return 2
	}
	if act == "push" {
		if len(deleteRefs) != len(expectedRemoteOIDs) {
			writeRedactedErrf(stderr, "override error: --delete-ref count (%d) must match --expected-remote-oid count (%d)\n", len(deleteRefs), len(expectedRemoteOIDs))
			return 2
		}
		for idx, dr := range deleteRefs {
			trimmedDR := strings.TrimSpace(dr)
			if !session.IsValidCanonicalGitRef(trimmedDR) {
				writeRedactedErrf(stderr, "override error: --delete-ref %q must be a valid canonical refs/* ref\n", dr)
				return 2
			}
			deleteRefs[idx] = trimmedDR
		}
		for idx, rawOID := range expectedRemoteOIDs {
			trimmedOID := strings.ToLower(strings.TrimSpace(rawOID))
			if !isValidNonZeroGitHexOID(trimmedOID) {
				writeRedactedErrf(stderr, "override error: --expected-remote-oid %q must be a valid non-zero 40- or 64-character hex OID\n", rawOID)
				return 2
			}
			expectedRemoteOIDs[idx] = trimmedOID
		}
	}
	if act == "push" && len(remoteRefs) > 0 {
		if len(refs) == 0 && len(deleteRefs) > 0 {
			writeRedactedErr(stderr, "override error: --remote-ref requires --ref (use --delete-ref for remote ref deletions)\n")
			return 2
		}
		expectedTargets := len(refs)
		if expectedTargets == 0 {
			expectedTargets = 1
		}
		if len(remoteRefs) != expectedTargets {
			writeRedactedErrf(stderr, "override error: --remote-ref count (%d) must match source --ref count (%d)\n", len(remoteRefs), expectedTargets)
			return 2
		}
		for idx, rr := range remoteRefs {
			trimmedRR := strings.TrimSpace(rr)
			if !session.IsValidCanonicalGitRef(trimmedRR) {
				writeRedactedErrf(stderr, "override error: --remote-ref %q must be a valid canonical refs/* ref\n", rr)
				return 2
			}
			remoteRefs[idx] = trimmedRR
		}
	}
	if !isInteractiveTerminal(stdin) {
		writeRedactedErr(stderr, "override error: crossverify override must be run interactively by a human in a terminal (TTY required)\n")
		return 1
	}
	if err := ctx.Err(); err != nil {
		return writePromptReadError(stderr, "override error", "cancelled", err)
	}

	authPath, err := resolveOverrideAuthPath()
	if err != nil {
		writeRedactedErrf(stderr, "override error: %v\n", err)
		return 1
	}
	if _, err := session.LoadOverrideAuthFingerprint(authPath); err != nil {
		writeRedactedErrf(stderr, "override error: override auth is not initialized (%v); run `crossverify override init` first\n", err)
		return 1
	}

	br := bufio.NewReader(stdin)
	pass, err := readSecretLineCtx(ctx, "Enter human override passphrase: ", br, stdin, stdout)
	if err != nil {
		return writePromptReadError(stderr, "override error", "failed reading passphrase", err)
	}
	authFP, err := session.VerifyHumanOverridePassphrase(authPath, pass)
	if err != nil {
		writeRedactedErrf(stderr, "override error: %v\n", err)
		return 1
	}

	ws := strings.TrimSpace(*workspace)
	if ws == "" {
		ws = "."
	}
	normRepo, normGitDir, rawRepo, err := resolveOverrideGitRepoAndDir(ctx, ws)
	if err != nil {
		writeRedactedErrf(stderr, "override error: %v\n", err)
		return 1
	}

	now := time.Now().UTC()
	var commitBinding *types.PassBinding
	var authRefs []persistence.AuthorizedRefSnapshot
	var targetBranch string

	switch act {
	case "commit":
		sb, sberr := sandbox.New(rawRepo, nil, nil)
		if sberr != nil {
			writeRedactedErrf(stderr, "override error: workspace %q unavailable: %v\n", rawRepo, sberr)
			return 1
		}
		gc := sb.CollectTrustedGitContext(ctx, "", types.DeliveryPreCommit)
		if !gc.Available {
			writeRedactedErrf(stderr, "override error: Git workspace snapshot unavailable for %q\n", rawRepo)
			return 1
		}
		commitBinding = session.BuildPassBinding(&gc, gate.CurrentPolicyVersion, "", now)
	case "push":
		targetRefs := []string(refs)
		if len(targetRefs) == 0 && len(deleteRefs) == 0 {
			targetRefs = []string{"HEAD"}
		}
		for idx, r := range targetRefs {
			refArg := strings.TrimSpace(r)
			if refArg == "" {
				writeRedactedErr(stderr, "override error: empty --ref value\n")
				return 1
			}
			var symRef string
			if refArg == "HEAD" {
				headOut, _, headCode, headErr := sandbox.RunHardenedGitWithOptions(ctx, rawRepo, sandbox.GitRunOptions{}, nil, "symbolic-ref", "--quiet", "HEAD")
				if headErr != nil || headCode != 0 {
					writeRedactedErrf(stderr, "override error: --action push cannot resolve detached HEAD in %q; checkout a branch or pass canonical --ref\n", rawRepo)
					return 1
				}
				symRef = strings.TrimSpace(headOut)
			} else {
				if !strings.HasPrefix(refArg, "refs/") && !strings.HasPrefix(refArg, "heads/") && !strings.HasPrefix(refArg, "tags/") && !strings.HasPrefix(refArg, "remotes/") {
					_, _, hCode, hErr := sandbox.RunHardenedGitWithOptions(ctx, rawRepo, sandbox.GitRunOptions{}, nil, "show-ref", "--verify", "--quiet", "refs/heads/"+refArg)
					_, _, tCode, tErr := sandbox.RunHardenedGitWithOptions(ctx, rawRepo, sandbox.GitRunOptions{}, nil, "show-ref", "--verify", "--quiet", "refs/tags/"+refArg)
					if hErr == nil && hCode == 0 && tErr == nil && tCode == 0 {
						writeRedactedErrf(stderr, "override error: --ref %q is ambiguous (matches both branch and tag); specify canonical refs/heads/... or refs/tags/...\n", refArg)
						return 1
					}
				}
				symOut, _, symCode, symErr := sandbox.RunHardenedGitWithOptions(ctx, rawRepo, sandbox.GitRunOptions{}, nil, "rev-parse", "--symbolic-full-name", refArg)
				if symErr == nil && symCode == 0 {
					symRef = strings.TrimSpace(symOut)
				}
			}
			if !session.IsValidCanonicalGitRef(symRef) {
				writeRedactedErrf(stderr, "override error: --action push requires a canonical branch or tag ref (detached HEAD and raw commit SHAs are not permitted; got %q)\n", refArg)
				return 1
			}
			cOut, _, cCode, cErr := sandbox.RunHardenedGitWithOptions(ctx, rawRepo, sandbox.GitRunOptions{}, nil, "rev-parse", "--verify", "--quiet", refArg+"^{commit}")
			if cErr != nil || cCode != 0 || strings.TrimSpace(cOut) == "" {
				writeRedactedErrf(stderr, "override error: could not resolve ref %q to a commit\n", refArg)
				return 1
			}
			commitSHA := strings.TrimSpace(cOut)
			tOut, _, tCode, tErr := sandbox.RunHardenedGitWithOptions(ctx, rawRepo, sandbox.GitRunOptions{}, nil, "rev-parse", "--verify", "--quiet", commitSHA+"^{tree}")
			if tErr != nil || tCode != 0 || strings.TrimSpace(tOut) == "" {
				writeRedactedErrf(stderr, "override error: could not resolve ref %q commit %s to a tree\n", refArg, commitSHA)
				return 1
			}
			treeSHA := strings.TrimSpace(tOut)
			dstRef := symRef
			if len(remoteRefs) > 0 {
				dstRef = remoteRefs[idx]
			}
			authRefs = append(authRefs, persistence.AuthorizedRefSnapshot{
				Ref:       symRef,
				RemoteRef: dstRef,
				CommitSHA: commitSHA,
				TreeSHA:   treeSHA,
			})
		}
		for idx, delRef := range deleteRefs {
			authRefs = append(authRefs, persistence.AuthorizedRefSnapshot{
				RemoteRef:         delRef,
				IsDelete:          true,
				ExpectedRemoteOID: expectedRemoteOIDs[idx],
			})
		}
	case "merge":
		headOut, _, headCode, headErr := sandbox.RunHardenedGitWithOptions(ctx, rawRepo, sandbox.GitRunOptions{}, nil, "symbolic-ref", "--quiet", "HEAD")
		if headErr != nil || headCode != 0 {
			writeRedactedErrf(stderr, "override error: --action merge requires a checked-out local branch (HEAD is detached or unreadable in %q)\n", rawRepo)
			return 1
		}
		targetBranch = strings.TrimSpace(headOut)
		if !strings.HasPrefix(targetBranch, "refs/heads/") || !session.IsValidCanonicalGitRef(targetBranch) {
			writeRedactedErrf(stderr, "override error: --action merge requires a canonical local branch refs/heads/... (got %q)\n", targetBranch)
			return 1
		}
		for _, r := range refs {
			refArg := strings.TrimSpace(r)
			if refArg == "" {
				writeRedactedErr(stderr, "override error: empty --ref value\n")
				return 1
			}
			cOut, _, cCode, cErr := sandbox.RunHardenedGitWithOptions(ctx, rawRepo, sandbox.GitRunOptions{}, nil, "rev-parse", "--verify", "--quiet", refArg+"^{commit}")
			if cErr != nil || cCode != 0 || strings.TrimSpace(cOut) == "" {
				writeRedactedErrf(stderr, "override error: could not resolve ref %q to a commit\n", refArg)
				return 1
			}
			commitSHA := strings.TrimSpace(cOut)
			tOut, _, tCode, tErr := sandbox.RunHardenedGitWithOptions(ctx, rawRepo, sandbox.GitRunOptions{}, nil, "rev-parse", "--verify", "--quiet", commitSHA+"^{tree}")
			if tErr != nil || tCode != 0 || strings.TrimSpace(tOut) == "" {
				writeRedactedErrf(stderr, "override error: could not resolve ref %q commit %s to a tree\n", refArg, commitSHA)
				return 1
			}
			treeSHA := strings.TrimSpace(tOut)
			symOut, _, symCode, symErr := sandbox.RunHardenedGitWithOptions(ctx, rawRepo, sandbox.GitRunOptions{}, nil, "rev-parse", "--symbolic-full-name", refArg)
			symRef := ""
			if symErr == nil && symCode == 0 {
				if cand := strings.TrimSpace(symOut); session.IsValidCanonicalGitRef(cand) {
					symRef = cand
				}
			}
			authRefs = append(authRefs, persistence.AuthorizedRefSnapshot{
				Ref:       symRef,
				CommitSHA: commitSHA,
				TreeSHA:   treeSHA,
			})
		}
	}

	writeRedacted(stdout, "CrossVerify Human Override\n")
	writeRedactedf(stdout, "  Action:    %s\n", act)
	writeRedactedf(stdout, "  Workspace: %s\n", normRepo)
	writeRedactedf(stdout, "  GitDir:    %s\n", normGitDir)
	writeRedactedf(stdout, "  TTL:       %s\n", *ttl)
	writeRedactedf(stdout, "  Reason:    %s\n", reasonText)
	if targetBranch != "" {
		writeRedactedf(stdout, "  Target:    %s\n", targetBranch)
	}
	for _, snap := range authRefs {
		if snap.IsDelete {
			writeRedactedf(stdout, "  Delete:    %s (expected remote OID %s)\n", snap.RemoteRef, snap.ExpectedRemoteOID)
			continue
		}
		label := snap.Ref
		if label == "" {
			label = "(detached)"
		}
		if snap.RemoteRef != "" {
			writeRedactedf(stdout, "  Ref:       %s -> %s (%s, tree %s)\n", label, snap.RemoteRef, snap.CommitSHA, snap.TreeSHA)
		} else {
			writeRedactedf(stdout, "  Ref:       %s -> %s (tree %s)\n", label, snap.CommitSHA, snap.TreeSHA)
		}
	}

	confirm, err := readPromptLineCtx(ctx, `Type "OVERRIDE" to issue token: `, br, stdin, stdout)
	if err != nil {
		return writePromptReadError(stderr, "override error", "failed reading confirmation", err)
	}
	if strings.TrimSpace(confirm) != "OVERRIDE" {
		writeRedactedErr(stderr, "Override cancelled (confirmation did not match \"OVERRIDE\").\n")
		return 1
	}

	store, err := session.NewStore(sessionsDir())
	if err != nil {
		writeRedactedErrf(stderr, "override error: %v\n", err)
		return 1
	}
	rec := &persistence.HumanOverride{
		WorkspacePath:       normRepo,
		GitDir:              normGitDir,
		Action:              act,
		Reason:              reasonText,
		AuthFingerprint:     authFP,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(*ttl),
		CommitBinding:       commitBinding,
		AuthorizedRefs:      authRefs,
		TargetBranch:        targetBranch,
	}
	rawToken, err := store.CreateHumanOverride(rec)
	if err != nil {
		writeRedactedErrf(stderr, "override error: %v\n", err)
		return 1
	}
	// Intentional human token issuance output — must NOT be redacted.
	fmt.Fprintf(stdout, "\nCROSSVERIFY_OVERRIDE_TOKEN=%s\n", rawToken)
	fmt.Fprintf(stdout, "Override ID: %s (expires %s)\n", rec.OverrideID, rec.ExpiresAt.Format(time.RFC3339))
	return 0
}

func isValidNonZeroGitHexOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	allZero := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
		if c != '0' {
			allZero = false
		}
	}
	return !allZero
}
