package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/orchestrator"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

// optionalBoolFlag parses an optional tri-state boolean flag. When omitted, val remains nil.
type optionalBoolFlag struct {
	val *bool
}

func (f *optionalBoolFlag) String() string {
	if f == nil || f.val == nil {
		return ""
	}
	return strconv.FormatBool(*f.val)
}

func (f *optionalBoolFlag) Set(s string) error {
	v, err := strconv.ParseBool(strings.TrimSpace(s))
	if err != nil {
		return err
	}
	f.val = &v
	return nil
}

func (f *optionalBoolFlag) IsBoolFlag() bool {
	return true
}

func expandMultiCSV(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	var out []string
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				out = append(out, trimmed)
			}
		}
	}
	return out
}

func expandPerspectivesCSV(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	var out []string
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			out = append(out, strings.TrimSpace(part))
		}
	}
	return out
}

func printProjectUsage(w io.Writer) {
	writeRedacted(w, `Usage:
  crossverify project <action> [flags]

Actions:
  sync        Index or incrementally refresh the workspace knowledge graph (static)
  invalidate  Invalidate full or path-scoped knowledge graph entries while preserving cost ledger (static)
  query       Run a structured graph or cross-session history query (static)
  understand  Synthesize epistemically stratified project understanding (operator-controlled adaptive reasoning default; see flags)
  discover    Discover prioritized capability gaps, quality issues, and evolution risks (operator-controlled adaptive reasoning default; see flags)
  impact      Analyze 9-dimension change blast radius, requirement conflicts, and simplifications (operator-controlled adaptive reasoning default; see flags)
  improve     Run a strictly read-only continuous improvement scan over repeated defects, rolled-back tasks, stale decisions, baseline drift, and architectural hotspots with in-memory auto-sync (defaults to $0 static; supports opt-in --deep / --use-model without modifying workspace files or persistent graph state; advisory)
  review      Inspect the latest persisted local auto-review and live canonical snapshot freshness (strictly observational, zero writes, zero provider calls; run 'crossverify review' for active local review)
  workflow-status  Inspect the consolidated 11-field workspace workflow status view and 5 verification badges (strictly observational, zero writes, zero provider calls; alias: workflow_status)

Model Reasoning Defaults & Budgets (understand/discover/impact & opt-in improve):
  Operator default: fresh Collaborative/Autonomous 'crossverify init' enables defaults.adaptive_project_reasoning: true
  with a $0.25 per-request budget (defaults.project_reasoning_budget_usd); legacy configs omitting it and read-only mode
  remain $0 static-first. Action 'improve' defaults to $0 static read-only (works with zero config file) unless opted
  into model execution via --deep / --deep-mode, --use-model, --adaptive=true, or operator defaults.deep_improve_default: true.
  Zero-call opt-outs: --disable-model, --use-model=false, --deep=false / --deep-mode=false, or --adaptive=false / --adaptive-reasoning=false (note:
  explicit --adaptive=false / --adaptive-reasoning=false takes precedence over --use-model=true and returns static_only
  with disabled_by_caller).
  Budgets: defaults.project_reasoning_budget_usd caps each request while --budget (cost_budget_usd) sets the caller's
  durable workspace ceiling; when both are configured, both ceilings apply atomically.

Flags:
  -w, --workspace <path>                  Target workspace root path (defaults to current working directory)
      --config <path>                     Operator config.yaml path (defaults to CROSSVERIFY_CONFIG or standard path)
      --sessions-dir <path>               Sessions/knowledge store directory override (defaults to CROSSVERIFY_SESSIONS_DIR or standard path)
      --verify-content[=true|false]       Verify content digests during sync (unset defaults to true)
      --force-full                        Force full re-index during sync
      --max-files <int>                   Maximum files to index/inspect (default 2000, max 20000)
      --paths <path>                      Workspace-relative paths for invalidate (repeatable or comma-separated)
      --query-kind <kind>                 Query kind: modules_for_feature|features_depending_on_module|blast_radius|decisions_for_scope|prior_findings_for_scope|tests_covering_scope|open_tasks_for_scope
      --target <name>                     Target symbol/module/feature name for query
      --target-paths <path>               Target workspace-relative paths for query/impact (repeatable or comma-separated)
      --focus-paths <path>                Focus workspace-relative paths for understand/discover (repeatable or comma-separated)
      --proposed-change <text>            Proposed change description for impact
      --perspectives <name>               Discovery perspectives (repeatable or comma-separated)
      --include-evolution-risks[=true|false]  Include evolutionary risk analysis in discover (unset defaults to true)
      --max-opportunities <int>           Maximum discovery opportunities (default 20, max 100)
      --max-depth <int>                   Maximum graph traversal depth for query/impact (default 3, max 10)
      --auto-sync[=true|false]            Auto-sync missing/drifted graph before understand/discover/impact (persisted) or improve (in-memory only, never writes persistent graph state) (unset defaults to true)
      --task-type <type>                  Engineering task type adapting discovery/impact/reasoning depth (BUG_FIX|FEATURE_IMPLEMENTATION|FEATURE_EXTENSION|ARCHITECTURE_REVIEW|PRODUCT_IMPROVEMENT|...)
      --objective <text>                  Short engineering objective used to classify task complexity and focus reasoning
      --reasoning-depth <fast|standard|deep>  Reasoning depth override (when unset, adapts from --task-type/--objective)
      --use-model[=true|false]            Enable or explicitly disable optional tool-free model synthesis (understand/discover/impact/improve; explicit --use-model=false forces $0 static_only/disabled_by_caller; --adaptive=false / --adaptive-reasoning=false takes precedence over --use-model=true; rejected when true on strictly static sync/invalidate/query)
      --deep[=true|false]                 Opt-in Deep Improvement Mode for 'improve' (alias --deep-mode; default false keeps improve $0 static read-only unless defaults.deep_improve_default=true; explicit false overrides defaults.deep_improve_default=true; when true runs budgeted primary + independent cross-family analysis, bounded discussion, and deterministic pre-merge adjudication without modifying workspace files or KG)
      --disable-model                     Hard zero-call opt-out forcing deterministic $0 static-only execution (disabled_by_caller; cannot combine with --use-model=true or --deep)
      --adaptive[=true|false]             Override task-aware adaptive model reasoning (alias --adaptive-reasoning; rejected when true on strictly static sync/invalidate/query; unset inherits operator defaults.adaptive_project_reasoning on understand/discover/impact — true with $0.25 defaults.project_reasoning_budget_usd on fresh Collaborative/Autonomous init or $0 static-first on legacy/read-only configs — and keeps improve $0 static read-only unless opted in; explicit false takes precedence over --use-model=true and returns static_only with disabled_by_caller)
      --max-model-calls <int>             Optional request-wide ceiling on outbound provider send attempts (0 uses depth default, max 16; rejected when >0 on strictly static sync/invalidate/query)
      --models <alias>                    Explicit reviewer model alias/ID for model reasoning (repeatable or comma-separated)
      --budget <usd>                      Optional non-negative caller durable workspace USD cost ceiling (cost_budget_usd; distinct from operator per-request defaults.project_reasoning_budget_usd; both apply atomically when configured)
      --detail <full|compact>             Response detail level: full (default, untruncated) or compact (caps business_workflows display/lists; re-run with full for complete output)
      --json                              Output raw indented JSON of ProjectResponse
  -h, --help                              Show this help message
`)
}

func loadProjectConfig(cfgPath string, explicit bool, useModel bool) (*config.Config, []string, error) {
	cfg, warnings, err := config.LoadWithWarnings(cfgPath)
	if err == nil {
		return cfg, warnings, nil
	}
	if errors.Is(err, os.ErrNotExist) && !explicit && !useModel {
		return config.DefaultConfig(), nil, nil
	}
	return nil, nil, err
}

func runProject(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(args) == 0 {
		printProjectUsage(stdout)
		return 0
	}
	switch args[0] {
	case "-h", "--help", "help":
		printProjectUsage(stdout)
		return 0
	}

	action := args[0]
	if strings.EqualFold(strings.TrimSpace(action), "workflow-status") {
		action = transport.ProjectActionWorkflowStatus
	}
	flagArgs := args[1:]

	fs := flag.NewFlagSet("project "+action, flag.ContinueOnError)
	var flagBuf bytes.Buffer
	fs.SetOutput(&flagBuf)
	fs.Usage = func() {}

	var workspaceFlag string
	fs.StringVar(&workspaceFlag, "workspace", "", "Target workspace root path")
	fs.StringVar(&workspaceFlag, "w", "", "Target workspace root path (shorthand)")
	cfgPathFlag := fs.String("config", "", "Path to operator config.yaml")
	sessionsDirFlag := fs.String("sessions-dir", "", "Optional sessions/knowledge directory override")

	var verifyContentFlag optionalBoolFlag
	fs.Var(&verifyContentFlag, "verify-content", "Verify content digests during sync (true|false)")
	forceFull := fs.Bool("force-full", false, "Force full knowledge graph re-index")
	maxFiles := fs.Int("max-files", 0, "Maximum files to index/inspect")

	var pathsFlag multiStringFlag
	fs.Var(&pathsFlag, "paths", "Paths to invalidate (repeatable or comma-separated)")
	queryKind := fs.String("query-kind", "", "Knowledge graph query kind")
	target := fs.String("target", "", "Target name for query")
	var targetPathsFlag multiStringFlag
	fs.Var(&targetPathsFlag, "target-paths", "Target workspace-relative paths for query/impact (repeatable or comma-separated)")
	var focusPathsFlag multiStringFlag
	fs.Var(&focusPathsFlag, "focus-paths", "Focus workspace-relative paths for understand/discover (repeatable or comma-separated)")
	proposedChange := fs.String("proposed-change", "", "Proposed change description for impact")
	var perspectivesFlag multiStringFlag
	fs.Var(&perspectivesFlag, "perspectives", "Discovery perspectives (repeatable or comma-separated)")

	var includeEvoFlag optionalBoolFlag
	fs.Var(&includeEvoFlag, "include-evolution-risks", "Include evolution risks in discover (true|false)")
	maxOpportunities := fs.Int("max-opportunities", 0, "Maximum discovery opportunities")
	maxDepth := fs.Int("max-depth", 0, "Maximum graph traversal depth")

	var autoSyncFlag optionalBoolFlag
	fs.Var(&autoSyncFlag, "auto-sync", "Auto-sync graph before understand/discover/impact (true|false)")
	taskTypeFlag := fs.String("task-type", "", "Engineering task type adapting discovery/impact/reasoning depth")
	objectiveFlag := fs.String("objective", "", "Short engineering objective for adaptive workflow classification")
	reasoningDepthFlag := fs.String("reasoning-depth", "", "Reasoning depth override (fast|standard|deep)")
	var useModelFlag optionalBoolFlag
	fs.Var(&useModelFlag, "use-model", "Enable or explicitly disable tool-free model synthesis (true|false; --adaptive=false/--adaptive-reasoning=false takes precedence)")
	var deepModeFlag optionalBoolFlag
	fs.Var(&deepModeFlag, "deep", "Opt-in Deep Improvement Mode for improve (true|false; alias --deep-mode; explicit false overrides defaults.deep_improve_default=true)")
	fs.Var(&deepModeFlag, "deep-mode", "Alias for --deep (opt-in Deep Improvement Mode for improve: true|false; explicit false overrides defaults.deep_improve_default=true)")
	disableModel := fs.Bool("disable-model", false, "Hard zero-call opt-out forcing deterministic $0 static-only execution (disabled_by_caller)")
	var adaptiveFlag optionalBoolFlag
	fs.Var(&adaptiveFlag, "adaptive", "Override task-aware adaptive model reasoning (true|false; alias: --adaptive-reasoning; explicit false beats --use-model=true)")
	fs.Var(&adaptiveFlag, "adaptive-reasoning", "Alias for --adaptive (override task-aware adaptive model reasoning: true|false; explicit false beats --use-model=true)")
	maxModelCalls := fs.Int("max-model-calls", 0, "Optional request-wide cap on outbound provider send attempts")
	var modelsFlag multiStringFlag
	fs.Var(&modelsFlag, "models", "Explicit model aliases/IDs for model reasoning (repeatable or comma-separated)")
	budget := fs.Float64("budget", 0, "Optional caller durable workspace USD cost ceiling (cost_budget_usd; applies atomically with operator per-request defaults.project_reasoning_budget_usd)")
	detail := fs.String("detail", "", "Detail mode (full|compact; full is untruncated)")
	asJSON := fs.Bool("json", false, "Output JSON")

	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printProjectUsage(stdout)
			return 0
		}
		if flagBuf.Len() > 0 {
			writeRedactedErr(stderr, flagBuf.String())
		} else {
			writeRedactedErrf(stderr, "project error: %v\n", err)
		}
		return 2
	}
	if fs.NArg() > 0 {
		writeRedactedErrf(stderr, "project error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
		return 2
	}

	var workspaceVisited, cfgVisited, sessionsDirVisited, focusPathsVisited, deepModeVisited bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "workspace", "w":
			workspaceVisited = true
		case "config":
			cfgVisited = true
		case "sessions-dir":
			sessionsDirVisited = true
		case "focus-paths":
			focusPathsVisited = true
		case "deep", "deep-mode":
			deepModeVisited = true
		}
	})

	if cfgVisited && strings.TrimSpace(*cfgPathFlag) == "" {
		writeRedactedErr(stderr, "project error: --config must not be empty\n")
		return 2
	}
	if sessionsDirVisited && strings.TrimSpace(*sessionsDirFlag) == "" {
		writeRedactedErr(stderr, "project error: --sessions-dir must not be empty\n")
		return 2
	}

	ws := strings.TrimSpace(workspaceFlag)
	if !workspaceVisited {
		if strings.EqualFold(strings.TrimSpace(action), transport.ProjectActionReview) ||
			strings.EqualFold(strings.TrimSpace(action), transport.ProjectActionWorkflowStatus) {
			if root, rerr := resolveDefaultWorkspaceRoot(""); rerr == nil && strings.TrimSpace(root) != "" {
				ws = root
			} else if cwd, err := os.Getwd(); err == nil && strings.TrimSpace(cwd) != "" {
				ws = cwd
			} else {
				ws = "."
			}
		} else if cwd, err := os.Getwd(); err == nil && strings.TrimSpace(cwd) != "" {
			ws = cwd
		} else {
			ws = "."
		}
	}

	focusExpanded := expandMultiCSV(focusPathsFlag)
	rawReq := transport.ProjectRequest{
		Action:                action,
		WorkspacePath:         ws,
		VerifyContent:         verifyContentFlag.val,
		ForceFull:             *forceFull,
		MaxFiles:              *maxFiles,
		Paths:                 expandMultiCSV(pathsFlag),
		QueryKind:             types.GraphQueryKind(*queryKind),
		Target:                *target,
		TargetPaths:           expandMultiCSV(targetPathsFlag),
		FocusPaths:            focusExpanded,
		ProposedChange:        *proposedChange,
		Perspectives:          expandPerspectivesCSV(perspectivesFlag),
		IncludeEvolutionRisks: includeEvoFlag.val,
		MaxOpportunities:      *maxOpportunities,
		MaxDepth:              *maxDepth,
		AutoSync:              autoSyncFlag.val,
		TaskType:              types.TaskType(*taskTypeFlag),
		Objective:             *objectiveFlag,
		ReasoningDepth:        types.WorkflowDepth(*reasoningDepthFlag),
		UseModel:              useModelFlag.val != nil && *useModelFlag.val,
		DisableModel:          *disableModel,
		AdaptiveReasoning:     adaptiveFlag.val,
		MaxModelCalls:         *maxModelCalls,
		Models:                expandMultiCSV(modelsFlag),
		CostBudgetUSD:         *budget,
		Detail:                *detail,
	}
	if focusPathsVisited {
		rawReq.FocusSpecified = true
		if len(focusExpanded) == 0 {
			rawReq.FocusPaths = []string{}
			rawReq.ExplicitEmptyFocus = true
		}
	}
	if deepModeVisited && deepModeFlag.val != nil {
		rawReq.SetDeepMode(*deepModeFlag.val)
	}
	if useModelFlag.val != nil && !*useModelFlag.val {
		rawReq.SetUseModelExplicitFalse()
	}

	// Step 2: Shared validation BEFORE touching config, store, or network (F-011).
	req, err := transport.NormalizeAndValidateProjectRequest(rawReq)
	if err != nil {
		writeRedactedErrf(stderr, "project error: %v\n", err)
		return 2
	}

	// Step 3: Bidirectional workspace/store overlap guard BEFORE store or orchestrator construction (F-010).
	sessDir := sessionsDir()
	if sessionsDirVisited {
		sessDir = strings.TrimSpace(*sessionsDirFlag)
	}
	if err := config.ValidateNoWorkspaceStoreOverlap(req.WorkspacePath, sessDir); err != nil {
		writeRedactedErrf(stderr, "project error: %v\n", err)
		return 1
	}

	// Step 4: Load operator config (fail closed on explicit --config missing or invalid YAML).
	// Strictly static actions (sync/invalidate/query) and default static improve never require a config file;
	// improve requires config only when opting into model execution (--deep, --use-model, or --adaptive=true)
	// without an explicit opt-out (--disable-model / --use-model=false / --adaptive=false).
	cfgPath := strings.TrimSpace(*cfgPathFlag)
	if !cfgVisited {
		cfgPath = config.DefaultConfigPath()
	}
	staticOnly := transport.IsStaticOnlyProjectAction(req.Action)
	explicitDisabled := req.DisableModel || rawReq.IsUseModelExplicitFalse() || (req.AdaptiveReasoning != nil && !*req.AdaptiveReasoning)
	var preImproveMode orchestrator.ImproveModeResolution
	if req.Action == transport.ProjectActionImprove {
		var merr error
		preImproveMode, merr = orchestrator.ResolveImproveMode(req, nil)
		if merr != nil {
			writeRedactedErrf(stderr, "project error: %v\n", merr)
			return 2
		}
	}
	requireModelConfig := !staticOnly && !explicitDisabled && (req.UseModel || preImproveMode.Enabled)
	cfg, warnings, err := loadProjectConfig(cfgPath, cfgVisited, requireModelConfig)
	if err != nil {
		writeRedactedErrf(stderr, "project config error: %v\n", err)
		return 1
	}
	for _, w := range warnings {
		writeRedactedErrf(stderr, "Warning: %s\n", w)
	}

	effectiveImproveEnabled := preImproveMode.Enabled
	if req.Action == transport.ProjectActionImprove {
		postMode, merr := orchestrator.ResolveImproveMode(req, cfg)
		if merr != nil {
			writeRedactedErrf(stderr, "project error: %v\n", merr)
			return 2
		}
		effectiveImproveEnabled = postMode.Enabled
	}

	// Step 5: Construct lazy store & orchestrator service and invoke Project.
	store := session.NewStoreLazy(sessDir)
	svc := buildServiceWithStore(cfg, store)

	var onProgress engine.ProgressCallback
	wantProgress := !*asJSON && !staticOnly && !req.ExplicitEmptyFocus && (req.Action != transport.ProjectActionImprove || effectiveImproveEnabled)
	if wantProgress {
		var stopProgress func()
		onProgress, stopProgress = newCLIProgressCallback(stderr, 250*time.Millisecond)
		defer stopProgress()
	}

	resp, err := svc.ProjectWithHost(ctx, rawReq, "crossverify-cli", onProgress)
	if err != nil {
		writeRedactedErrf(stderr, "project %s error: %v\n", req.Action, err)
		return 1
	}

	// Step 6: Emit JSON or concise human-readable output.
	printProjectResult(stdout, resp, req.Detail, *asJSON)
	return 0
}
