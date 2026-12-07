package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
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
  understand  Synthesize epistemically stratified project understanding (static by default; --use-model optional)
  discover    Discover prioritized capability gaps, quality issues, and evolution risks (static by default; --use-model optional)
  impact      Analyze 9-dimension change blast radius, requirement conflicts, and simplifications (static by default; --use-model optional)
  improve     Run a strictly read-only, static ($0) continuous improvement scan over repeated defects, rolled-back tasks, stale decisions, and architectural hotspots with in-memory auto-sync (never writes persistent graph state; advisory)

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
      --use-model[=true|false]            Enable or explicitly disable optional tool-free model enrichment (understand/discover/impact only; rejected on static sync/invalidate/query/improve)
      --disable-model                     Hard opt-out forcing deterministic $0 static-only execution
      --adaptive[=true|false]             Enable or disable task-aware adaptive model reasoning with graceful static degradation (understand/discover/impact only)
      --max-model-calls <int>             Optional request-wide ceiling on outbound provider send attempts (0 uses depth default, max 16; understand/discover/impact only)
      --models <alias>                    Explicit reviewer model alias/ID for --use-model (repeatable or comma-separated)
      --budget <usd>                      Optional non-negative USD cost budget cap for --use-model
      --detail <full|compact>             Response detail level (default full)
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
	fs.Var(&useModelFlag, "use-model", "Enable or explicitly disable tool-free model enrichment (true|false)")
	disableModel := fs.Bool("disable-model", false, "Hard opt-out forcing deterministic $0 static-only execution")
	var adaptiveFlag optionalBoolFlag
	fs.Var(&adaptiveFlag, "adaptive", "Enable or disable task-aware adaptive model reasoning (true|false)")
	maxModelCalls := fs.Int("max-model-calls", 0, "Optional request-wide cap on outbound provider send attempts")
	var modelsFlag multiStringFlag
	fs.Var(&modelsFlag, "models", "Explicit model aliases/IDs for --use-model (repeatable or comma-separated)")
	budget := fs.Float64("budget", 0, "Optional USD cost budget cap")
	detail := fs.String("detail", "", "Detail mode (full|compact)")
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

	var workspaceVisited, cfgVisited, sessionsDirVisited bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "workspace", "w":
			workspaceVisited = true
		case "config":
			cfgVisited = true
		case "sessions-dir":
			sessionsDirVisited = true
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
		if cwd, err := os.Getwd(); err == nil && strings.TrimSpace(cwd) != "" {
			ws = cwd
		} else {
			ws = "."
		}
	}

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
		FocusPaths:            expandMultiCSV(focusPathsFlag),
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
	// Strictly static actions (sync/invalidate/query/improve) never require model config.
	cfgPath := strings.TrimSpace(*cfgPathFlag)
	if !cfgVisited {
		cfgPath = config.DefaultConfigPath()
	}
	staticOnly := transport.IsStaticOnlyProjectAction(req.Action)
	requireModelConfig := req.UseModel && !staticOnly
	cfg, warnings, err := loadProjectConfig(cfgPath, cfgVisited, requireModelConfig)
	if err != nil {
		writeRedactedErrf(stderr, "project config error: %v\n", err)
		return 1
	}
	for _, w := range warnings {
		writeRedactedErrf(stderr, "Warning: %s\n", w)
	}

	// Step 5: Construct lazy store & orchestrator service and invoke Project.
	store := session.NewStoreLazy(sessDir)
	svc := buildServiceWithStore(cfg, store)

	var onProgress engine.ProgressCallback
	wantProgress := !*asJSON && !staticOnly && (req.UseModel || (req.AdaptiveReasoning != nil && *req.AdaptiveReasoning))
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

func redactStringMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for _, k := range sortedMapKeys(in) {
		out[redactCLIString(k)] = redactCLIString(in[k])
	}
	return out
}

func redactKnowledgeNodeForCLI(n types.KnowledgeNode) types.KnowledgeNode {
	n.ID = redactCLIString(n.ID)
	n.Kind = types.GraphNodeKind(redactCLIString(string(n.Kind)))
	n.Name = redactCLIString(n.Name)
	n.Module = redactCLIString(n.Module)
	n.Path = redactCLIString(n.Path)
	n.Signature = redactCLIString(n.Signature)
	n.Summary = redactCLIString(n.Summary)
	n.SourcePaths = redactStringSlice(n.SourcePaths)
	n.Metadata = redactStringMap(n.Metadata)
	return n
}

func redactKnowledgeNodesForCLI(in []types.KnowledgeNode) []types.KnowledgeNode {
	if in == nil {
		return nil
	}
	out := make([]types.KnowledgeNode, len(in))
	for i, n := range in {
		out[i] = redactKnowledgeNodeForCLI(n)
	}
	return out
}

func redactKnowledgeEdgeForCLI(e types.KnowledgeEdge) types.KnowledgeEdge {
	e.ID = redactCLIString(e.ID)
	e.Kind = types.GraphEdgeKind(redactCLIString(string(e.Kind)))
	e.FromID = redactCLIString(e.FromID)
	e.ToID = redactCLIString(e.ToID)
	e.SourcePaths = redactStringSlice(e.SourcePaths)
	e.Metadata = redactStringMap(e.Metadata)
	return e
}

func redactCrossSessionRefForCLI(r types.CrossSessionRef) types.CrossSessionRef {
	r.Kind = redactCLIString(r.Kind)
	r.SourceAuditID = redactCLIString(r.SourceAuditID)
	r.CanonicalID = redactCLIString(r.CanonicalID)
	r.RecordDigest = redactCLIString(r.RecordDigest)
	r.DigestKind = redactCLIString(r.DigestKind)
	r.StatusOrOutcome = redactCLIString(r.StatusOrOutcome)
	r.Severity = redactCLIString(r.Severity)
	r.SafePaths = redactStringSlice(r.SafePaths)
	r.StaleReason = redactCLIString(r.StaleReason)
	r.SupersededBy = redactCLIString(r.SupersededBy)
	r.SnapshotFormat = redactCLIString(r.SnapshotFormat)
	r.SnapshotComparison = redactCLIString(r.SnapshotComparison)
	r.ContractComparison = redactCLIString(r.ContractComparison)
	r.ExecutionOutcome = redactCLIString(r.ExecutionOutcome)
	r.LastAttemptID = redactCLIString(r.LastAttemptID)
	return r
}

func redactCrossSessionRefsForCLI(in []types.CrossSessionRef) []types.CrossSessionRef {
	if in == nil {
		return nil
	}
	out := make([]types.CrossSessionRef, len(in))
	for i, r := range in {
		out[i] = redactCrossSessionRefForCLI(r)
	}
	return out
}

func redactUnderstandingClaimsForCLI(in []types.UnderstandingClaim) []types.UnderstandingClaim {
	if in == nil {
		return nil
	}
	out := make([]types.UnderstandingClaim, len(in))
	for i, c := range in {
		c.ID = redactCLIString(c.ID)
		c.Statement = redactCLIString(c.Statement)
		c.EpistemicTier = types.EpistemicTier(redactCLIString(string(c.EpistemicTier)))
		c.SourceKind = redactCLIString(c.SourceKind)
		c.EvidenceRefs = redactStringSlice(c.EvidenceRefs)
		out[i] = c
	}
	return out
}

func redactDiscoveryOpportunitiesForCLI(in []types.DiscoveryOpportunity) []types.DiscoveryOpportunity {
	if in == nil {
		return nil
	}
	out := make([]types.DiscoveryOpportunity, len(in))
	for i, d := range in {
		d.ID = redactCLIString(d.ID)
		d.Title = redactCLIString(d.Title)
		d.Perspective = types.DiscoveryPerspective(redactCLIString(string(d.Perspective)))
		d.EvolutionCategory = types.EvolutionRiskCategory(redactCLIString(string(d.EvolutionCategory)))
		d.EpistemicTier = types.EpistemicTier(redactCLIString(string(d.EpistemicTier)))
		d.WhatIsMissing = redactCLIString(d.WhatIsMissing)
		d.WhyItMatters = redactCLIString(d.WhyItMatters)
		d.AffectedWorkflow = redactCLIString(d.AffectedWorkflow)
		d.EvidenceRefs = redactStringSlice(d.EvidenceRefs)
		d.ConsequenceIfUnresolved = redactCLIString(d.ConsequenceIfUnresolved)
		d.RecommendedSolution = redactCLIString(d.RecommendedSolution)
		d.EstimatedCost = redactCLIString(d.EstimatedCost)
		d.ExpectedBenefit = redactCLIString(d.ExpectedBenefit)
		d.Assumptions = redactStringSlice(d.Assumptions)
		d.ReconsiderationReason = redactCLIString(d.ReconsiderationReason)
		out[i] = d
	}
	return out
}

func redactImpactDimensionForCLI(d types.ImpactDimensionDetail) types.ImpactDimensionDetail {
	d.Dimension = redactCLIString(d.Dimension)
	d.Severity = redactCLIString(d.Severity)
	d.EpistemicTier = types.EpistemicTier(redactCLIString(string(d.EpistemicTier)))
	d.Summary = redactCLIString(d.Summary)
	d.AffectedItems = redactStringSlice(d.AffectedItems)
	d.EvidenceRefs = redactStringSlice(d.EvidenceRefs)
	return d
}

func redactProjectResponseForCLI(resp *transport.ProjectResponse) *transport.ProjectResponse {
	if resp == nil {
		return nil
	}
	cp := *resp
	cp.Action = redactCLIString(cp.Action)
	cp.WorkspaceHash = redactCLIString(cp.WorkspaceHash)
	cp.InvalidatedScope = redactCLIString(cp.InvalidatedScope)
	cp.Warnings = redactStringSlice(resp.Warnings)
	cp.NextAction = redactCLIString(cp.NextAction)
	if resp.GraphSummary != nil {
		gs := *resp.GraphSummary
		gs.WorkspaceHash = redactCLIString(gs.WorkspaceHash)
		gs.DenyPolicyDigest = redactCLIString(gs.DenyPolicyDigest)
		cp.GraphSummary = &gs
	}
	if resp.QueryResult != nil {
		qr := *resp.QueryResult
		qr.Kind = types.GraphQueryKind(redactCLIString(string(qr.Kind)))
		qr.Target = redactCLIString(qr.Target)
		qr.TargetPaths = redactStringSlice(qr.TargetPaths)
		qr.Nodes = redactKnowledgeNodesForCLI(qr.Nodes)
		if qr.Edges != nil {
			edges := make([]types.KnowledgeEdge, len(qr.Edges))
			for i, e := range qr.Edges {
				edges[i] = redactKnowledgeEdgeForCLI(e)
			}
			qr.Edges = edges
		}
		qr.CrossSessionRefs = redactCrossSessionRefsForCLI(qr.CrossSessionRefs)
		qr.StalePaths = redactStringSlice(qr.StalePaths)
		qr.EpistemicTier = types.EpistemicTier(redactCLIString(string(qr.EpistemicTier)))
		qr.Warnings = redactStringSlice(qr.Warnings)
		cp.QueryResult = &qr
	}
	if resp.Understanding != nil {
		u := *resp.Understanding
		u.WorkspaceHash = redactCLIString(u.WorkspaceHash)
		u.PurposeSummary = redactCLIString(u.PurposeSummary)
		u.ConfirmedFacts = redactUnderstandingClaimsForCLI(u.ConfirmedFacts)
		u.DocumentedRequirements = redactUnderstandingClaimsForCLI(u.DocumentedRequirements)
		u.InferredRequirements = redactUnderstandingClaimsForCLI(u.InferredRequirements)
		u.UnverifiedAssumptions = redactUnderstandingClaimsForCLI(u.UnverifiedAssumptions)
		u.KnownGaps = redactUnderstandingClaimsForCLI(u.KnownGaps)
		if u.Modules != nil {
			mods := make([]types.ModuleSummary, len(u.Modules))
			for i, m := range u.Modules {
				m.Module = redactCLIString(m.Module)
				m.Language = redactCLIString(m.Language)
				m.Imports = redactStringSlice(m.Imports)
				m.SourcePaths = redactStringSlice(m.SourcePaths)
				mods[i] = m
			}
			u.Modules = mods
		}
		u.Entrypoints = redactStringSlice(u.Entrypoints)
		u.APIs = redactKnowledgeNodesForCLI(u.APIs)
		u.DataModels = redactKnowledgeNodesForCLI(u.DataModels)
		u.TestingProfile.TestedModules = redactStringSlice(u.TestingProfile.TestedModules)
		u.TestingProfile.UntestedModules = redactStringSlice(u.TestingProfile.UntestedModules)
		u.TestingProfile.EpistemicTier = types.EpistemicTier(redactCLIString(string(u.TestingProfile.EpistemicTier)))
		u.HistoricalDecisions = redactCrossSessionRefsForCLI(u.HistoricalDecisions)
		u.StalePaths = redactStringSlice(u.StalePaths)
		u.Warnings = redactStringSlice(u.Warnings)
		cp.Understanding = &u
	}
	cp.Opportunities = redactDiscoveryOpportunitiesForCLI(resp.Opportunities)
	cp.EvolutionRisks = redactDiscoveryOpportunitiesForCLI(resp.EvolutionRisks)
	if resp.DiscoverySummary != nil {
		ds := *resp.DiscoverySummary
		cp.DiscoverySummary = &ds
	}
	if resp.SuppressedRecommendations != nil {
		sup := make([]types.SuppressedRecommendation, len(resp.SuppressedRecommendations))
		for i, s := range resp.SuppressedRecommendations {
			s.OpportunityID = redactCLIString(s.OpportunityID)
			s.Title = redactCLIString(s.Title)
			s.SuppressedByDecisionID = redactCLIString(s.SuppressedByDecisionID)
			s.Reason = redactCLIString(s.Reason)
			s.RejectedAlternative = redactCLIString(s.RejectedAlternative)
			sup[i] = s
		}
		cp.SuppressedRecommendations = sup
	}
	if resp.KnowledgeQuality != nil {
		kq := *resp.KnowledgeQuality
		kq.ContractDriftWarnings = redactStringSlice(kq.ContractDriftWarnings)
		if kq.ExtractorDistribution != nil {
			dist := make(map[string]int, len(kq.ExtractorDistribution))
			for k, v := range kq.ExtractorDistribution {
				dist[redactCLIString(k)] = v
			}
			kq.ExtractorDistribution = dist
		}
		cp.KnowledgeQuality = &kq
	}
	if resp.Improvement != nil {
		imp := *resp.Improvement
		imp.WorkspaceHash = redactCLIString(imp.WorkspaceHash)
		imp.Warnings = redactStringSlice(imp.Warnings)
		if imp.Items != nil {
			items := make([]types.ImprovementItem, len(imp.Items))
			for i, it := range imp.Items {
				it.ID = redactCLIString(it.ID)
				it.Category = redactCLIString(it.Category)
				it.Title = redactCLIString(it.Title)
				it.Summary = redactCLIString(it.Summary)
				it.EvidenceRefs = redactStringSlice(it.EvidenceRefs)
				it.RecommendedAction = redactCLIString(it.RecommendedAction)
				it.RelatedIDs = redactStringSlice(it.RelatedIDs)
				it.ReconsiderationReason = redactCLIString(it.ReconsiderationReason)
				items[i] = it
			}
			imp.Items = items
		}
		if imp.SuppressedRecommendations != nil {
			sup := make([]types.SuppressedRecommendation, len(imp.SuppressedRecommendations))
			for i, s := range imp.SuppressedRecommendations {
				s.OpportunityID = redactCLIString(s.OpportunityID)
				s.Title = redactCLIString(s.Title)
				s.SuppressedByDecisionID = redactCLIString(s.SuppressedByDecisionID)
				s.Reason = redactCLIString(s.Reason)
				s.RejectedAlternative = redactCLIString(s.RejectedAlternative)
				sup[i] = s
			}
			imp.SuppressedRecommendations = sup
		}
		if imp.SuggestedTasks != nil {
			tasks := make([]types.SuggestedImprovementTask, len(imp.SuggestedTasks))
			for i, t := range imp.SuggestedTasks {
				t.Title = redactCLIString(t.Title)
				t.Description = redactCLIString(t.Description)
				t.AffectedFiles = redactStringSlice(t.AffectedFiles)
				t.FindingIDs = redactStringSlice(t.FindingIDs)
				t.DecisionID = redactCLIString(t.DecisionID)
				tasks[i] = t
			}
			imp.SuggestedTasks = tasks
		}
		imp.KnowledgeQuality.ContractDriftWarnings = redactStringSlice(imp.KnowledgeQuality.ContractDriftWarnings)
		cp.Improvement = &imp
	}
	if resp.WorkflowPlan != nil {
		wp := types.CloneEffectiveWorkflowPlan(*resp.WorkflowPlan)
		wp.Rationale = redactCLIString(wp.Rationale)
		cp.WorkflowPlan = &wp
	}
	if resp.Impact != nil {
		imp := *resp.Impact
		imp.WorkspaceHash = redactCLIString(imp.WorkspaceHash)
		imp.TargetPaths = redactStringSlice(imp.TargetPaths)
		imp.ProposedChange = redactCLIString(imp.ProposedChange)
		imp.RelatedModules = redactImpactDimensionForCLI(imp.RelatedModules)
		imp.PublicInterfaces = redactImpactDimensionForCLI(imp.PublicInterfaces)
		imp.ExistingBehavior = redactImpactDimensionForCLI(imp.ExistingBehavior)
		imp.DataStructures = redactImpactDimensionForCLI(imp.DataStructures)
		imp.Dependencies = redactImpactDimensionForCLI(imp.Dependencies)
		imp.AffectedTests = redactImpactDimensionForCLI(imp.AffectedTests)
		imp.Performance = redactImpactDimensionForCLI(imp.Performance)
		imp.UserExperience = redactImpactDimensionForCLI(imp.UserExperience)
		imp.BackwardCompatibility = redactImpactDimensionForCLI(imp.BackwardCompatibility)
		if imp.RequirementConflicts != nil {
			conflicts := make([]types.RequirementConflict, len(imp.RequirementConflicts))
			for i, c := range imp.RequirementConflicts {
				c.ID = redactCLIString(c.ID)
				c.Summary = redactCLIString(c.Summary)
				c.SourceKind = redactCLIString(c.SourceKind)
				c.ReferenceID = redactCLIString(c.ReferenceID)
				c.EvidenceRefs = redactStringSlice(c.EvidenceRefs)
				c.EpistemicTier = types.EpistemicTier(redactCLIString(string(c.EpistemicTier)))
				conflicts[i] = c
			}
			imp.RequirementConflicts = conflicts
		}
		if imp.SimplificationOpportunities != nil {
			simps := make([]types.SimplificationOpportunity, len(imp.SimplificationOpportunities))
			for i, s := range imp.SimplificationOpportunities {
				s.ID = redactCLIString(s.ID)
				s.Summary = redactCLIString(s.Summary)
				s.AffectedPaths = redactStringSlice(s.AffectedPaths)
				s.ExpectedBenefit = redactCLIString(s.ExpectedBenefit)
				s.EpistemicTier = types.EpistemicTier(redactCLIString(string(s.EpistemicTier)))
				simps[i] = s
			}
			imp.SimplificationOpportunities = simps
		}
		imp.CrossSessionRefs = redactCrossSessionRefsForCLI(imp.CrossSessionRefs)
		imp.StalePaths = redactStringSlice(imp.StalePaths)
		imp.Warnings = redactStringSlice(imp.Warnings)
		cp.Impact = &imp
	}
	if resp.ModelReasoning != nil {
		mr := types.CloneModelReasoningSummary(resp.ModelReasoning)
		mr.Mode = redactCLIString(mr.Mode)
		mr.TriggerMode = redactCLIString(mr.TriggerMode)
		mr.HostFamily = redactCLIString(mr.HostFamily)
		mr.ReasoningDepth = redactCLIString(mr.ReasoningDepth)
		mr.NoveltyKey = redactCLIString(mr.NoveltyKey)
		mr.DegradedReason = redactCLIString(mr.DegradedReason)
		mr.SynthesisGuidance = redactCLIString(mr.SynthesisGuidance)
		for i := range mr.IndependentAnalyses {
			mr.IndependentAnalyses[i].ModelAlias = redactCLIString(mr.IndependentAnalyses[i].ModelAlias)
			mr.IndependentAnalyses[i].ModelFamily = redactCLIString(mr.IndependentAnalyses[i].ModelFamily)
			mr.IndependentAnalyses[i].AddedItemIDs = redactStringSlice(mr.IndependentAnalyses[i].AddedItemIDs)
			mr.IndependentAnalyses[i].EvidenceRefsUsed = redactStringSlice(mr.IndependentAnalyses[i].EvidenceRefsUsed)
		}
		for i := range mr.Rebuttals {
			mr.Rebuttals[i].ReviewerAlias = redactCLIString(mr.Rebuttals[i].ReviewerAlias)
			mr.Rebuttals[i].TargetID = redactCLIString(mr.Rebuttals[i].TargetID)
			mr.Rebuttals[i].Stance = redactCLIString(mr.Rebuttals[i].Stance)
			mr.Rebuttals[i].Rationale = redactCLIString(mr.Rebuttals[i].Rationale)
			mr.Rebuttals[i].EvidenceRefs = redactStringSlice(mr.Rebuttals[i].EvidenceRefs)
		}
		for i := range mr.ExecutedLayers {
			mr.ExecutedLayers[i].Layer = redactCLIString(mr.ExecutedLayers[i].Layer)
			mr.ExecutedLayers[i].Status = redactCLIString(mr.ExecutedLayers[i].Status)
			mr.ExecutedLayers[i].Reason = redactCLIString(mr.ExecutedLayers[i].Reason)
			mr.ExecutedLayers[i].ModelsUsed = redactStringSlice(mr.ExecutedLayers[i].ModelsUsed)
		}
		cp.ModelReasoning = mr
	}
	if resp.ReasoningTrace != nil {
		tr := types.CloneReasoningLayerRecords(resp.ReasoningTrace)
		for i := range tr {
			tr[i].Layer = redactCLIString(tr[i].Layer)
			tr[i].Status = redactCLIString(tr[i].Status)
			tr[i].Reason = redactCLIString(tr[i].Reason)
			tr[i].ModelsUsed = redactStringSlice(tr[i].ModelsUsed)
		}
		cp.ReasoningTrace = tr
	}
	if resp.DeveloperSummary != nil {
		ds := types.CloneEngineeringSummary(resp.DeveloperSummary)
		ds.Understood = redactCLIString(ds.Understood)
		ds.Discovered = redactStringSlice(ds.Discovered)
		ds.ContributingModels = redactStringSlice(ds.ContributingModels)
		ds.Uncertainties = redactStringSlice(ds.Uncertainties)
		ds.NextExecutableTasks = redactStringSlice(ds.NextExecutableTasks)
		for i := range ds.Recommendations {
			ds.Recommendations[i].ID = redactCLIString(ds.Recommendations[i].ID)
			ds.Recommendations[i].Title = redactCLIString(ds.Recommendations[i].Title)
			ds.Recommendations[i].Why = redactCLIString(ds.Recommendations[i].Why)
			ds.Recommendations[i].EvidenceRefs = redactStringSlice(ds.Recommendations[i].EvidenceRefs)
			ds.Recommendations[i].SourceKind = redactCLIString(ds.Recommendations[i].SourceKind)
		}
		cp.DeveloperSummary = ds
	}
	cp.CostLedger = redactCostLedgerForCLI(resp.CostLedger)
	if resp.EstimatedCostUSD != nil {
		c := *resp.EstimatedCostUSD
		cp.EstimatedCostUSD = &c
	}
	return &cp
}

func printProjectGraphSummary(w io.Writer, gs *types.KnowledgeGraphSummary, compact bool) {
	if gs == nil {
		return
	}
	extra := ""
	if gs.HintOnly {
		extra += " hint_only=true"
	}
	if gs.PurgedDeniedCount > 0 {
		extra += fmt.Sprintf(" purged_denied=%d", gs.PurgedDeniedCount)
	}
	writeRedactedf(w, "Graph: gen=%d files=%d nodes=%d edges=%d stale=%d complete=%t authoritative=%t%s\n",
		gs.Generation, gs.FileCount, gs.NodeCount, gs.EdgeCount, gs.StaleNodeCount,
		gs.Complete, gs.AuthoritativeEnumeration, extra)
	if !compact && !gs.SyncedAt.IsZero() {
		writeRedactedf(w, "Synced At: %s\n", gs.SyncedAt.UTC().Format(time.RFC3339))
	}
}

func printProjectCrossSessionRefs(w io.Writer, heading string, refs []types.CrossSessionRef) {
	if len(refs) == 0 {
		return
	}
	writeRedactedf(w, "\n%s (%d):\n", heading, len(refs))
	for _, ref := range refs {
		status := fallbackDash(singleLineRedacted(ref.StatusOrOutcome))
		paths := fallbackDash(singleLineRedacted(strings.Join(ref.SafePaths, ",")))
		writeRedactedf(w, "  - [%s] %s (audit=%s, status=%s, paths=%s)\n",
			fallbackDash(singleLineRedacted(ref.Kind)),
			fallbackDash(singleLineRedacted(ref.CanonicalID)),
			fallbackDash(singleLineRedacted(ref.SourceAuditID)),
			status,
			paths)
	}
}

func printProjectClaims(w io.Writer, heading string, claims []types.UnderstandingClaim, compact bool) {
	if len(claims) == 0 {
		return
	}
	writeRedactedf(w, "\n%s (%d):\n", heading, len(claims))
	for _, c := range claims {
		staleTag := ""
		if c.Stale {
			staleTag = " [stale]"
		}
		writeRedactedf(w, "  - [%s|%s] %s%s: %s\n",
			fallbackDash(singleLineRedacted(string(c.EpistemicTier))),
			fallbackDash(singleLineRedacted(c.SourceKind)),
			fallbackDash(singleLineRedacted(c.ID)),
			staleTag,
			singleLineRedacted(c.Statement))
		if !compact && len(c.EvidenceRefs) > 0 {
			writeRedactedf(w, "      evidence: %s\n", singleLineRedacted(strings.Join(c.EvidenceRefs, ", ")))
		}
	}
}

func printProjectOpportunities(w io.Writer, heading string, items []types.DiscoveryOpportunity, compact bool, isEvolution bool) {
	if len(items) == 0 {
		writeRedactedf(w, "\n%s: (none)\n", heading)
		return
	}
	writeRedactedf(w, "\n%s (%d):\n", heading, len(items))
	for _, item := range items {
		tag := string(item.Perspective)
		if isEvolution && strings.TrimSpace(string(item.EvolutionCategory)) != "" {
			tag = string(item.EvolutionCategory)
		}
		writeRedactedf(w, "  - %s [%s|%s|%s|score=%.2f] %s\n",
			fallbackDash(singleLineRedacted(item.ID)),
			fallbackDash(singleLineRedacted(string(item.ActionTier))),
			fallbackDash(singleLineRedacted(tag)),
			fallbackDash(singleLineRedacted(string(item.EpistemicTier))),
			item.PriorityScore,
			fallbackDash(singleLineRedacted(item.Title)))
		if !compact {
			if s := singleLineRedacted(item.WhatIsMissing); s != "" {
				writeRedactedf(w, "      missing: %s\n", s)
			}
			if s := singleLineRedacted(item.WhyItMatters); s != "" {
				writeRedactedf(w, "      why: %s\n", s)
			}
			if s := singleLineRedacted(item.RecommendedSolution); s != "" {
				writeRedactedf(w, "      recommendation: %s\n", s)
			}
			if len(item.EvidenceRefs) > 0 {
				writeRedactedf(w, "      evidence: %s\n", singleLineRedacted(strings.Join(item.EvidenceRefs, ", ")))
			}
		}
	}
}

func printProjectReasoningTrace(w io.Writer, trace []types.ReasoningLayerRecord) {
	if len(trace) == 0 {
		return
	}
	writeRedacted(w, "\nReasoning Trace:\n")
	for _, rec := range trace {
		layer := fallbackDash(singleLineRedacted(rec.Layer))
		status := fallbackDash(singleLineRedacted(rec.Status))
		details := make([]string, 0, 3)
		if len(rec.ModelsUsed) > 0 {
			models := make([]string, 0, len(rec.ModelsUsed))
			for _, m := range rec.ModelsUsed {
				if clean := singleLineRedacted(m); clean != "" {
					models = append(models, clean)
				}
			}
			if len(models) > 0 {
				details = append(details, "models="+strings.Join(models, ", "))
			}
		}
		if rec.DurationMs > 0 {
			details = append(details, fmt.Sprintf("duration=%dms", rec.DurationMs))
		}
		if reason := singleLineRedacted(rec.Reason); reason != "" {
			details = append(details, "reason="+reason)
		}
		if len(details) > 0 {
			writeRedactedf(w, "  - %s [%s] | %s\n", layer, status, strings.Join(details, " | "))
		} else {
			writeRedactedf(w, "  - %s [%s]\n", layer, status)
		}
	}
}

func printProjectResult(w io.Writer, resp *transport.ProjectResponse, detail string, asJSON bool) {
	if w == nil {
		return
	}
	if asJSON {
		b, err := json.MarshalIndent(redactProjectResponseForCLI(resp), "", "  ")
		if err != nil {
			return
		}
		fmt.Fprintln(w, string(b))
		return
	}
	if resp == nil {
		return
	}
	compact := strings.EqualFold(strings.TrimSpace(detail), "compact")

	writeRedactedf(w, "Project Action: %s | Workspace Hash: %s\n",
		fallbackDash(singleLineRedacted(resp.Action)),
		fallbackDash(singleLineRedacted(resp.WorkspaceHash)))

	if resp.Action == transport.ProjectActionInvalidate {
		writeRedactedf(w, "Invalidated Scope: %s | Cost Ledger Preserved: %t\n",
			fallbackDash(singleLineRedacted(resp.InvalidatedScope)),
			resp.CostLedgerPreserved)
	}

	printProjectGraphSummary(w, resp.GraphSummary, compact)
	if wp := resp.WorkflowPlan; wp != nil {
		writeRedactedf(w, "Workflow Plan: task_type=%s | depth=%s | reasoning=%s | discovery=%s | impact=%t (max_depth=%d)\n",
			fallbackDash(singleLineRedacted(string(wp.TaskType))),
			fallbackDash(singleLineRedacted(string(wp.Depth))),
			fallbackDash(singleLineRedacted(wp.ReasoningDepth)),
			fallbackDash(singleLineRedacted(wp.DiscoveryMode)),
			wp.EnableImpactAnalysis,
			wp.ImpactMaxDepth)
	}

	switch resp.Action {
	case transport.ProjectActionQuery:
		if qr := resp.QueryResult; qr != nil {
			writeRedactedf(w, "Query: kind=%s | epistemic=%s | closure_verified=%t | inventory_drifted=%t\n",
				fallbackDash(singleLineRedacted(string(qr.Kind))),
				fallbackDash(singleLineRedacted(string(qr.EpistemicTier))),
				qr.ClosureVerified,
				qr.InventoryDrifted)
			if strings.TrimSpace(qr.Target) != "" {
				writeRedactedf(w, "Target: %s\n", singleLineRedacted(qr.Target))
			}
			if len(qr.TargetPaths) > 0 {
				writeRedactedf(w, "Target Paths: %s\n", singleLineRedacted(strings.Join(qr.TargetPaths, ", ")))
			}
			if len(qr.Nodes) == 0 {
				writeRedacted(w, "\nNodes: (none)\n")
			} else {
				writeRedactedf(w, "\nNodes (%d):\n", len(qr.Nodes))
				for _, n := range qr.Nodes {
					loc := singleLineRedacted(n.Path)
					if loc != "" && n.Line > 0 {
						loc = fmt.Sprintf("%s:%d", loc, n.Line)
					}
					if loc == "" {
						loc = singleLineRedacted(n.Module)
					}
					staleTag := ""
					if n.Stale {
						staleTag = " [stale]"
					}
					if loc != "" {
						writeRedactedf(w, "  - [%s] %s (%s)%s\n",
							fallbackDash(singleLineRedacted(string(n.Kind))),
							fallbackDash(singleLineRedacted(n.Name)),
							loc,
							staleTag)
					} else {
						writeRedactedf(w, "  - [%s] %s%s\n",
							fallbackDash(singleLineRedacted(string(n.Kind))),
							fallbackDash(singleLineRedacted(n.Name)),
							staleTag)
					}
				}
			}
			if len(qr.Edges) > 0 {
				writeRedactedf(w, "\nEdges (%d):\n", len(qr.Edges))
				for _, e := range qr.Edges {
					tomb := ""
					if e.Tombstoned {
						tomb = " [tombstoned]"
					}
					writeRedactedf(w, "  - %s --%s--> %s%s\n",
						fallbackDash(singleLineRedacted(e.FromID)),
						fallbackDash(singleLineRedacted(string(e.Kind))),
						fallbackDash(singleLineRedacted(e.ToID)),
						tomb)
				}
			}
			printProjectCrossSessionRefs(w, "Cross-Session Refs", qr.CrossSessionRefs)
			if len(qr.StalePaths) > 0 {
				writeRedactedf(w, "\nStale Paths: %s\n", singleLineRedacted(strings.Join(qr.StalePaths, ", ")))
			}
		}

	case transport.ProjectActionUnderstand:
		if u := resp.Understanding; u != nil {
			writeRedactedf(w, "Understanding: closure_verified=%t | inventory_drifted=%t\n",
				u.ClosureVerified, u.InventoryDrifted)
			if s := singleLineRedacted(u.PurposeSummary); s != "" {
				writeRedactedf(w, "Purpose: %s\n", s)
			}
			if len(u.Modules) == 0 {
				writeRedacted(w, "\nModules: (none)\n")
			} else {
				writeRedactedf(w, "\nModules (%d):\n", len(u.Modules))
				for _, m := range u.Modules {
					writeRedactedf(w, "  - %s [%s] files=%d tests=%d exported=%d\n",
						fallbackDash(singleLineRedacted(m.Module)),
						fallbackDash(singleLineRedacted(m.Language)),
						m.FileCount, m.TestFileCount, m.ExportedSymbols)
				}
			}
			if len(u.Entrypoints) > 0 {
				writeRedactedf(w, "\nEntrypoints: %s\n", singleLineRedacted(strings.Join(u.Entrypoints, ", ")))
			}
			writeRedactedf(w, "\nTesting Profile: test_files=%d test_functions=%d tested_modules=%d untested_modules=%d epistemic=%s\n",
				u.TestingProfile.TotalTestFiles,
				u.TestingProfile.TotalTestFunctions,
				len(u.TestingProfile.TestedModules),
				len(u.TestingProfile.UntestedModules),
				fallbackDash(singleLineRedacted(string(u.TestingProfile.EpistemicTier))))
			printProjectClaims(w, "Confirmed Facts", u.ConfirmedFacts, compact)
			printProjectClaims(w, "Documented Requirements", u.DocumentedRequirements, compact)
			printProjectClaims(w, "Inferred Requirements", u.InferredRequirements, compact)
			printProjectClaims(w, "Unverified Assumptions", u.UnverifiedAssumptions, compact)
			printProjectClaims(w, "Known Gaps", u.KnownGaps, compact)
			printProjectCrossSessionRefs(w, "Historical Decisions", u.HistoricalDecisions)
			if len(u.StalePaths) > 0 {
				writeRedactedf(w, "\nStale Paths: %s\n", singleLineRedacted(strings.Join(u.StalePaths, ", ")))
			}
		}

	case transport.ProjectActionDiscover:
		if ds := resp.DiscoverySummary; ds != nil {
			writeRedactedf(w, "Ranking Summary: mandatory=%d | optional=%d | speculative=%d | pruned_low_value=%d\n",
				ds.MandatoryCorrections, ds.OptionalImprovements, ds.SpeculativeIdeas, ds.PrunedLowValueCount)
		}
		printProjectOpportunities(w, "Opportunities", resp.Opportunities, compact, false)
		printProjectOpportunities(w, "Evolution Risks", resp.EvolutionRisks, compact, true)

	case transport.ProjectActionImpact:
		if imp := resp.Impact; imp != nil {
			writeRedactedf(w, "Impact: closure_verified=%t | inventory_drifted=%t\n",
				imp.ClosureVerified, imp.InventoryDrifted)
			if len(imp.TargetPaths) > 0 {
				writeRedactedf(w, "Target Paths: %s\n", singleLineRedacted(strings.Join(imp.TargetPaths, ", ")))
			}
			if s := singleLineRedacted(imp.ProposedChange); s != "" {
				writeRedactedf(w, "Proposed Change: %s\n", s)
			}
			dims := []types.ImpactDimensionDetail{
				imp.RelatedModules,
				imp.PublicInterfaces,
				imp.ExistingBehavior,
				imp.DataStructures,
				imp.Dependencies,
				imp.AffectedTests,
				imp.Performance,
				imp.UserExperience,
				imp.BackwardCompatibility,
			}
			writeRedacted(w, "\nImpact Dimensions (9):\n")
			for _, d := range dims {
				staleTag := ""
				if d.Stale {
					staleTag = " [stale]"
				}
				writeRedactedf(w, "  - %-22s [severity=%-6s|%s]%s %s\n",
					fallbackDash(singleLineRedacted(d.Dimension)),
					fallbackDash(singleLineRedacted(d.Severity)),
					fallbackDash(singleLineRedacted(string(d.EpistemicTier))),
					staleTag,
					fallbackDash(singleLineRedacted(d.Summary)))
				if !compact && len(d.AffectedItems) > 0 {
					writeRedactedf(w, "      affected: %s\n", singleLineRedacted(strings.Join(d.AffectedItems, ", ")))
				}
			}
			if len(imp.RequirementConflicts) > 0 {
				writeRedactedf(w, "\nRequirement Conflicts (%d):\n", len(imp.RequirementConflicts))
				for _, c := range imp.RequirementConflicts {
					writeRedactedf(w, "  - %s [%s|%s]: %s\n",
						fallbackDash(singleLineRedacted(c.ID)),
						fallbackDash(singleLineRedacted(string(c.EpistemicTier))),
						fallbackDash(singleLineRedacted(c.SourceKind)),
						singleLineRedacted(c.Summary))
				}
			}
			if len(imp.SimplificationOpportunities) > 0 {
				writeRedactedf(w, "\nSimplification Opportunities (%d):\n", len(imp.SimplificationOpportunities))
				for _, s := range imp.SimplificationOpportunities {
					writeRedactedf(w, "  - %s [%s]: %s\n",
						fallbackDash(singleLineRedacted(s.ID)),
						fallbackDash(singleLineRedacted(string(s.EpistemicTier))),
						singleLineRedacted(s.Summary))
				}
			}
			printProjectCrossSessionRefs(w, "Cross-Session Refs", imp.CrossSessionRefs)
			if len(imp.StalePaths) > 0 {
				writeRedactedf(w, "\nStale Paths: %s\n", singleLineRedacted(strings.Join(imp.StalePaths, ", ")))
			}
		}

	case transport.ProjectActionImprove:
		if rep := resp.Improvement; rep != nil {
			writeRedactedf(w, "Improvement Scan: read_only=%t | advisory_only=%t | candidates=%d | suggested_tasks=%d | suppressed=%d\n",
				rep.ReadOnly, rep.AdvisoryOnly, len(rep.Items), len(rep.SuggestedTasks), len(rep.SuppressedRecommendations))
			if len(rep.Items) == 0 {
				writeRedacted(w, "\nImprovement Candidates: (none)\n")
			} else {
				writeRedactedf(w, "\nImprovement Candidates (%d):\n", len(rep.Items))
				for _, it := range rep.Items {
					writeRedactedf(w, "  - %s [%s|%s|%s|score=%.1f] %s\n",
						fallbackDash(singleLineRedacted(it.ID)),
						fallbackDash(singleLineRedacted(it.Category)),
						fallbackDash(singleLineRedacted(string(it.ActionTier))),
						fallbackDash(singleLineRedacted(string(it.EpistemicTier))),
						it.PriorityScore,
						fallbackDash(singleLineRedacted(it.Title)))
					if !compact && strings.TrimSpace(it.RecommendedAction) != "" {
						writeRedactedf(w, "      action: %s\n", singleLineRedacted(it.RecommendedAction))
					}
				}
			}
			if len(rep.SuggestedTasks) > 0 {
				writeRedactedf(w, "\nSuggested Tasks (%d):\n", len(rep.SuggestedTasks))
				for _, t := range rep.SuggestedTasks {
					writeRedactedf(w, "  - [%s|score=%.1f] %s\n",
						fallbackDash(singleLineRedacted(string(t.ActionTier))),
						t.PriorityScore,
						fallbackDash(singleLineRedacted(t.Title)))
				}
			}
		}
	}

	if kq := resp.KnowledgeQuality; kq != nil {
		writeRedactedf(w, "\nKnowledge Quality: semantic_edges=%d (density=%.2f) | decisions=%d (stale=%d, superseded=%d) | repeated_defect_clusters=%d | rolled_back_tasks=%d | rollback_conflicts=%d\n",
			kq.SemanticEdgeCount, kq.SemanticEdgeDensity, kq.TotalDecisions, kq.StaleDecisionCount, kq.SupersededDecisionCount,
			kq.RepeatedDefectClusterCount, kq.RolledBackTaskCount, kq.RollbackConflictCount)
	}
	if len(resp.SuppressedRecommendations) > 0 {
		writeRedactedf(w, "\nSuppressed Unchanged Rejections (%d):\n", len(resp.SuppressedRecommendations))
		for _, s := range resp.SuppressedRecommendations {
			writeRedactedf(w, "  - %s (suppressed by %s: %s)\n",
				fallbackDash(singleLineRedacted(s.Title)),
				fallbackDash(singleLineRedacted(s.SuppressedByDecisionID)),
				fallbackDash(singleLineRedacted(s.Reason)))
		}
	}

	if mr := resp.ModelReasoning; mr != nil {
		writeRedactedf(w, "\nModel Reasoning: mode=%s | trigger=%s | depth=%s | static=%d | model_inferred=%d | calls=%d\n",
			fallbackDash(singleLineRedacted(mr.Mode)),
			fallbackDash(singleLineRedacted(mr.TriggerMode)),
			fallbackDash(singleLineRedacted(mr.ReasoningDepth)),
			mr.StaticConfirmedCount,
			mr.ModelInferredCount,
			mr.CallsUsed)
		if mr.Degraded {
			writeRedactedf(w, "  Degraded: %s\n", singleLineRedacted(mr.DegradedReason))
		}
		if len(mr.IndependentAnalyses) > 0 {
			models := make([]string, 0, len(mr.IndependentAnalyses))
			for _, a := range mr.IndependentAnalyses {
				models = append(models, fmt.Sprintf("%s(%s:+%d)", singleLineRedacted(a.ModelAlias), singleLineRedacted(a.ModelFamily), a.AddedItemCount))
			}
			writeRedactedf(w, "  Models: %s\n", strings.Join(models, ", "))
		}
		if len(mr.Rebuttals) > 0 {
			writeRedactedf(w, "  Evidence Rebuttals (%d):\n", len(mr.Rebuttals))
			for _, r := range mr.Rebuttals {
				writeRedactedf(w, "    - [%s] %s on %s: %s\n",
					singleLineRedacted(r.Stance),
					singleLineRedacted(r.ReviewerAlias),
					singleLineRedacted(r.TargetID),
					singleLineRedacted(r.Rationale))
			}
		}
	}
	trace := resp.ReasoningTrace
	if len(trace) == 0 && resp.ModelReasoning != nil {
		trace = resp.ModelReasoning.ExecutedLayers
	}
	if len(trace) > 0 {
		printProjectReasoningTrace(w, trace)
	}
	if ds := resp.DeveloperSummary; ds != nil {
		writeRedactedf(w, "\nDeveloper Summary:\n")
		writeRedactedf(w, "  Understood: %s\n", fallbackDash(singleLineRedacted(ds.Understood)))
		writeRedactedf(w, "  Models: %s | Verified: %d | Inferred: %d\n",
			fallbackDash(singleLineRedacted(strings.Join(ds.ContributingModels, ", "))),
			ds.VerifiedCount, ds.InferredCount)
		if len(ds.Recommendations) > 0 {
			writeRedactedf(w, "  Top Recommendations (%d):\n", len(ds.Recommendations))
			for _, rec := range ds.Recommendations {
				writeRedactedf(w, "    - [%s] %s — %s\n",
					fallbackDash(singleLineRedacted(string(rec.ActionTier))),
					singleLineRedacted(rec.Title),
					singleLineRedacted(rec.Why))
			}
		}
		if len(ds.Uncertainties) > 0 {
			writeRedactedf(w, "  Uncertainties: %s\n", singleLineRedacted(strings.Join(ds.Uncertainties, "; ")))
		}
		if len(ds.NextExecutableTasks) > 0 {
			writeRedactedf(w, "  Next Tasks: %s\n", singleLineRedacted(strings.Join(ds.NextExecutableTasks, " | ")))
		}
	}

	if resp.EstimatedCostUSD != nil {
		writeRedactedf(w, "\nEstimated cost: $%.4f\n", *resp.EstimatedCostUSD)
	}
	if resp.CostLedger != nil && resp.CostLedger.BoundViolated {
		writeRedactedf(w, "Cost budget violated: %s\n", singleLineRedacted(resp.CostLedger.BoundViolationReason))
	}
	for _, warn := range resp.Warnings {
		writeRedactedf(w, "Warning: %s\n", warn)
	}
	if strings.TrimSpace(resp.NextAction) != "" {
		writeRedactedf(w, "Next: %s\n", resp.NextAction)
	}
}
