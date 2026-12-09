package orchestrator

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"crossverify/internal/collab"
	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/intel"
	"crossverify/internal/pathutil"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

const (
	defaultGraphContextMaxChars = 4000
	redactedDenyPolicyNotice    = "[redacted due to updated deny policy]"
	redactedLocationDenyPolicy  = "[redacted-by-deny-policy]"
)

type intelCoordinator struct {
	cfg         *config.Config
	store       *session.Store
	collab      *session.CollabStore
	knowledge   *session.KnowledgeStore
	engines     *engine.Registry
	sessionsDir string

	hookMu                        sync.RWMutex
	onAfterInitialBackfillCollect func()
	onAfterOpportunityIndexRead   func()

	cacheMu        sync.Mutex
	reasoningCache map[string]cachedReasoningEntry

	oppIndexLocks      session.KeyedMutex
	oppIndexStoreMu    sync.Mutex
	oppIndexLockStores map[string]*session.Store
}

func (ic *intelCoordinator) setOnAfterOpportunityIndexRead(fn func()) {
	if ic == nil {
		return
	}
	ic.hookMu.Lock()
	ic.onAfterOpportunityIndexRead = fn
	ic.hookMu.Unlock()
}

func (ic *intelCoordinator) runOnAfterOpportunityIndexRead() {
	if ic == nil {
		return
	}
	ic.hookMu.RLock()
	fn := ic.onAfterOpportunityIndexRead
	ic.hookMu.RUnlock()
	if fn != nil {
		fn()
	}
}

func (ic *intelCoordinator) opportunityIndexLockStore(dir string) *session.Store {
	if ic == nil {
		return session.NewStoreLazy(dir)
	}
	ic.oppIndexStoreMu.Lock()
	defer ic.oppIndexStoreMu.Unlock()
	if ic.oppIndexLockStores == nil {
		ic.oppIndexLockStores = map[string]*session.Store{}
	}
	if s, ok := ic.oppIndexLockStores[dir]; ok && s != nil {
		return s
	}
	s := session.NewStoreLazy(dir)
	ic.oppIndexLockStores[dir] = s
	return s
}

func (ic *intelCoordinator) setOnAfterInitialBackfillCollect(fn func()) {
	if ic == nil {
		return
	}
	ic.hookMu.Lock()
	ic.onAfterInitialBackfillCollect = fn
	ic.hookMu.Unlock()
}

func (ic *intelCoordinator) runOnAfterInitialBackfillCollect() {
	if ic == nil {
		return
	}
	ic.hookMu.RLock()
	fn := ic.onAfterInitialBackfillCollect
	ic.hookMu.RUnlock()
	if fn != nil {
		fn()
	}
}

func newIntelCoordinator(
	cfg *config.Config,
	store *session.Store,
	collabStore *session.CollabStore,
	knowledgeStore *session.KnowledgeStore,
	engines *engine.Registry,
	sessionsDir string,
) *intelCoordinator {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	if strings.TrimSpace(sessionsDir) == "" {
		if store != nil {
			sessionsDir = filepath.Dir(store.SessionPath("probe"))
		} else {
			sessionsDir = session.DefaultSessionsDir()
		}
	}
	if knowledgeStore == nil {
		knowledgeStore = session.NewKnowledgeStore(sessionsDir)
	}
	return &intelCoordinator{
		cfg:         cfg,
		store:       store,
		collab:      collabStore,
		knowledge:   knowledgeStore,
		engines:     engines,
		sessionsDir: sessionsDir,
	}
}

func (ic *intelCoordinator) effectiveSessionsDir() string {
	if ic != nil && strings.TrimSpace(ic.sessionsDir) != "" {
		return ic.sessionsDir
	}
	if ic != nil && ic.store != nil {
		return filepath.Dir(ic.store.SessionPath("probe"))
	}
	return session.DefaultSessionsDir()
}

// Project executes one of the 6 read-only engineering intelligence actions (sync, invalidate,
// query, understand, discover, impact) strictly enforcing overlap guards, strict workspace policy
// resolution, zero-trusted-command sandboxing, artifact-free cross-session reads, tool-free model
// calls, and durable workspace cost accounting (F-003..F-011, F-014, F-015, INV-1).
func (ic *intelCoordinator) Project(
	ctx context.Context,
	req transport.ProjectRequest,
	onProgress engine.ProgressCallback,
) (*transport.ProjectResponse, error) {
	return ic.ProjectWithHost(ctx, req, "", onProgress)
}

// ProjectWithHost executes one of the 6 read-only engineering intelligence actions while
// preserving caller host-client identity for cross-family model reasoning selection.
func (ic *intelCoordinator) ProjectWithHost(
	ctx context.Context,
	req transport.ProjectRequest,
	hostClientName string,
	onProgress engine.ProgressCallback,
) (*transport.ProjectResponse, error) {
	// Capture explicit caller overrides BEFORE normalization applies static defaults so
	// task-complexity workflow adaptation only fills unset fields.
	explicitMaxOpp := req.MaxOpportunities > 0
	explicitMaxDepth := req.MaxDepth > 0
	explicitPersp := len(req.Perspectives) > 0
	explicitReasoningDepth := req.ReasoningDepth != ""

	// 1. Validate & normalize request BEFORE touching disk or network.
	normReq, err := transport.NormalizeAndValidateProjectRequest(req)
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if ic == nil || ic.knowledge == nil {
		return nil, errors.New("knowledge store is not initialized")
	}

	// 2. Enforce bidirectional workspace/store overlap guard BEFORE any store dir/lock/read/write (F-010).
	sessionsDir := ic.effectiveSessionsDir()
	if err := config.ValidateNoWorkspaceStoreOverlap(normReq.WorkspacePath, sessionsDir); err != nil {
		return nil, err
	}

	// 3. Resolve strict fail-closed canonical workspace policy (F-009, F-014).
	pol, err := config.ResolveWorkspacePolicyStrict(ic.cfg, normReq.WorkspacePath)
	if err != nil {
		return nil, err
	}

	// 4. Construct strictly read-only sandbox with ZERO trusted verify commands.
	sb, err := sandbox.New(filepath.FromSlash(pol.CanonicalWorkspace), nil, pol.DenyGlobs)
	if err != nil {
		return nil, err
	}

	// 4b. Single-point invalid/empty focus boundary guard BEFORE adaptive planning, graph
	// sync/enrichment, or model dispatch so explicit empty or all-filtered focus_paths NEVER
	// silently broaden to full-workspace scanning or trigger model calls (Phase 9).
	var boundaryWarnings []string
	if normReq.FocusSpecified {
		switch normReq.Action {
		case transport.ProjectActionUnderstand, transport.ProjectActionDiscover, transport.ProjectActionImpact, transport.ProjectActionImprove:
			safeFocus, hadSensitiveFocus := resolveProjectFocusPathsAtBoundary(sb, normReq.FocusPaths)
			if normReq.ExplicitEmptyFocus || len(safeFocus) == 0 {
				resp := buildInvalidFocusProjectResponse(pol, normReq, hadSensitiveFocus)
				applyReasoningExecutionStatus(resp, normReq, true)
				if normReq.Detail == "compact" {
					resp = CompactProjectResponse(resp)
				}
				return resp, nil
			}
			if hadSensitiveFocus {
				boundaryWarnings = appendUniqueWarnings(boundaryWarnings, "some focus_paths were excluded by sensitive file denylist")
			}
			normReq.FocusPaths = safeFocus
		}
	}

	// 5. Derive adaptive workflow plan when task_type or objective is provided on analysis actions.
	var adaptivePlan *types.EffectiveWorkflowPlan
	switch normReq.Action {
	case transport.ProjectActionUnderstand, transport.ProjectActionDiscover, transport.ProjectActionImpact:
		if normReq.TaskType != "" || normReq.Objective != "" {
			focusPaths := normReq.FocusPaths
			if !normReq.FocusSpecified && len(focusPaths) == 0 {
				focusPaths = normReq.TargetPaths
			}
			opAutonomy := ""
			if ic.cfg != nil {
				opAutonomy = ic.cfg.Autonomy.Mode
			}
			plan, perr := intel.PlanWorkflow(intel.WorkflowPlanInput{
				AuditType:            types.AuditCodeDelivery,
				Objective:            normReq.Objective,
				FocusPaths:           focusPaths,
				TaskType:             normReq.TaskType,
				WorkflowDepth:        "",
				OperatorAutonomyMode: opAutonomy,
			})
			if perr != nil {
				return nil, perr
			}
			if normReq.TaskType == "" {
				normReq.TaskType = plan.TaskType
			}
			var explicitDepth types.WorkflowDepth
			if explicitReasoningDepth {
				explicitDepth = normReq.ReasoningDepth
			}
			normReq.ReasoningDepth = intel.AdaptiveProjectReasoningDepth(plan, explicitDepth)
			if normReq.Action == transport.ProjectActionDiscover {
				if !explicitPersp && len(plan.DiscoveryPerspectives) > 0 {
					normReq.Perspectives = append([]string(nil), plan.DiscoveryPerspectives...)
				}
				if !explicitMaxOpp && plan.DiscoveryMaxItems > 0 {
					normReq.MaxOpportunities = plan.DiscoveryMaxItems
				}
			}
			if normReq.Action == transport.ProjectActionImpact && !explicitMaxDepth && plan.ImpactMaxDepth > 0 {
				normReq.MaxDepth = plan.ImpactMaxDepth
			}
			planCopy := types.CloneEffectiveWorkflowPlan(plan)
			adaptivePlan = &planCopy
		}
	}

	var (
		resp *transport.ProjectResponse
		rerr error
	)
	switch normReq.Action {
	case transport.ProjectActionSync:
		resp, rerr = ic.projectSync(ctx, sb, pol, normReq)
	case transport.ProjectActionInvalidate:
		resp, rerr = ic.projectInvalidate(pol, normReq)
	case transport.ProjectActionQuery:
		resp, rerr = ic.projectQuery(sb, pol, normReq)
	case transport.ProjectActionUnderstand:
		resp, rerr = ic.projectUnderstand(ctx, sb, pol, normReq, hostClientName, explicitReasoningDepth, adaptivePlan, onProgress)
	case transport.ProjectActionDiscover:
		resp, rerr = ic.projectDiscover(ctx, sb, pol, normReq, hostClientName, explicitReasoningDepth, adaptivePlan, onProgress)
	case transport.ProjectActionImpact:
		resp, rerr = ic.projectImpact(ctx, sb, pol, normReq, hostClientName, explicitReasoningDepth, adaptivePlan, onProgress)
	case transport.ProjectActionImprove:
		resp, rerr = ic.projectImprove(ctx, sb, pol, normReq, hostClientName, onProgress)
	case transport.ProjectActionReview:
		resp, rerr = ic.projectReview(ctx, sb, pol, normReq)
	case transport.ProjectActionWorkflowStatus:
		resp, rerr = ic.projectWorkflowStatus(ctx, sb, pol, normReq, hostClientName)
	default:
		return nil, fmt.Errorf("unsupported project action %q", normReq.Action)
	}
	if rerr != nil {
		return nil, rerr
	}
	if adaptivePlan != nil && resp != nil {
		planCopy := types.CloneEffectiveWorkflowPlan(*adaptivePlan)
		resp.WorkflowPlan = &planCopy
	}
	if resp != nil {
		if len(boundaryWarnings) > 0 {
			resp.Warnings = appendUniqueWarnings(resp.Warnings, boundaryWarnings...)
		}
		switch normReq.Action {
		case transport.ProjectActionUnderstand, transport.ProjectActionDiscover, transport.ProjectActionImpact, transport.ProjectActionImprove:
			resp.DeveloperSummary = buildProjectDeveloperSummary(resp)
			if normReq.Action == transport.ProjectActionUnderstand && resp.Understanding != nil && resp.DeveloperSummary != nil {
				applyUnderstandingTallyToDeveloperSummary(resp.DeveloperSummary, tallyUnderstandingClaims(*resp.Understanding))
			}
		}
		applyReasoningExecutionStatus(resp, normReq, false)
	}
	if normReq.Detail == "compact" {
		resp = CompactProjectResponse(resp)
	}
	return resp, nil
}

// ImproveModeResolution summarizes how Deep Improvement Mode was resolved for action="improve"
// using conflict-first precedence shared by both orchestrator and CLI progress reporting.
type ImproveModeResolution struct {
	Enabled      bool
	TriggerMode  string // "explicit_model" | "adaptive" | "operator_default" | "static_only"
	SkipReason   string // non-empty when !Enabled
	ExplicitDeep bool   // true when enabled via deep_mode=true or operator defaults.deep_improve_default=true
}

// ResolveImproveMode resolves Deep Improvement execution mode for action="improve" with exact
// conflict-first precedence:
//  1. Conflicting flags (deep_mode=true + disable_model=true, or use_model=true + disable_model=true) return an error.
//  2. Explicit caller disable (disable_model=true, use_model=false, or adaptive_reasoning=false) forces Static Only, overriding defaults.deep_improve_default=true.
//  3. Explicit deep_mode=false (req.IsDeepModeExplicitFalse()) forces Static Only, overriding defaults.deep_improve_default=true.
//  4. Explicit deep_mode=true enables Deep Improvement.
//  5. Preserved affirmative aliases when deep_mode is omitted (!req.DeepModeSet): use_model=true or adaptive_reasoning=true.
//  6. Operator opt-in cfg.Defaults.DeepImproveDefault=true enables Deep Improvement.
//  7. Default: $0 Static Only (static_continuous_improvement_scan).
func ResolveImproveMode(req transport.ProjectRequest, cfg *config.Config) (ImproveModeResolution, error) {
	if req.UseModel && req.DisableModel {
		return ImproveModeResolution{}, errors.New("use_model=true and disable_model=true cannot both be set")
	}
	if req.DeepMode && req.DisableModel {
		return ImproveModeResolution{}, errors.New("deep_mode=true and disable_model=true cannot both be set")
	}
	if req.DisableModel || req.IsUseModelExplicitFalse() || (req.AdaptiveReasoning != nil && !*req.AdaptiveReasoning) {
		return ImproveModeResolution{
			Enabled:     false,
			TriggerMode: "static_only",
			SkipReason:  "disabled_by_caller",
		}, nil
	}
	if req.IsDeepModeExplicitFalse() {
		return ImproveModeResolution{
			Enabled:     false,
			TriggerMode: "static_only",
			SkipReason:  "deep_mode_disabled",
		}, nil
	}
	if req.DeepMode {
		return ImproveModeResolution{
			Enabled:      true,
			TriggerMode:  "explicit_model",
			ExplicitDeep: true,
		}, nil
	}
	if !req.DeepModeSet {
		if req.UseModel {
			return ImproveModeResolution{
				Enabled:     true,
				TriggerMode: "explicit_model",
			}, nil
		}
		if req.AdaptiveReasoning != nil && *req.AdaptiveReasoning {
			return ImproveModeResolution{
				Enabled:     true,
				TriggerMode: "adaptive",
			}, nil
		}
	}
	if cfg != nil && cfg.Defaults.DeepImproveDefault {
		return ImproveModeResolution{
			Enabled:      true,
			TriggerMode:  "operator_default",
			ExplicitDeep: true,
		}, nil
	}
	return ImproveModeResolution{
		Enabled:     false,
		TriggerMode: "static_only",
		SkipReason:  "static_continuous_improvement_scan",
	}, nil
}

func resolveProjectFocusPathsAtBoundary(sb *sandbox.Sandbox, rawPaths []string) (safePaths []string, hadSensitive bool) {
	if len(rawPaths) == 0 {
		return nil, false
	}
	seen := make(map[string]struct{}, len(rawPaths))
	for _, raw := range rawPaths {
		cand := intel.ParseCitationPath(raw)
		if cand == "" {
			continue
		}
		var norm string
		if sb != nil {
			_, relSlash, _, err := pathutil.ResolveWorkspacePath(cand, sb.Root(), true)
			if err != nil {
				continue
			}
			norm = strings.TrimPrefix(path.Clean(strings.ReplaceAll(strings.TrimSpace(relSlash), "\\", "/")), "./")
			if norm == "" || norm == "." || norm == ".." || strings.HasPrefix(norm, "../") {
				continue
			}
			if sb.IsSensitivePath(norm) {
				hadSensitive = true
				continue
			}
		} else {
			norm = strings.TrimPrefix(path.Clean(strings.ReplaceAll(strings.TrimSpace(cand), "\\", "/")), "./")
			if norm == "" || norm == "." || norm == ".." || strings.HasPrefix(norm, "../") {
				continue
			}
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		safePaths = append(safePaths, norm)
	}
	sort.Strings(safePaths)
	return safePaths, hadSensitive
}

func buildInvalidFocusProjectResponse(
	pol *config.ResolvedWorkspacePolicy,
	req transport.ProjectRequest,
	hadSensitive bool,
) *transport.ProjectResponse {
	now := time.Now().UTC()
	warn := "focus_paths was explicitly empty or filtered out by workspace/deny policy; skipped workspace broadening and model calls"
	if req.ExplicitEmptyFocus {
		warn = "explicit empty focus_paths provided; skipped workspace broadening and model calls"
	} else if hadSensitive {
		warn = "all specified focus_paths were filtered out by sensitive/deny policy; skipped workspace broadening and model calls"
	}
	trace := []types.ReasoningLayerRecord{
		{Layer: "static_graph", Status: "skipped", Reason: "focus_invalid_or_empty"},
		{Layer: "model_reasoning", Status: "skipped", Reason: "focus_invalid_or_empty"},
	}
	resp := &transport.ProjectResponse{
		Action:         req.Action,
		WorkspaceHash:  pol.WorkspaceHash,
		ReasoningTrace: trace,
		Warnings:       []string{warn},
		NextAction:     "Provide valid in-workspace, non-denied paths in focus_paths (or omit focus_paths for full-workspace analysis).",
	}
	switch req.Action {
	case transport.ProjectActionUnderstand:
		resp.Understanding = &types.ProjectUnderstanding{
			WorkspaceHash:  pol.WorkspaceHash,
			PurposeSummary: "Focus scope was explicitly empty or filtered out; no workspace files were scanned.",
			BusinessWorkflows: &types.BusinessWorkflowMap{
				CoverageIncomplete: true,
				ScannedFileCount:   0,
				ScanCoverage: &types.WorkflowScanCoverage{
					FocusInvalidOrEmpty: true,
				},
				Warnings: []string{warn},
			},
			Warnings:    []string{warn},
			GeneratedAt: now,
		}
	case transport.ProjectActionDiscover:
		resp.DiscoverySummary = &types.DiscoveryRankingSummary{}
	case transport.ProjectActionImpact:
		resp.Impact = &types.SystemImpactReport{
			WorkspaceHash:  pol.WorkspaceHash,
			ProposedChange: req.ProposedChange,
			Warnings:       []string{warn},
			GeneratedAt:    now,
		}
	case transport.ProjectActionImprove:
		resp.Improvement = &types.ImprovementReport{
			WorkspaceHash:    pol.WorkspaceHash,
			ReadOnly:         true,
			AdvisoryOnly:     true,
			RankingSummary:   &types.DiscoveryRankingSummary{},
			DeepModeExecuted: false,
			Warnings:         []string{warn},
			GeneratedAt:      now,
		}
	}
	resp.DeveloperSummary = buildProjectDeveloperSummary(resp)
	return resp
}

func (ic *intelCoordinator) syncGraphInMemory(
	ctx context.Context,
	sb *sandbox.Sandbox,
	pol *config.ResolvedWorkspacePolicy,
	existingGraph *types.ProjectKnowledgeGraph,
	verifyContent bool,
	forceFull bool,
	maxFiles int,
	runTestHook bool,
) (*types.ProjectKnowledgeGraph, error) {
	backfill := ic.collectBackfillCollabArtifactFree(sb, pol.CanonicalWorkspace)
	gitSnap := collectGitCodeChangeSnapshot(ctx, sb)
	if runTestHook {
		ic.runOnAfterInitialBackfillCollect()
	}

	synced, err := intel.SyncGraph(ctx, sb, existingGraph, intel.SyncOptions{
		WorkspaceHash: pol.WorkspaceHash,
		WorkspacePath: pol.CanonicalWorkspace,
		VerifyContent: verifyContent,
		ForceFull:     forceFull,
		MaxFiles:      maxFiles,
	})
	if err != nil {
		return nil, err
	}
	applyBackfillCollabToGraph(sb, synced, backfill)
	applyGitCodeChangeSnapshotToGraph(sb, synced, gitSnap)
	intel.ReconcileHistoricalNodesAgainstLiveGraph(synced, sb)
	intel.PurgeDeniedPaths(synced, sb)
	return synced, nil
}

func (ic *intelCoordinator) syncAndCommit(
	ctx context.Context,
	sb *sandbox.Sandbox,
	pol *config.ResolvedWorkspacePolicy,
	verifyContent bool,
	forceFull bool,
	maxFiles int,
) (*persistence.KnowledgeGraphRecord, error) {
	const maxAttempts = 3
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		// Always bind expectedGen BEFORE scanning collab/session state so any concurrent
		// decision publication (generation N -> N+1) triggers CAS mismatch + fresh re-collect
		// instead of being overwritten by a stale backfill snapshot.
		var (
			expectedGen   int64
			existingGraph *types.ProjectKnowledgeGraph
		)
		rec, err := ic.knowledge.Load(pol.WorkspaceHash)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("load existing knowledge graph: %w", err)
			}
		} else if rec != nil {
			expectedGen = rec.Generation
			existingGraph = rec.Graph
		}
		wasFirstPublish := rec == nil || rec.Graph == nil

		synced, err := ic.syncGraphInMemory(ctx, sb, pol, existingGraph, verifyContent, forceFull, maxFiles, true)
		if err != nil {
			return nil, err
		}

		committed, err := ic.knowledge.CommitGraphCAS(pol.WorkspaceHash, pol.CanonicalWorkspace, expectedGen, synced)
		if err == nil {
			if wasFirstPublish {
				committed = ic.reconcileDecisionsAfterFirstGraphPublish(pol, sb, committed)
			}
			return committed, nil
		}
		if errors.Is(err, session.ErrKnowledgeGenerationMismatch) && attempt+1 < maxAttempts {
			continue
		}
		return nil, err
	}
	return nil, session.ErrKnowledgeGenerationMismatch
}

func (ic *intelCoordinator) projectSync(
	ctx context.Context,
	sb *sandbox.Sandbox,
	pol *config.ResolvedWorkspacePolicy,
	req transport.ProjectRequest,
) (*transport.ProjectResponse, error) {
	verifyContent := req.VerifyContent == nil || *req.VerifyContent
	committed, err := ic.syncAndCommit(ctx, sb, pol, verifyContent, req.ForceFull, req.MaxFiles)
	if err != nil {
		return nil, err
	}
	summary := intel.SummarizeGraph(committed.Graph)
	var warnings []string
	if committed.Graph != nil {
		warnings = appendUniqueWarnings(nil, committed.Graph.Warnings...)
	}
	nextAction := "knowledge graph synced; run query, understand, discover, or impact"
	if !summary.Complete {
		nextAction = "graph is marked incomplete; re-run sync with verify_content=true when workspace is quiescent"
	}
	return &transport.ProjectResponse{
		Action:        req.Action,
		WorkspaceHash: pol.WorkspaceHash,
		GraphSummary:  &summary,
		Warnings:      warnings,
		NextAction:    nextAction,
	}, nil
}

func (ic *intelCoordinator) projectInvalidate(
	pol *config.ResolvedWorkspacePolicy,
	req transport.ProjectRequest,
) (*transport.ProjectResponse, error) {
	rec, err := ic.knowledge.InvalidateGraph(
		pol.WorkspaceHash,
		pol.CanonicalWorkspace,
		req.Paths,
		func(g *types.ProjectKnowledgeGraph) {
			intel.InvalidatePathsInGraph(g, req.Paths)
		},
	)
	if err != nil {
		return nil, err
	}

	scope := "full"
	if len(req.Paths) > 0 {
		scope = "paths"
	}

	var summary types.KnowledgeGraphSummary
	if rec.Graph != nil {
		summary = intel.SummarizeGraph(rec.Graph)
		summary.Generation = rec.Generation
	} else {
		summary = types.KnowledgeGraphSummary{
			WorkspaceHash:            pol.WorkspaceHash,
			Generation:               rec.Generation,
			Complete:                 false,
			AuthoritativeEnumeration: false,
		}
	}

	resp := &transport.ProjectResponse{
		Action:              req.Action,
		WorkspaceHash:       pol.WorkspaceHash,
		GraphSummary:        &summary,
		InvalidatedScope:    scope,
		CostLedgerPreserved: true,
		NextAction:          "run action=sync to rebuild invalidated knowledge graph entries",
	}
	attachKnowledgeCostLedger(resp, rec.CostLedger)
	return resp, nil
}

func graphHasDecisionNodes(graph *types.ProjectKnowledgeGraph) bool {
	if graph == nil || len(graph.Nodes) == 0 {
		return false
	}
	for _, n := range graph.Nodes {
		if n.Kind == types.NodeDecision {
			return true
		}
	}
	return false
}

func needsCrossSessionQuery(kind types.GraphQueryKind) bool {
	switch kind {
	case types.QueryDecisionsForScope, types.QueryPriorFindingsForScope, types.QueryOpenTasksForScope:
		return true
	default:
		return false
	}
}

func (ic *intelCoordinator) projectQuery(
	sb *sandbox.Sandbox,
	pol *config.ResolvedWorkspacePolicy,
	req transport.ProjectRequest,
) (*transport.ProjectResponse, error) {
	var (
		graph    *types.ProjectKnowledgeGraph
		summary  *types.KnowledgeGraphSummary
		warnings []string
	)
	rec, err := ic.knowledge.Load(pol.WorkspaceHash)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("load knowledge graph: %w", err)
		}
	} else if rec != nil && rec.Graph != nil {
		cloned := types.CloneProjectKnowledgeGraph(*rec.Graph)
		if cloned.DenyPolicyDigest != sb.DenyPolicyDigest() {
			purged := intel.PurgeDeniedPaths(&cloned, sb)
			if purged > 0 {
				warnings = appendUniqueWarnings(warnings, "knowledge graph deny policy changed since sync; purged denied paths in memory (run action=sync to persist)")
			} else {
				warnings = appendUniqueWarnings(warnings, "knowledge graph deny policy changed since sync (run action=sync to refresh)")
			}
		}
		graph = &cloned
		s := intel.SummarizeGraph(graph)
		summary = &s
	}

	if graph == nil && !needsCrossSessionQuery(req.QueryKind) {
		return nil, errors.New("knowledge graph not found for workspace; run action=sync first")
	}
	if graph == nil {
		warnings = appendUniqueWarnings(warnings, "knowledge graph not yet synced; run action=sync for full structural coverage")
	}

	var crossRefs []types.CrossSessionRef
	needsCross := needsCrossSessionQuery(req.QueryKind)
	hasDecisionNodes := graphHasDecisionNodes(graph)
	if needsCross || hasDecisionNodes {
		refs, authDecNodeIDs, authAuditIDs, refWarns := ic.loadCrossSessionRefsWithAuthoritativeDecisionsArtifactFree(sb, pol.CanonicalWorkspace)
		if needsCross {
			crossRefs = refs
		}
		warnings = appendUniqueWarnings(warnings, refWarns...)
		if hasDecisionNodes {
			if suppressInvalidAuthoritativeDecisionNodes(graph, refs, authDecNodeIDs, authAuditIDs) > 0 {
				s := intel.SummarizeGraph(graph)
				summary = &s
			}
		}
	}

	qRes, err := intel.RunQuery(sb, graph, req.QueryKind, req.Target, req.TargetPaths, req.MaxDepth, crossRefs)
	if err != nil {
		return nil, err
	}
	warnings = appendUniqueWarnings(warnings, qRes.Warnings...)

	return &transport.ProjectResponse{
		Action:        req.Action,
		WorkspaceHash: pol.WorkspaceHash,
		GraphSummary:  summary,
		QueryResult:   &qRes,
		Warnings:      warnings,
	}, nil
}

type graphFreshnessCheck struct {
	missing           bool
	denyPolicyChanged bool
	extractorOutdated bool
	manifestDrifted   bool
	sourceDrifted     bool
}

func (f graphFreshnessCheck) needSync() bool {
	return f.missing || f.denyPolicyChanged || f.extractorOutdated || f.manifestDrifted || f.sourceDrifted
}

func (f graphFreshnessCheck) driftWarnings() []string {
	var warnings []string
	if f.denyPolicyChanged {
		warnings = appendUniqueWarnings(warnings, "knowledge graph deny policy differs from active workspace policy; purged denied paths in memory (run action=sync to refresh)")
	}
	if f.extractorOutdated {
		warnings = appendUniqueWarnings(warnings, "knowledge graph extractor version is outdated; run action=sync to upgrade semantic extraction")
	}
	if f.manifestDrifted {
		warnings = appendUniqueWarnings(warnings, "knowledge graph resolution manifests drifted from workspace; run action=sync to refresh")
	}
	if f.sourceDrifted {
		warnings = appendUniqueWarnings(warnings, "knowledge graph source files drifted from workspace; run action=sync or enable auto_sync to refresh")
	}
	return warnings
}

func graphHasSourceDrift(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	maxFiles int,
	verifyContent bool,
) (bool, error) {
	if sb == nil || g == nil {
		return true, nil
	}
	if maxFiles <= 0 {
		maxFiles = transport.DefaultProjectMaxFiles
	}
	entries, truncated, err := sb.WalkWorkspaceFiles(maxFiles)
	if err != nil {
		return false, fmt.Errorf("check knowledge graph source files: %w", err)
	}
	liveSet := make(map[string]bool, len(entries))
	for _, e := range entries {
		if sb.IsSensitivePath(e.RelPath) {
			continue
		}
		liveSet[e.RelPath] = true
		fs, indexed := g.Files[e.RelPath]
		if !indexed || fs.Stale || !fs.ContentDigestVerified {
			return true, nil
		}
		if verifyContent {
			if fs.ContentSHA256 == "" {
				return true, nil
			}
			liveSHA, herr := sb.HashWorkspaceFile(e.RelPath)
			if herr != nil || liveSHA != fs.ContentSHA256 {
				return true, nil
			}
		} else if fs.Size != e.Size || fs.ModTimeUnixNano != e.ModTimeUnixNano {
			return true, nil
		}
	}
	if truncated {
		return true, nil
	}
	for indexedPath := range g.Files {
		if sb.IsSensitivePath(indexedPath) {
			continue
		}
		if !liveSet[indexedPath] {
			return true, nil
		}
	}
	return false, nil
}

func checkGraphFreshness(
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	maxFiles int,
) (graphFreshnessCheck, error) {
	if graph == nil {
		return graphFreshnessCheck{missing: true}, nil
	}
	if maxFiles <= 0 {
		maxFiles = transport.DefaultProjectMaxFiles
	}
	liveManifestDigests, err := intel.ComputeLiveResolutionManifestDigests(sb, maxFiles)
	if err != nil {
		return graphFreshnessCheck{}, fmt.Errorf("check knowledge graph resolution manifests: %w", err)
	}
	return graphFreshnessCheck{
		denyPolicyChanged: graph.DenyPolicyDigest != sb.DenyPolicyDigest(),
		extractorOutdated: graph.ExtractorVersion < intel.CurrentGraphExtractorVersion,
		manifestDrifted:   !intel.ResolutionManifestDigestsEqual(graph.ResolutionManifestDigests, liveManifestDigests),
	}, nil
}

func (ic *intelCoordinator) ensureGraphWithMode(
	ctx context.Context,
	sb *sandbox.Sandbox,
	pol *config.ResolvedWorkspacePolicy,
	req transport.ProjectRequest,
	persist bool,
) (*types.ProjectKnowledgeGraph, []string, error) {
	autoSync := req.AutoSync == nil || *req.AutoSync
	verifyContent := req.VerifyContent == nil || *req.VerifyContent
	var warnings []string

	rec, err := ic.knowledge.Load(pol.WorkspaceHash)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("load knowledge graph: %w", err)
	}

	var existing *types.ProjectKnowledgeGraph
	if rec != nil {
		existing = rec.Graph
	}
	fresh, ferr := checkGraphFreshness(sb, existing, req.MaxFiles)
	if ferr != nil {
		return nil, nil, ferr
	}
	if !persist && !fresh.missing && (!fresh.needSync() || !autoSync) {
		sourceDrifted, serr := graphHasSourceDrift(sb, existing, req.MaxFiles, verifyContent)
		if serr != nil {
			return nil, nil, serr
		}
		fresh.sourceDrifted = sourceDrifted
	}
	if fresh.needSync() {
		if autoSync {
			if persist {
				committed, serr := ic.syncAndCommit(ctx, sb, pol, verifyContent, req.ForceFull, req.MaxFiles)
				if serr != nil {
					return nil, nil, serr
				}
				if committed.Graph != nil {
					warnings = appendUniqueWarnings(warnings, committed.Graph.Warnings...)
				}
				return committed.Graph, warnings, nil
			}
			synced, serr := ic.syncGraphInMemory(ctx, sb, pol, existing, verifyContent, req.ForceFull, req.MaxFiles, false)
			if serr != nil {
				return nil, nil, serr
			}
			if synced != nil {
				warnings = appendUniqueWarnings(warnings, synced.Warnings...)
			}
			return synced, warnings, nil
		}
		if fresh.missing {
			return nil, nil, errors.New("knowledge graph not found for workspace; run action=sync or enable auto_sync")
		}
		cloned := types.CloneProjectKnowledgeGraph(*existing)
		intel.PurgeDeniedPaths(&cloned, sb)
		warnings = appendUniqueWarnings(warnings, fresh.driftWarnings()...)
		return &cloned, warnings, nil
	}

	cloned := types.CloneProjectKnowledgeGraph(*existing)
	return &cloned, warnings, nil
}

func (ic *intelCoordinator) ensureGraphForAnalysis(
	ctx context.Context,
	sb *sandbox.Sandbox,
	pol *config.ResolvedWorkspacePolicy,
	req transport.ProjectRequest,
) (*types.ProjectKnowledgeGraph, []string, error) {
	return ic.ensureGraphWithMode(ctx, sb, pol, req, true)
}

// loadOrSyncStaticGraphForAudit loads or static-syncs the workspace knowledge graph at $0
// for verify_start / verify_reverify (use_knowledge_graph=true), never touching HTTP or CostLedger.
func (ic *intelCoordinator) loadOrSyncStaticGraphForAudit(
	ctx context.Context,
	pol *config.ResolvedWorkspacePolicy,
	sb *sandbox.Sandbox,
) (*types.ProjectKnowledgeGraph, []string, error) {
	if ic == nil || ic.knowledge == nil {
		return nil, nil, errors.New("knowledge store is not initialized")
	}
	graphSB, err := sandbox.New(filepath.FromSlash(pol.CanonicalWorkspace), nil, pol.DenyGlobs)
	if err != nil {
		return nil, nil, err
	}
	liveDigest := sb.DenyPolicyDigest()
	if graphSB.DenyPolicyDigest() != liveDigest {
		return nil, nil, errors.New("graph sandbox deny policy digest mismatch")
	}

	const maxAttempts = 3
	var (
		warnings   []string
		lastSynced *types.ProjectKnowledgeGraph
	)
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}

		// Always bind expectedGen BEFORE scanning collab/session state so any concurrent
		// decision publication (generation N -> N+1) triggers CAS mismatch + fresh re-collect
		// instead of being overwritten by a stale backfill snapshot.
		var (
			expectedGen   int64
			existingGraph *types.ProjectKnowledgeGraph
		)
		rec, err := ic.knowledge.Load(pol.WorkspaceHash)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return nil, nil, fmt.Errorf("load knowledge graph: %w", err)
			}
		} else if rec != nil {
			expectedGen = rec.Generation
			existingGraph = rec.Graph
			fresh, ferr := checkGraphFreshness(graphSB, rec.Graph, transport.DefaultProjectMaxFiles)
			if ferr != nil {
				return nil, nil, fmt.Errorf("check knowledge graph freshness for audit context: %w", ferr)
			}
			if !fresh.needSync() {
				cloned := types.CloneProjectKnowledgeGraph(*rec.Graph)
				if graphHasDecisionNodes(&cloned) {
					refs, authDecNodeIDs, authAuditIDs, refWarns := ic.loadCrossSessionRefsWithAuthoritativeDecisionsArtifactFree(graphSB, pol.CanonicalWorkspace)
					warnings = appendUniqueWarnings(warnings, refWarns...)
					suppressInvalidAuthoritativeDecisionNodes(&cloned, refs, authDecNodeIDs, authAuditIDs)
				}
				return &cloned, warnings, nil
			}
		}

		wasFirstPublish := existingGraph == nil
		synced, err := ic.syncGraphInMemory(ctx, graphSB, pol, existingGraph, true, false, transport.DefaultProjectMaxFiles, true)
		if err != nil {
			return nil, nil, fmt.Errorf("sync knowledge graph for audit context: %w", err)
		}
		lastSynced = synced

		committed, cerr := ic.knowledge.CommitGraphCAS(pol.WorkspaceHash, pol.CanonicalWorkspace, expectedGen, synced)
		if cerr == nil {
			if wasFirstPublish {
				committed = ic.reconcileDecisionsAfterFirstGraphPublish(pol, graphSB, committed)
			}
			return committed.Graph, warnings, nil
		}
		if errors.Is(cerr, session.ErrKnowledgeGenerationMismatch) {
			if attempt+1 < maxAttempts {
				continue
			}
			// Concurrent sync or invalidation won CAS across all bounded retries; never overwrite it,
			// use the live deny-filtered snapshot in memory.
			warnings = appendUniqueWarnings(warnings, "knowledge graph updated concurrently during audit prep; using fresh in-memory deny-filtered snapshot")
			return lastSynced, warnings, nil
		}
		return nil, nil, fmt.Errorf("commit knowledge graph for audit context: %w", cerr)
	}
	return lastSynced, warnings, nil
}

func (ic *intelCoordinator) resolveReasoningPolicy(
	req transport.ProjectRequest,
	explicitReasoningDepth bool,
	adaptivePlan *types.EffectiveWorkflowPlan,
	highBlastRadius bool,
) intel.ProjectReasoningPolicy {
	var cfgDefault bool
	if ic != nil && ic.cfg != nil {
		cfgDefault = ic.cfg.Defaults.EffectiveAdaptiveProjectReasoning()
	}
	var explicitDepth types.WorkflowDepth
	if explicitReasoningDepth {
		explicitDepth = req.ReasoningDepth
	}
	return intel.ResolveProjectReasoningPolicy(intel.ProjectReasoningPolicyInput{
		UseModel:              req.UseModel,
		UseModelExplicitFalse: req.IsUseModelExplicitFalse(),
		DisableModel:          req.DisableModel,
		AdaptiveReasoning:     req.AdaptiveReasoning,
		ConfigAdaptiveDefault: cfgDefault,
		HasTaskContext:        req.TaskType != "" || strings.TrimSpace(req.Objective) != "",
		ExplicitModelsCount:   len(req.Models),
		ExplicitDepth:         explicitDepth,
		MaxModelCalls:         req.MaxModelCalls,
		HighBlastRadius:       highBlastRadius,
		Plan:                  adaptivePlan,
	})
}

func prependStaticReasoningLayer(staticDurMs int64, modelLayers []types.ReasoningLayerRecord) []types.ReasoningLayerRecord {
	out := make([]types.ReasoningLayerRecord, 0, 1+len(modelLayers))
	out = append(out, types.ReasoningLayerRecord{
		Layer:      "static_graph",
		Status:     "executed",
		DurationMs: staticDurMs,
	})
	out = append(out, modelLayers...)
	return out
}

func buildAdaptiveDegradedSummary(
	req transport.ProjectRequest,
	policy intel.ProjectReasoningPolicy,
	staticDurMs int64,
	staticConfirmedCount int,
	callsUsed int,
	degradeErr error,
) (*types.ModelReasoningSummary, []types.ReasoningLayerRecord, string) {
	reason := "model_provider_unavailable"
	if degradeErr != nil {
		reason = strings.TrimSpace(degradeErr.Error())
		if len(reason) > 200 {
			reason = reason[:200]
		}
	}
	layers := []types.ReasoningLayerRecord{
		{
			Layer:      "static_graph",
			Status:     "executed",
			DurationMs: staticDurMs,
		},
		{
			Layer:  "model_reasoning",
			Status: "degraded",
			Reason: reason,
		},
	}
	depthLabel := string(policy.EffectiveDepth)
	if depthLabel == "" {
		depthLabel = string(req.ReasoningDepth)
	}
	summary := &types.ModelReasoningSummary{
		Mode:                 "static_only_degraded",
		TriggerMode:          policy.TriggerMode,
		TaskType:             req.TaskType,
		ReasoningDepth:       depthLabel,
		Degraded:             true,
		DegradedReason:       reason,
		CallsUsed:            callsUsed,
		MaxModelCalls:        policy.MaxModelCalls,
		StaticConfirmedCount: staticConfirmedCount,
		ModelInferredCount:   0,
		ExecutedLayers:       types.CloneReasoningLayerRecords(layers),
		SynthesisGuidance:    "Adaptive model reasoning degraded gracefully to deterministic static analysis; zero model inferences are included.",
	}
	return summary, layers, fmt.Sprintf("adaptive model reasoning degraded to static-only: %s", reason)
}

func (ic *intelCoordinator) projectUnderstand(
	ctx context.Context,
	sb *sandbox.Sandbox,
	pol *config.ResolvedWorkspacePolicy,
	req transport.ProjectRequest,
	hostClientName string,
	explicitReasoningDepth bool,
	adaptivePlan *types.EffectiveWorkflowPlan,
	onProgress engine.ProgressCallback,
) (*transport.ProjectResponse, error) {
	staticStart := time.Now()
	graph, warnings, err := ic.ensureGraphForAnalysis(ctx, sb, pol, req)
	if err != nil {
		return nil, err
	}
	crossRefs, authDecNodeIDs, authAuditIDs, refWarns := ic.loadCrossSessionRefsWithAuthoritativeDecisionsArtifactFree(sb, pol.CanonicalWorkspace)
	warnings = appendUniqueWarnings(warnings, refWarns...)
	suppressInvalidAuthoritativeDecisionNodes(graph, crossRefs, authDecNodeIDs, authAuditIDs)

	understanding, err := intel.BuildUnderstanding(sb, graph, req.FocusPaths, crossRefs, req.MaxFiles)
	if err != nil {
		return nil, err
	}
	staticDurMs := time.Since(staticStart).Milliseconds()
	warnings = appendUniqueWarnings(warnings, understanding.Warnings...)

	summary := intel.SummarizeGraph(graph)
	kq := intel.ComputeKnowledgeQualityReport(sb, graph, crossRefs)
	resp := &transport.ProjectResponse{
		Action:           req.Action,
		WorkspaceHash:    pol.WorkspaceHash,
		GraphSummary:     &summary,
		Understanding:    &understanding,
		KnowledgeQuality: &kq,
		Warnings:         warnings,
	}

	_, _, highBlast := intel.EstimateStaticScopeBlastRadius(sb, graph, req.FocusPaths)
	policy := ic.resolveReasoningPolicy(req, explicitReasoningDepth, adaptivePlan, highBlast)
	if !policy.ShouldUseModel {
		resp.ReasoningTrace = []types.ReasoningLayerRecord{
			{Layer: "static_graph", Status: "executed", DurationMs: staticDurMs},
			{Layer: "model_reasoning", Status: "skipped", Reason: policy.SkipReason},
		}
		return resp, nil
	}

	limiter := newRequestCallLimiterForPolicy(policy, policy.TargetCount)
	merged, mSummary, snap, modelWarns, merr := ic.runUnderstandingModelReasoning(ctx, pol, sb, graph, req, hostClientName, policy, limiter, understanding, onProgress)
	if merr != nil {
		if !policy.AllowDegrade || ctx.Err() != nil {
			return nil, merr
		}
		uTally := tallyUnderstandingClaims(understanding)
		degSummary, degLayers, degWarn := buildAdaptiveDegradedSummary(req, policy, staticDurMs, uTally.staticConfirmedCount, limiter.Used(), merr)
		degSummary.StaticFactCount = uTally.staticFactCount
		degSummary.StaticInferredCount = uTally.staticInferredCount
		resp.ModelReasoning = degSummary
		resp.ReasoningTrace = degLayers
		resp.Warnings = appendUniqueWarnings(resp.Warnings, modelWarns...)
		resp.Warnings = appendUniqueWarnings(resp.Warnings, degWarn)
		attachKnowledgeCostLedger(resp, snap)
		return resp, nil
	}
	if mSummary != nil {
		mSummary.ExecutedLayers = prependStaticReasoningLayer(staticDurMs, mSummary.ExecutedLayers)
		resp.ReasoningTrace = types.CloneReasoningLayerRecords(mSummary.ExecutedLayers)
	}
	resp.Understanding = &merged
	resp.ModelReasoning = mSummary
	resp.Warnings = appendUniqueWarnings(resp.Warnings, modelWarns...)
	attachKnowledgeCostLedger(resp, snap)
	return resp, nil
}

func (ic *intelCoordinator) projectDiscover(
	ctx context.Context,
	sb *sandbox.Sandbox,
	pol *config.ResolvedWorkspacePolicy,
	req transport.ProjectRequest,
	hostClientName string,
	explicitReasoningDepth bool,
	adaptivePlan *types.EffectiveWorkflowPlan,
	onProgress engine.ProgressCallback,
) (*transport.ProjectResponse, error) {
	staticStart := time.Now()
	graph, warnings, err := ic.ensureGraphForAnalysis(ctx, sb, pol, req)
	if err != nil {
		return nil, err
	}

	csi := ic.loadCrossSessionIntelligenceArtifactFree(sb, pol.CanonicalWorkspace)
	warnings = appendUniqueWarnings(warnings, csi.warnings...)
	suppressInvalidAuthoritativeDecisionNodes(graph, csi.refs, csi.authoritativeDecisionNodeIDs, csi.authoritativeAuditIDs)

	persps := make([]types.DiscoveryPerspective, 0, len(req.Perspectives))
	for _, p := range req.Perspectives {
		persps = append(persps, types.DiscoveryPerspective(p))
	}
	includeEvo := req.IncludeEvolutionRisks == nil || *req.IncludeEvolutionRisks
	dOpts := intel.DiscoverOptions{
		Perspectives:          persps,
		FocusPaths:            req.FocusPaths,
		IncludeEvolutionRisks: includeEvo,
		MaxOpportunities:      req.MaxOpportunities,
		MaxFiles:              req.MaxFiles,
		RejectionMemory:       csi.rejectionMemory,
		AcceptedMemory:        csi.acceptedMemory,
	}

	dRes, err := intel.RunDiscovery(sb, graph, dOpts)
	if err != nil {
		return nil, err
	}
	staticDurMs := time.Since(staticStart).Milliseconds()
	warnings = appendUniqueWarnings(warnings, dRes.Warnings...)

	summary := intel.SummarizeGraph(graph)
	kq := intel.ComputeKnowledgeQualityReport(sb, graph, csi.refs)
	resp := &transport.ProjectResponse{
		Action:                    req.Action,
		WorkspaceHash:             pol.WorkspaceHash,
		GraphSummary:              &summary,
		Opportunities:             dRes.Opportunities,
		EvolutionRisks:            dRes.EvolutionRisks,
		DiscoverySummary:          types.CloneDiscoveryRankingSummary(dRes.Summary),
		SuppressedRecommendations: dRes.SuppressedRecommendations,
		KnowledgeQuality:          &kq,
		Warnings:                  warnings,
	}

	_, _, highBlast := intel.EstimateStaticScopeBlastRadius(sb, graph, req.FocusPaths)
	policy := ic.resolveReasoningPolicy(req, explicitReasoningDepth, adaptivePlan, highBlast)
	if !policy.ShouldUseModel {
		if perr := ic.persistDiscoveryOpportunityIndex(pol, sb, dRes); perr != nil {
			resp.Warnings = appendUniqueWarnings(resp.Warnings, fmt.Sprintf("persist static opportunity classification index failed: %v", perr))
		}
		resp.ReasoningTrace = []types.ReasoningLayerRecord{
			{Layer: "static_graph", Status: "executed", DurationMs: staticDurMs},
			{Layer: "model_reasoning", Status: "skipped", Reason: policy.SkipReason},
		}
		return resp, nil
	}

	limiter := newRequestCallLimiterForPolicy(policy, policy.TargetCount)
	merged, mSummary, snap, modelWarns, merr := ic.runDiscoveryModelReasoning(ctx, pol, sb, graph, req, hostClientName, policy, limiter, dRes, dOpts, onProgress)
	if merr != nil {
		if !policy.AllowDegrade || ctx.Err() != nil {
			return nil, merr
		}
		if perr := ic.persistDiscoveryOpportunityIndex(pol, sb, dRes); perr != nil {
			resp.Warnings = appendUniqueWarnings(resp.Warnings, fmt.Sprintf("persist static opportunity classification index failed: %v", perr))
		}
		staticCount := len(dRes.Opportunities) + len(dRes.EvolutionRisks)
		degSummary, degLayers, degWarn := buildAdaptiveDegradedSummary(req, policy, staticDurMs, staticCount, limiter.Used(), merr)
		resp.ModelReasoning = degSummary
		resp.ReasoningTrace = degLayers
		resp.Warnings = appendUniqueWarnings(resp.Warnings, modelWarns...)
		resp.Warnings = appendUniqueWarnings(resp.Warnings, degWarn)
		attachKnowledgeCostLedger(resp, snap)
		return resp, nil
	}
	if mSummary != nil {
		mSummary.ExecutedLayers = prependStaticReasoningLayer(staticDurMs, mSummary.ExecutedLayers)
		resp.ReasoningTrace = types.CloneReasoningLayerRecords(mSummary.ExecutedLayers)
	}
	if perr := ic.persistDiscoveryOpportunityIndex(pol, sb, merged); perr != nil {
		if hasNonStaticDiscoveryOpportunityIDs(dRes, merged) {
			return nil, fmt.Errorf("persist discovery opportunity classification index: %w", perr)
		}
		resp.Warnings = appendUniqueWarnings(resp.Warnings, fmt.Sprintf("persist discovery opportunity classification index failed: %v", perr))
	}
	resp.Opportunities = merged.Opportunities
	resp.EvolutionRisks = merged.EvolutionRisks
	resp.DiscoverySummary = types.CloneDiscoveryRankingSummary(merged.Summary)
	resp.SuppressedRecommendations = merged.SuppressedRecommendations
	resp.ModelReasoning = mSummary
	resp.Warnings = appendUniqueWarnings(resp.Warnings, modelWarns...)
	attachKnowledgeCostLedger(resp, snap)
	return resp, nil
}

func (ic *intelCoordinator) projectImpact(
	ctx context.Context,
	sb *sandbox.Sandbox,
	pol *config.ResolvedWorkspacePolicy,
	req transport.ProjectRequest,
	hostClientName string,
	explicitReasoningDepth bool,
	adaptivePlan *types.EffectiveWorkflowPlan,
	onProgress engine.ProgressCallback,
) (*transport.ProjectResponse, error) {
	staticStart := time.Now()
	graph, warnings, err := ic.ensureGraphForAnalysis(ctx, sb, pol, req)
	if err != nil {
		return nil, err
	}
	crossRefs, authDecNodeIDs, authAuditIDs, refWarns := ic.loadCrossSessionRefsWithAuthoritativeDecisionsArtifactFree(sb, pol.CanonicalWorkspace)
	warnings = appendUniqueWarnings(warnings, refWarns...)
	suppressInvalidAuthoritativeDecisionNodes(graph, crossRefs, authDecNodeIDs, authAuditIDs)

	iOpts := intel.ImpactOptions{
		TargetPaths:      req.TargetPaths,
		ProposedChange:   req.ProposedChange,
		MaxDepth:         req.MaxDepth,
		MaxFiles:         req.MaxFiles,
		CrossSessionRefs: crossRefs,
	}
	imp, err := intel.AnalyzeImpact(sb, graph, iOpts)
	if err != nil {
		return nil, err
	}
	staticDurMs := time.Since(staticStart).Milliseconds()
	warnings = appendUniqueWarnings(warnings, imp.Warnings...)

	summary := intel.SummarizeGraph(graph)
	kq := intel.ComputeKnowledgeQualityReport(sb, graph, crossRefs)
	resp := &transport.ProjectResponse{
		Action:           req.Action,
		WorkspaceHash:    pol.WorkspaceHash,
		GraphSummary:     &summary,
		Impact:           &imp,
		KnowledgeQuality: &kq,
		Warnings:         warnings,
	}

	impactScope := imp.TargetPaths
	if len(impactScope) == 0 {
		impactScope = req.TargetPaths
	}
	if len(impactScope) == 0 {
		impactScope = req.FocusPaths
	}
	_, _, highBlast := intel.EstimateStaticScopeBlastRadius(sb, graph, impactScope)
	policy := ic.resolveReasoningPolicy(req, explicitReasoningDepth, adaptivePlan, highBlast)
	if !policy.ShouldUseModel {
		resp.ReasoningTrace = []types.ReasoningLayerRecord{
			{Layer: "static_graph", Status: "executed", DurationMs: staticDurMs},
			{Layer: "model_reasoning", Status: "skipped", Reason: policy.SkipReason},
		}
		return resp, nil
	}

	limiter := newRequestCallLimiterForPolicy(policy, policy.TargetCount)
	merged, mSummary, snap, modelWarns, merr := ic.runImpactModelReasoning(ctx, pol, sb, graph, req, hostClientName, policy, limiter, imp, onProgress)
	if merr != nil {
		if !policy.AllowDegrade || ctx.Err() != nil {
			return nil, merr
		}
		degSummary, degLayers, degWarn := buildAdaptiveDegradedSummary(req, policy, staticDurMs, len(imp.TargetPaths), limiter.Used(), merr)
		resp.ModelReasoning = degSummary
		resp.ReasoningTrace = degLayers
		resp.Warnings = appendUniqueWarnings(resp.Warnings, modelWarns...)
		resp.Warnings = appendUniqueWarnings(resp.Warnings, degWarn)
		attachKnowledgeCostLedger(resp, snap)
		return resp, nil
	}
	if mSummary != nil {
		mSummary.ExecutedLayers = prependStaticReasoningLayer(staticDurMs, mSummary.ExecutedLayers)
		resp.ReasoningTrace = types.CloneReasoningLayerRecords(mSummary.ExecutedLayers)
	}
	resp.Impact = &merged
	resp.ModelReasoning = mSummary
	resp.Warnings = appendUniqueWarnings(resp.Warnings, modelWarns...)
	attachKnowledgeCostLedger(resp, snap)
	return resp, nil
}

func (ic *intelCoordinator) projectImprove(
	ctx context.Context,
	sb *sandbox.Sandbox,
	pol *config.ResolvedWorkspacePolicy,
	req transport.ProjectRequest,
	hostClientName string,
	onProgress engine.ProgressCallback,
) (*transport.ProjectResponse, error) {
	staticStart := time.Now()
	// Strictly read-only: never persist graph or write locks/files on disk (F-010).
	graph, warnings, err := ic.ensureGraphWithMode(ctx, sb, pol, req, false)
	if err != nil {
		return nil, err
	}
	csi := ic.loadCrossSessionIntelligenceArtifactFree(sb, pol.CanonicalWorkspace)
	warnings = appendUniqueWarnings(warnings, csi.warnings...)
	suppressInvalidAuthoritativeDecisionNodes(graph, csi.refs, csi.authoritativeDecisionNodeIDs, csi.authoritativeAuditIDs)

	opts := intel.ImproveOptions{
		FocusPaths:          req.FocusPaths,
		MaxItems:            req.MaxOpportunities,
		MaxFiles:            req.MaxFiles,
		CrossSessionRefs:    csi.refs,
		RejectionMemory:     csi.rejectionMemory,
		AcceptedMemory:      csi.acceptedMemory,
		HistoricalTradeoffs: csi.historicalTradeoffs,
	}
	rep, err := intel.RunImprovementScan(sb, graph, opts)
	if err != nil {
		return nil, err
	}
	if csi.baselineDriftCount > 0 || len(csi.unimplementedBaselineReqs) > 0 || len(csi.baselineDriftItems) > 0 {
		rep.KnowledgeQuality.BaselineDriftCount = csi.baselineDriftCount
		rep.KnowledgeQuality.UnimplementedBaselineRequirements = types.CloneStringSlice(csi.unimplementedBaselineReqs)
		rep = mergeAndFinalizeImprovementItems(sb, rep, csi.baselineDriftItems, opts)
	}
	applyDecisionFeedbackToDirectImproveItems(&rep, csi.rejectionMemory, csi.acceptedMemory)
	staticDurMs := time.Since(staticStart).Milliseconds()
	warnings = appendUniqueWarnings(warnings, rep.Warnings...)

	modeRes, merr := ResolveImproveMode(req, ic.cfg)
	if merr != nil {
		return nil, merr
	}
	if modeRes.Enabled {
		deepResp, derr := ic.runDeepImprovementMode(ctx, pol, sb, graph, csi, rep, req, modeRes, hostClientName, staticDurMs, warnings, onProgress)
		if derr != nil {
			return nil, derr
		}
		if deepResp != nil && deepResp.Improvement != nil && deepResp.Improvement.DeepModeExecuted {
			if perr := ic.persistImprovementOpportunityIndex(pol, sb, *deepResp.Improvement, nil); perr != nil {
				if hasNonStaticImprovementOpportunityIDs(rep, *deepResp.Improvement) {
					return nil, fmt.Errorf("persist deep improvement opportunity classification index: %w", perr)
				}
				deepResp.Warnings = appendUniqueWarnings(deepResp.Warnings, fmt.Sprintf("persist deep improvement opportunity classification index failed: %v", perr))
			}
		}
		return deepResp, nil
	}

	skipReason := modeRes.SkipReason
	if skipReason == "" {
		skipReason = "static_continuous_improvement_scan"
	}
	rep.DeepModeExecuted = false
	summary := intel.SummarizeGraph(graph)
	kq := rep.KnowledgeQuality
	return &transport.ProjectResponse{
		Action:                    req.Action,
		WorkspaceHash:             pol.WorkspaceHash,
		GraphSummary:              &summary,
		Improvement:               &rep,
		KnowledgeQuality:          &kq,
		SuppressedRecommendations: rep.SuppressedRecommendations,
		ReasoningTrace: []types.ReasoningLayerRecord{
			{Layer: "static_graph", Status: "executed", DurationMs: staticDurMs},
			{Layer: "model_reasoning", Status: "skipped", Reason: skipReason},
		},
		Warnings:   warnings,
		NextAction: "Review prioritized improvement candidates; create developer-controlled tasks via verify_tasks(action='create') or record decisions via verify_decide(action='record')",
	}, nil
}

type modelTurnKey struct {
	candidate int
	turn      int
}

func attachKnowledgeCostLedger(resp *transport.ProjectResponse, cl types.CostLedgerSnapshot) {
	if resp == nil {
		return
	}
	if cl.BudgetUSD > 0 || len(cl.Entries) > 0 || cl.SpentUSD > 0 || cl.ReservedUSD > 0 || cl.UncertainUSD > 0 || cl.BoundViolated {
		snapCopy := types.CloneCostLedgerSnapshot(cl)
		resp.CostLedger = &snapCopy
		cost := snapCopy.SpentUSD
		resp.EstimatedCostUSD = &cost
	}
}

func canonicalizeSessionWorkspacePath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if canon, _, err := config.WorkspaceIdentity(trimmed); err == nil && canon != "" {
		return canon
	}
	if norm, err := config.NormalizeWorkspacePath(trimmed); err == nil && norm != "" {
		return norm
	}
	return ""
}

func sameCanonicalWorkspace(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

type backfillDecisionEntry struct {
	record         types.DecisionRecord
	candidatePaths []string
	validDigest    bool
}

type backfillFindingEntry struct {
	auditID        string
	enrichment     types.FindingEnrichment
	candidatePaths []string
}

type backfillTaskEntry struct {
	auditID        string
	task           types.ImprovementTask
	candidatePaths []string
}

type backfillCollabBundle struct {
	decisions             []backfillDecisionEntry
	findings              []backfillFindingEntry
	tasks                 []backfillTaskEntry
	authoritativeAuditIDs map[string]struct{}
}

// collectBackfillCollabArtifactFree scans existing same-workspace sessions and collab sidecars
// strictly artifact-free (ZERO .lock files created), returning verified DecisionRecords,
// FindingEnrichments, and ImprovementTasks with candidate paths ready for Knowledge Graph indexing.
func (ic *intelCoordinator) collectBackfillCollabArtifactFree(sb *sandbox.Sandbox, canonicalWorkspace string) backfillCollabBundle {
	var bundle backfillCollabBundle
	if ic == nil || ic.store == nil || ic.collab == nil || strings.TrimSpace(canonicalWorkspace) == "" {
		return bundle
	}
	auditIDs, err := ic.store.ListAuditIDsArtifactFree()
	if err != nil || len(auditIDs) == 0 {
		return bundle
	}
	sort.Strings(auditIDs)
	for _, aid := range auditIDs {
		cs, cerr := ic.collab.LoadArtifactFree(aid)
		if cerr != nil || cs == nil {
			continue
		}
		// Only backfill historical collaboration entities (decisions, tasks, and their
		// linked findings) from audits with explicit durable continuity (recorded decisions
		// or improvement tasks). Indexing raw enrichments from standalone audits, parked
		// threads, or expired baselines would cause Session GC's root3:knowledge_graph
		// retention rule (gc.go) to permanently pin audits that should be archived.
		hasDecisions := len(cs.Decisions) > 0
		hasTasks := len(cs.Tasks) > 0
		if !hasDecisions && !hasTasks {
			continue
		}
		activeTaskFindingRefs := map[string]bool{}
		if !hasDecisions {
			for _, task := range cs.Tasks {
				if task.Status == types.TaskVerified || task.Status == types.TaskDeferred {
					continue
				}
				for _, fid := range task.FindingIDs {
					if trimmed := strings.TrimSpace(fid); trimmed != "" {
						activeTaskFindingRefs[trimmed] = true
					}
				}
			}
		}
		sess, serr := ic.store.LoadArtifactFree(aid)
		if serr != nil || sess == nil {
			continue
		}
		sessWS := canonicalizeSessionWorkspacePath(session.ResolveSessionWorkspace(sess))
		if !sameCanonicalWorkspace(sessWS, canonicalWorkspace) {
			continue
		}
		if bundle.authoritativeAuditIDs == nil {
			bundle.authoritativeAuditIDs = map[string]struct{}{}
		}
		bundle.authoritativeAuditIDs[aid] = struct{}{}

		evByID, evPathsByFinding := buildCollabEvidenceLookup(cs)
		sessLocByFinding := collectSessionFindingLocations(sess)

		enrKeys := make([]string, 0, len(cs.Enrichments))
		for k := range cs.Enrichments {
			enrKeys = append(enrKeys, k)
		}
		sort.Strings(enrKeys)
		enrPathsByAnyID := make(map[string][]string, len(cs.Enrichments)*2)
		for _, key := range enrKeys {
			enr := cs.Enrichments[key]
			fid := strings.TrimSpace(enr.FindingID)
			if fid == "" {
				continue
			}
			var paths []string
			paths = append(paths, enr.AffectedFiles...)
			if loc := strings.TrimSpace(enr.Lineage.ClaimLocation); loc != "" {
				paths = append(paths, loc)
			}
			paths = append(paths, resolveCollabEvidenceRefPaths(enr.EvidenceRefs, evByID, false)...)
			paths = append(paths, evPathsByFinding[fid]...)
			if rawID := strings.TrimSpace(enr.Lineage.RawID); rawID != "" && rawID != fid {
				paths = append(paths, evPathsByFinding[rawID]...)
			}
			if len(paths) == 0 {
				if loc := sessLocByFinding[fid]; loc != "" {
					paths = append(paths, loc)
				} else if loc := sessLocByFinding[strings.TrimSpace(enr.Lineage.RawID)]; loc != "" {
					paths = append(paths, loc)
				}
			}
			enrPathsByAnyID[fid] = paths
			if rawID := strings.TrimSpace(enr.Lineage.RawID); rawID != "" {
				enrPathsByAnyID[rawID] = append(enrPathsByAnyID[rawID], paths...)
			}
			if len(paths) > 0 {
				rawID := strings.TrimSpace(enr.Lineage.RawID)
				if hasDecisions || activeTaskFindingRefs[fid] || (rawID != "" && activeTaskFindingRefs[rawID]) {
					bundle.findings = append(bundle.findings, backfillFindingEntry{
						auditID:        aid,
						enrichment:     enr,
						candidatePaths: paths,
					})
				}
			}
		}

		decResolver := buildDecisionCandidatePathResolver(sess, cs)
		for _, dec := range cs.Decisions {
			validDigest := collab.VerifyDecisionDigest(dec) == nil
			var candidatePaths []string
			if validDigest {
				candidatePaths = collectDecisionCandidatePathsWithSandbox(sb, cs, dec, decResolver)
			}
			bundle.decisions = append(bundle.decisions, backfillDecisionEntry{
				record:         dec,
				candidatePaths: candidatePaths,
				validDigest:    validDigest,
			})
		}

		for _, task := range cs.Tasks {
			tid := strings.TrimSpace(task.ID)
			if tid == "" || task.Revision < 1 {
				continue
			}
			var taskPaths []string
			taskPaths = append(taskPaths, task.AffectedFiles...)
			for _, fid := range task.FindingIDs {
				fid = strings.TrimSpace(fid)
				if fid == "" {
					continue
				}
				if ps := enrPathsByAnyID[fid]; len(ps) > 0 {
					taskPaths = append(taskPaths, ps...)
				} else if loc := sessLocByFinding[fid]; loc != "" {
					taskPaths = append(taskPaths, loc)
				}
			}
			if len(taskPaths) > 0 {
				bundle.tasks = append(bundle.tasks, backfillTaskEntry{
					auditID:        aid,
					task:           types.CloneImprovementTask(task),
					candidatePaths: taskPaths,
				})
			}
		}
	}
	return bundle
}

// collectBackfillDecisionsArtifactFree scans existing same-workspace sessions and collab sidecars
// strictly artifact-free (ZERO .lock files created), returning verified DecisionRecords with their
// candidate paths ready for UpsertDecisionInGraph without holding any CAS window open.
func (ic *intelCoordinator) collectBackfillDecisionsArtifactFree(sb *sandbox.Sandbox, canonicalWorkspace string) []backfillDecisionEntry {
	return ic.collectBackfillCollabArtifactFree(sb, canonicalWorkspace).decisions
}

func sortedNormalizedDecisionPaths(paths []string) []string {
	if len(paths) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(paths))
	out := make([]string, 0, len(paths))
	for _, raw := range paths {
		norm := strings.TrimPrefix(path.Clean(filepath.ToSlash(strings.TrimSpace(raw))), "./")
		if norm == "" || norm == "." {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	sort.Strings(out)
	return out
}

func resolveDecisionCandidatePathsStrict(sb *sandbox.Sandbox, rawPaths []string) ([]string, bool) {
	if sb == nil || len(rawPaths) == 0 {
		return nil, false
	}
	root := sb.Root()
	seen := make(map[string]struct{}, len(rawPaths))
	safe := make([]string, 0, len(rawPaths))
	for _, raw := range rawPaths {
		cand := intel.ParseCitationPath(raw)
		if cand == "" {
			return nil, false
		}
		absPath, relSlash, missingOnDisk, err := pathutil.ResolveWorkspacePath(cand, root, true)
		if err != nil || missingOnDisk {
			return nil, false
		}
		relNorm := strings.TrimPrefix(path.Clean(filepath.ToSlash(strings.TrimSpace(relSlash))), "./")
		if relNorm == "" || relNorm == "." || sb.IsSensitivePath(relNorm) {
			return nil, false
		}
		info, lerr := os.Lstat(absPath)
		if lerr != nil || !info.Mode().IsRegular() {
			return nil, false
		}
		if _, dup := seen[relNorm]; dup {
			continue
		}
		seen[relNorm] = struct{}{}
		safe = append(safe, relNorm)
	}
	if len(safe) == 0 {
		return nil, false
	}
	sort.Strings(safe)
	return safe, true
}

func removeGraphNodeAndIncidentEdges(graph *types.ProjectKnowledgeGraph, nodeID string) bool {
	if graph == nil || strings.TrimSpace(nodeID) == "" {
		return false
	}
	_, existed := graph.Nodes[nodeID]
	delete(graph.Nodes, nodeID)
	removedEdge := false
	if len(graph.Edges) > 0 {
		kept := graph.Edges[:0]
		for _, e := range graph.Edges {
			if e.FromID == nodeID || e.ToID == nodeID {
				removedEdge = true
				continue
			}
			kept = append(kept, e)
		}
		graph.Edges = kept
	}
	return existed || removedEdge
}

func suppressInvalidAuthoritativeDecisionNodes(
	graph *types.ProjectKnowledgeGraph,
	validRefs []types.CrossSessionRef,
	authoritativeDecisionNodeIDs map[string]struct{},
	authoritativeAuditIDs map[string]struct{},
) int {
	if graph == nil || len(graph.Nodes) == 0 || (len(authoritativeDecisionNodeIDs) == 0 && len(authoritativeAuditIDs) == 0) {
		return 0
	}
	validByNodeID := make(map[string]types.CrossSessionRef, len(validRefs))
	for _, ref := range validRefs {
		if ref.Kind != "decision" {
			continue
		}
		nodeID := fmt.Sprintf("decision:%s:%s", strings.TrimSpace(ref.SourceAuditID), strings.TrimSpace(ref.CanonicalID))
		validByNodeID[nodeID] = ref
	}
	var toRemove []string
	for nodeID, n := range graph.Nodes {
		if n.Kind != types.NodeDecision {
			continue
		}
		aid := strings.TrimSpace(n.Metadata["source_audit_id"])
		did := strings.TrimSpace(n.Metadata["decision_id"])
		authKey := nodeID
		if aid != "" && did != "" {
			authKey = fmt.Sprintf("decision:%s:%s", aid, did)
		}
		_, isAuthDec := authoritativeDecisionNodeIDs[nodeID]
		if !isAuthDec {
			_, isAuthDec = authoritativeDecisionNodeIDs[authKey]
		}
		_, isAuthAudit := authoritativeAuditIDs[aid]
		if !isAuthDec && !isAuthAudit {
			continue
		}
		validRef, isValid := validByNodeID[authKey]
		if !isValid {
			toRemove = append(toRemove, nodeID)
			continue
		}
		if strings.TrimSpace(n.Metadata["record_digest"]) != strings.TrimSpace(validRef.RecordDigest) ||
			!slices.Equal(sortedNormalizedDecisionPaths(n.SourcePaths), sortedNormalizedDecisionPaths(validRef.SafePaths)) {
			toRemove = append(toRemove, nodeID)
		}
	}
	removed := 0
	for _, nodeID := range toRemove {
		if removeGraphNodeAndIncidentEdges(graph, nodeID) {
			removed++
		}
	}
	return removed
}

func decisionNodeCoversCandidatePaths(existingSourcePaths, candidatePaths []string) bool {
	if len(candidatePaths) == 0 {
		return false
	}
	have := sortedNormalizedDecisionPaths(existingSourcePaths)
	want := make([]string, 0, len(candidatePaths))
	for _, raw := range candidatePaths {
		cand := intel.ParseCitationPath(raw)
		if cand == "" {
			return false
		}
		want = append(want, cand)
	}
	wantNorm := sortedNormalizedDecisionPaths(want)
	if len(wantNorm) == 0 {
		return false
	}
	return slices.Equal(have, wantNorm)
}

func applyBackfillCollabToGraph(
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	bundle backfillCollabBundle,
) {
	if sb == nil || graph == nil {
		return
	}
	now := time.Now().UTC()
	validDecisionNodeIDs := make(map[string]struct{}, len(bundle.decisions))
	for _, entry := range bundle.decisions {
		auditID := strings.TrimSpace(entry.record.AuditID)
		decID := strings.TrimSpace(entry.record.ID)
		if auditID == "" || decID == "" {
			continue
		}
		nodeID := fmt.Sprintf("decision:%s:%s", auditID, decID)
		safePaths, pathsOK := resolveDecisionCandidatePathsStrict(sb, entry.candidatePaths)
		if !entry.validDigest || !entry.record.Outcome.IsValid() || !pathsOK {
			removeGraphNodeAndIncidentEdges(graph, nodeID)
			continue
		}
		if existing, ok := graph.Nodes[nodeID]; ok && existing.Kind == types.NodeDecision &&
			existing.Metadata["record_digest"] == strings.TrimSpace(entry.record.RecordDigest) &&
			existing.Metadata["digest_kind"] == intel.DigestKindStoredRecord &&
			existing.Metadata["outcome"] == strings.TrimSpace(string(entry.record.Outcome)) &&
			decisionNodeHasCompleteProvenance(existing, entry.record) &&
			slices.Equal(sortedNormalizedDecisionPaths(existing.SourcePaths), safePaths) {
			validDecisionNodeIDs[nodeID] = struct{}{}
			continue
		}
		if intel.UpsertDecisionInGraph(graph, sb, entry.record, entry.candidatePaths, now) {
			validDecisionNodeIDs[nodeID] = struct{}{}
		} else {
			removeGraphNodeAndIncidentEdges(graph, nodeID)
		}
	}
	if len(bundle.authoritativeAuditIDs) > 0 {
		var staleDecisionNodeIDs []string
		for nodeID, n := range graph.Nodes {
			if n.Kind != types.NodeDecision {
				continue
			}
			aid := strings.TrimSpace(n.Metadata["source_audit_id"])
			if _, isAuthAudit := bundle.authoritativeAuditIDs[aid]; !isAuthAudit {
				continue
			}
			if _, stillValid := validDecisionNodeIDs[nodeID]; !stillValid {
				staleDecisionNodeIDs = append(staleDecisionNodeIDs, nodeID)
			}
		}
		for _, nodeID := range staleDecisionNodeIDs {
			removeGraphNodeAndIncidentEdges(graph, nodeID)
		}
	}
	for _, entry := range bundle.findings {
		nodeID := fmt.Sprintf("finding:%s:%s", strings.TrimSpace(entry.auditID), strings.TrimSpace(entry.enrichment.FindingID))
		if existing, ok := graph.Nodes[nodeID]; ok && existing.Kind == types.NodeFinding &&
			existing.Metadata["status"] == string(entry.enrichment.Status) &&
			existing.Metadata["validation_state"] == string(entry.enrichment.ValidationState) {
			continue
		}
		intel.UpsertFindingInGraph(graph, sb, entry.auditID, entry.enrichment, entry.candidatePaths, now)
	}
	for _, entry := range bundle.tasks {
		nodeID := fmt.Sprintf("task:%s:%s", strings.TrimSpace(entry.auditID), strings.TrimSpace(entry.task.ID))
		if existing, ok := graph.Nodes[nodeID]; ok && existing.Kind == types.NodeTask &&
			existing.Metadata["revision"] == fmt.Sprintf("%d", entry.task.Revision) &&
			existing.Metadata["status"] == string(entry.task.Status) {
			continue
		}
		intel.UpsertTaskInGraph(graph, sb, entry.auditID, entry.task, entry.candidatePaths, now)
	}
}

type gitCodeChangeSnapshot struct {
	available      bool
	headSHA        string
	headFullSHA    string
	branch         string
	committedPaths []string
	dirtyPaths     []string
}

func collectGitCodeChangeSnapshot(ctx context.Context, sb *sandbox.Sandbox) gitCodeChangeSnapshot {
	if sb == nil {
		return gitCodeChangeSnapshot{}
	}
	headSHA, headFullSHA, branch, committedPaths, dirtyPaths, ok := sb.RecentCodeChangeSnapshot(ctx)
	if !ok {
		return gitCodeChangeSnapshot{}
	}
	return gitCodeChangeSnapshot{
		available:      true,
		headSHA:        headSHA,
		headFullSHA:    headFullSHA,
		branch:         branch,
		committedPaths: committedPaths,
		dirtyPaths:     dirtyPaths,
	}
}

func applyGitCodeChangeSnapshotToGraph(
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	snap gitCodeChangeSnapshot,
) {
	if sb == nil || graph == nil || !snap.available {
		return
	}
	now := time.Now().UTC()
	if len(snap.committedPaths) > 0 {
		label := fmt.Sprintf("Git HEAD %s", snap.headSHA)
		if snap.branch != "" {
			label = fmt.Sprintf("Git HEAD %s (%s)", snap.headSHA, snap.branch)
		}
		intel.UpsertGitCommitInGraph(graph, sb, snap.headFullSHA, snap.headSHA, label, snap.committedPaths, snap.dirtyPaths, now)
	}
	if len(snap.dirtyPaths) > 0 {
		label := fmt.Sprintf("Working tree changes (%s)", snap.headSHA)
		if snap.branch != "" {
			label = fmt.Sprintf("Working tree changes on %s (%s)", snap.branch, snap.headSHA)
		}
		intel.UpsertCodeChangeInGraph(graph, sb, "worktree:"+snap.headSHA, "git_working_tree", label, snap.dirtyPaths, snap.headFullSHA, now)
	}
}

func missingBackfillDecisionsForGraph(
	graph *types.ProjectKnowledgeGraph,
	entries []backfillDecisionEntry,
) []backfillDecisionEntry {
	if graph == nil || len(entries) == 0 {
		return nil
	}
	var missing []backfillDecisionEntry
	for _, entry := range entries {
		if !entry.validDigest || len(entry.candidatePaths) == 0 {
			continue
		}
		auditID := strings.TrimSpace(entry.record.AuditID)
		decID := strings.TrimSpace(entry.record.ID)
		if auditID == "" || decID == "" {
			continue
		}
		nodeID := fmt.Sprintf("decision:%s:%s", auditID, decID)
		existing, exists := graph.Nodes[nodeID]
		if !exists || existing.Kind != types.NodeDecision {
			missing = append(missing, entry)
			continue
		}
		if wantDigest := strings.TrimSpace(entry.record.RecordDigest); wantDigest != "" && existing.Metadata["record_digest"] != wantDigest {
			missing = append(missing, entry)
			continue
		}
		if !decisionNodeHasCompleteProvenance(existing, entry.record) {
			missing = append(missing, entry)
		}
	}
	return missing
}

func decisionNodeHasCompleteProvenance(existing types.KnowledgeNode, rec types.DecisionRecord) bool {
	if existing.Metadata == nil {
		return false
	}
	prov := strings.TrimSpace(existing.Metadata["source_files_provenance"])
	if prov == "" {
		return false
	}
	if len(rec.ContractBaseline) > 0 {
		if prov != "decision_contract_baseline" {
			return false
		}
		if strings.TrimSpace(existing.Metadata["source_files_digest"]) == "" ||
			strings.TrimSpace(existing.Metadata["source_files_digest_paths"]) == "" {
			return false
		}
	}
	return true
}

// reconcileDecisionsAfterFirstGraphPublish re-checks for decisions committed concurrently
// between initial artifact-free backfill collection and the first CommitGraphCAS, merging any
// missing verified, deny-filtered decisions via bounded generation-checked CAS outside collab.lock.
func (ic *intelCoordinator) reconcileDecisionsAfterFirstGraphPublish(
	pol *config.ResolvedWorkspacePolicy,
	sb *sandbox.Sandbox,
	publishedRec *persistence.KnowledgeGraphRecord,
) *persistence.KnowledgeGraphRecord {
	if ic == nil || ic.knowledge == nil || pol == nil || sb == nil || publishedRec == nil || publishedRec.Graph == nil {
		return publishedRec
	}
	latestBackfill := ic.collectBackfillDecisionsArtifactFree(sb, pol.CanonicalWorkspace)
	if len(missingBackfillDecisionsForGraph(publishedRec.Graph, latestBackfill)) == 0 {
		return publishedRec
	}

	const maxAttempts = 3
	liveDigest := sb.DenyPolicyDigest()
	for attempt := 0; attempt < maxAttempts; attempt++ {
		rec, lerr := ic.knowledge.Load(pol.WorkspaceHash)
		if lerr != nil || rec == nil || rec.Graph == nil {
			return publishedRec
		}
		if rec.Graph.DenyPolicyDigest != liveDigest {
			return publishedRec
		}
		missing := missingBackfillDecisionsForGraph(rec.Graph, latestBackfill)
		if len(missing) == 0 {
			return rec
		}

		graphCopy := types.CloneProjectKnowledgeGraph(*rec.Graph)
		now := time.Now().UTC()
		appliedAny := false
		for _, entry := range missing {
			if intel.UpsertDecisionInGraph(&graphCopy, sb, entry.record, entry.candidatePaths, now) {
				appliedAny = true
			}
		}
		if !appliedAny {
			return rec
		}
		nextRec, cerr := ic.knowledge.CommitGraphCAS(pol.WorkspaceHash, pol.CanonicalWorkspace, rec.Generation, &graphCopy)
		if cerr == nil {
			return nextRec
		}
		if errors.Is(cerr, session.ErrKnowledgeGenerationMismatch) {
			continue
		}
		return publishedRec
	}
	return publishedRec
}

// loadCrossSessionRefsArtifactFree scans existing sessions and collaboration sidecars strictly
// read-only and artifact-free (ZERO .lock files created outside knowledge/), joins strictly by
// canonical WorkspacePath, verifies DecisionRecord digests via collab.VerifyDecisionDigest, and
// projects safe digest-bound references through intel.BuildCrossSessionRefs (F-007, F-010).
func (ic *intelCoordinator) loadCrossSessionRefsArtifactFree(
	sb *sandbox.Sandbox,
	canonicalWorkspace string,
) ([]types.CrossSessionRef, []string) {
	refs, _, _, warns := ic.loadCrossSessionRefsWithAuthoritativeDecisionsArtifactFree(sb, canonicalWorkspace)
	return refs, warns
}

func (ic *intelCoordinator) loadCrossSessionRefsWithAuthoritativeDecisionsArtifactFree(
	sb *sandbox.Sandbox,
	canonicalWorkspace string,
) ([]types.CrossSessionRef, map[string]struct{}, map[string]struct{}, []string) {
	csi := ic.loadCrossSessionIntelligenceArtifactFree(sb, canonicalWorkspace)
	return csi.refs, csi.authoritativeDecisionNodeIDs, csi.authoritativeAuditIDs, csi.warnings
}

func summarizeTaskExecutionOutcomes(sb *sandbox.Sandbox, task types.ImprovementTask) (outcome string, rollbackCount int, lastAttemptID string, lastFailureSummary string) {
	seenAttempt := map[string]bool{}
	var latest *types.TaskExecutionAttempt
	var latestFailed *types.TaskExecutionAttempt
	inspect := func(att types.TaskExecutionAttempt) {
		if att.AttemptID != "" {
			if seenAttempt[att.AttemptID] {
				return
			}
			seenAttempt[att.AttemptID] = true
		}
		if att.Status == types.TaskExecRolledBack || att.Status == types.TaskExecRollbackConflict ||
			(att.PromotionIntent != nil && (att.PromotionIntent.Status == types.PromotionIntentRolledBack || att.PromotionIntent.Status == types.PromotionIntentRollbackConflict)) {
			rollbackCount++
		}
		if latest == nil || att.UpdatedAt.After(latest.UpdatedAt) || (att.UpdatedAt.Equal(latest.UpdatedAt) && att.StartedAt.After(latest.StartedAt)) {
			cp := att
			latest = &cp
		}
		if attemptHasFailureDetail(att) {
			if latestFailed == nil || att.UpdatedAt.After(latestFailed.UpdatedAt) || (att.UpdatedAt.Equal(latestFailed.UpdatedAt) && att.StartedAt.After(latestFailed.StartedAt)) {
				cp := att
				latestFailed = &cp
			}
		}
	}
	for _, h := range task.ExecutionHistory {
		inspect(h)
	}
	if task.ActiveExecution != nil {
		inspect(*task.ActiveExecution)
	}
	lastFailureSummary = extractTaskLastFailureSummary(sb, task, latestFailed, latest)
	if task.ActiveExecution != nil && task.ActiveExecution.Status == types.TaskExecRollbackConflict {
		return string(types.TaskExecRollbackConflict), rollbackCount, task.ActiveExecution.AttemptID, lastFailureSummary
	}
	if latest != nil {
		return string(latest.Status), rollbackCount, latest.AttemptID, lastFailureSummary
	}
	return "", rollbackCount, "", lastFailureSummary
}

func attemptHasFailureDetail(att types.TaskExecutionAttempt) bool {
	if strings.TrimSpace(att.LastError) != "" {
		return true
	}
	switch att.Status {
	case types.TaskExecFailed, types.TaskExecRolledBack, types.TaskExecRollbackConflict, types.TaskExecPromotionInterrupted:
		return true
	}
	for _, cr := range att.CommandResults {
		if cr.Status != "executed" || cr.ExitCode != 0 {
			return true
		}
	}
	return false
}

func extractTaskLastFailureSummary(
	sb *sandbox.Sandbox,
	task types.ImprovementTask,
	latestFailed *types.TaskExecutionAttempt,
	latest *types.TaskExecutionAttempt,
) string {
	var parts []string
	att := latestFailed
	if att == nil {
		att = latest
	}
	if att != nil {
		if msg := sanitizeCrossSessionTextArtifactFree(sb, att.LastError, 180); msg != "" {
			parts = append(parts, msg)
		}
		for i := len(att.CommandResults) - 1; i >= 0; i-- {
			cr := att.CommandResults[i]
			if cr.Status != "executed" || cr.ExitCode != 0 {
				cmdDesc := strings.TrimSpace(cr.CommandID)
				if cmdDesc == "" {
					cmdDesc = "command"
				}
				detail := strings.TrimSpace(cr.Reason)
				if detail == "" {
					detail = strings.TrimSpace(cr.Output)
				}
				if detail != "" {
					if len(detail) > 120 {
						detail = detail[len(detail)-120:]
					}
					detail = sanitizeCrossSessionTextArtifactFree(sb, detail, 120)
				}
				if detail != "" {
					parts = append(parts, fmt.Sprintf("%s failed (exit=%d): %s", cmdDesc, cr.ExitCode, detail))
				} else {
					parts = append(parts, fmt.Sprintf("%s failed (status=%s, exit=%d)", cmdDesc, cr.Status, cr.ExitCode))
				}
				break
			}
		}
	}
	if len(parts) == 0 {
		if dr := sanitizeCrossSessionTextArtifactFree(sb, task.DriftReason, 180); dr != "" {
			parts = append(parts, dr)
		} else {
			for i := len(task.History) - 1; i >= 0; i-- {
				tr := task.History[i]
				if tr.ToStatus == types.TaskRegressed || tr.ToStatus == types.TaskReReviewPending {
					if r := sanitizeCrossSessionTextArtifactFree(sb, tr.Reason, 180); r != "" {
						parts = append(parts, r)
						break
					}
				}
			}
		}
	}
	return sanitizeCrossSessionTextArtifactFree(sb, strings.Join(parts, "; "), 240)
}

func sanitizeCrossSessionTextArtifactFree(sb *sandbox.Sandbox, raw string, maxLen int) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	redacted, _ := sandbox.RedactSecrets(trimmed)
	if sb != nil && textMentionsDeniedPath(sb, redacted, nil) {
		return ""
	}
	fields := strings.Fields(redacted)
	if len(fields) == 0 {
		return ""
	}
	out := strings.Join(fields, " ")
	if maxLen > 0 && len(out) > maxLen {
		if maxLen > 3 {
			return out[:maxLen-3] + "..."
		}
		return out[:maxLen]
	}
	return out
}

func sanitizeStringMapArtifactFree(sb *sandbox.Sandbox, m map[string]string, maxValLen int) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		sk := sanitizeCrossSessionTextArtifactFree(sb, k, 200)
		sv := sanitizeCrossSessionTextArtifactFree(sb, m[k], maxValLen)
		if sk != "" && sv != "" {
			out[sk] = sv
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func lookupAcceptedRecommendationReasonArtifactFree(
	sb *sandbox.Sandbox,
	reasons map[string]string,
	solKey string,
	acceptedRecs []string,
) string {
	if len(reasons) == 0 {
		return ""
	}
	normKey := func(s string) string {
		fields := strings.Fields(strings.ToLower(strings.TrimSpace(s)))
		return strings.TrimRight(strings.Join(fields, " "), ".:;")
	}
	tryKey := func(target string) string {
		t := strings.TrimSpace(target)
		if t == "" {
			return ""
		}
		if direct := strings.TrimSpace(reasons[t]); direct != "" {
			return sanitizeCrossSessionTextArtifactFree(sb, direct, 240)
		}
		keys := make([]string, 0, len(reasons))
		for k := range reasons {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		nt := normKey(t)
		for _, k := range keys {
			if strings.EqualFold(strings.TrimSpace(k), t) || (nt != "" && normKey(k) == nt) {
				if v := sanitizeCrossSessionTextArtifactFree(sb, reasons[k], 240); v != "" {
					return v
				}
			}
		}
		return ""
	}
	if got := tryKey(solKey); got != "" {
		return got
	}
	for _, alt := range acceptedRecs {
		if got := tryKey(alt); got != "" {
			return got
		}
	}
	if len(reasons) == 1 && len(acceptedRecs) == 1 {
		for _, v := range reasons {
			if got := sanitizeCrossSessionTextArtifactFree(sb, v, 240); got != "" {
				return got
			}
		}
	}
	return ""
}

type pendingCrossDecision struct {
	auditID string
	dec     types.DecisionRecord
	paths   []string
}

type taskWithAudit struct {
	auditID string
	task    types.ImprovementTask
}

type baselineDriftProjection struct {
	driftCount          int
	unimplementedItems  []string
	improvementItems    []types.ImprovementItem
	warnings            []string
}

type crossSessionIntelligence struct {
	refs                         []types.CrossSessionRef
	rejectionMemory              []types.RejectionMemoryEntry
	acceptedMemory               []types.AcceptedMemoryEntry
	historicalTradeoffs          []types.HistoricalTradeoffSummary
	baselineDriftCount           int
	unimplementedBaselineReqs    []string
	baselineDriftItems           []types.ImprovementItem
	authoritativeDecisionNodeIDs map[string]struct{}
	authoritativeAuditIDs        map[string]struct{}
	warnings                     []string
}

func taskMatchesDecisionSolution(ta taskWithAudit, decAuditID, decID, solKey string, acceptedCount int) bool {
	t := ta.task
	tDecID := strings.TrimSpace(t.DecisionID)
	if len(t.AcceptedSolutionKeys) > 0 {
		if tDecID != decID && !(tDecID == "" && ta.auditID == decAuditID) {
			return false
		}
		for _, rawKey := range t.AcceptedSolutionKeys {
			if strings.TrimSpace(rawKey) == solKey {
				return true
			}
		}
		return false
	}
	return acceptedCount == 1 && tDecID == decID
}

func collectSafeTaskPathsForMemory(sb *sandbox.Sandbox, basePaths, affectedFiles []string) []string {
	seen := make(map[string]struct{}, len(basePaths)+len(affectedFiles))
	var out []string
	addSafe := func(norm string) {
		norm = strings.TrimPrefix(path.Clean(filepath.ToSlash(strings.TrimSpace(norm))), "./")
		if norm == "" || norm == "." || (sb != nil && sb.IsSensitivePath(norm)) {
			return
		}
		if _, dup := seen[norm]; dup {
			return
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	for _, p := range basePaths {
		addSafe(p)
	}
	if sb != nil {
		for _, af := range affectedFiles {
			cand := intel.ParseCitationPath(af)
			if cand == "" {
				continue
			}
			_, relSlash, _, err := pathutil.ResolveWorkspacePath(cand, sb.Root(), true)
			if err != nil {
				continue
			}
			addSafe(relSlash)
		}
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

func isLeaseQuarantinedForMemory(lease *types.WorkspaceExecutionLease) bool {
	if lease == nil {
		return false
	}
	if lease.Status == types.WorkspaceLeaseQuarantined {
		return true
	}
	if lease.PromotionIntent != nil {
		switch lease.PromotionIntent.Status {
		case types.PromotionIntentInterrupted, types.PromotionIntentRollbackConflict, types.PromotionIntentRolledBack:
			return true
		}
	}
	return false
}

func contractBaselineAllowedBySandbox(sb *sandbox.Sandbox, contractBaseline []types.DecisionContractSignature) bool {
	if len(contractBaseline) == 0 {
		return true
	}
	if sb == nil {
		return false
	}
	for _, base := range contractBaseline {
		norm := normalizeRelSlash(base.Path)
		if norm == "" || norm == "." || sb.IsSensitivePath(norm) || pathResolvesSensitive(sb, norm) {
			return false
		}
	}
	return true
}

func computeCitedEvidenceDigest(sb *sandbox.Sandbox, contractBaseline []types.DecisionContractSignature) (string, bool) {
	if sb == nil || len(contractBaseline) == 0 {
		return "", false
	}
	seen := make(map[string]struct{}, len(contractBaseline))
	paths := make([]string, 0, len(contractBaseline))
	for _, base := range contractBaseline {
		norm := normalizeRelSlash(base.Path)
		if norm == "" || norm == "." || sb.IsSensitivePath(norm) || pathResolvesSensitive(sb, norm) {
			return "", false
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		paths = append(paths, norm)
	}
	if len(paths) == 0 {
		return "", false
	}
	sort.Strings(paths)
	h := sha256.New()
	for _, p := range paths {
		_, fileSHA, _, _, err := sb.ReadWorkspaceBytes(p)
		if err != nil {
			return "", false
		}
		_, _ = fmt.Fprintf(h, "%s\x00%s\n", p, fileSHA)
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

func hasMatchingVerifiedWorkspaceProof(
	sb *sandbox.Sandbox,
	t types.ImprovementTask,
	dec types.DecisionRecord,
	liveFPv2 string,
	liveCodeInvSHA string,
) bool {
	if t.Status != types.TaskVerified || t.DriftDetected {
		return false
	}
	return hasMatchingVerifiedWorkspaceProofAtRev(sb, t, t.Revision, false, dec, liveFPv2, liveCodeInvSHA)
}

func hasMatchingVerifiedWorkspaceProofAtRev(
	sb *sandbox.Sandbox,
	t types.ImprovementTask,
	verifiedRev uint64,
	allowDocDriftReReviewPending bool,
	dec types.DecisionRecord,
	liveFPv2 string,
	liveCodeInvSHA string,
) bool {
	if allowDocDriftReReviewPending {
		if len(t.AffectedFiles) != 0 || t.Status != types.TaskReReviewPending || !t.DriftDetected || verifiedRev == 0 {
			return false
		}
	} else {
		if t.Status != types.TaskVerified || t.DriftDetected {
			return false
		}
		if verifiedRev == 0 {
			verifiedRev = t.Revision
		}
	}
	if snapFmt := strings.TrimSpace(t.ImplementedSnapshotFormat); snapFmt != "" && !isNativeV2SnapshotFormat(snapFmt) {
		return false
	}
	// F-002: even on the exact full-snapshot fast path, fail closed if any path in ContractBaseline
	// is now denied by current sandbox policy so policy-tightened citations cannot verify freshness.
	if !contractBaselineAllowedBySandbox(sb, dec.ContractBaseline) {
		return false
	}

	proofMatchesRev := func(p types.TaskVerificationProof) bool {
		if !p.ServerObserved {
			return false
		}
		if verifiedRev > 0 && p.TaskRevision != verifiedRev {
			return false
		}
		return true
	}

	// Fast path: exact full v2: workspace snapshot match on current verified task revision.
	liveFPv2 = strings.TrimSpace(liveFPv2)
	if !allowDocDriftReReviewPending && liveFPv2 != "" && sandbox.IsV2WorkspaceFingerprint(liveFPv2) {
		for _, p := range t.VerificationProofs {
			if !proofMatchesRev(p) {
				continue
			}
			if p.Kind != "commit_live_recheck" && p.Kind != "workspace_live_recheck" {
				continue
			}
			snapSHA := strings.TrimSpace(p.SnapshotSHA)
			if snapSHA != "" && sandbox.IsV2WorkspaceFingerprint(snapSHA) && snapSHA == liveFPv2 {
				return true
			}
		}
	}

	// Doc-drift-tolerant path: verify verifiedRev code_inventory_recheck AND cited_evidence_recheck
	// (when ContractBaseline is non-empty) against live disk bytes (failing closed on missing/unreadable/sensitive paths).
	liveCodeInvSHA = strings.TrimSpace(liveCodeInvSHA)
	if liveCodeInvSHA == "" {
		return false
	}
	hasMatchingCodeInv := false
	hasMatchingCitedEvidence := len(dec.ContractBaseline) == 0
	var liveCitedDigest string
	var liveCitedChecked bool
	for _, p := range t.VerificationProofs {
		if !proofMatchesRev(p) {
			continue
		}
		switch p.Kind {
		case "code_inventory_recheck":
			if strings.TrimSpace(p.SnapshotSHA) == liveCodeInvSHA {
				hasMatchingCodeInv = true
			}
		case "cited_evidence_recheck":
			if len(dec.ContractBaseline) > 0 && !liveCitedChecked {
				digest, ok := computeCitedEvidenceDigest(sb, dec.ContractBaseline)
				liveCitedChecked = true
				if ok && digest != "" {
					liveCitedDigest = digest
				}
			}
			if len(dec.ContractBaseline) > 0 && liveCitedDigest != "" && strings.TrimSpace(p.SnapshotSHA) == liveCitedDigest {
				hasMatchingCitedEvidence = true
			}
		}
	}
	return hasMatchingCodeInv && hasMatchingCitedEvidence
}

func attemptEventTimestamp(att types.TaskExecutionAttempt) time.Time {
	if !att.UpdatedAt.IsZero() {
		return att.UpdatedAt
	}
	if att.CompletedAt != nil && !att.CompletedAt.IsZero() {
		return *att.CompletedAt
	}
	if !att.StartedAt.IsZero() {
		return att.StartedAt
	}
	if att.PromotionIntent != nil && !att.PromotionIntent.UpdatedAt.IsZero() {
		return att.PromotionIntent.UpdatedAt
	}
	return time.Time{}
}

func isTaskAttemptRollbackConflictOrInterrupted(att types.TaskExecutionAttempt) bool {
	switch att.Status {
	case types.TaskExecRolledBack, types.TaskExecRollbackConflict, types.TaskExecPromotionInterrupted:
		return true
	}
	if att.PromotionIntent != nil {
		switch att.PromotionIntent.Status {
		case types.PromotionIntentRolledBack, types.PromotionIntentRollbackConflict, types.PromotionIntentInterrupted:
			return true
		}
	}
	return false
}

func reasonIndicatesRollbackOrQuarantine(reason string) bool {
	low := strings.ToLower(strings.TrimSpace(reason))
	if low == "" {
		return false
	}
	return strings.Contains(low, "rolled back") ||
		strings.Contains(low, "rollback") ||
		strings.Contains(low, "quarantine")
}

func isWorkspaceWideDocDriftOnlyAfterVerified(t types.ImprovementTask) (uint64, time.Time, bool) {
	if len(t.AffectedFiles) != 0 {
		return 0, time.Time{}, false
	}
	if t.Status != types.TaskReReviewPending || !t.DriftDetected {
		return 0, time.Time{}, false
	}
	if strings.TrimSpace(t.ImplementedSnapshotSHA) == "" {
		return 0, time.Time{}, false
	}
	if snapFmt := strings.TrimSpace(t.ImplementedSnapshotFormat); snapFmt != "" && !isNativeV2SnapshotFormat(snapFmt) {
		return 0, time.Time{}, false
	}
	if len(t.History) < 2 {
		return 0, time.Time{}, false
	}
	lastTr := t.History[len(t.History)-1]
	prevTr := t.History[len(t.History)-2]
	if lastTr.FromStatus != types.TaskVerified || lastTr.ToStatus != types.TaskReReviewPending {
		return 0, time.Time{}, false
	}
	if lastTr.Actor != "server" || strings.TrimSpace(lastTr.SnapshotSHA) == "" {
		return 0, time.Time{}, false
	}
	if strings.TrimSpace(lastTr.Reason) == "" ||
		reasonIndicatesRollbackOrQuarantine(lastTr.Reason) ||
		reasonIndicatesRollbackOrQuarantine(t.DriftReason) {
		return 0, time.Time{}, false
	}
	if prevTr.ToStatus != types.TaskVerified || prevTr.Actor != "server" {
		return 0, time.Time{}, false
	}
	verifiedRev := prevTr.TaskRevision
	if verifiedRev == 0 || lastTr.TaskRevision != verifiedRev+1 || t.Revision != lastTr.TaskRevision {
		return 0, time.Time{}, false
	}
	verifiedTS := prevTr.RecordedAt
	if !lastTr.RecordedAt.IsZero() && !verifiedTS.IsZero() && lastTr.RecordedAt.Before(verifiedTS) {
		return 0, time.Time{}, false
	}
	if t.ActiveExecution != nil {
		ae := *t.ActiveExecution
		if ae.Status != types.TaskExecPromoted {
			return 0, time.Time{}, false
		}
		if ae.PromotionIntent != nil && ae.PromotionIntent.Status != "" && ae.PromotionIntent.Status != types.PromotionIntentCommitted {
			return 0, time.Time{}, false
		}
		if ae.TaskRevision > 0 && uint64(ae.TaskRevision) >= verifiedRev {
			return 0, time.Time{}, false
		}
		aeTS := attemptEventTimestamp(ae)
		if ae.TaskRevision == 0 && (verifiedTS.IsZero() || aeTS.IsZero() || aeTS.After(verifiedTS)) {
			return 0, time.Time{}, false
		}
		if !verifiedTS.IsZero() && !aeTS.IsZero() && aeTS.After(verifiedTS) {
			return 0, time.Time{}, false
		}
	}
	for _, att := range t.ExecutionHistory {
		if att.TaskRevision > 0 && uint64(att.TaskRevision) >= verifiedRev {
			return 0, time.Time{}, false
		}
		attTS := attemptEventTimestamp(att)
		if !verifiedTS.IsZero() && !attTS.IsZero() && attTS.After(verifiedTS) {
			return 0, time.Time{}, false
		}
		if isTaskAttemptRollbackConflictOrInterrupted(att) {
			if verifiedTS.IsZero() || attTS.IsZero() || !attTS.Before(verifiedTS) {
				return 0, time.Time{}, false
			}
		}
	}
	hasServerCodeInvProof := false
	for _, p := range t.VerificationProofs {
		if p.ServerObserved && p.TaskRevision == verifiedRev && p.Kind == "code_inventory_recheck" && strings.TrimSpace(p.SnapshotSHA) != "" {
			hasServerCodeInvProof = true
			break
		}
	}
	if !hasServerCodeInvProof {
		return 0, time.Time{}, false
	}
	return verifiedRev, verifiedTS, true
}

func safeTaskDriftReasonForMemory(sb *sandbox.Sandbox, t types.ImprovementTask) string {
	reason := strings.TrimSpace(t.DriftReason)
	if reason == "" && len(t.History) > 0 {
		reason = strings.TrimSpace(t.History[len(t.History)-1].Reason)
	}
	if reason != "" && sb != nil && textMentionsDeniedPath(sb, reason, nil) {
		reason = ""
	}
	if reason == "" {
		return fmt.Sprintf("task %s workspace snapshot drifted since verification", t.ID)
	}
	return reason
}

func buildAcceptedMemoryEntryForSolution(
	sb *sandbox.Sandbox,
	ref types.CrossSessionRef,
	dec types.DecisionRecord,
	fresh types.DecisionFreshnessStatus,
	solKey string,
	acceptedCount int,
	allTasks []taskWithAudit,
	activeLease *types.WorkspaceExecutionLease,
	liveFPv2 string,
	liveCodeInvSHA string,
) types.AcceptedMemoryEntry {
	var linked []taskWithAudit
	for _, ta := range allTasks {
		if taskMatchesDecisionSolution(ta, ref.SourceAuditID, dec.ID, solKey, acceptedCount) {
			linked = append(linked, ta)
		}
	}

	sort.Slice(linked, func(i, j int) bool {
		ti, tj := linked[i].task, linked[j].task
		ui, uj := ti.UpdatedAt, tj.UpdatedAt
		if ui.IsZero() {
			ui = ti.CreatedAt
		}
		if uj.IsZero() {
			uj = tj.CreatedAt
		}
		if !ui.Equal(uj) {
			return ui.Before(uj)
		}
		if !ti.CreatedAt.Equal(tj.CreatedAt) {
			return ti.CreatedAt.Before(tj.CreatedAt)
		}
		if ti.Revision != tj.Revision {
			return ti.Revision < tj.Revision
		}
		if linked[i].auditID != linked[j].auditID {
			return linked[i].auditID < linked[j].auditID
		}
		return ti.ID < tj.ID
	})

	type solutionOutcomeEvent struct {
		ts       time.Time
		taskIdx  int
		seq      int
		reverted bool
		reason   string
	}
	var events []solutionOutcomeEvent
	var taskIDs []string
	seenTaskIDs := map[string]struct{}{}
	latestTaskStatus := ""
	safePaths := collectSafeTaskPathsForMemory(sb, ref.SafePaths, nil)
	leaseQuarantined := isLeaseQuarantinedForMemory(activeLease)
	docDriftVerifiedRevByTaskIdx := map[int]uint64{}

	for taskIdx, ta := range linked {
		t := ta.task
		if tid := strings.TrimSpace(t.ID); tid != "" {
			if _, dup := seenTaskIDs[tid]; !dup {
				seenTaskIDs[tid] = struct{}{}
				taskIDs = append(taskIDs, tid)
			}
		}
		latestTaskStatus = string(t.Status)
		safePaths = collectSafeTaskPathsForMemory(sb, safePaths, t.AffectedFiles)

		// Collect unique attempts in chronological execution order, preferring ActiveExecution
		// when AttemptID appears in both ExecutionHistory and ActiveExecution.
		var attempts []types.TaskExecutionAttempt
		attIdxByID := map[string]int{}
		for _, h := range t.ExecutionHistory {
			aid := strings.TrimSpace(h.AttemptID)
			if aid != "" {
				if prevIdx, exists := attIdxByID[aid]; exists {
					attempts[prevIdx] = h
					continue
				}
				attIdxByID[aid] = len(attempts)
			}
			attempts = append(attempts, h)
		}
		if t.ActiveExecution != nil {
			aid := strings.TrimSpace(t.ActiveExecution.AttemptID)
			if aid != "" {
				if prevIdx, exists := attIdxByID[aid]; exists {
					attempts[prevIdx] = *t.ActiveExecution
				} else {
					attIdxByID[aid] = len(attempts)
					attempts = append(attempts, *t.ActiveExecution)
				}
			} else {
				attempts = append(attempts, *t.ActiveExecution)
			}
		}

		for attIdx, att := range attempts {
			attTS := att.UpdatedAt
			if attTS.IsZero() && att.CompletedAt != nil {
				attTS = *att.CompletedAt
			}
			if attTS.IsZero() {
				attTS = att.StartedAt
			}
			if attTS.IsZero() && att.PromotionIntent != nil {
				attTS = att.PromotionIntent.UpdatedAt
			}
			if attTS.IsZero() {
				attTS = t.UpdatedAt
			}
			switch {
			case att.Status == types.TaskExecRollbackConflict ||
				(att.PromotionIntent != nil && att.PromotionIntent.Status == types.PromotionIntentRollbackConflict):
				events = append(events, solutionOutcomeEvent{
					ts:       attTS,
					taskIdx:  taskIdx,
					seq:      attIdx,
					reverted: true,
					reason:   fmt.Sprintf("task %s attempt %s recorded ROLLBACK_CONFLICT", t.ID, att.AttemptID),
				})
			case att.Status == types.TaskExecPromotionInterrupted ||
				(att.PromotionIntent != nil && att.PromotionIntent.Status == types.PromotionIntentInterrupted):
				events = append(events, solutionOutcomeEvent{
					ts:       attTS,
					taskIdx:  taskIdx,
					seq:      attIdx,
					reverted: true,
					reason:   fmt.Sprintf("task %s attempt %s promotion interrupted (quarantined)", t.ID, att.AttemptID),
				})
			case att.Status == types.TaskExecRolledBack ||
				(att.PromotionIntent != nil && att.PromotionIntent.Status == types.PromotionIntentRolledBack):
				events = append(events, solutionOutcomeEvent{
					ts:       attTS,
					taskIdx:  taskIdx,
					seq:      attIdx,
					reverted: true,
					reason:   fmt.Sprintf("task %s attempt %s rolled back", t.ID, att.AttemptID),
				})
			}
		}

		docDriftVerifiedRev, docDriftVerifiedTS, docDriftOnly := isWorkspaceWideDocDriftOnlyAfterVerified(t)
		docDriftLeaseQuarantined := leaseQuarantined && activeLease != nil && activeLease.AuditID == ta.auditID && activeLease.TaskID == t.ID
		docDriftProofMatches := docDriftOnly &&
			!docDriftLeaseQuarantined &&
			fresh.SupersededBy == "" &&
			hasMatchingVerifiedWorkspaceProofAtRev(sb, t, docDriftVerifiedRev, true, dec, liveFPv2, liveCodeInvSHA)

		sawHistoryVerified := false
		sawHistoryRegressed := false
		for hIdx, tr := range t.History {
			trTS := tr.RecordedAt
			if trTS.IsZero() {
				trTS = t.UpdatedAt
			}
			switch tr.ToStatus {
			case types.TaskRegressed:
				sawHistoryRegressed = true
				reason := strings.TrimSpace(tr.Reason)
				if reason == "" {
					reason = strings.TrimSpace(t.DriftReason)
				}
				if reason != "" && sb != nil && textMentionsDeniedPath(sb, reason, nil) {
					reason = ""
				}
				if reason == "" {
					reason = fmt.Sprintf("task %s regressed after verification", t.ID)
				}
				events = append(events, solutionOutcomeEvent{
					ts:       trTS,
					taskIdx:  taskIdx,
					seq:      len(attempts) + hIdx,
					reverted: true,
					reason:   reason,
				})
			case types.TaskVerified:
				if t.Status == types.TaskVerified && !t.DriftDetected {
					sawHistoryVerified = true
					events = append(events, solutionOutcomeEvent{
						ts:       trTS,
						taskIdx:  taskIdx,
						seq:      len(attempts) + hIdx,
						reverted: false,
					})
				} else if docDriftProofMatches && hIdx == len(t.History)-2 && tr.TaskRevision == docDriftVerifiedRev {
					sawHistoryVerified = true
					verifiedTS := docDriftVerifiedTS
					if verifiedTS.IsZero() {
						verifiedTS = trTS
					}
					events = append(events, solutionOutcomeEvent{
						ts:       verifiedTS,
						taskIdx:  taskIdx,
						seq:      len(attempts) + hIdx,
						reverted: false,
					})
					docDriftVerifiedRevByTaskIdx[taskIdx] = docDriftVerifiedRev
				}
			}
		}
		if t.Status == types.TaskVerified && !t.DriftDetected && !sawHistoryVerified {
			events = append(events, solutionOutcomeEvent{
				ts:       t.UpdatedAt,
				taskIdx:  taskIdx,
				seq:      len(attempts) + len(t.History) + 1,
				reverted: false,
			})
		}
		if (t.Status == types.TaskReReviewPending || t.Status == types.TaskVerified) && t.DriftDetected && !docDriftProofMatches {
			driftTS := t.UpdatedAt
			if len(t.History) > 0 && !t.History[len(t.History)-1].RecordedAt.IsZero() {
				driftTS = t.History[len(t.History)-1].RecordedAt
			}
			events = append(events, solutionOutcomeEvent{
				ts:       driftTS,
				taskIdx:  taskIdx,
				seq:      len(attempts) + len(t.History) + 1,
				reverted: true,
				reason:   safeTaskDriftReasonForMemory(sb, t),
			})
		}
		if t.Status == types.TaskRegressed && !sawHistoryRegressed {
			reason := strings.TrimSpace(t.DriftReason)
			if reason != "" && sb != nil && textMentionsDeniedPath(sb, reason, nil) {
				reason = ""
			}
			if reason == "" {
				reason = fmt.Sprintf("task %s regressed", t.ID)
			}
			events = append(events, solutionOutcomeEvent{
				ts:       t.UpdatedAt,
				taskIdx:  taskIdx,
				seq:      len(attempts) + len(t.History) + 1,
				reverted: true,
				reason:   reason,
			})
		}

		if leaseQuarantined && activeLease.AuditID == ta.auditID && activeLease.TaskID == t.ID {
			var leaseTS time.Time
			if activeLease.PromotionIntent != nil && !activeLease.PromotionIntent.UpdatedAt.IsZero() {
				leaseTS = activeLease.PromotionIntent.UpdatedAt
			} else if !activeLease.HeartbeatAt.IsZero() {
				leaseTS = activeLease.HeartbeatAt
			} else {
				leaseTS = activeLease.AcquiredAt
			}
			reason := strings.TrimSpace(activeLease.QuarantinedReason)
			if reason == "" {
				reason = fmt.Sprintf("task %s workspace promotion quarantined", t.ID)
			}
			events = append(events, solutionOutcomeEvent{
				ts:       leaseTS,
				taskIdx:  taskIdx,
				seq:      len(attempts) + len(t.History) + 2,
				reverted: true,
				reason:   reason,
			})
		}
	}

	sort.Strings(taskIDs)
	sort.Slice(events, func(i, j int) bool {
		if !events[i].ts.Equal(events[j].ts) {
			return events[i].ts.Before(events[j].ts)
		}
		if events[i].taskIdx != events[j].taskIdx {
			return events[i].taskIdx < events[j].taskIdx
		}
		return events[i].seq < events[j].seq
	})

	reverted := false
	revertedReason := ""
	var latestVerifiedTask *types.ImprovementTask
	latestVerifiedProofRev := uint64(0)
	latestVerifiedAllowDocDrift := false
	if len(events) > 0 {
		last := events[len(events)-1]
		reverted = last.reverted
		revertedReason = last.reason
		if !reverted && last.taskIdx >= 0 && last.taskIdx < len(linked) {
			cand := linked[last.taskIdx].task
			if cand.Status == types.TaskVerified && !cand.DriftDetected {
				latestVerifiedTask = &cand
				latestVerifiedProofRev = cand.Revision
				latestVerifiedAllowDocDrift = false
			} else if rev, ok := docDriftVerifiedRevByTaskIdx[last.taskIdx]; ok {
				latestVerifiedTask = &cand
				latestVerifiedProofRev = rev
				latestVerifiedAllowDocDrift = true
			}
		}
	}

	stale := fresh.Stale
	staleReason := fresh.StaleReason
	contractChanged := fresh.ContractChanged
	freshnessVerified := fresh.FreshnessVerified
	if !contractBaselineAllowedBySandbox(sb, dec.ContractBaseline) {
		freshnessVerified = false
		stale = true
		if staleReason == "" {
			staleReason = "contract_citation_policy_denied"
		}
	} else if !reverted &&
		latestVerifiedTask != nil &&
		fresh.SupersededBy == "" &&
		(fresh.RequirementComparison == "unchanged" || !dec.RequirementBaselineCaptured) &&
		!fresh.RequirementsChanged &&
		hasMatchingVerifiedWorkspaceProofAtRev(sb, *latestVerifiedTask, latestVerifiedProofRev, latestVerifiedAllowDocDrift, dec, liveFPv2, liveCodeInvSHA) {
		freshnessVerified = true
		stale = false
		staleReason = ""
		contractChanged = false
	}

	return types.AcceptedMemoryEntry{
		DecisionID:              dec.ID,
		Outcome:                 string(dec.Outcome),
		SafePaths:               safePaths,
		AcceptedRecommendations: []string{solKey},
		Rationale:               sanitizeCrossSessionTextArtifactFree(sb, dec.Rationale, 320),
		AcceptanceReason:        lookupAcceptedRecommendationReasonArtifactFree(sb, dec.AcceptedRecommendationReasons, solKey, dec.AcceptedRecommendations),
		TaskIDs:                 taskIDs,
		LatestTaskStatus:        latestTaskStatus,
		Reverted:                reverted,
		RevertedReason:          revertedReason,
		Stale:                   stale,
		StaleReason:             staleReason,
		ContractChanged:         contractChanged,
		RequirementsChanged:     fresh.RequirementsChanged,
		SupersededBy:            fresh.SupersededBy,
		FreshnessVerified:       freshnessVerified,
	}
}

func (ic *intelCoordinator) loadCrossSessionIntelligenceArtifactFree(
	sb *sandbox.Sandbox,
	canonicalWorkspace string,
) crossSessionIntelligence {
	if ic == nil || ic.store == nil || ic.collab == nil || sb == nil {
		return crossSessionIntelligence{}
	}

	auditIDs, err := ic.store.ListAuditIDsArtifactFree()
	var listWarns []string
	if err != nil {
		listWarns = append(listWarns, fmt.Sprintf("failed to list prior audit sessions artifact-free: %v", err))
		auditIDs = nil
	}

	liveFPv2 := ""
	if fp, herr := sb.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true}); herr == nil {
		liveFPv2 = strings.TrimSpace(fp)
	}
	var liveReqBaseline []types.DecisionContractSignature
	var liveReqCaptured bool
	if rb, rerr := intel.CollectRequirementBaseline(sb, transport.DefaultProjectMaxFiles); rerr == nil {
		liveReqBaseline = rb
		liveReqCaptured = true
	}
	liveCodeInvSHA := ""
	if sha, complete, cerr := intel.ComputeCodeInventorySHA256(sb, transport.DefaultProjectMaxFiles); cerr == nil && complete {
		liveCodeInvSHA = strings.TrimSpace(sha)
	}

	var activeLease *types.WorkspaceExecutionLease
	if _, wsHash, werr := config.WorkspaceIdentity(canonicalWorkspace); werr == nil && wsHash != "" {
		leaseStore := session.NewExecutionLeaseStore(ic.effectiveSessionsDir())
		if lease, lerr := leaseStore.LoadLeaseArtifactFree(wsHash); lerr == nil && lease != nil {
			activeLease = lease
		}
	}

	var rawRecords []intel.RawCrossSessionRecord
	var pendingDecisions []pendingCrossDecision
	var allVerifiedDecisions []types.DecisionRecord
	var allTasks []taskWithAudit
	var embeddedBaselines []types.AnalysisBaseline
	authoritativeDecisionNodeIDs := map[string]struct{}{}
	authoritativeAuditIDs := map[string]struct{}{}
	for _, aid := range auditIDs {
		sess, serr := ic.store.LoadArtifactFree(aid)
		if serr != nil || sess == nil {
			continue
		}
		sessWS := canonicalizeSessionWorkspacePath(session.ResolveSessionWorkspace(sess))
		if !sameCanonicalWorkspace(sessWS, canonicalWorkspace) {
			continue
		}

		cs, cerr := ic.collab.LoadArtifactFree(aid)
		if cerr != nil || cs == nil {
			continue
		}
		authoritativeAuditIDs[aid] = struct{}{}
		for _, eb := range cs.Baselines {
			embeddedBaselines = append(embeddedBaselines, types.CloneAnalysisBaseline(eb))
		}

		evByID, evPathsByFinding := buildCollabEvidenceLookup(cs)
		sessLocByFindingID := collectSessionFindingLocations(sess)

		// Collect FindingEnrichment records in deterministic canonical ID order.
		enrKeys := make([]string, 0, len(cs.Enrichments))
		for k := range cs.Enrichments {
			enrKeys = append(enrKeys, k)
		}
		sort.Strings(enrKeys)

		for _, key := range enrKeys {
			enr := cs.Enrichments[key]
			fid := strings.TrimSpace(enr.FindingID)
			if fid == "" {
				continue
			}
			var paths []string
			paths = append(paths, enr.AffectedFiles...)
			if loc := strings.TrimSpace(enr.Lineage.ClaimLocation); loc != "" {
				paths = append(paths, loc)
			}
			paths = append(paths, resolveCollabEvidenceRefPaths(enr.EvidenceRefs, evByID, false)...)
			paths = append(paths, evPathsByFinding[fid]...)
			if rawID := strings.TrimSpace(enr.Lineage.RawID); rawID != "" && rawID != fid {
				paths = append(paths, evPathsByFinding[rawID]...)
			}
			if len(paths) == 0 {
				if loc := sessLocByFindingID[fid]; loc != "" {
					paths = append(paths, loc)
				} else if loc := sessLocByFindingID[strings.TrimSpace(enr.Lineage.RawID)]; loc != "" {
					paths = append(paths, loc)
				}
			}

			statusOrOutcome := string(enr.ValidationState)
			if statusOrOutcome == "" {
				statusOrOutcome = string(enr.Status)
			}
			recordedAt := enr.ValidationUpdatedAt
			if recordedAt.IsZero() {
				recordedAt = sess.UpdatedAt
			}
			revSnap := fmt.Sprintf("r%d:%s", enr.Lineage.SourceRound, strings.TrimSpace(enr.ValidationSnapshotSHA))
			enrCopy := types.CloneFindingEnrichment(enr)
			enrCopy.RootCause = sanitizeCrossSessionTextArtifactFree(sb, enrCopy.RootCause, 240)
			rawRecords = append(rawRecords, intel.RawCrossSessionRecord{
				Kind:               "finding",
				SourceAuditID:      aid,
				CanonicalID:        fid,
				StatusOrOutcome:    statusOrOutcome,
				Severity:           string(enr.Severity),
				RawPaths:           paths,
				RevisionOrSnapshot: revSnap,
				Finding:            &enrCopy,
				RootCause:          enrCopy.RootCause,
				FindingCategory:    strings.TrimSpace(string(enr.Category)),
				RecordedAt:         recordedAt,
			})
		}

		// Collect verified DecisionRecord entries (F-007: strictly verify canonical digest via collab.VerifyDecisionDigest).
		decResolver := buildDecisionCandidatePathResolver(sess, cs)
		for _, dec := range cs.Decisions {
			if did := strings.TrimSpace(dec.ID); did != "" {
				authoritativeDecisionNodeIDs[fmt.Sprintf("decision:%s:%s", aid, did)] = struct{}{}
				if decAuditID := strings.TrimSpace(dec.AuditID); decAuditID != "" && decAuditID != aid {
					authoritativeDecisionNodeIDs[fmt.Sprintf("decision:%s:%s", decAuditID, did)] = struct{}{}
				}
			}
			if err := collab.VerifyDecisionDigest(dec); err != nil {
				continue
			}
			decPaths := collectDecisionCandidatePathsWithSandbox(sb, cs, dec, decResolver)
			decCopy := types.CloneDecisionRecord(dec)
			allVerifiedDecisions = append(allVerifiedDecisions, decCopy)
			pendingDecisions = append(pendingDecisions, pendingCrossDecision{
				auditID: aid,
				dec:     decCopy,
				paths:   decPaths,
			})
		}

		// Collect ImprovementTask entries with typed execution outcomes (F-009).
		for _, task := range cs.Tasks {
			tid := strings.TrimSpace(task.ID)
			if tid == "" || task.Revision < 1 {
				continue
			}
			allTasks = append(allTasks, taskWithAudit{
				auditID: aid,
				task:    types.CloneImprovementTask(task),
			})
			var taskPaths []string
			taskPaths = append(taskPaths, task.AffectedFiles...)
			if len(task.FindingIDs) > 0 {
				taskPaths = append(taskPaths, decResolver.resolveFindingIDs(task.FindingIDs)...)
			}
			snap := strings.TrimSpace(task.ImplementedSnapshotSHA)
			if snap == "" {
				snap = strings.TrimSpace(task.BaselineSnapshotSHA)
			}
			ts := task.UpdatedAt
			if ts.IsZero() {
				ts = task.CreatedAt
			}
			execOutcome, rollbackCnt, lastAttID, lastFailSummary := summarizeTaskExecutionOutcomes(sb, task)
			rawRecords = append(rawRecords, intel.RawCrossSessionRecord{
				Kind:               "task",
				SourceAuditID:      aid,
				CanonicalID:        tid,
				StatusOrOutcome:    string(task.Status),
				RawPaths:           taskPaths,
				RevisionOrSnapshot: fmt.Sprintf("rev:%d:%s", task.Revision, snap),
				LastFailureSummary: lastFailSummary,
				ExecutionOutcome:   execOutcome,
				RollbackCount:      rollbackCnt,
				LastAttemptID:      lastAttID,
				RecordedAt:         ts,
			})
		}
	}

	// Evaluate live decision freshness across all workspace verified decisions (F-005).
	freshByKey := make(map[string]types.DecisionFreshnessStatus, len(pendingDecisions))
	decByKey := make(map[string]types.DecisionRecord, len(pendingDecisions))
	for _, pd := range pendingDecisions {
		fresh := intel.EvaluateDecisionFreshnessWithOptions(
			sb,
			pd.dec,
			allVerifiedDecisions,
			liveFPv2,
			liveReqBaseline,
			liveReqCaptured,
			liveCodeInvSHA,
		)
		if len(pd.dec.ContractBaseline) > 0 && !contractBaselineAllowedBySandbox(sb, pd.dec.ContractBaseline) {
			fresh.FreshnessVerified = false
			fresh.Stale = true
			if fresh.StaleReason == "" {
				fresh.StaleReason = "contract_citation_policy_denied"
			}
		}
		key := pd.auditID + "|" + pd.dec.ID
		freshByKey[key] = fresh
		decByKey[key] = pd.dec
		decCopy := types.CloneDecisionRecord(pd.dec)
		rawRecords = append(rawRecords, intel.RawCrossSessionRecord{
			Kind:               "decision",
			SourceAuditID:      pd.auditID,
			CanonicalID:        pd.dec.ID,
			StatusOrOutcome:    string(pd.dec.Outcome),
			RawPaths:           pd.paths,
			RecordDigest:       pd.dec.RecordDigest,
			Decision:           &decCopy,
			Stale:              fresh.Stale,
			StaleReason:        fresh.StaleReason,
			SupersededBy:       fresh.SupersededBy,
			SnapshotFormat:     fresh.SnapshotFormat,
			SnapshotComparison: fresh.SnapshotComparison,
			ContractComparison: fresh.ContractComparison,
			ContractChanged:    fresh.ContractChanged,
			RecordedAt:         pd.dec.CreatedAt,
		})
	}

	refs := intel.BuildCrossSessionRefs(sb, rawRecords)

	// Project transient, deny-filtered RejectionMemoryEntry, AcceptedMemoryEntry, and HistoricalTradeoffSummary
	// strictly from digest-verified DecisionRecords and CrossSessionRefs (INV-10: never persisted in KG).
	var (
		rejMemory           []types.RejectionMemoryEntry
		accMemory           []types.AcceptedMemoryEntry
		historicalTradeoffs []types.HistoricalTradeoffSummary
	)
	for _, ref := range refs {
		if ref.Kind != "decision" {
			continue
		}
		key := ref.SourceAuditID + "|" + ref.CanonicalID
		dec, ok := decByKey[key]
		if !ok {
			continue
		}
		fresh := freshByKey[key]
		acceptedRecs := types.NormalizeStringSliceTrimmedUnique(dec.AcceptedRecommendations)

		historicalTradeoffs = append(historicalTradeoffs, types.HistoricalTradeoffSummary{
			DecisionID:              dec.ID,
			Outcome:                 string(dec.Outcome),
			Rationale:               sanitizeCrossSessionTextArtifactFree(sb, dec.Rationale, 320),
			SafePaths:               types.CloneStringSlice(ref.SafePaths),
			AcceptedRecommendations: types.CloneStringSlice(acceptedRecs),
			AcceptanceReasons:       sanitizeStringMapArtifactFree(sb, dec.AcceptedRecommendationReasons, 240),
			RejectedAlternatives:    types.CloneStringSlice(dec.RejectedAlternatives),
			RejectionReasons:        sanitizeStringMapArtifactFree(sb, dec.RejectedAlternativeReasons, 240),
			Stale:                   fresh.Stale,
			StaleReason:             fresh.StaleReason,
			ContractChanged:         fresh.ContractChanged,
			RequirementsChanged:     fresh.RequirementsChanged,
		})

		if dec.Outcome == types.DecisionReject || len(dec.RejectedAlternatives) > 0 || len(dec.RejectedAlternativeReasons) > 0 {
			rejMemory = append(rejMemory, types.RejectionMemoryEntry{
				DecisionID:                 dec.ID,
				SourceAuditID:              ref.SourceAuditID,
				Outcome:                    string(dec.Outcome),
				SafePaths:                  types.CloneStringSlice(ref.SafePaths),
				RejectedAlternatives:       types.CloneStringSlice(dec.RejectedAlternatives),
				RejectedAlternativeReasons: sanitizeStringMapArtifactFree(sb, dec.RejectedAlternativeReasons, 240),
				Stale:                      fresh.Stale,
				StaleReason:                fresh.StaleReason,
				SupersededBy:               fresh.SupersededBy,
				ContractChanged:            fresh.ContractChanged,
				RequirementsChanged:        fresh.RequirementsChanged,
				FreshnessVerified:          fresh.FreshnessVerified,
			})
		}

		if fresh.SupersededBy == "" &&
			(dec.Outcome == types.DecisionAccept || dec.Outcome == types.DecisionPartialAccept) &&
			len(acceptedRecs) > 0 {
			for _, solKey := range acceptedRecs {
				accMemory = append(accMemory, buildAcceptedMemoryEntryForSolution(
					sb,
					ref,
					dec,
					fresh,
					solKey,
					len(acceptedRecs),
					allTasks,
					activeLease,
					liveFPv2,
					liveCodeInvSHA,
				))
			}
		}
	}

	driftProj := ic.projectVerifiedBaselinesArtifactFree(sb, canonicalWorkspace, embeddedBaselines)
	allWarns := append([]string(nil), listWarns...)
	allWarns = appendUniqueWarnings(allWarns, driftProj.warnings...)

	return crossSessionIntelligence{
		refs:                         refs,
		rejectionMemory:              rejMemory,
		acceptedMemory:               accMemory,
		historicalTradeoffs:          historicalTradeoffs,
		baselineDriftCount:           driftProj.driftCount,
		unimplementedBaselineReqs:    driftProj.unimplementedItems,
		baselineDriftItems:           driftProj.improvementItems,
		authoritativeDecisionNodeIDs: authoritativeDecisionNodeIDs,
		authoritativeAuditIDs:        authoritativeAuditIDs,
		warnings:                     allWarns,
	}
}

func (ic *intelCoordinator) projectVerifiedBaselinesArtifactFree(
	sb *sandbox.Sandbox,
	canonicalWorkspace string,
	embedded []types.AnalysisBaseline,
) baselineDriftProjection {
	var out baselineDriftProjection
	if ic == nil || sb == nil {
		return out
	}

	byID := map[string]types.AnalysisBaseline{}
	bs := session.NewBaselineStore(ic.effectiveSessionsDir())
	if bs != nil {
		recs, err := bs.ListReadOnlyArtifactFree()
		if err != nil {
			out.warnings = append(out.warnings, fmt.Sprintf("failed to list standalone baselines artifact-free: %v", err))
		} else {
			for _, rec := range recs {
				if rec == nil {
					continue
				}
				b := rec.Baseline
				bWS := canonicalizeSessionWorkspacePath(b.NormalizedWorkspacePath)
				if bWS != "" && !sameCanonicalWorkspace(bWS, canonicalWorkspace) {
					continue
				}
				if bWS == "" {
					continue
				}
				if verr := collab.VerifyBaselineDigest(b); verr != nil {
					out.warnings = append(out.warnings, fmt.Sprintf("skipped baseline %s with unverified digest: %v", b.ID, verr))
					continue
				}
				if _, exists := byID[b.ID]; !exists {
					byID[b.ID] = types.CloneAnalysisBaseline(b)
				}
			}
		}
	}
	for _, b := range embedded {
		bWS := canonicalizeSessionWorkspacePath(b.NormalizedWorkspacePath)
		if bWS != "" && !sameCanonicalWorkspace(bWS, canonicalWorkspace) {
			continue
		}
		if verr := collab.VerifyBaselineDigest(b); verr != nil {
			out.warnings = append(out.warnings, fmt.Sprintf("skipped embedded baseline %s with unverified digest: %v", b.ID, verr))
			continue
		}
		if _, exists := byID[b.ID]; !exists {
			byID[b.ID] = types.CloneAnalysisBaseline(b)
		}
	}
	if len(byID) == 0 {
		return out
	}

	baselines := make([]types.AnalysisBaseline, 0, len(byID))
	for _, b := range byID {
		baselines = append(baselines, b)
	}
	sort.Slice(baselines, func(i, j int) bool {
		if !baselines[i].CreatedAt.Equal(baselines[j].CreatedAt) {
			return baselines[i].CreatedAt.After(baselines[j].CreatedAt)
		}
		return baselines[i].ID < baselines[j].ID
	})

	scanCache := map[string]BaselineCoverageScan{}
	seenUnimpl := map[string]bool{}
	for _, b := range baselines {
		reqSrc := strings.TrimSpace(b.RequirementsSource)
		scan, ok := scanCache[reqSrc]
		if !ok {
			scan = CollectBaselineCoverageScan(sb, reqSrc, 0)
			scanCache[reqSrc] = scan
		}
		if scan.Incomplete && scan.IncompleteReason != "" {
			out.warnings = appendUniqueWarnings(out.warnings, scan.IncompleteReason)
		}
		for _, item := range b.Items {
			evalRes := EvaluateBaselineItemCoverage(item, scan)
			if evalRes.Outcome == BaselineCoverageImplemented {
				continue
			}

			isOptional := item.Class == types.ReqOptional
			reqLabel := sanitizeCrossSessionTextArtifactFree(sb, fmt.Sprintf("%s:%s [%s] %s", b.ID, item.ID, evalRes.Outcome, item.Title), 220)
			if !isOptional && reqLabel != "" && !seenUnimpl[reqLabel] {
				seenUnimpl[reqLabel] = true
				out.unimplementedItems = append(out.unimplementedItems, reqLabel)
				out.driftCount++
			}

			cat := "missing_requirement"
			bucket := types.BucketValuableImprovement
			tier := types.ActionTierOptionalImprovement
			epistemic := types.EpistemicInferred
			prio := 76.0

			switch evalRes.Outcome {
			case BaselineCoverageCandidateMatchOnly:
				cat = "baseline_drift"
				if item.Class == types.ReqExplicit || item.Class == "" {
					bucket = types.BucketMandatoryCorrection
					tier = types.ActionTierMandatoryCorrection
					epistemic = types.EpistemicStronglySupported
					prio = 93.0
				} else if item.Class == types.ReqImplied {
					bucket = types.BucketMandatoryCorrection
					tier = types.ActionTierMandatoryCorrection
					epistemic = types.EpistemicInferred
					prio = 88.0
				} else if isOptional {
					cat = "missing_requirement"
					bucket = types.BucketProductOpportunity
					tier = types.ActionTierOptionalImprovement
					epistemic = types.EpistemicSpeculative
					prio = 55.0
				}
			case BaselineCoverageInsufficientCoverage:
				cat = "baseline_drift"
				bucket = types.BucketValuableImprovement
				tier = types.ActionTierOptionalImprovement
				epistemic = types.EpistemicInferred
				prio = 74.0
			default: // BaselineCoverageNoQualifyingMatch
				cat = "missing_requirement"
				if isOptional {
					bucket = types.BucketProductOpportunity
					tier = types.ActionTierOptionalImprovement
					epistemic = types.EpistemicSpeculative
					prio = 50.0
				} else if item.Class == types.ReqExplicit || item.Class == "" {
					bucket = types.BucketMandatoryCorrection
					tier = types.ActionTierMandatoryCorrection
					epistemic = types.EpistemicInferred
					prio = 87.0
				}
			}

			refs := types.CloneStringSlice(evalRes.MatchedLiveFiles)
			if len(refs) == 0 && reqSrc != "" && !strings.EqualFold(reqSrc, "inline") && !strings.HasPrefix(strings.ToLower(reqSrc), "inline+") && !sb.IsSensitivePath(reqSrc) {
				refs = []string{reqSrc}
			}

			critSummary := strings.Join(evalRes.MissingCriteria, "; ")
			if critSummary == "" {
				critSummary = strings.Join(item.AcceptanceCriteria, "; ")
			}
			safeTitle := sanitizeCrossSessionTextArtifactFree(sb, item.Title, 160)
			if safeTitle == "" {
				safeTitle = item.ID
			}
			safeRationale := sanitizeCrossSessionTextArtifactFree(sb, evalRes.Rationale, 320)
			actionText := fmt.Sprintf("Implement live non-stub code satisfying all acceptance criteria for %s (%s): %s", item.ID, safeTitle, sanitizeCrossSessionTextArtifactFree(sb, critSummary, 200))
			if len(evalRes.MissingCriteria) == 0 && len(evalRes.MatchedLiveFiles) > 0 {
				actionText = fmt.Sprintf("Extend live handler(s) in %s to fulfill all criteria for %s (%s)", strings.Join(evalRes.MatchedLiveFiles, ", "), item.ID, safeTitle)
			}

			out.improvementItems = append(out.improvementItems, types.ImprovementItem{
				ID:                 fmt.Sprintf("improve:%s:%s:%s", cat, b.ID, item.ID),
				Category:           cat,
				Title:              fmt.Sprintf("[%s] %s: %s (%s)", evalRes.Outcome, item.ID, safeTitle, item.Class),
				ActionTier:         tier,
				Bucket:             bucket,
				SourceKind:         "baseline_projection",
				EpistemicTier:      epistemic,
				Summary:            safeRationale,
				Problem:            safeRationale,
				ImpactScope:        fmt.Sprintf("Baseline %s requirement %s (%s)", b.ID, item.ID, item.Class),
				WhyWorthHandling:   sanitizeCrossSessionTextArtifactFree(sb, item.DerivationRationale, 240),
				EvidenceRefs:       refs,
				RecommendedAction:  sanitizeCrossSessionTextArtifactFree(sb, actionText, 260),
				Alternatives:       []string{fmt.Sprintf("Implement missing acceptance criteria for %s cleanly", item.ID), fmt.Sprintf("Verify coverage via verify_baseline(action='compare', baseline_id='%s')", b.ID)},
				ImplementationCost: 3,
				EstimatedCost:      "Medium (implement missing requirement criteria + unit tests)",
				PotentialSideEffects: []string{
					"Adding missing lifecycle/cleanup criteria may alter existing handler error/return semantics",
				},
				VerificationMethod: fmt.Sprintf("Re-run verify_baseline(action='compare', baseline_id='%s') and verify `go test -race ./...` passes", b.ID),
				RelatedIDs:         []string{b.ID, item.ID},
				PriorityScore:      prio,
			})
		}
	}
	return out
}

func collectSessionFindingLocations(sess *persistence.Session) map[string]string {
	out := map[string]string{}
	if sess == nil {
		return out
	}
	record := func(f types.Finding) {
		id := strings.TrimSpace(f.ID)
		loc := strings.TrimSpace(f.Location)
		if id != "" && loc != "" {
			if _, exists := out[id]; !exists {
				out[id] = loc
			}
		}
	}
	if sess.LatestSingle != nil {
		for _, f := range sess.LatestSingle.Findings {
			record(f)
		}
	}
	if sess.LatestReport != nil {
		for _, mr := range sess.LatestReport.PerModelResults {
			if mr == nil {
				continue
			}
			for _, f := range mr.Findings {
				record(f)
			}
		}
	}
	for _, st := range sess.Reviewers {
		if st != nil && st.LatestResult != nil {
			for _, f := range st.LatestResult.Findings {
				record(f)
			}
		}
	}
	return out
}

const (
	compactMaxModulePaths                   = 5
	compactMaxModuleImports                 = 5
	compactMaxClaimsPerTier                 = 8
	compactMaxEvidenceRefs                  = 3
	compactMaxDiscoveryItems                = 10
	compactMaxAssumptions                   = 2
	compactMaxImpactItems                   = 5
	compactMaxImpactLists                   = 5
	compactMaxQueryItems                    = 25
	compactMaxSolutionChars                 = 240
	compactMaxVerificationChar              = 200
	compactBusinessWorkflowTruncationNotice = `compact mode truncated business_workflows output; re-run with detail="full" for complete entities, transitions, workflows, and gaps`
)

// CompactProjectResponse is the single shared compact-mode projector used by both
// orchestrator services and MCP handlers. It returns a fresh compacted copy without
// mutating resp, trimming CostLedger.Entries, GraphSummary.DenyPolicyDigest, and
// ModelReasoning.NoveltyKey while preserving bounded BusinessWorkflows and top-level
// summary/telemetry fields (KnowledgeQuality, SuppressedRecommendations, ReasoningTrace,
// EstimatedCostUSD, Warnings).
func CompactProjectResponse(resp *transport.ProjectResponse) *transport.ProjectResponse {
	if resp == nil {
		return nil
	}
	out := *resp
	truncated := false
	if resp.GraphSummary != nil {
		gs := *resp.GraphSummary
		if gs.DenyPolicyDigest != "" {
			gs.DenyPolicyDigest = ""
			truncated = true
		}
		out.GraphSummary = &gs
	}
	if resp.CostLedger != nil {
		cl := *resp.CostLedger
		if len(cl.Entries) > 0 {
			cl.Entries = nil
			truncated = true
		}
		out.CostLedger = &cl
	}
	if resp.Understanding != nil {
		u := types.CloneProjectUnderstanding(*resp.Understanding)
		for i := range u.Modules {
			if len(u.Modules[i].SourcePaths) > compactMaxModulePaths {
				u.Modules[i].SourcePaths = u.Modules[i].SourcePaths[:compactMaxModulePaths]
				truncated = true
			}
			if len(u.Modules[i].Imports) > compactMaxModuleImports {
				u.Modules[i].Imports = u.Modules[i].Imports[:compactMaxModuleImports]
				truncated = true
			}
		}
		if len(u.APIs) > compactMaxDiscoveryItems {
			truncated = true
		}
		u.APIs = compactKnowledgeNodes(u.APIs, compactMaxDiscoveryItems)
		if len(u.DataModels) > compactMaxDiscoveryItems {
			truncated = true
		}
		u.DataModels = compactKnowledgeNodes(u.DataModels, compactMaxDiscoveryItems)
		u.ConfirmedFacts, _ = compactUnderstandingClaimsWithFlag(u.ConfirmedFacts, &truncated)
		u.DocumentedRequirements, _ = compactUnderstandingClaimsWithFlag(u.DocumentedRequirements, &truncated)
		u.InferredRequirements, _ = compactUnderstandingClaimsWithFlag(u.InferredRequirements, &truncated)
		u.UnverifiedAssumptions, _ = compactUnderstandingClaimsWithFlag(u.UnverifiedAssumptions, &truncated)
		u.KnownGaps, _ = compactUnderstandingClaimsWithFlag(u.KnownGaps, &truncated)
		if u.BusinessWorkflows != nil {
			var bwTrunc bool
			u.BusinessWorkflows, bwTrunc = compactBusinessWorkflowMap(u.BusinessWorkflows)
			if bwTrunc {
				truncated = true
			}
		}
		if len(u.HistoricalDecisions) > compactMaxQueryItems {
			u.HistoricalDecisions = u.HistoricalDecisions[:compactMaxQueryItems]
			truncated = true
		}
		out.Understanding = &u
	}
	if len(resp.Opportunities) > 0 {
		var oppTrunc bool
		out.Opportunities, oppTrunc = compactDiscoveryItemsWithFlag(resp.Opportunities)
		if oppTrunc {
			truncated = true
		}
	}
	if len(resp.EvolutionRisks) > 0 {
		var riskTrunc bool
		out.EvolutionRisks, riskTrunc = compactDiscoveryItemsWithFlag(resp.EvolutionRisks)
		if riskTrunc {
			truncated = true
		}
	}
	if resp.Impact != nil {
		imp := types.CloneSystemImpactReport(*resp.Impact)
		imp.RelatedModules = compactImpactDimensionWithFlag(imp.RelatedModules, &truncated)
		imp.PublicInterfaces = compactImpactDimensionWithFlag(imp.PublicInterfaces, &truncated)
		imp.ExistingBehavior = compactImpactDimensionWithFlag(imp.ExistingBehavior, &truncated)
		imp.DataStructures = compactImpactDimensionWithFlag(imp.DataStructures, &truncated)
		imp.Dependencies = compactImpactDimensionWithFlag(imp.Dependencies, &truncated)
		imp.AffectedTests = compactImpactDimensionWithFlag(imp.AffectedTests, &truncated)
		imp.Performance = compactImpactDimensionWithFlag(imp.Performance, &truncated)
		imp.UserExperience = compactImpactDimensionWithFlag(imp.UserExperience, &truncated)
		imp.BackwardCompatibility = compactImpactDimensionWithFlag(imp.BackwardCompatibility, &truncated)
		if len(imp.RequirementConflicts) > compactMaxImpactLists {
			imp.RequirementConflicts = imp.RequirementConflicts[:compactMaxImpactLists]
			truncated = true
		}
		for i := range imp.RequirementConflicts {
			if len(imp.RequirementConflicts[i].EvidenceRefs) > compactMaxEvidenceRefs {
				imp.RequirementConflicts[i].EvidenceRefs = imp.RequirementConflicts[i].EvidenceRefs[:compactMaxEvidenceRefs]
				truncated = true
			}
		}
		if len(imp.SimplificationOpportunities) > compactMaxImpactLists {
			imp.SimplificationOpportunities = imp.SimplificationOpportunities[:compactMaxImpactLists]
			truncated = true
		}
		for i := range imp.SimplificationOpportunities {
			if len(imp.SimplificationOpportunities[i].AffectedPaths) > compactMaxImpactItems {
				imp.SimplificationOpportunities[i].AffectedPaths = imp.SimplificationOpportunities[i].AffectedPaths[:compactMaxImpactItems]
				truncated = true
			}
		}
		if len(imp.CrossSessionRefs) > compactMaxDiscoveryItems {
			imp.CrossSessionRefs = imp.CrossSessionRefs[:compactMaxDiscoveryItems]
			truncated = true
		}
		out.Impact = &imp
	}
	if resp.QueryResult != nil {
		q := types.CloneGraphQueryResult(*resp.QueryResult)
		if len(q.Nodes) > compactMaxQueryItems || len(q.Edges) > compactMaxQueryItems {
			truncated = true
		}
		q.Nodes = compactKnowledgeNodes(q.Nodes, compactMaxQueryItems)
		q.Edges = compactKnowledgeEdges(q.Edges, compactMaxQueryItems)
		if len(q.CrossSessionRefs) > compactMaxQueryItems {
			q.CrossSessionRefs = q.CrossSessionRefs[:compactMaxQueryItems]
			truncated = true
		}
		out.QueryResult = &q
	}
	if resp.ModelReasoning != nil {
		mr := types.CloneModelReasoningSummary(resp.ModelReasoning)
		if mr.NoveltyKey != "" {
			mr.NoveltyKey = ""
			truncated = true
		}
		if len(mr.IndependentAnalyses) > 3 {
			mr.IndependentAnalyses = mr.IndependentAnalyses[:3]
			truncated = true
		}
		if len(mr.Rebuttals) > 5 {
			mr.Rebuttals = mr.Rebuttals[:5]
			truncated = true
		}
		if len(mr.Disagreements) > 5 {
			mr.Disagreements = mr.Disagreements[:5]
			truncated = true
		}
		if len(mr.Adjudications) > 8 {
			mr.Adjudications = mr.Adjudications[:8]
			truncated = true
		}
		out.ModelReasoning = mr
	}
	if len(resp.SuppressedRecommendations) > 5 {
		out.SuppressedRecommendations = append([]types.SuppressedRecommendation(nil), resp.SuppressedRecommendations[:5]...)
		truncated = true
	} else if resp.SuppressedRecommendations != nil {
		out.SuppressedRecommendations = append([]types.SuppressedRecommendation(nil), resp.SuppressedRecommendations...)
	}
	if resp.Improvement != nil {
		imp := *resp.Improvement
		if len(imp.Items) > compactMaxDiscoveryItems {
			imp.Items = imp.Items[:compactMaxDiscoveryItems]
			truncated = true
		}
		compItems := make([]types.ImprovementItem, len(imp.Items))
		for i, it := range imp.Items {
			compItems[i] = compactOneImprovementItem(it, &truncated)
		}
		imp.Items = compItems
		if len(imp.ModelDisagreements) > 5 {
			imp.ModelDisagreements = imp.ModelDisagreements[:5]
			truncated = true
		}
		if len(imp.ModelDisagreements) > 0 {
			compDis := make([]types.ModelDisagreement, len(imp.ModelDisagreements))
			for i, d := range imp.ModelDisagreements {
				compDis[i] = d
				if len(compDis[i].EvidenceRefs) > compactMaxEvidenceRefs {
					compDis[i].EvidenceRefs = types.CloneStringSlice(compDis[i].EvidenceRefs[:compactMaxEvidenceRefs])
					truncated = true
				}
			}
			imp.ModelDisagreements = compDis
		}
		if len(imp.PrimaryAdjudications) > 8 {
			imp.PrimaryAdjudications = imp.PrimaryAdjudications[:8]
			truncated = true
		}
		if len(imp.PrimaryAdjudications) > 0 {
			compAdj := make([]types.ProposalAdjudication, len(imp.PrimaryAdjudications))
			for i, a := range imp.PrimaryAdjudications {
				compAdj[i] = a
				if len(compAdj[i].EvidenceRefs) > compactMaxEvidenceRefs {
					compAdj[i].EvidenceRefs = types.CloneStringSlice(compAdj[i].EvidenceRefs[:compactMaxEvidenceRefs])
					truncated = true
				}
			}
			imp.PrimaryAdjudications = compAdj
		}
		if len(imp.SuggestedTasks) > 5 {
			imp.SuggestedTasks = append([]types.SuggestedImprovementTask(nil), imp.SuggestedTasks[:5]...)
			truncated = true
		} else if imp.SuggestedTasks != nil {
			imp.SuggestedTasks = append([]types.SuggestedImprovementTask(nil), imp.SuggestedTasks...)
		}
		if len(imp.SuppressedRecommendations) > 5 {
			imp.SuppressedRecommendations = append([]types.SuppressedRecommendation(nil), imp.SuppressedRecommendations[:5]...)
			truncated = true
		} else if imp.SuppressedRecommendations != nil {
			imp.SuppressedRecommendations = append([]types.SuppressedRecommendation(nil), imp.SuppressedRecommendations...)
		}
		if len(imp.FilteredOpportunities) > 8 {
			imp.FilteredOpportunities = types.CloneFilteredOpportunityDecisions(imp.FilteredOpportunities[:8])
			truncated = true
		} else if imp.FilteredOpportunities != nil {
			imp.FilteredOpportunities = types.CloneFilteredOpportunityDecisions(imp.FilteredOpportunities)
		}
		if imp.RankingSummary != nil {
			rs := types.CloneDiscoveryRankingSummary(imp.RankingSummary)
			if len(rs.FilteredOpportunities) > 8 {
				rs.FilteredOpportunities = rs.FilteredOpportunities[:8]
				truncated = true
			}
			imp.RankingSummary = rs
		}
		out.Improvement = &imp
	}
	if out.DiscoverySummary != nil {
		ds := types.CloneDiscoveryRankingSummary(out.DiscoverySummary)
		if len(ds.FilteredOpportunities) > 8 {
			ds.FilteredOpportunities = ds.FilteredOpportunities[:8]
			truncated = true
		}
		out.DiscoverySummary = ds
	}
	if resp.DeveloperSummary != nil {
		ds := types.CloneEngineeringSummary(resp.DeveloperSummary)
		if len(ds.Discovered) > 3 {
			ds.Discovered = ds.Discovered[:3]
			truncated = true
		}
		if len(ds.Recommendations) > 3 {
			ds.Recommendations = ds.Recommendations[:3]
			truncated = true
		}
		for i := range ds.Recommendations {
			if len(ds.Recommendations[i].EvidenceRefs) > compactMaxEvidenceRefs {
				ds.Recommendations[i].EvidenceRefs = ds.Recommendations[i].EvidenceRefs[:compactMaxEvidenceRefs]
				truncated = true
			}
		}
		if len(ds.Uncertainties) > 3 {
			ds.Uncertainties = ds.Uncertainties[:3]
			truncated = true
		}
		if len(ds.NextExecutableTasks) > 2 {
			ds.NextExecutableTasks = ds.NextExecutableTasks[:2]
			truncated = true
		}
		out.DeveloperSummary = ds
	}
	if resp.Warnings != nil {
		out.Warnings = types.CloneStringSlice(resp.Warnings)
	}
	if truncated && !strings.Contains(out.NextAction, `detail="full"`) {
		hint := `Pass detail="full" for uncompacted results.`
		if strings.TrimSpace(out.NextAction) == "" {
			out.NextAction = hint
		} else {
			out.NextAction = strings.TrimSpace(out.NextAction) + " " + hint
		}
	}
	return &out
}

func compactProjectResponse(resp *transport.ProjectResponse) *transport.ProjectResponse {
	return CompactProjectResponse(resp)
}

func truncateCompactText(s string, maxLen int, truncated *bool) string {
	t := strings.TrimSpace(s)
	if maxLen <= 0 || len(t) <= maxLen {
		return t
	}
	if truncated != nil {
		*truncated = true
	}
	if maxLen > 3 {
		return strings.TrimSpace(t[:maxLen-3]) + "..."
	}
	return t[:maxLen]
}

func compactOneImprovementItem(it types.ImprovementItem, truncated *bool) types.ImprovementItem {
	cp := it
	if len(cp.EvidenceRefs) > compactMaxEvidenceRefs {
		cp.EvidenceRefs = types.CloneStringSlice(cp.EvidenceRefs[:compactMaxEvidenceRefs])
		if truncated != nil {
			*truncated = true
		}
	} else {
		cp.EvidenceRefs = types.CloneStringSlice(cp.EvidenceRefs)
	}
	cp.RecommendedAction = truncateCompactText(cp.RecommendedAction, compactMaxSolutionChars, truncated)
	cp.VerificationMethod = truncateCompactText(cp.VerificationMethod, compactMaxVerificationChar, truncated)
	cp.Problem = truncateCompactText(cp.Problem, compactMaxSolutionChars, truncated)
	cp.WhyWorthHandling = truncateCompactText(cp.WhyWorthHandling, compactMaxSolutionChars, truncated)
	if len(cp.Alternatives) > 2 {
		cp.Alternatives = types.CloneStringSlice(cp.Alternatives[:2])
		if truncated != nil {
			*truncated = true
		}
	} else {
		cp.Alternatives = types.CloneStringSlice(cp.Alternatives)
	}
	if len(cp.PotentialSideEffects) > 2 {
		cp.PotentialSideEffects = types.CloneStringSlice(cp.PotentialSideEffects[:2])
		if truncated != nil {
			*truncated = true
		}
	} else {
		cp.PotentialSideEffects = types.CloneStringSlice(cp.PotentialSideEffects)
	}
	return cp
}

func compactBusinessWorkflowMap(bw *types.BusinessWorkflowMap) (*types.BusinessWorkflowMap, bool) {
	if bw == nil {
		return nil, false
	}
	out := types.CloneBusinessWorkflowMap(bw)
	truncated := false
	if len(out.Entities) > 5 {
		out.Entities = out.Entities[:5:5]
		truncated = true
	}
	for i := range out.Entities {
		e := &out.Entities[i]
		if len(e.Fields) > 5 {
			e.Fields = types.CloneStringSlice(e.Fields[:5])
			truncated = true
		}
		if len(e.StatusFields) > 4 {
			e.StatusFields = types.CloneStringSlice(e.StatusFields[:4])
			truncated = true
		}
		if len(e.LifecycleOps) > 4 {
			e.LifecycleOps = types.CloneStringSlice(e.LifecycleOps[:4])
			truncated = true
		}
		if len(e.EvidenceRefs) > compactMaxEvidenceRefs {
			e.EvidenceRefs = types.CloneStringSlice(e.EvidenceRefs[:compactMaxEvidenceRefs])
			truncated = true
		}
	}
	if len(out.StateTransitions) > 5 {
		out.StateTransitions = out.StateTransitions[:5:5]
		truncated = true
	}
	if len(out.Workflows) > 4 {
		out.Workflows = out.Workflows[:4:4]
		truncated = true
	}
	for i := range out.Workflows {
		w := &out.Workflows[i]
		if len(w.Steps) > 6 {
			w.Steps = w.Steps[:6:6]
			truncated = true
		}
		if len(w.Entities) > 4 {
			w.Entities = types.CloneStringSlice(w.Entities[:4])
			truncated = true
		}
		if len(w.CrossModulePath) > 0 || len(w.ErrorAndCompensationPaths) > 0 || len(w.RelevantTests) > 0 {
			truncated = true
		}
		w.CrossModulePath = nil
		w.ErrorAndCompensationPaths = nil
		w.RelevantTests = nil
		if len(w.StateTransitions) > 3 {
			w.StateTransitions = w.StateTransitions[:3:3]
			truncated = true
		}
	}
	if len(out.Gaps) > 5 {
		out.Gaps = out.Gaps[:5:5]
		truncated = true
	}
	for i := range out.Gaps {
		g := &out.Gaps[i]
		if len(g.EvidenceRefs) > compactMaxEvidenceRefs {
			g.EvidenceRefs = types.CloneStringSlice(g.EvidenceRefs[:compactMaxEvidenceRefs])
			truncated = true
		}
		g.RecommendedFix = truncateCompactText(g.RecommendedFix, 180, &truncated)
	}
	if truncated {
		alreadyWarned := false
		for _, w := range out.Warnings {
			if w == compactBusinessWorkflowTruncationNotice {
				alreadyWarned = true
				break
			}
		}
		if !alreadyWarned {
			out.Warnings = append(out.Warnings, compactBusinessWorkflowTruncationNotice)
		}
	}
	return out, truncated
}

func compactUnderstandingClaimsWithFlag(claims []types.UnderstandingClaim, truncated *bool) ([]types.UnderstandingClaim, bool) {
	if len(claims) == 0 {
		return claims, false
	}
	didTrunc := false
	if len(claims) > compactMaxClaimsPerTier {
		claims = claims[:compactMaxClaimsPerTier]
		didTrunc = true
	}
	for i := range claims {
		if len(claims[i].EvidenceRefs) > compactMaxEvidenceRefs {
			claims[i].EvidenceRefs = claims[i].EvidenceRefs[:compactMaxEvidenceRefs]
			didTrunc = true
		}
	}
	if didTrunc && truncated != nil {
		*truncated = true
	}
	return claims, didTrunc
}

func compactUnderstandingClaims(claims []types.UnderstandingClaim) []types.UnderstandingClaim {
	out, _ := compactUnderstandingClaimsWithFlag(claims, nil)
	return out
}

func compactDiscoveryItemsWithFlag(items []types.DiscoveryOpportunity) ([]types.DiscoveryOpportunity, bool) {
	if len(items) == 0 {
		return items, false
	}
	truncated := false
	limit := len(items)
	if limit > compactMaxDiscoveryItems {
		limit = compactMaxDiscoveryItems
		truncated = true
	}
	out := make([]types.DiscoveryOpportunity, limit)
	for i := 0; i < limit; i++ {
		cp := types.CloneDiscoveryOpportunity(items[i])
		if len(cp.EvidenceRefs) > compactMaxEvidenceRefs {
			cp.EvidenceRefs = types.CloneStringSlice(cp.EvidenceRefs[:compactMaxEvidenceRefs])
			truncated = true
		}
		cp.Problem = truncateCompactText(cp.Problem, compactMaxVerificationChar, &truncated)
		cp.ImpactScope = truncateCompactText(cp.ImpactScope, 160, &truncated)
		cp.RecommendedSolution = truncateCompactText(cp.RecommendedSolution, compactMaxSolutionChars, &truncated)
		cp.VerificationMethod = truncateCompactText(cp.VerificationMethod, compactMaxVerificationChar, &truncated)
		if cp.ConsequenceIfUnresolved != "" || cp.ExpectedBenefit != "" || cp.WhyItMatters != "" || cp.WhyWorthHandling != "" ||
			len(cp.Alternatives) > 0 || len(cp.PotentialSideEffects) > 0 || len(cp.Assumptions) > 0 {
			cp.ConsequenceIfUnresolved = ""
			cp.ExpectedBenefit = ""
			cp.WhyItMatters = ""
			cp.WhyWorthHandling = ""
			cp.Alternatives = nil
			cp.PotentialSideEffects = nil
			cp.Assumptions = nil
			truncated = true
		}
		out[i] = cp
	}
	return out, truncated
}

func compactDiscoveryItems(items []types.DiscoveryOpportunity) []types.DiscoveryOpportunity {
	out, _ := compactDiscoveryItemsWithFlag(items)
	return out
}

func compactImpactDimensionWithFlag(d types.ImpactDimensionDetail, truncated *bool) types.ImpactDimensionDetail {
	if len(d.EvidenceRefs) > compactMaxEvidenceRefs {
		d.EvidenceRefs = d.EvidenceRefs[:compactMaxEvidenceRefs]
		if truncated != nil {
			*truncated = true
		}
	}
	if len(d.AffectedItems) > compactMaxImpactItems {
		d.AffectedItems = d.AffectedItems[:compactMaxImpactItems]
		if truncated != nil {
			*truncated = true
		}
	}
	return d
}

func compactImpactDimension(d types.ImpactDimensionDetail) types.ImpactDimensionDetail {
	return compactImpactDimensionWithFlag(d, nil)
}

func compactKnowledgeNodes(nodes []types.KnowledgeNode, maxItems int) []types.KnowledgeNode {
	if len(nodes) == 0 {
		return nodes
	}
	if len(nodes) > maxItems {
		nodes = nodes[:maxItems]
	}
	for i := range nodes {
		nodes[i].Metadata = nil
		nodes[i].SourcePaths = nil
		nodes[i].Summary = ""
	}
	return nodes
}

func compactKnowledgeEdges(edges []types.KnowledgeEdge, maxItems int) []types.KnowledgeEdge {
	if len(edges) == 0 {
		return edges
	}
	if len(edges) > maxItems {
		edges = edges[:maxItems]
	}
	for i := range edges {
		edges[i].Metadata = nil
		edges[i].SourcePaths = nil
	}
	return edges
}

func egressPoliciesEqual(a, b config.EgressPolicy) bool {
	return a.LocalOnly == b.LocalOnly &&
		slices.Equal(a.AllowedProviders, b.AllowedProviders) &&
		slices.Equal(a.AllowedHosts, b.AllowedHosts)
}

func verifyLiveWorkspacePolicyBeforeSend(
	cfg *config.Config,
	workspacePath string,
	expectedDenyDigest string,
	expectedEgress *config.EgressPolicy,
	pinnedSBDigest string,
) error {
	livePol, perr := config.ResolveWorkspacePolicyStrict(cfg, workspacePath)
	if perr != nil {
		return fmt.Errorf("live workspace policy check failed before send: %w", perr)
	}
	liveSB, sberr := sandbox.New(filepath.FromSlash(livePol.CanonicalWorkspace), nil, livePol.DenyGlobs)
	if sberr != nil {
		return fmt.Errorf("live workspace sandbox check failed before send: %w", sberr)
	}
	if expectedDenyDigest != "" {
		if liveSB.DenyPolicyDigest() != expectedDenyDigest || (pinnedSBDigest != "" && pinnedSBDigest != expectedDenyDigest) {
			return errors.New("workspace deny policy changed before outbound provider send; reverify/re-sync required")
		}
	}
	var wantEgress config.EgressPolicy
	if expectedEgress != nil {
		wantEgress = *expectedEgress
	}
	if !egressPoliciesEqual(livePol.EgressPolicy, wantEgress) {
		return fmt.Errorf("%w: workspace egress policy changed before outbound provider send", engine.ErrEgressPolicyDenied)
	}
	return nil
}

func activeFindingDenyKey(alias string, f types.Finding) string {
	return "active:" + strings.TrimSpace(alias) + ":" + strings.TrimSpace(f.ID)
}

func archivedFindingDenyKey(alias string, f types.Finding) string {
	return "archived:" + strings.TrimSpace(alias) + ":" + strings.TrimSpace(f.ID) + "|" + strings.TrimSpace(f.OptionID)
}

func lookupFindingDenyDigest(sess *persistence.Session, alias string, f types.Finding, archived bool) string {
	if sess == nil {
		return ""
	}
	if archived {
		if sess.FindingDenyDigests != nil {
			return strings.TrimSpace(sess.FindingDenyDigests[archivedFindingDenyKey(alias, f)])
		}
		return ""
	}
	if sess.FindingDenyDigests != nil {
		if d := strings.TrimSpace(sess.FindingDenyDigests[activeFindingDenyKey(alias, f)]); d != "" {
			return d
		}
		if fid := strings.TrimSpace(f.ID); fid != "" {
			if d := strings.TrimSpace(sess.FindingDenyDigests[fid]); d != "" {
				return d
			}
		}
	}
	if !sess.DenyPolicyChanged {
		if st := sess.Reviewers[alias]; st != nil && strings.TrimSpace(st.EvaluatedDenyPolicyDigest) != "" {
			return strings.TrimSpace(st.EvaluatedDenyPolicyDigest)
		}
		if d := strings.TrimSpace(sess.GraphContextDenyPolicyDigest); d != "" {
			return d
		}
	}
	return ""
}

func collectHistoricalLocationsByFinding(sess *persistence.Session, alias string, pendingArch []types.Finding) map[string][]string {
	out := map[string][]string{}
	seen := map[string]map[string]struct{}{}
	record := func(f types.Finding) {
		loc := strings.TrimSpace(f.Location)
		if loc == "" {
			return
		}
		id := strings.TrimSpace(f.ID)
		if seen[id] == nil {
			seen[id] = map[string]struct{}{}
		}
		if _, dup := seen[id][loc]; dup {
			return
		}
		seen[id][loc] = struct{}{}
		out[id] = append(out[id], loc)
	}
	if sess != nil {
		for _, h := range sess.History {
			if h.SingleResult != nil && (len(sess.ReviewerOrder) <= 1 || (len(sess.ReviewerOrder) > 0 && sess.ReviewerOrder[0] == alias)) {
				for _, f := range h.SingleResult.Findings {
					record(f)
				}
			}
			if h.Report != nil {
				if mr := h.Report.PerModelResults[alias]; mr != nil {
					for _, f := range mr.Findings {
						record(f)
					}
				}
			}
		}
		if st := sess.Reviewers[alias]; st != nil {
			if st.LatestResult != nil {
				for _, f := range st.LatestResult.Findings {
					record(f)
				}
			}
			for _, f := range st.ArchivedFindings {
				record(f)
			}
		}
	}
	for _, f := range pendingArch {
		record(f)
	}
	return out
}

func collectSessionSensitivePaths(sb *sandbox.Sandbox, sess *persistence.Session, pendingArchBy map[string][]types.Finding, cs *persistence.CollabState) []string {
	if sb == nil {
		return nil
	}
	seen := map[string]struct{}{}
	var out []string
	addPath := func(raw string) {
		for _, part := range strings.FieldsFunc(strings.TrimSpace(raw), func(r rune) bool {
			return r == ',' || r == ';' || r == '\n' || r == '\r'
		}) {
			cand := intel.ParseCitationPath(part)
			if cand == "" {
				continue
			}
			check := func(p string) {
				norm := strings.TrimPrefix(path.Clean(strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")), "./")
				if norm == "" || norm == "." || !sb.IsSensitivePath(norm) {
					return
				}
				if _, dup := seen[norm]; dup {
					return
				}
				seen[norm] = struct{}{}
				out = append(out, norm)
			}
			check(cand)
			if _, relSlash, _, err := pathutil.ResolveWorkspacePath(cand, sb.Root(), true); err == nil {
				check(relSlash)
			}
		}
	}
	addFinding := func(f types.Finding) {
		addPath(f.Location)
		for _, txt := range []string{f.Summary, f.Evidence, f.CounterexampleOrImpact, f.WhyTestsMissedIt, f.MinimalFix} {
			for _, tok := range splitCitationTokens(txt) {
				if isWorkspacePathCitationToken(tok) {
					addPath(trimCitationTokenPunct(tok))
				}
			}
		}
	}
	if sess != nil {
		for _, p := range sess.Request.FocusPaths {
			addPath(p)
		}
		for _, p := range sess.Request.ArtifactPaths {
			addPath(p)
		}
		if sess.Request.PlanPath != "" {
			addPath(sess.Request.PlanPath)
		}
		for _, h := range sess.History {
			if h.SingleResult != nil {
				for _, f := range h.SingleResult.Findings {
					addFinding(f)
				}
			}
			if h.Report != nil {
				for _, mr := range h.Report.PerModelResults {
					if mr == nil {
						continue
					}
					for _, f := range mr.Findings {
						addFinding(f)
					}
				}
			}
		}
		for _, st := range sess.Reviewers {
			if st == nil {
				continue
			}
			if st.LatestResult != nil {
				for _, f := range st.LatestResult.Findings {
					addFinding(f)
				}
			}
			for _, f := range st.ArchivedFindings {
				addFinding(f)
			}
		}
	}
	for _, list := range pendingArchBy {
		for _, f := range list {
			addFinding(f)
		}
	}
	if cs != nil {
		for _, ev := range cs.Evidence {
			addPath(ev.Path)
		}
		for _, enr := range cs.Enrichments {
			addPath(enr.Lineage.ClaimLocation)
			for _, p := range enr.AffectedFiles {
				addPath(p)
			}
		}
	}
	sort.Strings(out)
	return out
}

func redactOutboundFinding(f types.Finding, retainSafeLocation bool) types.Finding {
	loc := redactedLocationDenyPolicy
	if retainSafeLocation && strings.TrimSpace(f.Location) != "" {
		loc = f.Location
	}
	return types.Finding{
		ID:                     f.ID,
		Stage:                  f.Stage,
		Severity:               f.Severity,
		Status:                 f.Status,
		OptionID:               f.OptionID,
		Location:               loc,
		Summary:                redactedDenyPolicyNotice,
		Evidence:               redactedDenyPolicyNotice,
		CounterexampleOrImpact: redactedDenyPolicyNotice,
		WhyTestsMissedIt:       redactedDenyPolicyNotice,
		MinimalFix:             redactedDenyPolicyNotice,
	}
}

func redactSecretsOnFindingCopy(f types.Finding) types.Finding {
	cp := f
	cp.Summary, _ = sandbox.RedactSecrets(cp.Summary)
	cp.Evidence, _ = sandbox.RedactSecrets(cp.Evidence)
	cp.CounterexampleOrImpact, _ = sandbox.RedactSecrets(cp.CounterexampleOrImpact)
	cp.WhyTestsMissedIt, _ = sandbox.RedactSecrets(cp.WhyTestsMissedIt)
	cp.MinimalFix, _ = sandbox.RedactSecrets(cp.MinimalFix)
	return cp
}

func buildCollabEvidenceLookup(cs *persistence.CollabState) (map[string]types.EvidenceReference, map[string][]string) {
	evByID := map[string]types.EvidenceReference{}
	evPathsByFinding := map[string][]string{}
	if cs != nil {
		for _, ev := range cs.Evidence {
			evByID[ev.ID] = ev
			if strings.TrimSpace(ev.Path) != "" {
				for _, fid := range ev.FindingIDs {
					fid = strings.TrimSpace(fid)
					if fid != "" {
						evPathsByFinding[fid] = append(evPathsByFinding[fid], ev.Path)
					}
				}
			}
		}
	}
	return evByID, evPathsByFinding
}

// scrubOutboundFindingsForGraphPolicy builds a fresh outbound slice of findings without mutating
// authoritative server-side findings used by Gate v2.0. On deny-policy digest drift (including
// unknown origin digest after a deny-policy change) or when any current/historical/collab path or
// free-text token references a sensitive path, ALL carried-over free-text fields are unconditionally
// redacted to redactedDenyPolicyNotice. Location is retained only when primary Location resolves
// safely to an existing non-denied regular file and no historical or collab-linked path is denied;
// otherwise Location is redacted to redactedLocationDenyPolicy.
func scrubOutboundFindingsForGraphPolicy(
	sess *persistence.Session,
	alias string,
	sb *sandbox.Sandbox,
	currentDenyDigest string,
	findings []types.Finding,
	archived bool,
	cs *persistence.CollabState,
	purgedDeniedPaths []string,
	historicalLocsByID map[string][]string,
) []types.Finding {
	if len(findings) == 0 || sb == nil {
		return findings
	}
	evByID, evPathsByFinding := buildCollabEvidenceLookup(cs)
	policyChanged := currentDenyDigest != "" && sess != nil && (sess.DenyPolicyChanged ||
		(strings.TrimSpace(sess.GraphContextDenyPolicyDigest) != "" && strings.TrimSpace(sess.GraphContextDenyPolicyDigest) != currentDenyDigest) ||
		(sess.Reviewers != nil && sess.Reviewers[alias] != nil && strings.TrimSpace(sess.Reviewers[alias].EvaluatedDenyPolicyDigest) != "" && strings.TrimSpace(sess.Reviewers[alias].EvaluatedDenyPolicyDigest) != currentDenyDigest))

	out := make([]types.Finding, len(findings))
	for i, f := range findings {
		fid := strings.TrimSpace(f.ID)
		var histLocs []string
		if historicalLocsByID != nil {
			histLocs = historicalLocsByID[fid]
		}
		originDigest := lookupFindingDenyDigest(sess, alias, f, archived)
		digestDrift := currentDenyDigest != "" && ((originDigest != "" && originDigest != currentDenyDigest) || (originDigest == "" && policyChanged))
		hasSensitiveHistoryOrToken := findingHistoricalLocsSensitive(sb, histLocs) ||
			findingCollabPathsSensitive(sb, f, cs, evByID, evPathsByFinding) ||
			findingTextMentionsDeniedPath(sb, f, purgedDeniedPaths) ||
			findingOwnLocationSensitive(sb, f)

		if digestDrift || hasSensitiveHistoryOrToken {
			retainLoc := findingHasVerifiedSafeLocation(sb, f, cs, evByID, evPathsByFinding, histLocs)
			out[i] = redactOutboundFinding(f, retainLoc)
			continue
		}
		out[i] = redactSecretsOnFindingCopy(f)
	}
	return out
}

func findingOwnLocationSensitive(sb *sandbox.Sandbox, f types.Finding) bool {
	if sb == nil {
		return false
	}
	for _, part := range strings.FieldsFunc(strings.TrimSpace(f.Location), func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r'
	}) {
		if pathResolvesSensitive(sb, part) {
			return true
		}
	}
	return false
}

func findingHistoricalLocsSensitive(sb *sandbox.Sandbox, histLocs []string) bool {
	if sb == nil || len(histLocs) == 0 {
		return false
	}
	for _, raw := range histLocs {
		for _, part := range strings.FieldsFunc(strings.TrimSpace(raw), func(r rune) bool {
			return r == ',' || r == ';' || r == '\n' || r == '\r'
		}) {
			if pathResolvesSensitive(sb, part) {
				return true
			}
		}
	}
	return false
}

func findingTextMentionsDeniedPath(sb *sandbox.Sandbox, f types.Finding, purgedDeniedPaths []string) bool {
	for _, txt := range []string{f.Summary, f.Evidence, f.CounterexampleOrImpact, f.WhyTestsMissedIt, f.MinimalFix} {
		if textMentionsDeniedPath(sb, txt, purgedDeniedPaths) {
			return true
		}
	}
	return false
}

func pathResolvesSensitive(sb *sandbox.Sandbox, raw string) bool {
	cand := intel.ParseCitationPath(raw)
	if cand == "" {
		return false
	}
	if sb.IsSensitivePath(cand) {
		return true
	}
	if _, relSlash, _, err := pathutil.ResolveWorkspacePath(cand, sb.Root(), true); err == nil {
		relNorm := strings.TrimPrefix(path.Clean(filepath.ToSlash(relSlash)), "./")
		if relNorm != "" && relNorm != "." && sb.IsSensitivePath(relNorm) {
			return true
		}
	}
	return false
}

// scrubFindingsForDenyPolicy conservatively scrubs free-text fields on carried-over findings
// during deny-policy-mismatch reverify while retaining verified non-denied Location paths
// and preserving Gate v2.0 finding IDs, stages, severities, and statuses.
func scrubFindingsForDenyPolicy(
	sb *sandbox.Sandbox,
	findings []types.Finding,
	cs *persistence.CollabState,
	_ []string,
) []types.Finding {
	if len(findings) == 0 || sb == nil {
		return findings
	}

	evByID, evPathsByFinding := buildCollabEvidenceLookup(cs)

	out := make([]types.Finding, len(findings))
	for i, f := range findings {
		retainLoc := findingHasVerifiedSafeLocation(sb, f, cs, evByID, evPathsByFinding, nil)
		out[i] = redactOutboundFinding(f, retainLoc)
	}
	return out
}

func findingCollabPathsSensitive(
	sb *sandbox.Sandbox,
	f types.Finding,
	cs *persistence.CollabState,
	evByID map[string]types.EvidenceReference,
	evPathsByFinding map[string][]string,
) bool {
	if sb == nil || cs == nil {
		return false
	}
	fid := strings.TrimSpace(f.ID)
	if fid == "" {
		return false
	}
	checkList := func(paths []string) bool {
		for _, p := range paths {
			if pathResolvesSensitive(sb, p) {
				return true
			}
		}
		return false
	}
	if checkList(evPathsByFinding[fid]) {
		return true
	}
	for _, enr := range cs.Enrichments {
		if enr.FindingID != fid && enr.Lineage.RawID != fid && enr.Lineage.DisplayID != fid {
			continue
		}
		if checkList(enr.AffectedFiles) {
			return true
		}
		if cl := strings.TrimSpace(enr.Lineage.ClaimLocation); cl != "" && pathResolvesSensitive(sb, cl) {
			return true
		}
		for _, ref := range enr.EvidenceRefs {
			ref = strings.TrimSpace(ref)
			if ref == "" {
				continue
			}
			if ev, ok := evByID[ref]; ok && strings.TrimSpace(ev.Path) != "" && pathResolvesSensitive(sb, ev.Path) {
				return true
			}
		}
		if checkList(evPathsByFinding[enr.FindingID]) {
			return true
		}
		if enr.Lineage.RawID != "" && checkList(evPathsByFinding[enr.Lineage.RawID]) {
			return true
		}
	}
	return false
}

func isVerifiedNonSensitiveWorkspaceFile(sb *sandbox.Sandbox, rawP string) bool {
	if sb == nil {
		return false
	}
	cand := intel.ParseCitationPath(rawP)
	if cand == "" {
		return false
	}
	if sb.IsSensitivePath(cand) {
		return false
	}
	absPath, relSlash, missingOnDisk, err := pathutil.ResolveWorkspacePath(cand, sb.Root(), true)
	if err != nil || missingOnDisk {
		return false
	}
	relNorm := strings.TrimPrefix(path.Clean(filepath.ToSlash(relSlash)), "./")
	if relNorm == "" || relNorm == "." || sb.IsSensitivePath(relNorm) {
		return false
	}
	info, lerr := os.Lstat(absPath)
	if lerr != nil || !info.Mode().IsRegular() {
		return false
	}
	return true
}

func findingHasVerifiedSafeLocation(
	sb *sandbox.Sandbox,
	f types.Finding,
	cs *persistence.CollabState,
	evByID map[string]types.EvidenceReference,
	evPathsByFinding map[string][]string,
	historicalLocs []string,
) bool {
	if sb == nil {
		return false
	}
	if findingHistoricalLocsSensitive(sb, historicalLocs) {
		return false
	}
	if findingCollabPathsSensitive(sb, f, cs, evByID, evPathsByFinding) {
		return false
	}

	locTrim := strings.TrimSpace(f.Location)
	if locTrim == "" {
		return false
	}
	var parts []string
	for _, part := range strings.FieldsFunc(locTrim, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r'
	}) {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		parts = append(parts, part)
	}
	if len(parts) == 0 {
		return false
	}

	for _, rawP := range parts {
		if !isVerifiedNonSensitiveWorkspaceFile(sb, rawP) {
			return false
		}
	}
	return true
}

var (
	tokenColonLineSuffixRe = regexp.MustCompile(`:\d+(?:-\d+|:\d+)?$`)
	tokenAnchorLineRe      = regexp.MustCompile(`(?i)#L\d+(?:-L?\d+)?$`)
)

func splitCitationTokens(text string) []string {
	return strings.FieldsFunc(text, func(r rune) bool {
		return unicode.IsSpace(r) || r == ',' || r == ';' || r == '(' || r == ')' || r == '[' || r == ']' || r == '{' || r == '}' || r == '"' || r == '\'' || r == '`'
	})
}

func trimCitationTokenPunct(tok string) string {
	return strings.TrimRight(strings.TrimSpace(tok), ".:")
}

func isWorkspacePathCitationToken(tok string) bool {
	if strings.Contains(tok, "/") || strings.Contains(tok, `\`) || strings.HasPrefix(tok, ".") {
		return true
	}
	if tokenColonLineSuffixRe.MatchString(tok) || tokenAnchorLineRe.MatchString(tok) {
		return true
	}
	clean := trimCitationTokenPunct(tok)
	if dot := strings.LastIndex(clean, "."); dot > 0 && dot < len(clean)-1 {
		ext := clean[dot+1:]
		for i := 0; i < len(ext); i++ {
			c := ext[i]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
				return true
			}
		}
	}
	return false
}

func textMentionsDeniedPath(sb *sandbox.Sandbox, text string, purgedDeniedPaths []string) bool {
	if strings.TrimSpace(text) == "" {
		return false
	}
	lowText := strings.ToLower(strings.ReplaceAll(text, "\\", "/"))
	for _, dp := range purgedDeniedPaths {
		norm := strings.ToLower(strings.TrimPrefix(path.Clean(strings.ReplaceAll(strings.TrimSpace(dp), "\\", "/")), "./"))
		if norm == "" || norm == "." {
			continue
		}
		if strings.Contains(lowText, norm) {
			return true
		}
		base := path.Base(norm)
		if len(base) >= 4 && strings.Contains(lowText, base) {
			return true
		}
	}
	for _, tok := range splitCitationTokens(text) {
		if !isWorkspacePathCitationToken(tok) {
			continue
		}
		cand := intel.ParseCitationPath(trimCitationTokenPunct(tok))
		if cand == "" {
			continue
		}
		if sb.IsSensitivePath(cand) {
			return true
		}
		if _, relSlash, _, err := pathutil.ResolveWorkspacePath(cand, sb.Root(), true); err == nil {
			relNorm := strings.TrimPrefix(path.Clean(filepath.ToSlash(relSlash)), "./")
			if relNorm != "" && relNorm != "." && sb.IsSensitivePath(relNorm) {
				return true
			}
		}
	}
	return false
}

func filterSafePromptPaths(paths []string, sb *sandbox.Sandbox) []string {
	if len(paths) == 0 || sb == nil {
		return paths
	}
	var kept []string
	for _, p := range paths {
		cand := intel.ParseCitationPath(p)
		if cand == "" || sb.IsSensitivePath(cand) {
			continue
		}
		if _, relSlash, _, err := pathutil.ResolveWorkspacePath(cand, sb.Root(), true); err == nil {
			relNorm := strings.TrimPrefix(path.Clean(filepath.ToSlash(relSlash)), "./")
			if relNorm != "" && relNorm != "." && sb.IsSensitivePath(relNorm) {
				continue
			}
		}
		kept = append(kept, p)
	}
	return kept
}

func scrubPromptInputForDenyPolicy(in prompts.InitialAuditInput, sb *sandbox.Sandbox) prompts.InitialAuditInput {
	if sb == nil {
		return in
	}
	cp := in
	cp.FocusPaths = filterSafePromptPaths(in.FocusPaths, sb)
	cp.ArtifactPaths = filterSafePromptPaths(in.ArtifactPaths, sb)
	if cp.PlanPath != "" && len(filterSafePromptPaths([]string{cp.PlanPath}, sb)) == 0 {
		cp.PlanPath = ""
	}
	return cp
}

func scrubReverifyInputForDenyPolicy(in prompts.ReverifyInput, sb *sandbox.Sandbox) prompts.ReverifyInput {
	if sb == nil {
		return in
	}
	cp := in
	cp.ArtifactPaths = filterSafePromptPaths(in.ArtifactPaths, sb)
	return cp
}

func scrubOutboundFailedCommandsForDenyPolicy(cmds []types.ExecutedCommandResult) []types.ExecutedCommandResult {
	if len(cmds) == 0 {
		return cmds
	}
	out := make([]types.ExecutedCommandResult, len(cmds))
	for i, cmd := range cmds {
		cp := types.ExecutedCommandResult{
			CommandID: cmd.CommandID,
			Command:   []string{redactedDenyPolicyNotice},
			Status:    cmd.Status,
			ExitCode:  cmd.ExitCode,
			Output:    redactedDenyPolicyNotice,
		}
		if strings.TrimSpace(cmd.Reason) != "" {
			cp.Reason = redactedDenyPolicyNotice
		}
		out[i] = cp
	}
	return out
}

func collectPurgedDeniedPaths(sb *sandbox.Sandbox, g *types.ProjectKnowledgeGraph) []string {
	if sb == nil || g == nil {
		return nil
	}
	seen := map[string]struct{}{}
	var out []string
	add := func(p string) {
		norm := strings.TrimPrefix(path.Clean(strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")), "./")
		if norm == "" || norm == "." {
			return
		}
		if !sb.IsSensitivePath(norm) {
			return
		}
		if _, dup := seen[norm]; dup {
			return
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	for p, fs := range g.Files {
		add(p)
		add(fs.Path)
	}
	for _, n := range g.Nodes {
		add(n.Path)
		for _, sp := range n.SourcePaths {
			add(sp)
		}
	}
	sort.Strings(out)
	return out
}

const (
	opportunityIndexDirName    = "opportunity_index"
	opportunityIndexSchemaVer  = 1
	opportunityIndexMaxEntries = 500
)

// opportunityClassificationEntry stores strictly structured, server-owned opportunity
// classification metadata without unverified free-text prose (Phase 9 F-003, INV-10).
type opportunityClassificationEntry struct {
	ID            string                     `json:"id"`
	CanonicalID   string                     `json:"canonical_id"`
	Bucket        types.RecommendationBucket `json:"bucket"`
	EvidenceFiles []string                   `json:"evidence_files,omitempty"`
	UpdatedAt     time.Time                  `json:"updated_at"`
}

type opportunityClassificationIndex struct {
	SchemaVersion int                                       `json:"schema_version"`
	WorkspaceHash string                                    `json:"workspace_hash"`
	Entries       map[string]opportunityClassificationEntry `json:"entries"`
	UpdatedAt     time.Time                                 `json:"updated_at"`
}

func isWindowsTransientOpportunityFileErr(err error) bool {
	if runtime.GOOS != "windows" || err == nil {
		return false
	}
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	// Win32 ERROR_ACCESS_DENIED (5) and ERROR_SHARING_VIOLATION (32) during concurrent atomic replace.
	return errno == 5 || errno == 32
}

func readOpportunityIndexFileArtifactFree(target string) ([]byte, error) {
	const maxAttempts = 16
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		raw, err := os.ReadFile(target)
		if err == nil {
			return raw, nil
		}
		lastErr = err
		if !isWindowsTransientOpportunityFileErr(err) || attempt == maxAttempts-1 {
			break
		}
		delay := time.Duration(attempt+1) * 4 * time.Millisecond
		if delay > 25*time.Millisecond {
			delay = 25 * time.Millisecond
		}
		time.Sleep(delay)
	}
	return nil, lastErr
}

func opportunityIndexFilePath(sessionsDir, wsHash string) (string, string, error) {
	sessionsDir = strings.TrimSpace(sessionsDir)
	wsHash = strings.TrimSpace(wsHash)
	if sessionsDir == "" {
		return "", "", errors.New("sessions directory is empty")
	}
	if err := session.ValidateWorkspaceHash(wsHash); err != nil {
		return "", "", err
	}
	dir := filepath.Join(sessionsDir, opportunityIndexDirName)
	return dir, filepath.Join(dir, wsHash+".json"), nil
}

func sanitizeOpportunityEvidenceFiles(sb *sandbox.Sandbox, refs []string) []string {
	norm := extractNormalizedCitationPaths(refs)
	if len(norm) == 0 || sb == nil {
		return norm
	}
	out := make([]string, 0, len(norm))
	for _, p := range norm {
		if sb.IsSensitivePath(p) {
			continue
		}
		out = append(out, p)
	}
	return out
}

func resolveDiscoveryOpportunityBucket(opp types.DiscoveryOpportunity) types.RecommendationBucket {
	if b := types.NormalizeRecommendationBucket(string(opp.Bucket)); b != "" {
		return b
	}
	if opp.EvolutionCategory != "" || opp.ActionTier == types.ActionTierSpeculativeIdea {
		return types.BucketSpeculativeIdea
	}
	if opp.Perspective == types.PerspectiveProductOpportunities {
		return types.BucketProductOpportunity
	}
	if opp.ActionTier == types.ActionTierMandatoryCorrection {
		return types.BucketMandatoryCorrection
	}
	return types.BucketValuableImprovement
}

func stricterRecommendationBucket(a, b types.RecommendationBucket) types.RecommendationBucket {
	na := types.NormalizeRecommendationBucket(string(a))
	nb := types.NormalizeRecommendationBucket(string(b))
	if na == "" {
		return nb
	}
	if nb == "" {
		return na
	}
	aOpt := isOptionalRecommendationBucket(na)
	bOpt := isOptionalRecommendationBucket(nb)
	if aOpt && !bOpt {
		return na
	}
	if bOpt && !aOpt {
		return nb
	}
	if aOpt && bOpt {
		if na == types.BucketProductOpportunity {
			return na
		}
		return nb
	}
	return nb
}

func mergeOpportunityIndexEntries(existing, incoming opportunityClassificationEntry) opportunityClassificationEntry {
	id := strings.TrimSpace(incoming.ID)
	if id == "" {
		id = strings.TrimSpace(existing.ID)
	}
	canon := strings.TrimSpace(incoming.CanonicalID)
	if canon == "" {
		canon = canonicalOpportunityID(id)
	}
	bucket := stricterRecommendationBucket(existing.Bucket, incoming.Bucket)
	files := unionSortedScopeFiles(existing.EvidenceFiles, incoming.EvidenceFiles)
	updatedAt := incoming.UpdatedAt
	if updatedAt.IsZero() || existing.UpdatedAt.After(updatedAt) {
		updatedAt = existing.UpdatedAt
	}
	return opportunityClassificationEntry{
		ID:            id,
		CanonicalID:   canon,
		Bucket:        bucket,
		EvidenceFiles: files,
		UpdatedAt:     updatedAt,
	}
}

func persistWorkspaceOpportunityIndexLocked(
	inProcLocks *session.KeyedMutex,
	lockStore *session.Store,
	onAfterRead func(),
	sessionsDir string,
	wsHash string,
	entries []opportunityClassificationEntry,
) error {
	if len(entries) == 0 {
		return nil
	}
	now := time.Now().UTC()
	validEntries := make([]opportunityClassificationEntry, 0, len(entries))
	for _, e := range entries {
		e.ID = strings.TrimSpace(e.ID)
		e.CanonicalID = canonicalOpportunityID(e.ID)
		e.Bucket = types.NormalizeRecommendationBucket(string(e.Bucket))
		if e.ID == "" || e.CanonicalID == "" || e.Bucket == "" {
			continue
		}
		if e.UpdatedAt.IsZero() {
			e.UpdatedAt = now
		}
		validEntries = append(validEntries, e)
	}
	if len(validEntries) == 0 {
		return nil
	}
	dir, target, err := opportunityIndexFilePath(sessionsDir, wsHash)
	if err != nil {
		return err
	}

	if inProcLocks != nil {
		unlock := inProcLocks.Lock(target)
		defer unlock()
	}

	if fi, lerr := os.Lstat(dir); lerr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink opportunity index directory %s", dir)
		}
		if !fi.IsDir() {
			return fmt.Errorf("opportunity index path %s is not a directory", dir)
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return fmt.Errorf("stat opportunity index directory %s: %w", dir, lerr)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create opportunity index directory %s: %w", dir, err)
	}
	if fi, lerr := os.Lstat(dir); lerr != nil {
		return fmt.Errorf("verify opportunity index directory %s: %w", dir, lerr)
	} else if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("opportunity index path %s is invalid", dir)
	}

	lockPath := filepath.Join(dir, wsHash+".lock")
	if fi, lerr := os.Lstat(lockPath); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink opportunity index lock file %s", lockPath)
	}
	if fi, lerr := os.Lstat(target); lerr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink opportunity index file %s", target)
		}
		if fi.IsDir() {
			return fmt.Errorf("opportunity index file %s is a directory", target)
		}
	} else if errors.Is(lerr, os.ErrNotExist) {
		// Atomically seed an empty index file so session.Store.WithAuditLock can
		// acquire the OS cross-process file lock on <dir>/<wsHash>.lock cleanly.
		seedFile, serr := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if serr != nil && !errors.Is(serr, os.ErrExist) {
			return fmt.Errorf("seed opportunity index file %s: %w", target, serr)
		}
		if serr == nil {
			if cerr := seedFile.Close(); cerr != nil {
				return fmt.Errorf("close seeded opportunity index file %s: %w", target, cerr)
			}
		}
	} else {
		return fmt.Errorf("stat opportunity index file %s: %w", target, lerr)
	}

	if lockStore == nil {
		lockStore = session.NewStoreLazy(dir)
	}
	return lockStore.WithAuditLock(wsHash, func() error {
		if fi, lerr := os.Lstat(target); lerr == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing symlink opportunity index file %s", target)
			}
			if fi.IsDir() {
				return fmt.Errorf("opportunity index file %s is a directory", target)
			}
		} else if !errors.Is(lerr, os.ErrNotExist) {
			return fmt.Errorf("stat opportunity index file %s: %w", target, lerr)
		}

		idx := opportunityClassificationIndex{
			SchemaVersion: opportunityIndexSchemaVer,
			WorkspaceHash: wsHash,
			Entries:       map[string]opportunityClassificationEntry{},
			UpdatedAt:     now,
		}
		raw, rerr := readOpportunityIndexFileArtifactFree(target)
		if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return fmt.Errorf("read opportunity index %s: %w", target, rerr)
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			var prev opportunityClassificationIndex
			if uerr := json.Unmarshal(raw, &prev); uerr != nil {
				return fmt.Errorf("parse opportunity index %s: %w", target, uerr)
			}
			if prev.SchemaVersion != opportunityIndexSchemaVer {
				return fmt.Errorf("unsupported opportunity index schema_version %d (want %d)", prev.SchemaVersion, opportunityIndexSchemaVer)
			}
			if prev.WorkspaceHash != wsHash {
				return fmt.Errorf("opportunity index workspace_hash mismatch: got %q, want %q", prev.WorkspaceHash, wsHash)
			}
			if len(prev.Entries) > 0 {
				idx.Entries = prev.Entries
			}
		}
		if onAfterRead != nil {
			onAfterRead()
		}

		for _, e := range validEntries {
			if prev, ok := idx.Entries[e.CanonicalID]; ok {
				idx.Entries[e.CanonicalID] = mergeOpportunityIndexEntries(prev, e)
			} else {
				idx.Entries[e.CanonicalID] = e
			}
		}

		// Retain optional product/speculative classifications permanently so bounded eviction
		// can never discard an already-issued optional opportunity's opt-in requirement (F-003).
		type keyTime struct {
			key string
			ts  time.Time
		}
		nonOptional := make([]keyTime, 0, len(idx.Entries))
		for k, v := range idx.Entries {
			if isOptionalRecommendationBucket(v.Bucket) {
				continue
			}
			nonOptional = append(nonOptional, keyTime{key: k, ts: v.UpdatedAt})
		}
		if len(nonOptional) > opportunityIndexMaxEntries {
			sort.Slice(nonOptional, func(i, j int) bool {
				if !nonOptional[i].ts.Equal(nonOptional[j].ts) {
					return nonOptional[i].ts.Before(nonOptional[j].ts)
				}
				return nonOptional[i].key < nonOptional[j].key
			})
			evictCount := len(nonOptional) - opportunityIndexMaxEntries
			for i := 0; i < evictCount; i++ {
				delete(idx.Entries, nonOptional[i].key)
			}
		}

		idx.UpdatedAt = time.Now().UTC()
		payload, merr := json.Marshal(idx)
		if merr != nil {
			return fmt.Errorf("marshal opportunity index %s: %w", wsHash, merr)
		}
		tmp, cerr := os.CreateTemp(dir, wsHash+".*.tmp")
		if cerr != nil {
			return fmt.Errorf("create temp opportunity index file: %w", cerr)
		}
		tmpName := tmp.Name()
		if err := tmp.Chmod(0o600); err != nil && runtime.GOOS != "windows" {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return fmt.Errorf("chmod temp opportunity index file: %w", err)
		}
		if _, werr := tmp.Write(payload); werr != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return fmt.Errorf("write temp opportunity index file: %w", werr)
		}
		if serr := tmp.Sync(); serr != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return fmt.Errorf("sync temp opportunity index file: %w", serr)
		}
		if cerr := tmp.Close(); cerr != nil {
			_ = os.Remove(tmpName)
			return fmt.Errorf("close temp opportunity index file: %w", cerr)
		}
		var renameErr error
		for attempt := 0; attempt < 20; attempt++ {
			renameErr = os.Rename(tmpName, target)
			if renameErr == nil {
				return nil
			}
			if runtime.GOOS != "windows" {
				break
			}
			delay := time.Duration(attempt+1) * 5 * time.Millisecond
			if delay > 25*time.Millisecond {
				delay = 25 * time.Millisecond
			}
			time.Sleep(delay)
		}
		_ = os.Remove(tmpName)
		return fmt.Errorf("replace opportunity index %s: %w", target, renameErr)
	})
}

func persistWorkspaceOpportunityIndex(
	sessionsDir string,
	wsHash string,
	entries []opportunityClassificationEntry,
) error {
	return persistWorkspaceOpportunityIndexLocked(nil, nil, nil, sessionsDir, wsHash, entries)
}

func (ic *intelCoordinator) persistWorkspaceOpportunityIndex(
	wsHash string,
	entries []opportunityClassificationEntry,
) error {
	sessionsDir := ic.effectiveSessionsDir()
	dir, _, err := opportunityIndexFilePath(sessionsDir, wsHash)
	if err != nil {
		return err
	}
	var inProcLocks *session.KeyedMutex
	var onAfterRead func()
	if ic != nil {
		inProcLocks = &ic.oppIndexLocks
		onAfterRead = ic.runOnAfterOpportunityIndexRead
	}
	return persistWorkspaceOpportunityIndexLocked(
		inProcLocks,
		ic.opportunityIndexLockStore(dir),
		onAfterRead,
		sessionsDir,
		wsHash,
		entries,
	)
}

func loadOpportunityClassificationEntry(
	sessionsDir string,
	wsHash string,
	sourceOppID string,
	sb *sandbox.Sandbox,
) resolvedOpportunitySource {
	sourceOppID = strings.TrimSpace(sourceOppID)
	if sourceOppID == "" {
		return resolvedOpportunitySource{}
	}
	dir, target, err := opportunityIndexFilePath(sessionsDir, wsHash)
	if err != nil {
		return resolvedOpportunitySource{}
	}

	if fi, lerr := os.Lstat(dir); lerr != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return resolvedOpportunitySource{}
	}
	if fi, lerr := os.Lstat(target); lerr != nil || fi.Mode()&os.ModeSymlink != 0 || fi.IsDir() {
		return resolvedOpportunitySource{}
	}
	raw, rerr := readOpportunityIndexFileArtifactFree(target)
	if rerr != nil || len(bytes.TrimSpace(raw)) == 0 {
		return resolvedOpportunitySource{}
	}
	var idx opportunityClassificationIndex
	if json.Unmarshal(raw, &idx) != nil ||
		idx.SchemaVersion != opportunityIndexSchemaVer ||
		idx.WorkspaceHash != wsHash ||
		len(idx.Entries) == 0 {
		return resolvedOpportunitySource{}
	}

	canon := canonicalOpportunityID(sourceOppID)
	if entry, ok := idx.Entries[canon]; ok {
		if b := types.NormalizeRecommendationBucket(string(entry.Bucket)); b != "" {
			return resolvedOpportunitySource{
				Found:       true,
				CanonicalID: entry.ID,
				Bucket:      b,
				ScopeFiles:  sanitizeOpportunityEvidenceFiles(sb, entry.EvidenceFiles),
			}
		}
	}
	for _, entry := range idx.Entries {
		if opportunityIDsMatch(entry.ID, sourceOppID) || opportunityIDsMatch(entry.CanonicalID, sourceOppID) {
			if b := types.NormalizeRecommendationBucket(string(entry.Bucket)); b != "" {
				return resolvedOpportunitySource{
					Found:       true,
					CanonicalID: entry.ID,
					Bucket:      b,
					ScopeFiles:  sanitizeOpportunityEvidenceFiles(sb, entry.EvidenceFiles),
				}
			}
		}
	}
	return resolvedOpportunitySource{}
}

func collectDiscoveryBucketsByCanonID(res intel.DiscoverResult) map[string]types.RecommendationBucket {
	out := map[string]types.RecommendationBucket{}
	add := func(id string, b types.RecommendationBucket) {
		canon := canonicalOpportunityID(id)
		if canon == "" {
			return
		}
		out[canon] = stricterRecommendationBucket(out[canon], b)
	}
	for _, list := range [][]types.DiscoveryOpportunity{
		res.Opportunities,
		res.PreCapOpportunities,
		res.EvolutionRisks,
		res.PreCapEvolutionRisks,
	} {
		for _, opp := range list {
			add(opp.ID, resolveDiscoveryOpportunityBucket(opp))
		}
	}
	if res.Summary != nil {
		for _, dec := range res.Summary.FilteredOpportunities {
			add(dec.ID, inferFilteredOpportunityBucket(dec))
		}
	}
	return out
}

func hasNonStaticDiscoveryOpportunityIDs(staticRes, mergedRes intel.DiscoverResult) bool {
	staticMap := collectDiscoveryBucketsByCanonID(staticRes)
	mergedMap := collectDiscoveryBucketsByCanonID(mergedRes)
	for canon, mb := range mergedMap {
		sb, ok := staticMap[canon]
		if !ok {
			return true
		}
		if isOptionalRecommendationBucket(mb) && !isOptionalRecommendationBucket(sb) {
			return true
		}
	}
	return false
}

func collectImprovementBucketsByCanonID(rep types.ImprovementReport) map[string]types.RecommendationBucket {
	out := map[string]types.RecommendationBucket{}
	add := func(id string, b types.RecommendationBucket) {
		canon := canonicalOpportunityID(id)
		if canon == "" {
			return
		}
		out[canon] = stricterRecommendationBucket(out[canon], b)
	}
	for _, it := range rep.Items {
		add(it.ID, effectiveImprovementBucket(it))
	}
	for _, dec := range rep.FilteredOpportunities {
		add(dec.ID, inferFilteredOpportunityBucket(dec))
	}
	if rep.RankingSummary != nil {
		for _, dec := range rep.RankingSummary.FilteredOpportunities {
			add(dec.ID, inferFilteredOpportunityBucket(dec))
		}
	}
	return out
}

func hasNonStaticImprovementOpportunityIDs(staticRep, finalRep types.ImprovementReport) bool {
	staticMap := collectImprovementBucketsByCanonID(staticRep)
	finalMap := collectImprovementBucketsByCanonID(finalRep)
	for canon, fb := range finalMap {
		sb, ok := staticMap[canon]
		if !ok {
			return true
		}
		if isOptionalRecommendationBucket(fb) && !isOptionalRecommendationBucket(sb) {
			return true
		}
	}
	return false
}

func (ic *intelCoordinator) persistDiscoveryOpportunityIndex(
	pol *config.ResolvedWorkspacePolicy,
	sb *sandbox.Sandbox,
	res intel.DiscoverResult,
) error {
	if ic == nil || pol == nil || strings.TrimSpace(pol.WorkspaceHash) == "" {
		return nil
	}
	now := time.Now().UTC()
	var entries []opportunityClassificationEntry
	for _, list := range [][]types.DiscoveryOpportunity{
		res.Opportunities,
		res.PreCapOpportunities,
		res.EvolutionRisks,
		res.PreCapEvolutionRisks,
	} {
		for _, opp := range list {
			id := strings.TrimSpace(opp.ID)
			if id == "" {
				continue
			}
			entries = append(entries, opportunityClassificationEntry{
				ID:            id,
				CanonicalID:   canonicalOpportunityID(id),
				Bucket:        resolveDiscoveryOpportunityBucket(opp),
				EvidenceFiles: sanitizeOpportunityEvidenceFiles(sb, opp.EvidenceRefs),
				UpdatedAt:     now,
			})
		}
	}
	if res.Summary != nil {
		for _, dec := range res.Summary.FilteredOpportunities {
			id := strings.TrimSpace(dec.ID)
			if id == "" {
				continue
			}
			entries = append(entries, opportunityClassificationEntry{
				ID:            id,
				CanonicalID:   canonicalOpportunityID(id),
				Bucket:        inferFilteredOpportunityBucket(dec),
				EvidenceFiles: sanitizeOpportunityEvidenceFiles(sb, dec.OverlappingRefs),
				UpdatedAt:     now,
			})
		}
	}
	return ic.persistWorkspaceOpportunityIndex(pol.WorkspaceHash, entries)
}

func (ic *intelCoordinator) persistImprovementOpportunityIndex(
	pol *config.ResolvedWorkspacePolicy,
	sb *sandbox.Sandbox,
	rep types.ImprovementReport,
	knownProposals map[string]types.DiscoveryOpportunity,
) error {
	if ic == nil || pol == nil || strings.TrimSpace(pol.WorkspaceHash) == "" {
		return nil
	}
	now := time.Now().UTC()
	var entries []opportunityClassificationEntry
	for _, it := range rep.Items {
		id := strings.TrimSpace(it.ID)
		if id == "" {
			continue
		}
		entries = append(entries, opportunityClassificationEntry{
			ID:            id,
			CanonicalID:   canonicalOpportunityID(id),
			Bucket:        effectiveImprovementBucket(it),
			EvidenceFiles: sanitizeOpportunityEvidenceFiles(sb, it.EvidenceRefs),
			UpdatedAt:     now,
		})
	}
	addFiltered := func(list []types.FilteredOpportunityDecision) {
		for _, dec := range list {
			id := strings.TrimSpace(dec.ID)
			if id == "" {
				continue
			}
			refs := slices.Clone(dec.OverlappingRefs)
			if len(refs) == 0 && knownProposals != nil {
				if prop, ok := knownProposals[id]; ok {
					refs = append(refs, prop.EvidenceRefs...)
				}
			}
			entries = append(entries, opportunityClassificationEntry{
				ID:            id,
				CanonicalID:   canonicalOpportunityID(id),
				Bucket:        inferFilteredOpportunityBucket(dec),
				EvidenceFiles: sanitizeOpportunityEvidenceFiles(sb, refs),
				UpdatedAt:     now,
			})
		}
	}
	addFiltered(rep.FilteredOpportunities)
	if rep.RankingSummary != nil {
		addFiltered(rep.RankingSummary.FilteredOpportunities)
	}
	return ic.persistWorkspaceOpportunityIndex(pol.WorkspaceHash, entries)
}
