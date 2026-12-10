package orchestrator

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/intel"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

const (
	autoReviewMaxPassesPerWorker = 2
	autoReviewClaimTTL           = session.DefaultAutoReviewClaimTTL
	autoReviewMaxAdvisoryChars   = 1180
	autoReviewMaxStaticFacts     = 12
	autoReviewMaxDisagreements   = 8
	autoReviewMaxGraphFiles      = 500
)

// LocalAutoReviewRequest configures a strictly local, advisory multi-model code review
// over uncommitted workspace changes (zero GitHub upload, zero PassBinding mutation, INV-1).
type LocalAutoReviewRequest struct {
	WorkspacePath  string
	Force          bool
	StaticOnly     bool
	Trigger        string // "post_tool" | "stop" | "worker" | "cli_review"
	OwnerToken     string
	Generation     uint64
	HostClientName string
	CallerFamily   string
	SpawnSuccessor func(nextWSPath string) error
}

// LocalAutoReviewRunResult wraps the unmodified persisted AutoReviewReport alongside
// per-invocation cache-hit, cost, elapsed, ownership-busy, and follow-up signals
// without mutating persisted fields that participate in RecordDigest (F-003, F-004, F-005).
type LocalAutoReviewRunResult struct {
	Report             *types.AutoReviewReport
	CacheHit           bool
	IncrementalCostUSD float64
	ElapsedMs          int64
	NeedsFollowUp      bool
	PendingGeneration  uint64
	OwnershipBusy      bool
}

// HookEditNotice captures a native host PostToolUse edit event for fast debounced scheduling
// and deferred unread advisory polling (F-004, F-005, F-018).
type HookEditNotice struct {
	WorkspacePath  string
	EditedPaths    []string
	HostFormat     string
	HostClientName string
	CallerFamily   string
	Now            time.Time
}

// HookEditResult summarizes debounce scheduling decisions and any undelivered digest-verified
// advisory ready for zero-command injection into the calling host lifecycle event (F-018).
type HookEditResult struct {
	WorkspaceHash       string
	SnapshotID          string
	Generation          uint64
	ShouldTriggerWorker bool
	Debounced           bool
	UnreadAdvisory      *types.AutoReviewReport
}

// RecordHookEditAndPollAdvisory executes the fast (<150ms) PostToolUse scheduling path:
// validates workspace policy, collects the separated canonical local snapshot, increments
// PendingGeneration in AutoReviewStore, checks whether an unread digest-verified advisory
// exists (F-018), and evaluates debounce/threshold/active-claim rules to decide whether a
// detached review worker should be spawned.
func (s *Service) RecordHookEditAndPollAdvisory(ctx context.Context, notice HookEditNotice) (*HookEditResult, error) {
	if s == nil || s.cfg == nil || s.autoReviewStore == nil {
		return nil, errors.New("auto-review service is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	wsPath := strings.TrimSpace(notice.WorkspacePath)
	if wsPath == "" {
		return nil, errors.New("workspace_path is required")
	}
	if err := config.ValidateNoWorkspaceStoreOverlap(wsPath, s.sessionsDir); err != nil {
		return nil, err
	}
	pol, err := config.ResolveWorkspacePolicyStrict(s.cfg, wsPath)
	if err != nil {
		return nil, err
	}
	sb, err := sandbox.New(filepath.FromSlash(pol.CanonicalWorkspace), nil, pol.DenyGlobs)
	if err != nil {
		return nil, err
	}

	autoCfg := s.cfg.AutoReview.ResolveAutoReviewConfig()
	now := notice.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	// Read prior state artifact-free BEFORE RecordLocalChange mutates LastEditAt.
	var prevState *session.AutoReviewWorkspaceState
	if loaded, lerr := s.autoReviewStore.LoadStateArtifactFree(pol.WorkspaceHash); lerr == nil {
		prevState = loaded
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return nil, fmt.Errorf("load prior auto-review state: %w", lerr)
	}

	snap, err := CollectLocalReviewSnapshot(ctx, sb, autoCfg.ExcludeGlobs, autoCfg.MaxDiffBytes)
	if err != nil {
		return nil, err
	}

	hostClientName, callerFamily := resolveHookHostClientAndFamily(notice.HostFormat, notice.HostClientName, notice.CallerFamily)
	state, err := s.autoReviewStore.RecordLocalChangeWithHost(
		pol.WorkspaceHash,
		pol.CanonicalWorkspace,
		snap.CanonicalSnapshotID,
		snap.ChangedFiles,
		snap.ChangedLines,
		hostClientName,
		callerFamily,
		now,
	)
	if err != nil {
		return nil, err
	}

	res := &HookEditResult{
		WorkspaceHash: pol.WorkspaceHash,
		SnapshotID:    snap.CanonicalSnapshotID,
		Generation:    state.PendingGeneration,
	}

	// Surface undelivered digest-verified advisory report (F-018) with snapshot ring-buffer dedupe.
	if state.LatestReview != nil &&
		state.LatestReview.DigestVerified &&
		!state.LatestReview.DeliveredToHost &&
		strings.TrimSpace(state.LatestReview.SnapshotID) != "" &&
		isDeliverableAutoReviewStatus(state.LatestReview.Status) &&
		!session.HasDeliveredSnapshot(state, state.LatestReview.SnapshotID) {
		res.UnreadAdvisory = types.CloneAutoReviewReport(state.LatestReview)
	}

	if !autoCfg.EffectiveAutoReviewEnabled() {
		return res, nil
	}

	hasLiveClaim := state.ActiveClaim != nil && state.ActiveClaim.PID > 0 && now.Before(state.ActiveClaim.ExpiresAt)
	if hasLiveClaim {
		return res, nil
	}

	alreadyReviewedSnapshot := state.LatestReview != nil &&
		state.LatestReview.DigestVerified &&
		state.LatestReview.SnapshotID == snap.CanonicalSnapshotID &&
		state.LatestReview.Status == "completed"

	hasQueuedOrUnattempted := prevState != nil && (prevState.QueuedBusy ||
		(prevState.PendingGeneration > prevState.CompletedGeneration && prevState.PendingGeneration > prevState.LastAttemptedGeneration))

	meetsThreshold := !snap.Clean && snap.ChangedLines >= autoCfg.MinChangedLines
	if !meetsThreshold && !hasQueuedOrUnattempted {
		return res, nil
	}
	if alreadyReviewedSnapshot && !hasQueuedOrUnattempted {
		return res, nil
	}

	debounceDur := time.Duration(autoCfg.EffectiveDebounceSeconds()) * time.Second
	if debounceDur > 0 && prevState != nil {
		lastActivity := prevState.LastEditAt
		if prevState.LatestReview != nil && prevState.LatestReview.CreatedAt.After(lastActivity) {
			lastActivity = prevState.LatestReview.CreatedAt
		}
		if !lastActivity.IsZero() && now.Sub(lastActivity) < debounceDur {
			res.Debounced = true
			res.ShouldTriggerWorker = false
			return res, nil
		}
	}

	res.ShouldTriggerWorker = true
	return res, nil
}

func isDeliverableAutoReviewStatus(status string) bool {
	switch strings.TrimSpace(status) {
	case "completed", "degraded", "static_only", "provider_unavailable", "budget_exhausted":
		return true
	default:
		return false
	}
}

// RunLocalAutoReview executes a 100% local, strictly advisory multi-model code review
// (zero GitHub upload, zero PassBinding mutation, INV-1) using separated diff snapshots,
// read-only in-memory static KG facts, dual per-review + workspace budget ledgers (F-006),
// parallel tool-free cross-family reviewers with live egress + BeforeSend ownership checks
// (F-005, F-008), deterministic file:line grounding, and SHA-256 digest-verified persistence.
func (s *Service) RunLocalAutoReview(ctx context.Context, req LocalAutoReviewRequest) (*types.AutoReviewReport, error) {
	res, err := s.RunLocalAutoReviewDetailed(ctx, req)
	if err != nil {
		return nil, err
	}
	if res == nil {
		return nil, nil
	}
	return res.Report, nil
}

// RunLocalAutoReviewDetailed executes a local auto-review and returns the unmodified
// persisted AutoReviewReport together with invocation-scoped cache-hit, cost, elapsed,
// ownership-busy, and follow-up generation signals (F-003, F-004, F-005).
func (s *Service) RunLocalAutoReviewDetailed(ctx context.Context, req LocalAutoReviewRequest) (*LocalAutoReviewRunResult, error) {
	return s.runLocalAutoReviewInternal(ctx, req)
}

func (s *Service) runLocalAutoReviewInternal(
	ctx context.Context,
	req LocalAutoReviewRequest,
) (*LocalAutoReviewRunResult, error) {
	if s == nil || s.cfg == nil || s.autoReviewStore == nil {
		return nil, errors.New("auto-review service is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	wsPath := strings.TrimSpace(req.WorkspacePath)
	if wsPath == "" {
		return nil, errors.New("workspace_path is required")
	}
	if err := config.ValidateNoWorkspaceStoreOverlap(wsPath, s.sessionsDir); err != nil {
		return nil, err
	}

	start := time.Now()
	pol, err := config.ResolveWorkspacePolicyStrict(s.cfg, wsPath)
	if err != nil {
		return nil, err
	}
	sb, err := sandbox.New(filepath.FromSlash(pol.CanonicalWorkspace), nil, pol.DenyGlobs)
	if err != nil {
		return nil, err
	}

	autoCfg := s.cfg.AutoReview.ResolveAutoReviewConfig()
	snap, err := CollectLocalReviewSnapshot(ctx, sb, autoCfg.ExcludeGlobs, autoCfg.MaxDiffBytes)
	if err != nil {
		return nil, err
	}

	reviewID := mintAutoReviewID()
	effectiveReq := req
	baseReport := func() *types.AutoReviewReport {
		return &types.AutoReviewReport{
			SchemaVersion:    types.AutoReviewSchemaVersion,
			ReviewID:         reviewID,
			WorkspaceHash:    pol.WorkspaceHash,
			WorkspacePath:    pol.CanonicalWorkspace,
			SnapshotID:       snap.CanonicalSnapshotID,
			Generation:       effectiveReq.Generation,
			ChangedFiles:     types.CloneStringSlice(snap.ChangedFiles),
			StagedFiles:      types.CloneStringSlice(snap.StagedFiles),
			UnstagedFiles:    types.CloneStringSlice(snap.UnstagedFiles),
			UntrackedFiles:   types.CloneStringSlice(snap.UntrackedFiles),
			DeletedFiles:     types.CloneStringSlice(snap.DeletedFiles),
			RenamedFiles:     types.CloneStringSlice(snap.RenamedFiles),
			Truncated:        snap.Truncated,
			OmittedFiles:     types.CloneStringSlice(snap.OmittedFiles),
			IncompleteReason: snap.IncompleteReason,
			CreatedAt:        time.Now().UTC().Round(0),
		}
	}

	// Step c: Clean workspace -> fast idle return ($0).
	if snap.Clean {
		elapsed := time.Since(start).Milliseconds()
		rep := baseReport()
		rep.Status = "idle"
		rep.ReasoningStatus = types.ReasoningStatusStaticOnly
		rep.ReasoningWhy = "workspace has no uncommitted local changes to review"
		rep.PrimarySynthesis = "Working tree is clean; no local changes require review."
		rep.CostUSD = 0
		rep.DurationMs = elapsed
		rep.RecordDigest = session.ComputeAutoReviewReportDigest(rep)
		rep.DigestVerified = session.VerifyAutoReviewReportDigest(rep)
		if ownerTok := strings.TrimSpace(req.OwnerToken); ownerTok != "" {
			needsFU, nGen, cerr := s.autoReviewStore.CompleteClaim(pol.WorkspaceHash, ownerTok, rep, time.Time{})
			if cerr != nil {
				return nil, cerr
			}
			return &LocalAutoReviewRunResult{
				Report:             rep,
				IncrementalCostUSD: 0,
				ElapsedMs:          elapsed,
				NeedsFollowUp:      needsFU,
				PendingGeneration:  nGen,
			}, nil
		}
		return &LocalAutoReviewRunResult{
			Report:             rep,
			IncrementalCostUSD: 0,
			ElapsedMs:          elapsed,
		}, nil
	}

	// Fast artifact-free snapshot dedupe for unowned invocations ONLY when no claim record
	// exists on disk; if a claim record exists, fall through to ClaimPendingReview so live
	// ownership returns OwnershipBusy without touching providers (F-003, F-005).
	ownerTok := strings.TrimSpace(req.OwnerToken)
	if ownerTok == "" && !req.Force {
		if existingState, lerr := s.autoReviewStore.LoadStateArtifactFree(pol.WorkspaceHash); lerr == nil && existingState != nil && existingState.ActiveClaim == nil && existingState.LatestReview != nil {
			prev := existingState.LatestReview
			if prev.DigestVerified &&
				prev.SnapshotID == snap.CanonicalSnapshotID &&
				prev.Status == "completed" {
				return &LocalAutoReviewRunResult{
					Report:             types.CloneAutoReviewReport(prev),
					CacheHit:           true,
					IncrementalCostUSD: 0,
					ElapsedMs:          time.Since(start).Milliseconds(),
				}, nil
			}
		}
	}

	// Step d1: Acquire or verify workspace single-flight claim BEFORE any static analysis,
	// model selection, or outbound provider dispatch (F-003).
	var claimState *session.AutoReviewWorkspaceState
	if ownerTok == "" {
		tok, gen, claimed, st, cerr := s.autoReviewStore.ClaimPendingReview(
			pol.WorkspaceHash,
			pol.CanonicalWorkspace,
			snap.CanonicalSnapshotID,
			os.Getpid(),
			autoReviewClaimTTL,
			time.Time{},
		)
		if cerr != nil {
			return nil, cerr
		}
		if !claimed {
			elapsed := time.Since(start).Milliseconds()
			busyRep := baseReport()
			busyRep.Status = "running"
			busyRep.ReasoningStatus = types.ReasoningStatusStaticOnly
			busyRep.ReasoningWhy = "another live auto-review worker already owns this workspace"
			busyRep.PrimarySynthesis = "Skipped local review because another live auto-review worker already holds workspace ownership."
			busyRep.CostUSD = 0
			busyRep.DurationMs = elapsed
			return &LocalAutoReviewRunResult{
				Report:             busyRep,
				IncrementalCostUSD: 0,
				ElapsedMs:          elapsed,
				OwnershipBusy:      true,
			}, nil
		}
		ownerTok = tok
		claimState = st
		// Always release locally acquired claims (on success, error, early exit, or panic).
		// Callers that supply their own req.OwnerToken retain ownership and release themselves.
		defer func() {
			_ = s.autoReviewStore.ReleaseClaim(pol.WorkspaceHash, ownerTok, false, time.Time{})
		}()
		if effectiveReq.Generation == 0 {
			effectiveReq.Generation = gen
		}
		if effectiveReq.HostClientName == "" && effectiveReq.CallerFamily == "" && claimState != nil && claimState.ActiveClaim != nil {
			effectiveReq.HostClientName = claimState.ActiveClaim.HostClientName
			effectiveReq.CallerFamily = claimState.ActiveClaim.CallerFamily
		}
	} else {
		owned, verr := s.autoReviewStore.VerifyClaimOwnership(pol.WorkspaceHash, ownerTok, time.Time{})
		if verr != nil {
			return nil, verr
		}
		if !owned {
			return nil, fmt.Errorf("%w: auto-review claim expired or superseded before provider dispatch", session.ErrAutoReviewOwnershipLost)
		}
		if st, lerr := s.autoReviewStore.LoadStateArtifactFree(pol.WorkspaceHash); lerr == nil && st != nil {
			claimState = st
			if effectiveReq.Generation == 0 && st.ActiveClaim != nil {
				effectiveReq.Generation = st.ActiveClaim.Generation
			}
			if effectiveReq.HostClientName == "" && effectiveReq.CallerFamily == "" {
				if st.ActiveClaim != nil {
					effectiveReq.HostClientName = st.ActiveClaim.HostClientName
					effectiveReq.CallerFamily = st.ActiveClaim.CallerFamily
				} else {
					effectiveReq.HostClientName = st.PendingHostClientName
					effectiveReq.CallerFamily = st.PendingCallerFamily
				}
			}
		}
	}

	// Step d2: Snapshot deduplication unless Force is explicitly requested (F-005).
	// NEVER mutate Deduped, CostUSD, or DurationMs on the cloned persisted AutoReviewReport!
	if !req.Force && claimState != nil && claimState.LatestReview != nil {
		prev := claimState.LatestReview
		if prev.DigestVerified &&
			prev.SnapshotID == snap.CanonicalSnapshotID &&
			prev.Status == "completed" {
			cached := types.CloneAutoReviewReport(prev)
			needsFU, nGen, cerr := s.autoReviewStore.CompleteClaim(pol.WorkspaceHash, ownerTok, prev, time.Time{})
			if cerr != nil {
				return nil, cerr
			}
			return &LocalAutoReviewRunResult{
				Report:             cached,
				CacheHit:           true,
				IncrementalCostUSD: 0,
				ElapsedMs:          time.Since(start).Milliseconds(),
				NeedsFollowUp:      needsFU,
				PendingGeneration:  nGen,
			}, nil
		}
	}

	finalizeAndPersist := func(rep *types.AutoReviewReport) (*LocalAutoReviewRunResult, error) {
		rep.SchemaVersion = types.AutoReviewSchemaVersion
		if strings.TrimSpace(rep.ReviewID) == "" {
			rep.ReviewID = mintAutoReviewID()
		}
		if rep.Generation == 0 {
			rep.Generation = effectiveReq.Generation
		}
		if rep.CreatedAt.IsZero() {
			rep.CreatedAt = time.Now().UTC().Round(0)
		} else {
			rep.CreatedAt = rep.CreatedAt.UTC().Round(0)
		}
		elapsed := time.Since(start).Milliseconds()
		rep.DurationMs = elapsed
		rep.RecordDigest = session.ComputeAutoReviewReportDigest(rep)
		rep.DigestVerified = session.VerifyAutoReviewReportDigest(rep)

		needsFU, nGen, cerr := s.autoReviewStore.CompleteClaim(pol.WorkspaceHash, ownerTok, rep, time.Time{})
		if cerr != nil {
			return nil, cerr
		}
		return &LocalAutoReviewRunResult{
			Report:             rep,
			CacheHit:           false,
			IncrementalCostUSD: rep.CostUSD,
			ElapsedMs:          elapsed,
			NeedsFollowUp:      needsFU,
			PendingGeneration:  nGen,
		}, nil
	}

	// Step e: Collect read-only static facts + incremental in-memory KG slice (ZERO workspace/store writes).
	staticFacts := s.collectAutoReviewStaticFacts(ctx, sb, pol, snap)

	// Step f: Decide reasoning layer (static-only vs multi-model).
	if staticReason, stayStatic := s.shouldStayStaticAutoReview(effectiveReq, autoCfg, snap); stayStatic {
		rep := baseReport()
		rep.Status = "static_only"
		rep.ReasoningStatus = types.ReasoningStatusStaticOnly
		rep.ReasoningWhy = staticReason
		rep.StaticFacts = staticFacts
		rep.PrimarySynthesis = buildStaticAutoReviewSynthesis(snap, staticFacts, staticReason)
		rep.CostUSD = 0
		return finalizeAndPersist(rep)
	}

	// Re-verify live policy & sandbox immediately before model selection and outbound calls.
	livePol, err := config.ResolveWorkspacePolicyStrict(s.cfg, pol.CanonicalWorkspace)
	if err != nil {
		return nil, fmt.Errorf("re-verify workspace policy before local auto-review: %w", err)
	}
	liveSB, err := sandbox.New(filepath.FromSlash(livePol.CanonicalWorkspace), nil, livePol.DenyGlobs)
	if err != nil {
		return nil, fmt.Errorf("re-verify workspace sandbox before local auto-review: %w", err)
	}
	liveDigest := liveSB.DenyPolicyDigest()
	if liveDigest != sb.DenyPolicyDigest() {
		return nil, errors.New("workspace deny policy changed during local auto-review; retry required")
	}

	// Step g & h (part 1): Select up to autoCfg.MaxReviewers distinct non-host external families
	// filtered through live CheckEgressPolicy.
	targets, fallbacks, hostFamily, firstEgressErr := s.selectAutoReviewModels(livePol, effectiveReq, autoCfg.MaxReviewers)
	if len(targets) == 0 {
		rep := baseReport()
		rep.Status = "provider_unavailable"
		rep.ReasoningStatus = types.ReasoningStatusProviderUnavailable
		if firstEgressErr != nil {
			rep.ReasoningWhy = fmt.Sprintf("all candidate providers blocked by workspace egress policy: %v", firstEgressErr)
		} else if hostFamily != "" {
			rep.ReasoningWhy = fmt.Sprintf("no eligible external non-%s reviewer models configured", hostFamily)
		} else {
			rep.ReasoningWhy = "no eligible reviewer models configured"
		}
		rep.StaticFacts = staticFacts
		rep.PrimarySynthesis = buildStaticAutoReviewSynthesis(snap, staticFacts, rep.ReasoningWhy)
		rep.CostUSD = 0
		return finalizeAndPersist(rep)
	}

	// Step g: Dual-ledger per-review + workspace budget coordination (F-006).
	// ONE shared in-memory per-review ledger capped at MaxBudgetUSDPerReview ($0.15 default),
	// layered with durable workspace KnowledgeStore ledger with opBudgetUSD=0 so we NEVER
	// overwrite the workspace ceiling with the per-review cap.
	perReviewCap := autoCfg.MaxBudgetUSDPerReview
	if perReviewCap <= 0 {
		perReviewCap = config.DefaultAutoReviewMaxBudgetUSDPerReview
	}
	perReviewLedger := engine.NewCostLedger(perReviewCap, nil)
	perReviewLedger.SetScope(engine.BudgetScopeRequest)

	wsLedger := newWorkspaceCostLedger(s.knowledgeStore, livePol.WorkspaceHash, livePol.CanonicalWorkspace, 0)
	if wsLedger != nil {
		wsLedger.SetScope(engine.BudgetScopeWorkspace)
	}
	suiteLedger := suiteCostLedgerFromContext(ctx)
	if suiteLedger != nil && suiteLedger.Scope() == "" {
		suiteLedger.SetScope(engine.BudgetScopeSuite)
	}

	if budgetErr := checkAutoReviewBudgetPreflight(ctx, suiteLedger, perReviewLedger, wsLedger); budgetErr != nil {
		if errors.Is(budgetErr, context.Canceled) || errors.Is(budgetErr, context.DeadlineExceeded) {
			return nil, budgetErr
		}
		rep := baseReport()
		rep.Status = "budget_exhausted"
		rep.ReasoningStatus = types.ReasoningStatusBudgetExhausted
		rep.ReasoningWhy = budgetErr.Error()
		rep.StaticFacts = staticFacts
		rep.PrimarySynthesis = buildStaticAutoReviewSynthesis(snap, staticFacts, "budget exhausted before outbound provider call: "+budgetErr.Error())
		rep.CostUSD = 0
		return finalizeAndPersist(rep)
	}

	// Step h (part 2): Run selected external reviewers concurrently (DisableTools=true)
	// with live deny-policy, egress, and BeforeSend claim-ownership verification (F-003, F-005).
	sysPrompt, userPrompt := buildLocalAutoReviewPrompts(snap, staticFacts)
	outcomes := s.executeAutoReviewWorkers(
		ctx,
		livePol,
		liveDigest,
		targets,
		fallbacks,
		sysPrompt,
		userPrompt,
		ownerTok,
		wsLedger,
		suiteLedger,
		perReviewLedger,
	)

	// Step i: Deterministic synthesis, file:line grounding, deduplication, and disagreement detection.
	rep, ownerLostErr := synthesizeAutoReviewOutcomes(baseReport(), liveSB, snap, staticFacts, targets, outcomes, perReviewLedger)
	if ownerLostErr != nil {
		return nil, ownerLostErr
	}
	if ctxErr := ctx.Err(); ctxErr != nil && rep != nil && rep.Status == "provider_unavailable" {
		return nil, ctxErr
	}

	return finalizeAndPersist(rep)
}

// RunAutoReviewWorkerPass executes the bounded single-flight detached worker lifecycle (F-005):
//  1. Claims workspace ownership under <wsHash>.lock (unless ownerToken already provided).
//  2. Acquires a bounded global concurrency slot under _slots.lock (reaping dead/expired PIDs;
//     marks QueuedBusy=true and returns status="queued_busy" if slots are full).
//  3. Runs up to maxPassesPerWorker=2 review passes (initial claim + at most 1 inline follow-up
//     via RenewClaimForInlineFollowUp when new edits arrived during pass 1).
//  4. Releases workspace claim and global slot independently (never nested).
//  5. Scans FindNextPendingWorkspace right after release and invokes spawnSuccessor once if any
//     pending/queued workspace remains, guaranteeing zero stranded queue items without extra host events.
func (s *Service) RunAutoReviewWorkerPass(
	ctx context.Context,
	wsPath, ownerToken string,
	spawnSuccessor func(nextWSPath string) error,
) (*types.AutoReviewReport, error) {
	return s.RunAutoReviewWorkerPassWithHost(ctx, wsPath, ownerToken, "", "", spawnSuccessor)
}

// RunAutoReviewWorkerPassWithHost executes the bounded single-flight detached worker lifecycle
// with optional fallback host provenance (used only when the claimed generation carries no
// persisted HostClientName / CallerFamily) (F-005, F-006).
func (s *Service) RunAutoReviewWorkerPassWithHost(
	ctx context.Context,
	wsPath, ownerToken, fallbackHostClient, fallbackCallerFamily string,
	spawnSuccessor func(nextWSPath string) error,
) (*types.AutoReviewReport, error) {
	if s == nil || s.cfg == nil || s.autoReviewStore == nil {
		return nil, errors.New("auto-review service is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	wsPath = strings.TrimSpace(wsPath)
	if wsPath == "" {
		return nil, errors.New("workspace_path is required")
	}
	if err := config.ValidateNoWorkspaceStoreOverlap(wsPath, s.sessionsDir); err != nil {
		return nil, err
	}

	pol, err := config.ResolveWorkspacePolicyStrict(s.cfg, wsPath)
	if err != nil {
		return nil, err
	}
	wsHash := pol.WorkspaceHash
	canonWS := pol.CanonicalWorkspace
	autoCfg := s.cfg.AutoReview.ResolveAutoReviewConfig()
	pid := os.Getpid()
	fallbackHostClient = strings.TrimSpace(fallbackHostClient)
	fallbackCallerFamily = strings.TrimSpace(fallbackCallerFamily)

	extractClaimHost := func(st *session.AutoReviewWorkspaceState) (string, string) {
		if st != nil && st.ActiveClaim != nil {
			h := strings.TrimSpace(st.ActiveClaim.HostClientName)
			f := strings.TrimSpace(st.ActiveClaim.CallerFamily)
			if h != "" || f != "" {
				return h, f
			}
		}
		if st != nil {
			h := strings.TrimSpace(st.PendingHostClientName)
			f := strings.TrimSpace(st.PendingCallerFamily)
			if h != "" || f != "" {
				return h, f
			}
		}
		return fallbackHostClient, fallbackCallerFamily
	}

	// Step 1: Acquire or verify workspace claim under <wsHash>.lock.
	ownerToken = strings.TrimSpace(ownerToken)
	var claimedGen uint64
	var claimHostClient, claimCallerFamily string
	if ownerToken == "" {
		tok, gen, claimed, st, cerr := s.autoReviewStore.ClaimPendingReview(
			wsHash,
			canonWS,
			"",
			pid,
			autoReviewClaimTTL,
			time.Time{},
		)
		if cerr != nil {
			return nil, cerr
		}
		if !claimed {
			if st != nil && st.LatestReview != nil {
				return types.CloneAutoReviewReport(st.LatestReview), nil
			}
			return &types.AutoReviewReport{
				SchemaVersion:   types.AutoReviewSchemaVersion,
				WorkspaceHash:   wsHash,
				WorkspacePath:   canonWS,
				Status:          "running",
				ReasoningStatus: types.ReasoningStatusStaticOnly,
				ReasoningWhy:    "another live auto-review worker already owns this workspace",
				CreatedAt:       time.Now().UTC(),
			}, nil
		}
		ownerToken = tok
		claimedGen = gen
		claimHostClient, claimCallerFamily = extractClaimHost(st)
	} else {
		owned, verr := s.autoReviewStore.VerifyClaimOwnership(wsHash, ownerToken, time.Time{})
		if verr != nil {
			return nil, verr
		}
		if !owned {
			return nil, fmt.Errorf("%w: provided owner_token is not active for workspace %s", session.ErrAutoReviewOwnershipLost, wsHash)
		}
		if st, lerr := s.autoReviewStore.LoadStateArtifactFree(wsHash); lerr == nil && st != nil {
			if st.ActiveClaim != nil {
				claimedGen = st.ActiveClaim.Generation
			}
			claimHostClient, claimCallerFamily = extractClaimHost(st)
		} else {
			claimHostClient = fallbackHostClient
			claimCallerFamily = fallbackCallerFamily
		}
	}

	// Step 2: Acquire global concurrency slot under _slots.lock (independent lock, NEVER nested).
	acquired, _, slotErr := s.autoReviewStore.AcquireGlobalSlot(
		wsHash,
		canonWS,
		ownerToken,
		pid,
		autoReviewClaimTTL,
		autoCfg.MaxConcurrentWorkspaces,
		time.Time{},
	)
	if slotErr != nil {
		_ = s.autoReviewStore.ReleaseClaim(wsHash, ownerToken, true, time.Time{})
		return nil, slotErr
	}
	if !acquired {
		_ = s.autoReviewStore.ReleaseClaim(wsHash, ownerToken, true, time.Time{})
		rep := &types.AutoReviewReport{
			SchemaVersion:   types.AutoReviewSchemaVersion,
			ReviewID:        mintAutoReviewID(),
			WorkspaceHash:   wsHash,
			WorkspacePath:   canonWS,
			Generation:      claimedGen,
			Status:          "queued_busy",
			ReasoningStatus: types.ReasoningStatusStaticOnly,
			ReasoningWhy:    fmt.Sprintf("all %d global auto-review worker slot(s) busy; queued for automatic wakeup on slot release", autoCfg.MaxConcurrentWorkspaces),
			CreatedAt:       time.Now().UTC(),
		}
		rep.RecordDigest = session.ComputeAutoReviewReportDigest(rep)
		rep.DigestVerified = session.VerifyAutoReviewReportDigest(rep)
		return rep, nil
	}

	// Step 4 & 5: Always release claim and global slot independently before draining next pending work.
	defer func() {
		_ = s.autoReviewStore.ReleaseClaim(wsHash, ownerToken, false, time.Time{})
		_ = s.autoReviewStore.ReleaseGlobalSlot(wsHash, ownerToken)
		if spawnSuccessor != nil {
			if nextWork, ferr := s.autoReviewStore.FindNextPendingWorkspace(time.Time{}); ferr == nil && nextWork != nil && strings.TrimSpace(nextWork.WorkspacePath) != "" {
				_ = spawnSuccessor(nextWork.WorkspacePath)
			}
		}
	}()

	// Step 3: Execute up to autoReviewMaxPassesPerWorker (2) passes.
	var lastReport *types.AutoReviewReport
	for pass := 1; pass <= autoReviewMaxPassesPerWorker; pass++ {
		if err := ctx.Err(); err != nil {
			return lastReport, err
		}
		res, rerr := s.RunLocalAutoReviewDetailed(ctx, LocalAutoReviewRequest{
			WorkspacePath:  canonWS,
			Trigger:        "worker",
			OwnerToken:     ownerToken,
			Generation:     claimedGen,
			HostClientName: claimHostClient,
			CallerFamily:   claimCallerFamily,
			SpawnSuccessor: spawnSuccessor,
		})
		if rerr != nil {
			return lastReport, rerr
		}
		if res != nil {
			lastReport = res.Report
		}
		if res == nil || !res.NeedsFollowUp || pass >= autoReviewMaxPassesPerWorker {
			break
		}
		renewedGen, ok, renErr := s.autoReviewStore.RenewClaimForInlineFollowUp(
			wsHash,
			ownerToken,
			"",
			autoReviewClaimTTL,
			time.Time{},
		)
		if renErr != nil || !ok {
			break
		}
		// Refresh global slot TTL idempotently for the inline follow-up pass.
		_, _, _ = s.autoReviewStore.AcquireGlobalSlot(
			wsHash,
			canonWS,
			ownerToken,
			pid,
			autoReviewClaimTTL,
			autoCfg.MaxConcurrentWorkspaces,
			time.Time{},
		)
		claimedGen = renewedGen
		if st, lerr := s.autoReviewStore.LoadStateArtifactFree(wsHash); lerr == nil && st != nil && st.ActiveClaim != nil {
			// Refresh active claim host provenance (e.g. if another host edited during pass 1).
			claimHostClient = strings.TrimSpace(st.ActiveClaim.HostClientName)
			claimCallerFamily = strings.TrimSpace(st.ActiveClaim.CallerFamily)
			if claimHostClient == "" && claimCallerFamily == "" {
				claimHostClient = fallbackHostClient
				claimCallerFamily = fallbackCallerFamily
			}
		}
	}

	return lastReport, nil
}

// FormatAutoReviewAdvisoryText produces a concise, developer-friendly advisory summary
// strictly under 1200 characters suitable for host additionalContext, Antigravity
// systemMessage, or Stop continuation reason.
func FormatAutoReviewAdvisoryText(report *types.AutoReviewReport) string {
	return FormatAutoReviewAdvisoryTextWithCache(report, report != nil && report.Deduped)
}

// FormatAutoReviewAdvisoryTextWithCache formats an advisory summary while indicating
// cache hits from invocation metadata without mutating report.Deduped (F-005).
func FormatAutoReviewAdvisoryTextWithCache(report *types.AutoReviewReport, cacheHit bool) string {
	if report == nil {
		return ""
	}
	var b strings.Builder

	label := report.ReasoningStatus.Label()
	if label == "" {
		label = string(report.ReasoningStatus)
	}
	models := "none"
	if len(report.ModelsUsed) > 0 {
		models = strings.Join(report.ModelsUsed, ", ")
	}
	dedupeTag := ""
	if cacheHit || report.Deduped {
		dedupeTag = " (cached)"
	}
	fmt.Fprintf(&b, "[CrossVerify Local Review]%s status=%s reasoning=%s models=%s",
		dedupeTag, report.Status, label, models)
	if len(report.ChangedFiles) > 0 {
		fmt.Fprintf(&b, " files=%d", len(report.ChangedFiles))
	}
	if report.CostUSD > 0 {
		fmt.Fprintf(&b, " cost=$%.4f", report.CostUSD)
	}
	b.WriteByte('\n')

	if len(report.ConfirmedIssues) > 0 {
		fmt.Fprintf(&b, "Confirmed issues (%d):\n", len(report.ConfirmedIssues))
		for i, iss := range report.ConfirmedIssues {
			if i >= 3 {
				fmt.Fprintf(&b, "- ... +%d more issue(s)\n", len(report.ConfirmedIssues)-3)
				break
			}
			loc := formatFindingLocation(iss)
			sev := strings.ToUpper(strings.TrimSpace(iss.Severity))
			if sev == "" {
				sev = "MEDIUM"
			}
			line := fmt.Sprintf("- [%s] %s %s", sev, loc, truncateAdvisoryPiece(iss.Title, 110))
			if fix := strings.TrimSpace(iss.SuggestedFix); fix != "" {
				line += " -> " + truncateAdvisoryPiece(fix, 100)
			}
			b.WriteString(strings.TrimSpace(line))
			b.WriteByte('\n')
		}
	}

	if len(report.SuggestedImprovements) > 0 {
		fmt.Fprintf(&b, "Suggestions (%d):", len(report.SuggestedImprovements))
		shown := 0
		for _, imp := range report.SuggestedImprovements {
			if shown >= 2 {
				break
			}
			loc := formatFindingLocation(imp)
			b.WriteString(" ")
			if loc != "" {
				b.WriteString(loc)
				b.WriteString(" ")
			}
			b.WriteString(truncateAdvisoryPiece(imp.Title, 80))
			b.WriteString(";")
			shown++
		}
		b.WriteByte('\n')
	}

	if len(report.Disagreements) > 0 {
		fmt.Fprintf(&b, "Model disagreements (%d): %s\n",
			len(report.Disagreements),
			truncateAdvisoryPiece(report.Disagreements[0].Topic, 110))
	}

	if synth := strings.TrimSpace(report.PrimarySynthesis); synth != "" {
		b.WriteString("Summary: ")
		b.WriteString(truncateAdvisoryPiece(synth, 240))
		b.WriteByte('\n')
	} else if why := strings.TrimSpace(report.ReasoningWhy); why != "" {
		b.WriteString("Note: ")
		b.WriteString(truncateAdvisoryPiece(why, 180))
		b.WriteByte('\n')
	}

	if report.Truncated || strings.TrimSpace(report.IncompleteReason) != "" {
		reason := strings.TrimSpace(report.IncompleteReason)
		if reason == "" {
			reason = "diff payload truncated"
		}
		fmt.Fprintf(&b, "Coverage: %s\n", truncateAdvisoryPiece(reason, 120))
	}

	out := strings.TrimSpace(b.String())
	if len(out) > autoReviewMaxAdvisoryChars {
		out = trimUTF8Bytes(out, autoReviewMaxAdvisoryChars-3) + "..."
	}
	return out
}

func formatFindingLocation(f types.AutoReviewFinding) string {
	p := strings.TrimSpace(f.FilePath)
	if p == "" {
		return ""
	}
	if f.Line > 0 {
		return fmt.Sprintf("%s:%d", p, f.Line)
	}
	return p
}

func truncateAdvisoryPiece(s string, maxChars int) string {
	s = strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	if len(s) <= maxChars {
		return s
	}
	if maxChars <= 3 {
		return trimUTF8Bytes(s, maxChars)
	}
	return trimUTF8Bytes(s, maxChars-3) + "..."
}

func mintAutoReviewID() string {
	var buf [6]byte
	if _, err := rand.Read(buf[:]); err == nil {
		return "arev_" + hex.EncodeToString(buf[:])
	}
	return fmt.Sprintf("arev_%d", time.Now().UTC().UnixNano())
}

func (s *Service) shouldStayStaticAutoReview(
	req LocalAutoReviewRequest,
	autoCfg config.AutoReviewConfig,
	snap LocalReviewSnapshot,
) (string, bool) {
	if req.StaticOnly {
		return "static-only mode requested", true
	}
	if s.cfg != nil && s.cfg.Defaults.AdaptiveProjectReasoning != nil && !*s.cfg.Defaults.AdaptiveProjectReasoning {
		return "adaptive_project_reasoning is explicitly disabled in config", true
	}
	if !autoCfg.EffectiveAutoReviewEnabled() && strings.TrimSpace(req.Trigger) != "cli_review" {
		return "auto_review is disabled in operator config", true
	}
	if IsTrivialDiff(snap) {
		return "trivial whitespace, comment, or documentation edit (<= 3 lines)", true
	}
	return "", false
}

func (s *Service) collectAutoReviewStaticFacts(
	ctx context.Context,
	sb *sandbox.Sandbox,
	pol *config.ResolvedWorkspacePolicy,
	snap LocalReviewSnapshot,
) []string {
	var facts []string
	addFact := func(f string) {
		f = strings.TrimSpace(f)
		if f == "" || len(facts) >= autoReviewMaxStaticFacts {
			return
		}
		red, _ := sandbox.RedactSecrets(f)
		facts = append(facts, red)
	}

	shortHead := snap.HeadSHA
	if len(shortHead) > 12 {
		shortHead = shortHead[:12]
	}
	if snap.Branch != "" || shortHead != "" {
		addFact(fmt.Sprintf("git scope: branch=%s head=%s changed_files=%d changed_lines=%d",
			fallbackStr(snap.Branch, "(unborn)"),
			fallbackStr(shortHead, "(none)"),
			len(snap.ChangedFiles),
			snap.ChangedLines))
	} else {
		addFact(fmt.Sprintf("local scope (non-git): files=%d lines=%d", len(snap.ChangedFiles), snap.ChangedLines))
	}

	addFact(fmt.Sprintf("change breakdown: staged=%d unstaged=%d untracked=%d deleted=%d renamed=%d",
		len(snap.StagedFiles), len(snap.UnstagedFiles), len(snap.UntrackedFiles), len(snap.DeletedFiles), len(snap.RenamedFiles)))

	if snap.IncompleteReason != "" {
		addFact("coverage notice: " + snap.IncompleteReason)
	}

	// Read-only incremental in-memory KG slice (ZERO workspace writes, ZERO knowledgeStore writes).
	var existingGraph *types.ProjectKnowledgeGraph
	if s.knowledgeStore != nil && pol != nil {
		if rec, err := s.knowledgeStore.Load(pol.WorkspaceHash); err == nil && rec != nil && rec.Graph != nil {
			cloned := types.CloneProjectKnowledgeGraph(*rec.Graph)
			intel.PurgeDeniedPaths(&cloned, sb)
			existingGraph = &cloned
		}
	}

	graph, gerr := intel.SyncGraph(ctx, sb, existingGraph, intel.SyncOptions{
		WorkspaceHash: pol.WorkspaceHash,
		WorkspacePath: pol.CanonicalWorkspace,
		VerifyContent: false,
		MaxFiles:      autoReviewMaxGraphFiles,
	})
	if gerr == nil && graph != nil {
		intel.PurgeDeniedPaths(graph, sb)

		changedLookup := make(map[string]bool, len(snap.ChangedFiles))
		for _, p := range snap.ChangedFiles {
			changedLookup[p] = true
		}
		modSet := map[string]bool{}
		exportedTouched := 0
		for _, n := range graph.Nodes {
			if n.Path != "" && changedLookup[n.Path] {
				if n.Module != "" {
					modSet[n.Module] = true
				}
				if n.Exported && (n.Kind == types.NodeFunction || n.Kind == types.NodeAPI || n.Kind == types.NodeDataModel) {
					exportedTouched++
				}
			}
		}
		if len(modSet) > 0 {
			mods := sortedMapKeys(modSet)
			if len(mods) > 6 {
				mods = append(mods[:6], fmt.Sprintf("+%d more", len(mods)-6))
			}
			addFact("impacted modules: " + strings.Join(mods, ", "))
		}
		if exportedTouched > 0 {
			addFact(fmt.Sprintf("changed files touch %d exported symbol(s)", exportedTouched))
		}

		if len(snap.ChangedFiles) > 0 {
			if blast, berr := intel.RunQuery(sb, graph, types.QueryBlastRadius, "", snap.ChangedFiles, 2, nil); berr == nil {
				addFact(fmt.Sprintf("blast radius: %d related graph node(s), %d edge(s)", len(blast.Nodes), len(blast.Edges)))
			}
			if testsQ, terr := intel.RunQuery(sb, graph, types.QueryTestsCoveringScope, "", snap.ChangedFiles, 1, nil); terr == nil {
				testPaths := map[string]bool{}
				for _, n := range testsQ.Nodes {
					if n.Kind == types.NodeTest && n.Path != "" {
						testPaths[n.Path] = true
					}
				}
				if len(testPaths) > 0 {
					tp := sortedMapKeys(testPaths)
					if len(tp) > 4 {
						tp = append(tp[:4], fmt.Sprintf("+%d more", len(tp)-4))
					}
					addFact("covering tests observed: " + strings.Join(tp, ", "))
				} else {
					addFact("no covering test files matched changed scope in static graph")
				}
			}
		}
	}

	return facts
}

func (s *Service) selectAutoReviewModels(
	livePol *config.ResolvedWorkspacePolicy,
	req LocalAutoReviewRequest,
	maxReviewers int,
) (targets []types.ModelConfig, fallbacks []types.ModelConfig, hostFamily string, firstEgressErr error) {
	if s.cfg == nil || len(s.cfg.Models) == 0 {
		return nil, nil, "", nil
	}
	if maxReviewers <= 0 {
		maxReviewers = config.DefaultAutoReviewMaxReviewers
	}
	if maxReviewers > config.MaxAutoReviewMaxReviewers {
		maxReviewers = config.MaxAutoReviewMaxReviewers
	}
	hostFamily = config.DetectHostFamily(req.CallerFamily, os.Getenv("CROSSVERIFY_HOST_FAMILY"), req.HostClientName)
	allowSame := s.cfg.Defaults.AllowSameFamily

	var eligible []types.ModelConfig
	for _, m := range s.cfg.Models {
		mFam := normalizeReasoningFamily(m.Family)
		if hostFamily != "" && !allowSame && mFam != "" && strings.EqualFold(mFam, hostFamily) {
			continue
		}
		provName, provCfg, perr := s.cfg.ResolveModelProvider(m)
		if perr != nil {
			continue
		}
		if livePol != nil {
			if eerr := engine.CheckEgressPolicy(&livePol.EgressPolicy, provName, provCfg.Type, provCfg.BaseURL); eerr != nil {
				if firstEgressErr == nil {
					firstEgressErr = eerr
				}
				continue
			}
		}
		eligible = append(eligible, m)
	}
	if len(eligible) == 0 {
		return nil, nil, hostFamily, firstEgressErr
	}

	familyKey := func(m types.ModelConfig) string {
		if fam := normalizeReasoningFamily(m.Family); fam != "" {
			return fam
		}
		if p := strings.ToLower(strings.TrimSpace(m.Provider)); p != "" {
			return p
		}
		return strings.ToLower(strings.TrimSpace(m.Alias))
	}

	seenFamilies := map[string]bool{}
	pickedAliases := map[string]bool{}
	for _, m := range eligible {
		if len(targets) >= maxReviewers {
			break
		}
		fk := familyKey(m)
		if seenFamilies[fk] {
			continue
		}
		seenFamilies[fk] = true
		pickedAliases[m.Alias] = true
		targets = append(targets, m)
	}
	for _, m := range eligible {
		if !pickedAliases[m.Alias] {
			fallbacks = append(fallbacks, m)
		}
	}
	return targets, fallbacks, hostFamily, firstEgressErr
}

func checkAutoReviewBudgetPreflight(
	ctx context.Context,
	suiteLedger *engine.CostLedger,
	perReviewLedger *engine.CostLedger,
	wsLedger *engine.CostLedger,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	checkOne := func(label string, l *engine.CostLedger) error {
		if l == nil {
			return nil
		}
		tot := l.Totals()
		if tot.BoundViolated {
			return fmt.Errorf("%w: %s budget ledger violated: %s", engine.ErrProviderBillingBoundViolated, label, tot.BoundViolationReason)
		}
		if tot.BudgetUSD > 0 && (tot.SpentUSD+tot.ReservedUSD+tot.UncertainUSD) >= tot.BudgetUSD-1e-12 {
			baseErr := fmt.Errorf("%w: %s budget exhausted (spent=%.6f reserved=%.6f uncertain=%.6f cap=%.6f)",
				engine.ErrCostBudgetExceeded, label, tot.SpentUSD, tot.ReservedUSD, tot.UncertainUSD, tot.BudgetUSD)
			scope := l.Scope()
			if scope == "" {
				scope = label
			}
			return &engine.ScopedCostBudgetError{Scope: scope, Err: baseErr}
		}
		return nil
	}
	if err := checkOne("suite", suiteLedger); err != nil {
		return err
	}
	if err := checkOne("per_review", perReviewLedger); err != nil {
		return err
	}
	if err := checkOne("workspace", wsLedger); err != nil {
		return err
	}
	return nil
}

type autoReviewRawFinding struct {
	Severity     string `json:"severity"`
	Category     string `json:"category"`
	Title        string `json:"title"`
	Description  string `json:"description"`
	FilePath     string `json:"file_path"`
	File         string `json:"file"`
	Line         int    `json:"line"`
	SuggestedFix string `json:"suggested_fix"`
	Fix          string `json:"fix"`
}

type autoReviewRawDisagreement struct {
	Topic    string `json:"topic"`
	Position string `json:"position"`
}

type autoReviewModelPayload struct {
	Summary               string                      `json:"summary"`
	ConfirmedIssues       []autoReviewRawFinding      `json:"confirmed_issues"`
	SuggestedImprovements []autoReviewRawFinding      `json:"suggested_improvements"`
	Disagreements         []autoReviewRawDisagreement `json:"disagreements"`
}

type autoReviewWorkerOutcome struct {
	target    types.ModelConfig
	usedModel types.ModelConfig
	payload   autoReviewModelPayload
	rawText   string
	warnings  []string
	err       error
}

func buildLocalAutoReviewPrompts(snap LocalReviewSnapshot, staticFacts []string) (string, string) {
	sysPrompt := strings.Join([]string{
		"You are an independent senior software engineer performing a fast, strictly local, tool-free code review of uncommitted changes.",
		"Analyze ONLY the provided diff sections and static facts. Do NOT invent files or line numbers that are not supported by the diff.",
		"Emit ONLY a single valid JSON object (no surrounding prose) matching this exact schema:",
		`{`,
		`  "summary": "1-2 sentence overall assessment",`,
		`  "confirmed_issues": [`,
		`    {"severity": "CRITICAL|HIGH|MEDIUM|LOW", "category": "bug|security|concurrency|error_handling|correctness|performance|maintainability", "title": "short title", "description": "concrete root cause", "file_path": "relative/path.ext", "line": 42, "suggested_fix": "minimal fix"}`,
		`  ],`,
		`  "suggested_improvements": [`,
		`    {"severity": "MEDIUM|LOW|INFO", "category": "testing|maintainability|performance|ergonomics", "title": "short title", "description": "concrete rationale", "file_path": "relative/path.ext", "line": 10, "suggested_fix": "concise improvement"}`,
		`  ],`,
		`  "disagreements": [`,
		`    {"topic": "optional tradeoff/counterpoint", "position": "your concise position"}`,
		`  ]`,
		`}`,
		"If there are no defects, return empty arrays for confirmed_issues and suggested_improvements.",
	}, "\n")

	var user strings.Builder
	user.WriteString("LOCAL CODE REVIEW TARGET\n")
	if snap.Branch != "" {
		fmt.Fprintf(&user, "Branch: %s\n", snap.Branch)
	}
	if snap.HeadSHA != "" {
		fmt.Fprintf(&user, "HEAD: %s\n", snap.HeadSHA)
	}
	if len(snap.ChangedFiles) > 0 {
		fmt.Fprintf(&user, "Changed files (%d): %s\n", len(snap.ChangedFiles), strings.Join(snap.ChangedFiles, ", "))
	}
	if len(staticFacts) > 0 {
		user.WriteString("\nSTATIC FACTS:\n")
		for _, f := range staticFacts {
			user.WriteString("- ")
			user.WriteString(f)
			user.WriteByte('\n')
		}
	}
	if snap.Truncated || snap.IncompleteReason != "" {
		fmt.Fprintf(&user, "\nCOVERAGE NOTE: %s\n", fallbackStr(snap.IncompleteReason, "diff payload truncated"))
	}
	user.WriteString("\nLOCAL DIFF PAYLOAD:\n")
	user.WriteString(snap.DiffPayload)
	return sysPrompt, user.String()
}

func (s *Service) executeAutoReviewWorkers(
	ctx context.Context,
	livePol *config.ResolvedWorkspacePolicy,
	liveDigest string,
	targets []types.ModelConfig,
	fallbacks []types.ModelConfig,
	sysPrompt string,
	userPrompt string,
	ownerToken string,
	wsLedger *engine.CostLedger,
	suiteLedger *engine.CostLedger,
	perReviewLedger *engine.CostLedger,
) []autoReviewWorkerOutcome {
	outcomes := make([]autoReviewWorkerOutcome, len(targets))
	limiter := newRequestCallLimiter(len(targets)*2 + 1)
	egressCopy := livePol.EgressPolicy
	ownerToken = strings.TrimSpace(ownerToken)

	auditLabel := "autorev:" + livePol.WorkspaceHash
	if len(livePol.WorkspaceHash) > 12 {
		auditLabel = "autorev:" + livePol.WorkspaceHash[:12]
	}

	runParallelToolFreeWorkers(targets, fallbacks, func(idx int, target types.ModelConfig, fbs, _ []types.ModelConfig) {
		eng, eerr := resolveReviewerEngine(s.cfg, s.engines, target)
		if eerr != nil {
			outcomes[idx] = autoReviewWorkerOutcome{target: target, err: eerr}
			return
		}
		attemptID, aerr := session.NewAttemptID()
		if aerr != nil {
			attemptID = fmt.Sprintf("ar_att_%d_%d", idx, time.Now().UTC().UnixNano())
		}

		var parseMu sync.Mutex
		accepted := map[modelTurnKey]autoReviewModelPayload{}

		out, rerr := eng.RunRound(ctx, engine.RoundRequest{
			AuditID:               auditLabel,
			AttemptID:             attemptID,
			Round:                 1,
			ReviewerAlias:         "auto-review-" + target.Alias,
			Target:                target,
			FallbackTargets:       fbs,
			AllowFailover:         len(fbs) > 0,
			Sandbox:               nil,
			SystemPrompt:          sysPrompt,
			UserPrompt:            userPrompt,
			ColdStart:             true,
			DisableTools:          true,
			MaxTurns:              2,
			SoftContextBytes:      s.cfg.Defaults.SoftContextBytes,
			HardContextBytes:      s.cfg.Defaults.HardContextBytes,
			EgressPolicy:          &egressCopy,
			CostLedger:            wsLedger,
			SecondaryCostLedger:   suiteLedger,
			AdditionalCostLedgers: []*engine.CostLedger{perReviewLedger},
			BeforeSend: func(_ context.Context) error {
				if err := verifyLiveWorkspacePolicyBeforeSend(s.cfg, livePol.CanonicalWorkspace, liveDigest, &egressCopy, ""); err != nil {
					return err
				}
				if ownerToken != "" {
					owned, oerr := s.autoReviewStore.VerifyClaimOwnership(livePol.WorkspaceHash, ownerToken, time.Time{})
					if oerr != nil {
						return fmt.Errorf("%w: verify claim ownership before send: %v", session.ErrAutoReviewOwnershipLost, oerr)
					}
					if !owned {
						return fmt.Errorf("%w: auto-review claim expired or superseded before provider send", session.ErrAutoReviewOwnershipLost)
					}
				}
				return limiter.TryAcquire()
			},
			Validator: func(in engine.TurnValidationInput) engine.TurnValidationResult {
				parsed, perr := parseAutoReviewModelOutput(in.RawAssistantText)
				if perr != nil {
					if in.Turn < in.MaxTurns {
						return engine.TurnValidationResult{
							Accepted:    false,
							RetryPrompt: fmt.Sprintf("Your output was not valid JSON (%v). Emit ONLY a single valid JSON object with summary, confirmed_issues, and suggested_improvements.", perr),
						}
					}
					return engine.TurnValidationResult{FatalErr: fmt.Errorf("parse auto-review output: %w", perr)}
				}
				parseMu.Lock()
				accepted[modelTurnKey{candidate: in.CandidateIndex, turn: in.Turn}] = parsed
				parseMu.Unlock()
				return engine.TurnValidationResult{Accepted: true}
			},
		}, nil)

		if rerr != nil {
			outcomes[idx] = autoReviewWorkerOutcome{target: target, err: rerr, warnings: types.CloneStringSlice(out.Warnings)}
			return
		}
		parseMu.Lock()
		parsed, ok := accepted[modelTurnKey{candidate: out.WinningCandidateIndex, turn: out.FinalTurn}]
		parseMu.Unlock()
		if !ok {
			var perr error
			parsed, perr = parseAutoReviewModelOutput(out.RawAssistantText)
			if perr != nil {
				outcomes[idx] = autoReviewWorkerOutcome{target: target, err: fmt.Errorf("parse final auto-review output: %w", perr)}
				return
			}
		}
		outcomes[idx] = autoReviewWorkerOutcome{
			target:    target,
			usedModel: effectiveOutcomeModel(target, out),
			payload:   parsed,
			rawText:   out.RawAssistantText,
			warnings:  types.CloneStringSlice(out.Warnings),
		}
	})

	return outcomes
}

func parseAutoReviewModelOutput(raw string) (autoReviewModelPayload, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return autoReviewModelPayload{}, errors.New("empty model response")
	}
	jsonText := extractJSONObjectFromText(trimmed)
	if jsonText == "" {
		return autoReviewModelPayload{}, errors.New("no JSON object found in model output")
	}
	var payload autoReviewModelPayload
	if err := json.Unmarshal([]byte(jsonText), &payload); err != nil {
		return autoReviewModelPayload{}, err
	}
	return payload, nil
}

func extractJSONObjectFromText(s string) string {
	// Strip markdown ```json ... ``` fences if present.
	if idx := strings.Index(s, "```"); idx >= 0 {
		rest := s[idx+3:]
		if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
			rest = rest[nl+1:]
		}
		if end := strings.Index(rest, "```"); end >= 0 {
			candidate := strings.TrimSpace(rest[:end])
			if strings.HasPrefix(candidate, "{") && strings.HasSuffix(candidate, "}") {
				return candidate
			}
		}
	}
	start := strings.IndexByte(s, '{')
	if start < 0 {
		return ""
	}
	depth := 0
	inString := false
	escaped := false
	for i := start; i < len(s); i++ {
		c := s[i]
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[start : i+1]
			}
		}
	}
	return ""
}

type groundedFindingRecord struct {
	finding      types.AutoReviewFinding
	modelAlias   string
	modelFamily  string
	isConfirmed  bool
	corroborated []string
}

func synthesizeAutoReviewOutcomes(
	rep *types.AutoReviewReport,
	liveSB *sandbox.Sandbox,
	snap LocalReviewSnapshot,
	staticFacts []string,
	targets []types.ModelConfig,
	outcomes []autoReviewWorkerOutcome,
	perReviewLedger *engine.CostLedger,
) (*types.AutoReviewReport, error) {
	rep.StaticFacts = staticFacts
	if perReviewLedger != nil {
		tot := perReviewLedger.Totals()
		rep.CostUSD = math.Round(tot.SpentUSD*1e6) / 1e6
	}

	var succeeded []autoReviewWorkerOutcome
	var failed []autoReviewWorkerOutcome
	var sawOwnershipLost bool
	var sawBudgetErr bool
	var sawEgressErr bool
	var failureDetails []string

	for _, oc := range outcomes {
		if oc.err != nil {
			failed = append(failed, oc)
			if errors.Is(oc.err, session.ErrAutoReviewOwnershipLost) {
				sawOwnershipLost = true
			}
			if isAutoReviewBudgetError(oc.err) {
				sawBudgetErr = true
			}
			if errors.Is(oc.err, engine.ErrEgressPolicyDenied) {
				sawEgressErr = true
			}
			failureDetails = append(failureDetails, fmt.Sprintf("%s: %v", oc.target.Alias, oc.err))
			continue
		}
		succeeded = append(succeeded, oc)
	}

	// If ownership was lost before any model completed (or on any worker), abort fail-closed
	// so a superseded/expired worker never overwrites LatestReview (F-005).
	if sawOwnershipLost {
		return nil, session.ErrAutoReviewOwnershipLost
	}

	if len(succeeded) == 0 {
		if sawBudgetErr {
			rep.Status = "budget_exhausted"
			rep.ReasoningStatus = types.ReasoningStatusBudgetExhausted
			rep.ReasoningWhy = "local auto-review budget cap reached: " + strings.Join(failureDetails, "; ")
		} else {
			rep.Status = "provider_unavailable"
			rep.ReasoningStatus = types.ReasoningStatusProviderUnavailable
			if sawEgressErr {
				rep.ReasoningWhy = "providers blocked by egress policy: " + strings.Join(failureDetails, "; ")
			} else {
				rep.ReasoningWhy = "all external reviewers unavailable: " + strings.Join(failureDetails, "; ")
			}
		}
		rep.PrimarySynthesis = buildStaticAutoReviewSynthesis(snap, staticFacts, rep.ReasoningWhy)
		return rep, nil
	}

	// Track participating models & distinct normalized families.
	modelSet := map[string]bool{}
	familySet := map[string]bool{}
	var modelsUsed []string
	var familiesUsed []string
	for _, oc := range succeeded {
		used := resolveContributorModel(oc.target, oc.usedModel)
		if used.Alias != "" && !modelSet[used.Alias] {
			modelSet[used.Alias] = true
			modelsUsed = append(modelsUsed, used.Alias)
		}
		fam := normalizeReasoningFamily(used.Family)
		if fam == "" {
			fam = strings.ToLower(strings.TrimSpace(used.Provider))
		}
		if fam != "" && !familySet[fam] {
			familySet[fam] = true
			familiesUsed = append(familiesUsed, fam)
		}
	}
	rep.ModelsUsed = modelsUsed
	rep.ProviderFamilies = familiesUsed

	// Prepare file line-count cache & deleted-file lookup for live disk grounding.
	lineCountCache := map[string]int{} // -1 = missing/unreadable
	deletedLookup := make(map[string]bool, len(snap.DeletedFiles))
	for _, d := range snap.DeletedFiles {
		deletedLookup[d] = true
	}

	groundFinding := func(raw autoReviewRawFinding, used types.ModelConfig, fam string, fromConfirmed bool) (groundedFindingRecord, bool) {
		title := strings.TrimSpace(raw.Title)
		desc := strings.TrimSpace(raw.Description)
		if title == "" {
			if desc == "" {
				return groundedFindingRecord{}, false
			}
			title = truncateAdvisoryPiece(desc, 90)
		}
		rawPath := strings.TrimSpace(raw.FilePath)
		if rawPath == "" {
			rawPath = strings.TrimSpace(raw.File)
		}
		normPath := normalizeCitationRelPath(rawPath)
		if normPath != "" && isSensitiveOrAncestor(liveSB, normPath) {
			// Never leak findings referencing denied/sensitive files.
			return groundedFindingRecord{}, false
		}

		grounded := false
		if normPath != "" {
			if deletedLookup[normPath] {
				grounded = isDeletedFileCitationGrounded(snap, normPath, raw.Line)
			} else {
				totalLines := lookupWorkspaceFileLineCount(liveSB, normPath, lineCountCache)
				if totalLines > 0 && raw.Line >= 1 && raw.Line <= totalLines {
					grounded = true
				}
			}
		}

		sev := normalizeAutoReviewSeverity(raw.Severity, fromConfirmed)
		cat := strings.ToLower(strings.TrimSpace(raw.Category))
		if cat == "" {
			if fromConfirmed {
				cat = "correctness"
			} else {
				cat = "maintainability"
			}
		}
		fix := strings.TrimSpace(raw.SuggestedFix)
		if fix == "" {
			fix = strings.TrimSpace(raw.Fix)
		}
		redTitle, _ := sandbox.RedactSecrets(title)
		redDesc, _ := sandbox.RedactSecrets(desc)
		redFix, _ := sandbox.RedactSecrets(fix)

		// Demote ungrounded confirmed_issues to suggested_improvements rather than asserting them as confirmed.
		keepConfirmed := fromConfirmed && grounded
		if fromConfirmed && !grounded {
			if redDesc != "" {
				redDesc += " [ungrounded citation: file/line not verified on disk]"
			} else {
				redDesc = "[ungrounded citation: file/line not verified on disk]"
			}
		}

		return groundedFindingRecord{
			finding: types.AutoReviewFinding{
				Severity:       sev,
				Category:       cat,
				Title:          redTitle,
				Description:    redDesc,
				FilePath:       normPath,
				Line:           raw.Line,
				Grounded:       grounded,
				ModelAlias:     used.Alias,
				ProviderFamily: fam,
				SuggestedFix:   redFix,
			},
			modelAlias:  used.Alias,
			modelFamily: fam,
			isConfirmed: keepConfirmed,
		}, true
	}

	var allConfirmed []groundedFindingRecord
	var allSuggested []groundedFindingRecord
	var explicitDisagreements []types.AutoReviewDisagreement
	modelSummaries := map[string]string{}

	for _, oc := range succeeded {
		used := resolveContributorModel(oc.target, oc.usedModel)
		fam := normalizeReasoningFamily(used.Family)
		if fam == "" {
			fam = strings.ToLower(strings.TrimSpace(used.Provider))
		}
		if sum := strings.TrimSpace(oc.payload.Summary); sum != "" {
			redSum, _ := sandbox.RedactSecrets(sum)
			modelSummaries[used.Alias] = redSum
		}
		for _, rf := range oc.payload.ConfirmedIssues {
			rec, ok := groundFinding(rf, used, fam, true)
			if !ok {
				continue
			}
			if rec.isConfirmed {
				allConfirmed = append(allConfirmed, rec)
			} else {
				allSuggested = append(allSuggested, rec)
			}
		}
		for _, rf := range oc.payload.SuggestedImprovements {
			rec, ok := groundFinding(rf, used, fam, false)
			if !ok {
				continue
			}
			allSuggested = append(allSuggested, rec)
		}
		for _, d := range oc.payload.Disagreements {
			topic := strings.TrimSpace(d.Topic)
			pos := strings.TrimSpace(d.Position)
			if topic == "" || pos == "" {
				continue
			}
			redTopic, _ := sandbox.RedactSecrets(topic)
			redPos, _ := sandbox.RedactSecrets(pos)
			explicitDisagreements = append(explicitDisagreements, types.AutoReviewDisagreement{
				Topic:             redTopic,
				Positions:         map[string]string{used.Alias: redPos},
				PrimaryResolution: "Review model-specific tradeoff note against local code.",
			})
		}
	}

	// Cluster / deduplicate overlapping findings across models.
	clusteredConfirmed := clusterAutoReviewFindings(allConfirmed)
	clusteredSuggested := clusterAutoReviewFindings(allSuggested)

	// Sort confirmed issues by severity desc, then path, then line.
	sortClusteredFindings(clusteredConfirmed)
	sortClusteredFindings(clusteredSuggested)

	rep.ConfirmedIssues = make([]types.AutoReviewFinding, len(clusteredConfirmed))
	for i, c := range clusteredConfirmed {
		f := c.finding
		f.ID = fmt.Sprintf("ar_iss_%02d", i+1)
		rep.ConfirmedIssues[i] = f
	}
	rep.SuggestedImprovements = make([]types.AutoReviewFinding, len(clusteredSuggested))
	for i, c := range clusteredSuggested {
		f := c.finding
		f.ID = fmt.Sprintf("ar_imp_%02d", i+1)
		rep.SuggestedImprovements[i] = f
	}

	// Detect cross-model disagreements when >= 2 models succeeded.
	rep.Disagreements = buildCrossModelDisagreements(
		succeeded,
		clusteredConfirmed,
		clusteredSuggested,
		explicitDisagreements,
		modelSummaries,
	)

	// Assign exact 7-state ReasoningExecutionStatus & report.Status.
	if len(failed) > 0 {
		rep.Status = "degraded"
		rep.ReasoningStatus = types.ReasoningStatusDegraded
		if sawBudgetErr {
			rep.ReasoningWhy = fmt.Sprintf("partial review (%d/%d models succeeded: %s); remaining reviewer(s) stopped by budget cap (%s)",
				len(succeeded), len(targets), strings.Join(modelsUsed, ", "), strings.Join(failureDetails, "; "))
		} else {
			rep.ReasoningWhy = fmt.Sprintf("partial review (%d/%d models succeeded: %s); failure(s): %s",
				len(succeeded), len(targets), strings.Join(modelsUsed, ", "), strings.Join(failureDetails, "; "))
		}
	} else {
		rep.Status = "completed"
		if len(familiesUsed) >= 2 {
			rep.ReasoningStatus = types.ReasoningStatusMultiModel
			rep.ReasoningWhy = fmt.Sprintf("independent cross-family local review completed across %d families (%s)",
				len(familiesUsed), strings.Join(familiesUsed, ", "))
		} else {
			rep.ReasoningStatus = types.ReasoningStatusSingleModel
			rep.ReasoningWhy = fmt.Sprintf("single-family local review completed with %s", strings.Join(modelsUsed, ", "))
		}
	}

	rep.PrimarySynthesis = buildPrimaryAutoReviewSynthesis(rep, modelSummaries)
	return rep, nil
}

func isAutoReviewBudgetError(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, engine.ErrCostBudgetExceeded) ||
		errors.Is(err, engine.ErrProviderBillingBoundViolated) ||
		errors.Is(err, engine.ErrBudgetCeilingActivated) ||
		errors.Is(err, engine.ErrUnknownModelPricing)
}

func normalizeCitationRelPath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return ""
	}
	if parsed := intel.ParseCitationPath(p); parsed != "" {
		p = parsed
	}
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.TrimPrefix(p, "./")
	p = strings.TrimPrefix(p, "a/")
	p = strings.TrimPrefix(p, "b/")
	if strings.HasPrefix(p, "/") || (len(p) >= 2 && p[1] == ':') {
		return ""
	}
	cleaned := path.Clean(p)
	if cleaned == "" || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return ""
	}
	return cleaned
}

func lookupWorkspaceFileLineCount(sb *sandbox.Sandbox, relPath string, cache map[string]int) int {
	if n, ok := cache[relPath]; ok {
		return n
	}
	data, _, _, tooLarge, err := sb.ReadWorkspaceBytesLimited(relPath, sandbox.MaxReadFileBytes)
	if err != nil || tooLarge {
		cache[relPath] = -1
		return -1
	}
	if len(data) == 0 {
		cache[relPath] = 0
		return 0
	}
	count := bytes.Count(data, []byte{'\n'})
	if data[len(data)-1] != '\n' {
		count++
	}
	cache[relPath] = count
	return count
}

func normalizeAutoReviewSeverity(raw string, isConfirmed bool) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL", "CRIT", "P0":
		return "CRITICAL"
	case "HIGH", "P1":
		return "HIGH"
	case "MEDIUM", "MED", "P2":
		return "MEDIUM"
	case "LOW", "P3":
		return "LOW"
	case "INFO", "NOTE":
		return "INFO"
	default:
		if isConfirmed {
			return "MEDIUM"
		}
		return "LOW"
	}
}

func severityRank(sev string) int {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}

func normalizedFindingTitleKey(title string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(title)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func significantTitleTokens(title string) map[string]bool {
	tokens := map[string]bool{}
	var cur strings.Builder
	flush := func() {
		if cur.Len() >= 4 {
			tok := cur.String()
			switch tok {
			case "with", "from", "that", "this", "when", "into", "missing", "error", "issue", "check", "file", "line", "code", "function":
			default:
				tokens[tok] = true
			}
		}
		cur.Reset()
	}
	for _, r := range strings.ToLower(strings.TrimSpace(title)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return tokens
}

func hasSharedTitleToken(a, b string) bool {
	ta := significantTitleTokens(a)
	if len(ta) == 0 {
		return false
	}
	tb := significantTitleTokens(b)
	for tok := range ta {
		if tb[tok] {
			return true
		}
	}
	return false
}

func findingsOverlap(a, b types.AutoReviewFinding) bool {
	if a.FilePath != "" && a.FilePath == b.FilePath {
		if a.Line > 0 && b.Line > 0 {
			diff := a.Line - b.Line
			if diff < 0 {
				diff = -diff
			}
			if diff == 0 {
				return true
			}
			if diff <= 5 && (strings.EqualFold(a.Category, b.Category) || hasSharedTitleToken(a.Title, b.Title)) {
				return true
			}
		}
	}
	ka := normalizedFindingTitleKey(a.Title)
	kb := normalizedFindingTitleKey(b.Title)
	if ka != "" && ka == kb && a.FilePath == b.FilePath {
		return true
	}
	return false
}

func clusterAutoReviewFindings(items []groundedFindingRecord) []groundedFindingRecord {
	var clustered []groundedFindingRecord
	for _, item := range items {
		merged := false
		for i := range clustered {
			// Never collapse two distinct findings emitted by the same model on different lines
			// unless they have identical normalized titles.
			if item.modelAlias != "" && containsString(clustered[i].corroborated, item.modelAlias) {
				if clustered[i].finding.FilePath != item.finding.FilePath ||
					clustered[i].finding.Line != item.finding.Line ||
					normalizedFindingTitleKey(clustered[i].finding.Title) != normalizedFindingTitleKey(item.finding.Title) {
					continue
				}
			}
			if !findingsOverlap(clustered[i].finding, item.finding) {
				continue
			}
			// Merge into cluster i: prefer higher severity, preserve grounded status & corroborate models.
			if severityRank(item.finding.Severity) > severityRank(clustered[i].finding.Severity) {
				clustered[i].finding.Severity = item.finding.Severity
			}
			if !clustered[i].finding.Grounded && item.finding.Grounded {
				clustered[i].finding.Grounded = true
				clustered[i].finding.Line = item.finding.Line
			}
			if clustered[i].finding.SuggestedFix == "" && item.finding.SuggestedFix != "" {
				clustered[i].finding.SuggestedFix = item.finding.SuggestedFix
			}
			if item.modelAlias != "" && item.modelAlias != clustered[i].modelAlias && !containsString(clustered[i].corroborated, item.modelAlias) {
				clustered[i].corroborated = append(clustered[i].corroborated, item.modelAlias)
				if !strings.Contains(clustered[i].finding.ModelAlias, item.modelAlias) {
					clustered[i].finding.ModelAlias = clustered[i].finding.ModelAlias + "," + item.modelAlias
				}
				if item.modelFamily != "" && !strings.Contains(clustered[i].finding.ProviderFamily, item.modelFamily) {
					clustered[i].finding.ProviderFamily = clustered[i].finding.ProviderFamily + "," + item.modelFamily
				}
			}
			merged = true
			break
		}
		if !merged {
			item.corroborated = []string{item.modelAlias}
			clustered = append(clustered, item)
		}
	}
	return clustered
}

func sortClusteredFindings(items []groundedFindingRecord) {
	sort.SliceStable(items, func(i, j int) bool {
		ri, rj := severityRank(items[i].finding.Severity), severityRank(items[j].finding.Severity)
		if ri != rj {
			return ri > rj
		}
		if items[i].finding.FilePath != items[j].finding.FilePath {
			return items[i].finding.FilePath < items[j].finding.FilePath
		}
		if items[i].finding.Line != items[j].finding.Line {
			return items[i].finding.Line < items[j].finding.Line
		}
		return items[i].finding.Title < items[j].finding.Title
	})
}

func buildCrossModelDisagreements(
	succeeded []autoReviewWorkerOutcome,
	confirmed []groundedFindingRecord,
	suggested []groundedFindingRecord,
	explicit []types.AutoReviewDisagreement,
	modelSummaries map[string]string,
) []types.AutoReviewDisagreement {
	var out []types.AutoReviewDisagreement
	seenTopics := map[string]bool{}

	// Merge explicit model-reported disagreements by normalized topic.
	byTopic := map[string]*types.AutoReviewDisagreement{}
	var topicOrder []string
	for _, d := range explicit {
		key := normalizedFindingTitleKey(d.Topic)
		if key == "" {
			continue
		}
		if existing, ok := byTopic[key]; ok {
			for m, pos := range d.Positions {
				existing.Positions[m] = pos
			}
			continue
		}
		cp := types.AutoReviewDisagreement{
			Topic:             d.Topic,
			Positions:         make(map[string]string, len(d.Positions)),
			PrimaryResolution: d.PrimaryResolution,
		}
		for m, pos := range d.Positions {
			cp.Positions[m] = pos
		}
		byTopic[key] = &cp
		topicOrder = append(topicOrder, key)
	}
	for _, key := range topicOrder {
		if len(out) >= autoReviewMaxDisagreements {
			break
		}
		out = append(out, *byTopic[key])
		seenTopics[key] = true
	}

	if len(succeeded) < 2 {
		return out
	}

	allModelAliases := make([]string, 0, len(succeeded))
	for _, oc := range succeeded {
		alias := resolveContributorModel(oc.target, oc.usedModel).Alias
		if alias != "" && !containsString(allModelAliases, alias) {
			allModelAliases = append(allModelAliases, alias)
		}
	}
	if len(allModelAliases) < 2 {
		return out
	}

	// Flag cross-model divergence when one model flags a HIGH/CRITICAL grounded issue that
	// another model did NOT corroborate as a confirmed issue (or downgraded to suggestion/clean).
	for _, c := range confirmed {
		if len(out) >= autoReviewMaxDisagreements {
			break
		}
		if severityRank(c.finding.Severity) < severityRank("HIGH") {
			continue
		}
		if len(c.corroborated) >= len(allModelAliases) {
			continue
		}
		loc := formatFindingLocation(c.finding)
		topic := c.finding.Title
		if loc != "" {
			topic = fmt.Sprintf("%s (%s)", c.finding.Title, loc)
		}
		tKey := normalizedFindingTitleKey(topic)
		if seenTopics[tKey] {
			continue
		}
		seenTopics[tKey] = true

		positions := make(map[string]string, len(allModelAliases))
		for _, m := range c.corroborated {
			positions[m] = fmt.Sprintf("flagged %s %s: %s",
				c.finding.Severity, c.finding.Category, truncateAdvisoryPiece(fallbackStr(c.finding.Description, c.finding.Title), 140))
		}
		for _, other := range allModelAliases {
			if containsString(c.corroborated, other) {
				continue
			}
			otherNote := "did not flag this as a high/critical defect"
			for _, sg := range suggested {
				if containsString(sg.corroborated, other) && findingsOverlap(sg.finding, c.finding) {
					otherNote = fmt.Sprintf("treated as %s suggestion rather than confirmed defect", sg.finding.Severity)
					break
				}
			}
			if sum := strings.TrimSpace(modelSummaries[other]); sum != "" && otherNote == "did not flag this as a high/critical defect" {
				otherNote = fmt.Sprintf("did not flag (%s)", truncateAdvisoryPiece(sum, 90))
			}
			positions[other] = otherNote
		}
		out = append(out, types.AutoReviewDisagreement{
			Topic:             topic,
			Positions:         positions,
			PrimaryResolution: fmt.Sprintf("Grounded at %s; flagged %s by %s — inspect before committing.", fallbackStr(loc, "diff"), c.finding.Severity, strings.Join(c.corroborated, ", ")),
		})
	}

	return out
}

func buildStaticAutoReviewSynthesis(snap LocalReviewSnapshot, staticFacts []string, reason string) string {
	var parts []string
	parts = append(parts, fmt.Sprintf("Static local review covered %d changed file(s) (%d line(s)).", len(snap.ChangedFiles), snap.ChangedLines))
	if reason != "" {
		parts = append(parts, "Model reasoning skipped/unavailable: "+reason+".")
	}
	if snap.IncompleteReason != "" {
		parts = append(parts, "Coverage note: "+snap.IncompleteReason+".")
	}
	_ = staticFacts
	return strings.Join(parts, " ")
}

func buildPrimaryAutoReviewSynthesis(rep *types.AutoReviewReport, modelSummaries map[string]string) string {
	var parts []string
	parts = append(parts, fmt.Sprintf("%s local review (%s) across %d changed file(s): %d confirmed issue(s), %d suggested improvement(s), %d disagreement(s).",
		fallbackStr(rep.ReasoningStatus.Label(), string(rep.ReasoningStatus)),
		strings.Join(rep.ModelsUsed, ", "),
		len(rep.ChangedFiles),
		len(rep.ConfirmedIssues),
		len(rep.SuggestedImprovements),
		len(rep.Disagreements),
	))
	if len(rep.ConfirmedIssues) > 0 {
		top := rep.ConfirmedIssues[0]
		parts = append(parts, fmt.Sprintf("Top issue: [%s] %s (%s).", top.Severity, top.Title, fallbackStr(formatFindingLocation(top), "diff")))
	} else if len(modelSummaries) > 0 {
		for _, m := range rep.ModelsUsed {
			if s := strings.TrimSpace(modelSummaries[m]); s != "" {
				parts = append(parts, truncateAdvisoryPiece(s, 180))
				break
			}
		}
	}
	if rep.IncompleteReason != "" {
		parts = append(parts, "Coverage: "+rep.IncompleteReason+".")
	}
	return strings.Join(parts, " ")
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func fallbackStr(val, fallback string) string {
	if strings.TrimSpace(val) != "" {
		return strings.TrimSpace(val)
	}
	return fallback
}

func resolveHookHostClientAndFamily(hostFormat, explicitClient, explicitFamily string) (hostClientName, callerFamily string) {
	switch strings.ToLower(strings.TrimSpace(hostFormat)) {
	case "antigravity":
		hostClientName = "antigravity"
		callerFamily = "google"
	case "claude", "claude-code":
		hostClientName = "claude-code"
		callerFamily = "anthropic"
	case "codex":
		hostClientName = "codex"
		callerFamily = "openai"
	}
	if trimmed := strings.TrimSpace(explicitClient); trimmed != "" {
		hostClientName = trimmed
	}
	if fam := config.DetectHostFamily(explicitFamily, "", ""); fam != "" {
		callerFamily = fam
	} else if envFam := config.DetectHostFamily("", os.Getenv("CROSSVERIFY_HOST_FAMILY"), ""); envFam != "" {
		callerFamily = envFam
	} else if callerFamily == "" && hostClientName != "" {
		callerFamily = config.DetectHostFamily("", "", hostClientName)
	}
	return hostClientName, callerFamily
}

func isDeletedFileCitationGrounded(snap LocalReviewSnapshot, normPath string, line int) bool {
	if line <= 0 {
		return false
	}
	var ranges []LineRange
	if snap.DeletedLineRanges != nil {
		ranges = snap.DeletedLineRanges[normPath]
	} else {
		ranges = append(ranges, parseDeletedLineRangesFromDiffText(normPath, snap.StagedDiff)...)
		ranges = append(ranges, parseDeletedLineRangesFromDiffText(normPath, snap.UnstagedDiff)...)
	}
	for _, r := range ranges {
		if line >= r.Start && line <= r.End {
			return true
		}
	}
	return false
}
