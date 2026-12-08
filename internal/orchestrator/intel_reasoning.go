package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/intel"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

const (
	maxReasoningCacheEntries = 64
	maxIndependentModels     = 2
	maxRebuttalNotes         = 8
)

type callKind uint8

const (
	callKindGeneric callKind = iota
	callKindPrimary
	callKindPeer
	callKindDiscussion
	callKindAdjudication
	callKindRebuttal
)

// requestCallLimiter enforces a request-wide atomic cap on outbound adapter.Chat
// send attempts across concurrent primary workers, retries, failover, validator
// repair turns, and bounded rebuttals (enforced inside BeforeSend).
//
// When initialized from an intel.ProjectReasoningPolicy via newRequestCallLimiterForPolicy,
// explicit non-overlapping slot pools reserve PrimarySlots, RebuttalSlots, and RetryMargin
// so transient retries/failover by one primary worker cannot starve the second primary's
// first attempt.
type requestCallLimiter struct {
	mu              sync.Mutex
	limit           int64 // 0 = unlimited
	used            atomic.Int64
	slotBounded     bool
	primaryRem      int
	peerRem         int
	discussionRem   int
	adjudicationRem int
	rebuttalRem     int
	retryRem        int
}

func newRequestCallLimiter(limit int) *requestCallLimiter {
	if limit < 0 {
		limit = 0
	}
	return &requestCallLimiter{limit: int64(limit)}
}

func newRequestCallLimiterForPolicy(policy intel.ProjectReasoningPolicy, targetCount int) *requestCallLimiter {
	l := newRequestCallLimiter(policy.MaxModelCalls)
	if policy.MaxModelCalls <= 0 {
		return l
	}
	pSlots := policy.PrimarySlots
	rSlots := policy.RebuttalSlots
	margin := policy.RetryMargin
	if pSlots+rSlots+margin != policy.MaxModelCalls {
		pSlots = targetCount
		if pSlots <= 0 {
			pSlots = policy.TargetCount
		}
		if pSlots <= 0 {
			pSlots = 1
		}
		if pSlots > policy.MaxModelCalls {
			pSlots = policy.MaxModelCalls
		}
		rSlots = 0
		if policy.AllowRebuttal && policy.MaxModelCalls-pSlots > 0 {
			rSlots = 1
		}
		margin = policy.MaxModelCalls - pSlots - rSlots
	}
	l.slotBounded = true
	l.primaryRem = pSlots
	l.rebuttalRem = rSlots
	l.retryRem = margin
	l.adjustForTargetCountLocked(targetCount)
	return l
}

// newDeepImproveCallLimiter partitions maxCalls into strictly non-overlapping Deep
// Improvement Mode stage slots in deterministic priority order:
//  1. primary_analysis (1 slot)
//  2. peer_analysis (1 slot, ONLY when hasDistinctPeer)
//  3. cross_model_discussion (1-2 slots when hasDistinctPeer)
//  4. primary_adjudication (1 slot)
//  5. retry_margin (any remaining headroom beyond initial stage slots)
//
// Initial stage slots NEVER compete with RetryMargin: failed/repaired turns consume
// RetryMargin strictly and return ErrModelCallCapReached rather than starving later stages (F-011).
func newDeepImproveCallLimiter(maxCalls int, hasDistinctPeer bool) *requestCallLimiter {
	l := newRequestCallLimiter(maxCalls)
	if maxCalls <= 0 {
		return l
	}
	l.slotBounded = true
	rem := maxCalls

	// 1. primary_analysis (1 slot)
	if rem > 0 {
		l.primaryRem = 1
		rem--
	}
	// 2. peer_analysis (1 slot if distinct peer family is available)
	if hasDistinctPeer && rem > 0 {
		l.peerRem = 1
		rem--
	}
	// 3. cross_model_discussion (1 slot before adjudication; 2nd slot after adjudication is reserved)
	if hasDistinctPeer && rem > 0 {
		l.discussionRem = 1
		rem--
	}
	// 4. primary_adjudication (1 slot)
	if rem > 0 {
		l.adjudicationRem = 1
		rem--
	}
	// Extra discussion turn (2nd slot) before retry margin when peer exists and budget >= 5.
	if hasDistinctPeer && rem > 0 {
		l.discussionRem++
		rem--
	}
	// 5. Remaining headroom becomes isolated RetryMargin.
	l.retryRem = rem
	return l
}

// AdjustForTargetCount reconciles primary and rebuttal reservations when resolved
// targetCount is smaller than policy.PrimarySlots (for example, only 1 cross-family
// model is available), shifting unallocated slots to the retry/failover margin without
// changing total limit.
func (l *requestCallLimiter) AdjustForTargetCount(targetCount int) {
	if l == nil || targetCount <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.adjustForTargetCountLocked(targetCount)
}

func (l *requestCallLimiter) adjustForTargetCountLocked(targetCount int) {
	if !l.slotBounded || targetCount <= 0 {
		return
	}
	if targetCount < l.primaryRem {
		extra := l.primaryRem - targetCount
		l.primaryRem = targetCount
		l.retryRem += extra
	}
	if targetCount < 2 && l.rebuttalRem > 0 {
		l.retryRem += l.rebuttalRem
		l.rebuttalRem = 0
	}
}

func (l *requestCallLimiter) TryAcquire() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cur := l.used.Load()
	if l.limit > 0 && cur >= l.limit {
		return fmt.Errorf("%w: used %d/%d provider calls", engine.ErrModelCallCapReached, cur, l.limit)
	}
	l.used.Store(cur + 1)
	return nil
}

func (l *requestCallLimiter) TryAcquirePrimary() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cur := l.used.Load()
	if l.limit > 0 && cur >= l.limit {
		return fmt.Errorf("%w: used %d/%d provider calls", engine.ErrModelCallCapReached, cur, l.limit)
	}
	if l.slotBounded {
		if l.primaryRem <= 0 {
			if l.retryRem <= 0 {
				return fmt.Errorf("%w: no remaining primary or retry slots (used %d/%d)", engine.ErrModelCallCapReached, cur, l.limit)
			}
			l.retryRem--
		} else {
			l.primaryRem--
		}
	}
	l.used.Store(cur + 1)
	return nil
}

func (l *requestCallLimiter) TryAcquireRebuttal() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cur := l.used.Load()
	if l.limit > 0 && cur >= l.limit {
		return fmt.Errorf("%w: used %d/%d provider calls", engine.ErrModelCallCapReached, cur, l.limit)
	}
	if l.slotBounded {
		if l.rebuttalRem <= 0 {
			if l.retryRem <= 0 {
				return fmt.Errorf("%w: no remaining rebuttal slots (used %d/%d)", engine.ErrModelCallCapReached, cur, l.limit)
			}
			l.retryRem--
		} else {
			l.rebuttalRem--
		}
	}
	l.used.Store(cur + 1)
	return nil
}

func (l *requestCallLimiter) TryAcquireRetry() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cur := l.used.Load()
	if l.limit > 0 && cur >= l.limit {
		return fmt.Errorf("%w: used %d/%d provider calls", engine.ErrModelCallCapReached, cur, l.limit)
	}
	if l.slotBounded {
		if l.retryRem <= 0 {
			return fmt.Errorf("%w: retry/failover margin exhausted while preserving peer primary/rebuttal slots (used %d/%d)", engine.ErrModelCallCapReached, cur, l.limit)
		}
		l.retryRem--
	}
	l.used.Store(cur + 1)
	return nil
}

func (l *requestCallLimiter) CanAcquireRebuttal() bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.limit > 0 && l.used.Load() >= l.limit {
		return false
	}
	if !l.slotBounded {
		return true
	}
	return l.rebuttalRem > 0 || l.retryRem > 0
}

func (l *requestCallLimiter) TryAcquirePeer() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cur := l.used.Load()
	if l.limit > 0 && cur >= l.limit {
		return fmt.Errorf("%w: used %d/%d provider calls", engine.ErrModelCallCapReached, cur, l.limit)
	}
	if l.slotBounded {
		if l.peerRem <= 0 {
			return fmt.Errorf("%w: no remaining peer_analysis slot (used %d/%d)", engine.ErrModelCallCapReached, cur, l.limit)
		}
		l.peerRem--
	}
	l.used.Store(cur + 1)
	return nil
}

func (l *requestCallLimiter) CanAcquirePeer() bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.limit > 0 && l.used.Load() >= l.limit {
		return false
	}
	if !l.slotBounded {
		return true
	}
	return l.peerRem > 0
}

func (l *requestCallLimiter) TryAcquireDiscussion() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cur := l.used.Load()
	if l.limit > 0 && cur >= l.limit {
		return fmt.Errorf("%w: used %d/%d provider calls", engine.ErrModelCallCapReached, cur, l.limit)
	}
	if l.slotBounded {
		if l.discussionRem <= 0 {
			return fmt.Errorf("%w: no remaining cross_model_discussion slot (used %d/%d)", engine.ErrModelCallCapReached, cur, l.limit)
		}
		l.discussionRem--
	}
	l.used.Store(cur + 1)
	return nil
}

func (l *requestCallLimiter) CanAcquireDiscussion() bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.limit > 0 && l.used.Load() >= l.limit {
		return false
	}
	if !l.slotBounded {
		return true
	}
	return l.discussionRem > 0
}

func (l *requestCallLimiter) DiscussionSlotsRemaining() int {
	if l == nil {
		return 2
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.limit > 0 && l.used.Load() >= l.limit {
		return 0
	}
	if !l.slotBounded {
		return 2
	}
	return l.discussionRem
}

func (l *requestCallLimiter) TryAcquireAdjudication() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cur := l.used.Load()
	if l.limit > 0 && cur >= l.limit {
		return fmt.Errorf("%w: used %d/%d provider calls", engine.ErrModelCallCapReached, cur, l.limit)
	}
	if l.slotBounded {
		if l.adjudicationRem <= 0 {
			return fmt.Errorf("%w: no remaining primary_adjudication slot (used %d/%d)", engine.ErrModelCallCapReached, cur, l.limit)
		}
		l.adjudicationRem--
	}
	l.used.Store(cur + 1)
	return nil
}

func (l *requestCallLimiter) CanAcquireAdjudication() bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.limit > 0 && l.used.Load() >= l.limit {
		return false
	}
	if !l.slotBounded {
		return true
	}
	return l.adjudicationRem > 0
}

func (l *requestCallLimiter) Used() int {
	if l == nil {
		return 0
	}
	return int(l.used.Load())
}

func (l *requestCallLimiter) Remaining() int {
	if l == nil || l.limit <= 0 {
		return math.MaxInt32
	}
	rem := int(l.limit - l.used.Load())
	if rem < 0 {
		return 0
	}
	return rem
}

func (l *requestCallLimiter) Limit() int {
	if l == nil {
		return 0
	}
	return int(l.limit)
}

type suiteCostLedgerCtxKey struct{}

// WithSuiteCostLedger attaches a suite-wide SecondaryCostLedger to ctx so all tool-free
// project model reasoning calls enforce both per-workspace and suite-wide budget ceilings
// atomically inside the engine (F-008).
func WithSuiteCostLedger(ctx context.Context, ledger *engine.CostLedger) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if ledger == nil {
		return ctx
	}
	return context.WithValue(ctx, suiteCostLedgerCtxKey{}, ledger)
}

func suiteCostLedgerFromContext(ctx context.Context) *engine.CostLedger {
	if ctx == nil {
		return nil
	}
	if l, ok := ctx.Value(suiteCostLedgerCtxKey{}).(*engine.CostLedger); ok {
		return l
	}
	return nil
}

type requestCostLedgers struct {
	workspace  *engine.CostLedger
	suite      *engine.CostLedger
	request    *engine.CostLedger
	additional []*engine.CostLedger
}

func (ic *intelCoordinator) newRequestCostLedgers(
	ctx context.Context,
	livePol *config.ResolvedWorkspacePolicy,
	req transport.ProjectRequest,
) requestCostLedgers {
	wsLedger := newWorkspaceCostLedger(ic.knowledge, livePol.WorkspaceHash, livePol.CanonicalWorkspace, req.CostBudgetUSD)
	if wsLedger != nil {
		wsLedger.SetScope(engine.BudgetScopeWorkspace)
	}
	suiteLedger := suiteCostLedgerFromContext(ctx)
	if suiteLedger != nil && suiteLedger.Scope() == "" {
		suiteLedger.SetScope(engine.BudgetScopeSuite)
	}
	var reqLedger *engine.CostLedger
	var additional []*engine.CostLedger
	if ic != nil && ic.cfg != nil && ic.cfg.Defaults.ProjectReasoningBudgetUSD > 0 {
		reqLedger = engine.NewCostLedger(ic.cfg.Defaults.ProjectReasoningBudgetUSD, nil)
		reqLedger.SetScope(engine.BudgetScopeRequest)
		additional = []*engine.CostLedger{reqLedger}
	}
	return requestCostLedgers{
		workspace:  wsLedger,
		suite:      suiteLedger,
		request:    reqLedger,
		additional: additional,
	}
}

func ledgerSnapshotFromTotals(tot engine.CostLedgerTotals) types.CostLedgerSnapshot {
	return types.CostLedgerSnapshot{
		BudgetUSD:            tot.BudgetUSD,
		SpentUSD:             tot.SpentUSD,
		ReservedUSD:          tot.ReservedUSD,
		UncertainUSD:         tot.UncertainUSD,
		BoundViolated:        tot.BoundViolated,
		BoundViolationReason: tot.BoundViolationReason,
	}
}

// verifyReasoningPreflight enforces context cancellation, live egress policy across candidate
// providers, and active budget limits (suite, request, durable workspace) via Totals() BEFORE
// consulting the novelty cache so policy/budget restrictions can NEVER be bypassed via cached model syntheses.
func (ic *intelCoordinator) verifyReasoningPreflight(
	ctx context.Context,
	livePol *config.ResolvedWorkspacePolicy,
	ledgers requestCostLedgers,
	req transport.ProjectRequest,
	targets []types.ModelConfig,
	fallbacks []types.ModelConfig,
) (types.CostLedgerSnapshot, bool, error) {
	if err := ctx.Err(); err != nil {
		return types.CostLedgerSnapshot{}, false, err
	}
	checkTotals := func(label string, l *engine.CostLedger) (types.CostLedgerSnapshot, bool, error) {
		if l == nil {
			return types.CostLedgerSnapshot{}, false, nil
		}
		tot := l.Totals()
		snap := ledgerSnapshotFromTotals(tot)
		if tot.BoundViolated {
			return snap, true, fmt.Errorf("%w: %s budget ledger violated: %s", engine.ErrProviderBillingBoundViolated, label, tot.BoundViolationReason)
		}
		if tot.BudgetUSD > 0 && (tot.SpentUSD+tot.ReservedUSD+tot.UncertainUSD) >= tot.BudgetUSD-1e-12 {
			baseErr := fmt.Errorf("%w: %s budget exhausted (spent=%.6f reserved=%.6f uncertain=%.6f cap=%.6f)",
				engine.ErrCostBudgetExceeded, label, tot.SpentUSD, tot.ReservedUSD, tot.UncertainUSD, tot.BudgetUSD)
			scope := l.Scope()
			if scope == "" {
				scope = label
			}
			return snap, true, &engine.ScopedCostBudgetError{Scope: scope, Err: baseErr}
		}
		return snap, false, nil
	}

	if snap, blocked, err := checkTotals("suite", ledgers.suite); blocked {
		return snap, false, err
	}
	if snap, blocked, err := checkTotals("request", ledgers.request); blocked {
		return snap, false, err
	}

	// Verify at least one candidate model is allowed under the live EgressPolicy.
	if livePol != nil && ic.cfg != nil && len(targets) > 0 {
		candidates := append([]types.ModelConfig(nil), targets...)
		if len(targets) == 1 && len(fallbacks) > 0 {
			candidates = append(candidates, fallbacks...)
		}
		var firstEgressErr error
		allowedAny := false
		for _, m := range candidates {
			prov, ok := ic.cfg.Providers[m.Provider]
			if !ok {
				allowedAny = true
				break
			}
			if eerr := engine.CheckEgressPolicy(&livePol.EgressPolicy, m.Provider, prov.Type, prov.BaseURL); eerr != nil {
				if firstEgressErr == nil {
					firstEgressErr = eerr
				}
				continue
			}
			allowedAny = true
			break
		}
		if !allowedAny && firstEgressErr != nil {
			return types.CostLedgerSnapshot{}, false, firstEgressErr
		}
	}

	if wsSnap, blocked, err := checkTotals("workspace", ledgers.workspace); blocked {
		return wsSnap, false, err
	} else if ledgers.workspace != nil {
		return wsSnap, true, nil
	}
	if ic == nil || ic.knowledge == nil {
		return types.CostLedgerSnapshot{}, false, nil
	}
	snap, serr := ic.knowledge.BudgetSnapshot(livePol.WorkspaceHash)
	if serr != nil {
		return types.CostLedgerSnapshot{}, false, nil
	}
	if snap.BoundViolated {
		return snap, false, fmt.Errorf("%w: workspace budget ledger violated: %s", engine.ErrProviderBillingBoundViolated, snap.BoundViolationReason)
	}
	effectiveCeiling := snap.BudgetUSD
	if req.CostBudgetUSD > 0 && (effectiveCeiling <= 0 || req.CostBudgetUSD < effectiveCeiling) {
		effectiveCeiling = req.CostBudgetUSD
	}
	if effectiveCeiling > 0 && (snap.SpentUSD+snap.ReservedUSD+snap.UncertainUSD) >= effectiveCeiling-1e-12 {
		baseErr := fmt.Errorf("%w: workspace budget exhausted (spent=%.6f reserved=%.6f uncertain=%.6f cap=%.6f)",
			engine.ErrCostBudgetExceeded, snap.SpentUSD, snap.ReservedUSD, snap.UncertainUSD, effectiveCeiling)
		return snap, false, &engine.ScopedCostBudgetError{Scope: engine.BudgetScopeWorkspace, Err: baseErr}
	}
	return snap, true, nil
}

// resolveReasoningModels reuses config.SelectReviewers and DetectHostFamily to pick
// 1 cross-family model for standard reasoning, or up to 2 distinct-family models
// when multi-model deep reasoning is requested automatically (explicit req.Models
// pins are honored as requested and labeled accurately by distinct normalized family).
func (ic *intelCoordinator) resolveReasoningModels(
	req transport.ProjectRequest,
	hostClientName string,
) (targets []types.ModelConfig, fallbacks []types.ModelConfig, hostFamily string, err error) {
	return ic.resolveReasoningModelsWithPolicy(req, hostClientName, intel.ProjectReasoningPolicy{})
}

func (ic *intelCoordinator) resolveReasoningModelsWithPolicy(
	req transport.ProjectRequest,
	hostClientName string,
	policy intel.ProjectReasoningPolicy,
) (targets []types.ModelConfig, fallbacks []types.ModelConfig, hostFamily string, err error) {
	if ic.cfg == nil || len(ic.cfg.Models) == 0 {
		return nil, nil, "", errors.New("no models configured in config.yaml for model reasoning")
	}
	hostFamily = config.DetectHostFamily(req.CallerFamily, os.Getenv("CROSSVERIFY_HOST_FAMILY"), hostClientName)
	wantMulti := policy.TargetCount >= 2
	if policy.TargetCount <= 0 {
		wantMulti = req.ReasoningDepth == types.WorkflowDepthDeep || len(req.Models) >= 2
	}
	if policy.MaxModelCalls == 1 {
		wantMulti = false
	}

	if len(req.Models) > 0 {
		selected, serr := config.SelectReviewers(ic.cfg, config.SelectionRequest{
			Models:          req.Models,
			ReviewerCount:   len(req.Models),
			AllowSameFamily: true,
		})
		if serr != nil {
			return nil, nil, hostFamily, serr
		}
		if len(selected) == 0 {
			return nil, nil, hostFamily, errors.New("no matching model configured for use_model=true")
		}
		if wantMulti && len(selected) >= 2 {
			limit := len(selected)
			if limit > maxIndependentModels {
				limit = maxIndependentModels
			}
			return selected[:limit], selected[limit:], hostFamily, nil
		}
		return selected[:1], selected[1:], hostFamily, nil
	}

	if hostFamily != "" {
		wantCount := 1
		if wantMulti {
			wantCount = maxIndependentModels
		}
		allowSame := ic.cfg.Defaults.AllowSameFamily
		selected, serr := config.SelectReviewers(ic.cfg, config.SelectionRequest{
			HostFamily:      hostFamily,
			ReviewerCount:   wantCount,
			AllowSameFamily: allowSame,
		})
		if (serr != nil || len(selected) == 0) && wantCount > 1 {
			// Gracefully degrade to 1 cross-family model when only 1 cross-family model is configured.
			selected, serr = config.SelectReviewers(ic.cfg, config.SelectionRequest{
				HostFamily:      hostFamily,
				ReviewerCount:   1,
				AllowSameFamily: allowSame,
			})
		}
		if serr != nil || len(selected) == 0 {
			if serr == nil {
				serr = fmt.Errorf("no eligible reviewer models found for host_family=%q", hostFamily)
			}
			return nil, nil, hostFamily, serr
		}
		// Automatic multi-model selection MUST only add a second model from a distinct
		// non-empty normalized family; keep same-family candidates as fallbacks instead.
		if len(selected) > 1 {
			distinct := make([]types.ModelConfig, 0, len(selected))
			seenFam := make(map[string]bool, len(selected))
			for _, m := range selected {
				fam := normalizeReasoningFamily(m.Family)
				if len(distinct) == 0 {
					distinct = append(distinct, m)
					if fam != "" {
						seenFam[fam] = true
					}
					continue
				}
				if fam != "" && !seenFam[fam] {
					distinct = append(distinct, m)
					seenFam[fam] = true
				}
			}
			selected = distinct
		}
		excludeAliases := make([]string, len(selected))
		for i, m := range selected {
			excludeAliases[i] = m.Alias
		}
		fbs := config.FallbackCandidates(ic.cfg, selected[0], hostFamily, nil, allowSame, excludeAliases)
		return selected, fbs, hostFamily, nil
	}

	if wantMulti && len(ic.cfg.Models) >= 2 {
		// Pick up to 2 models from distinct non-empty normalized families if available;
		// never pad automatic multi-model selection with a same-family second target.
		picked := []types.ModelConfig{ic.cfg.Models[0]}
		primaryFam := normalizeReasoningFamily(ic.cfg.Models[0].Family)
		pickedIdx := map[int]bool{0: true}
		if primaryFam != "" {
			for i, m := range ic.cfg.Models[1:] {
				fam := normalizeReasoningFamily(m.Family)
				if fam != "" && fam != primaryFam {
					picked = append(picked, m)
					pickedIdx[i+1] = true
					break
				}
			}
		}
		var fbs []types.ModelConfig
		for i, m := range ic.cfg.Models {
			if !pickedIdx[i] {
				fbs = append(fbs, m)
			}
		}
		return picked, fbs, hostFamily, nil
	}

	primary := ic.cfg.Models[0]
	var fbs []types.ModelConfig
	if len(ic.cfg.Models) > 1 {
		fbs = append(fbs, ic.cfg.Models[1:]...)
	}
	return []types.ModelConfig{primary}, fbs, hostFamily, nil
}

func (ic *intelCoordinator) verifyPolicyFreshBeforeReasoning(
	pol *config.ResolvedWorkspacePolicy,
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
) (*config.ResolvedWorkspacePolicy, *sandbox.Sandbox, string, error) {
	livePol, err := config.ResolveWorkspacePolicyStrict(ic.cfg, pol.CanonicalWorkspace)
	if err != nil {
		return nil, nil, "", fmt.Errorf("re-verify workspace policy before model send: %w", err)
	}
	liveSB, err := sandbox.New(filepath.FromSlash(livePol.CanonicalWorkspace), nil, livePol.DenyGlobs)
	if err != nil {
		return nil, nil, "", fmt.Errorf("re-verify workspace sandbox before model send: %w", err)
	}
	liveDigest := liveSB.DenyPolicyDigest()
	if liveDigest != sb.DenyPolicyDigest() || (graph != nil && graph.DenyPolicyDigest != liveDigest) {
		return nil, nil, "", errors.New("workspace deny policy changed before outbound model send; re-sync required")
	}
	return livePol, liveSB, liveDigest, nil
}

func (ic *intelCoordinator) runSingleToolFreeTarget(
	ctx context.Context,
	livePol *config.ResolvedWorkspacePolicy,
	liveSB *sandbox.Sandbox,
	liveDigest string,
	target types.ModelConfig,
	fallbacks []types.ModelConfig,
	aliasLabel string,
	sysPrompt string,
	userPrompt string,
	ledgers requestCostLedgers,
	limiter *requestCallLimiter,
	kind callKind,
	maxTurns int,
	onProgress engine.ProgressCallback,
	validate func(in engine.TurnValidationInput, sendSB *sandbox.Sandbox) engine.TurnValidationResult,
) (engine.RoundOutcome, error) {
	if err := ctx.Err(); err != nil {
		return engine.RoundOutcome{}, err
	}
	eng, err := resolveReviewerEngine(ic.cfg, ic.engines, target)
	if err != nil {
		return engine.RoundOutcome{}, err
	}
	attemptID, err := session.NewAttemptID()
	if err != nil {
		attemptID = fmt.Sprintf("prj_att_%d", time.Now().UTC().UnixNano())
	}
	if maxTurns <= 0 {
		maxTurns = 2
	}
	egressCopy := livePol.EgressPolicy
	auditLabel := "project:" + livePol.WorkspaceHash
	if len(livePol.WorkspaceHash) > 12 {
		auditLabel = "project:" + livePol.WorkspaceHash[:12]
	}
	var firstAttemptUsed atomic.Bool
	return eng.RunRound(ctx, engine.RoundRequest{
		AuditID:         auditLabel,
		AttemptID:       attemptID,
		Round:           1,
		ReviewerAlias:   aliasLabel,
		Target:          target,
		FallbackTargets: fallbacks,
		AllowFailover:   len(fallbacks) > 0,
		Sandbox:         nil,
		SystemPrompt:    sysPrompt,
		UserPrompt:      userPrompt,
		ColdStart:       true,
		DisableTools:    true,
		BeforeSend: func(_ context.Context) error {
			if err := verifyLiveWorkspacePolicyBeforeSend(ic.cfg, livePol.CanonicalWorkspace, liveDigest, &egressCopy, ""); err != nil {
				return err
			}
			isFirst := firstAttemptUsed.CompareAndSwap(false, true)
			switch kind {
			case callKindPrimary:
				if isFirst {
					return limiter.TryAcquirePrimary()
				}
				return limiter.TryAcquireRetry()
			case callKindPeer:
				if isFirst {
					return limiter.TryAcquirePeer()
				}
				return limiter.TryAcquireRetry()
			case callKindDiscussion:
				if isFirst {
					return limiter.TryAcquireDiscussion()
				}
				return limiter.TryAcquireRetry()
			case callKindAdjudication:
				if isFirst {
					return limiter.TryAcquireAdjudication()
				}
				return limiter.TryAcquireRetry()
			case callKindRebuttal:
				if isFirst {
					return limiter.TryAcquireRebuttal()
				}
				return limiter.TryAcquireRetry()
			default:
				return limiter.TryAcquire()
			}
		},
		MaxTurns:              maxTurns,
		SoftContextBytes:      ic.cfg.Defaults.SoftContextBytes,
		HardContextBytes:      ic.cfg.Defaults.HardContextBytes,
		EgressPolicy:          &egressCopy,
		CostLedger:            ledgers.workspace,
		SecondaryCostLedger:   ledgers.suite,
		AdditionalCostLedgers: ledgers.additional,
		Validator: func(in engine.TurnValidationInput) engine.TurnValidationResult {
			return validate(in, liveSB)
		},
	}, onProgress)
}

func (ic *intelCoordinator) runDiscoveryModelReasoning(
	ctx context.Context,
	pol *config.ResolvedWorkspacePolicy,
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	req transport.ProjectRequest,
	hostClientName string,
	policy intel.ProjectReasoningPolicy,
	limiter *requestCallLimiter,
	dRes intel.DiscoverResult,
	dOpts intel.DiscoverOptions,
	onProgress engine.ProgressCallback,
) (intel.DiscoverResult, *types.ModelReasoningSummary, types.CostLedgerSnapshot, []string, error) {
	livePol, liveSB, liveDigest, err := ic.verifyPolicyFreshBeforeReasoning(pol, sb, graph)
	if err != nil {
		return dRes, nil, types.CostLedgerSnapshot{}, nil, err
	}
	targets, fallbacks, hostFamily, err := ic.resolveReasoningModelsWithPolicy(req, hostClientName, policy)
	if err != nil {
		return dRes, nil, types.CostLedgerSnapshot{}, nil, err
	}
	limiter.AdjustForTargetCount(len(targets))
	ledgers := ic.newRequestCostLedgers(ctx, livePol, req)

	roleChains := buildRoleCandidateChains(ic.cfg, livePol, targets, fallbacks)
	allowedAliases := allowedReasoningCandidateAliases(ic.cfg, livePol, targets, fallbacks)
	staticDigest := computeDiscoveryStaticDigest(dRes)
	noveltyKey := computeReasoningNoveltyKey(livePol, graph, req, hostFamily, roleChains, staticDigest)
	workspaceDrifted := dRes.InventoryDrifted || !dRes.ClosureVerified || len(dRes.StalePaths) > 0 || detectLiveWorkspaceDrift(liveSB, graph, req.MaxFiles)

	staticIDs := map[string]bool{}
	for _, o := range dRes.Opportunities {
		staticIDs[o.ID] = true
	}
	for _, o := range dRes.PreCapOpportunities {
		staticIDs[o.ID] = true
	}
	for _, r := range dRes.EvolutionRisks {
		staticIDs[r.ID] = true
	}
	for _, r := range dRes.PreCapEvolutionRisks {
		staticIDs[r.ID] = true
	}

	// Enforce live context, egress policy, and all ledger bounds BEFORE consulting novelty cache.
	preflightSnap, cacheEligible, preflightErr := ic.verifyReasoningPreflight(ctx, livePol, ledgers, req, targets, fallbacks)
	if preflightErr != nil {
		return dRes, nil, preflightSnap, nil, preflightErr
	}
	if cacheEligible && !workspaceDrifted {
		if cached, ok := ic.getCachedReasoning(noveltyKey, allowedAliases); ok {
			if replayedRes, replayedSummary, replayedWarns, applied := replayCachedDiscovery(liveSB, graph, req, hostFamily, noveltyKey, dRes, dOpts, staticIDs, cached); applied {
				replayedSummary.TriggerMode = policy.TriggerMode
				replayedSummary.MaxModelCalls = policy.MaxModelCalls
				replayedSummary.ExecutedLayers = buildReplayedExecutedLayers(policy, targets, replayedSummary, cached)
				return replayedRes, replayedSummary, preflightSnap, replayedWarns, nil
			}
		}
	}

	sysPrompt, userPrompt := intel.BuildDiscoveryModelPrompt(graph, dRes, dOpts)
	userPrompt = appendTaskReasoningContext(userPrompt, req)

	outcomes, primaryDurMs := executePrimaryDiscoveryWorkers(ctx, ic, livePol, liveSB, liveDigest, graph, targets, fallbacks, "project-discover-", sysPrompt, userPrompt, ledgers, limiter, policy.MaxTurnsPerCall, onProgress, dRes, dOpts, staticIDs)

	var firstErr error
	var failedReasons []string
	hadTransientFailover := false
	for _, oc := range outcomes {
		if oc.hadTransientFailover {
			hadTransientFailover = true
		}
		if oc.err != nil {
			if firstErr == nil {
				firstErr = oc.err
			}
			failedReasons = append(failedReasons, formatFailureReason(oc.err))
		}
	}

	finalRes, summary, allWarnings, succeeded := buildDiscoveryReasoningMerge(liveSB, graph, req, hostFamily, noveltyKey, dRes, dOpts, staticIDs, outcomes)
	if summary == nil {
		return dRes, nil, ledgers.workspace.Snapshot(), allWarnings, firstErr
	}

	rebIn := rebuttalRunInput{
		policy:       policy,
		livePol:      livePol,
		liveSB:       liveSB,
		liveDigest:   liveDigest,
		graph:        graph,
		req:          req,
		ledgers:      ledgers,
		limiter:      limiter,
		onProgress:   onProgress,
		succeededLen: len(succeeded),
	}
	if len(succeeded) >= 2 {
		rebIn.peerModel = resolveContributorModel(succeeded[0].target, succeeded[0].usedModel)
		rebIn.rebTarget = resolveContributorModel(succeeded[1].target, succeeded[1].usedModel)
		rebIn.peerClaims = succeeded[0].claimRecords
		rebIn.peerClaimMap = succeeded[0].claimMap
		rebIn.peerAddedIDs = succeeded[0].addedIDs
		rebIn.otherAddedIDs = succeeded[1].addedIDs
	}
	reb := ic.runBoundedEvidenceRebuttal(ctx, rebIn)
	allWarnings = appendUniqueWarnings(allWarnings, reb.allWarnings...)
	hadTransientFailover = hadTransientFailover || reb.hadTransientFailover

	succeededAliases := make([]string, len(succeeded))
	for i, s := range succeeded {
		succeededAliases[i] = resolveContributorModel(s.target, s.usedModel).Alias
	}
	summary.TriggerMode = policy.TriggerMode
	summary.CallsUsed = limiter.Used()
	summary.MaxModelCalls = policy.MaxModelCalls
	summary.Rebuttals = reb.rebuttals
	summary.RebuttalStoppedNoNovel = reb.stoppedNoNovelty
	summary.ExecutedLayers = buildExecutedModelLayers(policy, targets, succeededAliases, failedReasons, primaryDurMs, reb.rebStatus, reb.rebReason, reb.rebuttalAlias, reb.rebDurMs, false)
	summary.SynthesisGuidance = formatDiscoverySynthesisGuidance(summary.StaticConfirmedCount, summary.ModelInferredCount, len(succeeded), len(reb.rebuttals))

	if shouldCacheReasoningSynthesis(workspaceDrifted, firstErr, hadTransientFailover, summary) {
		cachedOutputs := make([]cachedModelOutput, len(succeeded))
		for i, oc := range succeeded {
			cachedOutputs[i] = cachedModelOutput{
				target:   resolveContributorModel(oc.target, oc.usedModel),
				rawText:  oc.rawText,
				warnings: types.CloneStringSlice(oc.outWarnings),
			}
		}
		ic.putCachedReasoning(noveltyKey, cachedReasoningEntry{
			modelOutputs:  cachedOutputs,
			rebuttalAlias: reb.rebuttalAlias,
			rebuttalRaw:   reb.rebuttalRaw,
			rebuttalWarns: reb.rebuttalWarns,
		})
	}
	return finalRes, summary, ledgers.workspace.Snapshot(), allWarnings, nil
}

func (ic *intelCoordinator) runUnderstandingModelReasoning(
	ctx context.Context,
	pol *config.ResolvedWorkspacePolicy,
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	req transport.ProjectRequest,
	hostClientName string,
	policy intel.ProjectReasoningPolicy,
	limiter *requestCallLimiter,
	understanding types.ProjectUnderstanding,
	onProgress engine.ProgressCallback,
) (types.ProjectUnderstanding, *types.ModelReasoningSummary, types.CostLedgerSnapshot, []string, error) {
	livePol, liveSB, liveDigest, err := ic.verifyPolicyFreshBeforeReasoning(pol, sb, graph)
	if err != nil {
		return understanding, nil, types.CostLedgerSnapshot{}, nil, err
	}
	targets, fallbacks, hostFamily, err := ic.resolveReasoningModelsWithPolicy(req, hostClientName, policy)
	if err != nil {
		return understanding, nil, types.CostLedgerSnapshot{}, nil, err
	}
	limiter.AdjustForTargetCount(len(targets))
	ledgers := ic.newRequestCostLedgers(ctx, livePol, req)

	roleChains := buildRoleCandidateChains(ic.cfg, livePol, targets, fallbacks)
	allowedAliases := allowedReasoningCandidateAliases(ic.cfg, livePol, targets, fallbacks)
	staticDigest := computeUnderstandingStaticDigest(understanding)
	noveltyKey := computeReasoningNoveltyKey(livePol, graph, req, hostFamily, roleChains, staticDigest)
	workspaceDrifted := understanding.InventoryDrifted || !understanding.ClosureVerified || len(understanding.StalePaths) > 0 || detectLiveWorkspaceDrift(liveSB, graph, req.MaxFiles)

	preflightSnap, cacheEligible, preflightErr := ic.verifyReasoningPreflight(ctx, livePol, ledgers, req, targets, fallbacks)
	if preflightErr != nil {
		return understanding, nil, preflightSnap, nil, preflightErr
	}
	if cacheEligible && !workspaceDrifted {
		if cached, ok := ic.getCachedReasoning(noveltyKey, allowedAliases); ok {
			if replayedU, replayedSummary, replayedWarns, applied := replayCachedUnderstanding(liveSB, graph, req, hostFamily, noveltyKey, understanding, cached); applied {
				replayedSummary.TriggerMode = policy.TriggerMode
				replayedSummary.MaxModelCalls = policy.MaxModelCalls
				replayedSummary.ExecutedLayers = buildReplayedExecutedLayers(policy, targets, replayedSummary, cached)
				return replayedU, replayedSummary, preflightSnap, replayedWarns, nil
			}
		}
	}

	sysPrompt, userPrompt := intel.BuildUnderstandingModelPrompt(understanding, graph)
	userPrompt = appendTaskReasoningContext(userPrompt, req)
	baseIDs := collectUnderstandingBaseIDs(understanding)

	outcomes, primaryDurMs := executePrimaryUnderstandingWorkers(ctx, ic, livePol, liveSB, liveDigest, graph, targets, fallbacks, "project-understand-", sysPrompt, userPrompt, ledgers, limiter, policy.MaxTurnsPerCall, onProgress, understanding, baseIDs)

	merged := types.CloneProjectUnderstanding(understanding)
	var analyses []types.ModelIndependentAnalysis
	var modelOutputs []cachedModelOutput
	var succeeded []modelUnderstandOutcome
	var allWarnings []string
	var extraWarnings []string
	var failedReasons []string
	var firstErr error
	hadTransientFailover := false

	for _, oc := range outcomes {
		if oc.hadTransientFailover {
			hadTransientFailover = true
		}
		if oc.err != nil {
			if firstErr == nil {
				firstErr = oc.err
			}
			failedReasons = append(failedReasons, formatFailureReason(oc.err))
			if len(outcomes) > 1 {
				warn := fmt.Sprintf("independent model %s failed: %v", oc.target.Alias, oc.err)
				allWarnings = appendUniqueWarnings(allWarnings, warn)
				extraWarnings = appendUniqueWarnings(extraWarnings, warn)
			}
			continue
		}
		nextMerged, perr := intel.MergeModelUnderstanding(merged, oc.rawText, liveSB, graph)
		if perr != nil {
			if firstErr == nil {
				firstErr = perr
			}
			failedReasons = append(failedReasons, perr.Error())
			if len(outcomes) > 1 {
				warn := fmt.Sprintf("merge model %s understanding failed: %v", oc.target.Alias, perr)
				allWarnings = appendUniqueWarnings(allWarnings, warn)
				extraWarnings = appendUniqueWarnings(extraWarnings, warn)
			}
			continue
		}
		addedCount := (len(nextMerged.InferredRequirements) - len(merged.InferredRequirements)) +
			(len(nextMerged.KnownGaps) - len(merged.KnownGaps)) +
			(len(nextMerged.UnverifiedAssumptions) - len(merged.UnverifiedAssumptions))
		merged = nextMerged
		succeeded = append(succeeded, oc)
		used := resolveContributorModel(oc.target, oc.usedModel)
		allWarnings = appendUniqueWarnings(allWarnings, merged.Warnings...)
		allWarnings = appendUniqueWarnings(allWarnings, oc.outWarnings...)
		modelOutputs = append(modelOutputs, cachedModelOutput{
			target:   used,
			rawText:  oc.rawText,
			warnings: types.CloneStringSlice(oc.outWarnings),
		})
		analyses = append(analyses, types.ModelIndependentAnalysis{
			ModelAlias:       used.Alias,
			ModelFamily:      used.Family,
			AddedItemCount:   addedCount,
			AddedItemIDs:     oc.addedIDs,
			EvidenceRefsUsed: oc.refs,
		})
	}
	if len(modelOutputs) == 0 {
		return understanding, nil, ledgers.workspace.Snapshot(), allWarnings, firstErr
	}

	rebIn := rebuttalRunInput{
		policy:       policy,
		livePol:      livePol,
		liveSB:       liveSB,
		liveDigest:   liveDigest,
		graph:        graph,
		req:          req,
		ledgers:      ledgers,
		limiter:      limiter,
		onProgress:   onProgress,
		succeededLen: len(succeeded),
	}
	if len(succeeded) >= 2 {
		rebIn.peerModel = resolveContributorModel(succeeded[0].target, succeeded[0].usedModel)
		rebIn.rebTarget = resolveContributorModel(succeeded[1].target, succeeded[1].usedModel)
		rebIn.peerClaims = succeeded[0].claimRecords
		rebIn.peerClaimMap = succeeded[0].claimMap
		rebIn.peerAddedIDs = succeeded[0].addedIDs
		rebIn.otherAddedIDs = succeeded[1].addedIDs
	}
	reb := ic.runBoundedEvidenceRebuttal(ctx, rebIn)
	allWarnings = appendUniqueWarnings(allWarnings, reb.allWarnings...)
	hadTransientFailover = hadTransientFailover || reb.hadTransientFailover

	succeededAliases := make([]string, len(succeeded))
	for i, s := range succeeded {
		succeededAliases[i] = resolveContributorModel(s.target, s.usedModel).Alias
	}
	summary := buildUnderstandingSummary(hostFamily, req, noveltyKey, merged, analyses, false)
	summary.TriggerMode = policy.TriggerMode
	summary.CallsUsed = limiter.Used()
	summary.MaxModelCalls = policy.MaxModelCalls
	summary.Rebuttals = reb.rebuttals
	summary.RebuttalStoppedNoNovel = reb.stoppedNoNovelty
	summary.ExecutedLayers = buildExecutedModelLayers(policy, targets, succeededAliases, failedReasons, primaryDurMs, reb.rebStatus, reb.rebReason, reb.rebuttalAlias, reb.rebDurMs, false)
	if shouldCacheReasoningSynthesis(workspaceDrifted, firstErr, hadTransientFailover, summary) {
		ic.putCachedReasoning(noveltyKey, cachedReasoningEntry{
			modelOutputs:  modelOutputs,
			rebuttalAlias: reb.rebuttalAlias,
			rebuttalRaw:   reb.rebuttalRaw,
			rebuttalWarns: reb.rebuttalWarns,
			extraWarnings: extraWarnings,
		})
	}
	return merged, summary, ledgers.workspace.Snapshot(), allWarnings, nil
}

func (ic *intelCoordinator) runImpactModelReasoning(
	ctx context.Context,
	pol *config.ResolvedWorkspacePolicy,
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	req transport.ProjectRequest,
	hostClientName string,
	policy intel.ProjectReasoningPolicy,
	limiter *requestCallLimiter,
	imp types.SystemImpactReport,
	onProgress engine.ProgressCallback,
) (types.SystemImpactReport, *types.ModelReasoningSummary, types.CostLedgerSnapshot, []string, error) {
	livePol, liveSB, liveDigest, err := ic.verifyPolicyFreshBeforeReasoning(pol, sb, graph)
	if err != nil {
		return imp, nil, types.CostLedgerSnapshot{}, nil, err
	}
	targets, fallbacks, hostFamily, err := ic.resolveReasoningModelsWithPolicy(req, hostClientName, policy)
	if err != nil {
		return imp, nil, types.CostLedgerSnapshot{}, nil, err
	}
	limiter.AdjustForTargetCount(len(targets))
	ledgers := ic.newRequestCostLedgers(ctx, livePol, req)

	roleChains := buildRoleCandidateChains(ic.cfg, livePol, targets, fallbacks)
	allowedAliases := allowedReasoningCandidateAliases(ic.cfg, livePol, targets, fallbacks)
	staticDigest := computeImpactStaticDigest(imp)
	noveltyKey := computeReasoningNoveltyKey(livePol, graph, req, hostFamily, roleChains, staticDigest)
	workspaceDrifted := imp.InventoryDrifted || !imp.ClosureVerified || len(imp.StalePaths) > 0 || detectLiveWorkspaceDrift(liveSB, graph, req.MaxFiles)

	preflightSnap, cacheEligible, preflightErr := ic.verifyReasoningPreflight(ctx, livePol, ledgers, req, targets, fallbacks)
	if preflightErr != nil {
		return imp, nil, preflightSnap, nil, preflightErr
	}
	if cacheEligible && !workspaceDrifted {
		if cached, ok := ic.getCachedReasoning(noveltyKey, allowedAliases); ok {
			if replayedImp, replayedSummary, replayedWarns, applied := replayCachedImpact(liveSB, graph, req, hostFamily, noveltyKey, imp, cached); applied {
				replayedSummary.TriggerMode = policy.TriggerMode
				replayedSummary.MaxModelCalls = policy.MaxModelCalls
				replayedSummary.ExecutedLayers = buildReplayedExecutedLayers(policy, targets, replayedSummary, cached)
				return replayedImp, replayedSummary, preflightSnap, replayedWarns, nil
			}
		}
	}

	sysPrompt, userPrompt := intel.BuildImpactModelPrompt(imp, graph)
	userPrompt = appendTaskReasoningContext(userPrompt, req)
	baseIDs := collectImpactBaseIDs(imp)

	outcomes, primaryDurMs := executePrimaryImpactWorkers(ctx, ic, livePol, liveSB, liveDigest, graph, targets, fallbacks, "project-impact-", sysPrompt, userPrompt, ledgers, limiter, policy.MaxTurnsPerCall, onProgress, imp, baseIDs)

	merged := types.CloneSystemImpactReport(imp)
	var analyses []types.ModelIndependentAnalysis
	var modelOutputs []cachedModelOutput
	var succeeded []modelImpactOutcome
	var allWarnings []string
	var extraWarnings []string
	var failedReasons []string
	var firstErr error
	hadTransientFailover := false

	for _, oc := range outcomes {
		if oc.hadTransientFailover {
			hadTransientFailover = true
		}
		if oc.err != nil {
			if firstErr == nil {
				firstErr = oc.err
			}
			failedReasons = append(failedReasons, formatFailureReason(oc.err))
			if len(outcomes) > 1 {
				warn := fmt.Sprintf("independent model %s failed: %v", oc.target.Alias, oc.err)
				allWarnings = appendUniqueWarnings(allWarnings, warn)
				extraWarnings = appendUniqueWarnings(extraWarnings, warn)
			}
			continue
		}
		nextMerged, perr := intel.MergeModelImpact(merged, oc.rawText, liveSB, graph)
		if perr != nil {
			if firstErr == nil {
				firstErr = perr
			}
			failedReasons = append(failedReasons, perr.Error())
			if len(outcomes) > 1 {
				warn := fmt.Sprintf("merge model %s impact failed: %v", oc.target.Alias, perr)
				allWarnings = appendUniqueWarnings(allWarnings, warn)
				extraWarnings = appendUniqueWarnings(extraWarnings, warn)
			}
			continue
		}
		addedCount := (len(nextMerged.RequirementConflicts) - len(merged.RequirementConflicts)) +
			(len(nextMerged.SimplificationOpportunities) - len(merged.SimplificationOpportunities))
		merged = nextMerged
		succeeded = append(succeeded, oc)
		used := resolveContributorModel(oc.target, oc.usedModel)
		allWarnings = appendUniqueWarnings(allWarnings, merged.Warnings...)
		allWarnings = appendUniqueWarnings(allWarnings, oc.outWarnings...)
		modelOutputs = append(modelOutputs, cachedModelOutput{
			target:   used,
			rawText:  oc.rawText,
			warnings: types.CloneStringSlice(oc.outWarnings),
		})
		analyses = append(analyses, types.ModelIndependentAnalysis{
			ModelAlias:       used.Alias,
			ModelFamily:      used.Family,
			AddedItemCount:   addedCount,
			AddedItemIDs:     oc.addedIDs,
			EvidenceRefsUsed: oc.refs,
		})
	}
	if len(modelOutputs) == 0 {
		return imp, nil, ledgers.workspace.Snapshot(), allWarnings, firstErr
	}

	rebIn := rebuttalRunInput{
		policy:       policy,
		livePol:      livePol,
		liveSB:       liveSB,
		liveDigest:   liveDigest,
		graph:        graph,
		req:          req,
		ledgers:      ledgers,
		limiter:      limiter,
		onProgress:   onProgress,
		succeededLen: len(succeeded),
	}
	if len(succeeded) >= 2 {
		rebIn.peerModel = resolveContributorModel(succeeded[0].target, succeeded[0].usedModel)
		rebIn.rebTarget = resolveContributorModel(succeeded[1].target, succeeded[1].usedModel)
		rebIn.peerClaims = succeeded[0].claimRecords
		rebIn.peerClaimMap = succeeded[0].claimMap
		rebIn.peerAddedIDs = succeeded[0].addedIDs
		rebIn.otherAddedIDs = succeeded[1].addedIDs
	}
	reb := ic.runBoundedEvidenceRebuttal(ctx, rebIn)
	allWarnings = appendUniqueWarnings(allWarnings, reb.allWarnings...)
	hadTransientFailover = hadTransientFailover || reb.hadTransientFailover

	succeededAliases := make([]string, len(succeeded))
	for i, s := range succeeded {
		succeededAliases[i] = resolveContributorModel(s.target, s.usedModel).Alias
	}
	summary := buildImpactSummary(hostFamily, req, noveltyKey, merged, analyses, false)
	summary.TriggerMode = policy.TriggerMode
	summary.CallsUsed = limiter.Used()
	summary.MaxModelCalls = policy.MaxModelCalls
	summary.Rebuttals = reb.rebuttals
	summary.RebuttalStoppedNoNovel = reb.stoppedNoNovelty
	summary.ExecutedLayers = buildExecutedModelLayers(policy, targets, succeededAliases, failedReasons, primaryDurMs, reb.rebStatus, reb.rebReason, reb.rebuttalAlias, reb.rebDurMs, false)
	if shouldCacheReasoningSynthesis(workspaceDrifted, firstErr, hadTransientFailover, summary) {
		ic.putCachedReasoning(noveltyKey, cachedReasoningEntry{
			modelOutputs:  modelOutputs,
			rebuttalAlias: reb.rebuttalAlias,
			rebuttalRaw:   reb.rebuttalRaw,
			rebuttalWarns: reb.rebuttalWarns,
			extraWarnings: extraWarnings,
		})
	}
	return merged, summary, ledgers.workspace.Snapshot(), allWarnings, nil
}
