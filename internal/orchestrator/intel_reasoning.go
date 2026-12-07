package orchestrator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/intel"
	"crossverify/internal/pathutil"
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

// requestCallLimiter enforces a request-wide atomic cap on outbound adapter.Chat
// send attempts across concurrent primary workers, retries, failover, validator
// repair turns, and bounded rebuttals (enforced inside BeforeSend).
type requestCallLimiter struct {
	limit int64 // 0 = unlimited
	used  atomic.Int64
}

func newRequestCallLimiter(limit int) *requestCallLimiter {
	if limit < 0 {
		limit = 0
	}
	return &requestCallLimiter{limit: int64(limit)}
}

func (l *requestCallLimiter) TryAcquire() error {
	if l == nil {
		return nil
	}
	for {
		cur := l.used.Load()
		if l.limit > 0 && cur >= l.limit {
			return fmt.Errorf("%w: used %d/%d provider calls", engine.ErrModelCallCapReached, cur, l.limit)
		}
		if l.used.CompareAndSwap(cur, cur+1) {
			return nil
		}
	}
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

type cachedModelOutput struct {
	target   types.ModelConfig
	rawText  string
	warnings []string
}

type cachedReasoningEntry struct {
	createdAt     time.Time
	modelOutputs  []cachedModelOutput
	rebuttalAlias string
	rebuttalRaw   string
	rebuttalWarns []string
	extraWarnings []string
}

func cloneCachedReasoningEntry(src cachedReasoningEntry) cachedReasoningEntry {
	dst := cachedReasoningEntry{
		createdAt:     src.createdAt,
		rebuttalAlias: src.rebuttalAlias,
		rebuttalRaw:   src.rebuttalRaw,
		rebuttalWarns: types.CloneStringSlice(src.rebuttalWarns),
		extraWarnings: types.CloneStringSlice(src.extraWarnings),
	}
	if src.modelOutputs != nil {
		dst.modelOutputs = make([]cachedModelOutput, len(src.modelOutputs))
		for i, mo := range src.modelOutputs {
			dst.modelOutputs[i] = cachedModelOutput{
				target:   mo.target,
				rawText:  mo.rawText,
				warnings: types.CloneStringSlice(mo.warnings),
			}
		}
	}
	return dst
}

func validateCachedContributors(entry cachedReasoningEntry, allowed map[string]bool) bool {
	if len(entry.modelOutputs) == 0 || len(allowed) == 0 {
		return false
	}
	for _, mo := range entry.modelOutputs {
		alias := strings.ToLower(strings.TrimSpace(mo.target.Alias))
		if alias == "" || !allowed[alias] {
			return false
		}
	}
	rebAlias := strings.ToLower(strings.TrimSpace(entry.rebuttalAlias))
	if strings.TrimSpace(entry.rebuttalRaw) != "" || rebAlias != "" {
		if rebAlias == "" || !allowed[rebAlias] {
			return false
		}
	}
	return true
}

func (ic *intelCoordinator) getCachedReasoning(key string, allowedAliases map[string]bool) (cachedReasoningEntry, bool) {
	if ic == nil || key == "" {
		return cachedReasoningEntry{}, false
	}
	ic.cacheMu.Lock()
	defer ic.cacheMu.Unlock()
	if ic.reasoningCache == nil {
		return cachedReasoningEntry{}, false
	}
	ent, ok := ic.reasoningCache[key]
	if !ok {
		return cachedReasoningEntry{}, false
	}
	if !validateCachedContributors(ent, allowedAliases) {
		return cachedReasoningEntry{}, false
	}
	return cloneCachedReasoningEntry(ent), true
}

func (ic *intelCoordinator) putCachedReasoning(key string, entry cachedReasoningEntry) {
	if ic == nil || key == "" {
		return
	}
	ic.cacheMu.Lock()
	defer ic.cacheMu.Unlock()
	if ic.reasoningCache == nil {
		ic.reasoningCache = make(map[string]cachedReasoningEntry)
	}
	if len(ic.reasoningCache) >= maxReasoningCacheEntries {
		// Evict oldest entry deterministically.
		var oldestKey string
		var oldestTime time.Time
		for k, v := range ic.reasoningCache {
			if oldestKey == "" || v.createdAt.Before(oldestTime) || (v.createdAt.Equal(oldestTime) && k < oldestKey) {
				oldestKey = k
				oldestTime = v.createdAt
			}
		}
		if oldestKey != "" {
			delete(ic.reasoningCache, oldestKey)
		}
	}
	entry.createdAt = time.Now().UTC()
	ic.reasoningCache[key] = cloneCachedReasoningEntry(entry)
}

func computeGraphFilesDigest(g *types.ProjectKnowledgeGraph) string {
	if g == nil || len(g.Files) == 0 {
		return ""
	}
	paths := make([]string, 0, len(g.Files))
	for p := range g.Files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	h := sha256.New()
	for _, p := range paths {
		fs := g.Files[p]
		_, _ = fmt.Fprintf(h, "%d:%s|%s|%t|%t\n", len(p), p, fs.ContentSHA256, fs.ContentDigestVerified, fs.Stale)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func computeDiscoveryStaticDigest(dRes intel.DiscoverResult) string {
	raw, err := json.Marshal(dRes)
	if err != nil {
		return ""
	}
	return types.SHA256Hex(raw)
}

func computeUnderstandingStaticDigest(u types.ProjectUnderstanding) string {
	cp := types.CloneProjectUnderstanding(u)
	cp.GeneratedAt = time.Time{}
	raw, err := json.Marshal(cp)
	if err != nil {
		return ""
	}
	return types.SHA256Hex(raw)
}

func computeImpactStaticDigest(imp types.SystemImpactReport) string {
	cp := types.CloneSystemImpactReport(imp)
	cp.GeneratedAt = time.Time{}
	raw, err := json.Marshal(cp)
	if err != nil {
		return ""
	}
	return types.SHA256Hex(raw)
}

// detectLiveWorkspaceDrift verifies that graph matches live workspace contents on disk and is
// complete/non-hint-only so stale or drifted workspaces never read from or write to the novelty cache.
func detectLiveWorkspaceDrift(liveSB *sandbox.Sandbox, graph *types.ProjectKnowledgeGraph, maxFiles int) bool {
	if liveSB == nil || graph == nil {
		return true
	}
	if graph.DenyPolicyDigest != liveSB.DenyPolicyDigest() {
		return true
	}
	if graph.HintOnly || !graph.Complete || !graph.AuthoritativeEnumeration {
		return true
	}
	_, closureValid, inventoryDrifted, stalePaths, _ := intel.RevalidateExhaustiveScope(liveSB, graph, nil, maxFiles)
	return !closureValid || inventoryDrifted || len(stalePaths) > 0
}

func isCandidatePermittedByEgress(cfg *config.Config, livePol *config.ResolvedWorkspacePolicy, m types.ModelConfig) bool {
	if livePol == nil || cfg == nil {
		return true
	}
	prov, ok := cfg.Providers[m.Provider]
	if !ok {
		return true
	}
	return engine.CheckEgressPolicy(&livePol.EgressPolicy, m.Provider, prov.Type, prov.BaseURL) == nil
}

// workerPermittedFallbacks returns ordered failover candidates permitted by live
// egress policy when single-target reasoning is scheduled.
func workerPermittedFallbacks(cfg *config.Config, livePol *config.ResolvedWorkspacePolicy, targets, fallbacks []types.ModelConfig) []types.ModelConfig {
	if len(targets) != 1 || len(fallbacks) == 0 {
		return nil
	}
	out := make([]types.ModelConfig, 0, len(fallbacks))
	for _, fb := range fallbacks {
		if isCandidatePermittedByEgress(cfg, livePol, fb) {
			out = append(out, fb)
		}
	}
	return out
}

// buildRoleCandidateChains encodes each worker role's ordered scheduled primary
// alias followed by its ordered permitted fallback aliases.
func buildRoleCandidateChains(cfg *config.Config, livePol *config.ResolvedWorkspacePolicy, targets, fallbacks []types.ModelConfig) [][]string {
	permittedFBs := workerPermittedFallbacks(cfg, livePol, targets, fallbacks)
	chains := make([][]string, len(targets))
	for i, tgt := range targets {
		chain := []string{strings.TrimSpace(tgt.Alias)}
		if len(targets) == 1 {
			for _, fb := range permittedFBs {
				if alias := strings.TrimSpace(fb.Alias); alias != "" {
					chain = append(chain, alias)
				}
			}
		}
		chains[i] = chain
	}
	return chains
}

// allowedReasoningCandidateAliases returns the set of lowercased candidate aliases
// allowed for the current request (scheduled targets plus permitted worker fallbacks).
func allowedReasoningCandidateAliases(cfg *config.Config, livePol *config.ResolvedWorkspacePolicy, targets, fallbacks []types.ModelConfig) map[string]bool {
	allowed := make(map[string]bool, len(targets)+len(fallbacks))
	for _, tgt := range targets {
		if isCandidatePermittedByEgress(cfg, livePol, tgt) {
			if alias := strings.ToLower(strings.TrimSpace(tgt.Alias)); alias != "" {
				allowed[alias] = true
			}
		}
	}
	for _, fb := range workerPermittedFallbacks(cfg, livePol, targets, fallbacks) {
		if alias := strings.ToLower(strings.TrimSpace(fb.Alias)); alias != "" {
			allowed[alias] = true
		}
	}
	return allowed
}

func computeReasoningNoveltyKey(
	pol *config.ResolvedWorkspacePolicy,
	g *types.ProjectKnowledgeGraph,
	req transport.ProjectRequest,
	hostFamily string,
	roleCandidateChains [][]string,
	staticDigest string,
) string {
	focus := slices.Clone(req.FocusPaths)
	sort.Strings(focus)
	targets := slices.Clone(req.TargetPaths)
	sort.Strings(targets)
	persps := slices.Clone(req.Perspectives)
	sort.Strings(persps)
	chainsJSON, _ := json.Marshal(roleCandidateChains)

	includeEvo := req.IncludeEvolutionRisks == nil || *req.IncludeEvolutionRisks
	var gen int64
	var snapDigest, denyDigest, filesDigest string
	if g != nil {
		gen = g.Generation
		snapDigest = g.SourceSnapshotDigest
		denyDigest = g.DenyPolicyDigest
		filesDigest = computeGraphFilesDigest(g)
	}
	wsHash := ""
	egressKey := ""
	if pol != nil {
		wsHash = pol.WorkspaceHash
		ap := slices.Clone(pol.EgressPolicy.AllowedProviders)
		sort.Strings(ap)
		ah := slices.Clone(pol.EgressPolicy.AllowedHosts)
		sort.Strings(ah)
		egressKey = fmt.Sprintf("local=%t;prov=%s;host=%s", pol.EgressPolicy.LocalOnly, strings.Join(ap, ","), strings.Join(ah, ","))
	}
	payload := fmt.Sprintf(
		"v6|act=%s|ws=%s|gen=%d|snap=%s|files=%s|static=%s|deny=%s|egress=%s|host=%s|task=%s|obj=%s|depth=%s|models=%s|focus=%s|targets=%s|change=%s|persps=%s|evo=%t|maxOpp=%d|maxDepth=%d|maxCalls=%d",
		req.Action,
		wsHash,
		gen,
		snapDigest,
		filesDigest,
		staticDigest,
		denyDigest,
		egressKey,
		strings.ToLower(strings.TrimSpace(hostFamily)),
		string(req.TaskType),
		strings.TrimSpace(req.Objective),
		string(req.ReasoningDepth),
		string(chainsJSON),
		strings.Join(focus, ","),
		strings.Join(targets, ","),
		strings.TrimSpace(req.ProposedChange),
		strings.Join(persps, ","),
		includeEvo,
		req.MaxOpportunities,
		req.MaxDepth,
		req.MaxModelCalls,
	)
	return types.SHA256Hex([]byte(payload))[:24]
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

// verifyReasoningPreflight enforces context cancellation, live egress policy across candidate
// providers, and durable budget limits BEFORE consulting the novelty cache so policy/budget
// restrictions can NEVER be bypassed via cached model syntheses.
func (ic *intelCoordinator) verifyReasoningPreflight(
	ctx context.Context,
	livePol *config.ResolvedWorkspacePolicy,
	req transport.ProjectRequest,
	targets []types.ModelConfig,
	fallbacks []types.ModelConfig,
) (types.CostLedgerSnapshot, bool, error) {
	if err := ctx.Err(); err != nil {
		return types.CostLedgerSnapshot{}, false, err
	}
	if suiteLedger := suiteCostLedgerFromContext(ctx); suiteLedger != nil {
		sTotals := suiteLedger.Totals()
		if sTotals.BudgetUSD > 0 {
			sSnap := types.CostLedgerSnapshot{
				BudgetUSD:            sTotals.BudgetUSD,
				SpentUSD:             sTotals.SpentUSD,
				ReservedUSD:          sTotals.ReservedUSD,
				UncertainUSD:         sTotals.UncertainUSD,
				BoundViolated:        sTotals.BoundViolated,
				BoundViolationReason: sTotals.BoundViolationReason,
			}
			if sTotals.BoundViolated {
				return sSnap, false, fmt.Errorf("%w: suite budget ledger violated: %s", engine.ErrProviderBillingBoundViolated, sTotals.BoundViolationReason)
			}
			if sTotals.SpentUSD+sTotals.ReservedUSD+sTotals.UncertainUSD >= sTotals.BudgetUSD {
				return sSnap, false, fmt.Errorf("%w: suite budget exhausted (spent=%.6f reserved=%.6f uncertain=%.6f cap=%.6f)",
					engine.ErrCostBudgetExceeded, sTotals.SpentUSD, sTotals.ReservedUSD, sTotals.UncertainUSD, sTotals.BudgetUSD)
			}
		}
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
	if ic == nil || ic.knowledge == nil {
		return types.CostLedgerSnapshot{}, false, nil
	}
	snap, serr := ic.knowledge.BudgetSnapshot(livePol.WorkspaceHash)
	if serr != nil {
		return types.CostLedgerSnapshot{}, false, nil
	}
	if snap.BoundViolated {
		return snap, false, nil
	}
	effectiveCeiling := snap.BudgetUSD
	if req.CostBudgetUSD > 0 && (effectiveCeiling <= 0 || req.CostBudgetUSD < effectiveCeiling) {
		effectiveCeiling = req.CostBudgetUSD
	}
	if effectiveCeiling > 0 && (snap.SpentUSD+snap.ReservedUSD+snap.UncertainUSD) >= effectiveCeiling-1e-12 {
		return snap, false, nil
	}
	return snap, true, nil
}

func normalizeReasoningFamily(family string) string {
	return config.DetectHostFamily(family, "", "")
}

func reasoningModeForAnalyses(analyses []types.ModelIndependentAnalysis) string {
	if len(analyses) < 2 {
		return "single_model"
	}
	distinctFamilies := make(map[string]bool, len(analyses))
	for _, a := range analyses {
		if fam := normalizeReasoningFamily(a.ModelFamily); fam != "" {
			distinctFamilies[fam] = true
		}
	}
	if len(distinctFamilies) >= 2 {
		return "independent_multi_model"
	}
	return "same_family_multi_model"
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
	req transport.ProjectRequest,
	target types.ModelConfig,
	fallbacks []types.ModelConfig,
	aliasLabel string,
	sysPrompt string,
	userPrompt string,
	costLedger *engine.CostLedger,
	limiter *requestCallLimiter,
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
			if err := limiter.TryAcquire(); err != nil {
				return err
			}
			return nil
		},
		MaxTurns:         maxTurns,
		SoftContextBytes: ic.cfg.Defaults.SoftContextBytes,
		HardContextBytes: ic.cfg.Defaults.HardContextBytes,
		EgressPolicy:        &egressCopy,
		CostLedger:          costLedger,
		SecondaryCostLedger: suiteCostLedgerFromContext(ctx),
		Validator: func(in engine.TurnValidationInput) engine.TurnValidationResult {
			return validate(in, liveSB)
		},
	}, onProgress)
}

type rawRebuttalResponse struct {
	Rebuttals []types.ModelRebuttalNote `json:"rebuttals"`
}

type peerClaimRecord struct {
	ID           string
	Perspective  string
	Title        string
	DisplayRefs  []string
	EvidenceRefs []string
	Modules      []string
}

func reasoningNormalizeRelPath(raw string) string {
	p := intel.ParseCitationPath(raw)
	if p == "" {
		p = strings.TrimSpace(raw)
	}
	clean := path.Clean(strings.ReplaceAll(p, "\\", "/"))
	clean = strings.TrimPrefix(clean, "./")
	if clean == "" || clean == "." {
		return ""
	}
	return clean
}

func reasoningModuleDir(relPath string) string {
	norm := reasoningNormalizeRelPath(relPath)
	if norm == "" {
		return "."
	}
	d := path.Dir(norm)
	if d == "" || d == "." || d == "/" {
		return "."
	}
	return d
}

func buildPeerClaimRecords(items []types.DiscoveryOpportunity, staticIDs map[string]bool) ([]peerClaimRecord, map[string]peerClaimRecord, []string, []string) {
	var (
		addedIDs []string
		refs     []string
		records  []peerClaimRecord
	)
	claimMap := make(map[string]peerClaimRecord)
	refSet := make(map[string]bool)

	for _, o := range items {
		if staticIDs[o.ID] {
			continue
		}
		addedIDs = append(addedIDs, o.ID)
		normRefs := make([]string, 0, len(o.EvidenceRefs))
		modSet := make(map[string]bool)
		var mods []string
		for _, rf := range o.EvidenceRefs {
			if !refSet[rf] {
				refSet[rf] = true
				refs = append(refs, rf)
			}
			norm := reasoningNormalizeRelPath(rf)
			if norm == "" {
				continue
			}
			normRefs = append(normRefs, norm)
			mod := reasoningModuleDir(norm)
			if !modSet[mod] {
				modSet[mod] = true
				mods = append(mods, mod)
			}
		}
		sort.Strings(normRefs)
		sort.Strings(mods)
		rec := peerClaimRecord{
			ID:           o.ID,
			Perspective:  string(o.Perspective),
			Title:        o.Title,
			DisplayRefs:  types.CloneStringSlice(o.EvidenceRefs),
			EvidenceRefs: normRefs,
			Modules:      mods,
		}
		if existing, exists := claimMap[rec.ID]; exists {
			mergedRefs := make(map[string]bool, len(existing.EvidenceRefs)+len(rec.EvidenceRefs))
			for _, er := range existing.EvidenceRefs {
				mergedRefs[er] = true
			}
			for _, nr := range rec.EvidenceRefs {
				if !mergedRefs[nr] {
					mergedRefs[nr] = true
					existing.EvidenceRefs = append(existing.EvidenceRefs, nr)
				}
			}
			sort.Strings(existing.EvidenceRefs)
			mergedMods := make(map[string]bool, len(existing.Modules)+len(rec.Modules))
			for _, em := range existing.Modules {
				mergedMods[em] = true
			}
			for _, nm := range rec.Modules {
				if !mergedMods[nm] {
					mergedMods[nm] = true
					existing.Modules = append(existing.Modules, nm)
				}
			}
			sort.Strings(existing.Modules)
			claimMap[rec.ID] = existing
			continue
		}
		claimMap[rec.ID] = rec
		records = append(records, rec)
	}
	sort.Strings(addedIDs)
	sort.Strings(refs)
	return records, claimMap, addedIDs, refs
}

func buildImportModuleAdjacency(graph *types.ProjectKnowledgeGraph) map[string]map[string]bool {
	adj := make(map[string]map[string]bool)
	if graph == nil || len(graph.Edges) == 0 {
		return adj
	}
	resolveModuleEndpoint := func(raw string) string {
		if strings.HasPrefix(raw, "module:") {
			cand := strings.TrimPrefix(path.Clean(strings.ReplaceAll(strings.TrimPrefix(raw, "module:"), "\\", "/")), "./")
			if cand == "" {
				return "."
			}
			if _, ok := graph.Nodes["module:"+cand]; ok {
				return cand
			}
			parent := path.Dir(cand)
			if parent == "" || parent == "/" {
				parent = "."
			}
			if _, ok := graph.Nodes["module:"+parent]; ok {
				for _, ext := range []string{".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".py"} {
					if _, exists := graph.Files[cand+ext]; exists {
						return parent
					}
				}
			}
			return cand
		}
		if strings.HasPrefix(raw, "dep:python:") {
			spec := strings.TrimPrefix(raw, "dep:python:")
			cand := strings.TrimPrefix(path.Clean(strings.ReplaceAll(strings.TrimSpace(spec), ".", "/")), "./")
			if cand != "" {
				if _, ok := graph.Nodes["module:"+cand]; ok {
					return cand
				}
				if _, ok := graph.Files[cand+".py"]; ok {
					parent := path.Dir(cand)
					if parent == "" || parent == "/" {
						parent = "."
					}
					if _, hasParent := graph.Nodes["module:"+parent]; hasParent {
						return parent
					}
				}
			}
		}
		return ""
	}
	addEdge := func(a, b string) {
		if a == "" || b == "" || a == b {
			return
		}
		if adj[a] == nil {
			adj[a] = make(map[string]bool)
		}
		if adj[b] == nil {
			adj[b] = make(map[string]bool)
		}
		adj[a][b] = true
		adj[b][a] = true
	}

	for _, e := range graph.Edges {
		if e.Tombstoned || e.Kind == types.EdgeTombstoned || e.Kind != types.EdgeImports {
			continue
		}
		fromMod := resolveModuleEndpoint(e.FromID)
		toMod := resolveModuleEndpoint(e.ToID)
		if toMod == "" && e.Metadata != nil {
			if tm := strings.TrimPrefix(path.Clean(strings.ReplaceAll(strings.TrimSpace(e.Metadata["target_module"]), "\\", "/")), "./"); tm != "" {
				toMod = tm
			}
		}
		addEdge(fromMod, toMod)
	}
	return adj
}

func buildEvidenceRebuttalPrompt(
	action string,
	graph *types.ProjectKnowledgeGraph,
	peerAlias string,
	peerClaims []peerClaimRecord,
) (string, string) {
	sys := "You are an independent peer engineering reviewer performing a bounded, tool-free evidence check.\n" +
		"Review the competing model inferences below strictly against the indexed workspace files.\n" +
		"Emit ONLY valid JSON: {\"rebuttals\":[{\"target_id\":\"...\",\"stance\":\"CORROBORATE|CHALLENGE|REFINE\",\"rationale\":\"...\",\"evidence_refs\":[\"path/file.go\"]}]}.\n" +
		"RULES:\n" +
		"1. Cite ONLY exact non-sensitive file paths from Indexed Workspace Files.\n" +
		"2. Every target_id MUST exactly match one of the peer item IDs listed below, and evidence_refs must ground the claim.\n" +
		"3. If you have no new grounded evidence to add, emit {\"rebuttals\":[]}.\n" +
		"4. Never fabricate file paths or claim CONFIRMED without direct workspace evidence.\n"

	var usr strings.Builder
	usr.WriteString(fmt.Sprintf("# Bounded Evidence Rebuttal (%s)\n", action))
	usr.WriteString(fmt.Sprintf("Peer model %s proposed these INFERRED items:\n", peerAlias))
	for _, claim := range peerClaims {
		refs := claim.DisplayRefs
		if len(refs) == 0 {
			refs = claim.EvidenceRefs
		}
		if claim.Perspective != "" {
			usr.WriteString(fmt.Sprintf("- %s [%s]: %s (%s)\n", claim.ID, claim.Perspective, claim.Title, strings.Join(refs, ", ")))
		} else {
			usr.WriteString(fmt.Sprintf("- %s: %s (%s)\n", claim.ID, claim.Title, strings.Join(refs, ", ")))
		}
	}
	if graph != nil && len(graph.Files) > 0 {
		usr.WriteString("\n## Indexed Workspace Files\n")
		paths := make([]string, 0, len(graph.Files))
		for fp := range graph.Files {
			paths = append(paths, fp)
		}
		sort.Strings(paths)
		if len(paths) > 80 {
			paths = paths[:80]
		}
		for _, fp := range paths {
			usr.WriteString("- " + fp + "\n")
		}
	}
	return sys, usr.String()
}

func parseAndValidateRebuttals(
	raw string,
	reviewerAlias string,
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	peerClaims map[string]peerClaimRecord,
) ([]types.ModelRebuttalNote, error) {
	if sb == nil {
		return nil, errors.New("sandbox is nil")
	}
	cleaned := strings.TrimSpace(raw)
	if strings.HasPrefix(cleaned, "```") {
		if nl := strings.IndexByte(cleaned, '\n'); nl >= 0 {
			cleaned = strings.TrimSpace(cleaned[nl+1:])
			cleaned = strings.TrimSpace(strings.TrimSuffix(cleaned, "```"))
		}
	}
	dec := json.NewDecoder(strings.NewReader(cleaned))
	var parsed rawRebuttalResponse
	if err := dec.Decode(&parsed); err != nil {
		return nil, err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data after rebuttal JSON")
	}

	importAdj := buildImportModuleAdjacency(graph)
	var valid []types.ModelRebuttalNote
	seen := map[string]bool{}
	for _, item := range parsed.Rebuttals {
		if len(valid) >= maxRebuttalNotes {
			break
		}
		stance := strings.ToUpper(strings.TrimSpace(item.Stance))
		if stance != "CORROBORATE" && stance != "CHALLENGE" && stance != "REFINE" {
			continue
		}
		targetID := strings.TrimSpace(item.TargetID)
		rationale, _ := sandbox.RedactSecrets(strings.TrimSpace(item.Rationale))
		if targetID == "" || rationale == "" {
			continue
		}
		claim, knownTarget := peerClaims[targetID]
		if !knownTarget {
			continue
		}

		claimRefSet := make(map[string]bool, len(claim.EvidenceRefs))
		for _, cr := range claim.EvidenceRefs {
			claimRefSet[cr] = true
		}
		claimModSet := make(map[string]bool, len(claim.Modules))
		for _, cm := range claim.Modules {
			claimModSet[cm] = true
		}

		var safeRefs []string
		safeRefSeen := make(map[string]bool, len(item.EvidenceRefs))
		tiedToClaim := false
		for _, ref := range item.EvidenceRefs {
			p := intel.ParseCitationPath(ref)
			if p == "" {
				continue
			}
			absPath, relSlash, missingOnDisk, err := pathutil.ResolveWorkspacePath(p, sb.Root(), true)
			if err != nil || missingOnDisk {
				continue
			}
			info, lerr := os.Lstat(absPath)
			if lerr != nil || !info.Mode().IsRegular() {
				continue
			}
			relNorm := strings.TrimPrefix(path.Clean(filepath.ToSlash(relSlash)), "./")
			if relNorm == "" || relNorm == "." || sb.IsSensitivePath(relNorm) {
				continue
			}
			if graph != nil {
				if _, exists := graph.Files[relNorm]; !exists {
					continue
				}
			}
			if !safeRefSeen[relNorm] {
				safeRefSeen[relNorm] = true
				safeRefs = append(safeRefs, relNorm)
			}
			if claimRefSet[relNorm] {
				tiedToClaim = true
				continue
			}
			refMod := reasoningModuleDir(relNorm)
			if claimModSet[refMod] {
				tiedToClaim = true
				continue
			}
			for cm := range claimModSet {
				if importAdj[cm][refMod] {
					tiedToClaim = true
					break
				}
			}
		}
		if len(safeRefs) == 0 || !tiedToClaim {
			continue
		}
		sort.Strings(safeRefs)
		key := fmt.Sprintf("%s|%s|%s|%s", reviewerAlias, targetID, stance, strings.Join(safeRefs, ","))
		if seen[key] {
			continue
		}
		seen[key] = true
		valid = append(valid, types.ModelRebuttalNote{
			ReviewerAlias: reviewerAlias,
			TargetID:      targetID,
			Stance:        stance,
			Rationale:     rationale,
			EvidenceRefs:  safeRefs,
			EpistemicTier: types.EpistemicInferred,
		})
	}
	return valid, nil
}

func effectiveOutcomeModel(scheduled types.ModelConfig, out engine.RoundOutcome) types.ModelConfig {
	if strings.TrimSpace(out.UsedModel.Alias) != "" {
		used := out.UsedModel
		if strings.TrimSpace(used.Family) == "" && used.Alias == scheduled.Alias {
			used.Family = scheduled.Family
		}
		return used
	}
	return scheduled
}

func resolveContributorModel(scheduled, used types.ModelConfig) types.ModelConfig {
	if strings.TrimSpace(used.Alias) != "" {
		return used
	}
	return scheduled
}

func isIntentionalReasoningSkipReason(reason string) bool {
	switch strings.TrimSpace(reason) {
	case "max_model_calls_cap",
		"no_novel_claims",
		"single_model_depth",
		"secondary_disabled",
		"local_only_no_secondary",
		"disabled_by_caller",
		"legacy_static_default",
		"no_task_context",
		"task_type_static_sufficient":
		return true
	default:
		return false
	}
}

func isDeterministicEgressAttemptFailure(
	cfg *config.Config,
	livePol *config.ResolvedWorkspacePolicy,
	candidates []types.ModelConfig,
	att types.AttemptTelemetry,
) bool {
	if !strings.Contains(att.Error, engine.ErrEgressPolicyDenied.Error()) {
		return false
	}
	alias := strings.TrimSpace(att.ModelAlias)
	if alias == "" {
		return false
	}
	for _, cand := range candidates {
		if strings.EqualFold(strings.TrimSpace(cand.Alias), alias) {
			return !isCandidatePermittedByEgress(cfg, livePol, cand)
		}
	}
	return false
}

// hasTransientCandidateFailure reports whether a successful round relied on failover
// after a non-egress (transient) candidate failure, so transient outages do not poison
// the novelty cache with fallback outputs.
func hasTransientCandidateFailure(
	cfg *config.Config,
	livePol *config.ResolvedWorkspacePolicy,
	scheduled types.ModelConfig,
	candidates []types.ModelConfig,
	out engine.RoundOutcome,
) bool {
	sawFailedAttempt := false
	for _, att := range out.Attempts {
		if !att.Succeeded {
			sawFailedAttempt = true
			if !isDeterministicEgressAttemptFailure(cfg, livePol, candidates, att) {
				return true
			}
		}
	}
	used := effectiveOutcomeModel(scheduled, out)
	failedOver := out.WinningCandidateIndex > 0 ||
		(strings.TrimSpace(used.Alias) != "" && !strings.EqualFold(strings.TrimSpace(used.Alias), strings.TrimSpace(scheduled.Alias)))
	if failedOver && !sawFailedAttempt && isCandidatePermittedByEgress(cfg, livePol, scheduled) {
		return true
	}
	return false
}

func shouldCacheReasoningSynthesis(workspaceDrifted bool, firstErr error, hadTransientFailover bool, summary *types.ModelReasoningSummary) bool {
	if workspaceDrifted || firstErr != nil || hadTransientFailover || summary == nil || summary.Degraded {
		return false
	}
	for _, layer := range summary.ExecutedLayers {
		switch layer.Status {
		case "degraded":
			return false
		case "skipped":
			if !isIntentionalReasoningSkipReason(layer.Reason) {
				return false
			}
		}
	}
	return true
}

func buildReplayedExecutedLayers(
	policy intel.ProjectReasoningPolicy,
	targets []types.ModelConfig,
	replayedSummary *types.ModelReasoningSummary,
	cached cachedReasoningEntry,
) []types.ReasoningLayerRecord {
	var aliases []string
	if replayedSummary != nil {
		aliases = make([]string, len(replayedSummary.IndependentAnalyses))
		for i, a := range replayedSummary.IndependentAnalyses {
			aliases[i] = a.ModelAlias
		}
	}
	rebStatus := ""
	rebReason := ""
	if cached.rebuttalRaw != "" {
		rebStatus = "cached"
		if replayedSummary != nil && len(replayedSummary.Rebuttals) == 0 {
			rebReason = "no_novel_rebuttals"
		}
	} else if !policy.AllowRebuttal && policy.MaxModelCalls > 0 && policy.MaxModelCalls <= 2 {
		rebStatus = "skipped"
		rebReason = "max_model_calls_cap"
	} else if replayedSummary != nil && replayedSummary.RebuttalStoppedNoNovel && len(aliases) >= 2 {
		rebStatus = "skipped"
		rebReason = "no_novel_claims"
	}
	return buildExecutedModelLayers(policy, targets, aliases, nil, 0, rebStatus, rebReason, cached.rebuttalAlias, 0, true)
}

type modelDiscOutcome struct {
	target               types.ModelConfig
	usedModel            types.ModelConfig
	hadTransientFailover bool
	rawText              string
	merged               intel.DiscoverResult
	addedIDs             []string
	claimRecords         []peerClaimRecord
	claimMap             map[string]peerClaimRecord
	refs                 []string
	outWarnings          []string
	warnings             []string
	err                  error
}

func buildDiscoveryReasoningMerge(
	liveSB *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	req transport.ProjectRequest,
	hostFamily string,
	noveltyKey string,
	dRes intel.DiscoverResult,
	dOpts intel.DiscoverOptions,
	staticIDs map[string]bool,
	outcomes []modelDiscOutcome,
) (intel.DiscoverResult, *types.ModelReasoningSummary, []string, []modelDiscOutcome) {
	var (
		combinedOpps  []types.DiscoveryOpportunity
		combinedRisks []types.DiscoveryOpportunity
		allWarnings   []string
		analyses      []types.ModelIndependentAnalysis
		succeeded     []modelDiscOutcome
	)
	baseOpps := dRes.PreCapOpportunities
	if len(baseOpps) == 0 {
		baseOpps = dRes.Opportunities
	}
	baseRisks := dRes.PreCapEvolutionRisks
	if len(baseRisks) == 0 {
		baseRisks = dRes.EvolutionRisks
	}
	combinedOpps = append(combinedOpps, baseOpps...)
	combinedRisks = append(combinedRisks, baseRisks...)

	baseStaticPruned := 0
	if dRes.Summary != nil && dRes.Summary.PrunedLowValueCount > 0 {
		baseStaticPruned = dRes.Summary.PrunedLowValueCount
	}
	for _, oc := range outcomes {
		if oc.err != nil {
			if len(outcomes) > 1 {
				allWarnings = appendUniqueWarnings(allWarnings, fmt.Sprintf("independent model %s failed: %v", oc.target.Alias, oc.err))
			}
			continue
		}
		succeeded = append(succeeded, oc)
		oppCandidates := oc.merged.PreCapOpportunities
		if len(oppCandidates) == 0 {
			oppCandidates = oc.merged.Opportunities
		}
		riskCandidates := oc.merged.PreCapEvolutionRisks
		if len(riskCandidates) == 0 {
			riskCandidates = oc.merged.EvolutionRisks
		}
		combinedOpps = append(combinedOpps, oppCandidates...)
		combinedRisks = append(combinedRisks, riskCandidates...)
		allWarnings = appendUniqueWarnings(allWarnings, oc.warnings...)
		used := resolveContributorModel(oc.target, oc.usedModel)
		analyses = append(analyses, types.ModelIndependentAnalysis{
			ModelAlias:       used.Alias,
			ModelFamily:      used.Family,
			AddedItemCount:   len(oc.addedIDs),
			AddedItemIDs:     oc.addedIDs,
			RejectedCount:    oc.merged.RejectedCount - dRes.RejectedCount,
			EvidenceRefsUsed: oc.refs,
		})
	}
	if len(succeeded) == 0 {
		return dRes, nil, allWarnings, nil
	}

	validOpps, _ := intel.ValidateAndRankAllOpportunities(liveSB, graph, combinedOpps)
	prunedOpps, finalPreCapOpps, finalPrunedOppKeys := intel.PruneLowValueOpportunitiesWithPreCap(validOpps, dOpts.MaxOpportunities)
	var validRisks []types.DiscoveryOpportunity
	var finalPreCapRisks []types.DiscoveryOpportunity
	var finalPrunedRiskKeys []string
	if dOpts.IncludeEvolutionRisks {
		validRisks, _ = intel.ValidateAndRankAllOpportunities(liveSB, graph, combinedRisks)
		validRisks, finalPreCapRisks, finalPrunedRiskKeys = intel.PruneLowValueEvolutionRisksWithPreCap(validRisks, dOpts.MaxOpportunities)
	}
	finalRes := dRes
	finalRes.Opportunities = prunedOpps
	finalRes.EvolutionRisks = validRisks
	finalRes.PreCapOpportunities = finalPreCapOpps
	finalRes.PreCapEvolutionRisks = finalPreCapRisks

	survivingKeys := make(map[string]bool, len(finalPreCapOpps)+len(finalPreCapRisks))
	for _, opp := range finalPreCapOpps {
		survivingKeys["opp:"+intel.DiscoveryClaimKey(opp)] = true
	}
	for _, risk := range finalPreCapRisks {
		survivingKeys["risk:"+intel.DiscoveryClaimKey(risk)] = true
	}

	uniquePrunedKeys := make(map[string]bool, len(finalPrunedOppKeys)+len(finalPrunedRiskKeys))
	for _, k := range finalPrunedOppKeys {
		if k != "" && !survivingKeys[k] {
			uniquePrunedKeys[k] = true
		}
	}
	for _, k := range finalPrunedRiskKeys {
		if k != "" && !survivingKeys[k] {
			uniquePrunedKeys[k] = true
		}
	}
	unkeyedModelPruned := 0
	for _, oc := range succeeded {
		if len(oc.merged.ModelPrunedKeys) > 0 {
			for _, k := range oc.merged.ModelPrunedKeys {
				if k != "" && !survivingKeys[k] {
					uniquePrunedKeys[k] = true
				}
			}
		} else if oc.merged.ModelPrunedCount > 0 {
			unkeyedModelPruned += oc.merged.ModelPrunedCount
		}
	}
	finalRes.Summary = intel.BuildDiscoveryRankingSummary(
		finalRes.Opportunities,
		finalRes.EvolutionRisks,
		baseStaticPruned+len(uniquePrunedKeys)+unkeyedModelPruned,
	)

	staticCount := 0
	modelCount := 0
	for _, o := range append(append([]types.DiscoveryOpportunity{}, finalRes.Opportunities...), finalRes.EvolutionRisks...) {
		if o.SourceKind == "model_inference" {
			modelCount++
		} else {
			staticCount++
		}
	}
	mode := reasoningModeForAnalyses(analyses)
	depthLabel := string(req.ReasoningDepth)
	if depthLabel == "" {
		depthLabel = string(types.WorkflowDepthStandard)
	}
	summary := &types.ModelReasoningSummary{
		Mode:                 mode,
		TaskType:             req.TaskType,
		HostFamily:           hostFamily,
		ReasoningDepth:       depthLabel,
		NoveltyKey:           noveltyKey,
		StaticConfirmedCount: staticCount,
		ModelInferredCount:   modelCount,
		IndependentAnalyses:  analyses,
	}
	return finalRes, summary, allWarnings, succeeded
}

func appendTaskReasoningContext(userPrompt string, req transport.ProjectRequest) string {
	guidance := intel.TaskReasoningFocusGuidance(req.TaskType, req.ReasoningDepth)
	var b strings.Builder
	b.WriteString(guidance)
	if obj := strings.TrimSpace(req.Objective); obj != "" {
		redactedObj, _ := sandbox.RedactSecrets(obj)
		b.WriteString("\nTASK OBJECTIVE: ")
		b.WriteString(redactedObj)
	}
	b.WriteString("\n\n")
	b.WriteString(userPrompt)
	return b.String()
}

func formatDiscoverySynthesisGuidance(staticCount, modelCount, modelNum, rebuttalCount int) string {
	return fmt.Sprintf(
		"Synthesize %d deterministic static signal(s) with %d model-inferred opportunity/risk item(s) across %d model(s) (%d evidence-backed rebuttal note(s)); verify all INFERRED/SPECULATIVE items against source code before creating tasks.",
		staticCount, modelCount, modelNum, rebuttalCount,
	)
}

func replayCachedDiscovery(
	liveSB *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	req transport.ProjectRequest,
	hostFamily string,
	noveltyKey string,
	dRes intel.DiscoverResult,
	dOpts intel.DiscoverOptions,
	staticIDs map[string]bool,
	cached cachedReasoningEntry,
) (intel.DiscoverResult, *types.ModelReasoningSummary, []string, bool) {
	if len(cached.modelOutputs) == 0 {
		return dRes, nil, nil, false
	}
	outcomes := make([]modelDiscOutcome, len(cached.modelOutputs))
	for i, mo := range cached.modelOutputs {
		m, perr := intel.MergeModelDiscovery(dRes, mo.rawText, liveSB, graph, dOpts)
		if perr != nil {
			return dRes, nil, nil, false
		}
		allItems := append(append([]types.DiscoveryOpportunity{}, m.Opportunities...), m.EvolutionRisks...)
		claimRecords, claimMap, addedIDs, refs := buildPeerClaimRecords(allItems, staticIDs)
		outcomes[i] = modelDiscOutcome{
			target:       mo.target,
			rawText:      mo.rawText,
			merged:       m,
			addedIDs:     addedIDs,
			claimRecords: claimRecords,
			claimMap:     claimMap,
			refs:         refs,
			warnings:     appendUniqueWarnings(m.Warnings, mo.warnings...),
		}
	}
	finalRes, summary, allWarnings, succeeded := buildDiscoveryReasoningMerge(liveSB, graph, req, hostFamily, noveltyKey, dRes, dOpts, staticIDs, outcomes)
	if summary == nil {
		return dRes, nil, nil, false
	}
	allWarnings = appendUniqueWarnings(allWarnings, cached.extraWarnings...)

	var rebuttals []types.ModelRebuttalNote
	stoppedNoNovelty := false
	if len(succeeded) >= 2 && distinctReasoningFamilies(resolveContributorModel(succeeded[0].target, succeeded[0].usedModel), resolveContributorModel(succeeded[1].target, succeeded[1].usedModel)) && len(succeeded[0].claimRecords) > 0 && !slices.Equal(succeeded[0].addedIDs, succeeded[1].addedIDs) {
		if strings.TrimSpace(cached.rebuttalRaw) != "" {
			rebuttals, _ = parseAndValidateRebuttals(cached.rebuttalRaw, cached.rebuttalAlias, liveSB, graph, succeeded[0].claimMap)
			allWarnings = appendUniqueWarnings(allWarnings, cached.rebuttalWarns...)
		}
		if len(rebuttals) == 0 {
			stoppedNoNovelty = true
		}
	} else if len(succeeded) >= 2 {
		stoppedNoNovelty = true
	}

	summary.ReusedCachedSynthesis = true
	summary.Rebuttals = rebuttals
	summary.RebuttalStoppedNoNovel = stoppedNoNovelty
	summary.SynthesisGuidance = formatDiscoverySynthesisGuidance(summary.StaticConfirmedCount, summary.ModelInferredCount, len(succeeded), len(rebuttals))
	return finalRes, summary, allWarnings, true
}

func buildUnderstandingPeerClaimRecords(u types.ProjectUnderstanding, baseIDs map[string]bool) ([]peerClaimRecord, map[string]peerClaimRecord, []string, []string) {
	var (
		addedIDs []string
		refs     []string
		records  []peerClaimRecord
	)
	claimMap := make(map[string]peerClaimRecord)
	refSet := make(map[string]bool)
	addClaims := func(kind string, claims []types.UnderstandingClaim) {
		for _, c := range claims {
			id := strings.TrimSpace(c.ID)
			if id == "" || baseIDs[id] {
				continue
			}
			addedIDs = append(addedIDs, id)
			normRefs := make([]string, 0, len(c.EvidenceRefs))
			modSet := make(map[string]bool)
			var mods []string
			for _, rf := range c.EvidenceRefs {
				if !refSet[rf] {
					refSet[rf] = true
					refs = append(refs, rf)
				}
				norm := reasoningNormalizeRelPath(rf)
				if norm == "" {
					continue
				}
				normRefs = append(normRefs, norm)
				mod := reasoningModuleDir(norm)
				if !modSet[mod] {
					modSet[mod] = true
					mods = append(mods, mod)
				}
			}
			sort.Strings(normRefs)
			sort.Strings(mods)
			rec := peerClaimRecord{
				ID:           id,
				Perspective:  kind,
				Title:        c.Statement,
				DisplayRefs:  types.CloneStringSlice(c.EvidenceRefs),
				EvidenceRefs: normRefs,
				Modules:      mods,
			}
			if _, exists := claimMap[id]; !exists {
				claimMap[id] = rec
				records = append(records, rec)
			}
		}
	}
	addClaims("inferred_requirement", u.InferredRequirements)
	addClaims("known_gap", u.KnownGaps)
	addClaims("unverified_assumption", u.UnverifiedAssumptions)
	sort.Strings(addedIDs)
	sort.Strings(refs)
	return records, claimMap, addedIDs, refs
}

func buildImpactPeerClaimRecords(imp types.SystemImpactReport, baseIDs map[string]bool) ([]peerClaimRecord, map[string]peerClaimRecord, []string, []string) {
	var (
		addedIDs []string
		refs     []string
		records  []peerClaimRecord
	)
	claimMap := make(map[string]peerClaimRecord)
	refSet := make(map[string]bool)
	addRec := func(id, kind, title string, rawRefs []string) {
		id = strings.TrimSpace(id)
		if id == "" || baseIDs[id] {
			return
		}
		addedIDs = append(addedIDs, id)
		normRefs := make([]string, 0, len(rawRefs))
		modSet := make(map[string]bool)
		var mods []string
		for _, rf := range rawRefs {
			if !refSet[rf] {
				refSet[rf] = true
				refs = append(refs, rf)
			}
			norm := reasoningNormalizeRelPath(rf)
			if norm == "" {
				continue
			}
			normRefs = append(normRefs, norm)
			mod := reasoningModuleDir(norm)
			if !modSet[mod] {
				modSet[mod] = true
				mods = append(mods, mod)
			}
		}
		sort.Strings(normRefs)
		sort.Strings(mods)
		rec := peerClaimRecord{
			ID:           id,
			Perspective:  kind,
			Title:        title,
			DisplayRefs:  types.CloneStringSlice(rawRefs),
			EvidenceRefs: normRefs,
			Modules:      mods,
		}
		if _, exists := claimMap[id]; !exists {
			claimMap[id] = rec
			records = append(records, rec)
		}
	}
	for _, c := range imp.RequirementConflicts {
		addRec(c.ID, "requirement_conflict", c.Summary, c.EvidenceRefs)
	}
	for _, s := range imp.SimplificationOpportunities {
		addRec(s.ID, "simplification_opportunity", s.Summary, s.AffectedPaths)
	}
	sort.Strings(addedIDs)
	sort.Strings(refs)
	return records, claimMap, addedIDs, refs
}

func collectUnderstandingBaseIDs(u types.ProjectUnderstanding) map[string]bool {
	ids := make(map[string]bool)
	for _, c := range u.ConfirmedFacts {
		ids[c.ID] = true
	}
	for _, c := range u.DocumentedRequirements {
		ids[c.ID] = true
	}
	for _, c := range u.InferredRequirements {
		ids[c.ID] = true
	}
	for _, c := range u.UnverifiedAssumptions {
		ids[c.ID] = true
	}
	for _, c := range u.KnownGaps {
		ids[c.ID] = true
	}
	return ids
}

func collectImpactBaseIDs(imp types.SystemImpactReport) map[string]bool {
	ids := make(map[string]bool)
	for _, c := range imp.RequirementConflicts {
		ids[c.ID] = true
	}
	for _, s := range imp.SimplificationOpportunities {
		ids[s.ID] = true
	}
	return ids
}

func distinctReasoningFamilies(a, b types.ModelConfig) bool {
	fa := normalizeReasoningFamily(a.Family)
	fb := normalizeReasoningFamily(b.Family)
	return fa != "" && fb != "" && fa != fb
}

func buildExecutedModelLayers(
	policy intel.ProjectReasoningPolicy,
	targets []types.ModelConfig,
	succeededAliases []string,
	failedReasons []string,
	primaryDurMs int64,
	rebuttalStatus string,
	rebuttalReason string,
	rebuttalAlias string,
	rebuttalDurMs int64,
	cached bool,
) []types.ReasoningLayerRecord {
	var layers []types.ReasoningLayerRecord
	status := "executed"
	if cached {
		status = "cached"
	}
	if len(succeededAliases) > 0 {
		layers = append(layers, types.ReasoningLayerRecord{
			Layer:      "primary_model",
			Status:     status,
			ModelsUsed: []string{succeededAliases[0]},
			DurationMs: primaryDurMs,
		})
	}
	if len(succeededAliases) >= 2 {
		layers = append(layers, types.ReasoningLayerRecord{
			Layer:      "secondary_model",
			Status:     status,
			ModelsUsed: []string{succeededAliases[1]},
			DurationMs: primaryDurMs,
		})
	} else if policy.MaxModelCalls == 1 && (policy.EffectiveDepth == types.WorkflowDepthDeep || len(targets) < 2) {
		layers = append(layers, types.ReasoningLayerRecord{
			Layer:  "secondary_model",
			Status: "skipped",
			Reason: "max_model_calls_cap",
		})
	} else if len(targets) >= 2 && len(failedReasons) > 0 {
		layers = append(layers, types.ReasoningLayerRecord{
			Layer:  "secondary_model",
			Status: "degraded",
			Reason: failedReasons[0],
		})
	}
	if rebuttalStatus != "" {
		rec := types.ReasoningLayerRecord{
			Layer:      "evidence_rebuttal",
			Status:     rebuttalStatus,
			Reason:     rebuttalReason,
			DurationMs: rebuttalDurMs,
		}
		if rebuttalAlias != "" {
			rec.ModelsUsed = []string{rebuttalAlias}
		}
		layers = append(layers, rec)
	}
	return layers
}

type rebuttalRunInput struct {
	policy        intel.ProjectReasoningPolicy
	livePol       *config.ResolvedWorkspacePolicy
	liveSB        *sandbox.Sandbox
	liveDigest    string
	graph         *types.ProjectKnowledgeGraph
	req           transport.ProjectRequest
	costLedger    *engine.CostLedger
	limiter       *requestCallLimiter
	onProgress    engine.ProgressCallback
	succeededLen  int
	peerModel     types.ModelConfig
	rebTarget     types.ModelConfig
	peerClaims    []peerClaimRecord
	peerClaimMap  map[string]peerClaimRecord
	peerAddedIDs  []string
	otherAddedIDs []string
}

type rebuttalRunResult struct {
	rebuttals            []types.ModelRebuttalNote
	rebuttalRaw          string
	rebuttalAlias        string
	rebuttalWarns        []string
	allWarnings          []string
	stoppedNoNovelty     bool
	rebStatus            string
	rebReason            string
	rebDurMs             int64
	hadTransientFailover bool
}

func (ic *intelCoordinator) runBoundedEvidenceRebuttal(
	ctx context.Context,
	in rebuttalRunInput,
) rebuttalRunResult {
	var res rebuttalRunResult
	if !in.policy.AllowRebuttal {
		if in.policy.MaxModelCalls > 0 && in.policy.MaxModelCalls <= 2 && (in.policy.EffectiveDepth == types.WorkflowDepthDeep || in.succeededLen >= 2) {
			res.rebStatus = "skipped"
			res.rebReason = "max_model_calls_cap"
		}
		return res
	}
	if in.succeededLen < 2 {
		return res
	}
	if !distinctReasoningFamilies(in.peerModel, in.rebTarget) || len(in.peerClaims) == 0 || slices.Equal(in.peerAddedIDs, in.otherAddedIDs) {
		res.stoppedNoNovelty = true
		res.rebStatus = "skipped"
		res.rebReason = "no_novel_claims"
		return res
	}
	if in.limiter.Remaining() < 1 {
		res.rebStatus = "skipped"
		res.rebReason = "max_model_calls_reached"
		warn := "bounded evidence rebuttal skipped: request max_model_calls ceiling reached"
		res.allWarnings = appendUniqueWarnings(res.allWarnings, warn)
		res.rebuttalWarns = appendUniqueWarnings(res.rebuttalWarns, warn)
		return res
	}
	rebStart := time.Now()
	peerClaimsMap := in.peerClaimMap
	rebTarget := in.rebTarget
	rebSys, rebUsr := buildEvidenceRebuttalPrompt(in.req.Action, in.graph, in.peerModel.Alias, in.peerClaims)
	var parsedReb []types.ModelRebuttalNote
	rebOut, rebErr := ic.runSingleToolFreeTarget(ctx, in.livePol, in.liveSB, in.liveDigest, in.req, rebTarget, nil, "project-rebut-"+rebTarget.Alias, rebSys, rebUsr, in.costLedger, in.limiter, 1, in.onProgress, func(tin engine.TurnValidationInput, sendSB *sandbox.Sandbox) engine.TurnValidationResult {
		notes, perr := parseAndValidateRebuttals(tin.RawAssistantText, rebTarget.Alias, sendSB, in.graph, peerClaimsMap)
		if perr != nil {
			if tin.Turn < tin.MaxTurns {
				return engine.TurnValidationResult{Accepted: false, RetryPrompt: "Emit ONLY valid JSON matching {\"rebuttals\":[...]}."}
			}
			return engine.TurnValidationResult{FatalErr: perr}
		}
		parsedReb = notes
		return engine.TurnValidationResult{Accepted: true}
	})
	res.rebDurMs = time.Since(rebStart).Milliseconds()
	if rebErr != nil {
		if errors.Is(rebErr, engine.ErrModelCallCapReached) {
			res.rebStatus = "skipped"
			res.rebReason = "max_model_calls_reached"
		} else {
			res.rebStatus = "degraded"
			res.rebReason = rebErr.Error()
		}
		warn := fmt.Sprintf("bounded evidence rebuttal skipped: %v", rebErr)
		res.allWarnings = appendUniqueWarnings(res.allWarnings, warn)
		res.rebuttalWarns = appendUniqueWarnings(res.rebuttalWarns, warn)
		return res
	}
	res.hadTransientFailover = hasTransientCandidateFailure(ic.cfg, in.livePol, rebTarget, []types.ModelConfig{rebTarget}, rebOut)
	rebUsed := effectiveOutcomeModel(rebTarget, rebOut)
	res.rebStatus = "executed"
	if len(parsedReb) == 0 {
		parsedReb, _ = parseAndValidateRebuttals(rebOut.RawAssistantText, rebUsed.Alias, in.liveSB, in.graph, peerClaimsMap)
	}
	res.rebuttals = parsedReb
	res.rebuttalAlias = rebUsed.Alias
	res.rebuttalRaw = rebOut.RawAssistantText
	res.rebuttalWarns = types.CloneStringSlice(rebOut.Warnings)
	res.allWarnings = appendUniqueWarnings(res.allWarnings, rebOut.Warnings...)
	if len(res.rebuttals) == 0 {
		res.stoppedNoNovelty = true
		res.rebReason = "no_novel_rebuttals"
	}
	return res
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

	// Enforce live context, egress policy, and budget bounds BEFORE consulting novelty cache.
	preflightSnap, cacheEligible, preflightErr := ic.verifyReasoningPreflight(ctx, livePol, req, targets, fallbacks)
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

	costLedger := newWorkspaceCostLedger(ic.knowledge, livePol.WorkspaceHash, livePol.CanonicalWorkspace, req.CostBudgetUSD)
	sysPrompt, userPrompt := intel.BuildDiscoveryModelPrompt(graph, dRes, dOpts)
	userPrompt = appendTaskReasoningContext(userPrompt, req)

	primaryStart := time.Now()
	outcomes := make([]modelDiscOutcome, len(targets))
	var wg sync.WaitGroup
	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, target types.ModelConfig) {
			defer wg.Done()
			var fbs []types.ModelConfig
			if len(targets) == 1 {
				fbs = fallbacks
			}
			candidatesForWorker := append([]types.ModelConfig{target}, fbs...)
			var valMu sync.Mutex
			accepted := map[modelTurnKey]intel.DiscoverResult{}
			out, rerr := ic.runSingleToolFreeTarget(ctx, livePol, liveSB, liveDigest, req, target, fbs, "project-discover-"+target.Alias, sysPrompt, userPrompt, costLedger, limiter, policy.MaxTurnsPerCall, onProgress, func(in engine.TurnValidationInput, sendSB *sandbox.Sandbox) engine.TurnValidationResult {
				m, perr := intel.MergeModelDiscovery(dRes, in.RawAssistantText, sendSB, graph, dOpts)
				if perr != nil {
					if in.Turn < in.MaxTurns {
						return engine.TurnValidationResult{
							Accepted:    false,
							RetryPrompt: fmt.Sprintf("Your response could not be parsed as valid discovery JSON (%v). Emit ONLY a single valid JSON object matching the schema now.", perr),
						}
					}
					return engine.TurnValidationResult{FatalErr: fmt.Errorf("parse model discovery output: %w", perr)}
				}
				valMu.Lock()
				accepted[modelTurnKey{candidate: in.CandidateIndex, turn: in.Turn}] = m
				valMu.Unlock()
				return engine.TurnValidationResult{Accepted: true}
			})
			if rerr != nil {
				outcomes[idx] = modelDiscOutcome{target: target, err: rerr}
				return
			}
			valMu.Lock()
			m, ok := accepted[modelTurnKey{candidate: out.WinningCandidateIndex, turn: out.FinalTurn}]
			valMu.Unlock()
			if !ok {
				var perr error
				m, perr = intel.MergeModelDiscovery(dRes, out.RawAssistantText, liveSB, graph, dOpts)
				if perr != nil {
					outcomes[idx] = modelDiscOutcome{target: target, err: fmt.Errorf("merge final model discovery output: %w", perr)}
					return
				}
			}
			allItems := append(append([]types.DiscoveryOpportunity{}, m.Opportunities...), m.EvolutionRisks...)
			claimRecords, claimMap, addedIDs, refs := buildPeerClaimRecords(allItems, staticIDs)
			outcomes[idx] = modelDiscOutcome{
				target:               target,
				usedModel:            effectiveOutcomeModel(target, out),
				hadTransientFailover: hasTransientCandidateFailure(ic.cfg, livePol, target, candidatesForWorker, out),
				rawText:              out.RawAssistantText,
				merged:               m,
				addedIDs:             addedIDs,
				claimRecords:         claimRecords,
				claimMap:             claimMap,
				refs:                 refs,
				outWarnings:          types.CloneStringSlice(out.Warnings),
				warnings:             appendUniqueWarnings(m.Warnings, out.Warnings...),
			}
		}(i, tgt)
	}
	wg.Wait()
	primaryDurMs := time.Since(primaryStart).Milliseconds()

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
			if errors.Is(oc.err, engine.ErrModelCallCapReached) {
				failedReasons = append(failedReasons, "max_model_calls_reached")
			} else {
				failedReasons = append(failedReasons, oc.err.Error())
			}
		}
	}

	finalRes, summary, allWarnings, succeeded := buildDiscoveryReasoningMerge(liveSB, graph, req, hostFamily, noveltyKey, dRes, dOpts, staticIDs, outcomes)
	if summary == nil {
		return dRes, nil, costLedger.Snapshot(), allWarnings, firstErr
	}

	// Pass 2: Bounded 1-round evidence-based rebuttal when 2 distinct-family models succeeded,
	// produced novel non-identical items, policy allows rebuttal, and call cap permits.
	rebIn := rebuttalRunInput{
		policy:       policy,
		livePol:      livePol,
		liveSB:       liveSB,
		liveDigest:   liveDigest,
		graph:        graph,
		req:          req,
		costLedger:   costLedger,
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
	return finalRes, summary, costLedger.Snapshot(), allWarnings, nil
}

type modelUnderstandOutcome struct {
	target               types.ModelConfig
	usedModel            types.ModelConfig
	hadTransientFailover bool
	rawText              string
	merged               types.ProjectUnderstanding
	addedIDs             []string
	claimRecords         []peerClaimRecord
	claimMap             map[string]peerClaimRecord
	refs                 []string
	outWarnings          []string
	warnings             []string
	err                  error
}

func buildUnderstandingSummary(
	hostFamily string,
	req transport.ProjectRequest,
	noveltyKey string,
	merged types.ProjectUnderstanding,
	analyses []types.ModelIndependentAnalysis,
	reusedCache bool,
) *types.ModelReasoningSummary {
	mode := reasoningModeForAnalyses(analyses)
	depthLabel := string(req.ReasoningDepth)
	if depthLabel == "" {
		depthLabel = string(types.WorkflowDepthStandard)
	}
	modelInferred := len(merged.InferredRequirements) + len(merged.UnverifiedAssumptions) + len(merged.KnownGaps)
	return &types.ModelReasoningSummary{
		Mode:                  mode,
		TaskType:              req.TaskType,
		HostFamily:            hostFamily,
		ReasoningDepth:        depthLabel,
		NoveltyKey:            noveltyKey,
		ReusedCachedSynthesis: reusedCache,
		StaticConfirmedCount:  len(merged.ConfirmedFacts),
		ModelInferredCount:    modelInferred,
		IndependentAnalyses:   analyses,
		SynthesisGuidance: fmt.Sprintf(
			"Keep %d static confirmed fact(s) authoritative while evaluating %d inferred requirement/gap/assumption claim(s) from %d model(s).",
			len(merged.ConfirmedFacts), modelInferred, len(analyses),
		),
	}
}

func replayCachedUnderstanding(
	liveSB *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	req transport.ProjectRequest,
	hostFamily string,
	noveltyKey string,
	understanding types.ProjectUnderstanding,
	cached cachedReasoningEntry,
) (types.ProjectUnderstanding, *types.ModelReasoningSummary, []string, bool) {
	if len(cached.modelOutputs) == 0 {
		return understanding, nil, nil, false
	}
	baseIDs := collectUnderstandingBaseIDs(understanding)
	merged := types.CloneProjectUnderstanding(understanding)
	var analyses []types.ModelIndependentAnalysis
	var allWarnings []string
	var firstClaimMap map[string]peerClaimRecord
	for i, mo := range cached.modelOutputs {
		nextMerged, perr := intel.MergeModelUnderstanding(merged, mo.rawText, liveSB, graph)
		if perr != nil {
			return understanding, nil, nil, false
		}
		_, claimMap, addedIDs, refs := buildUnderstandingPeerClaimRecords(nextMerged, baseIDs)
		if i == 0 {
			firstClaimMap = claimMap
		}
		addedCount := (len(nextMerged.InferredRequirements) - len(merged.InferredRequirements)) +
			(len(nextMerged.KnownGaps) - len(merged.KnownGaps)) +
			(len(nextMerged.UnverifiedAssumptions) - len(merged.UnverifiedAssumptions))
		merged = nextMerged
		allWarnings = appendUniqueWarnings(allWarnings, merged.Warnings...)
		allWarnings = appendUniqueWarnings(allWarnings, mo.warnings...)
		analyses = append(analyses, types.ModelIndependentAnalysis{
			ModelAlias:       mo.target.Alias,
			ModelFamily:      mo.target.Family,
			AddedItemCount:   addedCount,
			AddedItemIDs:     addedIDs,
			EvidenceRefsUsed: refs,
		})
	}
	allWarnings = appendUniqueWarnings(allWarnings, cached.extraWarnings...)
	summary := buildUnderstandingSummary(hostFamily, req, noveltyKey, merged, analyses, true)
	if cached.rebuttalRaw != "" && len(firstClaimMap) > 0 {
		rebuttals, _ := parseAndValidateRebuttals(cached.rebuttalRaw, cached.rebuttalAlias, liveSB, graph, firstClaimMap)
		summary.Rebuttals = rebuttals
		allWarnings = appendUniqueWarnings(allWarnings, cached.rebuttalWarns...)
		if len(rebuttals) == 0 {
			summary.RebuttalStoppedNoNovel = true
		}
	} else if len(analyses) >= 2 {
		summary.RebuttalStoppedNoNovel = true
	}
	return merged, summary, allWarnings, true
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
	roleChains := buildRoleCandidateChains(ic.cfg, livePol, targets, fallbacks)
	allowedAliases := allowedReasoningCandidateAliases(ic.cfg, livePol, targets, fallbacks)
	staticDigest := computeUnderstandingStaticDigest(understanding)
	noveltyKey := computeReasoningNoveltyKey(livePol, graph, req, hostFamily, roleChains, staticDigest)
	workspaceDrifted := understanding.InventoryDrifted || !understanding.ClosureVerified || len(understanding.StalePaths) > 0 || detectLiveWorkspaceDrift(liveSB, graph, req.MaxFiles)

	preflightSnap, cacheEligible, preflightErr := ic.verifyReasoningPreflight(ctx, livePol, req, targets, fallbacks)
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

	costLedger := newWorkspaceCostLedger(ic.knowledge, livePol.WorkspaceHash, livePol.CanonicalWorkspace, req.CostBudgetUSD)
	sysPrompt, userPrompt := intel.BuildUnderstandingModelPrompt(understanding, graph)
	userPrompt = appendTaskReasoningContext(userPrompt, req)
	baseIDs := collectUnderstandingBaseIDs(understanding)

	primaryStart := time.Now()
	outcomes := make([]modelUnderstandOutcome, len(targets))
	var wg sync.WaitGroup
	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, target types.ModelConfig) {
			defer wg.Done()
			var fbs []types.ModelConfig
			if len(targets) == 1 {
				fbs = fallbacks
			}
			candidatesForWorker := append([]types.ModelConfig{target}, fbs...)
			baseCopy := types.CloneProjectUnderstanding(understanding)
			var valMu sync.Mutex
			accepted := map[modelTurnKey]types.ProjectUnderstanding{}
			out, rerr := ic.runSingleToolFreeTarget(ctx, livePol, liveSB, liveDigest, req, target, fbs, "project-understand-"+target.Alias, sysPrompt, userPrompt, costLedger, limiter, policy.MaxTurnsPerCall, onProgress, func(in engine.TurnValidationInput, sendSB *sandbox.Sandbox) engine.TurnValidationResult {
				m, perr := intel.MergeModelUnderstanding(baseCopy, in.RawAssistantText, sendSB, graph)
				if perr != nil {
					if in.Turn < in.MaxTurns {
						return engine.TurnValidationResult{
							Accepted:    false,
							RetryPrompt: fmt.Sprintf("Your response could not be parsed as valid ProjectUnderstanding enrichment JSON (%v). Emit ONLY a single valid JSON object matching the schema now.", perr),
						}
					}
					return engine.TurnValidationResult{FatalErr: fmt.Errorf("parse model understanding output: %w", perr)}
				}
				valMu.Lock()
				accepted[modelTurnKey{candidate: in.CandidateIndex, turn: in.Turn}] = m
				valMu.Unlock()
				return engine.TurnValidationResult{Accepted: true}
			})
			if rerr != nil {
				outcomes[idx] = modelUnderstandOutcome{target: target, err: rerr}
				return
			}
			valMu.Lock()
			m, ok := accepted[modelTurnKey{candidate: out.WinningCandidateIndex, turn: out.FinalTurn}]
			valMu.Unlock()
			if !ok {
				var perr error
				m, perr = intel.MergeModelUnderstanding(baseCopy, out.RawAssistantText, liveSB, graph)
				if perr != nil {
					outcomes[idx] = modelUnderstandOutcome{target: target, err: fmt.Errorf("merge final model understanding output: %w", perr)}
					return
				}
			}
			claimRecords, claimMap, addedIDs, refs := buildUnderstandingPeerClaimRecords(m, baseIDs)
			outcomes[idx] = modelUnderstandOutcome{
				target:               target,
				usedModel:            effectiveOutcomeModel(target, out),
				hadTransientFailover: hasTransientCandidateFailure(ic.cfg, livePol, target, candidatesForWorker, out),
				rawText:              out.RawAssistantText,
				merged:               m,
				addedIDs:             addedIDs,
				claimRecords:         claimRecords,
				claimMap:             claimMap,
				refs:                 refs,
				outWarnings:          types.CloneStringSlice(out.Warnings),
				warnings:             appendUniqueWarnings(m.Warnings, out.Warnings...),
			}
		}(i, tgt)
	}
	wg.Wait()
	primaryDurMs := time.Since(primaryStart).Milliseconds()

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
			if errors.Is(oc.err, engine.ErrModelCallCapReached) {
				failedReasons = append(failedReasons, "max_model_calls_reached")
			} else {
				failedReasons = append(failedReasons, oc.err.Error())
			}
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
		return understanding, nil, costLedger.Snapshot(), allWarnings, firstErr
	}

	rebIn := rebuttalRunInput{
		policy:       policy,
		livePol:      livePol,
		liveSB:       liveSB,
		liveDigest:   liveDigest,
		graph:        graph,
		req:          req,
		costLedger:   costLedger,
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
	return merged, summary, costLedger.Snapshot(), allWarnings, nil
}

type modelImpactOutcome struct {
	target               types.ModelConfig
	usedModel            types.ModelConfig
	hadTransientFailover bool
	rawText              string
	merged               types.SystemImpactReport
	addedIDs             []string
	claimRecords         []peerClaimRecord
	claimMap             map[string]peerClaimRecord
	refs                 []string
	outWarnings          []string
	warnings             []string
	err                  error
}

func buildImpactSummary(
	hostFamily string,
	req transport.ProjectRequest,
	noveltyKey string,
	merged types.SystemImpactReport,
	analyses []types.ModelIndependentAnalysis,
	reusedCache bool,
) *types.ModelReasoningSummary {
	mode := reasoningModeForAnalyses(analyses)
	depthLabel := string(req.ReasoningDepth)
	if depthLabel == "" {
		depthLabel = string(types.WorkflowDepthStandard)
	}
	modelInferred := len(merged.RequirementConflicts) + len(merged.SimplificationOpportunities)
	return &types.ModelReasoningSummary{
		Mode:                  mode,
		TaskType:              req.TaskType,
		HostFamily:            hostFamily,
		ReasoningDepth:        depthLabel,
		NoveltyKey:            noveltyKey,
		ReusedCachedSynthesis: reusedCache,
		StaticConfirmedCount:  len(merged.TargetPaths),
		ModelInferredCount:    modelInferred,
		IndependentAnalyses:   analyses,
		SynthesisGuidance: fmt.Sprintf(
			"Combine static 9-dimension blast-radius facts (%d target path(s)) with %d conflict/simplification insight(s) from %d model(s).",
			len(merged.TargetPaths), modelInferred, len(analyses),
		),
	}
}

func replayCachedImpact(
	liveSB *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	req transport.ProjectRequest,
	hostFamily string,
	noveltyKey string,
	imp types.SystemImpactReport,
	cached cachedReasoningEntry,
) (types.SystemImpactReport, *types.ModelReasoningSummary, []string, bool) {
	if len(cached.modelOutputs) == 0 {
		return imp, nil, nil, false
	}
	baseIDs := collectImpactBaseIDs(imp)
	merged := types.CloneSystemImpactReport(imp)
	var analyses []types.ModelIndependentAnalysis
	var allWarnings []string
	var firstClaimMap map[string]peerClaimRecord
	for i, mo := range cached.modelOutputs {
		nextMerged, perr := intel.MergeModelImpact(merged, mo.rawText, liveSB, graph)
		if perr != nil {
			return imp, nil, nil, false
		}
		_, claimMap, addedIDs, refs := buildImpactPeerClaimRecords(nextMerged, baseIDs)
		if i == 0 {
			firstClaimMap = claimMap
		}
		addedCount := (len(nextMerged.RequirementConflicts) - len(merged.RequirementConflicts)) +
			(len(nextMerged.SimplificationOpportunities) - len(merged.SimplificationOpportunities))
		merged = nextMerged
		allWarnings = appendUniqueWarnings(allWarnings, merged.Warnings...)
		allWarnings = appendUniqueWarnings(allWarnings, mo.warnings...)
		analyses = append(analyses, types.ModelIndependentAnalysis{
			ModelAlias:       mo.target.Alias,
			ModelFamily:      mo.target.Family,
			AddedItemCount:   addedCount,
			AddedItemIDs:     addedIDs,
			EvidenceRefsUsed: refs,
		})
	}
	allWarnings = appendUniqueWarnings(allWarnings, cached.extraWarnings...)
	summary := buildImpactSummary(hostFamily, req, noveltyKey, merged, analyses, true)
	if cached.rebuttalRaw != "" && len(firstClaimMap) > 0 {
		rebuttals, _ := parseAndValidateRebuttals(cached.rebuttalRaw, cached.rebuttalAlias, liveSB, graph, firstClaimMap)
		summary.Rebuttals = rebuttals
		allWarnings = appendUniqueWarnings(allWarnings, cached.rebuttalWarns...)
		if len(rebuttals) == 0 {
			summary.RebuttalStoppedNoNovel = true
		}
	} else if len(analyses) >= 2 {
		summary.RebuttalStoppedNoNovel = true
	}
	return merged, summary, allWarnings, true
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
	roleChains := buildRoleCandidateChains(ic.cfg, livePol, targets, fallbacks)
	allowedAliases := allowedReasoningCandidateAliases(ic.cfg, livePol, targets, fallbacks)
	staticDigest := computeImpactStaticDigest(imp)
	noveltyKey := computeReasoningNoveltyKey(livePol, graph, req, hostFamily, roleChains, staticDigest)
	workspaceDrifted := imp.InventoryDrifted || !imp.ClosureVerified || len(imp.StalePaths) > 0 || detectLiveWorkspaceDrift(liveSB, graph, req.MaxFiles)

	preflightSnap, cacheEligible, preflightErr := ic.verifyReasoningPreflight(ctx, livePol, req, targets, fallbacks)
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

	costLedger := newWorkspaceCostLedger(ic.knowledge, livePol.WorkspaceHash, livePol.CanonicalWorkspace, req.CostBudgetUSD)
	sysPrompt, userPrompt := intel.BuildImpactModelPrompt(imp, graph)
	userPrompt = appendTaskReasoningContext(userPrompt, req)
	baseIDs := collectImpactBaseIDs(imp)

	primaryStart := time.Now()
	outcomes := make([]modelImpactOutcome, len(targets))
	var wg sync.WaitGroup
	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, target types.ModelConfig) {
			defer wg.Done()
			var fbs []types.ModelConfig
			if len(targets) == 1 {
				fbs = fallbacks
			}
			candidatesForWorker := append([]types.ModelConfig{target}, fbs...)
			baseCopy := types.CloneSystemImpactReport(imp)
			var valMu sync.Mutex
			accepted := map[modelTurnKey]types.SystemImpactReport{}
			out, rerr := ic.runSingleToolFreeTarget(ctx, livePol, liveSB, liveDigest, req, target, fbs, "project-impact-"+target.Alias, sysPrompt, userPrompt, costLedger, limiter, policy.MaxTurnsPerCall, onProgress, func(in engine.TurnValidationInput, sendSB *sandbox.Sandbox) engine.TurnValidationResult {
				m, perr := intel.MergeModelImpact(baseCopy, in.RawAssistantText, sendSB, graph)
				if perr != nil {
					if in.Turn < in.MaxTurns {
						return engine.TurnValidationResult{
							Accepted:    false,
							RetryPrompt: fmt.Sprintf("Your response could not be parsed as valid impact JSON (%v). Emit ONLY a single valid JSON object matching the schema now.", perr),
						}
					}
					return engine.TurnValidationResult{FatalErr: fmt.Errorf("parse model impact output: %w", perr)}
				}
				valMu.Lock()
				accepted[modelTurnKey{candidate: in.CandidateIndex, turn: in.Turn}] = m
				valMu.Unlock()
				return engine.TurnValidationResult{Accepted: true}
			})
			if rerr != nil {
				outcomes[idx] = modelImpactOutcome{target: target, err: rerr}
				return
			}
			valMu.Lock()
			m, ok := accepted[modelTurnKey{candidate: out.WinningCandidateIndex, turn: out.FinalTurn}]
			valMu.Unlock()
			if !ok {
				var perr error
				m, perr = intel.MergeModelImpact(baseCopy, out.RawAssistantText, liveSB, graph)
				if perr != nil {
					outcomes[idx] = modelImpactOutcome{target: target, err: fmt.Errorf("merge final model impact output: %w", perr)}
					return
				}
			}
			claimRecords, claimMap, addedIDs, refs := buildImpactPeerClaimRecords(m, baseIDs)
			outcomes[idx] = modelImpactOutcome{
				target:               target,
				usedModel:            effectiveOutcomeModel(target, out),
				hadTransientFailover: hasTransientCandidateFailure(ic.cfg, livePol, target, candidatesForWorker, out),
				rawText:              out.RawAssistantText,
				merged:               m,
				addedIDs:             addedIDs,
				claimRecords:         claimRecords,
				claimMap:             claimMap,
				refs:                 refs,
				outWarnings:          types.CloneStringSlice(out.Warnings),
				warnings:             appendUniqueWarnings(m.Warnings, out.Warnings...),
			}
		}(i, tgt)
	}
	wg.Wait()
	primaryDurMs := time.Since(primaryStart).Milliseconds()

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
			if errors.Is(oc.err, engine.ErrModelCallCapReached) {
				failedReasons = append(failedReasons, "max_model_calls_reached")
			} else {
				failedReasons = append(failedReasons, oc.err.Error())
			}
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
		return imp, nil, costLedger.Snapshot(), allWarnings, firstErr
	}

	rebIn := rebuttalRunInput{
		policy:       policy,
		livePol:      livePol,
		liveSB:       liveSB,
		liveDigest:   liveDigest,
		graph:        graph,
		req:          req,
		costLedger:   costLedger,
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
	return merged, summary, costLedger.Snapshot(), allWarnings, nil
}
