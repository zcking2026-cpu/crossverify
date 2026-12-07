package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"crossverify/internal/collab"
	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/intel"
	"crossverify/internal/pathutil"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/roles"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

var (
	errDiscussNoOp             = errors.New("orchestrator: discuss transaction no-op")
	errDiscussIdempotentReplay = errors.New("orchestrator: discuss idempotent replay")
	errDiscussNeedRound5Verify = errors.New("orchestrator: discuss reached max rounds needing verification")
)

type activeCollabExec struct {
	attemptID string
	cancel    context.CancelFunc
	done      chan struct{}
}

type discussInFlight struct {
	fp   string
	done chan struct{}
}

type discussionCoordinator struct {
	cfg               *config.Config
	store             *session.Store
	collab            *session.CollabStore
	intel             *intelCoordinator
	engines           *engine.Registry
	prompts           *prompts.Builder
	locks             *session.KeyedMutex
	cancelWaitTimeout func() time.Duration

	mu            sync.Mutex
	activeCancels map[string]activeCollabExec
	inFlight      map[string]*discussInFlight
}

func (dc *discussionCoordinator) setIntelCoordinator(ic *intelCoordinator) {
	if dc != nil {
		dc.intel = ic
	}
}

func newDiscussionCoordinator(
	cfg *config.Config,
	store *session.Store,
	collabStore *session.CollabStore,
	engines *engine.Registry,
	promptBuilder *prompts.Builder,
	locks *session.KeyedMutex,
	cancelWaitTimeout func() time.Duration,
) *discussionCoordinator {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	if promptBuilder == nil {
		promptBuilder = prompts.NewBuilder(cfg.PromptsDir)
	}
	if collabStore == nil && store != nil {
		collabStore = session.NewCollabStore(filepath.Dir(store.SessionPath("probe")))
	}
	if locks == nil {
		locks = session.NewKeyedMutex()
	}
	return &discussionCoordinator{
		cfg:               cfg,
		store:             store,
		collab:            collabStore,
		engines:           engines,
		prompts:           promptBuilder,
		locks:             locks,
		cancelWaitTimeout: cancelWaitTimeout,
		activeCancels:     map[string]activeCollabExec{},
		inFlight:          map[string]*discussInFlight{},
	}
}

func (dc *discussionCoordinator) registerActiveExec(auditID, attemptID string, cancel context.CancelFunc) chan struct{} {
	done := make(chan struct{})
	dc.mu.Lock()
	if dc.activeCancels == nil {
		dc.activeCancels = map[string]activeCollabExec{}
	}
	dc.activeCancels[auditID] = activeCollabExec{
		attemptID: attemptID,
		cancel:    cancel,
		done:      done,
	}
	dc.mu.Unlock()
	return done
}

func (dc *discussionCoordinator) unregisterActiveExec(auditID, attemptID string, done chan struct{}) {
	dc.mu.Lock()
	if cur, ok := dc.activeCancels[auditID]; ok && cur.attemptID == attemptID && cur.done == done {
		delete(dc.activeCancels, auditID)
	}
	dc.mu.Unlock()
	close(done)
}

// CancelActiveAttempt cancels an in-process collaboration attempt (if running) and waits briefly
// for its worker goroutine to exit cleanly before fallback disk release runs.
func (dc *discussionCoordinator) CancelActiveAttempt(auditID, expectedAttemptID string) {
	if dc == nil {
		return
	}
	dc.mu.Lock()
	exec, ok := dc.activeCancels[auditID]
	if ok && expectedAttemptID != "" && exec.attemptID != expectedAttemptID {
		ok = false
	}
	dc.mu.Unlock()
	if !ok {
		return
	}
	if exec.cancel != nil {
		exec.cancel()
	}
	waitDur := 2 * time.Second
	if dc.cancelWaitTimeout != nil {
		if d := dc.cancelWaitTimeout(); d > 0 {
			waitDur = d
		}
	}
	timer := time.NewTimer(waitDur)
	defer timer.Stop()
	select {
	case <-exec.done:
	case <-timer.C:
	}
}

func (dc *discussionCoordinator) acquireInFlightIdemp(ctx context.Context, auditID, opKey, fp string) (release func(), waited bool, err error) {
	if opKey == "" {
		return func() {}, false, nil
	}
	mapKey := auditID + "\x00" + opKey
	dc.mu.Lock()
	if dc.inFlight == nil {
		dc.inFlight = map[string]*discussInFlight{}
	}
	if existing, ok := dc.inFlight[mapKey]; ok {
		if existing.fp != fp {
			dc.mu.Unlock()
			return nil, false, fmt.Errorf("IDEMPOTENCY_CONFLICT: discuss idempotency_key is already in flight with different parameters")
		}
		doneCh := existing.done
		dc.mu.Unlock()
		select {
		case <-doneCh:
			return func() {}, true, nil
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
	entry := &discussInFlight{fp: fp, done: make(chan struct{})}
	dc.inFlight[mapKey] = entry
	dc.mu.Unlock()
	return func() {
		dc.mu.Lock()
		if cur, ok := dc.inFlight[mapKey]; ok && cur == entry {
			delete(dc.inFlight, mapKey)
		}
		dc.mu.Unlock()
		close(entry.done)
	}, false, nil
}

func parseAndValidateDiscussionStance(raw string) (types.DiscussionStance, error) {
	st := types.DiscussionStance(strings.ToUpper(strings.TrimSpace(raw)))
	switch st {
	case types.StanceClaim,
		types.StanceChallenge,
		types.StanceDefend,
		types.StanceRevise,
		types.StanceWithdraw,
		types.StancePropose,
		types.StanceCounter,
		types.StanceVerify,
		types.StanceSummarize,
		types.StancePark:
		return st, nil
	default:
		return "", fmt.Errorf("invalid discussion stance %q", raw)
	}
}

func validateProposalInput(p *transport.DiscussProposalInput) error {
	if p == nil {
		return nil
	}
	if strings.TrimSpace(p.Title) == "" && strings.TrimSpace(p.Summary) == "" {
		return errors.New("proposal requires non-empty title or summary")
	}
	if err := validateAlternativeEvaluation(p.Evaluation); err != nil {
		return err
	}
	return nil
}

func extractSessionRoundOutputs(sess *persistence.Session) (round int, perModel map[string]*types.RoundResult, synth *types.SynthesizedReport, hasFindings bool, openCount int) {
	if sess == nil {
		return 1, nil, nil, false, 0
	}
	round = sess.TotalRounds
	if round <= 0 {
		round = 1
	}
	perModel = make(map[string]*types.RoundResult, len(sess.ReviewerOrder))
	for _, alias := range sess.ReviewerOrder {
		if st := sess.Reviewers[alias]; st != nil && st.LatestResult != nil {
			perModel[alias] = st.LatestResult
			if len(st.LatestResult.Findings) > 0 {
				hasFindings = true
			}
		}
	}
	if len(perModel) == 0 && sess.LatestReport != nil {
		for alias, mr := range sess.LatestReport.PerModelResults {
			if mr != nil {
				perModel[alias] = mr
				if len(mr.Findings) > 0 {
					hasFindings = true
				}
			}
		}
	}
	if len(perModel) == 0 && sess.LatestSingle != nil {
		alias := "reviewer"
		if len(sess.ReviewerOrder) > 0 && strings.TrimSpace(sess.ReviewerOrder[0]) != "" {
			alias = sess.ReviewerOrder[0]
		}
		perModel[alias] = sess.LatestSingle
		if len(sess.LatestSingle.Findings) > 0 {
			hasFindings = true
		}
	}
	return round, perModel, sess.LatestReport, hasFindings, countOpenFindingsOnSession(sess)
}

func ensureCollabInitializedAndIngested(st *persistence.CollabState, sess *persistence.Session, now time.Time) bool {
	return ensureCollabInitializedWithSession(st, sess, now)
}

func collectSafeWorkspacePathsForThreadScope(sb *sandbox.Sandbox, rawPaths []string) map[string]struct{} {
	if sb == nil || len(rawPaths) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(rawPaths))
	for _, raw := range rawPaths {
		cand := intel.ParseCitationPath(raw)
		if cand == "" {
			continue
		}
		_, relSlash, _, err := pathutil.ResolveWorkspacePath(cand, sb.Root(), true)
		if err != nil {
			continue
		}
		relNorm := strings.TrimPrefix(path.Clean(strings.ReplaceAll(strings.TrimSpace(relSlash), "\\", "/")), "./")
		if relNorm == "" || relNorm == "." || sb.IsSensitivePath(relNorm) {
			continue
		}
		out[relNorm] = struct{}{}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// lookupCrossSessionDecisionRefsArtifactFree resolves verified cross-session decision IDs
// (<audit_id>:<decision_id>) referencing the thread's safe workspace file scope strictly
// before acquiring collab.lock and without creating any lock files or directories.
func (dc *discussionCoordinator) lookupCrossSessionDecisionRefsArtifactFree(
	sess *persistence.Session,
	req transport.DiscussRequest,
) []string {
	if dc == nil || dc.intel == nil || sess == nil {
		return nil
	}
	ws := session.ResolveSessionWorkspace(sess)
	if strings.TrimSpace(ws) == "" {
		return nil
	}
	sessionsDir := dc.intel.effectiveSessionsDir()
	if err := config.ValidateNoWorkspaceStoreOverlap(ws, sessionsDir); err != nil {
		return nil
	}
	pol, err := config.ResolveWorkspacePolicyStrict(dc.cfg, ws)
	if err != nil || pol == nil {
		return nil
	}
	sb, err := sandbox.New(filepath.FromSlash(pol.CanonicalWorkspace), nil, pol.DenyGlobs)
	if err != nil || sb == nil {
		return nil
	}

	var enrichments map[string]types.FindingEnrichment
	if dc.collab != nil {
		if cs, lerr := dc.collab.LoadArtifactFree(sess.AuditID); lerr == nil && cs != nil {
			enrichments = cs.Enrichments
		}
	}
	if !hasReviewerEnrichments(enrichments) {
		tmp := &persistence.CollabState{
			AuditID:     sess.AuditID,
			Enrichments: enrichments,
		}
		ensureCollabInitializedWithSession(tmp, sess, time.Now().UTC())
		enrichments = tmp.Enrichments
	}

	var candidatePaths []string
	if len(req.FindingIDs) > 0 && len(enrichments) > 0 {
		if resolved, rerr := resolveAndValidateFindingIDs(req.FindingIDs, enrichments); rerr == nil {
			for _, fid := range resolved {
				if enr, ok := enrichments[fid]; ok {
					candidatePaths = append(candidatePaths, enr.AffectedFiles...)
					if loc := strings.TrimSpace(enr.Lineage.ClaimLocation); loc != "" {
						candidatePaths = append(candidatePaths, loc)
					}
				}
			}
		}
	}
	if req.Proposal != nil {
		candidatePaths = append(candidatePaths, req.Proposal.AffectedFiles...)
	}

	threadScopeSet := collectSafeWorkspacePathsForThreadScope(sb, candidatePaths)
	if len(threadScopeSet) == 0 {
		return nil
	}

	refs, _ := dc.intel.loadCrossSessionRefsArtifactFree(sb, pol.CanonicalWorkspace)
	if len(refs) == 0 {
		return nil
	}

	seen := make(map[string]struct{})
	var out []string
	for _, ref := range refs {
		if ref.Kind != "decision" || ref.SourceAuditID == sess.AuditID {
			continue
		}
		matched := false
		for _, sp := range ref.SafePaths {
			if _, ok := threadScopeSet[sp]; ok {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		id := strings.TrimSpace(ref.SourceAuditID) + ":" + strings.TrimSpace(ref.CanonicalID)
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func collectThreadInitialOpenConflictIDs(findingIDs []string, enrichments map[string]types.FindingEnrichment) []string {
	if len(findingIDs) == 0 || len(enrichments) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	for _, fid := range findingIDs {
		enr, ok := enrichments[fid]
		if !ok {
			continue
		}
		for _, rawCID := range enr.ConflictWithFindingIDs {
			cid := strings.TrimSpace(rawCID)
			if cid == "" {
				continue
			}
			if _, dup := seen[cid]; dup {
				continue
			}
			seen[cid] = struct{}{}
			out = append(out, cid)
		}
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

func mergeSortedUniqueStrings(existing, additions []string) []string {
	if len(existing) == 0 && len(additions) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(existing)+len(additions))
	out := make([]string, 0, len(existing)+len(additions))
	for _, src := range [][]string{existing, additions} {
		for _, item := range src {
			trimmed := strings.TrimSpace(item)
			if trimmed == "" {
				continue
			}
			if _, dup := seen[trimmed]; dup {
				continue
			}
			seen[trimmed] = struct{}{}
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

func sortedSetKeys(set map[string]struct{}) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

type parsedClaimLoc struct {
	isInline  bool
	path      string
	startLine int
	endLine   int
}

func parseClaimLocationLike(raw string) parsedClaimLoc {
	s := strings.TrimSpace(raw)
	if s == "" {
		return parsedClaimLoc{isInline: true}
	}
	if strings.HasPrefix(s, "inline:") || strings.HasPrefix(strings.ToLower(s), "plan:") {
		return parsedClaimLoc{isInline: true}
	}
	pathPart := s
	startLine := 0
	endLine := 0
	if idx := strings.LastIndex(s, ":"); idx > 0 {
		if !(len(s) >= 2 && s[1] == ':' && idx == 1) {
			suffix := strings.TrimSpace(s[idx+1:])
			if rng := parseLineRangeSuffix(suffix); rng[0] > 0 {
				pathPart = s[:idx]
				startLine = rng[0]
				endLine = rng[1]
			}
		}
	}
	norm := normalizeRelSlash(pathPart)
	if norm == "" || norm == "." {
		return parsedClaimLoc{isInline: true}
	}
	return parsedClaimLoc{
		path:      norm,
		startLine: startLine,
		endLine:   endLine,
	}
}

func parseLineRangeSuffix(s string) [2]int {
	if s == "" {
		return [2]int{}
	}
	parts := strings.SplitN(s, "-", 2)
	var start, end int
	for i := 0; i < len(parts[0]); i++ {
		c := parts[0][i]
		if c < '0' || c > '9' {
			return [2]int{}
		}
		start = start*10 + int(c-'0')
	}
	if start <= 0 {
		return [2]int{}
	}
	if len(parts) == 1 || parts[1] == "" {
		return [2]int{start, start}
	}
	for i := 0; i < len(parts[1]); i++ {
		c := parts[1][i]
		if c < '0' || c > '9' {
			return [2]int{start, start}
		}
		end = end*10 + int(c-'0')
	}
	if end < start {
		end = start
	}
	return [2]int{start, end}
}

func claimLineRangesOverlap(aStart, aEnd, bStart, bEnd, tol int) bool {
	if aStart <= 0 || bStart <= 0 {
		return true
	}
	if aEnd < aStart {
		aEnd = aStart
	}
	if bEnd < bStart {
		bEnd = bStart
	}
	return aStart-tol <= bEnd && bStart-tol <= aEnd
}

func claimLocationsForFinding(enr types.FindingEnrichment) []parsedClaimLoc {
	var out []parsedClaimLoc
	if loc := strings.TrimSpace(enr.Lineage.ClaimLocation); loc != "" {
		out = append(out, parseClaimLocationLike(loc))
		return out
	}
	for _, af := range enr.AffectedFiles {
		if trimmed := strings.TrimSpace(af); trimmed != "" {
			out = append(out, parsedClaimLoc{path: normalizeRelSlash(trimmed)})
		}
	}
	return out
}

func citedLocationMatchesClaimLoc(cited parsedClaimLoc, claim parsedClaimLoc, uniqueFileConflict bool) bool {
	if cited.isInline || claim.isInline || cited.path != claim.path {
		return false
	}
	if cited.startLine > 0 && claim.startLine > 0 {
		return claimLineRangesOverlap(cited.startLine, cited.endLine, claim.startLine, claim.endLine, 5)
	}
	if claim.startLine == 0 {
		return true
	}
	return uniqueFileConflict
}

func hasFreshEvidenceCoveringClaims(claims []types.FindingEnrichment, outcome engine.RoundOutcome) bool {
	hasCmd := len(outcome.ExecutedCmds) > 0
	var validEv []types.FileEvidence
	for _, fe := range outcome.InspectedEvidence {
		if strings.TrimSpace(fe.Path) == "" {
			continue
		}
		if fe.Source != "" || fe.StartLine > 0 || fe.EndLine > 0 || fe.ContentSHA256 != "" || fe.SourceContentSHA256 != "" || fe.IsDeletion {
			validEv = append(validEv, fe)
		}
	}
	if len(validEv) == 0 && !hasCmd {
		return false
	}
	var fileClaims []parsedClaimLoc
	for _, cl := range claims {
		for _, loc := range claimLocationsForFinding(cl) {
			if !loc.isInline {
				fileClaims = append(fileClaims, loc)
			}
		}
	}
	if len(fileClaims) == 0 {
		return len(validEv) > 0 || hasCmd
	}
	if len(validEv) == 0 {
		return false
	}
	for _, reqLoc := range fileClaims {
		for _, fe := range validEv {
			if normalizeRelSlash(fe.Path) != reqLoc.path {
				continue
			}
			if reqLoc.startLine == 0 || fe.StartLine == 0 || claimLineRangesOverlap(reqLoc.startLine, reqLoc.endLine, fe.StartLine, fe.EndLine, 5) {
				return true
			}
		}
	}
	return false
}

func isReviewerConflictResolutionTurn(turn *collab.DebateTurnOutput, outcome engine.RoundOutcome) bool {
	if turn == nil {
		return false
	}
	hasFresh := len(outcome.InspectedEvidence) > 0 || len(outcome.ExecutedCmds) > 0
	switch turn.Stance {
	case types.StanceWithdraw:
		return hasFresh
	case types.StanceVerify:
		return turn.ConclusionChanged && hasFresh
	default:
		return false
	}
}

func findingsHaveConflictEdge(idA, idB string, enrichments map[string]types.FindingEnrichment) bool {
	if idA == "" || idB == "" || idA == idB {
		return false
	}
	if enrA, ok := enrichments[idA]; ok && slices.Contains(enrA.ConflictWithFindingIDs, idB) {
		return true
	}
	if enrB, ok := enrichments[idB]; ok && slices.Contains(enrB.ConflictWithFindingIDs, idA) {
		return true
	}
	return false
}

func explicitAliasesForClaim(enr types.FindingEnrichment) []string {
	var out []string
	if did := strings.TrimSpace(enr.Lineage.DisplayID); did != "" {
		out = append(out, did)
	}
	if rid := strings.TrimSpace(enr.Lineage.RawID); rid != "" && rid != strings.TrimSpace(enr.Lineage.DisplayID) {
		out = append(out, rid)
	}
	return out
}

func collectPriorResolvedConflictIDs(th types.DiscussionThread) map[string]bool {
	out := make(map[string]bool)
	for _, rawFID := range th.WithdrawnFindingIDs {
		if fid := strings.TrimSpace(rawFID); fid != "" {
			out[fid] = true
		}
	}
	for _, msg := range th.Messages {
		for _, rawCID := range msg.ResolvedConflictIDs {
			if cid := strings.TrimSpace(rawCID); cid != "" {
				out[cid] = true
			}
		}
	}
	return out
}

func claimPassesConflictResolutionEvidenceAndCitation(
	cl types.FindingEnrichment,
	parsedCited []parsedClaimLoc,
	outcome engine.RoundOutcome,
) bool {
	if !hasFreshEvidenceCoveringClaims([]types.FindingEnrichment{cl}, outcome) {
		return false
	}
	var fileLocs []parsedClaimLoc
	for _, loc := range claimLocationsForFinding(cl) {
		if !loc.isInline {
			fileLocs = append(fileLocs, loc)
		}
	}
	if len(fileLocs) == 0 {
		return true
	}
	if len(parsedCited) == 0 {
		return false
	}
	for _, reqLoc := range fileLocs {
		for _, cited := range parsedCited {
			if citedLocationMatchesClaimLoc(cited, reqLoc, true) {
				return true
			}
		}
	}
	return false
}

func detectResolvedConflictsForReviewer(
	openConflicts map[string]struct{},
	th types.DiscussionThread,
	enrichments map[string]types.FindingEnrichment,
	alias string,
	turn *collab.DebateTurnOutput,
	outcome engine.RoundOutcome,
) (resolvedConflictIDs, newlyWithdrawnClaimIDs []string) {
	if len(openConflicts) == 0 || !isReviewerConflictResolutionTurn(turn, outcome) {
		return nil, nil
	}

	priorResolved := collectPriorResolvedConflictIDs(th)

	// Collect all unresolved claims owned by this reviewer that participate in open conflicts.
	ownedOpenClaims := make(map[string]types.FindingEnrichment)
	for cid := range openConflicts {
		if enr, ok := enrichments[cid]; ok && strings.TrimSpace(enr.Lineage.ReviewerAlias) == alias {
			if enr.ValidationState != types.ValidationRejected && !priorResolved[enr.FindingID] {
				ownedOpenClaims[enr.FindingID] = enr
			}
		}
	}
	for _, fid := range th.FindingIDs {
		fEnr, ok := enrichments[fid]
		if !ok || strings.TrimSpace(fEnr.Lineage.ReviewerAlias) != alias {
			continue
		}
		if fEnr.ValidationState == types.ValidationRejected || priorResolved[fEnr.FindingID] {
			continue
		}
		if _, selfOpen := openConflicts[fEnr.FindingID]; selfOpen {
			ownedOpenClaims[fEnr.FindingID] = fEnr
			continue
		}
		for openCID := range openConflicts {
			if findingsHaveConflictEdge(fEnr.FindingID, openCID, enrichments) {
				ownedOpenClaims[fEnr.FindingID] = fEnr
				break
			}
		}
	}
	if len(ownedOpenClaims) == 0 {
		return nil, nil
	}

	var parsedCited []parsedClaimLoc
	for _, rawLoc := range turn.CitedLocations {
		loc := parseClaimLocationLike(rawLoc)
		if !loc.isInline {
			parsedCited = append(parsedCited, loc)
		}
	}

	// Bind resolution targets strictly via structured TargetFindingIDs / ResolvedConflictIDs
	// (NEVER scrape free-form turn.Content prose). When both structured lists are empty,
	// only allow resolution if the reviewer owns exactly ONE unambiguous open claim.
	targetSet := make(map[string]struct{}, len(turn.TargetFindingIDs)+len(turn.ResolvedConflictIDs))
	for _, raw := range turn.TargetFindingIDs {
		if low := strings.ToLower(strings.TrimSpace(raw)); low != "" {
			targetSet[low] = struct{}{}
		}
	}
	for _, raw := range turn.ResolvedConflictIDs {
		if low := strings.ToLower(strings.TrimSpace(raw)); low != "" {
			targetSet[low] = struct{}{}
		}
	}
	anyStructuredTarget := len(targetSet) > 0
	hasTarget := func(id string) bool {
		_, ok := targetSet[strings.ToLower(strings.TrimSpace(id))]
		return ok
	}

	targetedOwned := make(map[string]bool, len(ownedOpenClaims))
	if !anyStructuredTarget {
		if len(ownedOpenClaims) != 1 {
			return nil, nil
		}
		for fid := range ownedOpenClaims {
			targetedOwned[fid] = true
		}
	} else {
		ownedAliasToFIDs := make(map[string]map[string]struct{})
		for fid, cl := range ownedOpenClaims {
			for _, a := range explicitAliasesForClaim(cl) {
				low := strings.ToLower(strings.TrimSpace(a))
				if low == "" {
					continue
				}
				if ownedAliasToFIDs[low] == nil {
					ownedAliasToFIDs[low] = make(map[string]struct{})
				}
				ownedAliasToFIDs[low][fid] = struct{}{}
			}
		}
		for fid, cl := range ownedOpenClaims {
			if hasTarget(fid) {
				targetedOwned[fid] = true
				continue
			}
			for _, a := range explicitAliasesForClaim(cl) {
				low := strings.ToLower(strings.TrimSpace(a))
				if hasTarget(a) && len(ownedAliasToFIDs[low]) == 1 {
					targetedOwned[fid] = true
					break
				}
			}
		}

		// Also support explicitly targeting a peer conflict ID (e.g. ResolvedConflictIDs: [peerCID]):
		// apply ONLY to the linked owned claims (requiring all linked owned claims to pass evidence+citation
		// when multiple owned claims share that peer ID).
		peerAliasToCIDs := make(map[string]map[string]struct{})
		for cid := range openConflicts {
			if enr, ok := enrichments[cid]; ok && strings.TrimSpace(enr.Lineage.ReviewerAlias) != alias {
				for _, a := range explicitAliasesForClaim(enr) {
					low := strings.ToLower(strings.TrimSpace(a))
					if low == "" {
						continue
					}
					if peerAliasToCIDs[low] == nil {
						peerAliasToCIDs[low] = make(map[string]struct{})
					}
					peerAliasToCIDs[low][cid] = struct{}{}
				}
			}
		}
		for cid := range openConflicts {
			if enr, ok := enrichments[cid]; ok && strings.TrimSpace(enr.Lineage.ReviewerAlias) == alias {
				continue
			}
			peerTargeted := hasTarget(cid)
			if !peerTargeted {
				if enr, ok := enrichments[cid]; ok {
					for _, a := range explicitAliasesForClaim(enr) {
						low := strings.ToLower(strings.TrimSpace(a))
						if hasTarget(a) && len(peerAliasToCIDs[low]) == 1 && len(ownedAliasToFIDs[low]) == 0 {
							peerTargeted = true
							break
						}
					}
				}
			}
			if !peerTargeted {
				continue
			}
			var linked []types.FindingEnrichment
			for _, cl := range ownedOpenClaims {
				if findingsHaveConflictEdge(cl.FindingID, cid, enrichments) {
					linked = append(linked, cl)
				}
			}
			if len(linked) == 1 {
				targetedOwned[linked[0].FindingID] = true
			} else if len(linked) > 1 {
				allPass := true
				for _, cl := range linked {
					if !claimPassesConflictResolutionEvidenceAndCitation(cl, parsedCited, outcome) {
						allPass = false
						break
					}
				}
				if allPass {
					for _, cl := range linked {
						targetedOwned[cl.FindingID] = true
					}
				}
			}
		}
	}

	resolvedOwned := make(map[string]bool, len(targetedOwned))
	for fid, isTargeted := range targetedOwned {
		if !isTargeted {
			continue
		}
		if claimPassesConflictResolutionEvidenceAndCitation(ownedOpenClaims[fid], parsedCited, outcome) {
			resolvedOwned[fid] = true
		}
	}
	if len(resolvedOwned) == 0 {
		return nil, nil
	}

	// Build the full set of thread conflict nodes to verify no remaining unresolved claim
	// still holds an active conflict edge to a peer conflict ID before clearing it.
	allNodes := make(map[string]struct{}, len(th.FindingIDs)+len(openConflicts))
	for _, rawFID := range th.FindingIDs {
		if fid := strings.TrimSpace(rawFID); fid != "" {
			allNodes[fid] = struct{}{}
		}
	}
	for cid := range openConflicts {
		allNodes[cid] = struct{}{}
	}
	isClaimStillUnresolved := func(id string) bool {
		if id == "" || resolvedOwned[id] || priorResolved[id] {
			return false
		}
		if enr, ok := enrichments[id]; ok && enr.ValidationState == types.ValidationRejected {
			return false
		}
		if _, inOpen := openConflicts[id]; inOpen {
			return true
		}
		return slices.Contains(th.FindingIDs, id)
	}

	var resolved []string
	for cid := range openConflicts {
		if enr, ok := enrichments[cid]; ok && strings.TrimSpace(enr.Lineage.ReviewerAlias) == alias {
			if resolvedOwned[cid] {
				resolved = append(resolved, cid)
			}
			continue
		}
		linkedToResolved := false
		for fid := range resolvedOwned {
			if findingsHaveConflictEdge(fid, cid, enrichments) {
				linkedToResolved = true
				break
			}
		}
		if !linkedToResolved {
			continue
		}
		hasOtherUnresolvedConflict := false
		for otherID := range allNodes {
			if otherID == cid {
				continue
			}
			if isClaimStillUnresolved(otherID) && findingsHaveConflictEdge(otherID, cid, enrichments) {
				hasOtherUnresolvedConflict = true
				break
			}
		}
		if !hasOtherUnresolvedConflict {
			resolved = append(resolved, cid)
		}
	}
	if len(resolved) > 0 {
		sort.Strings(resolved)
	}
	newlyWithdrawn := make([]string, 0, len(resolvedOwned))
	for fid := range resolvedOwned {
		newlyWithdrawn = append(newlyWithdrawn, fid)
	}
	sort.Strings(newlyWithdrawn)
	return resolved, newlyWithdrawn
}

func selectTargetedRule1LocationsForTurn(
	revAlias string,
	th types.DiscussionThread,
	enrichments map[string]types.FindingEnrichment,
	parsed *collab.DebateTurnOutput,
	fallbackAll []string,
) []string {
	if parsed == nil || len(fallbackAll) <= 1 {
		return fallbackAll
	}
	var owned []types.FindingEnrichment
	for _, fid := range th.FindingIDs {
		if enr, ok := enrichments[fid]; ok && strings.TrimSpace(enr.Lineage.ReviewerAlias) == revAlias && strings.TrimSpace(enr.Lineage.ClaimLocation) != "" {
			owned = append(owned, enr)
		}
	}
	if len(owned) <= 1 {
		return fallbackAll
	}

	var citedParsed []parsedClaimLoc
	for _, rawLoc := range parsed.CitedLocations {
		loc := parseClaimLocationLike(rawLoc)
		if !loc.isInline {
			citedParsed = append(citedParsed, loc)
		}
	}

	structuredTargets := make(map[string]struct{}, len(parsed.TargetFindingIDs)+len(parsed.ResolvedConflictIDs))
	for _, raw := range parsed.TargetFindingIDs {
		if low := strings.ToLower(strings.TrimSpace(raw)); low != "" {
			structuredTargets[low] = struct{}{}
		}
	}
	for _, raw := range parsed.ResolvedConflictIDs {
		if low := strings.ToLower(strings.TrimSpace(raw)); low != "" {
			structuredTargets[low] = struct{}{}
		}
	}

	aliasOwners := make(map[string]map[string]struct{})
	addOwnedAlias := func(a, ownerFID string) {
		low := strings.ToLower(strings.TrimSpace(a))
		if low == "" {
			return
		}
		if aliasOwners[low] == nil {
			aliasOwners[low] = make(map[string]struct{})
		}
		aliasOwners[low][ownerFID] = struct{}{}
	}
	for _, cl := range owned {
		for _, a := range explicitAliasesForClaim(cl) {
			addOwnedAlias(a, cl.FindingID)
		}
		for _, cid := range cl.ConflictWithFindingIDs {
			if enr, ok := enrichments[cid]; ok {
				for _, a := range explicitAliasesForClaim(enr) {
					addOwnedAlias(a, cl.FindingID)
				}
			}
		}
	}

	hasStructuredTarget := func(id string) bool {
		_, ok := structuredTargets[strings.ToLower(strings.TrimSpace(id))]
		return ok
	}
	claimExplicitlyTargeted := func(cl types.FindingEnrichment) bool {
		if len(structuredTargets) == 0 {
			return false
		}
		if hasStructuredTarget(cl.FindingID) {
			return true
		}
		for _, cid := range cl.ConflictWithFindingIDs {
			if hasStructuredTarget(cid) {
				return true
			}
			if enr, ok := enrichments[cid]; ok {
				for _, a := range explicitAliasesForClaim(enr) {
					if hasStructuredTarget(a) && len(aliasOwners[strings.ToLower(strings.TrimSpace(a))]) == 1 {
						return true
					}
				}
			}
		}
		for _, a := range explicitAliasesForClaim(cl) {
			if hasStructuredTarget(a) && len(aliasOwners[strings.ToLower(strings.TrimSpace(a))]) == 1 {
				return true
			}
		}
		return false
	}
	claimMatchesCited := func(cl types.FindingEnrichment) bool {
		if len(citedParsed) == 0 {
			return false
		}
		reqLoc := parseClaimLocationLike(cl.Lineage.ClaimLocation)
		for _, cited := range citedParsed {
			if citedLocationMatchesClaimLoc(cited, reqLoc, false) {
				return true
			}
		}
		return false
	}

	collectUniqueLocs := func(claims []types.FindingEnrichment) []string {
		var out []string
		seen := make(map[string]struct{}, len(claims))
		for _, cl := range claims {
			loc := strings.TrimSpace(cl.Lineage.ClaimLocation)
			if loc == "" {
				continue
			}
			if _, dup := seen[loc]; dup {
				continue
			}
			seen[loc] = struct{}{}
			out = append(out, loc)
		}
		return out
	}

	if len(structuredTargets) > 0 {
		var idMatched []types.FindingEnrichment
		for _, cl := range owned {
			if claimExplicitlyTargeted(cl) {
				idMatched = append(idMatched, cl)
			}
		}
		if len(idMatched) > 0 {
			return collectUniqueLocs(idMatched)
		}
	}

	if len(citedParsed) > 0 {
		var citedMatched []types.FindingEnrichment
		for _, cl := range owned {
			if claimMatchesCited(cl) {
				citedMatched = append(citedMatched, cl)
			}
		}
		if len(citedMatched) > 0 {
			return collectUniqueLocs(citedMatched)
		}
	}

	return fallbackAll
}

func isConflictResolvedByRejection(
	cid string,
	allThreadNodes []string,
	withdrawnOrResolved map[string]bool,
	enrichments map[string]types.FindingEnrichment,
) bool {
	if withdrawnOrResolved[cid] {
		return true
	}
	if enr, ok := enrichments[cid]; ok && enr.ValidationState == types.ValidationRejected {
		return true
	}
	var linkedFids []string
	for _, fid := range allThreadNodes {
		if fid == cid {
			continue
		}
		if findingsHaveConflictEdge(fid, cid, enrichments) {
			linkedFids = append(linkedFids, fid)
		}
	}
	if len(linkedFids) == 0 {
		return false
	}
	for _, fid := range linkedFids {
		if withdrawnOrResolved[fid] {
			continue
		}
		if enrichments[fid].ValidationState != types.ValidationRejected {
			return false
		}
	}
	return true
}

func resolveVerifiedConflicts(
	openConflictIDs []string,
	threadFindingIDs []string,
	withdrawnOrResolved map[string]bool,
	enrichments map[string]types.FindingEnrichment,
) (resolved, remaining []string) {
	if len(openConflictIDs) == 0 {
		return nil, nil
	}
	allConflictNodes := mergeSortedUniqueStrings(threadFindingIDs, openConflictIDs)
	seen := make(map[string]struct{}, len(openConflictIDs))
	for _, rawCID := range openConflictIDs {
		cid := strings.TrimSpace(rawCID)
		if cid == "" {
			continue
		}
		if _, dup := seen[cid]; dup {
			continue
		}
		seen[cid] = struct{}{}
		if isConflictResolvedByRejection(cid, allConflictNodes, withdrawnOrResolved, enrichments) {
			resolved = append(resolved, cid)
		} else {
			remaining = append(remaining, cid)
		}
	}
	sort.Strings(resolved)
	sort.Strings(remaining)
	return resolved, remaining
}

func applyDebateNoveltyStopOutcome(
	st *persistence.CollabState,
	th *types.DiscussionThread,
	stopStatus types.ThreadStatus,
	now time.Time,
) error {
	sum := collab.BuildThreadSummary(*th, st.Proposals, st.Evidence, now)
	th.Summary = &sum
	switch stopStatus {
	case types.ThreadConverged:
		if err := collab.ValidateTransition(st.CollaborationState, types.CollabDecisionPending); err != nil {
			return err
		}
		st.CollaborationState = types.CollabDecisionPending
		st.PendingDecisionThreadIDs = appendUniqueOrderedString(st.PendingDecisionThreadIDs, th.ID)
	case types.ThreadStalled:
		if err := collab.ValidateTransition(st.CollaborationState, types.CollabUnresolved); err != nil {
			return err
		}
		st.CollaborationState = types.CollabUnresolved
		st.UnresolvedReason = th.UnresolvedReason
		st.PendingDecisionThreadIDs = removeString(st.PendingDecisionThreadIDs, th.ID)
	}
	return nil
}

func recordDiscussReceipt(st *persistence.CollabState, opKey, idempFP, threadID string, round int, status string, now time.Time) {
	if st == nil || opKey == "" {
		return
	}
	if st.AppliedOpIDs == nil {
		st.AppliedOpIDs = map[string]types.OpReceipt{}
	}
	st.AppliedOpIDs[opKey] = types.OpReceipt{
		Key:                opKey,
		RequestFingerprint: idempFP,
		ResourceID:         threadID,
		Round:              round,
		Status:             status,
		RecordedAt:         now,
	}
}

func resolveAndValidateFindingIDs(rawIDs []string, enrichments map[string]types.FindingEnrichment) ([]string, error) {
	if len(rawIDs) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(rawIDs))
	seen := make(map[string]bool, len(rawIDs))
	for _, raw := range rawIDs {
		cid, err := collab.ResolveFindingID(raw, enrichments)
		if err != nil {
			return nil, err
		}
		if !seen[cid] {
			seen[cid] = true
			out = append(out, cid)
		}
	}
	return out, nil
}

func validateTargetReviewers(sess *persistence.Session, raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]bool, len(raw))
	for _, r := range raw {
		alias := strings.TrimSpace(r)
		if alias == "" {
			return nil, errors.New("target_reviewers cannot contain empty alias")
		}
		valid := false
		if sess != nil {
			if sess.Reviewers != nil && sess.Reviewers[alias] != nil {
				valid = true
			} else if slices.Contains(sess.ReviewerOrder, alias) {
				valid = true
			}
		}
		if !valid {
			return nil, fmt.Errorf("unknown target_reviewer %q for audit %s", alias, sess.AuditID)
		}
		if !seen[alias] {
			seen[alias] = true
			out = append(out, alias)
		}
	}
	return out, nil
}

func findThreadIdxByID(threads []types.DiscussionThread, threadID string) int {
	for i := range threads {
		if threads[i].ID == threadID {
			return i
		}
	}
	return -1
}

func appendUniqueOrderedString(dst []string, items ...string) []string {
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" || slices.Contains(dst, item) {
			continue
		}
		dst = append(dst, item)
	}
	return dst
}

func removeString(dst []string, target string) []string {
	if len(dst) == 0 {
		return dst
	}
	out := dst[:0]
	for _, item := range dst {
		if item != target {
			out = append(out, item)
		}
	}
	return out
}

func appendProposalToState(st *persistence.CollabState, threadID, author, authorType string, in *transport.DiscussProposalInput, evidenceRefs []string, now time.Time) (types.TechnicalProposal, error) {
	if err := validateProposalInput(in); err != nil {
		return types.TechnicalProposal{}, err
	}
	title := strings.TrimSpace(in.Title)
	summary := strings.TrimSpace(in.Summary)
	if title == "" {
		title = summary
		if len(title) > 80 {
			title = title[:80]
		}
	}
	if summary == "" {
		summary = title
	}
	maxRev := 0
	for i := range st.Proposals {
		p := &st.Proposals[i]
		if p.ThreadID == threadID && strings.EqualFold(p.Author, author) && strings.EqualFold(p.Title, title) {
			if p.Revision > maxRev {
				maxRev = p.Revision
			}
			if p.Status == "PROPOSED" {
				p.Status = "SUPERSEDED"
			}
		}
	}
	prop := types.TechnicalProposal{
		ID:             collab.NewProposalID(),
		ThreadID:       threadID,
		Author:         author,
		AuthorType:     authorType,
		Title:          title,
		Summary:        summary,
		Approach:       strings.TrimSpace(in.Approach),
		Tradeoffs:      strings.TrimSpace(in.Tradeoffs),
		Risks:          strings.TrimSpace(in.Risks),
		EffortEstimate: strings.TrimSpace(in.EffortEstimate),
		AffectedFiles:  slices.Clone(in.AffectedFiles),
		EvidenceRefs:   slices.Clone(evidenceRefs),
		Evaluation:     types.CloneAlternativeEvaluation(in.Evaluation),
		Status:         "PROPOSED",
		Revision:       maxRev + 1,
		CreatedAt:      now,
	}
	st.Proposals = append(st.Proposals, prop)
	return prop, nil
}

func cloneProposalsSlice(in []types.TechnicalProposal) []types.TechnicalProposal {
	if in == nil {
		return nil
	}
	out := make([]types.TechnicalProposal, len(in))
	for i, p := range in {
		out[i] = types.CloneTechnicalProposal(p)
	}
	return out
}

func filterProposalsForThread(threadID string, all []types.TechnicalProposal) []types.TechnicalProposal {
	var out []types.TechnicalProposal
	for _, p := range all {
		if threadID == "" || p.ThreadID == threadID {
			out = append(out, types.CloneTechnicalProposal(p))
		}
	}
	return out
}

func filterEvidenceForThread(thread *types.DiscussionThread, proposals []types.TechnicalProposal, all []types.EvidenceReference) []types.EvidenceReference {
	if thread == nil {
		return cloneEvidenceSlice(all)
	}
	refIDs := map[string]bool{}
	for _, m := range thread.Messages {
		for _, id := range m.EvidenceRefs {
			refIDs[id] = true
		}
	}
	for _, p := range proposals {
		if p.ThreadID == thread.ID {
			for _, id := range p.EvidenceRefs {
				refIDs[id] = true
			}
		}
	}
	fids := map[string]bool{}
	for _, fid := range thread.FindingIDs {
		fids[fid] = true
	}
	var out []types.EvidenceReference
	for _, ev := range all {
		if refIDs[ev.ID] {
			out = append(out, types.CloneEvidenceReference(ev))
			continue
		}
		for _, fid := range ev.FindingIDs {
			if fids[fid] {
				out = append(out, types.CloneEvidenceReference(ev))
				break
			}
		}
	}
	return out
}

func nextActionForDiscussState(state types.CollaborationState, detailMode string, compactMsgCounts []int) string {
	base := ""
	switch state {
	case types.CollabDiscussionPending:
		base = "call verify_discuss with action='respond' or 'rebut' (or action='park' to defer)"
	case types.CollabDiscussionActive:
		base = "continue debate with action='respond'/'rebut' or call action='summarize'"
	case types.CollabDecisionPending:
		base = "call verify_decide to accept/reject proposals or park findings"
	case types.CollabUnresolved:
		base = "thread is unresolved/parked; gather additional verified evidence, run verify_reverify, or decide explicitly"
	case types.CollabFailed:
		base = "previous collaboration turn failed/interrupted; retry action='respond'/'rebut' or inspect action='history'"
	case types.CollabCancelled:
		base = "collaboration was cancelled; resume with action='rebut'/'respond' or inspect action='history'"
	default:
		base = "inspect threads via action='history' or start a discussion via action='start'"
	}
	if detailMode == "compact" && len(compactMsgCounts) > 0 {
		totalMsgs := 0
		for _, n := range compactMsgCounts {
			totalMsgs += n
		}
		return fmt.Sprintf("%s (compact view: %d message(s) across %d thread(s); pass detail='full' for full messages)", base, totalMsgs, len(compactMsgCounts))
	}
	return base
}

func buildDiscussResponse(
	cs *persistence.CollabState,
	threadID string,
	detailMode string,
	replayed bool,
	warnings []string,
) *transport.DiscussResponse {
	if cs == nil {
		return &transport.DiscussResponse{
			Replayed: replayed,
			Warnings: types.CloneStringSlice(warnings),
		}
	}
	resp := &transport.DiscussResponse{
		AuditID:                  cs.AuditID,
		CollaborationState:       cs.CollaborationState,
		PendingDecisionThreadIDs: types.CloneStringSlice(cs.PendingDecisionThreadIDs),
		Replayed:                 replayed,
		Warnings:                 types.CloneStringSlice(warnings),
	}

	var compactMsgCounts []int
	now := time.Now().UTC()

	if threadID != "" {
		if idx := findThreadIdxByID(cs.Threads, threadID); idx >= 0 {
			th := types.CloneDiscussionThread(cs.Threads[idx])
			if th.Summary == nil {
				sum := collab.BuildThreadSummary(th, cs.Proposals, cs.Evidence, now)
				th.Summary = &sum
			}
			resp.Summary = types.CloneThreadSummary(th.Summary)
			props := filterProposalsForThread(th.ID, cs.Proposals)
			evs := filterEvidenceForThread(&th, cs.Proposals, cs.Evidence)
			resp.Proposals = props
			resp.Evidence = evs
			if detailMode == "compact" {
				compactMsgCounts = append(compactMsgCounts, len(th.Messages))
				th.Messages = nil
			}
			resp.Thread = &th
		}
	} else {
		threads := make([]types.DiscussionThread, len(cs.Threads))
		for i, src := range cs.Threads {
			th := types.CloneDiscussionThread(src)
			if th.Summary == nil {
				sum := collab.BuildThreadSummary(th, cs.Proposals, cs.Evidence, now)
				th.Summary = &sum
			}
			if detailMode == "compact" {
				compactMsgCounts = append(compactMsgCounts, len(th.Messages))
				th.Messages = nil
			}
			threads[i] = th
		}
		resp.Threads = threads
		resp.Proposals = cloneProposalsSlice(cs.Proposals)
		resp.Evidence = cloneEvidenceSlice(cs.Evidence)
		if len(threads) == 1 && threads[0].Summary != nil {
			resp.Summary = types.CloneThreadSummary(threads[0].Summary)
		}
	}

	if len(resp.Proposals) > 0 || resp.Summary != nil {
		resp.DecisionBrief = buildDecisionBrief(cs, nil, threadID, nil)
	}
	resp.NextAction = nextActionForDiscussState(cs.CollaborationState, detailMode, compactMsgCounts)
	return resp
}

func (dc *discussionCoordinator) Discuss(ctx context.Context, req transport.DiscussRequest, onProgress engine.ProgressCallback) (*transport.DiscussResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	auditID := strings.TrimSpace(req.AuditID)
	if auditID == "" {
		return nil, errors.New("audit_id is required")
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	switch action {
	case "start", "respond", "rebut", "history", "summarize", "park":
	default:
		return nil, fmt.Errorf("invalid discuss action %q (allowed: start, respond, rebut, history, summarize, park)", req.Action)
	}
	detailMode, err := normalizeDetailMode(req.Detail, "full")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Stance) != "" {
		if _, serr := parseAndValidateDiscussionStance(req.Stance); serr != nil {
			return nil, serr
		}
	}
	if err := validateProposalInput(req.Proposal); err != nil {
		return nil, err
	}

	if dc.store == nil || dc.collab == nil {
		return nil, errors.New("discussion coordinator stores are not initialized")
	}

	sess, err := dc.store.Load(auditID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("audit %s is no longer active in live store (archived or deleted): %w", auditID, err)
		}
		return nil, fmt.Errorf("load audit %s: %w", auditID, err)
	}
	if sess.Status == types.JobRunning && action != "history" {
		return nil, fmt.Errorf("audit %s core verification round is currently running; wait for completion before verify_discuss", auditID)
	}
	if action != "history" && isEffectiveReadOnlyAutonomy(dc.cfg, sess) && hasNonEmptyStrings(req.VerifyCommands) {
		return nil, fmt.Errorf("verify_discuss refused: live workspace verify_commands are disabled in read-only (%s) autonomy mode", config.AutonomyModeAdvisory)
	}

	targetReviewers, err := validateTargetReviewers(sess, req.TargetReviewers)
	if err != nil {
		return nil, err
	}

	idempKey := strings.TrimSpace(req.IdempotencyKey)
	opKey := ""
	idempFP := ""
	if idempKey != "" {
		opKey = "discuss:" + idempKey
		idempFP = computeDiscussRequestFingerprint(req)
	}

	if idempKey != "" && action != "history" {
		release, waited, ferr := dc.acquireInFlightIdemp(ctx, auditID, opKey, idempFP)
		if ferr != nil {
			return nil, ferr
		}
		defer release()
		if waited {
			// Check if the concurrent leader already committed AppliedOpIDs[opKey].
			if postCS, lerr := dc.collab.Load(auditID); lerr == nil && postCS != nil {
				if rec, ok := postCS.AppliedOpIDs[opKey]; ok {
					if rec.RequestFingerprint != idempFP {
						return nil, fmt.Errorf("IDEMPOTENCY_CONFLICT: discuss idempotency_key %q already committed with different parameters", idempKey)
					}
					if rec.Status == "applied" {
						return buildDiscussResponse(postCS, rec.ResourceID, detailMode, true, nil), nil
					}
				}
			}
		}
	}

	// Recover any orphaned/dead-PID active collaboration attempt independently of core Session.Status (INV-7).
	cs, _, ferr := dc.collab.FinalizeInterruptedCollab(auditID, false)
	if ferr != nil && !errors.Is(ferr, os.ErrNotExist) {
		return nil, fmt.Errorf("recover collaboration state %s: %w", auditID, ferr)
	}

	if cs != nil && opKey != "" {
		if rec, ok := cs.AppliedOpIDs[opKey]; ok {
			if rec.RequestFingerprint != idempFP {
				return nil, fmt.Errorf("IDEMPOTENCY_CONFLICT: discuss idempotency_key %q already committed with different parameters", idempKey)
			}
			if action != "history" && rec.Status == "applied" {
				return buildDiscussResponse(cs, rec.ResourceID, detailMode, true, nil), nil
			}
		}
	}

	if action == "history" {
		return dc.handleHistory(sess, cs, strings.TrimSpace(req.ThreadID), detailMode)
	}

	switch action {
	case "start":
		return dc.handleStart(ctx, sess, req, targetReviewers, idempKey, opKey, idempFP, detailMode, onProgress)
	case "respond", "rebut":
		return dc.handleRespondOrRebut(ctx, sess, action, req, targetReviewers, idempKey, opKey, idempFP, detailMode, onProgress)
	case "summarize":
		return dc.handleSummarize(sess, strings.TrimSpace(req.ThreadID), idempKey, opKey, idempFP, detailMode)
	case "park":
		return dc.handlePark(sess, req, idempKey, opKey, idempFP, detailMode)
	default:
		return nil, fmt.Errorf("unsupported discuss action %q", action)
	}
}

func (dc *discussionCoordinator) handleHistory(
	sess *persistence.Session,
	cs *persistence.CollabState,
	threadID string,
	detailMode string,
) (*transport.DiscussResponse, error) {
	view := cs
	if view == nil {
		view = &persistence.CollabState{
			CollabSchemaVersion: persistence.CurrentCollabSchemaVersion,
			AuditID:             sess.AuditID,
		}
	}
	ensureCollabInitializedAndIngested(view, sess, time.Now().UTC())
	if threadID != "" && findThreadIdxByID(view.Threads, threadID) < 0 {
		return nil, fmt.Errorf("discussion thread %q not found in audit %s", threadID, sess.AuditID)
	}
	return buildDiscussResponse(view, threadID, detailMode, false, nil), nil
}

func (dc *discussionCoordinator) handleStart(
	ctx context.Context,
	sess *persistence.Session,
	req transport.DiscussRequest,
	targetReviewers []string,
	idempKey, opKey, idempFP string,
	detailMode string,
	onProgress engine.ProgressCallback,
) (*transport.DiscussResponse, error) {
	hasImmediateMsg := strings.TrimSpace(req.Message) != ""
	// Strictly inspect cross-session decisions artifact-free BEFORE acquiring collab.lock.
	refDecisionIDs := dc.lookupCrossSessionDecisionRefsArtifactFree(sess, req)
	var (
		createdThreadID string
		replayed        bool
		resumeRebut     bool
	)

	updated, err := dc.collab.UpdateTx(sess.AuditID, func(st *persistence.CollabState) error {
		if err := ensureLiveSessionInStore(dc.store, sess.AuditID); err != nil {
			return err
		}
		now := time.Now().UTC()
		ensureCollabInitializedAndIngested(st, sess, now)

		if opKey != "" {
			if rec, ok := st.AppliedOpIDs[opKey]; ok {
				if rec.RequestFingerprint != idempFP {
					return fmt.Errorf("IDEMPOTENCY_CONFLICT: discuss idempotency_key %q already committed with different parameters", idempKey)
				}
				createdThreadID = rec.ResourceID
				if rec.Status == "applied" {
					replayed = true
					return errDiscussIdempotentReplay
				}
				if rec.Status == "started" && hasImmediateMsg {
					resumeRebut = true
					return errDiscussNoOp
				}
			}
		}

		if st.ActiveAttempt != nil {
			return fmt.Errorf("%w: audit %s attempt %s", session.ErrCollabAttemptActive, sess.AuditID, st.ActiveAttempt.AttemptID)
		}

		resolvedFindings, ferr := resolveAndValidateFindingIDs(req.FindingIDs, st.Enrichments)
		if ferr != nil {
			return ferr
		}

		topic := strings.TrimSpace(req.Topic)
		if topic == "" && len(resolvedFindings) > 0 {
			enr := st.Enrichments[resolvedFindings[0]]
			topic = strings.TrimSpace(enr.Summary)
			if topic == "" {
				topic = enr.Lineage.DisplayID
			}
			if topic == "" {
				topic = resolvedFindings[0]
			}
		}
		if topic == "" {
			return errors.New("topic or finding_ids is required to start a discussion")
		}

		participants := slices.Clone(targetReviewers)
		if len(participants) == 0 {
			participants = slices.Clone(sess.ReviewerOrder)
		}

		var targetState types.CollaborationState
		if hasImmediateMsg {
			targetState = types.CollabDiscussionActive
		} else if collab.ValidateTransition(st.CollaborationState, types.CollabDiscussionPending) == nil {
			targetState = types.CollabDiscussionPending
		} else {
			targetState = types.CollabDiscussionActive
		}
		if err := collab.ValidateTransition(st.CollaborationState, targetState); err != nil {
			return err
		}

		openConflictIDs := collectThreadInitialOpenConflictIDs(resolvedFindings, st.Enrichments)
		threadID := collab.NewThreadID()
		thread := types.DiscussionThread{
			ID:                    threadID,
			AuditID:               sess.AuditID,
			Topic:                 topic,
			FindingIDs:            resolvedFindings,
			Participants:          participants,
			Status:                types.ThreadOpen,
			CurrentRound:          1,
			MaxRounds:             collab.DefaultMaxDiscussionRounds,
			OpenConflictIDs:       openConflictIDs,
			ReferencedDecisionIDs: slices.Clone(refDecisionIDs),
			CreatedAt:             now,
			UpdatedAt:             now,
		}

		if len(resolvedFindings) > 0 {
			for _, fid := range resolvedFindings {
				enr := st.Enrichments[fid]
				author := enr.Lineage.ReviewerAlias
				if author == "" {
					author = "reviewer"
				}
				content := strings.TrimSpace(enr.Summary)
				if enr.Lineage.ClaimLocation != "" {
					if content != "" {
						content = fmt.Sprintf("[%s @ %s] %s", enr.Lineage.DisplayID, enr.Lineage.ClaimLocation, content)
					} else {
						content = fmt.Sprintf("[%s @ %s]", enr.Lineage.DisplayID, enr.Lineage.ClaimLocation)
					}
				}
				if enr.UserImpact != "" {
					content += ": " + enr.UserImpact
				}
				if content == "" {
					content = "Contested finding " + fid
				}
				thread.Messages = append(thread.Messages, types.DiscussionMessage{
					ID:           collab.NewMessageID(),
					ThreadID:     threadID,
					Sequence:     len(thread.Messages) + 1,
					Round:        1,
					Author:       author,
					AuthorType:   "reviewer",
					Stance:       types.StanceClaim,
					Content:      content,
					EvidenceRefs: slices.Clone(enr.EvidenceRefs),
					CreatedAt:    now,
				})
			}
		} else {
			thread.Messages = append(thread.Messages, types.DiscussionMessage{
				ID:         collab.NewMessageID(),
				ThreadID:   threadID,
				Sequence:   1,
				Round:      1,
				Author:     "primary",
				AuthorType: "primary",
				Stance:     types.StanceClaim,
				Content:    topic,
				CreatedAt:  now,
			})
		}

		if hasImmediateMsg || req.Proposal != nil {
			thread.CurrentRound = 2
			primaryStance := types.StanceChallenge
			if strings.TrimSpace(req.Stance) != "" {
				parsedStance, _ := parseAndValidateDiscussionStance(req.Stance)
				primaryStance = parsedStance
			} else if req.Proposal != nil {
				primaryStance = types.StancePropose
			}
			var propIDs []string
			var msgNoveltyKeys []string
			msgContent := strings.TrimSpace(req.Message)
			if req.Proposal != nil {
				prop, perr := appendProposalToState(st, threadID, "primary", "primary", req.Proposal, nil, now)
				if perr != nil {
					return perr
				}
				propIDs = []string{prop.ID}
				msgNoveltyKeys = collab.ComputeDebateRoundNoveltyKeys(nil, []types.TechnicalProposal{prop}, nil)
				if len(msgNoveltyKeys) > 0 {
					thread.SeenNoveltyKeys = mergeSortedUniqueStrings(thread.SeenNoveltyKeys, msgNoveltyKeys)
				}
				if msgContent == "" {
					msgContent = prop.Title + ": " + prop.Summary
				}
			}
			thread.Messages = append(thread.Messages, types.DiscussionMessage{
				ID:          collab.NewMessageID(),
				ThreadID:    threadID,
				Sequence:    len(thread.Messages) + 1,
				Round:       2,
				Author:      "primary",
				AuthorType:  "primary",
				Stance:      primaryStance,
				Content:     msgContent,
				ProposalIDs: propIDs,
				NoveltyKeys: msgNoveltyKeys,
				CreatedAt:   now,
			})
		}

		st.Threads = append(st.Threads, thread)
		st.CollaborationState = targetState
		createdThreadID = threadID

		if opKey != "" {
			if st.AppliedOpIDs == nil {
				st.AppliedOpIDs = map[string]types.OpReceipt{}
			}
			receiptStatus := "applied"
			if hasImmediateMsg {
				receiptStatus = "started"
			}
			st.AppliedOpIDs[opKey] = types.OpReceipt{
				Key:                opKey,
				RequestFingerprint: idempFP,
				ResourceID:         threadID,
				Round:              thread.CurrentRound,
				Status:             receiptStatus,
				RecordedAt:         now,
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, errDiscussIdempotentReplay) {
			cur, lerr := dc.collab.Load(sess.AuditID)
			if lerr != nil {
				return nil, lerr
			}
			return buildDiscussResponse(cur, createdThreadID, detailMode, replayed, nil), nil
		}
		if !errors.Is(err, errDiscussNoOp) {
			return nil, err
		}
	}

	if hasImmediateMsg || resumeRebut {
		return dc.runReviewerRebuttalTurn(ctx, sess, createdThreadID, targetReviewers, req.VerifyCommands, idempKey, opKey, idempFP, detailMode, onProgress)
	}
	return buildDiscussResponse(updated, createdThreadID, detailMode, false, nil), nil
}

func (dc *discussionCoordinator) handleRespondOrRebut(
	ctx context.Context,
	sess *persistence.Session,
	action string,
	req transport.DiscussRequest,
	targetReviewers []string,
	idempKey, opKey, idempFP string,
	detailMode string,
	onProgress engine.ProgressCallback,
) (*transport.DiscussResponse, error) {
	threadID := strings.TrimSpace(req.ThreadID)
	if threadID == "" {
		return nil, errors.New("thread_id is required")
	}
	if action == "respond" && strings.TrimSpace(req.Message) == "" && req.Proposal == nil {
		return nil, errors.New("respond requires non-empty message or proposal")
	}

	willRunRebuttal := action == "rebut" || len(targetReviewers) > 0
	willRunVerifier := false
	replayed := false
	replayThreadID := threadID

	updated, err := dc.collab.UpdateTx(sess.AuditID, func(st *persistence.CollabState) error {
		if err := ensureLiveSessionInStore(dc.store, sess.AuditID); err != nil {
			return err
		}
		now := time.Now().UTC()
		lazyChanged := ensureCollabInitializedAndIngested(st, sess, now)

		if opKey != "" {
			if rec, ok := st.AppliedOpIDs[opKey]; ok {
				if rec.RequestFingerprint != idempFP {
					return fmt.Errorf("IDEMPOTENCY_CONFLICT: discuss idempotency_key %q already committed with different parameters", idempKey)
				}
				if rec.ResourceID != "" {
					replayThreadID = rec.ResourceID
				}
				if rec.Status == "applied" {
					replayed = true
					return errDiscussIdempotentReplay
				}
				if rec.Status == "responded" && willRunRebuttal {
					// Prior primary message already persisted; resume rebuttal/verifier step without duplicating message.
					return errDiscussNoOp
				}
			}
		}

		if st.ActiveAttempt != nil {
			return fmt.Errorf("%w: audit %s attempt %s", session.ErrCollabAttemptActive, sess.AuditID, st.ActiveAttempt.AttemptID)
		}
		idx := findThreadIdxByID(st.Threads, threadID)
		if idx < 0 {
			return fmt.Errorf("discussion thread %q not found in audit %s", threadID, sess.AuditID)
		}
		th := &st.Threads[idx]
		if th.Status == types.ThreadDecided {
			return fmt.Errorf("thread %s is already decided", threadID)
		}
		if th.Status == types.ThreadConverged {
			return fmt.Errorf("thread %s already converged and is awaiting decision", threadID)
		}
		maxRounds := th.MaxRounds
		if maxRounds <= 0 {
			maxRounds = collab.DefaultMaxDiscussionRounds
			th.MaxRounds = maxRounds
		}

		if th.CurrentRound >= maxRounds {
			if th.Status == types.ThreadUnresolved && len(req.VerifyCommands) == 0 {
				return fmt.Errorf("thread %s reached max discussion rounds (%d) and is %s", th.ID, maxRounds, th.Status)
			}
			return errDiscussNeedRound5Verify
		}

		if action == "rebut" {
			if err := collab.ValidateTransition(st.CollaborationState, types.CollabDiscussionActive); err != nil {
				return err
			}
			if !lazyChanged {
				return errDiscussNoOp
			}
			return nil
		}

		// action == "respond"
		if err := collab.ValidateTransition(st.CollaborationState, types.CollabDiscussionActive); err != nil {
			return err
		}

		th.CurrentRound++
		stance := types.StanceChallenge
		if strings.TrimSpace(req.Stance) != "" {
			parsedStance, _ := parseAndValidateDiscussionStance(req.Stance)
			stance = parsedStance
		} else if req.Proposal != nil {
			stance = types.StancePropose
		}

		var propIDs []string
		var msgNoveltyKeys []string
		addedProposals := 0
		msgContent := strings.TrimSpace(req.Message)
		if req.Proposal != nil {
			prop, perr := appendProposalToState(st, th.ID, "primary", "primary", req.Proposal, nil, now)
			if perr != nil {
				return perr
			}
			propIDs = []string{prop.ID}
			addedProposals = 1
			msgNoveltyKeys = collab.ComputeDebateRoundNoveltyKeys(nil, []types.TechnicalProposal{prop}, nil)
			if msgContent == "" {
				msgContent = prop.Title + ": " + prop.Summary
			}
		}

		th.Messages = append(th.Messages, types.DiscussionMessage{
			ID:          collab.NewMessageID(),
			ThreadID:    th.ID,
			Sequence:    len(th.Messages) + 1,
			Round:       th.CurrentRound,
			Author:      "primary",
			AuthorType:  "primary",
			Stance:      stance,
			Content:     msgContent,
			ProposalIDs: propIDs,
			NoveltyKeys: msgNoveltyKeys,
			CreatedAt:   now,
		})
		th.Participants = appendUniqueOrderedString(th.Participants, targetReviewers...)
		th.UpdatedAt = now
		st.CollaborationState = types.CollabDiscussionActive

		// When targetReviewers are explicitly requested and round budget remains after this
		// primary turn, record the primary turn WITHOUT prematurely triggering zero-novelty stop,
		// so targeted reviewers run first and novelty is evaluated ONCE across the full exchange.
		if len(targetReviewers) > 0 && th.CurrentRound < maxRounds {
			willRunRebuttal = true
			recordDiscussReceipt(st, opKey, idempFP, th.ID, th.CurrentRound, "responded", now)
			return nil
		}

		// Primary-only respond (or round budget now exhausted): evaluate zero-novelty stop
		// ONCE against pre-round SeenNoveltyKeys. Zero-novelty terminal outcomes take precedence
		// over legacy stalemate counter and MaxRounds verifier.
		_, noveltyStopped, stopStatus, _ := collab.EvaluateDebateNoveltyStop(th, msgNoveltyKeys, th.OpenConflictIDs)
		if noveltyStopped {
			willRunRebuttal = false
			willRunVerifier = false
			if err := applyDebateNoveltyStopOutcome(st, th, stopStatus, now); err != nil {
				return err
			}
			recordDiscussReceipt(st, opKey, idempFP, th.ID, th.CurrentRound, "applied", now)
			return nil
		}

		collab.UpdateStalemateCounter(th, 0, addedProposals, false)
		willRunRebuttal = false
		if th.CurrentRound >= maxRounds {
			willRunVerifier = true
		} else {
			recordDiscussReceipt(st, opKey, idempFP, th.ID, th.CurrentRound, "applied", now)
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, errDiscussIdempotentReplay) {
			cur, lerr := dc.collab.Load(sess.AuditID)
			if lerr != nil {
				return nil, lerr
			}
			return buildDiscussResponse(cur, replayThreadID, detailMode, replayed, nil), nil
		}
		if errors.Is(err, errDiscussNeedRound5Verify) {
			return dc.runInternalVerifierAndFinalize(ctx, sess, threadID, req.VerifyCommands, idempKey, opKey, idempFP, detailMode)
		}
		if !errors.Is(err, errDiscussNoOp) {
			return nil, err
		}
	}

	if willRunRebuttal {
		return dc.runReviewerRebuttalTurn(ctx, sess, threadID, targetReviewers, req.VerifyCommands, idempKey, opKey, idempFP, detailMode, onProgress)
	}
	if willRunVerifier {
		return dc.runInternalVerifierAndFinalize(ctx, sess, threadID, req.VerifyCommands, idempKey, opKey, idempFP, detailMode)
	}
	return buildDiscussResponse(updated, threadID, detailMode, false, nil), nil
}

func (dc *discussionCoordinator) handleSummarize(
	sess *persistence.Session,
	threadID string,
	idempKey, opKey, idempFP string,
	detailMode string,
) (*transport.DiscussResponse, error) {
	if threadID == "" {
		return nil, errors.New("thread_id is required for summarize")
	}
	var replayed bool
	replayThreadID := threadID
	updated, err := dc.collab.UpdateTx(sess.AuditID, func(st *persistence.CollabState) error {
		if err := ensureLiveSessionInStore(dc.store, sess.AuditID); err != nil {
			return err
		}
		now := time.Now().UTC()
		ensureCollabInitializedAndIngested(st, sess, now)
		if opKey != "" {
			if rec, ok := st.AppliedOpIDs[opKey]; ok {
				if rec.RequestFingerprint != idempFP {
					return fmt.Errorf("IDEMPOTENCY_CONFLICT: discuss idempotency_key %q already committed with different parameters", idempKey)
				}
				if rec.ResourceID != "" {
					replayThreadID = rec.ResourceID
				}
				if rec.Status == "applied" {
					replayed = true
					return errDiscussIdempotentReplay
				}
			}
		}
		if st.ActiveAttempt != nil {
			return fmt.Errorf("%w: audit %s attempt %s", session.ErrCollabAttemptActive, sess.AuditID, st.ActiveAttempt.AttemptID)
		}
		idx := findThreadIdxByID(st.Threads, threadID)
		if idx < 0 {
			return fmt.Errorf("discussion thread %q not found in audit %s", threadID, sess.AuditID)
		}
		th := &st.Threads[idx]
		sum := collab.BuildThreadSummary(*th, st.Proposals, st.Evidence, now)
		th.Summary = &sum
		th.UpdatedAt = now
		if opKey != "" {
			if st.AppliedOpIDs == nil {
				st.AppliedOpIDs = map[string]types.OpReceipt{}
			}
			st.AppliedOpIDs[opKey] = types.OpReceipt{
				Key:                opKey,
				RequestFingerprint: idempFP,
				ResourceID:         th.ID,
				Round:              th.CurrentRound,
				Status:             "applied",
				RecordedAt:         now,
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, errDiscussIdempotentReplay) {
			cur, lerr := dc.collab.Load(sess.AuditID)
			if lerr != nil {
				return nil, lerr
			}
			return buildDiscussResponse(cur, replayThreadID, detailMode, replayed, nil), nil
		}
		return nil, err
	}
	return buildDiscussResponse(updated, threadID, detailMode, false, nil), nil
}

func (dc *discussionCoordinator) handlePark(
	sess *persistence.Session,
	req transport.DiscussRequest,
	idempKey, opKey, idempFP string,
	detailMode string,
) (*transport.DiscussResponse, error) {
	threadID := strings.TrimSpace(req.ThreadID)
	if threadID == "" {
		return nil, errors.New("thread_id is required for park")
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "parked by caller"
	}

	var replayed bool
	replayThreadID := threadID
	updated, err := dc.collab.UpdateTx(sess.AuditID, func(st *persistence.CollabState) error {
		if err := ensureLiveSessionInStore(dc.store, sess.AuditID); err != nil {
			return err
		}
		now := time.Now().UTC()
		ensureCollabInitializedAndIngested(st, sess, now)
		if opKey != "" {
			if rec, ok := st.AppliedOpIDs[opKey]; ok {
				if rec.RequestFingerprint != idempFP {
					return fmt.Errorf("IDEMPOTENCY_CONFLICT: discuss idempotency_key %q already committed with different parameters", idempKey)
				}
				if rec.ResourceID != "" {
					replayThreadID = rec.ResourceID
				}
				if rec.Status == "applied" {
					replayed = true
					return errDiscussIdempotentReplay
				}
			}
		}
		if st.ActiveAttempt != nil {
			return fmt.Errorf("%w: audit %s attempt %s", session.ErrCollabAttemptActive, sess.AuditID, st.ActiveAttempt.AttemptID)
		}
		idx := findThreadIdxByID(st.Threads, threadID)
		if idx < 0 {
			return fmt.Errorf("discussion thread %q not found in audit %s", threadID, sess.AuditID)
		}
		th := &st.Threads[idx]
		if th.Status == types.ThreadDecided {
			return fmt.Errorf("thread %s is already decided and cannot be parked", threadID)
		}
		if err := collab.ValidateTransition(st.CollaborationState, types.CollabUnresolved); err != nil {
			return err
		}

		th.Status = types.ThreadUnresolved
		th.UnresolvedReason = reason
		th.Messages = append(th.Messages, types.DiscussionMessage{
			ID:         collab.NewMessageID(),
			ThreadID:   th.ID,
			Sequence:   len(th.Messages) + 1,
			Round:      th.CurrentRound,
			Author:     "primary",
			AuthorType: "primary",
			Stance:     types.StancePark,
			Content:    reason,
			CreatedAt:  now,
		})
		sum := collab.BuildThreadSummary(*th, st.Proposals, st.Evidence, now)
		th.Summary = &sum
		th.UpdatedAt = now

		st.CollaborationState = types.CollabUnresolved
		st.UnresolvedReason = reason
		st.PendingDecisionThreadIDs = removeString(st.PendingDecisionThreadIDs, th.ID)

		if opKey != "" {
			if st.AppliedOpIDs == nil {
				st.AppliedOpIDs = map[string]types.OpReceipt{}
			}
			st.AppliedOpIDs[opKey] = types.OpReceipt{
				Key:                opKey,
				RequestFingerprint: idempFP,
				ResourceID:         th.ID,
				Round:              th.CurrentRound,
				Status:             "applied",
				RecordedAt:         now,
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, errDiscussIdempotentReplay) {
			cur, lerr := dc.collab.Load(sess.AuditID)
			if lerr != nil {
				return nil, lerr
			}
			return buildDiscussResponse(cur, replayThreadID, detailMode, replayed, nil), nil
		}
		return nil, err
	}
	return buildDiscussResponse(updated, threadID, detailMode, false, nil), nil
}

func selectRebuttalReviewers(
	explicitTargets []string,
	th types.DiscussionThread,
	enrichments map[string]types.FindingEnrichment,
	sess *persistence.Session,
	nextRound int,
) []string {
	if len(explicitTargets) > 0 {
		return slices.Clone(explicitTargets)
	}
	findingAuthors := make([]string, 0, len(th.FindingIDs))
	authorSet := map[string]bool{}
	for _, fid := range th.FindingIDs {
		if enr, ok := enrichments[fid]; ok {
			if a := strings.TrimSpace(enr.Lineage.ReviewerAlias); a != "" && !authorSet[a] {
				authorSet[a] = true
				findingAuthors = append(findingAuthors, a)
			}
		}
	}
	if nextRound == 4 && len(th.Participants) > 1 && len(findingAuthors) == 1 {
		var peers []string
		for _, p := range th.Participants {
			if !authorSet[p] {
				peers = append(peers, p)
			}
		}
		if len(peers) > 0 {
			return peers
		}
	}
	if len(findingAuthors) > 0 {
		var ordered []string
		for _, p := range th.Participants {
			if authorSet[p] {
				ordered = append(ordered, p)
			}
		}
		for _, a := range findingAuthors {
			if !slices.Contains(ordered, a) {
				ordered = append(ordered, a)
			}
		}
		if len(ordered) > 0 {
			return ordered
		}
	}
	if len(th.Participants) > 0 {
		return slices.Clone(th.Participants)
	}
	if sess != nil {
		return slices.Clone(sess.ReviewerOrder)
	}
	return nil
}

func (dc *discussionCoordinator) resolveModelForAlias(sess *persistence.Session, alias string) (types.ModelConfig, error) {
	if sess != nil && sess.Reviewers != nil {
		if st := sess.Reviewers[alias]; st != nil && st.Model.Alias != "" {
			return st.Model, nil
		}
	}
	if dc.cfg != nil {
		for _, m := range dc.cfg.Models {
			if m.Alias == alias {
				return m, nil
			}
		}
	}
	return types.ModelConfig{}, fmt.Errorf("missing model configuration for reviewer %q", alias)
}

func (dc *discussionCoordinator) runReviewerRebuttalTurn(
	ctx context.Context,
	sess *persistence.Session,
	threadID string,
	explicitTargets []string,
	verifyCommands []string,
	idempKey, opKey, idempFP string,
	detailMode string,
	onProgress engine.ProgressCallback,
) (*transport.DiscussResponse, error) {
	// Pre-validate transition & current round before claiming active slot.
	preCS, err := dc.collab.Load(sess.AuditID)
	if err != nil {
		return nil, err
	}
	if err := collab.ValidateTransition(preCS.CollaborationState, types.CollabDiscussionActive); err != nil {
		return nil, err
	}
	preIdx := findThreadIdxByID(preCS.Threads, threadID)
	if preIdx < 0 {
		return nil, fmt.Errorf("discussion thread %q not found in audit %s", threadID, sess.AuditID)
	}
	preTh := preCS.Threads[preIdx]
	maxRounds := preTh.MaxRounds
	if maxRounds <= 0 {
		maxRounds = collab.DefaultMaxDiscussionRounds
	}
	if preTh.CurrentRound >= maxRounds {
		return dc.runInternalVerifierAndFinalize(ctx, sess, threadID, verifyCommands, idempKey, opKey, idempFP, detailMode)
	}

	ws := session.ResolveSessionWorkspace(sess)
	disableCommands := isEffectiveReadOnlyAutonomy(dc.cfg, sess)
	sb, _, trustWarnings, err := buildWorkspaceSandboxWithOptions(ws, sess.AuditType, dc.cfg, disableCommands)
	if err != nil {
		return nil, err
	}

	claimedCS, attemptID, err := claimCollabAttemptIfLive(dc.store, dc.collab, sess.AuditID, types.CollabAttemptDiscuss, threadID, "", types.CollabDiscussionActive)
	if err != nil {
		return nil, err
	}
	turnCtx, turnCancel := context.WithCancel(ctx)
	doneCh := dc.registerActiveExec(sess.AuditID, attemptID, turnCancel)
	released := false
	defer func() {
		dc.unregisterActiveExec(sess.AuditID, attemptID, doneCh)
		turnCancel()
		if !released {
			_, _ = dc.collab.ReleaseCollabAttempt(sess.AuditID, attemptID, "failed", "aborted before completion", func(st *persistence.CollabState) error {
				if collab.ValidateTransition(st.CollaborationState, types.CollabFailed) == nil {
					st.CollaborationState = types.CollabFailed
				}
				return nil
			})
		}
	}()

	thIdx := findThreadIdxByID(claimedCS.Threads, threadID)
	if thIdx < 0 {
		return nil, fmt.Errorf("discussion thread %q disappeared after claim", threadID)
	}
	th := claimedCS.Threads[thIdx]
	nextRound := th.CurrentRound + 1
	targets := selectRebuttalReviewers(explicitTargets, th, claimedCS.Enrichments, sess, nextRound)
	if len(targets) == 0 {
		return nil, fmt.Errorf("no target reviewers available for thread %s", threadID)
	}

	// Build Round 4 compact prompt cleanly by refreshing summary from current thread state.
	promptThread := th
	if nextRound == 4 {
		promptThread.Summary = nil
	}

	var targetLocations []string
	for _, fid := range th.FindingIDs {
		if enr, ok := claimedCS.Enrichments[fid]; ok && strings.TrimSpace(enr.Lineage.ClaimLocation) != "" {
			targetLocations = append(targetLocations, enr.Lineage.ClaimLocation)
		}
	}

	assignedRoles := map[string]types.ReviewerRoleSpec{}
	if len(sess.Request.Roles) > 0 {
		if roleSpecs, rerr := roles.ValidateRoleIDs(sess.Request.Roles); rerr == nil && len(roleSpecs) > 0 {
			assignedRoles = roles.AssignRolesToReviewers(sess.ReviewerOrder, roleSpecs)
		}
	}

	costLedger := newAuditCostLedger(dc.collab, sess.AuditID, 0, sess.Request.CostBudgetUSD, true)
	egressPolicy := config.ResolveProjectEgressPolicy(dc.cfg, sb.Root())
	maxTurns := resolveEffectiveMaxTurns(dc.cfg, sess.AuditType, true, sess.Request.MaxTurns)
	if maxTurns < 3 {
		maxTurns = 3
	}

	type debateExecResult struct {
		alias   string
		roleID  string
		turn    *collab.DebateTurnOutput
		outcome engine.RoundOutcome
		err     error
	}
	type debateTurnKey struct {
		candidate int
		turn      int
	}

	results := make([]debateExecResult, len(targets))
	var wg sync.WaitGroup
	for i, alias := range targets {
		wg.Add(1)
		go func(idx int, revAlias string) {
			defer wg.Done()
			targetModel, merr := dc.resolveModelForAlias(sess, revAlias)
			if merr != nil {
				results[idx] = debateExecResult{alias: revAlias, err: merr}
				return
			}
			eng, eerr := resolveReviewerEngine(dc.cfg, dc.engines, targetModel)
			if eerr != nil {
				results[idx] = debateExecResult{alias: revAlias, err: eerr}
				return
			}

			var fallbacks []types.ModelConfig
			allowFailover := !sess.ExplicitTargets
			if allowFailover {
				fallbacks = config.FallbackCandidates(dc.cfg, targetModel, sess.HostFamily, sess.Request.TargetFamilies, sess.Request.AllowSameFamily, sess.ReviewerOrder)
			}

			roleID := ""
			roleSection := ""
			if spec, ok := assignedRoles[revAlias]; ok {
				roleID = string(spec.ID)
				roleSection = roles.RenderRolePromptSection(spec)
			}
			sysPrompt := collab.BuildDebateSystemPrompt(roleSection)
			userPrompt := collab.BuildDebateUserPrompt(promptThread, claimedCS.Enrichments, claimedCS.Proposals, claimedCS.Evidence, revAlias, nextRound)

			var revTargetLocations []string
			for _, fid := range th.FindingIDs {
				if enr, ok := claimedCS.Enrichments[fid]; ok && enr.Lineage.ReviewerAlias == revAlias && strings.TrimSpace(enr.Lineage.ClaimLocation) != "" {
					revTargetLocations = append(revTargetLocations, enr.Lineage.ClaimLocation)
				}
			}
			if len(revTargetLocations) == 0 {
				revTargetLocations = targetLocations
			}

			var valMu sync.Mutex
			parseRetries := map[int]int{}
			rule1Retried := map[int]bool{}
			acceptedTurns := map[debateTurnKey]*collab.DebateTurnOutput{}

			out, rerr := eng.RunRound(turnCtx, engine.RoundRequest{
				AuditID:          sess.AuditID,
				AttemptID:        attemptID,
				Round:            nextRound,
				ReviewerAlias:    revAlias,
				AuditType:        sess.AuditType,
				DeliveryMode:     sess.DeliveryMode,
				Target:           targetModel,
				FallbackTargets:  fallbacks,
				AllowFailover:    allowFailover,
				Sandbox:          sb,
				SystemPrompt:     sysPrompt,
				UserPrompt:       userPrompt,
				ColdStart:        true,
				MaxTurns:         maxTurns,
				SoftContextBytes: dc.cfg.Defaults.SoftContextBytes,
				HardContextBytes: dc.cfg.Defaults.HardContextBytes,
				EgressPolicy:     egressPolicy,
				CostLedger:       costLedger,
				Validator: func(in engine.TurnValidationInput) engine.TurnValidationResult {
					parsed, perr := collab.ParseDebateTurnOutput(in.RawAssistantText)
					if perr != nil {
						valMu.Lock()
						retries := parseRetries[in.CandidateIndex]
						if retries < 1 && in.Turn < in.MaxTurns {
							parseRetries[in.CandidateIndex] = retries + 1
							valMu.Unlock()
							return engine.TurnValidationResult{
								Accepted:    false,
								RetryPrompt: fmt.Sprintf("Your response could not be parsed as a valid DebateTurnOutput JSON (%v). Emit ONLY a single valid JSON object matching the DebateTurnOutput schema now.", perr),
							}
						}
						valMu.Unlock()
						return engine.TurnValidationResult{
							FatalErr: fmt.Errorf("failed to parse DebateTurnOutput after turn %d: %w", in.Turn, perr),
						}
					}

					effectiveRule1Locs := selectTargetedRule1LocationsForTurn(revAlias, th, claimedCS.Enrichments, parsed, revTargetLocations)
					allowed, rule1Note := collab.EnforceWithdrawalFreshEvidence(parsed, effectiveRule1Locs, in.Evidence)
					if !allowed {
						valMu.Lock()
						retried := rule1Retried[in.CandidateIndex]
						if !retried && in.Turn < in.MaxTurns {
							rule1Retried[in.CandidateIndex] = true
							valMu.Unlock()
							return engine.TurnValidationResult{
								Accepted:            false,
								AllowRule1ReadTools: true,
								RetryPrompt:         rule1Note + ". Call read_file or git_diff on the cited file range(s) now to verify directly, then re-emit DebateTurnOutput JSON.",
							}
						}
						valMu.Unlock()
						return engine.TurnValidationResult{
							FatalErr: errors.New(rule1Note),
						}
					}

					valMu.Lock()
					acceptedTurns[debateTurnKey{candidate: in.CandidateIndex, turn: in.Turn}] = parsed
					valMu.Unlock()
					return engine.TurnValidationResult{Accepted: true}
				},
				IsCancelled: func() bool {
					return turnCtx.Err() != nil || dc.store.IsCancelRequestedForAttempt(sess.AuditID, attemptID)
				},
			}, onProgress)

			var accepted *collab.DebateTurnOutput
			if rerr == nil {
				valMu.Lock()
				accepted = acceptedTurns[debateTurnKey{candidate: out.WinningCandidateIndex, turn: out.FinalTurn}]
				valMu.Unlock()
				if accepted == nil {
					rerr = fmt.Errorf("missing authoritative DebateTurnOutput validation for reviewer %s (candidate=%d turn=%d)", revAlias, out.WinningCandidateIndex, out.FinalTurn)
				}
			}
			results[idx] = debateExecResult{
				alias:   revAlias,
				roleID:  roleID,
				turn:    accepted,
				outcome: out,
				err:     rerr,
			}
		}(i, alias)
	}
	wg.Wait()

	if turnCtx.Err() != nil {
		released = true
		_, _ = dc.collab.ReleaseCollabAttempt(sess.AuditID, attemptID, "cancelled", "cancelled by user", func(st *persistence.CollabState) error {
			if collab.ValidateTransition(st.CollaborationState, types.CollabCancelled) == nil {
				st.CollaborationState = types.CollabCancelled
			}
			return nil
		})
		return nil, turnCtx.Err()
	}

	var succeeded []debateExecResult
	var warnings []string
	warnings = append(warnings, trustWarnings...)
	var firstErr error
	for _, r := range results {
		warnings = appendUniqueWarnings(warnings, r.outcome.Warnings...)
		if r.err != nil {
			if firstErr == nil {
				firstErr = r.err
			}
			warnings = appendUniqueWarnings(warnings, fmt.Sprintf("reviewer %s debate turn failed: %v", r.alias, r.err))
			continue
		}
		succeeded = append(succeeded, r)
	}

	if len(succeeded) == 0 {
		released = true
		errMsg := "all targeted reviewers failed during debate turn"
		if firstErr != nil {
			errMsg = firstErr.Error()
		}
		_, _ = dc.collab.ReleaseCollabAttempt(sess.AuditID, attemptID, "failed", errMsg, func(st *persistence.CollabState) error {
			if collab.ValidateTransition(st.CollaborationState, types.CollabFailed) == nil {
				st.CollaborationState = types.CollabFailed
			}
			return nil
		})
		return nil, firstErr
	}

	needVerifier := false
	releasedCS, relErr := dc.collab.ReleaseCollabAttempt(sess.AuditID, attemptID, "completed", "", func(st *persistence.CollabState) error {
		now := time.Now().UTC()
		if st.ActiveAttempt != nil {
			return fmt.Errorf("%w: audit %s attempt %s", session.ErrCollabAttemptActive, sess.AuditID, st.ActiveAttempt.AttemptID)
		}
		idx := findThreadIdxByID(st.Threads, threadID)
		if idx < 0 {
			return fmt.Errorf("discussion thread %q not found on release", threadID)
		}
		th := &st.Threads[idx]
		prevRound := th.CurrentRound
		th.CurrentRound = nextRound
		th.Participants = appendUniqueOrderedString(th.Participants, targets...)

		// Index existing claimed paths/files in this thread and existing evidence digests.
		knownClaimPaths := map[string]bool{}
		for _, fid := range th.FindingIDs {
			if enr, ok := st.Enrichments[fid]; ok {
				for _, af := range enr.AffectedFiles {
					knownClaimPaths[filepath.ToSlash(af)] = true
				}
			}
		}
		knownFileEv := map[string]bool{}
		knownCmdEv := map[string]bool{}
		for _, ev := range st.Evidence {
			if ev.Kind == types.EvidenceFileSpan && ev.Path != "" {
				knownFileEv[fmt.Sprintf("%s:%d-%d:%s", filepath.ToSlash(ev.Path), ev.StartLine, ev.EndLine, ev.ContentSHA256)] = true
			}
			if ev.Kind == types.EvidenceVerifyCommand && ev.CommandID != "" {
				knownCmdEv[ev.CommandID+"\x00"+ev.OutputDigest] = true
			}
		}

		openConflictSet := make(map[string]struct{}, len(th.OpenConflictIDs))
		for _, rawCID := range th.OpenConflictIDs {
			if cid := strings.TrimSpace(rawCID); cid != "" {
				openConflictSet[cid] = struct{}{}
			}
		}
		preRoundWithdrawnSet := make(map[string]struct{}, len(th.WithdrawnFindingIDs))
		for _, rawFID := range th.WithdrawnFindingIDs {
			if fid := strings.TrimSpace(rawFID); fid != "" {
				preRoundWithdrawnSet[fid] = struct{}{}
			}
		}
		roundNewWithdrawnSet := make(map[string]struct{})
		roundResolvedConflictSet := make(map[string]struct{})
		var roundFreshEvidence []types.EvidenceReference
		var roundProposals []types.TechnicalProposal

		addedEvidenceCount := 0
		addedProposalCount := 0
		anyConclusionChanged := false
		convergedCount := 0

		for _, r := range succeeded {
			var msgEvIDs []string
			var msgPropIDs []string
			var msgFreshEvidence []types.EvidenceReference
			var msgProposals []types.TechnicalProposal

			for _, cmd := range r.outcome.ExecutedCmds {
				outDigest := types.SHA256Hex([]byte(cmd.Output))
				ck := cmd.CommandID + "\x00" + outDigest
				if knownCmdEv[ck] {
					continue
				}
				knownCmdEv[ck] = true
				exitCode := cmd.ExitCode
				ev := types.EvidenceReference{
					ID:             collab.NewEvidenceID(),
					Kind:           types.EvidenceVerifyCommand,
					FindingIDs:     slices.Clone(th.FindingIDs),
					CommandID:      cmd.CommandID,
					Command:        slices.Clone(cmd.Command),
					ExitCode:       &exitCode,
					OutputDigest:   outDigest,
					Summary:        fmt.Sprintf("command %s executed (exit_code=%d)", cmd.CommandID, exitCode),
					ServerObserved: true,
					CreatedBy:      r.alias,
					CreatedAt:      now,
				}
				st.Evidence = append(st.Evidence, ev)
				msgEvIDs = append(msgEvIDs, ev.ID)
				msgFreshEvidence = append(msgFreshEvidence, ev)
				roundFreshEvidence = append(roundFreshEvidence, ev)
				addedEvidenceCount++
			}

			for _, fe := range r.outcome.InspectedEvidence {
				if fe.Path == "" {
					continue
				}
				normPath := filepath.ToSlash(fe.Path)
				sha := fe.SourceContentSHA256
				if sha == "" {
					sha = fe.ContentSHA256
				}
				fk := fmt.Sprintf("%s:%d-%d:%s", normPath, fe.StartLine, fe.EndLine, sha)
				if knownFileEv[fk] {
					continue
				}
				// Record server-observed file evidence when it is a novel path outside already-claimed files
				// or when the reviewer explicitly verifies/revises/withdraws with fresh evidence.
				isNovelPath := !knownClaimPaths[normPath]
				isPositionResolution := r.turn.Stance == types.StanceWithdraw || r.turn.Stance == types.StanceRevise || r.turn.Stance == types.StanceVerify
				if isNovelPath || isPositionResolution {
					knownFileEv[fk] = true
					ev := types.EvidenceReference{
						ID:             collab.NewEvidenceID(),
						Kind:           types.EvidenceFileSpan,
						FindingIDs:     slices.Clone(th.FindingIDs),
						Path:           normPath,
						StartLine:      fe.StartLine,
						EndLine:        fe.EndLine,
						ContentSHA256:  sha,
						Summary:        fmt.Sprintf("inspected file span %s:%d-%d", normPath, fe.StartLine, fe.EndLine),
						ServerObserved: true,
						CreatedBy:      r.alias,
						CreatedAt:      now,
					}
					st.Evidence = append(st.Evidence, ev)
					msgEvIDs = append(msgEvIDs, ev.ID)
					msgFreshEvidence = append(msgFreshEvidence, ev)
					roundFreshEvidence = append(roundFreshEvidence, ev)
					if isNovelPath {
						addedEvidenceCount++
					}
				}
			}

			if r.turn.Proposal != nil {
				prop, perr := appendProposalToState(st, th.ID, r.alias, "reviewer", &transport.DiscussProposalInput{
					Title:          r.turn.Proposal.Title,
					Summary:        r.turn.Proposal.Summary,
					Approach:       r.turn.Proposal.Approach,
					Tradeoffs:      r.turn.Proposal.Tradeoffs,
					Risks:          r.turn.Proposal.Risks,
					EffortEstimate: r.turn.Proposal.EffortEstimate,
					AffectedFiles:  r.turn.Proposal.AffectedFiles,
				}, msgEvIDs, now)
				if perr != nil {
					return perr
				}
				msgPropIDs = append(msgPropIDs, prop.ID)
				msgProposals = append(msgProposals, prop)
				roundProposals = append(roundProposals, prop)
				addedProposalCount++
			}

			if r.turn.ConclusionChanged || r.turn.Stance == types.StanceWithdraw || r.turn.Stance == types.StanceRevise {
				anyConclusionChanged = true
			}
			if r.turn.Stance == types.StanceWithdraw || r.turn.Stance == types.StanceRevise || (r.turn.Stance == types.StanceVerify && r.turn.ConclusionChanged) {
				convergedCount++
			}

			msgResolvedConflicts, msgWithdrawnClaims := detectResolvedConflictsForReviewer(openConflictSet, *th, st.Enrichments, r.alias, r.turn, r.outcome)
			for _, cid := range msgResolvedConflicts {
				delete(openConflictSet, cid)
				roundResolvedConflictSet[cid] = struct{}{}
			}
			var msgNovelWithdrawn []string
			for _, cid := range msgWithdrawnClaims {
				if _, already := preRoundWithdrawnSet[cid]; !already {
					if _, seenThisRound := roundNewWithdrawnSet[cid]; !seenThisRound {
						roundNewWithdrawnSet[cid] = struct{}{}
						msgNovelWithdrawn = append(msgNovelWithdrawn, cid)
					}
				}
			}
			if len(msgWithdrawnClaims) > 0 {
				th.WithdrawnFindingIDs = mergeSortedUniqueStrings(th.WithdrawnFindingIDs, msgWithdrawnClaims)
			}
			msgNoveltyKeys := collab.ComputeDebateRoundNoveltyKeys(msgFreshEvidence, msgProposals, msgResolvedConflicts)
			if len(msgNovelWithdrawn) > 0 {
				withdrawnKeys := make([]string, 0, len(msgNovelWithdrawn))
				for _, cid := range msgNovelWithdrawn {
					withdrawnKeys = append(withdrawnKeys, "withdrawn:"+cid)
				}
				msgNoveltyKeys = mergeSortedUniqueStrings(msgNoveltyKeys, withdrawnKeys)
			}

			th.Messages = append(th.Messages, types.DiscussionMessage{
				ID:                  collab.NewMessageID(),
				ThreadID:            th.ID,
				Sequence:            len(th.Messages) + 1,
				Round:               nextRound,
				Author:              r.alias,
				AuthorType:          "reviewer",
				RoleID:              r.roleID,
				Stance:              r.turn.Stance,
				Content:             r.turn.Content,
				EvidenceRefs:        msgEvIDs,
				ProposalIDs:         msgPropIDs,
				ConclusionChanged:   r.turn.ConclusionChanged,
				NoveltyKeys:         msgNoveltyKeys,
				ResolvedConflictIDs: msgResolvedConflicts,
				CreatedAt:           now,
			})
		}

		priorOrWithdrawn := collectPriorResolvedConflictIDs(*th)
		allConflictNodes := mergeSortedUniqueStrings(th.FindingIDs, th.OpenConflictIDs)
		for cid := range openConflictSet {
			if isConflictResolvedByRejection(cid, allConflictNodes, priorOrWithdrawn, st.Enrichments) {
				delete(openConflictSet, cid)
				roundResolvedConflictSet[cid] = struct{}{}
			}
		}
		remainingOpenConflictIDs := sortedSetKeys(openConflictSet)
		roundResolvedConflictIDs := sortedSetKeys(roundResolvedConflictSet)
		roundKeys := collab.ComputeDebateRoundNoveltyKeys(roundFreshEvidence, roundProposals, roundResolvedConflictIDs)
		if len(roundNewWithdrawnSet) > 0 {
			withdrawnKeys := make([]string, 0, len(roundNewWithdrawnSet))
			for cid := range roundNewWithdrawnSet {
				withdrawnKeys = append(withdrawnKeys, "withdrawn:"+cid)
			}
			roundKeys = mergeSortedUniqueStrings(roundKeys, withdrawnKeys)
		}

		seenPreRound := make(map[string]struct{}, len(th.SeenNoveltyKeys))
		for _, k := range th.SeenNoveltyKeys {
			if trimmed := strings.TrimSpace(k); trimmed != "" {
				seenPreRound[trimmed] = struct{}{}
			}
		}
		var pendingPrimaryKeys []string
		for _, m := range th.Messages {
			if m.Round != prevRound || m.AuthorType != "primary" {
				continue
			}
			pendingPrimaryKeys = append(pendingPrimaryKeys, m.NoveltyKeys...)
			if len(m.ProposalIDs) > 0 {
				hasUnseenPrimaryKey := false
				for _, k := range m.NoveltyKeys {
					trimmed := strings.TrimSpace(k)
					if trimmed != "" {
						if _, seen := seenPreRound[trimmed]; !seen {
							hasUnseenPrimaryKey = true
							break
						}
					}
				}
				if hasUnseenPrimaryKey {
					addedProposalCount += len(m.ProposalIDs)
				}
			}
		}
		if len(pendingPrimaryKeys) > 0 {
			roundKeys = mergeSortedUniqueStrings(roundKeys, pendingPrimaryKeys)
		}

		allConverged := convergedCount == len(succeeded) && len(remainingOpenConflictIDs) == 0
		// Evaluate zero-novelty stopping ONCE against pre-round SeenNoveltyKeys BEFORE the
		// allConverged shortcut (and even at MaxRounds or with empty proposal approaches), so
		// conflict-free all-REVISE turns without novel keys still set ZeroNoveltyRounds >= 1
		// and StopReason = "zero_novelty_converged".
		_, noveltyStopped, stopStatus, _ := collab.EvaluateDebateNoveltyStop(th, roundKeys, remainingOpenConflictIDs)
		if noveltyStopped {
			needVerifier = false
			if stopStatus == types.ThreadConverged {
				th.StagnantTurns = 0
			}
			if err := applyDebateNoveltyStopOutcome(st, th, stopStatus, now); err != nil {
				return err
			}
			recordDiscussReceipt(st, opKey, idempFP, th.ID, th.CurrentRound, "applied", now)
		} else if allConverged {
			th.Status = types.ThreadConverged
			th.StagnantTurns = 0
			th.ZeroNoveltyRounds = 0
			th.OpenConflictIDs = nil
			sum := collab.BuildThreadSummary(*th, st.Proposals, st.Evidence, now)
			th.Summary = &sum
			if err := collab.ValidateTransition(st.CollaborationState, types.CollabDecisionPending); err != nil {
				return err
			}
			st.CollaborationState = types.CollabDecisionPending
			st.PendingDecisionThreadIDs = appendUniqueOrderedString(st.PendingDecisionThreadIDs, th.ID)
			recordDiscussReceipt(st, opKey, idempFP, th.ID, th.CurrentRound, "applied", now)
		} else {
			th.OpenConflictIDs = remainingOpenConflictIDs
			stalled := collab.UpdateStalemateCounter(th, addedEvidenceCount, addedProposalCount, anyConclusionChanged)
			if stalled {
				th.Status = types.ThreadStalled
			}
			maxR := th.MaxRounds
			if maxR <= 0 {
				maxR = collab.DefaultMaxDiscussionRounds
			}
			needVerifier = stalled || th.CurrentRound >= maxR
			if !needVerifier {
				recordDiscussReceipt(st, opKey, idempFP, th.ID, th.CurrentRound, "applied", now)
			}
		}
		th.UpdatedAt = now
		return nil
	})
	released = true
	if relErr != nil {
		return nil, relErr
	}

	if needVerifier {
		resp, verr := dc.runInternalVerifierAndFinalize(ctx, sess, threadID, verifyCommands, idempKey, opKey, idempFP, detailMode)
		if verr != nil {
			return nil, verr
		}
		resp.Warnings = appendUniqueWarnings(resp.Warnings, warnings...)
		return resp, nil
	}
	return buildDiscussResponse(releasedCS, threadID, detailMode, false, warnings), nil
}

func (dc *discussionCoordinator) runInternalVerifierAndFinalize(
	ctx context.Context,
	sess *persistence.Session,
	threadID string,
	verifyCommands []string,
	idempKey, opKey, idempFP string,
	detailMode string,
) (*transport.DiscussResponse, error) {
	preCS, err := dc.collab.Load(sess.AuditID)
	if err != nil {
		return nil, err
	}
	if err := collab.ValidateTransition(preCS.CollaborationState, types.CollabVerificationRunning); err != nil {
		return nil, err
	}

	ws := session.ResolveSessionWorkspace(sess)
	disableCommands := isEffectiveReadOnlyAutonomy(dc.cfg, sess)
	if disableCommands && hasNonEmptyStrings(verifyCommands) {
		return nil, fmt.Errorf("verify_discuss verification refused: live workspace verify_commands are disabled in read-only (%s) autonomy mode", config.AutonomyModeAdvisory)
	}
	sb, trustedCmds, trustWarnings, err := buildWorkspaceSandboxWithOptions(ws, sess.AuditType, dc.cfg, disableCommands)
	if err != nil {
		return nil, err
	}

	claimedCS, valAttemptID, err := claimCollabAttemptIfLive(dc.store, dc.collab, sess.AuditID, types.CollabAttemptValidate, threadID, "", types.CollabVerificationRunning)
	if err != nil {
		return nil, err
	}
	verifyCtx, verifyCancel := context.WithCancel(ctx)
	doneCh := dc.registerActiveExec(sess.AuditID, valAttemptID, verifyCancel)
	released := false
	defer func() {
		dc.unregisterActiveExec(sess.AuditID, valAttemptID, doneCh)
		verifyCancel()
		if !released {
			_, _ = dc.collab.ReleaseCollabAttempt(sess.AuditID, valAttemptID, "failed", "verification aborted", func(st *persistence.CollabState) error {
				if collab.ValidateTransition(st.CollaborationState, types.CollabFailed) == nil {
					st.CollaborationState = types.CollabFailed
				}
				return nil
			})
		}
	}()

	thIdx := findThreadIdxByID(claimedCS.Threads, threadID)
	if thIdx < 0 {
		return nil, fmt.Errorf("discussion thread %q not found for verification", threadID)
	}
	th := claimedCS.Threads[thIdx]

	snapshotSHA := ""
	if sb != nil {
		gitCtx := sb.CollectTrustedGitContext(verifyCtx, sess.Request.DiffBase, sess.DeliveryMode)
		if gitCtx.Available && gitCtx.HeadFullSHA != "" {
			snapshotSHA = gitCtx.HeadFullSHA
		}
	}

	now := time.Now().UTC()
	verifyRes := collab.VerifyEvidenceRefs(verifyCtx, collab.VerifyRequest{
		Sandbox:         sb,
		SnapshotSHA:     snapshotSHA,
		FindingIDs:      slices.Clone(th.FindingIDs),
		Enrichments:     claimedCS.Enrichments,
		TrustedCommands: trustedCmds,
		CommandIDs:      slices.Clone(verifyCommands),
		CreatedBy:       "internal-verifier",
		Now:             now,
	})

	if verifyCtx.Err() != nil {
		released = true
		_, _ = dc.collab.ReleaseCollabAttempt(sess.AuditID, valAttemptID, "cancelled", "cancelled by user", func(st *persistence.CollabState) error {
			if collab.ValidateTransition(st.CollaborationState, types.CollabCancelled) == nil {
				st.CollaborationState = types.CollabCancelled
			}
			return nil
		})
		return nil, verifyCtx.Err()
	}

	warnings := append([]string{}, trustWarnings...)
	warnings = appendUniqueWarnings(warnings, verifyRes.Warnings...)

	finalizedCS, relErr := dc.collab.ReleaseCollabAttempt(sess.AuditID, valAttemptID, "completed", "", func(st *persistence.CollabState) error {
		commitNow := time.Now().UTC()
		if st.Enrichments == nil {
			st.Enrichments = map[string]types.FindingEnrichment{}
		}
		for cid, updatedEnr := range verifyRes.UpdatedEnrichments {
			st.Enrichments[cid] = updatedEnr
		}
		st.Evidence = append(st.Evidence, verifyRes.NewEvidence...)
		var latestSynth *types.SynthesizedReport
		if sess != nil {
			latestSynth = sess.LatestReport
		}
		collab.RefreshFindingEpistemicTiers(st.Enrichments, st.Evidence, latestSynth)

		if st.ActiveAttempt != nil {
			return fmt.Errorf("%w: audit %s attempt %s", session.ErrCollabAttemptActive, sess.AuditID, st.ActiveAttempt.AttemptID)
		}
		idx := findThreadIdxByID(st.Threads, threadID)
		if idx < 0 {
			return fmt.Errorf("discussion thread %q not found on verification release", threadID)
		}
		curTh := &st.Threads[idx]

		var newEvIDs []string
		for _, ev := range verifyRes.NewEvidence {
			newEvIDs = append(newEvIDs, ev.ID)
		}
		verifierResolvedConflicts, remainingOpenConflicts := resolveVerifiedConflicts(curTh.OpenConflictIDs, curTh.FindingIDs, collectPriorResolvedConflictIDs(*curTh), st.Enrichments)
		verifierRoundKeys := collab.ComputeDebateRoundNoveltyKeys(verifyRes.NewEvidence, nil, verifierResolvedConflicts)
		curTh.OpenConflictIDs = remainingOpenConflicts

		nextState, unresolvedReason := collab.EvaluateStalledOutcome(curTh.FindingIDs, st.Enrichments, st.Evidence)
		if nextState == types.CollabDecisionPending {
			if err := collab.ValidateTransition(st.CollaborationState, types.CollabDecisionPending); err != nil {
				return err
			}
			st.CollaborationState = types.CollabDecisionPending
			st.UnresolvedReason = ""
			st.PendingDecisionThreadIDs = appendUniqueOrderedString(st.PendingDecisionThreadIDs, curTh.ID)
			curTh.Messages = append(curTh.Messages, types.DiscussionMessage{
				ID:                  collab.NewMessageID(),
				ThreadID:            curTh.ID,
				Sequence:            len(curTh.Messages) + 1,
				Round:               curTh.CurrentRound,
				Author:              "internal-verifier",
				AuthorType:          "verifier",
				Stance:              types.StanceVerify,
				Content:             fmt.Sprintf("Server-side verification completed with %d verified evidence record(s); ready for decision.", len(verifyRes.NewEvidence)),
				EvidenceRefs:        newEvIDs,
				NoveltyKeys:         verifierRoundKeys,
				ResolvedConflictIDs: verifierResolvedConflicts,
				CreatedAt:           commitNow,
			})
			if curTh.Status == types.ThreadOpen {
				_, stopped, stopStatus, _ := collab.EvaluateDebateNoveltyStop(curTh, verifierRoundKeys, remainingOpenConflicts)
				if stopped && stopStatus == types.ThreadStalled {
					if err := collab.ValidateTransition(st.CollaborationState, types.CollabUnresolved); err != nil {
						return err
					}
					st.CollaborationState = types.CollabUnresolved
					st.UnresolvedReason = curTh.UnresolvedReason
					st.PendingDecisionThreadIDs = removeString(st.PendingDecisionThreadIDs, curTh.ID)
				}
			}
		} else {
			if err := collab.ValidateTransition(st.CollaborationState, types.CollabDiscussionActive); err != nil {
				return err
			}
			if err := collab.ValidateTransition(types.CollabDiscussionActive, types.CollabUnresolved); err != nil {
				return err
			}
			st.CollaborationState = types.CollabUnresolved
			st.UnresolvedReason = unresolvedReason
			st.PendingDecisionThreadIDs = removeString(st.PendingDecisionThreadIDs, curTh.ID)
			curTh.Status = types.ThreadUnresolved
			curTh.UnresolvedReason = unresolvedReason
			curTh.Messages = append(curTh.Messages, types.DiscussionMessage{
				ID:                  collab.NewMessageID(),
				ThreadID:            curTh.ID,
				Sequence:            len(curTh.Messages) + 1,
				Round:               curTh.CurrentRound,
				Author:              "internal-verifier",
				AuthorType:          "verifier",
				Stance:              types.StanceVerify,
				Content:             fmt.Sprintf("Server-side verification could not qualify all findings (%s).", unresolvedReason),
				EvidenceRefs:        newEvIDs,
				NoveltyKeys:         verifierRoundKeys,
				ResolvedConflictIDs: verifierResolvedConflicts,
				CreatedAt:           commitNow,
			})
		}

		sum := collab.BuildThreadSummary(*curTh, st.Proposals, st.Evidence, commitNow)
		curTh.Summary = &sum
		curTh.UpdatedAt = commitNow

		recordDiscussReceipt(st, opKey, idempFP, curTh.ID, curTh.CurrentRound, "applied", commitNow)
		return nil
	})
	released = true
	if relErr != nil {
		return nil, relErr
	}
	return buildDiscussResponse(finalizedCS, threadID, detailMode, false, warnings), nil
}

func hasNonEmptyStrings(items []string) bool {
	for _, s := range items {
		if strings.TrimSpace(s) != "" {
			return true
		}
	}
	return false
}
