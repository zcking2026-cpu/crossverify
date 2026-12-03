package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/gate"
	"crossverify/internal/pathutil"
	"crossverify/internal/persistence"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

type modelExecResult struct {
	alias         string
	origBaseline  string
	priorFindings []types.Finding
	priorFailed   []types.ExecutedCommandResult
	outcome       engine.RoundOutcome
	err           error
}

type preparedReviewerResult struct {
	model                   types.ModelConfig
	latestResult            *types.RoundResult
	latestVerdict           types.Verdict
	transcript              []byte
	dialect                 string
	turnsUsed               int
	toolCalls               []types.ToolCallRecord
	requestedHostCmds       []string
	evaluatedCodeRevHash    string
	evaluatedArtifactHashes map[string]string
	evaluatedCandidateHash  string
	evaluatedCitedHashes    map[string]string
	verifiedStage1Citations []types.VerifiedStage1Citation
	evaluatedWorktreeHashes map[string]string
	lastTelemetry           types.RoundTelemetry
}

type roundDispatcher struct {
	cfg                   *config.Config
	store                 *session.Store
	engines               *engine.Registry
	locks                 *session.KeyedMutex
	jobs                  *jobManager
	onPostRoundValidation func(auditID string)
}

func newRoundDispatcher(
	cfg *config.Config,
	store *session.Store,
	engines *engine.Registry,
	locks *session.KeyedMutex,
	jobs *jobManager,
	onPostRoundValidation func(auditID string),
) *roundDispatcher {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	if locks == nil {
		locks = session.NewKeyedMutex()
	}
	if jobs == nil {
		jobs = newJobManager()
	}
	return &roundDispatcher{
		cfg:                   cfg,
		store:                 store,
		engines:               engines,
		locks:                 locks,
		jobs:                  jobs,
		onPostRoundValidation: onPostRoundValidation,
	}
}

func effectiveSubstantiveRound(nextSubstantive int, triageOnly bool) int {
	if triageOnly {
		return 0
	}
	return nextSubstantive
}

func applyReviewerPostRoundDowngrade(st *persistence.ReviewerState, substantiveRound, maxRounds int, note string) bool {
	if st == nil {
		return false
	}
	if st.LatestResult != nil {
		if st.LatestResult.Verdict == "" {
			st.LatestResult.Verdict = st.LatestVerdict
		}
		flipped := gate.ApplyPostRoundDowngrade(st.LatestResult, substantiveRound, maxRounds, note)
		if flipped {
			st.LatestVerdict = st.LatestResult.Verdict
		}
		return flipped
	}
	tmp := &types.RoundResult{Verdict: st.LatestVerdict}
	if gate.ApplyPostRoundDowngrade(tmp, substantiveRound, maxRounds, "") {
		st.LatestVerdict = tmp.Verdict
		return true
	}
	return false
}

func (d *roundDispatcher) prepareReviewerOutcome(
	r modelExecResult,
	prevSt *persistence.ReviewerState,
	auditType types.AuditType,
	maxRounds, nextSubstantive int,
	workspaceRoot string,
	opts roundLaunchOptions,
) (*preparedReviewerResult, bool) {
	// Restore baseline configured reasoning_effort so one-round overrides never leak.
	persistedModel := r.outcome.UsedModel
	persistedModel.ReasoningEffort = baselineEffortForModel(d.cfg, persistedModel, r.origBaseline)

	var reqHostCmds []string
	latestVerdict := types.VerdictFail
	if r.outcome.Eval.Result != nil {
		latestVerdict = r.outcome.Eval.Result.Verdict
		reqHostCmds = append([]string{}, r.outcome.Eval.Result.Stage2CodeAndTests.RequestedHostCommands...)
	}

	var prevArtHashes map[string]string
	var prevCited map[string]string
	if prevSt != nil {
		prevArtHashes = prevSt.EvaluatedArtifactHashes
		prevCited = prevSt.EvaluatedCitedHashes
	}

	// F-016: Record EvaluatedArtifactHashes STRICTLY when delivered FileEvidence bytes match
	// the pre-round artifact hash (preventing mid-round edit-then-revert from caching stale assessments!).
	driftedArtifact := ""
	var updatedHashes map[string]string
	if len(opts.artifactHashes) > 0 {
		updatedHashes = map[string]string{}
		for k, prevH := range prevArtHashes {
			if curH, exists := opts.artifactHashes[k]; exists && prevH == curH {
				updatedHashes[k] = prevH
			}
		}
		for k, curH := range opts.artifactHashes {
			covered, consistent := evidenceMatchesArtifactHash(r.outcome.InspectedEvidence, k, workspaceRoot, curH)
			if covered && !consistent {
				delete(updatedHashes, k)
				if driftedArtifact == "" {
					driftedArtifact = k
				}
			} else if covered && consistent {
				updatedHashes[k] = curH
			}
		}
	}

	evalCandHash := opts.candidateHash
	if auditType == types.AuditOptionSelection {
		allArtifactsVerified := driftedArtifact == "" && opts.candidateHash != ""
		if allArtifactsVerified {
			for k, curH := range opts.artifactHashes {
				if updatedHashes[k] != curH {
					allArtifactsVerified = false
					break
				}
			}
		}
		if !allArtifactsVerified {
			evalCandHash = ""
		}
	}

	anyConsumesFlip := false
	if driftedArtifact != "" {
		// F-020: Never allow findings closed against drifted mid-round artifact bytes to persist.
		reason := fmt.Sprintf("Rule 2: inspected artifact %q bytes did not match pre-round artifact hash; restored unresolved prior findings", driftedArtifact)
		if latestVerdict == types.VerdictPass || latestVerdict == types.VerdictNeedsHostEvidence {
			reason = fmt.Sprintf("Rule 2: inspected artifact %q bytes did not match pre-round artifact hash (mid-round edit or edit-then-revert); cannot PASS or cache assessment", driftedArtifact)
		}
		if rollbackRejectedSnapshot(r.outcome.Eval.Result, &latestVerdict, r.priorFindings, effectiveSubstantiveRound(nextSubstantive, opts.triageOnly), maxRounds, reason) {
			anyConsumesFlip = true
		}
	}

	// F-005: Record tool-time content fingerprints STRICTLY from FileEvidence delivered to the reviewer
	// (never re-reading post-round disk bytes at finalization). If the SAME path returned conflicting
	// content fingerprints across reads within one round, invalidate its baseline ("") so host-only
	// continuation can never carry forward stale citations across versions.
	toolTimeHashes := map[string]string{}
	conflictedPaths := map[string]bool{}
	citedSet := map[string]bool{}
	if r.outcome.CitedWorkspacePaths != nil {
		for _, p := range r.outcome.CitedWorkspacePaths {
			citedSet[p] = true
		}
	} else if r.outcome.Eval.Result != nil && len(r.outcome.Eval.Result.Stage1PlanChecks) > 0 {
		for _, p := range gate.ExtractCitedWorkspacePaths(r.outcome.Eval.Result.Stage1PlanChecks, workspaceRoot) {
			citedSet[p] = true
		}
	}
	for _, ev := range r.outcome.InspectedEvidence {
		if ev.Path == "" {
			continue
		}
		citedSet[ev.Path] = true
		h := ""
		if ev.IsDeletion {
			h = "<missing>"
		} else if ev.ContentSHA256 != "" {
			h = ev.ContentSHA256
		}
		if prev, seen := toolTimeHashes[ev.Path]; seen && prev != h {
			conflictedPaths[ev.Path] = true
			toolTimeHashes[ev.Path] = ""
		} else if !conflictedPaths[ev.Path] {
			toolTimeHashes[ev.Path] = h
		}
	}

	var citedHashes map[string]string
	if len(citedSet) > 0 {
		unchangedSet := map[string]bool{}
		for _, up := range opts.unchangedPriorBy[r.alias] {
			unchangedSet[up] = true
		}
		citedHashes = make(map[string]string, len(citedSet))
		for p := range citedSet {
			if h, ok := toolTimeHashes[p]; ok {
				citedHashes[p] = h
			} else if prevCited != nil && prevCited[p] != "" && (len(r.outcome.InspectedEvidence) == 0 || unchangedSet[p]) {
				citedHashes[p] = prevCited[p]
			} else {
				citedHashes[p] = ""
			}
		}
	}

	var nextVerified []types.VerifiedStage1Citation
	if driftedArtifact == "" && len(r.outcome.Eval.VerifiedStage1Citations) > 0 {
		prevVerifiedHash := map[string]string{}
		for _, pvc := range opts.verifiedStage1By[r.alias] {
			if pvc.Path != "" && pvc.ContentSHA256 != "" {
				prevVerifiedHash[fmt.Sprintf("%s\x00%d\x00%d", pvc.Path, pvc.StartLine, pvc.EndLine)] = pvc.ContentSHA256
			}
		}
		seenNext := map[string]bool{}
		for _, vc := range r.outcome.Eval.VerifiedStage1Citations {
			if vc.Path == "" {
				continue
			}
			k := fmt.Sprintf("%s\x00%d\x00%d", vc.Path, vc.StartLine, vc.EndLine)
			if seenNext[k] {
				continue
			}
			h := ""
			if th, ok := toolTimeHashes[vc.Path]; ok {
				h = th
			} else if ph := prevVerifiedHash[k]; ph != "" {
				h = ph
			}
			if h == "" {
				continue
			}
			seenNext[k] = true
			vc.ContentSHA256 = h
			nextVerified = append(nextVerified, vc)
		}
	}

	revTel := types.RoundTelemetry{
		DurationMs: r.outcome.DurationMs,
		Attempts:   r.outcome.Attempts,
	}
	for _, at := range r.outcome.Attempts {
		revTel.TotalUsage.Add(at.Usage)
	}

	return &preparedReviewerResult{
		model:                   persistedModel,
		latestResult:            r.outcome.Eval.Result,
		latestVerdict:           latestVerdict,
		transcript:              r.outcome.Transcript,
		dialect:                 r.outcome.Dialect,
		turnsUsed:               r.outcome.TurnsUsed,
		toolCalls:               r.outcome.ToolCalls,
		requestedHostCmds:       reqHostCmds,
		evaluatedCodeRevHash:    opts.codeRevHash,
		evaluatedArtifactHashes: updatedHashes,
		evaluatedCandidateHash:  evalCandHash,
		evaluatedCitedHashes:    citedHashes,
		verifiedStage1Citations: nextVerified,
		evaluatedWorktreeHashes: buildWorktreeStateMap(opts.gitCtx),
		lastTelemetry:           revTel,
	}, anyConsumesFlip
}

func (d *roundDispatcher) validatePostRoundCommitted(
	jobCtx context.Context,
	auditID, diffBase string,
	maxRounds, nextSubstantive int,
	sb *sandbox.Sandbox,
	results []modelExecResult,
	prep map[string]*preparedReviewerResult,
	opts roundLaunchOptions,
) (cancelled bool, consumesFlip bool) {
	needCommittedCheck := false
	for _, r := range results {
		if r.err != nil {
			continue
		}
		if pr := prep[r.alias]; pr != nil && (pr.latestVerdict == types.VerdictPass || pr.latestVerdict == types.VerdictNeedsHostEvidence || len(r.priorFindings) > 0) {
			needCommittedCheck = true
			break
		}
	}
	if !needCommittedCheck {
		return false, false
	}

	if d.onPostRoundValidation != nil {
		d.onPostRoundValidation(auditID)
	}
	postGit := sb.CollectTrustedGitContext(jobCtx, diffBase, types.DeliveryCommitted)
	if jobCtx.Err() == context.Canceled || d.store.IsCancelRequestedForAttempt(auditID, opts.attemptID) {
		return true, false
	}

	checkoutDrifted := opts.gitCtx == nil || !opts.gitCtx.Available || !opts.gitCtx.InventoryComplete ||
		!postGit.Available || !postGit.InventoryComplete || len(postGit.DirtyFiles) > 0 ||
		postGit.HeadFullSHA == "" || postGit.HeadFullSHA != opts.gitCtx.HeadFullSHA
	effSubstantive := effectiveSubstantiveRound(nextSubstantive, opts.triageOnly)

	for _, r := range results {
		if r.err != nil {
			continue
		}
		pr := prep[r.alias]
		if pr == nil || (pr.latestVerdict != types.VerdictPass && pr.latestVerdict != types.VerdictNeedsHostEvidence && len(r.priorFindings) == 0) {
			continue
		}
		reason := ""
		if checkoutDrifted {
			reason = "Rule 2: delivery_mode=committed working tree or HEAD changed during review; cannot PASS, defer, or close findings against mutated checkout"
		} else {
			for _, ev := range r.outcome.InspectedEvidence {
				if ev.Path == "" {
					continue
				}
				if ev.IsDeletion {
					exists, ok := sb.PathExistsInCommit(jobCtx, opts.gitCtx.HeadFullSHA, ev.Path)
					if !ok || exists {
						reason = fmt.Sprintf("Rule 2: delivery_mode=committed deletion evidence for %q contradicts committed HEAD %s where path still exists or could not be verified", ev.Path, opts.gitCtx.HeadSHA)
						break
					}
					continue
				}
				if !sb.MatchCommittedBlob(jobCtx, opts.gitCtx.HeadFullSHA, ev.Path, ev.ContentSHA256, ev.ContentLFSHA256) {
					reason = fmt.Sprintf("Rule 2: delivery_mode=committed inspected %q bytes did not match committed HEAD %s (uncommitted edit-then-revert or gitignored file)", ev.Path, opts.gitCtx.HeadSHA)
					break
				}
			}
		}
		if jobCtx.Err() == context.Canceled || d.store.IsCancelRequestedForAttempt(auditID, opts.attemptID) {
			return true, false
		}
		if reason != "" {
			if rollbackRejectedSnapshot(pr.latestResult, &pr.latestVerdict, r.priorFindings, effSubstantive, maxRounds, reason) {
				consumesFlip = true
			}
			pr.evaluatedCodeRevHash = ""
			pr.evaluatedCitedHashes = nil
			pr.verifiedStage1Citations = nil
		}
	}
	return false, consumesFlip
}

func (d *roundDispatcher) validatePostRoundPreCommit(
	jobCtx context.Context,
	auditID string,
	maxRounds, nextSubstantive int,
	sb *sandbox.Sandbox,
	results []modelExecResult,
	prep map[string]*preparedReviewerResult,
	opts roundLaunchOptions,
) (cancelled bool, consumesFlip bool) {
	if d.onPostRoundValidation != nil {
		d.onPostRoundValidation(auditID)
	}
	if jobCtx.Err() == context.Canceled || d.store.IsCancelRequestedForAttempt(auditID, opts.attemptID) {
		return true, false
	}

	canonicalArtifactSHAs := make(map[string]string, len(opts.artifactHashes))
	for rawArt, h := range opts.artifactHashes {
		if h == "" {
			continue
		}
		if _, rel, _, rerr := pathutil.ResolveWorkspacePath(rawArt, sb.Root(), false); rerr == nil && rel != "" {
			canonicalArtifactSHAs[rel] = h
		}
	}
	preDeletedSet := make(map[string]bool, len(opts.gitCtx.DeletedFiles))
	for _, p := range opts.gitCtx.DeletedFiles {
		preDeletedSet[p] = true
	}
	preDirtySet := make(map[string]bool, len(opts.gitCtx.DirtyFiles)+len(opts.gitCtx.FileHashes)+len(opts.gitCtx.FileContentSHAs))
	for _, p := range opts.gitCtx.DirtyFiles {
		preDirtySet[p] = true
	}
	for p := range opts.gitCtx.FileHashes {
		preDirtySet[p] = true
	}
	for p := range opts.gitCtx.FileContentSHAs {
		preDirtySet[p] = true
	}
	effSubstantive := effectiveSubstantiveRound(nextSubstantive, opts.triageOnly)

	for _, r := range results {
		if r.err != nil {
			continue
		}
		pr := prep[r.alias]
		if pr == nil || (pr.latestVerdict != types.VerdictPass && pr.latestVerdict != types.VerdictNeedsHostEvidence && len(r.priorFindings) == 0) {
			continue
		}
		reason := ""
		for _, ev := range r.outcome.InspectedEvidence {
			if ev.Path == "" {
				continue
			}
			if ev.IsDeletion {
				if _, existedDirtyOnDisk := opts.gitCtx.FileContentSHAs[ev.Path]; existedDirtyOnDisk {
					reason = fmt.Sprintf("Rule 2: delivery_mode=pre_commit deletion evidence for %q contradicts pre-round file on disk (deleted mid-round)", ev.Path)
					break
				}
				if _, existedHashOnDisk := opts.gitCtx.FileHashes[ev.Path]; existedHashOnDisk {
					reason = fmt.Sprintf("Rule 2: delivery_mode=pre_commit deletion evidence for %q contradicts pre-round working-tree entry on disk (deleted mid-round)", ev.Path)
					break
				}
				if _, existedIgnored := opts.gitCtx.IgnoredFileSHAs[ev.Path]; existedIgnored {
					reason = fmt.Sprintf("Rule 2: delivery_mode=pre_commit deletion evidence for %q contradicts pre-round gitignored file on disk (deleted mid-round)", ev.Path)
					break
				}
				if artSHA, existedArt := canonicalArtifactSHAs[ev.Path]; existedArt && artSHA != "" {
					reason = fmt.Sprintf("Rule 2: delivery_mode=pre_commit deletion evidence for %q contradicts pre-round scope artifact on disk (deleted mid-round)", ev.Path)
					break
				}
				if opts.gitCtx.IgnoredStatusFailed || opts.gitCtx.IgnoredCapExceeded || isUnderAnyDir(ev.Path, opts.gitCtx.IgnoredSkippedDirs) {
					reason = fmt.Sprintf("Rule 2: delivery_mode=pre_commit cannot verify %q was absent from pre-round ignored files", ev.Path)
					break
				}
				if preDeletedSet[ev.Path] {
					continue
				}
				if preDirtySet[ev.Path] {
					reason = fmt.Sprintf("Rule 2: delivery_mode=pre_commit deletion evidence for %q contradicts pre-round dirty working-tree file", ev.Path)
					break
				}
				if opts.gitCtx.HeadFullSHA != "" {
					exists, ok := sb.PathExistsInCommit(jobCtx, opts.gitCtx.HeadFullSHA, ev.Path)
					if !ok || exists {
						reason = fmt.Sprintf("Rule 2: delivery_mode=pre_commit deletion evidence for %q contradicts pre-round HEAD %s (transient mid-round deletion)", ev.Path, opts.gitCtx.HeadSHA)
						break
					}
				}
				continue
			}
			if preDeletedSet[ev.Path] {
				if preSHA, existedDirty := opts.gitCtx.FileContentSHAs[ev.Path]; existedDirty {
					if preSHA == "" || ev.ContentSHA256 == "" || ev.ContentSHA256 != preSHA {
						reason = fmt.Sprintf("Rule 2: delivery_mode=pre_commit inspected %q bytes did not match pre-round working-tree snapshot (mid-round edit or edit-then-revert)", ev.Path)
						break
					}
					continue
				}
				if preIgnSHA, existedIgnored := opts.gitCtx.IgnoredFileSHAs[ev.Path]; existedIgnored {
					if preIgnSHA == "" || preIgnSHA == "<nonregular>" || ev.ContentSHA256 == "" || ev.ContentSHA256 != preIgnSHA {
						reason = fmt.Sprintf("Rule 2: delivery_mode=pre_commit inspected gitignored file %q bytes did not match pre-round snapshot (mid-round edit)", ev.Path)
						break
					}
					continue
				}
				if artSHA, existedArt := canonicalArtifactSHAs[ev.Path]; existedArt && artSHA != "" {
					if ev.ContentSHA256 == "" || ev.ContentSHA256 != artSHA {
						reason = fmt.Sprintf("Rule 2: delivery_mode=pre_commit inspected scope artifact %q bytes did not match pre-round snapshot (mid-round edit)", ev.Path)
						break
					}
					continue
				}
				reason = fmt.Sprintf("Rule 2: delivery_mode=pre_commit inspected %q was deleted in pre-round snapshot (recreated mid-round)", ev.Path)
				break
			}
			if preDirtySet[ev.Path] {
				preSHA := opts.gitCtx.FileContentSHAs[ev.Path]
				if preSHA == "" || ev.ContentSHA256 == "" || ev.ContentSHA256 != preSHA {
					reason = fmt.Sprintf("Rule 2: delivery_mode=pre_commit inspected %q bytes did not match pre-round working-tree snapshot (mid-round edit or edit-then-revert)", ev.Path)
					break
				}
				continue
			}
			if opts.gitCtx.HeadFullSHA != "" {
				exists, ok := sb.PathExistsInCommit(jobCtx, opts.gitCtx.HeadFullSHA, ev.Path)
				if !ok {
					reason = fmt.Sprintf("Rule 2: delivery_mode=pre_commit could not verify %q against pre-round HEAD %s", ev.Path, opts.gitCtx.HeadSHA)
					break
				}
				if exists {
					if !sb.MatchCommittedBlob(jobCtx, opts.gitCtx.HeadFullSHA, ev.Path, ev.ContentSHA256, ev.ContentLFSHA256) {
						reason = fmt.Sprintf("Rule 2: delivery_mode=pre_commit inspected %q bytes did not match clean pre-round HEAD %s (mid-round edit or edit-then-revert)", ev.Path, opts.gitCtx.HeadSHA)
						break
					}
					continue
				}
			}
			preIgnSHA, wasIgnored := opts.gitCtx.IgnoredFileSHAs[ev.Path]
			if !wasIgnored {
				if artSHA, isArt := canonicalArtifactSHAs[ev.Path]; isArt && artSHA != "" {
					preIgnSHA = artSHA
					wasIgnored = true
				}
			}
			if !wasIgnored || preIgnSHA == "" || preIgnSHA == "<nonregular>" {
				reason = fmt.Sprintf("Rule 2: delivery_mode=pre_commit inspected %q absent from pre-round Git and ignored-file snapshots (created mid-round or uncaptured ignored file)", ev.Path)
				break
			}
			if ev.ContentSHA256 == "" || ev.ContentSHA256 != preIgnSHA {
				reason = fmt.Sprintf("Rule 2: delivery_mode=pre_commit inspected gitignored file %q bytes did not match pre-round snapshot (mid-round edit)", ev.Path)
				break
			}
		}
		if jobCtx.Err() == context.Canceled || d.store.IsCancelRequestedForAttempt(auditID, opts.attemptID) {
			return true, false
		}
		if reason != "" {
			if rollbackRejectedSnapshot(pr.latestResult, &pr.latestVerdict, r.priorFindings, effSubstantive, maxRounds, reason) {
				consumesFlip = true
			}
			pr.evaluatedCodeRevHash = ""
			pr.evaluatedCitedHashes = nil
			pr.verifiedStage1Citations = nil
		}
	}
	return false, consumesFlip
}

func (d *roundDispatcher) LaunchRound(
	sess *persistence.Session,
	sb *sandbox.Sandbox,
	aliasesToRun []string,
	sysPrompt string,
	userPromptFor func(alias string, st *persistence.ReviewerState, priorF []types.Finding, priorFailed []types.ExecutedCommandResult) string,
	hostOutputs []types.HostCommandOutput,
	inlineRev *types.InlineArtifactRev,
	commitInlineRev bool,
	coldStart bool,
	authorResp string,
	existingJob *activeJob,
	opts roundLaunchOptions,
) *activeJob {
	jobCtx, cancel := context.WithCancel(context.Background())
	job := existingJob
	if job == nil {
		job = &activeJob{
			cancel:    cancel,
			attemptID: opts.attemptID,
			done:      make(chan struct{}),
			progress:  sess.Progress,
		}
		d.jobs.Register(sess.AuditID, job)
	} else {
		job.mu.Lock()
		alreadyCancelled := job.cancelled
		if opts.attemptID != "" {
			job.attemptID = opts.attemptID
		}
		job.cancel = func() {
			job.mu.Lock()
			job.cancelled = true
			job.mu.Unlock()
			cancel()
		}
		job.progress = sess.Progress
		job.mu.Unlock()
		if alreadyCancelled {
			cancel()
		}
	}

	// Snapshot read-only session metadata before entering the background goroutine.
	auditID := sess.AuditID
	auditType := sess.AuditType
	deliveryMode := sess.DeliveryMode
	diffBase := sess.Request.DiffBase
	hostFamily := sess.HostFamily
	targetFamilies := append([]string{}, sess.Request.TargetFamilies...)
	allowSameFamily := sess.Request.AllowSameFamily
	explicitTargets := sess.ExplicitTargets
	reviewerOrder := append([]string{}, sess.ReviewerOrder...)
	maxRounds := sess.MaxRounds
	substantiveRound := sess.SubstantiveRound
	reviewersSnap := make(map[string]*persistence.ReviewerState, len(aliasesToRun))
	for _, alias := range aliasesToRun {
		reviewersSnap[alias] = sess.Reviewers[alias]
	}
	cachedLatestResults := make(map[string]*types.RoundResult, len(reviewerOrder))
	for _, alias := range reviewerOrder {
		if st := sess.Reviewers[alias]; st != nil && st.LatestResult != nil {
			cachedLatestResults[alias] = st.LatestResult
		}
	}

	go func() {
		roundStart := time.Now()
		defer func() {
			cancel()
			d.jobs.Complete(auditID, job)
			close(job.done)
		}()

		results := make([]modelExecResult, len(aliasesToRun))
		nextSubstantive := substantiveRound + 1
		if opts.triageOnly {
			nextSubstantive = substantiveRound
		}

		var wg sync.WaitGroup
		for i, alias := range aliasesToRun {
			st := reviewersSnap[alias]
			if st == nil {
				results[i] = modelExecResult{alias: alias, err: fmt.Errorf("missing reviewer state for %s", alias)}
				continue
			}
			var priorFindings []types.Finding
			if opts.priorFindingsBy != nil {
				priorFindings = append([]types.Finding{}, opts.priorFindingsBy[alias]...)
			} else if st.LatestResult != nil {
				priorFindings = append([]types.Finding{}, st.LatestResult.Findings...)
			}
			priorReqCmds := append([]string{}, st.RequestedHostCmds...)
			priorFailed := recoverFailedVerifyCmds(sess, alias, st)
			priorVerdict := st.LatestVerdict
			var priorStage1 []types.Stage1Check
			if st.LatestResult != nil {
				priorStage1 = append([]types.Stage1Check{}, st.LatestResult.Stage1PlanChecks...)
			}
			reqPathsForAlias := append([]string{}, opts.requiredPathsBy[alias]...)
			unchangedForAlias := append([]string{}, opts.unchangedPriorBy[alias]...)
			unchangedKnown := opts.unchangedKnownBy != nil && opts.unchangedKnownBy[alias]
			verifiedStage1ForAlias := append([]types.VerifiedStage1Citation{}, opts.verifiedStage1By[alias]...)
			verifiedStage1Known := opts.verifiedStage1KnownBy != nil && opts.verifiedStage1KnownBy[alias]
			codeRevChanged := opts.codeRevChangedBy != nil && opts.codeRevChangedBy[alias]
			promptText := userPromptFor(alias, st, priorFindings, priorFailed)
			priorTranscript := append([]byte{}, st.Transcript...)
			priorDialect := st.Dialect
			origEffort := st.Model.ReasoningEffort
			effForTarget := resolveEffectiveEffort(d.cfg, auditType, opts.isSubstRev, opts.reqEffort, origEffort)
			targetModel := applyEffortCopy(st.Model, effForTarget)

			var wsChanged []string
			var wsDirty []string
			var wsNonDocModes []string
			var wsFilteredStaged []string
			wsChangedKnown := false
			wsDocsOnlyEligible := false
			if opts.gitCtx != nil && opts.gitCtx.Available {
				wsChanged = append([]string{}, opts.gitCtx.ChangedFiles...)
				wsDirty = append([]string{}, opts.gitCtx.DisplayDirtyFiles...)
				wsNonDocModes = append([]string{}, opts.gitCtx.NonDocModePaths...)
				wsFilteredStaged = append([]string{}, opts.gitCtx.FilteredStagedFiles...)
				wsChangedKnown = opts.gitCtx.InventoryComplete
				wsDocsOnlyEligible = opts.gitCtx.DocsOnlyEligible
			}

			wg.Add(1)
			go func(idx int, alias string, target types.ModelConfig, origEff string, priorV types.Verdict, priorS1 []types.Stage1Check, priorF []types.Finding, priorCmds []string, pFailed []types.ExecutedCommandResult, reqPaths []string, unchangedPaths []string, unchangedKnownFlag bool, priorVerifiedS1 []types.VerifiedStage1Citation, priorVerifiedS1Known bool, codeRevChg bool, wsCh []string, wsChKnown bool, wsDocsOK bool, wsNonDoc []string, wsDr []string, wsFiltStaged []string, prompt string, transcript []byte, dialect string) {
				defer wg.Done()
				eng, err := d.engines.Get(target.Engine)
				if err != nil {
					results[idx] = modelExecResult{alias: alias, origBaseline: origEff, priorFindings: priorF, priorFailed: pFailed, err: err}
					return
				}
				var fallbacks []types.ModelConfig
				allowFailover := !explicitTargets
				if allowFailover {
					rawFallbacks := config.FallbackCandidates(d.cfg, target, hostFamily, targetFamilies, allowSameFamily, reviewerOrder)
					for _, fb := range rawFallbacks {
						fbEff := resolveEffectiveEffort(d.cfg, auditType, opts.isSubstRev, opts.reqEffort, fb.ReasoningEffort)
						fallbacks = append(fallbacks, applyEffortCopy(fb, fbEff))
					}
				}
				out, err := eng.RunRound(jobCtx, engine.RoundRequest{
					AuditID:                   auditID,
					AuditType:                 auditType,
					DeliveryMode:              deliveryMode,
					Target:                    target,
					FallbackTargets:           fallbacks,
					AllowFailover:             allowFailover,
					Sandbox:                   sb,
					SystemPrompt:              sysPrompt,
					UserPrompt:                prompt,
					PriorTranscript:           transcript,
					PriorDialect:              dialect,
					ColdStart:                 coldStart,
					TriageOnly:                opts.triageOnly,
					MaxTurns:                  opts.maxTurns,
					SoftContextBytes:          d.cfg.Defaults.SoftContextBytes,
					HardContextBytes:          d.cfg.Defaults.HardContextBytes,
					SubstantiveRound:          nextSubstantive,
					MaxRounds:                 maxRounds,
					PriorVerdict:              priorV,
					PriorStage1Checks:         priorS1,
					PriorFindings:             priorF,
					PriorRequestedCommands:    priorCmds,
					PriorFailedCommands:       pFailed,
					PriorUnchangedPaths:       unchangedPaths,
					PriorUnchangedKnown:       unchangedKnownFlag,
					PriorVerifiedStage1:       priorVerifiedS1,
					PriorVerifiedStage1Known:  priorVerifiedS1Known,
					TrustedCommands:           opts.trustedCmds,
					RequiredInspectPaths:      reqPaths,
					WorkspaceChangedFiles:     wsCh,
					WorkspaceChangedKnown:     wsChKnown,
					WorkspaceDocsOnlyEligible: wsDocsOK,
					WorkspaceNonDocModePaths:  wsNonDoc,
					WorkspaceDirtyFiles:       wsDr,
					FilteredStagedFiles:       wsFiltStaged,
					CodeRevisionChanged:       codeRevChg,
					SubmittedOptionIDs:        opts.submittedOpts,
					HostCommandOutputs:        hostOutputs,
					InlineRev:                 inlineRev,
					IsCancelled: func() bool {
						return d.store.IsCancelRequestedForAttempt(auditID, opts.attemptID)
					},
				}, func(snap types.ProgressSnapshot) {
					job.publish(snap)
				})
				results[idx] = modelExecResult{alias: alias, origBaseline: origEff, priorFindings: priorF, priorFailed: pFailed, outcome: out, err: err}
			}(i, alias, targetModel, origEffort, priorVerdict, priorStage1, priorFindings, priorReqCmds, priorFailed, reqPathsForAlias, unchangedForAlias, unchangedKnown, verifiedStage1ForAlias, verifiedStage1Known, codeRevChanged, wsChanged, wsChangedKnown, wsDocsOnlyEligible, wsNonDocModes, wsDirty, wsFilteredStaged, promptText, priorTranscript, priorDialect)
		}
		wg.Wait()

		// Build wall-clock RoundTelemetry strictly from reviewers executed THIS round
		// (including failed/cancelled/failover attempts; never re-summing cached failing_only models).
		roundTel := types.RoundTelemetry{
			DurationMs: time.Since(roundStart).Milliseconds(),
			ByModel:    map[string]types.TokenUsage{},
		}
		for _, r := range results {
			var revUsage types.TokenUsage
			for _, at := range r.outcome.Attempts {
				roundTel.Attempts = append(roundTel.Attempts, at)
				revUsage.Add(at.Usage)
				roundTel.TotalUsage.Add(at.Usage)
			}
			if revUsage.Calls > 0 {
				roundTel.ByModel[r.alias] = revUsage
			}
		}

		// Prepare evaluated reviewer outputs and run slow post-round Git snapshot validation
		// STRICTLY OUTSIDE per-audit locks and Store.UpdateTx so test callbacks (including synchronous
		// cancel-marker writes) and slow Git subprocesses can never block or deadlock other operations.
		preValCancelled := jobCtx.Err() == context.Canceled || d.store.IsCancelRequestedForAttempt(auditID, opts.attemptID)
		prep := make(map[string]*preparedReviewerResult, len(results))
		anyConsumesRound := false
		if !preValCancelled {
			for _, r := range results {
				if r.err != nil {
					continue
				}
				pr, flip := d.prepareReviewerOutcome(r, reviewersSnap[r.alias], auditType, maxRounds, nextSubstantive, sb.Root(), opts)
				prep[r.alias] = pr
				if r.outcome.Eval.ConsumesSubstantiveRound || flip {
					anyConsumesRound = true
				}
			}

			var valFlip bool
			if auditType == types.AuditCodeDelivery && deliveryMode == types.DeliveryCommitted {
				preValCancelled, valFlip = d.validatePostRoundCommitted(jobCtx, auditID, diffBase, maxRounds, nextSubstantive, sb, results, prep, opts)
			} else if auditType == types.AuditCodeDelivery && opts.gitCtx != nil && opts.gitCtx.Available {
				preValCancelled, valFlip = d.validatePostRoundPreCommit(jobCtx, auditID, maxRounds, nextSubstantive, sb, results, prep, opts)
			}
			if valFlip {
				anyConsumesRound = true
			}
		}

		// Pre-capture multi-model synthesis path facts STRICTLY OUTSIDE per-audit locks and
		// Store.UpdateTx so synthesis performs zero live FS I/O under locks.
		var synthFacts gate.PathFactsView
		if len(reviewerOrder) > 1 && !preValCancelled {
			synthResults := make(map[string]*types.RoundResult, len(reviewerOrder))
			for _, alias := range reviewerOrder {
				if pr := prep[alias]; pr != nil && pr.latestResult != nil {
					synthResults[alias] = pr.latestResult
				} else if cached := cachedLatestResults[alias]; cached != nil {
					synthResults[alias] = cached
				}
			}
			synthFacts = gate.CaptureSynthPathFacts(sb.Root(), synthResults)
		}

		now := time.Now().UTC()

		unlock := d.locks.Lock(auditID)
		defer unlock()

		_, txErr := d.store.UpdateTx(auditID, func(persisted *persistence.Session, tx *session.StoreTx) error {
			if hasAttemptRecord(persisted, opts.attemptID) || persisted.ActiveAttempt == nil || persisted.ActiveAttempt.AttemptID != opts.attemptID {
				if !backfillLateWorker(persisted, results, roundTel, opts.attemptID, now) {
					return errTxNoChange
				}
				return nil
			}

			// Handle cancellation without leaking partial reviewer state mutations onto disk
			// and without mutating any prior HumanApproval binding.
			if preValCancelled || jobCtx.Err() == context.Canceled || tx.IsCancelRequested(opts.attemptID) {
				for _, r := range results {
					if len(r.outcome.Warnings) > 0 {
						persisted.Warnings = appendUniqueWarnings(persisted.Warnings, r.outcome.Warnings...)
					}
					if st := persisted.Reviewers[r.alias]; st != nil && len(r.outcome.ExecutedCmds) > 0 {
						merged, changed := mergeLateFailedVerifyCmds(recoverFailedVerifyCmds(persisted, r.alias, st), r.outcome.ExecutedCmds)
						if changed {
							st.FailedVerifyCmds = merged
							st.FailedVerifyCmdsTracked = true
						}
					}
				}
				persisted.Status = types.JobCancelled
				persisted.LastError = "cancelled by user"
				persisted.UpdatedAt = now
				finalizeAttempt(persisted, opts.attemptID, opts.attemptStart, now, string(types.JobCancelled), 0, persisted.LastError, roundTel)
				persisted.Progress = types.ProgressSnapshot{
					AuditID:   persisted.AuditID,
					Status:    types.JobCancelled,
					Round:     persisted.TotalRounds,
					Activity:  "cancelled",
					UpdatedAt: now,
				}
				return nil
			}

			failedModels := map[string]string{}
			for _, r := range results {
				if len(r.outcome.Warnings) > 0 {
					persisted.Warnings = appendUniqueWarnings(persisted.Warnings, r.outcome.Warnings...)
				}
				st := persisted.Reviewers[r.alias]
				if r.err != nil {
					failedModels[r.alias] = r.err.Error()
					if st != nil {
						st.LastError = r.err.Error()
						if len(r.outcome.ToolCalls) > 0 {
							st.ToolCalls = r.outcome.ToolCalls
						}
						if r.outcome.TurnsUsed > 0 {
							st.TurnsUsed = r.outcome.TurnsUsed
						}
						if len(r.outcome.Transcript) > 0 && json.Valid(r.outcome.Transcript) {
							st.LastFailedTranscript = append(json.RawMessage(nil), r.outcome.Transcript...)
						}
						if len(r.outcome.ExecutedCmds) > 0 {
							merged, changed := mergeLateFailedVerifyCmds(recoverFailedVerifyCmds(persisted, r.alias, st), r.outcome.ExecutedCmds)
							if changed {
								st.FailedVerifyCmds = merged
								st.FailedVerifyCmdsTracked = true
							}
						}
					}
					continue
				}

				pr := prep[r.alias]
				if st != nil && pr != nil {
					// Capture pre-update disk failure ledger BEFORE overwriting st.LatestResult so legacy
					// untracked fallback never mistakes the current round's CommandsRun for a late backfill.
					diskFailed := recoverFailedVerifyCmds(persisted, r.alias, st)

					st.Model = pr.model
					st.LatestResult = pr.latestResult
					st.LatestVerdict = pr.latestVerdict
					st.Transcript = pr.transcript
					st.LastFailedTranscript = nil
					st.Dialect = pr.dialect
					st.TurnsUsed = pr.turnsUsed
					st.ToolCalls = pr.toolCalls
					st.RequestedHostCmds = pr.requestedHostCmds
					st.EvaluatedCodeRevHash = pr.evaluatedCodeRevHash
					st.EvaluatedArtifactHashes = pr.evaluatedArtifactHashes
					st.EvaluatedCandidateHash = pr.evaluatedCandidateHash
					st.PendingInspectPaths = nil
					st.EvaluatedCitedHashes = pr.evaluatedCitedHashes
					st.VerifiedStage1Citations = pr.verifiedStage1Citations
					st.EvaluatedWorktreeHashes = pr.evaluatedWorktreeHashes
					telCopy := pr.lastTelemetry
					st.LastTelemetry = &telCopy
					st.LastError = ""

					// Commit pending removed-option archived findings deduplicated by ID upon successful completion.
					if pend := opts.pendingArchivedBy[r.alias]; len(pend) > 0 {
						seenArch := map[string]bool{}
						for _, ex := range st.ArchivedFindings {
							seenArch[ex.ID+"|"+ex.OptionID] = true
						}
						for _, pf := range pend {
							key := pf.ID + "|" + pf.OptionID
							if !seenArch[key] {
								seenArch[key] = true
								st.ArchivedFindings = append(st.ArchivedFindings, pf)
							}
						}
					}

					// F-003: Reconcile persisted FailedVerifyCmds against r.priorFailed so any mid-round
					// backfilled failure from a concurrent/late attempt cannot be erased or passed over.
					updatedFailed, unclearedMid := reconcileFailedVerifyCmds(diskFailed, r.priorFailed, r.outcome.ExecutedCmds, hostOutputs, opts.trustedCmds)
					st.FailedVerifyCmds = updatedFailed
					st.FailedVerifyCmdsTracked = true
					if len(unclearedMid) > 0 {
						effSub := effectiveSubstantiveRound(nextSubstantive, opts.triageOnly)
						for _, bf := range unclearedMid {
							note := fmt.Sprintf("Rule 2: verifier command %q failed in a concurrent/late attempt and was not cleared this round", bf.CommandID)
							if applyReviewerPostRoundDowngrade(st, effSub, persisted.MaxRounds, note) {
								anyConsumesRound = true
							}
						}
					}

					// Persist v2.0 policy provenance and enriched 5-class evidence digest.
					st.EvaluatedPolicyVersion = gate.CurrentPolicyVersion
					cmdsForDigest := r.outcome.ExecutedCmds
					if len(cmdsForDigest) == 0 && st.LatestResult != nil {
						cmdsForDigest = st.LatestResult.Stage2CodeAndTests.CommandsRun
					}
					st.EvaluatedEvidenceDigest = gate.ComputeEvidenceDigest(gate.EvidenceDigestInput{
						InspectedEvidence:       r.outcome.InspectedEvidence,
						ExecutedCmds:            cmdsForDigest,
						HostCommandOutputs:      hostOutputs,
						InspectedStagedDigests:  r.outcome.InspectedStagedDigests,
						InspectedStagedPaths:    r.outcome.InspectedStagedPaths,
						VerifiedStage1Citations: st.VerifiedStage1Citations,
					})
				}
			}

			// Reconcile cached/reused reviewers not executed this round so a mid-round backfilled
			// failure on a skipped reviewer still blocks aggregate PASS and PassBinding.
			ranSet := make(map[string]bool, len(results))
			for _, r := range results {
				ranSet[r.alias] = true
			}
			for _, alias := range persisted.ReviewerOrder {
				if ranSet[alias] {
					continue
				}
				st := persisted.Reviewers[alias]
				if st == nil {
					continue
				}
				reusedDiskFailed := recoverFailedVerifyCmds(persisted, alias, st)
				if len(reusedDiskFailed) == 0 {
					continue
				}
				remaining := updateFailedVerifyCmds(reusedDiskFailed, nil, hostOutputs, opts.trustedCmds)
				st.FailedVerifyCmds = remaining
				st.FailedVerifyCmdsTracked = true
				if len(remaining) > 0 {
					effSub := effectiveSubstantiveRound(nextSubstantive, opts.triageOnly)
					for _, rem := range remaining {
						note := fmt.Sprintf("Rule 2: verifier command %q failed in a concurrent/late attempt and was not cleared this round", rem.CommandID)
						if applyReviewerPostRoundDowngrade(st, effSub, persisted.MaxRounds, note) {
							anyConsumesRound = true
						}
					}
				}
			}

			prevSubstantive := persisted.SubstantiveRound
			if singleFailedErr, singleFailed := synthesizeRoundResults(persisted, failedModels, synthFacts, opts.triageOnly, anyConsumesRound); singleFailed {
				persisted.Status = types.JobFailed
				persisted.LastError = singleFailedErr
				persisted.UpdatedAt = now
				finalizeAttempt(persisted, opts.attemptID, opts.attemptStart, now, string(types.JobFailed), 0, singleFailedErr, roundTel)
				persisted.Progress = types.ProgressSnapshot{
					AuditID:   persisted.AuditID,
					Status:    types.JobFailed,
					Round:     persisted.TotalRounds,
					Activity:  "failed: " + singleFailedErr,
					UpdatedAt: now,
				}
				return nil
			}

			persisted.TotalRounds++
			persisted.LastRoundTriageOnly = opts.triageOnly
			if commitInlineRev && inlineRev != nil {
				committed := *inlineRev
				committed.Round = persisted.TotalRounds
				persisted.InlineRevs = append(persisted.InlineRevs, committed)
			}
			persisted.Status = types.JobCompleted
			persisted.UpdatedAt = now

			// Supersede prior HumanApproval ONLY on non-triage completion that advances SubstantiveRound
			// (NEEDS_HOST_EVIDENCE deferrals and all-provider failures preserve HumanApproval).
			if !opts.triageOnly {
				if persisted.SubstantiveRound > prevSubstantive {
					persisted.HumanApproval = nil
				}
				if persisted.LatestVerdict != types.VerdictPass {
					persisted.PassBinding = nil
				}
			}

			// Bind code_delivery PASS to v2 PassBinding + dual-written legacy Verified* fields
			// (marking GitUnavailable=true with zero hashes when Git context was unavailable).
			if persisted.AuditType == types.AuditCodeDelivery && persisted.LatestVerdict == types.VerdictPass {
				evidenceDigest := computeAggregatePassDigest(persisted)
				session.BindPassSnapshot(persisted, opts.gitCtx, gate.CurrentPolicyVersion, evidenceDigest, now)
			}

			finalizeAttempt(persisted, opts.attemptID, opts.attemptStart, now, string(types.JobCompleted), persisted.TotalRounds, "", roundTel)
			telCopy := roundTel
			persisted.History = append(persisted.History, persistence.RoundHistoryEntry{
				RoundNumber:      persisted.TotalRounds,
				SubstantiveRound: persisted.SubstantiveRound,
				TriageOnly:       opts.triageOnly,
				AuthorResponse:   authorResp,
				Verdict:          persisted.LatestVerdict,
				Report:           persisted.LatestReport,
				SingleResult:     persisted.LatestSingle,
				Telemetry:        &telCopy,
				CompletedAt:      now,
			})
			persisted.Progress = types.ProgressSnapshot{
				AuditID:   persisted.AuditID,
				Status:    types.JobCompleted,
				Round:     persisted.TotalRounds,
				Activity:  fmt.Sprintf("completed with verdict %s", persisted.LatestVerdict),
				UpdatedAt: now,
			}
			return nil
		})
		if txErr != nil && !errors.Is(txErr, errTxNoChange) {
			d.jobs.RecordSaveErr(job, auditID, opts.attemptID, txErr)
		} else {
			d.jobs.RecordSaveErr(job, auditID, opts.attemptID, nil)
		}
	}()

	return job
}
