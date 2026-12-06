package orchestrator

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"crossverify/internal/engine"
	"crossverify/internal/gate"
	"crossverify/internal/pathutil"
	"crossverify/internal/persistence"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

type modelExecResult struct {
	alias          string
	origBaseline   string
	priorFindings  []types.Finding
	parsedFindings []types.Finding
	priorFailed    []types.ExecutedCommandResult
	outcome        engine.RoundOutcome
	eval           gate.EvalOutput
	err            error
}

type preparedReviewerResult struct {
	model                   types.ModelConfig
	latestResult            *types.RoundResult
	parsedFindings          []types.Finding
	rolledBackByPostRound   bool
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
	if r.eval.Result != nil {
		latestVerdict = r.eval.Result.Verdict
		reqHostCmds = append([]string{}, r.eval.Result.Stage2CodeAndTests.RequestedHostCommands...)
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
		artKeys := make([]string, 0, len(opts.artifactHashes))
		for k := range opts.artifactHashes {
			artKeys = append(artKeys, k)
		}
		slices.Sort(artKeys)
		for _, k := range artKeys {
			curH := opts.artifactHashes[k]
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
	rolledBackByPostRound := false
	if driftedArtifact != "" {
		// F-020: Never allow findings closed against drifted mid-round artifact bytes to persist.
		reason := fmt.Sprintf("Rule 2: inspected artifact %q bytes did not match pre-round artifact hash; restored unresolved prior findings", driftedArtifact)
		if latestVerdict == types.VerdictPass || latestVerdict == types.VerdictNeedsHostEvidence {
			reason = fmt.Sprintf("Rule 2: inspected artifact %q bytes did not match pre-round artifact hash (mid-round edit or edit-then-revert); cannot PASS or cache assessment", driftedArtifact)
		}
		rolledBackByPostRound = true
		if rollbackRejectedSnapshot(r.eval.Result, &latestVerdict, r.priorFindings, effectiveSubstantiveRound(nextSubstantive, opts.triageOnly), maxRounds, reason) {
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
	} else if r.eval.Result != nil && len(r.eval.Result.Stage1PlanChecks) > 0 {
		for _, p := range gate.ExtractCitedWorkspacePaths(r.eval.Result.Stage1PlanChecks, workspaceRoot) {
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
	if driftedArtifact == "" && len(r.eval.VerifiedStage1Citations) > 0 {
		prevVerifiedHash := map[string]string{}
		for _, pvc := range opts.verifiedStage1By[r.alias] {
			if pvc.Path != "" && pvc.ContentSHA256 != "" {
				prevVerifiedHash[fmt.Sprintf("%s\x00%d\x00%d", pvc.Path, pvc.StartLine, pvc.EndLine)] = pvc.ContentSHA256
			}
		}
		seenNext := map[string]bool{}
		for _, vc := range r.eval.VerifiedStage1Citations {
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
		latestResult:            r.eval.Result,
		parsedFindings:          r.parsedFindings,
		rolledBackByPostRound:   rolledBackByPostRound,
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

func verifyInspectedGitlinkEvidence(
	sb *sandbox.Sandbox,
	ev types.FileEvidence,
	preGit *types.TrustedGitContext,
	postSnap *sandbox.WorkspaceFileSnapshot,
	postGit *types.TrustedGitContext,
	preDirtySet map[string]bool,
	requireCleanHeadMatch bool,
) (string, bool) {
	if sb == nil || postSnap == nil || postGit == nil || !postGit.Available {
		return "", false
	}
	if ev.Source != "git_diff" || ev.IsDeletion ||
		ev.ContentSHA256 != "" || ev.ContentLFSHA256 != "" ||
		ev.SourceContentSHA256 != "" || ev.SourceLFSHA256 != "" {
		return "", false
	}
	norm := normalizeRelSlash(ev.Path)
	if norm == "" || norm == "." || sb.IsSensitivePath(norm) {
		return "", false
	}
	if _, isRegular := postSnap.FileHashes[norm]; isRegular {
		return "", false
	}
	postMeta, isMeta := postSnap.MetadataHashes[norm]
	if !isMeta || !strings.HasPrefix(postMeta, "git:") {
		return "", false
	}
	info, lerr := os.Lstat(filepath.Join(sb.Root(), filepath.FromSlash(norm)))
	if lerr != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", false
	}
	if !slices.Contains(postGit.NonDocModePaths, norm) {
		return "", false
	}
	if requireCleanHeadMatch {
		if preGit == nil || preGit.HeadFullSHA == "" || postGit.HeadFullSHA != preGit.HeadFullSHA ||
			len(postGit.DirtyFiles) > 0 || !slices.Contains(preGit.NonDocModePaths, norm) {
			return "", false
		}
		return postMeta, true
	}
	if preGit == nil || !preGit.Available {
		return "", false
	}
	if preDirtySet != nil && preDirtySet[norm] {
		preFH, hasPreFH := lookupNormalizedFileHash(preGit.FileHashes, norm)
		if !hasPreFH || !strings.HasPrefix(strings.ToLower(strings.TrimSpace(preFH)), "160000:") {
			return "", false
		}
		preOID := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(preFH)), "160000:")
		postOID := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(postMeta)), "git:")
		if preOID == "" || preOID != postOID {
			return "", false
		}
		return postMeta, true
	}
	if preGit.HeadFullSHA == "" || postGit.HeadFullSHA != preGit.HeadFullSHA ||
		!slices.Contains(preGit.NonDocModePaths, norm) || slices.Contains(postGit.DirtyFiles, norm) {
		return "", false
	}
	return postMeta, true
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

	type pathExistsEntry struct {
		exists bool
		ok     bool
	}
	type blobMatchKey struct {
		path   string
		rawSHA string
		lfSHA  string
	}
	pathExistsCache := map[string]pathExistsEntry{}
	blobMatchCache := map[blobMatchKey]bool{}
	var postSnap *sandbox.WorkspaceFileSnapshot
	postSnapAttempted := false
	getPostSnap := func() *sandbox.WorkspaceFileSnapshot {
		if !postSnapAttempted {
			postSnapAttempted = true
			if s, serr := sb.ComputeWorkspaceFileSnapshotV2(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true}); serr == nil {
				postSnap = s
			}
		}
		return postSnap
	}

	for _, r := range results {
		if r.err != nil {
			continue
		}
		pr := prep[r.alias]
		if pr == nil || (pr.latestVerdict != types.VerdictPass && pr.latestVerdict != types.VerdictNeedsHostEvidence && len(r.priorFindings) == 0) {
			continue
		}
		reason := ""
		verifiedGitlinks := map[string]string{}
		if checkoutDrifted {
			reason = "Rule 2: delivery_mode=committed working tree or HEAD changed during review; cannot PASS, defer, or close findings against mutated checkout"
		} else {
			for _, ev := range r.outcome.InspectedEvidence {
				if ev.Path == "" {
					continue
				}
				if ev.IsDeletion {
					pe, cached := pathExistsCache[ev.Path]
					if !cached {
						pe.exists, pe.ok = sb.PathExistsInCommit(jobCtx, opts.gitCtx.HeadFullSHA, ev.Path)
						if jobCtx.Err() == nil {
							pathExistsCache[ev.Path] = pe
						}
					}
					if !pe.ok || pe.exists {
						reason = fmt.Sprintf("Rule 2: delivery_mode=committed deletion evidence for %q contradicts committed HEAD %s where path still exists or could not be verified", ev.Path, opts.gitCtx.HeadSHA)
						break
					}
					continue
				}
				if ev.Source == "git_diff" && ev.ContentSHA256 == "" && ev.ContentLFSHA256 == "" &&
					ev.SourceContentSHA256 == "" && ev.SourceLFSHA256 == "" {
					if gitlinkDigest, okGL := verifyInspectedGitlinkEvidence(sb, ev, opts.gitCtx, getPostSnap(), &postGit, nil, true); okGL {
						verifiedGitlinks[normalizeRelSlash(ev.Path)] = gitlinkDigest
						continue
					}
				}
				bk := blobMatchKey{path: ev.Path, rawSHA: ev.ContentSHA256, lfSHA: ev.ContentLFSHA256}
				matched, cached := blobMatchCache[bk]
				if !cached {
					matched = sb.MatchCommittedBlob(jobCtx, opts.gitCtx.HeadFullSHA, ev.Path, ev.ContentSHA256, ev.ContentLFSHA256)
					if jobCtx.Err() == nil {
						blobMatchCache[bk] = matched
					}
				}
				if !matched {
					reason = fmt.Sprintf("Rule 2: delivery_mode=committed inspected %q bytes did not match committed HEAD %s (uncommitted edit-then-revert or gitignored file)", ev.Path, opts.gitCtx.HeadSHA)
					break
				}
			}
		}
		if jobCtx.Err() == context.Canceled || d.store.IsCancelRequestedForAttempt(auditID, opts.attemptID) {
			return true, false
		}
		if reason != "" {
			pr.rolledBackByPostRound = true
			if rollbackRejectedSnapshot(pr.latestResult, &pr.latestVerdict, r.priorFindings, effSubstantive, maxRounds, reason) {
				consumesFlip = true
			}
			pr.evaluatedCodeRevHash = ""
			pr.evaluatedCitedHashes = nil
			pr.verifiedStage1Citations = nil
		} else if len(verifiedGitlinks) > 0 {
			if pr.evaluatedCitedHashes == nil {
				pr.evaluatedCitedHashes = map[string]string{}
			}
			for k, v := range verifiedGitlinks {
				pr.evaluatedCitedHashes[k] = v
			}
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

	type pathExistsEntry struct {
		exists bool
		ok     bool
	}
	type blobMatchKey struct {
		path   string
		rawSHA string
		lfSHA  string
	}
	pathExistsCache := map[string]pathExistsEntry{}
	blobMatchCache := map[blobMatchKey]bool{}
	checkPathExistsInCommit := func(path string) (bool, bool) {
		if entry, ok := pathExistsCache[path]; ok {
			return entry.exists, entry.ok
		}
		exists, ok := sb.PathExistsInCommit(jobCtx, opts.gitCtx.HeadFullSHA, path)
		if jobCtx.Err() == nil {
			pathExistsCache[path] = pathExistsEntry{exists: exists, ok: ok}
		}
		return exists, ok
	}
	checkMatchCommittedBlob := func(path, rawSHA, lfSHA string) bool {
		k := blobMatchKey{path: path, rawSHA: rawSHA, lfSHA: lfSHA}
		if matched, ok := blobMatchCache[k]; ok {
			return matched
		}
		matched := sb.MatchCommittedBlob(jobCtx, opts.gitCtx.HeadFullSHA, path, rawSHA, lfSHA)
		if jobCtx.Err() == nil {
			blobMatchCache[k] = matched
		}
		return matched
	}

	var (
		postSnap          *sandbox.WorkspaceFileSnapshot
		postSnapAttempted bool
		postGit           types.TrustedGitContext
		postGitAttempted  bool
	)
	getPostSnapAndGit := func() (*sandbox.WorkspaceFileSnapshot, *types.TrustedGitContext) {
		if !postSnapAttempted {
			postSnapAttempted = true
			if s, serr := sb.ComputeWorkspaceFileSnapshotV2(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true}); serr == nil {
				postSnap = s
			}
		}
		if !postGitAttempted {
			postGitAttempted = true
			postGit = sb.CollectTrustedGitContext(jobCtx, "", types.DeliveryPreCommit)
		}
		return postSnap, &postGit
	}

	for _, r := range results {
		if r.err != nil {
			continue
		}
		pr := prep[r.alias]
		if pr == nil || (pr.latestVerdict != types.VerdictPass && pr.latestVerdict != types.VerdictNeedsHostEvidence && len(r.priorFindings) == 0) {
			continue
		}
		reason := ""
		verifiedGitlinks := map[string]string{}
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
					exists, ok := checkPathExistsInCommit(ev.Path)
					if !ok || exists {
						reason = fmt.Sprintf("Rule 2: delivery_mode=pre_commit deletion evidence for %q contradicts pre-round HEAD %s (transient mid-round deletion)", ev.Path, opts.gitCtx.HeadSHA)
						break
					}
				}
				continue
			}
			if ev.Source == "git_diff" && ev.ContentSHA256 == "" && ev.ContentLFSHA256 == "" &&
				ev.SourceContentSHA256 == "" && ev.SourceLFSHA256 == "" && !preDeletedSet[ev.Path] {
				pSnap, pGit := getPostSnapAndGit()
				if gitlinkDigest, okGL := verifyInspectedGitlinkEvidence(sb, ev, opts.gitCtx, pSnap, pGit, preDirtySet, false); okGL {
					verifiedGitlinks[normalizeRelSlash(ev.Path)] = gitlinkDigest
					continue
				}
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
				exists, ok := checkPathExistsInCommit(ev.Path)
				if !ok {
					reason = fmt.Sprintf("Rule 2: delivery_mode=pre_commit could not verify %q against pre-round HEAD %s", ev.Path, opts.gitCtx.HeadSHA)
					break
				}
				if exists {
					if !checkMatchCommittedBlob(ev.Path, ev.ContentSHA256, ev.ContentLFSHA256) {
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
			pr.rolledBackByPostRound = true
			if rollbackRejectedSnapshot(pr.latestResult, &pr.latestVerdict, r.priorFindings, effSubstantive, maxRounds, reason) {
				consumesFlip = true
			}
			pr.evaluatedCodeRevHash = ""
			pr.evaluatedCitedHashes = nil
			pr.verifiedStage1Citations = nil
		} else if len(verifiedGitlinks) > 0 {
			if pr.evaluatedCitedHashes == nil {
				pr.evaluatedCitedHashes = map[string]string{}
			}
			for k, v := range verifiedGitlinks {
				pr.evaluatedCitedHashes[k] = v
			}
		}
	}
	return false, consumesFlip
}
