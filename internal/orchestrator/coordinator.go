package orchestrator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/gate"
	"crossverify/internal/pathutil"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

type roundLaunchOptions struct {
	maxTurns              int
	reqEffort             string
	isSubstRev            bool
	triageOnly            bool
	trustedCmds           map[string]types.VerifyCommand
	requiredPathsBy       map[string][]string
	unchangedPriorBy      map[string][]string
	unchangedKnownBy      map[string]bool
	verifiedStage1By      map[string][]types.VerifiedStage1Citation
	verifiedStage1KnownBy map[string]bool
	codeRevChangedBy      map[string]bool
	artifactHashes        map[string]string
	gitCtx                *types.TrustedGitContext
	submittedOpts         []string
	candidateHash         string
	codeRevHash           string
	priorFindingsBy       map[string][]types.Finding
	pendingArchivedBy     map[string][]types.Finding
	attemptID             string
	attemptStart          time.Time
}

type reverifyPrepResult struct {
	updatedRequest        types.StartAuditRequest
	warnings              []string
	inlineRev             *types.InlineArtifactRev
	commitInlineRev       bool
	artifactHashes        map[string]string
	gitCtx                *types.TrustedGitContext
	submittedOpts         []string
	candHash              string
	codeRevHash           string
	toRun                 []string
	reqPathsBy            map[string][]string
	deltaHintsBy          map[string][]string
	codeRevChangedBy      map[string]bool
	unchangedPriorBy      map[string][]string
	unchangedKnownBy      map[string]bool
	verifiedStage1By      map[string][]types.VerifiedStage1Citation
	verifiedStage1KnownBy map[string]bool
	priorFindingsBy       map[string][]types.Finding
	pendingArchivedBy     map[string][]types.Finding
}

func normalizeAndValidateOptions(opts []types.CandidateOption) ([]types.CandidateOption, error) {
	if len(opts) < 2 {
		return nil, errors.New("audit_type \"option_selection\" requires at least 2 candidate options in options[]")
	}
	seen := map[string]bool{}
	out := make([]types.CandidateOption, 0, len(opts))
	for i, o := range opts {
		id := strings.TrimSpace(o.ID)
		title := strings.TrimSpace(o.Title)
		summary := strings.TrimSpace(o.Summary)
		if id == "" {
			return nil, fmt.Errorf("options[%d].id is required", i)
		}
		if gate.IsReservedOptionID(id) {
			return nil, fmt.Errorf("options[%d].id %q is reserved (NONE and ALTERNATIVE cannot be candidate option IDs)", i, id)
		}
		if seen[id] {
			return nil, fmt.Errorf("duplicate candidate option id %q", id)
		}
		seen[id] = true
		if title == "" && summary == "" {
			return nil, fmt.Errorf("options[%q] requires a title or summary", id)
		}
		out = append(out, types.CandidateOption{ID: id, Title: title, Summary: summary})
	}
	return out, nil
}

func isCommonLockfilePath(p string) bool {
	switch strings.ToLower(filepath.Base(filepath.ToSlash(p))) {
	case "pnpm-lock.yaml", "package-lock.json", "yarn.lock", "go.sum",
		"cargo.lock", "poetry.lock", "bun.lockb", "bun.lock",
		"composer.lock", "gemfile.lock", "uv.lock":
		return true
	default:
		return false
	}
}

func optionIDs(opts []types.CandidateOption) []string {
	ids := make([]string, 0, len(opts))
	for _, o := range opts {
		if id := strings.TrimSpace(o.ID); id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

// computeCandidateHash hashes candidate options, inline revision, and precomputed disk artifact digests
// from hashScopeDiskArtifacts so candidate cache keys and post-round evidence verification always bind
// to the exact same single file capture (F-016).
func computeCandidateHash(opts []types.CandidateOption, artifactPaths []string, artifactHashes map[string]string, unhashableArtifacts map[string]bool, inlineRev *types.InlineArtifactRev) (string, error) {
	h := sha256.New()
	encOpts, _ := json.Marshal(opts)
	h.Write(encOpts)
	h.Write([]byte("|"))
	if inlineRev != nil {
		h.Write([]byte(inlineRev.SHA256))
	}
	for _, p := range artifactPaths {
		if p == "" {
			continue
		}
		h.Write([]byte("|path:"))
		h.Write([]byte(p))
		if unhashableArtifacts[p] {
			return "", fmt.Errorf("candidate artifact %q could not be hashed", p)
		}
		digest, ok := artifactHashes[p]
		if !ok || digest == "" {
			return "", fmt.Errorf("missing precomputed hash for candidate artifact %q", p)
		}
		h.Write([]byte("="))
		h.Write([]byte(digest))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (s *Service) resolveEffectiveMaxTurns(auditType types.AuditType, isSubstantiveReverify bool, reqMaxTurns int) int {
	if reqMaxTurns > 0 {
		return reqMaxTurns
	}
	if isSubstantiveReverify && s.cfg.Defaults.ReverifyMaxTurns > 0 {
		return s.cfg.Defaults.ReverifyMaxTurns
	}
	switch auditType {
	case types.AuditDesignOrPlan:
		if s.cfg.Defaults.DesignMaxTurns > 0 {
			return s.cfg.Defaults.DesignMaxTurns
		}
	case types.AuditOptionSelection:
		if s.cfg.Defaults.OptionSelectionMaxTurns > 0 {
			return s.cfg.Defaults.OptionSelectionMaxTurns
		}
		return config.DefaultOptionSelectionMaxTurns
	}
	if s.cfg.Defaults.MaxTurnsPerRound > 0 {
		return s.cfg.Defaults.MaxTurnsPerRound
	}
	return 20
}

func (s *Service) resolveEffectiveEffort(auditType types.AuditType, isSubstantiveReverify bool, reqEffort, modelDefault string) string {
	if reqEffort != "" {
		return reqEffort
	}
	if isSubstantiveReverify && s.cfg.Defaults.ReverifyReasoningEffort != "" {
		return s.cfg.Defaults.ReverifyReasoningEffort
	}
	switch auditType {
	case types.AuditDesignOrPlan:
		if s.cfg.Defaults.DesignReasoningEffort != "" {
			return s.cfg.Defaults.DesignReasoningEffort
		}
	case types.AuditOptionSelection:
		if s.cfg.Defaults.OptionSelectionReasoningEffort != "" {
			return s.cfg.Defaults.OptionSelectionReasoningEffort
		}
	}
	return modelDefault
}

func (s *Service) baselineEffortForModel(m types.ModelConfig, fallback string) string {
	for _, cfgM := range s.cfg.Models {
		if strings.EqualFold(cfgM.Alias, m.Alias) || strings.EqualFold(cfgM.Model, m.Model) {
			return cfgM.ReasoningEffort
		}
	}
	return fallback
}

func applyEffortCopy(m types.ModelConfig, eff string) types.ModelConfig {
	cp := m
	if eff != "" {
		cp.ReasoningEffort = eff
	}
	return cp
}

func isFailedCmdResult(cr types.ExecutedCommandResult) bool {
	return (cr.Status == "executed" && cr.ExitCode != 0) || cr.Status == "timeout"
}

func sameCmdIdentity(a, b types.ExecutedCommandResult) bool {
	return a.CommandID == b.CommandID && slices.Equal(a.Command, b.Command)
}

func recoverFailedVerifyCmds(sess *types.Session, alias string, st *types.ReviewerState) []types.ExecutedCommandResult {
	if st == nil {
		return nil
	}
	if st.FailedVerifyCmdsTracked || st.FailedVerifyCmds != nil {
		return append([]types.ExecutedCommandResult{}, st.FailedVerifyCmds...)
	}
	// Legacy v1.0 session recovery: replay historical observed command results chronologically.
	var tracked []types.ExecutedCommandResult
	applyList := func(cmds []types.ExecutedCommandResult) {
		for _, cr := range cmds {
			if isFailedCmdResult(cr) {
				found := false
				for i, ex := range tracked {
					if sameCmdIdentity(ex, cr) {
						tracked[i] = cr
						found = true
						break
					}
				}
				if !found {
					tracked = append(tracked, cr)
				}
			} else if cr.Status == "executed" && cr.ExitCode == 0 {
				kept := tracked[:0]
				for _, ex := range tracked {
					if sameCmdIdentity(ex, cr) {
						continue
					}
					kept = append(kept, ex)
				}
				tracked = kept
			}
		}
	}
	for _, h := range sess.History {
		if h.SingleResult != nil && len(sess.ReviewerOrder) == 1 {
			applyList(h.SingleResult.Stage2CodeAndTests.CommandsRun)
		}
		if h.Report != nil {
			if mr := h.Report.PerModelResults[alias]; mr != nil {
				applyList(mr.Stage2CodeAndTests.CommandsRun)
			}
		}
	}
	if st.LatestResult != nil {
		applyList(st.LatestResult.Stage2CodeAndTests.CommandsRun)
	}
	return tracked
}

func updateFailedVerifyCmds(prior, observed []types.ExecutedCommandResult, hostOutputs []types.HostCommandOutput, trusted map[string]types.VerifyCommand) []types.ExecutedCommandResult {
	out := append([]types.ExecutedCommandResult{}, prior...)
	for _, cr := range observed {
		if isFailedCmdResult(cr) {
			found := false
			for i, ex := range out {
				if sameCmdIdentity(ex, cr) {
					out[i] = cr
					found = true
					break
				}
			}
			if !found {
				out = append(out, cr)
			}
		} else if cr.Status == "executed" && cr.ExitCode == 0 {
			kept := out[:0]
			for _, ex := range out {
				if slices.Equal(ex.Command, cr.Command) {
					if ex.CommandID == cr.CommandID {
						continue
					}
					// F-013: When original CommandID is no longer trusted with identical argv,
					// a newly trusted replacement command ID passing with identical argv clears the obligation.
					origStillTrusted := false
					if tc, ok := trusted[ex.CommandID]; ok && slices.Equal(tc.Cmd, ex.Command) {
						origStillTrusted = true
					}
					if !origStillTrusted && len(ex.Command) > 0 {
						if repl, ok := trusted[cr.CommandID]; ok && slices.Equal(repl.Cmd, ex.Command) {
							continue
						}
					}
				}
				kept = append(kept, ex)
			}
			out = kept
		}
	}
	// Also clear obligations whose trust changed/was removed when an unambiguous exact-argv passing host output cleared them.
	if len(hostOutputs) > 0 && len(out) > 0 {
		var passingHostOutputs []types.HostCommandOutput
		for _, ho := range hostOutputs {
			if ho.ExitCode == 0 {
				passingHostOutputs = append(passingHostOutputs, ho)
			}
		}
		kept := out[:0]
		for _, ex := range out {
			stillTrusted := false
			if tc, ok := trusted[ex.CommandID]; ok && slices.Equal(tc.Cmd, ex.Command) {
				stillTrusted = true
			}
			if !stillTrusted && len(ex.Command) > 0 {
				matched := false
				for _, ho := range passingHostOutputs {
					if gate.HostCommandMatchesArgv(ho, ex.Command) {
						matched = true
						break
					}
				}
				if matched {
					continue
				}
			}
			kept = append(kept, ex)
		}
		out = kept
	}
	if out == nil {
		out = []types.ExecutedCommandResult{}
	}
	return out
}

// mergeLateFailedVerifyCmds merges ONLY newly failed verifier commands from a cancelled or
// late-returning worker into existing without erasing newer failures or treating passing commands
// from a stale worker as clearing newer obligations.
func mergeLateFailedVerifyCmds(existing, observed []types.ExecutedCommandResult) ([]types.ExecutedCommandResult, bool) {
	out := append([]types.ExecutedCommandResult{}, existing...)
	changed := false
	for _, cr := range observed {
		if !isFailedCmdResult(cr) {
			continue
		}
		found := false
		for _, ex := range out {
			if sameCmdIdentity(ex, cr) {
				found = true
				break
			}
		}
		if !found {
			out = append(out, cr)
			changed = true
		}
	}
	if out == nil {
		out = []types.ExecutedCommandResult{}
	}
	return out, changed
}

// reconcileFailedVerifyCmds reconciles diskFailed (read inside UpdateTx) against priorFailed (snapshot
// at round start) so any mid-round backfilled failure from a concurrent/late attempt is checked for
// clearing this round and otherwise preserved and surfaced as unclearedMidRound (F-003).
func reconcileFailedVerifyCmds(
	diskFailed, priorFailed, observed []types.ExecutedCommandResult,
	hostOutputs []types.HostCommandOutput,
	trusted map[string]types.VerifyCommand,
) (updated []types.ExecutedCommandResult, unclearedMidRound []types.ExecutedCommandResult) {
	var midRoundBackfilled []types.ExecutedCommandResult
	for _, df := range diskFailed {
		inPrior := false
		for _, pf := range priorFailed {
			if sameCmdIdentity(df, pf) {
				inPrior = true
				break
			}
		}
		if !inPrior {
			midRoundBackfilled = append(midRoundBackfilled, df)
		}
	}

	base := append([]types.ExecutedCommandResult{}, priorFailed...)
	for _, bf := range midRoundBackfilled {
		already := false
		for _, b := range base {
			if sameCmdIdentity(b, bf) {
				already = true
				break
			}
		}
		if !already {
			base = append(base, bf)
		}
	}

	updated = updateFailedVerifyCmds(base, observed, hostOutputs, trusted)
	for _, bf := range midRoundBackfilled {
		failedThisRound := false
		for _, obs := range observed {
			if sameCmdIdentity(bf, obs) && isFailedCmdResult(obs) {
				failedThisRound = true
				break
			}
		}
		if failedThisRound {
			continue
		}
		for _, rem := range updated {
			if sameCmdIdentity(bf, rem) {
				unclearedMidRound = append(unclearedMidRound, rem)
				break
			}
		}
	}
	return updated, unclearedMidRound
}

func isUnderAnyDir(relPath string, dirs []string) bool {
	for _, d := range dirs {
		d = strings.TrimSuffix(d, "/")
		if d == "" {
			continue
		}
		if relPath == d || strings.HasPrefix(relPath, d+"/") {
			return true
		}
	}
	return false
}

func hashWorkspaceFileOrMissing(sb *sandbox.Sandbox, relPath string) string {
	if sb == nil {
		return ""
	}
	h, err := sb.HashWorkspaceFile(relPath)
	if err == nil {
		return h
	}
	if errors.Is(err, os.ErrNotExist) {
		return "<missing>"
	}
	return ""
}

// evidenceMatchesArtifactHash checks whether evs inspected rawPath AND whether every delivered
// evidence entry for that canonical path matches the pre-round expectedSHA (F-016).
func evidenceMatchesArtifactHash(evs []types.FileEvidence, rawPath, workspaceRoot, expectedSHA string) (covered bool, consistent bool) {
	_, rel, _, err := pathutil.ResolveWorkspacePath(rawPath, workspaceRoot, false)
	if err != nil || rel == "" {
		return false, true
	}
	consistent = true
	for _, ev := range evs {
		if ev.Path == "" {
			continue
		}
		evRel := ""
		native := filepath.FromSlash(ev.Path)
		if !filepath.IsAbs(native) {
			p := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(native)), "./")
			if p != "" && p != "." && p != ".." && !strings.HasPrefix(p, "../") {
				evRel = p
			}
		} else if _, r, _, rerr := pathutil.ResolveWorkspacePath(ev.Path, workspaceRoot, false); rerr == nil {
			evRel = r
		}
		if evRel != rel {
			continue
		}
		covered = true
		if ev.IsDeletion || expectedSHA == "" || ev.ContentSHA256 == "" || ev.ContentSHA256 != expectedSHA {
			consistent = false
		}
	}
	return covered, consistent
}

func buildWorktreeStateMap(gitCtx *types.TrustedGitContext) map[string]string {
	if gitCtx == nil || !gitCtx.Available {
		return nil
	}
	out := make(map[string]string, len(gitCtx.FileHashes)+len(gitCtx.DeletedFiles)+1)
	if gitCtx.HeadFullSHA != "" {
		out["<HEAD>"] = gitCtx.HeadFullSHA
	}
	for k, v := range gitCtx.FileHashes {
		out[k] = v
	}
	for _, p := range gitCtx.DeletedFiles {
		out[p] = "<deleted>"
	}
	return out
}

func computeCodeRevHash(sb *sandbox.Sandbox, gitCtx *types.TrustedGitContext, mode types.DeliveryMode, artifactHashes map[string]string, unhashableArtifacts map[string]bool, inlineRev *types.InlineArtifactRev) (string, error) {
	if len(unhashableArtifacts) > 0 {
		return "", errors.New("one or more scope disk artifacts could not be hashed")
	}
	h := sha256.New()
	h.Write([]byte("mode:" + string(mode) + "\n"))
	if inlineRev != nil {
		h.Write([]byte("inline:" + inlineRev.SHA256 + "\n"))
	}
	artKeys := make([]string, 0, len(artifactHashes))
	for k := range artifactHashes {
		artKeys = append(artKeys, k)
	}
	slices.Sort(artKeys)
	for _, k := range artKeys {
		h.Write([]byte("art:" + k + "=" + artifactHashes[k] + "\n"))
	}
	if gitCtx != nil && gitCtx.Available {
		if !gitCtx.InventoryComplete {
			return "", errors.New("git inventory is incomplete")
		}
		h.Write([]byte("git_head:" + gitCtx.HeadFullSHA + "\n"))
		fhKeys := make([]string, 0, len(gitCtx.FileHashes))
		for k := range gitCtx.FileHashes {
			fhKeys = append(fhKeys, k)
		}
		slices.Sort(fhKeys)
		for _, k := range fhKeys {
			h.Write([]byte("fh:" + k + "=" + gitCtx.FileHashes[k] + "\n"))
		}
		if len(gitCtx.StagedFileHashes) > 0 {
			sfKeys := make([]string, 0, len(gitCtx.StagedFileHashes))
			for k := range gitCtx.StagedFileHashes {
				sfKeys = append(sfKeys, k)
			}
			slices.Sort(sfKeys)
			for _, k := range sfKeys {
				h.Write([]byte("sfh:" + k + "=" + gitCtx.StagedFileHashes[k] + "\n"))
			}
		}
		for _, d := range gitCtx.DeletedFiles {
			h.Write([]byte("del:" + d + "\n"))
		}
		for _, c := range gitCtx.ChangedFiles {
			h.Write([]byte("chg:" + c + "\n"))
		}
		for _, dr := range gitCtx.DirtyFiles {
			h.Write([]byte("drt:" + dr + "\n"))
		}
		return hex.EncodeToString(h.Sum(nil)), nil
	}
	if sb == nil {
		return "", errors.New("sandbox unavailable")
	}
	treeDigest, err := sb.HashWorkspaceTree()
	if err != nil {
		return "", err
	}
	h.Write([]byte("tree:" + treeDigest + "\n"))
	return hex.EncodeToString(h.Sum(nil)), nil
}

func hashScopeDiskArtifacts(sb *sandbox.Sandbox, req types.StartAuditRequest) (allPaths []string, hashes map[string]string, unhashable map[string]bool) {
	seen := map[string]bool{}
	hashes = map[string]string{}
	unhashable = map[string]bool{}
	add := func(p string) {
		// F-008: Preserve literal boundary whitespace on structured artifact/plan paths to match
		// pathutil.ResolveWorkspacePath(..., false) identity semantics.
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		allPaths = append(allPaths, p)
		if sb == nil {
			unhashable[p] = true
			return
		}
		if d, err := sb.HashWorkspaceFile(p); err == nil {
			hashes[p] = d
		} else {
			unhashable[p] = true
		}
	}
	if req.PlanPath != "" {
		add(req.PlanPath)
	}
	for _, p := range req.ArtifactPaths {
		add(p)
	}
	return allPaths, hashes, unhashable
}

func (s *Service) prepareReverifyRound(
	prepCtx context.Context,
	sess *types.Session,
	priorStatus types.JobStatus,
	req types.ReverifyRequest,
	validatedOpts []types.CandidateOption,
	sb *sandbox.Sandbox,
	trustWarnings []string,
) *reverifyPrepResult {
	updatedReq := sess.Request
	warnings := append([]string{}, trustWarnings...)

	// Compare inline artifact against the last COMPLETED round's revision; only persist into sess.InlineRevs upon completion.
	var inlineRev *types.InlineArtifactRev
	commitInlineRev := false
	if strings.TrimSpace(req.ArtifactText) != "" {
		prevText := ""
		if len(sess.InlineRevs) > 0 {
			prevText = sess.InlineRevs[len(sess.InlineRevs)-1].Text
		}
		rev := session.ComputeInlineRev(sess.TotalRounds+1, prevText, req.ArtifactText)
		inlineRev = &rev
		commitInlineRev = true
	} else if len(sess.InlineRevs) > 0 {
		prev := sess.InlineRevs[len(sess.InlineRevs)-1]
		rev := types.InlineArtifactRev{
			Round:   sess.TotalRounds + 1,
			SHA256:  prev.SHA256,
			Changed: false,
			Text:    prev.Text,
		}
		inlineRev = &rev
	} else if strings.TrimSpace(updatedReq.ArtifactText) != "" {
		// Interrupted Round 1 retry where initial inline text was never committed yet.
		rev := session.ComputeInlineRev(1, "", updatedReq.ArtifactText)
		inlineRev = &rev
		commitInlineRev = true
	}
	if len(req.ArtifactPaths) > 0 {
		updatedReq.ArtifactPaths = req.ArtifactPaths
	}
	if len(validatedOpts) > 0 {
		updatedReq.Options = validatedOpts
	}

	allScopePaths, artifactHashes, unhashableArtifacts := hashScopeDiskArtifacts(sb, updatedReq)
	activeOpts := updatedReq.Options
	candHash := ""
	candHashUncacheable := false
	if sess.AuditType == types.AuditOptionSelection {
		if h, herr := computeCandidateHash(activeOpts, updatedReq.ArtifactPaths, artifactHashes, unhashableArtifacts, inlineRev); herr == nil {
			candHash = h
		} else {
			candHashUncacheable = true
			warnings = appendUniqueWarnings(warnings, "option_selection artifact hashing unavailable (forcing full re-evaluation): "+herr.Error())
		}
	}

	// Partition removed-option findings into pendingArchivedBy (committed ONLY upon successful
	// round completion so failed/cancelled retries never duplicate archived entries).
	priorFindingsBy := map[string][]types.Finding{}
	pendingArchivedBy := map[string][]types.Finding{}
	activeOptSet := map[string]bool{}
	for _, id := range optionIDs(activeOpts) {
		activeOptSet[id] = true
	}
	for _, alias := range sess.ReviewerOrder {
		st := sess.Reviewers[alias]
		if st == nil || st.LatestResult == nil {
			continue
		}
		if sess.AuditType == types.AuditOptionSelection && len(activeOptSet) > 0 {
			var kept []types.Finding
			for _, f := range st.LatestResult.Findings {
				oid := strings.TrimSpace(f.OptionID)
				if oid != "" && !activeOptSet[oid] {
					archived := f
					archived.Status = types.StatusWithdrawn
					if archived.Summary != "" {
						archived.Summary += " [archived: candidate option removed]"
					} else {
						archived.Summary = "[archived: candidate option removed]"
					}
					pendingArchivedBy[alias] = append(pendingArchivedBy[alias], archived)
					continue
				}
				kept = append(kept, f)
			}
			priorFindingsBy[alias] = kept
		} else {
			priorFindingsBy[alias] = append([]types.Finding{}, st.LatestResult.Findings...)
		}
	}

	var gitCtx *types.TrustedGitContext
	codeRevHash := ""
	codeRevUncacheable := false
	if sess.AuditType == types.AuditCodeDelivery {
		gc := sb.CollectTrustedGitContext(prepCtx, updatedReq.DiffBase, sess.DeliveryMode)
		gitCtx = &gc
		if h, herr := computeCodeRevHash(sb, gitCtx, sess.DeliveryMode, artifactHashes, unhashableArtifacts, inlineRev); herr == nil {
			codeRevHash = h
		} else {
			codeRevUncacheable = true
			warnings = appendUniqueWarnings(warnings, "code_delivery revision hashing unavailable (forcing full re-evaluation): "+herr.Error())
		}
	}
	curWT := buildWorktreeStateMap(gitCtx)

	// Determine which reviewers to run based on reverify_scope, option_selection candidate binding,
	// F-015 code_delivery workspace revision binding, and F-006 v2 provenance gating.
	scope := req.ReverifyScope
	if scope == "" {
		scope = s.cfg.Defaults.ReverifyScope
	}
	if scope == "" {
		scope = types.ScopeFailingOnly
	}
	forceAllForRevChange := false
	if sess.AuditType == types.AuditOptionSelection {
		if candHashUncacheable || candHash == "" {
			forceAllForRevChange = true
		} else {
			for _, alias := range sess.ReviewerOrder {
				if st := sess.Reviewers[alias]; st != nil && st.EvaluatedCandidateHash != candHash {
					forceAllForRevChange = true
					break
				}
			}
		}
	} else if sess.AuditType == types.AuditCodeDelivery {
		if codeRevUncacheable || codeRevHash == "" {
			forceAllForRevChange = true
		} else {
			for _, alias := range sess.ReviewerOrder {
				st := sess.Reviewers[alias]
				if st == nil || st.LatestVerdict != types.VerdictPass {
					continue
				}
				if st.EvaluatedCodeRevHash != codeRevHash {
					forceAllForRevChange = true
					break
				}
				// F-015: Also verify every file cited/inspected by a cached passing reviewer
				// (covers .gitignored generated files that Git status/diff omits).
				for rel, prevH := range st.EvaluatedCitedHashes {
					curH := hashWorkspaceFileOrMissing(sb, rel)
					if prevH == "" || curH == "" || curH != prevH {
						forceAllForRevChange = true
						break
					}
				}
				if forceAllForRevChange {
					break
				}
			}
		}
	}

	var toRun []string
	for _, alias := range sess.ReviewerOrder {
		st := sess.Reviewers[alias]
		if st == nil {
			continue
		}
		// F-002 & F-006: Never reuse a cached PASS when the reviewer lacks v2.0 provenance,
		// subsequently recorded a provider error, has an uncleared failed-command obligation,
		// or still owes required path inspections.
		hasValidProvenance := gate.IsSupportedPolicyVersion(st.EvaluatedPolicyVersion) && strings.TrimSpace(st.EvaluatedEvidenceDigest) != ""
		hasPendingFailedCmds := len(recoverFailedVerifyCmds(sess, alias, st)) > 0
		if forceAllForRevChange || scope == types.ScopeAll || st.LatestVerdict != types.VerdictPass ||
			!hasValidProvenance ||
			strings.TrimSpace(st.LastError) != "" || hasPendingFailedCmds || len(st.PendingInspectPaths) > 0 ||
			priorStatus == types.JobInterrupted || priorStatus == types.JobFailed {
			toRun = append(toRun, alias)
		}
	}
	if len(toRun) == 0 {
		toRun = append(toRun, sess.ReviewerOrder...)
	}

	reqPathsBy := map[string][]string{}
	deltaHintsBy := map[string][]string{}
	codeRevChangedBy := map[string]bool{}
	for _, alias := range toRun {
		st := sess.Reviewers[alias]
		seenReq := map[string]bool{}
		var rpaths []string
		addReq := func(p string) {
			if p != "" && !seenReq[p] {
				seenReq[p] = true
				rpaths = append(rpaths, p)
			}
		}
		for _, p := range allScopePaths {
			mustInspect := req.ColdStart || len(req.ArtifactPaths) > 0 || sess.SubstantiveRound == 0 || unhashableArtifacts[p]
			if !mustInspect {
				if st == nil || st.EvaluatedArtifactHashes == nil || st.EvaluatedArtifactHashes[p] == "" || st.EvaluatedArtifactHashes[p] != artifactHashes[p] {
					mustInspect = true
				}
			}
			if mustInspect {
				addReq(p)
			}
		}
		if st != nil && sess.AuditType == types.AuditCodeDelivery && curWT != nil {
			prevHead := st.EvaluatedWorktreeHashes["<HEAD>"]
			curHead := curWT["<HEAD>"]
			if prevHead != "" && curHead != "" && prevHead != curHead {
				codeRevChangedBy[alias] = true
				if diffNames, ok := sb.DiffNamesBetween(prepCtx, prevHead, curHead); ok {
					seenDelta := map[string]bool{}
					var hints []string
					for _, p := range diffNames {
						if sb.IsSensitivePath(p) || isCommonLockfilePath(p) || seenDelta[p] {
							continue
						}
						seenDelta[p] = true
						hints = append(hints, p)
					}
					if len(hints) > 0 {
						slices.Sort(hints)
						deltaHintsBy[alias] = hints
					}
				}
			}
		}
		if st != nil && st.LatestVerdict == types.VerdictNeedsHostEvidence {
			if sess.AuditType == types.AuditCodeDelivery &&
				(codeRevUncacheable || codeRevHash == "" || st.EvaluatedCodeRevHash == "" || st.EvaluatedCodeRevHash != codeRevHash) {
				codeRevChangedBy[alias] = true
			}
			for rel, prevH := range st.EvaluatedCitedHashes {
				curH := hashWorkspaceFileOrMissing(sb, rel)
				if prevH == "" || curH == "" || curH != prevH {
					codeRevChangedBy[alias] = true
				}
			}
			if curWT != nil {
				if st.EvaluatedWorktreeHashes["<HEAD>"] != curWT["<HEAD>"] {
					codeRevChangedBy[alias] = true
				}
				for rel, curVal := range curWT {
					if rel == "<HEAD>" {
						continue
					}
					if st.EvaluatedWorktreeHashes[rel] != curVal {
						codeRevChangedBy[alias] = true
					}
				}
				for rel := range st.EvaluatedWorktreeHashes {
					if rel == "<HEAD>" {
						continue
					}
					if _, stillPresent := curWT[rel]; !stillPresent {
						codeRevChangedBy[alias] = true
					}
				}
			}
		}
		reqPathsBy[alias] = rpaths
	}

	unchangedPriorBy := map[string][]string{}
	unchangedKnownBy := map[string]bool{}
	verifiedStage1By := map[string][]types.VerifiedStage1Citation{}
	verifiedStage1KnownBy := map[string]bool{}
	if !req.ColdStart && sess.SubstantiveRound > 0 {
		for _, alias := range toRun {
			verifiedStage1KnownBy[alias] = true
			st := sess.Reviewers[alias]
			if st == nil {
				continue
			}
			reqSet := map[string]bool{}
			for _, rp := range reqPathsBy[alias] {
				if _, rel, _, rerr := pathutil.ResolveWorkspacePath(rp, sb.Root(), false); rerr == nil {
					reqSet[rel] = true
				} else {
					reqSet[filepath.ToSlash(rp)] = true
				}
			}
			hashCache := map[string]string{}
			getHash := func(rel string) string {
				if h, ok := hashCache[rel]; ok {
					return h
				}
				h := hashWorkspaceFileOrMissing(sb, rel)
				hashCache[rel] = h
				return h
			}
			if len(st.EvaluatedCitedHashes) > 0 {
				unchangedKnownBy[alias] = true
				var unchanged []string
				for rel, prevH := range st.EvaluatedCitedHashes {
					if prevH == "" || reqSet[rel] {
						continue
					}
					if getHash(rel) == prevH {
						unchanged = append(unchanged, rel)
					}
				}
				if len(unchanged) > 0 {
					slices.Sort(unchanged)
					unchangedPriorBy[alias] = unchanged
				}
			}
			if len(st.VerifiedStage1Citations) > 0 {
				var verified []types.VerifiedStage1Citation
				for _, vc := range st.VerifiedStage1Citations {
					if vc.Path == "" || vc.ContentSHA256 == "" || reqSet[vc.Path] {
						continue
					}
					if getHash(vc.Path) == vc.ContentSHA256 {
						verified = append(verified, vc)
					}
				}
				if len(verified) > 0 {
					verifiedStage1By[alias] = verified
				}
			}
		}
	}

	return &reverifyPrepResult{
		updatedRequest:        updatedReq,
		warnings:              warnings,
		inlineRev:             inlineRev,
		commitInlineRev:       commitInlineRev,
		artifactHashes:        artifactHashes,
		gitCtx:                gitCtx,
		submittedOpts:         optionIDs(activeOpts),
		candHash:              candHash,
		codeRevHash:           codeRevHash,
		toRun:                 toRun,
		reqPathsBy:            reqPathsBy,
		deltaHintsBy:          deltaHintsBy,
		codeRevChangedBy:      codeRevChangedBy,
		unchangedPriorBy:      unchangedPriorBy,
		unchangedKnownBy:      unchangedKnownBy,
		verifiedStage1By:      verifiedStage1By,
		verifiedStage1KnownBy: verifiedStage1KnownBy,
		priorFindingsBy:       priorFindingsBy,
		pendingArchivedBy:     pendingArchivedBy,
	}
}
