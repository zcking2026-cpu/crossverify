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
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

var errPreLaunchCancelled = errors.New("orchestrator: reverify cancelled before launch")

type roundCoordinator struct {
	cfg            *config.Config
	store          *session.Store
	prompts        *prompts.Builder
	locks          *session.KeyedMutex
	jobs           *jobManager
	dispatcher     *roundDispatcher
	onReverifyPrep func(auditID string)
}

func newRoundCoordinator(
	cfg *config.Config,
	store *session.Store,
	promptBuilder *prompts.Builder,
	locks *session.KeyedMutex,
	jobs *jobManager,
	dispatcher *roundDispatcher,
	onReverifyPrep func(auditID string),
) *roundCoordinator {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	if promptBuilder == nil {
		promptBuilder = prompts.NewBuilder(cfg.PromptsDir)
	}
	if locks == nil {
		locks = session.NewKeyedMutex()
	}
	if jobs == nil {
		jobs = newJobManager()
	}
	return &roundCoordinator{
		cfg:            cfg,
		store:          store,
		prompts:        promptBuilder,
		locks:          locks,
		jobs:           jobs,
		dispatcher:     dispatcher,
		onReverifyPrep: onReverifyPrep,
	}
}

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
	updatedRequest        persistence.PersistedAuditSpec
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

func resolveEffectiveMaxTurns(cfg *config.Config, auditType types.AuditType, isSubstantiveReverify bool, reqMaxTurns int) int {
	if reqMaxTurns > 0 {
		return reqMaxTurns
	}
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	if isSubstantiveReverify && cfg.Defaults.ReverifyMaxTurns > 0 {
		return cfg.Defaults.ReverifyMaxTurns
	}
	switch auditType {
	case types.AuditDesignOrPlan:
		if cfg.Defaults.DesignMaxTurns > 0 {
			return cfg.Defaults.DesignMaxTurns
		}
	case types.AuditOptionSelection:
		if cfg.Defaults.OptionSelectionMaxTurns > 0 {
			return cfg.Defaults.OptionSelectionMaxTurns
		}
		return config.DefaultOptionSelectionMaxTurns
	}
	if cfg.Defaults.MaxTurnsPerRound > 0 {
		return cfg.Defaults.MaxTurnsPerRound
	}
	return 20
}

func resolveEffectiveEffort(cfg *config.Config, auditType types.AuditType, isSubstantiveReverify bool, reqEffort, modelDefault string) string {
	if reqEffort != "" {
		return reqEffort
	}
	if cfg == nil {
		return modelDefault
	}
	if isSubstantiveReverify && cfg.Defaults.ReverifyReasoningEffort != "" {
		return cfg.Defaults.ReverifyReasoningEffort
	}
	switch auditType {
	case types.AuditDesignOrPlan:
		if cfg.Defaults.DesignReasoningEffort != "" {
			return cfg.Defaults.DesignReasoningEffort
		}
	case types.AuditOptionSelection:
		if cfg.Defaults.OptionSelectionReasoningEffort != "" {
			return cfg.Defaults.OptionSelectionReasoningEffort
		}
	}
	return modelDefault
}

func baselineEffortForModel(cfg *config.Config, m types.ModelConfig, fallback string) string {
	if cfg != nil {
		for _, cfgM := range cfg.Models {
			if strings.EqualFold(cfgM.Alias, m.Alias) || strings.EqualFold(cfgM.Model, m.Model) {
				return cfgM.ReasoningEffort
			}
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

func recoverFailedVerifyCmds(sess *persistence.Session, alias string, st *persistence.ReviewerState) []types.ExecutedCommandResult {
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

func hashScopeDiskArtifacts(sb *sandbox.Sandbox, req persistence.PersistedAuditSpec) (allPaths []string, hashes map[string]string, unhashable map[string]bool) {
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

func (rc *roundCoordinator) StartAudit(ctx context.Context, req transport.StartAuditRequest, hostClientName string) (string, *activeJob, error) {
	if strings.TrimSpace(req.WorkspacePath) == "" {
		return "", nil, errors.New("workspace_path is required")
	}
	if strings.TrimSpace(req.Objective) == "" {
		return "", nil, errors.New("objective is required")
	}
	if req.AuditType == "" {
		req.AuditType = types.AuditCodeDelivery
	}
	switch req.AuditType {
	case types.AuditCodeDelivery, types.AuditDesignOrPlan, types.AuditGeneralArtifact, types.AuditOptionSelection:
	default:
		return "", nil, fmt.Errorf("invalid audit_type %q", req.AuditType)
	}
	if req.DeliveryMode != "" {
		req.DeliveryMode = types.DeliveryMode(strings.ToLower(strings.TrimSpace(string(req.DeliveryMode))))
		switch req.DeliveryMode {
		case types.DeliveryPreCommit, types.DeliveryCommitted:
		default:
			return "", nil, fmt.Errorf("invalid delivery_mode %q (allowed: pre_commit, committed)", req.DeliveryMode)
		}
	} else if req.AuditType == types.AuditCodeDelivery {
		req.DeliveryMode = types.DeliveryPreCommit
	}
	if (req.AuditType == types.AuditDesignOrPlan || req.AuditType == types.AuditGeneralArtifact) &&
		len(req.ArtifactPaths) == 0 && strings.TrimSpace(req.ArtifactText) == "" {
		return "", nil, fmt.Errorf("audit_type %q requires artifact_paths or artifact_text", req.AuditType)
	}
	if req.AuditType == types.AuditOptionSelection {
		cleanOpts, err := normalizeAndValidateOptions(req.Options)
		if err != nil {
			return "", nil, err
		}
		req.Options = cleanOpts
	}

	effOverride, err := config.ValidateReasoningEffort(req.ReasoningEffort)
	if err != nil {
		return "", nil, err
	}
	if err := config.ValidateOverrideMaxTurns(req.MaxTurns); err != nil {
		return "", nil, err
	}

	normWS, err := config.NormalizeWorkspacePath(req.WorkspacePath)
	if err != nil {
		return "", nil, err
	}
	hostFamily := config.DetectHostFamily(req.CallerFamily, os.Getenv("CROSSVERIFY_HOST_FAMILY"), hostClientName)
	reviewers, err := config.SelectReviewers(rc.cfg, config.SelectionRequest{
		HostFamily:      hostFamily,
		Models:          req.Models,
		ReviewerCount:   req.ReviewerCount,
		TargetFamilies:  req.TargetFamilies,
		AllowSameFamily: req.AllowSameFamily,
	})
	if err != nil {
		return "", nil, err
	}

	var trustedCmds map[string]types.VerifyCommand
	var trustWarnings []string
	if req.AuditType != types.AuditOptionSelection {
		trustedCmds, trustWarnings = config.ResolveTrustedCommands(rc.cfg, normWS)
	}
	denyGlobs := config.ResolveProjectDenyGlobs(rc.cfg, normWS)
	sb, err := sandbox.New(req.WorkspacePath, trustedCmds, denyGlobs)
	if err != nil {
		return "", nil, err
	}

	auditID, err := session.NewAuditID()
	if err != nil {
		return "", nil, err
	}
	attemptID, err := session.NewAttemptID()
	if err != nil {
		return "", nil, err
	}
	now := time.Now().UTC()
	persistedSpec := startRequestToPersistedSpec(req)
	sess := &persistence.Session{
		SchemaVersion:   persistence.CurrentSessionSchemaVersion,
		AuditID:         auditID,
		Status:          types.JobRunning,
		OwnerPID:        os.Getpid(),
		HostFamily:      hostFamily,
		AuditType:       req.AuditType,
		DeliveryMode:    req.DeliveryMode,
		WorkspacePath:   normWS,
		Request:         persistedSpec,
		ExplicitTargets: len(req.Models) > 0 || len(req.TargetFamilies) > 0,
		MaxRounds:       rc.cfg.Defaults.MaxRounds,
		ActiveAttempt:   &persistence.ActiveAttempt{AttemptID: attemptID, StartedAt: now},
		Reviewers:       map[string]*persistence.ReviewerState{},
		ReviewerOrder:   make([]string, 0, len(reviewers)),
		Warnings:        trustWarnings,
		Progress: types.ProgressSnapshot{
			AuditID:   auditID,
			Status:    types.JobRunning,
			Round:     1,
			Activity:  "starting verification audit",
			UpdatedAt: now,
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	for _, m := range reviewers {
		sess.ReviewerOrder = append(sess.ReviewerOrder, m.Alias)
		sess.Reviewers[m.Alias] = &persistence.ReviewerState{Model: m}
	}
	var pendingInline *types.InlineArtifactRev
	if strings.TrimSpace(req.ArtifactText) != "" {
		rev := session.ComputeInlineRev(1, "", req.ArtifactText)
		pendingInline = &rev
	}

	allScopePaths, artifactHashes, unhashableArtifacts := hashScopeDiskArtifacts(sb, persistedSpec)
	reqPathsBy := map[string][]string{}
	for _, alias := range sess.ReviewerOrder {
		reqPathsBy[alias] = append([]string{}, allScopePaths...)
	}

	candHash := ""
	if req.AuditType == types.AuditOptionSelection {
		if h, herr := computeCandidateHash(req.Options, req.ArtifactPaths, artifactHashes, unhashableArtifacts, pendingInline); herr == nil {
			candHash = h
		} else {
			sess.Warnings = appendUniqueWarnings(sess.Warnings, "option_selection artifact hashing unavailable (caching disabled): "+herr.Error())
		}
	}

	if err := rc.store.ClearCancelMarker(auditID); err != nil {
		return "", nil, err
	}
	if err := rc.store.Save(sess); err != nil {
		return "", nil, err
	}
	rc.jobs.ClearFailedSave(auditID)

	var gitCtx *types.TrustedGitContext
	codeRevHash := ""
	if req.AuditType == types.AuditCodeDelivery {
		gc := sb.CollectTrustedGitContext(ctx, req.DiffBase, req.DeliveryMode)
		gitCtx = &gc
		if h, herr := computeCodeRevHash(sb, gitCtx, req.DeliveryMode, artifactHashes, unhashableArtifacts, pendingInline); herr == nil {
			codeRevHash = h
		}
	}

	sysPrompt := rc.prompts.SystemPrompt(req.AuditType, sb.TrustedCommandIDs())
	userPrompt := rc.prompts.InitialUserPromptWithContext(persistedSpecToPromptInput(persistedSpec), gitCtx)

	opts := roundLaunchOptions{
		maxTurns:        resolveEffectiveMaxTurns(rc.cfg, req.AuditType, false, req.MaxTurns),
		reqEffort:       effOverride,
		isSubstRev:      false,
		trustedCmds:     trustedCmds,
		requiredPathsBy: reqPathsBy,
		artifactHashes:  artifactHashes,
		gitCtx:          gitCtx,
		submittedOpts:   optionIDs(req.Options),
		candidateHash:   candHash,
		codeRevHash:     codeRevHash,
		attemptID:       attemptID,
		attemptStart:    now,
	}

	job := rc.dispatcher.LaunchRound(sess, sb, sess.ReviewerOrder, sysPrompt, func(alias string, st *persistence.ReviewerState, priorF []types.Finding, priorFailed []types.ExecutedCommandResult) string {
		return userPrompt
	}, req.HostCommandOutputs, pendingInline, true, false, "", nil, opts)

	return auditID, job, nil
}

func (rc *roundCoordinator) Reverify(ctx context.Context, req transport.ReverifyRequest) (string, *activeJob, *transport.AuditResponse, error) {
	if strings.TrimSpace(req.AuditID) == "" {
		return "", nil, nil, errors.New("audit_id is required")
	}
	effOverride, err := config.ValidateReasoningEffort(req.ReasoningEffort)
	if err != nil {
		return "", nil, nil, err
	}
	if err := config.ValidateOverrideMaxTurns(req.MaxTurns); err != nil {
		return "", nil, nil, err
	}

	// Atomically reserve req.AuditID in jobs BEFORE loading/mutating session to prevent TOCTOU races.
	// F-012: Wire a real cancellable prepCtx into the placeholder so Cancel() during snapshot preparation
	// immediately interrupts Git/artifact prep and prevents launching the provider round.
	prepCtx, prepCancel := context.WithCancel(ctx)
	placeholder := &activeJob{
		done: make(chan struct{}),
		progress: types.ProgressSnapshot{
			AuditID:   req.AuditID,
			Status:    types.JobRunning,
			Activity:  "preparing re-verification round",
			UpdatedAt: time.Now().UTC(),
		},
	}
	placeholder.cancel = func() {
		placeholder.mu.Lock()
		placeholder.cancelled = true
		placeholder.mu.Unlock()
		prepCancel()
	}
	failedSave, hasFailedSave, err := rc.jobs.Reserve(req.AuditID, placeholder)
	if err != nil {
		prepCancel()
		return "", nil, nil, err
	}

	launched := false
	defer func() {
		prepCancel()
		if !launched {
			rc.jobs.Complete(req.AuditID, placeholder)
			close(placeholder.done)
		}
	}()

	abortPreLaunchCancel := func(attemptID string, attemptStart time.Time) (*transport.AuditResponse, error) {
		if attemptID == "" {
			// Cancelled before Step A claimed an attempt on disk: return a read-only cancelled view
			// without opening UpdateTx or mutating persisted disk state.
			clean, lerr := rc.store.Load(req.AuditID)
			if lerr != nil {
				return nil, fmt.Errorf("load audit %s during cancellation: %w", req.AuditID, lerr)
			}
			resp := buildAuditResponse(clean)
			resp.Status = types.JobCancelled
			resp.Error = "cancelled by user"
			return resp, nil
		}

		unlock := rc.locks.Lock(req.AuditID)
		defer unlock()

		var snapshot *persistence.Session
		updated, txErr := rc.store.UpdateTx(req.AuditID, func(clean *persistence.Session, _ *session.StoreTx) error {
			nowC := time.Now().UTC()
			if clean.ActiveAttempt != nil && clean.ActiveAttempt.AttemptID == attemptID && !hasAttemptRecord(clean, attemptID) {
				finalizeAttempt(clean, attemptID, attemptStart, nowC, string(types.JobCancelled), 0, "cancelled by user", types.RoundTelemetry{
					DurationMs: nowC.Sub(attemptStart).Milliseconds(),
				})
				clean.Status = types.JobCancelled
				clean.LastError = "cancelled by user"
				clean.UpdatedAt = nowC
				clean.Progress = types.ProgressSnapshot{
					AuditID:   clean.AuditID,
					Status:    types.JobCancelled,
					Round:     clean.TotalRounds,
					Activity:  "cancelled",
					UpdatedAt: nowC,
				}
				return nil
			}
			snapshot = clean
			return errTxNoChange
		})
		if txErr != nil {
			if errors.Is(txErr, errTxNoChange) && snapshot != nil {
				if snapshot.Status != types.JobCancelled && hasAttemptRecord(snapshot, attemptID) {
					// Attempt was cancelled earlier, then superseded by a newer attempt; return cancelled view.
					resp := buildAuditResponse(snapshot)
					resp.Status = types.JobCancelled
					resp.Error = "cancelled by user"
					return resp, nil
				}
				return buildAuditResponse(snapshot), nil
			}
			return nil, fmt.Errorf("save cancelled audit %s: %w", req.AuditID, txErr)
		}
		return buildAuditResponse(updated), nil
	}

	sess, err := rc.store.Load(req.AuditID)
	if err != nil {
		return "", nil, nil, fmt.Errorf("load audit %s: %w", req.AuditID, err)
	}
	if sess.Status == types.JobRunning {
		if !matchesFailedSave(failedSave, hasFailedSave, sess) {
			return "", nil, nil, fmt.Errorf("audit %s is currently running in another process (pid %d)", req.AuditID, sess.OwnerPID)
		}
	}

	// Validate request options and sandbox BEFORE transitioning session to JobRunning on disk.
	var validatedOpts []types.CandidateOption
	if sess.AuditType == types.AuditOptionSelection && len(req.Options) > 0 {
		cleanOpts, oerr := normalizeAndValidateOptions(req.Options)
		if oerr != nil {
			return "", nil, nil, oerr
		}
		validatedOpts = cleanOpts
		req.Options = cleanOpts
	}
	ws := strings.TrimSpace(sess.WorkspacePath)
	if ws == "" {
		ws = sess.Request.WorkspacePath
	}
	var trustedCmds map[string]types.VerifyCommand
	var trustWarnings []string
	if sess.AuditType != types.AuditOptionSelection {
		trustedCmds, trustWarnings = config.ResolveTrustedCommands(rc.cfg, ws)
	}
	denyGlobs := config.ResolveProjectDenyGlobs(rc.cfg, ws)
	sb, err := sandbox.New(ws, trustedCmds, denyGlobs)
	if err != nil {
		return "", nil, nil, err
	}

	// Step A (Attempt Claim): Atomically finalize any dangling interrupted attempt, clear any stale
	// cancel marker, and persist JobRunning + ActiveAttempt inside cross-process Store.UpdateTx
	// BEFORE slow Git/artifact preparation.
	attemptID, err := session.NewAttemptID()
	if err != nil {
		return "", nil, nil, err
	}
	attemptStart := time.Now().UTC()
	var priorStatus types.JobStatus

	claimSess, claimErr := func() (*persistence.Session, error) {
		unlock := rc.locks.Lock(req.AuditID)
		defer unlock()

		claimed, txErr := rc.store.UpdateTx(req.AuditID, func(diskSess *persistence.Session, tx *session.StoreTx) error {
			if placeholder.isCancelled() || prepCtx.Err() != nil {
				return errPreLaunchCancelled
			}
			if diskSess.Status == types.JobRunning && !matchesFailedSave(failedSave, hasFailedSave, diskSess) {
				return fmt.Errorf("audit %s is currently running in another process (pid %d)", req.AuditID, diskSess.OwnerPID)
			}
			priorStatus = diskSess.Status
			if matchesFailedSave(failedSave, hasFailedSave, diskSess) {
				priorStatus = types.JobInterrupted
			}
			if diskSess.ActiveAttempt != nil {
				finalizeAttempt(diskSess, diskSess.ActiveAttempt.AttemptID, diskSess.ActiveAttempt.StartedAt, attemptStart, string(types.JobInterrupted), 0, diskSess.LastError, types.RoundTelemetry{})
			}
			if err := tx.ClearCancelMarker(); err != nil {
				return err
			}
			diskSess.Status = types.JobRunning
			diskSess.OwnerPID = os.Getpid()
			diskSess.LastError = ""
			diskSess.UpdatedAt = attemptStart
			diskSess.ActiveAttempt = &persistence.ActiveAttempt{AttemptID: attemptID, StartedAt: attemptStart}
			diskSess.Progress = types.ProgressSnapshot{
				AuditID:   diskSess.AuditID,
				Status:    types.JobRunning,
				Round:     diskSess.TotalRounds + 1,
				Activity:  "preparing re-verification round",
				UpdatedAt: attemptStart,
			}
			return nil
		})
		if txErr != nil {
			return nil, txErr
		}
		placeholder.mu.Lock()
		placeholder.attemptID = attemptID
		placeholder.mu.Unlock()
		return claimed, nil
	}()
	if claimErr != nil {
		if errors.Is(claimErr, errPreLaunchCancelled) {
			resp, cerr := abortPreLaunchCancel("", attemptStart)
			return req.AuditID, nil, resp, cerr
		}
		return "", nil, nil, claimErr
	}
	rc.jobs.ClearFailedSave(req.AuditID)

	// Run preparation + test prep hook STRICTLY OUTSIDE locks.
	prepRes := rc.prepareReverifyRound(prepCtx, claimSess, priorStatus, req, validatedOpts, sb, trustWarnings)
	if rc.onReverifyPrep != nil {
		rc.onReverifyPrep(claimSess.AuditID)
	}

	// Step B (Pre-Launch Commit): Atomically verify neither same-process nor cross-process
	// cancellation arrived during preparation before persisting updated Request and launching work.
	launchSess, preLaunchErr := func() (*persistence.Session, error) {
		unlock := rc.locks.Lock(claimSess.AuditID)
		defer unlock()

		now := time.Now().UTC()
		return rc.store.UpdateTx(claimSess.AuditID, func(freshSess *persistence.Session, tx *session.StoreTx) error {
			if placeholder.isCancelled() || prepCtx.Err() != nil || tx.IsCancelRequested(attemptID) ||
				freshSess.ActiveAttempt == nil || freshSess.ActiveAttempt.AttemptID != attemptID || hasAttemptRecord(freshSess, attemptID) {
				return errPreLaunchCancelled
			}
			freshSess.Status = types.JobRunning
			freshSess.OwnerPID = os.Getpid()
			freshSess.LastError = ""
			freshSess.UpdatedAt = now
			freshSess.Request = prepRes.updatedRequest
			freshSess.Warnings = prepRes.warnings
			activityMsg := fmt.Sprintf("starting re-verification round (%d reviewer(s))", len(prepRes.toRun))
			if req.TriageOnly {
				activityMsg = fmt.Sprintf("starting pre-code triage alignment round (%d reviewer(s))", len(prepRes.toRun))
			}
			freshSess.Progress = types.ProgressSnapshot{
				AuditID:   freshSess.AuditID,
				Status:    types.JobRunning,
				Round:     freshSess.TotalRounds + 1,
				Activity:  activityMsg,
				UpdatedAt: now,
			}
			return nil
		})
	}()
	if preLaunchErr != nil {
		if errors.Is(preLaunchErr, errPreLaunchCancelled) {
			resp, cerr := abortPreLaunchCancel(attemptID, attemptStart)
			return req.AuditID, nil, resp, cerr
		}
		rc.jobs.RecordSaveErr(placeholder, claimSess.AuditID, attemptID, preLaunchErr)
		return "", nil, nil, preLaunchErr
	}
	rc.jobs.ClearFailedSave(launchSess.AuditID)

	isSubstRev := launchSess.SubstantiveRound > 0
	sysPrompt := rc.prompts.SystemPrompt(launchSess.AuditType, sb.TrustedCommandIDs())
	opts := roundLaunchOptions{
		maxTurns:              resolveEffectiveMaxTurns(rc.cfg, launchSess.AuditType, isSubstRev, req.MaxTurns),
		reqEffort:             effOverride,
		isSubstRev:            isSubstRev,
		triageOnly:            req.TriageOnly,
		trustedCmds:           trustedCmds,
		requiredPathsBy:       prepRes.reqPathsBy,
		unchangedPriorBy:      prepRes.unchangedPriorBy,
		unchangedKnownBy:      prepRes.unchangedKnownBy,
		verifiedStage1By:      prepRes.verifiedStage1By,
		verifiedStage1KnownBy: prepRes.verifiedStage1KnownBy,
		codeRevChangedBy:      prepRes.codeRevChangedBy,
		artifactHashes:        prepRes.artifactHashes,
		gitCtx:                prepRes.gitCtx,
		submittedOpts:         prepRes.submittedOpts,
		candidateHash:         prepRes.candHash,
		codeRevHash:           prepRes.codeRevHash,
		priorFindingsBy:       prepRes.priorFindingsBy,
		pendingArchivedBy:     prepRes.pendingArchivedBy,
		attemptID:             attemptID,
		attemptStart:          attemptStart,
	}

	job := rc.dispatcher.LaunchRound(launchSess, sb, prepRes.toRun, sysPrompt, func(alias string, st *persistence.ReviewerState, priorF []types.Finding, priorFailed []types.ExecutedCommandResult) string {
		allArch := append([]types.Finding{}, st.ArchivedFindings...)
		allArch = append(allArch, prepRes.pendingArchivedBy[alias]...)
		return rc.prompts.ReverifyUserPromptWithDeltaHints(persistedSpecToPromptInput(launchSess.Request), reverifyRequestToPromptInput(req), priorF, allArch, priorFailed, prepRes.inlineRev, req.ColdStart, prepRes.gitCtx, prepRes.deltaHintsBy[alias])
	}, req.HostCommandOutputs, prepRes.inlineRev, prepRes.commitInlineRev, req.ColdStart, req.AuthorResponse, placeholder, opts)
	launched = true

	return launchSess.AuditID, job, nil, nil
}

func (rc *roundCoordinator) prepareReverifyRound(
	prepCtx context.Context,
	sess *persistence.Session,
	priorStatus types.JobStatus,
	req transport.ReverifyRequest,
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
		scope = rc.cfg.Defaults.ReverifyScope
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
