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
	"sync"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/gate"
	"crossverify/internal/pathutil"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

type activeJob struct {
	mu          sync.Mutex
	cancel      context.CancelFunc
	cancelled   bool
	attemptID   string
	done        chan struct{}
	progress    types.ProgressSnapshot
	saveErr     error
	subscribers map[int]engine.ProgressCallback
	nextSubID   int
}

func (j *activeJob) isCancelled() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.cancelled
}

func (j *activeJob) subscribe(cb engine.ProgressCallback) func() {
	if cb == nil {
		return func() {}
	}
	j.mu.Lock()
	id := j.nextSubID
	j.nextSubID++
	if j.subscribers == nil {
		j.subscribers = map[int]engine.ProgressCallback{}
	}
	j.subscribers[id] = cb
	j.mu.Unlock()
	return func() {
		j.mu.Lock()
		delete(j.subscribers, id)
		j.mu.Unlock()
	}
}

func (j *activeJob) publish(snap types.ProgressSnapshot) {
	j.mu.Lock()
	j.progress = snap
	cbs := make([]engine.ProgressCallback, 0, len(j.subscribers))
	for _, cb := range j.subscribers {
		cbs = append(cbs, cb)
	}
	j.mu.Unlock()
	for _, cb := range cbs {
		cb(snap)
	}
}

func (j *activeJob) snapshot() types.ProgressSnapshot {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.progress
}

type Service struct {
	cfg     *config.Config
	store   *session.Store
	engines *engine.Registry
	prompts *prompts.Builder

	cancelWaitTimeout     time.Duration
	onPostRoundValidation func(auditID string)
	onReverifyPrep        func(auditID string)
	onCancelBeforeReload  func(auditID string)

	mu          sync.Mutex
	finalizeMu  sync.Mutex
	active      map[string]*activeJob
	failedSaves map[string]error
}

func New(cfg *config.Config, store *session.Store, engines *engine.Registry, promptBuilder *prompts.Builder) *Service {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	if promptBuilder == nil {
		promptBuilder = prompts.NewBuilder(cfg.PromptsDir)
	}
	return &Service{
		cfg:         cfg,
		store:       store,
		engines:     engines,
		prompts:     promptBuilder,
		active:      map[string]*activeJob{},
		failedSaves: map[string]error{},
	}
}

func (s *Service) clampWait(explicit *int) int {
	w := s.cfg.Defaults.WaitSeconds
	if explicit != nil {
		w = *explicit
	}
	if w < 0 {
		w = 0
	}
	if w > 50 {
		w = 50
	}
	return w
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

// restoreUnresolvedPriorFindings atomically restores all unresolved prior findings onto res so a
// round rejected by post-round snapshot/artifact consistency checks can never permanently close,
// downgrade, relocate, or reassign an existing blocker (F-020).
func restoreUnresolvedPriorFindings(res *types.RoundResult, priorFindings []types.Finding) {
	if res == nil || len(priorFindings) == 0 {
		return
	}
	idxByID := make(map[string]int, len(res.Findings))
	for i, f := range res.Findings {
		if f.ID != "" {
			idxByID[f.ID] = i
		}
	}
	for _, prev := range priorFindings {
		if prev.Status == types.StatusFixed || prev.Status == types.StatusWithdrawn {
			continue
		}
		if idx, present := idxByID[prev.ID]; present {
			res.Findings[idx].Status = prev.Status
			res.Findings[idx].Severity = prev.Severity
			res.Findings[idx].Location = prev.Location
			res.Findings[idx].OptionID = prev.OptionID
		} else {
			res.Findings = append(res.Findings, prev)
			idxByID[prev.ID] = len(res.Findings) - 1
		}
	}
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
			if (cr.Status == "executed" && cr.ExitCode != 0) || cr.Status == "timeout" {
				found := false
				for i, ex := range tracked {
					if ex.CommandID == cr.CommandID && slices.Equal(ex.Command, cr.Command) {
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
					if ex.CommandID == cr.CommandID && slices.Equal(ex.Command, cr.Command) {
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
		if (cr.Status == "executed" && cr.ExitCode != 0) || cr.Status == "timeout" {
			found := false
			for i, ex := range out {
				if ex.CommandID == cr.CommandID && slices.Equal(ex.Command, cr.Command) {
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

func hasAttemptRecord(sess *types.Session, attemptID string) bool {
	if sess == nil || attemptID == "" {
		return false
	}
	for _, rec := range sess.AttemptLog {
		if rec.AttemptID == attemptID {
			return true
		}
	}
	return false
}

func appendUniqueWarnings(existing []string, extra ...string) []string {
	seen := map[string]bool{}
	for _, w := range existing {
		seen[w] = true
	}
	for _, w := range extra {
		w = strings.TrimSpace(w)
		if w != "" && !seen[w] {
			seen[w] = true
			existing = append(existing, w)
		}
	}
	return existing
}

func finalizeAttempt(sess *types.Session, attemptID string, startedAt, completedAt time.Time, status string, roundNumber int, errMsg string, tel types.RoundTelemetry) {
	if attemptID == "" {
		return
	}
	for _, rec := range sess.AttemptLog {
		if rec.AttemptID == attemptID {
			sess.ActiveAttempt = nil
			return
		}
	}
	sess.AttemptLog = append(sess.AttemptLog, types.AttemptRecord{
		AttemptID:   attemptID,
		RoundNumber: roundNumber,
		Status:      status,
		Error:       errMsg,
		StartedAt:   startedAt,
		CompletedAt: completedAt,
		Telemetry:   tel,
	})
	sess.CumulativeUsage.Add(tel.TotalUsage)
	sess.LatestTelemetry = &tel
	sess.ActiveAttempt = nil
}

type roundLaunchOptions struct {
	maxTurns          int
	reqEffort         string
	isSubstRev        bool
	triageOnly        bool
	trustedCmds       map[string]types.VerifyCommand
	requiredPathsBy       map[string][]string
	unchangedPriorBy      map[string][]string
	unchangedKnownBy      map[string]bool
	verifiedStage1By      map[string][]types.VerifiedStage1Citation
	verifiedStage1KnownBy map[string]bool
	codeRevChangedBy      map[string]bool
	artifactHashes    map[string]string
	gitCtx            *types.TrustedGitContext
	submittedOpts     []string
	candidateHash     string
	codeRevHash       string
	priorFindingsBy   map[string][]types.Finding
	pendingArchivedBy map[string][]types.Finding
	attemptID         string
	attemptStart      time.Time
}

func (s *Service) StartAudit(ctx context.Context, req types.StartAuditRequest, hostClientName string, onProgress engine.ProgressCallback) (*types.AuditResponse, error) {
	if strings.TrimSpace(req.WorkspacePath) == "" {
		return nil, errors.New("workspace_path is required")
	}
	if strings.TrimSpace(req.Objective) == "" {
		return nil, errors.New("objective is required")
	}
	if req.AuditType == "" {
		req.AuditType = types.AuditCodeDelivery
	}
	switch req.AuditType {
	case types.AuditCodeDelivery, types.AuditDesignOrPlan, types.AuditGeneralArtifact, types.AuditOptionSelection:
	default:
		return nil, fmt.Errorf("invalid audit_type %q", req.AuditType)
	}
	if req.DeliveryMode != "" {
		req.DeliveryMode = types.DeliveryMode(strings.ToLower(strings.TrimSpace(string(req.DeliveryMode))))
		switch req.DeliveryMode {
		case types.DeliveryPreCommit, types.DeliveryCommitted:
		default:
			return nil, fmt.Errorf("invalid delivery_mode %q (allowed: pre_commit, committed)", req.DeliveryMode)
		}
	} else if req.AuditType == types.AuditCodeDelivery {
		req.DeliveryMode = types.DeliveryPreCommit
	}
	if (req.AuditType == types.AuditDesignOrPlan || req.AuditType == types.AuditGeneralArtifact) &&
		len(req.ArtifactPaths) == 0 && strings.TrimSpace(req.ArtifactText) == "" {
		return nil, fmt.Errorf("audit_type %q requires artifact_paths or artifact_text", req.AuditType)
	}
	if req.AuditType == types.AuditOptionSelection {
		cleanOpts, err := normalizeAndValidateOptions(req.Options)
		if err != nil {
			return nil, err
		}
		req.Options = cleanOpts
	}

	effOverride, err := config.ValidateReasoningEffort(req.ReasoningEffort)
	if err != nil {
		return nil, err
	}
	if err := config.ValidateOverrideMaxTurns(req.MaxTurns); err != nil {
		return nil, err
	}

	normWS, err := config.NormalizeWorkspacePath(req.WorkspacePath)
	if err != nil {
		return nil, err
	}
	hostFamily := config.DetectHostFamily(req.CallerFamily, os.Getenv("CROSSVERIFY_HOST_FAMILY"), hostClientName)
	reviewers, err := config.SelectReviewers(s.cfg, config.SelectionRequest{
		HostFamily:      hostFamily,
		Models:          req.Models,
		ReviewerCount:   req.ReviewerCount,
		TargetFamilies:  req.TargetFamilies,
		AllowSameFamily: req.AllowSameFamily,
	})
	if err != nil {
		return nil, err
	}

	var trustedCmds map[string]types.VerifyCommand
	var trustWarnings []string
	if req.AuditType != types.AuditOptionSelection {
		trustedCmds, trustWarnings = config.ResolveTrustedCommands(s.cfg, normWS)
	}
	denyGlobs := config.ResolveProjectDenyGlobs(s.cfg, normWS)
	sb, err := sandbox.New(req.WorkspacePath, trustedCmds, denyGlobs)
	if err != nil {
		return nil, err
	}

	auditID := session.NewAuditID()
	attemptID := session.NewAttemptID()
	now := time.Now().UTC()
	sess := &types.Session{
		AuditID:         auditID,
		Status:          types.JobRunning,
		OwnerPID:        os.Getpid(),
		HostFamily:      hostFamily,
		AuditType:       req.AuditType,
		DeliveryMode:    req.DeliveryMode,
		WorkspacePath:   normWS,
		Request:         req,
		ExplicitTargets: len(req.Models) > 0 || len(req.TargetFamilies) > 0,
		MaxRounds:       s.cfg.Defaults.MaxRounds,
		ActiveAttempt:   &types.ActiveAttempt{AttemptID: attemptID, StartedAt: now},
		Reviewers:       map[string]*types.ReviewerState{},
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
		sess.Reviewers[m.Alias] = &types.ReviewerState{Model: m}
	}
	var pendingInline *types.InlineArtifactRev
	if strings.TrimSpace(req.ArtifactText) != "" {
		rev := session.ComputeInlineRev(1, "", req.ArtifactText)
		pendingInline = &rev
	}

	allScopePaths, artifactHashes, unhashableArtifacts := hashScopeDiskArtifacts(sb, req)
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

	if err := s.store.ClearCancelMarker(auditID); err != nil {
		return nil, err
	}
	if err := s.store.Save(sess); err != nil {
		return nil, err
	}
	s.mu.Lock()
	delete(s.failedSaves, auditID)
	s.mu.Unlock()

	var gitCtx *types.TrustedGitContext
	codeRevHash := ""
	if req.AuditType == types.AuditCodeDelivery {
		gc := sb.CollectTrustedGitContext(ctx, req.DiffBase, req.DeliveryMode)
		gitCtx = &gc
		if h, herr := computeCodeRevHash(sb, gitCtx, req.DeliveryMode, artifactHashes, unhashableArtifacts, pendingInline); herr == nil {
			codeRevHash = h
		}
	}

	sysPrompt := s.prompts.SystemPrompt(req.AuditType, sb.TrustedCommandIDs())
	userPrompt := s.prompts.InitialUserPromptWithContext(req, gitCtx)

	opts := roundLaunchOptions{
		maxTurns:        s.resolveEffectiveMaxTurns(req.AuditType, false, req.MaxTurns),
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

	job := s.launchRound(sess, sb, sess.ReviewerOrder, sysPrompt, func(alias string, st *types.ReviewerState, priorF []types.Finding, priorFailed []types.ExecutedCommandResult) string {
		return userPrompt
	}, req.HostCommandOutputs, pendingInline, true, false, "", nil, opts)

	return s.waitForJob(ctx, auditID, job, s.clampWait(req.WaitSeconds), onProgress)
}

func (s *Service) Reverify(ctx context.Context, req types.ReverifyRequest, onProgress engine.ProgressCallback) (*types.AuditResponse, error) {
	if strings.TrimSpace(req.AuditID) == "" {
		return nil, errors.New("audit_id is required")
	}
	effOverride, err := config.ValidateReasoningEffort(req.ReasoningEffort)
	if err != nil {
		return nil, err
	}
	if err := config.ValidateOverrideMaxTurns(req.MaxTurns); err != nil {
		return nil, err
	}

	// Atomically reserve req.AuditID in s.active BEFORE loading/mutating session to prevent TOCTOU races.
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
	s.mu.Lock()
	if _, running := s.active[req.AuditID]; running {
		s.mu.Unlock()
		prepCancel()
		return nil, fmt.Errorf("audit %s is currently running; wait for completion or cancel before reverifying", req.AuditID)
	}
	hadFailedSave := s.failedSaves[req.AuditID] != nil
	s.active[req.AuditID] = placeholder
	s.mu.Unlock()

	launched := false
	defer func() {
		prepCancel()
		if !launched {
			s.mu.Lock()
			if s.active[req.AuditID] == placeholder {
				delete(s.active, req.AuditID)
			}
			s.mu.Unlock()
			close(placeholder.done)
		}
	}()

	abortPreLaunchCancel := func(attemptID string, attemptStart time.Time) (*types.AuditResponse, error) {
		s.finalizeMu.Lock()
		defer s.finalizeMu.Unlock()
		clean, lerr := s.store.Load(req.AuditID)
		if lerr != nil {
			return nil, fmt.Errorf("load audit %s during cancellation: %w", req.AuditID, lerr)
		}
		needsSave := false
		nowC := time.Now().UTC()
		if attemptID != "" && clean.ActiveAttempt != nil && clean.ActiveAttempt.AttemptID == attemptID && !hasAttemptRecord(clean, attemptID) {
			finalizeAttempt(clean, attemptID, attemptStart, nowC, string(types.JobCancelled), 0, "cancelled by user", types.RoundTelemetry{
				DurationMs: nowC.Sub(attemptStart).Milliseconds(),
			})
			needsSave = true
		}
		if clean.Status != types.JobCancelled {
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
			needsSave = true
		}
		if needsSave {
			if serr := s.store.Save(clean); serr != nil {
				return nil, fmt.Errorf("save cancelled audit %s: %w", req.AuditID, serr)
			}
		}
		return buildAuditResponse(clean), nil
	}

	sess, err := s.store.Load(req.AuditID)
	if err != nil {
		return nil, fmt.Errorf("load audit %s: %w", req.AuditID, err)
	}
	if sess.Status == types.JobRunning {
		if hadFailedSave && sess.OwnerPID == os.Getpid() {
			// Prior async worker in this process exited with a terminal save failure; recover cleanly as interrupted.
			sess.Status = types.JobInterrupted
		} else {
			return nil, fmt.Errorf("audit %s is currently running in another process (pid %d)", req.AuditID, sess.OwnerPID)
		}
	}

	// Validate request options and sandbox BEFORE transitioning session to JobRunning on disk.
	var validatedOpts []types.CandidateOption
	if sess.AuditType == types.AuditOptionSelection && len(req.Options) > 0 {
		cleanOpts, oerr := normalizeAndValidateOptions(req.Options)
		if oerr != nil {
			return nil, oerr
		}
		validatedOpts = cleanOpts
		req.Options = cleanOpts
	}
	var trustedCmds map[string]types.VerifyCommand
	var trustWarnings []string
	if sess.AuditType != types.AuditOptionSelection {
		trustedCmds, trustWarnings = config.ResolveTrustedCommands(s.cfg, sess.WorkspacePath)
	}
	denyGlobs := config.ResolveProjectDenyGlobs(s.cfg, sess.WorkspacePath)
	sb, err := sandbox.New(sess.Request.WorkspacePath, trustedCmds, denyGlobs)
	if err != nil {
		return nil, err
	}

	// F-012: Atomically finalize any dangling interrupted attempt, clear any stale cancel marker from
	// a prior completed/cancelled round, and persist JobRunning + ActiveAttempt BEFORE starting slow
	// Git/artifact preparation so BOTH same-process and cross-process Cancel() calls immediately see
	// an active running attempt and can never be lost or return a stale completed response!
	attemptID := session.NewAttemptID()
	attemptStart := time.Now().UTC()
	s.finalizeMu.Lock()
	if placeholder.isCancelled() || prepCtx.Err() != nil {
		s.finalizeMu.Unlock()
		return abortPreLaunchCancel("", attemptStart)
	}
	diskSess, lerr := s.store.Load(req.AuditID)
	if lerr != nil {
		s.finalizeMu.Unlock()
		return nil, fmt.Errorf("reload audit %s before preparation: %w", req.AuditID, lerr)
	}
	if diskSess.Status == types.JobRunning && !(hadFailedSave && diskSess.OwnerPID == os.Getpid()) {
		s.finalizeMu.Unlock()
		return nil, fmt.Errorf("audit %s is currently running in another process (pid %d)", req.AuditID, diskSess.OwnerPID)
	}
	if diskSess.ActiveAttempt != nil {
		finalizeAttempt(diskSess, diskSess.ActiveAttempt.AttemptID, diskSess.ActiveAttempt.StartedAt, attemptStart, string(types.JobInterrupted), 0, diskSess.LastError, types.RoundTelemetry{})
	}
	if err := s.store.ClearCancelMarker(req.AuditID); err != nil {
		s.finalizeMu.Unlock()
		return nil, err
	}
	diskSess.Status = types.JobRunning
	diskSess.OwnerPID = os.Getpid()
	diskSess.LastError = ""
	diskSess.UpdatedAt = attemptStart
	diskSess.ActiveAttempt = &types.ActiveAttempt{AttemptID: attemptID, StartedAt: attemptStart}
	diskSess.Progress = types.ProgressSnapshot{
		AuditID:   diskSess.AuditID,
		Status:    types.JobRunning,
		Round:     diskSess.TotalRounds + 1,
		Activity:  "preparing re-verification round",
		UpdatedAt: attemptStart,
	}
	if err := s.store.Save(diskSess); err != nil {
		s.finalizeMu.Unlock()
		return nil, err
	}
	placeholder.mu.Lock()
	placeholder.attemptID = attemptID
	placeholder.mu.Unlock()
	s.finalizeMu.Unlock()
	s.mu.Lock()
	delete(s.failedSaves, req.AuditID)
	s.mu.Unlock()

	// Preserve pre-prep status on in-memory working copy (needed for failing_only recovery check)
	// while keeping diskSess.Request untouched on disk until pre-launch cancel check succeeds.
	priorStatus := sess.Status
	sess = diskSess
	sess.Status = priorStatus
	sess.Warnings = trustWarnings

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
	} else if strings.TrimSpace(sess.Request.ArtifactText) != "" {
		// Interrupted Round 1 retry where initial inline text was never committed yet.
		rev := session.ComputeInlineRev(1, "", sess.Request.ArtifactText)
		inlineRev = &rev
		commitInlineRev = true
	}
	if len(req.ArtifactPaths) > 0 {
		sess.Request.ArtifactPaths = req.ArtifactPaths
	}
	if len(validatedOpts) > 0 {
		sess.Request.Options = validatedOpts
	}

	allScopePaths, artifactHashes, unhashableArtifacts := hashScopeDiskArtifacts(sb, sess.Request)
	activeOpts := sess.Request.Options
	candHash := ""
	candHashUncacheable := false
	if sess.AuditType == types.AuditOptionSelection {
		if h, herr := computeCandidateHash(activeOpts, sess.Request.ArtifactPaths, artifactHashes, unhashableArtifacts, inlineRev); herr == nil {
			candHash = h
		} else {
			candHashUncacheable = true
			sess.Warnings = appendUniqueWarnings(sess.Warnings, "option_selection artifact hashing unavailable (forcing full re-evaluation): "+herr.Error())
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
		gc := sb.CollectTrustedGitContext(prepCtx, sess.Request.DiffBase, sess.DeliveryMode)
		gitCtx = &gc
		if h, herr := computeCodeRevHash(sb, gitCtx, sess.DeliveryMode, artifactHashes, unhashableArtifacts, inlineRev); herr == nil {
			codeRevHash = h
		} else {
			codeRevUncacheable = true
			sess.Warnings = appendUniqueWarnings(sess.Warnings, "code_delivery revision hashing unavailable (forcing full re-evaluation): "+herr.Error())
		}
	}
	curWT := buildWorktreeStateMap(gitCtx)

	// Determine which reviewers to run based on reverify_scope, option_selection candidate binding,
	// and F-015 code_delivery workspace revision binding (never reuse stale PASS from an earlier revision).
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
		// F-002: Never reuse a cached PASS when the reviewer subsequently recorded a provider error,
		// has an uncleared failed-command obligation, or still owes required path inspections.
		hasPendingFailedCmds := len(recoverFailedVerifyCmds(sess, alias, st)) > 0
		if forceAllForRevChange || scope == types.ScopeAll || st.LatestVerdict != types.VerdictPass ||
			strings.TrimSpace(st.LastError) != "" || hasPendingFailedCmds || len(st.PendingInspectPaths) > 0 ||
			sess.Status == types.JobInterrupted || sess.Status == types.JobFailed {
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
		// Hard-blocking RequiredInspectPaths contains ONLY caller-declared explicit scope documents
		// (`plan_path` and `artifact_paths`), required on Round 1, cold_start, re-passed artifact_paths,
		// or when the explicit document itself changed on disk since prior inspection.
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
		// When HEAD advances between code_delivery rounds, invalidate zero-read host-only continuation
		// and collect non-lockfile incremental changed paths as an ADVISORY prompt hint (never a hard
		// Rule 2 blocker, so lockfiles and unrelated branch commits cannot block PASS).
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
		// F-005 & F-002: On NEEDS_HOST_EVIDENCE continuation, invalidate zero-read host-only
		// continuation whenever ANY previously cited/inspected file, working-tree fingerprint, HEAD commit,
		// or code revision hash drifted since the deferral round.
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

	if s.onReverifyPrep != nil {
		s.onReverifyPrep(sess.AuditID)
	}

	// F-012: Atomically verify neither same-process nor cross-process cancellation arrived during
	// preparation BEFORE persisting updated request metadata or launching provider work!
	now := time.Now().UTC()
	s.finalizeMu.Lock()
	freshSess, lerr := s.store.Load(sess.AuditID)
	if lerr != nil {
		s.finalizeMu.Unlock()
		return nil, fmt.Errorf("reload audit %s before launch: %w", sess.AuditID, lerr)
	}
	if placeholder.isCancelled() || prepCtx.Err() != nil || s.store.IsCancelRequestedForAttempt(sess.AuditID, attemptID) ||
		freshSess.ActiveAttempt == nil || freshSess.ActiveAttempt.AttemptID != attemptID || hasAttemptRecord(freshSess, attemptID) {
		s.finalizeMu.Unlock()
		return abortPreLaunchCancel(attemptID, attemptStart)
	}
	freshSess.Status = types.JobRunning
	freshSess.OwnerPID = os.Getpid()
	freshSess.LastError = ""
	freshSess.UpdatedAt = now
	freshSess.Request = sess.Request
	freshSess.Warnings = sess.Warnings
	activityMsg := fmt.Sprintf("starting re-verification round (%d reviewer(s))", len(toRun))
	if req.TriageOnly {
		activityMsg = fmt.Sprintf("starting pre-code triage alignment round (%d reviewer(s))", len(toRun))
	}
	freshSess.Progress = types.ProgressSnapshot{
		AuditID:   freshSess.AuditID,
		Status:    types.JobRunning,
		Round:     freshSess.TotalRounds + 1,
		Activity:  activityMsg,
		UpdatedAt: now,
	}
	if err := s.store.Save(freshSess); err != nil {
		s.finalizeMu.Unlock()
		return nil, err
	}
	s.finalizeMu.Unlock()
	sess = freshSess
	s.mu.Lock()
	delete(s.failedSaves, sess.AuditID)
	s.mu.Unlock()

	isSubstRev := sess.SubstantiveRound > 0
	sysPrompt := s.prompts.SystemPrompt(sess.AuditType, sb.TrustedCommandIDs())
	opts := roundLaunchOptions{
		maxTurns:          s.resolveEffectiveMaxTurns(sess.AuditType, isSubstRev, req.MaxTurns),
		reqEffort:         effOverride,
		isSubstRev:        isSubstRev,
		triageOnly:        req.TriageOnly,
		trustedCmds:       trustedCmds,
		requiredPathsBy:       reqPathsBy,
		unchangedPriorBy:      unchangedPriorBy,
		unchangedKnownBy:      unchangedKnownBy,
		verifiedStage1By:      verifiedStage1By,
		verifiedStage1KnownBy: verifiedStage1KnownBy,
		codeRevChangedBy:      codeRevChangedBy,
		artifactHashes:    artifactHashes,
		gitCtx:            gitCtx,
		submittedOpts:     optionIDs(activeOpts),
		candidateHash:     candHash,
		codeRevHash:       codeRevHash,
		priorFindingsBy:   priorFindingsBy,
		pendingArchivedBy: pendingArchivedBy,
		attemptID:         attemptID,
		attemptStart:      attemptStart,
	}

	job := s.launchRound(sess, sb, toRun, sysPrompt, func(alias string, st *types.ReviewerState, priorF []types.Finding, priorFailed []types.ExecutedCommandResult) string {
		allArch := append([]types.Finding{}, st.ArchivedFindings...)
		allArch = append(allArch, pendingArchivedBy[alias]...)
		return s.prompts.ReverifyUserPromptWithDeltaHints(sess.Request, req, priorF, allArch, priorFailed, inlineRev, req.ColdStart, gitCtx, deltaHintsBy[alias])
	}, req.HostCommandOutputs, inlineRev, commitInlineRev, req.ColdStart, req.AuthorResponse, placeholder, opts)
	launched = true

	return s.waitForJob(ctx, sess.AuditID, job, s.clampWait(req.WaitSeconds), onProgress)
}

func (s *Service) launchRound(
	sess *types.Session,
	sb *sandbox.Sandbox,
	aliasesToRun []string,
	sysPrompt string,
	userPromptFor func(alias string, st *types.ReviewerState, priorF []types.Finding, priorFailed []types.ExecutedCommandResult) string,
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
		s.mu.Lock()
		s.active[sess.AuditID] = job
		s.mu.Unlock()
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

	go func() {
		roundStart := time.Now()
		defer func() {
			cancel()
			s.mu.Lock()
			if s.active[sess.AuditID] == job {
				delete(s.active, sess.AuditID)
			}
			s.mu.Unlock()
			close(job.done)
		}()

		type modelExecResult struct {
			alias         string
			origBaseline  string
			priorFindings []types.Finding
			priorFailed   []types.ExecutedCommandResult
			outcome       engine.RoundOutcome
			err           error
		}
		results := make([]modelExecResult, len(aliasesToRun))
		nextSubstantive := sess.SubstantiveRound + 1
		if opts.triageOnly {
			nextSubstantive = sess.SubstantiveRound
		}

		var wg sync.WaitGroup
		for i, alias := range aliasesToRun {
			st := sess.Reviewers[alias]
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
			effForTarget := s.resolveEffectiveEffort(sess.AuditType, opts.isSubstRev, opts.reqEffort, origEffort)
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
				eng, err := s.engines.Get(target.Engine)
				if err != nil {
					results[idx] = modelExecResult{alias: alias, origBaseline: origEff, priorFindings: priorF, priorFailed: pFailed, err: err}
					return
				}
				var fallbacks []types.ModelConfig
				allowFailover := !sess.ExplicitTargets
				if allowFailover {
					rawFallbacks := config.FallbackCandidates(s.cfg, target, sess.HostFamily, sess.Request.TargetFamilies, sess.Request.AllowSameFamily, sess.ReviewerOrder)
					for _, fb := range rawFallbacks {
						fbEff := s.resolveEffectiveEffort(sess.AuditType, opts.isSubstRev, opts.reqEffort, fb.ReasoningEffort)
						fallbacks = append(fallbacks, applyEffortCopy(fb, fbEff))
					}
				}
				out, err := eng.RunRound(jobCtx, engine.RoundRequest{
					AuditID:                   sess.AuditID,
					AuditType:                 sess.AuditType,
					DeliveryMode:              sess.DeliveryMode,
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
					SoftContextBytes:          s.cfg.Defaults.SoftContextBytes,
					HardContextBytes:          s.cfg.Defaults.HardContextBytes,
					SubstantiveRound:          nextSubstantive,
					MaxRounds:                 sess.MaxRounds,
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
						return s.store.IsCancelRequestedForAttempt(sess.AuditID, opts.attemptID)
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

		now := time.Now().UTC()

		// Serialize terminal finalization + disk save against Cancel() and GetStatus() interrupted recovery,
		// reloading strictly from the persisted session so separate snapshots can never rewrite one attempt.
		s.finalizeMu.Lock()
		defer s.finalizeMu.Unlock()

		recordSaveErr := func(saveErr error) {
			if saveErr != nil {
				job.mu.Lock()
				job.saveErr = saveErr
				job.mu.Unlock()
				s.mu.Lock()
				s.failedSaves[sess.AuditID] = saveErr
				s.mu.Unlock()
			} else {
				s.mu.Lock()
				delete(s.failedSaves, sess.AuditID)
				s.mu.Unlock()
			}
		}

		persisted, loadErr := s.store.Load(sess.AuditID)
		if loadErr != nil {
			recordSaveErr(fmt.Errorf("reload audit %s for finalization: %w", sess.AuditID, loadErr))
			return
		}
		if hasAttemptRecord(persisted, opts.attemptID) || persisted.ActiveAttempt == nil || persisted.ActiveAttempt.AttemptID != opts.attemptID {
			// Already durably finalized by Cancel timeout or interrupted recovery.
			// Never rewrite terminal status/verdict or append a duplicate record, BUT if Cancel timed out
			// with empty usage (Calls == 0), backfill the late worker's measured usage (counted once)
			// and any observed failed verifier commands so billable usage & obligations are never lost.
			updatedLate := false
			for i := range persisted.AttemptLog {
				rec := &persisted.AttemptLog[i]
				if rec.AttemptID == opts.attemptID && rec.Status == string(types.JobCancelled) && rec.Telemetry.TotalUsage.Calls == 0 && roundTel.TotalUsage.Calls > 0 {
					rec.Telemetry = roundTel
					rec.CompletedAt = now
					persisted.CumulativeUsage.Add(roundTel.TotalUsage)
					telCopy := roundTel
					persisted.LatestTelemetry = &telCopy
					updatedLate = true
					break
				}
			}
			for _, r := range results {
				if st := persisted.Reviewers[r.alias]; st != nil && len(r.outcome.ExecutedCmds) > 0 {
					st.FailedVerifyCmds = updateFailedVerifyCmds(r.priorFailed, r.outcome.ExecutedCmds, hostOutputs, opts.trustedCmds)
					st.FailedVerifyCmdsTracked = true
					updatedLate = true
				}
			}
			if updatedLate {
				persisted.UpdatedAt = now
				recordSaveErr(s.store.Save(persisted))
			}
			return
		}

		// F-004: Reload untouched session from disk on ANY cancellation (including cancellations
		// arriving during post-round Git validation after in-memory reviewer mutations), preserving
		// prior completed reviewer findings/ledgers/transcripts while recording usage and observed
		// failed-command obligations exactly once.
		saveCancelled := func(cancelTime time.Time) {
			clean, cerr := s.store.Load(sess.AuditID)
			if cerr != nil {
				recordSaveErr(fmt.Errorf("reload audit %s for cancellation: %w", sess.AuditID, cerr))
				return
			}
			for _, r := range results {
				if len(r.outcome.Warnings) > 0 {
					clean.Warnings = appendUniqueWarnings(clean.Warnings, r.outcome.Warnings...)
				}
				if st := clean.Reviewers[r.alias]; st != nil && len(r.outcome.ExecutedCmds) > 0 {
					st.FailedVerifyCmds = updateFailedVerifyCmds(r.priorFailed, r.outcome.ExecutedCmds, hostOutputs, opts.trustedCmds)
					st.FailedVerifyCmdsTracked = true
				}
			}
			clean.Status = types.JobCancelled
			clean.LastError = "cancelled by user"
			clean.UpdatedAt = cancelTime
			finalizeAttempt(clean, opts.attemptID, opts.attemptStart, cancelTime, string(types.JobCancelled), 0, clean.LastError, roundTel)
			clean.Progress = types.ProgressSnapshot{
				AuditID:   clean.AuditID,
				Status:    types.JobCancelled,
				Round:     clean.TotalRounds,
				Activity:  "cancelled",
				UpdatedAt: cancelTime,
			}
			recordSaveErr(s.store.Save(clean))
		}

		for _, r := range results {
			if len(r.outcome.Warnings) > 0 {
				persisted.Warnings = appendUniqueWarnings(persisted.Warnings, r.outcome.Warnings...)
			}
			// Always persist any newly observed failed verifier commands even if the round failed/cancelled.
			if st := persisted.Reviewers[r.alias]; st != nil && len(r.outcome.ExecutedCmds) > 0 {
				st.FailedVerifyCmds = updateFailedVerifyCmds(r.priorFailed, r.outcome.ExecutedCmds, hostOutputs, opts.trustedCmds)
				st.FailedVerifyCmdsTracked = true
			}
		}

		// Check cancellation before finalizing session state.
		if jobCtx.Err() == context.Canceled || s.store.IsCancelRequestedForAttempt(persisted.AuditID, opts.attemptID) {
			saveCancelled(now)
			return
		}

		failedModels := map[string]string{}
		anyConsumesRound := false
		for _, r := range results {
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
				}
				continue
			}
			if st != nil {
				// Restore baseline configured reasoning_effort so one-round overrides never leak.
				persistedModel := r.outcome.UsedModel
				persistedModel.ReasoningEffort = s.baselineEffortForModel(persistedModel, r.origBaseline)
				st.Model = persistedModel
				st.LatestResult = r.outcome.Eval.Result
				st.LatestVerdict = r.outcome.Eval.Result.Verdict
				st.Transcript = r.outcome.Transcript
				st.LastFailedTranscript = nil
				st.Dialect = r.outcome.Dialect
				st.TurnsUsed = r.outcome.TurnsUsed
				st.ToolCalls = r.outcome.ToolCalls
				st.RequestedHostCmds = append([]string{}, r.outcome.Eval.Result.Stage2CodeAndTests.RequestedHostCommands...)
				st.FailedVerifyCmds = updateFailedVerifyCmds(r.priorFailed, r.outcome.ExecutedCmds, hostOutputs, opts.trustedCmds)
				st.FailedVerifyCmdsTracked = true
				st.EvaluatedCodeRevHash = opts.codeRevHash
				// F-016: Record EvaluatedArtifactHashes STRICTLY when delivered FileEvidence bytes match
				// the pre-round artifact hash (preventing mid-round edit-then-revert from caching stale assessments!).
				driftedArtifact := ""
				var updatedHashes map[string]string
				if len(opts.artifactHashes) > 0 {
					updatedHashes = map[string]string{}
					for k, prevH := range st.EvaluatedArtifactHashes {
						if curH, exists := opts.artifactHashes[k]; exists && prevH == curH {
							updatedHashes[k] = prevH
						}
					}
					for k, curH := range opts.artifactHashes {
						covered, consistent := evidenceMatchesArtifactHash(r.outcome.InspectedEvidence, k, sb.Root(), curH)
						if covered && !consistent {
							delete(updatedHashes, k)
							if driftedArtifact == "" {
								driftedArtifact = k
							}
						} else if covered && consistent {
							updatedHashes[k] = curH
						}
					}
					st.EvaluatedArtifactHashes = updatedHashes
				} else {
					st.EvaluatedArtifactHashes = nil
				}
				if persisted.AuditType == types.AuditOptionSelection {
					allArtifactsVerified := driftedArtifact == "" && opts.candidateHash != ""
					if allArtifactsVerified {
						for k, curH := range opts.artifactHashes {
							if updatedHashes[k] != curH {
								allArtifactsVerified = false
								break
							}
						}
					}
					if allArtifactsVerified {
						st.EvaluatedCandidateHash = opts.candidateHash
					} else {
						st.EvaluatedCandidateHash = ""
					}
				} else {
					st.EvaluatedCandidateHash = opts.candidateHash
				}
				if driftedArtifact != "" {
					// F-020: Never allow findings closed against drifted mid-round artifact bytes to persist.
					restoreUnresolvedPriorFindings(st.LatestResult, r.priorFindings)
					if st.LatestVerdict == types.VerdictPass || st.LatestVerdict == types.VerdictNeedsHostEvidence {
						downgraded := types.VerdictFail
						if !opts.triageOnly && persisted.MaxRounds > 0 && nextSubstantive >= persisted.MaxRounds {
							downgraded = types.VerdictEscalate
						}
						reason := fmt.Sprintf("Rule 2: inspected artifact %q bytes did not match pre-round artifact hash (mid-round edit or edit-then-revert); cannot PASS or cache assessment", driftedArtifact)
						st.LatestVerdict = downgraded
						if st.LatestResult != nil {
							st.LatestResult.Verdict = downgraded
							st.LatestResult.GateNotes = append(st.LatestResult.GateNotes, reason)
						}
						anyConsumesRound = true
					} else if st.LatestResult != nil {
						st.LatestResult.GateNotes = append(st.LatestResult.GateNotes, fmt.Sprintf("Rule 2: inspected artifact %q bytes did not match pre-round artifact hash; restored unresolved prior findings", driftedArtifact))
					}
				}
				// Only explicit scope docs (tracked via EvaluatedArtifactHashes) are hard-required;
				// clear any legacy PendingInspectPaths so unrelated branch files never block PASS.
				st.PendingInspectPaths = nil
				// F-005: Record tool-time content fingerprints STRICTLY from FileEvidence delivered to the reviewer
				// (never re-reading post-round disk bytes at finalization). If the SAME path returned conflicting
				// content fingerprints across reads within one round, invalidate its baseline ("") so host-only
				// continuation can never carry forward stale citations across versions.
				prevCited := st.EvaluatedCitedHashes
				toolTimeHashes := map[string]string{}
				conflictedPaths := map[string]bool{}
				citedSet := map[string]bool{}
				if st.LatestResult != nil {
					for _, p := range gate.ExtractCitedWorkspacePaths(st.LatestResult.Stage1PlanChecks, sb.Root()) {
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
				if len(citedSet) > 0 {
					unchangedSet := map[string]bool{}
					for _, up := range opts.unchangedPriorBy[r.alias] {
						unchangedSet[up] = true
					}
					citedHashes := make(map[string]string, len(citedSet))
					for p := range citedSet {
						if h, ok := toolTimeHashes[p]; ok {
							citedHashes[p] = h
						} else if prevCited != nil && prevCited[p] != "" && (len(r.outcome.InspectedEvidence) == 0 || unchangedSet[p]) {
							// Preserve previously grounded fingerprint on zero-read host-only continuation
							// or when an unchanged prior IMPLEMENTED file was carried over without re-reading.
							citedHashes[p] = prevCited[p]
						} else {
							// Unfingerprinted or conflicted file forces re-inspection on next NEEDS_HOST_EVIDENCE reverify.
							citedHashes[p] = ""
						}
					}
					st.EvaluatedCitedHashes = citedHashes
				} else {
					st.EvaluatedCitedHashes = nil
				}
				if driftedArtifact == "" && len(r.outcome.Eval.VerifiedStage1Citations) > 0 {
					prevVerifiedHash := map[string]string{}
					for _, pvc := range opts.verifiedStage1By[r.alias] {
						if pvc.Path != "" && pvc.ContentSHA256 != "" {
							prevVerifiedHash[fmt.Sprintf("%s\x00%d\x00%d", pvc.Path, pvc.StartLine, pvc.EndLine)] = pvc.ContentSHA256
						}
					}
					var nextVerified []types.VerifiedStage1Citation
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
					st.VerifiedStage1Citations = nextVerified
				} else {
					st.VerifiedStage1Citations = nil
				}
				st.EvaluatedWorktreeHashes = buildWorktreeStateMap(opts.gitCtx)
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
				revTel := types.RoundTelemetry{
					DurationMs: r.outcome.DurationMs,
					Attempts:   r.outcome.Attempts,
				}
				for _, at := range r.outcome.Attempts {
					revTel.TotalUsage.Add(at.Usage)
				}
				st.LastTelemetry = &revTel
				st.LastError = ""
			}
			if r.outcome.Eval.ConsumesSubstantiveRound {
				anyConsumesRound = true
			}
		}

		// F-004, F-020 & F-022: Fail-closed post-round verification for delivery_mode=committed so neither
		// mid-round worktree edits (including edit-then-revert), HEAD shifts, nor .gitignored files
		// can ground PASS, NEEDS_HOST_EVIDENCE, or closure of prior unresolved findings.
		if persisted.AuditType == types.AuditCodeDelivery && persisted.DeliveryMode == types.DeliveryCommitted {
			needCommittedCheck := false
			for _, r := range results {
				if r.err != nil {
					continue
				}
				if st := persisted.Reviewers[r.alias]; st != nil && (st.LatestVerdict == types.VerdictPass || st.LatestVerdict == types.VerdictNeedsHostEvidence || len(r.priorFindings) > 0) {
					needCommittedCheck = true
					break
				}
			}
			if needCommittedCheck {
				if s.onPostRoundValidation != nil {
					s.onPostRoundValidation(persisted.AuditID)
				}
				postGit := sb.CollectTrustedGitContext(jobCtx, persisted.Request.DiffBase, types.DeliveryCommitted)
				if jobCtx.Err() == context.Canceled || s.store.IsCancelRequestedForAttempt(persisted.AuditID, opts.attemptID) {
					saveCancelled(time.Now().UTC())
					return
				}
				checkoutDrifted := opts.gitCtx == nil || !opts.gitCtx.Available || !opts.gitCtx.InventoryComplete ||
					!postGit.Available || !postGit.InventoryComplete || len(postGit.DirtyFiles) > 0 ||
					postGit.HeadFullSHA == "" || postGit.HeadFullSHA != opts.gitCtx.HeadFullSHA
				downgraded := types.VerdictFail
				if !opts.triageOnly && persisted.MaxRounds > 0 && nextSubstantive >= persisted.MaxRounds {
					downgraded = types.VerdictEscalate
				}
				for _, r := range results {
					if r.err != nil {
						continue
					}
					st := persisted.Reviewers[r.alias]
					if st == nil || (st.LatestVerdict != types.VerdictPass && st.LatestVerdict != types.VerdictNeedsHostEvidence && len(r.priorFindings) == 0) {
						continue
					}
					reason := ""
					if checkoutDrifted {
						reason = "Rule 2: delivery_mode=committed working tree or HEAD changed during review; cannot PASS, defer, or close findings against mutated checkout"
					} else {
						// Verify every inspected evidence item delivered to this reviewer actually matches
						// committed HEAD (F-003: including checking IsDeletion absence in HEAD tree, plus
						// exact committed blob checks rejecting edit-then-revert and .gitignored files).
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
					if jobCtx.Err() == context.Canceled || s.store.IsCancelRequestedForAttempt(persisted.AuditID, opts.attemptID) {
						saveCancelled(time.Now().UTC())
						return
					}
					if reason != "" {
						// F-020: Roll back any finding transitions accepted against the rejected snapshot
						// and invalidate cached revision state / pending obligations before persisting!
						restoreUnresolvedPriorFindings(st.LatestResult, r.priorFindings)
						st.EvaluatedCodeRevHash = ""
						st.EvaluatedCitedHashes = nil
						st.VerifiedStage1Citations = nil
						st.PendingInspectPaths = nil
						if st.LatestVerdict == types.VerdictPass || st.LatestVerdict == types.VerdictNeedsHostEvidence {
							st.LatestVerdict = downgraded
							if st.LatestResult != nil {
								st.LatestResult.Verdict = downgraded
							}
							anyConsumesRound = true
						}
						if st.LatestResult != nil {
							st.LatestResult.GateNotes = append(st.LatestResult.GateNotes, reason)
						}
					}
				}
			}
		} else if persisted.AuditType == types.AuditCodeDelivery && opts.gitCtx != nil && opts.gitCtx.Available {
			// F-001, F-003 & F-020: Fail-closed post-round verification for delivery_mode=pre_commit so every
			// file version delivered to the reviewer matches the exact pre-round snapshot (Git dirty/HEAD,
			// pre-round ignored-file snapshot, or pre-round declared artifact hash) and rejected snapshots
			// never retain closed prior findings.
			if s.onPostRoundValidation != nil {
				s.onPostRoundValidation(persisted.AuditID)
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
			downgraded := types.VerdictFail
			if !opts.triageOnly && persisted.MaxRounds > 0 && nextSubstantive >= persisted.MaxRounds {
				downgraded = types.VerdictEscalate
			}
			for _, r := range results {
				if r.err != nil {
					continue
				}
				st := persisted.Reviewers[r.alias]
				if st == nil || (st.LatestVerdict != types.VerdictPass && st.LatestVerdict != types.VerdictNeedsHostEvidence && len(r.priorFindings) == 0) {
					continue
				}
				reason := ""
				for _, ev := range r.outcome.InspectedEvidence {
					if ev.Path == "" {
						continue
					}
					if ev.IsDeletion {
						// F-003: Always reject working-tree deletion evidence whenever the path existed on disk
						// at round start (as a dirty/untracked file, gitignored file, declared scope artifact,
						// or inside an unenumerated ignored subtree/capped snapshot) — even if staged as `D `
						// via `git rm --cached`!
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
						// Symmetric with ev.IsDeletion above: if a file was staged `git rm --cached`
						// while still present on disk at round start, bind read bytes strictly to its
						// pre-round snapshot rather than misclassifying it as recreated mid-round.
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
					// F-003: Require strict pre-round snapshot binding for gitignored files (never trusting
					// post-round disk reads or post-round IsGitIgnored checks for files created/changed mid-round).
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
				if jobCtx.Err() == context.Canceled || s.store.IsCancelRequestedForAttempt(persisted.AuditID, opts.attemptID) {
					saveCancelled(time.Now().UTC())
					return
				}
				if reason != "" {
					// F-020: Roll back any finding transitions accepted against the rejected snapshot
					// and invalidate cached revision state / pending obligations before persisting!
					restoreUnresolvedPriorFindings(st.LatestResult, r.priorFindings)
					st.EvaluatedCodeRevHash = ""
					st.EvaluatedCitedHashes = nil
					st.VerifiedStage1Citations = nil
					st.PendingInspectPaths = nil
					if st.LatestVerdict == types.VerdictPass || st.LatestVerdict == types.VerdictNeedsHostEvidence {
						st.LatestVerdict = downgraded
						if st.LatestResult != nil {
							st.LatestResult.Verdict = downgraded
						}
						anyConsumesRound = true
					}
					if st.LatestResult != nil {
						st.LatestResult.GateNotes = append(st.LatestResult.GateNotes, reason)
					}
				}
			}
		}

		if len(persisted.ReviewerOrder) == 1 {
			onlyAlias := persisted.ReviewerOrder[0]
			if errMsg, failed := failedModels[onlyAlias]; failed {
				persisted.Status = types.JobFailed
				persisted.LastError = errMsg
				persisted.UpdatedAt = now
				finalizeAttempt(persisted, opts.attemptID, opts.attemptStart, now, string(types.JobFailed), 0, errMsg, roundTel)
				persisted.Progress = types.ProgressSnapshot{
					AuditID:   persisted.AuditID,
					Status:    types.JobFailed,
					Round:     persisted.TotalRounds,
					Activity:  "failed: " + errMsg,
					UpdatedAt: now,
				}
				recordSaveErr(s.store.Save(persisted))
				return
			}
			st := persisted.Reviewers[onlyAlias]
			if opts.triageOnly && (st.LatestVerdict == types.VerdictPass || st.LatestVerdict == types.VerdictNeedsHostEvidence) {
				st.LatestVerdict = types.VerdictFail
				if st.LatestResult != nil {
					st.LatestResult.Verdict = types.VerdictFail
				}
			}
			persisted.LatestSingle = st.LatestResult
			persisted.LatestReport = nil
			persisted.LatestVerdict = st.LatestVerdict
			if !opts.triageOnly && anyConsumesRound {
				persisted.SubstantiveRound++
			}
		} else {
			perModel := map[string]*types.RoundResult{}
			usedModels := map[string]string{}
			for _, alias := range persisted.ReviewerOrder {
				st := persisted.Reviewers[alias]
				if st != nil && st.LatestResult != nil {
					perModel[alias] = st.LatestResult
					usedModels[alias] = st.Model.Model
				}
			}
			syn := gate.SynthesizeMultiModelForWorkspace(perModel, persisted.ReviewerOrder, failedModels, sb.Root(), usedModels)
			if opts.triageOnly && (syn.AggregateVerdict == types.VerdictPass || syn.AggregateVerdict == types.VerdictNeedsHostEvidence) {
				syn.AggregateVerdict = types.VerdictFail
			}
			persisted.LatestReport = &syn
			persisted.LatestSingle = nil
			persisted.LatestVerdict = syn.AggregateVerdict
			if !opts.triageOnly && anyConsumesRound && syn.AggregateVerdict != types.VerdictNeedsHostEvidence {
				persisted.SubstantiveRound++
			}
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
		// F-001, F-002 & F-006: Bind code_delivery PASS strictly to the pre-round git snapshot
		// (clearing any prior round snapshot first). When Git observation was unavailable,
		// record VerifiedGitUnavailable=true so the commit hook never falls back to legacy mtime checks.
		if persisted.AuditType == types.AuditCodeDelivery && persisted.LatestVerdict == types.VerdictPass {
			persisted.VerifiedDeletedFiles = nil
			persisted.VerifiedDeletedFilesTracked = false
			persisted.VerifiedHeadSHA = ""
			persisted.VerifiedTreeSHA = ""
			persisted.VerifiedFileHashes = nil
			persisted.VerifiedStagedFileHashes = nil
			persisted.VerifiedFileHashesTracked = false
			persisted.VerifiedGitUnavailable = false
			if opts.gitCtx != nil && opts.gitCtx.Available {
				verifiedDel := append([]string{}, opts.gitCtx.DeletedFiles...)
				slices.Sort(verifiedDel)
				persisted.VerifiedDeletedFiles = verifiedDel
				persisted.VerifiedDeletedFilesTracked = true
				persisted.VerifiedHeadSHA = opts.gitCtx.HeadFullSHA
				if len(opts.gitCtx.FileHashes) == 0 && len(verifiedDel) == 0 {
					persisted.VerifiedTreeSHA = opts.gitCtx.HeadTreeSHA
				}

				verifiedHashes := make(map[string]string, len(opts.gitCtx.FileHashes))
				for k, v := range opts.gitCtx.FileHashes {
					verifiedHashes[k] = v
				}
				persisted.VerifiedFileHashes = verifiedHashes
				if len(opts.gitCtx.StagedFileHashes) > 0 {
					verifiedStaged := make(map[string]string, len(opts.gitCtx.StagedFileHashes))
					for k, v := range opts.gitCtx.StagedFileHashes {
						verifiedStaged[k] = v
					}
					persisted.VerifiedStagedFileHashes = verifiedStaged
				}
				persisted.VerifiedFileHashesTracked = true
			} else {
				persisted.VerifiedGitUnavailable = true
			}
		}
		finalizeAttempt(persisted, opts.attemptID, opts.attemptStart, now, string(types.JobCompleted), persisted.TotalRounds, "", roundTel)
		telCopy := roundTel
		persisted.History = append(persisted.History, types.RoundHistoryEntry{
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
		recordSaveErr(s.store.Save(persisted))
	}()

	return job
}

func (s *Service) waitForJob(ctx context.Context, auditID string, job *activeJob, waitSeconds int, onProgress engine.ProgressCallback) (*types.AuditResponse, error) {
	unsub := job.subscribe(onProgress)
	defer unsub()

	if waitSeconds > 0 {
		timer := time.NewTimer(time.Duration(waitSeconds) * time.Second)
		defer timer.Stop()
		select {
		case <-job.done:
		case <-timer.C:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	job.mu.Lock()
	saveErr := job.saveErr
	job.mu.Unlock()
	if saveErr != nil {
		return nil, fmt.Errorf("persist audit %s: %w", auditID, saveErr)
	}
	return s.GetStatus(ctx, auditID, 0, nil)
}

func (s *Service) GetStatus(ctx context.Context, auditID string, waitSeconds int, onProgress engine.ProgressCallback) (*types.AuditResponse, error) {
	if strings.TrimSpace(auditID) == "" {
		return nil, errors.New("audit_id is required")
	}

	s.mu.Lock()
	job, running := s.active[auditID]
	s.mu.Unlock()

	if running && waitSeconds > 0 {
		if waitSeconds > 50 {
			waitSeconds = 50
		}
		unsub := job.subscribe(onProgress)
		timer := time.NewTimer(time.Duration(waitSeconds) * time.Second)
		select {
		case <-job.done:
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			unsub()
			return nil, ctx.Err()
		}
		timer.Stop()
		unsub()

		job.mu.Lock()
		saveErr := job.saveErr
		job.mu.Unlock()
		if saveErr != nil {
			return nil, fmt.Errorf("persist audit %s: %w", auditID, saveErr)
		}

		s.mu.Lock()
		job, running = s.active[auditID]
		s.mu.Unlock()
	}

	s.mu.Lock()
	job, running = s.active[auditID]
	failedSave := s.failedSaves[auditID]
	s.mu.Unlock()
	if !running && failedSave != nil {
		return nil, fmt.Errorf("persist audit %s: %w", auditID, failedSave)
	}

	sess, err := s.store.Load(auditID)
	if err != nil {
		return nil, fmt.Errorf("load audit %s: %w", auditID, err)
	}

	// Durably finalize any dead-owner interrupted attempt detected on load (surfacing save failures).
	if !running && sess.Status == types.JobInterrupted && sess.ActiveAttempt != nil {
		s.finalizeMu.Lock()
		fresh, lerr := s.store.Load(auditID)
		if lerr != nil {
			s.finalizeMu.Unlock()
			return nil, fmt.Errorf("reload interrupted audit %s: %w", auditID, lerr)
		}
		if fresh.Status == types.JobInterrupted && fresh.ActiveAttempt != nil {
			now := time.Now().UTC()
			finalizeAttempt(fresh, fresh.ActiveAttempt.AttemptID, fresh.ActiveAttempt.StartedAt, now, string(types.JobInterrupted), 0, fresh.LastError, types.RoundTelemetry{
				DurationMs: now.Sub(fresh.ActiveAttempt.StartedAt).Milliseconds(),
			})
			fresh.UpdatedAt = now
			if serr := s.store.Save(fresh); serr != nil {
				s.finalizeMu.Unlock()
				return nil, fmt.Errorf("persist interrupted audit %s: %w", auditID, serr)
			}
		}
		sess = fresh
		s.finalizeMu.Unlock()
	}

	resp := buildAuditResponse(sess)
	resp.SessionPath = s.store.SessionPath(auditID)
	if running && job != nil {
		snap := job.snapshot()
		resp.Status = types.JobRunning
		resp.Progress = &snap
		resp.NextAction = "call verify_status"
		resp.Verdict = ""
		resp.Report = nil
		resp.MultiModelReport = nil
	}
	return resp, nil
}

// GetStatusWithDetail returns either a compact status summary (default, protecting host context)
// or the full report when detail == "full".
func (s *Service) GetStatusWithDetail(ctx context.Context, auditID string, waitSeconds int, detail string, onProgress engine.ProgressCallback) (*types.AuditResponse, error) {
	mode := strings.ToLower(strings.TrimSpace(detail))
	if mode == "" {
		mode = "compact"
	}
	if mode != "compact" && mode != "full" {
		return nil, fmt.Errorf("invalid detail %q (allowed: compact, full)", detail)
	}
	resp, err := s.GetStatus(ctx, auditID, waitSeconds, onProgress)
	if err != nil {
		return nil, err
	}
	if mode == "compact" && resp.Status != types.JobRunning {
		resp.CompactSummary = buildCompactAuditSummary(resp)
		resp.Report = nil
		resp.MultiModelReport = nil
	}
	return resp, nil
}

func isUnresolvedFindingStatus(st types.FindingStatus) bool {
	return st == types.StatusOpen || st == types.StatusDisputed || st == types.StatusRegressed
}

func findingModuleGroup(loc string) string {
	s := strings.TrimSpace(loc)
	if s == "" {
		return "root"
	}
	lower := strings.ToLower(s)
	if lower == "inline" || strings.HasPrefix(lower, "inline:") {
		return "inline"
	}
	// Take the leading path token before any comma/whitespace prose.
	if idx := strings.IndexAny(s, " \t\r\n,"); idx >= 0 {
		s = s[:idx]
	}
	s = strings.Trim(s, "`'\"")
	if idx := strings.Index(s, "#"); idx >= 0 {
		s = s[:idx]
	}
	// Strip trailing :line / :start-end / :line:col suffixes while preserving Windows drive letters if any.
	for {
		colon := strings.LastIndex(s, ":")
		if colon <= 1 {
			break
		}
		tail := s[colon+1:]
		allLineChars := len(tail) > 0
		for i := 0; i < len(tail); i++ {
			ch := tail[i]
			if (ch < '0' || ch > '9') && ch != '-' {
				allLineChars = false
				break
			}
		}
		if !allLineChars {
			break
		}
		s = s[:colon]
	}
	s = strings.ReplaceAll(s, "\\", "/")
	isDirHint := strings.HasSuffix(s, "/")
	s = strings.TrimLeft(s, "/")
	for strings.HasPrefix(s, "./") {
		s = strings.TrimPrefix(s, "./")
	}
	s = strings.TrimSuffix(s, "/")
	if s == "" || s == "." {
		return "root"
	}
	dir := s
	if !isDirHint {
		dir = filepath.ToSlash(filepath.Dir(s))
	}
	if dir == "" || dir == "." || dir == "/" {
		return "root"
	}
	parts := strings.Split(dir, "/")
	if len(parts) >= 2 {
		return parts[0] + "/" + parts[1]
	}
	return parts[0]
}

func summarizeUnresolvedBlockers(report *types.RoundResult, multi *types.SynthesizedReport, reviewers []string) (int, map[string][]string) {
	blockingCount := 0
	rawGroups := map[string][]string{}
	seenInGroup := map[string]map[string]bool{}
	record := func(prefix string, f types.Finding) {
		if !isUnresolvedFindingStatus(f.Status) {
			return
		}
		if f.Severity != types.SeverityCritical && f.Severity != types.SeverityHigh {
			return
		}
		blockingCount++
		grp := findingModuleGroup(f.Location)
		id := strings.TrimSpace(f.ID)
		if prefix != "" {
			id = prefix + id
		}
		if id == "" {
			id = "(unnamed)"
		}
		if seenInGroup[grp] == nil {
			seenInGroup[grp] = map[string]bool{}
		}
		if !seenInGroup[grp][id] {
			seenInGroup[grp][id] = true
			rawGroups[grp] = append(rawGroups[grp], id)
		}
	}
	if report != nil {
		for _, f := range report.Findings {
			record("", f)
		}
	} else if multi != nil {
		for _, alias := range reviewers {
			if mr := multi.PerModelResults[alias]; mr != nil {
				for _, f := range mr.Findings {
					record(alias+":", f)
				}
			}
		}
	}
	if len(rawGroups) < 2 {
		return blockingCount, nil
	}
	return blockingCount, rawGroups
}

func buildCompactAuditSummary(resp *types.AuditResponse) *types.CompactAuditSummary {
	if resp == nil {
		return nil
	}
	counts := map[string]int{
		"CRITICAL": 0,
		"HIGH":     0,
		"MEDIUM":   0,
		"LOW":      0,
	}
	var blockers []string
	var requestedHostCmds []string
	var optionEval *types.OptionEvaluation
	var perModelOptEvals map[string]*types.OptionEvaluation
	var gateNotes []string
	summary := ""

	addFinding := func(prefix string, f types.Finding) {
		if !isUnresolvedFindingStatus(f.Status) {
			return
		}
		sev := strings.ToUpper(strings.TrimSpace(string(f.Severity)))
		if _, ok := counts[sev]; ok {
			counts[sev]++
		}
		if f.Severity == types.SeverityCritical || f.Severity == types.SeverityHigh {
			loc := strings.TrimSpace(f.Location)
			if loc == "" {
				loc = "(no location)"
			}
			line := fmt.Sprintf("%s[%s][%s] %s — %s", prefix, f.ID, sev, loc, strings.TrimSpace(f.Summary))
			if mf := strings.TrimSpace(f.MinimalFix); mf != "" {
				line += " | minimal_fix: " + mf
			}
			blockers = append(blockers, line)
		}
	}

	if resp.Report != nil {
		summary = resp.Report.Summary
		for _, f := range resp.Report.Findings {
			addFinding("", f)
		}
		for _, chk := range resp.Report.Stage1PlanChecks {
			st := strings.ToUpper(strings.TrimSpace(chk.Status))
			if st == "MISSING" || st == "PARTIAL" || st == "DIVERGED" {
				blockers = append(blockers, fmt.Sprintf("[Stage1:%s] %s", st, strings.TrimSpace(chk.Requirement)))
			}
		}
		if len(resp.Report.Stage2CodeAndTests.RequestedHostCommands) > 0 {
			requestedHostCmds = append([]string{}, resp.Report.Stage2CodeAndTests.RequestedHostCommands...)
		}
		if resp.AuditType == types.AuditOptionSelection && resp.Report.OptionEvaluation != nil {
			optionEval = resp.Report.OptionEvaluation
		}
		gateNotes = append(gateNotes, resp.Report.GateNotes...)
	} else if resp.MultiModelReport != nil {
		var parts []string
		for _, alias := range resp.Reviewers {
			if v, ok := resp.MultiModelReport.PerModelVerdicts[alias]; ok {
				parts = append(parts, fmt.Sprintf("%s=%s", alias, v))
			}
			if mr := resp.MultiModelReport.PerModelResults[alias]; mr != nil {
				for _, f := range mr.Findings {
					addFinding(alias+":", f)
				}
				for _, chk := range mr.Stage1PlanChecks {
					st := strings.ToUpper(strings.TrimSpace(chk.Status))
					if st == "MISSING" || st == "PARTIAL" || st == "DIVERGED" {
						blockers = append(blockers, fmt.Sprintf("[%s:Stage1:%s] %s", alias, st, strings.TrimSpace(chk.Requirement)))
					}
				}
				if resp.AuditType == types.AuditOptionSelection && mr.OptionEvaluation != nil {
					if perModelOptEvals == nil {
						perModelOptEvals = map[string]*types.OptionEvaluation{}
					}
					perModelOptEvals[alias] = mr.OptionEvaluation
				}
				gateNotes = append(gateNotes, mr.GateNotes...)
			}
		}
		if len(resp.MultiModelReport.AllRequestedHostCmds) > 0 {
			requestedHostCmds = append([]string{}, resp.MultiModelReport.AllRequestedHostCmds...)
		}
		summary = strings.Join(parts, ", ")
	}

	var fixGroups map[string][]string
	if resp.Status == types.JobCompleted && resp.Verdict == types.VerdictFail {
		_, fixGroups = summarizeUnresolvedBlockers(resp.Report, resp.MultiModelReport, resp.Reviewers)
	}

	return &types.CompactAuditSummary{
		Summary:                   summary,
		SeverityCounts:            counts,
		BlockingSummaries:         blockers,
		SuggestedFixGroups:        fixGroups,
		RequestedHostCommands:     requestedHostCmds,
		OptionEvaluation:          optionEval,
		PerModelOptionEvaluations: perModelOptEvals,
		GateNotes:                 gateNotes,
		DetailHint:                "Pass detail='full' to verify_status or read session_path for the complete report.",
	}
}

func (s *Service) Cancel(auditID string) (*types.AuditResponse, error) {
	if strings.TrimSpace(auditID) == "" {
		return nil, errors.New("audit_id is required")
	}

	// F-003: Capture the active in-process job FIRST under s.mu BEFORE writing any cancel marker!
	// Writing an audit-wide marker prior to lookup would let Attempt A exit and Attempt B start
	// in the gap, causing Cancel() to capture and signal Attempt B as well.
	s.mu.Lock()
	job, running := s.active[auditID]
	s.mu.Unlock()

	var targetAttemptID string
	if running && job != nil {
		job.mu.Lock()
		job.cancelled = true
		cancelFn := job.cancel
		targetAttemptID = job.attemptID
		job.mu.Unlock()
		if targetAttemptID != "" {
			if err := s.store.WriteCancelMarkerForAttempt(auditID, targetAttemptID); err != nil {
				return nil, err
			}
		}
		if cancelFn != nil {
			cancelFn()
		}
		waitDur := s.cancelWaitTimeout
		if waitDur <= 0 {
			waitDur = 2 * time.Second
		}
		select {
		case <-job.done:
		case <-time.After(waitDur):
		}
	}
	if s.onCancelBeforeReload != nil {
		s.onCancelBeforeReload(auditID)
	}

	s.finalizeMu.Lock()
	defer s.finalizeMu.Unlock()

	// If the worker ran finalization and failed to persist its terminal record (with measured usage),
	// surface that error rather than clobbering it with an empty-usage provisional cancelled record.
	if job != nil {
		job.mu.Lock()
		saveErr := job.saveErr
		if job.attemptID != "" {
			targetAttemptID = job.attemptID
		}
		job.mu.Unlock()
		if saveErr != nil {
			return nil, fmt.Errorf("persist cancelled audit %s: %w", auditID, saveErr)
		}
	}

	sess, err := s.store.Load(auditID)
	if err != nil {
		return nil, fmt.Errorf("load audit %s: %w", auditID, err)
	}
	s.mu.Lock()
	curActive := s.active[auditID]
	stillActive := running && job != nil && curActive == job
	nowLocalRunning := curActive != nil
	s.mu.Unlock()

	// F-003: Scope fallback cancellation strictly to the attempt this Cancel() targeted!
	// If our in-process target job already exited (!stillActive), NEVER finalize a newer
	// re-verification attempt that started before we acquired finalizeMu.
	shouldFinalize := false
	if running && job != nil {
		if stillActive {
			shouldFinalize = true
		} else if sess.Status == types.JobRunning && sess.ActiveAttempt != nil && targetAttemptID != "" && sess.ActiveAttempt.AttemptID == targetAttemptID {
			shouldFinalize = true
		}
	} else if !nowLocalRunning && (sess.Status == types.JobRunning || sess.Status == types.JobInterrupted) {
		shouldFinalize = true
		diskAttemptID := ""
		if sess.ActiveAttempt != nil {
			diskAttemptID = sess.ActiveAttempt.AttemptID
		}
		if err := s.store.WriteCancelMarkerForAttempt(auditID, diskAttemptID); err != nil {
			return nil, err
		}
	}
	if shouldFinalize {
		now := time.Now().UTC()
		sess.Status = types.JobCancelled
		sess.LastError = "cancelled by user"
		sess.UpdatedAt = now
		if sess.ActiveAttempt != nil {
			finalizeAttempt(sess, sess.ActiveAttempt.AttemptID, sess.ActiveAttempt.StartedAt, now, string(types.JobCancelled), 0, sess.LastError, types.RoundTelemetry{
				DurationMs: now.Sub(sess.ActiveAttempt.StartedAt).Milliseconds(),
			})
		}
		sess.Progress = types.ProgressSnapshot{
			AuditID:   sess.AuditID,
			Status:    types.JobCancelled,
			Round:     sess.TotalRounds,
			Activity:  "cancelled",
			UpdatedAt: now,
		}
		if saveErr := s.store.Save(sess); saveErr != nil {
			return nil, fmt.Errorf("save cancelled audit %s: %w", auditID, saveErr)
		}
		s.mu.Lock()
		delete(s.failedSaves, auditID)
		s.mu.Unlock()
	}
	return buildAuditResponse(sess), nil
}

func (s *Service) ListModels(ctx context.Context, explicitCaller, hostClientName string) (*types.ModelsResponse, error) {
	hostFamily := config.DetectHostFamily(explicitCaller, os.Getenv("CROSSVERIFY_HOST_FAMILY"), hostClientName)

	var health engine.EngineHealth
	if eng, err := s.engines.Get("magpie-api"); err == nil {
		health = eng.Health(ctx)
	} else {
		health = engine.EngineHealth{Reachable: false, Error: err.Error()}
	}
	availSet := map[string]bool{}
	for _, id := range health.AvailableModels {
		availSet[strings.ToLower(id)] = true
	}

	out := &types.ModelsResponse{
		HostFamily:      hostFamily,
		DefaultCount:    s.cfg.Defaults.ReviewerCount,
		DefaultReverify: s.cfg.Defaults.ReverifyScope,
		MagpieReachable: health.Reachable,
		MagpieError:     health.Error,
		Models:          make([]types.ModelStatusInfo, 0, len(s.cfg.Models)),
	}
	for _, m := range s.cfg.Models {
		same := hostFamily != "" && strings.EqualFold(m.Family, hostFamily)
		eligible := s.cfg.Defaults.AllowSameFamily || (hostFamily != "" && !same)
		out.Models = append(out.Models, types.ModelStatusInfo{
			Alias:              m.Alias,
			Family:             m.Family,
			Engine:             m.Engine,
			Model:              m.Model,
			APIFormat:          m.APIFormat,
			Eligible:           eligible,
			ExcludedSameFamily: same,
			PresentInMagpie:    availSet[strings.ToLower(m.Model)],
		})
	}
	return out, nil
}

func buildAuditResponse(sess *types.Session) *types.AuditResponse {
	resp := &types.AuditResponse{
		AuditID:          sess.AuditID,
		Status:           sess.Status,
		AuditType:        sess.AuditType,
		DeliveryMode:     sess.DeliveryMode,
		HostFamily:       sess.HostFamily,
		Reviewers:        sess.ReviewerOrder,
		Round:            sess.TotalRounds,
		SubstantiveRound: sess.SubstantiveRound,
		TriageOnly:       sess.LastRoundTriageOnly,
		MaxRounds:        sess.MaxRounds,
		Verdict:          sess.LatestVerdict,
		Report:           sess.LatestSingle,
		MultiModelReport: sess.LatestReport,
		HumanApproval:    sess.HumanApproval,
		LatestTelemetry:  sess.LatestTelemetry,
		Warnings:         sess.Warnings,
		Error:            sess.LastError,
	}
	if sess.CumulativeUsage.Calls > 0 {
		cu := sess.CumulativeUsage
		resp.CumulativeUsage = &cu
	}
	switch sess.Status {
	case types.JobRunning:
		p := sess.Progress
		resp.Progress = &p
		resp.NextAction = "call verify_status"
	case types.JobCompleted:
		switch sess.LatestVerdict {
		case types.VerdictNeedsHostEvidence:
			resp.NextAction = "verify requested_host_commands are authorized project checks, run them, and call verify_reverify with host_command_outputs"
		case types.VerdictFail:
			if sess.LastRoundTriageOnly {
				resp.NextAction = "triage alignment complete: implement the agreed minimal fixes, run verification tests, then call formal verify_reverify (triage_only=false) with fresh host_command_outputs to obtain PASS"
			} else {
				blockingCount, fixGroups := summarizeUnresolvedBlockers(sess.LatestSingle, sess.LatestReport, sess.ReviewerOrder)
				if len(fixGroups) >= 2 {
					resp.NextAction = "triage findings first (use verify_reverify with triage_only=true for disputed/large items), dispatch disjoint module groups to parallel subagents with complexity-matched model tiers, then review unified diff, run full tests, and call verify_reverify"
				} else if blockingCount >= 3 {
					resp.NextAction = "3+ blocking findings detected: evaluate using 1 round of verify_reverify with triage_only=true to align on downgrades and minimal_fix before coding, then implement minimal fixes, run tests, and call verify_reverify"
				} else {
					resp.NextAction = "fix findings or gather code-backed evidence, then call verify_reverify"
				}
			}
		case types.VerdictEscalate:
			resp.NextAction = "stop and present both sides' evidence to the human for a decision"
		}
	case types.JobInterrupted:
		resp.NextAction = "previous process exited mid-round; call verify_reverify to re-run from completed state"
	}
	return resp
}
