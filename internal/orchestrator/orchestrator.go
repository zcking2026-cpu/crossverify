package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/gate"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

type activeJob struct {
	mu          sync.Mutex
	cancel      context.CancelFunc
	done        chan struct{}
	progress    types.ProgressSnapshot
	subscribers map[int]engine.ProgressCallback
	nextSubID   int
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

	mu     sync.Mutex
	active map[string]*activeJob
}

func New(cfg *config.Config, store *session.Store, engines *engine.Registry, promptBuilder *prompts.Builder) *Service {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	if promptBuilder == nil {
		promptBuilder = prompts.NewBuilder(cfg.PromptsDir)
	}
	return &Service{
		cfg:     cfg,
		store:   store,
		engines: engines,
		prompts: promptBuilder,
		active:  map[string]*activeJob{},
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
	case types.AuditCodeDelivery, types.AuditDesignOrPlan, types.AuditGeneralArtifact:
	default:
		return nil, fmt.Errorf("invalid audit_type %q", req.AuditType)
	}
	if (req.AuditType == types.AuditDesignOrPlan || req.AuditType == types.AuditGeneralArtifact) &&
		len(req.ArtifactPaths) == 0 && strings.TrimSpace(req.ArtifactText) == "" {
		return nil, fmt.Errorf("audit_type %q requires artifact_paths or artifact_text", req.AuditType)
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

	trustedCmds, trustWarnings := config.ResolveTrustedCommands(s.cfg, normWS)
	denyGlobs := config.ResolveProjectDenyGlobs(s.cfg, normWS)
	sb, err := sandbox.New(req.WorkspacePath, trustedCmds, denyGlobs)
	if err != nil {
		return nil, err
	}

	auditID := session.NewAuditID()
	now := time.Now().UTC()
	sess := &types.Session{
		AuditID:         auditID,
		Status:          types.JobRunning,
		OwnerPID:        os.Getpid(),
		HostFamily:      hostFamily,
		AuditType:       req.AuditType,
		WorkspacePath:   normWS,
		Request:         req,
		ExplicitTargets: len(req.Models) > 0 || len(req.TargetFamilies) > 0,
		MaxRounds:       s.cfg.Defaults.MaxRounds,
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

	if err := s.store.ClearCancelMarker(auditID); err != nil {
		return nil, err
	}
	if err := s.store.Save(sess); err != nil {
		return nil, err
	}

	sysPrompt := s.prompts.SystemPrompt(req.AuditType, sb.TrustedCommandIDs())
	userPrompt := s.prompts.InitialUserPrompt(req)

	job := s.launchRound(sess, sb, sess.ReviewerOrder, sysPrompt, func(alias string, st *types.ReviewerState) string {
		return userPrompt
	}, req.HostCommandOutputs, pendingInline, true, false, "", nil)

	return s.waitForJob(ctx, auditID, job, s.clampWait(req.WaitSeconds), onProgress)
}

func (s *Service) Reverify(ctx context.Context, req types.ReverifyRequest, onProgress engine.ProgressCallback) (*types.AuditResponse, error) {
	if strings.TrimSpace(req.AuditID) == "" {
		return nil, errors.New("audit_id is required")
	}

	// Atomically reserve req.AuditID in s.active BEFORE loading/mutating session to prevent TOCTOU races.
	placeholder := &activeJob{
		cancel: func() {},
		done:   make(chan struct{}),
		progress: types.ProgressSnapshot{
			AuditID:   req.AuditID,
			Status:    types.JobRunning,
			Activity:  "preparing re-verification round",
			UpdatedAt: time.Now().UTC(),
		},
	}
	s.mu.Lock()
	if _, running := s.active[req.AuditID]; running {
		s.mu.Unlock()
		return nil, fmt.Errorf("audit %s is currently running; wait for completion or cancel before reverifying", req.AuditID)
	}
	s.active[req.AuditID] = placeholder
	s.mu.Unlock()

	launched := false
	defer func() {
		if !launched {
			s.mu.Lock()
			if s.active[req.AuditID] == placeholder {
				delete(s.active, req.AuditID)
			}
			s.mu.Unlock()
			close(placeholder.done)
		}
	}()

	sess, err := s.store.Load(req.AuditID)
	if err != nil {
		return nil, fmt.Errorf("load audit %s: %w", req.AuditID, err)
	}
	if sess.Status == types.JobRunning {
		return nil, fmt.Errorf("audit %s is currently running in another process (pid %d)", req.AuditID, sess.OwnerPID)
	}

	trustedCmds, trustWarnings := config.ResolveTrustedCommands(s.cfg, sess.WorkspacePath)
	denyGlobs := config.ResolveProjectDenyGlobs(s.cfg, sess.WorkspacePath)
	sb, err := sandbox.New(sess.Request.WorkspacePath, trustedCmds, denyGlobs)
	if err != nil {
		return nil, err
	}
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

	// Determine which reviewers to run based on reverify_scope.
	scope := req.ReverifyScope
	if scope == "" {
		scope = s.cfg.Defaults.ReverifyScope
	}
	if scope == "" {
		scope = types.ScopeFailingOnly
	}
	var toRun []string
	for _, alias := range sess.ReviewerOrder {
		st := sess.Reviewers[alias]
		if st == nil {
			continue
		}
		if scope == types.ScopeAll || st.LatestVerdict != types.VerdictPass || sess.Status == types.JobInterrupted || sess.Status == types.JobFailed {
			toRun = append(toRun, alias)
		}
	}
	if len(toRun) == 0 {
		toRun = append(toRun, sess.ReviewerOrder...)
	}

	sess.Status = types.JobRunning
	sess.OwnerPID = os.Getpid()
	sess.LastError = ""
	sess.UpdatedAt = time.Now().UTC()
	sess.Progress = types.ProgressSnapshot{
		AuditID:   sess.AuditID,
		Status:    types.JobRunning,
		Round:     sess.TotalRounds + 1,
		Activity:  fmt.Sprintf("starting re-verification round (%d reviewer(s))", len(toRun)),
		UpdatedAt: sess.UpdatedAt,
	}
	if err := s.store.ClearCancelMarker(sess.AuditID); err != nil {
		return nil, err
	}
	if err := s.store.Save(sess); err != nil {
		return nil, err
	}

	sysPrompt := s.prompts.SystemPrompt(sess.AuditType, sb.TrustedCommandIDs())
	job := s.launchRound(sess, sb, toRun, sysPrompt, func(alias string, st *types.ReviewerState) string {
		var priorFindings []types.Finding
		if st.LatestResult != nil {
			priorFindings = st.LatestResult.Findings
		}
		return s.prompts.ReverifyUserPrompt(sess.Request, req, priorFindings, inlineRev, req.ColdStart)
	}, req.HostCommandOutputs, inlineRev, commitInlineRev, req.ColdStart, req.AuthorResponse, placeholder)
	launched = true

	return s.waitForJob(ctx, sess.AuditID, job, s.clampWait(req.WaitSeconds), onProgress)
}

func (s *Service) launchRound(
	sess *types.Session,
	sb *sandbox.Sandbox,
	aliasesToRun []string,
	sysPrompt string,
	userPromptFor func(alias string, st *types.ReviewerState) string,
	hostOutputs []types.HostCommandOutput,
	inlineRev *types.InlineArtifactRev,
	commitInlineRev bool,
	coldStart bool,
	authorResp string,
	existingJob *activeJob,
) *activeJob {
	jobCtx, cancel := context.WithCancel(context.Background())
	job := existingJob
	if job == nil {
		job = &activeJob{
			cancel:   cancel,
			done:     make(chan struct{}),
			progress: sess.Progress,
		}
		s.mu.Lock()
		s.active[sess.AuditID] = job
		s.mu.Unlock()
	} else {
		job.mu.Lock()
		job.cancel = cancel
		job.progress = sess.Progress
		job.mu.Unlock()
	}

	go func() {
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
			alias   string
			outcome engine.RoundOutcome
			err     error
		}
		results := make([]modelExecResult, len(aliasesToRun))
		nextSubstantive := sess.SubstantiveRound + 1

		var wg sync.WaitGroup
		for i, alias := range aliasesToRun {
			st := sess.Reviewers[alias]
			if st == nil {
				results[i] = modelExecResult{alias: alias, err: fmt.Errorf("missing reviewer state for %s", alias)}
				continue
			}
			var priorFindings []types.Finding
			var priorReqCmds []string
			if st.LatestResult != nil {
				priorFindings = append([]types.Finding{}, st.LatestResult.Findings...)
			}
			priorReqCmds = append([]string{}, st.RequestedHostCmds...)
			promptText := userPromptFor(alias, st)
			priorTranscript := append([]byte{}, st.Transcript...)
			priorDialect := st.Dialect
			targetModel := st.Model

			wg.Add(1)
			go func(idx int, alias string, target types.ModelConfig, priorF []types.Finding, priorCmds []string, prompt string, transcript []byte, dialect string) {
				defer wg.Done()
				eng, err := s.engines.Get(target.Engine)
				if err != nil {
					results[idx] = modelExecResult{alias: alias, err: err}
					return
				}
				var fallbacks []types.ModelConfig
				allowFailover := !sess.ExplicitTargets
				if allowFailover {
					fallbacks = config.FallbackCandidates(s.cfg, target, sess.HostFamily, sess.Request.TargetFamilies, sess.Request.AllowSameFamily, sess.ReviewerOrder)
				}
				out, err := eng.RunRound(jobCtx, engine.RoundRequest{
					AuditID:                sess.AuditID,
					AuditType:              sess.AuditType,
					Target:                 target,
					FallbackTargets:        fallbacks,
					AllowFailover:          allowFailover,
					Sandbox:                sb,
					SystemPrompt:           sysPrompt,
					UserPrompt:             prompt,
					PriorTranscript:        transcript,
					PriorDialect:           dialect,
					ColdStart:              coldStart,
					MaxTurns:               s.cfg.Defaults.MaxTurnsPerRound,
					SubstantiveRound:       nextSubstantive,
					MaxRounds:              sess.MaxRounds,
					PriorFindings:          priorF,
					PriorRequestedCommands: priorCmds,
					HostCommandOutputs:     hostOutputs,
					InlineRev:              inlineRev,
					IsCancelled: func() bool {
						return s.store.IsCancelRequested(sess.AuditID)
					},
				}, func(snap types.ProgressSnapshot) {
					job.publish(snap)
				})
				results[idx] = modelExecResult{alias: alias, outcome: out, err: err}
			}(i, alias, targetModel, priorFindings, priorReqCmds, promptText, priorTranscript, priorDialect)
		}
		wg.Wait()

		// Check cancellation before finalizing session state.
		if jobCtx.Err() == context.Canceled || s.store.IsCancelRequested(sess.AuditID) {
			sess.Status = types.JobCancelled
			sess.LastError = "cancelled by user"
			sess.UpdatedAt = time.Now().UTC()
			sess.Progress = types.ProgressSnapshot{
				AuditID:   sess.AuditID,
				Status:    types.JobCancelled,
				Round:     sess.TotalRounds,
				Activity:  "cancelled",
				UpdatedAt: sess.UpdatedAt,
			}
			_ = s.store.Save(sess)
			return
		}

		failedModels := map[string]string{}
		anyConsumesRound := false
		for _, r := range results {
			st := sess.Reviewers[r.alias]
			if r.err != nil {
				failedModels[r.alias] = r.err.Error()
				if st != nil {
					st.LastError = r.err.Error()
				}
				continue
			}
			if st != nil {
				st.Model = r.outcome.UsedModel
				st.LatestResult = r.outcome.Eval.Result
				st.LatestVerdict = r.outcome.Eval.Result.Verdict
				st.Transcript = r.outcome.Transcript
				st.Dialect = r.outcome.Dialect
				st.TurnsUsed = r.outcome.TurnsUsed
				st.ToolCalls = r.outcome.ToolCalls
				st.RequestedHostCmds = append([]string{}, r.outcome.Eval.Result.Stage2CodeAndTests.RequestedHostCommands...)
				st.LastError = ""
			}
			if r.outcome.Eval.ConsumesSubstantiveRound {
				anyConsumesRound = true
			}
		}

		now := time.Now().UTC()

		if len(sess.ReviewerOrder) == 1 {
			onlyAlias := sess.ReviewerOrder[0]
			if errMsg, failed := failedModels[onlyAlias]; failed {
				sess.Status = types.JobFailed
				sess.LastError = errMsg
				sess.UpdatedAt = now
				sess.Progress = types.ProgressSnapshot{
					AuditID:   sess.AuditID,
					Status:    types.JobFailed,
					Round:     sess.TotalRounds,
					Activity:  "failed: " + errMsg,
					UpdatedAt: now,
				}
				_ = s.store.Save(sess)
				return
			}
			st := sess.Reviewers[onlyAlias]
			sess.LatestSingle = st.LatestResult
			sess.LatestReport = nil
			sess.LatestVerdict = st.LatestVerdict
			if anyConsumesRound {
				sess.SubstantiveRound++
			}
		} else {
			perModel := map[string]*types.RoundResult{}
			for _, alias := range sess.ReviewerOrder {
				st := sess.Reviewers[alias]
				if st != nil && st.LatestResult != nil {
					perModel[alias] = st.LatestResult
				}
			}
			syn := gate.SynthesizeMultiModel(perModel, sess.ReviewerOrder, failedModels)
			sess.LatestReport = &syn
			sess.LatestSingle = nil
			sess.LatestVerdict = syn.AggregateVerdict
			if anyConsumesRound && syn.AggregateVerdict != types.VerdictNeedsHostEvidence {
				sess.SubstantiveRound++
			}
		}

		sess.TotalRounds++
		if commitInlineRev && inlineRev != nil {
			committed := *inlineRev
			committed.Round = sess.TotalRounds
			sess.InlineRevs = append(sess.InlineRevs, committed)
		}
		sess.Status = types.JobCompleted
		sess.UpdatedAt = now
		sess.History = append(sess.History, types.RoundHistoryEntry{
			RoundNumber:      sess.TotalRounds,
			SubstantiveRound: sess.SubstantiveRound,
			AuthorResponse:   authorResp,
			Verdict:          sess.LatestVerdict,
			Report:           sess.LatestReport,
			SingleResult:     sess.LatestSingle,
			CompletedAt:      now,
		})
		sess.Progress = types.ProgressSnapshot{
			AuditID:   sess.AuditID,
			Status:    types.JobCompleted,
			Round:     sess.TotalRounds,
			Activity:  fmt.Sprintf("completed with verdict %s", sess.LatestVerdict),
			UpdatedAt: now,
		}
		_ = s.store.Save(sess)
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

		s.mu.Lock()
		job, running = s.active[auditID]
		s.mu.Unlock()
	}

	sess, err := s.store.Load(auditID)
	if err != nil {
		return nil, fmt.Errorf("load audit %s: %w", auditID, err)
	}

	resp := buildAuditResponse(sess)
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

func (s *Service) Cancel(auditID string) (*types.AuditResponse, error) {
	if strings.TrimSpace(auditID) == "" {
		return nil, errors.New("audit_id is required")
	}
	if err := s.store.WriteCancelMarker(auditID); err != nil {
		return nil, err
	}

	s.mu.Lock()
	job, running := s.active[auditID]
	s.mu.Unlock()

	if running && job != nil {
		job.mu.Lock()
		cancelFn := job.cancel
		job.mu.Unlock()
		if cancelFn != nil {
			cancelFn()
		}
		select {
		case <-job.done:
		case <-time.After(2 * time.Second):
		}
	}

	sess, err := s.store.Load(auditID)
	if err != nil {
		return nil, fmt.Errorf("load audit %s: %w", auditID, err)
	}
	if sess.Status == types.JobRunning || sess.Status == types.JobInterrupted {
		sess.Status = types.JobCancelled
		sess.LastError = "cancelled by user"
		sess.UpdatedAt = time.Now().UTC()
		_ = s.store.Save(sess)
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
		eligible := !same || s.cfg.Defaults.AllowSameFamily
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
		HostFamily:       sess.HostFamily,
		Reviewers:        sess.ReviewerOrder,
		Round:            sess.TotalRounds,
		SubstantiveRound: sess.SubstantiveRound,
		MaxRounds:        sess.MaxRounds,
		Verdict:          sess.LatestVerdict,
		Report:           sess.LatestSingle,
		MultiModelReport: sess.LatestReport,
		Warnings:         sess.Warnings,
		Error:            sess.LastError,
	}
	switch sess.Status {
	case types.JobRunning:
		p := sess.Progress
		resp.Progress = &p
		resp.NextAction = "call verify_status"
	case types.JobCompleted:
		switch sess.LatestVerdict {
		case types.VerdictNeedsHostEvidence:
			resp.NextAction = "run requested_host_commands verbatim and call verify_reverify with host_command_outputs"
		case types.VerdictFail:
			resp.NextAction = "fix findings or gather code-backed evidence, then call verify_reverify"
		case types.VerdictEscalate:
			resp.NextAction = "stop and present both sides' evidence to the human for a decision"
		}
	case types.JobInterrupted:
		resp.NextAction = "previous process exited mid-round; call verify_reverify to re-run from completed state"
	}
	return resp
}
