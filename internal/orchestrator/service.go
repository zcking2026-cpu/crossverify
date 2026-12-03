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
	"crossverify/internal/prompts"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

// orchestratorTestSeams holds mutex-guarded mutable test-only hooks shared between
// Service and internal orchestrator components without introducing a Service reference cycle.
type orchestratorTestSeams struct {
	mu                      sync.RWMutex
	cancelWaitTimeoutVal    time.Duration
	onPostRoundValidationFn func(auditID string)
	onReverifyPrepFn        func(auditID string)
	onCancelBeforeReloadFn  func(auditID string)
}

func (s *orchestratorTestSeams) setCancelWaitTimeout(d time.Duration) {
	s.mu.Lock()
	s.cancelWaitTimeoutVal = d
	s.mu.Unlock()
}

func (s *orchestratorTestSeams) getCancelWaitTimeout() time.Duration {
	s.mu.RLock()
	d := s.cancelWaitTimeoutVal
	s.mu.RUnlock()
	return d
}

func (s *orchestratorTestSeams) setOnPostRoundValidation(fn func(string)) {
	s.mu.Lock()
	s.onPostRoundValidationFn = fn
	s.mu.Unlock()
}

func (s *orchestratorTestSeams) fireOnPostRoundValidation(auditID string) {
	s.mu.RLock()
	fn := s.onPostRoundValidationFn
	s.mu.RUnlock()
	if fn != nil {
		fn(auditID)
	}
}

func (s *orchestratorTestSeams) setOnReverifyPrep(fn func(string)) {
	s.mu.Lock()
	s.onReverifyPrepFn = fn
	s.mu.Unlock()
}

func (s *orchestratorTestSeams) fireOnReverifyPrep(auditID string) {
	s.mu.RLock()
	fn := s.onReverifyPrepFn
	s.mu.RUnlock()
	if fn != nil {
		fn(auditID)
	}
}

func (s *orchestratorTestSeams) setOnCancelBeforeReload(fn func(string)) {
	s.mu.Lock()
	s.onCancelBeforeReloadFn = fn
	s.mu.Unlock()
}

func (s *orchestratorTestSeams) fireOnCancelBeforeReload(auditID string) {
	s.mu.RLock()
	fn := s.onCancelBeforeReloadFn
	s.mu.RUnlock()
	if fn != nil {
		fn(auditID)
	}
}

// Service is the thin public facade over the orchestrator's internal components.
type Service struct {
	*orchestratorTestSeams

	cfg     *config.Config
	store   *session.Store
	engines *engine.Registry

	locks       *session.KeyedMutex
	jobs        *jobManager
	recovery    *recoveryCoordinator
	dispatcher  *roundDispatcher
	coordinator *roundCoordinator
}

func New(cfg *config.Config, store *session.Store, engines *engine.Registry, promptBuilder *prompts.Builder) *Service {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	if promptBuilder == nil {
		promptBuilder = prompts.NewBuilder(cfg.PromptsDir)
	}
	locks := session.NewKeyedMutex()
	jobs := newJobManagerWithStore(store)
	seams := &orchestratorTestSeams{}
	recovery := newRecoveryCoordinator(
		store,
		locks,
		jobs,
		seams.getCancelWaitTimeout,
		seams.fireOnCancelBeforeReload,
	)
	dispatcher := newRoundDispatcher(
		cfg,
		store,
		engines,
		locks,
		jobs,
		seams.fireOnPostRoundValidation,
	)
	coordinator := newRoundCoordinator(
		cfg,
		store,
		promptBuilder,
		locks,
		jobs,
		dispatcher,
		seams.fireOnReverifyPrep,
	)
	return &Service{
		orchestratorTestSeams: seams,
		cfg:                   cfg,
		store:                 store,
		engines:               engines,
		locks:                 locks,
		jobs:                  jobs,
		recovery:              recovery,
		dispatcher:            dispatcher,
		coordinator:           coordinator,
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

func waitOnJob(ctx context.Context, auditID string, job *activeJob, waitSeconds int, onProgress engine.ProgressCallback) error {
	if job == nil {
		return nil
	}
	unsub := job.subscribe(onProgress)
	defer unsub()

	if waitSeconds > 0 {
		if waitSeconds > 50 {
			waitSeconds = 50
		}
		timer := time.NewTimer(time.Duration(waitSeconds) * time.Second)
		defer timer.Stop()
		select {
		case <-job.done:
		case <-timer.C:
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	if saveErr := job.saveError(); saveErr != nil {
		return fmt.Errorf("persist audit %s: %w", auditID, saveErr)
	}
	return nil
}

func (s *Service) waitForJob(ctx context.Context, auditID string, job *activeJob, waitSeconds int, onProgress engine.ProgressCallback) (*transport.AuditResponse, error) {
	if err := waitOnJob(ctx, auditID, job, waitSeconds, onProgress); err != nil {
		return nil, err
	}
	return s.GetStatus(ctx, auditID, 0, nil)
}

func (s *Service) StartAudit(ctx context.Context, req transport.StartAuditRequest, hostClientName string, onProgress engine.ProgressCallback) (*transport.AuditResponse, error) {
	auditID, job, err := s.coordinator.StartAudit(ctx, req, hostClientName)
	if err != nil {
		return nil, err
	}
	return s.waitForJob(ctx, auditID, job, s.clampWait(req.WaitSeconds), onProgress)
}

func (s *Service) Reverify(ctx context.Context, req transport.ReverifyRequest, onProgress engine.ProgressCallback) (*transport.AuditResponse, error) {
	auditID, job, cancelledResp, err := s.coordinator.Reverify(ctx, req)
	if err != nil {
		return nil, err
	}
	if cancelledResp != nil {
		return cancelledResp, nil
	}
	return s.waitForJob(ctx, auditID, job, s.clampWait(req.WaitSeconds), onProgress)
}

func (s *Service) GetStatus(ctx context.Context, auditID string, waitSeconds int, onProgress engine.ProgressCallback) (*transport.AuditResponse, error) {
	if strings.TrimSpace(auditID) == "" {
		return nil, errors.New("audit_id is required")
	}

	job, running := s.jobs.GetActive(auditID)
	if running && job != nil && waitSeconds > 0 {
		if err := waitOnJob(ctx, auditID, job, waitSeconds, onProgress); err != nil {
			return nil, err
		}
	}

	job, running, failedSave, hasFailedSave := s.jobs.SnapshotState(auditID)

	sess, err := s.store.Load(auditID)
	if err != nil {
		return nil, fmt.Errorf("load audit %s: %w", auditID, err)
	}
	if !running && hasFailedSave && failedSave.err != nil {
		if matchesFailedSave(failedSave, hasFailedSave, sess) {
			return nil, fmt.Errorf("persist audit %s: %w", auditID, failedSave.err)
		}
		s.jobs.ClearFailedSaveIfAttempt(auditID, failedSave.attemptID)
	}

	// Durably finalize any dead-owner interrupted attempt detected on load (surfacing save failures).
	if !running && sess.Status == types.JobInterrupted && sess.ActiveAttempt != nil {
		sess, err = s.recovery.FinalizeInterruptedAudit(auditID)
		if err != nil {
			return nil, err
		}
	}

	resp := buildAuditResponse(sess)
	resp.SessionPath = s.store.SessionPath(auditID)
	if running && job != nil {
		snap := job.snapshotProgress()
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
func (s *Service) GetStatusWithDetail(ctx context.Context, auditID string, waitSeconds int, detail string, onProgress engine.ProgressCallback) (*transport.AuditResponse, error) {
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

func (s *Service) Cancel(auditID string) (*transport.AuditResponse, error) {
	return s.recovery.Cancel(auditID)
}

func (s *Service) ListModels(ctx context.Context, explicitCaller, hostClientName string) (*transport.ModelsResponse, error) {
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

	out := &transport.ModelsResponse{
		HostFamily:      hostFamily,
		DefaultCount:    s.cfg.Defaults.ReviewerCount,
		DefaultReverify: s.cfg.Defaults.ReverifyScope,
		MagpieReachable: health.Reachable,
		MagpieError:     health.Error,
		Models:          make([]transport.ModelStatusInfo, 0, len(s.cfg.Models)),
	}
	for _, m := range s.cfg.Models {
		same := hostFamily != "" && strings.EqualFold(m.Family, hostFamily)
		eligible := s.cfg.Defaults.AllowSameFamily || (hostFamily != "" && !same)
		out.Models = append(out.Models, transport.ModelStatusInfo{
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
