package orchestrator

import (
	"context"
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
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

// orchestratorTestSeams holds mutex-guarded mutable test-only hooks shared between
// Service and internal orchestrator components without introducing a Service reference cycle.
type orchestratorTestSeams struct {
	mu                                     sync.RWMutex
	cancelWaitTimeoutVal                   time.Duration
	onPostRoundValidationFn                func(auditID string)
	onBeforePostRoundCollabSyncFn          func(auditID string)
	onReverifyPrepFn                       func(auditID string)
	onCancelBeforeReloadFn                 func(auditID string)
	onCancelBeforeCollabUpdateFn           func(auditID string)
	onBeforeStartupFinalizePromotedLeaseFn func(wsHash, auditID, taskID, attemptID string)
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

func (s *orchestratorTestSeams) setOnBeforePostRoundCollabSync(fn func(string)) {
	s.mu.Lock()
	s.onBeforePostRoundCollabSyncFn = fn
	s.mu.Unlock()
}

func (s *orchestratorTestSeams) fireOnBeforePostRoundCollabSync(auditID string) {
	s.mu.RLock()
	fn := s.onBeforePostRoundCollabSyncFn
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

func (s *orchestratorTestSeams) setOnCancelBeforeCollabUpdate(fn func(string)) {
	s.mu.Lock()
	s.onCancelBeforeCollabUpdateFn = fn
	s.mu.Unlock()
}

func (s *orchestratorTestSeams) fireOnCancelBeforeCollabUpdate(auditID string) {
	s.mu.RLock()
	fn := s.onCancelBeforeCollabUpdateFn
	s.mu.RUnlock()
	if fn != nil {
		fn(auditID)
	}
}

func (s *orchestratorTestSeams) setOnBeforeStartupFinalizePromotedLease(fn func(wsHash, auditID, taskID, attemptID string)) {
	s.mu.Lock()
	s.onBeforeStartupFinalizePromotedLeaseFn = fn
	s.mu.Unlock()
}

func (s *orchestratorTestSeams) fireOnBeforeStartupFinalizePromotedLease(wsHash, auditID, taskID, attemptID string) {
	s.mu.RLock()
	fn := s.onBeforeStartupFinalizePromotedLeaseFn
	s.mu.RUnlock()
	if fn != nil {
		fn(wsHash, auditID, taskID, attemptID)
	}
}

// Service is the thin public facade over the orchestrator's internal components.
type Service struct {
	*orchestratorTestSeams

	cfg              *config.Config
	store            *session.Store
	collabStore      *session.CollabStore
	baselineStore    *session.BaselineStore
	idempStore       *session.IdempotencyStore
	profileStore     *session.ProfileStore
	knowledgeStore   *session.KnowledgeStore
	execLeaseStore   *session.ExecutionLeaseStore
	autoReviewStore  *session.AutoReviewStore
	publicationStore *session.PublicationStore
	sessionsDir      string
	engines          *engine.Registry

	callerSessionMu sync.RWMutex
	callerSessionID string

	locks       *session.KeyedMutex
	jobs        *jobManager
	recovery    *recoveryCoordinator
	dispatcher  *roundDispatcher
	coordinator *roundCoordinator
	discuss     *discussionCoordinator
	decide      *decisionCoordinator
	baseline    *baselineCoordinator
	findings    *findingsCoordinator
	tasks       *tasksCoordinator
	intel       *intelCoordinator
}

func New(cfg *config.Config, store *session.Store, engines *engine.Registry, promptBuilder *prompts.Builder) *Service {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	if promptBuilder == nil {
		promptBuilder = prompts.NewBuilder(cfg.PromptsDir)
	}
	sessionsDir := session.DefaultSessionsDir()
	if store != nil {
		sessionsDir = filepath.Dir(store.SessionPath("probe"))
	}
	collabStore := session.NewCollabStore(sessionsDir)
	baselineStore := session.NewBaselineStore(sessionsDir)
	idempStore := session.NewIdempotencyStore(sessionsDir)
	profileStore := session.NewProfileStore(sessionsDir)
	knowledgeStore := session.NewKnowledgeStore(sessionsDir)
	execLeaseStore := session.NewExecutionLeaseStore(sessionsDir)
	autoReviewStore := session.NewAutoReviewStore(sessionsDir)
	publicationStore := session.NewPublicationStore(sessionsDir)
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
	recovery.setCollabStore(collabStore)
	dispatcher := newRoundDispatcher(
		cfg,
		store,
		collabStore,
		engines,
		promptBuilder,
		locks,
		jobs,
		seams.fireOnPostRoundValidation,
	)
	dispatcher.setProfileStore(profileStore)
	dispatcher.setOnBeforePostRoundCollabSync(seams.fireOnBeforePostRoundCollabSync)
	coordinator := newRoundCoordinator(
		cfg,
		store,
		idempStore,
		collabStore,
		baselineStore,
		promptBuilder,
		locks,
		jobs,
		dispatcher,
		seams.fireOnReverifyPrep,
	)
	discuss := newDiscussionCoordinator(
		cfg,
		store,
		collabStore,
		engines,
		promptBuilder,
		locks,
		seams.getCancelWaitTimeout,
	)
	decide := newDecisionCoordinator(store, collabStore)
	decide.setKnowledgeIntegration(cfg, knowledgeStore, sessionsDir)
	baseline := newBaselineCoordinator(cfg, store, collabStore, baselineStore, engines)
	findings := newFindingsCoordinator(cfg, store, collabStore)
	findings.setProfileStore(profileStore)
	tasks := newTasksCoordinator(cfg, store, collabStore)
	intelCoord := newIntelCoordinator(cfg, store, collabStore, knowledgeStore, engines, sessionsDir)
	tasks.setExecutionIntegration(execLeaseStore, knowledgeStore, intelCoord, sessionsDir)
	discuss.setIntelCoordinator(intelCoord)
	coordinator.setIntelCoordinator(intelCoord)
	return &Service{
		orchestratorTestSeams: seams,
		cfg:                   cfg,
		store:                 store,
		collabStore:           collabStore,
		baselineStore:         baselineStore,
		idempStore:            idempStore,
		profileStore:          profileStore,
		knowledgeStore:        knowledgeStore,
		execLeaseStore:        execLeaseStore,
		autoReviewStore:       autoReviewStore,
		publicationStore:      publicationStore,
		sessionsDir:           sessionsDir,
		engines:               engines,
		locks:                 locks,
		jobs:                  jobs,
		recovery:              recovery,
		dispatcher:            dispatcher,
		coordinator:           coordinator,
		discuss:               discuss,
		decide:                decide,
		baseline:              baseline,
		findings:              findings,
		tasks:                 tasks,
		intel:                 intelCoord,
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

func waitOnJob(ctx context.Context, auditID string, job *activeJob, waitSeconds int, onProgress engine.ProgressCallback, replayCurrent bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if job == nil {
		return nil
	}
	var unsub func()
	if replayCurrent {
		unsub = job.subscribeWithReplay(onProgress)
	} else {
		unsub = job.subscribe(onProgress)
	}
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
	if err := waitOnJob(ctx, auditID, job, waitSeconds, onProgress, false); err != nil {
		return nil, err
	}
	return s.GetStatus(ctx, auditID, 0, nil)
}

func (s *Service) attachCollabProjection(
	auditID string,
	sess *persistence.Session,
	resp *transport.AuditResponse,
	preloadedCS *persistence.CollabState,
	hasPreloaded bool,
	loadedFromArchive bool,
	recoverInterrupted bool,
	allowArchiveFallback bool,
) error {
	if s.collabStore == nil || resp == nil || strings.TrimSpace(auditID) == "" {
		return nil
	}
	var cs *persistence.CollabState
	if hasPreloaded {
		cs = preloadedCS
	} else {
		loaded, err := s.collabStore.Load(auditID)
		if errors.Is(err, os.ErrNotExist) && allowArchiveFallback {
			loaded, err = s.collabStore.LoadWithArchiveFallback(auditID)
			if err == nil {
				loadedFromArchive = true
			}
		}
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("load collaboration state %s: %w", auditID, err)
		}
		cs = loaded
	}
	if cs == nil {
		return nil
	}
	if cs.ActiveAttempt != nil && recoverInterrupted && !loadedFromArchive {
		recovered, didRecover, rerr := s.collabStore.FinalizeInterruptedCollab(auditID, false)
		if rerr != nil {
			if !errors.Is(rerr, os.ErrNotExist) {
				return fmt.Errorf("recover interrupted collaboration %s: %w", auditID, rerr)
			}
		} else if didRecover && recovered != nil {
			cs = recovered
		}
	}
	if recoverInterrupted && !loadedFromArchive && cs != nil && len(cs.Tasks) > 0 && s.tasks != nil && sess != nil {
		driftedCS, derr := s.tasks.CheckLiveWorkspaceDrift(auditID, sess, cs)
		if derr != nil {
			return fmt.Errorf("check live task drift %s: %w", auditID, derr)
		}
		if driftedCS != nil {
			cs = driftedCS
		}
	}
	applyCollabProjection(cs, resp)
	return nil
}

func (s *Service) Discuss(ctx context.Context, req transport.DiscussRequest, onProgress engine.ProgressCallback) (*transport.DiscussResponse, error) {
	return s.discuss.Discuss(ctx, req, onProgress)
}

func (s *Service) Decide(ctx context.Context, req transport.DecideRequest) (*transport.DecideResponse, error) {
	return s.decide.Decide(ctx, req)
}

func (s *Service) Baseline(ctx context.Context, req transport.BaselineRequest, hostClientName string, onProgress engine.ProgressCallback) (*transport.BaselineResponse, error) {
	return s.baseline.Baseline(ctx, req, hostClientName, onProgress)
}

func (s *Service) Findings(ctx context.Context, req transport.FindingsRequest) (*transport.FindingsResponse, error) {
	return s.findings.Findings(ctx, req)
}

func (s *Service) Tasks(ctx context.Context, req transport.TasksRequest) (*transport.TasksResponse, error) {
	return s.tasks.Tasks(ctx, req)
}

// TasksOperatorRollback executes an operator-confirmed interactive CLI rollback
// that may recover quarantined or promoted workspaces even when agent writes are disabled.
// This method is intentionally NOT exposed on the MCP tool surface.
func (s *Service) TasksOperatorRollback(ctx context.Context, req transport.TasksRequest) (*transport.TasksResponse, error) {
	return s.tasks.RollbackOperator(ctx, req)
}

func (s *Service) KnowledgeStore() *session.KnowledgeStore {
	if s == nil {
		return nil
	}
	return s.knowledgeStore
}

func (s *Service) ExecutionLeaseStore() *session.ExecutionLeaseStore {
	if s == nil {
		return nil
	}
	return s.execLeaseStore
}

// StartupRecoveryReport summarizes orphaned workspace execution leases recovered or
// quarantined during Service.RecoverOnStartup.
type StartupRecoveryReport struct {
	QuarantinedLeases  []types.WorkspaceExecutionLease `json:"quarantined_leases,omitempty"`
	ReleasedDeadLeases []types.WorkspaceExecutionLease `json:"released_dead_leases,omitempty"`
	UpdatedTasks       []string                        `json:"updated_tasks,omitempty"`
}

var (
	errStartupRecoverNoOp           = errors.New("startup recovery no-op")
	errStartupFinalizeStaleLease    = errors.New("startup recovery finalize stale lease")
	errStartupFinalizePromotedLease = errors.New("startup recovery finalize promoted lease")
)

func attemptCompletedPromotion(t *types.ImprovementTask, attemptID string) bool {
	if t == nil {
		return false
	}
	if t.Status != types.TaskImplemented && t.Status != types.TaskVerified {
		return false
	}
	attemptID = strings.TrimSpace(attemptID)
	if attemptID == "" {
		return false
	}
	matchesCompleted := func(att *types.TaskExecutionAttempt) bool {
		if att == nil || strings.TrimSpace(att.AttemptID) != attemptID {
			return false
		}
		if att.Status != types.TaskExecPromoted {
			return false
		}
		if att.PromotionIntent != nil && att.PromotionIntent.Status != types.PromotionIntentCommitted && att.PromotionIntent.Status != "" {
			return false
		}
		return true
	}
	if matchesCompleted(t.ActiveExecution) {
		return true
	}
	for i := range t.ExecutionHistory {
		if matchesCompleted(&t.ExecutionHistory[i]) {
			return true
		}
	}
	return false
}

func attemptCompletedRollback(t *types.ImprovementTask, attemptID string) bool {
	if t == nil {
		return false
	}
	if t.Status == types.TaskImplemented || t.Status == types.TaskVerified {
		return false
	}
	attemptID = strings.TrimSpace(attemptID)
	if attemptID == "" {
		return false
	}
	matchesRolledBack := func(att *types.TaskExecutionAttempt) bool {
		if att == nil || strings.TrimSpace(att.AttemptID) != attemptID {
			return false
		}
		if att.Status != types.TaskExecRolledBack {
			return false
		}
		if att.PromotionIntent != nil && att.PromotionIntent.Status != types.PromotionIntentRolledBack && att.PromotionIntent.Status != "" {
			return false
		}
		return true
	}
	if matchesRolledBack(t.ActiveExecution) {
		return true
	}
	for i := range t.ExecutionHistory {
		if matchesRolledBack(&t.ExecutionHistory[i]) {
			return true
		}
	}
	return false
}

// RecoverOnStartup scans persisted workspace execution leases without creating missing
// directories, quarantines any dead-PID PROMOTING leases, releases dead-PID non-promoting
// leases, and reconciles affected task execution states in CollabStore.
func (s *Service) RecoverOnStartup() (*StartupRecoveryReport, error) {
	if s == nil || s.execLeaseStore == nil {
		return nil, errors.New("execution lease store is not initialized")
	}
	quarantined, releasedDead, err := s.execLeaseStore.RecoverAllLeases()
	if err != nil {
		return nil, fmt.Errorf("recover workspace execution leases: %w", err)
	}
	report := &StartupRecoveryReport{
		QuarantinedLeases:  quarantined,
		ReleasedDeadLeases: releasedDead,
	}
	if s.collabStore == nil {
		return report, nil
	}

	updatedSet := make(map[string]bool)
	recordUpdatedTask := func(taskID string) {
		if taskID == "" || updatedSet[taskID] {
			return
		}
		updatedSet[taskID] = true
		report.UpdatedTasks = append(report.UpdatedTasks, taskID)
	}

	remainingQuarantined := make([]types.WorkspaceExecutionLease, 0, len(quarantined))
	for _, lease := range quarantined {
		if !lease.RollbackStarted && (lease.PromotionIntent == nil || lease.PromotionIntent.Status != types.PromotionIntentInterrupted) {
			remainingQuarantined = append(remainingQuarantined, lease)
			continue
		}
		auditID := strings.TrimSpace(lease.AuditID)
		taskID := strings.TrimSpace(lease.TaskID)
		if auditID == "" || taskID == "" {
			remainingQuarantined = append(remainingQuarantined, lease)
			continue
		}
		if _, lerr := s.collabStore.LoadArtifactFree(auditID); lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				remainingQuarantined = append(remainingQuarantined, lease)
				continue
			}
			return nil, fmt.Errorf("load collaboration state %s for quarantined lease recovery: %w", auditID, lerr)
		}
		_, uerr := s.collabStore.UpdateTx(auditID, func(st *persistence.CollabState) error {
			idx := findTaskIdxByID(st.Tasks, taskID)
			if idx < 0 {
				return errStartupRecoverNoOp
			}
			t := &st.Tasks[idx]
			if lease.RollbackStarted {
				if attemptCompletedRollback(t, lease.AttemptID) {
					return errStartupFinalizeStaleLease
				}
				return errStartupRecoverNoOp
			}
			if attemptCompletedPromotion(t, lease.AttemptID) {
				return errStartupFinalizePromotedLease
			}
			now := time.Now().UTC()
			if t.ActiveExecution == nil {
				if strings.TrimSpace(lease.AttemptID) == "" {
					return errStartupRecoverNoOp
				}
				t.ActiveExecution = &types.TaskExecutionAttempt{
					AttemptID:       lease.AttemptID,
					TaskID:          t.ID,
					TaskRevision:    int(t.Revision),
					Status:          types.TaskExecPromotionInterrupted,
					TargetFiles:     slices.Clone(lease.PromotionIntent.TargetFiles),
					PromotionIntent: types.ClonePromotionIntent(lease.PromotionIntent),
					LastError:       lease.QuarantinedReason,
					StartedAt:       lease.AcquiredAt,
					UpdatedAt:       now,
				}
				t.UpdatedAt = now
				return nil
			}
			ae := t.ActiveExecution
			if strings.TrimSpace(lease.AttemptID) != "" && strings.TrimSpace(ae.AttemptID) != "" && ae.AttemptID != lease.AttemptID {
				return errStartupRecoverNoOp
			}
			if ae.Status == types.TaskExecRolledBack || ae.Status == types.TaskExecRollbackConflict || ae.Status == types.TaskExecPromoted {
				return errStartupRecoverNoOp
			}
			alreadyMarked := ae.Status == types.TaskExecPromotionInterrupted &&
				ae.PromotionIntent != nil &&
				ae.PromotionIntent.Status == types.PromotionIntentInterrupted
			if alreadyMarked {
				return errStartupRecoverNoOp
			}
			ae.Status = types.TaskExecPromotionInterrupted
			ae.UpdatedAt = now
			if ae.PromotionIntent == nil {
				ae.PromotionIntent = types.ClonePromotionIntent(lease.PromotionIntent)
			} else {
				ae.PromotionIntent.Status = types.PromotionIntentInterrupted
				ae.PromotionIntent.UpdatedAt = now
			}
			if strings.TrimSpace(ae.LastError) == "" && strings.TrimSpace(lease.QuarantinedReason) != "" {
				ae.LastError = lease.QuarantinedReason
			}
			t.UpdatedAt = now
			return nil
		})
		if uerr != nil {
			if errors.Is(uerr, errStartupFinalizePromotedLease) {
				s.fireOnBeforeStartupFinalizePromotedLease(lease.WorkspaceHash, auditID, taskID, lease.AttemptID)
				var expectedIntentUpdatedAt time.Time
				if lease.PromotionIntent != nil {
					expectedIntentUpdatedAt = lease.PromotionIntent.UpdatedAt
				}
				cleared, ferr := s.execLeaseStore.FinalizePromotedLeaseIfUnchanged(
					lease.WorkspaceHash,
					auditID,
					taskID,
					lease.AttemptID,
					expectedIntentUpdatedAt,
					lease.QuarantinedReason,
				)
				if ferr != nil {
					return nil, fmt.Errorf("finalize stale promotion lease %s/%s: %w", taskID, lease.AttemptID, ferr)
				}
				if cleared {
					report.ReleasedDeadLeases = append(report.ReleasedDeadLeases, lease)
					continue
				}
				if latest, lerr := s.execLeaseStore.LoadLeaseArtifactFree(lease.WorkspaceHash); lerr == nil && latest != nil {
					if latest.Status == types.WorkspaceLeaseQuarantined {
						remainingQuarantined = append(remainingQuarantined, *latest)
					}
				} else if !errors.Is(lerr, os.ErrNotExist) {
					remainingQuarantined = append(remainingQuarantined, lease)
				}
				continue
			}
			if errors.Is(uerr, errStartupFinalizeStaleLease) {
				recTok, _, cerr := s.execLeaseStore.ClaimRecoveryLease(lease.WorkspaceHash, auditID, taskID, lease.AttemptID, os.Getpid())
				if cerr != nil {
					return nil, fmt.Errorf("claim stale promotion lease %s/%s: %w", taskID, lease.AttemptID, cerr)
				}
				if compErr := s.execLeaseStore.CompleteRecoveryLease(lease.WorkspaceHash, auditID, taskID, lease.AttemptID, recTok, true, ""); compErr != nil {
					_ = s.execLeaseStore.CompleteRecoveryLease(lease.WorkspaceHash, auditID, taskID, lease.AttemptID, recTok, false, compErr.Error())
					return nil, fmt.Errorf("finalize stale promotion lease %s/%s: %w", taskID, lease.AttemptID, compErr)
				}
				report.ReleasedDeadLeases = append(report.ReleasedDeadLeases, lease)
				continue
			}
			remainingQuarantined = append(remainingQuarantined, lease)
			if errors.Is(uerr, errStartupRecoverNoOp) {
				continue
			}
			return nil, fmt.Errorf("update task %s in audit %s for quarantined lease recovery: %w", taskID, auditID, uerr)
		}
		remainingQuarantined = append(remainingQuarantined, lease)
		recordUpdatedTask(taskID)
	}
	report.QuarantinedLeases = remainingQuarantined

	for _, lease := range releasedDead {
		auditID := strings.TrimSpace(lease.AuditID)
		taskID := strings.TrimSpace(lease.TaskID)
		if auditID == "" || taskID == "" {
			continue
		}
		if _, lerr := s.collabStore.LoadArtifactFree(auditID); lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("load collaboration state %s for dead lease recovery: %w", auditID, lerr)
		}
		_, uerr := s.collabStore.UpdateTx(auditID, func(st *persistence.CollabState) error {
			idx := findTaskIdxByID(st.Tasks, taskID)
			if idx < 0 {
				return errStartupRecoverNoOp
			}
			t := &st.Tasks[idx]
			if t.ActiveExecution == nil {
				return errStartupRecoverNoOp
			}
			ae := t.ActiveExecution
			if strings.TrimSpace(lease.AttemptID) != "" && strings.TrimSpace(ae.AttemptID) != "" && ae.AttemptID != lease.AttemptID {
				return errStartupRecoverNoOp
			}
			switch ae.Status {
			case types.TaskExecPromoted,
				types.TaskExecRolledBack,
				types.TaskExecRollbackConflict,
				types.TaskExecFailed,
				types.TaskExecInterrupted,
				types.TaskExecPromotionInterrupted:
				return errStartupRecoverNoOp
			}
			now := time.Now().UTC()
			ae.Status = types.TaskExecInterrupted
			ae.UpdatedAt = now
			if strings.TrimSpace(ae.LastError) == "" {
				ae.LastError = "owner process died during task execution"
			}
			t.UpdatedAt = now
			return nil
		})
		if uerr != nil {
			if errors.Is(uerr, errStartupRecoverNoOp) {
				continue
			}
			return nil, fmt.Errorf("update task %s in audit %s for dead lease recovery: %w", taskID, auditID, uerr)
		}
		recordUpdatedTask(taskID)
	}

	return report, nil
}

func (s *Service) Project(ctx context.Context, req transport.ProjectRequest, onProgress engine.ProgressCallback) (*transport.ProjectResponse, error) {
	return s.ProjectWithHost(ctx, req, "", onProgress)
}

func (s *Service) ProjectWithHost(ctx context.Context, req transport.ProjectRequest, hostClientName string, onProgress engine.ProgressCallback) (*transport.ProjectResponse, error) {
	if s == nil || s.intel == nil {
		return nil, errors.New("intelligence coordinator is not initialized")
	}
	return s.intel.ProjectWithHost(ctx, req, hostClientName, onProgress)
}

func (s *Service) StartAudit(ctx context.Context, req transport.StartAuditRequest, hostClientName string, onProgress engine.ProgressCallback) (*transport.AuditResponse, error) {
	detailMode, err := normalizeDetailMode(req.Detail, "full")
	if err != nil {
		return nil, err
	}
	waitSec := s.clampWait(req.WaitSeconds)
	var progressSub *progressSubscription
	if waitSec > 0 && onProgress != nil {
		progressSub = newProgressSubscription(onProgress)
		defer progressSub.Close()
	}
	auditID, job, err := s.coordinator.StartAudit(ctx, req, hostClientName, progressSub)
	if err != nil {
		return nil, err
	}
	var waitCB engine.ProgressCallback
	if progressSub == nil {
		waitCB = onProgress
	}
	resp, err := s.waitForJob(ctx, auditID, job, waitSec, waitCB)
	if err != nil {
		return nil, err
	}
	return applyDetailMode(resp, detailMode), nil
}

func (s *Service) Reverify(ctx context.Context, req transport.ReverifyRequest, onProgress engine.ProgressCallback) (*transport.AuditResponse, error) {
	detailMode, err := normalizeDetailMode(req.Detail, "full")
	if err != nil {
		return nil, err
	}
	waitSec := s.clampWait(req.WaitSeconds)
	var progressSub *progressSubscription
	if waitSec > 0 && onProgress != nil {
		progressSub = newProgressSubscription(onProgress)
		defer progressSub.Close()
	}
	auditID, job, cancelledResp, err := s.coordinator.Reverify(ctx, req, progressSub)
	if err != nil {
		return nil, err
	}
	if cancelledResp != nil {
		if perr := s.attachCollabProjection(auditID, nil, cancelledResp, nil, false, false, false, false); perr != nil {
			return nil, perr
		}
		return applyDetailMode(cancelledResp, detailMode), nil
	}
	var waitCB engine.ProgressCallback
	if progressSub == nil {
		waitCB = onProgress
	}
	resp, err := s.waitForJob(ctx, auditID, job, waitSec, waitCB)
	if err != nil {
		return nil, err
	}
	return applyDetailMode(resp, detailMode), nil
}

func (s *Service) GetStatus(ctx context.Context, auditID string, waitSeconds int, onProgress engine.ProgressCallback) (*transport.AuditResponse, error) {
	if strings.TrimSpace(auditID) == "" {
		return nil, errors.New("audit_id is required")
	}

	job, running := s.jobs.GetActive(auditID)
	if running && job != nil && waitSeconds > 0 {
		if err := waitOnJob(ctx, auditID, job, waitSeconds, onProgress, true); err != nil {
			return nil, err
		}
	}

	job, running, failedSave, hasFailedSave := s.jobs.SnapshotState(auditID)

	var (
		sess         *persistence.Session
		preloadedCS  *persistence.CollabState
		hasPreloaded bool
		fromArchive  bool
		err          error
	)
	if running {
		sess, err = s.store.Load(auditID)
	} else {
		sess, preloadedCS, fromArchive, err = s.store.LoadSessionAndCollabWithArchiveFallback(s.collabStore, auditID)
		hasPreloaded = err == nil
	}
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
	if !running && !fromArchive && sess.Status == types.JobInterrupted && sess.ActiveAttempt != nil {
		sess, err = s.recovery.FinalizeInterruptedAudit(auditID)
		if err != nil {
			return nil, err
		}
	}

	resp := buildAuditResponse(sess)
	if fromArchive {
		resp.SessionPath = filepath.Join(filepath.Dir(s.store.SessionPath("probe")), "archive", auditID+".bundle.json")
	} else {
		resp.SessionPath = s.store.SessionPath(auditID)
	}
	if err := s.attachCollabProjection(auditID, sess, resp, preloadedCS, hasPreloaded, fromArchive, !running && !fromArchive, fromArchive); err != nil {
		return nil, err
	}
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
	mode, err := normalizeDetailMode(detail, "compact")
	if err != nil {
		return nil, err
	}
	resp, err := s.GetStatus(ctx, auditID, waitSeconds, onProgress)
	if err != nil {
		return nil, err
	}
	return applyDetailMode(resp, mode), nil
}

func (s *Service) Cancel(auditID string) (*transport.AuditResponse, error) {
	return s.CancelWithRequest(transport.CancelRequest{AuditID: auditID})
}

func (s *Service) CancelWithRequest(req transport.CancelRequest) (*transport.AuditResponse, error) {
	resp, err := s.recovery.CancelWithRequest(req)
	if err != nil {
		return nil, err
	}
	auditID := strings.TrimSpace(req.AuditID)
	if s.collabStore != nil && auditID != "" {
		cs, loadErr := s.collabStore.Load(auditID)
		if loadErr != nil {
			if !errors.Is(loadErr, os.ErrNotExist) {
				return nil, fmt.Errorf("load collaboration state %s: %w", auditID, loadErr)
			}
		} else if cs != nil {
			reqAttempt := strings.TrimSpace(req.AttemptID)
			if cs.ActiveAttempt != nil && (reqAttempt == "" || reqAttempt == cs.ActiveAttempt.AttemptID) {
				targetCollabAttempt := cs.ActiveAttempt.AttemptID
				skipCollabCancel := false
				if reqAttempt == "" && strings.TrimSpace(req.IdempotencyKey) != "" {
					if sess, lerr := s.store.Load(auditID); lerr == nil && sess != nil {
						if rec, ok := sess.CancelReceipts[strings.TrimSpace(req.IdempotencyKey)]; ok && rec.AttemptID != "" && rec.AttemptID != targetCollabAttempt {
							skipCollabCancel = true
						}
					}
				}
				if !skipCollabCancel {
					if s.discuss != nil {
						s.discuss.CancelActiveAttempt(auditID, targetCollabAttempt)
					}
					s.fireOnCancelBeforeCollabUpdate(auditID)
					released, rerr := s.collabStore.ReleaseCollabAttempt(auditID, targetCollabAttempt, "cancelled", "cancelled by user", func(st *persistence.CollabState) error {
						if err := ensureLiveSessionInStore(s.store, auditID); err != nil {
							return err
						}
						st.CollaborationState = types.CollabCancelled
						return nil
					})
					if rerr == nil && released != nil {
						cs = released
					} else if errors.Is(rerr, session.ErrCollabAttemptMismatch) {
						if reloaded, lerr := s.collabStore.Load(auditID); lerr == nil && reloaded != nil {
							cs = reloaded
						}
					} else if errors.Is(rerr, os.ErrNotExist) {
						// Audit retired by Session GC before collab cancellation; never recreate sidecar.
					} else if rerr != nil {
						return nil, fmt.Errorf("cancel active collaboration attempt %s: %w", targetCollabAttempt, rerr)
					}
				}
			} else if cs.ActiveAttempt == nil && resp.Status == types.JobCancelled && (cs.CollaborationState == "" || cs.CollaborationState == types.CollabReviewRunning) {
				s.fireOnCancelBeforeCollabUpdate(auditID)
				if updated, uerr := s.collabStore.UpdateTx(auditID, func(st *persistence.CollabState) error {
					if err := ensureLiveSessionInStore(s.store, auditID); err != nil {
						return err
					}
					if st.ActiveAttempt != nil {
						return errTxNoChange
					}
					if st.CollaborationState != "" && st.CollaborationState != types.CollabReviewRunning {
						return errTxNoChange
					}
					st.CollaborationState = types.CollabCancelled
					return nil
				}); uerr == nil && updated != nil {
					cs = updated
				}
			}
			applyCollabProjection(cs, resp)
		}
	}
	return resp, nil
}

func (s *Service) ListModels(ctx context.Context, explicitCaller, hostClientName string) (*transport.ModelsResponse, error) {
	return s.ListModelsWithRequest(ctx, transport.ModelsRequest{CallerFamily: explicitCaller}, hostClientName)
}

func (s *Service) ListModelsWithRequest(ctx context.Context, req transport.ModelsRequest, hostClientName string) (*transport.ModelsResponse, error) {
	hostFamily := config.DetectHostFamily(req.CallerFamily, os.Getenv("CROSSVERIFY_HOST_FAMILY"), hostClientName)

	var health engine.EngineHealth
	var hasMagpie bool
	if eng, err := s.engines.Get("magpie-api"); err == nil {
		health = eng.Health(ctx)
		hasMagpie = true
	} else if eng, err := s.engines.Get("multi-provider"); err == nil {
		health = eng.Health(ctx)
	} else {
		health = engine.EngineHealth{Reachable: false, Error: err.Error()}
	}

	providerStatuses := s.engines.HealthAll(ctx)
	availSet := map[string]bool{}
	for _, id := range health.AvailableModels {
		availSet[strings.ToLower(id)] = true
	}
	providerAvail := map[string]map[string]bool{}
	for _, ps := range providerStatuses {
		pName := strings.ToLower(strings.TrimSpace(ps.Name))
		if pName != "" && providerAvail[pName] == nil {
			providerAvail[pName] = map[string]bool{}
		}
		for _, id := range ps.Models {
			low := strings.ToLower(id)
			availSet[low] = true
			if pName != "" {
				providerAvail[pName][low] = true
			}
		}
		if ps.Name == config.ProviderTypeMagpie && ps.Reachable && !health.Reachable {
			health.Reachable = true
			health.Error = ""
		}
	}

	out := &transport.ModelsResponse{
		HostFamily:      hostFamily,
		DefaultCount:    s.cfg.Defaults.ReviewerCount,
		DefaultReverify: s.cfg.Defaults.ReverifyScope,
		MagpieReachable: health.Reachable,
		MagpieError:     health.Error,
		Models:          make([]transport.ModelStatusInfo, 0, len(s.cfg.Models)),
	}
	if req.IncludeProviders {
		if len(providerStatuses) > 0 {
			out.Providers = providerStatuses
		} else if hasMagpie {
			out.Providers = []types.ProviderStatusInfo{{
				Name:      config.ProviderTypeMagpie,
				Type:      config.ProviderTypeMagpie,
				BaseURL:   s.cfg.Magpie.BaseURL,
				Reachable: health.Reachable,
				Error:     health.Error,
				Models:    slices.Clone(health.AvailableModels),
			}}
		}
	}
	if req.IncludeProfiles && s.profileStore != nil {
		profiles, err := s.profileStore.ListProfiles()
		if err != nil {
			return nil, fmt.Errorf("load reviewer profiles: %w", err)
		}
		out.Profiles = profiles
	}
	for _, m := range s.cfg.Models {
		same := hostFamily != "" && strings.EqualFold(m.Family, hostFamily)
		eligible := s.cfg.Defaults.AllowSameFamily || (hostFamily != "" && !same)
		present := availSet[strings.ToLower(m.Model)]
		if pName := strings.ToLower(strings.TrimSpace(m.Provider)); pName != "" {
			if pSet, ok := providerAvail[pName]; ok && len(pSet) > 0 {
				present = pSet[strings.ToLower(m.Model)]
			}
		}
		out.Models = append(out.Models, transport.ModelStatusInfo{
			Alias:              m.Alias,
			Family:             m.Family,
			Engine:             m.Engine,
			Provider:           m.Provider,
			Model:              m.Model,
			APIFormat:          m.APIFormat,
			Eligible:           eligible,
			ExcludedSameFamily: same,
			PresentInMagpie:    present,
		})
	}
	return out, nil
}

// AutoReviewStore exposes the workspace-external durable automatic local review store.
func (s *Service) AutoReviewStore() *session.AutoReviewStore {
	if s == nil {
		return nil
	}
	return s.autoReviewStore
}

// PublicationStore exposes the workspace-external durable publication validation/history store.
func (s *Service) PublicationStore() *session.PublicationStore {
	if s == nil {
		return nil
	}
	return s.publicationStore
}

// SessionsDir returns the configured CrossVerify sessions directory outside any target workspace.
func (s *Service) SessionsDir() string {
	if s == nil {
		return ""
	}
	return s.sessionsDir
}

// SetCallerSessionID binds a server-observed caller host session identifier to this Service instance
// (e.g. from MCP initialize / host launch environment) for container-bound objective grant checks.
func (s *Service) SetCallerSessionID(id string) {
	if s == nil {
		return
	}
	s.callerSessionMu.Lock()
	s.callerSessionID = strings.TrimSpace(id)
	s.callerSessionMu.Unlock()
	if s.tasks != nil {
		s.tasks.setCallerSessionID(strings.TrimSpace(id))
	}
}

// CallerSessionID returns the server-observed caller host session identifier bound to this Service.
func (s *Service) CallerSessionID() string {
	if s == nil {
		return ""
	}
	s.callerSessionMu.RLock()
	defer s.callerSessionMu.RUnlock()
	return s.callerSessionID
}
