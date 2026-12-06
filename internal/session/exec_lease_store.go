package session

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"crossverify/internal/types"
)

const (
	quarantinedDeadPromotingReason = "owner process died during active promotion"
	// DefaultRecoveryLeaseTTL bounds how long an uncompleted recovery claim remains
	// active when its claiming PID is still alive before another recovery caller may reclaim it.
	DefaultRecoveryLeaseTTL = 10 * time.Minute
)

var (
	// ErrWorkspaceLeaseBusy is returned when another live owner holds an active workspace execution lease.
	ErrWorkspaceLeaseBusy = errors.New("workspace execution lease is busy")
	// ErrWorkspaceLeaseQuarantined is returned when a workspace execution lease is quarantined or actively promoting.
	ErrWorkspaceLeaseQuarantined = errors.New("workspace execution lease is quarantined")
	// ErrWorkspaceLeaseMismatch is returned when an operation's lease status or ownership does not match.
	ErrWorkspaceLeaseMismatch = errors.New("workspace execution lease ownership mismatch")
	// ErrLeaseOwnerMismatch is returned when a caller's owner_token or owner PID does not match the lease owner.
	ErrLeaseOwnerMismatch = fmt.Errorf("%w: owner token mismatch", ErrWorkspaceLeaseMismatch)
	// ErrWorkspaceLeaseNotFound is returned when no execution lease exists for the workspace.
	ErrWorkspaceLeaseNotFound = errors.New("workspace execution lease not found")
	// ErrInvalidApprovalRecord is returned when a TaskApprovalRecord fails validation.
	ErrInvalidApprovalRecord = errors.New("invalid task approval record")
	// ErrInvalidConfirmationRecord is returned when a ConsequentialConfirmationRecord fails validation.
	ErrInvalidConfirmationRecord = errors.New("invalid consequential confirmation record")
)

// ExecutionLeaseStore manages durable workspace-scoped execution leases under
// <sessionsDir>/locks/exec_<wsHash>.json and out-of-band operator approvals and
// patch-bound confirmations under <sessionsDir>/approvals/ (F-011, F-013).
// Directory creation is strictly lazy on write under lock.
type ExecutionLeaseStore struct {
	fileStoreCore
	pidLeaseClock
	approvals fileStoreCore
}

// NewExecutionLeaseStore constructs an ExecutionLeaseStore rooted at sessionsDir
// without creating any directories or files on disk.
func NewExecutionLeaseStore(sessionsDir string) *ExecutionLeaseStore {
	if strings.TrimSpace(sessionsDir) == "" {
		sessionsDir = DefaultSessionsDir()
	}
	return &ExecutionLeaseStore{
		fileStoreCore: newSubdirFileStoreCore(sessionsDir, "locks", "execution lease", "execution lease"),
		pidLeaseClock: newPIDLeaseClock(),
		approvals:     newSubdirFileStoreCore(sessionsDir, "approvals", "approval", "approval"),
	}
}

// SetClock overrides the UTC clock source for deterministic testing.
func (e *ExecutionLeaseStore) SetClock(fn func() time.Time) {
	if e == nil {
		return
	}
	if fn == nil {
		e.storeClock = newStoreClock()
		return
	}
	e.now = fn
}

// SetNowFunc overrides the UTC clock source for deterministic testing.
// Alias for SetClock.
func (e *ExecutionLeaseStore) SetNowFunc(fn func() time.Time) {
	e.SetClock(fn)
}

// SetPIDAlive overrides the PID-liveness predicate for deterministic testing.
func (e *ExecutionLeaseStore) SetPIDAlive(fn func(int) bool) {
	if e == nil {
		return
	}
	if fn == nil {
		e.pidAlive = isProcessAlive
		return
	}
	e.pidAlive = fn
}

// SetCurrentPID overrides the current process PID provider for deterministic testing.
func (e *ExecutionLeaseStore) SetCurrentPID(fn func() int) {
	if e == nil {
		return
	}
	if fn == nil {
		e.currentPID = os.Getpid
		return
	}
	e.currentPID = fn
}

// ActiveLockCount returns the number of currently active in-process lock entries
// across both lease and approval stores.
func (e *ExecutionLeaseStore) ActiveLockCount() int {
	if e == nil {
		return 0
	}
	return e.fileStoreCore.ActiveLockCount() + e.approvals.ActiveLockCount()
}

func (e *ExecutionLeaseStore) requireInit() error {
	if e == nil {
		return errors.New("execution lease store is not initialized")
	}
	if err := e.fileStoreCore.requireInit("execution lease"); err != nil {
		return err
	}
	return e.approvals.requireInit("approval")
}

// LeasePath validates wsHash and returns <sessionsDir>/locks/exec_<wsHash>.json.
func (e *ExecutionLeaseStore) LeasePath(wsHash string) (string, error) {
	if err := e.requireInit(); err != nil {
		return "", err
	}
	if err := validateID(wsHash); err != nil {
		return "", fmt.Errorf("invalid workspace_hash %q: %w", wsHash, err)
	}
	return filepath.Join(e.dir, "exec_"+wsHash+".json"), nil
}

func (e *ExecutionLeaseStore) leaseLockPath(wsHash string) string {
	return filepath.Join(e.dir, "exec_"+wsHash+".lock")
}

func (e *ExecutionLeaseStore) leaseLockKey(wsHash string) string {
	return "exec_" + wsHash
}

func (e *ExecutionLeaseStore) taskApprovalPath(approvalID string) string {
	return filepath.Join(e.approvals.dir, "task_"+approvalID+".json")
}

func (e *ExecutionLeaseStore) taskApprovalLockPath(approvalID string) string {
	return filepath.Join(e.approvals.dir, "task_"+approvalID+".lock")
}

func (e *ExecutionLeaseStore) confirmationPath(confirmationID string) string {
	return filepath.Join(e.approvals.dir, "confirm_"+confirmationID+".json")
}

func (e *ExecutionLeaseStore) confirmationLockPath(confirmationID string) string {
	return filepath.Join(e.approvals.dir, "confirm_"+confirmationID+".lock")
}

func (e *ExecutionLeaseStore) isOwnerAlive(pid int) bool {
	return pid > 0 && e.isAlive(pid)
}

func cloneLeasePtr(lease types.WorkspaceExecutionLease) *types.WorkspaceExecutionLease {
	cp := types.CloneWorkspaceExecutionLease(lease)
	return &cp
}

func readFileArtifactFree(target, label string) ([]byte, error) {
	const maxAttempts = 16
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		raw, err := readFileNoSymlink(target, label)
		if err == nil {
			return raw, nil
		}
		lastErr = err
		if !isWindowsTransientReplaceErr(err) || attempt == maxAttempts-1 {
			break
		}
		delay := time.Duration(attempt+1) * 4 * time.Millisecond
		if delay > 25*time.Millisecond {
			delay = 25 * time.Millisecond
		}
		time.Sleep(delay)
	}
	return nil, lastErr
}

func decodeExecutionLease(raw []byte, wsHash string) (types.WorkspaceExecutionLease, error) {
	var lease types.WorkspaceExecutionLease
	if err := json.Unmarshal(raw, &lease); err != nil {
		return types.WorkspaceExecutionLease{}, fmt.Errorf("parse workspace execution lease %s: %w", wsHash, err)
	}
	if lease.WorkspaceHash != wsHash {
		return types.WorkspaceExecutionLease{}, fmt.Errorf("workspace execution lease workspace_hash mismatch: got %q, want %q",
			lease.WorkspaceHash, wsHash)
	}
	if !lease.Status.IsValid() {
		return types.WorkspaceExecutionLease{}, fmt.Errorf("invalid workspace execution lease status %q for %s", lease.Status, wsHash)
	}
	if lease.PromotionIntent != nil && lease.PromotionIntent.Status != "" && !lease.PromotionIntent.Status.IsValid() {
		return types.WorkspaceExecutionLease{}, fmt.Errorf("invalid promotion intent status %q for %s", lease.PromotionIntent.Status, wsHash)
	}
	return lease, nil
}

func isLeasePromoting(lease *types.WorkspaceExecutionLease) bool {
	return lease != nil && lease.PromotionIntent != nil && lease.PromotionIntent.Status == types.PromotionIntentPromoting
}

func mintLeaseToken(prefix string) (string, error) {
	hexPart, err := cryptoRandHex(16)
	if err != nil {
		return "", fmt.Errorf("generate %s token: %w", strings.TrimSuffix(prefix, "_"), err)
	}
	return prefix + hexPart, nil
}

func clearRecoveryClaimFields(lease *types.WorkspaceExecutionLease) {
	if lease == nil {
		return
	}
	lease.RecoveryToken = ""
	lease.RecoveryPID = 0
	lease.RecoveryAttemptID = ""
	lease.RecoveryAcquiredAt = nil
}

func (e *ExecutionLeaseStore) isRecoveryClaimActive(lease *types.WorkspaceExecutionLease, now time.Time) bool {
	if lease == nil || strings.TrimSpace(lease.RecoveryToken) == "" {
		return false
	}
	if !e.isOwnerAlive(lease.RecoveryPID) {
		return false
	}
	if lease.RecoveryAcquiredAt == nil || lease.RecoveryAcquiredAt.IsZero() {
		return true
	}
	return now.Sub(*lease.RecoveryAcquiredAt) < DefaultRecoveryLeaseTTL
}

func quarantineDeadPromotingLease(lease *types.WorkspaceExecutionLease, now time.Time) {
	lease.Status = types.WorkspaceLeaseQuarantined
	lease.QuarantinedReason = quarantinedDeadPromotingReason
	if lease.PromotionIntent != nil {
		lease.PromotionIntent.Status = types.PromotionIntentInterrupted
		lease.PromotionIntent.UpdatedAt = now
	}
}

func (e *ExecutionLeaseStore) verifyLeaseOwnerLocked(wsHash string, lease *types.WorkspaceExecutionLease, attemptID, ownerToken string) error {
	if lease.Status != types.WorkspaceLeaseActive {
		return fmt.Errorf("%w: workspace %s lease status is %s",
			ErrWorkspaceLeaseMismatch, wsHash, lease.Status)
	}
	if lease.AttemptID != attemptID {
		return fmt.Errorf("%w: workspace %s active attempt is %s, not %s",
			ErrWorkspaceLeaseMismatch, wsHash, lease.AttemptID, attemptID)
	}
	curPID := e.getPID()
	if lease.OwnerPID != curPID {
		return fmt.Errorf("%w: workspace %s owned by attempt %s pid %d (got attempt %s pid %d)",
			ErrLeaseOwnerMismatch, wsHash, lease.AttemptID, lease.OwnerPID, attemptID, curPID)
	}
	if strings.TrimSpace(lease.OwnerToken) == "" || !verifyDigestHex(ownerToken, lease.OwnerToken) {
		return fmt.Errorf("%w: workspace %s attempt %s owner token mismatch",
			ErrLeaseOwnerMismatch, wsHash, attemptID)
	}
	return nil
}

func verifyLeaseTargetBinding(wsHash string, lease *types.WorkspaceExecutionLease, auditID, taskID, attemptID string) error {
	if lease.AuditID != auditID || lease.TaskID != taskID || lease.AttemptID != attemptID {
		return fmt.Errorf("%w: workspace %s lease (%s/%s/%s) does not match (%s/%s/%s)",
			ErrWorkspaceLeaseMismatch, wsHash, lease.AuditID, lease.TaskID, lease.AttemptID, auditID, taskID, attemptID)
	}
	return nil
}

func persistLeaseLocked(target, wsHash string, lease *types.WorkspaceExecutionLease) error {
	return writeAtomicJSON(target, lease, "workspace execution lease "+wsHash)
}

func (e *ExecutionLeaseStore) withExistingLeaseLock(wsHash string, fn func(target string, lease *types.WorkspaceExecutionLease) error) error {
	target, err := e.LeasePath(wsHash)
	if err != nil {
		return err
	}
	err = e.withWriteLock(e.leaseLockKey(wsHash), target, e.leaseLockPath(wsHash), writeLockOpts{
		requireExisting: true,
		fastPathMissing: true,
	}, func() error {
		raw, rerr := readFileNoSymlink(target, "execution lease")
		if rerr != nil {
			return rerr
		}
		lease, derr := decodeExecutionLease(raw, wsHash)
		if derr != nil {
			return derr
		}
		return fn(target, &lease)
	})
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: workspace %s (%w)", ErrWorkspaceLeaseNotFound, wsHash, os.ErrNotExist)
		}
		return err
	}
	return nil
}

// AcquireLease acquires an exclusive per-request execution lease for wsHash under write lock,
// minting a fresh OwnerToken on every acquisition. Any second AcquireLease while a live
// owner process holds an ACTIVE lease (or while an active recovery claim exists) fails closed
// with ErrWorkspaceLeaseBusy — even if OwnerPID and AttemptID match or wall-clock time has
// passed LeaseTTLSeconds. Quarantined leases fail closed with ErrWorkspaceLeaseQuarantined,
// dead-PID PROMOTING leases are quarantined immediately and fail closed with
// ErrWorkspaceLeaseQuarantined, and dead-PID non-promoting leases without an active recovery
// claim are cleanly replaced.
func (e *ExecutionLeaseStore) AcquireLease(wsHash, canonicalWS, auditID, taskID, attemptID string, ttlSeconds int) (*types.WorkspaceExecutionLease, error) {
	target, err := e.LeasePath(wsHash)
	if err != nil {
		return nil, err
	}
	attemptID = strings.TrimSpace(attemptID)
	if attemptID == "" {
		return nil, errors.New("attempt_id is required")
	}
	canonicalWS = strings.TrimSpace(canonicalWS)
	auditID = strings.TrimSpace(auditID)
	taskID = strings.TrimSpace(taskID)

	var acquired *types.WorkspaceExecutionLease
	err = e.withWriteLock(e.leaseLockKey(wsHash), target, e.leaseLockPath(wsHash), writeLockOpts{}, func() error {
		now := e.nowUTC()
		curPID := e.getPID()

		raw, rerr := readFileNoSymlink(target, "execution lease")
		if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return rerr
		}
		if rerr == nil {
			existing, derr := decodeExecutionLease(raw, wsHash)
			if derr != nil {
				return derr
			}
			if existing.Status == types.WorkspaceLeaseQuarantined {
				return fmt.Errorf("%w: workspace %s (%s)", ErrWorkspaceLeaseQuarantined, wsHash, existing.QuarantinedReason)
			}
			if existing.Status == types.WorkspaceLeaseActive {
				if e.isRecoveryClaimActive(&existing, now) {
					return fmt.Errorf("%w: workspace %s recovery claimed by pid %d (attempt %s)",
						ErrWorkspaceLeaseBusy, wsHash, existing.RecoveryPID, existing.RecoveryAttemptID)
				}
				if e.isOwnerAlive(existing.OwnerPID) {
					return fmt.Errorf("%w: workspace %s owned by pid %d (attempt %s)",
						ErrWorkspaceLeaseBusy, wsHash, existing.OwnerPID, existing.AttemptID)
				} else if isLeasePromoting(&existing) {
					quarantineDeadPromotingLease(&existing, now)
					if err := persistLeaseLocked(target, wsHash, &existing); err != nil {
						return err
					}
					return fmt.Errorf("%w: %s", ErrWorkspaceLeaseQuarantined, existing.QuarantinedReason)
				}
			}
		}

		ownerToken, terr := mintLeaseToken("own_")
		if terr != nil {
			return terr
		}
		lease := types.WorkspaceExecutionLease{
			WorkspaceHash:      wsHash,
			CanonicalWorkspace: canonicalWS,
			OwnerPID:           curPID,
			OwnerToken:         ownerToken,
			AuditID:            auditID,
			TaskID:             taskID,
			AttemptID:          attemptID,
			Status:             types.WorkspaceLeaseActive,
			AcquiredAt:         now,
			HeartbeatAt:        now,
			LeaseTTLSeconds:    ttlSeconds,
		}
		if err := persistLeaseLocked(target, wsHash, &lease); err != nil {
			return err
		}
		acquired = cloneLeasePtr(lease)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return acquired, nil
}

// HeartbeatLease refreshes HeartbeatAt only when an ACTIVE lease exists matching attemptID,
// the current owner PID, and ownerToken.
func (e *ExecutionLeaseStore) HeartbeatLease(wsHash, attemptID, ownerToken string) (*types.WorkspaceExecutionLease, error) {
	if err := e.requireInit(); err != nil {
		return nil, err
	}
	attemptID = strings.TrimSpace(attemptID)
	if attemptID == "" {
		return nil, fmt.Errorf("%w: attempt_id is required", ErrWorkspaceLeaseMismatch)
	}
	ownerToken = strings.TrimSpace(ownerToken)
	if ownerToken == "" {
		return nil, fmt.Errorf("%w: owner_token is required", ErrLeaseOwnerMismatch)
	}
	var updated *types.WorkspaceExecutionLease
	err := e.withExistingLeaseLock(wsHash, func(target string, lease *types.WorkspaceExecutionLease) error {
		if lease.Status == types.WorkspaceLeaseQuarantined {
			return fmt.Errorf("%w: workspace %s (%s)", ErrWorkspaceLeaseQuarantined, wsHash, lease.QuarantinedReason)
		}
		if err := e.verifyLeaseOwnerLocked(wsHash, lease, attemptID, ownerToken); err != nil {
			return err
		}
		lease.HeartbeatAt = e.nowUTC()
		if err := persistLeaseLocked(target, wsHash, lease); err != nil {
			return err
		}
		updated = cloneLeasePtr(*lease)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// BeginPromotionIntent atomically records a PROMOTING write-ahead intent inside the
// active lease matching attemptID, current owner PID, and ownerToken before any live
// workspace byte is modified.
func (e *ExecutionLeaseStore) BeginPromotionIntent(wsHash, attemptID, ownerToken string, intent types.PromotionIntent) (*types.WorkspaceExecutionLease, error) {
	if err := e.requireInit(); err != nil {
		return nil, err
	}
	attemptID = strings.TrimSpace(attemptID)
	if attemptID == "" {
		return nil, fmt.Errorf("%w: attempt_id is required", ErrWorkspaceLeaseMismatch)
	}
	ownerToken = strings.TrimSpace(ownerToken)
	if ownerToken == "" {
		return nil, fmt.Errorf("%w: owner_token is required", ErrLeaseOwnerMismatch)
	}
	if intent.AttemptID != "" && intent.AttemptID != attemptID {
		return nil, fmt.Errorf("%w: promotion intent attempt_id %q does not match %q",
			ErrWorkspaceLeaseMismatch, intent.AttemptID, attemptID)
	}
	if intent.WorkspaceHash != "" && intent.WorkspaceHash != wsHash {
		return nil, fmt.Errorf("%w: promotion intent workspace_hash %q does not match %q",
			ErrWorkspaceLeaseMismatch, intent.WorkspaceHash, wsHash)
	}

	var updated *types.WorkspaceExecutionLease
	err := e.withExistingLeaseLock(wsHash, func(target string, lease *types.WorkspaceExecutionLease) error {
		if lease.Status == types.WorkspaceLeaseQuarantined {
			return fmt.Errorf("%w: workspace %s (%s)", ErrWorkspaceLeaseQuarantined, wsHash, lease.QuarantinedReason)
		}
		if err := e.verifyLeaseOwnerLocked(wsHash, lease, attemptID, ownerToken); err != nil {
			return err
		}
		now := e.nowUTC()
		if e.isRecoveryClaimActive(lease, now) {
			return fmt.Errorf("%w: workspace %s recovery claimed by pid %d", ErrWorkspaceLeaseBusy, wsHash, lease.RecoveryPID)
		}
		cp := types.ClonePromotionIntent(&intent)
		cp.AttemptID = attemptID
		cp.WorkspaceHash = wsHash
		if strings.TrimSpace(cp.AuditID) == "" {
			cp.AuditID = lease.AuditID
		}
		if strings.TrimSpace(cp.TaskID) == "" {
			cp.TaskID = lease.TaskID
		}
		cp.OwnerPID = e.getPID()
		cp.Status = types.PromotionIntentPromoting
		if cp.StartedAt.IsZero() {
			cp.StartedAt = now
		}
		cp.UpdatedAt = now

		lease.PromotionIntent = cp
		lease.HeartbeatAt = now
		if err := persistLeaseLocked(target, wsHash, lease); err != nil {
			return err
		}
		updated = cloneLeasePtr(*lease)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// CommitPromotionIntent atomically transitions an active lease's PROMOTING intent to COMMITTED
// after verifying attemptID, current owner PID, and ownerToken.
func (e *ExecutionLeaseStore) CommitPromotionIntent(wsHash, attemptID, ownerToken string) (*types.WorkspaceExecutionLease, error) {
	if err := e.requireInit(); err != nil {
		return nil, err
	}
	attemptID = strings.TrimSpace(attemptID)
	if attemptID == "" {
		return nil, fmt.Errorf("%w: attempt_id is required", ErrWorkspaceLeaseMismatch)
	}
	ownerToken = strings.TrimSpace(ownerToken)
	if ownerToken == "" {
		return nil, fmt.Errorf("%w: owner_token is required", ErrLeaseOwnerMismatch)
	}

	var updated *types.WorkspaceExecutionLease
	err := e.withExistingLeaseLock(wsHash, func(target string, lease *types.WorkspaceExecutionLease) error {
		if lease.Status == types.WorkspaceLeaseQuarantined {
			return fmt.Errorf("%w: workspace %s (%s)", ErrWorkspaceLeaseQuarantined, wsHash, lease.QuarantinedReason)
		}
		if err := e.verifyLeaseOwnerLocked(wsHash, lease, attemptID, ownerToken); err != nil {
			return err
		}
		if !isLeasePromoting(lease) {
			return fmt.Errorf("%w: workspace %s has no PROMOTING intent to commit", ErrWorkspaceLeaseMismatch, wsHash)
		}
		now := e.nowUTC()
		lease.PromotionIntent.Status = types.PromotionIntentCommitted
		lease.PromotionIntent.UpdatedAt = now
		lease.HeartbeatAt = now
		if err := persistLeaseLocked(target, wsHash, lease); err != nil {
			return err
		}
		updated = cloneLeasePtr(*lease)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// QuarantineLease transitions an owner-held workspace lease matching attemptID, current owner PID,
// and ownerToken to QUARANTINED and updates its PromotionIntent.Status atomically.
func (e *ExecutionLeaseStore) QuarantineLease(wsHash, attemptID, ownerToken, reason string, intentStatus types.PromotionIntentStatus) (*types.WorkspaceExecutionLease, error) {
	if err := e.requireInit(); err != nil {
		return nil, err
	}
	attemptID = strings.TrimSpace(attemptID)
	if attemptID == "" {
		return nil, fmt.Errorf("%w: attempt_id is required", ErrWorkspaceLeaseMismatch)
	}
	ownerToken = strings.TrimSpace(ownerToken)
	if ownerToken == "" {
		return nil, fmt.Errorf("%w: owner_token is required", ErrLeaseOwnerMismatch)
	}
	if intentStatus != "" && !intentStatus.IsValid() {
		return nil, fmt.Errorf("invalid promotion intent status %q", intentStatus)
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "promotion quarantined"
	}

	var updated *types.WorkspaceExecutionLease
	err := e.withExistingLeaseLock(wsHash, func(target string, lease *types.WorkspaceExecutionLease) error {
		if lease.AttemptID != attemptID {
			return fmt.Errorf("%w: workspace %s lease attempt is %s, not %s",
				ErrWorkspaceLeaseMismatch, wsHash, lease.AttemptID, attemptID)
		}
		curPID := e.getPID()
		if lease.OwnerPID != curPID {
			return fmt.Errorf("%w: workspace %s owned by pid %d (got pid %d)",
				ErrLeaseOwnerMismatch, wsHash, lease.OwnerPID, curPID)
		}
		if strings.TrimSpace(lease.OwnerToken) == "" || !verifyDigestHex(ownerToken, lease.OwnerToken) {
			return fmt.Errorf("%w: workspace %s attempt %s owner token mismatch",
				ErrLeaseOwnerMismatch, wsHash, attemptID)
		}
		now := e.nowUTC()
		if e.isRecoveryClaimActive(lease, now) {
			return fmt.Errorf("%w: workspace %s recovery claimed by pid %d", ErrWorkspaceLeaseBusy, wsHash, lease.RecoveryPID)
		}
		lease.Status = types.WorkspaceLeaseQuarantined
		lease.QuarantinedReason = reason
		if intentStatus != "" {
			if lease.PromotionIntent == nil {
				lease.PromotionIntent = &types.PromotionIntent{
					AttemptID:     lease.AttemptID,
					WorkspaceHash: wsHash,
					AuditID:       lease.AuditID,
					TaskID:        lease.TaskID,
					OwnerPID:      lease.OwnerPID,
					StartedAt:     now,
				}
			}
			lease.PromotionIntent.Status = intentStatus
			lease.PromotionIntent.UpdatedAt = now
		}
		if err := persistLeaseLocked(target, wsHash, lease); err != nil {
			return err
		}
		updated = cloneLeasePtr(*lease)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// ClaimRecoveryLease atomically acquires an exclusive recovery claim bound to
// (wsHash, auditID, taskID, attemptID) under the lease write lock so rollback/recovery
// cannot race with a live writer, a concurrent recovery caller, or an unrelated attempt's
// quarantine. It durably persists RollbackStarted = true alongside the recovery claim before
// returning. When no lease exists on disk, it creates a recovery-claimed quarantined lease
// record and returns (recoveryToken, nil, nil). When an eligible lease exists on disk, it
// stamps RollbackStarted = true, RecoveryToken, RecoveryPID, RecoveryAttemptID, and
// RecoveryAcquiredAt and returns (recoveryToken, snapshot, nil).
func (e *ExecutionLeaseStore) ClaimRecoveryLease(wsHash, auditID, taskID, attemptID string, pid int) (string, *types.WorkspaceExecutionLease, error) {
	target, err := e.LeasePath(wsHash)
	if err != nil {
		return "", nil, err
	}
	auditID = strings.TrimSpace(auditID)
	taskID = strings.TrimSpace(taskID)
	attemptID = strings.TrimSpace(attemptID)
	if auditID == "" {
		return "", nil, fmt.Errorf("%w: audit_id is required", ErrWorkspaceLeaseMismatch)
	}
	if taskID == "" {
		return "", nil, fmt.Errorf("%w: task_id is required", ErrWorkspaceLeaseMismatch)
	}
	if attemptID == "" {
		return "", nil, fmt.Errorf("%w: attempt_id is required", ErrWorkspaceLeaseMismatch)
	}
	if pid == 0 {
		pid = e.getPID()
	}
	if pid <= 0 {
		return "", nil, errors.New("recovery pid must be positive")
	}

	var (
		recoveryToken string
		existingOut   *types.WorkspaceExecutionLease
	)
	err = e.withWriteLock(e.leaseLockKey(wsHash), target, e.leaseLockPath(wsHash), writeLockOpts{}, func() error {
		now := e.nowUTC()
		recToken, terr := mintLeaseToken("rec_")
		if terr != nil {
			return terr
		}
		recAt := now

		raw, rerr := readFileNoSymlink(target, "execution lease")
		if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return rerr
		}
		if errors.Is(rerr, os.ErrNotExist) {
			lease := types.WorkspaceExecutionLease{
				WorkspaceHash:      wsHash,
				AuditID:            auditID,
				TaskID:             taskID,
				AttemptID:          attemptID,
				Status:             types.WorkspaceLeaseQuarantined,
				QuarantinedReason:  "workspace recovery in progress",
				RecoveryToken:      recToken,
				RecoveryPID:        pid,
				RecoveryAttemptID:  attemptID,
				RecoveryAcquiredAt: &recAt,
				RollbackStarted:    true,
				AcquiredAt:         now,
				HeartbeatAt:        now,
			}
			if err := persistLeaseLocked(target, wsHash, &lease); err != nil {
				return err
			}
			recoveryToken = recToken
			existingOut = nil
			return nil
		}

		existing, derr := decodeExecutionLease(raw, wsHash)
		if derr != nil {
			return derr
		}

		switch existing.Status {
		case types.WorkspaceLeaseActive:
			if e.isOwnerAlive(existing.OwnerPID) {
				return fmt.Errorf("%w: workspace %s lease is ACTIVE with live pid %d (attempt %s)",
					ErrWorkspaceLeaseBusy, wsHash, existing.OwnerPID, existing.AttemptID)
			}
			if e.isRecoveryClaimActive(&existing, now) {
				return fmt.Errorf("%w: workspace %s recovery already claimed by pid %d (attempt %s)",
					ErrWorkspaceLeaseBusy, wsHash, existing.RecoveryPID, existing.RecoveryAttemptID)
			}
			if isLeasePromoting(&existing) {
				quarantineDeadPromotingLease(&existing, now)
				if err := verifyLeaseTargetBinding(wsHash, &existing, auditID, taskID, attemptID); err != nil {
					_ = persistLeaseLocked(target, wsHash, &existing)
					return err
				}
			} else if existing.AuditID == auditID && existing.TaskID == taskID && existing.AttemptID == attemptID {
				existing.Status = types.WorkspaceLeaseQuarantined
				if strings.TrimSpace(existing.QuarantinedReason) == "" {
					existing.QuarantinedReason = "workspace recovery in progress"
				}
			} else if existing.PromotionIntent != nil {
				return verifyLeaseTargetBinding(wsHash, &existing, auditID, taskID, attemptID)
			} else {
				// Dead non-promoting lease with no promotion intent for another attempt:
				// replace cleanly with a fresh recovery-claimed lease record.
				lease := types.WorkspaceExecutionLease{
					WorkspaceHash:      wsHash,
					AuditID:            auditID,
					TaskID:             taskID,
					AttemptID:          attemptID,
					Status:             types.WorkspaceLeaseQuarantined,
					QuarantinedReason:  "workspace recovery in progress",
					RecoveryToken:      recToken,
					RecoveryPID:        pid,
					RecoveryAttemptID:  attemptID,
					RecoveryAcquiredAt: &recAt,
					RollbackStarted:    true,
					AcquiredAt:         now,
					HeartbeatAt:        now,
				}
				if err := persistLeaseLocked(target, wsHash, &lease); err != nil {
					return err
				}
				recoveryToken = recToken
				existingOut = nil
				return nil
			}

		case types.WorkspaceLeaseQuarantined:
			if err := verifyLeaseTargetBinding(wsHash, &existing, auditID, taskID, attemptID); err != nil {
				return err
			}
			if e.isRecoveryClaimActive(&existing, now) {
				return fmt.Errorf("%w: workspace %s recovery already claimed by pid %d (attempt %s)",
					ErrWorkspaceLeaseBusy, wsHash, existing.RecoveryPID, existing.RecoveryAttemptID)
			}

		default:
			return fmt.Errorf("invalid workspace execution lease status %q for %s", existing.Status, wsHash)
		}

		existing.RecoveryToken = recToken
		existing.RecoveryPID = pid
		existing.RecoveryAttemptID = attemptID
		existing.RecoveryAcquiredAt = &recAt
		existing.RollbackStarted = true
		if err := persistLeaseLocked(target, wsHash, &existing); err != nil {
			return err
		}
		recoveryToken = recToken
		existingOut = cloneLeasePtr(existing)
		return nil
	})
	if err != nil {
		return "", nil, err
	}
	return recoveryToken, existingOut, nil
}

// CompleteRecoveryLease finalizes a recovery claim held by recoveryToken for
// (wsHash, auditID, taskID, attemptID) under the lease write lock.
// If clearQuarantine is true, the lease file is removed cleanly; if false, only the live
// recovery claim fields are cleared while preserving WorkspaceLeaseQuarantined and
// RollbackStarted (and updating QuarantinedReason when updatedReason is non-empty).
func (e *ExecutionLeaseStore) CompleteRecoveryLease(
	wsHash, auditID, taskID, attemptID, recoveryToken string,
	clearQuarantine bool,
	updatedReason string,
) error {
	if err := e.requireInit(); err != nil {
		return err
	}
	auditID = strings.TrimSpace(auditID)
	taskID = strings.TrimSpace(taskID)
	attemptID = strings.TrimSpace(attemptID)
	recoveryToken = strings.TrimSpace(recoveryToken)
	if auditID == "" || taskID == "" || attemptID == "" {
		return fmt.Errorf("%w: audit_id, task_id, and attempt_id are required", ErrWorkspaceLeaseMismatch)
	}
	if recoveryToken == "" {
		return fmt.Errorf("%w: recovery_token is required", ErrLeaseOwnerMismatch)
	}

	return e.withExistingLeaseLock(wsHash, func(target string, lease *types.WorkspaceExecutionLease) error {
		if err := verifyLeaseTargetBinding(wsHash, lease, auditID, taskID, attemptID); err != nil {
			return err
		}
		if lease.RecoveryAttemptID != "" && lease.RecoveryAttemptID != attemptID {
			return fmt.Errorf("%w: workspace %s recovery attempt is %s, not %s",
				ErrWorkspaceLeaseMismatch, wsHash, lease.RecoveryAttemptID, attemptID)
		}
		if strings.TrimSpace(lease.RecoveryToken) == "" || !verifyDigestHex(recoveryToken, lease.RecoveryToken) {
			return fmt.Errorf("%w: workspace %s recovery token mismatch", ErrLeaseOwnerMismatch, wsHash)
		}
		if clearQuarantine {
			if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			return nil
		}
		clearRecoveryClaimFields(lease)
		lease.Status = types.WorkspaceLeaseQuarantined
		if trimmed := strings.TrimSpace(updatedReason); trimmed != "" {
			lease.QuarantinedReason = trimmed
		} else if strings.TrimSpace(lease.QuarantinedReason) == "" {
			lease.QuarantinedReason = "promotion quarantined"
		}
		return persistLeaseLocked(target, wsHash, lease)
	})
}

// ReconcileQuarantineForAttempt removes a QUARANTINED lease file under write lock after
// operator reconciliation only when (auditID, taskID, attemptID) and recoveryToken match
// the lease's quarantined attempt and active recovery claim.
func (e *ExecutionLeaseStore) ReconcileQuarantineForAttempt(wsHash, auditID, taskID, attemptID, recoveryToken string) error {
	if err := e.requireInit(); err != nil {
		return err
	}
	auditID = strings.TrimSpace(auditID)
	taskID = strings.TrimSpace(taskID)
	attemptID = strings.TrimSpace(attemptID)
	recoveryToken = strings.TrimSpace(recoveryToken)
	if auditID == "" || taskID == "" || attemptID == "" {
		return fmt.Errorf("%w: audit_id, task_id, and attempt_id are required", ErrWorkspaceLeaseMismatch)
	}
	if recoveryToken == "" {
		return fmt.Errorf("%w: recovery_token is required", ErrLeaseOwnerMismatch)
	}
	return e.withExistingLeaseLock(wsHash, func(target string, lease *types.WorkspaceExecutionLease) error {
		if lease.Status != types.WorkspaceLeaseQuarantined {
			if lease.Status == types.WorkspaceLeaseActive && e.isOwnerAlive(lease.OwnerPID) {
				return fmt.Errorf("%w: workspace %s lease is ACTIVE with live pid %d",
					ErrWorkspaceLeaseBusy, wsHash, lease.OwnerPID)
			}
			return fmt.Errorf("%w: workspace %s lease status is %s, expected QUARANTINED",
				ErrWorkspaceLeaseMismatch, wsHash, lease.Status)
		}
		if err := verifyLeaseTargetBinding(wsHash, lease, auditID, taskID, attemptID); err != nil {
			return err
		}
		if lease.RecoveryAttemptID != "" && lease.RecoveryAttemptID != attemptID {
			return fmt.Errorf("%w: workspace %s recovery attempt is %s, not %s",
				ErrWorkspaceLeaseMismatch, wsHash, lease.RecoveryAttemptID, attemptID)
		}
		if strings.TrimSpace(lease.RecoveryToken) == "" || !verifyDigestHex(recoveryToken, lease.RecoveryToken) {
			return fmt.Errorf("%w: workspace %s recovery token mismatch", ErrLeaseOwnerMismatch, wsHash)
		}
		if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	})
}

// FinalizePromotedLeaseIfUnchanged atomically removes a QUARANTINED lease file during
// startup finalization only if it still matches the exact scanned quarantine state on disk
// and no rollback or live recovery claim has started. Unlike ClaimRecoveryLease, it never
// sets RollbackStarted and returns (false, nil) untouched if the lease is missing or changed.
func (e *ExecutionLeaseStore) FinalizePromotedLeaseIfUnchanged(
	wsHash, auditID, taskID, attemptID string,
	expectedIntentUpdatedAt time.Time,
	expectedQuarantinedReason string,
) (cleared bool, err error) {
	if err := e.requireInit(); err != nil {
		return false, err
	}
	auditID = strings.TrimSpace(auditID)
	taskID = strings.TrimSpace(taskID)
	attemptID = strings.TrimSpace(attemptID)
	if auditID == "" || taskID == "" || attemptID == "" {
		return false, fmt.Errorf("%w: audit_id, task_id, and attempt_id are required", ErrWorkspaceLeaseMismatch)
	}

	err = e.withExistingLeaseLock(wsHash, func(target string, lease *types.WorkspaceExecutionLease) error {
		now := e.nowUTC()
		if lease.Status != types.WorkspaceLeaseQuarantined ||
			lease.RollbackStarted ||
			e.isRecoveryClaimActive(lease, now) ||
			lease.AuditID != auditID ||
			lease.TaskID != taskID ||
			lease.AttemptID != attemptID ||
			lease.PromotionIntent == nil ||
			!lease.PromotionIntent.UpdatedAt.Equal(expectedIntentUpdatedAt) ||
			lease.QuarantinedReason != expectedQuarantinedReason {
			return nil
		}
		if rerr := os.Remove(target); rerr != nil {
			if errors.Is(rerr, os.ErrNotExist) {
				return nil
			}
			return rerr
		}
		cleared = true
		return nil
	})
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return cleared, nil
}

// ReleaseLease removes an ACTIVE lease matching attemptID, current owner PID, and ownerToken
// under write lock. It refuses with ErrWorkspaceLeaseQuarantined if the lease is QUARANTINED
// or has PromotionIntent.Status == PROMOTING.
func (e *ExecutionLeaseStore) ReleaseLease(wsHash, attemptID, ownerToken string) error {
	if err := e.requireInit(); err != nil {
		return err
	}
	attemptID = strings.TrimSpace(attemptID)
	if attemptID == "" {
		return fmt.Errorf("%w: attempt_id is required", ErrWorkspaceLeaseMismatch)
	}
	ownerToken = strings.TrimSpace(ownerToken)
	if ownerToken == "" {
		return fmt.Errorf("%w: owner_token is required", ErrLeaseOwnerMismatch)
	}
	return e.withExistingLeaseLock(wsHash, func(target string, lease *types.WorkspaceExecutionLease) error {
		if lease.Status == types.WorkspaceLeaseQuarantined {
			return fmt.Errorf("%w: workspace %s (%s)", ErrWorkspaceLeaseQuarantined, wsHash, lease.QuarantinedReason)
		}
		if err := e.verifyLeaseOwnerLocked(wsHash, lease, attemptID, ownerToken); err != nil {
			return err
		}
		if isLeasePromoting(lease) {
			return fmt.Errorf("%w: workspace %s cannot release lease while promotion intent is PROMOTING",
				ErrWorkspaceLeaseQuarantined, wsHash)
		}
		if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	})
}

// LoadLeaseArtifactFree reads and validates <sessionsDir>/locks/exec_<wsHash>.json
// without creating any directories or .lock files on disk.
func (e *ExecutionLeaseStore) LoadLeaseArtifactFree(wsHash string) (*types.WorkspaceExecutionLease, error) {
	target, err := e.LeasePath(wsHash)
	if err != nil {
		return nil, err
	}
	if err := checkExistingNoSymlinkDir(e.dir, "locks"); err != nil {
		return nil, err
	}
	raw, err := readFileArtifactFree(target, "execution lease")
	if err != nil {
		return nil, err
	}
	lease, err := decodeExecutionLease(raw, wsHash)
	if err != nil {
		return nil, err
	}
	return cloneLeasePtr(lease), nil
}

// RecoverAllLeases scans <sessionsDir>/locks/exec_*.json without creating any missing
// directories. Under each lease's write lock:
//   - Existing QUARANTINED leases are returned in quarantined (clearing any dead-PID recovery claims
//     while preserving RollbackStarted).
//   - Dead-PID PROMOTING leases are transitioned atomically to QUARANTINED + PROMOTION_INTERRUPTED
//     (preserving PromotionIntent) and returned in quarantined.
//   - Dead-PID non-promoting leases are removed and their prior snapshots returned in releasedDead.
//   - Live-PID ACTIVE leases are left untouched.
func (e *ExecutionLeaseStore) RecoverAllLeases() (quarantined []types.WorkspaceExecutionLease, releasedDead []types.WorkspaceExecutionLease, err error) {
	if err := e.requireInit(); err != nil {
		return nil, nil, err
	}
	if err := checkExistingNoSymlinkDir(e.dir, "locks"); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	entries, err := os.ReadDir(e.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("read locks dir %s: %w", e.dir, err)
	}

	var wsHashes []string
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if !strings.HasPrefix(name, "exec_") || !strings.HasSuffix(name, ".json") {
			continue
		}
		wsHash := strings.TrimSuffix(strings.TrimPrefix(name, "exec_"), ".json")
		if validateID(wsHash) != nil {
			continue
		}
		wsHashes = append(wsHashes, wsHash)
	}
	sort.Strings(wsHashes)

	for _, wsHash := range wsHashes {
		target, perr := e.LeasePath(wsHash)
		if perr != nil {
			return nil, nil, perr
		}
		lerr := e.withWriteLock(e.leaseLockKey(wsHash), target, e.leaseLockPath(wsHash), writeLockOpts{
			requireExisting: true,
			ignoreMissing:   true,
			fastPathMissing: true,
		}, func() error {
			raw, rerr := readFileNoSymlink(target, "execution lease")
			if rerr != nil {
				if errors.Is(rerr, os.ErrNotExist) {
					return nil
				}
				return rerr
			}
			lease, derr := decodeExecutionLease(raw, wsHash)
			if derr != nil {
				return derr
			}

			switch lease.Status {
			case types.WorkspaceLeaseQuarantined:
				now := e.nowUTC()
				dirty := false
				if isLeasePromoting(&lease) && !e.isOwnerAlive(lease.OwnerPID) {
					quarantineDeadPromotingLease(&lease, now)
					dirty = true
				}
				if lease.RecoveryToken != "" && !e.isOwnerAlive(lease.RecoveryPID) {
					clearRecoveryClaimFields(&lease)
					dirty = true
				}
				if dirty {
					if err := persistLeaseLocked(target, wsHash, &lease); err != nil {
						return err
					}
				}
				quarantined = append(quarantined, types.CloneWorkspaceExecutionLease(lease))
				return nil

			case types.WorkspaceLeaseActive:
				if e.isOwnerAlive(lease.OwnerPID) {
					return nil
				}
				if isLeasePromoting(&lease) {
					quarantineDeadPromotingLease(&lease, e.nowUTC())
					clearRecoveryClaimFields(&lease)
					if err := persistLeaseLocked(target, wsHash, &lease); err != nil {
						return err
					}
					quarantined = append(quarantined, types.CloneWorkspaceExecutionLease(lease))
					return nil
				}
				prior := types.CloneWorkspaceExecutionLease(lease)
				if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
				releasedDead = append(releasedDead, prior)
				return nil

			default:
				return fmt.Errorf("invalid workspace execution lease status %q for %s", lease.Status, wsHash)
			}
		})
		if lerr != nil {
			return nil, nil, lerr
		}
	}

	return quarantined, releasedDead, nil
}

// ComputeAffectedFilesDigest computes a deterministic SHA-256 hex digest over sorted,
// trimmed, deduplicated slash-normalized workspace-relative paths without mutating paths.
func ComputeAffectedFilesDigest(paths []string) string {
	seen := make(map[string]struct{}, len(paths))
	normalized := make([]string, 0, len(paths))
	for _, raw := range paths {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		slash := strings.ReplaceAll(trimmed, "\\", "/")
		cleaned := path.Clean(slash)
		if cleaned == "" || cleaned == "." {
			continue
		}
		if _, dup := seen[cleaned]; dup {
			continue
		}
		seen[cleaned] = struct{}{}
		normalized = append(normalized, cleaned)
	}
	sort.Strings(normalized)
	raw, _ := json.Marshal(normalized)
	return types.SHA256Hex(raw)
}

func normalizeUTCTime(t time.Time) time.Time {
	if t.IsZero() {
		return t
	}
	return t.UTC().Round(0)
}

func hashCanonicalJSON(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return types.SHA256Hex(raw)
}

func normalizeApprovalWindow(issuedAt, expiresAt, now time.Time, sentinel error, issuedLabel string) (time.Time, time.Time, error) {
	if issuedAt.IsZero() {
		issuedAt = now
	} else {
		issuedAt = normalizeUTCTime(issuedAt)
	}
	expiresAt = normalizeUTCTime(expiresAt)
	if !expiresAt.After(issuedAt) {
		return time.Time{}, time.Time{}, fmt.Errorf("%w: expires_at must be after %s", sentinel, issuedLabel)
	}
	return issuedAt, expiresAt, nil
}

// ComputeTaskApprovalDigest returns the canonical SHA-256 hex digest over all immutable
// fields of rec with RecordDigest zeroed and timestamps normalized to UTC.
func ComputeTaskApprovalDigest(rec types.TaskApprovalRecord) string {
	cp := rec
	cp.RecordDigest = ""
	cp.ApprovedAt = normalizeUTCTime(cp.ApprovedAt)
	cp.ExpiresAt = normalizeUTCTime(cp.ExpiresAt)
	return hashCanonicalJSON(cp)
}

func verifyDigestHex(got, want string) bool {
	if strings.TrimSpace(got) == "" || want == "" || len(got) != len(want) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// VerifyTaskApprovalDigest reports whether rec.RecordDigest matches the canonical digest of rec.
func VerifyTaskApprovalDigest(rec types.TaskApprovalRecord) bool {
	return verifyDigestHex(rec.RecordDigest, ComputeTaskApprovalDigest(rec))
}

// ComputeConsequentialConfirmationDigest returns the canonical SHA-256 hex digest over all
// immutable fields of rec with RecordDigest zeroed and timestamps normalized to UTC.
func ComputeConsequentialConfirmationDigest(rec types.ConsequentialConfirmationRecord) string {
	cp := rec
	cp.RecordDigest = ""
	cp.ConfirmedAt = normalizeUTCTime(cp.ConfirmedAt)
	cp.ExpiresAt = normalizeUTCTime(cp.ExpiresAt)
	return hashCanonicalJSON(cp)
}

// VerifyConsequentialConfirmationDigest reports whether rec.RecordDigest matches the canonical digest of rec.
func VerifyConsequentialConfirmationDigest(rec types.ConsequentialConfirmationRecord) bool {
	return verifyDigestHex(rec.RecordDigest, ComputeConsequentialConfirmationDigest(rec))
}

func mintScopedRecordID(prefix string) (string, error) {
	hexPart, err := cryptoRandHex(6)
	if err != nil {
		return "", fmt.Errorf("generate %s id: %w", strings.TrimSuffix(prefix, "_"), err)
	}
	return prefix + hexPart, nil
}

func (e *ExecutionLeaseStore) scanApprovalRecords(prefix, label string, handle func(expectedID string, raw []byte)) error {
	if err := checkExistingNoSymlinkDir(e.approvals.dir, "approvals"); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	entries, err := os.ReadDir(e.approvals.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read approvals dir %s: %w", e.approvals.dir, err)
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".json") {
			continue
		}
		expectedID := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".json")
		if validateID(expectedID) != nil {
			continue
		}
		raw, rerr := readFileArtifactFree(filepath.Join(e.approvals.dir, name), label)
		if rerr != nil {
			if errors.Is(rerr, os.ErrNotExist) {
				continue
			}
			return rerr
		}
		handle(expectedID, raw)
	}
	return nil
}

// SaveTaskApproval validates rec, mints ApprovalID ("tapr_<12hex>") when empty, computes
// RecordDigest, and writes <sessionsDir>/approvals/task_<ApprovalID>.json atomically under lock.
func (e *ExecutionLeaseStore) SaveTaskApproval(rec types.TaskApprovalRecord) (types.TaskApprovalRecord, error) {
	if err := e.requireInit(); err != nil {
		return types.TaskApprovalRecord{}, err
	}
	cp := rec
	cp.ApprovalID = strings.TrimSpace(cp.ApprovalID)
	cp.WorkspaceHash = strings.TrimSpace(cp.WorkspaceHash)
	cp.CanonicalWorkspace = strings.TrimSpace(cp.CanonicalWorkspace)
	cp.AuditID = strings.TrimSpace(cp.AuditID)
	cp.TaskID = strings.TrimSpace(cp.TaskID)
	cp.AffectedFilesDigest = strings.TrimSpace(cp.AffectedFilesDigest)
	cp.ApprovedBy = strings.TrimSpace(cp.ApprovedBy)
	cp.Reason = strings.TrimSpace(cp.Reason)

	switch {
	case cp.WorkspaceHash == "":
		return types.TaskApprovalRecord{}, fmt.Errorf("%w: workspace_hash is required", ErrInvalidApprovalRecord)
	case validateID(cp.WorkspaceHash) != nil:
		return types.TaskApprovalRecord{}, fmt.Errorf("%w: invalid workspace_hash %q", ErrInvalidApprovalRecord, cp.WorkspaceHash)
	case cp.CanonicalWorkspace == "":
		return types.TaskApprovalRecord{}, fmt.Errorf("%w: canonical_workspace is required", ErrInvalidApprovalRecord)
	case cp.AuditID == "":
		return types.TaskApprovalRecord{}, fmt.Errorf("%w: audit_id is required", ErrInvalidApprovalRecord)
	case cp.TaskID == "":
		return types.TaskApprovalRecord{}, fmt.Errorf("%w: task_id is required", ErrInvalidApprovalRecord)
	case cp.TaskRevision <= 0:
		return types.TaskApprovalRecord{}, fmt.Errorf("%w: task_revision must be > 0", ErrInvalidApprovalRecord)
	case cp.ApprovedBy == "":
		return types.TaskApprovalRecord{}, fmt.Errorf("%w: approved_by is required", ErrInvalidApprovalRecord)
	case cp.Reason == "":
		return types.TaskApprovalRecord{}, fmt.Errorf("%w: reason is required", ErrInvalidApprovalRecord)
	}

	var werr error
	cp.ApprovedAt, cp.ExpiresAt, werr = normalizeApprovalWindow(cp.ApprovedAt, cp.ExpiresAt, e.nowUTC(), ErrInvalidApprovalRecord, "approved_at")
	if werr != nil {
		return types.TaskApprovalRecord{}, werr
	}

	if cp.ApprovalID == "" {
		id, err := mintScopedRecordID("tapr_")
		if err != nil {
			return types.TaskApprovalRecord{}, err
		}
		cp.ApprovalID = id
	} else if err := validateID(cp.ApprovalID); err != nil {
		return types.TaskApprovalRecord{}, fmt.Errorf("%w: invalid approval_id %q", ErrInvalidApprovalRecord, cp.ApprovalID)
	}

	cp.RecordDigest = ComputeTaskApprovalDigest(cp)
	target := e.taskApprovalPath(cp.ApprovalID)
	if err := e.approvals.withWriteLock("task_"+cp.ApprovalID, target, e.taskApprovalLockPath(cp.ApprovalID), writeLockOpts{}, func() error {
		return writeAtomicJSON(target, &cp, "task approval "+cp.ApprovalID)
	}); err != nil {
		return types.TaskApprovalRecord{}, err
	}
	return cp, nil
}

// FindValidTaskApproval scans <sessionsDir>/approvals/task_*.json without creating any
// directories or .lock files, returning the newest valid unexpired TaskApprovalRecord
// matching (wsHash, auditID, taskID, taskRev, affectedFilesDigest), or (nil, nil) if none.
func (e *ExecutionLeaseStore) FindValidTaskApproval(wsHash, auditID, taskID string, taskRev int, affectedFilesDigest string, now time.Time) (*types.TaskApprovalRecord, error) {
	if err := e.requireInit(); err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = e.nowUTC()
	} else {
		now = now.UTC()
	}

	var best *types.TaskApprovalRecord
	err := e.scanApprovalRecords("task_", "task approval", func(expectedID string, raw []byte) {
		var rec types.TaskApprovalRecord
		if uerr := json.Unmarshal(raw, &rec); uerr != nil {
			return
		}
		if rec.ApprovalID != expectedID || !VerifyTaskApprovalDigest(rec) {
			return
		}
		if !rec.ExpiresAt.After(rec.ApprovedAt) || now.After(rec.ExpiresAt) {
			return
		}
		if rec.WorkspaceHash != wsHash ||
			rec.AuditID != auditID ||
			rec.TaskID != taskID ||
			rec.TaskRevision != taskRev ||
			rec.AffectedFilesDigest != affectedFilesDigest {
			return
		}
		if best == nil ||
			rec.ApprovedAt.After(best.ApprovedAt) ||
			(rec.ApprovedAt.Equal(best.ApprovedAt) && rec.ApprovalID > best.ApprovalID) {
			cp := rec
			best = &cp
		}
	})
	if err != nil {
		return nil, err
	}
	return best, nil
}

// SaveConsequentialConfirmation validates rec, mints ConfirmationID ("tcnf_<12hex>") when empty,
// computes RecordDigest, and writes <sessionsDir>/approvals/confirm_<ConfirmationID>.json atomically under lock.
func (e *ExecutionLeaseStore) SaveConsequentialConfirmation(rec types.ConsequentialConfirmationRecord) (types.ConsequentialConfirmationRecord, error) {
	if err := e.requireInit(); err != nil {
		return types.ConsequentialConfirmationRecord{}, err
	}
	cp := rec
	cp.ConfirmationID = strings.TrimSpace(cp.ConfirmationID)
	cp.WorkspaceHash = strings.TrimSpace(cp.WorkspaceHash)
	cp.CanonicalWorkspace = strings.TrimSpace(cp.CanonicalWorkspace)
	cp.AuditID = strings.TrimSpace(cp.AuditID)
	cp.TaskID = strings.TrimSpace(cp.TaskID)
	cp.ExecutionAttemptID = strings.TrimSpace(cp.ExecutionAttemptID)
	cp.PreWriteBaseManifestSHA256 = strings.TrimSpace(cp.PreWriteBaseManifestSHA256)
	cp.ImmutableStagedPatchSHA256 = strings.TrimSpace(cp.ImmutableStagedPatchSHA256)
	cp.OperationKind = strings.TrimSpace(cp.OperationKind)
	cp.TargetPathsDigest = strings.TrimSpace(cp.TargetPathsDigest)
	cp.ApprovedBy = strings.TrimSpace(cp.ApprovedBy)
	cp.Reason = strings.TrimSpace(cp.Reason)

	switch {
	case cp.WorkspaceHash == "":
		return types.ConsequentialConfirmationRecord{}, fmt.Errorf("%w: workspace_hash is required", ErrInvalidConfirmationRecord)
	case validateID(cp.WorkspaceHash) != nil:
		return types.ConsequentialConfirmationRecord{}, fmt.Errorf("%w: invalid workspace_hash %q", ErrInvalidConfirmationRecord, cp.WorkspaceHash)
	case cp.CanonicalWorkspace == "":
		return types.ConsequentialConfirmationRecord{}, fmt.Errorf("%w: canonical_workspace is required", ErrInvalidConfirmationRecord)
	case cp.AuditID == "":
		return types.ConsequentialConfirmationRecord{}, fmt.Errorf("%w: audit_id is required", ErrInvalidConfirmationRecord)
	case cp.TaskID == "":
		return types.ConsequentialConfirmationRecord{}, fmt.Errorf("%w: task_id is required", ErrInvalidConfirmationRecord)
	case cp.TaskRevision <= 0:
		return types.ConsequentialConfirmationRecord{}, fmt.Errorf("%w: task_revision must be > 0", ErrInvalidConfirmationRecord)
	case cp.ExecutionAttemptID == "":
		return types.ConsequentialConfirmationRecord{}, fmt.Errorf("%w: execution_attempt_id is required", ErrInvalidConfirmationRecord)
	case cp.PreWriteBaseManifestSHA256 == "":
		return types.ConsequentialConfirmationRecord{}, fmt.Errorf("%w: pre_write_base_manifest_sha256 is required", ErrInvalidConfirmationRecord)
	case cp.ImmutableStagedPatchSHA256 == "":
		return types.ConsequentialConfirmationRecord{}, fmt.Errorf("%w: immutable_staged_patch_sha256 is required", ErrInvalidConfirmationRecord)
	case cp.OperationKind == "":
		return types.ConsequentialConfirmationRecord{}, fmt.Errorf("%w: operation_kind is required", ErrInvalidConfirmationRecord)
	case cp.TargetPathsDigest == "":
		return types.ConsequentialConfirmationRecord{}, fmt.Errorf("%w: target_paths_digest is required", ErrInvalidConfirmationRecord)
	case cp.ApprovedBy == "":
		return types.ConsequentialConfirmationRecord{}, fmt.Errorf("%w: approved_by is required", ErrInvalidConfirmationRecord)
	case cp.Reason == "":
		return types.ConsequentialConfirmationRecord{}, fmt.Errorf("%w: reason is required", ErrInvalidConfirmationRecord)
	}

	var werr error
	cp.ConfirmedAt, cp.ExpiresAt, werr = normalizeApprovalWindow(cp.ConfirmedAt, cp.ExpiresAt, e.nowUTC(), ErrInvalidConfirmationRecord, "confirmed_at")
	if werr != nil {
		return types.ConsequentialConfirmationRecord{}, werr
	}

	if cp.ConfirmationID == "" {
		id, err := mintScopedRecordID("tcnf_")
		if err != nil {
			return types.ConsequentialConfirmationRecord{}, err
		}
		cp.ConfirmationID = id
	} else if err := validateID(cp.ConfirmationID); err != nil {
		return types.ConsequentialConfirmationRecord{}, fmt.Errorf("%w: invalid confirmation_id %q", ErrInvalidConfirmationRecord, cp.ConfirmationID)
	}

	cp.RecordDigest = ComputeConsequentialConfirmationDigest(cp)
	target := e.confirmationPath(cp.ConfirmationID)
	if err := e.approvals.withWriteLock("confirm_"+cp.ConfirmationID, target, e.confirmationLockPath(cp.ConfirmationID), writeLockOpts{}, func() error {
		return writeAtomicJSON(target, &cp, "consequential confirmation "+cp.ConfirmationID)
	}); err != nil {
		return types.ConsequentialConfirmationRecord{}, err
	}
	return cp, nil
}

// FindValidConsequentialConfirmation scans <sessionsDir>/approvals/confirm_*.json without
// creating any directories or .lock files, returning the newest valid unexpired record
// matching ALL exact patch/manifest/attempt binding fields, or (nil, nil) if none.
func (e *ExecutionLeaseStore) FindValidConsequentialConfirmation(
	wsHash, auditID, taskID string,
	taskRev int,
	attemptID, baseManifestSHA, stagedPatchSHA, targetPathsDigest string,
	now time.Time,
) (*types.ConsequentialConfirmationRecord, error) {
	if err := e.requireInit(); err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = e.nowUTC()
	} else {
		now = now.UTC()
	}

	var best *types.ConsequentialConfirmationRecord
	err := e.scanApprovalRecords("confirm_", "consequential confirmation", func(expectedID string, raw []byte) {
		var rec types.ConsequentialConfirmationRecord
		if uerr := json.Unmarshal(raw, &rec); uerr != nil {
			return
		}
		if rec.ConfirmationID != expectedID || !VerifyConsequentialConfirmationDigest(rec) {
			return
		}
		if !rec.ExpiresAt.After(rec.ConfirmedAt) || now.After(rec.ExpiresAt) {
			return
		}
		if rec.WorkspaceHash != wsHash ||
			rec.AuditID != auditID ||
			rec.TaskID != taskID ||
			rec.TaskRevision != taskRev ||
			rec.ExecutionAttemptID != attemptID ||
			rec.PreWriteBaseManifestSHA256 != baseManifestSHA ||
			rec.ImmutableStagedPatchSHA256 != stagedPatchSHA ||
			rec.TargetPathsDigest != targetPathsDigest {
			return
		}
		if best == nil ||
			rec.ConfirmedAt.After(best.ConfirmedAt) ||
			(rec.ConfirmedAt.Equal(best.ConfirmedAt) && rec.ConfirmationID > best.ConfirmationID) {
			cp := rec
			best = &cp
		}
	})
	if err != nil {
		return nil, err
	}
	return best, nil
}
