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
	// ErrInvalidObjectiveGrant is returned when an ObjectiveGrantRecord fails validation.
	ErrInvalidObjectiveGrant = errors.New("invalid objective grant record")
	// ErrObjectiveGrantTampered is returned when an ObjectiveGrantRecord fails digest or identity verification.
	ErrObjectiveGrantTampered = errors.New("objective grant record digest mismatch")
	// ErrObjectiveGrantExpired is returned when an ObjectiveGrantRecord is past its ExpiresAt deadline.
	ErrObjectiveGrantExpired = errors.New("objective grant record expired")
	// ErrObjectiveGrantRevoked is returned when an ObjectiveGrantRecord has been revoked.
	ErrObjectiveGrantRevoked = errors.New("objective grant record revoked")
)

// AdvisoryObjectiveHint stores a non-authorizing advisory objective hint captured when
// prompt hooks run without authenticated launcher credentials (F-002).
// Advisory hints carry zero execution or Git delivery authority.
type AdvisoryObjectiveHint struct {
	WorkspaceHash string    `json:"workspace_hash"`
	WorkspacePath string    `json:"workspace_path"`
	Summary       string    `json:"summary"`
	HostFormat    string    `json:"host_format,omitempty"`
	HostSessionID string    `json:"host_session_id,omitempty"`
	RecordedAt    time.Time `json:"recorded_at"`
}

// activeObjectiveGrantsIndex tracks all active objective grant IDs for a workspace
// under <sessionsDir>/grants/active_<wsHash>.json so concurrent host sessions do not
// overwrite each other.
type activeObjectiveGrantsIndex struct {
	WorkspaceHash string    `json:"workspace_hash"`
	GrantIDs      []string  `json:"grant_ids"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// ExecutionLeaseStore manages durable workspace-scoped execution leases under
// <sessionsDir>/locks/exec_<wsHash>.json, out-of-band operator approvals and
// patch-bound confirmations under <sessionsDir>/approvals/ (F-011, F-013), and
// durable objective grants / advisory hints under <sessionsDir>/grants/.
// Directory creation is strictly lazy on write under lock.
type ExecutionLeaseStore struct {
	fileStoreCore
	pidLeaseClock
	approvals fileStoreCore
	grants    fileStoreCore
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
		grants:        newSubdirFileStoreCore(sessionsDir, "grants", "objective grant", "objective grant"),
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
// across lease, approval, and objective grant stores.
func (e *ExecutionLeaseStore) ActiveLockCount() int {
	if e == nil {
		return 0
	}
	return e.fileStoreCore.ActiveLockCount() + e.approvals.ActiveLockCount() + e.grants.ActiveLockCount()
}

func (e *ExecutionLeaseStore) requireInit() error {
	if e == nil {
		return errors.New("execution lease store is not initialized")
	}
	if err := e.fileStoreCore.requireInit("execution lease"); err != nil {
		return err
	}
	if err := e.approvals.requireInit("approval"); err != nil {
		return err
	}
	return e.grants.requireInit("objective grant")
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

func (e *ExecutionLeaseStore) objectiveGrantPath(grantID string) string {
	return filepath.Join(e.grants.dir, "obj_"+grantID+".json")
}

func (e *ExecutionLeaseStore) activeObjectiveGrantsPath(wsHash string) string {
	return filepath.Join(e.grants.dir, "active_"+wsHash+".json")
}

func (e *ExecutionLeaseStore) objectiveGrantsLockPath(wsHash string) string {
	return filepath.Join(e.grants.dir, "active_"+wsHash+".lock")
}

func (e *ExecutionLeaseStore) objectiveGrantsLockKey(wsHash string) string {
	return "active_" + wsHash
}

func (e *ExecutionLeaseStore) advisoryHintPath(wsHash string) string {
	return filepath.Join(e.grants.dir, "hint_"+wsHash+".json")
}

func (e *ExecutionLeaseStore) advisoryHintLockPath(wsHash string) string {
	return filepath.Join(e.grants.dir, "hint_"+wsHash+".lock")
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

type canonicalObjectiveGrantDigestPayload struct {
	SchemaVersion          string   `json:"schema_version"`
	GrantID                string   `json:"grant_id"`
	DefaultAuditID         string   `json:"default_audit_id"`
	AllowedAuditIDs        []string `json:"allowed_audit_ids"`
	HostSessionID          string   `json:"host_session_id"`
	WorkspaceHash          string   `json:"workspace_hash"`
	WorkspacePath          string   `json:"workspace_path"`
	ObjectiveSummary       string   `json:"objective_summary"`
	PromptDigest           string   `json:"prompt_digest"`
	AllowedScopePaths      []string `json:"allowed_scope_paths"`
	SelectedOpportunityIDs []string `json:"selected_opportunity_ids"`
	IssuedBy               string   `json:"issued_by"`
	HostFormat             string   `json:"host_format"`
	IssuedAt               string   `json:"issued_at"`
	ExpiresAt              string   `json:"expires_at"`
	Revoked                bool     `json:"revoked"`
	RevokedAt              string   `json:"revoked_at"`
	RevokeReason           string   `json:"revoke_reason"`
}

func sortedStringCopy(src []string) []string {
	if len(src) == 0 {
		return []string{}
	}
	out := make([]string, len(src))
	copy(out, src)
	sort.Strings(out)
	return out
}

func normalizeTrimSortedUniqueStrings(src []string) []string {
	if len(src) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(src))
	out := make([]string, 0, len(src))
	for _, raw := range src {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

func formatCanonicalUTCTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

// ComputeObjectiveGrantDigest returns the deterministic canonical SHA-256 hex digest over
// all immutable and revocation fields of rec without mutating rec or its slices.
func ComputeObjectiveGrantDigest(rec *types.ObjectiveGrantRecord) string {
	if rec == nil {
		return ""
	}
	revokedAt := ""
	if rec.RevokedAt != nil && !rec.RevokedAt.IsZero() {
		revokedAt = rec.RevokedAt.UTC().Format(time.RFC3339Nano)
	}
	payload := canonicalObjectiveGrantDigestPayload{
		SchemaVersion:          rec.SchemaVersion,
		GrantID:                rec.GrantID,
		DefaultAuditID:         rec.DefaultAuditID,
		AllowedAuditIDs:        sortedStringCopy(rec.AllowedAuditIDs),
		HostSessionID:          rec.HostSessionID,
		WorkspaceHash:          rec.WorkspaceHash,
		WorkspacePath:          rec.WorkspacePath,
		ObjectiveSummary:       rec.ObjectiveSummary,
		PromptDigest:           rec.PromptDigest,
		AllowedScopePaths:      sortedStringCopy(rec.AllowedScopePaths),
		SelectedOpportunityIDs: sortedStringCopy(rec.SelectedOpportunityIDs),
		IssuedBy:               rec.IssuedBy,
		HostFormat:             rec.HostFormat,
		IssuedAt:               formatCanonicalUTCTime(rec.IssuedAt),
		ExpiresAt:              formatCanonicalUTCTime(rec.ExpiresAt),
		Revoked:                rec.Revoked,
		RevokedAt:              revokedAt,
		RevokeReason:           rec.RevokeReason,
	}
	return hashCanonicalJSON(payload)
}

// VerifyObjectiveGrantDigest reports whether rec.RecordDigest matches the canonical digest of rec.
func VerifyObjectiveGrantDigest(rec *types.ObjectiveGrantRecord) bool {
	if rec == nil {
		return false
	}
	return verifyDigestHex(rec.RecordDigest, ComputeObjectiveGrantDigest(rec))
}

// VerifyObjectiveGrantRecord validates schema, identity, optional workspace hash binding,
// canonical digest (fail-closed on tamper), revocation state, and expiry deadline.
func VerifyObjectiveGrantRecord(rec *types.ObjectiveGrantRecord, expectedWSHash string, now time.Time) error {
	if rec == nil {
		return fmt.Errorf("%w: objective grant record is nil", ErrInvalidObjectiveGrant)
	}
	if rec.SchemaVersion != types.ObjectiveGrantSchemaVersion {
		return fmt.Errorf("%w: unsupported schema_version %q", ErrInvalidObjectiveGrant, rec.SchemaVersion)
	}
	if strings.TrimSpace(rec.GrantID) == "" || validateID(rec.GrantID) != nil {
		return fmt.Errorf("%w: invalid or empty grant_id %q", ErrInvalidObjectiveGrant, rec.GrantID)
	}
	if strings.TrimSpace(rec.DefaultAuditID) == "" || validateID(rec.DefaultAuditID) != nil {
		return fmt.Errorf("%w: invalid or empty default_audit_id %q", ErrInvalidObjectiveGrant, rec.DefaultAuditID)
	}
	if strings.TrimSpace(rec.WorkspaceHash) == "" || validateID(rec.WorkspaceHash) != nil {
		return fmt.Errorf("%w: invalid or empty workspace_hash %q", ErrInvalidObjectiveGrant, rec.WorkspaceHash)
	}
	if expectedWSHash != "" && rec.WorkspaceHash != expectedWSHash {
		return fmt.Errorf("%w: workspace_hash mismatch: got %q, want %q", ErrInvalidObjectiveGrant, rec.WorkspaceHash, expectedWSHash)
	}
	// Verify digest BEFORE revocation/expiry checks so tampered records always fail closed.
	if !VerifyObjectiveGrantDigest(rec) {
		return fmt.Errorf("%w: grant %s failed digest verification", ErrObjectiveGrantTampered, rec.GrantID)
	}
	if rec.Revoked {
		return fmt.Errorf("%w: grant %s has been revoked", ErrObjectiveGrantRevoked, rec.GrantID)
	}
	if rec.IssuedAt.IsZero() || rec.ExpiresAt.IsZero() || !rec.ExpiresAt.After(rec.IssuedAt) {
		return fmt.Errorf("%w: grant %s has invalid validity window", ErrInvalidObjectiveGrant, rec.GrantID)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if now.After(rec.ExpiresAt) {
		return fmt.Errorf("%w: grant %s expired at %s", ErrObjectiveGrantExpired, rec.GrantID, rec.ExpiresAt.UTC().Format(time.RFC3339Nano))
	}
	return nil
}

// SaveObjectiveGrant validates and normalizes rec, mints GrantID ("objg_<12hex>") and
// DefaultAuditID ("aud_obj_<suffix>") when empty, computes RecordDigest, atomically writes
// <sessionsDir>/grants/obj_<grantID>.json (0o600), and appends GrantID to
// <sessionsDir>/grants/active_<wsHash>.json while pruning expired/revoked entries under lock.
func (e *ExecutionLeaseStore) SaveObjectiveGrant(rec *types.ObjectiveGrantRecord) (*types.ObjectiveGrantRecord, error) {
	if err := e.requireInit(); err != nil {
		return nil, err
	}
	if rec == nil {
		return nil, fmt.Errorf("%w: objective grant record is nil", ErrInvalidObjectiveGrant)
	}

	cp := types.CloneObjectiveGrantRecord(*rec)
	cp.SchemaVersion = strings.TrimSpace(cp.SchemaVersion)
	if cp.SchemaVersion == "" {
		cp.SchemaVersion = types.ObjectiveGrantSchemaVersion
	} else if cp.SchemaVersion != types.ObjectiveGrantSchemaVersion {
		return nil, fmt.Errorf("%w: unsupported schema_version %q", ErrInvalidObjectiveGrant, cp.SchemaVersion)
	}

	cp.GrantID = strings.TrimSpace(cp.GrantID)
	cp.DefaultAuditID = strings.TrimSpace(cp.DefaultAuditID)
	cp.HostSessionID = strings.TrimSpace(cp.HostSessionID)
	cp.WorkspaceHash = strings.TrimSpace(cp.WorkspaceHash)
	cp.WorkspacePath = strings.TrimSpace(cp.WorkspacePath)
	cp.ObjectiveSummary = strings.TrimSpace(cp.ObjectiveSummary)
	cp.PromptDigest = strings.TrimSpace(cp.PromptDigest)
	cp.IssuedBy = strings.TrimSpace(cp.IssuedBy)
	cp.HostFormat = strings.TrimSpace(cp.HostFormat)
	cp.RevokeReason = strings.TrimSpace(cp.RevokeReason)

	switch {
	case cp.WorkspaceHash == "":
		return nil, fmt.Errorf("%w: workspace_hash is required", ErrInvalidObjectiveGrant)
	case validateID(cp.WorkspaceHash) != nil:
		return nil, fmt.Errorf("%w: invalid workspace_hash %q", ErrInvalidObjectiveGrant, cp.WorkspaceHash)
	case cp.WorkspacePath == "":
		return nil, fmt.Errorf("%w: workspace_path is required", ErrInvalidObjectiveGrant)
	case cp.ObjectiveSummary == "":
		return nil, fmt.Errorf("%w: objective_summary is required", ErrInvalidObjectiveGrant)
	case cp.IssuedBy == "":
		return nil, fmt.Errorf("%w: issued_by is required", ErrInvalidObjectiveGrant)
	}

	var werr error
	cp.IssuedAt, cp.ExpiresAt, werr = normalizeApprovalWindow(cp.IssuedAt, cp.ExpiresAt, e.nowUTC(), ErrInvalidObjectiveGrant, "issued_at")
	if werr != nil {
		return nil, werr
	}
	if cp.RevokedAt != nil {
		normRevokedAt := normalizeUTCTime(*cp.RevokedAt)
		cp.RevokedAt = &normRevokedAt
	}

	if cp.GrantID == "" {
		id, err := mintScopedRecordID("objg_")
		if err != nil {
			return nil, err
		}
		cp.GrantID = id
	} else if err := validateID(cp.GrantID); err != nil {
		return nil, fmt.Errorf("%w: invalid grant_id %q", ErrInvalidObjectiveGrant, cp.GrantID)
	}

	if cp.DefaultAuditID == "" {
		suffix := strings.TrimPrefix(cp.GrantID, "objg_")
		if suffix == "" {
			return nil, fmt.Errorf("%w: grant_id %q cannot derive default_audit_id", ErrInvalidObjectiveGrant, cp.GrantID)
		}
		cp.DefaultAuditID = "aud_obj_" + suffix
	}
	if err := validateID(cp.DefaultAuditID); err != nil {
		return nil, fmt.Errorf("%w: invalid default_audit_id %q", ErrInvalidObjectiveGrant, cp.DefaultAuditID)
	}

	cp.AllowedAuditIDs = normalizeTrimSortedUniqueStrings(cp.AllowedAuditIDs)
	for _, aid := range cp.AllowedAuditIDs {
		if err := validateID(aid); err != nil {
			return nil, fmt.Errorf("%w: invalid allowed_audit_id %q", ErrInvalidObjectiveGrant, aid)
		}
	}
	cp.AllowedScopePaths = normalizeTrimSortedUniqueStrings(cp.AllowedScopePaths)
	cp.SelectedOpportunityIDs = normalizeTrimSortedUniqueStrings(cp.SelectedOpportunityIDs)
	cp.RecordDigest = ComputeObjectiveGrantDigest(&cp)

	grantPath := e.objectiveGrantPath(cp.GrantID)
	activePath := e.activeObjectiveGrantsPath(cp.WorkspaceHash)
	lockPath := e.objectiveGrantsLockPath(cp.WorkspaceHash)
	lockKey := e.objectiveGrantsLockKey(cp.WorkspaceHash)

	err := e.grants.withWriteLock(lockKey, activePath, lockPath, writeLockOpts{
		fileLabel: "active objective grants",
	}, func() error {
		if err := lstatNoSymlink(grantPath, "objective grant"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if existingRaw, rerr := readFileNoSymlink(grantPath, "objective grant"); rerr == nil {
			var existing types.ObjectiveGrantRecord
			if uerr := json.Unmarshal(existingRaw, &existing); uerr == nil {
				if existing.WorkspaceHash != "" && existing.WorkspaceHash != cp.WorkspaceHash {
					return fmt.Errorf("%w: grant %s already belongs to another workspace", ErrInvalidObjectiveGrant, cp.GrantID)
				}
			}
		} else if !errors.Is(rerr, os.ErrNotExist) {
			return rerr
		}

		// Write individual grant record BEFORE updating the active workspace index so concurrent
		// artifact-free readers never observe a grant_id before its file is durably present.
		if err := writeAtomicJSON(grantPath, &cp, "objective grant "+cp.GrantID); err != nil {
			return err
		}

		var idx activeObjectiveGrantsIndex
		if activeRaw, rerr := readFileNoSymlink(activePath, "active objective grants"); rerr == nil {
			if uerr := json.Unmarshal(activeRaw, &idx); uerr != nil {
				return fmt.Errorf("parse active objective grants for %s: %w", cp.WorkspaceHash, uerr)
			}
			if idx.WorkspaceHash != "" && idx.WorkspaceHash != cp.WorkspaceHash {
				return fmt.Errorf("%w: active grants workspace_hash mismatch: got %q, want %q",
					ErrObjectiveGrantTampered, idx.WorkspaceHash, cp.WorkspaceHash)
			}
		} else if !errors.Is(rerr, os.ErrNotExist) {
			return rerr
		}

		pruneNow := cp.IssuedAt
		seen := make(map[string]struct{}, len(idx.GrantIDs)+1)
		kept := make([]string, 0, len(idx.GrantIDs)+1)
		for _, id := range idx.GrantIDs {
			id = strings.TrimSpace(id)
			if id == "" || id == cp.GrantID || validateID(id) != nil {
				continue
			}
			if _, dup := seen[id]; dup {
				continue
			}
			seen[id] = struct{}{}

			raw, rerr := readFileNoSymlink(e.objectiveGrantPath(id), "objective grant")
			if rerr != nil {
				if errors.Is(rerr, os.ErrNotExist) {
					continue
				}
				return rerr
			}
			var existing types.ObjectiveGrantRecord
			if uerr := json.Unmarshal(raw, &existing); uerr != nil {
				// Preserve unparseable entries rather than silently erasing tamper evidence.
				kept = append(kept, id)
				continue
			}
			if existing.GrantID == id && VerifyObjectiveGrantDigest(&existing) {
				if existing.Revoked || pruneNow.After(existing.ExpiresAt) || existing.WorkspaceHash != cp.WorkspaceHash {
					continue
				}
			}
			kept = append(kept, id)
		}
		if !cp.Revoked {
			kept = append(kept, cp.GrantID)
		}

		nextIdx := activeObjectiveGrantsIndex{
			WorkspaceHash: cp.WorkspaceHash,
			GrantIDs:      kept,
			UpdatedAt:     e.nowUTC(),
		}
		return writeAtomicJSON(activePath, &nextIdx, "active objective grants "+cp.WorkspaceHash)
	})
	if err != nil {
		return nil, err
	}
	saved := types.CloneObjectiveGrantRecord(cp)
	return &saved, nil
}

// LoadObjectiveGrantArtifactFree reads and digest-verifies <sessionsDir>/grants/obj_<grantID>.json
// without creating any directories or .lock files on disk. Returns os.ErrNotExist when absent,
// and fails closed with ErrObjectiveGrantTampered if the record fails digest or grant_id checks.
func (e *ExecutionLeaseStore) LoadObjectiveGrantArtifactFree(grantID string) (*types.ObjectiveGrantRecord, error) {
	if err := e.requireInit(); err != nil {
		return nil, err
	}
	grantID = strings.TrimSpace(grantID)
	if err := validateID(grantID); err != nil {
		return nil, fmt.Errorf("%w: invalid grant_id %q", ErrInvalidObjectiveGrant, grantID)
	}
	if err := checkExistingNoSymlinkDir(e.grants.dir, "grants"); err != nil {
		return nil, err
	}
	raw, err := readFileArtifactFree(e.objectiveGrantPath(grantID), "objective grant")
	if err != nil {
		return nil, err
	}
	var rec types.ObjectiveGrantRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("%w: parse objective grant %s: %v", ErrObjectiveGrantTampered, grantID, err)
	}
	if rec.GrantID != grantID {
		return nil, fmt.Errorf("%w: objective grant_id mismatch: got %q, want %q", ErrObjectiveGrantTampered, rec.GrantID, grantID)
	}
	if !VerifyObjectiveGrantDigest(&rec) {
		return nil, fmt.Errorf("%w: grant %s failed digest verification", ErrObjectiveGrantTampered, grantID)
	}
	cp := types.CloneObjectiveGrantRecord(rec)
	return &cp, nil
}

// FindActiveObjectiveGrantsArtifactFree loads <sessionsDir>/grants/active_<wsHash>.json without
// creating any directories or .lock files, returning all valid, non-expired, non-revoked,
// digest-verified grants for wsHash sorted newest-first. Expired or revoked records with valid
// digests are silently skipped; tampered or symlinked grant files fail closed with an error.
func (e *ExecutionLeaseStore) FindActiveObjectiveGrantsArtifactFree(wsHash string, now time.Time) ([]*types.ObjectiveGrantRecord, error) {
	if err := e.requireInit(); err != nil {
		return nil, err
	}
	wsHash = strings.TrimSpace(wsHash)
	if err := validateID(wsHash); err != nil {
		return nil, fmt.Errorf("%w: invalid workspace_hash %q", ErrInvalidObjectiveGrant, wsHash)
	}
	if now.IsZero() {
		now = e.nowUTC()
	} else {
		now = now.UTC()
	}
	if err := checkExistingNoSymlinkDir(e.grants.dir, "grants"); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	raw, err := readFileArtifactFree(e.activeObjectiveGrantsPath(wsHash), "active objective grants")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var idx activeObjectiveGrantsIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		return nil, fmt.Errorf("%w: parse active objective grants for %s: %v", ErrObjectiveGrantTampered, wsHash, err)
	}
	if idx.WorkspaceHash != "" && idx.WorkspaceHash != wsHash {
		return nil, fmt.Errorf("%w: active grants workspace_hash mismatch: got %q, want %q",
			ErrObjectiveGrantTampered, idx.WorkspaceHash, wsHash)
	}

	seen := make(map[string]struct{}, len(idx.GrantIDs))
	active := make([]*types.ObjectiveGrantRecord, 0, len(idx.GrantIDs))
	for _, grantID := range idx.GrantIDs {
		grantID = strings.TrimSpace(grantID)
		if grantID == "" {
			continue
		}
		if err := validateID(grantID); err != nil {
			return nil, fmt.Errorf("%w: invalid grant_id %q in active grants index", ErrObjectiveGrantTampered, grantID)
		}
		if _, dup := seen[grantID]; dup {
			continue
		}
		seen[grantID] = struct{}{}

		rec, lerr := e.LoadObjectiveGrantArtifactFree(grantID)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				continue
			}
			return nil, lerr
		}
		if verr := VerifyObjectiveGrantRecord(rec, wsHash, now); verr != nil {
			if errors.Is(verr, ErrObjectiveGrantExpired) || errors.Is(verr, ErrObjectiveGrantRevoked) {
				continue
			}
			return nil, verr
		}
		active = append(active, rec)
	}

	sort.Slice(active, func(i, j int) bool {
		if !active[i].IssuedAt.Equal(active[j].IssuedAt) {
			return active[i].IssuedAt.After(active[j].IssuedAt)
		}
		return active[i].GrantID > active[j].GrantID
	})
	return active, nil
}

// FindObjectiveGrantByAuditIDArtifactFree finds the newest valid active grant for wsHash
// matching auditID via DefaultAuditID (prioritized) or AllowedAuditIDs without creating any
// directories or .lock files on disk.
func (e *ExecutionLeaseStore) FindObjectiveGrantByAuditIDArtifactFree(wsHash, auditID string, now time.Time) (*types.ObjectiveGrantRecord, error) {
	if err := e.requireInit(); err != nil {
		return nil, err
	}
	wsHash = strings.TrimSpace(wsHash)
	if err := validateID(wsHash); err != nil {
		return nil, fmt.Errorf("%w: invalid workspace_hash %q", ErrInvalidObjectiveGrant, wsHash)
	}
	auditID = strings.TrimSpace(auditID)
	if auditID == "" {
		return nil, nil
	}
	grants, err := e.FindActiveObjectiveGrantsArtifactFree(wsHash, now)
	if err != nil {
		return nil, err
	}
	for _, g := range grants {
		if g.DefaultAuditID == auditID {
			return g, nil
		}
	}
	for _, g := range grants {
		for _, allowed := range g.AllowedAuditIDs {
			if allowed == auditID {
				return g, nil
			}
		}
	}
	return nil, nil
}

// RevokeObjectiveGrant atomically revokes grantID for wsHash under the workspace grants lock:
// it verifies WorkspaceHash and RecordDigest before mutation (fail-closed on tamper), marks
// Revoked=true, RevokedAt=&nowUTC, and RevokeReason, recomputes RecordDigest, writes
// obj_<grantID>.json atomically, and removes grantID from active_<wsHash>.json.
func (e *ExecutionLeaseStore) RevokeObjectiveGrant(wsHash, grantID, reason string, now time.Time) (*types.ObjectiveGrantRecord, error) {
	if err := e.requireInit(); err != nil {
		return nil, err
	}
	wsHash = strings.TrimSpace(wsHash)
	if err := validateID(wsHash); err != nil {
		return nil, fmt.Errorf("%w: invalid workspace_hash %q", ErrInvalidObjectiveGrant, wsHash)
	}
	grantID = strings.TrimSpace(grantID)
	if err := validateID(grantID); err != nil {
		return nil, fmt.Errorf("%w: invalid grant_id %q", ErrInvalidObjectiveGrant, grantID)
	}
	reason = strings.TrimSpace(reason)
	if now.IsZero() {
		now = e.nowUTC()
	} else {
		now = now.UTC()
	}
	nowUTC := normalizeUTCTime(now)

	grantPath := e.objectiveGrantPath(grantID)
	activePath := e.activeObjectiveGrantsPath(wsHash)
	lockPath := e.objectiveGrantsLockPath(wsHash)
	lockKey := e.objectiveGrantsLockKey(wsHash)

	var revoked *types.ObjectiveGrantRecord
	err := e.grants.withWriteLock(lockKey, grantPath, lockPath, writeLockOpts{
		fileLabel:       "objective grant",
		requireExisting: true,
		fastPathMissing: true,
	}, func() error {
		raw, rerr := readFileNoSymlink(grantPath, "objective grant")
		if rerr != nil {
			return rerr
		}
		var rec types.ObjectiveGrantRecord
		if uerr := json.Unmarshal(raw, &rec); uerr != nil {
			return fmt.Errorf("%w: parse objective grant %s: %v", ErrObjectiveGrantTampered, grantID, uerr)
		}
		if rec.GrantID != grantID {
			return fmt.Errorf("%w: objective grant_id mismatch: got %q, want %q", ErrObjectiveGrantTampered, rec.GrantID, grantID)
		}
		if rec.WorkspaceHash != wsHash {
			return fmt.Errorf("%w: grant %s workspace_hash mismatch: got %q, want %q", ErrInvalidObjectiveGrant, grantID, rec.WorkspaceHash, wsHash)
		}
		if !VerifyObjectiveGrantDigest(&rec) {
			return fmt.Errorf("%w: grant %s failed digest verification", ErrObjectiveGrantTampered, grantID)
		}
		if err := lstatNoSymlink(activePath, "active objective grants"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}

		revokedAt := nowUTC
		rec.Revoked = true
		rec.RevokedAt = &revokedAt
		rec.RevokeReason = reason
		rec.RecordDigest = ComputeObjectiveGrantDigest(&rec)

		// Persist revoked grant record BEFORE updating the active workspace index so concurrent
		// readers immediately observe revocation even if interrupted between writes.
		if err := writeAtomicJSON(grantPath, &rec, "objective grant "+grantID); err != nil {
			return err
		}

		if activeRaw, aerr := readFileNoSymlink(activePath, "active objective grants"); aerr == nil {
			var idx activeObjectiveGrantsIndex
			if uerr := json.Unmarshal(activeRaw, &idx); uerr != nil {
				return fmt.Errorf("parse active objective grants for %s: %w", wsHash, uerr)
			}
			if idx.WorkspaceHash != "" && idx.WorkspaceHash != wsHash {
				return fmt.Errorf("%w: active grants workspace_hash mismatch: got %q, want %q",
					ErrObjectiveGrantTampered, idx.WorkspaceHash, wsHash)
			}
			filtered := make([]string, 0, len(idx.GrantIDs))
			for _, id := range idx.GrantIDs {
				if strings.TrimSpace(id) == "" || id == grantID {
					continue
				}
				filtered = append(filtered, id)
			}
			nextIdx := activeObjectiveGrantsIndex{
				WorkspaceHash: wsHash,
				GrantIDs:      filtered,
				UpdatedAt:     nowUTC,
			}
			if err := writeAtomicJSON(activePath, &nextIdx, "active objective grants "+wsHash); err != nil {
				return err
			}
		} else if !errors.Is(aerr, os.ErrNotExist) {
			return aerr
		}

		cp := types.CloneObjectiveGrantRecord(rec)
		revoked = &cp
		return nil
	})
	if err != nil {
		return nil, err
	}
	return revoked, nil
}

// SaveAdvisoryObjectiveHint persists a non-authorizing AdvisoryObjectiveHint under
// <sessionsDir>/grants/hint_<wsHash>.json atomically (0o600) under lock.
func (e *ExecutionLeaseStore) SaveAdvisoryObjectiveHint(hint AdvisoryObjectiveHint) error {
	if err := e.requireInit(); err != nil {
		return err
	}
	hint.WorkspaceHash = strings.TrimSpace(hint.WorkspaceHash)
	hint.WorkspacePath = strings.TrimSpace(hint.WorkspacePath)
	hint.Summary = strings.TrimSpace(hint.Summary)
	hint.HostFormat = strings.TrimSpace(hint.HostFormat)
	hint.HostSessionID = strings.TrimSpace(hint.HostSessionID)

	switch {
	case hint.WorkspaceHash == "":
		return fmt.Errorf("%w: workspace_hash is required", ErrInvalidObjectiveGrant)
	case validateID(hint.WorkspaceHash) != nil:
		return fmt.Errorf("%w: invalid workspace_hash %q", ErrInvalidObjectiveGrant, hint.WorkspaceHash)
	case hint.WorkspacePath == "":
		return fmt.Errorf("%w: workspace_path is required", ErrInvalidObjectiveGrant)
	case hint.Summary == "":
		return fmt.Errorf("%w: summary is required", ErrInvalidObjectiveGrant)
	}
	if hint.RecordedAt.IsZero() {
		hint.RecordedAt = e.nowUTC()
	} else {
		hint.RecordedAt = normalizeUTCTime(hint.RecordedAt)
	}

	target := e.advisoryHintPath(hint.WorkspaceHash)
	lockPath := e.advisoryHintLockPath(hint.WorkspaceHash)
	return e.grants.withWriteLock("hint_"+hint.WorkspaceHash, target, lockPath, writeLockOpts{
		fileLabel: "advisory objective hint",
	}, func() error {
		return writeAtomicJSON(target, &hint, "advisory objective hint "+hint.WorkspaceHash)
	})
}

// LoadAdvisoryObjectiveHintArtifactFree reads <sessionsDir>/grants/hint_<wsHash>.json
// without creating any directories or .lock files on disk. Returns os.ErrNotExist when absent.
func (e *ExecutionLeaseStore) LoadAdvisoryObjectiveHintArtifactFree(wsHash string) (*AdvisoryObjectiveHint, error) {
	if err := e.requireInit(); err != nil {
		return nil, err
	}
	wsHash = strings.TrimSpace(wsHash)
	if err := validateID(wsHash); err != nil {
		return nil, fmt.Errorf("%w: invalid workspace_hash %q", ErrInvalidObjectiveGrant, wsHash)
	}
	if err := checkExistingNoSymlinkDir(e.grants.dir, "grants"); err != nil {
		return nil, err
	}
	raw, err := readFileArtifactFree(e.advisoryHintPath(wsHash), "advisory objective hint")
	if err != nil {
		return nil, err
	}
	var hint AdvisoryObjectiveHint
	if err := json.Unmarshal(raw, &hint); err != nil {
		return nil, fmt.Errorf("parse advisory objective hint for %s: %w", wsHash, err)
	}
	if hint.WorkspaceHash != wsHash {
		return nil, fmt.Errorf("%w: advisory hint workspace_hash mismatch: got %q, want %q",
			ErrInvalidObjectiveGrant, hint.WorkspaceHash, wsHash)
	}
	return &hint, nil
}
