package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"crossverify/internal/types"
)

const (
	// AutoReviewStateSchemaVersion identifies the on-disk schema version of AutoReviewWorkspaceState.
	AutoReviewStateSchemaVersion = "auto_review_state_v1"
	// AutoReviewSlotsSchemaVersion identifies the on-disk schema version of AutoReviewGlobalSlots.
	AutoReviewSlotsSchemaVersion = "auto_review_slots_v1"
	// MaxDeliveredSnapshotHistory bounds the deduplicated ring buffer of delivered advisory snapshots (F-018).
	MaxDeliveredSnapshotHistory = 16
	// DefaultAutoReviewClaimTTL is used when a caller supplies a non-positive claim/slot TTL.
	DefaultAutoReviewClaimTTL = 2 * time.Minute

	autoReviewSubdir       = "auto_review"
	autoReviewSlotsFileKey = "_slots"
)

// ErrAutoReviewOwnershipLost is returned when CompleteClaim is called by a worker
// whose ActiveClaim was released, expired and reclaimed, or otherwise superseded (F-005).
var ErrAutoReviewOwnershipLost = errors.New("auto-review claim ownership lost")

// AutoReviewWorkspaceState persists workspace-scoped local auto-review scheduling,
// single-flight ownership, latest digest-verified report, and delivery dedupe state
// strictly outside the workspace under <sessionsDir>/auto_review/<wsHash>.json (INV-1).
type AutoReviewWorkspaceState struct {
	SchemaVersion           string                  `json:"schema_version"`
	WorkspaceHash           string                  `json:"workspace_hash"`
	WorkspacePath           string                  `json:"workspace_path,omitempty"`
	PendingGeneration       uint64                  `json:"pending_generation"`
	LastAttemptedGeneration uint64                  `json:"last_attempted_generation"`
	CompletedGeneration     uint64                  `json:"completed_generation"`
	PendingSnapshotID       string                  `json:"pending_snapshot_id,omitempty"`
	PendingChangedFiles     []string                `json:"pending_changed_files,omitempty"`
	PendingChangedLines     int                     `json:"pending_changed_lines,omitempty"`
	PendingHostClientName   string                  `json:"pending_host_client_name,omitempty"`
	PendingCallerFamily     string                  `json:"pending_caller_family,omitempty"`
	LastEditAt              time.Time               `json:"last_edit_at,omitempty"`
	QueuedBusy              bool                    `json:"queued_busy,omitempty"`
	ActiveClaim             *types.AutoReviewClaim  `json:"active_claim,omitempty"`
	LatestReview            *types.AutoReviewReport `json:"latest_review,omitempty"`
	DeliveredSnapshotIDs    []string                `json:"delivered_snapshot_ids,omitempty"`
	UpdatedAt               time.Time               `json:"updated_at"`
}

// AutoReviewSlotEntry records one active worker slot in <sessionsDir>/auto_review/_slots.json.
type AutoReviewSlotEntry struct {
	WorkspaceHash string    `json:"workspace_hash"`
	WorkspacePath string    `json:"workspace_path,omitempty"`
	OwnerToken    string    `json:"owner_token"`
	PID           int       `json:"pid"`
	AcquiredAt    time.Time `json:"acquired_at"`
	ExpiresAt     time.Time `json:"expires_at"`
}

// AutoReviewGlobalSlots tracks bounded global concurrency slots across workspaces under
// <sessionsDir>/auto_review/_slots.json.
type AutoReviewGlobalSlots struct {
	SchemaVersion string                `json:"schema_version"`
	Slots         []AutoReviewSlotEntry `json:"slots,omitempty"`
	UpdatedAt     time.Time             `json:"updated_at"`
}

// PendingWorkspaceWork identifies a workspace with uncompleted auto-review work eligible
// for bounded successor worker wakeup (F-005).
type PendingWorkspaceWork struct {
	WorkspaceHash         string    `json:"workspace_hash"`
	WorkspacePath         string    `json:"workspace_path,omitempty"`
	PendingGeneration     uint64    `json:"pending_generation"`
	QueuedBusy            bool      `json:"queued_busy,omitempty"`
	LastEditAt            time.Time `json:"last_edit_at,omitempty"`
	PendingHostClientName string    `json:"pending_host_client_name,omitempty"`
	PendingCallerFamily   string    `json:"pending_caller_family,omitempty"`
}

// AutoReviewStore manages durable local auto-review workspace state and global worker
// concurrency slots strictly outside workspaces under <sessionsDir>/auto_review/.
// Directory creation is strictly lazy on write under lock.
//
// Lock-ordering invariant (F-005): <wsHash>.lock and _slots.lock are ALWAYS acquired
// and released independently — NEVER nested.
type AutoReviewStore struct {
	fileStoreCore
	pidLeaseClock
}

// NewAutoReviewStore constructs an AutoReviewStore rooted at <sessionsDir>/auto_review
// without creating any directories or files on disk.
func NewAutoReviewStore(sessionsDir string) *AutoReviewStore {
	return &AutoReviewStore{
		fileStoreCore: newSubdirFileStoreCore(sessionsDir, autoReviewSubdir, "auto-review", "auto-review state"),
		pidLeaseClock: newPIDLeaseClock(),
	}
}

// SetClock overrides the UTC clock source for deterministic testing.
func (s *AutoReviewStore) SetClock(fn func() time.Time) {
	if s == nil {
		return
	}
	if fn == nil {
		s.storeClock = newStoreClock()
		return
	}
	s.now = fn
}

// SetNowFunc overrides the UTC clock source for deterministic testing.
// Alias for SetClock.
func (s *AutoReviewStore) SetNowFunc(fn func() time.Time) {
	s.SetClock(fn)
}

// SetPIDAlive overrides the PID-liveness predicate for deterministic testing.
func (s *AutoReviewStore) SetPIDAlive(fn func(int) bool) {
	if s == nil {
		return
	}
	if fn == nil {
		s.pidAlive = isProcessAlive
		return
	}
	s.pidAlive = fn
}

// SetCurrentPID overrides the current process PID provider for deterministic testing.
func (s *AutoReviewStore) SetCurrentPID(fn func() int) {
	if s == nil {
		return
	}
	if fn == nil {
		s.currentPID = os.Getpid
		return
	}
	s.currentPID = fn
}

// ActiveLockCount returns the number of currently active in-process lock entries.
func (s *AutoReviewStore) ActiveLockCount() int {
	if s == nil {
		return 0
	}
	return s.fileStoreCore.ActiveLockCount()
}

func (s *AutoReviewStore) requireInit() error {
	if s == nil {
		return errors.New("auto-review store is not initialized")
	}
	return s.fileStoreCore.requireInit("auto-review")
}

func validateAutoReviewWorkspaceHash(wsHash string) error {
	if err := validateID(wsHash); err != nil {
		return fmt.Errorf("invalid workspace_hash %q: %w", wsHash, err)
	}
	if strings.HasPrefix(wsHash, "_") {
		return fmt.Errorf("invalid workspace_hash %q: leading underscore is reserved", wsHash)
	}
	return nil
}

// StatePath validates wsHash and returns <sessionsDir>/auto_review/<wsHash>.json.
func (s *AutoReviewStore) StatePath(wsHash string) (string, error) {
	if err := s.requireInit(); err != nil {
		return "", err
	}
	if err := validateAutoReviewWorkspaceHash(wsHash); err != nil {
		return "", err
	}
	return filepath.Join(s.dir, wsHash+".json"), nil
}

func (s *AutoReviewStore) stateLockPath(wsHash string) string {
	return filepath.Join(s.dir, wsHash+".lock")
}

// SlotsPath returns <sessionsDir>/auto_review/_slots.json.
func (s *AutoReviewStore) SlotsPath() (string, error) {
	if err := s.requireInit(); err != nil {
		return "", err
	}
	return filepath.Join(s.dir, autoReviewSlotsFileKey+".json"), nil
}

func (s *AutoReviewStore) slotsLockPath() string {
	return filepath.Join(s.dir, autoReviewSlotsFileKey+".lock")
}

func (s *AutoReviewStore) resolveNow(now time.Time) time.Time {
	if now.IsZero() {
		return s.nowUTC().Round(0)
	}
	return normalizeUTCTime(now)
}

func (s *AutoReviewStore) isAutoReviewPIDAlive(pid int) bool {
	return pid > 0 && s.isAlive(pid)
}

func mintAutoReviewOwnerToken() (string, error) {
	hexPart, err := cryptoRandHex(8)
	if err != nil {
		return "", fmt.Errorf("generate auto-review owner token: %w", err)
	}
	return "arw_" + hexPart, nil
}

// CloneAutoReviewWorkspaceState returns a deep copy of src.
func CloneAutoReviewWorkspaceState(src *AutoReviewWorkspaceState) *AutoReviewWorkspaceState {
	if src == nil {
		return nil
	}
	dst := *src
	dst.PendingChangedFiles = types.CloneStringSlice(src.PendingChangedFiles)
	dst.ActiveClaim = types.CloneAutoReviewClaim(src.ActiveClaim)
	dst.LatestReview = types.CloneAutoReviewReport(src.LatestReview)
	dst.DeliveredSnapshotIDs = types.CloneStringSlice(src.DeliveredSnapshotIDs)
	return &dst
}

// ComputeAutoReviewReportDigest returns the deterministic canonical SHA-256 hex digest
// over all substantive fields of r, excluding RecordDigest, DigestVerified,
// DeliveredToHost, and DeliveredAt so marking advisory delivery never invalidates
// review evidence integrity (F-013).
func ComputeAutoReviewReportDigest(r *types.AutoReviewReport) string {
	if r == nil {
		return ""
	}
	cp := types.CloneAutoReviewReport(r)
	cp.RecordDigest = ""
	cp.DigestVerified = false
	cp.DeliveredToHost = false
	cp.DeliveredAt = nil
	cp.CreatedAt = normalizeUTCTime(cp.CreatedAt)
	return hashCanonicalJSON(cp)
}

// VerifyAutoReviewReportDigest returns true iff r is non-nil, carries the current
// AutoReviewSchemaVersion, has a non-empty RecordDigest, and matches the canonical
// SHA-256 digest in constant time (F-013).
func VerifyAutoReviewReportDigest(r *types.AutoReviewReport) bool {
	if r == nil || r.SchemaVersion != types.AutoReviewSchemaVersion || strings.TrimSpace(r.RecordDigest) == "" {
		return false
	}
	return verifyDigestHex(r.RecordDigest, ComputeAutoReviewReportDigest(r))
}

func decodeAutoReviewState(raw []byte, wsHash string) (AutoReviewWorkspaceState, error) {
	var state AutoReviewWorkspaceState
	if err := json.Unmarshal(raw, &state); err != nil {
		return AutoReviewWorkspaceState{}, fmt.Errorf("parse auto-review state %s: %w", wsHash, err)
	}
	if state.SchemaVersion != AutoReviewStateSchemaVersion {
		return AutoReviewWorkspaceState{}, fmt.Errorf("unsupported auto-review state schema_version %q for %s",
			state.SchemaVersion, wsHash)
	}
	if state.WorkspaceHash != wsHash {
		return AutoReviewWorkspaceState{}, fmt.Errorf("auto-review state workspace_hash mismatch: got %q, want %q",
			state.WorkspaceHash, wsHash)
	}
	if state.LatestReview != nil {
		state.LatestReview.DigestVerified = VerifyAutoReviewReportDigest(state.LatestReview)
	}
	return state, nil
}

func decodeAutoReviewSlots(raw []byte) (AutoReviewGlobalSlots, error) {
	var slots AutoReviewGlobalSlots
	if err := json.Unmarshal(raw, &slots); err != nil {
		return AutoReviewGlobalSlots{}, fmt.Errorf("parse auto-review global slots: %w", err)
	}
	if slots.SchemaVersion != "" && slots.SchemaVersion != AutoReviewSlotsSchemaVersion {
		return AutoReviewGlobalSlots{}, fmt.Errorf("unsupported auto-review slots schema_version %q", slots.SchemaVersion)
	}
	if slots.SchemaVersion == "" {
		slots.SchemaVersion = AutoReviewSlotsSchemaVersion
	}
	return slots, nil
}

func persistAutoReviewStateLocked(target, wsHash string, state *AutoReviewWorkspaceState) error {
	return writeAtomicJSON(target, state, "auto-review state "+wsHash)
}

func persistAutoReviewSlotsLocked(target string, slots *AutoReviewGlobalSlots) error {
	return writeAtomicJSON(target, slots, "auto-review global slots")
}

func loadExistingOrNewAutoReviewStateLocked(target, wsHash string) (AutoReviewWorkspaceState, error) {
	raw, err := readFileNoSymlink(target, "auto-review state")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return AutoReviewWorkspaceState{
				SchemaVersion: AutoReviewStateSchemaVersion,
				WorkspaceHash: wsHash,
			}, nil
		}
		return AutoReviewWorkspaceState{}, err
	}
	return decodeAutoReviewState(raw, wsHash)
}

func (s *AutoReviewStore) isClaimLive(claim *types.AutoReviewClaim, now time.Time) bool {
	if claim == nil {
		return false
	}
	return s.isAutoReviewPIDAlive(claim.PID) && now.Before(claim.ExpiresAt)
}

// RecordLocalChange records a new local edit generation under <wsHash>.lock, incrementing
// PendingGeneration and updating pending snapshot metadata while preserving ActiveClaim untouched.
func (s *AutoReviewStore) RecordLocalChange(
	wsHash, wsPath, snapshotID string,
	changedFiles []string,
	changedLines int,
	now time.Time,
) (*AutoReviewWorkspaceState, error) {
	return s.RecordLocalChangeWithHost(wsHash, wsPath, snapshotID, changedFiles, changedLines, "", "", now)
}

// RecordLocalChangeWithHost records a new local edit generation under <wsHash>.lock,
// incrementing PendingGeneration, updating pending snapshot metadata, and persisting
// non-empty originating host client/caller family provenance while preserving ActiveClaim
// untouched (F-006).
func (s *AutoReviewStore) RecordLocalChangeWithHost(
	wsHash, wsPath, snapshotID string,
	changedFiles []string,
	changedLines int,
	hostClientName, callerFamily string,
	now time.Time,
) (*AutoReviewWorkspaceState, error) {
	target, err := s.StatePath(wsHash)
	if err != nil {
		return nil, err
	}
	nowUTC := s.resolveNow(now)
	wsPath = strings.TrimSpace(wsPath)
	snapshotID = strings.TrimSpace(snapshotID)
	hostClientName = strings.TrimSpace(hostClientName)
	callerFamily = strings.TrimSpace(callerFamily)
	if changedLines < 0 {
		changedLines = 0
	}

	var out *AutoReviewWorkspaceState
	err = s.withWriteLock(wsHash, target, s.stateLockPath(wsHash), writeLockOpts{}, func() error {
		state, lerr := loadExistingOrNewAutoReviewStateLocked(target, wsHash)
		if lerr != nil {
			return lerr
		}
		state.SchemaVersion = AutoReviewStateSchemaVersion
		state.WorkspaceHash = wsHash
		if wsPath != "" {
			state.WorkspacePath = wsPath
		}
		state.PendingGeneration++
		state.PendingSnapshotID = snapshotID
		state.PendingChangedFiles = types.CloneStringSlice(changedFiles)
		state.PendingChangedLines = changedLines
		if hostClientName != "" {
			if !strings.EqualFold(state.PendingHostClientName, hostClientName) && callerFamily == "" {
				state.PendingCallerFamily = ""
			}
			state.PendingHostClientName = hostClientName
		}
		if callerFamily != "" {
			state.PendingCallerFamily = callerFamily
		}
		state.LastEditAt = nowUTC
		state.UpdatedAt = nowUTC

		if err := persistAutoReviewStateLocked(target, wsHash, &state); err != nil {
			return err
		}
		out = CloneAutoReviewWorkspaceState(&state)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ClaimPendingReview attempts to acquire single-flight ownership of wsHash under <wsHash>.lock.
// Dead-PID or expired claims are reclaimed atomically. If a live unexpired claim belongs to
// another owner, QueuedBusy is cleared (pending generation is already recorded) and claimed=false.
func (s *AutoReviewStore) ClaimPendingReview(
	wsHash, wsPath, snapshotID string,
	pid int,
	ttl time.Duration,
	now time.Time,
) (ownerToken string, claimedGen uint64, claimed bool, state *AutoReviewWorkspaceState, err error) {
	target, err := s.StatePath(wsHash)
	if err != nil {
		return "", 0, false, nil, err
	}
	if pid == 0 {
		pid = s.getPID()
	}
	if pid <= 0 {
		return "", 0, false, nil, errors.New("auto-review claim pid must be positive")
	}
	if ttl <= 0 {
		ttl = DefaultAutoReviewClaimTTL
	}
	nowUTC := s.resolveNow(now)
	wsPath = strings.TrimSpace(wsPath)
	snapshotID = strings.TrimSpace(snapshotID)

	err = s.withWriteLock(wsHash, target, s.stateLockPath(wsHash), writeLockOpts{}, func() error {
		st, lerr := loadExistingOrNewAutoReviewStateLocked(target, wsHash)
		if lerr != nil {
			return lerr
		}
		st.SchemaVersion = AutoReviewStateSchemaVersion
		st.WorkspaceHash = wsHash
		if wsPath != "" {
			st.WorkspacePath = wsPath
		}

		if s.isClaimLive(st.ActiveClaim, nowUTC) {
			if st.QueuedBusy {
				st.QueuedBusy = false
				st.UpdatedAt = nowUTC
				if err := persistAutoReviewStateLocked(target, wsHash, &st); err != nil {
					return err
				}
			}
			state = CloneAutoReviewWorkspaceState(&st)
			return nil
		}

		tok, terr := mintAutoReviewOwnerToken()
		if terr != nil {
			return terr
		}
		if st.PendingGeneration == 0 {
			st.PendingGeneration = 1
		}
		if st.LastEditAt.IsZero() {
			st.LastEditAt = nowUTC
		}
		claimSnap := snapshotID
		if claimSnap == "" {
			claimSnap = st.PendingSnapshotID
		} else if st.PendingSnapshotID == "" {
			st.PendingSnapshotID = claimSnap
		}
		if claimSnap == "" && st.ActiveClaim != nil {
			claimSnap = st.ActiveClaim.SnapshotID
		}
		claimHost := st.PendingHostClientName
		claimFamily := st.PendingCallerFamily
		if claimHost == "" && claimFamily == "" && st.ActiveClaim != nil {
			claimHost = st.ActiveClaim.HostClientName
			claimFamily = st.ActiveClaim.CallerFamily
		}

		st.ActiveClaim = &types.AutoReviewClaim{
			OwnerToken:     tok,
			PID:            pid,
			ClaimedAt:      nowUTC,
			ExpiresAt:      nowUTC.Add(ttl),
			SnapshotID:     claimSnap,
			Generation:     st.PendingGeneration,
			HostClientName: claimHost,
			CallerFamily:   claimFamily,
		}
		if st.PendingGeneration > st.LastAttemptedGeneration {
			st.LastAttemptedGeneration = st.PendingGeneration
		}
		st.QueuedBusy = false
		st.UpdatedAt = nowUTC

		if err := persistAutoReviewStateLocked(target, wsHash, &st); err != nil {
			return err
		}
		ownerToken = tok
		claimedGen = st.PendingGeneration
		claimed = true
		state = CloneAutoReviewWorkspaceState(&st)
		return nil
	})
	if err != nil {
		return "", 0, false, nil, err
	}
	return ownerToken, claimedGen, claimed, state, nil
}

// RenewClaimForInlineFollowUp advances an active claim owned by ownerToken to the newer
// PendingGeneration under <wsHash>.lock when edits arrived during the prior pass (F-005).
func (s *AutoReviewStore) RenewClaimForInlineFollowUp(
	wsHash, ownerToken, snapshotID string,
	ttl time.Duration,
	now time.Time,
) (nextGen uint64, ok bool, err error) {
	target, err := s.StatePath(wsHash)
	if err != nil {
		return 0, false, err
	}
	ownerToken = strings.TrimSpace(ownerToken)
	if ownerToken == "" {
		return 0, false, nil
	}
	if ttl <= 0 {
		ttl = DefaultAutoReviewClaimTTL
	}
	nowUTC := s.resolveNow(now)
	snapshotID = strings.TrimSpace(snapshotID)

	err = s.withWriteLock(wsHash, target, s.stateLockPath(wsHash), writeLockOpts{
		requireExisting: true,
		ignoreMissing:   true,
		fastPathMissing: true,
	}, func() error {
		raw, rerr := readFileNoSymlink(target, "auto-review state")
		if rerr != nil {
			if errors.Is(rerr, os.ErrNotExist) {
				return nil
			}
			return rerr
		}
		st, derr := decodeAutoReviewState(raw, wsHash)
		if derr != nil {
			return derr
		}
		if st.ActiveClaim == nil || !verifyDigestHex(ownerToken, st.ActiveClaim.OwnerToken) {
			return nil
		}
		if st.PendingGeneration <= st.ActiveClaim.Generation {
			return nil
		}

		st.ActiveClaim.Generation = st.PendingGeneration
		if snapshotID != "" {
			st.ActiveClaim.SnapshotID = snapshotID
		} else if st.PendingSnapshotID != "" {
			st.ActiveClaim.SnapshotID = st.PendingSnapshotID
		}
		st.ActiveClaim.ExpiresAt = nowUTC.Add(ttl)
		if st.PendingHostClientName != "" {
			if !strings.EqualFold(st.ActiveClaim.HostClientName, st.PendingHostClientName) && st.PendingCallerFamily == "" {
				st.ActiveClaim.CallerFamily = ""
			}
			st.ActiveClaim.HostClientName = st.PendingHostClientName
		}
		if st.PendingCallerFamily != "" {
			st.ActiveClaim.CallerFamily = st.PendingCallerFamily
		}
		if st.PendingGeneration > st.LastAttemptedGeneration {
			st.LastAttemptedGeneration = st.PendingGeneration
		}
		st.UpdatedAt = nowUTC

		if err := persistAutoReviewStateLocked(target, wsHash, &st); err != nil {
			return err
		}
		nextGen = st.PendingGeneration
		ok = true
		return nil
	})
	if err != nil {
		return 0, false, err
	}
	return nextGen, ok, nil
}

// VerifyClaimOwnership performs a read-only artifact-free ownership check returning true
// iff ActiveClaim matches ownerToken and has not expired at now (used by BeforeSend before
// billable provider sends, F-005).
func (s *AutoReviewStore) VerifyClaimOwnership(wsHash, ownerToken string, now time.Time) (bool, error) {
	if _, err := s.StatePath(wsHash); err != nil {
		return false, err
	}
	ownerToken = strings.TrimSpace(ownerToken)
	if ownerToken == "" {
		return false, nil
	}
	nowUTC := s.resolveNow(now)

	state, err := s.LoadStateArtifactFree(wsHash)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if state.ActiveClaim == nil {
		return false, nil
	}
	if !verifyDigestHex(ownerToken, state.ActiveClaim.OwnerToken) {
		return false, nil
	}
	return nowUTC.Before(state.ActiveClaim.ExpiresAt), nil
}

// CompleteClaim persists a digest-verified AutoReviewReport under <wsHash>.lock.
// It fails closed with ErrAutoReviewOwnershipLost if ActiveClaim is absent or owned by
// another token. The ActiveClaim is kept intact so the caller may run an inline follow-up
// (when needsInlineFollowUp is true) and then call ReleaseClaim.
func (s *AutoReviewStore) CompleteClaim(
	wsHash, ownerToken string,
	report *types.AutoReviewReport,
	now time.Time,
) (needsInlineFollowUp bool, nextGen uint64, err error) {
	target, err := s.StatePath(wsHash)
	if err != nil {
		return false, 0, err
	}
	ownerToken = strings.TrimSpace(ownerToken)
	if ownerToken == "" {
		return false, 0, fmt.Errorf("%w: owner_token is required", ErrAutoReviewOwnershipLost)
	}
	if report == nil {
		return false, 0, errors.New("auto-review report is required")
	}
	nowUTC := s.resolveNow(now)

	err = s.withWriteLock(wsHash, target, s.stateLockPath(wsHash), writeLockOpts{
		requireExisting: true,
		fastPathMissing: true,
	}, func() error {
		raw, rerr := readFileNoSymlink(target, "auto-review state")
		if rerr != nil {
			return rerr
		}
		st, derr := decodeAutoReviewState(raw, wsHash)
		if derr != nil {
			return derr
		}
		if st.ActiveClaim == nil || !verifyDigestHex(ownerToken, st.ActiveClaim.OwnerToken) {
			return fmt.Errorf("%w: workspace %s claim is not owned by caller", ErrAutoReviewOwnershipLost, wsHash)
		}

		cp := types.CloneAutoReviewReport(report)
		cp.SchemaVersion = types.AutoReviewSchemaVersion
		cp.WorkspaceHash = strings.TrimSpace(cp.WorkspaceHash)
		if cp.WorkspaceHash == "" {
			cp.WorkspaceHash = wsHash
		} else if cp.WorkspaceHash != wsHash {
			return fmt.Errorf("auto-review report workspace_hash %q does not match %q", cp.WorkspaceHash, wsHash)
		}
		cp.WorkspacePath = strings.TrimSpace(cp.WorkspacePath)
		if cp.WorkspacePath == "" {
			cp.WorkspacePath = st.WorkspacePath
		}
		cp.ReviewID = strings.TrimSpace(cp.ReviewID)
		if cp.ReviewID == "" {
			id, idErr := mintScopedRecordID("arev_")
			if idErr != nil {
				return idErr
			}
			cp.ReviewID = id
		}
		cp.SnapshotID = strings.TrimSpace(cp.SnapshotID)
		if cp.SnapshotID == "" {
			cp.SnapshotID = st.ActiveClaim.SnapshotID
		}
		if cp.Generation == 0 {
			cp.Generation = st.ActiveClaim.Generation
		}
		if cp.CreatedAt.IsZero() {
			cp.CreatedAt = nowUTC
		} else {
			cp.CreatedAt = normalizeUTCTime(cp.CreatedAt)
		}
		if cp.DeliveredAt != nil {
			dt := normalizeUTCTime(*cp.DeliveredAt)
			cp.DeliveredAt = &dt
		}

		digest := ComputeAutoReviewReportDigest(cp)
		if digest == "" {
			return errors.New("compute auto-review report digest failed")
		}
		cp.RecordDigest = digest
		cp.DigestVerified = VerifyAutoReviewReportDigest(cp)

		st.LatestReview = cp
		if st.ActiveClaim.Generation > st.CompletedGeneration {
			st.CompletedGeneration = st.ActiveClaim.Generation
		}
		st.QueuedBusy = false
		st.UpdatedAt = nowUTC

		if err := persistAutoReviewStateLocked(target, wsHash, &st); err != nil {
			return err
		}
		if st.PendingGeneration > st.ActiveClaim.Generation {
			needsInlineFollowUp = true
			nextGen = st.PendingGeneration
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, 0, fmt.Errorf("%w: workspace %s state not found", ErrAutoReviewOwnershipLost, wsHash)
		}
		return false, 0, err
	}
	return needsInlineFollowUp, nextGen, nil
}

// ReleaseClaim clears ActiveClaim under <wsHash>.lock ONLY if owned by ownerToken.
// When markQueuedBusy is true (e.g., global concurrency slots were full), it marks
// QueuedBusy=true and rolls back LastAttemptedGeneration for the unstarted claimed
// generation (never below CompletedGeneration) so the next slot release drains it (F-005).
func (s *AutoReviewStore) ReleaseClaim(wsHash, ownerToken string, markQueuedBusy bool, now time.Time) error {
	target, err := s.StatePath(wsHash)
	if err != nil {
		return err
	}
	ownerToken = strings.TrimSpace(ownerToken)
	if ownerToken == "" {
		return nil
	}
	nowUTC := s.resolveNow(now)

	return s.withWriteLock(wsHash, target, s.stateLockPath(wsHash), writeLockOpts{
		requireExisting: true,
		ignoreMissing:   true,
		fastPathMissing: true,
	}, func() error {
		raw, rerr := readFileNoSymlink(target, "auto-review state")
		if rerr != nil {
			if errors.Is(rerr, os.ErrNotExist) {
				return nil
			}
			return rerr
		}
		st, derr := decodeAutoReviewState(raw, wsHash)
		if derr != nil {
			return derr
		}
		if st.ActiveClaim == nil || !verifyDigestHex(ownerToken, st.ActiveClaim.OwnerToken) {
			return nil
		}

		claimedGen := st.ActiveClaim.Generation
		st.ActiveClaim = nil
		if markQueuedBusy {
			st.QueuedBusy = true
			if claimedGen > 0 && st.LastAttemptedGeneration >= claimedGen {
				rolled := claimedGen - 1
				if rolled < st.CompletedGeneration {
					rolled = st.CompletedGeneration
				}
				st.LastAttemptedGeneration = rolled
			}
		}
		st.UpdatedAt = nowUTC

		return persistAutoReviewStateLocked(target, wsHash, &st)
	})
}

// AcquireGlobalSlot acquires a bounded global concurrency slot under _slots.lock
// (never nested with <wsHash>.lock). Stale slots whose PID is dead or whose ExpiresAt
// has elapsed are reaped first. Re-acquiring with the same (wsHash, ownerToken) is idempotent.
func (s *AutoReviewStore) AcquireGlobalSlot(
	wsHash, wsPath, ownerToken string,
	pid int,
	ttl time.Duration,
	maxSlots int,
	now time.Time,
) (acquired bool, reaped int, err error) {
	slotsTarget, err := s.SlotsPath()
	if err != nil {
		return false, 0, err
	}
	if err := validateAutoReviewWorkspaceHash(wsHash); err != nil {
		return false, 0, err
	}
	ownerToken = strings.TrimSpace(ownerToken)
	if ownerToken == "" {
		return false, 0, errors.New("auto-review slot owner_token is required")
	}
	if pid == 0 {
		pid = s.getPID()
	}
	if pid <= 0 {
		return false, 0, errors.New("auto-review slot pid must be positive")
	}
	if ttl <= 0 {
		ttl = DefaultAutoReviewClaimTTL
	}
	nowUTC := s.resolveNow(now)
	wsPath = strings.TrimSpace(wsPath)

	err = s.withWriteLock(autoReviewSlotsFileKey, slotsTarget, s.slotsLockPath(), writeLockOpts{
		fileLabel: "auto-review global slots",
	}, func() error {
		slots := AutoReviewGlobalSlots{
			SchemaVersion: AutoReviewSlotsSchemaVersion,
		}
		raw, rerr := readFileNoSymlink(slotsTarget, "auto-review global slots")
		if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return rerr
		}
		if rerr == nil {
			decoded, derr := decodeAutoReviewSlots(raw)
			if derr != nil {
				return derr
			}
			slots = decoded
		}

		active := make([]AutoReviewSlotEntry, 0, len(slots.Slots)+1)
		alreadyIdx := -1
		for _, entry := range slots.Slots {
			if !s.isAutoReviewPIDAlive(entry.PID) || !nowUTC.Before(entry.ExpiresAt) {
				reaped++
				continue
			}
			if entry.WorkspaceHash == wsHash && verifyDigestHex(ownerToken, entry.OwnerToken) {
				alreadyIdx = len(active)
			}
			active = append(active, entry)
		}

		switch {
		case alreadyIdx >= 0:
			if wsPath != "" {
				active[alreadyIdx].WorkspacePath = wsPath
			}
			active[alreadyIdx].PID = pid
			active[alreadyIdx].ExpiresAt = nowUTC.Add(ttl)
			acquired = true
		case maxSlots > 0 && len(active) < maxSlots:
			active = append(active, AutoReviewSlotEntry{
				WorkspaceHash: wsHash,
				WorkspacePath: wsPath,
				OwnerToken:    ownerToken,
				PID:           pid,
				AcquiredAt:    nowUTC,
				ExpiresAt:     nowUTC.Add(ttl),
			})
			acquired = true
		}

		if acquired || reaped > 0 {
			slots.SchemaVersion = AutoReviewSlotsSchemaVersion
			slots.Slots = active
			slots.UpdatedAt = nowUTC
			if err := persistAutoReviewSlotsLocked(slotsTarget, &slots); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return false, 0, err
	}
	return acquired, reaped, nil
}

// ReleaseGlobalSlot removes the matching (wsHash, ownerToken) entry under _slots.lock
// (never nested with <wsHash>.lock). Missing _slots.json is a no-op creating zero files.
func (s *AutoReviewStore) ReleaseGlobalSlot(wsHash, ownerToken string) error {
	slotsTarget, err := s.SlotsPath()
	if err != nil {
		return err
	}
	if err := validateAutoReviewWorkspaceHash(wsHash); err != nil {
		return err
	}
	ownerToken = strings.TrimSpace(ownerToken)
	if ownerToken == "" {
		return nil
	}

	return s.withWriteLock(autoReviewSlotsFileKey, slotsTarget, s.slotsLockPath(), writeLockOpts{
		fileLabel:       "auto-review global slots",
		requireExisting: true,
		ignoreMissing:   true,
		fastPathMissing: true,
	}, func() error {
		raw, rerr := readFileNoSymlink(slotsTarget, "auto-review global slots")
		if rerr != nil {
			if errors.Is(rerr, os.ErrNotExist) {
				return nil
			}
			return rerr
		}
		slots, derr := decodeAutoReviewSlots(raw)
		if derr != nil {
			return derr
		}

		kept := make([]AutoReviewSlotEntry, 0, len(slots.Slots))
		removed := false
		for _, entry := range slots.Slots {
			if entry.WorkspaceHash == wsHash && verifyDigestHex(ownerToken, entry.OwnerToken) {
				removed = true
				continue
			}
			kept = append(kept, entry)
		}
		if !removed {
			return nil
		}
		slots.SchemaVersion = AutoReviewSlotsSchemaVersion
		slots.Slots = kept
		slots.UpdatedAt = s.nowUTC().Round(0)
		return persistAutoReviewSlotsLocked(slotsTarget, &slots)
	})
}

// FindNextPendingWorkspace performs an artifact-free scan of <sessionsDir>/auto_review/*.json
// (excluding _slots.json) for uncompleted workspace work where no live unexpired claim holds
// the workspace and either:
//   - QueuedBusy is true (deferred because global slots were full),
//   - an unfinished generation (PendingGeneration > CompletedGeneration) still carries a stale
//     or dead-PID ActiveClaim that was never released or completed (F-002), or
//   - PendingGeneration > CompletedGeneration && PendingGeneration > LastAttemptedGeneration.
//
// Explicitly released failed attempts (ActiveClaim == nil, !QueuedBusy, LastAttemptedGeneration >= PendingGeneration)
// remain ineligible to preserve loop prevention. Returns the oldest LastEditAt workspace first
// for non-stranding successor wakeup (F-005).
func (s *AutoReviewStore) FindNextPendingWorkspace(now time.Time) (*PendingWorkspaceWork, error) {
	if err := s.requireInit(); err != nil {
		return nil, err
	}
	if err := checkExistingNoSymlinkDir(s.dir, autoReviewSubdir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read auto_review dir %s: %w", s.dir, err)
	}
	nowUTC := s.resolveNow(now)

	var wsHashes []string
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		wsHash := strings.TrimSuffix(name, ".json")
		if validateAutoReviewWorkspaceHash(wsHash) != nil {
			continue
		}
		wsHashes = append(wsHashes, wsHash)
	}
	sort.Strings(wsHashes)

	var best *PendingWorkspaceWork
	for _, wsHash := range wsHashes {
		raw, rerr := readFileArtifactFree(filepath.Join(s.dir, wsHash+".json"), "auto-review state")
		if rerr != nil {
			if errors.Is(rerr, os.ErrNotExist) {
				continue
			}
			return nil, rerr
		}
		st, derr := decodeAutoReviewState(raw, wsHash)
		if derr != nil {
			continue
		}
		if s.isClaimLive(st.ActiveClaim, nowUTC) {
			continue
		}
		staleClaimPending := st.ActiveClaim != nil && st.PendingGeneration > st.CompletedGeneration
		hasWork := st.QueuedBusy ||
			staleClaimPending ||
			(st.PendingGeneration > st.CompletedGeneration && st.PendingGeneration > st.LastAttemptedGeneration)
		if !hasWork {
			continue
		}

		cand := &PendingWorkspaceWork{
			WorkspaceHash:         st.WorkspaceHash,
			WorkspacePath:         st.WorkspacePath,
			PendingGeneration:     st.PendingGeneration,
			QueuedBusy:            st.QueuedBusy,
			LastEditAt:            st.LastEditAt,
			PendingHostClientName: st.PendingHostClientName,
			PendingCallerFamily:   st.PendingCallerFamily,
		}
		if best == nil ||
			cand.LastEditAt.Before(best.LastEditAt) ||
			(cand.LastEditAt.Equal(best.LastEditAt) && cand.WorkspaceHash < best.WorkspaceHash) {
			best = cand
		}
	}
	return best, nil
}

func appendDeliveredSnapshotID(history []string, snapshotID string, maxEntries int) []string {
	snapshotID = strings.TrimSpace(snapshotID)
	if snapshotID == "" || maxEntries <= 0 {
		return types.CloneStringSlice(history)
	}
	out := make([]string, 0, len(history)+1)
	for _, id := range history {
		id = strings.TrimSpace(id)
		if id == "" || id == snapshotID {
			continue
		}
		out = append(out, id)
	}
	out = append(out, snapshotID)
	if len(out) > maxEntries {
		out = out[len(out)-maxEntries:]
	}
	return out
}

// MarkAdvisoryDelivered marks LatestReview as delivered when its SnapshotID matches snapshotID
// (without invalidating RecordDigest) and records snapshotID in the deduplicated ring buffer
// DeliveredSnapshotIDs capped at MaxDeliveredSnapshotHistory (16) under <wsHash>.lock (F-018).
func (s *AutoReviewStore) MarkAdvisoryDelivered(wsHash, snapshotID string, now time.Time) error {
	target, err := s.StatePath(wsHash)
	if err != nil {
		return err
	}
	snapshotID = strings.TrimSpace(snapshotID)
	if snapshotID == "" {
		return errors.New("snapshot_id is required")
	}
	nowUTC := s.resolveNow(now)

	return s.withWriteLock(wsHash, target, s.stateLockPath(wsHash), writeLockOpts{}, func() error {
		st, lerr := loadExistingOrNewAutoReviewStateLocked(target, wsHash)
		if lerr != nil {
			return lerr
		}
		st.SchemaVersion = AutoReviewStateSchemaVersion
		st.WorkspaceHash = wsHash
		if st.LatestReview != nil && st.LatestReview.SnapshotID == snapshotID {
			st.LatestReview.DeliveredToHost = true
			deliveredAt := nowUTC
			st.LatestReview.DeliveredAt = &deliveredAt
		}
		st.DeliveredSnapshotIDs = appendDeliveredSnapshotID(st.DeliveredSnapshotIDs, snapshotID, MaxDeliveredSnapshotHistory)
		st.UpdatedAt = nowUTC

		return persistAutoReviewStateLocked(target, wsHash, &st)
	})
}

// HasDeliveredSnapshot reports whether snapshotID is recorded in state.DeliveredSnapshotIDs (F-018).
func HasDeliveredSnapshot(state *AutoReviewWorkspaceState, snapshotID string) bool {
	snapshotID = strings.TrimSpace(snapshotID)
	if state == nil || snapshotID == "" {
		return false
	}
	for _, id := range state.DeliveredSnapshotIDs {
		if id == snapshotID {
			return true
		}
	}
	return false
}

// HasDeliveredSnapshot reports whether snapshotID is recorded in state.DeliveredSnapshotIDs (F-018).
func (s *AutoReviewStore) HasDeliveredSnapshot(state *AutoReviewWorkspaceState, snapshotID string) bool {
	return HasDeliveredSnapshot(state, snapshotID)
}

// LoadStateArtifactFree reads <sessionsDir>/auto_review/<wsHash>.json strictly read-only
// without creating any directories or .lock files, refuses symlinks, verifies RecordDigest
// on LatestReview (updating DigestVerified), and returns os.ErrNotExist if absent.
func (s *AutoReviewStore) LoadStateArtifactFree(wsHash string) (*AutoReviewWorkspaceState, error) {
	target, err := s.StatePath(wsHash)
	if err != nil {
		return nil, err
	}
	if err := checkExistingNoSymlinkDir(s.dir, autoReviewSubdir); err != nil {
		return nil, err
	}
	raw, err := readFileArtifactFree(target, "auto-review state")
	if err != nil {
		return nil, err
	}
	st, err := decodeAutoReviewState(raw, wsHash)
	if err != nil {
		return nil, err
	}
	return CloneAutoReviewWorkspaceState(&st), nil
}

// LoadSlotsArtifactFree reads <sessionsDir>/auto_review/_slots.json strictly read-only
// without creating any directories or .lock files, refusing symlinks and returning os.ErrNotExist if absent.
func (s *AutoReviewStore) LoadSlotsArtifactFree() (*AutoReviewGlobalSlots, error) {
	target, err := s.SlotsPath()
	if err != nil {
		return nil, err
	}
	if err := checkExistingNoSymlinkDir(s.dir, autoReviewSubdir); err != nil {
		return nil, err
	}
	raw, err := readFileArtifactFree(target, "auto-review global slots")
	if err != nil {
		return nil, err
	}
	slots, err := decodeAutoReviewSlots(raw)
	if err != nil {
		return nil, err
	}
	cp := slots
	if slots.Slots != nil {
		cp.Slots = make([]AutoReviewSlotEntry, len(slots.Slots))
		copy(cp.Slots, slots.Slots)
	}
	return &cp, nil
}
