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

	"crossverify/internal/persistence"
)

const (
	// StartActionCreate indicates the caller owns creating the new session for AuditID/AttemptID.
	StartActionCreate = "create"
	// StartActionReplay indicates an already-committed (or healed) session should be replayed.
	StartActionReplay = "replay"

	// DefaultStartLeaseTTL is used when a caller passes a non-positive leaseTTL to ClaimOrReplayStart.
	DefaultStartLeaseTTL = 30 * time.Second
	// MaxIdempotencyEntries is the FIFO capacity bound for the start idempotency ledger.
	MaxIdempotencyEntries = 4096
	// IdempotencyEntryTTL is the maximum retention age for non-active idempotency ledger entries.
	IdempotencyEntryTTL = 7 * 24 * time.Hour
)

var (
	// ErrIdempotencyConflict is returned when an existing scopeKey has a different RequestFingerprint.
	ErrIdempotencyConflict = errors.New("idempotency key conflict: request fingerprint mismatch")
	// ErrIdempotencyInProgress is returned when another live owner holds an unexpired PENDING lease.
	ErrIdempotencyInProgress = errors.New("idempotency key claim is currently in progress")
)

// StartClaimOutcome describes the result of ClaimOrReplayStart / ExecuteStartIntent.
type StartClaimOutcome struct {
	Action    string
	AuditID   string
	AttemptID string
	Entry     persistence.IdempotencyEntry
}

// StartIntentParams configures an atomic Claim -> SaveNew -> Commit/Reconcile start flow
// under the global idempotency.lock -> audit.lock lock ordering.
type StartIntentParams struct {
	ScopeKey      string
	Fingerprint   string
	LeaseTTL      time.Duration
	Alloc         func() (auditID, attemptID string, err error)
	SessionExists func(auditID string) bool
	// CreateSession should persist the new session atomically via Store.SaveNew.
	CreateSession func(auditID, attemptID string) error
}

// StartIntentTx exposes locked ledger operations within IdempotencyStore.WithStartIntentLock.
// Callers must NOT call top-level IdempotencyStore methods from inside WithStartIntentLock.
type StartIntentTx struct {
	store  *IdempotencyStore
	active bool
}

// IdempotencyStore manages <sessionsDir>/idempotency/ledger.json and ledger.lock for the
// recoverable two-step verify_start intent protocol (F-009).
type IdempotencyStore struct {
	dir        string
	locks      *KeyedMutex
	now        func() time.Time
	pidAlive   func(int) bool
	currentPID func() int
}

// NewIdempotencyStore creates an IdempotencyStore rooted at <sessionsDir>/idempotency.
func NewIdempotencyStore(sessionsDir string) *IdempotencyStore {
	if strings.TrimSpace(sessionsDir) == "" {
		sessionsDir = DefaultSessionsDir()
	}
	return &IdempotencyStore{
		dir:        filepath.Join(sessionsDir, "idempotency"),
		locks:      NewKeyedMutex(),
		now:        func() time.Time { return time.Now().UTC() },
		pidAlive:   isProcessAlive,
		currentPID: os.Getpid,
	}
}

func (s *IdempotencyStore) nowUTC() time.Time {
	if s != nil && s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

func (s *IdempotencyStore) isAlive(pid int) bool {
	if s != nil && s.pidAlive != nil {
		return s.pidAlive(pid)
	}
	return isProcessAlive(pid)
}

func (s *IdempotencyStore) getPID() int {
	if s != nil && s.currentPID != nil {
		return s.currentPID()
	}
	return os.Getpid()
}

// ActiveLockCount returns the number of currently active in-process lock entries.
func (s *IdempotencyStore) ActiveLockCount() int {
	if s == nil || s.locks == nil {
		return 0
	}
	return s.locks.Len()
}

// Path returns the path to <sessionsDir>/idempotency/ledger.json.
func (s *IdempotencyStore) Path() string {
	if s == nil {
		return ""
	}
	return filepath.Join(s.dir, "ledger.json")
}

func (s *IdempotencyStore) lockPath() string {
	return filepath.Join(s.dir, "ledger.lock")
}

func (s *IdempotencyStore) withWriteLock(fn func() error) error {
	if s == nil || s.locks == nil {
		return errors.New("idempotency store is not initialized")
	}
	unlock := s.locks.Lock("ledger")
	defer unlock()

	if err := checkNoSymlinkDir(s.dir, "idempotency"); err != nil {
		return err
	}
	target := s.Path()
	if err := lstatNoSymlink(target, "idempotency ledger"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return fmt.Errorf("create idempotency dir %s: %w", s.dir, err)
	}

	fl, err := acquireFileLock(s.lockPath())
	if err != nil {
		return err
	}
	defer func() {
		_ = fl.Unlock()
	}()

	return fn()
}

func decodeIdempotencyLedger(raw []byte) (*persistence.IdempotencyLedger, error) {
	var ledger persistence.IdempotencyLedger
	if err := json.Unmarshal(raw, &ledger); err != nil {
		return nil, fmt.Errorf("parse idempotency ledger: %w", err)
	}
	if ledger.SchemaVersion != persistence.CurrentIdempotencySchemaVersion {
		return nil, fmt.Errorf("unsupported idempotency ledger schema_version %d (current=%d)",
			ledger.SchemaVersion, persistence.CurrentIdempotencySchemaVersion)
	}
	if ledger.Entries == nil {
		ledger.Entries = map[string]persistence.IdempotencyEntry{}
	}
	return &ledger, nil
}

func (s *IdempotencyStore) loadLedgerLocked() (*persistence.IdempotencyLedger, error) {
	raw, err := readFileNoSymlink(s.Path(), "idempotency ledger")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &persistence.IdempotencyLedger{
				SchemaVersion: persistence.CurrentIdempotencySchemaVersion,
				Entries:       map[string]persistence.IdempotencyEntry{},
			}, nil
		}
		return nil, err
	}
	return decodeIdempotencyLedger(raw)
}

func (s *IdempotencyStore) saveLedgerLocked(ledger *persistence.IdempotencyLedger, now time.Time) error {
	if ledger == nil {
		return errors.New("idempotency ledger is nil")
	}
	if ledger.SchemaVersion != persistence.CurrentIdempotencySchemaVersion {
		return fmt.Errorf("unsupported idempotency ledger schema_version %d (current=%d)",
			ledger.SchemaVersion, persistence.CurrentIdempotencySchemaVersion)
	}
	if ledger.Entries == nil {
		ledger.Entries = map[string]persistence.IdempotencyEntry{}
	}
	ledger.UpdatedAt = now
	data, err := json.MarshalIndent(ledger, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal idempotency ledger: %w", err)
	}
	return writeAtomicFile(s.Path(), data)
}

// Load reads and validates <sessionsDir>/idempotency/ledger.json under a shared lock.
// Returns os.ErrNotExist when no ledger file exists yet without creating lock files.
func (s *IdempotencyStore) Load() (*persistence.IdempotencyLedger, error) {
	if s == nil || s.locks == nil {
		return nil, errors.New("idempotency store is not initialized")
	}
	unlock := s.locks.Lock("ledger")
	defer unlock()

	if err := checkNoSymlinkDir(s.dir, "idempotency"); err != nil {
		return nil, err
	}
	target := s.Path()
	if err := lstatNoSymlink(target, "idempotency ledger"); err != nil {
		return nil, err
	}

	fl, err := acquireFileLockReadOnly(s.lockPath())
	if err != nil {
		return nil, err
	}
	if fl != nil {
		defer func() {
			_ = fl.Unlock()
		}()
	}

	raw, err := readFileNoSymlink(target, "idempotency ledger")
	if err != nil {
		return nil, err
	}
	return decodeIdempotencyLedger(raw)
}

func (s *IdempotencyStore) isActivePending(e persistence.IdempotencyEntry, now time.Time) bool {
	if e.Status != persistence.IdempotencyPending {
		return false
	}
	return s.isAlive(e.OwnerPID) && !now.After(e.LeaseExpiresAt)
}

func entryTimestamp(e persistence.IdempotencyEntry) time.Time {
	if !e.UpdatedAt.IsZero() {
		return e.UpdatedAt
	}
	return e.CreatedAt
}

func entryCreatedTimestamp(e persistence.IdempotencyEntry) time.Time {
	if !e.CreatedAt.IsZero() {
		return e.CreatedAt
	}
	return e.UpdatedAt
}

// evictLedgerEntries removes non-active entries older than IdempotencyEntryTTL and trims
// excess entries beyond maxEntries in FIFO order (oldest first), always preserving active
// PENDING entries and protectKey.
func (s *IdempotencyStore) evictLedgerEntries(ledger *persistence.IdempotencyLedger, now time.Time, maxEntries int, protectKey string) int {
	if ledger == nil || len(ledger.Entries) == 0 {
		return 0
	}
	evicted := 0
	cutoff := now.Add(-IdempotencyEntryTTL)

	for k, e := range ledger.Entries {
		if k == protectKey || s.isActivePending(e, now) {
			continue
		}
		ts := entryTimestamp(e)
		if !ts.IsZero() && ts.Before(cutoff) {
			delete(ledger.Entries, k)
			evicted++
		}
	}

	if maxEntries > 0 && len(ledger.Entries) > maxEntries {
		type candidate struct {
			key       string
			isPending bool
			createdAt time.Time
			updatedAt time.Time
		}
		cands := make([]candidate, 0, len(ledger.Entries))
		for k, e := range ledger.Entries {
			if k == protectKey || s.isActivePending(e, now) {
				continue
			}
			cands = append(cands, candidate{
				key:       k,
				isPending: e.Status == persistence.IdempotencyPending,
				createdAt: entryCreatedTimestamp(e),
				updatedAt: e.UpdatedAt,
			})
		}
		// Evict COMMITTED before non-active PENDING, oldest CreatedAt first (FIFO),
		// with deterministic UpdatedAt and key tie-breakers.
		sort.Slice(cands, func(i, j int) bool {
			if cands[i].isPending != cands[j].isPending {
				return !cands[i].isPending
			}
			if !cands[i].createdAt.Equal(cands[j].createdAt) {
				return cands[i].createdAt.Before(cands[j].createdAt)
			}
			if !cands[i].updatedAt.Equal(cands[j].updatedAt) {
				return cands[i].updatedAt.Before(cands[j].updatedAt)
			}
			return cands[i].key < cands[j].key
		})
		excess := len(ledger.Entries) - maxEntries
		if excess > len(cands) {
			excess = len(cands)
		}
		for i := 0; i < excess; i++ {
			delete(ledger.Entries, cands[i].key)
			evicted++
		}
	}

	return evicted
}

func (s *IdempotencyStore) claimOrReplayStartLocked(
	scopeKey, fingerprint string,
	leaseTTL time.Duration,
	alloc func() (auditID, attemptID string, err error),
	sessionExists func(auditID string) bool,
) (StartClaimOutcome, error) {
	scopeKey = strings.TrimSpace(scopeKey)
	if scopeKey == "" {
		return StartClaimOutcome{}, errors.New("idempotency scope_key is required")
	}
	fingerprint = strings.TrimSpace(fingerprint)
	if fingerprint == "" {
		return StartClaimOutcome{}, errors.New("idempotency request fingerprint is required")
	}
	if alloc == nil {
		return StartClaimOutcome{}, errors.New("alloc callback is nil")
	}
	if sessionExists == nil {
		return StartClaimOutcome{}, errors.New("sessionExists callback is nil")
	}
	if leaseTTL <= 0 {
		leaseTTL = DefaultStartLeaseTTL
	}

	now := s.nowUTC()
	ledger, err := s.loadLedgerLocked()
	if err != nil {
		return StartClaimOutcome{}, err
	}
	evicted := s.evictLedgerEntries(ledger, now, MaxIdempotencyEntries, "")

	if entry, exists := ledger.Entries[scopeKey]; exists {
		if entry.RequestFingerprint != fingerprint {
			return StartClaimOutcome{}, fmt.Errorf("%w: scope %q", ErrIdempotencyConflict, scopeKey)
		}
		switch entry.Status {
		case persistence.IdempotencyCommitted:
			if evicted > 0 {
				if err := s.saveLedgerLocked(ledger, now); err != nil {
					return StartClaimOutcome{}, err
				}
			}
			return StartClaimOutcome{
				Action:    StartActionReplay,
				AuditID:   entry.AuditID,
				AttemptID: entry.AttemptID,
				Entry:     entry,
			}, nil

		case persistence.IdempotencyPending:
			if sessionExists(entry.AuditID) {
				entry.Status = persistence.IdempotencyCommitted
				entry.UpdatedAt = now
				ledger.Entries[scopeKey] = entry
				if err := s.saveLedgerLocked(ledger, now); err != nil {
					return StartClaimOutcome{}, err
				}
				return StartClaimOutcome{
					Action:    StartActionReplay,
					AuditID:   entry.AuditID,
					AttemptID: entry.AttemptID,
					Entry:     entry,
				}, nil
			}
			if !s.isAlive(entry.OwnerPID) || now.After(entry.LeaseExpiresAt) {
				entry.OwnerPID = s.getPID()
				entry.LeaseExpiresAt = now.Add(leaseTTL)
				entry.UpdatedAt = now
				ledger.Entries[scopeKey] = entry
				if err := s.saveLedgerLocked(ledger, now); err != nil {
					return StartClaimOutcome{}, err
				}
				return StartClaimOutcome{
					Action:    StartActionCreate,
					AuditID:   entry.AuditID,
					AttemptID: entry.AttemptID,
					Entry:     entry,
				}, nil
			}
			return StartClaimOutcome{}, fmt.Errorf("%w: scope %q owned by pid %d until %s",
				ErrIdempotencyInProgress, scopeKey, entry.OwnerPID, entry.LeaseExpiresAt.Format(time.RFC3339))

		default:
			return StartClaimOutcome{}, fmt.Errorf("invalid idempotency status %q for scope %q", entry.Status, scopeKey)
		}
	}

	auditID, attemptID, err := alloc()
	if err != nil {
		return StartClaimOutcome{}, err
	}
	if err := validateID(auditID); err != nil {
		return StartClaimOutcome{}, fmt.Errorf("allocated audit_id invalid: %w", err)
	}

	entry := persistence.IdempotencyEntry{
		ScopeKey:           scopeKey,
		RequestFingerprint: fingerprint,
		Status:             persistence.IdempotencyPending,
		AuditID:            auditID,
		AttemptID:          attemptID,
		OwnerPID:           s.getPID(),
		LeaseExpiresAt:     now.Add(leaseTTL),
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	ledger.Entries[scopeKey] = entry
	s.evictLedgerEntries(ledger, now, MaxIdempotencyEntries, scopeKey)
	if err := s.saveLedgerLocked(ledger, now); err != nil {
		return StartClaimOutcome{}, err
	}
	return StartClaimOutcome{
		Action:    StartActionCreate,
		AuditID:   entry.AuditID,
		AttemptID: entry.AttemptID,
		Entry:     entry,
	}, nil
}

func (s *IdempotencyStore) commitStartLocked(scopeKey, fingerprint, auditID string) (persistence.IdempotencyEntry, error) {
	scopeKey = strings.TrimSpace(scopeKey)
	if scopeKey == "" {
		return persistence.IdempotencyEntry{}, errors.New("idempotency scope_key is required")
	}
	fingerprint = strings.TrimSpace(fingerprint)
	if fingerprint == "" {
		return persistence.IdempotencyEntry{}, errors.New("idempotency request fingerprint is required")
	}
	if err := validateID(auditID); err != nil {
		return persistence.IdempotencyEntry{}, err
	}

	now := s.nowUTC()
	ledger, err := s.loadLedgerLocked()
	if err != nil {
		return persistence.IdempotencyEntry{}, err
	}
	entry, exists := ledger.Entries[scopeKey]
	if !exists {
		return persistence.IdempotencyEntry{}, fmt.Errorf("idempotency scope %q not found: %w", scopeKey, os.ErrNotExist)
	}
	if entry.RequestFingerprint != fingerprint {
		return persistence.IdempotencyEntry{}, fmt.Errorf("%w: scope %q", ErrIdempotencyConflict, scopeKey)
	}
	if entry.AuditID != auditID {
		return persistence.IdempotencyEntry{}, fmt.Errorf("idempotency commit audit_id mismatch for scope %q: got %q, want %q",
			scopeKey, auditID, entry.AuditID)
	}
	if entry.Status == persistence.IdempotencyCommitted {
		return entry, nil
	}
	if entry.Status != persistence.IdempotencyPending {
		return persistence.IdempotencyEntry{}, fmt.Errorf("invalid idempotency status %q for scope %q", entry.Status, scopeKey)
	}

	entry.Status = persistence.IdempotencyCommitted
	entry.UpdatedAt = now
	ledger.Entries[scopeKey] = entry
	if err := s.saveLedgerLocked(ledger, now); err != nil {
		return persistence.IdempotencyEntry{}, err
	}
	return entry, nil
}

func (s *IdempotencyStore) reconcileStartWriteErrorLocked(
	scopeKey, auditID string,
	sessionExists func(auditID string) bool,
) (bool, persistence.IdempotencyEntry, error) {
	scopeKey = strings.TrimSpace(scopeKey)
	if scopeKey == "" {
		return false, persistence.IdempotencyEntry{}, errors.New("idempotency scope_key is required")
	}
	if err := validateID(auditID); err != nil {
		return false, persistence.IdempotencyEntry{}, err
	}
	if sessionExists == nil {
		return false, persistence.IdempotencyEntry{}, errors.New("sessionExists callback is nil")
	}

	now := s.nowUTC()
	ledger, err := s.loadLedgerLocked()
	if err != nil {
		return false, persistence.IdempotencyEntry{}, err
	}
	entry, exists := ledger.Entries[scopeKey]
	if !exists {
		return false, persistence.IdempotencyEntry{}, nil
	}
	if entry.AuditID != auditID {
		return entry.Status == persistence.IdempotencyCommitted, entry,
			fmt.Errorf("idempotency reconcile audit_id mismatch for scope %q: got %q, want %q",
				scopeKey, auditID, entry.AuditID)
	}
	if entry.Status == persistence.IdempotencyCommitted {
		return true, entry, nil
	}
	if entry.Status != persistence.IdempotencyPending {
		return false, entry, fmt.Errorf("invalid idempotency status %q for scope %q", entry.Status, scopeKey)
	}

	if sessionExists(auditID) {
		entry.Status = persistence.IdempotencyCommitted
		entry.UpdatedAt = now
		ledger.Entries[scopeKey] = entry
		if err := s.saveLedgerLocked(ledger, now); err != nil {
			return false, persistence.IdempotencyEntry{}, err
		}
		return true, entry, nil
	}

	delete(ledger.Entries, scopeKey)
	if err := s.saveLedgerLocked(ledger, now); err != nil {
		return false, persistence.IdempotencyEntry{}, err
	}
	return false, persistence.IdempotencyEntry{}, nil
}

// ClaimOrReplayStart implements step 1 of the recoverable two-step verify_start intent protocol.
// Under idempotency/ledger.lock it loads the ledger, evicts expired/excess entries while preserving
// active PENDING entries, checks fingerprint conflicts, replays COMMITTED entries, heals PENDING
// entries whose session already exists on disk, reclaims stale PENDING entries (dead PID or expired
// lease) reusing the exact same AuditID and AttemptID, or allocates a new PENDING entry.
func (s *IdempotencyStore) ClaimOrReplayStart(
	scopeKey, fingerprint string,
	leaseTTL time.Duration,
	alloc func() (auditID, attemptID string, err error),
	sessionExists func(auditID string) bool,
) (StartClaimOutcome, error) {
	var outcome StartClaimOutcome
	err := s.withWriteLock(func() error {
		var cerr error
		outcome, cerr = s.claimOrReplayStartLocked(scopeKey, fingerprint, leaseTTL, alloc, sessionExists)
		return cerr
	})
	if err != nil {
		return StartClaimOutcome{}, err
	}
	return outcome, nil
}

// CommitStart transitions a claimed PENDING entry to COMMITTED under idempotency/ledger.lock.
func (s *IdempotencyStore) CommitStart(scopeKey, fingerprint, auditID string) error {
	return s.withWriteLock(func() error {
		_, err := s.commitStartLocked(scopeKey, fingerprint, auditID)
		return err
	})
}

// ReconcileStartWriteError resolves a storage error around Store.SaveNew under idempotency/ledger.lock.
// If sessionExists(auditID) is true, the PENDING entry is promoted to COMMITTED and committed=true is returned.
// If sessionExists(auditID) is false, the PENDING entry is deleted immediately so retries never wedge on a live PID.
func (s *IdempotencyStore) ReconcileStartWriteError(
	scopeKey, auditID string,
	sessionExists func(auditID string) bool,
) (committed bool, err error) {
	err = s.withWriteLock(func() error {
		var rerr error
		committed, _, rerr = s.reconcileStartWriteErrorLocked(scopeKey, auditID, sessionExists)
		return rerr
	})
	return committed, err
}

// WithStartIntentLock acquires idempotency/ledger.lock for the duration of fn, passing a
// transaction-scoped StartIntentTx so callers can run Claim -> SaveNew -> Commit/Reconcile
// under a single idempotency.lock -> audit.lock ordering without deadlocking.
func (s *IdempotencyStore) WithStartIntentLock(fn func(tx *StartIntentTx) error) error {
	if s == nil || s.locks == nil {
		return errors.New("idempotency store is not initialized")
	}
	if fn == nil {
		return errors.New("start intent callback is nil")
	}
	return s.withWriteLock(func() error {
		tx := &StartIntentTx{store: s, active: true}
		defer func() {
			tx.active = false
		}()
		return fn(tx)
	})
}

// ClaimOrReplayStart runs ClaimOrReplayStart inside an active WithStartIntentLock transaction.
func (tx *StartIntentTx) ClaimOrReplayStart(
	scopeKey, fingerprint string,
	leaseTTL time.Duration,
	alloc func() (auditID, attemptID string, err error),
	sessionExists func(auditID string) bool,
) (StartClaimOutcome, error) {
	if tx == nil || tx.store == nil || !tx.active {
		return StartClaimOutcome{}, errors.New("start intent transaction is not active")
	}
	return tx.store.claimOrReplayStartLocked(scopeKey, fingerprint, leaseTTL, alloc, sessionExists)
}

// CommitStart runs CommitStart inside an active WithStartIntentLock transaction.
func (tx *StartIntentTx) CommitStart(scopeKey, fingerprint, auditID string) error {
	if tx == nil || tx.store == nil || !tx.active {
		return errors.New("start intent transaction is not active")
	}
	_, err := tx.store.commitStartLocked(scopeKey, fingerprint, auditID)
	return err
}

// ReconcileStartWriteError runs ReconcileStartWriteError inside an active WithStartIntentLock transaction.
func (tx *StartIntentTx) ReconcileStartWriteError(
	scopeKey, auditID string,
	sessionExists func(auditID string) bool,
) (bool, error) {
	if tx == nil || tx.store == nil || !tx.active {
		return false, errors.New("start intent transaction is not active")
	}
	committed, _, err := tx.store.reconcileStartWriteErrorLocked(scopeKey, auditID, sessionExists)
	return committed, err
}

// ExecuteStartIntent runs the complete Claim -> SaveNew -> Commit/Reconcile verify_start flow
// under a single idempotency.lock -> audit.lock lock ordering.
func (s *IdempotencyStore) ExecuteStartIntent(params StartIntentParams) (StartClaimOutcome, error) {
	if params.CreateSession == nil {
		return StartClaimOutcome{}, errors.New("CreateSession callback is nil")
	}
	var result StartClaimOutcome
	err := s.WithStartIntentLock(func(tx *StartIntentTx) error {
		outcome, err := tx.ClaimOrReplayStart(
			params.ScopeKey,
			params.Fingerprint,
			params.LeaseTTL,
			params.Alloc,
			params.SessionExists,
		)
		if err != nil {
			return err
		}
		if outcome.Action == StartActionReplay {
			result = outcome
			return nil
		}

		if createErr := params.CreateSession(outcome.AuditID, outcome.AttemptID); createErr != nil {
			committed, entry, rerr := s.reconcileStartWriteErrorLocked(params.ScopeKey, outcome.AuditID, params.SessionExists)
			if rerr != nil {
				return fmt.Errorf("create session %s failed (%w) and idempotency reconcile failed: %v",
					outcome.AuditID, createErr, rerr)
			}
			if committed {
				result = StartClaimOutcome{
					Action:    StartActionReplay,
					AuditID:   outcome.AuditID,
					AttemptID: outcome.AttemptID,
					Entry:     entry,
				}
				return nil
			}
			return createErr
		}

		committedEntry, err := s.commitStartLocked(params.ScopeKey, params.Fingerprint, outcome.AuditID)
		if err != nil {
			return err
		}
		outcome.Entry = committedEntry
		result = outcome
		return nil
	})
	if err != nil {
		return StartClaimOutcome{}, err
	}
	return result, nil
}
