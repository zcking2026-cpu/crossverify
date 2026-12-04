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
	"crossverify/internal/types"
)

const (
	// MaxCollabAppliedOpIDs bounds the durable AppliedOpIDs receipt map per audit.
	MaxCollabAppliedOpIDs = 256
	// CollabAppliedOpTTL is the maximum retention age for AppliedOpIDs entries.
	CollabAppliedOpTTL = 7 * 24 * time.Hour
)

// ErrRevisionMismatch is returned by CollabStore.UpdateTxCAS when the persisted
// revision differs from expectedRevision.
var ErrRevisionMismatch = errors.New("collab state revision mismatch")

// CollabStore manages durable per-audit sidecar state under <sessionsDir>/collab/.
type CollabStore struct {
	dir   string
	locks *KeyedMutex
	now   func() time.Time
}

// NewCollabStore creates a CollabStore rooted at <sessionsDir>/collab.
func NewCollabStore(sessionsDir string) *CollabStore {
	if strings.TrimSpace(sessionsDir) == "" {
		sessionsDir = DefaultSessionsDir()
	}
	return &CollabStore{
		dir:   filepath.Join(sessionsDir, "collab"),
		locks: NewKeyedMutex(),
		now:   func() time.Time { return time.Now().UTC() },
	}
}

func (c *CollabStore) nowUTC() time.Time {
	if c != nil && c.now != nil {
		return c.now().UTC()
	}
	return time.Now().UTC()
}

// ActiveLockCount returns the number of currently active in-process lock entries.
func (c *CollabStore) ActiveLockCount() int {
	if c == nil || c.locks == nil {
		return 0
	}
	return c.locks.Len()
}

// Path validates auditID against path traversal and returns <sessionsDir>/collab/<auditID>.json.
func (c *CollabStore) Path(auditID string) (string, error) {
	if c == nil {
		return "", errors.New("collab store is not initialized")
	}
	if err := validateID(auditID); err != nil {
		return "", err
	}
	return filepath.Join(c.dir, auditID+".json"), nil
}

func (c *CollabStore) lockPath(auditID string) string {
	return filepath.Join(c.dir, auditID+".lock")
}

func checkNoSymlinkDir(dirPath, label string) error {
	fi, err := os.Lstat(dirPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink %s directory %s", label, dirPath)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s path %s is not a directory", label, dirPath)
	}
	return nil
}

func decodeCollabState(raw []byte, auditID string) (*persistence.CollabState, error) {
	var st persistence.CollabState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("parse collab state %s: %w", auditID, err)
	}
	if st.CollabSchemaVersion != persistence.CurrentCollabSchemaVersion {
		return nil, fmt.Errorf("unsupported collab_schema_version %d (current=%d)",
			st.CollabSchemaVersion, persistence.CurrentCollabSchemaVersion)
	}
	if st.AuditID == "" {
		st.AuditID = auditID
	} else if st.AuditID != auditID {
		return nil, fmt.Errorf("collab state audit_id mismatch: got %q, want %q", st.AuditID, auditID)
	}
	return &st, nil
}

func cloneCostLedgerSnapshot(src types.CostLedgerSnapshot) types.CostLedgerSnapshot {
	dst := src
	if src.Entries != nil {
		dst.Entries = make([]types.CostEntry, len(src.Entries))
		copy(dst.Entries, src.Entries)
	}
	return dst
}

func cloneCollabState(src *persistence.CollabState) *persistence.CollabState {
	if src == nil {
		return nil
	}
	dst := *src
	dst.CostLedger = cloneCostLedgerSnapshot(src.CostLedger)
	if src.RecipientBindings != nil {
		dst.RecipientBindings = make(map[string]types.TranscriptRecipientBinding, len(src.RecipientBindings))
		for k, v := range src.RecipientBindings {
			dst.RecipientBindings[k] = v
		}
	}
	if src.AppliedOpIDs != nil {
		dst.AppliedOpIDs = make(map[string]types.OpReceipt, len(src.AppliedOpIDs))
		for k, v := range src.AppliedOpIDs {
			dst.AppliedOpIDs[k] = v
		}
	}
	return &dst
}

func evictAppliedOpIDs(ops map[string]types.OpReceipt, now time.Time) map[string]types.OpReceipt {
	if len(ops) == 0 {
		return nil
	}
	cutoff := now.Add(-CollabAppliedOpTTL)
	for k, rec := range ops {
		if rec.RecordedAt.IsZero() {
			rec.RecordedAt = now
			ops[k] = rec
			continue
		}
		if rec.RecordedAt.Before(cutoff) {
			delete(ops, k)
		}
	}
	if len(ops) == 0 {
		return nil
	}
	if len(ops) > MaxCollabAppliedOpIDs {
		type opEntry struct {
			key        string
			recordedAt time.Time
		}
		items := make([]opEntry, 0, len(ops))
		for k, rec := range ops {
			items = append(items, opEntry{key: k, recordedAt: rec.RecordedAt})
		}
		// Keep newest entries first; deterministic tie-break on key descending.
		sort.Slice(items, func(i, j int) bool {
			if !items[i].recordedAt.Equal(items[j].recordedAt) {
				return items[i].recordedAt.After(items[j].recordedAt)
			}
			return items[i].key > items[j].key
		})
		for _, drop := range items[MaxCollabAppliedOpIDs:] {
			delete(ops, drop.key)
		}
	}
	return ops
}

// Load reads and validates <sessionsDir>/collab/<auditID>.json under lock.
// Returns os.ErrNotExist if absent without creating orphan directories or lock files.
func (c *CollabStore) Load(auditID string) (*persistence.CollabState, error) {
	if c == nil || c.locks == nil {
		return nil, errors.New("collab store is not initialized")
	}
	target, err := c.Path(auditID)
	if err != nil {
		return nil, err
	}
	// Fast path before mutex/file-lock contention when collab directory or sidecar file is absent,
	// while still refusing symlinked collab directories or files.
	if fi, serr := os.Lstat(c.dir); serr != nil {
		if errors.Is(serr, os.ErrNotExist) {
			return nil, os.ErrNotExist
		}
		return nil, serr
	} else if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink collab directory %s", c.dir)
	} else if !fi.IsDir() {
		return nil, fmt.Errorf("collab path %s is not a directory", c.dir)
	}
	if err := lstatNoSymlink(target, "collab"); err != nil {
		return nil, err
	}

	unlock := c.locks.Lock(auditID)
	defer unlock()

	if err := checkNoSymlinkDir(c.dir, "collab"); err != nil {
		return nil, err
	}
	if err := lstatNoSymlink(target, "collab"); err != nil {
		return nil, err
	}

	fl, err := acquireFileLockReadOnly(c.lockPath(auditID))
	if err != nil {
		return nil, err
	}
	if fl != nil {
		defer func() {
			_ = fl.Unlock()
		}()
	}

	raw, err := readFileNoSymlink(target, "collab")
	if err != nil {
		return nil, err
	}
	return decodeCollabState(raw, auditID)
}

func (c *CollabStore) updateTx(auditID string, checkCAS bool, expectedRevision uint64, fn func(*persistence.CollabState) error) (*persistence.CollabState, error) {
	if c == nil || c.locks == nil {
		return nil, errors.New("collab store is not initialized")
	}
	if fn == nil {
		return nil, errors.New("collab update callback is nil")
	}
	target, err := c.Path(auditID)
	if err != nil {
		return nil, err
	}
	unlock := c.locks.Lock(auditID)
	defer unlock()

	if err := checkNoSymlinkDir(c.dir, "collab"); err != nil {
		return nil, err
	}
	if err := lstatNoSymlink(target, "collab"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.MkdirAll(c.dir, 0o700); err != nil {
		return nil, fmt.Errorf("create collab dir %s: %w", c.dir, err)
	}

	fl, err := acquireFileLock(c.lockPath(auditID))
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = fl.Unlock()
	}()

	var base *persistence.CollabState
	raw, err := readFileNoSymlink(target, "collab")
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		base = &persistence.CollabState{
			CollabSchemaVersion: persistence.CurrentCollabSchemaVersion,
			AuditID:             auditID,
			Revision:            0,
		}
	} else {
		base, err = decodeCollabState(raw, auditID)
		if err != nil {
			return nil, err
		}
	}

	if checkCAS && base.Revision != expectedRevision {
		return nil, fmt.Errorf("%w: audit %s has revision %d, expected %d",
			ErrRevisionMismatch, auditID, base.Revision, expectedRevision)
	}

	work := cloneCollabState(base)
	if err := fn(work); err != nil {
		return nil, err
	}
	if work.AuditID != auditID {
		return nil, fmt.Errorf("collab state audit_id mismatch: got %q, want %q", work.AuditID, auditID)
	}
	if work.CollabSchemaVersion != persistence.CurrentCollabSchemaVersion {
		return nil, fmt.Errorf("unsupported collab_schema_version %d (current=%d)",
			work.CollabSchemaVersion, persistence.CurrentCollabSchemaVersion)
	}

	now := c.nowUTC()
	if work.CreatedAt.IsZero() {
		work.CreatedAt = now
	}
	work.UpdatedAt = now
	work.Revision = base.Revision + 1
	work.AppliedOpIDs = evictAppliedOpIDs(work.AppliedOpIDs, now)

	data, err := json.MarshalIndent(work, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal collab state %s: %w", auditID, err)
	}
	if err := writeAtomicFile(target, data); err != nil {
		return nil, err
	}
	return cloneCollabState(work), nil
}

// UpdateTx atomically loads (or initializes) CollabState for auditID under lock,
// passes a deep clone to fn, increments Revision monotonically, evicts stale/excess
// AppliedOpIDs, updates UpdatedAt, and publishes atomically.
func (c *CollabStore) UpdateTx(auditID string, fn func(*persistence.CollabState) error) (*persistence.CollabState, error) {
	return c.updateTx(auditID, false, 0, fn)
}

// UpdateTxCAS performs UpdateTx only when the persisted revision equals expectedRevision,
// failing closed with ErrRevisionMismatch for stale writers without invoking fn.
func (c *CollabStore) UpdateTxCAS(auditID string, expectedRevision uint64, fn func(*persistence.CollabState) error) (*persistence.CollabState, error) {
	return c.updateTx(auditID, true, expectedRevision, fn)
}

// UpsertRecipientBinding atomically records or replaces the digest-bound recipient
// identity for reviewerAlias on auditID.
func (c *CollabStore) UpsertRecipientBinding(auditID, reviewerAlias string, binding types.TranscriptRecipientBinding) error {
	alias := strings.TrimSpace(reviewerAlias)
	if alias == "" {
		return errors.New("reviewer_alias is required")
	}
	_, err := c.UpdateTx(auditID, func(st *persistence.CollabState) error {
		if st.RecipientBindings == nil {
			st.RecipientBindings = make(map[string]types.TranscriptRecipientBinding, 1)
		}
		st.RecipientBindings[alias] = binding
		return nil
	})
	return err
}

// SaveCostLedger atomically persists the audit's cost accounting snapshot.
func (c *CollabStore) SaveCostLedger(auditID string, snap types.CostLedgerSnapshot) error {
	copied := cloneCostLedgerSnapshot(snap)
	_, err := c.UpdateTx(auditID, func(st *persistence.CollabState) error {
		st.CostLedger = cloneCostLedgerSnapshot(copied)
		return nil
	})
	return err
}
