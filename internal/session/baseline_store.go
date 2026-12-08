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
	// MaxBaselineIdempotencyEntries bounds the durable baseline idempotency receipt map.
	MaxBaselineIdempotencyEntries = 512
	// BaselineIdempotencyTTL is the maximum retention age for non-active baseline idempotency receipts.
	BaselineIdempotencyTTL = 7 * 24 * time.Hour
	// DefaultBaselineIntentLease is the default lease duration for PENDING baseline intents.
	DefaultBaselineIntentLease = 10 * time.Minute

	baselineIdempotencyFile = "idempotency.json"
	baselineIdempotencyLock = "idempotency.lock"
	// Contains NUL so it can never collide with any validateID-checked baseline ID.
	baselineIdempotencyLockKey = "\x00idempotency"

	baselineIntentPending   = "PENDING"
	baselineIntentCommitted = "COMMITTED"
	baselineIntentLegacy    = "recorded"
)

// BaselineClaimAction indicates whether ClaimIdempotencyIntent granted creation ownership
// or resolved to an already-saved baseline replay.
type BaselineClaimAction string

const (
	// BaselineClaimProceed grants ownership to create and save the proposed baseline ID.
	BaselineClaimProceed BaselineClaimAction = "proceed"
	// BaselineClaimReplay indicates an already-committed or saved baseline should be replayed.
	BaselineClaimReplay BaselineClaimAction = "replay"
)

// BaselineIdempotencyClaim describes the outcome of ClaimIdempotencyIntent.
type BaselineIdempotencyClaim struct {
	Action     BaselineClaimAction
	BaselineID string
}

type baselineIdempotencyEntry struct {
	Key                string    `json:"key"`
	RequestFingerprint string    `json:"request_fingerprint"`
	ResourceID         string    `json:"resource_id,omitempty"`
	Status             string    `json:"status,omitempty"` // PENDING | COMMITTED | recorded (legacy)
	OwnerPID           int       `json:"owner_pid,omitempty"`
	LeaseExpiresAt     time.Time `json:"lease_expires_at,omitempty"`
	RecordedAt         time.Time `json:"recorded_at"`
}

type baselineIdempotencyLedger struct {
	SchemaVersion int                                 `json:"schema_version"`
	Entries       map[string]baselineIdempotencyEntry `json:"entries"`
	UpdatedAt     time.Time                           `json:"updated_at"`
}

// BaselineStore manages immutable workspace-scoped pre-audit AnalysisBaseline records under
// <sessionsDir>/baselines/ and their idempotency ledger at <sessionsDir>/baselines/idempotency.json (F-016).
type BaselineStore struct {
	fileStoreCore
	pidLeaseClock
}

// NewBaselineStore creates a BaselineStore rooted at <sessionsDir>/baselines.
func NewBaselineStore(sessionsDir string) *BaselineStore {
	return &BaselineStore{
		fileStoreCore: newSubdirFileStoreCore(sessionsDir, "baselines", "baseline", "baseline"),
		pidLeaseClock: newPIDLeaseClock(),
	}
}

// ActiveLockCount returns the number of currently active in-process lock entries.
func (b *BaselineStore) ActiveLockCount() int {
	if b == nil {
		return 0
	}
	return b.fileStoreCore.ActiveLockCount()
}

func (b *BaselineStore) requireInit() error {
	if b == nil {
		return errors.New("baseline store is not initialized")
	}
	return b.fileStoreCore.requireInit("baseline")
}

func validateBaselineID(baselineID string) error {
	if err := validateID(baselineID); err != nil {
		return fmt.Errorf("invalid baseline_id %q", baselineID)
	}
	if strings.EqualFold(baselineID, "idempotency") {
		return fmt.Errorf("invalid baseline_id %q: reserved name", baselineID)
	}
	return nil
}

// Path validates baselineID against path traversal and reserved names and returns
// <sessionsDir>/baselines/<baselineID>.json.
func (b *BaselineStore) Path(baselineID string) (string, error) {
	if b == nil {
		return "", errors.New("baseline store is not initialized")
	}
	if err := validateBaselineID(baselineID); err != nil {
		return "", err
	}
	return filepath.Join(b.dir, baselineID+".json"), nil
}

func (b *BaselineStore) lockPath(baselineID string) string {
	return filepath.Join(b.dir, baselineID+".lock")
}

func (b *BaselineStore) idempotencyPath() string {
	return filepath.Join(b.dir, baselineIdempotencyFile)
}

func (b *BaselineStore) idempotencyLockPath() string {
	return filepath.Join(b.dir, baselineIdempotencyLock)
}

func cloneStandaloneBaselineRecord(src *persistence.StandaloneBaselineRecord) *persistence.StandaloneBaselineRecord {
	if src == nil {
		return nil
	}
	dst := *src
	dst.Baseline = types.CloneAnalysisBaseline(src.Baseline)
	if src.AppliedOpIDs != nil {
		dst.AppliedOpIDs = make(map[string]types.OpReceipt, len(src.AppliedOpIDs))
		for k, v := range src.AppliedOpIDs {
			dst.AppliedOpIDs[k] = v
		}
	}
	return &dst
}

func decodeStandaloneBaselineRecord(raw []byte, baselineID string) (*persistence.StandaloneBaselineRecord, error) {
	var rec persistence.StandaloneBaselineRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("parse baseline %s: %w", baselineID, err)
	}
	if rec.BaselineSchemaVersion != persistence.CurrentBaselineSchemaVersion {
		return nil, fmt.Errorf("unsupported baseline_schema_version %d (current=%d)",
			rec.BaselineSchemaVersion, persistence.CurrentBaselineSchemaVersion)
	}
	if rec.Baseline.ID != baselineID {
		return nil, fmt.Errorf("baseline id mismatch: got %q, want %q", rec.Baseline.ID, baselineID)
	}
	return &rec, nil
}

func decodeBaselineIdempotencyLedger(raw []byte) (*baselineIdempotencyLedger, error) {
	var ledger baselineIdempotencyLedger
	if err := json.Unmarshal(raw, &ledger); err != nil {
		return nil, fmt.Errorf("parse baseline idempotency ledger: %w", err)
	}
	if ledger.SchemaVersion != persistence.CurrentBaselineSchemaVersion {
		return nil, fmt.Errorf("unsupported baseline idempotency schema_version %d (current=%d)",
			ledger.SchemaVersion, persistence.CurrentBaselineSchemaVersion)
	}
	if ledger.Entries == nil {
		ledger.Entries = map[string]baselineIdempotencyEntry{}
	}
	return &ledger, nil
}

func (b *BaselineStore) saveIdempotencyLedgerLocked(ledger *baselineIdempotencyLedger, now time.Time) error {
	if ledger == nil {
		return errors.New("baseline idempotency ledger is nil")
	}
	if ledger.SchemaVersion != persistence.CurrentBaselineSchemaVersion {
		return fmt.Errorf("unsupported baseline idempotency schema_version %d (current=%d)",
			ledger.SchemaVersion, persistence.CurrentBaselineSchemaVersion)
	}
	if ledger.Entries == nil {
		ledger.Entries = map[string]baselineIdempotencyEntry{}
	}
	ledger.UpdatedAt = now
	return writeAtomicJSON(b.idempotencyPath(), ledger, "baseline idempotency ledger")
}

func (b *BaselineStore) isActivePending(entry baselineIdempotencyEntry, now time.Time) bool {
	if entry.Status != baselineIntentPending {
		return false
	}
	return entry.OwnerPID > 0 && b.isAlive(entry.OwnerPID) && (entry.LeaseExpiresAt.IsZero() || now.Before(entry.LeaseExpiresAt))
}

func isBaselineEntryCommitted(entry baselineIdempotencyEntry) bool {
	switch entry.Status {
	case baselineIntentCommitted, baselineIntentLegacy:
		return true
	case "":
		return entry.OwnerPID == 0 && entry.LeaseExpiresAt.IsZero()
	default:
		return false
	}
}

func (b *BaselineStore) baselineFileExists(baselineID string) (bool, error) {
	target, err := b.Path(baselineID)
	if err != nil {
		return false, err
	}
	fi, err := os.Lstat(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("refusing symlink baseline file %s", target)
	}
	if !fi.Mode().IsRegular() {
		return false, fmt.Errorf("baseline path %s is not a regular file", target)
	}
	return true, nil
}

func (b *BaselineStore) evictIdempotencyEntries(entries map[string]baselineIdempotencyEntry, now time.Time, maxEntries int, protectKey string) int {
	if len(entries) == 0 {
		return 0
	}
	evicted := 0
	cutoff := now.Add(-BaselineIdempotencyTTL)
	for k, rec := range entries {
		if k == protectKey || b.isActivePending(rec, now) {
			continue
		}
		if rec.RecordedAt.IsZero() {
			rec.RecordedAt = now
			entries[k] = rec
			continue
		}
		if rec.RecordedAt.Before(cutoff) {
			delete(entries, k)
			evicted++
		}
	}
	if maxEntries > 0 && len(entries) > maxEntries {
		type candidate struct {
			key        string
			isPending  bool
			recordedAt time.Time
		}
		cands := make([]candidate, 0, len(entries))
		for k, rec := range entries {
			if k == protectKey || b.isActivePending(rec, now) {
				continue
			}
			cands = append(cands, candidate{
				key:        k,
				isPending:  rec.Status == baselineIntentPending,
				recordedAt: rec.RecordedAt,
			})
		}
		// Evict committed/legacy entries before non-active PENDING, oldest first with deterministic key tie-break.
		sort.Slice(cands, func(i, j int) bool {
			if cands[i].isPending != cands[j].isPending {
				return !cands[i].isPending
			}
			if !cands[i].recordedAt.Equal(cands[j].recordedAt) {
				return cands[i].recordedAt.Before(cands[j].recordedAt)
			}
			return cands[i].key < cands[j].key
		})
		excess := len(entries) - maxEntries
		if excess > len(cands) {
			excess = len(cands)
		}
		for i := 0; i < excess; i++ {
			delete(entries, cands[i].key)
			evicted++
		}
	}
	return evicted
}

func (b *BaselineStore) withIdempotencyWriteLock(createIfMissing bool, fn func(ledger *baselineIdempotencyLedger, now time.Time) error) error {
	if err := b.requireInit(); err != nil {
		return err
	}
	target := b.idempotencyPath()
	return b.withWriteLock(baselineIdempotencyLockKey, target, b.idempotencyLockPath(), writeLockOpts{
		fileLabel:       "baseline idempotency",
		requireExisting: !createIfMissing,
		ignoreMissing:   !createIfMissing,
		fastPathMissing: !createIfMissing,
	}, func() error {
		var ledger *baselineIdempotencyLedger
		raw, err := readFileNoSymlink(target, "baseline idempotency")
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if !createIfMissing {
				return nil
			}
			ledger = &baselineIdempotencyLedger{
				SchemaVersion: persistence.CurrentBaselineSchemaVersion,
				Entries:       map[string]baselineIdempotencyEntry{},
			}
		} else {
			ledger, err = decodeBaselineIdempotencyLedger(raw)
			if err != nil {
				return err
			}
		}

		return fn(ledger, b.nowUTC())
	})
}

// SaveNew atomically creates <sessionsDir>/baselines/<baselineID>.json ONLY if it does not
// already exist. Fails closed on unsupported BaselineSchemaVersion, invalid IDs, symlinks,
// or existing files (returning a wrapped os.ErrExist on collision).
func (b *BaselineStore) SaveNew(rec *persistence.StandaloneBaselineRecord) error {
	if err := b.requireInit(); err != nil {
		return err
	}
	if rec == nil {
		return errors.New("baseline record is nil")
	}
	if rec.BaselineSchemaVersion != persistence.CurrentBaselineSchemaVersion {
		return fmt.Errorf("unsupported baseline_schema_version %d (current=%d)",
			rec.BaselineSchemaVersion, persistence.CurrentBaselineSchemaVersion)
	}
	baselineID := rec.Baseline.ID
	target, err := b.Path(baselineID)
	if err != nil {
		return err
	}

	work := cloneStandaloneBaselineRecord(rec)
	now := b.nowUTC()
	if work.CreatedAt.IsZero() {
		work.CreatedAt = now
	}
	if work.UpdatedAt.IsZero() {
		work.UpdatedAt = work.CreatedAt
	}

	data, err := json.MarshalIndent(work, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal baseline %s: %w", baselineID, err)
	}

	return b.writeNewAtomic(baselineID, target, b.lockPath(baselineID), data)
}

// Load reads and validates <sessionsDir>/baselines/<baselineID>.json under lock.
// Returns os.ErrNotExist if absent without creating orphan directories or lock files.
// Refuses symlinks and validates BaselineSchemaVersion == CurrentBaselineSchemaVersion and ID match.
func (b *BaselineStore) Load(baselineID string) (*persistence.StandaloneBaselineRecord, error) {
	if err := b.requireInit(); err != nil {
		return nil, err
	}
	target, err := b.Path(baselineID)
	if err != nil {
		return nil, err
	}
	raw, err := b.readFileLocked(baselineID, target, b.lockPath(baselineID), "", true)
	if err != nil {
		return nil, err
	}
	return decodeStandaloneBaselineRecord(raw, baselineID)
}

// LoadReadOnlyArtifactFree reads and validates <sessionsDir>/baselines/<baselineID>.json
// without acquiring or creating any .lock file, sidecar, or baselines directory (F-009).
// Returns os.ErrNotExist when the baselines directory or record file does not exist.
func (b *BaselineStore) LoadReadOnlyArtifactFree(baselineID string) (*persistence.StandaloneBaselineRecord, error) {
	if err := b.requireInit(); err != nil {
		return nil, err
	}
	target, err := b.Path(baselineID)
	if err != nil {
		return nil, err
	}
	if err := checkExistingNoSymlinkDir(b.dir, "baselines"); err != nil {
		return nil, err
	}
	raw, err := readFileArtifactFree(target, "baseline")
	if err != nil {
		return nil, err
	}
	return decodeStandaloneBaselineRecord(raw, baselineID)
}

// ListReadOnlyArtifactFree lists all valid standalone baseline records under
// <sessionsDir>/baselines/*.json without creating <sessionsDir>/baselines/, lock files,
// or any sidecar files on disk, sorted newest-first with deterministic ID tie-breaking (F-009).
func (b *BaselineStore) ListReadOnlyArtifactFree() ([]*persistence.StandaloneBaselineRecord, error) {
	if err := b.requireInit(); err != nil {
		return nil, err
	}
	if err := checkExistingNoSymlinkDir(b.dir, "baselines"); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}

	entries, err := os.ReadDir(b.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read baselines dir %s: %w", b.dir, err)
	}

	var recs []*persistence.StandaloneBaselineRecord
	for _, ent := range entries {
		if ent.IsDir() || ent.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := ent.Name()
		if !strings.HasSuffix(name, ".json") || strings.EqualFold(name, baselineIdempotencyFile) {
			continue
		}
		baselineID := strings.TrimSuffix(name, ".json")
		if err := validateBaselineID(baselineID); err != nil {
			continue
		}
		rec, rerr := b.LoadReadOnlyArtifactFree(baselineID)
		if rerr != nil || rec == nil {
			continue
		}
		recs = append(recs, cloneStandaloneBaselineRecord(rec))
	}

	sort.Slice(recs, func(i, j int) bool {
		ti := recs[i].Baseline.CreatedAt
		if ti.IsZero() {
			ti = recs[i].CreatedAt
		}
		tj := recs[j].Baseline.CreatedAt
		if tj.IsZero() {
			tj = recs[j].CreatedAt
		}
		if !ti.Equal(tj) {
			return ti.After(tj)
		}
		return recs[i].Baseline.ID > recs[j].Baseline.ID
	})
	return recs, nil
}

// ListForWorkspace scans <sessionsDir>/baselines/*.json (ignoring idempotency.json and
// individual invalid/corrupt/symlink entries) and returns all valid baselines whose
// NormalizedWorkspacePath matches normWS, sorted newest-first.
// Returns an empty slice without creating orphan directories when no baselines directory exists.
func (b *BaselineStore) ListForWorkspace(normWS string) ([]types.AnalysisBaseline, error) {
	if err := b.requireInit(); err != nil {
		return nil, err
	}
	if err := checkExistingNoSymlinkDir(b.dir, "baselines"); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}

	normWS = strings.TrimSpace(normWS)
	if normWS == "" {
		return nil, nil
	}

	entries, err := os.ReadDir(b.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read baselines dir %s: %w", b.dir, err)
	}

	type listedBaseline struct {
		baseline  types.AnalysisBaseline
		createdAt time.Time
	}
	var matched []listedBaseline
	for _, ent := range entries {
		if ent.IsDir() || ent.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := ent.Name()
		if !strings.HasSuffix(name, ".json") || strings.EqualFold(name, baselineIdempotencyFile) {
			continue
		}
		baselineID := strings.TrimSuffix(name, ".json")
		if err := validateBaselineID(baselineID); err != nil {
			continue
		}
		rec, err := b.Load(baselineID)
		if err != nil || rec == nil {
			continue
		}
		if rec.Baseline.NormalizedWorkspacePath != normWS {
			continue
		}
		ts := rec.Baseline.CreatedAt
		if ts.IsZero() {
			ts = rec.CreatedAt
		}
		matched = append(matched, listedBaseline{
			baseline:  rec.Baseline,
			createdAt: ts,
		})
	}

	sort.Slice(matched, func(i, j int) bool {
		if !matched[i].createdAt.Equal(matched[j].createdAt) {
			return matched[i].createdAt.After(matched[j].createdAt)
		}
		return matched[i].baseline.ID > matched[j].baseline.ID
	})

	out := make([]types.AnalysisBaseline, len(matched))
	for i, item := range matched {
		out[i] = item.baseline
	}
	return out, nil
}

// ClaimIdempotencyIntent implements step 1 of the durable PENDING -> SaveNew -> COMMITTED
// baseline idempotency intent protocol (F-008).
func (b *BaselineStore) ClaimIdempotencyIntent(
	scopeKey, fingerprint, proposedBaselineID string,
	lease time.Duration,
) (BaselineIdempotencyClaim, error) {
	if err := b.requireInit(); err != nil {
		return BaselineIdempotencyClaim{}, err
	}
	scopeKey = strings.TrimSpace(scopeKey)
	if scopeKey == "" {
		return BaselineIdempotencyClaim{}, errors.New("idempotency scope_key is required")
	}
	fingerprint = strings.TrimSpace(fingerprint)
	if fingerprint == "" {
		return BaselineIdempotencyClaim{}, errors.New("idempotency request fingerprint is required")
	}
	if proposedBaselineID != "" {
		if err := validateBaselineID(proposedBaselineID); err != nil {
			return BaselineIdempotencyClaim{}, err
		}
	} else if _, serr := os.Lstat(b.idempotencyPath()); errors.Is(serr, os.ErrNotExist) {
		if err := validateBaselineID(proposedBaselineID); err != nil {
			return BaselineIdempotencyClaim{}, err
		}
	}
	if lease <= 0 {
		lease = DefaultBaselineIntentLease
	}

	var claim BaselineIdempotencyClaim
	err := b.withIdempotencyWriteLock(true, func(ledger *baselineIdempotencyLedger, now time.Time) error {
		evicted := b.evictIdempotencyEntries(ledger.Entries, now, MaxBaselineIdempotencyEntries, "")

		if entry, exists := ledger.Entries[scopeKey]; exists {
			if entry.RequestFingerprint != fingerprint {
				return fmt.Errorf("%w: scope %q", ErrIdempotencyConflict, scopeKey)
			}
			if err := validateBaselineID(entry.ResourceID); err != nil {
				return fmt.Errorf("corrupt baseline idempotency entry for scope %q: %w", scopeKey, err)
			}
			switch {
			case isBaselineEntryCommitted(entry):
				if evicted > 0 {
					if err := b.saveIdempotencyLedgerLocked(ledger, now); err != nil {
						return err
					}
				}
				claim = BaselineIdempotencyClaim{
					Action:     BaselineClaimReplay,
					BaselineID: entry.ResourceID,
				}
				return nil

			case entry.Status == baselineIntentPending:
				fileExists, err := b.baselineFileExists(entry.ResourceID)
				if err != nil {
					return err
				}
				if fileExists {
					entry.Status = baselineIntentCommitted
					entry.LeaseExpiresAt = time.Time{}
					entry.RecordedAt = now
					ledger.Entries[scopeKey] = entry
					if err := b.saveIdempotencyLedgerLocked(ledger, now); err != nil {
						return err
					}
					claim = BaselineIdempotencyClaim{
						Action:     BaselineClaimReplay,
						BaselineID: entry.ResourceID,
					}
					return nil
				}
				if entry.OwnerPID > 0 && b.isAlive(entry.OwnerPID) && (entry.LeaseExpiresAt.IsZero() || now.Before(entry.LeaseExpiresAt)) {
					return fmt.Errorf("%w: baseline creation already in progress for scope %q (pid %d)",
						ErrIdempotencyInProgress, scopeKey, entry.OwnerPID)
				}
				entry.OwnerPID = b.getPID()
				entry.LeaseExpiresAt = now.Add(lease)
				entry.RecordedAt = now
				ledger.Entries[scopeKey] = entry
				b.evictIdempotencyEntries(ledger.Entries, now, MaxBaselineIdempotencyEntries, scopeKey)
				if err := b.saveIdempotencyLedgerLocked(ledger, now); err != nil {
					return err
				}
				claim = BaselineIdempotencyClaim{
					Action:     BaselineClaimProceed,
					BaselineID: entry.ResourceID,
				}
				return nil

			default:
				return fmt.Errorf("invalid baseline idempotency status %q for scope %q", entry.Status, scopeKey)
			}
		}

		if err := validateBaselineID(proposedBaselineID); err != nil {
			return err
		}
		ledger.Entries[scopeKey] = baselineIdempotencyEntry{
			Key:                scopeKey,
			RequestFingerprint: fingerprint,
			ResourceID:         proposedBaselineID,
			Status:             baselineIntentPending,
			OwnerPID:           b.getPID(),
			LeaseExpiresAt:     now.Add(lease),
			RecordedAt:         now,
		}
		b.evictIdempotencyEntries(ledger.Entries, now, MaxBaselineIdempotencyEntries, scopeKey)
		if err := b.saveIdempotencyLedgerLocked(ledger, now); err != nil {
			return err
		}
		claim = BaselineIdempotencyClaim{
			Action:     BaselineClaimProceed,
			BaselineID: proposedBaselineID,
		}
		return nil
	})
	if err != nil {
		return BaselineIdempotencyClaim{}, err
	}
	return claim, nil
}

// CommitIdempotencyIntent transitions a claimed PENDING baseline intent (or records a missing one)
// to COMMITTED under baselines/idempotency.lock after SaveNew succeeds (F-008).
func (b *BaselineStore) CommitIdempotencyIntent(scopeKey, fingerprint, baselineID string) error {
	if err := b.requireInit(); err != nil {
		return err
	}
	scopeKey = strings.TrimSpace(scopeKey)
	if scopeKey == "" {
		return errors.New("idempotency scope_key is required")
	}
	fingerprint = strings.TrimSpace(fingerprint)
	if fingerprint == "" {
		return errors.New("idempotency request fingerprint is required")
	}
	if err := validateBaselineID(baselineID); err != nil {
		return err
	}

	return b.withIdempotencyWriteLock(true, func(ledger *baselineIdempotencyLedger, now time.Time) error {
		b.evictIdempotencyEntries(ledger.Entries, now, MaxBaselineIdempotencyEntries, scopeKey)

		entry, exists := ledger.Entries[scopeKey]
		if exists {
			if entry.RequestFingerprint != fingerprint {
				return fmt.Errorf("%w: scope %q", ErrIdempotencyConflict, scopeKey)
			}
			if entry.ResourceID != "" && entry.ResourceID != baselineID {
				return fmt.Errorf("baseline idempotency commit resource_id mismatch for scope %q: got %q, want %q",
					scopeKey, baselineID, entry.ResourceID)
			}
			if entry.Status == baselineIntentCommitted && entry.LeaseExpiresAt.IsZero() {
				return nil
			}
			if !isBaselineEntryCommitted(entry) && entry.Status != baselineIntentPending {
				return fmt.Errorf("invalid baseline idempotency status %q for scope %q", entry.Status, scopeKey)
			}
		}

		entry.Key = scopeKey
		entry.RequestFingerprint = fingerprint
		entry.ResourceID = baselineID
		entry.Status = baselineIntentCommitted
		entry.LeaseExpiresAt = time.Time{}
		entry.RecordedAt = now
		ledger.Entries[scopeKey] = entry
		b.evictIdempotencyEntries(ledger.Entries, now, MaxBaselineIdempotencyEntries, scopeKey)
		return b.saveIdempotencyLedgerLocked(ledger, now)
	})
}

// ReleaseIdempotencyIntent cleans up a PENDING baseline intent after a failed creation attempt.
// If <b.dir>/<baselineID>.json already exists on disk, the entry is promoted to COMMITTED
// instead of deleted so subsequent retries replay the saved baseline (F-008).
func (b *BaselineStore) ReleaseIdempotencyIntent(scopeKey, fingerprint, baselineID string) error {
	if err := b.requireInit(); err != nil {
		return err
	}
	scopeKey = strings.TrimSpace(scopeKey)
	if scopeKey == "" {
		return errors.New("idempotency scope_key is required")
	}
	fingerprint = strings.TrimSpace(fingerprint)
	if fingerprint == "" {
		return errors.New("idempotency request fingerprint is required")
	}
	if err := validateBaselineID(baselineID); err != nil {
		return err
	}

	return b.withIdempotencyWriteLock(false, func(ledger *baselineIdempotencyLedger, now time.Time) error {
		entry, exists := ledger.Entries[scopeKey]
		if !exists || isBaselineEntryCommitted(entry) {
			return nil
		}
		if entry.Status != baselineIntentPending {
			return nil
		}
		if entry.RequestFingerprint != fingerprint || entry.ResourceID != baselineID {
			return nil
		}
		fileExists, err := b.baselineFileExists(baselineID)
		if err != nil {
			return err
		}
		if fileExists {
			entry.Status = baselineIntentCommitted
			entry.LeaseExpiresAt = time.Time{}
			entry.RecordedAt = now
			ledger.Entries[scopeKey] = entry
			return b.saveIdempotencyLedgerLocked(ledger, now)
		}
		delete(ledger.Entries, scopeKey)
		return b.saveIdempotencyLedgerLocked(ledger, now)
	})
}

// LookupOrRecordIdempotency atomically inspects (and optionally records) scopeKey in
// <sessionsDir>/baselines/idempotency.json under baselines/idempotency.lock.
//
//   - If scopeKey is present (within the 7-day TTL) with a different fingerprint, returns ErrIdempotencyConflict.
//   - If scopeKey is present as COMMITTED (or PENDING with saved baseline file on disk) with the same
//     fingerprint, returns (entry.ResourceID, true, nil).
//   - If scopeKey is present as PENDING without saved file and owned by a live PID within lease,
//     returns ErrIdempotencyInProgress.
//   - If scopeKey is absent (or dead/expired PENDING on lookup) and record == false, returns ("", false, nil)
//     without creating orphan dirs/locks.
//   - If scopeKey is absent (or dead/expired PENDING) and record == true, atomically writes a COMMITTED
//     receipt (bounded to 512 entries / 7-day TTL) and returns (baselineID, false, nil).
func (b *BaselineStore) LookupOrRecordIdempotency(
	scopeKey, fingerprint, baselineID string,
	record bool,
) (existingBaselineID string, replayed bool, err error) {
	if err := b.requireInit(); err != nil {
		return "", false, err
	}
	if strings.TrimSpace(scopeKey) == "" {
		return "", false, errors.New("idempotency scope_key is required")
	}
	fingerprint = strings.TrimSpace(fingerprint)
	if fingerprint == "" {
		return "", false, errors.New("idempotency request fingerprint is required")
	}
	if record {
		if err := validateBaselineID(baselineID); err != nil {
			return "", false, err
		}
	}

	target := b.idempotencyPath()

	if !record {
		var (
			foundID     string
			foundReplay bool
		)
		err := b.withReadLock(baselineIdempotencyLockKey, target, b.idempotencyLockPath(), "baseline idempotency", true, func() error {
			raw, err := readFileNoSymlink(target, "baseline idempotency")
			if err != nil {
				return err
			}
			ledger, err := decodeBaselineIdempotencyLedger(raw)
			if err != nil {
				return err
			}
			entry, exists := ledger.Entries[scopeKey]
			if !exists {
				return nil
			}
			now := b.nowUTC()
			if !b.isActivePending(entry, now) && !entry.RecordedAt.IsZero() && entry.RecordedAt.Before(now.Add(-BaselineIdempotencyTTL)) {
				return nil
			}
			if entry.RequestFingerprint != fingerprint {
				return fmt.Errorf("%w: scope %q", ErrIdempotencyConflict, scopeKey)
			}
			if err := validateBaselineID(entry.ResourceID); err != nil {
				return fmt.Errorf("corrupt baseline idempotency entry for scope %q: %w", scopeKey, err)
			}
			if entry.Status == baselineIntentPending {
				fileExists, err := b.baselineFileExists(entry.ResourceID)
				if err != nil {
					return err
				}
				if fileExists {
					foundID = entry.ResourceID
					foundReplay = true
					return nil
				}
				if entry.OwnerPID > 0 && b.isAlive(entry.OwnerPID) && (entry.LeaseExpiresAt.IsZero() || now.Before(entry.LeaseExpiresAt)) {
					return fmt.Errorf("%w: baseline creation already in progress for scope %q (pid %d)",
						ErrIdempotencyInProgress, scopeKey, entry.OwnerPID)
				}
				return nil
			}
			if !isBaselineEntryCommitted(entry) {
				return fmt.Errorf("invalid baseline idempotency status %q for scope %q", entry.Status, scopeKey)
			}
			foundID = entry.ResourceID
			foundReplay = true
			return nil
		})
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return "", false, nil
			}
			return "", false, err
		}
		return foundID, foundReplay, nil
	}

	var outID string
	var outReplayed bool
	err = b.withIdempotencyWriteLock(true, func(ledger *baselineIdempotencyLedger, now time.Time) error {
		evicted := b.evictIdempotencyEntries(ledger.Entries, now, MaxBaselineIdempotencyEntries, "")

		if entry, exists := ledger.Entries[scopeKey]; exists {
			if entry.RequestFingerprint != fingerprint {
				return fmt.Errorf("%w: scope %q", ErrIdempotencyConflict, scopeKey)
			}
			if err := validateBaselineID(entry.ResourceID); err != nil {
				return fmt.Errorf("corrupt baseline idempotency entry for scope %q: %w", scopeKey, err)
			}
			switch {
			case isBaselineEntryCommitted(entry):
				if evicted > 0 {
					if err := b.saveIdempotencyLedgerLocked(ledger, now); err != nil {
						return err
					}
				}
				outID = entry.ResourceID
				outReplayed = true
				return nil

			case entry.Status == baselineIntentPending:
				fileExists, err := b.baselineFileExists(entry.ResourceID)
				if err != nil {
					return err
				}
				if fileExists {
					entry.Status = baselineIntentCommitted
					entry.LeaseExpiresAt = time.Time{}
					entry.RecordedAt = now
					ledger.Entries[scopeKey] = entry
					if err := b.saveIdempotencyLedgerLocked(ledger, now); err != nil {
						return err
					}
					outID = entry.ResourceID
					outReplayed = true
					return nil
				}
				if entry.OwnerPID > 0 && b.isAlive(entry.OwnerPID) && (entry.LeaseExpiresAt.IsZero() || now.Before(entry.LeaseExpiresAt)) {
					return fmt.Errorf("%w: baseline creation already in progress for scope %q (pid %d)",
						ErrIdempotencyInProgress, scopeKey, entry.OwnerPID)
				}
				// Dead owner or expired lease without saved baseline file: record caller's committed baseline.

			default:
				return fmt.Errorf("invalid baseline idempotency status %q for scope %q", entry.Status, scopeKey)
			}
		}

		ledger.Entries[scopeKey] = baselineIdempotencyEntry{
			Key:                scopeKey,
			RequestFingerprint: fingerprint,
			ResourceID:         baselineID,
			Status:             baselineIntentCommitted,
			RecordedAt:         now,
		}
		b.evictIdempotencyEntries(ledger.Entries, now, MaxBaselineIdempotencyEntries, scopeKey)
		if err := b.saveIdempotencyLedgerLocked(ledger, now); err != nil {
			return err
		}
		outID = baselineID
		outReplayed = false
		return nil
	})
	if err != nil {
		return "", false, err
	}
	return outID, outReplayed, nil
}
