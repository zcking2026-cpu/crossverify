package session

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"crossverify/internal/types"
)

const (
	// DefaultPublicationValidationTTL is applied by SaveValidationReceipt when ExpiresAt is zero.
	DefaultPublicationValidationTTL = 30 * time.Minute

	publicationsSubdir = "publications"
)

var (
	// ErrInvalidPublicationValidationReceipt is returned when a PublicationValidationReceipt fails validation.
	ErrInvalidPublicationValidationReceipt = errors.New("invalid publication validation receipt")
	// ErrInvalidPublicationRecord is returned when a PublicationRecord fails validation.
	ErrInvalidPublicationRecord = errors.New("invalid publication record")
	// ErrPublicationValidationReceiptExpired is returned when a PublicationValidationReceipt is expired at now.
	ErrPublicationValidationReceiptExpired = errors.New("publication validation receipt expired")
	// ErrPublicationDigestMismatch is returned when a publication receipt or record fails SHA-256 digest verification.
	ErrPublicationDigestMismatch = errors.New("publication record digest mismatch")
)

// PublicationStore manages digest-verified materialized-tree validation receipts
// (<sessionsDir>/publications/val_<wsHash>.json) and append-only feature-branch publication
// record logs (<sessionsDir>/publications/pub_<wsHash>.jsonl) strictly outside workspaces
// (F-001, F-002, F-008, F-009, F-015, INV-1).
// Directory creation is strictly lazy on write under lock.
type PublicationStore struct {
	fileStoreCore
	storeClock
}

// NewPublicationStore constructs a PublicationStore rooted at <sessionsDir>/publications
// without creating any directories or files on disk.
func NewPublicationStore(sessionsDir string) *PublicationStore {
	return &PublicationStore{
		fileStoreCore: newSubdirFileStoreCore(sessionsDir, publicationsSubdir, "publication", "publication"),
		storeClock:    newStoreClock(),
	}
}

// SetClock overrides the UTC clock source for deterministic testing.
func (p *PublicationStore) SetClock(fn func() time.Time) {
	if p == nil {
		return
	}
	if fn == nil {
		p.storeClock = newStoreClock()
		return
	}
	p.now = fn
}

// SetNowFunc overrides the UTC clock source for deterministic testing.
// Alias for SetClock.
func (p *PublicationStore) SetNowFunc(fn func() time.Time) {
	p.SetClock(fn)
}

// ActiveLockCount returns the number of currently active in-process lock entries.
func (p *PublicationStore) ActiveLockCount() int {
	if p == nil {
		return 0
	}
	return p.fileStoreCore.ActiveLockCount()
}

func (p *PublicationStore) requireInit() error {
	if p == nil {
		return errors.New("publication store is not initialized")
	}
	return p.fileStoreCore.requireInit("publication")
}

// ValidationReceiptPath validates wsHash and returns <sessionsDir>/publications/val_<wsHash>.json.
func (p *PublicationStore) ValidationReceiptPath(wsHash string) (string, error) {
	if err := p.requireInit(); err != nil {
		return "", err
	}
	if err := validateID(wsHash); err != nil {
		return "", fmt.Errorf("invalid workspace_hash %q: %w", wsHash, err)
	}
	return filepath.Join(p.dir, "val_"+wsHash+".json"), nil
}

func (p *PublicationStore) validationReceiptLockPath(wsHash string) string {
	return filepath.Join(p.dir, "val_"+wsHash+".lock")
}

// PublicationRecordPath validates wsHash and returns <sessionsDir>/publications/pub_<wsHash>.jsonl.
func (p *PublicationStore) PublicationRecordPath(wsHash string) (string, error) {
	if err := p.requireInit(); err != nil {
		return "", err
	}
	if err := validateID(wsHash); err != nil {
		return "", fmt.Errorf("invalid workspace_hash %q: %w", wsHash, err)
	}
	return filepath.Join(p.dir, "pub_"+wsHash+".jsonl"), nil
}

func (p *PublicationStore) legacyPublicationRecordPath(wsHash string) string {
	return filepath.Join(p.dir, "pub_"+wsHash+".json")
}

func (p *PublicationStore) publicationRecordLockPath(wsHash string) string {
	return filepath.Join(p.dir, "pub_"+wsHash+".lock")
}

// ComputePublicationValidationReceiptDigest returns the canonical SHA-256 hex digest over
// all immutable fields of r with RecordDigest zeroed and timestamps normalized to UTC.
func ComputePublicationValidationReceiptDigest(r *types.PublicationValidationReceipt) string {
	if r == nil {
		return ""
	}
	cp := types.ClonePublicationValidationReceipt(r)
	cp.RecordDigest = ""
	cp.ValidatedAt = normalizeUTCTime(cp.ValidatedAt)
	cp.ExpiresAt = normalizeUTCTime(cp.ExpiresAt)
	return hashCanonicalJSON(cp)
}

func verifyPublicationValidationReceiptFieldsAndDigest(r *types.PublicationValidationReceipt, expectedWSHash string) error {
	if r == nil {
		return fmt.Errorf("%w: receipt is nil", ErrInvalidPublicationValidationReceipt)
	}
	if r.SchemaVersion != types.PublicationValidationSchemaVersion {
		return fmt.Errorf("%w: unsupported schema_version %q", ErrInvalidPublicationValidationReceipt, r.SchemaVersion)
	}
	if strings.TrimSpace(r.ReceiptID) == "" {
		return fmt.Errorf("%w: receipt_id is required", ErrInvalidPublicationValidationReceipt)
	}
	if err := validateID(r.ReceiptID); err != nil {
		return fmt.Errorf("%w: invalid receipt_id %q", ErrInvalidPublicationValidationReceipt, r.ReceiptID)
	}
	if strings.TrimSpace(r.WorkspaceHash) == "" || validateID(r.WorkspaceHash) != nil {
		return fmt.Errorf("%w: invalid workspace_hash %q", ErrInvalidPublicationValidationReceipt, r.WorkspaceHash)
	}
	if expectedWSHash != "" && r.WorkspaceHash != expectedWSHash {
		return fmt.Errorf("%w: workspace_hash mismatch: got %q, want %q",
			ErrInvalidPublicationValidationReceipt, r.WorkspaceHash, expectedWSHash)
	}
	if strings.TrimSpace(r.BaseHeadSHA) == "" {
		return fmt.Errorf("%w: base_head_sha is required", ErrInvalidPublicationValidationReceipt)
	}
	if strings.TrimSpace(r.ProspectiveTreeSHA) == "" {
		return fmt.Errorf("%w: prospective_tree_sha is required", ErrInvalidPublicationValidationReceipt)
	}
	if r.ValidatedAt.IsZero() || r.ExpiresAt.IsZero() || !r.ExpiresAt.After(r.ValidatedAt) {
		return fmt.Errorf("%w: expires_at must be after validated_at", ErrInvalidPublicationValidationReceipt)
	}
	want := ComputePublicationValidationReceiptDigest(r)
	if !verifyDigestHex(r.RecordDigest, want) {
		return fmt.Errorf("%w: validation receipt %s", ErrPublicationDigestMismatch, r.ReceiptID)
	}
	if !r.Confined || strings.TrimSpace(r.ConfinementMode) != types.PublicationConfinementSandboxWrapper {
		return fmt.Errorf("%w: confined %s validation provenance is required",
			ErrInvalidPublicationValidationReceipt, types.PublicationConfinementSandboxWrapper)
	}
	for cmd, code := range r.ExitCodes {
		if code != 0 {
			return fmt.Errorf("%w: command %q exited with non-zero code %d", ErrInvalidPublicationValidationReceipt, cmd, code)
		}
	}
	return nil
}

// VerifyPublicationValidationReceipt verifies schema, binding fields, expectedWSHash,
// constant-time SHA-256 RecordDigest integrity, sandbox-wrapper confinement provenance,
// and expiry at now (falling back to UTC now when now is zero).
func VerifyPublicationValidationReceipt(r *types.PublicationValidationReceipt, expectedWSHash string, now time.Time) error {
	if err := verifyPublicationValidationReceiptFieldsAndDigest(r, expectedWSHash); err != nil {
		return err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = normalizeUTCTime(now)
	}
	if !now.Before(r.ExpiresAt) {
		return fmt.Errorf("%w: receipt %s expired at %s",
			ErrPublicationValidationReceiptExpired, r.ReceiptID, r.ExpiresAt.UTC().Format(time.RFC3339))
	}
	return nil
}

// SaveValidationReceipt validates r, mints ReceiptID ("pval_<12hex>") when empty, computes
// canonical RecordDigest, and writes <sessionsDir>/publications/val_<wsHash>.json atomically
// (0o600) under cross-process lock with symlink refusal.
func (p *PublicationStore) SaveValidationReceipt(r *types.PublicationValidationReceipt) (*types.PublicationValidationReceipt, error) {
	if err := p.requireInit(); err != nil {
		return nil, err
	}
	if r == nil {
		return nil, fmt.Errorf("%w: receipt is nil", ErrInvalidPublicationValidationReceipt)
	}

	cp := types.ClonePublicationValidationReceipt(r)
	cp.SchemaVersion = strings.TrimSpace(cp.SchemaVersion)
	if cp.SchemaVersion == "" {
		cp.SchemaVersion = types.PublicationValidationSchemaVersion
	} else if cp.SchemaVersion != types.PublicationValidationSchemaVersion {
		return nil, fmt.Errorf("%w: unsupported schema_version %q", ErrInvalidPublicationValidationReceipt, cp.SchemaVersion)
	}
	cp.ReceiptID = strings.TrimSpace(cp.ReceiptID)
	cp.WorkspaceHash = strings.TrimSpace(cp.WorkspaceHash)
	cp.WorkspacePath = strings.TrimSpace(cp.WorkspacePath)
	cp.BaseHeadSHA = strings.TrimSpace(cp.BaseHeadSHA)
	cp.ProspectiveTreeSHA = strings.TrimSpace(cp.ProspectiveTreeSHA)
	cp.ConfinementMode = strings.TrimSpace(cp.ConfinementMode)

	switch {
	case cp.WorkspaceHash == "":
		return nil, fmt.Errorf("%w: workspace_hash is required", ErrInvalidPublicationValidationReceipt)
	case validateID(cp.WorkspaceHash) != nil:
		return nil, fmt.Errorf("%w: invalid workspace_hash %q", ErrInvalidPublicationValidationReceipt, cp.WorkspaceHash)
	case cp.BaseHeadSHA == "":
		return nil, fmt.Errorf("%w: base_head_sha is required", ErrInvalidPublicationValidationReceipt)
	case cp.ProspectiveTreeSHA == "":
		return nil, fmt.Errorf("%w: prospective_tree_sha is required", ErrInvalidPublicationValidationReceipt)
	case !cp.Confined || cp.ConfinementMode != types.PublicationConfinementSandboxWrapper:
		return nil, fmt.Errorf("%w: confined %s validation provenance is required",
			ErrInvalidPublicationValidationReceipt, types.PublicationConfinementSandboxWrapper)
	}
	for cmd, code := range cp.ExitCodes {
		if code != 0 {
			return nil, fmt.Errorf("%w: command %q exited with non-zero code %d", ErrInvalidPublicationValidationReceipt, cmd, code)
		}
	}

	nowUTC := p.nowUTC().Round(0)
	if cp.ValidatedAt.IsZero() {
		cp.ValidatedAt = nowUTC
	} else {
		cp.ValidatedAt = normalizeUTCTime(cp.ValidatedAt)
	}
	if cp.ExpiresAt.IsZero() {
		cp.ExpiresAt = cp.ValidatedAt.Add(DefaultPublicationValidationTTL)
	} else {
		cp.ExpiresAt = normalizeUTCTime(cp.ExpiresAt)
	}
	if !cp.ExpiresAt.After(cp.ValidatedAt) {
		return nil, fmt.Errorf("%w: expires_at must be after validated_at", ErrInvalidPublicationValidationReceipt)
	}

	if cp.ReceiptID == "" {
		id, err := mintScopedRecordID("pval_")
		if err != nil {
			return nil, err
		}
		cp.ReceiptID = id
	} else if err := validateID(cp.ReceiptID); err != nil {
		return nil, fmt.Errorf("%w: invalid receipt_id %q", ErrInvalidPublicationValidationReceipt, cp.ReceiptID)
	}

	cp.RecordDigest = ComputePublicationValidationReceiptDigest(cp)
	if err := verifyPublicationValidationReceiptFieldsAndDigest(cp, cp.WorkspaceHash); err != nil {
		return nil, err
	}

	target, err := p.ValidationReceiptPath(cp.WorkspaceHash)
	if err != nil {
		return nil, err
	}
	if err := p.withWriteLock("val_"+cp.WorkspaceHash, target, p.validationReceiptLockPath(cp.WorkspaceHash), writeLockOpts{
		fileLabel: "publication validation receipt",
	}, func() error {
		return writeAtomicJSON(target, cp, "publication validation receipt "+cp.WorkspaceHash)
	}); err != nil {
		return nil, err
	}
	return types.ClonePublicationValidationReceipt(cp), nil
}

// LoadValidationReceiptArtifactFree reads <sessionsDir>/publications/val_<wsHash>.json
// strictly read-only without creating any directories or .lock files, refuses symlinks,
// verifies schema/workspace binding/SHA-256 RecordDigest, and returns os.ErrNotExist if absent.
// Callers validating freshness against a specific clock should also call VerifyPublicationValidationReceipt.
func (p *PublicationStore) LoadValidationReceiptArtifactFree(wsHash string) (*types.PublicationValidationReceipt, error) {
	target, err := p.ValidationReceiptPath(wsHash)
	if err != nil {
		return nil, err
	}
	if err := checkExistingNoSymlinkDir(p.dir, publicationsSubdir); err != nil {
		return nil, err
	}
	raw, err := readFileArtifactFree(target, "publication validation receipt")
	if err != nil {
		return nil, err
	}
	var rec types.PublicationValidationReceipt
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("parse publication validation receipt %s: %w", wsHash, err)
	}
	if err := verifyPublicationValidationReceiptFieldsAndDigest(&rec, wsHash); err != nil {
		return nil, err
	}
	return types.ClonePublicationValidationReceipt(&rec), nil
}

// ComputePublicationRecordDigest returns the canonical SHA-256 hex digest over all
// immutable fields of r with RecordDigest zeroed and PublishedAt normalized to UTC.
func ComputePublicationRecordDigest(r *types.PublicationRecord) string {
	if r == nil {
		return ""
	}
	cp := types.ClonePublicationRecord(r)
	cp.RecordDigest = ""
	cp.PublishedAt = normalizeUTCTime(cp.PublishedAt)
	return hashCanonicalJSON(cp)
}

// VerifyPublicationRecord verifies schema, binding fields, expectedWSHash, and
// constant-time SHA-256 RecordDigest integrity of r.
func VerifyPublicationRecord(r *types.PublicationRecord, expectedWSHash string) error {
	if r == nil {
		return fmt.Errorf("%w: record is nil", ErrInvalidPublicationRecord)
	}
	if r.SchemaVersion != types.PublicationRecordSchemaVersion {
		return fmt.Errorf("%w: unsupported schema_version %q", ErrInvalidPublicationRecord, r.SchemaVersion)
	}
	if strings.TrimSpace(r.PublicationID) == "" {
		return fmt.Errorf("%w: publication_id is required", ErrInvalidPublicationRecord)
	}
	if err := validateID(r.PublicationID); err != nil {
		return fmt.Errorf("%w: invalid publication_id %q", ErrInvalidPublicationRecord, r.PublicationID)
	}
	if strings.TrimSpace(r.WorkspaceHash) == "" || validateID(r.WorkspaceHash) != nil {
		return fmt.Errorf("%w: invalid workspace_hash %q", ErrInvalidPublicationRecord, r.WorkspaceHash)
	}
	if expectedWSHash != "" && r.WorkspaceHash != expectedWSHash {
		return fmt.Errorf("%w: workspace_hash mismatch: got %q, want %q",
			ErrInvalidPublicationRecord, r.WorkspaceHash, expectedWSHash)
	}
	if strings.TrimSpace(r.Branch) == "" {
		return fmt.Errorf("%w: branch is required", ErrInvalidPublicationRecord)
	}
	if r.PublishedAt.IsZero() {
		return fmt.Errorf("%w: published_at is required", ErrInvalidPublicationRecord)
	}
	want := ComputePublicationRecordDigest(r)
	if !verifyDigestHex(r.RecordDigest, want) {
		return fmt.Errorf("%w: publication record %s", ErrPublicationDigestMismatch, r.PublicationID)
	}
	return nil
}

func findLastNewlineOffset(f *os.File, size int64) (int64, error) {
	if size <= 0 {
		return -1, nil
	}
	const chunkSize int64 = 4096
	buf := make([]byte, chunkSize)
	end := size
	for end > 0 {
		start := end - chunkSize
		if start < 0 {
			start = 0
		}
		n := int(end - start)
		readN, err := f.ReadAt(buf[:n], start)
		if err != nil && !errors.Is(err, io.EOF) {
			return -1, err
		}
		if readN < n {
			return -1, io.ErrUnexpectedEOF
		}
		if idx := bytes.LastIndexByte(buf[:n], '\n'); idx >= 0 {
			return start + int64(idx), nil
		}
		end = start
	}
	return -1, nil
}

func appendPublicationRecordLocked(target string, rec *types.PublicationRecord, label string) error {
	return appendPublicationRecordLockedWithWriter(target, rec, label, nil)
}

func appendPublicationRecordLockedWithWriter(
	target string,
	rec *types.PublicationRecord,
	label string,
	writeFn func(*os.File, []byte) (int, error),
) error {
	if err := lstatNoSymlink(target, "publication record"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal %s: %w", label, err)
	}
	line = append(line, '\n')

	f, err := os.OpenFile(target, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open %s for append: %w", label, err)
	}
	fi, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return fmt.Errorf("stat %s: %w", label, statErr)
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return fmt.Errorf("refusing non-regular %s file %s", label, target)
	}

	size := fi.Size()
	validLen := int64(0)
	if size > 0 {
		lastNL, err := findLastNewlineOffset(f, size)
		if err != nil {
			_ = f.Close()
			return fmt.Errorf("inspect %s tail: %w", label, err)
		}
		if lastNL >= 0 {
			validLen = lastNL + 1
		}
		if validLen < size {
			if err := f.Truncate(validLen); err != nil {
				_ = f.Close()
				return fmt.Errorf("truncate incomplete tail of %s: %w", label, err)
			}
			if err := f.Sync(); err != nil {
				_ = f.Close()
				return fmt.Errorf("sync repaired %s: %w", label, err)
			}
		}
	}

	preAppendSize := validLen
	if _, err := f.Seek(preAppendSize, io.SeekStart); err != nil {
		_ = f.Close()
		return fmt.Errorf("seek %s: %w", label, err)
	}

	rollback := func() {
		_ = f.Truncate(preAppendSize)
		_ = f.Sync()
	}

	if writeFn == nil {
		writeFn = func(file *os.File, payload []byte) (int, error) {
			return file.Write(payload)
		}
	}
	n, werr := writeFn(f, line)
	if werr != nil {
		rollback()
		_ = f.Close()
		return fmt.Errorf("append %s: %w", label, werr)
	}
	if n != len(line) {
		rollback()
		_ = f.Close()
		return fmt.Errorf("short append %s: wrote %d of %d bytes", label, n, len(line))
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync %s: %w", label, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", label, err)
	}
	return nil
}

// SavePublicationRecord validates r, mints PublicationID ("pub_<12hex>") when empty, computes
// canonical RecordDigest, repairs any unterminated trailing fragment, and appends a compact
// '\n'-terminated JSONL line to <sessionsDir>/publications/pub_<wsHash>.jsonl (0o600,
// O_CREATE|O_RDWR + Sync, rolling back short/failed writes) under cross-process lock with
// symlink refusal.
func (p *PublicationStore) SavePublicationRecord(r *types.PublicationRecord) (*types.PublicationRecord, error) {
	if err := p.requireInit(); err != nil {
		return nil, err
	}
	if r == nil {
		return nil, fmt.Errorf("%w: record is nil", ErrInvalidPublicationRecord)
	}

	cp := types.ClonePublicationRecord(r)
	cp.SchemaVersion = strings.TrimSpace(cp.SchemaVersion)
	if cp.SchemaVersion == "" {
		cp.SchemaVersion = types.PublicationRecordSchemaVersion
	} else if cp.SchemaVersion != types.PublicationRecordSchemaVersion {
		return nil, fmt.Errorf("%w: unsupported schema_version %q", ErrInvalidPublicationRecord, cp.SchemaVersion)
	}
	cp.PublicationID = strings.TrimSpace(cp.PublicationID)
	cp.WorkspaceHash = strings.TrimSpace(cp.WorkspaceHash)
	cp.WorkspacePath = strings.TrimSpace(cp.WorkspacePath)
	cp.Branch = strings.TrimSpace(cp.Branch)
	cp.Remote = strings.TrimSpace(cp.Remote)
	cp.DestinationRef = strings.TrimSpace(cp.DestinationRef)
	cp.CommitSHA = strings.TrimSpace(cp.CommitSHA)
	cp.TreeSHA = strings.TrimSpace(cp.TreeSHA)
	cp.ValidationReceiptID = strings.TrimSpace(cp.ValidationReceiptID)
	cp.ValidationReceiptDigest = strings.TrimSpace(cp.ValidationReceiptDigest)

	switch {
	case cp.WorkspaceHash == "":
		return nil, fmt.Errorf("%w: workspace_hash is required", ErrInvalidPublicationRecord)
	case validateID(cp.WorkspaceHash) != nil:
		return nil, fmt.Errorf("%w: invalid workspace_hash %q", ErrInvalidPublicationRecord, cp.WorkspaceHash)
	case cp.Branch == "":
		return nil, fmt.Errorf("%w: branch is required", ErrInvalidPublicationRecord)
	}

	if cp.PublishedAt.IsZero() {
		cp.PublishedAt = p.nowUTC().Round(0)
	} else {
		cp.PublishedAt = normalizeUTCTime(cp.PublishedAt)
	}

	if cp.PublicationID == "" {
		id, err := mintScopedRecordID("pub_")
		if err != nil {
			return nil, err
		}
		cp.PublicationID = id
	} else if err := validateID(cp.PublicationID); err != nil {
		return nil, fmt.Errorf("%w: invalid publication_id %q", ErrInvalidPublicationRecord, cp.PublicationID)
	}

	cp.RecordDigest = ComputePublicationRecordDigest(cp)
	if err := VerifyPublicationRecord(cp, cp.WorkspaceHash); err != nil {
		return nil, err
	}

	target, err := p.PublicationRecordPath(cp.WorkspaceHash)
	if err != nil {
		return nil, err
	}
	if err := p.withWriteLock("pub_"+cp.WorkspaceHash, target, p.publicationRecordLockPath(cp.WorkspaceHash), writeLockOpts{
		fileLabel: "publication record",
	}, func() error {
		return appendPublicationRecordLocked(target, cp, "publication record "+cp.WorkspaceHash)
	}); err != nil {
		return nil, err
	}
	return types.ClonePublicationRecord(cp), nil
}

func parsePublicationRecordsJSONL(raw []byte, wsHash string) ([]*types.PublicationRecord, bool, error) {
	lastNL := bytes.LastIndexByte(raw, '\n')
	if lastNL < 0 {
		return nil, len(raw) > 0, nil
	}
	hasIncompleteTail := lastNL+1 < len(raw)
	prefix := raw[:lastNL]

	lines := bytes.Split(prefix, []byte{'\n'})
	var records []*types.PublicationRecord
	for i, line := range lines {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		var rec types.PublicationRecord
		if err := json.Unmarshal(trimmed, &rec); err != nil {
			return nil, false, fmt.Errorf("parse publication record %s line %d: %w", wsHash, i+1, err)
		}
		if err := VerifyPublicationRecord(&rec, wsHash); err != nil {
			return nil, false, fmt.Errorf("verify publication record %s line %d: %w", wsHash, i+1, err)
		}
		records = append(records, types.ClonePublicationRecord(&rec))
	}
	if len(records) == 0 {
		return nil, hasIncompleteTail, nil
	}
	return records, hasIncompleteTail, nil
}

func (p *PublicationStore) readPublicationRecordsArtifactFree(wsHash string) ([]*types.PublicationRecord, error) {
	target, err := p.PublicationRecordPath(wsHash)
	if err != nil {
		return nil, err
	}
	if err := checkExistingNoSymlinkDir(p.dir, publicationsSubdir); err != nil {
		return nil, err
	}

	const maxAttempts = 4
	for attempt := 0; attempt < maxAttempts; attempt++ {
		raw, rerr := readFileArtifactFree(target, "publication record")
		if rerr != nil {
			if errors.Is(rerr, os.ErrNotExist) {
				legacyPath := p.legacyPublicationRecordPath(wsHash)
				legacyRaw, lerr := readFileArtifactFree(legacyPath, "publication record")
				if lerr != nil {
					return nil, lerr
				}
				var rec types.PublicationRecord
				if uerr := json.Unmarshal(legacyRaw, &rec); uerr != nil {
					return nil, fmt.Errorf("parse publication record %s: %w", wsHash, uerr)
				}
				if verr := VerifyPublicationRecord(&rec, wsHash); verr != nil {
					return nil, verr
				}
				return []*types.PublicationRecord{types.ClonePublicationRecord(&rec)}, nil
			}
			return nil, rerr
		}

		recs, hasIncompleteTail, perr := parsePublicationRecordsJSONL(raw, wsHash)
		if perr != nil {
			return nil, perr
		}
		if (hasIncompleteTail || len(recs) == 0) && attempt < maxAttempts-1 {
			time.Sleep(time.Duration(attempt+1) * 2 * time.Millisecond)
			continue
		}
		return recs, nil
	}
	return nil, os.ErrNotExist
}

// ListPublicationRecordsArtifactFree reads <sessionsDir>/publications/pub_<wsHash>.jsonl
// strictly read-only without creating any directories or .lock files, refuses symlinks,
// treats '\n' as the atomic record boundary (ignoring any unterminated trailing fragment),
// verifies schema/workspace binding/SHA-256 RecordDigest on every complete '\n'-terminated
// non-empty JSONL record, and returns all records in append order. Returns (nil, nil) if no
// complete publication record exists yet (falling back read-only to legacy pub_<wsHash>.json
// only when pub_<wsHash>.jsonl is absent).
func (p *PublicationStore) ListPublicationRecordsArtifactFree(wsHash string) ([]*types.PublicationRecord, error) {
	recs, err := p.readPublicationRecordsArtifactFree(wsHash)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return recs, nil
}

// LoadPublicationRecordArtifactFree reads <sessionsDir>/publications/pub_<wsHash>.jsonl
// strictly read-only without creating any directories or .lock files, refuses symlinks,
// treats '\n' as the atomic record boundary (ignoring any unterminated trailing fragment),
// skips blank lines, verifies schema/workspace binding/SHA-256 RecordDigest (failing closed
// on any tampered or corrupted complete line), and returns the latest complete,
// digest-verified record or os.ErrNotExist if absent.
func (p *PublicationStore) LoadPublicationRecordArtifactFree(wsHash string) (*types.PublicationRecord, error) {
	recs, err := p.readPublicationRecordsArtifactFree(wsHash)
	if err != nil {
		return nil, err
	}
	if len(recs) == 0 {
		return nil, os.ErrNotExist
	}
	return types.ClonePublicationRecord(recs[len(recs)-1]), nil
}
