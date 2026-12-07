package session

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/persistence"
	"crossverify/internal/types"
)

const (
	// CurrentArchiveBundleSchemaVersion is the schema version for ArchivedAuditBundle envelopes.
	CurrentArchiveBundleSchemaVersion = 1

	// DefaultGCSessionMaxAge is the default age threshold before unpinned sessions are archived/deleted.
	DefaultGCSessionMaxAge = 30 * 24 * time.Hour

	// DefaultGCAuthMaxTTL is the generous max TTL bound (480m) matching protected PassTTL defaults
	// when evaluating unexpired PassBinding and HumanApproval eligibility in GC Root 2.
	DefaultGCAuthMaxTTL = time.Duration(config.DefaultProtectedPassTTLMinutes) * time.Minute
)

// ArchivedAuditBundle is a tamper-evident, self-verifying archive bundle for a retired
// audit session and its optional collaboration sidecar stored under <sessionsDir>/archive/.
type ArchivedAuditBundle struct {
	SchemaVersion int             `json:"schema_version"`
	AuditID       string          `json:"audit_id"`
	ArchivedAt    time.Time       `json:"archived_at"`
	SessionSHA256 string          `json:"session_sha256"`
	CollabSHA256  string          `json:"collab_sha256,omitempty"`
	SessionJSON   json.RawMessage `json:"session_json"`
	CollabJSON    json.RawMessage `json:"collab_json,omitempty"`
	BundleDigest  string          `json:"bundle_digest"`
}

// GCOptions configures 4-root pinned session garbage collection and archival.
type GCOptions struct {
	MaxAge           time.Duration
	AuthMaxTTL       time.Duration
	PolicyConfigPath string
	DryRun           bool
	Archive          bool
	Now              time.Time
}

// DefaultGCOptions returns production-safe defaults for RunSessionGC.
func DefaultGCOptions() GCOptions {
	return GCOptions{
		MaxAge:  DefaultGCSessionMaxAge,
		Archive: true,
	}
}

// GCPinReason records why a live audit session was retained by one or more GC retention roots.
type GCPinReason struct {
	AuditID string   `json:"audit_id"`
	Reasons []string `json:"reasons"`
}

// GCReport summarizes the inspection, retention pins, archival/deletion actions,
// retired receipts, cleaned temp files, and non-fatal warnings of a RunSessionGC pass.
type GCReport struct {
	DryRun          bool          `json:"dry_run"`
	Scanned         int           `json:"scanned"`
	Pinned          []GCPinReason `json:"pinned,omitempty"`
	Archived        []string      `json:"archived,omitempty"`
	Deleted         []string      `json:"deleted,omitempty"`
	RetiredReceipts int           `json:"retired_receipts"`
	CleanedTmpFiles int           `json:"cleaned_tmp_files"`
	Warnings        []string      `json:"warnings,omitempty"`
}

func resolveArchiveSessionsDir(sessionsDir string) string {
	if strings.TrimSpace(sessionsDir) == "" {
		return DefaultSessionsDir()
	}
	return sessionsDir
}

func archiveDirPath(sessionsDir string) string {
	return filepath.Join(sessionsDir, "archive")
}

func archiveBundlePath(sessionsDir, auditID string) string {
	return filepath.Join(archiveDirPath(sessionsDir), auditID+".bundle.json")
}

func archiveBundleTmpPath(sessionsDir, auditID string) string {
	return filepath.Join(archiveDirPath(sessionsDir), auditID+".bundle.tmp")
}

func canonicalJSONObjectBytes(raw json.RawMessage, label string) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, fmt.Errorf("%s JSON payload is empty", label)
	}
	canon, err := json.Marshal(json.RawMessage(trimmed))
	if err != nil {
		return nil, fmt.Errorf("canonicalize %s JSON: %w", label, err)
	}
	if len(canon) == 0 || canon[0] != '{' {
		return nil, fmt.Errorf("%s JSON payload must be a JSON object", label)
	}
	return canon, nil
}

func computeArchivedBundleDigest(bundle ArchivedAuditBundle) (string, error) {
	canonSess, err := canonicalJSONObjectBytes(bundle.SessionJSON, "session_json")
	if err != nil {
		return "", err
	}
	var canonCollab []byte
	if len(bytes.TrimSpace(bundle.CollabJSON)) > 0 {
		canonCollab, err = canonicalJSONObjectBytes(bundle.CollabJSON, "collab_json")
		if err != nil {
			return "", err
		}
	}
	cp := bundle
	cp.BundleDigest = ""
	cp.ArchivedAt = normalizeUTCTime(cp.ArchivedAt)
	cp.SessionJSON = json.RawMessage(canonSess)
	if len(canonCollab) > 0 {
		cp.CollabJSON = json.RawMessage(canonCollab)
	} else {
		cp.CollabJSON = nil
	}
	raw, err := json.Marshal(cp)
	if err != nil {
		return "", fmt.Errorf("marshal archive bundle canonical payload: %w", err)
	}
	return types.SHA256Hex(raw), nil
}

func buildArchivedAuditBundle(auditID string, sessRaw, collabRaw []byte, now time.Time) (*ArchivedAuditBundle, []byte, error) {
	if err := validateID(auditID); err != nil {
		return nil, nil, err
	}
	sess, _, err := MigrateSessionRaw(sessRaw)
	if err != nil {
		return nil, nil, fmt.Errorf("parse live session %s before archive: %w", auditID, err)
	}
	if sess.AuditID != auditID {
		return nil, nil, fmt.Errorf("live session audit_id mismatch before archive: got %q, want %q", sess.AuditID, auditID)
	}
	canonSess, err := canonicalJSONObjectBytes(sessRaw, "session_json")
	if err != nil {
		return nil, nil, err
	}

	var (
		canonCollab  []byte
		collabSHA256 string
	)
	if len(collabRaw) > 0 {
		if _, cerr := decodeCollabState(collabRaw, auditID); cerr != nil {
			return nil, nil, fmt.Errorf("parse live collab state %s before archive: %w", auditID, cerr)
		}
		canonCollab, err = canonicalJSONObjectBytes(collabRaw, "collab_json")
		if err != nil {
			return nil, nil, err
		}
		collabSHA256 = types.SHA256Hex(canonCollab)
	}

	if now.IsZero() {
		now = time.Now().UTC()
	}
	bundle := ArchivedAuditBundle{
		SchemaVersion: CurrentArchiveBundleSchemaVersion,
		AuditID:       auditID,
		ArchivedAt:    normalizeUTCTime(now),
		SessionSHA256: types.SHA256Hex(canonSess),
		CollabSHA256:  collabSHA256,
		SessionJSON:   json.RawMessage(canonSess),
	}
	if len(canonCollab) > 0 {
		bundle.CollabJSON = json.RawMessage(canonCollab)
	}

	digest, err := computeArchivedBundleDigest(bundle)
	if err != nil {
		return nil, nil, err
	}
	bundle.BundleDigest = digest

	encoded, err := json.Marshal(bundle)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal archive bundle %s: %w", auditID, err)
	}
	return &bundle, encoded, nil
}

// LoadArchivedAuditBundle reads and verifies <sessionsDir>/archive/<auditID>.bundle.json,
// enforcing symlink checks, strict schema decoding, SchemaVersion == 1, AuditID == auditID,
// SessionSHA256, CollabSHA256, and BundleDigest. Any corruption or tampering fails closed.
func LoadArchivedAuditBundle(sessionsDir, auditID string) (*ArchivedAuditBundle, error) {
	sessionsDir = resolveArchiveSessionsDir(sessionsDir)
	if err := validateID(auditID); err != nil {
		return nil, err
	}
	if err := checkExistingNoSymlinkDir(sessionsDir, "sessions"); err != nil {
		return nil, err
	}
	archiveDir := archiveDirPath(sessionsDir)
	if err := checkExistingNoSymlinkDir(archiveDir, "archive"); err != nil {
		return nil, err
	}

	raw, err := readFileArtifactFree(archiveBundlePath(sessionsDir, auditID), "archive bundle")
	if err != nil {
		return nil, err
	}

	var bundle ArchivedAuditBundle
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&bundle); err != nil {
		return nil, fmt.Errorf("parse archive bundle %s: %w", auditID, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("archive bundle %s contains trailing data", auditID)
	}

	if bundle.SchemaVersion != CurrentArchiveBundleSchemaVersion {
		return nil, fmt.Errorf("unsupported archive bundle schema_version %d (want %d)",
			bundle.SchemaVersion, CurrentArchiveBundleSchemaVersion)
	}
	if bundle.AuditID != auditID {
		return nil, fmt.Errorf("archive bundle audit_id mismatch: got %q, want %q", bundle.AuditID, auditID)
	}

	canonSess, err := canonicalJSONObjectBytes(bundle.SessionJSON, "session_json")
	if err != nil {
		return nil, fmt.Errorf("archive bundle %s invalid session_json: %w", auditID, err)
	}
	if !verifyDigestHex(bundle.SessionSHA256, types.SHA256Hex(canonSess)) {
		return nil, fmt.Errorf("archive bundle %s session_sha256 mismatch", auditID)
	}

	trimmedCollab := bytes.TrimSpace(bundle.CollabJSON)
	if len(trimmedCollab) == 0 {
		if strings.TrimSpace(bundle.CollabSHA256) != "" {
			return nil, fmt.Errorf("archive bundle %s has collab_sha256 without collab_json", auditID)
		}
	} else {
		canonCollab, err := canonicalJSONObjectBytes(bundle.CollabJSON, "collab_json")
		if err != nil {
			return nil, fmt.Errorf("archive bundle %s invalid collab_json: %w", auditID, err)
		}
		if !verifyDigestHex(bundle.CollabSHA256, types.SHA256Hex(canonCollab)) {
			return nil, fmt.Errorf("archive bundle %s collab_sha256 mismatch", auditID)
		}
	}

	wantDigest, err := computeArchivedBundleDigest(bundle)
	if err != nil {
		return nil, fmt.Errorf("archive bundle %s digest calculation failed: %w", auditID, err)
	}
	if !verifyDigestHex(bundle.BundleDigest, wantDigest) {
		return nil, fmt.Errorf("archive bundle %s bundle_digest mismatch", auditID)
	}

	return &bundle, nil
}

func decodeArchivedSessionFromBundle(auditID string, bundle *ArchivedAuditBundle) (*persistence.Session, error) {
	if bundle == nil {
		return nil, fmt.Errorf("archive bundle %s is nil", auditID)
	}
	decoded, err := decodeSessionPayload(auditID, bundle.SessionJSON)
	if err != nil {
		return nil, err
	}
	if decoded.AuditID != auditID {
		return nil, fmt.Errorf("archived session audit_id mismatch: got %q, want %q", decoded.AuditID, auditID)
	}
	return decoded, nil
}

func decodeArchivedCollabFromBundle(auditID string, bundle *ArchivedAuditBundle) (*persistence.CollabState, error) {
	if bundle == nil {
		return nil, fmt.Errorf("archive bundle %s is nil", auditID)
	}
	if len(bytes.TrimSpace(bundle.CollabJSON)) == 0 {
		return nil, fmt.Errorf("archived audit %s has no collab state: %w", auditID, os.ErrNotExist)
	}
	return decodeCollabState(bundle.CollabJSON, auditID)
}

// LoadArchivedSessionAndCollab loads and verifies <sessionsDir>/archive/<auditID>.bundle.json
// and decodes both the archived Session and optional CollabState from that single verified
// bundle (returning nil CollabState when the bundle has no CollabJSON). Any stray live
// collab/<auditID>.json sidecar is completely ignored (F-004).
func LoadArchivedSessionAndCollab(sessionsDir, auditID string) (*persistence.Session, *persistence.CollabState, error) {
	bundle, err := LoadArchivedAuditBundle(sessionsDir, auditID)
	if err != nil {
		return nil, nil, err
	}
	sess, err := decodeArchivedSessionFromBundle(auditID, bundle)
	if err != nil {
		return nil, nil, err
	}
	if len(bytes.TrimSpace(bundle.CollabJSON)) == 0 {
		return sess, nil, nil
	}
	cs, cerr := decodeCollabState(bundle.CollabJSON, auditID)
	if cerr != nil {
		return nil, nil, cerr
	}
	return sess, cs, nil
}

var syncDirFn = syncDirBestEffort

func syncDirBestEffort(dirPath string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	dir, err := os.Open(dirPath)
	if err != nil {
		return fmt.Errorf("open dir %s: %w", dirPath, err)
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	if syncErr != nil &&
		!errors.Is(syncErr, syscall.EINVAL) &&
		!errors.Is(syncErr, syscall.EROFS) &&
		!errors.Is(syncErr, syscall.ENOTSUP) {
		return fmt.Errorf("sync dir %s: %w", dirPath, syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close dir %s: %w", dirPath, closeErr)
	}
	return nil
}

func writeArchiveBundleAtomically(sessionsDir, auditID string, encoded []byte) error {
	archiveDir := archiveDirPath(sessionsDir)
	if err := checkExistingNoSymlinkDir(archiveDir, "archive"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(archiveDir, 0o700); err != nil {
		return fmt.Errorf("create archive dir %s: %w", archiveDir, err)
	}
	if err := checkNoSymlinkDir(archiveDir, "archive"); err != nil {
		return err
	}
	if err := syncDirFn(sessionsDir); err != nil {
		return fmt.Errorf("sync sessions dir %s: %w", sessionsDir, err)
	}

	finalPath := archiveBundlePath(sessionsDir, auditID)
	if fi, err := os.Lstat(finalPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink archive bundle %s", finalPath)
		}
		if fi.IsDir() {
			return fmt.Errorf("archive bundle path %s is a directory", finalPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	tmpPath := archiveBundleTmpPath(sessionsDir, auditID)
	if fi, err := os.Lstat(tmpPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink archive temp file %s", tmpPath)
		}
		if fi.IsDir() {
			return fmt.Errorf("archive temp path %s is a directory", tmpPath)
		}
		if rerr := removeFileWithRetry(tmpPath); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return fmt.Errorf("remove stale archive temp file %s: %w", tmpPath, rerr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create archive temp file %s: %w", tmpPath, err)
	}

	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	written := 0
	for written < len(encoded) {
		n, werr := f.Write(encoded[written:])
		written += n
		if werr != nil {
			_ = f.Close()
			return fmt.Errorf("write archive temp file %s: %w", tmpPath, werr)
		}
		if n == 0 {
			_ = f.Close()
			return fmt.Errorf("write archive temp file %s: short write", tmpPath)
		}
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync archive temp file %s: %w", tmpPath, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close archive temp file %s: %w", tmpPath, err)
	}

	if err := lstatNoSymlink(finalPath, "archive bundle"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := atomicReplaceFile(tmpPath, finalPath); err != nil {
		return fmt.Errorf("commit archive bundle %s: %w", auditID, err)
	}
	cleanupTmp = false
	return nil
}

func removeNonSymlinkIfExists(path, label string) error {
	if err := lstatNoSymlink(path, label); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := removeFileWithRetry(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func verifyArchivedBundleDecodes(sessionsDir, auditID string) (*ArchivedAuditBundle, error) {
	verified, err := LoadArchivedAuditBundle(sessionsDir, auditID)
	if err != nil {
		return nil, fmt.Errorf("verify archived bundle %s: %w", auditID, err)
	}
	sess, _, err := MigrateSessionRaw(verified.SessionJSON)
	if err != nil {
		return nil, fmt.Errorf("verify archived session %s decode: %w", auditID, err)
	}
	if sess.AuditID != auditID {
		return nil, fmt.Errorf("verify archived session %s audit_id mismatch: got %q", auditID, sess.AuditID)
	}
	if len(bytes.TrimSpace(verified.CollabJSON)) > 0 {
		if _, cerr := decodeCollabState(verified.CollabJSON, auditID); cerr != nil {
			return nil, fmt.Errorf("verify archived collab %s decode: %w", auditID, cerr)
		}
	}
	return verified, nil
}

var errSessionBecamePinned = errors.New("session became retained/pinned under lock")

var (
	beforeGCCollabScanHook func()
	beforeGCCollabLockHook func(auditID string)
	insideGCCollabLockHook func(auditID string)
)

func withAuditAndCollabLock(
	store *Store,
	collabStore *CollabStore,
	auditID string,
	fn func(sessRaw []byte, collabRaw []byte, hasCollab bool) error,
) error {
	return store.withAuditLock(auditID, true, func() error {
		sessRaw, err := readFileNoSymlink(store.sessionPath(auditID), "session")
		if err != nil {
			return err
		}
		collabPath, err := collabStore.Path(auditID)
		if err != nil {
			return err
		}

		collabDirExisted := false
		if derr := checkExistingNoSymlinkDir(collabStore.dir, "collab"); derr == nil {
			collabDirExisted = true
		} else if !errors.Is(derr, os.ErrNotExist) {
			return derr
		}

		collabLockPath := collabStore.lockPath(auditID)
		collabLockExisted := false
		if lerr := lstatNoSymlink(collabLockPath, "collab lock"); lerr == nil {
			collabLockExisted = true
		} else if !errors.Is(lerr, os.ErrNotExist) {
			return lerr
		}

		if beforeGCCollabLockHook != nil {
			beforeGCCollabLockHook(auditID)
		}

		// Always serialize destructive GC operations with the per-audit collab lock even
		// when collab/<auditID>.json does not yet exist so concurrent CollabStore.UpdateTx
		// writers cannot publish/strand a sidecar while the session is archived or deleted.
		var hasCollab bool
		err = collabStore.withWriteLock(auditID, collabPath, collabLockPath, writeLockOpts{}, func() error {
			if insideGCCollabLockHook != nil {
				insideGCCollabLockHook(auditID)
			}
			raw, rerr := readFileNoSymlink(collabPath, "collab")
			if rerr != nil {
				if !errors.Is(rerr, os.ErrNotExist) {
					return rerr
				}
				hasCollab = false
				return fn(sessRaw, nil, false)
			}
			hasCollab = true
			return fn(sessRaw, raw, true)
		})
		if err == nil && !hasCollab && !collabLockExisted {
			// Clean up transient lock artifacts created solely to serialize an absent sidecar;
			// single-shot os.Remove avoids retry stalls if a writer holds an open lock handle.
			_ = os.Remove(collabLockPath)
			if !collabDirExisted {
				_ = os.Remove(collabStore.dir)
			}
		}
		return err
	})
}

func archiveSessionWithStores(
	store *Store,
	collabStore *CollabStore,
	auditID string,
	now time.Time,
	preCheck func(sessRaw, collabRaw []byte, hasCollab bool) error,
) (*ArchivedAuditBundle, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var verified *ArchivedAuditBundle
	err := withAuditAndCollabLock(store, collabStore, auditID, func(sessRaw, collabRaw []byte, hasCollab bool) error {
		if preCheck != nil {
			if err := preCheck(sessRaw, collabRaw, hasCollab); err != nil {
				return err
			}
		}
		_, encoded, err := buildArchivedAuditBundle(auditID, sessRaw, collabRaw, now)
		if err != nil {
			return err
		}
		if err := writeArchiveBundleAtomically(store.dir, auditID, encoded); err != nil {
			return err
		}
		vb, err := verifyArchivedBundleDecodes(store.dir, auditID)
		if err != nil {
			return err
		}
		// ONLY AFTER atomic rename + verification succeed, remove live files under lock.
		if err := removeNonSymlinkIfExists(store.sessionPath(auditID), "session"); err != nil {
			return fmt.Errorf("remove live session %s after archive: %w", auditID, err)
		}
		if err := removeNonSymlinkIfExists(store.cancelPath(auditID), "cancel marker"); err != nil {
			return fmt.Errorf("remove live cancel marker %s after archive: %w", auditID, err)
		}
		if hasCollab {
			collabPath, perr := collabStore.Path(auditID)
			if perr != nil {
				return perr
			}
			if err := removeNonSymlinkIfExists(collabPath, "collab"); err != nil {
				return fmt.Errorf("remove live collab %s after archive: %w", auditID, err)
			}
		}
		verified = vb
		return nil
	})
	if err != nil {
		return nil, err
	}
	return verified, nil
}

// ArchiveAuditSession atomically archives <auditID>.json (and optional collab/<auditID>.json)
// into <sessionsDir>/archive/<auditID>.bundle.json under strict audit -> collab lock order,
// verifies bundle integrity, and removes the live files ONLY AFTER atomic commit succeeds.
func ArchiveAuditSession(sessionsDir, auditID string, now time.Time) (*ArchivedAuditBundle, error) {
	sessionsDir = resolveArchiveSessionsDir(sessionsDir)
	if err := validateID(auditID); err != nil {
		return nil, err
	}
	if err := checkExistingNoSymlinkDir(sessionsDir, "sessions"); err != nil {
		return nil, err
	}
	store := NewStoreLazy(sessionsDir)
	collabStore := NewCollabStore(sessionsDir)
	return archiveSessionWithStores(store, collabStore, auditID, now, nil)
}

func deleteSessionWithStores(
	store *Store,
	collabStore *CollabStore,
	auditID string,
	preCheck func(sessRaw, collabRaw []byte, hasCollab bool) error,
) error {
	return withAuditAndCollabLock(store, collabStore, auditID, func(sessRaw, collabRaw []byte, hasCollab bool) error {
		if preCheck != nil {
			if err := preCheck(sessRaw, collabRaw, hasCollab); err != nil {
				return err
			}
		}
		if err := removeNonSymlinkIfExists(store.sessionPath(auditID), "session"); err != nil {
			return fmt.Errorf("remove live session %s: %w", auditID, err)
		}
		if err := removeNonSymlinkIfExists(store.cancelPath(auditID), "cancel marker"); err != nil {
			return fmt.Errorf("remove live cancel marker %s: %w", auditID, err)
		}
		if hasCollab {
			collabPath, perr := collabStore.Path(auditID)
			if perr != nil {
				return perr
			}
			if err := removeNonSymlinkIfExists(collabPath, "collab"); err != nil {
				return fmt.Errorf("remove live collab %s: %w", auditID, err)
			}
		}
		return nil
	})
}

func isNonTerminalTaskExecutionStatus(st types.TaskExecutionStatus) bool {
	switch st {
	case types.TaskExecPlanned,
		types.TaskExecStaged,
		types.TaskExecTested,
		types.TaskExecAwaitingConfirmation,
		types.TaskExecPromoting,
		types.TaskExecPaused,
		types.TaskExecPromotionInterrupted,
		types.TaskExecRollbackConflict:
		return true
	default:
		return false
	}
}

func projectAuthCandidateFromSession(sess *persistence.Session) PassAuthCandidate {
	if sess == nil {
		return PassAuthCandidate{}
	}
	return PassAuthCandidate{
		AuditID:                sess.AuditID,
		AuditType:              sess.AuditType,
		DeliveryMode:           sess.DeliveryMode,
		WorkspacePath:          sess.WorkspacePath,
		Status:                 sess.Status,
		LatestVerdict:          sess.LatestVerdict,
		UpdatedAt:              sess.UpdatedAt,
		PassBinding:            sess.PassBinding,
		HumanApproval:          sess.HumanApproval,
		MigratedFromLegacy:     sess.MigratedFromLegacy,
		VerifiedGitUnavailable: sess.VerifiedGitUnavailable,
	}
}

func isEligiblePassBindingCandidate(cand PassAuthCandidate) bool {
	if cand.AuditType != types.AuditCodeDelivery ||
		cand.Status != types.JobCompleted ||
		cand.LatestVerdict != types.VerdictPass ||
		cand.VerifiedGitUnavailable {
		return false
	}
	pb := cand.PassBinding
	return pb != nil && !pb.GitUnavailable && !pb.BoundAt.IsZero()
}

func isEligibleHumanApprovalCandidate(cand PassAuthCandidate) bool {
	if cand.AuditType != types.AuditCodeDelivery || cand.Status == types.JobRunning {
		return false
	}
	ha := cand.HumanApproval
	if ha == nil || !ha.ApprovedByTTY || strings.TrimSpace(ha.Reason) == "" {
		return false
	}
	hb := ha.Binding
	return hb != nil && !hb.GitUnavailable && !hb.BoundAt.IsZero()
}

type gcAuthTTLPolicy struct {
	passTTL  time.Duration
	humanTTL time.Duration
	err      error
}

func resolveGCPolicyConfigPath(explicitPath string) (string, error) {
	if p := strings.TrimSpace(explicitPath); p != "" {
		if !filepath.IsAbs(p) {
			return "", fmt.Errorf("operator policy config path %q must be absolute", p)
		}
		return p, nil
	}
	opPath, err := config.OperatorConfigPath()
	if err != nil {
		return "", fmt.Errorf("resolve operator config path: %w", err)
	}
	return opPath, nil
}

// resolveGCAuthTTLPolicy resolves effective PASS and human approval TTLs using the same
// config/env precedence as internal/hook/policy.go while applying DefaultGCAuthMaxTTL and
// any positive opts.AuthMaxTTL as protective retention floors. Any unreadable or invalid
// policy configuration surfaces err so callers fail safe by retaining auth candidates.
func resolveGCAuthTTLPolicy(opts GCOptions) gcAuthTTLPolicy {
	rawHookMode := strings.TrimSpace(os.Getenv("CROSSVERIFY_HOOK_MODE"))
	strictEnv := strings.TrimSpace(os.Getenv("CROSSVERIFY_STRICT_COMMIT_GATE")) == "1"
	if rawHookMode != "" && !strings.EqualFold(rawHookMode, config.GitPolicyModeStrict) && strictEnv {
		return gcAuthTTLPolicy{err: errors.New("conflicting CROSSVERIFY_HOOK_MODE and CROSSVERIFY_STRICT_COMMIT_GATE=1")}
	}
	envMode, err := config.ValidateGitPolicyMode(rawHookMode)
	if err != nil {
		return gcAuthTTLPolicy{err: fmt.Errorf("invalid CROSSVERIFY_HOOK_MODE: %w", err)}
	}
	if envMode == "" && strictEnv {
		envMode = config.GitPolicyModeStrict
	}

	cfgPath, err := resolveGCPolicyConfigPath(opts.PolicyConfigPath)
	if err != nil {
		return gcAuthTTLPolicy{err: err}
	}

	var cfg *config.Config
	if cfgPath != "" {
		if serr := lstatNoSymlink(cfgPath, "policy config"); serr != nil && !errors.Is(serr, os.ErrNotExist) {
			return gcAuthTTLPolicy{err: serr}
		}
		rawCfg, loadErr := config.LoadRaw(cfgPath)
		if loadErr != nil {
			if !errors.Is(loadErr, os.ErrNotExist) {
				return gcAuthTTLPolicy{err: fmt.Errorf("load operator config %q: %w", cfgPath, loadErr)}
			}
		} else {
			resolvedCfg, _, resErr := rawCfg.Resolve()
			if resErr != nil {
				return gcAuthTTLPolicy{err: fmt.Errorf("invalid operator config %q: %w", cfgPath, resErr)}
			}
			cfg = resolvedCfg
		}
	}

	mode := config.GitPolicyModeLegacy
	if cfg != nil && cfg.GitPolicy.Mode != "" {
		mode = cfg.GitPolicy.Mode
	}
	if envMode != "" {
		mode = envMode
	}

	var passTTL, humanTTL time.Duration
	if s := strings.TrimSpace(os.Getenv("CROSSVERIFY_HOOK_MAX_AGE_MINUTES")); s != "" {
		n, convErr := strconv.Atoi(s)
		if convErr != nil || n <= 0 {
			return gcAuthTTLPolicy{err: fmt.Errorf("invalid CROSSVERIFY_HOOK_MAX_AGE_MINUTES %q", s)}
		}
		d := time.Duration(n) * time.Minute
		passTTL = d
		humanTTL = d
	}
	if passTTL == 0 {
		passMins := config.DefaultLegacyPassTTLMinutes
		if mode == config.GitPolicyModeProtected {
			passMins = config.DefaultProtectedPassTTLMinutes
		}
		if cfg != nil && cfg.GitPolicy.PassTTLMinutes > 0 {
			passMins = cfg.GitPolicy.PassTTLMinutes
		}
		humanMins := config.DefaultHumanApprovalTTLMinutes
		if cfg != nil && cfg.GitPolicy.HumanApprovalTTLMinutes > 0 {
			humanMins = cfg.GitPolicy.HumanApprovalTTLMinutes
		}
		passTTL = time.Duration(passMins) * time.Minute
		humanTTL = time.Duration(humanMins) * time.Minute
	}

	if passTTL < DefaultGCAuthMaxTTL {
		passTTL = DefaultGCAuthMaxTTL
	}
	if humanTTL < DefaultGCAuthMaxTTL {
		humanTTL = DefaultGCAuthMaxTTL
	}
	if opts.AuthMaxTTL > passTTL {
		passTTL = opts.AuthMaxTTL
	}
	if opts.AuthMaxTTL > humanTTL {
		humanTTL = opts.AuthMaxTTL
	}
	return gcAuthTTLPolicy{
		passTTL:  passTTL,
		humanTTL: humanTTL,
	}
}

func hasEligibleUnexpiredPassBindingWithTTL(cand PassAuthCandidate, now time.Time, pol gcAuthTTLPolicy) (pinned bool, unverifiedPolicy bool) {
	if !isEligiblePassBindingCandidate(cand) {
		return false, false
	}
	if pol.err != nil {
		return true, true
	}
	return now.Sub(cand.PassBinding.BoundAt) <= pol.passTTL, false
}

func hasEligibleUnexpiredHumanApprovalWithTTL(cand PassAuthCandidate, now time.Time, pol gcAuthTTLPolicy) (pinned bool, unverifiedPolicy bool) {
	if !isEligibleHumanApprovalCandidate(cand) {
		return false, false
	}
	if pol.err != nil {
		return true, true
	}
	return now.Sub(cand.HumanApproval.Binding.BoundAt) <= pol.humanTTL, false
}

func sessionAgeTimestamp(sess *persistence.Session, sessionFilePath string) time.Time {
	if sess != nil {
		if !sess.UpdatedAt.IsZero() {
			return sess.UpdatedAt
		}
		if !sess.CreatedAt.IsZero() {
			return sess.CreatedAt
		}
	}
	if sessionFilePath != "" {
		if fi, err := os.Lstat(sessionFilePath); err == nil {
			return fi.ModTime().UTC()
		}
	}
	return time.Time{}
}

func baselineAgeTimestamp(rec *persistence.StandaloneBaselineRecord, baselineFilePath string) time.Time {
	if rec != nil {
		if !rec.UpdatedAt.IsZero() {
			return rec.UpdatedAt
		}
		if !rec.CreatedAt.IsZero() {
			return rec.CreatedAt
		}
		if !rec.Baseline.CreatedAt.IsZero() {
			return rec.Baseline.CreatedAt
		}
	}
	if baselineFilePath != "" {
		if fi, err := os.Lstat(baselineFilePath); err == nil {
			return fi.ModTime().UTC()
		}
	}
	return time.Time{}
}

func sweepOrphanedArchiveTmpFiles(sessionsDir string, store *Store, dryRun bool) (int, error) {
	archiveDir := archiveDirPath(sessionsDir)
	if err := checkExistingNoSymlinkDir(archiveDir, "archive"); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	entries, err := os.ReadDir(archiveDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("read archive dir %s: %w", archiveDir, err)
	}
	if dryRun {
		return 0, nil
	}
	cleaned := 0
	removeTmp := func(p string) (bool, error) {
		fi, lerr := os.Lstat(p)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				return false, nil
			}
			return false, lerr
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return false, fmt.Errorf("refusing symlink archive temp file %s", p)
		}
		if fi.IsDir() {
			return false, nil
		}
		if rerr := removeFileWithRetry(p); rerr != nil {
			if errors.Is(rerr, os.ErrNotExist) {
				return false, nil
			}
			return false, fmt.Errorf("remove orphaned archive temp file %s: %w", p, rerr)
		}
		return true, nil
	}
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasSuffix(name, ".bundle.tmp") {
			continue
		}
		p := filepath.Join(archiveDir, name)
		auditID := strings.TrimSuffix(name, ".bundle.tmp")
		if store != nil && validateID(auditID) == nil {
			if serr := lstatNoSymlink(store.sessionPath(auditID), "session"); serr == nil {
				var removed bool
				lerr := store.withAuditLock(auditID, true, func() error {
					var rerr error
					removed, rerr = removeTmp(p)
					return rerr
				})
				if lerr != nil && !errors.Is(lerr, os.ErrNotExist) {
					return cleaned, lerr
				}
				if removed {
					cleaned++
				}
				continue
			} else if !errors.Is(serr, os.ErrNotExist) {
				return cleaned, serr
			}
		}
		removed, rerr := removeTmp(p)
		if rerr != nil {
			return cleaned, rerr
		}
		if removed {
			cleaned++
		}
	}
	return cleaned, nil
}

type baselineSourceAuditProbe struct {
	SourceAuditID string `json:"source_audit_id"`
	Baseline      struct {
		AuditID       string `json:"audit_id"`
		SourceAuditID string `json:"source_audit_id"`
	} `json:"baseline"`
}

func extractBaselineSourceAuditIDs(rec *persistence.StandaloneBaselineRecord, raw []byte) []string {
	seen := map[string]bool{}
	var out []string
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] || validateID(id) != nil {
			return
		}
		seen[id] = true
		out = append(out, id)
	}
	if rec != nil {
		add(rec.Baseline.AuditID)
	}
	if len(raw) > 0 {
		var probe baselineSourceAuditProbe
		if json.Unmarshal(raw, &probe) == nil {
			add(probe.SourceAuditID)
			add(probe.Baseline.AuditID)
			add(probe.Baseline.SourceAuditID)
		}
	}
	return out
}

func processStartIdempotencyReceipts(
	sessionsDir string,
	now time.Time,
	dryRun bool,
	pinAudit func(auditID, reason string),
	report *GCReport,
) error {
	idempDir := filepath.Join(sessionsDir, "idempotency")
	if err := checkExistingNoSymlinkDir(idempDir, "idempotency"); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	is := NewIdempotencyStore(sessionsDir)
	is.now = func() time.Time { return now }

	ledgerPath := is.Path()
	if err := lstatNoSymlink(ledgerPath, "idempotency ledger"); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}

	cutoff := now.Add(-IdempotencyEntryTTL)
	inspectLedger := func(ledger *persistence.IdempotencyLedger, retire bool) int {
		if ledger == nil {
			return 0
		}
		retired := 0
		for k, entry := range ledger.Entries {
			activePending := is.isActivePending(entry, now)
			ts := entryTimestamp(entry)
			isExpired := !activePending && !ts.IsZero() && ts.Before(cutoff)
			if isExpired {
				if retire {
					delete(ledger.Entries, k)
					retired++
				}
				continue
			}
			if activePending || entry.Status == persistence.IdempotencyCommitted {
				if aid := strings.TrimSpace(entry.AuditID); validateID(aid) == nil {
					pinAudit(aid, "root4:idempotency_receipt")
				}
			}
		}
		return retired
	}

	if dryRun {
		raw, err := readFileArtifactFree(ledgerPath, "idempotency ledger")
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		ledger, err := decodeIdempotencyLedger(raw)
		if err != nil {
			report.Warnings = append(report.Warnings, fmt.Sprintf("skipping unreadable idempotency ledger: %v", err))
			return nil
		}
		inspectLedger(ledger, false)
		return nil
	}

	return is.withWriteLock(func() error {
		if err := lstatNoSymlink(ledgerPath, "idempotency ledger"); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		ledger, err := is.loadLedgerLocked()
		if err != nil {
			report.Warnings = append(report.Warnings, fmt.Sprintf("skipping unreadable idempotency ledger: %v", err))
			return nil
		}
		retired := inspectLedger(ledger, true)
		if retired > 0 {
			if err := is.saveLedgerLocked(ledger, now); err != nil {
				return err
			}
			report.RetiredReceipts += retired
		}
		return nil
	})
}

func processBaselineIdempotencyReceipts(
	sessionsDir string,
	now time.Time,
	dryRun bool,
	retainedBaselineIDs map[string]bool,
	report *GCReport,
) error {
	baselinesDir := filepath.Join(sessionsDir, "baselines")
	if err := checkExistingNoSymlinkDir(baselinesDir, "baselines"); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	bs := NewBaselineStore(sessionsDir)
	bs.now = func() time.Time { return now }

	idempPath := bs.idempotencyPath()
	if err := lstatNoSymlink(idempPath, "baseline idempotency"); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}

	cutoff := now.Add(-BaselineIdempotencyTTL)
	inspectLedger := func(ledger *baselineIdempotencyLedger, retire bool) int {
		if ledger == nil {
			return 0
		}
		retired := 0
		for k, entry := range ledger.Entries {
			activePending := bs.isActivePending(entry, now)
			isExpired := !activePending && !entry.RecordedAt.IsZero() && entry.RecordedAt.Before(cutoff)
			if isExpired {
				if retire {
					delete(ledger.Entries, k)
					retired++
				}
				continue
			}
			if activePending || isBaselineEntryCommitted(entry) {
				if resID := strings.TrimSpace(entry.ResourceID); validateBaselineID(resID) == nil {
					retainedBaselineIDs[resID] = true
				}
			}
		}
		return retired
	}

	if dryRun {
		raw, err := readFileArtifactFree(idempPath, "baseline idempotency")
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		ledger, err := decodeBaselineIdempotencyLedger(raw)
		if err != nil {
			report.Warnings = append(report.Warnings, fmt.Sprintf("skipping unreadable baseline idempotency ledger: %v", err))
			return nil
		}
		inspectLedger(ledger, false)
		return nil
	}

	return bs.withIdempotencyWriteLock(false, func(ledger *baselineIdempotencyLedger, lockNow time.Time) error {
		if ledger == nil {
			return nil
		}
		retired := inspectLedger(ledger, true)
		if retired > 0 {
			if err := bs.saveIdempotencyLedgerLocked(ledger, lockNow); err != nil {
				return err
			}
			report.RetiredReceipts += retired
		}
		return nil
	})
}

type gcBaselineInfo struct {
	sourceAuditIDs []string
	timestamp      time.Time
}

func scanBaselinesArtifactFree(
	sessionsDir string,
	now time.Time,
	maxAge time.Duration,
	retainedBaselineIDs map[string]bool,
	report *GCReport,
) (map[string]gcBaselineInfo, error) {
	baselinesDir := filepath.Join(sessionsDir, "baselines")
	if err := checkExistingNoSymlinkDir(baselinesDir, "baselines"); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	entries, err := os.ReadDir(baselinesDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read baselines dir %s: %w", baselinesDir, err)
	}

	out := map[string]gcBaselineInfo{}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if !strings.HasSuffix(name, ".json") || strings.EqualFold(name, baselineIdempotencyFile) {
			continue
		}
		baselineID := strings.TrimSuffix(name, ".json")
		if validateBaselineID(baselineID) != nil {
			continue
		}
		target := filepath.Join(baselinesDir, name)
		raw, rerr := readFileArtifactFree(target, "baseline")
		if rerr != nil {
			if errors.Is(rerr, os.ErrNotExist) {
				continue
			}
			if strings.Contains(strings.ToLower(rerr.Error()), "symlink") {
				return nil, rerr
			}
			report.Warnings = append(report.Warnings, fmt.Sprintf("skipping unreadable baseline %s: %v", baselineID, rerr))
			continue
		}
		rec, derr := decodeStandaloneBaselineRecord(raw, baselineID)
		if derr != nil {
			report.Warnings = append(report.Warnings, fmt.Sprintf("skipping invalid baseline %s: %v", baselineID, derr))
			continue
		}
		ts := baselineAgeTimestamp(rec, target)
		if !ts.IsZero() && now.Sub(ts) < maxAge {
			retainedBaselineIDs[baselineID] = true
		}
		out[baselineID] = gcBaselineInfo{
			sourceAuditIDs: extractBaselineSourceAuditIDs(rec, raw),
			timestamp:      ts,
		}
	}
	return out, nil
}

func scanCollabsArtifactFree(
	sessionsDir string,
	collabStore *CollabStore,
	pinAudit func(auditID, reason string),
	report *GCReport,
) (map[string]*persistence.CollabState, error) {
	if err := checkExistingNoSymlinkDir(collabStore.dir, "collab"); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	entries, err := os.ReadDir(collabStore.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read collab dir %s: %w", collabStore.dir, err)
	}

	out := map[string]*persistence.CollabState{}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		auditID := strings.TrimSuffix(name, ".json")
		if validateID(auditID) != nil {
			continue
		}
		target := filepath.Join(collabStore.dir, name)
		raw, rerr := readFileArtifactFree(target, "collab")
		if rerr != nil {
			if errors.Is(rerr, os.ErrNotExist) {
				continue
			}
			if strings.Contains(strings.ToLower(rerr.Error()), "symlink") {
				return nil, rerr
			}
			report.Warnings = append(report.Warnings, fmt.Sprintf("pinning audit %s due to unreadable collab state: %v", auditID, rerr))
			pinAudit(auditID, "root1:unreadable_collab_state")
			continue
		}
		cs, derr := decodeCollabState(raw, auditID)
		if derr != nil {
			report.Warnings = append(report.Warnings, fmt.Sprintf("pinning audit %s due to invalid collab state: %v", auditID, derr))
			pinAudit(auditID, "root1:invalid_collab_state")
			continue
		}
		out[auditID] = cs
	}
	return out, nil
}

func scanExecutionLeasesArtifactFree(
	sessionsDir string,
	pinAudit func(auditID, reason string),
	report *GCReport,
) error {
	leaseStore := NewExecutionLeaseStore(sessionsDir)
	if err := checkExistingNoSymlinkDir(leaseStore.dir, "locks"); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	entries, err := os.ReadDir(leaseStore.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read locks dir %s: %w", leaseStore.dir, err)
	}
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
		lease, lerr := leaseStore.LoadLeaseArtifactFree(wsHash)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				continue
			}
			if strings.Contains(strings.ToLower(lerr.Error()), "symlink") {
				return lerr
			}
			report.Warnings = append(report.Warnings, fmt.Sprintf("skipping unreadable execution lease %s: %v", wsHash, lerr))
			continue
		}
		if lease.Status == types.WorkspaceLeaseActive || lease.Status == types.WorkspaceLeaseQuarantined {
			if aid := strings.TrimSpace(lease.AuditID); validateID(aid) == nil {
				pinAudit(aid, "root1:execution_lease")
			}
			if lease.PromotionIntent != nil {
				if aid := strings.TrimSpace(lease.PromotionIntent.AuditID); validateID(aid) == nil {
					pinAudit(aid, "root1:execution_lease_promotion")
				}
			}
		}
	}
	return nil
}

func forEachKnowledgeGraphArtifactFree(
	sessionsDir string,
	report *GCReport,
	fn func(graph *types.ProjectKnowledgeGraph) (stop bool),
) error {
	ks := NewKnowledgeStore(sessionsDir)
	if err := checkExistingNoSymlinkDir(ks.dir, "knowledge"); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	entries, err := os.ReadDir(ks.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read knowledge dir %s: %w", ks.dir, err)
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		wsHash := strings.TrimSuffix(name, ".json")
		if ValidateWorkspaceHash(wsHash) != nil {
			continue
		}
		rec, kerr := ks.Load(wsHash)
		if kerr != nil {
			if errors.Is(kerr, os.ErrNotExist) {
				continue
			}
			if strings.Contains(strings.ToLower(kerr.Error()), "symlink") {
				return kerr
			}
			if report != nil {
				report.Warnings = append(report.Warnings, fmt.Sprintf("skipping unreadable knowledge graph %s: %v", wsHash, kerr))
			}
			continue
		}
		if rec == nil || rec.Graph == nil {
			continue
		}
		if fn(rec.Graph) {
			return nil
		}
	}
	return nil
}

// shouldPinKnowledgeGraphFindingNode reports whether a historical NodeFinding in the Knowledge
// Graph should keep its source audit pinned: ONLY when cs exists and either has durable
// decisions or at least one non-terminal (not VERIFIED/DEFERRED) task referencing the finding
// (by canonical or raw ID, or any non-terminal task when finding_id metadata is empty).
func shouldPinKnowledgeGraphFindingNode(node types.KnowledgeNode, cs *persistence.CollabState) bool {
	if cs == nil {
		return false
	}
	if len(cs.Decisions) > 0 {
		return true
	}
	findingID := strings.TrimSpace(node.Metadata["finding_id"])
	if findingID == "" {
		for _, task := range cs.Tasks {
			if task.Status != types.TaskVerified && task.Status != types.TaskDeferred {
				return true
			}
		}
		return false
	}

	matchIDs := map[string]bool{findingID: true}
	for _, k := range []string{"raw_finding_id", "raw_id"} {
		if rawMeta := strings.TrimSpace(node.Metadata[k]); rawMeta != "" {
			matchIDs[rawMeta] = true
		}
	}
	for _, enr := range cs.Enrichments {
		canon := strings.TrimSpace(enr.FindingID)
		lineageCanon := strings.TrimSpace(enr.Lineage.CanonicalID)
		rawID := strings.TrimSpace(enr.Lineage.RawID)
		priorCanon := strings.TrimSpace(enr.Lineage.PriorCanonicalID)
		if canon == findingID || lineageCanon == findingID || rawID == findingID || priorCanon == findingID {
			for _, candidate := range []string{canon, lineageCanon, rawID, priorCanon} {
				if candidate != "" {
					matchIDs[candidate] = true
				}
			}
		}
	}

	for _, task := range cs.Tasks {
		if task.Status == types.TaskVerified || task.Status == types.TaskDeferred {
			continue
		}
		for _, fid := range task.FindingIDs {
			if matchIDs[strings.TrimSpace(fid)] {
				return true
			}
		}
	}
	return false
}

func isAuditPinnedByKnowledgeGraphArtifactFree(
	sessionsDir, auditID string,
	cs *persistence.CollabState,
) (bool, error) {
	pinned := false
	err := forEachKnowledgeGraphArtifactFree(sessionsDir, nil, func(graph *types.ProjectKnowledgeGraph) bool {
		for _, node := range graph.Nodes {
			if strings.TrimSpace(node.Metadata["source_audit_id"]) != auditID {
				continue
			}
			switch node.Kind {
			case types.NodeDecision:
				pinned = true
				return true
			case types.NodeFinding:
				if shouldPinKnowledgeGraphFindingNode(node, cs) {
					pinned = true
					return true
				}
			}
		}
		return false
	})
	return pinned, err
}

func scanKnowledgeGraphsArtifactFree(
	sessionsDir string,
	liveCollabs map[string]*persistence.CollabState,
	pinAudit func(auditID, reason string),
	report *GCReport,
) error {
	return forEachKnowledgeGraphArtifactFree(sessionsDir, report, func(graph *types.ProjectKnowledgeGraph) bool {
		for _, node := range graph.Nodes {
			if node.Kind != types.NodeDecision && node.Kind != types.NodeFinding {
				continue
			}
			srcAuditID := strings.TrimSpace(node.Metadata["source_audit_id"])
			if validateID(srcAuditID) != nil {
				continue
			}
			if node.Kind == types.NodeDecision {
				pinAudit(srcAuditID, "root3:knowledge_graph")
				continue
			}
			if shouldPinKnowledgeGraphFindingNode(node, liveCollabs[srcAuditID]) {
				pinAudit(srcAuditID, "root3:knowledge_graph")
			}
		}
		return false
	})
}

// RunSessionGC performs 4-root pinned retention analysis and crash-safe archival (or deletion)
// of expired unpinned sessions in sessionsDir while respecting strict lock ordering and lazy
// zero-artifact behavior when no sessions exist.
func RunSessionGC(sessionsDir string, opts GCOptions) (*GCReport, error) {
	sessionsDir = resolveArchiveSessionsDir(sessionsDir)
	if opts.MaxAge <= 0 {
		opts.MaxAge = DefaultGCSessionMaxAge
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	report := &GCReport{
		DryRun: opts.DryRun,
	}

	if err := checkExistingNoSymlinkDir(sessionsDir, "sessions"); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return report, nil
		}
		return nil, err
	}

	pinnedReasons := map[string]map[string]bool{}
	pinAudit := func(auditID, reason string) {
		auditID = strings.TrimSpace(auditID)
		if validateID(auditID) != nil {
			return
		}
		set := pinnedReasons[auditID]
		if set == nil {
			set = map[string]bool{}
			pinnedReasons[auditID] = set
		}
		set[reason] = true
	}

	// Step 1: Retire expired receipts under idempotency locks first and collect Root 4 pins.
	if err := processStartIdempotencyReceipts(sessionsDir, now, opts.DryRun, pinAudit, report); err != nil {
		return nil, err
	}
	retainedBaselineIDs := map[string]bool{}
	if err := processBaselineIdempotencyReceipts(sessionsDir, now, opts.DryRun, retainedBaselineIDs, report); err != nil {
		return nil, err
	}

	store := NewStoreLazy(sessionsDir)
	collabStore := NewCollabStore(sessionsDir)

	// Step 2: Sweep any orphaned archive/*.bundle.tmp files (unless DryRun).
	cleanedTmp, err := sweepOrphanedArchiveTmpFiles(sessionsDir, store, opts.DryRun)
	if err != nil {
		return nil, err
	}
	report.CleanedTmpFiles = cleanedTmp

	// Step 3: Artifact-free scan of live sessions, collab sidecars, leases, knowledge graphs, and baselines.

	liveAuditIDs, err := store.ListAuditIDsArtifactFree()
	if err != nil {
		return nil, err
	}
	report.Scanned = len(liveAuditIDs)

	type liveSessionInfo struct {
		sess *persistence.Session
		ts   time.Time
	}
	liveSessions := make(map[string]liveSessionInfo, len(liveAuditIDs))
	unreadableSessions := make(map[string]bool)

	for _, auditID := range liveAuditIDs {
		sess, lerr := store.LoadArtifactFree(auditID)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				continue
			}
			if strings.Contains(strings.ToLower(lerr.Error()), "symlink") {
				return nil, lerr
			}
			report.Warnings = append(report.Warnings, fmt.Sprintf("skipping unreadable session %s: %v", auditID, lerr))
			unreadableSessions[auditID] = true
			continue
		}
		if sess.AuditID != auditID {
			report.Warnings = append(report.Warnings, fmt.Sprintf("skipping session %s with mismatched audit_id %q", auditID, sess.AuditID))
			unreadableSessions[auditID] = true
			continue
		}
		liveSessions[auditID] = liveSessionInfo{
			sess: sess,
			ts:   sessionAgeTimestamp(sess, store.sessionPath(auditID)),
		}
	}

	if beforeGCCollabScanHook != nil {
		beforeGCCollabScanHook()
	}
	liveCollabs, err := scanCollabsArtifactFree(sessionsDir, collabStore, pinAudit, report)
	if err != nil {
		return nil, err
	}
	if err := scanExecutionLeasesArtifactFree(sessionsDir, pinAudit, report); err != nil {
		return nil, err
	}
	if err := scanKnowledgeGraphsArtifactFree(sessionsDir, liveCollabs, pinAudit, report); err != nil {
		return nil, err
	}
	baselines, err := scanBaselinesArtifactFree(sessionsDir, now, opts.MaxAge, retainedBaselineIDs, report)
	if err != nil {
		return nil, err
	}

	// Root 1 & Root 2 checks across live sessions and collab sidecars.
	authTTLPolicy := resolveGCAuthTTLPolicy(opts)
	warnedAuthPolicy := false
	for _, auditID := range liveAuditIDs {
		info, ok := liveSessions[auditID]
		if !ok {
			continue
		}
		sess := info.sess
		if sess.Status == types.JobRunning || sess.Status == types.JobInterrupted {
			pinAudit(auditID, "root1:session_status_"+string(sess.Status))
		}
		cand := projectAuthCandidateFromSession(sess)
		if passPin, unverified := hasEligibleUnexpiredPassBindingWithTTL(cand, now, authTTLPolicy); passPin {
			if unverified {
				pinAudit(auditID, "root2:unverified_auth_policy")
				if !warnedAuthPolicy {
					report.Warnings = append(report.Warnings, fmt.Sprintf("retaining auth candidates due to unreadable/invalid policy: %v", authTTLPolicy.err))
					warnedAuthPolicy = true
				}
			} else {
				pinAudit(auditID, "root2:unexpired_pass_binding")
			}
		}
		if humanPin, unverified := hasEligibleUnexpiredHumanApprovalWithTTL(cand, now, authTTLPolicy); humanPin {
			if unverified {
				pinAudit(auditID, "root2:unverified_auth_policy")
				if !warnedAuthPolicy {
					report.Warnings = append(report.Warnings, fmt.Sprintf("retaining auth candidates due to unreadable/invalid policy: %v", authTTLPolicy.err))
					warnedAuthPolicy = true
				}
			} else {
				pinAudit(auditID, "root2:unexpired_human_approval")
			}
		}
	}
	for auditID, cs := range liveCollabs {
		if cs.ActiveAttempt != nil {
			pinAudit(auditID, "root1:collab_active_attempt")
		}
		if !cs.UpdatedAt.IsZero() && !cs.UpdatedAt.Before(now) {
			pinAudit(auditID, "root1:concurrent_collab_write")
		}
		for _, task := range cs.Tasks {
			if task.ActiveExecution != nil && isNonTerminalTaskExecutionStatus(task.ActiveExecution.Status) {
				pinAudit(auditID, "root1:task_active_execution_"+string(task.ActiveExecution.Status))
			}
		}
	}

	// Root 3: Transitive closure across retained/pinned audits and retained baselines.
	retainedAudits := map[string]bool{}
	var auditQueue []string
	var baselineQueue []string

	enqueueAudit := func(auditID string) {
		if validateID(auditID) != nil || retainedAudits[auditID] {
			return
		}
		retainedAudits[auditID] = true
		auditQueue = append(auditQueue, auditID)
	}
	enqueueBaseline := func(baselineID string) {
		baselineID = strings.TrimSpace(baselineID)
		if validateBaselineID(baselineID) != nil || retainedBaselineIDs[baselineID] {
			return
		}
		retainedBaselineIDs[baselineID] = true
		baselineQueue = append(baselineQueue, baselineID)
	}

	for auditID := range pinnedReasons {
		enqueueAudit(auditID)
	}
	for auditID, info := range liveSessions {
		if !info.ts.IsZero() && now.Sub(info.ts) < opts.MaxAge {
			enqueueAudit(auditID)
		}
	}
	for baselineID := range retainedBaselineIDs {
		baselineQueue = append(baselineQueue, baselineID)
	}

	for len(auditQueue) > 0 || len(baselineQueue) > 0 {
		for len(auditQueue) > 0 {
			curAudit := auditQueue[0]
			auditQueue = auditQueue[1:]

			if info, ok := liveSessions[curAudit]; ok && info.sess != nil {
				if bid := strings.TrimSpace(info.sess.Request.BaselineID); bid != "" {
					enqueueBaseline(bid)
				}
			}
			if cs, ok := liveCollabs[curAudit]; ok && cs != nil {
				if bid := strings.TrimSpace(cs.ActiveBaselineID); bid != "" {
					enqueueBaseline(bid)
				}
				for _, b := range cs.Baselines {
					if bid := strings.TrimSpace(b.ID); bid != "" {
						enqueueBaseline(bid)
					}
					if srcAudit := strings.TrimSpace(b.AuditID); srcAudit != "" && srcAudit != curAudit && validateID(srcAudit) == nil {
						pinAudit(srcAudit, "root3:baseline_source_audit")
						enqueueAudit(srcAudit)
					}
				}
				for _, task := range cs.Tasks {
					if rr := strings.TrimSpace(task.ReReviewAuditID); rr != "" && rr != curAudit && validateID(rr) == nil {
						pinAudit(rr, "root3:task_re_review_audit")
						enqueueAudit(rr)
					}
					for _, proof := range task.VerificationProofs {
						if rr := strings.TrimSpace(proof.ReReviewAuditID); rr != "" && rr != curAudit && validateID(rr) == nil {
							pinAudit(rr, "root3:task_re_review_audit")
							enqueueAudit(rr)
						}
					}
				}
			}
		}

		for len(baselineQueue) > 0 {
			curBaseline := baselineQueue[0]
			baselineQueue = baselineQueue[1:]

			if binfo, ok := baselines[curBaseline]; ok {
				for _, srcAudit := range binfo.sourceAuditIDs {
					pinAudit(srcAudit, "root3:baseline_source_audit")
					enqueueAudit(srcAudit)
				}
			} else if _, hasSess := liveSessions[curBaseline]; hasSess {
				pinAudit(curBaseline, "root4:baseline_idempotency_receipt")
				enqueueAudit(curBaseline)
			}
		}
	}

	// Collect Pinned report entries for live audits on disk in deterministic order.
	liveSet := make(map[string]bool, len(liveAuditIDs)+len(liveCollabs))
	for _, id := range liveAuditIDs {
		liveSet[id] = true
	}
	for id := range liveCollabs {
		liveSet[id] = true
	}
	var allLiveIDs []string
	for id := range liveSet {
		allLiveIDs = append(allLiveIDs, id)
	}
	sort.Strings(allLiveIDs)

	for _, auditID := range allLiveIDs {
		reasonSet := pinnedReasons[auditID]
		if len(reasonSet) == 0 {
			continue
		}
		reasons := make([]string, 0, len(reasonSet))
		for r := range reasonSet {
			reasons = append(reasons, r)
		}
		sort.Strings(reasons)
		report.Pinned = append(report.Pinned, GCPinReason{
			AuditID: auditID,
			Reasons: reasons,
		})
	}

	// Step 4: Archive or delete unpinned sessions older than opts.MaxAge.
	for _, auditID := range liveAuditIDs {
		if unreadableSessions[auditID] || len(pinnedReasons[auditID]) > 0 {
			continue
		}
		info, ok := liveSessions[auditID]
		if !ok || info.ts.IsZero() || now.Sub(info.ts) < opts.MaxAge {
			continue
		}

		if opts.DryRun {
			if opts.Archive {
				report.Archived = append(report.Archived, auditID)
			} else {
				report.Deleted = append(report.Deleted, auditID)
			}
			continue
		}

		// Re-verify under audit -> collab write locks to eliminate TOCTOU races with active writers.
		prevCS := liveCollabs[auditID]
		prevDecCount := 0
		var prevCollabUpdatedAt time.Time
		if prevCS != nil {
			prevDecCount = len(prevCS.Decisions)
			prevCollabUpdatedAt = prevCS.UpdatedAt
		}
		reverifyUnderLock := func(sessRaw, collabRaw []byte, hasCollab bool) error {
			freshSess, _, serr := MigrateSessionRaw(sessRaw)
			if serr != nil {
				return serr
			}
			if freshSess.AuditID != auditID {
				return fmt.Errorf("session audit_id mismatch: got %q, want %q", freshSess.AuditID, auditID)
			}
			if freshSess.Status == types.JobRunning || freshSess.Status == types.JobInterrupted {
				return errSessionBecamePinned
			}
			freshTS := sessionAgeTimestamp(freshSess, store.sessionPath(auditID))
			if freshTS.IsZero() || now.Sub(freshTS) < opts.MaxAge {
				return errSessionBecamePinned
			}
			cand := projectAuthCandidateFromSession(freshSess)
			freshAuthTTL := resolveGCAuthTTLPolicy(opts)
			if passPin, _ := hasEligibleUnexpiredPassBindingWithTTL(cand, now, freshAuthTTL); passPin {
				return errSessionBecamePinned
			}
			if humanPin, _ := hasEligibleUnexpiredHumanApprovalWithTTL(cand, now, freshAuthTTL); humanPin {
				return errSessionBecamePinned
			}
			var freshCS *persistence.CollabState
			if hasCollab {
				decodedCS, cerr := decodeCollabState(collabRaw, auditID)
				if cerr != nil {
					return cerr
				}
				freshCS = decodedCS
				if freshCS.ActiveAttempt != nil {
					return errSessionBecamePinned
				}
				// Guard against concurrent verify_decide / verify_discuss / collab writes arriving
				// during Step 3 scan or before Step 4 write-lock acquisition so newly recorded
				// decisions, discussions, or active collab updates are never archived or deleted
				// out from under live writers.
				if len(freshCS.Decisions) > prevDecCount {
					return errSessionBecamePinned
				}
				if !freshCS.UpdatedAt.IsZero() && (!freshCS.UpdatedAt.Before(now) || (!freshCS.UpdatedAt.Equal(prevCollabUpdatedAt) && now.Sub(freshCS.UpdatedAt) < opts.MaxAge)) {
					return errSessionBecamePinned
				}
				for _, task := range freshCS.Tasks {
					if task.ActiveExecution != nil && isNonTerminalTaskExecutionStatus(task.ActiveExecution.Status) {
						return errSessionBecamePinned
					}
				}
			}
			if kgPinned, kerr := isAuditPinnedByKnowledgeGraphArtifactFree(sessionsDir, auditID, freshCS); kerr != nil {
				return kerr
			} else if kgPinned {
				return errSessionBecamePinned
			}
			return nil
		}

		if opts.Archive {
			if _, aerr := archiveSessionWithStores(store, collabStore, auditID, now, reverifyUnderLock); aerr != nil {
				if errors.Is(aerr, errSessionBecamePinned) || errors.Is(aerr, os.ErrNotExist) {
					continue
				}
				return nil, aerr
			}
			report.Archived = append(report.Archived, auditID)
		} else {
			if derr := deleteSessionWithStores(store, collabStore, auditID, reverifyUnderLock); derr != nil {
				if errors.Is(derr, errSessionBecamePinned) || errors.Is(derr, os.ErrNotExist) {
					continue
				}
				return nil, derr
			}
			report.Deleted = append(report.Deleted, auditID)
		}
	}

	return report, nil
}
