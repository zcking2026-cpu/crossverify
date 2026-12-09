package session

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/persistence"
	"crossverify/internal/types"
)

var validAuditID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)

type Store struct {
	fileStoreCore
}

type cancelMarkerOp uint8

const (
	cancelOpNone cancelMarkerOp = iota
	cancelOpWrite
	cancelOpClear
)

// StoreTx provides transaction-scoped cancel-marker operations inside Store.UpdateTx.
// Cancel-marker mutations are buffered in memory and committed only after the session
// save succeeds. Callers must NOT invoke Store.Save, Store.Load, Store.Update, or
// Store.UpdateTx from within an active transaction callback.
type StoreTx struct {
	store            *Store
	auditID          string
	pendingOp        cancelMarkerOp
	pendingAttemptID string
}

func DefaultSessionsDir() string {
	return filepath.Join(config.DefaultConfigDir(), "sessions")
}

func NewStore(dir string) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		dir = DefaultSessionsDir()
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create sessions dir %s: %w", dir, err)
	}
	return &Store{
		fileStoreCore: newFileStoreCore(dir, "session", "", "session"),
	}, nil
}

// NewStoreLazy constructs a Store rooted at dir without creating dir on disk (F-010).
// The sessions directory is created lazily only when a write operation occurs.
func NewStoreLazy(dir string) *Store {
	if strings.TrimSpace(dir) == "" {
		dir = DefaultSessionsDir()
	}
	return &Store{
		fileStoreCore: newFileStoreCore(dir, "session", "sessions", "session"),
	}
}

// SessionsDir returns the configured root sessions directory path.
func (s *Store) SessionsDir() string {
	if s == nil {
		return ""
	}
	return s.dir
}

// ActiveLockCount returns the number of currently active in-process lock entries.
func (s *Store) ActiveLockCount() int {
	if s == nil {
		return 0
	}
	return s.fileStoreCore.ActiveLockCount()
}

func (s *Store) requireInit() error {
	if s == nil {
		return errors.New("session store is not initialized")
	}
	return s.fileStoreCore.requireInit("session")
}

func validateID(auditID string) error {
	if !validAuditID.MatchString(auditID) {
		return fmt.Errorf("invalid audit_id %q", auditID)
	}
	return nil
}

func (s *Store) sessionPath(auditID string) string {
	return filepath.Join(s.dir, auditID+".json")
}

// SessionPath returns the absolute on-disk JSON file path for auditID (when valid).
func (s *Store) SessionPath(auditID string) string {
	if err := validateID(auditID); err != nil {
		return ""
	}
	return s.sessionPath(auditID)
}

func (s *Store) lockPath(auditID string) string {
	return filepath.Join(s.dir, auditID+".lock")
}

func (s *Store) cancelPath(auditID string) string {
	return filepath.Join(s.dir, auditID+".cancel")
}

func (s *Store) withReadLock(lockKey, targetPath, lockPath, label string, fn func() error) error {
	if err := s.requireInit(); err != nil {
		return err
	}
	return s.fileStoreCore.withReadLock(lockKey, targetPath, lockPath, label, false, fn)
}

func (s *Store) withAuditReadLock(auditID string, fn func() error) error {
	if err := s.requireInit(); err != nil {
		return err
	}
	if err := validateID(auditID); err != nil {
		return err
	}
	return s.withReadLock(auditID, s.sessionPath(auditID), s.lockPath(auditID), "session", fn)
}

func (s *Store) withAuditLock(auditID string, requireExisting bool, fn func() error) error {
	if err := s.requireInit(); err != nil {
		return err
	}
	if err := validateID(auditID); err != nil {
		return err
	}
	return s.fileStoreCore.withWriteLock(auditID, s.sessionPath(auditID), s.lockPath(auditID), writeLockOpts{
		requireExisting: requireExisting,
	}, fn)
}

// WithAuditLock acquires the exclusive per-audit lock (audit.lock) on an existing live
// session in canonical audit.lock -> collab.lock order, serializing callers against
// ArchiveAuditSession and session GC. Returns os.ErrNotExist without creating orphan lock
// files when the live session is absent. Callers must NOT invoke Store.Load, Store.Save,
// Store.Update, or Store.UpdateTx inside fn (use LoadArtifactFree to read under lock).
func (s *Store) WithAuditLock(auditID string, fn func() error) error {
	if fn == nil {
		return errors.New("audit lock callback is nil")
	}
	if err := s.requireInit(); err != nil {
		return err
	}
	if err := validateID(auditID); err != nil {
		return err
	}
	return s.fileStoreCore.withWriteLock(auditID, s.sessionPath(auditID), s.lockPath(auditID), writeLockOpts{
		requireExisting: true,
		fastPathMissing: true,
	}, fn)
}

func NewAuditID() (string, error) {
	hexPart, err := cryptoRandHex(8)
	if err != nil {
		return "", fmt.Errorf("generate audit_id: %w", err)
	}
	return "aud_" + hexPart, nil
}

func NewAttemptID() (string, error) {
	hexPart, err := cryptoRandHex(6)
	if err != nil {
		return "", fmt.Errorf("generate attempt_id: %w", err)
	}
	return "att_" + hexPart, nil
}

func marshalSession(sess *persistence.Session) ([]byte, error) {
	if sess == nil {
		return nil, errors.New("session is nil")
	}
	if err := validateID(sess.AuditID); err != nil {
		return nil, err
	}
	if sess.SchemaVersion < 0 || sess.SchemaVersion > persistence.CurrentSessionSchemaVersion {
		return nil, fmt.Errorf("invalid schema_version %d", sess.SchemaVersion)
	}

	// Preserve legacy on-disk schema (<= LegacyBindingMaxSchemaVersion) without leaking
	// synthesized in-memory bindings onto disk and without mutating the caller's Session struct.
	toMarshal := sess
	if sess.SchemaVersion <= persistence.LegacyBindingMaxSchemaVersion {
		cp := *sess
		cp.PassBinding = nil
		if cp.HumanApproval != nil {
			ha := *cp.HumanApproval
			ha.Binding = nil
			cp.HumanApproval = &ha
		}
		toMarshal = &cp
	}

	data, err := json.MarshalIndent(toMarshal, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal session: %w", err)
	}
	return data, nil
}

func (s *Store) saveLocked(sess *persistence.Session) error {
	data, err := marshalSession(sess)
	if err != nil {
		return err
	}
	return writeAtomicFile(s.sessionPath(sess.AuditID), data)
}

func decodeSessionPayload(auditID string, data []byte) (*persistence.Session, error) {
	sess, _, err := MigrateSessionRaw(data)
	if err != nil {
		return nil, fmt.Errorf("parse session %s: %w", auditID, err)
	}
	if sess.Reviewers == nil {
		sess.Reviewers = map[string]*persistence.ReviewerState{}
	}
	// Detect stale in-flight jobs whose owning MCP process died.
	if sess.Status == types.JobRunning && sess.OwnerPID > 0 && sess.OwnerPID != os.Getpid() && !isProcessAlive(sess.OwnerPID) {
		sess.Status = types.JobInterrupted
		sess.LastError = fmt.Sprintf("previous process (pid %d) exited before round completed", sess.OwnerPID)
	}
	return sess, nil
}

func (s *Store) loadRawLocked(auditID string) (*persistence.Session, []byte, error) {
	data, err := readFileNoSymlink(s.sessionPath(auditID), "session")
	if err != nil {
		return nil, nil, err
	}
	sess, err := decodeSessionPayload(auditID, data)
	if err != nil {
		return nil, nil, err
	}
	return sess, data, nil
}

func (s *Store) loadLocked(auditID string) (*persistence.Session, error) {
	sess, _, err := s.loadRawLocked(auditID)
	return sess, err
}

func (s *Store) Save(sess *persistence.Session) error {
	if sess == nil {
		return errors.New("session is nil")
	}
	return s.withAuditLock(sess.AuditID, false, func() error {
		return s.saveLocked(sess)
	})
}

// SaveNew atomically creates <auditID>.json ONLY if it does not already exist.
// If the session file already exists (or is a symlink), SaveNew fails with a wrapped
// os.ErrExist without overwriting the existing file.
func (s *Store) SaveNew(sess *persistence.Session) error {
	if err := s.requireInit(); err != nil {
		return err
	}
	data, err := marshalSession(sess)
	if err != nil {
		return err
	}
	return s.writeNewAtomic(sess.AuditID, s.sessionPath(sess.AuditID), s.lockPath(sess.AuditID), data)
}

func sameCanonicalWorkspacePath(a, b string) bool {
	na, errA := config.NormalizeWorkspacePath(a)
	nb, errB := config.NormalizeWorkspacePath(b)
	if errA != nil || errB != nil {
		return false
	}
	if na == nb {
		return true
	}
	pa := filepath.FromSlash(na)
	pb := filepath.FromSlash(nb)
	fiA, statErrA := os.Stat(pa)
	fiB, statErrB := os.Stat(pb)
	if statErrA == nil && statErrB == nil {
		return os.SameFile(fiA, fiB)
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(na, nb)
	}
	return false
}

// BootstrapObjectiveAudit idempotently creates a lightweight, strictly non-passing
// advisory task container session (auditID must start with "aud_obj_") when it does not
// already exist. The bootstrapped session always has LatestVerdict=FAIL, PassBinding=nil,
// and HumanApproval=nil (INV-1 safe: zero Git delivery authority). If an audit with auditID
// already exists, its canonical WorkspacePath is verified and the existing session is never
// overwritten or mutated.
func (s *Store) BootstrapObjectiveAudit(auditID, workspacePath, objectiveSummary string, now time.Time) error {
	if err := s.requireInit(); err != nil {
		return err
	}
	auditID = strings.TrimSpace(auditID)
	if err := validateID(auditID); err != nil {
		return err
	}
	if !strings.HasPrefix(auditID, "aud_obj_") || len(auditID) <= len("aud_obj_") {
		return fmt.Errorf("objective container audit_id %q must start with aud_obj_", auditID)
	}
	workspacePath = strings.TrimSpace(workspacePath)
	if workspacePath == "" {
		return errors.New("workspace_path is required")
	}
	if _, err := config.NormalizeWorkspacePath(workspacePath); err != nil {
		return fmt.Errorf("invalid workspace_path %q: %w", workspacePath, err)
	}
	objectiveSummary = strings.TrimSpace(objectiveSummary)
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	sess := &persistence.Session{
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		AuditID:       auditID,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: workspacePath,
		Request: persistence.PersistedAuditSpec{
			WorkspacePath: workspacePath,
			Objective:     objectiveSummary,
			AuditType:     types.AuditCodeDelivery,
		},
		LatestVerdict: types.VerdictFail,
		PassBinding:   nil,
		HumanApproval: nil,
		Reviewers:     map[string]*persistence.ReviewerState{},
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	err := s.SaveNew(sess)
	if err == nil {
		return nil
	}
	if !errors.Is(err, os.ErrExist) {
		return err
	}

	existing, lerr := s.Load(auditID)
	if lerr != nil {
		return lerr
	}
	existingWS := ResolveSessionWorkspace(existing)
	if !sameCanonicalWorkspacePath(existingWS, workspacePath) {
		return fmt.Errorf("objective container audit %s already exists for workspace %q (cannot reuse for %q)",
			auditID, existingWS, workspacePath)
	}
	return nil
}

// SessionExists reports whether a non-symlink regular session file exists for auditID.
// Missing sessions return false without creating an orphan .lock file.
func (s *Store) SessionExists(auditID string) bool {
	if s == nil || s.locks == nil || validateID(auditID) != nil {
		return false
	}
	var exists bool
	err := s.withAuditReadLock(auditID, func() error {
		fi, err := os.Lstat(s.sessionPath(auditID))
		if err != nil {
			return err
		}
		exists = fi.Mode().IsRegular()
		return nil
	})
	return err == nil && exists
}

func (s *Store) Load(auditID string) (*persistence.Session, error) {
	var sess *persistence.Session
	err := s.withAuditReadLock(auditID, func() error {
		var lerr error
		sess, lerr = s.loadLocked(auditID)
		return lerr
	})
	if err != nil {
		return nil, err
	}
	return sess, nil
}

// LoadArtifactFree reads and decodes <dir>/<auditID>.json without creating or acquiring
// any .lock file or directory on disk (F-010). Safe alongside atomic file replacement.
func (s *Store) LoadArtifactFree(auditID string) (*persistence.Session, error) {
	if err := s.requireInit(); err != nil {
		return nil, err
	}
	if err := validateID(auditID); err != nil {
		return nil, err
	}
	if err := checkExistingNoSymlinkDir(s.dir, "session"); err != nil {
		return nil, err
	}
	data, err := readFileArtifactFree(s.sessionPath(auditID), "session")
	if err != nil {
		return nil, err
	}
	return decodeSessionPayload(auditID, data)
}

// LoadWithArchiveFallback loads auditID from the live session file first, and on os.ErrNotExist
// falls back to the verified <sessionsDir>/archive/<auditID>.bundle.json archive bundle (F-014).
// Live authorization scanning (ListAuthCandidates / ListSessions) never reads archived bundles.
func (s *Store) LoadWithArchiveFallback(auditID string) (*persistence.Session, error) {
	if err := s.requireInit(); err != nil {
		return nil, err
	}
	if err := validateID(auditID); err != nil {
		return nil, err
	}
	sess, err := s.Load(auditID)
	if err == nil {
		return sess, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	bundle, berr := LoadArchivedAuditBundle(s.dir, auditID)
	if berr != nil {
		return nil, berr
	}
	return decodeArchivedSessionFromBundle(auditID, bundle)
}

// LoadSessionAndCollabWithArchiveFallback loads both the session and optional collaboration
// sidecar atomically from live storage under canonical audit.lock -> collab.lock read order,
// or — when the live session does not exist (os.ErrNotExist) — loads BOTH strictly from the
// single verified ArchivedAuditBundle so an orphaned live collab/<auditID>.json sidecar is
// never mixed with an archived session (F-014, F-004).
func (s *Store) LoadSessionAndCollabWithArchiveFallback(collabStore *CollabStore, auditID string) (*persistence.Session, *persistence.CollabState, bool, error) {
	if err := s.requireInit(); err != nil {
		return nil, nil, false, err
	}
	if err := validateID(auditID); err != nil {
		return nil, nil, false, err
	}
	if collabStore == nil {
		collabStore = NewCollabStore(s.dir)
	}
	if err := collabStore.requireInit(); err != nil {
		return nil, nil, false, err
	}

	var (
		liveSess   *persistence.Session
		liveCollab *persistence.CollabState
	)
	err := s.withAuditReadLock(auditID, func() error {
		var lerr error
		liveSess, lerr = s.loadLocked(auditID)
		if lerr != nil {
			return lerr
		}
		cs, cerr := collabStore.Load(auditID)
		if cerr != nil {
			if errors.Is(cerr, os.ErrNotExist) {
				return nil
			}
			return cerr
		}
		liveCollab = cs
		return nil
	})
	if err == nil {
		return liveSess, liveCollab, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, false, err
	}
	archSess, archCollab, berr := LoadArchivedSessionAndCollab(s.dir, auditID)
	if berr != nil {
		return nil, nil, false, berr
	}
	return archSess, archCollab, true, nil
}

// UpdateTx atomically loads auditID under the in-process and cross-process lock,
// invokes fn(sess, tx), and persists the updated session on success.
func (s *Store) UpdateTx(auditID string, fn func(*persistence.Session, *StoreTx) error) (*persistence.Session, error) {
	if fn == nil {
		return nil, errors.New("update callback is nil")
	}
	var updated *persistence.Session
	err := s.withAuditLock(auditID, true, func() error {
		sess, origRaw, err := s.loadRawLocked(auditID)
		if err != nil {
			return err
		}
		tx := &StoreTx{store: s, auditID: auditID}
		if err := fn(sess, tx); err != nil {
			return err
		}
		if sess.AuditID != auditID {
			return fmt.Errorf("session audit_id mismatch: got %q, want %q", sess.AuditID, auditID)
		}
		if err := s.saveLocked(sess); err != nil {
			return err
		}
		var markerErr error
		switch tx.pendingOp {
		case cancelOpWrite:
			markerErr = s.writeCancelMarkerLocked(auditID, tx.pendingAttemptID)
		case cancelOpClear:
			markerErr = s.clearCancelMarkerLocked(auditID)
		}
		if markerErr != nil {
			if rbErr := writeAtomicFile(s.sessionPath(auditID), origRaw); rbErr != nil {
				return fmt.Errorf("apply cancel marker: %w (rollback session failed: %v)", markerErr, rbErr)
			}
			return markerErr
		}
		updated = sess
		return nil
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// Update atomically loads, updates via fn, and saves auditID under lock.
func (s *Store) Update(auditID string, fn func(*persistence.Session) error) (*persistence.Session, error) {
	if fn == nil {
		return nil, errors.New("update callback is nil")
	}
	return s.UpdateTx(auditID, func(sess *persistence.Session, _ *StoreTx) error {
		return fn(sess)
	})
}

// ListAuditIDsArtifactFree returns sorted valid audit IDs backed by non-symlink regular
// <auditID>.json files in s.dir without creating s.dir or any .lock files (F-010).
// Returns (nil, nil) if s.dir does not exist.
func (s *Store) ListAuditIDsArtifactFree() ([]string, error) {
	if err := s.requireInit(); err != nil {
		return nil, err
	}
	if err := checkExistingNoSymlinkDir(s.dir, "session"); err != nil {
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
		return nil, fmt.Errorf("read sessions dir %s: %w", s.dir, err)
	}
	var ids []string
	for _, ent := range entries {
		if ent.IsDir() || ent.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := ent.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		auditID := strings.TrimSuffix(name, ".json")
		if err := validateID(auditID); err != nil {
			continue
		}
		fi, err := os.Lstat(filepath.Join(s.dir, name))
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			continue
		}
		ids = append(ids, auditID)
	}
	sort.Strings(ids)
	return ids, nil
}

// ListSessions scans the store directory for valid session JSON files, loading
// each through Load (which applies locking, migration, and stale-PID checks) and
// skipping non-session files or individual corrupt JSON records cleanly.
func (s *Store) ListSessions() ([]*persistence.Session, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, fmt.Errorf("read sessions dir %s: %w", s.dir, err)
	}
	var out []*persistence.Session
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		auditID := strings.TrimSuffix(name, ".json")
		if err := validateID(auditID); err != nil {
			continue
		}
		sess, err := s.Load(auditID)
		if err != nil || sess.AuditID != auditID {
			continue
		}
		out = append(out, sess)
	}
	return out, nil
}

func (tx *StoreTx) WriteCancelMarker(attemptID string) error {
	if tx == nil || tx.store == nil {
		return errors.New("invalid StoreTx")
	}
	tx.pendingOp = cancelOpWrite
	tx.pendingAttemptID = strings.TrimSpace(attemptID)
	return nil
}

func (tx *StoreTx) IsCancelRequested(attemptID string) bool {
	if tx == nil || tx.store == nil {
		return false
	}
	switch tx.pendingOp {
	case cancelOpWrite:
		return cancelMarkerMatches(tx.pendingAttemptID, attemptID)
	case cancelOpClear:
		return false
	default:
		return tx.store.isCancelRequestedLocked(tx.auditID, attemptID)
	}
}

func (tx *StoreTx) ClearCancelMarker() error {
	if tx == nil || tx.store == nil {
		return errors.New("invalid StoreTx")
	}
	tx.pendingOp = cancelOpClear
	tx.pendingAttemptID = ""
	return nil
}

func cancelMarkerMatches(marker, attemptID string) bool {
	if marker == "" || marker == "cancel" {
		return true
	}
	if strings.TrimSpace(attemptID) == "" {
		return true
	}
	return marker == strings.TrimSpace(attemptID)
}

func (s *Store) writeCancelMarkerLocked(auditID, attemptID string) error {
	content := "cancel\n"
	if strings.TrimSpace(attemptID) != "" {
		content = strings.TrimSpace(attemptID) + "\n"
	}
	return writeAtomicFile(s.cancelPath(auditID), []byte(content))
}

func (s *Store) isCancelRequestedLocked(auditID, attemptID string) bool {
	raw, err := readFileArtifactFree(s.cancelPath(auditID), "cancel marker")
	if err != nil {
		return false
	}
	marker := strings.TrimSpace(string(raw))
	return cancelMarkerMatches(marker, attemptID)
}

func (s *Store) clearCancelMarkerLocked(auditID string) error {
	err := removeFileWithRetry(s.cancelPath(auditID))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (s *Store) WriteCancelMarker(auditID string) error {
	return s.WriteCancelMarkerForAttempt(auditID, "")
}

// WriteCancelMarkerForAttempt writes a cancel marker scoped to attemptID (when non-empty) so a
// cancellation targeting Attempt A can never cancel a newer concurrent Attempt B (F-003).
func (s *Store) WriteCancelMarkerForAttempt(auditID, attemptID string) error {
	return s.withAuditLock(auditID, true, func() error {
		return s.writeCancelMarkerLocked(auditID, attemptID)
	})
}

func (s *Store) IsCancelRequested(auditID string) bool {
	return s.IsCancelRequestedForAttempt(auditID, "")
}

// IsCancelRequestedForAttempt reports whether a cancel marker exists that applies to attemptID.
// A marker scoped to a different attemptID returns false so Attempt B is immune to Attempt A's marker (F-003).
func (s *Store) IsCancelRequestedForAttempt(auditID, attemptID string) bool {
	if s == nil || s.locks == nil {
		return false
	}
	if err := validateID(auditID); err != nil {
		return false
	}
	unlock := s.locks.Lock(auditID)
	defer unlock()

	if err := lstatNoSymlink(s.sessionPath(auditID), "session"); err != nil {
		return false
	}
	if err := lstatNoSymlink(s.cancelPath(auditID), "cancel marker"); err != nil {
		return false
	}

	fl, err := acquireFileLockReadOnly(s.lockPath(auditID))
	if err != nil {
		return false
	}
	if fl != nil {
		defer func() {
			_ = fl.Unlock()
		}()
	}

	return s.isCancelRequestedLocked(auditID, attemptID)
}

func (s *Store) ClearCancelMarker(auditID string) error {
	if s == nil || s.locks == nil {
		return errors.New("session store is not initialized")
	}
	if err := validateID(auditID); err != nil {
		return err
	}
	unlock := s.locks.Lock(auditID)
	defer unlock()

	if err := lstatNoSymlink(s.cancelPath(auditID), "cancel marker"); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := lstatNoSymlink(s.sessionPath(auditID), "session"); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// Remove stray marker-only .cancel without creating an orphan .lock file.
			return s.clearCancelMarkerLocked(auditID)
		}
		return err
	}

	fl, err := acquireFileLock(s.lockPath(auditID))
	if err != nil {
		return err
	}
	defer func() {
		_ = fl.Unlock()
	}()

	return s.clearCancelMarkerLocked(auditID)
}

func ComputeInlineRev(round int, prevText, newText string) types.InlineArtifactRev {
	normNew := strings.ReplaceAll(newText, "\r\n", "\n")
	normPrev := strings.ReplaceAll(prevText, "\r\n", "\n")
	sumNew := sha256.Sum256([]byte(normNew))
	hexNew := hex.EncodeToString(sumNew[:])

	if prevText == "" {
		return types.InlineArtifactRev{
			Round:   round,
			SHA256:  hexNew,
			Changed: true,
			Text:    normNew,
		}
	}
	sumPrev := sha256.Sum256([]byte(normPrev))
	hexPrev := hex.EncodeToString(sumPrev[:])
	if hexNew == hexPrev {
		return types.InlineArtifactRev{
			Round:   round,
			SHA256:  hexNew,
			Changed: false,
			Text:    normNew,
		}
	}
	return types.InlineArtifactRev{
		Round:   round,
		SHA256:  hexNew,
		Changed: true,
		Diff:    simpleLineDiff(normPrev, normNew),
		Text:    normNew,
	}
}

func simpleLineDiff(oldText, newText string) string {
	oldLines := strings.Split(oldText, "\n")
	newLines := strings.Split(newText, "\n")

	// LCS-based compact line diff capped at 16 KB.
	m, n := len(oldLines), len(newLines)
	if m*n > 2000*2000 {
		return fmt.Sprintf("[diff omitted: artifact too large (%d -> %d lines); inspect revised artifact directly]", m, n)
	}
	dp := make([][]int, m+1)
	for i := range dp {
		dp[i] = make([]int, n+1)
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if oldLines[i] == newLines[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	var b strings.Builder
	i, j := 0, 0
	for i < m || j < n {
		if i < m && j < n && oldLines[i] == newLines[j] {
			i++
			j++
		} else if j < n && (i == m || dp[i][j+1] >= dp[i+1][j]) {
			b.WriteString("+" + newLines[j] + "\n")
			j++
		} else {
			b.WriteString("-" + oldLines[i] + "\n")
			i++
		}
		if b.Len() > 16*1024 {
			b.WriteString("... [diff truncated]\n")
			break
		}
	}
	return b.String()
}
