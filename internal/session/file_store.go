package session

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// fileStoreCore holds the shared directory, metadata labels, and per-key
// in-process mutex state used by file-backed session stores.
type fileStoreCore struct {
	dir               string
	locks             *KeyedMutex
	storeName         string
	dirLabel          string // non-empty => validate dir against symlinks/non-directory and MkdirAll on create writes
	fileLabel         string
	beforeAcquireLock func(lockKey string) // unexported test hook invoked before acquireFileLock
}

func newFileStoreCore(dir, storeName, dirLabel, fileLabel string) fileStoreCore {
	return fileStoreCore{
		dir:       dir,
		locks:     NewKeyedMutex(),
		storeName: storeName,
		dirLabel:  dirLabel,
		fileLabel: fileLabel,
	}
}

func newSubdirFileStoreCore(sessionsDir, subdir, storeName, fileLabel string) fileStoreCore {
	if strings.TrimSpace(sessionsDir) == "" {
		sessionsDir = DefaultSessionsDir()
	}
	return newFileStoreCore(filepath.Join(sessionsDir, subdir), storeName, subdir, fileLabel)
}

// ActiveLockCount returns the number of currently active in-process lock entries.
func (c *fileStoreCore) ActiveLockCount() int {
	if c == nil || c.locks == nil {
		return 0
	}
	return c.locks.Len()
}

func (c *fileStoreCore) requireInit(storeName string) error {
	if c == nil || c.locks == nil {
		if storeName == "" {
			storeName = "file"
		}
		return errors.New(storeName + " store is not initialized")
	}
	return nil
}

func (c *fileStoreCore) effectiveFileLabel(override string) string {
	if override != "" {
		return override
	}
	return c.fileLabel
}

// storeClock provides an injectable UTC clock for stores that timestamp mutations
// without PID-liveness leases (e.g., ProfileStore).
type storeClock struct {
	now func() time.Time
}

func newStoreClock() storeClock {
	return storeClock{
		now: func() time.Time { return time.Now().UTC() },
	}
}

func (c *storeClock) nowUTC() time.Time {
	if c != nil && c.now != nil {
		return c.now().UTC()
	}
	return time.Now().UTC()
}

// pidLeaseClock extends storeClock with injectable PID-liveness checks strictly for
// stores that manage crash-recoverable PID leases (CollabStore, BaselineStore,
// IdempotencyStore). Stores without PID leases (Store, ProfileStore) do not embed this.
type pidLeaseClock struct {
	storeClock
	pidAlive   func(int) bool
	currentPID func() int
}

func newPIDLeaseClock() pidLeaseClock {
	return pidLeaseClock{
		storeClock: newStoreClock(),
		pidAlive:   isProcessAlive,
		currentPID: os.Getpid,
	}
}

func (p *pidLeaseClock) isAlive(pid int) bool {
	if p != nil && p.pidAlive != nil {
		return p.pidAlive(pid)
	}
	return isProcessAlive(pid)
}

func (p *pidLeaseClock) getPID() int {
	if p != nil && p.currentPID != nil {
		return p.currentPID()
	}
	return os.Getpid()
}

func lstatNoSymlink(targetPath, label string) error {
	fi, err := os.Lstat(targetPath)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink %s file %s", label, targetPath)
	}
	return nil
}

func checkExistingNoSymlinkDir(dirPath, label string) error {
	fi, err := os.Lstat(dirPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return os.ErrNotExist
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

func checkNoSymlinkDir(dirPath, label string) error {
	err := checkExistingNoSymlinkDir(dirPath, label)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func checkTargetNotExist(targetPath, fileLabel, id string) error {
	fi, err := os.Lstat(targetPath)
	if err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: refusing symlink %s file %s", os.ErrExist, fileLabel, targetPath)
		}
		return fmt.Errorf("%w: %s %s already exists", os.ErrExist, fileLabel, id)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat %s %s: %w", fileLabel, id, err)
	}
	return nil
}

func (c *fileStoreCore) withReadLock(lockKey, targetPath, lockPath, fileLabel string, fastPathMissing bool, fn func() error) error {
	if err := c.requireInit(c.storeName); err != nil {
		return err
	}
	label := c.effectiveFileLabel(fileLabel)
	if fastPathMissing {
		if c.dirLabel != "" {
			if err := checkExistingNoSymlinkDir(c.dir, c.dirLabel); err != nil {
				return err
			}
		}
		if err := lstatNoSymlink(targetPath, label); err != nil {
			return err
		}
	}

	unlock := c.locks.Lock(lockKey)
	defer unlock()

	if c.dirLabel != "" {
		if err := checkNoSymlinkDir(c.dir, c.dirLabel); err != nil {
			return err
		}
	}
	if err := lstatNoSymlink(targetPath, label); err != nil {
		return err
	}

	fl, err := acquireFileLockReadOnly(lockPath)
	if err != nil {
		return err
	}
	if fl != nil {
		defer func() {
			_ = fl.Unlock()
		}()
	}

	return fn()
}

func (c *fileStoreCore) readFileLocked(lockKey, targetPath, lockPath, fileLabel string, fastPathMissing bool) ([]byte, error) {
	label := c.effectiveFileLabel(fileLabel)
	var raw []byte
	err := c.withReadLock(lockKey, targetPath, lockPath, label, fastPathMissing, func() error {
		var rerr error
		raw, rerr = readFileNoSymlink(targetPath, label)
		return rerr
	})
	if err != nil {
		return nil, err
	}
	return raw, nil
}

type writeLockOpts struct {
	fileLabel       string // optional override for c.fileLabel
	requireExisting bool   // fail with os.ErrNotExist (or return nil if ignoreMissing) without creating dir/lock
	ignoreMissing   bool   // return nil instead of os.ErrNotExist when requireExisting and absent
	fastPathMissing bool   // check dir/target before locking when requireExisting
}

func (c *fileStoreCore) withWriteLock(lockKey, targetPath, lockPath string, opts writeLockOpts, fn func() error) error {
	if err := c.requireInit(c.storeName); err != nil {
		return err
	}
	label := c.effectiveFileLabel(opts.fileLabel)
	if opts.requireExisting && opts.fastPathMissing {
		if c.dirLabel != "" {
			if err := checkExistingNoSymlinkDir(c.dir, c.dirLabel); err != nil {
				if opts.ignoreMissing && errors.Is(err, os.ErrNotExist) {
					return nil
				}
				return err
			}
		}
		if err := lstatNoSymlink(targetPath, label); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				if opts.ignoreMissing {
					return nil
				}
				return os.ErrNotExist
			}
			return err
		}
	}

	unlock := c.locks.Lock(lockKey)
	defer unlock()

	if c.dirLabel != "" {
		if err := checkNoSymlinkDir(c.dir, c.dirLabel); err != nil {
			return err
		}
	}
	if opts.requireExisting {
		if err := lstatNoSymlink(targetPath, label); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				if opts.ignoreMissing {
					return nil
				}
				if c.dirLabel != "" {
					return os.ErrNotExist
				}
			}
			return err
		}
	}

	var fl *fileLock
	for attempt := 0; ; attempt++ {
		if !opts.requireExisting && c.dirLabel != "" {
			if err := lstatNoSymlink(targetPath, label); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if err := os.MkdirAll(c.dir, 0o700); err != nil {
				return fmt.Errorf("create %s dir %s: %w", c.dirLabel, c.dir, err)
			}
			if err := checkNoSymlinkDir(c.dir, c.dirLabel); err != nil {
				return err
			}
		}
		if attempt == 0 && c.beforeAcquireLock != nil {
			c.beforeAcquireLock(lockKey)
		}
		var err error
		fl, err = acquireFileLock(lockPath)
		if err == nil {
			break
		}
		// Retry if a concurrent empty-dir cleanup removed c.dir between MkdirAll and acquireFileLock.
		if !opts.requireExisting && c.dirLabel != "" && errors.Is(err, os.ErrNotExist) && attempt < 7 {
			continue
		}
		return err
	}
	defer func() {
		_ = fl.Unlock()
	}()

	return fn()
}

func (c *fileStoreCore) writeNewAtomic(id, targetPath, lockPath string, data []byte) error {
	if err := c.requireInit(c.storeName); err != nil {
		return err
	}
	unlock := c.locks.Lock(id)
	defer unlock()

	if c.dirLabel != "" {
		if err := checkNoSymlinkDir(c.dir, c.dirLabel); err != nil {
			return err
		}
	}
	if err := checkTargetNotExist(targetPath, c.fileLabel, id); err != nil {
		return err
	}
	if c.dirLabel != "" {
		if err := os.MkdirAll(c.dir, 0o700); err != nil {
			return fmt.Errorf("create %s dir %s: %w", c.dirLabel, c.dir, err)
		}
		if err := checkNoSymlinkDir(c.dir, c.dirLabel); err != nil {
			return err
		}
	}

	fl, err := acquireFileLock(lockPath)
	if err != nil {
		return err
	}
	defer func() {
		_ = fl.Unlock()
	}()

	if err := checkTargetNotExist(targetPath, c.fileLabel, id); err != nil {
		return err
	}

	if err := writeAtomicFileNoReplace(targetPath, data); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s %s already exists: %w", c.fileLabel, id, err)
		}
		return err
	}
	return nil
}

func cryptoRandHex(n int) (string, error) {
	if n <= 0 {
		return "", fmt.Errorf("invalid random byte length %d", n)
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("crypto/rand read: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func writeAtomicFile(target string, data []byte) error {
	return writeAtomicFileWithPublish(target, data, atomicReplaceFile)
}

func writeAtomicFileNoReplace(target string, data []byte) error {
	return writeAtomicFileWithPublish(target, data, atomicCreateFileNoReplace)
}

func writeAtomicJSON(target string, v any, label string) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s: %w", label, err)
	}
	return writeAtomicFile(target, data)
}

func writeAtomicFileWithPublish(target string, data []byte, publish func(src, dst string) error) error {
	const maxAttempts = 8
	var tmp string
	var f *os.File
	for attempt := 0; attempt < maxAttempts; attempt++ {
		suffix, err := cryptoRandHex(8)
		if err != nil {
			return fmt.Errorf("generate temp suffix: %w", err)
		}
		cand := target + ".tmp." + suffix
		opened, err := os.OpenFile(cand, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return fmt.Errorf("create temp file: %w", err)
		}
		tmp = cand
		f = opened
		break
	}
	if f == nil {
		return fmt.Errorf("create temp file: exhausted %d collision retries", maxAttempts)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := publish(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace file: %w", err)
	}
	return nil
}
